//! QFCore Sprint 06 L5: Windows 稳定性加固（模型／回环层）。
//!
//! 只做 P0-6：租约到期、异常关闭、断线恢复的鲁棒性测试补强。
//! 手法复用 Sprint 04／Sprint 05 的故障注入：
//! * 模型层：`RecoveryController` 可注入时间（`now_ms`）＋
//!   `WeaknetHarness` 应用层故障注入（丢包／延迟／黑洞／接口切换）；
//! * 回环层：真实 loopback TCP 双进程（`s02_coordinator`／
//!   `s02_recovery_device`），断 socket（`DROP`）＋杀进程（SIGKILL）。
//!
//! 证据口径：本文件全部为 MODEL-COVERED／回环层证据，不得冒充真机。
//! E14（S-08A live／S-08B 假中继）须真机／受控中继环境，本 Sprint
//! 记 BLOCKED，见交卷报告，不在本文件内冒充关闭。
//!
//! 未改动：`.proto`、已批准算法、授权路径（R-AUTH-9）、权限矩阵、
//! 签名机制、限流定数、帧格式、64 KiB 定读法 B。本文件只加测试。

mod common;

use common::{admin, kv_fields, Proc};
use qfcore_protocol::recovery::{RecoveryAction, RecoveryCloseReason, RecoveryController};
use qfcore_protocol::revocation::RevocationReason;
use qfcore_protocol::weaknet::{WeaknetConfig, WeaknetHarness};
use qfcore_protocol::SessionState;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Helpers: RecoveryController
// ---------------------------------------------------------------------------

/// 把一个刚 `new` 出来的控制器沿恢复路径走到 `target` 状态。
/// 调用前已在 `InputReady` 下排好未确认操作；走到 `TransportLost`
/// 即停，不再继续。
fn drive_to_state(c: &mut RecoveryController, target: SessionState) {
    c.transport_lost(0);
    if target == SessionState::TransportLost {
        return;
    }
    c.start_recovery().unwrap();
    if target == SessionState::Recovering {
        return;
    }
    c.reauth_success(0, 30_000).unwrap();
    if target == SessionState::Authorized {
        return;
    }
    c.connect().unwrap();
    if target == SessionState::Connecting {
        return;
    }
    c.transport_ready().unwrap();
    if target == SessionState::TransportReady {
        return;
    }
    c.first_frame().unwrap();
    debug_assert_eq!(c.state(), SessionState::FirstFrame);
}

/// 走完一次完整恢复，回到 `InputReady`（generation +1）。
fn recover_fully(c: &mut RecoveryController, now_ms: u64, lease_ms: u64) {
    c.start_recovery().unwrap();
    c.reauth_success(now_ms, lease_ms).unwrap();
    c.connect().unwrap();
    c.transport_ready().unwrap();
    c.first_frame().unwrap();
    c.input_ready().unwrap();
    assert_eq!(c.state(), SessionState::InputReady);
}

fn live_controller() -> RecoveryController {
    RecoveryController::new([1u8; 16], 1, 30_000)
}

fn lose_and_start(c: &mut RecoveryController) {
    c.transport_lost(0);
    assert_eq!(c.state(), SessionState::TransportLost);
    c.start_recovery().unwrap();
}

// ---------------------------------------------------------------------------
// Helpers: WeaknetHarness
// ---------------------------------------------------------------------------

/// 发送 `new_inputs` 条输入，然后 `advance → deliver → resend-missing`
/// 直到全部执行、会话离开 `InputReady` 或轮数耗尽。返回所用轮数。
/// 与 `s03_weaknet.rs` 的同名 helper 行为一致（本文件独立复制，
/// 各测试文件是独立 crate，不能跨文件 import）。
fn drive_to_completion(
    harness: &mut WeaknetHarness,
    new_inputs: u64,
    step_ms: u64,
    max_rounds: usize,
) -> usize {
    let target = harness.executed.len() + new_inputs as usize;
    let mut max_seq = 0;
    for _ in 0..new_inputs {
        max_seq = harness.send_input();
    }
    let mut rounds = 0;
    while harness.executed.len() < target && rounds < max_rounds {
        if harness.state() != SessionState::InputReady {
            break;
        }
        harness.advance(step_ms);
        harness.deliver_due();
        if harness.executed.len() >= target {
            break;
        }
        if harness.state() != SessionState::InputReady {
            break;
        }
        harness.resend_missing(max_seq);
        rounds += 1;
    }
    rounds
}

// ---------------------------------------------------------------------------
// Helpers: loopback dual-process (same harness as s02_recovery.rs)
// ---------------------------------------------------------------------------

fn spawn_coord(extra: &[&str]) -> (Proc, u16) {
    let mut args: Vec<&str> = vec!["--port", "0"];
    args.extend_from_slice(extra);
    let mut coord = Proc::spawn("s02_coordinator", &args);
    let port = coord.wait_port();
    coord
        .wait_contains("READY", Duration::from_secs(15))
        .expect("coordinator READY");
    (coord, port)
}

fn spawn_recovery(port: u16, device_id: &str, lease_ms: u64) -> Proc {
    let mut device = Proc::spawn(
        "s02_recovery_device",
        &[
            "--coordinator",
            &format!("127.0.0.1:{port}"),
            "--device-id",
            device_id,
            "--lease-ms",
            &lease_ms.to_string(),
        ],
    );
    match device.wait_contains("INITIAL InputReady", Duration::from_secs(15)) {
        Some(_) => device,
        None => panic!("recovery device did not reach InputReady"),
    }
}

fn session_line(device: &mut Proc) -> String {
    device
        .seen
        .iter()
        .find(|l| l.starts_with("SESSION "))
        .cloned()
        .unwrap_or_default()
}

/// 解析全部 `BACKOFF attempt=<n> scheduled_ms=<s> measured_ms=<m>` 行为
/// (attempt, scheduled, measured) 三元组。
fn backoffs(device: &Proc) -> Vec<(u64, u64, u64)> {
    device
        .seen
        .iter()
        .filter(|l| l.starts_with("BACKOFF "))
        .filter_map(|l| {
            let kv = kv_fields(l);
            Some((
                kv.get("attempt")?.parse().ok()?,
                kv.get("scheduled_ms")?.parse().ok()?,
                kv.get("measured_ms")?.parse().ok()?,
            ))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// A. RecoveryController：异常关闭（transport_lost 的每个进入点）
// ---------------------------------------------------------------------------

#[test]
fn s06_transport_lost_from_every_live_state_keeps_lease_and_drops_unconfirmed() {
    for target in [
        SessionState::TransportLost,
        SessionState::Recovering,
        SessionState::Authorized,
        SessionState::Connecting,
        SessionState::TransportReady,
        SessionState::FirstFrame,
    ] {
        let mut c = RecoveryController::new([7u8; 16], 1, 30_000);
        assert!(c.queue_unconfirmed());
        assert!(c.queue_unconfirmed());
        drive_to_state(&mut c, target);
        assert_eq!(c.state(), target, "setup did not reach {target:?}");
        // 走到目标状态之前的那次 transport_lost 已丢掉 2 条未确认操作。
        assert_eq!(c.dropped_unconfirmed_total(), 2);
        assert_eq!(c.pending_unconfirmed(), 0);
        let lease_before = c.lease_deadline_mono_ms();
        assert_eq!(lease_before, Some(30_000));
        // 从该状态再断一次：租约不动、不丢重复计数、不 panic。
        c.transport_lost(5_000);
        assert_eq!(
            c.state(),
            SessionState::TransportLost,
            "transport_lost from {target:?} must land in TransportLost"
        );
        assert_eq!(
            c.lease_deadline_mono_ms(),
            lease_before,
            "transport loss from {target:?} must not move the lease"
        );
        assert_eq!(c.dropped_unconfirmed_total(), 2, "nothing new to drop");
        assert_eq!(c.pending_unconfirmed(), 0);
        assert_eq!(c.attempts(), 0, "a new interruption resets attempts");
        // 还能从这里重新开始恢复：断线不是死路。
        assert!(c.start_recovery().is_ok());
    }
}

#[test]
fn s06_second_transport_lost_mid_recovery_resets_attempts() {
    let mut c = live_controller();
    c.queue_unconfirmed();
    lose_and_start(&mut c);
    // 一次瞬时失败：attempts=1，下次退避 2 s。
    assert_eq!(
        c.reauth_transient_failure(),
        RecoveryAction::RetryAfterMs(1_000)
    );
    assert_eq!(c.attempts(), 1);
    assert_eq!(c.next_backoff_ms(), Some(2_000));
    // 恢复中途又断一次：这是新的一次中断，不是旧中断的延续——
    // 尝试计数清零，退避从 1 s 重新开始，租约仍不动。
    c.transport_lost(1_500);
    assert_eq!(c.state(), SessionState::TransportLost);
    assert_eq!(c.attempts(), 0);
    assert_eq!(c.next_backoff_ms(), Some(1_000));
    assert_eq!(c.lease_deadline_mono_ms(), Some(30_000));
    // 新中断的恢复照常走完。
    recover_fully(&mut c, 1_500, 30_000);
    assert_eq!(c.generation(), 2);
}

// ---------------------------------------------------------------------------
// B. RecoveryController：Closed 是终态（三种关闭原因逐一验证）
// ---------------------------------------------------------------------------

fn close_by_attempts_exhausted() -> RecoveryController {
    let mut c = live_controller();
    lose_and_start(&mut c);
    assert_eq!(
        c.reauth_transient_failure(),
        RecoveryAction::RetryAfterMs(1_000)
    );
    c.start_recovery().unwrap();
    assert_eq!(
        c.reauth_transient_failure(),
        RecoveryAction::RetryAfterMs(2_000)
    );
    c.start_recovery().unwrap();
    assert_eq!(
        c.reauth_transient_failure(),
        RecoveryAction::Closed(RecoveryCloseReason::AttemptsExhausted)
    );
    c
}

fn close_by_permanent_rejection() -> RecoveryController {
    let mut c = live_controller();
    lose_and_start(&mut c);
    assert_eq!(
        c.reauth_permanent_rejection(RevocationReason::AdminRevoked),
        RecoveryAction::Closed(RecoveryCloseReason::PermanentRejection(
            RevocationReason::AdminRevoked
        ))
    );
    c
}

fn close_by_lease_expiry() -> RecoveryController {
    let mut c = live_controller();
    lose_and_start(&mut c);
    assert_eq!(
        c.check_lease(30_000),
        RecoveryAction::Closed(RecoveryCloseReason::LeaseExpiredDuringRecovery)
    );
    c
}

#[test]
fn s06_closed_is_terminal_for_every_close_reason() {
    for (name, mut c, reason) in [
        (
            "AttemptsExhausted",
            close_by_attempts_exhausted(),
            RecoveryCloseReason::AttemptsExhausted,
        ),
        (
            "PermanentRejection",
            close_by_permanent_rejection(),
            RecoveryCloseReason::PermanentRejection(RevocationReason::AdminRevoked),
        ),
        (
            "LeaseExpiredDuringRecovery",
            close_by_lease_expiry(),
            RecoveryCloseReason::LeaseExpiredDuringRecovery,
        ),
    ] {
        assert_eq!(c.state(), SessionState::Closed, "{name}: must be Closed");
        assert_eq!(c.closed_reason(), Some(reason), "{name}: reason kept");
        let path_len = c.path().len();
        assert_eq!(*c.path().last().unwrap(), SessionState::Closed);
        // 关闭后一切恢复入口都拒绝，不复活、不改原因、不增长路径。
        assert!(c.start_recovery().is_err(), "{name}: no restart");
        assert!(c.reauth_success(0, 30_000).is_err(), "{name}: no reauth");
        assert!(!c.queue_unconfirmed(), "{name}: no new unconfirmed op");
        c.transport_lost(0);
        assert_eq!(c.state(), SessionState::Closed, "{name}: loss is a no-op");
        assert_eq!(c.path().len(), path_len, "{name}: path must not grow");
        assert_eq!(
            c.check_lease(u64::MAX),
            RecoveryAction::Closed(reason),
            "{name}: lease check keeps the original reason"
        );
        assert_eq!(c.closed_reason(), Some(reason), "{name}: reason unchanged");
        assert_eq!(c.path().len(), path_len, "{name}: path still frozen");
        // 注意：Closed 外调 reauth_transient_failure 返回 Closed 动作
        // 但不改状态、不改原因（调用方误用 API 的守卫分支，现状如实
        // 记录，不在本线改行为——见交卷报告观察项）。
        assert_eq!(
            c.reauth_transient_failure(),
            RecoveryAction::Closed(RecoveryCloseReason::AttemptsExhausted),
            "{name}: out-of-state transient failure reports Closed"
        );
        assert_eq!(c.state(), SessionState::Closed, "{name}: still Closed");
        assert_eq!(
            c.closed_reason(),
            Some(reason),
            "{name}: reason not overwritten"
        );
        assert_eq!(
            c.reauth_permanent_rejection(RevocationReason::AdminRevoked),
            RecoveryAction::Continue,
            "{name}: out-of-state permanent rejection is a no-op"
        );
        assert_eq!(c.state(), SessionState::Closed, "{name}: still Closed");
    }
}

// ---------------------------------------------------------------------------
// C. RecoveryController：租约到期（边界、刷新点、溢出）
// ---------------------------------------------------------------------------

#[test]
fn s06_lease_boundary_one_ms_before_deadline_is_still_live() {
    let mut c = live_controller();
    // 截止前 1 ms：每个阶段都还活着。
    assert_eq!(c.check_lease(29_999), RecoveryAction::Continue);
    c.transport_lost(0);
    assert_eq!(c.check_lease(29_999), RecoveryAction::Continue);
    c.start_recovery().unwrap();
    assert_eq!(c.check_lease(29_999), RecoveryAction::Continue);
    // 截止时刻：立即关闭，不再重试。
    assert_eq!(
        c.check_lease(30_000),
        RecoveryAction::Closed(RecoveryCloseReason::LeaseExpiredDuringRecovery)
    );
    assert_eq!(c.state(), SessionState::Closed);
    // 截止前 1 ms 恢复成功：新租约从恢复时刻起算。
    let mut d = live_controller();
    d.transport_lost(0);
    d.start_recovery().unwrap();
    d.reauth_success(29_999, 30_000).unwrap();
    assert_eq!(d.lease_deadline_mono_ms(), Some(59_999));
    assert_eq!(d.check_lease(59_998), RecoveryAction::Continue);
    assert_eq!(
        d.check_lease(59_999),
        RecoveryAction::Closed(RecoveryCloseReason::LeaseExpiredDuringRecovery)
    );
}

#[test]
fn s06_reauth_success_refreshes_lease_from_now_not_old_deadline() {
    let mut c = live_controller();
    c.transport_lost(5_000);
    c.start_recovery().unwrap();
    // 旧租约截止 30_000，t=5_000 时恢复：新截止是 5_000+30_000，
    // 不是旧截止 +30_000（租约不得因断线或恢复而延长）。
    c.reauth_success(5_000, 30_000).unwrap();
    assert_eq!(c.lease_deadline_mono_ms(), Some(35_000));
    assert_eq!(c.check_lease(34_999), RecoveryAction::Continue);
    assert_eq!(
        c.check_lease(35_000),
        RecoveryAction::Closed(RecoveryCloseReason::LeaseExpiredDuringRecovery)
    );
}

#[test]
fn s06_reauth_success_near_u64_max_saturates_without_overflow() {
    let mut c = RecoveryController::new([3u8; 16], 1, u64::MAX - 5_000);
    c.transport_lost(0);
    c.start_recovery().unwrap();
    // now 已近 u64::MAX：saturating_add 必须封顶，不 panic、不回绕。
    c.reauth_success(u64::MAX - 1_000, 30_000).unwrap();
    assert_eq!(c.lease_deadline_mono_ms(), Some(u64::MAX));
    assert_eq!(c.check_lease(u64::MAX - 1), RecoveryAction::Continue);
    assert_eq!(
        c.check_lease(u64::MAX),
        RecoveryAction::Closed(RecoveryCloseReason::LeaseExpiredDuringRecovery)
    );
}

// ---------------------------------------------------------------------------
// D. RecoveryController：多次中断（代次单调、退避复位、永不重放）
// ---------------------------------------------------------------------------

#[test]
fn s06_two_interruptions_bump_generation_twice_and_restart_backoff() {
    let mut c = RecoveryController::new([9u8; 16], 1, 30_000);
    assert_eq!(c.session_id(), [9u8; 16]);
    // 第一次中断 → 恢复：generation 2，退避已清零。
    c.transport_lost(0);
    recover_fully(&mut c, 1_000, 30_000);
    assert_eq!(c.generation(), 2);
    assert_eq!(c.attempts(), 0);
    assert_eq!(c.next_backoff_ms(), Some(1_000));
    assert_eq!(c.lease_deadline_mono_ms(), Some(31_000));
    // 第二次中断：先一次瞬时失败，退避必须从 1 s 重新开始，
    // 不能接着上一次的 2 s／4 s 往下走。
    c.queue_unconfirmed();
    c.transport_lost(2_000);
    assert_eq!(c.attempts(), 0);
    c.start_recovery().unwrap();
    assert_eq!(
        c.reauth_transient_failure(),
        RecoveryAction::RetryAfterMs(1_000),
        "backoff restarts at 1 s for a new interruption"
    );
    recover_fully(&mut c, 3_000, 30_000);
    assert_eq!(c.generation(), 3, "generation bumps once per interruption");
    assert_eq!(c.session_id(), [9u8; 16], "session id never changes");
    assert_eq!(c.lease_deadline_mono_ms(), Some(33_000));
}

#[test]
fn s06_unconfirmed_ops_never_replayed_across_two_interruptions() {
    let mut c = live_controller();
    assert!(c.queue_unconfirmed());
    assert!(c.queue_unconfirmed());
    assert!(c.queue_unconfirmed());
    c.transport_lost(0);
    assert_eq!(c.dropped_unconfirmed_total(), 3);
    assert_eq!(c.pending_unconfirmed(), 0);
    assert!(c.unconfirmed_replay_list().is_empty());
    recover_fully(&mut c, 0, 30_000);
    assert!(c.queue_unconfirmed());
    assert!(c.queue_unconfirmed());
    c.transport_lost(0);
    assert_eq!(
        c.dropped_unconfirmed_total(),
        5,
        "drops accumulate, never replay"
    );
    assert_eq!(c.pending_unconfirmed(), 0);
    assert!(c.unconfirmed_replay_list().is_empty());
    recover_fully(&mut c, 0, 30_000);
    assert!(c.unconfirmed_replay_list().is_empty());
    assert_eq!(c.dropped_unconfirmed_total(), 5);
}

// ---------------------------------------------------------------------------
// E. RecoveryController：错态调用（失败但不污染状态）
// ---------------------------------------------------------------------------

#[test]
fn s06_wrong_state_calls_fail_without_mutation() {
    let mut c = live_controller();
    // InputReady 下的恢复入口全部是错态：返回 Err，状态纹丝不动。
    assert!(c.reauth_success(0, 30_000).is_err());
    assert!(c.start_recovery().is_err());
    assert!(c.connect().is_err());
    assert!(c.transport_ready().is_err());
    assert!(c.first_frame().is_err());
    assert!(c.input_ready().is_err());
    assert_eq!(c.state(), SessionState::InputReady);
    assert_eq!(c.generation(), 1);
    assert_eq!(c.attempts(), 0);
    assert_eq!(c.lease_deadline_mono_ms(), Some(30_000));
    // 以下两条是现状守卫分支的如实记录（不在本线改行为）：
    // 错态调 reauth_transient_failure 返回 Closed 动作，但什么都没关；
    // 错态调 reauth_permanent_rejection 返回 Continue，什么都没关。
    assert_eq!(
        c.reauth_transient_failure(),
        RecoveryAction::Closed(RecoveryCloseReason::AttemptsExhausted)
    );
    assert_eq!(c.state(), SessionState::InputReady);
    assert_eq!(c.closed_reason(), None);
    assert_eq!(
        c.reauth_permanent_rejection(RevocationReason::AdminRevoked),
        RecoveryAction::Continue
    );
    assert_eq!(c.state(), SessionState::InputReady);
    // TransportLost 下 reauth_success／connect 同样是错态。
    c.transport_lost(0);
    assert!(c.reauth_success(0, 30_000).is_err());
    assert!(c.connect().is_err());
    assert_eq!(c.state(), SessionState::TransportLost);
}

#[test]
fn s06_fresh_restart_controller_has_no_lease_and_never_expires() {
    let old = [0xabu8; 16];
    let (mut fresh, evidence) = RecoveryController::fresh_after_process_restart(old, 3).unwrap();
    assert_eq!(evidence.generation, 1);
    assert_eq!(evidence.nonces_retained, 3);
    assert_eq!(fresh.state(), SessionState::Created);
    assert_eq!(fresh.lease_deadline_mono_ms(), None);
    // 无租约的控制器永不过期：即使时钟走到 u64::MAX 也不关闭。
    assert_eq!(fresh.check_lease(u64::MAX), RecoveryAction::Continue);
    assert_eq!(fresh.state(), SessionState::Created);
    // Created 下不能排未确认操作；断一次仍进 TransportLost，租约仍无。
    assert!(!fresh.queue_unconfirmed());
    fresh.transport_lost(0);
    assert_eq!(fresh.state(), SessionState::TransportLost);
    assert_eq!(fresh.lease_deadline_mono_ms(), None);
}

// ---------------------------------------------------------------------------
// F. WeaknetHarness：故障注入 × 恢复（模型层组合）
// ---------------------------------------------------------------------------

#[test]
fn s06_weaknet_delayed_frames_crossing_generation_bump_are_rejected() {
    // 5 s 延迟：两条 gen-1 输入还在路上时就断线、恢复到 gen-2；
    // 迟到的旧代帧到达时必须被拒，绝不能执行。
    let config = WeaknetConfig::new(0, 5_000, 0, 0, 0).unwrap().with_seed(11);
    let mut harness = WeaknetHarness::new(config, "lo");
    assert!(harness.session.press_logical_key());
    assert!(harness.session.queue_unconfirmed_input());
    assert_eq!(harness.lease_deadline(), Some(30_000));
    assert_eq!(harness.send_input(), 1);
    assert_eq!(harness.send_input(), 2);
    assert_eq!(harness.channel.pending(), 2);
    harness.trigger_transport_lost();
    assert_eq!(harness.state(), SessionState::TransportLost);
    assert_eq!(harness.lease_deadline(), Some(30_000));
    harness.recover_to_input_ready();
    assert_eq!(harness.generation(), 2);
    assert_eq!(harness.state(), SessionState::InputReady);
    assert_eq!(harness.lease_deadline(), Some(harness.now_ms + 30_000));
    // 旧代帧现在才到：两条都被拒，无一条执行。
    harness.advance(5_000);
    harness.deliver_due();
    assert!(harness.executed.is_empty(), "stale frames must not execute");
    assert_eq!(harness.rejected.len(), 2);
    assert!(
        harness
            .rejected
            .iter()
            .all(|(_, code)| *code == "RECOVERY_DENIED"),
        "rejected: {:?}",
        harness.rejected
    );
    // 新代次从序号 1 正常工作。
    let _ = drive_to_completion(&mut harness, 2, 5_100, 5);
    assert_eq!(harness.executed, vec![1, 2]);
}

#[test]
fn s06_weaknet_three_successive_interruptions_stay_safe() {
    let mut harness = WeaknetHarness::new(WeaknetConfig::default(), "lo");
    for cycle in 1..=3u64 {
        let executed_before = harness.executed.len();
        let rounds = drive_to_completion(&mut harness, 2, 10, 5);
        assert_eq!(rounds, 0, "cycle {cycle}: clean channel needs no resend");
        assert_eq!(&harness.executed[executed_before..], &[1, 2]);
        assert!(harness.session.press_logical_key());
        assert!(harness.session.queue_unconfirmed_input());
        let lease_before = harness.lease_deadline();
        harness.trigger_transport_lost();
        assert_eq!(harness.state(), SessionState::TransportLost);
        assert!(!harness.session.logical_keys_held());
        assert_eq!(harness.session.dropped_unconfirmed_total(), cycle);
        assert_eq!(harness.lease_deadline(), lease_before);
        // 每轮一次瞬时失败：尝试计数每轮都从 1 开始，退避 2 s。
        harness.recovery_transient_failure();
        assert_eq!(harness.session.recovery_attempts(), 1);
        assert_eq!(harness.session.next_recovery_delay_ms(), Some(2_000));
        harness.recover_to_input_ready();
        assert_eq!(harness.generation(), cycle + 1);
        assert_eq!(harness.state(), SessionState::InputReady);
        assert_eq!(harness.session.recovery_attempts(), 0);
        assert_eq!(harness.session.next_recovery_delay_ms(), Some(1_000));
        assert_eq!(harness.lease_deadline(), Some(harness.now_ms + 30_000));
    }
    assert_eq!(harness.generation(), 4);
    assert_eq!(harness.executed.len(), 6);
    assert!(harness.rejected.is_empty());
}

#[test]
fn s06_weaknet_total_loss_executes_nothing_then_clean_path_recovers() {
    let config = WeaknetConfig::new(100, 0, 0, 0, 0).unwrap().with_seed(42);
    let mut harness = WeaknetHarness::new(config, "lo");
    for _ in 0..10 {
        harness.send_input();
    }
    harness.deliver_due();
    assert!(harness.executed.is_empty(), "100% loss executes nothing");
    assert_eq!(harness.channel.stats().dropped_loss, 10);
    assert!(harness.rejected.is_empty());
    // 全丢下重传也一样：10 条重发全部再丢，无一条执行。
    assert_eq!(harness.resend_missing(10), 10);
    harness.deliver_due();
    assert!(harness.executed.is_empty());
    assert_eq!(harness.channel.stats().dropped_loss, 20);
    assert!(harness.session.press_logical_key());
    assert!(harness.session.queue_unconfirmed_input());
    let lease_before = harness.lease_deadline();
    harness.trigger_transport_lost();
    assert_eq!(harness.state(), SessionState::TransportLost);
    assert_eq!(harness.lease_deadline(), lease_before);
    harness.recover_to_input_ready();
    assert_eq!(harness.generation(), 2);
    // 这条路还是全丢：新输入同样不执行。
    for _ in 0..3 {
        harness.send_input();
    }
    harness.deliver_due();
    assert!(harness.executed.is_empty());
    // 换一条干净路：旧路无滞留帧，恢复后代次再 +1，新路从序号 1 执行。
    let old_path = harness.switch_interface(WeaknetConfig::default(), "lo:1");
    assert!(
        old_path.is_empty(),
        "total-loss frames never queued on the old path"
    );
    assert_eq!(harness.state(), SessionState::TransportLost);
    harness.recover_to_input_ready();
    assert_eq!(harness.generation(), 3);
    assert_eq!(harness.state(), SessionState::InputReady);
    let _ = drive_to_completion(&mut harness, 3, 10, 5);
    assert_eq!(harness.executed, vec![1, 2, 3]);
    assert!(harness.rejected.is_empty());
}

// ---------------------------------------------------------------------------
// G. 回环双进程：断 socket（DROP）＋杀进程（SIGKILL）故障注入
// ---------------------------------------------------------------------------

#[test]
fn s06_t5_coordinator_killed_mid_session_device_closes_after_three_attempts() {
    let (mut coord, port) = spawn_coord(&["--lease-ms", "30000"]);
    let mut device = spawn_recovery(port, "dev-rec-t5", 30_000);
    // 把协调器进程整个杀掉（SIGKILL）：设备侧 socket 死亡，
    // 三次重连都被拒绝（连接失败算瞬时失败），1 s／2 s／4 s
    // 退避后关闭，不复活、不把旧输入重放。
    coord.kill();
    let closed = device
        .wait_contains("CLOSED AttemptsExhausted", Duration::from_secs(30))
        .expect("device did not close after coordinator was killed");
    println!("T5 closed: {closed}");
    assert!(
        !device.seen.iter().any(|l| l.contains("RECOVERED")),
        "device must not recover with the coordinator dead: {:?}",
        device.seen
    );
    let failed = device
        .seen
        .iter()
        .filter(|l| l.starts_with("CONNECT_FAILED"))
        .count();
    assert_eq!(
        failed, 3,
        "expected three failed connects: {:?}",
        device.seen
    );
    let measured = backoffs(&device);
    assert_eq!(
        measured.len(),
        3,
        "expected three backoff sleeps: {measured:?}"
    );
    for (attempt, scheduled, _) in &measured {
        let expected = [1_000u64, 2_000, 4_000][(*attempt - 1) as usize];
        assert_eq!(*scheduled, expected, "attempt {attempt} scheduled wrong");
    }
    device.reap();
    coord.reap();
}

#[test]
fn s06_t6_device_killed_mid_recovery_restart_gets_fresh_session_old_cred_refused() {
    let (mut coord, port) = spawn_coord(&["--lease-ms", "30000"]);
    let mut first = spawn_recovery(port, "dev-rec-t6", 30_000);
    let first_session = session_line(&mut first);
    assert!(first_session.starts_with("SESSION "));
    // 只安排一次瞬时失败：设备烧掉这一次失败、打印
    // REAUTH_TRANSIENT attempt=1 后，在第 2 次尝试的 2 s 睡眠里被杀。
    // 等 REAUTH_TRANSIENT 行再杀：计数器已被消耗，重启后的新设备
    // 初始握手不会再被瞬时失败挡住，时序上无竞态。
    let replies = admin(port, &["FAIL_TRANSIENT dev-rec-t6 1", "DROP dev-rec-t6"]);
    assert_eq!(replies, vec!["OK", "OK DROPPED"]);
    let _ = first
        .wait_contains("REAUTH_TRANSIENT attempt=1", Duration::from_secs(30))
        .expect("device did not hit the transient failure");
    first.kill();
    let _ = first.drain(Duration::from_millis(500));
    assert!(
        !first.seen.iter().any(|l| l.contains("RECOVERED")),
        "killed device must not have recovered: {:?}",
        first.seen
    );
    // 重启：同一设备 id，全新 session id，回到 InputReady。
    let mut second = spawn_recovery(port, "dev-rec-t6", 30_000);
    let second_session = session_line(&mut second);
    assert_ne!(
        first_session, second_session,
        "restart reused the old session id"
    );
    // 上一世的一次性凭据现在重放必须被拒。
    let first_hex = first_session
        .strip_prefix("SESSION ")
        .expect("SESSION line malformed");
    let first_cred = format!("cred-dev-rec-t6-{first_hex}");
    use std::io::{BufRead, BufReader, Write};
    let stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("raw connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    writer.write_all(b"HELLO dev-rec-t6\n").unwrap();
    writer.flush().unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.trim().starts_with("WELCOME"));
    writer
        .write_all(format!("HANDSHAKE dev-rec-t6 {first_cred}\n").as_bytes())
        .unwrap();
    writer.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "HANDSHAKE_DENIED ALREADY_USED");
    second.kill();
    coord.reap();
}

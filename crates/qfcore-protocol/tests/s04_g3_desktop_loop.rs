//! Sprint 04 L2 (G3): Windows 桌面最小闭环模型测试。
//!
//! 内存态模型测试，不是真机证据：
//! * 驱动的是真实 [`Session`] 状态机（授权→建连→首帧→输入→关闭）
//!   与 [`ClosedLoopTracker`]／[`DesktopPipeline`] 模型；
//! * 没有 DXGI 采集、没有 H.264 编码、没有真实网络、没有真实输入
//!   注入；真机验收状态为 BLOCKED，见
//!   `docs/G3-WINDOWS-DESKTOP-CLOSED-LOOP-v1.md` §7。
//!
//! 覆盖（设计文档 §4、§5）：
//! * 一次完整闭环（建连＋首帧＋输入往返＋干净关闭）；
//! * 首帧超时边界（15 秒整点超时、15 秒前 1 毫秒仍可建连）；
//! * 租约到期阻断输入并关闭会话；续期延长租约后输入仍可接受；
//! * 撤销中建连关闭会话；断线后输入被拒、重鉴别代次 +1、旧代次
//!   输入被拒；仅 `view.desktop` 的凭据拒绝指针输入；
//! * 连续 10 次建连记分（一次失败清零、分类计数独立）。

use qfcore_protocol::desktop_loop::{
    first_frame_deadline_ms, first_frame_timed_out, input_allowed, ClosedLoopTracker,
    DesktopPipeline, LoopFailureKind,
};
use qfcore_protocol::{
    Action, AuthorizationSnapshot, Capability, InputRejection, Session, SessionEvent, SessionState,
    TimeoutKind, FIRST_FRAME_TIMEOUT_MS, LEASE_MAX_MS,
};

fn full_caps() -> Vec<Capability> {
    vec![
        Capability::ViewDesktop,
        Capability::InputPointer,
        Capability::InputKeyboard,
    ]
}

fn attach_full(session: &mut Session) {
    let snapshot = AuthorizationSnapshot::synthetic(
        "acct-g3",
        "dev-g3",
        session.session_id(),
        session.generation(),
        &full_caps(),
        [0u8; 16],
        0,
        120_000,
    )
    .unwrap();
    session.attach_authorization(snapshot);
}

/// 驱动会话到 `InputReady`（授权→建连→传输就绪→首帧→输入就绪），
/// 并在首帧位置接受 `frame_seq 0`。
fn drive_to_input_ready(session: &mut Session) {
    attach_full(session);
    for event in [
        SessionEvent::AuthorizationApproved,
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
    ] {
        assert!(session.apply(event).is_ok(), "{event:?}");
    }
    assert_eq!(session.state(), SessionState::TransportReady);
    assert!(session.accept_frame(None, 0, 100, 100, None).is_ok());
    assert!(session.apply(SessionEvent::FrameDecoded).is_ok());
    assert!(session.apply(SessionEvent::InputChannelReady).is_ok());
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn s04_g3_full_loop_single_attempt_succeeds() {
    let mut tracker = ClosedLoopTracker::new();
    let mut pipeline = DesktopPipeline::new();
    let mut session = Session::new();

    // 采集→编码产出首帧（frame_seq 0）。
    pipeline.capture(true).unwrap();
    assert_eq!(pipeline.encode(true), Ok(0));
    drive_to_input_ready(&mut session);

    // 输入往返：指针输入 input_seq 1 被接受。
    assert!(session
        .accept_input(Action::InputPointer, session.generation(), 1, 1)
        .is_ok());
    // 输入联动判定与真实会话一致。
    assert!(input_allowed(
        session.state(),
        1_000,
        session.lease_deadline(),
        true
    ));

    // 干净关闭。
    assert!(session.apply(SessionEvent::ClosedByUser).is_ok());
    assert_eq!(session.state(), SessionState::Closed);
    tracker.record_success();
    assert_eq!(tracker.consecutive_successes(), 1);
    assert!(!tracker.is_complete());
}

#[test]
fn s04_g3_first_frame_timeout_closes_initial_attempt() {
    let mut tracker = ClosedLoopTracker::new();
    let mut session = Session::new();
    attach_full(&mut session);
    for event in [
        SessionEvent::AuthorizationApproved,
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
    ] {
        assert!(session.apply(event).is_ok());
    }
    // 模型层面的截止点与状态机一致：进入 TransportReady 起 15 秒。
    let deadline = first_frame_deadline_ms(0);
    assert_eq!(deadline, FIRST_FRAME_TIMEOUT_MS);
    session.advance_clock(FIRST_FRAME_TIMEOUT_MS);
    assert!(first_frame_timed_out(FIRST_FRAME_TIMEOUT_MS, deadline));
    let fired = session.check_timeouts();
    assert_eq!(fired, vec![TimeoutKind::FirstFrame]);
    assert_eq!(session.state(), SessionState::Closed);
    tracker.record_failure(LoopFailureKind::FirstFrameTimeout);
    assert_eq!(
        tracker.failures_of_kind(LoopFailureKind::FirstFrameTimeout),
        1
    );
    assert_eq!(tracker.consecutive_successes(), 0);
}

#[test]
fn s04_g3_first_frame_one_ms_before_deadline_survives() {
    let mut session = Session::new();
    attach_full(&mut session);
    for event in [
        SessionEvent::AuthorizationApproved,
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
    ] {
        assert!(session.apply(event).is_ok());
    }
    session.advance_clock(FIRST_FRAME_TIMEOUT_MS - 1);
    assert!(session.check_timeouts().is_empty());
    assert_eq!(session.state(), SessionState::TransportReady);
    assert!(session.apply(SessionEvent::FrameDecoded).is_ok());
    assert_eq!(session.state(), SessionState::FirstFrame);
}

#[test]
fn s04_g3_lease_expiry_blocks_input_and_closes() {
    let mut tracker = ClosedLoopTracker::new();
    let mut session = Session::new();
    drive_to_input_ready(&mut session);
    // 租约签发于 now=0，到期点 30 秒；达到边界即过期。
    assert_eq!(session.lease_deadline(), Some(LEASE_MAX_MS));
    session.advance_clock(LEASE_MAX_MS);
    assert!(!input_allowed(
        session.state(),
        LEASE_MAX_MS,
        session.lease_deadline(),
        true
    ));
    let err = session
        .accept_input(Action::InputPointer, session.generation(), 9, 1)
        .unwrap_err();
    assert_eq!(err, InputRejection::LeaseExpired);
    assert_eq!(session.state(), SessionState::Closed);
    tracker.record_failure(LoopFailureKind::Lease);
    assert_eq!(tracker.failures_of_kind(LoopFailureKind::Lease), 1);
}

#[test]
fn s04_g3_lease_renewal_keeps_input_allowed() {
    let mut session = Session::new();
    drive_to_input_ready(&mut session);
    session.advance_clock(25_000);
    assert!(session.apply(SessionEvent::AuthorizationRenewed).is_ok());
    // 续期后到期点为 25_000 + 30_000 = 55_000；原 30 秒点已过，
    // 输入仍可接受。
    assert_eq!(session.lease_deadline(), Some(55_000));
    session.advance_clock(25_000);
    assert!(session
        .accept_input(Action::InputPointer, session.generation(), 7, 1)
        .is_ok());
}

#[test]
fn s04_g3_revocation_mid_connect_closes_session() {
    let mut tracker = ClosedLoopTracker::new();
    let mut session = Session::new();
    attach_full(&mut session);
    assert!(session.apply(SessionEvent::AuthorizationApproved).is_ok());
    assert!(session.apply(SessionEvent::ConnectRequested).is_ok());
    assert_eq!(session.state(), SessionState::Connecting);
    // 撤销中建连：服务端撤权到达，建连立即终止。
    assert!(session.apply(SessionEvent::AuthorizationRevoked).is_ok());
    assert_eq!(session.state(), SessionState::Closed);
    assert!(session.apply(SessionEvent::TransportEstablished).is_err());
    tracker.record_failure(LoopFailureKind::Revocation);
    assert_eq!(tracker.failures_of_kind(LoopFailureKind::Revocation), 1);
}

#[test]
fn s04_g3_transport_loss_rejects_input_reauth_bumps_generation() {
    let mut session = Session::new();
    drive_to_input_ready(&mut session);
    assert!(session
        .accept_input(Action::InputPointer, session.generation(), 1, 1)
        .is_ok());

    // 断线：旧通道输入立即被拒。
    assert!(session.apply(SessionEvent::TransportLostDetected).is_ok());
    assert_eq!(session.state(), SessionState::TransportLost);
    let err = session
        .accept_input(Action::InputPointer, session.generation(), 2, 2)
        .unwrap_err();
    assert_eq!(err, InputRejection::NotInputReady);

    // 重鉴别：代次 +1，回到 Authorized；须重走建连流程。
    assert!(session.apply(SessionEvent::ReauthenticationStarted).is_ok());
    assert!(session
        .apply(SessionEvent::ReauthenticationSucceeded)
        .is_ok());
    assert_eq!(session.state(), SessionState::Authorized);
    assert_eq!(session.generation(), 2);
    for event in [
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
    ] {
        assert!(session.apply(event).is_ok());
    }
    assert!(session.accept_frame(None, 0, 100, 100, None).is_ok());
    assert!(session.apply(SessionEvent::FrameDecoded).is_ok());
    assert!(session.apply(SessionEvent::InputChannelReady).is_ok());
    assert_eq!(session.state(), SessionState::InputReady);

    // 新代次须附新快照；旧代次输入被拒，新代次输入被接受。
    attach_full(&mut session);
    let err = session
        .accept_input(Action::InputPointer, 1, 3, 1)
        .unwrap_err();
    assert_eq!(err, InputRejection::GenerationMismatch);
    assert!(session.accept_input(Action::InputPointer, 2, 3, 1).is_ok());
}

#[test]
fn s04_g3_view_only_snapshot_denies_pointer_input() {
    let mut tracker = ClosedLoopTracker::new();
    let mut session = Session::new();
    let snapshot = AuthorizationSnapshot::synthetic(
        "acct-g3",
        "dev-g3",
        session.session_id(),
        session.generation(),
        &[Capability::ViewDesktop],
        [0u8; 16],
        0,
        120_000,
    )
    .unwrap();
    session.attach_authorization(snapshot);
    for event in [
        SessionEvent::AuthorizationApproved,
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
        SessionEvent::FrameDecoded,
        SessionEvent::InputChannelReady,
    ] {
        assert!(session.apply(event).is_ok());
    }
    // 画面可看（首帧接受），指针输入被策略拒绝，会话不受影响。
    assert!(session.accept_frame(None, 0, 100, 100, None).is_ok());
    let err = session
        .accept_input(Action::InputPointer, session.generation(), 5, 1)
        .unwrap_err();
    assert_eq!(err, InputRejection::PolicyDenied);
    assert_eq!(session.state(), SessionState::InputReady);
    tracker.record_failure(LoopFailureKind::Input);
    assert_eq!(tracker.failures_of_kind(LoopFailureKind::Input), 1);
}

#[test]
fn s04_g3_capture_failure_and_encode_failure_are_distinct() {
    let mut tracker = ClosedLoopTracker::new();
    let mut pipeline = DesktopPipeline::new();
    assert_eq!(pipeline.capture(false), Err(LoopFailureKind::Capture));
    tracker.record_failure(LoopFailureKind::Capture);
    assert_eq!(pipeline.frames_produced(), 0);
    assert!(!pipeline.first_frame_seen());

    pipeline.capture(true).unwrap();
    assert_eq!(pipeline.encode(false), Err(LoopFailureKind::Encode));
    tracker.record_failure(LoopFailureKind::Encode);
    assert_eq!(pipeline.frames_produced(), 0);
    assert_eq!(tracker.failures_of_kind(LoopFailureKind::Capture), 1);
    assert_eq!(tracker.failures_of_kind(LoopFailureKind::Encode), 1);
    assert_eq!(tracker.total_attempts(), 2);
}

#[test]
fn s04_g3_ten_consecutive_model_attempts_complete() {
    let mut tracker = ClosedLoopTracker::new();
    for attempt in 1..=10u32 {
        let mut pipeline = DesktopPipeline::new();
        pipeline.capture(true).unwrap();
        assert_eq!(pipeline.encode(true), Ok(0));
        let record = tracker.record_success();
        assert_eq!(record.attempt_no, attempt);
        assert!(record.succeeded());
    }
    assert!(tracker.is_complete());
    assert_eq!(tracker.consecutive_successes(), 10);
    assert_eq!(tracker.total_attempts(), 10);
}

#[test]
fn s04_g3_failure_after_nine_resets_and_requires_ten_more() {
    let mut tracker = ClosedLoopTracker::new();
    for _ in 0..9 {
        tracker.record_success();
    }
    tracker.record_failure(LoopFailureKind::Network);
    assert_eq!(tracker.consecutive_successes(), 0);
    assert!(!tracker.is_complete());
    for _ in 0..9 {
        tracker.record_success();
        assert!(!tracker.is_complete());
    }
    tracker.record_success();
    assert!(tracker.is_complete());
    assert_eq!(tracker.total_attempts(), 20);
}

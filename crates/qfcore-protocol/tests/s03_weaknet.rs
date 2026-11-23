//! Sprint 03 E8: weak-network scenario matrix.
//!
//! Runs on the Sprint 02 loopback-TCP experimental channel: the
//! [`WeaknetHarness`] drives the real [`Session`] state machine
//! through the application-layer [`FaultChannel`]. There is no QUIC
//! adapter in this tree yet, so nothing here is a QUIC result —
//! QUIC behaviour must be re-validated once the L4 adapter lands.
//!
//! Every scenario records its network parameters, timing, log and
//! result in the harness evidence log; the assertions below are the
//! E8 safety assertions (no stale execution, no duplicate execution,
//! input disabled on loss, lease never extended by degradation,
//! re-auth on recovery, at most 3 attempts with 1 s / 2 s / 4 s
//! backoff, permanent rejection never retried, `Closed` never
//! revives, logical keys released on loss). Liveness under bad
//! networks (smooth video) is explicitly NOT asserted here.

use qfcore_protocol::recovery::{RecoveryAction, RecoveryCloseReason, RecoveryController};
use qfcore_protocol::revocation::RevocationReason;
use qfcore_protocol::weaknet::{
    encode_input, ChannelKind, FaultChannel, WeaknetConfig, WeaknetHarness,
};
use qfcore_protocol::{SessionEvent, SessionState};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Driver: send N inputs, retransmit gaps until all execute (reliable
// ordered channel behaviour) or the round budget runs out.
// ---------------------------------------------------------------------------

/// Send `new_inputs` inputs, then loop `advance(step_ms) → deliver →
/// resend-missing` until all of them execute, the session leaves
/// `InputReady`, or `max_rounds` is spent. Returns rounds used.
/// `new_inputs` counts only the inputs sent by this call (the
/// harness may already hold executed inputs from an earlier
/// generation).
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

/// Executed sequences must be exactly `1..=total`, once each, in
/// order — no gap, no duplicate, no out-of-order execution.
fn assert_executed_exactly_once(harness: &WeaknetHarness, total: u64) {
    let expected: Vec<u64> = (1..=total).collect();
    assert_eq!(
        harness.executed, expected,
        "executed inputs must be exactly 1..={total} once each, in order"
    );
}

/// Loss runs must measure near the configured rate (wide band: the
/// seeded PRNG is deterministic, but the band keeps the test honest
/// about the tool instead of pinning one draw).
fn assert_loss_near(stats_loss: f64, configured: f64, band: f64) {
    assert!(
        (configured - band..=configured + band).contains(&stats_loss),
        "measured loss {stats_loss:.1}% must be within ±{band}pp of {configured}%"
    );
}

// ---------------------------------------------------------------------------
// W1 直连正常 / W2–W4 丢包 5% / 20% / 50%
// ---------------------------------------------------------------------------

#[test]
fn w1_direct_connection_all_inputs_execute_in_order() {
    let mut harness = WeaknetHarness::new(WeaknetConfig::default(), "lo");
    let rounds = drive_to_completion(&mut harness, 20, 10, 5);
    assert_eq!(rounds, 0, "clean channel needs no retransmission round");
    assert_executed_exactly_once(&harness, 20);
    assert!(harness.rejected.is_empty());
    assert_eq!(harness.channel.stats().dropped_loss, 0);
    assert_eq!(harness.state(), SessionState::InputReady);
    assert_eq!(harness.channel.stats().reordered_deliveries, 0);
}

#[test]
fn w2_loss_5_percent_retransmission_recovers_everything_once() {
    let config = WeaknetConfig::new(5, 0, 0, 0, 0).unwrap().with_seed(42);
    let mut harness = WeaknetHarness::new(config, "lo");
    let rounds = drive_to_completion(&mut harness, 60, 50, 60);
    assert_executed_exactly_once(&harness, 60);
    assert!(
        harness.rejected.is_empty(),
        "rejected: {:?}",
        harness.rejected
    );
    assert_eq!(harness.state(), SessionState::InputReady);
    let stats = harness.channel.stats();
    assert_loss_near(stats.measured_loss_percent(), 5.0, 5.0);
    assert!(
        stats.dropped_loss > 0,
        "5% loss over 60+ sends must drop at least one frame"
    );
    assert!(
        rounds >= 1,
        "loss must force at least one retransmission round"
    );
}

#[test]
fn w3_loss_20_percent_retransmission_recovers_everything_once() {
    let config = WeaknetConfig::new(20, 0, 0, 0, 0).unwrap().with_seed(42);
    let mut harness = WeaknetHarness::new(config, "lo");
    let rounds = drive_to_completion(&mut harness, 60, 50, 60);
    assert_executed_exactly_once(&harness, 60);
    assert!(
        harness.rejected.is_empty(),
        "rejected: {:?}",
        harness.rejected
    );
    assert_eq!(harness.state(), SessionState::InputReady);
    let stats = harness.channel.stats();
    assert_loss_near(stats.measured_loss_percent(), 20.0, 6.0);
    assert!(
        rounds >= 2,
        "20% loss must force several retransmission rounds"
    );
}

#[test]
fn w4_loss_50_percent_recovers_then_reauth_after_loss() {
    let config = WeaknetConfig::new(50, 0, 0, 0, 0).unwrap().with_seed(21);
    let mut harness = WeaknetHarness::new(config, "lo");
    let rounds = drive_to_completion(&mut harness, 40, 50, 60);
    assert_executed_exactly_once(&harness, 40);
    assert!(
        harness.rejected.is_empty(),
        "rejected: {:?}",
        harness.rejected
    );
    assert_eq!(harness.state(), SessionState::InputReady);
    let stats = harness.channel.stats();
    assert_loss_near(stats.measured_loss_percent(), 50.0, 8.0);
    assert!(
        rounds >= 3,
        "50% loss must force many retransmission rounds"
    );
    // Heavy loss degrades to a detected transport loss: input stops
    // at once, keys release, and only a fresh re-auth resumes input.
    assert!(harness.session.press_logical_key());
    assert!(harness.session.queue_unconfirmed_input());
    let lease_before = harness.lease_deadline();
    harness.trigger_transport_lost();
    assert_eq!(harness.state(), SessionState::TransportLost);
    assert!(!harness.session.logical_keys_held());
    assert_eq!(harness.session.dropped_unconfirmed_total(), 1);
    assert_eq!(harness.lease_deadline(), lease_before);
    harness.recover_to_input_ready();
    assert_eq!(harness.generation(), 2);
    assert_eq!(harness.state(), SessionState::InputReady);
    let _ = drive_to_completion(&mut harness, 3, 50, 60);
    assert_eq!(&harness.executed[40..], &[1, 2, 3]);
}

// ---------------------------------------------------------------------------
// W5–W6 延迟 100ms / 500ms + 抖动
// ---------------------------------------------------------------------------

#[test]
fn w5_delay_100ms_with_jitter_all_inputs_execute_in_order() {
    let config = WeaknetConfig::new(0, 100, 20, 0, 0).unwrap().with_seed(7);
    let mut harness = WeaknetHarness::new(config, "lo");
    let _ = drive_to_completion(&mut harness, 10, 200, 5);
    assert_executed_exactly_once(&harness, 10);
    assert!(harness.rejected.is_empty());
    assert_eq!(harness.state(), SessionState::InputReady);
    let stats = harness.channel.stats();
    assert!(
        (80.0..=120.0).contains(&stats.mean_delay_ms()),
        "mean delay must be 80–120 ms, got {:.1}",
        stats.mean_delay_ms()
    );
    assert!(
        stats.max_delay_ms <= 120,
        "max delay must be <= 120 ms, got {}",
        stats.max_delay_ms
    );
}

#[test]
fn w6_delay_500ms_with_jitter_all_inputs_execute_in_order() {
    let config = WeaknetConfig::new(0, 500, 50, 0, 0).unwrap().with_seed(7);
    let mut harness = WeaknetHarness::new(config, "lo");
    let _ = drive_to_completion(&mut harness, 10, 700, 5);
    assert_executed_exactly_once(&harness, 10);
    assert!(harness.rejected.is_empty());
    assert_eq!(harness.state(), SessionState::InputReady);
    let stats = harness.channel.stats();
    assert!(
        (450.0..=550.0).contains(&stats.mean_delay_ms()),
        "mean delay must be 450–550 ms, got {:.1}",
        stats.mean_delay_ms()
    );
    assert!(
        stats.max_delay_ms <= 550,
        "max delay must be <= 550 ms, got {}",
        stats.max_delay_ms
    );
}

// ---------------------------------------------------------------------------
// W7 乱序
// ---------------------------------------------------------------------------

#[test]
fn w7_reorder_arrives_out_of_order_but_executes_in_order() {
    let config = WeaknetConfig::new(0, 0, 0, 50, 100).unwrap().with_seed(11);
    let mut harness = WeaknetHarness::new(config, "lo");
    let _ = drive_to_completion(&mut harness, 20, 150, 5);
    assert_executed_exactly_once(&harness, 20);
    assert!(
        harness.rejected.is_empty(),
        "rejected: {:?}",
        harness.rejected
    );
    assert_eq!(harness.state(), SessionState::InputReady);
    assert!(
        harness.channel.stats().reordered_deliveries > 0,
        "channel must prove out-of-order delivery happened"
    );
}

#[test]
fn w7b_out_of_order_frame_submitted_directly_is_rejected() {
    let mut harness = WeaknetHarness::new(WeaknetConfig::default(), "lo");
    // Submit seq 3 while seq 1 is expected: rejected, nothing runs.
    let stale = encode_input(1, 3, 999);
    assert_eq!(harness.submit_raw(&stale), Err("SEQUENCE_VIOLATION"));
    assert!(harness.executed.is_empty());
    assert_eq!(harness.session.sequence_violations(), 1);
    // The in-order frames then execute normally.
    let _ = drive_to_completion(&mut harness, 3, 10, 5);
    assert_eq!(harness.executed, vec![1, 2, 3]);
}

// ---------------------------------------------------------------------------
// W8 短时中断 5s / W9 长期中断 > 租约 30s
// ---------------------------------------------------------------------------

#[test]
fn w8_short_blackout_5s_drops_inputs_then_reauth_resumes() {
    let config = WeaknetConfig::new(0, 0, 0, 0, 0)
        .unwrap()
        .with_blackout(2000, 5000)
        .with_seed(9);
    let mut harness = WeaknetHarness::new(config, "lo");
    let _ = drive_to_completion(&mut harness, 5, 100, 5);
    assert_executed_exactly_once(&harness, 5);
    assert!(harness.session.press_logical_key());
    assert!(harness.session.queue_unconfirmed_input());
    let lease_before = harness.lease_deadline();
    assert_eq!(lease_before, Some(30_000));
    // Into the blackout: inputs are dropped by the channel.
    harness.advance(2000);
    for _ in 0..3 {
        harness.send_input();
    }
    assert_eq!(harness.channel.stats().dropped_blackout, 3);
    harness.deliver_due();
    assert_eq!(
        harness.executed.len(),
        5,
        "blackout inputs must not execute"
    );
    // Loss is detected: input capability dies at once, the logical
    // key is released, the unconfirmed input is dropped, never replayed.
    harness.trigger_transport_lost();
    assert_eq!(harness.state(), SessionState::TransportLost);
    assert!(!harness.session.logical_keys_held());
    assert_eq!(harness.session.dropped_unconfirmed_total(), 1);
    assert_eq!(harness.lease_deadline(), lease_before);
    // A frame sent during the blackout must not execute while lost.
    let during = encode_input(1, 6, 4242);
    assert_eq!(harness.submit_raw(&during), Err("INPUT_NOT_READY"));
    assert_eq!(harness.executed.len(), 5);
    // Blackout over: re-authentication resumes with a new generation.
    harness.advance(5000);
    harness.recover_to_input_ready();
    assert_eq!(harness.generation(), 2);
    assert_eq!(harness.state(), SessionState::InputReady);
    assert_eq!(harness.lease_deadline(), Some(harness.now_ms + 30_000));
    let _ = drive_to_completion(&mut harness, 3, 100, 5);
    assert_eq!(&harness.executed[5..], &[1, 2, 3]);
    // The old-generation frame is now rejected as stale, not executed.
    // (`GenerationMismatch` maps to the wire code `SESSION_EXPIRED`
    // per QFCORE-ADR-030 D-02 — an old generation is recoverable, so
    // it must not use the permanent-refusal code `RECOVERY_DENIED`;
    // the variant is what matters here.)
    assert_eq!(harness.submit_raw(&during), Err("SESSION_EXPIRED"));
    assert_eq!(harness.executed.len(), 8);
}

#[test]
fn w9_long_blackout_three_transient_failures_close_session() {
    let config = WeaknetConfig::new(0, 0, 0, 0, 0)
        .unwrap()
        .with_blackout(1000, 40_000)
        .with_seed(9);
    let mut harness = WeaknetHarness::new(config, "lo");
    let _ = drive_to_completion(&mut harness, 2, 100, 5);
    assert_executed_exactly_once(&harness, 2);
    harness.advance(1000);
    harness.trigger_transport_lost();
    // Three transient re-auth failures, backoff 1 s / 2 s / 4 s.
    harness.advance(1000);
    harness.recovery_transient_failure();
    assert_eq!(harness.state(), SessionState::TransportLost);
    assert_eq!(harness.session.recovery_attempts(), 1);
    assert_eq!(harness.session.next_recovery_delay_ms(), Some(2_000));
    harness.advance(2000);
    harness.recovery_transient_failure();
    assert_eq!(harness.state(), SessionState::TransportLost);
    assert_eq!(harness.session.recovery_attempts(), 2);
    assert_eq!(harness.session.next_recovery_delay_ms(), Some(4_000));
    harness.advance(4000);
    harness.recovery_transient_failure();
    assert_eq!(harness.state(), SessionState::Closed);
    assert_eq!(harness.session.recovery_attempts(), 3);
    assert_eq!(harness.session.next_recovery_delay_ms(), None);
    // The lease was never extended by the outage.
    assert_eq!(harness.lease_deadline(), Some(30_000));
    // Even after the blackout ends, Closed never revives.
    harness.advance(40_000);
    assert_eq!(harness.state(), SessionState::Closed);
    assert!(harness
        .session
        .apply(SessionEvent::ConnectRequested)
        .is_err());
    let dead = encode_input(1, 3, 777);
    assert_eq!(harness.submit_raw(&dead), Err("SESSION_EXPIRED"));
    assert_eq!(harness.executed.len(), 2);
    let fresh = harness
        .session
        .reopen_after_closed()
        .expect("Closed session reopens only as a fresh session");
    assert_ne!(fresh.session_id(), harness.session.session_id());
    assert_eq!(fresh.generation(), 1);
    assert_eq!(fresh.lease_deadline(), None);
}

#[test]
fn w9b_lease_expiry_during_recovery_closes_session() {
    let config = WeaknetConfig::new(0, 0, 0, 0, 0)
        .unwrap()
        .with_blackout(1000, 40_000)
        .with_seed(9);
    let mut harness = WeaknetHarness::new(config, "lo");
    let _ = drive_to_completion(&mut harness, 1, 100, 5);
    harness.advance(1000);
    harness.trigger_transport_lost();
    harness.advance(1000);
    harness.recovery_transient_failure();
    harness.advance(2000);
    harness.recovery_transient_failure();
    assert_eq!(harness.state(), SessionState::TransportLost);
    // The lease deadline never moved while the network was down.
    assert_eq!(harness.lease_deadline(), Some(30_000));
    // Past the deadline, any guarded operation fails closed.
    harness.advance(27_000);
    assert_eq!(harness.now_ms, 31_100);
    let late = encode_input(1, 2, 888);
    assert_eq!(harness.submit_raw(&late), Err("LEASE_EXPIRED"));
    assert_eq!(harness.state(), SessionState::Closed);
    assert_eq!(harness.executed.len(), 1);
}

// ---------------------------------------------------------------------------
// Recovery controller: backoff schedule + permanent rejection
// ---------------------------------------------------------------------------

#[test]
fn w9c_recovery_backoff_is_1s_2s_4s_then_closed() {
    let mut controller = RecoveryController::new([2u8; 16], 1, 30_000);
    controller.queue_unconfirmed();
    controller.transport_lost(0);
    assert_eq!(controller.state(), SessionState::TransportLost);
    assert_eq!(controller.next_backoff_ms(), Some(1_000));
    controller.start_recovery().unwrap();
    assert_eq!(
        controller.reauth_transient_failure(),
        RecoveryAction::RetryAfterMs(1_000)
    );
    assert_eq!(controller.next_backoff_ms(), Some(2_000));
    controller.start_recovery().unwrap();
    assert_eq!(
        controller.reauth_transient_failure(),
        RecoveryAction::RetryAfterMs(2_000)
    );
    assert_eq!(controller.next_backoff_ms(), Some(4_000));
    controller.start_recovery().unwrap();
    assert_eq!(
        controller.reauth_transient_failure(),
        RecoveryAction::Closed(RecoveryCloseReason::AttemptsExhausted)
    );
    assert_eq!(controller.state(), SessionState::Closed);
    assert_eq!(controller.attempts(), 3);
    assert_eq!(controller.next_backoff_ms(), None);
    assert_eq!(controller.dropped_unconfirmed_total(), 1);
    assert!(controller.unconfirmed_replay_list().is_empty());
}

#[test]
fn w9d_permanent_rejection_closes_at_once_without_retry() {
    let mut controller = RecoveryController::new([2u8; 16], 1, 30_000);
    controller.transport_lost(0);
    controller.start_recovery().unwrap();
    assert_eq!(
        controller.reauth_permanent_rejection(RevocationReason::AdminRevoked),
        RecoveryAction::Closed(RecoveryCloseReason::PermanentRejection(
            RevocationReason::AdminRevoked
        ))
    );
    assert_eq!(controller.state(), SessionState::Closed);
    assert_eq!(
        controller.attempts(),
        0,
        "permanent rejection burns no attempt"
    );
    assert!(controller.start_recovery().is_err());
}

// ---------------------------------------------------------------------------
// W10 UDP 不通
// ---------------------------------------------------------------------------

#[test]
fn w10_udp_blocked_datagrams_drop_control_channel_unaffected() {
    let config = WeaknetConfig::new(0, 0, 0, 0, 0)
        .unwrap()
        .with_udp_blocked()
        .with_seed(5);
    let mut harness = WeaknetHarness::new(config, "lo");
    for _ in 0..10 {
        harness
            .channel
            .send(vec![0xAA], ChannelKind::Datagram, harness.now_ms);
    }
    assert_eq!(harness.channel.stats().dropped_udp_blocked, 10);
    assert_eq!(harness.channel.stats().delivered, 0);
    // The reliable control channel on the same host is unaffected.
    let _ = drive_to_completion(&mut harness, 5, 10, 5);
    assert_executed_exactly_once(&harness, 5);
    assert_eq!(harness.state(), SessionState::InputReady);
}

#[test]
fn w10b_real_udp_to_unlistened_port_is_silently_dropped() {
    // Pick a port, then leave it unlistened: UDP to it is blackholed.
    //
    // Sandbox note: this sandbox blocks UDP egress outright
    // (`send_to` fails with EPERM, verified 2026-11-22 via Rust and
    // Python). In that environment the test records the block itself
    // as the "UDP 不通" evidence — no datagram can leave, so none can
    // be delivered or executed. On a host where UDP egress works,
    // the test falls through to the real blackhole probe below.
    let probe = UdpSocket::bind("127.0.0.1:0").expect("probe bind");
    let dead_port = probe.local_addr().expect("probe addr").port();
    drop(probe);
    let sender = UdpSocket::bind("127.0.0.1:0").expect("sender bind");
    let mut sent = 0;
    for i in 0..5u8 {
        match sender.send_to(&[i], ("127.0.0.1", dead_port)) {
            Ok(_) => sent += 1,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!(
                    "W10b: sandbox blocks UDP egress (EPERM); no datagram \
                     can leave, so none can be delivered or executed"
                );
                return;
            }
            Err(error) => panic!("unexpected UDP send error: {error:?}"),
        }
    }
    assert_eq!(sent, 5);
    // Re-bind the dead port: nothing was ever queued for it.
    let receiver = UdpSocket::bind(("127.0.0.1", dead_port)).expect("receiver bind");
    receiver
        .set_read_timeout(Some(Duration::from_millis(300)))
        .expect("set timeout");
    let mut buf = [0u8; 64];
    match receiver.recv_from(&mut buf) {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("expected a 300 ms receive timeout, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// W11 网络接口切换 / W12 连接迁移
// ---------------------------------------------------------------------------

#[test]
fn w11_interface_switch_drops_old_path_and_requires_reauth() {
    let config = WeaknetConfig::new(0, 500, 0, 0, 0).unwrap().with_seed(4);
    let mut harness = WeaknetHarness::new(config, "lo");
    let _ = drive_to_completion(&mut harness, 5, 600, 5);
    assert_executed_exactly_once(&harness, 5);
    // Two frames are still in flight on the old interface.
    harness.send_input();
    harness.send_input();
    assert_eq!(harness.channel.pending(), 2);
    let old_path = harness.switch_interface(WeaknetConfig::default(), "lo:1");
    assert_eq!(
        old_path.len(),
        2,
        "both in-flight frames die with the old path"
    );
    assert_eq!(harness.interface_id, "lo:1");
    assert_eq!(harness.state(), SessionState::TransportLost);
    // A late frame from the old path is rejected, never executed.
    let late = old_path.into_iter().next().expect("one old-path frame");
    assert_eq!(harness.submit_raw(&late), Err("INPUT_NOT_READY"));
    harness.recover_to_input_ready();
    assert_eq!(harness.generation(), 2);
    assert_eq!(
        harness.submit_raw(&encode_input(1, 6, 31337)),
        Err("SESSION_EXPIRED")
    );
    let _ = drive_to_completion(&mut harness, 3, 10, 5);
    assert_eq!(&harness.executed[5..], &[1, 2, 3]);
}

#[test]
fn w12_connection_migration_old_path_frame_rejected_after_reauth() {
    let config = WeaknetConfig::new(0, 500, 0, 0, 0).unwrap().with_seed(4);
    let mut harness = WeaknetHarness::new(config, "lo");
    let _ = drive_to_completion(&mut harness, 5, 600, 5);
    assert_executed_exactly_once(&harness, 5);
    // One frame is in flight on the old peer path when the peer
    // address changes (migration). The old path dies with the switch.
    harness.send_input(); // seq 6, generation 1, due at now+500
    harness.log("PEER-MIGRATION old=127.0.0.1:5001 new=127.0.0.1:5002");
    let old_path = harness.switch_interface(WeaknetConfig::default(), "lo");
    assert_eq!(old_path.len(), 1);
    assert_eq!(harness.state(), SessionState::TransportLost);
    harness.recover_to_input_ready();
    assert_eq!(harness.generation(), 2);
    // The migrated-away frame arrives late on the old path: rejected.
    // (QFCORE-ADR-030 D-02: old generation maps to SESSION_EXPIRED,
    // not the permanent-refusal code RECOVERY_DENIED.)
    let late = old_path.into_iter().next().expect("one old-path frame");
    assert_eq!(harness.submit_raw(&late), Err("SESSION_EXPIRED"));
    assert_eq!(harness.executed.len(), 5);
    // The new path works with the new generation, sequences from 1.
    let _ = drive_to_completion(&mut harness, 4, 10, 5);
    assert_eq!(&harness.executed[5..], &[1, 2, 3, 4]);
}

// ---------------------------------------------------------------------------
// Cross-cutting: stale input after loss, Closed never revives
// ---------------------------------------------------------------------------

#[test]
fn stale_input_after_loss_is_never_executed() {
    let mut harness = WeaknetHarness::new(WeaknetConfig::default(), "lo");
    let _ = drive_to_completion(&mut harness, 3, 10, 5);
    assert!(harness.session.press_logical_key());
    assert!(harness.session.queue_unconfirmed_input());
    harness.trigger_transport_lost();
    assert!(!harness.session.logical_keys_held());
    assert_eq!(harness.session.dropped_unconfirmed_total(), 1);
    // Stale frame while lost: input capability is dead.
    let stale = encode_input(1, 4, 5150);
    assert_eq!(harness.submit_raw(&stale), Err("INPUT_NOT_READY"));
    harness.recover_to_input_ready();
    // Same stale frame after recovery: wrong generation now.
    // (QFCORE-ADR-030 D-02: SESSION_EXPIRED, not RECOVERY_DENIED.)
    assert_eq!(harness.submit_raw(&stale), Err("SESSION_EXPIRED"));
    assert_eq!(harness.executed, vec![1, 2, 3]);
    let _ = drive_to_completion(&mut harness, 2, 10, 5);
    assert_eq!(&harness.executed[3..], &[1, 2]);
}

#[test]
fn closed_session_never_revives() {
    let mut harness = WeaknetHarness::new(WeaknetConfig::default(), "lo");
    let _ = drive_to_completion(&mut harness, 1, 10, 5);
    let id_before = harness.session.session_id();
    harness
        .session
        .apply(SessionEvent::ClosedByUser)
        .expect("close by user");
    assert_eq!(harness.state(), SessionState::Closed);
    assert!(!harness.session.logical_keys_held());
    assert!(harness
        .session
        .apply(SessionEvent::ConnectRequested)
        .is_err());
    assert!(harness
        .session
        .apply(SessionEvent::AuthorizationApproved)
        .is_err());
    assert_eq!(
        harness.session.apply(SessionEvent::ClosedByUser),
        Ok(SessionState::Closed),
        "closing twice stays Closed"
    );
    let dead = encode_input(1, 2, 606);
    assert_eq!(harness.submit_raw(&dead), Err("SESSION_EXPIRED"));
    assert_eq!(harness.executed.len(), 1);
    let fresh = harness.session.reopen_after_closed().expect("fresh reopen");
    assert_ne!(fresh.session_id(), id_before);
    assert_eq!(fresh.generation(), 1);
    assert_eq!(fresh.lease_deadline(), None);
    assert!(!fresh.has_authorization());
}

// ---------------------------------------------------------------------------
// Real loopback TCP: the same frames through real 127.0.0.1 sockets
// ---------------------------------------------------------------------------

#[test]
fn real_loopback_tcp_proxy_loss_matches_injected_rate() {
    let config = WeaknetConfig::new(20, 20, 0, 0, 0).unwrap().with_seed(42);
    let mut channel = FaultChannel::new(config);
    let total = 100u64;
    // Send all frames through the fault channel (virtual time).
    for seq in 1..=total {
        channel.send(
            encode_input(1, seq, u128::from(seq)),
            ChannelKind::ReliableControl,
            0,
        );
    }
    channel.poll(0);
    let delivered = channel.poll(25);
    let stats = channel.stats();
    assert_loss_near(stats.measured_loss_percent(), 20.0, 6.0);
    assert_eq!(delivered.len() as u64, stats.delivered);

    // Move exactly the delivered frames through real loopback TCP.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let port = listener.local_addr().expect("listener addr").port();
    let (tx, rx) = mpsc::channel::<Vec<u64>>();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("set timeout");
        let mut received: Vec<u64> = Vec::new();
        loop {
            let mut len_buf = [0u8; 4];
            match stream.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(_) => break, // EOF / timeout: client is done.
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut payload = vec![0u8; len];
            if stream.read_exact(&mut payload).is_err() {
                break;
            }
            let (_, seq, _) =
                qfcore_protocol::weaknet::decode_input(&payload).expect("payload decodes");
            received.push(seq);
        }
        let _ = tx.send(received);
    });
    let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    for (payload, _, _, _) in &delivered {
        client
            .write_all(&(payload.len() as u32).to_be_bytes())
            .expect("write len");
        client.write_all(payload).expect("write payload");
    }
    drop(client);
    let received = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("server thread replies");
    // Socket order == channel delivery order; payloads intact; no
    // duplicates; every delivered frame arrived exactly once.
    let expected: Vec<u64> = delivered
        .iter()
        .map(|(payload, _, _, _)| {
            qfcore_protocol::weaknet::decode_input(payload)
                .expect("payload decodes")
                .1
        })
        .collect();
    assert_eq!(received, expected);
    assert!(received.windows(2).all(|w| w[0] < w[1]));
    assert!((70..=90).contains(&received.len()));
}

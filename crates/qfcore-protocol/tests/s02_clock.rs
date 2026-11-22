//! S-05 monotonic clock acceptance tests (Sprint 02, Phase A).
//!
//! Taskbook §3 S-05: S-05-T1 wall-clock jump, S-05-T2 six-timer
//! boundaries, S-05-T3 transport interruption does not stop the
//! clock. All time here is the injected [`FakeClock`]; no test
//! touches the real system wall clock.

use qfcore_protocol::clock::{
    nonce_record_may_be_cleaned, prioritize_safety_actions, snapshot, FakeClock, SafetyAction,
    TimerKind, TimerSet, CONNECT_CREDENTIAL_TIMEOUT, CONNECT_TIMEOUT, FIRST_FRAME_TIMEOUT,
    IDLE_TIMEOUT, LEASE_RENEW_INTERVAL, LEASE_TIMEOUT, NONCE_RETENTION,
    REGISTRATION_CHALLENGE_TIMEOUT,
};
use qfcore_protocol::{Session, SessionEvent, SessionState};
use std::sync::Arc;
use std::time::Duration;

fn fake_set() -> (Arc<FakeClock>, TimerSet) {
    let clock = Arc::new(FakeClock::new());
    let set = TimerSet::new(clock.clone());
    (clock, set)
}

/// S-05-T1: wall-clock jump must not move any timer.
///
/// The log records both clock readings before and after the jump:
/// the wall reading jumps +10 min, the monotonic reading does not
/// move at all, and the lease / idle timers keep their original
/// deadlines.
#[test]
fn s05_t1_wall_clock_jump_does_not_move_timers() {
    let (clock, mut timers) = fake_set();
    timers.start(TimerKind::Lease);
    timers.start(TimerKind::Idle);

    let before = snapshot(clock.as_ref());
    println!(
        "S-05-T1 before jump: monotonic={:?} wall={:?}",
        before.monotonic_elapsed, before.wall_now
    );

    // Inject a +10 minute wall-clock jump. Monotonic time is untouched.
    clock.shift_wall_forward(Duration::from_secs(600));
    let after_jump = snapshot(clock.as_ref());
    println!(
        "S-05-T1 after +10min wall jump: monotonic={:?} wall={:?}",
        after_jump.monotonic_elapsed, after_jump.wall_now
    );
    assert_eq!(after_jump.monotonic_elapsed, before.monotonic_elapsed);
    assert!(after_jump.wall_now > before.wall_now);
    assert_eq!(
        after_jump.wall_now.duration_since(before.wall_now).unwrap(),
        Duration::from_secs(600)
    );

    // The jump alone expires nothing: both timers still live.
    assert!(!timers.is_expired(TimerKind::Lease));
    assert!(!timers.is_expired(TimerKind::Idle));

    // Advance only the monotonic clock to just before the lease
    // deadline: still live, even though the wall clock is 10 min
    // ahead of where the session started.
    clock.advance(LEASE_TIMEOUT - Duration::from_secs(1));
    assert!(!timers.is_expired(TimerKind::Lease));
    assert!(!timers.is_expired(TimerKind::Idle));

    // A backward wall jump must not extend the lease either.
    clock.shift_wall_backward(Duration::from_secs(1200));
    let after_back = snapshot(clock.as_ref());
    println!(
        "S-05-T1 after -20min wall jump: monotonic={:?} wall={:?}",
        after_back.monotonic_elapsed, after_back.wall_now
    );
    assert_eq!(
        after_back.monotonic_elapsed,
        LEASE_TIMEOUT - Duration::from_secs(1)
    );
    assert!(!timers.is_expired(TimerKind::Lease));

    // At the monotonic deadline the lease fires, wall jumps aside.
    clock.advance(Duration::from_secs(1));
    assert!(timers.is_expired(TimerKind::Lease));
    assert!(!timers.is_expired(TimerKind::Idle));
}

/// S-05-T1 (second half): the lease fires on monotonic elapsed
/// time alone, measured from its own start, whatever the wall
/// clock did in between.
#[test]
fn s05_t1_lease_uses_monotonic_elapsed_only() {
    let (clock, mut timers) = fake_set();
    timers.start(TimerKind::Lease);
    clock.shift_wall_forward(Duration::from_secs(3600));
    clock.advance(Duration::from_secs(29));
    assert!(!timers.is_expired(TimerKind::Lease));
    clock.shift_wall_backward(Duration::from_secs(7200));
    clock.advance(Duration::from_secs(1));
    assert!(timers.is_expired(TimerKind::Lease));
}

/// S-05-T2: every timer fires exactly at its deadline
/// (`now >= deadline`) — live at `deadline - 1 s`, expired at
/// `deadline`. Each timer is started from the same instant so the
/// boundary is measured per timer, not per test.
#[test]
fn s05_t2_all_six_timers_boundary() {
    let cases = [
        (
            TimerKind::RegistrationChallenge,
            REGISTRATION_CHALLENGE_TIMEOUT,
        ),
        (TimerKind::ConnectCredential, CONNECT_CREDENTIAL_TIMEOUT),
        (TimerKind::Connect, CONNECT_TIMEOUT),
        (TimerKind::FirstFrame, FIRST_FRAME_TIMEOUT),
        (TimerKind::Lease, LEASE_TIMEOUT),
        (TimerKind::Idle, IDLE_TIMEOUT),
    ];
    for (kind, timeout) in cases {
        let (clock, mut timers) = fake_set();
        timers.start(kind);
        // One second before the deadline: still live.
        clock.advance(timeout - Duration::from_secs(1));
        assert!(
            !timers.is_expired(kind),
            "{kind:?} expired early at deadline-1s"
        );
        assert!(
            !timers.is_expired_at(kind, timeout - Duration::from_secs(1)),
            "{kind:?} expired early at deadline-1s (explicit instant)"
        );
        // Exactly at the deadline: expired (`now >= deadline`).
        clock.advance(Duration::from_secs(1));
        assert!(
            timers.is_expired(kind),
            "{kind:?} not expired at its deadline"
        );
        assert!(
            timers.is_expired_at(kind, timeout),
            "{kind:?} not expired at its deadline (explicit instant)"
        );
    }
}

/// S-05-T2 (independence): starting one timer never resets
/// another. The lease started at t=0 still expires at t=30 even
/// though the idle timer was (re)started at t=10.
#[test]
fn s05_t2_timers_are_independent() {
    let (clock, mut timers) = fake_set();
    timers.start(TimerKind::Lease);
    clock.advance(Duration::from_secs(10));
    timers.start(TimerKind::Idle);
    clock.advance(Duration::from_secs(20));
    assert!(timers.is_expired(TimerKind::Lease));
    assert!(!timers.is_expired(TimerKind::Idle));
    // And the lease deadline did not move when the idle timer
    // started: it fired at exactly 30 s from its own start.
    assert_eq!(
        timers.timer(TimerKind::Lease).unwrap().deadline(),
        LEASE_TIMEOUT
    );
    assert_eq!(
        timers.timer(TimerKind::Idle).unwrap().deadline(),
        Duration::from_secs(10) + IDLE_TIMEOUT
    );
}

/// S-05-T2 (constants): the frozen F-06 values are what the
/// taskbook says they are, including the 10 s renewal rhythm.
#[test]
fn s05_t2_frozen_timer_values() {
    assert_eq!(REGISTRATION_CHALLENGE_TIMEOUT, Duration::from_secs(60));
    assert_eq!(CONNECT_CREDENTIAL_TIMEOUT, Duration::from_secs(120));
    assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(30));
    assert_eq!(FIRST_FRAME_TIMEOUT, Duration::from_secs(15));
    assert_eq!(LEASE_TIMEOUT, Duration::from_secs(30));
    assert_eq!(IDLE_TIMEOUT, Duration::from_secs(120));
    assert_eq!(LEASE_RENEW_INTERVAL, Duration::from_secs(10));
    assert_eq!(NONCE_RETENTION, Duration::from_secs(300));
    assert_eq!(TimerKind::ALL.len(), 6);
    for kind in TimerKind::ALL {
        assert_eq!(
            kind.timeout(),
            match kind {
                TimerKind::RegistrationChallenge => REGISTRATION_CHALLENGE_TIMEOUT,
                TimerKind::ConnectCredential => CONNECT_CREDENTIAL_TIMEOUT,
                TimerKind::Connect => CONNECT_TIMEOUT,
                TimerKind::FirstFrame => FIRST_FRAME_TIMEOUT,
                TimerKind::Lease => LEASE_TIMEOUT,
                TimerKind::Idle => IDLE_TIMEOUT,
            }
        );
    }
}

/// S-05-T3: a transport interruption does not stop the lease.
/// The lease keeps running while the transport is down and, on
/// expiry, the prescribed outcome is `Closed` — never a return to
/// `TransportLost` to buy more time.
#[test]
fn s05_t3_transport_loss_does_not_pause_lease() {
    let (clock, mut timers) = fake_set();
    timers.start(TimerKind::Lease);
    clock.advance(Duration::from_secs(10));
    timers.on_transport_lost();
    assert!(timers.transport_down());

    // 19 s into the outage (t=29): lease still live.
    clock.advance(Duration::from_secs(19));
    assert!(!timers.is_expired(TimerKind::Lease));

    // t=30, transport still down: lease fires anyway.
    clock.advance(Duration::from_secs(1));
    assert!(timers.is_expired(TimerKind::Lease));
    assert!(timers.transport_down());

    // The safety decision at that instant is lease expiry -> Closed,
    // which outranks staying in TransportLost.
    let action =
        prioritize_safety_actions(&[SafetyAction::LeaseExpired, SafetyAction::ConnectExpired]);
    assert_eq!(action, Some(SafetyAction::LeaseExpired));
}

/// S-05-T3 (session side): a session that lost its transport and
/// then hits its lease deadline ends `Closed`, not `TransportLost`.
#[test]
fn s05_t3_lease_expiry_after_transport_loss_closes_session() {
    let mut session = Session::new();
    for event in [
        SessionEvent::AuthorizationApproved,
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
        SessionEvent::FrameDecoded,
        SessionEvent::InputChannelReady,
    ] {
        session.apply(event).unwrap();
    }
    assert_eq!(session.state(), SessionState::InputReady);
    session.apply(SessionEvent::TransportLostDetected).unwrap();
    assert_eq!(session.state(), SessionState::TransportLost);
    // The lease keeps running while the transport is down (model
    // logical clock stands in for the monotonic clock here): 30 s
    // after authorization the lease deadline is hit.
    session.advance_clock(30_000);
    assert_eq!(
        session.apply(SessionEvent::LeaseExpired),
        Ok(SessionState::Closed)
    );
    assert_eq!(session.state(), SessionState::Closed);
}

/// Simultaneous deadlines: revocation first, then lease expiry,
/// then explicit termination, then the remaining timeouts.
#[test]
fn s05_simultaneous_deadlines_prioritize_safety_close() {
    assert_eq!(
        prioritize_safety_actions(&[
            SafetyAction::IdleExpired,
            SafetyAction::LeaseExpired,
            SafetyAction::Revocation,
        ]),
        Some(SafetyAction::Revocation)
    );
    assert_eq!(
        prioritize_safety_actions(&[
            SafetyAction::ExplicitTermination,
            SafetyAction::LeaseExpired,
        ]),
        Some(SafetyAction::LeaseExpired)
    );
    assert_eq!(
        prioritize_safety_actions(&[
            SafetyAction::ConnectExpired,
            SafetyAction::FirstFrameExpired,
            SafetyAction::IdleExpired,
        ]),
        Some(SafetyAction::IdleExpired)
    );
    assert_eq!(prioritize_safety_actions(&[]), None);
}

/// Nonce retention boundary (F-06, 300 s): a nonce seen at t is
/// still retained — and a replay still refused — at exactly t+300 s;
/// only strictly past 300 s may the record be cleaned up.
#[test]
fn s05_nonce_retention_300s_boundary() {
    let seen_at = Duration::from_secs(100);
    assert!(!nonce_record_may_be_cleaned(
        seen_at,
        seen_at + Duration::from_secs(299)
    ));
    assert!(!nonce_record_may_be_cleaned(
        seen_at,
        seen_at + Duration::from_secs(300)
    ));
    assert!(nonce_record_may_be_cleaned(
        seen_at,
        seen_at + Duration::from_secs(301)
    ));
}

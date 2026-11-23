//! Consistency tests: contract vs. real `Session` (ADR-009 §六, U-15).
//!
//! The same input is run through the contract's pure functions
//! (`qfcore_protocol::contract`) and through the real `Session`
//! implementation, and the verdicts must agree. The contract vectors in
//! `tests/protocol_v1_contract.rs` are kept, but they no longer stand in
//! for implementation coverage: a rule only counts as implemented when
//! the `Session` gives the same answer.
//!
//! All time values are LOCAL MONOTONIC milliseconds for the `Session`
//! and seconds for the contract helpers; the tests convert explicitly.

use qfcore_protocol::contract::*;
use qfcore_protocol::{
    Action, AuthorizationSnapshot, Capability, FrameError, InputKind, InputRejection,
    InputSequencer, RateLimitDecision, RateLimitStore, SequencerError, Session, SessionEvent,
    SessionState,
};

fn full_authorization(session_id: [u8; 16], generation: u64) -> AuthorizationSnapshot {
    AuthorizationSnapshot::synthetic(
        "acct-1",
        "dev-1",
        session_id,
        generation,
        &[
            Capability::ViewDesktop,
            Capability::InputKeyboard,
            Capability::InputPointer,
            Capability::ClipboardRead,
            Capability::ClipboardWrite,
            Capability::FileRead,
            Capability::FileWrite,
        ],
        [1u8; 16],
        0,
        120_000,
    )
    .unwrap()
}

fn reach_input_ready() -> Session {
    let mut session = Session::new();
    let session_id = session.session_id();
    session.attach_authorization(full_authorization(session_id, 1));
    for event in [
        SessionEvent::AuthorizationApproved,
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
        SessionEvent::FrameDecoded,
        SessionEvent::InputChannelReady,
    ] {
        session.apply(event).unwrap();
    }
    session
}

#[test]
fn input_sequence_contract_and_session_agree() {
    // Same scripted inputs through check_input_seq and through the real
    // Session::accept_input (fresh nonce each time, so only the seq rule
    // is exercised). Verdicts must match step by step.
    let mut session = reach_input_ready();
    let generation = session.generation();
    let mut last: u64 = 0;
    for (index, incoming) in [1u64, 2, 5, 2, 3, 3, 4].into_iter().enumerate() {
        let nonce = index as u128 + 1;
        let contract = check_input_seq(last, incoming);
        let outcome = session.accept_input(Action::InputPointer, generation, nonce, incoming);
        match contract {
            Ok(expected) => {
                assert!(outcome.is_ok(), "seq {incoming} must be accepted");
                assert_eq!(expected, incoming);
                assert_eq!(session.last_input_seq(), incoming);
                last = expected;
            }
            Err(code) => {
                assert_eq!(code, "SEQUENCE_VIOLATION");
                assert_eq!(
                    outcome,
                    Err(InputRejection::SequenceViolation),
                    "seq {incoming} after last {last} must be rejected by both"
                );
                assert_eq!(session.last_input_seq(), last);
            }
        }
        // Stop before the third violation closes the session (U-06):
        // the consistency check is about verdicts, not the close rule.
        if session.sequence_violations() >= 2 {
            break;
        }
    }
}

#[test]
fn frame_sequence_contract_and_session_agree() {
    // check_seq (frame namespace, first 0) vs Session::accept_frame.
    let mut session = reach_input_ready();
    let mut last: Option<u64> = None;
    for incoming in [0u64, 1, 3, 1, 2] {
        let contract = check_seq(last, incoming);
        let outcome = session.accept_frame(None, incoming, 10, 10, None);
        match contract {
            Ok(expected) => {
                assert!(outcome.is_ok(), "frame {incoming} must be accepted");
                assert_eq!(expected, incoming);
                last = Some(expected);
            }
            Err(code) => {
                assert_eq!(code, "SEQUENCE_VIOLATION");
                assert_eq!(
                    outcome,
                    Err(FrameError::SequenceViolation),
                    "frame {incoming} after last {last:?} must be rejected by both"
                );
                assert_eq!(session.last_frame_seq(), last);
            }
        }
        if session.sequence_violations() >= 2 {
            break;
        }
    }
}

#[test]
fn nonce_contract_and_session_agree() {
    // NonceWindow::observe vs Session duplicate detection, same nonces.
    let mut window = NonceWindow::new(1);
    let mut session = reach_input_ready();
    let generation = session.generation();
    let mut seq: u64 = 0;
    for nonce in [0xAAAAu128, 0xBBBB, 0xAAAA, 0xCCCC] {
        let contract = window.observe(nonce, 0);
        seq += 1;
        let outcome = session.accept_input(Action::InputPointer, generation, nonce, seq);
        match contract {
            Ok(()) => assert!(outcome.is_ok(), "nonce {nonce:#X} must be accepted by both"),
            Err(code) => {
                assert_eq!(code, "NONCE_REPLAY");
                assert_eq!(
                    outcome,
                    Err(InputRejection::NonceReplay),
                    "nonce {nonce:#X} must be a replay for both"
                );
                // A replayed input does not advance the accepted seq, so
                // the next fresh nonce must reuse the same seq number.
                seq -= 1;
            }
        }
    }
}

#[test]
fn lease_contract_and_session_agree() {
    // lease_expired() (seconds) vs the Session lease (ms) at the 30 s
    // boundary: before 30 s the session accepts input; at 30 s it closes.
    let mut session = reach_input_ready();
    assert!(!lease_expired(0, 29));
    session.advance_clock(29_000);
    assert!(session
        .accept_input(Action::InputPointer, session.generation(), 1, 1)
        .is_ok());
    assert!(lease_expired(0, 30));
    session.advance_clock(1_000);
    assert_eq!(
        session.accept_input(Action::InputPointer, session.generation(), 2, 2),
        Err(InputRejection::LeaseExpired)
    );
    assert_eq!(session.state(), SessionState::Closed);
}

#[test]
fn frame_length_contract_and_session_agree() {
    // check_frame_length / check_control_payload_len vs accept_frame:
    // same verdicts, and the Session additionally closes (frozen §2.2).
    let mut session = reach_input_ready();
    assert_eq!(
        check_frame_length(MAX_MESSAGE_BYTES + 1, MAX_MESSAGE_BYTES + 1),
        Err("FRAME_TOO_LARGE")
    );
    assert_eq!(
        session.accept_frame(None, 0, MAX_MESSAGE_BYTES + 1, MAX_MESSAGE_BYTES + 1, None),
        Err(FrameError::FrameTooLarge)
    );
    assert_eq!(session.state(), SessionState::Closed);

    let mut session = reach_input_ready();
    assert_eq!(check_frame_length(0, 0), Err("MALFORMED_FRAME"));
    assert_eq!(
        session.accept_frame(None, 0, 0, 0, None),
        Err(FrameError::MalformedFrame)
    );
    assert_eq!(session.state(), SessionState::Closed);

    let mut session = reach_input_ready();
    assert_eq!(check_frame_length(100, 50), Err("MALFORMED_FRAME"));
    assert_eq!(
        session.accept_frame(None, 0, 100, 50, None),
        Err(FrameError::MalformedFrame)
    );
    assert_eq!(session.state(), SessionState::Closed);

    let mut session = reach_input_ready();
    assert_eq!(
        check_control_payload_len(CONTROL_PAYLOAD_MAX_BYTES + 1),
        Err("FRAME_TOO_LARGE")
    );
    assert_eq!(
        session.accept_frame(None, 0, 1_000, 1_000, Some(CONTROL_PAYLOAD_MAX_BYTES + 1)),
        Err(FrameError::FrameTooLarge)
    );
    assert_eq!(session.state(), SessionState::Closed);
}

#[test]
fn generation_contract_and_session_agree() {
    // generation_accepted() vs Session GenerationMismatch.
    let mut session = reach_input_ready();
    let current = session.generation();
    assert!(generation_accepted(current, current));
    assert!(!generation_accepted(current, current + 1));
    assert_eq!(
        session.accept_input(Action::InputPointer, current + 1, 1, 1),
        Err(InputRejection::GenerationMismatch)
    );
    assert!(session
        .accept_input(Action::InputPointer, current, 1, 1)
        .is_ok());
}

#[test]
fn error_code_contract_and_session_agree() {
    // Every InputRejection error code is a required code in the contract
    // table, with the retryability the contract declares.
    for rejection in [
        InputRejection::SessionExpired,
        InputRejection::NotInputReady,
        InputRejection::LeaseExpired,
        InputRejection::GenerationMismatch,
        InputRejection::NonceReplay,
        InputRejection::SequenceViolation,
        InputRejection::PolicyDenied,
    ] {
        let code = rejection.error_code();
        assert!(
            REQUIRED_ERROR_CODES.contains(&code),
            "{code} must be a required error code"
        );
        assert!(
            error_retryable(code).is_some(),
            "{code} must have a retryability entry"
        );
    }
    assert_eq!(error_retryable("SESSION_EXPIRED"), Some(false));
    assert_eq!(error_retryable("FRAME_TOO_LARGE"), Some(false));
    assert_eq!(error_retryable("MALFORMED_FRAME"), Some(false));
    assert_eq!(error_retryable("INPUT_NOT_READY"), Some(true));
    // QFCORE-ADR-033 FT-033-07 (D-04 R4): the two file-transfer codes
    // added by ADR-030 D-04. `Some(true)` for CHUNK_HASH_MISMATCH is
    // a bounded resend only (new message, new nonce, capped retries,
    // transfer terminated on repeated failure) — never unlimited
    // automatic retry; MANIFEST_CONFLICT must not be retried.
    assert_eq!(error_retryable("MANIFEST_CONFLICT"), Some(false));
    assert_eq!(error_retryable("CHUNK_HASH_MISMATCH"), Some(true));
}

// --- G-10 (ADR-010 §二 C): recovery failure classification -----------------
//
// The pure transfer table in `contract::recovery_transfer` and the real
// `Session::apply` must give the same verdict for the same input (U-15):
// the table is not allowed to drift from the implementation.

/// Drive a fresh session into `target` (lease kept alive, no clock
/// advance). Used to exercise every state from both sides.
fn drive_to(target: SessionState) -> Session {
    let mut session = Session::new();
    if target == SessionState::Created {
        return session;
    }
    let session_id = session.session_id();
    session.attach_authorization(full_authorization(session_id, 1));
    session.apply(SessionEvent::AuthorizationApproved).unwrap();
    if target == SessionState::Authorized {
        return session;
    }
    session.apply(SessionEvent::ConnectRequested).unwrap();
    if target == SessionState::Connecting {
        return session;
    }
    session.apply(SessionEvent::TransportEstablished).unwrap();
    if target == SessionState::TransportReady {
        return session;
    }
    session.apply(SessionEvent::FrameDecoded).unwrap();
    if target == SessionState::FirstFrame {
        return session;
    }
    session.apply(SessionEvent::InputChannelReady).unwrap();
    if target == SessionState::InputReady {
        return session;
    }
    session.apply(SessionEvent::TransportLostDetected).unwrap();
    if target == SessionState::TransportLost {
        return session;
    }
    session
        .apply(SessionEvent::ReauthenticationStarted)
        .unwrap();
    if target == SessionState::Recovering {
        return session;
    }
    session.apply(SessionEvent::ClosedByUser).unwrap();
    assert_eq!(target, SessionState::Closed);
    session
}

fn reach_transport_lost_here() -> Session {
    drive_to(SessionState::TransportLost)
}

#[test]
fn recovery_transfer_contract_and_session_agree() {
    // Transient failure, three-attempt cycle: the pure table (given the
    // attempts already consumed) and the Session must agree step by step.
    let mut session = reach_transport_lost_here();
    for expected_attempts in 0..3u32 {
        // A transient failure is invalid from TransportLost itself.
        assert_eq!(
            recovery_transfer(
                SessionState::TransportLost,
                RecoveryFailureEvent::TransientFailure,
                session.recovery_attempts()
            ),
            None
        );
        assert!(session.apply(SessionEvent::ReauthenticationFailed).is_err());
        assert_eq!(session.state(), SessionState::TransportLost);
        // ...but valid from Recovering.
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(session.recovery_attempts(), expected_attempts);
        let contract = recovery_transfer(
            SessionState::Recovering,
            RecoveryFailureEvent::TransientFailure,
            session.recovery_attempts(),
        );
        let outcome = session.apply(SessionEvent::ReauthenticationFailed);
        match contract {
            Some(destination) => {
                assert_eq!(outcome, Ok(destination));
                assert_eq!(session.state(), destination);
            }
            None => assert!(outcome.is_err()),
        }
        if session.state() == SessionState::Closed {
            assert_eq!(expected_attempts, 2, "third failure must close");
            break;
        }
        assert_eq!(session.state(), SessionState::TransportLost);
    }

    // Permanent rejection closes ONLY from Recovering (QFCORE-ADR-013):
    // from TransportLost there is no re-authentication in progress, so
    // the event is an invalid transition and the state is unchanged.
    // RecoveryAborted still closes from both loss states.
    for (event, failure, closes_from) in [
        (
            SessionEvent::ReauthenticationRejected,
            RecoveryFailureEvent::PermanentRejection,
            &[SessionState::Recovering][..],
        ),
        (
            SessionEvent::RecoveryAborted,
            RecoveryFailureEvent::Aborted,
            &[SessionState::TransportLost, SessionState::Recovering][..],
        ),
    ] {
        for &from in closes_from {
            let mut session = drive_to(from);
            assert_eq!(
                recovery_transfer(from, failure, 0),
                Some(SessionState::Closed)
            );
            assert_eq!(session.apply(event), Ok(SessionState::Closed));
        }
        // ...and are invalid from a live session.
        let mut live = reach_input_ready();
        assert_eq!(
            recovery_transfer(SessionState::InputReady, failure, 0),
            None
        );
        assert!(live.apply(event).is_err());
        assert_eq!(live.state(), SessionState::InputReady);
    }
    // TransportLost + ReauthenticationRejected specifically: the pure
    // table says invalid, and the Session agrees — the state is kept.
    let mut lost = drive_to(SessionState::TransportLost);
    assert_eq!(
        recovery_transfer(
            SessionState::TransportLost,
            RecoveryFailureEvent::PermanentRejection,
            0
        ),
        None
    );
    assert!(lost.apply(SessionEvent::ReauthenticationRejected).is_err());
    assert_eq!(lost.state(), SessionState::TransportLost);

    // Lease expiry closes from a live state, and is idempotent on Closed.
    let mut live = reach_input_ready();
    assert_eq!(
        recovery_transfer(
            SessionState::InputReady,
            RecoveryFailureEvent::LeaseExpired,
            0
        ),
        Some(SessionState::Closed)
    );
    assert_eq!(
        live.apply(SessionEvent::LeaseExpired),
        Ok(SessionState::Closed)
    );
    assert_eq!(
        recovery_transfer(SessionState::Closed, RecoveryFailureEvent::LeaseExpired, 0),
        Some(SessionState::Closed)
    );
    assert_eq!(
        live.apply(SessionEvent::LeaseExpired),
        Ok(SessionState::Closed)
    );
}

#[test]
fn transport_lost_triggerable_contract_and_session_agree() {
    // All nine states: the pure predicate and the Session must agree on
    // whether TransportLostDetected is a valid transition.
    for state in [
        SessionState::Created,
        SessionState::Authorized,
        SessionState::Connecting,
        SessionState::TransportReady,
        SessionState::FirstFrame,
        SessionState::InputReady,
        SessionState::TransportLost,
        SessionState::Recovering,
        SessionState::Closed,
    ] {
        let mut session = drive_to(state);
        assert_eq!(session.state(), state);
        let contract = transport_lost_triggerable(state);
        let outcome = session.apply(SessionEvent::TransportLostDetected);
        if contract {
            assert_eq!(outcome, Ok(SessionState::TransportLost));
        } else {
            assert!(outcome.is_err(), "{state:?} must reject the loss event");
            assert_eq!(session.state(), state);
        }
    }
}

// --- G-11 (ADR-010 §二 D): reliable control input sequencing ------------
//
// Sender-side `InputSequencer` and receiver-side `Session::accept_input`
// must agree: pre-numbering merges produce no gap, and a post-numbering
// drop is detected as a SEQUENCE_VIOLATION by both the contract and the
// Session — never silently skipped.

#[test]
fn merge_contract_and_sequencer_agree() {
    // Same raw moves through the pure contract function and through the
    // sequencer's pending delta: identical merged result.
    let moves = [(10, 0), (0, 5), (-3, 2), (100, -100)];
    let contract = merge_pointer_moves(&moves);
    let mut sequencer = InputSequencer::new();
    for (dx, dy) in moves {
        sequencer.queue_pointer_move(dx, dy);
    }
    assert_eq!(sequencer.pending_move(), Some(contract));
    assert_eq!(contract, (107, -93));
}

#[test]
fn input_sequencer_and_session_agree_on_sequence() {
    // Merged move + key + click from the sequencer, fed into the real
    // Session with fresh nonces: contract and Session accept the same
    // strictly consecutive sequence, step by step.
    let mut sequencer = InputSequencer::new();
    sequencer.queue_pointer_move(10, 0);
    sequencer.queue_pointer_move(0, 5);
    sequencer.queue_pointer_move(-3, 2);
    let moved = sequencer.flush_pending_move().unwrap().unwrap();
    assert_eq!(moved.move_delta, (7, 7));
    let key = sequencer.submit(InputKind::Key).unwrap();
    let click = sequencer.submit(InputKind::PointerClick).unwrap();

    let mut session = reach_input_ready();
    let generation = session.generation();
    let mut last: u64 = 0;
    for (index, event) in [moved, key, click].into_iter().enumerate() {
        let nonce = index as u128 + 1;
        let contract = check_input_seq(last, event.input_seq);
        let action = match event.kind {
            InputKind::PointerMove | InputKind::PointerClick => Action::InputPointer,
            InputKind::Key | InputKind::Text => Action::InputKeyboard,
        };
        let outcome = session.accept_input(action, generation, nonce, event.input_seq);
        assert_eq!(contract, Ok(event.input_seq));
        assert!(outcome.is_ok(), "seq {} must be accepted", event.input_seq);
        last = event.input_seq;
    }
    assert_eq!(session.last_input_seq(), 3);
}

#[test]
fn post_numbering_drop_is_detected_not_skipped() {
    // The sender numbers 1, 2, 3. Event 2 is "dropped" after numbering:
    // the sequencer refuses the silent drop, and the receiver detects
    // the gap when 3 arrives — the contract and the Session agree it is
    // a SEQUENCE_VIOLATION, and the missing number is never skipped.
    let mut sequencer = InputSequencer::new();
    let first = sequencer.submit(InputKind::Key).unwrap();
    let second = sequencer.submit(InputKind::Key).unwrap();
    let third = sequencer.submit(InputKind::Key).unwrap();
    assert_eq!(
        [first.input_seq, second.input_seq, third.input_seq],
        [1, 2, 3]
    );

    // The silent drop is refused at the sender.
    assert_eq!(
        sequencer.drop_numbered(second.input_seq),
        Err(SequencerError::NumberedInputDropRefused)
    );
    assert_eq!(sequencer.refused_drops(), 1);

    let mut session = reach_input_ready();
    let generation = session.generation();
    assert!(session
        .accept_input(Action::InputKeyboard, generation, 1, first.input_seq)
        .is_ok());
    // Event 3 arrives while 2 is missing: gap, detected by both sides.
    assert_eq!(
        check_input_seq(1, third.input_seq),
        Err("SEQUENCE_VIOLATION")
    );
    assert_eq!(
        session.accept_input(Action::InputKeyboard, generation, 3, third.input_seq),
        Err(InputRejection::SequenceViolation)
    );
    assert_eq!(session.last_input_seq(), 1);
    // Delivering the missing event 2 afterwards still works: the gap
    // is closed by delivery, never by skipping.
    assert!(session
        .accept_input(Action::InputKeyboard, generation, 2, second.input_seq)
        .is_ok());
    assert_eq!(session.last_input_seq(), 2);
}

// --- G-12 (ADR-010 §四 U-12): session_id recovery & rebuild -------------
//
// The contract's `recovery_generation_valid` and the real `Session`
// must agree: a failed re-authentication never advances the generation,
// a successful one advances it by exactly one, and the session_id is
// unchanged throughout recovery (U-15).

#[test]
fn g12_generation_contract_and_session_agree() {
    let mut session = reach_transport_lost_here();
    let session_id = session.session_id();
    let old_generation = session.generation();

    // Failed re-authentication: the contract says staying on the old
    // generation is not a recovery, and the Session agrees — the
    // generation does not move and the id does not change.
    assert!(!recovery_generation_valid(old_generation, old_generation));
    session
        .apply(SessionEvent::ReauthenticationStarted)
        .unwrap();
    session.apply(SessionEvent::ReauthenticationFailed).unwrap();
    assert_eq!(session.generation(), old_generation);
    assert_eq!(session.session_id(), session_id);

    // Successful re-authentication: exactly old + 1, same id.
    assert!(recovery_generation_valid(
        old_generation,
        old_generation + 1
    ));
    assert!(!recovery_generation_valid(
        old_generation,
        old_generation + 2
    ));
    session
        .apply(SessionEvent::ReauthenticationStarted)
        .unwrap();
    assert_eq!(
        session.apply(SessionEvent::ReauthenticationSucceeded),
        Ok(SessionState::Authorized)
    );
    assert_eq!(session.generation(), old_generation + 1);
    assert_eq!(session.session_id(), session_id);

    // Closed -> replacement: a fresh Session has a different id and
    // generation 1, and the old id is gone for good.
    session.apply(SessionEvent::ClosedByUser).unwrap();
    let fresh = session.reopen_after_closed().expect("Closed must reopen");
    assert_ne!(fresh.session_id(), session_id);
    assert_eq!(fresh.generation(), 1);
    // A live session cannot be reopened into a second live object.
    let live = reach_input_ready();
    assert_eq!(live.reopen_after_closed(), None);
}

// --- Q-1 (ADR-010 §三): rate-limit rules, contract vs. store -------------
//
// The store must apply exactly the thresholds the contract declares:
// drive each bucket with the contract's own `max_failures` /
// `cooldown_ms` and require the trip to happen exactly there (U-15).
// All times are injected `now_ms` values — a fake clock, never sleep.

#[test]
fn q1_rate_limit_rules_match_contract() {
    // Device registration challenge, per (device, source).
    let rule = RATE_LIMIT_DEVICE_REGISTRATION_CHALLENGE;
    let mut store = RateLimitStore::new();
    for attempt in 1..=rule.max_failures {
        let decision =
            store.record_device_registration_failure("dev-1", "10.0.0.1", u64::from(attempt));
        if attempt < rule.max_failures {
            assert!(decision.is_allowed(), "attempt {attempt} must be allowed");
        } else {
            assert_eq!(
                decision,
                RateLimitDecision::Cooling {
                    retry_after_ms: rule.cooldown_ms
                }
            );
        }
    }
    // Login, per (account, source).
    let rule = RATE_LIMIT_LOGIN_ACCOUNT;
    let mut store = RateLimitStore::new();
    for attempt in 1..=rule.max_failures {
        let decision = store.record_login_failure("acct-1", "10.0.0.2", u64::from(attempt));
        if attempt < rule.max_failures {
            assert!(decision.is_allowed(), "attempt {attempt} must be allowed");
        } else {
            assert_eq!(
                decision,
                RateLimitDecision::Cooling {
                    retry_after_ms: rule.cooldown_ms
                }
            );
        }
    }
    // The IP buckets need a fresh identity per failure so the
    // per-identity bucket never trips first.
    let rule = RATE_LIMIT_DEVICE_REGISTRATION_IP;
    let mut store = RateLimitStore::new();
    for attempt in 1..=rule.max_failures {
        let device = format!("dev-{attempt}");
        let decision =
            store.record_device_registration_failure(&device, "10.0.0.9", u64::from(attempt));
        if attempt < rule.max_failures {
            assert!(decision.is_allowed(), "attempt {attempt} must be allowed");
        } else {
            assert_eq!(
                decision,
                RateLimitDecision::Cooling {
                    retry_after_ms: rule.cooldown_ms
                }
            );
        }
    }
    let rule = RATE_LIMIT_LOGIN_IP;
    let mut store = RateLimitStore::new();
    for attempt in 1..=rule.max_failures {
        let account = format!("acct-{attempt}");
        let decision = store.record_login_failure(&account, "10.0.0.3", u64::from(attempt));
        if attempt < rule.max_failures {
            assert!(decision.is_allowed(), "attempt {attempt} must be allowed");
        } else {
            assert_eq!(
                decision,
                RateLimitDecision::Cooling {
                    retry_after_ms: rule.cooldown_ms
                }
            );
        }
    }
}

//! PROTOCOL-v1 contract tests — executable specification.
//!
//! Source of truth: `docs/PROTOCOL-v1.md` (QFCORE-ADR-002, ruling 2 & 3;
//! QFCORE-ADR-009 §二/§三 for the frozen values).
//!
//! The rules under test live in `qfcore_protocol::contract` (the single
//! definition shared with the Session implementation). These tests check
//! the contract vectors; `tests/session_contract_consistency.rs` checks
//! that the same inputs get the same verdict from the contract and from
//! the real `Session` (ADR-009 §六, U-15).
//!
//! What this is: design-contract and model tests (Sprint 01). It is NOT a
//! real network implementation, NOT cryptographic verification, and passing
//! these tests does NOT mean secure communication is complete.
//!
//! All time values below are LOCAL MONOTONIC seconds (`u64`), never wall
//! clock: a network disconnect must not pause lease/credential timers.
//! Tests use only the local free Rust toolchain; no paid service is used.

use qfcore_protocol::contract::*;

#[test]
fn version_same_major_minor_negotiates_to_peer_minor() {
    assert_eq!(negotiate_version(0, 1), Ok((0, 1)));
    assert_eq!(negotiate_version(0, 0), Ok((0, 0)));
}

#[test]
fn version_peer_newer_minor_negotiates_down_to_local_minor() {
    // Peer speaks 0.9, we only know 0.1: negotiate down, do not reject.
    assert_eq!(negotiate_version(0, 9), Ok((0, 1)));
}

#[test]
fn version_major_mismatch_is_rejected_with_incompatible_version() {
    assert_eq!(
        negotiate_version(1, 0),
        Err("INCOMPATIBLE_VERSION"),
        "major 1 vs local major 0 must be rejected, never downgraded"
    );
}

#[test]
fn version_major_mismatch_rejected_for_any_other_major() {
    assert_eq!(negotiate_version(2, 1), Err("INCOMPATIBLE_VERSION"));
    assert_eq!(negotiate_version(u16::MAX, 0), Err("INCOMPATIBLE_VERSION"));
}

// --- G-09 (ADR-010 §二 A): version field presence -------------------------
//
// Experimental major 0 is legal; a missing version field is illegal.
// The Wire Protocol must NOT be announced as formal 1.0 yet.

#[test]
fn g09_explicit_major_zero_is_accepted() {
    // Current experimental Wire Protocol 0.1: explicit 0 / 1.
    assert_eq!(
        validate_wire_version(WireVersion::present(0, 1)),
        Ok((0, 1))
    );
    // Explicit major 0 with an older minor is also accepted.
    assert_eq!(
        validate_wire_version(WireVersion::present(0, 0)),
        Ok((0, 0))
    );
}

#[test]
fn g09_missing_version_field_is_rejected() {
    // A missing major field must be rejected even though its "value"
    // would default to 0 in plain proto3: absence is not explicit 0.
    assert_eq!(
        validate_wire_version(WireVersion::missing_major(1)),
        Err("INCOMPATIBLE_VERSION")
    );
    assert_eq!(
        validate_wire_version(WireVersion::missing_minor(0)),
        Err("INCOMPATIBLE_VERSION")
    );
    assert_eq!(
        validate_wire_version(WireVersion::missing_both()),
        Err("INCOMPATIBLE_VERSION")
    );
}

#[test]
fn g09_formal_major_one_is_not_announced() {
    // No formal Wire Protocol 1.0 yet: major 1 is incompatible even when
    // both fields are explicitly present.
    assert_eq!(
        validate_wire_version(WireVersion::present(1, 0)),
        Err("INCOMPATIBLE_VERSION")
    );
    assert_eq!(WIRE_MAJOR, 0, "experimental major must stay 0");
}

#[test]
fn g09_newer_minor_negotiates_down_with_presence() {
    // Presence-checked path keeps the negotiate-down rule: peer 0.9
    // negotiates down to local 0.1 instead of being rejected.
    assert_eq!(
        validate_wire_version(WireVersion::present(0, 9)),
        Ok((0, 1))
    );
    // A huge minor value must not truncate through a u16 cast.
    assert_eq!(
        validate_wire_version(WireVersion::present(0, u32::MAX)),
        Ok((0, 1))
    );
}

// --- G-10 (ADR-010 §二 C): recovery failure transfer table (pure) --------

#[test]
fn g10_transient_failure_goes_back_to_transport_lost() {
    use qfcore_protocol::SessionState;
    // First and second consecutive transient failures return to
    // TransportLost; the third closes the session (F-04).
    assert_eq!(
        recovery_transfer(
            SessionState::Recovering,
            RecoveryFailureEvent::TransientFailure,
            0
        ),
        Some(SessionState::TransportLost)
    );
    assert_eq!(
        recovery_transfer(
            SessionState::Recovering,
            RecoveryFailureEvent::TransientFailure,
            1
        ),
        Some(SessionState::TransportLost)
    );
    assert_eq!(
        recovery_transfer(
            SessionState::Recovering,
            RecoveryFailureEvent::TransientFailure,
            2
        ),
        Some(SessionState::Closed)
    );
    // A transient failure is only meaningful while recovering: from any
    // other state it is not a valid transition.
    for state in [
        SessionState::Created,
        SessionState::Authorized,
        SessionState::Connecting,
        SessionState::TransportReady,
        SessionState::FirstFrame,
        SessionState::InputReady,
        SessionState::TransportLost,
        SessionState::Closed,
    ] {
        assert_eq!(
            recovery_transfer(state, RecoveryFailureEvent::TransientFailure, 0),
            None,
            "transient failure from {state:?} must be invalid"
        );
    }
}

#[test]
fn g10_permanent_rejection_and_abort_close_the_session() {
    use qfcore_protocol::SessionState;
    // QFCORE-ADR-013 (G-13-REAUTH-SOURCE): this test keeps its scenario
    // and name, but the expectations are corrected per event.
    // PermanentRejection closes ONLY from Recovering: a rejection answers
    // an in-progress re-authentication, so from TransportLost (or any
    // other state) it is not a valid transition. RecoveryAborted still
    // closes from both loss states (abandonment needs no in-progress
    // re-authentication).
    for (event, closes_from, invalid_from) in [
        (
            RecoveryFailureEvent::PermanentRejection,
            &[SessionState::Recovering][..],
            &[
                SessionState::Created,
                SessionState::Authorized,
                SessionState::Connecting,
                SessionState::TransportReady,
                SessionState::FirstFrame,
                SessionState::InputReady,
                SessionState::TransportLost,
                SessionState::Closed,
            ][..],
        ),
        (
            RecoveryFailureEvent::Aborted,
            &[SessionState::TransportLost, SessionState::Recovering][..],
            &[
                SessionState::Created,
                SessionState::Authorized,
                SessionState::Connecting,
                SessionState::TransportReady,
                SessionState::FirstFrame,
                SessionState::InputReady,
                SessionState::Closed,
            ][..],
        ),
    ] {
        for &state in closes_from {
            assert_eq!(
                recovery_transfer(state, event, 0),
                Some(SessionState::Closed),
                "{event:?} from {state:?} must close"
            );
        }
        for &state in invalid_from {
            assert_eq!(
                recovery_transfer(state, event, 0),
                None,
                "{event:?} from {state:?} must be invalid"
            );
        }
    }
}

#[test]
fn g10_lease_expired_closes_from_any_state() {
    use qfcore_protocol::SessionState;
    // §二 C: LeaseExpired -> any valid session state -> Closed.
    // On an already-Closed session the event is idempotent.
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
        assert_eq!(
            recovery_transfer(state, RecoveryFailureEvent::LeaseExpired, 0),
            Some(SessionState::Closed),
            "lease expiry from {state:?} must close"
        );
    }
}

#[test]
fn g10_transport_loss_only_from_states_with_transport() {
    use qfcore_protocol::SessionState;
    // Created / Authorized hold no transport yet; TransportLost /
    // Recovering / Closed are not fresh losses.
    for state in [
        SessionState::Connecting,
        SessionState::TransportReady,
        SessionState::FirstFrame,
        SessionState::InputReady,
    ] {
        assert!(
            transport_lost_triggerable(state),
            "{state:?} holds a transport and may detect its loss"
        );
    }
    for state in [
        SessionState::Created,
        SessionState::Authorized,
        SessionState::TransportLost,
        SessionState::Recovering,
        SessionState::Closed,
    ] {
        assert!(
            !transport_lost_triggerable(state),
            "{state:?} must not trigger TransportLostDetected"
        );
    }
}

#[test]
fn frame_length_zero_declared_is_rejected() {
    // ADR-009 §三 (U-09): zero length is MALFORMED_FRAME, not POLICY_DENIED.
    assert_eq!(check_frame_length(0, 0), Err("MALFORMED_FRAME"));
}

#[test]
fn frame_length_over_one_mib_is_rejected_with_frame_too_large() {
    assert_eq!(
        check_frame_length(MAX_MESSAGE_BYTES + 1, MAX_MESSAGE_BYTES + 1),
        Err("FRAME_TOO_LARGE"),
        "oversize length prefix must be rejected before any buffer is allocated"
    );
}

#[test]
fn frame_length_exactly_one_mib_is_accepted() {
    assert_eq!(
        check_frame_length(MAX_MESSAGE_BYTES, MAX_MESSAGE_BYTES),
        Ok(())
    );
}

#[test]
fn frame_length_declared_mismatch_with_actual_is_rejected() {
    // Truncated frame: declared 100 bytes, only 50 arrived.
    // ADR-009 §三 (U-09): declared != actual is MALFORMED_FRAME.
    assert_eq!(check_frame_length(100, 50), Err("MALFORMED_FRAME"));
    // Trailing garbage: declared 100 bytes, 120 arrived.
    assert_eq!(check_frame_length(100, 120), Err("MALFORMED_FRAME"));
}

#[test]
fn control_payload_over_64kib_is_rejected() {
    // ADR-009 §三 (U-09): control payload over 64 KiB is FRAME_TOO_LARGE.
    assert_eq!(
        check_control_payload_len(CONTROL_PAYLOAD_MAX_BYTES + 1),
        Err("FRAME_TOO_LARGE")
    );
    assert_eq!(check_control_payload_len(CONTROL_PAYLOAD_MAX_BYTES), Ok(()));
}

#[test]
fn seq_first_frame_must_be_zero() {
    assert_eq!(check_seq(None, 0), Ok(0));
    assert_eq!(
        check_seq(None, 1),
        Err("SEQUENCE_VIOLATION"),
        "a generation must start at seq 0"
    );
}

#[test]
fn seq_strictly_increasing_frames_are_accepted() {
    let mut last = None;
    for expected in 0..5u64 {
        last = Some(check_seq(last, expected).unwrap());
    }
    assert_eq!(last, Some(4));
}

#[test]
fn seq_old_sequence_number_is_rejected() {
    let last = Some(7u64);
    assert_eq!(check_seq(last, 7), Err("SEQUENCE_VIOLATION"));
    assert_eq!(check_seq(last, 3), Err("SEQUENCE_VIOLATION"));
    assert_eq!(check_seq(last, 0), Err("SEQUENCE_VIOLATION"));
}

#[test]
fn seq_gap_is_rejected() {
    // Control channel never guesses a missing frame's contents.
    assert_eq!(check_seq(Some(4), 6), Err("SEQUENCE_VIOLATION"));
    assert_eq!(check_seq(Some(4), 100), Err("SEQUENCE_VIOLATION"));
}

#[test]
fn nonce_duplicate_within_window_is_rejected() {
    let mut window = NonceWindow::new(0);
    assert_eq!(window.observe(0xAAAA, 1000), Ok(()));
    assert_eq!(
        window.observe(0xAAAA, 1001),
        Err("NONCE_REPLAY"),
        "same nonce twice in one generation is a replay"
    );
    // A different nonce is fine.
    assert_eq!(window.observe(0xBBBB, 1001), Ok(()));
}

#[test]
fn nonce_same_value_at_exactly_300_seconds_is_still_rejected() {
    // ADR-009 F-06 (U-08): at exactly 300 s the record is still retained
    // and reuse is still a replay. The old test asserted the opposite.
    let mut window = NonceWindow::new(0);
    assert_eq!(window.observe(0xAAAA, 1000), Ok(()));
    assert_eq!(
        window.observe(0xAAAA, 1000 + NONCE_RETENTION_SECS),
        Err("NONCE_REPLAY")
    );
}

#[test]
fn nonce_same_value_after_retention_expiry_is_accepted() {
    let mut window = NonceWindow::new(0);
    assert_eq!(window.observe(0xAAAA, 1000), Ok(()));
    // Only past the retention window may the record be pruned.
    assert_eq!(
        window.observe(0xAAAA, 1000 + NONCE_RETENTION_SECS + 1),
        Ok(())
    );
}

#[test]
fn nonce_window_prunes_entries_older_than_five_minutes() {
    let mut window = NonceWindow::new(0);
    assert_eq!(window.observe(0xAAAA, 1000), Ok(()));
    assert_eq!(window.observe(0xBBBB, 1000), Ok(()));
    assert_eq!(window.len(), 2);
    // Observing a new nonce 301 s later prunes both old entries.
    assert_eq!(
        window.observe(0xCCCC, 1000 + NONCE_RETENTION_SECS + 1),
        Ok(())
    );
    assert_eq!(window.len(), 1);
}

#[test]
fn nonce_same_value_in_new_generation_is_accepted() {
    let mut window = NonceWindow::new(0);
    assert_eq!(window.observe(0xAAAA, 1000), Ok(()));
    window.rotate_generation(1);
    assert!(
        window.is_empty(),
        "generation rotation voids old nonce records"
    );
    assert_eq!(window.observe(0xAAAA, 1001), Ok(()));
}

#[test]
fn lease_valid_before_30_seconds() {
    assert!(!lease_expired(1000, 1029));
    assert!(!lease_expired(1000, 1000));
}

#[test]
fn lease_expires_at_exactly_30_seconds() {
    assert!(
        lease_expired(1000, 1030),
        "at exactly LEASE_MAX_SECS the lease is expired and control must stop"
    );
    assert!(lease_expired(1000, 1031));
}

#[test]
fn lease_renewal_due_at_10_seconds_not_before() {
    assert!(!lease_renewal_due(1000, 1009));
    assert!(lease_renewal_due(1000, 1010));
    assert!(lease_renewal_due(1000, 1020));
    assert!(
        !lease_renewal_due(1000, 1030),
        "at expiry there is nothing left to renew"
    );
}

#[test]
fn lease_clock_is_monotonic_disconnect_does_not_pause_it() {
    // The model takes only monotonic seconds: whether the network was up or
    // down during [1000, 1035] cannot change the verdict — the lease died
    // at 1030 either way. A wall-clock jump must never enter this function.
    let issued_at = 1000u64;
    let now_after_disconnect = 1035u64;
    assert!(lease_expired(issued_at, now_after_disconnect));
    assert!(!lease_renewal_due(issued_at, now_after_disconnect));
}

#[test]
fn registration_challenge_expires_after_60_seconds() {
    assert!(credential_valid(1000, 1059, REGISTRATION_CHALLENGE_SECS));
    assert!(!credential_valid(
        1000,
        1000 + REGISTRATION_CHALLENGE_SECS,
        REGISTRATION_CHALLENGE_SECS
    ));
    assert_eq!(REGISTRATION_CHALLENGE_SECS, 60);
}

#[test]
fn connect_credential_expires_after_120_seconds() {
    assert!(credential_valid(1000, 1119, CONNECT_CREDENTIAL_MAX_SECS));
    assert!(!credential_valid(
        1000,
        1000 + CONNECT_CREDENTIAL_MAX_SECS,
        CONNECT_CREDENTIAL_MAX_SECS
    ));
    assert_eq!(CONNECT_CREDENTIAL_MAX_SECS, 120);
}

#[test]
fn connect_and_registration_constants_match_ruling() {
    assert_eq!(LEASE_MAX_SECS, 30);
    assert_eq!(RENEW_INTERVAL_SECS, 10);
    assert_eq!(NONCE_RETENTION_SECS, 300);
}

#[test]
fn error_code_table_covers_all_sixteen_required_codes() {
    for code in REQUIRED_ERROR_CODES {
        assert!(
            error_retryable(code).is_some(),
            "required error code {code} is missing from the table"
        );
    }
    assert_eq!(REQUIRED_ERROR_CODES.len(), 16);
    assert_eq!(error_retryable("NOT_A_REAL_CODE"), None);
}

#[test]
fn error_code_retryable_flags_match_spec() {
    // Non-retryable: must re-authorize / upgrade / fix the sender.
    for code in [
        "AUTH_REQUIRED",
        "DEVICE_REVOKED",
        "SESSION_EXPIRED",
        "POLICY_DENIED",
        "INCOMPATIBLE_VERSION",
        "NONCE_REPLAY",
        "SEQUENCE_VIOLATION",
        "LEASE_EXPIRED",
        "RECOVERY_DENIED",
        "FRAME_TOO_LARGE",
        "MALFORMED_FRAME",
        "MANIFEST_CONFLICT",
    ] {
        assert_eq!(
            error_retryable(code),
            Some(false),
            "{code} must not be retried"
        );
    }
    // Retryable: re-send after InputReady, reconnect, or run §11 recovery.
    for code in [
        "INPUT_NOT_READY",
        "TRANSPORT_LOST",
        "FRAME_TIMEOUT",
        "CHUNK_HASH_MISMATCH",
    ] {
        assert_eq!(
            error_retryable(code),
            Some(true),
            "{code} must be retryable"
        );
    }
}

#[test]
fn recovery_old_generation_credential_is_invalid() {
    // Session recovered from generation 3 to generation 4: anything stamped
    // with generation 3 is void, even if its lease/nonce would otherwise pass.
    let current_generation = 4u64;
    assert!(!generation_accepted(current_generation, 3));
    assert!(!generation_accepted(current_generation, 5));
    assert!(generation_accepted(current_generation, 4));
}

#[test]
fn recovery_new_generation_sequence_restarts_at_zero() {
    // New generation, new seq space: seq must restart at 0, never continue
    // the old generation's numbering.
    assert_eq!(check_seq(None, 0), Ok(0));
    assert_eq!(
        check_seq(None, 41),
        Err("SEQUENCE_VIOLATION"),
        "old-generation seq must not continue into the new generation"
    );
}

#[test]
fn recovery_requires_generation_increment_by_one() {
    assert!(recovery_generation_valid(3, 4));
    assert!(
        !recovery_generation_valid(3, 3),
        "same generation is not a recovery"
    );
    assert!(
        !recovery_generation_valid(3, 5),
        "skipping a generation is not a recovery"
    );
}

#[test]
fn dangerous_unconfirmed_operation_must_not_auto_replay() {
    // Mouse click / text submit / automation.execute with no execution
    // receipt: never auto-replayed after a disconnect.
    assert!(!may_auto_replay(false, true));
}

#[test]
fn confirmed_or_benign_operation_replay_rule() {
    // Confirmed dangerous operation: the sender may re-issue it explicitly.
    assert!(may_auto_replay(true, true));
    // Benign idempotent frame (e.g. droppable mouse move): replay allowed.
    assert!(may_auto_replay(false, false));
}

#[test]
fn input_seq_first_must_be_one() {
    assert_eq!(check_input_seq(0, 1), Ok(1));
    assert_eq!(
        check_input_seq(0, 0),
        Err("SEQUENCE_VIOLATION"),
        "input_seq 0 is never a first input (frame_seq starts at 0, input_seq at 1)"
    );
    assert_eq!(
        check_input_seq(0, 2),
        Err("SEQUENCE_VIOLATION"),
        "first input must be exactly 1, not a gap"
    );
}

#[test]
fn input_seq_strictly_continuous() {
    assert_eq!(check_input_seq(1, 2), Ok(2));
    assert_eq!(check_input_seq(2, 2), Err("SEQUENCE_VIOLATION"));
    assert_eq!(check_input_seq(2, 1), Err("SEQUENCE_VIOLATION"));
    assert_eq!(check_input_seq(1, 5), Err("SEQUENCE_VIOLATION"));
}

#[test]
fn input_seq_overflow_does_not_wrap() {
    assert_eq!(
        check_input_seq(u64::MAX, 0),
        Err("SEQUENCE_VIOLATION"),
        "no successor exists for u64::MAX; it must not wrap to 0"
    );
}

// --- G-11 (ADR-010 §二 D): pre-numbering pointer-move merge (pure) --------

#[test]
fn g11_pointer_moves_merge_into_one_delta() {
    // Merging is pure addition of unsent deltas: three raw moves become
    // one delta, submitted as a single numbered event.
    assert_eq!(merge_pointer_moves(&[(10, 0), (0, 5), (-3, 2)]), (7, 7));
    assert_eq!(merge_pointer_moves(&[]), (0, 0));
    assert_eq!(merge_pointer_moves(&[(5, -5)]), (5, -5));
}

#[test]
fn g11_pointer_move_merge_saturates_instead_of_wrapping() {
    assert_eq!(
        merge_pointer_moves(&[(i32::MAX, i32::MIN), (1, -1)]),
        (i32::MAX, i32::MIN)
    );
}

// --- Q-1 (ADR-010 §三): rate-limit rule values ----------------------------
//
// The four buckets, exactly as frozen by the ruling. The store tests
// prove the behaviour; these lock the numbers at the contract layer.

#[test]
fn q1_rate_limit_rule_values_match_ruling() {
    // Device registration challenge, same device + source: 10 min / 5 /
    // cool 15 min / alert 3.
    assert_eq!(RATE_LIMIT_DEVICE_REGISTRATION_CHALLENGE.window_ms, 600_000);
    assert_eq!(RATE_LIMIT_DEVICE_REGISTRATION_CHALLENGE.max_failures, 5);
    assert_eq!(
        RATE_LIMIT_DEVICE_REGISTRATION_CHALLENGE.cooldown_ms,
        900_000
    );
    assert_eq!(RATE_LIMIT_DEVICE_REGISTRATION_CHALLENGE.alert_threshold, 3);
    // Device registration, same IP: 10 min / 20 / cool 10 min / alert 10.
    assert_eq!(RATE_LIMIT_DEVICE_REGISTRATION_IP.window_ms, 600_000);
    assert_eq!(RATE_LIMIT_DEVICE_REGISTRATION_IP.max_failures, 20);
    assert_eq!(RATE_LIMIT_DEVICE_REGISTRATION_IP.cooldown_ms, 600_000);
    assert_eq!(RATE_LIMIT_DEVICE_REGISTRATION_IP.alert_threshold, 10);
    // Login, same account + source: 15 min / 5 / cool 15 min / alert 3.
    assert_eq!(RATE_LIMIT_LOGIN_ACCOUNT.window_ms, 900_000);
    assert_eq!(RATE_LIMIT_LOGIN_ACCOUNT.max_failures, 5);
    assert_eq!(RATE_LIMIT_LOGIN_ACCOUNT.cooldown_ms, 900_000);
    assert_eq!(RATE_LIMIT_LOGIN_ACCOUNT.alert_threshold, 3);
    // Login, same IP: 10 min / 30 / cool 10 min / alert 10.
    assert_eq!(RATE_LIMIT_LOGIN_IP.window_ms, 600_000);
    assert_eq!(RATE_LIMIT_LOGIN_IP.max_failures, 30);
    assert_eq!(RATE_LIMIT_LOGIN_IP.cooldown_ms, 600_000);
    assert_eq!(RATE_LIMIT_LOGIN_IP.alert_threshold, 10);
}

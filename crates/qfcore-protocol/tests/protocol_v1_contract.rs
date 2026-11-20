//! PROTOCOL-v1 contract tests — executable specification.
//!
//! Source of truth: `docs/PROTOCOL-v1.md` (QFCORE-ADR-002, ruling 2 & 3).
//! This file is SELF-CONTAINED: every rule it checks is implemented here as
//! pure functions over plain values. It deliberately does NOT import
//! `qfcore_protocol::Session` — another line is concurrently extending
//! `src/lib.rs`, and this contract must keep compiling and passing
//! regardless of that work in progress.
//!
//! What this is: design-contract and model tests (Sprint 01). It is NOT a
//! real network implementation, NOT cryptographic verification, and passing
//! these tests does NOT mean secure communication is complete.
//!
//! All time values below are LOCAL MONOTONIC seconds (`u64`), never wall
//! clock: a network disconnect must not pause lease/credential timers.
//! Tests use only the local free Rust toolchain; no paid service is used.

// ---------------------------------------------------------------------------
// Constants — must match docs/PROTOCOL-v1.md §1 exactly.
// ---------------------------------------------------------------------------

/// Single frame total length limit, header included (PROTOCOL-v1 §2.2).
pub const MAX_MESSAGE_BYTES: usize = 1_048_576;
/// Tighter payload limit for control / handshake / authorization frames.
pub const CONTROL_PAYLOAD_MAX_BYTES: usize = 65_536;
/// Current experimental wire version (NOT a released Wire Protocol 1.0).
pub const WIRE_MAJOR: u16 = 0;
pub const WIRE_MINOR: u16 = 1;
/// Active session authorization lease, max (ADR-002 ruling 5).
pub const LEASE_MAX_SECS: u64 = 30;
/// Lease renewal attempt interval.
pub const RENEW_INTERVAL_SECS: u64 = 10;
/// Nonce records retained at least this long, within a session generation.
pub const NONCE_RETENTION_SECS: u64 = 300;
/// Device registration challenge validity, single use.
pub const REGISTRATION_CHALLENGE_SECS: u64 = 60;
/// Connect authorization credential max validity, single use.
pub const CONNECT_CREDENTIAL_MAX_SECS: u64 = 120;
/// Connect timeout (initial design value).
pub const CONNECT_TIMEOUT_SECS: u64 = 30;
/// First-frame timeout (initial design value).
pub const FIRST_FRAME_TIMEOUT_SECS: u64 = 15;
/// Idle timeout (initial design value).
pub const IDLE_TIMEOUT_SECS: u64 = 120;

// ---------------------------------------------------------------------------
// §3 — Version compatibility.
// ---------------------------------------------------------------------------

/// Negotiate a wire version with a peer.
///
/// * major mismatch -> `Err("INCOMPATIBLE_VERSION")`, no downgrade, no retry.
/// * same major, peer minor newer -> negotiate down to our minor.
/// * same major, peer minor older-or-equal -> use the peer minor.
pub fn negotiate_version(peer_major: u16, peer_minor: u16) -> Result<(u16, u16), &'static str> {
    if peer_major != WIRE_MAJOR {
        return Err("INCOMPATIBLE_VERSION");
    }
    Ok((WIRE_MAJOR, peer_minor.min(WIRE_MINOR)))
}

// ---------------------------------------------------------------------------
// §2.2 — Frame length validation.
// ---------------------------------------------------------------------------

/// Validate a frame length prefix BEFORE allocating a payload buffer.
///
/// `declared_len` is the length prefix value; `actual_len` is the number of
/// bytes that actually arrived.
pub fn check_frame_length(declared_len: usize, actual_len: usize) -> Result<(), &'static str> {
    if declared_len == 0 {
        return Err("POLICY_DENIED");
    }
    if declared_len > MAX_MESSAGE_BYTES {
        return Err("FRAME_TOO_LARGE");
    }
    if declared_len != actual_len {
        return Err("POLICY_DENIED");
    }
    Ok(())
}

/// Tighter payload limit for control / handshake / authorization frames.
pub fn check_control_payload_len(payload_len: usize) -> Result<(), &'static str> {
    if payload_len > CONTROL_PAYLOAD_MAX_BYTES {
        return Err("POLICY_DENIED");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// §9 — Sequence numbers: strict, contiguous, per direction, per generation.
// ---------------------------------------------------------------------------

/// Check one incoming control-frame `seq` against the last accepted one.
///
/// First frame of a generation must be `seq == 0`; afterwards exactly
/// `last_seen + 1`. Old numbers and gaps are both rejected: the control
/// channel never guesses the contents of a missing frame.
pub fn check_seq(last_seen: Option<u64>, incoming: u64) -> Result<u64, &'static str> {
    match last_seen {
        None => {
            if incoming == 0 {
                Ok(0)
            } else {
                Err("SEQUENCE_VIOLATION")
            }
        }
        Some(last) => {
            if incoming == last + 1 {
                Ok(incoming)
            } else {
                Err("SEQUENCE_VIOLATION")
            }
        }
    }
}

// ---------------------------------------------------------------------------
// §9 — Nonce window: nonce + seq + generation triple check (nonce part).
// ---------------------------------------------------------------------------

/// Minimal in-memory nonce window for one session generation.
///
/// Entries older than `NONCE_RETENTION_SECS` are pruned on observation.
/// A generation rotation discards every entry: old-generation nonces must
/// never be accepted in the new generation.
#[derive(Debug, Default)]
pub struct NonceWindow {
    pub generation: u64,
    entries: Vec<(u128, u64)>, // (nonce, seen_at_mono_secs)
}

impl NonceWindow {
    pub fn new(generation: u64) -> Self {
        Self {
            generation,
            entries: Vec::new(),
        }
    }

    /// Observe a nonce at monotonic time `now_mono_secs`.
    /// Duplicate inside the retention window -> `Err("NONCE_REPLAY")`.
    pub fn observe(&mut self, nonce: u128, now_mono_secs: u64) -> Result<(), &'static str> {
        self.entries
            .retain(|(_, seen_at)| now_mono_secs.saturating_sub(*seen_at) < NONCE_RETENTION_SECS);
        if self.entries.iter().any(|(n, _)| *n == nonce) {
            return Err("NONCE_REPLAY");
        }
        self.entries.push((nonce, now_mono_secs));
        Ok(())
    }

    /// Rotate to a new session generation: all old nonce records are void.
    pub fn rotate_generation(&mut self, new_generation: u64) {
        self.generation = new_generation;
        self.entries.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ---------------------------------------------------------------------------
// §7 / §8 — Timeouts and single-use credential validity (monotonic clock).
// ---------------------------------------------------------------------------

/// True once `elapsed >= LEASE_MAX_SECS`: the lease is expired and control
/// MUST be force-stopped. The disconnect state plays no role here on
/// purpose: a network loss must not pause this timer.
pub fn lease_expired(issued_at_mono_secs: u64, now_mono_secs: u64) -> bool {
    now_mono_secs.saturating_sub(issued_at_mono_secs) >= LEASE_MAX_SECS
}

/// True once a renewal attempt is due (every `RENEW_INTERVAL_SECS`) and the
/// lease has not yet expired.
pub fn lease_renewal_due(issued_at_mono_secs: u64, now_mono_secs: u64) -> bool {
    let elapsed = now_mono_secs.saturating_sub(issued_at_mono_secs);
    (RENEW_INTERVAL_SECS..LEASE_MAX_SECS).contains(&elapsed)
}

/// Generic single-use credential validity: valid while `elapsed < max_secs`.
/// Used for the registration challenge (60 s) and the connect credential
/// (120 s). Expiry is exclusive: at exactly `max_secs` it is expired.
pub fn credential_valid(issued_at_mono_secs: u64, now_mono_secs: u64, max_secs: u64) -> bool {
    now_mono_secs.saturating_sub(issued_at_mono_secs) < max_secs
}

// ---------------------------------------------------------------------------
// §4 / §11 — Session generation binding and recovery.
// ---------------------------------------------------------------------------

/// A frame/credential is accepted only when its generation equals the
/// session's current generation. After recovery the old generation is void.
pub fn generation_accepted(current_generation: u64, presented_generation: u64) -> bool {
    current_generation == presented_generation
}

/// Recovery must move to exactly the next generation (`old + 1`).
pub fn recovery_generation_valid(old_generation: u64, new_generation: u64) -> bool {
    new_generation == old_generation + 1
}

/// Dangerous operations (automation.execute, file.write, clipboard.write,
/// mouse click, text submit, ...) must NOT be auto-replayed while their
/// execution state is unconfirmed. Only a confirmed operation, or a benign
/// (idempotent / droppable) frame, may be replayed.
pub fn may_auto_replay(operation_confirmed: bool, is_dangerous: bool) -> bool {
    operation_confirmed || !is_dangerous
}

// ---------------------------------------------------------------------------
// §8 — Error-code table: trigger -> retryable?
// ---------------------------------------------------------------------------

/// Retryability per PROTOCOL-v1 §8. `None` means "not a defined code".
/// `TRANSPORT_LOST` is retryable only via the §11 recovery flow with a new
/// generation, never by re-sending on the dead channel.
pub fn error_retryable(code: &str) -> Option<bool> {
    match code {
        "AUTH_REQUIRED" => Some(false),
        "DEVICE_REVOKED" => Some(false),
        "SESSION_EXPIRED" => Some(false),
        "INPUT_NOT_READY" => Some(true),
        "TRANSPORT_LOST" => Some(true),
        "FRAME_TIMEOUT" => Some(true),
        "POLICY_DENIED" => Some(false),
        "INCOMPATIBLE_VERSION" => Some(false),
        "NONCE_REPLAY" => Some(false),
        "SEQUENCE_VIOLATION" => Some(false),
        "LEASE_EXPIRED" => Some(false),
        "RECOVERY_DENIED" => Some(false),
        "FRAME_TOO_LARGE" => Some(false),
        "MALFORMED_FRAME" => Some(false),
        _ => None,
    }
}

/// The twelve mandatory error codes from PROTOCOL-v1 §8.
pub const REQUIRED_ERROR_CODES: [&str; 12] = [
    "AUTH_REQUIRED",
    "DEVICE_REVOKED",
    "SESSION_EXPIRED",
    "INPUT_NOT_READY",
    "TRANSPORT_LOST",
    "FRAME_TIMEOUT",
    "POLICY_DENIED",
    "INCOMPATIBLE_VERSION",
    "NONCE_REPLAY",
    "SEQUENCE_VIOLATION",
    "LEASE_EXPIRED",
    "RECOVERY_DENIED",
];

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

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

#[test]
fn frame_length_zero_declared_is_rejected() {
    assert_eq!(check_frame_length(0, 0), Err("POLICY_DENIED"));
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
    assert_eq!(check_frame_length(100, 50), Err("POLICY_DENIED"));
    // Trailing garbage: declared 100 bytes, 120 arrived.
    assert_eq!(check_frame_length(100, 120), Err("POLICY_DENIED"));
}

#[test]
fn control_payload_over_64kib_is_rejected() {
    assert_eq!(
        check_control_payload_len(CONTROL_PAYLOAD_MAX_BYTES + 1),
        Err("POLICY_DENIED")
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
fn nonce_same_value_after_retention_expiry_is_accepted() {
    let mut window = NonceWindow::new(0);
    assert_eq!(window.observe(0xAAAA, 1000), Ok(()));
    // Exactly NONCE_RETENTION_SECS later the old record has expired.
    assert_eq!(window.observe(0xAAAA, 1000 + NONCE_RETENTION_SECS), Ok(()));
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
fn error_code_table_covers_all_twelve_required_codes() {
    for code in REQUIRED_ERROR_CODES {
        assert!(
            error_retryable(code).is_some(),
            "required error code {code} is missing from the table"
        );
    }
    assert_eq!(REQUIRED_ERROR_CODES.len(), 12);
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
    ] {
        assert_eq!(
            error_retryable(code),
            Some(false),
            "{code} must not be retried"
        );
    }
    // Retryable: re-send after InputReady, reconnect, or run §11 recovery.
    for code in ["INPUT_NOT_READY", "TRANSPORT_LOST", "FRAME_TIMEOUT"] {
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

//! PROTOCOL-v1 contract — executable specification (pure functions).
//!
//! Source of truth: `docs/PROTOCOL-v1.md` (QFCORE-ADR-002, ruling 2 & 3;
//! QFCORE-ADR-009 §二/§三 for the frozen values).
//!
//! These are the *contract* implementations of the protocol rules: pure
//! functions over plain values. They are the single definition used by
//! both the contract tests (`tests/protocol_v1_contract.rs`) and the
//! consistency tests (`tests/session_contract_consistency.rs`), which run
//! the same inputs through the contract and through the real `Session`
//! and require the same verdict (ADR-009 §六; U-15: the old
//! self-contained copy drifted from the Session — U-02/U-08/U-09/U-13
//! were all symptoms of that split).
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
    // Single implementation: crate::frame (ADR-009 §三 frozen split).
    // Zero length / declared != actual -> MALFORMED_FRAME (not
    // POLICY_DENIED); over 1 MiB -> FRAME_TOO_LARGE.
    crate::frame::check_frame_length(declared_len, actual_len).map_err(|err| err.error_code())
}

/// Tighter payload limit for control / handshake / authorization frames.
pub fn check_control_payload_len(payload_len: usize) -> Result<(), &'static str> {
    // Single implementation: crate::frame. Over 64 KiB -> FRAME_TOO_LARGE
    // (ADR-009 §三), not POLICY_DENIED.
    crate::frame::check_control_payload_len(payload_len).map_err(|err| err.error_code())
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
            // checked_add: at u64::MAX there is no successor; it must not
            // wrap (and must not panic in debug builds).
            match last.checked_add(1) {
                Some(expected) if incoming == expected => Ok(incoming),
                _ => Err("SEQUENCE_VIOLATION"),
            }
        }
    }
}

/// Check one incoming *input* `seq` against the last accepted one
/// (ADR-009 §三: `input_seq` is a separate namespace from `frame_seq`).
///
/// First input of a generation must be `input_seq == 1`; afterwards
/// exactly `last_seen + 1`. Old numbers, repeats and gaps are all
/// rejected. `last_seen` is the last *accepted* input (0 before any).
pub fn check_input_seq(last_seen: u64, incoming: u64) -> Result<u64, &'static str> {
    match last_seen.checked_add(1) {
        Some(expected) if incoming == expected => Ok(incoming),
        _ => Err("SEQUENCE_VIOLATION"),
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
        // Retain entries whose age is <= the window: at exactly
        // NONCE_RETENTION_SECS the record is still retained and reuse is
        // still a replay (ADR-009 F-06; U-08: the old `<` let a nonce be
        // reused at exactly 300 s).
        self.entries
            .retain(|(_, seen_at)| now_mono_secs.saturating_sub(*seen_at) <= NONCE_RETENTION_SECS);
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
        "FRAME_TOO_LARGE" => Some(false),
        "MALFORMED_FRAME" => Some(false),
        "INCOMPATIBLE_VERSION" => Some(false),
        "NONCE_REPLAY" => Some(false),
        "SEQUENCE_VIOLATION" => Some(false),
        "LEASE_EXPIRED" => Some(false),
        "RECOVERY_DENIED" => Some(false),
        _ => None,
    }
}

/// The fourteen mandatory error codes from PROTOCOL-v1 §8
/// (twelve original + FRAME_TOO_LARGE + MALFORMED_FRAME).
pub const REQUIRED_ERROR_CODES: [&str; 14] = [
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
    "FRAME_TOO_LARGE",
    "MALFORMED_FRAME",
];

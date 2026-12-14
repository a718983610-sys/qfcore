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
/// Sub-limit for the inner Control Protobuf message ONLY
/// (QFCORE-G2-001 §四, reading B; ADR-003 §2.5): a
/// `message_type=CONTROL` inner message whose encoded length exceeds
/// 65,536 bytes is `FRAME_TOO_LARGE`. Handshake / Authorization /
/// Error are NOT subject to this sub-limit.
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
///
/// This takes already-present values. Callers that receive a raw
/// `Envelope` / `Handshake` must first run [`validate_wire_version`]
/// (ADR-010 G-09): a missing version field is itself incompatible, and
/// a plain `u16` cannot express "field absent".
pub fn negotiate_version(peer_major: u16, peer_minor: u16) -> Result<(u16, u16), &'static str> {
    if peer_major != WIRE_MAJOR {
        return Err("INCOMPATIBLE_VERSION");
    }
    Ok((WIRE_MAJOR, peer_minor.min(WIRE_MINOR)))
}

// ---------------------------------------------------------------------------
// §3 — Version field presence (ADR-010 G-09).
// ---------------------------------------------------------------------------

/// Wire version as carried on an `Envelope` / `Handshake`.
///
/// ADR-010 G-09: the proto3 `optional` scalar preserves field presence,
/// so an explicitly-sent major 0 is distinguishable from a missing
/// field. This struct models that presence in the Rust layer: `None`
/// means the field was absent on the wire.
///
/// This is a MODEL-ONLY presence struct, not a protobuf codec.
/// `proto/qfcore/v1/core.proto` is currently documentation-only and is
/// NOT compiled into Rust (no `build.rs`, no prost/protobuf dependency
/// anywhere in the workspace); the presence semantics live here until
/// real code generation lands. Nothing here claims the wire codec exists.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct WireVersion {
    /// `protocol_major` if present on the wire, else `None`.
    pub major: Option<u32>,
    /// `protocol_minor` if present on the wire, else `None`.
    pub minor: Option<u32>,
}

impl WireVersion {
    /// Build from explicitly present fields (both carried on the wire).
    pub const fn present(major: u32, minor: u32) -> Self {
        Self {
            major: Some(major),
            minor: Some(minor),
        }
    }

    /// Build with the major field absent (the G-09 rejection case).
    pub const fn missing_major(minor: u32) -> Self {
        Self {
            major: None,
            minor: Some(minor),
        }
    }

    /// Build with the minor field absent (the G-09 rejection case).
    pub const fn missing_minor(major: u32) -> Self {
        Self {
            major: Some(major),
            minor: None,
        }
    }

    /// Build with both version fields absent.
    pub const fn missing_both() -> Self {
        Self {
            major: None,
            minor: None,
        }
    }
}

/// Validate a peer's declared wire version, presence included.
///
/// * either field missing -> `Err("INCOMPATIBLE_VERSION")`;
/// * major != experimental 0 -> `Err("INCOMPATIBLE_VERSION")` — the Wire
///   Protocol must NOT be announced as formal 1.0 yet;
/// * same major 0, peer minor newer -> negotiate down to our minor;
/// * same major 0, peer minor older-or-equal -> use the peer minor.
///
/// Explicit major 0 is legal (the current experimental Wire Protocol
/// is 0.1); a missing major field is not.
pub fn validate_wire_version(version: WireVersion) -> Result<(u16, u16), &'static str> {
    let major = version.major.ok_or("INCOMPATIBLE_VERSION")?;
    let minor = version.minor.ok_or("INCOMPATIBLE_VERSION")?;
    if major != u32::from(WIRE_MAJOR) {
        return Err("INCOMPATIBLE_VERSION");
    }
    let negotiated_minor = if minor > u32::from(WIRE_MINOR) {
        WIRE_MINOR
    } else {
        // `minor <= WIRE_MINOR <= u16::MAX` here, so the cast is exact.
        minor as u16
    };
    Ok((WIRE_MAJOR, negotiated_minor))
}

// ---------------------------------------------------------------------------
// §2.2 — Frame length validation.
// ---------------------------------------------------------------------------

/// Validate a frame length prefix BEFORE allocating a payload buffer.
///
/// `declared_len` / `actual_len` are TOTAL wire-frame lengths
/// (4-byte prefix + `Envelope` bytes); the envelope-only bound
/// (`L <= 1_048_572`) lives in the frame-prefix check.
pub fn check_frame_length(declared_len: usize, actual_len: usize) -> Result<(), &'static str> {
    // Single implementation: crate::frame (ADR-009 §三 frozen split).
    // Zero length / declared != actual -> MALFORMED_FRAME (not
    // POLICY_DENIED); over 1 MiB -> FRAME_TOO_LARGE.
    crate::frame::check_frame_length(declared_len, actual_len).map_err(|err| err.error_code())
}

/// Sub-limit for the inner Control Protobuf message ONLY
/// (QFCORE-G2-001 §四, reading B). `payload_len` is the full encoded
/// length of a `message_type=CONTROL` inner message; Handshake /
/// Authorization / Error must NOT be passed here.
pub fn check_control_payload_len(payload_len: usize) -> Result<(), &'static str> {
    // Single implementation: crate::frame. Inner Control message
    // over 64 KiB -> FRAME_TOO_LARGE (ADR-009 §三), not POLICY_DENIED.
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

/// Merge unsent pointer-move deltas into one delta (ADR-010 G-11).
///
/// Coalescing is only legal BEFORE an `input_seq` is assigned: the
/// merged delta is submitted as a single numbered input event, so no
/// sequence number is ever skipped. Saturating addition keeps an
/// extreme delta from wrapping. This is the single definition shared
/// with [`crate::InputSequencer`]; the consistency tests compare both.
/// An empty list merges to the zero delta.
pub fn merge_pointer_moves(moves: &[(i32, i32)]) -> (i32, i32) {
    moves.iter().fold((0i32, 0i32), |(dx, dy), &(mx, my)| {
        (dx.saturating_add(mx), dy.saturating_add(my))
    })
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
// §11 — Recovery failure classification (ADR-010 G-10, §二 C).
// ---------------------------------------------------------------------------

/// One recovery-failure event in the ADR-010 §二 C transfer table.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum RecoveryFailureEvent {
    /// Temporary network / handshake transport failure
    /// (`ReauthenticationFailed`).
    TransientFailure,
    /// Permanent identity / authorization rejection
    /// (`ReauthenticationRejected`).
    PermanentRejection,
    /// Attempts exhausted or recovery actively abandoned
    /// (`RecoveryAborted`).
    Aborted,
    /// Lease timer fired (or expiry detected on use).
    LeaseExpired,
}

/// Pure transfer table for recovery failures (ADR-010 §二 C;
/// QFCORE-ADR-013: permanent rejection is valid ONLY from `Recovering`).
///
/// Returns the destination state, or `None` when the event is not a
/// valid transition from `from`:
/// * transient failure: `Recovering` -> `TransportLost`, except that
///   the third consecutive failure (F-04, `attempts_before + 1 >= 3`)
///   closes the session instead;
/// * permanent rejection: `Recovering` -> `Closed` ONLY. From
///   `TransportLost` there is no re-authentication in progress, so the
///   event is not a valid transition (`None`) and the state is unchanged;
///   revocation during loss uses the global `AuthorizationRevoked` event,
///   not a stray re-authentication rejection;
/// * aborted: `TransportLost` / `Recovering` -> `Closed`;
/// * lease expiry: any state -> `Closed` (on an already-`Closed`
///   session the event is idempotent).
///
/// This is the single definition shared with [`crate::Session::apply`];
/// the consistency tests run the same inputs through both (U-15).
/// `attempts_before` is the recovery-attempt count already consumed in
/// the current interruption; it is only read for transient failures.
pub fn recovery_transfer(
    from: crate::SessionState,
    event: RecoveryFailureEvent,
    attempts_before: u32,
) -> Option<crate::SessionState> {
    use crate::SessionState;
    match event {
        RecoveryFailureEvent::TransientFailure => {
            if from != SessionState::Recovering {
                return None;
            }
            if attempts_before.saturating_add(1) >= crate::RECOVERY_MAX_ATTEMPTS {
                Some(SessionState::Closed)
            } else {
                Some(SessionState::TransportLost)
            }
        }
        RecoveryFailureEvent::PermanentRejection => match from {
            // QFCORE-ADR-013: only Recovering may reject — a rejection
            // answers an in-progress re-authentication. From
            // TransportLost (or any other state) it is not a valid
            // transition; the caller must keep the state unchanged.
            SessionState::Recovering => Some(SessionState::Closed),
            _ => None,
        },
        RecoveryFailureEvent::Aborted => match from {
            SessionState::TransportLost | SessionState::Recovering => Some(SessionState::Closed),
            _ => None,
        },
        RecoveryFailureEvent::LeaseExpired => Some(SessionState::Closed),
    }
}

/// Whether `TransportLostDetected` may fire from `state` (ADR-010 G-10).
///
/// Only states that actually hold a transport may detect its loss:
/// `Connecting`, `TransportReady`, `FirstFrame`, `InputReady`.
/// `Created` / `Authorized` hold no transport yet, and `TransportLost` /
/// `Recovering` / `Closed` are not fresh losses — a loss event from any
/// of those is an invalid transition, never a silent re-entry.
pub const fn transport_lost_triggerable(state: crate::SessionState) -> bool {
    matches!(
        state,
        crate::SessionState::Connecting
            | crate::SessionState::TransportReady
            | crate::SessionState::FirstFrame
            | crate::SessionState::InputReady
    )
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
    old_generation.checked_add(1) == Some(new_generation)
}

/// Dangerous operations (automation.execute, file.write, clipboard.write,
/// mouse click, text submit, ...) must NOT be auto-replayed while their
/// execution state is unconfirmed. Only a confirmed operation, or a benign
/// (idempotent / droppable) frame, may be replayed.
pub fn may_auto_replay(operation_confirmed: bool, is_dangerous: bool) -> bool {
    operation_confirmed || !is_dangerous
}

// ---------------------------------------------------------------------------
// Q-1 — Registration / login failure rate limits (ADR-010 §三 Q-1).
// ---------------------------------------------------------------------------

/// One fixed-window failure bucket rule: `max_failures` failures
/// inside `window_ms` trigger a `cooldown_ms` refusal; reaching
/// `alert_threshold` failures inside the window raises an alert
/// (without refusing yet).
///
/// This is the single definition of the four Q-1 rules. The model
/// implementation in [`crate::ratelimit`] only applies them; the
/// consistency tests drive the store with exactly these values.
/// Real-service load / NAT-injury testing is G2 work, not modelled
/// here.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct RateLimitRule {
    /// Failure-counting window (ms).
    pub window_ms: u64,
    /// Failures inside the window that trigger the cooldown.
    pub max_failures: u32,
    /// Refusal duration once triggered (ms).
    pub cooldown_ms: u64,
    /// Failures inside the window that raise an alert.
    pub alert_threshold: u32,
}

/// Device registration challenge failures, same device identity +
/// source: 5 failures in 10 minutes, cool 15 minutes, alert at 3.
pub const RATE_LIMIT_DEVICE_REGISTRATION_CHALLENGE: RateLimitRule = RateLimitRule {
    window_ms: 10 * 60 * 1000,
    max_failures: 5,
    cooldown_ms: 15 * 60 * 1000,
    alert_threshold: 3,
};

/// Device registration failures, same source IP: 20 failures in 10
/// minutes, cool 10 minutes, alert at 10.
pub const RATE_LIMIT_DEVICE_REGISTRATION_IP: RateLimitRule = RateLimitRule {
    window_ms: 10 * 60 * 1000,
    max_failures: 20,
    cooldown_ms: 10 * 60 * 1000,
    alert_threshold: 10,
};

/// Login failures, same account + source: 5 failures in 15 minutes,
/// cool 15 minutes, alert at 3.
pub const RATE_LIMIT_LOGIN_ACCOUNT: RateLimitRule = RateLimitRule {
    window_ms: 15 * 60 * 1000,
    max_failures: 5,
    cooldown_ms: 15 * 60 * 1000,
    alert_threshold: 3,
};

/// Login failures, same source IP: 30 failures in 10 minutes, cool
/// 10 minutes, alert at 10.
pub const RATE_LIMIT_LOGIN_IP: RateLimitRule = RateLimitRule {
    window_ms: 10 * 60 * 1000,
    max_failures: 30,
    cooldown_ms: 10 * 60 * 1000,
    alert_threshold: 10,
};

// ---------------------------------------------------------------------------
// IPC — Broker IPC authentication-failure limits (ADR-013 v2 §三.9,
// QFCORE-ADR-013 Q9, frozen). These are a different limiter from the
// Q-1 registration / login rules above: different counted object
// (IPC authentication failures per trusted caller / per Broker),
// different window (60 s) and cooldowns (120 s / 60 s). The Q-1
// values must NOT be edited to match these, and these values must
// NOT be edited without a new ruling — see ADR-006 §2.7.2.
// ---------------------------------------------------------------------------

/// IPC authentication failures, one verified caller: 5 failures in
/// 60 seconds, refuse that caller's new requests for 120 seconds,
/// alert at 3 failures (档位 A + B). The caller is identified by a
/// trusted Windows access token / service identity, never by a
/// client-reported PID, SID string or process name; anonymous or
/// unidentifiable requests use the separate unauthenticated bucket
/// (see [`crate::ratelimit::IpcCallerId::Unauthenticated`]).
pub const RATE_LIMIT_IPC_CALLER: RateLimitRule = RateLimitRule {
    window_ms: 60 * 1000,
    max_failures: 5,
    cooldown_ms: 120 * 1000,
    alert_threshold: 3,
};

/// IPC authentication failures, one Broker, all callers combined:
/// 30 failures in 60 seconds, limit new unauthenticated requests
/// for 60 seconds (档位 C). The ruling defines no separate alert
/// threshold for the global bucket, so `alert_threshold` equals
/// `max_failures`: the bucket raises no standalone alert — the 30th
/// failure triggers the cooldown directly. The global bucket limits
/// only *new unauthenticated* requests: an already-authenticated
/// caller's new request and an already-authorized emergency action
/// are never refused by this bucket.
pub const RATE_LIMIT_IPC_BROKER_GLOBAL: RateLimitRule = RateLimitRule {
    window_ms: 60 * 1000,
    max_failures: 30,
    cooldown_ms: 60 * 1000,
    alert_threshold: 30,
};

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

/// Retryability for every code that may appear on the QFCT wire:
/// the §8 table above plus the registered QFCT extension codes
/// (`docs/ERROR-CODE-MAPPING.md`, catalog in
/// `product::PRODUCT_EXTENSION_ERROR_CODES`). This is the single
/// source of truth — senders derive the ERROR frame's `retryable`
/// flag from it and receivers recompute it from the code instead
/// of trusting the peer's flag, so the three ends cannot disagree
/// (spider audit B-03). `None` means "not a registered code";
/// unknown codes are never retryable by default.
/// Every registered QFCT extension code (spider audit B-17: this is
/// the single registry; the product catalog re-exports it instead of
/// maintaining a second list that can drift). `ERROR_CODE_UNSPECIFIED`
/// is deliberately absent: it is the proto sentinel for "no code",
/// never a wire code (B-10) — local failures use `INTERNAL_ERROR` or
/// a family-specific extension below.
pub const REGISTERED_EXTENSION_ERROR_CODES: &[&str] = &[
    "DEVICE_OFFLINE",
    "UNAUTHORIZED",
    "DEVICE_BUSY",
    "AGENT_REJECTED",
    "REVOKED",
    "REGISTRATION_DENIED",
    "TIMEOUT",
    "TRANSPORT",
    "CONFIG",
    "SESSION_CLOSED",
    "INTERNAL_ERROR",
    "INVALID_INPUT",
    "CAPTURE_UNAVAILABLE",
    "ENCODER_UNAVAILABLE",
    "ENCODER_INIT_FAILED",
    "ENCODE_FAILED",
    "ENCODE_OUTPUT_INVALID",
    "BITRATE_UNSUPPORTED",
    "FILE_IO_ERROR",
    "FILE_INTEGRITY_ERROR",
    "FILE_TRANSFER_STATE",
    "TRANSFER_INCOMPLETE",
    "CLEANUP_FAILED",
    "FIRST_FRAME_TIMEOUT",
    "SEQUENCE_EXHAUSTED",
    "CLIPBOARD_FORMAT_UNSUPPORTED",
    "CLIPBOARD_UNAVAILABLE",
    "AUDIO_FORMAT_UNSUPPORTED",
    "AUDIO_UNAVAILABLE",
    "INPUT_UNCONFIRMED",
    "PLATFORM_UNSUPPORTED",
    "CONFIG_INVALID",
    "ACCOUNT_AUTHORITY_UNPROVISIONED",
    "ACCOUNT_SESSION_INVALID",
];

/// True when `code` may legitimately appear on the QFCT wire: a
/// frozen §8 code or a registered extension.
pub fn is_registered_wire_error_code(code: &str) -> bool {
    error_retryable(code).is_some() || REGISTERED_EXTENSION_ERROR_CODES.contains(&code)
}

/// Contain a peer-supplied error code (spider audit B-13: one rule
/// for every receiver). Registered codes pass through; the proto
/// sentinel `ERROR_CODE_UNSPECIFIED`/`UNSPECIFIED` becomes
/// `INTERNAL_ERROR` (the peer failed locally, it did not deny by
/// policy); anything else is untrusted and contained as
/// `POLICY_DENIED`, never echoed back or trusted.
pub fn contain_wire_error_code(code: &str) -> &str {
    if is_registered_wire_error_code(code) {
        // Return the registry's own &'static spelling.
        if let Some(found) = REQUIRED_ERROR_CODES.iter().find(|c| **c == code) {
            return found;
        }
        return REGISTERED_EXTENSION_ERROR_CODES
            .iter()
            .find(|c| **c == code)
            .copied()
            .unwrap_or("POLICY_DENIED");
    }
    match code {
        "ERROR_CODE_UNSPECIFIED" | "UNSPECIFIED" => "INTERNAL_ERROR",
        _ => "POLICY_DENIED",
    }
}

/// Bound and redact an error `detail` before it goes on the wire
/// (spider audit B-11). Local error strings routinely embed file
/// paths, OS messages and identifiers; the peer only needs the code
/// plus a short human hint. Details containing path separators are
/// replaced wholesale (a path cannot be partially redacted safely),
/// control characters are flattened, and the result is capped.
pub fn sanitize_wire_error_detail(detail: &str) -> String {
    const MAX_DETAIL_CHARS: usize = 256;
    // Path-like token: absolute, home/relative-dot, drive, UNC or
    // backslash form, or a slash token whose last segment looks
    // like a file name. Plain "a/b" prose (cancelled/revoked)
    // is not a path and stays readable.
    let path_like = detail.contains('\\')
        || detail.split_whitespace().any(|token| {
            let token = token.trim_matches(|c: char| "(),:;[]{}".contains(c));
            token.starts_with('/')
                || token.starts_with("~/")
                || token.starts_with("../")
                || token.starts_with("./")
                || (token.len() > 2 && token.as_bytes()[1] == b':' && token.as_bytes()[2] == b'/')
                || token
                    .rsplit('/')
                    .next()
                    .is_some_and(|last| token.contains('/') && last.contains('.'))
        });
    if path_like {
        return "detail redacted".to_string();
    }
    let mut out: String = detail
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_DETAIL_CHARS)
        .collect();
    if detail.chars().count() > MAX_DETAIL_CHARS {
        out.push_str("...");
    }
    out
}

pub fn wire_error_retryable(code: &str) -> Option<bool> {
    if let Some(retryable) = error_retryable(code) {
        return Some(retryable);
    }
    match code {
        // Transient states: retrying later (new connection / new
        // session / remaining chunks / next frame) can succeed.
        // NOTE: senders must not use these codes for terminal
        // outcomes — a torn-down session reported as DEVICE_BUSY /
        // TIMEOUT would promise a retry that can never succeed
        // (spider audit B-09); terminal recovery failure is
        // RECOVERY_DENIED.
        "DEVICE_OFFLINE"
        | "DEVICE_BUSY"
        | "TIMEOUT"
        | "TRANSPORT"
        | "SESSION_CLOSED"
        | "TRANSFER_INCOMPLETE"
        | "CAPTURE_UNAVAILABLE"
        | "ENCODE_FAILED"
        | "FIRST_FRAME_TIMEOUT" => Some(true),
        // Registered extensions that a blind retry cannot fix:
        // identity/policy refusals, unsupported feature/format,
        // local configuration/internal failure, file integrity/IO/
        // state families, and INPUT_UNCONFIRMED (the batch may
        // already have executed — never auto-retry it).
        "UNAUTHORIZED"
        | "AGENT_REJECTED"
        | "REVOKED"
        | "REGISTRATION_DENIED"
        | "CONFIG"
        | "INTERNAL_ERROR"
        | "INVALID_INPUT"
        | "ENCODER_UNAVAILABLE"
        | "ENCODER_INIT_FAILED"
        | "ENCODE_OUTPUT_INVALID"
        | "BITRATE_UNSUPPORTED"
        | "FILE_IO_ERROR"
        | "FILE_INTEGRITY_ERROR"
        | "FILE_TRANSFER_STATE"
        | "CLEANUP_FAILED"
        | "SEQUENCE_EXHAUSTED"
        | "CLIPBOARD_FORMAT_UNSUPPORTED"
        | "CLIPBOARD_UNAVAILABLE"
        | "AUDIO_FORMAT_UNSUPPORTED"
        | "AUDIO_UNAVAILABLE"
        | "INPUT_UNCONFIRMED"
        | "PLATFORM_UNSUPPORTED"
        | "CONFIG_INVALID"
        | "ACCOUNT_AUTHORITY_UNPROVISIONED"
        | "ACCOUNT_SESSION_INVALID" => Some(false),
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

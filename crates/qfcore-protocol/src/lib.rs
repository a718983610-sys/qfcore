//! QFCore Foundation: in-memory session lifecycle demonstration.
//! This crate does NOT implement authentication, transport encryption,
//! remote desktop, input injection or networking. Never use for production.
//!
//! State-machine contract (ADR-002 ruling 3): docs/STATE-MACHINE-CONTRACT.md.
//! This is an in-memory model + negative tests only (Sprint 01). It is NOT a
//! real network implementation; simulator tests passing does NOT prove secure
//! communication is complete.
//!
//! Migration rules (new states / events / fields):
//! - New states: `TransportLost` (network dropped unexpectedly: old-channel
//!   input stops at once, logical keys released, unconfirmed inputs dropped)
//!   and `Recovering` (re-authenticating; must not return to `InputReady`
//!   without `ReauthenticationSucceeded`).
//! - Network loss vs. user end: `TransportLostDetected` -> `TransportLost`
//!   (recoverable via re-auth); `ClosedByUser` / `AuthorizationRevoked` /
//!   `LeaseExpired` -> `Closed` (terminal, no recovery; re-authorization
//!   means a fresh session and the full authorization flow).
//! - Session identity (ADR-010 G-12 / U-12): recovery keeps the same
//!   `session_id` and bumps `generation` by exactly 1, but ONLY after
//!   successful re-authentication — failed attempts never increment it.
//!   After `Closed`, a replacement session MUST get a fresh id with
//!   generation reset to 1 (`Session::reopen_after_closed`); a process
//!   restart never inherits the old lease or authorization; an account
//!   / device principal change always requires a fresh session
//!   (`Session::reopen_after_principal_change`). The model id is a
//!   TEST-ONLY process-local counter, NOT production randomness:
//!   production ids must come from the OS CSPRNG (Sprint 02).
//! - Recovery uses a NEW generation + NEW handshake back through the connect
//!   flow: `Recovering --ReauthenticationSucceeded--> Authorized`
//!   (generation + 1, fresh lease, `last_input_seq` reset to 0,
//!   `last_frame_seq` cleared, nonce window cleared, authorization snapshot
//!   cleared — a fresh snapshot must be attached after re-authentication),
//!   then `Connecting -> TransportReady -> FirstFrame -> InputReady`.
//!   `ReauthenticationFailed` returns to `TransportLost`; `RecoveryAborted`
//!   (from `TransportLost` / `Recovering`) -> `Closed`.
//! - New fields: `generation: u64` (starts at 1, +1 per successful
//!   re-authentication; old-generation input is rejected), `lease_deadline:
//!   Option<u64>` (monotonic-clock ms; `None` before a lease is issued),
//!   `last_input_seq: u64` (only `input_seq == last_input_seq + 1`
//!   accepted; first input of a generation is 1) and `last_frame_seq:
//!   Option<u64>` (only `frame_seq == last_frame_seq + 1` accepted; first
//!   frame of a generation is 0) — two independent namespaces, never one
//!   shared `last_seq`; `seen_nonces: Vec<(nonce: u128, seen_at_ms)>`
//!   (replay window, kept >= 5 minutes; 128-bit nonce per PROTOCOL-v1 §9,
//!   not the old u64 placeholder), `now_ms: u64` (logical monotonic clock,
//!   advanced by `advance_clock`; real clock wiring is Sprint 02).
//!   `Session` is therefore `Clone`, no longer `Copy`.
//! - Fail-closed lease rule: before any `apply()` / input, if a lease exists
//!   and `now_ms >= lease_deadline`, the session is forced to `Closed`;
//!   `LeaseExpired` / `ClosedByUser` / `AuthorizationRevoked` still return
//!   `Ok(Closed)`, every other event returns `Err(InvalidTransition)`.
//! - Recovery limits (ADR-009 §二 F-03/F-04): each transport interruption
//!   allows at most 3 recovery attempts, backoff 1 s / 2 s / 4 s
//!   (`next_recovery_delay_ms`); the third transient failure closes the
//!   session. Permanent rejections (`ReauthenticationRejected`: revoked,
//!   unbound, forged, expired, user-cancelled) close it at once, but ONLY
//!   from `Recovering` (QFCORE-ADR-013): from `TransportLost` the event is
//!   an invalid transition and the state is unchanged. A new
//!   interruption resets the count; the same fault never restarts it.
//!   Recovery never replays unconfirmed non-idempotent operations.
//! - Timers (ADR-009 §二 F-06): connect 30 s, first frame 15 s, idle
//!   120 s — all "current time >= deadline". `check_timeouts` polls them;
//!   the idle clock is also enforced fail-closed on guarded operations.
//!   Only valid user actions (accepted input, accepted `file.write`, or an
//!   explicit `record_user_action`) refresh the idle clock; renewals,
//!   heartbeats and video frames do not.
//! - Capability authorization (ADR-009 §三 M-04, G-01): the `Session`
//!   stores a read-only [`AuthorizationSnapshot`] from an already-verified
//!   credential (synthetic in model tests — see `authorization.rs`, never
//!   proof of real cryptographic verification). Every operation goes
//!   through the single choke point `authorize_action`; `accept_input` and
//!   the `file.write` model path both call it. Missing capability — or a
//!   credential carrying forbidden `automation.execute` — yields
//!   `PolicyDenied`. `Session` never enlarges its own snapshot.
//! - Input (`accept_input`) checks in order: session not `Closed`
//!   (`SessionExpired`), lease not expired (`LeaseExpired`), state is
//!   `InputReady`, capability authorized (`PolicyDenied`), generation
//!   matches, nonce unseen in this generation, `input_seq ==
//!   last_input_seq + 1`. A rejected input has no side effects. Unconfirmed
//!   inputs are NEVER replayed after a drop: they are discarded on entering
//!   `TransportLost` and only counted in `dropped_unconfirmed_total`.
//! - Reliable control input (ADR-010 G-11): v1 sends ALL mouse / keyboard
//!   input over the reliable, ordered control channel — there is no
//!   unreliable input channel. The sender-side [`InputSequencer`]
//!   merges unsent pointer moves BEFORE assigning `input_seq` (no gap
//!   possible) and refuses to silently drop a numbered event
//!   (`SequencerError::NumberedInputDropRefused`); the receiver detects
//!   any post-numbering drop as a `SEQUENCE_VIOLATION` gap.
//! - Initial design values: lease max 30 s (`LEASE_MAX_MS`), renewal rhythm
//!   every 10 s (`LEASE_RENEW_INTERVAL_MS`, caller rhythm; the model only
//!   offers `AuthorizationRenewed`), online revocation target P99 <= 10 s
//!   (`REVOCATION_P99_MS`, a design target, not a measured network metric),
//!   nonce retention at least 5 minutes (`NONCE_RETENTION_MS`).

pub mod authorization;
pub mod clock;
pub mod contract;
pub mod credential;
pub mod desktop_loop;
pub mod display_compat;
pub mod file_access;
pub mod file_adapter;
pub mod file_transfer;
pub mod frame;
pub mod handshake;
pub mod input;
pub mod ksp_verify;
pub mod negotiation;
pub mod nonce;
pub mod proto;
pub mod ratelimit;
pub mod recovery;
pub mod resume;
pub mod revocation;
pub mod signature;
pub mod weaknet;

pub use authorization::{Action, AuthorizationError, AuthorizationSnapshot, Capability};
pub use credential::{CredentialError, SingleUseCredential};
pub use file_access::{
    AllowedRoots, FileAccessDenial, FileAccessGate, FileAuditDecision, FileAuditEntry,
    FileOperation, FilePathError, MAX_FILE_PATH_LEN,
};
pub use frame::{FrameError, CONTROL_PAYLOAD_MAX_BYTES, MAX_MESSAGE_BYTES};
pub use input::{InputKind, InputSequencer, NumberedInput, SequencerError};
pub use ksp_verify::{KspError, ECC_PUBLIC_BLOB_LEN, SEC1_UNCOMPRESSED_LEN};
pub use nonce::{Nonce128, PersistentNonceStore, SequenceTracker};
pub use ratelimit::{FailureBucket, RateLimitDecision, RateLimitStore};
pub use recovery::{RecoveryAction, RecoveryCloseReason, RecoveryController};
pub use revocation::{Coordinator, DeviceEndpoint, Lease, RevocationNotice, RevocationReason};

// Stage B (QFCORE-IMP-CODE-GATE-001-STAGE-B-REWORK-2): the Session
// negotiation dispatcher/router uses these negotiation, file-adapter
// and proto names. All are in-crate; no new dependency.
use file_adapter::{FileMessageKind, FileTransferAdapter};
use negotiation::{
    action_send_subtype, apply_accepted, apply_proposal_sent, apply_terminal_rejection,
    check_deadline, decide, decode_negotiation_body, encode_ack, encode_open_confirm,
    encode_proposal, error_category, is_open, on_timeout, role_accepts, validate_version_list,
    FileControlRoute, NegotiationAction, NegotiationAuditEvent, NegotiationDispatchOutcome,
    NegotiationError, NegotiationMessage, NegotiationOpenSnapshot, NegotiationRole,
    NegotiationSendIntent, NegotiationState, NegotiationStateRecord, NegotiationSubtype,
    NegotiationTimeoutOutcome, PrecheckOutcome, MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE,
    NEGOTIATION_KIND, SELECTED_VERSION_V2,
};
use proto::{decode_trusted_frame, ProtoInputType, TrustedInner};

pub const PROTOCOL_MAJOR: u16 = 0;
pub const PROTOCOL_MINOR: u16 = 1;

/// Maximum lifetime of one active-session authorization lease (ms).
pub const LEASE_MAX_MS: u64 = 30_000;
/// Caller-side lease renewal rhythm (ms). The model holds no timer.
pub const LEASE_RENEW_INTERVAL_MS: u64 = 10_000;
/// Design target for online revocation propagation, P99 (ms). Not measured.
pub const REVOCATION_P99_MS: u64 = 10_000;
/// Minimum nonce-window retention (ms): a nonce is kept for at least 5 min.
pub const NONCE_RETENTION_MS: u64 = 300_000;
/// Cumulative anomaly threshold (PROTOCOL-v1 §9, U-06): 3 repeated nonces
/// or 3 sequence violations in one session close the session.
pub const ANOMALY_CLOSE_THRESHOLD: u64 = 3;
/// Connect timeout (ms): `ConnectRequested` -> `Connecting` (F-06).
pub const CONNECT_TIMEOUT_MS: u64 = 30_000;
/// First-frame timeout (ms): entering `TransportReady` (F-06).
pub const FIRST_FRAME_TIMEOUT_MS: u64 = 15_000;
/// Session idle timeout (ms): last valid user action -> `Closed` (F-06).
pub const IDLE_TIMEOUT_MS: u64 = 120_000;
/// Maximum recovery attempts per transport interruption (F-04).
pub const RECOVERY_MAX_ATTEMPTS: u32 = 3;
/// Recovery backoff delays in ms (F-04): 1 s, 2 s, 4 s for attempts 1-3.
pub const RECOVERY_BACKOFF_MS: [u64; 3] = [1_000, 2_000, 4_000];

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum SessionState {
    Created,
    Authorized,
    Connecting,
    TransportReady,
    FirstFrame,
    InputReady,
    TransportLost,
    Recovering,
    Closed,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum SessionEvent {
    /// Synthetic event for state-machine tests, NOT proof of authorization.
    AuthorizationApproved,
    ConnectRequested,
    TransportEstablished,
    FrameDecoded,
    InputChannelReady,
    ClosedByUser,
    AuthorizationRevoked,
    /// Network unexpectedly dropped (vs. user-initiated close).
    TransportLostDetected,
    /// Re-authentication started from `TransportLost`.
    ReauthenticationStarted,
    /// Re-authentication succeeded: new generation, fresh lease, back to
    /// `Authorized` (the connect flow must run again from there).
    ReauthenticationSucceeded,
    /// Re-authentication failed: back to `TransportLost`, may retry.
    /// Consumes one recovery attempt (F-04); the third consecutive
    /// failure closes the session instead.
    ReauthenticationFailed,
    /// Re-authentication permanently rejected: the account authorization
    /// was revoked, the device was unbound, the identity was forged, a
    /// credential expired, or the user cancelled recovery (F-03).
    /// Terminal, but ONLY from `Recovering`: `Recovering` -> `Closed` at
    /// once, no retry. From `TransportLost` it is an invalid transition
    /// (QFCORE-ADR-013) — no re-authentication is in progress there;
    /// revocation during loss uses `AuthorizationRevoked` instead.
    ReauthenticationRejected,
    /// Renew the active lease to `now + LEASE_MAX_MS`. State unchanged.
    AuthorizationRenewed,
    /// Lease timer fired (or expiry detected on use): terminal.
    LeaseExpired,
    /// A replayed nonce was detected. Recorded only; state unchanged.
    NonceReplayDetected,
    /// A sequence violation was detected. Recorded only; state unchanged.
    SequenceViolation,
    /// Give up recovery from `TransportLost` / `Recovering`: terminal.
    RecoveryAborted,
}

/// Which timeout fired (F-06). Reported by [`Session::check_timeouts`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum TimeoutKind {
    /// Connect timeout (30 s in `Connecting`).
    Connect,
    /// First-frame timeout (15 s in `TransportReady`).
    FirstFrame,
    /// Idle timeout (120 s since the last valid user action).
    Idle,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct InvalidTransition {
    pub state: SessionState,
    pub event: SessionEvent,
}

impl InvalidTransition {
    /// Wire error code (PROTOCOL-v1 §8) this rejection maps to.
    ///
    /// A rejection issued while (or after forcing) `Closed` maps to
    /// `SESSION_EXPIRED` (ADR-009 §八 U-14: the `apply()` event entry
    /// must also have a result clearly mappable to `SESSION_EXPIRED`).
    /// Any other invalid transition maps to `INVALID_TRANSITION`.
    pub const fn error_code(self) -> &'static str {
        if matches!(self.state, SessionState::Closed) {
            "SESSION_EXPIRED"
        } else {
            "INVALID_TRANSITION"
        }
    }

    /// Whether this rejection means "the session is already closed".
    pub const fn is_session_expired(self) -> bool {
        matches!(self.state, SessionState::Closed)
    }
}

/// Why an input submission was rejected. A rejected input has no side
/// effects: it does not update `last_input_seq`, record a nonce, or queue
/// input.
///
/// Complete seven variants (QFCORE-ADR-009 §八 U-14,取回补正完整版).
/// `SessionExpired` marks an operation on an already-`Closed` session;
/// `LeaseExpired` marks the exact expiry moment (after that, the session
/// is already `Closed`, so later operations get `SessionExpired`).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum InputRejection {
    /// Session is already `Closed` (terminal). Maps to `SESSION_EXPIRED`.
    SessionExpired,
    /// Session is not in `InputReady` (covers post-loss input).
    NotInputReady,
    /// Lease expired; the session was forced to `Closed`.
    LeaseExpired,
    /// Input carries an old session generation (stale credentials).
    /// Maps to `SESSION_EXPIRED` (QFCORE-ADR-030 D-02): an old
    /// generation is recoverable (re-authenticate, then resume), so
    /// it must not use `RECOVERY_DENIED`, which is reserved for a
    /// permanent refusal / unrecoverable security-policy denial.
    GenerationMismatch,
    /// Nonce was already seen in this generation.
    NonceReplay,
    /// `input_seq != last_input_seq + 1` (old, duplicate, gap, or overflow).
    SequenceViolation,
    /// Missing capability, or a forbidden capability was requested
    /// (`automation.execute` in v1). Maps to `POLICY_DENIED`.
    PolicyDenied,
}

impl InputRejection {
    /// Wire error code (PROTOCOL-v1 §8) this rejection maps to.
    pub const fn error_code(self) -> &'static str {
        match self {
            InputRejection::SessionExpired => "SESSION_EXPIRED",
            InputRejection::NotInputReady => "INPUT_NOT_READY",
            InputRejection::LeaseExpired => "LEASE_EXPIRED",
            InputRejection::GenerationMismatch => "SESSION_EXPIRED",
            InputRejection::NonceReplay => "NONCE_REPLAY",
            InputRejection::SequenceViolation => "SEQUENCE_VIOLATION",
            InputRejection::PolicyDenied => "POLICY_DENIED",
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Session {
    state: SessionState,
    generation: u64,
    /// Model-only session identifier (128-bit).
    ///
    /// TEST-ONLY: uniqueness comes from a process-local counter, NOT
    /// from randomness: it distinguishes `Session` objects created in
    /// this process (e.g. a fresh `Session` after a process restart
    /// never reuses the previous object's id), but it is NOT a security
    /// identifier and must NEVER be presented as production randomness.
    /// Production session ids must be 128-bit OS CSPRNG values
    /// (Sprint 02). Any test that relies on the counter shape must say
    /// so in its name (`test_only_...`).
    session_id: [u8; 16],
    now_ms: u64,
    lease_deadline: Option<u64>,
    /// Recovery attempts consumed in the current transport interruption
    /// (F-04: at most 3, backoff 1 s / 2 s / 4 s). Reset to 0 when a new
    /// interruption starts (`TransportLostDetected`) or recovery succeeds.
    /// Never reset by merely re-entering `Recovering`: the same fault
    /// must not restart the count.
    recovery_attempts: u32,
    /// Whether the session is inside a recovery cycle (a re-authentication
    /// has started since the last `TransportLost`). Connect / first-frame
    /// timeouts during a cycle are transient recovery failures; outside a
    /// cycle they close the session (initial connect failure).
    in_recovery_cycle: bool,
    /// Monotonic ms when `Connecting` was entered (connect timeout start).
    connecting_since_ms: Option<u64>,
    /// Monotonic ms when `TransportReady` was entered (first-frame start).
    transport_ready_since_ms: Option<u64>,
    /// Monotonic ms when `InputReady` was first entered.
    input_ready_since_ms: Option<u64>,
    /// Monotonic ms of the last valid user action (accepted input, explicit
    /// keep-alive, or accepted `file.write`). Heartbeats, video frames,
    /// renewals and polling do NOT refresh it. `None` before `InputReady`.
    last_valid_user_action_ms: Option<u64>,
    /// Last accepted input sequence number. New / new-generation sessions
    /// start at 0, so the first input of a generation must be `input_seq`
    /// 1 (`input_seq == last_input_seq + 1`).
    last_input_seq: u64,
    /// Last accepted frame sequence number. `None` while no frame of the
    /// current generation has been accepted; the first frame of a
    /// generation must be `frame_seq` 0. Independent from `last_input_seq`.
    last_frame_seq: Option<u64>,
    /// 128-bit nonces seen in this generation, with the monotonic ms they
    /// were seen at. Retained at least 300 s (`NONCE_RETENTION_MS`).
    seen_nonces: Vec<(u128, u64)>,
    /// Read-only authorization snapshot from an already-verified short-term
    /// credential (synthetic in model tests). `None` means no authorization
    /// is attached and every guarded operation is denied.
    authorization: Option<AuthorizationSnapshot>,
    logical_keys_held: bool,
    pending_unconfirmed: u32,
    dropped_unconfirmed_total: u64,
    replay_detections: u64,
    sequence_violations: u64,
    /// Rejected frames (too large / malformed). Audit counter; such a
    /// frame closes the session immediately, so this only ever grows
    /// while the session is already closing/closed.
    frame_rejections: u64,
    /// Accepted `file.write` model operations (audit counter only; the
    /// model performs no real file I/O).
    file_writes_accepted: u64,
    /// Accepted `file.read` model operations (audit counter only; the
    /// model performs no real file I/O).
    file_reads_accepted: u64,
    /// Stage B: the negotiation record for the current generation
    /// (exactly one per session per generation; re-authentication
    /// into a new generation discards it whole, and closing the
    /// session discards it too). `None` before any negotiation
    /// frame has been dispatched to this session.
    negotiation_record: Option<NegotiationStateRecord>,
    /// Stage B: append-only negotiation audit log (B-05 §2.6 S-10).
    /// Entries are stamped with the generation live when recorded;
    /// the log survives re-authentication and close, so a later
    /// generation cannot erase an earlier generation's evidence.
    negotiation_audit: Vec<NegotiationAuditEvent>,
    /// Controller-send gate (QFCORE-S06-CONTROLLER-SEND-GATE-001,
    /// contract §3.2): trusted local negotiation endpoint
    /// configuration — this end's role and supported body versions,
    /// set once by the endpoint owner before any negotiation use.
    /// `None` means "not configured": every negotiation entry
    /// refuses closed. Survives re-authentication (endpoint
    /// identity does not change across generations); a new `Session`
    /// object starts unconfigured.
    negotiation_endpoint: Option<NegotiationEndpointConfig>,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        // TEST-ONLY session id: a process-local counter in the first
        // 8 bytes (big-endian). NOT random, NOT production randomness;
        // see the `session_id` field doc. Production ids must come
        // from the operating system's CSPRNG (Sprint 02).
        static NEXT_SESSION_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = NEXT_SESSION_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut session_id = [0u8; 16];
        session_id[..8].copy_from_slice(&n.to_be_bytes());
        Self {
            state: SessionState::Created,
            generation: 1,
            session_id,
            now_ms: 0,
            lease_deadline: None,
            recovery_attempts: 0,
            in_recovery_cycle: false,
            connecting_since_ms: None,
            transport_ready_since_ms: None,
            input_ready_since_ms: None,
            last_valid_user_action_ms: None,
            last_input_seq: 0,
            last_frame_seq: None,
            seen_nonces: Vec::new(),
            authorization: None,
            logical_keys_held: false,
            pending_unconfirmed: 0,
            dropped_unconfirmed_total: 0,
            replay_detections: 0,
            sequence_violations: 0,
            frame_rejections: 0,
            file_writes_accepted: 0,
            file_reads_accepted: 0,
            negotiation_record: None,
            negotiation_audit: Vec::new(),
            negotiation_endpoint: None,
        }
    }

    /// Model-only session identifier (see the `session_id` field doc).
    ///
    /// TEST-ONLY: the value comes from a process-local counter, not
    /// from the operating system's CSPRNG. It must never be used as a
    /// production security identifier.
    pub const fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    /// Create the replacement session after this one reached `Closed`
    /// (ADR-010 G-12 / U-12): a fresh TEST-ONLY id, generation 1, no
    /// lease, no authorization. Returns `None` unless this session is
    /// already `Closed` — a live session must never be "reopened" into
    /// a second live object sharing its identity. The old id is
    /// permanently terminated: no old-generation frame is accepted
    /// afterwards (a new `Session` has no record of it at all).
    ///
    /// The fresh id comes from the same TEST-ONLY process-local counter
    /// as [`Session::new`]: it is NOT production randomness. Production
    /// session ids must be 128-bit OS CSPRNG values.
    pub fn reopen_after_closed(&self) -> Option<Session> {
        if self.state != SessionState::Closed {
            return None;
        }
        Some(Session::new())
    }

    /// Create a fresh session after the account or device principal
    /// changed (ADR-010 G-12): the old session, its lease and its
    /// authorization must never be inherited — a principal change
    /// always means a brand-new session, whatever state this one is
    /// in. The new session has a fresh TEST-ONLY id (see
    /// [`Session::new`]), generation 1, no lease, no authorization.
    pub fn reopen_after_principal_change(&self) -> Session {
        Session::new()
    }

    pub const fn state(&self) -> SessionState {
        self.state
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn now_ms(&self) -> u64 {
        self.now_ms
    }

    pub const fn lease_deadline(&self) -> Option<u64> {
        self.lease_deadline
    }

    pub const fn last_input_seq(&self) -> u64 {
        self.last_input_seq
    }

    /// Last accepted input sequence number. Kept as the short alias for
    /// `last_input_seq`; `frame_seq` is tracked separately.
    pub const fn last_seq(&self) -> u64 {
        self.last_input_seq
    }

    /// Last accepted frame sequence number, if any frame of the current
    /// generation has been accepted.
    pub const fn last_frame_seq(&self) -> Option<u64> {
        self.last_frame_seq
    }

    /// Whether an authorization snapshot is currently attached.
    pub fn has_authorization(&self) -> bool {
        self.authorization.is_some()
    }

    /// Generation the attached authorization snapshot is bound to, if any.
    pub fn authorization_generation(&self) -> Option<u64> {
        self.authorization.as_ref().map(|auth| auth.generation())
    }

    /// Expiry (`expires_at_ms`) of the attached authorization snapshot,
    /// if any. The file-access gate denies file operations at or after
    /// this point (120 s connect-credential rule). `None` means no
    /// snapshot is attached (every guarded operation is denied anyway).
    pub fn authorization_expires_at_ms(&self) -> Option<u64> {
        self.authorization.as_ref().map(|auth| auth.expires_at_ms())
    }

    /// Recovery attempts consumed in the current interruption (F-04).
    pub const fn recovery_attempts(&self) -> u32 {
        self.recovery_attempts
    }

    /// Whether the session is inside a recovery cycle.
    pub const fn in_recovery_cycle(&self) -> bool {
        self.in_recovery_cycle
    }

    /// Delay in ms before the next recovery attempt (F-04: 1 s, 2 s, 4 s
    /// for attempts 1, 2, 3). `None` once all 3 attempts are consumed.
    pub const fn next_recovery_delay_ms(&self) -> Option<u64> {
        match self.recovery_attempts {
            0 => Some(RECOVERY_BACKOFF_MS[0]),
            1 => Some(RECOVERY_BACKOFF_MS[1]),
            2 => Some(RECOVERY_BACKOFF_MS[2]),
            _ => None,
        }
    }

    /// Accepted `file.write` model operations (audit counter).
    pub const fn file_writes_accepted(&self) -> u64 {
        self.file_writes_accepted
    }

    /// Accepted `file.read` model operations (audit counter).
    pub const fn file_reads_accepted(&self) -> u64 {
        self.file_reads_accepted
    }

    pub const fn logical_keys_held(&self) -> bool {
        self.logical_keys_held
    }

    pub const fn pending_unconfirmed(&self) -> u32 {
        self.pending_unconfirmed
    }

    pub const fn dropped_unconfirmed_total(&self) -> u64 {
        self.dropped_unconfirmed_total
    }

    pub const fn replay_detections(&self) -> u64 {
        self.replay_detections
    }

    pub const fn sequence_violations(&self) -> u64 {
        self.sequence_violations
    }

    /// Rejected frames (too large / malformed). Audit counter.
    pub const fn frame_rejections(&self) -> u64 {
        self.frame_rejections
    }

    pub fn seen_nonce_count(&self) -> usize {
        self.seen_nonces.len()
    }

    /// Advance the logical monotonic clock (ms). A network drop cannot
    /// pause this clock; real-clock wiring is Sprint 02 work.
    pub fn advance_clock(&mut self, ms: u64) {
        self.now_ms = self.now_ms.saturating_add(ms);
    }

    /// One connect / first-frame attempt failed by timeout (F-03/F-04).
    ///
    /// Outside a recovery cycle an initial connect failure closes the
    /// session. Inside a recovery cycle it is a transient failure: back
    /// to `TransportLost`, consuming one recovery attempt; the third such
    /// failure closes the session.
    fn fail_connect_attempt(&mut self) {
        self.connecting_since_ms = None;
        self.transport_ready_since_ms = None;
        if self.in_recovery_cycle {
            self.recovery_attempts += 1;
            if self.recovery_attempts >= RECOVERY_MAX_ATTEMPTS {
                self.in_recovery_cycle = false;
                self.enter_closed();
            } else {
                self.state = SessionState::TransportLost;
                self.logical_keys_held = false;
                self.dropped_unconfirmed_total += self.pending_unconfirmed as u64;
                self.pending_unconfirmed = 0;
            }
        } else {
            self.enter_closed();
        }
    }

    /// Poll the connect / first-frame / idle timers (F-06).
    ///
    /// All cutoffs use "current time >= deadline": reaching the boundary
    /// fires. Returns the kinds that fired, in check order. The lease is
    /// not polled here — it is enforced fail-closed on every `apply()` /
    /// guarded operation instead.
    pub fn check_timeouts(&mut self) -> Vec<TimeoutKind> {
        let mut fired = Vec::new();
        if self.state == SessionState::Connecting {
            if let Some(since) = self.connecting_since_ms {
                if self.now_ms >= since.saturating_add(CONNECT_TIMEOUT_MS) {
                    self.fail_connect_attempt();
                    fired.push(TimeoutKind::Connect);
                }
            }
        } else if self.state == SessionState::TransportReady {
            if let Some(since) = self.transport_ready_since_ms {
                if self.now_ms >= since.saturating_add(FIRST_FRAME_TIMEOUT_MS) {
                    self.fail_connect_attempt();
                    fired.push(TimeoutKind::FirstFrame);
                }
            }
        }
        if self.state == SessionState::InputReady {
            if let Some(last) = self.last_valid_user_action_ms {
                if self.now_ms >= last.saturating_add(IDLE_TIMEOUT_MS) {
                    self.enter_closed();
                    fired.push(TimeoutKind::Idle);
                }
            }
        }
        fired
    }

    /// Record an explicit valid user action ("keep session alive", F-06).
    ///
    /// Only works in `InputReady` with a live lease; heartbeats, video
    /// frames, renewals and polling must NOT call this. Returns whether
    /// the idle clock was refreshed.
    pub fn record_user_action(&mut self) -> bool {
        if self.state != SessionState::InputReady {
            return false;
        }
        if let Some(deadline) = self.lease_deadline {
            if self.now_ms >= deadline {
                self.enter_closed();
                return false;
            }
        }
        self.last_valid_user_action_ms = Some(self.now_ms);
        true
    }

    /// TEST-ONLY seam: set the last accepted input sequence number.
    /// Exists so the `u64::MAX` overflow boundary can be exercised without
    /// submitting 2^64 inputs. Not compiled into non-test builds.
    #[cfg(test)]
    fn set_last_input_seq_for_test(&mut self, seq: u64) {
        self.last_input_seq = seq;
    }

    /// TEST-ONLY seam: set the last accepted frame sequence number.
    /// Same purpose as `set_last_input_seq_for_test`, for the frame
    /// namespace. Not compiled into non-test builds.
    #[cfg(test)]
    fn set_last_frame_seq_for_test(&mut self, seq: Option<u64>) {
        self.last_frame_seq = seq;
    }

    /// Fail-closed lease check. If a lease exists and has expired, force the
    /// session to `Closed` and report whether the attempted event is still
    /// allowed to close (`LeaseExpired` / `ClosedByUser` /
    /// `AuthorizationRevoked`) or must be rejected as an expired operation.
    /// Returns `Some(Ok)` / `Some(Err)` when expiry fired, `None` otherwise.
    fn check_lease_expiry(
        &mut self,
        event: SessionEvent,
    ) -> Option<Result<SessionState, InvalidTransition>> {
        let deadline = self.lease_deadline?;
        if self.state == SessionState::Closed || self.now_ms < deadline {
            return None;
        }
        self.enter_closed();
        match event {
            SessionEvent::LeaseExpired
            | SessionEvent::ClosedByUser
            | SessionEvent::AuthorizationRevoked => Some(Ok(SessionState::Closed)),
            _ => Some(Err(InvalidTransition {
                state: SessionState::Closed,
                event,
            })),
        }
    }

    fn enter_closed(&mut self) {
        self.state = SessionState::Closed;
        self.logical_keys_held = false;
        self.in_recovery_cycle = false;
        self.connecting_since_ms = None;
        self.transport_ready_since_ms = None;
        self.input_ready_since_ms = None;
        self.last_valid_user_action_ms = None;
        // Stage B: a closed session has no negotiation state (an old
        // OPEN must never survive a close). The audit log is kept:
        // it is append-only evidence, stamped per generation.
        self.negotiation_record = None;
    }

    /// Record one nonce replay. At the cumulative threshold (U-06) the
    /// session closes: repeated replays are treated as a suspected
    /// replay attack, fail-closed.
    fn note_replay(&mut self) {
        self.replay_detections += 1;
        if self.replay_detections >= ANOMALY_CLOSE_THRESHOLD {
            self.enter_closed();
        }
    }

    /// Record one sequence violation. At the cumulative threshold (U-06)
    /// the session closes.
    fn note_sequence_violation(&mut self) {
        self.sequence_violations += 1;
        if self.sequence_violations >= ANOMALY_CLOSE_THRESHOLD {
            self.enter_closed();
        }
    }

    fn enter_transport_lost(&mut self) {
        self.state = SessionState::TransportLost;
        self.logical_keys_held = false;
        self.dropped_unconfirmed_total += self.pending_unconfirmed as u64;
        self.pending_unconfirmed = 0;
        // A new interruption starts a fresh recovery count (F-04: "each
        // transport interruption" gets at most 3 attempts).
        self.recovery_attempts = 0;
        self.in_recovery_cycle = false;
        self.connecting_since_ms = None;
        self.transport_ready_since_ms = None;
    }

    fn prune_nonces(&mut self) {
        let now = self.now_ms;
        self.seen_nonces
            .retain(|&(_, seen_at)| now.saturating_sub(seen_at) <= NONCE_RETENTION_MS);
    }

    pub fn apply(&mut self, event: SessionEvent) -> Result<SessionState, InvalidTransition> {
        use SessionEvent::*;
        use SessionState::*;
        if let Some(outcome) = self.check_lease_expiry(event) {
            return outcome;
        }
        let next = match (self.state, event) {
            (Created, AuthorizationApproved) => Authorized,
            (Authorized, ConnectRequested) => Connecting,
            (Connecting, TransportEstablished) => TransportReady,
            (TransportReady, FrameDecoded) => FirstFrame,
            (FirstFrame, InputChannelReady) => InputReady,
            // Transport loss: only states that actually hold a transport.
            (Connecting, TransportLostDetected)
            | (TransportReady, TransportLostDetected)
            | (FirstFrame, TransportLostDetected)
            | (InputReady, TransportLostDetected) => TransportLost,
            // Recovery: re-authenticate, then a NEW generation re-enters the
            // connect flow from Authorized. No shortcut to InputReady.
            (TransportLost, ReauthenticationStarted) => Recovering,
            (Recovering, ReauthenticationFailed) => {
                // Transient failure consumes one attempt (F-04); the third
                // consecutive failure closes the session at once.
                self.recovery_attempts += 1;
                if self.recovery_attempts >= RECOVERY_MAX_ATTEMPTS {
                    self.in_recovery_cycle = false;
                    Closed
                } else {
                    TransportLost
                }
            }
            (Recovering, ReauthenticationSucceeded) => Authorized,
            // QFCORE-ADR-013: a permanent rejection is only valid while
            // re-authentication is actually in progress. From
            // `TransportLost` there is no re-authentication to reject, so
            // the event is an invalid transition there (state unchanged);
            // revocation during loss uses `AuthorizationRevoked` instead.
            (Recovering, ReauthenticationRejected) => Closed,
            (TransportLost, RecoveryAborted) | (Recovering, RecoveryAborted) => Closed,
            // Renewal keeps the state, extends the lease (expiry already
            // checked above, so an expired session can never be renewed).
            (Authorized, AuthorizationRenewed)
            | (Connecting, AuthorizationRenewed)
            | (TransportReady, AuthorizationRenewed)
            | (FirstFrame, AuthorizationRenewed)
            | (InputReady, AuthorizationRenewed) => self.state,
            // Lease timer fired. ADR-010 G-10 (§二 C): LeaseExpired closes
            // from any live session state; on an already-Closed session
            // it is idempotent (Ok(Closed)), like ClosedByUser.
            (Created, LeaseExpired)
            | (Authorized, LeaseExpired)
            | (Connecting, LeaseExpired)
            | (TransportReady, LeaseExpired)
            | (FirstFrame, LeaseExpired)
            | (InputReady, LeaseExpired)
            | (TransportLost, LeaseExpired)
            | (Recovering, LeaseExpired)
            | (Closed, LeaseExpired) => Closed,
            // Detection records: state unchanged, counters increment.
            // At the cumulative threshold the session closes (U-06).
            (_, NonceReplayDetected) if self.state != Closed => {
                self.note_replay();
                self.state
            }
            (_, SequenceViolation) if self.state != Closed => {
                self.note_sequence_violation();
                self.state
            }
            (Closed, ClosedByUser) | (Closed, AuthorizationRevoked) => Closed,
            (_, ClosedByUser) | (_, AuthorizationRevoked) => Closed,
            _ => {
                return Err(InvalidTransition {
                    state: self.state,
                    event,
                })
            }
        };
        match (self.state, event, next) {
            (_, TransportLostDetected, TransportLost) => self.enter_transport_lost(),
            (_, _, Closed) => self.enter_closed(),
            _ => self.state = next,
        }
        match event {
            AuthorizationApproved => {
                self.lease_deadline = Some(self.now_ms + LEASE_MAX_MS);
            }
            AuthorizationRenewed => {
                self.lease_deadline = Some(self.now_ms + LEASE_MAX_MS);
            }
            ConnectRequested => {
                // Connect timeout starts here (F-06).
                self.connecting_since_ms = Some(self.now_ms);
            }
            TransportEstablished => {
                // First-frame timeout starts here (F-06).
                self.connecting_since_ms = None;
                self.transport_ready_since_ms = Some(self.now_ms);
            }
            FrameDecoded => {
                self.transport_ready_since_ms = None;
            }
            InputChannelReady => {
                // Idle timeout starts here (F-06). Reaching InputReady
                // also ends the recovery cycle: later timeouts are initial
                // failures of a healthy session again.
                self.input_ready_since_ms = Some(self.now_ms);
                self.last_valid_user_action_ms = Some(self.now_ms);
                self.in_recovery_cycle = false;
            }
            ReauthenticationStarted => {
                self.in_recovery_cycle = true;
            }
            ReauthenticationSucceeded => {
                self.generation += 1;
                self.lease_deadline = Some(self.now_ms + LEASE_MAX_MS);
                self.last_input_seq = 0;
                self.last_frame_seq = None;
                self.seen_nonces.clear();
                // Stage B: the old generation's negotiation record is
                // revoked whole with the old generation (B-05 S-06):
                // an old OPEN never carries into the new generation.
                // (The audit log is kept: append-only evidence.)
                self.negotiation_record = None;
                // The old authorization is void with the old generation: a
                // fresh snapshot (new credential) must be attached before
                // any further guarded operation can succeed.
                self.authorization = None;
                self.recovery_attempts = 0;
                // NOTE: in_recovery_cycle stays true — the connect flow
                // after re-authentication is still part of this recovery
                // cycle. It clears when InputReady is reached, or on close.
            }
            _ => {}
        }
        Ok(self.state)
    }

    /// Model a logical key press. Only possible while `InputReady`; returns
    /// whether the key is now held. Entering `TransportLost` / `Closed`
    /// releases it (see `enter_transport_lost` / `enter_closed`).
    pub fn press_logical_key(&mut self) -> bool {
        if self.state != SessionState::InputReady {
            return false;
        }
        if let Some(deadline) = self.lease_deadline {
            if self.now_ms >= deadline {
                self.enter_closed();
                return false;
            }
        }
        self.logical_keys_held = true;
        true
    }

    /// Queue one input that still awaits confirmation. Only possible while
    /// `InputReady`. Unconfirmed inputs are dropped (never replayed) when
    /// the transport is lost.
    pub fn queue_unconfirmed_input(&mut self) -> bool {
        if self.state != SessionState::InputReady {
            return false;
        }
        if let Some(deadline) = self.lease_deadline {
            if self.now_ms >= deadline {
                self.enter_closed();
                return false;
            }
        }
        self.pending_unconfirmed += 1;
        true
    }

    /// Attach a read-only authorization snapshot to this session.
    ///
    /// The snapshot must come from an already-verified short-term
    /// credential (synthetic in model tests). Attaching replaces any
    /// previous snapshot wholesale; capabilities can never be added to an
    /// existing snapshot. Re-authentication clears the snapshot, so a
    /// fresh one must be attached for the new generation.
    pub fn attach_authorization(&mut self, authorization: AuthorizationSnapshot) {
        self.authorization = Some(authorization);
    }

    /// Set the trusted local negotiation endpoint configuration
    /// (contract §3.2, CS-X2): this end's role and supported body
    /// versions. Set once by the endpoint owner before any
    /// negotiation use; `Session::new()` starts unconfigured.
    ///
    /// - The version list must pass `validate_version_list`,
    ///   otherwise `Err(PolicyDenied)` and nothing is stored.
    /// - While a live record for the current generation exists
    ///   (negotiation already started), the endpoint is locked:
    ///   `Err(PolicyDenied)`, no rewrite.
    /// - A stored configuration may only be re-set to the same
    ///   value (idempotent `Ok(())`); a different value is refused
    ///   with `Err(PolicyDenied)` — endpoint identity does not
    ///   change within a `Session` lifetime, and re-authentication
    ///   does not change it either.
    ///
    /// Pure configuration: creates no negotiation record, counts
    /// nothing, records no audit event. May be called in any
    /// session state, but must happen before the first negotiation
    /// use.
    pub fn configure_negotiation_endpoint(
        &mut self,
        role: NegotiationRole,
        local_versions: &[u16],
    ) -> Result<(), InputRejection> {
        if validate_version_list(local_versions).is_err() {
            return Err(InputRejection::PolicyDenied);
        }
        if let Some(record) = &self.negotiation_record {
            if record.generation == self.generation {
                return Err(InputRejection::PolicyDenied);
            }
        }
        let new_config = NegotiationEndpointConfig {
            role,
            local_versions: local_versions.to_vec(),
        };
        if let Some(existing) = &self.negotiation_endpoint {
            if *existing != new_config {
                return Err(InputRejection::PolicyDenied);
            }
            return Ok(());
        }
        self.negotiation_endpoint = Some(new_config);
        Ok(())
    }

    /// The single capability choke point (ADR-009 §三 M-04, G-01).
    ///
    /// Every guarded operation calls this before executing: `accept_input`
    /// and the `file.write` model path both go through it. Returns
    /// `PolicyDenied` when no snapshot is attached, when the snapshot is
    /// bound to another generation, or when the snapshot does not grant
    /// the requested action. `automation.execute` has no granting
    /// capability and is always denied.
    pub fn authorize_action(&self, action: Action) -> Result<(), InputRejection> {
        if self.state == SessionState::Closed {
            return Err(InputRejection::SessionExpired);
        }
        let authorization = self
            .authorization
            .as_ref()
            .ok_or(InputRejection::PolicyDenied)?;
        if authorization.generation() != self.generation {
            return Err(InputRejection::PolicyDenied);
        }
        if authorization.session_id() != self.session_id {
            return Err(InputRejection::PolicyDenied);
        }
        if authorization.grants(action) {
            Ok(())
        } else {
            Err(InputRejection::PolicyDenied)
        }
    }

    /// Shared guard for guarded operations: state, lease, idle, then
    /// capability. Check order is frozen (ADR-009 §八 U-14 取回补正完整版):
    /// Closed first, then lease expiry, then non-`InputReady`. An idle
    /// timeout (120 s without a valid user action) also closes the
    /// session here, reporting `SessionExpired` (PROTOCOL-v1 §8 lists idle
    /// timeout under `SESSION_EXPIRED`). A rejected operation has no side
    /// effects.
    fn guard_operation(&mut self, action: Action) -> Result<(), InputRejection> {
        if self.state == SessionState::Closed {
            return Err(InputRejection::SessionExpired);
        }
        if let Some(deadline) = self.lease_deadline {
            if self.now_ms >= deadline {
                self.enter_closed();
                return Err(InputRejection::LeaseExpired);
            }
        }
        if self.state != SessionState::InputReady {
            return Err(InputRejection::NotInputReady);
        }
        if let Some(last) = self.last_valid_user_action_ms {
            if self.now_ms >= last.saturating_add(IDLE_TIMEOUT_MS) {
                self.enter_closed();
                return Err(InputRejection::SessionExpired);
            }
        }
        self.authorize_action(action)
    }

    /// Model `file.write` operation (ADR-009 §三 M-04, G-01).
    ///
    /// The file execution path calls the same [`authorize_action`] choke
    /// point as `accept_input`. This model performs no real file I/O; a
    /// successful call only records the acceptance for audit. A missing
    /// `file.write` capability (or a forbidden `automation.execute`
    /// attempt) is denied with `PolicyDenied` and the session is
    /// unaffected.
    pub fn file_write(&mut self) -> Result<(), InputRejection> {
        self.guard_operation(Action::FileWrite)?;
        self.file_writes_accepted += 1;
        // An accepted file.write is a valid user action (F-06): it
        // refreshes the idle clock. A denied attempt does not.
        self.last_valid_user_action_ms = Some(self.now_ms);
        Ok(())
    }

    /// Model `file.read` operation (Sprint 05 P0-3, mirrors `file_write`).
    ///
    /// Same choke point ([`authorize_action`]) and same guard
    /// ([`guard_operation`]: state, lease, `InputReady`, idle, then
    /// capability). This model performs no real file I/O; a successful
    /// call only records the acceptance for audit. A missing `file.read`
    /// capability is denied with `PolicyDenied` and the session is
    /// unaffected.
    pub fn file_read(&mut self) -> Result<(), InputRejection> {
        self.guard_operation(Action::FileRead)?;
        self.file_reads_accepted += 1;
        // An accepted file.read is a valid user action (F-06): it
        // refreshes the idle clock. A denied attempt does not.
        self.last_valid_user_action_ms = Some(self.now_ms);
        Ok(())
    }

    /// Shared frame-acceptance pre-checks for [`Self::accept_frame`]
    /// and [`Self::accept_file_frame`] (QFCORE-ADR-033 FT-033-01,
    /// D01-R1): session not `Closed`; lease not expired; optional
    /// capability authorization (`required`); length prefix *before*
    /// any payload allocation; control-payload limit for control
    /// frames. Deliberately NOT `frame_seq` continuity: control
    /// frames check that in `accept_frame`, file frames skip it in
    /// `accept_file_frame`. The two methods must stay in sync here —
    /// a file frame is a `message_type=CONTROL` inner message, so it
    /// gets exactly the same pre-checks as a control frame.
    fn accept_frame_prechecks(
        &mut self,
        required: Option<Action>,
        declared_len: usize,
        actual_len: usize,
        control_payload_len: Option<usize>,
    ) -> Result<(), FrameError> {
        if self.state == SessionState::Closed {
            return Err(FrameError::SessionExpired);
        }
        if let Some(deadline) = self.lease_deadline {
            if self.now_ms >= deadline {
                self.enter_closed();
                return Err(FrameError::LeaseExpired);
            }
        }
        if let Some(action) = required {
            match self.authorize_action(action) {
                Ok(()) => {}
                Err(InputRejection::PolicyDenied) => {
                    return Err(FrameError::PolicyDenied);
                }
                Err(InputRejection::SessionExpired) => {
                    return Err(FrameError::SessionExpired);
                }
                Err(_) => return Err(FrameError::PolicyDenied),
            }
        }
        if let Err(err) = crate::frame::check_frame_length(declared_len, actual_len) {
            self.frame_rejections += 1;
            self.enter_closed();
            return Err(err);
        }
        if let Some(payload_len) = control_payload_len {
            if let Err(err) = crate::frame::check_control_payload_len(payload_len) {
                self.frame_rejections += 1;
                self.enter_closed();
                return Err(err);
            }
        }
        Ok(())
    }

    /// Accept one frame (G-05, PROTOCOL-v1 §2.2). Control frames only —
    /// file frames (`message_type=CONTROL` + `input_type=FILE_OPERATION`)
    /// use [`Self::accept_file_frame`] instead.
    ///
    /// Checks, in order: session not `Closed`; lease not expired;
    /// optional capability authorization (`required`); length prefix
    /// *before* any payload allocation (`FRAME_TOO_LARGE` /
    /// `MALFORMED_FRAME` — both reject and close the session at once);
    /// control-payload limit for control frames; then `frame_seq`
    /// strict continuity (first frame of a generation is 0, then exactly
    /// `last_frame_seq + 1`; a violation counts toward the cumulative
    /// U-06 close threshold).
    ///
    /// `control_payload_len` is `Some` ONLY for frames carrying a
    /// `message_type=CONTROL` inner message, and `None` for every
    /// other frame kind (QFCORE-G2-001 §四, reading B): the 64 KiB
    /// sub-limit constrains the inner Control message's encoded
    /// length only, never a Handshake / Authorization / Error inner
    /// message. `declared_len` / `actual_len` are TOTAL wire-frame
    /// lengths (4-byte prefix + envelope); see
    /// [`crate::frame::check_frame_length`]. A policy
    /// denial (`POLICY_DENIED`) does NOT close the session.
    pub fn accept_frame(
        &mut self,
        required: Option<Action>,
        frame_seq: u64,
        declared_len: usize,
        actual_len: usize,
        control_payload_len: Option<usize>,
    ) -> Result<(), FrameError> {
        self.accept_frame_prechecks(required, declared_len, actual_len, control_payload_len)?;
        let expected = match self.last_frame_seq {
            None => Some(0),
            Some(last) => last.checked_add(1),
        };
        match expected {
            Some(expected) if frame_seq == expected => {
                self.last_frame_seq = Some(frame_seq);
                Ok(())
            }
            _ => {
                self.note_sequence_violation();
                Err(FrameError::SequenceViolation)
            }
        }
    }

    /// Accept one file frame (QFCORE-ADR-033 FT-033-01, D01-R1;
    /// PROTOCOL-v1 §9 "文件消息接线").
    ///
    /// A file frame is NOT a separate wire type: the `.proto`
    /// `MessageType` has no `FILE` value, so on the wire a file
    /// message is `message_type=CONTROL` with inner
    /// `input_type=FILE_OPERATION` and `input_seq=0` ("kind=FILE" is
    /// only a business-layer label). The caller must already have
    /// established, from the inner message type, that this frame is
    /// a file message; control frames must keep using
    /// [`Self::accept_frame`].
    ///
    /// Checks shared with `accept_frame`, in the same order:
    /// session not `Closed`; lease not expired; optional capability
    /// authorization (`required`); length prefix *before* any payload
    /// allocation; and the 65,536-byte inner Control limit — which
    /// DOES apply here, because the file message is carried inside a
    /// Control inner message (`control_payload_len` must be `Some`
    /// with the inner message's encoded length, exactly as for a
    /// control frame). A length / payload violation rejects and
    /// closes the session, exactly as in `accept_frame`.
    ///
    /// What differs: `frame_seq` continuity is NOT checked and
    /// `last_frame_seq` is NOT advanced — the carried `frame_seq`
    /// (the sender's current control-counter value, i.e. the value
    /// the next control frame will use) is accepted as carried and
    /// ignored for continuity. A lost file frame therefore never
    /// breaks the next control frame's continuity check, and a file
    /// frame never counts toward the U-06 sequence-violation close
    /// threshold. `frame_seq` is deliberately an unused parameter:
    /// it documents that the value is carried on the wire but not
    /// consumed as a sequence number.
    ///
    /// Generation, nonce and transfer-ID binding are NOT checked
    /// here — the same split as for control inputs, where
    /// [`Self::accept_input`] does generation / nonce: the
    /// file-message layer enforces the current generation, per-frame
    /// nonce, file-operation authorization and transfer binding
    /// (PROTOCOL-v1 §9; ADR-030 D-01). A file frame must never be
    /// exempt from those checks.
    pub fn accept_file_frame(
        &mut self,
        required: Option<Action>,
        frame_seq: u64,
        declared_len: usize,
        actual_len: usize,
        control_payload_len: Option<usize>,
    ) -> Result<(), FrameError> {
        // Carried on the wire (= the sender's current control counter
        // value) but not a consumed sequence number: no continuity
        // check, no advance of `last_frame_seq`.
        let _ = frame_seq;
        self.accept_frame_prechecks(required, declared_len, actual_len, control_payload_len)
    }

    /// Submit one control input, guarded by state, lease, capability,
    /// generation, nonce and sequence — in that order. See the contract §6.
    ///
    /// `action` is the input kind being submitted (`InputKeyboard` or
    /// `InputPointer`); it is checked against the attached authorization
    /// snapshot via [`authorize_action`].
    pub fn accept_input(
        &mut self,
        action: Action,
        generation: u64,
        nonce: u128,
        input_seq: u64,
    ) -> Result<(), InputRejection> {
        self.guard_operation(action)?;
        if generation != self.generation {
            return Err(InputRejection::GenerationMismatch);
        }
        self.prune_nonces();
        if self.seen_nonces.iter().any(|&(n, _)| n == nonce) {
            self.note_replay();
            return Err(InputRejection::NonceReplay);
        }
        // Strict continuity (ADR-009 §三, U-13): only exactly
        // `last_input_seq + 1` is accepted. Gaps, repeats and regressions
        // are all rejected; a violation executes nothing, updates no
        // accepted sequence, and does NOT record the nonce as a successful
        // input. Overflow must never wrap: `checked_add` failing is a
        // violation that terminates the channel (caller must rebuild).
        let expected = match self.last_input_seq.checked_add(1) {
            Some(expected) => expected,
            None => {
                self.note_sequence_violation();
                return Err(InputRejection::SequenceViolation);
            }
        };
        if input_seq != expected {
            self.note_sequence_violation();
            return Err(InputRejection::SequenceViolation);
        }
        self.seen_nonces.push((nonce, self.now_ms));
        self.last_input_seq = input_seq;
        // An accepted input is a valid user action (F-06): it refreshes
        // the idle clock.
        self.last_valid_user_action_ms = Some(self.now_ms);
        Ok(())
    }

    /// Accept one file message's session-level checks — the
    /// file-message choke point (QFCORE-ADR-034 §十 (b);
    /// PROTOCOL-v1 §9 "文件消息接线"; Sprint 06 file-transfer
    /// adapter). The transport adapter MUST call this before any
    /// state-changing receiver operation (`ResumeReceiver::
    /// accept_chunk` / `accept_manifest`); a file message must
    /// never reach those operations on the strength of
    /// `accept_file_frame` alone, and never with `required=None`.
    ///
    /// Mirrors [`Self::accept_input`] minus `input_seq` continuity:
    /// file messages all carry `input_seq=0` by frozen design
    /// (D-01: no independent `file_seq`, no control `frame_seq`
    /// continuity for file frames), so strict input-sequence
    /// continuity is meaningless for them; the anti-replay
    /// mechanism for file messages is the per-frame 128-bit nonce
    /// (`Envelope.request_id`), checked here exactly as
    /// `accept_input` checks control-input nonces.
    ///
    /// Checks, in order: state / lease / `InputReady` / idle,
    /// then capability ([`Self::authorize_action`]), then
    /// generation, then nonce freshness. On success the nonce is
    /// recorded (retained ≥ 300 s, `NONCE_RETENTION_MS`) and the
    /// idle clock is refreshed. On any failure nothing is recorded
    /// and nothing is executed. A replayed nonce is recorded via
    /// `note_replay` (U-06 cumulative close, same as control
    /// inputs). A nonce rejected for the wrong generation is NOT
    /// recorded, so it stays usable under the correct generation.
    ///
    /// The nonce is recorded before the caller dispatches to the
    /// resume layer: a later resume-layer rejection (e.g. a chunk
    /// hash mismatch) consumes the nonce, and any retry must carry
    /// a fresh nonce — each wire message is a distinct message.
    pub fn accept_file_message(
        &mut self,
        action: Action,
        generation: u64,
        nonce: u128,
    ) -> Result<(), InputRejection> {
        self.guard_operation(action)?;
        if generation != self.generation {
            return Err(InputRejection::GenerationMismatch);
        }
        self.prune_nonces();
        if self.seen_nonces.iter().any(|&(n, _)| n == nonce) {
            self.note_replay();
            return Err(InputRejection::NonceReplay);
        }
        self.seen_nonces.push((nonce, self.now_ms));
        // An accepted file message is a valid user action (F-06):
        // it refreshes the idle clock.
        self.last_valid_user_action_ms = Some(self.now_ms);
        Ok(())
    }

    /// Close the session after a malformed file message
    /// (PROTOCOL-v1 §8: `MALFORMED_FRAME` rejects AND closes the
    /// session; QFCORE-ADR-034 §十 (c)). This is the consumer-side
    /// close hook for message-layer malformed file messages — bad
    /// inner shape, `input_seq != 0`, a missing or short nonce, an
    /// out-of-range chunk index, a chunk length mismatch. Frame-layer
    /// length violations already close inside
    /// `accept_frame_prechecks`; this hook covers the cases that
    /// only the file-message layer can see.
    ///
    /// Callers must invoke this ONLY when the wire error code is
    /// `MALFORMED_FRAME`. Other resume-layer rejections
    /// (`CHUNK_HASH_MISMATCH`, `MANIFEST_CONFLICT`,
    /// `SEQUENCE_VIOLATION`, `SESSION_EXPIRED`) must NOT close the
    /// session. Idempotent on an already-`Closed` session. This is
    /// not a state-machine event: no new `SessionEvent` variant is
    /// added (the nine-state enum is frozen); the close itself is
    /// the same terminal transition `enter_closed` performs.
    pub fn close_for_malformed_frame(&mut self) {
        self.enter_closed();
    }
}

/// Trusted endpoint configuration (contract §3.2, CS-X2). Private;
/// constructed only via [`Session::configure_negotiation_endpoint`].
/// The endpoint role and its supported versions are endpoint
/// configuration, not per-frame data.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NegotiationEndpointConfig {
    role: NegotiationRole,
    local_versions: Vec<u16>,
}

// --- Stage B: isolated Session negotiation wiring --------------------
// QFCORE-IMP-CODE-GATE-001-STAGE-B-REWORK-2: APPROVED (STAGE-B ISOLATED
// SESSION INTEGRATION / IMPLEMENTATION AUTHORIZED). Five isolated jobs
// only (no real file I/O, no real relay, no production entry, no
// deploy):
//   1. shared nonce in `seen_nonces` (step-6 precheck, step-9 ACCEPT
//      commit, U-06 replay disposal; no separate replay domain, no
//      `PersistentNonceStore::observe()`);
//   2. negotiation state + revocation on the real `Session` object;
//   3. OPEN gate for file business between the router and the file
//      choke point (`FileTransferAdapter::receive_wire_frame`);
//   4. controlled concurrency tests (see
//      `tests/s06_negotiation_dispatcher_concurrency.rs`);
//   5. controlled isolated integration (FakeClock, test
//      authorizations, in-memory frames, simulated send queue).
//
// Lock model: this crate's `Session` has no internal lock; the
// "session lock" is the caller's exclusive `&mut Session` borrow.
// Every method below runs its steps 5..10 in ONE `&mut self` call,
// so no other code can interleave between the step-9 recheck and the
// step-10 transition. No method below performs I/O of any kind: no
// disk, no network, no `PersistentNonceStore`, no wall-clock read.
// The only time source is the monotonic `Session::now_ms` (and the
// `authorization_expired` boolean the CALLER computes outside the
// lock, see B-04 / CODE-001-D).
//
// Error order (design §6.2.10, SB-RW1-02 v2, REWORK-2 merged rule):
//   E-GEN-ID (envelope session id) -> E-ROLE (subtype receivable) ->
//   E-PRE (Closed -> lease -> InputReady -> authorization ->
//   authorization expiry -> revocation) -> E-GEN-GEN (generation ->
//   idle -> nonce / U-06) -> E-SHAPE / decode -> E-DUP / semantics
//   (`decide`) -> step 9 (commit, ACCEPT only) -> step 10 (record
//   transition). U-06 is first only among the errors AFTER
//   generation/idle; it is never the first choice of the whole
//   E-GEN-GEN group, and it outranks only the LATER semantic errors
//   (E-ACK, E-OPENCONFIRM).

impl Session {
    /// Read-only lease-expiry determination (monotonic clock only).
    /// True when a lease deadline exists and `now_ms` reached it.
    /// Does not close the session: the caller determines the
    /// category first, then executes the close the category
    /// requires in the same protected boundary (REWORK-2
    /// constraint: an E-PRE read-only check must never cancel a
    /// lease-expiry close, and must never close early either).
    fn lease_expired(&self) -> bool {
        match self.lease_deadline {
            Some(deadline) => self.now_ms >= deadline,
            None => false,
        }
    }

    /// Read-only idle-expiry determination (monotonic clock only).
    /// True only while `InputReady` with a last-valid-action time
    /// at least `IDLE_TIMEOUT_MS` in the past. `None` (no valid
    /// action yet) never counts as expired.
    fn idle_expired(&self) -> bool {
        self.state == SessionState::InputReady
            && match self.last_valid_user_action_ms {
                Some(last) => self.now_ms >= last.saturating_add(IDLE_TIMEOUT_MS),
                None => false,
            }
    }

    /// Append one negotiation audit event, stamped with the
    /// generation live at this moment (B-05 §2.6 S-10). Append-only:
    /// the log survives re-authentication and close, so a later
    /// generation cannot erase an earlier generation's evidence.
    fn audit_negotiation(&mut self, category: &'static str, reason: &'static str) {
        self.negotiation_audit.push(NegotiationAuditEvent {
            generation: self.generation,
            category,
            reason,
        });
    }

    /// The negotiation record for the CURRENT generation, creating
    /// a fresh one (state `Unnegotiated`, this session, this
    /// generation) when none exists, or discarding a stale one
    /// whole when the generation changed (re-authentication revokes
    /// the old OPEN as a whole, B-05 S-06). `role` /
    /// `local_versions` are used only when creating a fresh record:
    /// the endpoint role and its supported versions are endpoint
    /// configuration, not per-frame data, so an existing record
    /// keeps the values it was created with.
    fn negotiation_record_for(
        &mut self,
        role: NegotiationRole,
        local_versions: &[u16],
    ) -> &mut NegotiationStateRecord {
        let stale = match &self.negotiation_record {
            Some(record) => record.generation != self.generation,
            None => false,
        };
        if stale {
            self.negotiation_record = None;
        }
        if self.negotiation_record.is_none() {
            self.negotiation_record = Some(
                NegotiationStateRecord::new(self.session_id, self.generation, role)
                    .with_local_versions(local_versions.to_vec()),
            );
        }
        self.negotiation_record
            .as_mut()
            .expect("record just created")
    }

    /// Step-6 freshness precheck (B-01 §4.1): read-only.
    /// `generation` is the ENVELOPE generation. Returns `Ok(())`
    /// when the nonce has not been seen in the current generation's
    /// window, `Err(GenerationMismatch)` when the envelope
    /// generation is not the current generation, `Err(NonceReplay)`
    /// when the nonce was already seen (still inside the 300 s
    /// retention window). A nonce seen longer ago than
    /// `NONCE_RETENTION_MS` is treated as unseen (windowed
    /// predicate, no pruning here — pruning would mutate, and this
    /// step must be side-effect-free; see B-01 §4.1). The result is
    /// a snapshot-style hint only: step 9 re-checks inside the lock
    /// (R-3).
    ///
    /// `&self` (shared borrow) is itself the proof of no mutation:
    /// this function cannot change the session, the nonce set, the
    /// replay counter, or the idle clock.
    pub(crate) fn check_negotiation_nonce(
        &self,
        generation: u64,
        nonce: u128,
    ) -> Result<(), InputRejection> {
        if generation != self.generation {
            return Err(InputRejection::GenerationMismatch);
        }
        let seen = self.seen_nonces.iter().any(|&(n, seen_at)| {
            n == nonce && self.now_ms.saturating_sub(seen_at) <= NONCE_RETENTION_MS
        });
        if seen {
            Err(InputRejection::NonceReplay)
        } else {
            Ok(())
        }
    }

    /// Step-9 session-precondition recheck for the final nonce
    /// submission (B-01 §4.2 step (1), R-3a/R-3b): Closed, lease,
    /// InputReady, idle — inline, never `guard_operation()` (its
    /// frozen order puts idle before authorization and it carries
    /// the capability check, both wrong for the step-9 recheck;
    /// SB-RW1-02 F2-7). The category is determined first; a
    /// lease/idle failure then closes the session in this same
    /// boundary and returns the corresponding rejection. Nothing
    /// is recorded, no U-06 is counted, idle is not refreshed.
    /// No authorization check lives here: capability was already
    /// decided at step 5 (the OR precheck) and re-verified at step
    /// 8 (`decide`).
    fn negotiation_recheck_preconditions(&mut self) -> Result<(), InputRejection> {
        if self.state == SessionState::Closed {
            return Err(InputRejection::SessionExpired);
        }
        if self.lease_expired() {
            self.enter_closed();
            return Err(InputRejection::LeaseExpired);
        }
        if self.state != SessionState::InputReady {
            return Err(InputRejection::NotInputReady);
        }
        if self.idle_expired() {
            self.enter_closed();
            return Err(InputRejection::SessionExpired);
        }
        Ok(())
    }

    /// Step-9 final nonce submission (B-01 §4.2): ACCEPT only. Runs,
    /// in order: (1) recheck the session preconditions (Closed,
    /// lease, InputReady, idle — see
    /// `negotiation_recheck_preconditions`); (2) generation check;
    /// (3) `prune_nonces()`; (4) replay recheck — a hit counts U-06
    /// exactly once via `note_negotiation_replay()` and returns
    /// `Err(NonceReplay)` without pushing or refreshing idle; (5)
    /// push the nonce; (6) refresh the idle clock. Steps (4)–(6)
    /// run consecutively in this one `&mut self` call, so no other
    /// code can interleave a second registration of the same nonce.
    /// No `Action` parameter, no `authorize_action()` call:
    /// capability/authorization were already decided at step 5 (the
    /// OR precheck) and re-verified at step 8.
    ///
    /// R-3c (the wait deadline): the deadline is re-confirmed by
    /// `decide()` in the same `&mut self` call, immediately before
    /// this commit, with the same frozen `now_ms` — no clock
    /// movement can happen between the two, so the commit does not
    /// need a second deadline check of its own.
    pub(crate) fn commit_negotiation_nonce(
        &mut self,
        generation: u64,
        nonce: u128,
    ) -> Result<(), InputRejection> {
        // (1) Session preconditions (R-3a/R-3b re-confirmation).
        self.negotiation_recheck_preconditions()?;
        // (2) Generation.
        if generation != self.generation {
            return Err(InputRejection::GenerationMismatch);
        }
        // (3) Prune expired nonces. After pruning, every retained
        // nonce is inside the retention window, so the plain
        // equality check in (4) is exactly the windowed predicate.
        self.prune_nonces();
        // (4) Replay recheck (R-3d/R-3e: the pure-byte parse result
        // may be reused, but the session facts are re-confirmed
        // here, inside the lock).
        let seen = self.seen_nonces.iter().any(|&(n, _)| n == nonce);
        if seen {
            return Err(self.note_negotiation_replay());
        }
        // (5) Register.
        self.seen_nonces.push((nonce, self.now_ms));
        // (6) Refresh the idle clock: an accepted frame is a valid
        // user action (F-06, same as `accept_input`).
        self.last_valid_user_action_ms = Some(self.now_ms);
        Ok(())
    }

    /// The ONLY negotiation-replay counting path (SB-RW1-01, B-01
    /// §4.4(b)). Returns the rejection the caller must return; the
    /// caller writes `return Err(self.note_negotiation_replay());`
    /// (commit step (4)) or the equivalent `Err(...)` wrapping in a
    /// step-6 disposition. This is the single `note_replay()` call
    /// site for negotiation replays in the whole crate (B-03 audit
    /// checks this); `accept_input` / `accept_file_message` keep
    /// their own existing call sites.
    fn note_negotiation_replay(&mut self) -> InputRejection {
        self.note_replay();
        InputRejection::NonceReplay
    }

    /// Step-5 OR authorization precheck (design §7). Passes when
    /// the session is `InputReady`, the frame is addressed to this
    /// session (`session_id` matches), the attached snapshot is
    /// bound to this session at `generation` (the SESSION's current
    /// generation — the frame's CLAIMED generation is judged at
    /// E-GEN-GEN item 7, never here; see below), and the snapshot
    /// grants `FileRead` OR `FileWrite` (either direction may open
    /// the channel; direction-specific checks stay with the file
    /// choke point, B-05 S-09). Fails closed (`PolicyDenied`) on
    /// any missing piece, including no snapshot at all.
    ///
    /// CODE-001-D / B-04: this function NEVER judges credential
    /// validity periods. It does not compare `now_ms` with
    /// `expires_at_ms` in any form; expiry is the caller's
    /// exogenous `authorization_expired` boolean (E-PRE item 5).
    /// `synthetic()` snapshots are isolation-test only (FCN-B01-R1
    /// OPEN).
    pub(crate) fn precheck_negotiation_authorization(
        &self,
        session_id: [u8; 16],
        generation: u64,
    ) -> Result<(), InputRejection> {
        if self.state != SessionState::InputReady {
            return Err(InputRejection::NotInputReady);
        }
        if session_id != self.session_id {
            return Err(InputRejection::PolicyDenied);
        }
        if generation != self.generation {
            return Err(InputRejection::PolicyDenied);
        }
        // OR: either file direction grants the channel (design §7).
        match self.authorize_action(Action::FileRead) {
            Ok(()) => Ok(()),
            Err(_) => self.authorize_action(Action::FileWrite),
        }
    }

    /// E-PRE items 2..6, read-only determination (SB-RW1-02 v2).
    /// Item 1 (session Closed) is checked by the caller before
    /// this (it yields `SessionClosed`, not a rejection). Returns
    /// the failure as `InputRejection`; the caller executes the
    /// close the category requires (lease) in the same boundary —
    /// this function itself never closes anything.
    ///
    /// Item order (authoritative, design §6.2.10): lease (2) ->
    /// InputReady (3) -> authorization (4) -> authorization expiry
    /// (5) -> revocation (6). Item 5 is an EXOGENOUS boolean:
    /// `authorization_expired` is computed by the CALLER outside
    /// the lock (B-04 / CODE-001-D: the dispatcher NEVER compares
    /// `now_ms` with `expires_at_ms`, in any form).
    ///
    /// Item 6 (revocation): in the current model a revocation
    /// closes the session the moment it is applied (`Session::apply`
    /// `AuthorizationRevoked` -> `Closed`), so an observed
    /// revocation is already caught by item 1; this step re-asserts
    /// `state != Closed` after items 2..5 as a TOCTOU guard inside
    /// the call. There is no independently observable "revoked but
    /// not yet closed" state (SNAP-03b NOT_APPLICABLE).
    fn negotiation_e_pre(
        &self,
        envelope_session_id: [u8; 16],
        authorization_expired: bool,
    ) -> Result<(), InputRejection> {
        // Item 2: lease.
        if self.lease_expired() {
            return Err(InputRejection::LeaseExpired);
        }
        // Item 3: InputReady.
        if self.state != SessionState::InputReady {
            return Err(InputRejection::NotInputReady);
        }
        // Item 4: authorization (OR of FileRead / FileWrite). The
        // generation passed is the SESSION's current generation
        // (see `precheck_negotiation_authorization`): the frame's
        // claimed generation is E-GEN-GEN item 7's job.
        self.precheck_negotiation_authorization(envelope_session_id, self.generation)?;
        // Item 5: authorization expiry (caller-computed boolean).
        if authorization_expired {
            return Err(InputRejection::PolicyDenied);
        }
        // Item 6: revocation already observed (see doc above).
        if self.state == SessionState::Closed {
            return Err(InputRejection::SessionExpired);
        }
        Ok(())
    }

    /// Map a step-9 commit failure to the dispatcher outcome
    /// (shared by the send and validate-only ACCEPT paths,
    /// STGB-ACC-01). The U-06 case was already counted exactly
    /// once inside the commit (its step (4)); the lease / idle
    /// cases were already closed by the commit's step (1).
    fn negotiation_commit_error_outcome(
        &mut self,
        rejection: InputRejection,
    ) -> NegotiationDispatchOutcome {
        match rejection {
            InputRejection::NonceReplay => {
                // U-06 already counted exactly once inside the
                // commit (step 4).
                self.audit_negotiation("replay", "u-06-step9-recheck");
                NegotiationDispatchOutcome::Replay
            }
            InputRejection::GenerationMismatch => {
                self.audit_negotiation("e-gen-gen", "generation-changed-before-commit");
                NegotiationDispatchOutcome::RejectKeep {
                    error: NegotiationError::GenerationMismatch,
                }
            }
            InputRejection::LeaseExpired => {
                // The commit already closed the session (step-1
                // lease close).
                self.audit_negotiation("lease-expired", "lease-expired-before-commit");
                NegotiationDispatchOutcome::RejectTerminal {
                    error: NegotiationError::LeaseExpired,
                }
            }
            InputRejection::SessionExpired => {
                // The commit already closed the session (step-1
                // idle close).
                self.audit_negotiation("idle-expired", "idle-expired-before-commit");
                NegotiationDispatchOutcome::SessionClosed
            }
            _ => {
                self.audit_negotiation("default-reject", "commit-recheck-denied");
                NegotiationDispatchOutcome::RejectKeep {
                    error: NegotiationError::DefaultRejection,
                }
            }
        }
    }

    /// Start a controller-side negotiation: send the initial
    /// Proposal (contract §1, CS-01 / CS-02 / CS-03 / CS-X3). The
    /// ONLY Session entry for a first Proposal: the caller never
    /// touches `apply_proposal_sent` directly.
    ///
    /// `request_id` is this exchange's body `request_id` (fixed
    /// for the exchange). The CALLER generates it outside the lock
    /// (contract §5.1: the production source is
    /// `Nonce128::try_random()`; `try_random` does file I/O and
    /// must never run inside this call) and passes it in.
    /// `authorization_expired` is the exogenous expiry boolean the
    /// caller computes outside the lock (B-04 / CODE-001-D); pass
    /// `true` without a trustworthy expiry judgement (fail closed).
    ///
    /// Ten pre-flight checks (§1.2, frozen order) run read-only
    /// before the first mutation; any failure returns
    /// `Err(InputRejection)` with zero mutation (no record is
    /// created, rewritten or discarded; no send is counted; the
    /// idle clock is not refreshed) and exactly one audit event.
    /// Lease / idle expiry close the session — that terminal state
    /// is what those checks themselves require, not a half-finished
    /// state. On success the record is created from the trusted
    /// endpoint configuration, `apply_proposal_sent` counts the
    /// first send and starts `T_proposal`, and the immutable
    /// [`NegotiationSendIntent`] for the Proposal is returned.
    ///
    /// Three non-rules (§1.5): initiating does NOT refresh the idle
    /// clock, does NOT require the version list to contain 2, and
    /// does NOT produce an outer-frame nonce.
    pub fn begin_controller_negotiation(
        &mut self,
        request_id: u128,
        authorization_expired: bool,
    ) -> Result<NegotiationSendIntent, InputRejection> {
        // Check 1: session not closed.
        if self.state == SessionState::Closed {
            self.audit_negotiation("session", "session-closed");
            return Err(InputRejection::SessionExpired);
        }
        // Check 2: lease valid (same close-then-audit shape as the
        // dispatcher's E-PRE lease handling).
        if self.lease_expired() {
            let _ = self.apply(SessionEvent::LeaseExpired);
            self.audit_negotiation("lease-expired", "lease-expired");
            return Err(InputRejection::LeaseExpired);
        }
        // Check 3: InputReady.
        if self.state != SessionState::InputReady {
            self.audit_negotiation("e-pre", "session-not-input-ready");
            return Err(InputRejection::NotInputReady);
        }
        // Check 4: idle not expired (same close-then-audit shape as
        // the dispatcher's idle handling).
        if self.idle_expired() {
            let _ = self.check_timeouts();
            self.audit_negotiation("idle-expired", "idle-expired");
            return Err(InputRejection::SessionExpired);
        }
        // Check 5: trusted endpoint configured, and this end is the
        // Controller. The configuration is cloned once so the later
        // `&mut self` steps are not blocked on the borrow.
        let config = match &self.negotiation_endpoint {
            Some(config) => config.clone(),
            None => {
                self.audit_negotiation("e-pre", "negotiation-endpoint-unconfigured");
                return Err(InputRejection::PolicyDenied);
            }
        };
        if config.role != NegotiationRole::Controller {
            self.audit_negotiation("e-pre", "negotiation-endpoint-not-controller");
            return Err(InputRejection::PolicyDenied);
        }
        // Check 6: current-session / current-generation authorization
        // grants FileRead or FileWrite (OR precheck). The error is
        // returned as-is; `NotInputReady` is unreachable here
        // (check 3 already passed).
        if let Err(rejection) =
            self.precheck_negotiation_authorization(self.session_id, self.generation)
        {
            self.audit_negotiation("e-pre", "authorization-denied");
            return Err(rejection);
        }
        // Check 7: authorization not expired (exogenous boolean).
        if authorization_expired {
            self.audit_negotiation("e-pre", "authorization-expired");
            return Err(InputRejection::PolicyDenied);
        }
        // Check 8: version list legal.
        if validate_version_list(&config.local_versions).is_err() {
            self.audit_negotiation("shape", "invalid-version-list");
            return Err(InputRejection::PolicyDenied);
        }
        // Check 9: the current exchange may start (read-only: the
        // record is read, never created here). Allowed only with no
        // record, a stale-generation record, or an `Unnegotiated`
        // current-generation record.
        if let Some(record) = &self.negotiation_record {
            if record.generation == self.generation {
                match record.state {
                    NegotiationState::Unnegotiated => {}
                    NegotiationState::Rejected => {
                        self.audit_negotiation("e-pre", "negotiation-rejected-terminal");
                        return Err(InputRejection::PolicyDenied);
                    }
                    _ => {
                        self.audit_negotiation("e-pre", "negotiation-already-in-progress");
                        return Err(InputRejection::PolicyDenied);
                    }
                }
            }
        }
        // Check 10: the Proposal encodes (theoretically unreachable
        // once check 8 passed; fail closed as an encode failure).
        let body = match encode_proposal(
            request_id,
            self.session_id,
            self.generation,
            &config.local_versions,
        ) {
            Ok(body) => body,
            Err(_) => {
                self.audit_negotiation("shape", "proposal-encode-failed");
                return Err(InputRejection::PolicyDenied);
            }
        };
        // §1.3 step 1: create the record from the TRUSTED
        // configuration values (this method takes no role / versions
        // parameters). A stale-generation record is discarded whole
        // here, and only here.
        let now = self.now_ms;
        self.negotiation_record_for(config.role, &config.local_versions);
        // §1.3 step 2: decode the just-encoded body back to the
        // structured Proposal. Unreachable on failure (the body was
        // just produced by `encode_proposal`); if it ever happened,
        // fail closed as an encode failure without submitting: the
        // fresh `Unnegotiated` record holds no exchange and counts
        // no send.
        let proposal = match decode_negotiation_body(NEGOTIATION_KIND, &body) {
            Ok(NegotiationMessage::Proposal(proposal)) => proposal,
            _ => {
                self.audit_negotiation("shape", "proposal-encode-failed");
                return Err(InputRejection::PolicyDenied);
            }
        };
        // §1.3 step 3: `apply_proposal_sent` stores the canonical
        // Proposal body, binds the exchange id, moves
        // `Unnegotiated` -> `Proposed`, counts the first send
        // (`sends[Proposal] = 1`) and starts `T_proposal`. The
        // record is `Unnegotiated` here by check 9 plus step 1, as
        // its documented precondition requires.
        {
            let record = self
                .negotiation_record
                .as_mut()
                .expect("record just created");
            apply_proposal_sent(record, &proposal, now);
        }
        // §1.3 step 4: the intent's body is the encoded bytes just
        // stored as `accepted_bodies[Proposal]` — the two must be
        // the same byte string.
        debug_assert_eq!(
            self.negotiation_record
                .as_ref()
                .and_then(
                    |record| record.accepted_bodies[NegotiationSubtype::Proposal.index()]
                        .as_deref()
                ),
            Some(body.as_slice()),
            "stored Proposal body must equal the encoded intent body"
        );
        let intent = NegotiationSendIntent::new(
            request_id,
            self.session_id,
            self.generation,
            NegotiationSubtype::Proposal,
            body,
        );
        // §1.3 step 5: one success audit event. The idle clock is
        // NOT refreshed (§1.5).
        self.audit_negotiation("send", "controller-proposal-sent");
        Ok(intent)
    }

    /// The negotiation dispatcher (design §5, steps 5..10; SB-RW1-02
    /// v2 order; REWORK-2 merged U-06 rule). One `&mut self` call
    /// IS the session lock: steps 5..10 run in this single call, so
    /// no other code can interleave between the step-9 recheck and
    /// the step-10 transition.
    ///
    /// Inputs: `role` (this end's role — must equal the trusted
    /// endpoint configuration set via
    /// [`Session::configure_negotiation_endpoint`], otherwise the
    /// frame is refused with `Role`; CS-X2), `_local_versions`
    /// (this end's supported body versions — kept for signature
    /// compatibility with the frozen eight-input dispatcher
    /// contract; the record is created from the trusted
    /// configuration values, never from this parameter), `body` (the
    /// of the 0x09 control frame, WITHOUT the kind byte), the
    /// envelope's `generation` / `session_id`, the outer frame's
    /// `nonce`, and `authorization_expired` — an EXOGENOUS boolean
    /// the CALLER computes outside the lock (B-04 / CODE-001-D:
    /// the dispatcher NEVER compares `now_ms` with `expires_at_ms`,
    /// in any form; without a trustworthy expiry judgement the
    /// caller must pass `true`, i.e. fail closed).
    ///
    /// Order (authoritative, design §6.2.10 + SB-RW1-02 v2):
    /// E-GEN-ID (envelope session id) -> E-ROLE (subtype
    /// receivable) -> E-PRE (Closed -> lease -> InputReady ->
    /// authorization -> authorization expiry -> revocation) ->
    /// E-GEN-GEN (generation -> idle -> nonce / U-06) -> E-SHAPE /
    /// decode -> E-DUP / semantics (`decide`) -> step 9 (commit,
    /// ACCEPT only) -> step 10 (record transition). Generation
    /// (item 7) and idle (item 8) are both checked before the nonce
    /// (item 9), so U-06 never outranks them, and U-06 outranks
    /// only the LATER semantic errors (E-ACK, E-OPENCONFIRM).
    ///
    /// Exactly one audit event is recorded per call (the first
    /// matching category), stamped with the generation live at that
    /// moment.
    ///
    /// Eight inputs (role, versions, body, envelope generation,
    /// envelope session id, frame nonce, authorization-expired
    /// flag) are the frozen dispatcher contract (B-01/B-02/SB-RW1);
    /// bundling them would change the approved interface, so the
    /// argument-count lint is allowed here with this reason.
    #[allow(clippy::too_many_arguments)]
    pub fn receive_negotiation_frame(
        &mut self,
        role: NegotiationRole,
        _local_versions: &[u16],
        body: &[u8],
        envelope_generation: u64,
        envelope_session_id: [u8; 16],
        frame_nonce: u128,
        authorization_expired: bool,
    ) -> NegotiationDispatchOutcome {
        let now = self.now_ms;
        // E-GEN-ID (§6.2.10 item 2): the frame must be addressed to
        // this session. (Wire code POLICY_DENIED, same as the
        // router's session-binding rule and the `decide` body-level
        // check.)
        if envelope_session_id != self.session_id {
            self.audit_negotiation("e-gen-id", "session-id-mismatch");
            return NegotiationDispatchOutcome::RejectKeep {
                error: NegotiationError::SessionIdMismatch,
            };
        }
        // CS-X2 (§3.3 item 1): no trusted endpoint configuration,
        // no trustworthy role to receive as. Fail closed before any
        // subtype parsing: state unchanged, no nonce consumed, no
        // idle refresh, no record created.
        if self.negotiation_endpoint.is_none() {
            self.audit_negotiation("e-pre", "negotiation-endpoint-unconfigured");
            return NegotiationDispatchOutcome::RejectKeep {
                error: NegotiationError::DefaultRejection,
            };
        }
        // E-ROLE pre-scan (§6.2.10 item 4): pure bytes only, no
        // session state read. A body shorter than the 3-byte subtype
        // slot cannot carry a subtype at all.
        if body.len() < 3 {
            self.audit_negotiation("shape", "body-too-short-for-subtype");
            return NegotiationDispatchOutcome::RejectKeep {
                error: NegotiationError::Shape,
            };
        }
        let subtype = match NegotiationSubtype::from_byte(body[2]) {
            Some(subtype) => subtype,
            None => {
                self.audit_negotiation("role", "unassigned-subtype");
                return NegotiationDispatchOutcome::RejectKeep {
                    error: NegotiationError::Role,
                };
            }
        };
        if !role_accepts(role, subtype) {
            self.audit_negotiation("role", "subtype-role-mismatch");
            return NegotiationDispatchOutcome::RejectKeep {
                error: NegotiationError::Role,
            };
        }
        // CS-X2 (§3.3 item 2): the per-frame `role` must equal the
        // trusted configured role. An existing record whose role
        // disagrees with the passed role is refused, never silently
        // rewritten. State unchanged, no nonce consumed.
        let endpoint_role = self
            .negotiation_endpoint
            .as_ref()
            .map(|config| config.role)
            .expect("endpoint configuration checked above");
        if role != endpoint_role {
            self.audit_negotiation("role", "negotiation-role-mismatch");
            return NegotiationDispatchOutcome::RejectKeep {
                error: NegotiationError::Role,
            };
        }
        // E-PRE item 1: already closed.
        if self.state == SessionState::Closed {
            self.audit_negotiation("session", "session-closed");
            return NegotiationDispatchOutcome::SessionClosed;
        }
        // E-PRE items 2..6 (read-only determination). The lease
        // close is executed here, in the same boundary, AFTER the
        // category was determined (REWORK-2 constraint).
        if let Err(rejection) = self.negotiation_e_pre(envelope_session_id, authorization_expired) {
            return match rejection {
                InputRejection::LeaseExpired => {
                    let _ = self.apply(SessionEvent::LeaseExpired);
                    self.audit_negotiation("lease-expired", "lease-expired");
                    NegotiationDispatchOutcome::RejectTerminal {
                        error: NegotiationError::LeaseExpired,
                    }
                }
                InputRejection::SessionExpired => {
                    self.audit_negotiation("session", "session-closed");
                    NegotiationDispatchOutcome::SessionClosed
                }
                InputRejection::NotInputReady => {
                    self.audit_negotiation("e-pre", "session-not-input-ready");
                    NegotiationDispatchOutcome::RejectKeep {
                        error: NegotiationError::DefaultRejection,
                    }
                }
                InputRejection::PolicyDenied => {
                    self.audit_negotiation("e-pre", "authorization-denied");
                    NegotiationDispatchOutcome::RejectKeep {
                        error: NegotiationError::DefaultRejection,
                    }
                }
                _ => {
                    self.audit_negotiation("default-reject", "e-pre-denied");
                    NegotiationDispatchOutcome::RejectKeep {
                        error: NegotiationError::DefaultRejection,
                    }
                }
            };
        }
        // E-GEN-GEN items 7 + 9, via the step-6 precheck; item 8
        // (idle) sits between them (v2). The precheck is read-only;
        // its result is a hint the step-9 commit re-confirms (R-3).
        let nonce_seen = match self.check_negotiation_nonce(envelope_generation, frame_nonce) {
            Ok(()) => false,
            Err(InputRejection::GenerationMismatch) => {
                self.audit_negotiation("e-gen-gen", "generation-mismatch");
                return NegotiationDispatchOutcome::RejectKeep {
                    error: NegotiationError::GenerationMismatch,
                };
            }
            Err(InputRejection::NonceReplay) => true,
            Err(_) => {
                self.audit_negotiation("default-reject", "step6-precheck-denied");
                return NegotiationDispatchOutcome::RejectKeep {
                    error: NegotiationError::DefaultRejection,
                };
            }
        };
        // E-GEN-GEN item 8 (idle): checked BEFORE the nonce
        // disposition (v2). A replayed nonce on an idle-expired
        // session is an idle failure, not a U-06: no replay is
        // counted, the session closes (matrix 6b).
        if self.idle_expired() {
            let _ = self.check_timeouts();
            self.audit_negotiation("idle-expired", "idle-expired");
            return NegotiationDispatchOutcome::RejectTerminal {
                error: NegotiationError::IdleExpired,
            };
        }
        // E-GEN-GEN item 9 (nonce / U-06): the step-6 disposition.
        // The single U-06 counting path (SB-RW1-01): the helper
        // returns the rejection, and the dispatcher maps it to the
        // `Replay` outcome. (The `return
        // Err(self.note_negotiation_replay());` caller form applies
        // where the caller returns a `Result` — see
        // `commit_negotiation_nonce` step (4) — while this function
        // returns an outcome enum.)
        if nonce_seen {
            let rejection = self.note_negotiation_replay();
            debug_assert_eq!(rejection, InputRejection::NonceReplay);
            self.audit_negotiation("replay", "u-06-seen-frame-nonce");
            return NegotiationDispatchOutcome::Replay;
        }
        // E-SHAPE + E-DUP / semantics (steps 7..8): decode (pure
        // bytes; the length gate lives inside
        // `decode_negotiation_body`) then the pure decision.
        // `decide` re-confirms binding, generation, lease/idle and
        // the wait deadline from the same values (defence in depth,
        // same lock, frozen `now`).
        let msg = match decode_negotiation_body(NEGOTIATION_KIND, body) {
            Ok(msg) => msg,
            Err(error) => {
                self.audit_negotiation(error_category(&error), "decode-shape");
                return NegotiationDispatchOutcome::RejectKeep { error };
            }
        };
        // The record for this generation (fresh `Unnegotiated` when
        // none exists; a stale generation is discarded whole).
        // CS-X2 (§3.3 item 3): the record is created from the
        // TRUSTED endpoint configuration, never from the per-frame
        // parameters — `role` / `local_versions` stay in the
        // signature only (frozen eight-input dispatcher contract)
        // and are not read for record creation. An existing record
        // keeps the values it was created with, as before.
        let (endpoint_role, endpoint_versions) = self
            .negotiation_endpoint
            .as_ref()
            .map(|config| (config.role, config.local_versions.clone()))
            .expect("endpoint configuration checked above");
        self.negotiation_record_for(endpoint_role, &endpoint_versions);
        let outcome = {
            let record = self
                .negotiation_record
                .as_ref()
                .expect("record just created");
            decide(record, &msg, frame_nonce, false, now, false, false)
        };
        match &outcome {
            PrecheckOutcome::Accept { action } => {
                let action = action.clone();
                if action == NegotiationAction::NoSend {
                    // Validate-only (B-05, corrected by
                    // STGB-ACC-01): the send budget is exhausted,
                    // so nothing is sent and the record does not
                    // transition — but the decision is still an
                    // ACCEPT, so the §6.2.12 step-9 submission
                    // runs in full (final nonce check,
                    // registration, idle refresh). A nonce the
                    // step-9 recheck finds already seen takes
                    // the U-06 path inside the commit.
                    if let Err(rejection) =
                        self.commit_negotiation_nonce(envelope_generation, frame_nonce)
                    {
                        return self.negotiation_commit_error_outcome(rejection);
                    }
                    self.audit_negotiation("accept", "validate-only-nosend");
                    return NegotiationDispatchOutcome::AcceptValidateOnly;
                }
                let sends_before = self
                    .negotiation_record
                    .as_ref()
                    .map(|record| record.sends)
                    .unwrap_or([0; 4]);
                // Step 9: final nonce submission (ACCEPT only).
                // The commit re-confirms R-3a..R-3e inside the lock.
                if let Err(rejection) =
                    self.commit_negotiation_nonce(envelope_generation, frame_nonce)
                {
                    return self.negotiation_commit_error_outcome(rejection);
                }
                // Step 10: apply the transition. The send list is
                // derived from the budget BEFORE the commit (the
                // decision-time budget); `apply_accepted` consumes
                // it. A subtype already at the cap sends nothing
                // (defensive: `decide` never produces such an
                // action, but the dispatcher does not trust it).
                let sends = match action_send_subtype(&action) {
                    Some(subtype)
                        if sends_before[subtype.index()] < MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE =>
                    {
                        vec![subtype]
                    }
                    _ => Vec::new(),
                };
                {
                    let record = self
                        .negotiation_record
                        .as_mut()
                        .expect("record just created");
                    apply_accepted(record, &msg, &outcome, now);
                }
                self.audit_negotiation("accept", "negotiation-accepted");
                NegotiationDispatchOutcome::Accept { sends }
            }
            PrecheckOutcome::RejectKeep { error } => {
                let error = *error;
                self.audit_negotiation(error_category(&error), "reject-keep");
                NegotiationDispatchOutcome::RejectKeep { error }
            }
            PrecheckOutcome::RejectTerminal { error } => {
                let error = *error;
                {
                    let record = self
                        .negotiation_record
                        .as_mut()
                        .expect("record just created");
                    apply_terminal_rejection(record, &error);
                }
                // Defensive: `decide` cannot produce a lease/idle
                // terminal here (both booleans were false), but the
                // terminal contract requires the close in the same
                // boundary if one ever appears.
                match error {
                    NegotiationError::LeaseExpired => {
                        let _ = self.apply(SessionEvent::LeaseExpired);
                    }
                    NegotiationError::IdleExpired => {
                        let _ = self.check_timeouts();
                    }
                    _ => {}
                }
                self.audit_negotiation(error_category(&error), "reject-terminal");
                NegotiationDispatchOutcome::RejectTerminal { error }
            }
        }
    }

    /// The file-control router (design §4.1; scheme W, W-1): the
    /// SINGLE production entry for file-control frames. Every
    /// production file frame must pass through this method; the
    /// existing file path (`FileTransferAdapter::receive_wire_frame`)
    /// is called only from here, so the production call-point set
    /// is exactly `{ this router }` (NEG-GATE-05). Direct calls to
    /// `receive_wire_frame` / `accept_file_frame` /
    /// `accept_file_message` stay possible (their signatures and
    /// behaviour are unchanged, scheme W W-4) but are NOT
    /// production entries: NEG-GATE-10 audits the call-point
    /// whitelist on every submission, and any new production call
    /// point must be justified in that audit.
    ///
    /// Inputs: the raw `wire` frame, an optional OPEN `snapshot`
    /// captured earlier (the caller presents its admission
    /// evidence; `None` means "verify from live state at the
    /// decision point", B-05 S-08), this end's negotiation `role` /
    /// `local_versions` (used only when a negotiation frame
    /// arrives), and the exogenous `authorization_expired` boolean
    /// (same rule as the dispatcher: computed by the caller
    /// outside the lock, never by comparing `now_ms` with
    /// `expires_at_ms` here).
    ///
    /// Order (design §4.1): decode (trusted frame) -> not-a-file
    /// routing -> sequence / generation / binding checks -> kind
    /// split (0x09 negotiation vs 0x01..0x08 file business) -> for
    /// file business, the OPEN gate -> the existing file path. The
    /// OPEN gate runs BEFORE any file side effect and BEFORE the
    /// file nonce is consumed (IMP-001-03): a gate denial costs no
    /// nonce and leaves no file trace. The gate also judges
    /// authorization validity from the same exogenous
    /// `authorization_expired` input (STGB-ACC-02). The router's pre-gate checks
    /// mirror the adapter's Steps 1..6 in the same order, so a
    /// negotiation frame and a file frame are judged by the same
    /// binding rules (the adapter re-checks all of them when the
    /// file path runs).
    ///
    /// This method performs no real file I/O itself: the file path
    /// it calls is the existing adapter, which in this isolated
    /// stage operates on the in-memory model only (real file
    /// operations stay closed; the router never opens a file).
    /// The router audits only its own decisions (decode / binding
    /// / malformed / kind rejections); the dispatcher and the gate
    /// audit theirs.
    pub fn route_file_control_frame(
        &mut self,
        adapter: &mut FileTransferAdapter,
        wire: &[u8],
        snapshot: Option<&NegotiationOpenSnapshot>,
        role: NegotiationRole,
        local_versions: &[u16],
        authorization_expired: bool,
    ) -> FileControlRoute {
        let was_closed = self.state == SessionState::Closed;
        // Step 1: trusted decode (the same entry the adapter uses;
        // no second parser is written here). A decode failure is a
        // frame-layer rejection: MALFORMED_FRAME / FRAME_TOO_LARGE
        // close the session (the adapter's Step 1 rule); anything
        // else is rejected without closing.
        let trusted = match decode_trusted_frame(wire) {
            Ok(trusted) => trusted,
            Err(rejection) => {
                let code = rejection.error_code();
                let closes = rejection.closes_session();
                if closes {
                    self.close_for_malformed_frame();
                }
                let closed = !was_closed && self.state == SessionState::Closed;
                self.audit_negotiation("route", "decode-rejected");
                return FileControlRoute::Rejected { code, closed };
            }
        };
        let envelope = &trusted.envelope;
        // Step 2: inner must be Control + FILE_OPERATION. Any other
        // inner type is NotAFileFrame (design §6.3): a local
        // routing error, not a wire error. No close, no nonce, no
        // negotiation state change.
        let TrustedInner::Control(control) = trusted.inner else {
            self.audit_negotiation("route", "not-a-file-frame");
            return FileControlRoute::NotAFileFrame;
        };
        if control.input_type != ProtoInputType::FileOperation as i32 {
            self.audit_negotiation("route", "not-a-file-frame");
            return FileControlRoute::NotAFileFrame;
        }
        // Step 3: input_seq must be 0 on both layers.
        if control.input_seq != 0 || envelope.input_seq != 0 {
            self.close_for_malformed_frame();
            let closed = !was_closed && self.state == SessionState::Closed;
            self.audit_negotiation("route", "input-seq-not-zero");
            return FileControlRoute::Rejected {
                code: "MALFORMED_FRAME",
                closed,
            };
        }
        // Step 4: envelope and inner generations must agree.
        if envelope.generation != control.generation {
            self.close_for_malformed_frame();
            let closed = !was_closed && self.state == SessionState::Closed;
            self.audit_negotiation("route", "generation-mismatch");
            return FileControlRoute::Rejected {
                code: "MALFORMED_FRAME",
                closed,
            };
        }
        // Step 5: session binding. Under 16 bytes is malformed
        // (and closes); any other mismatch is POLICY_DENIED.
        if envelope.session_id.len() < 16 {
            self.close_for_malformed_frame();
            let closed = !was_closed && self.state == SessionState::Closed;
            self.audit_negotiation("route", "session-id-too-short");
            return FileControlRoute::Rejected {
                code: "MALFORMED_FRAME",
                closed,
            };
        }
        if envelope.session_id.as_slice() != self.session_id.as_slice() {
            self.audit_negotiation("route", "session-id-mismatch");
            return FileControlRoute::Rejected {
                code: "POLICY_DENIED",
                closed: false,
            };
        }
        // Step 6: request_id is the nonce — exactly 16 bytes.
        let Ok(nonce_bytes): Result<[u8; 16], _> = envelope.request_id.as_slice().try_into() else {
            self.close_for_malformed_frame();
            let closed = !was_closed && self.state == SessionState::Closed;
            self.audit_negotiation("route", "request-id-not-16-bytes");
            return FileControlRoute::Rejected {
                code: "MALFORMED_FRAME",
                closed,
            };
        };
        let frame_nonce = u128::from_be_bytes(nonce_bytes);
        // Kind split: `parameters[0]` is the kind byte. An empty
        // parameters list is malformed (the adapter's rule) and
        // closes the session. kind 0x09 is negotiation; any other
        // unassigned kind is malformed (the adapter's
        // `FileMessageKind::from_byte` rule) and closes.
        let Some((&kind, body)) = control.parameters.split_first() else {
            self.close_for_malformed_frame();
            let closed = !was_closed && self.state == SessionState::Closed;
            self.audit_negotiation("route", "parameters-empty");
            return FileControlRoute::Rejected {
                code: "MALFORMED_FRAME",
                closed,
            };
        };
        if kind == NEGOTIATION_KIND {
            let outcome = self.receive_negotiation_frame(
                role,
                local_versions,
                body,
                envelope.generation,
                self.session_id,
                frame_nonce,
                authorization_expired,
            );
            return FileControlRoute::Negotiated(outcome);
        }
        if FileMessageKind::from_byte(kind).is_none() {
            self.close_for_malformed_frame();
            let closed = !was_closed && self.state == SessionState::Closed;
            self.audit_negotiation("route", "unassigned-kind");
            return FileControlRoute::Rejected {
                code: "MALFORMED_FRAME",
                closed,
            };
        }
        // File business: the OPEN gate (IMP-001-03: before the file
        // nonce is consumed, before any file side effect). The gate
        // returns the admission snapshot for this one frame only;
        // it must not be reused for another frame or another
        // generation (S-06, S-08) — the gate already verified it
        // against the live session in this same call.
        let _snapshot = match self.open_gate(envelope.generation, snapshot, authorization_expired) {
            Ok(snapshot) => snapshot,
            Err(route) => return route,
        };
        match adapter.receive_wire_frame(self, wire) {
            Ok(outcome) => FileControlRoute::FileAccepted(outcome),
            Err(error) => FileControlRoute::Rejected {
                code: error.wire_code(),
                closed: error.session_closed(),
            },
        }
    }

    /// The OPEN gate (B-05 §2.2, IMP-001-03): the single admission
    /// check for file business, run by the router AFTER the kind
    /// split and BEFORE the file nonce is consumed. Returns the
    /// admission snapshot (the evidence for this one frame) or the
    /// rejection route. The gate is read-only except for the
    /// lease/idle close the category requires (SNAP-04a/b): it
    /// never consumes a nonce, never touches file state, never
    /// changes the negotiation record.
    ///
    /// Order (B-05 §2.2): (d) session Closed -> SESSION_EXPIRED;
    /// (b) generation mismatch -> SESSION_EXPIRED (old) /
    /// POLICY_DENIED (new, not yet negotiated, row C-c); lease ->
    /// LeaseExpired + close; idle -> SessionExpired + close; (a)
    /// current generation not OPEN -> POLICY_DENIED; authorization
    /// validity (STGB-ACC-02: determinable from live state, then
    /// the caller's expiry judgement) -> POLICY_DENIED; snapshot
    /// verification (S-01..S-06, S-08) when one is presented;
    /// live-state verification (S-08) when none is.
    ///
    /// The authorization-validity step mirrors the E-PRE order
    /// (authorization before expiry) and sits after the
    /// session-state and channel-state checks, so the frozen
    /// Closed / generation / lease / idle priority is untouched:
    /// first the validity must be credibly determinable — an
    /// authorization snapshot bound to this session at the
    /// current generation must be attached; without one the gate
    /// FAILS CLOSED, and the snapshot=None live path below must
    /// not wave a frame through on the OPEN record alone. Then
    /// the caller's exogenous `authorization_expired` judgement
    /// is applied (the gate never compares `now_ms` with
    /// `expires_at_ms` itself, CODE-001-D; without a trustworthy
    /// judgement the caller passes `true`). Both denials cost no
    /// nonce, refresh no idle and never reach the adapter.
    ///
    /// The gate NEVER consults the record's `deadline_ms`
    /// (SNAP-04e): an already-OPEN channel must not be refused
    /// only because a past negotiation wait deadline has passed.
    /// The gate's lease code is `LEASE_EXPIRED` (the same wire code
    /// `guard_operation` reports for a lease failure); this is a
    /// different code from `NegotiationError::LeaseExpired`, whose
    /// wire code is `SESSION_EXPIRED` (the dispatcher's rule).
    fn open_gate(
        &mut self,
        generation: u64,
        snapshot: Option<&NegotiationOpenSnapshot>,
        authorization_expired: bool,
    ) -> Result<NegotiationOpenSnapshot, FileControlRoute> {
        let was_closed = self.state == SessionState::Closed;
        // (d) Session already closed. `closed: false`: this call did
        // not close it — it was already closed.
        if self.state == SessionState::Closed {
            self.audit_negotiation("gate", "gate-deny-session-closed");
            return Err(FileControlRoute::Rejected {
                code: "SESSION_EXPIRED",
                closed: false,
            });
        }
        // (b) Generation mismatch. An OLD generation message is a
        // stale frame (SESSION_EXPIRED); a NEW generation message is
        // a frame for a generation that has not negotiated yet
        // (POLICY_DENIED, row C-c). This is the router's rule: the
        // Stage A isolation driver's C-group model conflated the
        // two, and must not be copied here (B-05 §2.2).
        if generation < self.generation {
            self.audit_negotiation("gate", "gate-deny-old-generation");
            return Err(FileControlRoute::Rejected {
                code: "SESSION_EXPIRED",
                closed: false,
            });
        }
        if generation > self.generation {
            self.audit_negotiation("gate", "gate-deny-new-generation");
            return Err(FileControlRoute::Rejected {
                code: "POLICY_DENIED",
                closed: false,
            });
        }
        // Lease / idle (SNAP-04a/b): the category is determined
        // first, then the close is executed in this same boundary
        // (REWORK-2 constraint).
        if self.lease_expired() {
            let _ = self.apply(SessionEvent::LeaseExpired);
            let closed = !was_closed && self.state == SessionState::Closed;
            self.audit_negotiation("gate", "gate-deny-lease-expired");
            return Err(FileControlRoute::Rejected {
                code: "LEASE_EXPIRED",
                closed,
            });
        }
        if self.idle_expired() {
            let _ = self.check_timeouts();
            let closed = !was_closed && self.state == SessionState::Closed;
            self.audit_negotiation("gate", "gate-deny-idle-expired");
            return Err(FileControlRoute::Rejected {
                code: "SESSION_EXPIRED",
                closed,
            });
        }
        // (a) Current generation not OPEN. The live record's
        // generation and state are read into locals first, so no
        // borrow is held while the gate audits (below).
        let (record_request_id, record_open) = match &self.negotiation_record {
            Some(record) if record.generation == self.generation => {
                (record.negotiation_request_id, is_open(record))
            }
            _ => (None, false),
        };
        if !record_open {
            self.audit_negotiation("gate", "gate-deny-not-open");
            return Err(FileControlRoute::Rejected {
                code: "POLICY_DENIED",
                closed: false,
            });
        }
        // Authorization validity (STGB-ACC-02), mirroring the
        // E-PRE order (authorization, then expiry) after the
        // session-state and channel-state checks above:
        // (i) the validity must be credibly determinable from
        // live state — an authorization snapshot bound to this
        // session at the current generation must be attached.
        // Without one there is nothing to judge validity
        // against, so the gate FAILS CLOSED; in particular the
        // snapshot=None live path below must not wave a frame
        // through on the OPEN record alone.
        // (ii) the caller's exogenous expiry judgement (the
        // gate never compares `now_ms` with `expires_at_ms`
        // itself, CODE-001-D; without a trustworthy judgement
        // the caller passes `true`).
        // Both denials are POLICY_DENIED, cost no nonce, refresh
        // no idle and never reach the adapter.
        let authorization_bound = self.authorization.as_ref().is_some_and(|auth| {
            auth.generation() == self.generation && auth.session_id() == self.session_id
        });
        if !authorization_bound {
            self.audit_negotiation("gate", "gate-deny-authorization-undetermined");
            return Err(FileControlRoute::Rejected {
                code: "POLICY_DENIED",
                closed: false,
            });
        }
        if authorization_expired {
            self.audit_negotiation("gate", "gate-deny-authorization-expired");
            return Err(FileControlRoute::Rejected {
                code: "POLICY_DENIED",
                closed: false,
            });
        }
        // Snapshot verification (S-01..S-06, S-08). A presented
        // snapshot must agree with the live record on every bound
        // field; any disagreement is POLICY_DENIED. No snapshot
        // means "verify from live state at the decision point"
        // (S-08): the record is OPEN at the current generation
        // (checked above) and the lease/idle are live (checked
        // above), so the gate passes and a fresh snapshot is
        // captured for this frame.
        if let Some(snapshot) = snapshot {
            let bound = snapshot.session_id == self.session_id
                && snapshot.generation == self.generation
                && snapshot.open
                && snapshot.selected_version == SELECTED_VERSION_V2
                && record_request_id == Some(snapshot.request_id);
            if !bound {
                self.audit_negotiation("gate", "gate-deny-snapshot-mismatch");
                return Err(FileControlRoute::Rejected {
                    code: "POLICY_DENIED",
                    closed: false,
                });
            }
            self.audit_negotiation("gate", "gate-pass-snapshot");
            Ok(*snapshot)
        } else {
            let live = self
                .capture_open_snapshot()
                .expect("record is OPEN at the current generation");
            self.audit_negotiation("gate", "gate-pass-live");
            Ok(live)
        }
    }

    /// Capture the OPEN admission snapshot for the current
    /// generation (B-05 §2.6), or `None` when the channel is not
    /// OPEN at the current generation. The snapshot is evidence
    /// only: the router's gate re-verifies it against the live
    /// session (S-08) before admitting any frame, and it is never
    /// valid across a generation change (S-06) or after the lease
    /// / idle lapses (S-04). The record's `deadline_ms` is NOT part
    /// of the snapshot (SNAP-04e). A record that is OPEN but lacks
    /// an exchange id or a selected version yields `None`: such a
    /// snapshot would be malformed evidence.
    pub fn capture_open_snapshot(&self) -> Option<NegotiationOpenSnapshot> {
        let record = self.negotiation_record.as_ref()?;
        if record.generation != self.generation || !is_open(record) {
            return None;
        }
        let request_id = record.negotiation_request_id?;
        let selected_version = record.selected_version?;
        Some(NegotiationOpenSnapshot {
            session_id: self.session_id,
            generation: self.generation,
            request_id,
            selected_version,
            open: true,
            captured_at_ms: self.now_ms,
        })
    }

    /// The local-timeout wrapper (M-04a-TIMER): drive the waiting
    /// exchange's timeout from the REAL session state. No record
    /// (or a record that is not waiting) means nothing to resend.
    /// Lease/idle expiry is checked first (M-04b/M-04c): the
    /// negotiation moves to `Rejected` AND the session closes, in
    /// this same call. Otherwise the resend budget is consumed and
    /// the wait deadline restarted (`now + 2,000 ms`, A-5) inside
    /// `on_timeout`. A budget-exhausted exchange moves to
    /// `Rejected` and returns `NoPendingExchange` (N-C9b: budget
    /// exhaustion is not, by itself, a terminal state until the
    /// wait expires again — the record tells which).
    ///
    /// The caller transmits the returned action's message with a
    /// FRESH outer frame nonce (REWORK-2: a TIMER resend is a new
    /// frame, not a replay of the old one).
    pub fn negotiation_on_timeout(&mut self) -> NegotiationTimeoutOutcome {
        if self.negotiation_record.is_none() {
            return NegotiationTimeoutOutcome::NoPendingExchange;
        }
        let now = self.now_ms;
        let lease = self.lease_expired();
        let idle = self.idle_expired();
        if lease {
            if let Some(record) = self.negotiation_record.as_mut() {
                let _ = on_timeout(record, now, true, false);
            }
            self.audit_negotiation("timeout", "lease-expired");
            let _ = self.apply(SessionEvent::LeaseExpired);
            return NegotiationTimeoutOutcome::LeaseExpired;
        }
        if idle {
            if let Some(record) = self.negotiation_record.as_mut() {
                let _ = on_timeout(record, now, false, true);
            }
            self.audit_negotiation("timeout", "idle-expired");
            let _ = self.check_timeouts();
            return NegotiationTimeoutOutcome::IdleExpired;
        }
        // §6.2 V1–V4 (CS-04): the pure-layer `on_timeout` trusts
        // its caller to have verified expiry; this wrapper is that
        // caller. Lease / idle stay first (they outrank the retry
        // budget). A failed validation returns `NoPendingExchange`
        // with no resend, no budget consumed, no deadline reset,
        // no state change — the only side effect is one audit event.
        {
            let record = self.negotiation_record.as_ref().expect("record exists");
            // V1: the record belongs to the current generation (a
            // callback left over from before re-authentication).
            if record.generation != self.generation {
                self.audit_negotiation("timeout", "timeout-stale-record");
                return NegotiationTimeoutOutcome::NoPendingExchange;
            }
            // V2: the record is in a waiting state. `Unnegotiated` /
            // `Rejected` have nothing waiting; `Open` stays open
            // (the device side keeps `Open` after its OpenConfirm
            // budget is exhausted).
            if !matches!(
                record.state,
                NegotiationState::Proposed
                    | NegotiationState::Selected
                    | NegotiationState::OpenPendingPeer
            ) {
                self.audit_negotiation("timeout", "timeout-no-waiting-exchange");
                return NegotiationTimeoutOutcome::NoPendingExchange;
            }
            // V3: the current wait has a deadline.
            if record.deadline_ms.is_none() {
                self.audit_negotiation("timeout", "timeout-no-deadline");
                return NegotiationTimeoutOutcome::NoPendingExchange;
            }
            // V4: the wait has really expired (`now >= deadline`).
            if !check_deadline(record, now) {
                self.audit_negotiation("timeout", "timeout-too-early");
                return NegotiationTimeoutOutcome::NoPendingExchange;
            }
        }
        let action = {
            let record = self.negotiation_record.as_mut().expect("record exists");
            on_timeout(record, now, false, false)
        };
        match action {
            Some(action) => {
                self.audit_negotiation("timeout", "resend-scheduled");
                NegotiationTimeoutOutcome::Resend(action)
            }
            None => NegotiationTimeoutOutcome::NoPendingExchange,
        }
    }

    /// The negotiation record for the current generation, if one
    /// exists (read-only view for tests and for the timeout
    /// wrapper's callers).
    pub fn negotiation_record(&self) -> Option<&NegotiationStateRecord> {
        self.negotiation_record.as_ref()
    }

    /// Materialize the immutable send intent for `subtype` from the
    /// live record, if that subtype is currently due for this
    /// exchange (contract §4.2, CS-X1 / CS-06).
    ///
    /// Read-only (`&self`): proves no mutation. Returns `None`
    /// (fail-closed) when no intent is due. The caller MUST call
    /// this while still holding the session lock of the
    /// `receive_negotiation_frame` / `negotiation_on_timeout` call
    /// that produced the send (§4.4): an intent is frozen the
    /// moment it leaves that call, and its later delivery is gated
    /// by the §7 discard predicate.
    ///
    /// Admission (all must hold): the record exists for the current
    /// generation; the state matches the subtype (Proposal ->
    /// `Proposed`, Select -> `Selected` | `Open` | `Rejected`
    /// (C1-FIX: explicit-rejection and Open-resend Selects are
    /// materializable, contract §4.2 as amended per frozen §8.2),
    /// Ack -> `OpenPendingPeer`
    /// or `Open`, OpenConfirm -> `Open`); the subtype already has
    /// at least one consumed send in this exchange (the budget is
    /// consumed before the intent is produced); the exchange is
    /// bound (`negotiation_request_id` is `Some`); and the body
    /// source exists and is self-consistent (§4.3).
    ///
    /// Body sources: Proposal / Select come from the stored
    /// canonical bytes in `accepted_bodies` and are decoded back
    /// to check the three bindings (request_id, session_id,
    /// generation) — plus the decoded subtype, so a stored body of
    /// another subtype can never be passed off as this one. Ack /
    /// OpenConfirm were never encoded-and-stored by the pure layer
    /// for the sending end (the controller branch stores only the
    /// Select body; the device branch stores only the Ack body), so
    /// they are rebuilt from the locked record fields
    /// (`negotiation_request_id`, `session_id`, `generation`,
    /// `selected_version`, `transcript_hash`) via `encode_ack` /
    /// `encode_open_confirm`. A missing field or an encode failure
    /// yields `None`; no default (such as a hard-coded
    /// `selected_version = 2` or a zero transcript hash) is ever
    /// substituted. The `sends >= 1` gate also keeps a received
    /// peer body from ever being materialized as this end's send:
    /// this end never counts a send for a subtype it does not send.
    pub fn negotiation_send_intent(
        &self,
        subtype: NegotiationSubtype,
    ) -> Option<NegotiationSendIntent> {
        let record = self.negotiation_record.as_ref()?;
        if record.generation != self.generation {
            return None;
        }
        let state_matches = match subtype {
            NegotiationSubtype::Proposal => record.state == NegotiationState::Proposed,
            NegotiationSubtype::Select => {
                record.state == NegotiationState::Selected
                    || record.state == NegotiationState::Open
                    || record.state == NegotiationState::Rejected
            }
            NegotiationSubtype::Ack => {
                record.state == NegotiationState::OpenPendingPeer
                    || record.state == NegotiationState::Open
            }
            NegotiationSubtype::OpenConfirm => record.state == NegotiationState::Open,
        };
        if !state_matches {
            return None;
        }
        if record.sends[subtype.index()] < 1 {
            return None;
        }
        let request_id = record.negotiation_request_id?;
        match subtype {
            NegotiationSubtype::Proposal | NegotiationSubtype::Select => {
                let body = record.accepted_bodies[subtype.index()].clone()?;
                let msg = decode_negotiation_body(NEGOTIATION_KIND, &body).ok()?;
                if msg.subtype() != subtype
                    || msg.request_id() != request_id
                    || msg.session_id() != self.session_id
                    || msg.generation() != self.generation
                {
                    return None;
                }
                Some(NegotiationSendIntent::new(
                    request_id,
                    self.session_id,
                    self.generation,
                    subtype,
                    body,
                ))
            }
            NegotiationSubtype::Ack | NegotiationSubtype::OpenConfirm => {
                let selected_version = record.selected_version?;
                let transcript_hash = record.transcript_hash?;
                let body = match subtype {
                    NegotiationSubtype::Ack => encode_ack(
                        request_id,
                        self.session_id,
                        self.generation,
                        selected_version,
                        transcript_hash,
                    ),
                    _ => encode_open_confirm(
                        request_id,
                        self.session_id,
                        self.generation,
                        selected_version,
                        transcript_hash,
                    ),
                }
                .ok()?;
                Some(NegotiationSendIntent::new(
                    request_id,
                    self.session_id,
                    self.generation,
                    subtype,
                    body,
                ))
            }
        }
    }

    /// The append-only negotiation audit log (S-10).
    pub fn negotiation_audit(&self) -> &[NegotiationAuditEvent] {
        &self.negotiation_audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_sequence_reaches_input_ready() {
        let mut session = Session::new();
        for event in [
            SessionEvent::AuthorizationApproved,
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            assert!(session.apply(event).is_ok());
        }
        assert_eq!(session.state(), SessionState::InputReady);
    }

    #[test]
    fn cannot_skip_authorization() {
        let mut session = Session::new();
        assert!(session.apply(SessionEvent::ConnectRequested).is_err());
        assert_eq!(session.state(), SessionState::Created);
    }

    #[test]
    fn cannot_enable_input_before_first_frame() {
        let mut session = Session::new();
        session.apply(SessionEvent::AuthorizationApproved).unwrap();
        session.apply(SessionEvent::ConnectRequested).unwrap();
        session.apply(SessionEvent::TransportEstablished).unwrap();
        assert!(session.apply(SessionEvent::InputChannelReady).is_err());
        assert_eq!(session.state(), SessionState::TransportReady);
    }

    #[test]
    fn revoke_is_terminal() {
        let mut session = Session::new();
        session.apply(SessionEvent::AuthorizationApproved).unwrap();
        session.apply(SessionEvent::AuthorizationRevoked).unwrap();
        assert_eq!(session.state(), SessionState::Closed);
        assert!(session.apply(SessionEvent::ConnectRequested).is_err());
    }

    #[test]
    fn closing_twice_is_idempotent() {
        let mut session = Session::new();
        assert_eq!(
            session.apply(SessionEvent::ClosedByUser),
            Ok(SessionState::Closed)
        );
        assert_eq!(
            session.apply(SessionEvent::ClosedByUser),
            Ok(SessionState::Closed)
        );
    }

    // --- Helpers for ADR-002 ruling 3 (timeout / replay / recovery) ---

    /// Full-capability synthetic authorization for `generation`.
    ///
    /// MODEL ONLY: represents an already-verified credential. Building it
    /// performs no cryptographic verification (see `authorization.rs`).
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

    /// View-only synthetic authorization for `generation`.
    fn view_only_authorization(session_id: [u8; 16], generation: u64) -> AuthorizationSnapshot {
        AuthorizationSnapshot::synthetic(
            "acct-1",
            "dev-1",
            session_id,
            generation,
            &[Capability::ViewDesktop],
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

    fn reach_transport_lost() -> Session {
        let mut session = reach_input_ready();
        session.apply(SessionEvent::TransportLostDetected).unwrap();
        session
    }

    fn recover_to_input_ready(session: &mut Session) {
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(
            session.apply(SessionEvent::ReauthenticationSucceeded),
            Ok(SessionState::Authorized)
        );
        // Re-authentication clears the old snapshot: a fresh snapshot for
        // the new generation must be attached before input works again.
        let generation = session.generation();
        assert!(!session.has_authorization());
        let session_id = session.session_id();
        session.attach_authorization(full_authorization(session_id, generation));
        for event in [
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            session.apply(event).unwrap();
        }
        assert_eq!(session.state(), SessionState::InputReady);
    }

    // --- 1. 过期拒绝：租约到期后任何操作拒绝 ---

    #[test]
    fn lease_expired_input_is_rejected() {
        let mut session = reach_input_ready();
        session.advance_clock(31_000);
        assert_eq!(
            session.accept_input(Action::InputPointer, session.generation(), 1, 1),
            Err(InputRejection::LeaseExpired)
        );
        assert_eq!(session.state(), SessionState::Closed);
    }

    #[test]
    fn lease_expired_transition_is_rejected_and_closes() {
        let mut session = Session::new();
        session.apply(SessionEvent::AuthorizationApproved).unwrap();
        session.advance_clock(30_000);
        assert!(session.apply(SessionEvent::ConnectRequested).is_err());
        assert_eq!(session.state(), SessionState::Closed);
        // Renewal must not resurrect an expired session.
        assert!(session.apply(SessionEvent::AuthorizationRenewed).is_err());

        // The LeaseExpired timer event itself closes a live session.
        let mut live = Session::new();
        live.apply(SessionEvent::AuthorizationApproved).unwrap();
        assert_eq!(
            live.apply(SessionEvent::LeaseExpired),
            Ok(SessionState::Closed)
        );
    }

    // --- 2. 重复 nonce：同一 nonce 第二次提交拒绝 ---

    #[test]
    fn duplicate_nonce_is_rejected() {
        let mut session = reach_input_ready();
        let generation = session.generation();
        assert!(session
            .accept_input(Action::InputPointer, generation, 100, 1)
            .is_ok());
        assert_eq!(session.last_seq(), 1);
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 100, 2),
            Err(InputRejection::NonceReplay)
        );
        assert_eq!(session.last_seq(), 1);
        assert_eq!(session.replay_detections(), 1);
    }

    // --- 2b. 文件消息 choke point（Sprint 06 适配器，ADR-034 (b)）---

    #[test]
    fn file_message_choke_point_accepts_fresh_nonce_and_rejects_replay() {
        let mut session = reach_input_ready();
        let generation = session.generation();
        assert!(session
            .accept_file_message(Action::FileWrite, generation, 0xA1)
            .is_ok());
        // A fresh nonce is accepted; the same nonce is a replay.
        assert_eq!(
            session.accept_file_message(Action::FileWrite, generation, 0xA1),
            Err(InputRejection::NonceReplay)
        );
        assert_eq!(session.replay_detections(), 1);
        // The file choke point does not consume input_seq: the next
        // control input is still seq 1.
        assert!(session
            .accept_input(Action::InputPointer, generation, 0xB2, 1)
            .is_ok());
        assert_eq!(session.last_seq(), 1);
    }

    #[test]
    fn file_message_wrong_generation_does_not_consume_nonce() {
        let mut session = reach_input_ready();
        let generation = session.generation();
        assert_eq!(
            session.accept_file_message(Action::FileWrite, generation + 1, 0xC3),
            Err(InputRejection::GenerationMismatch)
        );
        // The rejected nonce was not recorded: it works under the
        // correct generation.
        assert!(session
            .accept_file_message(Action::FileWrite, generation, 0xC3)
            .is_ok());
    }

    #[test]
    fn file_message_requires_file_capability() {
        // View-only snapshot: neither file.read nor file.write.
        let mut session = Session::new();
        let session_id = session.session_id();
        session.attach_authorization(view_only_authorization(session_id, 1));
        for event in [
            SessionEvent::AuthorizationApproved,
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            session.apply(event).unwrap();
        }
        let generation = session.generation();
        assert_eq!(
            session.accept_file_message(Action::FileWrite, generation, 1),
            Err(InputRejection::PolicyDenied)
        );
        assert_eq!(
            session.accept_file_message(Action::FileRead, generation, 2),
            Err(InputRejection::PolicyDenied)
        );
        // A snapshot bound to another generation grants nothing.
        session.attach_authorization(full_authorization(session_id, generation + 1));
        assert_eq!(
            session.accept_file_message(Action::FileWrite, generation, 3),
            Err(InputRejection::PolicyDenied)
        );
    }

    #[test]
    fn file_message_rejected_when_not_input_ready() {
        let mut session = reach_transport_lost();
        let generation = session.generation();
        assert_eq!(
            session.accept_file_message(Action::FileWrite, generation, 1),
            Err(InputRejection::NotInputReady)
        );
    }

    #[test]
    fn file_message_replay_threshold_closes_session() {
        let mut session = reach_input_ready();
        let generation = session.generation();
        session
            .accept_file_message(Action::FileWrite, generation, 0xD4)
            .unwrap();
        for _ in 0..3 {
            assert_eq!(
                session.accept_file_message(Action::FileWrite, generation, 0xD4),
                Err(InputRejection::NonceReplay)
            );
        }
        assert_eq!(session.replay_detections(), 3);
        assert_eq!(session.state(), SessionState::Closed);
        assert_eq!(
            session.accept_file_message(Action::FileWrite, generation, 0xE5),
            Err(InputRejection::SessionExpired)
        );
    }

    #[test]
    fn close_for_malformed_frame_is_terminal_and_idempotent() {
        let mut session = reach_input_ready();
        session.close_for_malformed_frame();
        assert_eq!(session.state(), SessionState::Closed);
        // Idempotent: closing again changes nothing.
        session.close_for_malformed_frame();
        assert_eq!(session.state(), SessionState::Closed);
        let generation = session.generation();
        assert_eq!(
            session.accept_file_message(Action::FileWrite, generation, 1),
            Err(InputRejection::SessionExpired)
        );
        assert!(session.apply(SessionEvent::InputChannelReady).is_err());
    }

    // --- 3. 旧序号：seq 小于等于 last_seq 拒绝 ---

    #[test]
    fn old_sequence_is_rejected() {
        let mut session = reach_input_ready();
        let generation = session.generation();
        session
            .accept_input(Action::InputPointer, generation, 1, 1)
            .unwrap();
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 2, 1),
            Err(InputRejection::SequenceViolation)
        );
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 3, 0),
            Err(InputRejection::SequenceViolation)
        );
        assert_eq!(session.last_seq(), 1);
        assert_eq!(session.sequence_violations(), 2);
    }

    // --- 4. 断线后旧事件拒绝：进入 TransportLost 后旧通道的输入事件拒绝 ---

    #[test]
    fn input_after_transport_lost_is_rejected() {
        let mut session = reach_transport_lost();
        let generation = session.generation();
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 1, 1),
            Err(InputRejection::NotInputReady)
        );
        assert!(session.apply(SessionEvent::ConnectRequested).is_err());
        assert_eq!(session.state(), SessionState::TransportLost);
    }

    // --- 5. 撤权终止：授权撤销进入 Closed 且不可恢复 ---

    #[test]
    fn revocation_is_terminal_and_not_recoverable() {
        let mut session = reach_input_ready();
        session.apply(SessionEvent::AuthorizationRevoked).unwrap();
        assert_eq!(session.state(), SessionState::Closed);
        for event in [
            SessionEvent::TransportLostDetected,
            SessionEvent::ReauthenticationStarted,
            SessionEvent::ReauthenticationSucceeded,
            SessionEvent::AuthorizationRenewed,
            SessionEvent::AuthorizationApproved,
            SessionEvent::ConnectRequested,
        ] {
            assert!(
                session.apply(event).is_err(),
                "{event:?} must be rejected after revocation"
            );
        }
        assert_eq!(
            session.accept_input(Action::InputPointer, session.generation(), 1, 1),
            Err(InputRejection::SessionExpired)
        );
        assert_eq!(session.state(), SessionState::Closed);
    }

    // --- 6. 非法恢复：未重新鉴别就试图从 Recovering 回到 InputReady 拒绝 ---

    #[test]
    fn recovery_without_reauthentication_is_rejected() {
        let mut session = reach_transport_lost();
        // Skipping ReauthenticationStarted is rejected.
        assert!(session
            .apply(SessionEvent::ReauthenticationSucceeded)
            .is_err());
        assert_eq!(session.state(), SessionState::TransportLost);
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(session.state(), SessionState::Recovering);
        for event in [
            SessionEvent::InputChannelReady,
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
        ] {
            assert!(
                session.apply(event).is_err(),
                "{event:?} must be rejected while recovering"
            );
        }
        assert_eq!(session.state(), SessionState::Recovering);
        // Failed re-authentication returns to TransportLost, still not input.
        session.apply(SessionEvent::ReauthenticationFailed).unwrap();
        assert_eq!(session.state(), SessionState::TransportLost);
        assert!(session.apply(SessionEvent::InputChannelReady).is_err());
    }

    // --- 7. 恢复后旧会话凭据失效：新代次建立后旧代次凭据的任何事件拒绝 ---

    #[test]
    fn old_generation_credentials_rejected_after_recovery() {
        let mut session = reach_transport_lost();
        let old_generation = session.generation();
        recover_to_input_ready(&mut session);
        let new_generation = session.generation();
        assert_eq!(new_generation, old_generation + 1);
        assert_eq!(session.last_seq(), 0);
        assert_eq!(
            session.accept_input(Action::InputPointer, old_generation, 500, 1),
            Err(InputRejection::GenerationMismatch)
        );
        assert!(session
            .accept_input(Action::InputPointer, new_generation, 500, 1)
            .is_ok());
        assert_eq!(session.last_seq(), 1);
    }

    // --- QFCORE-ADR-030 D-02: old-generation wire code is
    // SESSION_EXPIRED, not RECOVERY_DENIED ---

    #[test]
    fn d02_generation_mismatch_maps_to_session_expired() {
        // Required regression (QFCORE-ADR-030 §三): an old-generation
        // input is rejected as GenerationMismatch and its wire code
        // is SESSION_EXPIRED. An old generation is recoverable
        // (re-authenticate, then resume), so the permanent-refusal
        // code RECOVERY_DENIED must not be used for it.
        let mut session = reach_transport_lost();
        let old_generation = session.generation();
        recover_to_input_ready(&mut session);
        let err = session
            .accept_input(Action::InputPointer, old_generation, 500, 1)
            .expect_err("old-generation input must be rejected");
        assert_eq!(err, InputRejection::GenerationMismatch);
        assert_eq!(err.error_code(), "SESSION_EXPIRED");
    }

    #[test]
    fn d02_old_generation_rejection_does_not_close_new_session() {
        // Rejecting an old-generation message must not close the
        // session that already re-authenticated into the new
        // generation: the current-generation input still works
        // afterwards, and the session never leaves InputReady.
        let mut session = reach_transport_lost();
        let old_generation = session.generation();
        recover_to_input_ready(&mut session);
        let new_generation = session.generation();
        assert_eq!(
            session.accept_input(Action::InputPointer, old_generation, 500, 1),
            Err(InputRejection::GenerationMismatch)
        );
        assert_eq!(session.state(), SessionState::InputReady);
        assert_eq!(session.generation(), new_generation);
        assert!(session
            .accept_input(Action::InputPointer, new_generation, 500, 1)
            .is_ok());
        assert_eq!(session.state(), SessionState::InputReady);
        // A second stale frame is rejected the same way, still
        // without closing the session.
        assert_eq!(
            session.accept_input(Action::InputPointer, old_generation, 501, 2),
            Err(InputRejection::GenerationMismatch)
        );
        assert_eq!(session.state(), SessionState::InputReady);
    }

    #[test]
    fn d02_closed_session_still_returns_session_expired() {
        // A genuinely Closed session keeps returning SESSION_EXPIRED
        // (not RECOVERY_DENIED, not INPUT_NOT_READY): the D-02 change
        // only moves GenerationMismatch, it does not change the
        // Closed-session mapping.
        let mut session = reach_input_ready();
        session.apply(SessionEvent::ClosedByUser).unwrap();
        assert_eq!(session.state(), SessionState::Closed);
        let err = session
            .accept_input(Action::InputPointer, session.generation(), 1, 1)
            .expect_err("Closed session must reject input");
        assert_eq!(err, InputRejection::SessionExpired);
        assert_eq!(err.error_code(), "SESSION_EXPIRED");
    }

    #[test]
    fn d02_permanent_refusal_code_still_defined_and_not_retryable() {
        // The permanent-refusal code itself is untouched by D-02:
        // RECOVERY_DENIED stays a defined PROTOCOL-v1 §8 code and
        // stays non-retryable. What changed is only that no input
        // rejection produces it anymore — an old generation is not
        // a permanent refusal.
        assert_eq!(
            crate::contract::error_retryable("RECOVERY_DENIED"),
            Some(false)
        );
        assert!(crate::contract::REQUIRED_ERROR_CODES.contains(&"RECOVERY_DENIED"));
        for rejection in [
            InputRejection::SessionExpired,
            InputRejection::NotInputReady,
            InputRejection::LeaseExpired,
            InputRejection::GenerationMismatch,
            InputRejection::NonceReplay,
            InputRejection::SequenceViolation,
            InputRejection::PolicyDenied,
        ] {
            assert_ne!(
                rejection.error_code(),
                "RECOVERY_DENIED",
                "{rejection:?} must not map to the permanent-refusal code"
            );
        }
        assert_eq!(
            InputRejection::GenerationMismatch.error_code(),
            "SESSION_EXPIRED"
        );
    }

    // --- 支撑：断开释放逻辑按键、丢弃未确认输入，恢复后不重放 ---

    #[test]
    fn transport_loss_releases_logical_keys_and_drops_unconfirmed() {
        let mut session = reach_input_ready();
        assert!(session.press_logical_key());
        assert!(session.queue_unconfirmed_input());
        assert!(session.queue_unconfirmed_input());
        assert!(session.logical_keys_held());
        assert_eq!(session.pending_unconfirmed(), 2);
        session.apply(SessionEvent::TransportLostDetected).unwrap();
        assert!(!session.logical_keys_held());
        assert_eq!(session.pending_unconfirmed(), 0);
        assert_eq!(session.dropped_unconfirmed_total(), 2);
        recover_to_input_ready(&mut session);
        assert_eq!(session.pending_unconfirmed(), 0);
        assert_eq!(session.dropped_unconfirmed_total(), 2);
    }

    // --- 支撑：恢复成功路径——新代次、新租约、回到连接流程 ---

    #[test]
    fn successful_recovery_uses_new_generation_and_reconnects() {
        let mut session = reach_input_ready();
        let generation_before = session.generation();
        let lease_before = session.lease_deadline().unwrap();
        session.advance_clock(5_000);
        session.apply(SessionEvent::TransportLostDetected).unwrap();
        assert_eq!(session.state(), SessionState::TransportLost);
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(session.state(), SessionState::Recovering);
        assert_eq!(
            session.apply(SessionEvent::ReauthenticationSucceeded),
            Ok(SessionState::Authorized)
        );
        assert_eq!(session.generation(), generation_before + 1);
        assert!(session.lease_deadline().unwrap() > lease_before);
        // Old snapshot was cleared by re-authentication: attach a fresh one
        // for the new generation before input can work again.
        assert!(!session.has_authorization());
        let generation = session.generation();
        let session_id = session.session_id();
        session.attach_authorization(full_authorization(session_id, generation));
        for event in [
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            session.apply(event).unwrap();
        }
        assert_eq!(session.state(), SessionState::InputReady);
        assert!(session
            .accept_input(Action::InputPointer, session.generation(), 7, 1)
            .is_ok());
    }

    // --- 支撑：续期延长租约；TransportLost 下续期拒绝 ---

    #[test]
    fn renewal_extends_lease() {
        let mut session = reach_input_ready();
        let first_lease = session.lease_deadline().unwrap();
        session.advance_clock(10_000);
        assert_eq!(
            session.apply(SessionEvent::AuthorizationRenewed),
            Ok(SessionState::InputReady)
        );
        assert_eq!(session.lease_deadline().unwrap(), 40_000);
        assert!(session.lease_deadline().unwrap() > first_lease);
        session.apply(SessionEvent::TransportLostDetected).unwrap();
        assert!(session.apply(SessionEvent::AuthorizationRenewed).is_err());
        assert_eq!(session.state(), SessionState::TransportLost);
    }

    // --- G-01 (ADR-009 §三 M-04): unified capability authorization ---

    #[test]
    fn input_without_attached_authorization_is_policy_denied() {
        // No snapshot attached at all: every guarded operation is denied,
        // even though the session is InputReady with a valid lease.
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
        assert!(!session.has_authorization());
        assert_eq!(
            session.accept_input(Action::InputPointer, session.generation(), 1, 1),
            Err(InputRejection::PolicyDenied)
        );
        assert_eq!(
            session.authorize_action(Action::InputPointer),
            Err(InputRejection::PolicyDenied)
        );
        assert_eq!(session.file_write(), Err(InputRejection::PolicyDenied));
        // Denial has no side effects: nothing was accepted or recorded.
        assert_eq!(session.last_input_seq(), 0);
        assert_eq!(session.file_writes_accepted(), 0);
        assert_eq!(session.state(), SessionState::InputReady);
    }

    #[test]
    fn view_only_authorization_denies_input_and_file_write() {
        // T-03: credential grants view.desktop only.
        let mut session = Session::new();
        let session_id = session.session_id();
        session.attach_authorization(view_only_authorization(session_id, 1));
        for event in [
            SessionEvent::AuthorizationApproved,
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            session.apply(event).unwrap();
        }
        assert_eq!(session.authorize_action(Action::ViewDesktop), Ok(()));
        assert_eq!(
            session.accept_input(Action::InputPointer, session.generation(), 1, 1),
            Err(InputRejection::PolicyDenied)
        );
        assert_eq!(
            session.accept_input(Action::InputKeyboard, session.generation(), 1, 1),
            Err(InputRejection::PolicyDenied)
        );
        assert_eq!(session.file_write(), Err(InputRejection::PolicyDenied));
        assert_eq!(session.last_input_seq(), 0);
        assert_eq!(session.state(), SessionState::InputReady);
    }

    #[test]
    fn file_write_requires_file_write_capability() {
        // T-04 (file part): full input capabilities but no file.write.
        let mut session = Session::new();
        let session_id = session.session_id();
        let auth = AuthorizationSnapshot::synthetic(
            "acct-1",
            "dev-1",
            session_id,
            1,
            &[
                Capability::ViewDesktop,
                Capability::InputKeyboard,
                Capability::InputPointer,
            ],
            [1u8; 16],
            0,
            120_000,
        )
        .unwrap();
        session.attach_authorization(auth);
        for event in [
            SessionEvent::AuthorizationApproved,
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            session.apply(event).unwrap();
        }
        assert_eq!(session.file_write(), Err(InputRejection::PolicyDenied));
        // Input still works: denial of one action does not poison others.
        assert!(session
            .accept_input(Action::InputPointer, session.generation(), 1, 1)
            .is_ok());
        assert_eq!(session.file_writes_accepted(), 0);
    }

    #[test]
    fn file_write_accepted_with_capability_uses_same_check() {
        let mut session = reach_input_ready();
        assert_eq!(session.file_write(), Ok(()));
        assert_eq!(session.file_writes_accepted(), 1);
    }

    #[test]
    fn automation_execute_is_denied_even_with_full_authorization() {
        // T-04 (automation part) / F-05: v1 forbids automation.execute even
        // for a session whose snapshot grants everything else.
        let session = reach_input_ready();
        assert_eq!(
            session.authorize_action(Action::AutomationExecute),
            Err(InputRejection::PolicyDenied)
        );
        // The snapshot cannot be built with automation.execute at all.
        assert_eq!(
            AuthorizationSnapshot::synthetic(
                "acct-1",
                "dev-1",
                [0u8; 16],
                1,
                &[Capability::ViewDesktop, Capability::AutomationExecute],
                [1u8; 16],
                0,
                120_000,
            ),
            Err(AuthorizationError::AutomationExecuteForbidden)
        );
        assert_eq!(session.state(), SessionState::InputReady);
    }

    #[test]
    fn stale_generation_authorization_is_policy_denied() {
        // A snapshot bound to generation 1 must not authorize generation 2.
        let mut session = reach_transport_lost();
        recover_to_input_ready(&mut session);
        assert_eq!(session.generation(), 2);
        let session_id = session.session_id();
        let old_auth = full_authorization(session_id, 1);
        session.attach_authorization(old_auth);
        assert_eq!(session.authorization_generation(), Some(1));
        assert_eq!(
            session.accept_input(Action::InputPointer, session.generation(), 1, 1),
            Err(InputRejection::PolicyDenied)
        );
        // Attaching the current-generation snapshot restores access.
        session.attach_authorization(full_authorization(session_id, 2));
        assert!(session
            .accept_input(Action::InputPointer, session.generation(), 1, 1)
            .is_ok());
    }

    // --- G-02 (ADR-009 §三/§八 U-13): strict input sequence ---

    #[test]
    fn input_sequence_gap_is_rejected() {
        // Contract §8 row 15. 1 -> 2 ok; 1 -> 5 (gap), 2 -> 2 (repeat),
        // 2 -> 1 (regression) all rejected — the U-13 bug was that 1 -> 5
        // was accepted by the old `seq <= last_seq` check.
        let mut session = reach_input_ready();
        let generation = session.generation();
        assert!(session
            .accept_input(Action::InputPointer, generation, 10, 1)
            .is_ok());
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 11, 5),
            Err(InputRejection::SequenceViolation)
        );
        assert_eq!(session.last_input_seq(), 1);
        assert!(session
            .accept_input(Action::InputPointer, generation, 12, 2)
            .is_ok());
        assert_eq!(session.last_input_seq(), 2);
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 13, 2),
            Err(InputRejection::SequenceViolation)
        );
        assert_eq!(session.last_input_seq(), 2);
        // Only two violations so far: the session must still be open (the
        // third violation closes it — see U-06 test below).
        assert_eq!(session.sequence_violations(), 2);
        assert_eq!(session.state(), SessionState::InputReady);
        // The nonce of a rejected input was NOT recorded as a successful
        // input: reusing nonce 11 (the gap attempt) with the correct next
        // seq (3) succeeds.
        assert!(session
            .accept_input(Action::InputPointer, generation, 11, 3)
            .is_ok());
        assert_eq!(session.last_input_seq(), 3);
    }

    #[test]
    fn input_sequence_overflow_does_not_wrap() {
        let mut session = reach_input_ready();
        let generation = session.generation();
        session.set_last_input_seq_for_test(u64::MAX);
        // No successor exists for u64::MAX; it must not wrap to 0.
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 1, 0),
            Err(InputRejection::SequenceViolation)
        );
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 2, u64::MAX),
            Err(InputRejection::SequenceViolation)
        );
        assert_eq!(session.last_input_seq(), u64::MAX);
        assert_eq!(session.state(), SessionState::InputReady);
    }

    #[test]
    fn input_sequence_restarts_at_one_in_new_generation() {
        let mut session = reach_transport_lost();
        recover_to_input_ready(&mut session);
        let generation = session.generation();
        assert_eq!(session.last_input_seq(), 0);
        // New generation: seq 2 as the first input is a gap, not a start.
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 1, 2),
            Err(InputRejection::SequenceViolation)
        );
        assert!(session
            .accept_input(Action::InputPointer, generation, 1, 1)
            .is_ok());
    }

    // --- G-03 (ADR-009 §八 U-14): Closed returns SessionExpired ---

    #[test]
    fn closed_input_returns_session_expired() {
        // Contract §8 row 14. Three ways to reach Closed; afterwards
        // accept_input must return SessionExpired (never NotInputReady),
        // and apply() errors must map to SESSION_EXPIRED.
        for close in [
            SessionEvent::ClosedByUser,
            SessionEvent::AuthorizationRevoked,
            SessionEvent::LeaseExpired,
        ] {
            let mut session = reach_input_ready();
            session.apply(close).unwrap();
            assert_eq!(session.state(), SessionState::Closed);
            assert_eq!(
                session.accept_input(Action::InputPointer, session.generation(), 1, 1),
                Err(InputRejection::SessionExpired)
            );
            let err = session
                .apply(SessionEvent::ConnectRequested)
                .expect_err("Closed must reject ConnectRequested");
            assert_eq!(err.error_code(), "SESSION_EXPIRED");
            assert!(err.is_session_expired());
            // file.write on a Closed session is SessionExpired too.
            assert_eq!(session.file_write(), Err(InputRejection::SessionExpired));
        }
    }

    #[test]
    fn lease_expiry_moment_vs_after() {
        // At the exact expiry moment the input gets LeaseExpired and the
        // session closes; every later operation gets SessionExpired.
        let mut session = reach_input_ready();
        session.advance_clock(30_000);
        assert_eq!(
            session.accept_input(Action::InputPointer, session.generation(), 1, 1),
            Err(InputRejection::LeaseExpired)
        );
        assert_eq!(session.state(), SessionState::Closed);
        assert_eq!(
            session.accept_input(Action::InputPointer, session.generation(), 2, 2),
            Err(InputRejection::SessionExpired)
        );
        let err = session
            .apply(SessionEvent::ConnectRequested)
            .expect_err("Closed must reject ConnectRequested");
        assert_eq!(err.error_code(), "SESSION_EXPIRED");
    }

    #[test]
    fn invalid_transition_error_code_only_session_expired_when_closed() {
        // A non-Closed invalid transition must NOT claim SESSION_EXPIRED.
        let mut session = Session::new();
        let err = session
            .apply(SessionEvent::ConnectRequested)
            .expect_err("Created must reject ConnectRequested");
        assert_eq!(err.error_code(), "INVALID_TRANSITION");
        assert!(!err.is_session_expired());
    }

    // --- G-05 (ADR-009 §三): frame length error codes, session-level ---

    #[test]
    fn frame_too_large_closes_session() {
        // Single frame > 1 MiB.
        let mut session = reach_input_ready();
        assert_eq!(
            session.accept_frame(None, 0, MAX_MESSAGE_BYTES + 1, MAX_MESSAGE_BYTES + 1, None),
            Err(FrameError::FrameTooLarge)
        );
        assert_eq!(session.state(), SessionState::Closed);
        assert_eq!(session.frame_rejections(), 1);

        // Control frame payload > 64 KiB (total length itself is legal).
        let mut session = reach_input_ready();
        assert_eq!(
            session.accept_frame(None, 0, 1_000, 1_000, Some(CONTROL_PAYLOAD_MAX_BYTES + 1)),
            Err(FrameError::FrameTooLarge)
        );
        assert_eq!(session.state(), SessionState::Closed);
    }

    #[test]
    fn frame_length_boundaries_are_accepted() {
        let mut session = reach_input_ready();
        assert_eq!(
            session.accept_frame(None, 0, MAX_MESSAGE_BYTES, MAX_MESSAGE_BYTES, None),
            Ok(())
        );
        assert_eq!(
            session.accept_frame(None, 1, 1_000, 1_000, Some(CONTROL_PAYLOAD_MAX_BYTES)),
            Ok(())
        );
        assert_eq!(session.last_frame_seq(), Some(1));
    }

    #[test]
    fn malformed_frame_closes_session() {
        // Zero length.
        let mut session = reach_input_ready();
        assert_eq!(
            session.accept_frame(None, 0, 0, 0, None),
            Err(FrameError::MalformedFrame)
        );
        assert_eq!(session.state(), SessionState::Closed);

        // Declared != actual (truncated).
        let mut session = reach_input_ready();
        assert_eq!(
            session.accept_frame(None, 0, 100, 50, None),
            Err(FrameError::MalformedFrame)
        );
        assert_eq!(session.state(), SessionState::Closed);

        // Declared != actual (trailing garbage).
        let mut session = reach_input_ready();
        assert_eq!(
            session.accept_frame(None, 0, 100, 120, None),
            Err(FrameError::MalformedFrame)
        );
        assert_eq!(session.state(), SessionState::Closed);
    }

    #[test]
    fn frame_policy_denied_does_not_close_session() {
        // A structurally valid frame the session is not authorized for:
        // POLICY_DENIED, session stays open, frame seq not advanced.
        let mut session = Session::new();
        let session_id = session.session_id();
        session.attach_authorization(view_only_authorization(session_id, 1));
        for event in [
            SessionEvent::AuthorizationApproved,
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            session.apply(event).unwrap();
        }
        assert_eq!(
            session.accept_frame(Some(Action::FileWrite), 0, 100, 100, None),
            Err(FrameError::PolicyDenied)
        );
        assert_eq!(session.state(), SessionState::InputReady);
        assert_eq!(session.last_frame_seq(), None);
        // The same frame without a capability requirement is accepted.
        assert_eq!(session.accept_frame(None, 0, 100, 100, None), Ok(()));
        assert_eq!(session.last_frame_seq(), Some(0));
    }

    #[test]
    fn frame_sequence_is_strictly_continuous_per_generation() {
        let mut session = reach_input_ready();
        assert_eq!(session.accept_frame(None, 0, 10, 10, None), Ok(()));
        // Gap: frame 2 while 1 is expected.
        assert_eq!(
            session.accept_frame(None, 2, 10, 10, None),
            Err(FrameError::SequenceViolation)
        );
        assert_eq!(session.last_frame_seq(), Some(0));
        assert_eq!(session.accept_frame(None, 1, 10, 10, None), Ok(()));
        assert_eq!(session.last_frame_seq(), Some(1));
        // New generation restarts frame_seq at 0.
        let mut session = reach_transport_lost();
        recover_to_input_ready(&mut session);
        assert_eq!(session.last_frame_seq(), None);
        assert_eq!(
            session.accept_frame(None, 1, 10, 10, None),
            Err(FrameError::SequenceViolation)
        );
        assert_eq!(session.accept_frame(None, 0, 10, 10, None), Ok(()));
    }

    #[test]
    fn file_frame_skips_frame_seq_continuity_and_does_not_advance_it() {
        // QFCORE-ADR-033 FT-033-01 (D01-R1): a file frame carries the
        // sender's current control-counter value but neither consumes
        // a sequence number nor advances `last_frame_seq`; losing one
        // must not break the next control frame's continuity.
        let mut session = reach_input_ready();
        assert_eq!(session.accept_frame(None, 0, 10, 10, None), Ok(()));
        // File frames carrying a stale, repeated or future `frame_seq`
        // are all accepted, and `last_frame_seq` stays at 0.
        assert_eq!(
            session.accept_file_frame(None, 0, 10, 10, Some(100)),
            Ok(())
        );
        assert_eq!(session.last_frame_seq(), Some(0));
        assert_eq!(
            session.accept_file_frame(None, 0, 10, 10, Some(32_768)),
            Ok(())
        );
        assert_eq!(session.last_frame_seq(), Some(0));
        // The next control frame must still be exactly 1.
        assert_eq!(
            session.accept_frame(None, 2, 10, 10, None),
            Err(FrameError::SequenceViolation)
        );
        assert_eq!(session.accept_frame(None, 1, 10, 10, None), Ok(()));
        assert_eq!(session.last_frame_seq(), Some(1));
    }

    #[test]
    fn file_frame_shares_length_and_control_payload_limits() {
        // Same 1 MiB / 64 KiB enforcement as `accept_frame`, including
        // closing the session on violation.
        let mut session = reach_input_ready();
        assert_eq!(
            session.accept_file_frame(None, 0, 1_000, 1_000, Some(CONTROL_PAYLOAD_MAX_BYTES + 1)),
            Err(FrameError::FrameTooLarge)
        );
        assert_eq!(session.state(), SessionState::Closed);

        let mut session = reach_input_ready();
        assert_eq!(
            session.accept_file_frame(None, 0, MAX_MESSAGE_BYTES + 1, MAX_MESSAGE_BYTES + 1, None),
            Err(FrameError::FrameTooLarge)
        );
        assert_eq!(session.state(), SessionState::Closed);

        // A legal file frame (32 KiB chunk inner payload) is accepted
        // and does not touch `last_frame_seq`.
        let mut session = reach_input_ready();
        assert_eq!(
            session.accept_file_frame(None, 0, 1_000, 1_000, Some(32_768)),
            Ok(())
        );
        assert_eq!(session.last_frame_seq(), None);
    }

    #[test]
    fn file_frame_rejected_on_closed_session_and_without_capability() {
        // Closed session: SESSION_EXPIRED, same as `accept_frame`.
        let mut session = reach_input_ready();
        assert_eq!(
            session.accept_frame(None, 0, MAX_MESSAGE_BYTES + 1, MAX_MESSAGE_BYTES + 1, None),
            Err(FrameError::FrameTooLarge)
        );
        assert_eq!(session.state(), SessionState::Closed);
        assert_eq!(
            session.accept_file_frame(None, 0, 10, 10, Some(100)),
            Err(FrameError::SessionExpired)
        );

        // Missing capability: POLICY_DENIED, session stays open,
        // `last_frame_seq` not advanced — mirroring
        // `frame_policy_denied_does_not_close_session`.
        let mut session = Session::new();
        let session_id = session.session_id();
        session.attach_authorization(view_only_authorization(session_id, 1));
        for event in [
            SessionEvent::AuthorizationApproved,
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            session.apply(event).unwrap();
        }
        assert_eq!(
            session.accept_file_frame(Some(Action::FileWrite), 0, 100, 100, Some(100)),
            Err(FrameError::PolicyDenied)
        );
        assert_eq!(session.state(), SessionState::InputReady);
        assert_eq!(session.last_frame_seq(), None);
        assert_eq!(
            session.accept_file_frame(None, 0, 100, 100, Some(100)),
            Ok(())
        );
        assert_eq!(session.last_frame_seq(), None);
    }

    #[test]
    fn frame_sequence_overflow_does_not_wrap() {
        let mut session = reach_input_ready();
        session.set_last_frame_seq_for_test(Some(u64::MAX));
        assert_eq!(
            session.accept_frame(None, 0, 10, 10, None),
            Err(FrameError::SequenceViolation)
        );
        assert_eq!(session.last_frame_seq(), Some(u64::MAX));
    }

    // --- U-06: cumulative anomalies close the session (not just count) ---

    #[test]
    fn three_nonce_replays_close_session() {
        let mut session = reach_input_ready();
        let generation = session.generation();
        assert!(session
            .accept_input(Action::InputPointer, generation, 100, 1)
            .is_ok());
        for seq in 2..=3 {
            assert_eq!(
                session.accept_input(Action::InputPointer, generation, 100, seq),
                Err(InputRejection::NonceReplay)
            );
            assert_eq!(session.state(), SessionState::InputReady);
        }
        assert_eq!(session.replay_detections(), 2);
        // Third replay: rejection stands, and the session closes.
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 100, 4),
            Err(InputRejection::NonceReplay)
        );
        assert_eq!(session.replay_detections(), 3);
        assert_eq!(session.state(), SessionState::Closed);
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 101, 5),
            Err(InputRejection::SessionExpired)
        );
    }

    #[test]
    fn three_sequence_violations_close_session() {
        let mut session = reach_input_ready();
        let generation = session.generation();
        assert!(session
            .accept_input(Action::InputPointer, generation, 10, 1)
            .is_ok());
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 11, 5),
            Err(InputRejection::SequenceViolation)
        );
        assert!(session
            .accept_input(Action::InputPointer, generation, 12, 2)
            .is_ok());
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 13, 2),
            Err(InputRejection::SequenceViolation)
        );
        assert_eq!(session.state(), SessionState::InputReady);
        assert_eq!(session.sequence_violations(), 2);
        // Third violation: rejection stands, and the session closes.
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 14, 1),
            Err(InputRejection::SequenceViolation)
        );
        assert_eq!(session.sequence_violations(), 3);
        assert_eq!(session.state(), SessionState::Closed);
    }

    #[test]
    fn three_replay_detection_events_close_session() {
        let mut session = reach_input_ready();
        assert_eq!(
            session.apply(SessionEvent::NonceReplayDetected),
            Ok(SessionState::InputReady)
        );
        assert_eq!(
            session.apply(SessionEvent::NonceReplayDetected),
            Ok(SessionState::InputReady)
        );
        assert_eq!(session.replay_detections(), 2);
        assert_eq!(
            session.apply(SessionEvent::NonceReplayDetected),
            Ok(SessionState::Closed)
        );
        assert_eq!(session.replay_detections(), 3);
    }

    #[test]
    fn three_sequence_violation_events_close_session() {
        let mut session = reach_input_ready();
        assert_eq!(
            session.apply(SessionEvent::SequenceViolation),
            Ok(SessionState::InputReady)
        );
        assert_eq!(
            session.apply(SessionEvent::SequenceViolation),
            Ok(SessionState::InputReady)
        );
        assert_eq!(session.sequence_violations(), 2);
        assert_eq!(
            session.apply(SessionEvent::SequenceViolation),
            Ok(SessionState::Closed)
        );
        assert_eq!(session.sequence_violations(), 3);
    }

    // --- G-04 (ADR-009 §六): input rejected before InputReady ---

    #[test]
    fn input_in_transport_ready_and_first_frame_is_rejected() {
        // T-15: direct accept_input calls in TransportReady / FirstFrame.
        let mut session = Session::new();
        let session_id = session.session_id();
        session.attach_authorization(full_authorization(session_id, 1));
        for event in [
            SessionEvent::AuthorizationApproved,
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
        ] {
            session.apply(event).unwrap();
        }
        assert_eq!(session.state(), SessionState::TransportReady);
        assert_eq!(
            session.accept_input(Action::InputPointer, session.generation(), 1, 1),
            Err(InputRejection::NotInputReady)
        );
        session.apply(SessionEvent::FrameDecoded).unwrap();
        assert_eq!(session.state(), SessionState::FirstFrame);
        assert_eq!(
            session.accept_input(Action::InputPointer, session.generation(), 1, 1),
            Err(InputRejection::NotInputReady)
        );
        assert_eq!(session.last_input_seq(), 0);
    }

    // --- F-04 (ADR-009 §二): recovery attempts and backoff ---

    #[test]
    fn recovery_three_attempts_then_closed() {
        // Contract §8 row 12. Delays: 1 s, 2 s, 4 s; the third failure
        // closes the session immediately (RecoveryAborted -> Closed).
        let mut session = reach_transport_lost();
        assert_eq!(session.next_recovery_delay_ms(), Some(1_000));
        for attempt in 1..=3u32 {
            session
                .apply(SessionEvent::ReauthenticationStarted)
                .unwrap();
            assert!(session.in_recovery_cycle());
            let state = session.apply(SessionEvent::ReauthenticationFailed).unwrap();
            if attempt < 3 {
                assert_eq!(state, SessionState::TransportLost);
                assert_eq!(session.recovery_attempts(), attempt);
                assert_eq!(
                    session.next_recovery_delay_ms(),
                    Some(RECOVERY_BACKOFF_MS[attempt as usize])
                );
            } else {
                assert_eq!(state, SessionState::Closed);
                assert_eq!(session.recovery_attempts(), 3);
                assert_eq!(session.next_recovery_delay_ms(), None);
            }
        }
        assert!(session
            .apply(SessionEvent::ReauthenticationStarted)
            .is_err());
    }

    #[test]
    fn new_interruption_resets_recovery_count() {
        let mut session = reach_transport_lost();
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        session.apply(SessionEvent::ReauthenticationFailed).unwrap();
        assert_eq!(session.recovery_attempts(), 1);
        // Recover fully, then lose the transport again: a new interruption
        // gets a fresh count of 3 — but the same fault never restarts it.
        recover_to_input_ready(&mut session);
        assert_eq!(session.recovery_attempts(), 0);
        session.apply(SessionEvent::TransportLostDetected).unwrap();
        assert_eq!(session.recovery_attempts(), 0);
        assert_eq!(session.next_recovery_delay_ms(), Some(1_000));
    }

    // --- F-03 (ADR-009 §二): recovery failure destinations ---

    #[test]
    fn recovery_failure_destinations() {
        // Contract §8 row 13. Transient failure -> TransportLost.
        let mut session = reach_transport_lost();
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(
            session.apply(SessionEvent::ReauthenticationFailed),
            Ok(SessionState::TransportLost)
        );
        assert_eq!(session.recovery_attempts(), 1);
        // Permanent rejection -> Closed at once (covers revocation,
        // unbinding, forgery, expiry, and user-cancelled recovery).
        // QFCORE-ADR-013: only from Recovering — a rejection must be the
        // answer to an in-progress re-authentication.
        let mut session = reach_transport_lost();
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(
            session.apply(SessionEvent::ReauthenticationRejected),
            Ok(SessionState::Closed)
        );
        // The same event from TransportLost is NOT a close: no
        // re-authentication is in progress there, so it is an invalid
        // transition and the state stays TransportLost. Revocation
        // during loss goes through AuthorizationRevoked instead.
        let mut session = reach_transport_lost();
        assert!(session
            .apply(SessionEvent::ReauthenticationRejected)
            .is_err());
        assert_eq!(session.state(), SessionState::TransportLost);
        assert_eq!(
            session.apply(SessionEvent::AuthorizationRevoked),
            Ok(SessionState::Closed)
        );
        // Lease expiry during recovery -> Closed.
        let mut session = reach_transport_lost();
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        session.advance_clock(31_000);
        assert!(session
            .apply(SessionEvent::ReauthenticationSucceeded)
            .is_err());
        assert_eq!(session.state(), SessionState::Closed);
    }

    // --- G-07 (ADR-009 §六): revocation during transport loss ---

    #[test]
    fn revocation_during_transport_lost_blocks_recovery() {
        // Contract §8 row 17 / T-11 combination.
        let mut session = reach_input_ready();
        session.apply(SessionEvent::TransportLostDetected).unwrap();
        assert_eq!(
            session.apply(SessionEvent::AuthorizationRevoked),
            Ok(SessionState::Closed)
        );
        for event in [
            SessionEvent::ReauthenticationStarted,
            SessionEvent::ReauthenticationSucceeded,
            SessionEvent::ReauthenticationRejected,
            SessionEvent::AuthorizationRenewed,
            SessionEvent::ConnectRequested,
        ] {
            assert!(
                session.apply(event).is_err(),
                "{event:?} must be rejected after revocation during loss"
            );
        }
        assert_eq!(
            session.accept_input(Action::InputPointer, session.generation(), 1, 1),
            Err(InputRejection::SessionExpired)
        );
        // A session whose lease runs out while lost also closes on its own.
        let mut session = reach_transport_lost();
        session.advance_clock(31_000);
        assert!(session
            .apply(SessionEvent::ReauthenticationStarted)
            .is_err());
        assert_eq!(session.state(), SessionState::Closed);
    }

    // --- G-08 (ADR-009 §六): process restart starts a fresh Session ---

    #[test]
    fn process_restart_new_session_inherits_nothing() {
        // T-14 combination: restart == brand-new Session object.
        let old = reach_input_ready();
        let old_id = old.session_id();
        let old_auth = full_authorization(old_id, 1);
        assert!(old.has_authorization());
        assert!(old.lease_deadline().is_some());

        let mut fresh = Session::new();
        assert_ne!(fresh.session_id(), old_id);
        assert_eq!(fresh.generation(), 1);
        assert_eq!(fresh.lease_deadline(), None);
        assert!(!fresh.has_authorization());
        // The old lease cannot be renewed on the new object...
        assert!(fresh.apply(SessionEvent::AuthorizationRenewed).is_err());
        // ...and the old authorization snapshot (bound to the old session
        // id) does not authorize the new session even at the same
        // generation number.
        fresh.attach_authorization(old_auth);
        assert!(fresh.has_authorization());
        assert_eq!(
            fresh.authorize_action(Action::InputPointer),
            Err(InputRejection::PolicyDenied)
        );
        // Only a fresh snapshot for the new session id works.
        let fresh_id = fresh.session_id();
        fresh.attach_authorization(full_authorization(fresh_id, 1));
        for event in [
            SessionEvent::AuthorizationApproved,
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            fresh.apply(event).unwrap();
        }
        assert!(fresh
            .accept_input(Action::InputPointer, fresh.generation(), 1, 1)
            .is_ok());
    }

    // --- F-06 (ADR-009 §二): timer boundaries ---

    #[test]
    fn timer_boundaries() {
        // Contract §8 row 16. Cutoffs use "now >= deadline".
        // Connect timeout: exactly 30 s in Connecting closes the session.
        let mut session = Session::new();
        let session_id = session.session_id();
        session.attach_authorization(full_authorization(session_id, 1));
        session.apply(SessionEvent::AuthorizationApproved).unwrap();
        session.apply(SessionEvent::ConnectRequested).unwrap();
        session.advance_clock(29_000);
        assert_eq!(session.check_timeouts(), Vec::<TimeoutKind>::new());
        // Renew so the 30 s lease does not expire at the same moment.
        session.apply(SessionEvent::AuthorizationRenewed).unwrap();
        session.advance_clock(1_000);
        assert_eq!(session.check_timeouts(), vec![TimeoutKind::Connect]);
        assert_eq!(session.state(), SessionState::Closed);

        // First-frame timeout: exactly 15 s in TransportReady.
        let mut session = Session::new();
        let session_id = session.session_id();
        session.attach_authorization(full_authorization(session_id, 1));
        session.apply(SessionEvent::AuthorizationApproved).unwrap();
        session.apply(SessionEvent::ConnectRequested).unwrap();
        session.apply(SessionEvent::TransportEstablished).unwrap();
        session.advance_clock(14_000);
        assert_eq!(session.check_timeouts(), Vec::<TimeoutKind>::new());
        session.apply(SessionEvent::AuthorizationRenewed).unwrap();
        session.advance_clock(1_000);
        assert_eq!(session.check_timeouts(), vec![TimeoutKind::FirstFrame]);
        assert_eq!(session.state(), SessionState::Closed);

        // Idle timeout: exactly 120 s without a valid user action.
        // Renewals keep the lease alive but must NOT refresh the idle
        // clock.
        let mut session = reach_input_ready();
        for _ in 0..11 {
            session.advance_clock(10_000);
            session.apply(SessionEvent::AuthorizationRenewed).unwrap();
        }
        session.advance_clock(10_000);
        assert_eq!(session.check_timeouts(), vec![TimeoutKind::Idle]);
        assert_eq!(session.state(), SessionState::Closed);
    }

    #[test]
    fn idle_clock_refreshes_only_on_valid_user_action() {
        let mut session = reach_input_ready();
        for _ in 0..10 {
            session.advance_clock(10_000);
            session.apply(SessionEvent::AuthorizationRenewed).unwrap();
        }
        // t = 100_000, idle deadline 120_000: nothing fires.
        assert_eq!(session.check_timeouts(), Vec::<TimeoutKind>::new());
        // An explicit valid user action at t = 100_000 moves the idle
        // deadline to 220_000.
        assert!(session.record_user_action());
        for _ in 0..10 {
            session.advance_clock(10_000);
            session.apply(SessionEvent::AuthorizationRenewed).unwrap();
        }
        // t = 200_000: still inside the refreshed idle window.
        assert_eq!(session.check_timeouts(), Vec::<TimeoutKind>::new());
        session.advance_clock(20_000);
        assert_eq!(session.check_timeouts(), vec![TimeoutKind::Idle]);
        assert_eq!(session.state(), SessionState::Closed);
    }

    #[test]
    fn connect_timeout_during_recovery_is_a_transient_failure() {
        let mut session = reach_transport_lost();
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        session
            .apply(SessionEvent::ReauthenticationSucceeded)
            .unwrap();
        let session_id = session.session_id();
        session.attach_authorization(full_authorization(session_id, 2));
        session.apply(SessionEvent::ConnectRequested).unwrap();
        assert!(session.in_recovery_cycle());
        session.advance_clock(29_000);
        session.apply(SessionEvent::AuthorizationRenewed).unwrap();
        session.advance_clock(1_000);
        assert_eq!(session.check_timeouts(), vec![TimeoutKind::Connect]);
        assert_eq!(session.state(), SessionState::TransportLost);
        assert_eq!(session.recovery_attempts(), 1);
        assert_eq!(session.next_recovery_delay_ms(), Some(2_000));
    }

    // --- Nonce retention: exact 300 s boundary (F-06) ---

    #[test]
    fn nonce_retention_exact_300_second_boundary() {
        let mut session = reach_input_ready();
        let generation = session.generation();
        assert!(session
            .accept_input(Action::InputPointer, generation, 0xAAAA, 1)
            .is_ok());
        // Keep the lease alive and the idle clock refreshed while the
        // clock runs to exactly 300 s (renewals alone do not refresh idle,
        // so an explicit user action is recorded each step).
        for _ in 0..30 {
            session.advance_clock(10_000);
            session.apply(SessionEvent::AuthorizationRenewed).unwrap();
            assert!(session.record_user_action());
        }
        assert_eq!(session.now_ms(), 300_000);
        // Exactly 300 s: the record is still retained — reuse is a replay.
        assert_eq!(
            session.accept_input(Action::InputPointer, generation, 0xAAAA, 2),
            Err(InputRejection::NonceReplay)
        );
        assert_eq!(session.last_input_seq(), 1);
        // 1 ms past the window the record may be pruned; reuse is accepted.
        session.advance_clock(1);
        assert!(session
            .accept_input(Action::InputPointer, generation, 0xAAAA, 2)
            .is_ok());
        assert_eq!(session.last_input_seq(), 2);
    }

    // --- G-10 (ADR-010 §二 C): recovery failure classification ---

    #[test]
    fn g10_transient_failure_returns_to_transport_lost() {
        // ReauthenticationFailed (temporary network / handshake failure)
        // goes Recovering -> TransportLost, consumes one attempt, and
        // does NOT change the generation: no successful re-auth happened.
        let mut session = reach_transport_lost();
        let generation = session.generation();
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(
            session.apply(SessionEvent::ReauthenticationFailed),
            Ok(SessionState::TransportLost)
        );
        assert_eq!(session.generation(), generation);
        assert_eq!(session.recovery_attempts(), 1);
    }

    #[test]
    fn g10_reauthentication_failed_only_from_recovering() {
        // A transient failure is only meaningful while recovering.
        let mut lost = reach_transport_lost();
        assert!(lost.apply(SessionEvent::ReauthenticationFailed).is_err());
        assert_eq!(lost.state(), SessionState::TransportLost);
        let mut created = Session::new();
        assert!(created.apply(SessionEvent::ReauthenticationFailed).is_err());
        assert_eq!(created.state(), SessionState::Created);
    }

    #[test]
    fn g10_permanent_rejection_closes_from_transport_lost_and_recovering() {
        // QFCORE-ADR-013 (G-13-REAUTH-SOURCE): this test keeps its
        // scenario and name, but the TransportLost expectation is
        // corrected. ReauthenticationRejected (permanent identity /
        // authorization refusal) closes at once, but ONLY from Recovering.
        // From TransportLost it is an invalid transition: no
        // re-authentication is in progress there, so there is nothing to
        // reject, and the state stays TransportLost.
        let mut lost = reach_transport_lost();
        assert!(lost.apply(SessionEvent::ReauthenticationRejected).is_err());
        assert_eq!(lost.state(), SessionState::TransportLost);
        let mut recovering = reach_transport_lost();
        recovering
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(
            recovering.apply(SessionEvent::ReauthenticationRejected),
            Ok(SessionState::Closed)
        );
        // From a live session it is not a valid transition.
        let mut live = reach_input_ready();
        assert!(live.apply(SessionEvent::ReauthenticationRejected).is_err());
        assert_eq!(live.state(), SessionState::InputReady);
    }

    // --- QFCORE-ADR-013 regression tests (G-13-REAUTH-SOURCE) ---

    #[test]
    fn g13_reauth_source_permanent_rejection_from_recovering_closes_and_never_retries() {
        // Ruling §三.1: Recovering + ReauthenticationRejected (permanent)
        // -> Closed, no retry. The session is terminal: no further
        // recovery event is accepted, and no recovery attempt is consumed
        // (a permanent refusal is not a transient failure).
        let mut session = reach_transport_lost();
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(
            session.apply(SessionEvent::ReauthenticationRejected),
            Ok(SessionState::Closed)
        );
        assert_eq!(session.recovery_attempts(), 0);
        // No retry is possible: every further recovery event is rejected
        // (the loop below), which is what "never retries" means here —
        // `next_recovery_delay_ms` is attempt-count based and is not
        // consulted once the session is Closed.
        for event in [
            SessionEvent::ReauthenticationStarted,
            SessionEvent::ReauthenticationSucceeded,
            SessionEvent::ReauthenticationFailed,
            SessionEvent::ReauthenticationRejected,
            SessionEvent::RecoveryAborted,
            SessionEvent::AuthorizationRenewed,
        ] {
            assert!(
                session.apply(event).is_err(),
                "{event:?} must be rejected after a permanent rejection closed the session"
            );
        }
        assert_eq!(session.state(), SessionState::Closed);
    }

    #[test]
    fn g13_reauth_source_rejected_from_transport_lost_is_invalid_transition() {
        // Ruling §三.1: TransportLost + ReauthenticationRejected ->
        // InvalidTransition, state stays TransportLost. A rejection with
        // no re-authentication in progress must not close the session,
        // and the session must still be able to recover afterwards.
        let mut session = reach_transport_lost();
        let result = session.apply(SessionEvent::ReauthenticationRejected);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().error_code(),
            "INVALID_TRANSITION",
            "rejection from TransportLost must map to INVALID_TRANSITION, not SESSION_EXPIRED"
        );
        assert_eq!(session.state(), SessionState::TransportLost);
        // Recovery is still possible: the invalid event changed nothing.
        assert_eq!(
            session.apply(SessionEvent::ReauthenticationStarted),
            Ok(SessionState::Recovering)
        );
        assert_eq!(
            session.apply(SessionEvent::ReauthenticationSucceeded),
            Ok(SessionState::Authorized)
        );
    }

    #[test]
    fn g13_reauth_source_transient_failure_from_recovering_consumes_one_attempt() {
        // Ruling §三.1: Recovering + ReauthenticationFailed (temporary)
        // -> TransportLost, consuming exactly one attempt; the generation
        // is unchanged (no successful re-authentication happened) and the
        // session may retry with the next backoff delay.
        let mut session = reach_transport_lost();
        let generation = session.generation();
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(
            session.apply(SessionEvent::ReauthenticationFailed),
            Ok(SessionState::TransportLost)
        );
        assert_eq!(session.recovery_attempts(), 1);
        assert_eq!(session.generation(), generation);
        assert_eq!(
            session.next_recovery_delay_ms(),
            Some(RECOVERY_BACKOFF_MS[1])
        );
        // A second transient failure consumes a second attempt.
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(
            session.apply(SessionEvent::ReauthenticationFailed),
            Ok(SessionState::TransportLost)
        );
        assert_eq!(session.recovery_attempts(), 2);
    }

    #[test]
    fn g13_reauth_source_revocation_from_transport_lost_closes_session() {
        // Ruling §三.1: TransportLost + AuthorizationRevoked -> Closed.
        // A real revocation during loss closes the session directly —
        // this is the legitimate path, not a stray ReauthenticationRejected
        // (see g13_reauth_source_rejected_from_transport_lost_is_invalid_transition).
        // RecoveryAborted from TransportLost is covered by
        // g10_recovery_aborted_closes_from_loss_states_only.
        let mut revoked = reach_transport_lost();
        assert_eq!(
            revoked.apply(SessionEvent::AuthorizationRevoked),
            Ok(SessionState::Closed)
        );
        // And the same event still closes from Recovering.
        let mut revoked = reach_transport_lost();
        revoked
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(
            revoked.apply(SessionEvent::AuthorizationRevoked),
            Ok(SessionState::Closed)
        );
        // After revocation the session is terminal: no recovery event
        // is accepted afterwards.
        for event in [
            SessionEvent::ReauthenticationStarted,
            SessionEvent::ReauthenticationSucceeded,
            SessionEvent::ReauthenticationFailed,
            SessionEvent::ReauthenticationRejected,
            SessionEvent::RecoveryAborted,
        ] {
            assert!(
                revoked.apply(event).is_err(),
                "{event:?} must be rejected after revocation during loss"
            );
        }
        assert_eq!(revoked.state(), SessionState::Closed);
    }

    #[test]
    fn g10_recovery_aborted_closes_from_loss_states_only() {
        // RecoveryAborted (attempts exhausted or actively abandoned)
        // closes from TransportLost and from Recovering...
        let mut lost = reach_transport_lost();
        assert_eq!(
            lost.apply(SessionEvent::RecoveryAborted),
            Ok(SessionState::Closed)
        );
        let mut recovering = reach_transport_lost();
        recovering
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(
            recovering.apply(SessionEvent::RecoveryAborted),
            Ok(SessionState::Closed)
        );
        // ...but is rejected from live states and from Created.
        let mut live = reach_input_ready();
        assert!(live.apply(SessionEvent::RecoveryAborted).is_err());
        assert_eq!(live.state(), SessionState::InputReady);
        let mut created = Session::new();
        assert!(created.apply(SessionEvent::RecoveryAborted).is_err());
        assert_eq!(created.state(), SessionState::Created);
    }

    #[test]
    fn g10_lease_expired_closes_from_every_live_state() {
        // LeaseExpired -> any valid session state -> Closed.
        // Drive one session into each live state and expire it there.
        let mut created = Session::new();
        assert_eq!(
            created.apply(SessionEvent::LeaseExpired),
            Ok(SessionState::Closed)
        );

        let mut authorized = Session::new();
        authorized
            .apply(SessionEvent::AuthorizationApproved)
            .unwrap();
        assert_eq!(
            authorized.apply(SessionEvent::LeaseExpired),
            Ok(SessionState::Closed)
        );

        let mut connecting = Session::new();
        connecting
            .apply(SessionEvent::AuthorizationApproved)
            .unwrap();
        connecting.apply(SessionEvent::ConnectRequested).unwrap();
        assert_eq!(
            connecting.apply(SessionEvent::LeaseExpired),
            Ok(SessionState::Closed)
        );

        let mut ready = Session::new();
        let session_id = ready.session_id();
        ready.attach_authorization(full_authorization(session_id, 1));
        ready.apply(SessionEvent::AuthorizationApproved).unwrap();
        ready.apply(SessionEvent::ConnectRequested).unwrap();
        ready.apply(SessionEvent::TransportEstablished).unwrap();
        assert_eq!(
            ready.apply(SessionEvent::LeaseExpired),
            Ok(SessionState::Closed)
        );

        let mut first_frame = Session::new();
        let session_id = first_frame.session_id();
        first_frame.attach_authorization(full_authorization(session_id, 1));
        first_frame
            .apply(SessionEvent::AuthorizationApproved)
            .unwrap();
        first_frame.apply(SessionEvent::ConnectRequested).unwrap();
        first_frame
            .apply(SessionEvent::TransportEstablished)
            .unwrap();
        first_frame.apply(SessionEvent::FrameDecoded).unwrap();
        assert_eq!(
            first_frame.apply(SessionEvent::LeaseExpired),
            Ok(SessionState::Closed)
        );

        let mut input_ready = reach_input_ready();
        assert_eq!(
            input_ready.apply(SessionEvent::LeaseExpired),
            Ok(SessionState::Closed)
        );

        let mut lost = reach_transport_lost();
        assert_eq!(
            lost.apply(SessionEvent::LeaseExpired),
            Ok(SessionState::Closed)
        );

        let mut recovering = reach_transport_lost();
        recovering
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(
            recovering.apply(SessionEvent::LeaseExpired),
            Ok(SessionState::Closed)
        );
    }

    #[test]
    fn g10_lease_expired_on_closed_is_idempotent() {
        // An already-Closed session accepts LeaseExpired as Ok(Closed),
        // like ClosedByUser — it is not an error to expire twice.
        let mut session = reach_input_ready();
        session.apply(SessionEvent::ClosedByUser).unwrap();
        assert_eq!(
            session.apply(SessionEvent::LeaseExpired),
            Ok(SessionState::Closed)
        );
        assert_eq!(session.state(), SessionState::Closed);
    }

    #[test]
    fn g10_transport_lost_detected_only_from_states_with_transport() {
        // Created / Authorized hold no transport: the loss event is
        // rejected and the state is unchanged.
        let mut created = Session::new();
        assert!(created.apply(SessionEvent::TransportLostDetected).is_err());
        assert_eq!(created.state(), SessionState::Created);
        let mut authorized = Session::new();
        authorized
            .apply(SessionEvent::AuthorizationApproved)
            .unwrap();
        assert!(authorized
            .apply(SessionEvent::TransportLostDetected)
            .is_err());
        assert_eq!(authorized.state(), SessionState::Authorized);
        // TransportLost / Recovering / Closed are not fresh losses.
        let mut lost = reach_transport_lost();
        assert!(lost.apply(SessionEvent::TransportLostDetected).is_err());
        assert_eq!(lost.state(), SessionState::TransportLost);
        let mut recovering = reach_transport_lost();
        recovering
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert!(recovering
            .apply(SessionEvent::TransportLostDetected)
            .is_err());
        assert_eq!(recovering.state(), SessionState::Recovering);
        let mut closed = reach_input_ready();
        closed.apply(SessionEvent::ClosedByUser).unwrap();
        assert!(closed.apply(SessionEvent::TransportLostDetected).is_err());
        assert_eq!(closed.state(), SessionState::Closed);
        // The four states that hold a transport accept the event.
        for drive in [
            [SessionEvent::ConnectRequested].as_slice(),
            &[
                SessionEvent::ConnectRequested,
                SessionEvent::TransportEstablished,
            ][..],
            &[
                SessionEvent::ConnectRequested,
                SessionEvent::TransportEstablished,
                SessionEvent::FrameDecoded,
            ][..],
            &[
                SessionEvent::ConnectRequested,
                SessionEvent::TransportEstablished,
                SessionEvent::FrameDecoded,
                SessionEvent::InputChannelReady,
            ][..],
        ] {
            let mut session = Session::new();
            let session_id = session.session_id();
            session.attach_authorization(full_authorization(session_id, 1));
            session.apply(SessionEvent::AuthorizationApproved).unwrap();
            for event in drive {
                session.apply(*event).unwrap();
            }
            assert_eq!(
                session.apply(SessionEvent::TransportLostDetected),
                Ok(SessionState::TransportLost)
            );
        }
    }

    // --- G-12 (ADR-010 §四 U-12): session_id recovery & rebuild ---

    #[test]
    fn g12_recovery_keeps_session_id_and_bumps_generation_only_on_success() {
        // Same session_id across recovery; generation +1 exactly once,
        // and only after successful re-authentication.
        let mut session = reach_transport_lost();
        let session_id = session.session_id();
        assert_eq!(session.generation(), 1);
        // A failed re-authentication changes neither id nor generation.
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        session.apply(SessionEvent::ReauthenticationFailed).unwrap();
        assert_eq!(session.session_id(), session_id);
        assert_eq!(session.generation(), 1);
        // Success: same id, generation exactly +1.
        session
            .apply(SessionEvent::ReauthenticationStarted)
            .unwrap();
        assert_eq!(
            session.apply(SessionEvent::ReauthenticationSucceeded),
            Ok(SessionState::Authorized)
        );
        assert_eq!(session.session_id(), session_id);
        assert_eq!(session.generation(), 2);
        // Reconnect with a fresh snapshot for the new generation: old
        // generation input is then rejected as a generation mismatch.
        session.attach_authorization(full_authorization(session_id, 2));
        for event in [
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            session.apply(event).unwrap();
        }
        assert_eq!(session.state(), SessionState::InputReady);
        assert_eq!(
            session.accept_input(Action::InputPointer, 1, 1, 1),
            Err(InputRejection::GenerationMismatch)
        );
        assert!(session.accept_input(Action::InputPointer, 2, 1, 1).is_ok());
    }

    #[test]
    fn g12_failed_recovery_never_increments_generation() {
        // Two transient failures in a row: the generation must not move
        // at all without a successful re-authentication.
        let mut session = reach_transport_lost();
        for _ in 0..2 {
            session
                .apply(SessionEvent::ReauthenticationStarted)
                .unwrap();
            session.apply(SessionEvent::ReauthenticationFailed).unwrap();
            assert_eq!(session.generation(), 1);
            assert_eq!(session.state(), SessionState::TransportLost);
        }
        assert_eq!(session.recovery_attempts(), 2);
    }

    #[test]
    fn g12_closed_session_reopen_gets_new_id_and_generation_one() {
        // Closed -> replacement session: fresh id, generation reset to 1,
        // no lease, no authorization. A live session cannot be reopened.
        let mut live = reach_input_ready();
        assert_eq!(live.reopen_after_closed(), None);
        assert_eq!(live.state(), SessionState::InputReady);

        let old_id = live.session_id();
        let old_auth = full_authorization(old_id, 1);
        live.apply(SessionEvent::ClosedByUser).unwrap();
        assert_eq!(live.state(), SessionState::Closed);
        let mut fresh = live.reopen_after_closed().expect("Closed must reopen");
        assert_ne!(fresh.session_id(), old_id);
        assert_eq!(fresh.generation(), 1);
        assert_eq!(fresh.lease_deadline(), None);
        assert!(!fresh.has_authorization());
        // The old authorization snapshot (bound to the old id) does not
        // authorize the new session even at the same generation number.
        fresh.attach_authorization(old_auth);
        assert_eq!(
            fresh.authorize_action(Action::InputPointer),
            Err(InputRejection::PolicyDenied)
        );
        // Only a fresh snapshot for the new id works.
        let fresh_id = fresh.session_id();
        fresh.attach_authorization(full_authorization(fresh_id, 1));
        for event in [
            SessionEvent::AuthorizationApproved,
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            fresh.apply(event).unwrap();
        }
        assert!(fresh
            .accept_input(Action::InputPointer, fresh.generation(), 1, 1)
            .is_ok());
    }

    #[test]
    fn g12_test_only_counter_session_id_is_not_production_randomness() {
        // TEST-ONLY: model ids come from a process-local counter, not
        // from the OS CSPRNG. Distinct objects get distinct ids, but
        // that distinctness is NOT production randomness and must never
        // be presented as such (see the `session_id` field doc).
        let first = Session::new();
        let second = Session::new();
        let third = Session::new();
        assert_ne!(first.session_id(), second.session_id());
        assert_ne!(second.session_id(), third.session_id());
        assert_ne!(first.session_id(), third.session_id());
        for session in [&first, &second, &third] {
            assert_eq!(session.generation(), 1);
            assert_eq!(session.lease_deadline(), None);
            assert!(!session.has_authorization());
        }
    }

    #[test]
    fn g12_principal_change_requires_fresh_session() {
        // An account / device principal change always means a brand-new
        // session: fresh id, generation 1, no inherited lease or
        // authorization — even though the old session is still live.
        let old = reach_input_ready();
        let old_id = old.session_id();
        let old_auth = full_authorization(old_id, 1);
        assert!(old.has_authorization());

        let mut fresh = old.reopen_after_principal_change();
        assert_ne!(fresh.session_id(), old_id);
        assert_eq!(fresh.generation(), 1);
        assert_eq!(fresh.lease_deadline(), None);
        assert!(!fresh.has_authorization());
        // The old snapshot (old principal, old id) cannot authorize it.
        fresh.attach_authorization(old_auth);
        assert_eq!(
            fresh.authorize_action(Action::InputPointer),
            Err(InputRejection::PolicyDenied)
        );
        // The old session object itself is untouched: it keeps working
        // under its own id until it is closed on its own terms.
        assert_eq!(old.state(), SessionState::InputReady);
        assert_eq!(old.session_id(), old_id);
    }

    #[test]
    fn g12_process_restart_inherits_no_authorization_or_lease() {
        // T-14, restated for G-12: a restart is a brand-new Session
        // object (see also process_restart_new_session_inherits_nothing).
        // The new object has a different TEST-ONLY id, generation 1,
        // no lease and no authorization, and the old generation's
        // credentials do not authorize it.
        let old = reach_input_ready();
        let old_id = old.session_id();
        let mut fresh = Session::new();
        assert_ne!(fresh.session_id(), old_id);
        assert_eq!(fresh.generation(), 1);
        assert_eq!(fresh.lease_deadline(), None);
        assert!(!fresh.has_authorization());
        assert!(fresh.apply(SessionEvent::AuthorizationRenewed).is_err());
    }
}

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

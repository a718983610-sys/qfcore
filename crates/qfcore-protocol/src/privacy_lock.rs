//! Privacy-lock state machine model (P0-3, Sprint 06).
//!
//! Pure in-memory model of `docs/PRIVACY-LOCK-v1.md`, APPROVED (DESIGN) by
//! QFCORE-ADR-032 (2026-11-23, thought 1m19s; PL-B01..PL-B05 all
//! CLOSED (DESIGN); P0-3 GO, model layer only).
//!
//! Honesty rules for this module (the design's §0, applied to code):
//! - Model only. No I/O, no threads, no wall clock (a step counter stands
//!   in for time; execution timeouts arrive as injected events). No
//!   Windows API is frozen or called here, and no credential is stored.
//! - Panel evidence in this model is SIMULATED. [`PanelEvidence`] can only
//!   be built through [`PanelEvidence::simulated`]; `trusted_off_verified`
//!   must represent the §2.2 sufficiency rule's *result*, not "a
//!   `PanelEvidence` was received". A model run that reaches `Locked`
//!   therefore counts as MODEL-COVERED only — it never proves a real
//!   Windows panel is off. True-machine evidence belongs to the G3 gate.
//! - Authorization inputs ([`LockAuthz`]) are synthetic model values that
//!   stand for an *already-verified* authorization outcome, the same
//!   honesty pattern as `AuthorizationSnapshot` in model tests. This
//!   module never verifies credentials, signatures, or owner identity
//!   itself; the real device-side check is later implementation work
//!   (QFCORE-ADR-032 §七, non-blocking reminder 2).
//! - [`PrivacyLockSafetyFailed`] is modelled here as a directive the lock
//!   machine emits, plus a minimal [`LockSessionView`] that exists only to
//!   assert the contract (idempotent delivery, no fake event without a
//!   session). The nine-state `Session` enum is NOT touched: adding the
//!   event to it and wiring `PRIVACY_LOCK_UNVERIFIED` into the protocol
//!   is later implementation work, not this model.
//! - Evidence states are kept distinct: a test that passes is PASS; a
//!   scenario the model covers without a real device is MODEL-COVERED;
//!   anything not executed stays NOT_TESTED. No test in this module may
//!   claim a true-machine result.

/// Model step bound for a lock/unlock transition (design §5.2: the bound
/// is registered here by P0-3 and must not be relaxed afterwards).
/// A machine that stays in `Locking` / `Unlocking` longer than this many
/// model steps without progress is STUCK.
pub const MAX_TRANSITION_STEPS: u64 = 100;

/// Reconciliation failures that escalate to `RecoveryRequired`
/// (design §1.2 L5/L6, §5.2: 3 consecutive credible recheck failures).
pub const RECHECK_FAILURE_THRESHOLD: u32 = 3;

/// Consecutive local password failures that raise the safety-policy event
/// (design §2.3: 5 consecutive failures). The model only *raises the
/// event*; it never reboots the machine (that action is not approved as
/// a QFCore v1 default, ADR-029 §九).
pub const PASSWORD_FAILURE_THRESHOLD: u32 = 5;

/// Consecutive missing lease-renewal reports that mark the remote
/// observation expired (design §3 item 5: 2, about 20 s). Missing reports
/// never, by themselves, move the lock state or close a session.
pub const MISSING_REPORT_THRESHOLD: u32 = 2;

/// The six lock states (design §1.1; names approved by QFCORE-ADR-029 §二,
/// transition contract frozen by QFCORE-ADR-032).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockState {
    /// Not locked. Local privacy protection is released; this does NOT
    /// imply the panel is on.
    Unlocked,
    /// Locking in progress. A lawful lock instruction was received;
    /// protection is being established, not yet fully verified.
    Locking,
    /// Locked. Local protection stays effective; the panel may be off or
    /// temporarily showing the controlled password UI.
    Locked,
    /// Unlocking in progress. A lawful unlock instruction was received;
    /// verification and protection release are in progress.
    Unlocking,
    /// State unknown / inconsistent. Cannot prove the current protection
    /// and display state; success must not be assumed.
    Unknown,
    /// Recovery required / human intervention. Cannot be recovered by
    /// ordinary reconciliation; remote commands must not drive the lock.
    RecoveryRequired,
}

/// Display substate, orthogonal to [`LockState`] (design §1.2.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisplaySubstate {
    /// Panel is off.
    Off,
    /// Panel is on, showing only the controlled password UI; the desktop
    /// stays protected.
    PasswordVisible,
    /// Panel is turning on or off; not yet stable.
    Transition,
    /// Cannot prove the current display state.
    Unknown,
}

/// One panel's simulated switch-off evidence (design §2.2).
///
/// In this model every instance is simulated evidence: the only
/// constructor is [`PanelEvidence::simulated`]. `trusted_off_verified`
/// must be the *result* of applying the §2.2 sufficiency rule to that
/// panel, never merely "some evidence was received".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PanelEvidence {
    panel_id: u32,
    trusted_off_verified: bool,
}

impl PanelEvidence {
    /// Build simulated evidence for one panel. `trusted_off_verified`
    /// must already be the sufficiency-rule result for this panel.
    pub const fn simulated(panel_id: u32, trusted_off_verified: bool) -> Self {
        Self {
            panel_id,
            trusted_off_verified,
        }
    }

    /// Panel identifier within the current display topology.
    pub const fn panel_id(self) -> u32 {
        self.panel_id
    }

    /// Whether this panel's switch-off evidence satisfies the design's
    /// trusted-level requirement (sufficiency-rule result).
    pub const fn trusted_off_verified(self) -> bool {
        self.trusted_off_verified
    }
}

/// Model-only authorization input for a remote lock operation.
///
/// Each field stands for an already-verified authorization outcome; the
/// model does not verify anything itself (see the module docs). The
/// helpers build the shapes the design's §6.3 rules distinguish: a
/// device owner with full capabilities, a shared user, a read-only
/// session, and an owner who has not re-authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockAuthz {
    /// The requesting principal passed device-owner identity verification.
    pub is_device_owner: bool,
    /// The session snapshot carries `privacy.lock`.
    pub has_lock_cap: bool,
    /// The session snapshot carries `privacy.unlock` (independent of
    /// `privacy.lock`; one never implies the other).
    pub has_unlock_cap: bool,
    /// The principal re-authenticated for this high-risk operation.
    pub reauthenticated: bool,
    /// The session is in `InputReady` (required for remote lock
    /// instructions, design §1.2 L1/L2/L4).
    pub session_input_ready: bool,
    /// The session is valid (live lease, correct generation).
    pub session_valid: bool,
}

impl LockAuthz {
    /// Device owner with both lock capabilities, re-authenticated, in a
    /// valid `InputReady` session.
    pub const fn owner_full() -> Self {
        Self {
            is_device_owner: true,
            has_lock_cap: true,
            has_unlock_cap: true,
            reauthenticated: true,
            session_input_ready: true,
            session_valid: true,
        }
    }

    /// Device owner with both capabilities but NOT re-authenticated
    /// (remote password reset must refuse this).
    pub const fn owner_no_reauth() -> Self {
        Self {
            is_device_owner: true,
            has_lock_cap: true,
            has_unlock_cap: true,
            reauthenticated: false,
            session_input_ready: true,
            session_valid: true,
        }
    }

    /// Shared user holding a `privacy.lock` capability snapshot. The
    /// design (§6.3) forbids this from granting lock management: sharing
    /// authorization or control never substitutes for owner identity.
    pub const fn shared_user_with_lock_cap() -> Self {
        Self {
            is_device_owner: false,
            has_lock_cap: true,
            has_unlock_cap: false,
            reauthenticated: false,
            session_input_ready: true,
            session_valid: true,
        }
    }

    /// Read-only session (`view.desktop` only): no lock capabilities,
    /// not the device owner, not `InputReady`.
    pub const fn read_only() -> Self {
        Self {
            is_device_owner: false,
            has_lock_cap: false,
            has_unlock_cap: false,
            reauthenticated: false,
            session_input_ready: false,
            session_valid: true,
        }
    }

    /// Remote-lock rule (design §6.3): device-owner identity +
    /// `privacy.lock` + valid session in `InputReady`.
    fn require_owner_lock(self) -> Result<(), LockError> {
        if !self.is_device_owner {
            return Err(LockError::Unauthorized(
                "remote lock requires device-owner identity",
            ));
        }
        if !self.has_lock_cap {
            return Err(LockError::Unauthorized("remote lock requires privacy.lock"));
        }
        if !self.session_valid {
            return Err(LockError::Unauthorized(
                "remote lock requires a valid session",
            ));
        }
        if !self.session_input_ready {
            return Err(LockError::Unauthorized(
                "remote lock requires an InputReady session",
            ));
        }
        Ok(())
    }

    /// Remote-unlock rule (design §6.3): device-owner identity +
    /// independent `privacy.unlock` + valid session in `InputReady`.
    /// `privacy.lock` never implies `privacy.unlock`.
    fn require_owner_unlock(self) -> Result<(), LockError> {
        if !self.is_device_owner {
            return Err(LockError::Unauthorized(
                "remote unlock requires device-owner identity",
            ));
        }
        if !self.has_unlock_cap {
            return Err(LockError::Unauthorized(
                "remote unlock requires privacy.unlock",
            ));
        }
        if !self.session_valid {
            return Err(LockError::Unauthorized(
                "remote unlock requires a valid session",
            ));
        }
        if !self.session_input_ready {
            return Err(LockError::Unauthorized(
                "remote unlock requires an InputReady session",
            ));
        }
        Ok(())
    }

    /// Remote password-reset rule (design §6.3): device-owner identity +
    /// re-authentication + a valid session, in addition to the lock
    /// capabilities. Lock capability alone never authorizes a reset.
    fn require_owner_reset(self) -> Result<(), LockError> {
        if !self.is_device_owner {
            return Err(LockError::Unauthorized(
                "remote password reset requires device-owner identity",
            ));
        }
        if !self.reauthenticated {
            return Err(LockError::Unauthorized(
                "remote password reset requires re-authentication",
            ));
        }
        if !self.session_valid {
            return Err(LockError::Unauthorized(
                "remote password reset requires a valid session",
            ));
        }
        Ok(())
    }
}

/// Why a lock operation was refused or a transition was illegal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockError {
    /// Authorization failed (missing owner identity, capability,
    /// re-authentication, or session validity). Never a state change.
    Unauthorized(&'static str),
    /// The event is not a legal transition from the current state
    /// (design §1.3: illegal transitions are refused, state unchanged).
    InvalidTransition {
        from: LockState,
        event: &'static str,
    },
    /// A message from an old lock generation (design §3 item 2:
    /// old-generation lock instructions are always rejected).
    OldGeneration { received: u64, current: u64 },
    /// A snapshot belongs to a different lock instance and cannot be
    /// restored into this machine.
    InstanceMismatch { snapshot: u64, current: u64 },
}

/// Kinds of audit entries the model records (design §3 item 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockAuditKind {
    /// A lock-state transition was applied.
    Transition,
    /// An operation was refused (authorization / generation / state).
    Refused,
    /// A real lock fault requested the safety close of the session.
    SafetyCloseRequested,
    /// A safety close was delivered to the session view.
    SafetyCloseDelivered,
    /// A duplicate operation id arrived; the recorded result was
    /// returned without re-executing.
    DuplicateOp,
    /// A single report delay arrived with independent credible evidence:
    /// alert only, no transition, no close.
    ReportDelayed,
    /// Remote observation expired (consecutive missing reports).
    ObservationExpired,
    /// A safety-policy event was raised (5 consecutive failures).
    PolicyEvent,
    /// The session ended; the lock state is unchanged (D-LOCK-1).
    SessionEnded,
    /// The display substate changed (no lock-state change).
    DisplayChange,
    /// The lock generation advanced (new session after re-auth).
    GenerationAdvanced,
    /// State was restored from a persisted snapshot (Agent restart).
    SnapshotRestored,
}

/// One audit entry: model step, kind, optional operation id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockAuditEvent {
    /// Model step at which the entry was recorded.
    pub step: u64,
    /// What happened.
    pub kind: LockAuditKind,
    /// Operation id the entry belongs to, if any.
    pub op_id: Option<u64>,
}

/// The frozen safety-close directive (design §4.1, QFCORE-ADR-031 §五
/// PL-B03-R1, confirmed by QFCORE-ADR-032 §四).
///
/// Emitted by the lock machine when a real lock fault is detected; the
/// target is the existing `Closed` session state — no tenth session
/// state is added, and the event never impersonates `ClosedByUser` or
/// `AuthorizationRevoked`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafetyCloseDirective {
    /// Always `PRIVACY_LOCK_UNVERIFIED`.
    pub reason: &'static str,
    /// Frozen close side effects, in order: stop remote control,
    /// release logical keys, discard unconfirmed input, record audit.
    pub side_effects: [&'static str; 4],
}

impl SafetyCloseDirective {
    /// Build the single frozen directive.
    pub const fn frozen() -> Self {
        Self {
            reason: "PRIVACY_LOCK_UNVERIFIED",
            side_effects: [
                "stop remote control",
                "release logical keys",
                "discard unconfirmed input",
                "record audit",
            ],
        }
    }
}

/// What one `apply` call did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockOutcome {
    /// State before the event.
    pub from: LockState,
    /// State after the event.
    pub to: LockState,
    /// True when a transition actually happened.
    pub transitioned: bool,
    /// True when this call returned a previously recorded result for a
    /// duplicate operation id (nothing was re-executed).
    pub duplicate: bool,
    /// True when this call requested a safety close of the session
    /// (deliver it with [`LockMachine::take_safety_close`]).
    pub safety_close_requested: bool,
}

impl LockOutcome {
    fn no_change(state: LockState) -> Self {
        Self {
            from: state,
            to: state,
            transitioned: false,
            duplicate: false,
            safety_close_requested: false,
        }
    }

    fn transition(from: LockState, to: LockState) -> Self {
        Self {
            from,
            to,
            transitioned: from != to,
            duplicate: false,
            safety_close_requested: false,
        }
    }
}

/// Input events for [`LockMachine::apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockEvent {
    /// Remote lock instruction (session-bound): owner + `privacy.lock`
    /// + valid `InputReady` session, correct lock generation.
    RemoteLock {
        op_id: u64,
        generation: u64,
        authz: LockAuthz,
    },
    /// Local manual lock (machine owner at the keyboard). Not
    /// session-bound, no generation.
    LocalLock { op_id: u64 },
    /// Remote unlock instruction (session-bound): owner + independent
    /// `privacy.unlock` + valid `InputReady` session.
    RemoteUnlock {
        op_id: u64,
        generation: u64,
        authz: LockAuthz,
    },
    /// Local unlock through the password box. `password_verified` is
    /// the model's stand-in for "the one-time password checked out".
    LocalUnlock { op_id: u64, password_verified: bool },
    /// Locking execution reported back: protection establishment plus
    /// the simulated panel evidence for the current topology. Entering
    /// `Locked` requires the sufficiency rule to pass
    /// ([`LockMachine::can_enter_locked`]).
    ProtectionEstablished {
        protection_verified: bool,
        panels: Vec<PanelEvidence>,
    },
    /// Unlocking execution reported back: protection release was
    /// independently verified.
    ProtectionReleased,
    /// Unlocking execution reported back: unlock did not complete, but
    /// local protection is still effective and independently verified.
    ProtectionStillEffective,
    /// The protection-release state cannot be asserted (execution
    /// timeout or unassertable protection state).
    ProtectionUnverifiable,
    /// Execution timeout (the 5 s design value is a model initial
    /// value; the model receives it as an injected event, it does not
    /// run a clock).
    ExecTimeout,
    /// The lock module process exited abnormally. `unrecoverable`
    /// means a credible recheck already confirmed it cannot recover.
    ModuleCrashed { unrecoverable: bool },
    /// Reconciliation recheck verified the device is really locked.
    ReconcileVerifiedLocked {
        protection_verified: bool,
        panels: Vec<PanelEvidence>,
    },
    /// Reconciliation recheck verified the device is really unlocked.
    ReconcileVerifiedUnlocked { protection_released_verified: bool },
    /// Credible new evidence contradicts the recorded lock state.
    ReconcileMismatch,
    /// One status report arrived late, with independent credible
    /// evidence that local protection is intact: alert only.
    ReportDelayed,
    /// One lease-renewal report is missing. Two in a row mark the
    /// remote observation expired; neither closes a session.
    ReportMissing,
    /// The remote session ended (user ended it, lease expired,
    /// authorization revoked, recovery abandoned). D-LOCK-1: the lock
    /// state is unchanged; a transition already in progress continues
    /// locally and is not cancelled.
    SessionEnded,
    /// Local physical input woke the panel while locked: display
    /// `OFF` -> `PASSWORD_VISIBLE`. Lock state unchanged.
    LocalWake,
    /// 60 s without valid local input after wake: display
    /// `PASSWORD_VISIBLE` -> `OFF`. Lock state unchanged; this is not
    /// a second lock operation.
    RedarkenTimeout,
    /// A panel display observation (e.g. power policy turned the panel
    /// off). Updates only the display substate; never a lock state.
    DisplayObserved(DisplaySubstate),
    /// One local password failure at the password box.
    LocalPasswordFailed,
    /// One local password success at the password box (resets the
    /// failure counter).
    LocalPasswordSucceeded,
    /// Remote password reset (session-bound): owner identity,
    /// re-authentication and a valid session. Authorizes the reset in
    /// the model only; no credential is stored or changed here.
    RemotePasswordReset {
        op_id: u64,
        generation: u64,
        authz: LockAuthz,
    },
}

/// Minimal model of "the affected session" for the
/// `PrivacyLockSafetyFailed` contract (design §4.1).
///
/// It models exactly one fact — whether the affected session has been
/// closed by the safety event — so the contract's idempotency rule can
/// be asserted. It is NOT the nine-state session machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockSessionView {
    closed: bool,
    close_count: u32,
}

impl LockSessionView {
    /// A session that is not closed.
    pub const fn new() -> Self {
        Self {
            closed: false,
            close_count: 0,
        }
    }

    /// Whether the session has been closed by the safety event.
    pub const fn is_closed(self) -> bool {
        self.closed
    }

    /// How many times a close was actually applied (must stay 1 no
    /// matter how often the event is delivered).
    pub const fn close_count(self) -> u32 {
        self.close_count
    }

    /// Apply the safety close. Returns true when the session moved to
    /// closed now, false when it was already closed (idempotent: the
    /// close side effects are NOT repeated). A directive with any other
    /// reason is refused.
    pub fn apply_safety_close(&mut self, directive: &SafetyCloseDirective) -> bool {
        if directive.reason != "PRIVACY_LOCK_UNVERIFIED" {
            return false;
        }
        if self.closed {
            return false;
        }
        self.closed = true;
        self.close_count += 1;
        true
    }
}

impl Default for LockSessionView {
    fn default() -> Self {
        Self::new()
    }
}

/// Persisted lock-instance state (design §2.3 (b): Agent restart with a
/// still-valid user session requires local persistent state recovery).
/// The model proves the round-trip; real persistence is later work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockInstanceSnapshot {
    lock_instance_id: u64,
    generation: u64,
    state: LockState,
    display: DisplaySubstate,
    protection_verified: bool,
    failed_recheck_count: u32,
    failed_password_attempts: u32,
    missing_reports: u32,
    observation_expired: bool,
    seen_ops: Vec<(u64, LockOpRecord)>,
}

/// One recorded operation outcome, for idempotency (design §3 item 2:
/// a repeated operation id must not re-execute a dangerous action; only
/// the first execution's recorded result is returned).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockOpRecord {
    Ok(LockOutcome),
    Err(LockError),
}

impl LockOpRecord {
    fn into_result(self, duplicate: bool) -> Result<LockOutcome, LockError> {
        match self {
            Self::Ok(mut outcome) => {
                outcome.duplicate = duplicate;
                Ok(outcome)
            }
            Self::Err(err) => Err(err),
        }
    }
}

/// The privacy-lock state machine model.
///
/// Owns the six lock states, the orthogonal display substate, the
/// per-instance counters, the idempotency record, the server's view of
/// the lock state, and the pending safety-close directive. All time is
/// model steps; timeouts arrive as events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockMachine {
    device_id: u64,
    lock_instance_id: u64,
    generation: u64,
    state: LockState,
    display: DisplaySubstate,
    protection_verified: bool,
    panels: Vec<PanelEvidence>,
    failed_recheck_count: u32,
    failed_password_attempts: u32,
    missing_reports: u32,
    observation_expired: bool,
    seen_ops: Vec<(u64, LockOpRecord)>,
    server_view: LockState,
    safety_close_pending: Option<SafetyCloseDirective>,
    session_attached: bool,
    step: u64,
    transition_entered_step: u64,
    audit: Vec<LockAuditEvent>,
}

impl LockMachine {
    /// Create a machine for one device. Starts `Unlocked` with an
    /// unproven display substate (`Unknown`: nothing about the panel has
    /// been observed yet). `lock_instance_id` is a TEST-ONLY
    /// process-local counter, not production randomness.
    pub fn new(device_id: u64, lock_instance_id: u64) -> Self {
        Self {
            device_id,
            lock_instance_id,
            generation: 1,
            state: LockState::Unlocked,
            display: DisplaySubstate::Unknown,
            protection_verified: false,
            panels: Vec::new(),
            failed_recheck_count: 0,
            failed_password_attempts: 0,
            missing_reports: 0,
            observation_expired: false,
            seen_ops: Vec::new(),
            server_view: LockState::Unlocked,
            safety_close_pending: None,
            session_attached: false,
            step: 0,
            transition_entered_step: 0,
            audit: Vec::new(),
        }
    }

    /// Device identifier (model value).
    pub fn device_id(&self) -> u64 {
        self.device_id
    }

    /// Independent lock-instance identifier (design §3 item 2).
    pub fn lock_instance_id(&self) -> u64 {
        self.lock_instance_id
    }

    /// Current lock generation (starts at 1; +1 per successful
    /// re-authentication, never on failed attempts).
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Current lock state.
    pub fn state(&self) -> LockState {
        self.state
    }

    /// Current display substate.
    pub fn display(&self) -> DisplaySubstate {
        self.display
    }

    /// Whether local protection is currently verified effective.
    pub fn protection_verified(&self) -> bool {
        self.protection_verified
    }

    /// The server's last confirmed view of the lock state.
    pub fn server_view(&self) -> LockState {
        self.server_view
    }

    /// Whether the server and the device agree on the lock state.
    pub fn server_matches_device(&self) -> bool {
        self.server_view == self.state
    }

    /// Whether the remote observation is expired (two consecutive
    /// missing reports).
    pub fn observation_expired(&self) -> bool {
        self.observation_expired
    }

    /// Consecutive credible recheck failures in this lock instance.
    pub fn failed_recheck_count(&self) -> u32 {
        self.failed_recheck_count
    }

    /// Consecutive local password failures.
    pub fn failed_password_attempts(&self) -> u32 {
        self.failed_password_attempts
    }

    /// Current model step.
    pub fn step(&self) -> u64 {
        self.step
    }

    /// Full audit trail (transitions, refusals, degradations).
    pub fn audit(&self) -> &[LockAuditEvent] {
        &self.audit
    }

    /// Whether a safety close is waiting to be delivered.
    pub const fn safety_close_pending(&self) -> bool {
        self.safety_close_pending.is_some()
    }

    /// Take the pending safety-close directive, if any. Delivery is
    /// the caller's job ([`LockSessionView::apply_safety_close`]); a
    /// taken directive is gone, so it can never be delivered twice
    /// from this machine.
    pub fn take_safety_close(&mut self) -> Option<SafetyCloseDirective> {
        self.safety_close_pending.take()
    }

    /// The `LOCKING -> LOCKED` sufficiency rule (QFCORE-ADR-032 §六,
    /// verbatim logic): protection verified AND at least one panel AND
    /// every participating panel's trusted switch-off evidence passed.
    /// Simulated evidence that passes still only counts as
    /// MODEL-COVERED, never as true-machine proof.
    pub fn can_enter_locked(protection_verified: bool, panels: &[PanelEvidence]) -> bool {
        protection_verified
            && !panels.is_empty()
            && panels.iter().all(|panel| panel.trusted_off_verified())
    }

    /// Whether the machine has been stuck in a transition state longer
    /// than the registered step bound (design §5.2 `STUCK`).
    pub fn is_stuck(&self) -> bool {
        matches!(self.state, LockState::Locking | LockState::Unlocking)
            && self.step.saturating_sub(self.transition_entered_step) > MAX_TRANSITION_STEPS
    }

    /// Attach or detach the affected remote session. A safety close is
    /// only ever constructed while a session is attached; with no
    /// session, a local lock fault is recorded locally and no fake
    /// session event is built (design §4.1).
    pub fn set_session_attached(&mut self, attached: bool) {
        self.session_attached = attached;
    }

    /// Advance the lock generation after a successful re-authentication
    /// (design §3 item 2). Old operation ids belong to the old
    /// generation and are forgotten; the recheck-failure counter is
    /// NOT cleared by a generation advance (only a successful recheck
    /// clears it, §5.2).
    pub fn advance_generation(&mut self) {
        self.generation = self.generation.saturating_add(1);
        self.seen_ops.clear();
        self.record(LockAuditKind::GenerationAdvanced, None);
    }

    /// A confirmed report synchronizes the server's view with the
    /// device state and clears the missing-report count and the
    /// observation-expired flag (design §3 items 3/5).
    pub fn report_to_server(&mut self) {
        self.server_view = self.state;
        self.missing_reports = 0;
        self.observation_expired = false;
    }

    /// Snapshot the instance for persistent recovery (design §2.3 (b)).
    pub fn snapshot(&self) -> LockInstanceSnapshot {
        LockInstanceSnapshot {
            lock_instance_id: self.lock_instance_id,
            generation: self.generation,
            state: self.state,
            display: self.display,
            protection_verified: self.protection_verified,
            failed_recheck_count: self.failed_recheck_count,
            failed_password_attempts: self.failed_password_attempts,
            missing_reports: self.missing_reports,
            observation_expired: self.observation_expired,
            seen_ops: self.seen_ops.clone(),
        }
    }

    /// Restore a snapshot taken from this same lock instance (Agent
    /// restart with a still-valid user session). Counters survive the
    /// restart: an abnormal restart must never reset them to dodge a
    /// fault escalation (QFCORE-ADR-031 §七, non-blocking opinion 2).
    pub fn restore(&mut self, snapshot: LockInstanceSnapshot) -> Result<(), LockError> {
        if snapshot.lock_instance_id != self.lock_instance_id {
            return Err(LockError::InstanceMismatch {
                snapshot: snapshot.lock_instance_id,
                current: self.lock_instance_id,
            });
        }
        self.generation = snapshot.generation;
        self.state = snapshot.state;
        self.display = snapshot.display;
        self.protection_verified = snapshot.protection_verified;
        self.failed_recheck_count = snapshot.failed_recheck_count;
        self.failed_password_attempts = snapshot.failed_password_attempts;
        self.missing_reports = snapshot.missing_reports;
        self.observation_expired = snapshot.observation_expired;
        self.seen_ops = snapshot.seen_ops;
        self.server_view = snapshot.state;
        self.record(LockAuditKind::SnapshotRestored, None);
        Ok(())
    }

    /// Apply one event. Illegal transitions and authorization failures
    /// leave the state unchanged (design §1.3 / §6.1).
    pub fn apply(&mut self, event: LockEvent) -> Result<LockOutcome, LockError> {
        self.step = self.step.saturating_add(1);
        match event {
            LockEvent::RemoteLock {
                op_id,
                generation,
                authz,
            } => self.apply_op(op_id, generation, |machine| machine.do_remote_lock(authz)),
            LockEvent::LocalLock { op_id } => {
                self.apply_op_local(op_id, |machine| machine.do_local_lock())
            }
            LockEvent::RemoteUnlock {
                op_id,
                generation,
                authz,
            } => self.apply_op(op_id, generation, |machine| machine.do_remote_unlock(authz)),
            LockEvent::LocalUnlock {
                op_id,
                password_verified,
            } => self.apply_op_local(op_id, |machine| machine.do_local_unlock(password_verified)),
            LockEvent::ProtectionEstablished {
                protection_verified,
                panels,
            } => self.do_protection_established(protection_verified, panels),
            LockEvent::ProtectionReleased => self.do_protection_released(),
            LockEvent::ProtectionStillEffective => self.do_protection_still_effective(),
            LockEvent::ProtectionUnverifiable => self.do_protection_unverifiable(),
            LockEvent::ExecTimeout => self.do_exec_timeout(),
            LockEvent::ModuleCrashed { unrecoverable } => self.do_module_crashed(unrecoverable),
            LockEvent::ReconcileVerifiedLocked {
                protection_verified,
                panels,
            } => self.do_reconcile_locked(protection_verified, panels),
            LockEvent::ReconcileVerifiedUnlocked {
                protection_released_verified,
            } => self.do_reconcile_unlocked(protection_released_verified),
            LockEvent::ReconcileMismatch => self.do_reconcile_mismatch(),
            LockEvent::ReportDelayed => {
                self.record(LockAuditKind::ReportDelayed, None);
                Ok(LockOutcome::no_change(self.state))
            }
            LockEvent::ReportMissing => self.do_report_missing(),
            LockEvent::SessionEnded => {
                self.record(LockAuditKind::SessionEnded, None);
                Ok(LockOutcome::no_change(self.state))
            }
            LockEvent::LocalWake => self.do_local_wake(),
            LockEvent::RedarkenTimeout => self.do_redarken_timeout(),
            LockEvent::DisplayObserved(display) => {
                let from = self.state;
                self.display = display;
                self.record(LockAuditKind::DisplayChange, None);
                Ok(LockOutcome::transition(from, self.state))
            }
            LockEvent::LocalPasswordFailed => self.do_password_failed(),
            LockEvent::LocalPasswordSucceeded => {
                self.require_state(LockState::Locked, "LocalPasswordSucceeded")?;
                self.failed_password_attempts = 0;
                Ok(LockOutcome::no_change(self.state))
            }
            LockEvent::RemotePasswordReset {
                op_id,
                generation,
                authz,
            } => self.apply_op(op_id, generation, |machine| {
                machine.do_remote_password_reset(authz)
            }),
        }
    }

    /// Session-bound operation with generation check + idempotency.
    fn apply_op(
        &mut self,
        op_id: u64,
        generation: u64,
        run: impl FnOnce(&mut Self) -> Result<LockOutcome, LockError>,
    ) -> Result<LockOutcome, LockError> {
        self.check_generation(generation)?;
        if let Some(record) = self.seen_op(op_id).cloned() {
            self.record(LockAuditKind::DuplicateOp, Some(op_id));
            return record.into_result(true);
        }
        let result = run(self);
        self.record_op(op_id, &result);
        result
    }

    /// Local operation with idempotency (no generation: local actions
    /// are not session-bound).
    fn apply_op_local(
        &mut self,
        op_id: u64,
        run: impl FnOnce(&mut Self) -> Result<LockOutcome, LockError>,
    ) -> Result<LockOutcome, LockError> {
        if let Some(record) = self.seen_op(op_id).cloned() {
            self.record(LockAuditKind::DuplicateOp, Some(op_id));
            return record.into_result(true);
        }
        let result = run(self);
        self.record_op(op_id, &result);
        result
    }

    fn check_generation(&self, generation: u64) -> Result<(), LockError> {
        if generation != self.generation {
            return Err(LockError::OldGeneration {
                received: generation,
                current: self.generation,
            });
        }
        Ok(())
    }

    fn seen_op(&self, op_id: u64) -> Option<&LockOpRecord> {
        self.seen_ops
            .iter()
            .find(|(id, _)| *id == op_id)
            .map(|(_, record)| record)
    }

    fn record_op(&mut self, op_id: u64, result: &Result<LockOutcome, LockError>) {
        let record = match result {
            Ok(outcome) => LockOpRecord::Ok(outcome.clone()),
            Err(err) => LockOpRecord::Err(*err),
        };
        self.seen_ops.push((op_id, record));
    }

    fn require_state(&self, expected: LockState, event: &'static str) -> Result<(), LockError> {
        if self.state != expected {
            return Err(LockError::InvalidTransition {
                from: self.state,
                event,
            });
        }
        Ok(())
    }

    fn record(&mut self, kind: LockAuditKind, op_id: Option<u64>) {
        self.audit.push(LockAuditEvent {
            step: self.step,
            kind,
            op_id,
        });
    }

    fn transition_to(&mut self, to: LockState) -> LockOutcome {
        let from = self.state;
        self.state = to;
        if matches!(to, LockState::Locking | LockState::Unlocking) {
            self.transition_entered_step = self.step;
        }
        self.record(LockAuditKind::Transition, None);
        LockOutcome::transition(from, to)
    }

    /// Request the safety close when a real lock fault occurred and a
    /// session is attached. With no session attached, the fault is
    /// recorded locally and no fake session event is constructed.
    fn request_safety_close(&mut self) -> bool {
        if !self.session_attached {
            return false;
        }
        if self.safety_close_pending.is_none() {
            self.safety_close_pending = Some(SafetyCloseDirective::frozen());
            self.record(LockAuditKind::SafetyCloseRequested, None);
        }
        true
    }

    /// One failed credible recheck. At the threshold the machine moves
    /// to `RecoveryRequired` (design §1.2 L5/L6).
    fn note_recheck_failure(&mut self) -> LockOutcome {
        self.failed_recheck_count = self.failed_recheck_count.saturating_add(1);
        if self.failed_recheck_count >= RECHECK_FAILURE_THRESHOLD {
            self.transition_to(LockState::RecoveryRequired)
        } else {
            LockOutcome::no_change(self.state)
        }
    }

    fn do_remote_lock(&mut self, authz: LockAuthz) -> Result<LockOutcome, LockError> {
        authz.require_owner_lock().inspect_err(|_| {
            self.record(LockAuditKind::Refused, None);
        })?;
        self.require_state(LockState::Unlocked, "RemoteLock")?;
        Ok(self.transition_to(LockState::Locking))
    }

    fn do_local_lock(&mut self) -> Result<LockOutcome, LockError> {
        self.require_state(LockState::Unlocked, "LocalLock")?;
        Ok(self.transition_to(LockState::Locking))
    }

    fn do_remote_unlock(&mut self, authz: LockAuthz) -> Result<LockOutcome, LockError> {
        authz.require_owner_unlock().inspect_err(|_| {
            self.record(LockAuditKind::Refused, None);
        })?;
        self.require_state(LockState::Locked, "RemoteUnlock")?;
        Ok(self.transition_to(LockState::Unlocking))
    }

    fn do_local_unlock(&mut self, password_verified: bool) -> Result<LockOutcome, LockError> {
        self.require_state(LockState::Locked, "LocalUnlock")?;
        if !password_verified {
            // A failed local password counts toward the 5-strike policy
            // counter (design §2.3); the state does not change.
            return self.do_password_failed_inner();
        }
        self.failed_password_attempts = 0;
        Ok(self.transition_to(LockState::Unlocking))
    }

    fn do_remote_password_reset(&mut self, authz: LockAuthz) -> Result<LockOutcome, LockError> {
        authz.require_owner_reset().inspect_err(|_| {
            self.record(LockAuditKind::Refused, None);
        })?;
        // Authorized in the model only. No credential is stored or
        // changed here; the real reset flow is later implementation.
        Ok(LockOutcome::no_change(self.state))
    }

    fn do_protection_established(
        &mut self,
        protection_verified: bool,
        panels: Vec<PanelEvidence>,
    ) -> Result<LockOutcome, LockError> {
        self.require_state(LockState::Locking, "ProtectionEstablished")?;
        if Self::can_enter_locked(protection_verified, &panels) {
            self.protection_verified = true;
            self.panels = panels;
            Ok(self.transition_to(LockState::Locked))
        } else {
            // Panel switch-off cannot be verified: fail closed
            // (design §1.2 L2 / §2.2).
            self.protection_verified = protection_verified;
            self.panels = panels;
            let mut outcome = self.transition_to(LockState::Unknown);
            outcome.safety_close_requested = self.request_safety_close();
            Ok(outcome)
        }
    }

    fn do_protection_released(&mut self) -> Result<LockOutcome, LockError> {
        self.require_state(LockState::Unlocking, "ProtectionReleased")?;
        // Protection release independently verified: the only path to
        // `Unlocked`. Panel brightness never decides this (design
        // §1.2 L4, PL-B01-R1).
        self.protection_verified = false;
        Ok(self.transition_to(LockState::Unlocked))
    }

    fn do_protection_still_effective(&mut self) -> Result<LockOutcome, LockError> {
        self.require_state(LockState::Unlocking, "ProtectionStillEffective")?;
        self.protection_verified = true;
        Ok(self.transition_to(LockState::Locked))
    }

    fn do_protection_unverifiable(&mut self) -> Result<LockOutcome, LockError> {
        self.require_state(LockState::Unlocking, "ProtectionUnverifiable")?;
        let mut outcome = self.transition_to(LockState::Unknown);
        outcome.safety_close_requested = self.request_safety_close();
        Ok(outcome)
    }

    fn do_exec_timeout(&mut self) -> Result<LockOutcome, LockError> {
        match self.state {
            LockState::Locking | LockState::Unlocking => {
                let mut outcome = self.transition_to(LockState::Unknown);
                outcome.safety_close_requested = self.request_safety_close();
                Ok(outcome)
            }
            _ => Err(LockError::InvalidTransition {
                from: self.state,
                event: "ExecTimeout",
            }),
        }
    }

    fn do_module_crashed(&mut self, unrecoverable: bool) -> Result<LockOutcome, LockError> {
        if self.state == LockState::RecoveryRequired {
            return Ok(LockOutcome::no_change(self.state));
        }
        if unrecoverable {
            // A credible recheck already confirmed the module cannot
            // recover: straight to `RecoveryRequired` (design §1.2 L6).
            let mut outcome = self.transition_to(LockState::RecoveryRequired);
            outcome.safety_close_requested = self.request_safety_close();
            Ok(outcome)
        } else {
            let mut outcome = self.transition_to(LockState::Unknown);
            outcome.safety_close_requested = self.request_safety_close();
            Ok(outcome)
        }
    }

    fn do_reconcile_locked(
        &mut self,
        protection_verified: bool,
        panels: Vec<PanelEvidence>,
    ) -> Result<LockOutcome, LockError> {
        self.require_state(LockState::Unknown, "ReconcileVerifiedLocked")?;
        if Self::can_enter_locked(protection_verified, &panels) {
            self.protection_verified = true;
            self.panels = panels;
            self.failed_recheck_count = 0;
            Ok(self.transition_to(LockState::Locked))
        } else {
            Ok(self.note_recheck_failure())
        }
    }

    fn do_reconcile_unlocked(
        &mut self,
        protection_released_verified: bool,
    ) -> Result<LockOutcome, LockError> {
        self.require_state(LockState::Unknown, "ReconcileVerifiedUnlocked")?;
        if protection_released_verified {
            self.protection_verified = false;
            self.failed_recheck_count = 0;
            Ok(self.transition_to(LockState::Unlocked))
        } else {
            Ok(self.note_recheck_failure())
        }
    }

    fn do_reconcile_mismatch(&mut self) -> Result<LockOutcome, LockError> {
        if self.state == LockState::RecoveryRequired {
            return Ok(LockOutcome::no_change(self.state));
        }
        let mut outcome = if self.state == LockState::Unknown {
            LockOutcome::no_change(self.state)
        } else {
            self.transition_to(LockState::Unknown)
        };
        outcome.safety_close_requested = self.request_safety_close();
        Ok(outcome)
    }

    fn do_report_missing(&mut self) -> Result<LockOutcome, LockError> {
        self.missing_reports = self.missing_reports.saturating_add(1);
        if self.missing_reports >= MISSING_REPORT_THRESHOLD {
            self.observation_expired = true;
            self.record(LockAuditKind::ObservationExpired, None);
        }
        Ok(LockOutcome::no_change(self.state))
    }

    fn do_local_wake(&mut self) -> Result<LockOutcome, LockError> {
        self.require_state(LockState::Locked, "LocalWake")?;
        self.display = DisplaySubstate::PasswordVisible;
        self.record(LockAuditKind::DisplayChange, None);
        Ok(LockOutcome::no_change(self.state))
    }

    fn do_redarken_timeout(&mut self) -> Result<LockOutcome, LockError> {
        self.require_state(LockState::Locked, "RedarkenTimeout")?;
        if self.display == DisplaySubstate::PasswordVisible {
            self.display = DisplaySubstate::Off;
            self.record(LockAuditKind::DisplayChange, None);
        }
        Ok(LockOutcome::no_change(self.state))
    }

    fn do_password_failed(&mut self) -> Result<LockOutcome, LockError> {
        self.require_state(LockState::Locked, "LocalPasswordFailed")?;
        self.do_password_failed_inner()
    }

    /// Shared failure counting for `LocalPasswordFailed` and a failed
    /// local-unlock password. At the threshold the model raises the
    /// safety-policy event (recorded in the audit trail; the caller can
    /// also read `failed_password_attempts()`) and nothing else —
    /// no reboot, no session close. The lock state does not change.
    fn do_password_failed_inner(&mut self) -> Result<LockOutcome, LockError> {
        self.failed_password_attempts = self.failed_password_attempts.saturating_add(1);
        if self.failed_password_attempts >= PASSWORD_FAILURE_THRESHOLD {
            self.record(LockAuditKind::PolicyEvent, None);
        }
        Err(LockError::Unauthorized(
            "local password verification failed",
        ))
    }
}

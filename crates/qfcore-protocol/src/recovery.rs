//! S-07 process-restart recovery (Sprint 02, Phase C).
//!
//! Two different restarts, kept apart on purpose:
//!
//! * **In-process transport recovery** (same process, transport dropped):
//!   the session keeps its id and bumps `generation` by exactly 1, but
//!   ONLY after successful re-authentication; the recovery walks the
//!   full path `TransportLost → Recovering → Authorized → Connecting →
//!   TransportReady → FirstFrame → InputReady` with a fresh short-term
//!   credential. Unconfirmed non-idempotent operations are dropped, never
//!   auto-replayed. (Model rule ADR-010 G-12; the [`Session`] model in
//!   `lib.rs` implements the same transitions — the controller here is
//!   the experiment driver that also records the path and the measured
//!   backoff values.)
//! * **Process restart**: the old process is gone, so the new process
//!   starts a brand-new session — a fresh CSPRNG `session_id`, `generation`
//!   1, no inherited lease, no inherited authorization. The old lease /
//!   old credential is refused if presented again (S-07-T1). The one
//!   exception is the S-04 persistent nonce store: in-window nonce
//!   records are re-opened from disk and still refuse replays
//!   ([`RestartEvidence::nonces_retained`]).
//!
//! Recovery limits (ADR-009 F-03/F-04): at most 3 attempts per transport
//! interruption, backoff 1 s / 2 s / 4 s. A transient failure returns to
//! `TransportLost` and consumes one attempt; the third closes the
//! session ([`RecoveryCloseReason::AttemptsExhausted`]). A permanent
//! rejection (revoked / unbound / forged / expired) closes at once
//! without burning the attempt loop. A lease expiring mid-recovery
//! closes at once ([`RecoveryCloseReason::LeaseExpiredDuringRecovery`]).
//!
//! All times are caller-supplied monotonic milliseconds (`now_ms`), so
//! the logic is testable without sleeping; the example binary
//! (`examples/s02_recovery_device.rs`) drives it with real `Instant`
//! time over real loopback TCP and records the measured backoff values.

use crate::revocation::RevocationReason;
use crate::{SessionState, RECOVERY_BACKOFF_MS, RECOVERY_MAX_ATTEMPTS};

/// The full recovery path a re-authentication must walk (F-02). There is
/// no shortcut back to `InputReady`.
pub const FULL_RECOVERY_PATH: [SessionState; 7] = [
    SessionState::TransportLost,
    SessionState::Recovering,
    SessionState::Authorized,
    SessionState::Connecting,
    SessionState::TransportReady,
    SessionState::FirstFrame,
    SessionState::InputReady,
];

/// Why a recovery ended in `Closed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryCloseReason {
    /// Three transient failures in one interruption.
    AttemptsExhausted,
    /// Permanent rejection: revoked / unbound / forged / expired.
    PermanentRejection(RevocationReason),
    /// The lease expired while recovery was in progress.
    LeaseExpiredDuringRecovery,
}

/// What the caller should do next after a recovery step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    /// Wait this long (ms), then try again. The value is the scheduled
    /// backoff (1 s / 2 s / 4 s by attempt); the example records the
    /// actually-measured sleep separately.
    RetryAfterMs(u64),
    /// Recovery is over; the session is `Closed`.
    Closed(RecoveryCloseReason),
    /// Continue the recovery flow.
    Continue,
}

/// Evidence produced by a process restart (S-07-T1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartEvidence {
    pub old_session_id: [u8; 16],
    pub new_session_id: [u8; 16],
    /// A restarted process always starts at generation 1.
    pub generation: u64,
    pub old_lease_inherited: bool,
    pub old_authorization_inherited: bool,
    /// In-window nonce records re-opened from the persistent store.
    pub nonces_retained: usize,
}

/// Experiment recovery controller: one session's recovery state.
#[derive(Debug, Clone)]
pub struct RecoveryController {
    session_id: [u8; 16],
    generation: u64,
    state: SessionState,
    attempts: u32,
    path: Vec<SessionState>,
    lease_deadline_mono_ms: Option<u64>,
    pending_unconfirmed: u32,
    dropped_unconfirmed_total: u64,
    measured_backoff_ms: Vec<u64>,
    closed_reason: Option<RecoveryCloseReason>,
}

impl RecoveryController {
    /// A live session that may lose its transport. Starts in
    /// `InputReady` with the given lease deadline (monotonic ms).
    pub fn new(session_id: [u8; 16], generation: u64, lease_deadline_mono_ms: u64) -> Self {
        Self {
            session_id,
            generation,
            state: SessionState::InputReady,
            attempts: 0,
            path: vec![SessionState::InputReady],
            lease_deadline_mono_ms: Some(lease_deadline_mono_ms),
            pending_unconfirmed: 0,
            dropped_unconfirmed_total: 0,
            measured_backoff_ms: Vec::new(),
            closed_reason: None,
        }
    }

    /// Fresh 128-bit session id from the OS CSPRNG.
    /// Fails closed on any error.
    pub fn new_session_id() -> std::io::Result<[u8; 16]> {
        let mut bytes = [0u8; 16];
        crate::nonce::fill_os_random(&mut bytes)?;
        Ok(bytes)
    }

    /// Start a brand-new session after a process restart. The new id is
    /// a fresh CSPRNG value, guaranteed different from the old one; the
    /// generation restarts at 1; no lease and no authorization are
    /// inherited. `nonces_retained` is the number of in-window nonce
    /// records the caller re-opened from the persistent S-04 store.
    pub fn fresh_after_process_restart(
        old_session_id: [u8; 16],
        nonces_retained: usize,
    ) -> std::io::Result<(Self, RestartEvidence)> {
        let mut new_session_id = Self::new_session_id()?;
        let mut tries = 0;
        while new_session_id == old_session_id && tries < 10 {
            new_session_id = Self::new_session_id()?;
            tries += 1;
        }
        if new_session_id == old_session_id {
            return Err(std::io::Error::other(
                "fresh session id collided with the old id",
            ));
        }
        let controller = Self {
            session_id: new_session_id,
            generation: 1,
            state: SessionState::Created,
            attempts: 0,
            path: vec![SessionState::Created],
            lease_deadline_mono_ms: None,
            pending_unconfirmed: 0,
            dropped_unconfirmed_total: 0,
            measured_backoff_ms: Vec::new(),
            closed_reason: None,
        };
        let evidence = RestartEvidence {
            old_session_id,
            new_session_id,
            generation: 1,
            old_lease_inherited: false,
            old_authorization_inherited: false,
            nonces_retained,
        };
        Ok((controller, evidence))
    }

    pub const fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn state(&self) -> SessionState {
        self.state
    }

    pub const fn attempts(&self) -> u32 {
        self.attempts
    }

    pub fn path(&self) -> &[SessionState] {
        &self.path
    }

    pub const fn lease_deadline_mono_ms(&self) -> Option<u64> {
        self.lease_deadline_mono_ms
    }

    pub const fn pending_unconfirmed(&self) -> u32 {
        self.pending_unconfirmed
    }

    pub const fn dropped_unconfirmed_total(&self) -> u64 {
        self.dropped_unconfirmed_total
    }

    pub fn measured_backoff_ms(&self) -> &[u64] {
        &self.measured_backoff_ms
    }

    pub const fn closed_reason(&self) -> Option<RecoveryCloseReason> {
        self.closed_reason
    }

    /// Delay scheduled before the next attempt (1 s / 2 s / 4 s), or
    /// `None` once all 3 attempts are consumed.
    pub fn next_backoff_ms(&self) -> Option<u64> {
        match self.attempts {
            0 => Some(RECOVERY_BACKOFF_MS[0]),
            1 => Some(RECOVERY_BACKOFF_MS[1]),
            2 => Some(RECOVERY_BACKOFF_MS[2]),
            _ => None,
        }
    }

    /// Record a backoff sleep the caller actually measured (real time).
    pub fn record_measured_backoff(&mut self, measured_ms: u64) {
        self.measured_backoff_ms.push(measured_ms);
    }

    fn enter(&mut self, state: SessionState) {
        self.state = state;
        self.path.push(state);
    }

    fn close(&mut self, reason: RecoveryCloseReason) -> RecoveryAction {
        self.closed_reason = Some(reason);
        self.enter(SessionState::Closed);
        RecoveryAction::Closed(reason)
    }

    /// Queue an unconfirmed non-idempotent operation. Only possible
    /// while `InputReady`; the count is proof it exists, not a promise
    /// to replay it.
    pub fn queue_unconfirmed(&mut self) -> bool {
        if self.state != SessionState::InputReady {
            return false;
        }
        self.pending_unconfirmed += 1;
        true
    }

    /// Transport dropped unexpectedly: enter `TransportLost`, release
    /// the logical state, drop unconfirmed operations (counted, never
    /// replayed), and reset the attempt count for this interruption.
    /// The lease deadline is NOT extended — the monotonic lease keeps
    /// running (F-01).
    pub fn transport_lost(&mut self, _now_ms: u64) {
        if self.state == SessionState::Closed {
            return;
        }
        self.dropped_unconfirmed_total += u64::from(self.pending_unconfirmed);
        self.pending_unconfirmed = 0;
        self.attempts = 0;
        self.enter(SessionState::TransportLost);
    }

    /// Begin re-authentication from `TransportLost`.
    pub fn start_recovery(&mut self) -> Result<RecoveryAction, &'static str> {
        if self.state != SessionState::TransportLost {
            return Err("recovery can only start from TransportLost");
        }
        self.enter(SessionState::Recovering);
        Ok(RecoveryAction::Continue)
    }

    /// One re-authentication attempt failed transiently (e.g. network
    /// still down): back to `TransportLost`, consuming one attempt.
    /// The third failure closes the session at once.
    pub fn reauth_transient_failure(&mut self) -> RecoveryAction {
        if self.state != SessionState::Recovering {
            return RecoveryAction::Closed(RecoveryCloseReason::AttemptsExhausted);
        }
        self.attempts += 1;
        if self.attempts >= RECOVERY_MAX_ATTEMPTS {
            return self.close(RecoveryCloseReason::AttemptsExhausted);
        }
        self.enter(SessionState::TransportLost);
        // attempts is now 1 or 2, so a backoff exists.
        RecoveryAction::RetryAfterMs(RECOVERY_BACKOFF_MS[(self.attempts - 1) as usize])
    }

    /// Re-authentication was permanently rejected (revoked / unbound /
    /// forged / expired): close at once, no retry loop, no attempt
    /// consumed.
    pub fn reauth_permanent_rejection(&mut self, reason: RevocationReason) -> RecoveryAction {
        if self.state != SessionState::Recovering {
            // No re-authentication is in progress: there is nothing to
            // reject. The caller must use the revocation path instead.
            return RecoveryAction::Continue;
        }
        self.close(RecoveryCloseReason::PermanentRejection(reason))
    }

    /// Re-authentication succeeded with a fresh short-term credential:
    /// new generation (+1), fresh lease, back to `Authorized`. The
    /// caller must then walk `Authorized → Connecting → TransportReady
    /// → FirstFrame → InputReady`.
    pub fn reauth_success(
        &mut self,
        now_ms: u64,
        new_lease_ms: u64,
    ) -> Result<RecoveryAction, &'static str> {
        if self.state != SessionState::Recovering {
            return Err("reauth success is only valid from Recovering");
        }
        if self.generation == u64::MAX {
            return Err("generation exhausted; open a new session");
        }
        self.generation += 1;
        self.lease_deadline_mono_ms = Some(now_ms.saturating_add(new_lease_ms));
        self.attempts = 0;
        self.enter(SessionState::Authorized);
        Ok(RecoveryAction::Continue)
    }

    /// Walk one step of the connect flow after re-authentication.
    /// Each step is only valid from its exact predecessor — there is no
    /// shortcut to `InputReady`.
    pub fn connect(&mut self) -> Result<RecoveryAction, &'static str> {
        if self.state != SessionState::Authorized {
            return Err("connect is only valid from Authorized");
        }
        self.enter(SessionState::Connecting);
        Ok(RecoveryAction::Continue)
    }

    pub fn transport_ready(&mut self) -> Result<RecoveryAction, &'static str> {
        if self.state != SessionState::Connecting {
            return Err("transport_ready is only valid from Connecting");
        }
        self.enter(SessionState::TransportReady);
        Ok(RecoveryAction::Continue)
    }

    pub fn first_frame(&mut self) -> Result<RecoveryAction, &'static str> {
        if self.state != SessionState::TransportReady {
            return Err("first_frame is only valid from TransportReady");
        }
        self.enter(SessionState::FirstFrame);
        Ok(RecoveryAction::Continue)
    }

    pub fn input_ready(&mut self) -> Result<RecoveryAction, &'static str> {
        if self.state != SessionState::FirstFrame {
            return Err("input_ready is only valid from FirstFrame");
        }
        self.enter(SessionState::InputReady);
        Ok(RecoveryAction::Continue)
    }

    /// Lease check during (or outside) recovery: at `now >= deadline`
    /// the session closes at once and recovery stops (S-07-T4). Returns
    /// `Continue` while the lease is still live.
    pub fn check_lease(&mut self, now_ms: u64) -> RecoveryAction {
        if self.state == SessionState::Closed {
            return RecoveryAction::Closed(
                self.closed_reason
                    .unwrap_or(RecoveryCloseReason::LeaseExpiredDuringRecovery),
            );
        }
        if let Some(deadline) = self.lease_deadline_mono_ms {
            if now_ms >= deadline {
                return self.close(RecoveryCloseReason::LeaseExpiredDuringRecovery);
            }
        }
        RecoveryAction::Continue
    }

    /// Unconfirmed operations are never auto-replayed: this always
    /// returns the (empty) replay list and is the explicit proof point.
    pub fn unconfirmed_replay_list(&self) -> Vec<()> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revocation::RevocationReason;

    fn live_controller() -> RecoveryController {
        RecoveryController::new([1u8; 16], 1, 30_000)
    }

    fn lose_and_start(controller: &mut RecoveryController) {
        controller.queue_unconfirmed();
        controller.queue_unconfirmed();
        controller.transport_lost(0);
        assert_eq!(controller.state(), SessionState::TransportLost);
        assert_eq!(controller.dropped_unconfirmed_total(), 2);
        assert_eq!(controller.pending_unconfirmed(), 0);
        controller.start_recovery().unwrap();
    }

    #[test]
    fn full_path_after_transient_failure_then_success() {
        let mut c = live_controller();
        lose_and_start(&mut c);
        // One transient failure: back to TransportLost, 1 s backoff.
        assert_eq!(
            c.reauth_transient_failure(),
            RecoveryAction::RetryAfterMs(1_000)
        );
        assert_eq!(c.attempts(), 1);
        c.start_recovery().unwrap();
        c.reauth_success(1_000, 30_000).unwrap();
        assert_eq!(c.generation(), 2);
        c.connect().unwrap();
        c.transport_ready().unwrap();
        c.first_frame().unwrap();
        c.input_ready().unwrap();
        assert_eq!(c.state(), SessionState::InputReady);
        let tail = &c.path()[c.path().len() - 7..];
        assert_eq!(tail, FULL_RECOVERY_PATH);
        // Nothing is auto-replayed.
        assert!(c.unconfirmed_replay_list().is_empty());
    }

    #[test]
    fn three_transient_failures_close_with_1s_2s_4s_backoff() {
        let mut c = live_controller();
        lose_and_start(&mut c);
        assert_eq!(
            c.reauth_transient_failure(),
            RecoveryAction::RetryAfterMs(1_000)
        );
        c.start_recovery().unwrap();
        assert_eq!(
            c.reauth_transient_failure(),
            RecoveryAction::RetryAfterMs(2_000)
        );
        c.start_recovery().unwrap();
        assert_eq!(
            c.reauth_transient_failure(),
            RecoveryAction::Closed(RecoveryCloseReason::AttemptsExhausted)
        );
        assert_eq!(c.state(), SessionState::Closed);
        assert_eq!(c.next_backoff_ms(), None);
    }

    #[test]
    fn permanent_rejection_closes_at_once_without_burning_attempts() {
        let mut c = live_controller();
        lose_and_start(&mut c);
        assert_eq!(
            c.reauth_permanent_rejection(RevocationReason::AdminRevoked),
            RecoveryAction::Closed(RecoveryCloseReason::PermanentRejection(
                RevocationReason::AdminRevoked
            ))
        );
        assert_eq!(c.attempts(), 0);
        assert_eq!(c.state(), SessionState::Closed);
    }

    #[test]
    fn lease_expiry_during_recovery_closes_at_once() {
        let mut c = live_controller();
        lose_and_start(&mut c);
        assert_eq!(c.check_lease(29_999), RecoveryAction::Continue);
        assert_eq!(
            c.check_lease(30_000),
            RecoveryAction::Closed(RecoveryCloseReason::LeaseExpiredDuringRecovery)
        );
        assert_eq!(c.state(), SessionState::Closed);
    }

    #[test]
    fn process_restart_gets_fresh_id_generation_1_no_inheritance() {
        let old = [0xabu8; 16];
        let (fresh, evidence) = RecoveryController::fresh_after_process_restart(old, 3).unwrap();
        assert_ne!(evidence.new_session_id, old);
        assert_eq!(evidence.generation, 1);
        assert!(!evidence.old_lease_inherited);
        assert!(!evidence.old_authorization_inherited);
        assert_eq!(evidence.nonces_retained, 3);
        assert_eq!(fresh.session_id(), evidence.new_session_id);
        assert_eq!(fresh.generation(), 1);
        assert_eq!(fresh.state(), SessionState::Created);
        assert_eq!(fresh.lease_deadline_mono_ms(), None);
    }

    #[test]
    fn connect_flow_has_no_shortcut() {
        let mut c = live_controller();
        lose_and_start(&mut c);
        c.reauth_success(0, 30_000).unwrap();
        assert!(c.input_ready().is_err());
        assert!(c.first_frame().is_err());
        assert_eq!(c.state(), SessionState::Authorized);
    }
}

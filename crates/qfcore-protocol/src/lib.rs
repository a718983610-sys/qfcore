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
//! - Recovery uses a NEW generation + NEW handshake back through the connect
//!   flow: `Recovering --ReauthenticationSucceeded--> Authorized`
//!   (generation + 1, fresh lease, `last_seq` reset to 0, nonce window
//!   cleared), then `Connecting -> TransportReady -> FirstFrame -> InputReady`.
//!   `ReauthenticationFailed` returns to `TransportLost`; `RecoveryAborted`
//!   (from `TransportLost` / `Recovering`) -> `Closed`.
//! - New fields: `generation: u64` (starts at 1, +1 per successful
//!   re-authentication; old-generation input is rejected), `lease_deadline:
//!   Option<u64>` (monotonic-clock ms; `None` before a lease is issued),
//!   `last_seq: u64` (only `seq > last_seq` accepted), `seen_nonces:
//!   Vec<(nonce, seen_at_ms)>` (replay window, kept >= 5 minutes),
//!   `now_ms: u64` (logical monotonic clock, advanced by `advance_clock`;
//!   real clock wiring is Sprint 02). `Session` is therefore `Clone`, no
//!   longer `Copy`.
//! - Fail-closed lease rule: before any `apply()` / input, if a lease exists
//!   and `now_ms >= lease_deadline`, the session is forced to `Closed`;
//!   `LeaseExpired` / `ClosedByUser` / `AuthorizationRevoked` still return
//!   `Ok(Closed)`, every other event returns `Err(InvalidTransition)`.
//! - Input (`accept_input`) checks in order: state is `InputReady`, lease
//!   not expired, generation matches, nonce unseen in this generation,
//!   `seq > last_seq`. A rejected input has no side effects. Unconfirmed
//!   inputs are NEVER replayed after a drop: they are discarded on entering
//!   `TransportLost` and only counted in `dropped_unconfirmed_total`.
//! - Initial design values: lease max 30 s (`LEASE_MAX_MS`), renewal rhythm
//!   every 10 s (`LEASE_RENEW_INTERVAL_MS`, caller rhythm; the model only
//!   offers `AuthorizationRenewed`), online revocation target P99 <= 10 s
//!   (`REVOCATION_P99_MS`, a design target, not a measured network metric),
//!   nonce retention at least 5 minutes (`NONCE_RETENTION_MS`).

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
    ReauthenticationFailed,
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

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct InvalidTransition {
    pub state: SessionState,
    pub event: SessionEvent,
}

/// Why an input submission was rejected. A rejected input has no side
/// effects: it does not update `last_seq`, record a nonce, or queue input.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum InputRejection {
    /// Session is not in `InputReady` (covers post-loss and closed input).
    NotInputReady,
    /// Lease expired; the session was forced to `Closed`.
    LeaseExpired,
    /// Input carries an old session generation (stale credentials).
    GenerationMismatch,
    /// Nonce was already seen in this generation.
    NonceReplay,
    /// `seq <= last_seq`.
    StaleSequence,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Session {
    state: SessionState,
    generation: u64,
    now_ms: u64,
    lease_deadline: Option<u64>,
    last_seq: u64,
    seen_nonces: Vec<(u64, u64)>,
    logical_keys_held: bool,
    pending_unconfirmed: u32,
    dropped_unconfirmed_total: u64,
    replay_detections: u64,
    sequence_violations: u64,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        Self {
            state: SessionState::Created,
            generation: 1,
            now_ms: 0,
            lease_deadline: None,
            last_seq: 0,
            seen_nonces: Vec::new(),
            logical_keys_held: false,
            pending_unconfirmed: 0,
            dropped_unconfirmed_total: 0,
            replay_detections: 0,
            sequence_violations: 0,
        }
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

    pub const fn last_seq(&self) -> u64 {
        self.last_seq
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

    pub fn seen_nonce_count(&self) -> usize {
        self.seen_nonces.len()
    }

    /// Advance the logical monotonic clock (ms). A network drop cannot
    /// pause this clock; real-clock wiring is Sprint 02 work.
    pub fn advance_clock(&mut self, ms: u64) {
        self.now_ms = self.now_ms.saturating_add(ms);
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
    }

    fn enter_transport_lost(&mut self) {
        self.state = SessionState::TransportLost;
        self.logical_keys_held = false;
        self.dropped_unconfirmed_total += self.pending_unconfirmed as u64;
        self.pending_unconfirmed = 0;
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
            (Recovering, ReauthenticationFailed) => TransportLost,
            (Recovering, ReauthenticationSucceeded) => Authorized,
            (TransportLost, RecoveryAborted) | (Recovering, RecoveryAborted) => Closed,
            // Renewal keeps the state, extends the lease (expiry already
            // checked above, so an expired session can never be renewed).
            (Authorized, AuthorizationRenewed)
            | (Connecting, AuthorizationRenewed)
            | (TransportReady, AuthorizationRenewed)
            | (FirstFrame, AuthorizationRenewed)
            | (InputReady, AuthorizationRenewed) => self.state,
            // Lease timer fired.
            (Created, LeaseExpired)
            | (Authorized, LeaseExpired)
            | (Connecting, LeaseExpired)
            | (TransportReady, LeaseExpired)
            | (FirstFrame, LeaseExpired)
            | (InputReady, LeaseExpired)
            | (TransportLost, LeaseExpired)
            | (Recovering, LeaseExpired) => Closed,
            // Detection records: state unchanged, counters increment.
            (_, NonceReplayDetected) if self.state != Closed => {
                self.replay_detections += 1;
                self.state
            }
            (_, SequenceViolation) if self.state != Closed => {
                self.sequence_violations += 1;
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
            ReauthenticationSucceeded => {
                self.generation += 1;
                self.lease_deadline = Some(self.now_ms + LEASE_MAX_MS);
                self.last_seq = 0;
                self.seen_nonces.clear();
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

    /// Submit one control input, guarded by state, lease, generation, nonce
    /// and sequence — in that order. See the contract §6.
    pub fn accept_input(
        &mut self,
        generation: u64,
        nonce: u64,
        seq: u64,
    ) -> Result<(), InputRejection> {
        if self.state != SessionState::InputReady {
            return Err(InputRejection::NotInputReady);
        }
        if let Some(deadline) = self.lease_deadline {
            if self.now_ms >= deadline {
                self.enter_closed();
                return Err(InputRejection::LeaseExpired);
            }
        }
        if generation != self.generation {
            return Err(InputRejection::GenerationMismatch);
        }
        self.prune_nonces();
        if self.seen_nonces.iter().any(|&(n, _)| n == nonce) {
            self.replay_detections += 1;
            return Err(InputRejection::NonceReplay);
        }
        if seq <= self.last_seq {
            self.sequence_violations += 1;
            return Err(InputRejection::StaleSequence);
        }
        self.seen_nonces.push((nonce, self.now_ms));
        self.last_seq = seq;
        Ok(())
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

    fn reach_input_ready() -> Session {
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
            session.accept_input(session.generation(), 1, 1),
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
        assert!(session.accept_input(generation, 100, 1).is_ok());
        assert_eq!(session.last_seq(), 1);
        assert_eq!(
            session.accept_input(generation, 100, 2),
            Err(InputRejection::NonceReplay)
        );
        assert_eq!(session.last_seq(), 1);
        assert_eq!(session.replay_detections(), 1);
    }

    // --- 3. 旧序号：seq 小于等于 last_seq 拒绝 ---

    #[test]
    fn old_sequence_is_rejected() {
        let mut session = reach_input_ready();
        let generation = session.generation();
        session.accept_input(generation, 1, 1).unwrap();
        assert_eq!(
            session.accept_input(generation, 2, 1),
            Err(InputRejection::StaleSequence)
        );
        assert_eq!(
            session.accept_input(generation, 3, 0),
            Err(InputRejection::StaleSequence)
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
            session.accept_input(generation, 1, 1),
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
            session.accept_input(session.generation(), 1, 1),
            Err(InputRejection::NotInputReady)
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
            session.accept_input(old_generation, 500, 1),
            Err(InputRejection::GenerationMismatch)
        );
        assert!(session.accept_input(new_generation, 500, 1).is_ok());
        assert_eq!(session.last_seq(), 1);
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
        for event in [
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            session.apply(event).unwrap();
        }
        assert_eq!(session.state(), SessionState::InputReady);
        assert!(session.accept_input(session.generation(), 7, 1).is_ok());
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

    // --- B4 负向探针（QFCORE-ADR-008 §五）：故意失败，验证 GitHub Actions 能发现测试失败；只改测试，不改业务实现 ---
    #[test]
    fn b4_ci_negative_probe_github() {
        assert_eq!(1, 2, "CI negative probe");
    }
}

//! Privacy lock six-state model (moved here from the agent crate in
//! the kernel integration round: the protocol crate is the single
//! definition site, the agent only supplies a [`ScreenPowerBackend`]).
//!
//! Six states: `Unlocked`, `Locking`, `Locked`, `Unlocking`,
//! `Reconciling`, `Faulted`.
//!
//! Rules (G3 design §6 boundary):
//! * the lock is driven only inside an authorized session; without a
//!   session it cannot be remotely operated;
//! * lock failure is fail-closed — the agent reports `Faulted` and
//!   the session must not continue claiming privacy it does not have;
//! * session end always restores the physical screen;
//! * `reconcile` compares the desired state with the physical screen
//!   report and drives it back, or faults.
//!
//! Physical screen power goes through [`ScreenPowerBackend`]: the
//! agent crate provides the mock (tests) and the Windows backend
//! (`#[cfg(windows)]`, unverified).

use std::fmt;

/// Privacy-lock failure. Carries a log-safe detail string only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyError(pub String);

impl PrivacyError {
    pub fn new(detail: impl Into<String>) -> Self {
        Self(detail.into())
    }
    pub const fn code(&self) -> &'static str {
        "PRIVACY_LOCK"
    }
}

impl fmt::Display for PrivacyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PRIVACY_LOCK: {}", self.0)
    }
}

impl std::error::Error for PrivacyError {}

pub type Result<T> = std::result::Result<T, PrivacyError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyState {
    Unlocked,
    Locking,
    Locked,
    Unlocking,
    Reconciling,
    Faulted,
}

impl PrivacyState {
    pub const fn as_str(self) -> &'static str {
        match self {
            PrivacyState::Unlocked => "UNLOCKED",
            PrivacyState::Locking => "LOCKING",
            PrivacyState::Locked => "LOCKED",
            PrivacyState::Unlocking => "UNLOCKING",
            PrivacyState::Reconciling => "RECONCILING",
            PrivacyState::Faulted => "FAULTED",
        }
    }
}

/// Physical display power control.
pub trait ScreenPowerBackend {
    /// Turn the physical panel off (remote capture keeps working).
    fn screen_off(&mut self) -> Result<()>;
    /// Turn the physical panel back on.
    fn screen_on(&mut self) -> Result<()>;
    /// Reported physical state, for reconciliation.
    fn is_screen_on(&mut self) -> Result<bool>;
}

/// Privacy lock state machine bound to the session lifecycle.
#[derive(Debug)]
pub struct PrivacyLock<S: ScreenPowerBackend> {
    screen: S,
    state: PrivacyState,
    /// Desired end state: true = panel off (locked).
    desired_locked: bool,
    session_active: bool,
}

impl<S: ScreenPowerBackend> PrivacyLock<S> {
    pub fn new(screen: S) -> Self {
        Self {
            screen,
            state: PrivacyState::Unlocked,
            desired_locked: false,
            session_active: false,
        }
    }

    pub const fn state(&self) -> PrivacyState {
        self.state
    }

    pub const fn desired_locked(&self) -> bool {
        self.desired_locked
    }

    pub const fn session_active(&self) -> bool {
        self.session_active
    }

    pub fn screen(&self) -> &S {
        &self.screen
    }

    pub fn screen_mut(&mut self) -> &mut S {
        &mut self.screen
    }

    /// True only when privacy is actually in effect. `Faulted` and
    /// transitional states are not "locked" for safety decisions.
    pub const fn is_locked(&self) -> bool {
        matches!(self.state, PrivacyState::Locked)
    }

    /// Session started (authorized). If the session requires the
    /// privacy lock, engage it before input is accepted. Engage
    /// failure rolls the session flag back (A-04): the machine is
    /// not left `session_active` in `Faulted`, so the next attempt
    /// can retry. The error is still returned — fail closed, the
    /// session must not proceed claiming a lock it does not have.
    pub fn on_session_start(&mut self, lock_required: bool) -> Result<PrivacyState> {
        if self.session_active {
            return Err(PrivacyError::new("session already active"));
        }
        // A previous engage that faulted with no session left must
        // not brick the next start. Try to restore the panel; if
        // that still fails, refuse this start and stay retryable.
        if self.state == PrivacyState::Faulted {
            self.desired_locked = false;
            match self.screen.screen_on() {
                Ok(()) => self.state = PrivacyState::Unlocked,
                Err(e) => return Err(e),
            }
        }
        self.session_active = true;
        if lock_required {
            match self.lock() {
                Ok(state) => Ok(state),
                Err(e) => {
                    self.rollback_failed_engage();
                    Err(e)
                }
            }
        } else {
            Ok(self.state)
        }
    }

    /// Engage failed after `session_active` was set. Drop the
    /// session, and return to `Unlocked` when the panel is on (or
    /// can be turned back on). A panel that stays off is `Faulted`
    /// with no session, which the next start may retry.
    fn rollback_failed_engage(&mut self) {
        self.session_active = false;
        self.desired_locked = false;
        match self.screen.is_screen_on() {
            Ok(true) => self.state = PrivacyState::Unlocked,
            Ok(false) => match self.screen.screen_on() {
                Ok(()) => self.state = PrivacyState::Unlocked,
                Err(_) => self.state = PrivacyState::Faulted,
            },
            Err(_) => self.state = PrivacyState::Faulted,
        }
    }

    /// Session ended (any reason): always restore the physical
    /// screen. A restore failure faults but still ends the session.
    pub fn on_session_end(&mut self) -> Result<PrivacyState> {
        self.session_active = false;
        self.desired_locked = false;
        if matches!(
            self.state,
            PrivacyState::Locked | PrivacyState::Locking | PrivacyState::Reconciling
        ) {
            self.state = PrivacyState::Unlocking;
            match self.screen.screen_on() {
                Ok(()) => self.state = PrivacyState::Unlocked,
                Err(e) => {
                    self.state = PrivacyState::Faulted;
                    return Err(e);
                }
            }
        }
        Ok(self.state)
    }

    /// Engage the lock. Only inside an active session.
    pub fn lock(&mut self) -> Result<PrivacyState> {
        if !self.session_active {
            return Err(PrivacyError::new(
                "lock may only be operated inside an authorized session",
            ));
        }
        match self.state {
            PrivacyState::Locked => Ok(self.state),
            PrivacyState::Unlocked | PrivacyState::Unlocking => {
                self.desired_locked = true;
                self.state = PrivacyState::Locking;
                match self.screen.screen_off() {
                    Ok(()) => {
                        self.state = PrivacyState::Locked;
                        Ok(self.state)
                    }
                    Err(e) => {
                        self.state = PrivacyState::Faulted;
                        Err(e)
                    }
                }
            }
            other => Err(PrivacyError::new(format!(
                "cannot lock from {}",
                other.as_str()
            ))),
        }
    }

    /// Release the lock. Only inside an active session (session end
    /// uses [`PrivacyLock::on_session_end`], which always restores).
    pub fn unlock(&mut self) -> Result<PrivacyState> {
        if !self.session_active {
            return Err(PrivacyError::new(
                "lock may only be operated inside an authorized session",
            ));
        }
        match self.state {
            PrivacyState::Unlocked => Ok(self.state),
            PrivacyState::Locked | PrivacyState::Locking => {
                self.desired_locked = false;
                self.state = PrivacyState::Unlocking;
                match self.screen.screen_on() {
                    Ok(()) => {
                        self.state = PrivacyState::Unlocked;
                        Ok(self.state)
                    }
                    Err(e) => {
                        self.state = PrivacyState::Faulted;
                        Err(e)
                    }
                }
            }
            other => Err(PrivacyError::new(format!(
                "cannot unlock from {}",
                other.as_str()
            ))),
        }
    }

    /// True when the reported panel does not match the desired lock
    /// (A-05). Does not change state. A read failure is fail-closed.
    pub fn physical_drift(&mut self) -> Result<bool> {
        let on = self.screen.is_screen_on()?;
        Ok((!on) != self.desired_locked)
    }

    /// The session requires the lock. Desired state becomes locked,
    /// then reconcile drives a drifted (lit) panel back off. Recovery
    /// calls this instead of a plain reconcile that might leave the
    /// panel on (A-05).
    pub fn enforce_required_lock(&mut self) -> Result<PrivacyState> {
        if !self.session_active {
            return Err(PrivacyError::new(
                "lock may only be operated inside an authorized session",
            ));
        }
        self.desired_locked = true;
        self.reconcile()
    }

    /// Reconcile desired vs reported physical state (the old bridge's
    /// known failure was exactly this drift). Returns the resulting
    /// state; unrecoverable drift faults (fail-closed).
    pub fn reconcile(&mut self) -> Result<PrivacyState> {
        if matches!(self.state, PrivacyState::Faulted) {
            // One recovery attempt: drive to desired and re-check.
            return self.drive_to_desired();
        }
        let on = match self.screen.is_screen_on() {
            Ok(on) => on,
            Err(e) => {
                self.state = PrivacyState::Faulted;
                return Err(e);
            }
        };
        let physically_locked = !on;
        if physically_locked == self.desired_locked {
            self.state = if self.desired_locked {
                PrivacyState::Locked
            } else {
                PrivacyState::Unlocked
            };
            return Ok(self.state);
        }
        self.state = PrivacyState::Reconciling;
        self.drive_to_desired()
    }

    fn drive_to_desired(&mut self) -> Result<PrivacyState> {
        let result = if self.desired_locked {
            self.screen.screen_off()
        } else {
            self.screen.screen_on()
        };
        if let Err(e) = result {
            self.state = PrivacyState::Faulted;
            return Err(e);
        }
        match self.screen.is_screen_on() {
            Ok(on) if !on == self.desired_locked => {
                self.state = if self.desired_locked {
                    PrivacyState::Locked
                } else {
                    PrivacyState::Unlocked
                };
                Ok(self.state)
            }
            Ok(_) => {
                self.state = PrivacyState::Faulted;
                Err(PrivacyError::new(
                    "screen state still mismatched after reconcile",
                ))
            }
            Err(e) => {
                self.state = PrivacyState::Faulted;
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Mock {
        on: bool,
        fail_next: bool,
        /// After a successful off, the next off fails but leaves the
        /// panel off (partial engage).
        fail_off_after_apply: bool,
    }

    impl Mock {
        fn lit() -> Self {
            Self {
                on: true,
                ..Self::default()
            }
        }
        fn gate(&mut self) -> Result<()> {
            if self.fail_next {
                self.fail_next = false;
                return Err(PrivacyError::new("mock screen power failure"));
            }
            Ok(())
        }
    }

    impl ScreenPowerBackend for Mock {
        fn screen_off(&mut self) -> Result<()> {
            self.gate()?;
            self.on = false;
            if self.fail_off_after_apply {
                self.fail_off_after_apply = false;
                return Err(PrivacyError::new("off applied then failed"));
            }
            Ok(())
        }
        fn screen_on(&mut self) -> Result<()> {
            self.gate()?;
            self.on = true;
            Ok(())
        }
        fn is_screen_on(&mut self) -> Result<bool> {
            self.gate()?;
            Ok(self.on)
        }
    }

    #[test]
    fn engage_failure_rolls_back_and_retries() {
        let mut lock = PrivacyLock::new(Mock::lit());
        lock.screen_mut().fail_next = true;
        let err = lock.on_session_start(true).unwrap_err();
        assert!(err.0.contains("mock"));
        assert!(!lock.session_active());
        assert_eq!(lock.state(), PrivacyState::Unlocked);
        assert!(lock.screen().on);
        // Second attempt, backend healthy: locks.
        assert_eq!(lock.on_session_start(true).unwrap(), PrivacyState::Locked);
        assert!(!lock.screen().on);
        assert!(lock.session_active());
    }

    #[test]
    fn engage_that_turns_the_panel_off_then_fails_restores_it() {
        let mut lock = PrivacyLock::new(Mock::lit());
        lock.screen_mut().fail_off_after_apply = true;
        assert!(lock.on_session_start(true).is_err());
        assert!(!lock.session_active());
        assert!(lock.screen().on, "rollback turns the panel back on");
        assert_eq!(lock.state(), PrivacyState::Unlocked);
        assert_eq!(lock.on_session_start(true).unwrap(), PrivacyState::Locked);
    }

    #[test]
    fn drift_is_visible_and_required_lock_heals_it() {
        let mut lock = PrivacyLock::new(Mock::lit());
        lock.on_session_start(true).unwrap();
        assert!(!lock.physical_drift().unwrap());
        // Local wake turns the panel on under a required lock.
        lock.screen_mut().on = true;
        assert!(lock.physical_drift().unwrap());
        assert_eq!(lock.enforce_required_lock().unwrap(), PrivacyState::Locked);
        assert!(!lock.screen().on);
        assert!(!lock.physical_drift().unwrap());
    }
}

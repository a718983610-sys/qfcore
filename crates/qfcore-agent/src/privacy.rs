//! Privacy lock wiring.
//!
//! NOTE (baseline discrepancy, registered): the task brief references
//! a six-state privacy-lock model in the protocol crate, but at
//! baseline `dc188e9` no such model exists there (searched:
//! `privacy` / `LockState` — only docs mention the old lock bridge).
//! The six-state machine therefore lives here, in the agent, and
//! should move to / merge with the protocol model when that lands.
//! TODO(agent-privacy): reconcile state names with the protocol-side
//! model once it exists; do not let two definitions drift.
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
//! Physical screen power goes through [`ScreenPowerBackend`]:
//! [`MockScreenPower`] for tests, `WindowsScreenPower`
//! (`src/windows.rs`, `#[cfg(windows)]`, unverified).

use crate::error::{AgentError, AgentResult};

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
    fn screen_off(&mut self) -> AgentResult<()>;
    /// Turn the physical panel back on.
    fn screen_on(&mut self) -> AgentResult<()>;
    /// Reported physical state, for reconciliation.
    fn is_screen_on(&mut self) -> AgentResult<bool>;
}

#[derive(Debug, Clone)]
pub struct MockScreenPower {
    pub on: bool,
    pub off_calls: u64,
    pub on_calls: u64,
    /// Test hook: next operation fails.
    pub fail_next: bool,
}

impl Default for MockScreenPower {
    fn default() -> Self {
        Self {
            on: true,
            off_calls: 0,
            on_calls: 0,
            fail_next: false,
        }
    }
}

impl MockScreenPower {
    fn gate(&mut self) -> AgentResult<()> {
        if self.fail_next {
            self.fail_next = false;
            return Err(AgentError::Privacy("mock screen power failure".into()));
        }
        Ok(())
    }
}

impl ScreenPowerBackend for MockScreenPower {
    fn screen_off(&mut self) -> AgentResult<()> {
        self.gate()?;
        self.on = false;
        self.off_calls += 1;
        Ok(())
    }

    fn screen_on(&mut self) -> AgentResult<()> {
        self.gate()?;
        self.on = true;
        self.on_calls += 1;
        Ok(())
    }

    fn is_screen_on(&mut self) -> AgentResult<bool> {
        self.gate()?;
        Ok(self.on)
    }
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
    /// privacy lock, engage it before input is accepted; failure
    /// faults the lock and errors (fail-closed).
    pub fn on_session_start(&mut self, lock_required: bool) -> AgentResult<PrivacyState> {
        if self.session_active {
            return Err(AgentError::Privacy("session already active".into()));
        }
        self.session_active = true;
        if lock_required {
            self.lock()
        } else {
            Ok(self.state)
        }
    }

    /// Session ended (any reason): always restore the physical
    /// screen. A restore failure faults but still ends the session.
    pub fn on_session_end(&mut self) -> AgentResult<PrivacyState> {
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
    pub fn lock(&mut self) -> AgentResult<PrivacyState> {
        if !self.session_active {
            return Err(AgentError::Privacy(
                "lock may only be operated inside an authorized session".into(),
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
            other => Err(AgentError::Privacy(format!(
                "cannot lock from {}",
                other.as_str()
            ))),
        }
    }

    /// Release the lock. Only inside an active session (session end
    /// uses [`PrivacyLock::on_session_end`], which always restores).
    pub fn unlock(&mut self) -> AgentResult<PrivacyState> {
        if !self.session_active {
            return Err(AgentError::Privacy(
                "lock may only be operated inside an authorized session".into(),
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
            other => Err(AgentError::Privacy(format!(
                "cannot unlock from {}",
                other.as_str()
            ))),
        }
    }

    /// Reconcile desired vs reported physical state (the old bridge's
    /// known failure was exactly this drift). Returns the resulting
    /// state; unrecoverable drift faults (fail-closed).
    pub fn reconcile(&mut self) -> AgentResult<PrivacyState> {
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

    fn drive_to_desired(&mut self) -> AgentResult<PrivacyState> {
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
                Err(AgentError::Privacy(
                    "screen state still mismatched after reconcile".into(),
                ))
            }
            Err(e) => {
                self.state = PrivacyState::Faulted;
                Err(e)
            }
        }
    }
}

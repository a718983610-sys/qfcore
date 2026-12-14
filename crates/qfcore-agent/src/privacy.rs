//! Privacy lock wiring: the six-state model lives in
//! `qfcore_protocol::privacy` (single definition site); this module
//! re-exports it and provides the mock screen-power backend for
//! tests. The Windows backend is in `src/windows.rs`
//! (`#[cfg(windows)]`, unverified).

pub use qfcore_protocol::privacy::{PrivacyError, PrivacyLock, PrivacyState, ScreenPowerBackend};

use crate::error::{AgentError, AgentResult};

/// AgentError conversion helper: protocol privacy errors surface as
/// `AgentError::Privacy` at the agent boundary.
pub fn map_privacy<T>(result: qfcore_protocol::privacy::Result<T>) -> AgentResult<T> {
    result.map_err(|e| AgentError::Privacy(e.0))
}

#[derive(Debug, Clone)]
pub struct MockScreenPower {
    pub on: bool,
    pub off_calls: u64,
    pub on_calls: u64,
    /// Test hook: next operation fails.
    pub fail_next: bool,
    /// Test hook: next N operations fail (engage + rollback
    /// failure paths, A-04).
    pub failures_remaining: u32,
}

impl Default for MockScreenPower {
    fn default() -> Self {
        Self {
            on: true,
            off_calls: 0,
            on_calls: 0,
            fail_next: false,
            failures_remaining: 0,
        }
    }
}

impl MockScreenPower {
    fn gate(&mut self) -> Result<(), PrivacyError> {
        if self.fail_next {
            self.fail_next = false;
            return Err(PrivacyError::new("mock screen power failure"));
        }
        if self.failures_remaining > 0 {
            self.failures_remaining -= 1;
            return Err(PrivacyError::new("mock screen power failure"));
        }
        Ok(())
    }
}

impl ScreenPowerBackend for MockScreenPower {
    fn screen_off(&mut self) -> Result<(), PrivacyError> {
        self.gate()?;
        self.on = false;
        self.off_calls += 1;
        Ok(())
    }

    fn screen_on(&mut self) -> Result<(), PrivacyError> {
        self.gate()?;
        self.on = true;
        self.on_calls += 1;
        Ok(())
    }

    fn is_screen_on(&mut self) -> Result<bool, PrivacyError> {
        self.gate()?;
        Ok(self.on)
    }
}

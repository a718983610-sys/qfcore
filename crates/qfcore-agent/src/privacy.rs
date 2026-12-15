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

/// Linux backlight directory (`brightness` + `max_brightness`).
/// Writing `0` is the panel-off contract. This is not a Windows
/// monitor-power FFI path, and tests must point it at a fake
/// directory rather than `/sys/class/backlight`.
#[derive(Debug)]
pub struct SysfsPanel {
    dir: std::path::PathBuf,
    saved: Option<u64>,
}

impl SysfsPanel {
    pub fn open(dir: impl Into<std::path::PathBuf>) -> Result<Self, PrivacyError> {
        let dir = dir.into();
        let _ = read_brightness(&dir.join("brightness"))?;
        let _ = read_brightness(&dir.join("max_brightness"))?;
        Ok(Self { dir, saved: None })
    }
}

fn read_brightness(path: &std::path::Path) -> Result<u64, PrivacyError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| PrivacyError::new(format!("read {}: {e}", path.display())))?;
    text.trim()
        .parse::<u64>()
        .map_err(|_| PrivacyError::new(format!("{} is not an integer", path.display())))
}

fn write_brightness(path: &std::path::Path, value: u64) -> Result<(), PrivacyError> {
    std::fs::write(path, format!("{value}\n"))
        .map_err(|e| PrivacyError::new(format!("write {}: {e}", path.display())))
}

impl ScreenPowerBackend for SysfsPanel {
    fn screen_off(&mut self) -> Result<(), PrivacyError> {
        let path = self.dir.join("brightness");
        let current = read_brightness(&path)?;
        if self.saved.is_none() {
            self.saved = Some(current);
        }
        write_brightness(&path, 0)?;
        Ok(())
    }

    fn screen_on(&mut self) -> Result<(), PrivacyError> {
        let max = read_brightness(&self.dir.join("max_brightness"))?;
        let restore = self.saved.unwrap_or(max).min(max);
        let restore = if restore == 0 { max.max(1) } else { restore };
        write_brightness(&self.dir.join("brightness"), restore)?;
        Ok(())
    }

    fn is_screen_on(&mut self) -> Result<bool, PrivacyError> {
        Ok(read_brightness(&self.dir.join("brightness"))? > 0)
    }
}

/// Backlight directories that exist on this host. Reading only.
/// An empty list means this machine has no panel to power off;
/// that is NOT_RUN, not a passed physical blank.
pub fn probe_backlight_dirs() -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/backlight") else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.join("brightness").is_file() && path.join("max_brightness").is_file() {
            found.push(path);
        }
    }
    found.sort();
    found
}

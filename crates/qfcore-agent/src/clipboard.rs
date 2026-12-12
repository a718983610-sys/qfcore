//! Clipboard backend (P1-06): trait + mock; the Windows
//! implementation lives in `windows.rs` (`#[cfg(windows)]`,
//! unverified). Text only — image/file-list formats are reserved
//! on the wire and refused explicitly by the runner, never
//! silently dropped. Size cap and capability gates are enforced
//! by the runner (`CLIPBOARD_TEXT_MAX_BYTES`, read/write
//! independent), not by backends; a backend only moves text
//! to/from the local clipboard and reports unavailability.

use std::sync::{Arc, Mutex};

use crate::error::{AgentError, AgentResult};

pub trait ClipboardBackend {
    /// Current clipboard text. Empty clipboard reads as `""`.
    fn read_text(&mut self) -> AgentResult<String>;
    /// Replace the clipboard contents with `text`.
    fn write_text(&mut self, text: &str) -> AgentResult<()>;
}

/// In-memory clipboard for Linux tests and `--mock` runs. Clone
/// shares the same contents, so a test can seed/inspect the
/// agent's clipboard while the runner task owns the agent.
#[derive(Clone, Default)]
pub struct MockClipboard {
    text: Arc<Mutex<String>>,
    /// Test hook: every operation fails as unavailable.
    fail: Arc<Mutex<bool>>,
}

impl MockClipboard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_text(text: impl Into<String>) -> Self {
        Self {
            text: Arc::new(Mutex::new(text.into())),
            fail: Arc::new(Mutex::new(false)),
        }
    }

    pub fn text(&self) -> String {
        self.text.lock().expect("clipboard lock").clone()
    }

    pub fn set_fail(&self, fail: bool) {
        *self.fail.lock().expect("clipboard lock") = fail;
    }

    fn check(&self) -> AgentResult<()> {
        if *self.fail.lock().expect("clipboard lock") {
            Err(AgentError::Clipboard("mock clipboard unavailable".into()))
        } else {
            Ok(())
        }
    }
}

impl ClipboardBackend for MockClipboard {
    fn read_text(&mut self) -> AgentResult<String> {
        self.check()?;
        Ok(self.text())
    }

    fn write_text(&mut self, text: &str) -> AgentResult<()> {
        self.check()?;
        *self.text.lock().expect("clipboard lock") = text.to_string();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_round_trip_and_shared_clone() {
        let mut clip = MockClipboard::with_text("seed");
        assert_eq!(clip.read_text().unwrap(), "seed");
        let observer = clip.clone();
        clip.write_text("written").unwrap();
        assert_eq!(observer.text(), "written");
        clip.set_fail(true);
        assert_eq!(
            clip.read_text().unwrap_err().reason(),
            "CLIPBOARD_UNAVAILABLE"
        );
        assert!(clip.write_text("x").is_err());
    }
}

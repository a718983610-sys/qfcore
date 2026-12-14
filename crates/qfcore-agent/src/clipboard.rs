//! Clipboard backend (P1-06, image/file-list cross-end): trait
//! and mock; the Windows implementation lives in `windows.rs`
//! (`#[cfg(windows)]`, unverified). Formats: UTF-8 text, PNG
//! image, file list (paths only — never file contents). Size
//! caps and capability gates are enforced by the agent core /
//! runner before a backend is touched, identically for every
//! format; a backend only moves content to/from the local
//! clipboard and reports unavailability. Reading a format the
//! clipboard does not currently hold is `CLIPBOARD_UNAVAILABLE`
//! (text keeps its legacy empty-string read).

use std::sync::{Arc, Mutex};

use crate::error::{AgentError, AgentResult};

pub trait ClipboardBackend {
    /// Current clipboard text. Empty clipboard reads as `""`.
    fn read_text(&mut self) -> AgentResult<String>;
    /// Replace the clipboard contents with `text`.
    fn write_text(&mut self, text: &str) -> AgentResult<()>;
    /// Current clipboard PNG image bytes.
    fn read_image(&mut self) -> AgentResult<Vec<u8>> {
        Err(AgentError::Clipboard("clipboard holds no image".into()))
    }
    /// Replace the clipboard contents with a PNG image.
    fn write_image(&mut self, _png: &[u8]) -> AgentResult<()> {
        Err(AgentError::Clipboard(
            "clipboard image write unsupported".into(),
        ))
    }
    /// Current clipboard file list (paths only).
    fn read_file_list(&mut self) -> AgentResult<Vec<String>> {
        Err(AgentError::Clipboard("clipboard holds no file list".into()))
    }
    /// Replace the clipboard contents with a file list.
    fn write_file_list(&mut self, _paths: &[String]) -> AgentResult<()> {
        Err(AgentError::Clipboard(
            "clipboard file-list write unsupported".into(),
        ))
    }
}

/// In-memory clipboard for Linux tests and `--mock` runs. Clone
/// shares the same contents, so a test can seed/inspect the
/// agent's clipboard while the runner task owns the agent.
#[derive(Clone, Default)]
pub struct MockClipboard {
    text: Arc<Mutex<String>>,
    image: Arc<Mutex<Option<Vec<u8>>>>,
    files: Arc<Mutex<Option<Vec<String>>>>,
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
            image: Arc::new(Mutex::new(None)),
            files: Arc::new(Mutex::new(None)),
            fail: Arc::new(Mutex::new(false)),
        }
    }

    pub fn image(&self) -> Option<Vec<u8>> {
        self.image.lock().expect("clipboard lock").clone()
    }

    pub fn files(&self) -> Option<Vec<String>> {
        self.files.lock().expect("clipboard lock").clone()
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
        *self.image.lock().expect("clipboard lock") = None;
        *self.files.lock().expect("clipboard lock") = None;
        Ok(())
    }

    fn read_image(&mut self) -> AgentResult<Vec<u8>> {
        self.check()?;
        self.image()
            .ok_or_else(|| AgentError::Clipboard("clipboard holds no image".into()))
    }

    fn write_image(&mut self, png: &[u8]) -> AgentResult<()> {
        self.check()?;
        *self.image.lock().expect("clipboard lock") = Some(png.to_vec());
        *self.files.lock().expect("clipboard lock") = None;
        Ok(())
    }

    fn read_file_list(&mut self) -> AgentResult<Vec<String>> {
        self.check()?;
        self.files()
            .ok_or_else(|| AgentError::Clipboard("clipboard holds no file list".into()))
    }

    fn write_file_list(&mut self, paths: &[String]) -> AgentResult<()> {
        self.check()?;
        *self.files.lock().expect("clipboard lock") = Some(paths.to_vec());
        *self.image.lock().expect("clipboard lock") = None;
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
        let png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1];
        clip.write_image(&png).unwrap();
        assert_eq!(observer.image().as_deref(), Some(png.as_slice()));
        assert_eq!(clip.read_image().unwrap(), png);
        clip.write_file_list(&["C:\\a.txt".into()]).unwrap();
        assert_eq!(clip.read_file_list().unwrap(), vec!["C:\\a.txt"]);
        assert!(clip.read_image().is_err(), "write replaces content");
        clip.set_fail(true);
        assert_eq!(
            clip.read_text().unwrap_err().reason(),
            "CLIPBOARD_UNAVAILABLE"
        );
        assert!(clip.write_text("x").is_err());
    }
}

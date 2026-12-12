//! Agent error type. No variant carries file contents, frame bytes or
//! key material; messages are log-safe.

use std::fmt;

use qfcore_protocol::file_transfer::FileTransferError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// Capture backend failure (display gone, duplication lost, ...).
    Capture(String),
    /// Encoder failure; the frame is dropped, `frame_seq` not advanced.
    Encode(String),
    /// Input injection failure or a rejected sequenced input.
    Input(String),
    /// File-service failure (path policy, I/O, unknown transfer).
    File(String),
    /// Privacy-lock failure; fail-closed: the session must not proceed
    /// in an unlocked-but-claimed-locked state.
    Privacy(String),
    /// Wire / transport failure.
    Transport(String),
    /// Operation attempted in the wrong agent/session state.
    State(String),
    /// Session cleanup partially failed; the per-item ledger is
    /// retained on the agent (`cleanup_report`) for retry.
    Cleanup(String),
}

impl AgentError {
    /// Stable machine-readable reason string.
    pub const fn reason(&self) -> &'static str {
        match self {
            AgentError::Capture(_) => "CAPTURE",
            AgentError::Encode(_) => "ENCODE",
            AgentError::Input(_) => "INPUT",
            AgentError::File(_) => "FILE",
            AgentError::Privacy(_) => "PRIVACY_LOCK",
            AgentError::Transport(_) => "TRANSPORT",
            AgentError::State(_) => "STATE",
            AgentError::Cleanup(_) => "CLEANUP",
        }
    }
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let detail = match self {
            AgentError::Capture(d)
            | AgentError::Encode(d)
            | AgentError::Input(d)
            | AgentError::File(d)
            | AgentError::Privacy(d)
            | AgentError::Transport(d)
            | AgentError::State(d)
            | AgentError::Cleanup(d) => d,
        };
        write!(f, "{}: {detail}", self.reason())
    }
}

impl std::error::Error for AgentError {}

impl From<FileTransferError> for AgentError {
    fn from(error: FileTransferError) -> Self {
        AgentError::File(error.to_string())
    }
}

impl From<qfcore_protocol::privacy::PrivacyError> for AgentError {
    fn from(error: qfcore_protocol::privacy::PrivacyError) -> Self {
        AgentError::Privacy(error.0)
    }
}

impl From<std::io::Error> for AgentError {
    fn from(error: std::io::Error) -> Self {
        AgentError::File(error.to_string())
    }
}

pub type AgentResult<T> = Result<T, AgentError>;

//! Agent error type. No variant carries file contents, frame bytes or
//! key material; messages are log-safe.
//!
//! Error-code registry (裁决 6.4, `docs/ERROR-CODE-MAPPING.md`):
//! every variant maps to PROTOCOL-v1 §8 semantics via
//! [`AgentError::protocol_code`]. File failures are split into
//! authorization / integrity / resource-state / I/O families and
//! input sequence violations are distinct from a closed input
//! channel — none collapse into a generic bucket.

use std::fmt;

use qfcore_protocol::file_transfer::FileTransferError;

/// File-service failure family (裁决 6.4: 授权/完整性/资源/IO 分开).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileFailure {
    /// Allow-list / path authorization denied.
    Policy(String),
    /// Hash / manifest integrity mismatch.
    Integrity(String),
    /// Resource or transfer-state failure (unknown transfer, wrong
    /// kind, chunk out of range, cancelled/finished).
    Resource(String),
    /// Local filesystem I/O failure.
    Io(String),
    /// Structurally illegal file request from the peer.
    Protocol(String),
}

impl FileFailure {
    pub const fn category(&self) -> &'static str {
        match self {
            FileFailure::Policy(_) => "authorization",
            FileFailure::Integrity(_) => "integrity",
            FileFailure::Resource(_) => "resource",
            FileFailure::Io(_) => "io",
            FileFailure::Protocol(_) => "protocol",
        }
    }

    pub const fn protocol_code(&self) -> &'static str {
        match self {
            FileFailure::Policy(_) => "POLICY_DENIED",
            FileFailure::Integrity(_) | FileFailure::Protocol(_) => "MALFORMED_FRAME",
            FileFailure::Resource(_) => "SESSION_EXPIRED",
            FileFailure::Io(_) => "ERROR_CODE_UNSPECIFIED",
        }
    }

    fn detail(&self) -> &str {
        match self {
            FileFailure::Policy(d)
            | FileFailure::Integrity(d)
            | FileFailure::Resource(d)
            | FileFailure::Io(d)
            | FileFailure::Protocol(d) => d,
        }
    }
}

impl From<FileTransferError> for FileFailure {
    fn from(error: FileTransferError) -> Self {
        let detail = error.to_string();
        match error.category() {
            "authorization" => FileFailure::Policy(detail),
            "integrity" => FileFailure::Integrity(detail),
            "io" => FileFailure::Io(detail),
            "state" => FileFailure::Resource(detail),
            _ => FileFailure::Protocol(detail),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// Capture backend failure (display gone, duplication lost, ...).
    Capture(String),
    /// Encoder failure; the frame is dropped, `frame_seq` not advanced.
    Encode(String),
    /// Input injection failure (backend refused a valid input).
    Input(String),
    /// Sequenced-input violation: wrong generation or sequence.
    InputSequence(String),
    /// Input arrived after the channel/session closed (terminal).
    InputClosed(String),
    /// File-service failure, family-split (see [`FileFailure`]).
    File(FileFailure),
    /// Clipboard backend unavailable / OS clipboard failure.
    /// Wire code `CLIPBOARD_UNAVAILABLE` (QFCT extension, see
    /// `docs/ERROR-CODE-MAPPING.md`); format and size refusals are
    /// decided by the runner before the backend is touched.
    Clipboard(String),
    /// Audio source unavailable / OS audio failure. Wire code
    /// `AUDIO_UNAVAILABLE` (QFCT extension, P1-07); format and
    /// capability refusals are decided before the source is
    /// touched.
    Audio(String),
    /// Privacy-lock failure; fail-closed: the session must not proceed
    /// in an unlocked-but-claimed-locked state.
    Privacy(String),
    /// Wire / transport failure (network family).
    Transport(String),
    /// Operation attempted in the wrong agent/session state; a
    /// Closed session is terminal (`SESSION_EXPIRED`).
    State(String),
    /// Continuous per-operation authorization denial (P0-04):
    /// expiry / revocation / stale generation / missing capability
    /// stay distinct (see `authz::AuthzDeny`).
    Unauthorized(crate::authz::AuthzDeny),
    /// Session cleanup partially failed; the per-item ledger is
    /// retained on the agent (`cleanup_report`) for retry.
    Cleanup(String),
    /// Feature has no native backend on this platform (P1-12).
    /// Wire code `PLATFORM_UNSUPPORTED` (QFCT extension); never a
    /// silent mock substitution.
    PlatformUnsupported(String),
}

impl AgentError {
    /// Stable machine-readable reason string.
    pub const fn reason(&self) -> &'static str {
        match self {
            AgentError::Capture(_) => "CAPTURE",
            AgentError::Encode(_) => "ENCODE",
            AgentError::Input(_) => "INPUT",
            AgentError::InputSequence(_) => "INPUT_SEQUENCE",
            AgentError::InputClosed(_) => "INPUT_CLOSED",
            AgentError::File(f) => match f {
                FileFailure::Policy(_) => "FILE_POLICY",
                FileFailure::Integrity(_) => "FILE_INTEGRITY",
                FileFailure::Resource(_) => "FILE_RESOURCE",
                FileFailure::Io(_) => "FILE_IO",
                FileFailure::Protocol(_) => "FILE_PROTOCOL",
            },
            AgentError::Privacy(_) => "PRIVACY_LOCK",
            AgentError::Clipboard(_) => "CLIPBOARD_UNAVAILABLE",
            AgentError::Audio(_) => "AUDIO_UNAVAILABLE",
            AgentError::Transport(_) => "TRANSPORT",
            AgentError::State(_) => "STATE",
            AgentError::Unauthorized(_) => "UNAUTHORIZED",
            AgentError::Cleanup(_) => "CLEANUP",
            AgentError::PlatformUnsupported(_) => "PLATFORM_UNSUPPORTED",
        }
    }

    /// PROTOCOL-v1 §8 semantics (裁决 6.4 registry in
    /// `docs/ERROR-CODE-MAPPING.md`). Capture/encode are local media
    /// failures with no wire meaning; they never masquerade as
    /// protocol or policy errors.
    pub const fn protocol_code(&self) -> &'static str {
        match self {
            AgentError::Capture(_) | AgentError::Encode(_) => "ERROR_CODE_UNSPECIFIED",
            AgentError::Input(_) => "INPUT_NOT_READY",
            AgentError::InputSequence(_) => "SEQUENCE_VIOLATION",
            AgentError::InputClosed(_) | AgentError::State(_) | AgentError::Cleanup(_) => {
                "SESSION_EXPIRED"
            }
            AgentError::File(f) => f.protocol_code(),
            AgentError::Clipboard(_) => "CLIPBOARD_UNAVAILABLE",
            AgentError::Audio(_) => "AUDIO_UNAVAILABLE",
            AgentError::Privacy(_) => "POLICY_DENIED",
            AgentError::Unauthorized(deny) => deny.protocol_code(),
            AgentError::Transport(_) => "TRANSPORT_LOST",
            AgentError::PlatformUnsupported(_) => "PLATFORM_UNSUPPORTED",
        }
    }
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let detail = match self {
            AgentError::Capture(d)
            | AgentError::Encode(d)
            | AgentError::Input(d)
            | AgentError::InputSequence(d)
            | AgentError::InputClosed(d)
            | AgentError::Privacy(d)
            | AgentError::Clipboard(d)
            | AgentError::Audio(d)
            | AgentError::Transport(d)
            | AgentError::State(d)
            | AgentError::Cleanup(d)
            | AgentError::PlatformUnsupported(d) => d,
            AgentError::Unauthorized(deny) => deny.reason(),
            AgentError::File(failure) => failure.detail(),
        };
        write!(f, "{}: {detail}", self.reason())
    }
}

impl std::error::Error for AgentError {}

impl From<FileTransferError> for AgentError {
    fn from(error: FileTransferError) -> Self {
        AgentError::File(FileFailure::from(error))
    }
}

impl From<qfcore_protocol::privacy::PrivacyError> for AgentError {
    fn from(error: qfcore_protocol::privacy::PrivacyError) -> Self {
        AgentError::Privacy(error.0)
    }
}

impl From<std::io::Error> for AgentError {
    fn from(error: std::io::Error) -> Self {
        AgentError::File(FileFailure::Io(error.to_string()))
    }
}

pub type AgentResult<T> = Result<T, AgentError>;

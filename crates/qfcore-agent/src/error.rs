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
    /// Transfer not yet complete: retryable once the missing
    /// chunks are sent (spider audit B-09/B-12 — previously
    /// collapsed into non-retryable SESSION_EXPIRED).
    Incomplete(String),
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
            FileFailure::Incomplete(_) => "incomplete",
            FileFailure::Io(_) => "io",
            FileFailure::Protocol(_) => "protocol",
        }
    }

    /// Wire code per family (B-10/B-12): integrity, state,
    /// incomplete and I/O are distinct registered families; the
    /// proto sentinel never goes on the wire and a file-state
    /// failure is not a session expiry.
    pub const fn protocol_code(&self) -> &'static str {
        match self {
            FileFailure::Policy(_) => "POLICY_DENIED",
            FileFailure::Integrity(_) => "FILE_INTEGRITY_ERROR",
            FileFailure::Protocol(_) => "MALFORMED_FRAME",
            FileFailure::Resource(_) => "FILE_TRANSFER_STATE",
            FileFailure::Incomplete(_) => "TRANSFER_INCOMPLETE",
            FileFailure::Io(_) => "FILE_IO_ERROR",
        }
    }

    fn detail(&self) -> &str {
        match self {
            FileFailure::Policy(d)
            | FileFailure::Integrity(d)
            | FileFailure::Resource(d)
            | FileFailure::Incomplete(d)
            | FileFailure::Io(d)
            | FileFailure::Protocol(d) => d,
        }
    }
}

impl From<FileTransferError> for FileFailure {
    fn from(error: FileTransferError) -> Self {
        // Match the variant, not the category string: incomplete
        // (retryable) must not merge with cancelled/finished
        // (terminal) inside the old "state" bucket (B-09/B-12).
        let detail = error.to_string();
        match error {
            FileTransferError::PathDenied(_) => FileFailure::Policy(detail),
            FileTransferError::HashMismatch { .. } | FileTransferError::FileHashMismatch { .. } => {
                FileFailure::Integrity(detail)
            }
            FileTransferError::Io(_) => FileFailure::Io(detail),
            FileTransferError::IncompleteTransfer { .. } => FileFailure::Incomplete(detail),
            FileTransferError::Cancelled | FileTransferError::AlreadyFinished => {
                FileFailure::Resource(detail)
            }
            FileTransferError::InvalidFileName(_)
            | FileTransferError::InvalidManifest(_)
            | FileTransferError::ChunkOutOfRange { .. }
            | FileTransferError::ChunkLengthMismatch { .. } => FileFailure::Protocol(detail),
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
    /// The backend may have changed the host desktop but did not
    /// confirm the complete operation. The input generation is fenced;
    /// this batch must never be auto-retried.
    InputUnconfirmed(String),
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
    /// Recovery permanently denied (spider audit B-08: this code
    /// was missing where it belongs — recovery refusal reported
    /// generic UNAUTHORIZED/SESSION_EXPIRED). Lease expiry during
    /// recovery keeps LEASE_EXPIRED per PROTOCOL-v1 §11.
    RecoveryDenied(crate::authz::AuthzDeny),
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
            AgentError::InputUnconfirmed(_) => "INPUT_UNCONFIRMED",
            AgentError::InputSequence(_) => "INPUT_SEQUENCE",
            AgentError::InputClosed(_) => "INPUT_CLOSED",
            AgentError::File(f) => match f {
                FileFailure::Policy(_) => "FILE_POLICY",
                FileFailure::Integrity(_) => "FILE_INTEGRITY",
                FileFailure::Resource(_) => "FILE_RESOURCE",
                FileFailure::Incomplete(_) => "FILE_INCOMPLETE",
                FileFailure::Io(_) => "FILE_IO",
                FileFailure::Protocol(_) => "FILE_PROTOCOL",
            },
            AgentError::Privacy(_) => "PRIVACY_LOCK",
            AgentError::Clipboard(_) => "CLIPBOARD_UNAVAILABLE",
            AgentError::Audio(_) => "AUDIO_UNAVAILABLE",
            AgentError::Transport(_) => "TRANSPORT",
            AgentError::State(_) => "STATE",
            AgentError::Unauthorized(_) => "UNAUTHORIZED",
            AgentError::RecoveryDenied(_) => "RECOVERY_DENIED",
            AgentError::Cleanup(_) => "CLEANUP",
            AgentError::PlatformUnsupported(_) => "PLATFORM_UNSUPPORTED",
        }
    }

    /// PROTOCOL-v1 §8 semantics (裁决 6.4 registry in
    /// `docs/ERROR-CODE-MAPPING.md`). Capture/encode are local media
    /// failures with no wire meaning; they never masquerade as
    /// protocol or policy errors.
    pub fn protocol_code(&self) -> &'static str {
        match self {
            // B-10/B-12: capture/encode are distinct registered
            // families; an explicit encoder code prefix (P1-03)
            // is the wire code, not buried in detail under the
            // proto sentinel.
            AgentError::Capture(_) => "CAPTURE_UNAVAILABLE",
            AgentError::Encode(detail) => {
                for code in [
                    "ENCODER_UNAVAILABLE",
                    "ENCODER_INIT_FAILED",
                    "ENCODE_FAILED",
                    "ENCODE_OUTPUT_INVALID",
                    "BITRATE_UNSUPPORTED",
                ] {
                    if detail.starts_with(code) {
                        return code;
                    }
                }
                "ENCODE_FAILED"
            }
            AgentError::Input(_) => "INPUT_NOT_READY",
            AgentError::InputUnconfirmed(_) => "INPUT_UNCONFIRMED",
            AgentError::InputSequence(_) => "SEQUENCE_VIOLATION",
            AgentError::InputClosed(_) | AgentError::State(_) => "SESSION_EXPIRED",
            AgentError::Cleanup(_) => "CLEANUP_FAILED",
            AgentError::File(f) => f.protocol_code(),
            // Explicit refusal codes decided before the backend
            // (format/size/malformed) keep their wire code; only
            // backend failures are CLIPBOARD_UNAVAILABLE.
            AgentError::Clipboard(detail) => {
                for code in [
                    "CLIPBOARD_FORMAT_UNSUPPORTED",
                    "FRAME_TOO_LARGE",
                    "MALFORMED_FRAME",
                ] {
                    if detail.starts_with(code) {
                        return code;
                    }
                }
                "CLIPBOARD_UNAVAILABLE"
            }
            AgentError::Audio(_) => "AUDIO_UNAVAILABLE",
            AgentError::Privacy(_) => "POLICY_DENIED",
            AgentError::Unauthorized(deny) => deny.protocol_code(),
            AgentError::RecoveryDenied(deny) => deny.recovery_protocol_code(),
            AgentError::Transport(_) => "TRANSPORT_LOST",
            AgentError::PlatformUnsupported(_) => "PLATFORM_UNSUPPORTED",
        }
    }
}

impl AgentError {
    /// Detail safe to put on the wire (spider audit B3-02): the
    /// human detail without the internal `reason` prefix that
    /// `Display` adds (`FILE_IO: ...`, `ENCODE: ...`) and without
    /// a leading wire-code prefix duplicated from the error
    /// frame's own code field (`ENCODER_UNAVAILABLE: ...`).
    /// Callers sending an ERROR/receipt/offer-response detail
    /// must use this, never `to_string()`.
    pub fn wire_detail(&self) -> &str {
        let detail = match self {
            AgentError::Capture(d)
            | AgentError::Encode(d)
            | AgentError::Input(d)
            | AgentError::InputUnconfirmed(d)
            | AgentError::InputSequence(d)
            | AgentError::InputClosed(d)
            | AgentError::Privacy(d)
            | AgentError::Clipboard(d)
            | AgentError::Audio(d)
            | AgentError::Transport(d)
            | AgentError::State(d)
            | AgentError::Cleanup(d)
            | AgentError::PlatformUnsupported(d) => d,
            AgentError::Unauthorized(deny) | AgentError::RecoveryDenied(deny) => deny.reason(),
            AgentError::File(failure) => failure.detail(),
        };
        let code = self.protocol_code();
        let stripped = match detail.strip_prefix(code) {
            Some("") => "",
            Some(rest) if rest.starts_with(": ") => &rest[2..],
            Some(rest) if rest.starts_with(' ') => &rest[1..],
            _ => detail,
        };
        if stripped.is_empty() {
            "request refused"
        } else {
            stripped
        }
    }
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let detail = match self {
            AgentError::Capture(d)
            | AgentError::Encode(d)
            | AgentError::Input(d)
            | AgentError::InputUnconfirmed(d)
            | AgentError::InputSequence(d)
            | AgentError::InputClosed(d)
            | AgentError::Privacy(d)
            | AgentError::Clipboard(d)
            | AgentError::Audio(d)
            | AgentError::Transport(d)
            | AgentError::State(d)
            | AgentError::Cleanup(d)
            | AgentError::PlatformUnsupported(d) => d,
            AgentError::Unauthorized(deny) | AgentError::RecoveryDenied(deny) => deny.reason(),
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

#[cfg(test)]
mod spider_b3_wire_detail_tests {
    use super::{AgentError, FileFailure};

    #[test]
    fn wire_detail_strips_internal_reason_prefix() {
        // B3-02: Display is `REASON: detail`; the wire detail
        // must not carry the internal reason.
        let err = AgentError::File(FileFailure::Io("disk full".into()));
        assert_eq!(err.to_string(), "FILE_IO: disk full");
        assert_eq!(err.wire_detail(), "disk full");
        let err = AgentError::Transport("connection reset".into());
        assert_eq!(err.wire_detail(), "connection reset");
        // A leading wire-code prefix duplicates the code field.
        let err = AgentError::Encode("ENCODER_UNAVAILABLE: ffmpeg missing".into());
        assert_eq!(err.protocol_code(), "ENCODER_UNAVAILABLE");
        assert_eq!(err.wire_detail(), "ffmpeg missing");
        let err = AgentError::Clipboard("CLIPBOARD_FORMAT_UNSUPPORTED".into());
        assert_eq!(err.wire_detail(), "request refused");
        // Human deny reasons pass through unchanged.
        let err = AgentError::Unauthorized(crate::authz::AuthzDeny::CapabilityMissing);
        assert_eq!(err.wire_detail(), "capability not granted");
    }
}

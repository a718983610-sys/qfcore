//! Frame length / structure validation (QFCORE-ADR-009 §三, G-05).
//!
//! Frozen error-code split (PROTOCOL-v1 §2.2):
//! - single frame total length exceeding 1 MiB, or a control-frame
//!   payload exceeding 64 KiB → `FRAME_TOO_LARGE`, reject immediately
//!   and close the session;
//! - zero length, illegal prefix, or declared length != actual bytes
//!   arrived → `MALFORMED_FRAME`, reject and close the session;
//! - a structurally valid frame the session is not authorized for →
//!   `POLICY_DENIED` (the session is NOT closed by a policy denial).
//!
//! `POLICY_DENIED` is no longer the generic frame-parse error code.
//! The receiver must check the length prefix *before* allocating a
//! payload buffer; these functions model exactly that check.

/// Single frame total length limit, header included (PROTOCOL-v1 §2.2).
pub const MAX_MESSAGE_BYTES: usize = 1_048_576;
/// Tighter payload limit for control / handshake / authorization frames.
pub const CONTROL_PAYLOAD_MAX_BYTES: usize = 65_536;

/// Why a frame was rejected.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum FrameError {
    /// Frame or control payload exceeds the length limit.
    FrameTooLarge,
    /// Zero length, illegal prefix, or declared != actual length.
    MalformedFrame,
    /// Structurally valid frame, but the action is not authorized.
    PolicyDenied,
    /// `frame_seq` is not exactly `last_frame_seq + 1` (first frame 0).
    SequenceViolation,
    /// Session is already `Closed`.
    SessionExpired,
    /// Lease expired at the moment the frame arrived.
    LeaseExpired,
}

impl FrameError {
    /// Wire error code (PROTOCOL-v1 §8) this rejection maps to.
    pub const fn error_code(self) -> &'static str {
        match self {
            FrameError::FrameTooLarge => "FRAME_TOO_LARGE",
            FrameError::MalformedFrame => "MALFORMED_FRAME",
            FrameError::PolicyDenied => "POLICY_DENIED",
            FrameError::SequenceViolation => "SEQUENCE_VIOLATION",
            FrameError::SessionExpired => "SESSION_EXPIRED",
            FrameError::LeaseExpired => "LEASE_EXPIRED",
        }
    }
}

/// Validate a frame length prefix BEFORE allocating a payload buffer.
///
/// `declared_len` is the length prefix value; `actual_len` is the number
/// of bytes that actually arrived.
pub const fn check_frame_length(declared_len: usize, actual_len: usize) -> Result<(), FrameError> {
    if declared_len == 0 {
        return Err(FrameError::MalformedFrame);
    }
    if declared_len > MAX_MESSAGE_BYTES {
        return Err(FrameError::FrameTooLarge);
    }
    if declared_len != actual_len {
        return Err(FrameError::MalformedFrame);
    }
    Ok(())
}

/// Tighter payload limit for control / handshake / authorization frames.
pub const fn check_control_payload_len(payload_len: usize) -> Result<(), FrameError> {
    if payload_len > CONTROL_PAYLOAD_MAX_BYTES {
        return Err(FrameError::FrameTooLarge);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_length_is_malformed_not_policy_denied() {
        assert_eq!(check_frame_length(0, 0), Err(FrameError::MalformedFrame));
    }

    #[test]
    fn over_one_mib_is_frame_too_large() {
        assert_eq!(
            check_frame_length(MAX_MESSAGE_BYTES + 1, MAX_MESSAGE_BYTES + 1),
            Err(FrameError::FrameTooLarge)
        );
        assert_eq!(
            check_frame_length(MAX_MESSAGE_BYTES, MAX_MESSAGE_BYTES),
            Ok(())
        );
    }

    #[test]
    fn declared_mismatch_is_malformed() {
        assert_eq!(check_frame_length(100, 50), Err(FrameError::MalformedFrame));
        assert_eq!(
            check_frame_length(100, 120),
            Err(FrameError::MalformedFrame)
        );
    }

    #[test]
    fn control_payload_over_64kib_is_frame_too_large() {
        assert_eq!(
            check_control_payload_len(CONTROL_PAYLOAD_MAX_BYTES + 1),
            Err(FrameError::FrameTooLarge)
        );
        assert_eq!(check_control_payload_len(CONTROL_PAYLOAD_MAX_BYTES), Ok(()));
    }
}

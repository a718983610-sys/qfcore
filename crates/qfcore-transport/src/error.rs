//! Error type for the QFCore QUIC transport adapter.
//!
//! The adapter only reports transport failures. It never grants, checks or
//! represents session authorization: a connected channel is not an
//! authorized session (see `crate` docs).

use std::{error::Error, fmt, io, time::Duration};

/// What went wrong while establishing or using a QUIC channel.
#[derive(Debug)]
pub enum TransportError {
    /// Underlying I/O failure (for example, binding the UDP socket).
    Io(io::Error),
    /// `Endpoint::connect` rejected the attempt before any packet was sent.
    Connect(quinn::ConnectError),
    /// The QUIC connection failed or was closed (handshake, transport or
    /// application close; see the wrapped [`quinn::ConnectionError`]).
    Connection(quinn::ConnectionError),
    /// TLS configuration or handshake failure at the rustls layer.
    Tls(rustls::Error),
    /// TEST-ONLY certificate generation failed.
    Certificate(rcgen::Error),
    /// No handshake completion within the adapter-level deadline.
    ///
    /// The peer may be a black hole (packets swallowed, no reply) or simply
    /// too slow; either way the adapter stops waiting instead of hanging.
    HandshakeTimeout {
        /// Deadline that expired.
        after: Duration,
    },
    /// A frame payload exceeds [`crate::MAX_ENVELOPE_BYTES`]
    /// (bare Envelope cap, 1,048,572 bytes; wire total with the 4-byte
    /// prefix is [`crate::MAX_WIRE_FRAME_BYTES`], 1,048,576).
    FrameTooLarge {
        /// Declared or attempted frame size in bytes.
        size: usize,
    },
    /// A frame violates the wire shape (zero length prefix, or a payload
    /// shorter than the declared length).
    MalformedFrame(&'static str),
    /// The stream ended before the frame was complete.
    UnexpectedEndOfStream,
    /// The stream is already finished, reset, or stopped by the peer.
    StreamClosed,
    /// Data sent on a 0-RTT stream was rejected by the server.
    ///
    /// The adapter never opens 0-RTT streams (R-0); this variant exists
    /// so a future regression surfaces as a distinct error instead of a
    /// generic stream failure.
    ZeroRttRejected,
    /// No formal CA is provisioned yet, so no production certificate
    /// can be issued. Fails closed: never substituted with a
    /// self-signed stand-in (see `crate::production`).
    CaNotProvisioned,
    /// A QUIC-level value was out of range (for example, an idle timeout
    /// that does not fit in a QUIC varint).
    InvalidValue(&'static str),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "transport I/O error: {e}"),
            Self::Connect(e) => write!(f, "QUIC connect error: {e}"),
            Self::Connection(e) => write!(f, "QUIC connection error: {e}"),
            Self::Tls(e) => write!(f, "TLS error: {e}"),
            Self::Certificate(e) => write!(f, "TEST-ONLY certificate error: {e}"),
            Self::HandshakeTimeout { after } => {
                write!(f, "QUIC handshake timed out after {after:?}")
            }
            Self::FrameTooLarge { size } => write!(
                f,
                "frame payload of {size} bytes exceeds MAX_ENVELOPE_BYTES ({})",
                crate::MAX_ENVELOPE_BYTES
            ),
            Self::MalformedFrame(what) => write!(f, "malformed frame: {what}"),
            Self::UnexpectedEndOfStream => {
                write!(f, "stream ended before the frame was complete")
            }
            Self::StreamClosed => write!(f, "stream is closed"),
            Self::ZeroRttRejected => write!(f, "0-RTT data was rejected by the server"),
            Self::InvalidValue(what) => write!(f, "invalid transport value: {what}"),
            Self::CaNotProvisioned => {
                write!(
                    f,
                    "no formal CA provisioned; production certificate unavailable"
                )
            }
        }
    }
}

impl TransportError {
    /// PROTOCOL-v1 §8 semantics (裁决 6.4 registry in
    /// `docs/ERROR-CODE-MAPPING.md`). Illegal peer frames keep their
    /// own codes; network failure is `TRANSPORT_LOST`, never merged
    /// with protocol violations. Local configuration failures
    /// (certificate generation, invalid values) have no wire meaning.
    pub const fn protocol_code(&self) -> &'static str {
        match self {
            Self::FrameTooLarge { .. } => "FRAME_TOO_LARGE",
            Self::MalformedFrame(_) => "MALFORMED_FRAME",
            Self::HandshakeTimeout { .. } => "FRAME_TIMEOUT",
            Self::Io(_)
            | Self::Connect(_)
            | Self::Connection(_)
            | Self::Tls(_)
            | Self::UnexpectedEndOfStream
            | Self::StreamClosed
            | Self::ZeroRttRejected => "TRANSPORT_LOST",
            // B-10/B-12: local configuration failure is its own
            // registered family; the proto sentinel never goes on
            // the wire.
            Self::Certificate(_) | Self::InvalidValue(_) | Self::CaNotProvisioned => {
                "CONFIG_INVALID"
            }
        }
    }

    /// True when the peer sent an illegal frame: the session
    /// responsibility must close terminally (P0-08), not retry/discard.
    pub const fn is_protocol_violation(&self) -> bool {
        matches!(self, Self::FrameTooLarge { .. } | Self::MalformedFrame(_))
    }
}

impl Error for TransportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Connect(e) => Some(e),
            Self::Connection(e) => Some(e),
            Self::Tls(e) => Some(e),
            Self::Certificate(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for TransportError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<quinn::ConnectError> for TransportError {
    fn from(e: quinn::ConnectError) -> Self {
        Self::Connect(e)
    }
}

impl From<quinn::ConnectionError> for TransportError {
    fn from(e: quinn::ConnectionError) -> Self {
        Self::Connection(e)
    }
}

impl From<rustls::Error> for TransportError {
    fn from(e: rustls::Error) -> Self {
        Self::Tls(e)
    }
}

impl From<rcgen::Error> for TransportError {
    fn from(e: rcgen::Error) -> Self {
        Self::Certificate(e)
    }
}

impl From<quinn::WriteError> for TransportError {
    fn from(e: quinn::WriteError) -> Self {
        match e {
            quinn::WriteError::ConnectionLost(conn_err) => Self::Connection(conn_err),
            quinn::WriteError::ZeroRttRejected => Self::ZeroRttRejected,
            // Stopped (peer) / ClosedStream: the stream is gone either way.
            _ => Self::StreamClosed,
        }
    }
}

impl From<quinn::ReadError> for TransportError {
    fn from(e: quinn::ReadError) -> Self {
        match e {
            quinn::ReadError::ConnectionLost(conn_err) => Self::Connection(conn_err),
            quinn::ReadError::ZeroRttRejected => Self::ZeroRttRejected,
            // Reset (peer) / ClosedStream / IllegalOrderedRead: stream gone.
            _ => Self::StreamClosed,
        }
    }
}

impl From<quinn::ClosedStream> for TransportError {
    fn from(_: quinn::ClosedStream) -> Self {
        Self::StreamClosed
    }
}

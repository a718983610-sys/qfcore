//! Length-prefixed frames over a QUIC bidirectional stream.
//!
//! Wire shape (transport layer only — the payload is opaque bytes):
//!
//! ```text
//! +------------------+---------------------------+
//! | len: u32 BE (N)  | payload: N bytes          |
//! +------------------+---------------------------+
//! ```
//!
//! The shape mirrors the protocol layer's limits (PROTOCOL-v1 §2.2,
//! `qfcore-protocol::frame::MAX_MESSAGE_BYTES`): a frame is never empty
//! and never larger than 1 MiB, and the length prefix is checked *before*
//! any payload buffer is allocated. The payload itself is opaque to this
//! crate — that is the seam where the prost line's Protobuf frames will
//! ride (see `crate` docs): the transport never parses, interprets or
//! authorises payload bytes.

use crate::TransportError;

/// Maximum frame size on the wire, header excluded: 1 MiB.
///
/// Same cap as `qfcore-protocol::frame::MAX_MESSAGE_BYTES`; kept as a
/// separate constant on purpose so this crate does not depend on the
/// Sprint 02 handshake / frame-parsing layer (the adapter must stay
/// usable and testable without it).
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// Bytes of the big-endian length prefix.
pub const FRAME_LEN_BYTES: usize = 4;

/// Sending half of a QUIC bidirectional stream.
pub struct QuicSendStream(quinn::SendStream);

/// Receiving half of a QUIC bidirectional stream.
pub struct QuicRecvStream(quinn::RecvStream);

impl QuicSendStream {
    pub(crate) fn new(inner: quinn::SendStream) -> Self {
        Self(inner)
    }
    /// Send one length-prefixed frame.
    ///
    /// Empty payloads are rejected (`MalformedFrame`): a zero-length
    /// frame is not a frame on this wire, matching the protocol layer.
    /// Payloads over [`MAX_FRAME_BYTES`] are rejected before anything is
    /// written, so the peer never sees a truncated frame.
    pub async fn send_frame(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        if payload.is_empty() {
            return Err(TransportError::MalformedFrame("empty frame payload"));
        }
        if payload.len() > MAX_FRAME_BYTES {
            return Err(TransportError::FrameTooLarge {
                size: payload.len(),
            });
        }
        let len = u32::try_from(payload.len()).map_err(|_| {
            TransportError::InvalidValue("frame length does not fit in a u32 prefix")
        })?;
        self.0.write_all(&len.to_be_bytes()).await?;
        self.0.write_all(payload).await?;
        Ok(())
    }

    /// Write raw bytes without framing (test helper: lets a test put an
    /// illegal length prefix on the wire to prove the receiver rejects it).
    pub async fn write_raw(&mut self, data: &[u8]) -> Result<(), TransportError> {
        self.0.write_all(data).await?;
        Ok(())
    }

    /// Send FIN: no more data will be sent on this stream.
    pub async fn finish(&mut self) -> Result<(), TransportError> {
        self.0.finish()?;
        Ok(())
    }
}

impl QuicRecvStream {
    pub(crate) fn new(inner: quinn::RecvStream) -> Self {
        Self(inner)
    }

    /// Receive one length-prefixed frame.
    ///
    /// The length prefix is read and validated first; a declared length
    /// of 0 is `MalformedFrame`, a declared length over
    /// [`MAX_FRAME_BYTES`] is `FrameTooLarge` — in both cases without
    /// allocating a payload buffer.
    pub async fn recv_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        let mut len_buf = [0u8; FRAME_LEN_BYTES];
        self.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 {
            return Err(TransportError::MalformedFrame("zero-length frame prefix"));
        }
        if len > MAX_FRAME_BYTES {
            return Err(TransportError::FrameTooLarge { size: len });
        }
        let mut payload = vec![0u8; len];
        self.read_exact(&mut payload).await?;
        Ok(payload)
    }

    /// Read exactly `buf.len()` bytes (test helper for raw wire reads).
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), TransportError> {
        self.0.read_exact(buf).await.map_err(|e| match e {
            quinn::ReadExactError::FinishedEarly(_) => TransportError::UnexpectedEndOfStream,
            quinn::ReadExactError::ReadError(e) => TransportError::from(e),
        })
    }
}

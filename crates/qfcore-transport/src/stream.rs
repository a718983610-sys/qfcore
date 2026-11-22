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
//!
//! # Two limits, two names (Sprint 04 L1 修订 2, QFCORE-G2-002 §二)
//!
//! The frozen rule is `4 + L <= 1_048_576`, where `L` is the Envelope
//! (payload) length. The old single constant `MAX_FRAME_BYTES =
//! 1_048_576` was used on both ends as a *payload* cap while the code
//! also wrote a 4-byte prefix, so it actually allowed 1,048,580 bytes
//! on the wire — a 4-byte boundary deviation. It is gone; the two
//! limits now have distinct names and must never be confused:
//! - [`MAX_WIRE_FRAME_BYTES`] = 1,048,576: total wire frame including
//!   the 4-byte prefix (== protocol `MAX_MESSAGE_BYTES`);
//! - [`MAX_ENVELOPE_BYTES`] = 1,048,572: payload (bare Envelope)
//!   maximum, i.e. `MAX_WIRE_FRAME_BYTES - FRAME_LEN_BYTES`.
//!   `send_frame` / `recv_frame` enforce the payload cap
//!   [`MAX_ENVELOPE_BYTES`]; the wire total follows from it.

use crate::TransportError;

/// Bytes of the big-endian length prefix.
pub const FRAME_LEN_BYTES: usize = 4;

/// Maximum total wire-frame size, 4-byte length prefix included:
/// 1 MiB (PROTOCOL-v1 §2.2, same value as
/// `qfcore-protocol::frame::MAX_MESSAGE_BYTES`; kept as a separate
/// constant on purpose so this crate does not depend on the Sprint 02
/// handshake / frame-parsing layer — the adapter must stay usable and
/// testable without it).
pub const MAX_WIRE_FRAME_BYTES: usize = 1_048_576;

/// Maximum payload (bare `Envelope`) size carried after the 4-byte
/// length prefix: `MAX_WIRE_FRAME_BYTES - FRAME_LEN_BYTES` =
/// 1,048,572 bytes. This is the cap `send_frame` / `recv_frame`
/// enforce; a payload of this size plus its prefix is exactly
/// `MAX_WIRE_FRAME_BYTES` on the wire. Same value as
/// `qfcore-protocol::frame::MAX_ENVELOPE_BYTES`.
pub const MAX_ENVELOPE_BYTES: usize = MAX_WIRE_FRAME_BYTES - FRAME_LEN_BYTES;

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
    /// Payloads over [`MAX_ENVELOPE_BYTES`] are rejected before anything is
    /// written, so the peer never sees a truncated frame.
    ///
    /// The argument is a **bare Envelope** (a frozen single-LP4 path,
    /// Sprint 04 L1 修订 3): `send_frame` adds the one and only
    /// 4-byte length prefix. Never pass `proto::encode_frame` output
    /// here — it already carries a prefix and would double-prefix.
    pub async fn send_frame(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        if payload.is_empty() {
            return Err(TransportError::MalformedFrame("empty frame payload"));
        }
        if payload.len() > MAX_ENVELOPE_BYTES {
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
    /// [`MAX_ENVELOPE_BYTES`] is `FrameTooLarge` — in both cases without
    /// allocating a payload buffer. The returned bytes are the bare
    /// Envelope (prefix stripped); the caller decodes them with
    /// `qfcore_protocol::proto::decode_trusted_envelope`, never by
    /// stripping a second prefix (there is none — single LP4, frozen).
    pub async fn recv_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        let mut len_buf = [0u8; FRAME_LEN_BYTES];
        self.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 {
            return Err(TransportError::MalformedFrame("zero-length frame prefix"));
        }
        if len > MAX_ENVELOPE_BYTES {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Sprint 04 L1 修订 2：两常量关系冻结 — 总帧 1 MiB 含前缀，
    /// 裸 Envelope 上限恰好小 4 字节。跑在本地（不需 UDP），是
    /// `s03_quic.rs` 边界测试之外的第二道防线。
    #[test]
    fn s04_wire_and_envelope_limits() {
        assert_eq!(MAX_WIRE_FRAME_BYTES, 1_048_576);
        assert_eq!(MAX_ENVELOPE_BYTES, 1_048_572);
        assert_eq!(MAX_WIRE_FRAME_BYTES, MAX_ENVELOPE_BYTES + FRAME_LEN_BYTES);
        assert_eq!(FRAME_LEN_BYTES, 4);
    }
}

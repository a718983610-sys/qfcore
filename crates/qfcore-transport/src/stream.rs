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
///
/// Frame reception is **cancel-safe**: partial frame bytes live in
/// an internal buffer, so dropping the `recv_frame` future (for
/// example a `tokio::select!` branch losing to a timer tick) loses
/// nothing — the next call resumes exactly where the bytes stopped.
/// This matters because quinn's `read_exact` is explicitly *not*
/// cancel-safe: bytes it already consumed vanish with the dropped
/// future, desynchronising the stream (the next "length prefix" is
/// mid-payload garbage). That was the CI QUIC upload stall: the
/// agent's main loop selects file reception against a 5 ms tick, so
/// a 32 KiB upload chunk was cancelled mid-read, its consumed bytes
/// lost, and no ACK was ever produced. Only quinn's `read` (which
/// is cancel-safe) is used here.
pub struct QuicRecvStream {
    inner: quinn::RecvStream,
    buffer: FrameBuffer,
    /// Reused read scratch: one allocation for the stream's
    /// lifetime instead of a fresh zeroed 64 KiB vec per fill.
    scratch: Vec<u8>,
}

/// Incremental LP4 frame buffer: feed bytes as they arrive, take
/// complete frames out. Kept separate from the QUIC stream so the
/// partial-frame / cancellation behaviour is unit-testable without
/// UDP.
#[derive(Default)]
struct FrameBuffer {
    buf: Vec<u8>,
}

impl FrameBuffer {
    fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Declared payload length once the prefix is complete.
    fn declared_len(&self) -> Option<usize> {
        (self.buf.len() >= FRAME_LEN_BYTES).then(|| {
            u32::from_be_bytes(self.buf[..FRAME_LEN_BYTES].try_into().expect("4")) as usize
        })
    }

    /// Bytes still needed to complete the current frame (prefix
    /// first). Callers read at most this much, so the buffer never
    /// holds more than one maximum frame.
    fn want(&self) -> usize {
        match self.declared_len() {
            None => FRAME_LEN_BYTES - self.buf.len(),
            Some(len) => (FRAME_LEN_BYTES + len).saturating_sub(self.buf.len()),
        }
    }

    /// Take one complete frame, if buffered. The length prefix is
    /// validated as soon as it is complete — before the payload is
    /// read — so an illegal declared length is refused without
    /// buffering the payload it claims.
    fn take_frame(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        let Some(len) = self.declared_len() else {
            return Ok(None);
        };
        if len == 0 {
            return Err(TransportError::MalformedFrame("zero-length frame prefix"));
        }
        if len > MAX_ENVELOPE_BYTES {
            return Err(TransportError::FrameTooLarge { size: len });
        }
        if self.buf.len() < FRAME_LEN_BYTES + len {
            return Ok(None);
        }
        let frame: Vec<u8> = self
            .buf
            .drain(..FRAME_LEN_BYTES + len)
            .skip(FRAME_LEN_BYTES)
            .collect();
        Ok(Some(frame))
    }
}

impl QuicSendStream {
    pub(crate) fn new(inner: quinn::SendStream) -> Self {
        Self(inner)
    }

    /// Set QUIC stream scheduling priority (higher is transmitted
    /// first when locally buffered). Best-effort QoS hint only; a
    /// closed stream is not an error for the caller.
    pub fn set_priority(&self, priority: i32) {
        let _ = self.0.set_priority(priority);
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

    /// [`Self::send_frame`] for a frame already split into header
    /// and payload: same single LP4 prefix, written as three
    /// parts so the caller never copies the payload into a fresh
    /// envelope buffer.
    pub async fn send_frame_parts(
        &mut self,
        header: &[u8],
        payload: &[u8],
    ) -> Result<(), TransportError> {
        let total = header.len() + payload.len();
        if total == 0 {
            return Err(TransportError::MalformedFrame("empty frame payload"));
        }
        if total > MAX_ENVELOPE_BYTES {
            return Err(TransportError::FrameTooLarge { size: total });
        }
        let len = u32::try_from(total).map_err(|_| {
            TransportError::InvalidValue("frame length does not fit in a u32 prefix")
        })?;
        self.0.write_all(&len.to_be_bytes()).await?;
        self.0.write_all(header).await?;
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
        Self {
            inner,
            buffer: FrameBuffer::default(),
            scratch: Vec::new(),
        }
    }

    /// Receive one length-prefixed frame.
    ///
    /// The length prefix is validated as soon as it arrives; a
    /// declared length of 0 is `MalformedFrame`, a declared length
    /// over [`MAX_ENVELOPE_BYTES`] is `FrameTooLarge` — in both
    /// cases without reading the claimed payload. The returned
    /// bytes are the bare Envelope (prefix stripped); the caller
    /// decodes them with `qfcore_protocol::proto::decode_trusted_envelope`,
    /// never by stripping a second prefix (there is none — single
    /// LP4, frozen).
    ///
    /// Cancel-safe: dropping this future mid-frame (e.g. losing a
    /// `tokio::select!` race) keeps the partial bytes buffered for
    /// the next call. See the type-level docs.
    pub async fn recv_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        loop {
            if let Some(frame) = self.buffer.take_frame()? {
                return Ok(frame);
            }
            self.fill().await?;
        }
    }

    /// Read exactly `buf.len()` bytes (test helper for raw wire
    /// reads). Goes through the same internal buffer as
    /// [`Self::recv_frame`], so the two never desynchronise each
    /// other and a cancelled call loses no stream bytes.
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), TransportError> {
        while self.buffer.buf.len() < buf.len() {
            // Read only what is still missing so bytes belonging to
            // later frames stay in the stream, not the buffer.
            let want = buf.len() - self.buffer.buf.len();
            self.read_into_buffer(want).await?;
        }
        buf.copy_from_slice(&self.buffer.buf[..buf.len()]);
        self.buffer.buf.drain(..buf.len());
        Ok(())
    }

    /// Buffer more bytes toward the current frame: at most what
    /// the frame still needs (capped per read), via quinn's
    /// cancel-safe `read`.
    async fn fill(&mut self) -> Result<(), TransportError> {
        let want = self.buffer.want();
        debug_assert!(want > 0, "fill called with a complete frame buffered");
        self.read_into_buffer(want).await
    }

    async fn read_into_buffer(&mut self, want: usize) -> Result<(), TransportError> {
        let n_want = want.min(64 * 1024);
        if self.scratch.len() < n_want {
            self.scratch.resize(n_want, 0);
        }
        match self.inner.read(&mut self.scratch[..n_want]).await {
            Ok(Some(n)) => {
                // Split borrow: copy out of scratch into the frame
                // buffer (the one unavoidable copy; quinn owns the
                // receive buffers upstream).
                let (scratch, buffer) = (&self.scratch, &mut self.buffer);
                buffer.push(&scratch[..n]);
                Ok(())
            }
            // Stream finished (clean FIN) before the frame was
            // complete — including at a frame boundary, matching
            // the previous read_exact semantics.
            Ok(None) => Err(TransportError::UnexpectedEndOfStream),
            Err(e) => Err(TransportError::from(e)),
        }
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

    fn framed(payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    /// Regression (CI QUIC upload stall): a frame arriving in
    /// pieces — with the receiving future cancelled between pieces,
    /// as happens when the agent's select loop loses to its 5 ms
    /// tick — must reassemble exactly. Partial bytes are retained,
    /// never lost or reinterpreted as a new length prefix.
    #[test]
    fn frame_buffer_reassembles_partial_frame_across_cancellations() {
        let payload: Vec<u8> = (0..32_768u32).map(|i| (i % 251) as u8).collect();
        let wire = framed(&payload);
        let mut buffer = FrameBuffer::default();
        // Feed in uneven pieces, "cancelling" (take attempt) after
        // each: no frame until the last byte, then the exact frame.
        let mut offset = 0;
        for piece in [2usize, 2, 1, 14_000, 9, 18_000] {
            let end = (offset + piece).min(wire.len());
            buffer.push(&wire[offset..end]);
            offset = end;
            assert!(buffer.take_frame().expect("no error").is_none());
            // want() is the next read size: prefix remainder first,
            // then the frame remainder.
            let expected_want = if offset < FRAME_LEN_BYTES {
                FRAME_LEN_BYTES - offset
            } else {
                wire.len() - offset
            };
            assert_eq!(buffer.want(), expected_want);
        }
        buffer.push(&wire[offset..]);
        assert_eq!(buffer.want(), 0);
        assert_eq!(
            buffer.take_frame().expect("frame").expect("complete"),
            payload
        );
        assert!(buffer.take_frame().expect("empty").is_none());
    }

    #[test]
    fn frame_buffer_sticky_frames_and_illegal_prefix() {
        let mut buffer = FrameBuffer::default();
        let mut wire = framed(b"one");
        wire.extend_from_slice(&framed(b"two"));
        buffer.push(&wire);
        assert_eq!(buffer.take_frame().unwrap().unwrap(), b"one");
        assert_eq!(buffer.take_frame().unwrap().unwrap(), b"two");

        // Zero length and oversize are refused from the prefix
        // alone, before any payload is buffered.
        let mut buffer = FrameBuffer::default();
        buffer.push(&0u32.to_be_bytes());
        assert!(matches!(
            buffer.take_frame(),
            Err(TransportError::MalformedFrame(_))
        ));
        let mut buffer = FrameBuffer::default();
        buffer.push(&((MAX_ENVELOPE_BYTES + 1) as u32).to_be_bytes());
        assert!(matches!(
            buffer.take_frame(),
            Err(TransportError::FrameTooLarge { .. })
        ));
    }
}

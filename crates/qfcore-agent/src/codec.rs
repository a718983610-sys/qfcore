//! Frame encoding.
//!
//! # Selection rationale （选型理由）
//! This round ships a pure-Rust lossless codec: XOR frame differencing
//! against the previous frame + byte RLE. Reasons: (1) zero new
//! dependencies — the workspace lockfile gains no compression family
//! before the H.264 route is settled; (2) deterministic and exactly
//! reversible, so desktop-loop tests can assert pixel equality end to
//! end; (3) desktop content is mostly static, so the diff is mostly
//! zero runs and compresses well in practice.
//!
//! It is NOT the final codec: no inter-frame motion compensation, no
//! lossy rate control. H.264 (hardware when an encoder actually opens,
//! otherwise software libx264) plugs in behind [`H264Encoder`] /
//! [`FrameEncoder`] and is selected by the media pipeline. This codec
//! remains the explicit fallback and is never labeled H.264.
//!
//! Wire shape of one encoded payload: a sequence of ops —
//! `0x00 <len:u32 BE> <literal bytes>` or
//! `0x01 <len:u32 BE> <byte>` (run). Keyframes encode the packed BGRA
//! directly; delta frames encode `current XOR previous`.

use crate::capture::{DisplayId, RawFrame};
use crate::error::{AgentError, AgentResult};

/// One encoded frame ready for the transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedFrame {
    /// Display this frame belongs to (P1-08): each display is an
    /// independent stream with its own seq space and baseline.
    pub display: DisplayId,
    /// Independent frame sequence space (first frame of a generation
    /// is 0; never shared with `input_seq`).
    pub frame_seq: u64,
    pub width: u32,
    pub height: u32,
    pub keyframe: bool,
    pub captured_at_ms: u64,
    /// QFCT desktop codec byte. Codec 1 is this XOR-diff + op-RLE
    /// payload; codec 2 is one H.264 Annex-B access unit.
    pub codec: u8,
    pub payload: Vec<u8>,
}

/// Encoder contract used by the desktop loop.
pub trait FrameEncoder {
    fn encode(&mut self, frame: &RawFrame) -> AgentResult<EncodedFrame>;
    /// Force the next frame to be a keyframe (session start, recovery,
    /// display change, decoder request).
    fn request_keyframe(&mut self);
    /// Reset sequence + reference frame for a new session generation.
    fn reset(&mut self);
    /// Encoder id for diagnostics (`libx264`, `h264_nvenc`, `diff-rle`).
    /// `None` when the implementation is a test double.
    fn backend_name(&self) -> Option<&'static str> {
        None
    }
    /// Apply a bitrate target. Codecs without rate control refuse.
    fn set_bitrate_bps(&mut self, _bps: u32) -> AgentResult<()> {
        Err(AgentError::Encode(
            "BITRATE_UNSUPPORTED: codec has no bitrate control".into(),
        ))
    }
}

/// H.264 encoder interface (interface only this round — no external
/// library is linked). A future Media Foundation / NVENC / QSV
/// implementation implements this and adapts to [`FrameEncoder`].
/// TODO(agent-codec): implement on Windows and measure bitrate /
/// keyframe policy on real hardware before freezing parameters
/// (G3 design U-01); do not invent numbers here.
pub trait H264Encoder {
    /// Encode one packed BGRA frame; returns one Annex-B access unit.
    fn encode_bgra(
        &mut self,
        width: u32,
        height: u32,
        packed_bgra: &[u8],
        force_keyframe: bool,
    ) -> AgentResult<Vec<u8>>;
    fn request_keyframe(&mut self);
    /// Real encoder id, when this implementation has one.
    fn backend_name(&self) -> Option<&'static str> {
        None
    }
    /// True when the last successful access unit was an IDR.
    /// Test doubles stay false so they do not impersonate an IDR.
    fn last_access_unit_is_idr(&self) -> bool {
        false
    }
    fn set_bitrate_bps(&mut self, _bps: u32) -> AgentResult<()> {
        Err(AgentError::Encode(
            "BITRATE_UNSUPPORTED: H.264 encoder has no bitrate control".into(),
        ))
    }
}

const OP_LITERAL: u8 = 0x00;
const OP_RUN: u8 = 0x01;
/// Runs shorter than this stay literal (op overhead is 6 bytes).
const MIN_RUN: usize = 8;

fn rle_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 2 + 16);
    let mut i = 0;
    while i < data.len() {
        let byte = data[i];
        let mut run = 1;
        while i + run < data.len() && data[i + run] == byte {
            run += 1;
        }
        if run >= MIN_RUN {
            out.push(OP_RUN);
            out.extend_from_slice(&(run as u32).to_be_bytes());
            out.push(byte);
            i += run;
        } else {
            // Gather literals until the next worthwhile run.
            let start = i;
            i += run;
            while i < data.len() {
                let b = data[i];
                let mut r = 1;
                while i + r < data.len() && data[i + r] == b && r < MIN_RUN {
                    r += 1;
                }
                if r >= MIN_RUN {
                    break;
                }
                i += r;
            }
            let literal = &data[start..i];
            out.push(OP_LITERAL);
            out.extend_from_slice(&(literal.len() as u32).to_be_bytes());
            out.extend_from_slice(literal);
        }
    }
    out
}

fn rle_decode(payload: &[u8], expected_len: usize) -> AgentResult<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_len);
    let mut pos = 0;
    while pos < payload.len() {
        if pos + 5 > payload.len() {
            return Err(AgentError::Encode("truncated codec op".into()));
        }
        let op = payload[pos];
        let len =
            u32::from_be_bytes(payload[pos + 1..pos + 5].try_into().expect("4 bytes")) as usize;
        pos += 5;
        // Bound every op by the declared frame size before allocating
        // or copying: a corrupt stream cannot expand past one frame.
        if len > expected_len.saturating_sub(out.len()) {
            return Err(AgentError::Encode("codec op overruns frame".into()));
        }
        match op {
            OP_LITERAL => {
                if pos + len > payload.len() {
                    return Err(AgentError::Encode("truncated literal".into()));
                }
                out.extend_from_slice(&payload[pos..pos + len]);
                pos += len;
            }
            OP_RUN => {
                if pos >= payload.len() {
                    return Err(AgentError::Encode("truncated run".into()));
                }
                out.resize(out.len() + len, payload[pos]);
                pos += 1;
            }
            other => return Err(AgentError::Encode(format!("unknown codec op {other}"))),
        }
    }
    if out.len() != expected_len {
        return Err(AgentError::Encode(format!(
            "decoded {} bytes, expected {expected_len}",
            out.len()
        )));
    }
    Ok(out)
}

/// XOR-diff + RLE encoder (see module docs for rationale).
#[derive(Debug, Default)]
pub struct DiffRleEncoder {
    prev_packed: Option<Vec<u8>>,
    prev_dims: Option<(u32, u32)>,
    force_keyframe: bool,
    next_seq: u64,
}

impl DiffRleEncoder {
    pub fn new() -> Self {
        Self {
            force_keyframe: true,
            ..Self::default()
        }
    }
}

impl FrameEncoder for DiffRleEncoder {
    fn encode(&mut self, frame: &RawFrame) -> AgentResult<EncodedFrame> {
        frame.validate()?;
        let packed = frame.packed_bgra();
        let dims = (frame.width, frame.height);
        let keyframe =
            self.force_keyframe || self.prev_packed.is_none() || self.prev_dims != Some(dims);
        let payload = if keyframe {
            rle_encode(&packed)
        } else {
            let prev = self.prev_packed.as_ref().expect("checked above");
            debug_assert_eq!(prev.len(), packed.len());
            let diff: Vec<u8> = packed.iter().zip(prev).map(|(a, b)| a ^ b).collect();
            rle_encode(&diff)
        };
        let encoded = EncodedFrame {
            display: frame.display,
            frame_seq: self.next_seq,
            width: frame.width,
            height: frame.height,
            keyframe,
            captured_at_ms: frame.captured_at_ms,
            codec: qfcore_session::wire::DESKTOP_CODEC_XOR_RLE,
            payload,
        };
        // Advance state only after a successful encode: a failed
        // encode produces no frame and does not advance frame_seq
        // (G3 pipeline invariant).
        self.prev_packed = Some(packed);
        self.prev_dims = Some(dims);
        self.force_keyframe = false;
        self.next_seq += 1;
        Ok(encoded)
    }

    fn request_keyframe(&mut self) {
        self.force_keyframe = true;
    }

    fn reset(&mut self) {
        *self = Self::new();
    }

    fn backend_name(&self) -> Option<&'static str> {
        Some("diff-rle")
    }
}

/// Matching decoder. The controller owns the real one; this exists so
/// tests (and a future loopback mode) can verify pixel-exactness.
#[derive(Debug, Default)]
pub struct DiffRleDecoder {
    /// Per-display reference frames (P1-08): interleaved streams
    /// never share a baseline.
    prev: std::collections::HashMap<DisplayId, ((u32, u32), Vec<u8>)>,
}

impl DiffRleDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Decode to packed BGRA. A delta frame without a reference is an
    /// error, never a guessed picture.
    pub fn decode(&mut self, frame: &EncodedFrame) -> AgentResult<Vec<u8>> {
        let expected = frame.width as usize * frame.height as usize * 4;
        let body = rle_decode(&frame.payload, expected)?;
        let packed = if frame.keyframe {
            body
        } else {
            let prev = self
                .prev
                .get(&frame.display)
                .filter(|(dims, _)| *dims == (frame.width, frame.height))
                .map(|(_, packed)| packed)
                .ok_or_else(|| AgentError::Encode("delta frame without reference".into()))?;
            body.iter().zip(prev).map(|(a, b)| a ^ b).collect()
        };
        self.prev
            .insert(frame.display, ((frame.width, frame.height), packed.clone()));
        Ok(packed)
    }
}

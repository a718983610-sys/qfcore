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
    /// Configure the same rate as desktop capture. Stateless codecs
    /// without a time base can accept any valid capture rate.
    fn set_frame_rate(&mut self, fps: u32) -> AgentResult<()> {
        crate::capture::FrameRateLimiter::new(fps).map(|_| ())
    }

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
    /// Configure the same rate as desktop capture. Stateless codecs
    /// without a time base can accept any valid capture rate.
    fn set_frame_rate(&mut self, fps: u32) -> AgentResult<()> {
        crate::capture::FrameRateLimiter::new(fps).map(|_| ())
    }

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

/// Length of the run of `data[i]` starting at `i`, word-at-a-time:
/// desktop deltas are mostly long zero runs, and a byte loop over a
/// 1080p frame is the encoder's dominant cost.
fn run_len(data: &[u8], i: usize) -> usize {
    let byte = data[i];
    let broadcast = u64::from_ne_bytes([byte; 8]);
    let mut run = 0;
    while i + run + 8 <= data.len() {
        let word = u64::from_ne_bytes(data[i + run..i + run + 8].try_into().expect("8 bytes"));
        if word != broadcast {
            break;
        }
        run += 8;
    }
    while i + run < data.len() && data[i + run] == byte {
        run += 1;
    }
    run
}

/// True when none of the 7 adjacent pairs in `data[i..i + 8]` are
/// equal (SWAR zero-byte detection on `word ^ word >> 8`), so no
/// run of >= 2 starts before `i + 7` and a literal scan may skip
/// straight there. Caller guarantees `i + 8 <= data.len()`.
fn no_adjacent_equal(data: &[u8], i: usize) -> bool {
    let word = u64::from_ne_bytes(data[i..i + 8].try_into().expect("8 bytes"));
    // Low 7 bytes: data[k] ^ data[k + 1]; force the top byte
    // non-zero so it cannot masquerade as an equal pair.
    let pairs = (word ^ (word >> 8)) | 0xFF00_0000_0000_0000;
    (pairs.wrapping_sub(0x0101_0101_0101_0101) & !pairs & 0x8080_8080_8080_8080) == 0
}

fn rle_encode(data: &[u8]) -> Vec<u8> {
    // Identical op segmentation to the original byte loop (runs of
    // >= MIN_RUN are run ops, everything else gathers into one
    // literal up to the next such run); only the scanning is faster.
    let mut out = Vec::with_capacity(data.len() / 2 + 16);
    let mut i = 0;
    while i < data.len() {
        let run = run_len(data, i);
        if run >= MIN_RUN {
            out.push(OP_RUN);
            out.extend_from_slice(&(run as u32).to_be_bytes());
            out.push(data[i]);
            i += run;
        } else {
            // Gather literals until the next worthwhile run.
            let start = i;
            i += run;
            while i < data.len() {
                if i + 8 <= data.len() && no_adjacent_equal(data, i) {
                    i += 7;
                    continue;
                }
                let r = run_len(data, i);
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

/// XOR `a` and `b` into `out` (resized to `a.len()`), word-at-a-time.
/// `out` is caller-owned scratch so the encoder reuses one buffer
/// across frames instead of allocating a fresh diff per frame.
fn xor_into(out: &mut Vec<u8>, a: &[u8], b: &[u8]) {
    debug_assert_eq!(a.len(), b.len());
    out.clear();
    out.resize(a.len(), 0);
    let (chunks_a, rem_a) = a.as_chunks::<8>();
    let (chunks_b, rem_b) = b.as_chunks::<8>();
    let (chunks_out, rem_out) = out.as_chunks_mut::<8>();
    for ((ca, cb), co) in chunks_a.iter().zip(chunks_b).zip(chunks_out.iter_mut()) {
        let x = u64::from_ne_bytes(*ca) ^ u64::from_ne_bytes(*cb);
        co.copy_from_slice(&x.to_ne_bytes());
    }
    for ((ra, rb), ro) in rem_a.iter().zip(rem_b).zip(rem_out.iter_mut()) {
        *ro = ra ^ rb;
    }
}

/// Validate an RLE payload's op structure against `expected_len`
/// without materialising it, so the delta decoder can apply ops
/// in place onto its reference frame and still fail closed with
/// the reference untouched on a corrupt stream.
fn rle_validate(payload: &[u8], expected_len: usize) -> AgentResult<()> {
    let mut produced = 0usize;
    let mut pos = 0;
    while pos < payload.len() {
        if pos + 5 > payload.len() {
            return Err(AgentError::Encode("truncated codec op".into()));
        }
        let op = payload[pos];
        let len =
            u32::from_be_bytes(payload[pos + 1..pos + 5].try_into().expect("4 bytes")) as usize;
        pos += 5;
        if len > expected_len.saturating_sub(produced) {
            return Err(AgentError::Encode("codec op overruns frame".into()));
        }
        match op {
            OP_LITERAL => {
                if pos + len > payload.len() {
                    return Err(AgentError::Encode("truncated literal".into()));
                }
                pos += len;
            }
            OP_RUN => {
                if pos >= payload.len() {
                    return Err(AgentError::Encode("truncated run".into()));
                }
                pos += 1;
            }
            other => return Err(AgentError::Encode(format!("unknown codec op {other}"))),
        }
        produced += len;
    }
    if produced != expected_len {
        return Err(AgentError::Encode(format!(
            "decoded {produced} bytes, expected {expected_len}"
        )));
    }
    Ok(())
}

/// Apply a validated RLE payload as XOR onto `dst` in place
/// (delta decode without the intermediate diff buffer and the
/// extra collect pass). Caller must `rle_validate` first with
/// `dst.len()` as the expected length.
fn rle_apply_xor(payload: &[u8], dst: &mut [u8]) {
    let mut pos = 0;
    let mut out = 0;
    while pos < payload.len() {
        let op = payload[pos];
        let len =
            u32::from_be_bytes(payload[pos + 1..pos + 5].try_into().expect("4 bytes")) as usize;
        pos += 5;
        match op {
            OP_LITERAL => {
                let src = &payload[pos..pos + len];
                let target = &mut dst[out..out + len];
                let (sc, srem) = src.as_chunks::<8>();
                let (tc, trem) = target.as_chunks_mut::<8>();
                for (s, t) in sc.iter().zip(tc.iter_mut()) {
                    let x = u64::from_ne_bytes(*t) ^ u64::from_ne_bytes(*s);
                    t.copy_from_slice(&x.to_ne_bytes());
                }
                for (s, t) in srem.iter().zip(trem.iter_mut()) {
                    *t ^= s;
                }
                pos += len;
            }
            OP_RUN => {
                let broadcast = u64::from_ne_bytes([payload[pos]; 8]);
                let target = &mut dst[out..out + len];
                let (tc, trem) = target.as_chunks_mut::<8>();
                for t in tc.iter_mut() {
                    let x = u64::from_ne_bytes(*t) ^ broadcast;
                    t.copy_from_slice(&x.to_ne_bytes());
                }
                for t in trem.iter_mut() {
                    *t ^= payload[pos];
                }
                pos += 1;
            }
            _ => unreachable!("payload validated before apply"),
        }
        out += len;
    }
    debug_assert_eq!(out, dst.len());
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
    /// Reused scratch: packed current frame (swapped into
    /// `prev_packed` after encode) and the XOR diff. One
    /// allocation each for the encoder's lifetime, not per frame.
    spare_packed: Vec<u8>,
    diff_scratch: Vec<u8>,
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
        let mut packed = std::mem::take(&mut self.spare_packed);
        frame.packed_into(&mut packed);
        let dims = (frame.width, frame.height);
        let keyframe =
            self.force_keyframe || self.prev_packed.is_none() || self.prev_dims != Some(dims);
        let payload = if keyframe {
            rle_encode(&packed)
        } else {
            let prev = self.prev_packed.as_ref().expect("checked above");
            debug_assert_eq!(prev.len(), packed.len());
            xor_into(&mut self.diff_scratch, &packed, prev);
            rle_encode(&self.diff_scratch)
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
        // The old reference buffer becomes next frame's spare.
        if let Some(old) = self.prev_packed.replace(packed) {
            self.spare_packed = old;
        }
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
        if frame.keyframe {
            let packed = rle_decode(&frame.payload, expected)?;
            self.prev
                .insert(frame.display, ((frame.width, frame.height), packed.clone()));
            return Ok(packed);
        }
        // Validate first (payload errors keep priority and the
        // reference stays untouched), then apply the diff in
        // place onto the taken reference: one copy total (the
        // new reference) instead of diff buffer + collect + clone.
        rle_validate(&frame.payload, expected)?;
        if !matches!(
            self.prev.get(&frame.display),
            Some((dims, _)) if *dims == (frame.width, frame.height)
        ) {
            return Err(AgentError::Encode("delta frame without reference".into()));
        }
        let (_, mut packed) = self.prev.remove(&frame.display).expect("checked above");
        rle_apply_xor(&frame.payload, &mut packed);
        self.prev
            .insert(frame.display, ((frame.width, frame.height), packed.clone()));
        Ok(packed)
    }
}

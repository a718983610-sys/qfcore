//! Desktop frame codec.
//!
//! Codec 1 is XOR-delta + op-RLE over BGRA, identical to the agent
//! encoder (`qfcore-agent` codec): a sequence of ops
//! `0x00 <len:u32 BE> <literal bytes>` or `0x01 <len:u32 BE> <byte>`
//! (run). Keyframes encode the packed BGRA directly; delta frames
//! encode `current XOR previous`. Codec 2 is one H.264 Annex-B access
//! unit; pictures come from the system ffmpeg decoder selected in
//! `h264_decode` (hardware only when that decoder's probe returned a
//! real picture). Oversize encoded frames arrive as
//! DESKTOP_FRAME_CHUNK messages (P1-03) and are reassembled by
//! [`FrameReassembler`] before decoding; a partial frame is never
//! decoded or presented as a complete picture.

use std::collections::HashMap;

use qfcore_protocol::budget::{
    DECODER_BASELINE_BUDGET_BYTES, MAX_DISPLAY_STREAMS, REASSEMBLER_BUDGET_BYTES,
};
use qfcore_protocol::display_compat::DisplayId;
use qfcore_session::wire::{
    DESKTOP_CHUNK_DATA_MAX_BYTES, MAX_DESKTOP_CHUNKS, MAX_DESKTOP_ENCODED_BYTES,
    MAX_DESKTOP_RAW_BYTES,
};

use crate::ControllerError;

pub const CODEC_XOR_RLE: u8 = qfcore_session::wire::DESKTOP_CODEC_XOR_RLE;
pub const CODEC_H264: u8 = qfcore_session::wire::DESKTOP_CODEC_H264;
/// Upper bound on decoded BGRA size, checked before allocation.
/// Single source: the wire budget shared with the agent.
pub const MAX_FRAME_BYTES: usize = MAX_DESKTOP_RAW_BYTES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedFrame {
    /// Display stream this frame belongs to (P1-08).
    pub display: DisplayId,
    pub seq: u64,
    pub width: u32,
    pub height: u32,
    pub keyframe: bool,
    /// Seq this delta applies to; `None` for keyframes.
    pub base_seq: Option<u64>,
    pub codec: u8,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    pub display: DisplayId,
    pub seq: u64,
    pub width: u32,
    pub height: u32,
    pub keyframe: bool,
    /// BGRA bytes, `width * height * 4`, row-major, no padding.
    pub bgra: Vec<u8>,
}

/// GUI seam: implementors receive decoded frames. No GUI in this crate.
pub trait FrameSink {
    fn on_frame(&mut self, frame: &DecodedFrame);
}
impl<F: FnMut(&DecodedFrame)> FrameSink for F {
    fn on_frame(&mut self, frame: &DecodedFrame) {
        self(frame);
    }
}

fn check_dims(width: u32, height: u32) -> Result<usize, ControllerError> {
    let bytes = (width as usize)
        .checked_mul(height as usize)
        .and_then(|p| p.checked_mul(4))
        .filter(|b| *b > 0 && *b <= MAX_FRAME_BYTES)
        .ok_or_else(|| ControllerError::decode(format!("bad frame dimensions {width}x{height}")))?;
    Ok(bytes)
}

const OP_LITERAL: u8 = 0x00;
const OP_RUN: u8 = 0x01;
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

fn compress(data: &[u8]) -> Vec<u8> {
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
fn rle_validate(payload: &[u8], expected_len: usize) -> Result<(), ControllerError> {
    let mut produced = 0usize;
    let mut pos = 0;
    while pos < payload.len() {
        if pos + 5 > payload.len() {
            return Err(ControllerError::decode("truncated codec op"));
        }
        let op = payload[pos];
        let len =
            u32::from_be_bytes(payload[pos + 1..pos + 5].try_into().expect("4 bytes")) as usize;
        pos += 5;
        if len > expected_len.saturating_sub(produced) {
            return Err(ControllerError::decode("codec op overruns frame"));
        }
        match op {
            OP_LITERAL => {
                if pos + len > payload.len() {
                    return Err(ControllerError::decode("truncated literal"));
                }
                pos += len;
            }
            OP_RUN => {
                if pos >= payload.len() {
                    return Err(ControllerError::decode("truncated run"));
                }
                pos += 1;
            }
            other => return Err(ControllerError::decode(format!("unknown codec op {other}"))),
        }
        produced += len;
    }
    if produced != expected_len {
        return Err(ControllerError::decode(format!(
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

fn decompress(payload: &[u8], expected: usize) -> Result<Vec<u8>, ControllerError> {
    let mut out = Vec::with_capacity(expected);
    let mut pos = 0;
    while pos < payload.len() {
        if pos + 5 > payload.len() {
            return Err(ControllerError::decode("truncated codec op"));
        }
        let op = payload[pos];
        let len = u32::from_be_bytes(payload[pos + 1..pos + 5].try_into().unwrap()) as usize;
        pos += 5;
        if len > expected.saturating_sub(out.len()) {
            return Err(ControllerError::decode("codec op overruns frame"));
        }
        match op {
            OP_LITERAL => {
                if pos + len > payload.len() {
                    return Err(ControllerError::decode("truncated literal"));
                }
                out.extend_from_slice(&payload[pos..pos + len]);
                pos += len;
            }
            OP_RUN => {
                if pos >= payload.len() {
                    return Err(ControllerError::decode("truncated run"));
                }
                out.resize(out.len() + len, payload[pos]);
                pos += 1;
            }
            other => return Err(ControllerError::decode(format!("unknown codec op {other}"))),
        }
    }
    if out.len() != expected {
        return Err(ControllerError::decode(format!(
            "decoded {} bytes, expected {expected}",
            out.len()
        )));
    }
    Ok(out)
}

/// Encode a keyframe (agent/mock side; also used by tests).
pub fn encode_keyframe(
    display: DisplayId,
    seq: u64,
    width: u32,
    height: u32,
    bgra: &[u8],
) -> Result<EncodedFrame, ControllerError> {
    if bgra.len() != check_dims(width, height)? {
        return Err(ControllerError::decode(
            "BGRA length does not match dimensions",
        ));
    }
    Ok(EncodedFrame {
        display,
        seq,
        width,
        height,
        keyframe: true,
        base_seq: None,
        codec: CODEC_XOR_RLE,
        payload: compress(bgra),
    })
}

/// Encode a delta against `prev` (same dimensions).
pub fn encode_delta(
    display: DisplayId,
    seq: u64,
    base_seq: u64,
    width: u32,
    height: u32,
    prev: &[u8],
    cur: &[u8],
) -> Result<EncodedFrame, ControllerError> {
    let n = check_dims(width, height)?;
    if prev.len() != n || cur.len() != n {
        return Err(ControllerError::decode(
            "BGRA length does not match dimensions",
        ));
    }
    let mut xor = vec![0u8; n];
    xor_into(&mut xor, cur, prev);
    Ok(EncodedFrame {
        display,
        seq,
        width,
        height,
        keyframe: false,
        base_seq: Some(base_seq),
        codec: CODEC_XOR_RLE,
        payload: compress(&xor),
    })
}

/// Stateful decoder with sequence-gap detection. After a gap (or a
/// delta without its base) it refuses further deltas until a keyframe
/// arrives; the caller should send a keyframe request.
#[derive(Debug, Default)]
struct DisplayDecoder {
    last_seq: Option<u64>,
    width: u32,
    height: u32,
    prev: Vec<u8>,
    needs_keyframe: bool,
    h264: Option<crate::h264_decode::Stream>,
}

impl DisplayDecoder {
    // The H.264 process owns the reference picture. Account for one
    // decoded surface here instead of cloning it into an unused XOR base.
    fn baseline_bytes(&self) -> usize {
        if self.h264.is_some() {
            self.width as usize * self.height as usize * 4
        } else {
            self.prev.len()
        }
    }

    fn invalidate(&mut self) {
        self.needs_keyframe = true;
        self.h264 = None;
        self.prev = Vec::new();
    }
}

/// Stateful decoder with per-display sequence-gap detection
/// (P1-08): interleaved display streams each keep their own seq
/// space and baseline; a gap or resolution/scale change on one
/// display never poisons another. After a gap it refuses further
/// deltas for that display until a keyframe arrives.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    displays: HashMap<DisplayId, DisplayDecoder>,
    pub frames_decoded: u64,
    pub gaps_detected: u64,
    pub keyframes_decoded: u64,
    /// Baselines evicted by the global byte budget (C-04).
    pub baselines_evicted: u64,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn last_seq(&self, display: DisplayId) -> Option<u64> {
        self.displays.get(&display).and_then(|d| d.last_seq)
    }
    pub fn needs_keyframe(&self, display: DisplayId) -> bool {
        self.displays
            .get(&display)
            .is_none_or(|d| d.needs_keyframe || d.last_seq.is_none())
    }
    /// Drop one display's baseline (hot-unplug / geometry change):
    /// its next frame must be a keyframe.
    pub fn forget_display(&mut self, display: DisplayId) {
        self.displays.remove(&display);
    }

    /// Baseline bytes retained across ALL displays (C-04: bounded
    /// by `DECODER_BASELINE_BUDGET_BYTES`, not 16 x 64 MiB).
    pub fn retained_baseline_bytes(&self) -> usize {
        self.displays
            .values()
            .map(DisplayDecoder::baseline_bytes)
            .sum()
    }

    pub fn decode(&mut self, frame: &EncodedFrame) -> Result<DecodedFrame, ControllerError> {
        if frame.codec != CODEC_XOR_RLE && frame.codec != CODEC_H264 {
            return Err(ControllerError::decode(format!(
                "unknown frame codec {}",
                frame.codec
            )));
        }
        let n = check_dims(frame.width, frame.height)?;
        // Peer-controlled display ids (P1-11): cap decoder states
        // like the chunk partials cap (16); each holds a full
        // baseline frame.
        if !self.displays.contains_key(&frame.display) && self.displays.len() >= MAX_DISPLAY_STREAMS
        {
            return Err(ControllerError::decode("too many display streams"));
        }
        let state = self.displays.entry(frame.display).or_default();
        if let Some(last) = state.last_seq {
            if last.checked_add(1) != Some(frame.seq) {
                self.gaps_detected += 1;
                state.invalidate();
                if !frame.keyframe {
                    return Err(ControllerError::FrameGap {
                        expected: last.saturating_add(1),
                        got: frame.seq,
                    });
                }
                // Keyframe resynchronizes after a gap.
            }
        }
        let bgra = if frame.codec == CODEC_H264 {
            h264_picture(state, frame, n).inspect_err(|_| state.invalidate())?
        } else {
            if state.h264.is_some() {
                state.invalidate();
            }
            if frame.keyframe {
                decompress(&frame.payload, n)?
            } else {
                // Validate first (payload errors keep priority,
                // baseline untouched), then apply the diff in
                // place onto the taken baseline: one copy total
                // (the new baseline) instead of diff buffer +
                // collect + clone per frame.
                rle_validate(&frame.payload, n)?;
                if state.needs_keyframe
                    || state.last_seq.is_none()
                    || frame.base_seq != state.last_seq
                    || frame.width != state.width
                    || frame.height != state.height
                {
                    state.needs_keyframe = true;
                    return Err(ControllerError::FrameGap {
                        expected: state.last_seq.map_or(0, |s| s.saturating_add(1)),
                        got: frame.seq,
                    });
                }
                let mut bgra = std::mem::take(&mut state.prev);
                rle_apply_xor(&frame.payload, &mut bgra);
                bgra
            }
        };
        // C-04 global cap: storing this baseline must not push
        // retained baselines over budget, however many displays
        // the peer claims. Evict other displays' baselines (they
        // re-keyframe on their next frame); never refuse the
        // frame just decoded. One maximum frame always fits.
        if frame.codec == CODEC_H264 {
            state.prev = Vec::new();
        }
        let replaced = state.baseline_bytes();
        while self.retained_baseline_bytes() - replaced + bgra.len() > DECODER_BASELINE_BUDGET_BYTES
        {
            let Some(victim) = self
                .displays
                .keys()
                .copied()
                .find(|id| *id != frame.display)
            else {
                break;
            };
            self.displays.remove(&victim);
            self.baselines_evicted += 1;
        }
        let state = self.displays.entry(frame.display).or_default();
        if frame.codec == CODEC_XOR_RLE {
            state.prev = bgra.clone();
        }
        state.width = frame.width;
        state.height = frame.height;
        state.last_seq = Some(frame.seq);
        state.needs_keyframe = false;
        self.frames_decoded += 1;
        if frame.keyframe {
            self.keyframes_decoded += 1;
        }
        Ok(DecodedFrame {
            display: frame.display,
            seq: frame.seq,
            width: frame.width,
            height: frame.height,
            keyframe: frame.keyframe,
            bgra,
        })
    }
}

fn h264_picture(
    state: &mut DisplayDecoder,
    frame: &EncodedFrame,
    expected: usize,
) -> Result<Vec<u8>, ControllerError> {
    let resized = state.width != frame.width || state.height != frame.height;
    if !frame.keyframe
        && (state.needs_keyframe
            || state.h264.is_none()
            || frame.base_seq != state.last_seq
            || resized)
    {
        return Err(ControllerError::FrameGap {
            expected: state.last_seq.map_or(0, |seq| seq.saturating_add(1)),
            got: frame.seq,
        });
    }
    let annex_b = &frame.payload;
    if annex_b.len() > MAX_DESKTOP_ENCODED_BYTES
        || !crate::h264_decode::one_picture(annex_b, frame.keyframe)
    {
        return Err(ControllerError::decode(
            "h264 decode failed: expected exactly one Annex-B picture matching the keyframe flag",
        ));
    }
    if resized {
        state.h264 = None;
    }
    let fail = |reason: String| ControllerError::decode(format!("h264 decode failed: {reason}"));
    let stream = match &mut state.h264 {
        Some(stream) => stream,
        slot @ None => {
            slot.insert(crate::h264_decode::Stream::new(frame.width, frame.height).map_err(fail)?)
        }
    };
    stream
        .picture(annex_b, frame.keyframe, expected)
        .map_err(fail)
}

/// One DESKTOP_FRAME_CHUNK as parsed off the wire (P1-03).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameChunk {
    pub display: DisplayId,
    pub seq: u64,
    pub width: u32,
    pub height: u32,
    pub keyframe: bool,
    pub base_seq: Option<u64>,
    pub codec: u8,
    pub chunk_index: u16,
    pub chunk_count: u16,
    pub total_payload_len: u32,
    pub payload: Vec<u8>,
}

struct PartialFrame {
    display: DisplayId,
    seq: u64,
    width: u32,
    height: u32,
    keyframe: bool,
    base_seq: Option<u64>,
    codec: u8,
    total_payload_len: usize,
    chunks: Vec<Option<Vec<u8>>>,
    received_bytes: usize,
}

/// Reassembles chunked desktop frames under the wire memory budget.
/// At most one partial frame is retained: a chunk for a newer seq
/// discards the incomplete older frame whole (counted in
/// `frames_abandoned`) and the caller must request a keyframe —
/// a partial picture is never fabricated. Headers declaring sizes
/// past the budget are rejected before any allocation.
#[derive(Default)]
pub struct FrameReassembler {
    /// At most one partial per display, bounded display count.
    partials: HashMap<DisplayId, PartialFrame>,
    /// A late retransmission must not allocate a new partial for a frame
    /// already emitted. Bounded by the negotiated display-stream budget.
    completed: HashMap<DisplayId, u64>,
    pub frames_abandoned: u64,
    pub chunks_received: u64,
}

impl FrameReassembler {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn has_partial(&self) -> bool {
        !self.partials.is_empty()
    }
    /// Drop one display's partial (hot-unplug / geometry change).
    pub fn forget_display(&mut self, display: DisplayId) {
        self.partials.remove(&display);
        self.completed.remove(&display);
    }

    /// Partial-frame bytes retained across ALL displays (C-04:
    /// bounded by `REASSEMBLER_BUDGET_BYTES`, not 16 x 72 MiB).
    pub fn retained_bytes(&self) -> usize {
        self.partials.values().map(|p| p.received_bytes).sum()
    }

    /// Feed one chunk. `Ok(Some(frame))` when the frame completes,
    /// `Ok(None)` while more chunks are needed. A chunk whose seq
    /// supersedes an incomplete frame abandons that frame and
    /// returns `FrameGap` for the abandoned seq (the new chunk is
    /// still buffered, so a keyframe retransmission can complete).
    pub fn push(&mut self, chunk: FrameChunk) -> Result<Option<EncodedFrame>, ControllerError> {
        // Validate the header against the unified budget first:
        // dimensions, encoded total, chunk geometry.
        check_dims(chunk.width, chunk.height)?;
        let total = chunk.total_payload_len as usize;
        let count = chunk.chunk_count as usize;
        let index = chunk.chunk_index as usize;
        if total == 0
            || total > MAX_DESKTOP_ENCODED_BYTES
            || count == 0
            || count > MAX_DESKTOP_CHUNKS
            || index >= count
            || chunk.payload.is_empty()
            || chunk.payload.len() > DESKTOP_CHUNK_DATA_MAX_BYTES
            || total.div_ceil(DESKTOP_CHUNK_DATA_MAX_BYTES) != count
        {
            return Err(ControllerError::decode(format!(
                "bad frame chunk header seq {} index {index}/{count} total {total}",
                chunk.seq
            )));
        }
        // Every chunk except the last is full; the last carries the
        // remainder. A short non-final chunk means a corrupt stream.
        let expected_len = if index + 1 < count {
            DESKTOP_CHUNK_DATA_MAX_BYTES
        } else {
            total - DESKTOP_CHUNK_DATA_MAX_BYTES * (count - 1)
        };
        if chunk.payload.len() != expected_len {
            return Err(ControllerError::decode(format!(
                "frame chunk seq {} index {index} len {} != {expected_len}",
                chunk.seq,
                chunk.payload.len()
            )));
        }
        self.chunks_received += 1;
        if self
            .completed
            .get(&chunk.display)
            .is_some_and(|seq| chunk.seq <= *seq)
        {
            return Ok(None);
        }
        if !self.completed.contains_key(&chunk.display)
            && self.completed.len() >= MAX_DISPLAY_STREAMS
        {
            return Err(ControllerError::decode(
                "too many completed display streams",
            ));
        }
        let mut abandoned = None;
        match self.partials.get(&chunk.display) {
            Some(p) if p.seq == chunk.seq => {
                if p.width != chunk.width
                    || p.height != chunk.height
                    || p.keyframe != chunk.keyframe
                    || p.base_seq != chunk.base_seq
                    || p.codec != chunk.codec
                    || p.total_payload_len != total
                    || p.chunks.len() != count
                {
                    return Err(ControllerError::decode(format!(
                        "frame chunk seq {} header disagrees with partial frame",
                        chunk.seq
                    )));
                }
            }
            Some(p) if chunk.seq < p.seq => {
                // Stale chunk from an already-superseded frame.
                return Ok(None);
            }
            Some(p) => {
                abandoned = Some(p.seq);
                self.frames_abandoned += 1;
                self.partials.remove(&chunk.display);
            }
            None => {}
        }
        if !self.partials.contains_key(&chunk.display) && self.partials.len() >= MAX_DISPLAY_STREAMS
        {
            return Err(ControllerError::decode("too many partial display frames"));
        }
        // C-04 global cap: evict other displays' partials
        // (counted abandoned; caller re-keyframes them) rather
        // than retain 16 x 72 MiB. A duplicate chunk adds no
        // bytes and needs no eviction.
        let already = self
            .partials
            .get(&chunk.display)
            .is_some_and(|p| p.chunks.get(index).is_some_and(|c| c.is_some()));
        if !already {
            while self.retained_bytes() + chunk.payload.len() > REASSEMBLER_BUDGET_BYTES {
                let Some(victim) = self
                    .partials
                    .keys()
                    .copied()
                    .find(|id| *id != chunk.display)
                else {
                    break;
                };
                self.partials.remove(&victim);
                self.frames_abandoned += 1;
            }
            if self.retained_bytes() + chunk.payload.len() > REASSEMBLER_BUDGET_BYTES {
                return Err(ControllerError::decode(
                    "partial frame bytes over global media budget",
                ));
            }
        }
        let partial = self
            .partials
            .entry(chunk.display)
            .or_insert_with(|| PartialFrame {
                display: chunk.display,
                seq: chunk.seq,
                width: chunk.width,
                height: chunk.height,
                keyframe: chunk.keyframe,
                base_seq: chunk.base_seq,
                codec: chunk.codec,
                total_payload_len: total,
                chunks: (0..count).map(|_| None).collect(),
                received_bytes: 0,
            });
        if partial.chunks[index].is_none() {
            partial.received_bytes += chunk.payload.len();
            partial.chunks[index] = Some(chunk.payload);
        }
        if partial.received_bytes != total {
            return match abandoned {
                Some(seq) => Err(ControllerError::FrameGap {
                    expected: seq,
                    got: chunk.seq,
                }),
                None => Ok(None),
            };
        }
        let done = self
            .partials
            .remove(&chunk.display)
            .expect("partial present");
        self.completed.insert(done.display, done.seq);
        let mut payload = Vec::with_capacity(total);
        for part in done.chunks {
            payload.extend_from_slice(&part.expect("complete frame has every chunk"));
        }
        debug_assert_eq!(payload.len(), total);
        Ok(Some(EncodedFrame {
            display: done.display,
            seq: done.seq,
            width: done.width,
            height: done.height,
            keyframe: done.keyframe,
            base_seq: done.base_seq,
            codec: done.codec,
            payload,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reassembler_ignores_completed_frame_retransmissions_without_retaining_old_chunks() {
        let raw = frame_bytes(17, 640 * 480 * 4);
        let encoded = encode_keyframe(DisplayId(0), 7, 640, 480, &raw).unwrap();
        let chunks = chunked(&encoded);
        assert!(chunks.len() > 1);
        let mut receiver = FrameReassembler::new();
        for chunk in chunks.iter().cloned() {
            receiver.push(chunk).unwrap();
        }
        assert!(!receiver.has_partial());
        for chunk in chunks.iter().cloned() {
            assert!(
                receiver.push(chunk).unwrap().is_none(),
                "a completed sequence must not be emitted twice"
            );
            assert_eq!(
                receiver.retained_bytes(),
                0,
                "late chunks must not resurrect an old partial allocation"
            );
        }
        // Sequence spaces remain independent between displays.
        let other =
            encode_keyframe(DisplayId(1), 0, 16, 16, &frame_bytes(18, 16 * 16 * 4)).unwrap();
        assert!(receiver.push(chunked(&other).remove(0)).unwrap().is_some());
        receiver.forget_display(DisplayId(0));
        for chunk in chunks {
            receiver.push(chunk).unwrap();
        }
        assert!(!receiver.has_partial());
    }
    fn frame_bytes(seed: u8, n: usize) -> Vec<u8> {
        (0..n).map(|i| seed.wrapping_add((i % 251) as u8)).collect()
    }
    #[test]
    fn keyframe_and_delta_round_trip() {
        let a = frame_bytes(3, 64 * 48 * 4);
        let mut b = a.clone();
        b[100..200].fill(0xAB);
        let mut dec = FrameDecoder::new();
        let d0 = dec
            .decode(&encode_keyframe(DisplayId(0), 0, 64, 48, &a).unwrap())
            .unwrap();
        assert_eq!(d0.bgra, a);
        let d1 = dec
            .decode(&encode_delta(DisplayId(0), 1, 0, 64, 48, &a, &b).unwrap())
            .unwrap();
        assert_eq!(d1.bgra, b);
    }
    #[test]
    fn gap_then_keyframe_recovers() {
        let a = frame_bytes(1, 16 * 16 * 4);
        let mut dec = FrameDecoder::new();
        dec.decode(&encode_keyframe(DisplayId(0), 0, 16, 16, &a).unwrap())
            .unwrap();
        let err = dec
            .decode(&encode_delta(DisplayId(0), 2, 1, 16, 16, &a, &a).unwrap())
            .unwrap_err();
        assert!(matches!(
            err,
            ControllerError::FrameGap {
                expected: 1,
                got: 2
            }
        ));
        assert!(dec.needs_keyframe(DisplayId(0)));
        // Delta after gap still refused even with next seq number.
        assert!(dec
            .decode(&encode_delta(DisplayId(0), 1, 0, 16, 16, &a, &a).unwrap())
            .is_err());
        let d = dec
            .decode(&encode_keyframe(DisplayId(0), 3, 16, 16, &a).unwrap())
            .unwrap();
        assert_eq!(d.bgra, a);
        assert_eq!(dec.gaps_detected, 2);
    }
    #[test]
    fn interleaved_displays_decode_independently() {
        // P1-08: two displays, same seq numbers, different sizes;
        // neither baseline poisons the other, and forgetting one
        // (hot-unplug) forces its next frame to be a keyframe.
        let a = frame_bytes(3, 64 * 48 * 4);
        let b = frame_bytes(9, 32 * 32 * 4);
        let mut dec = FrameDecoder::new();
        let d = dec
            .decode(&encode_keyframe(DisplayId(0), 0, 64, 48, &a).unwrap())
            .unwrap();
        assert_eq!((d.display, d.bgra), (DisplayId(0), a.clone()));
        let d = dec
            .decode(&encode_keyframe(DisplayId(2), 0, 32, 32, &b).unwrap())
            .unwrap();
        assert_eq!((d.display, d.bgra), (DisplayId(2), b.clone()));
        let mut a2 = a.clone();
        a2[0] ^= 0xFF;
        let d = dec
            .decode(&encode_delta(DisplayId(0), 1, 0, 64, 48, &a, &a2).unwrap())
            .unwrap();
        assert_eq!(d.bgra, a2);
        dec.forget_display(DisplayId(2));
        assert!(dec.needs_keyframe(DisplayId(2)));
        assert!(!dec.needs_keyframe(DisplayId(0)));
        assert!(dec
            .decode(&encode_delta(DisplayId(2), 1, 0, 32, 32, &b, &b).unwrap())
            .is_err());
    }

    #[test]
    fn decoder_baselines_globally_capped_c04() {
        // C-04: 16 displays x 64 MiB baselines was ~1 GiB. Feed
        // 16 MiB keyframes (2048x2048) on many displays: retained
        // baselines must stay within the global budget, evicting
        // other displays instead of growing without bound.
        let (w, h) = (2048u32, 2048u32);
        let bgra = vec![0u8; (w * h * 4) as usize];
        let mut dec = FrameDecoder::new();
        for id in 0..16u32 {
            let frame = encode_keyframe(DisplayId(id), 0, w, h, &bgra).unwrap();
            dec.decode(&frame).unwrap();
            assert!(
                dec.retained_baseline_bytes() <= DECODER_BASELINE_BUDGET_BYTES,
                "retained {} over budget after display {id}",
                dec.retained_baseline_bytes()
            );
        }
        assert!(dec.baselines_evicted > 0, "eviction must engage");
        // The most recent display still decodes deltas.
        let delta = encode_delta(DisplayId(15), 1, 0, w, h, &bgra, &bgra).unwrap();
        assert!(dec.decode(&delta).is_ok());
    }

    #[test]
    fn reassembler_partials_globally_capped_c04() {
        // C-04: 16 partials x 72 MiB was >1 GiB. Each display
        // declares a 72 MiB frame and sends 65 full chunks
        // (~32.5 MiB); retained bytes must stay within budget by
        // evicting other displays' partials.
        let total = MAX_DESKTOP_ENCODED_BYTES;
        let count = total.div_ceil(DESKTOP_CHUNK_DATA_MAX_BYTES) as u16;
        let mut re = FrameReassembler::new();
        for id in 0..4u32 {
            for index in 0..65u16 {
                let chunk = FrameChunk {
                    display: DisplayId(id),
                    seq: 0,
                    width: 64,
                    height: 48,
                    keyframe: true,
                    base_seq: None,
                    codec: CODEC_XOR_RLE,
                    chunk_index: index,
                    chunk_count: count,
                    total_payload_len: total as u32,
                    payload: vec![0u8; DESKTOP_CHUNK_DATA_MAX_BYTES],
                };
                assert!(re.push(chunk).unwrap().is_none());
                assert!(
                    re.retained_bytes() <= REASSEMBLER_BUDGET_BYTES,
                    "retained {} over budget",
                    re.retained_bytes()
                );
            }
        }
        assert!(re.frames_abandoned > 0, "eviction must engage");
    }

    #[test]
    fn corrupt_payload_rejected() {
        let mut f = encode_keyframe(DisplayId(0), 0, 16, 16, &frame_bytes(9, 16 * 16 * 4)).unwrap();
        f.payload.truncate(4);
        assert!(FrameDecoder::new().decode(&f).is_err());
    }

    fn chunked(frame: &EncodedFrame) -> Vec<FrameChunk> {
        let total = frame.payload.len();
        let count = total.div_ceil(DESKTOP_CHUNK_DATA_MAX_BYTES);
        frame
            .payload
            .chunks(DESKTOP_CHUNK_DATA_MAX_BYTES)
            .enumerate()
            .map(|(i, part)| FrameChunk {
                display: frame.display,
                seq: frame.seq,
                width: frame.width,
                height: frame.height,
                keyframe: frame.keyframe,
                base_seq: frame.base_seq,
                codec: frame.codec,
                chunk_index: i as u16,
                chunk_count: count as u16,
                total_payload_len: total as u32,
                payload: part.to_vec(),
            })
            .collect()
    }

    #[test]
    fn large_frame_chunk_round_trip() {
        // Noise-like content: RLE cannot shrink it, encoded payload
        // exceeds one chunk (640x480x4 = 1.2 MiB raw).
        let (w, h) = (640, 480);
        let mut state = 0x1234_5678u32;
        let bgra: Vec<u8> = (0..w * h * 4)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        let frame = encode_keyframe(DisplayId(0), 0, w, h, &bgra).unwrap();
        assert!(frame.payload.len() > DESKTOP_CHUNK_DATA_MAX_BYTES);
        let chunks = chunked(&frame);
        assert!(chunks.len() >= 2);
        let mut re = FrameReassembler::new();
        let mut done = None;
        // Out-of-order delivery still reassembles.
        for chunk in chunks.into_iter().rev() {
            if let Some(f) = re.push(chunk).unwrap() {
                done = Some(f);
            }
        }
        let done = done.expect("frame completes");
        assert_eq!(done.payload, frame.payload);
        let decoded = FrameDecoder::new().decode(&done).unwrap();
        assert_eq!(decoded.bgra, bgra);
    }

    #[test]
    fn lost_chunk_abandons_frame_and_keyframe_recovers() {
        let a = frame_bytes(5, 64 * 48 * 4);
        let big = encode_keyframe(DisplayId(0), 0, 64, 48, &a).unwrap();
        // Force multi-chunk geometry by hand: split payload in two
        // full-size pieces is impossible here, so use a real large
        // frame instead.
        drop(big);
        let (w, h) = (640, 480);
        let mut state = 0x9e37_79b9u32;
        let bgra: Vec<u8> = (0..w * h * 4)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        let frame0 = encode_keyframe(DisplayId(0), 0, w, h, &bgra).unwrap();
        let chunks = chunked(&frame0);
        assert!(chunks.len() >= 2);
        let mut re = FrameReassembler::new();
        let mut dec = FrameDecoder::new();
        // All but the last chunk arrive; nothing is delivered.
        for chunk in &chunks[..chunks.len() - 1] {
            assert!(re.push(chunk.clone()).unwrap().is_none());
        }
        assert!(re.has_partial());
        // Next frame (keyframe, seq 1) supersedes: gap surfaces,
        // partial discarded whole, no fabricated picture.
        let frame1 = encode_keyframe(DisplayId(0), 1, w, h, &bgra).unwrap();
        let chunks1 = chunked(&frame1);
        let err = re.push(chunks1[0].clone()).unwrap_err();
        assert!(matches!(
            err,
            ControllerError::FrameGap {
                expected: 0,
                got: 1
            }
        ));
        assert_eq!(re.frames_abandoned, 1);
        let mut done = None;
        for chunk in &chunks1[1..] {
            if let Some(f) = re.push(chunk.clone()).unwrap() {
                done = Some(f);
            }
        }
        let decoded = dec.decode(&done.expect("keyframe completes")).unwrap();
        assert_eq!(decoded.bgra, bgra);
        assert!(!dec.needs_keyframe(DisplayId(0)));
    }

    #[test]
    fn resolution_change_rebuilds_baseline() {
        let a = frame_bytes(2, 64 * 48 * 4);
        let b = frame_bytes(7, 32 * 32 * 4);
        let mut dec = FrameDecoder::new();
        dec.decode(&encode_keyframe(DisplayId(0), 0, 64, 48, &a).unwrap())
            .unwrap();
        // Delta at new dimensions against the old baseline: refused.
        assert!(dec
            .decode(&encode_delta(DisplayId(0), 1, 0, 32, 32, &b, &b).unwrap())
            .is_err());
        assert!(dec.needs_keyframe(DisplayId(0)));
        // Keyframe at new dimensions rebuilds the baseline.
        let d = dec
            .decode(&encode_keyframe(DisplayId(0), 2, 32, 32, &b).unwrap())
            .unwrap();
        assert_eq!(d.bgra, b);
        let mut b2 = b.clone();
        b2[0] ^= 0xFF;
        let d = dec
            .decode(&encode_delta(DisplayId(0), 3, 2, 32, 32, &b, &b2).unwrap())
            .unwrap();
        assert_eq!(d.bgra, b2);
    }

    #[test]
    fn chunk_header_over_budget_rejected_before_alloc() {
        let mut re = FrameReassembler::new();
        let chunk = FrameChunk {
            display: DisplayId(0),
            seq: 0,
            width: 640,
            height: 480,
            keyframe: true,
            base_seq: None,
            codec: CODEC_XOR_RLE,
            chunk_index: 0,
            chunk_count: (MAX_DESKTOP_CHUNKS + 1) as u16,
            total_payload_len: (MAX_DESKTOP_ENCODED_BYTES + 1) as u32,
            payload: vec![0u8; DESKTOP_CHUNK_DATA_MAX_BYTES],
        };
        assert!(re.push(chunk).is_err());
        assert!(!re.has_partial());
    }

    #[test]
    fn h264_payload_that_is_not_annex_b_is_not_a_picture() {
        let mut dec = FrameDecoder::new();
        let err = dec
            .decode(&EncodedFrame {
                display: DisplayId(0),
                seq: 0,
                width: 16,
                height: 16,
                keyframe: true,
                base_seq: None,
                codec: CODEC_H264,
                payload: b"not-an-access-unit".to_vec(),
            })
            .expect_err("garbage is not a picture");
        let message = err.to_string();
        assert!(message.contains("h264"), "{message}");
        assert!(dec.needs_keyframe(DisplayId(0)));
    }

    #[test]
    fn h264_roundtrip_or_explicit_decoder_absence() {
        let width = 32u32;
        let height = 24u32;
        let red = [0u8, 0, 255, 255].repeat((width * height) as usize);
        let green = [0u8, 255, 0, 255].repeat((width * height) as usize);
        let encoded = encode_two_h264_frames(width, height, &red, &green);
        let Ok((idr, delta)) = encoded else {
            let message = encoded.expect_err("probe error");
            assert!(
                message.contains("ffmpeg executable not found")
                    || message.contains("h264 decoder unavailable")
                    || message.contains("cannot execute ffmpeg"),
                "{message}"
            );
            return;
        };
        let mut dec = FrameDecoder::new();
        let first = dec
            .decode(&EncodedFrame {
                display: DisplayId(0),
                seq: 0,
                width,
                height,
                keyframe: true,
                base_seq: None,
                codec: CODEC_H264,
                payload: idr.clone(),
            })
            .expect("idr");
        assert_eq!(first.bgra.len(), red.len());
        assert!(channel_close(&first.bgra, &red, 8), "red picture drifted");
        let second = dec
            .decode(&EncodedFrame {
                display: DisplayId(0),
                seq: 1,
                width,
                height,
                keyframe: false,
                base_seq: Some(0),
                codec: CODEC_H264,
                payload: delta.clone(),
            })
            .expect("delta");
        assert!(
            channel_close(&second.bgra, &green, 8),
            "green picture drifted"
        );
        assert!(
            !channel_close(&second.bgra, &red, 8),
            "delta decoded as the previous picture"
        );
        let display = DisplayId(0);
        assert_eq!(dec.retained_baseline_bytes(), red.len());
        assert!(dec.displays[&display].prev.is_empty());
        let key = |seq| EncodedFrame {
            display,
            seq,
            width,
            height,
            keyframe: true,
            base_seq: None,
            codec: CODEC_H264,
            payload: idr.clone(),
        };
        let predicted = |seq, base| EncodedFrame {
            display,
            seq,
            width,
            height,
            keyframe: false,
            base_seq: Some(base),
            codec: CODEC_H264,
            payload: delta.clone(),
        };
        let wrong_base = predicted(2, 0);
        assert!(matches!(
            dec.decode(&wrong_base),
            Err(ControllerError::FrameGap { .. })
        ));
        assert!(dec.needs_keyframe(display));
        assert!(dec.displays[&display].h264.is_none());
        assert_eq!(dec.retained_baseline_bytes(), 0);
        assert!(dec.decode(&predicted(2, 1)).is_err());
        assert!(channel_close(&dec.decode(&key(3)).unwrap().bgra, &red, 8));
        assert!(channel_close(&dec.decode(&key(4)).unwrap().bgra, &red, 8));
        assert!(channel_close(
            &dec.decode(&predicted(5, 4)).unwrap().bgra,
            &green,
            8
        ));
        assert!(dec.decode(&predicted(7, 6)).is_err());
        assert!(dec.displays[&display].h264.is_none());
        assert!(dec.decode(&key(8)).is_ok());
        let mut resize = predicted(9, 8);
        resize.width *= 2;
        assert!(dec.decode(&resize).is_err());
        assert!(dec.needs_keyframe(display));
        let mut two = key(10);
        two.payload.extend_from_slice(&delta);
        assert!(dec.decode(&two).is_err());
        assert!(dec.decode(&key(11)).is_ok());
        dec.forget_display(display);
        assert_eq!(dec.retained_baseline_bytes(), 0);
        assert!(dec.decode(&predicted(12, 11)).is_err());
        let decoder = crate::h264_decode::selected_decoder().expect("decoder selected");
        if decoder != "h264" {
            assert!(
                matches!(decoder, "h264_cuvid" | "h264_qsv" | "h264_v4l2m2m"),
                "unexpected decoder {decoder}"
            );
        }
    }

    fn channel_close(got: &[u8], want: &[u8], tol: u8) -> bool {
        got.len() == want.len()
            && got
                .chunks(4)
                .zip(want.chunks(4))
                .all(|(g, w)| g.iter().zip(w).take(3).all(|(a, b)| a.abs_diff(*b) <= tol))
    }

    fn encode_two_h264_frames(
        width: u32,
        height: u32,
        first: &[u8],
        second: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        use std::io::{Read, Write};
        use std::process::{Command, Stdio};
        use std::thread;
        use std::time::{Duration, Instant};
        let program = std::env::var("QFCORE_FFMPEG").unwrap_or_else(|_| "ffmpeg".into());
        let size = format!("{width}x{height}");
        let mut child = Command::new(&program)
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-nostdin",
                "-f",
                "rawvideo",
                "-pix_fmt",
                "bgra",
                "-video_size",
                &size,
                "-framerate",
                "30",
                "-i",
                "pipe:0",
                "-an",
                "-c:v",
                "libx264",
                "-preset",
                "ultrafast",
                "-tune",
                "zerolatency",
                "-bf",
                "0",
                "-g",
                "30",
                "-x264-params",
                "aud=1:repeat-headers=1:scenecut=0:keyint=30:min-keyint=30",
                "-frames:v",
                "2",
                "-f",
                "h264",
                "pipe:1",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    "ffmpeg executable not found".into()
                } else {
                    format!("cannot execute ffmpeg: {error}")
                }
            })?;
        let mut stdin = child.stdin.take().ok_or("stdin")?;
        let stdout = child.stdout.take().ok_or("stdout")?;
        let stderr = child.stderr.take().ok_or("stderr")?;
        let mut payload = Vec::with_capacity(first.len() + second.len());
        payload.extend_from_slice(first);
        payload.extend_from_slice(second);
        let writer = thread::spawn(move || {
            let _ = stdin.write_all(&payload);
            let _ = stdin.flush();
        });
        let reader = thread::spawn(move || {
            let mut stdout = stdout;
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = stdout.read(&mut buf) {
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            out
        });
        let err_reader = thread::spawn(move || {
            let mut stderr = stderr;
            let mut out = Vec::new();
            let mut buf = [0u8; 512];
            while let Ok(n) = stderr.read(&mut buf) {
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            out
        });
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if start.elapsed() > Duration::from_secs(4) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("timed out waiting for ffmpeg".into());
                }
                Ok(None) => thread::sleep(Duration::from_millis(15)),
                Err(error) => return Err(format!("wait failed: {error}")),
            }
        }
        let _ = writer.join();
        let collected = reader.join().map_err(|_| "reader panicked".to_string())?;
        let err = err_reader.join().unwrap_or_default();
        split_annex_b_frames(&collected).map_err(|detail| {
            let note = String::from_utf8_lossy(&err);
            format!("{detail} ({})", note.trim())
        })
    }

    fn split_annex_b_frames(data: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let mut starts = Vec::new();
        let mut i = 0;
        while i + 4 < data.len() {
            if data[i..i + 4] == [0, 0, 0, 1] && data[i + 4] & 0x1f == 9 {
                starts.push(i);
                i += 4;
            } else {
                i += 1;
            }
        }
        if starts.len() < 2 {
            return Err(format!(
                "expected two Annex-B access units, found {}",
                starts.len()
            ));
        }
        let first = data[starts[0]..starts[1]].to_vec();
        let second = data[starts[1]..].to_vec();
        Ok((first, second))
    }
}

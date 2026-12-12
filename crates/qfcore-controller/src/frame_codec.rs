//! Desktop frame codec: XOR-delta + op-RLE over BGRA (codec 1).
//!
//! The unified QFCT codec-1 payload, identical to the agent encoder
//! (`qfcore-agent` codec): a sequence of ops
//! `0x00 <len:u32 BE> <literal bytes>` or `0x01 <len:u32 BE> <byte>`
//! (run). Keyframes encode the packed BGRA directly; delta frames
//! encode `current XOR previous`. Correctness-first, lossless; not a
//! video codec. TODO(codec): tile-based or real video encoding for
//! frames whose encoded form exceeds the 1 MiB transport cap.

use crate::ControllerError;

pub const CODEC_XOR_RLE: u8 = 1;
/// Upper bound on decoded BGRA size (64 MiB) checked before allocation.
pub const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedFrame {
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

fn compress(data: &[u8]) -> Vec<u8> {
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
            other => {
                return Err(ControllerError::decode(format!(
                    "unknown codec op {other}"
                )))
            }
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
    let xor: Vec<u8> = prev.iter().zip(cur).map(|(a, b)| a ^ b).collect();
    Ok(EncodedFrame {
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
pub struct FrameDecoder {
    last_seq: Option<u64>,
    width: u32,
    height: u32,
    prev: Vec<u8>,
    needs_keyframe: bool,
    pub frames_decoded: u64,
    pub gaps_detected: u64,
    pub keyframes_decoded: u64,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn last_seq(&self) -> Option<u64> {
        self.last_seq
    }
    pub fn needs_keyframe(&self) -> bool {
        self.needs_keyframe || self.last_seq.is_none()
    }

    pub fn decode(&mut self, frame: &EncodedFrame) -> Result<DecodedFrame, ControllerError> {
        if frame.codec != CODEC_XOR_RLE {
            return Err(ControllerError::decode(format!(
                "unknown frame codec {}",
                frame.codec
            )));
        }
        let n = check_dims(frame.width, frame.height)?;
        if let Some(last) = self.last_seq {
            if frame.seq != last + 1 {
                self.gaps_detected += 1;
                if !frame.keyframe {
                    self.needs_keyframe = true;
                    return Err(ControllerError::FrameGap {
                        expected: last + 1,
                        got: frame.seq,
                    });
                }
                // Keyframe resynchronizes after a gap.
            }
        }
        let xor = decompress(&frame.payload, n)?;
        let bgra = if frame.keyframe {
            xor
        } else {
            if self.needs_keyframe
                || self.last_seq.is_none()
                || frame.base_seq != self.last_seq
                || frame.width != self.width
                || frame.height != self.height
            {
                self.needs_keyframe = true;
                return Err(ControllerError::FrameGap {
                    expected: self.last_seq.map_or(0, |s| s + 1),
                    got: frame.seq,
                });
            }
            self.prev.iter().zip(&xor).map(|(a, b)| a ^ b).collect()
        };
        self.prev = bgra.clone();
        self.width = frame.width;
        self.height = frame.height;
        self.last_seq = Some(frame.seq);
        self.needs_keyframe = false;
        self.frames_decoded += 1;
        if frame.keyframe {
            self.keyframes_decoded += 1;
        }
        Ok(DecodedFrame {
            seq: frame.seq,
            width: frame.width,
            height: frame.height,
            keyframe: frame.keyframe,
            bgra,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            .decode(&encode_keyframe(0, 64, 48, &a).unwrap())
            .unwrap();
        assert_eq!(d0.bgra, a);
        let d1 = dec
            .decode(&encode_delta(1, 0, 64, 48, &a, &b).unwrap())
            .unwrap();
        assert_eq!(d1.bgra, b);
    }
    #[test]
    fn gap_then_keyframe_recovers() {
        let a = frame_bytes(1, 16 * 16 * 4);
        let mut dec = FrameDecoder::new();
        dec.decode(&encode_keyframe(0, 16, 16, &a).unwrap())
            .unwrap();
        let err = dec
            .decode(&encode_delta(2, 1, 16, 16, &a, &a).unwrap())
            .unwrap_err();
        assert!(matches!(
            err,
            ControllerError::FrameGap {
                expected: 1,
                got: 2
            }
        ));
        assert!(dec.needs_keyframe());
        // Delta after gap still refused even with next seq number.
        assert!(dec
            .decode(&encode_delta(1, 0, 16, 16, &a, &a).unwrap())
            .is_err());
        let d = dec
            .decode(&encode_keyframe(3, 16, 16, &a).unwrap())
            .unwrap();
        assert_eq!(d.bgra, a);
        assert_eq!(dec.gaps_detected, 2);
    }
    #[test]
    fn corrupt_payload_rejected() {
        let mut f = encode_keyframe(0, 16, 16, &frame_bytes(9, 16 * 16 * 4)).unwrap();
        f.payload.truncate(4);
        assert!(FrameDecoder::new().decode(&f).is_err());
    }
}

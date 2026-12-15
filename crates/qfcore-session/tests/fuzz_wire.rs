//! Deterministic seeded fuzzing of the QFCT v1 frame parser.
//!
//! This file is a fixed-seed xorshift64* oracle. It is not
//! libFuzzer and it is not coverage-guided. The shared invariant
//! function is [`qfcore_session::fuzz_oracle::exercise_wire`], which
//! the `fuzz/` package calls from libFuzzer when that engine is
//! actually built. A run of this file must not be recorded as a
//! libFuzzer pass.
//!
//! No new dependency family: a fixed-seed xorshift64* drives
//! (a) pure random buffers, (b) mutations of valid frames
//! (bit flips, truncation, extension, length-field corruption),
//! (c) structured headers with hostile length prefixes.
//! Invariants under test: the parser never panics, never
//! allocates beyond the input buffer, unknown/reserved types and
//! version mismatches are always rejected, and any frame that
//! parses re-validates under `validate_tag_payload` with its own
//! type as tag. Iteration count scales via QFCORE_FUZZ_ITERS.

use qfcore_session::wire::{
    decode_clipboard_file_list, is_known_type, read_audio_config, validate_clipboard_payload,
    InputReceipt, Reader, Writer, MAGIC, VERSION,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn iters() -> usize {
    std::env::var("QFCORE_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v: &usize| *v > 0)
        .unwrap_or(20_000)
}

fn exercise(buf: &[u8]) -> bool {
    qfcore_session::fuzz_oracle::exercise_wire(buf)
}

fn valid_frames() -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    for kind in 1..=47u8 {
        if !is_known_type(kind) {
            continue;
        }
        let mut w = Writer::new(kind);
        w.u64(7).str("probe").bytes(&[1, 2, 3]).bool(true);
        frames.push(w.finish());
    }
    frames.push(InputReceipt::executed(3, 9).encode());
    frames.push(InputReceipt::rejected(3, 9, "POLICY_DENIED", "no").encode());
    frames
}

#[test]
fn fuzz_random_buffers_never_panic() {
    let mut rng = Rng(0x51ab_3f9d_77c2_0001);
    let mut parsed = 0usize;
    for _ in 0..iters() {
        let len = rng.below(300);
        let mut buf = rng.bytes(len);
        // Bias half the corpus toward a valid header so the field
        // readers, not just the magic check, get fuzzed.
        if len >= 6 && rng.below(2) == 0 {
            buf[0..4].copy_from_slice(MAGIC);
            buf[4] = VERSION;
            buf[5] = rng.next() as u8;
        }
        if exercise(&buf) {
            parsed += 1;
        }
    }
    assert!(parsed > 0, "biased corpus never produced a header");
}

#[test]
fn fuzz_mutated_valid_frames() {
    let frames = valid_frames();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..iters() {
        let mut buf = frames[rng.below(frames.len())].clone();
        match rng.below(5) {
            0 => {
                // Bit flips.
                for _ in 0..1 + rng.below(8) {
                    if !buf.is_empty() {
                        let i = rng.below(buf.len());
                        buf[i] ^= 1 << rng.below(8);
                    }
                }
            }
            1 => buf.truncate(rng.below(buf.len() + 1)),
            2 => {
                let n = rng.below(64);
                let extra = rng.bytes(n);
                buf.extend(extra);
            }
            3 => {
                // Corrupt a 4-byte window (length prefixes live here).
                if buf.len() >= 10 {
                    let i = 6 + rng.below(buf.len() - 9);
                    buf[i..i + 4].copy_from_slice(&(rng.next() as u32).to_be_bytes());
                }
            }
            _ => {
                // Header attacks: version / type / magic.
                if buf.len() >= 6 {
                    let i = rng.below(6);
                    buf[i] = rng.next() as u8;
                }
            }
        }
        exercise(&buf);
    }
}

#[test]
fn fuzz_hostile_length_prefixes() {
    // A length prefix claiming far more than the buffer holds must
    // be a truncation error, never a giant allocation attempt.
    for claimed in [u32::MAX, 1 << 30, 1 << 24, 65_537] {
        let mut w = Writer::new(1);
        w.u32(claimed);
        let buf = w.finish();
        let (_, mut reader) = Reader::new(&buf).expect("header");
        assert!(reader.bytes().is_err());
        let (_, mut reader) = Reader::new(&buf).expect("header");
        assert!(reader.str().is_err());
        let (_, mut reader) = Reader::new(&buf).expect("header");
        assert!(reader.capabilities().is_err());
        let (_, mut reader) = Reader::new(&buf).expect("header");
        assert!(reader.displays().is_err());
    }
}

#[test]
fn fuzz_clipboard_and_audio_payloads() {
    let mut rng = Rng(0x243f_6a88_85a3_08d3);
    for _ in 0..iters() / 4 {
        let len = rng.below(600);
        let buf = rng.bytes(len);
        for format in [0u8, 1, 2, 3, 4, 255] {
            let _ = validate_clipboard_payload(format, &buf);
        }
        if let Ok(paths) = decode_clipboard_file_list(&buf) {
            assert!(paths.len() <= 256);
            assert!(paths.iter().all(|p| p.len() <= 4096));
        }
        // Audio config reader over a fuzzed QFCT body.
        let mut frame = Vec::new();
        frame.extend_from_slice(MAGIC);
        frame.push(VERSION);
        frame.push(41);
        frame.extend_from_slice(&buf);
        if let Ok((_, mut reader)) = Reader::new(&frame) {
            // read_audio_config is a pure decoder; validate() is
            // the semantic gate and must reject hostile values
            // without panicking.
            if let Ok(config) = read_audio_config(&mut reader) {
                let _ = config.validate();
            }
        }
        // InputReceipt decode over fuzzed bodies.
        let mut frame = Vec::new();
        frame.extend_from_slice(MAGIC);
        frame.push(VERSION);
        frame.push(47);
        frame.extend_from_slice(&buf);
        if let Ok((_, mut reader)) = Reader::new(&frame) {
            let _ = InputReceipt::decode(&mut reader);
        }
    }
}

#[test]
fn fuzz_every_truncation_of_valid_frames() {
    for frame in valid_frames() {
        for cut in 0..frame.len() {
            exercise(&frame[..cut]);
        }
        // Trailing garbage after a complete frame: header parses,
        // finish() must reject (checked inside exercise drain is
        // best-effort, so assert explicitly here).
        let mut extended = frame.clone();
        extended.push(0xAB);
        if let Ok((_, reader)) = Reader::new(&extended) {
            assert!(reader.finish().is_err(), "trailing byte accepted");
        }
    }
}

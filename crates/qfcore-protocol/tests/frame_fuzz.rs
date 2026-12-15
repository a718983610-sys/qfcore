//! Panic-freedom of the frame parser under mutated inputs.
//!
//! This is a deterministic mutational harness (fixed seed, bounded
//! iterations), not a coverage-guided libFuzzer campaign and not a
//! claim that every wire bug has been found. A panic fails the test
//! with the seed and the length that produced it.

use std::panic::{catch_unwind, AssertUnwindSafe};

use qfcore_protocol::frame::parse_frame_bytes;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for chunk in out.chunks_mut(8) {
            let value = self.next().to_le_bytes();
            for (slot, byte) in chunk.iter_mut().zip(value) {
                *slot = byte;
            }
        }
        out
    }
}

#[test]
fn frame_parser_does_not_panic_on_mutated_inputs() {
    const SEED: u64 = 0x5146_636f_7265_2026;
    const ITERATIONS: usize = 8_000;
    let mut rng = Rng(SEED);
    let mut interesting: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0, 0, 0, 0],
        vec![0xff, 0xff, 0xff, 0xff],
        vec![0, 0, 0, 1, 0],
        vec![0, 0, 0x01, 0x00],
    ];
    for _ in 0..32 {
        let len = (rng.next() as usize % 64) + 1;
        interesting.push(rng.bytes(len));
    }
    for case in &interesting {
        exercise(SEED, case);
    }
    for i in 0..ITERATIONS {
        let len = (rng.next() as usize) % 512;
        let mut bytes = rng.bytes(len);
        if !bytes.is_empty() && rng.next().is_multiple_of(5) {
            let at = (rng.next() as usize) % bytes.len();
            bytes[at] ^= 1 << (rng.next() % 8);
        }
        if bytes.len() >= 4 && rng.next().is_multiple_of(7) {
            let declared = (rng.next() as u32).to_be_bytes();
            bytes[..4].copy_from_slice(&declared);
        }
        exercise(SEED.wrapping_add(i as u64), &bytes);
    }
}

fn exercise(seed: u64, bytes: &[u8]) {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let _ = parse_frame_bytes(bytes);
    }));
    assert!(
        result.is_ok(),
        "frame parser panicked at seed {seed:#x}, len {}",
        bytes.len()
    );
}

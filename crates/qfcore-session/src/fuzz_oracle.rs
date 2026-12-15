//! Coverage entry for the QFCT parser.
//!
//! [`exercise_wire`] is what a coverage-guided engine calls. The
//! seeded xorshift loop in `tests/fuzz_wire.rs` is a separate
//! oracle and is not libFuzzer. Panics here are invariant failures.

use crate::wire::{is_known_type, validate_tag_payload, Reader, MAGIC, VERSION};

/// Exercise every public decode surface on one candidate buffer.
/// Returns true when the QFCT header itself parsed.
pub fn exercise_wire(buf: &[u8]) -> bool {
    for tag in [0u16, 1, 8, 47, 48, 100, 101, 200, u16::MAX] {
        let _ = validate_tag_payload(tag, buf);
    }
    let Ok((kind, mut reader)) = Reader::new(buf) else {
        if buf.len() >= 6 && &buf[0..4] == MAGIC {
            assert!(
                validate_tag_payload(u16::from(buf[5]), buf).is_err(),
                "header rejected by Reader but accepted by tag validation: {buf:02x?}"
            );
        }
        return false;
    };
    assert!(is_known_type(kind), "unknown type {kind} parsed");
    assert_eq!(buf[4], VERSION);
    assert!(
        validate_tag_payload(u16::from(kind), buf).is_ok(),
        "parsed frame fails own-tag validation"
    );
    let mut step = 0usize;
    loop {
        let before = buf.len();
        let result = match step % 8 {
            0 => reader.u8().map(|_| ()),
            1 => reader.bool().map(|_| ()),
            2 => reader.u32().map(|_| ()),
            3 => reader.u64().map(|_| ()),
            4 => reader.bytes().map(|v| assert!(v.len() <= before)),
            5 => reader.str().map(|s| assert!(s.len() <= before)),
            6 => reader.capabilities().map(|c| assert!(c.len() <= 16)),
            _ => reader.displays().map(|d| assert!(d.len() <= 64)),
        };
        step += 1;
        if result.is_err() || step > 512 {
            break;
        }
    }
    let _ = reader.finish();
    true
}

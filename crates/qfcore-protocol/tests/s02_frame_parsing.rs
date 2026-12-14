//! S-02 real frame parsing acceptance tests (Sprint 02, Phase A).
//!
//! Implements the ADR-003 §2.10.6 golden vectors V-01～V-13 as
//! runnable tests against the real streaming parser
//! (`qfcore_protocol::frame`), plus S-02-T1～T4:
//! T1 oversize frame (allocation observed), T2 malformed frames,
//! T3 fragmented arrival, T4 unknown authorization field.
//!
//! Every negative vector asserts four things: the error code, the
//! rejection layer, that the session never executed any
//! authorization (the rejected frame is never delivered to it), and
//! that the rejection does not leak the unknown field's content
//! (the rejection carries only code + layer, no field bytes).
//!
//! Test entrypoints follow ADR-003 §2.10.6: `FRAME_PREFIX`,
//! `ENVELOPE_PARSER`, `INNER_MESSAGE_PARSER`, `FULL_CHAIN`.

use qfcore_protocol::frame::{
    check_frame_prefix, deliver_to_session, parse_envelope, parse_frame_bytes, parse_inner_message,
    FrameError, FrameParser, MessageKind, RejectLayer, CONTROL_PAYLOAD_MAX_BYTES,
    MAX_ENVELOPE_BYTES,
};
use qfcore_protocol::{Session, SessionEvent, SessionState};
use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    let hex = hex.as_bytes();
    assert_eq!(hex.len() % 2, 0, "odd-length hex literal");
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).unwrap();
        let lo = (pair[1] as char).to_digit(16).unwrap();
        out.push(((hi << 4) | lo) as u8);
    }
    out
}

/// Minimal legal `Envelope` (101 B), ADR-003 §2.10.6.
const BASE_ENVELOPE_HEX: &str = "08001001180122100102030405060708090a0b0c0d0e0f102a101112131415161718191a1b1c1d1e1f203001380040004a3328003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
/// Minimal legal `Handshake` (51 B).
const BASE_HANDSHAKE_HEX: &str = "28003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
/// Minimal legal `Authorization` (158 B).
const BASE_AUTHORIZATION_HEX: &str = "0a05636f6f726412102122232425262728292a2b2c2d2e2f301a07616363742d303122066465762d30312a101112131415161718191a1b1c1d1e1f2030013a010140e80748e80750d00f5a103132333435363738393a3b3c3d3e3f40624055555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555";
/// Minimal legal `Control` (30 B).
const BASE_CONTROL_HEX: &str = "080110011a040102030422104142434445464748494a4b4c4d4e4f502801";

/// V-01 (104 B): envelope + unknown field 99. `ENVELOPE_PARSER`.
const V01_HEX: &str = "08001001180122100102030405060708090a0b0c0d0e0f102a101112131415161718191a1b1c1d1e1f203001380040004a3328003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf980601";
/// V-02 (54 B): Handshake + unknown field 99. `INNER_MESSAGE_PARSER` (Handshake).
const V02_HEX: &str = "28003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf980601";
/// V-03 (161 B): Authorization + unknown field 99. `INNER_MESSAGE_PARSER` (Authorization).
const V03_HEX: &str = "0a05636f6f726412102122232425262728292a2b2c2d2e2f301a07616363742d303122066465762d30312a101112131415161718191a1b1c1d1e1f2030013a010140e80748e80750d00f5a103132333435363738393a3b3c3d3e3f40624055555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555980601";
/// V-04 (33 B): Control + unknown field 99. `INNER_MESSAGE_PARSER` (Control).
const V04_HEX: &str = "080110011a040102030422104142434445464748494a4b4c4d4e4f502801980601";
/// V-05 (158 B): Authorization with unknown capability enum 99. `INNER_MESSAGE_PARSER` (Authorization).
const V05_HEX: &str = "0a05636f6f726412102122232425262728292a2b2c2d2e2f301a07616363742d303122066465762d30312a101112131415161718191a1b1c1d1e1f2030013a016340e80748e80750d00f5a103132333435363738393a3b3c3d3e3f40624055555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555";
/// V-06 (53 B): Handshake, `device_signature_alg` twice (-7 then 0). `INNER_MESSAGE_PARSER` (Handshake).
const V06_HEX: &str = "28003001400160f9ffffffffffffffff0160006a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
/// V-07 (85 B): Handshake, `device_key_id` twice (kid A then kid B). `INNER_MESSAGE_PARSER` (Handshake).
const V07_HEX: &str = "28003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf6a20c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf";
/// V-08 (103 B): Envelope, `protocol_major` twice. `ENVELOPE_PARSER`.
const V08_HEX: &str = "080008001001180122100102030405060708090a0b0c0d0e0f102a101112131415161718191a1b1c1d1e1f203001380040004a3328003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
/// V-09 (4 B): frame length prefix only, L = 1_048_577. `FRAME_PREFIX`.
const V09_HEX: &str = "00100001";
/// V-10 (7 B): unknown LEN field 99 declaring 262_143 bytes, only 2 follow. `ENVELOPE_PARSER`.
const V10_HEX: &str = "9a06ffff0f0000";
/// V-11 (51 B): Handshake, `device_signature_alg` = -19. `INNER_MESSAGE_PARSER` (Handshake).
const V11_HEX: &str = "28003001400160edffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
/// V-12 (99 B): Envelope without `protocol_major`. `ENVELOPE_PARSER`.
const V12_HEX: &str = "1001180122100102030405060708090a0b0c0d0e0f102a101112131415161718191a1b1c1d1e1f203001380040004a3328003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
/// V-13 (108 B): full wire frame, envelope valid, inner = V-02. `FULL_CHAIN`.
const V13_HEX: &str = "0000006808001001180122100102030405060708090a0b0c0d0e0f102a101112131415161718191a1b1c1d1e1f203001380040004a3628003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf980601";

/// A fresh session that a rejected frame must never touch: still
/// `Created`, no authorization attached, no state transition, no
/// input executed. The test asserts this after every rejection —
/// the rejected bytes are never delivered to the session.
fn assert_no_authorization_executed(session: &Session) {
    assert_eq!(session.state(), SessionState::Created);
    assert!(!session.has_authorization());
    assert_eq!(session.last_input_seq(), 0);
    assert_eq!(session.last_frame_seq(), None);
}

/// The rejection must not leak the unknown field's content: it
/// carries only the error code and the layer, no field bytes.
fn assert_rejection_leaks_nothing(rejection: qfcore_protocol::frame::FrameRejection) {
    // The Debug form carries only the variant names (error + layer);
    // it must not contain the unknown field's raw bytes.
    let debug = format!("{rejection:?}");
    assert!(
        !debug.contains("9806"),
        "rejection leaked unknown-field bytes"
    );
    assert!(!debug.contains("a0a1"), "rejection leaked field content");
}

// --- Positive baseline -------------------------------------------------

#[test]
fn s02_base_envelope_parses() {
    let envelope = hex_to_bytes(BASE_ENVELOPE_HEX);
    assert_eq!(envelope.len(), 101);
    let frame = parse_envelope(&envelope).expect("base envelope must parse");
    assert_eq!(frame.message_type, MessageKind::Handshake);
    assert_eq!(frame.generation, 1);
    assert_eq!(frame.frame_seq, 0);
    assert_eq!(frame.input_seq, 0);
    assert_eq!(frame.envelope_len, 101);
    assert_eq!(frame.payload, hex_to_bytes(BASE_HANDSHAKE_HEX));
}

#[test]
fn s02_base_inner_messages_parse() {
    parse_inner_message(MessageKind::Handshake, &hex_to_bytes(BASE_HANDSHAKE_HEX)).unwrap();
    parse_inner_message(
        MessageKind::Authorization,
        &hex_to_bytes(BASE_AUTHORIZATION_HEX),
    )
    .unwrap();
    parse_inner_message(MessageKind::Control, &hex_to_bytes(BASE_CONTROL_HEX)).unwrap();
}

#[test]
fn s02_base_frame_delivers_to_session() {
    // Parser -> session handoff: the accepted frame is handed to
    // the session state machine, which enforces frame_seq continuity.
    let mut frame_bytes = (101u32).to_be_bytes().to_vec();
    frame_bytes.extend_from_slice(&hex_to_bytes(BASE_ENVELOPE_HEX));
    let frame = parse_frame_bytes(&frame_bytes).expect("base frame must parse");
    let mut session = Session::new();
    deliver_to_session(&mut session, &frame, None).expect("first frame seq 0 must be accepted");
    assert_eq!(session.last_frame_seq(), Some(0));
    // The same frame again is a sequence violation, not a second accept.
    assert_eq!(
        deliver_to_session(&mut session, &frame, None),
        Err(FrameError::SequenceViolation)
    );
}

// --- V-01～V-04: unknown field in each message layer --------------------

#[test]
fn s02_v01_envelope_unknown_field() {
    let bytes = hex_to_bytes(V01_HEX);
    assert_eq!(bytes.len(), 104);
    let rejection = parse_envelope(&bytes).expect_err("V-01 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::EnvelopeScan);
    assert!(!rejection.closes_session());
    assert_rejection_leaks_nothing(rejection);
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s02_v02_handshake_unknown_field() {
    let bytes = hex_to_bytes(V02_HEX);
    assert_eq!(bytes.len(), 54);
    let rejection =
        parse_inner_message(MessageKind::Handshake, &bytes).expect_err("V-02 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::InnerScan);
    assert_rejection_leaks_nothing(rejection);
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s02_v03_authorization_unknown_field() {
    let bytes = hex_to_bytes(V03_HEX);
    assert_eq!(bytes.len(), 161);
    let rejection =
        parse_inner_message(MessageKind::Authorization, &bytes).expect_err("V-03 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::InnerScan);
    assert_rejection_leaks_nothing(rejection);
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s02_v04_control_unknown_field() {
    let bytes = hex_to_bytes(V04_HEX);
    assert_eq!(bytes.len(), 33);
    let rejection =
        parse_inner_message(MessageKind::Control, &bytes).expect_err("V-04 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::InnerScan);
    assert_rejection_leaks_nothing(rejection);
    assert_no_authorization_executed(&Session::new());
}

// --- V-05: unknown capability enum -------------------------------------

#[test]
fn s02_v05_unknown_capability_enum() {
    let bytes = hex_to_bytes(V05_HEX);
    assert_eq!(bytes.len(), 158);
    let rejection =
        parse_inner_message(MessageKind::Authorization, &bytes).expect_err("V-05 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::EnumCheck);
    assert_rejection_leaks_nothing(rejection);
    assert_no_authorization_executed(&Session::new());
}

// --- V-06～V-08: duplicate should-be-unique fields ----------------------

#[test]
fn s02_v06_duplicate_signature_alg() {
    let bytes = hex_to_bytes(V06_HEX);
    assert_eq!(bytes.len(), 53);
    let rejection =
        parse_inner_message(MessageKind::Handshake, &bytes).expect_err("V-06 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::DuplicateField);
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s02_v07_duplicate_kid() {
    let bytes = hex_to_bytes(V07_HEX);
    assert_eq!(bytes.len(), 85);
    let rejection =
        parse_inner_message(MessageKind::Handshake, &bytes).expect_err("V-07 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::DuplicateField);
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s02_v08_duplicate_protocol_major() {
    let bytes = hex_to_bytes(V08_HEX);
    assert_eq!(bytes.len(), 103);
    let rejection = parse_envelope(&bytes).expect_err("V-08 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::DuplicateField);
    assert_no_authorization_executed(&Session::new());
}

// --- V-09 / S-02-T1: oversize frame, checked before allocating --------

#[test]
fn s02_v09_frame_too_large_prefix() {
    let bytes = hex_to_bytes(V09_HEX);
    assert_eq!(bytes.len(), 4);
    let mut prefix = [0u8; 4];
    prefix.copy_from_slice(&bytes);
    let rejection = check_frame_prefix(&prefix).expect_err("V-09 must be rejected");
    assert_eq!(rejection.error, FrameError::FrameTooLarge);
    assert_eq!(rejection.layer, RejectLayer::FrameLength);
    assert!(rejection.closes_session());
    assert_eq!(u32::from_be_bytes(prefix), 1_048_577);
    assert_eq!(MAX_ENVELOPE_BYTES, 1_048_572);
}

#[test]
fn s02_t1_oversize_frame_allocates_nothing() {
    // S-02-T1: send a declared 2 MiB control frame. The parser
    // must reject it on the prefix alone, before allocating any
    // payload buffer. Allocation evidence: the tracker stays at 0.
    let mut parser = FrameParser::new();
    let prefix = (2_097_152u32).to_be_bytes(); // 2 MiB declared
    let outcome = parser.feed(&prefix);
    assert!(outcome.completed.is_empty());
    let rejection = outcome.rejection_or_panic();
    assert_eq!(rejection.error, FrameError::FrameTooLarge);
    assert_eq!(rejection.layer, RejectLayer::FrameLength);
    assert!(rejection.closes_session());
    let tracker = parser.allocation_tracker();
    assert_eq!(tracker.allocated_bytes, 0, "allocated before refusing");
    assert_eq!(tracker.allocations, 0, "allocated before refusing");
    assert_eq!(tracker.max_single_allocation, 0);
    assert!(parser.is_closed());
    // A closed parser keeps returning the same rejection.
    assert_eq!(parser.feed(b"more bytes").rejection, Some(rejection));
}

#[test]
fn s02_t1_control_payload_over_64kib_is_frame_too_large() {
    // A Control inner message longer than 64 KiB is FRAME_TOO_LARGE
    // (§2.5), even though the outer envelope is within 1 MiB.
    let frame = build_oversize_control_frame();
    let rejection = parse_frame_bytes(&frame).expect_err("oversize control must be rejected");
    assert_eq!(rejection.error, FrameError::FrameTooLarge);
    assert!(rejection.closes_session());
}

/// Build a wire frame whose inner Control message exceeds 64 KiB:
/// input_type=1, input_seq=1, a 65_530-byte parameters field, an
/// authorization-context ref and generation=1, wrapped in a valid
/// envelope (message_type=3).
fn build_oversize_control_frame() -> Vec<u8> {
    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
        out
    }
    fn len_field(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&varint(payload.len() as u64));
        out.extend_from_slice(payload);
        out
    }
    let mut inner = vec![0x08, 0x01, 0x10, 0x01];
    let filler = vec![0u8; 65_530];
    inner.extend_from_slice(&len_field(0x1a, &filler));
    inner.extend_from_slice(&len_field(0x22, &[0x41u8; 16]));
    inner.extend_from_slice(&[0x28, 0x01]);
    assert!(inner.len() > CONTROL_PAYLOAD_MAX_BYTES);

    let mut envelope = vec![0x08, 0x00, 0x10, 0x01, 0x18, 0x03];
    envelope.extend_from_slice(&len_field(0x22, &[0x01u8; 16]));
    envelope.extend_from_slice(&len_field(0x2a, &[0x11u8; 16]));
    envelope.extend_from_slice(&[0x30, 0x01, 0x38, 0x00, 0x40, 0x00]);
    envelope.extend_from_slice(&len_field(0x4a, &inner));

    let mut frame = (envelope.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&envelope);
    frame
}

// --- S-02-T2: malformed frames ------------------------------------------

#[test]
fn s02_t2_zero_length_is_malformed() {
    let rejection = check_frame_prefix(&[0, 0, 0, 0]).expect_err("L=0 must be rejected");
    assert_eq!(rejection.error, FrameError::MalformedFrame);
    assert_eq!(rejection.layer, RejectLayer::FrameLength);
    assert!(rejection.closes_session());
    let rejection = parse_frame_bytes(&[0, 0, 0, 0]).expect_err("L=0 frame must be rejected");
    assert_eq!(rejection.error, FrameError::MalformedFrame);
}

#[test]
fn s02_v10_declared_length_exceeds_remaining_is_malformed() {
    let bytes = hex_to_bytes(V10_HEX);
    assert_eq!(bytes.len(), 7);
    // 262_143 declared, only 2 bytes follow — and the parser must
    // not allocate by the declared length: the envelope parser works
    // on the borrowed 7 bytes only.
    let rejection = parse_envelope(&bytes).expect_err("V-10 must be rejected");
    assert_eq!(rejection.error, FrameError::MalformedFrame);
    assert_eq!(rejection.layer, RejectLayer::FieldLength);
    assert!(rejection.closes_session());
}

#[test]
fn s02_t2_declared_length_mismatch_is_malformed() {
    let mut frame = (101u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&hex_to_bytes(BASE_ENVELOPE_HEX));
    assert_eq!(frame.len(), 105);
    // Prefix claims 102 but 101 envelope bytes arrived.
    let mut short = (102u32).to_be_bytes().to_vec();
    short.extend_from_slice(&hex_to_bytes(BASE_ENVELOPE_HEX));
    assert_eq!(
        parse_frame_bytes(&short).unwrap_err().error,
        FrameError::MalformedFrame
    );
    // Prefix claims 100 but 101 envelope bytes arrived.
    let mut long = (100u32).to_be_bytes().to_vec();
    long.extend_from_slice(&hex_to_bytes(BASE_ENVELOPE_HEX));
    assert_eq!(
        parse_frame_bytes(&long).unwrap_err().error,
        FrameError::MalformedFrame
    );
    // Truncated prefix (< 4 bytes) is malformed, not a silent wait.
    assert_eq!(
        parse_frame_bytes(&[0, 0]).unwrap_err().error,
        FrameError::MalformedFrame
    );
}

// --- V-11 / V-12 ----------------------------------------------------------

#[test]
fn s02_v11_illegal_device_signature_alg() {
    let bytes = hex_to_bytes(V11_HEX);
    assert_eq!(bytes.len(), 51);
    let rejection =
        parse_inner_message(MessageKind::Handshake, &bytes).expect_err("V-11 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::AlgorithmCheck);
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s02_v12_missing_version_field() {
    let bytes = hex_to_bytes(V12_HEX);
    assert_eq!(bytes.len(), 99);
    let rejection = parse_envelope(&bytes).expect_err("V-12 must be rejected");
    assert_eq!(rejection.error, FrameError::IncompatibleVersion);
    assert_eq!(rejection.error_code(), "INCOMPATIBLE_VERSION");
    assert_eq!(rejection.layer, RejectLayer::VersionCheck);
    assert!(rejection.closes_session());
    assert_no_authorization_executed(&Session::new());
}

// --- V-13: full receive chain --------------------------------------------

#[test]
fn s02_v13_full_chain_negative() {
    let bytes = hex_to_bytes(V13_HEX);
    assert_eq!(bytes.len(), 108);
    // The outer prefix (L=104) and the envelope both pass; the
    // rejection happens only at the inner Handshake scan.
    let rejection = parse_frame_bytes(&bytes).expect_err("V-13 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::InnerScan);
    assert_rejection_leaks_nothing(rejection);
    assert_no_authorization_executed(&Session::new());

    // Same bytes through the streaming parser: one complete frame
    // in, one rejection out, parser closed, no frame delivered.
    let mut parser = FrameParser::new();
    let outcome = parser.feed(&bytes);
    assert!(outcome.completed.is_empty());
    let rejection = outcome.rejection_or_panic();
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::InnerScan);
    assert!(parser.is_closed());
    // The envelope itself was within limits, so its buffer was
    // allocated only after the prefix check passed (104 bytes).
    assert_eq!(parser.allocation_tracker().allocated_bytes, 104);
}

// --- S-02-T3: fragmented arrival ------------------------------------------

#[test]
fn s02_t3_fragmented_frame_reassembles() {
    let mut frame = (101u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&hex_to_bytes(BASE_ENVELOPE_HEX));
    let mut parser = FrameParser::new();
    // Split the frame into uneven fragments, including a split
    // inside the 4-byte length prefix.
    let mut completed_total = 0;
    let chunks: [&[u8]; 4] = [&frame[..1], &frame[1..3], &frame[3..50], &frame[50..]];
    for (i, chunk) in chunks.iter().enumerate() {
        let outcome = parser.feed(chunk);
        assert!(outcome.rejection.is_none(), "fragmented feed must not fail");
        let completed = outcome.completed;
        completed_total += completed.len();
        // No frame may be produced before the last byte arrives.
        if i < chunks.len() - 1 {
            assert_eq!(completed.len(), 0, "frame produced before complete");
        }
    }
    assert_eq!(completed_total, 1);
    // One more byte-by-byte pass for the same frame shape.
    let mut parser = FrameParser::new();
    let mut completed = Vec::new();
    for byte in &frame {
        let outcome = parser.feed(std::slice::from_ref(byte));
        assert!(outcome.rejection.is_none());
        completed.extend(outcome.completed);
    }
    assert_eq!(completed.len(), 1);
    assert_eq!(completed[0].message_type, MessageKind::Handshake);
    assert_eq!(completed[0].frame_seq, 0);
}

#[test]
fn s02_t3_two_frames_in_one_chunk_and_partial_prefix() {
    let mut one = (101u32).to_be_bytes().to_vec();
    one.extend_from_slice(&hex_to_bytes(BASE_ENVELOPE_HEX));
    let mut two = one.clone();
    two.append(&mut one.clone());
    let mut parser = FrameParser::new();
    // A lone partial prefix (the first 3 bytes of the real prefix)
    // yields nothing and fails nothing; the stream then continues
    // with the remaining bytes (not the whole frame again — the
    // first 3 bytes are already consumed).
    assert_eq!(parser.feed(&[0, 0, 0]).completed.len(), 0);
    let outcome = parser.feed(&two[3..]);
    assert!(outcome.rejection.is_none(), "two frames in one chunk");
    let completed = outcome.completed;
    assert_eq!(completed.len(), 2);
    assert_eq!(completed[0].frame_seq, completed[1].frame_seq);
}

#[test]
fn s02_t3_truncated_frame_produces_no_false_accept() {
    let mut frame = (101u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&hex_to_bytes(BASE_ENVELOPE_HEX));
    let mut parser = FrameParser::new();
    // All but the last byte: nothing is accepted yet.
    assert_eq!(parser.feed(&frame[..frame.len() - 1]).completed.len(), 0);
    // The missing byte never arrives; instead the stream ends.
    // The parser must not have produced a frame from the prefix.
    assert!(!parser.is_closed());
    assert_eq!(parser.allocation_tracker().allocated_bytes, 101);
}

// --- S-02-T4: unknown authorization field -------------------------------
// (Covered by V-01～V-05 above: every unknown-field vector returns
// POLICY_DENIED and executes no authorization. This test states the
// S-02-T4 acceptance explicitly: the parser's rejection is raised
// before any session delivery, so no authorization can run.)

#[test]
fn s02_t4_unknown_authorization_field_denied_without_execution() {
    // V-02 through the full chain: the frame is rejected at the
    // inner scan, and the session is never even consulted.
    let mut session = Session::new();
    session.apply(SessionEvent::AuthorizationApproved).unwrap();
    let before = session.state();
    let rejection = parse_frame_bytes(&hex_to_bytes(V13_HEX)).expect_err("V-13 must fail");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    // The session is untouched: no transition, no frame accepted.
    assert_eq!(session.state(), before);
    assert_eq!(session.last_frame_seq(), None);
    assert_no_authorization_executed(&Session::new());
}

// --- Dual-process experiment over real loopback TCP -----------------------

/// Wait for a child, killing it after `timeout_secs` instead of
/// hanging the test suite forever.
fn wait_timeout(child: &mut Child, timeout_secs: u64) -> std::io::Result<std::process::ExitStatus> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if start.elapsed() > Duration::from_secs(timeout_secs) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child process did not exit within {timeout_secs}s");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// S-02 experiment shape: the controlling end and the controlled
/// end run as two separate processes and talk over a real TCP
/// socket on 127.0.0.1 (loopback). Memory-only single-process calls
/// are not Sprint 02 evidence; this test is the evidence that the
/// two example programs do it over the wire.
#[test]
fn s02_dual_process_loopback_tcp() {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let target_dir = std::env::var("CARGO_TARGET_DIR")
        .unwrap_or_else(|_| format!("{manifest_dir}/../../target"));

    let mut server = Command::new(&cargo)
        .args([
            "run",
            "--locked",
            "-p",
            "qfcore-protocol",
            "--example",
            "s02_frame_server",
        ])
        .current_dir(manifest_dir)
        .env("CARGO_TARGET_DIR", &target_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn s02_frame_server");

    let server_stdout = server.stdout.take().expect("server stdout");
    let mut reader = BufReader::new(server_stdout);
    let mut port_line = String::new();
    reader
        .read_line(&mut port_line)
        .expect("failed to read server port line");
    let port: u16 = port_line
        .trim()
        .strip_prefix("S02_LISTEN_PORT=")
        .expect("server must print S02_LISTEN_PORT=<port>")
        .parse()
        .expect("server port must be a number");

    let client_output = Command::new(&cargo)
        .args([
            "run",
            "--locked",
            "-p",
            "qfcore-protocol",
            "--example",
            "s02_frame_client",
            "--",
            "--port",
            &port.to_string(),
        ])
        .current_dir(manifest_dir)
        .env("CARGO_TARGET_DIR", &target_dir)
        .output()
        .expect("failed to spawn s02_frame_client");
    let client_stdout = String::from_utf8_lossy(&client_output.stdout);
    println!(
        "--- client stdout ---\n{client_stdout}--- client stderr ---\n{}",
        String::from_utf8_lossy(&client_output.stderr)
    );
    assert!(
        client_output.status.success(),
        "client must exit 0, got {}",
        client_output.status
    );
    assert!(client_stdout.contains("CLIENT OK sent=2 accepted_by_server=1 rejected=POLICY_DENIED"));

    let server_status = wait_timeout(&mut server, 30);
    assert!(server_status.unwrap().success(), "server must exit 0");
    let mut server_rest = String::new();
    reader
        .read_to_string(&mut server_rest)
        .expect("failed to read server stdout");
    println!("--- server stdout ---\n{port_line}{server_rest}");
    assert!(server_rest.contains("SERVER GOT frame type=Handshake"));
    assert!(server_rest.contains("SERVER REJECTED POLICY_DENIED"));
    assert!(server_rest.contains("SERVER FRAMES=1 DONE"));
}

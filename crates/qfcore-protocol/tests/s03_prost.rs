//! Sprint 03 L3: prost integration — compatibility proof, trusted-path
//! re-run of the ADR-003 §2.10.6 golden vectors V-01～V-13 on the real
//! generated types, and the real-Protobuf S-01 dual-process handshake.
//!
//! Test entrypoints follow ADR-003 §2.10.6: `FRAME_PREFIX`,
//! `ENVELOPE_PARSER`, `INNER_MESSAGE_PARSER`, `FULL_CHAIN`.
//!
//! Sections:
//! - §A minimal compatibility proof (plain prost only, NO scanner):
//!   proves what plain prost decoding does with unknown fields,
//!   unknown enums, duplicates and missing `optional` fields, so the
//!   dual-layer architecture (scanner first, prost second) is evidence,
//!   not an assumption.
//! - §B trusted-path re-run of V-01～V-13 on the generated types and
//!   the full receive chain (scanner → prost decode).
//! - §C positive round-trips of all five message types through the
//!   trusted path (no field-interpretation divergence) + independent
//!   negative tests (duplicate security field, unknown enum, malformed
//!   varint, overlong field, truncated input).
//! - §D S-01 over real Protobuf: the dual-process handshake wire bytes
//!   are real `Envelope` / `Handshake` messages.

use prost::Message;
use qfcore_protocol::frame::{
    check_frame_prefix, parse_envelope, parse_frame_bytes, parse_inner_message, FrameError,
    FrameParser, MessageKind, RejectLayer, CONTROL_PAYLOAD_MAX_BYTES,
};
use qfcore_protocol::proto::generated::{
    Authorization, Control, Envelope, Error as ProtoError, Handshake,
};
use qfcore_protocol::proto::{
    capabilities_to_proto, decode_trusted_envelope, decode_trusted_frame, decode_trusted_inner,
    encode_frame, proto_capability_to_capability, TrustedInner,
};
use qfcore_protocol::{Session, SessionState};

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

/// A fresh session that a rejected frame must never touch.
fn assert_no_authorization_executed(session: &Session) {
    assert_eq!(session.state(), SessionState::Created);
    assert!(!session.has_authorization());
    assert_eq!(session.last_input_seq(), 0);
    assert_eq!(session.last_frame_seq(), None);
}

// ===========================================================================
// §A — Minimal compatibility proof (plain prost only, NO scanner).
//
// These tests prove, against prost 0.14.6, what plain prost decoding
// does — so the dual-layer architecture is evidence, not assumption.
// If any of these tests ever flips, the proof (and ADR-003 §2.10.7)
// must be re-done before the trusted path is touched.
// ===========================================================================

#[test]
fn proof_prost_plain_decode_silently_drops_unknown_envelope_field() {
    // V-01: minimal legal Envelope + unknown field 99. Plain prost
    // decodes it WITHOUT error and the unknown field is silently lost:
    // the decoded struct equals the base envelope's struct exactly.
    let bytes = hex_to_bytes(V01_HEX);
    let decoded = Envelope::decode(bytes.as_slice()).expect("plain prost must decode V-01");
    assert_eq!(decoded.protocol_major, Some(0));
    assert_eq!(decoded.message_type, 1);
    let base = Envelope::decode(hex_to_bytes(BASE_ENVELOPE_HEX).as_slice()).unwrap();
    assert_eq!(
        decoded, base,
        "unknown field 99 is invisible in the decoded struct"
    );
    let reencoded = decoded.encode_to_vec();
    // 104 -> 97: 3 bytes of unknown field 99 are dropped, AND prost
    // (proto3) omits the default-valued `frame_seq = 0` / `input_seq
    // = 0` (`38 00 40 00`, 4 bytes) that the golden vector encodes
    // explicitly. Both effects are silent loss on re-encode; the
    // values still decode back to the same struct.
    assert_eq!(reencoded.len(), 97);
    assert!(
        !reencoded.windows(3).any(|w| w == [0x98, 0x06, 0x01]),
        "unknown field 99 must not survive a prost round-trip"
    );
    assert_eq!(Envelope::decode(reencoded.as_slice()).unwrap(), base);
}

#[test]
fn proof_prost_plain_decode_silently_drops_unknown_handshake_field() {
    // V-02: minimal legal Handshake + unknown field 99. Same result
    // on the inner layer: Ok + field lost on re-encode.
    let bytes = hex_to_bytes(V02_HEX);
    let decoded = Handshake::decode(bytes.as_slice()).expect("plain prost must decode V-02");
    assert_eq!(decoded.device_signature_alg, -7);
    assert_eq!(decoded.encode_to_vec(), hex_to_bytes(BASE_HANDSHAKE_HEX));
}

#[test]
fn proof_prost_plain_decode_keeps_unknown_capability_enum_value() {
    // V-05: Authorization with unknown capability enum 99. prost
    // stores enums as raw i32, so it decodes WITHOUT error and keeps
    // the 99 — no rejection, no clamping to a known value.
    let bytes = hex_to_bytes(V05_HEX);
    let decoded = Authorization::decode(bytes.as_slice()).expect("plain prost must decode V-05");
    assert_eq!(decoded.capabilities, vec![99]);
    // And the crate-level conversion must refuse it (defense in depth).
    assert!(proto_capability_to_capability(99).is_err());
    // 8 = automation.execute: representable, semantic layer forbids granting (D-05).
    assert!(!proto_capability_to_capability(8)
        .unwrap()
        .is_grantable_in_v1());
    assert!(proto_capability_to_capability(0).is_err());
}

#[test]
fn proof_prost_plain_decode_takes_last_duplicate_silently() {
    // V-06: device_signature_alg twice (-7 then 0). Plain prost
    // takes the LAST value (0) with no error — the conflict between
    // the two occurrences is invisible to prost.
    let bytes = hex_to_bytes(V06_HEX);
    let decoded = Handshake::decode(bytes.as_slice()).expect("plain prost must decode V-06");
    assert_eq!(decoded.device_signature_alg, 0);
    // V-07: device_key_id twice (kid A then kid B) — last wins.
    let bytes = hex_to_bytes(V07_HEX);
    let decoded = Handshake::decode(bytes.as_slice()).expect("plain prost must decode V-07");
    assert_eq!(&decoded.device_key_id[..4], &[0xC0, 0xC1, 0xC2, 0xC3]);
    // V-08: protocol_major twice (0 then 0) — prost sees only one 0.
    let bytes = hex_to_bytes(V08_HEX);
    let decoded = Envelope::decode(bytes.as_slice()).expect("plain prost must decode V-08");
    assert_eq!(decoded.protocol_major, Some(0));
}

#[test]
fn proof_prost_plain_decode_preserves_optional_version_presence() {
    // Positive proof: prost DOES preserve `optional` presence, so the
    // version rule (explicit 0 legal, missing illegal) is observable
    // in the generated types: Some(0) vs None.
    let base = Envelope::decode(hex_to_bytes(BASE_ENVELOPE_HEX).as_slice()).unwrap();
    assert_eq!(base.protocol_major, Some(0));
    assert_eq!(base.protocol_minor, Some(1));
    // V-12: Envelope without protocol_major.
    let missing = Envelope::decode(hex_to_bytes(V12_HEX).as_slice()).unwrap();
    assert_eq!(missing.protocol_major, None);
    assert_eq!(missing.protocol_minor, Some(1));
    // A Handshake built with explicit 0 vs missing round-trips the
    // distinction through prost encoding as well.
    let explicit = Handshake {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        device_signature_alg: -7,
        ..Default::default()
    };
    let encoded = explicit.encode_to_vec();
    let back = Handshake::decode(encoded.as_slice()).unwrap();
    assert_eq!(back.protocol_major, Some(0));
    let absent = Handshake {
        protocol_major: None,
        protocol_minor: Some(1),
        device_signature_alg: -7,
        ..Default::default()
    };
    let back = Handshake::decode(absent.encode_to_vec().as_slice()).unwrap();
    assert_eq!(back.protocol_major, None);
}

#[test]
fn proof_prost_plain_decode_rejects_malformed_wire() {
    // Positive proof: prost DOES reject structurally malformed wire
    // (truncated message, overlong varint) with a decode error — the
    // scanner is not the only malformed-wire gate, but it must run
    // first because prost cannot see unknown fields (proofs above).
    let mut truncated = hex_to_bytes(BASE_HANDSHAKE_HEX);
    truncated.truncate(truncated.len() - 5);
    assert!(Handshake::decode(truncated.as_slice()).is_err());
    // Overlong varint: 11 continuation bytes can never be a u64.
    let overlong = vec![
        0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01,
    ];
    assert!(Envelope::decode(overlong.as_slice()).is_err());
    // V-10 (LEN declares 262_143 bytes, 2 follow) also fails in prost.
    assert!(Envelope::decode(hex_to_bytes(V10_HEX).as_slice()).is_err());
    // V-11 (alg -19) decodes FINE in plain prost — the -19 value is
    // a legal int32; only the security rule (only -7) rejects it, so
    // the scanner/algorithm check must own that decision.
    let decoded = Handshake::decode(hex_to_bytes(V11_HEX).as_slice()).unwrap();
    assert_eq!(decoded.device_signature_alg, -19);
}

#[test]
fn proof_prost_generated_types_match_golden_vectors_byte_for_byte() {
    // The generated types decode the ADR-003 §2.10.6 minimal legal
    // messages to structs with exactly the golden field values, and
    // encode them back — with one proto3 rule to record: prost omits
    // default-valued scalars on encode, so the golden Envelope (which
    // explicitly encodes `frame_seq = 0` / `input_seq = 0`, `38 00
    // 40 00`) re-encodes 4 bytes shorter (97, not 101). The values
    // still decode to 0, and the re-encoded bytes decode to the same
    // struct. Handshake / Authorization / Control have no explicitly
    // encoded default scalar, so they re-encode byte-for-byte.
    let envelope = Envelope::decode(hex_to_bytes(BASE_ENVELOPE_HEX).as_slice()).unwrap();
    assert_eq!(envelope.frame_seq, 0);
    assert_eq!(envelope.input_seq, 0);
    let reencoded = envelope.encode_to_vec();
    assert_eq!(reencoded.len(), 97);
    let mut expected = hex_to_bytes(BASE_ENVELOPE_HEX);
    let defaults_pos = expected
        .windows(4)
        .position(|w| w == [0x38, 0x00, 0x40, 0x00])
        .expect("golden envelope must contain explicit 38 00 40 00");
    expected.drain(defaults_pos..defaults_pos + 4);
    assert_eq!(reencoded, expected);
    assert_eq!(Envelope::decode(reencoded.as_slice()).unwrap(), envelope);
    let handshake = Handshake::decode(hex_to_bytes(BASE_HANDSHAKE_HEX).as_slice()).unwrap();
    assert_eq!(handshake.encode_to_vec(), hex_to_bytes(BASE_HANDSHAKE_HEX));
    assert_eq!(handshake.device_signature_alg, -7);
    assert_eq!(
        handshake.device_key_id,
        hex_to_bytes("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf")
    );
    let authorization =
        Authorization::decode(hex_to_bytes(BASE_AUTHORIZATION_HEX).as_slice()).unwrap();
    assert_eq!(
        authorization.encode_to_vec(),
        hex_to_bytes(BASE_AUTHORIZATION_HEX)
    );
    assert_eq!(authorization.capabilities, vec![1]);
    let control = Control::decode(hex_to_bytes(BASE_CONTROL_HEX).as_slice()).unwrap();
    assert_eq!(control.encode_to_vec(), hex_to_bytes(BASE_CONTROL_HEX));
    assert_eq!(control.input_type, 1);
}

// ===========================================================================
// §B — Trusted-path re-run of V-01～V-13 (scanner → prost decode).
//
// Every vector runs on the real generated types through the full
// trusted receive path, at the entrypoint ADR-003 §2.10.6 assigns it.
// A rejection here proves the scanner stopped the message BEFORE any
// prost object existed — prost never saw the hostile bytes.
// ===========================================================================

#[test]
fn s03_v01_envelope_unknown_field_trusted() {
    // test_entrypoint: ENVELOPE_PARSER.
    let rejection =
        decode_trusted_envelope(&hex_to_bytes(V01_HEX)).expect_err("V-01 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::EnvelopeScan);
    assert!(!rejection.closes_session());
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s03_v02_handshake_unknown_field_trusted() {
    // test_entrypoint: INNER_MESSAGE_PARSER (Handshake).
    let rejection = decode_trusted_inner(MessageKind::Handshake, &hex_to_bytes(V02_HEX))
        .expect_err("V-02 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::InnerScan);
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s03_v03_authorization_unknown_field_trusted() {
    // test_entrypoint: INNER_MESSAGE_PARSER (Authorization).
    let rejection = decode_trusted_inner(MessageKind::Authorization, &hex_to_bytes(V03_HEX))
        .expect_err("V-03 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::InnerScan);
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s03_v04_control_unknown_field_trusted() {
    // test_entrypoint: INNER_MESSAGE_PARSER (Control).
    let rejection = decode_trusted_inner(MessageKind::Control, &hex_to_bytes(V04_HEX))
        .expect_err("V-04 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::InnerScan);
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s03_v05_unknown_capability_enum_trusted() {
    // test_entrypoint: INNER_MESSAGE_PARSER (Authorization).
    let rejection = decode_trusted_inner(MessageKind::Authorization, &hex_to_bytes(V05_HEX))
        .expect_err("V-05 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::EnumCheck);
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s03_v06_duplicate_signature_alg_trusted() {
    // test_entrypoint: INNER_MESSAGE_PARSER (Handshake).
    let rejection = decode_trusted_inner(MessageKind::Handshake, &hex_to_bytes(V06_HEX))
        .expect_err("V-06 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::DuplicateField);
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s03_v07_duplicate_kid_trusted() {
    // test_entrypoint: INNER_MESSAGE_PARSER (Handshake).
    let rejection = decode_trusted_inner(MessageKind::Handshake, &hex_to_bytes(V07_HEX))
        .expect_err("V-07 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::DuplicateField);
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s03_v08_duplicate_protocol_major_trusted() {
    // test_entrypoint: ENVELOPE_PARSER.
    let rejection =
        decode_trusted_envelope(&hex_to_bytes(V08_HEX)).expect_err("V-08 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::DuplicateField);
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s03_v09_frame_too_large_prefix_trusted() {
    // test_entrypoint: FRAME_PREFIX.
    let bytes = hex_to_bytes(V09_HEX);
    assert_eq!(bytes.len(), 4);
    let mut prefix = [0u8; 4];
    prefix.copy_from_slice(&bytes);
    let rejection = check_frame_prefix(&prefix).expect_err("V-09 must be rejected");
    assert_eq!(rejection.error, FrameError::FrameTooLarge);
    assert_eq!(rejection.layer, RejectLayer::FrameLength);
    assert!(rejection.closes_session());
    assert_eq!(u32::from_be_bytes(prefix), 1_048_577);
}

#[test]
fn s03_v10_declared_length_exceeds_remaining_trusted() {
    // test_entrypoint: ENVELOPE_PARSER.
    let rejection =
        decode_trusted_envelope(&hex_to_bytes(V10_HEX)).expect_err("V-10 must be rejected");
    assert_eq!(rejection.error, FrameError::MalformedFrame);
    assert_eq!(rejection.layer, RejectLayer::FieldLength);
    assert!(rejection.closes_session());
}

#[test]
fn s03_v11_illegal_device_signature_alg_trusted() {
    // test_entrypoint: INNER_MESSAGE_PARSER (Handshake).
    let rejection = decode_trusted_inner(MessageKind::Handshake, &hex_to_bytes(V11_HEX))
        .expect_err("V-11 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::AlgorithmCheck);
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s03_v12_missing_version_field_trusted() {
    // test_entrypoint: ENVELOPE_PARSER.
    let rejection =
        decode_trusted_envelope(&hex_to_bytes(V12_HEX)).expect_err("V-12 must be rejected");
    assert_eq!(rejection.error, FrameError::IncompatibleVersion);
    assert_eq!(rejection.error_code(), "INCOMPATIBLE_VERSION");
    assert_eq!(rejection.layer, RejectLayer::VersionCheck);
    assert!(rejection.closes_session());
    assert_no_authorization_executed(&Session::new());
}

#[test]
fn s03_v13_full_chain_negative_trusted() {
    // test_entrypoint: FULL_CHAIN — enters at the length prefix,
    // passes the envelope layer, is refused at the inner Handshake
    // scan. No credential is issued, no authorization is granted, no
    // session state moves, no control input executes.
    let bytes = hex_to_bytes(V13_HEX);
    assert_eq!(bytes.len(), 108);
    let session_before = Session::new();
    let rejection = decode_trusted_frame(&bytes).expect_err("V-13 must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::InnerScan);
    assert_no_authorization_executed(&session_before);

    // Same bytes through the streaming parser: one rejection, no
    // frame delivered, parser closed.
    let mut parser = FrameParser::new();
    let outcome = parser.feed(&bytes);
    assert!(outcome.completed.is_empty());
    let rejection = outcome.rejection_or_panic();
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::InnerScan);
    assert!(parser.is_closed());
}

// ===========================================================================
// §C — Positive round-trips (no field-interpretation divergence) and
// independent negative tests on the trusted path.
// ===========================================================================

fn minimal_envelope_for(payload: Vec<u8>, message_type: i32) -> Envelope {
    Envelope {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        message_type,
        request_id: (1u8..=16).collect(),
        session_id: (0x11u8..=0x20).collect(),
        generation: 1,
        frame_seq: 0,
        input_seq: 0,
        payload,
    }
}

#[test]
fn s03_trusted_round_trip_all_five_message_types() {
    // Every message type, built with the generated types, encoded by
    // prost, trusted-decoded, and re-encoded byte-identically: the
    // scanner and prost agree on every field — no interpretation
    // divergence between the two parsers.
    let handshake = Handshake {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        device_signature_alg: -7,
        device_key_id: (0xA0u8..=0xBF).collect(),
        requested_capabilities: vec![1, 3],
        generation: 1,
        ..Default::default()
    };
    let frame = decode_trusted_frame(&encode_frame(&minimal_envelope_for(
        handshake.encode_to_vec(),
        1,
    )))
    .expect("legal handshake frame must decode");
    assert_eq!(frame.envelope.protocol_major, Some(0));
    assert_eq!(frame.envelope.message_type, 1);
    match frame.inner {
        TrustedInner::Handshake(decoded) => {
            assert_eq!(decoded, handshake);
            assert_eq!(decoded.encode_to_vec(), handshake.encode_to_vec());
        }
        other => panic!("expected Handshake, got {other:?}"),
    }

    let authorization = Authorization {
        issuer: b"coord".to_vec(),
        key_id: (0x21u8..=0x30).collect(),
        account_id: b"acct-01".to_vec(),
        device_id: b"dev-01".to_vec(),
        session_id: (0x11u8..=0x20).collect(),
        generation: 1,
        capabilities: vec![1],
        issued_at_unix_ms: 1000,
        not_before_unix_ms: 1000,
        expires_at_unix_ms: 2000,
        credential_id: (0x31u8..=0x40).collect(),
        signature: vec![0x55; 64],
    };
    let frame = decode_trusted_frame(&encode_frame(&minimal_envelope_for(
        authorization.encode_to_vec(),
        2,
    )))
    .expect("legal authorization frame must decode");
    match frame.inner {
        TrustedInner::Authorization(decoded) => assert_eq!(decoded, authorization),
        other => panic!("expected Authorization, got {other:?}"),
    }

    let control = Control {
        input_type: 1,
        input_seq: 1,
        parameters: vec![1, 2, 3, 4],
        authorization_context_ref: (0x41u8..=0x50).collect(),
        generation: 1,
    };
    let mut envelope = minimal_envelope_for(control.encode_to_vec(), 3);
    envelope.input_seq = 1;
    let frame =
        decode_trusted_frame(&encode_frame(&envelope)).expect("legal control frame must decode");
    match frame.inner {
        TrustedInner::Control(decoded) => {
            assert_eq!(decoded, control);
            assert_eq!(decoded.encode_to_vec(), control.encode_to_vec());
        }
        other => panic!("expected Control, got {other:?}"),
    }

    let error = ProtoError {
        error_code: 7,
        trace_id: (1u8..=16).collect(),
        session_id: (0x11u8..=0x20).collect(),
        retryable: false,
        detail: "policy denied".to_string(),
    };
    let frame = decode_trusted_frame(&encode_frame(&minimal_envelope_for(
        error.encode_to_vec(),
        4,
    )))
    .expect("legal error frame must decode");
    match frame.inner {
        TrustedInner::Error(decoded) => assert_eq!(decoded, error),
        other => panic!("expected Error, got {other:?}"),
    }

    // The envelope itself round-trips byte-identically too.
    let envelope = minimal_envelope_for(handshake.encode_to_vec(), 1);
    let wire = encode_frame(&envelope);
    let frame = decode_trusted_frame(&wire).expect("envelope must decode");
    assert_eq!(frame.envelope.encode_to_vec(), envelope.encode_to_vec());
}

#[test]
fn s03_version_missing_vs_explicit_zero_trusted() {
    // The trusted path distinguishes a missing version field from an
    // explicit 0 (ADR-010 G-09): missing is INCOMPATIBLE_VERSION,
    // explicit 0 decodes to Some(0).
    let mut handshake = Handshake {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        device_signature_alg: -7,
        device_key_id: (0xA0u8..=0xBF).collect(),
        generation: 1,
        ..Default::default()
    };
    let frame = decode_trusted_frame(&encode_frame(&minimal_envelope_for(
        handshake.encode_to_vec(),
        1,
    )))
    .unwrap();
    match frame.inner {
        TrustedInner::Handshake(decoded) => assert_eq!(decoded.protocol_major, Some(0)),
        other => panic!("expected Handshake, got {other:?}"),
    }
    // Missing Handshake.protocol_major: scanner rejects first.
    handshake.protocol_major = None;
    let rejection = decode_trusted_inner(MessageKind::Handshake, &handshake.encode_to_vec())
        .expect_err("missing handshake version must be rejected");
    assert_eq!(rejection.error, FrameError::IncompatibleVersion);
    // Missing Envelope.protocol_major: same.
    let mut envelope = minimal_envelope_for(handshake.encode_to_vec(), 1);
    envelope.protocol_major = None;
    let rejection =
        decode_trusted_envelope(&envelope.encode_to_vec()).expect_err("missing version");
    assert_eq!(rejection.error, FrameError::IncompatibleVersion);
}

#[test]
fn s03_field_12_only_minus_7_trusted() {
    // Handshake.device_signature_alg: only -7 passes the trusted
    // path. Missing (prost default 0), explicit 0 and -19 are all
    // POLICY_DENIED — the same rule the scanner enforces, now also
    // proven on generated-type input.
    for alg in [0, -19, 1, -8] {
        let handshake = Handshake {
            protocol_major: Some(0),
            protocol_minor: Some(1),
            device_signature_alg: alg,
            device_key_id: (0xA0u8..=0xBF).collect(),
            generation: 1,
            ..Default::default()
        };
        let rejection = decode_trusted_inner(MessageKind::Handshake, &handshake.encode_to_vec())
            .expect_err(&format!("alg {alg} must be rejected"));
        assert_eq!(rejection.error, FrameError::PolicyDenied);
        assert_eq!(rejection.layer, RejectLayer::AlgorithmCheck);
    }
    let ok = Handshake {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        device_signature_alg: -7,
        device_key_id: (0xA0u8..=0xBF).collect(),
        generation: 1,
        ..Default::default()
    };
    assert!(decode_trusted_inner(MessageKind::Handshake, &ok.encode_to_vec()).is_ok());
}

#[test]
fn s03_unknown_capability_rejected_trusted() {
    // Unknown capability (99) and the reserved automation capability
    // (8) are refused by the trusted path even when built with the
    // generated types (prost alone would keep both as raw i32).
    for caps in [vec![99], vec![8], vec![0], vec![1, 1]] {
        let authorization = Authorization {
            issuer: b"coord".to_vec(),
            capabilities: caps,
            ..Default::default()
        };
        let rejection =
            decode_trusted_inner(MessageKind::Authorization, &authorization.encode_to_vec())
                .expect_err("unknown/forbidden/duplicate capability must be rejected");
        assert_eq!(rejection.error, FrameError::PolicyDenied);
    }
}

#[test]
fn s03_repeated_security_field_trusted() {
    // Independent negative: a duplicated should-be-unique security
    // field (Envelope.session_id twice, same value) is refused even
    // though both values agree — the rule is "no duplicates", not
    // "no conflicting duplicates" (§2.10.4).
    let envelope = minimal_envelope_for(
        Handshake {
            protocol_major: Some(0),
            protocol_minor: Some(1),
            device_signature_alg: -7,
            device_key_id: (0xA0u8..=0xBF).collect(),
            generation: 1,
            ..Default::default()
        }
        .encode_to_vec(),
        1,
    );
    let mut wire = envelope.encode_to_vec();
    // Append a second session_id field (field 5, LEN, same 16 bytes)
    // after the payload: same value, still a duplicate.
    wire.extend_from_slice(&[0x2A, 0x10]);
    wire.extend_from_slice(&(0x11u8..=0x20).collect::<Vec<u8>>());
    let rejection =
        decode_trusted_envelope(&wire).expect_err("duplicated session_id must be rejected");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::DuplicateField);
}

#[test]
fn s03_unknown_enum_values_trusted() {
    // Independent negatives: unknown enums in each security position.
    // Envelope.message_type = 99.
    let envelope = Envelope {
        message_type: 99,
        ..minimal_envelope_for(vec![], 99)
    };
    let rejection =
        decode_trusted_envelope(&envelope.encode_to_vec()).expect_err("message_type 99");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::EnumCheck);
    // Control.input_type = 99.
    let control = Control {
        input_type: 99,
        input_seq: 1,
        generation: 1,
        ..Default::default()
    };
    let rejection = decode_trusted_inner(MessageKind::Control, &control.encode_to_vec())
        .expect_err("input_type 99");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::EnumCheck);
    // Error.error_code = 99.
    let error = ProtoError {
        error_code: 99,
        ..Default::default()
    };
    let rejection = decode_trusted_inner(MessageKind::Error, &error.encode_to_vec())
        .expect_err("error_code 99");
    assert_eq!(rejection.error, FrameError::PolicyDenied);
    assert_eq!(rejection.layer, RejectLayer::EnumCheck);
}

#[test]
fn s03_malformed_varint_trusted() {
    // Independent negative: a truncated varint inside the envelope
    // (field 6 generation tag followed by a dangling continuation
    // byte) is MALFORMED_FRAME on the trusted path.
    let malformed = vec![0x08, 0x00, 0x10, 0x01, 0x30, 0x80];
    let rejection =
        decode_trusted_envelope(&malformed).expect_err("dangling varint must be rejected");
    assert_eq!(rejection.error, FrameError::MalformedFrame);
    // Overlong varint (11 bytes) for the same field.
    let malformed = vec![
        0x08, 0x00, 0x10, 0x01, 0x30, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0x01,
    ];
    let rejection =
        decode_trusted_envelope(&malformed).expect_err("overlong varint must be rejected");
    assert_eq!(rejection.error, FrameError::MalformedFrame);
}

#[test]
fn s03_overlong_field_trusted() {
    // Independent negative: a LEN field declaring more bytes than
    // remain (Control.parameters declares 65_538 bytes, frame is far
    // shorter) is MALFORMED_FRAME, with no allocation by the declared
    // length — the same rule V-10 proves at envelope level, here at
    // inner level.
    let mut inner = vec![0x08, 0x01, 0x10, 0x01, 0x1A, 0x82, 0x80, 0x04];
    inner.extend_from_slice(&[0u8; 10]);
    let rejection = decode_trusted_inner(MessageKind::Control, &inner)
        .expect_err("overlong parameters must be rejected");
    assert_eq!(rejection.error, FrameError::MalformedFrame);
    assert_eq!(rejection.layer, RejectLayer::FieldLength);
}

#[test]
fn s03_truncated_input_trusted() {
    // Independent negative: a truncated full frame (prefix promises
    // 101 envelope bytes, only 50 arrive) is MALFORMED_FRAME.
    let mut frame = (101u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&hex_to_bytes(BASE_ENVELOPE_HEX)[..50]);
    let rejection = decode_trusted_frame(&frame).expect_err("truncated frame must be rejected");
    assert_eq!(rejection.error, FrameError::MalformedFrame);
    // A truncated inner message (Handshake cut mid-field) is also
    // MALFORMED_FRAME, not a silent partial accept.
    let mut inner = hex_to_bytes(BASE_HANDSHAKE_HEX);
    inner.truncate(20);
    let rejection = decode_trusted_inner(MessageKind::Handshake, &inner)
        .expect_err("truncated handshake must be rejected");
    assert_eq!(rejection.error, FrameError::MalformedFrame);
}

#[test]
fn s03_wire_type_mismatch_is_fail_closed_trusted() {
    // No-divergence proof, negative direction: the scanner reads
    // field numbers, not wire types, so a message can pass the scan
    // with a wrongly-typed field — but prost then fails the decode
    // instead of reinterpreting the field, so the trusted path still
    // rejects it (fail-closed, never a silent reinterpretation).
    // Envelope.generation (field 6, uint64) encoded as fixed64 (wire
    // type 1) instead of varint: the scanner sees field 6 present
    // (as a fixed64 it ignores), prost refuses the wire type.
    let mut envelope = hex_to_bytes(BASE_ENVELOPE_HEX);
    // Replace `generation = 1` (`30 01`) with fixed64 field 6
    // (`31 <8 bytes>`): find the `30 01` after session_id.
    let pos = envelope
        .windows(2)
        .position(|w| w == [0x30, 0x01])
        .expect("base envelope must contain generation varint");
    envelope.splice(pos..pos + 2, [0x31, 0x01, 0, 0, 0, 0, 0, 0, 0]);
    let rejection =
        decode_trusted_envelope(&envelope).expect_err("fixed64 generation must be rejected");
    assert_eq!(rejection.error, FrameError::MalformedFrame);
    // The same bytes through plain prost also fail — prost never
    // reinterprets a fixed64 as a varint.
    assert!(Envelope::decode(envelope.as_slice()).is_err());
}

#[test]
fn s03_control_payload_over_64kib_trusted() {
    // Interface note for the L2 64 KiB line: a Control inner message
    // longer than 64 KiB is FRAME_TOO_LARGE on the full chain, even
    // though the outer envelope is within 1 MiB. The length check
    // lives in `frame::parse_frame_bytes` (the framing layer), not in
    // prost — prost would happily decode a 100 KiB Control.
    let mut inner = vec![0x08, 0x01, 0x10, 0x01];
    let params = vec![0u8; 65_530];
    inner.push(0x1A);
    // varint length 65_530 = 0xFA 0xFF 0x03
    // (122 + 127*128 + 3*16384 = 65_530).
    inner.extend_from_slice(&[0xFA, 0xFF, 0x03]);
    inner.extend_from_slice(&params);
    inner.extend_from_slice(&[0x22, 0x10]);
    inner.extend_from_slice(&[0x41u8; 16]);
    inner.extend_from_slice(&[0x28, 0x01]);
    assert!(inner.len() > CONTROL_PAYLOAD_MAX_BYTES);
    // Plain prost decodes this oversize Control without complaint.
    assert!(Control::decode(inner.as_slice()).is_ok());
    // The trusted full chain refuses it before prost runs.
    let envelope = minimal_envelope_for(inner, 3);
    let rejection = decode_trusted_frame(&encode_frame(&envelope))
        .expect_err("oversize control must be rejected");
    assert_eq!(rejection.error, FrameError::FrameTooLarge);
    assert!(rejection.closes_session());
}

#[test]
fn s03_capability_conversion_helpers() {
    use qfcore_protocol::authorization::Capability;
    assert_eq!(
        capabilities_to_proto(&[Capability::InputPointer, Capability::ViewDesktop]),
        vec![1, 3],
        "capabilities are emitted in fixed ascending order"
    );
    assert_eq!(
        proto_capability_to_capability(1).unwrap(),
        Capability::ViewDesktop
    );
    assert_eq!(
        proto_capability_to_capability(7).unwrap(),
        Capability::FileWrite
    );
    // The base vectors also still parse through the old entrypoints:
    // the scanner API is unchanged by the prost integration.
    parse_envelope(&hex_to_bytes(BASE_ENVELOPE_HEX)).unwrap();
    parse_inner_message(MessageKind::Handshake, &hex_to_bytes(BASE_HANDSHAKE_HEX)).unwrap();
    let mut frame = (101u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&hex_to_bytes(BASE_ENVELOPE_HEX));
    parse_frame_bytes(&frame).unwrap();
}

// ===========================================================================
// §D — S-01 over real Protobuf: the dual-process handshake wire bytes
// are real `Envelope` / `Handshake` messages, not the old TLV layout.
// ===========================================================================

use qfcore_protocol::credential::{
    test_only_issuer_signing_key, test_only_issuer_verifying_key, IssuedAuthorization,
};
use qfcore_protocol::handshake::{
    now_unix_ms, run_controller_handshake, send_raw_hello, ControllerParams, DeviceParams,
    DeviceServer, HandshakeConfig,
};
use qfcore_protocol::signature::{
    test_device_kid, test_device_signing_key, test_device_verifying_key, AuthorizationPayloadV1,
};
use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::{self, JoinHandle};
use std::time::Duration;

fn s03_device_addr(
    config: HandshakeConfig,
    max_connections: usize,
) -> (
    SocketAddr,
    JoinHandle<Vec<qfcore_protocol::handshake::DeviceConnectionReport>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = DeviceServer::new(
        DeviceParams {
            device_id: "dev-1".to_string(),
            signing_key: test_device_signing_key(),
            issuer_verifying_key: test_only_issuer_verifying_key(),
        },
        config,
    );
    let handle = thread::spawn(move || server.serve_listener(&listener, max_connections));
    (addr, handle)
}

fn s03_issue(session: [u8; 16], credential: [u8; 16]) -> IssuedAuthorization {
    let now = now_unix_ms();
    let payload = AuthorizationPayloadV1 {
        issuer: "qf-coordinator-1".to_string(),
        kid: "key-2026-11-a".to_string(),
        account_id: "acct-1".to_string(),
        device_id: "dev-1".to_string(),
        session_id: session,
        generation: 1,
        capabilities: vec![
            qfcore_protocol::authorization::Capability::ViewDesktop,
            qfcore_protocol::authorization::Capability::InputPointer,
            qfcore_protocol::authorization::Capability::FileWrite,
        ],
        issued_at_ms: now,
        not_before_ms: now,
        expires_at_ms: now + 120_000,
        credential_id: credential,
        has_unknown_security_field: false,
    };
    IssuedAuthorization::issue(payload, &test_only_issuer_signing_key()).unwrap()
}

/// Read one raw wire frame (4-byte big-endian prefix + envelope
/// bytes) straight off the socket — exactly what the peer sent.
fn s03_read_raw_wire_frame(stream: &mut TcpStream) -> Vec<u8> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).unwrap();
    let len = u32::from_be_bytes(prefix) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).unwrap();
    let mut wire = prefix.to_vec();
    wire.extend_from_slice(&body);
    wire
}

#[test]
fn s03_handshake_wire_is_real_protobuf_dual_process() {
    // The device's SERVER_HELLO, captured byte-for-byte off the real
    // loopback socket, must parse through the trusted receive path as
    // a genuine Protobuf `Envelope` + `Handshake` — proof the S-01
    // experiment no longer speaks the old TLV layout.
    let config = HandshakeConfig::short_timeouts();
    let (addr, device) = s03_device_addr(config, 2);

    // Connection 1: raw hello, then capture the server hello bytes.
    let session = [0x21u8; 16];
    let mut raw = TcpStream::connect(addr).unwrap();
    send_raw_hello(
        &mut raw,
        true,
        0,
        true,
        1,
        session,
        "acct-1",
        "dev-1",
        1,
        &[
            qfcore_protocol::authorization::Capability::ViewDesktop,
            qfcore_protocol::authorization::Capability::InputPointer,
            qfcore_protocol::authorization::Capability::FileWrite,
        ],
        [0xAA; 16],
        false,
        &[],
    )
    .unwrap();
    let wire = s03_read_raw_wire_frame(&mut raw);
    let frame = decode_trusted_frame(&wire).expect("server hello must be a trusted frame");
    assert_eq!(
        frame.envelope.message_type, 1,
        "message_type must be HANDSHAKE"
    );
    assert_eq!(frame.envelope.session_id, session.to_vec());
    match &frame.inner {
        TrustedInner::Handshake(inner) => {
            assert_eq!(inner.protocol_major, Some(0));
            assert_eq!(inner.protocol_minor, Some(1));
            assert_eq!(inner.device_signature_alg, -7);
            assert_eq!(inner.device_key_id, test_device_kid().to_vec());
            assert!(
                !inner.challenge_response.is_empty(),
                "server hello must carry the COSE_Sign1 device proof"
            );
            assert_eq!(inner.challenge, [0xAA; 16], "challenge must be echoed");
        }
        other => panic!("expected Handshake inner message, got {other:?}"),
    }
    drop(raw);

    // Connection 2: the full handshake over the same Protobuf wire.
    let session2 = [0x22u8; 16];
    let params = ControllerParams {
        account_id: "acct-1".to_string(),
        device_id: "dev-1".to_string(),
        session_id: session2,
        generation: 1,
        requested_capabilities: vec![
            qfcore_protocol::authorization::Capability::ViewDesktop,
            qfcore_protocol::authorization::Capability::InputPointer,
            qfcore_protocol::authorization::Capability::FileWrite,
        ],
        challenge: [0xAA; 16],
        device_verifying_key: test_device_verifying_key(),
        device_kid: test_device_kid(),
        issued: s03_issue(session2, [0x23u8; 16]),
        attempt_zero_rtt: false,
        tls_cert_kid: None,
        early_data: Vec::new(),
    };
    let stream = TcpStream::connect(addr).unwrap();
    let mut controller = run_controller_handshake(stream, &params, config).unwrap();
    assert_eq!(controller.negotiated, (0, 1));
    controller.send_close().unwrap();
    drop(controller);

    let reports = device.join().unwrap();
    assert_eq!(reports.len(), 2);
    assert!(
        !reports[0].completed_handshake,
        "the raw capture connection never presented a credential"
    );
    assert!(reports[1].completed_handshake);
    assert!(reports[1].reached_transport_ready);
    assert!(reports[1].error.is_none());
}

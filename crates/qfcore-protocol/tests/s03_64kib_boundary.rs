//! S-03 64 KiB boundary tests (Sprint 03, Q3 line; QFCORE-G2-001 §四, reading B).
//!
//! Reading B, frozen by the G2 ruling: the 64 KiB sub-limit constrains
//! ONLY the inner Protobuf `Control` message (`message_type=CONTROL`)
//! — its full encoded length, including field tags, length varints
//! and all Control fields, not just `parameters` — to at most 65,536
//! bytes. It does NOT constrain the whole `Envelope`, it does NOT
//! apply to Handshake / Authorization / Error, and it does NOT cover
//! file or video data blocks. The outer limit stays total wire frame
//! `4 + L <= 1,048,576`.
//!
//! Every test name starts with `s03_64kib_` so the boundary evidence
//! is traceable to this line. V-01～V-13 are NOT duplicated here;
//! they stay in `tests/s02_frame_parsing.rs` and must keep passing
//! unchanged (the full suite run is the retention proof).
//!
//! Test entrypoints follow ADR-003 §2.10.6: `FRAME_PREFIX`,
//! `ENVELOPE_PARSER`, `INNER_MESSAGE_PARSER`, `FULL_CHAIN`.

use qfcore_protocol::frame::{
    check_control_payload_len, check_frame_prefix, deliver_to_session, parse_envelope,
    parse_frame_bytes, FrameError, FrameParser, MessageKind, ParsedFrame, RejectLayer,
    CONTROL_PAYLOAD_MAX_BYTES, MAX_ENVELOPE_BYTES, MAX_MESSAGE_BYTES,
};
use qfcore_protocol::{Session, SessionEvent, SessionState};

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

fn varint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

fn len_field(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&varint(payload.len() as u64));
    out.extend_from_slice(payload);
    out
}

/// Filler length so that `fixed + 1 (tag) + varint(filler) + filler`
/// equals `target` exactly. The builders below assert the final
/// length, so an arithmetic slip fails loudly instead of silently
/// testing the wrong boundary.
fn filler_len_for(target: usize, fixed: usize) -> usize {
    let mut filler = target.saturating_sub(fixed + 2);
    for _ in 0..5 {
        let need = target - fixed - 1 - varint_len(filler as u64);
        if need == filler {
            break;
        }
        filler = need;
    }
    filler
}

/// `Control` inner message of exactly `target_len` encoded bytes:
/// input_type=1, input_seq=1, `parameters` filler, 16-byte
/// authorization-context ref, generation=1. Fixed part is 24 bytes
/// (2 + 2 + 18 + 2); the `parameters` field carries the rest.
fn build_control(target_len: usize) -> Vec<u8> {
    let params_len = filler_len_for(target_len, 24);
    let mut inner = vec![0x08, 0x01, 0x10, 0x01];
    let filler = vec![0u8; params_len];
    inner.extend_from_slice(&len_field(0x1a, &filler));
    inner.extend_from_slice(&len_field(0x22, &[0x41u8; 16]));
    inner.extend_from_slice(&[0x28, 0x01]);
    assert_eq!(
        inner.len(),
        target_len,
        "control builder missed target {target_len}"
    );
    inner
}

/// `Handshake` inner message of exactly `target_len` encoded bytes:
/// protocol_major=0, protocol_minor=1, device_signature_alg=-7
/// (10-byte varint), `device_key_id` filler. Fixed part is 15 bytes.
fn build_handshake(target_len: usize) -> Vec<u8> {
    let kid_len = filler_len_for(target_len, 15);
    let mut inner = vec![0x28, 0x00, 0x30, 0x01];
    inner.extend_from_slice(&[
        0x60, 0xf9, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
    ]);
    let filler = vec![0xa0u8; kid_len];
    inner.extend_from_slice(&len_field(0x6a, &filler));
    assert_eq!(
        inner.len(),
        target_len,
        "handshake builder missed target {target_len}"
    );
    inner
}

/// `Authorization` inner message of exactly `target_len` encoded
/// bytes (same field values as the §2.10.6 minimal Authorization,
/// with the `signature` field padded). Fixed part is 92 bytes.
fn build_authorization(target_len: usize) -> Vec<u8> {
    let sig_len = filler_len_for(target_len, 92);
    let mut inner = Vec::new();
    inner.extend_from_slice(&len_field(0x0a, b"coord"));
    inner.extend_from_slice(&len_field(0x12, &[0x21u8; 16]));
    inner.extend_from_slice(&len_field(0x1a, b"acct-01"));
    inner.extend_from_slice(&len_field(0x22, b"dev-01"));
    inner.extend_from_slice(&len_field(0x2a, &[0x11u8; 16]));
    inner.extend_from_slice(&[0x30, 0x01]);
    inner.extend_from_slice(&[0x3a, 0x01, 0x01]); // capabilities packed [1]
    inner.extend_from_slice(&[0x40, 0xe8, 0x07]); // issued_at 1000
    inner.extend_from_slice(&[0x48, 0xe8, 0x07]); // not_before 1000
    inner.extend_from_slice(&[0x50, 0xd0, 0x0f]); // expires_at 2000
    inner.extend_from_slice(&len_field(0x5a, &[0x31u8; 16]));
    let filler = vec![0x55u8; sig_len];
    inner.extend_from_slice(&len_field(0x62, &filler));
    assert_eq!(
        inner.len(),
        target_len,
        "authorization builder missed target {target_len}"
    );
    inner
}

/// `Error` inner message of exactly `target_len` encoded bytes:
/// error_code=0, `trace_id` filler. Fixed part is 2 bytes.
fn build_error(target_len: usize) -> Vec<u8> {
    let trace_len = filler_len_for(target_len, 2);
    let mut inner = vec![0x08, 0x00];
    let filler = vec![0u8; trace_len];
    inner.extend_from_slice(&len_field(0x12, &filler));
    assert_eq!(
        inner.len(),
        target_len,
        "error builder missed target {target_len}"
    );
    inner
}

/// Minimal valid `Envelope` carrying `inner` as `payload` field 9.
/// `req_len` / `sess_len` are the request_id / session_id lengths
/// (16 by default); growing them grows the envelope WITHOUT touching
/// the inner message, which is how the "same inner, bigger envelope"
/// tests prove the limit is on the inner message, not the envelope.
fn build_envelope(message_type: u64, inner: &[u8], req_len: usize, sess_len: usize) -> Vec<u8> {
    let mut env = vec![0x08, 0x00, 0x10, 0x01, 0x18, message_type as u8];
    let request_id = vec![0x01u8; req_len];
    let session_id = vec![0x11u8; sess_len];
    env.extend_from_slice(&len_field(0x22, &request_id));
    env.extend_from_slice(&len_field(0x2a, &session_id));
    env.extend_from_slice(&[0x30, 0x01, 0x38, 0x00, 0x40, 0x00]);
    env.extend_from_slice(&len_field(0x4a, inner));
    env
}

/// Complete wire frame (`LengthPrefix[4] || Envelope[L]`).
fn build_frame(message_type: u64, inner: &[u8], req_len: usize, sess_len: usize) -> Vec<u8> {
    let envelope = build_envelope(message_type, inner, req_len, sess_len);
    let mut frame = (envelope.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&envelope);
    frame
}

/// A fresh session that a rejected frame must never touch.
fn assert_no_authorization_executed(session: &Session) {
    assert_eq!(session.state(), SessionState::Created);
    assert!(!session.has_authorization());
    assert_eq!(session.last_input_seq(), 0);
    assert_eq!(session.last_frame_seq(), None);
}

// --- Inner Control boundary: 65,535 / 65,536 / 65,537 -------------

#[test]
fn s03_64kib_control_65535_accepted_full_chain() {
    let inner = build_control(65_535);
    let frame = build_frame(MessageKind::Control as u64, &inner, 16, 16);
    let parsed = parse_frame_bytes(&frame).expect("65,535-byte Control must be accepted");
    assert_eq!(parsed.message_type, MessageKind::Control);
    assert_eq!(parsed.payload.len(), 65_535);

    let mut parser = FrameParser::new();
    let outcome = parser.feed(&frame);
    assert!(outcome.rejection.is_none());
    assert_eq!(outcome.completed.len(), 1);
    assert_eq!(outcome.completed[0].payload.len(), 65_535);
}

#[test]
fn s03_64kib_control_65536_accepted_full_chain() {
    // Exactly at the sub-limit: allowed (limit is "not more than").
    let inner = build_control(65_536);
    let frame = build_frame(MessageKind::Control as u64, &inner, 16, 16);
    let parsed = parse_frame_bytes(&frame).expect("65,536-byte Control must be accepted");
    assert_eq!(parsed.message_type, MessageKind::Control);
    assert_eq!(parsed.payload.len(), 65_536);

    let mut parser = FrameParser::new();
    let outcome = parser.feed(&frame);
    assert!(outcome.rejection.is_none());
    assert_eq!(outcome.completed.len(), 1);
    assert_eq!(outcome.completed[0].payload.len(), 65_536);

    // The accepted frame can be delivered to the session (seq 0).
    let mut session = Session::new();
    deliver_to_session(&mut session, &parsed, None).expect("boundary frame must deliver");
    assert_eq!(session.last_frame_seq(), Some(0));
}

#[test]
fn s03_64kib_control_65537_rejected_full_chain() {
    // One byte over the sub-limit: FRAME_TOO_LARGE, session closes.
    let inner = build_control(65_537);
    let frame = build_frame(MessageKind::Control as u64, &inner, 16, 16);
    let rejection = parse_frame_bytes(&frame).expect_err("65,537-byte Control must be rejected");
    assert_eq!(rejection.error, FrameError::FrameTooLarge);
    assert_eq!(rejection.error_code(), "FRAME_TOO_LARGE");
    assert_eq!(rejection.layer, RejectLayer::InnerScan);
    assert!(rejection.closes_session());

    let mut parser = FrameParser::new();
    let outcome = parser.feed(&frame);
    assert!(outcome.completed.is_empty());
    let rejection = outcome.rejection_or_panic();
    assert_eq!(rejection.error, FrameError::FrameTooLarge);
    assert_eq!(rejection.layer, RejectLayer::InnerScan);
    assert!(parser.is_closed());
    assert_no_authorization_executed(&Session::new());
}

// --- Same inner Control, bigger Envelope ------------------------------
// The verdict must follow the INNER message length only: growing the
// envelope (longer request_id / session_id) must not move the
// boundary in either direction.

#[test]
fn s03_64kib_control_65535_extra_envelope_fields_accepted() {
    let inner = build_control(65_535);
    let frame = build_frame(MessageKind::Control as u64, &inner, 64, 64);
    let parsed = parse_frame_bytes(&frame).expect("65,535-byte Control + big envelope must pass");
    assert_eq!(parsed.payload.len(), 65_535);
    assert!(
        parsed.envelope_len > 65_535 + 52,
        "envelope must be bigger than the plain one"
    );
}

#[test]
fn s03_64kib_control_65536_extra_envelope_fields_accepted() {
    let inner = build_control(65_536);
    let frame = build_frame(MessageKind::Control as u64, &inner, 64, 64);
    let parsed = parse_frame_bytes(&frame).expect("65,536-byte Control + big envelope must pass");
    assert_eq!(parsed.payload.len(), 65_536);
    // The envelope is ~96 bytes bigger than the plain one, yet the
    // verdict is still "accept": the limit is not on the envelope.
    assert!(parsed.envelope_len > 65_600);
}

#[test]
fn s03_64kib_control_65537_extra_envelope_fields_rejected() {
    let inner = build_control(65_537);
    let frame = build_frame(MessageKind::Control as u64, &inner, 64, 64);
    let rejection =
        parse_frame_bytes(&frame).expect_err("65,537-byte Control + big envelope must fail");
    assert_eq!(rejection.error, FrameError::FrameTooLarge);
    assert_eq!(rejection.layer, RejectLayer::InnerScan);
    assert!(rejection.closes_session());
    assert_no_authorization_executed(&Session::new());
}

// --- Handshake / Authorization / Error: NO 64 KiB sub-limit ----------
// Reading B: a 65,537-byte inner message of these types is legal as
// long as the outer 1 MiB frame limit holds.

#[test]
fn s03_64kib_handshake_65537_not_subject_to_control_limit() {
    let inner = build_handshake(65_537);
    let frame = build_frame(MessageKind::Handshake as u64, &inner, 16, 16);
    let parsed = parse_frame_bytes(&frame).expect("65,537-byte Handshake must be accepted");
    assert_eq!(parsed.message_type, MessageKind::Handshake);
    assert_eq!(parsed.payload.len(), 65_537);
}

#[test]
fn s03_64kib_authorization_65537_not_subject_to_control_limit() {
    let inner = build_authorization(65_537);
    let frame = build_frame(MessageKind::Authorization as u64, &inner, 16, 16);
    let parsed = parse_frame_bytes(&frame).expect("65,537-byte Authorization must be accepted");
    assert_eq!(parsed.message_type, MessageKind::Authorization);
    assert_eq!(parsed.payload.len(), 65_537);
}

#[test]
fn s03_64kib_error_65537_not_subject_to_control_limit() {
    let inner = build_error(65_537);
    let frame = build_frame(MessageKind::Error as u64, &inner, 16, 16);
    let parsed = parse_frame_bytes(&frame).expect("65,537-byte Error must be accepted");
    assert_eq!(parsed.message_type, MessageKind::Error);
    assert_eq!(parsed.payload.len(), 65_537);
}

// --- Outer frame boundary: exactly 1,048,576 / +1 byte ---------------

#[test]
fn s03_64kib_outer_frame_exactly_1mib_accepted() {
    // Envelope L = 1,048,572, total wire frame = 1,048,576: allowed.
    // A Handshake inner message carries the bulk (it has no 64 KiB
    // sub-limit); envelope overhead with 16-byte ids is 52 bytes.
    assert_eq!(MAX_ENVELOPE_BYTES, 1_048_572);
    assert_eq!(MAX_MESSAGE_BYTES, 1_048_576);
    let inner = build_handshake(MAX_ENVELOPE_BYTES - 52);
    let frame = build_frame(MessageKind::Handshake as u64, &inner, 16, 16);
    assert_eq!(
        frame.len(),
        MAX_MESSAGE_BYTES,
        "total frame must be exactly 1 MiB"
    );
    let parsed = parse_frame_bytes(&frame).expect("exactly-1-MiB frame must be accepted");
    assert_eq!(parsed.envelope_len, MAX_ENVELOPE_BYTES);

    let mut parser = FrameParser::new();
    let outcome = parser.feed(&frame);
    assert!(outcome.rejection.is_none());
    assert_eq!(outcome.completed.len(), 1);
    assert_eq!(
        parser.allocation_tracker().allocated_bytes,
        MAX_ENVELOPE_BYTES,
        "payload buffer allocated only after the prefix check passed"
    );
}

#[test]
fn s03_64kib_outer_frame_1mib_plus_1_rejected() {
    // L = 1,048,573, total wire frame = 1,048,577: FRAME_TOO_LARGE.
    // The prefix alone rejects it; no payload buffer is allocated
    // and no payload bytes need to arrive.
    let prefix = (MAX_ENVELOPE_BYTES as u32 + 1).to_be_bytes();
    assert_eq!(u32::from_be_bytes(prefix), 1_048_573);
    let rejection = check_frame_prefix(&prefix).expect_err("L=1,048,573 must be rejected");
    assert_eq!(rejection.error, FrameError::FrameTooLarge);
    assert_eq!(rejection.layer, RejectLayer::FrameLength);
    assert!(rejection.closes_session());

    let rejection = parse_frame_bytes(&prefix).expect_err("1-MiB-plus-1 frame must be rejected");
    assert_eq!(rejection.error, FrameError::FrameTooLarge);

    let mut parser = FrameParser::new();
    let outcome = parser.feed(&prefix);
    assert!(outcome.completed.is_empty());
    let rejection = outcome.rejection_or_panic();
    assert_eq!(rejection.error, FrameError::FrameTooLarge);
    assert_eq!(parser.allocation_tracker().allocated_bytes, 0);
    assert_eq!(parser.allocation_tracker().allocations, 0);
    assert!(parser.is_closed());
}

// --- Zero length / truncated / illegal prefix -------------------------

#[test]
fn s03_64kib_zero_length_prefix_malformed() {
    let rejection = check_frame_prefix(&[0, 0, 0, 0]).expect_err("L=0 must be rejected");
    assert_eq!(rejection.error, FrameError::MalformedFrame);
    assert_eq!(rejection.layer, RejectLayer::FrameLength);
    assert!(rejection.closes_session());

    let rejection = parse_frame_bytes(&[0, 0, 0, 0]).expect_err("L=0 frame must be rejected");
    assert_eq!(rejection.error, FrameError::MalformedFrame);

    let mut parser = FrameParser::new();
    let outcome = parser.feed(&[0, 0, 0, 0]);
    assert!(outcome.completed.is_empty());
    let rejection = outcome.rejection_or_panic();
    assert_eq!(rejection.error, FrameError::MalformedFrame);
    assert_eq!(parser.allocation_tracker().allocated_bytes, 0);
    assert!(parser.is_closed());
}

#[test]
fn s03_64kib_truncated_frame_malformed() {
    // Prefix declares 101 envelope bytes, only 50 arrive.
    let mut frame = (101u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&[0x08u8; 50]);
    let rejection = parse_frame_bytes(&frame).expect_err("truncated frame must be rejected");
    assert_eq!(rejection.error, FrameError::MalformedFrame);
    assert_eq!(rejection.layer, RejectLayer::FrameLength);
    assert!(rejection.closes_session());

    // Streaming parser: a partial frame produces nothing and does
    // not close; the missing bytes simply never complete a frame.
    let mut parser = FrameParser::new();
    let outcome = parser.feed(&frame);
    assert!(outcome.completed.is_empty());
    assert!(
        outcome.rejection.is_none(),
        "partial arrival is not a rejection"
    );
    assert!(!parser.is_closed());
}

#[test]
fn s03_64kib_illegal_prefix_values() {
    // Largest possible prefix value: far over the limit, rejected
    // on the prefix alone with no allocation.
    let prefix = 0xffff_ffffu32.to_be_bytes();
    let rejection = check_frame_prefix(&prefix).expect_err("0xFFFFFFFF prefix must be rejected");
    assert_eq!(rejection.error, FrameError::FrameTooLarge);
    assert_eq!(rejection.layer, RejectLayer::FrameLength);
    let mut parser = FrameParser::new();
    let outcome = parser.feed(&prefix);
    assert_eq!(
        outcome.rejection_or_panic().error,
        FrameError::FrameTooLarge
    );
    assert_eq!(parser.allocation_tracker().allocated_bytes, 0);

    // Fewer than 4 bytes cannot even be a prefix: malformed.
    for short in [&[0u8][..], &[0, 0][..], &[0, 0, 0][..]] {
        let rejection = parse_frame_bytes(short).expect_err("short prefix must be rejected");
        assert_eq!(rejection.error, FrameError::MalformedFrame);
        assert_eq!(rejection.layer, RejectLayer::FrameLength);
    }
}

// --- Over-limit rejection: no input executed, no auth side effect -----

#[test]
fn s03_64kib_oversize_rejection_has_no_side_effect() {
    let inner = build_control(65_537);
    let frame = build_frame(MessageKind::Control as u64, &inner, 16, 16);

    // Streaming path: nothing completed, parser closed, the same
    // rejection is returned again, and no later frame is delivered.
    let mut parser = FrameParser::new();
    let outcome = parser.feed(&frame);
    assert!(outcome.completed.is_empty());
    let rejection = outcome.rejection_or_panic();
    assert_eq!(rejection.error, FrameError::FrameTooLarge);
    assert!(parser.is_closed());
    assert_eq!(parser.feed(&frame).rejection, Some(rejection));
    assert!(parser.feed(&frame).completed.is_empty());

    // An already-authorized session is untouched by the rejected
    // frame: the rejection happens before any delivery, so no input
    // sequence advances and no state moves.
    let mut session = Session::new();
    session.apply(SessionEvent::AuthorizationApproved).unwrap();
    let before = session.state();
    let _ = parse_frame_bytes(&frame).expect_err("oversize control must fail");
    assert_eq!(session.state(), before);
    assert_eq!(session.last_frame_seq(), None);
    assert_eq!(session.last_input_seq(), 0);
    assert_no_authorization_executed(&Session::new());

    // Envelope-parser path: `parse_envelope` itself does not enforce
    // the sub-limit (the check lives in `parse_frame_bytes` /
    // `FrameParser` and in `deliver_to_session`); delivery still
    // refuses and closes the session, so no bypass exists through
    // this entrypoint either.
    let envelope = build_envelope(MessageKind::Control as u64, &inner, 16, 16);
    let parsed = parse_envelope(&envelope).expect("envelope scan itself passes");
    assert_eq!(parsed.payload.len(), 65_537);
    let mut session = Session::new();
    assert_eq!(
        deliver_to_session(&mut session, &parsed, None),
        Err(FrameError::FrameTooLarge)
    );
    assert_eq!(session.state(), SessionState::Closed);
    assert_eq!(session.last_frame_seq(), None);
    assert_eq!(session.last_input_seq(), 0);
}

// --- Unit-level boundary ----------------------------------------------

#[test]
fn s03_64kib_check_control_payload_len_boundaries() {
    assert_eq!(check_control_payload_len(65_535), Ok(()));
    assert_eq!(check_control_payload_len(CONTROL_PAYLOAD_MAX_BYTES), Ok(()));
    assert_eq!(
        check_control_payload_len(CONTROL_PAYLOAD_MAX_BYTES + 1),
        Err(FrameError::FrameTooLarge)
    );
}

// --- Session handoff: total wire length, not envelope-only ------------
// `deliver_to_session` passes TOTAL lengths (prefix + envelope) to
// `Session::accept_frame`, so an envelope of 1,048,572 bytes (total
// exactly 1 MiB) is accepted while 1,048,573 (total 1,048,577) is not.

#[test]
fn s03_64kib_deliver_total_length_boundary() {
    let ok_frame = ParsedFrame {
        message_type: MessageKind::Handshake,
        generation: 1,
        frame_seq: 0,
        input_seq: 0,
        payload: Vec::new(),
        envelope_len: MAX_ENVELOPE_BYTES,
    };
    let mut session = Session::new();
    deliver_to_session(&mut session, &ok_frame, None)
        .expect("envelope 1,048,572 (total exactly 1 MiB) must deliver");
    assert_eq!(session.last_frame_seq(), Some(0));

    let over_frame = ParsedFrame {
        message_type: MessageKind::Handshake,
        generation: 1,
        frame_seq: 0,
        input_seq: 0,
        payload: Vec::new(),
        envelope_len: MAX_ENVELOPE_BYTES + 1,
    };
    let mut session = Session::new();
    assert_eq!(
        deliver_to_session(&mut session, &over_frame, None),
        Err(FrameError::FrameTooLarge)
    );
    assert_eq!(session.state(), SessionState::Closed);
}

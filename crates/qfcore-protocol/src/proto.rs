//! Protobuf wire types and the trusted receive path (Sprint 03 L3).
//!
//! Generated types come from the single source of truth
//! `proto/qfcore/v1/core.proto` (prost 0.14.6 / prost-build 0.14.6,
//! generated into `OUT_DIR`, never committed).
//!
//! # Trust order — read this before touching this module
//!
//! Plain prost decoding **discards unknown fields** (proven by the
//! compatibility-proof tests in `tests/s03_prost.rs`: an `Envelope`
//! carrying unknown field 99 decodes `Ok` and re-encodes without it;
//! an unknown capability enum 99 is kept as a raw `i32` without any
//! error; a duplicated `device_signature_alg` silently takes the last
//! value). Plain prost therefore **must never be used directly on the
//! trusted receive path**.
//!
//! The trusted receive path is the dual-layer architecture approved
//! by G2 (QFCORE-G2-001 §五):
//!
//! 1. length / resource-budget pre-check (`frame::check_frame_prefix`);
//! 2. strict wire scanner (`frame::parse_envelope` /
//!    `frame::parse_inner_message`) — the authoritative unknown-field,
//!    duplicate-field, unknown-enum and illegal-algorithm gate; it
//!    runs on the raw field numbers BEFORE any prost object exists;
//! 3. prost decode of the generated types in this module — only
//!    reachable after step 2 passed, so prost can never silently
//!    drop a security field;
//! 4. COSE verification / credential consumption / capability checks /
//!    state machine (existing `signature` / `credential` / `Session`
//!    code, unchanged by this module);
//! 5. business execution.
//!
//! The hand-written scanner is NOT deprecated: it stays the front
//! security control and no longer owns full business-message
//! encode/decode — that is what the generated types do now.
//!
//! # No-divergence property
//!
//! For scanner-accepted bytes, prost either decodes to the same field
//! values or fails with a wire-type error (fail-closed): prost errors
//! on wire-type mismatches instead of reinterpreting a field, and the
//! scanner already rejected every unknown field, duplicate
//! should-be-unique field and unknown enum value before prost runs.
//! Round-trip equality is *semantic* (the decoded struct), not byte
//! equality: proto3 omits default-valued scalars on encode, so an
//! envelope that explicitly encodes `frame_seq = 0` / `input_seq = 0`
//! (4 bytes, as the ADR-003 golden vectors do) re-encodes 4 bytes
//! shorter — the values still decode to 0. `tests/s03_prost.rs`
//! proves the semantic round-trip for all five message types plus a
//! wire-type-mismatch fail-closed case.

/// Generated message types for package `qfcore.v1`
/// (`proto/qfcore/v1/core.proto`).
///
/// The doc comments in the generated file come verbatim from the
/// `.proto` comments; their list indentation is the `.proto` file's
/// own style, not hand-written Rust docs. The lint below silences
/// clippy's doc-indentation complaint for this generated module only
/// — never "fix" it by editing the generated file, and never reword
/// the `.proto` comments just to satisfy the linter.
#[allow(clippy::doc_overindented_list_items)]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/qfcore.v1.rs"));
}

pub use generated::{Authorization, Control, Envelope, Error, Handshake};
pub use generated::{
    Capability as ProtoCapability, ErrorCode as ProtoErrorCode, InputType as ProtoInputType,
    MessageType as ProtoMessageType,
};

use prost::Message;

use crate::frame::{
    check_frame_prefix, parse_envelope, parse_frame_bytes, parse_inner_message, FrameError,
    FrameRejection, MessageKind, RejectLayer, CONTROL_PAYLOAD_MAX_BYTES, LENGTH_PREFIX_BYTES,
    MAX_ENVELOPE_BYTES,
};

/// The inner message of a trusted frame, decoded from generated types
/// only after the strict scanner accepted the raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedInner {
    Handshake(Handshake),
    Authorization(Authorization),
    Control(Control),
    Error(Error),
}

/// One fully trusted frame: the decoded `Envelope` plus its decoded
/// inner message. Reaching this type proves the bytes passed the
/// length pre-check, the envelope scan, the inner scan, and prost
/// decoding — in that order. No authorization has been executed by
/// decoding; capability grants, session transitions and input
/// execution happen only when the caller hands the frame to the
/// session (see `frame::deliver_to_session`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedFrame {
    pub envelope: Envelope,
    pub inner: TrustedInner,
}

/// Encode one `Envelope` into wire bytes: 4-byte big-endian length
/// prefix + prost-encoded envelope (QFCore Control Framing v1,
/// ADR-003 §2.10.5).
///
/// **Frozen single-LP4 path (Sprint 04 L1 修订 3): the output of this
/// function is a complete wire frame and must NEVER be passed to
/// `qfcore_transport::QuicSendStream::send_frame` — that would add a
/// second length prefix. The QUIC path takes the bare Envelope
/// (`envelope.encode_to_vec()`) and lets `send_frame` add the one and
/// only prefix. A double-prefixed frame is rejected at the receiver
/// by `decode_trusted_frame` (`MALFORMED_FRAME`), proven by
/// `tests/s04_single_lp4.rs`.**
pub fn encode_frame(envelope: &Envelope) -> Vec<u8> {
    let body = envelope.encode_to_vec();
    debug_assert!(
        (1..=MAX_ENVELOPE_BYTES).contains(&body.len()),
        "envelope of {} bytes is outside the framing range",
        body.len()
    );
    let mut out = Vec::with_capacity(LENGTH_PREFIX_BYTES + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Decode one complete wire frame (`LengthPrefix[4] || Envelope[L]`)
/// through the trusted receive path — test entrypoint `FULL_CHAIN`.
///
/// Runs, in order: length-prefix check, envelope scan, inner scan,
/// then prost decode of envelope and inner message. Any failure
/// rejects the whole message before any authorization executes.
pub fn decode_trusted_frame(bytes: &[u8]) -> Result<TrustedFrame, FrameRejection> {
    // Full-chain entry: the length-prefix + envelope + inner scan
    // runs first; prost decode runs only on scanner-accepted bytes.
    parse_frame_bytes(bytes)?;
    decode_trusted_envelope(&bytes[LENGTH_PREFIX_BYTES..])
}

/// Decode bare `Envelope` bytes through the trusted receive path —
/// test entrypoint `ENVELOPE_PARSER`.
///
/// This is the **frozen QUIC-path decode entrypoint** (Sprint 04 L1
/// 修订 3): `QuicRecvStream::recv_frame` strips the single length
/// prefix and hands the bare Envelope here. Callers must pass bare
/// bytes (`Envelope::encode_to_vec()` output), never `encode_frame`
/// output — a prefixed input is rejected as `MALFORMED_FRAME`.
///
/// Size checks are NOT bypassed by skipping the complete-frame
/// entrypoint: this function enforces the same two limits as
/// `parse_frame_bytes` / `decode_trusted_frame` before any scan runs:
/// 1. outer length — bare bytes over `MAX_ENVELOPE_BYTES` (1,048,572)
///    are `FRAME_TOO_LARGE`;
/// 2. inner Control sub-limit — a `message_type=CONTROL` inner message
///    over `CONTROL_PAYLOAD_MAX_BYTES` (65,536) is `FRAME_TOO_LARGE`
///    (QFCORE-G2-001 §四 reading B; Handshake / Authorization / Error
///    are not subject to this sub-limit).
///
/// Runs the envelope scan (which includes the inner scan) and then
/// prost-decodes envelope and inner message, in that order.
pub fn decode_trusted_envelope(bytes: &[u8]) -> Result<TrustedFrame, FrameRejection> {
    if bytes.is_empty() {
        return Err(FrameRejection::new(
            FrameError::MalformedFrame,
            RejectLayer::EnvelopeScan,
        ));
    }
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(FrameRejection::new(
            FrameError::FrameTooLarge,
            RejectLayer::FrameLength,
        ));
    }
    let parsed = parse_envelope(bytes)?;
    if parsed.message_type == MessageKind::Control
        && parsed.payload.len() > CONTROL_PAYLOAD_MAX_BYTES
    {
        return Err(FrameRejection::new(
            FrameError::FrameTooLarge,
            RejectLayer::InnerScan,
        ));
    }
    let envelope = Envelope::decode(bytes).map_err(|_| {
        // The scanner already accepted these bytes, so a prost failure
        // here is a wire-type disagreement: fail closed.
        FrameRejection::new(FrameError::MalformedFrame, RejectLayer::FieldLength)
    })?;
    let inner = decode_trusted_inner(parsed.message_type, &parsed.payload)?;
    Ok(TrustedFrame { envelope, inner })
}

/// Decode one bare inner message through the trusted receive path —
/// test entrypoint `INNER_MESSAGE_PARSER`.
///
/// The strict scanner runs first; prost decode runs only on
/// scanner-accepted bytes.
pub fn decode_trusted_inner(
    kind: MessageKind,
    bytes: &[u8],
) -> Result<TrustedInner, FrameRejection> {
    parse_inner_message(kind, bytes)?;
    let malformed = || FrameRejection::new(FrameError::MalformedFrame, RejectLayer::FieldLength);
    match kind {
        MessageKind::Handshake => Ok(TrustedInner::Handshake(
            Handshake::decode(bytes).map_err(|_| malformed())?,
        )),
        MessageKind::Authorization => Ok(TrustedInner::Authorization(
            Authorization::decode(bytes).map_err(|_| malformed())?,
        )),
        MessageKind::Control => Ok(TrustedInner::Control(
            Control::decode(bytes).map_err(|_| malformed())?,
        )),
        MessageKind::Error => Ok(TrustedInner::Error(
            Error::decode(bytes).map_err(|_| malformed())?,
        )),
    }
}

/// Map a generated `Capability` number to the crate's `Capability`.
///
/// The scanner already rejected unknown / forbidden values before
/// prost ran; this is a defensive second check for code that builds
/// capabilities from prost values.
pub fn proto_capability_to_capability(
    value: i32,
) -> Result<crate::authorization::Capability, FrameRejection> {
    use crate::authorization::Capability;
    match value {
        1 => Ok(Capability::ViewDesktop),
        2 => Ok(Capability::InputKeyboard),
        3 => Ok(Capability::InputPointer),
        4 => Ok(Capability::ClipboardRead),
        5 => Ok(Capability::ClipboardWrite),
        6 => Ok(Capability::FileRead),
        7 => Ok(Capability::FileWrite),
        _ => Err(FrameRejection::new(
            FrameError::PolicyDenied,
            RejectLayer::EnumCheck,
        )),
    }
}

/// Convert crate capabilities to generated proto numbers, in the
/// fixed ascending order the signature canonical form requires
/// (ADR-003 §2.9).
pub fn capabilities_to_proto(capabilities: &[crate::authorization::Capability]) -> Vec<i32> {
    let mut numbers: Vec<i32> = capabilities
        .iter()
        .map(|capability| i32::from(capability.proto_number()))
        .collect();
    numbers.sort_unstable();
    numbers
}

/// Map a frozen PROTOCOL-v1 §8 error-code string to its generated
/// `ErrorCode` number. The two experiment-local codes
/// (`TRANSPORT_LOST` has a real enum value; `INTERNAL_ERROR` has
/// none) are handled by the caller: `INTERNAL_ERROR` is never put on
/// the wire as a code — see `handshake::send_error`.
pub fn error_code_str_to_proto(code: &str) -> Option<i32> {
    Some(match code {
        "ERROR_CODE_UNSPECIFIED" | "UNSPECIFIED" => 0,
        "AUTH_REQUIRED" => 1,
        "DEVICE_REVOKED" => 2,
        "SESSION_EXPIRED" => 3,
        "INPUT_NOT_READY" => 4,
        "TRANSPORT_LOST" => 5,
        "FRAME_TIMEOUT" => 6,
        "POLICY_DENIED" => 7,
        "INCOMPATIBLE_VERSION" => 8,
        "NONCE_REPLAY" => 9,
        "SEQUENCE_VIOLATION" => 10,
        "LEASE_EXPIRED" => 11,
        "RECOVERY_DENIED" => 12,
        "FRAME_TOO_LARGE" => 13,
        "MALFORMED_FRAME" => 14,
        // QFCORE-ADR-030 D-04 (2026-11-23): transfer-specific codes.
        // Never reuse an existing number.
        "MANIFEST_CONFLICT" => 15,
        "CHUNK_HASH_MISMATCH" => 16,
        _ => return None,
    })
}

/// Map a generated `ErrorCode` number back to its frozen §8 string.
/// Unknown numbers are contained as `POLICY_DENIED` (the scanner
/// rejects them before prost runs, so this is only reached for
/// values 0–16).
pub fn proto_error_code_to_str(value: i32) -> &'static str {
    match value {
        0 => "ERROR_CODE_UNSPECIFIED",
        1 => "AUTH_REQUIRED",
        2 => "DEVICE_REVOKED",
        3 => "SESSION_EXPIRED",
        4 => "INPUT_NOT_READY",
        5 => "TRANSPORT_LOST",
        6 => "FRAME_TIMEOUT",
        7 => "POLICY_DENIED",
        8 => "INCOMPATIBLE_VERSION",
        9 => "NONCE_REPLAY",
        10 => "SEQUENCE_VIOLATION",
        11 => "LEASE_EXPIRED",
        12 => "RECOVERY_DENIED",
        13 => "FRAME_TOO_LARGE",
        14 => "MALFORMED_FRAME",
        // QFCORE-ADR-030 D-04 (2026-11-23).
        15 => "MANIFEST_CONFLICT",
        16 => "CHUNK_HASH_MISMATCH",
        _ => "POLICY_DENIED",
    }
}

/// Length-prefix pre-check shared by the trusted path, exposed for
/// tests that enter at `FRAME_PREFIX` (ADR-003 §2.10.6).
pub fn check_trusted_frame_prefix(
    prefix: &[u8; LENGTH_PREFIX_BYTES],
) -> Result<usize, FrameRejection> {
    check_frame_prefix(prefix)
}

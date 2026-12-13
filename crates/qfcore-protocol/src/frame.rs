//! Frame length / structure validation (QFCORE-ADR-009 §三, G-05).
//!
//! Frozen error-code split (PROTOCOL-v1 §2.2):
//! - single frame total length exceeding 1 MiB, or an inner Control
//!   message (`message_type=CONTROL`) whose encoded Protobuf length
//!   exceeds 65,536 bytes → `FRAME_TOO_LARGE`, reject immediately
//!   and close the session. The 64 KiB sub-limit applies ONLY to
//!   the inner Control message, not to the whole `Envelope` and not
//!   to Handshake / Authorization / Error (QFCORE-G2-001 §四,
//!   reading B); those remain bounded by the outer 1 MiB frame
//!   limit and their own field rules.
//! - zero length, illegal prefix, or declared length != actual bytes
//!   arrived → `MALFORMED_FRAME`, reject and close the session;
//! - a structurally valid frame the session is not authorized for →
//!   `POLICY_DENIED` (the session is NOT closed by a policy denial);
//! - a missing version field, or a major version mismatch →
//!   `INCOMPATIBLE_VERSION` (ADR-010 G-09; explicit major 0 is legal).
//!
//! `POLICY_DENIED` is no longer the generic frame-parse error code.
//! The receiver must check the length prefix *before* allocating a
//! payload buffer; these functions model exactly that check.

/// Single frame total length limit, header included (PROTOCOL-v1 §2.2).
pub const MAX_MESSAGE_BYTES: usize = 1_048_576;
/// Sub-limit for the inner Control Protobuf message ONLY
/// (QFCORE-G2-001 §四, reading B; ADR-003 §2.5): a
/// `message_type=CONTROL` inner message whose encoded length exceeds
/// 65,536 bytes is `FRAME_TOO_LARGE`. Handshake / Authorization /
/// Error are NOT subject to this sub-limit; they remain bounded by
/// the outer 1 MiB frame limit and their own field rules. The value
/// is the full encoded length of the inner message (field tags,
/// length varints and all Control fields), not just `parameters`.
pub const CONTROL_PAYLOAD_MAX_BYTES: usize = 65_536;

/// Why a frame was rejected.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum FrameError {
    /// Frame or control payload exceeds the length limit.
    FrameTooLarge,
    /// Zero length, illegal prefix, or declared != actual length.
    MalformedFrame,
    /// Structurally valid frame, but the action is not authorized.
    PolicyDenied,
    /// `frame_seq` is not exactly `last_frame_seq + 1` (first frame 0).
    SequenceViolation,
    /// Session is already `Closed`.
    SessionExpired,
    /// Lease expired at the moment the frame arrived.
    LeaseExpired,
    /// Version field missing, or major version mismatch
    /// (ADR-010 G-09 / ADR-003 §2.4): explicit major 0 is legal,
    /// a missing field or a major != 0 is not.
    IncompatibleVersion,
}

impl FrameError {
    /// Wire error code (PROTOCOL-v1 §8) this rejection maps to.
    pub const fn error_code(self) -> &'static str {
        match self {
            FrameError::FrameTooLarge => "FRAME_TOO_LARGE",
            FrameError::MalformedFrame => "MALFORMED_FRAME",
            FrameError::PolicyDenied => "POLICY_DENIED",
            FrameError::SequenceViolation => "SEQUENCE_VIOLATION",
            FrameError::SessionExpired => "SESSION_EXPIRED",
            FrameError::LeaseExpired => "LEASE_EXPIRED",
            FrameError::IncompatibleVersion => "INCOMPATIBLE_VERSION",
        }
    }
}

/// The frozen PROTOCOL-v1 §8 error-code registry (14 codes, plus the
/// unspecified sentinel). Every crate maps its local error types onto
/// these semantics via a `protocol_code()` function; QFCT matchmaking
/// extension codes (DEVICE_OFFLINE etc.) stay distinct on the wire and
/// are registered against the nearest §8 meaning in
/// `docs/ERROR-CODE-MAPPING.md` — never silently merged into a generic
/// bucket.
pub const PROTOCOL_ERROR_CODES: &[&str] = &[
    "AUTH_REQUIRED",
    "DEVICE_REVOKED",
    "SESSION_EXPIRED",
    "INPUT_NOT_READY",
    "TRANSPORT_LOST",
    "FRAME_TIMEOUT",
    "POLICY_DENIED",
    "INCOMPATIBLE_VERSION",
    "NONCE_REPLAY",
    "SEQUENCE_VIOLATION",
    "LEASE_EXPIRED",
    "RECOVERY_DENIED",
    "FRAME_TOO_LARGE",
    "MALFORMED_FRAME",
];

/// True when `code` is a frozen §8 code (the unspecified sentinel is
/// not a §8 code; it marks local-only failures with no wire meaning).
pub fn is_protocol_error_code(code: &str) -> bool {
    PROTOCOL_ERROR_CODES.contains(&code)
}

/// Validate a frame length prefix BEFORE allocating a payload buffer.
///
/// `declared_len` / `actual_len` are TOTAL wire-frame lengths
/// (4-byte length prefix + `Envelope` bytes): `declared_len` is the
/// length-prefix value plus 4, `actual_len` is the number of bytes
/// that actually arrived including the prefix. The envelope-only
/// bound (`L <= 1_048_572`) lives in [`check_frame_prefix`] /
/// [`MAX_ENVELOPE_BYTES`]; this function checks the total
/// (`4 + L <= 1_048_576`).
pub const fn check_frame_length(declared_len: usize, actual_len: usize) -> Result<(), FrameError> {
    if declared_len == 0 {
        return Err(FrameError::MalformedFrame);
    }
    if declared_len > MAX_MESSAGE_BYTES {
        return Err(FrameError::FrameTooLarge);
    }
    if declared_len != actual_len {
        return Err(FrameError::MalformedFrame);
    }
    Ok(())
}

/// Sub-limit for the inner Control Protobuf message ONLY
/// (QFCORE-G2-001 §四, reading B): `payload_len` is the full encoded
/// length of a `message_type=CONTROL` inner message. Handshake /
/// Authorization / Error must NOT be passed here.
pub const fn check_control_payload_len(payload_len: usize) -> Result<(), FrameError> {
    if payload_len > CONTROL_PAYLOAD_MAX_BYTES {
        return Err(FrameError::FrameTooLarge);
    }
    Ok(())
}

/// Maximum `Envelope` bytes after the 4-byte length prefix
/// (QFCore Control Framing v1, ADR-003 §2.10.5, frozen):
/// `1 <= L <= 1_048_572`, total wire frame `4 + L <= 1_048_576`.
pub const MAX_ENVELOPE_BYTES: usize = MAX_MESSAGE_BYTES - 4;

/// Length of the big-endian frame length prefix.
pub const LENGTH_PREFIX_BYTES: usize = 4;

/// Known field numbers of the `Envelope` message itself
/// (`proto/qfcore/v1/core.proto`, fields 1–9). Kept as a named
/// constant (rather than an inline literal in [`parse_envelope`]) so
/// the Sprint 04 proto-field audit
/// (`tests/s04_proto_field_audit.rs`) can compare it against the
/// `.proto` source of truth field-for-field: any `.proto` field
/// added without updating this table fails CI.
pub const ENVELOPE_KNOWN_FIELDS: &[u32] = &[1, 2, 3, 4, 5, 6, 7, 8, 9];

/// Message kind carried by an `Envelope` (`message_type`, proto
/// `qfcore/v1/core.proto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageKind {
    Handshake = 1,
    Authorization = 2,
    Control = 3,
    Error = 4,
}

impl MessageKind {
    /// Map a raw `message_type` enum value, or `None` when the value
    /// is `UNSPECIFIED` (0) or unknown.
    pub const fn from_value(value: u64) -> Option<Self> {
        match value {
            1 => Some(MessageKind::Handshake),
            2 => Some(MessageKind::Authorization),
            3 => Some(MessageKind::Control),
            4 => Some(MessageKind::Error),
            _ => None,
        }
    }

    /// Known field numbers of this message's inner Protobuf message
    /// (ADR-003 §2.10.2). A field number outside this table is an
    /// unknown field.
    pub const fn known_fields(self) -> &'static [u32] {
        match self {
            MessageKind::Handshake => &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
            MessageKind::Authorization => &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            MessageKind::Control => &[1, 2, 3, 4, 5],
            MessageKind::Error => &[1, 2, 3, 4, 5],
        }
    }
}

/// Which layer of the receive chain rejected a frame
/// (ADR-003 §2.10.2a steps 1–6). Tests assert the layer, not just
/// the error code: a `POLICY_DENIED` from the envelope scan and one
/// from the inner-message scan are different evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RejectLayer {
    /// Step 1: 4-byte length-prefix / resource-budget check.
    FrameLength,
    /// Step 2: `Envelope` field scan (unknown / duplicate fields).
    EnvelopeScan,
    /// Step 4: inner-message field scan.
    InnerScan,
    /// Step 4 (inside): unknown enum value in a security field.
    EnumCheck,
    /// §2.10.4: a should-be-unique field appeared twice.
    DuplicateField,
    /// §2.8 / PROTOCOL-v1 §13.4: illegal signature-algorithm value.
    AlgorithmCheck,
    /// Step 2 (inside): version field missing or major mismatch.
    VersionCheck,
    /// A `LEN` field declares more bytes than remain. Checked
    /// before any unknown-field judgement (V-10).
    FieldLength,
}

/// A frame rejection: the wire error, where it was caught, and
/// whether the session must close. `FRAME_TOO_LARGE` and
/// `MALFORMED_FRAME` always close the session; `POLICY_DENIED`
/// does not close it (frozen split, see the module docs);
/// `INCOMPATIBLE_VERSION` refuses the connection, so it closes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameRejection {
    pub error: FrameError,
    pub layer: RejectLayer,
}

impl FrameRejection {
    pub const fn new(error: FrameError, layer: RejectLayer) -> Self {
        Self { error, layer }
    }

    /// Whether the session must close on this rejection.
    pub const fn closes_session(self) -> bool {
        match self.error {
            FrameError::FrameTooLarge
            | FrameError::MalformedFrame
            | FrameError::IncompatibleVersion
            | FrameError::SessionExpired
            | FrameError::LeaseExpired => true,
            FrameError::PolicyDenied | FrameError::SequenceViolation => false,
        }
    }

    /// Wire error code (PROTOCOL-v1 §8).
    pub const fn error_code(self) -> &'static str {
        self.error.error_code()
    }
}

/// Observed heap allocation performed by the parser.
///
/// The parser records an allocation only AFTER the length prefix
/// has been validated, so a test can prove "checked before
/// allocating": feeding a 2 MiB length prefix must leave
/// `allocated_bytes == 0` (S-02-T1). The 4-byte prefix buffer is a
/// fixed stack array and is never counted here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllocationTracker {
    /// Bytes allocated for payload buffers so far.
    pub allocated_bytes: usize,
    /// Largest single payload allocation so far.
    pub max_single_allocation: usize,
    /// Number of payload allocations so far.
    pub allocations: usize,
}

impl AllocationTracker {
    /// Record one payload allocation of `n` bytes (post-validation).
    pub fn record(&mut self, n: usize) {
        self.allocated_bytes += n;
        self.max_single_allocation = self.max_single_allocation.max(n);
        self.allocations += 1;
    }
}

/// A fully parsed, accepted frame: the envelope plus the inner
/// message bytes. No authorization has been executed by parsing —
/// the parser only validates structure; capability grants, session
/// state transitions and input execution happen only when the caller
/// hands the frame to the session (see [`deliver_to_session`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFrame {
    pub message_type: MessageKind,
    pub generation: u64,
    pub frame_seq: u64,
    pub input_seq: u64,
    /// Inner Protobuf message bytes (`Envelope.payload`), copied
    /// after the length prefix was validated.
    pub payload: Vec<u8>,
    /// `Envelope` byte length `L` (without the 4-byte prefix).
    pub envelope_len: usize,
}

// ---------------------------------------------------------------------------
// Minimal Protobuf wire scanner (no prost dependency in this crate).
//
// The scanner reads raw field numbers / wire types / lengths from the
// wire bytes BEFORE any semantic use, which is what §2.10.1 requires:
// unknown-field detection must happen on the raw fields, not on an
// object that already dropped them. It never allocates by a declared
// length: a `LEN` field whose declared length exceeds the remaining
// bytes is `MALFORMED_FRAME` with no allocation (V-10).
// ---------------------------------------------------------------------------

/// One scanned Protobuf field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScannedField<'a> {
    number: u32,
    wire_type: u32,
    /// Varint value (wire type 0), if any.
    varint: Option<u64>,
    /// Raw bytes (wire type 2), if any. Borrowed — no allocation.
    bytes: Option<&'a [u8]>,
}

/// Read one unsigned varint. At most 10 bytes; the 10th byte may only
/// carry bit 0 (a u64 must fit). Overlong / truncated / overflowing
/// encodings are malformed.
fn read_varint(bytes: &[u8], mut pos: usize) -> Result<(u64, usize), FrameRejection> {
    let malformed = || FrameRejection::new(FrameError::MalformedFrame, RejectLayer::FieldLength);
    let mut value: u64 = 0;
    for i in 0..10 {
        let Some(&b) = bytes.get(pos) else {
            return Err(malformed());
        };
        pos += 1;
        if i == 9 {
            // 10th byte: only the lowest bit may be set (bit 63).
            if b > 1 {
                return Err(malformed());
            }
            value |= (u64::from(b)) << 63;
            return Ok((value, pos));
        }
        value |= u64::from(b & 0x7F) << (i * 7);
        if b & 0x80 == 0 {
            return Ok((value, pos));
        }
    }
    Err(malformed())
}

/// Scan every field of one Protobuf message. Length checks run
/// before any field-semantic judgement (V-10): a `LEN` field that
/// declares more bytes than remain is `MALFORMED_FRAME` even when
/// the field itself is unknown.
fn scan_fields(bytes: &[u8]) -> Result<Vec<ScannedField<'_>>, FrameRejection> {
    let malformed = |layer: RejectLayer| FrameRejection::new(FrameError::MalformedFrame, layer);
    let mut fields = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let (tag, next) =
            read_varint(bytes, pos).map_err(|_| malformed(RejectLayer::FieldLength))?;
        pos = next;
        if tag == 0 {
            return Err(malformed(RejectLayer::FieldLength));
        }
        let number = u32::try_from(tag >> 3).map_err(|_| malformed(RejectLayer::FieldLength))?;
        if number == 0 || number > 536_870_911 {
            return Err(malformed(RejectLayer::FieldLength));
        }
        let wire_type = (tag & 0x07) as u32;
        match wire_type {
            0 => {
                let (value, next) =
                    read_varint(bytes, pos).map_err(|_| malformed(RejectLayer::FieldLength))?;
                pos = next;
                fields.push(ScannedField {
                    number,
                    wire_type,
                    varint: Some(value),
                    bytes: None,
                });
            }
            1 => {
                if bytes.len() - pos < 8 {
                    return Err(malformed(RejectLayer::FieldLength));
                }
                pos += 8;
                fields.push(ScannedField {
                    number,
                    wire_type,
                    varint: None,
                    bytes: None,
                });
            }
            2 => {
                let (len, next) =
                    read_varint(bytes, pos).map_err(|_| malformed(RejectLayer::FieldLength))?;
                pos = next;
                let len = usize::try_from(len).map_err(|_| malformed(RejectLayer::FieldLength))?;
                // Declared length must fit the remaining bytes. This
                // check happens BEFORE the field is judged known or
                // unknown, and allocates nothing (V-10).
                if len > bytes.len() - pos {
                    return Err(malformed(RejectLayer::FieldLength));
                }
                let field_bytes = &bytes[pos..pos + len];
                pos += len;
                fields.push(ScannedField {
                    number,
                    wire_type,
                    varint: None,
                    bytes: Some(field_bytes),
                });
            }
            5 => {
                if bytes.len() - pos < 4 {
                    return Err(malformed(RejectLayer::FieldLength));
                }
                pos += 4;
                fields.push(ScannedField {
                    number,
                    wire_type,
                    varint: None,
                    bytes: None,
                });
            }
            _ => return Err(malformed(RejectLayer::FieldLength)),
        }
    }
    Ok(fields)
}

/// Find the first occurrence of a varint field, if present.
fn varint_field(fields: &[ScannedField<'_>], number: u32) -> Option<u64> {
    fields
        .iter()
        .find(|f| f.number == number && f.wire_type == 0)
        .and_then(|f| f.varint)
}

/// Find the first occurrence of a `LEN` field, if present.
fn bytes_field<'a>(fields: &[ScannedField<'a>], number: u32) -> Option<&'a [u8]> {
    fields
        .iter()
        .find(|f| f.number == number && f.wire_type == 2)
        .and_then(|f| f.bytes)
}

/// Validate one message's fields against its known-field table:
/// unknown numbers and duplicate should-be-unique fields are
/// rejected with `POLICY_DENIED` (ADR-003 §2.10.2 / §2.10.4).
/// `repeated` lists the field numbers that may repeat (packed or
/// unpacked capability lists). Returns the scanned fields on success.
fn validate_fields<'a>(
    bytes: &'a [u8],
    known: &[u32],
    repeated: &[u32],
    layer: RejectLayer,
) -> Result<Vec<ScannedField<'a>>, FrameRejection> {
    let fields = scan_fields(bytes)?;
    let mut seen: Vec<u32> = Vec::new();
    for field in &fields {
        if !known.contains(&field.number) {
            return Err(FrameRejection::new(FrameError::PolicyDenied, layer));
        }
        if !repeated.contains(&field.number) {
            if seen.contains(&field.number) {
                return Err(FrameRejection::new(
                    FrameError::PolicyDenied,
                    RejectLayer::DuplicateField,
                ));
            }
            seen.push(field.number);
        }
    }
    Ok(fields)
}

/// Read all varint values of a (possibly packed) repeated enum
/// field. A packed encoding is a `LEN` field holding concatenated
/// varints; an unpacked encoding is one varint field per value.
fn repeated_enum_values(
    fields: &[ScannedField<'_>],
    number: u32,
) -> Result<Vec<u64>, FrameRejection> {
    let mut values = Vec::new();
    for field in fields.iter().filter(|f| f.number == number) {
        match field.wire_type {
            0 => {
                if let Some(v) = field.varint {
                    values.push(v);
                }
            }
            2 => {
                let Some(packed) = field.bytes else {
                    continue;
                };
                let mut pos = 0usize;
                while pos < packed.len() {
                    let (v, next) = read_varint(packed, pos).map_err(|_| {
                        FrameRejection::new(FrameError::MalformedFrame, RejectLayer::FieldLength)
                    })?;
                    values.push(v);
                    pos = next;
                }
            }
            _ => {
                return Err(FrameRejection::new(
                    FrameError::MalformedFrame,
                    RejectLayer::FieldLength,
                ));
            }
        }
    }
    Ok(values)
}

/// Validate a capability list: values must come from the v1
/// `Capability` enum (1–7 and 9 `audio.listen`), in any order
/// here, with no duplicates and no `automation.execute` (8,
/// reserved) or unknown value
/// (§2.9 / §2.10.3). `0` (`UNSPECIFIED`) is also rejected.
fn validate_capabilities(values: &[u64]) -> Result<(), FrameRejection> {
    let mut seen: Vec<u64> = Vec::new();
    for &v in values {
        if !(1..=7).contains(&v) && v != 9 {
            return Err(FrameRejection::new(
                FrameError::PolicyDenied,
                RejectLayer::EnumCheck,
            ));
        }
        if seen.contains(&v) {
            return Err(FrameRejection::new(
                FrameError::PolicyDenied,
                RejectLayer::DuplicateField,
            ));
        }
        seen.push(v);
    }
    Ok(())
}

/// Parse an `Envelope` (bare bytes, no length prefix) and its inner
/// message — test entrypoint `ENVELOPE_PARSER`.
///
/// Steps (§2.10.2a): 2. envelope field scan (unknown / duplicate /
/// version), 3. `message_type` selects the single inner type,
/// 4. inner message field scan. Any failure rejects the whole
/// message before any authorization is executed.
pub fn parse_envelope(bytes: &[u8]) -> Result<ParsedFrame, FrameRejection> {
    let fields = validate_fields(bytes, ENVELOPE_KNOWN_FIELDS, &[], RejectLayer::EnvelopeScan)?;
    // Version presence + value (§2.4 / ADR-010 G-09): both fields
    // must be present; explicit major 0 is legal, a missing field
    // or a major != 0 is INCOMPATIBLE_VERSION (V-12). The minor is
    // checked exactly too (spider audit B-05): only the registered
    // 0.1 is admitted, so an unreviewed minor — including aliasing
    // values like 65537 that would truncate to 1 as u16 — is
    // INCOMPATIBLE_VERSION, never silently accepted or negotiated.
    let major = varint_field(&fields, 1);
    let minor = varint_field(&fields, 2);
    let (Some(major), Some(minor)) = (major, minor) else {
        return Err(FrameRejection::new(
            FrameError::IncompatibleVersion,
            RejectLayer::VersionCheck,
        ));
    };
    if major != u64::from(crate::contract::WIRE_MAJOR)
        || minor != u64::from(crate::contract::WIRE_MINOR)
    {
        return Err(FrameRejection::new(
            FrameError::IncompatibleVersion,
            RejectLayer::VersionCheck,
        ));
    }
    // message_type: missing, UNSPECIFIED (0) or unknown -> reject
    // (unknown enum in a security field, §2.10.3).
    let Some(message_type_value) = varint_field(&fields, 3) else {
        return Err(FrameRejection::new(
            FrameError::PolicyDenied,
            RejectLayer::EnumCheck,
        ));
    };
    let Some(message_type) = MessageKind::from_value(message_type_value) else {
        return Err(FrameRejection::new(
            FrameError::PolicyDenied,
            RejectLayer::EnumCheck,
        ));
    };
    let Some(payload) = bytes_field(&fields, 9) else {
        return Err(FrameRejection::new(
            FrameError::MalformedFrame,
            RejectLayer::EnvelopeScan,
        ));
    };
    // Step 4: the payload is an inner Protobuf message, not opaque
    // bytes (§2.10.2a, ADR-014). It must parse under the single
    // message type selected by message_type.
    parse_inner_message(message_type, payload)?;
    Ok(ParsedFrame {
        message_type,
        generation: varint_field(&fields, 6).unwrap_or(0),
        frame_seq: varint_field(&fields, 7).unwrap_or(0),
        input_seq: varint_field(&fields, 8).unwrap_or(0),
        payload: payload.to_vec(),
        envelope_len: bytes.len(),
    })
}

/// Parse one inner message (bare bytes) — test entrypoint
/// `INNER_MESSAGE_PARSER`. Returns `Ok(())` only when the message
/// is structurally valid and carries no unknown security field, no
/// duplicate should-be-unique field, no unknown enum value and no
/// illegal algorithm value. It performs no authorization, no
/// signature verification and no session state change.
pub fn parse_inner_message(kind: MessageKind, bytes: &[u8]) -> Result<(), FrameRejection> {
    match kind {
        MessageKind::Handshake => parse_handshake(bytes),
        MessageKind::Authorization => parse_authorization(bytes),
        MessageKind::Control => parse_control(bytes),
        MessageKind::Error => parse_error(bytes),
    }
}

/// `Handshake` fields 1–13 (§2.10.2); field 7
/// (`requested_capabilities`) is the only repeatable field.
fn parse_handshake(bytes: &[u8]) -> Result<(), FrameRejection> {
    let fields = validate_fields(
        bytes,
        MessageKind::Handshake.known_fields(),
        &[7],
        RejectLayer::InnerScan,
    )?;
    // Version fields 5/6: both must be present and exactly the
    // registered 0.1 (§2.4; same presence+value rule as the
    // envelope — an unchecked minor would let 65537 alias to 1
    // when truncated to u16 downstream, spider audit B-05).
    let (major, minor) = (varint_field(&fields, 5), varint_field(&fields, 6));
    match (major, minor) {
        (Some(major), Some(minor))
            if major == u64::from(crate::contract::WIRE_MAJOR)
                && minor == u64::from(crate::contract::WIRE_MINOR) => {}
        _ => {
            return Err(FrameRejection::new(
                FrameError::IncompatibleVersion,
                RejectLayer::VersionCheck,
            ));
        }
    }
    // device_signature_alg (field 12): the only allowed value is -7
    // (ES256). Missing, 0, -19 and anything else are all rejected
    // (V-11; §2.8 / PROTOCOL-v1 §13.4). int32 negatives arrive as
    // 10-byte varints sign-extended to 64 bits.
    let alg = varint_field(&fields, 12).map(|v| v as i64);
    if alg != Some(-7) {
        return Err(FrameRejection::new(
            FrameError::PolicyDenied,
            RejectLayer::AlgorithmCheck,
        ));
    }
    // requested_capabilities: only v1 capabilities 1–7/9, no repeats.
    let capabilities = repeated_enum_values(&fields, 7)?;
    validate_capabilities(&capabilities)?;
    // error_code (field 10): 0–14, else unknown enum.
    if let Some(code) = varint_field(&fields, 10) {
        if code > 14 {
            return Err(FrameRejection::new(
                FrameError::PolicyDenied,
                RejectLayer::EnumCheck,
            ));
        }
    }
    Ok(())
}

/// `Authorization` fields 1–12 (§2.10.2); field 7
/// (`capabilities`) is the only repeatable field.
fn parse_authorization(bytes: &[u8]) -> Result<(), FrameRejection> {
    let fields = validate_fields(
        bytes,
        MessageKind::Authorization.known_fields(),
        &[7],
        RejectLayer::InnerScan,
    )?;
    let capabilities = repeated_enum_values(&fields, 7)?;
    validate_capabilities(&capabilities)?;
    Ok(())
}

/// `Control` fields 1–5 (§2.10.2); all should-be-unique.
/// `input_type` must be a known value 1–6.
fn parse_control(bytes: &[u8]) -> Result<(), FrameRejection> {
    let fields = validate_fields(
        bytes,
        MessageKind::Control.known_fields(),
        &[],
        RejectLayer::InnerScan,
    )?;
    if let Some(input_type) = varint_field(&fields, 1) {
        if !(1..=6).contains(&input_type) {
            return Err(FrameRejection::new(
                FrameError::PolicyDenied,
                RejectLayer::EnumCheck,
            ));
        }
    } else {
        return Err(FrameRejection::new(
            FrameError::PolicyDenied,
            RejectLayer::EnumCheck,
        ));
    }
    Ok(())
}

/// `Error` fields 1–5 (§2.10.2); all should-be-unique.
/// `error_code` must be a known value 0–14.
fn parse_error(bytes: &[u8]) -> Result<(), FrameRejection> {
    let fields = validate_fields(
        bytes,
        MessageKind::Error.known_fields(),
        &[],
        RejectLayer::InnerScan,
    )?;
    if let Some(code) = varint_field(&fields, 1) {
        if code > 14 {
            return Err(FrameRejection::new(
                FrameError::PolicyDenied,
                RejectLayer::EnumCheck,
            ));
        }
    }
    Ok(())
}

/// Check one 4-byte big-endian frame length prefix — test
/// entrypoint `FRAME_PREFIX` (ADR-003 §2.10.5 step 1).
///
/// Returns the declared `Envelope` length `L` on success.
/// `L == 0` is `MALFORMED_FRAME`; `L > 1_048_572` is
/// `FRAME_TOO_LARGE`. Nothing is allocated here, and the caller
/// must not allocate a payload buffer until this returns `Ok`.
pub fn check_frame_prefix(prefix: &[u8; LENGTH_PREFIX_BYTES]) -> Result<usize, FrameRejection> {
    let declared = u32::from_be_bytes(*prefix) as usize;
    if declared == 0 {
        return Err(FrameRejection::new(
            FrameError::MalformedFrame,
            RejectLayer::FrameLength,
        ));
    }
    if declared > MAX_ENVELOPE_BYTES {
        return Err(FrameRejection::new(
            FrameError::FrameTooLarge,
            RejectLayer::FrameLength,
        ));
    }
    Ok(declared)
}

/// Parse one complete wire frame (`LengthPrefix[4] || Envelope[L]`)
/// — test entrypoint `FULL_CHAIN`.
///
/// Runs the whole receive chain (§2.10.2a): 1. length-prefix check,
/// 2. envelope scan, 3. inner-type selection, 4. inner scan. The
/// declared length must equal the bytes actually supplied; a
/// truncated frame is `MALFORMED_FRAME`. An inner Control message
/// (`message_type=CONTROL`) whose encoded length exceeds 65,536
/// bytes is `FRAME_TOO_LARGE` (§2.5, QFCORE-G2-001 §四 reading B);
/// Handshake / Authorization / Error are not subject to that
/// sub-limit.
pub fn parse_frame_bytes(bytes: &[u8]) -> Result<ParsedFrame, FrameRejection> {
    if bytes.len() < LENGTH_PREFIX_BYTES {
        return Err(FrameRejection::new(
            FrameError::MalformedFrame,
            RejectLayer::FrameLength,
        ));
    }
    let mut prefix = [0u8; LENGTH_PREFIX_BYTES];
    prefix.copy_from_slice(&bytes[..LENGTH_PREFIX_BYTES]);
    let declared = check_frame_prefix(&prefix)?;
    let actual = bytes.len() - LENGTH_PREFIX_BYTES;
    if declared != actual {
        return Err(FrameRejection::new(
            FrameError::MalformedFrame,
            RejectLayer::FrameLength,
        ));
    }
    let frame = parse_envelope(&bytes[LENGTH_PREFIX_BYTES..])?;
    if frame.message_type == MessageKind::Control && frame.payload.len() > CONTROL_PAYLOAD_MAX_BYTES
    {
        return Err(FrameRejection::new(
            FrameError::FrameTooLarge,
            RejectLayer::InnerScan,
        ));
    }
    Ok(frame)
}

/// What one [`FrameParser::feed`] call produced.
///
/// Frames completed *before* a rejected frame in the same chunk are
/// still delivered: a bad frame later in the stream does not erase
/// the good frames that arrived ahead of it. The rejection, when
/// present, closes the parser; the next `feed` returns the same
/// rejection again with no further frames.
#[derive(Debug)]
pub struct FeedOutcome {
    /// Frames completed by this chunk, in arrival order.
    pub completed: Vec<ParsedFrame>,
    /// The rejection that closed the parser, if any frame in this
    /// chunk was rejected.
    pub rejection: Option<FrameRejection>,
}

impl FeedOutcome {
    /// Convenience for tests: the rejection, or panic when the feed
    /// did not reject.
    pub fn rejection_or_panic(self) -> FrameRejection {
        self.rejection.expect("feed was expected to reject a frame")
    }
}
/// Streaming frame parser: feeds on a real byte stream, in any
/// chunking (S-02-T3). It reads the 4-byte prefix first, validates
/// the declared length, and only then allocates a payload buffer of
/// exactly the declared size — never by an unvalidated length, never
/// before the check (S-02-T1). A rejected frame closes the parser:
/// further `feed` calls keep returning the same rejection.
///
/// The parser itself never executes authorization; use
/// [`deliver_to_session`] to hand an accepted frame to the session
/// state machine.
#[derive(Debug)]
pub struct FrameParser {
    state: ParserState,
    tracker: AllocationTracker,
    closed: bool,
    last_rejection: Option<FrameRejection>,
}

#[derive(Debug)]
enum ParserState {
    /// Accumulating the 4-byte length prefix (stack buffer only).
    ReadingHeader {
        buf: [u8; LENGTH_PREFIX_BYTES],
        filled: usize,
    },
    /// Accumulating exactly `len` payload bytes (heap buffer, sized
    /// only after the prefix passed validation).
    ReadingPayload { len: usize, buf: Vec<u8> },
}

impl FrameParser {
    pub fn new() -> Self {
        Self {
            state: ParserState::ReadingHeader {
                buf: [0u8; LENGTH_PREFIX_BYTES],
                filled: 0,
            },
            tracker: AllocationTracker::default(),
            closed: false,
            last_rejection: None,
        }
    }

    /// Observed payload allocations (see [`AllocationTracker`]).
    pub const fn allocation_tracker(&self) -> AllocationTracker {
        self.tracker
    }

    /// Whether the parser is closed after a rejection.
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Feed bytes from the stream. Returns the frames completed by
    /// this chunk (usually zero or one; several when one chunk
    /// carries several frames) plus, when a frame in this chunk was
    /// rejected, that rejection. Frames completed before the
    /// rejected frame are still delivered — a bad frame later in
    /// the stream does not erase the good frames ahead of it — and
    /// no frame after the rejection is delivered; the parser closes.
    pub fn feed(&mut self, mut bytes: &[u8]) -> FeedOutcome {
        if let Some(rejection) = self.last_rejection {
            return FeedOutcome {
                completed: Vec::new(),
                rejection: Some(rejection),
            };
        }
        let mut completed = Vec::new();
        while !bytes.is_empty() {
            match &mut self.state {
                ParserState::ReadingHeader { buf, filled } => {
                    let need = LENGTH_PREFIX_BYTES - *filled;
                    let take = need.min(bytes.len());
                    buf[*filled..*filled + take].copy_from_slice(&bytes[..take]);
                    *filled += take;
                    bytes = &bytes[take..];
                    if *filled == LENGTH_PREFIX_BYTES {
                        let prefix = *buf;
                        match check_frame_prefix(&prefix) {
                            Ok(len) => {
                                // Length validated FIRST; only now
                                // allocate, and exactly `len` bytes.
                                self.tracker.record(len);
                                self.state = ParserState::ReadingPayload {
                                    len,
                                    buf: Vec::with_capacity(len),
                                };
                            }
                            Err(rejection) => {
                                self.close(rejection);
                                return FeedOutcome {
                                    completed,
                                    rejection: Some(rejection),
                                };
                            }
                        }
                    }
                }
                ParserState::ReadingPayload { len, buf } => {
                    let need = *len - buf.len();
                    let take = need.min(bytes.len());
                    buf.extend_from_slice(&bytes[..take]);
                    bytes = &bytes[take..];
                    if buf.len() == *len {
                        let payload = std::mem::take(buf);
                        self.state = ParserState::ReadingHeader {
                            buf: [0u8; LENGTH_PREFIX_BYTES],
                            filled: 0,
                        };
                        match parse_envelope(&payload) {
                            Ok(frame) => {
                                if frame.message_type == MessageKind::Control
                                    && frame.payload.len() > CONTROL_PAYLOAD_MAX_BYTES
                                {
                                    let rejection = FrameRejection::new(
                                        FrameError::FrameTooLarge,
                                        RejectLayer::InnerScan,
                                    );
                                    self.close(rejection);
                                    return FeedOutcome {
                                        completed,
                                        rejection: Some(rejection),
                                    };
                                }
                                completed.push(frame);
                            }
                            Err(rejection) => {
                                self.close(rejection);
                                return FeedOutcome {
                                    completed,
                                    rejection: Some(rejection),
                                };
                            }
                        }
                    }
                }
            }
        }
        FeedOutcome {
            completed,
            rejection: None,
        }
    }

    fn close(&mut self, rejection: FrameRejection) {
        self.closed = true;
        self.last_rejection = Some(rejection);
    }
}

impl Default for FrameParser {
    fn default() -> Self {
        Self::new()
    }
}

/// Hand an accepted frame to the session state machine
/// (ADR-003 §2.10.2a step 6 — only after all parse checks passed).
///
/// This is the only place where parsing meets the `Session`: it
/// calls the existing [`crate::Session::accept_frame`] with the
/// frame's own sequence and lengths, so frame-sequence continuity
/// and capability authorization are enforced by the session, not
/// re-implemented here. `accept_frame` takes TOTAL wire-frame
/// lengths (prefix + envelope), so the envelope-only
/// `frame.envelope_len` is passed as `envelope_len + 4`; passing
/// the bare envelope length would let a 1,048,573–1,048,576-byte
/// envelope through the session check even though its wire total
/// exceeds 1 MiB. A rejected frame must never reach this
/// function — the caller only calls it with `Ok` parse results —
/// which is exactly the "no authorization executed" property the
/// V-01～V-13 tests assert.
pub fn deliver_to_session(
    session: &mut crate::Session,
    frame: &ParsedFrame,
    required: Option<crate::Action>,
) -> Result<(), FrameError> {
    let control_payload_len = if frame.message_type == MessageKind::Control {
        Some(frame.payload.len())
    } else {
        None
    };
    session.accept_frame(
        required,
        frame.frame_seq,
        frame.envelope_len + LENGTH_PREFIX_BYTES,
        frame.envelope_len + LENGTH_PREFIX_BYTES,
        control_payload_len,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_length_is_malformed_not_policy_denied() {
        assert_eq!(check_frame_length(0, 0), Err(FrameError::MalformedFrame));
    }

    #[test]
    fn over_one_mib_is_frame_too_large() {
        assert_eq!(
            check_frame_length(MAX_MESSAGE_BYTES + 1, MAX_MESSAGE_BYTES + 1),
            Err(FrameError::FrameTooLarge)
        );
        assert_eq!(
            check_frame_length(MAX_MESSAGE_BYTES, MAX_MESSAGE_BYTES),
            Ok(())
        );
    }

    #[test]
    fn declared_mismatch_is_malformed() {
        assert_eq!(check_frame_length(100, 50), Err(FrameError::MalformedFrame));
        assert_eq!(
            check_frame_length(100, 120),
            Err(FrameError::MalformedFrame)
        );
    }

    #[test]
    fn control_payload_over_64kib_is_frame_too_large() {
        assert_eq!(
            check_control_payload_len(CONTROL_PAYLOAD_MAX_BYTES + 1),
            Err(FrameError::FrameTooLarge)
        );
        assert_eq!(check_control_payload_len(CONTROL_PAYLOAD_MAX_BYTES), Ok(()));
    }
}

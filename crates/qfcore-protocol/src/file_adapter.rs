//! Sprint 06 — file-transfer transport adapter (QFCORE-ADR-034 §十 (b)(c)).
//!
//! The real wire adapter between the frozen LP4 carrier
//! (`message_type=CONTROL` + inner `input_type=FILE_OPERATION`,
//! `input_seq=0`) and the resume layer (`ResumeReceiver` /
//! `ResumeSender`). One adapter instance serves one transfer in one
//! direction: either a receiver (holds a `ResumeReceiver`) or a
//! sender (holds a `ResumeSender`). It never does real file I/O:
//! the resume layer keeps the reassembly buffer in memory, and the
//! production disk commit (D-07) is a separate gate.
//!
//! # Receive order (frozen by the Sprint 06 adapter contract §3.2)
//!
//! `receive_wire_frame` fails fast, in this order, and a failed step
//! runs none of the later steps:
//!
//! 1. `decode_trusted_frame` (full trusted decode chain).
//! 2. Inner must be `Control` with `input_type == FILE_OPERATION`;
//!    anything else is `NotAFileFrame` — a *local* routing error,
//!    not a peer violation: the session is NOT closed and no state
//!    changes. Its `wire_code()` is `"LOCAL_ROUTING_ERROR"`, a value
//!    that never goes on the wire.
//! 3. `input_seq == 0` on both the Control and the Envelope.
//! 4. `envelope.generation == control.generation`.
//! 5. `envelope.session_id` binds to the session (`POLICY_DENIED`
//!    on mismatch, no close; under 16 bytes is `MALFORMED_FRAME`
//!    and closes).
//! 6. `request_id` must be exactly 16 bytes, read as the nonce
//!    (big-endian `u128`).
//! 7. Direction: receiver kinds need `FileWrite`, sender kinds need
//!    `FileRead`; a kind arriving at the wrong-direction instance
//!    is `POLICY_DENIED` (no close).
//! 8. `session.accept_file_frame` (length / lease / capability).
//! 9. For the three v2 kinds (`ChunkAckBatch`, `AckRequest`,
//!    `ResumeResponse`), the body binding is pre-checked BEFORE
//!    the choke point (QFCORE-ADR-042): a body shorter than 16
//!    bytes is `MALFORMED_FRAME` (close); a `transfer_id`
//!    mismatch is `POLICY_DENIED` (no close) — and neither
//!    consumes the nonce nor refreshes the idle clock, so the
//!    same raw frame stays deliverable to the correct instance.
//!    Other kinds keep their transfer binding in dispatch
//!    (step 11); only the three v2 kinds get this pre-check.
//! 10. `session.accept_file_message` — the choke point: guard,
//!     generation, fresh nonce. A failure here records nothing and
//!     executes nothing. A replayed nonce is counted by the session
//!     itself (U-06 cumulative close); the adapter never closes on
//!     a choke-point rejection.
//! 11. Dispatch by kind into the resume layer. A resume-layer
//!     rejection maps through `ResumeError::code()`; a
//!     `MALFORMED_FRAME` result closes the session first, via
//!     `Session::close_for_malformed_frame`. A `ResumeResponse`
//!     is accepted only while a `ResumeRequest` built by
//!     `resume_request_frame` is still pending in this generation
//!     (Q1-F2 / Q3-F1): an unsolicited response is `POLICY_DENIED`,
//!     never a trusted restore. For the three v2 kinds
//!     (`ChunkAckBatch`, `AckRequest`, `ResumeResponse`), the
//!     body binding is checked in this order (QFCORE-ADR-041,
//!     pre-check moved before the choke point by QFCORE-ADR-042):
//!     body shorter than 16 bytes → `MALFORMED_FRAME` (close);
//!     `transfer_id` mismatch → `POLICY_DENIED` (no close);
//!     bad ACK / bitmap remainder → `MALFORMED_FRAME` (close);
//!     `AckRequest` body longer than 16 bytes → `MALFORMED_FRAME`
//!     (close); only then the pending check and
//!     `ResumeSender::resume()`.
//!
//! # `close_for_malformed_frame` covers two codes
//!
//! The hook is named for malformed frames, but the frozen rule
//! (PROTOCOL-v1 §2.2) closes the session for `FRAME_TOO_LARGE` as
//! well, so both codes go through it. Any other code never closes
//! the session from this module.
//!
//! # Send order (contract §3.3)
//!
//! `build_file_frame` builds one complete LP4 frame under the frozen
//! carrier rules: `CONTROL` + `FILE_OPERATION`, `input_seq = 0`,
//! `frame_seq` = the session's current control-counter value (the
//! value the next control frame will use — NOT incremented, NOT
//! consumed, `last_frame_seq` NOT advanced),
//! `authorization_context_ref = session_id`, and a caller-supplied
//! fresh 128-bit nonce per frame (`Nonce128::try_random()` in
//! production). Before building, the session must be `InputReady`
//! with a live lease, and the kind's capability must be authorized
//! (receiver-side sends need `FileWrite`, sender-side sends need
//! `FileRead`). After building, the encoded Control must be
//! ≤ 65,536 bytes and the whole frame ≤ 1,048,576 bytes, or the
//! frame is refused and never emitted. A refusal changes no
//! sender/receiver state.
//!
//! # `parameters` encoding (contract §3.1)
//!
//! `parameters = kind:u8 || body`:
//!
//! | kind | message | body |
//! | 0x01 | Manifest | `Manifest::encode()` |
//! | 0x02 | ManifestHeader | `ManifestHeader::encode()` |
/// | 0x03 | ManifestPage | `ManifestPage::encode()` |
/// | 0x04 | Chunk | `transfer_id[16] \|\| index u32 BE \|\| data` |
/// | 0x05 | ChunkAckBatch | `transfer_id[16] \|\| ChunkAckBatch::encode()` (body v2) |
/// | 0x06 | AckRequest | `transfer_id[16]` (body v2; generation still rides in the Envelope/Control) |
/// | 0x07 | ResumeRequest | `transfer_id[16] \|\| manifest_sha256[32]` |
/// | 0x08 | ResumeResponse | `transfer_id[16] \|\| ConfirmedBitmap::encode()` (body v2) |
///
/// An unknown kind is `MALFORMED_FRAME` and closes the session.
/// Lengths are always checked before any allocation (TH-12).
///
/// # Body v2 (QFCORE-ADR-041, Q1-F1)
///
/// The three kinds above carry the file-message body v2 encoding:
/// their body starts with this adapter's 16-byte `transfer_id`,
/// raw, with no length prefix and no string encoding. The
/// receiver checks the binding itself — it never trusts an
/// external router to have done it. A body shorter than 16 bytes
/// is `MALFORMED_FRAME` and closes the session; a `transfer_id`
/// that is not this instance's is `POLICY_DENIED` (no close, no
/// state change); an `AckRequest` body longer than 16 bytes is
/// `MALFORMED_FRAME` and closes; a bad ACK / bitmap remainder
/// after the prefix is `MALFORMED_FRAME` and closes. The
/// binding is checked before the session choke point records
/// the nonce (QFCORE-ADR-042), so a binding refusal consumes
/// neither the nonce nor the idle clock: the same raw frame can
/// still be delivered to the correct instance afterwards. The
/// remainder is decoded only after the binding check, so a
/// v1-format body (no prefix) is never re-interpreted as v2: a
/// short v1 body closes as malformed, a v1 body of 16 bytes or
/// more is refused as `POLICY_DENIED` on its first 16 bytes.
/// There is no length-guessing of the format version and no
/// fallback to v1 on a v2 validation failure. This crate's two
/// ends are both this adapter, so v2 is the only version this
/// adapter sends or accepts (v2-only enforcement); how two
/// different implementations negotiate the body version before
/// opening a file channel is an open question for a later
/// ruling, not decided here.
///
/// The §4.2 messages not listed here (ManifestAck / Reject,
/// ChunkReject, TransferCancel / Complete / Error) have NO kind
/// assigned in this round and are NOT wired: they are documented as
/// "not wired, needs a separate design ruling before a kind may be
/// assigned". Do not invent a kind for them.
use std::collections::VecDeque;

use prost::Message;

use crate::authorization::Action;
use crate::file_transfer::{
    ConfirmedBitmap, Manifest, ManifestAssembler, ManifestHeader, ManifestPage,
};
use crate::frame::{check_control_payload_len, check_frame_length, FrameError};
use crate::handshake::{NEGOTIATED_MAJOR, NEGOTIATED_MINOR};
use crate::proto::{
    decode_trusted_frame, encode_frame, Control, Envelope, ProtoInputType, ProtoMessageType,
    TrustedInner,
};
use crate::resume::{AckRequest, ChunkAckBatch, ResumeError, ResumeReceiver, ResumeSender};
use crate::{Session, SessionState};

/// `parameters` kind byte for a Manifest body.
pub const KIND_MANIFEST: u8 = 0x01;
/// `parameters` kind byte for a ManifestHeader body.
pub const KIND_MANIFEST_HEADER: u8 = 0x02;
/// `parameters` kind byte for a ManifestPage body.
pub const KIND_MANIFEST_PAGE: u8 = 0x03;
/// `parameters` kind byte for a Chunk body.
pub const KIND_CHUNK: u8 = 0x04;
/// `parameters` kind byte for a ChunkAckBatch body.
pub const KIND_CHUNK_ACK_BATCH: u8 = 0x05;
/// `parameters` kind byte for an AckRequest body (`transfer_id[16]`,
/// body v2 — QFCORE-ADR-041).
pub const KIND_ACK_REQUEST: u8 = 0x06;
/// `parameters` kind byte for a ResumeRequest body.
pub const KIND_RESUME_REQUEST: u8 = 0x07;
/// `parameters` kind byte for a ResumeResponse body.
pub const KIND_RESUME_RESPONSE: u8 = 0x08;

/// Chunk body layout: `transfer_id[16] || index u32 BE || data`.
/// Minimum body length (empty payload chunk of an empty file never
/// occurs — a chunk always carries `len >= 1` — but the header
/// alone is 20 bytes).
const CHUNK_BODY_HEADER_LEN: usize = 16 + 4;
/// ResumeRequest body layout: `transfer_id[16] || manifest_sha256[32]`.
const RESUME_REQUEST_BODY_LEN: usize = 16 + 32;
/// Length of the raw `transfer_id` prefix on every v2 body
/// (QFCORE-ADR-041): 16 bytes, no length prefix, no string
/// encoding.
const TRANSFER_ID_LEN: usize = 16;
/// `ChunkAckBatch::encode()` body maximum, unchanged by v2: a
/// full 64-index batch is `count u16 BE` + 64 x `u32 BE` = 258
/// bytes. This is the ENCODE maximum, not the v2 body maximum.
const CHUNK_ACK_BATCH_ENCODE_MAX: usize = 258;
/// v2 `ChunkAckBatch` body maximum: prefix + encode maximum =
/// 16 + 258 = 274 bytes. The two maxima must not be confused
/// with each other.
const CHUNK_ACK_BATCH_BODY_V2_MAX: usize = TRANSFER_ID_LEN + CHUNK_ACK_BATCH_ENCODE_MAX;

/// One file message kind on the wire (`parameters[0]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileMessageKind {
    Manifest,
    ManifestHeader,
    ManifestPage,
    Chunk,
    ChunkAckBatch,
    AckRequest,
    ResumeRequest,
    ResumeResponse,
}

impl FileMessageKind {
    /// The kind byte placed at `parameters[0]`.
    pub const fn byte(self) -> u8 {
        match self {
            FileMessageKind::Manifest => KIND_MANIFEST,
            FileMessageKind::ManifestHeader => KIND_MANIFEST_HEADER,
            FileMessageKind::ManifestPage => KIND_MANIFEST_PAGE,
            FileMessageKind::Chunk => KIND_CHUNK,
            FileMessageKind::ChunkAckBatch => KIND_CHUNK_ACK_BATCH,
            FileMessageKind::AckRequest => KIND_ACK_REQUEST,
            FileMessageKind::ResumeRequest => KIND_RESUME_REQUEST,
            FileMessageKind::ResumeResponse => KIND_RESUME_RESPONSE,
        }
    }

    /// Parse a kind byte. `None` for an unassigned kind — the
    /// caller must reject it as `MALFORMED_FRAME` (and close).
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            KIND_MANIFEST => Some(FileMessageKind::Manifest),
            KIND_MANIFEST_HEADER => Some(FileMessageKind::ManifestHeader),
            KIND_MANIFEST_PAGE => Some(FileMessageKind::ManifestPage),
            KIND_CHUNK => Some(FileMessageKind::Chunk),
            KIND_CHUNK_ACK_BATCH => Some(FileMessageKind::ChunkAckBatch),
            KIND_ACK_REQUEST => Some(FileMessageKind::AckRequest),
            KIND_RESUME_REQUEST => Some(FileMessageKind::ResumeRequest),
            KIND_RESUME_RESPONSE => Some(FileMessageKind::ResumeResponse),
            _ => None,
        }
    }

    /// The capability the session must grant for this kind
    /// (contract §3.2 step 7): receiver-side kinds need
    /// `FileWrite`, sender-side kinds need `FileRead`.
    pub const fn required_action(self) -> Action {
        match self {
            FileMessageKind::Manifest
            | FileMessageKind::ManifestHeader
            | FileMessageKind::ManifestPage
            | FileMessageKind::Chunk
            | FileMessageKind::AckRequest
            | FileMessageKind::ResumeRequest => Action::FileWrite,
            FileMessageKind::ChunkAckBatch | FileMessageKind::ResumeResponse => Action::FileRead,
        }
    }

    /// Whether this kind is received by a receiver-side instance.
    pub const fn is_receiver_kind(self) -> bool {
        matches!(
            self,
            FileMessageKind::Manifest
                | FileMessageKind::ManifestHeader
                | FileMessageKind::ManifestPage
                | FileMessageKind::Chunk
                | FileMessageKind::AckRequest
                | FileMessageKind::ResumeRequest
        )
    }
}

/// What one accepted wire frame did. Every variant is distinct so
/// tests can assert the exact dispatch, not just "accepted".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileReceiveOutcome {
    /// A manifest was accepted (or idempotently re-presented).
    AcceptedManifest,
    /// A manifest header was accepted; `assembled` is true when
    /// the header alone completed the manifest (empty file).
    AcceptedManifestHeader { assembled: bool },
    /// A manifest page was accepted; `assembled` is true when
    /// this page completed the manifest and it was accepted.
    AcceptedManifestPage { assembled: bool },
    /// A chunk was accepted.
    AcceptedChunk {
        index: u32,
        /// True when this call newly confirmed the chunk (false
        /// for the idempotent re-send of an already-confirmed
        /// chunk).
        newly_confirmed: bool,
        /// True when the receiver is complete after this chunk.
        receiver_complete: bool,
    },
    /// A `ChunkAckBatch` was applied; `applied` is the number of
    /// indices it confirmed.
    AcceptedAckBatch { applied: usize },
    /// An `AckRequest` was honoured; `flushed` is the first batch
    /// it produced, if any (further batches are drained with
    /// `next_ack_batch_frame`).
    AcceptedAckRequest { flushed: Option<ChunkAckBatch> },
    /// A `ResumeRequest` was accepted; the caller should answer
    /// with `resume_response_frame`.
    AcceptedResumeRequest,
    /// A `ResumeResponse` was accepted and the sender was rebuilt
    /// through the trusted resume path; `restored_confirmed` is
    /// the number of chunks the restored bitmap marks confirmed.
    AcceptedResumeResponse { restored_confirmed: usize },
}

/// Why a file-adapter operation failed.
///
/// `wire_code()` returns the PROTOCOL-v1 §8 wire code for the
/// failure, or `"LOCAL_ROUTING_ERROR"` for failures that never go
/// on the wire (local routing / direction / sender-state problems).
/// `session_closed()` reports whether this call closed the session
/// (only ever true for `MALFORMED_FRAME` / `FRAME_TOO_LARGE`
/// rejections on the receive path, plus the session's own U-06
/// cumulative close on repeated nonce replays).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileAdapterError {
    /// A non-file `Control` frame was fed to `receive_wire_frame`.
    /// Local routing bug, not a peer violation: the session is
    /// NOT closed and no state changes. Never goes on the wire.
    NotAFileFrame,
    /// A wire-mapped rejection: `code` is a PROTOCOL-v1 §8 code
    /// and `closed` says whether this call closed the session.
    Wire { code: &'static str, closed: bool },
    /// A frame (Control > 65,536 or whole frame > 1,048,576) was
    /// refused. On the receive path the session is already closed
    /// (`closed: true`); on the send path nothing is emitted and
    /// the session is untouched (`closed: false`).
    FrameTooLarge { closed: bool },
    /// The control counter is at `u64::MAX`: no next `frame_seq`
    /// exists, so no file frame can be built. Local sender-state
    /// problem, never on the wire.
    FrameSeqOverflow,
    /// A send method was called on the wrong-direction instance
    /// (e.g. `manifest_frame` on a receiver, `resume_response_frame`
    /// on a sender), or a receive kind arrived at the
    /// wrong-direction instance. Local error, never on the wire.
    WrongDirection,
}

impl FileAdapterError {
    /// PROTOCOL-v1 §8 wire code, or `"LOCAL_ROUTING_ERROR"` for
    /// failures that never go on the wire.
    pub const fn wire_code(&self) -> &'static str {
        match self {
            FileAdapterError::NotAFileFrame => "LOCAL_ROUTING_ERROR",
            FileAdapterError::Wire { code, .. } => code,
            FileAdapterError::FrameTooLarge { .. } => "FRAME_TOO_LARGE",
            FileAdapterError::FrameSeqOverflow => "LOCAL_ROUTING_ERROR",
            FileAdapterError::WrongDirection => "LOCAL_ROUTING_ERROR",
        }
    }

    /// Whether this call closed the session.
    pub const fn session_closed(&self) -> bool {
        match self {
            FileAdapterError::NotAFileFrame => false,
            FileAdapterError::Wire { closed, .. } => *closed,
            FileAdapterError::FrameTooLarge { closed } => *closed,
            FileAdapterError::FrameSeqOverflow => false,
            FileAdapterError::WrongDirection => false,
        }
    }

    /// Build a wire rejection, computing `closed` from whether
    /// this call moved the session into `Closed`.
    fn wire_from_session(code: &'static str, session: &Session, was_closed: bool) -> Self {
        FileAdapterError::Wire {
            code,
            closed: !was_closed && session.state() == SessionState::Closed,
        }
    }
}

impl std::fmt::Display for FileAdapterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FileAdapterError::NotAFileFrame => write!(f, "not a file frame"),
            FileAdapterError::Wire { code, closed } => {
                write!(f, "{code} (session closed: {closed})")
            }
            FileAdapterError::FrameTooLarge { closed } => {
                write!(f, "FRAME_TOO_LARGE (session closed: {closed})")
            }
            FileAdapterError::FrameSeqOverflow => write!(f, "frame_seq overflow"),
            FileAdapterError::WrongDirection => write!(f, "wrong adapter direction"),
        }
    }
}

impl std::error::Error for FileAdapterError {}

/// Pure `frame_seq` derivation for a file frame: the value the next
/// control frame will use — one past the last accepted control
/// frame, or 0 when no control frame has been accepted in this
/// generation. Returns `None` when the counter is at `u64::MAX`
/// (no next value exists). Kept as a free function so the overflow
/// boundary is unit-testable without submitting 2^64 control frames.
pub const fn next_file_frame_seq(last_frame_seq: Option<u64>) -> Option<u64> {
    match last_frame_seq {
        None => Some(0),
        Some(last) => last.checked_add(1),
    }
}

/// One transfer, one direction.
///
/// A receiver instance (`new_receiver`) holds a `ResumeReceiver`
/// (plus a `ManifestAssembler` once a paged header arrives); a
/// sender instance (`new_sender`) holds a `ResumeSender` plus the
/// file bytes it needs for the trusted resume-restore path.
/// The two sides never share one instance: the direction check in
/// `receive_wire_frame` and in every send method rejects a kind
/// that belongs to the other side with `POLICY_DENIED` (receive)
/// or `WrongDirection` (send).
pub struct FileTransferAdapter {
    transfer_id: [u8; 16],
    receiver: Option<ResumeReceiver>,
    sender: Option<ResumeSender>,
    /// File bytes for the sender side, kept so a `ResumeResponse`
    /// can rebuild the sender through `ResumeSender::resume` — the
    /// only trusted restore path. Never sent anywhere except as
    /// chunk payloads through `next_chunk_frame`.
    sender_data: Option<Vec<u8>>,
    /// Paged-manifest assembler, created when a `ManifestHeader`
    /// arrives at a receiver instance.
    assembler: Option<ManifestAssembler>,
    /// ACK batches already flushed by an `AckRequest` (via
    /// `flush_ack_on_request`) but not yet framed. `next_ack_batch_frame`
    /// drains these before taking fresh batches from the receiver.
    pending_ack_batches: VecDeque<ChunkAckBatch>,
    /// Whether this sender has an outstanding `ResumeRequest`
    /// awaiting its `ResumeResponse` (Q1-F2 / Q3-F1: a response
    /// is only trusted when it answers a request this instance
    /// actually sent, in the current generation). Set when
    /// `resume_request_frame` successfully builds a frame,
    /// consumed when one `ResumeResponse` is accepted, cleared
    /// by `reauth` (a new generation voids the old request).
    pending_resume_request: bool,
}

impl FileTransferAdapter {
    /// Receiver side for `transfer_id` in `generation`.
    pub fn new_receiver(transfer_id: [u8; 16], generation: u64) -> Self {
        Self {
            transfer_id,
            receiver: Some(ResumeReceiver::new(generation)),
            sender: None,
            sender_data: None,
            assembler: None,
            pending_ack_batches: VecDeque::new(),
            pending_resume_request: false,
        }
    }

    /// Sender side for `transfer_id`: the manifest and the file
    /// bytes must match (`ResumeSender::new` validates both).
    pub fn new_sender(
        transfer_id: [u8; 16],
        manifest: Manifest,
        data: Vec<u8>,
        generation: u64,
    ) -> Result<Self, ResumeError> {
        if manifest.transfer_id != transfer_id {
            return Err(ResumeError::ManifestInvalid);
        }
        let sender = ResumeSender::new(manifest, data.clone(), generation)?;
        Ok(Self {
            transfer_id,
            receiver: None,
            sender: Some(sender),
            sender_data: Some(data),
            assembler: None,
            pending_ack_batches: VecDeque::new(),
            pending_resume_request: false,
        })
    }

    /// The transfer this instance serves.
    pub const fn transfer_id(&self) -> [u8; 16] {
        self.transfer_id
    }

    /// Whether this is a receiver-side instance.
    pub const fn is_receiver(&self) -> bool {
        self.receiver.is_some()
    }

    /// Whether this is a sender-side instance.
    pub const fn is_sender(&self) -> bool {
        self.sender.is_some()
    }

    /// Confirmed chunks on the receiver side (0 for a sender).
    pub fn receiver_confirmed_count(&self) -> usize {
        self.receiver
            .as_ref()
            .map(ResumeReceiver::confirmed_count)
            .unwrap_or(0)
    }

    /// Receiver-side confirmed bitmap, bit-for-bit (empty for a
    /// sender, or before any manifest is accepted). Tests use
    /// this — not just the count — so a rejection that swaps
    /// confirmed bits without changing the count is still caught.
    pub fn receiver_confirmed_bitmap(&self) -> Vec<bool> {
        self.receiver
            .as_ref()
            .map(|r| r.confirmed_bitmap().to_vec())
            .unwrap_or_default()
    }

    /// Confirmed chunks on the sender side (0 for a receiver).
    pub fn sender_confirmed_count(&self) -> usize {
        self.sender
            .as_ref()
            .map(ResumeSender::confirmed_count)
            .unwrap_or(0)
    }

    /// Sender-side confirmed bitmap, bit-for-bit (empty for a
    /// receiver). See `receiver_confirmed_bitmap`.
    pub fn sender_confirmed_bitmap(&self) -> Vec<bool> {
        self.sender
            .as_ref()
            .map(|s| s.confirmed_bitmap().to_vec())
            .unwrap_or_default()
    }

    /// Whether a `ResumeRequest` built by `resume_request_frame`
    /// is still awaiting its `ResumeResponse` in this generation.
    pub const fn has_pending_resume_request(&self) -> bool {
        self.pending_resume_request
    }

    /// Whether the receiver has the whole file (false for a sender).
    pub fn receiver_complete(&self) -> bool {
        self.receiver
            .as_ref()
            .map(|r| r.state() == crate::resume::ReceiverState::Complete)
            .unwrap_or(false)
    }

    /// Whether the sender knows every chunk confirmed (false for a
    /// receiver).
    pub fn sender_complete(&self) -> bool {
        self.sender
            .as_ref()
            .map(ResumeSender::is_complete)
            .unwrap_or(false)
    }

    /// The assembled file bytes, once the receiver is complete AND
    /// the whole-file hash matches the manifest. `None` otherwise
    /// (including for a sender-side instance). In-memory reassembly
    /// only — no disk I/O happens here or anywhere in this module.
    pub fn receiver_assemble(&self) -> Option<Vec<u8>> {
        self.receiver.as_ref().and_then(ResumeReceiver::assemble)
    }

    /// Re-bind both sides (whichever this instance holds) to the
    /// new generation after a successful re-handshake (exactly one
    /// generation step forward). ACK batches already flushed but
    /// are dropped: they belong to the old generation and the
    /// sender's per-generation send record was cleared, so an
    /// ordinary ack batch for them would be rejected; recovery
    /// proceeds through an explicit `ResumeRequest` /
    /// `ResumeResponse` exchange in the new generation. The
    /// receiver's own queued batches and confirmed bitmap survive
    /// (resume-layer semantics, D-05).
    pub fn reauth(&mut self, new_generation: u64) -> Result<(), ResumeError> {
        if let Some(receiver) = self.receiver.as_mut() {
            receiver.reauth(new_generation)?;
        }
        if let Some(sender) = self.sender.as_mut() {
            sender.reauth(new_generation)?;
        }
        self.pending_ack_batches.clear();
        // A request from the old generation is void in the new
        // one: the peer must ask again before any response may
        // be trusted (Q1-F2 / Q3-F1).
        self.pending_resume_request = false;
        Ok(())
    }

    /// Receive one complete wire frame. On `Ok` the frame was fully
    /// accepted; on `Err` the wire code says what the peer did
    /// wrong and `session_closed()` says whether this call closed
    /// the session. A rejected frame never writes to the reassembly
    /// buffer and never changes the confirmed bitmap.
    ///
    /// When the wire code is `MALFORMED_FRAME` (or
    /// `FRAME_TOO_LARGE`), this method has already closed the
    /// session before returning.
    #[allow(clippy::too_many_lines)]
    pub fn receive_wire_frame(
        &mut self,
        session: &mut Session,
        wire: &[u8],
    ) -> Result<FileReceiveOutcome, FileAdapterError> {
        let was_closed = session.state() == SessionState::Closed;

        // Step 1: full trusted decode. A decode failure is the
        // frame itself being malformed: return its code, closing
        // first for MALFORMED_FRAME / FRAME_TOO_LARGE (the hook
        // covers both codes — see the module docs).
        let frame = match decode_trusted_frame(wire) {
            Ok(frame) => frame,
            Err(rejection) => {
                let code = rejection.error_code();
                return Err(match code {
                    "MALFORMED_FRAME" => {
                        session.close_for_malformed_frame();
                        FileAdapterError::Wire {
                            code: "MALFORMED_FRAME",
                            closed: !was_closed && session.state() == SessionState::Closed,
                        }
                    }
                    "FRAME_TOO_LARGE" => {
                        session.close_for_malformed_frame();
                        FileAdapterError::FrameTooLarge {
                            closed: !was_closed && session.state() == SessionState::Closed,
                        }
                    }
                    _ => FileAdapterError::wire_from_session(code, session, was_closed),
                });
            }
        };

        // Step 2: inner must be Control + FILE_OPERATION.
        let TrustedInner::Control(control) = frame.inner else {
            return Err(FileAdapterError::NotAFileFrame);
        };
        if control.input_type != ProtoInputType::FileOperation as i32 {
            return Err(FileAdapterError::NotAFileFrame);
        }

        // Step 3: input_seq must be 0 on both layers.
        if control.input_seq != 0 || frame.envelope.input_seq != 0 {
            session.close_for_malformed_frame();
            return Err(FileAdapterError::Wire {
                code: "MALFORMED_FRAME",
                closed: !was_closed && session.state() == SessionState::Closed,
            });
        }

        // Step 4: envelope and inner generations must agree.
        if frame.envelope.generation != control.generation {
            session.close_for_malformed_frame();
            return Err(FileAdapterError::Wire {
                code: "MALFORMED_FRAME",
                closed: !was_closed && session.state() == SessionState::Closed,
            });
        }

        // Step 5: session binding. Under 16 bytes is malformed
        // (and closes); any other mismatch is POLICY_DENIED.
        if frame.envelope.session_id.len() < 16 {
            session.close_for_malformed_frame();
            return Err(FileAdapterError::Wire {
                code: "MALFORMED_FRAME",
                closed: !was_closed && session.state() == SessionState::Closed,
            });
        }
        if frame.envelope.session_id.as_slice() != session.session_id() {
            return Err(FileAdapterError::Wire {
                code: "POLICY_DENIED",
                closed: false,
            });
        }

        // Step 6: request_id is the nonce — exactly 16 bytes.
        let Ok(nonce_bytes): Result<[u8; 16], _> = frame.envelope.request_id.as_slice().try_into()
        else {
            session.close_for_malformed_frame();
            return Err(FileAdapterError::Wire {
                code: "MALFORMED_FRAME",
                closed: !was_closed && session.state() == SessionState::Closed,
            });
        };
        let nonce = u128::from_be_bytes(nonce_bytes);

        // Parameters must carry at least the kind byte, and the
        // kind must be assigned. Both failures are MALFORMED_FRAME
        // (checked before any choke-point call, so no nonce is
        // consumed by a frame that cannot be a file message).
        let Some((&kind_byte, body)) = control.parameters.split_first() else {
            session.close_for_malformed_frame();
            return Err(FileAdapterError::Wire {
                code: "MALFORMED_FRAME",
                closed: !was_closed && session.state() == SessionState::Closed,
            });
        };
        let Some(kind) = FileMessageKind::from_byte(kind_byte) else {
            session.close_for_malformed_frame();
            return Err(FileAdapterError::Wire {
                code: "MALFORMED_FRAME",
                closed: !was_closed && session.state() == SessionState::Closed,
            });
        };

        // Step 7: direction — a kind at the wrong-direction
        // instance is POLICY_DENIED, no close, no nonce consumed.
        let required = kind.required_action();
        if kind.is_receiver_kind() != self.is_receiver() {
            return Err(FileAdapterError::Wire {
                code: "POLICY_DENIED",
                closed: false,
            });
        }

        // Step 8: frame-level checks (length / lease / capability).
        // control_len is the encoded inner Control length.
        let control_len = frame.envelope.payload.len();
        if let Err(frame_err) = session.accept_file_frame(
            Some(required),
            frame.envelope.frame_seq,
            wire.len(),
            wire.len(),
            Some(control_len),
        ) {
            let code = frame_err.error_code();
            return Err(match code {
                "FRAME_TOO_LARGE" => FileAdapterError::FrameTooLarge {
                    closed: !was_closed && session.state() == SessionState::Closed,
                },
                _ => FileAdapterError::wire_from_session(code, session, was_closed),
            });
        }

        // Step 9 (QFCORE-ADR-042): for the three v2 kinds the
        // transfer binding is checked BEFORE the choke point
        // records the nonce or refreshes the idle clock. A
        // binding refusal (`POLICY_DENIED`, no close) therefore
        // consumes nothing: the same raw frame can still be
        // delivered to the correct instance, and
        // `last_valid_user_action_ms` is untouched. A body
        // shorter than 16 bytes is `MALFORMED_FRAME` and closes,
        // exactly as in dispatch — the session is closing
        // anyway, so no usable nonce state is lost. Other kinds
        // keep their transfer binding in dispatch (step 11).
        if matches!(
            kind,
            FileMessageKind::ChunkAckBatch
                | FileMessageKind::AckRequest
                | FileMessageKind::ResumeResponse
        ) {
            self.check_bound_transfer_id(session, was_closed, body)?;
        }

        // Step 10: the file-message choke point (guard / generation
        // / fresh nonce). A failure records nothing and executes
        // nothing; a U-06 cumulative close is the session's own
        // doing, reflected in `closed` via the state check.
        if let Err(rejection) =
            session.accept_file_message(required, frame.envelope.generation, nonce)
        {
            return Err(FileAdapterError::wire_from_session(
                rejection.error_code(),
                session,
                was_closed,
            ));
        }

        // Step 11: dispatch by kind. Body decode failures are
        // MALFORMED_FRAME and close; resume-layer rejections map
        // through ResumeError::code(), closing only on
        // MALFORMED_FRAME.
        match kind {
            FileMessageKind::Manifest => {
                let manifest = match Manifest::decode(body) {
                    Ok(manifest) => manifest,
                    Err(_) => {
                        return Err(Self::malformed(session, was_closed));
                    }
                };
                if manifest.transfer_id != self.transfer_id {
                    return Err(FileAdapterError::Wire {
                        code: "POLICY_DENIED",
                        closed: false,
                    });
                }
                let receiver = self.receiver.as_mut().expect("receiver instance");
                Self::map_resume(
                    receiver.accept_manifest(manifest, frame.envelope.generation),
                    session,
                    was_closed,
                )?;
                Ok(FileReceiveOutcome::AcceptedManifest)
            }
            FileMessageKind::ManifestHeader => {
                let header = match ManifestHeader::decode(body) {
                    Ok(header) => header,
                    Err(_) => {
                        return Err(Self::malformed(session, was_closed));
                    }
                };
                if header.transfer_id != self.transfer_id {
                    return Err(FileAdapterError::Wire {
                        code: "POLICY_DENIED",
                        closed: false,
                    });
                }
                // A manifest already accepted: a re-presented
                // header is idempotent ONLY when it matches the
                // stored manifest's header field-for-field
                // (FILE-TRANSFER-v1 §2.2/§7.1). Any difference in
                // an immutable field is a conflict, not a no-op.
                if let Some(stored) = self
                    .receiver
                    .as_ref()
                    .expect("receiver instance")
                    .manifest()
                {
                    if header == ManifestHeader::from_manifest(stored) {
                        return Ok(FileReceiveOutcome::AcceptedManifestHeader { assembled: false });
                    }
                    return Err(FileAdapterError::Wire {
                        code: "MANIFEST_CONFLICT",
                        closed: false,
                    });
                }
                if let Some(assembler) = self.assembler.as_ref() {
                    if assembler.header() == &header {
                        return Ok(FileReceiveOutcome::AcceptedManifestHeader {
                            assembled: assembler.is_complete(),
                        });
                    }
                    // Same transfer, different header content: the
                    // manifest itself is in conflict.
                    return Err(FileAdapterError::Wire {
                        code: "MANIFEST_CONFLICT",
                        closed: false,
                    });
                }
                let assembler = ManifestAssembler::new(header);
                if assembler.is_complete() {
                    match assembler.finish() {
                        Ok(manifest) => {
                            let receiver = self.receiver.as_mut().expect("receiver instance");
                            Self::map_resume(
                                receiver.accept_manifest(manifest, frame.envelope.generation),
                                session,
                                was_closed,
                            )?;
                            Ok(FileReceiveOutcome::AcceptedManifestHeader { assembled: true })
                        }
                        Err(_) => Err(Self::malformed(session, was_closed)),
                    }
                } else {
                    self.assembler = Some(assembler);
                    Ok(FileReceiveOutcome::AcceptedManifestHeader { assembled: false })
                }
            }
            FileMessageKind::ManifestPage => {
                let page = match ManifestPage::decode(body) {
                    Ok(page) => page,
                    Err(_) => {
                        return Err(Self::malformed(session, was_closed));
                    }
                };
                if page.transfer_id != self.transfer_id {
                    return Err(FileAdapterError::Wire {
                        code: "POLICY_DENIED",
                        closed: false,
                    });
                }
                let Some(assembler) = self.assembler.as_mut() else {
                    // No assembler: either no header has arrived
                    // yet (INPUT_NOT_READY), or the manifest was
                    // already assembled and the assembler taken
                    // (FILE-TRANSFER-v1 §2.3). In the latter case
                    // regenerate the expected page from the stored
                    // manifest: an identical page is an idempotent
                    // repeat, anything else conflicts with the
                    // accepted manifest — never INPUT_NOT_READY.
                    if let Some(stored) = self
                        .receiver
                        .as_ref()
                        .expect("receiver instance")
                        .manifest()
                    {
                        let expected = ManifestPage::from_manifest(stored, page.page_index);
                        if expected.as_ref() == Some(&page) {
                            return Ok(FileReceiveOutcome::AcceptedManifestPage {
                                assembled: true,
                            });
                        }
                        return Err(FileAdapterError::Wire {
                            code: "MANIFEST_CONFLICT",
                            closed: false,
                        });
                    }
                    return Err(FileAdapterError::Wire {
                        code: "INPUT_NOT_READY",
                        closed: false,
                    });
                };
                let completed = match assembler.add_page(page) {
                    Ok(completed) => completed,
                    Err(_) => {
                        return Err(Self::malformed(session, was_closed));
                    }
                };
                if !completed {
                    return Ok(FileReceiveOutcome::AcceptedManifestPage { assembled: false });
                }
                let assembler = self.assembler.take().expect("assembler present");
                let manifest = match assembler.finish() {
                    Ok(manifest) => manifest,
                    Err(_) => {
                        return Err(Self::malformed(session, was_closed));
                    }
                };
                let receiver = self.receiver.as_mut().expect("receiver instance");
                Self::map_resume(
                    receiver.accept_manifest(manifest, frame.envelope.generation),
                    session,
                    was_closed,
                )?;
                Ok(FileReceiveOutcome::AcceptedManifestPage { assembled: true })
            }
            FileMessageKind::Chunk => {
                // TH-12: the declared header (16 + 4) is checked
                // against the remaining bytes before any slice is
                // taken; the payload itself is bounded by the frame.
                if body.len() < CHUNK_BODY_HEADER_LEN {
                    return Err(Self::malformed(session, was_closed));
                }
                let mut chunk_transfer = [0u8; 16];
                chunk_transfer.copy_from_slice(&body[..16]);
                if chunk_transfer != self.transfer_id {
                    return Err(FileAdapterError::Wire {
                        code: "POLICY_DENIED",
                        closed: false,
                    });
                }
                let index =
                    u32::from_be_bytes(body[16..20].try_into().expect("4-byte index field"));
                let data = &body[20..];
                let receiver = self.receiver.as_mut().expect("receiver instance");
                let was_confirmed = receiver
                    .confirmed_bitmap()
                    .get(index as usize)
                    .copied()
                    .unwrap_or(false);
                Self::map_resume(
                    receiver.accept_chunk(frame.envelope.generation, index, data),
                    session,
                    was_closed,
                )?;
                Ok(FileReceiveOutcome::AcceptedChunk {
                    index,
                    newly_confirmed: !was_confirmed,
                    receiver_complete: receiver.state() == crate::resume::ReceiverState::Complete,
                })
            }
            FileMessageKind::AckRequest => {
                // Body v2: exactly the 16-byte transfer_id. A
                // short or overlong body is MALFORMED_FRAME and
                // closes; a wrong transfer_id is POLICY_DENIED
                // (already refused by the step-9 pre-check, before
                // the nonce was recorded — this call re-verifies
                // the binding before the batch is flushed).
                if body.len() != TRANSFER_ID_LEN {
                    return Err(Self::malformed(session, was_closed));
                }
                self.check_bound_transfer_id(session, was_closed, body)?;
                let receiver = self.receiver.as_mut().expect("receiver instance");
                let flushed = Self::map_resume(
                    receiver.flush_ack_on_request(AckRequest::new(frame.envelope.generation)),
                    session,
                    was_closed,
                )?;
                if let Some(batch) = &flushed {
                    self.pending_ack_batches.push_back(batch.clone());
                }
                Ok(FileReceiveOutcome::AcceptedAckRequest { flushed })
            }
            FileMessageKind::ChunkAckBatch => {
                // Body v2: transfer_id[16] || ChunkAckBatch::encode().
                // Binding first (short body closes, wrong id is
                // denied — already refused by the step-9 pre-check,
                // before the nonce was recorded; this call
                // re-verifies it), then the remainder decodes — a
                // bad remainder is MALFORMED_FRAME and closes.
                self.check_bound_transfer_id(session, was_closed, body)?;
                let batch = match ChunkAckBatch::decode(&body[TRANSFER_ID_LEN..]) {
                    Ok(batch) => batch,
                    Err(_) => {
                        return Err(Self::malformed(session, was_closed));
                    }
                };
                let applied = batch.len();
                let sender = self.sender.as_mut().expect("sender instance");
                Self::map_resume(sender.apply_ack_batch(&batch), session, was_closed)?;
                Ok(FileReceiveOutcome::AcceptedAckBatch { applied })
            }
            FileMessageKind::ResumeRequest => {
                if body.len() != RESUME_REQUEST_BODY_LEN {
                    return Err(Self::malformed(session, was_closed));
                }
                let mut request_transfer = [0u8; 16];
                request_transfer.copy_from_slice(&body[..16]);
                if request_transfer != self.transfer_id {
                    return Err(FileAdapterError::Wire {
                        code: "POLICY_DENIED",
                        closed: false,
                    });
                }
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&body[16..48]);
                let bitmap_ok = {
                    let receiver = self.receiver.as_ref().expect("receiver instance");
                    let Some(manifest) = receiver.manifest() else {
                        return Err(FileAdapterError::Wire {
                            code: "INPUT_NOT_READY",
                            closed: false,
                        });
                    };
                    digest == manifest.manifest_sha256
                };
                if !bitmap_ok {
                    return Err(FileAdapterError::Wire {
                        code: "MANIFEST_CONFLICT",
                        closed: false,
                    });
                }
                Ok(FileReceiveOutcome::AcceptedResumeRequest)
            }
            FileMessageKind::ResumeResponse => {
                // Body v2: transfer_id[16] || ConfirmedBitmap::encode().
                // Binding first (short body closes, wrong id is
                // denied — already refused by the step-9 pre-check,
                // before the nonce was recorded; this call
                // re-verifies it), then the bitmap remainder
                // decodes — a bad remainder is MALFORMED_FRAME
                // and closes, even when no request is pending
                // (Q1-F2 order).
                self.check_bound_transfer_id(session, was_closed, body)?;
                let bitmap = match ConfirmedBitmap::decode(&body[TRANSFER_ID_LEN..]) {
                    Ok(bitmap) => bitmap,
                    Err(_) => {
                        return Err(Self::malformed(session, was_closed));
                    }
                };
                let sender = self.sender.as_ref().expect("sender instance");
                if bitmap.total() != sender.manifest().chunk_count() {
                    return Err(Self::malformed(session, was_closed));
                }
                // Q1-F2 / Q3-F1: a ResumeResponse is trusted only
                // as the answer to a ResumeRequest this instance
                // actually sent in the current generation. An
                // unsolicited response — however well-formed — is
                // refused (POLICY_DENIED, no close): the frame is
                // legal, it just was never asked for. The pending
                // request is consumed only by an accepted response.
                if !self.pending_resume_request {
                    return Err(FileAdapterError::Wire {
                        code: "POLICY_DENIED",
                        closed: false,
                    });
                }
                let confirmed: Vec<bool> = (0..bitmap.total())
                    .map(|index| bitmap.is_confirmed(index))
                    .collect();
                let restored = confirmed.iter().filter(|b| **b).count();
                let manifest = sender.manifest().clone();
                let data = self.sender_data.clone().expect("sender data present");
                let rebuilt =
                    ResumeSender::resume(manifest, data, &confirmed, frame.envelope.generation);
                match rebuilt {
                    Ok(new_sender) => {
                        self.sender = Some(new_sender);
                        self.pending_resume_request = false;
                        Ok(FileReceiveOutcome::AcceptedResumeResponse {
                            restored_confirmed: restored,
                        })
                    }
                    Err(err) => Err(Self::map_resume_err(err, session, was_closed)),
                }
            }
        }
    }

    /// Check the v2 transfer binding on a `ChunkAckBatch` /
    /// `AckRequest` / `ResumeResponse` body (QFCORE-ADR-041):
    /// the first 16 bytes must be this adapter's `transfer_id`.
    /// A body shorter than 16 bytes is `MALFORMED_FRAME` and
    /// closes the session (the caller closes through
    /// `malformed`); a different `transfer_id` is
    /// `POLICY_DENIED` (no close, no state change). The caller
    /// decodes the remainder only after this check passes, so a
    /// v1-format body is never re-interpreted as v2 and a
    /// malformed remainder is still `MALFORMED_FRAME` even when
    /// no `ResumeResponse` is pending (the Q1-F2 ordering
    /// precedent: a broken encoding is malformed, not
    /// downgraded to `POLICY_DENIED` by a missing pending
    /// request). Called twice for the same frame: once as the
    /// pre-choke-point check in `receive_wire_frame`
    /// (QFCORE-ADR-042 — a refusal there consumes no nonce and
    /// refreshes no idle clock) and once in dispatch before the
    /// remainder is decoded; the second call always passes when
    /// the first did.
    fn check_bound_transfer_id(
        &self,
        session: &mut Session,
        was_closed: bool,
        body: &[u8],
    ) -> Result<(), FileAdapterError> {
        if body.len() < TRANSFER_ID_LEN {
            return Err(Self::malformed(session, was_closed));
        }
        let mut bound = [0u8; TRANSFER_ID_LEN];
        bound.copy_from_slice(&body[..TRANSFER_ID_LEN]);
        if bound != self.transfer_id {
            return Err(FileAdapterError::Wire {
                code: "POLICY_DENIED",
                closed: false,
            });
        }
        Ok(())
    }

    /// Close the session for a malformed file message and return
    /// the `MALFORMED_FRAME` rejection.
    fn malformed(session: &mut Session, was_closed: bool) -> FileAdapterError {
        session.close_for_malformed_frame();
        FileAdapterError::Wire {
            code: "MALFORMED_FRAME",
            closed: !was_closed && session.state() == SessionState::Closed,
        }
    }

    /// Map a resume-layer `Err` to a wire rejection, closing the
    /// session first when (and only when) the code is
    /// `MALFORMED_FRAME`.
    fn map_resume_err(
        err: ResumeError,
        session: &mut Session,
        was_closed: bool,
    ) -> FileAdapterError {
        let code = err.code();
        if code == "MALFORMED_FRAME" {
            session.close_for_malformed_frame();
        }
        FileAdapterError::Wire {
            code,
            closed: !was_closed && session.state() == SessionState::Closed,
        }
    }

    /// Map a resume-layer `Result<T, ResumeError>`: pass `Ok`
    /// through, convert `Err` with [`Self::map_resume_err`].
    fn map_resume<T>(
        result: Result<T, ResumeError>,
        session: &mut Session,
        was_closed: bool,
    ) -> Result<T, FileAdapterError> {
        result.map_err(|err| Self::map_resume_err(err, session, was_closed))
    }

    /// Shared send-side pre-checks (contract §3.3): the session
    /// must be `InputReady` with a live lease, and the kind's
    /// capability must be authorized. Mirrors
    /// `file_access::authorize_inner` in shape but never closes
    /// the session: a refusal is a local send error, not a peer
    /// violation. Returns the required action on success.
    fn send_prechecks(
        &self,
        session: &Session,
        kind: FileMessageKind,
    ) -> Result<Action, FileAdapterError> {
        if session.state() == SessionState::Closed {
            return Err(FileAdapterError::Wire {
                code: "SESSION_EXPIRED",
                closed: false,
            });
        }
        if let Some(deadline) = session.lease_deadline() {
            if session.now_ms() >= deadline {
                return Err(FileAdapterError::Wire {
                    code: "LEASE_EXPIRED",
                    closed: false,
                });
            }
        }
        if session.state() != SessionState::InputReady {
            return Err(FileAdapterError::Wire {
                code: "INPUT_NOT_READY",
                closed: false,
            });
        }
        let required = kind.required_action();
        session
            .authorize_action(required)
            .map_err(|rejection| FileAdapterError::Wire {
                code: rejection.error_code(),
                closed: false,
            })?;
        Ok(required)
    }

    /// Build one complete LP4 file frame under the frozen carrier
    /// rules (see the module docs). The caller supplies a fresh
    /// 128-bit nonce for every call (`Nonce128::try_random()` in
    /// production); reusing a nonce is a replay and will be
    /// rejected by the peer's choke point.
    ///
    /// `frame_seq` is the session's current control-counter value
    /// (the value the next control frame will use): it is NOT
    /// incremented, NOT consumed, and building a file frame never
    /// advances `last_frame_seq`. A Control over 65,536 bytes or a
    /// whole frame over 1,048,576 bytes is refused and never
    /// emitted.
    pub fn build_file_frame(
        &self,
        session: &Session,
        kind: FileMessageKind,
        body: &[u8],
        nonce: [u8; 16],
    ) -> Result<Vec<u8>, FileAdapterError> {
        // Direction: a sender sends receiver-kinds (manifest,
        // chunks, ...) and a receiver sends sender-kinds (ack
        // batches, resume responses) — the mirror image of the
        // receive-side check.
        if kind.is_receiver_kind() == self.is_receiver() {
            return Err(FileAdapterError::WrongDirection);
        }
        self.send_prechecks(session, kind)?;
        let Some(frame_seq) = next_file_frame_seq(session.last_frame_seq()) else {
            return Err(FileAdapterError::FrameSeqOverflow);
        };
        let mut parameters = Vec::with_capacity(1 + body.len());
        parameters.push(kind.byte());
        parameters.extend_from_slice(body);
        let control = Control {
            input_type: ProtoInputType::FileOperation as i32,
            input_seq: 0,
            parameters,
            authorization_context_ref: session.session_id().to_vec(),
            generation: session.generation(),
        };
        let control_bytes = control.encode_to_vec();
        if let Err(err) = check_control_payload_len(control_bytes.len()) {
            debug_assert_eq!(err, FrameError::FrameTooLarge);
            return Err(FileAdapterError::FrameTooLarge { closed: false });
        }
        let envelope = Envelope {
            protocol_major: Some(u32::from(NEGOTIATED_MAJOR)),
            protocol_minor: Some(u32::from(NEGOTIATED_MINOR)),
            message_type: ProtoMessageType::Control as i32,
            request_id: nonce.to_vec(),
            session_id: session.session_id().to_vec(),
            generation: session.generation(),
            frame_seq,
            input_seq: 0,
            payload: control_bytes,
        };
        let wire = encode_frame(&envelope);
        if let Err(err) = check_frame_length(wire.len(), wire.len()) {
            debug_assert_eq!(err, FrameError::FrameTooLarge);
            return Err(FileAdapterError::FrameTooLarge { closed: false });
        }
        Ok(wire)
    }

    /// Build the next unconfirmed chunk's frame, or `Ok(None)`
    /// when every chunk is already confirmed (no empty frame is
    /// ever built). Marks the chunk sent, like `next_chunk`.
    pub fn next_chunk_frame(
        &mut self,
        session: &Session,
        nonce: [u8; 16],
    ) -> Result<Option<Vec<u8>>, FileAdapterError> {
        if self.sender.is_none() {
            return Err(FileAdapterError::WrongDirection);
        }
        // Preflight BEFORE `next_chunk()` marks anything sent: a
        // refused build must change no sender state.
        self.send_prechecks(session, FileMessageKind::Chunk)?;
        if next_file_frame_seq(session.last_frame_seq()).is_none() {
            return Err(FileAdapterError::FrameSeqOverflow);
        }
        let sender = self.sender.as_mut().expect("sender instance");
        let Some((index, piece)) = sender.next_chunk() else {
            return Ok(None);
        };
        let mut body = Vec::with_capacity(CHUNK_BODY_HEADER_LEN + piece.len());
        body.extend_from_slice(&self.transfer_id);
        body.extend_from_slice(&index.to_be_bytes());
        body.extend_from_slice(&piece);
        Ok(Some(self.build_file_frame(
            session,
            FileMessageKind::Chunk,
            &body,
            nonce,
        )?))
    }

    /// Build the single-blob manifest frame (small files).
    pub fn manifest_frame(
        &self,
        session: &Session,
        nonce: [u8; 16],
    ) -> Result<Vec<u8>, FileAdapterError> {
        let sender = self
            .sender
            .as_ref()
            .ok_or(FileAdapterError::WrongDirection)?;
        let body = sender.manifest().encode();
        self.build_file_frame(session, FileMessageKind::Manifest, &body, nonce)
    }

    /// Build the manifest header frame (paged manifests).
    pub fn manifest_header_frame(
        &self,
        session: &Session,
        nonce: [u8; 16],
    ) -> Result<Vec<u8>, FileAdapterError> {
        let sender = self
            .sender
            .as_ref()
            .ok_or(FileAdapterError::WrongDirection)?;
        let body = ManifestHeader::from_manifest(sender.manifest()).encode();
        self.build_file_frame(session, FileMessageKind::ManifestHeader, &body, nonce)
    }

    /// Build one manifest page frame.
    pub fn manifest_page_frame(
        &self,
        session: &Session,
        page_index: u32,
        nonce: [u8; 16],
    ) -> Result<Vec<u8>, FileAdapterError> {
        let sender = self
            .sender
            .as_ref()
            .ok_or(FileAdapterError::WrongDirection)?;
        let Some(page) = ManifestPage::from_manifest(sender.manifest(), page_index) else {
            return Err(FileAdapterError::Wire {
                code: "INPUT_NOT_READY",
                closed: false,
            });
        };
        let body = page.encode();
        self.build_file_frame(session, FileMessageKind::ManifestPage, &body, nonce)
    }

    /// Build an ack-request frame for the receiver to flush its
    /// pending (partial) ack batch now. Body v2 (QFCORE-ADR-041):
    /// exactly this transfer's 16-byte `transfer_id`.
    pub fn ack_request_frame(
        &self,
        session: &Session,
        nonce: [u8; 16],
    ) -> Result<Vec<u8>, FileAdapterError> {
        if self.sender.is_none() {
            return Err(FileAdapterError::WrongDirection);
        }
        self.build_file_frame(
            session,
            FileMessageKind::AckRequest,
            &self.transfer_id,
            nonce,
        )
    }

    /// Take one pending ACK batch and frame it; `Ok(None)` when
    /// nothing is waiting. Batches flushed by an `AckRequest`
    /// drain first, then fresh batches from the receiver.
    pub fn next_ack_batch_frame(
        &mut self,
        session: &Session,
        nonce: [u8; 16],
    ) -> Result<Option<Vec<u8>>, FileAdapterError> {
        if self.receiver.is_none() {
            return Err(FileAdapterError::WrongDirection);
        }
        // Preflight BEFORE a batch is popped: a refused build
        // must not consume a queued batch.
        self.send_prechecks(session, FileMessageKind::ChunkAckBatch)?;
        if next_file_frame_seq(session.last_frame_seq()).is_none() {
            return Err(FileAdapterError::FrameSeqOverflow);
        }
        let batch = match self.pending_ack_batches.pop_front() {
            Some(batch) => Some(batch),
            None => self
                .receiver
                .as_mut()
                .expect("receiver instance")
                .take_ack_batch(),
        };
        let Some(batch) = batch else {
            return Ok(None);
        };
        // Body v2: transfer_id[16] || ChunkAckBatch::encode().
        // Encode maximum 258 bytes, v2 body maximum 274 bytes
        // (CHUNK_ACK_BATCH_BODY_V2_MAX); both still far inside
        // the Control 65,536-byte limit checked by
        // build_file_frame.
        let encoded = batch.encode();
        debug_assert_eq!(encoded.len(), 2 + batch.len() * 4);
        debug_assert!(encoded.len() <= CHUNK_ACK_BATCH_ENCODE_MAX);
        debug_assert!(TRANSFER_ID_LEN + encoded.len() <= CHUNK_ACK_BATCH_BODY_V2_MAX);
        let mut body = Vec::with_capacity(TRANSFER_ID_LEN + encoded.len());
        body.extend_from_slice(&self.transfer_id);
        body.extend_from_slice(&encoded);
        Ok(Some(self.build_file_frame(
            session,
            FileMessageKind::ChunkAckBatch,
            &body,
            nonce,
        )?))
    }

    /// Build a resume-request frame: this transfer's id plus the
    /// manifest digest, so the receiver can prove it holds the
    /// same manifest before answering with its bitmap. A
    /// successfully built frame registers one pending request in
    /// this generation (Q1-F2 / Q3-F1): only the response to it
    /// may restore the sender. A refused build registers nothing.
    pub fn resume_request_frame(
        &mut self,
        session: &Session,
        nonce: [u8; 16],
    ) -> Result<Vec<u8>, FileAdapterError> {
        let sender = self
            .sender
            .as_ref()
            .ok_or(FileAdapterError::WrongDirection)?;
        let mut body = Vec::with_capacity(RESUME_REQUEST_BODY_LEN);
        body.extend_from_slice(&self.transfer_id);
        body.extend_from_slice(&sender.manifest().manifest_sha256);
        let frame = self.build_file_frame(session, FileMessageKind::ResumeRequest, &body, nonce)?;
        self.pending_resume_request = true;
        Ok(frame)
    }

    /// Build a resume-response frame carrying the receiver's
    /// current confirmed bitmap (`receiver.confirmed_bitmap()`).
    /// Body v2 (QFCORE-ADR-041): `transfer_id[16] || bitmap`.
    /// The receiver must already hold a manifest; otherwise there
    /// is no bitmap to answer with.
    pub fn resume_response_frame(
        &self,
        session: &Session,
        nonce: [u8; 16],
    ) -> Result<Vec<u8>, FileAdapterError> {
        let receiver = self
            .receiver
            .as_ref()
            .ok_or(FileAdapterError::WrongDirection)?;
        let Some(manifest) = receiver.manifest() else {
            return Err(FileAdapterError::Wire {
                code: "INPUT_NOT_READY",
                closed: false,
            });
        };
        let mut bitmap = ConfirmedBitmap::new(manifest.chunk_count());
        for (index, confirmed) in receiver.confirmed_bitmap().iter().enumerate() {
            if *confirmed {
                bitmap.set(index as u32);
            }
        }
        // Body v2: transfer_id[16] || ConfirmedBitmap::encode().
        let mut body = Vec::with_capacity(TRANSFER_ID_LEN + bitmap.encode().len());
        body.extend_from_slice(&self.transfer_id);
        body.extend_from_slice(&bitmap.encode());
        self.build_file_frame(session, FileMessageKind::ResumeResponse, &body, nonce)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_seq_derivation_starts_at_zero_then_increments() {
        assert_eq!(next_file_frame_seq(None), Some(0));
        assert_eq!(next_file_frame_seq(Some(0)), Some(1));
        assert_eq!(next_file_frame_seq(Some(41)), Some(42));
    }

    #[test]
    fn frame_seq_derivation_overflow_has_no_next_value() {
        // The u64::MAX boundary cannot be reached by submitting
        // 2^64 control frames; this unit test covers the pure
        // derivation instead, and `build_file_frame` refuses to
        // construct a frame when it returns None.
        assert_eq!(next_file_frame_seq(Some(u64::MAX)), None);
    }

    #[test]
    fn kind_bytes_round_trip_and_unknown_kind_is_unassigned() {
        for (kind, byte) in [
            (FileMessageKind::Manifest, 0x01),
            (FileMessageKind::ManifestHeader, 0x02),
            (FileMessageKind::ManifestPage, 0x03),
            (FileMessageKind::Chunk, 0x04),
            (FileMessageKind::ChunkAckBatch, 0x05),
            (FileMessageKind::AckRequest, 0x06),
            (FileMessageKind::ResumeRequest, 0x07),
            (FileMessageKind::ResumeResponse, 0x08),
        ] {
            assert_eq!(kind.byte(), byte);
            assert_eq!(FileMessageKind::from_byte(byte), Some(kind));
        }
        assert_eq!(FileMessageKind::from_byte(0x00), None);
        assert_eq!(FileMessageKind::from_byte(0x09), None);
        assert_eq!(FileMessageKind::from_byte(0xff), None);
    }

    #[test]
    fn local_routing_errors_never_carry_a_wire_code() {
        assert_eq!(
            FileAdapterError::NotAFileFrame.wire_code(),
            "LOCAL_ROUTING_ERROR"
        );
        assert!(!FileAdapterError::NotAFileFrame.session_closed());
        assert_eq!(
            FileAdapterError::FrameSeqOverflow.wire_code(),
            "LOCAL_ROUTING_ERROR"
        );
        assert!(!FileAdapterError::FrameSeqOverflow.session_closed());
        assert_eq!(
            FileAdapterError::WrongDirection.wire_code(),
            "LOCAL_ROUTING_ERROR"
        );
        assert!(!FileAdapterError::WrongDirection.session_closed());
        assert_eq!(
            FileAdapterError::FrameTooLarge { closed: false }.wire_code(),
            "FRAME_TOO_LARGE"
        );
    }
}

//! Sprint 05 P0-4 — breakpoint resume and drop recovery for file transfer.
//!
//! Manifest format (fixed by the Sprint 05 taskbook, shared with the
//! P0-1 / P0-2 lines; this module MUST NOT change it unilaterally):
//!
//! * `chunk_size` is fixed at 32 KiB (32768 bytes) of payload.
//! * `chunk = { index: u32, sha256: [u8; 32], len: u32 }` — `len` is the
//!   payload length of this chunk (32768 except possibly the last).
//! * `manifest = { transfer_id: [u8; 16] (random), file_name (validated,
//!   no path), file_len: u64, file_sha256: [u8; 32],
//!   chunk_size: u32 = 32768, chunks: [chunk; N] }`.
//! * `confirmed` is the per-transfer bitmap of confirmed chunks.
//!
//! Recovery rules (PROTOCOL-v1 §6.2 / §11, Sprint 03 weaknet matrix):
//!
//! * A resume re-presents the manifest and the confirmed bitmap, then
//!   sends ONLY the unconfirmed chunks, in index order. A confirmed
//!   chunk is never re-sent; the sender counts every re-send of a
//!   confirmed chunk (`sent_confirmed_total`) so tests can prove it is 0.
//! * Recovery is a NEW handshake + NEW generation (+1, monotonic):
//!   the receiver re-binds to the new generation and rejects any chunk,
//!   manifest or credential carrying the old generation
//!   (`SESSION_EXPIRED`, QFCORE-ADR-030 D-02 / ADR-033 FT-033-03:
//!   an old generation is recoverable by re-authentication, so it
//!   must not use the permanent-refusal code `RECOVERY_DENIED`).
//!   Unconfirmed chunks do NOT revive on their own
//!   — they are re-sent only as part of an explicit resume in the new
//!   generation.
//! * Chunk acceptance is strictly in-order over the unconfirmed set,
//!   with one idempotent exception (QFCORE-ADR-033 FT-033-02): a
//!   re-sent chunk that is already confirmed is accepted as a no-op
//!   (`Ok(())` — no rewrite, no re-confirmation, bitmap unchanged)
//!   only when its payload matches the manifest entry (length and
//!   SHA-256), the generation is the current valid one, and the
//!   caller has verified a fresh message nonce (see
//!   [`ResumeReceiver::accept_chunk`]). The same index with
//!   different content is rejected (`ChunkLengthMismatch` /
//!   `ChunkHashMismatch`) and never overwrites the confirmed bytes.
//!   A chunk that skips the next missing index is rejected
//!   (`SEQUENCE_VIOLATION`); a chunk index at or beyond
//!   `chunk_count` is rejected as an out-of-range frame
//!   (`MALFORMED_FRAME`, FT-033-06). A chunk whose payload hash
//!   does not match the manifest is rejected
//!   (`CHUNK_HASH_MISMATCH`, FT-033-04) and likewise changes nothing.
//! * Abnormal close releases input state (TH-10 semantics, via the
//!   [`Session`] model): on transport loss the logical keys are
//!   released and unconfirmed inputs are dropped, never replayed. A
//!   session that reaches `Closed` is terminal: the receiver moves to
//!   `Closed` too and rejects every later frame (`SESSION_EXPIRED`);
//!   it never revives — only a fresh session / fresh transfer may start.
//!
//! Manifest type (Sprint 05 merge decision): the single manifest
//! type is `file_transfer::Manifest` (chunker/hasher, codec and
//! `manifest_sha256` digest per FILE-TRANSFER-v1 §2.2). This module
//! keeps only the resume state machine, bitmap and rejection rules;
//! it builds no second manifest type.
//! Ordering is layered: the storage primitive accepts any valid
//! chunk idempotently, while this module's `accept_chunk` rejects
//! skipped chunks (taskbook P0-4); see FILE-TRANSFER-v1 §4.3. It
//! accepts a re-sent confirmed chunk idempotently only for a
//! byte-identical payload (FT-033-02).
//! Resume-layer bound: in-memory reassembly is capped at
//! `MAX_FILE_LEN` (1 GiB); larger files must stream via the
//! file-transfer receiver, not this module.
//!
//! Batched `ChunkAck` (Sprint 06 P0-4, FILE-TRANSFER-v1 §8.1 /
//! §14 D-05): instead of one ack frame per confirmed chunk, the
//! receiver accumulates newly confirmed chunk indices in a
//! [`ChunkAckAccumulator`] and emits one [`ChunkAckBatch`] per
//! [`CHUNK_ACK_BATCH_SIZE`] (64) indices, flushing the remainder
//! at the end of a transfer. Confirmation semantics are unchanged:
//! only chunks covered by a batch the sender has applied count as
//! sender-known confirmed; the sender applies a batch with
//! [`ResumeSender::apply_ack_batch`] (validate-then-apply: a batch
//! may only confirm chunks this sender generation actually sent,
//! or chunks already confirmed through the trusted resume-restore
//! path — QFCORE-ADR-035 D05-R2). A partial batch must never stall
//! the transfer: when the sender's in-flight window is exhausted
//! it issues an [`AckRequest`] and the receiver must flush the
//! remainder on request (QFCORE-ADR-035 D05-R1).
//!
//! This module performs no real file I/O and no network I/O: the
//! transport is injected by the caller (FaultChannel in tests, real
//! loopback TCP in the integration test). The `sha2` dependency is the
//! one already used for the device-key fingerprint.

use sha2::{Digest, Sha256};
use std::collections::VecDeque;

use crate::file_transfer::Manifest;

/// Fixed chunk payload size: 32 KiB (32768 bytes).
pub const CHUNK_SIZE: u32 = 32_768;

/// Maximum newly confirmed chunk indices carried in one batched
/// `ChunkAck` (Sprint 06 P0-4, FILE-TRANSFER-v1 §8.1 / §14 D-05).
/// A full batch encodes to 258 bytes (`count u16 BE` + 64 indices
/// of `u32 BE`), so batched acks stay tiny while cutting ack frames
/// 64:1 versus one ack per chunk. The sender's confirmed view lags
/// by at most 63 chunks between batches; the receiver flushes the
/// remainder at the end of a transfer, so no confirmation is lost.
pub const CHUNK_ACK_BATCH_SIZE: usize = 64;

/// Maximum file length accepted in one transfer (1 GiB). Bounds the
/// receiver's reassembly buffer: the length prefix is checked before
/// any allocation, reusing the TH-12 framing rule.
pub const MAX_FILE_LEN: u64 = 1 << 30;

/// Why a resume operation was rejected. Every variant maps to a
/// PROTOCOL-v1 §8 wire error code via [`ResumeError::code`]; a
/// rejection never mutates receiver/sender state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeError {
    /// Frame carries an old session generation (stale credential /
    /// stale chunk after re-authentication).
    WrongGeneration,
    /// The session / transfer is already `Closed` (terminal).
    SessionClosed,
    /// No manifest has been accepted yet, or the receiver is not in a
    /// state that accepts this operation.
    NotReady,
    /// A chunk that is already confirmed was sent again.
    DuplicateChunk,
    /// A chunk arrived that skips the next missing index (gap).
    SkippedChunk,
    /// A chunk index at or beyond `chunk_count` (out of range for
    /// the accepted manifest). Distinct from [`ResumeError::SkippedChunk`],
    /// which is an in-range gap: this is a malformed file message.
    ChunkIndexOutOfRange,
    /// An ack batch claims a chunk this sender generation never
    /// sent and that was not confirmed through the trusted
    /// resume-restore path (QFCORE-ADR-035 D05-R2). The whole
    /// batch is rejected; the confirmed bitmap is unchanged.
    UnsentChunkAck,
    /// A chunk payload does not hash to the manifest entry.
    ChunkHashMismatch,
    /// A chunk payload length does not match the manifest entry.
    ChunkLengthMismatch,
    /// The manifest itself is structurally invalid (bad chunk size,
    /// chunk list inconsistent with `file_len`, bad file name, bad
    /// transfer id, oversize file, bad wire encoding).
    ManifestInvalid,
    /// A manifest re-presented for a transfer that is already
    /// `Receiving` carries the same `transfer_id` but differs in
    /// at least one immutable field (full `Manifest` equality,
    /// ADR-030 §四). The stored manifest, state and confirmed
    /// bitmap are left untouched.
    ManifestConflict,
    /// A chunk arrived after the transfer already completed.
    AlreadyComplete,
    /// The assembled file hash does not match the manifest.
    FileHashMismatch,
}

impl ResumeError {
    /// PROTOCOL-v1 §8 wire error code for this rejection.
    ///
    /// `MALFORMED_FRAME` results require the caller to close the
    /// session (PROTOCOL-v1 §8; cf. `frame::FrameRejection::closes_session`,
    /// where `MALFORMED_FRAME` always closes). This module itself
    /// performs no close, and there is currently no in-crate consumer
    /// that maps a `ResumeError` code to a session close — the close
    /// is the caller's duty, and the absence of a consumer must not
    /// be read as the close being optional.
    pub const fn code(self) -> &'static str {
        match self {
            // ADR-030 D-02 / ADR-033 FT-033-03: an old generation is
            // recoverable by re-authentication, so it maps to
            // SESSION_EXPIRED, never to the permanent-refusal code
            // RECOVERY_DENIED. This mapping is global: `reauth()`
            // with a non-monotonic generation reports the same code
            // through this same variant.
            ResumeError::WrongGeneration => "SESSION_EXPIRED",
            ResumeError::SessionClosed => "SESSION_EXPIRED",
            ResumeError::NotReady => "INPUT_NOT_READY",
            ResumeError::DuplicateChunk | ResumeError::SkippedChunk => "SEQUENCE_VIOLATION",
            // ADR-033 FT-033-04: a hash mismatch is a bounded-retry
            // chunk fault, not a malformed frame. Split out of the
            // MALFORMED_FRAME group on its own; ChunkLengthMismatch
            // and ManifestInvalid stay MALFORMED_FRAME.
            ResumeError::ChunkHashMismatch => "CHUNK_HASH_MISMATCH",
            ResumeError::ChunkLengthMismatch | ResumeError::ManifestInvalid => "MALFORMED_FRAME",
            // ADR-033 FT-033-05: same transfer_id, different
            // immutable fields.
            ResumeError::ManifestConflict => "MANIFEST_CONFLICT",
            // ADR-033 FT-033-06: out of range for the manifest.
            ResumeError::ChunkIndexOutOfRange => "MALFORMED_FRAME",
            // QFCORE-ADR-035 D05-R2: an ack for a chunk the sender
            // never sent is a sequence violation by the peer, not a
            // malformed frame and not a retryable fault.
            ResumeError::UnsentChunkAck => "SEQUENCE_VIOLATION",
            ResumeError::AlreadyComplete => "SEQUENCE_VIOLATION",
            ResumeError::FileHashMismatch => "MALFORMED_FRAME",
        }
    }
}

/// One batched `ChunkAck`: the sorted, de-duplicated indices of
/// newly confirmed chunks, 1..=[`CHUNK_ACK_BATCH_SIZE`] of them.
/// The transfer/session binding is the caller's job (as with
/// `encode_chunk_frame`); a batch carries only the indices.
///
/// Wire encoding: `count u16 BE || indices u32 BE each`, so a full
/// batch is 258 bytes. Decoding rejects an empty batch, a batch
/// over the window, a length that does not match `count`, and
/// indices that are not strictly ascending (which also rejects
/// duplicates).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkAckBatch {
    indices: Vec<u32>,
}

impl ChunkAckBatch {
    /// Build a batch from `indices`. The indices must be non-empty,
    /// at most [`CHUNK_ACK_BATCH_SIZE`], and strictly ascending.
    pub fn new(indices: Vec<u32>) -> Result<Self, ResumeError> {
        if indices.is_empty() || indices.len() > CHUNK_ACK_BATCH_SIZE {
            return Err(ResumeError::ManifestInvalid);
        }
        if !indices.windows(2).all(|w| w[0] < w[1]) {
            return Err(ResumeError::ManifestInvalid);
        }
        Ok(Self { indices })
    }

    /// Confirmed chunk indices in this batch, ascending.
    pub fn indices(&self) -> &[u32] {
        &self.indices
    }

    /// Number of indices in this batch.
    pub fn len(&self) -> usize {
        self.indices.len()
    }

    /// Whether the batch is empty (never true for a validated batch).
    pub fn is_empty(&self) -> bool {
        self.indices.is_empty()
    }

    /// Whether `index` is covered by this batch.
    pub fn contains(&self, index: u32) -> bool {
        self.indices.binary_search(&index).is_ok()
    }

    /// Encode as `count u16 BE || indices u32 BE each`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.indices.len() * 4);
        out.extend_from_slice(&(self.indices.len() as u16).to_be_bytes());
        for index in &self.indices {
            out.extend_from_slice(&index.to_be_bytes());
        }
        out
    }

    /// Decode a batch, checking the declared `count` against the
    /// byte length and the window before accepting any index.
    pub fn decode(bytes: &[u8]) -> Result<Self, ResumeError> {
        if bytes.len() < 2 || !(bytes.len() - 2).is_multiple_of(4) {
            return Err(ResumeError::ManifestInvalid);
        }
        let count = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
        if count == 0 || count > CHUNK_ACK_BATCH_SIZE || bytes.len() != 2 + count * 4 {
            return Err(ResumeError::ManifestInvalid);
        }
        let mut indices = Vec::with_capacity(count);
        for i in 0..count {
            let off = 2 + i * 4;
            indices.push(u32::from_be_bytes(
                bytes[off..off + 4]
                    .try_into()
                    .map_err(|_| ResumeError::ManifestInvalid)?,
            ));
        }
        Self::new(indices)
    }
}

/// A sender-issued request for the receiver to flush its pending
/// (partial) ack batch now (QFCORE-ADR-035 D05-R1).
///
/// Carries only the sender's current generation: the receiver
/// validates it like any other generation-bound message
/// (`WrongGeneration` on mismatch) and refuses on a closed
/// receiver. The transfer / session binding of the request is the
/// adapter's job, as with `ChunkAckBatch` itself.
///
/// Frozen rule (FILE-TRANSFER-v1 §8.1): when the sender's
/// in-flight window is exhausted and it has no new chunk to send
/// while unconfirmed chunks remain, it MUST issue an ack request
/// before waiting further; the receiver MUST flush the remainder
/// on request instead of holding it for a full batch of 64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckRequest {
    generation: u64,
}

impl AckRequest {
    /// Build a request for `generation` (Sprint 06 file-transfer
    /// adapter: the wire `AckRequest` message carries only the
    /// generation).
    pub const fn new(generation: u64) -> Self {
        Self { generation }
    }

    /// The generation this request was issued for.
    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

/// Receiver-side accumulator for batched `ChunkAck`s: collects
/// newly confirmed chunk indices and emits a full batch exactly
/// when [`CHUNK_ACK_BATCH_SIZE`] indices are pending; the remainder
/// is emitted by [`ChunkAckAccumulator::flush`] at the end of a
/// transfer. Duplicate indices are ignored (idempotent push), so a
/// re-confirmed chunk never appears twice in a batch.
#[derive(Debug, Default)]
pub struct ChunkAckAccumulator {
    pending: Vec<u32>,
}

impl ChunkAckAccumulator {
    /// Empty accumulator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Indices waiting for a batch.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Whether anything is waiting for a batch.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Record one newly confirmed chunk. Returns `Some(batch)` the
    /// moment the pending set reaches [`CHUNK_ACK_BATCH_SIZE`]
    /// (the batch is drained); otherwise `None`. Pushing an index
    /// that is already pending is a no-op returning `None`.
    pub fn push(&mut self, index: u32) -> Option<ChunkAckBatch> {
        match self.pending.binary_search(&index) {
            Ok(_) => None,
            Err(pos) => {
                self.pending.insert(pos, index);
                if self.pending.len() == CHUNK_ACK_BATCH_SIZE {
                    let indices = std::mem::take(&mut self.pending);
                    Some(ChunkAckBatch::new(indices).expect("accumulator batch is valid"))
                } else {
                    None
                }
            }
        }
    }

    /// Drain whatever is pending as a final (possibly partial)
    /// batch. Returns `None` when nothing is pending.
    pub fn flush(&mut self) -> Option<ChunkAckBatch> {
        if self.pending.is_empty() {
            None
        } else {
            let indices = std::mem::take(&mut self.pending);
            Some(ChunkAckBatch::new(indices).expect("accumulator batch is valid"))
        }
    }
}

/// Receiver state. `Closed` is terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverState {
    AwaitingManifest,
    Receiving,
    Complete,
    Closed,
}

/// The receiving side of one resumable transfer.
///
/// Bound to one session generation: after recovery the caller must
/// call [`ResumeReceiver::reauth`] with generation + 1 (new handshake)
/// before any further chunk is accepted; the manifest and the
/// confirmed bitmap survive, unconfirmed chunks do not revive.
#[derive(Debug)]
pub struct ResumeReceiver {
    generation: u64,
    state: ReceiverState,
    manifest: Option<Manifest>,
    confirmed: Vec<bool>,
    /// Reassembly buffer, allocated once at manifest time from the
    /// validated `file_len` (bounded by `MAX_FILE_LEN`).
    received: Vec<u8>,
    /// Rejected-chunk audit counters (rejections change nothing else).
    pub rejected_total: u64,
    /// Batched-ack accumulator: every newly confirmed chunk is
    /// pushed here; full batches queue up in `ack_ready`.
    ack_pending: ChunkAckAccumulator,
    /// Full batches waiting to be collected by the caller.
    ack_ready: VecDeque<ChunkAckBatch>,
}

impl ResumeReceiver {
    pub fn new(generation: u64) -> Self {
        Self {
            generation,
            state: ReceiverState::AwaitingManifest,
            manifest: None,
            confirmed: Vec::new(),
            received: Vec::new(),
            rejected_total: 0,
            ack_pending: ChunkAckAccumulator::new(),
            ack_ready: VecDeque::new(),
        }
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn state(&self) -> ReceiverState {
        self.state
    }

    pub fn manifest(&self) -> Option<&Manifest> {
        self.manifest.as_ref()
    }

    /// Confirmed-chunk bitmap (per transfer). Empty before a manifest
    /// is accepted.
    pub fn confirmed_bitmap(&self) -> &[bool] {
        &self.confirmed
    }

    pub fn confirmed_count(&self) -> usize {
        self.confirmed.iter().filter(|b| **b).count()
    }

    /// Indices not yet confirmed, in order.
    pub fn missing_indices(&self) -> Vec<u32> {
        self.confirmed
            .iter()
            .enumerate()
            .filter(|(_, b)| !**b)
            .map(|(i, _)| i as u32)
            .collect()
    }

    /// Next chunk index the receiver will accept, or `None` when
    /// nothing is missing (complete, or no manifest yet).
    pub fn next_missing(&self) -> Option<u32> {
        self.missing_indices().into_iter().next()
    }

    /// Take one full batched ack (`CHUNK_ACK_BATCH_SIZE` indices),
    /// if one has filled since the last call. Returns `None` while
    /// the pending batch is still partial — use
    /// [`ResumeReceiver::flush_ack_batch`] at the end of a transfer
    /// to collect the remainder. Batches are returned in the order
    /// their indices were confirmed.
    pub fn take_ack_batch(&mut self) -> Option<ChunkAckBatch> {
        self.ack_ready.pop_front()
    }

    /// Drain the remainder of the pending ack batch as one final
    /// (possibly partial) batch. Returns a queued full batch first
    /// if one is waiting; `None` when nothing is pending anywhere.
    pub fn flush_ack_batch(&mut self) -> Option<ChunkAckBatch> {
        if let Some(batch) = self.ack_ready.pop_front() {
            return Some(batch);
        }
        self.ack_pending.flush()
    }

    /// Flush the pending ack remainder on an explicit sender
    /// request (QFCORE-ADR-035 D05-R1). Returns a queued full
    /// batch first if one is waiting; `Ok(None)` when nothing is
    /// pending anywhere. A request with a stale generation is
    /// rejected (`WrongGeneration`) and flushes nothing; a closed
    /// receiver rejects with `SessionClosed`.
    ///
    /// QFCORE-ADR-036 D05-R1-F1: a valid request flushes the
    /// current remainder out of `ack_pending` into the send queue
    /// (`ack_ready`) at once — even when a full batch is already
    /// queued — so the remainder is no longer stuck behind it.
    /// The caller MUST then drain every batch the request
    /// triggered (repeated `take_ack_batch` / `flush_ack_batch`
    /// until `None`); see FILE-TRANSFER-v1 §8.1.
    pub fn flush_ack_on_request(
        &mut self,
        request: AckRequest,
    ) -> Result<Option<ChunkAckBatch>, ResumeError> {
        if self.state == ReceiverState::Closed {
            self.rejected_total += 1;
            return Err(ResumeError::SessionClosed);
        }
        if request.generation != self.generation {
            self.rejected_total += 1;
            return Err(ResumeError::WrongGeneration);
        }
        if let Some(batch) = self.ack_pending.flush() {
            self.ack_ready.push_back(batch);
        }
        Ok(self.flush_ack_batch())
    }

    /// Accept a manifest for the current generation. Only valid from
    /// `AwaitingManifest`. An empty file completes immediately.
    pub fn accept_manifest(
        &mut self,
        manifest: Manifest,
        generation: u64,
    ) -> Result<(), ResumeError> {
        if self.state == ReceiverState::Closed {
            self.rejected_total += 1;
            return Err(ResumeError::SessionClosed);
        }
        if generation != self.generation {
            self.rejected_total += 1;
            return Err(ResumeError::WrongGeneration);
        }
        if self.state != ReceiverState::AwaitingManifest {
            // Idempotent re-presentation: after a drop the sender
            // re-presents the manifest to identify the transfer. The
            // byte-identical manifest for the same transfer is a no-op
            // success; anything else is rejected and changes nothing.
            if self.state == ReceiverState::Receiving {
                if let Some(stored) = self.manifest.as_ref() {
                    if *stored == manifest {
                        return Ok(());
                    }
                    // ADR-033 FT-033-05: same transfer_id but at
                    // least one immutable field differs (full
                    // `Manifest` equality, ADR-030 §四) — a manifest
                    // conflict, not a generic not-ready. The stored
                    // manifest, state and confirmed bitmap are left
                    // untouched. A different transfer_id is out of
                    // this ruling's scope and stays NotReady.
                    if stored.transfer_id == manifest.transfer_id {
                        self.rejected_total += 1;
                        return Err(ResumeError::ManifestConflict);
                    }
                }
            }
            self.rejected_total += 1;
            return Err(ResumeError::NotReady);
        }
        // `Manifest` is valid by construction (`Manifest::new` /
        // `decode` validate); the resume layer only re-checks its
        // own bounds: in-memory reassembly cap and non-zero id.
        if manifest.file_len > MAX_FILE_LEN
            || manifest.transfer_id == [0u8; 16]
            || manifest.chunk_size != CHUNK_SIZE
        {
            return Err(ResumeError::ManifestInvalid);
        }
        let count = manifest.chunks.len();
        self.received = vec![0u8; manifest.file_len as usize];
        self.confirmed = vec![false; count];
        self.manifest = Some(manifest);
        self.state = if count == 0 {
            ReceiverState::Complete
        } else {
            ReceiverState::Receiving
        };
        Ok(())
    }

    /// Accept one chunk. Strictly in-order over the unconfirmed set:
    /// only `next_missing()` is accepted — except for the idempotent
    /// re-send of an already-confirmed chunk (QFCORE-ADR-033
    /// FT-033-02): when `index` is already confirmed, the payload is
    /// verified against the manifest entry (length, then SHA-256)
    /// and, if it matches byte-for-byte, the call returns `Ok(())`
    /// as a no-op — no rewrite of the reassembly buffer, no
    /// re-confirmation, no bitmap change. The same index with
    /// different content is rejected (`ChunkLengthMismatch` /
    /// `ChunkHashMismatch`) and never overwrites the confirmed
    /// bytes. Gaps, wrong-generation frames, wrong lengths and hash
    /// mismatches are rejected and change nothing.
    ///
    /// Caller responsibility — generation, authorization and nonce:
    /// this function checks that `generation` equals the receiver's
    /// current generation, but it takes no nonce and performs no
    /// replay check of its own. The caller (input layer) MUST have
    /// verified, before calling, that the message carries a fresh
    /// nonce for this generation (PROTOCOL-v1 §9 nonce window, as
    /// enforced for control inputs by `Session::accept_input`) and
    /// that the sender holds a currently valid `file.write`
    /// authorization for this transfer. The idempotent accept above
    /// is only valid under that precondition. Verified 2026-11-23:
    /// no in-crate production caller wires file chunks through
    /// `Session::accept_input` into this receiver yet (only tests
    /// call `accept_chunk`), so this is a documented precondition on
    /// the future caller, not a guarantee about an existing call site.
    ///
    /// Index classification (QFCORE-ADR-033 FT-033-06): `index >=
    /// chunk_count` is an out-of-range file message and returns
    /// `ChunkIndexOutOfRange` (`MALFORMED_FRAME`); an in-range index
    /// that is not the next missing chunk returns `SkippedChunk`
    /// (`SEQUENCE_VIOLATION`). A `MALFORMED_FRAME` result requires
    /// the caller to close the session (PROTOCOL-v1 §8); this module
    /// performs no close itself, and there is currently no in-crate
    /// consumer that maps a `ResumeError` code to a session close.
    pub fn accept_chunk(
        &mut self,
        generation: u64,
        index: u32,
        data: &[u8],
    ) -> Result<(), ResumeError> {
        if self.state == ReceiverState::Closed {
            self.rejected_total += 1;
            return Err(ResumeError::SessionClosed);
        }
        if generation != self.generation {
            self.rejected_total += 1;
            return Err(ResumeError::WrongGeneration);
        }
        match self.state {
            ReceiverState::AwaitingManifest => {
                self.rejected_total += 1;
                return Err(ResumeError::NotReady);
            }
            ReceiverState::Complete => {
                self.rejected_total += 1;
                return Err(ResumeError::AlreadyComplete);
            }
            ReceiverState::Receiving => {}
            ReceiverState::Closed => unreachable!(),
        }
        let manifest = self
            .manifest
            .as_ref()
            .expect("manifest present in Receiving");
        let idx = index as usize;
        if idx >= manifest.chunks.len() {
            // FT-033-06: out of range for the manifest — a malformed
            // file message, not a sequence gap.
            self.rejected_total += 1;
            return Err(ResumeError::ChunkIndexOutOfRange);
        }
        if self.confirmed[idx] {
            // FT-033-02: idempotent re-send of a confirmed chunk.
            // Same content (length, then SHA-256, both against the
            // manifest entry) is accepted as a no-op: no rewrite, no
            // re-confirmation, no bitmap change, no rejection counted.
            // Different content is rejected and never overwrites the
            // confirmed bytes. Generation was already checked above,
            // so this only runs under the current valid authorization;
            // the fresh-nonce precondition is the caller's (see docs).
            let chunk = manifest.chunks[idx];
            if data.len() as u32 != chunk.len {
                self.rejected_total += 1;
                return Err(ResumeError::ChunkLengthMismatch);
            }
            let digest: [u8; 32] = Sha256::digest(data).into();
            if digest != chunk.sha256 {
                self.rejected_total += 1;
                return Err(ResumeError::ChunkHashMismatch);
            }
            return Ok(());
        }
        match self.next_missing() {
            Some(next) if next == index => {}
            Some(_) => {
                self.rejected_total += 1;
                return Err(ResumeError::SkippedChunk);
            }
            None => {
                self.rejected_total += 1;
                return Err(ResumeError::AlreadyComplete);
            }
        }
        let chunk = manifest.chunks[idx];
        if data.len() as u32 != chunk.len {
            self.rejected_total += 1;
            return Err(ResumeError::ChunkLengthMismatch);
        }
        let digest: [u8; 32] = Sha256::digest(data).into();
        if digest != chunk.sha256 {
            self.rejected_total += 1;
            return Err(ResumeError::ChunkHashMismatch);
        }
        let start = idx * CHUNK_SIZE as usize;
        self.received[start..start + data.len()].copy_from_slice(data);
        self.confirmed[idx] = true;
        // Batched ack: the newly confirmed index joins the pending
        // batch; a full batch queues up for the caller to collect.
        if let Some(batch) = self.ack_pending.push(index) {
            self.ack_ready.push_back(batch);
        }
        if self.confirmed.iter().all(|b| *b) {
            self.state = ReceiverState::Complete;
        }
        Ok(())
    }

    /// The assembled file bytes, only once complete AND the whole-file
    /// SHA-256 matches the manifest. `None` otherwise.
    pub fn assemble(&self) -> Option<Vec<u8>> {
        if self.state != ReceiverState::Complete {
            return None;
        }
        let manifest = self.manifest.as_ref()?;
        let digest: [u8; 32] = Sha256::digest(&self.received).into();
        if digest != manifest.file_sha256 {
            return None;
        }
        Some(self.received.clone())
    }

    /// Verify the whole-file hash without returning the bytes.
    pub fn verify_file_hash(&self) -> Result<(), ResumeError> {
        if self.state != ReceiverState::Complete {
            return Err(ResumeError::NotReady);
        }
        if self.assemble().is_none() {
            return Err(ResumeError::FileHashMismatch);
        }
        Ok(())
    }

    /// Re-bind to the new generation after a successful re-handshake.
    /// Only generation + 1 is accepted (monotonic bump, PROTOCOL-v1
    /// §4); the manifest and confirmed bitmap survive, the state does
    /// not change, and unconfirmed chunks are NOT auto-accepted — the
    /// sender must resume explicitly. Invalid from `Closed`.
    pub fn reauth(&mut self, new_generation: u64) -> Result<(), ResumeError> {
        if self.state == ReceiverState::Closed {
            return Err(ResumeError::SessionClosed);
        }
        if new_generation != self.generation + 1 {
            return Err(ResumeError::WrongGeneration);
        }
        self.generation = new_generation;
        Ok(())
    }

    /// Terminal close (abnormal close / user close / lease expiry).
    /// Releases the transfer context; every later frame is rejected
    /// with `SESSION_EXPIRED` and the receiver never revives.
    pub fn close(&mut self) {
        self.state = ReceiverState::Closed;
    }
}

/// The sending side of one resumable transfer.
///
/// Holds the manifest, the file bytes and the confirmed bitmap. It
/// only ever yields unconfirmed chunks, in index order, so a
/// confirmed chunk is never re-sent by construction; the
/// `sent_confirmed_total` counter is the auditable proof (must stay 0).
///
/// It also keeps a per-chunk record of what this sender generation
/// actually handed out (`sent`): only sent chunks — or chunks
/// already confirmed through the trusted resume-restore path —
/// may be confirmed by an ordinary ack batch
/// (QFCORE-ADR-035 D05-R2).
#[derive(Debug)]
pub struct ResumeSender {
    generation: u64,
    manifest: Manifest,
    data: Vec<u8>,
    confirmed: Vec<bool>,
    /// Chunks handed out by this sender generation (`next_chunk` /
    /// `chunk_at`). Starts empty on `resume()`: nothing has been
    /// sent yet in the new generation, even though `confirmed` may
    /// already hold chunks restored from the receiver.
    sent: Vec<bool>,
    sent_total: u64,
    sent_confirmed_total: u64,
    sent_unconfirmed_total: u64,
}

impl ResumeSender {
    /// New sender for generation `generation`. The data must match the
    /// manifest (length and per-chunk hashes), otherwise the sender
    /// refuses to start.
    pub fn new(manifest: Manifest, data: Vec<u8>, generation: u64) -> Result<Self, ResumeError> {
        // `Manifest` is valid by construction (`Manifest::new` /
        // `decode` validate); the resume layer only re-checks its
        // own bounds: in-memory reassembly cap and non-zero id.
        if manifest.file_len > MAX_FILE_LEN
            || manifest.transfer_id == [0u8; 16]
            || manifest.chunk_size != CHUNK_SIZE
        {
            return Err(ResumeError::ManifestInvalid);
        }
        if data.len() as u64 != manifest.file_len {
            return Err(ResumeError::ManifestInvalid);
        }
        let digest: [u8; 32] = Sha256::digest(&data).into();
        if digest != manifest.file_sha256 {
            return Err(ResumeError::ManifestInvalid);
        }
        for chunk in &manifest.chunks {
            let start = chunk.index as usize * CHUNK_SIZE as usize;
            let piece = &data[start..start + chunk.len as usize];
            let piece_digest: [u8; 32] = Sha256::digest(piece).into();
            if piece_digest != chunk.sha256 {
                return Err(ResumeError::ManifestInvalid);
            }
        }
        let count = manifest.chunks.len();
        Ok(Self {
            generation,
            manifest,
            data,
            confirmed: vec![false; count],
            sent: vec![false; count],
            sent_total: 0,
            sent_confirmed_total: 0,
            sent_unconfirmed_total: 0,
        })
    }

    /// Resume sender: same manifest and data, but the confirmed bitmap
    /// comes from the receiver (survives the drop). Only unconfirmed
    /// chunks will be sent from here on. The generation must already
    /// be the NEW generation (post re-handshake).
    pub fn resume(
        manifest: Manifest,
        data: Vec<u8>,
        confirmed: &[bool],
        generation: u64,
    ) -> Result<Self, ResumeError> {
        if confirmed.len() != manifest.chunks.len() {
            return Err(ResumeError::ManifestInvalid);
        }
        let mut sender = Self::new(manifest, data, generation)?;
        sender.confirmed = confirmed.to_vec();
        Ok(sender)
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn confirmed_bitmap(&self) -> &[bool] {
        &self.confirmed
    }

    pub fn confirmed_count(&self) -> usize {
        self.confirmed.iter().filter(|b| **b).count()
    }

    /// Number of distinct chunks this sender generation has handed
    /// out at least once (`next_chunk` / `chunk_at`).
    pub fn sent_count(&self) -> usize {
        self.sent.iter().filter(|b| **b).count()
    }

    /// Total chunks handed out (all generations of this sender object).
    pub const fn sent_total(&self) -> u64 {
        self.sent_total
    }

    /// Chunks handed out that were already confirmed at send time.
    /// Must stay 0: the proof that confirmed chunks are not re-sent.
    pub const fn sent_confirmed_total(&self) -> u64 {
        self.sent_confirmed_total
    }

    pub const fn sent_unconfirmed_total(&self) -> u64 {
        self.sent_unconfirmed_total
    }

    /// Mark a chunk confirmed (receiver ack). Out-of-range or
    /// already-confirmed indices are ignored (idempotent ack).
    ///
    /// Low-level unvalidated primitive: only tests and the trusted
    /// resume-restore setup may call this directly. Wire-facing
    /// callers MUST use [`ResumeSender::apply_ack_batch`], which
    /// validates every index before applying anything
    /// (QFCORE-ADR-035 D05-R2).
    pub fn mark_confirmed(&mut self, index: u32) {
        if let Some(slot) = self.confirmed.get_mut(index as usize) {
            *slot = true;
        }
    }

    /// Apply one batched ack: validate first, then apply
    /// (QFCORE-ADR-035 D05-R2). Every index in the batch must be
    /// in range AND either handed out by this sender generation
    /// (`sent`) or already confirmed through the trusted
    /// resume-restore path (`confirmed` as restored by
    /// [`ResumeSender::resume`]). Any index that fails validation
    /// rejects the WHOLE batch — nothing is applied, the confirmed
    /// bitmap is unchanged (no partial application):
    ///
    /// * index at or beyond `chunk_count` →
    ///   [`ResumeError::ChunkIndexOutOfRange`] (`MALFORMED_FRAME`);
    /// * in range but never sent and not restore-confirmed →
    ///   [`ResumeError::UnsentChunkAck`] (`SEQUENCE_VIOLATION`).
    ///
    /// A repeated batch for already-confirmed chunks is accepted
    /// idempotently (no state change). The batch's transfer /
    /// generation binding is the adapter's job; this method checks
    /// only the per-chunk send record, which is all the model can
    /// know.
    pub fn apply_ack_batch(&mut self, batch: &ChunkAckBatch) -> Result<(), ResumeError> {
        for index in batch.indices() {
            let idx = *index as usize;
            if idx >= self.manifest.chunks.len() {
                return Err(ResumeError::ChunkIndexOutOfRange);
            }
            if !self.sent[idx] && !self.confirmed[idx] {
                return Err(ResumeError::UnsentChunkAck);
            }
        }
        for index in batch.indices() {
            self.confirmed[*index as usize] = true;
        }
        Ok(())
    }

    /// Issue an explicit ack request for the receiver to flush its
    /// pending (partial) batch now (QFCORE-ADR-035 D05-R1). The
    /// caller MUST issue one when its in-flight window is exhausted
    /// and it has no new chunk to send while unconfirmed chunks
    /// remain; waiting silently for a full batch of 64 would
    /// deadlock the transfer (see FILE-TRANSFER-v1 §8.1).
    pub const fn ack_request(&self) -> AckRequest {
        AckRequest {
            generation: self.generation,
        }
    }

    /// Next unconfirmed chunk, in index order, with its payload.
    /// Returns `None` when everything is confirmed. Calling this
    /// records the send; a confirmed chunk is never returned here.
    pub fn next_chunk(&mut self) -> Option<(u32, Vec<u8>)> {
        let index = self.confirmed.iter().position(|b| !*b)? as u32;
        let chunk = self.manifest.chunks[index as usize];
        let start = index as usize * CHUNK_SIZE as usize;
        let piece = self.data[start..start + chunk.len as usize].to_vec();
        self.sent[index as usize] = true;
        self.sent_total += 1;
        if self.confirmed[index as usize] {
            self.sent_confirmed_total += 1;
        } else {
            self.sent_unconfirmed_total += 1;
        }
        Some((index, piece))
    }

    /// Payload for chunk `index`, driven by the caller's own send
    /// cursor rather than by the ack bitmap. Returns `None` when the
    /// index is out of range or already confirmed.
    ///
    /// This is the send primitive for batched acks: with acks
    /// arriving in batches of up to [`CHUNK_ACK_BATCH_SIZE`], the
    /// sender's confirmed bitmap lags behind the receiver by up to
    /// 63 chunks, so [`ResumeSender::next_chunk`] — which yields the
    /// first chunk the sender does not yet know is confirmed — would
    /// re-offer the same chunk until a batch lands. A batched-ack
    /// sender instead walks its own in-order cursor with this
    /// method and applies batches as they arrive.
    pub fn chunk_at(&mut self, index: u32) -> Option<Vec<u8>> {
        let idx = index as usize;
        if idx >= self.manifest.chunks.len() || self.confirmed[idx] {
            return None;
        }
        let chunk = self.manifest.chunks[idx];
        let start = idx * CHUNK_SIZE as usize;
        let piece = self.data[start..start + chunk.len as usize].to_vec();
        self.sent[idx] = true;
        self.sent_total += 1;
        self.sent_unconfirmed_total += 1;
        Some(piece)
    }

    /// Re-bind to the new generation after a successful re-handshake
    /// (generation + 1 only). Confirmed bitmap survives; nothing is
    /// re-sent automatically — the caller drives `next_chunk`.
    ///
    /// QFCORE-ADR-036 D05-R2-F1: a successful reauth clears the
    /// per-generation send record (`sent`) — a chunk handed out in
    /// the old generation must not be confirmable by an ordinary
    /// ack batch in the new generation until it is re-sent there.
    /// The confirmed bitmap is kept: chunks confirmed through the
    /// trusted resume-restore path stay confirmed. A failed reauth
    /// changes nothing.
    pub fn reauth(&mut self, new_generation: u64) -> Result<(), ResumeError> {
        if new_generation != self.generation + 1 {
            return Err(ResumeError::WrongGeneration);
        }
        self.generation = new_generation;
        self.sent.fill(false);
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.confirmed.iter().all(|b| *b)
    }
}

/// One chunk frame on the (injected) transport: generation | index |
/// payload length | payload. Used by the tests to drive chunk bytes
/// through a [`crate::weaknet::FaultChannel`] or real loopback TCP;
/// it is NOT a frozen wire format (the frozen format is the manifest
/// + chunk payload; framing stays the caller's job).
pub fn encode_chunk_frame(generation: u64, index: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 4 + 4 + payload.len());
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode a chunk frame. `None` on any malformed input.
pub fn decode_chunk_frame(bytes: &[u8]) -> Option<(u64, u32, Vec<u8>)> {
    if bytes.len() < 16 {
        return None;
    }
    let generation = u64::from_be_bytes(bytes[0..8].try_into().ok()?);
    let index = u32::from_be_bytes(bytes[8..12].try_into().ok()?);
    let len = u32::from_be_bytes(bytes[12..16].try_into().ok()?) as usize;
    if bytes.len() != 16 + len || len as u32 > CHUNK_SIZE {
        return None;
    }
    Some((generation, index, bytes[16..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::file_transfer::chunk_data;

    fn data(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8)
            .collect()
    }

    /// Build a manifest for `data` via the single `Manifest` type.
    fn make_manifest(id: [u8; 16], name: &str, data: &[u8]) -> Manifest {
        let (file_sha256, chunks) = chunk_data(data);
        Manifest::new(id, name, data.len() as u64, file_sha256, chunks).unwrap()
    }

    #[test]
    fn manifest_chunk_boundaries() {
        // Empty file: zero chunks, complete on manifest.
        let m = make_manifest([1u8; 16], "empty.bin", &[]);
        assert_eq!(m.chunk_count(), 0);
        assert_eq!(m.file_len, 0);
        // Exactly one chunk.
        let m = make_manifest([1u8; 16], "one.bin", &data(32_768));
        assert_eq!(m.chunk_count(), 1);
        assert_eq!(m.chunks[0].len, 32_768);
        // Cross-boundary: 32769 bytes -> 32768 + 1.
        let m = make_manifest([1u8; 16], "two.bin", &data(32_769));
        assert_eq!(m.chunk_count(), 2);
        assert_eq!(m.chunks[1].len, 1);
        // Last chunk short.
        let m = make_manifest([1u8; 16], "four.bin", &data(100_000));
        assert_eq!(m.chunk_count(), 4);
        assert_eq!(m.chunks[3].len, 100_000 - 3 * 32_768);
    }

    #[test]
    fn manifest_rejects_bad_file_names() {
        for bad in [
            "",
            "../evil.bin",
            "/abs/path",
            "a/b",
            "a\\b",
            "..",
            ".",
            "C:\\x",
        ] {
            assert!(
                {
                    let (sha, chunks) = chunk_data(&data(10));
                    Manifest::new([1u8; 16], bad, 10, sha, chunks).is_err()
                },
                "must reject file name {bad:?}"
            );
        }
        let _accepted = make_manifest([1u8; 16], "ok-name_1.bin", &data(10));
    }

    #[test]
    fn manifest_encode_decode_round_trip_and_tamper() {
        let m = make_manifest([9u8; 16], "round.bin", &data(70_000));
        let bytes = m.encode();
        let back = Manifest::decode(&bytes).unwrap();
        assert_eq!(m, back);
        // Tamper: flip a chunk hash byte -> decode still parses but the
        // manifest no longer matches the file; the receiver rejects the
        // chunk whose hash mismatches (covered in integration tests).
        // Tamper the chunk_size field -> decode must reject.
        let mut bad = bytes.clone();
        let size_off = 4 + 1 + 16 + 2 + "round.bin".len() + 8 + 32;
        bad[size_off..size_off + 4].copy_from_slice(&16u32.to_be_bytes());
        assert!(Manifest::decode(&bad).is_err());
        // Trailing byte -> reject.
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Manifest::decode(&trailing).is_err());
    }

    // --- Sprint 06 P0-4: batched ChunkAck ---------------------------

    #[test]
    fn chunk_ack_batch_window_size_is_64() {
        assert_eq!(CHUNK_ACK_BATCH_SIZE, 64);
        // A full batch encodes to 258 bytes (count + 64 indices).
        let full = ChunkAckBatch::new((0..64).collect()).unwrap();
        assert_eq!(full.len(), 64);
        assert_eq!(full.encode().len(), 2 + 64 * 4);
        assert_eq!(ChunkAckBatch::decode(&full.encode()).unwrap(), full);
        assert!(full.contains(0));
        assert!(full.contains(63));
        assert!(!full.contains(64));
        // Empty, over-window, unsorted and duplicate batches are
        // rejected both at construction and on the wire.
        assert!(ChunkAckBatch::new(vec![]).is_err());
        assert!(ChunkAckBatch::new((0..65).collect()).is_err());
        assert!(ChunkAckBatch::new(vec![1, 0]).is_err());
        assert!(ChunkAckBatch::new(vec![0, 0]).is_err());
        let mut over = vec![0u8; 2 + 65 * 4];
        over[0..2].copy_from_slice(&65u16.to_be_bytes());
        assert!(ChunkAckBatch::decode(&over).is_err());
        assert!(ChunkAckBatch::decode(&[0, 1, 0]).is_err());
        assert!(ChunkAckBatch::decode(&[]).is_err());
    }

    #[test]
    fn chunk_ack_accumulator_emits_full_batch_at_64_and_flushes_remainder() {
        let mut acc = ChunkAckAccumulator::new();
        assert!(acc.is_empty());
        // First 63 pushes: no batch yet.
        for index in 0..63 {
            assert_eq!(acc.push(index), None, "index {index} must not emit");
        }
        assert_eq!(acc.pending_count(), 63);
        // The 64th push emits the full batch 0..64.
        let batch = acc.push(63).expect("64th push emits a batch");
        assert_eq!(batch.indices(), &(0..64).collect::<Vec<u32>>());
        assert!(acc.is_empty());
        // Duplicate pushes are ignored, not double-counted.
        assert_eq!(acc.push(100), None);
        assert_eq!(acc.push(100), None);
        assert_eq!(acc.pending_count(), 1);
        // Flush returns the remainder as one partial batch.
        let rest = acc.flush().expect("flush returns the remainder");
        assert_eq!(rest.indices(), &[100]);
        assert!(acc.is_empty());
        assert_eq!(acc.flush(), None, "flush of an empty accumulator");
        // 129 indices: two full batches + a flush of one.
        let mut acc = ChunkAckAccumulator::new();
        let mut emitted = Vec::new();
        for index in 0..129 {
            if let Some(batch) = acc.push(index) {
                emitted.push(batch);
            }
        }
        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[0].indices(), &(0..64).collect::<Vec<u32>>());
        assert_eq!(emitted[1].indices(), &(64..128).collect::<Vec<u32>>());
        let rest = acc.flush().unwrap();
        assert_eq!(rest.indices(), &[128]);
    }

    #[test]
    fn chunk_ack_batch_applies_to_sender_idempotently() {
        let bytes = data(100_000);
        let manifest = make_manifest([7u8; 16], "ack.bin", &bytes);
        let mut sender = ResumeSender::new(manifest, bytes, 1).unwrap();
        // QFCORE-ADR-035 D05-R2: only chunks this sender generation
        // actually handed out may be confirmed by an ordinary batch.
        // Send chunks 0 and 2 first, then apply the batch.
        assert!(sender.chunk_at(0).is_some());
        assert!(sender.chunk_at(2).is_some());
        // A batch covering chunks 0 and 2 leaves 1 and 3 unconfirmed.
        let batch = ChunkAckBatch::new(vec![0, 2]).unwrap();
        sender.apply_ack_batch(&batch).unwrap();
        assert_eq!(sender.confirmed_bitmap(), &[true, false, true, false]);
        assert_eq!(sender.confirmed_count(), 2);
        // next_chunk skips confirmed chunks; re-applying the same
        // batch changes nothing.
        assert_eq!(sender.next_chunk().unwrap().0, 1);
        sender.apply_ack_batch(&batch).unwrap();
        assert_eq!(sender.confirmed_bitmap(), &[true, false, true, false]);
        assert_eq!(sender.sent_confirmed_total(), 0);
    }

    #[test]
    fn receiver_emits_batched_acks_across_70_chunks() {
        // 70 chunks: one full batch of 64 + a flush of 6.
        let bytes = data(70 * CHUNK_SIZE as usize);
        let manifest = make_manifest([8u8; 16], "seventy.bin", &bytes);
        assert_eq!(manifest.chunk_count(), 70);
        let mut receiver = ResumeReceiver::new(1);
        receiver.accept_manifest(manifest.clone(), 1).unwrap();
        let mut sender = ResumeSender::new(manifest, bytes.clone(), 1).unwrap();
        let mut batches = Vec::new();
        // The sender walks its own in-order cursor (`chunk_at`):
        // with batched acks its confirmed bitmap lags the receiver
        // by up to 63 chunks, so `next_chunk` would re-offer the
        // same chunk until a batch lands.
        for index in 0..70u32 {
            let piece = sender.chunk_at(index).expect("chunk not yet confirmed");
            receiver.accept_chunk(1, index, &piece).unwrap();
            // The sender only learns a chunk is confirmed when a
            // batch arrives — nothing is known mid-batch.
            while let Some(batch) = receiver.take_ack_batch() {
                sender.apply_ack_batch(&batch).unwrap();
                batches.push(batch);
            }
        }
        assert_eq!(batches.len(), 1, "one full batch of 64 mid-transfer");
        assert_eq!(batches[0].len(), 64);
        assert_eq!(sender.confirmed_count(), 64);
        // End of transfer: flush the remaining 6.
        let rest = receiver.flush_ack_batch().expect("flush returns 6");
        assert_eq!(rest.len(), 6);
        assert_eq!(rest.indices(), &(64..70).collect::<Vec<u32>>());
        sender.apply_ack_batch(&rest).unwrap();
        assert_eq!(sender.confirmed_count(), 70);
        assert!(sender.is_complete());
        assert_eq!(receiver.state(), ReceiverState::Complete);
        assert_eq!(receiver.assemble().unwrap(), bytes);
        assert_eq!(receiver.flush_ack_batch(), None);
    }

    // --- QFCORE-ADR-035 D05-R1: partial-batch progress ----------

    #[test]
    fn d05_r1_single_chunk_flushes_remainder_on_complete() {
        // 1 chunk: no batch is emitted mid-transfer; the end-of-
        // transfer flush returns the single confirmation.
        let bytes = data(CHUNK_SIZE as usize);
        let manifest = make_manifest([11u8; 16], "one.bin", &bytes);
        let mut receiver = ResumeReceiver::new(1);
        receiver.accept_manifest(manifest.clone(), 1).unwrap();
        let mut sender = ResumeSender::new(manifest, bytes.clone(), 1).unwrap();
        let piece = sender.chunk_at(0).expect("chunk 0");
        receiver.accept_chunk(1, 0, &piece).unwrap();
        assert_eq!(receiver.take_ack_batch(), None);
        let rest = receiver.flush_ack_batch().expect("flush returns 1");
        assert_eq!(rest.indices(), &[0]);
        sender.apply_ack_batch(&rest).unwrap();
        assert!(sender.is_complete());
        assert_eq!(receiver.state(), ReceiverState::Complete);
    }

    #[test]
    fn d05_r1_63_chunks_emit_no_batch_until_flush() {
        // 63 chunks: the accumulator never fills, so nothing is
        // emitted until the caller flushes the remainder.
        let bytes = data(63 * CHUNK_SIZE as usize);
        let manifest = make_manifest([12u8; 16], "sixtythree.bin", &bytes);
        let mut receiver = ResumeReceiver::new(1);
        receiver.accept_manifest(manifest.clone(), 1).unwrap();
        let mut sender = ResumeSender::new(manifest, bytes.clone(), 1).unwrap();
        for index in 0..63u32 {
            let piece = sender.chunk_at(index).expect("chunk");
            receiver.accept_chunk(1, index, &piece).unwrap();
            assert_eq!(receiver.take_ack_batch(), None);
        }
        assert_eq!(receiver.state(), ReceiverState::Complete);
        let rest = receiver.flush_ack_batch().expect("flush returns 63");
        assert_eq!(rest.len(), 63);
        sender.apply_ack_batch(&rest).unwrap();
        assert!(sender.is_complete());
    }

    #[test]
    fn d05_r1_65_chunks_full_batch_plus_one() {
        // 65 chunks: one full batch of 64 at the 64th confirm, plus
        // a flush of the final index.
        let bytes = data(65 * CHUNK_SIZE as usize);
        let manifest = make_manifest([13u8; 16], "sixtyfive.bin", &bytes);
        let mut receiver = ResumeReceiver::new(1);
        receiver.accept_manifest(manifest.clone(), 1).unwrap();
        let mut sender = ResumeSender::new(manifest, bytes.clone(), 1).unwrap();
        let mut batches = 0;
        for index in 0..65u32 {
            let piece = sender.chunk_at(index).expect("chunk");
            receiver.accept_chunk(1, index, &piece).unwrap();
            while let Some(batch) = receiver.take_ack_batch() {
                assert_eq!(batch.len(), 64);
                sender.apply_ack_batch(&batch).unwrap();
                batches += 1;
            }
        }
        assert_eq!(batches, 1);
        let rest = receiver.flush_ack_batch().expect("flush returns 1");
        assert_eq!(rest.indices(), &[64]);
        sender.apply_ack_batch(&rest).unwrap();
        assert!(sender.is_complete());
        assert_eq!(receiver.assemble().unwrap(), bytes);
    }

    #[test]
    fn d05_r1_window_32_deadlock_resolved_by_ack_request() {
        // ADR-035 §四.2 deadlock: sender window 32 < 64. The
        // sender sends 32 chunks and has nothing more in flight;
        // the receiver confirmed 32 but the accumulator holds a
        // partial batch. WITHOUT an ack request no batch is ever
        // emitted (the deadlock); WITH the request the receiver
        // must flush the remainder immediately.
        let bytes = data(70 * CHUNK_SIZE as usize);
        let manifest = make_manifest([14u8; 16], "window32.bin", &bytes);
        let mut receiver = ResumeReceiver::new(1);
        receiver.accept_manifest(manifest.clone(), 1).unwrap();
        let mut sender = ResumeSender::new(manifest, bytes.clone(), 1).unwrap();
        // First window: send 32, receiver confirms 32.
        for index in 0..32u32 {
            let piece = sender.chunk_at(index).expect("chunk");
            receiver.accept_chunk(1, index, &piece).unwrap();
        }
        // Deadlock, demonstrated: no batch without a request.
        assert_eq!(receiver.take_ack_batch(), None);
        assert_eq!(sender.confirmed_count(), 0);
        // Sender's window is exhausted: it must request, and the
        // receiver must flush the 32 pending confirmations.
        let rest = receiver
            .flush_ack_on_request(sender.ack_request())
            .expect("request accepted")
            .expect("request flushes 32");
        assert_eq!(rest.len(), 32);
        sender.apply_ack_batch(&rest).unwrap();
        assert_eq!(sender.confirmed_count(), 32);
        // Second window: same again for chunks 32..64.
        for index in 32..64u32 {
            let piece = sender.chunk_at(index).expect("chunk");
            receiver.accept_chunk(1, index, &piece).unwrap();
        }
        assert_eq!(receiver.take_ack_batch(), None);
        let rest = receiver
            .flush_ack_on_request(sender.ack_request())
            .expect("request accepted")
            .expect("request flushes 32");
        assert_eq!(rest.len(), 32);
        sender.apply_ack_batch(&rest).unwrap();
        assert_eq!(sender.confirmed_count(), 64);
        // Tail: 6 chunks, end-of-transfer flush.
        for index in 64..70u32 {
            let piece = sender.chunk_at(index).expect("chunk");
            receiver.accept_chunk(1, index, &piece).unwrap();
        }
        let rest = receiver.flush_ack_batch().expect("flush returns 6");
        assert_eq!(rest.len(), 6);
        sender.apply_ack_batch(&rest).unwrap();
        assert!(sender.is_complete());
        assert_eq!(receiver.assemble().unwrap(), bytes);
    }

    #[test]
    fn d05_r1_ack_request_rejected_on_wrong_generation_and_closed() {
        let bytes = data(2 * CHUNK_SIZE as usize);
        let manifest = make_manifest([15u8; 16], "req.bin", &bytes);
        let mut receiver = ResumeReceiver::new(1);
        receiver.accept_manifest(manifest.clone(), 1).unwrap();
        let mut sender = ResumeSender::new(manifest, bytes.clone(), 1).unwrap();
        let piece = sender.chunk_at(0).expect("chunk 0");
        receiver.accept_chunk(1, 0, &piece).unwrap();
        // Future generation (2 > current 1): rejected, nothing
        // flushed. (This is NOT a stale-generation request — the
        // true stale case is covered by
        // `d05_r1_f1_stale_generation_request_rejected_without_flush`.)
        let future = AckRequest { generation: 2 };
        assert_eq!(
            receiver.flush_ack_on_request(future),
            Err(ResumeError::WrongGeneration)
        );
        let rest = receiver.flush_ack_batch().expect("still pending");
        assert_eq!(rest.indices(), &[0]);
        // Closed receiver: rejected.
        receiver.close();
        assert_eq!(
            receiver.flush_ack_on_request(sender.ack_request()),
            Err(ResumeError::SessionClosed)
        );
    }

    #[test]
    fn d05_r1_f1_backlogged_65_chunks_drain_both_batches_on_one_request() {
        // QFCORE-ADR-036 D05-R1-F1: 65 chunks confirmed with the
        // caller NEVER taking the full batch early, so the full
        // batch (0..64) is still queued in `ack_ready` while index
        // 64 is still pending in `ack_pending`. One valid ack
        // request must make BOTH batches drainable — the queued
        // full batch first, then the remainder — with no second
        // request.
        let bytes = data(65 * CHUNK_SIZE as usize);
        let manifest = make_manifest([21u8; 16], "backlog65.bin", &bytes);
        let mut receiver = ResumeReceiver::new(1);
        receiver.accept_manifest(manifest.clone(), 1).unwrap();
        let mut sender = ResumeSender::new(manifest, bytes.clone(), 1).unwrap();
        for index in 0..65u32 {
            let piece = sender.chunk_at(index).expect("chunk");
            receiver.accept_chunk(1, index, &piece).unwrap();
            // Deliberately do NOT call take_ack_batch(): the full
            // batch must stay queued while the remainder accrues.
        }
        // One valid request: first return is the queued full batch.
        let first = receiver
            .flush_ack_on_request(sender.ack_request())
            .expect("request accepted")
            .expect("first batch");
        assert_eq!(first.len(), 64);
        assert_eq!(first.indices(), &(0..64).collect::<Vec<u32>>());
        sender.apply_ack_batch(&first).unwrap();
        // No second request: the remainder must already be queued.
        let rest = receiver.take_ack_batch().expect("remainder queued");
        assert_eq!(rest.indices(), &[64]);
        sender.apply_ack_batch(&rest).unwrap();
        assert_eq!(receiver.take_ack_batch(), None);
        assert!(sender.is_complete());
        assert_eq!(receiver.assemble().unwrap(), bytes);
    }

    #[test]
    fn d05_r1_f1_stale_generation_request_rejected_without_flush() {
        // QFCORE-ADR-036 D05-R1-F1 (test precision): a request
        // carrying the OLD generation after the receiver has
        // re-authed to generation 2 must be rejected and must not
        // flush the pending remainder. (The earlier test only
        // covered a FUTURE generation request, generation 2
        // against a generation-1 receiver.)
        let bytes = data(2 * CHUNK_SIZE as usize);
        let manifest = make_manifest([22u8; 16], "stale-req.bin", &bytes);
        let mut receiver = ResumeReceiver::new(1);
        receiver.accept_manifest(manifest.clone(), 1).unwrap();
        let mut sender = ResumeSender::new(manifest, bytes.clone(), 1).unwrap();
        let piece = sender.chunk_at(0).expect("chunk 0");
        receiver.accept_chunk(1, 0, &piece).unwrap();
        receiver.reauth(2).unwrap();
        // Old-generation request: rejected, remainder stays pending.
        let stale = AckRequest { generation: 1 };
        assert_eq!(
            receiver.flush_ack_on_request(stale),
            Err(ResumeError::WrongGeneration)
        );
        // The remainder is still there: a current-generation
        // request flushes exactly it.
        let current = AckRequest { generation: 2 };
        let flushed = receiver
            .flush_ack_on_request(current)
            .expect("current generation accepted")
            .expect("remainder flushed");
        assert_eq!(flushed.indices(), &[0]);
        assert_eq!(receiver.flush_ack_batch(), None);
    }

    // --- QFCORE-ADR-035 D05-R2: illegal acks must not advance ----

    #[test]
    fn d05_r2_batch_for_unsent_chunks_rejected_atomically() {
        // The exact case ADR-035 §四.3 cites: a fresh sender that
        // sent nothing must NOT confirm chunks 0 and 2 from a
        // batch. The whole batch is rejected; the bitmap is
        // untouched.
        let bytes = data(100_000);
        let manifest = make_manifest([16u8; 16], "unsent.bin", &bytes);
        let mut sender = ResumeSender::new(manifest, bytes, 1).unwrap();
        let batch = ChunkAckBatch::new(vec![0, 2]).unwrap();
        assert_eq!(
            sender.apply_ack_batch(&batch),
            Err(ResumeError::UnsentChunkAck)
        );
        assert_eq!(sender.confirmed_bitmap(), &[false, false, false, false]);
        assert_eq!(sender.confirmed_count(), 0);
    }

    #[test]
    fn d05_r2_batch_with_out_of_range_index_rejected() {
        let bytes = data(100_000);
        let manifest = make_manifest([17u8; 16], "range.bin", &bytes);
        let mut sender = ResumeSender::new(manifest, bytes, 1).unwrap();
        assert!(sender.chunk_at(0).is_some());
        // Index 99 is beyond chunk_count (4): the whole batch is
        // rejected and even the legal index 0 stays unconfirmed.
        let batch = ChunkAckBatch::new(vec![0, 99]).unwrap();
        assert_eq!(
            sender.apply_ack_batch(&batch),
            Err(ResumeError::ChunkIndexOutOfRange)
        );
        assert_eq!(sender.confirmed_bitmap(), &[false, false, false, false]);
    }

    #[test]
    fn d05_r2_mixed_legal_illegal_batch_rejected_without_partial_apply() {
        // Only chunk 0 was sent; the batch also claims chunk 1.
        // No partial application: chunk 0 must NOT become confirmed.
        let bytes = data(100_000);
        let manifest = make_manifest([18u8; 16], "mixed.bin", &bytes);
        let mut sender = ResumeSender::new(manifest, bytes, 1).unwrap();
        assert!(sender.chunk_at(0).is_some());
        let batch = ChunkAckBatch::new(vec![0, 1]).unwrap();
        assert_eq!(
            sender.apply_ack_batch(&batch),
            Err(ResumeError::UnsentChunkAck)
        );
        assert_eq!(sender.confirmed_bitmap(), &[false, false, false, false]);
        assert_eq!(sender.sent_count(), 1);
    }

    #[test]
    fn d05_r2_duplicate_batch_for_sent_chunks_is_idempotent() {
        let bytes = data(100_000);
        let manifest = make_manifest([19u8; 16], "dup.bin", &bytes);
        let mut sender = ResumeSender::new(manifest, bytes, 1).unwrap();
        assert!(sender.chunk_at(0).is_some());
        assert!(sender.chunk_at(1).is_some());
        let batch = ChunkAckBatch::new(vec![0, 1]).unwrap();
        sender.apply_ack_batch(&batch).unwrap();
        assert_eq!(sender.confirmed_bitmap(), &[true, true, false, false]);
        sender.apply_ack_batch(&batch).unwrap();
        assert_eq!(sender.confirmed_bitmap(), &[true, true, false, false]);
        assert_eq!(sender.confirmed_count(), 2);
    }

    #[test]
    fn d05_r2_restored_confirmed_bitmap_is_trusted_path() {
        // A bitmap restored through the legal ResumeResponse path
        // is trusted: a batch may re-confirm those indices, but it
        // may NOT confirm chunks this generation never sent.
        let bytes = data(100_000);
        let manifest = make_manifest([20u8; 16], "restored.bin", &bytes);
        let confirmed = [true, false, true, false];
        let mut sender = ResumeSender::resume(manifest, bytes, &confirmed, 2).unwrap();
        // Re-confirming a restore-confirmed index is a harmless
        // no-op success.
        let batch = ChunkAckBatch::new(vec![0]).unwrap();
        sender.apply_ack_batch(&batch).unwrap();
        assert_eq!(sender.confirmed_bitmap(), &confirmed);
        // Claiming chunk 1 (never sent in this generation, not
        // restore-confirmed) is rejected; the restored bitmap is
        // not overwritten.
        let batch = ChunkAckBatch::new(vec![1]).unwrap();
        assert_eq!(
            sender.apply_ack_batch(&batch),
            Err(ResumeError::UnsentChunkAck)
        );
        assert_eq!(sender.confirmed_bitmap(), &confirmed);
    }

    #[test]
    fn d05_r2_f1_reauth_clears_sent_but_keeps_confirmed() {
        // QFCORE-ADR-036 D05-R2-F1: the exact counter-example
        // from the ruling. Chunk 1 is sent in generation 1 but
        // never acked; chunk 0 is sent AND acked. After reauth(2)
        // the old generation's send record must be gone — an
        // ordinary ack for chunk 1 in the new generation must be
        // rejected until chunk 1 is re-sent — while the confirmed
        // bit for chunk 0 survives.
        let bytes = data(100_000);
        let manifest = make_manifest([23u8; 16], "reauth.bin", &bytes);
        let mut sender = ResumeSender::new(manifest, bytes, 1).unwrap();
        assert!(sender.chunk_at(0).is_some());
        assert!(sender.chunk_at(1).is_some());
        let batch = ChunkAckBatch::new(vec![0]).unwrap();
        sender.apply_ack_batch(&batch).unwrap();
        assert_eq!(sender.confirmed_bitmap(), &[true, false, false, false]);
        assert_eq!(sender.sent_count(), 2);
        // A failed reauth changes nothing (no generation bump,
        // no send-record clear).
        assert_eq!(sender.reauth(3), Err(ResumeError::WrongGeneration));
        assert_eq!(sender.sent_count(), 2);
        assert_eq!(sender.generation(), 1);
        // Successful reauth: sent cleared, confirmed kept.
        sender.reauth(2).unwrap();
        assert_eq!(sender.generation(), 2);
        assert_eq!(sender.sent_count(), 0);
        assert_eq!(sender.confirmed_bitmap(), &[true, false, false, false]);
        // Chunk 1 was sent in generation 1 but is unconfirmed:
        // an ordinary ack in generation 2 must NOT confirm it
        // before it is re-sent.
        let batch = ChunkAckBatch::new(vec![1]).unwrap();
        assert_eq!(
            sender.apply_ack_batch(&batch),
            Err(ResumeError::UnsentChunkAck)
        );
        assert_eq!(sender.confirmed_bitmap(), &[true, false, false, false]);
        // Re-confirming the already-confirmed chunk 0 stays a
        // harmless no-op success (trusted restore path).
        let batch = ChunkAckBatch::new(vec![0]).unwrap();
        sender.apply_ack_batch(&batch).unwrap();
        assert_eq!(sender.confirmed_bitmap(), &[true, false, false, false]);
        // Once chunk 1 is re-sent in generation 2 it may be acked.
        assert!(sender.chunk_at(1).is_some());
        let batch = ChunkAckBatch::new(vec![1]).unwrap();
        sender.apply_ack_batch(&batch).unwrap();
        assert_eq!(sender.confirmed_bitmap(), &[true, true, false, false]);
    }
}

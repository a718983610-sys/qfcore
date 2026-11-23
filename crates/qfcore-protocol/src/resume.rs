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
//! This module performs no real file I/O and no network I/O: the
//! transport is injected by the caller (FaultChannel in tests, real
//! loopback TCP in the integration test). The `sha2` dependency is the
//! one already used for the device-key fingerprint.

use sha2::{Digest, Sha256};

use crate::file_transfer::Manifest;

/// Fixed chunk payload size: 32 KiB (32768 bytes).
pub const CHUNK_SIZE: u32 = 32_768;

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
            ResumeError::AlreadyComplete => "SEQUENCE_VIOLATION",
            ResumeError::FileHashMismatch => "MALFORMED_FRAME",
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
#[derive(Debug)]
pub struct ResumeSender {
    generation: u64,
    manifest: Manifest,
    data: Vec<u8>,
    confirmed: Vec<bool>,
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
    pub fn mark_confirmed(&mut self, index: u32) {
        if let Some(slot) = self.confirmed.get_mut(index as usize) {
            *slot = true;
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
        self.sent_total += 1;
        if self.confirmed[index as usize] {
            self.sent_confirmed_total += 1;
        } else {
            self.sent_unconfirmed_total += 1;
        }
        Some((index, piece))
    }

    /// Re-bind to the new generation after a successful re-handshake
    /// (generation + 1 only). Confirmed bitmap survives; nothing is
    /// re-sent automatically — the caller drives `next_chunk`.
    pub fn reauth(&mut self, new_generation: u64) -> Result<(), ResumeError> {
        if new_generation != self.generation + 1 {
            return Err(ResumeError::WrongGeneration);
        }
        self.generation = new_generation;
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
}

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
//!   (`SEQUENCE_VIOLATION` — a stale-generation frame is not a
//!   permanent recovery denial; `RECOVERY_DENIED` is reserved for
//!   identity/authorization refusal, spider audit B-08).
//!   Unconfirmed chunks do NOT revive on their own
//!   — they are re-sent only as part of an explicit resume in the new
//!   generation.
//! * Chunk acceptance is strictly in-order over the unconfirmed set:
//!   a duplicate of a confirmed chunk and a chunk that skips the next
//!   missing index are both rejected (`SEQUENCE_VIOLATION`) and leave
//!   the receiver state, bitmap and buffer unchanged. A chunk whose
//!   payload hash does not match the manifest is rejected
//!   (`MALFORMED_FRAME`) and likewise changes nothing.
//! * Abnormal close releases input state (TH-10 semantics, via the
//!   [`Session`] model): on transport loss the logical keys are
//!   released and unconfirmed inputs are dropped, never replayed. A
//!   session that reaches `Closed` is terminal: the receiver moves to
//!   `Closed` too and rejects every later frame (`SESSION_EXPIRED`);
//!   it never revives — only a fresh session / fresh transfer may start.
//!
//! Interface assumption (reconciled 2026-12-11, P0-2 convergence):
//! P0-2 owns the chunker / hasher: [`super::file_transfer`] provides
//! `Manifest::build(transfer_id, file_name, data)` and this module
//! uses that manifest type directly (`FileManifest` is an alias).
//! If a caller streams chunks one at a time instead, `ResumeSender::new`
//! takes a pre-built manifest plus the bytes; the resume state
//! machine, bitmap and rejection rules here do not depend on how the
//! bytes arrive.
//!
//! This module performs no real file I/O and no network I/O: the
//! transport is injected by the caller (FaultChannel in tests, real
//! loopback TCP in the integration test). The `sha2` dependency is the
//! one already used for the device-key fingerprint.

use sha2::{Digest, Sha256};

/// Single source of truth for the transfer manifest lives in
/// [`super::file_transfer`]: one wire format, magic `QFTM`
/// (convergence 2026-12-11; the `QFCM` magic is retired).
/// This module keeps only the session layer: generation,
/// sender/receiver, frame codec, [`ResumeError`].
pub use super::file_transfer::{
    FileTransferError, Manifest as FileManifest, CHUNK_SIZE_U32 as CHUNK_SIZE,
};

/// Maximum file length accepted in one transfer (1 GiB). Bounds the
/// receiver's in-memory reassembly buffer: the length prefix is
/// checked before any allocation, reusing the TH-12 framing rule.
/// (The manifest itself allows up to the `MAX_CHUNKS` bound; the
/// 1 GiB cap is enforced here, where bytes are held in memory.)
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
    /// A chunk payload does not hash to the manifest entry.
    ChunkHashMismatch,
    /// A chunk payload length does not match the manifest entry.
    ChunkLengthMismatch,
    /// The manifest itself is structurally invalid (bad chunk size,
    /// chunk list inconsistent with `file_len`, bad file name, bad
    /// transfer id, oversize file, bad wire encoding).
    ManifestInvalid,
    /// A chunk arrived after the transfer already completed.
    AlreadyComplete,
    /// The assembled file hash does not match the manifest.
    FileHashMismatch,
}

impl ResumeError {
    /// PROTOCOL-v1 §8 wire error code for this rejection.
    pub const fn code(self) -> &'static str {
        match self {
            // B-08: wrong generation = stale frame from a dead
            // generation, not a permanent identity/authorization
            // refusal. RECOVERY_DENIED here told callers the
            // session could never recover when only the frame was
            // stale.
            ResumeError::WrongGeneration => "SEQUENCE_VIOLATION",
            ResumeError::SessionClosed => "SESSION_EXPIRED",
            ResumeError::NotReady => "INPUT_NOT_READY",
            ResumeError::DuplicateChunk | ResumeError::SkippedChunk => "SEQUENCE_VIOLATION",
            ResumeError::ChunkHashMismatch
            | ResumeError::ChunkLengthMismatch
            | ResumeError::ManifestInvalid => "MALFORMED_FRAME",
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
    manifest: Option<FileManifest>,
    confirmed: Vec<bool>,
    /// Incremental whole-file hash over the contiguous confirmed
    /// prefix (P1-04): verification never re-hashes (or clones) the
    /// whole buffer. Bytes enter exactly once when the prefix
    /// reaches them, including pre-confirmed resume chunks.
    hasher: Sha256,
    hashed_prefix: usize,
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
            hasher: Sha256::new(),
            hashed_prefix: 0,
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

    pub fn manifest(&self) -> Option<&FileManifest> {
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
        manifest: FileManifest,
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
                }
            }
            self.rejected_total += 1;
            return Err(ResumeError::NotReady);
        }
        manifest
            .validate()
            .map_err(|_| ResumeError::ManifestInvalid)?;
        if manifest.file_len > MAX_FILE_LEN {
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
    /// only `next_missing()` is accepted. Duplicates of confirmed
    /// chunks, gaps, wrong-generation frames, wrong lengths and hash
    /// mismatches are rejected and change nothing.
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
            self.rejected_total += 1;
            return Err(ResumeError::SkippedChunk);
        }
        if self.confirmed[idx] {
            self.rejected_total += 1;
            return Err(ResumeError::DuplicateChunk);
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
        // Advance the incremental whole-file hash over the newly
        // contiguous prefix (resume pre-confirmed chunks included,
        // each hashed exactly once).
        while self.hashed_prefix < self.confirmed.len() && self.confirmed[self.hashed_prefix] {
            let chunk = manifest.chunks[self.hashed_prefix];
            let from = self.hashed_prefix * CHUNK_SIZE as usize;
            self.hasher
                .update(&self.received[from..from + chunk.len as usize]);
            self.hashed_prefix += 1;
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
        let digest: [u8; 32] = self.hasher.clone().finalize().into();
        if digest != manifest.file_sha256 {
            return None;
        }
        Some(self.received.clone())
    }

    /// Verify the whole-file hash without returning (or cloning)
    /// the bytes: compares the incremental prefix digest (P1-04).
    pub fn verify_file_hash(&self) -> Result<(), ResumeError> {
        if self.state != ReceiverState::Complete {
            return Err(ResumeError::NotReady);
        }
        let manifest = self.manifest.as_ref().ok_or(ResumeError::NotReady)?;
        let digest: [u8; 32] = self.hasher.clone().finalize().into();
        if digest != manifest.file_sha256 {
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
        // Idempotent (B-09/B-15): a duplicate reauth for the
        // generation already in effect (lost ack, retried recovery)
        // is a no-op success, not a denial.
        if new_generation == self.generation {
            return Ok(());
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
    manifest: FileManifest,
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
    pub fn new(
        manifest: FileManifest,
        data: Vec<u8>,
        generation: u64,
    ) -> Result<Self, ResumeError> {
        manifest
            .validate()
            .map_err(|_| ResumeError::ManifestInvalid)?;
        if manifest.file_len > MAX_FILE_LEN {
            return Err(ResumeError::ManifestInvalid);
        }
        if data.len() as u64 != manifest.file_len {
            return Err(ResumeError::ManifestInvalid);
        }
        // Single pass: per-chunk hashes and the whole-file hash are
        // verified together (P1-04), never two full scans.
        let mut whole = Sha256::new();
        for chunk in &manifest.chunks {
            let start = chunk.index as usize * CHUNK_SIZE as usize;
            let piece = &data[start..start + chunk.len as usize];
            let piece_digest: [u8; 32] = Sha256::digest(piece).into();
            if piece_digest != chunk.sha256 {
                return Err(ResumeError::ManifestInvalid);
            }
            whole.update(piece);
        }
        let digest: [u8; 32] = whole.finalize().into();
        if digest != manifest.file_sha256 {
            return Err(ResumeError::ManifestInvalid);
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
        manifest: FileManifest,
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

    pub fn manifest(&self) -> &FileManifest {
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

    /// Payload of one unconfirmed chunk by index, for pipelined
    /// senders that keep a window of chunks in flight (P1-04).
    /// Confirmed or out-of-range indices return `None` — a
    /// confirmed chunk is never handed out again. Records the send
    /// in the same counters as [`Self::next_chunk`].
    pub fn chunk_payload(&mut self, index: u32) -> Option<Vec<u8>> {
        if self.confirmed.get(index as usize).copied().unwrap_or(true) {
            return None;
        }
        let chunk = self.manifest.chunks[index as usize];
        let start = index as usize * CHUNK_SIZE as usize;
        let piece = self.data[start..start + chunk.len as usize].to_vec();
        self.sent_total += 1;
        self.sent_unconfirmed_total += 1;
        Some(piece)
    }

    /// Re-bind to the new generation after a successful re-handshake
    /// (generation + 1 only). Confirmed bitmap survives; nothing is
    /// re-sent automatically — the caller drives `next_chunk`.
    pub fn reauth(&mut self, new_generation: u64) -> Result<(), ResumeError> {
        // Idempotent duplicate reauth (B-09/B-15), as receiver.
        if new_generation == self.generation {
            return Ok(());
        }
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

    fn data(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8)
            .collect()
    }

    #[test]
    fn manifest_chunk_boundaries() {
        // Empty file: zero chunks, complete on manifest.
        let m = FileManifest::build([1u8; 16], "empty.bin", &[]).unwrap();
        assert_eq!(m.chunk_count(), 0);
        assert_eq!(m.file_len, 0);
        // Exactly one chunk.
        let m = FileManifest::build([1u8; 16], "one.bin", &data(32_768)).unwrap();
        assert_eq!(m.chunk_count(), 1);
        assert_eq!(m.chunks[0].len, 32_768);
        // Cross-boundary: 32769 bytes -> 32768 + 1.
        let m = FileManifest::build([1u8; 16], "two.bin", &data(32_769)).unwrap();
        assert_eq!(m.chunk_count(), 2);
        assert_eq!(m.chunks[1].len, 1);
        // Last chunk short.
        let m = FileManifest::build([1u8; 16], "four.bin", &data(100_000)).unwrap();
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
                FileManifest::build([1u8; 16], bad, &data(10)).is_err(),
                "must reject file name {bad:?}"
            );
        }
        assert!(FileManifest::build([1u8; 16], "ok-name_1.bin", &data(10)).is_ok());
    }

    #[test]
    fn manifest_encode_decode_round_trip_and_tamper() {
        let m = FileManifest::build([9u8; 16], "round.bin", &data(70_000)).unwrap();
        let bytes = m.encode();
        let back = FileManifest::decode(&bytes).unwrap();
        assert_eq!(m, back);
        // Tamper: flip a chunk hash byte -> decode still parses but the
        // manifest no longer matches the file; the receiver rejects the
        // chunk whose hash mismatches (covered in integration tests).
        // Tamper the chunk_size field -> decode must reject.
        let mut bad = bytes.clone();
        let size_off = 4 + 1 + 16 + 2 + "round.bin".len() + 8 + 32;
        bad[size_off..size_off + 4].copy_from_slice(&16u32.to_be_bytes());
        assert!(matches!(
            FileManifest::decode(&bad),
            Err(FileTransferError::InvalidManifest(_))
        ));
        // Trailing byte -> reject.
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(matches!(
            FileManifest::decode(&trailing),
            Err(FileTransferError::InvalidManifest(_))
        ));
    }
}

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
//!   (`RECOVERY_DENIED`). Unconfirmed chunks do NOT revive on their own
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
//! Interface assumption (for the coordinator to reconcile with P0-2):
//! P0-2 owns the chunker / hasher that produces chunks from files on
//! disk. This module assumes that interface is exactly
//! `FileManifest::build(transfer_id, file_name, data)` — i.e. the
//! chunker hands this module the whole file bytes plus the validated
//! file name, and this module derives the manifest and the per-chunk
//! hashes. If P0-2 instead streams chunks one at a time, the merge
//! must adapt `ResumeSender::new` to accept a pre-built manifest plus
//! a chunk reader; the resume state machine, bitmap and rejection
//! rules in this module do not depend on how the bytes arrive.
//!
//! This module performs no real file I/O and no network I/O: the
//! transport is injected by the caller (FaultChannel in tests, real
//! loopback TCP in the integration test). The `sha2` dependency is the
//! one already used for the device-key fingerprint.

use sha2::{Digest, Sha256};

/// Fixed chunk payload size: 32 KiB (32768 bytes).
pub const CHUNK_SIZE: u32 = 32_768;

/// Maximum file name length in bytes (validated, no path).
pub const MAX_FILE_NAME_LEN: usize = 255;

/// Maximum file length accepted in one transfer (1 GiB). Bounds the
/// receiver's reassembly buffer: the length prefix is checked before
/// any allocation, reusing the TH-12 framing rule.
pub const MAX_FILE_LEN: u64 = 1 << 30;

/// Manifest wire format version (single byte after the magic).
const MANIFEST_VERSION: u8 = 1;
/// Manifest wire magic.
const MANIFEST_MAGIC: &[u8; 4] = b"QFCM";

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
            ResumeError::WrongGeneration => "RECOVERY_DENIED",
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

/// One chunk entry in a manifest: `{ index: u32, sha256: [u8; 32],
/// len: u32 }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk {
    pub index: u32,
    pub sha256: [u8; 32],
    pub len: u32,
}

/// A transfer manifest. See the module docs for the fixed format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileManifest {
    pub transfer_id: [u8; 16],
    pub file_name: String,
    pub file_len: u64,
    pub file_sha256: [u8; 32],
    pub chunk_size: u32,
    pub chunks: Vec<Chunk>,
}

impl FileManifest {
    /// Number of chunks in this manifest.
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    /// Expected payload length of chunk `index`, or `None` if the
    /// index is out of range.
    pub fn expected_chunk_len(&self, index: u32) -> Option<u32> {
        self.chunks.get(index as usize).map(|c| c.len)
    }

    /// Validate a file name: non-empty, at most 255 bytes, no path
    /// separator, no `..` component, no NUL, no absolute path.
    pub fn validate_file_name(name: &str) -> bool {
        if name.is_empty() || name.len() > MAX_FILE_NAME_LEN {
            return false;
        }
        if name.contains('\0')
            || name.contains('/')
            || name.contains('\\')
            || name == "."
            || name == ".."
            || name.contains("..")
        {
            return false;
        }
        // Windows drive / UNC prefixes are paths, not bare names.
        if name.len() >= 2 && name.as_bytes()[1] == b':' {
            return false;
        }
        true
    }

    /// Build a manifest for `data` under `file_name`, with the given
    /// random `transfer_id`. Chunks the data at 32 KiB and hashes every
    /// chunk plus the whole file with SHA-256.
    pub fn build(transfer_id: [u8; 16], file_name: &str, data: &[u8]) -> Result<Self, ResumeError> {
        if transfer_id == [0u8; 16] {
            return Err(ResumeError::ManifestInvalid);
        }
        if !Self::validate_file_name(file_name) {
            return Err(ResumeError::ManifestInvalid);
        }
        if data.len() as u64 > MAX_FILE_LEN {
            return Err(ResumeError::ManifestInvalid);
        }
        let file_sha256: [u8; 32] = Sha256::digest(data).into();
        let mut chunks = Vec::new();
        if data.is_empty() {
            // An empty file has zero chunks and is complete as soon as
            // its (empty) manifest is accepted.
        } else {
            for (index, piece) in data.chunks(CHUNK_SIZE as usize).enumerate() {
                chunks.push(Chunk {
                    index: index as u32,
                    sha256: Sha256::digest(piece).into(),
                    len: piece.len() as u32,
                });
            }
        }
        Ok(Self {
            transfer_id,
            file_name: file_name.to_string(),
            file_len: data.len() as u64,
            file_sha256,
            chunk_size: CHUNK_SIZE,
            chunks,
        })
    }

    /// Build a manifest with a fresh random transfer id from the OS
    /// CSPRNG (`/dev/urandom`). Fails closed on any read error.
    pub fn build_random_id(file_name: &str, data: &[u8]) -> std::io::Result<Self> {
        use std::io::Read;
        let mut file = std::fs::File::open("/dev/urandom")?;
        let mut transfer_id = [0u8; 16];
        file.read_exact(&mut transfer_id)?;
        Self::build(transfer_id, file_name, data)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.code()))
    }

    /// Structural validation: chunk size fixed, chunk list consistent
    /// with `file_len`, indices strictly 0..N, every chunk length
    /// correct (32768 except possibly the last), file name valid.
    pub fn validate(&self) -> Result<(), ResumeError> {
        if self.transfer_id == [0u8; 16] {
            return Err(ResumeError::ManifestInvalid);
        }
        if !Self::validate_file_name(&self.file_name) {
            return Err(ResumeError::ManifestInvalid);
        }
        if self.chunk_size != CHUNK_SIZE {
            return Err(ResumeError::ManifestInvalid);
        }
        if self.file_len > MAX_FILE_LEN {
            return Err(ResumeError::ManifestInvalid);
        }
        let expected_count = if self.file_len == 0 {
            0
        } else {
            ((self.file_len + u64::from(CHUNK_SIZE) - 1) / u64::from(CHUNK_SIZE)) as usize
        };
        if self.chunks.len() != expected_count {
            return Err(ResumeError::ManifestInvalid);
        }
        for (i, chunk) in self.chunks.iter().enumerate() {
            if chunk.index != i as u32 {
                return Err(ResumeError::ManifestInvalid);
            }
            let is_last = i + 1 == self.chunks.len();
            let expected_len = if is_last {
                let rem = self.file_len % u64::from(CHUNK_SIZE);
                if rem == 0 {
                    u64::from(CHUNK_SIZE)
                } else {
                    rem
                }
            } else {
                u64::from(CHUNK_SIZE)
            };
            if u64::from(chunk.len) != expected_len {
                return Err(ResumeError::ManifestInvalid);
            }
        }
        Ok(())
    }

    /// Deterministic binary encoding (NOT protobuf — the manifest is a
    /// small fixed-shape value; the encoding is versioned and strictly
    /// checked on decode):
    /// `magic "QFCM" | version u8=1 | transfer_id[16] |
    /// file_name_len u16 BE | file_name bytes | file_len u64 BE |
    /// file_sha256[32] | chunk_size u32 BE | chunk_count u32 BE |
    /// per chunk: index u32 BE | sha256[32] | len u32 BE`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            4 + 1 + 16 + 2 + self.file_name.len() + 8 + 32 + 4 + 4 + self.chunks.len() * 40,
        );
        out.extend_from_slice(MANIFEST_MAGIC);
        out.push(MANIFEST_VERSION);
        out.extend_from_slice(&self.transfer_id);
        out.extend_from_slice(&(self.file_name.len() as u16).to_be_bytes());
        out.extend_from_slice(self.file_name.as_bytes());
        out.extend_from_slice(&self.file_len.to_be_bytes());
        out.extend_from_slice(&self.file_sha256);
        out.extend_from_slice(&self.chunk_size.to_be_bytes());
        out.extend_from_slice(&(self.chunks.len() as u32).to_be_bytes());
        for chunk in &self.chunks {
            out.extend_from_slice(&chunk.index.to_be_bytes());
            out.extend_from_slice(&chunk.sha256);
            out.extend_from_slice(&chunk.len.to_be_bytes());
        }
        out
    }

    /// Strict decode: any trailing bytes, bad magic/version, bad chunk
    /// size, inconsistent chunk list or invalid file name is rejected
    /// (`ManifestInvalid`). No allocation is made from an untrusted
    /// length before the length itself is validated.
    pub fn decode(bytes: &[u8]) -> Result<Self, ResumeError> {
        let err = || ResumeError::ManifestInvalid;
        let mut rest = bytes;
        let take = |rest: &mut &[u8], n: usize| -> Result<Vec<u8>, ResumeError> {
            if rest.len() < n {
                return Err(err());
            }
            let (head, tail) = rest.split_at(n);
            *rest = tail;
            Ok(head.to_vec())
        };
        if take(&mut rest, 4)? != MANIFEST_MAGIC {
            return Err(err());
        }
        if take(&mut rest, 1)?[0] != MANIFEST_VERSION {
            return Err(err());
        }
        let transfer_id: [u8; 16] = take(&mut rest, 16)?.try_into().map_err(|_| err())?;
        let name_len =
            u16::from_be_bytes(take(&mut rest, 2)?.try_into().map_err(|_| err())?) as usize;
        if name_len == 0 || name_len > MAX_FILE_NAME_LEN {
            return Err(err());
        }
        let file_name = String::from_utf8(take(&mut rest, name_len)?).map_err(|_| err())?;
        let file_len = u64::from_be_bytes(take(&mut rest, 8)?.try_into().map_err(|_| err())?);
        let file_sha256: [u8; 32] = take(&mut rest, 32)?.try_into().map_err(|_| err())?;
        let chunk_size = u32::from_be_bytes(take(&mut rest, 4)?.try_into().map_err(|_| err())?);
        let chunk_count =
            u32::from_be_bytes(take(&mut rest, 4)?.try_into().map_err(|_| err())?) as usize;
        // Bound the chunk-list allocation by the file length before
        // reading any chunk entry (TH-12: length first, then allocate).
        let expected_count = if file_len == 0 {
            0
        } else if file_len > MAX_FILE_LEN {
            return Err(err());
        } else {
            ((file_len + u64::from(CHUNK_SIZE) - 1) / u64::from(CHUNK_SIZE)) as usize
        };
        if chunk_count != expected_count {
            return Err(err());
        }
        if rest.len() != chunk_count * 40 {
            return Err(err());
        }
        let mut chunks = Vec::with_capacity(chunk_count);
        for _ in 0..chunk_count {
            let index = u32::from_be_bytes(take(&mut rest, 4)?.try_into().map_err(|_| err())?);
            let sha256: [u8; 32] = take(&mut rest, 32)?.try_into().map_err(|_| err())?;
            let len = u32::from_be_bytes(take(&mut rest, 4)?.try_into().map_err(|_| err())?);
            chunks.push(Chunk { index, sha256, len });
        }
        let manifest = Self {
            transfer_id,
            file_name,
            file_len,
            file_sha256,
            chunk_size,
            chunks,
        };
        manifest.validate()?;
        Ok(manifest)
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
        manifest.validate()?;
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
        manifest.validate()?;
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
        assert_eq!(
            FileManifest::decode(&bad),
            Err(ResumeError::ManifestInvalid)
        );
        // Trailing byte -> reject.
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            FileManifest::decode(&trailing),
            Err(ResumeError::ManifestInvalid)
        );
    }
}

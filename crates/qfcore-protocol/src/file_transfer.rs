//! File transfer core (Sprint 05, P0-2): chunking, per-chunk and
//! whole-file SHA-256, manifest encode/decode, confirmed-chunk bitmap,
//! and an atomic receiver (temp file + rename on success, temp file
//! removed on cancel / drop).
//!
//! This is a module inside `qfcore-protocol`, not a new crate: the
//! smallest intrusion that reuses the crate's existing `sha2`
//! dependency and the TH-12 frame-length discipline
//! (`frame::check_frame_prefix` — check the declared length before
//! allocating a buffer). No new dependency is added.
//!
//! Frozen wire facts (taskbook §P0-2, shared with the P0-1 / P0-4
//! lines — this module does not change them):
//! - `CHUNK_SIZE` is fixed at 32 KiB (32,768 bytes) of payload.
//! - `Chunk = { index: u32, sha256: [u8; 32], len: u32 }`.
//! - `Manifest = { transfer_id: [u8; 16] (random), file_name
//!   (validated, no path), file_len: u64, file_sha256: [u8; 32],
//!   chunk_size: u32 = 32,768, chunks: per-chunk hash list }`.
//! - `confirmed` is the per-transfer bitmap of confirmed chunks.
//!
//! Manifest binary encoding (this module's encode/decode; the P0-1
//! design document owns the prose spec, this is the exact byte
//! layout the code implements):
//! ```text
//! magic          "QFTM" (4 bytes)
//! version        u8 = 1
//! transfer_id    [u8; 16]
//! file_name_len  u16 BE, 1..=255
//! file_name      UTF-8 bytes (validated by `validate_file_name`)
//! file_len       u64 BE
//! file_sha256    [u8; 32]
//! chunk_size     u32 BE, must be 32768
//! chunk_count    u32 BE, must equal ceil(file_len / 32768)
//!                (0 if and only if file_len == 0)
//! per chunk:     index u32 BE (sequential 0..n), sha256 [u8; 32],
//!                len u32 BE (32768 except the last chunk, which is
//!                1..=32768; chunk lengths sum to file_len)
//! ```
//! Decoding checks the declared lengths before allocating anything:
//! the total encoded length must equal the length computed from the
//! header fields, and `chunk_count` must equal the count implied by
//! `file_len`, so a hostile `chunk_count` cannot drive an unbounded
//! allocation. Files are capped at `MAX_CHUNKS` chunks (32 GiB at
//! 32 KiB per chunk); larger files are refused, not truncated.
//!
//! Resource bounds: no function allocates by an unvalidated length.
//! Chunk reads are exactly one `CHUNK_SIZE` buffer; the receiver
//! seeks to `index * CHUNK_SIZE` and writes one chunk at a time, so
//! peak extra memory is one chunk plus the manifest's hash list
//! (40 bytes per chunk, bounded by `MAX_CHUNKS`).
//!
//! Cancellation: [`FileReceiver::cancel`] stops the transfer at
//! once and removes the temp file, so no half-written file remains.
//! Dropping a receiver that never finished does the same cleanup.
//! [`FileReceiver::finish`] only renames the temp file to its final
//! name after every chunk is confirmed and the streamed whole-file
//! SHA-256 matches the manifest; the rename is atomic within one
//! directory, so the destination never observes a partial file.
//!
//! Path authorization (P0-3 + P0-16): use
//! [`FileReceiver::new_authorized`] /
//! [`Manifest::from_file_authorized`] with a
//! [`crate::path_policy::PathAllowlist`] — destination / source
//! objects are opened through the allow-list and the opened
//! object's final path + identity verified before any byte moves;
//! chunk writes, resume re-verification and finish/rename
//! re-verify. The unauthenticated constructors remain for model
//! tests only. Capability (`file.read` / `file.write`) checks stay
//! with the session layer (`authorization.rs`); both gates are
//! required. Resume identity binding (P0-17) lives in the agent
//! file service; [`FileReceiver::reverify_confirmed`] is the
//! receiver-side half (confirmed bits are re-hashed on resume).

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Fixed chunk payload size: 32 KiB (32,768 bytes).
pub const CHUNK_SIZE: usize = 32_768;
/// Fixed chunk payload size as `u32`.
pub const CHUNK_SIZE_U32: u32 = 32_768;
/// Maximum chunks per transfer (32 GiB of payload at 32 KiB/chunk).
/// Bounds manifest hash-list allocation on decode.
pub const MAX_CHUNKS: u32 = 1_048_576;
/// Maximum file-name length in bytes.
pub const MAX_FILE_NAME_LEN: usize = 255;

/// Manifest magic bytes.
pub const MANIFEST_MAGIC: &[u8; 4] = b"QFTM";
/// Manifest encoding version.
pub const MANIFEST_VERSION: u8 = 1;

/// SHA-256 of `data`.
pub fn sha256_of(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Lowercase hex encoding of a SHA-256 digest.
pub fn sha256_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// One fresh random 16-byte transfer id from the OS CSPRNG.
///
/// Fail-closed (total-review P0-03): no predictable fallback; if
/// the OS CSPRNG is unavailable the caller must abort the transfer
/// rather than mint an id from time/PID mixing.
pub fn random_transfer_id() -> std::io::Result<[u8; 16]> {
    Ok(crate::nonce::Nonce128::try_random()?.0)
}

/// Errors from file-transfer operations. No variant carries file
/// contents or key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileTransferError {
    /// File name failed validation (empty, too long, or contains a
    /// path separator / `..` / NUL / control character).
    InvalidFileName(String),
    /// Manifest bytes failed structural validation.
    InvalidManifest(String),
    /// A chunk's bytes do not match its manifest hash.
    HashMismatch {
        index: u32,
        expected_hex: String,
        actual_hex: String,
    },
    /// The whole file's SHA-256 does not match the manifest.
    FileHashMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    /// `finish` called before every chunk was confirmed.
    IncompleteTransfer { confirmed: u32, total: u32 },
    /// Chunk index is outside `0..chunk_count`.
    ChunkOutOfRange { index: u32, total: u32 },
    /// Chunk byte length does not match the manifest entry.
    ChunkLengthMismatch {
        index: u32,
        expected: u32,
        actual: usize,
    },
    /// Operation on a cancelled transfer.
    Cancelled,
    /// Operation on an already-finished transfer.
    AlreadyFinished,
    /// Path denied by the P0-3 allow-list; carries the stable
    /// `path_policy` deny code (maps to wire `POLICY_DENIED`).
    PathDenied(&'static str),
    /// Underlying I/O error (message only, no path contents beyond
    /// what the OS error already carries).
    Io(String),
}

impl FileTransferError {
    /// Failure family, kept distinct end-to-end (裁决 6.4): authorization,
    /// integrity, resource/state and I/O failures must never collapse
    /// into one generic file error.
    pub const fn category(&self) -> &'static str {
        match self {
            FileTransferError::PathDenied(_) => "authorization",
            FileTransferError::HashMismatch { .. } | FileTransferError::FileHashMismatch { .. } => {
                "integrity"
            }
            FileTransferError::Io(_) => "io",
            FileTransferError::IncompleteTransfer { .. }
            | FileTransferError::Cancelled
            | FileTransferError::AlreadyFinished => "state",
            FileTransferError::InvalidFileName(_)
            | FileTransferError::InvalidManifest(_)
            | FileTransferError::ChunkOutOfRange { .. }
            | FileTransferError::ChunkLengthMismatch { .. } => "protocol",
        }
    }

    /// Wire code for this failure (spider audit B-10/B-12: families
    /// stay distinct and the proto sentinel `ERROR_CODE_UNSPECIFIED`
    /// never goes on the wire). Integrity is not a malformed frame,
    /// an incomplete transfer is retryable (send the missing
    /// chunks), a cancelled/finished transfer is terminal state,
    /// and local I/O is its own family — none collapse into
    /// SESSION_EXPIRED/MALFORMED_FRAME.
    pub const fn protocol_code(&self) -> &'static str {
        match self {
            FileTransferError::PathDenied(_) => "POLICY_DENIED",
            FileTransferError::HashMismatch { .. } | FileTransferError::FileHashMismatch { .. } => {
                "FILE_INTEGRITY_ERROR"
            }
            FileTransferError::InvalidFileName(_)
            | FileTransferError::InvalidManifest(_)
            | FileTransferError::ChunkOutOfRange { .. }
            | FileTransferError::ChunkLengthMismatch { .. } => "MALFORMED_FRAME",
            FileTransferError::IncompleteTransfer { .. } => "TRANSFER_INCOMPLETE",
            FileTransferError::Cancelled | FileTransferError::AlreadyFinished => {
                "FILE_TRANSFER_STATE"
            }
            FileTransferError::Io(_) => "FILE_IO_ERROR",
        }
    }
}

impl std::fmt::Display for FileTransferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FileTransferError::InvalidFileName(detail) => {
                write!(f, "invalid file name: {detail}")
            }
            FileTransferError::InvalidManifest(detail) => {
                write!(f, "invalid manifest: {detail}")
            }
            FileTransferError::HashMismatch {
                index,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "chunk {index} hash mismatch: expected {expected_hex}, got {actual_hex}"
            ),
            FileTransferError::FileHashMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "file hash mismatch: expected {expected_hex}, got {actual_hex}"
            ),
            FileTransferError::IncompleteTransfer { confirmed, total } => write!(
                f,
                "transfer incomplete: {confirmed}/{total} chunks confirmed"
            ),
            FileTransferError::ChunkOutOfRange { index, total } => {
                write!(f, "chunk index {index} out of range (total {total})")
            }
            FileTransferError::ChunkLengthMismatch {
                index,
                expected,
                actual,
            } => write!(
                f,
                "chunk {index} length mismatch: expected {expected}, got {actual}"
            ),
            FileTransferError::Cancelled => write!(f, "transfer was cancelled"),
            FileTransferError::AlreadyFinished => {
                write!(f, "transfer already finished")
            }
            FileTransferError::PathDenied(code) => {
                write!(f, "path denied by allow-list: {code}")
            }
            FileTransferError::Io(detail) => write!(f, "I/O error: {detail}"),
        }
    }
}

impl std::error::Error for FileTransferError {}

impl From<std::io::Error> for FileTransferError {
    fn from(error: std::io::Error) -> Self {
        FileTransferError::Io(error.to_string())
    }
}

pub type FileTransferResult<T> = Result<T, FileTransferError>;

/// Validate a manifest file name: a bare name, never a path.
///
/// Rejects empty names, names over 255 bytes, names containing `/`,
/// `\`, NUL or any control character, and the names `.` and `..`.
/// A name such as `a..b` (dots inside the name) is allowed.
pub fn validate_file_name(name: &str) -> FileTransferResult<()> {
    if name.is_empty() {
        return Err(FileTransferError::InvalidFileName(
            "file name is empty".to_string(),
        ));
    }
    if name.len() > MAX_FILE_NAME_LEN {
        return Err(FileTransferError::InvalidFileName(format!(
            "file name is {} bytes, over the {MAX_FILE_NAME_LEN}-byte limit",
            name.len()
        )));
    }
    if name == "." || name == ".." {
        return Err(FileTransferError::InvalidFileName(
            "file name must not be '.' or '..'".to_string(),
        ));
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(FileTransferError::InvalidFileName(
            "file name must not contain a path separator or NUL".to_string(),
        ));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(FileTransferError::InvalidFileName(
            "file name must not contain control characters".to_string(),
        ));
    }
    // P0-3 / FILE-TRANSFER-v1 §9.2: Windows semantics on every
    // platform — reserved names, ADS colon, drive/UNC fragments,
    // trailing dot/space and 8.3 short names are not bare names.
    crate::path_policy::validate_component(name).map_err(|kind| {
        FileTransferError::InvalidFileName(format!(
            "file name rejected by path policy: {}",
            kind.code()
        ))
    })?;
    Ok(())
}

/// Number of chunks for a file of `file_len` bytes
/// (`ceil(file_len / CHUNK_SIZE)`; 0 for an empty file).
/// Returns `None` when the count would exceed `MAX_CHUNKS`.
pub fn chunk_count_for_len(file_len: u64) -> Option<u32> {
    let count = file_len.div_ceil(CHUNK_SIZE as u64);
    if count > u64::from(MAX_CHUNKS) {
        None
    } else {
        Some(count as u32)
    }
}

/// Expected byte length of chunk `index` in a file of `file_len`
/// bytes. Returns `None` for an out-of-range index.
pub fn expected_chunk_len(file_len: u64, index: u32) -> Option<u32> {
    let total = chunk_count_for_len(file_len)?;
    if index >= total {
        return None;
    }
    let full_chunks = u64::from(total) - 1;
    if u64::from(index) < full_chunks {
        Some(CHUNK_SIZE_U32)
    } else if file_len == 0 {
        None
    } else {
        let remainder = file_len - full_chunks * CHUNK_SIZE as u64;
        Some(remainder as u32)
    }
}

/// One chunk's identity: index, SHA-256, and payload length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk {
    pub index: u32,
    pub sha256: [u8; 32],
    pub len: u32,
}

/// Split in-memory `data` into chunks, hashing each chunk and the
/// whole file. Returns `(file_sha256, chunks)`.
pub fn chunk_data(data: &[u8]) -> ([u8; 32], Vec<Chunk>) {
    let file_sha256 = sha256_of(data);
    let mut chunks = Vec::new();
    for (index, piece) in data.chunks(CHUNK_SIZE).enumerate() {
        chunks.push(Chunk {
            index: index as u32,
            sha256: sha256_of(piece),
            len: piece.len() as u32,
        });
    }
    (file_sha256, chunks)
}

/// Transfer manifest: identity, file identity, and the per-chunk
/// hash list. `chunk_size` is always [`CHUNK_SIZE_U32`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub transfer_id: [u8; 16],
    pub file_name: String,
    pub file_len: u64,
    pub file_sha256: [u8; 32],
    pub chunk_size: u32,
    pub chunks: Vec<Chunk>,
}

impl Manifest {
    /// Build a manifest from already-computed hashes. Validates the
    /// file name, the chunk list shape (sequential indices, lengths
    /// summing to `file_len`, last-chunk rule), and the chunk-count
    /// bound.
    pub fn new(
        transfer_id: [u8; 16],
        file_name: &str,
        file_len: u64,
        file_sha256: [u8; 32],
        chunks: Vec<Chunk>,
    ) -> FileTransferResult<Self> {
        validate_file_name(file_name)?;
        let expected_count = chunk_count_for_len(file_len).ok_or_else(|| {
            FileTransferError::InvalidManifest(format!(
                "file of {file_len} bytes exceeds the {MAX_CHUNKS}-chunk limit"
            ))
        })?;
        if chunks.len() != expected_count as usize {
            return Err(FileTransferError::InvalidManifest(format!(
                "chunk count {} does not match file length {file_len} (expected {expected_count})",
                chunks.len()
            )));
        }
        let mut sum: u64 = 0;
        for (i, chunk) in chunks.iter().enumerate() {
            if chunk.index != i as u32 {
                return Err(FileTransferError::InvalidManifest(format!(
                    "chunk index {} out of order at position {i}",
                    chunk.index
                )));
            }
            let expected_len = expected_chunk_len(file_len, i as u32).ok_or_else(|| {
                FileTransferError::InvalidManifest(format!("no chunk {i} for this file length"))
            })?;
            if chunk.len != expected_len {
                return Err(FileTransferError::InvalidManifest(format!(
                    "chunk {i} length {} does not match expected {expected_len}",
                    chunk.len
                )));
            }
            sum += u64::from(chunk.len);
        }
        if sum != file_len {
            return Err(FileTransferError::InvalidManifest(format!(
                "chunk lengths sum to {sum}, not file length {file_len}"
            )));
        }
        Ok(Self {
            transfer_id,
            file_name: file_name.to_string(),
            file_len,
            file_sha256,
            chunk_size: CHUNK_SIZE_U32,
            chunks,
        })
    }

    /// Build a manifest with a fresh random transfer id.
    pub fn new_random(
        file_name: &str,
        file_len: u64,
        file_sha256: [u8; 32],
        chunks: Vec<Chunk>,
    ) -> FileTransferResult<Self> {
        Self::new(
            random_transfer_id()?,
            file_name,
            file_len,
            file_sha256,
            chunks,
        )
    }

    /// Build a manifest for a file on disk, streaming it in one-chunk
    /// buffers (bounded memory regardless of file size). The manifest
    /// `file_name` is the caller-supplied bare name, validated here;
    /// it is never derived from the on-disk path.
    /// Unauthenticated: model tests only — production paths use
    /// [`Self::from_file_authorized`] (object-verified open).
    pub fn from_file(path: &Path, file_name: &str) -> FileTransferResult<Self> {
        validate_file_name(file_name)?;
        let mut file = File::open(path)?;
        Self::from_opened_file(&mut file, file_name)
    }

    /// Build a manifest by streaming an already-open file handle.
    /// The handle must already be the authorized object (see
    /// `path_policy::OpenedObject`); this never re-opens by path.
    pub fn from_opened_file(file: &mut File, file_name: &str) -> FileTransferResult<Self> {
        Self::from_opened_file_with_id(file, file_name, random_transfer_id()?)
    }

    /// [`Self::from_opened_file`] with a caller-chosen transfer id,
    /// so a streaming upload retry re-presents the same manifest
    /// identity and resumes by bitmap (P1-04).
    pub fn from_opened_file_with_id(
        file: &mut File,
        file_name: &str,
        transfer_id: [u8; 16],
    ) -> FileTransferResult<Self> {
        validate_file_name(file_name)?;
        file.seek(SeekFrom::Start(0))?;
        let metadata = file.metadata()?;
        let file_len = metadata.len();
        let expected_count = chunk_count_for_len(file_len).ok_or_else(|| {
            FileTransferError::InvalidManifest(format!(
                "file of {file_len} bytes exceeds the {MAX_CHUNKS}-chunk limit"
            ))
        })?;
        // `expected_count` was validated against `file_len` above, so
        // this allocation is bounded by MAX_CHUNKS entries.
        let mut chunks = Vec::with_capacity(expected_count as usize);
        let mut whole = Sha256::new();
        let mut buf = [0u8; CHUNK_SIZE];
        let mut index: u32 = 0;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            whole.update(&buf[..n]);
            chunks.push(Chunk {
                index,
                sha256: sha256_of(&buf[..n]),
                len: n as u32,
            });
            index += 1;
        }
        let file_sha256: [u8; 32] = whole.finalize().into();
        Self::new(transfer_id, file_name, file_len, file_sha256, chunks)
    }

    /// [`Self::from_file`] gated by the read allow-list with
    /// opened-object verification (P0-16): the source is opened
    /// through the allow-list, the opened object's final path and
    /// identity are verified before hashing, hashing streams the
    /// verified handle (never re-opens by path), and the object is
    /// re-verified afterwards so a mid-hash swap is denied rather
    /// than manifested.
    pub fn from_file_authorized(
        path: &Path,
        file_name: &str,
        allowlist: &crate::path_policy::PathAllowlist,
    ) -> FileTransferResult<Self> {
        let mut opened = allowlist
            .open_read(path)
            .map_err(|e| FileTransferError::PathDenied(e.code()))?;
        let identity = opened.identity();
        let manifest = Self::from_opened_file(opened.file_mut(), file_name)?;
        allowlist
            .verify_opened(
                crate::path_policy::PathAccess::Read,
                opened.file(),
                Some(identity),
            )
            .map_err(|e| FileTransferError::PathDenied(e.code()))?;
        Ok(manifest)
    }

    /// SHA-256 binding the manifest's *content* identity: file
    /// name, length, whole-file hash and every chunk hash/length
    /// (the encoding with `transfer_id` zeroed). Resume contexts
    /// bind to this so a different manifest under the same
    /// transfer id — or the same id re-pointed at another file —
    /// is detected (P0-17).
    pub fn content_identity_sha256(&self) -> [u8; 32] {
        let mut probe = self.clone();
        probe.transfer_id = [0u8; 16];
        sha256_of(&probe.encode())
    }

    /// Number of chunks in this manifest.
    pub fn chunk_count(&self) -> u32 {
        self.chunks.len() as u32
    }

    /// Build a manifest for in-memory `data` under `file_name`, with
    /// the given random `transfer_id`. Chunks the data at 32 KiB and
    /// hashes every chunk plus the whole file with SHA-256.
    /// (Convergence 2026-12-11: replaces `resume::FileManifest::build`.
    /// The in-memory 1 GiB bound is enforced by the resume receiver,
    /// not here — this constructor only enforces the `MAX_CHUNKS`
    /// bound via [`Self::new`].)
    pub fn build(transfer_id: [u8; 16], file_name: &str, data: &[u8]) -> FileTransferResult<Self> {
        if transfer_id == [0u8; 16] {
            return Err(FileTransferError::InvalidManifest(
                "transfer id must not be all zero".to_string(),
            ));
        }
        let (file_sha256, chunks) = chunk_data(data);
        Self::new(
            transfer_id,
            file_name,
            data.len() as u64,
            file_sha256,
            chunks,
        )
    }

    /// Structural validation of an already-built manifest: transfer id
    /// non-zero, chunk size fixed, file name valid, chunk list
    /// consistent with `file_len`.
    pub fn validate(&self) -> FileTransferResult<()> {
        if self.transfer_id == [0u8; 16] {
            return Err(FileTransferError::InvalidManifest(
                "transfer id must not be all zero".to_string(),
            ));
        }
        if self.chunk_size != CHUNK_SIZE_U32 {
            return Err(FileTransferError::InvalidManifest(
                "chunk_size is not 32768".to_string(),
            ));
        }
        Self::new(
            self.transfer_id,
            &self.file_name,
            self.file_len,
            self.file_sha256,
            self.chunks.clone(),
        )
        .map(|_| ())
    }

    /// Lowercase hex of the transfer id (log-safe: ids are random,
    /// not secrets, but never log file contents).
    pub fn transfer_id_hex(&self) -> String {
        let mut out = String::with_capacity(32);
        for byte in self.transfer_id {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    /// Encode the manifest to its exact byte layout (see module docs).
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

    /// Decode and fully validate manifest bytes. Every length is
    /// checked before the chunk list is allocated: a truncated or
    /// over-declared input is rejected with no large allocation.
    pub fn decode(bytes: &[u8]) -> FileTransferResult<Self> {
        let invalid = |detail: &str| FileTransferError::InvalidManifest(detail.to_string());
        // Fixed header before the variable file name:
        // magic 4 + version 1 + transfer_id 16 + name_len 2.
        if bytes.len() < 23 {
            return Err(invalid("manifest shorter than the fixed header"));
        }
        if &bytes[0..4] != MANIFEST_MAGIC {
            return Err(invalid("bad manifest magic"));
        }
        if bytes[4] != MANIFEST_VERSION {
            return Err(invalid("unsupported manifest version"));
        }
        let mut transfer_id = [0u8; 16];
        transfer_id.copy_from_slice(&bytes[5..21]);
        let name_len = u16::from_be_bytes([bytes[21], bytes[22]]) as usize;
        if name_len == 0 || name_len > MAX_FILE_NAME_LEN {
            return Err(invalid("file name length out of range"));
        }
        // Fixed tail after the file name: file_len 8 + file_sha256 32
        // + chunk_size 4 + chunk_count 4 = 48 bytes, plus 40 bytes per
        // chunk. The total length must match exactly, which bounds
        // `chunk_count` before any allocation.
        let after_name = 23 + name_len;
        if bytes.len() < after_name + 48 {
            return Err(invalid("manifest truncated after the file name"));
        }
        let file_len = u64::from_be_bytes(
            bytes[after_name..after_name + 8]
                .try_into()
                .map_err(|_| invalid("file_len field unreadable"))?,
        );
        let mut file_sha256 = [0u8; 32];
        file_sha256.copy_from_slice(&bytes[after_name + 8..after_name + 40]);
        let chunk_size = u32::from_be_bytes(
            bytes[after_name + 40..after_name + 44]
                .try_into()
                .map_err(|_| invalid("chunk_size field unreadable"))?,
        );
        if chunk_size != CHUNK_SIZE_U32 {
            return Err(invalid("chunk_size is not 32768"));
        }
        let chunk_count = u32::from_be_bytes(
            bytes[after_name + 44..after_name + 48]
                .try_into()
                .map_err(|_| invalid("chunk_count field unreadable"))?,
        );
        let expected_count = chunk_count_for_len(file_len)
            .ok_or_else(|| invalid("file length exceeds the chunk limit"))?;
        if chunk_count != expected_count {
            return Err(invalid(
                "chunk_count does not match the count implied by file_len",
            ));
        }
        let expected_total = after_name + 48 + chunk_count as usize * 40;
        if bytes.len() != expected_total {
            return Err(invalid(
                "manifest length does not match its declared fields",
            ));
        }
        let file_name = String::from_utf8(bytes[23..after_name].to_vec())
            .map_err(|_| invalid("file name is not valid UTF-8"))?;
        validate_file_name(&file_name).map_err(|e| match e {
            FileTransferError::InvalidFileName(detail) => invalid(&detail),
            other => other,
        })?;
        // All lengths are now validated; only now allocate the list.
        let mut chunks = Vec::with_capacity(chunk_count as usize);
        let mut pos = after_name + 48;
        for i in 0..chunk_count {
            let index = u32::from_be_bytes(
                bytes[pos..pos + 4]
                    .try_into()
                    .map_err(|_| invalid("chunk index field unreadable"))?,
            );
            if index != i {
                return Err(invalid("chunk indices are not sequential"));
            }
            let mut sha256 = [0u8; 32];
            sha256.copy_from_slice(&bytes[pos + 4..pos + 36]);
            let len = u32::from_be_bytes(
                bytes[pos + 36..pos + 40]
                    .try_into()
                    .map_err(|_| invalid("chunk len field unreadable"))?,
            );
            let expected_len = expected_chunk_len(file_len, i)
                .ok_or_else(|| invalid("chunk index out of range for file_len"))?;
            if len != expected_len {
                return Err(invalid("chunk length does not match file_len"));
            }
            chunks.push(Chunk { index, sha256, len });
            pos += 40;
        }
        Ok(Self {
            transfer_id,
            file_name,
            file_len,
            file_sha256,
            chunk_size,
            chunks,
        })
    }
}

/// Per-transfer bitmap of confirmed chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedBitmap {
    total: u32,
    bits: Vec<u8>,
}

impl ConfirmedBitmap {
    /// Empty bitmap for a transfer of `total` chunks.
    pub fn new(total: u32) -> Self {
        let bytes = total.div_ceil(8) as usize;
        Self {
            total,
            bits: vec![0u8; bytes],
        }
    }

    /// Total chunks tracked.
    pub const fn total(&self) -> u32 {
        self.total
    }

    /// Mark chunk `index` confirmed. Returns `false` (no change)
    /// for an out-of-range index; callers validate the index first.
    pub fn set(&mut self, index: u32) -> bool {
        if index >= self.total {
            return false;
        }
        let byte = &mut self.bits[(index / 8) as usize];
        *byte |= 1 << (index % 8);
        true
    }

    /// Un-mark chunk `index` (resume re-verification found the
    /// stored bytes do not match the manifest: a confirmed bit is
    /// a claim, not proof, until re-hashed).
    pub fn clear(&mut self, index: u32) -> bool {
        if index >= self.total {
            return false;
        }
        let byte = &mut self.bits[(index / 8) as usize];
        *byte &= !(1 << (index % 8));
        true
    }

    /// Whether chunk `index` is confirmed.
    pub fn is_confirmed(&self, index: u32) -> bool {
        if index >= self.total {
            return false;
        }
        self.bits[(index / 8) as usize] & (1 << (index % 8)) != 0
    }

    /// Number of confirmed chunks.
    pub fn confirmed_count(&self) -> u32 {
        self.bits.iter().map(|b| b.count_ones()).sum()
    }

    /// Whether every chunk is confirmed (true for a zero-chunk /
    /// empty-file transfer).
    pub fn is_complete(&self) -> bool {
        self.confirmed_count() == self.total
    }

    /// Number of chunks not yet confirmed, without allocating
    /// the index list (C-10: `missing().len()` allocated up to
    /// 4 MiB per received chunk at MAX_CHUNKS).
    pub fn missing_count(&self) -> u32 {
        self.total - self.confirmed_count()
    }

    /// Indices of chunks not yet confirmed, in order.
    pub fn missing(&self) -> Vec<u32> {
        (0..self.total).filter(|i| !self.is_confirmed(*i)).collect()
    }

    /// Encode as `total u32 BE || ceil(total/8) bitmap bytes`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.bits.len());
        out.extend_from_slice(&self.total.to_be_bytes());
        out.extend_from_slice(&self.bits);
        out
    }

    /// Decode a bitmap, checking the declared `total` against the
    /// byte length before allocating.
    pub fn decode(bytes: &[u8]) -> FileTransferResult<Self> {
        if bytes.len() < 4 {
            return Err(FileTransferError::InvalidManifest(
                "confirmed bitmap shorter than its total field".to_string(),
            ));
        }
        let total = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
        if total > MAX_CHUNKS {
            return Err(FileTransferError::InvalidManifest(
                "confirmed bitmap total exceeds the chunk limit".to_string(),
            ));
        }
        let expected_len = 4 + total.div_ceil(8) as usize;
        if bytes.len() != expected_len {
            return Err(FileTransferError::InvalidManifest(
                "confirmed bitmap length does not match its total".to_string(),
            ));
        }
        // Bits past `total` in the last byte must be zero: a bitmap
        // claiming chunks that do not exist is malformed wire input.
        if total % 8 != 0 {
            let mask: u8 = 0xFFu8 << (total % 8);
            if bytes[bytes.len() - 1] & mask != 0 {
                return Err(FileTransferError::InvalidManifest(
                    "confirmed bitmap has bits set beyond its total".to_string(),
                ));
            }
        }
        Ok(Self {
            total,
            bits: bytes[4..].to_vec(),
        })
    }
}

/// Read exactly one chunk (`index`) from an open file into a fresh
/// bounded buffer (at most `CHUNK_SIZE` bytes). Returns the bytes
/// read; an out-of-range index yields an empty vector.
pub fn read_chunk_at(file: &mut File, file_len: u64, index: u32) -> FileTransferResult<Vec<u8>> {
    let Some(expected) = expected_chunk_len(file_len, index) else {
        return Ok(Vec::new());
    };
    let mut buf = vec![0u8; expected as usize];
    file.seek(SeekFrom::Start(u64::from(index) * CHUNK_SIZE as u64))?;
    file.read_exact(&mut buf)?;
    Ok(buf)
}

/// Receiving side of one transfer: writes validated chunks to a
/// temp file in the destination directory and, only after every
/// chunk is confirmed and the whole-file hash matches the manifest,
/// atomically renames it to the final name. Cancelling (or dropping
/// an unfinished receiver) removes the temp file, so no half-written
/// file ever remains at the destination.
/// Object authorization captured at receiver construction (P0-16).
/// Present only for [`FileReceiver::new_authorized`]; every later
/// step (chunk write, resume re-verify, finish/rename, cancel)
/// re-checks the temp object and destination directory against it.
struct ReceiverAuthorization {
    allowlist: crate::path_policy::PathAllowlist,
    dest_dir: PathBuf,
    dest_dir_identity: crate::path_policy::FileIdentity,
    temp_identity: crate::path_policy::FileIdentity,
}

pub struct FileReceiver {
    manifest: Manifest,
    temp_path: PathBuf,
    final_path: PathBuf,
    file: Option<File>,
    bitmap: ConfirmedBitmap,
    cancelled: bool,
    finished: bool,
    authorization: Option<ReceiverAuthorization>,
    /// Incremental whole-file hash over the contiguous confirmed
    /// prefix (P1-04): each chunk's bytes enter the hasher exactly
    /// once, when the prefix reaches them, so `finish` does not
    /// re-read the whole temp file. `hash_dirty` is set when resume
    /// re-verification invalidates a chunk inside the hashed
    /// prefix; `finish` then falls back to a full streamed re-read
    /// through the verified handle.
    hasher: Sha256,
    hashed_prefix: u32,
    hash_dirty: bool,
}

impl FileReceiver {
    /// Create the receiver and its temp file. `dest_dir` must be an
    /// existing directory (the P0-3 line owns allow-listing it); the
    /// final name comes from the manifest's validated `file_name`.
    pub fn new(manifest: Manifest, dest_dir: &Path) -> FileTransferResult<Self> {
        if !dest_dir.is_dir() {
            return Err(FileTransferError::Io(format!(
                "destination is not a directory: {}",
                dest_dir.display()
            )));
        }
        let final_path = dest_dir.join(&manifest.file_name);
        let temp_path = dest_dir.join(format!(
            ".{}.part-{}",
            manifest.file_name,
            manifest.transfer_id_hex()
        ));
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp_path)?;
        // Pre-size the temp file so a short write can never be
        // mistaken for a complete chunk region; sparse on most
        // filesystems, and the final hash check still governs.
        file.set_len(manifest.file_len)?;
        file.seek(SeekFrom::Start(0))?;
        Ok(Self {
            bitmap: ConfirmedBitmap::new(manifest.chunk_count()),
            manifest,
            temp_path,
            final_path,
            file: Some(file),
            cancelled: false,
            finished: false,
            authorization: None,
            hasher: Sha256::new(),
            hashed_prefix: 0,
            hash_dirty: false,
        })
    }

    /// [`Self::new`] gated by the write allow-list with
    /// opened-object verification (P0-16): the destination
    /// directory object and the created temp object are verified
    /// (final path inside a write root, identity recorded) before
    /// the temp file is sized; a pre-planted symlink at the temp
    /// or final name pointing outside is denied with no write to
    /// the outside file. A denied transfer has no file side
    /// effects (§9.3).
    pub fn new_authorized(
        manifest: Manifest,
        dest_dir: &Path,
        allowlist: &crate::path_policy::PathAllowlist,
    ) -> FileTransferResult<Self> {
        validate_file_name(&manifest.file_name)?;
        let dest = dest_dir.join(&manifest.file_name);
        let authorized = allowlist
            .check_write(&dest)
            .map_err(|e| FileTransferError::PathDenied(e.code()))?;
        let authorized_dir = authorized
            .resolved
            .parent()
            .ok_or(FileTransferError::PathDenied("PATH_NOT_ALLOWLISTED"))?
            .to_path_buf();
        let dir_object = allowlist
            .open_dir(crate::path_policy::PathAccess::Write, &authorized_dir)
            .map_err(|e| FileTransferError::PathDenied(e.code()))?;
        let final_path = authorized.resolved.clone();
        let temp_path = authorized_dir.join(format!(
            ".{}.part-{}",
            manifest.file_name,
            manifest.transfer_id_hex()
        ));
        let mut temp_object = allowlist
            .open_write_file(&temp_path)
            .map_err(|e| FileTransferError::PathDenied(e.code()))?;
        // Verified object only from here: size via the handle.
        temp_object.file_mut().set_len(manifest.file_len)?;
        temp_object.file_mut().seek(SeekFrom::Start(0))?;
        let authorization = ReceiverAuthorization {
            allowlist: allowlist.clone(),
            dest_dir: authorized_dir,
            dest_dir_identity: dir_object.identity(),
            temp_identity: temp_object.identity(),
        };
        Ok(Self {
            bitmap: ConfirmedBitmap::new(manifest.chunk_count()),
            manifest,
            temp_path,
            final_path,
            file: Some(temp_object.into_file()),
            cancelled: false,
            finished: false,
            authorization: Some(authorization),
            hasher: Sha256::new(),
            hashed_prefix: 0,
            hash_dirty: false,
        })
    }

    /// Re-verify the temp object (and destination directory) is
    /// still the authorized object. No-op for unauthenticated
    /// model-test receivers.
    fn verify_objects(&self) -> FileTransferResult<()> {
        let Some(auth) = &self.authorization else {
            return Ok(());
        };
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| FileTransferError::Io("receiver file handle is gone".to_string()))?;
        auth.allowlist
            .verify_opened_at(
                crate::path_policy::PathAccess::Write,
                file,
                Some(auth.temp_identity),
                Some(&self.temp_path),
            )
            .map_err(|e| FileTransferError::PathDenied(e.code()))?;
        // Destination directory must still be the same object: a
        // swapped directory would redirect the final rename.
        match crate::path_policy::identity_at(&auth.dest_dir) {
            Some(identity) if identity == auth.dest_dir_identity => Ok(()),
            _ => Err(FileTransferError::PathDenied("PATH_OBJECT_MISMATCH")),
        }
    }

    /// Destination directory + temp/final identities captured at
    /// construction (authorized receivers only).
    pub fn authorized_target(
        &self,
    ) -> Option<(
        &Path,
        crate::path_policy::FileIdentity,
        crate::path_policy::FileIdentity,
    )> {
        self.authorization.as_ref().map(|auth| {
            (
                auth.dest_dir.as_path(),
                auth.dest_dir_identity,
                auth.temp_identity,
            )
        })
    }

    /// The manifest this receiver is fulfilling.
    pub const fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Temp file path (removed on cancel / drop / successful finish).
    pub fn temp_path(&self) -> &Path {
        &self.temp_path
    }

    /// Final destination path (only exists after a successful finish).
    pub fn final_path(&self) -> &Path {
        &self.final_path
    }

    /// Current confirmed-chunk bitmap.
    pub const fn confirmed(&self) -> &ConfirmedBitmap {
        &self.bitmap
    }

    /// Whether the transfer was cancelled.
    pub const fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    /// Whether the transfer finished successfully.
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// Validate and write one chunk. The chunk's length and SHA-256
    /// must match the manifest entry; a duplicate of an already
    /// confirmed chunk with matching bytes is accepted idempotently
    /// (returns `Ok(false)` — no rewrite, no state change). Returns
    /// `Ok(true)` when the chunk is newly confirmed.
    pub fn write_chunk(&mut self, index: u32, data: &[u8]) -> FileTransferResult<bool> {
        if self.cancelled {
            return Err(FileTransferError::Cancelled);
        }
        if self.finished {
            return Err(FileTransferError::AlreadyFinished);
        }
        let total = self.manifest.chunk_count();
        if index >= total {
            return Err(FileTransferError::ChunkOutOfRange { index, total });
        }
        let entry = self.manifest.chunks[index as usize];
        if data.len() != entry.len as usize {
            return Err(FileTransferError::ChunkLengthMismatch {
                index,
                expected: entry.len,
                actual: data.len(),
            });
        }
        if sha256_of(data) != entry.sha256 {
            return Err(FileTransferError::HashMismatch {
                index,
                expected_hex: sha256_hex(&entry.sha256),
                actual_hex: sha256_hex(&sha256_of(data)),
            });
        }
        if self.bitmap.is_confirmed(index) {
            return Ok(false);
        }
        // Object re-verification before any byte lands (P0-16).
        self.verify_objects()?;
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| FileTransferError::Io("receiver file handle is gone".to_string()))?;
        file.seek(SeekFrom::Start(u64::from(index) * CHUNK_SIZE as u64))?;
        file.write_all(data)?;
        file.flush()?;
        self.bitmap.set(index);
        self.advance_hash_prefix(index, data)?;
        Ok(true)
    }

    /// Feed newly contiguous confirmed chunks into the incremental
    /// whole-file hasher. The just-written chunk's bytes are used
    /// directly; earlier out-of-order chunks are read back once
    /// through the same verified handle when the prefix reaches
    /// them. Total read-back over a transfer is bounded by the
    /// out-of-order span, never the whole file per finish.
    fn advance_hash_prefix(&mut self, written: u32, data: &[u8]) -> FileTransferResult<()> {
        if self.hash_dirty {
            return Ok(());
        }
        while self.hashed_prefix < self.manifest.chunk_count()
            && self.bitmap.is_confirmed(self.hashed_prefix)
        {
            let index = self.hashed_prefix;
            if index == written {
                self.hasher.update(data);
            } else {
                let entry = self.manifest.chunks[index as usize];
                let mut buf = vec![0u8; entry.len as usize];
                let file = self.file.as_mut().ok_or_else(|| {
                    FileTransferError::Io("receiver file handle is gone".to_string())
                })?;
                file.seek(SeekFrom::Start(u64::from(index) * CHUNK_SIZE as u64))?;
                file.read_exact(&mut buf)?;
                // The bytes read back must still be the verified
                // chunk; a mismatch means the temp object changed
                // under us — fail closed instead of hashing foreign
                // bytes into the whole-file digest.
                if sha256_of(&buf) != entry.sha256 {
                    self.hash_dirty = true;
                    return Ok(());
                }
                self.hasher.update(&buf);
            }
            self.hashed_prefix += 1;
        }
        Ok(())
    }

    /// Resume re-verification (P0-17): a confirmed bit is a claim,
    /// not proof. Re-read every confirmed chunk from the temp
    /// object and re-hash it; chunks that no longer match are
    /// un-confirmed so resume re-requests them instead of
    /// impersonating verified data. Returns invalidated indices.
    pub fn reverify_confirmed(&mut self) -> FileTransferResult<Vec<u32>> {
        if self.cancelled {
            return Err(FileTransferError::Cancelled);
        }
        if self.finished {
            return Err(FileTransferError::AlreadyFinished);
        }
        self.verify_objects()?;
        let mut invalidated = Vec::new();
        for index in 0..self.manifest.chunk_count() {
            if !self.bitmap.is_confirmed(index) {
                continue;
            }
            let entry = self.manifest.chunks[index as usize];
            let mut buf = vec![0u8; entry.len as usize];
            let file = self
                .file
                .as_mut()
                .ok_or_else(|| FileTransferError::Io("receiver file handle is gone".to_string()))?;
            file.seek(SeekFrom::Start(u64::from(index) * CHUNK_SIZE as u64))?;
            let ok = file.read_exact(&mut buf).is_ok() && sha256_of(&buf) == entry.sha256;
            if !ok {
                self.bitmap.clear(index);
                if index < self.hashed_prefix {
                    // The incremental digest already consumed bytes
                    // that no longer verify; it cannot be unwound.
                    self.hash_dirty = true;
                }
                invalidated.push(index);
            }
        }
        Ok(invalidated)
    }

    /// Cancel the transfer immediately: further writes are refused
    /// and the temp file is removed. Idempotent. For authorized
    /// receivers the temp path is removed only while it still
    /// names the authorized temp object — a swapped-in file is
    /// never deleted by cancel.
    pub fn cancel(&mut self) {
        if self.finished {
            return;
        }
        self.cancelled = true;
        self.file = None;
        self.remove_temp_if_ours();
    }

    fn remove_temp_if_ours(&self) {
        match &self.authorization {
            Some(auth) => {
                if crate::path_policy::identity_at(&self.temp_path) == Some(auth.temp_identity) {
                    let _ = std::fs::remove_file(&self.temp_path);
                }
            }
            None => {
                let _ = std::fs::remove_file(&self.temp_path);
            }
        }
    }

    /// Finish the transfer: requires every chunk confirmed, then
    /// streams the temp file back and compares its whole-file
    /// SHA-256 with the manifest before atomically renaming the
    /// temp file to the final name. On a hash mismatch the temp
    /// file is removed and the destination is left untouched.
    /// Returns the verified whole-file SHA-256.
    pub fn finish(&mut self) -> FileTransferResult<[u8; 32]> {
        if self.cancelled {
            return Err(FileTransferError::Cancelled);
        }
        if self.finished {
            return Err(FileTransferError::AlreadyFinished);
        }
        let total = self.manifest.chunk_count();
        let confirmed = self.bitmap.confirmed_count();
        if confirmed != total {
            return Err(FileTransferError::IncompleteTransfer { confirmed, total });
        }
        // Object re-verification before the rename (P0-16): temp
        // object and destination directory must still be the
        // authorized objects.
        self.verify_objects()?;
        // Whole-file digest: the incremental prefix hasher already
        // consumed every chunk's verified bytes exactly once
        // (P1-04), so finish does not re-read the temp file. Only
        // a dirty prefix (resume invalidation / read-back mismatch)
        // falls back to streaming through the verified handle —
        // never re-opening by path (a path swap must not substitute
        // hashed bytes). Object identity was re-verified above.
        let actual = if !self.hash_dirty && self.hashed_prefix == total {
            let digest: [u8; 32] = self.hasher.clone().finalize().into();
            digest
        } else {
            let file = self
                .file
                .as_mut()
                .ok_or_else(|| FileTransferError::Io("receiver file handle is gone".to_string()))?;
            file.seek(SeekFrom::Start(0))?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; CHUNK_SIZE];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let digest: [u8; 32] = hasher.finalize().into();
            digest
        };
        if actual != self.manifest.file_sha256 {
            self.file = None;
            self.remove_temp_if_ours();
            return Err(FileTransferError::FileHashMismatch {
                expected_hex: sha256_hex(&self.manifest.file_sha256),
                actual_hex: sha256_hex(&actual),
            });
        }
        // Drop the write handle before the rename (Windows-style
        // semantics); the temp object identity is re-checked at
        // the final path immediately after.
        self.file = None;
        std::fs::rename(&self.temp_path, &self.final_path)?;
        if let Some(auth) = &self.authorization {
            // The object now at the final path must be the verified
            // temp object. On mismatch we report and leave the file
            // in place: deleting a possibly foreign object would be
            // worse than leaving it for the owner to inspect.
            if crate::path_policy::identity_at(&self.final_path) != Some(auth.temp_identity) {
                self.cancelled = true;
                return Err(FileTransferError::PathDenied("PATH_OBJECT_MISMATCH"));
            }
        }
        self.finished = true;
        Ok(actual)
    }
}

impl Drop for FileReceiver {
    fn drop(&mut self) {
        if !self.finished {
            self.remove_temp_if_ours();
        }
    }
}

/// Stream a file's SHA-256 in one-chunk buffers (bounded memory).
pub fn stream_file_sha256(path: &Path) -> FileTransferResult<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; CHUNK_SIZE];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Symlink creation, Unix/Windows equivalent (see
    /// docs/PLATFORM-TEST-DIFF.md). Hard-fails if the platform
    /// refuses; never silently skips.
    #[cfg(any(unix, windows))]
    fn make_symlink(target: &std::path::Path, link: &std::path::Path, is_dir: bool) {
        #[cfg(unix)]
        {
            let _ = is_dir;
            std::os::unix::fs::symlink(target, link).unwrap();
        }
        #[cfg(windows)]
        {
            if is_dir {
                std::os::windows::fs::symlink_dir(target, link).unwrap();
            } else {
                std::os::windows::fs::symlink_file(target, link).unwrap();
            }
        }
    }

    fn pattern_bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31 + 7) % 256) as u8).collect()
    }

    fn manifest_for(data: &[u8], name: &str) -> Manifest {
        let (file_sha256, chunks) = chunk_data(data);
        Manifest::new([0xabu8; 16], name, data.len() as u64, file_sha256, chunks).unwrap()
    }

    #[test]
    fn chunk_size_is_fixed_32kib() {
        assert_eq!(CHUNK_SIZE, 32_768);
        assert_eq!(CHUNK_SIZE_U32, 32_768);
    }

    #[test]
    fn empty_file_has_zero_chunks_and_empty_sha256() {
        let (file_sha256, chunks) = chunk_data(&[]);
        assert!(chunks.is_empty());
        assert_eq!(file_sha256, sha256_of(&[]));
        let manifest = manifest_for(&[], "empty.bin");
        assert_eq!(manifest.chunk_count(), 0);
        assert_eq!(manifest.encode().len(), 23 + 9 + 48);
        let decoded = Manifest::decode(&manifest.encode()).unwrap();
        assert_eq!(decoded, manifest);
    }

    #[test]
    fn exactly_one_chunk_boundary() {
        let data = pattern_bytes(CHUNK_SIZE);
        let (file_sha256, chunks) = chunk_data(&data);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].len, CHUNK_SIZE_U32);
        assert_eq!(chunks[0].sha256, sha256_of(&data));
        let manifest = manifest_for(&data, "one.bin");
        assert_eq!(Manifest::decode(&manifest.encode()).unwrap(), manifest);
        assert_eq!(file_sha256, sha256_of(&data));
    }

    #[test]
    fn cross_chunk_boundary_and_partial_last_chunk() {
        // 32769 bytes: chunk 0 full, chunk 1 a single byte.
        let data = pattern_bytes(CHUNK_SIZE + 1);
        let (_, chunks) = chunk_data(&data);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len, CHUNK_SIZE_U32);
        assert_eq!(chunks[1].len, 1);
        // 70000 bytes: two full chunks + a 4432-byte tail.
        let data = pattern_bytes(70_000);
        let (_, chunks) = chunk_data(&data);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[2].len, 70_000 - 2 * CHUNK_SIZE as u32);
        let manifest = manifest_for(&data, "tail.bin");
        assert_eq!(Manifest::decode(&manifest.encode()).unwrap(), manifest);
    }

    #[test]
    fn manifest_round_trip_preserves_every_field() {
        let data = pattern_bytes(100_000);
        let manifest = manifest_for(&data, "round.bin");
        let decoded = Manifest::decode(&manifest.encode()).unwrap();
        assert_eq!(decoded, manifest);
        assert_eq!(decoded.transfer_id, [0xabu8; 16]);
        assert_eq!(decoded.file_sha256, sha256_of(&data));
    }

    #[test]
    fn manifest_decode_rejects_truncation_and_bad_magic() {
        let data = pattern_bytes(1000);
        let manifest = manifest_for(&data, "x.bin");
        let encoded = manifest.encode();
        assert!(Manifest::decode(&encoded[..encoded.len() - 1]).is_err());
        assert!(Manifest::decode(&encoded[..10]).is_err());
        let mut bad = encoded.clone();
        bad[0] = b'X';
        assert!(Manifest::decode(&bad).is_err());
        let mut bad_version = encoded.clone();
        bad_version[4] = 2;
        assert!(Manifest::decode(&bad_version).is_err());
    }

    #[test]
    fn manifest_decode_rejects_wrong_chunk_size_and_count() {
        let data = pattern_bytes(1000);
        let manifest = manifest_for(&data, "x.bin");
        let mut encoded = manifest.encode();
        // chunk_size field sits right after file_sha256:
        // 23 + 5 (name "x.bin") + 8 + 32 = 68.
        let name_len = 5usize;
        let cs_off = 23 + name_len + 8 + 32;
        encoded[cs_off..cs_off + 4].copy_from_slice(&16_384u32.to_be_bytes());
        assert!(Manifest::decode(&encoded).is_err());
        let mut encoded = manifest.encode();
        let cc_off = cs_off + 4;
        encoded[cc_off..cc_off + 4].copy_from_slice(&99u32.to_be_bytes());
        assert!(Manifest::decode(&encoded).is_err());
    }

    #[test]
    fn manifest_decode_rejects_tampered_chunk_hash() {
        let data = pattern_bytes(70_000);
        let manifest = manifest_for(&data, "x.bin");
        let mut encoded = manifest.encode();
        // Flip a byte inside chunk 0's hash (first chunk entry starts
        // after the 48-byte fixed tail).
        let off = 23 + 5 + 48 + 4;
        encoded[off] ^= 0xff;
        let decoded = Manifest::decode(&encoded).unwrap();
        assert_ne!(decoded.chunks[0].sha256, manifest.chunks[0].sha256);
        // The tampered manifest no longer matches the real data: a
        // receiver fed the real chunk 0 must refuse it.
        let dir = std::env::temp_dir().join(format!("qfcore-s05-tamper-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut receiver = FileReceiver::new(decoded, &dir).unwrap();
        let chunk0 = &data[..CHUNK_SIZE];
        assert!(matches!(
            receiver.write_chunk(0, chunk0),
            Err(FileTransferError::HashMismatch { .. })
        ));
        // A refused chunk leaves no state: chunk 0 stays
        // unconfirmed and the receiver stays usable (the temp file
        // is only removed on cancel / drop / finish, never on a
        // single refused chunk).
        assert!(!receiver.confirmed().is_confirmed(0));
        assert!(receiver.temp_path().exists());
        let temp_path = receiver.temp_path().to_path_buf();
        drop(receiver);
        assert!(!temp_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_name_validation_rejects_paths() {
        for bad in ["", ".", "..", "a/b", "a\\b", "/abs", "a\0b", "a\nb"] {
            assert!(
                validate_file_name(bad).is_err(),
                "name {bad:?} must be rejected"
            );
        }
        for good in ["a.bin", "a..b", "report-2026.txt", "x"] {
            assert!(validate_file_name(good).is_ok(), "name {good:?} must pass");
        }
        let long = "a".repeat(256);
        assert!(validate_file_name(&long).is_err());
        assert!(validate_file_name(&"a".repeat(255)).is_ok());
    }

    #[test]
    fn confirmed_bitmap_round_trip_and_missing() {
        let mut bitmap = ConfirmedBitmap::new(3);
        assert!(!bitmap.is_complete());
        assert_eq!(bitmap.missing(), vec![0, 1, 2]);
        bitmap.set(1);
        assert_eq!(bitmap.confirmed_count(), 1);
        assert_eq!(bitmap.missing(), vec![0, 2]);
        let decoded = ConfirmedBitmap::decode(&bitmap.encode()).unwrap();
        assert_eq!(decoded, bitmap);
        bitmap.set(0);
        bitmap.set(2);
        assert!(bitmap.is_complete());
        // Empty transfer: complete by definition.
        assert!(ConfirmedBitmap::new(0).is_complete());
        // A bitmap byte with bits set beyond `total` is malformed;
        // a clean empty bitmap for total=1 decodes fine.
        assert!(ConfirmedBitmap::decode(&[0, 0, 0, 1, 0x02]).is_err());
        assert!(ConfirmedBitmap::decode(&[0, 0, 0, 1, 0]).is_ok());
        assert!(ConfirmedBitmap::decode(&[0, 0, 0, 1]).is_err());
        assert!(ConfirmedBitmap::decode(&[0, 0, 0, 1, 0, 0]).is_err());
    }

    #[test]
    fn receiver_writes_and_finishes_atomically() {
        let dir = std::env::temp_dir().join(format!("qfcore-s05-recv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = pattern_bytes(70_000);
        let manifest = manifest_for(&data, "recv.bin");
        let mut receiver = FileReceiver::new(manifest.clone(), &dir).unwrap();
        assert!(receiver.temp_path().exists());
        assert!(!receiver.final_path().exists());
        // Out-of-order writes are fine: chunk 2 first.
        assert!(receiver.write_chunk(2, &data[2 * CHUNK_SIZE..]).unwrap());
        assert!(receiver.write_chunk(0, &data[..CHUNK_SIZE]).unwrap());
        // Duplicate identical chunk: accepted, no state change.
        assert!(!receiver.write_chunk(0, &data[..CHUNK_SIZE]).unwrap());
        // Wrong bytes for chunk 1: refused, bitmap unchanged.
        let mut wrong = data[CHUNK_SIZE..2 * CHUNK_SIZE].to_vec();
        wrong[0] ^= 0xff;
        assert!(matches!(
            receiver.write_chunk(1, &wrong),
            Err(FileTransferError::HashMismatch { .. })
        ));
        assert!(!receiver.confirmed().is_confirmed(1));
        assert!(receiver
            .write_chunk(1, &data[CHUNK_SIZE..2 * CHUNK_SIZE])
            .unwrap());
        assert!(receiver.confirmed().is_complete());
        let digest = receiver.finish().unwrap();
        assert_eq!(digest, sha256_of(&data));
        assert!(!receiver.temp_path().exists());
        assert!(receiver.final_path().exists());
        assert_eq!(std::fs::read(receiver.final_path()).unwrap(), data);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn receiver_cancel_removes_temp_file_and_refuses_writes() {
        let dir = std::env::temp_dir().join(format!("qfcore-s05-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = pattern_bytes(70_000);
        let manifest = manifest_for(&data, "cancel.bin");
        let mut receiver = FileReceiver::new(manifest, &dir).unwrap();
        receiver.write_chunk(0, &data[..CHUNK_SIZE]).unwrap();
        receiver.cancel();
        assert!(!receiver.temp_path().exists());
        assert!(!receiver.final_path().exists());
        assert_eq!(
            receiver.write_chunk(1, &data[CHUNK_SIZE..2 * CHUNK_SIZE]),
            Err(FileTransferError::Cancelled)
        );
        assert!(matches!(
            receiver.finish(),
            Err(FileTransferError::Cancelled)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn receiver_drop_without_finish_removes_temp_file() {
        let dir = std::env::temp_dir().join(format!("qfcore-s05-drop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = pattern_bytes(1000);
        let manifest = manifest_for(&data, "drop.bin");
        let temp_path;
        {
            let mut receiver = FileReceiver::new(manifest, &dir).unwrap();
            temp_path = receiver.temp_path().to_path_buf();
            receiver.write_chunk(0, &data).unwrap();
            assert!(temp_path.exists());
        }
        assert!(!temp_path.exists());
        assert!(!dir.join("drop.bin").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn receiver_finish_refuses_incomplete_transfer() {
        let dir =
            std::env::temp_dir().join(format!("qfcore-s05-incomplete-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = pattern_bytes(70_000);
        let manifest = manifest_for(&data, "inc.bin");
        let mut receiver = FileReceiver::new(manifest, &dir).unwrap();
        receiver.write_chunk(0, &data[..CHUNK_SIZE]).unwrap();
        assert!(matches!(
            receiver.finish(),
            Err(FileTransferError::IncompleteTransfer {
                confirmed: 1,
                total: 3
            })
        ));
        assert!(!receiver.final_path().exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_file_receiver_finishes_with_empty_final_file() {
        let dir = std::env::temp_dir().join(format!("qfcore-s05-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = manifest_for(&[], "empty.bin");
        let mut receiver = FileReceiver::new(manifest, &dir).unwrap();
        assert!(receiver.confirmed().is_complete());
        let digest = receiver.finish().unwrap();
        assert_eq!(digest, sha256_of(&[]));
        assert_eq!(std::fs::read(receiver.final_path()).unwrap().len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn authorized_receiver_enforces_write_allowlist() {
        use crate::path_policy::PathAllowlist;
        let base =
            std::env::temp_dir().join(format!("qfcore-s05-allowlist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let inside = base.join("inside");
        let outside = base.join("outside");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let allowlist = PathAllowlist::new(&[], std::slice::from_ref(&inside)).unwrap();
        let data = pattern_bytes(100);
        // Denied: no temp/final file side effects outside the root.
        let manifest = manifest_for(&data, "ok.bin");
        assert!(matches!(
            FileReceiver::new_authorized(manifest, &outside, &allowlist),
            Err(FileTransferError::PathDenied("PATH_NOT_ALLOWLISTED"))
        ));
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
        // Allowed inside the write root, end to end.
        let manifest = manifest_for(&data, "ok.bin");
        let mut receiver = FileReceiver::new_authorized(manifest, &inside, &allowlist).unwrap();
        receiver.write_chunk(0, &data).unwrap();
        receiver.finish().unwrap();
        assert_eq!(std::fs::read(inside.join("ok.bin")).unwrap(), data);
        // Reserved Windows name is not a bare file name.
        assert!(validate_file_name("NUL.txt").is_err());
        assert!(validate_file_name("file.txt:hidden").is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn authorized_receiver_planted_temp_symlink_denied_outside_untouched() {
        use crate::path_policy::PathAllowlist;
        let base = std::env::temp_dir().join(format!("qfcore-p016-planted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let inside = base.join("inside");
        let outside = base.join("outside");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("victim.bin"), b"victim").unwrap();
        let allowlist = PathAllowlist::new(&[], std::slice::from_ref(&inside)).unwrap();
        let data = pattern_bytes(100);
        let manifest = manifest_for(&data, "ok.bin");
        // Attacker pre-plants the temp name as a symlink outside.
        let temp_name = format!(".ok.bin.part-{}", manifest.transfer_id_hex());
        make_symlink(&outside.join("victim.bin"), &inside.join(&temp_name), false);
        assert!(matches!(
            FileReceiver::new_authorized(manifest, &inside, &allowlist),
            Err(FileTransferError::PathDenied(_))
        ));
        assert_eq!(
            std::fs::read(outside.join("victim.bin")).unwrap(),
            b"victim",
            "outside file must not be truncated or written"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn authorized_receiver_swapped_temp_object_denied_at_finish() {
        use crate::path_policy::PathAllowlist;
        let base = std::env::temp_dir().join(format!("qfcore-p016-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let inside = base.join("inside");
        std::fs::create_dir_all(&inside).unwrap();
        let allowlist = PathAllowlist::new(&[], std::slice::from_ref(&inside)).unwrap();
        let data = pattern_bytes(70_000);
        let manifest = manifest_for(&data, "swap.bin");
        let mut receiver = FileReceiver::new_authorized(manifest, &inside, &allowlist).unwrap();
        for index in 0..3u32 {
            let start = index as usize * CHUNK_SIZE;
            let end = (start + CHUNK_SIZE).min(data.len());
            receiver.write_chunk(index, &data[start..end]).unwrap();
        }
        // Swap the temp object for a different in-root file after
        // all chunks confirmed: finish must deny, final must not
        // appear, and the swapped-in file must not be deleted.
        let temp_path = receiver.temp_path().to_path_buf();
        std::fs::rename(&temp_path, inside.join("orig.part")).unwrap();
        std::fs::write(&temp_path, b"attacker").unwrap();
        assert!(matches!(
            receiver.finish(),
            Err(FileTransferError::PathDenied("PATH_OBJECT_MISMATCH"))
        ));
        assert!(!inside.join("swap.bin").exists());
        assert_eq!(std::fs::read(&temp_path).unwrap(), b"attacker");
        drop(receiver);
        assert_eq!(
            std::fs::read(&temp_path).unwrap(),
            b"attacker",
            "drop must not delete a swapped-in foreign file"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn reverify_confirmed_invalidates_tampered_chunk() {
        let dir = std::env::temp_dir().join(format!("qfcore-p017-reverify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = pattern_bytes(70_000);
        let manifest = manifest_for(&data, "reverify.bin");
        let mut receiver = FileReceiver::new(manifest, &dir).unwrap();
        receiver.write_chunk(0, &data[..CHUNK_SIZE]).unwrap();
        receiver
            .write_chunk(1, &data[CHUNK_SIZE..2 * CHUNK_SIZE])
            .unwrap();
        assert_eq!(receiver.reverify_confirmed().unwrap(), Vec::<u32>::new());
        // Tamper with stored chunk 1 behind the receiver's back:
        // the confirmed bit must not impersonate verified data.
        {
            let mut raw = std::fs::OpenOptions::new()
                .write(true)
                .open(receiver.temp_path())
                .unwrap();
            raw.seek(SeekFrom::Start(CHUNK_SIZE as u64)).unwrap();
            raw.write_all(b"XXXX").unwrap();
        }
        assert_eq!(receiver.reverify_confirmed().unwrap(), vec![1]);
        assert!(!receiver.confirmed().is_confirmed(1));
        assert!(receiver.confirmed().is_confirmed(0));
        // Re-sending the real chunk re-confirms it.
        receiver
            .write_chunk(1, &data[CHUNK_SIZE..2 * CHUNK_SIZE])
            .unwrap();
        assert!(receiver.confirmed().is_confirmed(1));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

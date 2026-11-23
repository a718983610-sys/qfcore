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
//!   chunk_size: u32 = 32,768, chunks: per-chunk hash list,
//!   manifest_sha256: [u8; 32] }` — the manifest digest is
//!   `SHA-256(concat over chunks in index order:
//!   U32_BE(index) || sha256[32] || U32_BE(len))`
//!   (FILE-TRANSFER-v1 §2.2; empty file → `SHA-256("")`). It covers
//!   only the chunk list; `decode` rejects the whole manifest when
//!   it does not match, so a tampered chunk hash is refused before
//!   any receiver context is built.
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
//! manifest_sha256 [u8; 32] — SHA-256 over the chunk list exactly as
//!                encoded above, in index order (FILE-TRANSFER-v1
//!                §2.2). Trailing field, so `decode` verifies it
//!                after validating every chunk entry.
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
//! Manifest paging (Sprint 06 P0-4, FILE-TRANSFER-v1 §2.3 / §14 D-05):
//! a manifest too large for one frame is split into a header
//! ([`ManifestHeader`]) plus pages ([`ManifestPage`]). Each page
//! carries at most [`MANIFEST_PAGE_ENTRIES`] chunk entries (1,024),
//! so an encoded page is at most [`MANIFEST_PAGE_MAX_ENCODED`] bytes
//! (40,997) — far under the frozen 1 MiB single-frame ceiling
//! (`frame::MAX_MESSAGE_BYTES`); the ceiling itself is unchanged.
//! Page boundaries are canonical (`page_index == start_index /
//! MANIFEST_PAGE_ENTRIES`), pages may arrive out of order, a
//! duplicate page with identical bytes is accepted idempotently, and
//! a duplicate with different bytes rejects the whole manifest.
//! [`ManifestAssembler`] collects header + pages and only yields a
//! [`Manifest`] once every page is present and the recomputed
//! `manifest_sha256` matches the header. The single-blob
//! [`Manifest::encode`] / [`Manifest::decode`] format is unchanged:
//! paging is a second way to move the same chunk list, not a new
//! manifest format.
//!
//! Cancellation: [`FileReceiver::cancel`] stops the transfer at
//! once and removes the temp file, so no half-written file remains.
//! Dropping a receiver that never finished does the same cleanup.
//! [`FileReceiver::finish`] only renames the temp file to its final
//! name after every chunk is confirmed and the streamed whole-file
//! SHA-256 matches the manifest; the rename is atomic within one
//! directory, so the destination never observes a partial file.
//!
//! This module performs no authorization and no path-policy check:
//! capability (`file.read` / `file.write`) and allow-listed
//! destination directories are the P0-3 line's job. Callers must
//! validate the destination directory before constructing a
//! receiver, and must never pass an unvalidated `file_name` —
//! `validate_file_name` rejects every name containing a path
//! separator, `..`, or a NUL / control character.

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

/// Maximum chunk entries carried in one manifest page (Sprint 06
/// P0-4, FILE-TRANSFER-v1 §2.3 / §14 D-05). One entry encodes to
/// 40 bytes, so a full page is 40,960 bytes of entries plus a
/// 37-byte fixed header — 40,997 bytes total, far under the frozen
/// 1 MiB single-frame ceiling. A 1 GiB file (32,768 chunks) needs
/// 32 pages; the largest transfer (`MAX_CHUNKS` chunks) needs
/// 1,024 pages.
pub const MANIFEST_PAGE_ENTRIES: u32 = 1_024;

/// Encoded size of a full manifest page: fixed 37-byte header
/// (magic 4 + version 1 + transfer_id 16 + chunk_count 4 +
/// page_index 4 + start_index 4 + entry_count 4) plus
/// `MANIFEST_PAGE_ENTRIES` entries of 40 bytes each.
/// Always under [`MAX_MESSAGE_BYTES`] (1 MiB); see the unit test
/// `manifest_page_size_bound_is_under_one_mib`.
pub const MANIFEST_PAGE_MAX_ENCODED: usize = 37 + MANIFEST_PAGE_ENTRIES as usize * 40;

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

/// One fresh random 16-byte transfer id.
///
/// Reads the OS CSPRNG (`/dev/urandom`); if that is unavailable,
/// falls back to a time-seeded xorshift (same fallback shape as
/// `handshake::random_challenge` — the fallback is NOT production
/// randomness and must not be relied on where the OS CSPRNG works).
pub fn random_transfer_id() -> [u8; 16] {
    if let Ok(mut file) = File::open("/dev/urandom") {
        let mut id = [0u8; 16];
        if file.read_exact(&mut id).is_ok() {
            return id;
        }
    }
    let mut state = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15)
        ^ (std::process::id() as u64).wrapping_mul(0x9E37_79B9);
    let mut id = [0u8; 16];
    for chunk in id.as_chunks_mut::<8>().0 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        chunk.copy_from_slice(&state.to_be_bytes());
    }
    id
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
    /// Underlying I/O error (message only, no path contents beyond
    /// what the OS error already carries).
    Io(String),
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

/// Manifest digest (FILE-TRANSFER-v1 §2.2): SHA-256 over the chunk
/// list, each entry in index order as `U32_BE(index) || sha256[32]
/// || U32_BE(len)`. Empty chunk list → `SHA-256("")`.
pub fn compute_manifest_sha256(chunks: &[Chunk]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for chunk in chunks {
        hasher.update(chunk.index.to_be_bytes());
        hasher.update(chunk.sha256);
        hasher.update(chunk.len.to_be_bytes());
    }
    hasher.finalize().into()
}

/// Transfer manifest: identity, file identity, and the per-chunk
/// hash list. `chunk_size` is always [`CHUNK_SIZE_U32`].
/// `manifest_sha256` is computed from `chunks` by [`Manifest::new`]
/// (never supplied by the caller) and verified by [`Manifest::decode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub transfer_id: [u8; 16],
    pub file_name: String,
    pub file_len: u64,
    pub file_sha256: [u8; 32],
    pub chunk_size: u32,
    pub chunks: Vec<Chunk>,
    pub manifest_sha256: [u8; 32],
}

impl Manifest {
    /// Build a manifest from already-computed hashes. Validates the
    /// file name, the chunk list shape (sequential indices, lengths
    /// summing to `file_len`, last-chunk rule), and the chunk-count
    /// bound. The manifest digest is computed from `chunks` here
    /// (FILE-TRANSFER-v1 §2.2), never taken from the caller.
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
        let manifest_sha256 = compute_manifest_sha256(&chunks);
        Ok(Self {
            transfer_id,
            file_name: file_name.to_string(),
            file_len,
            file_sha256,
            chunk_size: CHUNK_SIZE_U32,
            chunks,
            manifest_sha256,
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
            random_transfer_id(),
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
    pub fn from_file(path: &Path, file_name: &str) -> FileTransferResult<Self> {
        validate_file_name(file_name)?;
        let mut file = File::open(path)?;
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
        Self::new(
            random_transfer_id(),
            file_name,
            file_len,
            file_sha256,
            chunks,
        )
    }

    /// Number of chunks in this manifest.
    pub fn chunk_count(&self) -> u32 {
        self.chunks.len() as u32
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
            4 + 1 + 16 + 2 + self.file_name.len() + 8 + 32 + 4 + 4 + self.chunks.len() * 40 + 32,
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
        out.extend_from_slice(&self.manifest_sha256);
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
        // chunk, plus the trailing 32-byte manifest digest (§2.2).
        // The total length must match exactly, which bounds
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
        let expected_total = after_name + 48 + chunk_count as usize * 40 + 32;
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
        // Manifest digest (FILE-TRANSFER-v1 §2.2): trailing 32 bytes.
        // A tampered chunk hash (or a tampered digest) fails here, so
        // the whole manifest is rejected before any receiver context
        // is built.
        let mut manifest_sha256 = [0u8; 32];
        manifest_sha256.copy_from_slice(&bytes[pos..pos + 32]);
        if manifest_sha256 != compute_manifest_sha256(&chunks) {
            return Err(invalid("manifest_sha256 does not match the chunk list"));
        }
        Ok(Self {
            transfer_id,
            file_name,
            file_len,
            file_sha256,
            chunk_size,
            chunks,
            manifest_sha256,
        })
    }

    /// Number of manifest pages this manifest splits into at
    /// [`MANIFEST_PAGE_ENTRIES`] entries per page (0 for an empty
    /// manifest, 1 for up to 1,024 chunks).
    pub fn page_count(&self) -> u32 {
        ManifestPage::page_count_for(self.chunk_count())
    }

    /// Split this manifest into its pages, in page order (page 0
    /// first). The last page may hold fewer than
    /// [`MANIFEST_PAGE_ENTRIES`] entries; an empty manifest yields
    /// no pages. Pages are self-describing, so the receiver may
    /// accept them in any order (see [`ManifestAssembler`]).
    pub fn pages(&self) -> Vec<ManifestPage> {
        (0..self.page_count())
            .filter_map(|page_index| ManifestPage::from_manifest(self, page_index))
            .collect()
    }

    /// The manifest header for this manifest (FILE-TRANSFER-v1
    /// §2.3 segment 1): identity + file identity + chunk count +
    /// manifest digest, without the chunk list.
    pub fn header(&self) -> ManifestHeader {
        ManifestHeader::from_manifest(self)
    }
}

/// Manifest header (FILE-TRANSFER-v1 §2.3 segment 1): everything a
/// receiver needs to expect pages, without the chunk list itself.
/// Encoded size is at most 358 bytes (file name ≤ 255 bytes), so a
/// header always fits in one frame under the 1 MiB ceiling.
///
/// Byte layout:
/// ```text
/// magic          "QFTH" (4 bytes)
/// version        u8 = 1
/// transfer_id    [u8; 16]
/// file_name_len  u16 BE, 1..=255
/// file_name      UTF-8 bytes (validated by `validate_file_name`)
/// file_len       u64 BE
/// file_sha256    [u8; 32]
/// chunk_size     u32 BE, must be 32768
/// chunk_count    u32 BE, must equal ceil(file_len / 32768)
/// manifest_sha256 [u8; 32] — expected digest of the chunk list
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestHeader {
    pub transfer_id: [u8; 16],
    pub file_name: String,
    pub file_len: u64,
    pub file_sha256: [u8; 32],
    pub chunk_size: u32,
    pub chunk_count: u32,
    pub manifest_sha256: [u8; 32],
}

impl ManifestHeader {
    /// Build the header for a manifest.
    pub fn from_manifest(manifest: &Manifest) -> Self {
        Self {
            transfer_id: manifest.transfer_id,
            file_name: manifest.file_name.clone(),
            file_len: manifest.file_len,
            file_sha256: manifest.file_sha256,
            chunk_size: manifest.chunk_size,
            chunk_count: manifest.chunk_count(),
            manifest_sha256: manifest.manifest_sha256,
        }
    }

    /// Encode the header to its exact byte layout (see type docs).
    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(4 + 1 + 16 + 2 + self.file_name.len() + 8 + 32 + 4 + 4 + 32);
        out.extend_from_slice(b"QFTH");
        out.push(1);
        out.extend_from_slice(&self.transfer_id);
        out.extend_from_slice(&(self.file_name.len() as u16).to_be_bytes());
        out.extend_from_slice(self.file_name.as_bytes());
        out.extend_from_slice(&self.file_len.to_be_bytes());
        out.extend_from_slice(&self.file_sha256);
        out.extend_from_slice(&self.chunk_size.to_be_bytes());
        out.extend_from_slice(&self.chunk_count.to_be_bytes());
        out.extend_from_slice(&self.manifest_sha256);
        out
    }

    /// Decode and validate header bytes. Lengths are checked before
    /// the file name is allocated; `chunk_size` must be 32,768 and
    /// `chunk_count` must match the count implied by `file_len`.
    pub fn decode(bytes: &[u8]) -> FileTransferResult<Self> {
        let invalid = |detail: &str| FileTransferError::InvalidManifest(detail.to_string());
        if bytes.len() < 23 {
            return Err(invalid("manifest header shorter than the fixed header"));
        }
        if &bytes[0..4] != b"QFTH" {
            return Err(invalid("bad manifest header magic"));
        }
        if bytes[4] != 1 {
            return Err(invalid("unsupported manifest header version"));
        }
        let mut transfer_id = [0u8; 16];
        transfer_id.copy_from_slice(&bytes[5..21]);
        let name_len = u16::from_be_bytes([bytes[21], bytes[22]]) as usize;
        if name_len == 0 || name_len > MAX_FILE_NAME_LEN {
            return Err(invalid("file name length out of range"));
        }
        // Fixed tail after the file name: file_len 8 + file_sha256 32
        // + chunk_size 4 + chunk_count 4 + manifest_sha256 32 = 80.
        let after_name = 23 + name_len;
        if bytes.len() != after_name + 80 {
            return Err(invalid(
                "manifest header length does not match its declared fields",
            ));
        }
        let file_name = String::from_utf8(bytes[23..after_name].to_vec())
            .map_err(|_| invalid("file name is not valid UTF-8"))?;
        validate_file_name(&file_name).map_err(|e| match e {
            FileTransferError::InvalidFileName(detail) => invalid(&detail),
            other => other,
        })?;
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
        let mut manifest_sha256 = [0u8; 32];
        manifest_sha256.copy_from_slice(&bytes[after_name + 48..after_name + 80]);
        Ok(Self {
            transfer_id,
            file_name,
            file_len,
            file_sha256,
            chunk_size,
            chunk_count,
            manifest_sha256,
        })
    }
}

/// One manifest page (FILE-TRANSFER-v1 §2.3 segment 2): a contiguous
/// run of chunk entries from one manifest. Page boundaries are
/// canonical: page `p` starts at `p * MANIFEST_PAGE_ENTRIES` and
/// holds up to that many entries; the last page may be partial.
/// Pages carry the transfer id and total chunk count so a page can
/// never be mistaken for part of another transfer.
///
/// Byte layout:
/// ```text
/// magic          "QFTP" (4 bytes)
/// version        u8 = 1
/// transfer_id    [u8; 16]
/// chunk_count    u32 BE (total chunks of the transfer)
/// page_index     u32 BE
/// start_index    u32 BE (= page_index * MANIFEST_PAGE_ENTRIES)
/// entry_count    u32 BE, 1..=MANIFEST_PAGE_ENTRIES
/// per entry:     index u32 BE, sha256 [u8; 32], len u32 BE
/// ```
/// Encoded size is at most [`MANIFEST_PAGE_MAX_ENCODED`] bytes
/// (40,997), under the frozen 1 MiB frame ceiling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestPage {
    pub transfer_id: [u8; 16],
    pub chunk_count: u32,
    pub page_index: u32,
    pub start_index: u32,
    pub chunks: Vec<Chunk>,
}

impl ManifestPage {
    /// Number of pages for a transfer of `chunk_count` chunks
    /// (0 when there are no chunks).
    pub fn page_count_for(chunk_count: u32) -> u32 {
        chunk_count.div_ceil(MANIFEST_PAGE_ENTRIES)
    }

    /// Build page `page_index` of a manifest. Returns `None` when
    /// `page_index` is out of range (including for an empty
    /// manifest, which has no pages).
    pub fn from_manifest(manifest: &Manifest, page_index: u32) -> Option<Self> {
        let total = manifest.chunk_count();
        if page_index >= Self::page_count_for(total) {
            return None;
        }
        let start = page_index * MANIFEST_PAGE_ENTRIES;
        let end = (start + MANIFEST_PAGE_ENTRIES).min(total);
        Some(Self {
            transfer_id: manifest.transfer_id,
            chunk_count: total,
            page_index,
            start_index: start,
            chunks: manifest.chunks[start as usize..end as usize].to_vec(),
        })
    }

    /// Number of chunk entries in this page.
    pub fn entry_count(&self) -> u32 {
        self.chunks.len() as u32
    }

    /// Encode the page to its exact byte layout (see type docs).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(37 + self.chunks.len() * 40);
        out.extend_from_slice(b"QFTP");
        out.push(1);
        out.extend_from_slice(&self.transfer_id);
        out.extend_from_slice(&self.chunk_count.to_be_bytes());
        out.extend_from_slice(&self.page_index.to_be_bytes());
        out.extend_from_slice(&self.start_index.to_be_bytes());
        out.extend_from_slice(&(self.chunks.len() as u32).to_be_bytes());
        for chunk in &self.chunks {
            out.extend_from_slice(&chunk.index.to_be_bytes());
            out.extend_from_slice(&chunk.sha256);
            out.extend_from_slice(&chunk.len.to_be_bytes());
        }
        out
    }

    /// Decode and validate page bytes. Every length is checked
    /// before the entry list is allocated; page boundaries must be
    /// canonical, indices sequential from `start_index`, and entry
    /// lengths must follow the chunk rule (full 32 KiB except the
    /// transfer's last chunk, which is 1..=32,768).
    pub fn decode(bytes: &[u8]) -> FileTransferResult<Self> {
        let invalid = |detail: &str| FileTransferError::InvalidManifest(detail.to_string());
        if bytes.len() < 37 {
            return Err(invalid("manifest page shorter than the fixed header"));
        }
        if &bytes[0..4] != b"QFTP" {
            return Err(invalid("bad manifest page magic"));
        }
        if bytes[4] != 1 {
            return Err(invalid("unsupported manifest page version"));
        }
        let mut transfer_id = [0u8; 16];
        transfer_id.copy_from_slice(&bytes[5..21]);
        let chunk_count = u32::from_be_bytes(
            bytes[21..25]
                .try_into()
                .map_err(|_| invalid("chunk_count field unreadable"))?,
        );
        if chunk_count == 0 || chunk_count > MAX_CHUNKS {
            return Err(invalid("chunk_count out of range for a manifest page"));
        }
        let page_index = u32::from_be_bytes(
            bytes[25..29]
                .try_into()
                .map_err(|_| invalid("page_index field unreadable"))?,
        );
        let start_index = u32::from_be_bytes(
            bytes[29..33]
                .try_into()
                .map_err(|_| invalid("start_index field unreadable"))?,
        );
        let entry_count = u32::from_be_bytes(
            bytes[33..37]
                .try_into()
                .map_err(|_| invalid("entry_count field unreadable"))?,
        );
        if entry_count == 0 || entry_count > MANIFEST_PAGE_ENTRIES {
            return Err(invalid("entry_count out of range for a manifest page"));
        }
        // Canonical page boundaries: page p starts at p * 1,024.
        if page_index != start_index / MANIFEST_PAGE_ENTRIES
            || !start_index.is_multiple_of(MANIFEST_PAGE_ENTRIES)
        {
            return Err(invalid("page_index does not match start_index"));
        }
        if page_index >= Self::page_count_for(chunk_count) {
            return Err(invalid("page_index out of range for chunk_count"));
        }
        if start_index
            .checked_add(entry_count)
            .is_none_or(|end| end > chunk_count)
        {
            return Err(invalid("page entries run past chunk_count"));
        }
        let expected_len = 37 + entry_count as usize * 40;
        if bytes.len() != expected_len {
            return Err(invalid(
                "manifest page length does not match its entry_count",
            ));
        }
        let mut chunks = Vec::with_capacity(entry_count as usize);
        let mut pos = 37;
        for i in 0..entry_count {
            let index = u32::from_be_bytes(
                bytes[pos..pos + 4]
                    .try_into()
                    .map_err(|_| invalid("chunk index field unreadable"))?,
            );
            if index != start_index + i {
                return Err(invalid("page chunk indices are not sequential"));
            }
            let mut sha256 = [0u8; 32];
            sha256.copy_from_slice(&bytes[pos + 4..pos + 36]);
            let len = u32::from_be_bytes(
                bytes[pos + 36..pos + 40]
                    .try_into()
                    .map_err(|_| invalid("chunk len field unreadable"))?,
            );
            // Full chunks are 32 KiB; only the transfer's last chunk
            // may be short.
            if index + 1 < chunk_count {
                if len != CHUNK_SIZE_U32 {
                    return Err(invalid("non-final chunk length is not 32768"));
                }
            } else if len == 0 || len > CHUNK_SIZE_U32 {
                return Err(invalid("final chunk length out of range"));
            }
            chunks.push(Chunk { index, sha256, len });
            pos += 40;
        }
        Ok(Self {
            transfer_id,
            chunk_count,
            page_index,
            start_index,
            chunks,
        })
    }
}

/// Receiver-side assembler for a paged manifest (FILE-TRANSFER-v1
/// §2.3): created from a [`ManifestHeader`], fed pages in any
/// order, and only yields a [`Manifest`] once every page is present
/// and the recomputed `manifest_sha256` matches the header.
/// Before that point no chunk may be written and nothing is marked
/// confirmed — the same rule as §2.3 for the single-blob manifest.
/// A page that repeats byte-identical content is accepted
/// idempotently; a page that conflicts with one already held rejects
/// the whole manifest (the caller drops the assembler).
#[derive(Debug)]
pub struct ManifestAssembler {
    header: ManifestHeader,
    pages: Vec<Option<ManifestPage>>,
    received: u32,
}

impl ManifestAssembler {
    /// New assembler for the transfer described by `header`. An
    /// empty manifest (0 pages) is complete immediately.
    pub fn new(header: ManifestHeader) -> Self {
        let page_count = ManifestPage::page_count_for(header.chunk_count) as usize;
        let mut pages = Vec::with_capacity(page_count);
        pages.resize_with(page_count, || None);
        Self {
            header,
            pages,
            received: 0,
        }
    }

    /// The header this assembler is collecting pages for.
    pub const fn header(&self) -> &ManifestHeader {
        &self.header
    }

    /// Total pages expected (0 for an empty manifest).
    pub fn page_count(&self) -> u32 {
        self.pages.len() as u32
    }

    /// Pages received so far.
    pub const fn received_page_count(&self) -> u32 {
        self.received
    }

    /// Page indices not yet received, in order.
    pub fn missing_page_indices(&self) -> Vec<u32> {
        self.pages
            .iter()
            .enumerate()
            .filter(|(_, p)| p.is_none())
            .map(|(i, _)| i as u32)
            .collect()
    }

    /// Whether every page has been received.
    pub fn is_complete(&self) -> bool {
        self.received == self.page_count()
    }

    /// Add one page. Returns `Ok(true)` when this page completes
    /// the set (or the set was already complete and the page is an
    /// identical duplicate), `Ok(false)` while pages are still
    /// missing. A page for another transfer, another chunk count,
    /// or an out-of-range page index is rejected; a conflicting
    /// duplicate (same page index, different bytes) is rejected
    /// and the assembler must be dropped.
    pub fn add_page(&mut self, page: ManifestPage) -> FileTransferResult<bool> {
        let invalid = |detail: &str| FileTransferError::InvalidManifest(detail.to_string());
        if page.transfer_id != self.header.transfer_id {
            return Err(invalid("page transfer_id does not match the header"));
        }
        if page.chunk_count != self.header.chunk_count {
            return Err(invalid("page chunk_count does not match the header"));
        }
        let slot = page.page_index as usize;
        if slot >= self.pages.len() {
            return Err(invalid("page_index out of range for this manifest"));
        }
        match &self.pages[slot] {
            Some(held) if *held == page => Ok(self.is_complete()),
            Some(_) => Err(invalid(
                "conflicting duplicate page: same page_index, different bytes",
            )),
            None => {
                self.pages[slot] = Some(page);
                self.received += 1;
                Ok(self.is_complete())
            }
        }
    }

    /// Build the manifest. Fails while pages are missing, and fails
    /// when the recomputed `manifest_sha256` does not match the
    /// header (a tampered page is caught here at the latest, before
    /// any receiver context is built).
    pub fn finish(self) -> FileTransferResult<Manifest> {
        if !self.is_complete() {
            return Err(FileTransferError::InvalidManifest(format!(
                "manifest pages incomplete: {}/{} received",
                self.received,
                self.page_count()
            )));
        }
        let mut chunks = Vec::with_capacity(self.header.chunk_count as usize);
        for page in self.pages.into_iter().flatten() {
            chunks.extend_from_slice(&page.chunks);
        }
        let manifest = Manifest::new(
            self.header.transfer_id,
            &self.header.file_name,
            self.header.file_len,
            self.header.file_sha256,
            chunks,
        )?;
        if manifest.manifest_sha256 != self.header.manifest_sha256 {
            return Err(FileTransferError::InvalidManifest(
                "manifest_sha256 does not match the header".to_string(),
            ));
        }
        Ok(manifest)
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
pub struct FileReceiver {
    manifest: Manifest,
    temp_path: PathBuf,
    final_path: PathBuf,
    file: Option<File>,
    bitmap: ConfirmedBitmap,
    cancelled: bool,
    finished: bool,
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
        let mut file = File::create(&temp_path)?;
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
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| FileTransferError::Io("receiver file handle is gone".to_string()))?;
        file.seek(SeekFrom::Start(u64::from(index) * CHUNK_SIZE as u64))?;
        file.write_all(data)?;
        file.flush()?;
        self.bitmap.set(index);
        Ok(true)
    }

    /// Cancel the transfer immediately: further writes are refused
    /// and the temp file is removed. Idempotent.
    pub fn cancel(&mut self) {
        if self.finished {
            return;
        }
        self.cancelled = true;
        self.file = None;
        let _ = std::fs::remove_file(&self.temp_path);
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
        // Drop the write handle before re-reading (and before the
        // rename on Windows-style semantics); the temp file stays.
        self.file = None;
        let actual = stream_file_sha256(&self.temp_path)?;
        if actual != self.manifest.file_sha256 {
            let _ = std::fs::remove_file(&self.temp_path);
            return Err(FileTransferError::FileHashMismatch {
                expected_hex: sha256_hex(&self.manifest.file_sha256),
                actual_hex: sha256_hex(&actual),
            });
        }
        std::fs::rename(&self.temp_path, &self.final_path)?;
        self.finished = true;
        Ok(actual)
    }
}

impl Drop for FileReceiver {
    fn drop(&mut self) {
        if !self.finished {
            let _ = std::fs::remove_file(&self.temp_path);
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
    use crate::frame::MAX_MESSAGE_BYTES;

    fn pattern_bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31 + 7) % 256) as u8).collect()
    }

    /// Build a manifest with `chunk_count` chunks without hashing
    /// real data: chunk digests are zero (the manifest constructor
    /// validates lengths and order, not digests against data), so
    /// page-boundary tests can use 1,024+ chunks without building
    /// 32 MiB of pattern bytes.
    fn synthetic_manifest(chunk_count: u32) -> Manifest {
        let file_len = u64::from(chunk_count) * CHUNK_SIZE as u64;
        // Every chunk is full: file_len is an exact multiple of
        // CHUNK_SIZE, so the last chunk is a full chunk too (§3.1).
        let chunks = (0..chunk_count)
            .map(|index| Chunk {
                index,
                sha256: [0u8; 32],
                len: CHUNK_SIZE_U32,
            })
            .collect();
        Manifest::new(
            [0x5au8; 16],
            "synthetic.bin",
            file_len,
            sha256_of(&[]),
            chunks,
        )
        .unwrap()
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
        assert_eq!(manifest.encode().len(), 23 + 9 + 48 + 32);
        let decoded = Manifest::decode(&manifest.encode()).unwrap();
        assert_eq!(decoded, manifest);
        // Empty chunk list: the manifest digest is SHA-256("").
        assert_eq!(manifest.manifest_sha256, sha256_of(&[]));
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
        // FILE-TRANSFER-v1 §2.2: the manifest digest covers the chunk
        // list, so tampering with any chunk hash (or with the digest
        // itself) must reject the WHOLE manifest at decode time,
        // before any receiver context is built.
        let data = pattern_bytes(70_000);
        let manifest = manifest_for(&data, "x.bin");
        let encoded = manifest.encode();
        // Flip a byte inside chunk 0's hash (first chunk entry starts
        // after the 48-byte fixed tail).
        let off = 23 + 5 + 48 + 4;
        let mut tampered_hash = encoded.clone();
        tampered_hash[off] ^= 0xff;
        assert!(
            Manifest::decode(&tampered_hash).is_err(),
            "tampered chunk hash must reject the whole manifest"
        );
        // Flip a byte inside the trailing manifest digest itself.
        let mut tampered_digest = encoded.clone();
        let digest_off = tampered_digest.len() - 1;
        tampered_digest[digest_off] ^= 0xff;
        assert!(
            Manifest::decode(&tampered_digest).is_err(),
            "tampered manifest digest must reject the whole manifest"
        );
        // Untouched bytes still decode.
        assert_eq!(Manifest::decode(&encoded).unwrap(), manifest);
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
        // total=1 with exactly one bitmap byte IS a valid encoding.
        let one = ConfirmedBitmap::decode(&[0, 0, 0, 1, 0]).unwrap();
        assert_eq!(one, ConfirmedBitmap::new(1));
        // Truncated bitmap (total 1 needs 5 bytes, only 4 given).
        assert!(ConfirmedBitmap::decode(&[0, 0, 0, 1]).is_err());
        // Over-long bitmap (total 1 needs 5 bytes, 6 given).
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

    // --- Sprint 06 P0-4: manifest paging ---------------------------

    #[test]
    fn manifest_page_size_bound_is_under_one_mib() {
        // The 1 MiB single-frame ceiling is frozen (PROTOCOL-v1
        // §2.2 / frame::MAX_MESSAGE_BYTES); a full page must stay
        // far under it: 37-byte header + 1,024 entries x 40 bytes.
        assert_eq!(MANIFEST_PAGE_ENTRIES, 1_024);
        assert_eq!(MANIFEST_PAGE_MAX_ENCODED, 37 + 1_024 * 40);
        assert_eq!(MANIFEST_PAGE_MAX_ENCODED, 40_997);
        const { assert!(MANIFEST_PAGE_MAX_ENCODED < MAX_MESSAGE_BYTES) };
        // Every page a real manifest produces respects the bound.
        let manifest = synthetic_manifest(1_025);
        for page in manifest.pages() {
            assert!(page.encode().len() <= MANIFEST_PAGE_MAX_ENCODED);
        }
        // The header is tiny (358 bytes worst case) and also fits.
        assert!(manifest.header().encode().len() < 1_024);
    }

    #[test]
    fn manifest_pages_empty_manifest_has_zero_pages() {
        let manifest = manifest_for(&[], "empty.bin");
        assert_eq!(manifest.chunk_count(), 0);
        assert_eq!(manifest.page_count(), 0);
        assert!(manifest.pages().is_empty());
        assert!(ManifestPage::from_manifest(&manifest, 0).is_none());
        // Header round-trips, and the assembler is complete at once.
        let header = manifest.header();
        assert_eq!(header.chunk_count, 0);
        assert_eq!(ManifestHeader::decode(&header.encode()).unwrap(), header);
        let assembler = ManifestAssembler::new(header);
        assert_eq!(assembler.page_count(), 0);
        assert!(assembler.is_complete());
        assert!(assembler.missing_page_indices().is_empty());
        assert_eq!(assembler.finish().unwrap(), manifest);
    }

    #[test]
    fn manifest_pages_exactly_one_page_boundary() {
        // Exactly 1,024 chunks = exactly one full page.
        let manifest = synthetic_manifest(MANIFEST_PAGE_ENTRIES);
        assert_eq!(manifest.page_count(), 1);
        let pages = manifest.pages();
        assert_eq!(pages.len(), 1);
        let page = &pages[0];
        assert_eq!(page.page_index, 0);
        assert_eq!(page.start_index, 0);
        assert_eq!(page.entry_count(), MANIFEST_PAGE_ENTRIES);
        assert_eq!(page.encode().len(), MANIFEST_PAGE_MAX_ENCODED);
        assert_eq!(
            ManifestPage::decode(&page.encode()).unwrap(),
            *page,
            "page round-trips"
        );
        // One more chunk would spill into a second page.
        assert_eq!(ManifestPage::page_count_for(1_024), 1);
        assert_eq!(ManifestPage::page_count_for(1_025), 2);
        // Header + the single page reassemble to the same manifest.
        let mut assembler = ManifestAssembler::new(manifest.header());
        assert!(!assembler.is_complete());
        assert_eq!(assembler.missing_page_indices(), vec![0]);
        assert!(assembler.add_page(pages[0].clone()).unwrap());
        assert!(assembler.is_complete());
        assert_eq!(assembler.finish().unwrap(), manifest);
    }

    #[test]
    fn manifest_pages_multi_page_last_page_partial_out_of_order() {
        // 1,025 chunks: page 0 full (1,024 entries), page 1 a single
        // entry (index 1,024) — the last-page-partial boundary.
        let manifest = synthetic_manifest(1_025);
        assert_eq!(manifest.page_count(), 2);
        let pages = manifest.pages();
        assert_eq!(pages[0].entry_count(), 1_024);
        assert_eq!(pages[0].start_index, 0);
        assert_eq!(pages[1].entry_count(), 1);
        assert_eq!(pages[1].start_index, 1_024);
        assert_eq!(pages[1].chunks[0].index, 1_024);
        for page in &pages {
            assert_eq!(
                ManifestPage::decode(&page.encode()).unwrap(),
                *page,
                "page {} round-trips",
                page.page_index
            );
        }
        // Pages may arrive out of order: page 1 first.
        let mut assembler = ManifestAssembler::new(manifest.header());
        assert_eq!(assembler.missing_page_indices(), vec![0, 1]);
        assert!(!assembler.add_page(pages[1].clone()).unwrap());
        assert_eq!(assembler.received_page_count(), 1);
        assert_eq!(assembler.missing_page_indices(), vec![0]);
        assert!(assembler.add_page(pages[0].clone()).unwrap());
        assert!(assembler.is_complete());
        assert_eq!(assembler.finish().unwrap(), manifest);
        // Identical duplicate page: idempotent, no state change.
        let mut assembler = ManifestAssembler::new(manifest.header());
        assembler.add_page(pages[0].clone()).unwrap();
        assert!(!assembler.add_page(pages[0].clone()).unwrap());
        assert_eq!(assembler.received_page_count(), 1);
    }

    #[test]
    fn manifest_header_round_trip_and_rejects_bad_fields() {
        let data = pattern_bytes(70_000);
        let manifest = manifest_for(&data, "hdr.bin");
        let header = manifest.header();
        assert_eq!(header.chunk_count, 3);
        assert_eq!(ManifestHeader::decode(&header.encode()).unwrap(), header);
        // Tampered chunk_size is rejected.
        let mut bad = header.encode();
        let name_len = "hdr.bin".len();
        let cs_off = 23 + name_len + 8 + 32;
        bad[cs_off..cs_off + 4].copy_from_slice(&16_384u32.to_be_bytes());
        assert!(ManifestHeader::decode(&bad).is_err());
        // Tampered chunk_count is rejected (does not match file_len).
        let mut bad = header.encode();
        bad[cs_off + 4..cs_off + 8].copy_from_slice(&99u32.to_be_bytes());
        assert!(ManifestHeader::decode(&bad).is_err());
        // Truncated header is rejected.
        let encoded = header.encode();
        assert!(ManifestHeader::decode(&encoded[..encoded.len() - 1]).is_err());
    }

    #[test]
    fn manifest_pages_reject_bad_pages_and_conflicts() {
        let manifest = synthetic_manifest(1_025);
        let pages = manifest.pages();
        // Page with a wrong transfer id is rejected by the assembler.
        let mut wrong_id = pages[0].clone();
        wrong_id.transfer_id = [0x11u8; 16];
        let mut assembler = ManifestAssembler::new(manifest.header());
        assert!(assembler.add_page(wrong_id).is_err());
        assert_eq!(assembler.received_page_count(), 0);
        // Page with a wrong chunk count is rejected.
        let mut wrong_count = pages[0].clone();
        wrong_count.chunk_count = 1;
        assert!(assembler.add_page(wrong_count).is_err());
        // Conflicting duplicate (same page index, different bytes)
        // rejects the whole manifest.
        let mut assembler = ManifestAssembler::new(manifest.header());
        assembler.add_page(pages[0].clone()).unwrap();
        let mut tampered = pages[0].clone();
        tampered.chunks[0].sha256[0] ^= 0xff;
        assert!(assembler.add_page(tampered).is_err());
        // Finishing early (pages missing) fails.
        assert!(assembler.finish().is_err());
        // Non-canonical page boundaries are rejected at decode:
        // start_index not a multiple of 1,024.
        let mut bad = pages[0].encode();
        bad[29..33].copy_from_slice(&1u32.to_be_bytes());
        assert!(ManifestPage::decode(&bad).is_err());
        // Truncated page is rejected.
        let encoded = pages[0].encode();
        assert!(ManifestPage::decode(&encoded[..encoded.len() - 1]).is_err());
        // A header whose manifest digest was tampered with is caught
        // at finish: pages reassemble, but the digest disagrees.
        let mut header = manifest.header();
        header.manifest_sha256[0] ^= 0xff;
        let mut assembler = ManifestAssembler::new(header);
        assembler.add_page(pages[0].clone()).unwrap();
        assembler.add_page(pages[1].clone()).unwrap();
        assert!(assembler.finish().is_err());
    }
}

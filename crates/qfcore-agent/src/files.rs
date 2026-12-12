//! File service: directory listing, download and resumable upload on
//! top of the protocol crate's `file_transfer` manifest / chunk /
//! bitmap machinery (QFTM manifest, 32 KiB chunks, SHA-256 per chunk
//! and per file, atomic rename on finish).
//!
//! Path safety: every controller-supplied path is a string relative
//! to the allowlist root namespace and is authorized by the protocol
//! crate's `path_policy` allowlist (default-deny, read/write roots
//! separate, Windows-semantics string checks, canonicalization and
//! link-escape detection). Listing/download resolve via
//! `check_read` semantics, upload destinations via `check_write`;
//! downloads build manifests with `Manifest::from_file_authorized`
//! and uploads create receivers with `FileReceiver::new_authorized`,
//! so authorization is re-checked at construction. No roots
//! configured = every file operation denied.

use std::collections::HashMap;
use std::fs::File;
use std::path::PathBuf;

use qfcore_protocol::file_transfer::{read_chunk_at, ConfirmedBitmap, FileReceiver, Manifest};
use qfcore_protocol::path_policy::{PathAccess, PathAllowlist};

use crate::error::{AgentError, AgentResult, FileFailure};

/// Decides whether a controller-supplied relative path may be used,
/// and resolves it to a real filesystem path.
pub trait PathPolicy {
    /// Resolve `relative` for reading (target must exist).
    fn resolve_read(&self, relative: &str) -> AgentResult<PathBuf>;
    /// Resolve `relative` as a directory that will receive an upload
    /// (directory must exist; the file name comes from the manifest
    /// and is validated by the protocol crate).
    fn resolve_write_dir(&self, relative: &str) -> AgentResult<PathBuf>;
    /// The backing allowlist, when the policy is allowlist-based
    /// (enables authorized manifest/receiver construction).
    fn allowlist(&self) -> Option<&PathAllowlist> {
        None
    }
}

/// Allowlist policy over `qfcore_protocol::path_policy::PathAllowlist`.
///
/// Peer paths are relative to the root namespace: a relative path is
/// tried against each root for the access in order, first success
/// wins; `""` / `"."` name the first root itself. Absolute paths,
/// `..`, UNC/device/ADS/reserved-name injections and link escapes
/// are denied by the protocol policy. Default-deny: with no roots
/// for an access, everything is refused.
#[derive(Debug, Clone)]
pub struct AllowlistPathPolicy {
    allowlist: PathAllowlist,
}

impl AllowlistPathPolicy {
    pub fn new(read_roots: &[PathBuf], write_roots: &[PathBuf]) -> AgentResult<Self> {
        let allowlist = PathAllowlist::new(read_roots, write_roots).map_err(|e| {
            AgentError::File(FileFailure::Policy(format!(
                "allowlist roots unusable: {e}"
            )))
        })?;
        Ok(Self { allowlist })
    }

    pub fn deny_all() -> Self {
        Self {
            allowlist: PathAllowlist::deny_all(),
        }
    }

    pub fn from_allowlist(allowlist: PathAllowlist) -> Self {
        Self { allowlist }
    }

    fn resolve(&self, access: PathAccess, relative: &str) -> AgentResult<PathBuf> {
        let roots = match access {
            PathAccess::Read => self.allowlist.read_roots(),
            PathAccess::Write => self.allowlist.write_roots(),
        };
        if roots.is_empty() {
            return Err(AgentError::File(FileFailure::Policy(format!(
                "path denied ({} PATH_NOT_ALLOWLISTED): {relative}",
                access.as_str()
            ))));
        }
        let mut last_err = None;
        for root in roots {
            let result = if relative.is_empty() || relative == "." {
                match access {
                    PathAccess::Read => self.allowlist.check_read(root),
                    PathAccess::Write => self.allowlist.check_write(root),
                }
            } else {
                self.allowlist.resolve_relative(access, root, relative)
            };
            match result {
                Ok(authorized) => return Ok(authorized.resolved),
                Err(e) => last_err = Some(e),
            }
        }
        Err(AgentError::File(FileFailure::Policy(
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "path denied".into()),
        )))
    }
}

impl PathPolicy for AllowlistPathPolicy {
    fn resolve_read(&self, relative: &str) -> AgentResult<PathBuf> {
        self.resolve(PathAccess::Read, relative)
    }

    fn resolve_write_dir(&self, relative: &str) -> AgentResult<PathBuf> {
        let resolved = self.resolve(PathAccess::Write, relative)?;
        if !resolved.is_dir() {
            return Err(AgentError::File(FileFailure::Resource(
                "upload target is not a directory".into(),
            )));
        }
        Ok(resolved)
    }

    fn allowlist(&self) -> Option<&PathAllowlist> {
        Some(&self.allowlist)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryInfo {
    pub name: String,
    pub is_dir: bool,
    pub len: u64,
}

struct DownloadState {
    manifest: Manifest,
    path: PathBuf,
}

/// Controller file requests, already capability-checked by the caller
/// (`file.read` / `file.write` are separate grants).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileRequest {
    ListDir {
        path: String,
    },
    /// Begin a download: returns the manifest; chunks follow via
    /// [`FileService::download_chunk`].
    Download {
        path: String,
    },
    /// Begin (or resume) an upload into `dest_dir`. Re-beginning the
    /// same transfer id returns the still-missing chunks — that is
    /// the resume path.
    UploadBegin {
        manifest: Manifest,
        dest_dir: String,
    },
    UploadChunk {
        transfer_id: [u8; 16],
        index: u32,
        data: Vec<u8>,
    },
    UploadFinish {
        transfer_id: [u8; 16],
    },
    UploadCancel {
        transfer_id: [u8; 16],
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileResponse {
    Listing(Vec<DirEntryInfo>),
    DownloadManifest(Manifest),
    /// Chunks the agent still needs (empty = ready to finish).
    UploadMissing(Vec<u32>),
    /// Chunk accepted; carries the remaining missing count.
    UploadChunkAccepted {
        missing: u32,
    },
    UploadFinished {
        file_sha256: [u8; 32],
    },
    Cancelled,
}

struct UploadState {
    manifest: Manifest,
    bitmap: ConfirmedBitmap,
    receiver: FileReceiver,
}

pub struct FileService<P: PathPolicy> {
    policy: P,
    downloads: HashMap<[u8; 16], DownloadState>,
    uploads: HashMap<[u8; 16], UploadState>,
}

impl<P: PathPolicy> FileService<P> {
    pub fn new(policy: P) -> Self {
        Self {
            policy,
            downloads: HashMap::new(),
            uploads: HashMap::new(),
        }
    }

    pub fn policy(&self) -> &P {
        &self.policy
    }

    pub fn handle(&mut self, request: FileRequest) -> AgentResult<FileResponse> {
        match request {
            FileRequest::ListDir { path } => Ok(FileResponse::Listing(self.list_dir(&path)?)),
            FileRequest::Download { path } => {
                Ok(FileResponse::DownloadManifest(self.begin_download(&path)?))
            }
            FileRequest::UploadBegin { manifest, dest_dir } => Ok(FileResponse::UploadMissing(
                self.begin_upload(manifest, &dest_dir)?,
            )),
            FileRequest::UploadChunk {
                transfer_id,
                index,
                data,
            } => Ok(FileResponse::UploadChunkAccepted {
                missing: self.upload_chunk(transfer_id, index, &data)?,
            }),
            FileRequest::UploadFinish { transfer_id } => Ok(FileResponse::UploadFinished {
                file_sha256: self.finish_upload(transfer_id)?,
            }),
            FileRequest::UploadCancel { transfer_id } => {
                self.cancel_upload(transfer_id);
                Ok(FileResponse::Cancelled)
            }
        }
    }

    pub fn list_dir(&self, relative: &str) -> AgentResult<Vec<DirEntryInfo>> {
        let dir = self.policy.resolve_read(relative)?;
        if !dir.is_dir() {
            return Err(AgentError::File(FileFailure::Resource(
                "not a directory".into(),
            )));
        }
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            entries.push(DirEntryInfo {
                name: entry.file_name().to_string_lossy().into_owned(),
                is_dir: metadata.is_dir(),
                len: if metadata.is_dir() { 0 } else { metadata.len() },
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    /// Build the manifest for a download and remember the source.
    /// The manifest file name is the on-disk bare name, validated by
    /// the protocol crate.
    pub fn begin_download(&mut self, relative: &str) -> AgentResult<Manifest> {
        let path = self.policy.resolve_read(relative)?;
        if !path.is_file() {
            return Err(AgentError::File(FileFailure::Resource(
                "not a regular file".into(),
            )));
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| AgentError::File(FileFailure::Resource("file has no name".into())))?;
        let manifest = match self.policy.allowlist() {
            Some(allowlist) => Manifest::from_file_authorized(&path, &name, allowlist)?,
            None => Manifest::from_file(&path, &name)?,
        };
        self.downloads.insert(
            manifest.transfer_id,
            DownloadState {
                manifest: manifest.clone(),
                path,
            },
        );
        Ok(manifest)
    }

    /// Read one download chunk. Out-of-range index is an error here
    /// (the protocol helper returns empty; the service is stricter).
    pub fn download_chunk(&self, transfer_id: [u8; 16], index: u32) -> AgentResult<Vec<u8>> {
        let state = self.downloads.get(&transfer_id).ok_or_else(|| {
            AgentError::File(FileFailure::Resource("unknown download transfer".into()))
        })?;
        if index >= state.manifest.chunk_count() {
            return Err(AgentError::File(FileFailure::Resource(format!(
                "chunk index {index} out of range"
            ))));
        }
        let mut file = File::open(&state.path)?;
        Ok(read_chunk_at(&mut file, state.manifest.file_len, index)?)
    }

    pub fn finish_download(&mut self, transfer_id: [u8; 16]) {
        self.downloads.remove(&transfer_id);
    }

    /// Begin or resume an upload. Returns missing chunk indices.
    pub fn begin_upload(&mut self, manifest: Manifest, dest_dir: &str) -> AgentResult<Vec<u32>> {
        manifest.validate()?;
        if let Some(existing) = self.uploads.get(&manifest.transfer_id) {
            // Resume: same transfer, report what is still missing.
            // A different manifest under the same id is refused by
            // comparing identity fields.
            let current = &existing.manifest;
            if current.file_sha256 != manifest.file_sha256
                || current.file_len != manifest.file_len
                || current.file_name != manifest.file_name
            {
                return Err(AgentError::File(FileFailure::Integrity(
                    "transfer id reused with a different manifest".into(),
                )));
            }
            return Ok(existing.bitmap.missing());
        }
        let dir = self.policy.resolve_write_dir(dest_dir)?;
        let bitmap = ConfirmedBitmap::new(manifest.chunk_count());
        let missing = bitmap.missing();
        let transfer_id = manifest.transfer_id;
        let receiver = match self.policy.allowlist() {
            Some(allowlist) => FileReceiver::new_authorized(manifest.clone(), &dir, allowlist)?,
            None => FileReceiver::new(manifest.clone(), &dir)?,
        };
        self.uploads.insert(
            transfer_id,
            UploadState {
                manifest,
                bitmap,
                receiver,
            },
        );
        Ok(missing)
    }

    /// Accept one upload chunk (hash-checked by the receiver).
    /// Returns the remaining missing count.
    pub fn upload_chunk(
        &mut self,
        transfer_id: [u8; 16],
        index: u32,
        data: &[u8],
    ) -> AgentResult<u32> {
        let state = self.uploads.get_mut(&transfer_id).ok_or_else(|| {
            AgentError::File(FileFailure::Resource("unknown upload transfer".into()))
        })?;
        state.receiver.write_chunk(index, data)?;
        state.bitmap.set(index);
        Ok(state.bitmap.missing().len() as u32)
    }

    /// Confirmed-chunk bitmap for resume negotiation.
    pub fn upload_bitmap(&self, transfer_id: [u8; 16]) -> AgentResult<ConfirmedBitmap> {
        let state = self.uploads.get(&transfer_id).ok_or_else(|| {
            AgentError::File(FileFailure::Resource("unknown upload transfer".into()))
        })?;
        Ok(state.bitmap.clone())
    }

    /// Finish: all chunks confirmed + whole-file hash verified by the
    /// receiver, then atomic rename into place.
    pub fn finish_upload(&mut self, transfer_id: [u8; 16]) -> AgentResult<[u8; 32]> {
        let mut state = self.uploads.remove(&transfer_id).ok_or_else(|| {
            AgentError::File(FileFailure::Resource("unknown upload transfer".into()))
        })?;
        Ok(state.receiver.finish()?)
    }

    pub fn cancel_upload(&mut self, transfer_id: [u8; 16]) {
        if let Some(mut state) = self.uploads.remove(&transfer_id) {
            state.receiver.cancel();
        }
    }

    /// Cancel every in-flight transfer (session cleanup): uploads
    /// have their temp files removed, download sources are dropped.
    /// Returns how many transfers were cancelled.
    pub fn cancel_all_transfers(&mut self) -> usize {
        let cancelled = self.uploads.len() + self.downloads.len();
        for (_, mut state) in self.uploads.drain() {
            state.receiver.cancel();
        }
        self.downloads.clear();
        cancelled
    }

    pub fn active_transfers(&self) -> usize {
        self.uploads.len() + self.downloads.len()
    }
}

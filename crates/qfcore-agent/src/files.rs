//! File service: directory listing, download and resumable upload on
//! top of the protocol crate's `file_transfer` manifest / chunk /
//! bitmap machinery (QFTM manifest, 32 KiB chunks, SHA-256 per chunk
//! and per file, atomic rename on finish).
//!
//! Path safety (P0-16, actual-object authorization): every
//! controller-supplied path is authorized by the protocol crate's
//! `path_policy` allowlist (default-deny, read/write roots
//! separate), and the *opened object* is then verified — final
//! path from the handle inside the root, identity recorded —
//! before any byte moves. Downloads stream from the verified
//! handle (re-verified per chunk), uploads write through the
//! receiver's verified temp handle, listings open the directory
//! object first and never follow escaping symlinks. No roots
//! configured = every file operation denied.
//!
//! Resume identity (P0-17): a transfer context exists only inside
//! an authorized session ([`TransferContext`]: account, device,
//! session, generation, read/write grants). Every download/upload
//! binds manifest content identity, account/device, access,
//! session+generation and target object identity. Resume must
//! match the full binding; confirmed upload chunks are re-hashed
//! on resume (`reverify_confirmed`) so a confirmed bit never
//! impersonates verified data. Cancel / revoke / session end /
//! transport loss terminate all transfers: temp files are removed
//! and the transfer ids are tombstoned — resuming them (same or
//! different session) is refused; a new transfer id is required.
//! Cross-session upload resume is therefore deliberately not
//! supported; download resume is controller-side state re-presented
//! against a fresh, identity-checked manifest.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::path::PathBuf;

use qfcore_protocol::file_transfer::{
    read_chunk_at, sha256_of, ConfirmedBitmap, FileReceiver, Manifest,
};
use qfcore_protocol::path_policy::{FileIdentity, OpenedObject, PathAccess, PathAllowlist};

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
    /// (enables opened-object verification). Without it the service
    /// falls back to path-based opens and the custom policy owns
    /// object safety — production uses the allowlist.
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

/// Authorized-session context every transfer binds to (P0-17).
/// Set by the runner only after the protocol handshake authorized
/// the session; cleared on session end / transport loss.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferContext {
    pub account_id: String,
    pub device_id: String,
    pub session_id: [u8; 16],
    pub generation: u64,
    pub can_read: bool,
    pub can_write: bool,
}

impl TransferContext {
    fn same_session(&self, other: &Self) -> bool {
        self.account_id == other.account_id
            && self.device_id == other.device_id
            && self.session_id == other.session_id
            && self.generation == other.generation
    }
}

/// Full resume binding of one transfer (P0-17).
#[derive(Debug, Clone, PartialEq, Eq)]
struct TransferBinding {
    manifest_identity: [u8; 32],
    account_id: String,
    device_id: String,
    access: PathAccess,
    session_id: [u8; 16],
    generation: u64,
    /// Final target path (download source / upload destination).
    target_path: PathBuf,
    /// Identity of the target object (download source / upload
    /// temp object); `None` only for non-allowlist policies.
    target_identity: Option<FileIdentity>,
    /// Identity of the upload destination directory object.
    dir_identity: Option<FileIdentity>,
}

impl TransferBinding {
    fn matches_context(&self, context: &TransferContext) -> bool {
        self.account_id == context.account_id
            && self.device_id == context.device_id
            && self.session_id == context.session_id
            && self.generation == context.generation
            && match self.access {
                PathAccess::Read => context.can_read,
                PathAccess::Write => context.can_write,
            }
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
    binding: TransferBinding,
    /// Verified source object; chunks stream from this handle.
    opened: Option<OpenedObject>,
    /// Fallback handle for non-allowlist policies.
    file: Option<File>,
}

/// Controller file requests, already capability-checked by the caller
/// (`file.read` / `file.write` are separate grants) and re-checked
/// against the transfer context here.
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
    /// same transfer id under the identical binding returns the
    /// still-missing chunks after re-verifying confirmed ones —
    /// that is the resume path. Any binding mismatch is refused.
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
    binding: TransferBinding,
    bitmap: ConfirmedBitmap,
    receiver: FileReceiver,
    /// Declared file length, charged to the aggregate in-flight
    /// budget (C-10) for the transfer's whole lifetime.
    declared_len: u64,
}

/// Tombstones are bounded; eviction only forgets very old
/// terminated ids (a forgotten id re-begins as a fresh transfer
/// with an empty bitmap, never as a resume of confirmed data).
const MAX_TOMBSTONES: usize = qfcore_protocol::budget::MAX_TRANSFER_TOMBSTONES;

/// Hard cap on concurrent transfers (downloads + uploads, P1-11):
/// each holds an open file and chunk state, so a peer must not be
/// able to open transfers without bound. Resume of an existing
/// upload does not count as new.
pub const MAX_CONCURRENT_TRANSFERS: usize = qfcore_protocol::budget::MAX_CONCURRENT_TRANSFERS;

/// Terminated transfer id. `finished` is set only for a
/// successfully finished upload so a duplicate finish/begin under
/// the identical binding is idempotent (B-15: lost FILE_DONE ack
/// must not turn success into a terminal error), while the id
/// still can never be re-bound to different data.
struct Tombstone {
    /// `None` only for cancel-before-begin (id burned, no binding
    /// ever existed); such an id can never be re-bound or resumed.
    binding: Option<TransferBinding>,
    finished: Option<([u8; 32], ConfirmedBitmap)>,
}

pub struct FileService<P: PathPolicy> {
    policy: P,
    context: Option<TransferContext>,
    downloads: HashMap<[u8; 16], DownloadState>,
    uploads: HashMap<[u8; 16], UploadState>,
    /// Terminated ids. `binding: None` = cancelled before it
    /// was ever begun (cancel-before-begin still burns the id).
    tombstones: HashMap<[u8; 16], Tombstone>,
    tombstone_order: VecDeque<[u8; 16]>,
}

impl<P: PathPolicy> FileService<P> {
    pub fn new(policy: P) -> Self {
        Self {
            policy,
            context: None,
            downloads: HashMap::new(),
            uploads: HashMap::new(),
            tombstones: HashMap::new(),
            tombstone_order: VecDeque::new(),
        }
    }

    pub fn policy(&self) -> &P {
        &self.policy
    }

    pub fn context(&self) -> Option<&TransferContext> {
        self.context.as_ref()
    }

    /// Install the authorized-session context. A different
    /// account/device/session/generation first terminates every
    /// existing transfer (tombstoned, temp files removed); a
    /// narrowed grant terminates transfers of the lost access.
    pub fn set_session_context(&mut self, context: TransferContext) {
        if let Some(old) = self.context.clone() {
            if !old.same_session(&context) {
                self.terminate_all();
            } else {
                if old.can_read && !context.can_read {
                    self.terminate_downloads();
                }
                if old.can_write && !context.can_write {
                    self.terminate_uploads();
                }
            }
        }
        self.context = Some(context);
    }

    /// Session ended / transport lost / agent shutting down:
    /// terminate every transfer context and drop the session
    /// context. Temp files are removed; ids are tombstoned.
    pub fn clear_session_context(&mut self) {
        self.terminate_all();
        self.context = None;
    }

    /// Revocation: terminate every transfer and withdraw both file
    /// grants for the rest of the session.
    pub fn revoke_all(&mut self) {
        self.terminate_all();
        if let Some(context) = &mut self.context {
            context.can_read = false;
            context.can_write = false;
        }
    }

    /// Agent shutdown cleanup: same terminal cleanup as session end.
    pub fn shutdown(&mut self) {
        self.clear_session_context();
    }

    fn tombstone(&mut self, transfer_id: [u8; 16], binding: TransferBinding) {
        self.tombstone_with_outcome(transfer_id, Some(binding), None);
    }

    fn tombstone_entry(&mut self, transfer_id: [u8; 16], binding: Option<TransferBinding>) {
        self.tombstone_with_outcome(transfer_id, binding, None);
    }

    fn tombstone_with_outcome(
        &mut self,
        transfer_id: [u8; 16],
        binding: Option<TransferBinding>,
        finished: Option<([u8; 32], ConfirmedBitmap)>,
    ) {
        let entry = Tombstone { binding, finished };
        if self.tombstones.insert(transfer_id, entry).is_none() {
            self.tombstone_order.push_back(transfer_id);
            while self.tombstone_order.len() > MAX_TOMBSTONES {
                if let Some(old) = self.tombstone_order.pop_front() {
                    self.tombstones.remove(&old);
                }
            }
        }
    }

    fn terminate_downloads(&mut self) {
        let drained: Vec<_> = self.downloads.drain().collect();
        for (id, state) in drained {
            self.tombstone(id, state.binding);
        }
    }

    fn terminate_uploads(&mut self) {
        let drained: Vec<_> = self.uploads.drain().collect();
        for (id, mut state) in drained {
            state.receiver.cancel();
            self.tombstone(id, state.binding);
        }
    }

    fn terminate_all(&mut self) {
        self.terminate_downloads();
        self.terminate_uploads();
    }

    /// Aggregate declared bytes of live transfers (C-10).
    fn inflight_declared_bytes(&self) -> u64 {
        self.downloads
            .values()
            .map(|d| d.manifest.file_len)
            .chain(self.uploads.values().map(|u| u.declared_len))
            .fold(0u64, u64::saturating_add)
    }

    /// Refuse a new transfer whose declared length would push
    /// aggregate in-flight declared bytes over budget (C-10:
    /// 64 concurrent x 32 GiB declared state / sparse temp files
    /// was the amplification). Resume of an existing upload is
    /// not charged twice (callers check only for new transfers).
    fn check_inflight_budget(&self, declared_len: u64) -> AgentResult<()> {
        if self.inflight_declared_bytes().saturating_add(declared_len)
            > qfcore_protocol::budget::MAX_INFLIGHT_TRANSFER_BYTES
        {
            return Err(AgentError::File(FileFailure::Resource(
                "aggregate in-flight transfer bytes over budget".into(),
            )));
        }
        Ok(())
    }

    fn require_context(&self, access: PathAccess) -> AgentResult<TransferContext> {
        let context = self.context.clone().ok_or_else(|| {
            AgentError::File(FileFailure::Policy(
                "no authorized file session context".into(),
            ))
        })?;
        let granted = match access {
            PathAccess::Read => context.can_read,
            PathAccess::Write => context.can_write,
        };
        if !granted {
            return Err(AgentError::File(FileFailure::Policy(format!(
                "file.{} not granted in this session",
                access.as_str()
            ))));
        }
        Ok(context)
    }

    fn binding_for(
        &self,
        context: &TransferContext,
        access: PathAccess,
        manifest: &Manifest,
        target_path: PathBuf,
        target_identity: Option<FileIdentity>,
        dir_identity: Option<FileIdentity>,
    ) -> TransferBinding {
        TransferBinding {
            manifest_identity: manifest.content_identity_sha256(),
            account_id: context.account_id.clone(),
            device_id: context.device_id.clone(),
            access,
            session_id: context.session_id,
            generation: context.generation,
            target_path,
            target_identity,
            dir_identity,
        }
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
        self.require_context(PathAccess::Read)?;
        let dir = self.policy.resolve_read(relative)?;
        // Open and verify the directory object itself (P0-16);
        // listing then reads that object's final path.
        let (list_path, _opened) = match self.policy.allowlist() {
            Some(allowlist) => {
                let opened = allowlist
                    .open_dir(PathAccess::Read, &dir)
                    .map_err(|e| AgentError::File(FileFailure::Policy(e.to_string())))?;
                (opened.final_path().to_path_buf(), Some(opened))
            }
            None => (dir, None),
        };
        if !list_path.is_dir() {
            return Err(AgentError::File(FileFailure::Resource(
                "not a directory".into(),
            )));
        }
        let mut entries = Vec::new();
        let mut name_bytes: usize = 0;
        for entry in std::fs::read_dir(&list_path)? {
            let entry = entry?;
            // C-11: listing was unbounded — a directory with
            // millions of entries built an unbounded Vec and an
            // over-envelope response. Refuse explicitly (never
            // silently truncate: the caller must not mistake a
            // partial listing for the whole directory).
            name_bytes += entry.file_name().len();
            if entries.len() >= qfcore_protocol::budget::LIST_DIR_MAX_ENTRIES
                || name_bytes > qfcore_protocol::budget::LIST_DIR_MAX_NAME_BYTES
            {
                return Err(AgentError::File(FileFailure::Resource(
                    "directory listing exceeds entry/name budget".into(),
                )));
            }
            // Never follow symlinks for metadata: an escaping link
            // reports name only, no outside is_dir/len disclosure.
            let link_meta = std::fs::symlink_metadata(entry.path()).ok();
            let is_symlink = entry.file_type().map(|t| t.is_symlink()).unwrap_or(false);
            let (is_dir, len) = if is_symlink {
                match self.policy.allowlist() {
                    Some(allowlist) if allowlist.check_read(&entry.path()).is_ok() => {
                        match std::fs::metadata(entry.path()) {
                            Ok(meta) => (meta.is_dir(), if meta.is_dir() { 0 } else { meta.len() }),
                            Err(_) => (false, 0),
                        }
                    }
                    _ => (false, 0),
                }
            } else {
                match link_meta {
                    Some(meta) => (meta.is_dir(), if meta.is_dir() { 0 } else { meta.len() }),
                    None => (false, 0),
                }
            };
            entries.push(DirEntryInfo {
                name: entry.file_name().to_string_lossy().into_owned(),
                is_dir,
                len,
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    /// Begin a download: open + verify the source object, build the
    /// manifest from the verified handle, bind the transfer.
    pub fn begin_download(&mut self, relative: &str) -> AgentResult<Manifest> {
        if self.downloads.len() + self.uploads.len() >= MAX_CONCURRENT_TRANSFERS {
            return Err(AgentError::File(FileFailure::Resource(
                "too many concurrent transfers".into(),
            )));
        }
        let context = self.require_context(PathAccess::Read)?;
        let path = self.policy.resolve_read(relative)?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| AgentError::File(FileFailure::Resource("file has no name".into())))?;
        let (manifest, opened, file, target_path, target_identity) = match self.policy.allowlist() {
            Some(allowlist) => {
                let mut opened = allowlist
                    .open_read(&path)
                    .map_err(|e| AgentError::File(FileFailure::Policy(e.to_string())))?;
                if !opened
                    .file()
                    .metadata()
                    .map(|m| m.is_file())
                    .unwrap_or(false)
                {
                    return Err(AgentError::File(FileFailure::Resource(
                        "not a regular file".into(),
                    )));
                }
                let identity = opened.identity();
                let manifest = Manifest::from_opened_file(opened.file_mut(), &name)?;
                // Re-verify after hashing: a mid-hash swap denies.
                allowlist
                    .verify_opened_at(
                        PathAccess::Read,
                        opened.file(),
                        Some(identity),
                        Some(opened.final_path()),
                    )
                    .map_err(|e| AgentError::File(FileFailure::Policy(e.to_string())))?;
                let target_path = opened.final_path().to_path_buf();
                (manifest, Some(opened), None, target_path, Some(identity))
            }
            None => {
                let mut file = File::open(&path)?;
                if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
                    return Err(AgentError::File(FileFailure::Resource(
                        "not a regular file".into(),
                    )));
                }
                let identity = file
                    .metadata()
                    .ok()
                    .and_then(|m| qfcore_protocol::path_policy::identity_of(&m));
                let manifest = Manifest::from_opened_file(&mut file, &name)?;
                (manifest, None, Some(file), path.clone(), identity)
            }
        };
        if self.tombstones.contains_key(&manifest.transfer_id)
            || self.downloads.contains_key(&manifest.transfer_id)
            || self.uploads.contains_key(&manifest.transfer_id)
        {
            return Err(AgentError::File(FileFailure::Resource(
                "generated transfer id collides with a terminated transfer".into(),
            )));
        }
        self.check_inflight_budget(manifest.file_len)?;
        let binding = self.binding_for(
            &context,
            PathAccess::Read,
            &manifest,
            target_path,
            target_identity,
            None,
        );
        self.downloads.insert(
            manifest.transfer_id,
            DownloadState {
                manifest: manifest.clone(),
                binding,
                opened,
                file,
            },
        );
        Ok(manifest)
    }

    /// Read one download chunk from the verified source handle.
    /// The object is re-verified per chunk; a swapped/unlinked
    /// source terminates the transfer instead of serving bytes.
    pub fn download_chunk(&mut self, transfer_id: [u8; 16], index: u32) -> AgentResult<Vec<u8>> {
        let context = self.require_context(PathAccess::Read)?;
        let (binding_ok, chunk_count, file_len, identity, target_path, entry, handle) = {
            let state = self.downloads.get(&transfer_id).ok_or_else(|| {
                AgentError::File(FileFailure::Resource("unknown download transfer".into()))
            })?;
            let handle = match (&state.opened, &state.file) {
                (Some(opened), _) => opened.file().try_clone()?,
                (None, Some(file)) => file.try_clone()?,
                (None, None) => {
                    return Err(AgentError::File(FileFailure::Resource(
                        "download source handle is gone".into(),
                    )))
                }
            };
            (
                state.binding.matches_context(&context),
                state.manifest.chunk_count(),
                state.manifest.file_len,
                state.binding.target_identity,
                state.binding.target_path.clone(),
                state.manifest.chunks.get(index as usize).copied(),
                handle,
            )
        };
        if !binding_ok {
            return Err(AgentError::File(FileFailure::Policy(
                "download binding does not match session context".into(),
            )));
        }
        let Some(entry) = entry.filter(|_| index < chunk_count) else {
            return Err(AgentError::File(FileFailure::Resource(format!(
                "chunk index {index} out of range"
            ))));
        };
        if let Some(allowlist) = self.policy.allowlist() {
            if let Err(e) =
                allowlist.verify_opened_at(PathAccess::Read, &handle, identity, Some(&target_path))
            {
                if let Some(state) = self.downloads.remove(&transfer_id) {
                    self.tombstone(transfer_id, state.binding);
                }
                return Err(AgentError::File(FileFailure::Policy(format!(
                    "download source object verification failed: {e}"
                ))));
            }
        }
        let mut handle = handle;
        let data = read_chunk_at(&mut handle, file_len, index)?;
        // The bytes served must be the manifest's chunk: in-place
        // mutation of the source is detected, never served as-is.
        if data.len() != entry.len as usize || sha256_of(&data) != entry.sha256 {
            if let Some(state) = self.downloads.remove(&transfer_id) {
                self.tombstone(transfer_id, state.binding);
            }
            return Err(AgentError::File(FileFailure::Integrity(
                "download source changed under the manifest".into(),
            )));
        }
        Ok(data)
    }

    /// Terminal for a download id, success or failure: the id is
    /// tombstoned (spider audit B-06) so it can never be re-bound
    /// to a later transfer; a new download mints a fresh id.
    pub fn finish_download(&mut self, transfer_id: [u8; 16]) {
        if let Some(state) = self.downloads.remove(&transfer_id) {
            self.tombstone(transfer_id, state.binding);
        }
    }

    /// Begin or resume an upload. Returns missing chunk indices.
    /// Resume requires the identical binding (manifest identity,
    /// account/device, write grant, session+generation, target
    /// path and directory identity) and re-hashes confirmed
    /// chunks before trusting the bitmap.
    pub fn begin_upload(&mut self, manifest: Manifest, dest_dir: &str) -> AgentResult<Vec<u32>> {
        let context = self.require_context(PathAccess::Write)?;
        manifest.validate()?;
        // Resolve the requested destination before consulting a
        // finished-transfer tombstone. Idempotent re-begin is only
        // valid for the same target directory: otherwise a replay of
        // the same id + manifest against another directory would get
        // a success receipt even though no file exists there.
        let dir = self.policy.resolve_write_dir(dest_dir)?;
        let target_path = dir.join(&manifest.file_name);
        let dir_identity = qfcore_protocol::path_policy::identity_at(&dir);
        if let Some(tombstone) = self.tombstones.get(&manifest.transfer_id) {
            // B-15 idempotent re-begin: the identical finished
            // transfer under the identical binding reports no
            // missing chunks (caller then finishes idempotently);
            // any other terminated id stays refused.
            if tombstone.finished.is_some()
                && tombstone.binding.as_ref().is_some_and(|binding| {
                    binding.manifest_identity == manifest.content_identity_sha256()
                        && binding.matches_context(&context)
                        && binding.target_path == target_path
                        && (binding.dir_identity.is_none() || binding.dir_identity == dir_identity)
                })
            {
                return Ok(Vec::new());
            }
            return Err(AgentError::File(FileFailure::Resource(
                "transfer was terminated (cancelled/revoked/session ended); \
                 resume refused, use a new transfer id"
                    .into(),
            )));
        }
        if self.downloads.contains_key(&manifest.transfer_id) {
            return Err(AgentError::File(FileFailure::Resource(
                "transfer id already bound to a download".into(),
            )));
        }
        if !self.uploads.contains_key(&manifest.transfer_id)
            && self.downloads.len() + self.uploads.len() >= MAX_CONCURRENT_TRANSFERS
        {
            return Err(AgentError::File(FileFailure::Resource(
                "too many concurrent transfers".into(),
            )));
        }
        if let Some(existing) = self.uploads.get_mut(&manifest.transfer_id) {
            let binding = &existing.binding;
            let target_matches = binding.target_path == target_path
                && (binding.dir_identity.is_none() || binding.dir_identity == dir_identity);
            if binding.manifest_identity != manifest.content_identity_sha256()
                || !binding.matches_context(&context)
                || !target_matches
            {
                return Err(AgentError::File(FileFailure::Policy(
                    "upload resume binding mismatch (manifest/account/device/\
                     permission/session/generation/target)"
                        .into(),
                )));
            }
            // Confirmed bits are claims: re-hash stored chunks.
            existing.receiver.reverify_confirmed()?;
            existing.bitmap = existing.receiver.confirmed().clone();
            return Ok(existing.bitmap.missing());
        }
        self.check_inflight_budget(manifest.file_len)?;
        let declared_len = manifest.file_len;
        let receiver = match self.policy.allowlist() {
            Some(allowlist) => FileReceiver::new_authorized(manifest.clone(), &dir, allowlist)?,
            None => FileReceiver::new(manifest.clone(), &dir)?,
        };
        let (target_identity, dir_identity) = match receiver.authorized_target() {
            Some((_, dir_identity, temp_identity)) => (Some(temp_identity), Some(dir_identity)),
            None => (None, qfcore_protocol::path_policy::identity_at(&dir)),
        };
        let binding = self.binding_for(
            &context,
            PathAccess::Write,
            &manifest,
            receiver.final_path().to_path_buf(),
            target_identity,
            dir_identity,
        );
        let bitmap = receiver.confirmed().clone();
        let missing = bitmap.missing();
        self.uploads.insert(
            manifest.transfer_id,
            UploadState {
                binding,
                bitmap,
                receiver,
                declared_len,
            },
        );
        Ok(missing)
    }

    fn upload_state_mut(&mut self, transfer_id: [u8; 16]) -> AgentResult<&mut UploadState> {
        let context = self.require_context(PathAccess::Write)?;
        let state = self.uploads.get_mut(&transfer_id).ok_or_else(|| {
            AgentError::File(FileFailure::Resource("unknown upload transfer".into()))
        })?;
        if !state.binding.matches_context(&context) {
            return Err(AgentError::File(FileFailure::Policy(
                "upload binding does not match session context".into(),
            )));
        }
        Ok(state)
    }

    /// Accept one upload chunk (hash-checked by the receiver).
    /// Returns the remaining missing count.
    pub fn upload_chunk(
        &mut self,
        transfer_id: [u8; 16],
        index: u32,
        data: &[u8],
    ) -> AgentResult<u32> {
        let state = self.upload_state_mut(transfer_id)?;
        state.receiver.write_chunk(index, data)?;
        state.bitmap = state.receiver.confirmed().clone();
        Ok(state.bitmap.missing_count())
    }

    /// Confirmed-chunk bitmap for resume negotiation.
    pub fn upload_bitmap(&self, transfer_id: [u8; 16]) -> AgentResult<ConfirmedBitmap> {
        // Same context+binding check as chunk/finish: a bitmap is
        // transfer state and must not leak across sessions/grants
        // through this accessor (spider audit A-18).
        let context = self.require_context(PathAccess::Write)?;
        if let Some(state) = self.uploads.get(&transfer_id) {
            if !state.binding.matches_context(&context) {
                return Err(AgentError::File(FileFailure::Policy(
                    "upload binding does not match session context".into(),
                )));
            }
            return Ok(state.bitmap.clone());
        }
        // B-15: finished transfer reports its full bitmap so the
        // FILE_PUT resume flow completes idempotently instead of
        // erroring "unknown upload" after a successful begin —
        // under the identical binding only (A-18).
        if let Some(tombstone) = self.tombstones.get(&transfer_id) {
            if let Some((_, bitmap)) = &tombstone.finished {
                match &tombstone.binding {
                    Some(binding) if binding.matches_context(&context) => {
                        return Ok(bitmap.clone());
                    }
                    _ => {
                        return Err(AgentError::File(FileFailure::Policy(
                            "finished transfer binding does not match session context".into(),
                        )));
                    }
                }
            }
        }
        Err(AgentError::File(FileFailure::Resource(
            "unknown upload transfer".into(),
        )))
    }

    /// Finish: all chunks confirmed + whole-file hash verified by
    /// the receiver over the verified temp object, then atomic
    /// rename into the verified destination directory.
    pub fn finish_upload(&mut self, transfer_id: [u8; 16]) -> AgentResult<[u8; 32]> {
        if !self.uploads.contains_key(&transfer_id) {
            // B-15: duplicate finish after success (lost ack) is
            // idempotent under the identical session binding.
            let context = self.require_context(PathAccess::Write)?;
            if let Some(tombstone) = self.tombstones.get(&transfer_id) {
                if let Some((digest, _)) = tombstone.finished {
                    if tombstone
                        .binding
                        .as_ref()
                        .is_some_and(|binding| binding.matches_context(&context))
                    {
                        return Ok(digest);
                    }
                    return Err(AgentError::File(FileFailure::Policy(
                        "finished transfer binding does not match session context".into(),
                    )));
                }
            }
        }
        {
            let state = self.upload_state_mut(transfer_id)?;
            if !state.bitmap.is_complete() {
                return Err(AgentError::File(FileFailure::Incomplete(format!(
                    "transfer incomplete: {}/{} chunks confirmed",
                    state.bitmap.confirmed_count(),
                    state.bitmap.total()
                ))));
            }
        }
        let mut state = self.uploads.remove(&transfer_id).unwrap();
        let finished_bitmap = state.bitmap.clone();
        match state.receiver.finish() {
            Ok(digest) => {
                // Success is terminal too (spider audit B-06):
                // tombstone the id so a completed transfer can
                // never be re-presented/resumed under the same id;
                // re-uploading the same file needs a new id.
                self.tombstone_with_outcome(
                    transfer_id,
                    Some(state.binding),
                    Some((digest, finished_bitmap)),
                );
                Ok(digest)
            }
            Err(e) => {
                // Terminal failure (object/hash): tombstone the id.
                self.tombstone(transfer_id, state.binding);
                Err(e.into())
            }
        }
    }

    /// Cancel is terminal: temp file removed, id tombstoned,
    /// resume under this id refused forever (bounded tombstones).
    pub fn cancel_upload(&mut self, transfer_id: [u8; 16]) {
        if let Some(mut state) = self.uploads.remove(&transfer_id) {
            state.receiver.cancel();
            self.tombstone(transfer_id, state.binding);
        } else if !self.downloads.contains_key(&transfer_id) {
            // Cancel-before-begin (spider audit A-22): the id is
            // burned anyway, so a later begin under the cancelled
            // id cannot resurrect a transfer the controller
            // already cancelled. (A live download id is not an
            // upload; cancelling it here must not kill it.)
            self.tombstone_entry(transfer_id, None);
        }
    }

    /// Cancel every in-flight transfer (session cleanup): uploads
    /// have their temp files removed, download sources are dropped,
    /// and every id is tombstoned (spider audit B-06 — cancel_all
    /// previously forgot the ids, so they could be re-bound).
    /// Returns how many transfers were cancelled.
    pub fn cancel_all_transfers(&mut self) -> usize {
        let cancelled = self.uploads.len() + self.downloads.len();
        self.terminate_all();
        cancelled
    }

    /// Number of live transfer contexts (diagnostics/tests).
    pub fn active_transfers(&self) -> usize {
        self.downloads.len() + self.uploads.len()
    }
}

impl<P: PathPolicy> Drop for FileService<P> {
    fn drop(&mut self) {
        // Agent close: every transfer context is cleaned up, temp
        // files removed (receiver drop is the backstop).
        self.terminate_all();
    }
}

/// Validate a controller-presented download-resume claim against
/// the manifest the agent just built for the current source object
/// (P0-17): content identity must match exactly (transfer id
/// excluded — each download mints a fresh one) and the bitmap must
/// cover exactly this manifest's chunks. Returns per-chunk
/// confirmed flags. A mismatch is an error, never a silent
/// full re-download under a false resume claim.
pub fn validate_download_resume(
    presented: &Manifest,
    bitmap: &ConfirmedBitmap,
    current: &Manifest,
) -> AgentResult<Vec<bool>> {
    if presented.content_identity_sha256() != current.content_identity_sha256() {
        return Err(AgentError::File(FileFailure::Integrity(
            "download resume manifest identity mismatch".into(),
        )));
    }
    if bitmap.total() != current.chunk_count() {
        return Err(AgentError::File(FileFailure::Integrity(
            "download resume bitmap size does not match manifest".into(),
        )));
    }
    Ok((0..current.chunk_count())
        .map(|index| bitmap.is_confirmed(index))
        .collect())
}

#[cfg(test)]
mod spider_c_tests {
    use super::*;

    fn service_with_root(root: &PathBuf) -> FileService<AllowlistPathPolicy> {
        let mut service = FileService::new(
            AllowlistPathPolicy::new(std::slice::from_ref(root), std::slice::from_ref(root))
                .unwrap(),
        );
        service.set_session_context(TransferContext {
            account_id: "alice".into(),
            device_id: "dev-1".into(),
            session_id: [1u8; 16],
            generation: 1,
            can_read: true,
            can_write: true,
        });
        service
    }

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("qfcore-files-c-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn list_dir_over_entry_budget_refuses_explicitly_c11() {
        let root = temp_root("listdir");
        for i in 0..=qfcore_protocol::budget::LIST_DIR_MAX_ENTRIES {
            std::fs::write(root.join(format!("f{i:05}.txt")), b"x").unwrap();
        }
        let service = service_with_root(&root);
        let err = service.list_dir(".").unwrap_err();
        assert!(
            err.to_string().contains("budget"),
            "expected budget refusal, got {err}"
        );
        // A directory inside the budget still lists fully.
        let small = temp_root("listdir-small");
        std::fs::write(small.join("a.txt"), b"x").unwrap();
        let service = service_with_root(&small);
        assert_eq!(service.list_dir(".").unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&small);
    }

    #[test]
    fn inflight_declared_bytes_budget_c10() {
        let root = temp_root("inflight");
        let service = service_with_root(&root);
        let cap = qfcore_protocol::budget::MAX_INFLIGHT_TRANSFER_BYTES;
        assert!(service.check_inflight_budget(cap).is_ok());
        assert!(service.check_inflight_budget(cap + 1).is_err());
        assert!(service.check_inflight_budget(u64::MAX).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}

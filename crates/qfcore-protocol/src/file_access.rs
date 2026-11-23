//! File-path and authorization gate for Sprint 05 file transfer (P0-3).
//!
//! One choke point for every file operation, used identically on the
//! server side and on the device side (dual validation, neither side
//! alone is enough). A file operation is allowed only when **all** of
//! these hold, in this order:
//!
//! 1. The session is not `Closed` (`SESSION_EXPIRED` otherwise).
//! 2. The active lease has not expired — 30 s, monotonic clock,
//!    `now >= deadline` is expired (`LEASE_EXPIRED`).
//! 3. The session is `InputReady` (`INPUT_NOT_READY` otherwise).
//! 4. The authorization credential has not expired — the snapshot's
//!    `expires_at_ms` (120 s connect-credential rule; the 60 s
//!    registration challenge never authorizes a file operation because
//!    no session exists yet). `now >= expires_at` is expired
//!    (`CREDENTIAL_EXPIRED`, wire code `SESSION_EXPIRED`).
//! 5. [`Session::authorize_action`] passes: a snapshot is attached, it
//!    is bound to this session id and generation, and it grants the
//!    required capability (`file.read` / `file.write`). This reuses the
//!    TH-06 mechanism verbatim — no second capability check exists.
//!    `automation.execute` has no granting capability and can never
//!    authorize a file operation (ADR-009 F-05, v1 permanent ban).
//! 6. [`validate_file_path`] passes: the path stays inside an explicitly
//!    authorized directory (allowlist, default deny).
//!
//! Every decision — allowed or denied — is recorded in the gate's audit
//! log ([`FileAccessGate::audit_log`]). A denial performs **no** file
//! I/O: the gate never opens, creates, writes or deletes a file. Path
//! validation only reads filesystem metadata (`canonicalize`, to detect
//! symlink escapes); the actual read/write happens in the caller, after
//! the gate allowed the operation.
//!
//! # Model limits (not production claims)
//!
//! - This is a protocol-model gate, not a hardened filesystem sandbox.
//!   The symlink check runs at validation time; a production device
//!   side must re-check at open time to close the TOCTOU window.
//!   The open-time rule is now **decided as a design principle**
//!   (QFCORE-ADR-030 D-07, 2026-11-23, scheme A conditionally
//!   approved; scheme B explicitly rejected): validate-then-open is
//!   not enough — only an open-time check on a verified object
//!   closes the window, and merely re-checking the path after the
//!   open is not enough either, because a `CREATE_ALWAYS` open has
//!   already created / truncated the target. The production
//!   secure-open interface is a **contract sketch only, not
//!   implemented** (see "QFCORE-ADR-030 decided" below). Status:
//!   DESIGN_DECIDED / WINDOWS_OPEN_TIME_IMPLEMENTATION_NOT_VERIFIED
//!   — until the Windows handle-anchored open and side-effect-free
//!   creation scheme is verified in code and on real hardware,
//!   production file I/O stays blocked; never downgrade to a double
//!   `canonicalize()`.
//! - [`validate_file_path`] is a **pre-check only**: input-format
//!   validation, allowlist pre-check, model-layer authorization
//!   judgement, and audit / error classification. The `PathBuf` it
//!   returns is **not** an authorization to open the file in
//!   production — the caller must not treat a validated path as a
//!   durable open credential. A path that validated a moment ago can
//!   already point somewhere else (see the negative test
//!   `validated_path_is_not_a_durable_open_authorization`).
//! - Paths are protocol data: both `/` and `\` count as separators for
//!   the lexical traversal check, so `..\secret` is rejected on every
//!   platform, not only on Windows.
//! - Relative paths resolve against the **first** (primary) authorized
//!   root. Absolute paths must fall inside some authorized root.
//!
//! # QFCORE-ADR-027／ADR-028 decided (2026-11-23)
//!
//! QFCORE-ADR-027 (2026-11-23, fourth-round review of ADR-006) and
//! QFCORE-ADR-028 (2026-11-23, 1m42s of thinking) have been returned.
//! ADR-028 re-rules ADR-006 from DRAFT / OPEN to APPROVED (DESIGN);
//! B-01–B-05 are all design-closed and all 11 verdicts pass (11/11).
//! This module still writes **only the already-closed parts** listed
//! above (TH-06 `authorize_action`, F-05 `automation.execute` ban,
//! `REJECT_REUSE` of old USH/LEA) — unchanged. History, quoted
//! verbatim from the pre-ruling text: "ADR-006 is DRAFT / OPEN
//! (ADR-013 / ADR-015 / ADR-017 and G2-001 all record "continues
//! OPEN"; only the reuse verdict changed, to `REJECT_REUSE`). The
//! fourth-round review (QFCORE-ADR-027) has not been returned." That
//! was true when written; it is superseded by ADR-028 (see above).
//! The following remain **not** decided and must not be treated as
//! decided (no longer `PENDING_ADR027` — ADR-027 has been returned;
//! they are pending design review / implementation-gate acceptance
//! instead):
//!
//! - Real Windows Agent file landing points (TH-22 cross-session file
//!   read/write, file operations while the screen is locked) and the
//!   IPC-B Broker signed file-operation path (TH-23): neither ADR-027
//!   nor ADR-028 ruled on the landing points themselves (review scope
//!   was limited to the B-01 permission contract). They remain under
//!   implementation-gate acceptance and must not be treated as decided.
//! - The device-side open-time re-check rule: QFCORE-ADR-030 D-07
//!   (2026-11-23) has now decided the principle (scheme A
//!   conditionally approved, scheme B explicitly rejected, scheme
//!   C's directory-handle anchoring kept as a required mechanism).
//!   The design state is DESIGN_DECIDED /
//!   WINDOWS_OPEN_TIME_IMPLEMENTATION_NOT_VERIFIED; the Windows
//!   handle combination and the side-effect-free creation scheme
//!   are still unverified in code and on real hardware. See
//!   `docs/FILE-TRANSFER-v1.md` §9.5 and the "QFCORE-ADR-030
//!   decided" note below.
//! - Issuer-side rules for granting `file.read` to a shared user
//!   (Q-2 already decides `file.write` must never be granted to a
//!   shared user; the issuer side itself is not in this module):
//!   neither ADR-027 nor ADR-028 ruled on it; still undecided.
//! - Any ADR-006 permission-matrix row beyond the closed TH-06/F-05
//!   subset this gate enforces: the matrix is now APPROVED (DESIGN)
//!   (QFCORE-ADR-028), but this module still enforces only the TH-06 /
//!   F-05 subset; the remaining rows are enforced elsewhere — this
//!   module does not execute the whole matrix.
//!
//! Sprint 06 L3 (2026-11-23) adds a review note, not a ruling: the
//! four undecided items above that belong to file transfer (D-01 file
//! frame sequencing, D-02 old-generation chunk wire code, D-04 new
//! transfer-specific wire codes, and the D-07 TOCTOU open-time
//! re-check rule) are now documented with their status, candidate
//! options and trade-offs, and a recommended option each, in
//! `docs/FILE-TRANSFER-v1.md` §14.1. Their status is unchanged —
//! **not decided, still pending design review** — and nothing in this
//! module changes with this note: the gate still enforces only the
//! TH-06 / F-05 subset, and the open-time re-check rule is still not
//! decided here.
//!
//! # QFCORE-ADR-030 decided (2026-11-23, 3m45s of thinking)
//!
//! QFCORE-ADR-030 has returned and decided all four file-transfer
//! items. This module records only the D-07 part; D-01 / D-02 /
//! D-04 live in `docs/FILE-TRANSFER-v1.md` and
//! `docs/PROTOCOL-v1.md` (and, for D-02, in `lib.rs`).
//!
//! - D-07 scheme A is **approved with conditions**; scheme B
//!   (re-canonicalize before landing) is **explicitly rejected** as
//!   a final protection — it only narrows the race window, it does
//!   not close it. Scheme C's directory-handle anchoring is kept as
//!   a **required mechanism**, not a future performance hardening.
//! - Production device-side file I/O must use a secure-open
//!   interface bound to a verified object, not a validated path
//!   string. Contract sketch (**not implemented** — there is no
//!   such function in this module, and none must be assumed):
//!   ```text
//!   validate_file_path()              → pre-check only, no file I/O
//!   secure_open_under_allowed_root()  → verified object handle /
//!                                        restricted creation handle
//!   read_or_write_verified_handle()   → operates only on the
//!                                        verified object
//!   commit_verified_temp_file()       → controlled commit inside
//!                                        the verified target dir
//!   ```
//!   Validation, opening, writing and committing must keep using
//!   the trusted handle (or an equivalent object binding) throughout
//!   — never validate a `PathBuf` once and let the caller freely
//!   re-open it later.
//! - Windows minimum rules (see FILE-TRANSFER-v1 §9.5 for the full
//!   list): trusted root handle, level-by-level verification from
//!   the root, no unauthorized reparse points / junctions, a
//!   side-effect-free handle first, exclusive temp-file creation
//!   inside the protected directory, writes only through the
//!   verified temp handle, controlled same-directory rename on a
//!   verified handle, and fail-closed (no write / overwrite /
//!   out-of-range delete) with audit on failure. NTFS junctions,
//!   mount points, hard links, alternate data streams, special
//!   file names and parent-directory replacement must all be
//!   covered; the current string checks plus
//!   `canonicalize_existing_prefix()` do not cover them alone.
//! - The gate still enforces only the TH-06 / F-05 subset. Nothing
//!   in this module implements the secure-open interface, and the
//!   Windows open-time scheme is still
//!   IMPLEMENTATION_NOT_VERIFIED — production file I/O stays
//!   blocked until it is verified. Do not present this note as
//!   proof that TOCTOU is closed in code.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::{Action, InputRejection, Session, SessionState};

/// Maximum raw path length, in bytes (UTF-8). Longer paths are rejected
/// before any filesystem access. Matches the usual `PATH_MAX` bound;
/// this is a policy constant, not a measured filesystem limit.
pub const MAX_FILE_PATH_LEN: usize = 4096;

/// Why a file path was rejected by [`validate_file_path`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum FilePathError {
    /// The path is empty.
    EmptyPath,
    /// The path exceeds [`MAX_FILE_PATH_LEN`] bytes.
    TooLong,
    /// The path contains a NUL byte.
    ContainsNul,
    /// Windows drive-letter (`C:...`) or UNC (`\\server\share`, `//server`)
    /// path. File-transfer paths never cross a drive/UNC boundary.
    DriveOrUnc,
    /// Absolute path outside every authorized root, or no authorized
    /// root exists at all (default deny).
    NotInAllowlist,
    /// A `..` component would escape the authorized root.
    TraversalEscape,
    /// Canonicalization shows the path escapes the authorized root
    /// through a symbolic link (or the symlink check itself failed —
    /// fail-closed).
    SymlinkEscape,
    /// The path normalizes to an authorized root itself (a directory,
    /// not a file).
    MissingFileName,
}

impl FilePathError {
    /// Stable machine-readable reason string (also used in audit entries).
    pub const fn reason(self) -> &'static str {
        match self {
            FilePathError::EmptyPath => "EMPTY_PATH",
            FilePathError::TooLong => "PATH_TOO_LONG",
            FilePathError::ContainsNul => "PATH_CONTAINS_NUL",
            FilePathError::DriveOrUnc => "DRIVE_OR_UNC_PATH",
            FilePathError::NotInAllowlist => "PATH_NOT_IN_ALLOWLIST",
            FilePathError::TraversalEscape => "PATH_TRAVERSAL_ESCAPE",
            FilePathError::SymlinkEscape => "SYMLINK_ESCAPE",
            FilePathError::MissingFileName => "MISSING_FILE_NAME",
        }
    }

    /// Wire error code (PROTOCOL-v1 §8). Every path rejection is a
    /// policy denial; path errors never close the session by themselves.
    pub const fn error_code(self) -> &'static str {
        "POLICY_DENIED"
    }
}

/// Explicitly authorized directories (allowlist, default deny).
///
/// Roots are canonicalized at construction, so a root given through a
/// symlink is stored in its real location. An empty list denies
/// everything. A root that does not exist fails construction:
/// authorization must never silently fall back to an implicit root.
#[derive(Debug, Clone)]
pub struct AllowedRoots {
    roots: Vec<PathBuf>,
}

impl AllowedRoots {
    /// Build the allowlist. Each root must exist; canonicalization
    /// failures are returned, not ignored.
    pub fn new(roots: &[&Path]) -> Result<Self, std::io::Error> {
        let mut canonical = Vec::with_capacity(roots.len());
        for root in roots {
            canonical.push(std::fs::canonicalize(root)?);
        }
        Ok(Self { roots: canonical })
    }

    /// Number of authorized roots.
    pub fn len(&self) -> usize {
        self.roots.len()
    }

    /// Whether the allowlist is empty (denies everything).
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// Whether `path` is exactly a root or lives under one of the roots.
    /// Component-wise: `/allowed2` is NOT under `/allowed`.
    fn contains(&self, path: &Path) -> bool {
        self.roots
            .iter()
            .any(|root| path == root || path.starts_with(root))
    }

    /// The primary root: relative paths resolve against it.
    fn primary(&self) -> &Path {
        &self.roots[0]
    }
}

/// Validate one file-transfer path against the allowlist.
///
/// Returns the resolved absolute path (lexically normalized, with the
/// existing prefix canonicalized so symlink escapes are detected).
/// The caller performs the actual I/O only after this returns `Ok`;
/// on `Err` the caller must not touch the filesystem for this path.
///
/// **Pre-check only (QFCORE-ADR-030 D-07):** the returned `PathBuf`
/// is a point-in-time verdict, not a durable open authorization.
/// Between this call and the caller's open, the path can be swapped
/// (symlink / directory rename / reparse point) to point outside
/// the allowlist — production device-side I/O must open through the
/// secure-open contract (`secure_open_under_allowed_root()` and
/// friends, not implemented here) instead of re-opening a validated
/// path string. See the negative test
/// `validated_path_is_not_a_durable_open_authorization`.
///
/// Rejection order (first hit wins, fail-closed):
/// empty → NUL → too long → drive/UNC → no roots → `..` escape →
/// absolute outside allowlist → missing file name → symlink escape.
pub fn validate_file_path(roots: &AllowedRoots, raw: &str) -> Result<PathBuf, FilePathError> {
    if raw.is_empty() {
        return Err(FilePathError::EmptyPath);
    }
    if raw.contains('\0') {
        return Err(FilePathError::ContainsNul);
    }
    if raw.len() > MAX_FILE_PATH_LEN {
        return Err(FilePathError::TooLong);
    }
    if raw.starts_with("\\\\") || raw.starts_with('\\') || raw.starts_with("//") {
        return Err(FilePathError::DriveOrUnc);
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err(FilePathError::DriveOrUnc);
    }
    if roots.is_empty() {
        return Err(FilePathError::NotInAllowlist);
    }

    // Lexical normalization: both `/` and `\` are separators (see the
    // module docs). `.` and empty components are dropped; `..` pops one
    // component and escapes the root when the stack is already empty.
    let is_absolute = raw.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for part in raw.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(FilePathError::TraversalEscape);
                }
            }
            name => stack.push(name),
        }
    }
    if stack.is_empty() {
        return Err(FilePathError::MissingFileName);
    }

    let mut candidate = if is_absolute {
        PathBuf::from("/")
    } else {
        roots.primary().to_path_buf()
    };
    for component in &stack {
        candidate.push(component);
    }

    // An absolute path must already sit inside a root lexically;
    // a relative path does by construction (primary root).
    if is_absolute && !roots.contains(&candidate) {
        return Err(FilePathError::NotInAllowlist);
    }
    // A path that IS a root (a directory, not a file) is rejected.
    if roots.roots.contains(&candidate) {
        return Err(FilePathError::MissingFileName);
    }

    // Symlink escape: canonicalize the nearest existing ancestor (the
    // path itself when it exists, so a final-component symlink is
    // resolved too) and re-check containment. Canonicalization is a
    // metadata-only read; it creates, writes or deletes nothing.
    let canonical = canonicalize_existing_prefix(&candidate)?;
    if !roots.contains(&canonical) {
        return Err(FilePathError::SymlinkEscape);
    }
    if roots.roots.contains(&canonical) {
        return Err(FilePathError::MissingFileName);
    }
    Ok(canonical)
}

/// Canonicalize `path`'s nearest existing ancestor and re-append the
/// remaining (not-yet-existing) components. Fails closed with
/// [`FilePathError::SymlinkEscape`] when no ancestor can be
/// canonicalized.
fn canonicalize_existing_prefix(path: &Path) -> Result<PathBuf, FilePathError> {
    let mut existing = path.to_path_buf();
    let mut suffix: Vec<OsString> = Vec::new();
    loop {
        match std::fs::canonicalize(&existing) {
            Ok(canonical) => {
                let mut out = canonical;
                for component in suffix.iter().rev() {
                    out.push(component);
                }
                return Ok(out);
            }
            Err(_) => match existing.file_name() {
                Some(name) => {
                    suffix.push(name.to_os_string());
                    existing.pop();
                }
                // Reached the filesystem root without a canonicalizable
                // ancestor: fail closed rather than guessing.
                None => return Err(FilePathError::SymlinkEscape),
            },
        }
    }
}

/// A file operation the gate can authorize.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum FileOperation {
    /// Read a file (`file.read`).
    Read,
    /// Write a file (`file.write`).
    Write,
}

impl FileOperation {
    /// The capability that authorizes this operation.
    pub const fn required_action(self) -> Action {
        match self {
            FileOperation::Read => Action::FileRead,
            FileOperation::Write => Action::FileWrite,
        }
    }

    /// Protocol capability name.
    pub const fn name(self) -> &'static str {
        match self {
            FileOperation::Read => "file.read",
            FileOperation::Write => "file.write",
        }
    }
}

/// Why the gate denied a file operation.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum FileAccessDenial {
    /// The session is `Closed`.
    SessionExpired,
    /// The authorization credential expired (`now >= expires_at_ms`).
    CredentialExpired,
    /// The active lease expired (`now >= lease_deadline`, 30 s).
    LeaseExpired,
    /// The session is not `InputReady`.
    NotInputReady,
    /// No snapshot, wrong generation/session binding, or the required
    /// capability is not granted — including any `automation.execute`
    /// attempt, which has no granting capability in v1.
    PolicyDenied,
    /// The path itself was rejected (see [`FilePathError`]).
    Path(FilePathError),
}

impl FileAccessDenial {
    /// Stable machine-readable reason string (also used in audit entries).
    pub fn reason(&self) -> &'static str {
        match self {
            FileAccessDenial::SessionExpired => "SESSION_EXPIRED",
            FileAccessDenial::CredentialExpired => "CREDENTIAL_EXPIRED",
            FileAccessDenial::LeaseExpired => "LEASE_EXPIRED",
            FileAccessDenial::NotInputReady => "INPUT_NOT_READY",
            FileAccessDenial::PolicyDenied => "POLICY_DENIED",
            FileAccessDenial::Path(err) => err.reason(),
        }
    }

    /// Wire error code (PROTOCOL-v1 §8).
    pub fn error_code(&self) -> &'static str {
        match self {
            FileAccessDenial::SessionExpired | FileAccessDenial::CredentialExpired => {
                "SESSION_EXPIRED"
            }
            FileAccessDenial::LeaseExpired => "LEASE_EXPIRED",
            FileAccessDenial::NotInputReady => "INPUT_NOT_READY",
            FileAccessDenial::PolicyDenied | FileAccessDenial::Path(_) => "POLICY_DENIED",
        }
    }
}

/// Allowed / denied outcome of one gated file operation.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum FileAuditDecision {
    /// The operation was allowed (path resolved, caller may do I/O).
    Allowed,
    /// The operation was denied; no file I/O was performed for it.
    Denied,
}

/// One audit-log entry: every gated decision is recorded, denials
/// included. Denials carry the stable [`FileAccessDenial::reason`]
/// string; allowed entries carry `"ALLOWED"`.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct FileAuditEntry {
    /// Sequence number within this gate's log (0-based, in order).
    pub seq: u64,
    /// Session monotonic time (ms) when the decision was made.
    pub now_ms: u64,
    /// The requested operation.
    pub operation: FileOperation,
    /// The raw path exactly as requested (never canonicalized here:
    /// the audit must show what was asked for, not what it resolved to).
    pub raw_path: String,
    /// Outcome.
    pub decision: FileAuditDecision,
    /// `"ALLOWED"`, or the denial reason.
    pub reason: &'static str,
}

/// The file-access gate: allowlist + audit log + the single choke point.
///
/// Server side and device side run the same gate with their own
/// allowlist; either side denying is a denial. The gate itself never
/// performs file I/O beyond the metadata-only canonicalization inside
/// [`validate_file_path`].
#[derive(Debug)]
pub struct FileAccessGate {
    roots: AllowedRoots,
    audit: Vec<FileAuditEntry>,
}

impl FileAccessGate {
    /// Build a gate over an explicit allowlist (default deny).
    pub fn new(roots: AllowedRoots) -> Self {
        Self {
            roots,
            audit: Vec::new(),
        }
    }

    /// The allowlist this gate enforces.
    pub fn roots(&self) -> &AllowedRoots {
        &self.roots
    }

    /// Full audit log, in decision order.
    pub fn audit_log(&self) -> &[FileAuditEntry] {
        &self.audit
    }

    /// Number of allowed decisions so far.
    pub fn allowed_count(&self) -> usize {
        self.audit
            .iter()
            .filter(|entry| entry.decision == FileAuditDecision::Allowed)
            .count()
    }

    /// Number of denied decisions so far.
    pub fn denied_count(&self) -> usize {
        self.audit
            .iter()
            .filter(|entry| entry.decision == FileAuditDecision::Denied)
            .count()
    }

    /// Authorize one file operation.
    ///
    /// Checks, in order: session not `Closed`; lease not expired
    /// (30 s); session `InputReady`; credential not expired
    /// (snapshot `expires_at_ms`); unified [`Session::authorize_action`]
    /// (generation + session binding + capability, TH-06); path
    /// validation ([`validate_file_path`]).
    ///
    /// On success returns the resolved absolute path; the caller may
    /// then perform the I/O. On failure returns the denial and the
    /// caller must not touch the filesystem for this path. Either way
    /// the decision is appended to the audit log first.
    pub fn authorize_file_operation(
        &mut self,
        session: &Session,
        operation: FileOperation,
        raw_path: &str,
    ) -> Result<PathBuf, FileAccessDenial> {
        let now_ms = session.now_ms();
        let result = self.authorize_inner(session, operation, raw_path);
        let (decision, reason) = match &result {
            Ok(_) => (FileAuditDecision::Allowed, "ALLOWED"),
            Err(denial) => (FileAuditDecision::Denied, denial.reason()),
        };
        self.audit.push(FileAuditEntry {
            seq: self.audit.len() as u64,
            now_ms,
            operation,
            raw_path: raw_path.to_string(),
            decision,
            reason,
        });
        result
    }

    fn authorize_inner(
        &self,
        session: &Session,
        operation: FileOperation,
        raw_path: &str,
    ) -> Result<PathBuf, FileAccessDenial> {
        if session.state() == SessionState::Closed {
            return Err(FileAccessDenial::SessionExpired);
        }
        if let Some(deadline) = session.lease_deadline() {
            if session.now_ms() >= deadline {
                return Err(FileAccessDenial::LeaseExpired);
            }
        }
        if session.state() != SessionState::InputReady {
            return Err(FileAccessDenial::NotInputReady);
        }
        if let Some(expires_at) = session.authorization_expires_at_ms() {
            if session.now_ms() >= expires_at {
                return Err(FileAccessDenial::CredentialExpired);
            }
        }
        session
            .authorize_action(operation.required_action())
            .map_err(|rejection| match rejection {
                InputRejection::SessionExpired => FileAccessDenial::SessionExpired,
                InputRejection::LeaseExpired => FileAccessDenial::LeaseExpired,
                _ => FileAccessDenial::PolicyDenied,
            })?;
        validate_file_path(&self.roots, raw_path).map_err(FileAccessDenial::Path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Unique temp dir for one test, removed on drop.
    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "qfcore-s05-p03-{}-{}-{}",
                tag,
                std::process::id(),
                n
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn sub(&self, name: &str) -> PathBuf {
            let dir = self.path.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            dir
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn validate_rejects_empty_nul_and_overlong() {
        let dir = TestDir::new("lexical");
        let allowed = dir.sub("allowed");
        let roots = AllowedRoots::new(&[allowed.as_path()]).unwrap();
        assert_eq!(
            validate_file_path(&roots, ""),
            Err(FilePathError::EmptyPath)
        );
        assert_eq!(
            validate_file_path(&roots, "a\0b.txt"),
            Err(FilePathError::ContainsNul)
        );
        let long = "a".repeat(MAX_FILE_PATH_LEN + 1);
        assert_eq!(
            validate_file_path(&roots, &long),
            Err(FilePathError::TooLong)
        );
        // Exactly at the limit is a length pass (other checks still run).
        let at_limit = format!("{}.txt", "a".repeat(MAX_FILE_PATH_LEN - 5));
        assert!(validate_file_path(&roots, &at_limit).is_ok());
    }

    #[test]
    fn validate_rejects_drive_and_unc() {
        let dir = TestDir::new("drive");
        let allowed = dir.sub("allowed");
        let roots = AllowedRoots::new(&[allowed.as_path()]).unwrap();
        for raw in [
            r"C:\Windows\secret.txt",
            "C:/Windows/secret.txt",
            r"\\server\share\secret.txt",
            "//server/share/secret.txt",
            r"\relative\to\drive.txt",
            "D:secret.txt",
        ] {
            assert_eq!(
                validate_file_path(&roots, raw),
                Err(FilePathError::DriveOrUnc),
                "raw path {raw:?} must be rejected as drive/UNC"
            );
        }
    }

    #[test]
    fn validate_rejects_dotdot_escape_but_allows_dotdot_within_root() {
        let dir = TestDir::new("traversal");
        let allowed = dir.sub("allowed");
        let roots = AllowedRoots::new(&[allowed.as_path()]).unwrap();
        // Escaping `..` is rejected, including after descending first.
        for raw in [
            "../escape.txt",
            "sub/../../escape.txt",
            "..",
            "a/../../../escape.txt",
        ] {
            assert_eq!(
                validate_file_path(&roots, raw),
                Err(FilePathError::TraversalEscape),
                "raw path {raw:?} must be rejected as traversal"
            );
        }
        // `..` that stays inside the root normalizes fine.
        let resolved = validate_file_path(&roots, "sub/../file.txt").unwrap();
        assert_eq!(resolved, allowed.join("file.txt"));
    }

    #[test]
    fn validate_rejects_absolute_outside_allowlist() {
        let dir = TestDir::new("absolute");
        let allowed = dir.sub("allowed");
        let other = dir.sub("other");
        let roots = AllowedRoots::new(&[allowed.as_path()]).unwrap();
        assert_eq!(
            validate_file_path(&roots, other.join("file.txt").to_str().unwrap()),
            Err(FilePathError::NotInAllowlist)
        );
        // Absolute path inside the root is allowed.
        let resolved =
            validate_file_path(&roots, allowed.join("file.txt").to_str().unwrap()).unwrap();
        assert_eq!(resolved, allowed.join("file.txt"));
        // A sibling whose name merely shares a prefix is NOT inside.
        let sibling = dir.path.join("allowed2");
        std::fs::create_dir_all(&sibling).unwrap();
        assert_eq!(
            validate_file_path(&roots, sibling.join("file.txt").to_str().unwrap()),
            Err(FilePathError::NotInAllowlist)
        );
    }

    #[test]
    fn validate_rejects_bare_root_and_dot() {
        let dir = TestDir::new("dirname");
        let allowed = dir.sub("allowed");
        let roots = AllowedRoots::new(&[allowed.as_path()]).unwrap();
        assert_eq!(
            validate_file_path(&roots, "."),
            Err(FilePathError::MissingFileName)
        );
        assert_eq!(
            validate_file_path(&roots, allowed.to_str().unwrap()),
            Err(FilePathError::MissingFileName)
        );
    }

    #[test]
    fn validate_empty_allowlist_denies_everything() {
        let roots = AllowedRoots::new(&[]).unwrap();
        assert!(roots.is_empty());
        assert_eq!(
            validate_file_path(&roots, "file.txt"),
            Err(FilePathError::NotInAllowlist)
        );
    }

    #[test]
    fn allowed_roots_new_requires_existing_root() {
        let missing = std::env::temp_dir().join("qfcore-s05-p03-definitely-missing-root");
        assert!(AllowedRoots::new(&[missing.as_path()]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn validate_rejects_symlink_escape() {
        use std::os::unix::fs::symlink;
        let dir = TestDir::new("symlink");
        let allowed = dir.sub("allowed");
        let other = dir.sub("other");
        std::fs::write(other.join("secret.txt"), b"sentinel").unwrap();
        symlink(&other, allowed.join("link")).unwrap();
        let roots = AllowedRoots::new(&[allowed.as_path()]).unwrap();
        // Symlinked directory pointing outside the root.
        assert_eq!(
            validate_file_path(&roots, "link/secret.txt"),
            Err(FilePathError::SymlinkEscape)
        );
        // Symlinked file pointing outside the root.
        symlink(other.join("secret.txt"), allowed.join("evil.txt")).unwrap();
        assert_eq!(
            validate_file_path(&roots, "evil.txt"),
            Err(FilePathError::SymlinkEscape)
        );
        // The target itself is untouched by the rejected validation.
        assert_eq!(
            std::fs::read(other.join("secret.txt")).unwrap(),
            b"sentinel"
        );
    }

    #[cfg(unix)]
    #[test]
    fn validate_allows_symlink_within_root() {
        use std::os::unix::fs::symlink;
        let dir = TestDir::new("symlink-in");
        let allowed = dir.sub("allowed");
        std::fs::create_dir_all(allowed.join("real")).unwrap();
        symlink(allowed.join("real"), allowed.join("alias")).unwrap();
        let roots = AllowedRoots::new(&[allowed.as_path()]).unwrap();
        // A symlink that stays inside the root is fine; it resolves
        // to its real location under the root.
        let resolved = validate_file_path(&roots, "alias/file.txt").unwrap();
        assert_eq!(resolved, allowed.join("real").join("file.txt"));
    }

    #[cfg(unix)]
    #[test]
    fn validated_path_is_not_a_durable_open_authorization() {
        // QFCORE-ADR-030 D-07 negative test: a path that validated
        // a moment ago is not a durable authorization to open it.
        // The attacker swaps the validated file for a symlink to
        // outside the allowlist between validation and open; only a
        // fresh validation (or, in production, the secure-open
        // contract) catches it. Trusting the earlier `Ok` PathBuf
        // would open the escape target.
        use std::os::unix::fs::symlink;
        let dir = TestDir::new("toctou");
        let allowed = dir.sub("allowed");
        let other = dir.sub("other");
        std::fs::write(other.join("secret.txt"), b"sentinel").unwrap();
        let target = allowed.join("victim.txt");
        std::fs::write(&target, b"benign").unwrap();
        let roots = AllowedRoots::new(&[allowed.as_path()]).unwrap();
        // First validation passes and returns the real path.
        let first = validate_file_path(&roots, "victim.txt").unwrap();
        assert_eq!(first, target);
        // Attacker replaces the file with a symlink escaping the root.
        std::fs::remove_file(&target).unwrap();
        symlink(other.join("secret.txt"), &target).unwrap();
        // The old verdict is stale: re-validation must now refuse,
        // and the secret must be untouched by validation itself.
        assert_eq!(
            validate_file_path(&roots, "victim.txt"),
            Err(FilePathError::SymlinkEscape)
        );
        assert_eq!(
            std::fs::read(other.join("secret.txt")).unwrap(),
            b"sentinel"
        );
    }

    #[test]
    fn path_error_reasons_are_stable() {
        assert_eq!(FilePathError::EmptyPath.reason(), "EMPTY_PATH");
        assert_eq!(
            FilePathError::TraversalEscape.reason(),
            "PATH_TRAVERSAL_ESCAPE"
        );
        assert_eq!(FilePathError::SymlinkEscape.reason(), "SYMLINK_ESCAPE");
        assert_eq!(FilePathError::TraversalEscape.error_code(), "POLICY_DENIED");
    }

    #[test]
    fn denial_reasons_and_wire_codes() {
        assert_eq!(
            FileAccessDenial::CredentialExpired.reason(),
            "CREDENTIAL_EXPIRED"
        );
        assert_eq!(
            FileAccessDenial::CredentialExpired.error_code(),
            "SESSION_EXPIRED"
        );
        assert_eq!(FileAccessDenial::LeaseExpired.error_code(), "LEASE_EXPIRED");
        assert_eq!(
            FileAccessDenial::Path(FilePathError::DriveOrUnc).reason(),
            "DRIVE_OR_UNC_PATH"
        );
        assert_eq!(
            FileAccessDenial::Path(FilePathError::DriveOrUnc).error_code(),
            "POLICY_DENIED"
        );
    }
}

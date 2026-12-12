//! Directory allow-list and path authorization (Sprint 05, P0-3).
//!
//! Contract: `docs/FILE-TRANSFER-v1.md` §9. The file service may only
//! touch paths under explicitly allow-listed root directories; read
//! and write roots are authorized separately and the default is deny
//! (an empty allow-list allows nothing). The allow-list is owner
//! configuration — never peer-supplied.
//!
//! Two validation layers, both always applied:
//! 1. String layer (platform-independent, so Windows semantics are
//!    testable on Linux): peer-supplied relative paths and file
//!    names reject `..` traversal, UNC / device paths (`\\?\`,
//!    `\\.\`, `\\server\share`), drive-relative paths (`C:foo`),
//!    alternate data streams (`file:stream`), reserved device
//!    names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`,
//!    `LPT1`..`LPT9`, also with an extension or trailing
//!    dot/space), trailing dots/spaces, 8.3 short names
//!    (`PROGRA~1`), and Windows-invalid characters / control
//!    characters. Host paths (owner-configured roots and
//!    candidates derived from them) use the same checks except
//!    that a drive-absolute path is the legitimate host-absolute
//!    form on Windows, and 8.3 short-name components are judged
//!    only after canonicalization expands them (`RUNNER~1` in a
//!    temp/user directory must not make a legitimate root
//!    unusable); containment is always decided on the canonical
//!    form, so a short name can never alias its way out of a root.
//! 2. Resolution layer: roots are canonicalized at construction
//!    and the candidate is canonicalized (nearest existing
//!    ancestor for not-yet-created write targets) so symlinks /
//!    junctions and 8.3 aliases are resolved, and the resolved
//!    path must still be inside an allow-listed root. A path that
//!    is lexically inside a root but resolves outside it is
//!    `LinkEscape`. Windows canonicalization returns the
//!    extended-length `\\?\` prefix; it is stripped so roots,
//!    resolved candidates and handle final paths compare in one
//!    form.
//!
//! Object layer (P0-16): authorization is not finished at the path
//! check. [`PathAllowlist::open_read`] /
//! [`PathAllowlist::open_write_file`] / [`PathAllowlist::open_dir`]
//! open the resolved path and then verify the *opened object* —
//! its final path (Linux `/proc/self/fd/<fd>`, Windows
//! `GetFinalPathNameByHandleW`) must still be inside an
//! allow-listed root for the access, and the object identity
//! (device+inode / volume+file-index) must match the identity the
//! final path currently names. A symlink swapped in between the
//! path check and the open, an unlinked object, or a replaced
//! object is denied (`PATH_OBJECT_MISMATCH` / `PATH_LINK_ESCAPE`)
//! before any byte is read or written through the handle. Callers
//! keep the handle (never re-open by path) and re-verify with
//! [`PathAllowlist::verify_opened`] before rename / chunk reads.
//! Residual window: none for data through the verified handle —
//! the handle pins the object. Rename-into-place additionally
//! re-verifies destination-directory identity and, after the
//! rename, final-object identity (see `file_transfer`).
//! The Windows handle path is implemented via direct FFI but is
//! **unverified** (no Windows host yet, P0-14).
//!
//! Configuration: this crate has no `serde` dependency, so the
//! allow-list uses a hand-written line format (see
//! [`PathAllowlist::parse_config`]); adding serde later must keep
//! default-deny semantics.

use std::fs::File;
use std::path::{Component, Path, PathBuf};

/// Which access is being authorized. Read and write roots are
/// separate: a read root never implies write and vice versa.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum PathAccess {
    Read,
    Write,
}

impl PathAccess {
    pub const fn as_str(self) -> &'static str {
        match self {
            PathAccess::Read => "read",
            PathAccess::Write => "write",
        }
    }
}

/// Why a path was denied. Each attack class has its own stable code
/// so audit logs and peer-facing `POLICY_DENIED` mapping can tell
/// them apart (FILE-TRANSFER-v1 §9.7).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum PathDenyKind {
    /// Empty path.
    EmptyPath,
    /// Resolved path is not under any allow-listed root for the
    /// requested access (includes relative candidates and
    /// read/write root confusion).
    NotAllowlisted,
    /// A `..` component (directory traversal).
    Traversal,
    /// Absolute path where a relative one was required
    /// ([`PathAllowlist::resolve_relative`]), including drive-letter
    /// absolute paths.
    AbsolutePath,
    /// UNC path (`\\server\share\...`).
    UncPath,
    /// Device path (`\\?\...`, `\\.\...`) or drive-relative `C:foo`.
    DevicePath,
    /// Alternate data stream (`file.txt:hidden`).
    AlternateDataStream,
    /// Reserved Windows device name (`CON`, `NUL.txt`, `COM1`, ...).
    ReservedName,
    /// Component ending in a dot or space (Windows strips these,
    /// so `file.txt.` aliases `file.txt`).
    TrailingDotOrSpace,
    /// 8.3 short file name (`PROGRA~1`) — may alias a long name
    /// outside the intended root on Windows.
    ShortName,
    /// Windows-invalid character or control character.
    InvalidComponent,
    /// Lexically inside a root, but symlink/junction resolution
    /// lands outside every root.
    LinkEscape,
    /// The opened object's final path / identity does not match
    /// what was authorized (swapped, replaced or unlinked object).
    ObjectMismatch,
    /// Allow-list configuration error (root missing / not a
    /// directory / unparseable config line).
    InvalidRoot,
    /// I/O error while canonicalizing.
    Io,
}

impl PathDenyKind {
    pub const fn code(self) -> &'static str {
        match self {
            PathDenyKind::EmptyPath => "PATH_EMPTY",
            PathDenyKind::NotAllowlisted => "PATH_NOT_ALLOWLISTED",
            PathDenyKind::Traversal => "PATH_TRAVERSAL",
            PathDenyKind::AbsolutePath => "PATH_ABSOLUTE",
            PathDenyKind::UncPath => "PATH_UNC",
            PathDenyKind::DevicePath => "PATH_DEVICE",
            PathDenyKind::AlternateDataStream => "PATH_ADS",
            PathDenyKind::ReservedName => "PATH_RESERVED_NAME",
            PathDenyKind::TrailingDotOrSpace => "PATH_TRAILING_DOT_SPACE",
            PathDenyKind::ShortName => "PATH_SHORT_NAME",
            PathDenyKind::InvalidComponent => "PATH_INVALID_COMPONENT",
            PathDenyKind::LinkEscape => "PATH_LINK_ESCAPE",
            PathDenyKind::ObjectMismatch => "PATH_OBJECT_MISMATCH",
            PathDenyKind::InvalidRoot => "PATH_INVALID_ROOT",
            PathDenyKind::Io => "PATH_IO",
        }
    }
}

/// A denied path check. Carries no file contents.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PathPolicyError {
    pub kind: PathDenyKind,
    pub access: PathAccess,
    /// The requested path as supplied (for audit; never contents).
    pub requested: String,
    /// Canonicalized form when resolution got that far.
    pub resolved: Option<PathBuf>,
}

impl PathPolicyError {
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl std::fmt::Display for PathPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "path denied ({} {}): {}",
            self.access.as_str(),
            self.kind.code(),
            self.requested
        )
    }
}

impl std::error::Error for PathPolicyError {}

/// Structured audit record for one decision (allow or deny).
/// Fields map 1:1 to log keys; callers add trace/session/transfer
/// ids (FILE-TRANSFER-v1 §9.7, §11).
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PathDecision {
    pub access: PathAccess,
    pub requested: String,
    pub resolved: Option<PathBuf>,
    pub matched_root: Option<PathBuf>,
    pub allowed: bool,
    pub deny_code: Option<&'static str>,
}

impl PathDecision {
    /// `key=value` audit fields, stable order.
    pub fn audit_fields(&self) -> Vec<(&'static str, String)> {
        vec![
            ("event", "path_policy_decision".to_string()),
            ("access", self.access.as_str().to_string()),
            ("allowed", self.allowed.to_string()),
            ("deny_code", self.deny_code.unwrap_or("-").to_string()),
            ("requested_path", self.requested.clone()),
            (
                "resolved_path",
                self.resolved
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ),
            (
                "matched_root",
                self.matched_root
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ),
        ]
    }
}

/// An authorized path: the canonicalized target plus the root that
/// authorized it. Callers must open `resolved`, not the raw request.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AuthorizedPath {
    pub resolved: PathBuf,
    pub matched_root: PathBuf,
    pub decision: PathDecision,
}

/// Stable identity of one filesystem object: (device, inode) on
/// Unix, (volume serial, file index) on Windows. Two handles with
/// the same identity are the same object regardless of path.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct FileIdentity {
    pub volume: u64,
    pub index: u64,
}

/// Identity of the object a metadata record describes.
pub fn identity_of(metadata: &std::fs::Metadata) -> Option<FileIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(FileIdentity {
            volume: metadata.dev(),
            index: metadata.ino(),
        })
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // std exposes volume serial + file index only via unstable
        // APIs; identity for open handles comes from
        // GetFileInformationByHandle (see handle_identity). A bare
        // metadata record cannot prove identity on Windows.
        let _ = metadata;
        None
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = metadata;
        None
    }
}

/// Identity of the object currently named by `path` (follows
/// symlinks). `None` when it cannot be established — callers must
/// fail closed, never treat `None` as a match.
pub fn identity_at(path: &Path) -> Option<FileIdentity> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS
            .open(path)
            .ok()?;
        handle_identity(&file)
    }
    #[cfg(not(windows))]
    {
        std::fs::metadata(path).ok().and_then(|m| identity_of(&m))
    }
}

/// Result of verifying an opened object against the allow-list.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct VerifiedObject {
    pub identity: FileIdentity,
    pub final_path: PathBuf,
    pub matched_root: PathBuf,
}

/// An opened, object-verified file or directory. Data must flow
/// through this handle; re-opening by path would reopen the
/// TOCTOU window this type exists to close.
#[derive(Debug)]
pub struct OpenedObject {
    file: File,
    identity: FileIdentity,
    final_path: PathBuf,
    matched_root: PathBuf,
    access: PathAccess,
}

impl OpenedObject {
    pub fn file(&self) -> &File {
        &self.file
    }
    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }
    pub const fn identity(&self) -> FileIdentity {
        self.identity
    }
    pub fn final_path(&self) -> &Path {
        &self.final_path
    }
    pub fn matched_root(&self) -> &Path {
        &self.matched_root
    }
    pub const fn access(&self) -> PathAccess {
        self.access
    }
    pub fn into_file(self) -> File {
        self.file
    }
}

const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validate one path component under Windows semantics (string
/// layer; runs identically on every platform). This is the strict
/// form for peer-supplied names: 8.3 short names are rejected.
pub fn validate_component(component: &str) -> Result<(), PathDenyKind> {
    validate_component_inner(component, false)
}

/// Host-path component validation: identical to
/// [`validate_component`] except 8.3 short-name-shaped components
/// pass this layer — they are judged after canonicalization
/// expands the alias, with containment decided on the canonical
/// form (see module docs).
fn validate_component_host(component: &str) -> Result<(), PathDenyKind> {
    validate_component_inner(component, true)
}

fn validate_component_inner(component: &str, allow_short_name: bool) -> Result<(), PathDenyKind> {
    if component.is_empty() {
        return Err(PathDenyKind::InvalidComponent);
    }
    if component == ".." {
        return Err(PathDenyKind::Traversal);
    }
    if component == "." {
        return Ok(());
    }
    if component.ends_with('.') || component.ends_with(' ') {
        // `CON.` / `file.txt ` alias the stripped name on Windows;
        // check reserved first so `NUL.` reports as reserved.
        let stripped = component.trim_end_matches(['.', ' ']);
        if is_reserved(stripped) {
            return Err(PathDenyKind::ReservedName);
        }
        return Err(PathDenyKind::TrailingDotOrSpace);
    }
    if component.contains(':') {
        return Err(PathDenyKind::AlternateDataStream);
    }
    if component
        .chars()
        .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Err(PathDenyKind::InvalidComponent);
    }
    if is_reserved(component) {
        return Err(PathDenyKind::ReservedName);
    }
    if !allow_short_name && is_short_name(component) {
        return Err(PathDenyKind::ShortName);
    }
    Ok(())
}

fn is_reserved(component: &str) -> bool {
    // Reserved check applies to the stem before the first dot:
    // `NUL.txt` is still the NUL device on Windows.
    let stem = component.split('.').next().unwrap_or(component);
    let upper = stem.trim_end_matches(['.', ' ']).to_ascii_uppercase();
    RESERVED.contains(&upper.as_str())
}

fn is_short_name(component: &str) -> bool {
    // 8.3 alias shape: up to 8 chars, `~`, digits, optional `.ext`
    // (<=3 chars). `PROGRA~1`, `LONGFI~1.TXT`. A literal `~` not in
    // this shape (e.g. `my~file.txt`) is not a short name.
    let (stem, ext_ok) = match component.split_once('.') {
        Some((stem, ext)) => (
            stem,
            !ext.is_empty() && ext.len() <= 3 && !ext.contains('.'),
        ),
        None => (component, true),
    };
    if !ext_ok {
        return false;
    }
    let Some((head, tail)) = stem.split_once('~') else {
        return false;
    };
    !head.is_empty()
        && head.len() <= 6
        && !tail.is_empty()
        && tail.chars().all(|c| c.is_ascii_digit())
}

/// String-layer validation of a whole path (either separator).
/// Returns the deny kind for UNC/device/drive/ADS/reserved/etc.
pub fn validate_path_string(raw: &str) -> Result<(), PathDenyKind> {
    if raw.is_empty() {
        return Err(PathDenyKind::EmptyPath);
    }
    if raw.contains('\0') || raw.chars().any(|c| c.is_control()) {
        return Err(PathDenyKind::InvalidComponent);
    }
    let normalized = raw.replace('\\', "/");
    if let Some(rest) = normalized.strip_prefix("//") {
        // `//?/...` and `//./...` are device paths; anything else
        // with a double leading separator is UNC.
        if rest.starts_with("?/") || rest.starts_with("./") || rest == "?" || rest == "." {
            return Err(PathDenyKind::DevicePath);
        }
        return Err(PathDenyKind::UncPath);
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        // `C:/...` drive-absolute, `C:foo` drive-relative: both are
        // Windows-absolute injections in a relative context and are
        // never valid allow-list candidates on their own; the
        // resolution layer only accepts host-absolute paths, so
        // classify here and let callers map to POLICY_DENIED.
        if bytes.len() == 2 || bytes[2] != b'/' {
            return Err(PathDenyKind::DevicePath);
        }
        return Err(PathDenyKind::AbsolutePath);
    }
    for component in normalized.split('/') {
        if component.is_empty() {
            continue; // leading / repeated separators
        }
        validate_component(component)?;
    }
    Ok(())
}

/// String-layer validation of a *host* path: an owner-configured
/// root or a candidate derived from one (never a raw peer string —
/// those go through [`validate_path_string`]). Differences: a
/// drive-absolute path (`C:\...`) is the legitimate host-absolute
/// form when `host_windows` (production passes `cfg!(windows)`;
/// the parameter keeps the semantics testable on Linux), and 8.3
/// short-name components pass pending canonicalization. UNC,
/// device, drive-relative, traversal, ADS, reserved-name,
/// trailing dot/space and invalid-character checks are unchanged.
fn validate_host_path_string(raw: &str, host_windows: bool) -> Result<(), PathDenyKind> {
    if raw.is_empty() {
        return Err(PathDenyKind::EmptyPath);
    }
    if raw.contains('\0') || raw.chars().any(|c| c.is_control()) {
        return Err(PathDenyKind::InvalidComponent);
    }
    let normalized = raw.replace('\\', "/");
    if let Some(rest) = normalized.strip_prefix("//") {
        if rest.starts_with("?/") || rest.starts_with("./") || rest == "?" || rest == "." {
            return Err(PathDenyKind::DevicePath);
        }
        return Err(PathDenyKind::UncPath);
    }
    let bytes = normalized.as_bytes();
    let mut rest = normalized.as_str();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        if bytes.len() == 2 || bytes[2] != b'/' {
            return Err(PathDenyKind::DevicePath);
        }
        if !host_windows {
            // A Windows drive path on a non-Windows host is never a
            // legitimate host path; never reinterpret it.
            return Err(PathDenyKind::AbsolutePath);
        }
        rest = &normalized[2..];
    }
    for component in rest.split('/') {
        if component.is_empty() {
            continue;
        }
        validate_component_host(component)?;
    }
    Ok(())
}

/// Strip the Windows extended-length prefix that
/// `std::fs::canonicalize` returns (`\\?\C:\...`,
/// `\\?\UNC\server\share\...`) so canonical roots, resolved
/// candidates and handle final paths share one comparable form.
/// Purely lexical and platform-independent (testable on Linux);
/// a no-op for ordinary POSIX paths.
fn normalize_canonical(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path
}

/// Lexical containment with optional Windows case-folding. Kept
/// separate so the case-insensitive semantics are testable on Linux
/// (production passes `cfg!(windows)`).
fn lexically_within(path: &Path, root: &Path, case_insensitive: bool) -> bool {
    let mut p = path.components();
    for r in root.components() {
        match p.next() {
            Some(c) if components_eq(&c, &r, case_insensitive) => {}
            _ => return false,
        }
    }
    true
}

fn components_eq(a: &Component<'_>, b: &Component<'_>, case_insensitive: bool) -> bool {
    if !case_insensitive {
        return a == b;
    }
    a.as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
}

/// Owner-configured directory allow-list. Roots are canonicalized
/// at construction and must be existing directories.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct PathAllowlist {
    read_roots: Vec<PathBuf>,
    write_roots: Vec<PathBuf>,
}

impl PathAllowlist {
    /// Empty allow-list: denies everything (default deny).
    pub fn deny_all() -> Self {
        Self::default()
    }

    pub fn new(read_roots: &[PathBuf], write_roots: &[PathBuf]) -> Result<Self, PathPolicyError> {
        Ok(Self {
            read_roots: canonical_roots(read_roots, PathAccess::Read)?,
            write_roots: canonical_roots(write_roots, PathAccess::Write)?,
        })
    }

    /// Hand-written config format (no serde in this crate):
    /// ```text
    /// # comment
    /// read = /srv/share/incoming
    /// write = /srv/share/outgoing
    /// ```
    /// Unknown keys / malformed lines are errors, never ignored.
    pub fn parse_config(text: &str) -> Result<Self, PathPolicyError> {
        let mut read = Vec::new();
        let mut write = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let err = |access| PathPolicyError {
                kind: PathDenyKind::InvalidRoot,
                access,
                requested: format!("config line {}", index + 1),
                resolved: None,
            };
            let Some((key, value)) = line.split_once('=') else {
                return Err(err(PathAccess::Read));
            };
            let value = value.trim();
            if value.is_empty() {
                return Err(err(PathAccess::Read));
            }
            match key.trim() {
                "read" => read.push(PathBuf::from(value)),
                "write" => write.push(PathBuf::from(value)),
                _ => return Err(err(PathAccess::Read)),
            }
        }
        Self::new(&read, &write)
    }

    /// Serialize back to the config line format.
    pub fn to_config_string(&self) -> String {
        let mut out = String::new();
        for root in &self.read_roots {
            out.push_str(&format!("read = {}\n", root.display()));
        }
        for root in &self.write_roots {
            out.push_str(&format!("write = {}\n", root.display()));
        }
        out
    }

    pub fn read_roots(&self) -> &[PathBuf] {
        &self.read_roots
    }

    pub fn write_roots(&self) -> &[PathBuf] {
        &self.write_roots
    }

    fn roots(&self, access: PathAccess) -> &[PathBuf] {
        match access {
            PathAccess::Read => &self.read_roots,
            PathAccess::Write => &self.write_roots,
        }
    }

    /// Evaluate a candidate absolute path; always returns a
    /// decision (for audit), allow or deny.
    pub fn evaluate(&self, access: PathAccess, candidate: &Path) -> PathDecision {
        let requested = candidate.display().to_string();
        let deny = |kind: PathDenyKind, resolved: Option<PathBuf>| PathDecision {
            access,
            requested: requested.clone(),
            resolved,
            matched_root: None,
            allowed: false,
            deny_code: Some(kind.code()),
        };
        // Host-path layer: on Windows a drive-absolute candidate
        // is the normal form, and short-name components are
        // expanded by resolution below before containment is
        // judged. UNC/device/drive-relative/traversal/ADS/
        // reserved checks still deny here.
        if let Err(kind) = validate_host_path_string(&requested, cfg!(windows)) {
            return deny(kind, None);
        }
        if !candidate.is_absolute() {
            return deny(PathDenyKind::NotAllowlisted, None);
        }
        let resolved = match resolve_candidate(candidate) {
            Ok(p) => p,
            Err(kind) => return deny(kind, None),
        };
        // The canonical form itself must be clean (e.g. a symlink
        // inside a root pointing at an ADS-shaped name): short
        // names have been expanded by now, everything else is
        // re-checked on the resolved truth.
        if let Err(kind) = validate_host_path_string(&resolved.display().to_string(), cfg!(windows))
        {
            return deny(kind, Some(resolved));
        }
        let case_insensitive = cfg!(windows);
        for root in self.roots(access) {
            if lexically_within(&resolved, root, case_insensitive) {
                return PathDecision {
                    access,
                    requested,
                    resolved: Some(resolved),
                    matched_root: Some(root.clone()),
                    allowed: true,
                    deny_code: None,
                };
            }
        }
        // Distinguish link escape from plain outside: lexically the
        // (unresolved) candidate sat inside a root, resolution left.
        // The lexical check alone misses candidates spelled through
        // a short-name alias of the root (`RUNNER~1\...\read\...`
        // vs the canonical root), so also accept any existing
        // ancestor whose canonical form is inside a root.
        let lexical = lexical_normalize(candidate);
        if self.roots(access).iter().any(|root| {
            lexically_within(&lexical, root, case_insensitive)
                || has_ancestor_within(candidate, root, case_insensitive)
        }) {
            return deny(PathDenyKind::LinkEscape, Some(resolved));
        }
        deny(PathDenyKind::NotAllowlisted, Some(resolved))
    }

    fn check(
        &self,
        access: PathAccess,
        candidate: &Path,
    ) -> Result<AuthorizedPath, PathPolicyError> {
        let decision = self.evaluate(access, candidate);
        if decision.allowed {
            Ok(AuthorizedPath {
                resolved: decision.resolved.clone().unwrap_or_default(),
                matched_root: decision.matched_root.clone().unwrap_or_default(),
                decision,
            })
        } else {
            Err(PathPolicyError {
                kind: kind_from_code(decision.deny_code.unwrap_or("")),
                access,
                requested: decision.requested.clone(),
                resolved: decision.resolved.clone(),
            })
        }
    }

    pub fn check_read(&self, candidate: &Path) -> Result<AuthorizedPath, PathPolicyError> {
        self.check(PathAccess::Read, candidate)
    }

    pub fn check_write(&self, candidate: &Path) -> Result<AuthorizedPath, PathPolicyError> {
        self.check(PathAccess::Write, candidate)
    }

    /// Resolve a peer-supplied *relative* path under an allow-listed
    /// root. Absolute / UNC / device / drive injections and `..`
    /// are denied before joining; the joined path then goes through
    /// the full [`Self::evaluate`] (link resolution included).
    pub fn resolve_relative(
        &self,
        access: PathAccess,
        root: &Path,
        relative: &str,
    ) -> Result<AuthorizedPath, PathPolicyError> {
        let err = |kind| PathPolicyError {
            kind,
            access,
            requested: relative.to_string(),
            resolved: None,
        };
        validate_path_string(relative).map_err(err)?;
        if relative.starts_with('/') || relative.starts_with('\\') {
            return Err(err(PathDenyKind::AbsolutePath));
        }
        // The root itself must be allow-listed for this access.
        let root_auth = self.check(access, root)?;
        let joined = root_auth.resolved.join(relative.replace('\\', "/"));
        self.check(access, &joined)
    }

    /// Verify an already-open object: final path (from the handle,
    /// never from a caller-supplied string) must be inside a root
    /// for `access`, the handle identity must equal the identity
    /// the final path currently names (not unlinked / replaced),
    /// and, when `expected` is given, must equal it. Fail-closed:
    /// any inability to establish final path or identity denies.
    pub fn verify_opened(
        &self,
        access: PathAccess,
        file: &File,
        expected: Option<FileIdentity>,
    ) -> Result<VerifiedObject, PathPolicyError> {
        self.verify_opened_at(access, file, expected, None)
    }

    /// [`Self::verify_opened`] plus expected final path: the
    /// object must still be at the exact path that was authorized.
    /// An object moved/renamed after authorization — even inside
    /// the root — or a different object swapped into its place is
    /// denied. Callers that authorized a specific path (download
    /// source, upload temp) must use this form.
    pub fn verify_opened_at(
        &self,
        access: PathAccess,
        file: &File,
        expected: Option<FileIdentity>,
        expected_path: Option<&Path>,
    ) -> Result<VerifiedObject, PathPolicyError> {
        let err = |kind: PathDenyKind, resolved: Option<PathBuf>| PathPolicyError {
            kind,
            access,
            requested: resolved
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            resolved,
        };
        let identity = handle_identity(file).ok_or_else(|| err(PathDenyKind::Io, None))?;
        if let Some(expected) = expected {
            if identity != expected {
                return Err(err(PathDenyKind::ObjectMismatch, None));
            }
        }
        let final_path = normalize_canonical(
            handle_final_path(file).ok_or_else(|| err(PathDenyKind::ObjectMismatch, None))?,
        );
        if let Some(expected_path) = expected_path {
            let expected_path = normalize_canonical(expected_path.to_path_buf());
            let same = if cfg!(windows) {
                final_path
                    .display()
                    .to_string()
                    .eq_ignore_ascii_case(&expected_path.display().to_string())
            } else {
                final_path == expected_path
            };
            if !same {
                return Err(err(PathDenyKind::ObjectMismatch, Some(final_path)));
            }
        }
        // The path must still name this very object: a replaced or
        // unlinked object fails here even if its old path was fine.
        match identity_at(&final_path) {
            Some(current) if current == identity => {}
            _ => return Err(err(PathDenyKind::ObjectMismatch, Some(final_path))),
        }
        let case_insensitive = cfg!(windows);
        for root in self.roots(access) {
            if lexically_within(&final_path, root, case_insensitive) {
                return Ok(VerifiedObject {
                    identity,
                    final_path,
                    matched_root: root.clone(),
                });
            }
        }
        Err(err(PathDenyKind::LinkEscape, Some(final_path)))
    }

    fn open_verified(
        &self,
        access: PathAccess,
        authorized: AuthorizedPath,
        file: File,
    ) -> Result<OpenedObject, PathPolicyError> {
        let verified = self.verify_opened(access, &file, None)?;
        // The object actually opened must be the object that was
        // authorized: same final path as the resolved candidate.
        // (An in-root symlink resolves to its target in `resolved`,
        // so legitimate links still match.)
        let same = if cfg!(windows) {
            verified
                .final_path
                .display()
                .to_string()
                .eq_ignore_ascii_case(&authorized.resolved.display().to_string())
        } else {
            verified.final_path == authorized.resolved
        };
        if !same {
            return Err(PathPolicyError {
                kind: PathDenyKind::ObjectMismatch,
                access,
                requested: authorized.decision.requested.clone(),
                resolved: Some(verified.final_path),
            });
        }
        Ok(OpenedObject {
            file,
            identity: verified.identity,
            final_path: verified.final_path,
            matched_root: verified.matched_root,
            access,
        })
    }

    /// Authorize + open for reading; the returned handle is the
    /// verified object. Denied before any byte is read.
    pub fn open_read(&self, candidate: &Path) -> Result<OpenedObject, PathPolicyError> {
        let authorized = self.check_read(candidate)?;
        let file = File::open(&authorized.resolved).map_err(|_| PathPolicyError {
            kind: PathDenyKind::Io,
            access: PathAccess::Read,
            requested: candidate.display().to_string(),
            resolved: Some(authorized.resolved.clone()),
        })?;
        self.open_verified(PathAccess::Read, authorized, file)
    }

    /// Authorize + open a directory for `access` (listing / upload
    /// destination). The directory object is verified like a file.
    pub fn open_dir(
        &self,
        access: PathAccess,
        candidate: &Path,
    ) -> Result<OpenedObject, PathPolicyError> {
        let authorized = self.check(access, candidate)?;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_FLAG_BACKUP_SEMANTICS: required to open a directory.
            options.custom_flags(0x0200_0000);
        }
        let file = options
            .open(&authorized.resolved)
            .map_err(|_| PathPolicyError {
                kind: PathDenyKind::Io,
                access,
                requested: candidate.display().to_string(),
                resolved: Some(authorized.resolved.clone()),
            })?;
        if !file.metadata().map(|m| m.is_dir()).unwrap_or(false) {
            return Err(PathPolicyError {
                kind: PathDenyKind::Io,
                access,
                requested: candidate.display().to_string(),
                resolved: Some(authorized.resolved.clone()),
            });
        }
        self.open_verified(access, authorized, file)
    }

    /// Authorize + open for writing, creating the file if needed.
    /// Never truncates before verification: a pre-planted symlink
    /// to outside the write roots is denied with the outside file
    /// untouched. Callers size/truncate via the verified handle.
    pub fn open_write_file(&self, candidate: &Path) -> Result<OpenedObject, PathPolicyError> {
        let authorized = self.check_write(candidate)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&authorized.resolved)
            .map_err(|_| PathPolicyError {
                kind: PathDenyKind::Io,
                access: PathAccess::Write,
                requested: candidate.display().to_string(),
                resolved: Some(authorized.resolved.clone()),
            })?;
        if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
            return Err(PathPolicyError {
                kind: PathDenyKind::ObjectMismatch,
                access: PathAccess::Write,
                requested: candidate.display().to_string(),
                resolved: Some(authorized.resolved.clone()),
            });
        }
        self.open_verified(PathAccess::Write, authorized, file)
    }
}

/// Identity of an open handle's object.
fn handle_identity(file: &File) -> Option<FileIdentity> {
    #[cfg(unix)]
    {
        file.metadata().ok().and_then(|m| identity_of(&m))
    }
    #[cfg(windows)]
    {
        windows_handle::identity(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        None
    }
}

/// Final path of an open handle's object, from the OS — never from
/// a caller string. `None` (fail-closed) when unavailable or when
/// the object has been unlinked.
fn handle_final_path(file: &File) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let link = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
        let text = link.to_string_lossy();
        // An unlinked-but-open object reads back as "<path> (deleted)".
        if text.ends_with(" (deleted)") {
            return None;
        }
        Some(link)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        // No portable std final-path API on other Unixes; fail
        // closed rather than claim object verification.
        let _ = file;
        None
    }
    #[cfg(windows)]
    {
        windows_handle::final_path(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        None
    }
}

/// Windows handle queries via direct FFI (no new dependency).
/// Compiled and exercised on Windows CI by the opened-object
/// tests (see docs/PLATFORM-TEST-DIFF.md); real-machine backend
/// acceptance remains P0-14.
#[cfg(windows)]
mod windows_handle {
    use super::FileIdentity;
    use std::ffi::OsString;
    use std::fs::File;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::PathBuf;

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    extern "system" {
        fn GetFileInformationByHandle(
            handle: *mut std::ffi::c_void,
            info: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetFinalPathNameByHandleW(
            handle: *mut std::ffi::c_void,
            buffer: *mut u16,
            buffer_len: u32,
            flags: u32,
        ) -> u32;
    }

    pub fn identity(file: &File) -> Option<FileIdentity> {
        let mut info = ByHandleFileInformation::default();
        // SAFETY: handle is a live File handle; info is a valid
        // out-pointer of the documented struct layout.
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
        if ok == 0 {
            return None;
        }
        Some(FileIdentity {
            volume: u64::from(info.volume_serial_number),
            index: (u64::from(info.file_index_high) << 32) | u64::from(info.file_index_low),
        })
    }

    pub fn final_path(file: &File) -> Option<PathBuf> {
        let handle = file.as_raw_handle();
        // SAFETY: null buffer + 0 length queries the required size.
        let needed = unsafe { GetFinalPathNameByHandleW(handle, std::ptr::null_mut(), 0, 0) };
        if needed == 0 || needed > 32_768 {
            return None;
        }
        let mut buffer = vec![0u16; needed as usize];
        // SAFETY: buffer holds `needed` u16s as queried above.
        let written = unsafe { GetFinalPathNameByHandleW(handle, buffer.as_mut_ptr(), needed, 0) };
        if written == 0 || written >= needed {
            return None;
        }
        buffer.truncate(written as usize);
        let text = OsString::from_wide(&buffer).to_string_lossy().into_owned();
        // Strip the extended-length prefix the API returns.
        let stripped = text
            .strip_prefix(r"\\?\UNC\")
            .map(|rest| format!(r"\\{rest}"))
            .or_else(|| text.strip_prefix(r"\\?\").map(str::to_string))
            .unwrap_or(text);
        Some(PathBuf::from(stripped))
    }
}

fn kind_from_code(code: &str) -> PathDenyKind {
    use PathDenyKind::*;
    match code {
        "PATH_EMPTY" => EmptyPath,
        "PATH_TRAVERSAL" => Traversal,
        "PATH_ABSOLUTE" => AbsolutePath,
        "PATH_UNC" => UncPath,
        "PATH_DEVICE" => DevicePath,
        "PATH_ADS" => AlternateDataStream,
        "PATH_RESERVED_NAME" => ReservedName,
        "PATH_TRAILING_DOT_SPACE" => TrailingDotOrSpace,
        "PATH_SHORT_NAME" => ShortName,
        "PATH_INVALID_COMPONENT" => InvalidComponent,
        "PATH_LINK_ESCAPE" => LinkEscape,
        "PATH_OBJECT_MISMATCH" => ObjectMismatch,
        "PATH_INVALID_ROOT" => InvalidRoot,
        "PATH_IO" => Io,
        _ => NotAllowlisted,
    }
}

fn canonical_roots(roots: &[PathBuf], access: PathAccess) -> Result<Vec<PathBuf>, PathPolicyError> {
    let mut out = Vec::new();
    for root in roots {
        let err = |kind| PathPolicyError {
            kind,
            access,
            requested: root.display().to_string(),
            resolved: None,
        };
        // Host-path layer: drive-absolute roots are legitimate on
        // Windows and short-name components (e.g. `RUNNER~1` in a
        // temp path) are expanded by canonicalization below, then
        // the canonical form is validated and stored.
        validate_host_path_string(&root.display().to_string(), cfg!(windows)).map_err(err)?;
        let canonical = normalize_canonical(
            std::fs::canonicalize(root).map_err(|_| err(PathDenyKind::InvalidRoot))?,
        );
        validate_host_path_string(&canonical.display().to_string(), cfg!(windows)).map_err(err)?;
        if !canonical.is_dir() {
            return Err(err(PathDenyKind::InvalidRoot));
        }
        if !out.contains(&canonical) {
            out.push(canonical);
        }
    }
    Ok(out)
}

/// Canonicalize the candidate, or its nearest existing ancestor
/// plus the (already string-validated) remainder for write targets
/// that do not exist yet.
fn resolve_candidate(candidate: &Path) -> Result<PathBuf, PathDenyKind> {
    let mut ancestor = candidate;
    let mut remainder: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match std::fs::canonicalize(ancestor) {
            Ok(resolved) => {
                // Expand 8.3 aliases / links and strip the Windows
                // `\\?\` prefix before appending the remainder.
                let mut resolved = normalize_canonical(resolved);
                for part in remainder.iter().rev() {
                    resolved.push(part);
                }
                return Ok(resolved);
            }
            Err(_) => {
                let Some(parent) = ancestor.parent() else {
                    return Err(PathDenyKind::Io);
                };
                if let Some(name) = ancestor.file_name() {
                    remainder.push(name.to_os_string());
                }
                ancestor = parent;
            }
        }
    }
}

/// True when some existing ancestor of `candidate` canonicalizes
/// to inside `root` (the candidate was spelled through an alias —
/// short name, symlink — of a path inside the root).
fn has_ancestor_within(candidate: &Path, root: &Path, case_insensitive: bool) -> bool {
    let mut ancestor = candidate.parent();
    while let Some(path) = ancestor {
        if let Ok(canonical) = std::fs::canonicalize(path) {
            if lexically_within(&normalize_canonical(canonical), root, case_insensitive) {
                return true;
            }
        }
        ancestor = path.parent();
    }
    false
}

/// Lexical normalization (`.` dropped; `..` already rejected by the
/// string layer, so none can appear here).
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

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

    struct TempTree {
        base: PathBuf,
    }

    impl TempTree {
        fn new(tag: &str) -> Self {
            let base = std::env::temp_dir()
                .join(format!("qfcore-path-policy-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(base.join("read/sub")).unwrap();
            fs::create_dir_all(base.join("write")).unwrap();
            fs::create_dir_all(base.join("outside")).unwrap();
            fs::write(base.join("read/sub/file.txt"), b"hi").unwrap();
            fs::write(base.join("outside/secret.txt"), b"no").unwrap();
            Self { base }
        }
        fn allowlist(&self) -> PathAllowlist {
            PathAllowlist::new(&[self.base.join("read")], &[self.base.join("write")]).unwrap()
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn normal_paths_allowed_and_read_write_separated() {
        let tree = TempTree::new("normal");
        let list = tree.allowlist();
        assert!(list
            .check_read(&tree.base.join("read/sub/file.txt"))
            .is_ok());
        // Write target need not exist yet.
        assert!(list.check_write(&tree.base.join("write/new.bin")).is_ok());
        // Read root does not grant write and vice versa.
        assert_eq!(
            list.check_write(&tree.base.join("read/sub/file.txt"))
                .unwrap_err()
                .kind,
            PathDenyKind::NotAllowlisted
        );
        assert_eq!(
            list.check_read(&tree.base.join("write/new.bin"))
                .unwrap_err()
                .kind,
            PathDenyKind::NotAllowlisted
        );
        // Outside everything / relative candidate / empty allow-list.
        assert_eq!(
            list.check_read(&tree.base.join("outside/secret.txt"))
                .unwrap_err()
                .kind,
            PathDenyKind::NotAllowlisted
        );
        assert_eq!(
            list.check_read(Path::new("read/sub/file.txt"))
                .unwrap_err()
                .kind,
            PathDenyKind::NotAllowlisted
        );
        assert!(PathAllowlist::deny_all()
            .check_read(&tree.base.join("read/sub/file.txt"))
            .is_err());
    }

    #[test]
    fn string_layer_attack_classes() {
        let cases: &[(&str, PathDenyKind)] = &[
            ("", PathDenyKind::EmptyPath),
            ("a/../b", PathDenyKind::Traversal),
            ("..\\secret", PathDenyKind::Traversal),
            ("\\\\server\\share\\f", PathDenyKind::UncPath),
            ("\\\\?\\C:\\f", PathDenyKind::DevicePath),
            ("\\\\.\\PhysicalDrive0", PathDenyKind::DevicePath),
            ("C:foo", PathDenyKind::DevicePath),
            ("C:\\Windows\\f", PathDenyKind::AbsolutePath),
            ("file.txt:hidden", PathDenyKind::AlternateDataStream),
            ("CON", PathDenyKind::ReservedName),
            ("nul.txt", PathDenyKind::ReservedName),
            ("COM1", PathDenyKind::ReservedName),
            ("lpt9.log", PathDenyKind::ReservedName),
            ("NUL.", PathDenyKind::ReservedName),
            ("file.txt.", PathDenyKind::TrailingDotOrSpace),
            ("file.txt ", PathDenyKind::TrailingDotOrSpace),
            ("PROGRA~1", PathDenyKind::ShortName),
            ("LONGFI~1.TXT", PathDenyKind::ShortName),
            ("a|b", PathDenyKind::InvalidComponent),
        ];
        for (raw, kind) in cases {
            assert_eq!(validate_path_string(raw), Err(*kind), "case {raw:?}");
        }
        // Not short names / not reserved: must pass the string layer.
        for ok in [
            "my~file.txt",
            "console.txt",
            "com10.txt",
            "a..b",
            "normal name.txt",
        ] {
            assert_eq!(validate_path_string(ok), Ok(()), "case {ok:?}");
        }
    }

    #[test]
    fn resolve_relative_rejects_injection() {
        let tree = TempTree::new("relative");
        let list = tree.allowlist();
        let root = tree.base.join("write");
        assert!(list
            .resolve_relative(PathAccess::Write, &root, "sub/ok.bin")
            .is_ok());
        for (rel, kind) in [
            ("../outside/secret.txt", PathDenyKind::Traversal),
            ("/etc/passwd", PathDenyKind::AbsolutePath),
            ("C:\\Windows\\f", PathDenyKind::AbsolutePath),
            ("\\\\server\\share", PathDenyKind::UncPath),
            ("CON", PathDenyKind::ReservedName),
        ] {
            assert_eq!(
                list.resolve_relative(PathAccess::Write, &root, rel)
                    .unwrap_err()
                    .kind,
                kind,
                "case {rel:?}"
            );
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn symlink_escape_denied_and_inside_link_allowed() {
        let tree = TempTree::new("link");
        let list = tree.allowlist();
        make_symlink(
            &tree.base.join("outside"),
            &tree.base.join("read/escape"),
            true,
        );
        let err = list
            .check_read(&tree.base.join("read/escape/secret.txt"))
            .unwrap_err();
        assert_eq!(err.kind, PathDenyKind::LinkEscape);
        // Link that stays inside the root is fine.
        make_symlink(
            &tree.base.join("read/sub"),
            &tree.base.join("read/inside"),
            true,
        );
        assert!(list
            .check_read(&tree.base.join("read/inside/file.txt"))
            .is_ok());
        // Write through an escaping link in the write root.
        make_symlink(
            &tree.base.join("outside"),
            &tree.base.join("write/escape"),
            true,
        );
        assert_eq!(
            list.check_write(&tree.base.join("write/escape/new.bin"))
                .unwrap_err()
                .kind,
            PathDenyKind::LinkEscape
        );
    }

    #[test]
    fn case_insensitive_containment_windows_semantics() {
        // String-layer proof for Windows: root case must not be a
        // bypass, and a sibling prefix must not match.
        assert!(lexically_within(
            Path::new("/Share/Incoming/f.txt"),
            Path::new("/share/incoming"),
            true
        ));
        assert!(!lexically_within(
            Path::new("/share/incoming2/f.txt"),
            Path::new("/share/incoming"),
            true
        ));
        assert!(!lexically_within(
            Path::new("/Share/f.txt"),
            Path::new("/share"),
            false
        ));
    }

    #[test]
    fn config_round_trip_and_bad_config_denied() {
        let tree = TempTree::new("config");
        let text = format!(
            "# owner config\nread = {}\nwrite = {}\n",
            tree.base.join("read").display(),
            tree.base.join("write").display()
        );
        let list = PathAllowlist::parse_config(&text).unwrap();
        assert_eq!(list.read_roots().len(), 1);
        let reparsed = PathAllowlist::parse_config(&list.to_config_string()).unwrap();
        assert_eq!(list, reparsed);
        assert_eq!(
            PathAllowlist::parse_config("execute = /tmp")
                .unwrap_err()
                .kind,
            PathDenyKind::InvalidRoot
        );
        assert_eq!(
            PathAllowlist::parse_config("read = /definitely/not/here")
                .unwrap_err()
                .kind,
            PathDenyKind::InvalidRoot
        );
    }

    #[test]
    fn host_path_string_windows_semantics() {
        // Drive-absolute + short-name ancestor: the CI temp path
        // shape. Legitimate host path on Windows, judged after
        // canonicalization expands `RUNNER~1`.
        assert_eq!(
            validate_host_path_string(r"C:\Users\RUNNER~1\AppData\Local\Temp\root", true),
            Ok(())
        );
        assert_eq!(
            validate_host_path_string("C:/Users/runneradmin/Temp/root", true),
            Ok(())
        );
        // Same string on a non-Windows host: never reinterpreted.
        assert_eq!(
            validate_host_path_string(r"C:\Users\RUNNER~1\Temp", false),
            Err(PathDenyKind::AbsolutePath)
        );
        // Everything else stays denied on Windows too.
        for (raw, kind) in [
            ("C:foo", PathDenyKind::DevicePath),
            (r"\\server\share\f", PathDenyKind::UncPath),
            (r"\\?\C:\f", PathDenyKind::DevicePath),
            (r"\\.\PhysicalDrive0", PathDenyKind::DevicePath),
            (r"C:\root\..\secret", PathDenyKind::Traversal),
            (
                r"C:\root\file.txt:hidden",
                PathDenyKind::AlternateDataStream,
            ),
            (r"C:\root\NUL.txt", PathDenyKind::ReservedName),
            (r"C:\root\file.txt.", PathDenyKind::TrailingDotOrSpace),
        ] {
            assert_eq!(
                validate_host_path_string(raw, true),
                Err(kind),
                "case {raw:?}"
            );
        }
        // Extended-length prefix stripping (canonicalize output).
        assert_eq!(
            normalize_canonical(PathBuf::from(r"\\?\C:\Users\runneradmin\Temp")),
            PathBuf::from(r"C:\Users\runneradmin\Temp")
        );
        assert_eq!(
            normalize_canonical(PathBuf::from(r"\\?\UNC\server\share\f")),
            PathBuf::from(r"\\server\share\f")
        );
        assert_eq!(
            normalize_canonical(PathBuf::from("/tmp/plain")),
            PathBuf::from("/tmp/plain")
        );
    }

    #[test]
    fn short_name_style_root_and_candidate_allowed() {
        // Simulate the Windows temp shape on any platform: a real
        // directory whose name looks like an 8.3 alias. As an
        // owner-configured root (and in candidate paths under it)
        // it must be usable; containment is decided canonically.
        let base =
            std::env::temp_dir().join(format!("qfcore-path-policy-short-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let read_root = base.join("RUNNER~1/read");
        let write_root = base.join("RUNNER~1/write");
        fs::create_dir_all(read_root.join("sub")).unwrap();
        fs::create_dir_all(&write_root).unwrap();
        fs::create_dir_all(base.join("outside")).unwrap();
        fs::write(read_root.join("sub/file.txt"), b"hi").unwrap();
        fs::write(base.join("outside/secret.txt"), b"no").unwrap();
        let list = PathAllowlist::new(
            std::slice::from_ref(&read_root),
            std::slice::from_ref(&write_root),
        )
        .unwrap();
        assert!(list.check_read(&read_root.join("sub/file.txt")).is_ok());
        assert!(list.check_write(&write_root.join("new.bin")).is_ok());
        // Read/write separation and outside denial unchanged.
        assert_eq!(
            list.check_write(&read_root.join("sub/file.txt"))
                .unwrap_err()
                .kind,
            PathDenyKind::NotAllowlisted
        );
        assert_eq!(
            list.check_read(&base.join("outside/secret.txt"))
                .unwrap_err()
                .kind,
            PathDenyKind::NotAllowlisted
        );
        // Peer-supplied relative paths still reject short names:
        // only host paths get canonicalize-then-judge.
        assert_eq!(
            list.resolve_relative(PathAccess::Read, &read_root, "PROGRA~1/file.txt")
                .unwrap_err()
                .kind,
            PathDenyKind::ShortName
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn short_name_root_link_escape_still_denied() {
        // Canonicalize-then-judge must not become allow-by-alias:
        // a symlink under a short-name-style root that resolves
        // outside is still LinkEscape.
        let base = std::env::temp_dir().join(format!(
            "qfcore-path-policy-short-escape-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let read_root = base.join("RUNNER~1/read");
        fs::create_dir_all(&read_root).unwrap();
        fs::create_dir_all(base.join("outside")).unwrap();
        fs::write(base.join("outside/secret.txt"), b"no").unwrap();
        make_symlink(&base.join("outside"), &read_root.join("escape"), true);
        let list = PathAllowlist::new(std::slice::from_ref(&read_root), &[]).unwrap();
        assert_eq!(
            list.check_read(&read_root.join("escape/secret.txt"))
                .unwrap_err()
                .kind,
            PathDenyKind::LinkEscape
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn decision_audit_fields() {
        let tree = TempTree::new("audit");
        let list = tree.allowlist();
        let decision = list.evaluate(PathAccess::Read, &tree.base.join("outside/secret.txt"));
        assert!(!decision.allowed);
        assert_eq!(decision.deny_code, Some("PATH_NOT_ALLOWLISTED"));
        let fields = decision.audit_fields();
        assert!(fields.contains(&("access", "read".to_string())));
        assert!(fields
            .iter()
            .any(|(k, v)| *k == "deny_code" && v == "PATH_NOT_ALLOWLISTED"));
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn opened_object_verified_and_read_write_separated() {
        use std::io::Read;
        let tree = TempTree::new("object");
        let list = tree.allowlist();
        // Legitimate read: handle pins the authorized object.
        let mut opened = list
            .open_read(&tree.base.join("read/sub/file.txt"))
            .unwrap();
        let mut text = String::new();
        opened.file_mut().read_to_string(&mut text).unwrap();
        assert_eq!(text, "hi");
        assert_eq!(
            opened.identity(),
            identity_at(&tree.base.join("read/sub/file.txt")).unwrap()
        );
        // Read root never grants a write open and vice versa.
        assert_eq!(
            list.open_write_file(&tree.base.join("read/sub/file.txt"))
                .unwrap_err()
                .kind,
            PathDenyKind::NotAllowlisted
        );
        fs::write(tree.base.join("write/only.bin"), b"w").unwrap();
        assert_eq!(
            list.open_read(&tree.base.join("write/only.bin"))
                .unwrap_err()
                .kind,
            PathDenyKind::NotAllowlisted
        );
        // Outside / traversal denied at open, not just at check.
        assert!(list
            .open_read(&tree.base.join("outside/secret.txt"))
            .is_err());
        assert!(list
            .open_read(&tree.base.join("read/../outside/secret.txt"))
            .is_err());
        // Directory object opens and verifies.
        let dir = list
            .open_dir(PathAccess::Read, &tree.base.join("read/sub"))
            .unwrap();
        assert!(dir.file().metadata().unwrap().is_dir());
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn opened_object_symlink_escape_and_planted_link_denied() {
        let tree = TempTree::new("object-link");
        let list = tree.allowlist();
        make_symlink(
            &tree.base.join("outside/secret.txt"),
            &tree.base.join("read/escape.txt"),
            false,
        );
        assert_eq!(
            list.open_read(&tree.base.join("read/escape.txt"))
                .unwrap_err()
                .kind,
            PathDenyKind::LinkEscape
        );
        // Pre-planted write symlink to outside: denied and the
        // outside file is untouched (no truncate before verify).
        make_symlink(
            &tree.base.join("outside/secret.txt"),
            &tree.base.join("write/planted.bin"),
            false,
        );
        assert!(list
            .open_write_file(&tree.base.join("write/planted.bin"))
            .is_err());
        assert_eq!(
            fs::read(tree.base.join("outside/secret.txt")).unwrap(),
            b"no"
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn opened_object_replaced_or_unlinked_after_check_denied() {
        let tree = TempTree::new("object-swap");
        let list = tree.allowlist();
        let path = tree.base.join("read/sub/file.txt");
        let opened = list.open_read(&path).unwrap();
        let identity = opened.identity();
        // Swap the object after authorization: path now names a
        // different file (still inside the root). Re-verification
        // must deny — the authorized object is no longer there.
        fs::rename(&path, tree.base.join("read/sub/orig.txt")).unwrap();
        fs::write(&path, b"swapped").unwrap();
        assert_eq!(
            list.verify_opened_at(PathAccess::Read, opened.file(), Some(identity), Some(&path))
                .unwrap_err()
                .kind,
            PathDenyKind::ObjectMismatch
        );
        // Unlink: final path is "(deleted)" — denied, fail-closed.
        fs::remove_file(tree.base.join("read/sub/orig.txt")).unwrap();
        assert!(list
            .verify_opened_at(PathAccess::Read, opened.file(), Some(identity), Some(&path))
            .is_err());
        // A fresh open of the swapped-in file is a new authorization
        // of a different identity, never confused with the old one.
        let reopened = list.open_read(&path).unwrap();
        assert_ne!(reopened.identity(), identity);
    }
}

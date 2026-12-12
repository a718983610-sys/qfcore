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
//!    testable on Linux): rejects `..` traversal, UNC / device paths
//!    (`\\?\`, `\\.\`, `\\server\share`), drive-relative paths
//!    (`C:foo`), alternate data streams (`file:stream`), reserved
//!    device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`,
//!    `LPT1`..`LPT9`, also with an extension or trailing dot/space),
//!    trailing dots/spaces, 8.3 short names (`PROGRA~1`), and
//!    Windows-invalid characters / control characters.
//! 2. Resolution layer: the candidate is canonicalized (nearest
//!    existing ancestor for not-yet-created write targets) so
//!    symlinks / junctions are resolved, and the resolved path must
//!    still be inside an allow-listed root. A path that is lexically
//!    inside a root but resolves outside it is `LinkEscape`.
//!
//! Known limitation (TODO, registered not silently relaxed): there
//! is a TOCTOU window between [`PathAllowlist::check_write`] /
//! [`PathAllowlist::check_read`] and the actual open — a local
//! attacker who can swap a directory for a symlink in between could
//! redirect the open. Mitigation available today:
//! [`PathAllowlist::recheck_after_open`] re-evaluates the resolved
//! path after opening. The complete fix is handle-based final-path
//! verification (Windows `GetFinalPathNameByHandle`, Linux
//! `/proc/self/fd/<fd>`), reserved as a follow-up interface; it is
//! NOT implemented here and must not be claimed as done.
//!
//! Configuration: this crate has no `serde` dependency, so the
//! allow-list uses a hand-written line format (see
//! [`PathAllowlist::parse_config`]); adding serde later must keep
//! default-deny semantics.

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

const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validate one path component under Windows semantics (string
/// layer; runs identically on every platform).
pub fn validate_component(component: &str) -> Result<(), PathDenyKind> {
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
    if is_short_name(component) {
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
        if let Err(kind) = validate_path_string(&requested) {
            // A host-absolute POSIX path passes the string layer; a
            // Windows drive-absolute string is classified Absolute
            // and denied here (never silently reinterpreted).
            return deny(kind, None);
        }
        if !candidate.is_absolute() {
            return deny(PathDenyKind::NotAllowlisted, None);
        }
        let resolved = match resolve_candidate(candidate) {
            Ok(p) => p,
            Err(kind) => return deny(kind, None),
        };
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
        let lexical = lexical_normalize(candidate);
        if self
            .roots(access)
            .iter()
            .any(|root| lexically_within(&lexical, root, case_insensitive))
        {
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

    /// TOCTOU mitigation available today: after opening, re-evaluate
    /// the path that was authorized; if it no longer resolves inside
    /// the allow-list, the caller must close and deny. See module
    /// docs for the reserved handle-based follow-up (TODO).
    pub fn recheck_after_open(
        &self,
        access: PathAccess,
        authorized: &AuthorizedPath,
    ) -> Result<(), PathPolicyError> {
        let decision = self.evaluate(access, &authorized.resolved);
        if decision.allowed && decision.resolved.as_ref() == Some(&authorized.resolved) {
            Ok(())
        } else {
            Err(PathPolicyError {
                kind: PathDenyKind::LinkEscape,
                access,
                requested: authorized.decision.requested.clone(),
                resolved: decision.resolved,
            })
        }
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
        validate_path_string(&root.display().to_string()).map_err(err)?;
        let canonical = std::fs::canonicalize(root).map_err(|_| err(PathDenyKind::InvalidRoot))?;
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
            Ok(mut resolved) => {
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

    #[cfg(unix)]
    #[test]
    fn symlink_escape_denied_and_inside_link_allowed() {
        let tree = TempTree::new("link");
        let list = tree.allowlist();
        std::os::unix::fs::symlink(tree.base.join("outside"), tree.base.join("read/escape"))
            .unwrap();
        let err = list
            .check_read(&tree.base.join("read/escape/secret.txt"))
            .unwrap_err();
        assert_eq!(err.kind, PathDenyKind::LinkEscape);
        // Link that stays inside the root is fine.
        std::os::unix::fs::symlink(tree.base.join("read/sub"), tree.base.join("read/inside"))
            .unwrap();
        assert!(list
            .check_read(&tree.base.join("read/inside/file.txt"))
            .is_ok());
        // Write through an escaping link in the write root.
        std::os::unix::fs::symlink(tree.base.join("outside"), tree.base.join("write/escape"))
            .unwrap();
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
}

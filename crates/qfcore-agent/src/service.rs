//! Legitimate system-service form for the agent (P1-10).
//!
//! The agent can be installed as an ordinary, visible system service:
//! a Windows service registered with `sc.exe`, or a systemd unit on
//! Linux. Service mode runs the exact same core as foreground mode
//! (`--service` only marks how the process was launched); there is no
//! hiding, no disguised name, no anti-uninstall mechanism, and
//! uninstall removes every artifact listed in [`uninstall_manifest`].
//!
//! Command/unit construction is pure and unit-tested on every
//! platform. Actual registration executes only on the matching OS:
//! the Windows `sc.exe` wrapper is `#[cfg(windows)]` and
//! **unverified** (compiled in CI, never run against a real SCM);
//! the systemd path writes the unit file and shells out to
//! `systemctl`, also unverified against a live systemd.
//!
//! Least privilege: the default Windows account is
//! `NT AUTHORITY\LocalService` and the default systemd user is a
//! dedicated `qfcore-agent` system account. Note the honest platform
//! limit: a Windows service runs in session 0 and cannot capture or
//! inject into the interactive user desktop; desktop control needs a
//! per-user session agent (see docs/SERVICE.md). The service form is
//! for presence/registration/file service, not a session-0 bypass.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Default registered service name (Windows) / unit base name (Linux).
pub const DEFAULT_SERVICE_NAME: &str = "QFCoreAgent";
/// Human-readable name shown in services.msc / systemctl.
pub const DEFAULT_DISPLAY_NAME: &str = "QFCore Agent";
/// Description shown to the machine owner; states what it is plainly.
pub const DEFAULT_DESCRIPTION: &str =
    "QFCore remote-control agent. Visible, owner-managed; uninstall removes it completely.";
/// Dedicated unprivileged systemd account.
pub const SYSTEMD_USER: &str = "qfcore-agent";

/// Account the service runs as. Least privilege by default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceAccount {
    /// Windows `NT AUTHORITY\LocalService` (default, minimal rights).
    LocalService,
    /// Windows `NT AUTHORITY\NetworkService`.
    NetworkService,
    /// Windows LocalSystem. Powerful; only if the owner explicitly
    /// needs it. Still session 0 — does not grant desktop access.
    LocalSystem,
    /// Explicit account name (Windows `DOMAIN\user` or systemd user).
    Named(String),
}

impl ServiceAccount {
    /// Value for `sc.exe create ... obj=`.
    pub fn windows_obj(&self) -> &str {
        match self {
            ServiceAccount::LocalService => r"NT AUTHORITY\LocalService",
            ServiceAccount::NetworkService => r"NT AUTHORITY\NetworkService",
            ServiceAccount::LocalSystem => "LocalSystem",
            ServiceAccount::Named(name) => name,
        }
    }

    /// Value for systemd `User=`.
    pub fn systemd_user(&self) -> &str {
        match self {
            ServiceAccount::Named(name) => name,
            _ => SYSTEMD_USER,
        }
    }
}

/// Everything needed to register the service on either platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: String,
    pub display_name: String,
    pub description: String,
    /// Absolute path of the agent binary.
    pub exe_path: PathBuf,
    /// Agent arguments (without `--service`; added automatically).
    pub agent_args: Vec<String>,
    pub account: ServiceAccount,
    /// Crash-restart delays in milliseconds (Windows failure actions
    /// / systemd RestartSec uses the first entry). Empty = no restart.
    pub restart_delays_ms: Vec<u32>,
}

impl ServiceSpec {
    pub fn new(exe_path: PathBuf, agent_args: Vec<String>) -> Self {
        Self {
            name: DEFAULT_SERVICE_NAME.into(),
            display_name: DEFAULT_DISPLAY_NAME.into(),
            description: DEFAULT_DESCRIPTION.into(),
            exe_path,
            agent_args,
            account: ServiceAccount::LocalService,
            // Restart after 5s, then 15s, then 60s; counter resets daily.
            restart_delays_ms: vec![5_000, 15_000, 60_000],
        }
    }

    pub fn validate(&self) -> Result<(), ServiceError> {
        if self.name.is_empty()
            || !self
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(ServiceError::InvalidName(self.name.clone()));
        }
        // Accept Windows drive-absolute and Unix-absolute paths on any
        // host: specs are constructed cross-platform (print-commands
        // on Linux, systemd unit generation on Windows, etc.).
        let text = self.exe_path.to_string_lossy();
        let windows_absolute = text.len() >= 3
            && text.as_bytes()[0].is_ascii_alphabetic()
            && text.as_bytes()[1] == b':'
            && (text.as_bytes()[2] == b'\\' || text.as_bytes()[2] == b'/');
        let unix_absolute = text.starts_with('/');
        if !self.exe_path.is_absolute() && !windows_absolute && !unix_absolute {
            return Err(ServiceError::ExeNotAbsolute(self.exe_path.clone()));
        }
        Ok(())
    }

    /// Full command line the service manager launches. Identical core
    /// to foreground mode; `--service` is only a launch marker.
    pub fn command_line_args(&self) -> Vec<String> {
        let mut args = vec!["--service".to_string()];
        args.extend(self.agent_args.iter().cloned());
        args
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    InvalidName(String),
    ExeNotAbsolute(PathBuf),
    Unsupported(&'static str),
    CommandFailed { program: String, status: String },
    Io(String),
    InvalidVersion(String),
    EmptyArtifact,
    AlreadyInstalled,
    NotInstalled,
    NotNewer,
    NoPrevious,
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServiceError::InvalidName(name) => write!(f, "invalid service name {name:?}"),
            ServiceError::ExeNotAbsolute(path) => {
                write!(f, "agent exe path must be absolute: {}", path.display())
            }
            ServiceError::Unsupported(what) => write!(f, "unsupported on this platform: {what}"),
            ServiceError::CommandFailed { program, status } => {
                write!(f, "{program} failed: {status}")
            }
            ServiceError::Io(message) => write!(f, "io error: {message}"),
            ServiceError::InvalidVersion(version) => {
                write!(f, "invalid release version {version:?}")
            }
            ServiceError::EmptyArtifact => write!(f, "release artifact is empty"),
            ServiceError::AlreadyInstalled => write!(f, "a release is already installed"),
            ServiceError::NotInstalled => write!(f, "no release is installed"),
            ServiceError::NotNewer => write!(f, "release version is not newer"),
            ServiceError::NoPrevious => write!(f, "no previous release to roll back to"),
        }
    }
}

impl std::error::Error for ServiceError {}

pub type ServiceResult<T> = Result<T, ServiceError>;

// ---------------------------------------------------------------------------
// Windows: sc.exe command construction (pure) + execution (cfg windows)
// ---------------------------------------------------------------------------

/// Quote one argument for a Windows command line (CreateProcess rules).
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                out.push(c);
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// The `binPath=` value: quoted exe path plus quoted arguments.
fn windows_bin_path(spec: &ServiceSpec) -> String {
    let mut parts = vec![quote_windows_arg(&spec.exe_path.to_string_lossy())];
    parts.extend(
        spec.command_line_args()
            .iter()
            .map(|a| quote_windows_arg(a)),
    );
    parts.join(" ")
}

/// All sc.exe invocations for the service lifecycle. Each entry is a
/// full argv (program first). Pure construction, tested everywhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsServiceCommands {
    pub create: Vec<String>,
    pub set_description: Vec<String>,
    pub set_failure_actions: Vec<String>,
    pub set_failure_flag: Vec<String>,
    pub start: Vec<String>,
    pub stop: Vec<String>,
    pub delete: Vec<String>,
    pub query: Vec<String>,
}

pub fn windows_commands(spec: &ServiceSpec) -> ServiceResult<WindowsServiceCommands> {
    spec.validate()?;
    let sc = |rest: &[&str]| -> Vec<String> {
        let mut argv = vec!["sc.exe".to_string()];
        argv.extend(rest.iter().map(|s| s.to_string()));
        argv
    };
    // sc.exe requires `key= value` as two tokens (space after '=').
    let create = vec![
        "sc.exe".into(),
        "create".into(),
        spec.name.clone(),
        "binPath=".into(),
        windows_bin_path(spec),
        "start=".into(),
        "auto".into(),
        "obj=".into(),
        spec.account.windows_obj().into(),
        "DisplayName=".into(),
        spec.display_name.clone(),
    ];
    let actions = if spec.restart_delays_ms.is_empty() {
        String::new()
    } else {
        spec.restart_delays_ms
            .iter()
            .map(|ms| format!("restart/{ms}"))
            .collect::<Vec<_>>()
            .join("/")
    };
    Ok(WindowsServiceCommands {
        create,
        set_description: sc(&["description", &spec.name, &spec.description]),
        set_failure_actions: vec![
            "sc.exe".into(),
            "failure".into(),
            spec.name.clone(),
            "reset=".into(),
            "86400".into(),
            "actions=".into(),
            actions,
        ],
        set_failure_flag: sc(&["failureflag", &spec.name, "1"]),
        start: sc(&["start", &spec.name]),
        stop: sc(&["stop", &spec.name]),
        delete: sc(&["delete", &spec.name]),
        query: sc(&["query", &spec.name]),
    })
}

// ---------------------------------------------------------------------------
// Linux: systemd unit generation (pure) + install (cfg unix)
// ---------------------------------------------------------------------------

/// Quote one argument for systemd ExecStart: `%` starts a specifier,
/// so it must be doubled; quotes/backslashes escaped inside "...".
fn quote_systemd_arg(arg: &str) -> String {
    let escaped = arg.replace('%', "%%");
    if !escaped.is_empty()
        && !escaped
            .chars()
            .any(|c| c.is_whitespace() || c == '"' || c == '\'' || c == '\\')
    {
        return escaped;
    }
    format!("\"{}\"", escaped.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Unit file name, e.g. `qfcore-agent.service` for the default spec.
/// The registered name is lower-cased with an `-agent` suffix kept
/// readable; a custom name maps to `<lowercased>.service`.
pub fn systemd_unit_name(spec: &ServiceSpec) -> String {
    if spec.name == DEFAULT_SERVICE_NAME {
        "qfcore-agent.service".into()
    } else {
        format!("{}.service", spec.name.to_ascii_lowercase())
    }
}

/// Where the unit file is installed.
pub fn systemd_unit_path(spec: &ServiceSpec) -> PathBuf {
    PathBuf::from("/etc/systemd/system").join(systemd_unit_name(spec))
}

/// Generate the systemd unit. Hardened, least-privilege, restart on
/// failure only (a clean owner stop stays stopped).
pub fn systemd_unit(spec: &ServiceSpec) -> ServiceResult<String> {
    spec.validate()?;
    let mut exec = vec![quote_systemd_arg(&spec.exe_path.to_string_lossy())];
    exec.extend(
        spec.command_line_args()
            .iter()
            .map(|a| quote_systemd_arg(a)),
    );
    let restart_sec = spec
        .restart_delays_ms
        .first()
        .map(|ms| (ms / 1000).max(1))
        .unwrap_or(5);
    let restart = if spec.restart_delays_ms.is_empty() {
        "no"
    } else {
        "on-failure"
    };
    Ok(format!(
        "[Unit]\n\
         Description={display}\n\
         Documentation=https://github.com/a718983610-sys/qfcore\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec}\n\
         Restart={restart}\n\
         RestartSec={restart_sec}s\n\
         User={user}\n\
         Group={user}\n\
         NoNewPrivileges=true\n\
         ProtectSystem=strict\n\
         ProtectHome=true\n\
         PrivateTmp=true\n\
         PrivateDevices=true\n\
         ProtectKernelTunables=true\n\
         ProtectControlGroups=true\n\
         RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n\
         CapabilityBoundingSet=\n\
         StateDirectory=qfcore-agent\n\
         ConfigurationDirectory=qfcore-agent\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        display = spec.display_name,
        exec = exec.join(" "),
        user = spec.account.systemd_user(),
    ))
}

// ---------------------------------------------------------------------------
// Uninstall manifest: everything install creates, so removal is total
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Windows,
    Linux,
}

/// One artifact an install creates and an uninstall must remove.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UninstallItem {
    /// Windows service registration (removed by `sc.exe delete`,
    /// which also removes its registry key below).
    WindowsService(String),
    /// Registry key created by SCM for the service.
    RegistryKey(String),
    /// systemd unit file.
    SystemdUnitFile(PathBuf),
    /// Directory (state/config/install) removed recursively.
    Directory(PathBuf),
    /// Dedicated system account created for the service.
    SystemAccount(String),
    /// Explicitly recorded as NOT created, so owners can verify
    /// nothing hidden was added (firewall rules, scheduled tasks,
    /// autorun entries, event-log sources).
    NotCreated(&'static str),
}

/// Complete artifact list for an install on `platform`. Uninstall is
/// total iff every non-`NotCreated` item is removed; tests pin the
/// list so new artifacts cannot be added without registering them.
pub fn uninstall_manifest(spec: &ServiceSpec, platform: Platform) -> Vec<UninstallItem> {
    match platform {
        Platform::Windows => vec![
            UninstallItem::WindowsService(spec.name.clone()),
            UninstallItem::RegistryKey(format!(
                r"HKLM\SYSTEM\CurrentControlSet\Services\{}",
                spec.name
            )),
            UninstallItem::Directory(PathBuf::from(r"C:\ProgramData\QFCore\Agent")),
            UninstallItem::Directory({
                // Parent by either separator: specs are built
                // cross-platform, so a Windows path may be parsed
                // on a Unix host where '\' is not a separator.
                let text = spec.exe_path.to_string_lossy();
                match text.rfind(['\\', '/']) {
                    Some(pos) if pos > 0 => PathBuf::from(&text[..pos]),
                    _ => PathBuf::from(r"C:\Program Files\QFCore"),
                }
            }),
            UninstallItem::NotCreated("firewall rules"),
            UninstallItem::NotCreated("scheduled tasks"),
            UninstallItem::NotCreated("registry autorun entries"),
            UninstallItem::NotCreated("event log sources"),
        ],
        Platform::Linux => vec![
            UninstallItem::SystemdUnitFile(systemd_unit_path(spec)),
            UninstallItem::Directory(PathBuf::from("/var/lib/qfcore-agent")),
            UninstallItem::Directory(PathBuf::from("/etc/qfcore-agent")),
            UninstallItem::SystemAccount(spec.account.systemd_user().to_string()),
            UninstallItem::NotCreated("firewall rules"),
            UninstallItem::NotCreated("cron entries"),
            UninstallItem::NotCreated("shell profile hooks"),
        ],
    }
}

// ---------------------------------------------------------------------------
// Execution layer (platform-gated, unverified on real SCM/systemd)
// ---------------------------------------------------------------------------

fn run_command(argv: &[String]) -> ServiceResult<()> {
    let (program, args) = argv
        .split_first()
        .ok_or(ServiceError::Unsupported("empty command"))?;
    let status = std::process::Command::new(program)
        .args(args)
        .status()
        .map_err(|e| ServiceError::Io(format!("{program}: {e}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(ServiceError::CommandFailed {
            program: program.clone(),
            status: status.to_string(),
        })
    }
}

/// Install + configure crash restart. Windows: sc.exe create /
/// description / failure / failureflag. Linux: write unit file,
/// daemon-reload, enable. Requires admin/root; errors surface as-is.
pub fn install(spec: &ServiceSpec) -> ServiceResult<()> {
    spec.validate()?;
    #[cfg(windows)]
    {
        let cmds = windows_commands(spec)?;
        run_command(&cmds.create)?;
        run_command(&cmds.set_description)?;
        run_command(&cmds.set_failure_actions)?;
        run_command(&cmds.set_failure_flag)?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let unit = systemd_unit(spec)?;
        let path = systemd_unit_path(spec);
        std::fs::write(&path, unit)
            .map_err(|e| ServiceError::Io(format!("{}: {e}", path.display())))?;
        run_command(&["systemctl".into(), "daemon-reload".into()])?;
        run_command(&["systemctl".into(), "enable".into(), systemd_unit_name(spec)])?;
        Ok(())
    }
}

/// Stop (best effort) and remove the registration. File/state
/// removal follows [`uninstall_manifest`] and is the caller's
/// explicit step (never silent data deletion from here).
pub fn uninstall(spec: &ServiceSpec) -> ServiceResult<()> {
    spec.validate()?;
    #[cfg(windows)]
    {
        let cmds = windows_commands(spec)?;
        let _ = run_command(&cmds.stop);
        run_command(&cmds.delete)
    }
    #[cfg(not(windows))]
    {
        let name = systemd_unit_name(spec);
        let _ = run_command(&["systemctl".into(), "disable".into(), "--now".into(), name]);
        let path = systemd_unit_path(spec);
        std::fs::remove_file(&path)
            .map_err(|e| ServiceError::Io(format!("{}: {e}", path.display())))?;
        run_command(&["systemctl".into(), "daemon-reload".into()])
    }
}

pub fn start(spec: &ServiceSpec) -> ServiceResult<()> {
    spec.validate()?;
    #[cfg(windows)]
    {
        run_command(&windows_commands(spec)?.start)
    }
    #[cfg(not(windows))]
    {
        run_command(&["systemctl".into(), "start".into(), systemd_unit_name(spec)])
    }
}

pub fn stop(spec: &ServiceSpec) -> ServiceResult<()> {
    spec.validate()?;
    #[cfg(windows)]
    {
        run_command(&windows_commands(spec)?.stop)
    }
    #[cfg(not(windows))]
    {
        run_command(&["systemctl".into(), "stop".into(), systemd_unit_name(spec)])
    }
}

pub fn status(spec: &ServiceSpec) -> ServiceResult<()> {
    spec.validate()?;
    #[cfg(windows)]
    {
        run_command(&windows_commands(spec)?.query)
    }
    #[cfg(not(windows))]
    {
        run_command(&[
            "systemctl".into(),
            "status".into(),
            "--no-pager".into(),
            systemd_unit_name(spec),
        ])
    }
}

// ---------------------------------------------------------------------------
// Local release directory: install / upgrade / rollback / uninstall
// of the agent binary without touching SCM or systemd. Real service
// registration stays in [`install`] / [`uninstall`] and is still
// unverified against a live service manager. This layout is what
// those managers point at: `current/` is the running release,
// `previous/` is the one rollback restores.
// ---------------------------------------------------------------------------

/// On-disk release layout rooted at a directory the caller chooses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalServiceLayout {
    root: PathBuf,
}

impl LocalServiceLayout {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn current_version(&self) -> ServiceResult<Option<String>> {
        read_version(&self.root.join("current").join("version"))
    }

    pub fn previous_version(&self) -> ServiceResult<Option<String>> {
        read_version(&self.root.join("previous").join("version"))
    }

    /// Install the first release. Refuses to overwrite.
    pub fn install(&self, version: &str, bytes: &[u8]) -> ServiceResult<()> {
        validate_version(version)?;
        if self.current_version()?.is_some() {
            return Err(ServiceError::AlreadyInstalled);
        }
        write_release(&self.root.join("current"), version, bytes)
    }

    /// Keep the current release as `previous` and install `bytes`.
    /// A failed final rename puts the previous release back.
    pub fn upgrade(&self, version: &str, bytes: &[u8]) -> ServiceResult<()> {
        validate_version(version)?;
        let current = self.current_version()?.ok_or(ServiceError::NotInstalled)?;
        if current == version {
            return Err(ServiceError::NotNewer);
        }
        let staging = self.root.join("staging");
        if staging.exists() {
            fs::remove_dir_all(&staging).map_err(io_err)?;
        }
        write_release(&staging, version, bytes)?;
        let previous = self.root.join("previous");
        if previous.exists() {
            fs::remove_dir_all(&previous).map_err(io_err)?;
        }
        let current_dir = self.root.join("current");
        fs::rename(&current_dir, &previous).map_err(io_err)?;
        if let Err(error) = fs::rename(&staging, &current_dir) {
            let _ = fs::rename(&previous, &current_dir);
            return Err(io_err(error));
        }
        Ok(())
    }

    /// Swap current and previous. Returns the version now current.
    pub fn rollback(&self) -> ServiceResult<String> {
        let previous_version = self.previous_version()?.ok_or(ServiceError::NoPrevious)?;
        let current = self.root.join("current");
        let previous = self.root.join("previous");
        let tmp = self.root.join("rollback-tmp");
        if tmp.exists() {
            fs::remove_dir_all(&tmp).map_err(io_err)?;
        }
        fs::rename(&current, &tmp).map_err(io_err)?;
        if let Err(error) = fs::rename(&previous, &current) {
            let _ = fs::rename(&tmp, &current);
            return Err(io_err(error));
        }
        if let Err(error) = fs::rename(&tmp, &previous) {
            return Err(ServiceError::Io(format!(
                "rolled back to {previous_version} but failed to retain the other release: {error}"
            )));
        }
        Ok(previous_version)
    }

    /// Remove current, previous and any leftover staging dirs.
    /// Idempotent. Returns the versions that were present.
    pub fn uninstall(&self) -> ServiceResult<Vec<String>> {
        let mut removed = Vec::new();
        for name in ["current", "previous", "staging", "rollback-tmp"] {
            let dir = self.root.join(name);
            if let Some(version) = read_version(&dir.join("version"))? {
                removed.push(version);
            }
            if dir.exists() {
                fs::remove_dir_all(&dir).map_err(io_err)?;
            }
        }
        Ok(removed)
    }
}

fn validate_version(version: &str) -> ServiceResult<()> {
    if version.is_empty()
        || version.len() > 64
        || !version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Err(ServiceError::InvalidVersion(version.to_string()));
    }
    Ok(())
}

fn io_err(error: std::io::Error) -> ServiceError {
    ServiceError::Io(error.to_string())
}

fn read_version(path: &Path) -> ServiceResult<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let version = text.trim();
            if version.is_empty() {
                return Err(ServiceError::InvalidVersion(text));
            }
            Ok(Some(version.to_string()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_err(error)),
    }
}

fn write_release(dir: &Path, version: &str, bytes: &[u8]) -> ServiceResult<()> {
    if bytes.is_empty() {
        return Err(ServiceError::EmptyArtifact);
    }
    fs::create_dir_all(dir).map_err(io_err)?;
    atomic_write(&dir.join("qfcore-agent"), bytes)?;
    atomic_write(&dir.join("version"), version.as_bytes())?;
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> ServiceResult<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut file = fs::File::create(&tmp).map_err(io_err)?;
        file.write_all(bytes).map_err(io_err)?;
        file.sync_all().map_err(io_err)?;
    }
    fs::rename(&tmp, path).map_err(io_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> ServiceSpec {
        ServiceSpec::new(
            PathBuf::from(r"C:\Program Files\QFCore\qfcore-agent.exe"),
            vec![
                "--server".into(),
                "203.0.113.10:4433".into(),
                "--device-name".into(),
                "front desk".into(),
            ],
        )
    }

    #[test]
    fn windows_create_command_is_visible_and_least_privilege() {
        let cmds = windows_commands(&spec()).unwrap();
        assert_eq!(cmds.create[0], "sc.exe");
        assert_eq!(cmds.create[1], "create");
        assert_eq!(cmds.create[2], "QFCoreAgent");
        // binPath: quoted exe (space in path), --service marker first,
        // argument with space quoted.
        let bin = &cmds.create[4];
        assert_eq!(cmds.create[3], "binPath=");
        assert!(
            bin.starts_with(r#""C:\Program Files\QFCore\qfcore-agent.exe" --service"#),
            "{bin}"
        );
        assert!(bin.contains(r#"--device-name "front desk""#), "{bin}");
        // Auto start, least-privilege account, plain display name.
        assert!(cmds.create.windows(2).any(|w| w == ["start=", "auto"]));
        assert!(cmds
            .create
            .windows(2)
            .any(|w| w == ["obj=", r"NT AUTHORITY\LocalService"]));
        assert!(cmds
            .create
            .windows(2)
            .any(|w| w == ["DisplayName=", "QFCore Agent"]));
        // Lifecycle commands target the same plainly named service.
        assert_eq!(cmds.start, ["sc.exe", "start", "QFCoreAgent"]);
        assert_eq!(cmds.stop, ["sc.exe", "stop", "QFCoreAgent"]);
        assert_eq!(cmds.delete, ["sc.exe", "delete", "QFCoreAgent"]);
        assert_eq!(cmds.query, ["sc.exe", "query", "QFCoreAgent"]);
    }

    #[test]
    fn windows_crash_restart_policy_escalates_and_resets_daily() {
        let cmds = windows_commands(&spec()).unwrap();
        assert!(cmds
            .set_failure_actions
            .windows(2)
            .any(|w| w == ["reset=", "86400"]));
        assert!(cmds
            .set_failure_actions
            .windows(2)
            .any(|w| w == ["actions=", "restart/5000/restart/15000/restart/60000"]));
        assert_eq!(
            cmds.set_failure_flag,
            ["sc.exe", "failureflag", "QFCoreAgent", "1"]
        );
        // No restart configured -> empty actions, still explicit.
        let mut no_restart = spec();
        no_restart.restart_delays_ms.clear();
        let cmds = windows_commands(&no_restart).unwrap();
        assert!(cmds
            .set_failure_actions
            .windows(2)
            .any(|w| w == ["actions=", ""]));
    }

    #[test]
    fn systemd_unit_is_hardened_least_privilege_and_restarts_on_failure() {
        let mut linux = spec();
        linux.exe_path = PathBuf::from("/usr/lib/qfcore/qfcore-agent");
        let unit = systemd_unit(&linux).unwrap();
        assert!(unit.contains("Description=QFCore Agent"));
        assert!(unit.contains(
            "ExecStart=/usr/lib/qfcore/qfcore-agent --service --server 203.0.113.10:4433 \
             --device-name \"front desk\""
        ));
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("RestartSec=5s"));
        assert!(unit.contains("User=qfcore-agent"));
        assert!(unit.contains("NoNewPrivileges=true"));
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains("ProtectHome=true"));
        assert!(unit.contains("CapabilityBoundingSet=\n"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert_eq!(systemd_unit_name(&linux), "qfcore-agent.service");
        assert_eq!(
            systemd_unit_path(&linux),
            PathBuf::from("/etc/systemd/system/qfcore-agent.service")
        );
    }

    #[test]
    fn systemd_arg_escaping_neutralizes_specifiers_and_quotes() {
        assert_eq!(quote_systemd_arg("100%"), "100%%");
        assert_eq!(quote_systemd_arg("a b"), "\"a b\"");
        assert_eq!(quote_systemd_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_windows_arg("plain"), "plain");
        assert_eq!(quote_windows_arg("a b"), "\"a b\"");
        assert_eq!(quote_windows_arg(r#"a\"b"#), r#""a\\\"b""#);
    }

    #[test]
    fn uninstall_manifest_covers_every_artifact_both_platforms() {
        let win = uninstall_manifest(&spec(), Platform::Windows);
        assert!(win.contains(&UninstallItem::WindowsService("QFCoreAgent".into())));
        assert!(win.contains(&UninstallItem::RegistryKey(
            r"HKLM\SYSTEM\CurrentControlSet\Services\QFCoreAgent".into()
        )));
        assert!(win.contains(&UninstallItem::Directory(PathBuf::from(
            r"C:\ProgramData\QFCore\Agent"
        ))));
        assert!(win.contains(&UninstallItem::Directory(PathBuf::from(
            r"C:\Program Files\QFCore"
        ))));
        // Nothing hidden is created: explicitly recorded.
        for hidden in [
            "firewall rules",
            "scheduled tasks",
            "registry autorun entries",
            "event log sources",
        ] {
            assert!(win.contains(&UninstallItem::NotCreated(hidden)), "{hidden}");
        }

        let linux = uninstall_manifest(&spec(), Platform::Linux);
        assert!(
            linux.contains(&UninstallItem::SystemdUnitFile(PathBuf::from(
                "/etc/systemd/system/qfcore-agent.service"
            )))
        );
        assert!(linux.contains(&UninstallItem::Directory(PathBuf::from(
            "/var/lib/qfcore-agent"
        ))));
        assert!(linux.contains(&UninstallItem::Directory(PathBuf::from(
            "/etc/qfcore-agent"
        ))));
        assert!(linux.contains(&UninstallItem::SystemAccount("qfcore-agent".into())));
        assert!(linux.contains(&UninstallItem::NotCreated("cron entries")));
    }

    #[test]
    fn invalid_specs_are_rejected() {
        let mut bad_name = spec();
        bad_name.name = "evil name;rm".into();
        assert!(matches!(
            windows_commands(&bad_name),
            Err(ServiceError::InvalidName(_))
        ));
        assert!(systemd_unit(&bad_name).is_err());
        let mut relative = spec();
        relative.exe_path = PathBuf::from("qfcore-agent.exe");
        assert!(matches!(
            windows_commands(&relative),
            Err(ServiceError::ExeNotAbsolute(_))
        ));
    }

    #[test]
    fn service_mode_is_same_core_plus_marker() {
        let args = spec().command_line_args();
        assert_eq!(args[0], "--service");
        assert_eq!(&args[1..], spec().agent_args.as_slice());
    }

    #[test]
    fn local_release_install_upgrade_rollback_uninstall() {
        let root = std::env::temp_dir().join(format!(
            "qfcore-svc-layout-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        let layout = LocalServiceLayout::new(&root);
        assert!(layout.rollback().is_err());
        layout.install("1.0.0", b"release-one").unwrap();
        assert!(matches!(
            layout.install("1.0.1", b"other"),
            Err(ServiceError::AlreadyInstalled)
        ));
        assert!(matches!(
            layout.upgrade("1.0.0", b"same"),
            Err(ServiceError::NotNewer)
        ));
        assert!(layout.upgrade("bad version", b"nope").is_err());
        assert!(layout.upgrade("1.1.0", b"").is_err());
        layout.upgrade("1.1.0", b"release-two").unwrap();
        assert_eq!(layout.current_version().unwrap().as_deref(), Some("1.1.0"));
        assert_eq!(
            fs::read(root.join("current/qfcore-agent")).unwrap(),
            b"release-two"
        );
        assert_eq!(
            fs::read(root.join("previous/qfcore-agent")).unwrap(),
            b"release-one"
        );
        assert!(!root.join("current/qfcore-agent.tmp").exists());
        assert_eq!(layout.rollback().unwrap(), "1.0.0");
        assert_eq!(
            fs::read(root.join("current/qfcore-agent")).unwrap(),
            b"release-one"
        );
        assert_eq!(layout.rollback().unwrap(), "1.1.0");
        let removed = layout.uninstall().unwrap();
        assert!(removed.contains(&"1.1.0".to_string()));
        assert!(removed.contains(&"1.0.0".to_string()));
        assert!(layout.current_version().unwrap().is_none());
        assert!(layout.uninstall().unwrap().is_empty());
        let _ = fs::remove_dir_all(&root);
    }
}

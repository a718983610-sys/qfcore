//! Product adaptation layer (total-review P1-15).
//!
//! The stable surface QFRemote product code builds on: unified
//! configuration (config file < environment < CLI), the capability
//! and error-code catalogs, bounded state subscription, and the
//! first-run wizard (identity generation, registration hand-off,
//! self-check).
//!
//! P0-01 is NOT closed: there is no real production account
//! authority yet. [`AccountAuthority`] is the reserved interface;
//! the only implementation shipped is
//! [`UnprovisionedAccountAuthority`], which refuses with
//! `ACCOUNT_AUTHORITY_UNPROVISIONED`. Nothing here invents an
//! account session, and `--test-keys` stays development-only
//! ([`crate::dev_mode`]).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use crate::authorization::Capability;
use crate::frame::PROTOCOL_ERROR_CODES;
use crate::nonce::Nonce128;

/// Stable product API surface (P1-15 snapshot). Renaming or removing
/// an entry is a breaking product change; the snapshot test pins
/// this list and `docs/PRODUCT-API.md` must document every entry.
pub const PRODUCT_API_SURFACE: &[&str] = &[
    "ProductClient::list_devices",
    "ProductClient::open_session",
    "ProductClient::capabilities",
    "ProductClient::error_codes",
    "ProductClient::subscribe_state",
    "ProductConfig::resolve",
    "capability_catalog",
    "error_code_catalog",
    "StateHub::subscribe",
    "run_first_run",
    "AccountAuthority::authorize_account",
];

/// Product-layer failure with a stable machine-readable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductError {
    pub code: &'static str,
    pub detail: String,
}

impl ProductError {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for ProductError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}
impl std::error::Error for ProductError {}

pub type ProductResult<T> = Result<T, ProductError>;

fn config_error(detail: impl Into<String>) -> ProductError {
    ProductError::new("CONFIG_INVALID", detail)
}

// ---------------------------------------------------------------------
// Unified configuration: defaults < config file < environment < CLI.
// ---------------------------------------------------------------------

/// One configuration shape shared by agent, controller and server
/// tooling. `server`/`device_name` have no default: a product build
/// must say where it connects and who it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductConfig {
    pub server: Option<SocketAddr>,
    pub account_id: String,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub fps: u32,
    pub allow_read: Vec<PathBuf>,
    pub allow_write: Vec<PathBuf>,
    pub server_cert_der: Option<PathBuf>,
    /// Development only; gated by [`crate::dev_mode`] at use time.
    pub test_keys: bool,
    pub mock: bool,
}

impl Default for ProductConfig {
    fn default() -> Self {
        Self {
            server: None,
            account_id: "acct-1".into(),
            device_id: None,
            device_name: None,
            fps: 30,
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            server_cert_der: None,
            test_keys: false,
            mock: false,
        }
    }
}

/// CLI layer: every field optional; `Some` wins over env and file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigOverrides {
    pub server: Option<SocketAddr>,
    pub account_id: Option<String>,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub fps: Option<u32>,
    pub allow_read: Option<Vec<PathBuf>>,
    pub allow_write: Option<Vec<PathBuf>>,
    pub server_cert_der: Option<PathBuf>,
    pub test_keys: Option<bool>,
    pub mock: Option<bool>,
}

fn parse_bool(key: &str, value: &str) -> ProductResult<bool> {
    match value {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        other => Err(config_error(format!(
            "{key}: expected 1/true/0/false, got {other:?}"
        ))),
    }
}

fn parse_paths(value: &str) -> Vec<PathBuf> {
    value
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .collect()
}

impl ProductConfig {
    /// Apply one `key = value` pair (config-file spelling). Unknown
    /// keys are refused: a typo must not silently drop a setting
    /// (e.g. an allowlist root).
    fn apply_pair(&mut self, key: &str, value: &str) -> ProductResult<()> {
        match key {
            "server" => {
                self.server = Some(
                    value
                        .parse()
                        .map_err(|_| config_error(format!("server: bad address {value:?}")))?,
                )
            }
            "account_id" => self.account_id = value.into(),
            "device_id" => self.device_id = Some(value.into()),
            "device_name" => self.device_name = Some(value.into()),
            "fps" => {
                self.fps = value
                    .parse()
                    .map_err(|_| config_error(format!("fps: bad number {value:?}")))?
            }
            "allow_read" => self.allow_read = parse_paths(value),
            "allow_write" => self.allow_write = parse_paths(value),
            "server_cert_der" => self.server_cert_der = Some(PathBuf::from(value)),
            "test_keys" => self.test_keys = parse_bool(key, value)?,
            "mock" => self.mock = parse_bool(key, value)?,
            other => return Err(config_error(format!("unknown config key {other:?}"))),
        }
        Ok(())
    }

    /// Parse config-file text: `key = value` lines, `#` comments,
    /// blank lines ignored. No sections, no quoting, no secrets:
    /// credentials never live in this file (P0-01 provisioning).
    pub fn parse_file(text: &str) -> ProductResult<Self> {
        let mut config = Self::default();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| config_error(format!("line {}: expected key = value", index + 1)))?;
            config.apply_pair(key.trim(), value.trim())?;
        }
        config.validate()?;
        Ok(config)
    }

    /// Environment layer (`QFCORE_*`). Only known variables are
    /// read; unrelated environment is ignored by construction.
    fn apply_env(&mut self, env: &[(String, String)]) -> ProductResult<()> {
        for (name, value) in env {
            let key = match name.as_str() {
                "QFCORE_SERVER" => "server",
                "QFCORE_ACCOUNT_ID" => "account_id",
                "QFCORE_DEVICE_ID" => "device_id",
                "QFCORE_DEVICE_NAME" => "device_name",
                "QFCORE_FPS" => "fps",
                "QFCORE_ALLOW_READ" => "allow_read",
                "QFCORE_ALLOW_WRITE" => "allow_write",
                "QFCORE_SERVER_CERT_DER" => "server_cert_der",
                "QFCORE_TEST_KEYS" => "test_keys",
                "QFCORE_MOCK" => "mock",
                _ => continue,
            };
            self.apply_pair(key, value)?;
        }
        Ok(())
    }

    fn apply_cli(&mut self, cli: &ConfigOverrides) {
        if let Some(v) = cli.server {
            self.server = Some(v);
        }
        if let Some(v) = &cli.account_id {
            self.account_id = v.clone();
        }
        if let Some(v) = &cli.device_id {
            self.device_id = Some(v.clone());
        }
        if let Some(v) = &cli.device_name {
            self.device_name = Some(v.clone());
        }
        if let Some(v) = cli.fps {
            self.fps = v;
        }
        if let Some(v) = &cli.allow_read {
            self.allow_read = v.clone();
        }
        if let Some(v) = &cli.allow_write {
            self.allow_write = v.clone();
        }
        if let Some(v) = &cli.server_cert_der {
            self.server_cert_der = Some(v.clone());
        }
        if let Some(v) = cli.test_keys {
            self.test_keys = v;
        }
        if let Some(v) = cli.mock {
            self.mock = v;
        }
    }

    /// Resolve the effective configuration. Priority, highest
    /// first: CLI overrides > environment > config file > defaults.
    /// Pure: callers pass the file text and environment snapshot,
    /// so priority is unit-testable without touching the process.
    pub fn resolve(
        file_text: Option<&str>,
        env: &[(String, String)],
        cli: &ConfigOverrides,
    ) -> ProductResult<Self> {
        let mut config = match file_text {
            Some(text) => Self::parse_file(text)?,
            None => Self::default(),
        };
        config.apply_env(env)?;
        config.apply_cli(cli);
        config.validate()?;
        Ok(config)
    }

    /// Resolve from the real process environment, reading
    /// `config_path` when given (a missing explicit file is an
    /// error, never silently ignored).
    pub fn resolve_from_process(
        config_path: Option<&Path>,
        cli: &ConfigOverrides,
    ) -> ProductResult<Self> {
        let text = match config_path {
            Some(path) => Some(std::fs::read_to_string(path).map_err(|e| {
                config_error(format!("cannot read config {}: {e}", path.display()))
            })?),
            None => None,
        };
        let env: Vec<(String, String)> = std::env::vars().collect();
        Self::resolve(text.as_deref(), &env, cli)
    }

    pub fn validate(&self) -> ProductResult<()> {
        if !(1..=240).contains(&self.fps) {
            return Err(config_error(format!("fps {} outside 1..=240", self.fps)));
        }
        if self.account_id.trim().is_empty() {
            return Err(config_error("account_id must not be empty"));
        }
        Ok(())
    }

    /// Render back to config-file text (first-run wizard). Test-key
    /// and mock switches are written only when set, with their
    /// development-only meaning spelled out.
    pub fn render_file(&self) -> String {
        let mut out = String::from("# QFRemote/QFCore product configuration (P1-15)\n");
        if let Some(server) = self.server {
            out += &format!("server = {server}\n");
        }
        out += &format!("account_id = {}\n", self.account_id);
        if let Some(id) = &self.device_id {
            out += &format!("device_id = {id}\n");
        }
        if let Some(name) = &self.device_name {
            out += &format!("device_name = {name}\n");
        }
        out += &format!("fps = {}\n", self.fps);
        let join = |paths: &[PathBuf]| {
            paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        if !self.allow_read.is_empty() {
            out += &format!("allow_read = {}\n", join(&self.allow_read));
        }
        if !self.allow_write.is_empty() {
            out += &format!("allow_write = {}\n", join(&self.allow_write));
        }
        if let Some(cert) = &self.server_cert_der {
            out += &format!("server_cert_der = {}\n", cert.display());
        }
        if self.test_keys {
            out += "# DEVELOPMENT ONLY: test keys, refused in release builds\ntest_keys = true\n";
        }
        if self.mock {
            out += "# DEVELOPMENT ONLY: synthetic backends\nmock = true\n";
        }
        out
    }
}

// ---------------------------------------------------------------------
// Capability and error-code catalogs (product-facing, stable).
// ---------------------------------------------------------------------

/// One capability as product code sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityInfo {
    pub capability: Capability,
    pub name: &'static str,
    pub proto_number: u16,
    /// False only for `automation.execute` (forbidden in v1): it is
    /// listed so product UI can explain the refusal, never granted.
    pub grantable_in_v1: bool,
}

/// Every capability, canonical order. Capability query for product
/// UI / API consumers; per-device granted sets still come from the
/// server credential and the agent authorize gate, not this list.
pub fn capability_catalog() -> Vec<CapabilityInfo> {
    Capability::ALL
        .into_iter()
        .map(|capability| CapabilityInfo {
            capability,
            name: capability.name(),
            proto_number: capability.proto_number(),
            grantable_in_v1: capability.is_grantable_in_v1(),
        })
        .collect()
}

/// QFCT matchmaking / feature extension codes product code may see
/// in addition to the frozen PROTOCOL-v1 §8 set. Registry detail:
/// `docs/ERROR-CODE-MAPPING.md`.
pub const PRODUCT_EXTENSION_ERROR_CODES: &[&str] = &[
    "DEVICE_OFFLINE",
    "UNAUTHORIZED",
    "DEVICE_BUSY",
    "AGENT_REJECTED",
    "REVOKED",
    "REGISTRATION_DENIED",
    "CLIPBOARD_FORMAT_UNSUPPORTED",
    "CLIPBOARD_UNAVAILABLE",
    "AUDIO_FORMAT_UNSUPPORTED",
    "AUDIO_UNAVAILABLE",
    "INPUT_UNCONFIRMED",
    "PLATFORM_UNSUPPORTED",
    "CONFIG_INVALID",
    "ACCOUNT_AUTHORITY_UNPROVISIONED",
];

/// Every stable error code product code should handle: frozen §8
/// codes first, then registered extensions. Unknown peer codes are
/// contained as `POLICY_DENIED` by the controller, never trusted.
pub fn error_code_catalog() -> Vec<&'static str> {
    PROTOCOL_ERROR_CODES
        .iter()
        .chain(PRODUCT_EXTENSION_ERROR_CODES.iter())
        .copied()
        .collect()
}

// ---------------------------------------------------------------------
// Account authority: reserved interface, P0-01 not closed.
// ---------------------------------------------------------------------

/// Reserved production account authority (P0-01). A real
/// implementation binds the account session, device ownership and
/// operation permission; until it exists, product code must treat
/// [`UnprovisionedAccountAuthority`] refusal as final, not fall
/// back to test identity.
pub trait AccountAuthority: Send + Sync {
    fn authorize_account(&self, account_id: &str) -> ProductResult<()>;
}

/// The only shipped implementation: refuses everything. This is
/// deliberate fail-closed behaviour while P0-01 is open.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnprovisionedAccountAuthority;

impl AccountAuthority for UnprovisionedAccountAuthority {
    fn authorize_account(&self, account_id: &str) -> ProductResult<()> {
        Err(ProductError::new(
            "ACCOUNT_AUTHORITY_UNPROVISIONED",
            format!(
                "no production account authority is provisioned (P0-01 open); \
                 refusing account {account_id:?}"
            ),
        ))
    }
}

/// Development/laboratory account authority (P0-01 partial, lab only).
///
/// Authorizes only account ids explicitly seeded into it; anything
/// else fails closed with [`ACCOUNT_AUTHORITY_UNPROVISIONED`]. This
/// wires the reserved [`AccountAuthority`] slot to a *lab*
/// implementation so the server seam and the product self-check have a
/// real (still non-production) authority to exercise. It is never a
/// production account system: it holds no credentials, no sessions and
/// no ownership bindings — callers must not treat a seeded id as an
/// authenticated account outside the lab.
pub struct LabAccountAuthority {
    accounts: std::collections::HashSet<String>,
}

impl Default for LabAccountAuthority {
    fn default() -> Self {
        Self::new()
    }
}

impl LabAccountAuthority {
    pub fn new() -> Self {
        Self {
            accounts: std::collections::HashSet::new(),
        }
    }

    /// Seed one lab account id that [`Self::authorize_account`] will
    /// accept. Idempotent.
    pub fn seed(&mut self, account_id: impl Into<String>) -> &mut Self {
        self.accounts.insert(account_id.into());
        self
    }
}

impl AccountAuthority for LabAccountAuthority {
    fn authorize_account(&self, account_id: &str) -> ProductResult<()> {
        if self.accounts.contains(account_id) {
            Ok(())
        } else {
            Err(ProductError::new(
                "ACCOUNT_AUTHORITY_UNPROVISIONED",
                format!(
                    "lab account authority does not know account {account_id:?} \
                     (P0-01 open; lab-only)"
                ),
            ))
        }
    }
}

// ---------------------------------------------------------------------
// Bounded state subscription.
// ---------------------------------------------------------------------

/// Product-visible state change. Payloads are identifiers and
/// counts only — never credentials, tokens or file content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProductState {
    DeviceList {
        online: usize,
        total: usize,
    },
    SessionOpened {
        device_id: String,
        generation: u64,
    },
    SessionClosed {
        device_id: String,
    },
    SelfCheck {
        passed: usize,
        warnings: usize,
        failed: usize,
    },
}

/// Per-subscriber queue bound (drop-oldest, counted; P1-01 budget
/// discipline applies to product state too).
pub const STATE_SUBSCRIPTION_CAPACITY: usize = 128;

struct StateQueue {
    events: VecDeque<ProductState>,
    dropped: u64,
}

/// Fan-out hub: publishers never block on a slow subscriber.
#[derive(Default)]
pub struct StateHub {
    subscribers: Mutex<Vec<Weak<Mutex<StateQueue>>>>,
}

impl StateHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn subscribe(&self) -> StateSubscription {
        let queue = Arc::new(Mutex::new(StateQueue {
            events: VecDeque::new(),
            dropped: 0,
        }));
        self.subscribers
            .lock()
            .unwrap()
            .push(Arc::downgrade(&queue));
        StateSubscription { queue }
    }

    pub fn publish(&self, event: ProductState) {
        let mut subscribers = self.subscribers.lock().unwrap();
        subscribers.retain(|weak| match weak.upgrade() {
            Some(queue) => {
                let mut queue = queue.lock().unwrap();
                if queue.events.len() >= STATE_SUBSCRIPTION_CAPACITY {
                    queue.events.pop_front();
                    queue.dropped += 1;
                }
                queue.events.push_back(event.clone());
                true
            }
            None => false,
        });
    }
}

/// One subscriber's bounded view of product state.
pub struct StateSubscription {
    queue: Arc<Mutex<StateQueue>>,
}

impl StateSubscription {
    /// Take all pending events in publish order.
    pub fn drain(&self) -> Vec<ProductState> {
        self.queue.lock().unwrap().events.drain(..).collect()
    }

    /// Events dropped because this subscriber fell behind.
    pub fn dropped(&self) -> u64 {
        self.queue.lock().unwrap().dropped
    }
}

// ---------------------------------------------------------------------
// First-run wizard: identity, registration hand-off, self-check.
// ---------------------------------------------------------------------

/// Registration hand-off. Production registration rides the real
/// account authority (P0-01); the shipped registrar refuses, and
/// the wizard reports that as a warning, not a fake success.
pub trait DeviceRegistrar {
    fn register(&self, config: &ProductConfig) -> ProductResult<()>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct UnprovisionedRegistrar;

impl DeviceRegistrar for UnprovisionedRegistrar {
    fn register(&self, _config: &ProductConfig) -> ProductResult<()> {
        Err(ProductError::new(
            "ACCOUNT_AUTHORITY_UNPROVISIONED",
            "device registration needs the production account authority (P0-01 open)",
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfCheckItem {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
}

/// Wizard outcome. `ready_for_development` is the strongest claim
/// available while P0-01 is open; there is no production-ready
/// state to report yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstRunReport {
    pub config_path: PathBuf,
    pub created_config: bool,
    pub device_id: String,
    pub checks: Vec<SelfCheckItem>,
}

impl FirstRunReport {
    pub fn count(&self, status: CheckStatus) -> usize {
        self.checks.iter().filter(|c| c.status == status).count()
    }

    pub fn ready_for_development(&self) -> bool {
        self.count(CheckStatus::Fail) == 0
    }

    pub fn summary(&self) -> String {
        format!(
            "first-run: config={} created={} device_id={} pass={} warn={} fail={} \
             ready_for_development={} (production account authority P0-01 still open)",
            self.config_path.display(),
            self.created_config,
            self.device_id,
            self.count(CheckStatus::Pass),
            self.count(CheckStatus::Warn),
            self.count(CheckStatus::Fail),
            self.ready_for_development(),
        )
    }
}

/// Inputs the wizard cannot decide itself. `dev_gate` is the
/// [`crate::dev_mode::evaluate_test_keys`] verdict for this build,
/// injected so the gate is testable in any build profile.
pub struct FirstRunInput<'a> {
    pub overrides: ConfigOverrides,
    pub dev_gate: Result<(), String>,
    pub registrar: &'a dyn DeviceRegistrar,
    pub authority: &'a dyn AccountAuthority,
}

/// Run first-run setup in `dir` (`qfcore.conf`):
///
/// 1. Existing config is loaded and kept (identity is stable
///    across runs); a missing one is created from the overrides.
/// 2. A missing `device_id` is generated from the OS CSPRNG and
///    persisted. This is an identifier, not a credential: device
///    keys come from provisioning / the platform key store
///    (P0-03), never from this wizard.
/// 3. Registration is handed to `registrar`; the shipped
///    unprovisioned registrar refuses (P0-01) and that is a
///    warning, never reported as registered.
/// 4. Self-check covers config validity, identity presence, the
///    `--test-keys` development gate and account authority.
pub fn run_first_run(dir: &Path, input: &FirstRunInput) -> ProductResult<FirstRunReport> {
    std::fs::create_dir_all(dir).map_err(|e| {
        ProductError::new("CONFIG_INVALID", format!("create {}: {e}", dir.display()))
    })?;
    let config_path = dir.join("qfcore.conf");
    let existing = match std::fs::read_to_string(&config_path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(ProductError::new(
                "CONFIG_INVALID",
                format!("read {}: {e}", config_path.display()),
            ))
        }
    };
    let created_config = existing.is_none();
    let mut config = ProductConfig::resolve(existing.as_deref(), &[], &input.overrides)?;
    if config.device_id.is_none() {
        let nonce = Nonce128::try_random().map_err(|e| {
            ProductError::new("CONFIG_INVALID", format!("OS random unavailable: {e}"))
        })?;
        config.device_id = Some(format!("dev-{}", hex(&nonce.0)));
    }
    let device_id = config.device_id.clone().unwrap();
    // Persist identity + effective settings. Write-then-rename so a
    // crash mid-wizard cannot leave a half-written config.
    let tmp = dir.join("qfcore.conf.tmp");
    std::fs::write(&tmp, config.render_file()).map_err(|e| {
        ProductError::new("CONFIG_INVALID", format!("write {}: {e}", tmp.display()))
    })?;
    std::fs::rename(&tmp, &config_path).map_err(|e| {
        ProductError::new(
            "CONFIG_INVALID",
            format!("rename to {}: {e}", config_path.display()),
        )
    })?;

    let mut checks = vec![
        SelfCheckItem {
            name: "config_valid",
            status: CheckStatus::Pass,
            detail: format!("{} parsed and validated", config_path.display()),
        },
        SelfCheckItem {
            name: "identity_present",
            status: CheckStatus::Pass,
            detail: format!("device_id={device_id} (identifier only, not a credential)"),
        },
    ];
    checks.push(if config.test_keys {
        match &input.dev_gate {
            Ok(()) => SelfCheckItem {
                name: "test_keys_gate",
                status: CheckStatus::Warn,
                detail: "test keys enabled in explicit development mode; never production".into(),
            },
            Err(reason) => SelfCheckItem {
                name: "test_keys_gate",
                status: CheckStatus::Fail,
                detail: format!("test keys requested but refused: {reason}"),
            },
        }
    } else {
        SelfCheckItem {
            name: "test_keys_gate",
            status: CheckStatus::Pass,
            detail: "test keys not requested".into(),
        }
    });
    checks.push(match input.registrar.register(&config) {
        Ok(()) => SelfCheckItem {
            name: "registration",
            status: CheckStatus::Pass,
            detail: "device registered with the account authority".into(),
        },
        Err(e) => SelfCheckItem {
            name: "registration",
            status: CheckStatus::Warn,
            detail: format!("not registered: {e}"),
        },
    });
    checks.push(
        match input.authority.authorize_account(&config.account_id) {
            Ok(()) => SelfCheckItem {
                name: "account_authority",
                status: CheckStatus::Pass,
                detail: "production account authority provisioned".into(),
            },
            Err(e) => SelfCheckItem {
                name: "account_authority",
                status: CheckStatus::Warn,
                detail: format!("{e}"),
            },
        },
    );
    Ok(FirstRunReport {
        config_path,
        created_config,
        device_id,
        checks,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn config_priority_cli_over_env_over_file_over_default() {
        let file = "server = 10.0.0.1:1\naccount_id = file-acct\nfps = 10\n";
        let resolved = ProductConfig::resolve(
            Some(file),
            &env(&[("QFCORE_FPS", "20"), ("QFCORE_ACCOUNT_ID", "env-acct")]),
            &ConfigOverrides {
                fps: Some(60),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(resolved.server.unwrap().to_string(), "10.0.0.1:1");
        assert_eq!(resolved.account_id, "env-acct");
        assert_eq!(resolved.fps, 60);
        // Defaults where nothing speaks.
        let bare = ProductConfig::resolve(None, &[], &ConfigOverrides::default()).unwrap();
        assert_eq!(bare.fps, 30);
        assert!(!bare.test_keys && !bare.mock);
        assert!(bare.server.is_none());
    }

    #[test]
    fn config_rejects_unknown_keys_and_bad_values() {
        assert_eq!(
            ProductConfig::parse_file("allow_writ = /tmp\n")
                .unwrap_err()
                .code,
            "CONFIG_INVALID"
        );
        assert!(ProductConfig::parse_file("fps = 999\n").is_err());
        assert!(ProductConfig::parse_file("test_keys = yes\n").is_err());
        assert!(ProductConfig::parse_file("no-equals-here\n").is_err());
        let round_trip = ProductConfig {
            server: Some("127.0.0.1:18443".parse().unwrap()),
            device_id: Some("dev-abc".into()),
            allow_read: vec![PathBuf::from("/srv/read")],
            ..Default::default()
        };
        assert_eq!(
            ProductConfig::parse_file(&round_trip.render_file()).unwrap(),
            round_trip
        );
    }

    #[test]
    fn catalogs_are_stable_and_automation_never_grantable() {
        let catalog = capability_catalog();
        assert_eq!(catalog.len(), 9);
        assert_eq!(catalog[0].name, "view.desktop");
        let automation = catalog
            .iter()
            .find(|c| c.name == "automation.execute")
            .unwrap();
        assert!(!automation.grantable_in_v1);
        assert!(catalog
            .iter()
            .filter(|c| c.name != "automation.execute")
            .all(|c| c.grantable_in_v1));
        let codes = error_code_catalog();
        assert!(codes.contains(&"MALFORMED_FRAME"));
        assert!(codes.contains(&"ACCOUNT_AUTHORITY_UNPROVISIONED"));
        assert_eq!(
            UnprovisionedAccountAuthority
                .authorize_account("acct-1")
                .unwrap_err()
                .code,
            "ACCOUNT_AUTHORITY_UNPROVISIONED"
        );
    }

    #[test]
    fn lab_account_authority_is_seed_only_and_fail_closed() {
        // P0-01 lab wiring: only seeded ids pass; anything else fails
        // closed with the same unprovisioned code — never a real
        // account system, never a silent pass.
        let mut lab = LabAccountAuthority::new();
        assert_eq!(
            lab.authorize_account("alice").unwrap_err().code,
            "ACCOUNT_AUTHORITY_UNPROVISIONED"
        );
        lab.seed("alice");
        assert!(lab.authorize_account("alice").is_ok());
        assert_eq!(
            lab.authorize_account("bob").unwrap_err().code,
            "ACCOUNT_AUTHORITY_UNPROVISIONED"
        );
    }

    #[test]
    fn state_subscription_is_bounded_and_counted() {
        let hub = StateHub::new();
        let sub = hub.subscribe();
        for i in 0..(STATE_SUBSCRIPTION_CAPACITY + 5) {
            hub.publish(ProductState::SessionOpened {
                device_id: format!("dev-{i}"),
                generation: 1,
            });
        }
        assert_eq!(sub.dropped(), 5);
        let events = sub.drain();
        assert_eq!(events.len(), STATE_SUBSCRIPTION_CAPACITY);
        assert!(matches!(
            &events[0],
            ProductState::SessionOpened { device_id, .. } if device_id == "dev-5"
        ));
        assert!(sub.drain().is_empty());
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "qfcore-product-{tag}-{}-{}",
            std::process::id(),
            Nonce128::try_random()
                .map(|n| hex(&n.0[..4]))
                .unwrap_or_default()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn first_run_generates_identity_and_self_checks() {
        let dir = temp_dir("wizard");
        let input = FirstRunInput {
            overrides: ConfigOverrides {
                device_name: Some("lab-pc".into()),
                ..Default::default()
            },
            dev_gate: Err("release build".into()),
            registrar: &UnprovisionedRegistrar,
            authority: &UnprovisionedAccountAuthority,
        };
        let report = run_first_run(&dir, &input).unwrap();
        assert!(report.created_config);
        assert!(report.device_id.starts_with("dev-"));
        assert!(report.ready_for_development());
        // Registration + authority are warnings (P0-01), never fake pass.
        assert_eq!(report.count(CheckStatus::Warn), 2);
        assert_eq!(report.count(CheckStatus::Fail), 0);
        // Second run keeps the same identity.
        let again = run_first_run(&dir, &input).unwrap();
        assert!(!again.created_config);
        assert_eq!(again.device_id, report.device_id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn first_run_test_keys_blocked_outside_development() {
        let dir = temp_dir("gate");
        let input = FirstRunInput {
            overrides: ConfigOverrides {
                test_keys: Some(true),
                ..Default::default()
            },
            dev_gate: Err("test keys are refused in release builds".into()),
            registrar: &UnprovisionedRegistrar,
            authority: &UnprovisionedAccountAuthority,
        };
        let report = run_first_run(&dir, &input).unwrap();
        assert!(!report.ready_for_development());
        assert_eq!(report.count(CheckStatus::Fail), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

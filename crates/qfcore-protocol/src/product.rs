//! Product adaptation layer (total-review P1-15).
//!
//! The stable surface QFRemote product code builds on: unified
//! configuration (config file < environment < CLI), the capability
//! and error-code catalogs, bounded state subscription, and the
//! first-run wizard (identity generation, registration hand-off,
//! self-check).
//!
//! P0-01 is NOT closed: there is no real production account
//! authority yet. [`AccountAuthority`] is the reserved interface,
//! shaped like a QFRemote account session (account id, session id
//! and validity window); the default shipped implementation is
//! [`UnprovisionedAccountAuthority`], which refuses with
//! `ACCOUNT_AUTHORITY_UNPROVISIONED`. [`LabAccountAuthority`] is an
//! explicit in-memory laboratory implementation for tests and
//! staging only: it never contacts a production account system and
//! must not be presented as production authentication.
//! `--test-keys` stays development-only ([`crate::dev_mode`]).

use crate::sync::MutexExt as _;
use std::collections::{HashMap, HashSet, VecDeque};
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
    "ProductClient::reconnect_session",
    "ProductClient::close_session",
    "ProductClient::disconnect_session",
    "ProductClient::note_session_closed",
    "ProductClient::capabilities",
    "ProductClient::error_codes",
    "ProductClient::subscribe_state",
    "ProductConfig::resolve",
    "capability_catalog",
    "error_code_catalog",
    "StateHub::subscribe",
    "run_first_run",
    "AccountAuthority::authorize_account",
    "AccountAuthority::validate_session",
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

/// Desktop pacing target when configuration does not specify a rate.
pub const DEFAULT_DESKTOP_FPS: u32 = 60;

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
    /// Transparent-relay opt-in (stage 3). Default false: the
    /// terminating relay stays the default everywhere; enabling
    /// requires the server and both endpoints to opt in, and a
    /// mode mismatch fails closed (never plaintext fallback).
    pub transparent_relay: bool,
}

impl Default for ProductConfig {
    fn default() -> Self {
        Self {
            server: None,
            account_id: "acct-1".into(),
            device_id: None,
            device_name: None,
            fps: DEFAULT_DESKTOP_FPS,
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            server_cert_der: None,
            test_keys: false,
            mock: false,
            transparent_relay: false,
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
    pub transparent_relay: Option<bool>,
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
            "transparent_relay" => self.transparent_relay = parse_bool(key, value)?,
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
                "QFCORE_TRANSPARENT_RELAY" => "transparent_relay",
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
        if let Some(v) = cli.transparent_relay {
            self.transparent_relay = v;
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
        if self.transparent_relay {
            out += "# Transparent relay opt-in: server and both endpoints must enable it;\n# mismatch fails closed, terminating relay is the default\ntransparent_relay = true\n";
        }
        out
    }
}

// ---------------------------------------------------------------------
// Configuration wizard answers (takeover 2026-12-15): the pure,
// testable core an interactive front-end drives. Answers are
// validated as a whole; nothing is persisted here (run_first_run
// owns persistence), and development switches cannot be turned
// on through the wizard at all.
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WizardAnswers {
    pub server: String,
    pub account_id: String,
    pub device_name: String,
    pub fps: u32,
    pub allow_read: Vec<PathBuf>,
    pub allow_write: Vec<PathBuf>,
    pub server_cert_der: Option<PathBuf>,
}

impl WizardAnswers {
    /// Validate and convert to CLI-layer overrides for
    /// `run_first_run`. Empty server/device_name, bad address,
    /// fps outside 1..=240, and relative allowlist roots are
    /// refused with the field named.
    pub fn into_overrides(self) -> ProductResult<ConfigOverrides> {
        if self.server.trim().is_empty() {
            return Err(config_error("wizard: server is required"));
        }
        let server: SocketAddr =
            self.server.trim().parse().map_err(|_| {
                config_error(format!("wizard: server bad address {:?}", self.server))
            })?;
        if self.account_id.trim().is_empty() {
            return Err(config_error("wizard: account_id is required"));
        }
        if self.device_name.trim().is_empty() {
            return Err(config_error("wizard: device_name is required"));
        }
        if !(1..=240).contains(&self.fps) {
            return Err(config_error(format!(
                "wizard: fps {} outside 1..=240",
                self.fps
            )));
        }
        for root in self.allow_read.iter().chain(self.allow_write.iter()) {
            if !root.is_absolute() {
                return Err(config_error(format!(
                    "wizard: allowlist root must be absolute: {}",
                    root.display()
                )));
            }
        }
        Ok(ConfigOverrides {
            server: Some(server),
            account_id: Some(self.account_id.trim().to_string()),
            device_name: Some(self.device_name.trim().to_string()),
            fps: Some(self.fps),
            allow_read: Some(self.allow_read),
            allow_write: Some(self.allow_write),
            server_cert_der: self.server_cert_der,
            // Wizard never enables development switches.
            test_keys: Some(false),
            mock: Some(false),
            ..Default::default()
        })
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
/// in addition to the frozen PROTOCOL-v1 §8 set. Single registry in
/// `contract::REGISTERED_EXTENSION_ERROR_CODES` (spider audit B-17:
/// a second hand-maintained list here had already drifted — the
/// encoder family and INTERNAL_ERROR were missing). Registry
/// detail: `docs/ERROR-CODE-MAPPING.md`.
pub const PRODUCT_EXTENSION_ERROR_CODES: &[&str] =
    crate::contract::REGISTERED_EXTENSION_ERROR_CODES;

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
/// Account-session shape aligned with QFRemote account sessions:
/// who, which login session, and its validity window (unix
/// seconds). Carries no credential material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSession {
    pub account_id: String,
    pub session_id: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Validated account grant returned by
/// [`AccountAuthority::validate_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountGrant {
    pub account_id: String,
    pub session_id: String,
    pub expires_at_unix: u64,
}

pub trait AccountAuthority {
    fn authorize_account(&self, account_id: &str) -> ProductResult<()>;

    /// Validate an account session at `now_unix`. The default
    /// refuses: unprovisioned authority never impersonates a real
    /// account check.
    fn validate_session(
        &self,
        session: &AccountSession,
        _now_unix: u64,
    ) -> ProductResult<AccountGrant> {
        Err(ProductError::new(
            "ACCOUNT_AUTHORITY_UNPROVISIONED",
            format!(
                "no production account authority is provisioned (P0-01 open); \
                 refusing session for account {:?}",
                session.account_id
            ),
        ))
    }
}

/// Laboratory account authority: explicitly provisioned in-memory
/// sessions only, deny-by-default, with expiry and revocation.
/// For tests/staging; never contacts a production account system
/// and is not production authentication (P0-01 stays open).
#[derive(Debug, Default)]
pub struct LabAccountAuthority {
    sessions: Mutex<HashMap<(String, String), AccountSession>>,
    revoked_accounts: Mutex<HashSet<String>>,
}

impl LabAccountAuthority {
    pub fn new() -> Self {
        Self::default()
    }

    /// Provision one lab session. Empty ids and empty/inverted
    /// validity windows are refused, never stored.
    pub fn provision_session(&self, session: AccountSession) -> ProductResult<()> {
        if session.account_id.is_empty()
            || session.session_id.is_empty()
            || session.expires_at_unix <= session.issued_at_unix
        {
            return Err(ProductError::new(
                "ACCOUNT_SESSION_INVALID",
                "lab session needs non-empty ids and expires_at > issued_at",
            ));
        }
        self.sessions.lock_recover().insert(
            (session.account_id.clone(), session.session_id.clone()),
            session,
        );
        Ok(())
    }

    pub fn revoke_account(&self, account_id: &str) {
        self.revoked_accounts
            .lock()
            .unwrap()
            .insert(account_id.to_owned());
    }

    pub fn revoke_session(&self, account_id: &str, session_id: &str) {
        self.sessions
            .lock()
            .unwrap()
            .remove(&(account_id.to_owned(), session_id.to_owned()));
    }
}

impl AccountAuthority for LabAccountAuthority {
    fn authorize_account(&self, account_id: &str) -> ProductResult<()> {
        if self.revoked_accounts.lock_recover().contains(account_id) {
            return Err(ProductError::new(
                "ACCOUNT_SESSION_INVALID",
                format!("lab account {account_id:?} is revoked"),
            ));
        }
        if self
            .sessions
            .lock()
            .unwrap()
            .keys()
            .any(|(account, _)| account == account_id)
        {
            Ok(())
        } else {
            Err(ProductError::new(
                "ACCOUNT_SESSION_INVALID",
                format!("no lab session provisioned for account {account_id:?}"),
            ))
        }
    }

    fn validate_session(
        &self,
        session: &AccountSession,
        now_unix: u64,
    ) -> ProductResult<AccountGrant> {
        let invalid = |why: &str| {
            ProductError::new(
                "ACCOUNT_SESSION_INVALID",
                format!("lab session refused: {why}"),
            )
        };
        if self
            .revoked_accounts
            .lock()
            .unwrap()
            .contains(&session.account_id)
        {
            return Err(invalid("account revoked"));
        }
        let stored = self
            .sessions
            .lock()
            .unwrap()
            .get(&(session.account_id.clone(), session.session_id.clone()))
            .cloned()
            .ok_or_else(|| invalid("session not provisioned"))?;
        if stored != *session {
            return Err(invalid("session does not match provisioned record"));
        }
        if now_unix < session.issued_at_unix {
            return Err(invalid("session not yet valid"));
        }
        if now_unix >= session.expires_at_unix {
            return Err(invalid("session expired"));
        }
        Ok(AccountGrant {
            account_id: session.account_id.clone(),
            session_id: session.session_id.clone(),
            expires_at_unix: session.expires_at_unix,
        })
    }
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
        generation: u64,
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
        let mut subscribers = self.subscribers.lock_recover();
        subscribers.retain(|weak| match weak.upgrade() {
            Some(queue) => {
                let mut queue = queue.lock_recover();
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
        self.queue.lock_recover().events.drain(..).collect()
    }

    /// Events dropped because this subscriber fell behind.
    pub fn dropped(&self) -> u64 {
        self.queue.lock_recover().dropped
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
        assert_eq!(bare.fps, 60);
        assert_eq!(
            ProductConfig::resolve(Some("fps = 30\n"), &[], &ConfigOverrides::default())
                .unwrap()
                .fps,
            30
        );
        assert!(!bare.test_keys && !bare.mock);
        // Transparent relay defaults off (terminating relay).
        assert!(!bare.transparent_relay);
        assert!(bare.server.is_none());
    }

    #[test]
    fn transparent_relay_opt_in_layers_and_round_trip() {
        // File layer.
        let from_file =
            ProductConfig::resolve(Some("transparent_relay = true\n"), &[], &Default::default())
                .unwrap();
        assert!(from_file.transparent_relay);
        // Env beats file, CLI beats env (explicit opt-in/out).
        let env_off = ProductConfig::resolve(
            Some("transparent_relay = true\n"),
            &env(&[("QFCORE_TRANSPARENT_RELAY", "0")]),
            &Default::default(),
        )
        .unwrap();
        assert!(!env_off.transparent_relay);
        let cli_on = ProductConfig::resolve(
            None,
            &env(&[("QFCORE_TRANSPARENT_RELAY", "false")]),
            &ConfigOverrides {
                transparent_relay: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(cli_on.transparent_relay);
        // Bad values refuse, never silently default.
        assert!(ProductConfig::parse_file("transparent_relay = yes\n").is_err());
        // Render round-trips the opt-in.
        let rendered = cli_on.render_file();
        assert!(rendered.contains("transparent_relay = true"));
        assert_eq!(ProductConfig::parse_file(&rendered).unwrap(), cli_on);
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
        // B-02: server matchmaking codes are registered, not
        // collapsed into POLICY_DENIED by receivers.
        for code in [
            "TIMEOUT",
            "TRANSPORT",
            "CONFIG",
            "SESSION_CLOSED",
            // B-17: encoder family + internal/family extensions
            // were missing from the catalog.
            "INTERNAL_ERROR",
            "ENCODER_UNAVAILABLE",
            "ENCODER_INIT_FAILED",
            "ENCODE_FAILED",
            "ENCODE_OUTPUT_INVALID",
            "BITRATE_UNSUPPORTED",
            "CAPTURE_UNAVAILABLE",
            "FILE_IO_ERROR",
            "FILE_INTEGRITY_ERROR",
            "FILE_TRANSFER_STATE",
            "TRANSFER_INCOMPLETE",
        ] {
            assert!(codes.contains(&code), "{code} must be catalogued");
        }
        // B-10: the proto sentinel is not a wire/catalog code.
        assert!(!codes.contains(&"ERROR_CODE_UNSPECIFIED"));
        // B-03: every catalogued code has exactly one retryability
        // verdict in the single registry table, and §8 codes agree
        // with the frozen §8 table.
        for code in &codes {
            assert!(
                crate::contract::wire_error_retryable(code).is_some(),
                "{code} missing from wire_error_retryable"
            );
        }
        for code in crate::contract::REQUIRED_ERROR_CODES {
            assert_eq!(
                crate::contract::wire_error_retryable(code),
                crate::contract::error_retryable(code),
                "{code} retryability must match §8"
            );
        }
        assert_eq!(
            crate::contract::wire_error_retryable("NOT_A_REAL_CODE"),
            None
        );
        assert_eq!(
            crate::contract::wire_error_retryable("INPUT_UNCONFIRMED"),
            Some(false),
            "unconfirmed input must never auto-retry"
        );
        assert_eq!(
            UnprovisionedAccountAuthority
                .authorize_account("acct-1")
                .unwrap_err()
                .code,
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

    #[test]
    fn lab_account_authority_validates_only_provisioned_sessions() {
        let auth = LabAccountAuthority::new();
        let session = AccountSession {
            account_id: "alice".into(),
            session_id: "s1".into(),
            issued_at_unix: 10,
            expires_at_unix: 20,
        };
        // Deny by default before provisioning.
        assert_eq!(
            auth.validate_session(&session, 15).unwrap_err().code,
            "ACCOUNT_SESSION_INVALID"
        );
        assert!(auth.authorize_account("alice").is_err());
        auth.provision_session(session.clone()).unwrap();
        let grant = auth.validate_session(&session, 15).unwrap();
        assert_eq!(grant.account_id, "alice");
        assert!(auth.authorize_account("alice").is_ok());
        // Window edges fail closed.
        assert!(auth.validate_session(&session, 9).is_err());
        assert!(auth.validate_session(&session, 20).is_err());
        // Tampered record does not match the provisioned one.
        let mut forged = session.clone();
        forged.expires_at_unix = 999;
        assert!(auth.validate_session(&forged, 15).is_err());
        // Revocation is immediate.
        auth.revoke_session("alice", "s1");
        assert!(auth.validate_session(&session, 15).is_err());
        auth.provision_session(session.clone()).unwrap();
        auth.revoke_account("alice");
        assert!(auth.validate_session(&session, 15).is_err());
        assert!(auth.authorize_account("alice").is_err());
        // Invalid provisioning refused.
        let bad = AccountSession {
            account_id: String::new(),
            ..session
        };
        assert!(auth.provision_session(bad).is_err());
    }

    #[test]
    fn unprovisioned_authority_refuses_sessions_too() {
        let session = AccountSession {
            account_id: "alice".into(),
            session_id: "s1".into(),
            issued_at_unix: 10,
            expires_at_unix: 20,
        };
        assert_eq!(
            UnprovisionedAccountAuthority
                .validate_session(&session, 15)
                .unwrap_err()
                .code,
            "ACCOUNT_AUTHORITY_UNPROVISIONED"
        );
    }
}

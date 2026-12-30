//! Coordination server: registry, matchmaking, relay supervision.
//!
//! Every connection (agent or controller) is one `qfcore-session`
//! channel-layer session speaking QFCT v1
//! (`qfcore_session::wire`). The first control message fixes the
//! role: `REGISTER_REQ` = agent, `AUTH_REQ` = controller. Control
//! messages the server consumes itself: registration, heartbeat,
//! auth, list, open, offer response, session close. Handshake
//! Envelopes (reserved tag) are forwarded end-to-end between the
//! paired controller and agent; desktop/input/file messages are
//! relayed per channel while a session is active.

use qfcore_protocol::sync::MutexExt as _;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use qfcore_protocol::budget::{BudgetCounters, OverBudget};
use qfcore_protocol::credential::{
    verify_issued_authorization, IssuedAuthorization, SingleUseCredential, SingleUseRegistry,
    CONNECT_CREDENTIAL_MAX_MS,
};
use qfcore_protocol::diag::{
    diagnostic_bundle, HealthSnapshot, LogEvent, Metrics, MetricsSnapshot,
};
use qfcore_protocol::display_compat::DisplayInfo;
use qfcore_protocol::handshake::{now_unix_ms, random_challenge};
use qfcore_protocol::ratelimit::{RateLimitDecision, RateLimitStore};
use qfcore_protocol::revocation::{Coordinator, RevocationReason};
use qfcore_protocol::signature::{
    device_kid_from_uncompressed_point, verify_device_proof, AuthorizationPayloadV1,
    DeviceProofPayloadV1, DeviceProofPurpose,
};
use qfcore_protocol::{AuthorizationSnapshot, Capability};
use qfcore_session::wire::{self, msg, Reader, Writer, TAG_HANDSHAKE_FRAME, TAG_RELAY_KEY_FRAME};
use qfcore_session::{ChannelKind, ChannelReceiver, ChannelSender, Session, SessionConfig};
use qfcore_transport::{QuicEndpoint, TestTls, TransportError};
use tokio::sync::{oneshot, watch, Semaphore};

use crate::account::SignedTokenAccountAuthority;
use crate::registry::{DeviceInfo, SessionAuthorizer};
use crate::relay::{relay_direction, RelayOutcome, TokenBucket};
use crate::store::{self, StoredDevice, StoredState};
use crate::transparent::RelayMode;

/// Server-side failure with a stable wire error code.
#[derive(Debug)]
pub enum ServerError {
    /// Device unknown, offline, or heartbeat stale. Unknown and
    /// offline share one code so connect attempts cannot probe which
    /// device ids exist.
    DeviceOffline,
    /// Account may not control this device (or not with any of the
    /// requested capabilities).
    Unauthorized,
    /// Device already has a relay session.
    DeviceBusy,
    /// Agent refused the session offer.
    AgentRejected,
    /// A bounded wait (offer, channel setup) expired.
    Timeout,
    /// Device, account or session was revoked.
    Revoked,
    /// Registration proof or identity check failed.
    RegistrationDenied(String),
    /// Illegal peer protocol data; `code` is the PROTOCOL-v1 §8
    /// code (MALFORMED_FRAME / INCOMPATIBLE_VERSION / ...).
    Protocol { code: &'static str, detail: String },
    /// Error reported by the peer over the wire.
    Remote { code: String, detail: String },
    /// Transport failure.
    Transport(String),
    /// Invalid server configuration.
    Config(String),
    /// Recovery permanently denied (spider audit B-08/B-09):
    /// terminal for this session — the caller must open a new
    /// session, and retrying the same recovery can never succeed,
    /// so this is never reported with a retryable code
    /// (DEVICE_BUSY/TIMEOUT/DEVICE_OFFLINE) after teardown.
    RecoveryDenied(String),
}

impl ServerError {
    /// QFCT wire code sent to the peer. Matchmaking codes are QFCT
    /// extensions, registered in `docs/ERROR-CODE-MAPPING.md`.
    pub fn code(&self) -> &str {
        match self {
            Self::DeviceOffline => "DEVICE_OFFLINE",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::DeviceBusy => "DEVICE_BUSY",
            Self::AgentRejected => "AGENT_REJECTED",
            Self::Timeout => "TIMEOUT",
            Self::Revoked => "REVOKED",
            Self::RegistrationDenied(_) => "REGISTRATION_DENIED",
            Self::Protocol { code, .. } => qfcore_protocol::contract::contain_wire_error_code(code),
            Self::Remote { code, .. } => qfcore_protocol::contract::contain_wire_error_code(code),
            Self::Transport(_) => "TRANSPORT",
            Self::Config(_) => "CONFIG",
            Self::RecoveryDenied(_) => "RECOVERY_DENIED",
        }
    }

    /// Illegal peer protocol data (default §8 code MALFORMED_FRAME).
    pub fn protocol(detail: impl Into<String>) -> Self {
        Self::Protocol {
            code: "MALFORMED_FRAME",
            detail: detail.into(),
        }
    }

    /// PROTOCOL-v1 §8 semantics for every variant (裁决 6.4 registry
    /// in `docs/ERROR-CODE-MAPPING.md`). QFCT matchmaking extensions
    /// keep their distinct wire codes via `code()` and register
    /// against the nearest §8 meaning here; identity refusal, Closed
    /// terminal, lease/timeout, network failure and illegal protocol
    /// are never merged.
    pub fn protocol_code(&self) -> &str {
        match self {
            // Device unreachable: no live transport to it.
            Self::DeviceOffline => "TRANSPORT_LOST",
            // Authenticated but not allowed / busy / agent refused:
            // policy, not identity absence.
            Self::Unauthorized => "POLICY_DENIED",
            // B-12: busy / agent-refused are not policy denials;
            // their registered extension codes are the semantics.
            Self::DeviceBusy => "DEVICE_BUSY",
            Self::AgentRejected => "AGENT_REJECTED",
            Self::Timeout => "FRAME_TIMEOUT",
            Self::Revoked => "DEVICE_REVOKED",
            // Registration identity proof failed: authentication
            // required/failed, distinct from policy denial.
            Self::RegistrationDenied(_) => "AUTH_REQUIRED",
            Self::Protocol { code, .. } => qfcore_protocol::contract::contain_wire_error_code(code),
            // B-13: same containment rule as the controller —
            // registered extensions pass, unknown codes are
            // POLICY_DENIED, the sentinel is INTERNAL_ERROR.
            Self::Remote { code, .. } => qfcore_protocol::contract::contain_wire_error_code(code),
            Self::Transport(_) => "TRANSPORT_LOST",
            Self::Config(_) => "CONFIG",
            Self::RecoveryDenied(_) => "RECOVERY_DENIED",
        }
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceOffline => write!(f, "device is offline"),
            Self::Unauthorized => write!(f, "account is not authorized for this device"),
            Self::DeviceBusy => write!(f, "device already has an active session"),
            Self::AgentRejected => write!(f, "agent rejected the session"),
            Self::Timeout => write!(f, "operation timed out"),
            Self::Revoked => write!(f, "revoked"),
            Self::RegistrationDenied(m) => write!(f, "registration denied: {m}"),
            Self::Protocol { code, detail } => write!(f, "protocol error {code}: {detail}"),
            Self::Remote { code, detail } => write!(f, "{code}: {detail}"),
            Self::Transport(e) => write!(f, "transport error: {e}"),
            Self::Config(m) => write!(f, "config error: {m}"),
            Self::RecoveryDenied(m) => write!(f, "recovery denied: {m}"),
        }
    }
}

impl std::error::Error for ServerError {}

impl From<TransportError> for ServerError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error.to_string())
    }
}

impl From<wire::WireError> for ServerError {
    fn from(error: wire::WireError) -> Self {
        Self::Protocol {
            code: error.protocol_code(),
            detail: error.to_string(),
        }
    }
}

pub type Result<T> = std::result::Result<T, ServerError>;

/// Server configuration. Durations and the bandwidth cap are design
/// values to calibrate under load, not measured production parameters.
pub struct ServerConfig {
    pub bind: SocketAddr,
    /// TLS identity (see crate docs: transport currently exposes the
    /// pinned self-signed shape only).
    pub tls: TestTls,
    /// Ed25519 key that signs short-term authorization credentials.
    /// Held by the coordinator only; never sent to agents/controllers.
    pub issuer_signing_key: SigningKey,
    pub issuer_id: String,
    pub issuer_kid: String,
    pub authorizer: Arc<dyn SessionAuthorizer>,
    /// No heartbeat for this long => device is offline.
    pub heartbeat_timeout: Duration,
    /// How long the agent may take to accept a session offer.
    pub offer_timeout: Duration,
    /// How long first-message / channel setup may take.
    pub channel_timeout: Duration,
    /// Hard session lifetime bound (interim lease bound, see docs).
    pub session_max_duration: Duration,
    /// Aggregate per-session relay cap, bytes/sec; 0 = unlimited.
    pub session_bandwidth_bytes_per_sec: u64,
    /// Aggregate relay cap across ALL sessions, bytes/sec
    /// (C-13); 0 = unlimited (operator opt-out only). Default
    /// `budget::DEFAULT_GLOBAL_BANDWIDTH_BYTES_PER_SEC`.
    pub global_bandwidth_bytes_per_sec: u64,
    pub quic_idle_timeout: Duration,
    /// Require the agent to engage its privacy lock for sessions.
    pub require_privacy_lock: bool,
    /// Durable registry + revocation state file (P0-02/P0-10).
    /// `None` = in-memory only (tests / ephemeral runs); production
    /// must set it so revocations survive restart.
    pub state_path: Option<PathBuf>,
    /// Session lease granted per renewal (P0-09; design max 30 s).
    pub lease_duration: Duration,
    /// Fault-injection seam for tests: when false the server never
    /// acknowledges lease renewals, simulating a renewal-path
    /// partition so agent-side independent expiry can be verified.
    /// Production must leave this true.
    pub lease_renewal_enabled: bool,
    /// Emit one JSON object per lifecycle event to stderr.
    pub verbose_logs: bool,
    /// Relay mode: terminating (development candidate, default) or
    /// transparent end-to-end encrypted envelope forwarding. See
    /// `docs/TRANSPARENT-RELAY.md`; transparent requires endpoints
    /// that seal payloads, plaintext is dropped in that mode.
    pub relay_mode: RelayMode,
    /// Pinned account-authority verifying keys. A token on
    /// `AUTH_REQ` is checked against this set. Empty refuses every
    /// presented token (no fallback to the self-reported account).
    /// Device admission stays on `authorizer`; pinning a key does
    /// not grant any device.
    pub account_token_authority: Arc<SignedTokenAccountAuthority>,
    /// Explicit development opt-in for tokenless self-reported
    /// account ids on `AUTH_REQ` (A1-1). Default `false`: no
    /// token is refused. Even when `true`, self-assert is only
    /// honoured in a debug build with no pinned account-token
    /// key (see `dev_self_assert_allowed`); the binary sets this
    /// only from `--test-keys`, which itself requires the
    /// dev-mode triple gate (flag + debug build +
    /// `QFCORE_DEV_MODE=1`, `qfcore_protocol::dev_mode`).
    pub allow_dev_self_assert: bool,
}

impl ServerConfig {
    pub fn new(
        bind: SocketAddr,
        tls: TestTls,
        issuer_signing_key: SigningKey,
        authorizer: Arc<dyn SessionAuthorizer>,
    ) -> Self {
        Self {
            bind,
            tls,
            issuer_signing_key,
            issuer_id: "qfcore-coordinator".into(),
            issuer_kid: "coordinator-key-1".into(),
            authorizer,
            heartbeat_timeout: Duration::from_secs(30),
            offer_timeout: Duration::from_secs(15),
            channel_timeout: Duration::from_secs(15),
            session_max_duration: Duration::from_secs(8 * 60 * 60),
            session_bandwidth_bytes_per_sec: 25_000_000,
            global_bandwidth_bytes_per_sec:
                qfcore_protocol::budget::DEFAULT_GLOBAL_BANDWIDTH_BYTES_PER_SEC,
            quic_idle_timeout: qfcore_transport::DEFAULT_MAX_IDLE_TIMEOUT,
            require_privacy_lock: false,
            state_path: None,
            lease_duration: Duration::from_secs(30),
            lease_renewal_enabled: true,
            verbose_logs: false,
            relay_mode: RelayMode::TerminatingDevCandidate,
            account_token_authority: Arc::new(SignedTokenAccountAuthority::new()),
            allow_dev_self_assert: false,
        }
    }
}

/// One connected peer (agent or controller): its channel endpoints.
/// Receivers live in a pool: relay tasks take them for a session and
/// return them (drained) at teardown, so sequential sessions on one
/// connection reuse the same channels.
struct ConnState {
    control_send: ChannelSender,
    senders: [ChannelSender; 3], // desktop, input, file
    receivers: tokio::sync::Mutex<[Option<ChannelReceiver>; 3]>,
    active_session: Mutex<Option<[u8; 16]>>,
    /// A-15 receiver-pool defect latch: once a data receiver has
    /// ended (EOF/violation) it can never be pooled again and
    /// this connection can never host another session. Latching
    /// it makes open/recover fail fast instead of offering a
    /// session and burning the whole channel-setup timeout on
    /// every attempt.
    pool_broken: std::sync::atomic::AtomicBool,
}

impl ConnState {
    fn sender(&self, index: usize) -> ChannelSender {
        self.senders[index].clone()
    }

    fn pool_broken(&self) -> bool {
        self.pool_broken.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn take_receivers(&self, timeout: Duration) -> Option<[ChannelReceiver; 3]> {
        if self.pool_broken() {
            return None;
        }
        let deadline = Instant::now() + timeout;
        loop {
            {
                let mut pool = self.receivers.lock().await;
                if pool.iter().all(|r| r.is_some()) {
                    return Some([
                        pool[0].take().expect("checked"),
                        pool[1].take().expect("checked"),
                        pool[2].take().expect("checked"),
                    ]);
                }
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Return receivers to the pool (A-15): fill only empty
    /// slots — overwriting an occupied slot would drop a live
    /// receiver and permanently short the pool — and never pool
    /// an ended receiver; an ended one latches `pool_broken`
    /// while its live siblings still return.
    async fn return_receivers(&self, receivers: [ChannelReceiver; 3]) {
        let mut pool = self.receivers.lock().await;
        for (slot, recv) in pool.iter_mut().zip(receivers) {
            if recv.is_ended() {
                self.pool_broken
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            } else if slot.is_none() {
                *slot = Some(recv);
            }
            // Occupied slot: the returned receiver is a stale
            // duplicate; dropping it keeps the pooled live one.
        }
    }
}

struct DeviceRecord {
    name: String,
    platform: String,
    capabilities: Vec<Capability>,
    displays: Vec<DisplayInfo>,
    kid: [u8; 32],
    public_key: Vec<u8>,
    last_seen: Instant,
    conn_id: u64,
    conn: Option<Arc<ConnState>>,
    busy_session: Option<[u8; 16]>,
    /// The device/key binding is durable (persisted, or no state
    /// path configured). A registration inserts its record with
    /// `durable: false` and `conn: None` while the snapshot is
    /// written outside the inner lock (C-12), and only activates
    /// it once the write lands: a device must never be visible
    /// (listed / online / openable) before its binding survives
    /// a restart, or an observer that sees it online and restarts
    /// the server loses the binding and a different key can take
    /// over the device id (P0-02 regression).
    durable: bool,
}

/// Session resource lifecycle (P0-12). Logical close and physical
/// release are separate: `Closing` takes effect immediately (relay
/// cancelled, no new traffic), but the device/connection stay busy
/// through `Draining` until the relay supervisor has collected and
/// drained every channel receiver, cleared pending sends and
/// notified both ends. Only `Released` frees the device for a new
/// session, so availability is never reported early.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum SessionPhase {
    Active,
    /// Controller transport lost; session retained for recovery
    /// until its lease deadline (P0-11). Device stays busy, relay
    /// is down, agent has dropped unconfirmed input and released
    /// keys. Recovery advances generation by exactly one.
    TransportLost,
    Closing,
    Draining,
    Released,
}

struct SessionRecord {
    device_id: String,
    account_id: String,
    #[allow(dead_code)] // verified snapshot retained for audit / future lease renewal
    snapshot: AuthorizationSnapshot,
    cancel: watch::Sender<Option<String>>,
    started: Instant,
    generation: u64,
    /// Lease deadline; extended only by an acknowledged renewal
    /// from the session's agent (P0-09).
    lease_deadline: Instant,
    agent_conn: Arc<ConnState>,
    controller_conn: Arc<ConnState>,
    phase: SessionPhase,
    /// Capabilities granted at open; recovery re-issues exactly
    /// these, never more (recovery is not a new authorization).
    granted: Vec<Capability>,
    /// Single-use recovery token held by the controller (P0-11).
    /// Rotated on every successful recovery.
    recovery_token: [u8; 16],
    /// The token consumed by the last successful recovery, kept so
    /// a duplicate presentation is recognized and never advances
    /// the generation a second time. A resend on the connection
    /// that consumed it replays [`SessionRecord::recovery_receipt`].
    consumed_token: Option<[u8; 16]>,
    /// RECOVER_OK body for `consumed_token`, stored once that
    /// recovery has been assembled. A lost ack is answered from
    /// here; it is not a second recovery.
    recovery_receipt: Option<RecoveryReceipt>,
    /// Set when the relay is being torn down because the
    /// controller transport was lost (recoverable), as opposed to
    /// a close decision (terminal). The supervisor parks the
    /// session instead of releasing it when this is set.
    recoverable: bool,
    /// Relay supervisor spawned: it owns draining and calls
    /// `release_session`. Before that, teardown releases directly.
    relay_started: bool,
}

/// Cached successful recovery, so the connection that just
/// consumed a token can be given the same RECOVER_OK again.
/// Generation and the rotated token live on the session record
/// and are read together with this under the state lock.
#[derive(Clone)]
struct RecoveryReceipt {
    credential: IssuedAuthorization,
    device_public_key: Vec<u8>,
    displays: Vec<DisplayInfo>,
}

/// One new recovery, after the state lock has been released.
struct FreshRecovery {
    agent_conn: Arc<ConnState>,
    device_id: String,
    granted: Vec<Capability>,
    generation: u64,
    credential: IssuedAuthorization,
    device_public_key: Vec<u8>,
    cancel_rx: watch::Receiver<Option<String>>,
    new_token: [u8; 16],
}

/// What `recover_session` decided while holding the state lock.
/// The replay arm is only bytes: sending it must not keep the
/// mutex guard alive across an await.
enum RecoveryPrep {
    Replay {
        frame: Vec<u8>,
        device_id: String,
        generation: u64,
    },
    Fresh(Box<FreshRecovery>),
}

struct OfferReply {
    accepted: bool,
    displays: Vec<DisplayInfo>,
    #[allow(dead_code)]
    detail: String,
}

#[derive(Default)]
struct Inner {
    devices: HashMap<String, DeviceRecord>,
    sessions: HashMap<[u8; 16], SessionRecord>,
    pending_offers: HashMap<[u8; 16], oneshot::Sender<OfferReply>>,
    credential_registry: SingleUseRegistry,
    /// Closed session ids (tombstones): a Closed session can never
    /// be recovered or reactivated; recovery must open a new
    /// session (P0-11). FIFO-bounded.
    closed_sessions: VecDeque<[u8; 16]>,
    revoked_devices: HashSet<String>,
    revoked_accounts: HashSet<String>,
    /// Protocol revocation registry (spider audit A-26): the
    /// runtime authority for device revocation, seeded from the
    /// persisted set at startup and updated by `revoke_device`.
    /// `revoked_devices` remains the persisted mirror.
    revocation: Coordinator,
    next_conn_id: u64,
    /// Monotonic snapshot sequence for persist coalescing
    /// (C-12): assigned under the inner lock, so sequence order
    /// is state order and a later snapshot includes every
    /// earlier change.
    persist_seq: u64,
    /// Rotation nonces and retired key ids. Source of truth for
    /// replay protection across restart; the in-memory ring is
    /// rebuilt from these plus the current device key.
    rotation_nonces: HashMap<String, BTreeSet<[u8; 16]>>,
    retired_kids: HashMap<String, BTreeSet<[u8; 32]>>,
}

impl Inner {
    fn device_revoked(&self, device_id: &str) -> bool {
        self.revocation.is_revoked(device_id).is_some() || self.revoked_devices.contains(device_id)
    }
}

struct Shared {
    inner: Mutex<Inner>,
    authorizer: Arc<dyn SessionAuthorizer>,
    issuer_signing_key: SigningKey,
    issuer_id: String,
    issuer_kid: String,
    heartbeat_timeout: Duration,
    offer_timeout: Duration,
    channel_timeout: Duration,
    session_max_duration: Duration,
    bandwidth: u64,
    relay_mode: RelayMode,
    require_privacy_lock: bool,
    state_path: Option<PathBuf>,
    lease_duration: Duration,
    lease_renewal_enabled: bool,
    verbose_logs: bool,
    account_token_authority: Arc<SignedTokenAccountAuthority>,
    allow_dev_self_assert: bool,
    /// Bounds concurrent connection-handler tasks (P1-11): each
    /// accepted connection spawns a task, so an unbounded accept
    /// loop is a task/memory exhaustion vector.
    conn_permits: Arc<Semaphore>,
    /// Live connections per source IP (C-06 per-IP share).
    /// Entries are removed at zero (RAII guard), so the map
    /// cannot grow with historical IPs (C-14).
    ip_connections: Arc<Mutex<HashMap<IpAddr, usize>>>,
    /// Registration failure rate limits (C-06: the Q-1 store was
    /// previously model-only with zero production references).
    rate_limits: Mutex<RateLimitStore>,
    /// Budget-pressure counters (C-09: previously unwired).
    budget_counters: BudgetCounters,
    /// Global aggregate relay bucket (C-13).
    global_bucket: Arc<TokenBucket>,
    /// Serializes state-file writes and records the newest
    /// persisted snapshot sequence (C-12). Held only across
    /// file IO, never together with the inner lock.
    persist_gate: Mutex<u64>,
    metrics: Metrics,
    started: Instant,
}

/// Max concurrent connection handlers (P1-11).
pub const MAX_CONCURRENT_CONNECTIONS: usize = qfcore_protocol::budget::MAX_CONCURRENT_CONNECTIONS;

/// Max registered devices held (P1-11); re-registration of a
/// known device id is always allowed.
pub const MAX_REGISTERED_DEVICES: usize = qfcore_protocol::budget::MAX_REGISTERED_DEVICES;

/// A1-1 triple gate for tokenless self-reported accounts: the
/// operator/test explicitly opted in, this is a debug build,
/// and no account-token key is pinned. Pinning a key (or a
/// release build, or no opt-in) makes a presented, verified
/// account token mandatory — omitting it can never downgrade
/// to trusting the claimed account id.
fn dev_self_assert_allowed(opt_in: bool, debug_build: bool, has_pinned_keys: bool) -> bool {
    opt_in && debug_build && !has_pinned_keys
}

/// Verdict of one agent lease-renewal request (A1-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseRenewal {
    Renewed(Duration),
    /// Refuse with an error only; the session is untouched.
    /// Stale generation, another device's session, a parked
    /// (TransportLost) session, or an unknown id must never
    /// tear down a live/recoverable session.
    Refused,
    /// Refuse and tear down: this device's own current
    /// generation, still Active, but revoked or lease-expired.
    RefusedTeardown,
}

impl Shared {
    fn log(&self, event: &str, detail: &str) {
        if self.verbose_logs {
            eprintln!(
                "{}",
                LogEvent::new(now_unix_ms(), event).detail(detail).render()
            );
        }
    }

    fn device_info(&self, device_id: &str, record: &DeviceRecord) -> DeviceInfo {
        DeviceInfo {
            device_id: device_id.to_owned(),
            name: record.name.clone(),
            platform: record.platform.clone(),
            capabilities: record.capabilities.clone(),
            online: record.conn.is_some() && record.last_seen.elapsed() < self.heartbeat_timeout,
            busy: record.busy_session.is_some(),
        }
    }

    fn list_devices(&self, account: Option<&str>) -> Vec<DeviceInfo> {
        let inner = self.inner.lock_recover();
        let mut out: Vec<DeviceInfo> = inner
            .devices
            .iter()
            .filter(|(_, record)| record.durable)
            .filter(|(id, _)| account.is_none_or(|a| self.authorizer.can_list(a, id)))
            .map(|(id, record)| self.device_info(id, record))
            .collect();
        out.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        out
    }

    /// Snapshot durable state from `inner` (caller holds the
    /// inner lock; this only clones). Returns the snapshot and
    /// its sequence, or `None` when no state path is configured.
    fn snapshot_state(&self, inner: &mut Inner) -> Option<(u64, StoredState)> {
        self.state_path.as_ref()?;
        inner.persist_seq += 1;
        let seq = inner.persist_seq;
        let state = StoredState {
            devices: inner
                .devices
                .iter()
                .map(|(id, d)| {
                    (
                        id.clone(),
                        StoredDevice {
                            device_id: id.clone(),
                            name: d.name.clone(),
                            platform: d.platform.clone(),
                            capabilities: d.capabilities.clone(),
                            kid: d.kid,
                            public_key: d.public_key.clone(),
                        },
                    )
                })
                .collect(),
            revoked_devices: inner.revoked_devices.clone(),
            revoked_accounts: inner.revoked_accounts.clone(),
            rotation_nonces: inner
                .rotation_nonces
                .iter()
                .map(|(id, nonces)| (id.clone(), nonces.clone()))
                .collect(),
            retired_kids: inner
                .retired_kids
                .iter()
                .map(|(id, kids)| (id.clone(), kids.clone()))
                .collect(),
        };
        Some((seq, state))
    }

    /// Persist a snapshot WITHOUT holding the inner lock (C-12:
    /// previously the full-state clone + write + fsync ran under
    /// the global state mutex, stalling every session operation
    /// for the duration of disk IO, and concurrent saves shared
    /// one pid-named temp file). Writes are serialized by
    /// `persist_gate`; a snapshot older than the newest already
    /// persisted is skipped, because sequence order is state
    /// order (assigned under the inner lock), so the newer
    /// snapshot already includes this change — bursts coalesce
    /// into the latest write instead of queueing full rewrites.
    fn persist_snapshot(&self, snapshot: Option<(u64, StoredState)>) -> Result<()> {
        let (Some(path), Some((seq, state))) = (&self.state_path, snapshot) else {
            return Ok(());
        };
        let mut last = self.persist_gate.lock_recover();
        if seq <= *last {
            return Ok(());
        }
        store::save(path, &state)?;
        *last = seq;
        Ok(())
    }

    /// Logically close a session (if present). Idempotent: the first
    /// call decides, later calls are no-ops. Logical close is
    /// immediate (cancel signalled, relay stops forwarding), but
    /// busy/active markers are NOT cleared here when a relay
    /// supervisor owns the session: they stay set through
    /// Closing/Draining until `release_session`, so a new session
    /// is never admitted (or reported available) while the old
    /// relay/queues/channels are still draining. Sessions whose
    /// relay never started hold no channel resources and release
    /// immediately.
    /// Record a session id as Closed forever (bounded FIFO).
    fn tombstone(inner: &mut Inner, session_id: [u8; 16]) {
        const MAX_TOMBSTONES: usize = qfcore_protocol::budget::MAX_CLOSED_SESSION_TOMBSTONES;
        if !inner.closed_sessions.contains(&session_id) {
            inner.closed_sessions.push_back(session_id);
            while inner.closed_sessions.len() > MAX_TOMBSTONES {
                inner.closed_sessions.pop_front();
            }
        }
    }

    /// Remaining lease for a session in ms (A-06): the offer
    /// carries this so the agent seeds its single deadline from
    /// the server's clock instead of minting a fresh full lease
    /// at acceptance/handshake/recovery. `None` when the session
    /// is gone or its lease already expired — the caller must
    /// not offer/renew it back to life.
    fn lease_remaining_ms(&self, session_id: [u8; 16]) -> Option<u64> {
        let inner = self.inner.lock_recover();
        let session = inner.sessions.get(&session_id)?;
        let remaining = session
            .lease_deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        (remaining > 0).then_some(remaining)
    }

    /// Terminal close decision: overrides a recoverable parking
    /// decision already taken (clean close racing transport-loss
    /// detection must release, never park until lease expiry).
    /// Atomically claim relay start (A-01): only if the session
    /// is still Active and neither device nor account was
    /// revoked while the offer/channel setup was awaiting.
    /// A2-5: the lease must also still be live and the
    /// authorizer must still cover every granted capability —
    /// offer/channel setup can await long enough for the lease
    /// to expire or authorization to be narrowed/withdrawn
    /// (including a signed-token authorizer expiring), and the
    /// relay must not start on that stale verdict.
    fn claim_relay(&self, session_id: [u8; 16]) -> bool {
        let mut inner = self.inner.lock_recover();
        let Some(session) = inner.sessions.get(&session_id) else {
            return false;
        };
        if session.phase != SessionPhase::Active
            || Instant::now() >= session.lease_deadline
            || inner.device_revoked(&session.device_id)
            || inner.revoked_accounts.contains(&session.account_id)
        {
            return false;
        }
        let covered = self
            .authorizer
            .authorize(&session.account_id, &session.device_id)
            .is_some_and(|ceiling| session.granted.iter().all(|c| ceiling.contains(c)));
        if !covered {
            return false;
        }
        let session = inner.sessions.get_mut(&session_id).expect("checked above");
        session.relay_started = true;
        true
    }

    /// Decide one `LEASE_RENEW_REQ` (A1-4). Renewal extends the
    /// lease only for this device's current generation, Active
    /// and unexpired. Teardown is reserved for that same
    /// session when it is revoked or its lease already expired;
    /// every other mismatch (stale generation, another device,
    /// parked/closing phase, unknown id) is an error reply
    /// only — a stray renewal must not kill a recoverable
    /// session it does not own.
    fn renew_lease(&self, device_id: &str, session_id: [u8; 16], generation: u64) -> LeaseRenewal {
        let mut inner = self.inner.lock_recover();
        let Some(session) = inner.sessions.get(&session_id) else {
            return LeaseRenewal::Refused;
        };
        if session.device_id != device_id
            || session.generation != generation
            || session.phase != SessionPhase::Active
        {
            return LeaseRenewal::Refused;
        }
        if inner.device_revoked(device_id)
            || inner.revoked_accounts.contains(&session.account_id)
            || Instant::now() >= session.lease_deadline
        {
            return LeaseRenewal::RefusedTeardown;
        }
        // A renewal is not a fresh capability decision, but it must
        // still be covered by the current authorization ceiling. A
        // dynamic / expiring SessionAuthorizer (for example a signed
        // account token past `expires_at`) must stop renewing an
        // already-open session, not only reject the next OPEN_REQ.
        let account_id = session.account_id.clone();
        let granted = session.granted.clone();
        let still_authorized = self
            .authorizer
            .authorize(&account_id, device_id)
            .is_some_and(|ceiling| granted.iter().all(|cap| ceiling.contains(cap)));
        if !still_authorized {
            return LeaseRenewal::RefusedTeardown;
        }
        let session = inner.sessions.get_mut(&session_id).expect("checked above");
        session.lease_deadline = Instant::now() + self.lease_duration;
        LeaseRenewal::Renewed(self.lease_duration)
    }

    fn close_from_peer(&self, conn: &Arc<ConnState>, agent: bool, mut reader: Reader<'_>) {
        let Ok(request) = wire::read_session_close(&mut reader) else {
            return;
        };
        let Some(id) = request
            .session_id
            .or_else(|| self.session_for_conn(conn, agent))
        else {
            return;
        };
        let reason = if agent {
            "agent_closed"
        } else {
            "controller_closed"
        };
        self.teardown_session_inner(id, reason, true, Some((conn, agent, request.generation)));
    }

    fn teardown_session(&self, session_id: [u8; 16], reason: &str) {
        self.teardown_session_inner(session_id, reason, true, None);
    }

    fn teardown_session_inner(
        &self,
        session_id: [u8; 16],
        reason: &str,
        override_recoverable: bool,
        sender: Option<(&Arc<ConnState>, bool, Option<u64>)>,
    ) {
        let (cancel, device_id, notify_agent) = {
            let mut inner = self.inner.lock_recover();
            // Check ownership and generation under the same lock as the
            // mutation. A peer may recover while its old close is queued.
            if let Some((conn, agent, generation)) = sender {
                let Some(session) = inner.sessions.get(&session_id) else {
                    return;
                };
                let attached = if agent {
                    &session.agent_conn
                } else {
                    &session.controller_conn
                };
                if !Arc::ptr_eq(attached, conn)
                    || generation.is_some_and(|g| g != session.generation)
                {
                    return;
                }
            }
            inner.pending_offers.remove(&session_id);
            match inner.sessions.get_mut(&session_id) {
                Some(session) if session.phase == SessionPhase::Active => {
                    session.phase = SessionPhase::Closing;
                    session.recoverable = false;
                    if !session.relay_started {
                        let session = inner.sessions.remove(&session_id).expect("present above");
                        Self::clear_busy_markers(&mut inner, session_id, &session);
                        Self::tombstone(&mut inner, session_id);
                        (Some(session.cancel), Some(session.device_id), None)
                    } else {
                        (
                            Some(session.cancel.clone()),
                            Some(session.device_id.clone()),
                            None,
                        )
                    }
                }
                // Parked recoverable session: no relay is running,
                // so close is immediate. The agent is notified
                // SESSION_CLOSED (it abandons the retained state);
                // the id is tombstoned and can never recover.
                Some(session) if session.phase == SessionPhase::TransportLost => {
                    let session = inner.sessions.remove(&session_id).expect("present above");
                    Self::clear_busy_markers(&mut inner, session_id, &session);
                    Self::tombstone(&mut inner, session_id);
                    (
                        Some(session.cancel),
                        Some(session.device_id),
                        Some((session.agent_conn, session.generation)),
                    )
                }
                // Relay already draining after a transport-loss
                // decision, but a terminal close decision arrived
                // meanwhile (SESSION_CLOSE queued on the control
                // channel behind the channel closures): cancel
                // the parking so the supervisor releases instead.
                Some(session)
                    if override_recoverable
                        && matches!(
                            session.phase,
                            SessionPhase::Closing | SessionPhase::Draining
                        ) =>
                {
                    session.recoverable = false;
                    (None, None, None)
                }
                _ => (None, None, None),
            }
        };
        if let Some(cancel) = cancel {
            let _ = cancel.send(Some(reason.to_owned()));
            self.log(
                "session_teardown",
                &format!("device={} reason={reason}", device_id.unwrap_or_default()),
            );
        }
        if let Some((agent_conn, generation)) = notify_agent {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let reason = reason.to_owned();
                let timeout = self.channel_timeout;
                handle.spawn(async move {
                    // A-10: bind the notice to this session so a
                    // stale copy cannot kill a later session.
                    let bytes =
                        wire::session_closed_message(&reason, Some(session_id), Some(generation));
                    let _ =
                        tokio::time::timeout(timeout, send_qfct(&agent_conn.control_send, bytes))
                            .await;
                });
            }
        }
    }

    /// Controller transport lost (P0-11): retain the session for
    /// recovery until its lease deadline instead of closing it.
    /// The relay is cancelled and drained by the supervisor, which
    /// then parks the session (`park_recoverable`) and notifies
    /// the agent SESSION_TRANSPORT_LOST. Falls back to a terminal
    /// teardown when recovery is not possible (no relay yet,
    /// lease already expired, revoked).
    fn transport_lost_session(&self, session_id: [u8; 16]) {
        // A decision is already taken (closing/draining/parked):
        // a second transport-loss signal for the same loss (relay
        // end + control-loop exit, in either order) must not
        // release a session parked for recovery.
        let already_decided = self
            .inner
            .lock()
            .expect("state mutex")
            .sessions
            .get(&session_id)
            .is_some_and(|s| s.phase != SessionPhase::Active);
        if already_decided {
            return;
        }
        let cancel = {
            let mut inner = self.inner.lock_recover();
            let revoked = inner.sessions.get(&session_id).is_some_and(|s| {
                inner.device_revoked(&s.device_id) || inner.revoked_accounts.contains(&s.account_id)
            });
            match inner.sessions.get_mut(&session_id) {
                Some(session)
                    if session.phase == SessionPhase::Active
                        && session.relay_started
                        && !revoked
                        && Instant::now() < session.lease_deadline =>
                {
                    session.phase = SessionPhase::Closing;
                    session.recoverable = true;
                    Some(session.cancel.clone())
                }
                _ => None,
            }
        };
        match cancel {
            Some(cancel) => {
                let _ = cancel.send(Some("controller_transport_lost".to_owned()));
                self.log("session_transport_lost", "recoverable until lease deadline");
            }
            // Not recoverable (or already decided): terminal
            // teardown, but never override a parking decision
            // already taken for this same transport loss.
            None => self.teardown_session_inner(session_id, "controller_disconnected", false, None),
        }
    }

    /// Session bound to this connection, for SESSION_CLOSE
    /// handling: the conn's active marker is cleared when a
    /// session parks, but a SESSION_CLOSE queued behind the
    /// channel closures must still find (and terminally close)
    /// its session instead of leaving it parked (CI fix8).
    fn session_for_conn(&self, conn: &Arc<ConnState>, agent_side: bool) -> Option<[u8; 16]> {
        let inner = self.inner.lock_recover();
        let side_matches = |s: &SessionRecord| {
            Arc::ptr_eq(
                if agent_side {
                    &s.agent_conn
                } else {
                    &s.controller_conn
                },
                conn,
            )
        };
        if let Some(session_id) = *conn.active_session.lock_recover() {
            // Validate the marker against the record: a stale
            // marker must not close a session this connection no
            // longer owns (A-15).
            if inner.sessions.get(&session_id).is_some_and(side_matches) {
                return Some(session_id);
            }
            return None;
        }
        // Fallback (parked/draining session whose marker was
        // cleared): legacy SESSION_CLOSE carries no session id (A-10,
        // protocol field pending), so the match must be
        // unambiguous. One connection can accumulate several
        // parked sessions; guessing among them via HashMap order
        // could terminally close the wrong recoverable session.
        // Ambiguous => None: the intended session stays parked
        // until lease expiry rather than a wrong one dying now.
        let mut candidates = inner
            .sessions
            .iter()
            .filter(|(_, s)| s.phase != SessionPhase::Active && side_matches(s))
            .map(|(id, _)| *id);
        match (candidates.next(), candidates.next()) {
            (Some(only), None) => Some(only),
            _ => None,
        }
    }

    fn is_recoverable(&self, session_id: [u8; 16]) -> bool {
        self.inner
            .lock()
            .expect("state mutex")
            .sessions
            .get(&session_id)
            .is_some_and(|s| s.recoverable)
    }

    /// Supervisor: relay drained after controller transport loss.
    /// Park the session in TransportLost: device stays busy, agent
    /// keeps the retained state, controller marker cleared, fresh
    /// cancel channel for the next relay. A watcher closes the
    /// session (tombstone) if the lease deadline passes without
    /// recovery. Returns (agent_conn, generation) for the
    /// SESSION_TRANSPORT_LOST notification, or None if the
    /// session vanished meanwhile.
    fn park_recoverable(self: &Arc<Self>, session_id: [u8; 16]) -> Option<(Arc<ConnState>, u64)> {
        let (agent_conn, generation, lease_deadline) = {
            let mut inner = self.inner.lock_recover();
            let session = inner.sessions.get_mut(&session_id)?;
            if !session.recoverable {
                return None;
            }
            session.phase = SessionPhase::TransportLost;
            session.relay_started = false;
            session.recoverable = false;
            let (cancel_tx, _cancel_rx) = watch::channel(None);
            session.cancel = cancel_tx;
            let mut active = session
                .controller_conn
                .active_session
                .lock()
                .expect("conn mutex");
            if *active == Some(session_id) {
                *active = None;
            }
            (
                Arc::clone(&session.agent_conn),
                session.generation,
                session.lease_deadline,
            )
        };
        let shared = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep_until(lease_deadline.into()).await;
            let still_parked = shared
                .inner
                .lock()
                .expect("state mutex")
                .sessions
                .get(&session_id)
                .is_some_and(|s| {
                    s.phase == SessionPhase::TransportLost && s.generation == generation
                });
            if still_parked {
                shared.teardown_session(session_id, "recovery_lease_expired");
            }
        });
        Some((agent_conn, generation))
    }

    /// Park a recoverable session AND deliver the
    /// SESSION_TRANSPORT_LOST notice (A-15 park-notification
    /// loss). The notice is what makes the agent drop
    /// unconfirmed input, release keys and retain state for
    /// recovery; if it cannot be delivered within the channel
    /// timeout, parking would leave the agent believing the
    /// session is live and the device busy until lease expiry —
    /// so the session is terminally torn down instead
    /// (SESSION_CLOSED attempted by the teardown path).
    async fn park_and_notify(self: &Arc<Self>, session_id: [u8; 16]) -> bool {
        let Some((agent_conn, generation)) = self.park_recoverable(session_id) else {
            return false;
        };
        let mut w = Writer::new(msg::SESSION_TRANSPORT_LOST);
        w.fixed(&session_id);
        w.u64(generation);
        let delivered = tokio::time::timeout(
            self.channel_timeout,
            send_qfct(&agent_conn.control_send, w.finish()),
        )
        .await;
        match delivered {
            Ok(Ok(())) => true,
            _ => {
                self.log(
                    "park_notification_failed",
                    "SESSION_TRANSPORT_LOST undeliverable; closing parked session",
                );
                self.teardown_session(session_id, "park_notification_failed");
                false
            }
        }
    }

    fn clear_busy_markers(inner: &mut Inner, session_id: [u8; 16], session: &SessionRecord) {
        if let Some(device) = inner.devices.get_mut(&session.device_id) {
            if device.busy_session == Some(session_id) {
                device.busy_session = None;
            }
        }
        for conn in [&session.agent_conn, &session.controller_conn] {
            let mut active = conn.active_session.lock_recover();
            if *active == Some(session_id) {
                *active = None;
            }
        }
    }

    /// Supervisor: relay tasks have ended, draining begins. Busy
    /// markers remain set.
    fn mark_draining(&self, session_id: [u8; 16]) {
        let mut inner = self.inner.lock_recover();
        if let Some(session) = inner.sessions.get_mut(&session_id) {
            if session.phase == SessionPhase::Closing {
                session.phase = SessionPhase::Draining;
            }
        }
    }

    /// Supervisor: receivers drained and returned, pending sends
    /// cleared, both ends notified. Only now are the session record
    /// removed and busy/active markers cleared (Released).
    fn release_session(&self, session_id: [u8; 16]) {
        let mut inner = self.inner.lock_recover();
        if let Some(mut session) = inner.sessions.remove(&session_id) {
            self.metrics.inc_sessions_closed();
            session.phase = SessionPhase::Released;
            Self::clear_busy_markers(&mut inner, session_id, &session);
            Self::tombstone(&mut inner, session_id);
        }
    }
}

/// RAII per-IP connection share (C-06): increments the live
/// count for one source IP on creation, decrements on drop and
/// removes the entry at zero so the map holds only live IPs
/// (C-14: no historical-IP growth).
struct IpConnectionGuard {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl IpConnectionGuard {
    /// Claim one share; `None` when this IP already holds
    /// `budget::MAX_CONNECTIONS_PER_IP` live connections.
    fn claim(counts: &Arc<Mutex<HashMap<IpAddr, usize>>>, ip: IpAddr) -> Option<Self> {
        let mut map = counts.lock_recover();
        let entry = map.entry(ip).or_insert(0);
        if *entry >= qfcore_protocol::budget::MAX_CONNECTIONS_PER_IP {
            return None;
        }
        *entry += 1;
        Some(Self {
            counts: Arc::clone(counts),
            ip,
        })
    }
}

impl Drop for IpConnectionGuard {
    fn drop(&mut self) {
        let mut map = self.counts.lock_recover();
        if let Some(entry) = map.get_mut(&self.ip) {
            *entry -= 1;
            if *entry == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

/// A running server. Dropping the handle does not stop the server;
/// call [`ServerHandle::shutdown`].
#[derive(Clone)]
pub struct ServerHandle {
    addr: Option<SocketAddr>,
    endpoint: Option<QuicEndpoint>,
    shared: Arc<Shared>,
}

impl ServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr.expect("detached server has no listen address")
    }

    /// All registered devices (operator view, unfiltered).
    pub fn list_devices(&self) -> Vec<DeviceInfo> {
        self.shared.list_devices(None)
    }

    /// Budget-pressure counters (C-09): refused-new /
    /// dropped-oldest / dropped-incoming / throttled.
    pub fn budget_counters(&self) -> [u64; 4] {
        self.shared.budget_counters.snapshot()
    }

    /// Live connections currently charged to source IPs (C-06
    /// gauge; returns to zero when all connections close).
    pub fn ip_connection_count(&self) -> usize {
        self.shared
            .ip_connections
            .lock()
            .expect("ip counts mutex")
            .values()
            .sum()
    }

    /// P1-13: metric counters snapshot.
    pub fn metrics(&self) -> MetricsSnapshot {
        self.shared.metrics.snapshot()
    }

    /// P1-13: health snapshot (component/version/uptime/counts).
    pub fn health_snapshot(&self) -> HealthSnapshot {
        let devices = self.shared.list_devices(None);
        HealthSnapshot {
            component: "server".into(),
            version: qfcore_protocol::build_identity::version_line(
                "server",
                env!("CARGO_PKG_VERSION"),
            ),
            uptime_ms: self.shared.started.elapsed().as_millis() as u64,
            devices_online: devices.iter().filter(|d| d.online).count() as u64,
            devices_total: devices.len() as u64,
            sessions_active: self.active_sessions() as u64,
            metrics: self.shared.metrics.snapshot(),
        }
    }

    /// P1-13: redacted diagnostic bundle (no keys/tokens/content).
    pub fn diagnostic_bundle(&self) -> String {
        diagnostic_bundle(
            &self.health_snapshot(),
            &[("issuer_id", &self.shared.issuer_id)],
        )
    }

    /// Sessions not yet Released: Active plus Closing/Draining
    /// sessions whose relay resources are still being drained.
    pub fn active_sessions(&self) -> usize {
        self.shared
            .inner
            .lock()
            .expect("state mutex")
            .sessions
            .len()
    }

    /// Accept one device-key rotation. The current key must have
    /// signed the statement. The device must already be durable,
    /// offline, and not in a session: a live connection is still
    /// authenticated as the old key, so the replacement waits
    /// until that connection is gone. This is not a new QFCT
    /// frame and it does not let `REGISTER_REQ` swap keys.
    /// Nonces and retired key ids are persisted with the registry
    /// so a restart cannot replay the statement or promote a
    /// retired key.
    pub fn rotate_device_key(
        &self,
        statement: &qfcore_protocol::key_rotation::RotationStatement,
        signature: &[u8],
    ) -> Result<[u8; 32]> {
        use qfcore_protocol::key_rotation::DeviceKeyRing;

        let (snapshot, rollback) = {
            let mut inner = self.shared.inner.lock_recover();
            if inner.device_revoked(&statement.device_id) {
                return Err(ServerError::Revoked);
            }
            let Some(device) = inner.devices.get(&statement.device_id) else {
                return Err(ServerError::RegistrationDenied(
                    "device is not enrolled".into(),
                ));
            };
            if !device.durable {
                return Err(ServerError::RegistrationDenied(
                    "device binding is not durable".into(),
                ));
            }
            if device.busy_session.is_some() || device.conn.is_some() {
                return Err(ServerError::DeviceBusy);
            }
            if device.public_key.len() != 65 || device.kid != statement.old_kid {
                return Err(ServerError::RegistrationDenied(
                    "stored device key does not match the rotation".into(),
                ));
            }
            let mut current = [0u8; 65];
            current.copy_from_slice(&device.public_key);
            let mut ring = DeviceKeyRing::new();
            ring.enroll(&statement.device_id, &current)
                .map_err(|e| ServerError::RegistrationDenied(e.reason().into()))?;
            let retired = inner
                .retired_kids
                .get(&statement.device_id)
                .cloned()
                .unwrap_or_default();
            let nonces = inner
                .rotation_nonces
                .get(&statement.device_id)
                .cloned()
                .unwrap_or_default();
            ring.install_history(&statement.device_id, retired, nonces)
                .map_err(|e| ServerError::RegistrationDenied(e.reason().into()))?;
            let new_kid = ring
                .rotate(statement, signature)
                .map_err(|e| ServerError::RegistrationDenied(e.reason().into()))?;
            let device = inner
                .devices
                .get_mut(&statement.device_id)
                .expect("device checked above");
            let old_kid = device.kid;
            let old_public = device.public_key.clone();
            device.kid = statement.new_kid;
            device.public_key = statement.new_public.to_vec();
            inner
                .rotation_nonces
                .entry(statement.device_id.clone())
                .or_default()
                .insert(statement.nonce);
            inner
                .retired_kids
                .entry(statement.device_id.clone())
                .or_default()
                .insert(old_kid);
            let snapshot = self.shared.snapshot_state(&mut inner);
            (snapshot, (old_kid, old_public, new_kid))
        };
        if let Err(error) = self.shared.persist_snapshot(snapshot) {
            let mut inner = self.shared.inner.lock_recover();
            if let Some(device) = inner.devices.get_mut(&statement.device_id) {
                if device.kid == statement.new_kid {
                    device.kid = rollback.0;
                    device.public_key = rollback.1;
                }
            }
            if let Some(nonces) = inner.rotation_nonces.get_mut(&statement.device_id) {
                nonces.remove(&statement.nonce);
            }
            if let Some(kids) = inner.retired_kids.get_mut(&statement.device_id) {
                kids.remove(&rollback.0);
            }
            return Err(error);
        }
        Ok(rollback.2)
    }

    /// Revoke a device: refuse future registrations/sessions and tear
    /// down any live session immediately.
    pub fn revoke_device(&self, device_id: &str) {
        let (sessions, snapshot): (Vec<[u8; 16]>, _) = {
            let mut inner = self.shared.inner.lock_recover();
            inner.revoked_devices.insert(device_id.to_owned());
            inner
                .revocation
                .revoke(device_id, RevocationReason::AdminRevoked, now_unix_ms());
            let snapshot = self.shared.snapshot_state(&mut inner);
            let sessions = inner
                .sessions
                .iter()
                .filter(|(_, s)| s.device_id == device_id)
                .map(|(id, _)| *id)
                .collect();
            (sessions, snapshot)
        };
        // Persist before teardown, without the inner lock (C-12):
        // the revocation must survive restart (P0-10). On IO
        // failure the in-memory revocation still applies
        // (fail-closed locally) and the failure is logged, never
        // silently dropped.
        if let Err(e) = self.shared.persist_snapshot(snapshot) {
            self.shared.log("revoke_persist_failed", &e.to_string());
        }
        for id in sessions {
            self.shared.teardown_session(id, "device_revoked");
        }
        self.shared.log("device_revoked", device_id);
    }

    /// Revoke an account: refuse future sessions and tear down its
    /// live sessions immediately.
    pub fn revoke_account(&self, account_id: &str) {
        let (sessions, snapshot): (Vec<[u8; 16]>, _) = {
            let mut inner = self.shared.inner.lock_recover();
            inner.revoked_accounts.insert(account_id.to_owned());
            let snapshot = self.shared.snapshot_state(&mut inner);
            let sessions = inner
                .sessions
                .iter()
                .filter(|(_, s)| s.account_id == account_id)
                .map(|(id, _)| *id)
                .collect();
            (sessions, snapshot)
        };
        if let Err(e) = self.shared.persist_snapshot(snapshot) {
            self.shared.log("revoke_persist_failed", &e.to_string());
        }
        for id in sessions {
            self.shared.teardown_session(id, "account_revoked");
        }
        self.shared.log("account_revoked", account_id);
    }

    /// Tear down one session by id. Returns whether it existed.
    pub fn revoke_session(&self, session_id: [u8; 16]) -> bool {
        let existed = self
            .shared
            .inner
            .lock()
            .expect("state mutex")
            .sessions
            .contains_key(&session_id);
        self.shared.teardown_session(session_id, "session_revoked");
        existed
    }

    /// Serve one already-established session (in-process embedding /
    /// tests over the in-memory transport). Role is fixed by the
    /// first control message, exactly as on QUIC.
    pub fn serve_session(&self, session: Session) {
        let shared = Arc::clone(&self.shared);
        let Ok(permit) = Arc::clone(&shared.conn_permits).try_acquire_owned() else {
            // At capacity: drop unserved (P1-11 bound).
            shared.budget_counters.record(OverBudget::RefuseNew);
            return;
        };
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_session(session, shared, None).await;
        });
    }

    pub fn shutdown(&self) {
        let sessions: Vec<[u8; 16]> = self
            .shared
            .inner
            .lock()
            .expect("state mutex")
            .sessions
            .keys()
            .copied()
            .collect();
        for id in sessions {
            self.shared.teardown_session(id, "server_shutdown");
        }
        if let Some(endpoint) = &self.endpoint {
            endpoint.close();
        }
        self.shared.log("server_shutdown", "");
    }
}

/// Server entry point.
pub struct Server;

impl Server {
    fn shared(config: &ServerConfig) -> Result<Arc<Shared>> {
        if config.heartbeat_timeout.is_zero()
            || config.offer_timeout.is_zero()
            || config.channel_timeout.is_zero()
            || config.session_max_duration.is_zero()
        {
            return Err(ServerError::Config("timeouts must be non-zero".into()));
        }
        if config.issuer_id.is_empty() || config.issuer_kid.is_empty() {
            return Err(ServerError::Config(
                "issuer id/kid must be non-empty".into(),
            ));
        }
        if config.lease_duration.is_zero() || config.lease_duration > Duration::from_secs(30) {
            return Err(ServerError::Config(
                "lease_duration must be within 1..=30s (design lease max)".into(),
            ));
        }
        // Restore durable registry + revocations (P0-02/P0-10).
        // Restored devices are offline until they re-register and
        // prove the bound device key again.
        let mut inner = Inner::default();
        if let Some(path) = &config.state_path {
            let stored = store::load(path)?;
            inner.revoked_devices = stored.revoked_devices;
            inner.revoked_accounts = stored.revoked_accounts;
            inner.rotation_nonces = stored.rotation_nonces.into_iter().collect();
            inner.retired_kids = stored.retired_kids.into_iter().collect();
            // Seed the protocol revocation registry from the
            // persisted set so restored revocations are enforced
            // through the same authority as live ones (A-26).
            for device_id in &inner.revoked_devices {
                inner
                    .revocation
                    .revoke(device_id, RevocationReason::AdminRevoked, now_unix_ms());
            }
            for (id, device) in stored.devices {
                inner.devices.insert(
                    id,
                    DeviceRecord {
                        name: device.name,
                        platform: device.platform,
                        capabilities: device.capabilities,
                        displays: Vec::new(),
                        kid: device.kid,
                        public_key: device.public_key,
                        last_seen: Instant::now()
                            .checked_sub(config.heartbeat_timeout + Duration::from_secs(1))
                            .unwrap_or_else(Instant::now),
                        conn_id: 0,
                        conn: None,
                        busy_session: None,
                        durable: true,
                    },
                );
            }
        }
        Ok(Arc::new(Shared {
            inner: Mutex::new(inner),
            authorizer: Arc::clone(&config.authorizer),
            issuer_signing_key: config.issuer_signing_key.clone(),
            issuer_id: config.issuer_id.clone(),
            issuer_kid: config.issuer_kid.clone(),
            heartbeat_timeout: config.heartbeat_timeout,
            offer_timeout: config.offer_timeout,
            channel_timeout: config.channel_timeout,
            session_max_duration: config.session_max_duration,
            bandwidth: config.session_bandwidth_bytes_per_sec,
            relay_mode: config.relay_mode,
            require_privacy_lock: config.require_privacy_lock,
            state_path: config.state_path.clone(),
            lease_duration: config.lease_duration,
            lease_renewal_enabled: config.lease_renewal_enabled,
            verbose_logs: config.verbose_logs,
            account_token_authority: Arc::clone(&config.account_token_authority),
            allow_dev_self_assert: config.allow_dev_self_assert,
            conn_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
            ip_connections: Arc::new(Mutex::new(HashMap::new())),
            rate_limits: Mutex::new(RateLimitStore::new()),
            budget_counters: BudgetCounters::default(),
            global_bucket: Arc::new(TokenBucket::new_global(
                (config.global_bandwidth_bytes_per_sec > 0)
                    .then_some(config.global_bandwidth_bytes_per_sec),
            )),
            persist_gate: Mutex::new(0),
            metrics: Metrics::new(),
            started: Instant::now(),
        }))
    }

    fn spawn_sweeper(shared: Arc<Shared>) {
        // Weak: the sweeper must not keep the server alive after
        // the handle drops (task leak, P1-11).
        let weak: Weak<Shared> = Arc::downgrade(&shared);
        let period =
            (shared.heartbeat_timeout / 4).clamp(Duration::from_millis(50), Duration::from_secs(1));
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(period);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let Some(shared) = weak.upgrade() else {
                    break;
                };
                let stale: Vec<[u8; 16]> = {
                    let inner = shared.inner.lock_recover();
                    inner
                        .sessions
                        .iter()
                        .filter(|(_, session)| {
                            let heartbeat_stale = inner
                                .devices
                                .get(&session.device_id)
                                .is_none_or(|d| d.last_seen.elapsed() >= shared.heartbeat_timeout);
                            heartbeat_stale
                                || session.started.elapsed() >= shared.session_max_duration
                                || Instant::now() >= session.lease_deadline
                        })
                        .map(|(id, _)| *id)
                        .collect()
                };
                for id in stale {
                    shared.teardown_session(id, "stale_or_expired");
                }
            }
        });
    }

    /// Bind and start accepting. Must be called inside a tokio runtime.
    pub fn start(config: ServerConfig) -> Result<ServerHandle> {
        let shared = Self::shared(&config)?;
        let endpoint =
            QuicEndpoint::server(config.bind, &config.tls, Some(config.quic_idle_timeout))?;
        let addr = endpoint.local_addr()?;
        shared.log("server_listening", &addr.to_string());

        let accept_endpoint = endpoint.clone();
        let accept_weak: Weak<Shared> = Arc::downgrade(&shared);
        tokio::spawn(async move {
            // C-02: accept only the connection *attempt* here;
            // the TLS handshake runs in the spawned per-connection
            // task below, holding a connection permit from the
            // start. A half-open connection (Initial, then
            // silence) occupies one permit/task until the
            // handshake deadline and can never block acceptance
            // of later connections.
            while let Some(connecting) = accept_endpoint.accept_incoming().await {
                let Some(shared) = accept_weak.upgrade() else {
                    break;
                };
                // At capacity the connection is refused (dropped)
                // rather than queued without bound.
                let Ok(permit) = Arc::clone(&shared.conn_permits).try_acquire_owned() else {
                    shared.budget_counters.record(OverBudget::RefuseNew);
                    connecting.refuse();
                    continue;
                };
                // C-06: per-IP share, claimed before the handshake
                // so half-open floods from one source are bounded
                // too. The guard lives for the connection task.
                let source_ip = connecting.remote_address().ip();
                let Some(ip_guard) = IpConnectionGuard::claim(&shared.ip_connections, source_ip)
                else {
                    shared.budget_counters.record(OverBudget::RefuseNew);
                    connecting.refuse();
                    continue;
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ip_guard = ip_guard;
                    let Ok(conn) = connecting
                        .establish(qfcore_transport::DEFAULT_HANDSHAKE_TIMEOUT)
                        .await
                    else {
                        return;
                    };
                    if let Ok(session) = Session::accept(conn, SessionConfig::default()).await {
                        let _ = handle_session(session, shared, Some(source_ip)).await;
                    }
                });
            }
        });
        Self::spawn_sweeper(Arc::clone(&shared));

        Ok(ServerHandle {
            addr: Some(addr),
            endpoint: Some(endpoint),
            shared,
        })
    }

    /// Start without binding: sessions are fed via
    /// [`ServerHandle::serve_session`] (in-process end-to-end tests
    /// over the in-memory transport; no UDP involved).
    pub fn start_detached(config: ServerConfig) -> Result<ServerHandle> {
        let shared = Self::shared(&config)?;
        Self::spawn_sweeper(Arc::clone(&shared));
        Ok(ServerHandle {
            addr: None,
            endpoint: None,
            shared,
        })
    }
}

async fn send_qfct(send: &ChannelSender, bytes: Vec<u8>) -> Result<()> {
    send.send_qfct(bytes)
        .await
        .map(|_| ())
        .map_err(|e| ServerError::Transport(e.to_string()))
}

async fn send_error(
    send: &ChannelSender,
    binding: Option<([u8; 16], Option<u64>)>,
    err: &ServerError,
) {
    // B-03/B-11/B-13/B-16: registry retryable, contained code,
    // sanitized detail, fresh trace_id on every ERROR frame, and
    // the real session id whenever the caller knows it (None
    // only before any session exists on this connection).
    let (session_id, generation) = match binding {
        Some((sid, gen)) => (Some(sid), gen),
        None => (None, None),
    };
    let bytes = wire::error_message_with_binding(
        err.code(),
        &err.to_string(),
        Some(&wire::next_error_trace_id()),
        session_id,
        generation,
    );
    let _ = send_qfct(send, bytes).await;
}

/// ERROR on a connection, correlated to its active session when
/// one is bound (B-16 session_id threading).
async fn send_conn_error(conn: &ConnState, err: &ServerError) {
    let session_id = *conn.active_session.lock_recover();
    send_error(&conn.control_send, session_id.map(|id| (id, None)), err).await;
}

/// Auth refusal is the last frame on this connection: returning
/// drops the session, and that aborts channel queues. Flush so
/// the ERROR is on the pipe before the abort, or the peer only
/// sees the close.
async fn send_auth_refusal(conn: &ConnState, err: &ServerError) {
    let session_id = *conn.active_session.lock_recover();
    let bytes = wire::error_message_with_binding(
        err.code(),
        &err.to_string(),
        Some(&wire::next_error_trace_id()),
        session_id,
        None,
    );
    if let Ok(seq) = conn.control_send.send_qfct(bytes).await {
        let _ = conn.control_send.flush(seq).await;
    }
}

fn conn_state(session: &Session) -> Option<(Arc<ConnState>, ChannelReceiver)> {
    let control_recv = session.take_receiver(ChannelKind::Control)?;
    let mut receivers: [Option<ChannelReceiver>; 3] = [None, None, None];
    for (index, kind) in [ChannelKind::Desktop, ChannelKind::Input, ChannelKind::File]
        .iter()
        .enumerate()
    {
        receivers[index] = session.take_receiver(*kind);
    }
    if receivers.iter().any(|r| r.is_none()) {
        return None;
    }
    Some((
        Arc::new(ConnState {
            control_send: session.sender(ChannelKind::Control),
            senders: [
                session.sender(ChannelKind::Desktop),
                session.sender(ChannelKind::Input),
                session.sender(ChannelKind::File),
            ],
            receivers: tokio::sync::Mutex::new(receivers),
            active_session: Mutex::new(None),
            pool_broken: std::sync::atomic::AtomicBool::new(false),
        }),
        control_recv,
    ))
}

async fn handle_session(
    session: Session,
    shared: Arc<Shared>,
    source_ip: Option<IpAddr>,
) -> Result<()> {
    shared.metrics.inc_connections();
    let (conn, mut control_recv) = conn_state(&session)
        .ok_or_else(|| ServerError::protocol("channel receivers already taken"))?;
    let first = match tokio::time::timeout(shared.channel_timeout, control_recv.recv()).await {
        Ok(Ok(Some(message))) => message,
        Ok(Ok(None)) => return Err(ServerError::Transport("control channel closed".into())),
        Ok(Err(e)) => return Err(ServerError::Transport(e.to_string())),
        Err(_) => return Err(ServerError::Timeout),
    };
    let (kind, reader) = Reader::new(&first.payload)?;
    match kind {
        msg::REGISTER_REQ => {
            handle_agent(session, conn, control_recv, reader, shared, source_ip).await
        }
        msg::AUTH_REQ => handle_controller(session, conn, control_recv, reader, shared).await,
        _ => {
            let err =
                ServerError::protocol("first control message must be REGISTER_REQ or AUTH_REQ");
            send_conn_error(&conn, &err).await;
            Err(err)
        }
    }
}

fn validate_label(value: &str, what: &str) -> Result<()> {
    if value.is_empty() || value.len() > 128 {
        return Err(ServerError::RegistrationDenied(format!(
            "{what} must be 1..=128 bytes"
        )));
    }
    Ok(())
}

async fn handle_agent(
    _session: Session,
    conn: Arc<ConnState>,
    mut control_recv: ChannelReceiver,
    reader: Reader<'_>,
    shared: Arc<Shared>,
    source_ip: Option<IpAddr>,
) -> Result<()> {
    let registered = register_agent(&conn, &mut control_recv, reader, &shared, source_ip).await;
    let (device_id, conn_id) = match registered {
        Ok(pair) => pair,
        Err(err) => {
            send_conn_error(&conn, &err).await;
            shared.log("registration_denied", &err.to_string());
            return Err(err);
        }
    };
    shared.log("device_registered", &device_id);

    loop {
        let message = match control_recv.recv().await {
            Ok(Some(message)) => message,
            _ => break,
        };
        if message.tag == TAG_HANDSHAKE_FRAME || message.tag == TAG_RELAY_KEY_FRAME {
            forward_handshake(&shared, &conn, message.payload, message.tag).await;
            continue;
        }
        let Ok((kind, mut reader)) = Reader::new(&message.payload) else {
            break;
        };
        match kind {
            msg::HEARTBEAT => {
                // B-04: malformed fields are a terminal protocol
                // violation, not silently tolerated.
                if reader.u64().is_err() || reader.finish().is_err() {
                    break;
                }
                let mut inner = shared.inner.lock_recover();
                if let Some(device) = inner.devices.get_mut(&device_id) {
                    if device.conn_id == conn_id {
                        device.last_seen = Instant::now();
                    }
                }
            }
            msg::OFFER_RESPONSE => {
                let Ok(session_id) = reader.fixed::<16>() else {
                    break;
                };
                let Ok(accepted) = reader.bool() else { break };
                let (Ok(displays), Ok(detail)) = (reader.displays(), reader.str()) else {
                    break;
                };
                if reader.finish().is_err() {
                    break;
                }
                // A-15: only the agent connection the offer was
                // sent to may answer it. Another registered agent
                // that learned/guessed the session id must not
                // forge acceptance or displays for this device.
                let pending = {
                    let mut inner = shared.inner.lock_recover();
                    let bound = inner.sessions.get(&session_id).is_some_and(|session| {
                        session.device_id == device_id && Arc::ptr_eq(&session.agent_conn, &conn)
                    });
                    if bound {
                        inner.pending_offers.remove(&session_id)
                    } else {
                        None
                    }
                };
                if let Some(tx) = pending {
                    let _ = tx.send(OfferReply {
                        accepted,
                        displays,
                        detail,
                    });
                }
            }
            msg::LEASE_RENEW_REQ => {
                let Ok(session_id) = reader.fixed::<16>() else {
                    break;
                };
                let Ok(generation) = reader.u64() else { break };
                // Renewal sequence (A-06): echoed in the OK so
                // the agent can bind the confirmation to its
                // outstanding request.
                let Ok(seq) = reader.u64() else { break };
                if reader.finish().is_err() {
                    break;
                }
                if !shared.lease_renewal_enabled {
                    // Fault-injection seam (tests): never ack, so
                    // the agent-side deadline is what stops it.
                    continue;
                }
                match shared.renew_lease(&device_id, session_id, generation) {
                    LeaseRenewal::Renewed(lease) => {
                        let mut w = Writer::new(msg::LEASE_RENEW_OK);
                        w.fixed(&session_id);
                        w.u64(generation);
                        w.u64(seq);
                        w.u64(lease.as_millis() as u64);
                        if send_qfct(&conn.control_send, w.finish()).await.is_err() {
                            break;
                        }
                    }
                    verdict @ (LeaseRenewal::Refused | LeaseRenewal::RefusedTeardown) => {
                        // A1-4: always answer the refusal, but
                        // tear down only this device's own
                        // current-generation Active session that
                        // is revoked/expired. A stale, parked or
                        // foreign renewal gets the error alone —
                        // it must not kill a recoverable session.
                        send_error(
                            &conn.control_send,
                            Some((session_id, Some(generation))),
                            &ServerError::Revoked,
                        )
                        .await;
                        if verdict == LeaseRenewal::RefusedTeardown {
                            shared.teardown_session(session_id, "lease_renewal_refused");
                        }
                    }
                }
            }
            msg::SESSION_CLOSE => {
                shared.close_from_peer(&conn, true, reader);
            }
            _ => break,
        }
    }

    let busy = {
        let mut inner = shared.inner.lock_recover();
        match inner.devices.get_mut(&device_id) {
            Some(device) if device.conn_id == conn_id => {
                device.conn = None;
                device.last_seen = Instant::now()
                    .checked_sub(shared.heartbeat_timeout + Duration::from_secs(1))
                    .unwrap_or_else(Instant::now);
                device.busy_session
            }
            _ => None,
        }
    };
    if let Some(session_id) = busy {
        shared.teardown_session(session_id, "agent_disconnected");
    }
    shared.log("device_offline", &device_id);
    Ok(())
}

async fn register_agent(
    conn: &Arc<ConnState>,
    control_recv: &mut ChannelReceiver,
    mut reader: Reader<'_>,
    shared: &Arc<Shared>,
    source_ip: Option<IpAddr>,
) -> Result<(String, u64)> {
    // Rate-limit source key (C-06): the real peer IP from the
    // transport, never client-supplied. In-process sessions
    // share one synthetic source (per-device buckets still
    // apply; the per-IP bucket then bounds the embedding host).
    let source = source_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "in-process".to_owned());
    let device_id = reader.str()?;
    let name = reader.str()?;
    let platform = reader.str()?;
    let capabilities = reader.capabilities()?;
    let public_key = reader.bytes()?;
    reader.finish()?;
    validate_label(&device_id, "device_id")?;
    // C-06: Q-1 registration failure limits, wired in. Cooling
    // (per-device+source or per-IP) refuses before any challenge
    // is issued; the refusal shape is uniform whether or not
    // the device id exists.
    if let RateLimitDecision::Cooling { retry_after_ms } = shared
        .rate_limits
        .lock()
        .expect("rate limit mutex")
        .check_device_registration(&device_id, &source, now_unix_ms())
    {
        shared.budget_counters.record(OverBudget::RefuseNew);
        return Err(ServerError::RegistrationDenied(format!(
            "registration rate limited; retry after {retry_after_ms} ms"
        )));
    }
    validate_label(&name, "name")?;
    validate_label(&platform, "platform")?;
    if capabilities.is_empty()
        || !capabilities.iter().all(|c| c.is_grantable_in_v1())
        || capabilities
            .iter()
            .enumerate()
            .any(|(i, c)| capabilities[..i].contains(c))
    {
        return Err(ServerError::RegistrationDenied(
            "capabilities must be non-empty, grantable and unique".into(),
        ));
    }
    let kid = device_kid_from_uncompressed_point(&public_key)
        .map_err(|e| ServerError::RegistrationDenied(e.reason().into()))?;
    let verifying_key = P256VerifyingKey::from_sec1_bytes(&public_key)
        .map_err(|_| ServerError::RegistrationDenied("invalid device public key".into()))?;

    {
        let inner = shared.inner.lock_recover();
        if inner.device_revoked(&device_id) {
            return Err(ServerError::Revoked);
        }
        if let Some(existing) = inner.devices.get(&device_id) {
            if existing.kid != kid {
                drop(inner);
                shared
                    .rate_limits
                    .lock()
                    .expect("rate limit mutex")
                    .record_device_registration_failure(&device_id, &source, now_unix_ms());
                return Err(ServerError::RegistrationDenied(
                    "device id is bound to a different device key".into(),
                ));
            }
            if !existing.durable
                || (existing.conn.is_some()
                    && existing.last_seen.elapsed() < shared.heartbeat_timeout)
            {
                return Err(ServerError::RegistrationDenied(
                    "device registration is already committed or in progress".into(),
                ));
            }
        }
    }

    // Single-use registration challenge (60 s), existing device-proof
    // path: purpose=registration, generation=0.
    let nonce = random_challenge().map_err(|e| ServerError::Protocol {
        code: "INTERNAL_ERROR",
        detail: format!("secure random unavailable: {e}"),
    })?;
    let issued_at = now_unix_ms();
    let mut challenge = SingleUseCredential::registration_challenge(nonce, issued_at);
    let mut w = Writer::new(msg::REGISTER_CHALLENGE);
    w.bytes(&nonce);
    w.u64(issued_at + challenge.valid_ms());
    send_qfct(&conn.control_send, w.finish()).await?;

    let message = match tokio::time::timeout(
        Duration::from_millis(challenge.valid_ms()),
        control_recv.recv(),
    )
    .await
    {
        Ok(Ok(Some(message))) => message,
        Ok(Ok(None)) => return Err(ServerError::Transport("control channel closed".into())),
        Ok(Err(e)) => return Err(ServerError::Transport(e.to_string())),
        Err(_) => return Err(ServerError::Timeout),
    };
    let (kind, mut proof_reader) = Reader::new(&message.payload)?;
    if kind != msg::REGISTER_PROOF {
        return Err(ServerError::protocol("expected registration proof"));
    }
    let proof = proof_reader.bytes()?;
    proof_reader.finish()?;
    challenge
        .consume(now_unix_ms())
        .map_err(|e| ServerError::RegistrationDenied(e.error_code().into()))?;
    let payload = DeviceProofPayloadV1 {
        purpose: DeviceProofPurpose::Registration,
        nonce,
        device_id: device_id.clone(),
        generation: 0,
        kid,
    };
    if let Err(e) = verify_device_proof(&proof, &payload, &verifying_key) {
        shared
            .rate_limits
            .lock()
            .expect("rate limit mutex")
            .record_device_registration_failure(&device_id, &source, now_unix_ms());
        return Err(ServerError::RegistrationDenied(e.reason().into()));
    }

    let (conn_id, previous, snapshot) = {
        let mut inner = shared.inner.lock_recover();
        // A-15 registration race: the checks before the
        // challenge await are stale by now. Two concurrent
        // registrations of one device, a revocation landing
        // during the challenge, or a session starting meanwhile
        // must be re-judged atomically with the insert —
        // otherwise the second insert overwrites the live
        // record, resets busy_session, and orphans the first
        // connection/session. A competing key binding is also a
        // counted registration failure (C-06).
        if inner.revoked_devices.contains(&device_id) {
            return Err(ServerError::Revoked);
        }
        if let Some(existing) = inner.devices.get(&device_id) {
            if existing.kid != kid {
                drop(inner);
                shared
                    .rate_limits
                    .lock()
                    .expect("rate limit mutex")
                    .record_device_registration_failure(&device_id, &source, now_unix_ms());
                return Err(ServerError::RegistrationDenied(
                    "device id is bound to a different device key".into(),
                ));
            }
            if existing.busy_session.is_some() {
                return Err(ServerError::RegistrationDenied(
                    "device has an active or parked session".into(),
                ));
            }
            if !existing.durable
                || (existing.conn.is_some()
                    && existing.last_seen.elapsed() < shared.heartbeat_timeout)
            {
                return Err(ServerError::RegistrationDenied(
                    "device registration is already committed or in progress".into(),
                ));
            }
        }
        inner.next_conn_id += 1;
        let conn_id = inner.next_conn_id;
        // Preserve displays learned from a previous registration.
        let displays = inner
            .devices
            .get(&device_id)
            .map(|d| d.displays.clone())
            .unwrap_or_default();
        if !inner.devices.contains_key(&device_id) && inner.devices.len() >= MAX_REGISTERED_DEVICES
        {
            return Err(ServerError::RegistrationDenied(
                "device registry at capacity".into(),
            ));
        }
        let mut previous = inner.devices.remove(&device_id);
        inner.devices.insert(
            device_id.clone(),
            DeviceRecord {
                name,
                platform,
                capabilities,
                displays,
                kid,
                public_key,
                last_seen: Instant::now(),
                conn_id,
                // Not yet visible/online: activated below only
                // after the binding is durable. Before C-12 the
                // persist ran under this lock, so no observer
                // could see the device before it was on disk;
                // off-lock persist must preserve that ordering.
                conn: None,
                busy_session: None,
                durable: false,
            },
        );
        let snapshot = shared.snapshot_state(&mut inner);
        (conn_id, previous.take(), snapshot)
    };
    // Persist the device/key binding before acknowledging, but
    // without holding the inner lock across disk IO (C-12): a
    // restart must not forget which key owns this device id
    // (P0-02). Failure rolls the registration back, unless a
    // newer registration already replaced this record. A skipped
    // (coalesced) snapshot is still durable: sequence order is
    // state order, so the newer snapshot that superseded this
    // one was taken after this insert and includes the binding.
    if let Err(e) = shared.persist_snapshot(snapshot) {
        let mut inner = shared.inner.lock_recover();
        if inner
            .devices
            .get(&device_id)
            .is_some_and(|d| d.conn_id == conn_id)
        {
            inner.devices.remove(&device_id);
            if let Some(previous) = previous {
                inner.devices.insert(device_id.clone(), previous);
            }
        }
        return Err(e);
    }
    // Binding is durable: now the device becomes visible/online,
    // unless it was revoked while the persist was in flight —
    // then roll back instead of activating a revoked device.
    {
        let mut inner = shared.inner.lock_recover();
        if inner.revoked_devices.contains(&device_id) {
            if inner
                .devices
                .get(&device_id)
                .is_some_and(|d| d.conn_id == conn_id)
            {
                inner.devices.remove(&device_id);
                if let Some(previous) = previous {
                    inner.devices.insert(device_id.clone(), previous);
                }
            }
            return Err(ServerError::Revoked);
        }
        if let Some(device) = inner
            .devices
            .get_mut(&device_id)
            .filter(|d| d.conn_id == conn_id)
        {
            device.durable = true;
            device.conn = Some(Arc::clone(conn));
            device.last_seen = Instant::now();
        }
    }
    shared
        .rate_limits
        .lock()
        .expect("rate limit mutex")
        .record_device_registration_success(&device_id, &source);
    let mut w = Writer::new(msg::REGISTER_OK);
    w.str(&device_id);
    send_qfct(&conn.control_send, w.finish()).await?;
    Ok((device_id, conn_id))
}

async fn forward_handshake(
    shared: &Arc<Shared>,
    from: &Arc<ConnState>,
    payload: Vec<u8>,
    tag: u16,
) {
    let Some(session_id) = *from.active_session.lock_recover() else {
        return;
    };
    // A-11/A-15: forward only inside a live session this
    // connection actually belongs to. A stale marker, a parked/
    // closing session, or a connection that is neither side
    // must not inject handshake/key frames into the peer —
    // that is exactly how a detached task from a dead session
    // would contaminate the next one.
    let peer = {
        let inner = shared.inner.lock_recover();
        inner.sessions.get(&session_id).and_then(|session| {
            if session.phase != SessionPhase::Active {
                return None;
            }
            if Arc::ptr_eq(&session.agent_conn, from) {
                Some(Arc::clone(&session.controller_conn))
            } else if Arc::ptr_eq(&session.controller_conn, from) {
                Some(Arc::clone(&session.agent_conn))
            } else {
                None
            }
        })
    };
    if let Some(peer) = peer {
        // Bounded: awaiting a full peer control queue here would
        // stall this connection's whole control loop (heartbeat,
        // offer response, SESSION_CLOSE behind it). A dropped
        // handshake frame fails the handshake closed on its own
        // deadline instead.
        let _ = tokio::time::timeout(shared.channel_timeout, peer.control_send.send(tag, payload))
            .await;
    }
}

async fn handle_controller(
    _session: Session,
    conn: Arc<ConnState>,
    mut control_recv: ChannelReceiver,
    mut reader: Reader<'_>,
    shared: Arc<Shared>,
) -> Result<()> {
    let auth_req = wire::read_auth_req(&mut reader)?;
    validate_label(&auth_req.account_id, "account_id").map_err(|_| ServerError::Unauthorized)?;
    // A presented account token is verified here (signature, kid,
    // window, revocation). The account is the one inside the token;
    // a self-reported account_id that disagrees is refused, and a
    // token that only has the right shape is refused. No token is
    // refused too (A1-1), except the development self-assert
    // behind its triple gate (`dev_self_assert_allowed`: explicit
    // opt-in + debug build + no pinned key; the binary's opt-in
    // comes only from `--test-keys`). Device admission is
    // unchanged: `open_session` still asks `authorizer`, and token
    // device bindings are not consulted.
    let account_id = if let Some(token) = auth_req.account_token.as_deref() {
        let Some(identity) = shared
            .account_token_authority
            .verify_token(token, now_unix_ms() / 1000)
        else {
            let err = ServerError::Protocol {
                code: "AUTH_REQUIRED",
                detail: "account token rejected".into(),
            };
            send_auth_refusal(&conn, &err).await;
            return Err(err);
        };
        if identity.account_id != auth_req.account_id {
            let err = ServerError::Protocol {
                code: "AUTH_REQUIRED",
                detail: "account token does not match the self-reported account".into(),
            };
            send_auth_refusal(&conn, &err).await;
            return Err(err);
        }
        identity.account_id
    } else if dev_self_assert_allowed(
        shared.allow_dev_self_assert,
        cfg!(debug_assertions),
        shared.account_token_authority.has_pinned_keys(),
    ) {
        auth_req.account_id
    } else {
        let err = ServerError::Protocol {
            code: "AUTH_REQUIRED",
            detail: "account token required".into(),
        };
        send_auth_refusal(&conn, &err).await;
        return Err(err);
    };
    if let Some(blob) = auth_req.credential.as_deref() {
        // A presented credential must verify (issuer signature,
        // window, single-use) and belong to this account.
        let credential = wire::credential_from_bytes(blob)?;
        if credential.payload().account_id != account_id {
            send_auth_refusal(&conn, &ServerError::Unauthorized).await;
            return Err(ServerError::Unauthorized);
        }
        let verified = {
            let mut inner = shared.inner.lock_recover();
            verify_issued_authorization(
                &credential,
                &shared.issuer_signing_key.verifying_key(),
                now_unix_ms(),
                &mut inner.credential_registry,
            )
        };
        if verified.is_err() {
            send_auth_refusal(&conn, &ServerError::Unauthorized).await;
            return Err(ServerError::Unauthorized);
        }
    }
    let revoked = shared
        .inner
        .lock()
        .expect("state mutex")
        .revoked_accounts
        .contains(&account_id);
    if revoked {
        send_auth_refusal(&conn, &ServerError::Revoked).await;
        return Err(ServerError::Revoked);
    }
    let mut w = Writer::new(msg::AUTH_OK);
    w.str(&account_id);
    send_qfct(&conn.control_send, w.finish()).await?;

    loop {
        let message = match control_recv.recv().await {
            Ok(Some(message)) => message,
            _ => break,
        };
        if message.tag == TAG_HANDSHAKE_FRAME || message.tag == TAG_RELAY_KEY_FRAME {
            forward_handshake(&shared, &conn, message.payload, message.tag).await;
            continue;
        }
        let Ok((kind, mut reader)) = Reader::new(&message.payload) else {
            break;
        };
        match kind {
            msg::LIST_REQ => {
                let devices = shared.list_devices(Some(&account_id));
                let mut w = Writer::new(msg::LIST_RESP);
                w.u32(devices.len() as u32);
                for device in &devices {
                    wire::write_device(
                        &mut w,
                        &wire::DeviceInfo {
                            id: device.device_id.clone(),
                            name: device.name.clone(),
                            platform: device.platform.clone(),
                            online: device.online,
                            busy: device.busy,
                            capabilities: device.capabilities.clone(),
                        },
                    );
                }
                if send_qfct(&conn.control_send, w.finish()).await.is_err() {
                    break;
                }
            }
            msg::OPEN_REQ => {
                let parsed = (|| -> Result<(String, Vec<Capability>)> {
                    let device_id = reader.str()?;
                    let requested = reader.capabilities()?;
                    reader.finish()?;
                    Ok((device_id, requested))
                })();
                match parsed {
                    Ok((device_id, requested)) => {
                        match open_session(&shared, &conn, &account_id, &device_id, &requested)
                            .await
                        {
                            Ok(()) => {}
                            Err(err) => {
                                shared.metrics.inc_rejection(err.code());
                                shared.log(
                                    "session_rejected",
                                    &format!(
                                        "account={account_id} device={device_id} code={}",
                                        err.code()
                                    ),
                                );
                                send_conn_error(&conn, &err).await;
                            }
                        }
                    }
                    Err(err) => {
                        // B-04: a malformed OPEN_REQ is a terminal
                        // protocol violation; do not keep serving
                        // the connection.
                        send_conn_error(&conn, &err).await;
                        break;
                    }
                }
            }
            msg::RECOVER_REQ => {
                let parsed = (|| -> Result<([u8; 16], [u8; 16])> {
                    let session_id = reader.fixed::<16>()?;
                    let token = reader.fixed::<16>()?;
                    reader.finish()?;
                    Ok((session_id, token))
                })();
                match parsed {
                    Ok((session_id, token)) => {
                        if let Err(err) =
                            recover_session(&shared, &conn, &account_id, session_id, token).await
                        {
                            shared.metrics.inc_rejection(err.code());
                            shared.log(
                                "session_recovery_rejected",
                                &format!("account={account_id} code={}", err.code()),
                            );
                            send_conn_error(&conn, &err).await;
                        }
                    }
                    Err(err) => {
                        // B-04: malformed RECOVER_REQ, terminal.
                        send_conn_error(&conn, &err).await;
                        break;
                    }
                }
            }
            msg::SESSION_CLOSE => {
                shared.close_from_peer(&conn, false, reader);
            }
            _ => break,
        }
    }

    let active = *conn.active_session.lock_recover();
    if let Some(session_id) = active {
        // Transport loss, not a close decision: the session is
        // retained for recovery until its lease deadline (P0-11).
        // An explicit SESSION_CLOSE above remains terminal.
        shared.transport_lost_session(session_id);
    }
    Ok(())
}

/// Matchmake + offer + relay startup. On success OPEN_OK has been
/// sent and the relay supervisor owns the session lifecycle.
async fn open_session(
    shared: &Arc<Shared>,
    controller_conn: &Arc<ConnState>,
    account_id: &str,
    device_id: &str,
    requested: &[Capability],
) -> Result<()> {
    // B3-05: empty or duplicate requested capabilities are
    // refused here too, so a duplicate grant never reaches the
    // SESSION_OFFER (the agent refuses it as well).
    if requested.is_empty()
        || requested.contains(&Capability::AutomationExecute)
        || requested
            .iter()
            .enumerate()
            .any(|(i, cap)| requested[..i].contains(cap))
    {
        return Err(ServerError::Unauthorized);
    }
    let already_active = controller_conn
        .active_session
        .lock()
        .expect("conn mutex")
        .is_some();
    if already_active {
        return Err(ServerError::DeviceBusy);
    }
    if controller_conn.pool_broken() {
        return Err(ServerError::Transport(
            "controller channel receiver pool incomplete; reconnect".into(),
        ));
    }

    let (agent_conn, granted, session_id, credential, device_public_key, cancel_rx, recovery_token) = {
        let mut inner = shared.inner.lock_recover();
        // A-15: marker check above is outside the lock; re-judge
        // against the session table atomically (parked sessions
        // on this connection do not block a new session).
        if inner.sessions.values().any(|session| {
            session.phase != SessionPhase::TransportLost
                && Arc::ptr_eq(&session.controller_conn, controller_conn)
        }) {
            return Err(ServerError::DeviceBusy);
        }
        // device_revoked also consults the revocation
        // Coordinator tombstones (A-26), not only the persisted
        // mirror set.
        if inner.revoked_accounts.contains(account_id) || inner.device_revoked(device_id) {
            return Err(ServerError::Revoked);
        }
        let device = inner
            .devices
            .get(device_id)
            .filter(|d| d.conn.is_some() && d.last_seen.elapsed() < shared.heartbeat_timeout)
            .ok_or(ServerError::DeviceOffline)?;
        let ceiling = shared
            .authorizer
            .authorize(account_id, device_id)
            .ok_or(ServerError::Unauthorized)?;
        if device.busy_session.is_some() {
            return Err(ServerError::DeviceBusy);
        }
        let granted: Vec<Capability> = requested
            .iter()
            .copied()
            .filter(|c| ceiling.contains(c) && device.capabilities.contains(c))
            .collect();
        if granted.is_empty() {
            return Err(ServerError::Unauthorized);
        }
        let agent_conn = device.conn.clone().ok_or(ServerError::DeviceOffline)?;
        if agent_conn.pool_broken() {
            // Fail fast: offering first would mark the device
            // busy and burn the channel-setup timeout (A-15).
            return Err(ServerError::DeviceOffline);
        }
        let device_public_key = device.public_key.clone();

        // Issue the short-term credential and verify it through the
        // existing path; only a verified snapshot enters the session.
        // Generation is 1 for every new session; recovery of a
        // transport-lost session advances it by exactly one
        // (P0-11, see recover_session).
        let session_id = random_challenge().map_err(|e| ServerError::Protocol {
            code: "INTERNAL_ERROR",
            detail: format!("secure random unavailable: {e}"),
        })?;
        let recovery_token = random_challenge().map_err(|e| ServerError::Protocol {
            code: "INTERNAL_ERROR",
            detail: format!("secure random unavailable: {e}"),
        })?;
        let now = now_unix_ms();
        let payload = AuthorizationPayloadV1 {
            issuer: shared.issuer_id.clone(),
            kid: shared.issuer_kid.clone(),
            account_id: account_id.to_owned(),
            device_id: device_id.to_owned(),
            session_id,
            generation: 1,
            capabilities: granted.clone(),
            issued_at_ms: now,
            not_before_ms: now,
            expires_at_ms: now + CONNECT_CREDENTIAL_MAX_MS,
            credential_id: random_challenge().map_err(|e| ServerError::Protocol {
                code: "INTERNAL_ERROR",
                detail: format!("secure random unavailable: {e}"),
            })?,
            has_unknown_security_field: false,
        };
        let issued = IssuedAuthorization::issue(payload, &shared.issuer_signing_key)
            .map_err(|e| ServerError::protocol(e.reason()))?;
        let verified = verify_issued_authorization(
            &issued,
            &shared.issuer_signing_key.verifying_key(),
            now,
            &mut inner.credential_registry,
        )
        .map_err(|e| ServerError::protocol(e.reason()))?;
        let snapshot = AuthorizationSnapshot::verified(&verified)
            .map_err(|e| ServerError::protocol(e.reason()))?;

        let (cancel_tx, cancel_rx) = watch::channel(None);
        shared.metrics.inc_sessions_opened();
        inner.sessions.insert(
            session_id,
            SessionRecord {
                device_id: device_id.to_owned(),
                account_id: account_id.to_owned(),
                snapshot,
                cancel: cancel_tx,
                started: Instant::now(),
                generation: 1,
                lease_deadline: Instant::now() + shared.lease_duration,
                agent_conn: Arc::clone(&agent_conn),
                controller_conn: Arc::clone(controller_conn),
                phase: SessionPhase::Active,
                granted: granted.clone(),
                recovery_token,
                consumed_token: None,
                recovery_receipt: None,
                recoverable: false,
                relay_started: false,
            },
        );
        if let Some(device) = inner.devices.get_mut(device_id) {
            device.busy_session = Some(session_id);
        }
        *agent_conn.active_session.lock_recover() = Some(session_id);
        *controller_conn.active_session.lock_recover() = Some(session_id);
        (
            agent_conn,
            granted,
            session_id,
            issued,
            device_public_key,
            cancel_rx,
            recovery_token,
        )
    };

    // Offer to the agent and wait for explicit acceptance.
    let (offer_tx, offer_rx) = oneshot::channel::<OfferReply>();
    shared
        .inner
        .lock()
        .expect("state mutex")
        .pending_offers
        .insert(session_id, offer_tx);
    let mut w = Writer::new(msg::SESSION_OFFER);
    w.fixed(&session_id);
    w.str(account_id);
    w.u64(1);
    w.capabilities(&granted);
    w.bool(shared.require_privacy_lock);
    // Remaining server lease (A-06); 0 = already expired, the
    // agent refuses the offer instead of minting a fresh lease.
    w.u64(shared.lease_remaining_ms(session_id).unwrap_or(0));
    if send_qfct(&agent_conn.control_send, w.finish())
        .await
        .is_err()
    {
        shared.teardown_session(session_id, "agent_control_gone");
        return Err(ServerError::DeviceOffline);
    }
    let reply = match tokio::time::timeout(shared.offer_timeout, offer_rx).await {
        Ok(Ok(reply)) => reply,
        _ => {
            shared.teardown_session(session_id, "offer_timeout");
            return Err(ServerError::Timeout);
        }
    };
    if !reply.accepted {
        shared.teardown_session(session_id, "agent_rejected");
        return Err(ServerError::AgentRejected);
    }
    let displays = if reply.displays.is_empty() {
        shared
            .inner
            .lock()
            .expect("state mutex")
            .devices
            .get(device_id)
            .map(|d| d.displays.clone())
            .unwrap_or_default()
    } else {
        // Remember the agent's current displays for list queries.
        let mut inner = shared.inner.lock_recover();
        if let Some(device) = inner.devices.get_mut(device_id) {
            device.displays = reply.displays.clone();
        }
        reply.displays
    };
    if displays.is_empty() {
        shared.teardown_session(session_id, "agent_no_displays");
        return Err(ServerError::AgentRejected);
    }

    // Take both sides' channel receivers and start the relay.
    let (mut controller_receivers, mut agent_receivers) = match (
        controller_conn.take_receivers(shared.channel_timeout).await,
        agent_conn.take_receivers(shared.channel_timeout).await,
    ) {
        (Some(c), Some(a)) => (c, a),
        (controller_taken, agent_taken) => {
            // Return whichever side was taken (drained) so its pool
            // is not permanently short a receiver set.
            if let Some(mut receivers) = controller_taken {
                for recv in &mut receivers {
                    recv.drain().await;
                }
                controller_conn.return_receivers(receivers).await;
            }
            if let Some(mut receivers) = agent_taken {
                for recv in &mut receivers {
                    recv.drain().await;
                }
                agent_conn.return_receivers(receivers).await;
            }
            shared.teardown_session(session_id, "channel_setup_timeout");
            return Err(ServerError::Timeout);
        }
    };
    // From here the supervisor owns draining and release; teardown
    // only marks Closing until it finishes.
    if !shared.claim_relay(session_id) {
        // Revoked/closed while offer or channel setup awaited
        // (A-01): never start the relay or send OPEN_OK.
        for recv in controller_receivers
            .iter_mut()
            .chain(agent_receivers.iter_mut())
        {
            recv.drain().await;
        }
        controller_conn.return_receivers(controller_receivers).await;
        agent_conn.return_receivers(agent_receivers).await;
        shared.teardown_session(session_id, "revoked_during_offer");
        return Err(ServerError::Revoked);
    }
    // Drop anything queued before this (re)connection: stale
    // old-generation frames/input must never enter the new relay
    // (P0-11). The agent sends nothing until the fresh handshake
    // authorizes it, and the controller waits for the OK below.
    for recv in controller_receivers
        .iter_mut()
        .chain(agent_receivers.iter_mut())
    {
        recv.drain().await;
    }
    spawn_relay_supervisor(
        Arc::clone(shared),
        session_id,
        Arc::clone(controller_conn),
        Arc::clone(&agent_conn),
        controller_receivers,
        agent_receivers,
        cancel_rx,
    );

    let mut w = Writer::new(msg::OPEN_OK);
    w.str(device_id);
    w.fixed(&session_id);
    w.u64(1);
    wire::write_credential(&mut w, &credential);
    w.bytes(&device_public_key);
    w.displays(&displays);
    w.fixed(&recovery_token);
    if send_qfct(&controller_conn.control_send, w.finish())
        .await
        .is_err()
    {
        shared.teardown_session(session_id, "controller_gone");
        return Err(ServerError::Transport("controller control closed".into()));
    }
    shared.log(
        "session_started",
        &format!("account={account_id} device={device_id}"),
    );
    Ok(())
}

fn recover_ok_message(
    device_id: &str,
    session_id: &[u8; 16],
    generation: u64,
    credential: &IssuedAuthorization,
    device_public_key: &[u8],
    displays: &[DisplayInfo],
    recovery_token: &[u8; 16],
) -> Vec<u8> {
    let mut w = Writer::new(msg::RECOVER_OK);
    w.str(device_id);
    w.fixed(session_id);
    w.u64(generation);
    wire::write_credential(&mut w, credential);
    w.bytes(device_public_key);
    w.displays(displays);
    w.fixed(recovery_token);
    w.finish()
}

/// Recover a transport-lost session (P0-11). The controller has
/// re-authenticated on a fresh connection; the recovery token
/// proves it held the session. On success the SAME session_id
/// continues at generation+1 (exactly one advance — the token is
/// consumed and rotated, so a duplicate presentation can never
/// advance it again), with a fresh short-term credential binding
/// the new generation and exactly the originally granted
/// capabilities. The agent is re-offered the session at the new
/// generation and must re-authenticate via the protocol handshake
/// before any traffic flows; unconfirmed operations from the old
/// generation were dropped at transport loss and are never
/// replayed. Re-presenting the just-consumed token on the
/// connection that completed that recovery replays the same
/// RECOVER_OK and does not offer, rotate, or advance again. Any
/// other connection is refused: that presentation must not open
/// a second recovery. A Closed (tombstoned) or unknown session
/// id is refused SESSION_EXPIRED: recovery after close must open
/// a new session.
async fn recover_session(
    shared: &Arc<Shared>,
    controller_conn: &Arc<ConnState>,
    account_id: &str,
    session_id: [u8; 16],
    token: [u8; 16],
) -> Result<()> {
    if let Some(active_id) = *controller_conn.active_session.lock_recover() {
        // This connection already hosts a session. Recovering a
        // different id would bind two sessions to one connection.
        // The same id may be a lost-ack resend of the recovery
        // that bound it; that case is decided under the state
        // lock (idempotent RECOVER_OK, no second recovery).
        if active_id != session_id {
            return Err(ServerError::DeviceBusy);
        }
    }
    if controller_conn.pool_broken() {
        return Err(ServerError::Transport(
            "controller channel receiver pool incomplete; reconnect".into(),
        ));
    }
    // B-08: recovery of a closed/unknown session is a permanent
    // recovery denial (must open a new session), not a generic
    // expiry the caller might retry as recovery.
    let expired =
        || ServerError::RecoveryDenied("session is closed or unknown; open a new session".into());

    // Validate and advance atomically: exactly one generation step
    // per consumed token. The lock ends before any await. This is
    // a single-pass block: `loop` exists only so a replay can
    // `break` with the frame while every other path returns.
    #[allow(clippy::never_loop)]
    let prep = loop {
        let mut inner = shared.inner.lock_recover();
        if inner.closed_sessions.contains(&session_id) {
            return Err(expired());
        }
        let Some(session) = inner.sessions.get(&session_id) else {
            return Err(expired());
        };
        if session.account_id != account_id {
            return Err(ServerError::RecoveryDenied(
                "session belongs to a different account".into(),
            ));
        }
        if session.consumed_token == Some(token) {
            let same_conn = Arc::ptr_eq(&session.controller_conn, controller_conn);
            if session.phase == SessionPhase::Active && same_conn {
                // A2-4: idempotent replay is not a free pass.
                // Phase is checked above; revocation, lease and
                // authorizer coverage are re-checked here, in
                // the fresh-recovery order, before any cached
                // RECOVER_OK is replayed. A session revoked,
                // expired or de-authorized since the recovery
                // completed must not be handed its credential
                // and rotated token again.
                if inner.revoked_accounts.contains(account_id)
                    || inner.device_revoked(&session.device_id)
                {
                    drop(inner);
                    shared.teardown_session(session_id, "revoked_before_recovery_replay");
                    return Err(ServerError::Revoked);
                }
                if Instant::now() >= session.lease_deadline {
                    drop(inner);
                    shared.teardown_session(session_id, "recovery_replay_lease_expired");
                    return Err(ServerError::Protocol {
                        code: "LEASE_EXPIRED",
                        detail: "session lease expired during recovery".into(),
                    });
                }
                let covered = shared
                    .authorizer
                    .authorize(account_id, &session.device_id)
                    .is_some_and(|ceiling| session.granted.iter().all(|c| ceiling.contains(c)));
                if !covered {
                    drop(inner);
                    shared.teardown_session(session_id, "authorization_narrowed");
                    return Err(ServerError::RecoveryDenied(
                        "authorization no longer covers session".into(),
                    ));
                }
                if let Some(receipt) = session.recovery_receipt.clone() {
                    // Lost-ack resend: the generation already
                    // advanced exactly once. Replay that RECOVER_OK.
                    // Do not offer the agent, rotate the token, or
                    // take the channel receivers again. The frame
                    // is built here so the mutex is gone before
                    // the send awaits.
                    let device_id = session.device_id.clone();
                    let generation = session.generation;
                    let new_token = session.recovery_token;
                    let frame = recover_ok_message(
                        &device_id,
                        &session_id,
                        generation,
                        &receipt.credential,
                        &receipt.device_public_key,
                        &receipt.displays,
                        &new_token,
                    );
                    break RecoveryPrep::Replay {
                        frame,
                        device_id,
                        generation,
                    };
                }
                // Consumed, but RECOVER_OK is not assembled yet
                // (the offer is still in flight on this
                // connection). Retryable: that in-flight attempt
                // is the one recovery, not a terminal denial.
                return Err(ServerError::DeviceBusy);
            }
            // Any other connection, or a session that is no
            // longer the active recovery: do not open a second
            // recovery and do not advance generation again.
            // B-09: this is terminal, not a retryable busy.
            return Err(ServerError::RecoveryDenied(
                "recovery token already consumed; session already recovered".into(),
            ));
        }
        if session.phase != SessionPhase::TransportLost {
            // Still Active with the current (unconsumed) token:
            // transport loss may not have parked yet — genuinely
            // retryable. Any other token/state is terminal.
            if session.recovery_token == token {
                return Err(ServerError::DeviceBusy);
            }
            return Err(ServerError::RecoveryDenied(
                "session is not awaiting recovery".into(),
            ));
        }
        if session.recovery_token != token {
            return Err(ServerError::RecoveryDenied(
                "recovery token does not match".into(),
            ));
        }
        if session.agent_conn.pool_broken() {
            // Checked before the token is consumed / generation
            // advances: recovery can never relay on this agent
            // connection again (A-15).
            drop(inner);
            shared.teardown_session(session_id, "agent_channel_pool_broken");
            return Err(ServerError::DeviceOffline);
        }
        if inner.revoked_accounts.contains(account_id) || inner.device_revoked(&session.device_id) {
            drop(inner);
            shared.teardown_session(session_id, "revoked_before_recovery");
            return Err(ServerError::Revoked);
        }
        if Instant::now() >= session.lease_deadline {
            drop(inner);
            shared.teardown_session(session_id, "recovery_lease_expired");
            // §11 priority: lease expiry during recovery is
            // LEASE_EXPIRED, not RECOVERY_DENIED/SESSION_EXPIRED.
            return Err(ServerError::Protocol {
                code: "LEASE_EXPIRED",
                detail: "session lease expired during recovery".into(),
            });
        }
        // Recovery is not a new authorization: the authorizer
        // must still cover every originally granted capability.
        let ceiling = shared
            .authorizer
            .authorize(account_id, &session.device_id)
            .ok_or_else(|| {
                ServerError::RecoveryDenied("authorization no longer covers session".into())
            })?;
        if !session.granted.iter().all(|c| ceiling.contains(c)) {
            drop(inner);
            shared.teardown_session(session_id, "authorization_narrowed");
            return Err(ServerError::RecoveryDenied(
                "authorization narrowed since session open".into(),
            ));
        }
        let device = inner
            .devices
            .get(&session.device_id)
            .filter(|d| d.conn.is_some() && d.last_seen.elapsed() < shared.heartbeat_timeout)
            .ok_or(ServerError::DeviceOffline)?;
        let device_public_key = device.public_key.clone();
        let agent_conn = Arc::clone(&session.agent_conn);
        let device_id = session.device_id.clone();
        let granted = session.granted.clone();
        // Generation exhaustion (A-24): never wrap into a
        // previously used generation; the session must close and
        // a new one open instead.
        let Some(generation) = session.generation.checked_add(1) else {
            drop(inner);
            shared.teardown_session(session_id, "generation_exhausted");
            return Err(expired());
        };
        let new_token = random_challenge().map_err(|e| ServerError::Protocol {
            code: "INTERNAL_ERROR",
            detail: format!("secure random unavailable: {e}"),
        })?;
        // Fresh credential binding the new generation.
        let now = now_unix_ms();
        let payload = AuthorizationPayloadV1 {
            issuer: shared.issuer_id.clone(),
            kid: shared.issuer_kid.clone(),
            account_id: account_id.to_owned(),
            device_id: device_id.clone(),
            session_id,
            generation,
            capabilities: granted.clone(),
            issued_at_ms: now,
            not_before_ms: now,
            expires_at_ms: now + CONNECT_CREDENTIAL_MAX_MS,
            credential_id: random_challenge().map_err(|e| ServerError::Protocol {
                code: "INTERNAL_ERROR",
                detail: format!("secure random unavailable: {e}"),
            })?,
            has_unknown_security_field: false,
        };
        let issued = IssuedAuthorization::issue(payload, &shared.issuer_signing_key)
            .map_err(|e| ServerError::protocol(e.reason()))?;
        let verified = verify_issued_authorization(
            &issued,
            &shared.issuer_signing_key.verifying_key(),
            now,
            &mut inner.credential_registry,
        )
        .map_err(|e| ServerError::protocol(e.reason()))?;
        let snapshot = AuthorizationSnapshot::verified(&verified)
            .map_err(|e| ServerError::protocol(e.reason()))?;
        let session = inner
            .sessions
            .get_mut(&session_id)
            .expect("validated above");
        session.generation = generation;
        session.snapshot = snapshot;
        session.consumed_token = Some(token);
        session.recovery_token = new_token;
        session.phase = SessionPhase::Active;
        session.lease_deadline = Instant::now() + shared.lease_duration;
        session.controller_conn = Arc::clone(controller_conn);
        let (cancel_tx, cancel_rx) = watch::channel(None);
        session.cancel = cancel_tx;
        *controller_conn.active_session.lock_recover() = Some(session_id);
        break RecoveryPrep::Fresh(Box::new(FreshRecovery {
            agent_conn,
            device_id,
            granted,
            generation,
            credential: issued,
            device_public_key,
            cancel_rx,
            new_token,
        }));
    };
    let (
        agent_conn,
        device_id,
        granted,
        generation,
        credential,
        device_public_key,
        cancel_rx,
        new_token,
    ) = match prep {
        RecoveryPrep::Replay {
            frame,
            device_id,
            generation,
        } => {
            if send_qfct(&controller_conn.control_send, frame)
                .await
                .is_err()
            {
                // The live recovery stays up. A failed extra
                // send means this connection is dying; the
                // control loop parks the session. Tearing it
                // down here would turn a lost ack into a
                // permanent close.
                return Err(ServerError::Transport("controller control closed".into()));
            }
            shared.log(
                "session_recovery_replayed",
                &format!("account={account_id} device={device_id} generation={generation}"),
            );
            return Ok(());
        }
        RecoveryPrep::Fresh(fresh) => (
            fresh.agent_conn,
            fresh.device_id,
            fresh.granted,
            fresh.generation,
            fresh.credential,
            fresh.device_public_key,
            fresh.cancel_rx,
            fresh.new_token,
        ),
    };

    // Re-offer to the agent at the new generation; it must accept
    // and re-authenticate (handshake) before traffic flows. Any
    // failure here is permanent for this session: it closes and
    // the controller must open a new one.
    let (offer_tx, offer_rx) = oneshot::channel::<OfferReply>();
    shared
        .inner
        .lock()
        .expect("state mutex")
        .pending_offers
        .insert(session_id, offer_tx);
    let mut w = Writer::new(msg::SESSION_OFFER);
    w.fixed(&session_id);
    w.str(account_id);
    w.u64(generation);
    w.capabilities(&granted);
    w.bool(shared.require_privacy_lock);
    w.u64(shared.lease_remaining_ms(session_id).unwrap_or(0));
    if send_qfct(&agent_conn.control_send, w.finish())
        .await
        .is_err()
    {
        shared.teardown_session(session_id, "recovery_offer_undeliverable");
        return Err(ServerError::RecoveryDenied(
            "recovery offer undeliverable; session closed".into(),
        ));
    }
    let reply = match tokio::time::timeout(shared.offer_timeout, offer_rx).await {
        Ok(Ok(reply)) => reply,
        _ => {
            shared.teardown_session(session_id, "recovery_offer_timeout");
            return Err(ServerError::RecoveryDenied(
                "recovery offer timed out; session closed".into(),
            ));
        }
    };
    if !reply.accepted {
        shared.teardown_session(session_id, "recovery_agent_rejected");
        return Err(ServerError::RecoveryDenied(
            "agent refused recovery; session closed".into(),
        ));
    }
    let displays = if reply.displays.is_empty() {
        shared
            .inner
            .lock()
            .expect("state mutex")
            .devices
            .get(&device_id)
            .map(|d| d.displays.clone())
            .unwrap_or_default()
    } else {
        reply.displays
    };
    if displays.is_empty() {
        shared.teardown_session(session_id, "recovery_agent_no_displays");
        return Err(ServerError::RecoveryDenied(
            "agent reported no displays on recovery; session closed".into(),
        ));
    }

    let (mut controller_receivers, mut agent_receivers) = match (
        controller_conn.take_receivers(shared.channel_timeout).await,
        agent_conn.take_receivers(shared.channel_timeout).await,
    ) {
        (Some(c), Some(a)) => (c, a),
        (controller_taken, agent_taken) => {
            if let Some(mut receivers) = controller_taken {
                for recv in &mut receivers {
                    recv.drain().await;
                }
                controller_conn.return_receivers(receivers).await;
            }
            if let Some(mut receivers) = agent_taken {
                for recv in &mut receivers {
                    recv.drain().await;
                }
                agent_conn.return_receivers(receivers).await;
            }
            shared.teardown_session(session_id, "recovery_channel_setup_timeout");
            return Err(ServerError::RecoveryDenied(
                "recovery channel setup timed out; session closed".into(),
            ));
        }
    };
    if !shared.claim_relay(session_id) {
        // Revoked/closed while offer or channel setup awaited
        // (A-01): never start the relay or send OPEN_OK.
        for recv in controller_receivers
            .iter_mut()
            .chain(agent_receivers.iter_mut())
        {
            recv.drain().await;
        }
        controller_conn.return_receivers(controller_receivers).await;
        agent_conn.return_receivers(agent_receivers).await;
        shared.teardown_session(session_id, "revoked_during_offer");
        return Err(ServerError::Revoked);
    }
    // Drop anything queued before this (re)connection: stale
    // old-generation frames/input must never enter the new relay
    // (P0-11). The agent sends nothing until the fresh handshake
    // authorizes it, and the controller waits for the OK below.
    for recv in controller_receivers
        .iter_mut()
        .chain(agent_receivers.iter_mut())
    {
        recv.drain().await;
    }
    spawn_relay_supervisor(
        Arc::clone(shared),
        session_id,
        Arc::clone(controller_conn),
        Arc::clone(&agent_conn),
        controller_receivers,
        agent_receivers,
        cancel_rx,
    );

    // Remember the OK before sending it, so a resend of this
    // token on the same connection can replay it without
    // applying the recovery again. A session that disappeared
    // or moved on is not remembered; the OK for this attempt
    // is still delivered.
    {
        let mut inner = shared.inner.lock_recover();
        if let Some(session) = inner.sessions.get_mut(&session_id) {
            if session.phase == SessionPhase::Active
                && Arc::ptr_eq(&session.controller_conn, controller_conn)
                && session.generation == generation
                && session.recovery_token == new_token
            {
                session.recovery_receipt = Some(RecoveryReceipt {
                    credential: credential.clone(),
                    device_public_key: device_public_key.clone(),
                    displays: displays.clone(),
                });
            }
        }
    }
    let frame = recover_ok_message(
        &device_id,
        &session_id,
        generation,
        &credential,
        &device_public_key,
        &displays,
        &new_token,
    );
    if send_qfct(&controller_conn.control_send, frame)
        .await
        .is_err()
    {
        shared.teardown_session(session_id, "recovery_controller_gone");
        return Err(ServerError::Transport("controller control closed".into()));
    }
    shared.log(
        "session_recovered",
        &format!("account={account_id} device={device_id} generation={generation}"),
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_relay_supervisor(
    shared: Arc<Shared>,
    session_id: [u8; 16],
    controller_conn: Arc<ConnState>,
    agent_conn: Arc<ConnState>,
    controller_receivers: [ChannelReceiver; 3],
    agent_receivers: [ChannelReceiver; 3],
    cancel_rx: watch::Receiver<Option<String>>,
) {
    tokio::spawn(async move {
        let bucket = Arc::new(
            TokenBucket::new((shared.bandwidth > 0).then_some(shared.bandwidth))
                .with_parent(Arc::clone(&shared.global_bucket)),
        );
        let relay_mode = shared.relay_mode;
        let mut tasks = tokio::task::JoinSet::new();
        // Relay tasks report (side, index, receiver) back for return.
        let mut controller_receivers = controller_receivers.into_iter();
        let mut agent_receivers = agent_receivers.into_iter();
        for index in 0..3 {
            let cancel = cancel_rx.clone();
            let bucket_up = Arc::clone(&bucket);
            let recv = controller_receivers.next().expect("3 receivers");
            let send = agent_conn.sender(index);
            let kind = [ChannelKind::Desktop, ChannelKind::Input, ChannelKind::File][index];
            tasks.spawn(async move {
                let (recv, _, outcome) =
                    relay_direction(recv, send, bucket_up, kind, relay_mode, cancel_bool(cancel))
                        .await;
                (0usize, index, recv, outcome)
            });
            let cancel = cancel_rx.clone();
            let bucket_down = Arc::clone(&bucket);
            let recv = agent_receivers.next().expect("3 receivers");
            let send = controller_conn.sender(index);
            let kind = [ChannelKind::Desktop, ChannelKind::Input, ChannelKind::File][index];
            tasks.spawn(async move {
                let (recv, _, outcome) = relay_direction(
                    recv,
                    send,
                    bucket_down,
                    kind,
                    relay_mode,
                    cancel_bool(cancel),
                )
                .await;
                (1usize, index, recv, outcome)
            });
        }

        let mut cancel_wait = cancel_rx.clone();
        let reason = tokio::select! {
            _ = cancel_wait.changed() => {
                cancel_wait.borrow().clone().unwrap_or_else(|| "cancelled".into())
            }
            _ = tokio::time::sleep(shared.session_max_duration) => {
                shared.teardown_session(session_id, "max_duration");
                "max_duration".to_owned()
            }
            joined = tasks.join_next() => {
                // One direction ended on its own (channel closed or
                // an explicit mode mismatch). Put its receiver back
                // into the collection below via a marker task. A
                // controller-side end is transport loss (recoverable,
                // P0-11); an agent-side end closes the session. A
                // mode mismatch is never recoverable: the session is
                // closed with that reason so both ends see it,
                // instead of the relay swallowing the bytes.
                // Which peer vanished is decided by side AND
                // outcome: a controller disappearance ends the
                // controller-to-agent direction by recv EOF, but
                // ends the agent-to-controller direction by send
                // failure (desktop frames keep flowing into a dead
                // transport). Reading the latter as an
                // agent-initiated close released recoverable
                // sessions instead of parking them (CI flake).
                // A cancelled direction means the decision was
                // already taken; never override it here.
                let mut decision = RelayDecision::AgentClosed;
                if let Some(Ok((side, index, recv, outcome))) = joined {
                    decision = relay_decision(side, outcome);
                    tasks.spawn(async move { (side, index, recv, outcome) });
                }
                match decision {
                    RelayDecision::ModeMismatch => {
                        shared.teardown_session(session_id, "relay_mode_mismatch");
                        "relay_mode_mismatch".to_owned()
                    }
                    RelayDecision::AlreadyDecided => cancel_rx
                        .borrow()
                        .clone()
                        .unwrap_or_else(|| "cancelled".into()),
                    RelayDecision::ControllerLost => {
                        shared.transport_lost_session(session_id);
                        "controller_transport_lost".to_owned()
                    }
                    RelayDecision::AgentClosed => {
                        shared.teardown_session(session_id, "channel_closed");
                        "channel_closed".to_owned()
                    }
                }
            }
        };

        // Logical close is decided; physical draining starts now.
        // Busy markers stay set until release_session below.
        shared.mark_draining(session_id);
        // P1-02 QoS evidence per session: per-class bytes/waits.
        let qos = bucket.stats();
        shared.log(
            "session_qos",
            &format!(
                "bytes_priority={} bytes_media={} bytes_file={} waits_priority={} waits_media={} waits_file={} wait_ms_priority={}",
                qos.bytes[0], qos.bytes[1], qos.bytes[2], qos.waits[0], qos.waits[1],
                qos.waits[2], qos.wait_ms[0]
            ),
        );

        // Collect every receiver back (relay tasks observe cancel).
        let mut controller_back: [Option<ChannelReceiver>; 3] = [None, None, None];
        let mut agent_back: [Option<ChannelReceiver>; 3] = [None, None, None];
        while let Some(joined) = tasks.join_next().await {
            if let Ok((side, index, recv, _outcome)) = joined {
                if side == 0 {
                    controller_back[index] = Some(recv);
                } else {
                    agent_back[index] = Some(recv);
                }
            }
        }
        // Drain stale queued messages and clear pending sends so
        // nothing leaks into the next session on these channels.
        for index in 0..3 {
            if let Some(recv) = &mut controller_back[index] {
                recv.drain().await;
            }
            if let Some(recv) = &mut agent_back[index] {
                recv.drain().await;
            }
        }
        for index in 0..3 {
            controller_conn.sender(index).clear_pending();
            agent_conn.sender(index).clear_pending();
        }
        // P0-08/A-15: a receiver ended by EOF/violation is never
        // pooled for the next session, but its live siblings
        // still return (return_receivers latches pool_broken for
        // the ended one and never overwrites an occupied slot).
        // The old all-or-nothing return discarded live receivers
        // and left the pool silently short.
        for (conn, back) in [
            (&controller_conn, &mut controller_back),
            (&agent_conn, &mut agent_back),
        ] {
            if back.iter().all(|r| r.is_some()) {
                conn.return_receivers([
                    back[0].take().expect("checked"),
                    back[1].take().expect("checked"),
                    back[2].take().expect("checked"),
                ])
                .await;
            } else {
                // A relay task panicked and its receiver is gone:
                // the pool can never be whole again on this conn.
                conn.pool_broken
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        if shared.is_recoverable(session_id) {
            // Controller transport lost (P0-11): park the session
            // for recovery until its lease deadline. The agent is
            // told SESSION_TRANSPORT_LOST (drop unconfirmed input,
            // release keys, retain state) — never SESSION_CLOSED,
            // and the device stays busy.
            if !shared.park_and_notify(session_id).await
                && shared
                    .inner
                    .lock()
                    .expect("state mutex")
                    .sessions
                    .get(&session_id)
                    .is_some_and(|s| s.phase != SessionPhase::TransportLost)
            {
                // Parking itself was refused (decision changed
                // during drain): release. A park whose notice
                // failed was already torn down by park_and_notify.
                shared.release_session(session_id);
            }
            return;
        }

        // Notify both ends (best effort) before release, so
        // SESSION_CLOSED is queued ahead of any next session's
        // control traffic on these connections.
        // A-10: bind to session+generation (generation read
        // before release; absent only if already released).
        let generation = shared
            .inner
            .lock()
            .expect("state mutex")
            .sessions
            .get(&session_id)
            .map(|s| s.generation);
        for conn in [&controller_conn, &agent_conn] {
            let bytes = wire::session_closed_message(&reason, Some(session_id), generation);
            // Bounded: a full control queue must not park the
            // supervisor (and the busy markers it releases).
            let _ = tokio::time::timeout(
                shared.channel_timeout,
                send_qfct(&conn.control_send, bytes.clone()),
            )
            .await;
        }

        // Released: only now may the device be reported available
        // and a new session admitted.
        shared.release_session(session_id);
    });
}

/// Supervisor verdict from the first relay direction to end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayDecision {
    ModeMismatch,
    AlreadyDecided,
    ControllerLost,
    AgentClosed,
}

/// Side 0 is controller-to-agent, side 1 agent-to-controller.
/// The peer that vanished is the receiver-closer on its own
/// direction, or the send target on the opposite direction.
fn relay_decision(side: usize, outcome: RelayOutcome) -> RelayDecision {
    match (side, outcome) {
        (_, RelayOutcome::ModeMismatch) => RelayDecision::ModeMismatch,
        (_, RelayOutcome::Cancelled) => RelayDecision::AlreadyDecided,
        (0, RelayOutcome::RecvClosed) | (1, RelayOutcome::SendFailed) => {
            RelayDecision::ControllerLost
        }
        _ => RelayDecision::AgentClosed,
    }
}

/// Adapt the reason-carrying cancel watch to the relay's bool watch.
fn cancel_bool(mut source: watch::Receiver<Option<String>>) -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(source.borrow().is_some());
    tokio::spawn(async move {
        while source.changed().await.is_ok() {
            if source.borrow().is_some() {
                let _ = tx.send(true);
                break;
            }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::AllowlistAuthorizer;
    use qfcore_session::SessionConfig;

    fn test_handle(bandwidth: u64) -> ServerHandle {
        let mut authorizer = AllowlistAuthorizer::new();
        authorizer.allow("alice", "dev-1", &[Capability::ViewDesktop]);
        let mut config = ServerConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            TestTls::generate().expect("test tls"),
            SigningKey::from_bytes(&[7u8; 32]),
            Arc::new(authorizer),
        );
        config.allow_dev_self_assert = true; // A1-1 dev self-assert opt-in (debug, unpinned)
        config.session_bandwidth_bytes_per_sec = bandwidth;
        Server::start_detached(config).expect("detached server")
    }

    #[test]
    fn every_wire_code_is_catalogued_with_retryability() {
        // B-02/B-03: every ServerError wire code is in the product
        // catalog and has a registry retryability verdict, so the
        // controller never collapses TIMEOUT/TRANSPORT/CONFIG.
        let catalog = qfcore_protocol::product::error_code_catalog();
        let errors = [
            ServerError::DeviceOffline,
            ServerError::Unauthorized,
            ServerError::DeviceBusy,
            ServerError::AgentRejected,
            ServerError::Timeout,
            ServerError::Revoked,
            ServerError::RegistrationDenied("x".into()),
            ServerError::protocol("x"),
            ServerError::Transport("x".into()),
            ServerError::Config("x".into()),
            ServerError::RecoveryDenied("x".into()),
            ServerError::Remote {
                code: "FILE_POLICY".into(),
                detail: "x".into(),
            },
        ];
        for err in &errors {
            assert!(
                catalog.contains(&err.code()),
                "{} not catalogued",
                err.code()
            );
            assert!(
                qfcore_protocol::contract::wire_error_retryable(err.code()).is_some(),
                "{} missing retryability",
                err.code()
            );
        }
        assert_eq!(
            qfcore_protocol::contract::wire_error_retryable(ServerError::Timeout.code()),
            Some(true)
        );
        assert_eq!(
            qfcore_protocol::contract::wire_error_retryable(ServerError::Config("x".into()).code()),
            Some(false)
        );
        // B-08/B-09/B-13: recovery denial is terminal; unknown
        // peer code contained identically to the controller.
        assert_eq!(
            ServerError::RecoveryDenied("x".into()).code(),
            "RECOVERY_DENIED"
        );
        assert_eq!(
            qfcore_protocol::contract::wire_error_retryable("RECOVERY_DENIED"),
            Some(false)
        );
        assert_eq!(
            ServerError::Remote {
                code: "FILE_POLICY".into(),
                detail: "x".into()
            }
            .code(),
            "POLICY_DENIED"
        );
    }

    #[tokio::test]
    async fn health_metrics_and_redacted_bundle() {
        let handle = test_handle(0);
        let health = handle.health_snapshot();
        assert_eq!(health.component, "server");
        assert!(!health.version.is_empty());
        assert_eq!(health.sessions_active, 0);
        assert_eq!(health.metrics.connections_total, 0);
        let bundle = handle.diagnostic_bundle();
        assert!(bundle.contains("\"bundle\":\"qfcore-diagnostic-v1\""));
        assert!(bundle.contains("\"issuer_id\""));
        // Signing-key material (seed 0x07) must never appear.
        assert!(!bundle.contains("0707070707070707"));
        handle.shutdown();
    }

    fn insert_session(
        handle: &ServerHandle,
        relay_started: bool,
    ) -> (
        [u8; 16],
        Arc<ConnState>,
        Arc<ConnState>,
        Session,
        Session,
        Session,
        Session,
    ) {
        let (agent_peer, agent_server) = Session::pair_memory(SessionConfig::default());
        let (controller_peer, controller_server) = Session::pair_memory(SessionConfig::default());
        let (agent_conn, _agent_control) = conn_state(&agent_server).expect("agent conn");
        let (controller_conn, _controller_control) =
            conn_state(&controller_server).expect("controller conn");
        let session_id = [9u8; 16];
        let (cancel_tx, _cancel_rx) = watch::channel(None);
        let mut inner = handle.shared.inner.lock_recover();
        inner.devices.insert(
            "dev-1".into(),
            DeviceRecord {
                name: "Desk".into(),
                platform: "test".into(),
                capabilities: vec![Capability::ViewDesktop],
                displays: Vec::new(),
                kid: [0u8; 32],
                public_key: Vec::new(),
                last_seen: Instant::now(),
                conn_id: 1,
                conn: Some(Arc::clone(&agent_conn)),
                busy_session: Some(session_id),
                durable: true,
            },
        );
        inner.sessions.insert(
            session_id,
            SessionRecord {
                device_id: "dev-1".into(),
                account_id: "alice".into(),
                snapshot: AuthorizationSnapshot::synthetic(
                    "alice",
                    "dev-1",
                    session_id,
                    1,
                    &[Capability::ViewDesktop],
                    [1u8; 16],
                    0,
                    u64::MAX,
                )
                .expect("snapshot"),
                cancel: cancel_tx,
                started: Instant::now(),
                generation: 1,
                lease_deadline: Instant::now() + Duration::from_secs(30),
                agent_conn: Arc::clone(&agent_conn),
                controller_conn: Arc::clone(&controller_conn),
                phase: SessionPhase::Active,
                granted: vec![Capability::ViewDesktop],
                recovery_token: [3u8; 16],
                consumed_token: None,
                recovery_receipt: None,
                recoverable: false,
                relay_started,
            },
        );
        *agent_conn.active_session.lock_recover() = Some(session_id);
        *controller_conn.active_session.lock_recover() = Some(session_id);
        drop(inner);
        (
            session_id,
            agent_conn,
            controller_conn,
            agent_peer,
            controller_peer,
            agent_server,
            controller_server,
        )
    }

    #[tokio::test]
    async fn revoke_during_offer_never_starts_relay() {
        // A-01: revocation landing after the offer reply but
        // before relay start must refuse the relay claim.
        let handle = test_handle(0);
        let (session_id, ..) = insert_session(&handle, false);
        handle
            .shared
            .inner
            .lock()
            .expect("state mutex")
            .revoked_devices
            .insert("dev-1".into());
        assert!(!handle.shared.claim_relay(session_id));
        let inner = handle.shared.inner.lock_recover();
        assert!(!inner.sessions[&session_id].relay_started);
    }

    #[tokio::test]
    async fn teardown_before_relay_releases_immediately() {
        let handle = test_handle(0);
        let (session_id, ..) = insert_session(&handle, false);
        handle.shared.teardown_session(session_id, "test");
        assert_eq!(handle.active_sessions(), 0);
        assert!(!handle.list_devices()[0].busy);
    }

    #[tokio::test]
    async fn draining_session_still_busy_until_released() {
        // Tiny bandwidth: relaying one 100 kB file message takes
        // ~1 s in the token bucket, giving a real draining window.
        let handle = test_handle(50_000);
        let (session_id, agent_conn, controller_conn, _agent_peer, controller_peer, _as, _cs) =
            insert_session(&handle, true);
        let cancel_rx = handle
            .shared
            .inner
            .lock()
            .expect("state mutex")
            .sessions
            .get(&session_id)
            .expect("session")
            .cancel
            .subscribe();
        let controller_receivers = controller_conn
            .take_receivers(Duration::from_secs(1))
            .await
            .expect("controller receivers");
        let agent_receivers = agent_conn
            .take_receivers(Duration::from_secs(1))
            .await
            .expect("agent receivers");
        spawn_relay_supervisor(
            Arc::clone(&handle.shared),
            session_id,
            Arc::clone(&controller_conn),
            Arc::clone(&agent_conn),
            controller_receivers,
            agent_receivers,
            cancel_rx,
        );
        // Queue a large file message into the relay.
        controller_peer
            .sender(ChannelKind::File)
            .send_qfct({
                let mut w = qfcore_session::wire::Writer::new(17);
                let payload = vec![7u8; 99_990];
                w.bytes(&payload);
                w.finish()
            })
            .await
            .expect("queue file message");
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Logical close: immediate, but the device must stay busy
        // and a new session must be refused while draining.
        handle.shared.teardown_session(session_id, "test_close");
        assert_eq!(handle.active_sessions(), 1, "not yet Released");
        assert!(
            handle.list_devices()[0].busy,
            "draining device must not be reported available"
        );
        let (_peer2, server2) = Session::pair_memory(SessionConfig::default());
        let (controller2, _control2) = conn_state(&server2).expect("controller2 conn");
        let err = open_session(
            &handle.shared,
            &controller2,
            "alice",
            "dev-1",
            &[Capability::ViewDesktop],
        )
        .await
        .expect_err("new session during drain must be refused");
        assert_eq!(err.code(), "DEVICE_BUSY");

        // After the supervisor drains and releases, busy clears.
        for _ in 0..100 {
            if handle.active_sessions() == 0 && !handle.list_devices()[0].busy {
                handle.shutdown();
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("session never released after drain");
    }

    #[test]
    fn relay_decision_attributes_vanished_peer() {
        // Controller disappearance: recv EOF on its own
        // direction, send failure on the agent's direction.
        // Both park for recovery; neither is an agent close.
        assert_eq!(
            relay_decision(0, RelayOutcome::RecvClosed),
            RelayDecision::ControllerLost
        );
        assert_eq!(
            relay_decision(1, RelayOutcome::SendFailed),
            RelayDecision::ControllerLost
        );
        assert_eq!(
            relay_decision(1, RelayOutcome::RecvClosed),
            RelayDecision::AgentClosed
        );
        assert_eq!(
            relay_decision(0, RelayOutcome::SendFailed),
            RelayDecision::AgentClosed
        );
        // A cancelled direction never overrides the decision
        // that cancelled it (parking must survive).
        assert_eq!(
            relay_decision(1, RelayOutcome::Cancelled),
            RelayDecision::AlreadyDecided
        );
        assert_eq!(
            relay_decision(0, RelayOutcome::ModeMismatch),
            RelayDecision::ModeMismatch
        );
    }

    #[tokio::test]
    async fn clean_close_overrides_parking_decision() {
        // CI fix8 race: channel closures reach the relay before
        // the queued SESSION_CLOSE reaches the control loop, so
        // transport loss is decided first. The clean close must
        // still win: no parking until lease expiry.
        let handle = test_handle(0);
        let (session_id, _agent_conn, controller_conn, ..) = insert_session(&handle, true);
        handle.shared.transport_lost_session(session_id);
        assert!(handle.shared.is_recoverable(session_id));
        // SESSION_CLOSE arrives during drain: found via the conn
        // even though parking would clear the active marker.
        let found = handle.shared.session_for_conn(&controller_conn, false);
        assert_eq!(found, Some(session_id));
        handle
            .shared
            .teardown_session(session_id, "controller_closed");
        assert!(
            !handle.shared.is_recoverable(session_id),
            "clean close cancels parking; supervisor releases"
        );
        assert!(
            handle.shared.park_recoverable(session_id).is_none(),
            "cancelled parking never parks"
        );
        handle.shutdown();
    }

    #[tokio::test]
    async fn clean_close_after_park_releases_immediately() {
        // SESSION_CLOSE processed only after the supervisor
        // parked the session: marker cleared, but the close must
        // still find and release the session at once.
        let handle = test_handle(0);
        let (session_id, _agent_conn, controller_conn, ..) = insert_session(&handle, true);
        handle.shared.transport_lost_session(session_id);
        assert!(handle.shared.park_recoverable(session_id).is_some());
        assert_eq!(handle.active_sessions(), 1, "parked, device busy");
        assert!(handle.list_devices()[0].busy);
        // A second transport-loss signal must not release it.
        handle.shared.transport_lost_session(session_id);
        assert_eq!(handle.active_sessions(), 1, "still parked");
        let found = handle.shared.session_for_conn(&controller_conn, false);
        assert_eq!(found, Some(session_id));
        handle
            .shared
            .teardown_session(session_id, "controller_closed");
        assert_eq!(handle.active_sessions(), 0, "released at once");
        assert!(!handle.list_devices()[0].busy);
        handle.shutdown();
    }

    #[tokio::test]
    async fn stale_close_cannot_tear_down_a_new_offer_or_recovered_generation() {
        let handle = test_handle(0);
        let (id, agent, controller, ..) = insert_session(&handle, false);
        let shared = &handle.shared;
        let close = |conn: &Arc<ConnState>, agent_side: bool, bytes: Vec<u8>| {
            let (_, reader) = Reader::new(&bytes).unwrap();
            shared.close_from_peer(conn, agent_side, reader);
        };
        let active = || shared.inner.lock_recover().sessions.contains_key(&id);
        let old = wire::session_close_message("lease_expired", [4; 16], 1);
        close(&agent, true, old);
        assert!(active());
        close(
            &controller,
            true,
            wire::session_close_message("wrong side", id, 1),
        );
        assert!(active());
        shared
            .inner
            .lock_recover()
            .sessions
            .get_mut(&id)
            .unwrap()
            .generation = 2;
        close(
            &agent,
            true,
            wire::session_close_message("delayed expiry", id, 1),
        );
        close(
            &controller,
            false,
            wire::session_close_message("delayed close", id, 1),
        );
        let mut incomplete = wire::session_close_message("truncated", id, 2);
        incomplete.pop();
        close(&agent, true, incomplete);
        assert!(active());
        close(
            &controller,
            false,
            wire::session_close_message("closing", id, 2),
        );
        assert!(!active());
        handle.shutdown();
    }

    #[tokio::test]
    async fn legacy_reason_only_close_works_for_a_single_attached_generation() {
        let handle = test_handle(0);
        let (id, agent, ..) = insert_session(&handle, false);
        let mut w = Writer::new(msg::SESSION_CLOSE);
        w.str("closing");
        let bytes = w.finish();
        let (_, reader) = Reader::new(&bytes).unwrap();
        handle.shared.close_from_peer(&agent, true, reader);
        assert!(!handle
            .shared
            .inner
            .lock_recover()
            .sessions
            .contains_key(&id));
        handle.shutdown();
    }

    #[tokio::test]
    async fn session_for_conn_never_guesses_among_parked_sessions() {
        // A-15: one controller connection can accumulate several
        // parked sessions; legacy SESSION_CLOSE has no session id
        // (A-10), so an ambiguous fallback must refuse to guess
        // instead of killing an arbitrary recoverable session.
        let handle = test_handle(0);
        let (session_id, agent_conn, controller_conn, ..) = insert_session(&handle, true);
        handle.shared.transport_lost_session(session_id);
        assert!(handle.shared.park_recoverable(session_id).is_some());
        // Second parked session on the same controller conn.
        let second_id = [10u8; 16];
        {
            let mut inner = handle.shared.inner.lock_recover();
            let (cancel_tx, _cancel_rx) = watch::channel(None);
            inner.sessions.insert(
                second_id,
                SessionRecord {
                    device_id: "dev-2".into(),
                    account_id: "alice".into(),
                    snapshot: AuthorizationSnapshot::synthetic(
                        "alice",
                        "dev-2",
                        second_id,
                        1,
                        &[Capability::ViewDesktop],
                        [2u8; 16],
                        0,
                        u64::MAX,
                    )
                    .expect("snapshot"),
                    cancel: cancel_tx,
                    started: Instant::now(),
                    generation: 1,
                    lease_deadline: Instant::now() + Duration::from_secs(30),
                    agent_conn: Arc::clone(&agent_conn),
                    controller_conn: Arc::clone(&controller_conn),
                    phase: SessionPhase::TransportLost,
                    granted: vec![Capability::ViewDesktop],
                    recovery_token: [4u8; 16],
                    consumed_token: None,
                    recovery_receipt: None,
                    recoverable: false,
                    relay_started: true,
                },
            );
        }
        assert_eq!(
            handle.shared.session_for_conn(&controller_conn, false),
            None,
            "ambiguous parked match must not guess"
        );
        handle
            .shared
            .inner
            .lock()
            .expect("state mutex")
            .sessions
            .remove(&second_id);
        assert_eq!(
            handle.shared.session_for_conn(&controller_conn, false),
            Some(session_id),
            "single parked candidate still resolves"
        );
        handle.shutdown();
    }

    #[tokio::test]
    async fn receiver_pool_never_overwrites_and_latches_ended() {
        // A-15 pool defect: returning a duplicate set must not
        // drop the pooled live receivers; an ended receiver
        // latches pool_broken while live siblings still return.
        let (peer, server_side) = Session::pair_memory(SessionConfig::default());
        let (conn, _control) = conn_state(&server_side).expect("conn");
        let receivers = conn
            .take_receivers(Duration::from_secs(1))
            .await
            .expect("receivers");
        conn.return_receivers(receivers).await;
        // Duplicate return from a different connection's set.
        let (_peer2, server2) = Session::pair_memory(SessionConfig::default());
        let (conn2, _control2) = conn_state(&server2).expect("conn2");
        let dup = conn2
            .take_receivers(Duration::from_secs(1))
            .await
            .expect("dup receivers");
        conn.return_receivers(dup).await;
        assert!(!conn.pool_broken());
        let mut receivers = conn
            .take_receivers(Duration::from_secs(1))
            .await
            .expect("pool intact after duplicate return");
        // Pooled desktop receiver is the original: peer traffic
        // still lands on it.
        peer.sender(ChannelKind::Desktop)
            .send_qfct({
                let mut w = Writer::new(msg::KEYFRAME_REQ);
                w.u32(0);
                w.finish()
            })
            .await
            .expect("send desktop");
        let got = tokio::time::timeout(Duration::from_secs(1), receivers[0].recv())
            .await
            .expect("pooled receiver live")
            .expect("recv ok")
            .expect("message");
        assert_eq!(wire::message_type(&got.payload), Some(msg::KEYFRAME_REQ));
        // End the desktop receiver, then return the set: pool
        // latches broken, input/file slots still fill.
        peer.sender(ChannelKind::Desktop).close();
        let ended = tokio::time::timeout(Duration::from_secs(1), receivers[0].recv())
            .await
            .expect("eof")
            .expect("recv ok");
        assert!(ended.is_none() && receivers[0].is_ended());
        conn.return_receivers(receivers).await;
        assert!(conn.pool_broken(), "ended receiver latches pool");
        assert!(
            conn.take_receivers(Duration::from_secs(5)).await.is_none(),
            "broken pool fails fast, no timeout burn"
        );
        let pool = conn.receivers.lock().await;
        assert!(
            pool[1].is_some() && pool[2].is_some(),
            "live siblings pooled"
        );
    }

    #[tokio::test]
    async fn park_notification_failure_closes_session() {
        // A-15: if SESSION_TRANSPORT_LOST cannot be delivered,
        // the parked session is torn down at once instead of
        // leaving the agent believing it is live until lease
        // expiry.
        let handle = test_handle(0);
        let (session_id, agent_conn, _controller_conn, ..) = insert_session(&handle, true);
        handle.shared.transport_lost_session(session_id);
        assert!(handle.shared.is_recoverable(session_id));
        agent_conn.control_send.close();
        assert!(!handle.shared.park_and_notify(session_id).await);
        assert_eq!(handle.active_sessions(), 0, "parked session closed");
        assert!(!handle.list_devices()[0].busy);
        handle.shutdown();
    }

    #[tokio::test]
    async fn forward_handshake_only_inside_live_session() {
        // A-11: handshake/key frames forward only while the
        // session is Active and the sender is one of its sides.
        let handle = test_handle(0);
        let (session_id, _agent_conn, controller_conn, agent_peer, _cp, _as, _cs) =
            insert_session(&handle, true);
        let mut agent_control = agent_peer
            .take_receiver(ChannelKind::Control)
            .expect("agent control");
        forward_handshake(
            &handle.shared,
            &controller_conn,
            vec![1, 2, 3],
            TAG_HANDSHAKE_FRAME,
        )
        .await;
        let got = tokio::time::timeout(Duration::from_secs(1), agent_control.recv())
            .await
            .expect("active forward")
            .expect("recv ok")
            .expect("message");
        assert_eq!(got.tag, TAG_HANDSHAKE_FRAME);
        assert_eq!(got.payload, vec![1, 2, 3]);
        // Parked: the same frame must not be forwarded.
        handle.shared.transport_lost_session(session_id);
        assert!(handle.shared.park_recoverable(session_id).is_some());
        *controller_conn.active_session.lock_recover() = Some(session_id);
        forward_handshake(
            &handle.shared,
            &controller_conn,
            vec![4, 5, 6],
            TAG_HANDSHAKE_FRAME,
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), agent_control.recv())
                .await
                .is_err(),
            "parked session must not forward handshake frames"
        );
        handle.shutdown();
    }

    #[tokio::test]
    async fn concurrent_registration_of_one_device_admits_exactly_one() {
        // A-15 registration race: both registrations pass the
        // pre-challenge check, then both prove. The insert-time
        // revalidation must admit exactly one and refuse the
        // overwrite that used to orphan the first connection.
        use qfcore_protocol::signature::sign_device_proof;
        let handle = test_handle(0);
        let device_key =
            p256::ecdsa::SigningKey::from_bytes(&[9u8; 32].into()).expect("device key");
        let public_key = device_key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let kid = device_kid_from_uncompressed_point(&public_key).expect("kid");

        let mut tasks = Vec::new();
        let mut peers = Vec::new();
        let mut server_sides = Vec::new();
        for _ in 0..2 {
            let (peer, server_side) = Session::pair_memory(SessionConfig::default());
            let (conn, control_recv) = conn_state(&server_side).expect("conn");
            let mut w = Writer::new(msg::REGISTER_REQ);
            w.str("dev-race");
            w.str("Desk");
            w.str("test");
            w.capabilities(&[Capability::ViewDesktop]);
            w.bytes(&public_key);
            let bytes = w.finish();
            let shared = Arc::clone(&handle.shared);
            tasks.push(tokio::spawn(async move {
                let (_kind, reader) = Reader::new(&bytes).expect("reader");
                let mut control_recv = control_recv;
                register_agent(&conn, &mut control_recv, reader, &shared, None).await
            }));
            peers.push(peer);
            server_sides.push(server_side);
        }
        // Both challenges arrive first (both passed the early
        // check and are parked awaiting proof), then both prove.
        let mut peer_controls = Vec::new();
        for peer in &peers {
            let mut control = peer.take_receiver(ChannelKind::Control).expect("control");
            let challenge = tokio::time::timeout(Duration::from_secs(2), control.recv())
                .await
                .expect("challenge")
                .expect("recv ok")
                .expect("message");
            let (kind, mut r) = Reader::new(&challenge.payload).expect("challenge reader");
            assert_eq!(kind, msg::REGISTER_CHALLENGE);
            let nonce: [u8; 16] = r.bytes().expect("nonce").try_into().expect("16 bytes");
            peer_controls.push((control, nonce));
        }
        for (peer, (_control, nonce)) in peers.iter().zip(peer_controls.iter()) {
            let proof = sign_device_proof(
                &DeviceProofPayloadV1 {
                    purpose: DeviceProofPurpose::Registration,
                    nonce: *nonce,
                    device_id: "dev-race".into(),
                    generation: 0,
                    kid,
                },
                &device_key,
            )
            .expect("proof");
            let mut w = Writer::new(msg::REGISTER_PROOF);
            w.bytes(&proof);
            peer.sender(ChannelKind::Control)
                .send_qfct(w.finish())
                .await
                .expect("send proof");
        }
        let mut ok = 0;
        let mut denied = 0;
        for task in tasks {
            match task.await.expect("task") {
                Ok(_) => ok += 1,
                Err(err) => {
                    assert_eq!(err.code(), "REGISTRATION_DENIED");
                    denied += 1;
                }
            }
        }
        assert_eq!((ok, denied), (1, 1), "exactly one registration wins");
        handle.shutdown();
    }

    #[test]
    fn per_ip_connection_share_caps_and_cleans_up_c06_c14() {
        let counts = Arc::new(Mutex::new(HashMap::new()));
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let other: IpAddr = "203.0.113.8".parse().unwrap();
        // Churn: 10k claim/drop cycles leave no residue.
        for _ in 0..10_000 {
            let guard = IpConnectionGuard::claim(&counts, ip).expect("claim");
            drop(guard);
        }
        assert!(counts.lock_recover().is_empty(), "historical IPs retained");
        // Cap: MAX shares held, next refused; another IP unaffected.
        let held: Vec<_> = (0..qfcore_protocol::budget::MAX_CONNECTIONS_PER_IP)
            .map(|_| IpConnectionGuard::claim(&counts, ip).expect("within cap"))
            .collect();
        assert!(IpConnectionGuard::claim(&counts, ip).is_none(), "over cap");
        assert!(IpConnectionGuard::claim(&counts, other).is_some());
        drop(held);
        assert!(counts.lock_recover().is_empty());
    }

    #[tokio::test]
    async fn registration_failures_cool_down_and_refuse_c06() {
        // Behavioural: 5 bad-proof registrations (Q-1 rule) from
        // one source, then the 6th is refused before a challenge
        // is issued, and the refusal is counted (C-09).
        let handle = test_handle(0);
        let public_key = qfcore_protocol::signature::test_device_public_key_bytes();
        async fn attempt(handle: &ServerHandle, public_key: &[u8]) -> (u8, String) {
            let (client, server_side) = Session::pair_memory(SessionConfig::default());
            handle.serve_session(server_side);
            let mut w = Writer::new(msg::REGISTER_REQ);
            w.str("dev-rl");
            w.str("name");
            w.str("linux");
            w.capabilities(&[Capability::ViewDesktop]);
            w.bytes(public_key);
            client
                .sender(ChannelKind::Control)
                .send_qfct(w.finish())
                .await
                .unwrap();
            let mut recv = client.take_receiver(ChannelKind::Control).unwrap();
            let message = tokio::time::timeout(Duration::from_secs(5), recv.recv())
                .await
                .expect("reply in time")
                .unwrap()
                .expect("reply message");
            let (kind, mut reader) = Reader::new(&message.payload).unwrap();
            if kind == msg::REGISTER_CHALLENGE {
                // Answer with a garbage proof: a counted failure.
                let mut w = Writer::new(msg::REGISTER_PROOF);
                w.bytes(&[0u8; 64]);
                client
                    .sender(ChannelKind::Control)
                    .send_qfct(w.finish())
                    .await
                    .unwrap();
                let message = tokio::time::timeout(Duration::from_secs(5), recv.recv())
                    .await
                    .expect("error reply in time")
                    .unwrap()
                    .expect("error message");
                let (kind, mut reader) = Reader::new(&message.payload).unwrap();
                let (code, detail, _) = wire::read_error(&mut reader).unwrap();
                return (kind, format!("{code}: {detail}"));
            }
            let (code, detail, _) = wire::read_error(&mut reader).unwrap();
            (kind, format!("{code}: {detail}"))
        }
        for i in 0..5 {
            let (kind, detail) = attempt(&handle, &public_key).await;
            assert_eq!(kind, msg::ERROR, "attempt {i}: {detail}");
            assert!(!detail.contains("rate limited"), "attempt {i}: {detail}");
        }
        let (kind, detail) = attempt(&handle, &public_key).await;
        assert_eq!(kind, msg::ERROR);
        assert!(detail.contains("rate limited"), "6th not cooled: {detail}");
        assert!(handle.budget_counters()[0] >= 1, "refusal not counted");
        handle.shutdown();
    }

    #[tokio::test]
    async fn persist_snapshots_coalesce_and_never_regress_c12() {
        let dir = std::env::temp_dir().join(format!("qfcore-persist-c12-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.txt");
        let mut authorizer = AllowlistAuthorizer::new();
        authorizer.allow("alice", "dev-1", &[Capability::ViewDesktop]);
        let mut config = ServerConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            TestTls::generate().expect("test tls"),
            SigningKey::from_bytes(&[7u8; 32]),
            Arc::new(authorizer),
        );
        config.allow_dev_self_assert = true; // A1-1 dev self-assert opt-in (debug, unpinned)
        config.state_path = Some(path.clone());
        let handle = Server::start_detached(config).expect("detached server");
        handle.revoke_device("dev-gone");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("revoked-device dev-gone"), "{text}");
        // A stale (older-sequence) snapshot must not overwrite
        // the newer persisted state.
        handle
            .shared
            .persist_snapshot(Some((0, StoredState::default())))
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("revoked-device dev-gone"),
            "regressed: {text}"
        );
        handle.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn consumed_token_resend_replays_ok_without_second_recovery() {
        use qfcore_protocol::display_compat::{DisplayId, Scale};
        use qfcore_protocol::signature::AuthorizationPayloadV1;

        let handle = test_handle(0);
        let (session_id, _agent_conn, controller_conn, _agent_peer, controller_peer, _as, _cs) =
            insert_session(&handle, true);
        let now = now_unix_ms();
        let credential = IssuedAuthorization::issue(
            AuthorizationPayloadV1 {
                issuer: "qfcore-coordinator".into(),
                kid: "coordinator-key-1".into(),
                account_id: "alice".into(),
                device_id: "dev-1".into(),
                session_id,
                generation: 2,
                capabilities: vec![Capability::ViewDesktop],
                issued_at_ms: now,
                not_before_ms: now,
                expires_at_ms: now + CONNECT_CREDENTIAL_MAX_MS,
                credential_id: [9u8; 16],
                has_unknown_security_field: false,
            },
            &SigningKey::from_bytes(&[7u8; 32]),
        )
        .expect("credential");
        let displays = vec![DisplayInfo {
            id: DisplayId(1),
            origin_x: 0,
            origin_y: 0,
            width_px: 640,
            height_px: 480,
            scale: Scale::unity(),
        }];
        let consumed = [3u8; 16];
        let rotated = [5u8; 16];
        {
            let mut inner = handle.shared.inner.lock_recover();
            let session = inner.sessions.get_mut(&session_id).expect("session");
            session.generation = 2;
            session.recovery_token = rotated;
            session.consumed_token = Some(consumed);
            session.recovery_receipt = Some(RecoveryReceipt {
                credential: credential.clone(),
                device_public_key: vec![4u8; 65],
                displays: displays.clone(),
            });
        }
        let mut control = controller_peer
            .take_receiver(ChannelKind::Control)
            .expect("controller control");

        recover_session(
            &handle.shared,
            &controller_conn,
            "alice",
            session_id,
            consumed,
        )
        .await
        .expect("owning connection replays");
        let message = tokio::time::timeout(Duration::from_secs(1), control.recv())
            .await
            .expect("replay sent")
            .expect("recv")
            .expect("message");
        assert_eq!(message.tag, u16::from(msg::RECOVER_OK));
        let (kind, mut reader) = Reader::new(&message.payload).expect("frame");
        assert_eq!(kind, msg::RECOVER_OK);
        assert_eq!(reader.str().unwrap(), "dev-1");
        assert_eq!(reader.fixed::<16>().unwrap(), session_id);
        assert_eq!(reader.u64().unwrap(), 2);
        let echoed = wire::read_credential(&mut reader).expect("credential");
        assert_eq!(echoed.payload().credential_id, [9u8; 16]);
        assert_eq!(echoed.payload().generation, 2);
        assert_eq!(reader.bytes().unwrap(), vec![4u8; 65]);
        assert_eq!(reader.displays().unwrap(), displays);
        assert_eq!(reader.fixed::<16>().unwrap(), rotated);
        reader.finish().unwrap();

        // A second resend is the same OK and still does not apply.
        recover_session(
            &handle.shared,
            &controller_conn,
            "alice",
            session_id,
            consumed,
        )
        .await
        .expect("second resend");
        let again = tokio::time::timeout(Duration::from_secs(1), control.recv())
            .await
            .expect("second replay")
            .expect("recv")
            .expect("message");
        assert_eq!(again.payload, message.payload);

        {
            let inner = handle.shared.inner.lock_recover();
            let session = &inner.sessions[&session_id];
            assert_eq!(session.generation, 2);
            assert_eq!(session.recovery_token, rotated);
            assert_eq!(session.consumed_token, Some(consumed));
            assert_eq!(session.phase, SessionPhase::Active);
        }
        assert_eq!(handle.active_sessions(), 1);

        // Another connection must not start a second recovery.
        let (other_peer, other_server) = Session::pair_memory(SessionConfig::default());
        let (other_conn, _other_control) = conn_state(&other_server).expect("other conn");
        let err = recover_session(&handle.shared, &other_conn, "alice", session_id, consumed)
            .await
            .expect_err("other connection");
        assert_eq!(err.code(), "RECOVERY_DENIED");
        drop(other_peer);
        {
            let inner = handle.shared.inner.lock_recover();
            let session = &inner.sessions[&session_id];
            assert_eq!(session.generation, 2);
            assert_eq!(session.recovery_token, rotated);
            assert_eq!(session.phase, SessionPhase::Active);
        }

        // A token that is not the just-consumed one does not
        // replay and does not disturb the live recovery.
        let err = recover_session(
            &handle.shared,
            &controller_conn,
            "alice",
            session_id,
            [0xab; 16],
        )
        .await
        .expect_err("wrong token");
        assert_eq!(err.code(), "RECOVERY_DENIED");
        {
            let inner = handle.shared.inner.lock_recover();
            assert_eq!(inner.sessions[&session_id].generation, 2);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), control.recv())
                .await
                .is_err(),
            "a refusal must not emit another RECOVER_OK"
        );
        handle.shutdown();
    }

    #[test]
    fn dev_self_assert_triple_gate() {
        // A1-1: opt-in + debug + unpinned is the only tokenless path.
        assert!(dev_self_assert_allowed(true, true, false));
        assert!(!dev_self_assert_allowed(false, true, false), "no opt-in");
        assert!(
            !dev_self_assert_allowed(true, false, false),
            "release build"
        );
        assert!(!dev_self_assert_allowed(true, true, true), "key pinned");
        assert!(!dev_self_assert_allowed(false, false, true));
    }

    #[tokio::test]
    async fn lease_renewal_refusal_tears_down_only_own_active_revoked_or_expired() {
        // A1-4: stale/parked/foreign/unknown renewals are error
        // only; own current-generation Active + revoked/expired
        // is the sole teardown verdict.
        let handle = test_handle(0);
        let (session_id, ..) = insert_session(&handle, true);
        let phase =
            |handle: &ServerHandle| handle.shared.inner.lock_recover().sessions[&session_id].phase;
        // Unknown id, foreign device, stale generation: refused,
        // session untouched.
        assert_eq!(
            handle.shared.renew_lease("dev-1", [1u8; 16], 1),
            LeaseRenewal::Refused
        );
        assert_eq!(
            handle.shared.renew_lease("dev-2", session_id, 1),
            LeaseRenewal::Refused
        );
        assert_eq!(
            handle.shared.renew_lease("dev-1", session_id, 99),
            LeaseRenewal::Refused
        );
        assert_eq!(phase(&handle), SessionPhase::Active);
        // Valid renewal extends.
        assert!(matches!(
            handle.shared.renew_lease("dev-1", session_id, 1),
            LeaseRenewal::Renewed(_)
        ));
        // Parked (recoverable): even revoked, error only — the
        // parked session must survive for recovery handling.
        {
            let mut inner = handle.shared.inner.lock_recover();
            inner.sessions.get_mut(&session_id).expect("session").phase =
                SessionPhase::TransportLost;
            inner.revoked_accounts.insert("alice".into());
        }
        assert_eq!(
            handle.shared.renew_lease("dev-1", session_id, 1),
            LeaseRenewal::Refused,
            "parked session is never torn down by a renewal"
        );
        assert_eq!(phase(&handle), SessionPhase::TransportLost);
        // Back to Active + revoked: teardown verdict.
        handle
            .shared
            .inner
            .lock()
            .expect("state mutex")
            .sessions
            .get_mut(&session_id)
            .expect("session")
            .phase = SessionPhase::Active;
        assert_eq!(
            handle.shared.renew_lease("dev-1", session_id, 1),
            LeaseRenewal::RefusedTeardown
        );
        // Expired lease, revocation cleared: also teardown, and
        // never renewed back to life.
        {
            let mut inner = handle.shared.inner.lock_recover();
            inner.revoked_accounts.remove("alice");
            inner
                .sessions
                .get_mut(&session_id)
                .expect("session")
                .lease_deadline = Instant::now() - Duration::from_secs(1);
        }
        assert_eq!(
            handle.shared.renew_lease("dev-1", session_id, 1),
            LeaseRenewal::RefusedTeardown
        );
        handle.shutdown();
    }

    #[tokio::test]
    async fn lease_renewal_rechecks_dynamic_authorizer_ceiling() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct ToggleAuthorizer {
            allowed: Arc<AtomicBool>,
        }
        impl SessionAuthorizer for ToggleAuthorizer {
            fn authorize(&self, account_id: &str, device_id: &str) -> Option<Vec<Capability>> {
                (self.allowed.load(Ordering::SeqCst)
                    && account_id == "alice"
                    && device_id == "dev-1")
                    .then(|| vec![Capability::ViewDesktop])
            }
        }

        let allowed = Arc::new(AtomicBool::new(true));
        let mut config = ServerConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            TestTls::generate().expect("test tls"),
            SigningKey::from_bytes(&[7u8; 32]),
            Arc::new(ToggleAuthorizer {
                allowed: Arc::clone(&allowed),
            }),
        );
        config.allow_dev_self_assert = true;
        let handle = Server::start_detached(config).expect("detached server");
        let (session_id, ..) = insert_session(&handle, true);
        assert!(matches!(
            handle.shared.renew_lease("dev-1", session_id, 1),
            LeaseRenewal::Renewed(_)
        ));
        // Simulate authorizer narrowing/token expiry while the
        // session is already open. The next renewal must refuse and
        // tear the session down instead of extending it forever.
        allowed.store(false, Ordering::SeqCst);
        assert_eq!(
            handle.shared.renew_lease("dev-1", session_id, 1),
            LeaseRenewal::RefusedTeardown
        );
        handle.shutdown();
    }

    #[tokio::test]
    async fn claim_relay_rechecks_lease_expiry_and_authorizer() {
        // A2-5: relay start re-validates lease + authorizer
        // coverage, not just phase/revocation.
        let handle = test_handle(0);
        let (session_id, ..) = insert_session(&handle, false);
        // Granted exceeds the alice/dev-1 ceiling (ViewDesktop).
        handle
            .shared
            .inner
            .lock()
            .expect("state mutex")
            .sessions
            .get_mut(&session_id)
            .expect("session")
            .granted = vec![Capability::ViewDesktop, Capability::InputKeyboard];
        assert!(
            !handle.shared.claim_relay(session_id),
            "authorizer narrowed"
        );
        assert!(!handle.shared.inner.lock_recover().sessions[&session_id].relay_started);
        // Coverage restored but lease expired during setup.
        {
            let mut inner = handle.shared.inner.lock_recover();
            let session = inner.sessions.get_mut(&session_id).expect("session");
            session.granted = vec![Capability::ViewDesktop];
            session.lease_deadline = Instant::now() - Duration::from_secs(1);
        }
        assert!(!handle.shared.claim_relay(session_id), "lease expired");
        // Live lease + coverage: claim succeeds exactly here.
        handle
            .shared
            .inner
            .lock()
            .expect("state mutex")
            .sessions
            .get_mut(&session_id)
            .expect("session")
            .lease_deadline = Instant::now() + Duration::from_secs(30);
        assert!(handle.shared.claim_relay(session_id));
        handle.shutdown();
    }

    /// Arm `session_id` as just-recovered: consumed token [3;16],
    /// rotated [5;16], receipt stored, generation 2.
    fn arm_replay(handle: &ServerHandle, session_id: [u8; 16]) {
        use qfcore_protocol::display_compat::{DisplayId, Scale};
        let now = now_unix_ms();
        let credential = IssuedAuthorization::issue(
            AuthorizationPayloadV1 {
                issuer: "qfcore-coordinator".into(),
                kid: "coordinator-key-1".into(),
                account_id: "alice".into(),
                device_id: "dev-1".into(),
                session_id,
                generation: 2,
                capabilities: vec![Capability::ViewDesktop],
                issued_at_ms: now,
                not_before_ms: now,
                expires_at_ms: now + CONNECT_CREDENTIAL_MAX_MS,
                credential_id: [9u8; 16],
                has_unknown_security_field: false,
            },
            &SigningKey::from_bytes(&[7u8; 32]),
        )
        .expect("credential");
        let mut inner = handle.shared.inner.lock_recover();
        let session = inner.sessions.get_mut(&session_id).expect("session");
        session.generation = 2;
        session.recovery_token = [5u8; 16];
        session.consumed_token = Some([3u8; 16]);
        session.recovery_receipt = Some(RecoveryReceipt {
            credential,
            device_public_key: vec![4u8; 65],
            displays: vec![DisplayInfo {
                id: DisplayId(1),
                origin_x: 0,
                origin_y: 0,
                width_px: 640,
                height_px: 480,
                scale: Scale::unity(),
            }],
        });
    }

    #[tokio::test]
    async fn recovery_replay_rechecks_revocation_lease_and_authorizer() {
        // A2-4: a cached RECOVER_OK is replayed only while the
        // session is still Active, unrevoked, lease-live and
        // authorizer-covered. Each failure refuses (no frame)
        // and tears the session down.
        // Revoked account.
        let handle = test_handle(0);
        let (session_id, _a, controller_conn, _ap, controller_peer, ..) =
            insert_session(&handle, true);
        arm_replay(&handle, session_id);
        handle
            .shared
            .inner
            .lock()
            .expect("state mutex")
            .revoked_accounts
            .insert("alice".into());
        let mut control = controller_peer
            .take_receiver(ChannelKind::Control)
            .expect("control");
        let err = recover_session(
            &handle.shared,
            &controller_conn,
            "alice",
            session_id,
            [3u8; 16],
        )
        .await
        .expect_err("revoked replay");
        assert_eq!(err.code(), "REVOKED");
        // No RECOVER_OK may be replayed (a teardown notice is fine).
        if let Ok(Ok(Some(message))) =
            tokio::time::timeout(Duration::from_millis(50), control.recv()).await
        {
            assert_ne!(
                message.tag,
                u16::from(msg::RECOVER_OK),
                "no RECOVER_OK replayed to a revoked account"
            );
        }
        assert_ne!(
            handle.shared.inner.lock_recover().sessions[&session_id].phase,
            SessionPhase::Active
        );
        handle.shutdown();

        // Lease expired since recovery.
        let handle = test_handle(0);
        let (session_id, _a, controller_conn, ..) = insert_session(&handle, true);
        arm_replay(&handle, session_id);
        handle
            .shared
            .inner
            .lock()
            .expect("state mutex")
            .sessions
            .get_mut(&session_id)
            .expect("session")
            .lease_deadline = Instant::now() - Duration::from_secs(1);
        let err = recover_session(
            &handle.shared,
            &controller_conn,
            "alice",
            session_id,
            [3u8; 16],
        )
        .await
        .expect_err("expired replay");
        assert_eq!(err.code(), "LEASE_EXPIRED");
        handle.shutdown();

        // Authorizer no longer covers the granted set.
        let handle = test_handle(0);
        let (session_id, _a, controller_conn, ..) = insert_session(&handle, true);
        arm_replay(&handle, session_id);
        handle
            .shared
            .inner
            .lock()
            .expect("state mutex")
            .sessions
            .get_mut(&session_id)
            .expect("session")
            .granted = vec![Capability::ViewDesktop, Capability::InputKeyboard];
        let err = recover_session(
            &handle.shared,
            &controller_conn,
            "alice",
            session_id,
            [3u8; 16],
        )
        .await
        .expect_err("de-authorized replay");
        assert_eq!(err.code(), "RECOVERY_DENIED");
        handle.shutdown();
    }

    #[tokio::test]
    async fn device_key_rotation_persists_and_rejects_replay_and_retired() {
        use p256::ecdsa::SigningKey as DeviceKey;
        use qfcore_protocol::key_rotation::{signing_public, RotationStatement};
        use qfcore_protocol::signature::device_kid_from_uncompressed_point;

        fn device_key(seed: u8) -> DeviceKey {
            let mut scalar = [0x11u8; 32];
            scalar[31] = seed;
            DeviceKey::from_bytes(&scalar.into()).expect("scalar")
        }
        fn config_at(path: &std::path::Path) -> ServerConfig {
            let mut config = ServerConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                TestTls::generate().expect("test tls"),
                SigningKey::from_bytes(&[7u8; 32]),
                Arc::new(AllowlistAuthorizer::new()),
            );
            config.allow_dev_self_assert = true; // A1-1 dev self-assert opt-in (debug, unpinned)
            config.state_path = Some(path.to_path_buf());
            config
        }

        let old = device_key(1);
        let new_key = device_key(2);
        let old_public = signing_public(&old).unwrap();
        let new_public = signing_public(&new_key).unwrap();
        let old_kid = device_kid_from_uncompressed_point(&old_public).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "qfcore-rotate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.txt");
        let mut state = StoredState::default();
        state.devices.insert(
            "dev-1".into(),
            StoredDevice {
                device_id: "dev-1".into(),
                name: "lab".into(),
                platform: "linux".into(),
                capabilities: vec![Capability::ViewDesktop],
                kid: old_kid,
                public_key: old_public.to_vec(),
            },
        );
        store::save(&path, &state).unwrap();

        let handle = Server::start_detached(config_at(&path)).unwrap();
        assert!(matches!(
            handle.rotate_device_key(
                &RotationStatement {
                    device_id: "missing".into(),
                    old_kid,
                    new_kid: old_kid,
                    new_public: old_public,
                    nonce: [1u8; 16],
                },
                &[0u8; 64],
            ),
            Err(ServerError::RegistrationDenied(_))
        ));
        handle.revoke_device("dev-1");
        let (blocked, blocked_sig) =
            RotationStatement::sign(&old, &new_public, "dev-1", [3u8; 16]).unwrap();
        assert!(matches!(
            handle.rotate_device_key(&blocked, &blocked_sig),
            Err(ServerError::Revoked)
        ));
        handle.shutdown();

        // Revocation stuck. Start from a clean registry that is not revoked.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        store::save(&path, &state).unwrap();
        let handle = Server::start_detached(config_at(&path)).unwrap();
        {
            let mut inner = handle.shared.inner.lock_recover();
            let device = inner.devices.get_mut("dev-1").unwrap();
            device.busy_session = Some([7u8; 16]);
        }
        let (busy_stmt, busy_sig) =
            RotationStatement::sign(&old, &new_public, "dev-1", [4u8; 16]).unwrap();
        assert!(matches!(
            handle.rotate_device_key(&busy_stmt, &busy_sig),
            Err(ServerError::DeviceBusy)
        ));
        {
            let mut inner = handle.shared.inner.lock_recover();
            let device = inner.devices.get_mut("dev-1").unwrap();
            device.busy_session = None;
            device.durable = false;
        }
        assert!(matches!(
            handle.rotate_device_key(&busy_stmt, &busy_sig),
            Err(ServerError::RegistrationDenied(_))
        ));
        {
            let mut inner = handle.shared.inner.lock_recover();
            inner.devices.get_mut("dev-1").unwrap().durable = true;
        }
        let (statement, signature) =
            RotationStatement::sign(&old, &new_public, "dev-1", [9u8; 16]).unwrap();
        let kid = handle.rotate_device_key(&statement, &signature).unwrap();
        assert_eq!(kid, statement.new_kid);
        assert!(matches!(
            handle.rotate_device_key(&statement, &signature),
            Err(ServerError::RegistrationDenied(_))
        ));
        let (back, back_sig) =
            RotationStatement::sign(&new_key, &old_public, "dev-1", [8u8; 16]).unwrap();
        assert!(matches!(
            handle.rotate_device_key(&back, &back_sig),
            Err(ServerError::RegistrationDenied(_))
        ));
        handle.shutdown();

        let third = device_key(3);
        let third_public = signing_public(&third).unwrap();
        let handle = Server::start_detached(config_at(&path)).unwrap();
        assert!(matches!(
            handle.rotate_device_key(&statement, &signature),
            Err(ServerError::RegistrationDenied(_))
        ));
        let (nonce_again, nonce_again_sig) =
            RotationStatement::sign(&new_key, &third_public, "dev-1", [9u8; 16]).unwrap();
        assert!(matches!(
            handle.rotate_device_key(&nonce_again, &nonce_again_sig),
            Err(ServerError::RegistrationDenied(_))
        ));
        let (retired_again, retired_again_sig) =
            RotationStatement::sign(&new_key, &old_public, "dev-1", [5u8; 16]).unwrap();
        assert!(matches!(
            handle.rotate_device_key(&retired_again, &retired_again_sig),
            Err(ServerError::RegistrationDenied(_))
        ));
        let loaded = store::load(&path).unwrap();
        assert_eq!(loaded.devices["dev-1"].kid, kid);
        assert_eq!(loaded.devices["dev-1"].public_key, new_public.to_vec());
        assert!(loaded.retired_kids["dev-1"].contains(&old_kid));
        assert_eq!(loaded.retired_kids["dev-1"].len(), 1);
        assert!(loaded.rotation_nonces["dev-1"].contains(&[9u8; 16]));
        assert_eq!(loaded.rotation_nonces["dev-1"].len(), 1);
        handle.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

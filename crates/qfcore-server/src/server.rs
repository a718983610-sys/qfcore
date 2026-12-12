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

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use qfcore_protocol::credential::{
    verify_issued_authorization, IssuedAuthorization, SingleUseCredential, SingleUseRegistry,
    CONNECT_CREDENTIAL_MAX_MS,
};
use qfcore_protocol::display_compat::DisplayInfo;
use qfcore_protocol::handshake::{now_unix_ms, random_challenge};
use qfcore_protocol::signature::{
    device_kid_from_uncompressed_point, verify_device_proof, AuthorizationPayloadV1,
    DeviceProofPayloadV1, DeviceProofPurpose,
};
use qfcore_protocol::{AuthorizationSnapshot, Capability};
use qfcore_session::wire::{self, msg, Reader, Writer, TAG_HANDSHAKE_FRAME};
use qfcore_session::{ChannelKind, ChannelReceiver, ChannelSender, Session, SessionConfig};
use qfcore_transport::{QuicEndpoint, TestTls, TransportError};
use tokio::sync::{oneshot, watch};

use crate::registry::{DeviceInfo, SessionAuthorizer};
use crate::relay::{relay_direction, TokenBucket};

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
            Self::Protocol { code, .. } => code,
            Self::Remote { code, .. } => code,
            Self::Transport(_) => "TRANSPORT",
            Self::Config(_) => "CONFIG",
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
            Self::Unauthorized | Self::DeviceBusy | Self::AgentRejected => "POLICY_DENIED",
            Self::Timeout => "FRAME_TIMEOUT",
            Self::Revoked => "DEVICE_REVOKED",
            // Registration identity proof failed: authentication
            // required/failed, distinct from policy denial.
            Self::RegistrationDenied(_) => "AUTH_REQUIRED",
            Self::Protocol { code, .. } => code,
            Self::Remote { code, .. } => {
                if qfcore_protocol::frame::is_protocol_error_code(code) {
                    code
                } else {
                    "POLICY_DENIED"
                }
            }
            Self::Transport(_) => "TRANSPORT_LOST",
            Self::Config(_) => "ERROR_CODE_UNSPECIFIED",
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
    pub quic_idle_timeout: Duration,
    /// Require the agent to engage its privacy lock for sessions.
    pub require_privacy_lock: bool,
    /// Emit one JSON object per lifecycle event to stderr.
    pub verbose_logs: bool,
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
            quic_idle_timeout: qfcore_transport::DEFAULT_MAX_IDLE_TIMEOUT,
            require_privacy_lock: false,
            verbose_logs: false,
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
}

impl ConnState {
    fn sender(&self, index: usize) -> ChannelSender {
        self.senders[index].clone()
    }

    async fn take_receivers(&self, timeout: Duration) -> Option<[ChannelReceiver; 3]> {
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

    async fn return_receivers(&self, receivers: [ChannelReceiver; 3]) {
        let mut pool = self.receivers.lock().await;
        for (slot, recv) in pool.iter_mut().zip(receivers) {
            *slot = Some(recv);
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
}

struct SessionRecord {
    device_id: String,
    account_id: String,
    #[allow(dead_code)] // verified snapshot retained for audit / future lease renewal
    snapshot: AuthorizationSnapshot,
    cancel: watch::Sender<Option<String>>,
    started: Instant,
    agent_conn: Arc<ConnState>,
    controller_conn: Arc<ConnState>,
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
    revoked_devices: HashSet<String>,
    revoked_accounts: HashSet<String>,
    next_conn_id: u64,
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
    require_privacy_lock: bool,
    verbose_logs: bool,
}

impl Shared {
    fn log(&self, event: &str, detail: &str) {
        if self.verbose_logs {
            let detail = detail.replace('\\', "\\\\").replace('"', "\\\"");
            eprintln!(
                "{{\"ts_ms\":{},\"event\":\"{}\",\"detail\":\"{}\"}}",
                now_unix_ms(),
                event,
                detail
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
        let inner = self.inner.lock().expect("state mutex");
        let mut out: Vec<DeviceInfo> = inner
            .devices
            .iter()
            .filter(|(id, _)| account.is_none_or(|a| self.authorizer.can_list(a, id)))
            .map(|(id, record)| self.device_info(id, record))
            .collect();
        out.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        out
    }

    /// Cancel a session (if present) and free the device. Idempotent.
    /// The relay supervisor performs the async cleanup (drain, return
    /// receivers, SESSION_CLOSED to both ends).
    fn teardown_session(&self, session_id: [u8; 16], reason: &str) {
        let (cancel, device_id) = {
            let mut inner = self.inner.lock().expect("state mutex");
            inner.pending_offers.remove(&session_id);
            match inner.sessions.remove(&session_id) {
                Some(session) => {
                    if let Some(device) = inner.devices.get_mut(&session.device_id) {
                        if device.busy_session == Some(session_id) {
                            device.busy_session = None;
                        }
                    }
                    for conn in [&session.agent_conn, &session.controller_conn] {
                        let mut active = conn.active_session.lock().expect("conn mutex");
                        if *active == Some(session_id) {
                            *active = None;
                        }
                    }
                    (Some(session.cancel), Some(session.device_id))
                }
                None => (None, None),
            }
        };
        if let Some(cancel) = cancel {
            let _ = cancel.send(Some(reason.to_owned()));
            self.log(
                "session_teardown",
                &format!("device={} reason={reason}", device_id.unwrap_or_default()),
            );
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

    pub fn active_sessions(&self) -> usize {
        self.shared
            .inner
            .lock()
            .expect("state mutex")
            .sessions
            .len()
    }

    /// Revoke a device: refuse future registrations/sessions and tear
    /// down any live session immediately.
    pub fn revoke_device(&self, device_id: &str) {
        let sessions: Vec<[u8; 16]> = {
            let mut inner = self.shared.inner.lock().expect("state mutex");
            inner.revoked_devices.insert(device_id.to_owned());
            inner
                .sessions
                .iter()
                .filter(|(_, s)| s.device_id == device_id)
                .map(|(id, _)| *id)
                .collect()
        };
        for id in sessions {
            self.shared.teardown_session(id, "device_revoked");
        }
        self.shared.log("device_revoked", device_id);
    }

    /// Revoke an account: refuse future sessions and tear down its
    /// live sessions immediately.
    pub fn revoke_account(&self, account_id: &str) {
        let sessions: Vec<[u8; 16]> = {
            let mut inner = self.shared.inner.lock().expect("state mutex");
            inner.revoked_accounts.insert(account_id.to_owned());
            inner
                .sessions
                .iter()
                .filter(|(_, s)| s.account_id == account_id)
                .map(|(id, _)| *id)
                .collect()
        };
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
        tokio::spawn(async move {
            let _ = handle_session(session, shared).await;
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
        Ok(Arc::new(Shared {
            inner: Mutex::new(Inner::default()),
            authorizer: Arc::clone(&config.authorizer),
            issuer_signing_key: config.issuer_signing_key.clone(),
            issuer_id: config.issuer_id.clone(),
            issuer_kid: config.issuer_kid.clone(),
            heartbeat_timeout: config.heartbeat_timeout,
            offer_timeout: config.offer_timeout,
            channel_timeout: config.channel_timeout,
            session_max_duration: config.session_max_duration,
            bandwidth: config.session_bandwidth_bytes_per_sec,
            require_privacy_lock: config.require_privacy_lock,
            verbose_logs: config.verbose_logs,
        }))
    }

    fn spawn_sweeper(shared: Arc<Shared>) {
        tokio::spawn(async move {
            let interval = (shared.heartbeat_timeout / 4)
                .clamp(Duration::from_millis(50), Duration::from_secs(1));
            loop {
                tokio::time::sleep(interval).await;
                let stale: Vec<[u8; 16]> = {
                    let inner = shared.inner.lock().expect("state mutex");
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
        let accept_shared = Arc::clone(&shared);
        tokio::spawn(async move {
            while let Some(result) = accept_endpoint.accept().await {
                match result {
                    Ok(conn) => {
                        let shared = Arc::clone(&accept_shared);
                        tokio::spawn(async move {
                            if let Ok(session) =
                                Session::accept(conn, SessionConfig::default()).await
                            {
                                let _ = handle_session(session, shared).await;
                            }
                        });
                    }
                    Err(_) => continue,
                }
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

async fn send_error(send: &ChannelSender, err: &ServerError) {
    let mut w = Writer::new(msg::ERROR);
    w.str(err.code());
    w.str(&err.to_string());
    w.bool(matches!(
        err,
        ServerError::DeviceBusy | ServerError::Timeout
    ));
    let _ = send_qfct(send, w.finish()).await;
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
        }),
        control_recv,
    ))
}

async fn handle_session(session: Session, shared: Arc<Shared>) -> Result<()> {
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
        msg::REGISTER_REQ => handle_agent(session, conn, control_recv, reader, shared).await,
        msg::AUTH_REQ => handle_controller(session, conn, control_recv, reader, shared).await,
        _ => {
            let err =
                ServerError::protocol("first control message must be REGISTER_REQ or AUTH_REQ");
            send_error(&conn.control_send, &err).await;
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
) -> Result<()> {
    let registered = register_agent(&conn, &mut control_recv, reader, &shared).await;
    let (device_id, conn_id) = match registered {
        Ok(pair) => pair,
        Err(err) => {
            send_error(&conn.control_send, &err).await;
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
        if message.tag == TAG_HANDSHAKE_FRAME {
            forward_handshake(&shared, &conn, message.payload).await;
            continue;
        }
        let Ok((kind, mut reader)) = Reader::new(&message.payload) else {
            break;
        };
        match kind {
            msg::HEARTBEAT => {
                let _ = reader.u64();
                let mut inner = shared.inner.lock().expect("state mutex");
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
                let displays = reader.displays().unwrap_or_default();
                let detail = reader.str().unwrap_or_default();
                let pending = shared
                    .inner
                    .lock()
                    .expect("state mutex")
                    .pending_offers
                    .remove(&session_id);
                if let Some(tx) = pending {
                    let _ = tx.send(OfferReply {
                        accepted,
                        displays,
                        detail,
                    });
                }
            }
            msg::SESSION_CLOSE => {
                let active = *conn.active_session.lock().expect("conn mutex");
                if let Some(session_id) = active {
                    shared.teardown_session(session_id, "agent_closed");
                }
            }
            _ => break,
        }
    }

    let busy = {
        let mut inner = shared.inner.lock().expect("state mutex");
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
) -> Result<(String, u64)> {
    let device_id = reader.str()?;
    let name = reader.str()?;
    let platform = reader.str()?;
    let capabilities = reader.capabilities()?;
    let public_key = reader.bytes()?;
    reader.finish()?;
    validate_label(&device_id, "device_id")?;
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
        let inner = shared.inner.lock().expect("state mutex");
        if inner.revoked_devices.contains(&device_id) {
            return Err(ServerError::Revoked);
        }
        if let Some(existing) = inner.devices.get(&device_id) {
            if existing.kid != kid {
                return Err(ServerError::RegistrationDenied(
                    "device id is bound to a different device key".into(),
                ));
            }
            if existing.conn.is_some() && existing.last_seen.elapsed() < shared.heartbeat_timeout {
                return Err(ServerError::RegistrationDenied(
                    "device is already registered and online".into(),
                ));
            }
        }
    }

    // Single-use registration challenge (60 s), existing device-proof
    // path: purpose=registration, generation=0.
    let nonce = random_challenge();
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
    verify_device_proof(&proof, &payload, &verifying_key)
        .map_err(|e| ServerError::RegistrationDenied(e.reason().into()))?;

    let conn_id = {
        let mut inner = shared.inner.lock().expect("state mutex");
        inner.next_conn_id += 1;
        let conn_id = inner.next_conn_id;
        // Preserve displays learned from a previous registration.
        let displays = inner
            .devices
            .get(&device_id)
            .map(|d| d.displays.clone())
            .unwrap_or_default();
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
                conn: Some(Arc::clone(conn)),
                busy_session: None,
            },
        );
        conn_id
    };
    let mut w = Writer::new(msg::REGISTER_OK);
    w.str(&device_id);
    send_qfct(&conn.control_send, w.finish()).await?;
    Ok((device_id, conn_id))
}

async fn forward_handshake(shared: &Arc<Shared>, from: &Arc<ConnState>, payload: Vec<u8>) {
    let Some(session_id) = *from.active_session.lock().expect("conn mutex") else {
        return;
    };
    let peer = {
        let inner = shared.inner.lock().expect("state mutex");
        inner.sessions.get(&session_id).map(|session| {
            if Arc::ptr_eq(&session.agent_conn, from) {
                Arc::clone(&session.controller_conn)
            } else {
                Arc::clone(&session.agent_conn)
            }
        })
    };
    if let Some(peer) = peer {
        let _ = peer.control_send.send(TAG_HANDSHAKE_FRAME, payload).await;
    }
}

async fn handle_controller(
    _session: Session,
    conn: Arc<ConnState>,
    mut control_recv: ChannelReceiver,
    mut reader: Reader<'_>,
    shared: Arc<Shared>,
) -> Result<()> {
    let account_id = reader.str()?;
    let credential_blob = reader.opt_bytes()?;
    reader.finish()?;
    validate_label(&account_id, "account_id").map_err(|_| ServerError::Unauthorized)?;
    if let Some(blob) = credential_blob {
        // A presented credential must verify (issuer signature,
        // window, single-use) and belong to this account.
        // TODO(account-auth): without a credential, account identity
        // is asserted, not proven; bind to a real account session
        // before production.
        let credential = wire::credential_from_bytes(&blob)?;
        if credential.payload().account_id != account_id {
            send_error(&conn.control_send, &ServerError::Unauthorized).await;
            return Err(ServerError::Unauthorized);
        }
        let verified = {
            let mut inner = shared.inner.lock().expect("state mutex");
            verify_issued_authorization(
                &credential,
                &shared.issuer_signing_key.verifying_key(),
                now_unix_ms(),
                &mut inner.credential_registry,
            )
        };
        if verified.is_err() {
            send_error(&conn.control_send, &ServerError::Unauthorized).await;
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
        send_error(&conn.control_send, &ServerError::Revoked).await;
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
        if message.tag == TAG_HANDSHAKE_FRAME {
            forward_handshake(&shared, &conn, message.payload).await;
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
                                shared.log(
                                    "session_rejected",
                                    &format!(
                                        "account={account_id} device={device_id} code={}",
                                        err.code()
                                    ),
                                );
                                send_error(&conn.control_send, &err).await;
                            }
                        }
                    }
                    Err(err) => send_error(&conn.control_send, &err).await,
                }
            }
            msg::SESSION_CLOSE => {
                let active = *conn.active_session.lock().expect("conn mutex");
                if let Some(session_id) = active {
                    shared.teardown_session(session_id, "controller_closed");
                }
            }
            _ => break,
        }
    }

    let active = *conn.active_session.lock().expect("conn mutex");
    if let Some(session_id) = active {
        shared.teardown_session(session_id, "controller_disconnected");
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
    if requested.is_empty() || requested.contains(&Capability::AutomationExecute) {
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

    let (agent_conn, granted, session_id, credential, device_public_key, cancel_rx) = {
        let mut inner = shared.inner.lock().expect("state mutex");
        if inner.revoked_accounts.contains(account_id) || inner.revoked_devices.contains(device_id)
        {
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
        let device_public_key = device.public_key.clone();

        // Issue the short-term credential and verify it through the
        // existing path; only a verified snapshot enters the session.
        // Generation is 1 for every new session: the protocol
        // handshake requires hello.generation == 1.
        // TODO(lease-generation): session resume / lease renewal
        // generations are not implemented end-to-end yet.
        let session_id = random_challenge();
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
            credential_id: random_challenge(),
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
        inner.sessions.insert(
            session_id,
            SessionRecord {
                device_id: device_id.to_owned(),
                account_id: account_id.to_owned(),
                snapshot,
                cancel: cancel_tx,
                started: Instant::now(),
                agent_conn: Arc::clone(&agent_conn),
                controller_conn: Arc::clone(controller_conn),
            },
        );
        if let Some(device) = inner.devices.get_mut(device_id) {
            device.busy_session = Some(session_id);
        }
        *agent_conn.active_session.lock().expect("conn mutex") = Some(session_id);
        *controller_conn.active_session.lock().expect("conn mutex") = Some(session_id);
        (
            agent_conn,
            granted,
            session_id,
            issued,
            device_public_key,
            cancel_rx,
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
        let mut inner = shared.inner.lock().expect("state mutex");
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
    let (controller_receivers, agent_receivers) = match (
        controller_conn.take_receivers(shared.channel_timeout).await,
        agent_conn.take_receivers(shared.channel_timeout).await,
    ) {
        (Some(c), Some(a)) => (c, a),
        _ => {
            shared.teardown_session(session_id, "channel_setup_timeout");
            return Err(ServerError::Timeout);
        }
    };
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
        let bucket = Arc::new(TokenBucket::new(
            (shared.bandwidth > 0).then_some(shared.bandwidth),
        ));
        let mut tasks = tokio::task::JoinSet::new();
        // Relay tasks report (side, index, receiver) back for return.
        let mut controller_receivers = controller_receivers.into_iter();
        let mut agent_receivers = agent_receivers.into_iter();
        for index in 0..3 {
            let cancel = cancel_rx.clone();
            let bucket_up = Arc::clone(&bucket);
            let recv = controller_receivers.next().expect("3 receivers");
            let send = agent_conn.sender(index);
            tasks.spawn(async move {
                let (recv, _) = relay_direction(recv, send, bucket_up, cancel_bool(cancel)).await;
                (0usize, index, recv)
            });
            let cancel = cancel_rx.clone();
            let bucket_down = Arc::clone(&bucket);
            let recv = agent_receivers.next().expect("3 receivers");
            let send = controller_conn.sender(index);
            tasks.spawn(async move {
                let (recv, _) = relay_direction(recv, send, bucket_down, cancel_bool(cancel)).await;
                (1usize, index, recv)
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
                // One direction ended on its own (channel closed):
                // the session is over as a whole. Put its receiver
                // back into the collection below via a marker task.
                if let Some(Ok((side, index, recv))) = joined {
                    tasks.spawn(async move { (side, index, recv) });
                }
                shared.teardown_session(session_id, "channel_closed");
                "channel_closed".to_owned()
            }
        };

        // Collect every receiver back (relay tasks observe cancel).
        let mut controller_back: [Option<ChannelReceiver>; 3] = [None, None, None];
        let mut agent_back: [Option<ChannelReceiver>; 3] = [None, None, None];
        while let Some(joined) = tasks.join_next().await {
            if let Ok((side, index, recv)) = joined {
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
        // P0-08: a receiver ended by EOF/violation is never pooled
        // for the next session; only live receivers return.
        if controller_back
            .iter()
            .all(|r| r.as_ref().is_some_and(|r| !r.is_ended()))
        {
            controller_conn
                .return_receivers([
                    controller_back[0].take().expect("checked"),
                    controller_back[1].take().expect("checked"),
                    controller_back[2].take().expect("checked"),
                ])
                .await;
        }
        if agent_back
            .iter()
            .all(|r| r.as_ref().is_some_and(|r| !r.is_ended()))
        {
            agent_conn
                .return_receivers([
                    agent_back[0].take().expect("checked"),
                    agent_back[1].take().expect("checked"),
                    agent_back[2].take().expect("checked"),
                ])
                .await;
        }

        // Notify both ends (best effort).
        for conn in [&controller_conn, &agent_conn] {
            let mut w = Writer::new(msg::SESSION_CLOSED);
            w.str(&reason);
            let _ = send_qfct(&conn.control_send, w.finish()).await;
        }
    });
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

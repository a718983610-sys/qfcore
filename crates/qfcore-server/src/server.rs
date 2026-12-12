//! Coordination server: registry, matchmaking, relay supervision.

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
use qfcore_protocol::handshake::{now_unix_ms, random_challenge};
use qfcore_protocol::signature::{
    device_kid_from_uncompressed_point, verify_device_proof, AuthorizationPayloadV1,
    DeviceProofPayloadV1, DeviceProofPurpose,
};
use qfcore_protocol::{AuthorizationSnapshot, Capability};
use qfcore_transport::{QuicConnection, QuicEndpoint, TestTls, TransportError};
use tokio::sync::{mpsc, oneshot, watch};

use crate::client::ChannelKind;
use crate::registry::{DeviceInfo, SessionAuthorizer};
use crate::relay::{relay_direction, TokenBucket};
use crate::wire::{
    encode_channel_header, encode_device_list, encode_error, Reader, Writer, TAG_ACCEPTED,
    TAG_CHALLENGE, TAG_CHANNEL, TAG_CONNECT, TAG_HEARTBEAT, TAG_LIST, TAG_OFFER,
    TAG_OFFER_RESPONSE, TAG_OK, TAG_PROOF, TAG_REGISTER,
};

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
    /// A bounded wait (offer, channel setup, first frame) expired.
    Timeout,
    /// Device, account or session was revoked.
    Revoked,
    /// Registration proof or identity check failed.
    RegistrationDenied(String),
    /// Malformed control frame.
    Protocol(String),
    /// Error reported by the peer over the wire.
    Remote { code: String, message: String },
    /// QUIC transport failure.
    Transport(TransportError),
    /// Invalid server configuration.
    Config(String),
}

impl ServerError {
    pub fn protocol(message: impl Into<String>) -> Self {
        Self::Protocol(message.into())
    }
    pub fn remote(code: String, message: String) -> Self {
        Self::Remote { code, message }
    }
    /// Stable machine-readable error code (wire + logs).
    pub fn code(&self) -> &str {
        match self {
            Self::DeviceOffline => "DEVICE_OFFLINE",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::DeviceBusy => "DEVICE_BUSY",
            Self::AgentRejected => "AGENT_REJECTED",
            Self::Timeout => "TIMEOUT",
            Self::Revoked => "REVOKED",
            Self::RegistrationDenied(_) => "REGISTRATION_DENIED",
            Self::Protocol(_) => "PROTOCOL",
            Self::Remote { code, .. } => code,
            Self::Transport(_) => "TRANSPORT",
            Self::Config(_) => "CONFIG",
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
            Self::Protocol(m) => write!(f, "protocol error: {m}"),
            Self::Remote { code, message } => write!(f, "{code}: {message}"),
            Self::Transport(e) => write!(f, "transport error: {e}"),
            Self::Config(m) => write!(f, "config error: {m}"),
        }
    }
}

impl std::error::Error for ServerError {}

impl From<TransportError> for ServerError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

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
    /// How long channel setup (3 streams each side) may take.
    pub channel_timeout: Duration,
    /// Hard session lifetime bound (interim lease bound, see docs).
    pub session_max_duration: Duration,
    /// Aggregate per-session relay cap, bytes/sec; 0 = unlimited.
    pub session_bandwidth_bytes_per_sec: u64,
    pub quic_idle_timeout: Duration,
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
            verbose_logs: false,
        }
    }
}

struct DeviceRecord {
    name: String,
    platform: String,
    capabilities: Vec<Capability>,
    kid: [u8; 32],
    #[allow(dead_code)] // kept for re-verification / audit; kid is derived from it
    public_key: Vec<u8>,
    last_seen: Instant,
    conn_id: u64,
    connection: Option<QuicConnection>,
    control_tx: Option<mpsc::Sender<Vec<u8>>>,
    busy_session: Option<[u8; 16]>,
}

struct SessionRecord {
    device_id: String,
    account_id: String,
    #[allow(dead_code)] // verified snapshot retained for audit / future lease renewal
    snapshot: AuthorizationSnapshot,
    cancel: watch::Sender<bool>,
    started: Instant,
}

#[derive(Default)]
struct Inner {
    devices: HashMap<String, DeviceRecord>,
    sessions: HashMap<[u8; 16], SessionRecord>,
    pending_offers: HashMap<[u8; 16], oneshot::Sender<bool>>,
    credential_registry: SingleUseRegistry,
    revoked_devices: HashSet<String>,
    revoked_accounts: HashSet<String>,
    generations: HashMap<String, u64>,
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
            online: record.control_tx.is_some()
                && record.last_seen.elapsed() < self.heartbeat_timeout,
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
                    (Some(session.cancel), Some(session.device_id))
                }
                None => (None, None),
            }
        };
        if let Some(cancel) = cancel {
            let _ = cancel.send(true);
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
    addr: SocketAddr,
    endpoint: QuicEndpoint,
    shared: Arc<Shared>,
}

impl ServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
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
        self.endpoint.close();
        self.shared.log("server_shutdown", &self.addr.to_string());
    }
}

/// Server entry point.
pub struct Server;

impl Server {
    /// Bind and start accepting. Must be called inside a tokio runtime.
    pub fn start(config: ServerConfig) -> Result<ServerHandle, ServerError> {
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
        let endpoint =
            QuicEndpoint::server(config.bind, &config.tls, Some(config.quic_idle_timeout))?;
        let addr = endpoint.local_addr()?;
        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner::default()),
            authorizer: config.authorizer,
            issuer_signing_key: config.issuer_signing_key,
            issuer_id: config.issuer_id,
            issuer_kid: config.issuer_kid,
            heartbeat_timeout: config.heartbeat_timeout,
            offer_timeout: config.offer_timeout,
            channel_timeout: config.channel_timeout,
            session_max_duration: config.session_max_duration,
            bandwidth: config.session_bandwidth_bytes_per_sec,
            verbose_logs: config.verbose_logs,
        });
        shared.log("server_listening", &addr.to_string());

        let accept_endpoint = endpoint.clone();
        let accept_shared = shared.clone();
        tokio::spawn(async move {
            while let Some(result) = accept_endpoint.accept().await {
                match result {
                    Ok(conn) => {
                        let shared = accept_shared.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_connection(conn, shared).await {
                                // Per-connection failures are expected
                                // (probes, drops); they never take the
                                // server down.
                                let _ = err;
                            }
                        });
                    }
                    Err(_) => continue,
                }
            }
        });

        // Sweeper: heartbeat-stale devices lose their session;
        // sessions past max duration are torn down even if the relay
        // supervisor is somehow stuck.
        let sweep_shared = shared.clone();
        tokio::spawn(async move {
            let interval = (sweep_shared.heartbeat_timeout / 4)
                .clamp(Duration::from_millis(50), Duration::from_secs(1));
            loop {
                tokio::time::sleep(interval).await;
                let stale: Vec<[u8; 16]> = {
                    let inner = sweep_shared.inner.lock().expect("state mutex");
                    inner
                        .sessions
                        .iter()
                        .filter(|(_, session)| {
                            let heartbeat_stale =
                                inner.devices.get(&session.device_id).is_none_or(|d| {
                                    d.last_seen.elapsed() >= sweep_shared.heartbeat_timeout
                                });
                            heartbeat_stale
                                || session.started.elapsed() >= sweep_shared.session_max_duration
                        })
                        .map(|(id, _)| *id)
                        .collect()
                };
                for id in stale {
                    sweep_shared.teardown_session(id, "stale_or_expired");
                }
            }
        });

        Ok(ServerHandle {
            addr,
            endpoint,
            shared,
        })
    }
}

async fn recv_control(
    recv: &mut qfcore_transport::QuicRecvStream,
    timeout: Duration,
) -> Result<Vec<u8>, ServerError> {
    tokio::time::timeout(timeout, recv.recv_frame())
        .await
        .map_err(|_| ServerError::Timeout)?
        .map_err(ServerError::from)
}

async fn handle_connection(conn: QuicConnection, shared: Arc<Shared>) -> Result<(), ServerError> {
    let (mut send, mut recv) = tokio::time::timeout(shared.channel_timeout, conn.accept_bi())
        .await
        .map_err(|_| ServerError::Timeout)??;
    let frame = recv_control(&mut recv, shared.channel_timeout).await?;
    let (tag, mut reader) = Reader::new(&frame)?;
    match tag {
        TAG_REGISTER => handle_agent(conn, send, recv, &mut reader, shared).await,
        TAG_CONNECT => handle_controller(conn, send, recv, &mut reader, shared).await,
        TAG_LIST => {
            let account = reader.string()?;
            reader.finish()?;
            let devices = shared.list_devices(Some(&account));
            send.send_frame(&encode_device_list(&devices)).await?;
            let _ = send.finish().await;
            Ok(())
        }
        _ => {
            let err = ServerError::protocol("unknown first control tag");
            let _ = send.send_frame(&encode_error(&err)).await;
            Err(err)
        }
    }
}

fn validate_label(value: &str, what: &str) -> Result<(), ServerError> {
    if value.is_empty() || value.len() > 128 {
        return Err(ServerError::RegistrationDenied(format!(
            "{what} must be 1..=128 bytes"
        )));
    }
    Ok(())
}

async fn handle_agent(
    conn: QuicConnection,
    mut send: qfcore_transport::QuicSendStream,
    mut recv: qfcore_transport::QuicRecvStream,
    reader: &mut Reader<'_>,
    shared: Arc<Shared>,
) -> Result<(), ServerError> {
    // Control channel is created before registration completes and
    // stored in the registry before the OK frame is sent, so a
    // controller connecting the instant registration returns can
    // never observe a half-registered (offline-looking) device.
    let (control_tx, mut control_rx) = mpsc::channel::<Vec<u8>>(32);
    let result = register_agent(&conn, control_tx, &mut send, &mut recv, reader, &shared).await;
    let (device_id, conn_id) = match result {
        Ok(pair) => pair,
        Err(err) => {
            let _ = send.send_frame(&encode_error(&err)).await;
            shared.log("registration_denied", &err.to_string());
            return Err(err);
        }
    };
    shared.log("device_registered", &device_id);

    // Control writer: session offers go out on this stream while the
    // reader below consumes heartbeats and offer responses.
    let writer = tokio::spawn(async move {
        while let Some(frame) = control_rx.recv().await {
            if send.send_frame(&frame).await.is_err() {
                break;
            }
        }
    });

    // Control reader loop.
    loop {
        let frame = match recv.recv_frame().await {
            Ok(frame) => frame,
            Err(_) => break,
        };
        let Ok((tag, mut reader)) = Reader::new(&frame) else {
            break;
        };
        match tag {
            TAG_HEARTBEAT => {
                let mut inner = shared.inner.lock().expect("state mutex");
                if let Some(device) = inner.devices.get_mut(&device_id) {
                    if device.conn_id == conn_id {
                        device.last_seen = Instant::now();
                    }
                }
            }
            TAG_OFFER_RESPONSE => {
                let Ok(session_id) = reader.fixed::<16>() else {
                    break;
                };
                let Ok(accepted) = reader.u8() else { break };
                let pending = shared
                    .inner
                    .lock()
                    .expect("state mutex")
                    .pending_offers
                    .remove(&session_id);
                if let Some(tx) = pending {
                    let _ = tx.send(accepted != 0);
                }
            }
            _ => break,
        }
    }

    writer.abort();
    // Mark offline immediately (only if this connection is still the
    // registered one) and tear down any live session: a dead control
    // channel means the agent can no longer be supervised.
    let busy = {
        let mut inner = shared.inner.lock().expect("state mutex");
        match inner.devices.get_mut(&device_id) {
            Some(device) if device.conn_id == conn_id => {
                device.control_tx = None;
                device.connection = None;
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
    conn: &QuicConnection,
    control_tx: mpsc::Sender<Vec<u8>>,
    send: &mut qfcore_transport::QuicSendStream,
    recv: &mut qfcore_transport::QuicRecvStream,
    reader: &mut Reader<'_>,
    shared: &Arc<Shared>,
) -> Result<(String, u64), ServerError> {
    let device_id = reader.string()?;
    let name = reader.string()?;
    let platform = reader.string()?;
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
                // Same device id, different key: never silently rebind.
                // Rebinding is an ownership operation, not registration.
                return Err(ServerError::RegistrationDenied(
                    "device id is bound to a different device key".into(),
                ));
            }
            if existing.control_tx.is_some()
                && existing.last_seen.elapsed() < shared.heartbeat_timeout
            {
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
    let mut w = Writer::new(TAG_CHALLENGE);
    w.fixed(&nonce).u64(issued_at + challenge.valid_ms());
    send.send_frame(&w.finish()).await?;

    let frame = recv_control(recv, Duration::from_millis(challenge.valid_ms())).await?;
    let (tag, mut proof_reader) = Reader::new(&frame)?;
    if tag != TAG_PROOF {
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
        inner.devices.insert(
            device_id.clone(),
            DeviceRecord {
                name,
                platform,
                capabilities,
                kid,
                public_key,
                last_seen: Instant::now(),
                conn_id,
                connection: Some(conn.clone()),
                control_tx: Some(control_tx),
                busy_session: None,
            },
        );
        conn_id
    };
    send.send_frame(&Writer::new(TAG_OK).finish()).await?;
    Ok((device_id, conn_id))
}

struct Matched {
    session_id: [u8; 16],
    granted: Vec<Capability>,
    agent_conn: QuicConnection,
    cancel_rx: watch::Receiver<bool>,
}

async fn handle_controller(
    conn: QuicConnection,
    mut send: qfcore_transport::QuicSendStream,
    _recv: qfcore_transport::QuicRecvStream,
    reader: &mut Reader<'_>,
    shared: Arc<Shared>,
) -> Result<(), ServerError> {
    let account_id = reader.string()?;
    let device_id = reader.string()?;
    let requested = reader.capabilities()?;
    reader.finish()?;

    let matched = match matchmake(&shared, &account_id, &device_id, &requested).await {
        Ok(matched) => matched,
        Err(err) => {
            let _ = send.send_frame(&encode_error(&err)).await;
            shared.log(
                "session_rejected",
                &format!(
                    "account={account_id} device={device_id} code={}",
                    err.code()
                ),
            );
            return Err(err);
        }
    };
    let session_id = matched.session_id;
    let mut w = Writer::new(TAG_ACCEPTED);
    w.fixed(&session_id).capabilities(&matched.granted);
    if send.send_frame(&w.finish()).await.is_err() {
        shared.teardown_session(session_id, "controller_gone");
        return Err(ServerError::Transport(
            TransportError::UnexpectedEndOfStream,
        ));
    }
    shared.log(
        "session_started",
        &format!("account={account_id} device={device_id}"),
    );

    let outcome = run_relay(&conn, &matched, &shared).await;
    shared.teardown_session(session_id, "relay_ended");
    outcome
}

/// Validate, authorize, issue+verify the credential, reserve the
/// device, and get the agent's acceptance. On any failure after
/// reservation the reservation is rolled back.
async fn matchmake(
    shared: &Arc<Shared>,
    account_id: &str,
    device_id: &str,
    requested: &[Capability],
) -> Result<Matched, ServerError> {
    if requested.is_empty() || requested.contains(&Capability::AutomationExecute) {
        return Err(ServerError::Unauthorized);
    }
    let (agent_conn, control_tx, granted, session_id, cancel_rx) = {
        let mut inner = shared.inner.lock().expect("state mutex");
        if inner.revoked_accounts.contains(account_id) || inner.revoked_devices.contains(device_id)
        {
            return Err(ServerError::Revoked);
        }
        let device = inner
            .devices
            .get(device_id)
            .filter(|d| d.control_tx.is_some() && d.last_seen.elapsed() < shared.heartbeat_timeout)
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
        let agent_conn = device
            .connection
            .clone()
            .ok_or(ServerError::DeviceOffline)?;
        let control_tx = device
            .control_tx
            .clone()
            .ok_or(ServerError::DeviceOffline)?;

        // Issue the short-term credential and verify it through the
        // existing path; only a verified snapshot enters the session.
        let generation = {
            let entry = inner.generations.entry(device_id.to_owned()).or_insert(0);
            *entry += 1;
            *entry
        };
        let session_id = random_challenge();
        let now = now_unix_ms();
        let payload = AuthorizationPayloadV1 {
            issuer: shared.issuer_id.clone(),
            kid: shared.issuer_kid.clone(),
            account_id: account_id.to_owned(),
            device_id: device_id.to_owned(),
            session_id,
            generation,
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
        debug_assert!(granted.iter().all(|c| snapshot.capabilities().contains(c)));

        let (cancel_tx, cancel_rx) = watch::channel(false);
        inner.sessions.insert(
            session_id,
            SessionRecord {
                device_id: device_id.to_owned(),
                account_id: account_id.to_owned(),
                snapshot,
                cancel: cancel_tx,
                started: Instant::now(),
            },
        );
        if let Some(device) = inner.devices.get_mut(device_id) {
            device.busy_session = Some(session_id);
        }
        (agent_conn, control_tx, granted, session_id, cancel_rx)
    };

    // Notify the agent and wait for explicit acceptance.
    let (offer_tx, offer_rx) = oneshot::channel::<bool>();
    shared
        .inner
        .lock()
        .expect("state mutex")
        .pending_offers
        .insert(session_id, offer_tx);
    let mut w = Writer::new(TAG_OFFER);
    w.fixed(&session_id)
        .string(account_id)
        .capabilities(&granted);
    if control_tx.send(w.finish()).await.is_err() {
        shared.teardown_session(session_id, "agent_control_gone");
        return Err(ServerError::DeviceOffline);
    }
    match tokio::time::timeout(shared.offer_timeout, offer_rx).await {
        Ok(Ok(true)) => Ok(Matched {
            session_id,
            granted,
            agent_conn,
            cancel_rx,
        }),
        Ok(Ok(false)) => {
            shared.teardown_session(session_id, "agent_rejected");
            Err(ServerError::AgentRejected)
        }
        _ => {
            shared.teardown_session(session_id, "offer_timeout");
            Err(ServerError::Timeout)
        }
    }
}

/// Collect the controller's three channel streams, open the matching
/// three streams to the agent, then supervise six relay directions
/// until any of them ends, the session is cancelled, either
/// connection drops, or max duration hits.
async fn run_relay(
    controller: &QuicConnection,
    matched: &Matched,
    shared: &Arc<Shared>,
) -> Result<(), ServerError> {
    let session_id = matched.session_id;
    let mut controller_channels: HashMap<
        ChannelKind,
        (
            qfcore_transport::QuicSendStream,
            qfcore_transport::QuicRecvStream,
        ),
    > = HashMap::new();
    let deadline = tokio::time::Instant::now() + shared.channel_timeout;
    while controller_channels.len() < 3 {
        let (send, mut recv) = tokio::time::timeout_at(deadline, controller.accept_bi())
            .await
            .map_err(|_| ServerError::Timeout)??;
        let frame = recv_control(&mut recv, shared.channel_timeout).await?;
        let (tag, mut reader) = Reader::new(&frame)?;
        if tag != TAG_CHANNEL {
            return Err(ServerError::protocol("expected channel header"));
        }
        let header_session = reader.fixed::<16>()?;
        let kind = ChannelKind::from_wire(reader.u8()?)?;
        reader.finish()?;
        if header_session != session_id {
            return Err(ServerError::protocol("channel header session mismatch"));
        }
        // Duplicate kind: drop the extra stream, keep waiting for
        // the missing kinds until the deadline.
        controller_channels.entry(kind).or_insert((send, recv));
    }

    let bucket = Arc::new(TokenBucket::new(shared.bandwidth));
    let mut tasks = tokio::task::JoinSet::new();
    for kind in ChannelKind::ALL {
        let (c_send, c_recv) = controller_channels
            .remove(&kind)
            .expect("all three kinds collected");
        let (mut a_send, a_recv) =
            tokio::time::timeout(shared.channel_timeout, matched.agent_conn.open_bi())
                .await
                .map_err(|_| ServerError::Timeout)??;
        a_send
            .send_frame(&encode_channel_header(session_id, kind))
            .await?;
        let bucket_up = bucket.clone();
        let cancel_up = matched.cancel_rx.clone();
        tasks.spawn(async move { relay_direction(c_recv, a_send, &bucket_up, cancel_up).await });
        let bucket_down = bucket.clone();
        let cancel_down = matched.cancel_rx.clone();
        tasks
            .spawn(async move { relay_direction(a_recv, c_send, &bucket_down, cancel_down).await });
    }

    let mut cancel_rx = matched.cancel_rx.clone();
    tokio::select! {
        _ = cancel_rx.changed() => {}
        _ = tokio::time::sleep(shared.session_max_duration) => {
            shared.teardown_session(session_id, "max_duration");
        }
        _ = controller.closed() => {
            shared.teardown_session(session_id, "controller_disconnected");
        }
        _ = matched.agent_conn.closed() => {
            shared.teardown_session(session_id, "agent_disconnected");
        }
        _ = tasks.join_next() => {
            // One direction ended: the session is over as a whole.
            shared.teardown_session(session_id, "channel_closed");
        }
    }
    // Give relay tasks a brief grace period to observe cancellation
    // and drop their streams, then abort whatever remains so no
    // stream or task can dangle.
    let grace = tokio::time::sleep(Duration::from_millis(200));
    tokio::pin!(grace);
    loop {
        tokio::select! {
            _ = &mut grace => break,
            joined = tasks.join_next() => {
                if joined.is_none() { break; }
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

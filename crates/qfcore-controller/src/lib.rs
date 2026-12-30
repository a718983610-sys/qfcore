//! QFCore controller (control end).
//!
//! Connects to a QFCore server, authenticates, lists devices, opens a
//! session to a device (server matchmaking issues the credential; the
//! real protocol handshake then runs against the agent), and manages
//! the desktop / input / file channels. All application messages are
//! QFCT v1 (`qfcore_session::wire`, the unified format) riding the
//! `qfcore-session` channel layer (control/desktop/input/file);
//! handshake Envelope frames ride the control channel under
//! `TAG_HANDSHAKE_FRAME`. Credential, input sequencing, display
//! mapping and file manifest/resume semantics are reused from
//! `qfcore-protocol`.
//!
//! `ServerAuth` carries the account id, an optional issued
//! credential, and an optional account-authority token. When the
//! token is set it is sent on `AUTH_REQ` for the server to verify;
//! the server authorizer still decides device admission. TLS
//! currently uses the transport crate's pinned-certificate `TestTls`
//! shape. Oversize desktop frames are chunked (P1-03); see
//! `frame_codec`.

/// Display mapping: the protocol crate's model, re-exported.
pub use qfcore_protocol::display_compat;
pub mod audio;
pub mod frame_codec;
mod h264_decode;
pub mod product;
#[cfg(windows)]
mod wasapi_render;
/// QFCT v1 wire format (defined in the session crate, shared by all
/// three ends).
pub use qfcore_session::wire;

use qfcore_protocol::sync::RwLockExt as _;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::display_compat::{DisplayId, DisplaySet, LogicalPoint, PhysicalPoint};
use qfcore_protocol::authorization::Capability;
use qfcore_protocol::credential::IssuedAuthorization;
use qfcore_protocol::file_transfer::{
    random_transfer_id, read_chunk_at, sha256_of, ConfirmedBitmap, FileReceiver, Manifest,
};
use qfcore_protocol::handshake::{
    random_challenge, run_controller_handshake, ControllerParams, ControllerSession,
    HandshakeChannel, HandshakeConfig, HandshakeError,
};
use qfcore_protocol::input::{InputKind, InputSequencer};
use qfcore_protocol::resume::{
    decode_chunk_frame, encode_chunk_frame, ResumeError, ResumeReceiver, ResumeSender,
};
use qfcore_protocol::signature::device_kid_from_uncompressed_point;
use qfcore_session::wire::{
    audio_format, clipboard_format, decode_clipboard_file_list, encode_clipboard_file_list, msg,
    read_audio_config, validate_clipboard_payload, write_audio_config, AudioConfig, AudioFrame,
    Reader, WireError, Writer, AUDIO_FRAME_MAX_BYTES, CLIPBOARD_IMAGE_MAX_BYTES,
    CLIPBOARD_TEXT_MAX_BYTES, TAG_HANDSHAKE_FRAME, TAG_RELAY_KEY_FRAME,
};
use qfcore_session::{ChannelKind, ChannelReceiver, ChannelSender, SessionConfig, SessionError};
use qfcore_transport::{QuicEndpoint, TestTls, TransportError, DEFAULT_HANDSHAKE_TIMEOUT};
use tokio::sync::Mutex;

use frame_codec::{
    DecodedFrame, EncodedFrame, FrameChunk, FrameDecoder, FrameReassembler, FrameSink,
};

pub use qfcore_session::wire::{DeviceInfo, InputReceipt, RemoteEntry};

#[derive(Debug)]
pub enum ControllerError {
    /// Server/agent refused; `code` is a PROTOCOL-v1 §8 name.
    Remote {
        code: String,
        detail: String,
        retryable: bool,
        /// Correlation ids from the ERROR frame (B-16), when the
        /// peer sent them.
        trace_id: Option<String>,
        session_id: Option<[u8; 16]>,
    },
    Transport(TransportError),
    Session(SessionError),
    Handshake(HandshakeError),
    /// Peer bytes failed structural decode; `code` is the §8 code
    /// (MALFORMED_FRAME, or INCOMPATIBLE_VERSION — never downgraded).
    Decode {
        code: &'static str,
        detail: String,
    },
    FrameGap {
        expected: u64,
        got: u64,
    },
    /// Hash verification failed (integrity family); never silently
    /// accepted, never merged with authorization or I/O failures.
    HashMismatch(String),
    /// Local file I/O failure (io family; no wire meaning).
    Io(std::io::Error),
    /// Local caller input rejected before anything was sent.
    InvalidInput(String),
}
impl ControllerError {
    /// Remote/local refusal with `retryable` derived from the
    /// single registry table (B-03) — never a hardcoded flag.
    pub fn remote(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::remote_with_correlation(code, detail, None, None)
    }

    /// Remote refusal with ERROR-frame correlation ids (B-16).
    /// The code is contained to the registry at construction
    /// (B-13: unknown/internal peer codes become POLICY_DENIED,
    /// the proto sentinel becomes INTERNAL_ERROR) so `code`,
    /// Display and `protocol_code()` can never disagree, and
    /// `retryable` is derived from the contained code (B-03).
    pub fn remote_with_correlation(
        code: impl Into<String>,
        detail: impl Into<String>,
        trace_id: Option<String>,
        session_id: Option<[u8; 16]>,
    ) -> Self {
        let code = qfcore_protocol::contract::contain_wire_error_code(&code.into()).to_string();
        let retryable = qfcore_protocol::contract::wire_error_retryable(&code).unwrap_or(false);
        Self::Remote {
            code,
            detail: detail.into(),
            retryable,
            trace_id,
            session_id,
        }
    }
    pub fn decode(detail: impl Into<String>) -> Self {
        Self::Decode {
            code: "MALFORMED_FRAME",
            detail: detail.into(),
        }
    }
    /// PROTOCOL-v1 §8 semantics for every variant (裁决 6.4 registry
    /// in `docs/ERROR-CODE-MAPPING.md`). No generic bucket: identity
    /// refusal, Closed terminal, lease expiry, network failure,
    /// sequence error, illegal protocol and file families stay
    /// distinct; the proto sentinel never surfaces as a code.
    pub fn protocol_code(&self) -> &str {
        match self {
            // Already contained at construction (B-13); contain
            // again so a hand-built Remote cannot smuggle an
            // unregistered code through protocol_code().
            Self::Remote { code, .. } => qfcore_protocol::contract::contain_wire_error_code(code),
            Self::Transport(e) => e.protocol_code(),
            Self::Session(e) => e.protocol_code(),
            Self::Handshake(e) => qfcore_protocol::contract::contain_wire_error_code(e.code),
            Self::Decode { code, .. } => code,
            Self::FrameGap { .. } => "SEQUENCE_VIOLATION",
            // B-12: integrity / local I/O / local input are
            // distinct families, not malformed-frame / sentinel /
            // policy collapse.
            Self::HashMismatch(_) => "FILE_INTEGRITY_ERROR",
            Self::Io(_) => "FILE_IO_ERROR",
            Self::InvalidInput(_) => "INVALID_INPUT",
        }
    }
    /// Back-compat alias: the §8 code (see `protocol_code`).
    pub fn code(&self) -> &str {
        self.protocol_code()
    }
}
impl std::fmt::Display for ControllerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Remote {
                code,
                detail,
                retryable,
                trace_id,
                ..
            } => match trace_id {
                Some(trace_id) => write!(
                    f,
                    "remote refusal {code} (retryable={retryable}, trace_id={trace_id}): {detail}"
                ),
                None => {
                    write!(f, "remote refusal {code} (retryable={retryable}): {detail}")
                }
            },
            Self::Transport(e) => write!(f, "transport: {e:?}"),
            Self::Session(e) => write!(f, "session: {e}"),
            Self::Handshake(e) => write!(f, "handshake {}: {}", e.code, e.detail),
            Self::Decode { code, detail } => write!(f, "decode {code}: {detail}"),
            Self::FrameGap { expected, got } => write!(
                f,
                "desktop frame gap: expected seq {expected}, got {got}; keyframe required"
            ),
            Self::HashMismatch(d) => write!(f, "hash mismatch: {d}"),
            Self::Io(e) => write!(f, "io: {e}"),
            Self::InvalidInput(d) => write!(f, "invalid input: {d}"),
        }
    }
}
impl std::error::Error for ControllerError {}
impl From<TransportError> for ControllerError {
    fn from(e: TransportError) -> Self {
        Self::Transport(e)
    }
}
impl From<SessionError> for ControllerError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}
impl From<WireError> for ControllerError {
    fn from(e: WireError) -> Self {
        Self::Decode {
            code: e.protocol_code(),
            detail: e.detail,
        }
    }
}
impl From<HandshakeError> for ControllerError {
    fn from(e: HandshakeError) -> Self {
        Self::Handshake(e)
    }
}
impl From<std::io::Error> for ControllerError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<ResumeError> for ControllerError {
    fn from(e: ResumeError) -> Self {
        match e {
            ResumeError::ChunkHashMismatch | ResumeError::FileHashMismatch => {
                Self::HashMismatch(format!("resume receiver rejected data ({})", e.code()))
            }
            other => Self::remote(other.code(), format!("{other:?}")),
        }
    }
}
pub type Result<T> = std::result::Result<T, ControllerError>;

/// Server authentication.
///
/// `account_id` is what the client claims. `account_token`, when
/// set, is sent on `AUTH_REQ`; the server verifies the signature
/// and refuses the connection when the signed account disagrees
/// with `account_id`. Without a token the development path still
/// asserts `account_id`.
#[derive(Clone)]
pub struct ServerAuth {
    pub account_id: String,
    pub credential: Option<IssuedAuthorization>,
    pub account_token: Option<String>,
}

/// Immutable connection material retained by a QUIC-connected
/// [`Controller`] so it can establish a fresh connection and recover
/// an interrupted session without returning to the caller.
#[derive(Clone)]
struct ReconnectTarget {
    server: SocketAddr,
    tls_cert: Vec<u8>,
    tls_key: Vec<u8>,
    auth: ServerAuth,
}

/// Bounded recovery schedule. The default is the frozen F-04 policy:
/// at most three attempts, waiting 1 s, 2 s and 4 s respectively.
/// Callers may pass shorter delays for tests/embedded transports; the
/// attempt count is always capped at three so automatic recovery can
/// never become an unbounded reconnect loop.
#[derive(Debug, Clone)]
pub struct ReconnectPolicy {
    delays: Vec<Duration>,
}

impl ReconnectPolicy {
    /// Frozen per-interruption recovery budget: 1 s / 2 s / 4 s,
    /// maximum three attempts.
    pub fn standard() -> Self {
        let delays = qfcore_protocol::RECOVERY_BACKOFF_MS
            .into_iter()
            .take(qfcore_protocol::RECOVERY_MAX_ATTEMPTS as usize)
            .map(Duration::from_millis)
            .collect();
        Self { delays }
    }

    /// Custom attempt delays, capped at the frozen three-attempt
    /// maximum. An empty iterator falls back to [`Self::standard`].
    pub fn with_delays(delays: impl IntoIterator<Item = Duration>) -> Self {
        let mut delays: Vec<Duration> = delays
            .into_iter()
            .take(qfcore_protocol::RECOVERY_MAX_ATTEMPTS as usize)
            .collect();
        if delays.is_empty() {
            return Self::standard();
        }
        while delays.len() < qfcore_protocol::RECOVERY_MAX_ATTEMPTS as usize {
            delays.push(Duration::ZERO);
        }
        Self { delays }
    }

    pub fn delays(&self) -> &[Duration] {
        &self.delays
    }
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self::standard()
    }
}

async fn send_msg(send: &ChannelSender, bytes: Vec<u8>) -> Result<()> {
    // A-16: reliable-channel enqueue awaits queue space; a peer
    // that stopped reading must not hang the caller forever.
    // (Lossy desktop sends never block and return at once.)
    tokio::time::timeout(REQUEST_RESPONSE_TIMEOUT, send.send_qfct(bytes))
        .await
        .map_err(|_| ControllerError::remote("FRAME_TIMEOUT", "channel enqueue timed out"))??;
    Ok(())
}

/// A-16 waiting bounds. Request/response waits are never
/// unbounded: a peer that goes silent (lease expiry, crash,
/// partition) must surface FRAME_TIMEOUT, not hang the caller.
/// Streaming waits (`next_frame`, `next_audio_frame`) stay
/// unbounded by design — an idle desktop legitimately sends
/// nothing — but every wait for a *reply* is capped.
pub const CONTROL_RESPONSE_TIMEOUT: Duration = Duration::from_secs(35);
pub const REQUEST_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);
/// File/clipboard reply bound: generous because a bandwidth-
/// capped relay can legitimately pace 32 KiB chunks far apart,
/// and the agent may hash a large manifest before replying.
/// Still bounded — a dead peer surfaces FRAME_TIMEOUT.
pub const FILE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(120);
pub const AUDIO_START_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

async fn recv_msg_timeout(
    recv: &mut ChannelReceiver,
    timeout: Duration,
    what: &str,
) -> Result<Vec<u8>> {
    tokio::time::timeout(timeout, recv_msg(recv))
        .await
        .map_err(|_| {
            ControllerError::remote(
                "FRAME_TIMEOUT",
                format!("{what} timed out after {timeout:?}"),
            )
        })?
}

async fn recv_msg(recv: &mut ChannelReceiver) -> Result<Vec<u8>> {
    match recv.recv().await? {
        Some(message) => {
            if message.tag == u16::from(msg::SESSION_CLOSED) {
                let (_, mut r) = Reader::new(&message.payload)?;
                // A-10: bound and legacy shapes both readable.
                let reason = wire::read_session_closed(&mut r)
                    .map(|n| n.reason)
                    .unwrap_or_else(|_| "session closed".into());
                return Err(ControllerError::remote("SESSION_CLOSED", reason));
            }
            Ok(message.payload)
        }
        None => Err(ControllerError::remote(
            "TRANSPORT_LOST",
            "channel closed by peer",
        )),
    }
}

fn expect_not_error(kind: u8, r: &mut Reader) -> Result<()> {
    if kind == msg::ERROR {
        // B-03: retryable is recomputed from the code via the
        // registry table; the peer's flag is not trusted.
        let frame = wire::read_error_frame(r)?;
        Err(ControllerError::remote_with_correlation(
            frame.code,
            frame.detail,
            frame.trace_id,
            frame.session_id,
        ))
    } else {
        Ok(())
    }
}

/// Control channel as a synchronous protocol `HandshakeChannel`:
/// handshake Envelope frames ride tag `TAG_HANDSHAKE_FRAME` (payload
/// = bare Envelope; the LP4 prefix is stripped/added here, exactly
/// one prefix on the wire).
struct SessionHandshakeChannel {
    send: ChannelSender,
    /// Shared receiver: the protocol session borrows it during the
    /// handshake and the controller keeps using it afterwards. The
    /// lock is held across awaits, so a cancelled read can never
    /// lose the receiver.
    recv: Arc<Mutex<ChannelReceiver>>,
    handle: tokio::runtime::Handle,
}
impl std::fmt::Debug for SessionHandshakeChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionHandshakeChannel")
            .finish_non_exhaustive()
    }
}
impl HandshakeChannel for SessionHandshakeChannel {
    fn write_wire_frame(&mut self, wire: &[u8]) -> std::result::Result<(), HandshakeError> {
        if wire.len() <= 4 {
            return Err(HandshakeError::new(
                "MALFORMED_FRAME",
                "empty handshake frame",
            ));
        }
        let declared = u32::from_be_bytes(wire[0..4].try_into().unwrap()) as usize;
        if declared != wire.len() - 4 {
            return Err(HandshakeError::new(
                "MALFORMED_FRAME",
                "handshake length prefix mismatch",
            ));
        }
        let payload = wire[4..].to_vec();
        match self.handle.block_on(tokio::time::timeout(
            HANDSHAKE_WRITE_TIMEOUT,
            self.send.send(TAG_HANDSHAKE_FRAME, payload),
        )) {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(HandshakeError::new("TRANSPORT_LOST", format!("{e}"))),
            Err(_) => Err(HandshakeError::new(
                "FRAME_TIMEOUT",
                "handshake frame enqueue timed out",
            )),
        }
    }
    fn read_wire_frame(
        &mut self,
        deadline: Instant,
    ) -> std::result::Result<Vec<u8>, HandshakeError> {
        let timeout = deadline.saturating_duration_since(Instant::now());
        let result = self.handle.block_on(tokio::time::timeout(timeout, async {
            self.recv.lock().await.recv().await
        }));
        match result {
            Ok(Ok(Some(message))) if message.tag == TAG_HANDSHAKE_FRAME => Ok(message.payload),
            Ok(Ok(Some(_))) => Err(HandshakeError::new(
                "MALFORMED_FRAME",
                "non-handshake message during handshake",
            )),
            Ok(Ok(None)) => Err(HandshakeError::new(
                "TRANSPORT_LOST",
                "control channel closed during handshake",
            )),
            Ok(Err(e)) => Err(HandshakeError::new("TRANSPORT_LOST", format!("{e}"))),
            Err(_) => Err(HandshakeError::new(
                "FRAME_TIMEOUT",
                "handshake reply timed out",
            )),
        }
    }
}

pub struct Controller {
    session: qfcore_session::Session,
    control_send: ChannelSender,
    control_recv: Arc<Mutex<ChannelReceiver>>,
    pub account_id: String,
    /// Transparent relay (stage 3) opt-in. Default off: the
    /// terminating relay remains the default until a later stage
    /// flips it. When on, session open runs the bound ephemeral
    /// key exchange and seals desktop/input/file end to end; any
    /// failure refuses the session (fail closed, no plaintext
    /// fallback).
    transparent_relay: bool,
    /// Present only for controllers created by [`Controller::connect`]
    /// (QUIC). In-memory test controllers have no dial target and
    /// must reconnect through their embedding transport.
    reconnect: Option<ReconnectTarget>,
}

impl Controller {
    /// Connect to the server over QUIC and authenticate.
    pub async fn connect(server: SocketAddr, tls: &TestTls, auth: ServerAuth) -> Result<Self> {
        let (tls_cert, tls_key) = tls.to_parts();
        let target = ReconnectTarget {
            server,
            tls_cert,
            tls_key,
            auth: auth.clone(),
        };
        let bind: SocketAddr = if server.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let endpoint = QuicEndpoint::client(bind, tls, None)?;
        let conn = endpoint.connect(server, DEFAULT_HANDSHAKE_TIMEOUT).await?;
        let session = qfcore_session::Session::open(conn, SessionConfig::default()).await?;
        let mut controller = Self::from_session(session, auth).await?;
        controller.reconnect = Some(target);
        Ok(controller)
    }

    /// Authenticate over an already-established session channel layer
    /// (QUIC or in-memory pair; the latter is the e2e test transport).
    pub async fn from_session(session: qfcore_session::Session, auth: ServerAuth) -> Result<Self> {
        let control_send = session.sender(ChannelKind::Control);
        let mut control_recv = session
            .take_receiver(ChannelKind::Control)
            .ok_or_else(|| ControllerError::decode("control receiver already taken"))?;
        let credential = auth.credential.as_ref().map(wire::credential_to_bytes);
        send_msg(
            &control_send,
            wire::write_auth_req(
                &auth.account_id,
                credential.as_deref(),
                auth.account_token.as_deref(),
            ),
        )
        .await?;
        let bytes =
            recv_msg_timeout(&mut control_recv, CONTROL_RESPONSE_TIMEOUT, "auth response").await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::AUTH_OK {
            return Err(ControllerError::decode(format!(
                "expected AUTH_OK, got type {kind}"
            )));
        }
        let account = r.str()?;
        r.finish()?;
        if account != auth.account_id {
            return Err(ControllerError::decode(
                "server authenticated a different account",
            ));
        }
        Ok(Self {
            session,
            control_send,
            control_recv: Arc::new(Mutex::new(control_recv)),
            account_id: account,
            transparent_relay: false,
            reconnect: None,
        })
    }

    /// Receive one control response (sequential use only).
    /// `SESSION_CLOSED` is an asynchronous notification, not a
    /// response: a previous session's close notice queued on this
    /// connection must not poison the next request (P0-11), so it
    /// is skipped here. A teardown that fails a pending request
    /// still sends its ERROR after the notice.
    async fn recv_control(&self) -> Result<Vec<u8>> {
        self.recv_control_with_timeout(CONTROL_RESPONSE_TIMEOUT)
            .await
    }

    async fn recv_control_with_timeout(&self, timeout: Duration) -> Result<Vec<u8>> {
        // Overall deadline, not per-message: a stream of skipped
        // SESSION_CLOSED notices must not extend the wait
        // forever (A-16).
        let deadline = tokio::time::Instant::now() + timeout;
        let mut recv = self.control_recv.lock().await;
        loop {
            match tokio::time::timeout_at(deadline, recv_msg(&mut recv)).await {
                Ok(Err(ControllerError::Remote { ref code, .. })) if code == "SESSION_CLOSED" => {
                    continue;
                }
                Ok(other) => return other,
                Err(_) => {
                    return Err(ControllerError::remote(
                        "FRAME_TIMEOUT",
                        format!("control response timed out after {timeout:?}"),
                    ))
                }
            }
        }
    }

    /// A-16: a session needs the whole desktop/input/file
    /// receiver set. Checked inside `finish_open` before taking
    /// any receiver (a partial take would strand the taken
    /// ones); failure there is closed by the wrapper. Not
    /// checked before OPEN/RECOVER_REQ: the server's own
    /// verdict (e.g. SESSION_EXPIRED for a closed session) must
    /// reach the caller unmasked.
    fn ensure_receivers_available(&self) -> Result<()> {
        for kind in [ChannelKind::Desktop, ChannelKind::Input, ChannelKind::File] {
            if !self.session.has_receiver(kind) {
                return Err(ControllerError::decode(
                    "channel receiver already taken; open a fresh controller connection",
                ));
            }
        }
        Ok(())
    }

    /// Best-effort SESSION_CLOSE for a server session this
    /// connection will not use (A-16 leak paths outside
    /// finish_open: OPEN_OK for the wrong device, RECOVER_OK
    /// for the wrong session).
    async fn abort_server_session(&self, mut r: Reader<'_>) {
        self.session.disable_transparent();
        let reason = "controller aborting unusable session";
        let bytes = if let (Ok(id), Ok(generation)) = (r.fixed::<16>(), r.u64()) {
            wire::session_close_message(reason, id, generation)
        } else {
            // A truncated OPEN_OK might not even have supplied an id.
            let mut legacy = Writer::new(msg::SESSION_CLOSE);
            legacy.str(reason);
            legacy.finish()
        };
        let _ =
            tokio::time::timeout(Duration::from_secs(5), send_msg(&self.control_send, bytes)).await;
    }

    /// Opt in/out of transparent-relay sealing for sessions opened
    /// from this connection. The server must also run
    /// `RelayMode::Transparent` for the ciphertext-only guarantee;
    /// with a terminating server the envelopes still seal end to
    /// end (the server forwards payloads it cannot open).
    pub fn set_transparent_relay(&mut self, enabled: bool) {
        self.transparent_relay = enabled;
    }

    pub fn transparent_relay(&self) -> bool {
        self.transparent_relay
    }

    pub async fn list_devices(&mut self) -> Result<Vec<DeviceInfo>> {
        send_msg(&self.control_send, Writer::new(msg::LIST_REQ).finish()).await?;
        let bytes = self.recv_control().await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::LIST_RESP {
            return Err(ControllerError::decode(format!(
                "expected LIST_RESP, got type {kind}"
            )));
        }
        let n = r.u32()?;
        if n > 100_000 {
            return Err(ControllerError::decode("device list too large"));
        }
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(wire::read_device(&mut r)?);
        }
        r.finish()?;
        Ok(out)
    }

    /// Open a session to `device_id` with the requested capabilities.
    /// The server matchmakes (offline/unauthorized/busy/agent-rejected
    /// surface as `ControllerError::Remote` with the server's code),
    /// issues the short-term credential, and the protocol handshake
    /// then runs against the agent over the control channel.
    pub async fn open_session(
        &mut self,
        device_id: &str,
        requested: &[Capability],
    ) -> Result<Session> {
        let mut w = Writer::new(msg::OPEN_REQ);
        w.str(device_id);
        w.capabilities(requested);
        send_msg(&self.control_send, w.finish()).await?;
        let bytes = self.recv_control().await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::OPEN_OK {
            return Err(ControllerError::decode(format!(
                "expected OPEN_OK, got type {kind}"
            )));
        }
        let opened = r.str()?;
        if opened != device_id {
            self.abort_server_session(r).await;
            return Err(ControllerError::decode("server opened a different device"));
        }
        self.finish_open(device_id, r).await
    }

    /// Recover a transport-lost session (P0-11) on this fresh,
    /// re-authenticated connection: same session_id, generation
    /// advanced by exactly one by the server, fresh credential,
    /// full protocol handshake against the agent, fresh channel
    /// receivers. This is a complete re-establishment, not a
    /// channel liveness check. Unconfirmed input from the old
    /// generation is never replayed (fresh sequencer, fresh
    /// sequence space). A Closed/unknown session is refused
    /// SESSION_EXPIRED — open a new session instead.
    pub async fn recover_session(
        &mut self,
        session_id: [u8; 16],
        recovery_token: [u8; 16],
    ) -> Result<Session> {
        let mut w = Writer::new(msg::RECOVER_REQ);
        w.fixed(&session_id);
        w.fixed(&recovery_token);
        send_msg(&self.control_send, w.finish()).await?;
        let bytes = self.recv_control().await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::RECOVER_OK {
            return Err(ControllerError::decode(format!(
                "expected RECOVER_OK, got type {kind}"
            )));
        }
        let device_id = r.str()?;
        let session = self.finish_open(&device_id, r).await?;
        if session.session_id != session_id {
            let _ = session.close().await;
            return Err(ControllerError::decode(
                "server recovered a different session",
            ));
        }
        Ok(session)
    }

    /// Re-establish a transport-lost QUIC session without requiring the
    /// caller to dial, authenticate and retry by hand.
    ///
    /// After [`Session::into_recovery`] returns this session's id and
    /// rotated token, call this method on the same `Controller`. It
    /// closes the old connection so the server can park the session,
    /// then dials a fresh authenticated connection and runs
    /// [`recover_session`](Self::recover_session) under the frozen
    /// recovery budget (three attempts, 1 s / 2 s / 4 s). Transient
    /// failures (transport loss, timeout, `DEVICE_BUSY` while the old
    /// relay is draining) consume the next attempt; a permanent
    /// refusal returns immediately. On success `self` now owns the new
    /// connection and the returned session is generation + 1.
    pub async fn reconnect_session(
        &mut self,
        session_id: [u8; 16],
        recovery_token: [u8; 16],
    ) -> Result<Session> {
        self.reconnect_session_with_policy(session_id, recovery_token, &ReconnectPolicy::standard())
            .await
    }

    /// [`reconnect_session`](Self::reconnect_session) with an explicit
    /// bounded schedule (useful for embedded transports/tests). At
    /// most three attempts are ever made.
    pub async fn reconnect_session_with_policy(
        &mut self,
        session_id: [u8; 16],
        recovery_token: [u8; 16],
        policy: &ReconnectPolicy,
    ) -> Result<Session> {
        let Some(target) = self.reconnect.clone() else {
            return Err(ControllerError::InvalidInput(
                "automatic reconnect requires a Controller created by Controller::connect".into(),
            ));
        };
        // Closing the old transport makes the loss observable to the
        // server, which parks the session for the recovery token.
        self.session.close();
        let mut last_error: Option<String> = None;
        for delay in policy.delays() {
            if !delay.is_zero() {
                tokio::time::sleep(*delay).await;
            }
            let tls = match TestTls::from_parts(target.tls_cert.clone(), target.tls_key.clone()) {
                Ok(tls) => tls,
                Err(e) => return Err(ControllerError::from(e)),
            };
            let mut fresh = match Self::connect(target.server, &tls, target.auth.clone()).await {
                Ok(controller) => controller,
                Err(e) if Self::reconnect_error_transient(&e) => {
                    last_error = Some(e.to_string());
                    continue;
                }
                Err(e) => return Err(e),
            };
            match fresh.recover_session(session_id, recovery_token).await {
                Ok(session) => {
                    *self = fresh;
                    return Ok(session);
                }
                Err(e) if Self::reconnect_error_transient(&e) => {
                    last_error = Some(e.to_string());
                }
                Err(e) => return Err(e),
            }
        }
        Err(ControllerError::remote(
            "RECOVERY_DENIED",
            format!(
                "automatic recovery exhausted after {} attempts (last: {})",
                policy.delays().len(),
                last_error.unwrap_or_else(|| "no attempt was made".into())
            ),
        ))
    }

    fn reconnect_error_transient(error: &ControllerError) -> bool {
        match error {
            ControllerError::Remote { retryable, .. } => *retryable,
            // Dial/TLS failures are the transport-loss class this
            // supervisor exists to retry. Handshake and decode
            // failures stay permanent.
            ControllerError::Transport(_) => true,
            ControllerError::Session(e) => matches!(
                e,
                SessionError::Transport(_)
                    | SessionError::OpenTimeout
                    | SessionError::ChannelClosed { .. }
            ),
            ControllerError::Handshake(e) => {
                qfcore_protocol::contract::wire_error_retryable(e.code) == Some(true)
            }
            ControllerError::Decode { .. }
            | ControllerError::FrameGap { .. }
            | ControllerError::HashMismatch(_)
            | ControllerError::Io(_)
            | ControllerError::InvalidInput(_) => false,
        }
    }

    /// Re-present a recovery token on this connection and read the
    /// server's `RECOVER_OK` without a second handshake or channel
    /// takeover.
    ///
    /// The server answers a repeat of the token that just recovered
    /// this connection with the same generation and the same rotated
    /// token. That resend does not open another recovery.
    pub async fn resend_recovery(
        &mut self,
        session_id: [u8; 16],
        recovery_token: [u8; 16],
    ) -> Result<RecoveryAck> {
        let mut w = Writer::new(msg::RECOVER_REQ);
        w.fixed(&session_id);
        w.fixed(&recovery_token);
        send_msg(&self.control_send, w.finish()).await?;
        let bytes = self.recv_control().await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::RECOVER_OK {
            return Err(ControllerError::decode(format!(
                "expected RECOVER_OK, got type {kind}"
            )));
        }
        let device_id = r.str()?;
        let got_id = r.fixed::<16>()?;
        let generation = r.u64()?;
        let _credential = wire::read_credential(&mut r)?;
        let _device_public_key = r.bytes()?;
        let _displays = r.displays()?;
        let rotated = r.fixed::<16>()?;
        r.finish()?;
        if got_id != session_id {
            return Err(ControllerError::decode(
                "server recovered a different session",
            ));
        }
        Ok(RecoveryAck {
            device_id,
            session_id: got_id,
            generation,
            recovery_token: rotated,
        })
    }

    /// Shared OPEN_OK / RECOVER_OK tail. A-16: the server has
    /// already created (or recovered) the session and marked the
    /// device busy before this runs, so EVERY failure here —
    /// malformed grant, no displays, bad device key, handshake
    /// failure, key-exchange failure, missing receiver — must
    /// tell the server to tear the session down instead of
    /// leaking it until lease expiry, and must drop any
    /// transparent ciphers sealed for the failed session so they
    /// cannot contaminate a later one on this connection.
    async fn finish_open(&mut self, device_id: &str, r: Reader<'_>) -> Result<Session> {
        match self.finish_open_inner(device_id, r.clone()).await {
            Ok(session) => Ok(session),
            Err(err) => {
                self.abort_server_session(r).await;
                Err(err)
            }
        }
    }

    async fn finish_open_inner(&mut self, device_id: &str, mut r: Reader<'_>) -> Result<Session> {
        let session_id = r.fixed::<16>()?;
        let generation = r.u64()?;
        let credential = wire::read_credential(&mut r)?;
        let device_public_key = r.bytes()?;
        let displays = r.displays()?;
        let recovery_token = r.fixed::<16>()?;
        r.finish()?;
        if displays.is_empty() {
            return Err(ControllerError::decode("agent reported no displays"));
        }
        let display_set =
            Arc::new(RwLock::new(DisplaySet::new(displays).map_err(|e| {
                ControllerError::decode(format!("invalid display set: {e:?}"))
            })?));
        let device_verifying_key =
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&device_public_key)
                .map_err(|_| ControllerError::decode("server sent an invalid device public key"))?;
        let device_kid = device_kid_from_uncompressed_point(&device_public_key)
            .map_err(|e| ControllerError::decode(e.reason()))?;
        let granted = credential.payload().capabilities.clone();
        let params = ControllerParams {
            account_id: self.account_id.clone(),
            device_id: device_id.to_string(),
            session_id,
            generation,
            requested_capabilities: granted.clone(),
            challenge: random_challenge()
                .map_err(|e| ControllerError::decode(format!("secure random unavailable: {e}")))?,
            device_verifying_key,
            device_kid,
            issued: credential,
            attempt_zero_rtt: false,
            early_data: Vec::new(),
            tls_cert_kid: None,
        };

        // Protocol handshake with the agent over the control channel.
        let handle = tokio::runtime::Handle::current();
        let chan = SessionHandshakeChannel {
            send: self.control_send.clone(),
            recv: Arc::clone(&self.control_recv),
            handle,
        };
        let handshake = tokio::task::spawn_blocking(move || {
            run_controller_handshake(chan, &params, HandshakeConfig::default())
        })
        .await
        .map_err(|e| ControllerError::decode(format!("handshake task failed: {e}")))??;

        // Transparent relay stage 3: bound ephemeral key exchange
        // after the credential handshake, before any data channel
        // is handed out. Failure refuses the session; there is no
        // plaintext fallback when the mode was requested.
        if self.transparent_relay {
            // Failure is closed by the finish_open wrapper.
            self.transparent_key_exchange(session_id, generation, &device_verifying_key)
                .await?;
        }

        self.ensure_receivers_available()?;
        let take = |kind: ChannelKind| -> Result<(ChannelSender, ChannelReceiver)> {
            let recv = self
                .session
                .take_receiver(kind)
                .ok_or_else(|| ControllerError::decode("channel receiver already taken"))?;
            Ok((self.session.sender(kind), recv))
        };
        let (desktop_send, desktop_recv) = take(ChannelKind::Desktop)?;
        let (input_send, input_recv) = take(ChannelKind::Input)?;
        let (file_send, file_recv) = take(ChannelKind::File)?;
        Ok(Session {
            control_send: self.control_send.clone(),
            control_recv: Arc::clone(&self.control_recv),
            device_id: device_id.to_string(),
            session_id,
            generation,
            recovery_token,
            granted_capabilities: handshake.granted_capabilities.clone(),
            handshake: Some(handshake),
            first_frame_marked: false,
            desktop: DesktopChannel {
                send: desktop_send,
                recv: desktop_recv,
                decoder: FrameDecoder::new(),
                reassembler: FrameReassembler::new(),
                jitter: audio::JitterBuffer::default(),
                pending_frames: std::collections::VecDeque::new(),
                displays: Arc::clone(&display_set),
                selected: std::collections::HashSet::new(),
                displays_changed: Vec::new(),
            },
            input: InputChannel::new(input_send, input_recv, display_set, generation),
            file: FileChannel {
                send: file_send,
                recv: file_recv,
                session_id,
                generation,
            },
        })
    }

    /// Four-step bound key exchange (see
    /// `qfcore_session::transparent::key_exchange`): offer our
    /// ephemeral key, verify the agent's device-key signature over
    /// the transcript (session, generation, both keys), seal
    /// locally, confirm, and wait for the agent's ack that it has
    /// sealed too. Only then may data flow, so neither side ever
    /// sends plaintext into a sealed channel or ciphertext into
    /// an unsealed one.
    async fn transparent_key_exchange(
        &self,
        session_id: [u8; 16],
        generation: u64,
        device_verifying_key: &p256::ecdsa::VerifyingKey,
    ) -> Result<()> {
        use p256::ecdsa::signature::Verifier;
        use qfcore_session::transparent::{key_exchange as kx, Direction, EndpointKeys};

        let keys = EndpointKeys::generate()
            .map_err(|_| ControllerError::decode("ephemeral key generation failed"))?;
        let our_public = keys.public_key.clone();
        let offer = kx::Frame {
            kind: kx::OFFER,
            session_id,
            generation,
            public_key: our_public.clone(),
            signature: Vec::new(),
        };
        self.control_send
            .send(TAG_RELAY_KEY_FRAME, kx::encode(&offer))
            .await
            .map_err(|e| ControllerError::decode(format!("key offer send failed: {e}")))?;

        let accept = self
            .recv_key_frame(kx::ACCEPT, session_id, generation)
            .await?;
        let transcript = kx::transcript(&session_id, generation, &our_public, &accept.public_key);
        let signature = p256::ecdsa::Signature::from_slice(&accept.signature)
            .map_err(|_| ControllerError::decode("agent key signature malformed"))?;
        device_verifying_key
            .verify(&transcript, &signature)
            .map_err(|_| {
                ControllerError::decode(
                    "agent key exchange signature does not verify (possible relay substitution)",
                )
            })?;

        let agreement = keys
            .agree(
                &accept.public_key,
                &session_id,
                Direction::ControllerToAgent,
            )
            .map_err(|_| ControllerError::decode("key agreement failed"))?;
        // HMAC under the agreed key: the relay saw both public keys
        // and cannot forge this tag. The agent refuses an
        // unauthenticated CONFIRM.
        let confirm_mac = agreement.mac(kx::CONFIRM_LABEL, &transcript);
        let mac_key = agreement.mac_key();
        self.session.enable_transparent(agreement.ciphers);

        let confirm = kx::Frame {
            kind: kx::CONFIRM,
            session_id,
            generation,
            public_key: Vec::new(),
            signature: confirm_mac.to_vec(),
        };
        if let Err(e) = self
            .control_send
            .send(TAG_RELAY_KEY_FRAME, kx::encode(&confirm))
            .await
        {
            self.session.disable_transparent();
            return Err(ControllerError::decode(format!(
                "key confirm send failed: {e}"
            )));
        }
        let ack = match self.recv_key_frame(kx::ACK, session_id, generation).await {
            Ok(frame) => frame,
            Err(err) => {
                self.session.disable_transparent();
                return Err(err);
            }
        };
        if !qfcore_session::transparent::verify_exchange_mac(
            &mac_key,
            kx::ACK_LABEL,
            &transcript,
            &ack.signature,
        ) {
            self.session.disable_transparent();
            return Err(ControllerError::decode(
                "agent key-exchange ACK authentication failed",
            ));
        }
        // Frames the agent sent before sealing were plaintext and
        // the transparent relay dropped them, including possibly
        // the first keyframe. Request a fresh keyframe (sealed)
        // so the desktop stream restarts from a decodable base.
        let mut w = Writer::new(msg::KEYFRAME_REQ);
        w.u32(0);
        w.u64(u64::MAX);
        let _ = self
            .session
            .sender(ChannelKind::Desktop)
            .send_qfct(w.finish())
            .await;
        Ok(())
    }

    async fn recv_key_frame(
        &self,
        want_kind: u8,
        session_id: [u8; 16],
        generation: u64,
    ) -> Result<qfcore_session::transparent::key_exchange::Frame> {
        use qfcore_session::transparent::key_exchange as kx;
        let mut recv = self.control_recv.lock().await;
        // Overall exchange deadline: unrelated control traffic
        // must not reset the wait (A-16).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let message = tokio::time::timeout_at(deadline, recv.recv())
                .await
                .map_err(|_| ControllerError::decode("transparent key exchange timed out"))?
                .map_err(|e| ControllerError::decode(format!("control receive failed: {e}")))?
                .ok_or_else(|| ControllerError::decode("control channel closed"))?;
            if message.tag != TAG_RELAY_KEY_FRAME {
                // SESSION_CLOSED notices and other control traffic
                // are not key frames; a close here means the
                // session died mid-exchange.
                if wire::message_type(&message.payload) == Some(msg::SESSION_CLOSED) {
                    return Err(ControllerError::decode(
                        "session closed during key exchange",
                    ));
                }
                continue;
            }
            let frame = kx::decode(&message.payload)
                .ok_or_else(|| ControllerError::decode("malformed key exchange frame"))?;
            if frame.session_id != session_id || frame.generation != generation {
                return Err(ControllerError::decode(
                    "key exchange frame does not bind this session/generation",
                ));
            }
            // Explicit refusal from the peer (mode mismatch or a
            // CONFIRM the agent could not authenticate). Fail now;
            // do not sit in the exchange timeout.
            if frame.kind == kx::REJECT {
                let reason = frame.public_key.first().copied().unwrap_or(0);
                return Err(ControllerError::decode(format!(
                    "transparent key exchange rejected ({reason})"
                )));
            }
            if frame.kind != want_kind {
                return Err(ControllerError::decode(
                    "key exchange frame does not bind this session/generation",
                ));
            }
            return Ok(frame);
        }
    }

    /// Close the server connection.
    pub fn close(self) {
        self.session.close();
    }
}

#[cfg(test)]
mod controller_receive_tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_control_receive_keeps_receiver_available() {
        let (session, peer) = qfcore_session::Session::pair_memory(SessionConfig::default());
        let control_send = session.sender(ChannelKind::Control);
        let control_recv = session.take_receiver(ChannelKind::Control).unwrap();
        let controller = Controller {
            session,
            control_send,
            control_recv: Arc::new(Mutex::new(control_recv)),
            account_id: "alice".into(),
            transparent_relay: false,
            reconnect: None,
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(10), controller.recv_control())
                .await
                .is_err()
        );

        let mut reply = Writer::new(msg::LIST_RESP);
        reply.u32(0);
        let reply = reply.finish();
        peer.sender(ChannelKind::Control)
            .send_qfct(reply.clone())
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), controller.recv_control())
                .await
                .expect("receive after cancellation")
                .expect("receiver was preserved"),
            reply
        );
        controller.close();
        peer.close();
    }

    fn test_controller(session: qfcore_session::Session) -> Controller {
        let control_send = session.sender(ChannelKind::Control);
        let control_recv = session.take_receiver(ChannelKind::Control).unwrap();
        Controller {
            session,
            control_send,
            control_recv: Arc::new(Mutex::new(control_recv)),
            account_id: "alice".into(),
            transparent_relay: false,
            reconnect: None,
        }
    }

    #[tokio::test]
    async fn finish_open_failure_closes_server_session() {
        // A-16: OPEN_OK already created the session server-side;
        // a malformed grant tail must send SESSION_CLOSE instead
        // of leaking the busy session until lease expiry.
        let (session, peer) = qfcore_session::Session::pair_memory(SessionConfig::default());
        let mut peer_control = peer.take_receiver(ChannelKind::Control).unwrap();
        let mut controller = test_controller(session);
        let mut w = Writer::new(msg::OPEN_OK);
        w.str("dev-1");
        let bytes = w.finish(); // truncated: no session_id tail
        let (kind, mut r) = Reader::new(&bytes).unwrap();
        assert_eq!(kind, msg::OPEN_OK);
        let _device = r.str().unwrap();
        assert!(controller.finish_open("dev-1", r).await.is_err());
        let notice = tokio::time::timeout(Duration::from_secs(1), peer_control.recv())
            .await
            .expect("SESSION_CLOSE must be sent")
            .expect("recv ok")
            .expect("message present");
        assert_eq!(
            wire::message_type(&notice.payload),
            Some(msg::SESSION_CLOSE)
        );
        controller.close();
        peer.close();
    }

    #[tokio::test]
    async fn receiver_set_precheck_refuses_partial_take() {
        // A-16: finish_open checks the whole receiver set before
        // taking any, so a missing receiver cannot strand the
        // already-taken ones.
        let (session, peer) = qfcore_session::Session::pair_memory(SessionConfig::default());
        let _taken = session.take_receiver(ChannelKind::Desktop).unwrap();
        let controller = test_controller(session);
        assert!(controller.ensure_receivers_available().is_err());
        controller.close();
        peer.close();
    }

    #[tokio::test]
    async fn recv_control_times_out_overall_despite_closed_notices() {
        // A-16/A-17: skipped SESSION_CLOSED notices do not
        // extend the control-response deadline forever.
        let (session, peer) = qfcore_session::Session::pair_memory(SessionConfig::default());
        let controller = test_controller(session);
        let peer_send = peer.sender(ChannelKind::Control);
        let spammer = tokio::spawn(async move {
            loop {
                let mut w = Writer::new(msg::SESSION_CLOSED);
                w.str("stale");
                if peer_send.send_qfct(w.finish()).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let err = controller
            .recv_control_with_timeout(Duration::from_millis(120))
            .await
            .unwrap_err();
        assert_eq!(err.protocol_code(), "FRAME_TIMEOUT");
        spammer.abort();
        controller.close();
        peer.close();
    }
}

#[cfg(test)]
mod input_channel_receipt_tests {
    use super::*;
    use crate::display_compat::{DisplayId, DisplayInfo, Scale};

    fn input_channel() -> (
        InputChannel,
        qfcore_session::Session,
        qfcore_session::Session,
    ) {
        let (local, peer) = qfcore_session::Session::pair_memory(SessionConfig::default());
        let displays = Arc::new(RwLock::new(
            DisplaySet::new(vec![DisplayInfo {
                id: DisplayId(0),
                origin_x: 0,
                origin_y: 0,
                width_px: 320,
                height_px: 200,
                scale: Scale::unity(),
            }])
            .unwrap(),
        ));
        let channel = InputChannel::new(
            local.sender(ChannelKind::Input),
            local.take_receiver(ChannelKind::Input).unwrap(),
            displays,
            1,
        );
        (channel, local, peer)
    }

    #[tokio::test]
    async fn unconfirmed_effect_receipt_fences_generation_without_rewind() {
        let (mut channel, _local, peer) = input_channel();
        let seq = channel
            .send_event(&InputEvent::Key {
                code: 0x41,
                down: true,
            })
            .await
            .unwrap();
        channel.apply_receipt(InputReceipt::rejected(
            1,
            seq,
            "INPUT_UNCONFIRMED",
            "completion signal lost after dispatch",
        ));
        assert!(channel.is_fenced());
        assert!(channel.unconfirmed().is_empty());
        assert!(channel.pressed_keys().is_empty());
        assert_eq!(
            channel.sequencer.next_seq(),
            seq + 1,
            "a maybe-executed sequence must not be reused"
        );
        let refused = channel
            .send_event(&InputEvent::Key {
                code: 0x42,
                down: true,
            })
            .await
            .expect_err("a fenced generation must not accept more input");
        assert_eq!(refused.code(), "INPUT_UNCONFIRMED");
        peer.close();
    }

    #[tokio::test]
    async fn reused_sequence_never_matches_a_previous_attempt_receipt() {
        let (mut channel, _local, peer) = input_channel();
        let first = channel
            .send_event(&InputEvent::Key {
                code: 0x41,
                down: true,
            })
            .await
            .unwrap();
        // Pre-consumption rejection: receiver did not consume the
        // seq, so the sequencer legitimately rewinds and reuses it.
        channel.apply_receipt(InputReceipt::rejected(
            1,
            first,
            "POLICY_DENIED",
            "no keyboard capability",
        ));
        assert_eq!(channel.sequencer.next_seq(), first);

        let reused = channel
            .send_event(&InputEvent::Key {
                code: 0x42,
                down: true,
            })
            .await
            .unwrap();
        assert_eq!(reused, first, "the sequence number was reused");
        assert!(
            channel.receipts.is_empty(),
            "stale receipts for the old attempt must be discarded before the new send"
        );
        let err = channel
            .await_receipt(first, Duration::from_millis(10))
            .await
            .expect_err("no receipt for the new attempt has arrived yet");
        assert_eq!(err.code(), "INPUT_UNCONFIRMED", "got {err}");
        peer.close();
    }
}

/// Identity fields of a `RECOVER_OK` read back without attaching
/// the session's channels. Used when the same recovery token is
/// presented again on the connection that already recovered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAck {
    pub device_id: String,
    pub session_id: [u8; 16],
    pub generation: u64,
    pub recovery_token: [u8; 16],
}

pub struct Session {
    control_send: ChannelSender,
    control_recv: Arc<Mutex<ChannelReceiver>>,
    pub device_id: String,
    pub session_id: [u8; 16],
    pub generation: u64,
    /// Single-use recovery token for this generation (P0-11).
    /// Present it on a fresh authenticated connection via
    /// [`Controller::recover_session`] after transport loss; it
    /// rotates on every successful recovery.
    pub recovery_token: [u8; 16],
    pub granted_capabilities: Vec<Capability>,
    handshake: Option<ControllerSession>,
    first_frame_marked: bool,
    pub desktop: DesktopChannel,
    pub input: InputChannel,
    pub file: FileChannel,
}

impl Session {
    /// Read the agent clipboard text (needs `clipboard.read`;
    /// rides the file channel, see `FileChannel::clipboard_get_text`).
    pub async fn clipboard_get_text(&mut self) -> Result<String> {
        self.file.clipboard_get_text().await
    }

    /// Write text to the agent clipboard (needs `clipboard.write`).
    pub async fn clipboard_set_text(&mut self, text: &str) -> Result<()> {
        self.file.clipboard_set_text(text).await
    }

    /// Read the agent clipboard PNG image (needs `clipboard.read`).
    pub async fn clipboard_get_image(&mut self) -> Result<Vec<u8>> {
        self.file.clipboard_get_image().await
    }

    /// Write a PNG image to the agent clipboard
    /// (needs `clipboard.write`).
    pub async fn clipboard_set_image(&mut self, png: &[u8]) -> Result<()> {
        self.file.clipboard_set_image(png).await
    }

    /// Read the agent clipboard file list, paths only
    /// (needs `clipboard.read`).
    pub async fn clipboard_get_file_list(&mut self) -> Result<Vec<String>> {
        self.file.clipboard_get_file_list().await
    }

    /// Write a file list (paths only, no file contents) to the
    /// agent clipboard (needs `clipboard.write`).
    pub async fn clipboard_set_file_list(&mut self, paths: &[String]) -> Result<()> {
        self.file.clipboard_set_file_list(paths).await
    }

    /// Start the device audio stream (needs `audio.listen`;
    /// rides the desktop/media channel). Returns the negotiated
    /// shape; refusal is a Remote error with the exact code
    /// (`UNAUTHORIZED`, `AUDIO_FORMAT_UNSUPPORTED`,
    /// `AUDIO_UNAVAILABLE`, `FRAME_TOO_LARGE`).
    pub async fn start_audio(&mut self, config: AudioConfig) -> Result<AudioConfig> {
        self.desktop.start_audio(config).await
    }

    /// Next audio frame in seq order from the jitter buffer
    /// (see `audio::JitterBuffer` drop/gap policy).
    pub async fn next_audio_frame(&mut self) -> Result<AudioFrame> {
        self.desktop.next_audio_frame().await
    }

    /// Stop the audio stream. Idempotent.
    pub async fn stop_audio(&mut self) -> Result<()> {
        self.desktop.stop_audio().await
    }

    /// Tell the agent the first desktop frame decoded (protocol
    /// first-frame deadline). Call once after the first successful
    /// `desktop.next_frame`.
    pub async fn send_first_frame_marker(&mut self) -> Result<()> {
        if self.first_frame_marked {
            return Ok(());
        }
        if let Some(mut hs) = self.handshake.take() {
            let (hs, result) = tokio::task::spawn_blocking(move || {
                let result = hs.send_first_frame_marker();
                (hs, result)
            })
            .await
            .map_err(|e| ControllerError::decode(format!("marker task failed: {e}")))?;
            self.handshake = Some(hs);
            result?;
        }
        self.first_frame_marked = true;
        Ok(())
    }

    /// Read the next `SESSION_CLOSED` notice on this session's
    /// control channel and return its reason string. Does not send
    /// `SESSION_CLOSE`. Request helpers skip this notice so a
    /// finished session cannot poison the next call; this read is
    /// how a caller observes the reason the server already sent.
    pub async fn recv_closed_notice(&self, timeout: Duration) -> Result<String> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut recv = self.control_recv.lock().await;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(ControllerError::remote(
                    "FRAME_TIMEOUT",
                    "no SESSION_CLOSED notice",
                ));
            }
            match tokio::time::timeout(remaining, recv_msg(&mut recv)).await {
                Ok(Err(ControllerError::Remote { code, detail, .. }))
                    if code == "SESSION_CLOSED" =>
                {
                    return Ok(detail);
                }
                Ok(Err(err)) => return Err(err),
                Ok(Ok(_)) => {}
                Err(_) => {
                    return Err(ControllerError::remote(
                        "FRAME_TIMEOUT",
                        "no SESSION_CLOSED notice",
                    ));
                }
            }
        }
    }

    /// Release logical keys, close the handshake and tell the server
    /// to tear the relay down.
    pub async fn close(mut self) -> Result<()> {
        let mut first_err = self.input.release_all().await.err();
        if let Some(mut hs) = self.handshake.take() {
            let res = tokio::task::spawn_blocking(move || hs.send_close()).await;
            if let Ok(Err(e)) = res {
                first_err = first_err.or(Some(e.into()));
            }
        }
        // Enqueueing alone races the caller's connection teardown,
        // which discards queued messages and turns this clean close
        // into transport-loss parking on the server (CI fix9). Wait
        // for the server's terminal SESSION_CLOSED acknowledgement
        // instead: the server always answers a close with the notice,
        // and the supervisor replies to both controller and agent.
        let binding = (self.session_id, self.generation);
        let request = wire::session_close_message("controller closing", binding.0, binding.1);
        let close_result = tokio::time::timeout(Duration::from_secs(5), async {
            send_msg(&self.control_send, request).await?;
            let mut recv = self.control_recv.lock().await;
            loop {
                let Some(message) = recv.recv().await? else {
                    return Err(ControllerError::remote(
                        "TRANSPORT_LOST",
                        "channel closed by peer",
                    ));
                };
                if message.tag != u16::from(msg::SESSION_CLOSED) {
                    continue;
                }
                let (_, mut reader) = Reader::new(&message.payload)?;
                let notice = wire::read_session_closed(&mut reader)?;
                if !notice.bound_elsewhere(Some(binding)) {
                    return Ok(());
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            Err(ControllerError::remote(
                "FRAME_TIMEOUT",
                "session close acknowledgement timed out",
            ))
        });
        first_err = first_err.or(close_result.err());
        self.desktop.send.close();
        self.file.send.close();
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Abrupt disconnect: logical keys are released locally at once
    /// (protocol TransportLost semantics); nothing is replayed. The
    /// server connection itself is closed by dropping the
    /// `Controller` / calling `Controller::close`.
    pub fn disconnect(mut self) {
        self.input.release_local();
        self.desktop.send.close();
        self.file.send.close();
    }

    /// Transport lost: release logical keys locally at once and
    /// hand back the (session_id, recovery_token) pair needed to
    /// recover this session on a fresh connection (P0-11).
    /// Nothing unconfirmed is retained for replay.
    pub fn into_recovery(mut self) -> ([u8; 16], [u8; 16]) {
        self.input.release_local();
        self.desktop.send.close();
        self.file.send.close();
        (self.session_id, self.recovery_token)
    }
}

pub struct DesktopChannel {
    send: ChannelSender,
    recv: ChannelReceiver,
    decoder: FrameDecoder,
    reassembler: FrameReassembler,
    /// Audio frames demuxed off the media channel (P1-07).
    jitter: audio::JitterBuffer,
    /// Desktop frames decoded while waiting for audio (or the
    /// reverse); bounded, oldest dropped — the decoder already
    /// consumed them, so seq continuity is unaffected.
    pending_frames: std::collections::VecDeque<DecodedFrame>,
    /// Live display set, shared with the input channel so hotplug
    /// updates coordinate mapping at once (P1-08).
    displays: Arc<RwLock<DisplaySet>>,
    selected: std::collections::HashSet<DisplayId>,
    displays_changed: Vec<DisplaySet>,
}

/// Queue one display-set generation for the consumer, coalesced
/// to the latest snapshot (A-20/C-07): this is state, not an
/// event log — a flooding agent sending DISPLAYS_CHANGED in a
/// loop must not grow memory without bound while the consumer
/// never drains, and only the newest set matters (the live set
/// is already applied). Stricter than the budget capacity cap.
fn push_displays_changed(queue: &mut Vec<DisplaySet>, set: DisplaySet) {
    queue.clear();
    queue.push(set);
}

/// Drop selections the new snapshot does not still contain.
///
/// A display that disappeared is invalidated and is not put back
/// by a later call: this only retains ids present now. When the
/// removal empties a non-empty selection, the primary is the
/// explicit session fallback (same rule as the agent). An already
/// empty selection stays empty, so a notice does not invent a
/// selection the controller never made. Geometry changes keep the
/// id selected; the decoder baseline is dropped separately.
fn retain_live_selection(selected: &mut HashSet<DisplayId>, new_set: &DisplaySet) {
    let had_selection = !selected.is_empty();
    selected.retain(|id| new_set.display(*id).is_some());
    if selected.is_empty() && had_selection {
        selected.insert(new_set.primary().id);
    }
}

/// One demuxed media-channel message.
enum MediaEvent {
    Desktop(DecodedFrame),
    Audio,
    AudioStarted(AudioConfig),
    /// Chunk of an incomplete desktop frame, or a displays-changed
    /// notice already applied; keep reading.
    Pending,
}
impl DesktopChannel {
    pub fn decoder(&self) -> &FrameDecoder {
        &self.decoder
    }
    pub fn reassembler(&self) -> &FrameReassembler {
        &self.reassembler
    }
    /// Current display snapshot (hotplug-updated).
    pub fn displays(&self) -> DisplaySet {
        self.displays.read_recover().clone()
    }
    /// Display-set generations seen since the last drain
    /// (hotplug / resolution / scale changes, P1-08).
    pub fn take_displays_changed(&mut self) -> Vec<DisplaySet> {
        std::mem::take(&mut self.displays_changed)
    }
    /// Start/stop one display's independent frame stream.
    /// Enabling starts that display at seq 0 with a keyframe.
    pub async fn select_display(&mut self, display: DisplayId, enabled: bool) -> Result<()> {
        if self
            .displays
            .read()
            .expect("display lock")
            .display(display)
            .is_none()
        {
            return Err(ControllerError::InvalidInput(format!(
                "unknown display {display}"
            )));
        }
        let mut w = Writer::new(msg::SELECT_DISPLAY);
        w.u32(display.as_u32());
        w.bool(enabled);
        send_msg(&self.send, w.finish()).await?;
        if enabled {
            self.selected.insert(display);
        } else {
            self.selected.remove(&display);
            self.decoder.forget_display(display);
            self.reassembler.forget_display(display);
        }
        Ok(())
    }
    pub fn selected_displays(&self) -> Vec<DisplayId> {
        self.selected.iter().copied().collect()
    }
    /// Request a keyframe for one display (default: primary).
    pub async fn request_keyframe_display(&mut self, display: DisplayId) -> Result<()> {
        let mut w = Writer::new(msg::KEYFRAME_REQ);
        w.u32(display.as_u32());
        w.u64(self.decoder.last_seq(display).unwrap_or(u64::MAX));
        send_msg(&self.send, w.finish()).await
    }
    pub async fn request_keyframe(&mut self) -> Result<()> {
        let primary = self.displays.read_recover().primary().id;
        self.request_keyframe_display(primary).await
    }
    /// Receive and demux one media-channel message: desktop
    /// frames decode, audio frames enter the jitter buffer,
    /// AUDIO_START_OK surfaces to `start_audio`.
    async fn recv_media(&mut self) -> Result<MediaEvent> {
        let bytes = recv_msg(&mut self.recv).await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        let encoded = match kind {
            msg::DISPLAYS_CHANGED => {
                let generation = r.u64()?;
                let displays = r.displays()?;
                r.finish()?;
                let new_set = DisplaySet::new(displays)
                    .map_err(|e| ControllerError::decode(format!("invalid display set: {e:?}")))?
                    .with_generation(generation)
                    .ok_or_else(|| {
                        ControllerError::decode("display generation must be non-zero")
                    })?;
                // Removed/geometry/scale-changed displays lose
                // their baseline; next frame must be keyframe.
                let mut guard = self.displays.write_recover();
                for old in guard.displays() {
                    match new_set.display(old.id) {
                        Some(new) if new == old => {}
                        _ => {
                            self.decoder.forget_display(old.id);
                            self.reassembler.forget_display(old.id);
                        }
                    }
                }
                *guard = new_set.clone();
                drop(guard);
                retain_live_selection(&mut self.selected, &new_set);
                push_displays_changed(&mut self.displays_changed, new_set);
                return Ok(MediaEvent::Pending);
            }
            msg::AUDIO_FRAME => {
                let seq = r.u64()?;
                let timestamp_ms = r.u64()?;
                let config = read_audio_config(&mut r)?;
                let pcm = r.bytes()?;
                r.finish()?;
                if pcm.len() > AUDIO_FRAME_MAX_BYTES {
                    return Err(ControllerError::decode(format!(
                        "audio frame payload {} over cap",
                        pcm.len()
                    )));
                }
                // Same shape rules the agent enforces on start:
                // a frame claiming an unsupported format/rate or
                // a non-20ms payload never enters the jitter buffer.
                let config = config.validate().map_err(|code| {
                    ControllerError::decode(format!("audio frame config refused: {code}"))
                })?;
                if pcm.len() != config.frame_bytes() {
                    return Err(ControllerError::decode(format!(
                        "audio frame payload {} != negotiated {}",
                        pcm.len(),
                        config.frame_bytes()
                    )));
                }
                if timestamp_ms != seq.saturating_mul(u64::from(wire::AUDIO_FRAME_MS)) {
                    return Err(ControllerError::decode(
                        "audio frame timestamp does not match seq",
                    ));
                }
                self.jitter.push(AudioFrame {
                    seq,
                    timestamp_ms,
                    config,
                    pcm,
                });
                return Ok(MediaEvent::Audio);
            }
            msg::AUDIO_START_OK => {
                let config = read_audio_config(&mut r)?;
                r.finish()?;
                let config = config.validate().map_err(|code| {
                    ControllerError::decode(format!("audio start config refused: {code}"))
                })?;
                return Ok(MediaEvent::AudioStarted(config));
            }
            msg::DESKTOP_FRAME => {
                let display = DisplayId(r.u32()?);
                let seq = r.u64()?;
                let width = r.u32()?;
                let height = r.u32()?;
                let keyframe = r.bool()?;
                let base = r.u64()?;
                let codec = r.u8()?;
                let payload = r.bytes()?;
                r.finish()?;
                if payload.len() > wire::MAX_DESKTOP_ENCODED_BYTES {
                    return Err(ControllerError::decode(format!(
                        "desktop frame payload {} over encoded cap",
                        payload.len()
                    )));
                }
                EncodedFrame {
                    display,
                    seq,
                    width,
                    height,
                    keyframe,
                    base_seq: if base == u64::MAX { None } else { Some(base) },
                    codec,
                    payload,
                }
            }
            msg::DESKTOP_FRAME_CHUNK => {
                let display = DisplayId(r.u32()?);
                let seq = r.u64()?;
                let width = r.u32()?;
                let height = r.u32()?;
                let keyframe = r.bool()?;
                let base = r.u64()?;
                let codec = r.u8()?;
                let chunk_index = r.u32()?;
                let chunk_count = r.u32()?;
                let total_payload_len = r.u32()?;
                let payload = r.bytes()?;
                r.finish()?;
                let chunk = FrameChunk {
                    display,
                    seq,
                    width,
                    height,
                    keyframe,
                    base_seq: if base == u64::MAX { None } else { Some(base) },
                    codec,
                    chunk_index: u16::try_from(chunk_index)
                        .map_err(|_| ControllerError::decode("frame chunk_index over u16"))?,
                    chunk_count: u16::try_from(chunk_count)
                        .map_err(|_| ControllerError::decode("frame chunk_count over u16"))?,
                    total_payload_len,
                    payload,
                };
                match self.reassembler.push(chunk)? {
                    Some(frame) => frame,
                    None => return Ok(MediaEvent::Pending),
                }
            }
            _ => {
                return Err(ControllerError::decode(format!(
                    "expected media message, got {kind}"
                )));
            }
        };
        let decoded = self.decoder.decode(&encoded)?;
        Ok(MediaEvent::Desktop(decoded))
    }

    fn queue_frame(&mut self, frame: DecodedFrame) {
        // C-04: count cap (8) x 64 MiB frames was 512 MiB; the
        // byte cap binds first. Drop oldest until both fit; a
        // single maximum frame always fits an empty queue.
        const PENDING_FRAME_CAPACITY: usize =
            qfcore_protocol::budget::CONTROLLER_PENDING_FRAME_CAPACITY;
        const PENDING_MAX_BYTES: usize =
            qfcore_protocol::budget::CONTROLLER_PENDING_FRAME_MAX_BYTES;
        let mut retained: usize = self.pending_frames.iter().map(|f| f.bgra.len()).sum();
        while !self.pending_frames.is_empty()
            && (self.pending_frames.len() >= PENDING_FRAME_CAPACITY
                || retained + frame.bgra.len() > PENDING_MAX_BYTES)
        {
            if let Some(old) = self.pending_frames.pop_front() {
                retained -= old.bgra.len();
            }
        }
        self.pending_frames.push_back(frame);
    }

    /// Receive and decode the next desktop frame, delivering it
    /// to `sink`. Audio frames arriving meanwhile are buffered
    /// in the jitter buffer, never lost or mistaken for video.
    pub async fn next_frame(&mut self, sink: &mut dyn FrameSink) -> Result<DecodedFrame> {
        if let Some(frame) = self.pending_frames.pop_front() {
            sink.on_frame(&frame);
            return Ok(frame);
        }
        loop {
            match self.recv_media().await {
                Ok(MediaEvent::Desktop(frame)) => {
                    sink.on_frame(&frame);
                    return Ok(frame);
                }
                Ok(MediaEvent::Audio | MediaEvent::Pending) => continue,
                Ok(MediaEvent::AudioStarted(_)) => continue,
                // Lossy desktop: a gap (dropped frame, or plaintext
                // frames the transparent relay dropped before key
                // exchange sealed the channel) is healed by a fresh
                // keyframe, never by decoding a delta without its
                // base and never by failing the session.
                Err(ControllerError::FrameGap { .. }) => {
                    let _ = self.request_keyframe().await;
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Start audio (P1-07): local shape pre-check, then
    /// AUDIO_START_REQ; waits for AUDIO_START_OK, demuxing
    /// desktop/audio traffic meanwhile. Refusal surfaces as
    /// the agent's exact ERROR code.
    pub async fn start_audio(&mut self, config: AudioConfig) -> Result<AudioConfig> {
        if let Err(code) = config.validate() {
            return Err(ControllerError::remote(
                code,
                "audio shape refused locally before sending",
            ));
        }
        self.start_audio_raw(config).await
    }

    /// Raw-shape start without the local pre-check: reserved
    /// formats reach the agent, which refuses them explicitly
    /// (the agent enforces independently either way).
    pub async fn start_audio_raw(&mut self, config: AudioConfig) -> Result<AudioConfig> {
        self.jitter.reset();
        let mut w = Writer::new(msg::AUDIO_START_REQ);
        write_audio_config(&mut w, config);
        send_msg(&self.send, w.finish()).await?;
        let deadline = tokio::time::Instant::now() + AUDIO_START_TIMEOUT;
        loop {
            let event = tokio::time::timeout_at(deadline, self.recv_media())
                .await
                .map_err(|_| {
                    ControllerError::remote("FRAME_TIMEOUT", "audio start response timed out")
                })?;
            match event {
                Ok(MediaEvent::AudioStarted(running)) => return Ok(running),
                Ok(MediaEvent::Desktop(frame)) => self.queue_frame(frame),
                Ok(MediaEvent::Audio | MediaEvent::Pending) => continue,
                // Lossy desktop demux: a frame gap (e.g. plaintext
                // frames dropped before the transparent relay
                // sealed) heals via keyframe request, exactly as
                // in next_frame — it must not fail audio start or
                // mask the agent's ERROR reply behind it.
                Err(ControllerError::FrameGap { .. }) => {
                    let _ = self.request_keyframe().await;
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Convenience: 48 kHz stereo PCM, the default shape.
    pub async fn start_audio_default(&mut self) -> Result<AudioConfig> {
        self.start_audio(AudioConfig {
            format: audio_format::PCM_S16LE,
            sample_rate: 48_000,
            channels: 2,
        })
        .await
    }

    /// Next audio frame in seq order. Desktop frames arriving
    /// meanwhile queue for `next_frame` (bounded). A missing
    /// seq is skipped (counted in jitter stats) only once
    /// several later frames are buffered, so a merely
    /// reordered frame is not declared lost.
    pub async fn next_audio_frame(&mut self) -> Result<AudioFrame> {
        loop {
            if let Some(frame) = self.jitter.pop() {
                return Ok(frame);
            }
            if self.jitter.len() >= 5 {
                if let Some(frame) = self.jitter.pop_skip_gap() {
                    return Ok(frame);
                }
            }
            match self.recv_media().await {
                Ok(MediaEvent::Desktop(frame)) => self.queue_frame(frame),
                Ok(MediaEvent::Audio | MediaEvent::Pending) => continue,
                Ok(MediaEvent::AudioStarted(_)) => continue,
                // Same lossy-desktop gap healing as next_frame.
                Err(ControllerError::FrameGap { .. }) => {
                    let _ = self.request_keyframe().await;
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
    }

    pub fn jitter_stats(&self) -> audio::JitterStats {
        self.jitter.stats()
    }

    /// Stop audio. Idempotent; buffered frames are dropped.
    pub async fn stop_audio(&mut self) -> Result<()> {
        let w = Writer::new(msg::AUDIO_STOP_REQ);
        send_msg(&self.send, w.finish()).await?;
        self.jitter.reset();
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputEvent {
    PointerMove {
        display: DisplayId,
        logical: LogicalPoint,
    },
    PointerButton {
        display: DisplayId,
        logical: LogicalPoint,
        button: u8,
        down: bool,
    },
    Wheel {
        display: DisplayId,
        logical: LogicalPoint,
        delta_x: i32,
        delta_y: i32,
    },
    Key {
        code: u32,
        down: bool,
    },
    Text(String),
}

pub struct InputChannel {
    send: ChannelSender,
    recv: ChannelReceiver,
    generation: u64,
    sequencer: InputSequencer,
    displays: Arc<RwLock<DisplaySet>>,
    pressed_keys: HashSet<u32>,
    pressed_buttons: HashSet<u8>,
    /// Sent-but-unconfirmed input batches (P1-09): seq -> sent-at.
    /// A batch leaves only via its agent receipt (executed or
    /// rejected); timeout reports it, never assumes success, and
    /// transport loss drops the whole map with the channel —
    /// unconfirmed input is never replayed after recovery
    /// (fresh channel, fresh generation, fresh sequence space).
    pending: BTreeMap<u64, Instant>,
    /// Earliest seq rejected without being consumed receiver-side
    /// (A-23); once every pending batch is receipted, the
    /// sequencer rewinds to it so the next input reuses the seq
    /// instead of gap-failing forever.
    rewind_to: Option<u64>,
    /// Receipts received but not yet consumed by `await_receipt`.
    receipts: VecDeque<InputReceipt>,
    /// The agent reported that this input generation is no longer
    /// usable (for example its backend may have injected an event
    /// but lost the completion signal). Continuing to assign sequence
    /// numbers on the same generation can only produce rejected
    /// receipts; the controller must recover/rebind instead.
    fenced_code: Option<&'static str>,
}
impl InputChannel {
    fn new(
        send: ChannelSender,
        recv: ChannelReceiver,
        displays: Arc<RwLock<DisplaySet>>,
        generation: u64,
    ) -> Self {
        Self {
            send,
            recv,
            generation,
            sequencer: InputSequencer::new(),
            displays,
            pressed_keys: HashSet::new(),
            pressed_buttons: HashSet::new(),
            pending: BTreeMap::new(),
            rewind_to: None,
            receipts: VecDeque::new(),
            fenced_code: None,
        }
    }
    fn terminal_receipt_code(code: &str) -> Option<&'static str> {
        match code {
            "INPUT_UNCONFIRMED" => Some("INPUT_UNCONFIRMED"),
            "SESSION_EXPIRED" => Some("SESSION_EXPIRED"),
            "LEASE_EXPIRED" => Some("LEASE_EXPIRED"),
            "REVOKED" | "DEVICE_REVOKED" => Some("REVOKED"),
            _ => None,
        }
    }
    /// True when an agent receipt fenced this input generation.
    pub fn is_fenced(&self) -> bool {
        self.fenced_code.is_some()
    }
    /// Sequence numbers sent but not yet receipt-confirmed.
    pub fn unconfirmed(&self) -> Vec<u64> {
        self.pending.keys().copied().collect()
    }
    /// Unconfirmed batches older than `max_age`: explicit timeout
    /// report (P1-09). They stay pending — reported, not assumed
    /// executed and not silently dropped.
    pub fn unconfirmed_older_than(&self, max_age: Duration) -> Vec<u64> {
        let now = Instant::now();
        self.pending
            .iter()
            .filter(|(_, sent)| now.duration_since(**sent) >= max_age)
            .map(|(seq, _)| *seq)
            .collect()
    }
    fn apply_receipt(&mut self, receipt: InputReceipt) {
        // Bounded receipt buffer (P1-11): a peer flooding receipts
        // (or a caller never awaiting them) must not grow memory;
        // oldest unconsumed receipts drop first.
        const RECEIPTS_MAX: usize = qfcore_protocol::budget::CONTROLLER_RECEIPTS_CAPACITY;
        while self.receipts.len() >= RECEIPTS_MAX {
            self.receipts.pop_front();
        }
        // A stale-generation receipt never confirms this
        // generation's same-numbered batch (seq space restarts).
        if receipt.generation == self.generation && self.fenced_code.is_none() {
            let was_pending = self.pending.remove(&receipt.input_seq).is_some();
            if receipt.executed {
                self.sequencer.acknowledge(receipt.input_seq);
            } else if was_pending {
                if let Some(code) = Self::terminal_receipt_code(&receipt.code) {
                    // The agent has closed this input generation. Do
                    // NOT rewind: the receiver consumed the sequence,
                    // and reusing it would only loop on rejected
                    // receipts. Every still-pending later batch is
                    // part of the same fenced generation.
                    self.fenced_code = Some(code);
                    self.pending.clear();
                    self.rewind_to = None;
                    self.release_local();
                } else if receipt.code != "SEQUENCE_VIOLATION" {
                    // Rejected inputs are not consumed receiver-side;
                    // gap rejections (SEQUENCE_VIOLATION) are the
                    // knock-on of an earlier rejection, whose seq is
                    // the rewind target — not their own.
                    self.rewind_to = Some(match self.rewind_to {
                        Some(current) => current.min(receipt.input_seq),
                        None => receipt.input_seq,
                    });
                }
            }
            if self.fenced_code.is_none() && self.pending.is_empty() {
                if let Some(target) = self.rewind_to.take() {
                    self.sequencer.rewind_to_rejected(target);
                }
            }
        }
        self.receipts.push_back(receipt);
    }
    /// Drain already-arrived receipts without blocking.
    async fn drain_receipts(&mut self) {
        while let Ok(Ok(Some(message))) =
            tokio::time::timeout(Duration::ZERO, self.recv.recv()).await
        {
            if let Ok((kind, mut r)) = Reader::new(&message.payload) {
                if kind == msg::INPUT_RECEIPT {
                    if let Ok(receipt) = InputReceipt::decode(&mut r) {
                        self.apply_receipt(receipt);
                    }
                }
            }
        }
    }
    /// Receive one receipt into the buffer, waiting up to
    /// `timeout`. `Ok(false)` = none arrived.
    async fn recv_receipt_buffered(&mut self, timeout: Duration) -> Result<bool> {
        self.drain_receipts().await;
        if !self.receipts.is_empty() {
            return Ok(true);
        }
        match tokio::time::timeout(timeout, self.recv.recv()).await {
            Err(_) => Ok(false),
            Ok(Err(e)) => Err(e.into()),
            Ok(Ok(None)) => Err(ControllerError::remote(
                "TRANSPORT_LOST",
                format!(
                    "input channel closed with unconfirmed batches {:?}",
                    self.unconfirmed()
                ),
            )),
            Ok(Ok(Some(message))) => {
                let (kind, mut r) = Reader::new(&message.payload)?;
                if kind != msg::INPUT_RECEIPT {
                    return Err(ControllerError::decode(format!(
                        "expected INPUT_RECEIPT, got {kind}"
                    )));
                }
                let receipt = InputReceipt::decode(&mut r)?;
                self.apply_receipt(receipt);
                Ok(true)
            }
        }
    }
    /// Next input receipt, waiting up to `timeout` (`Ok(None)` =
    /// none arrived; pending batches stay unconfirmed).
    pub async fn next_receipt(&mut self, timeout: Duration) -> Result<Option<InputReceipt>> {
        if self.recv_receipt_buffered(timeout).await? {
            Ok(self.receipts.pop_front())
        } else {
            Ok(None)
        }
    }
    /// Wait for the receipt of batch `input_seq`. On timeout the
    /// batch is reported INPUT_UNCONFIRMED — explicitly not
    /// assumed executed — and stays pending for a late receipt.
    pub async fn await_receipt(
        &mut self,
        input_seq: u64,
        timeout: Duration,
    ) -> Result<InputReceipt> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(pos) = self
                .receipts
                .iter()
                .position(|r| r.generation == self.generation && r.input_seq == input_seq)
            {
                return Ok(self.receipts.remove(pos).expect("position found"));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || !self.recv_receipt_buffered(remaining).await? {
                return Err(ControllerError::remote(
                    "INPUT_UNCONFIRMED",
                    format!(
                        "no receipt for input batch {input_seq} (generation {}) within {timeout:?}; unconfirmed={:?}",
                        self.generation,
                        self.unconfirmed()
                    ),
                ));
            }
        }
    }
    pub fn displays(&self) -> DisplaySet {
        self.displays.read_recover().clone()
    }
    pub fn pressed_keys(&self) -> &HashSet<u32> {
        &self.pressed_keys
    }
    fn physical(&self, display: DisplayId, logical: LogicalPoint) -> Result<PhysicalPoint> {
        self.displays
            .read()
            .expect("display lock")
            .to_physical(display, logical)
            .map_err(|e| ControllerError::InvalidInput(format!("coordinate mapping failed: {e:?}")))
    }
    /// Encode and send one event. Coordinates are converted from the
    /// display's logical space to virtual-screen physical pixels via
    /// `display_compat` (multi-monitor / DPI aware).
    pub async fn send_event(&mut self, event: &InputEvent) -> Result<u64> {
        self.drain_receipts().await;
        if let Some(code) = self.fenced_code {
            return Err(ControllerError::remote(
                code,
                "input generation fenced by the agent; recover the session before sending more input",
            ));
        }
        let (kind, numbered_kind) = match event {
            InputEvent::PointerMove { .. } => (1u8, InputKind::PointerMove),
            InputEvent::PointerButton { .. } => (2, InputKind::PointerClick),
            InputEvent::Wheel { .. } => (3, InputKind::PointerClick),
            InputEvent::Key { .. } => (4, InputKind::Key),
            InputEvent::Text(_) => (5, InputKind::Text),
        };
        // Backpressure (P1-11): unconfirmed batches are never
        // silently dropped (P1-09), so a full pending map refuses
        // new input until receipts arrive or the channel rebuilds.
        const PENDING_INPUT_MAX: usize = qfcore_protocol::budget::CONTROLLER_PENDING_INPUT_CAPACITY;
        if self.pending.len() >= PENDING_INPUT_MAX {
            return Err(ControllerError::InvalidInput(
                "too many unconfirmed input batches; await receipts".into(),
            ));
        }
        // Validate coordinates before consuming a sequence number.
        let physical = match event {
            InputEvent::PointerMove { display, logical }
            | InputEvent::PointerButton {
                display, logical, ..
            }
            | InputEvent::Wheel {
                display, logical, ..
            } => Some(self.physical(*display, *logical)?),
            _ => None,
        };
        let numbered = self
            .sequencer
            .submit(numbered_kind)
            .map_err(|e| ControllerError::InvalidInput(e.reason().into()))?;
        // A rejected batch rewinds the sequencer and reuses its
        // sequence number. Receipts from the previous attempt with
        // that same (generation, seq) are already in our buffer;
        // they must never be returned for this new attempt.
        self.receipts.retain(|receipt| {
            !(receipt.generation == self.generation && receipt.input_seq == numbered.input_seq)
        });
        let mut w = Writer::new(msg::INPUT_EVENT);
        w.u64(self.generation);
        w.u64(numbered.input_seq);
        w.u8(kind);
        match event {
            InputEvent::PointerMove { display, .. } => {
                let p = physical.unwrap();
                w.u32(display.as_u32());
                w.i32(p.x);
                w.i32(p.y);
            }
            InputEvent::PointerButton {
                display,
                button,
                down,
                ..
            } => {
                let p = physical.unwrap();
                w.u32(display.as_u32());
                w.i32(p.x);
                w.i32(p.y);
                w.u8(*button);
                w.bool(*down);
            }
            InputEvent::Wheel {
                display,
                delta_x,
                delta_y,
                ..
            } => {
                let p = physical.unwrap();
                w.u32(display.as_u32());
                w.i32(p.x);
                w.i32(p.y);
                w.i32(*delta_x);
                w.i32(*delta_y);
            }
            InputEvent::Key { code, down } => {
                w.u32(*code);
                w.bool(*down);
            }
            InputEvent::Text(text) => {
                w.str(text);
            }
        }
        if let Err(e) = send_msg(&self.send, w.finish()).await {
            // Transport lost: release logical keys locally, never replay.
            self.release_local();
            return Err(e);
        }
        // Unconfirmed until the agent's effect receipt arrives
        // (P1-09); the sequencer ack happens in apply_receipt.
        self.pending.insert(numbered.input_seq, Instant::now());
        match event {
            InputEvent::Key { code, down } => {
                if *down {
                    self.pressed_keys.insert(*code);
                } else {
                    self.pressed_keys.remove(code);
                }
            }
            InputEvent::PointerButton { button, down, .. } => {
                if *down {
                    self.pressed_buttons.insert(*button);
                } else {
                    self.pressed_buttons.remove(button);
                }
            }
            _ => {}
        }
        Ok(numbered.input_seq)
    }
    /// Send release-all for every logically pressed key/button.
    pub async fn release_all(&mut self) -> Result<()> {
        if self.fenced_code.is_some() {
            self.release_local();
            return Ok(());
        }
        if self.pressed_keys.is_empty() && self.pressed_buttons.is_empty() {
            return Ok(());
        }
        let numbered = self
            .sequencer
            .submit(InputKind::Key)
            .map_err(|e| ControllerError::InvalidInput(e.reason().into()))?;
        let mut w = Writer::new(msg::RELEASE_ALL);
        w.u64(self.generation);
        w.u64(numbered.input_seq);
        w.u32(self.pressed_keys.len() as u32);
        for k in &self.pressed_keys {
            w.u32(*k);
        }
        w.u32(self.pressed_buttons.len() as u32);
        for b in &self.pressed_buttons {
            w.u8(*b);
        }
        let res = send_msg(&self.send, w.finish()).await;
        if res.is_ok() {
            self.pending.insert(numbered.input_seq, Instant::now());
        }
        self.release_local();
        res
    }
    pub fn release_local(&mut self) {
        self.pressed_keys.clear();
        self.pressed_buttons.clear();
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TransferProgress {
    pub confirmed_chunks: u32,
    pub total_chunks: u32,
    pub confirmed_bytes: u64,
    pub total_bytes: u64,
}

/// Resumable download state: keep it across a dropped attempt and
/// pass it again; confirmed chunks are never re-requested.
#[derive(Default)]
pub struct DownloadState {
    receiver: Option<ResumeReceiver>,
}
impl DownloadState {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn confirmed_count(&self) -> usize {
        self.receiver.as_ref().map_or(0, |r| r.confirmed_count())
    }
    /// Manifest of the in-progress download, if any.
    pub fn manifest(&self) -> Option<&Manifest> {
        self.receiver.as_ref().and_then(|r| r.manifest())
    }
    /// Rebind a resumable download to the generation of a recovered
    /// session. Recovery advances strictly one generation at a time;
    /// the same rule is applied here for each unserialized generation
    /// step so a state kept in the UI can resume after one or more
    /// successful reconnects. No chunk is replayed by this call: only
    /// the generation label of the confirmed bitmap changes.
    pub fn rebind_generation(&mut self, generation: u64) -> Result<()> {
        let Some(receiver) = self.receiver.as_mut() else {
            return Ok(());
        };
        if receiver.generation() > generation {
            return Err(ControllerError::InvalidInput(format!(
                "download state generation {} is newer than session generation {generation}",
                receiver.generation()
            )));
        }
        while receiver.generation() < generation {
            receiver.reauth(receiver.generation() + 1)?;
        }
        Ok(())
    }
    /// Restore a partial download (e.g. persisted across a restart):
    /// the manifest plus already-confirmed chunks, in index order.
    /// The next `download` presents manifest + bitmap and only the
    /// missing chunks are transferred.
    pub fn seed_partial(
        manifest: Manifest,
        generation: u64,
        confirmed_chunks: &[(u32, Vec<u8>)],
    ) -> Result<Self> {
        let mut receiver = ResumeReceiver::new(generation);
        receiver.accept_manifest(manifest, generation)?;
        for (index, data) in confirmed_chunks {
            receiver.accept_chunk(generation, *index, data)?;
        }
        Ok(Self {
            receiver: Some(receiver),
        })
    }
}

pub struct FileChannel {
    send: ChannelSender,
    recv: ChannelReceiver,
    session_id: [u8; 16],
    generation: u64,
}
impl FileChannel {
    pub fn session_id(&self) -> [u8; 16] {
        self.session_id
    }
    /// Liveness check only. Real reconnection after transport
    /// loss is [`Controller::recover_session`] on a fresh
    /// connection (P0-11): same session_id, generation+1, full
    /// handshake, fresh channels; file resume then continues by
    /// bitmap/manifest under the new generation.
    pub async fn reconnect(&mut self) -> Result<()> {
        if self.send.is_closed() {
            return Err(ControllerError::remote(
                "TRANSPORT_LOST",
                "file channel closed; open a new session to resume",
            ));
        }
        Ok(())
    }
    pub async fn list(&mut self, path: &str) -> Result<Vec<RemoteEntry>> {
        let mut w = Writer::new(msg::FILE_LIST_REQ);
        w.str(path);
        send_msg(&self.send, w.finish()).await?;
        let bytes = recv_msg_timeout(
            &mut self.recv,
            FILE_RESPONSE_TIMEOUT,
            "file/clipboard response",
        )
        .await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::FILE_LIST_RESP {
            return Err(ControllerError::decode(format!(
                "expected FILE_LIST_RESP, got {kind}"
            )));
        }
        let n = r.u32()?;
        if n > 1_000_000 {
            return Err(ControllerError::decode("listing too large"));
        }
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(wire::read_entry(&mut r)?);
        }
        r.finish()?;
        Ok(out)
    }

    /// Download `remote_path`; resumable via `state`. Hash mismatch
    /// (chunk or whole file) is an explicit `HashMismatch` error.
    pub async fn download(
        &mut self,
        remote_path: &str,
        state: &mut DownloadState,
        progress: &mut dyn FnMut(TransferProgress),
    ) -> Result<Vec<u8>> {
        // A recovered session has a fresh generation and sequence
        // space. The receiver-side bitmap survives the interruption,
        // but its generation label must advance before the agent's
        // new-generation chunks are accepted.
        state.rebind_generation(self.generation)?;
        let mut w = Writer::new(msg::FILE_GET_REQ);
        w.str(remote_path);
        match &state.receiver {
            Some(recv) => {
                let manifest = recv
                    .manifest()
                    .ok_or_else(|| ControllerError::decode("download state without manifest"))?;
                w.opt_bytes(Some(&manifest.encode()));
                w.opt_bytes(Some(&encode_bitmap(recv.confirmed_bitmap())));
            }
            None => {
                w.opt_bytes(None);
                w.opt_bytes(None);
            }
        }
        send_msg(&self.send, w.finish()).await?;
        let bytes = recv_msg_timeout(
            &mut self.recv,
            FILE_RESPONSE_TIMEOUT,
            "file/clipboard response",
        )
        .await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::FILE_MANIFEST {
            return Err(ControllerError::decode(format!(
                "expected FILE_MANIFEST, got {kind}"
            )));
        }
        let manifest = Manifest::decode(&r.bytes()?)
            .map_err(|e| ControllerError::HashMismatch(format!("bad manifest: {e}")))?;
        r.finish()?;
        match &mut state.receiver {
            Some(recv) => {
                // Resume: the receiver already holds this manifest
                // (seeded partial state). Accepting again would be
                // a state error; verify identity instead. A
                // different file under a resume request is refused.
                match recv.manifest() {
                    Some(existing)
                        if existing.content_identity_sha256()
                            == manifest.content_identity_sha256() => {}
                    Some(_) => {
                        return Err(ControllerError::decode(
                            "agent sent a different manifest than the resume state",
                        ))
                    }
                    None => recv.accept_manifest(manifest, self.generation)?,
                }
            }
            None => {
                let mut recv = ResumeReceiver::new(self.generation);
                recv.accept_manifest(manifest, self.generation)?;
                state.receiver = Some(recv);
            }
        }
        // Incremental progress accounting (P1-04): seed from any
        // resumed confirmed set once, then add per accepted chunk
        // instead of rescanning the bitmap for every chunk.
        let mut confirmed_bytes: u64 = {
            let recv = state.receiver.as_ref().unwrap();
            let m = recv.manifest().unwrap();
            recv.confirmed_bitmap()
                .iter()
                .enumerate()
                .filter(|(_, b)| **b)
                .map(|(i, _)| u64::from(m.chunks[i].len))
                .sum()
        };
        loop {
            let bytes = recv_msg_timeout(
                &mut self.recv,
                FILE_RESPONSE_TIMEOUT,
                "file/clipboard response",
            )
            .await?;
            let (kind, mut r) = Reader::new(&bytes)?;
            expect_not_error(kind, &mut r)?;
            match kind {
                msg::FILE_CHUNK => {
                    let frame = r.bytes()?;
                    r.finish()?;
                    let (gen, index, payload) = decode_chunk_frame(&frame)
                        .ok_or_else(|| ControllerError::decode("bad chunk frame"))?;
                    let recv = state.receiver.as_mut().unwrap();
                    recv.accept_chunk(gen, index, &payload)?;
                    confirmed_bytes += payload.len() as u64;
                    let m = recv.manifest().unwrap();
                    progress(TransferProgress {
                        confirmed_chunks: recv.confirmed_count() as u32,
                        total_chunks: m.chunk_count(),
                        confirmed_bytes,
                        total_bytes: m.file_len,
                    });
                }
                msg::FILE_DONE => {
                    r.finish()?;
                    let recv = state.receiver.as_ref().unwrap();
                    recv.verify_file_hash()?;
                    return recv.assemble().ok_or_else(|| {
                        ControllerError::HashMismatch("transfer incomplete at DONE".into())
                    });
                }
                other => {
                    return Err(ControllerError::decode(format!(
                        "unexpected file message type {other}"
                    )))
                }
            }
        }
    }

    /// Download to a local file, streaming chunk-by-chunk into a
    /// temp file (P1-04): memory stays bounded by one chunk
    /// regardless of file size, per-chunk hashes verify on write,
    /// and the whole-file hash is the receiver's incremental
    /// digest. A seeded resume `state` keeps the in-memory
    /// resumable path; a fresh state streams.
    pub async fn download_to_file(
        &mut self,
        remote_path: &str,
        local: &Path,
        state: &mut DownloadState,
        progress: &mut dyn FnMut(TransferProgress),
    ) -> Result<()> {
        if state.receiver.is_some() {
            let data = self.download(remote_path, state, progress).await?;
            std::fs::write(local, data)?;
            return Ok(());
        }
        let mut w = Writer::new(msg::FILE_GET_REQ);
        w.str(remote_path);
        w.opt_bytes(None);
        w.opt_bytes(None);
        send_msg(&self.send, w.finish()).await?;
        let bytes = recv_msg_timeout(
            &mut self.recv,
            FILE_RESPONSE_TIMEOUT,
            "file/clipboard response",
        )
        .await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::FILE_MANIFEST {
            return Err(ControllerError::decode(format!(
                "expected FILE_MANIFEST, got {kind}"
            )));
        }
        let manifest = Manifest::decode(&r.bytes()?)
            .map_err(|e| ControllerError::HashMismatch(format!("bad manifest: {e}")))?;
        r.finish()?;
        let total_chunks = manifest.chunk_count();
        let total_bytes = manifest.file_len;
        // Commit directly to the caller's chosen local name. Building
        // the receiver against the remote manifest name would briefly
        // create/replace `<parent>/<remote-name>` before the final
        // rename, clobbering an unrelated existing file in that folder.
        let mut receiver = FileReceiver::new_at(manifest, local)
            .map_err(|e| ControllerError::Io(std::io::Error::other(e.to_string())))?;
        let mut confirmed_bytes: u64 = 0;
        loop {
            let bytes = recv_msg_timeout(
                &mut self.recv,
                FILE_RESPONSE_TIMEOUT,
                "file/clipboard response",
            )
            .await?;
            let (kind, mut r) = Reader::new(&bytes)?;
            expect_not_error(kind, &mut r)?;
            match kind {
                msg::FILE_CHUNK => {
                    let frame = r.bytes()?;
                    r.finish()?;
                    let (gen, index, payload) = decode_chunk_frame(&frame)
                        .ok_or_else(|| ControllerError::decode("bad chunk frame"))?;
                    if gen != self.generation {
                        return Err(ControllerError::decode("chunk generation mismatch"));
                    }
                    let written = receiver
                        .write_chunk(index, &payload)
                        .map_err(|e| ControllerError::HashMismatch(e.to_string()))?;
                    if written {
                        confirmed_bytes += payload.len() as u64;
                    }
                    progress(TransferProgress {
                        confirmed_chunks: receiver.confirmed().confirmed_count(),
                        total_chunks,
                        confirmed_bytes,
                        total_bytes,
                    });
                }
                msg::FILE_DONE => {
                    r.finish()?;
                    receiver
                        .finish()
                        .map_err(|e| ControllerError::HashMismatch(e.to_string()))?;
                    return Ok(());
                }
                other => {
                    return Err(ControllerError::decode(format!(
                        "unexpected file message type {other}"
                    )))
                }
            }
        }
    }

    /// Upload `data` as `file_name` to `remote_path`. The receiver's
    /// confirmed bitmap drives resume: confirmed chunks not re-sent.
    pub async fn upload(
        &mut self,
        remote_path: &str,
        file_name: &str,
        data: Vec<u8>,
        progress: &mut dyn FnMut(TransferProgress),
    ) -> Result<()> {
        self.upload_with_id(
            remote_path,
            file_name,
            data,
            random_transfer_id()
                .map_err(|e| ControllerError::decode(format!("secure random unavailable: {e}")))?,
            progress,
        )
        .await
    }
    /// Upload with a caller-chosen transfer id, so a retry after a
    /// drop re-presents the same manifest and resumes by bitmap.
    /// Chunks are pipelined: up to [`UPLOAD_WINDOW`] in flight,
    /// sliding on the agent's batched selective ACKs (P1-04).
    pub async fn upload_with_id(
        &mut self,
        remote_path: &str,
        file_name: &str,
        data: Vec<u8>,
        transfer_id: [u8; 16],
        progress: &mut dyn FnMut(TransferProgress),
    ) -> Result<()> {
        let manifest = Manifest::build(transfer_id, file_name, &data)
            .map_err(|e| ControllerError::InvalidInput(e.to_string()))?;
        let bitmap = self.begin_upload(remote_path, &manifest).await?;
        let confirmed: Vec<bool> = (0..manifest.chunk_count())
            .map(|i| bitmap.is_confirmed(i))
            .collect();
        let mut sender = ResumeSender::resume(manifest.clone(), data, &confirmed, self.generation)?;
        self.upload_pipeline(&manifest, &bitmap, progress, &mut |index| {
            sender
                .chunk_payload(index)
                .ok_or_else(|| ControllerError::decode("chunk already confirmed"))
        })
        .await
    }

    /// Stream-upload a local file (P1-04): the manifest is built by
    /// streaming hash, chunks are read from disk one at a time and
    /// hash-checked against the manifest before sending — the file
    /// is never held whole in memory.
    pub async fn upload_file(
        &mut self,
        local: &Path,
        remote_path: &str,
        progress: &mut dyn FnMut(TransferProgress),
    ) -> Result<()> {
        self.upload_file_with_id(
            local,
            remote_path,
            random_transfer_id()
                .map_err(|e| ControllerError::decode(format!("secure random unavailable: {e}")))?,
            progress,
        )
        .await
    }

    /// [`Self::upload_file`] with a caller-chosen transfer id, so a
    /// retry re-presents the same manifest and resumes by bitmap:
    /// only missing chunks are read and sent.
    pub async fn upload_file_with_id(
        &mut self,
        local: &Path,
        remote_path: &str,
        transfer_id: [u8; 16],
        progress: &mut dyn FnMut(TransferProgress),
    ) -> Result<()> {
        let name = local
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| ControllerError::InvalidInput("local path has no file name".into()))?
            .to_string();
        let mut file = std::fs::File::open(local)?;
        let manifest = Manifest::from_opened_file_with_id(&mut file, &name, transfer_id)
            .map_err(|e| ControllerError::InvalidInput(e.to_string()))?;
        let bitmap = self.begin_upload(remote_path, &manifest).await?;
        let file_len = manifest.file_len;
        let chunks = manifest.chunks.clone();
        self.upload_pipeline(&manifest, &bitmap, progress, &mut |index| {
            let payload = read_chunk_at(&mut file, file_len, index)
                .map_err(|e| ControllerError::Io(std::io::Error::other(e.to_string())))?;
            // The local file must not change under the manifest:
            // verify each chunk incrementally before it leaves.
            if sha256_of(&payload) != chunks[index as usize].sha256 {
                return Err(ControllerError::HashMismatch(format!(
                    "local file changed during upload at chunk {index}"
                )));
            }
            Ok(payload)
        })
        .await
    }

    /// FILE_PUT_REQ + resume bitmap exchange. Only missing chunks
    /// are ever queued afterwards (bitmap is the resume contract).
    async fn begin_upload(
        &mut self,
        remote_path: &str,
        manifest: &Manifest,
    ) -> Result<ConfirmedBitmap> {
        let mut w = Writer::new(msg::FILE_PUT_REQ);
        w.str(remote_path);
        w.bytes(&manifest.encode());
        send_msg(&self.send, w.finish()).await?;
        let bytes = recv_msg_timeout(
            &mut self.recv,
            FILE_RESPONSE_TIMEOUT,
            "file/clipboard response",
        )
        .await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::FILE_BITMAP {
            return Err(ControllerError::decode(format!(
                "expected FILE_BITMAP, got {kind}"
            )));
        }
        let bitmap = ConfirmedBitmap::decode(&r.bytes()?)
            .map_err(|e| ControllerError::decode(e.to_string()))?;
        r.finish()?;
        if bitmap.total() != manifest.chunk_count() {
            return Err(ControllerError::decode(
                "bitmap size does not match manifest",
            ));
        }
        Ok(bitmap)
    }

    /// Pipelined chunk pump (P1-04): keeps up to [`UPLOAD_WINDOW`]
    /// chunks in flight, slides on batched selective ACK bitmaps,
    /// and treats FILE_DONE as the final acknowledgement. In-flight
    /// payload memory is bounded by the window; the bounded channel
    /// queue applies backpressure below that.
    async fn upload_pipeline(
        &mut self,
        manifest: &Manifest,
        bitmap: &ConfirmedBitmap,
        progress: &mut dyn FnMut(TransferProgress),
        source: &mut dyn FnMut(u32) -> Result<Vec<u8>>,
    ) -> Result<()> {
        let total_chunks = manifest.chunk_count();
        let total_bytes = manifest.file_len;
        let mut window = UploadWindow::new(manifest, bitmap);
        let report = |window: &UploadWindow, progress: &mut dyn FnMut(TransferProgress)| {
            progress(TransferProgress {
                confirmed_chunks: window.confirmed_count(),
                total_chunks,
                confirmed_bytes: window.confirmed_bytes(),
                total_bytes,
            });
        };
        loop {
            while let Some(index) = window.next_to_send() {
                let payload = source(index)?;
                let mut w = Writer::new(msg::FILE_CHUNK);
                w.bytes(&encode_chunk_frame(self.generation, index, &payload));
                send_msg(&self.send, w.finish()).await?;
            }
            let bytes = recv_msg_timeout(
                &mut self.recv,
                FILE_RESPONSE_TIMEOUT,
                "file/clipboard response",
            )
            .await?;
            let (kind, mut r) = Reader::new(&bytes)?;
            expect_not_error(kind, &mut r)?;
            match kind {
                msg::FILE_ACK => {
                    let ack = ConfirmedBitmap::decode(&r.bytes()?)
                        .map_err(|e| ControllerError::decode(e.to_string()))?;
                    r.finish()?;
                    if ack.total() != total_chunks {
                        return Err(ControllerError::decode("ack bitmap size mismatch"));
                    }
                    window.apply_ack(&ack);
                    report(&window, progress);
                }
                msg::FILE_DONE => {
                    r.finish()?;
                    if !window.all_sent() {
                        return Err(ControllerError::decode(
                            "FILE_DONE before all missing chunks were sent",
                        ));
                    }
                    window.confirm_all();
                    report(&window, progress);
                    return Ok(());
                }
                other => {
                    return Err(ControllerError::decode(format!(
                        "unexpected file message type {other}"
                    )))
                }
            }
        }
    }

    /// Read the agent clipboard as text (needs `clipboard.read`).
    /// Oversize agent content is refused by the agent with
    /// `FRAME_TOO_LARGE`; a response over the cap is also rejected
    /// here, never truncated silently.
    pub async fn clipboard_get_text(&mut self) -> Result<String> {
        let data = self.clipboard_get_format(clipboard_format::TEXT).await?;
        if data.len() > CLIPBOARD_TEXT_MAX_BYTES {
            return Err(ControllerError::decode(
                "agent clipboard text exceeds the size cap",
            ));
        }
        String::from_utf8(data)
            .map_err(|_| ControllerError::decode("agent clipboard text is not UTF-8"))
    }

    /// Write text to the agent clipboard (needs `clipboard.write`).
    /// Over-cap text is refused locally before anything is sent;
    /// the agent enforces the same cap independently.
    pub async fn clipboard_set_text(&mut self, text: &str) -> Result<()> {
        if text.len() > CLIPBOARD_TEXT_MAX_BYTES {
            return Err(ControllerError::InvalidInput(format!(
                "clipboard text {} bytes exceeds the {CLIPBOARD_TEXT_MAX_BYTES} byte cap; \
                 use a file transfer",
                text.len()
            )));
        }
        self.clipboard_set_format(clipboard_format::TEXT, text.as_bytes())
            .await
    }

    /// Read the agent clipboard PNG image (needs `clipboard.read`).
    pub async fn clipboard_get_image(&mut self) -> Result<Vec<u8>> {
        let data = self.clipboard_get_format(clipboard_format::IMAGE).await?;
        validate_clipboard_payload(clipboard_format::IMAGE, &data).map_err(|code| {
            ControllerError::decode(format!("agent clipboard image refused: {code}"))
        })?;
        Ok(data)
    }

    /// Write a PNG image to the agent clipboard
    /// (needs `clipboard.write`); validated locally first, the
    /// agent enforces the same cap/signature independently.
    pub async fn clipboard_set_image(&mut self, png: &[u8]) -> Result<()> {
        if png.len() > CLIPBOARD_IMAGE_MAX_BYTES {
            return Err(ControllerError::InvalidInput(format!(
                "clipboard image {} bytes exceeds the {CLIPBOARD_IMAGE_MAX_BYTES} byte cap; \
                 use a file transfer",
                png.len()
            )));
        }
        validate_clipboard_payload(clipboard_format::IMAGE, png).map_err(|code| {
            ControllerError::InvalidInput(format!("clipboard image refused: {code}"))
        })?;
        self.clipboard_set_format(clipboard_format::IMAGE, png)
            .await
    }

    /// Read the agent clipboard file list (needs `clipboard.read`).
    pub async fn clipboard_get_file_list(&mut self) -> Result<Vec<String>> {
        let data = self
            .clipboard_get_format(clipboard_format::FILE_LIST)
            .await?;
        decode_clipboard_file_list(&data).map_err(|code| {
            ControllerError::decode(format!("agent clipboard file list refused: {code}"))
        })
    }

    /// Write a file list to the agent clipboard
    /// (needs `clipboard.write`); paths only, never contents.
    pub async fn clipboard_set_file_list(&mut self, paths: &[String]) -> Result<()> {
        let data = encode_clipboard_file_list(paths).map_err(|code| {
            ControllerError::InvalidInput(format!("clipboard file list refused: {code}"))
        })?;
        self.clipboard_set_format(clipboard_format::FILE_LIST, &data)
            .await
    }

    /// Raw-format clipboard read (1 text / 2 PNG image / 3 file
    /// list). Unknown formats are explicitly refused by the agent
    /// with `CLIPBOARD_FORMAT_UNSUPPORTED`; an over-cap or
    /// malformed response is rejected here, never truncated.
    pub async fn clipboard_get_format(&mut self, format: u8) -> Result<Vec<u8>> {
        let mut w = Writer::new(msg::CLIPBOARD_GET_REQ);
        w.u8(format);
        send_msg(&self.send, w.finish()).await?;
        let bytes = recv_msg_timeout(
            &mut self.recv,
            FILE_RESPONSE_TIMEOUT,
            "file/clipboard response",
        )
        .await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::CLIPBOARD_DATA {
            return Err(ControllerError::decode(format!(
                "expected CLIPBOARD_DATA, got {kind}"
            )));
        }
        let got_format = r.u8()?;
        let data = r.bytes()?;
        r.finish()?;
        if got_format != format {
            return Err(ControllerError::decode(
                "agent returned a different clipboard format than requested",
            ));
        }
        validate_clipboard_payload(format, &data).map_err(|code| {
            ControllerError::decode(format!("agent clipboard payload refused: {code}"))
        })?;
        Ok(data)
    }

    /// Raw-format clipboard write. Known formats are validated
    /// locally (cap + shape) before sending; the agent enforces
    /// the same rules independently and its refusal is final.
    /// Unknown formats go to the agent for its explicit
    /// `CLIPBOARD_FORMAT_UNSUPPORTED` refusal.
    pub async fn clipboard_set_format(&mut self, format: u8, data: &[u8]) -> Result<()> {
        let mut w = Writer::new(msg::CLIPBOARD_SET_REQ);
        w.u8(format);
        w.bytes(data);
        send_msg(&self.send, w.finish()).await?;
        let bytes = recv_msg_timeout(
            &mut self.recv,
            FILE_RESPONSE_TIMEOUT,
            "file/clipboard response",
        )
        .await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::CLIPBOARD_SET_OK {
            return Err(ControllerError::decode(format!(
                "expected CLIPBOARD_SET_OK, got {kind}"
            )));
        }
        r.finish()?;
        Ok(())
    }
}

fn encode_bitmap(bits: &[bool]) -> Vec<u8> {
    let mut bitmap = qfcore_protocol::file_transfer::ConfirmedBitmap::new(bits.len() as u32);
    for (i, b) in bits.iter().enumerate() {
        if *b {
            bitmap.set(i as u32);
        }
    }
    bitmap.encode()
}

/// Convenience: connect timeout used by the CLI.
pub const CONNECT_TIMEOUT: Duration = DEFAULT_HANDSHAKE_TIMEOUT;

/// Upload in-flight window (P1-04): at most this many 32 KiB
/// chunks (1 MiB of payload) are unacknowledged at once. The
/// agent's ACK batch (16) is half the window, so ACKs arrive
/// before the window can stall.
pub const UPLOAD_WINDOW: usize = qfcore_protocol::budget::UPLOAD_WINDOW_CHUNKS;

/// Pure pipelining state for one upload: the missing-chunk queue
/// (resume bitmap applied — confirmed chunks are never queued),
/// the bounded in-flight set, and incremental confirmed
/// accounting. Backpressure is structural: `next_to_send` yields
/// nothing while the window is full.
struct UploadWindow {
    queue: VecDeque<u32>,
    in_flight: HashSet<u32>,
    confirmed: Vec<bool>,
    chunk_lens: Vec<u32>,
    confirmed_chunks: u32,
    confirmed_bytes: u64,
    max_in_flight: usize,
}

impl UploadWindow {
    fn new(manifest: &Manifest, bitmap: &ConfirmedBitmap) -> Self {
        let total = manifest.chunk_count();
        let mut window = Self {
            queue: VecDeque::new(),
            in_flight: HashSet::new(),
            confirmed: vec![false; total as usize],
            chunk_lens: manifest.chunks.iter().map(|c| c.len).collect(),
            confirmed_chunks: 0,
            confirmed_bytes: 0,
            max_in_flight: 0,
        };
        for index in 0..total {
            if bitmap.is_confirmed(index) {
                window.mark_confirmed(index);
            } else {
                window.queue.push_back(index);
            }
        }
        window
    }

    fn mark_confirmed(&mut self, index: u32) {
        if !self.confirmed[index as usize] {
            self.confirmed[index as usize] = true;
            self.confirmed_chunks += 1;
            self.confirmed_bytes += u64::from(self.chunk_lens[index as usize]);
        }
        self.in_flight.remove(&index);
    }

    /// Next chunk to put on the wire, or `None` while the window
    /// is full / the queue is drained.
    fn next_to_send(&mut self) -> Option<u32> {
        if self.in_flight.len() >= UPLOAD_WINDOW {
            return None;
        }
        let index = self.queue.pop_front()?;
        self.in_flight.insert(index);
        self.max_in_flight = self.max_in_flight.max(self.in_flight.len());
        Some(index)
    }

    /// Apply a batched selective ACK bitmap: exactly the chunks
    /// the agent confirmed leave the in-flight set.
    fn apply_ack(&mut self, ack: &ConfirmedBitmap) {
        for index in 0..ack.total() {
            if ack.is_confirmed(index) {
                self.mark_confirmed(index);
            }
        }
    }

    /// FILE_DONE: the agent holds every chunk.
    fn confirm_all(&mut self) {
        for index in 0..self.confirmed.len() as u32 {
            self.mark_confirmed(index);
        }
    }

    fn all_sent(&self) -> bool {
        self.queue.is_empty()
    }

    fn confirmed_count(&self) -> u32 {
        self.confirmed_chunks
    }

    fn confirmed_bytes(&self) -> u64 {
        self.confirmed_bytes
    }
}

#[cfg(test)]
mod upload_window_tests {
    use super::*;

    fn manifest_of(chunks: u32) -> Manifest {
        let data = vec![7u8; chunks as usize * 32_768];
        Manifest::build([3u8; 16], "big.bin", &data).unwrap()
    }

    #[test]
    fn window_bounds_in_flight_and_slides_on_batched_acks() {
        let manifest = manifest_of(200);
        let bitmap = ConfirmedBitmap::new(200);
        let mut window = UploadWindow::new(&manifest, &bitmap);
        let mut sent = 0u32;
        let mut acked = ConfirmedBitmap::new(200);
        // Pump: fill window, ack in batches of 16 like the agent.
        loop {
            while let Some(index) = window.next_to_send() {
                assert_eq!(index, sent);
                sent += 1;
                assert!(window.in_flight.len() <= UPLOAD_WINDOW);
            }
            if sent == 200 && window.in_flight.is_empty() {
                break;
            }
            // Agent confirms the oldest 16 in flight per ACK.
            let mut batch: Vec<u32> = window.in_flight.iter().copied().collect();
            batch.sort_unstable();
            for index in batch.into_iter().take(16) {
                acked.set(index);
            }
            if sent == 200 {
                // Final DONE confirms the tail.
                window.confirm_all();
                break;
            }
            window.apply_ack(&acked);
        }
        assert_eq!(sent, 200);
        assert_eq!(window.max_in_flight, UPLOAD_WINDOW);
        assert_eq!(window.confirmed_count(), 200);
        assert_eq!(window.confirmed_bytes(), 200 * 32_768);
    }

    #[test]
    fn server_matchmaking_codes_pass_through_not_collapsed() {
        // B-02/B-17: TIMEOUT/TRANSPORT/CONFIG, SESSION_CLOSED and
        // the B-08..B-18 family extensions are registered; the
        // controller must surface them as-is, not POLICY_DENIED.
        for code in [
            "TIMEOUT",
            "TRANSPORT",
            "CONFIG",
            "SESSION_CLOSED",
            "INTERNAL_ERROR",
            "ENCODER_UNAVAILABLE",
            "FILE_IO_ERROR",
            "FILE_INTEGRITY_ERROR",
            "TRANSFER_INCOMPLETE",
            "PLATFORM_UNSUPPORTED",
        ] {
            let err = ControllerError::remote(code, "detail");
            assert_eq!(err.protocol_code(), code, "{code} collapsed");
        }
        // Unknown peer codes are still contained (B-13), and the
        // proto sentinel becomes INTERNAL_ERROR (B-10), never a
        // policy denial and never echoed as-is.
        let err = ControllerError::remote("FILE_POLICY", "internal name");
        assert_eq!(err.protocol_code(), "POLICY_DENIED");
        let err = ControllerError::remote("ERROR_CODE_UNSPECIFIED", "boom");
        assert_eq!(err.protocol_code(), "INTERNAL_ERROR");
    }

    #[test]
    fn retryable_derived_from_registry_not_peer_flag() {
        // B-03: one table decides; a peer claiming retryable for
        // POLICY_DENIED (or non-retryable for FRAME_TIMEOUT) is
        // overridden by the registry verdict.
        for (code, peer_flag, expected) in [
            ("POLICY_DENIED", true, false),
            ("FRAME_TIMEOUT", false, true),
            ("TIMEOUT", false, true),
            ("CONFIG", true, false),
            ("INPUT_UNCONFIRMED", true, false),
        ] {
            let mut w = Writer::new(msg::ERROR);
            w.str(code);
            w.str("detail");
            w.bool(peer_flag);
            let bytes = w.finish();
            let (kind, mut r) = Reader::new(&bytes).unwrap();
            match expect_not_error(kind, &mut r).unwrap_err() {
                ControllerError::Remote { retryable, .. } => {
                    assert_eq!(retryable, expected, "{code} peer_flag={peer_flag}")
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[test]
    fn resume_queues_only_missing_chunks() {
        let manifest = manifest_of(100);
        let mut bitmap = ConfirmedBitmap::new(100);
        for index in 0..100 {
            if index % 3 != 0 {
                bitmap.set(index);
            }
        }
        let mut window = UploadWindow::new(&manifest, &bitmap);
        let mut queued = Vec::new();
        while let Some(index) = window.next_to_send() {
            queued.push(index);
            window.mark_confirmed(index);
        }
        let expected: Vec<u32> = (0..100).filter(|i| i % 3 == 0).collect();
        assert_eq!(queued, expected);
        assert_eq!(window.confirmed_count(), 100);
    }

    #[test]
    fn displays_changed_flood_is_bounded_c07() {
        // 10k generations from a flooding agent: queue never
        // exceeds the budget cap and keeps the newest sets.
        let set = DisplaySet::new(vec![crate::display_compat::DisplayInfo {
            id: DisplayId(0),
            origin_x: 0,
            origin_y: 0,
            width_px: 1920,
            height_px: 1080,
            scale: crate::display_compat::Scale::unity(),
        }])
        .unwrap();
        let mut queue: Vec<DisplaySet> = Vec::new();
        for _ in 0..10_000 {
            push_displays_changed(&mut queue, set.clone());
            assert!(queue.len() <= qfcore_protocol::budget::DISPLAYS_CHANGED_CAPACITY);
        }
        // Coalesced to the latest snapshot (A-20), stricter
        // than the budget capacity cap.
        assert_eq!(queue.len(), 1);
    }
}

#[cfg(test)]
mod hotplug_selection_tests {
    use super::*;
    use crate::display_compat::{DisplayInfo, Scale};

    fn panel(id: u32, x: i32, w: u32) -> DisplayInfo {
        DisplayInfo {
            id: DisplayId(id),
            origin_x: x,
            origin_y: 0,
            width_px: w,
            height_px: 1080,
            scale: Scale::unity(),
        }
    }

    #[test]
    fn removed_display_is_invalidated_and_not_reselected() {
        let removed = DisplaySet::new(vec![panel(0, 0, 1920)])
            .unwrap()
            .with_generation(2)
            .unwrap();
        assert_eq!(removed.generation(), 2);
        // Only the secondary was selected: it is invalidated, and
        // the session falls back to the primary explicitly.
        let mut selected = HashSet::from([DisplayId(1)]);
        retain_live_selection(&mut selected, &removed);
        assert_eq!(selected, HashSet::from([DisplayId(0)]));
        // The replugged panel has a new id. The retired id is not
        // restored, and the new id is not auto-selected.
        let restored = DisplaySet::new(vec![panel(0, 0, 1920), panel(2, 1920, 1280)]).unwrap();
        retain_live_selection(&mut selected, &restored);
        assert_eq!(selected, HashSet::from([DisplayId(0)]));

        let mut both = HashSet::from([DisplayId(0), DisplayId(1)]);
        retain_live_selection(&mut both, &removed);
        assert_eq!(both, HashSet::from([DisplayId(0)]));

        let mut none = HashSet::new();
        retain_live_selection(&mut none, &removed);
        assert!(none.is_empty());
    }
}

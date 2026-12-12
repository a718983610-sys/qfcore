//! QFCore controller (control end).
//!
//! Connects to a QFCore server over QUIC, authenticates with a
//! protocol issued credential, lists devices, opens a session to a
//! device (real protocol handshake on its own stream), then manages
//! three separate channels: desktop frames in, input out, files both
//! ways. Wire format for list/desktop/input/file messages is QFCT v1
//! (new here, documented in `WIRE.md`); the handshake, credential,
//! input sequencing, display mapping and file manifest/resume
//! semantics are reused from `qfcore-protocol`, transport from
//! `qfcore-transport`.
//!
//! TODO(server-line): production server credential provisioning and
//! device-key directory lookup are not defined yet; callers supply
//! `ServerAuth` / `ControllerParams` explicitly. TLS currently uses
//! the transport crate's pinned-certificate `TestTls` shape.
//! TODO(agent-line): desktop tiling for frames over the 1 MiB
//! transport cap; see `frame_codec`.

/// Display mapping, included by path because `qfcore-protocol` does
/// not export `display_compat` yet (its own test does the same).
/// TODO(protocol-line): replace with `qfcore_protocol::display_compat`
/// once exported; do not fork the logic here.
#[path = "../../qfcore-protocol/src/display_compat.rs"]
pub mod display_compat;
pub mod frame_codec;
pub mod wire;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::display_compat::{DisplayId, DisplaySet, LogicalPoint, PhysicalPoint};
use qfcore_protocol::credential::IssuedAuthorization;
use qfcore_protocol::file_transfer::{random_transfer_id, Manifest};
use qfcore_protocol::handshake::{
    run_controller_handshake, ControllerParams, ControllerSession, HandshakeChannel,
    HandshakeConfig, HandshakeError,
};
use qfcore_protocol::input::{InputKind, InputSequencer};
use qfcore_protocol::resume::{
    decode_chunk_frame, encode_chunk_frame, ResumeError, ResumeReceiver, ResumeSender,
};
use qfcore_transport::{
    QuicConnection, QuicEndpoint, QuicRecvStream, QuicSendStream, TestTls, TransportError,
    DEFAULT_HANDSHAKE_TIMEOUT,
};

use frame_codec::{DecodedFrame, EncodedFrame, FrameDecoder, FrameSink};
use wire::{channel, msg, Reader, Writer};

#[derive(Debug)]
pub enum ControllerError {
    /// Server/agent refused; `code` is a PROTOCOL-v1 §8 name.
    Remote {
        code: String,
        detail: String,
        retryable: bool,
    },
    Transport(TransportError),
    Handshake(HandshakeError),
    Decode(String),
    FrameGap {
        expected: u64,
        got: u64,
    },
    /// Hash verification failed; never silently accepted.
    HashMismatch(String),
    Io(std::io::Error),
    InvalidInput(String),
}
impl ControllerError {
    pub fn decode(detail: impl Into<String>) -> Self {
        Self::Decode(detail.into())
    }
    pub fn code(&self) -> &str {
        match self {
            Self::Remote { code, .. } => code,
            Self::FrameGap { .. } => "SEQUENCE_VIOLATION",
            Self::HashMismatch(_) => "MALFORMED_FRAME",
            Self::Handshake(e) => e.code,
            _ => "INTERNAL_ERROR",
        }
    }
}
impl std::fmt::Display for ControllerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Remote {
                code,
                detail,
                retryable,
            } => write!(f, "remote refusal {code} (retryable={retryable}): {detail}"),
            Self::Transport(e) => write!(f, "transport: {e:?}"),
            Self::Handshake(e) => write!(f, "handshake {}: {}", e.code, e.detail),
            Self::Decode(d) => write!(f, "decode: {d}"),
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
            other => Self::Remote {
                code: other.code().to_string(),
                detail: format!("{other:?}"),
                retryable: false,
            },
        }
    }
}
pub type Result<T> = std::result::Result<T, ControllerError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub online: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

/// Server authentication: account plus an issued credential whose
/// payload account must match. The server verifies the COSE_Sign1
/// credential with `qfcore_protocol::credential` before listing.
pub struct ServerAuth {
    pub account_id: String,
    pub credential: IssuedAuthorization,
}

async fn send_msg(send: &mut QuicSendStream, bytes: &[u8]) -> Result<()> {
    send.send_frame(bytes).await?;
    Ok(())
}
async fn recv_msg(recv: &mut QuicRecvStream) -> Result<Vec<u8>> {
    Ok(recv.recv_frame().await?)
}
fn expect_not_error(kind: u8, r: &mut Reader) -> Result<()> {
    if kind == msg::ERROR {
        Err(wire::read_error(r)?)
    } else {
        Ok(())
    }
}

/// QUIC stream as a synchronous protocol `HandshakeChannel`
/// (single-LP4: strip/add exactly one transport prefix).
struct QuicHandshakeChannel {
    send: QuicSendStream,
    recv: QuicRecvStream,
    handle: tokio::runtime::Handle,
}
impl std::fmt::Debug for QuicHandshakeChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicHandshakeChannel")
            .finish_non_exhaustive()
    }
}
impl HandshakeChannel for QuicHandshakeChannel {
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
        self.handle
            .block_on(self.send.send_frame(&payload))
            .map_err(|e| HandshakeError::new("TRANSPORT_LOST", format!("{e:?}")))
    }
    fn read_wire_frame(
        &mut self,
        deadline: Instant,
    ) -> std::result::Result<Vec<u8>, HandshakeError> {
        let timeout = deadline.saturating_duration_since(Instant::now());
        match self
            .handle
            .block_on(tokio::time::timeout(timeout, self.recv.recv_frame()))
        {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(e)) => Err(HandshakeError::new("TRANSPORT_LOST", format!("{e:?}"))),
            Err(_) => Err(HandshakeError::new(
                "FRAME_TIMEOUT",
                "handshake reply timed out",
            )),
        }
    }
}

pub struct Controller {
    conn: QuicConnection,
    control_send: QuicSendStream,
    control_recv: QuicRecvStream,
    pub account_id: String,
}

impl Controller {
    /// Connect to the server and authenticate with the credential.
    pub async fn connect(server: SocketAddr, tls: &TestTls, auth: ServerAuth) -> Result<Self> {
        let bind: SocketAddr = if server.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let endpoint = QuicEndpoint::client(bind, tls, None)?;
        let conn = endpoint.connect(server, DEFAULT_HANDSHAKE_TIMEOUT).await?;
        Self::from_connection(conn, auth).await
    }

    pub async fn from_connection(conn: QuicConnection, auth: ServerAuth) -> Result<Self> {
        let (mut send, mut recv) = conn.open_bi().await?;
        let mut w = Writer::new(msg::AUTH_REQ);
        w.str(&auth.account_id);
        wire::write_credential(&mut w, &auth.credential);
        send_msg(&mut send, &w.0).await?;
        let bytes = recv_msg(&mut recv).await?;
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
            conn,
            control_send: send,
            control_recv: recv,
            account_id: auth.account_id,
        })
    }

    pub async fn list_devices(&mut self) -> Result<Vec<DeviceInfo>> {
        send_msg(&mut self.control_send, &Writer::new(msg::LIST_REQ).0).await?;
        let bytes = recv_msg(&mut self.control_recv).await?;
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

    /// Open a session to `device_id`. Refusals surface as
    /// `ControllerError::Remote` with the server's error code.
    /// `params.device_id` must equal `device_id`; the protocol
    /// handshake then runs against the agent on its own stream.
    pub async fn open_session(
        &mut self,
        device_id: &str,
        params: ControllerParams,
    ) -> Result<Session> {
        if params.device_id != device_id {
            return Err(ControllerError::InvalidInput(
                "ControllerParams.device_id does not match requested device".into(),
            ));
        }
        if params.account_id != self.account_id {
            return Err(ControllerError::InvalidInput(
                "ControllerParams.account_id does not match authenticated account".into(),
            ));
        }
        let session_id = params.session_id;
        let generation = params.generation;
        let mut w = Writer::new(msg::OPEN_REQ);
        w.str(device_id);
        w.fixed(&session_id);
        w.u64(generation);
        send_msg(&mut self.control_send, &w.0).await?;
        let bytes = recv_msg(&mut self.control_recv).await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::OPEN_OK {
            return Err(ControllerError::decode(format!(
                "expected OPEN_OK, got type {kind}"
            )));
        }
        let opened = r.str()?;
        let nd = r.u32()?;
        if nd == 0 || nd > 64 {
            return Err(ControllerError::decode("bad display count"));
        }
        let mut displays = Vec::new();
        for _ in 0..nd {
            displays.push(wire::read_display(&mut r)?);
        }
        r.finish()?;
        if opened != device_id {
            return Err(ControllerError::decode("server opened a different device"));
        }
        let display_set = DisplaySet::new(displays)
            .map_err(|e| ControllerError::decode(format!("invalid display set: {e:?}")))?;

        // Handshake stream: real protocol handshake with the agent.
        let (mut hs_send, hs_recv) = self.conn.open_bi().await?;
        send_msg(
            &mut hs_send,
            &channel_hello(channel::HANDSHAKE, session_id, generation),
        )
        .await?;
        let handle = tokio::runtime::Handle::current();
        let handshake = tokio::task::spawn_blocking(move || {
            let chan = QuicHandshakeChannel {
                send: hs_send,
                recv: hs_recv,
                handle,
            };
            run_controller_handshake(chan, &params, HandshakeConfig::default())
        })
        .await
        .map_err(|e| ControllerError::decode(format!("handshake task failed: {e}")))??;

        let desktop = self
            .open_channel(channel::DESKTOP, session_id, generation)
            .await?;
        let input = self
            .open_channel(channel::INPUT, session_id, generation)
            .await?;
        let file = self
            .open_channel(channel::FILE, session_id, generation)
            .await?;
        Ok(Session {
            conn: self.conn.clone(),
            device_id: device_id.to_string(),
            session_id,
            generation,
            granted_capabilities: handshake.granted_capabilities.clone(),
            handshake: Some(handshake),
            desktop: DesktopChannel {
                send: desktop.0,
                recv: desktop.1,
                decoder: FrameDecoder::new(),
            },
            input: InputChannel::new(input.0, display_set),
            file: FileChannel {
                conn: self.conn.clone(),
                session_id,
                send: file.0,
                recv: file.1,
                generation,
            },
        })
    }

    async fn open_channel(
        &self,
        kind: u8,
        session_id: [u8; 16],
        generation: u64,
    ) -> Result<(QuicSendStream, QuicRecvStream)> {
        let (mut send, recv) = self.conn.open_bi().await?;
        send_msg(&mut send, &channel_hello(kind, session_id, generation)).await?;
        Ok((send, recv))
    }
}

fn channel_hello(kind: u8, session_id: [u8; 16], generation: u64) -> Vec<u8> {
    let mut w = Writer::new(msg::CHANNEL_HELLO);
    w.u8(kind);
    w.fixed(&session_id);
    w.u64(generation);
    w.0
}

pub struct Session {
    conn: QuicConnection,
    pub device_id: String,
    pub session_id: [u8; 16],
    pub generation: u64,
    pub granted_capabilities: Vec<qfcore_protocol::authorization::Capability>,
    handshake: Option<ControllerSession>,
    pub desktop: DesktopChannel,
    pub input: InputChannel,
    pub file: FileChannel,
}

impl Session {
    /// Release logical keys, close channels and the handshake.
    pub async fn close(mut self) -> Result<()> {
        let mut first_err = self.input.release_all().await.err();
        let _ = self.desktop.send.finish().await;
        let _ = self.file.send.finish().await;
        if let Some(mut hs) = self.handshake.take() {
            let res = tokio::task::spawn_blocking(move || hs.send_close()).await;
            if let Ok(Err(e)) = res {
                first_err = first_err.or(Some(e.into()));
            }
        }
        self.conn.close(0, b"controller close");
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    /// Abrupt disconnect: logical keys are released locally at once
    /// (protocol TransportLost semantics); nothing is replayed.
    pub fn disconnect(mut self) {
        self.input.release_local();
        self.conn.close(1, b"controller disconnect");
    }
}

pub struct DesktopChannel {
    send: QuicSendStream,
    recv: QuicRecvStream,
    decoder: FrameDecoder,
}
impl DesktopChannel {
    pub fn decoder(&self) -> &FrameDecoder {
        &self.decoder
    }
    pub async fn request_keyframe(&mut self) -> Result<()> {
        let mut w = Writer::new(msg::KEYFRAME_REQ);
        w.u64(self.decoder.last_seq().unwrap_or(u64::MAX));
        send_msg(&mut self.send, &w.0).await
    }
    /// Receive and decode the next frame, delivering it to `sink`.
    /// On `FrameGap` the caller should `request_keyframe()`.
    pub async fn next_frame(&mut self, sink: &mut dyn FrameSink) -> Result<DecodedFrame> {
        let bytes = recv_msg(&mut self.recv).await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::DESKTOP_FRAME {
            return Err(ControllerError::decode(format!(
                "expected DESKTOP_FRAME, got {kind}"
            )));
        }
        let seq = r.u64()?;
        let width = r.u32()?;
        let height = r.u32()?;
        let keyframe = r.bool()?;
        let base = r.u64()?;
        let codec = r.u8()?;
        let payload = r.bytes()?;
        r.finish()?;
        let encoded = EncodedFrame {
            seq,
            width,
            height,
            keyframe,
            base_seq: if base == u64::MAX { None } else { Some(base) },
            codec,
            payload,
        };
        let decoded = self.decoder.decode(&encoded)?;
        sink.on_frame(&decoded);
        Ok(decoded)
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
    send: QuicSendStream,
    sequencer: InputSequencer,
    displays: DisplaySet,
    pressed_keys: HashSet<u32>,
    pressed_buttons: HashSet<u8>,
}
impl InputChannel {
    fn new(send: QuicSendStream, displays: DisplaySet) -> Self {
        Self {
            send,
            sequencer: InputSequencer::new(),
            displays,
            pressed_keys: HashSet::new(),
            pressed_buttons: HashSet::new(),
        }
    }
    pub fn displays(&self) -> &DisplaySet {
        &self.displays
    }
    pub fn pressed_keys(&self) -> &HashSet<u32> {
        &self.pressed_keys
    }
    fn physical(&self, display: DisplayId, logical: LogicalPoint) -> Result<PhysicalPoint> {
        self.displays
            .to_physical(display, logical)
            .map_err(|e| ControllerError::InvalidInput(format!("coordinate mapping failed: {e:?}")))
    }
    /// Encode and send one event. Coordinates are converted from the
    /// display's logical space to virtual-screen physical pixels via
    /// `display_compat` (multi-monitor / DPI aware).
    pub async fn send_event(&mut self, event: &InputEvent) -> Result<u64> {
        let (kind, numbered_kind) = match event {
            InputEvent::PointerMove { .. } => (1u8, InputKind::PointerMove),
            InputEvent::PointerButton { .. } => (2, InputKind::PointerClick),
            InputEvent::Wheel { .. } => (3, InputKind::PointerClick),
            InputEvent::Key { .. } => (4, InputKind::Key),
            InputEvent::Text(_) => (5, InputKind::Text),
        };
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
        let mut w = Writer::new(msg::INPUT_EVENT);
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
        if let Err(e) = send_msg(&mut self.send, &w.0).await {
            // Transport lost: release logical keys locally, never replay.
            self.release_local();
            return Err(e);
        }
        self.sequencer.acknowledge(numbered.input_seq);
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
        if self.pressed_keys.is_empty() && self.pressed_buttons.is_empty() {
            return Ok(());
        }
        let numbered = self
            .sequencer
            .submit(InputKind::Key)
            .map_err(|e| ControllerError::InvalidInput(e.reason().into()))?;
        let mut w = Writer::new(msg::RELEASE_ALL);
        w.u64(numbered.input_seq);
        w.u32(self.pressed_keys.len() as u32);
        for k in &self.pressed_keys {
            w.u32(*k);
        }
        w.u32(self.pressed_buttons.len() as u32);
        for b in &self.pressed_buttons {
            w.u8(*b);
        }
        let res = send_msg(&mut self.send, &w.0).await;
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
}

pub struct FileChannel {
    conn: QuicConnection,
    session_id: [u8; 16],
    send: QuicSendStream,
    recv: QuicRecvStream,
    generation: u64,
}
impl FileChannel {
    /// Reopen the file stream after a drop (same session/generation;
    /// download/upload resume state lives in the caller / receiver).
    pub async fn reconnect(&mut self) -> Result<()> {
        let (mut send, recv) = self.conn.open_bi().await?;
        send_msg(
            &mut send,
            &channel_hello(channel::FILE, self.session_id, self.generation),
        )
        .await?;
        self.send = send;
        self.recv = recv;
        Ok(())
    }
    pub async fn list(&mut self, path: &str) -> Result<Vec<RemoteEntry>> {
        let mut w = Writer::new(msg::FILE_LIST_REQ);
        w.str(path);
        send_msg(&mut self.send, &w.0).await?;
        let bytes = recv_msg(&mut self.recv).await?;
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
        send_msg(&mut self.send, &w.0).await?;
        let bytes = recv_msg(&mut self.recv).await?;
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
            Some(recv) => recv.accept_manifest(manifest, self.generation)?,
            None => {
                let mut recv = ResumeReceiver::new(self.generation);
                recv.accept_manifest(manifest, self.generation)?;
                state.receiver = Some(recv);
            }
        }
        loop {
            let bytes = recv_msg(&mut self.recv).await?;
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
                    let m = recv.manifest().unwrap();
                    progress(TransferProgress {
                        confirmed_chunks: recv.confirmed_count() as u32,
                        total_chunks: m.chunk_count(),
                        confirmed_bytes: recv
                            .confirmed_bitmap()
                            .iter()
                            .enumerate()
                            .filter(|(_, b)| **b)
                            .map(|(i, _)| u64::from(m.chunks[i].len))
                            .sum(),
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

    pub async fn download_to_file(
        &mut self,
        remote_path: &str,
        local: &Path,
        state: &mut DownloadState,
        progress: &mut dyn FnMut(TransferProgress),
    ) -> Result<()> {
        let data = self.download(remote_path, state, progress).await?;
        std::fs::write(local, data)?;
        Ok(())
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
        self.upload_with_id(remote_path, file_name, data, random_transfer_id(), progress)
            .await
    }
    /// Upload with a caller-chosen transfer id, so a retry after a
    /// drop re-presents the same manifest and resumes by bitmap.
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
        let total_chunks = manifest.chunk_count();
        let total_bytes = manifest.file_len;
        let mut w = Writer::new(msg::FILE_PUT_REQ);
        w.str(remote_path);
        w.bytes(&manifest.encode());
        send_msg(&mut self.send, &w.0).await?;
        let bytes = recv_msg(&mut self.recv).await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::FILE_BITMAP {
            return Err(ControllerError::decode(format!(
                "expected FILE_BITMAP, got {kind}"
            )));
        }
        let bitmap = qfcore_protocol::file_transfer::ConfirmedBitmap::decode(&r.bytes()?)
            .map_err(|e| ControllerError::decode(e.to_string()))?;
        r.finish()?;
        if bitmap.total() != total_chunks {
            return Err(ControllerError::decode(
                "bitmap size does not match manifest",
            ));
        }
        let confirmed: Vec<bool> = (0..total_chunks).map(|i| bitmap.is_confirmed(i)).collect();
        let mut sender = ResumeSender::resume(manifest, data, &confirmed, self.generation)?;
        while let Some((index, payload)) = sender.next_chunk() {
            let mut w = Writer::new(msg::FILE_CHUNK);
            w.bytes(&encode_chunk_frame(self.generation, index, &payload));
            send_msg(&mut self.send, &w.0).await?;
            let bytes = recv_msg(&mut self.recv).await?;
            let (kind, mut r) = Reader::new(&bytes)?;
            expect_not_error(kind, &mut r)?;
            if kind != msg::FILE_ACK {
                return Err(ControllerError::decode(format!(
                    "expected FILE_ACK, got {kind}"
                )));
            }
            let acked = r.u32()?;
            r.finish()?;
            if acked != index {
                return Err(ControllerError::decode(format!(
                    "ack for {acked}, sent {index}"
                )));
            }
            sender.mark_confirmed(index);
            progress(TransferProgress {
                confirmed_chunks: sender.confirmed_count() as u32,
                total_chunks,
                confirmed_bytes: sender
                    .confirmed_bitmap()
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| **b)
                    .map(|(i, _)| u64::from(sender.manifest().chunks[i].len))
                    .sum(),
                total_bytes,
            });
        }
        let bytes = recv_msg(&mut self.recv).await?;
        let (kind, mut r) = Reader::new(&bytes)?;
        expect_not_error(kind, &mut r)?;
        if kind != msg::FILE_DONE {
            return Err(ControllerError::decode(format!(
                "expected FILE_DONE, got {kind}"
            )));
        }
        r.finish()?;
        Ok(())
    }

    pub async fn upload_file(
        &mut self,
        local: &Path,
        remote_path: &str,
        progress: &mut dyn FnMut(TransferProgress),
    ) -> Result<()> {
        let data = std::fs::read(local)?;
        let name = local
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| ControllerError::InvalidInput("local path has no file name".into()))?;
        self.upload(remote_path, name, data, progress).await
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

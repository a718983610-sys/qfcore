//! Agent core: registration, heartbeat, session acceptance, the
//! desktop loop (capture → encode → send; input → gate → inject),
//! file service and privacy lock, plus the QUIC client runner.
//!
//! The core is synchronous and backend-generic so the whole loop is
//! testable on Linux with mock backends. The async runner only moves
//! bytes: one QUIC bidirectional stream carries length-prefixed
//! frames (transport crate), each frame is `[tag][payload]` in the
//! small internal wire format below.
//!
//! TODO(agent-wire): this internal tag format is a bring-up seam, not
//! the frozen protocol. Production messages must ride the protocol
//! crate's Envelope/handshake/authorization path (device identity via
//! Broker, short-term credential, lease renewal); the runner must not
//! be deployed as-is. Likewise TLS identity here is the transport
//! crate's TEST-ONLY self-signed identity — production pinning /
//! device-key certificate provisioning is a separate line.

use std::net::SocketAddr;
use std::time::Duration;

use crate::capture::DisplayId;
use qfcore_transport::{QuicEndpoint, TestTls};

use crate::capture::{CaptureBackend, FrameRateLimiter};
use crate::codec::{EncodedFrame, FrameEncoder};
use crate::error::{AgentError, AgentResult};
use crate::files::{FileRequest, FileResponse, FileService, PathPolicy};
use crate::input::{InputBackend, InputEvent, InputGate, KeyCode, MouseButton, SequencedInput};
use crate::privacy::{PrivacyLock, ScreenPowerBackend};

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub server: SocketAddr,
    pub device_name: String,
    pub fps: u32,
    pub heartbeat_interval: Duration,
    pub display: DisplayId,
}

impl AgentConfig {
    pub fn new(server: SocketAddr, device_name: impl Into<String>) -> Self {
        Self {
            server,
            device_name: device_name.into(),
            fps: 30,
            heartbeat_interval: Duration::from_secs(10),
            display: DisplayId(0),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentState {
    /// Not yet registered with the server.
    Idle,
    /// Registered, heartbeating, no session.
    Registered,
    /// Session active (desktop loop running).
    InSession,
    /// Transport lost; recovery (re-authentication) pending.
    TransportLost,
}

pub struct Agent<C, I, E, S, P>
where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder,
    S: ScreenPowerBackend,
    P: PathPolicy,
{
    config: AgentConfig,
    capture: C,
    input: I,
    encoder: E,
    privacy: PrivacyLock<S>,
    files: FileService<P>,
    limiter: FrameRateLimiter,
    gate: Option<InputGate>,
    state: AgentState,
    heartbeats_sent: u64,
    frames_sent: u64,
    last_heartbeat_ms: Option<u64>,
}

impl<C, I, E, S, P> Agent<C, I, E, S, P>
where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder,
    S: ScreenPowerBackend,
    P: PathPolicy,
{
    pub fn new(
        config: AgentConfig,
        mut capture: C,
        input: I,
        encoder: E,
        privacy: PrivacyLock<S>,
        files: FileService<P>,
    ) -> AgentResult<Self> {
        capture.set_frame_rate(config.fps)?;
        let limiter = FrameRateLimiter::new(config.fps)?;
        Ok(Self {
            config,
            capture,
            input,
            encoder,
            privacy,
            files,
            limiter,
            gate: None,
            state: AgentState::Idle,
            heartbeats_sent: 0,
            frames_sent: 0,
            last_heartbeat_ms: None,
        })
    }

    pub const fn state(&self) -> AgentState {
        self.state
    }

    pub fn config(&self) -> &AgentConfig {
        &self.config
    }

    pub fn input_backend(&self) -> &I {
        &self.input
    }

    pub fn privacy(&self) -> &PrivacyLock<S> {
        &self.privacy
    }

    pub fn files_mut(&mut self) -> &mut FileService<P> {
        &mut self.files
    }

    pub const fn heartbeats_sent(&self) -> u64 {
        self.heartbeats_sent
    }

    pub const fn frames_sent(&self) -> u64 {
        self.frames_sent
    }

    pub fn gate(&self) -> Option<&InputGate> {
        self.gate.as_ref()
    }

    /// Register with the server (state transition + wire payload).
    pub fn register(&mut self) -> AgentResult<Vec<u8>> {
        if self.state != AgentState::Idle {
            return Err(AgentError::State("already registered".into()));
        }
        self.state = AgentState::Registered;
        Ok(wire::encode_register(&self.config.device_name))
    }

    /// Heartbeat due? Produces the payload and records the send.
    /// Heartbeats never refresh any idle/lease timer (protocol rule);
    /// they only prove liveness.
    pub fn heartbeat(&mut self, now_ms: u64) -> Option<Vec<u8>> {
        if matches!(self.state, AgentState::Idle) {
            return None;
        }
        let interval = self.config.heartbeat_interval.as_millis() as u64;
        let due = match self.last_heartbeat_ms {
            None => true,
            Some(last) => now_ms.saturating_sub(last) >= interval,
        };
        if !due {
            return None;
        }
        self.last_heartbeat_ms = Some(now_ms);
        self.heartbeats_sent += 1;
        Some(wire::encode_heartbeat(self.heartbeats_sent))
    }

    /// Accept a session offered by the server. Privacy lock engages
    /// first when required; if it faults, the session is refused
    /// (fail-closed) and no input gate is created.
    pub fn accept_session(&mut self, generation: u64, lock_required: bool) -> AgentResult<()> {
        if self.state != AgentState::Registered {
            return Err(AgentError::State(format!(
                "cannot accept session in state {:?}",
                self.state
            )));
        }
        self.privacy.on_session_start(lock_required)?;
        self.gate = Some(InputGate::new(generation));
        self.encoder.reset();
        self.limiter.reset();
        self.state = AgentState::InSession;
        Ok(())
    }

    /// End the session cleanly: release inputs, restore the screen.
    pub fn end_session(&mut self) -> AgentResult<()> {
        if self.state != AgentState::InSession {
            return Err(AgentError::State("no active session".into()));
        }
        if let Some(gate) = self.gate.as_mut() {
            gate.close();
        }
        self.gate = None;
        self.input.release_all()?;
        self.privacy.on_session_end()?;
        self.state = AgentState::Registered;
        Ok(())
    }

    /// One desktop-loop tick: capture (rate-limited) → encode.
    /// `Ok(None)` = not due yet. Capture/encode failure produces no
    /// frame and does not advance `frame_seq`.
    pub fn pump_frame(&mut self, now_ms: u64) -> AgentResult<Option<EncodedFrame>> {
        if self.state != AgentState::InSession {
            return Err(AgentError::State("desktop loop needs a session".into()));
        }
        if !self.limiter.try_acquire(now_ms) {
            return Ok(None);
        }
        let raw = self.capture.capture(self.config.display, now_ms)?;
        let encoded = self.encoder.encode(&raw)?;
        self.frames_sent += 1;
        Ok(Some(encoded))
    }

    /// Handle one sequenced controller input: gate first (generation
    /// and strict seq), then inject, then confirm. A rejected input
    /// is never injected.
    pub fn handle_input(&mut self, input: SequencedInput) -> AgentResult<()> {
        if self.state != AgentState::InSession {
            return Err(AgentError::State("input needs a session".into()));
        }
        let gate = self
            .gate
            .as_mut()
            .ok_or_else(|| AgentError::State("no input gate".into()))?;
        gate.accept(&input)?;
        let seq = input.input_seq;
        self.input.inject(&input.event)?;
        if let Some(gate) = self.gate.as_mut() {
            gate.confirm(seq);
        }
        Ok(())
    }

    pub fn handle_file(&mut self, request: FileRequest) -> AgentResult<FileResponse> {
        if self.state != AgentState::InSession {
            return Err(AgentError::State("file service needs a session".into()));
        }
        self.files.handle(request)
    }

    /// Transport lost mid-session: stop input at once, drop
    /// unconfirmed inputs (never replayed), release pressed keys.
    /// The privacy lock stays as-is (panel remains off) until the
    /// session is recovered or ended.
    pub fn on_transport_lost(&mut self) -> u64 {
        let dropped = match self.gate.as_mut() {
            Some(gate) => gate.on_transport_lost(),
            None => 0,
        };
        let _ = self.input.release_all();
        if self.state == AgentState::InSession {
            self.state = AgentState::TransportLost;
        }
        dropped
    }

    /// Recovery after re-authentication (protocol recovery semantics:
    /// generation +1 or more, fresh sequence space, keyframe first,
    /// unconfirmed inputs from the old generation stay dropped).
    pub fn on_recovered(&mut self, new_generation: u64) -> AgentResult<()> {
        if self.state != AgentState::TransportLost {
            return Err(AgentError::State("not in transport-lost state".into()));
        }
        let gate = self
            .gate
            .as_mut()
            .ok_or_else(|| AgentError::State("no input gate".into()))?;
        gate.on_recovered(new_generation)?;
        self.encoder.reset();
        self.limiter.reset();
        // Reconcile the physical screen with the lock's desired
        // state before resuming; drift faults fail-closed.
        self.privacy.reconcile()?;
        self.state = AgentState::InSession;
        Ok(())
    }

    /// Give up recovery: end the session, restore the screen.
    pub fn abandon_session(&mut self) -> AgentResult<()> {
        if let Some(gate) = self.gate.as_mut() {
            gate.close();
        }
        self.gate = None;
        self.input.release_all()?;
        self.privacy.on_session_end()?;
        self.state = AgentState::Registered;
        Ok(())
    }
}

/// Internal bring-up wire format (see module TODO). Frame payloads
/// ride the transport's length-prefixed frames; the tag byte is ours.
pub mod wire {
    use super::*;

    pub const TAG_REGISTER: u8 = 0x01;
    pub const TAG_HEARTBEAT: u8 = 0x02;
    pub const TAG_FRAME: u8 = 0x03;
    pub const TAG_SESSION_START: u8 = 0x10;
    pub const TAG_SESSION_END: u8 = 0x11;
    pub const TAG_INPUT: u8 = 0x12;

    pub fn encode_register(device_name: &str) -> Vec<u8> {
        let mut out = vec![TAG_REGISTER];
        out.extend_from_slice(device_name.as_bytes());
        out
    }

    pub fn encode_heartbeat(counter: u64) -> Vec<u8> {
        let mut out = vec![TAG_HEARTBEAT];
        out.extend_from_slice(&counter.to_be_bytes());
        out
    }

    pub fn encode_frame(frame: &EncodedFrame) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 8 + 4 + 4 + 1 + frame.payload.len());
        out.push(TAG_FRAME);
        out.extend_from_slice(&frame.frame_seq.to_be_bytes());
        out.extend_from_slice(&frame.width.to_be_bytes());
        out.extend_from_slice(&frame.height.to_be_bytes());
        out.push(u8::from(frame.keyframe));
        out.extend_from_slice(&frame.payload);
        out
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ServerMessage {
        SessionStart {
            generation: u64,
            lock_required: bool,
        },
        SessionEnd,
        Input(SequencedInput),
    }

    pub fn encode_session_start(generation: u64, lock_required: bool) -> Vec<u8> {
        let mut out = vec![TAG_SESSION_START];
        out.extend_from_slice(&generation.to_be_bytes());
        out.push(u8::from(lock_required));
        out
    }

    pub fn encode_session_end() -> Vec<u8> {
        vec![TAG_SESSION_END]
    }

    pub fn encode_input(input: &SequencedInput) -> Vec<u8> {
        let mut out = vec![TAG_INPUT];
        out.extend_from_slice(&input.generation.to_be_bytes());
        out.extend_from_slice(&input.input_seq.to_be_bytes());
        encode_event(&input.event, &mut out);
        out
    }

    fn encode_event(event: &InputEvent, out: &mut Vec<u8>) {
        match event {
            InputEvent::MouseMove { x, y } => {
                out.push(0);
                out.extend_from_slice(&x.to_be_bytes());
                out.extend_from_slice(&y.to_be_bytes());
            }
            InputEvent::MouseButton { button, down } => {
                out.push(1);
                out.push(match button {
                    MouseButton::Left => 0,
                    MouseButton::Right => 1,
                    MouseButton::Middle => 2,
                    MouseButton::X1 => 3,
                    MouseButton::X2 => 4,
                });
                out.push(u8::from(*down));
            }
            InputEvent::Wheel { dx, dy } => {
                out.push(2);
                out.extend_from_slice(&dx.to_be_bytes());
                out.extend_from_slice(&dy.to_be_bytes());
            }
            InputEvent::Key { key, down } => {
                out.push(3);
                out.extend_from_slice(&key.0.to_be_bytes());
                out.push(u8::from(*down));
            }
            InputEvent::Combo { keys } => {
                out.push(4);
                out.push(keys.len().min(255) as u8);
                for key in keys.iter().take(255) {
                    out.extend_from_slice(&key.0.to_be_bytes());
                }
            }
            InputEvent::Text { text } => {
                out.push(5);
                out.extend_from_slice(text.as_bytes());
            }
        }
    }

    fn take_u64(bytes: &[u8], pos: &mut usize) -> AgentResult<u64> {
        if *pos + 8 > bytes.len() {
            return Err(AgentError::Transport("truncated wire message".into()));
        }
        let v = u64::from_be_bytes(bytes[*pos..*pos + 8].try_into().expect("8 bytes"));
        *pos += 8;
        Ok(v)
    }

    fn take_i32(bytes: &[u8], pos: &mut usize) -> AgentResult<i32> {
        if *pos + 4 > bytes.len() {
            return Err(AgentError::Transport("truncated wire message".into()));
        }
        let v = i32::from_be_bytes(bytes[*pos..*pos + 4].try_into().expect("4 bytes"));
        *pos += 4;
        Ok(v)
    }

    fn take_u8(bytes: &[u8], pos: &mut usize) -> AgentResult<u8> {
        if *pos >= bytes.len() {
            return Err(AgentError::Transport("truncated wire message".into()));
        }
        let v = bytes[*pos];
        *pos += 1;
        Ok(v)
    }

    fn decode_event(bytes: &[u8], pos: &mut usize) -> AgentResult<InputEvent> {
        match take_u8(bytes, pos)? {
            0 => Ok(InputEvent::MouseMove {
                x: take_i32(bytes, pos)?,
                y: take_i32(bytes, pos)?,
            }),
            1 => {
                let button = match take_u8(bytes, pos)? {
                    0 => MouseButton::Left,
                    1 => MouseButton::Right,
                    2 => MouseButton::Middle,
                    3 => MouseButton::X1,
                    4 => MouseButton::X2,
                    other => {
                        return Err(AgentError::Transport(format!(
                            "unknown mouse button {other}"
                        )))
                    }
                };
                Ok(InputEvent::MouseButton {
                    button,
                    down: take_u8(bytes, pos)? != 0,
                })
            }
            2 => Ok(InputEvent::Wheel {
                dx: take_i32(bytes, pos)?,
                dy: take_i32(bytes, pos)?,
            }),
            3 => {
                if *pos + 2 > bytes.len() {
                    return Err(AgentError::Transport("truncated wire message".into()));
                }
                let key = KeyCode(u16::from_be_bytes(
                    bytes[*pos..*pos + 2].try_into().expect("2 bytes"),
                ));
                *pos += 2;
                Ok(InputEvent::Key {
                    key,
                    down: take_u8(bytes, pos)? != 0,
                })
            }
            4 => {
                let count = take_u8(bytes, pos)? as usize;
                let mut keys = Vec::with_capacity(count);
                for _ in 0..count {
                    if *pos + 2 > bytes.len() {
                        return Err(AgentError::Transport("truncated wire message".into()));
                    }
                    keys.push(KeyCode(u16::from_be_bytes(
                        bytes[*pos..*pos + 2].try_into().expect("2 bytes"),
                    )));
                    *pos += 2;
                }
                Ok(InputEvent::Combo { keys })
            }
            5 => Ok(InputEvent::Text {
                text: String::from_utf8_lossy(&bytes[*pos..]).into_owned(),
            }),
            other => Err(AgentError::Transport(format!(
                "unknown input event kind {other}"
            ))),
        }
    }

    pub fn decode_server_message(bytes: &[u8]) -> AgentResult<ServerMessage> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| AgentError::Transport("empty wire message".into()))?;
        let mut pos = 0;
        match tag {
            TAG_SESSION_START => {
                let generation = take_u64(rest, &mut pos)?;
                let lock_required = take_u8(rest, &mut pos)? != 0;
                Ok(ServerMessage::SessionStart {
                    generation,
                    lock_required,
                })
            }
            TAG_SESSION_END => Ok(ServerMessage::SessionEnd),
            TAG_INPUT => {
                let generation = take_u64(rest, &mut pos)?;
                let input_seq = take_u64(rest, &mut pos)?;
                let event = decode_event(rest, &mut pos)?;
                Ok(ServerMessage::Input(SequencedInput {
                    generation,
                    input_seq,
                    event,
                }))
            }
            other => Err(AgentError::Transport(format!(
                "unknown server message tag {other}"
            ))),
        }
    }
}

/// Connect to the server over QUIC, register, then serve until the
/// stream closes: heartbeats, frame pump while in session, server
/// control messages (session start/end, input).
///
/// Bring-up only: TLS identity is the transport crate's TEST-ONLY
/// self-signed identity (see module TODO). The server must pin the
/// same identity for the handshake to succeed.
pub async fn run_client<C, I, E, S, P>(agent: &mut Agent<C, I, E, S, P>) -> AgentResult<()>
where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder,
    S: ScreenPowerBackend,
    P: PathPolicy,
{
    let tls = TestTls::generate()
        .map_err(|e| AgentError::Transport(format!("test TLS identity: {e}")))?;
    let endpoint = QuicEndpoint::client("0.0.0.0:0".parse().expect("literal addr"), &tls, None)
        .map_err(|e| AgentError::Transport(e.to_string()))?;
    let connection = endpoint
        .connect(agent.config().server, Duration::from_secs(10))
        .await
        .map_err(|e| AgentError::Transport(e.to_string()))?;
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|e| AgentError::Transport(e.to_string()))?;

    let register = agent.register()?;
    send.send_frame(&register)
        .await
        .map_err(|e| AgentError::Transport(e.to_string()))?;

    let started = std::time::Instant::now();
    let now_ms = |started: std::time::Instant| started.elapsed().as_millis() as u64;
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    loop {
        tokio::select! {
            incoming = recv.recv_frame() => {
                let bytes = match incoming {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        // Transport lost: drop unconfirmed input,
                        // release keys, keep the lock as-is.
                        agent.on_transport_lost();
                        return Ok(());
                    }
                };
                match wire::decode_server_message(&bytes)? {
                    wire::ServerMessage::SessionStart { generation, lock_required } => {
                        agent.accept_session(generation, lock_required)?;
                    }
                    wire::ServerMessage::SessionEnd => {
                        agent.end_session()?;
                    }
                    wire::ServerMessage::Input(input) => {
                        // A rejected input (bad seq/generation) is
                        // dropped, not fatal to the connection.
                        let _ = agent.handle_input(input);
                    }
                }
            }
            _ = tick.tick() => {
                let now = now_ms(started);
                if let Some(heartbeat) = agent.heartbeat(now) {
                    send.send_frame(&heartbeat)
                        .await
                        .map_err(|e| AgentError::Transport(e.to_string()))?;
                }
                if agent.state() == AgentState::InSession {
                    if let Some(frame) = agent.pump_frame(now)? {
                        send.send_frame(&wire::encode_frame(&frame))
                            .await
                            .map_err(|e| AgentError::Transport(e.to_string()))?;
                    }
                }
            }
        }
    }
}

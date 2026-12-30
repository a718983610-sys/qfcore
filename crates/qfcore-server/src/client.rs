//! Agent/controller client helpers speaking QFCT v1 over the
//! session channel layer. The production agent and controller crates
//! implement the full flows themselves; these helpers exist for
//! server integration tests and simple tooling.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use p256::ecdsa::SigningKey as P256SigningKey;
use qfcore_protocol::authorization::Capability;
use qfcore_protocol::display_compat::DisplayInfo;
use qfcore_session::wire::{msg, Reader, Writer};
use qfcore_session::{ChannelKind, ChannelReceiver, ChannelSender, Session, SessionConfig};
use qfcore_transport::QuicEndpoint;
use tokio::sync::{mpsc, Mutex};

use crate::registry::DeviceInfo;
use crate::{Result, ServerError};

/// What an agent declares at registration.
#[derive(Debug, Clone)]
pub struct AgentRegistration {
    pub device_id: String,
    pub name: String,
    pub platform: String,
    pub capabilities: Vec<Capability>,
    pub displays: Vec<DisplayInfo>,
}

/// One relay channel delivered to an agent helper / controller
/// helper. `send_frame`/`recv_frame` carry raw payloads under a
/// helper tag; real QFCT traffic uses the agent/controller crates.
pub struct Channel {
    send: ChannelSender,
    recv: Arc<Mutex<Option<ChannelReceiver>>>,
}

const HELPER_TAG: u16 = 200;

impl Channel {
    pub async fn send_frame(&self, payload: &[u8]) -> Result<()> {
        self.send
            .send(HELPER_TAG, payload.to_vec())
            .await
            .map(|_| ())
            .map_err(|e| ServerError::Transport(e.to_string()))
    }

    pub async fn recv_frame(&mut self) -> Result<Vec<u8>> {
        let mut guard = self.recv.lock().await;
        let recv = guard
            .as_mut()
            .ok_or_else(|| ServerError::protocol("channel receiver in use"))?;
        let result = recv.recv().await;
        match result {
            Ok(Some(m)) => Ok(m.payload),
            Ok(None) => Err(ServerError::Transport("channel closed".into())),
            Err(e) => Err(ServerError::Transport(e.to_string())),
        }
    }
}

/// A relay channel handed to the agent when a session opens.
pub struct IncomingChannel {
    pub session_id: [u8; 16],
    pub kind: ChannelKind,
    pub channel: Channel,
}

async fn send_qfct(send: &ChannelSender, bytes: Vec<u8>) -> Result<()> {
    send.send_qfct(bytes)
        .await
        .map(|_| ())
        .map_err(|e| ServerError::Transport(e.to_string()))
}

async fn recv_qfct(recv: &mut ChannelReceiver) -> Result<Vec<u8>> {
    match recv.recv().await {
        Ok(Some(message)) => Ok(message.payload),
        Ok(None) => Err(ServerError::Transport("control channel closed".into())),
        Err(e) => Err(ServerError::Transport(e.to_string())),
    }
}

fn expect_ok(bytes: &[u8], want: u8) -> Result<Reader<'_>> {
    // B3-03: preserve INCOMPATIBLE_VERSION instead of collapsing
    // every decode failure into MALFORMED_FRAME.
    let (kind, mut reader) = Reader::new(bytes).map_err(|e| ServerError::Protocol {
        code: e.protocol_code(),
        detail: format!("bad QFCT message: {e}"),
    })?;
    if kind == msg::ERROR {
        let code = reader
            .str()
            .map_err(|e| ServerError::protocol(e.to_string()))?;
        let detail = reader.str().unwrap_or_default();
        return Err(ServerError::Remote { code, detail });
    }
    if kind != want {
        return Err(ServerError::protocol(format!(
            "expected QFCT type {want}, got {kind}"
        )));
    }
    Ok(reader)
}

/// Connected agent helper: registration + heartbeat + session offers
/// auto-answered (accept flag), channels delivered per session.
pub struct AgentClient {
    session: Session,
    heartbeat_enabled: Arc<AtomicBool>,
    accept_sessions: Arc<AtomicBool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl AgentClient {
    pub async fn connect(
        endpoint: &QuicEndpoint,
        server: SocketAddr,
        registration: AgentRegistration,
        device_key: &P256SigningKey,
        heartbeat_interval: Duration,
    ) -> Result<(Self, mpsc::Receiver<IncomingChannel>)> {
        let conn = endpoint
            .connect(server, qfcore_transport::DEFAULT_HANDSHAKE_TIMEOUT)
            .await
            .map_err(|e| ServerError::Transport(e.to_string()))?;
        let session = Session::open(conn, SessionConfig::default())
            .await
            .map_err(|e| ServerError::Transport(e.to_string()))?;
        Self::from_session(session, registration, device_key, heartbeat_interval).await
    }

    pub async fn from_session(
        session: Session,
        registration: AgentRegistration,
        device_key: &P256SigningKey,
        heartbeat_interval: Duration,
    ) -> Result<(Self, mpsc::Receiver<IncomingChannel>)> {
        let control_send = session.sender(ChannelKind::Control);
        let mut control_recv = session
            .take_receiver(ChannelKind::Control)
            .ok_or_else(|| ServerError::protocol("control receiver taken"))?;
        let public_key = device_key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let mut w = Writer::new(msg::REGISTER_REQ);
        w.str(&registration.device_id);
        w.str(&registration.name);
        w.str(&registration.platform);
        w.capabilities(&registration.capabilities);
        w.bytes(&public_key);
        send_qfct(&control_send, w.finish()).await?;
        let bytes = recv_qfct(&mut control_recv).await?;
        let mut reader = expect_ok(&bytes, msg::REGISTER_CHALLENGE)?;
        let nonce: [u8; 16] = reader
            .bytes()
            .map_err(|e| ServerError::protocol(e.to_string()))?
            .try_into()
            .map_err(|_| ServerError::protocol("challenge nonce must be 16 bytes"))?;
        // COSE_Sign1 device proof (purpose=registration,
        // generation=0), the protocol crate's construction.
        let kid = qfcore_protocol::signature::device_kid_from_uncompressed_point(&public_key)
            .map_err(|e| ServerError::protocol(e.reason()))?;
        let payload = qfcore_protocol::signature::DeviceProofPayloadV1 {
            purpose: qfcore_protocol::signature::DeviceProofPurpose::Registration,
            nonce,
            device_id: registration.device_id.clone(),
            generation: 0,
            kid,
        };
        let proof = qfcore_protocol::signature::sign_device_proof(&payload, device_key)
            .map_err(|e| ServerError::protocol(e.reason()))?;
        let mut w = Writer::new(msg::REGISTER_PROOF);
        w.bytes(&proof);
        send_qfct(&control_send, w.finish()).await?;
        let bytes = recv_qfct(&mut control_recv).await?;
        expect_ok(&bytes, msg::REGISTER_OK)?;

        let heartbeat_enabled = Arc::new(AtomicBool::new(true));
        let accept_sessions = Arc::new(AtomicBool::new(true));
        let (incoming_tx, incoming_rx) = mpsc::channel::<IncomingChannel>(
            qfcore_protocol::budget::SERVER_INCOMING_CHANNEL_CAPACITY,
        );

        // Channel receiver pool shared across sequential sessions.
        let mut pool: Vec<(ChannelKind, Arc<Mutex<Option<ChannelReceiver>>>)> = Vec::new();
        for kind in [ChannelKind::Desktop, ChannelKind::Input, ChannelKind::File] {
            let recv = session
                .take_receiver(kind)
                .ok_or_else(|| ServerError::protocol("channel receiver taken"))?;
            pool.push((kind, Arc::new(Mutex::new(Some(recv)))));
        }
        let senders: Vec<(ChannelKind, ChannelSender)> =
            [ChannelKind::Desktop, ChannelKind::Input, ChannelKind::File]
                .iter()
                .map(|kind| (*kind, session.sender(*kind)))
                .collect();

        let mut tasks = Vec::new();
        {
            let control_send = control_send.clone();
            let enabled = Arc::clone(&heartbeat_enabled);
            tasks.push(tokio::spawn(async move {
                let mut counter: u64 = 0;
                // Deadline-based ticks (P1-11): sleep-after-work
                // drifts by the send duration every beat.
                let mut tick = tokio::time::interval(heartbeat_interval);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tick.tick().await; // first tick is immediate
                loop {
                    tick.tick().await;
                    if enabled.load(Ordering::SeqCst) {
                        counter += 1;
                        let mut w = Writer::new(msg::HEARTBEAT);
                        w.u64(counter);
                        if send_qfct(&control_send, w.finish()).await.is_err() {
                            break;
                        }
                    }
                }
            }));
        }
        {
            let control_send = control_send.clone();
            let accept = Arc::clone(&accept_sessions);
            let displays = registration.displays.clone();
            tasks.push(tokio::spawn(async move {
                while let Ok(bytes) = recv_qfct(&mut control_recv).await {
                    let Ok((kind, mut reader)) = Reader::new(&bytes) else {
                        continue;
                    };
                    if kind != msg::SESSION_OFFER {
                        continue;
                    }
                    let Ok(session_id) = reader.fixed::<16>() else {
                        continue;
                    };
                    let accepted = accept.load(Ordering::SeqCst);
                    let mut w = Writer::new(msg::OFFER_RESPONSE);
                    w.fixed(&session_id);
                    w.bool(accepted);
                    w.displays(if accepted { &displays } else { &[] });
                    w.str(if accepted {
                        ""
                    } else {
                        "rejected by agent helper"
                    });
                    if send_qfct(&control_send, w.finish()).await.is_err() {
                        break;
                    }
                    if accepted {
                        for ((kind, recv), (_, send)) in pool.iter().zip(senders.iter()) {
                            let _ = incoming_tx
                                .send(IncomingChannel {
                                    session_id,
                                    kind: *kind,
                                    channel: Channel {
                                        send: send.clone(),
                                        recv: Arc::clone(recv),
                                    },
                                })
                                .await;
                        }
                    }
                }
            }));
        }

        Ok((
            Self {
                session,
                heartbeat_enabled,
                accept_sessions,
                tasks,
            },
            incoming_rx,
        ))
    }

    pub fn set_heartbeat_enabled(&self, enabled: bool) {
        self.heartbeat_enabled.store(enabled, Ordering::SeqCst);
    }

    pub fn set_accept_sessions(&self, accept: bool) {
        self.accept_sessions.store(accept, Ordering::SeqCst);
    }

    pub fn close(self) {
        for task in self.tasks {
            task.abort();
        }
        self.session.close();
    }
}

/// Controller helper for server tests (the production controller is
/// `qfcore-controller`).
pub struct ControllerClient;

pub struct SessionChannels {
    session: Session,
    control_send: ChannelSender,
    control_recv: ChannelReceiver,
    pub session_id: [u8; 16],
    pub generation: u64,
    /// Single-use recovery token (P0-11), rotated per recovery.
    pub recovery_token: [u8; 16],
    pub granted: Vec<Capability>,
    pub desktop: Channel,
    pub input: Channel,
    pub file: Channel,
}

impl SessionChannels {
    pub fn channel_mut(&mut self, kind: ChannelKind) -> &mut Channel {
        match kind {
            ChannelKind::Desktop => &mut self.desktop,
            ChannelKind::Input => &mut self.input,
            ChannelKind::File => &mut self.file,
            ChannelKind::Control => &mut self.desktop,
        }
    }

    /// Explicit clean close: SESSION_CLOSE must be written to the
    /// stream and acknowledged by the server before the connection
    /// closes. Fire-and-forget raced teardown, the queued message
    /// was discarded, and the server parked the session for
    /// recovery instead of freeing the device (CI fix9).
    pub async fn close(mut self) -> Result<()> {
        let binding = (self.session_id, self.generation);
        let close = qfcore_session::wire::session_close_message(
            "controller helper closing",
            binding.0,
            binding.1,
        );
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            let seq = self
                .control_send
                .send_qfct(close)
                .await
                .map_err(|e| ServerError::Transport(e.to_string()))?;
            self.control_send
                .flush(seq)
                .await
                .map_err(|e| ServerError::Transport(e.to_string()))?;
            loop {
                let bytes = recv_qfct(&mut self.control_recv).await?;
                let mut reader = expect_ok(&bytes, msg::SESSION_CLOSED)?;
                let notice = qfcore_session::wire::read_session_closed(&mut reader)
                    .map_err(|e| ServerError::Transport(e.to_string()))?;
                if !notice.bound_elsewhere(Some(binding)) {
                    return Ok(());
                }
            }
        })
        .await
        .unwrap_or(Err(ServerError::Timeout));
        self.session.close();
        result
    }
}

async fn controller_session(
    endpoint: &QuicEndpoint,
    server: SocketAddr,
    account_id: &str,
) -> Result<(Session, ChannelSender, ChannelReceiver)> {
    let conn = endpoint
        .connect(server, qfcore_transport::DEFAULT_HANDSHAKE_TIMEOUT)
        .await
        .map_err(|e| ServerError::Transport(e.to_string()))?;
    let session = Session::open(conn, SessionConfig::default())
        .await
        .map_err(|e| ServerError::Transport(e.to_string()))?;
    ControllerClient::auth(session, account_id).await
}

impl ControllerClient {
    async fn auth(
        session: Session,
        account_id: &str,
    ) -> Result<(Session, ChannelSender, ChannelReceiver)> {
        let control_send = session.sender(ChannelKind::Control);
        let mut control_recv = session
            .take_receiver(ChannelKind::Control)
            .ok_or_else(|| ServerError::protocol("control receiver taken"))?;
        send_qfct(
            &control_send,
            qfcore_session::wire::write_auth_req(account_id, None, None),
        )
        .await?;
        let bytes = recv_qfct(&mut control_recv).await?;
        expect_ok(&bytes, msg::AUTH_OK)?;
        Ok((session, control_send, control_recv))
    }

    pub async fn list_devices(
        endpoint: &QuicEndpoint,
        server: SocketAddr,
        account_id: &str,
    ) -> Result<Vec<DeviceInfo>> {
        let (session, control_send, mut control_recv) =
            controller_session(endpoint, server, account_id).await?;
        send_qfct(&control_send, Writer::new(msg::LIST_REQ).finish()).await?;
        let bytes = recv_qfct(&mut control_recv).await?;
        let mut reader = expect_ok(&bytes, msg::LIST_RESP)?;
        let count = reader
            .u32()
            .map_err(|e| ServerError::protocol(e.to_string()))?;
        let mut devices = Vec::new();
        for _ in 0..count {
            devices.push(
                qfcore_session::wire::read_device(&mut reader)
                    .map_err(|e| ServerError::protocol(e.to_string()))?,
            );
        }
        session.close();
        Ok(devices
            .into_iter()
            .map(|d| DeviceInfo {
                device_id: d.id,
                name: d.name,
                platform: d.platform,
                capabilities: d.capabilities,
                online: d.online,
                busy: d.busy,
            })
            .collect())
    }

    pub async fn connect_session(
        endpoint: &QuicEndpoint,
        server: SocketAddr,
        account_id: &str,
        device_id: &str,
        requested: &[Capability],
    ) -> Result<SessionChannels> {
        let (session, control_send, mut control_recv) =
            controller_session(endpoint, server, account_id).await?;
        let mut w = Writer::new(msg::OPEN_REQ);
        w.str(device_id);
        w.capabilities(requested);
        send_qfct(&control_send, w.finish()).await?;
        let bytes = recv_qfct(&mut control_recv).await?;
        let mut reader = expect_ok(&bytes, msg::OPEN_OK)?;
        let _device = reader
            .str()
            .map_err(|e| ServerError::protocol(e.to_string()))?;
        let session_id = reader
            .fixed::<16>()
            .map_err(|e| ServerError::protocol(e.to_string()))?;
        let generation = reader
            .u64()
            .map_err(|e| ServerError::protocol(e.to_string()))?;
        let credential = qfcore_session::wire::read_credential(&mut reader)
            .map_err(|e| ServerError::protocol(e.to_string()))?;
        let granted = credential.payload().capabilities.clone();
        let _device_public_key = reader
            .bytes()
            .map_err(|e| ServerError::protocol(e.to_string()))?;
        let _displays = reader
            .displays()
            .map_err(|e| ServerError::protocol(e.to_string()))?;
        let recovery_token = reader
            .fixed::<16>()
            .map_err(|e| ServerError::protocol(e.to_string()))?;
        let make = |kind: ChannelKind| -> Result<Channel> {
            let recv = session
                .take_receiver(kind)
                .ok_or_else(|| ServerError::protocol("channel receiver taken"))?;
            Ok(Channel {
                send: session.sender(kind),
                recv: Arc::new(Mutex::new(Some(recv))),
            })
        };
        Ok(SessionChannels {
            desktop: make(ChannelKind::Desktop)?,
            input: make(ChannelKind::Input)?,
            file: make(ChannelKind::File)?,
            session,
            control_send,
            control_recv,
            session_id,
            generation,
            recovery_token,
            granted,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_helper_receive_keeps_channel_available() {
        let (session, peer) = Session::pair_memory(SessionConfig::default());
        let mut channel = Channel {
            send: session.sender(ChannelKind::File),
            recv: Arc::new(Mutex::new(Some(
                session.take_receiver(ChannelKind::File).unwrap(),
            ))),
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(10), channel.recv_frame())
                .await
                .is_err()
        );
        peer.sender(ChannelKind::File)
            .send(HELPER_TAG, b"after timeout".to_vec())
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), channel.recv_frame())
                .await
                .expect("receive after cancellation")
                .expect("channel was preserved"),
            b"after timeout"
        );
        session.close();
        peer.close();
    }
}

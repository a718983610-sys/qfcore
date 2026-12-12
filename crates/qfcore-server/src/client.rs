//! Agent / controller client helpers over the server control protocol.
//!
//! These are the client halves future agent and controller apps build
//! on; integration tests drive the real server through them over real
//! QUIC loopback sockets.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use p256::ecdsa::SigningKey as P256SigningKey;
use qfcore_protocol::signature::{
    device_kid_from_uncompressed_point, sign_device_proof, DeviceProofPayloadV1, DeviceProofPurpose,
};
use qfcore_protocol::Capability;
use qfcore_transport::{QuicConnection, QuicEndpoint, QuicRecvStream, QuicSendStream};
use tokio::sync::mpsc;

use crate::registry::DeviceInfo;
use crate::server::ServerError;
use crate::wire::{
    decode_device_list, decode_error, encode_channel_header, Reader, Writer, TAG_ACCEPTED,
    TAG_CHALLENGE, TAG_CONNECT, TAG_DEVICE_LIST, TAG_ERROR, TAG_HEARTBEAT, TAG_LIST, TAG_OFFER,
    TAG_OFFER_RESPONSE, TAG_OK, TAG_PROOF, TAG_REGISTER,
};

/// The three relay channels of a session. They are separate QUIC
/// streams so a bulk file transfer cannot head-of-line block input,
/// and desktop frames cannot starve either of the others (the shared
/// bandwidth bucket is the only coupling).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum ChannelKind {
    Desktop,
    Input,
    File,
}

impl ChannelKind {
    pub const ALL: [ChannelKind; 3] = [Self::Desktop, Self::Input, Self::File];
    pub fn wire(self) -> u8 {
        match self {
            Self::Desktop => 1,
            Self::Input => 2,
            Self::File => 3,
        }
    }
    pub fn from_wire(value: u8) -> Result<Self, ServerError> {
        Ok(match value {
            1 => Self::Desktop,
            2 => Self::Input,
            3 => Self::File,
            _ => return Err(ServerError::protocol("unknown channel kind")),
        })
    }
}

/// One framed relay channel (either side).
pub struct Channel {
    pub send: QuicSendStream,
    pub recv: QuicRecvStream,
}

impl Channel {
    pub async fn send_frame(&mut self, payload: &[u8]) -> Result<(), ServerError> {
        self.send
            .send_frame(payload)
            .await
            .map_err(ServerError::from)
    }
    pub async fn recv_frame(&mut self) -> Result<Vec<u8>, ServerError> {
        self.recv.recv_frame().await.map_err(ServerError::from)
    }
}

/// What an agent declares at registration.
#[derive(Debug, Clone)]
pub struct AgentRegistration {
    pub device_id: String,
    pub name: String,
    pub platform: String,
    pub capabilities: Vec<Capability>,
}

/// A session channel delivered to the agent after it accepted an offer.
pub struct IncomingChannel {
    pub session_id: [u8; 16],
    pub kind: ChannelKind,
    pub channel: Channel,
}

/// Connected, registered agent.
pub struct AgentClient {
    conn: QuicConnection,
    heartbeat_enabled: Arc<AtomicBool>,
    accept_sessions: Arc<AtomicBool>,
}

impl AgentClient {
    /// Connect, answer the registration challenge with the device key,
    /// and start heartbeat + offer/channel handling. Incoming session
    /// channels arrive on the returned receiver.
    pub async fn connect(
        endpoint: &QuicEndpoint,
        server_addr: SocketAddr,
        registration: AgentRegistration,
        device_key: &P256SigningKey,
        heartbeat_interval: Duration,
    ) -> Result<(Self, mpsc::Receiver<IncomingChannel>), ServerError> {
        let conn = endpoint
            .connect(server_addr, qfcore_transport::DEFAULT_HANDSHAKE_TIMEOUT)
            .await?;
        let public_key = device_key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let kid = device_kid_from_uncompressed_point(&public_key)
            .map_err(|e| ServerError::protocol(e.reason()))?;

        let (mut send, mut recv) = conn.open_bi().await?;
        let mut w = Writer::new(TAG_REGISTER);
        w.string(&registration.device_id)
            .string(&registration.name)
            .string(&registration.platform)
            .capabilities(&registration.capabilities)
            .bytes(&public_key);
        send.send_frame(&w.finish()).await?;

        let frame = recv.recv_frame().await?;
        let (tag, mut reader) = Reader::new(&frame)?;
        if tag == TAG_ERROR {
            return Err(decode_error(&mut reader));
        }
        if tag != TAG_CHALLENGE {
            return Err(ServerError::protocol("expected registration challenge"));
        }
        let nonce = reader.fixed::<16>()?;
        let _expires_at_ms = reader.u64()?;
        reader.finish()?;

        let payload = DeviceProofPayloadV1 {
            purpose: DeviceProofPurpose::Registration,
            nonce,
            device_id: registration.device_id.clone(),
            generation: 0,
            kid,
        };
        let proof = sign_device_proof(&payload, device_key)
            .map_err(|e| ServerError::protocol(e.reason()))?;
        let mut w = Writer::new(TAG_PROOF);
        w.bytes(&proof);
        send.send_frame(&w.finish()).await?;

        let frame = recv.recv_frame().await?;
        let (tag, mut reader) = Reader::new(&frame)?;
        if tag == TAG_ERROR {
            return Err(decode_error(&mut reader));
        }
        if tag != TAG_OK {
            return Err(ServerError::protocol("expected registration ok"));
        }

        let heartbeat_enabled = Arc::new(AtomicBool::new(true));
        let accept_sessions = Arc::new(AtomicBool::new(true));
        let (incoming_tx, incoming_rx) = mpsc::channel::<IncomingChannel>(16);

        // Control writer: heartbeats and offer responses share the
        // control stream's send half through one queue.
        let (writer_tx, mut writer_rx) = mpsc::channel::<Vec<u8>>(32);
        tokio::spawn(async move {
            while let Some(frame) = writer_rx.recv().await {
                if send.send_frame(&frame).await.is_err() {
                    break;
                }
            }
        });
        let heartbeat_tx = writer_tx.clone();
        let heartbeat_flag = heartbeat_enabled.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(heartbeat_interval).await;
                if heartbeat_flag.load(Ordering::Relaxed)
                    && heartbeat_tx
                        .send(Writer::new(TAG_HEARTBEAT).finish())
                        .await
                        .is_err()
                {
                    break;
                }
            }
        });
        // Offer reader.
        let accept_flag = accept_sessions.clone();
        tokio::spawn(async move {
            while let Ok(frame) = recv.recv_frame().await {
                let Ok((tag, mut reader)) = Reader::new(&frame) else {
                    break;
                };
                if tag != TAG_OFFER {
                    break;
                }
                let Ok(session_id) = reader.fixed::<16>() else {
                    break;
                };
                let mut w = Writer::new(TAG_OFFER_RESPONSE);
                w.fixed(&session_id)
                    .u8(u8::from(accept_flag.load(Ordering::Relaxed)));
                if writer_tx.send(w.finish()).await.is_err() {
                    break;
                }
            }
        });
        // Session channel acceptor.
        let accept_conn = conn.clone();
        tokio::spawn(async move {
            while let Ok((send, mut recv)) = accept_conn.accept_bi().await {
                let Ok(frame) = recv.recv_frame().await else {
                    continue;
                };
                let Ok((tag, mut reader)) = Reader::new(&frame) else {
                    continue;
                };
                if tag != crate::wire::TAG_CHANNEL {
                    continue;
                }
                let Ok(session_id) = reader.fixed::<16>() else {
                    continue;
                };
                let Ok(kind) = reader.u8().and_then(ChannelKind::from_wire) else {
                    continue;
                };
                let incoming = IncomingChannel {
                    session_id,
                    kind,
                    channel: Channel { send, recv },
                };
                if incoming_tx.send(incoming).await.is_err() {
                    break;
                }
            }
        });

        Ok((
            Self {
                conn,
                heartbeat_enabled,
                accept_sessions,
            },
            incoming_rx,
        ))
    }

    /// Pause/resume heartbeats (offline-detection tests, sleep states).
    pub fn set_heartbeat_enabled(&self, enabled: bool) {
        self.heartbeat_enabled.store(enabled, Ordering::Relaxed);
    }

    /// Whether session offers are auto-accepted. A production agent
    /// would ask the local user / policy here instead.
    pub fn set_accept_sessions(&self, accept: bool) {
        self.accept_sessions.store(accept, Ordering::Relaxed);
    }

    pub fn close(&self) {
        self.conn.close(0, b"agent closing");
    }
}

/// The controller's three relay channels plus session metadata.
pub struct SessionChannels {
    pub session_id: [u8; 16],
    pub granted: Vec<Capability>,
    pub desktop: Channel,
    pub input: Channel,
    pub file: Channel,
    conn: QuicConnection,
}

impl SessionChannels {
    pub fn channel_mut(&mut self, kind: ChannelKind) -> &mut Channel {
        match kind {
            ChannelKind::Desktop => &mut self.desktop,
            ChannelKind::Input => &mut self.input,
            ChannelKind::File => &mut self.file,
        }
    }
    pub fn close(&self) {
        self.conn.close(0, b"controller closing");
    }
}

/// Controller-side entry points.
pub struct ControllerClient;

impl ControllerClient {
    /// List devices visible to `account_id`.
    pub async fn list_devices(
        endpoint: &QuicEndpoint,
        server_addr: SocketAddr,
        account_id: &str,
    ) -> Result<Vec<DeviceInfo>, ServerError> {
        let conn = endpoint
            .connect(server_addr, qfcore_transport::DEFAULT_HANDSHAKE_TIMEOUT)
            .await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        let mut w = Writer::new(TAG_LIST);
        w.string(account_id);
        send.send_frame(&w.finish()).await?;
        let frame = recv.recv_frame().await?;
        let (tag, mut reader) = Reader::new(&frame)?;
        match tag {
            TAG_DEVICE_LIST => {
                let devices = decode_device_list(&mut reader)?;
                reader.finish()?;
                Ok(devices)
            }
            TAG_ERROR => Err(decode_error(&mut reader)),
            _ => Err(ServerError::protocol("unexpected list response")),
        }
    }

    /// Request a session to `device_id`; on success the three relay
    /// channels are open and framed end-to-end through the server.
    pub async fn connect_session(
        endpoint: &QuicEndpoint,
        server_addr: SocketAddr,
        account_id: &str,
        device_id: &str,
        requested: &[Capability],
    ) -> Result<SessionChannels, ServerError> {
        let conn = endpoint
            .connect(server_addr, qfcore_transport::DEFAULT_HANDSHAKE_TIMEOUT)
            .await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        let mut w = Writer::new(TAG_CONNECT);
        w.string(account_id)
            .string(device_id)
            .capabilities(requested);
        send.send_frame(&w.finish()).await?;
        let frame = recv.recv_frame().await?;
        let (tag, mut reader) = Reader::new(&frame)?;
        if tag == TAG_ERROR {
            return Err(decode_error(&mut reader));
        }
        if tag != TAG_ACCEPTED {
            return Err(ServerError::protocol("unexpected connect response"));
        }
        let session_id = reader.fixed::<16>()?;
        let granted = reader.capabilities()?;
        reader.finish()?;

        let mut channels = Vec::with_capacity(3);
        for kind in ChannelKind::ALL {
            let (mut send, recv) = conn.open_bi().await?;
            send.send_frame(&encode_channel_header(session_id, kind))
                .await?;
            channels.push(Channel { send, recv });
        }
        let mut iter = channels.into_iter();
        Ok(SessionChannels {
            session_id,
            granted,
            desktop: iter.next().expect("desktop channel"),
            input: iter.next().expect("input channel"),
            file: iter.next().expect("file channel"),
            conn,
        })
    }
}

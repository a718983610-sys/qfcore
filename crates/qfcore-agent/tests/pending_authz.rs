//! Regression: file/clipboard requests that beat handshake
//! authorization must queue, not be refused (CI run 48961446711:
//! real-QUIC clipboard get refused AUTH_REQUIRED "handshake not
//! authorized").
//!
//! Root cause was a self-deadlock: the runner waited up to 5 s
//! for authorization inside file-message handling, but that same
//! runner loop forwards the final handshake frame to the
//! handshake task — so authorization could never land while it
//! waited, the wait timed out, and the request was refused.
//!
//! This test constructs the race deterministically over the
//! in-memory transport: the controller handshake's final
//! version-confirm frame is held at a gate while clipboard and
//! file-list requests are sent on the file channel. They must
//! neither be answered nor refused while held, and must succeed
//! in order once the gate opens. A second scenario fails the
//! handshake outright and asserts queued requests fail closed.

use std::sync::mpsc as std_mpsc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use qfcore_agent::{
    run_session, Agent, AgentConfig, AgentIdentity, AllowlistPathPolicy, DiffRleEncoder,
    FileService, MockCaptureBackend, MockClipboard, MockInputBackend, MockScreenPower, PrivacyLock,
};
use qfcore_protocol::credential::{IssuedAuthorization, TEST_ISSUER_SEED};
use qfcore_protocol::handshake::{
    now_unix_ms, run_controller_handshake, ControllerParams, HandshakeChannel, HandshakeConfig,
    HandshakeError,
};
use qfcore_protocol::signature::{
    device_kid_from_uncompressed_point, test_device_signing_key, AuthorizationPayloadV1,
};
use qfcore_protocol::Capability;
use qfcore_session::wire::{clipboard_format, msg, Reader, Writer, TAG_HANDSHAKE_FRAME};
use qfcore_session::{ChannelKind, ChannelReceiver, ChannelSender, Session, SessionConfig};

const CAPS: &[Capability] = &[
    Capability::ViewDesktop,
    Capability::ClipboardRead,
    Capability::FileRead,
];

/// Controller handshake channel whose third write (the version
/// confirm) is held until the test releases the gate.
struct GatedChannel {
    send: ChannelSender,
    inbox: std_mpsc::Receiver<Vec<u8>>,
    handle: tokio::runtime::Handle,
    writes: usize,
    held: Option<std_mpsc::Sender<()>>,
    release: Option<std_mpsc::Receiver<()>>,
}

impl std::fmt::Debug for GatedChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatedChannel").finish_non_exhaustive()
    }
}

impl HandshakeChannel for GatedChannel {
    fn write_wire_frame(&mut self, wire: &[u8]) -> Result<(), HandshakeError> {
        self.writes += 1;
        if self.writes == 3 {
            // Version confirm: announce and hold. The agent cannot
            // authorize until this frame is forwarded.
            if let Some(held) = self.held.take() {
                let _ = held.send(());
            }
            if let Some(release) = self.release.take() {
                let _ = release.recv();
            }
        }
        let payload = wire[4..].to_vec();
        self.handle
            .block_on(self.send.send(TAG_HANDSHAKE_FRAME, payload))
            .map(|_| ())
            .map_err(|e| HandshakeError::new("TRANSPORT_LOST", format!("{e}")))
    }

    fn read_wire_frame(&mut self, deadline: Instant) -> Result<Vec<u8>, HandshakeError> {
        let timeout = deadline.saturating_duration_since(Instant::now());
        match self.inbox.recv_timeout(timeout) {
            Ok(payload) => Ok(payload),
            Err(std_mpsc::RecvTimeoutError::Timeout) => Err(HandshakeError::new(
                "FRAME_TIMEOUT",
                "handshake frame timed out",
            )),
            Err(std_mpsc::RecvTimeoutError::Disconnected) => Err(HandshakeError::new(
                "TRANSPORT_LOST",
                "session ended during handshake",
            )),
        }
    }
}

struct Peer {
    control_send: ChannelSender,
    control_recv: ChannelReceiver,
    file_send: ChannelSender,
    file_recv: ChannelReceiver,
    desktop_recv: ChannelReceiver,
    capture: MockCaptureBackend,
    _session: Session,
    _agent_task: tokio::task::JoinHandle<()>,
    _root: std::path::PathBuf,
}

async fn start_agent(tag: &str) -> Peer {
    let root =
        std::env::temp_dir().join(format!("qfcore-pending-authz-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("temp root");
    std::fs::write(root.join("note.txt"), b"hello").expect("seed file");

    let (agent_side, peer_side) = Session::pair_memory(SessionConfig::default());
    let control_send = peer_side.sender(ChannelKind::Control);
    let control_recv = peer_side
        .take_receiver(ChannelKind::Control)
        .expect("control receiver");
    let file_send = peer_side.sender(ChannelKind::File);
    let file_recv = peer_side
        .take_receiver(ChannelKind::File)
        .expect("file receiver");
    let desktop_recv = peer_side
        .take_receiver(ChannelKind::Desktop)
        .expect("desktop receiver");
    let capture = MockCaptureBackend::new();
    let agent_capture = capture.clone();

    let agent_root = root.clone();
    let agent_task = tokio::spawn(async move {
        let mut config = AgentConfig::new("127.0.0.1:9".parse().unwrap(), "Desk PC");
        config.device_id = "dev-1".into();
        config.heartbeat_interval = Duration::from_millis(200);
        let policy = AllowlistPathPolicy::new(
            std::slice::from_ref(&agent_root),
            std::slice::from_ref(&agent_root),
        )
        .expect("allowlist policy");
        let mut agent = Agent::new(
            config,
            agent_capture,
            MockInputBackend::default(),
            DiffRleEncoder::new(),
            PrivacyLock::new(MockScreenPower::default()),
            FileService::new(policy),
            MockClipboard::with_text("seed-clipboard"),
        )
        .expect("agent");
        let identity = AgentIdentity {
            device_key: test_device_signing_key(),
            issuer_verifying_key: SigningKey::from_bytes(&TEST_ISSUER_SEED).verifying_key(),
        };
        let _ = run_session(&mut agent, identity, agent_side).await;
    });

    let mut peer = Peer {
        control_send,
        control_recv,
        file_send,
        file_recv,
        desktop_recv,
        capture,
        _session: peer_side,
        _agent_task: agent_task,
        _root: root,
    };
    // Registration: challenge/proof/ok.
    let kind = peer.recv_control_kind().await;
    assert_eq!(kind, msg::REGISTER_REQ);
    let mut w = Writer::new(msg::REGISTER_CHALLENGE);
    w.bytes(&[3u8; 16]);
    peer.control_send
        .send_qfct(w.finish())
        .await
        .expect("challenge");
    let kind = peer.recv_control_kind().await;
    assert_eq!(kind, msg::REGISTER_PROOF);
    peer.control_send
        .send_qfct(Writer::new(msg::REGISTER_OK).finish())
        .await
        .expect("register ok");
    peer
}

impl Peer {
    /// Next QFCT kind on the control channel, skipping heartbeats.
    async fn recv_control_kind(&mut self) -> u8 {
        loop {
            let message = tokio::time::timeout(Duration::from_secs(10), self.control_recv.recv())
                .await
                .expect("control recv timeout")
                .expect("control recv")
                .expect("control open");
            let (kind, _) = Reader::new(&message.payload).expect("qfct");
            if kind != msg::HEARTBEAT {
                return kind;
            }
        }
    }

    async fn offer(&mut self, session_id: [u8; 16]) {
        let mut w = Writer::new(msg::SESSION_OFFER);
        w.fixed(&session_id);
        w.str("alice");
        w.u64(1);
        w.capabilities(CAPS);
        w.bool(false);
        w.u64(30_000);
        self.control_send
            .send_qfct(w.finish())
            .await
            .expect("offer");
        let kind = self.recv_control_kind().await;
        assert_eq!(kind, msg::OFFER_RESPONSE);
    }

    async fn recv_file(&mut self) -> (u8, Vec<u8>) {
        let message = tokio::time::timeout(Duration::from_secs(10), self.file_recv.recv())
            .await
            .expect("file recv timeout")
            .expect("file recv")
            .expect("file open");
        let (kind, _) = Reader::new(&message.payload).expect("qfct");
        (kind, message.payload)
    }
}

#[tokio::test]
async fn file_requests_beating_authorization_queue_then_succeed() {
    let mut peer = start_agent("queue").await;
    let session_id = [42u8; 16];
    peer.offer(session_id).await;

    // Controller handshake with the version confirm held at a gate.
    let (held_tx, held_rx) = std_mpsc::channel::<()>();
    let (release_tx, release_rx) = std_mpsc::channel::<()>();
    let (inbox_tx, inbox_rx) = std_mpsc::channel::<Vec<u8>>();
    let channel = GatedChannel {
        send: peer.control_send.clone(),
        inbox: inbox_rx,
        handle: tokio::runtime::Handle::current(),
        writes: 0,
        held: Some(held_tx),
        release: Some(release_rx),
    };
    let now = now_unix_ms();
    let issued = IssuedAuthorization::issue(
        AuthorizationPayloadV1 {
            issuer: "qfcore-coordinator".into(),
            kid: "coordinator-key-1".into(),
            account_id: "alice".into(),
            device_id: "dev-1".into(),
            session_id,
            generation: 1,
            capabilities: CAPS.to_vec(),
            issued_at_ms: now,
            not_before_ms: now,
            expires_at_ms: now + 120_000,
            credential_id: [7u8; 16],
            has_unknown_security_field: false,
        },
        &SigningKey::from_bytes(&TEST_ISSUER_SEED),
    )
    .expect("issue credential");
    let device_key = test_device_signing_key();
    let params = ControllerParams {
        account_id: "alice".into(),
        device_id: "dev-1".into(),
        session_id,
        generation: 1,
        requested_capabilities: CAPS.to_vec(),
        challenge: [9u8; 16],
        device_verifying_key: *device_key.verifying_key(),
        device_kid: device_kid_from_uncompressed_point(
            device_key.verifying_key().to_sec1_point(false).as_bytes(),
        )
        .expect("kid"),
        issued,
        attempt_zero_rtt: false,
        early_data: Vec::new(),
        tls_cert_kid: None,
    };
    let handshake = tokio::task::spawn_blocking(move || {
        run_controller_handshake(channel, &params, HandshakeConfig::default())
    });

    // Pump agent->controller handshake frames until the gate holds.
    let held = tokio::task::spawn_blocking(move || {
        held_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("version confirm held")
    });
    tokio::pin!(held);
    loop {
        tokio::select! {
            _ = &mut held => break,
            message = peer.control_recv.recv() => {
                let message = message.expect("control recv").expect("control open");
                if message.tag == TAG_HANDSHAKE_FRAME {
                    let _ = inbox_tx.send(message.payload);
                }
            }
        }
    }

    // Requests beat authorization: they must queue silently —
    // no answer and, critically, no UNAUTHORIZED refusal.
    let mut w = Writer::new(msg::CLIPBOARD_GET_REQ);
    w.u8(clipboard_format::TEXT);
    peer.file_send
        .send_qfct(w.finish())
        .await
        .expect("clip get");
    let mut w = Writer::new(msg::FILE_LIST_REQ);
    w.str(".");
    peer.file_send
        .send_qfct(w.finish())
        .await
        .expect("file list");
    let early = tokio::time::timeout(Duration::from_millis(500), peer.file_recv.recv()).await;
    assert!(
        early.is_err(),
        "queued requests must not be answered or refused before authorization"
    );

    // Open the gate: authorization lands, queued requests drain
    // in order and succeed.
    release_tx.send(()).expect("release gate");
    // Keep pumping handshake frames (post-handshake replies etc.).
    let pump_inbox = inbox_tx.clone();
    let mut control_recv = std::mem::replace(
        &mut peer.control_recv,
        Session::pair_memory(SessionConfig::default())
            .1
            .take_receiver(ChannelKind::Control)
            .expect("dummy receiver"),
    );
    let pump = tokio::spawn(async move {
        while let Ok(Some(message)) = control_recv.recv().await {
            if message.tag == TAG_HANDSHAKE_FRAME {
                let _ = pump_inbox.send(message.payload);
            }
        }
    });

    let (kind, payload) = peer.recv_file().await;
    assert_eq!(kind, msg::CLIPBOARD_DATA, "clipboard get must succeed");
    let (_, mut reader) = Reader::new(&payload).expect("qfct");
    assert_eq!(reader.u8().expect("format"), clipboard_format::TEXT);
    assert_eq!(reader.bytes().expect("data"), b"seed-clipboard");

    let (kind, _) = peer.recv_file().await;
    assert_eq!(kind, msg::FILE_LIST_RESP, "file list must succeed");

    handshake
        .await
        .expect("handshake task")
        .expect("handshake completes");
    pump.abort();
}

#[tokio::test]
async fn queued_requests_fail_closed_when_handshake_fails() {
    let mut peer = start_agent("fail").await;
    let session_id = [43u8; 16];
    peer.offer(session_id).await;

    let mut w = Writer::new(msg::CLIPBOARD_GET_REQ);
    w.u8(clipboard_format::TEXT);
    peer.file_send
        .send_qfct(w.finish())
        .await
        .expect("clip get");

    // Garbage handshake frame: the handshake task fails and ends
    // without authorizing; the queued request must fail closed
    // with AUTH_REQUIRED, not hang and not execute.
    peer.control_send
        .send(TAG_HANDSHAKE_FRAME, vec![0xde, 0xad, 0xbe, 0xef])
        .await
        .expect("garbage handshake frame");

    let (kind, payload) = peer.recv_file().await;
    assert_eq!(kind, msg::ERROR);
    let (_, mut reader) = Reader::new(&payload).expect("qfct");
    let (code, _, _) = qfcore_session::wire::read_error(&mut reader).expect("error body");
    assert_eq!(code, "AUTH_REQUIRED"); // B-14
}

#[tokio::test]
async fn unknown_control_frame_is_terminal_protocol_violation() {
    // B-04: a QFCT type with no business on the agent control
    // channel (LIST_REQ is controller->server) must not be
    // silently ignored while the agent runs on: explicit
    // MALFORMED_FRAME error, then the connection ends.
    let mut peer = start_agent("violation").await;
    peer.control_send
        .send_qfct(Writer::new(msg::LIST_REQ).finish())
        .await
        .expect("unknown control frame");

    // Skip heartbeats until the terminal ERROR arrives.
    let payload = loop {
        let message = tokio::time::timeout(Duration::from_secs(10), peer.control_recv.recv())
            .await
            .expect("control recv timeout")
            .expect("control recv")
            .expect("control open until violation error");
        let (kind, _) = Reader::new(&message.payload).expect("qfct");
        if kind == msg::ERROR {
            break message.payload;
        }
        assert_eq!(kind, msg::HEARTBEAT, "only heartbeats may precede");
    };
    let (_, mut reader) = Reader::new(&payload).expect("qfct");
    let (code, _, retryable) = qfcore_session::wire::read_error(&mut reader).expect("error body");
    assert_eq!(code, "MALFORMED_FRAME");
    assert!(!retryable);

    // The agent connection is terminated: no further heartbeats,
    // the control channel closes.
    let after = tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(Some(message)) = peer.control_recv.recv().await {
            let (kind, _) = Reader::new(&message.payload).expect("qfct");
            assert_ne!(
                kind,
                msg::HEARTBEAT,
                "agent must not keep running after a protocol violation"
            );
        }
    })
    .await;
    assert!(after.is_ok(), "control channel must close after violation");
}

#[tokio::test]
async fn displays_changed_not_leaked_before_authorization() {
    // Spider audit A-20: a hotplug during the pending-handshake
    // window must not send DISPLAYS_CHANGED to the not-yet
    // authorized controller; after authorization the change is
    // announced (refresh was skipped, not consumed).
    let mut peer = start_agent("displays-leak").await;
    let session_id = [44u8; 16];
    peer.offer(session_id).await;

    // Hotplug: primary display changes geometry.
    peer.capture.set_displays(vec![qfcore_agent::DisplayInfo {
        id: qfcore_agent::DisplayId(0),
        origin_x: 0,
        origin_y: 0,
        width_px: 640,
        height_px: 400,
        scale: qfcore_agent::Scale::unity(),
    }]);
    let early = tokio::time::timeout(Duration::from_millis(600), peer.desktop_recv.recv()).await;
    assert!(
        early.is_err(),
        "DISPLAYS_CHANGED must not leak before handshake authorization"
    );

    // Complete the handshake (gated channel, released at once
    // once the version confirm is held).
    let (held_tx, held_rx) = std_mpsc::channel::<()>();
    let (release_tx, release_rx) = std_mpsc::channel::<()>();
    let (inbox_tx, inbox_rx) = std_mpsc::channel::<Vec<u8>>();
    let channel = GatedChannel {
        send: peer.control_send.clone(),
        inbox: inbox_rx,
        handle: tokio::runtime::Handle::current(),
        writes: 0,
        held: Some(held_tx),
        release: Some(release_rx),
    };
    let now = now_unix_ms();
    let issued = IssuedAuthorization::issue(
        AuthorizationPayloadV1 {
            issuer: "qfcore-coordinator".into(),
            kid: "coordinator-key-1".into(),
            account_id: "alice".into(),
            device_id: "dev-1".into(),
            session_id,
            generation: 1,
            capabilities: CAPS.to_vec(),
            issued_at_ms: now,
            not_before_ms: now,
            expires_at_ms: now + 120_000,
            credential_id: [8u8; 16],
            has_unknown_security_field: false,
        },
        &SigningKey::from_bytes(&TEST_ISSUER_SEED),
    )
    .expect("issue credential");
    let device_key = test_device_signing_key();
    let params = ControllerParams {
        account_id: "alice".into(),
        device_id: "dev-1".into(),
        session_id,
        generation: 1,
        requested_capabilities: CAPS.to_vec(),
        challenge: [9u8; 16],
        device_verifying_key: *device_key.verifying_key(),
        device_kid: device_kid_from_uncompressed_point(
            device_key.verifying_key().to_sec1_point(false).as_bytes(),
        )
        .expect("kid"),
        issued,
        attempt_zero_rtt: false,
        early_data: Vec::new(),
        tls_cert_kid: None,
    };
    let handshake = tokio::task::spawn_blocking(move || {
        run_controller_handshake(channel, &params, HandshakeConfig::default())
    });
    let held = tokio::task::spawn_blocking(move || {
        held_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("version confirm held")
    });
    tokio::pin!(held);
    loop {
        tokio::select! {
            _ = &mut held => break,
            message = peer.control_recv.recv() => {
                let message = message.expect("control recv").expect("control open");
                if message.tag == TAG_HANDSHAKE_FRAME {
                    let _ = inbox_tx.send(message.payload);
                }
            }
        }
    }
    release_tx.send(()).expect("release gate");
    let pump_inbox = inbox_tx.clone();
    let mut control_recv = std::mem::replace(
        &mut peer.control_recv,
        Session::pair_memory(SessionConfig::default())
            .1
            .take_receiver(ChannelKind::Control)
            .expect("dummy receiver"),
    );
    let pump = tokio::spawn(async move {
        while let Ok(Some(message)) = control_recv.recv().await {
            if message.tag == TAG_HANDSHAKE_FRAME {
                let _ = pump_inbox.send(message.payload);
            }
        }
    });

    // First desktop message after authorization is the change
    // notice, ahead of frames from the new set.
    let message = tokio::time::timeout(Duration::from_secs(10), peer.desktop_recv.recv())
        .await
        .expect("desktop recv timeout")
        .expect("desktop recv")
        .expect("desktop open");
    let (kind, _) = Reader::new(&message.payload).expect("qfct");
    assert_eq!(kind, msg::DISPLAYS_CHANGED);
    handshake
        .await
        .expect("handshake task")
        .expect("handshake completes");
    pump.abort();
}

impl Peer {
    /// Offer with an explicit granted set; returns the
    /// OFFER_RESPONSE (accepted, detail), skipping heartbeats.
    async fn offer_caps(&mut self, session_id: [u8; 16], caps: &[Capability]) -> (bool, String) {
        let mut w = Writer::new(msg::SESSION_OFFER);
        w.fixed(&session_id);
        w.str("alice");
        w.u64(1);
        w.capabilities(caps);
        w.bool(false);
        w.u64(30_000);
        self.control_send
            .send_qfct(w.finish())
            .await
            .expect("offer");
        loop {
            let message = tokio::time::timeout(Duration::from_secs(10), self.control_recv.recv())
                .await
                .expect("control recv timeout")
                .expect("control recv")
                .expect("control open");
            let (kind, mut reader) = Reader::new(&message.payload).expect("qfct");
            if kind == msg::HEARTBEAT {
                continue;
            }
            assert_eq!(kind, msg::OFFER_RESPONSE);
            let _ = reader.fixed::<16>().expect("session id");
            let accepted = reader.bool().expect("accepted");
            let _ = reader.displays().expect("displays");
            let detail = reader.str().expect("detail");
            return (accepted, detail);
        }
    }
}

#[tokio::test]
async fn offer_with_empty_or_duplicate_granted_is_refused() {
    // B3-05: empty granted set and duplicate capabilities are
    // refused; the agent stays available for a well-formed offer.
    let mut peer = start_agent("offer-caps").await;
    let (accepted, detail) = peer.offer_caps([51u8; 16], &[]).await;
    assert!(!accepted, "empty granted must be refused");
    assert!(detail.contains("empty"), "{detail}");
    let (accepted, detail) = peer
        .offer_caps(
            [52u8; 16],
            &[Capability::ViewDesktop, Capability::ViewDesktop],
        )
        .await;
    assert!(!accepted, "duplicate granted must be refused");
    assert!(detail.contains("duplicate"), "{detail}");
    // A well-formed offer afterwards is still accepted.
    peer.offer([53u8; 16]).await;
}

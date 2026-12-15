//! Fault injection (re-review P0-09/10/11/12/17): lease renewal
//! never arriving, revocation with lost notification + restart,
//! real QUIC transport-loss recovery, concurrent abnormal close
//! draining, and file-transfer interruption cleanup. In-memory
//! tests run everywhere; the QUIC test is #[ignore]d by default
//! and really runs in CI (QFCORE_REQUIRE_UDP=1 --include-ignored).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use qfcore_agent::capture::MockCaptureBackend;
use qfcore_agent::codec::DiffRleEncoder;
use qfcore_agent::files::{AllowlistPathPolicy, FileService};
use qfcore_agent::input::{InputBackend, InputEvent as AgentInputEvent, MockInputBackend};
use qfcore_agent::privacy::{MockScreenPower, PrivacyLock};
use qfcore_agent::{run_session, Agent, AgentConfig, AgentIdentity};
use qfcore_controller::frame_codec::DecodedFrame;
use qfcore_controller::{Controller, InputEvent, ServerAuth};
use qfcore_protocol::contract::{lease_expired, lease_renewal_due};
use qfcore_protocol::credential::TEST_ISSUER_SEED;
use qfcore_protocol::Capability;
use qfcore_server::{AllowlistAuthorizer, Server, ServerConfig, ServerHandle};
use qfcore_session::{Session, SessionConfig};
use qfcore_transport::TestTls;

const ALL_CAPS: &[Capability] = &[
    Capability::ViewDesktop,
    Capability::InputKeyboard,
    Capability::InputPointer,
    Capability::FileRead,
    Capability::FileWrite,
];

#[derive(Clone, Default)]
struct SharedInput(Arc<Mutex<MockInputBackend>>);

impl InputBackend for SharedInput {
    fn inject(&mut self, event: &AgentInputEvent) -> qfcore_agent::AgentResult<()> {
        self.0.lock().expect("input lock").inject(event)
    }
    fn release_all(&mut self) -> qfcore_agent::AgentResult<()> {
        self.0.lock().expect("input lock").release_all()
    }
}

impl SharedInput {
    fn key_downs(&self) -> usize {
        self.0
            .lock()
            .expect("input lock")
            .events
            .iter()
            .filter(|e| matches!(e, AgentInputEvent::Key { down: true, .. }))
            .count()
    }
    fn pressed_empty(&self) -> bool {
        self.0.lock().expect("input lock").pressed_keys.is_empty()
    }
}

struct Env {
    handle: ServerHandle,
    inputs: Vec<SharedInput>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    root: PathBuf,
}

fn temp_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("qfcore-fault-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("temp root");
    std::fs::write(root.join("note.txt"), b"hello").unwrap();
    root
}

async fn start_env(
    tag: &str,
    devices: &[&str],
    lease: Duration,
    renew: Duration,
    state_path: Option<PathBuf>,
) -> Env {
    let root = temp_root(tag);
    let mut authorizer = AllowlistAuthorizer::new();
    for d in devices {
        authorizer.allow("alice", *d, ALL_CAPS);
    }
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        TestTls::generate().expect("test tls"),
        SigningKey::from_bytes(&TEST_ISSUER_SEED),
        Arc::new(authorizer),
    );
    config.allow_dev_self_assert = true; // A1-1 dev self-assert opt-in (debug, unpinned)
    config.heartbeat_timeout = Duration::from_millis(900);
    config.state_path = state_path;
    let handle = Server::start_detached(config).expect("detached server");

    let mut inputs = Vec::new();
    let mut tasks = Vec::new();
    for device in devices {
        let input = SharedInput::default();
        inputs.push(input.clone());
        let agent_root = root.clone();
        let device = (*device).to_string();
        let (agent_side, server_side) = Session::pair_memory(SessionConfig::default());
        handle.serve_session(server_side);
        tasks.push(tokio::spawn(async move {
            let mut config = AgentConfig::new("127.0.0.1:9".parse().unwrap(), "Desk PC");
            config.device_id = device;
            config.heartbeat_interval = Duration::from_millis(200);
            config.lease_duration = lease;
            config.lease_renew_interval = renew;
            let policy = AllowlistPathPolicy::new(
                std::slice::from_ref(&agent_root),
                std::slice::from_ref(&agent_root),
            )
            .expect("policy");
            let mut agent = Agent::new(
                config,
                MockCaptureBackend::new(),
                input,
                DiffRleEncoder::new(),
                PrivacyLock::new(MockScreenPower::default()),
                FileService::new(policy),
                qfcore_agent::MockClipboard::new(),
            )
            .expect("agent");
            let identity = AgentIdentity {
                device_key: qfcore_protocol::signature::test_device_signing_key(),
                issuer_verifying_key: SigningKey::from_bytes(&TEST_ISSUER_SEED).verifying_key(),
            };
            let _ = run_session(&mut agent, identity, agent_side).await;
        }));
    }
    for device in devices {
        wait_until("agent online", || {
            handle
                .list_devices()
                .iter()
                .any(|d| &d.device_id == device && d.online)
        })
        .await;
    }
    Env {
        handle,
        inputs,
        tasks,
        root,
    }
}

async fn connect(handle: &ServerHandle) -> Controller {
    let (controller_side, server_side) = Session::pair_memory(SessionConfig::default());
    handle.serve_session(server_side);
    Controller::from_session(
        controller_side,
        ServerAuth {
            account_id: "alice".into(),
            credential: None,
            account_token: None,
        },
    )
    .await
    .expect("controller auth")
}

async fn wait_until<F: Fn() -> bool>(what: &str, f: F) {
    for _ in 0..400 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn open(controller: &mut Controller, device: &str) -> qfcore_controller::Session {
    let mut session = tokio::time::timeout(
        Duration::from_secs(10),
        controller.open_session(device, ALL_CAPS),
    )
    .await
    .expect("open within timeout")
    .expect("open session");
    let frame = tokio::time::timeout(
        Duration::from_secs(10),
        session.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("frame within timeout")
    .expect("first frame");
    assert!(frame.keyframe);
    session.send_first_frame_marker().await.expect("marker");
    session
}

/// P0-09: renewals never arrive (renew interval far beyond the
/// lease): at the local deadline the agent stops the session by
/// itself — held keys released, input/file no longer execute,
/// server session drained. Clock anomaly: monotonic readings
/// behind issuance never expire early nor extend past the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lease_renewal_never_arrives_expiry_stops_everything() {
    assert!(!lease_expired(1_000, 500), "clock behind issuance");
    assert!(!lease_renewal_due(1_000, 500));
    assert!(lease_expired(1_000, 1_030));
    assert!(!lease_expired(1_000, 1_029));

    let env = start_env(
        "lease",
        &["dev-1"],
        Duration::from_millis(1500),
        Duration::from_secs(60),
        None,
    )
    .await;
    let mut controller = connect(&env.handle).await;
    let mut session = open(&mut controller, "dev-1").await;
    session
        .input
        .send_event(&InputEvent::Key {
            code: 0x41,
            down: true,
        })
        .await
        .expect("key down");
    wait_until("key landed", || env.inputs[0].key_downs() == 1).await;
    assert!(!env.inputs[0].pressed_empty());
    assert!(session.file.list(".").await.is_ok());

    // No renewal is ever sent; the agent-side deadline fires.
    wait_until("keys released at lease expiry", || {
        env.inputs[0].pressed_empty()
    })
    .await;
    wait_until("server session drained", || {
        env.handle.active_sessions() == 0
    })
    .await;

    // Input after expiry must not execute; file ops must fail.
    let _ = session
        .input
        .send_event(&InputEvent::Key {
            code: 0x42,
            down: true,
        })
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(env.inputs[0].key_downs(), 1, "no input after lease expiry");
    let listed = tokio::time::timeout(Duration::from_secs(3), session.file.list(".")).await;
    assert!(
        matches!(listed, Ok(Err(_)) | Err(_)),
        "file list must fail after lease expiry"
    );
    for t in env.tasks {
        t.abort();
    }
    env.handle.shutdown();
}

/// P0-10: revocation tears the live session down even though the
/// agent may never process a notice (relay close is the stop),
/// and after a server restart with the persisted state the
/// revoked device cannot register or be opened again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_tears_down_and_survives_restart() {
    let state = temp_root("revoke-state").join("state.json");
    let env = start_env(
        "revoke",
        &["dev-1"],
        Duration::from_secs(30),
        Duration::from_secs(10),
        Some(state.clone()),
    )
    .await;
    let mut controller = connect(&env.handle).await;
    let mut session = open(&mut controller, "dev-1").await;
    session
        .input
        .send_event(&InputEvent::Key {
            code: 0x41,
            down: true,
        })
        .await
        .expect("key down");
    wait_until("key landed", || env.inputs[0].key_downs() == 1).await;

    env.handle.revoke_device("dev-1");
    wait_until("session torn down", || env.handle.active_sessions() == 0).await;
    wait_until("keys released", || env.inputs[0].pressed_empty()).await;
    let _ = session
        .input
        .send_event(&InputEvent::Key {
            code: 0x42,
            down: true,
        })
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(env.inputs[0].key_downs(), 1, "no input after revocation");
    controller.close();
    for t in env.tasks {
        t.abort();
    }
    env.handle.shutdown();
    assert!(state.exists(), "revocation persisted");

    // Restart: same state file, fresh agent with the same device
    // id must not come online (registration refused REVOKED).
    let root = temp_root("revoke2");
    let mut authorizer = AllowlistAuthorizer::new();
    authorizer.allow("alice", "dev-1", ALL_CAPS);
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        TestTls::generate().expect("test tls"),
        SigningKey::from_bytes(&TEST_ISSUER_SEED),
        Arc::new(authorizer),
    );
    config.allow_dev_self_assert = true; // A1-1 dev self-assert opt-in (debug, unpinned)
    config.state_path = Some(state);
    let handle = Server::start_detached(config).expect("restarted server");
    let (agent_side, server_side) = Session::pair_memory(SessionConfig::default());
    handle.serve_session(server_side);
    let task = tokio::spawn(async move {
        let mut config = AgentConfig::new("127.0.0.1:9".parse().unwrap(), "Desk PC");
        config.device_id = "dev-1".into();
        config.heartbeat_interval = Duration::from_millis(200);
        let policy =
            AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root))
                .expect("policy");
        let mut agent = Agent::new(
            config,
            MockCaptureBackend::new(),
            SharedInput::default(),
            DiffRleEncoder::new(),
            PrivacyLock::new(MockScreenPower::default()),
            FileService::new(policy),
            qfcore_agent::MockClipboard::new(),
        )
        .expect("agent");
        let identity = AgentIdentity {
            device_key: qfcore_protocol::signature::test_device_signing_key(),
            issuer_verifying_key: SigningKey::from_bytes(&TEST_ISSUER_SEED).verifying_key(),
        };
        let _ = run_session(&mut agent, identity, agent_side).await;
    });
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        !handle
            .list_devices()
            .iter()
            .any(|d| d.device_id == "dev-1" && d.online),
        "revoked device must not resurrect after restart"
    );
    let mut controller = connect(&handle).await;
    let err = tokio::time::timeout(
        Duration::from_secs(5),
        controller.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("open within timeout")
    .err()
    .expect("revoked device must not open");
    assert!(
        ["REVOKED", "DEVICE_OFFLINE", "DEVICE_NOT_FOUND"].contains(&err.code()),
        "got {err}"
    );
    task.abort();
    handle.shutdown();
}

/// P0-12: two concurrent sessions die abnormally at once
/// (controllers vanish, then one agent dies): keys released on
/// both, retained sessions drain on recovery+close, the dead
/// agent's session is reaped, devices become reusable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_abnormal_close_drains() {
    let env = start_env(
        "concurrent",
        &["dev-1", "dev-2"],
        Duration::from_secs(30),
        Duration::from_secs(10),
        None,
    )
    .await;
    let mut c1 = connect(&env.handle).await;
    let mut c2 = connect(&env.handle).await;
    let mut s1 = open(&mut c1, "dev-1").await;
    let mut s2 = open(&mut c2, "dev-2").await;
    for s in [&mut s1, &mut s2] {
        s.input
            .send_event(&InputEvent::Key {
                code: 0x41,
                down: true,
            })
            .await
            .expect("key down");
    }
    wait_until("both keys landed", || {
        env.inputs[0].key_downs() == 1 && env.inputs[1].key_downs() == 1
    })
    .await;

    // Both controllers vanish without SESSION_CLOSE.
    let (id1, tok1) = s1.into_recovery();
    let (_id2, _tok2) = s2.into_recovery();
    c1.close();
    c2.close();
    wait_until("both keys released", || {
        env.inputs[0].pressed_empty() && env.inputs[1].pressed_empty()
    })
    .await;
    wait_until("both sessions retained", || {
        env.handle.active_sessions() == 2
    })
    .await;

    // Agent 2 dies outright: its retained session must be reaped.
    env.tasks[1].abort();
    wait_until("dead agent session reaped", || {
        env.handle.active_sessions() == 1
    })
    .await;

    // Session 1 recovers (generation+1) and closes cleanly.
    let mut c3 = connect(&env.handle).await;
    let recovered = tokio::time::timeout(Duration::from_secs(10), c3.recover_session(id1, tok1))
        .await
        .expect("recover within timeout")
        .expect("recover");
    assert_eq!(recovered.generation, 2);
    recovered.close().await.expect("close recovered");
    wait_until("all drained", || env.handle.active_sessions() == 0).await;
    wait_until("dev-1 reusable", || {
        env.handle
            .list_devices()
            .iter()
            .any(|d| d.device_id == "dev-1" && d.online && !d.busy)
    })
    .await;
    env.tasks[0].abort();
    env.handle.shutdown();
}

/// P0-17: upload interrupted by transport loss leaves no partial
/// final file; after recovery the terminated transfer id is
/// refused (tombstone) and a new id lands byte-exact, with no
/// temp residue in the target dir.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_upload_interrupted_then_resumed_clean() {
    let env = start_env(
        "filefault",
        &["dev-1"],
        Duration::from_secs(30),
        Duration::from_secs(10),
        None,
    )
    .await;
    let mut controller = connect(&env.handle).await;
    let session = open(&mut controller, "dev-1").await;
    let (session_id, token) = (session.session_id, session.recovery_token);
    let data: Vec<u8> = (0..4 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let mut session = session;
    // Cancel mid-upload deterministically: the progress callback
    // fires on the agent's first ACK bitmap, so the transfer is
    // provably started (manifest accepted, chunks confirmed) and
    // provably unfinished (128 chunks, 32-chunk window: at most
    // one window plus one ACK batch can have been sent). The old
    // 30 ms timer raced both ends -- firing before the manifest
    // landed (no tombstone to refuse later) or after a fast
    // loopback upload had already completed.
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let mut started_tx = Some(started_tx);
    let mut on_progress = |progress: qfcore_controller::TransferProgress| {
        if progress.confirmed_chunks > 0 && progress.confirmed_chunks < progress.total_chunks {
            if let Some(tx) = started_tx.take() {
                let _ = tx.send(());
            }
        }
    };
    tokio::select! {
        result = session.file.upload_with_id(".", "big.bin", data.clone(), [7u8; 16], &mut on_progress) => {
            panic!("upload finished before interruption: {result:?}");
        }
        signal = started_rx => {
            signal.expect("first ACK progress signal");
        }
    }
    let _ = session.into_recovery();
    controller.close();
    wait_until("session retained", || env.handle.active_sessions() == 1).await;
    assert!(
        !env.root.join("big.bin").exists()
            || std::fs::read(env.root.join("big.bin")).unwrap() == data,
        "no partial final file"
    );

    let mut c2 = connect(&env.handle).await;
    // Parking is async: poll until the relay has drained.
    let mut recovered = None;
    for _ in 0..250 {
        match c2.recover_session(session_id, token).await {
            Ok(s) => {
                recovered = Some(s);
                break;
            }
            Err(e) if e.code() == "DEVICE_BUSY" => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("recover: {e}"),
        }
    }
    let mut recovered = recovered.expect("recover after parking");
    // Cross-session resume of the terminated transfer is refused
    // by design (P0-17 tombstone): a new transfer id is required.
    let refused = recovered
        .file
        .upload_with_id(".", "big.bin", data.clone(), [7u8; 16], &mut |_| {})
        .await
        .expect_err("terminated transfer resume must be refused");
    // B-01: the agent sends the §8 protocol code, not its
    // internal FILE_RESOURCE reason (previously collapsed by the
    // controller into POLICY_DENIED).
    assert_eq!(refused.code(), "FILE_TRANSFER_STATE", "got {refused}"); // B-12
    assert!(refused.to_string().contains("terminated"), "got {refused}");
    tokio::time::timeout(
        Duration::from_secs(30),
        recovered
            .file
            .upload_with_id(".", "big.bin", data.clone(), [8u8; 16], &mut |_| {}),
    )
    .await
    .expect("re-upload within timeout")
    .expect("re-upload with new id");
    assert_eq!(std::fs::read(env.root.join("big.bin")).unwrap(), data);
    let names: Vec<String> = std::fs::read_dir(&env.root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().all(|n| n == "note.txt" || n == "big.bin"),
        "temp residue: {names:?}"
    );
    recovered.close().await.expect("close");
    for t in env.tasks {
        t.abort();
    }
    env.handle.shutdown();
}

/// P0-11 over real QUIC: controller connection drops, recovery
/// on a fresh QUIC connection advances generation exactly once,
/// unconfirmed input is not replayed. #[ignore]d by default;
/// CI runs it with QFCORE_REQUIRE_UDP=1 --include-ignored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn quic_transport_loss_recovery() {
    // Same NOT_RUN discipline as end_to_end_quic_loopback: where
    // UDP is blocked this panics only when explicitly included;
    // CI (QFCORE_REQUIRE_UDP=1) must really run it.
    let udp_ok = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
        Ok(sock) => sock
            .send_to(b"qfcore-udp-probe", "127.0.0.1:9")
            .await
            .is_ok(),
        Err(_) => false,
    };
    if !udp_ok {
        panic!(
            "NOT_RUN: UDP send blocked in this environment; \
             QFCORE_REQUIRE_UDP={:?}",
            std::env::var("QFCORE_REQUIRE_UDP").ok()
        );
    }
    let root = temp_root("quic-recover");
    let tls = TestTls::generate().expect("test tls");
    let (cert, key) = tls.to_parts();
    let server_tls = TestTls::from_parts(cert.clone(), key.clone()).expect("server tls");
    let agent_tls = TestTls::from_parts(cert.clone(), key.clone()).expect("agent tls");
    let tls = TestTls::from_parts(cert, key).expect("controller tls");
    let mut authorizer = AllowlistAuthorizer::new();
    authorizer.allow("alice", "dev-1", ALL_CAPS);
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        server_tls,
        SigningKey::from_bytes(&TEST_ISSUER_SEED),
        Arc::new(authorizer),
    );
    config.allow_dev_self_assert = true; // A1-1 dev self-assert opt-in (debug, unpinned)
    config.heartbeat_timeout = Duration::from_secs(10);
    let handle = Server::start(config).expect("server start");
    let addr = handle.local_addr();
    let input = SharedInput::default();
    let input_clone = input.clone();
    let agent_task = tokio::spawn(async move {
        let mut config = AgentConfig::new(addr, "Desk PC");
        config.device_id = "dev-1".into();
        config.heartbeat_interval = Duration::from_millis(200);
        let policy =
            AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root))
                .expect("policy");
        let mut agent = Agent::new(
            config,
            MockCaptureBackend::new(),
            input_clone,
            DiffRleEncoder::new(),
            PrivacyLock::new(MockScreenPower::default()),
            FileService::new(policy),
            qfcore_agent::MockClipboard::new(),
        )
        .expect("agent");
        let identity = AgentIdentity {
            device_key: qfcore_protocol::signature::test_device_signing_key(),
            issuer_verifying_key: SigningKey::from_bytes(&TEST_ISSUER_SEED).verifying_key(),
        };
        let _ = qfcore_agent::run_client(&mut agent, identity, &agent_tls).await;
    });
    wait_until("agent online", || {
        handle
            .list_devices()
            .iter()
            .any(|d| d.device_id == "dev-1" && d.online)
    })
    .await;
    let auth = || ServerAuth {
        account_id: "alice".into(),
        credential: None,
        account_token: None,
    };
    let mut controller = Controller::connect(addr, &tls, auth())
        .await
        .expect("connect");
    let mut session = open(&mut controller, "dev-1").await;
    session
        .input
        .send_event(&InputEvent::Key {
            code: 0x41,
            down: true,
        })
        .await
        .expect("key down");
    wait_until("key landed", || input.key_downs() == 1).await;
    let (session_id, token) = session.into_recovery();
    controller.close();
    wait_until("keys released", || input.pressed_empty()).await;

    let mut c2 = Controller::connect(addr, &tls, auth())
        .await
        .expect("reconnect");
    let mut recovered = None;
    for _ in 0..250 {
        match c2.recover_session(session_id, token).await {
            Ok(s) => {
                recovered = Some(s);
                break;
            }
            Err(e) if e.code() == "DEVICE_BUSY" => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("recover over QUIC: {e}"),
        }
    }
    let recovered = recovered.expect("recover over QUIC after parking");
    assert_eq!(recovered.session_id, session_id);
    assert_eq!(recovered.generation, 2);
    assert_eq!(input.key_downs(), 1, "unconfirmed input not replayed");
    recovered.close().await.expect("close");
    agent_task.abort();
    handle.shutdown();
}

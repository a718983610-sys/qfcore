//! P0-11 recovery end-to-end (in-memory transport): controller
//! transport loss retains the session; re-authenticated recovery
//! on a fresh connection continues the SAME session_id at
//! generation+1 exactly once; duplicate/wrong tokens never
//! advance it again; unconfirmed input is dropped, never
//! replayed; after a clean close the id is tombstoned and
//! recovery is refused SESSION_EXPIRED.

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
use qfcore_protocol::credential::TEST_ISSUER_SEED;
use qfcore_protocol::Capability;
use qfcore_server::{AllowlistAuthorizer, LabAccountAuthority, Server, ServerConfig, ServerHandle};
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

async fn start() -> (
    ServerHandle,
    SharedInput,
    tokio::task::JoinHandle<()>,
    PathBuf,
) {
    let root = std::env::temp_dir().join(format!("qfcore-recover-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("temp root");
    std::fs::write(root.join("note.txt"), b"hello").unwrap();

    let mut authorizer = AllowlistAuthorizer::new();
    authorizer.allow("alice", "dev-1", ALL_CAPS);
    let mut account_authority = LabAccountAuthority::new();
    account_authority.seed("alice");
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        TestTls::generate().expect("test tls"),
        SigningKey::from_bytes(&TEST_ISSUER_SEED),
        Arc::new(authorizer),
    );
    config.account_authority = Arc::new(account_authority);
    config.heartbeat_timeout = Duration::from_secs(10);
    let handle = Server::start_detached(config).expect("detached server");

    let input = SharedInput::default();
    let input_clone = input.clone();
    let agent_root = root.clone();
    let (agent_side, server_side) = Session::pair_memory(SessionConfig::default());
    handle.serve_session(server_side);
    let task = tokio::spawn(async move {
        let mut config = AgentConfig::new("127.0.0.1:9".parse().unwrap(), "Desk PC");
        config.device_id = "dev-1".into();
        config.heartbeat_interval = Duration::from_millis(200);
        let policy = AllowlistPathPolicy::new(
            std::slice::from_ref(&agent_root),
            std::slice::from_ref(&agent_root),
        )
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
        let _ = run_session(&mut agent, identity, agent_side).await;
    });
    for _ in 0..100 {
        if handle
            .list_devices()
            .iter()
            .any(|d| d.device_id == "dev-1" && d.online)
        {
            return (handle, input, task, root);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("agent did not come online");
}

async fn connect(handle: &ServerHandle) -> Controller {
    let (controller_side, server_side) = Session::pair_memory(SessionConfig::default());
    handle.serve_session(server_side);
    Controller::from_session(
        controller_side,
        ServerAuth {
            account_id: "alice".into(),
            credential: None,
        },
    )
    .await
    .expect("controller auth")
}

async fn wait_until<F: Fn() -> bool>(what: &str, f: F) {
    for _ in 0..250 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_loss_recovery_generation_exactly_one() {
    let (handle, input, agent_task, _root) = start().await;
    let mut controller = connect(&handle).await;
    let mut session = tokio::time::timeout(
        Duration::from_secs(10),
        controller.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("open within timeout")
    .expect("open session");
    assert_eq!(session.generation, 1);
    let session_id = session.session_id;

    // Frame + a held key (unconfirmed state at transport loss).
    let first = tokio::time::timeout(
        Duration::from_secs(10),
        session.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("frame within timeout")
    .expect("first frame");
    assert!(first.keyframe);
    session.send_first_frame_marker().await.expect("marker");
    session
        .input
        .send_event(&InputEvent::Key {
            code: 0x41,
            down: true,
        })
        .await
        .expect("key down");
    wait_until("key landed", || input.key_downs() == 1).await;
    assert!(!input.pressed_empty());

    // Abrupt transport loss: no SESSION_CLOSE, connection dropped.
    let (lost_id, token) = session.into_recovery();
    assert_eq!(lost_id, session_id);
    controller.close();

    // Agent releases the held key; session retained (busy), not closed.
    wait_until("keys released at transport loss", || input.pressed_empty()).await;
    wait_until("session retained busy", || {
        handle.active_sessions() == 1 && handle.list_devices()[0].busy
    })
    .await;

    // Wrong token on a fresh authenticated connection: refused,
    // generation does not advance. (Poll: parking is async; while
    // the relay drains the answer is DEVICE_BUSY.)
    let mut controller2 = connect(&handle).await;
    let mut wrong_code = String::new();
    for _ in 0..250 {
        match controller2.recover_session(session_id, [0xee; 16]).await {
            Ok(_) => panic!("wrong token must be refused"),
            Err(e) => {
                wrong_code = e.code().to_string();
                if wrong_code == "UNAUTHORIZED" {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(wrong_code, "UNAUTHORIZED");

    // Correct token: same session_id, generation exactly 2, fresh
    // token, full handshake, keyframe first.
    let mut recovered = tokio::time::timeout(
        Duration::from_secs(10),
        controller2.recover_session(session_id, token),
    )
    .await
    .expect("recover within timeout")
    .expect("recover session");
    assert_eq!(recovered.session_id, session_id);
    assert_eq!(recovered.generation, 2);
    assert_ne!(recovered.recovery_token, token);
    let frame = tokio::time::timeout(
        Duration::from_secs(10),
        recovered.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("frame within timeout")
    .expect("recovered frame");
    assert!(frame.keyframe, "recovery starts with a keyframe");
    recovered.send_first_frame_marker().await.expect("marker");

    // Unconfirmed input was never replayed: still exactly one
    // key-down, nothing pressed.
    assert_eq!(input.key_downs(), 1);
    assert!(input.pressed_empty());

    // Duplicate recovery with the consumed token (another fresh
    // connection) must not advance the generation again.
    let mut controller3 = connect(&handle).await;
    let err = controller3
        .recover_session(session_id, token)
        .await
        .err()
        .expect("duplicate recovery must be refused");
    assert_eq!(err.code(), "DEVICE_BUSY", "got {err}");
    controller3.close();

    // Recovered session is fully usable: input (fresh seq space)
    // and files.
    recovered
        .input
        .send_event(&InputEvent::Key {
            code: 0x42,
            down: true,
        })
        .await
        .expect("key after recovery");
    wait_until("key after recovery landed", || input.key_downs() == 2).await;
    let entries = recovered.file.list(".").await.expect("list after recovery");
    assert!(entries.iter().any(|e| e.name == "note.txt"));
    let latest_token = recovered.recovery_token;

    // Clean close tombstones the id: recovery afterwards is
    // refused SESSION_EXPIRED, a new session is required.
    tokio::time::timeout(Duration::from_secs(10), recovered.close())
        .await
        .expect("close within timeout")
        .expect("close recovered");
    wait_until("session released", || {
        handle.active_sessions() == 0 && !handle.list_devices()[0].busy
    })
    .await;
    let err = controller2
        .recover_session(session_id, latest_token)
        .await
        .err()
        .expect("closed session must not recover");
    assert_eq!(err.code(), "SESSION_EXPIRED", "got {err}");

    // A brand-new session (fresh connection: Session::close ends
    // the channel senders) still opens at generation 1.
    let mut controller3 = connect(&handle).await;
    let mut fresh = tokio::time::timeout(
        Duration::from_secs(10),
        controller3.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("open within timeout")
    .expect("fresh session");
    assert_eq!(fresh.generation, 1);
    assert_ne!(fresh.session_id, session_id);
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        fresh.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("frame within timeout")
    .expect("fresh frame");
    fresh.close().await.expect("close fresh");

    agent_task.abort();
    handle.shutdown();
}

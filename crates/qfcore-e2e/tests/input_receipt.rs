//! P1-09 input effect receipts (in-memory transport): every
//! sequenced input batch is answered by the agent — executed, or
//! rejected with the §8 code; unconfirmed batches time out as
//! INPUT_UNCONFIRMED (never assumed executed); after transport
//! loss + recovery the old generation's unconfirmed input is
//! never replayed and receipts carry the new generation.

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
}

async fn start() -> (
    ServerHandle,
    SharedInput,
    tokio::task::JoinHandle<()>,
    PathBuf,
) {
    let root = std::env::temp_dir().join(format!("qfcore-receipt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("temp root");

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

async fn open(controller: &mut Controller, caps: &[Capability]) -> qfcore_controller::Session {
    // Previous session release is async server-side: poll past
    // DEVICE_BUSY.
    let mut session = None;
    for _ in 0..250 {
        match controller.open_session("dev-1", caps).await {
            Ok(opened) => {
                session = Some(opened);
                break;
            }
            Err(e) if e.code() == "DEVICE_BUSY" => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("open session: {e}"),
        }
    }
    let mut session = session.expect("open eventually accepted");
    tokio::time::timeout(
        Duration::from_secs(10),
        session.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("frame within timeout")
    .expect("first frame");
    session.send_first_frame_marker().await.expect("marker");
    session
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn input_receipts_executed_rejected_timeout_and_recovery() {
    let (handle, input, agent_task, _root) = start().await;
    let mut controller = connect(&handle).await;
    let mut session = open(&mut controller, ALL_CAPS).await;
    assert_eq!(session.generation, 1);

    // Executed receipt round trip; unconfirmed clears only then.
    let seq = session
        .input
        .send_event(&InputEvent::Key {
            code: 0x41,
            down: true,
        })
        .await
        .expect("key down");
    assert_eq!(session.input.unconfirmed(), vec![seq]);
    let receipt = session
        .input
        .await_receipt(seq, Duration::from_secs(5))
        .await
        .expect("executed receipt");
    assert!(receipt.executed, "{receipt:?}");
    assert_eq!(receipt.generation, 1);
    assert_eq!(receipt.input_seq, seq);
    assert!(session.input.unconfirmed().is_empty());
    assert_eq!(input.key_downs(), 1);

    // Timeout: a batch with no receipt is reported
    // INPUT_UNCONFIRMED, never assumed executed.
    let err = session
        .input
        .await_receipt(999, Duration::from_millis(150))
        .await
        .expect_err("unknown batch must time out unconfirmed");
    assert_eq!(err.code(), "INPUT_UNCONFIRMED", "got {err}");

    // Send one more key and lose transport without consuming its
    // receipt: it must not replay after recovery.
    let lost_seq = session
        .input
        .send_event(&InputEvent::Key {
            code: 0x42,
            down: true,
        })
        .await
        .expect("key before loss");
    assert_eq!(session.input.unconfirmed(), vec![lost_seq]);
    assert_eq!(
        session.input.unconfirmed_older_than(Duration::ZERO),
        vec![lost_seq],
        "timeout report lists the unconfirmed batch"
    );
    // The key lands agent-side but its receipt stays unconsumed:
    // unconfirmed from the controller's view at transport loss.
    for _ in 0..250 {
        if input.key_downs() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(input.key_downs(), 2);
    let (session_id, token) = session.into_recovery();
    controller.close();
    // Let the agent see transport loss and park the session.
    for _ in 0..250 {
        if handle.active_sessions() == 1 && handle.list_devices()[0].busy {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let downs_before = input.key_downs();

    // Parking is async: poll recovery until the server has
    // retained the session (DEVICE_BUSY while the relay drains).
    let mut recovered = None;
    for _ in 0..250 {
        let mut controller2 = connect(&handle).await;
        match controller2.recover_session(session_id, token).await {
            Ok(session) => {
                recovered = Some((controller2, session));
                break;
            }
            Err(e) if e.code() == "DEVICE_BUSY" => {
                controller2.close();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("recover session: {e}"),
        }
    }
    let (controller2, mut recovered) = recovered.expect("recovery eventually accepted");
    assert_eq!(recovered.generation, 2);
    assert!(
        recovered.input.unconfirmed().is_empty(),
        "old-generation unconfirmed input is dropped, not carried over"
    );
    tokio::time::timeout(
        Duration::from_secs(10),
        recovered.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("frame within timeout")
    .expect("recovered frame");
    recovered.send_first_frame_marker().await.expect("marker");
    assert_eq!(
        input.key_downs(),
        downs_before,
        "unconfirmed old input was not replayed"
    );

    // Fresh sequence space under the new generation; receipt
    // carries generation 2.
    let seq = recovered
        .input
        .send_event(&InputEvent::Key {
            code: 0x43,
            down: true,
        })
        .await
        .expect("key after recovery");
    assert_eq!(seq, 1, "fresh sequence space");
    let receipt = recovered
        .input
        .await_receipt(seq, Duration::from_secs(5))
        .await
        .expect("recovery receipt");
    assert!(receipt.executed, "{receipt:?}");
    assert_eq!(receipt.generation, 2);
    recovered.close().await.expect("close recovered");
    controller2.close();

    // Rejected receipt: pointer-only session sending a key is
    // refused by continuous authorization and answered, not
    // silently dropped.
    let mut controller3 = connect(&handle).await;
    let mut pointer_only = open(
        &mut controller3,
        &[Capability::ViewDesktop, Capability::InputPointer],
    )
    .await;
    let seq = pointer_only
        .input
        .send_event(&InputEvent::Key {
            code: 0x44,
            down: true,
        })
        .await
        .expect("key send");
    let receipt = pointer_only
        .input
        .await_receipt(seq, Duration::from_secs(5))
        .await
        .expect("rejected receipt");
    assert!(!receipt.executed, "{receipt:?}");
    assert_eq!(receipt.code, "UNAUTHORIZED", "{receipt:?}");
    assert!(pointer_only.input.unconfirmed().is_empty());
    pointer_only.close().await.expect("close pointer-only");
    controller3.close();

    agent_task.abort();
    handle.shutdown();
}

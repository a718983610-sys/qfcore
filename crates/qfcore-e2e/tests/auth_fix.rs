//! K-AUTH remediation evidence (total-review P0-02/P0-09/P0-10):
//! lease renewal + agent-side independent expiry, and durable
//! registry/revocation across server restart. In-process memory
//! transport, no UDP.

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

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qfcore-authfix-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn start_server(
    state_path: Option<PathBuf>,
    lease_renewal_enabled: bool,
    lease_duration: Duration,
) -> ServerHandle {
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
    config.state_path = state_path;
    config.lease_renewal_enabled = lease_renewal_enabled;
    config.lease_duration = lease_duration;
    Server::start_detached(config).expect("detached server")
}

async fn start_agent(
    handle: &ServerHandle,
    root: PathBuf,
    lease_duration: Duration,
    lease_renew_interval: Duration,
    wrong_key: bool,
) -> (SharedInput, tokio::task::JoinHandle<()>) {
    let input = SharedInput::default();
    let input_clone = input.clone();
    let (agent_side, server_side) = Session::pair_memory(SessionConfig::default());
    handle.serve_session(server_side);
    let task = tokio::spawn(async move {
        let mut config = AgentConfig::new("127.0.0.1:9".parse().unwrap(), "Desk PC");
        config.device_id = "dev-1".into();
        config.heartbeat_interval = Duration::from_millis(200);
        config.lease_duration = lease_duration;
        config.lease_renew_interval = lease_renew_interval;
        let policy =
            AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root))
                .expect("allowlist policy");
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
        let device_key = if wrong_key {
            // A different, valid P-256 key: must not take over dev-1.
            p256::ecdsa::SigningKey::from_slice(&[0x77; 32]).expect("key")
        } else {
            qfcore_protocol::signature::test_device_signing_key()
        };
        let identity = AgentIdentity {
            device_key,
            issuer_verifying_key: SigningKey::from_bytes(&TEST_ISSUER_SEED).verifying_key(),
        };
        let _ = run_session(&mut agent, identity, agent_side).await;
    });
    (input, task)
}

async fn wait_online(handle: &ServerHandle, online: bool) {
    for _ in 0..150 {
        if handle
            .list_devices()
            .iter()
            .any(|d| d.device_id == "dev-1" && d.online == online)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "device online={online} not reached: {:?}",
        handle.list_devices()
    );
}

async fn connect_controller(handle: &ServerHandle) -> Controller {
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

/// P0-09: renewals stop being acknowledged (partition) and no
/// SESSION_CLOSED notification arrives: the agent must stop media/
/// input/file and release keys at its own lease deadline, then be
/// able to accept a fresh session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_self_stops_at_lease_deadline_without_notification() {
    let root = temp_dir("lease");
    // Server lease is long (no server teardown/notify in-window)
    // and renewals are never acknowledged (fault injection).
    let handle = start_server(None, false, Duration::from_secs(30));
    let (input, agent_task) = start_agent(
        &handle,
        root.clone(),
        Duration::from_millis(700),
        Duration::from_millis(100),
        false,
    )
    .await;
    wait_online(&handle, true).await;

    let mut controller = connect_controller(&handle).await;
    let mut session = tokio::time::timeout(
        Duration::from_secs(10),
        controller.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("open within timeout")
    .expect("open session");
    // Frames flow while the lease is live.
    let mut frames = 0usize;
    tokio::time::timeout(
        Duration::from_secs(5),
        session
            .desktop
            .next_frame(&mut |_: &DecodedFrame| frames += 1),
    )
    .await
    .expect("first frame within timeout")
    .expect("first frame");
    assert!(frames >= 1);
    session
        .input
        .send_event(&InputEvent::Key {
            code: 0x41,
            down: true,
        })
        .await
        .expect("send input");

    // No renewal ack ever arrives. Within lease + margin the agent
    // must have ended the session by itself: keys released and the
    // server session torn down via the agent's SESSION_CLOSE.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let released = input.0.lock().expect("input lock").release_all_calls > 0;
        if released && handle.active_sessions() == 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "agent did not self-stop at lease deadline (released={released}, sessions={})",
            handle.active_sessions()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Agent is back to Registered: a fresh session opens (and will
    // likewise expire on its own).
    let mut controller2 = connect_controller(&handle).await;
    let _session2 = tokio::time::timeout(
        Duration::from_secs(10),
        controller2.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("reopen within timeout")
    .expect("agent accepts a fresh session after lease expiry");

    agent_task.abort();
    let _ = std::fs::remove_dir_all(&root);
}

/// P0-09 positive path: with renewals acknowledged, a session
/// outlives several lease periods.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lease_renewal_keeps_session_alive() {
    let root = temp_dir("lease-ok");
    let handle = start_server(None, true, Duration::from_millis(1500));
    let (_input, agent_task) = start_agent(
        &handle,
        root.clone(),
        Duration::from_millis(1500),
        Duration::from_millis(200),
        false,
    )
    .await;
    wait_online(&handle, true).await;
    let mut controller = connect_controller(&handle).await;
    let mut session = controller
        .open_session("dev-1", ALL_CAPS)
        .await
        .expect("open session");
    // > 2 lease periods with renewal: still active, frames flow.
    tokio::time::sleep(Duration::from_millis(4000)).await;
    assert_eq!(handle.active_sessions(), 1, "renewed session must stay up");
    let mut frames = 0usize;
    tokio::time::timeout(
        Duration::from_secs(5),
        session
            .desktop
            .next_frame(&mut |_: &DecodedFrame| frames += 1),
    )
    .await
    .expect("frame after renewals")
    .expect("frame");
    assert!(frames >= 1);
    agent_task.abort();
    let _ = std::fs::remove_dir_all(&root);
}

/// P0-02/P0-10: registry binding + revocation survive restart;
/// revoked device cannot re-register or be opened after restart;
/// a different device key cannot take over a bound device id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registry_and_revocation_survive_restart() {
    let root = temp_dir("persist");
    let state_path = root.join("server-state.txt");

    // Boot 1: register, then revoke the device.
    let handle = start_server(Some(state_path.clone()), true, Duration::from_secs(30));
    let (_input, agent_task) = start_agent(
        &handle,
        root.clone(),
        Duration::from_secs(30),
        Duration::from_secs(10),
        false,
    )
    .await;
    wait_online(&handle, true).await;
    handle.revoke_device("dev-1");
    agent_task.abort();
    drop(handle);
    assert!(state_path.exists(), "state file written");

    // Boot 2 (restart): device restored offline, revocation intact.
    let handle = start_server(Some(state_path.clone()), true, Duration::from_secs(30));
    let devices = handle.list_devices();
    assert_eq!(devices.len(), 1, "registry restored: {devices:?}");
    assert!(!devices[0].online, "restored device starts offline");

    // Re-registration of the revoked device is refused: it never
    // comes online.
    let (_input, agent_task) = start_agent(
        &handle,
        root.clone(),
        Duration::from_secs(30),
        Duration::from_secs(10),
        false,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        handle.list_devices().iter().all(|d| !d.online),
        "revoked device must not come back online after restart"
    );
    agent_task.abort();

    // Opening a session to it is refused as REVOKED (actual
    // operation path, not just registration).
    let mut controller = connect_controller(&handle).await;
    let err = controller
        .open_session("dev-1", ALL_CAPS)
        .await
        .err()
        .expect("revoked device open must be refused");
    assert_eq!(err.code(), "REVOKED", "got {err}");
    drop(handle);

    // Boot 3 with a fresh state file: binding survives restart and
    // a different key cannot take over the device id, while the
    // bound key re-registers fine.
    let state2 = root.join("server-state-2.txt");
    let handle = start_server(Some(state2.clone()), true, Duration::from_secs(30));
    let (_input, agent_task) = start_agent(
        &handle,
        root.clone(),
        Duration::from_secs(30),
        Duration::from_secs(10),
        false,
    )
    .await;
    wait_online(&handle, true).await;
    agent_task.abort();
    drop(handle);

    let handle = start_server(Some(state2), true, Duration::from_secs(30));
    let (_input, wrong_task) = start_agent(
        &handle,
        root.clone(),
        Duration::from_secs(30),
        Duration::from_secs(10),
        true,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        handle.list_devices().iter().all(|d| !d.online),
        "different key must not take over a bound device id after restart"
    );
    wrong_task.abort();
    let (_input, agent_task) = start_agent(
        &handle,
        root.clone(),
        Duration::from_secs(30),
        Duration::from_secs(10),
        false,
    )
    .await;
    wait_online(&handle, true).await;
    agent_task.abort();
    let _ = std::fs::remove_dir_all(&root);
}

//! Agent automatic re-registration across a server restart.
//!
//! Gate-8 finding (2026-12-31 isolated deployment): after the
//! server restarted, the agent reported the control channel
//! closed and the process exited; the device stayed offline
//! until a human restarted the agent. The agent is a long-lived
//! service, so `run_client` must re-register on a fresh
//! connection by itself. This test kills the whole server,
//! restarts it on the same address with the same state file,
//! and requires the same agent task to come back online and
//! serve a new controller session with no manual intervention.
//!
//! `#[ignore]`d by default because UDP is required. CI sets
//! `QFCORE_REQUIRE_UDP=1` and `--include-ignored`; a blocked UDP
//! socket fails loudly (NOT_RUN), never counts as a pass.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use qfcore_agent::capture::MockCaptureBackend;
use qfcore_agent::codec::DiffRleEncoder;
use qfcore_agent::files::{AllowlistPathPolicy, FileService};
use qfcore_agent::input::MockInputBackend;
use qfcore_agent::privacy::{MockScreenPower, PrivacyLock};
use qfcore_agent::{run_client, Agent, AgentConfig, AgentIdentity};
use qfcore_controller::frame_codec::DecodedFrame;
use qfcore_controller::{Controller, ServerAuth};
use qfcore_protocol::credential::TEST_ISSUER_SEED;
use qfcore_protocol::Capability;
use qfcore_server::{AllowlistAuthorizer, Server, ServerConfig, ServerHandle};
use qfcore_transport::TestTls;

const ALL_CAPS: &[Capability] = &[
    Capability::ViewDesktop,
    Capability::InputKeyboard,
    Capability::InputPointer,
    Capability::FileRead,
    Capability::FileWrite,
];

async fn wait_until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..750 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

fn start_server(
    addr: SocketAddr,
    cert: Vec<u8>,
    key: Vec<u8>,
    state_path: PathBuf,
) -> ServerHandle {
    let server_tls = TestTls::from_parts(cert, key).expect("server tls");
    let mut authorizer = AllowlistAuthorizer::new();
    authorizer.allow("alice", "dev-1", ALL_CAPS);
    let mut config = ServerConfig::new(
        addr,
        server_tls,
        SigningKey::from_bytes(&TEST_ISSUER_SEED),
        Arc::new(authorizer),
    );
    config.allow_dev_self_assert = true;
    config.heartbeat_timeout = Duration::from_secs(10);
    config.state_path = Some(state_path);
    Server::start(config).expect("quic server")
}

async fn connect_and_frame(addr: SocketAddr, cert: Vec<u8>, key: Vec<u8>) {
    let tls = TestTls::from_parts(cert, key).expect("controller tls");
    let mut controller = Controller::connect(
        addr,
        &tls,
        ServerAuth {
            account_id: "alice".into(),
            credential: None,
            account_token: None,
        },
    )
    .await
    .expect("controller connect");
    let mut session = tokio::time::timeout(
        Duration::from_secs(10),
        controller.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("open within timeout")
    .expect("open session");
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        session.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("frame within timeout")
    .expect("first frame");
    session.send_first_frame_marker().await.expect("marker");
    session.close().await.expect("close session");
    controller.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI runs ignored tests with QFCORE_REQUIRE_UDP=1"]
async fn agent_reregisters_after_server_restart() {
    let udp_ok = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .map(|sock| {
            sock.try_send_to(b"qfcore-udp-probe", "127.0.0.1:9".parse().unwrap())
                .is_ok()
        })
        .unwrap_or(false);
    if !udp_ok {
        panic!(
            "NOT_RUN: UDP send blocked; QFCORE_REQUIRE_UDP={:?}; this ignored QUIC test must really run in CI",
            std::env::var("QFCORE_REQUIRE_UDP").ok()
        );
    }
    let root = std::env::temp_dir().join(format!("qfcore-agent-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("temp root");
    let state_path = root.join("server-state.json");

    let generated = TestTls::generate().expect("test tls");
    let (cert, key) = generated.to_parts();

    let handle = start_server(
        "127.0.0.1:0".parse().unwrap(),
        cert.clone(),
        key.clone(),
        state_path.clone(),
    );
    let addr = handle.local_addr();

    let agent_root = root.clone();
    let agent_tls = TestTls::from_parts(cert.clone(), key.clone()).expect("agent tls");
    let agent_task = tokio::spawn(async move {
        let mut config = AgentConfig::new(addr, "Desk PC");
        config.device_id = "dev-1".into();
        config.heartbeat_interval = Duration::from_millis(200);
        config.reconnect_initial_delay = Duration::from_millis(50);
        config.reconnect_max_delay = Duration::from_millis(200);
        let policy = AllowlistPathPolicy::new(
            std::slice::from_ref(&agent_root),
            std::slice::from_ref(&agent_root),
        )
        .expect("policy");
        let mut agent = Agent::new(
            config,
            MockCaptureBackend::new(),
            MockInputBackend::default(),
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
        run_client(&mut agent, identity, &agent_tls).await
    });

    wait_until("agent online before restart", || {
        handle
            .list_devices()
            .iter()
            .any(|d| d.device_id == "dev-1" && d.online)
    })
    .await;
    connect_and_frame(addr, cert.clone(), key.clone()).await;

    // Whole-server restart: same address, same state file.
    handle.shutdown();
    drop(handle);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !agent_task.is_finished(),
        "agent process must survive a server restart, not exit"
    );

    let handle = start_server(addr, cert.clone(), key.clone(), state_path);
    wait_until("agent back online after server restart", || {
        handle
            .list_devices()
            .iter()
            .any(|d| d.device_id == "dev-1" && d.online)
    })
    .await;
    assert!(
        !agent_task.is_finished(),
        "same agent task re-registered by itself"
    );
    connect_and_frame(addr, cert, key).await;

    agent_task.abort();
    handle.shutdown();
}

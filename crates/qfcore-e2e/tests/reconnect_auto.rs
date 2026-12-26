//! Automatic controller recovery over a real QUIC loopback.
//!
//! `#[ignore]`d by default because UDP is required. CI sets
//! `QFCORE_REQUIRE_UDP=1` and `--include-ignored`; a blocked UDP
//! socket fails loudly (NOT_RUN), never counts as a pass.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use qfcore_agent::capture::MockCaptureBackend;
use qfcore_agent::codec::DiffRleEncoder;
use qfcore_agent::files::{AllowlistPathPolicy, FileService};
use qfcore_agent::input::{InputBackend, InputEvent as AgentInputEvent, MockInputBackend};
use qfcore_agent::privacy::{MockScreenPower, PrivacyLock};
use qfcore_agent::{run_client, Agent, AgentConfig, AgentIdentity};
use qfcore_controller::frame_codec::DecodedFrame;
use qfcore_controller::{Controller, DownloadState, ReconnectPolicy, ServerAuth};
use qfcore_protocol::credential::TEST_ISSUER_SEED;
use qfcore_protocol::file_transfer::Manifest;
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

async fn wait_until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..500 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn udp_available() -> bool {
    let Ok(sock) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
        return false;
    };
    sock.send_to(b"qfcore-udp-probe", "127.0.0.1:9")
        .await
        .is_ok()
}

#[test]
fn reconnect_policy_is_bounded_and_uses_frozen_backoff() {
    let standard = ReconnectPolicy::standard();
    assert_eq!(
        standard.delays(),
        &[
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(4)
        ]
    );
    let capped = ReconnectPolicy::with_delays([Duration::ZERO; 99]);
    assert_eq!(capped.delays().len(), 3, "attempt cap is never lifted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI runs ignored tests with QFCORE_REQUIRE_UDP=1"]
async fn controller_auto_reconnects_and_download_resumes() {
    if !udp_available().await {
        panic!(
            "NOT_RUN: UDP send blocked; QFCORE_REQUIRE_UDP={:?}; this ignored QUIC test must really run in CI",
            std::env::var("QFCORE_REQUIRE_UDP").ok()
        );
    }
    let root = std::env::temp_dir().join(format!("qfcore-auto-reconnect-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("temp root");
    let data: Vec<u8> = (0..100_000usize)
        .map(|i| ((i * 37 + (i >> 5)) % 251) as u8)
        .collect();
    std::fs::write(root.join("resume.bin"), &data).unwrap();

    let generated = TestTls::generate().expect("test tls");
    let (cert, key) = generated.to_parts();
    let server_tls = TestTls::from_parts(cert.clone(), key.clone()).expect("server tls");
    let agent_tls = TestTls::from_parts(cert.clone(), key.clone()).expect("agent tls");
    let controller_tls = TestTls::from_parts(cert, key).expect("controller tls");

    let mut authorizer = AllowlistAuthorizer::new();
    authorizer.allow("alice", "dev-1", ALL_CAPS);
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        server_tls,
        SigningKey::from_bytes(&TEST_ISSUER_SEED),
        Arc::new(authorizer),
    );
    config.allow_dev_self_assert = true;
    config.heartbeat_timeout = Duration::from_secs(10);
    let handle: ServerHandle = Server::start(config).expect("quic server");
    let addr = handle.local_addr();

    let agent_root = root.clone();
    let agent_task = tokio::spawn(async move {
        let mut config = AgentConfig::new(addr, "Desk PC");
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
        let _ = run_client(&mut agent, identity, &agent_tls).await;
    });
    wait_until("agent online", || {
        handle
            .list_devices()
            .iter()
            .any(|d| d.device_id == "dev-1" && d.online)
    })
    .await;

    let mut controller = Controller::connect(
        addr,
        &controller_tls,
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

    let manifest = Manifest::build([0x5a; 16], "resume.bin", &data).unwrap();
    let mut state = DownloadState::seed_partial(
        manifest,
        session.generation,
        &[(0, data[..32_768].to_vec())],
    )
    .expect("seed partial download");
    let session_id = session.session_id;
    let (lost_id, token) = session.into_recovery();
    assert_eq!(lost_id, session_id);

    // No manual `Controller::connect`, auth, or DEVICE_BUSY retry loop:
    // the same controller closes the old transport, reconnects, and
    // recovers under a bounded retry schedule.
    let policy = ReconnectPolicy::with_delays([
        Duration::from_millis(100),
        Duration::from_millis(250),
        Duration::from_millis(500),
    ]);
    let mut recovered = tokio::time::timeout(
        Duration::from_secs(15),
        controller.reconnect_session_with_policy(session_id, token, &policy),
    )
    .await
    .expect("automatic reconnect within timeout")
    .expect("automatic reconnect succeeds");
    assert_eq!(recovered.session_id, session_id);
    assert_eq!(recovered.generation, 2, "recovery advances generation once");
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        recovered.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("recovered frame within timeout")
    .expect("recovered first frame");
    recovered.send_first_frame_marker().await.expect("marker");

    let resumed = tokio::time::timeout(
        Duration::from_secs(10),
        recovered
            .file
            .download("resume.bin", &mut state, &mut |_| {}),
    )
    .await
    .expect("resumed download within timeout")
    .expect("download resumes after automatic reconnect");
    assert_eq!(resumed, data);
    assert_eq!(state.confirmed_count(), data.len().div_ceil(32_768));

    recovered.close().await.expect("close recovered");
    controller.close();
    agent_task.abort();
    handle.shutdown();
}

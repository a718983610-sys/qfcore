//! Every test binds real UDP sockets on 127.0.0.1 and drives the
//! server through the public agent/controller client helpers.
//!
//! Environment gate (same as qfcore-transport tests): the local
//! sandbox blocks UDP transmission with EPERM, so these tests are
//! #[ignore]d by default (cargo reports them ignored / NOT_RUN, never
//! passed). CI sets QFCORE_REQUIRE_UDP=1 and runs --include-ignored;
//! if UDP is unavailable there the probe panics and the test fails.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use p256::ecdsa::SigningKey as P256SigningKey;
use qfcore_protocol::display_compat::{DisplayId, DisplayInfo, Scale};
use qfcore_protocol::Capability;
use qfcore_server::{
    AgentClient, AgentRegistration, AllowlistAuthorizer, ChannelKind, ControllerClient,
    IncomingChannel, LabAccountAuthority, Server, ServerConfig, ServerHandle,
};
use qfcore_transport::{QuicEndpoint, TestTls};
use tokio::sync::mpsc;

async fn udp_available() -> bool {
    let Ok(sock) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
        return false;
    };
    sock.send_to(b"qfcore-udp-probe", "127.0.0.1:9")
        .await
        .is_ok()
}

macro_rules! require_udp {
    () => {
        if !udp_available().await {
            panic!(
                "NOT_RUN: UDP send blocked in this environment; \
                 QFCORE_REQUIRE_UDP={:?} - UDP tests are #[ignore]d by default and \
                 must really run in CI (QFCORE_REQUIRE_UDP=1, --include-ignored)",
                std::env::var("QFCORE_REQUIRE_UDP").ok()
            );
        }
    };
}

const ALL_CAPS: &[Capability] = &[
    Capability::ViewDesktop,
    Capability::InputKeyboard,
    Capability::InputPointer,
    Capability::FileRead,
    Capability::FileWrite,
];

struct Fixture {
    handle: ServerHandle,
    addr: SocketAddr,
    endpoint: QuicEndpoint,
}

fn start_server(configure: impl FnOnce(&mut ServerConfig)) -> Fixture {
    let tls = TestTls::generate().expect("test tls");
    let endpoint =
        QuicEndpoint::client("127.0.0.1:0".parse().unwrap(), &tls, None).expect("client endpoint");
    let mut authorizer = AllowlistAuthorizer::new();
    authorizer.allow("alice", "dev-1", ALL_CAPS);
    let mut account_authority = LabAccountAuthority::new();
    account_authority.seed("alice");
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        tls,
        SigningKey::from_bytes(&[7u8; 32]),
        Arc::new(authorizer),
    );
    config.account_authority = Arc::new(account_authority);
    config.heartbeat_timeout = Duration::from_millis(600);
    config.offer_timeout = Duration::from_secs(5);
    config.channel_timeout = Duration::from_secs(5);
    configure(&mut config);
    let handle = Server::start(config).expect("server start");
    let addr = handle.local_addr();
    Fixture {
        handle,
        addr,
        endpoint,
    }
}

fn device_key(seed: u8) -> P256SigningKey {
    P256SigningKey::from_bytes(&[seed; 32].into()).expect("valid p256 seed")
}

async fn connect_agent(fixture: &Fixture) -> (AgentClient, mpsc::Receiver<IncomingChannel>) {
    AgentClient::connect(
        &fixture.endpoint,
        fixture.addr,
        AgentRegistration {
            device_id: "dev-1".into(),
            name: "Desk PC".into(),
            platform: "windows".into(),
            capabilities: ALL_CAPS.to_vec(),
            displays: vec![DisplayInfo {
                id: DisplayId(1),
                origin_x: 0,
                origin_y: 0,
                width_px: 1920,
                height_px: 1080,
                scale: Scale::unity(),
            }],
        },
        &device_key(9),
        Duration::from_millis(100),
    )
    .await
    .expect("agent register")
}

/// Echo every frame on every incoming channel back to the controller.
fn spawn_echo(mut incoming: mpsc::Receiver<IncomingChannel>) {
    tokio::spawn(async move {
        while let Some(mut channel) = incoming.recv().await {
            tokio::spawn(async move {
                while let Ok(frame) = channel.channel.recv_frame().await {
                    if channel.channel.send_frame(&frame).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
}

async fn wait_until(mut check: impl FnMut() -> bool, what: &str) {
    for _ in 0..100 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn registration_heartbeat_offline_and_list() {
    require_udp!();
    let fixture = start_server(|_| {});
    let (agent, _incoming) = connect_agent(&fixture).await;

    let devices = ControllerClient::list_devices(&fixture.endpoint, fixture.addr, "alice")
        .await
        .expect("list");
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].device_id, "dev-1");
    assert_eq!(devices[0].name, "Desk PC");
    assert!(devices[0].online);
    assert!(!devices[0].busy);
    // Bob has no allowlist entry: the device is invisible to him.
    let devices = ControllerClient::list_devices(&fixture.endpoint, fixture.addr, "bob")
        .await
        .expect("list bob");
    assert!(devices.is_empty());

    // Heartbeat stops -> offline after the heartbeat timeout, even
    // though the QUIC connection is still open.
    agent.set_heartbeat_enabled(false);
    wait_until(
        || !fixture.handle.list_devices()[0].online,
        "device to go offline",
    )
    .await;
    // Heartbeat resumes -> online again on the same connection.
    agent.set_heartbeat_enabled(true);
    wait_until(
        || fixture.handle.list_devices()[0].online,
        "device to come back online",
    )
    .await;

    // Disconnect -> offline immediately, connect attempts rejected.
    agent.close();
    wait_until(
        || !fixture.handle.list_devices()[0].online,
        "device offline after disconnect",
    )
    .await;
    let err = ControllerClient::connect_session(
        &fixture.endpoint,
        fixture.addr,
        "alice",
        "dev-1",
        ALL_CAPS,
    )
    .await
    .err()
    .expect("connect to offline device must fail");
    assert_eq!(err.code(), "DEVICE_OFFLINE");
    fixture.handle.shutdown();
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn registration_with_wrong_key_is_denied() {
    require_udp!();
    let fixture = start_server(|_| {});
    // Register once with the real key, disconnect, then try to take
    // over the same device id with a different key.
    let (agent, _incoming) = connect_agent(&fixture).await;
    agent.close();
    wait_until(
        || !fixture.handle.list_devices()[0].online,
        "device offline",
    )
    .await;
    let err = AgentClient::connect(
        &fixture.endpoint,
        fixture.addr,
        AgentRegistration {
            device_id: "dev-1".into(),
            name: "Impostor".into(),
            platform: "windows".into(),
            capabilities: ALL_CAPS.to_vec(),
            displays: vec![DisplayInfo {
                id: DisplayId(1),
                origin_x: 0,
                origin_y: 0,
                width_px: 1920,
                height_px: 1080,
                scale: Scale::unity(),
            }],
        },
        &device_key(10),
        Duration::from_millis(100),
    )
    .await
    .err()
    .expect("key takeover must fail");
    assert_eq!(err.code(), "REGISTRATION_DENIED");
    fixture.handle.shutdown();
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn matchmaking_rejections_offline_unauthorized_busy() {
    require_udp!();
    let fixture = start_server(|_| {});

    // Offline / unknown device.
    let err = ControllerClient::connect_session(
        &fixture.endpoint,
        fixture.addr,
        "alice",
        "dev-1",
        ALL_CAPS,
    )
    .await
    .err()
    .expect("offline must fail");
    assert_eq!(err.code(), "DEVICE_OFFLINE");

    let (_agent, incoming) = connect_agent(&fixture).await;
    spawn_echo(incoming);

    // Unauthorized account.
    let err = ControllerClient::connect_session(
        &fixture.endpoint,
        fixture.addr,
        "bob",
        "dev-1",
        ALL_CAPS,
    )
    .await
    .err()
    .expect("unauthorized must fail");
    assert_eq!(err.code(), "UNAUTHORIZED");

    // automation.execute is never grantable.
    let err = ControllerClient::connect_session(
        &fixture.endpoint,
        fixture.addr,
        "alice",
        "dev-1",
        &[Capability::AutomationExecute],
    )
    .await
    .err()
    .expect("automation must fail");
    assert_eq!(err.code(), "UNAUTHORIZED");

    // Busy: first session holds the device.
    let mut session = ControllerClient::connect_session(
        &fixture.endpoint,
        fixture.addr,
        "alice",
        "dev-1",
        ALL_CAPS,
    )
    .await
    .expect("first session");
    assert_eq!(fixture.handle.active_sessions(), 1);
    assert!(fixture.handle.list_devices()[0].busy);
    let err = ControllerClient::connect_session(
        &fixture.endpoint,
        fixture.addr,
        "alice",
        "dev-1",
        ALL_CAPS,
    )
    .await
    .err()
    .expect("busy must fail");
    assert_eq!(err.code(), "DEVICE_BUSY");

    // Closing the session frees the device for the next controller.
    session.desktop.send_frame(b"ping").await.expect("send");
    assert_eq!(session.desktop.recv_frame().await.expect("echo"), b"ping");
    session.close().await.expect("acknowledged close");
    wait_until(
        || fixture.handle.active_sessions() == 0 && !fixture.handle.list_devices()[0].busy,
        "device freed",
    )
    .await;
    let session2 = ControllerClient::connect_session(
        &fixture.endpoint,
        fixture.addr,
        "alice",
        "dev-1",
        ALL_CAPS,
    )
    .await
    .expect("second session after free");
    session2.close().await.expect("acknowledged second close");
    fixture.handle.shutdown();
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn relay_forwarding_integrity_all_channels() {
    require_udp!();
    let fixture = start_server(|_| {});
    let (_agent, incoming) = connect_agent(&fixture).await;
    spawn_echo(incoming);
    let mut session = ControllerClient::connect_session(
        &fixture.endpoint,
        fixture.addr,
        "alice",
        "dev-1",
        ALL_CAPS,
    )
    .await
    .expect("session");
    assert_eq!(session.granted.len(), ALL_CAPS.len());

    for kind in ChannelKind::ALL {
        // Small, medium and large frames, byte-exact through the relay.
        for size in [1usize, 64, 4096, 100_000] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            session
                .channel_mut(kind)
                .send_frame(&payload)
                .await
                .expect("send");
            let echoed = tokio::time::timeout(
                Duration::from_secs(10),
                session.channel_mut(kind).recv_frame(),
            )
            .await
            .expect("echo within timeout")
            .expect("echo frame");
            assert_eq!(echoed, payload, "channel {kind:?} size {size}");
        }
    }
    session.close().await.expect("acknowledged close");
    fixture.handle.shutdown();
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn revocation_stops_forwarding_and_blocks_new_sessions() {
    require_udp!();
    let fixture = start_server(|_| {});
    let (_agent, incoming) = connect_agent(&fixture).await;
    spawn_echo(incoming);
    let mut session = ControllerClient::connect_session(
        &fixture.endpoint,
        fixture.addr,
        "alice",
        "dev-1",
        ALL_CAPS,
    )
    .await
    .expect("session");
    session.input.send_frame(b"before").await.expect("send");
    assert_eq!(session.input.recv_frame().await.expect("echo"), b"before");

    fixture.handle.revoke_device("dev-1");
    wait_until(
        || fixture.handle.active_sessions() == 0,
        "session torn down",
    )
    .await;

    // Forwarding has stopped: no echo comes back.
    let _ = session.input.send_frame(b"after").await;
    let echoed = tokio::time::timeout(Duration::from_secs(2), session.input.recv_frame()).await;
    assert!(
        !matches!(echoed, Ok(Ok(ref frame)) if frame == b"after"),
        "revoked session must not forward"
    );

    // New sessions to a revoked device are refused.
    let err = ControllerClient::connect_session(
        &fixture.endpoint,
        fixture.addr,
        "alice",
        "dev-1",
        ALL_CAPS,
    )
    .await
    .err()
    .expect("revoked device must fail");
    assert_eq!(err.code(), "REVOKED");
    fixture.handle.shutdown();
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn agent_rejection_and_session_timeout() {
    require_udp!();
    let fixture = start_server(|config| {
        config.session_max_duration = Duration::from_millis(800);
    });
    let (agent, incoming) = connect_agent(&fixture).await;
    spawn_echo(incoming);

    agent.set_accept_sessions(false);
    let err = ControllerClient::connect_session(
        &fixture.endpoint,
        fixture.addr,
        "alice",
        "dev-1",
        ALL_CAPS,
    )
    .await
    .err()
    .expect("agent rejection must fail");
    assert_eq!(err.code(), "AGENT_REJECTED");
    assert_eq!(fixture.handle.active_sessions(), 0);
    assert!(!fixture.handle.list_devices()[0].busy);

    agent.set_accept_sessions(true);
    let mut session = ControllerClient::connect_session(
        &fixture.endpoint,
        fixture.addr,
        "alice",
        "dev-1",
        ALL_CAPS,
    )
    .await
    .expect("session");
    session.desktop.send_frame(b"hi").await.expect("send");
    assert_eq!(session.desktop.recv_frame().await.expect("echo"), b"hi");
    // Max duration tears the session down and frees the device.
    wait_until(
        || fixture.handle.active_sessions() == 0 && !fixture.handle.list_devices()[0].busy,
        "session timeout teardown",
    )
    .await;
    fixture.handle.shutdown();
}

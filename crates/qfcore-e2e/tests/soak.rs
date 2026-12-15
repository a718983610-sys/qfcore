//! P1-11 soak: repeated session open/close cycles with mixed
//! media/input/clipboard/file load over the in-memory transport,
//! asserting server resource counts return to baseline after
//! every cycle (no session/device/task accumulation), plus
//! bound checks for the attacker-keyed protocol stores.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use qfcore_agent::capture::MockCaptureBackend;
use qfcore_agent::codec::DiffRleEncoder;
use qfcore_agent::files::{AllowlistPathPolicy, FileService};
use qfcore_agent::input::MockInputBackend;
use qfcore_agent::privacy::{MockScreenPower, PrivacyLock};
use qfcore_agent::{run_session, Agent, AgentConfig, AgentIdentity, MockClipboard};
use qfcore_controller::display_compat::{DisplayId, LogicalPoint};
use qfcore_controller::frame_codec::DecodedFrame;
use qfcore_controller::{Controller, DownloadState, InputEvent, ServerAuth};
use qfcore_protocol::credential::{SingleUseRegistry, TEST_ISSUER_SEED};
use qfcore_protocol::ratelimit::RateLimitStore;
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
    Capability::ClipboardRead,
    Capability::ClipboardWrite,
    Capability::AudioListen,
];

fn temp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qfcore-soak-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp root");
    dir
}

async fn wait_baseline(handle: &ServerHandle, cycle: usize) {
    for _ in 0..250 {
        if handle.active_sessions() == 0
            && handle.list_devices().len() == 1
            && !handle.list_devices()[0].busy
            && handle.ip_connection_count() == 0
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "cycle {cycle}: resources did not return to baseline \
         (sessions={}, devices={:?})",
        handle.active_sessions(),
        handle.list_devices()
    );
}

#[tokio::test]
async fn soak_repeated_sessions_return_to_baseline() {
    let root = temp_root("cycles");
    std::fs::write(root.join("note.txt"), b"soak-payload").unwrap();

    let mut authorizer = AllowlistAuthorizer::new();
    authorizer.allow("alice", "dev-1", ALL_CAPS);
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        TestTls::generate().expect("test tls"),
        SigningKey::from_bytes(&TEST_ISSUER_SEED),
        Arc::new(authorizer),
    );
    config.allow_dev_self_assert = true; // A1-1 dev self-assert opt-in (debug, unpinned)
    config.heartbeat_timeout = Duration::from_secs(10);
    let handle = Server::start_detached(config).expect("detached server");

    let (agent_side, server_side) = Session::pair_memory(SessionConfig::default());
    handle.serve_session(server_side);
    let agent_root = root.clone();
    let agent_task = tokio::spawn(async move {
        let mut config = AgentConfig::new("127.0.0.1:9".parse().unwrap(), "Desk PC");
        config.device_id = "dev-1".into();
        config.fps = 30;
        config.heartbeat_interval = Duration::from_millis(200);
        let policy = AllowlistPathPolicy::new(
            std::slice::from_ref(&agent_root),
            std::slice::from_ref(&agent_root),
        )
        .expect("allowlist policy");
        let mut agent = Agent::new(
            config,
            MockCaptureBackend::new(),
            MockInputBackend::default(),
            DiffRleEncoder::new(),
            PrivacyLock::new(MockScreenPower::default()),
            FileService::new(policy),
            MockClipboard::with_text("seed"),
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
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    wait_baseline(&handle, 0).await;

    for cycle in 1..=30usize {
        let (controller_side, server_side) = Session::pair_memory(SessionConfig::default());
        handle.serve_session(server_side);
        let mut controller = Controller::from_session(
            controller_side,
            ServerAuth {
                account_id: "alice".into(),
                credential: None,
                account_token: None,
            },
        )
        .await
        .expect("controller auth");
        let mut session = tokio::time::timeout(
            Duration::from_secs(10),
            controller.open_session("dev-1", ALL_CAPS),
        )
        .await
        .expect("open within timeout")
        .expect("open session");
        assert_eq!(handle.active_sessions(), 1, "cycle {cycle}");

        // Media: two frames decode.
        for _ in 0..2 {
            tokio::time::timeout(
                Duration::from_secs(10),
                session.desktop.next_frame(&mut |_: &DecodedFrame| {}),
            )
            .await
            .expect("frame within timeout")
            .expect("frame");
        }
        // Input.
        session
            .input
            .send_event(&InputEvent::PointerMove {
                display: DisplayId(0),
                logical: LogicalPoint { x: 1, y: 2 },
            })
            .await
            .expect("input");
        // Clipboard round trip.
        session
            .clipboard_set_text(&format!("cycle-{cycle}"))
            .await
            .expect("clipboard set");
        assert_eq!(
            session.clipboard_get_text().await.expect("clipboard get"),
            format!("cycle-{cycle}")
        );
        // File download.
        let mut state = DownloadState::new();
        let data = session
            .file
            .download("note.txt", &mut state, &mut |_| {})
            .await
            .expect("download");
        assert_eq!(data, b"soak-payload");

        tokio::time::timeout(Duration::from_secs(10), session.close())
            .await
            .expect("close within timeout")
            .expect("close session");
        drop(controller);
        wait_baseline(&handle, cycle).await;
    }

    agent_task.abort();
    handle.shutdown();
}

#[test]
fn soak_rate_limit_buckets_prune_and_cap() {
    let mut store = RateLimitStore::new();
    // Key rotation: many distinct sources/accounts.
    for i in 0..5_000u64 {
        store.record_login_failure(&format!("acct-{i}"), &format!("10.0.0.{i}"), 1_000);
    }
    assert!(store.bucket_count() > 1_024);
    // Long after window+cooldown, a fresh record prunes idle
    // buckets back down (amortized prune).
    store.record_login_failure("fresh", "192.0.2.1", 1_000 + 3_600_000);
    assert!(
        store.bucket_count() <= 4,
        "idle buckets pruned, got {}",
        store.bucket_count()
    );
}

#[test]
fn soak_single_use_registry_prunes_after_retention() {
    let mut registry = SingleUseRegistry::new();
    for i in 0..2_000u64 {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&i.to_le_bytes());
        registry.present(id, 0, 120_000, 0).expect("present");
    }
    assert_eq!(registry.len(), 2_000);
    // Replay inside retention is still refused.
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&7u64.to_le_bytes());
    assert!(registry.present(id, 0, 120_000, 1_000).is_err());
    // After expiry + 300 s retention, presenting a fresh id
    // prunes the old burns; a pruned id re-presented is refused
    // as expired, never accepted.
    let fresh = [0xFFu8; 16];
    let later = 120_000 + 300_000 + 60_000;
    registry
        .present(fresh, later, 120_000, later)
        .expect("fresh present");
    assert_eq!(registry.len(), 1, "old burns pruned");
    assert!(registry.present(id, 0, 120_000, later).is_err());
}

#[tokio::test]
async fn soak_abandoned_connections_return_to_baseline_c14_c15() {
    // C-14/C-15 evidence: hundreds of connections that connect
    // and vanish without a first message (or mid-registration)
    // must leave no session, per-IP charge or device residue;
    // budget counters only ever count refusals.
    let mut authorizer = AllowlistAuthorizer::new();
    authorizer.allow("alice", "dev-1", ALL_CAPS);
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        TestTls::generate().expect("test tls"),
        SigningKey::from_bytes(&TEST_ISSUER_SEED),
        Arc::new(authorizer),
    );
    config.allow_dev_self_assert = true; // A1-1 dev self-assert opt-in (debug, unpinned)
    config.channel_timeout = Duration::from_millis(50);
    let handle = Server::start_detached(config).expect("detached server");
    for _ in 0..200 {
        let (client, server_side) = Session::pair_memory(SessionConfig::default());
        handle.serve_session(server_side);
        drop(client);
    }
    for _ in 0..250 {
        if handle.active_sessions() == 0 && handle.ip_connection_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(handle.active_sessions(), 0);
    assert_eq!(handle.ip_connection_count(), 0);
    assert!(handle.list_devices().is_empty(), "no device residue");
    handle.shutdown();
}

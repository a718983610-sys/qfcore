//! Long-run / concurrency pressure (P1-01/02/11, P0-12):
//! multi-device concurrent session open/close under mixed
//! media/input/clipboard/file load with resource counts
//! returning to baseline, QoS priority measured while a file
//! transfer saturates a capped relay, and over-budget refusal
//! behaviour. Default scale is CI-sized; enlarge via
//! QFCORE_LONGRUN_DEVICES / QFCORE_LONGRUN_ROUNDS (see
//! docs/SOAK-AUDIT.md).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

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
use qfcore_protocol::budget::CLIPBOARD_TEXT_MAX_BYTES;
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
    Capability::ClipboardRead,
    Capability::ClipboardWrite,
    Capability::AudioListen,
];

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

fn temp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qfcore-longrun-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp root");
    dir
}

fn start_server(devices: &[String], bandwidth: u64) -> ServerHandle {
    let mut authorizer = AllowlistAuthorizer::new();
    for device in devices {
        authorizer.allow("alice", device, ALL_CAPS);
    }
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        TestTls::generate().expect("test tls"),
        SigningKey::from_bytes(&TEST_ISSUER_SEED),
        Arc::new(authorizer),
    );
    config.allow_dev_self_assert = true; // A1-1 dev self-assert opt-in (debug, unpinned)
    config.heartbeat_timeout = Duration::from_secs(10);
    config.session_bandwidth_bytes_per_sec = bandwidth;
    Server::start_detached(config).expect("detached server")
}

fn spawn_agent(
    handle: &ServerHandle,
    root: PathBuf,
    device_id: String,
) -> tokio::task::JoinHandle<()> {
    let (agent_side, server_side) = Session::pair_memory(SessionConfig::default());
    handle.serve_session(server_side);
    tokio::spawn(async move {
        let mut config = AgentConfig::new("127.0.0.1:9".parse().unwrap(), "Desk PC");
        config.device_id = device_id;
        config.fps = 30;
        config.heartbeat_interval = Duration::from_millis(200);
        let policy =
            AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root))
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
    })
}

async fn wait_online(handle: &ServerHandle, devices: &[String]) {
    for _ in 0..250 {
        let listed = handle.list_devices();
        if devices.iter().all(|d| {
            listed
                .iter()
                .any(|x| &x.device_id == d && x.online && !x.busy)
        }) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("devices never came online: {:?}", handle.list_devices());
}

async fn wait_baseline(handle: &ServerHandle, devices: usize) {
    for _ in 0..500 {
        let listed = handle.list_devices();
        if handle.active_sessions() == 0
            && listed.len() == devices
            && listed.iter().all(|d| !d.busy)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "resources did not return to baseline (sessions={}, devices={:?})",
        handle.active_sessions(),
        handle.list_devices()
    );
}

/// Open-file-descriptor count approximation (Linux); None elsewhere.
fn fd_count() -> Option<usize> {
    std::fs::read_dir("/proc/self/fd").ok().map(|d| d.count())
}

async fn open_controller(
    handle: &ServerHandle,
    device: &str,
) -> (Controller, qfcore_controller::Session) {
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
    let session = tokio::time::timeout(
        Duration::from_secs(15),
        controller.open_session(device, ALL_CAPS),
    )
    .await
    .expect("open within timeout")
    .expect("open session");
    (controller, session)
}

#[tokio::test]
async fn concurrent_devices_mixed_load_return_to_baseline() {
    let devices_n = env_usize("QFCORE_LONGRUN_DEVICES", 4);
    let rounds = env_usize("QFCORE_LONGRUN_ROUNDS", 3);
    let root = temp_root("concurrent");
    std::fs::write(root.join("note.txt"), vec![7u8; 64 * 1024]).unwrap();
    let devices: Vec<String> = (0..devices_n).map(|i| format!("dev-{i}")).collect();
    let handle = Arc::new(start_server(&devices, 0));
    let agents: Vec<_> = devices
        .iter()
        .map(|d| spawn_agent(&handle, root.clone(), d.clone()))
        .collect();
    wait_online(&handle, &devices).await;
    let fds_before = fd_count();

    for round in 0..rounds {
        // All devices under session concurrently, mixed load each.
        // LocalSet: the frame sink trait object is not Send.
        let local = tokio::task::LocalSet::new();
        let handle_ref = &handle;
        let devices_ref = &devices;
        local
            .run_until(async move {
                let mut tasks = Vec::new();
                for device in devices_ref {
                    let handle = Arc::clone(handle_ref);
                    let device = device.clone();
                    tasks.push(tokio::task::spawn_local(async move {
                        let (_controller, mut session) = open_controller(&handle, &device).await;
                        for _ in 0..2 {
                            tokio::time::timeout(
                                Duration::from_secs(15),
                                session.desktop.next_frame(&mut |_: &DecodedFrame| {}),
                            )
                            .await
                            .expect("frame within timeout")
                            .expect("frame");
                        }
                        let seq = session
                            .input
                            .send_event(&InputEvent::PointerMove {
                                display: DisplayId(0),
                                logical: LogicalPoint { x: 3, y: 4 },
                            })
                            .await
                            .expect("input");
                        session
                            .input
                            .await_receipt(seq, Duration::from_secs(10))
                            .await
                            .expect("input receipt");
                        session
                            .clipboard_set_text(&format!("{device}-{round}"))
                            .await
                            .expect("clipboard set");
                        assert_eq!(
                            session.clipboard_get_text().await.expect("clipboard get"),
                            format!("{device}-{round}")
                        );
                        let mut state = DownloadState::new();
                        let data = session
                            .file
                            .download("note.txt", &mut state, &mut |_| {})
                            .await
                            .expect("download");
                        assert_eq!(data.len(), 64 * 1024);
                        tokio::time::timeout(Duration::from_secs(15), session.close())
                            .await
                            .expect("close within timeout")
                            .expect("close session");
                    }));
                }
                for task in tasks {
                    task.await.expect("device task");
                }
            })
            .await;
        wait_baseline(&handle, devices_n).await;
        let metrics = handle.metrics();
        assert_eq!(
            metrics.sessions_opened, metrics.sessions_closed,
            "round {round}: opened/closed diverge"
        );
        assert_eq!(handle.health_snapshot().sessions_active, 0);
    }

    // Handles return to (near) baseline: generous slack for the
    // parallel tests sharing this process, tight enough to catch
    // per-session descriptor leaks across rounds*devices.
    if let (Some(before), Some(after)) = (fds_before, fd_count()) {
        assert!(after <= before + 16, "fd count grew {before} -> {after}");
    }
    for agent in agents {
        agent.abort();
    }
    handle.shutdown();
}

#[tokio::test]
async fn qos_input_receipt_not_starved_by_file_flood() {
    let root = temp_root("qos");
    // 2 MiB through a 512 KiB/s relay cap: bulk file traffic
    // saturates its pool for seconds; input (priority pool) and
    // media must still get through promptly (P1-02).
    std::fs::write(root.join("big.bin"), vec![9u8; 2 * 1024 * 1024]).unwrap();
    let devices = vec!["dev-1".to_string()];
    let handle = start_server(&devices, 512 * 1024);
    let agent = spawn_agent(&handle, root, "dev-1".into());
    wait_online(&handle, &devices).await;
    let (_controller, mut session) = open_controller(&handle, "dev-1").await;

    let started = Instant::now();
    let file = &mut session.file;
    let input = &mut session.input;
    let desktop = &mut session.desktop;
    let (download, receipt_latency, frame) = tokio::join!(
        async {
            let mut state = DownloadState::new();
            file.download("big.bin", &mut state, &mut |_| {}).await
        },
        async {
            // Let the flood get going first.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let sent = Instant::now();
            let seq = input
                .send_event(&InputEvent::PointerMove {
                    display: DisplayId(0),
                    logical: LogicalPoint { x: 5, y: 6 },
                })
                .await
                .expect("input during flood");
            input
                .await_receipt(seq, Duration::from_secs(10))
                .await
                .expect("receipt during flood");
            sent.elapsed()
        },
        async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            tokio::time::timeout(
                Duration::from_secs(10),
                desktop.next_frame(&mut |_: &DecodedFrame| {}),
            )
            .await
        },
    );
    let download_elapsed = started.elapsed();
    let data = download.expect("download under cap");
    assert_eq!(data.len(), 2 * 1024 * 1024);
    assert!(data.iter().all(|b| *b == 9));
    frame
        .expect("frame during flood within timeout")
        .expect("frame during flood");
    // Priority traffic must not queue behind bulk debt: receipt
    // lands well before the multi-second download finishes.
    assert!(
        receipt_latency < Duration::from_secs(2),
        "input receipt starved: {receipt_latency:?} (download {download_elapsed:?})"
    );
    assert!(
        download_elapsed > receipt_latency + Duration::from_millis(500),
        "cap not actually throttling bulk: download {download_elapsed:?}"
    );

    session.close().await.expect("close");
    wait_baseline(&handle, 1).await;
    agent.abort();
    handle.shutdown();
}

#[tokio::test]
async fn over_budget_clipboard_refused_session_survives() {
    let root = temp_root("budget");
    let devices = vec!["dev-1".to_string()];
    let handle = start_server(&devices, 0);
    let agent = spawn_agent(&handle, root, "dev-1".into());
    wait_online(&handle, &devices).await;
    let (_controller, mut session) = open_controller(&handle, "dev-1").await;

    // Repeated over-budget attempts: refused every time, nothing
    // retained, session and prior value intact afterwards.
    session.clipboard_set_text("keep").await.expect("seed set");
    let oversized = "x".repeat(CLIPBOARD_TEXT_MAX_BYTES + 1);
    for _ in 0..8 {
        assert!(
            session.clipboard_set_text(&oversized).await.is_err(),
            "over-budget clipboard must be refused"
        );
    }
    assert_eq!(session.clipboard_get_text().await.expect("get"), "keep");
    let seq = session
        .input
        .send_event(&InputEvent::PointerMove {
            display: DisplayId(0),
            logical: LogicalPoint { x: 1, y: 1 },
        })
        .await
        .expect("input after refusals");
    session
        .input
        .await_receipt(seq, Duration::from_secs(10))
        .await
        .expect("receipt after refusals");

    session.close().await.expect("close");
    wait_baseline(&handle, 1).await;
    agent.abort();
    handle.shutdown();
}

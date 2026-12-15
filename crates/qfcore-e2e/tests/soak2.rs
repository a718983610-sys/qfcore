//! Soak evidence expansion (C-15 remainder) + transparent-mode
//! fault-injection re-run.
//!
//! The first soak round (soak.rs / longrun.rs) proved fixed-size
//! clean open/close cycles, a 200-connection abandon flood and
//! concurrent clean sessions return to baseline. This file adds
//! the shapes that were still only registered, not evidenced:
//!
//! * mixed cycles where controllers vanish mid-session and the
//!   session is recovered (once or twice) before closing, with
//!   media/input/clipboard/file load in every cycle and the
//!   full baseline (sessions, device busy, per-IP charges,
//!   opened==closed metrics, health) re-asserted after each;
//! * an abandon flood mixing raw connect-and-vanish with
//!   authenticated-then-vanish controllers;
//! * concurrent sessions on several devices that all vanish at
//!   once, are all recovered, then all close;
//! * the fault-injection suite's four in-memory scenarios
//!   (lease expiry, revocation teardown, concurrent abnormal
//!   close + recovery, interrupted upload tombstone) re-run
//!   with the transparent relay end to end (server
//!   RelayMode::Transparent, sealing agent + controller), so
//!   the sealed data plane is evidenced under the same faults,
//!   not only on the happy path.
//!
//! Scale is environment-amplifiable for wall-clock soak runs
//! outside CI; defaults stay CI-sized:
//!   QFCORE_SOAK2_CYCLES     mixed cycles        (default 12)
//!   QFCORE_SOAK2_ABANDONED  abandon flood size  (default 300)
//!   QFCORE_SOAK2_DEVICES    concurrent devices  (default 4)
//!   QFCORE_SOAK2_ROUNDS     concurrent rounds   (default 2)
//! A multi-hour wall-clock soak is still an operator run with
//! these knobs turned up, not something CI can evidence; that
//! remainder stays registered in docs/SOAK-AUDIT.md.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use qfcore_agent::capture::MockCaptureBackend;
use qfcore_agent::codec::DiffRleEncoder;
use qfcore_agent::files::{AllowlistPathPolicy, FileService};
use qfcore_agent::input::{InputBackend, InputEvent as AgentInputEvent, MockInputBackend};
use qfcore_agent::privacy::{MockScreenPower, PrivacyLock};
use qfcore_agent::{run_session, Agent, AgentConfig, AgentIdentity, MockClipboard};
use qfcore_controller::display_compat::{DisplayId, LogicalPoint};
use qfcore_controller::frame_codec::DecodedFrame;
use qfcore_controller::{Controller, DownloadState, InputEvent, ServerAuth};
use qfcore_protocol::credential::TEST_ISSUER_SEED;
use qfcore_protocol::Capability;
use qfcore_server::{AllowlistAuthorizer, RelayMode, Server, ServerConfig, ServerHandle};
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
        .filter(|v| *v > 0 && *v <= 100_000)
        .unwrap_or(default)
}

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
    let root = std::env::temp_dir().join(format!("qfcore-soak2-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("temp root");
    std::fs::write(root.join("note.txt"), b"soak2-payload").unwrap();
    root
}

async fn wait_until<F: Fn() -> bool>(what: &str, f: F) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Full baseline: no sessions, every device online and not
/// busy, no per-IP connection charges left, opened==closed in
/// metrics and health agreeing. This is the resource-return
/// assertion every soak shape below ends each round with.
async fn wait_baseline(handle: &ServerHandle, devices: &[&str], what: &str) {
    for _ in 0..500 {
        let listed = handle.list_devices();
        let metrics = handle.metrics();
        if handle.active_sessions() == 0
            && listed.len() == devices.len()
            && listed.iter().all(|d| d.online && !d.busy)
            && handle.ip_connection_count() == 0
            && metrics.sessions_opened == metrics.sessions_closed
            && handle.health_snapshot().sessions_active == 0
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "{what}: resources did not return to baseline \
         (sessions={}, ip={}, metrics={:?}, devices={:?})",
        handle.active_sessions(),
        handle.ip_connection_count(),
        handle.metrics(),
        handle.list_devices()
    );
}

async fn start_env(
    tag: &str,
    devices: &[&str],
    transparent: bool,
    lease: Duration,
    renew: Duration,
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
    config.heartbeat_timeout = Duration::from_secs(10);
    if transparent {
        config.relay_mode = RelayMode::Transparent;
    }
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
            config.fps = 30;
            config.heartbeat_interval = Duration::from_millis(200);
            config.lease_duration = lease;
            config.lease_renew_interval = renew;
            config.transparent_relay = transparent;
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
                MockClipboard::with_text("seed"),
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

async fn connect(handle: &ServerHandle, transparent: bool) -> Controller {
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
    controller.set_transparent_relay(transparent);
    controller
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

/// Recover, tolerating the async parking window (DEVICE_BUSY
/// while the relay drains), exactly as a real client must.
async fn recover(
    handle: &ServerHandle,
    transparent: bool,
    session_id: [u8; 16],
    token: [u8; 16],
) -> (Controller, qfcore_controller::Session) {
    let mut controller = connect(handle, transparent).await;
    for _ in 0..500 {
        match controller.recover_session(session_id, token).await {
            Ok(session) => return (controller, session),
            Err(e) if e.code() == "DEVICE_BUSY" => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("recover: {e}"),
        }
    }
    panic!("recover never left DEVICE_BUSY");
}

/// Mixed load every cycle must survive, whichever shape the
/// cycle takes: a frame, an input receipt, a clipboard round
/// trip and a byte-exact download.
async fn exercise(session: &mut qfcore_controller::Session, tag: &str) {
    tokio::time::timeout(
        Duration::from_secs(10),
        session.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("frame within timeout")
    .expect("frame");
    let seq = session
        .input
        .send_event(&InputEvent::PointerMove {
            display: DisplayId(0),
            logical: LogicalPoint { x: 1, y: 2 },
        })
        .await
        .expect("input");
    session
        .input
        .await_receipt(seq, Duration::from_secs(10))
        .await
        .expect("input receipt");
    session
        .clipboard_set_text(tag)
        .await
        .expect("clipboard set");
    assert_eq!(
        session.clipboard_get_text().await.expect("clipboard get"),
        tag
    );
    let mut state = DownloadState::new();
    let data = session
        .file
        .download("note.txt", &mut state, &mut |_| {})
        .await
        .expect("download");
    assert_eq!(data, b"soak2-payload");
}

/// Mixed-shape cycles: clean close, vanish+recover+close and
/// vanish+recover+vanish+recover+close rotate; every cycle
/// carries the full mixed load and must end at the full
/// baseline (no session/device/IP/metric accumulation across
/// shapes, generations advance exactly once per recovery).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn soak2_mixed_open_abandon_recover_cycles_return_to_baseline() {
    mixed_cycles("mixed", false).await;
}

/// Same shape as the terminating soak, with server and both
/// endpoints opted into the transparent relay. Scale is
/// `QFCORE_SOAK2_CYCLES` (default 12). The default is not an
/// amplified run and is not a multi-hour wall-clock soak.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transparent_soak2_mixed_open_abandon_recover_cycles_return_to_baseline() {
    mixed_cycles("mixed-t", true).await;
}

async fn mixed_cycles(tag: &str, transparent: bool) {
    let cycles = env_usize("QFCORE_SOAK2_CYCLES", 12);
    eprintln!("soak2-scale mixed transparent={transparent} cycles={cycles}");
    let env = start_env(
        tag,
        &["dev-1"],
        transparent,
        Duration::from_secs(30),
        Duration::from_secs(10),
    )
    .await;
    wait_baseline(&env.handle, &["dev-1"], "initial").await;

    for cycle in 0..cycles {
        let mut controller = connect(&env.handle, transparent).await;
        let mut session = open(&mut controller, "dev-1").await;
        assert_eq!(session.generation, 1, "cycle {cycle}");
        exercise(&mut session, &format!("cycle-{cycle}")).await;
        match cycle % 3 {
            0 => {
                session.close().await.expect("clean close");
                controller.close();
            }
            shape => {
                // Vanish without SESSION_CLOSE, recover, load
                // again; shape 2 vanishes and recovers twice.
                let (id, token) = session.into_recovery();
                controller.close();
                let (controller, mut session) = recover(&env.handle, transparent, id, token).await;
                assert_eq!(session.generation, 2, "cycle {cycle} first recovery");
                exercise(&mut session, &format!("cycle-{cycle}-r1")).await;
                if shape == 2 {
                    let (id, token) = session.into_recovery();
                    controller.close();
                    let (controller2, mut session2) =
                        recover(&env.handle, transparent, id, token).await;
                    assert_eq!(session2.generation, 3, "cycle {cycle} second recovery");
                    exercise(&mut session2, &format!("cycle-{cycle}-r2")).await;
                    session2.close().await.expect("close after recoveries");
                    controller2.close();
                } else {
                    session.close().await.expect("close after recovery");
                    controller.close();
                }
            }
        }
        wait_baseline(&env.handle, &["dev-1"], &format!("cycle {cycle}")).await;
    }
    let metrics = env.handle.metrics();
    assert_eq!(metrics.sessions_opened, cycles as u64);
    assert_eq!(metrics.sessions_closed, cycles as u64);
    for t in env.tasks {
        t.abort();
    }
    env.handle.shutdown();
}

/// Abandon flood, mixed: raw connect-and-vanish, plus every
/// tenth an authenticated controller that vanishes without
/// opening a session. Nothing may be left behind: no session,
/// no per-IP charge, no device residue, metrics untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn soak2_abandon_flood_mixed_returns_to_baseline() {
    abandon_flood(false).await;
}

/// Connect-and-vanish flood against a transparent-mode server.
/// This shape never opens a data session, so it does not exercise
/// seal/open; it only checks the transparent server returns to
/// baseline. Count is `QFCORE_SOAK2_ABANDONED` (default 300),
/// which is not a multi-hour wall-clock soak.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transparent_soak2_abandon_flood_mixed_returns_to_baseline() {
    abandon_flood(true).await;
}

async fn abandon_flood(transparent: bool) {
    let abandoned = env_usize("QFCORE_SOAK2_ABANDONED", 300);
    eprintln!("soak2-scale abandon transparent={transparent} abandoned={abandoned}");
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
    if transparent {
        config.relay_mode = RelayMode::Transparent;
    }
    let handle = Server::start_detached(config).expect("detached server");

    for i in 0..abandoned {
        if i % 10 == 9 {
            // Authenticated, then vanish.
            let controller = connect(&handle, transparent).await;
            controller.close();
        } else {
            let (client, server_side) = Session::pair_memory(SessionConfig::default());
            handle.serve_session(server_side);
            drop(client);
        }
    }
    wait_until("abandon flood drained", || {
        handle.active_sessions() == 0 && handle.ip_connection_count() == 0
    })
    .await;
    assert!(handle.list_devices().is_empty(), "no device residue");
    let metrics = handle.metrics();
    assert_eq!(metrics.sessions_opened, 0);
    assert_eq!(metrics.sessions_closed, 0);
    assert_eq!(handle.health_snapshot().sessions_active, 0);
    handle.shutdown();
}

/// Concurrent sessions on several devices, all vanishing at
/// once, all recovered (generation exactly +1 each), loaded,
/// then all closed; baseline after every round. LocalSet:
/// the frame sink trait object is not Send (as in longrun.rs).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn soak2_concurrent_vanish_recover_return_to_baseline() {
    concurrent_vanish("concurrent", false).await;
}

/// Concurrent vanish/recover/load with the transparent relay
/// opted in. Counts are `QFCORE_SOAK2_DEVICES` (default 4) and
/// `QFCORE_SOAK2_ROUNDS` (default 2). The defaults are not an
/// amplified run and are not a multi-hour wall-clock soak.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transparent_soak2_concurrent_vanish_recover_return_to_baseline() {
    concurrent_vanish("concurrent-t", true).await;
}

async fn concurrent_vanish(tag: &str, transparent: bool) {
    let devices_n = env_usize("QFCORE_SOAK2_DEVICES", 4);
    let rounds = env_usize("QFCORE_SOAK2_ROUNDS", 2);
    eprintln!(
        "soak2-scale concurrent transparent={transparent} devices={devices_n} rounds={rounds}"
    );
    let device_names: Vec<String> = (0..devices_n).map(|i| format!("dev-{i}")).collect();
    let device_refs: Vec<&str> = device_names.iter().map(String::as_str).collect();
    let env = start_env(
        tag,
        &device_refs,
        transparent,
        Duration::from_secs(30),
        Duration::from_secs(10),
    )
    .await;
    let handle = Arc::new(env.handle);
    wait_baseline(&handle, &device_refs, "initial").await;

    for round in 0..rounds {
        let local = tokio::task::LocalSet::new();
        let handle_ref = Arc::clone(&handle);
        let devices_ref = device_names.clone();
        local
            .run_until(async move {
                // Open + load on every device concurrently.
                let mut tasks = Vec::new();
                for device in &devices_ref {
                    let handle = Arc::clone(&handle_ref);
                    let device = device.clone();
                    tasks.push(tokio::task::spawn_local(async move {
                        let mut controller = connect(&handle, transparent).await;
                        let mut session = open(&mut controller, &device).await;
                        exercise(&mut session, &format!("{device}-{round}")).await;
                        // Vanish: hand back only the recovery pair.
                        let pair = session.into_recovery();
                        controller.close();
                        pair
                    }));
                }
                let mut pairs = Vec::new();
                for task in tasks {
                    pairs.push(task.await.expect("open task"));
                }
                assert_eq!(
                    handle_ref.active_sessions(),
                    devices_ref.len(),
                    "round {round}: all sessions retained after vanish"
                );
                // Recover + load + close every device concurrently.
                let mut tasks = Vec::new();
                for pair in pairs {
                    let handle = Arc::clone(&handle_ref);
                    tasks.push(tokio::task::spawn_local(async move {
                        let (controller, mut session) =
                            recover(&handle, transparent, pair.0, pair.1).await;
                        assert_eq!(session.generation, 2);
                        exercise(&mut session, &format!("recovered-{round}")).await;
                        session.close().await.expect("close recovered");
                        controller.close();
                    }));
                }
                for task in tasks {
                    task.await.expect("recover task");
                }
            })
            .await;
        wait_baseline(&handle, &device_refs, &format!("round {round}")).await;
        let metrics = handle.metrics();
        assert_eq!(
            metrics.sessions_opened,
            ((round + 1) * devices_n) as u64,
            "round {round}"
        );
        assert_eq!(metrics.sessions_opened, metrics.sessions_closed);
    }
    for t in env.tasks {
        t.abort();
    }
    handle.shutdown();
}

/// Transparent re-run of fault P0-09: renewals never arrive;
/// at the local lease deadline the agent stops the sealed
/// session by itself — held keys released, no input executes
/// afterwards, file ops fail, server drains to baseline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transparent_lease_expiry_stops_everything() {
    let env = start_env(
        "t-lease",
        &["dev-1"],
        true,
        Duration::from_millis(3000),
        Duration::from_secs(60),
    )
    .await;
    let mut controller = connect(&env.handle, true).await;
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

    wait_until("keys released at lease expiry", || {
        env.inputs[0].pressed_empty()
    })
    .await;
    wait_until("server session drained", || {
        env.handle.active_sessions() == 0
    })
    .await;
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
    controller.close();
    for t in env.tasks {
        t.abort();
    }
    env.handle.shutdown();
}

/// Transparent re-run of fault P0-10 (live half; persistence
/// across restart is mode-independent and already evidenced):
/// revocation tears the sealed session down, keys release,
/// nothing executes afterwards, reopening is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transparent_revocation_tears_down() {
    let env = start_env(
        "t-revoke",
        &["dev-1"],
        true,
        Duration::from_secs(30),
        Duration::from_secs(10),
    )
    .await;
    let mut controller = connect(&env.handle, true).await;
    let mut session = open(&mut controller, "dev-1").await;
    exercise(&mut session, "before-revoke").await;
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

    let mut controller = connect(&env.handle, true).await;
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
    controller.close();
    for t in env.tasks {
        t.abort();
    }
    env.handle.shutdown();
}

/// Transparent re-run of fault P0-12: two sealed sessions die
/// abnormally at once; keys release on both, the dead agent's
/// retained session is reaped, the survivor recovers with
/// generation exactly +1 (fresh key exchange), loads and
/// closes cleanly back to baseline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transparent_concurrent_abnormal_close_drains() {
    let env = start_env(
        "t-concurrent",
        &["dev-1", "dev-2"],
        true,
        Duration::from_secs(30),
        Duration::from_secs(10),
    )
    .await;
    let mut c1 = connect(&env.handle, true).await;
    let mut c2 = connect(&env.handle, true).await;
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

    env.tasks[1].abort();
    wait_until("dead agent session reaped", || {
        env.handle.active_sessions() == 1
    })
    .await;

    let (controller, mut recovered) = recover(&env.handle, true, id1, tok1).await;
    assert_eq!(recovered.generation, 2);
    exercise(&mut recovered, "recovered-transparent").await;
    recovered.close().await.expect("close recovered");
    controller.close();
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

/// Transparent re-run of fault P0-17: an upload interrupted
/// mid-flight over the sealed file channel leaves no partial
/// final file; after recovery the terminated transfer id is
/// refused by tombstone and a new id lands byte-exact with no
/// temp residue.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transparent_file_upload_interrupted_then_resumed_clean() {
    let env = start_env(
        "t-filefault",
        &["dev-1"],
        true,
        Duration::from_secs(30),
        Duration::from_secs(10),
    )
    .await;
    let mut controller = connect(&env.handle, true).await;
    let mut session = open(&mut controller, "dev-1").await;
    let data: Vec<u8> = (0..2 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    // Deterministic interruption on the first ACK progress
    // signal, as in fault_injection.rs (no timer race).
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
    let (session_id, token) = session.into_recovery();
    controller.close();
    wait_until("session retained", || env.handle.active_sessions() == 1).await;
    assert!(
        !env.root.join("big.bin").exists()
            || std::fs::read(env.root.join("big.bin")).unwrap() == data,
        "no partial final file"
    );

    let (controller, mut recovered) = recover(&env.handle, true, session_id, token).await;
    assert_eq!(recovered.generation, 2);
    let refused = recovered
        .file
        .upload_with_id(".", "big.bin", data.clone(), [7u8; 16], &mut |_| {})
        .await
        .expect_err("terminated transfer resume must be refused");
    assert_eq!(refused.code(), "FILE_TRANSFER_STATE", "got {refused}");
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
    controller.close();
    wait_baseline(&env.handle, &["dev-1"], "transparent file fault").await;
    for t in env.tasks {
        t.abort();
    }
    env.handle.shutdown();
}

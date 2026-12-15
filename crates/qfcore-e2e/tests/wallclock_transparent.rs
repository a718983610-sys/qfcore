//! Transparent-mode wall-clock soak.
//!
//! The terminating memory harness in `wallclock.rs` never
//! turns on `RelayMode::Transparent` or sealing endpoints.
//! This file is that gap: the same held-session plus churn
//! shape, with the server in transparent mode and both the
//! agent and the controller sealing. The default relay mode
//! is not changed. In-memory sessions are still not a QUIC
//! path; QUIC wall-clock is a separate harness.
//!
//! A 30-minute run (`QFCORE_WALLCLOCK_SECS=1800`) is the
//! established long-stability bar and is not a multi-hour
//! soak. Multi-hour stays unclaimed unless that longer
//! budget is actually run.
//!
//! soak.rs / longrun.rs / soak2.rs prove fixed-size shapes
//! return to baseline, but none of them holds state across
//! real time: lease renewals, heartbeat sweeps, timer drift
//! and slow resource creep only show up when the clock
//! actually runs. This harness is that run, sized by
//! environment so CI stays short and an operator can stretch
//! it to hours without code changes:
//!
//!   QFCORE_WALLCLOCK_SECS      total wall-clock budget
//!                              (default 20; e.g. 1800 = 30 min,
//!                              14400 = 4 h)
//!   QFCORE_WALLCLOCK_CYCLE_MS  pacing between churn cycles
//!                              (default 1000)
//!
//! Shape: one long-lived session on dev-1 held for the whole
//! budget (exercised every cycle: frame, input receipt,
//! clipboard round trip, byte-exact download — so lease
//! renewal at 10s/30s and heartbeat paths stay hot), while
//! dev-2 churns through clean close / vanish+recover /
//! vanish+recover+vanish+recover cycles. After every churn
//! cycle the churn side must be back at baseline (only the
//! held session active, dev-2 online not busy, per-IP
//! charges zero, opened==closed+1 for the held session).
//! Process fd count and RSS (Linux /proc; skipped elsewhere)
//! are sampled after warm-up and at the end and must return
//! to baseline within tolerance; maxima are printed as
//! evidence lines (`wallclock ...`) for the operator log.
//!
//! A default run is a smoke check only. Multi-hour evidence
//! is an operator run with QFCORE_WALLCLOCK_SECS turned up;
//! results are registered in docs/SOAK-AUDIT.md, never
//! inferred from the short default.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

fn env_u64(name: &str, default: u64, max: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0 && *v <= max)
        .unwrap_or(default)
}

/// Open fd count of this process (Linux). None elsewhere.
fn fd_count() -> Option<usize> {
    std::fs::read_dir("/proc/self/fd").ok().map(|d| d.count())
}

/// Resident set size in KiB (Linux). None elsewhere.
fn rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|line| {
        line.strip_prefix("VmRSS:")?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    })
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

struct Env {
    handle: ServerHandle,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    root: PathBuf,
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

async fn start_env() -> Env {
    let root = std::env::temp_dir().join(format!(
        "qfcore-wallclock-transparent-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("temp root");
    std::fs::write(root.join("note.txt"), b"wallclock-payload").unwrap();

    let mut authorizer = AllowlistAuthorizer::new();
    for d in ["dev-1", "dev-2"] {
        authorizer.allow("alice", d, ALL_CAPS);
    }
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        TestTls::generate().expect("test tls"),
        SigningKey::from_bytes(&TEST_ISSUER_SEED),
        Arc::new(authorizer),
    );
    config.allow_dev_self_assert = true; // A1-1 dev self-assert opt-in (debug, unpinned)
    config.heartbeat_timeout = Duration::from_secs(10);
    config.relay_mode = RelayMode::Transparent;
    let handle = Server::start_detached(config).expect("detached server");

    let mut tasks = Vec::new();
    for device in ["dev-1", "dev-2"] {
        let agent_root = root.clone();
        let (agent_side, server_side) = Session::pair_memory(SessionConfig::default());
        handle.serve_session(server_side);
        tasks.push(tokio::spawn(async move {
            let mut config = AgentConfig::new("127.0.0.1:9".parse().unwrap(), "Desk PC");
            config.device_id = device.to_string();
            config.fps = 30;
            config.heartbeat_interval = Duration::from_millis(200);
            // Production lease shape: 30s lease, 10s renewal,
            // so a multi-minute run crosses many renewals.
            config.lease_duration = Duration::from_secs(30);
            config.lease_renew_interval = Duration::from_secs(10);
            config.transparent_relay = true;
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
    for device in ["dev-1", "dev-2"] {
        wait_until("agent online", || {
            handle
                .list_devices()
                .iter()
                .any(|d| d.device_id == device && d.online)
        })
        .await;
    }
    Env {
        handle,
        tasks,
        root,
    }
}

async fn connect(handle: &ServerHandle) -> Controller {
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
    controller.set_transparent_relay(true);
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

async fn recover(
    handle: &ServerHandle,
    session_id: [u8; 16],
    token: [u8; 16],
) -> (Controller, qfcore_controller::Session) {
    let mut controller = connect(handle).await;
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
    assert_eq!(data, b"wallclock-payload");
}

/// Churn-side baseline while the held session stays up:
/// exactly one active session (the held one), dev-2 online
/// and not busy, no per-IP residue, opened == closed + 1.
async fn wait_churn_baseline(handle: &ServerHandle, cycle: u64) {
    for _ in 0..500 {
        let listed = handle.list_devices();
        let metrics = handle.metrics();
        if handle.active_sessions() == 1
            && listed
                .iter()
                .any(|d| d.device_id == "dev-2" && d.online && !d.busy)
            && handle.ip_connection_count() == 0
            && metrics.sessions_opened == metrics.sessions_closed + 1
            && handle.health_snapshot().sessions_active == 1
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "cycle {cycle}: churn resources did not return to baseline \
         (sessions={}, ip={}, metrics={:?}, devices={:?})",
        handle.active_sessions(),
        handle.ip_connection_count(),
        handle.metrics(),
        handle.list_devices()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wallclock_transparent_held_session_and_churn_return_to_baseline() {
    // 7 days hard cap so a typo cannot wedge CI forever.
    let budget = Duration::from_secs(env_u64("QFCORE_WALLCLOCK_SECS", 20, 7 * 24 * 3600));
    let cycle_pace = Duration::from_millis(env_u64("QFCORE_WALLCLOCK_CYCLE_MS", 1000, 3_600_000));
    let env = start_env().await;

    // Held session for the whole budget.
    let mut held_controller = connect(&env.handle).await;
    let mut held = open(&mut held_controller, "dev-1").await;
    exercise(&mut held, "held-warmup").await;

    let started = Instant::now();
    let deadline = started + budget;
    let mut cycle: u64 = 0;
    let mut base_fd: Option<usize> = None;
    let mut base_rss: Option<u64> = None;
    let mut max_fd: Option<usize> = None;
    let mut max_rss: Option<u64> = None;

    while Instant::now() < deadline {
        // Held session stays exercised: lease renewal and
        // heartbeat paths must keep it alive indefinitely.
        exercise(&mut held, &format!("held-{cycle}")).await;

        // One churn cycle on dev-2, shape rotating.
        let mut controller = connect(&env.handle).await;
        let mut session = open(&mut controller, "dev-2").await;
        assert_eq!(session.generation, 1, "cycle {cycle}");
        exercise(&mut session, &format!("churn-{cycle}")).await;
        match cycle % 3 {
            0 => {
                session.close().await.expect("clean close");
                controller.close();
            }
            shape => {
                let (id, token) = session.into_recovery();
                controller.close();
                let (controller, mut session) = recover(&env.handle, id, token).await;
                assert_eq!(session.generation, 2, "cycle {cycle} first recovery");
                exercise(&mut session, &format!("churn-{cycle}-r1")).await;
                if shape == 2 {
                    let (id, token) = session.into_recovery();
                    controller.close();
                    let (controller2, mut session2) = recover(&env.handle, id, token).await;
                    assert_eq!(session2.generation, 3, "cycle {cycle} second recovery");
                    exercise(&mut session2, &format!("churn-{cycle}-r2")).await;
                    session2.close().await.expect("close after recoveries");
                    controller2.close();
                } else {
                    session.close().await.expect("close after recovery");
                    controller.close();
                }
            }
        }
        wait_churn_baseline(&env.handle, cycle).await;

        // Sample after warm-up cycle 0 so one-off allocations
        // do not count as creep.
        if cycle == 0 {
            base_fd = fd_count();
            base_rss = rss_kib();
        }
        if let Some(fd) = fd_count() {
            max_fd = Some(max_fd.map_or(fd, |m: usize| m.max(fd)));
        }
        if let Some(rss) = rss_kib() {
            max_rss = Some(max_rss.map_or(rss, |m: u64| m.max(rss)));
        }
        if cycle.is_multiple_of(20) {
            println!(
                "wallclock-transparent t={}s cycle={} fd={:?} rss_kib={:?} metrics={:?}",
                started.elapsed().as_secs(),
                cycle,
                fd_count(),
                rss_kib(),
                env.handle.metrics()
            );
        }
        cycle += 1;

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        tokio::time::sleep(cycle_pace.min(remaining)).await;
    }

    let elapsed = started.elapsed();
    assert!(
        elapsed >= budget,
        "wall-clock budget not actually run: {elapsed:?} < {budget:?}"
    );
    assert!(cycle > 0, "no churn cycle ran");

    // Held session still alive at the end, then everything
    // returns to the full baseline.
    exercise(&mut held, "held-final").await;
    held.close().await.expect("held close");
    held_controller.close();
    for _ in 0..500 {
        let metrics = env.handle.metrics();
        if env.handle.active_sessions() == 0
            && env.handle.ip_connection_count() == 0
            && metrics.sessions_opened == metrics.sessions_closed
            && env.handle.health_snapshot().sessions_active == 0
            && env
                .handle
                .list_devices()
                .iter()
                .all(|d| d.online && !d.busy)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let metrics = env.handle.metrics();
    assert_eq!(env.handle.active_sessions(), 0, "sessions remain");
    assert_eq!(env.handle.ip_connection_count(), 0, "ip charges remain");
    assert_eq!(metrics.sessions_opened, metrics.sessions_closed);
    assert_eq!(metrics.sessions_opened, cycle + 1, "held + churn cycles");

    // Resource return: fd within +16 of warm-up baseline,
    // RSS within +50% + 64 MiB (allocator arenas do not
    // shrink promptly; unbounded creep would blow past this
    // over a long run).
    if let (Some(base), Some(now)) = (base_fd, fd_count()) {
        assert!(
            now <= base + 16,
            "fd did not return to baseline: base={base} now={now} max={max_fd:?}"
        );
    }
    if let (Some(base), Some(now)) = (base_rss, rss_kib()) {
        assert!(
            now <= base + base / 2 + 64 * 1024,
            "rss creep beyond tolerance: base={base}KiB now={now}KiB max={max_rss:?}KiB"
        );
    }
    println!(
        "wallclock-transparent done elapsed={}s cycles={} base_fd={:?} max_fd={:?} \
         base_rss_kib={:?} max_rss_kib={:?} metrics={:?}",
        elapsed.as_secs(),
        cycle,
        base_fd,
        max_fd,
        base_rss,
        max_rss,
        metrics
    );

    for t in env.tasks {
        t.abort();
    }
    env.handle.shutdown();
    let _ = std::fs::remove_dir_all(&env.root);
}

//! Performance measurements (frame latency, concurrency stress,
//! memory-budget verification). These are measured numbers with
//! deliberately loose regression bounds — CI machines vary, so
//! the assertions catch order-of-magnitude regressions and
//! budget violations, not jitter. Scale via QFCORE_PERF_FRAMES /
//! QFCORE_PERF_DEVICES. Run with `-- --nocapture` to see figures.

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
use qfcore_controller::frame_codec::{
    encode_delta, encode_keyframe, DecodedFrame, FrameChunk, FrameDecoder, FrameReassembler,
};
use qfcore_controller::{Controller, InputEvent, ServerAuth};
use qfcore_protocol::budget::{
    DECODER_BASELINE_BUDGET_BYTES, DESKTOP_CHUNK_DATA_MAX_BYTES, MAX_DESKTOP_ENCODED_BYTES,
    REASSEMBLER_BUDGET_BYTES,
};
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

/// Perf tests share one process; serialize them so the latency
/// measurements and the concurrency stress do not contend with
/// each other (other test binaries still run in parallel).
static PERF_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

fn perf_lock() -> &'static tokio::sync::Mutex<()> {
    PERF_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

fn percentile(sorted: &[Duration], pct: usize) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let idx = (sorted.len() * pct / 100).min(sorted.len() - 1);
    sorted[idx]
}

fn report(name: &str, mut samples: Vec<Duration>) {
    samples.sort();
    let total: Duration = samples.iter().sum();
    println!(
        "{name}: n={} mean={:?} p50={:?} p95={:?} p99={:?} max={:?}",
        samples.len(),
        total / samples.len().max(1) as u32,
        percentile(&samples, 50),
        percentile(&samples, 95),
        percentile(&samples, 99),
        samples.last().copied().unwrap_or_default(),
    );
}

/// Deterministic pseudo-desktop: gradient + a moving block, so
/// deltas compress like a real mostly-static screen.
fn desktop(width: u32, height: u32, tick: u32) -> Vec<u8> {
    let mut bgra = vec![0u8; (width * height * 4) as usize];
    // Mostly-static desktop: solid background plus a taskbar
    // strip; only the moving block changes between frames.
    for (i, px) in bgra.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let y = i as u32 / width;
        px[0] = 40;
        px[1] = 90;
        px[2] = if y >= height - 40 { 30 } else { 160 };
        px[3] = 255;
    }
    let bx = (tick * 7) % (width - 64);
    for y in 100..164 {
        for x in bx..bx + 64 {
            let i = ((y * width + x) * 4) as usize;
            bgra[i] = 255;
            bgra[i + 1] = 0;
            bgra[i + 2] = 0;
        }
    }
    bgra
}

#[test]
fn frame_pipeline_latency() {
    let _guard = perf_lock().blocking_lock();
    let (width, height) = (640u32, 360u32);
    let frames = env_usize("QFCORE_PERF_FRAMES", 30);
    let mut decoder = FrameDecoder::new();
    let mut prev = desktop(width, height, 0);

    let start = Instant::now();
    let key = encode_keyframe(DisplayId(0), 0, width, height, &prev).expect("keyframe");
    let key_encode = start.elapsed();
    let start = Instant::now();
    let decoded = decoder.decode(&key).expect("decode keyframe");
    let key_decode = start.elapsed();
    assert_eq!(decoded.bgra, prev);
    println!(
        "keyframe 640x360: encode={key_encode:?} decode={key_decode:?} payload={}B",
        key.payload.len()
    );

    let mut encode_samples = Vec::new();
    let mut decode_samples = Vec::new();
    let mut roundtrip_samples = Vec::new();
    for tick in 1..=frames as u32 {
        let cur = desktop(width, height, tick);
        let start = Instant::now();
        let delta = encode_delta(
            DisplayId(0),
            tick as u64,
            tick as u64 - 1,
            width,
            height,
            &prev,
            &cur,
        )
        .expect("delta");
        encode_samples.push(start.elapsed());
        let start = Instant::now();
        let decoded = decoder.decode(&delta).expect("decode delta");
        decode_samples.push(start.elapsed());
        roundtrip_samples.push(*encode_samples.last().unwrap() + *decode_samples.last().unwrap());
        assert_eq!(decoded.bgra, cur, "delta {tick} must reproduce the frame");
        prev = cur;
    }
    report("delta encode", encode_samples.clone());
    report("delta decode", decode_samples);
    report("delta roundtrip", roundtrip_samples.clone());
    // Loose regression bound for unoptimized CI builds on shared
    // CPUs (release numbers are far lower; see the printed
    // percentiles): catches order-of-magnitude regressions only.
    let mut sorted = roundtrip_samples;
    sorted.sort();
    assert!(
        percentile(&sorted, 95) < Duration::from_millis(1000),
        "delta roundtrip p95 {:?} exceeds frame budget",
        percentile(&sorted, 95)
    );
}

#[test]
fn memory_budget_measured() {
    let _guard = perf_lock().blocking_lock();
    // Reassembler: feed a near-maximum frame chunk by chunk and
    // verify retained bytes track received bytes and stay inside
    // the registered budget; an over-budget header is rejected
    // before allocation.
    let (width, height) = (1920u32, 1080u32);
    let total = MAX_DESKTOP_ENCODED_BYTES.min(REASSEMBLER_BUDGET_BYTES);
    let count = total.div_ceil(DESKTOP_CHUNK_DATA_MAX_BYTES);
    let mut reassembler = FrameReassembler::new();
    for index in 0..count - 1 {
        let chunk = FrameChunk {
            display: DisplayId(0),
            seq: 1,
            width,
            height,
            keyframe: true,
            base_seq: None,
            codec: 1,
            total_payload_len: total as u32,
            chunk_index: index as u16,
            chunk_count: count as u16,
            payload: vec![0x5A; DESKTOP_CHUNK_DATA_MAX_BYTES],
        };
        assert!(reassembler.push(chunk).expect("chunk").is_none());
        assert!(reassembler.retained_bytes() <= REASSEMBLER_BUDGET_BYTES);
    }
    let retained = reassembler.retained_bytes();
    println!(
        "reassembler retained={retained}B budget={REASSEMBLER_BUDGET_BYTES}B chunks={}",
        reassembler.chunks_received
    );
    assert_eq!(retained, (count - 1) * DESKTOP_CHUNK_DATA_MAX_BYTES);
    reassembler.forget_display(DisplayId(0));
    assert_eq!(reassembler.retained_bytes(), 0);

    // Over-budget header: rejected, nothing retained.
    let bad = FrameChunk {
        display: DisplayId(0),
        seq: 2,
        width,
        height,
        keyframe: true,
        base_seq: None,
        codec: 1,
        total_payload_len: (MAX_DESKTOP_ENCODED_BYTES + 1) as u32,
        chunk_index: 0,
        chunk_count: 1,
        payload: vec![0; 16],
    };
    assert!(reassembler.push(bad).is_err());
    assert_eq!(reassembler.retained_bytes(), 0);

    // Decoder baseline for a 1080p stream stays inside its budget.
    let mut decoder = FrameDecoder::new();
    let frame = desktop(1920, 1080, 0);
    let key = encode_keyframe(DisplayId(0), 0, 1920, 1080, &frame).expect("keyframe");
    decoder.decode(&key).expect("decode");
    let baseline = decoder.retained_baseline_bytes();
    println!("decoder baseline={baseline}B budget={DECODER_BASELINE_BUDGET_BYTES}B");
    assert!(baseline <= DECODER_BASELINE_BUDGET_BYTES);
    assert!(baseline >= frame.len(), "baseline must hold the frame");
}

fn temp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qfcore-perf-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp root");
    dir
}

fn start_server(devices: &[String]) -> ServerHandle {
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
    config.heartbeat_timeout = Duration::from_secs(30);
    Server::start_detached(config).expect("detached server")
}

fn spawn_agent(handle: &ServerHandle, root: PathBuf, device_id: String) {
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
    });
}

#[tokio::test]
async fn concurrent_session_stress() {
    let _guard = perf_lock().lock().await;
    let devices_n = env_usize("QFCORE_PERF_DEVICES", 8);
    let root = temp_root("stress");
    let devices: Vec<String> = (0..devices_n).map(|i| format!("dev-{i}")).collect();
    let handle = Arc::new(start_server(&devices));
    for device in &devices {
        spawn_agent(&handle, root.clone(), device.clone());
    }
    for _ in 0..1500 {
        if handle
            .list_devices()
            .iter()
            .filter(|d| d.online && !d.busy)
            .count()
            == devices_n
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let wall = Instant::now();
    let local = tokio::task::LocalSet::new();
    let handle_ref = &handle;
    let devices_ref = &devices;
    let mut open_samples = Vec::new();
    let mut frame_samples = Vec::new();
    let mut input_samples = Vec::new();
    let results = local
        .run_until(async move {
            let mut tasks = Vec::new();
            for device in devices_ref {
                let handle = Arc::clone(handle_ref);
                let device = device.clone();
                tasks.push(tokio::task::spawn_local(async move {
                    let (controller_side, server_side) =
                        Session::pair_memory(SessionConfig::default());
                    handle.serve_session(server_side);
                    let start = Instant::now();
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
                        Duration::from_secs(60),
                        controller.open_session(&device, ALL_CAPS),
                    )
                    .await
                    .expect("open within timeout")
                    .expect("open session");
                    let open_elapsed = start.elapsed();

                    let start = Instant::now();
                    tokio::time::timeout(
                        Duration::from_secs(60),
                        session.desktop.next_frame(&mut |_: &DecodedFrame| {}),
                    )
                    .await
                    .expect("frame within timeout")
                    .expect("frame");
                    let frame_elapsed = start.elapsed();

                    let start = Instant::now();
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
                        .await_receipt(seq, Duration::from_secs(30))
                        .await
                        .expect("input receipt");
                    let input_elapsed = start.elapsed();

                    session.close().await.expect("close session");
                    (open_elapsed, frame_elapsed, input_elapsed)
                }));
            }
            let mut out = Vec::new();
            for task in tasks {
                out.push(task.await.expect("device task"));
            }
            out
        })
        .await;
    for (open, frame, input) in results {
        open_samples.push(open);
        frame_samples.push(frame);
        input_samples.push(input);
    }
    println!(
        "concurrency: {devices_n} devices, wall={:?}",
        wall.elapsed()
    );
    report("session open", open_samples);
    report("first frame", frame_samples);
    report("input receipt", input_samples);

    for _ in 0..1500 {
        if handle.active_sessions() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(handle.active_sessions(), 0);
    let metrics = handle.metrics();
    assert_eq!(metrics.sessions_opened, metrics.sessions_closed);
    assert_eq!(metrics.sessions_opened as usize, devices_n);
}

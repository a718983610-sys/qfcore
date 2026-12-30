//! In-process end-to-end evidence (no UDP): detached server, agent
//! and controller connected by in-memory session pairs. Covers
//! registration, device list, session open + protocol handshake,
//! desktop frame decode, input landing in the agent mock, file
//! list/download/resume/upload, and the three rejections (offline,
//! unauthorized, outside-allowlist path).
//!
//! The QUIC variant at the bottom runs the identical
//! `exercise_flow` assertions over real QUIC loopback. It is
//! #[ignore]d by default (NOT_RUN where UDP is blocked, reported
//! ignored, never passed); CI sets QFCORE_REQUIRE_UDP=1 and runs
//! --include-ignored, where blocked UDP fails the test.

use std::path::{Path, PathBuf};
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

/// Input backend that records into shared state the test can read
/// while the agent task owns the agent.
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

fn temp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qfcore-e2e-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp root");
    dir
}

fn start_server() -> ServerHandle {
    start_server_mode(RelayMode::TerminatingDevCandidate)
}

fn start_server_mode(relay_mode: RelayMode) -> ServerHandle {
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
    config.relay_mode = relay_mode;
    Server::start_detached(config).expect("detached server")
}

async fn start_agent(
    handle: &ServerHandle,
    root: PathBuf,
) -> (SharedInput, MockClipboard, tokio::task::JoinHandle<()>) {
    start_agent_mode(handle, root, false).await
}

async fn start_agent_mode(
    handle: &ServerHandle,
    root: PathBuf,
    transparent_relay: bool,
) -> (SharedInput, MockClipboard, tokio::task::JoinHandle<()>) {
    let input = SharedInput::default();
    let input_clone = input.clone();
    let clipboard = MockClipboard::with_text("seed-clipboard");
    let clipboard_clone = clipboard.clone();
    let (agent_side, server_side) = Session::pair_memory(SessionConfig::default());
    handle.serve_session(server_side);
    let task = tokio::spawn(async move {
        let mut config = AgentConfig::new("127.0.0.1:9".parse().unwrap(), "Desk PC");
        config.device_id = "dev-1".into();
        config.fps = 30;
        config.transparent_relay = transparent_relay;
        config.heartbeat_interval = Duration::from_millis(200);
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
            clipboard_clone,
        )
        .expect("agent");
        let identity = AgentIdentity {
            device_key: qfcore_protocol::signature::test_device_signing_key(),
            issuer_verifying_key: SigningKey::from_bytes(&TEST_ISSUER_SEED).verifying_key(),
        };
        let _ = run_session(&mut agent, identity, agent_side).await;
    });
    // Wait until registered + online.
    for _ in 0..100 {
        if handle
            .list_devices()
            .iter()
            .any(|d| d.device_id == "dev-1" && d.online)
        {
            return (input, clipboard, task);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("agent did not come online");
}

async fn connect_controller(handle: &ServerHandle, account: &str) -> Controller {
    connect_controller_mode(handle, account, false).await
}

async fn connect_controller_mode(
    handle: &ServerHandle,
    account: &str,
    transparent_relay: bool,
) -> Controller {
    let (controller_side, server_side) = Session::pair_memory(SessionConfig::default());
    handle.serve_session(server_side);
    let mut controller = Controller::from_session(
        controller_side,
        ServerAuth {
            account_id: account.into(),
            credential: None,
            account_token: None,
        },
    )
    .await
    .expect("controller auth");
    controller.set_transparent_relay(transparent_relay);
    controller
}

fn payload() -> Vec<u8> {
    (0..100_000u32).map(|i| (i % 251) as u8).collect()
}

fn seed_files(root: &Path) {
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/data.bin"), payload()).unwrap();
    std::fs::write(root.join("note.txt"), b"hello").unwrap();
}

/// The full assertion flow, shared verbatim by the in-memory and
/// real-QUIC variants: device list, unauthorized/offline rejection,
/// session open + handshake, desktop keyframe + second frame, input
/// landing in the agent mock, file list/download/download-resume/
/// upload/upload-resume, outside-allowlist rejection, clean close.
async fn exercise_flow(
    handle: &ServerHandle,
    input: &SharedInput,
    clipboard: &MockClipboard,
    root: &Path,
    mut controller: Controller,
    mut bob: Controller,
    transparent_relay: bool,
) {
    let payload = payload();
    // Device list: alice sees dev-1 online; bob sees nothing.
    let devices = controller.list_devices().await.expect("list");
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].id, "dev-1");
    assert!(devices[0].online);
    assert!(bob.list_devices().await.expect("bob list").is_empty());

    // Unauthorized open is refused.
    let err = bob
        .open_session("dev-1", ALL_CAPS)
        .await
        .err()
        .expect("bob must be refused");
    assert_eq!(err.code(), "UNAUTHORIZED", "got {err}");

    // Offline / unknown device is refused.
    let err = controller
        .open_session("no-such-device", ALL_CAPS)
        .await
        .err()
        .expect("offline must be refused");
    assert_eq!(err.code(), "DEVICE_OFFLINE", "got {err}");

    // Open the real session (matchmake + offer + handshake).
    let mut session = tokio::time::timeout(
        Duration::from_secs(10),
        controller.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("open within timeout")
    .expect("open session");
    assert_eq!(session.granted_capabilities.len(), ALL_CAPS.len());

    // Desktop: first frame is a keyframe and decodes pixel-exact
    // dimensions; second frame follows (delta or keyframe).
    let mut frames: Vec<DecodedFrame> = Vec::new();
    let first = tokio::time::timeout(
        Duration::from_secs(10),
        session
            .desktop
            .next_frame(&mut |frame: &DecodedFrame| frames.push(frame.clone())),
    )
    .await
    .expect("frame within timeout")
    .expect("first frame");
    assert!(first.keyframe, "first frame must be a keyframe");
    assert_eq!((first.width, first.height), (320, 200));
    assert_eq!(first.bgra.len(), 320 * 200 * 4);
    session
        .send_first_frame_marker()
        .await
        .expect("first frame marker");
    let second = tokio::time::timeout(
        Duration::from_secs(10),
        session.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("second frame within timeout")
    .expect("second frame");
    assert!(second.seq > first.seq);

    // Input: pointer move + key land in the agent mock, in order.
    session
        .input
        .send_event(&InputEvent::PointerMove {
            display: DisplayId(0),
            logical: LogicalPoint { x: 10, y: 20 },
        })
        .await
        .expect("send move");
    session
        .input
        .send_event(&InputEvent::Key {
            code: 0x41,
            down: true,
        })
        .await
        .expect("send key");
    session
        .input
        .send_event(&InputEvent::Key {
            code: 0x41,
            down: false,
        })
        .await
        .expect("send key up");
    let mut landed = false;
    for _ in 0..100 {
        {
            let mock = input.0.lock().expect("input lock");
            if mock.events.len() >= 3 {
                assert!(matches!(
                    mock.events[0],
                    AgentInputEvent::MouseMove { x: 10, y: 20 }
                ));
                assert!(matches!(
                    mock.events[1],
                    AgentInputEvent::Key { down: true, .. }
                ));
                landed = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(landed, "input did not land in agent mock");

    // File list + download (hash-verified by the controller).
    let entries = session.file.list(".").await.expect("list root");
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert!(
        names.contains(&"note.txt") && names.contains(&"sub"),
        "{names:?}"
    );
    let mut state = DownloadState::new();
    let mut progress_calls = 0usize;
    let data = session
        .file
        .download("sub/data.bin", &mut state, &mut |_| progress_calls += 1)
        .await
        .expect("download");
    assert_eq!(data, payload);
    let manifest = state.manifest().expect("manifest retained").clone();
    let chunk_count = manifest.chunk_count();
    assert!(chunk_count > 1);
    assert_eq!(progress_calls, chunk_count as usize);

    // Download resume: seed chunk 0 as already confirmed; only the
    // missing chunks cross the wire (progress call count proves it).
    let first_chunk = payload[..32_768].to_vec();
    let mut resumed_state =
        DownloadState::seed_partial(manifest, session.generation, &[(0, first_chunk)])
            .expect("seed partial");
    let mut resume_progress = 0usize;
    let data = tokio::time::timeout(
        Duration::from_secs(10),
        session
            .file
            .download("sub/data.bin", &mut resumed_state, &mut |_| {
                resume_progress += 1
            }),
    )
    .await
    .expect("resumed download within timeout")
    .expect("resumed download");
    assert_eq!(data, payload);
    assert_eq!(resume_progress, (chunk_count - 1) as usize);

    // Upload with hash verification on the agent side.
    let upload_data: Vec<u8> = (0..70_000u32).map(|i| (255 - (i % 256)) as u8).collect();
    tokio::time::timeout(
        Duration::from_secs(10),
        session
            .file
            .upload_with_id("sub", "up.bin", upload_data.clone(), [9u8; 16], &mut |_| {}),
    )
    .await
    .expect("upload within timeout")
    .expect("upload");
    assert_eq!(std::fs::read(root.join("sub/up.bin")).unwrap(), upload_data);
    // B-15: re-presenting the identical completed transfer is
    // idempotent (lost-ack safe); the id still cannot re-bind to
    // different data (agent tombstone test covers that).
    tokio::time::timeout(
        Duration::from_secs(10),
        session
            .file
            .upload_with_id("sub", "up.bin", upload_data.clone(), [9u8; 16], &mut |_| {}),
    )
    .await
    .expect("upload re-present within timeout")
    .expect("identical completed transfer re-present is idempotent");

    // Outside-allowlist paths are refused (traversal + absolute).
    let mut state = DownloadState::new();
    let err = match session
        .file
        .download("../outside.txt", &mut state, &mut |_| {})
        .await
    {
        Ok(_) => panic!("traversal must be refused"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("PATH_") || err.code() == "POLICY_DENIED",
        "got {err}"
    );
    let err = match session.file.list("/etc").await {
        Ok(_) => panic!("absolute path must be refused"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("PATH_") || err.code() == "POLICY_DENIED",
        "got {err}"
    );

    // Clipboard (P1-06): read seeded text, write new text (agent
    // mock proves it landed), reserved format and oversize are
    // explicit refusals with distinct codes.
    let text = session.clipboard_get_text().await.expect("clipboard get");
    assert_eq!(text, "seed-clipboard");
    session
        .clipboard_set_text("from-controller")
        .await
        .expect("clipboard set");
    assert_eq!(clipboard.text(), "from-controller");
    assert_eq!(
        session
            .clipboard_get_text()
            .await
            .expect("clipboard re-get"),
        "from-controller"
    );
    // Image (PNG) and file-list cross-end round trips, same
    // clipboard.read/write capabilities as text.
    let mut png = qfcore_session::wire::PNG_SIGNATURE.to_vec();
    png.extend_from_slice(&[1, 2, 3, 4]);
    session
        .clipboard_set_image(&png)
        .await
        .expect("clipboard image set");
    assert_eq!(clipboard.image().as_deref(), Some(png.as_slice()));
    assert_eq!(session.clipboard_get_image().await.expect("image get"), png);
    let paths = vec!["C:\\Users\\a\\x.txt".to_string(), "/tmp/y".to_string()];
    session
        .clipboard_set_file_list(&paths)
        .await
        .expect("clipboard file list set");
    assert_eq!(clipboard.files().as_deref(), Some(paths.as_slice()));
    assert_eq!(
        session
            .clipboard_get_file_list()
            .await
            .expect("file list get"),
        paths
    );
    // Non-PNG image payload refused by the agent, clipboard kept.
    let err = session
        .file
        .clipboard_set_format(2, b"not a png at all")
        .await
        .expect_err("non-PNG image must be refused");
    assert_eq!(err.code(), "MALFORMED_FRAME", "got {err}");
    assert_eq!(clipboard.files().as_deref(), Some(paths.as_slice()));
    // Unknown format explicitly refused.
    let err = session
        .file
        .clipboard_get_format(9)
        .await
        .expect_err("unknown format must be refused");
    assert_eq!(err.code(), "CLIPBOARD_FORMAT_UNSUPPORTED", "got {err}");
    let oversize = vec![b'a'; qfcore_session::wire::CLIPBOARD_TEXT_MAX_BYTES + 1];
    let err = session
        .file
        .clipboard_set_format(1, &oversize)
        .await
        .expect_err("oversize clipboard write must be refused by the agent");
    assert_eq!(err.code(), "FRAME_TOO_LARGE", "got {err}");
    assert_eq!(
        clipboard.text(),
        "from-controller",
        "refused write must not land"
    );
    // Controller-side pre-check refuses over-cap text locally.
    let err = session
        .clipboard_set_text(&"a".repeat(qfcore_session::wire::CLIPBOARD_TEXT_MAX_BYTES + 1))
        .await
        .expect_err("local oversize pre-check");
    assert_eq!(err.code(), "INVALID_INPUT", "got {err}"); // B-12 local input family

    // Clean close frees the device.
    tokio::time::timeout(Duration::from_secs(10), session.close())
        .await
        .expect("close within timeout")
        .expect("close session");
    // A caller may close the connection immediately after the close
    // future resolves. The terminal decision must already be delivered.
    controller.close();
    for _ in 0..100 {
        if handle.active_sessions() == 0 && !handle.list_devices()[0].busy {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(handle.active_sessions(), 0);
    assert!(!handle.list_devices()[0].busy);

    // Clipboard directions are independent capabilities: a
    // read-only session cannot write, a write-only session
    // cannot read; both refusals are POLICY_DENIED (B-14:
    // capability missing is §8 policy, not identity).
    // Fresh controller connections: the previous session's
    // SESSION_CLOSED notice is still queued on the old control
    // channel and must not poison the next open.
    let mut alice2 = connect_controller_mode(handle, "alice", transparent_relay).await;
    let mut read_only = tokio::time::timeout(
        Duration::from_secs(10),
        alice2.open_session("dev-1", &[Capability::ClipboardRead]),
    )
    .await
    .expect("read-only open within timeout")
    .expect("read-only open");
    assert_eq!(
        read_only.clipboard_get_text().await.expect("read-only get"),
        "from-controller"
    );
    let err = read_only
        .clipboard_set_text("must-not-land")
        .await
        .expect_err("read-only session must not write clipboard");
    assert_eq!(err.code(), "POLICY_DENIED", "got {err}");
    assert_eq!(clipboard.text(), "from-controller");
    read_only.close().await.expect("read-only close");
    for _ in 0..100 {
        if handle.active_sessions() == 0 && !handle.list_devices()[0].busy {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let mut alice3 = connect_controller_mode(handle, "alice", transparent_relay).await;
    let mut write_only = tokio::time::timeout(
        Duration::from_secs(10),
        alice3.open_session("dev-1", &[Capability::ClipboardWrite]),
    )
    .await
    .expect("write-only open within timeout")
    .expect("write-only open");
    let err = write_only
        .clipboard_get_text()
        .await
        .expect_err("write-only session must not read clipboard");
    assert_eq!(err.code(), "POLICY_DENIED", "got {err}");
    write_only
        .clipboard_set_text("write-only-ok")
        .await
        .expect("write-only set");
    assert_eq!(clipboard.text(), "write-only-ok");
    write_only.close().await.expect("write-only close");
    for _ in 0..100 {
        if handle.active_sessions() == 0 && !handle.list_devices()[0].busy {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Audio (P1-07): independent `audio.listen` capability.
    // A session without it is refused POLICY_DENIED at the agent
    // gate; with it, 20 ms PCM frames stream in seq order;
    // reserved Opus format is refused explicitly.
    let mut alice4 = connect_controller_mode(handle, "alice", transparent_relay).await;
    let mut no_audio = tokio::time::timeout(
        Duration::from_secs(10),
        alice4.open_session("dev-1", &[Capability::ViewDesktop]),
    )
    .await
    .expect("no-audio open within timeout")
    .expect("no-audio open");
    let err = tokio::time::timeout(
        Duration::from_secs(10),
        no_audio.desktop.start_audio_default(),
    )
    .await
    .expect("no-audio start within timeout")
    .expect_err("session without audio.listen must not start audio");
    assert_eq!(err.code(), "POLICY_DENIED", "got {err}");
    no_audio.close().await.expect("no-audio close");
    for _ in 0..100 {
        if handle.active_sessions() == 0 && !handle.list_devices()[0].busy {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let mut alice5 = connect_controller_mode(handle, "alice", transparent_relay).await;
    let mut audio = tokio::time::timeout(
        Duration::from_secs(10),
        alice5.open_session("dev-1", &[Capability::ViewDesktop, Capability::AudioListen]),
    )
    .await
    .expect("audio open within timeout")
    .expect("audio open");
    let err = tokio::time::timeout(
        Duration::from_secs(10),
        audio
            .desktop
            .start_audio_raw(qfcore_session::wire::AudioConfig {
                format: qfcore_session::wire::audio_format::OPUS,
                sample_rate: 48_000,
                channels: 2,
            }),
    )
    .await
    .expect("opus start within timeout")
    .expect_err("reserved Opus format must be refused");
    assert_eq!(err.code(), "AUDIO_FORMAT_UNSUPPORTED", "got {err}");
    let running =
        tokio::time::timeout(Duration::from_secs(10), audio.desktop.start_audio_default())
            .await
            .expect("audio start within timeout")
            .expect("audio start");
    assert_eq!(running.sample_rate, 48_000);
    assert_eq!(running.channels, 2);
    let mut last_seq: Option<u64> = None;
    for _ in 0..5 {
        let frame = tokio::time::timeout(Duration::from_secs(10), audio.next_audio_frame())
            .await
            .expect("audio frame within timeout")
            .expect("audio frame");
        assert_eq!(frame.pcm.len(), 3840, "20 ms 48 kHz stereo s16le");
        assert_eq!(frame.timestamp_ms, frame.seq * 20);
        if let Some(last) = last_seq {
            assert_eq!(frame.seq, last + 1, "audio seq in order");
        }
        last_seq = Some(frame.seq);
    }
    audio.stop_audio().await.expect("audio stop");
    audio.close().await.expect("audio close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_to_end_in_process() {
    let root = temp_root("main");
    seed_files(&root);
    let handle = start_server();
    let (input, clipboard, agent_task) = start_agent(&handle, root.clone()).await;
    let controller = connect_controller(&handle, "alice").await;
    let bob = connect_controller(&handle, "bob").await;
    exercise_flow(&handle, &input, &clipboard, &root, controller, bob, false).await;
    agent_task.abort();
    handle.shutdown();
}

/// Stage 3: identical `exercise_flow` with server in
/// `RelayMode::Transparent` and both endpoints sealing. The relay
/// forwards only QFTE envelopes (plaintext would be dropped by
/// the gate and the flow would stall), so a green flow proves
/// bound key exchange + seal/open on desktop/input/file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_to_end_transparent_relay_in_process() {
    let root = temp_root("transparent");
    seed_files(&root);
    let handle = start_server_mode(RelayMode::Transparent);
    let (input, clipboard, agent_task) = start_agent_mode(&handle, root.clone(), true).await;
    let controller = connect_controller_mode(&handle, "alice", true).await;
    let bob = connect_controller(&handle, "bob").await;
    exercise_flow(&handle, &input, &clipboard, &root, controller, bob, true).await;
    agent_task.abort();
    handle.shutdown();
}

/// Mismatch fails closed: server transparent + controller sealing
/// but agent not opted in => the agent answers OFFER with
/// REJECT/`REJECT_MODE_MISMATCH`. The refusal must arrive before
/// the 10s exchange deadline (a timeout would be the silent
/// black hole this gate forbids) and no input is injected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transparent_mismatch_fails_closed() {
    let root = temp_root("transparent-mismatch");
    seed_files(&root);
    let handle = start_server_mode(RelayMode::Transparent);
    let (input, _clipboard, agent_task) = start_agent_mode(&handle, root.clone(), false).await;
    let mut controller = connect_controller_mode(&handle, "alice", true).await;
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        controller.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("REJECT must arrive before the 10s exchange timeout");
    let err = match result {
        Ok(_) => panic!("mismatched transparent mode must refuse"),
        Err(err) => err,
    };
    let text = err.to_string();
    let reason = qfcore_session::transparent::key_exchange::REJECT_MODE_MISMATCH;
    assert!(
        text.contains(&format!("transparent key exchange rejected ({reason})")),
        "expected explicit REJECT_MODE_MISMATCH, got {text}"
    );
    assert!(
        !text.contains("timed out"),
        "mismatch must not be a silent exchange timeout: {text}"
    );
    assert_eq!(input.key_downs(), 0, "plaintext must not be injected");
    agent_task.abort();
    handle.shutdown();
}

/// Old terminating controller against a transparent server.
/// Plaintext input is not forwarded and the session closes with
/// `relay_mode_mismatch` — not a hang, and not a plaintext session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminating_controller_plaintext_is_relay_mode_mismatch() {
    let root = temp_root("terminating-controller");
    let handle = start_server_mode(RelayMode::Transparent);
    let (input, _clipboard, agent_task) = start_agent_mode(&handle, root, false).await;
    let mut controller = connect_controller_mode(&handle, "alice", false).await;
    let mut session = tokio::time::timeout(
        Duration::from_secs(5),
        controller.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("open resolves")
    .expect("terminating peers still complete matchmaking");
    let sent = session
        .input
        .send_event(&InputEvent::Key {
            code: 0x41,
            down: true,
        })
        .await;
    if let Ok(seq) = sent {
        let receipt = session
            .input
            .await_receipt(seq, Duration::from_secs(2))
            .await;
        let executed = matches!(receipt, Ok(ref r) if r.executed);
        assert!(
            !executed,
            "plaintext input must not be confirmed executed: {receipt:?}"
        );
    }
    assert_eq!(input.key_downs(), 0, "relay must not forward plaintext");
    let reason = session
        .recv_closed_notice(Duration::from_secs(5))
        .await
        .expect("session must close with an explicit notice");
    assert_eq!(reason, "relay_mode_mismatch");
    assert_eq!(handle.active_sessions(), 0);
    agent_task.abort();
    handle.shutdown();
}

/// Sealing agent, terminating controller, transparent server:
/// the old controller never offers a key, its plaintext is not
/// delivered, and the close reason is still `relay_mode_mismatch`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sealing_agent_rejects_terminating_controller_plaintext() {
    let root = temp_root("sealing-agent-old-controller");
    let handle = start_server_mode(RelayMode::Transparent);
    let (input, _clipboard, agent_task) = start_agent_mode(&handle, root, true).await;
    let mut controller = connect_controller_mode(&handle, "alice", false).await;
    let mut session = tokio::time::timeout(
        Duration::from_secs(5),
        controller.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("open resolves")
    .expect("matchmaking completes before any data frame");
    let sent = session
        .input
        .send_event(&InputEvent::Key {
            code: 0x41,
            down: true,
        })
        .await;
    if let Ok(seq) = sent {
        let receipt = session
            .input
            .await_receipt(seq, Duration::from_secs(2))
            .await;
        assert!(
            !matches!(receipt, Ok(ref r) if r.executed),
            "plaintext must not execute on the sealing agent: {receipt:?}"
        );
    }
    assert_eq!(input.key_downs(), 0, "relay must not forward plaintext");
    let reason = session
        .recv_closed_notice(Duration::from_secs(5))
        .await
        .expect("session must close with an explicit notice");
    assert_eq!(reason, "relay_mode_mismatch");
    assert_eq!(handle.active_sessions(), 0);
    agent_task.abort();
    handle.shutdown();
}

/// Gate 8 rehearsal. The only switch is config: product key
/// `transparent_relay` for the endpoints, and the server binary's
/// `--transparent-relay` flag (mapped here the same way: true →
/// `RelayMode::Transparent`, false → terminating). There is no
/// live setter. Applying the flipped config means stopping the
/// process and starting another. In-flight work must end on that
/// stop and must not resume as plaintext on the new server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rollback_config_restart_in_flight_fails_closed() {
    let on = qfcore_protocol::product::ProductConfig::parse_file("transparent_relay = true\n")
        .expect("opt-in config");
    let off = qfcore_protocol::product::ProductConfig::parse_file("transparent_relay = false\n")
        .expect("rollback config");
    let absent = qfcore_protocol::product::ProductConfig::parse_file("fps = 30\n")
        .expect("config without the key");
    assert!(on.transparent_relay);
    assert!(!off.transparent_relay);
    assert!(!absent.transparent_relay, "absent key stays terminating");

    let root = temp_root("rollback");
    let handle = start_server_mode(relay_mode_from_opt_in(on.transparent_relay));
    let (input, _clipboard, agent_task) =
        start_agent_mode(&handle, root.clone(), on.transparent_relay).await;
    let mut controller = connect_controller_mode(&handle, "alice", on.transparent_relay).await;
    let mut session = tokio::time::timeout(
        Duration::from_secs(5),
        controller.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("open resolves")
    .expect("transparent session opens");
    session
        .input
        .send_event(&InputEvent::Key {
            code: 0x41,
            down: true,
        })
        .await
        .expect("sealed key enqueued");
    for _ in 0..100 {
        if input.key_downs() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(input.key_downs(), 1, "in-flight sealed input landed");
    let old_session = session.session_id;
    let old_token = session.recovery_token;

    // Config file now says terminating. The running server does
    // not re-read it; the operational apply step is process stop.
    handle.shutdown();
    let continued = session
        .input
        .send_event(&InputEvent::Key {
            code: 0x42,
            down: true,
        })
        .await;
    if let Ok(seq) = continued {
        let receipt = session
            .input
            .await_receipt(seq, Duration::from_secs(1))
            .await;
        assert!(
            !matches!(receipt, Ok(ref r) if r.executed),
            "in-flight session must not keep executing after stop: {receipt:?}"
        );
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        input.key_downs(),
        1,
        "no further input after the transparent process stops"
    );
    assert_eq!(
        handle.active_sessions(),
        0,
        "stopped server holds no session"
    );
    let closed = session
        .recv_closed_notice(Duration::from_secs(5))
        .await
        .expect("in-flight session must receive a close notice");
    assert_eq!(
        closed, "server_shutdown",
        "stop must fail the in-flight session closed, got {closed}"
    );
    agent_task.abort();

    // New process, config flipped off. The old session is not a
    // plaintext session on this server.
    let handle2 = start_server_mode(relay_mode_from_opt_in(off.transparent_relay));
    let mut recovered = connect_controller_mode(&handle2, "alice", off.transparent_relay).await;
    let resume = recovered.recover_session(old_session, old_token).await;
    let resume_err = match resume {
        Ok(_) => panic!("old session must not resume"),
        Err(err) => err,
    };
    let resume_text = resume_err.to_string();
    assert_eq!(resume_err.code(), "RECOVERY_DENIED", "{resume_text}");
    assert!(resume_text.contains("closed or unknown"), "{resume_text}");

    let root2 = temp_root("rollback-after");
    let (_input2, _clipboard, agent2) =
        start_agent_mode(&handle2, root2, off.transparent_relay).await;
    let mut still_sealing = connect_controller_mode(&handle2, "alice", true).await;
    let refused = tokio::time::timeout(
        Duration::from_secs(5),
        still_sealing.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("REJECT before exchange timeout");
    let refused = match refused {
        Ok(_) => panic!("endpoint that stayed sealing must be refused"),
        Err(err) => err,
    };
    let refused_text = refused.to_string();
    let reason = qfcore_session::transparent::key_exchange::REJECT_MODE_MISMATCH;
    assert!(
        refused_text.contains(&format!("transparent key exchange rejected ({reason})")),
        "{refused_text}"
    );
    for _ in 0..100 {
        if handle2.active_sessions() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        handle2.active_sessions(),
        0,
        "rejected open must not leave a session"
    );
    agent2.abort();
    handle2.shutdown();

    // The flipped config is applied by starting a new process, not
    // by reusing the connection that just refused a sealing peer.
    let handle3 = start_server_mode(relay_mode_from_opt_in(off.transparent_relay));
    let root3 = temp_root("rollback-terminating");
    let (input3, _clipboard, agent3) =
        start_agent_mode(&handle3, root3, off.transparent_relay).await;
    let mut flipped = connect_controller_mode(&handle3, "alice", off.transparent_relay).await;
    let mut fresh = tokio::time::timeout(
        Duration::from_secs(5),
        flipped.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("open resolves")
    .expect("terminating config opens a new session");
    assert_ne!(fresh.session_id, old_session);
    // Same order as `exercise_flow`: a desktop frame is the signal
    // that the agent has finished authorizing the session. Input
    // sent before that poll is refused AUTH_REQUIRED.
    let mut frames: Vec<DecodedFrame> = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        fresh
            .desktop
            .next_frame(&mut |frame: &DecodedFrame| frames.push(frame.clone())),
    )
    .await
    .expect("frame within timeout")
    .expect("first frame");
    let seq = fresh
        .input
        .send_event(&InputEvent::Key {
            code: 0x43,
            down: true,
        })
        .await
        .expect("terminating key enqueued");
    let receipt = fresh.input.await_receipt(seq, Duration::from_secs(3)).await;
    assert!(
        matches!(receipt, Ok(ref r) if r.executed) && input3.key_downs() == 1,
        "new session after the config flip is terminating and delivers input; receipt={receipt:?} keys={}",
        input3.key_downs()
    );
    agent3.abort();
    handle3.shutdown();
}

fn relay_mode_from_opt_in(enabled: bool) -> RelayMode {
    if enabled {
        RelayMode::Transparent
    } else {
        RelayMode::TerminatingDevCandidate
    }
}

async fn udp_available() -> bool {
    let Ok(sock) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
        return false;
    };
    sock.send_to(b"qfcore-udp-probe", "127.0.0.1:9")
        .await
        .is_ok()
}

/// Identical `exercise_flow` over real QUIC loopback.
/// #[ignore]d by default (NOT_RUN where UDP is blocked); CI sets
/// QFCORE_REQUIRE_UDP=1 and --include-ignored, where blocked UDP
/// fails instead of skipping.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn end_to_end_quic_loopback() {
    quic_flow(false).await;
}

/// Stage 3 over real QUIC loopback: transparent server + sealing
/// endpoints, identical assertions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn end_to_end_quic_transparent_relay() {
    quic_flow(true).await;
}

async fn quic_flow(transparent_relay: bool) {
    if !udp_available().await {
        panic!(
            "NOT_RUN: UDP send blocked in this environment; \
             QFCORE_REQUIRE_UDP={:?} - QUIC e2e is #[ignore]d by default \
             and must really run in CI",
            std::env::var("QFCORE_REQUIRE_UDP").ok()
        );
    }
    let root = temp_root(if transparent_relay {
        "quic-transparent"
    } else {
        "quic"
    });
    seed_files(&root);

    let tls = TestTls::generate().expect("test tls");
    let (cert, key) = tls.to_parts();
    let server_tls = TestTls::from_parts(cert.clone(), key.clone()).expect("server tls");
    let agent_tls = TestTls::from_parts(cert.clone(), key.clone()).expect("agent tls");
    let tls = TestTls::from_parts(cert, key).expect("controller tls");
    let mut authorizer = AllowlistAuthorizer::new();
    authorizer.allow("alice", "dev-1", ALL_CAPS);
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        server_tls,
        SigningKey::from_bytes(&TEST_ISSUER_SEED),
        Arc::new(authorizer),
    );
    config.allow_dev_self_assert = true; // A1-1 dev self-assert opt-in (debug, unpinned)
    config.heartbeat_timeout = Duration::from_secs(10);
    if transparent_relay {
        config.relay_mode = RelayMode::Transparent;
    }
    let handle = Server::start(config).expect("server start");
    let addr = handle.local_addr();

    let input = SharedInput::default();
    let input_clone = input.clone();
    let clipboard = MockClipboard::with_text("seed-clipboard");
    let clipboard_clone = clipboard.clone();
    let agent_root = root.clone();
    let agent_task = tokio::spawn(async move {
        let mut config = AgentConfig::new(addr, "Desk PC");
        config.device_id = "dev-1".into();
        config.transparent_relay = transparent_relay;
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
            clipboard_clone,
        )
        .expect("agent");
        let identity = AgentIdentity {
            device_key: qfcore_protocol::signature::test_device_signing_key(),
            issuer_verifying_key: SigningKey::from_bytes(&TEST_ISSUER_SEED).verifying_key(),
        };
        let _ = qfcore_agent::run_client(&mut agent, identity, &agent_tls).await;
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
    controller.set_transparent_relay(transparent_relay);
    let bob = Controller::connect(
        addr,
        &tls,
        ServerAuth {
            account_id: "bob".into(),
            credential: None,
            account_token: None,
        },
    )
    .await
    .expect("bob connect");
    exercise_flow(
        &handle,
        &input,
        &clipboard,
        &root,
        controller,
        bob,
        transparent_relay,
    )
    .await;
    agent_task.abort();
    handle.shutdown();
}

/// P1-04: a >=16 MiB file streams up (pipelined window + batched
/// selective ACKs) and back down (streaming to disk) over the
/// in-memory transport, byte-exact both ways. Missing-only resume
/// counting is proven in the controller window unit tests; a
/// finished transfer id is tombstoned (B-06) and re-presenting
/// it is refused — re-upload uses a fresh id.
#[tokio::test]
async fn big_file_streaming_round_trip_and_resume() {
    let root = temp_root("bigfile-agent");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    let handle = start_server();
    let (_input, _clipboard, agent_task) = start_agent(&handle, root.clone()).await;
    let mut controller = connect_controller(&handle, "alice").await;
    let mut session = controller
        .open_session("dev-1", ALL_CAPS)
        .await
        .expect("open session");

    // 16 MiB + a partial tail chunk, deterministic pattern.
    let local_dir = temp_root("bigfile-local");
    let local_src = local_dir.join("big.bin");
    let size = 16 * 1024 * 1024 + 12_345usize;
    let data: Vec<u8> = (0..size)
        .map(|i| ((i * 31 + (i >> 13)) % 251) as u8)
        .collect();
    std::fs::write(&local_src, &data).unwrap();
    let total_chunks = size.div_ceil(32_768) as u32;

    let mut reports = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(60),
        session
            .file
            .upload_file_with_id(&local_src, "sub", [42u8; 16], &mut |p| {
                reports.push((p.confirmed_chunks, p.confirmed_bytes))
            }),
    )
    .await
    .expect("big upload within timeout")
    .expect("big upload");
    assert_eq!(
        std::fs::read(root.join("sub/big.bin")).unwrap(),
        data,
        "agent copy byte-exact"
    );
    // Batched ACKs: far fewer progress reports than chunks, final
    // report complete.
    assert!(
        reports.len() < (total_chunks / 4) as usize,
        "ACK batching: {} reports for {total_chunks} chunks",
        reports.len()
    );
    assert_eq!(reports.last(), Some(&(total_chunks, size as u64)));

    // Idempotent re-begin is bound to the original destination. The
    // same finished id + manifest presented for another directory
    // must be refused, not answer "missing = []" for a file that was
    // never written there.
    let other_dir = root.join("other");
    std::fs::create_dir_all(&other_dir).unwrap();
    let wrong_dest = tokio::time::timeout(
        Duration::from_secs(60),
        session
            .file
            .upload_file_with_id(&local_src, "other", [42u8; 16], &mut |_| {}),
    )
    .await
    .expect("wrong-destination replay within timeout")
    .expect_err("finished transfer id must not report success in another directory");
    assert_eq!(wrong_dest.code(), "FILE_TRANSFER_STATE", "got {wrong_dest}");
    assert!(
        !other_dir.join("big.bin").exists(),
        "wrong-directory replay must not create a file"
    );

    // B-15: re-presenting the identical finished transfer is
    // idempotent, and a fresh id lands byte-exact again.
    tokio::time::timeout(
        Duration::from_secs(60),
        session
            .file
            .upload_file_with_id(&local_src, "sub", [42u8; 16], &mut |_| {}),
    )
    .await
    .expect("re-present within timeout")
    .expect("identical finished transfer re-present is idempotent");
    let mut resume_reports = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(60),
        session
            .file
            .upload_file_with_id(&local_src, "sub", [43u8; 16], &mut |p| {
                resume_reports.push((p.confirmed_chunks, p.confirmed_bytes))
            }),
    )
    .await
    .expect("resume upload within timeout")
    .expect("resume upload");
    assert_eq!(resume_reports.last(), Some(&(total_chunks, size as u64)));
    assert_eq!(
        std::fs::read(root.join("sub/big.bin")).unwrap(),
        data,
        "re-upload byte-exact"
    );

    // Streaming download back to a differently-named local file.
    let local_dst = local_dir.join("downloaded.bin");
    // Existing same-named-as-remote file is unrelated to this local
    // destination and must survive the download untouched.
    std::fs::write(local_dir.join("big.bin"), b"unrelated-local-file").unwrap();
    let mut state = DownloadState::new();
    tokio::time::timeout(
        Duration::from_secs(60),
        session
            .file
            .download_to_file("sub/big.bin", &local_dst, &mut state, &mut |_| {}),
    )
    .await
    .expect("big download within timeout")
    .expect("big download");
    assert_eq!(std::fs::read(&local_dst).unwrap(), data);
    assert_eq!(
        std::fs::read(local_dir.join("big.bin")).unwrap(),
        b"unrelated-local-file",
        "download to a custom local name must not clobber the remote-name peer"
    );

    session.close().await.expect("close session");
    agent_task.abort();
    handle.shutdown();
}

// Control and desktop delivery are independent. A recovery keyframe
// request can still be in flight after the controller has received
// SESSION_CLOSED. Repeatedly reuse the same agent connection under load.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quick_reopen_same_agent() {
    let root = temp_root("quick-reopen");
    let handle = start_server_mode(RelayMode::Transparent);
    let (_, _, agent_task) = start_agent_mode(&handle, root.clone(), true).await;
    let rounds = if std::env::var_os("QFCORE_STRESS_REOPEN").is_some() {
        40
    } else {
        6
    };
    for round in 0..rounds {
        let mut controller = connect_controller_mode(&handle, "alice", true).await;
        let mut session = tokio::time::timeout(
            Duration::from_secs(10),
            controller.open_session("dev-1", &[Capability::ViewDesktop]),
        )
        .await
        .expect("timely open")
        .unwrap_or_else(|e| panic!("open #{round}: {e:?}"));
        let err = tokio::time::timeout(
            Duration::from_secs(10),
            session.desktop.start_audio_default(),
        )
        .await
        .expect("timely refusal")
        .expect_err("audio must be denied");
        assert_eq!(err.code(), "POLICY_DENIED");
        for _ in 0..3 {
            session.desktop.request_keyframe().await.expect("keyframe");
        }
        session.close().await.expect("clean close");
        tokio::time::timeout(Duration::from_secs(2), async {
            while handle.active_sessions() != 0 || handle.list_devices()[0].busy {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("device released");
        assert!(!agent_task.is_finished(), "agent left after round {round}");
    }
    agent_task.abort();
    handle.shutdown();
}

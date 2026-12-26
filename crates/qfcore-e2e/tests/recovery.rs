//! P0-11 recovery end-to-end (in-memory transport): controller
//! transport loss retains the session; re-authenticated recovery
//! on a fresh connection continues the SAME session_id at
//! generation+1 exactly once; duplicate/wrong tokens never
//! advance it again; unconfirmed input is dropped, never
//! replayed; after a clean close the id is tombstoned and
//! recovery is refused SESSION_EXPIRED.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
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
use qfcore_controller::{Controller, DownloadState, InputEvent, ServerAuth};
use qfcore_protocol::credential::TEST_ISSUER_SEED;
use qfcore_protocol::file_transfer::Manifest;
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

async fn start() -> (
    ServerHandle,
    SharedInput,
    tokio::task::JoinHandle<()>,
    PathBuf,
) {
    static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!(
        "qfcore-recover-{}-{}",
        std::process::id(),
        NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("temp root");
    std::fs::write(root.join("note.txt"), b"hello").unwrap();
    let resume_data: Vec<u8> = (0..100_000usize)
        .map(|i| ((i * 37 + (i >> 5)) % 251) as u8)
        .collect();
    std::fs::write(root.join("resume.bin"), &resume_data).unwrap();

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

    let input = SharedInput::default();
    let input_clone = input.clone();
    let agent_root = root.clone();
    let (agent_side, server_side) = Session::pair_memory(SessionConfig::default());
    handle.serve_session(server_side);
    let task = tokio::spawn(async move {
        let mut config = AgentConfig::new("127.0.0.1:9".parse().unwrap(), "Desk PC");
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
            input_clone,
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
        let _ = run_session(&mut agent, identity, agent_side).await;
    });
    for _ in 0..100 {
        if handle
            .list_devices()
            .iter()
            .any(|d| d.device_id == "dev-1" && d.online)
        {
            return (handle, input, task, root);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("agent did not come online");
}

async fn connect(handle: &ServerHandle) -> Controller {
    let (controller_side, server_side) = Session::pair_memory(SessionConfig::default());
    handle.serve_session(server_side);
    Controller::from_session(
        controller_side,
        ServerAuth {
            account_id: "alice".into(),
            credential: None,
            account_token: None,
        },
    )
    .await
    .expect("controller auth")
}

async fn wait_until<F: Fn() -> bool>(what: &str, f: F) {
    for _ in 0..250 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_loss_recovery_generation_exactly_one() {
    let (handle, input, agent_task, _root) = start().await;
    let mut controller = connect(&handle).await;
    let mut session = tokio::time::timeout(
        Duration::from_secs(10),
        controller.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("open within timeout")
    .expect("open session");
    assert_eq!(session.generation, 1);
    let session_id = session.session_id;

    // Frame + a held key (unconfirmed state at transport loss).
    let first = tokio::time::timeout(
        Duration::from_secs(10),
        session.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("frame within timeout")
    .expect("first frame");
    assert!(first.keyframe);
    session.send_first_frame_marker().await.expect("marker");
    session
        .input
        .send_event(&InputEvent::Key {
            code: 0x41,
            down: true,
        })
        .await
        .expect("key down");
    wait_until("key landed", || input.key_downs() == 1).await;
    assert!(!input.pressed_empty());

    // Abrupt transport loss: no SESSION_CLOSE, connection dropped.
    let (lost_id, token) = session.into_recovery();
    assert_eq!(lost_id, session_id);
    controller.close();

    // Agent releases the held key; session retained (busy), not closed.
    wait_until("keys released at transport loss", || input.pressed_empty()).await;
    wait_until("session retained busy", || {
        handle.active_sessions() == 1 && handle.list_devices()[0].busy
    })
    .await;

    // Wrong token on a fresh authenticated connection: refused,
    // generation does not advance. (Poll: parking is async; while
    // the relay drains the answer is RECOVERY_DENIED.)
    let mut controller2 = connect(&handle).await;
    let mut wrong_code = String::new();
    for _ in 0..250 {
        match controller2.recover_session(session_id, [0xee; 16]).await {
            Ok(_) => panic!("wrong token must be refused"),
            Err(e) => {
                wrong_code = e.code().to_string();
                if wrong_code == "RECOVERY_DENIED" {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(wrong_code, "RECOVERY_DENIED"); // B-08

    // Correct token: same session_id, generation exactly 2, fresh
    // token, full handshake, keyframe first.
    let mut recovered = tokio::time::timeout(
        Duration::from_secs(10),
        controller2.recover_session(session_id, token),
    )
    .await
    .expect("recover within timeout")
    .expect("recover session");
    assert_eq!(recovered.session_id, session_id);
    assert_eq!(recovered.generation, 2);
    assert_ne!(recovered.recovery_token, token);
    let frame = tokio::time::timeout(
        Duration::from_secs(10),
        recovered.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("frame within timeout")
    .expect("recovered frame");
    assert!(frame.keyframe, "recovery starts with a keyframe");
    recovered.send_first_frame_marker().await.expect("marker");

    // Unconfirmed input was never replayed: still exactly one
    // key-down, nothing pressed.
    assert_eq!(input.key_downs(), 1);
    assert!(input.pressed_empty());

    // Duplicate recovery with the consumed token on another
    // connection must not advance the generation again. The
    // connection that recovered replays the same RECOVER_OK
    // (consumed_recovery_token_resend_is_idempotent).
    let mut controller3 = connect(&handle).await;
    let err = controller3
        .recover_session(session_id, token)
        .await
        .err()
        .expect("duplicate recovery must be refused");
    assert_eq!(err.code(), "RECOVERY_DENIED", "got {err}"); // B-09 consumed token is terminal, not retryable busy
    controller3.close();

    // Recovered session is fully usable: input (fresh seq space)
    // and files.
    recovered
        .input
        .send_event(&InputEvent::Key {
            code: 0x42,
            down: true,
        })
        .await
        .expect("key after recovery");
    wait_until("key after recovery landed", || input.key_downs() == 2).await;
    let entries = recovered.file.list(".").await.expect("list after recovery");
    assert!(entries.iter().any(|e| e.name == "note.txt"));
    let latest_token = recovered.recovery_token;

    // Clean close tombstones the id: recovery afterwards is
    // refused RECOVERY_DENIED (B-08), a new session is required.
    tokio::time::timeout(Duration::from_secs(10), recovered.close())
        .await
        .expect("close within timeout")
        .expect("close recovered");
    wait_until("session released", || {
        handle.active_sessions() == 0 && !handle.list_devices()[0].busy
    })
    .await;
    let err = controller2
        .recover_session(session_id, latest_token)
        .await
        .err()
        .expect("closed session must not recover");
    assert_eq!(err.code(), "RECOVERY_DENIED", "got {err}");

    // A brand-new session (fresh connection: Session::close ends
    // the channel senders) still opens at generation 1.
    let mut controller3 = connect(&handle).await;
    let mut fresh = tokio::time::timeout(
        Duration::from_secs(10),
        controller3.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("open within timeout")
    .expect("fresh session");
    assert_eq!(fresh.generation, 1);
    assert_ne!(fresh.session_id, session_id);
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        fresh.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("frame within timeout")
    .expect("fresh frame");
    fresh.close().await.expect("close fresh");

    agent_task.abort();
    handle.shutdown();
}

/// Lost-ack resend of the token that just recovered this
/// connection returns the same RECOVER_OK. Generation does not
/// advance, the rotated token does not rotate again, and the
/// live relay is not replaced. A different connection presenting
/// that token is still refused, so the resend cannot open a
/// second recovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consumed_recovery_token_resend_is_idempotent() {
    let (handle, input, agent_task, _root) = start().await;
    let mut controller = connect(&handle).await;
    let mut session = tokio::time::timeout(
        Duration::from_secs(10),
        controller.open_session("dev-1", ALL_CAPS),
    )
    .await
    .expect("open within timeout")
    .expect("open session");
    let session_id = session.session_id;
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        session.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("frame within timeout")
    .expect("first frame");
    session.send_first_frame_marker().await.expect("marker");
    let (lost_id, token) = session.into_recovery();
    assert_eq!(lost_id, session_id);
    controller.close();
    wait_until("session retained busy", || {
        handle.active_sessions() == 1 && handle.list_devices()[0].busy
    })
    .await;

    let mut controller2 = connect(&handle).await;
    // Parking is async. Until the relay has parked the session the
    // current token is still the live one and the answer is
    // DEVICE_BUSY, which a later retry can succeed.
    let mut recovered = None;
    for _ in 0..250 {
        match controller2.recover_session(session_id, token).await {
            Ok(session) => {
                recovered = Some(session);
                break;
            }
            Err(e) if e.code() == "DEVICE_BUSY" => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("recover failed: {e}"),
        }
    }
    let mut recovered = recovered.expect("recover once the session is parked");
    assert_eq!(recovered.generation, 2);
    let rotated = recovered.recovery_token;
    assert_ne!(rotated, token);
    let frame = tokio::time::timeout(
        Duration::from_secs(10),
        recovered.desktop.next_frame(&mut |_: &DecodedFrame| {}),
    )
    .await
    .expect("frame within timeout")
    .expect("recovered frame");
    assert!(frame.keyframe);
    recovered.send_first_frame_marker().await.expect("marker");

    let ack = tokio::time::timeout(
        Duration::from_secs(10),
        controller2.resend_recovery(session_id, token),
    )
    .await
    .expect("resend within timeout")
    .expect("idempotent resend");
    assert_eq!(ack.session_id, session_id);
    assert_eq!(ack.generation, 2, "resend must not advance generation");
    assert_eq!(
        ack.recovery_token, rotated,
        "resend must not rotate the token"
    );
    assert_eq!(handle.active_sessions(), 1);

    let ack2 = controller2
        .resend_recovery(session_id, token)
        .await
        .expect("second resend");
    assert_eq!(ack2.generation, 2);
    assert_eq!(ack2.recovery_token, rotated);

    // The original relay is still the one recovery: input at
    // generation 2 lands, and nothing was applied a second time.
    recovered
        .input
        .send_event(&InputEvent::Key {
            code: 0x43,
            down: true,
        })
        .await
        .expect("input after resend");
    wait_until("key after resend landed", || input.key_downs() == 1).await;
    assert_eq!(handle.active_sessions(), 1);

    // A different connection must not open a second recovery.
    let mut controller3 = connect(&handle).await;
    let err = controller3
        .recover_session(session_id, token)
        .await
        .err()
        .expect("other connection must be refused");
    assert_eq!(err.code(), "RECOVERY_DENIED", "got {err}");
    controller3.close();
    let ack3 = controller2
        .resend_recovery(session_id, token)
        .await
        .expect("owner resend still idempotent");
    assert_eq!(ack3.generation, 2);
    assert_eq!(ack3.recovery_token, rotated);

    // A wrong token on the owning connection is a denial and
    // does not tear the live recovery down.
    let err = controller2
        .resend_recovery(session_id, [0xab; 16])
        .await
        .expect_err("wrong token must be refused");
    assert_eq!(err.code(), "RECOVERY_DENIED", "got {err}");
    let ack4 = controller2
        .resend_recovery(session_id, token)
        .await
        .expect("legitimate token still replays");
    assert_eq!(ack4.generation, 2);
    assert_eq!(ack4.recovery_token, rotated);
    assert_eq!(input.key_downs(), 1);
    assert_eq!(handle.active_sessions(), 1);

    tokio::time::timeout(Duration::from_secs(10), recovered.close())
        .await
        .expect("close within timeout")
        .expect("close recovered");
    agent_task.abort();
    handle.shutdown();
}

/// The controller can keep a partial download across transport loss
/// and recovery. The confirmed bitmap belongs to the same transfer,
/// while the recovered session has a fresh generation; resuming must
/// rebind that generation and fetch only the missing chunks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn download_state_resumes_after_recovery_generation_advance() {
    let (handle, _input, agent_task, root) = start().await;
    let data = std::fs::read(root.join("resume.bin")).unwrap();
    let manifest = Manifest::build([0x5a; 16], "resume.bin", &data).unwrap();

    let mut controller = connect(&handle).await;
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

    // Simulate a partially persisted download from generation 1.
    let mut state = DownloadState::seed_partial(
        manifest,
        session.generation,
        &[(0, data[..32_768].to_vec())],
    )
    .expect("seed partial download");
    let (session_id, token) = session.into_recovery();
    controller.close();
    wait_until("session retained busy", || {
        handle.active_sessions() == 1 && handle.list_devices()[0].busy
    })
    .await;

    let mut controller2 = connect(&handle).await;
    let mut recovered = None;
    for _ in 0..250 {
        match controller2.recover_session(session_id, token).await {
            Ok(session) => {
                recovered = Some(session);
                break;
            }
            Err(e) if e.code() == "DEVICE_BUSY" => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("recover failed: {e}"),
        }
    }
    let mut recovered = recovered.expect("recovery accepted once parked");
    assert_eq!(recovered.generation, 2);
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
    .expect("partial download resumes in generation 2");
    assert_eq!(resumed, data);
    assert_eq!(state.confirmed_count(), data.len().div_ceil(32_768));

    recovered.close().await.expect("close recovered");
    controller2.close();
    agent_task.abort();
    handle.shutdown();
}

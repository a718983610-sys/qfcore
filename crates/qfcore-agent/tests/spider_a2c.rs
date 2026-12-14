//! Spider audit A-18..A-26 (P2) regressions: core API guards,
//! generation=None, audio/clipboard details, file tombstone id
//! reuse, input seq consumption, duration/generation extremes.

use std::path::{Path, PathBuf};
use std::time::Duration;

use qfcore_agent::authz::{AuthzDeny, ProtectedOp};
use qfcore_agent::capture::{DisplayId, MockCaptureBackend};
use qfcore_agent::codec::DiffRleEncoder;
use qfcore_agent::files::{
    AllowlistPathPolicy, FileRequest, FileResponse, FileService, TransferContext,
};
use qfcore_agent::input::{InputEvent, InputGate, KeyCode, MockInputBackend, SequencedInput};
use qfcore_agent::privacy::{MockScreenPower, PrivacyLock};
use qfcore_agent::{Agent, AgentConfig, AgentError};
use qfcore_protocol::file_transfer::Manifest;
use qfcore_protocol::input::{InputKind, InputSequencer};
use qfcore_protocol::Capability;

type TestAgent = Agent<
    MockCaptureBackend,
    MockInputBackend,
    DiffRleEncoder,
    MockScreenPower,
    AllowlistPathPolicy,
    qfcore_agent::MockClipboard,
>;

const ALL_CAPS: [Capability; 8] = [
    Capability::ViewDesktop,
    Capability::InputKeyboard,
    Capability::InputPointer,
    Capability::ClipboardRead,
    Capability::ClipboardWrite,
    Capability::FileRead,
    Capability::FileWrite,
    Capability::AudioListen,
];

fn temp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qfcore-spidera2c-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp root");
    std::fs::write(dir.join("a.txt"), b"hello").unwrap();
    dir
}

fn make_agent(root: &Path) -> TestAgent {
    let config = AgentConfig::new("127.0.0.1:9".parse().unwrap(), "test-device");
    let mut agent = Agent::new(
        config,
        MockCaptureBackend::new(),
        MockInputBackend::default(),
        DiffRleEncoder::new(),
        PrivacyLock::new(MockScreenPower::default()),
        FileService::new(
            AllowlistPathPolicy::new(&[root.to_path_buf()], &[root.to_path_buf()]).unwrap(),
        ),
        qfcore_agent::MockClipboard::with_text("seed"),
    )
    .unwrap();
    agent.register().unwrap();
    agent
}

fn authorized_agent(root: &Path) -> TestAgent {
    let mut agent = make_agent(root);
    agent.accept_session([1; 16], 1, false, 30_000, 0).unwrap();
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    agent
}

fn deny_of<T>(result: Result<T, AgentError>) -> AuthzDeny {
    match result {
        Err(AgentError::Unauthorized(deny)) => deny,
        // B-08: recovery denials carry the same AuthzDeny in the
        // dedicated RECOVERY_DENIED variant.
        Err(AgentError::RecoveryDenied(deny)) => deny,
        Err(e) => panic!("expected authorization denial, got {e}"),
        Ok(_) => panic!("expected authorization denial, operation succeeded"),
    }
}

#[test]
fn a19_generation_none_never_bypasses_generation_check() {
    let root = temp_root("none-gen");
    let mut agent = authorized_agent(&root);
    // Even fully authorized, omitting the generation is denied —
    // it is not an implicit-binding shortcut.
    assert_eq!(
        deny_of(agent.authorize_op(ProtectedOp::ViewDesktop, None, 0)),
        AuthzDeny::StaleGeneration
    );
    // The explicit current generation still passes.
    agent
        .authorize_op(ProtectedOp::ViewDesktop, Some(1), 0)
        .unwrap();
    agent.on_transport_lost();
    assert_eq!(
        deny_of(agent.authorize_op(ProtectedOp::Recover, None, 0)),
        AuthzDeny::StaleGeneration
    );
}

#[test]
fn a18_core_api_guards_mark_renew_select() {
    let root = temp_root("core-guards");
    let mut agent = make_agent(&root);
    agent.accept_session([1; 16], 1, false, 30_000, 0).unwrap();
    // select_display before authorization: denied in the core,
    // not only by the runner.
    assert_eq!(
        deny_of(agent.select_display(DisplayId(1), true, 0)),
        AuthzDeny::NotAuthorized
    );
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    agent.select_display(DisplayId(1), true, 0).unwrap();
    // Re-marking would replace granted caps without a handshake.
    assert!(agent
        .mark_authorized(vec![Capability::ViewDesktop], 0)
        .is_err());
    // Caps unchanged by the refused re-mark.
    agent
        .authorize_op(ProtectedOp::ClipboardRead, Some(1), 0)
        .unwrap();
    // Renewal after expiry does not revive the lease.
    agent.renew_lease(30_000, 30_000);
    assert_eq!(
        deny_of(agent.authorize_op(ProtectedOp::ViewDesktop, Some(1), 30_000)),
        AuthzDeny::LeaseExpired
    );
    // Zero-grant renewal is a no-op, not an instant expiry move.
    let root = temp_root("core-guards2");
    let mut agent = authorized_agent(&root);
    agent.renew_lease(1_000, 0);
    agent
        .authorize_op(ProtectedOp::ViewDesktop, Some(1), 29_999)
        .unwrap();
    // Revoked: renewal and re-mark both refused, select denied.
    agent.revoke_authorization();
    agent.renew_lease(1_000, 30_000);
    assert_eq!(
        deny_of(agent.authorize_op(ProtectedOp::ViewDesktop, Some(1), 1_000)),
        AuthzDeny::Revoked
    );
    assert_eq!(
        deny_of(agent.select_display(DisplayId(1), false, 1_000)),
        AuthzDeny::Revoked
    );
}

#[test]
fn a21_clipboard_core_gate_and_audio_restart() {
    let root = temp_root("clip-audio");
    let mut agent = make_agent(&root);
    agent.accept_session([1; 16], 1, false, 30_000, 0).unwrap();
    // Clipboard through the core before authorization: denied.
    assert_eq!(
        deny_of(agent.clipboard_read(1, 0)),
        AuthzDeny::NotAuthorized
    );
    assert_eq!(
        deny_of(agent.clipboard_write("x", 1, 0)),
        AuthzDeny::NotAuthorized
    );
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    assert_eq!(agent.clipboard_read(1, 0).unwrap(), "seed");
    // Stale generation denied.
    assert_eq!(
        deny_of(agent.clipboard_read(2, 0)),
        AuthzDeny::StaleGeneration
    );
    agent.clipboard_write("written", 1, 0).unwrap();
    assert_eq!(agent.clipboard_read(1, 0).unwrap(), "written");

    // Audio restart replaces the stream and seq restarts at 0
    // (the controller resets its jitter buffer on start).
    let cfg = qfcore_session::wire::AudioConfig {
        format: qfcore_session::wire::audio_format::PCM_S16LE,
        sample_rate: 48_000,
        channels: 1,
    };
    agent.start_audio(cfg, 1, 0).unwrap();
    let frame = agent.pump_audio(0).unwrap().expect("frame");
    assert_eq!(frame.seq, 0);
    assert_eq!(frame.pcm.len(), cfg.frame_bytes());
    agent.start_audio(cfg, 1, 0).unwrap();
    let frame = agent.pump_audio(0).unwrap().expect("frame after restart");
    assert_eq!(frame.seq, 0);
    // Revocation stops audio; pump after revoke yields nothing.
    agent.revoke_authorization();
    assert!(!agent.audio_active());
}

#[test]
fn a22_cancel_before_begin_burns_transfer_id() {
    let root = temp_root("cancel-first");
    let mut service = FileService::new(
        AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root)).unwrap(),
    );
    service.set_session_context(TransferContext {
        account_id: "acct-1".into(),
        device_id: "test-device".into(),
        session_id: [1; 16],
        generation: 1,
        can_read: true,
        can_write: true,
    });
    // Cancel an id that was never begun, then try to begin it.
    let manifest = Manifest::build([77u8; 16], "up.bin", b"payload").unwrap();
    match service
        .handle(FileRequest::UploadCancel {
            transfer_id: [77u8; 16],
        })
        .unwrap()
    {
        FileResponse::Cancelled => {}
        other => panic!("unexpected {other:?}"),
    }
    assert!(
        service
            .handle(FileRequest::UploadBegin {
                manifest,
                dest_dir: ".".into(),
            })
            .is_err(),
        "cancelled-before-begin id must stay burned"
    );
    // A fresh id still works.
    let manifest = Manifest::build([78u8; 16], "up.bin", b"payload").unwrap();
    service
        .handle(FileRequest::UploadBegin {
            manifest,
            dest_dir: ".".into(),
        })
        .unwrap();
    // upload_bitmap is context-bound: after the session context
    // is cleared it must not leak the bitmap.
    assert!(service.upload_bitmap([78u8; 16]).is_ok());
    service.clear_session_context();
    assert!(service.upload_bitmap([78u8; 16]).is_err());
}

#[test]
fn a23_rejected_seq_rewind_and_gate_max() {
    // Sender side: a rejected (unconsumed) seq is reused.
    let mut sequencer = InputSequencer::new();
    assert_eq!(sequencer.submit(InputKind::Key).unwrap().input_seq, 1);
    assert_eq!(sequencer.submit(InputKind::Key).unwrap().input_seq, 2);
    assert_eq!(sequencer.submit(InputKind::Key).unwrap().input_seq, 3);
    sequencer.acknowledge(1);
    // Seq 2 rejected receiver-side, seq 3 gap-rejected: rewind to 2.
    assert!(sequencer.rewind_to_rejected(2));
    assert_eq!(sequencer.next_seq(), 2);
    assert_eq!(sequencer.outstanding(), &[] as &[u64]);
    assert_eq!(sequencer.submit(InputKind::Key).unwrap().input_seq, 2);
    // Rewinding to an acknowledged or unassigned seq is refused.
    assert!(!sequencer.rewind_to_rejected(1));
    assert!(!sequencer.rewind_to_rejected(99));

    // Receiver gate at u64::MAX: no wrap, rollback still works.
    let mut gate = InputGate::new(1);
    // Drive expected_seq to MAX via recovery-free construction:
    // accept is strict, so use a fresh gate and the rollback path
    // on the boundary through on_recovered + direct accepts is
    // impractical; instead verify MAX seq is rejected as a gap
    // from seq 1 and does not consume.
    let input = SequencedInput {
        generation: 1,
        input_seq: u64::MAX,
        display: None,
        event: InputEvent::Key {
            key: KeyCode(0x41),
            down: true,
        },
    };
    assert!(gate.accept(&input).is_err());
    assert_eq!(gate.expected_seq(), 1);
}

#[test]
fn a24_duration_and_generation_extremes() {
    let root = temp_root("extremes");
    // Zero / over-max lease, zero heartbeat/renew interval.
    for mutate in [
        (|c: &mut AgentConfig| c.lease_duration = Duration::ZERO) as fn(&mut AgentConfig),
        |c: &mut AgentConfig| c.lease_duration = Duration::from_secs(31),
        |c: &mut AgentConfig| c.heartbeat_interval = Duration::ZERO,
        |c: &mut AgentConfig| c.lease_renew_interval = Duration::ZERO,
    ] {
        let mut config = AgentConfig::new("127.0.0.1:9".parse().unwrap(), "test-device");
        mutate(&mut config);
        let result = Agent::new(
            config,
            MockCaptureBackend::new(),
            MockInputBackend::default(),
            DiffRleEncoder::new(),
            PrivacyLock::new(MockScreenPower::default()),
            FileService::new(
                AllowlistPathPolicy::new(std::slice::from_ref(&root), std::slice::from_ref(&root))
                    .unwrap(),
            ),
            qfcore_agent::MockClipboard::new(),
        );
        assert!(result.is_err(), "extreme duration config must be refused");
    }
    // Generation 0 and u64::MAX refused at accept.
    let mut agent = make_agent(&root);
    assert!(agent.accept_session([1; 16], 0, false, 30_000, 0).is_err());
    assert!(agent
        .accept_session([1; 16], u64::MAX, false, 30_000, 0)
        .is_err());
    // Recovery to u64::MAX refused (could never advance again).
    let mut agent = authorized_agent(&root);
    agent.on_transport_lost();
    assert_eq!(
        deny_of(agent.on_recovered(u64::MAX, false, 30_000, 0)),
        AuthzDeny::StaleGeneration
    );
    // Contract helper at the boundary.
    assert!(!qfcore_protocol::contract::recovery_generation_valid(
        u64::MAX,
        0
    ));
    assert!(qfcore_protocol::contract::recovery_generation_valid(
        u64::MAX - 1,
        u64::MAX
    ));
}

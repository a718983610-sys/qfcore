//! P0-04 continuous authorization: every protected operation is
//! denied before handshake authorization, without its capability,
//! after lease expiry, after revocation, and under a stale
//! generation; recovery requires a live authorization and a
//! strictly advancing generation. Legal paths keep working.

use std::path::{Path, PathBuf};

use qfcore_agent::authz::{AuthzDeny, ProtectedOp};
use qfcore_agent::capture::MockCaptureBackend;
use qfcore_agent::codec::DiffRleEncoder;
use qfcore_agent::files::{AllowlistPathPolicy, FileRequest, FileService, TransferContext};
use qfcore_agent::input::{InputEvent, KeyCode, MockInputBackend, MouseButton, SequencedInput};
use qfcore_agent::privacy::{MockScreenPower, PrivacyLock, PrivacyState};
use qfcore_agent::{Agent, AgentConfig, AgentError};
use qfcore_protocol::Capability;

type TestAgent = Agent<
    MockCaptureBackend,
    MockInputBackend,
    DiffRleEncoder,
    MockScreenPower,
    AllowlistPathPolicy,
    qfcore_agent::MockClipboard,
>;

const ALL_CAPS: [Capability; 7] = [
    Capability::ViewDesktop,
    Capability::InputKeyboard,
    Capability::InputPointer,
    Capability::ClipboardRead,
    Capability::ClipboardWrite,
    Capability::FileRead,
    Capability::FileWrite,
];

fn temp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qfcore-authz-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp root");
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
        qfcore_agent::MockClipboard::new(),
    )
    .unwrap();
    agent.register().unwrap();
    agent.files_mut().set_session_context(TransferContext {
        account_id: "acct-1".into(),
        device_id: "test-device".into(),
        session_id: [1; 16],
        generation: 1,
        can_read: true,
        can_write: true,
    });
    agent
}

fn deny_of<T>(result: Result<T, AgentError>) -> AuthzDeny {
    match result {
        Err(AgentError::Unauthorized(deny)) => deny,
        Err(e) => panic!("expected authorization denial, got {e}"),
        Ok(_) => panic!("expected authorization denial, operation succeeded"),
    }
}

fn key_input(generation: u64, seq: u64) -> SequencedInput {
    SequencedInput {
        generation,
        input_seq: seq,
        display: None,
        event: InputEvent::Key {
            key: KeyCode(0x41),
            down: true,
        },
    }
}

fn pointer_input(generation: u64, seq: u64) -> SequencedInput {
    SequencedInput {
        generation,
        input_seq: seq,
        display: None,
        event: InputEvent::MouseButton {
            x: 10,
            y: 10,
            button: MouseButton::Left,
            down: true,
        },
    }
}

#[test]
fn pending_handshake_denies_every_operation() {
    let root = temp_root("pending");
    let mut agent = make_agent(&root);
    agent.accept_session([1; 16], 1, false, 0).unwrap();
    // Offer accepted, handshake not verified: nothing executes.
    assert_eq!(deny_of(agent.pump_frame(0)), AuthzDeny::NotAuthorized);
    assert_eq!(
        deny_of(agent.handle_input(key_input(1, 1), 0)),
        AuthzDeny::NotAuthorized
    );
    assert_eq!(
        deny_of(agent.handle_input(pointer_input(1, 1), 0)),
        AuthzDeny::NotAuthorized
    );
    assert_eq!(
        deny_of(agent.handle_file(FileRequest::ListDir { path: ".".into() }, 0)),
        AuthzDeny::NotAuthorized
    );
    assert_eq!(
        deny_of(agent.authorize_op(ProtectedOp::ClipboardRead, None, 0)),
        AuthzDeny::NotAuthorized
    );
    assert!(agent.input_backend().events.is_empty());

    // After authorization the same operations succeed.
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    assert!(agent.pump_frame(0).unwrap().is_some());
    agent.handle_input(key_input(1, 1), 0).unwrap();
    agent
        .handle_file(FileRequest::ListDir { path: ".".into() }, 0)
        .unwrap();
}

#[test]
fn missing_capability_denies_only_that_operation() {
    let root = temp_root("caps");
    let mut agent = make_agent(&root);
    agent.accept_session([1; 16], 1, false, 0).unwrap();
    // View + pointer only.
    agent
        .mark_authorized(vec![Capability::ViewDesktop, Capability::InputPointer], 0)
        .unwrap();
    assert!(agent.pump_frame(0).unwrap().is_some());
    agent.handle_input(pointer_input(1, 1), 0).unwrap();
    assert_eq!(
        deny_of(agent.handle_input(key_input(1, 2), 0)),
        AuthzDeny::CapabilityMissing
    );
    assert_eq!(
        deny_of(agent.handle_file(
            FileRequest::Download {
                path: "a.txt".into()
            },
            0
        )),
        AuthzDeny::CapabilityMissing
    );
    assert_eq!(
        deny_of(agent.authorize_op(ProtectedOp::ClipboardWrite, None, 0)),
        AuthzDeny::CapabilityMissing
    );
    assert_eq!(
        deny_of(agent.authorize_op(ProtectedOp::FileWrite, None, 0)),
        AuthzDeny::CapabilityMissing
    );
}

#[test]
fn lease_expiry_and_revocation_deny_next_operation() {
    let root = temp_root("expiry");
    let mut agent = make_agent(&root);
    agent.accept_session([1; 16], 1, false, 0).unwrap();
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    // Default lease 30 s: at the deadline everything denies.
    agent.handle_input(key_input(1, 1), 29_999).unwrap();
    assert_eq!(
        deny_of(agent.handle_input(key_input(1, 2), 30_000)),
        AuthzDeny::LeaseExpired
    );
    assert_eq!(deny_of(agent.pump_frame(30_000)), AuthzDeny::LeaseExpired);
    assert_eq!(
        deny_of(agent.handle_file(FileRequest::ListDir { path: ".".into() }, 30_000)),
        AuthzDeny::LeaseExpired
    );
    // Renewal before expiry extends; capped at the local maximum.
    agent.renew_lease(25_000, 60_000);
    agent.handle_input(key_input(1, 2), 54_999).unwrap();
    assert_eq!(
        deny_of(agent.handle_input(key_input(1, 3), 55_000)),
        AuthzDeny::LeaseExpired
    );

    // Revocation stops files, input and audio immediately, not
    // only the next authorize_op check (A-13).
    let root = temp_root("revoke-stop");
    let mut agent = make_agent(&root);
    agent.accept_session([1; 16], 1, false, 0).unwrap();
    let mut caps = ALL_CAPS.to_vec();
    caps.push(Capability::AudioListen);
    agent.mark_authorized(caps, 0).unwrap();
    agent.handle_input(key_input(1, 1), 0).unwrap();
    assert!(agent.input_backend().pressed_keys.contains(&KeyCode(0x41)));
    agent
        .files_mut()
        .handle(FileRequest::Download {
            path: "a.txt".into(),
        })
        .unwrap();
    assert!(agent.files_mut().active_transfers() > 0);
    agent
        .start_audio(
            qfcore_session::wire::AudioConfig {
                format: qfcore_session::wire::audio_format::PCM_S16LE,
                sample_rate: 48_000,
                channels: 1,
            },
            1,
            0,
        )
        .unwrap();
    assert!(agent.audio_active());
    let releases_before = agent.input_backend().release_all_calls;
    agent.revoke_authorization();
    assert!(agent.input_backend().pressed_keys.is_empty());
    assert!(agent.input_backend().release_all_calls > releases_before);
    assert_eq!(agent.files_mut().active_transfers(), 0);
    assert!(agent
        .files_mut()
        .handle(FileRequest::Download {
            path: "a.txt".into(),
        })
        .is_err());
    assert!(!agent.audio_active());
    assert_eq!(
        deny_of(agent.handle_input(key_input(1, 2), 0)),
        AuthzDeny::Revoked
    );
    assert_eq!(deny_of(agent.pump_frame(0)), AuthzDeny::Revoked);

    // Revocation denies immediately, well inside the lease.
    let root = temp_root("revoked");
    let mut agent = make_agent(&root);
    agent.accept_session([1; 16], 1, false, 0).unwrap();
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    agent.handle_input(key_input(1, 1), 0).unwrap();
    agent.revoke_authorization();
    assert_eq!(
        deny_of(agent.handle_input(key_input(1, 2), 0)),
        AuthzDeny::Revoked
    );
    assert_eq!(deny_of(agent.pump_frame(0)), AuthzDeny::Revoked);
    assert_eq!(
        deny_of(agent.handle_file(FileRequest::ListDir { path: ".".into() }, 0)),
        AuthzDeny::Revoked
    );
}

#[test]
fn stale_generation_denied_and_recovery_gated() {
    let root = temp_root("generation");
    let mut agent = make_agent(&root);
    agent.accept_session([1; 16], 1, false, 0).unwrap();
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    assert_eq!(
        deny_of(agent.handle_input(key_input(0, 1), 0)),
        AuthzDeny::StaleGeneration
    );
    assert_eq!(
        deny_of(agent.handle_input(key_input(2, 1), 0)),
        AuthzDeny::StaleGeneration
    );
    agent.handle_input(key_input(1, 1), 0).unwrap();

    // Recovery: non-advancing generation denied, advancing works,
    // old generation stays denied afterwards.
    agent.on_transport_lost();
    assert_eq!(
        deny_of(agent.on_recovered(1, 0)),
        AuthzDeny::StaleGeneration
    );
    agent.on_recovered(2, 0).unwrap();
    // New generation starts pending: the old handshake does not
    // authorize it, so no frame pumps (seq-0 keyframe cannot be
    // dropped ahead of the new decoder) and no input executes
    // until the fresh handshake verifies (CI fix8).
    assert_eq!(deny_of(agent.pump_frame(0)), AuthzDeny::NotAuthorized);
    assert_eq!(
        deny_of(agent.handle_input(key_input(2, 1), 0)),
        AuthzDeny::NotAuthorized
    );
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    // First frame of the new generation is the seq-0 keyframe.
    let frame = agent.pump_frame(0).unwrap().expect("keyframe");
    assert!(frame.keyframe);
    assert_eq!(frame.frame_seq, 0);
    assert_eq!(
        deny_of(agent.handle_input(key_input(1, 1), 0)),
        AuthzDeny::StaleGeneration
    );
    agent.handle_input(key_input(2, 1), 0).unwrap();

    // Revoked authorization cannot recover.
    agent.on_transport_lost();
    agent.revoke_authorization();
    assert_eq!(deny_of(agent.on_recovered(3, 0)), AuthzDeny::Revoked);

    // Lease-expired authorization cannot recover either.
    let root = temp_root("recover-expired");
    let mut agent = make_agent(&root);
    agent.accept_session([1; 16], 1, false, 0).unwrap();
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    agent.on_transport_lost();
    assert_eq!(
        deny_of(agent.on_recovered(2, 30_000)),
        AuthzDeny::LeaseExpired
    );
}

#[test]
fn lease_ok_binds_only_the_requesting_generation() {
    assert!(TestAgent::lease_ok_binds(2, Some(2)));
    assert!(!TestAgent::lease_ok_binds(2, Some(1)));
    assert!(!TestAgent::lease_ok_binds(2, None));
}

#[test]
fn recovery_privacy_fault_does_not_commit_generation() {
    let root = temp_root("recover-atomic");
    let mut agent = make_agent(&root);
    agent.accept_session([1; 16], 1, true, 0).unwrap();
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    assert_eq!(agent.privacy().state(), PrivacyState::Locked);
    agent.on_transport_lost();
    agent.privacy_mut().screen_mut().fail_next = true;
    assert!(agent.on_recovered(2, 0).is_err());
    assert_eq!(agent.state(), qfcore_agent::AgentState::TransportLost);
    assert_eq!(agent.authorization().unwrap().generation, 1);
    // Same recovery retries once the panel can be read again.
    agent.on_recovered(2, 0).unwrap();
    assert_eq!(agent.authorization().unwrap().generation, 2);
    assert_eq!(agent.privacy().state(), PrivacyState::Locked);
    assert!(!agent.privacy().screen().on);
}

#[test]
fn lease_expiry_stops_audio_files_and_input() {
    let root = temp_root("lease-stop");
    let mut agent = make_agent(&root);
    agent.accept_session([1; 16], 1, false, 0).unwrap();
    let mut caps = ALL_CAPS.to_vec();
    caps.push(Capability::AudioListen);
    agent.mark_authorized(caps, 0).unwrap();
    agent.handle_input(key_input(1, 1), 0).unwrap();
    agent
        .files_mut()
        .handle(FileRequest::Download {
            path: "a.txt".into(),
        })
        .unwrap();
    agent
        .start_audio(
            qfcore_session::wire::AudioConfig {
                format: qfcore_session::wire::audio_format::PCM_S16LE,
                sample_rate: 48_000,
                channels: 1,
            },
            1,
            0,
        )
        .unwrap();
    assert!(agent.audio_active());
    agent.on_lease_expired();
    assert!(!agent.audio_active());
    assert_eq!(agent.files_mut().active_transfers(), 0);
    assert!(agent.input_backend().pressed_keys.is_empty());
    assert!(agent
        .files_mut()
        .handle(FileRequest::Download {
            path: "a.txt".into(),
        })
        .is_err());
    assert_eq!(
        deny_of(agent.handle_input(key_input(1, 2), 30_000)),
        AuthzDeny::LeaseExpired
    );
    assert_eq!(deny_of(agent.pump_frame(30_000)), AuthzDeny::LeaseExpired);
}

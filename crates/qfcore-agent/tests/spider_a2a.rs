//! Spider audit A-04..A-08 regressions: privacy engage failure
//! must not brick the agent, privacy drift is monitored and
//! linked to protected operations, recovery applies the new
//! offer's `lock_required`, the lease is a single deadline that
//! handshake/renewal cannot resurrect, recovery is atomic, and
//! the cleanup ledger is accurate on non-revocation paths with
//! retryable failures.

use std::path::{Path, PathBuf};

use qfcore_agent::authz::AuthzDeny;
use qfcore_agent::capture::MockCaptureBackend;
use qfcore_agent::codec::DiffRleEncoder;
use qfcore_agent::files::{AllowlistPathPolicy, FileService};
use qfcore_agent::input::{InputEvent, KeyCode, MockInputBackend, SequencedInput};
use qfcore_agent::privacy::{MockScreenPower, PrivacyLock, PrivacyState};
use qfcore_agent::{Agent, AgentConfig, AgentError, AgentState, CleanupItem, CleanupStatus};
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
    let dir = std::env::temp_dir().join(format!("qfcore-a2a-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp root");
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
    agent
}

fn accept_authorized(agent: &mut TestAgent, generation: u64, lock_required: bool) {
    agent
        .accept_session([1; 16], generation, lock_required, 30_000, 0)
        .unwrap();
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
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

// A-04: engage failure refuses the session but does not brick
// the agent; the next offer retries from a clean slate.
#[test]
fn privacy_engage_failure_does_not_brick_agent() {
    let root = temp_root("engage");
    let mut agent = make_agent(&root);

    agent.privacy_mut().screen_mut().fail_next = true;
    assert!(agent.accept_session([1; 16], 1, true, 30_000, 0).is_err());
    assert_eq!(agent.state(), AgentState::Registered);
    assert!(
        !agent.privacy().session_active(),
        "failed start must roll back session_active"
    );
    assert!(agent.privacy().screen().on, "panel restored by rollback");
    assert!(agent.authorization().is_none());

    // Retry succeeds and the session runs normally.
    accept_authorized(&mut agent, 1, true);
    assert_eq!(agent.privacy().state(), PrivacyState::Locked);
    assert!(!agent.privacy().screen().on);
    agent.end_session().unwrap();
    assert!(agent.privacy().screen().on);

    // Engage AND rollback both fail: lock is Faulted, still no
    // session, and the next start drives it out of Faulted.
    agent.privacy_mut().screen_mut().failures_remaining = 2;
    assert!(agent.accept_session([1; 16], 1, true, 30_000, 0).is_err());
    assert_eq!(agent.privacy().state(), PrivacyState::Faulted);
    assert!(!agent.privacy().session_active());
    assert_eq!(agent.state(), AgentState::Registered);
    accept_authorized(&mut agent, 1, true);
    assert_eq!(agent.privacy().state(), PrivacyState::Locked);
    agent.end_session().unwrap();
    assert_eq!(agent.privacy().state(), PrivacyState::Unlocked);
}

// A-05: external wake drift is repaired before frames flow;
// repair failure denies operations and stops subsystems, and a
// recovered backend resumes the same session.
#[test]
fn privacy_drift_repaired_and_fault_denies_operations() {
    let root = temp_root("drift");
    let mut agent = make_agent(&root);
    accept_authorized(&mut agent, 1, true);
    agent.pump_frame(0).unwrap();
    agent.handle_input(key_input(1, 1), 0).unwrap();
    assert!(!agent.input_backend().pressed_keys.is_empty());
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

    // External wake: panel physically on behind our back. The
    // next due drift check (1 s cadence) re-blanks it.
    agent.privacy_mut().screen_mut().on = true;
    agent.pump_frame(1_000).unwrap();
    assert!(
        !agent.privacy().screen().on,
        "drift check re-blanked the panel"
    );
    assert_eq!(agent.privacy().state(), PrivacyState::Locked);

    // Repair failure: operation denied, audio stopped, keys
    // released and recorded; session itself is not revoked.
    agent.privacy_mut().screen_mut().on = true;
    agent.privacy_mut().screen_mut().failures_remaining = 1;
    let err = agent.pump_frame(2_000).unwrap_err();
    assert!(matches!(err, AgentError::Privacy(_)), "got {err:?}");
    assert_eq!(agent.privacy().state(), PrivacyState::Faulted);
    assert!(!agent.audio_active(), "audio stopped on privacy fault");
    assert!(
        agent.input_backend().pressed_keys.is_empty(),
        "keys released on privacy fault"
    );
    assert_eq!(
        agent
            .cleanup_report()
            .and_then(|r| r.status(CleanupItem::InputRelease)),
        Some(&CleanupStatus::Done)
    );
    // Input is denied while faulted (seq unconsumed).
    assert!(matches!(
        agent.handle_input(key_input(1, 2), 2_500),
        Err(AgentError::Privacy(_))
    ));

    // Backend recovered: next due check repairs and the same
    // session (same generation/seq space) resumes.
    agent.pump_frame(3_000).unwrap();
    assert_eq!(agent.privacy().state(), PrivacyState::Locked);
    assert!(!agent.privacy().screen().on);
    agent.handle_input(key_input(1, 2), 3_000).unwrap();
    agent.end_session().unwrap();
    assert!(agent.privacy().screen().on);
}

// A-05: recovery applies the recovery offer's lock_required in
// both directions instead of keeping the old generation's.
#[test]
fn recovery_applies_new_lock_required() {
    let root = temp_root("recover-lock");
    let mut agent = make_agent(&root);
    accept_authorized(&mut agent, 1, false);
    assert!(agent.privacy().screen().on);

    agent.on_transport_lost();
    agent.on_recovered(2, true, 30_000, 0).unwrap();
    assert_eq!(agent.privacy().state(), PrivacyState::Locked);
    assert!(!agent.privacy().screen().on, "recovery engaged the lock");
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    agent.pump_frame(0).unwrap();

    agent.on_transport_lost();
    agent.on_recovered(3, false, 30_000, 0).unwrap();
    assert_eq!(agent.privacy().state(), PrivacyState::Unlocked);
    assert!(agent.privacy().screen().on, "recovery released the lock");
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    agent.end_session().unwrap();
}

// A-06: one lease deadline. Handshake completion does not
// extend it, activation after it fails, and renewal cannot
// resurrect an expired/revoked/unauthorized lease.
#[test]
fn single_lease_deadline_no_resurrection() {
    let root = temp_root("lease");
    let mut agent = make_agent(&root);
    // Server granted only 5 s remaining at offer time.
    agent.accept_session([1; 16], 1, false, 5_000, 0).unwrap();
    assert_eq!(agent.lease_deadline_ms(), Some(5_000));
    // Renewal before authorization extends nothing.
    assert!(!agent.renew_lease(1_000, 30_000));
    assert_eq!(agent.lease_deadline_ms(), Some(5_000));
    // Slow handshake (4 s) consumes lease instead of minting 30 s.
    agent.mark_authorized(ALL_CAPS.to_vec(), 4_000).unwrap();
    assert_eq!(agent.lease_deadline_ms(), Some(5_000));
    agent.handle_input(key_input(1, 1), 4_999).unwrap();
    assert!(matches!(
        agent.handle_input(key_input(1, 2), 5_000),
        Err(AgentError::Unauthorized(AuthzDeny::LeaseExpired))
    ));
    // Late renewal does not resurrect.
    assert!(!agent.renew_lease(5_000, 30_000));
    assert_eq!(agent.lease_deadline_ms(), Some(5_000));

    // Zero-grant offer is refused before anything engages.
    let root = temp_root("lease-zero");
    let mut agent = make_agent(&root);
    assert!(agent.accept_session([1; 16], 1, true, 0, 0).is_err());
    assert_eq!(agent.state(), AgentState::Registered);
    assert!(agent.privacy().screen().on);
    assert!(!agent.privacy().session_active());

    // Handshake completing at the deadline fails activation.
    agent.accept_session([1; 16], 1, false, 1_000, 0).unwrap();
    assert!(matches!(
        agent.mark_authorized(ALL_CAPS.to_vec(), 1_000),
        Err(AgentError::Unauthorized(AuthzDeny::LeaseExpired))
    ));

    // Renewal inside the lease extends (capped); after
    // revocation it extends nothing.
    let root = temp_root("lease-renew");
    let mut agent = make_agent(&root);
    accept_authorized(&mut agent, 1, false);
    assert!(agent.renew_lease(25_000, 60_000));
    assert_eq!(agent.lease_deadline_ms(), Some(55_000));
    assert!(!agent.renew_lease(26_000, 0), "zero grant extends nothing");
    agent.revoke_authorization();
    assert!(!agent.renew_lease(27_000, 30_000));
    assert_eq!(agent.lease_deadline_ms(), Some(55_000));
}

// A-07: recovery failure is atomic — old generation, old lease,
// ledger and TransportLost state all survive for a
// same-generation retry.
#[test]
fn recovery_failure_is_atomic_and_retryable() {
    let root = temp_root("recover-atomic");
    let mut agent = make_agent(&root);
    accept_authorized(&mut agent, 1, false);
    agent.handle_input(key_input(1, 1), 0).unwrap();
    let deadline_before = agent.lease_deadline_ms();

    // Transport loss with a failing key release: ledger owes it.
    agent.input_backend_mut().fail_next_release = true;
    agent.on_transport_lost();
    assert_eq!(agent.state(), AgentState::TransportLost);
    assert!(matches!(
        agent
            .cleanup_report()
            .and_then(|r| r.status(CleanupItem::InputRelease)),
        Some(CleanupStatus::Failed { .. })
    ));

    // Recovery attempt 1: input release retry also fails.
    agent.input_backend_mut().fail_next_release = true;
    assert!(agent.on_recovered(2, true, 30_000, 0).is_err());
    assert_eq!(agent.state(), AgentState::TransportLost);
    assert_eq!(agent.authorization().map(|a| a.generation), Some(1));
    assert_eq!(agent.lease_deadline_ms(), deadline_before);
    assert!(agent.privacy().screen().on, "lock not yet applied");

    // Recovery attempt 2: release succeeds, privacy engage fails.
    agent.privacy_mut().screen_mut().failures_remaining = 1;
    assert!(agent.on_recovered(2, true, 30_000, 0).is_err());
    assert_eq!(agent.state(), AgentState::TransportLost);
    assert_eq!(
        agent.authorization().map(|a| a.generation),
        Some(1),
        "generation must not half-advance"
    );
    assert_eq!(agent.lease_deadline_ms(), deadline_before);
    assert!(
        agent.cleanup_report().is_some(),
        "ledger retained across failed recovery"
    );

    // Same generation retries cleanly once backends recover.
    agent.on_recovered(2, true, 30_000, 0).unwrap();
    assert_eq!(agent.state(), AgentState::InSession);
    assert_eq!(agent.authorization().map(|a| a.generation), Some(2));
    assert_eq!(agent.privacy().state(), PrivacyState::Locked);
    assert!(!agent.privacy().screen().on);
    agent.mark_authorized(ALL_CAPS.to_vec(), 0).unwrap();
    agent.handle_input(key_input(2, 1), 0).unwrap();
    agent.end_session().unwrap();
    assert!(agent.privacy().screen().on);
}

// A-08: ledger accuracy on revocation / transport-loss / close
// paths, retry outside Closing, and no new session over an
// owed failure.
#[test]
fn cleanup_ledger_non_revocation_paths_and_retry() {
    // Revocation: FileCancel already ran (Done, not Pending);
    // failed input release retries via retry_cleanup even
    // though the agent is not Closing, and success is honest.
    let root = temp_root("ledger-revoke");
    let mut agent = make_agent(&root);
    accept_authorized(&mut agent, 1, true);
    agent.handle_input(key_input(1, 1), 0).unwrap();
    agent.input_backend_mut().fail_next_release = true;
    agent.revoke_authorization();
    let report = agent.cleanup_report().expect("ledger").clone();
    assert_eq!(
        report.status(CleanupItem::FileCancel),
        Some(&CleanupStatus::Done)
    );
    assert!(matches!(
        report.status(CleanupItem::InputRelease),
        Some(CleanupStatus::Failed { .. })
    ));
    assert_eq!(
        report.status(CleanupItem::PrivacyRestore),
        Some(&CleanupStatus::Pending),
        "privacy restore owed at close, not mid-teardown"
    );
    let report = agent.retry_cleanup().unwrap();
    assert_eq!(
        report.status(CleanupItem::InputRelease),
        Some(&CleanupStatus::Done)
    );
    assert!(agent.input_backend().pressed_keys.is_empty());
    // Close completes the remaining item exactly once.
    let release_calls = agent.input_backend().release_all_calls;
    agent.end_session().unwrap();
    assert_eq!(
        agent.input_backend().release_all_calls,
        release_calls,
        "completed release never repeats at close"
    );
    assert!(agent.privacy().screen().on);
    assert!(agent.cleanup_report().is_some_and(|r| r.all_done()));

    // Transport loss: FileCancel Done; failed release retries
    // while TransportLost; retry_cleanup reports remaining
    // failure as an error, never as success.
    let root = temp_root("ledger-lost");
    let mut agent = make_agent(&root);
    accept_authorized(&mut agent, 1, false);
    agent.handle_input(key_input(1, 1), 0).unwrap();
    agent.input_backend_mut().fail_next_release = true;
    agent.on_transport_lost();
    assert_eq!(
        agent
            .cleanup_report()
            .and_then(|r| r.status(CleanupItem::FileCancel)),
        Some(&CleanupStatus::Done)
    );
    agent.input_backend_mut().fail_next_release = true;
    assert!(
        agent.retry_cleanup().is_err(),
        "still-failing cleanup must not report success"
    );
    agent.retry_cleanup().unwrap();
    assert!(agent.input_backend().pressed_keys.is_empty());
    agent.abandon_session().unwrap();
    assert_eq!(agent.state(), AgentState::Registered);

    // Close with a failed privacy restore: Closing, new offer
    // refused over the owed failure, retry completes it.
    let root = temp_root("ledger-close");
    let mut agent = make_agent(&root);
    accept_authorized(&mut agent, 1, true);
    agent.privacy_mut().screen_mut().failures_remaining = 1;
    assert!(agent.end_session().is_err());
    assert_eq!(agent.state(), AgentState::Closing);
    assert!(agent.accept_session([2; 16], 2, false, 30_000, 0).is_err());
    let report = agent.retry_cleanup().unwrap();
    assert!(report.all_done());
    assert_eq!(agent.state(), AgentState::Registered);
    assert!(agent.privacy().screen().on);
    accept_authorized(&mut agent, 2, false);
    agent.end_session().unwrap();
}

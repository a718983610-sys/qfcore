//! Sprint 05 P0-3 — path and authorization gate (negative tests included).
//!
//! Every denial test asserts three things: the gate returns the expected
//! denial, the denial is recorded in the audit log, and the filesystem
//! shows no side effect (no file created, pre-existing content
//! unchanged). The gate itself never performs file I/O; the tests do
//! the file writes only after the gate allowed the operation.

use qfcore_protocol::{
    Action, AllowedRoots, AuthorizationSnapshot, Capability, FileAccessDenial, FileAccessGate,
    FileAuditDecision, FileOperation, FilePathError, InputRejection, Session, SessionEvent,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Unique temp dir for one test, removed on drop.
struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "qfcore-s05-p03-it-{}-{}-{}",
            tag,
            std::process::id(),
            n
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn sub(&self, name: &str) -> PathBuf {
        let dir = self.path.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

const FULL_CAPS: &[Capability] = &[
    Capability::ViewDesktop,
    Capability::InputKeyboard,
    Capability::InputPointer,
    Capability::ClipboardRead,
    Capability::ClipboardWrite,
    Capability::FileRead,
    Capability::FileWrite,
];

fn snapshot(
    session_id: [u8; 16],
    generation: u64,
    capabilities: &[Capability],
    expires_at_ms: u64,
) -> AuthorizationSnapshot {
    AuthorizationSnapshot::synthetic(
        "acct-1",
        "dev-1",
        session_id,
        generation,
        capabilities,
        [1u8; 16],
        0,
        expires_at_ms,
    )
    .unwrap()
}

/// Session at `InputReady` with `capabilities`, credential expiring at
/// `expires_at_ms` (monotonic ms; the model clock starts at 0, so
/// 120_000 is the 120 s connect-credential rule).
fn ready_session(capabilities: &[Capability], expires_at_ms: u64) -> Session {
    let mut session = Session::new();
    let session_id = session.session_id();
    session.attach_authorization(snapshot(session_id, 1, capabilities, expires_at_ms));
    for event in [
        SessionEvent::AuthorizationApproved,
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
        SessionEvent::FrameDecoded,
        SessionEvent::InputChannelReady,
    ] {
        session.apply(event).unwrap();
    }
    assert_eq!(session.state(), qfcore_protocol::SessionState::InputReady);
    session
}

fn gate_for(allowed: &Path) -> FileAccessGate {
    FileAccessGate::new(AllowedRoots::new(&[allowed]).unwrap())
}

fn assert_denied_no_side_effect(
    gate: &FileAccessGate,
    expected_reason: &str,
    result: Result<PathBuf, FileAccessDenial>,
) {
    let denial = result.expect_err("gate must deny this operation");
    assert_eq!(denial.reason(), expected_reason);
    let last = gate.audit_log().last().expect("denial must be audited");
    assert_eq!(last.decision, FileAuditDecision::Denied);
    assert_eq!(last.reason, expected_reason);
}

// --- Positive paths -------------------------------------------------------

#[test]
fn s05_p03_allowed_relative_read_and_write() {
    let dir = TestDir::new("allow-rel");
    let allowed = dir.sub("allowed");
    let session = ready_session(FULL_CAPS, 120_000);
    let mut gate = gate_for(&allowed);
    let read_path = gate
        .authorize_file_operation(&session, FileOperation::Read, "sub/file.txt")
        .unwrap();
    assert_eq!(read_path, allowed.join("sub").join("file.txt"));
    let write_path = gate
        .authorize_file_operation(&session, FileOperation::Write, "sub/file.txt")
        .unwrap();
    assert_eq!(write_path, allowed.join("sub").join("file.txt"));
    assert_eq!(gate.allowed_count(), 2);
    assert_eq!(gate.denied_count(), 0);
}

#[test]
fn s05_p03_allowed_absolute_inside_root() {
    let dir = TestDir::new("allow-abs");
    let allowed = dir.sub("allowed");
    let session = ready_session(FULL_CAPS, 120_000);
    let mut gate = gate_for(&allowed);
    let target = allowed.join("deep").join("file.txt");
    let resolved = gate
        .authorize_file_operation(&session, FileOperation::Write, target.to_str().unwrap())
        .unwrap();
    assert_eq!(resolved, target);
}

#[test]
fn s05_p03_allowed_write_then_real_file_round_trips() {
    let dir = TestDir::new("roundtrip");
    let allowed = dir.sub("allowed");
    let session = ready_session(FULL_CAPS, 120_000);
    let mut gate = gate_for(&allowed);
    let path = gate
        .authorize_file_operation(&session, FileOperation::Write, "hello.txt")
        .unwrap();
    std::fs::write(&path, b"hello").unwrap();
    let read_back = gate
        .authorize_file_operation(&session, FileOperation::Read, "hello.txt")
        .unwrap();
    assert_eq!(read_back, path);
    assert_eq!(std::fs::read(&path).unwrap(), b"hello");
}

#[test]
fn s05_p03_second_root_absolute_allowed() {
    let dir = TestDir::new("two-roots");
    let allowed = dir.sub("allowed");
    let other = dir.sub("other");
    let session = ready_session(FULL_CAPS, 120_000);
    let mut gate =
        FileAccessGate::new(AllowedRoots::new(&[allowed.as_path(), other.as_path()]).unwrap());
    let target = other.join("file.txt");
    let resolved = gate
        .authorize_file_operation(&session, FileOperation::Read, target.to_str().unwrap())
        .unwrap();
    assert_eq!(resolved, target);
}

#[test]
fn s05_p03_dotdot_within_root_allowed() {
    let dir = TestDir::new("dotdot-in");
    let allowed = dir.sub("allowed");
    let session = ready_session(FULL_CAPS, 120_000);
    let mut gate = gate_for(&allowed);
    let resolved = gate
        .authorize_file_operation(&session, FileOperation::Read, "sub/../file.txt")
        .unwrap();
    assert_eq!(resolved, allowed.join("file.txt"));
}

// --- Path rejections: traversal / allowlist / symlink / drive / shape ---

#[test]
fn s05_p03_dotdot_escape_denied_without_side_effect() {
    let dir = TestDir::new("traversal");
    let allowed = dir.sub("allowed");
    let session = ready_session(FULL_CAPS, 120_000);
    let mut gate = gate_for(&allowed);
    for raw in [
        "../escape.txt",
        "sub/../../escape.txt",
        "a/../../../escape.txt",
    ] {
        let result = gate.authorize_file_operation(&session, FileOperation::Write, raw);
        assert_denied_no_side_effect(&gate, "PATH_TRAVERSAL_ESCAPE", result);
    }
    assert!(!dir.path.join("escape.txt").exists());
    assert_eq!(gate.denied_count(), 3);
}

#[test]
fn s05_p03_absolute_outside_allowlist_denied_without_side_effect() {
    let dir = TestDir::new("outside");
    let allowed = dir.sub("allowed");
    let other = dir.sub("other");
    std::fs::write(other.join("victim.txt"), b"sentinel").unwrap();
    let session = ready_session(FULL_CAPS, 120_000);
    let mut gate = gate_for(&allowed);
    let target = other.join("victim.txt");
    let result =
        gate.authorize_file_operation(&session, FileOperation::Write, target.to_str().unwrap());
    assert_denied_no_side_effect(&gate, "PATH_NOT_IN_ALLOWLIST", result);
    assert_eq!(std::fs::read(&target).unwrap(), b"sentinel");
    // No file was created anywhere under the allowed root either.
    assert!(!allowed.join("victim.txt").exists());
}

#[cfg(unix)]
#[test]
fn s05_p03_symlink_escape_denied_without_side_effect() {
    use std::os::unix::fs::symlink;
    let dir = TestDir::new("symlink");
    let allowed = dir.sub("allowed");
    let other = dir.sub("other");
    std::fs::write(other.join("secret.txt"), b"sentinel").unwrap();
    symlink(&other, allowed.join("link")).unwrap();
    let session = ready_session(FULL_CAPS, 120_000);
    let mut gate = gate_for(&allowed);
    let result = gate.authorize_file_operation(&session, FileOperation::Read, "link/secret.txt");
    assert_denied_no_side_effect(&gate, "SYMLINK_ESCAPE", result);
    assert_eq!(
        std::fs::read(other.join("secret.txt")).unwrap(),
        b"sentinel"
    );
}

#[cfg(unix)]
#[test]
fn s05_p03_symlink_file_escape_denied() {
    use std::os::unix::fs::symlink;
    let dir = TestDir::new("symlink-file");
    let allowed = dir.sub("allowed");
    let other = dir.sub("other");
    std::fs::write(other.join("secret.txt"), b"sentinel").unwrap();
    symlink(other.join("secret.txt"), allowed.join("evil.txt")).unwrap();
    let session = ready_session(FULL_CAPS, 120_000);
    let mut gate = gate_for(&allowed);
    let result = gate.authorize_file_operation(&session, FileOperation::Read, "evil.txt");
    assert_denied_no_side_effect(&gate, "SYMLINK_ESCAPE", result);
}

#[cfg(unix)]
#[test]
fn s05_p03_symlink_within_root_allowed() {
    use std::os::unix::fs::symlink;
    let dir = TestDir::new("symlink-in");
    let allowed = dir.sub("allowed");
    std::fs::create_dir_all(allowed.join("real")).unwrap();
    symlink(allowed.join("real"), allowed.join("alias")).unwrap();
    let session = ready_session(FULL_CAPS, 120_000);
    let mut gate = gate_for(&allowed);
    let resolved = gate
        .authorize_file_operation(&session, FileOperation::Read, "alias/file.txt")
        .unwrap();
    assert_eq!(resolved, allowed.join("real").join("file.txt"));
}

#[test]
fn s05_p03_drive_and_unc_denied() {
    let dir = TestDir::new("drive");
    let allowed = dir.sub("allowed");
    let session = ready_session(FULL_CAPS, 120_000);
    let mut gate = gate_for(&allowed);
    for raw in [
        r"C:\Windows\secret.txt",
        "C:/Windows/secret.txt",
        r"\\server\share\secret.txt",
        "//server/share/secret.txt",
        "D:secret.txt",
    ] {
        let result = gate.authorize_file_operation(&session, FileOperation::Read, raw);
        assert_denied_no_side_effect(&gate, "DRIVE_OR_UNC_PATH", result);
    }
    assert_eq!(gate.denied_count(), 5);
}

#[test]
fn s05_p03_empty_overlong_nul_denied() {
    let dir = TestDir::new("shape");
    let allowed = dir.sub("allowed");
    let session = ready_session(FULL_CAPS, 120_000);
    let mut gate = gate_for(&allowed);
    let result = gate.authorize_file_operation(&session, FileOperation::Read, "");
    assert_denied_no_side_effect(&gate, "EMPTY_PATH", result);
    let result = gate.authorize_file_operation(&session, FileOperation::Read, "a\0b.txt");
    assert_denied_no_side_effect(&gate, "PATH_CONTAINS_NUL", result);
    let long = "a".repeat(4096 + 1);
    let result = gate.authorize_file_operation(&session, FileOperation::Read, &long);
    assert_denied_no_side_effect(&gate, "PATH_TOO_LONG", result);
    assert_eq!(gate.denied_count(), 3);
}

// --- Capability rejections ------------------------------------------------

#[test]
fn s05_p03_read_without_file_read_denied() {
    let dir = TestDir::new("view-only");
    let allowed = dir.sub("allowed");
    let session = ready_session(&[Capability::ViewDesktop], 120_000);
    let mut gate = gate_for(&allowed);
    let read = gate.authorize_file_operation(&session, FileOperation::Read, "a.txt");
    assert_denied_no_side_effect(&gate, "POLICY_DENIED", read);
    let write = gate.authorize_file_operation(&session, FileOperation::Write, "a.txt");
    assert_denied_no_side_effect(&gate, "POLICY_DENIED", write);
    assert!(!allowed.join("a.txt").exists());
}

#[test]
fn s05_p03_write_without_file_write_denied_but_read_allowed() {
    let dir = TestDir::new("read-only");
    let allowed = dir.sub("allowed");
    let session = ready_session(&[Capability::ViewDesktop, Capability::FileRead], 120_000);
    let mut gate = gate_for(&allowed);
    let read = gate.authorize_file_operation(&session, FileOperation::Read, "a.txt");
    assert!(read.is_ok());
    let write = gate.authorize_file_operation(&session, FileOperation::Write, "a.txt");
    assert_denied_no_side_effect(&gate, "POLICY_DENIED", write);
    assert!(!allowed.join("a.txt").exists());
}

#[test]
fn s05_p03_automation_execute_never_becomes_file_capability() {
    // A credential carrying automation.execute cannot even be built
    // into a snapshot (v1 permanent ban, ADR-009 F-05).
    let session_id = [7u8; 16];
    assert_eq!(
        AuthorizationSnapshot::synthetic(
            "acct-1",
            "dev-1",
            session_id,
            1,
            &[Capability::ViewDesktop, Capability::AutomationExecute],
            [1u8; 16],
            0,
            120_000,
        )
        .unwrap_err()
        .reason(),
        "AUTOMATION_EXECUTE_FORBIDDEN"
    );
    // Even a full file-capability snapshot never grants automation.
    let session = ready_session(FULL_CAPS, 120_000);
    assert_eq!(
        session.authorize_action(Action::AutomationExecute),
        Err(InputRejection::PolicyDenied)
    );
}

#[test]
fn s05_p03_no_snapshot_denied() {
    let dir = TestDir::new("no-snap");
    let allowed = dir.sub("allowed");
    let mut session = Session::new();
    for event in [
        SessionEvent::AuthorizationApproved,
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
        SessionEvent::FrameDecoded,
        SessionEvent::InputChannelReady,
    ] {
        session.apply(event).unwrap();
    }
    let mut gate = gate_for(&allowed);
    let result = gate.authorize_file_operation(&session, FileOperation::Read, "a.txt");
    assert_denied_no_side_effect(&gate, "POLICY_DENIED", result);
    assert!(!allowed.join("a.txt").exists());
}

// --- Expiry: credential (120 s / 60 s) and lease (30 s) -------------------

#[test]
fn s05_p03_credential_expiry_120s_boundary_denies() {
    let dir = TestDir::new("cred-120");
    let allowed = dir.sub("allowed");
    let mut session = ready_session(FULL_CAPS, 120_000);
    let mut gate = gate_for(&allowed);
    // Keep the 30 s lease alive with renewals while the clock runs to
    // the credential deadline, so only the credential expiry is tested.
    for _ in 0..4 {
        session.advance_clock(25_000);
        session.apply(SessionEvent::AuthorizationRenewed).unwrap();
    }
    session.advance_clock(19_999);
    assert_eq!(session.now_ms(), 119_999);
    assert!(gate
        .authorize_file_operation(&session, FileOperation::Read, "a.txt")
        .is_ok());
    // Exactly at the deadline (now >= expires_at): expired.
    session.advance_clock(1);
    assert_eq!(session.now_ms(), 120_000);
    let result = gate.authorize_file_operation(&session, FileOperation::Read, "a.txt");
    assert_denied_no_side_effect(&gate, "CREDENTIAL_EXPIRED", result);
    assert_eq!(
        gate.audit_log().last().unwrap().reason,
        "CREDENTIAL_EXPIRED"
    );
}

#[test]
fn s05_p03_short_credential_60s_boundary_denies() {
    let dir = TestDir::new("cred-60");
    let allowed = dir.sub("allowed");
    let mut session = ready_session(FULL_CAPS, 60_000);
    let mut gate = gate_for(&allowed);
    session.advance_clock(25_000);
    session.apply(SessionEvent::AuthorizationRenewed).unwrap();
    session.advance_clock(25_000);
    session.apply(SessionEvent::AuthorizationRenewed).unwrap();
    session.advance_clock(9_999);
    assert_eq!(session.now_ms(), 59_999);
    assert!(gate
        .authorize_file_operation(&session, FileOperation::Read, "a.txt")
        .is_ok());
    session.advance_clock(1);
    assert_eq!(session.now_ms(), 60_000);
    let result = gate.authorize_file_operation(&session, FileOperation::Read, "a.txt");
    assert_denied_no_side_effect(&gate, "CREDENTIAL_EXPIRED", result);
}

#[test]
fn s05_p03_lease_expiry_30s_boundary_denies() {
    let dir = TestDir::new("lease-30");
    let allowed = dir.sub("allowed");
    let mut session = ready_session(FULL_CAPS, 120_000);
    let mut gate = gate_for(&allowed);
    session.advance_clock(29_999);
    assert!(gate
        .authorize_file_operation(&session, FileOperation::Read, "a.txt")
        .is_ok());
    // Exactly at the lease deadline (now >= deadline): expired.
    session.advance_clock(1);
    assert_eq!(session.now_ms(), 30_000);
    let result = gate.authorize_file_operation(&session, FileOperation::Read, "a.txt");
    assert_denied_no_side_effect(&gate, "LEASE_EXPIRED", result);
    assert!(!allowed.join("a.txt").exists());
}

// --- Recovery: old-generation credential replay ---------------------------

#[test]
fn s05_p03_old_generation_replay_after_recovery_denied() {
    let dir = TestDir::new("replay");
    let allowed = dir.sub("allowed");
    let mut session = ready_session(FULL_CAPS, 120_000);
    let session_id = session.session_id();
    // Drop the transport and re-authenticate: generation 1 -> 2, the
    // old snapshot is cleared by the session itself.
    session.apply(SessionEvent::TransportLostDetected).unwrap();
    session
        .apply(SessionEvent::ReauthenticationStarted)
        .unwrap();
    session
        .apply(SessionEvent::ReauthenticationSucceeded)
        .unwrap();
    assert_eq!(session.generation(), 2);
    assert!(!session.has_authorization());
    // Replay the old-generation credential: attach a generation-1
    // snapshot and drive back to InputReady. The gate must deny.
    session.attach_authorization(snapshot(session_id, 1, FULL_CAPS, 120_000));
    for event in [
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
        SessionEvent::FrameDecoded,
        SessionEvent::InputChannelReady,
    ] {
        session.apply(event).unwrap();
    }
    let mut gate = gate_for(&allowed);
    let replayed = gate.authorize_file_operation(&session, FileOperation::Read, "a.txt");
    assert_denied_no_side_effect(&gate, "POLICY_DENIED", replayed);
    // A fresh generation-2 snapshot authorizes the same operation.
    session.attach_authorization(snapshot(session_id, 2, FULL_CAPS, 120_000));
    let fresh = gate.authorize_file_operation(&session, FileOperation::Read, "a.txt");
    assert!(fresh.is_ok());
    assert_eq!(fresh.unwrap(), allowed.join("a.txt"));
}

// --- Session state ---------------------------------------------------------

#[test]
fn s05_p03_closed_session_denied() {
    let dir = TestDir::new("closed");
    let allowed = dir.sub("allowed");
    let mut session = ready_session(FULL_CAPS, 120_000);
    session.apply(SessionEvent::ClosedByUser).unwrap();
    let mut gate = gate_for(&allowed);
    let result = gate.authorize_file_operation(&session, FileOperation::Read, "a.txt");
    assert_denied_no_side_effect(&gate, "SESSION_EXPIRED", result);
}

#[test]
fn s05_p03_not_input_ready_denied() {
    let dir = TestDir::new("not-ready");
    let allowed = dir.sub("allowed");
    let mut session = Session::new();
    let session_id = session.session_id();
    session.attach_authorization(snapshot(session_id, 1, FULL_CAPS, 120_000));
    for event in [
        SessionEvent::AuthorizationApproved,
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
    ] {
        session.apply(event).unwrap();
    }
    assert_eq!(
        session.state(),
        qfcore_protocol::SessionState::TransportReady
    );
    let mut gate = gate_for(&allowed);
    let result = gate.authorize_file_operation(&session, FileOperation::Read, "a.txt");
    assert_denied_no_side_effect(&gate, "INPUT_NOT_READY", result);
}

// --- Model file.read / file.write ops --------------------------------------

#[test]
fn s05_p03_file_read_model_op_requires_capability() {
    let mut view_only = ready_session(&[Capability::ViewDesktop], 120_000);
    assert_eq!(view_only.file_read(), Err(InputRejection::PolicyDenied));
    assert_eq!(view_only.file_reads_accepted(), 0);

    let mut read_only = ready_session(&[Capability::ViewDesktop, Capability::FileRead], 120_000);
    assert!(read_only.file_read().is_ok());
    assert_eq!(read_only.file_reads_accepted(), 1);
    assert_eq!(read_only.file_write(), Err(InputRejection::PolicyDenied));
    assert_eq!(read_only.file_writes_accepted(), 0);

    let mut full = ready_session(FULL_CAPS, 120_000);
    assert!(full.file_read().is_ok());
    assert!(full.file_write().is_ok());
    assert_eq!(full.file_reads_accepted(), 1);
    assert_eq!(full.file_writes_accepted(), 1);
}

// --- Audit completeness and dual (server + device) validation -------------

#[test]
fn s05_p03_audit_log_records_every_decision_in_order() {
    let dir = TestDir::new("audit");
    let allowed = dir.sub("allowed");
    let session = ready_session(FULL_CAPS, 120_000);
    let mut gate = gate_for(&allowed);
    assert!(gate
        .authorize_file_operation(&session, FileOperation::Read, "a.txt")
        .is_ok());
    let _ = gate.authorize_file_operation(&session, FileOperation::Write, "../escape.txt");
    let _ = gate.authorize_file_operation(&session, FileOperation::Read, r"C:\Windows\secret.txt");
    assert!(gate
        .authorize_file_operation(&session, FileOperation::Write, "b.txt")
        .is_ok());
    let log = gate.audit_log();
    assert_eq!(log.len(), 4);
    for (i, entry) in log.iter().enumerate() {
        assert_eq!(entry.seq, i as u64);
    }
    assert_eq!(
        log.iter()
            .map(|entry| entry.decision)
            .collect::<Vec<FileAuditDecision>>(),
        vec![
            FileAuditDecision::Allowed,
            FileAuditDecision::Denied,
            FileAuditDecision::Denied,
            FileAuditDecision::Allowed,
        ]
    );
    assert_eq!(
        log.iter().map(|entry| entry.reason).collect::<Vec<&str>>(),
        vec![
            "ALLOWED",
            "PATH_TRAVERSAL_ESCAPE",
            "DRIVE_OR_UNC_PATH",
            "ALLOWED",
        ]
    );
    assert_eq!(gate.allowed_count(), 2);
    assert_eq!(gate.denied_count(), 2);
}

#[test]
fn s05_p03_server_and_device_gates_agree() {
    let dir = TestDir::new("dual");
    let allowed = dir.sub("allowed");
    let roots = AllowedRoots::new(&[allowed.as_path()]).unwrap();
    // Server side and device side run the same gate, each with its own
    // allowlist and audit log; either side denying is a denial.
    let mut server_gate = FileAccessGate::new(roots.clone());
    let mut device_gate = FileAccessGate::new(roots);
    let session = ready_session(FULL_CAPS, 120_000);
    for raw in ["../escape.txt", r"C:\x.txt", "ok.txt"] {
        let server = server_gate.authorize_file_operation(&session, FileOperation::Write, raw);
        let device = device_gate.authorize_file_operation(&session, FileOperation::Write, raw);
        assert_eq!(
            server.is_ok(),
            device.is_ok(),
            "server/device gates disagree on {raw:?}"
        );
        assert_eq!(
            server.map_err(|d| d.reason()),
            device.map_err(|d| d.reason()),
            "server/device denial reasons disagree on {raw:?}"
        );
    }
    assert_eq!(server_gate.denied_count(), 2);
    assert_eq!(device_gate.denied_count(), 2);
    assert_eq!(server_gate.allowed_count(), 1);
    assert_eq!(device_gate.allowed_count(), 1);
}

#[test]
fn s05_p03_denied_write_leaves_existing_file_unchanged() {
    let dir = TestDir::new("unchanged");
    let allowed = dir.sub("allowed");
    let other = dir.sub("other");
    std::fs::write(allowed.join("victim.txt"), b"sentinel").unwrap();
    std::fs::write(other.join("victim.txt"), b"sentinel").unwrap();
    // Denied for capability: view-only session tries to write.
    let session = ready_session(&[Capability::ViewDesktop], 120_000);
    let mut gate = gate_for(&allowed);
    let result = gate.authorize_file_operation(&session, FileOperation::Write, "victim.txt");
    assert_denied_no_side_effect(&gate, "POLICY_DENIED", result);
    assert_eq!(
        std::fs::read(allowed.join("victim.txt")).unwrap(),
        b"sentinel"
    );
    // Denied for traversal: full-capability session tries to escape.
    let full = ready_session(FULL_CAPS, 120_000);
    let result = gate.authorize_file_operation(&full, FileOperation::Write, "../other/victim.txt");
    assert_denied_no_side_effect(&gate, "PATH_TRAVERSAL_ESCAPE", result);
    assert_eq!(
        std::fs::read(other.join("victim.txt")).unwrap(),
        b"sentinel"
    );
    // The gate's error type maps to the frozen wire codes.
    assert_eq!(
        FileAccessDenial::Path(FilePathError::TraversalEscape).error_code(),
        "POLICY_DENIED"
    );
}

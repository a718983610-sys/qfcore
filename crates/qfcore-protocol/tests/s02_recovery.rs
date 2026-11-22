//! S-07 process-restart recovery (Sprint 02, Phase C).
//!
//! Evidence channel: real loopback TCP between the coordinator process
//! (`s02_coordinator`) and the recovery device process
//! (`s02_recovery_device`). The device drives the library
//! [`RecoveryController`] with real `Instant` time and prints the
//! scheduled vs. measured backoff for every attempt.
//!
//! Threat mapping: TH-04 (old-generation replay), TH-08 (lease bypass),
//! TH-10 (stale input revival), TH-11 (terminated session revival).

mod common;

use common::{admin, kv_fields, Proc};
use qfcore_protocol::recovery::{RecoveryAction, RecoveryCloseReason, RecoveryController};
use qfcore_protocol::revocation::RevocationReason;
use qfcore_protocol::SessionState;
use std::time::Duration;

fn spawn_coord(extra: &[&str]) -> (Proc, u16) {
    let mut args: Vec<&str> = vec!["--port", "0"];
    args.extend_from_slice(extra);
    let mut coord = Proc::spawn("s02_coordinator", &args);
    let port = coord.wait_port();
    coord
        .wait_contains("READY", Duration::from_secs(15))
        .expect("coordinator READY");
    (coord, port)
}

fn spawn_recovery(port: u16, device_id: &str, lease_ms: u64) -> Proc {
    let mut device = Proc::spawn(
        "s02_recovery_device",
        &[
            "--coordinator",
            &format!("127.0.0.1:{port}"),
            "--device-id",
            device_id,
            "--lease-ms",
            &lease_ms.to_string(),
        ],
    );
    match device.wait_contains("INITIAL InputReady", Duration::from_secs(15)) {
        Some(_) => device,
        None => panic!("recovery device did not reach InputReady"),
    }
}

fn session_line(device: &mut Proc) -> String {
    device
        .seen
        .iter()
        .find(|l| l.starts_with("SESSION "))
        .cloned()
        .unwrap_or_default()
}

/// Parse all `BACKOFF attempt=<n> scheduled_ms=<s> measured_ms=<m>` lines
/// seen so far into (attempt, scheduled, measured) triples.
fn backoffs(device: &Proc) -> Vec<(u64, u64, u64)> {
    device
        .seen
        .iter()
        .filter(|l| l.starts_with("BACKOFF "))
        .filter_map(|l| {
            let kv = kv_fields(l);
            Some((
                kv.get("attempt")?.parse().ok()?,
                kv.get("scheduled_ms")?.parse().ok()?,
                kv.get("measured_ms")?.parse().ok()?,
            ))
        })
        .collect()
}

// --- Unit: controller (injectable time, no sleep) --------------------------

#[test]
fn s07_unit_backoff_schedule_is_1s_2s_4s() {
    let mut c = RecoveryController::new([1u8; 16], 1, 30_000);
    c.queue_unconfirmed();
    c.transport_lost(0);
    assert_eq!(c.next_backoff_ms(), Some(1_000));
    c.start_recovery().unwrap();
    assert_eq!(
        c.reauth_transient_failure(),
        RecoveryAction::RetryAfterMs(1_000)
    );
    assert_eq!(c.next_backoff_ms(), Some(2_000));
    c.start_recovery().unwrap();
    assert_eq!(
        c.reauth_transient_failure(),
        RecoveryAction::RetryAfterMs(2_000)
    );
    assert_eq!(c.next_backoff_ms(), Some(4_000));
}

#[test]
fn s07_unit_old_session_never_resumed_after_closed() {
    let mut c = RecoveryController::new([1u8; 16], 1, 30_000);
    c.transport_lost(0);
    c.start_recovery().unwrap();
    assert_eq!(
        c.reauth_permanent_rejection(RevocationReason::AdminRevoked),
        RecoveryAction::Closed(RecoveryCloseReason::PermanentRejection(
            RevocationReason::AdminRevoked
        ))
    );
    assert_eq!(c.state(), SessionState::Closed);
    assert!(c.start_recovery().is_err());
}

// --- Integration: S-07-T1 ---------------------------------------------------

#[test]
fn s07_t1_restart_gets_new_session_id_and_old_credential_refused() {
    let (mut coord, port) = spawn_coord(&["--lease-ms", "30000"]);
    let mut first = spawn_recovery(port, "dev-rec-t1", 30_000);
    let first_session = session_line(&mut first);
    assert!(first_session.starts_with("SESSION "));
    // Kill the process (a real process restart, not a model reset).
    first.kill();
    let mut second = spawn_recovery(port, "dev-rec-t1", 30_000);
    let second_session = session_line(&mut second);
    assert_ne!(
        first_session, second_session,
        "restart reused the old session id"
    );
    // The first device's single-use credential is bound to its session
    // id (cred-dev-rec-t1-<session_hex>): replaying it raw is refused,
    // while the restarted device minted a fresh one from its own new
    // session id and was accepted.
    let first_hex = first_session
        .strip_prefix("SESSION ")
        .expect("SESSION line malformed");
    let first_cred = format!("cred-dev-rec-t1-{first_hex}");
    use std::io::{BufRead, BufReader, Write};
    let stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("raw connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    writer.write_all(b"HELLO dev-rec-t1\n").unwrap();
    writer.flush().unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.trim().starts_with("WELCOME"));
    writer
        .write_all(format!("HANDSHAKE dev-rec-t1 {first_cred}\n").as_bytes())
        .unwrap();
    writer.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "HANDSHAKE_DENIED ALREADY_USED");
    second.kill();
    coord.reap();
}

// --- Integration: S-07-T2 ---------------------------------------------------

#[test]
fn s07_t2_three_recoveries_with_measured_1s_2s_4s_backoff() {
    let (mut coord, port) = spawn_coord(&["--lease-ms", "30000"]);
    let mut device = spawn_recovery(port, "dev-rec-t2", 30_000);
    // Fail all three re-handshakes transiently, then drop the transport.
    let replies = admin(port, &["FAIL_TRANSIENT dev-rec-t2 3", "DROP dev-rec-t2"]);
    assert_eq!(replies, vec!["OK", "OK DROPPED"]);
    let closed = device
        .wait_contains("CLOSED AttemptsExhausted", Duration::from_secs(30))
        .expect("device did not close after three transient failures");
    println!("T2 closed: {closed}");
    let measured = backoffs(&device);
    println!("T2 backoffs (attempt, scheduled, measured): {measured:?}");
    assert_eq!(measured.len(), 3, "expected three backoff sleeps");
    for (attempt, scheduled, actual) in &measured {
        let expected = [1_000u64, 2_000, 4_000][(*attempt - 1) as usize];
        assert_eq!(*scheduled, expected, "attempt {attempt} scheduled wrong");
        assert!(
            (*actual as i64 - expected as i64).abs() <= 1_500,
            "attempt {attempt}: measured {actual} ms, scheduled {expected} ms"
        );
        assert!(
            *actual >= expected.saturating_sub(100),
            "attempt {attempt}: measured {actual} ms is far below scheduled {expected} ms"
        );
    }
    device.reap();
    coord.reap();
}

// --- Integration: S-07-T3 ---------------------------------------------------

#[test]
fn s07_t3_transient_failure_retries_then_full_path_recovery() {
    let (mut coord, port) = spawn_coord(&["--lease-ms", "30000"]);
    let mut device = spawn_recovery(port, "dev-rec-t3a", 30_000);
    let replies = admin(port, &["FAIL_TRANSIENT dev-rec-t3a 1", "DROP dev-rec-t3a"]);
    assert_eq!(replies, vec!["OK", "OK DROPPED"]);
    let recovered = device
        .wait_contains("RECOVERED", Duration::from_secs(30))
        .expect("device did not recover after one transient failure");
    assert!(
        recovered.contains("generation=2"),
        "recovery must bump generation: {recovered}"
    );
    // The PATH line was printed just before RECOVERED; it is in `seen`.
    let path = device
        .seen
        .iter()
        .find(|l| l.starts_with("PATH "))
        .expect("no PATH line printed")
        .clone();
    assert!(
        path.contains(
            "TransportLost Recovering Authorized Connecting TransportReady FirstFrame InputReady"
        ),
        "recovery did not walk the full path: {path}"
    );
    // Two backoff sleeps: 1 s before attempt 1 (transient failure),
    // 2 s before attempt 2 (recovery succeeds, generation bumps).
    let measured = backoffs(&device);
    assert_eq!(measured.len(), 2, "expected two attempts: {measured:?}");
    assert_eq!(measured[0].1, 1_000);
    assert_eq!(measured[1].1, 2_000);
    device.reap();
    coord.reap();
}

#[test]
fn s07_t3_permanent_rejection_closes_at_once_no_retry_loop() {
    let (mut coord, port) = spawn_coord(&["--lease-ms", "30000"]);
    let mut device = spawn_recovery(port, "dev-rec-t3b", 30_000);
    // Drop first, then revoke while disconnected: the re-handshake is
    // permanently refused and the device must close without retrying.
    let replies = admin(
        port,
        &["DROP dev-rec-t3b", "REVOKE dev-rec-t3b ADMIN_REVOKED"],
    );
    assert_eq!(replies, vec!["OK DROPPED", "OK REVOKED"]);
    let closed = device
        .wait_contains("CLOSED PermanentRejection", Duration::from_secs(30))
        .expect("device did not close on permanent rejection");
    assert!(closed.contains("ADMIN_REVOKED"));
    // Exactly one backoff sleep happened (before the single attempt);
    // there is no second attempt after a permanent rejection.
    let measured = backoffs(&device);
    assert_eq!(
        measured.len(),
        1,
        "permanent rejection must not loop: {measured:?}"
    );
    device.reap();
    coord.reap();
}

// --- Integration: S-07-T4 ---------------------------------------------------

#[test]
fn s07_t4_lease_expiry_during_recovery_closes_at_once() {
    // 6 s lease: attempts sleep 1 s + 2 s + 4 s, so the lease must expire
    // before the third attempt and recovery must stop there.
    let (mut coord, port) = spawn_coord(&["--lease-ms", "6000"]);
    let mut device = spawn_recovery(port, "dev-rec-t4", 6_000);
    let replies = admin(port, &["FAIL_TRANSIENT dev-rec-t4 3", "DROP dev-rec-t4"]);
    assert_eq!(replies, vec!["OK", "OK DROPPED"]);
    let closed = device
        .wait_contains("CLOSED LeaseExpiredDuringRecovery", Duration::from_secs(30))
        .expect("device did not close when the lease expired mid-recovery");
    println!("T4 closed: {closed}");
    // All three backoff sleeps happen (1 s + 2 s + 4 s), but the lease
    // check after the third sleep closes recovery before the third
    // handshake runs: no attempt-3 re-auth line may appear.
    let measured = backoffs(&device);
    assert_eq!(
        measured.len(),
        3,
        "expected three backoff sleeps before lease expiry: {measured:?}"
    );
    assert!(
        !device
            .seen
            .iter()
            .any(|l| l.starts_with("REAUTH_TRANSIENT attempt=3")
                || l.starts_with("CONNECT_FAILED attempt=3")
                || l.starts_with("HANDSHAKE_IO_ERROR attempt=3")),
        "attempt 3 must never re-authenticate: {:?}",
        device.seen
    );
    device.reap();
    coord.reap();
}

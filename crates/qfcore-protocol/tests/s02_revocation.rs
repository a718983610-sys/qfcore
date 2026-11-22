//! S-06 real revocation propagation (Sprint 02, Phase C).
//!
//! Evidence channel: real loopback TCP between the coordinator process
//! (`s02_coordinator`) and the device process (`s02_revocation_device`). T1 measures
//! the online-revocation latency over 11 repeated runs and reports the
//! P99 (nearest-rank) — never a single run. T2 uses the real 30 s lease.
//!
//! Threat mapping: TH-09 (revocation bypass), TH-08 (lease bypass),
//! TH-05 (expired / reused credential).

mod common;

use common::{admin, trailing_unix_ms, Proc};
use qfcore_protocol::revocation::{
    percentile_nearest_rank, Coordinator, DeviceEndpoint, Lease, RevocationReason,
};
use std::time::{Duration, Instant};

// --- Unit: coordinator + endpoint ------------------------------------------

#[test]
fn s06_unit_revoke_blocks_lease_issue_renew_and_handshake() {
    let mut coord = Coordinator::new();
    coord.issue_lease("dev-1", 0, 30_000).unwrap();
    coord.revoke("dev-1", RevocationReason::AdminRevoked, 1_000);
    assert_eq!(
        coord
            .issue_lease("dev-1", 2_000, 30_000)
            .unwrap_err()
            .to_string(),
        "revoked: ADMIN_REVOKED"
    );
    assert!(coord.renew_lease("dev-1", 2_000, 30_000).is_err());
    assert!(coord.handshake("dev-1", "cred-1").is_err());
    assert!(!coord.handshake_allowed("dev-1"));
}

#[test]
fn s06_unit_lease_expiry_is_exact_boundary() {
    let lease = Lease {
        device_id_hash: 0,
        issued_at_mono_ms: 0,
        expires_at_mono_ms: 30_000,
    };
    assert!(!lease.is_expired(29_999));
    assert!(lease.is_expired(30_000));
    assert_eq!(lease.remaining_ms(25_000), 5_000);
    assert_eq!(lease.remaining_ms(30_000), 0);
}

// --- Integration helpers ---------------------------------------------------

struct Rig {
    coord: Proc,
    port: u16,
}

fn spawn_coord(extra: &[&str]) -> Rig {
    let mut args: Vec<&str> = vec!["--port", "0"];
    args.extend_from_slice(extra);
    let mut coord = Proc::spawn("s02_coordinator", &args);
    let port = coord.wait_port();
    coord
        .wait_contains("READY", Duration::from_secs(15))
        .expect("coordinator READY");
    Rig { coord, port }
}

fn spawn_device(port: u16, device_id: &str, lease_ms: u64, renew_ms: u64) -> Proc {
    let mut device = Proc::spawn(
        "s02_revocation_device",
        &[
            "--coordinator",
            &format!("127.0.0.1:{port}"),
            "--device-id",
            device_id,
            "--lease-ms",
            &lease_ms.to_string(),
            "--renew-ms",
            &renew_ms.to_string(),
        ],
    );
    device
        .wait_contains("STATE Active", Duration::from_secs(15))
        .expect("device Active");
    device
}

impl Rig {
    fn stop(mut self) {
        self.coord.reap();
    }
}

// --- Integration: S-06-T1 (11 runs, P99) -----------------------------------

#[test]
fn s06_t1_online_revocation_p99_le_10s_over_11_runs() {
    let mut samples_ms: Vec<u64> = Vec::new();
    for run in 1..=11u32 {
        let rig = spawn_coord(&["--lease-ms", "30000"]);
        let mut device = spawn_device(rig.port, "dev-t1", 30_000, 10_000);
        // Let one renewal happen so the session is proven live.
        std::thread::sleep(Duration::from_millis(500));
        let t0 = Instant::now();
        let replies = admin(rig.port, &["REVOKE dev-t1 ADMIN_REVOKED"]);
        assert_eq!(replies, vec!["OK REVOKED"]);
        let closed = device
            .wait_contains("CLOSED RevocationNotice", Duration::from_secs(15))
            .expect("device did not close on revocation");
        let latency = t0.elapsed().as_millis() as u64;
        let device_ts = trailing_unix_ms(&closed).unwrap_or(0);
        println!("T1 run {run}: latency_ms={latency} device_closed_ts={device_ts}");
        samples_ms.push(latency);
        device.reap();
        rig.stop();
    }
    samples_ms.sort_unstable();
    let p99 = percentile_nearest_rank(samples_ms.clone(), 99.0).unwrap();
    println!("T1 samples_ms={samples_ms:?} p99_ms={p99}");
    assert!(
        p99 <= 10_000,
        "S-06-T1 P99 {p99} ms exceeds the 10 s target (samples: {samples_ms:?})"
    );
}

// --- Integration: S-06-T2 (lost notice, real 30 s lease) -------------------

#[test]
fn s06_t2_lost_notice_device_stops_within_remaining_lease() {
    let rig = spawn_coord(&["--lease-ms", "30000", "--drop-revoke"]);
    let mut device = spawn_device(rig.port, "dev-t2", 30_000, 10_000);
    std::thread::sleep(Duration::from_millis(500));
    let t0 = Instant::now();
    // Revoke with the notice dropped, then cut the connection so no
    // renewal answer can arrive either: only the lease deadline is left.
    let replies = admin(rig.port, &["REVOKE dev-t2 ADMIN_REVOKED", "DROP dev-t2"]);
    assert_eq!(replies, vec!["OK REVOKED", "OK DROPPED"]);
    let closed = device
        .wait_contains("CLOSED LeaseExpired", Duration::from_secs(35))
        .expect("device did not stop after lost revocation notice");
    let elapsed = t0.elapsed().as_millis() as u64;
    println!("T2 closed_line={closed} elapsed_from_revoke_ms={elapsed}");
    assert!(
        elapsed <= 30_000,
        "S-06-T2 device stopped {elapsed} ms after revocation, over the 30 s lease"
    );
    device.reap();
    rig.stop();
}

// --- Integration: S-06-T3 (revoked while disconnected) ----------------------

#[test]
fn s06_t3_revocation_during_outage_blocks_recovery_and_renewal() {
    let rig = spawn_coord(&["--lease-ms", "30000"]);
    let mut device = spawn_device(rig.port, "dev-t3", 30_000, 10_000);
    std::thread::sleep(Duration::from_millis(300));
    // Drop the transport first, then revoke while disconnected.
    let replies = admin(rig.port, &["DROP dev-t3", "REVOKE dev-t3 ADMIN_REVOKED"]);
    assert_eq!(replies, vec!["OK DROPPED", "OK REVOKED"]);
    // The first device keeps its lease until expiry (it never learns of
    // the revocation); what must fail is any NEW handshake / recovery.
    let mut retry = Proc::spawn(
        "s02_revocation_device",
        &[
            "--coordinator",
            &format!("127.0.0.1:{}", rig.port),
            "--device-id",
            "dev-t3",
            "--lease-ms",
            "30000",
            "--renew-ms",
            "10000",
        ],
    );
    let denied = retry
        .wait_contains("CLOSED HelloDenied", Duration::from_secs(15))
        .expect("recovery handshake was not refused after revocation");
    assert!(denied.contains("REVOKED"), "unexpected denial: {denied}");
    retry.reap();
    device.reap();
    rig.stop();
}

// --- Integration: S-06-T4 (revocation + expiry, credential reuse) ----------

#[test]
fn s06_t4_revocation_beats_expiry_and_credential_cannot_handshake() {
    // Unit half: a notice arriving at the exact expiry moment still
    // records the revocation as the close reason (revocation wins).
    let mut device = DeviceEndpoint::new(
        "dev-t4",
        Lease {
            device_id_hash: 0,
            issued_at_mono_ms: 0,
            expires_at_mono_ms: 30_000,
        },
    );
    device.on_revocation_notice(&qfcore_protocol::revocation::RevocationNotice {
        device_id: "dev-t4".to_string(),
        reason: RevocationReason::AdminRevoked,
        issued_at_unix_ms: 30_000,
    });
    assert_eq!(
        device.closed_reason(),
        Some(
            qfcore_protocol::revocation::DeviceCloseReason::RevocationNotice(
                RevocationReason::AdminRevoked
            )
        )
    );
    assert!(device.operate().is_err());

    // Integration half: after revocation, a fresh handshake presenting a
    // credential is refused by the coordinator over a real socket.
    let rig = spawn_coord(&["--lease-ms", "30000"]);
    let mut device_proc = spawn_device(rig.port, "dev-t4b", 30_000, 10_000);
    std::thread::sleep(Duration::from_millis(300));
    let replies = admin(rig.port, &["REVOKE dev-t4b ADMIN_REVOKED"]);
    assert_eq!(replies, vec!["OK REVOKED"]);
    let closed = device_proc
        .wait_contains("CLOSED RevocationNotice", Duration::from_secs(15))
        .expect("device did not close on revocation");
    assert!(closed.contains("ADMIN_REVOKED"));
    device_proc.reap();
    // Raw handshake attempt with a fresh credential id.
    use std::io::{BufRead, BufReader, Write};
    let stream = std::net::TcpStream::connect(("127.0.0.1", rig.port)).expect("raw connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    writer.write_all(b"HELLO dev-t4b\n").unwrap();
    writer.flush().unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(
        line.trim() == "HELLO_DENIED REVOKED",
        "revoked device got a new session: {}",
        line.trim()
    );
    rig.stop();
}

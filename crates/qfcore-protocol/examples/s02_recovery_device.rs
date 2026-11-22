//! S-07 process-restart recovery device process (experiment).
//!
//! Connects to the experiment coordinator (`examples/s02_coordinator.rs`)
//! over a real loopback TCP socket, reaches `InputReady`, queues two
//! unconfirmed non-idempotent operations, and then waits for the transport
//! to be dropped (the test harness asks the coordinator to `DROP` the
//! connection). It then recovers with the library [`RecoveryController`]
//! and prints every step with timestamps:
//!
//! * `SESSION <hex>` — fresh CSPRNG session id for this process.
//! * `INITIAL InputReady <unix_ms> generation=1` — first handshake done.
//! * `QUEUED_UNCONFIRMED 2` — two unconfirmed operations exist.
//! * `STATE TransportLost <unix_ms> dropped_unconfirmed=2` — transport
//!   lost; the unconfirmed operations are dropped, never replayed.
//! * `BACKOFF attempt=<n> scheduled_ms=<s> measured_ms=<m>` — the real
//!   sleep before attempt `n` (scheduled 1 s / 2 s / 4 s).
//! * `REAUTH_TRANSIENT attempt=<n>` — the coordinator refused the
//!   re-handshake transiently; one attempt consumed.
//! * `PATH TransportLost Recovering Authorized Connecting TransportReady
//!   FirstFrame InputReady` — the full recovery path actually walked.
//! * `RECOVERED <unix_ms> generation=<g>` — recovery succeeded.
//! * `CLOSED AttemptsExhausted <unix_ms>` — three transient failures.
//! * `CLOSED PermanentRejection <reason> <unix_ms>` — revoked / unbound
//!   / forged / expired during recovery: closed at once, no retry loop.
//! * `CLOSED LeaseExpiredDuringRecovery <unix_ms>` — the lease ran out
//!   mid-recovery: closed at once, no further retry (S-07-T4).
//!
//! Each recovery attempt uses a fresh single-use credential
//! (`cred-<device>-<attempt>`); the coordinator refuses a reused one.
//!
//! Usage: `s02_recovery_device --coordinator 127.0.0.1:<port>
//! --device-id <id> [--lease-ms 30000]`.

use qfcore_protocol::nonce::now_unix_ms;
use qfcore_protocol::recovery::{RecoveryAction, RecoveryController};
use qfcore_protocol::revocation::RevocationReason;
use std::env;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::net::TcpStream;
use std::process::ExitCode;
use std::time::{Duration, Instant};

struct Clock {
    start: Instant,
}

impl Clock {
    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

/// What `connect_and_hello` can fail with. A revoked device is a
/// permanent rejection (S-07-T3): it must close at once, never retry as
/// if the failure were transient.
enum ConnectError {
    Revoked,
    Io(std::io::Error),
}

impl From<std::io::Error> for ConnectError {
    fn from(e: std::io::Error) -> Self {
        ConnectError::Io(e)
    }
}

fn connect_and_hello(
    coordinator: &str,
    device_id: &str,
) -> Result<(TcpStream, BufReader<TcpStream>, String, u64), ConnectError> {
    let stream = TcpStream::connect(coordinator)?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(5_000)));
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    writer.write_all(format!("HELLO {device_id}\n").as_bytes())?;
    writer.flush()?;
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let welcome = line.trim().to_string();
    if welcome.starts_with("HELLO_DENIED REVOKED") {
        return Err(ConnectError::Revoked);
    }
    if welcome.starts_with("HELLO_DENIED") {
        return Err(ConnectError::Io(std::io::Error::other(format!(
            "coordinator refused new session: {welcome}"
        ))));
    }
    let mut parts = welcome.split_ascii_whitespace();
    if parts.next() != Some("WELCOME") {
        return Err(ConnectError::Io(std::io::Error::other(format!(
            "unexpected first line: {welcome}"
        ))));
    }
    let session = parts.next().unwrap_or("").to_string();
    let lease_ms: u64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    // Return the writer through the cloned stream: the caller keeps the
    // TcpStream (writer) and the BufReader (reader).
    Ok((writer, reader, session, lease_ms))
}

/// Send a handshake with a fresh credential and read one reply line.
fn handshake(
    writer: &mut TcpStream,
    reader: &mut BufReader<TcpStream>,
    device_id: &str,
    credential: &str,
) -> std::io::Result<String> {
    writer.write_all(format!("HANDSHAKE {device_id} {credential}\n").as_bytes())?;
    writer.flush()?;
    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut coordinator = String::new();
    let mut device_id = String::new();
    let mut lease_ms: u64 = 30_000;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--coordinator" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    coordinator = v.clone();
                }
            }
            "--device-id" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    device_id = v.clone();
                }
            }
            "--lease-ms" => {
                i += 1;
                lease_ms = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(30_000);
            }
            _ => {}
        }
        i += 1;
    }
    if coordinator.is_empty() || device_id.is_empty() {
        eprintln!("usage: s02_recovery_device --coordinator <addr> --device-id <id>");
        return ExitCode::from(2);
    }
    let clock = Clock {
        start: Instant::now(),
    };
    let session_id = match RecoveryController::new_session_id() {
        Ok(id) => id,
        Err(e) => {
            eprintln!("cannot mint session id: {e}");
            return ExitCode::from(1);
        }
    };
    let session_hex: String = session_id.iter().map(|b| format!("{b:02x}")).collect();
    println!("SESSION {session_hex}");
    let _ = std::io::stdout().flush();
    // Every credential this process mints is bound to its fresh session
    // id, so a restarted process never re-presents a credential a
    // previous incarnation already consumed (single-use handshake).
    let cred_base = format!("cred-{device_id}-{session_hex}");

    // Phase 1: initial handshake -> InputReady.
    let (mut writer, mut reader, _coord_session, granted_lease) =
        match connect_and_hello(&coordinator, &device_id) {
            Ok(v) => v,
            Err(ConnectError::Revoked) => {
                println!("CLOSED RevokedBeforeConnect {}", now_unix_ms());
                return ExitCode::SUCCESS;
            }
            Err(ConnectError::Io(e)) => {
                eprintln!("initial connect failed: {e}");
                return ExitCode::from(1);
            }
        };
    let granted_lease = if granted_lease == 0 {
        lease_ms
    } else {
        granted_lease
    };
    let reply = match handshake(&mut writer, &mut reader, &device_id, &cred_base) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("initial handshake failed: {e}");
            return ExitCode::from(1);
        }
    };
    if !reply.starts_with("HANDSHAKE_OK") {
        println!("CLOSED HandshakeDenied {reply} {}", now_unix_ms());
        return ExitCode::SUCCESS;
    }
    let mut controller = RecoveryController::new(session_id, 1, clock.now_ms() + granted_lease);
    controller.queue_unconfirmed();
    controller.queue_unconfirmed();
    println!("INITIAL InputReady {} generation=1", now_unix_ms());
    println!("QUEUED_UNCONFIRMED 2");
    let _ = std::io::stdout().flush();

    // Phase 2: wait for the transport to drop (EOF), then recover.
    let _ = writer.set_read_timeout(Some(Duration::from_millis(500)));
    let mut line = String::new();
    let dropped = loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break true,
            Ok(_) => {
                if line.trim().starts_with("REVOKED") {
                    // Revoked while still connected: S-06 path, not S-07.
                    println!("CLOSED RevokedWhileConnected {}", now_unix_ms());
                    return ExitCode::SUCCESS;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                // Lease check while waiting: a lease expiring before any
                // transport loss also closes the session (F-01).
                if controller.check_lease(clock.now_ms())
                    == RecoveryAction::Closed(
                        qfcore_protocol::recovery::RecoveryCloseReason::LeaseExpiredDuringRecovery,
                    )
                {
                    println!("CLOSED LeaseExpired {}", now_unix_ms());
                    return ExitCode::SUCCESS;
                }
            }
            Err(_) => break true,
        }
    };
    if !dropped {
        return ExitCode::SUCCESS;
    }
    controller.transport_lost(clock.now_ms());
    println!(
        "STATE TransportLost {} dropped_unconfirmed={}",
        now_unix_ms(),
        controller.dropped_unconfirmed_total()
    );
    let _ = std::io::stdout().flush();

    // Phase 3: recovery loop, at most 3 attempts, backoff 1 s / 2 s / 4 s
    // before attempts 1 / 2 / 3. The sleep is measured with a real clock.
    loop {
        if let RecoveryAction::Closed(_) = controller.check_lease(clock.now_ms()) {
            println!("CLOSED LeaseExpiredDuringRecovery {}", now_unix_ms());
            return ExitCode::SUCCESS;
        }
        let attempt_no = controller.attempts() + 1;
        let scheduled = match controller.next_backoff_ms() {
            Some(ms) => ms,
            None => {
                println!("CLOSED AttemptsExhausted {}", now_unix_ms());
                return ExitCode::SUCCESS;
            }
        };
        if controller.start_recovery().is_err() {
            println!("CLOSED RecoveryStartFailed {}", now_unix_ms());
            return ExitCode::SUCCESS;
        }
        let sleep_start = Instant::now();
        std::thread::sleep(Duration::from_millis(scheduled));
        let measured = sleep_start.elapsed().as_millis() as u64;
        controller.record_measured_backoff(measured);
        println!("BACKOFF attempt={attempt_no} scheduled_ms={scheduled} measured_ms={measured}");
        let _ = std::io::stdout().flush();
        if let RecoveryAction::Closed(_) = controller.check_lease(clock.now_ms()) {
            println!("CLOSED LeaseExpiredDuringRecovery {}", now_unix_ms());
            return ExitCode::SUCCESS;
        }

        let (mut w2, mut r2, _, _) = match connect_and_hello(&coordinator, &device_id) {
            Ok(v) => v,
            Err(ConnectError::Revoked) => {
                // Revoked while disconnected: permanent rejection, no retry.
                controller.reauth_permanent_rejection(RevocationReason::AdminRevoked);
                println!("CLOSED PermanentRejection ADMIN_REVOKED {}", now_unix_ms());
                println!("BACKOFF_MEASURED {:?}", controller.measured_backoff_ms());
                return ExitCode::SUCCESS;
            }
            Err(ConnectError::Io(e)) => {
                // Connect itself failed: a transient failure.
                println!("CONNECT_FAILED attempt={attempt_no} {e}");
                match controller.reauth_transient_failure() {
                    RecoveryAction::RetryAfterMs(_) => continue,
                    RecoveryAction::Closed(_) => {
                        println!("CLOSED AttemptsExhausted {}", now_unix_ms());
                        println!("BACKOFF_MEASURED {:?}", controller.measured_backoff_ms());
                        return ExitCode::SUCCESS;
                    }
                    RecoveryAction::Continue => continue,
                }
            }
        };
        let cred = format!("{cred_base}-r{attempt_no}");
        let reply = match handshake(&mut w2, &mut r2, &device_id, &cred) {
            Ok(r) => r,
            Err(e) => {
                println!("HANDSHAKE_IO_ERROR attempt={attempt_no} {e}");
                match controller.reauth_transient_failure() {
                    RecoveryAction::RetryAfterMs(_) => continue,
                    RecoveryAction::Closed(_) => {
                        println!("CLOSED AttemptsExhausted {}", now_unix_ms());
                        return ExitCode::SUCCESS;
                    }
                    RecoveryAction::Continue => continue,
                }
            }
        };
        if reply == "HANDSHAKE_DENIED TRANSIENT" {
            println!("REAUTH_TRANSIENT attempt={attempt_no}");
            match controller.reauth_transient_failure() {
                RecoveryAction::RetryAfterMs(_) => continue,
                RecoveryAction::Closed(_) => {
                    println!("CLOSED AttemptsExhausted {}", now_unix_ms());
                    println!("BACKOFF_MEASURED {:?}", controller.measured_backoff_ms());
                    return ExitCode::SUCCESS;
                }
                RecoveryAction::Continue => continue,
            }
        }
        if reply == "HANDSHAKE_DENIED REVOKED" {
            controller.reauth_permanent_rejection(RevocationReason::AdminRevoked);
            println!("CLOSED PermanentRejection ADMIN_REVOKED {}", now_unix_ms());
            println!("BACKOFF_MEASURED {:?}", controller.measured_backoff_ms());
            return ExitCode::SUCCESS;
        }
        if let Some(rest) = reply.strip_prefix("HANDSHAKE_OK ") {
            let new_lease: u64 = rest.parse().unwrap_or(lease_ms);
            if controller
                .reauth_success(clock.now_ms(), new_lease)
                .is_err()
            {
                println!("CLOSED ReauthSuccessFailed {}", now_unix_ms());
                return ExitCode::SUCCESS;
            }
            let _ = controller.connect();
            let _ = controller.transport_ready();
            let _ = controller.first_frame();
            let _ = controller.input_ready();
            let path: Vec<String> = controller.path().iter().map(|s| format!("{s:?}")).collect();
            println!("PATH {}", path.join(" "));
            println!(
                "RECOVERED {} generation={}",
                now_unix_ms(),
                controller.generation()
            );
            println!("BACKOFF_MEASURED {:?}", controller.measured_backoff_ms());
            return ExitCode::SUCCESS;
        }
        println!("CLOSED HandshakeDenied {reply} {}", now_unix_ms());
        return ExitCode::SUCCESS;
    }
}

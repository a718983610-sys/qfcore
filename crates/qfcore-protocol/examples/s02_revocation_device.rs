//! S-06 revocation device process (experiment).
//!
//! Connects to the experiment coordinator (`examples/s02_coordinator.rs`)
//! over a real loopback TCP socket, holds a lease, renews it every
//! `--renew-ms`, and prints every state change with a Unix-ms timestamp:
//!
//! * `STATE Active <unix_ms> session=<hex>` — handshake done, lease live.
//! * `RENEW_OK <unix_ms>` — a renewal succeeded, lease extended.
//! * `RENEW_TIMEOUT <unix_ms>` — a renewal got no answer (transport
//!   failure); the device keeps running until its lease deadline.
//! * `CONNECTION_LOST <unix_ms>` — the coordinator closed the socket.
//! * `CLOSED RevocationNotice <reason> <unix_ms>` — the revocation
//!   notice arrived: closed immediately (S-06-T1).
//! * `CLOSED RenewalRefused <reason> <unix_ms>` — the coordinator
//!   explicitly refused a renewal: closed at once.
//! * `CLOSED LeaseExpired <unix_ms>` — the lease ran out with no notice
//!   and no renewal: the lost-notice fallback (S-06-T2, at most the
//!   remaining lease after the revocation).
//!
//! Usage: `s02_revocation_device --coordinator 127.0.0.1:<port> --device-id <id>
//! [--lease-ms 30000] [--renew-ms 10000]`.

use qfcore_protocol::nonce::now_unix_ms;
use std::env;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::net::TcpStream;
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut coordinator = String::new();
    let mut device_id = String::new();
    let mut lease_ms: u64 = 30_000;
    let mut renew_ms: u64 = 10_000;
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
            "--renew-ms" => {
                i += 1;
                renew_ms = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(10_000);
            }
            _ => {}
        }
        i += 1;
    }
    if coordinator.is_empty() || device_id.is_empty() {
        eprintln!("usage: s02_revocation_device --coordinator <addr> --device-id <id>");
        return ExitCode::from(2);
    }
    let stream = match TcpStream::connect(coordinator.as_str()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("connect failed: {e}");
            return ExitCode::from(1);
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    if writer
        .write_all(format!("HELLO {device_id}\n").as_bytes())
        .is_err()
    {
        return ExitCode::from(1);
    }
    let _ = writer.flush();
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(_) => {}
        Err(e) => {
            eprintln!("no WELCOME: {e}");
            return ExitCode::from(1);
        }
    }
    let welcome = line.trim().to_string();
    if welcome.starts_with("HELLO_DENIED") {
        // The coordinator refused a new session (e.g. revoked device).
        println!("CLOSED HelloDenied {} {}", welcome, now_unix_ms());
        let _ = std::io::stdout().flush();
        return ExitCode::SUCCESS;
    }
    let mut parts = welcome.split_ascii_whitespace();
    if parts.next() != Some("WELCOME") {
        eprintln!("unexpected first line: {welcome}");
        return ExitCode::from(1);
    }
    let session = parts.next().unwrap_or("").to_string();
    let granted_lease: u64 = parts
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(lease_ms);
    let start = Instant::now();
    let mut deadline = start + Duration::from_millis(granted_lease);
    let mut next_renew = start + Duration::from_millis(renew_ms);
    let mut connected = true;
    println!("SESSION {session}");
    println!("STATE Active {} session={session}", now_unix_ms());
    let _ = std::io::stdout().flush();

    loop {
        // Lease-expiry fallback: polled every iteration, independent of
        // the network (F-01: a network drop must not pause the lease).
        if Instant::now() >= deadline {
            println!("CLOSED LeaseExpired {}", now_unix_ms());
            let _ = std::io::stdout().flush();
            return ExitCode::SUCCESS;
        }
        if connected {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    println!("CONNECTION_LOST {}", now_unix_ms());
                    let _ = std::io::stdout().flush();
                    connected = false;
                }
                Ok(_) => {
                    let text = line.trim().to_string();
                    if let Some(reason) = text.strip_prefix("REVOKED ") {
                        println!("CLOSED RevocationNotice {} {}", reason, now_unix_ms());
                        let _ = std::io::stdout().flush();
                        return ExitCode::SUCCESS;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                    // No line within the 100 ms window: keep polling.
                }
                Err(_) => {
                    println!("CONNECTION_LOST {}", now_unix_ms());
                    let _ = std::io::stdout().flush();
                    connected = false;
                }
            }
        }
        if connected && Instant::now() >= next_renew {
            next_renew = Instant::now() + Duration::from_millis(renew_ms);
            if writer
                .write_all(format!("RENEW {device_id}\n").as_bytes())
                .is_err()
            {
                println!("CONNECTION_LOST {}", now_unix_ms());
                let _ = std::io::stdout().flush();
                connected = false;
                continue;
            }
            let _ = writer.flush();
            let _ = stream_set_timeout(&writer, Duration::from_millis(2_000));
            line.clear();
            match reader.read_line(&mut line) {
                Ok(_) => {
                    let text = line.trim().to_string();
                    if let Some(rest) = text.strip_prefix("LEASE_OK ") {
                        let ms: u64 = rest.parse().unwrap_or(granted_lease);
                        deadline = Instant::now() + Duration::from_millis(ms);
                        println!("RENEW_OK {}", now_unix_ms());
                    } else if let Some(reason) = text.strip_prefix("LEASE_DENIED ") {
                        println!("CLOSED RenewalRefused {} {}", reason, now_unix_ms());
                        let _ = std::io::stdout().flush();
                        return ExitCode::SUCCESS;
                    }
                    let _ = std::io::stdout().flush();
                }
                Err(_) => {
                    // No answer: transport failure. Do NOT close here —
                    // the lease deadline closes the device (S-06-T2).
                    println!("RENEW_TIMEOUT {}", now_unix_ms());
                    let _ = std::io::stdout().flush();
                }
            }
            let _ = stream_set_timeout(&writer, Duration::from_millis(100));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn stream_set_timeout(stream: &TcpStream, timeout: Duration) -> std::io::Result<()> {
    stream.set_read_timeout(Some(timeout))
}

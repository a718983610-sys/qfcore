//! S-06 / S-07 experiment coordination service (standalone process).
//!
//! An independent coordinator — NOT the live account authorization
//! service, never connected to it. Device ids and credentials are
//! synthetic test values. It speaks a line protocol over real loopback
//! TCP on 127.0.0.1:
//!
//! * Device connection (first line `HELLO <device_id>`):
//!   `WELCOME <session_hex> <lease_ms>`; then `RENEW <device_id>` →
//!   `LEASE_OK <lease_ms>` / `LEASE_DENIED REVOKED|UNKNOWN`;
//!   `HANDSHAKE <device_id> <credential_id>` → `HANDSHAKE_OK <lease_ms>`
//!   / `HANDSHAKE_DENIED TRANSIENT|REVOKED|ALREADY_USED`.
//! * Admin connection (first line `ADMIN`): `REVOKE <device_id>
//!   <reason>` / `DROP <device_id>` / `FAIL_TRANSIENT <device_id> <n>`
//!   / `STATUS`.
//!
//! `REVOKE` records the revocation in the [`Coordinator`] registry and
//! pushes `REVOKED <reason>` to the live device connection — unless
//! `--drop-revoke` is given, which simulates a lost revocation notice
//! (S-06-T2). `DROP` closes the device connection (transport loss).
//! `FAIL_TRANSIENT <id> <n>` makes the next `n` handshakes for that
//! device fail transiently (S-07-T2/T3).
//!
//! Usage: `s02_coordinator --port <n> [--lease-ms <ms>]
//! [--drop-revoke]`. Port 0 picks an ephemeral port; the first stdout
//! line is `PORT=<actual>`.

use qfcore_protocol::nonce::{now_unix_ms, Nonce128};
use qfcore_protocol::revocation::{Coordinator, RevocationReason};
use std::collections::HashMap;
use std::env;
use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Instant;

struct DeviceConn {
    writer: Arc<Mutex<TcpStream>>,
}

struct State {
    coord: Coordinator,
    lease_ms: u64,
    drop_revoke: bool,
    devices: HashMap<String, DeviceConn>,
    transient_failures: HashMap<String, u32>,
    start: Instant,
}

impl State {
    fn mono_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

fn send(writer: &Arc<Mutex<TcpStream>>, line: &str) {
    if let Ok(mut w) = writer.lock() {
        let _ = w.write_all(line.as_bytes());
        let _ = w.write_all(b"\n");
        let _ = w.flush();
    }
}

fn handle_admin(stream: TcpStream, state: Arc<Mutex<State>>, mut reader: BufReader<TcpStream>) {
    let writer = Arc::new(Mutex::new(stream));
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let text = line.trim().to_string();
        if text.is_empty() {
            continue;
        }
        let mut parts = text.split_ascii_whitespace();
        let command = parts.next().unwrap_or("");
        let response = match command {
            "REVOKE" => {
                let id = parts.next().unwrap_or("").to_string();
                let reason = parts
                    .next()
                    .and_then(RevocationReason::parse)
                    .unwrap_or(RevocationReason::AdminRevoked);
                let now_unix = now_unix_ms();
                let (drop, target) = {
                    let mut s = state.lock().unwrap();
                    s.coord.revoke(&id, reason, now_unix);
                    (s.drop_revoke, s.devices.get(&id).map(|d| d.writer.clone()))
                };
                println!("REVOKED {} {} {now_unix}", id, reason.as_str());
                let _ = std::io::stdout().flush();
                if !drop {
                    if let Some(target) = target {
                        send(&target, &format!("REVOKED {}", reason.as_str()));
                    }
                }
                "OK REVOKED".to_string()
            }
            "DROP" => {
                let id = parts.next().unwrap_or("").to_string();
                let target = {
                    let mut s = state.lock().unwrap();
                    s.devices.remove(&id).map(|d| d.writer)
                };
                if let Some(target) = target {
                    if let Ok(w) = target.lock() {
                        let _ = w.shutdown(Shutdown::Both);
                    }
                    "OK DROPPED".to_string()
                } else {
                    "OK NO_DEVICE".to_string()
                }
            }
            "FAIL_TRANSIENT" => {
                let id = parts.next().unwrap_or("").to_string();
                let n: u32 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
                let mut s = state.lock().unwrap();
                s.transient_failures.insert(id, n);
                "OK".to_string()
            }
            "STATUS" => {
                let s = state.lock().unwrap();
                format!(
                    "OK revoked={} devices={}",
                    s.coord.revocation_count(),
                    s.devices.len()
                )
            }
            _ => "ERR UNKNOWN_COMMAND".to_string(),
        };
        send(&writer, &response);
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut port: u16 = 0;
    let mut lease_ms: u64 = 30_000;
    let mut drop_revoke = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                port = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(0);
            }
            "--lease-ms" => {
                i += 1;
                lease_ms = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(30_000);
            }
            "--drop-revoke" => drop_revoke = true,
            _ => {}
        }
        i += 1;
    }
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind: {e}");
            return ExitCode::from(1);
        }
    };
    let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    println!("PORT={actual_port}");
    println!("READY lease_ms={lease_ms} drop_revoke={drop_revoke}");
    let _ = std::io::stdout().flush();
    let state = Arc::new(Mutex::new(State {
        coord: Coordinator::new(),
        lease_ms,
        drop_revoke,
        devices: HashMap::new(),
        transient_failures: HashMap::new(),
        start: Instant::now(),
    }));
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };

        // Route on the first line. The same BufReader is handed to the
        // chosen handler: a fresh BufReader would lose bytes this one
        // already buffered from the socket.
        let state = state.clone();
        std::thread::spawn(move || {
            let mut peek = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            if peek.read_line(&mut first).is_err() {
                return;
            }
            let first = first.trim().to_string();
            if first == "ADMIN" {
                handle_admin(stream, state, peek);
            } else if first.starts_with("HELLO ") {
                handle_device_with_first_line(stream, state, first, peek);
            }
        });
    }
    ExitCode::SUCCESS
}

/// Device handler variant that already consumed the `HELLO` line.
fn handle_device_with_first_line(
    stream: TcpStream,
    state: Arc<Mutex<State>>,
    first: String,
    mut reader: BufReader<TcpStream>,
) {
    let writer = Arc::new(Mutex::new(stream));
    let mut parts = first.split_ascii_whitespace();
    if parts.next() != Some("HELLO") {
        return;
    }
    let device_id = match parts.next() {
        Some(id) => id.to_string(),
        None => return,
    };
    // A revoked device gets no new session at all (S-06-T4 / S-07-T1).
    if state.lock().unwrap().coord.is_revoked(&device_id).is_some() {
        send(&writer, "HELLO_DENIED REVOKED");
        return;
    }
    let (session_hex, lease_ms) = {
        let mut s = state.lock().unwrap();
        let session = Nonce128::try_random()
            .map(|n| n.to_hex())
            .unwrap_or_else(|_| "00".repeat(16));
        let mono = s.mono_ms();
        let lease_ms = s.lease_ms;
        let lease = s
            .coord
            .issue_lease(&device_id, mono, lease_ms)
            .map(|l| l.expires_at_mono_ms - l.issued_at_mono_ms)
            .unwrap_or(0);
        s.devices.insert(
            device_id.clone(),
            DeviceConn {
                writer: writer.clone(),
            },
        );
        (session, lease)
    };
    send(&writer, &format!("WELCOME {session_hex} {lease_ms}"));
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let text = line.trim().to_string();
        if text.is_empty() {
            continue;
        }
        let mut parts = text.split_ascii_whitespace();
        let response = match parts.next().unwrap_or("") {
            "RENEW" => {
                let id = parts.next().unwrap_or("").to_string();
                let mut s = state.lock().unwrap();
                let mono = s.mono_ms();
                let lease_ms = s.lease_ms;
                match s.coord.renew_lease(&id, mono, lease_ms) {
                    Ok(lease) => format!(
                        "LEASE_OK {}",
                        lease.expires_at_mono_ms - lease.issued_at_mono_ms
                    ),
                    Err(qfcore_protocol::revocation::RevocationError::Revoked(_)) => {
                        "LEASE_DENIED REVOKED".to_string()
                    }
                    Err(_) => "LEASE_DENIED UNKNOWN".to_string(),
                }
            }
            "HANDSHAKE" => {
                let id = parts.next().unwrap_or("").to_string();
                let cred = parts.next().unwrap_or("").to_string();
                let mut s = state.lock().unwrap();
                let remaining = s.transient_failures.get(&id).copied().unwrap_or(0);
                if remaining > 0 {
                    s.transient_failures.insert(id.clone(), remaining - 1);
                    "HANDSHAKE_DENIED TRANSIENT".to_string()
                } else {
                    match s.coord.handshake(&id, &cred) {
                        Ok(()) => {
                            let lease_ms = s.lease_ms;
                            let mono = s.mono_ms();
                            match s.coord.issue_lease(&id, mono, lease_ms) {
                                Ok(_) => format!("HANDSHAKE_OK {lease_ms}"),
                                Err(_) => "HANDSHAKE_DENIED REVOKED".to_string(),
                            }
                        }
                        Err(qfcore_protocol::revocation::RevocationError::Revoked(_)) => {
                            "HANDSHAKE_DENIED REVOKED".to_string()
                        }
                        Err(
                            qfcore_protocol::revocation::RevocationError::CredentialAlreadyUsed,
                        ) => "HANDSHAKE_DENIED ALREADY_USED".to_string(),
                        Err(_) => "HANDSHAKE_DENIED UNKNOWN".to_string(),
                    }
                }
            }
            _ => "ERR UNKNOWN_COMMAND".to_string(),
        };
        send(&writer, &response);
    }
    let mut s = state.lock().unwrap();
    s.devices.remove(&device_id);
}

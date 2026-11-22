//! S-04 replay-protection device process (experiment).
//!
//! Listens on 127.0.0.1 and speaks a line protocol to the controller
//! process (`examples/s02_replay_controller.rs`) over a real loopback
//! TCP socket:
//!
//! * Controller → device: `INPUT <generation> <nonce_hex32> <input_seq>`
//!   / `FRAME <generation> <frame_seq>` / `NEWGEN` / `QUIT`
//! * Device → controller: `OK` / `ERR NONCE_REPLAY` /
//!   `ERR SEQUENCE_VIOLATION` / `ERR GENERATION_MISMATCH` /
//!   `OK GENERATION <n>` / `CLOSED ANOMALY_THRESHOLD` / `BYE`
//!
//! The device owns a [`PersistentNonceStore`] (path from `--store`) and a
//! [`SequenceTracker`]. Accepted nonces are fsynced to disk before the
//! `OK` is sent, so a restart keeps the replay window (S-04-T4). At 3
//! cumulative replay detections or 3 sequence violations the device
//! closes the session and exits (U-06).
//!
//! Usage: `s02_replay_device --store <path> --port <n>` (port 0 picks an
//! ephemeral port and prints `PORT=<actual>` as the first line).

use qfcore_protocol::nonce::{
    now_unix_ms, Nonce128, NonceError, PersistentNonceStore, SequenceTracker,
};
use std::env;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut store_path: Option<PathBuf> = None;
    let mut port: u16 = 0;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                store_path = args.get(i).map(PathBuf::from);
            }
            "--port" => {
                i += 1;
                port = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(0);
            }
            _ => {}
        }
        i += 1;
    }
    let store_path = match store_path {
        Some(p) => p,
        None => {
            eprintln!("usage: s02_replay_device --store <path> --port <n>");
            return ExitCode::from(2);
        }
    };
    let store = match PersistentNonceStore::open(&store_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cannot open nonce store: {e}");
            return ExitCode::from(1);
        }
    };
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind: {e}");
            return ExitCode::from(1);
        }
    };
    let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    println!("PORT={actual_port}");
    println!(
        "READY store={} records={}",
        store_path.display(),
        store.len()
    );
    let _ = std::io::stdout().flush();

    let (stream, _) = match listener.accept() {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("accept failed: {e}");
            return ExitCode::from(1);
        }
    };
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    let mut store = store;
    let mut generation: u64 = 1;
    let mut tracker = SequenceTracker::new(generation);
    let mut replay_detections: u64 = 0;
    let mut closed = false;

    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => {
                println!("EOF");
                break;
            }
            Ok(_) => {}
            Err(e) => {
                println!("READ_ERROR {e}");
                break;
            }
        }
        let text = line.trim_end().to_string();
        if text.is_empty() {
            continue;
        }
        let mut parts = text.split_ascii_whitespace();
        let command = parts.next().unwrap_or("");
        let response: String = match command {
            "QUIT" => {
                let _ = writer.write_all(b"BYE\n");
                let _ = writer.flush();
                println!("BYE");
                break;
            }
            "NEWGEN" => {
                generation += 1;
                tracker.reset_for_generation(generation);
                format!("OK GENERATION {generation}")
            }
            "INPUT" => {
                let gen: u64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
                let nonce_hex = parts.next().unwrap_or("");
                let seq: u64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
                if gen != generation {
                    "ERR GENERATION_MISMATCH".to_string()
                } else {
                    match Nonce128::from_hex(nonce_hex) {
                        Err(_) => "ERR MALFORMED_NONCE".to_string(),
                        Ok(nonce) => {
                            let now = now_unix_ms();
                            if store.contains(nonce, gen, now) {
                                replay_detections += 1;
                                println!("LOG {now} NONCE_REPLAY count={replay_detections}");
                                if replay_detections >= 3 {
                                    closed = true;
                                    "CLOSED ANOMALY_THRESHOLD".to_string()
                                } else {
                                    "ERR NONCE_REPLAY".to_string()
                                }
                            } else {
                                match tracker.accept_input(seq) {
                                    Err(v) => {
                                        println!("LOG {now} {v}");
                                        if tracker.should_close() {
                                            closed = true;
                                            "CLOSED ANOMALY_THRESHOLD".to_string()
                                        } else {
                                            "ERR SEQUENCE_VIOLATION".to_string()
                                        }
                                    }
                                    Ok(()) => match store.observe(nonce, gen, now) {
                                        Ok(()) => "OK".to_string(),
                                        Err(NonceError::Replay) => "ERR NONCE_REPLAY".to_string(),
                                        Err(e) => {
                                            eprintln!("store observe failed: {e}");
                                            "ERR STORE_ERROR".to_string()
                                        }
                                    },
                                }
                            }
                        }
                    }
                }
            }
            "FRAME" => {
                let gen: u64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
                let seq: u64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
                if gen != generation {
                    "ERR GENERATION_MISMATCH".to_string()
                } else {
                    match tracker.accept_frame(seq) {
                        Ok(()) => "OK".to_string(),
                        Err(v) => {
                            let now = now_unix_ms();
                            println!("LOG {now} {v}");
                            if tracker.should_close() {
                                closed = true;
                                "CLOSED ANOMALY_THRESHOLD".to_string()
                            } else {
                                "ERR SEQUENCE_VIOLATION".to_string()
                            }
                        }
                    }
                }
            }
            _ => "ERR UNKNOWN_COMMAND".to_string(),
        };
        let _ = writer.write_all(response.as_bytes());
        let _ = writer.write_all(b"\n");
        let _ = writer.flush();
        if closed {
            println!("CLOSED ANOMALY_THRESHOLD");
            break;
        }
    }
    let _ = std::io::stdout().flush();
    ExitCode::SUCCESS
}

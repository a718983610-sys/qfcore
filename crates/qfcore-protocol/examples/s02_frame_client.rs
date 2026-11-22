//! S-02 dual-process experiment: controlling end (client).
//!
//! Connects over real loopback TCP (`127.0.0.1:<port>`) to
//! `s02_frame_server`, sends one valid frame in three fragments
//! (proving streaming reassembly over a real socket), then sends
//! the V-13 full-chain negative vector (a valid envelope carrying
//! a Handshake with an unknown field 99). It expects the server
//! to answer `REJECTED POLICY_DENIED` and close the connection.
//!
//! Usage: `cargo run -p qfcore-protocol --example s02_frame_client
//!         --port <u16>` (port printed by the server as
//!         `S02_LISTEN_PORT=<port>`).
//!
//! Channel type: real TCP socket on 127.0.0.1 (loopback). This is
//! the Sprint 02 experiment channel, not a production transport
//! (no QUIC/WebRTC — Sprint 03).

use std::env;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::process::ExitCode;

/// Minimal legal `Envelope` (101 B) with a 4-byte big-endian length
/// prefix, from ADR-003 §2.10.6.
const VALID_FRAME_HEX: &str = "0000006508001001180122100102030405060708090a0b0c0d0e0f102a101112131415161718191a1b1c1d1e1f203001380040004a3328003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
/// V-13 full-chain negative vector (108 B): valid prefix + valid
/// envelope + Handshake with unknown field 99 (ADR-003 §2.10.6).
const V13_FRAME_HEX: &str = "0000006808001001180122100102030405060708090a0b0c0d0e0f102a101112131415161718191a1b1c1d1e1f203001380040004a3628003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf980601";

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    let hex = hex.as_bytes();
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).unwrap();
        let lo = (pair[1] as char).to_digit(16).unwrap();
        out.push(((hi << 4) | lo) as u8);
    }
    out
}

fn main() -> ExitCode {
    let mut port: Option<u16> = None;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--port" {
            match args.next().and_then(|v| v.parse().ok()) {
                Some(p) => port = Some(p),
                None => {
                    eprintln!("s02_frame_client: --port needs a u16 value");
                    return ExitCode::from(2);
                }
            }
        }
    }
    let Some(port) = port else {
        eprintln!("s02_frame_client: --port <u16> is required");
        return ExitCode::from(2);
    };

    let mut stream = match TcpStream::connect(("127.0.0.1", port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("s02_frame_client: connect failed: {e}");
            return ExitCode::from(1);
        }
    };
    println!("CLIENT CONNECTED 127.0.0.1:{port}");

    // 1. One valid frame, sent in three fragments over the socket.
    let valid = hex_to_bytes(VALID_FRAME_HEX);
    assert_eq!(valid.len(), 105);
    for chunk in [&valid[..5], &valid[5..50], &valid[50..]] {
        if stream.write_all(chunk).is_err() || stream.flush().is_err() {
            eprintln!("s02_frame_client: failed to send valid frame fragment");
            return ExitCode::from(1);
        }
    }
    println!("CLIENT SENT valid frame in 3 fragments (105 bytes)");

    // 2. V-13: envelope valid, inner Handshake carries unknown field 99.
    let v13 = hex_to_bytes(V13_FRAME_HEX);
    assert_eq!(v13.len(), 108);
    if stream.write_all(&v13).is_err() || stream.flush().is_err() {
        eprintln!("s02_frame_client: failed to send V-13 frame");
        return ExitCode::from(1);
    }
    println!("CLIENT SENT V-13 frame (108 bytes)");

    // 3. The server must answer REJECTED POLICY_DENIED, then close.
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(_) => {}
        Err(e) => {
            eprintln!("s02_frame_client: failed to read server reply: {e}");
            return ExitCode::from(1);
        }
    }
    let line = line.trim_end();
    println!("CLIENT GOT {line}");
    if line != "REJECTED POLICY_DENIED" {
        eprintln!("s02_frame_client: unexpected server reply: {line}");
        return ExitCode::from(1);
    }
    println!("CLIENT OK sent=2 accepted_by_server=1 rejected=POLICY_DENIED");
    ExitCode::SUCCESS
}

//! S-02 dual-process experiment: controlled end (server).
//!
//! Listens on real loopback TCP (`127.0.0.1`, ephemeral port),
//! accepts one connection, and feeds the arriving bytes through
//! the real streaming [`qfcore_protocol::frame::FrameParser`].
//! Accepted frames are counted; a rejected frame is logged, the
//! wire error code is sent back as one text line
//! (`REJECTED <CODE>`), and the connection is closed — the
//! session-close behaviour of `FRAME_TOO_LARGE` / `MALFORMED_FRAME`
//! / `POLICY_DENIED` at the transport edge.
//!
//! Usage: `cargo run -p qfcore-protocol --example s02_frame_server
//!         [--port <u16>]` (default port 0 = ephemeral; the chosen
//! port is printed as `S02_LISTEN_PORT=<port>`).
//!
//! Channel type: real TCP socket on 127.0.0.1 (loopback). This is
//! the Sprint 02 experiment channel, not a production transport
//! (no QUIC/WebRTC — Sprint 03).

use qfcore_protocol::frame::FrameParser;
use std::env;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let mut port: u16 = 0;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--port" {
            match args.next().and_then(|v| v.parse().ok()) {
                Some(p) => port = p,
                None => {
                    eprintln!("s02_frame_server: --port needs a u16 value");
                    return ExitCode::from(2);
                }
            }
        }
    }

    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("s02_frame_server: bind failed: {e}");
            return ExitCode::from(1);
        }
    };
    let bound_port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => {
            eprintln!("s02_frame_server: local_addr failed: {e}");
            return ExitCode::from(1);
        }
    };
    println!("S02_LISTEN_PORT={bound_port}");
    if std::io::stdout().flush().is_err() {
        return ExitCode::from(1);
    }

    let (mut stream, peer) = match listener.accept() {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("s02_frame_server: accept failed: {e}");
            return ExitCode::from(1);
        }
    };
    println!("SERVER ACCEPTED {peer}");
    if stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .is_err()
    {
        return ExitCode::from(1);
    }

    let mut parser = FrameParser::new();
    let mut accepted: u64 = 0;
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => {
                println!("SERVER EOF");
                break;
            }
            Ok(n) => {
                let outcome = parser.feed(&buf[..n]);
                for frame in &outcome.completed {
                    accepted += 1;
                    println!(
                        "SERVER GOT frame type={:?} generation={} frame_seq={} envelope_len={}",
                        frame.message_type, frame.generation, frame.frame_seq, frame.envelope_len
                    );
                }
                if let Some(rejection) = outcome.rejection {
                    println!(
                        "SERVER REJECTED {} layer={:?} closes_session={}",
                        rejection.error_code(),
                        rejection.layer,
                        rejection.closes_session()
                    );
                    let line = format!("REJECTED {}\n", rejection.error_code());
                    if stream.write_all(line.as_bytes()).is_err() {
                        eprintln!("s02_frame_server: failed to send rejection line");
                    }
                    break;
                }
            }
            Err(e) => {
                eprintln!("s02_frame_server: read failed: {e}");
                return ExitCode::from(1);
            }
        }
    }
    println!("SERVER FRAMES={accepted} DONE");
    ExitCode::SUCCESS
}

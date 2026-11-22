//! S-04 replay-protection controller process (experiment).
//!
//! Connects to the replay device (`examples/s02_replay_device.rs`) over
//! a real loopback TCP socket, forwards every line read from stdin, and
//! prints each device reply as `RESP <line>` on stdout. The test harness
//! drives this process, so the experiment is two real processes
//! (controller + device) over a real socket — never an in-process call.
//!
//! Usage: `s02_replay_controller --host 127.0.0.1 --port <n>`

use std::env;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut host = "127.0.0.1".to_string();
    let mut port: u16 = 0;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    host = v.clone();
                }
            }
            "--port" => {
                i += 1;
                port = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(0);
            }
            _ => {}
        }
        i += 1;
    }
    if port == 0 {
        eprintln!("usage: s02_replay_controller --host <h> --port <n>");
        return ExitCode::from(2);
    }
    let stream = match TcpStream::connect((host.as_str(), port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("connect failed: {e}");
            return ExitCode::from(1);
        }
    };
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    let stdin = std::io::stdin();
    let mut stdin = stdin.lock();
    let mut out_line = String::new();
    let mut resp = String::new();
    loop {
        out_line.clear();
        match stdin.read_line(&mut out_line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let text = out_line.trim_end();
        if text.is_empty() {
            continue;
        }
        if writer.write_all(text.as_bytes()).is_err()
            || writer.write_all(b"\n").is_err()
            || writer.flush().is_err()
        {
            println!("DEVICE_CLOSED");
            break;
        }
        resp.clear();
        match reader.read_line(&mut resp) {
            Ok(0) => {
                println!("DEVICE_CLOSED");
                break;
            }
            Ok(_) => {
                println!("RESP {}", resp.trim_end());
                let _ = std::io::stdout().flush();
                if resp.trim_end() == "BYE" || resp.trim_end().starts_with("CLOSED") {
                    break;
                }
            }
            Err(_) => {
                println!("DEVICE_CLOSED");
                break;
            }
        }
    }
    ExitCode::SUCCESS
}

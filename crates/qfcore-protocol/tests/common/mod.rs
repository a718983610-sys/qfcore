#![allow(dead_code)]
//! Shared harness for the S-02 Phase C/D dual-process integration tests.
//! Each test file uses only a subset of these helpers; unused helpers are
//! expected, not dead code (hence the module-level allow above).
//!
//! Every test spawns real example processes and talks to them over real
//! loopback TCP sockets. Nothing here calls library functions in-process
//! as evidence — the in-process unit tests live in the library modules
//! themselves; these files prove the same logic across process
//! boundaries. Channel type is always real loopback TCP on 127.0.0.1.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Directory holding the compiled example binaries.
pub fn examples_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("CARGO_TARGET_DIR") {
        return PathBuf::from(dir).join("debug").join("examples");
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("debug")
        .join("examples")
}

/// A spawned example process with a line-reading stdout pump.
pub struct Proc {
    pub child: Child,
    pub lines: mpsc::Receiver<String>,
    /// Every line seen so far (for post-mortem assertions).
    pub seen: Vec<String>,
}

// Shared by every S-02 integration test file; each test binary only
// uses a subset, so unused helpers are expected, not dead code.
#[allow(dead_code)]
impl Proc {
    pub fn spawn(name: &str, args: &[&str]) -> Proc {
        let exe = if cfg!(windows) {
            format!("{name}.exe")
        } else {
            name.to_string()
        };
        let path = examples_dir().join(exe);
        assert!(
            path.is_file(),
            "example binary missing: {} (run `cargo build --examples` first)",
            path.display()
        );
        let mut child = Command::new(&path)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot spawn {}: {e}", path.display()));
        let stdout: ChildStdout = child.stdout.take().expect("piped stdout");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if tx.send(line.trim_end().to_string()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Proc {
            child,
            lines: rx,
            seen: Vec::new(),
        }
    }

    /// Wait up to `timeout` for a line containing `needle`. Records
    /// every line seen into `self.seen`.
    pub fn wait_contains(&mut self, needle: &str, timeout: Duration) -> Option<String> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    let hit = line.contains(needle);
                    self.seen.push(line.clone());
                    if hit {
                        return Some(line);
                    }
                }
                Err(_) => return None,
            }
        }
    }

    /// Drain all lines available within `quiet_for` of silence.
    pub fn drain(&mut self, quiet_for: Duration) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(line) = self.lines.recv_timeout(quiet_for) {
            self.seen.push(line.clone());
            out.push(line);
        }
        out
    }

    /// First line must be `PORT=<n>`; returns the port.
    pub fn wait_port(&mut self) -> u16 {
        let line = self
            .wait_contains("PORT=", Duration::from_secs(15))
            .expect("example did not print PORT=");
        line.trim()
            .strip_prefix("PORT=")
            .and_then(|v| v.parse().ok())
            .expect("PORT= line malformed")
    }

    pub fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().expect("try_wait failed")
    }

    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Kill if still running; otherwise reap and return the exit status.
    pub fn reap(&mut self) -> Option<std::process::ExitStatus> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(status),
            Ok(None) => {
                let _ = self.child.kill();
                self.child.wait().ok()
            }
            Err(_) => None,
        }
    }
}

impl Drop for Proc {
    /// A dropped handle must not leak the child: kill it (a panicked
    /// test otherwise leaves coordinator/device processes behind).
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Unique temporary directory for one test (removed by the caller).
#[allow(dead_code)]
pub fn unique_tempdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "qfcore-s02-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Minimal admin client for the coordinator: connects, sends `ADMIN`,
/// then each command, collecting one reply line per command.
pub fn admin(port: u16, commands: &[&str]) -> Vec<String> {
    let stream = TcpStream::connect(("127.0.0.1", port)).expect("admin connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    writer.write_all(b"ADMIN\n").unwrap();
    writer.flush().unwrap();
    let mut replies = Vec::new();
    for command in commands {
        writer.write_all(command.as_bytes()).unwrap();
        writer.write_all(b"\n").unwrap();
        writer.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        replies.push(line.trim_end().to_string());
    }
    replies
}

/// Parse `... <unix_ms>` (last whitespace field) from a log line.
pub fn trailing_unix_ms(line: &str) -> Option<u64> {
    line.split_ascii_whitespace().last()?.parse().ok()
}

/// Parse `KEY=VALUE` fields out of a log line into a map.
#[allow(dead_code)]
pub fn kv_fields(line: &str) -> HashMap<String, String> {
    line.split_ascii_whitespace()
        .filter_map(|f| f.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

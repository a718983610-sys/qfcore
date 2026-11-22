//! Dual-process QUIC loopback experiment (Sprint 03, L4).
//!
//! The strongest form of the loopback evidence: two separate OS
//! processes talking QUIC over real UDP sockets on 127.0.0.1.
//!
//! ```text
//! $ cargo run -p qfcore-transport --example quic_loopback_dual_process
//! ```
//!
//! Parent (no argument): mints a fresh TEST-ONLY identity, spawns itself
//! as the child server, reads the child's `READY` line, connects, echoes
//! one frame, closes gracefully, and waits for the child to exit.
//!
//! Child (`serve` argument): binds 127.0.0.1:0, prints
//! `READY 127.0.0.1:<port>`, accepts one connection, echoes one frame,
//! waits for the graceful close, prints the close reason, exits 0.
//!
//! The TEST-ONLY certificate and key are passed to the child as hex in
//! environment variables (`QFCORE_TEST_CERT_HEX` / `QFCORE_TEST_KEY_HEX`)
//! — in memory only, never written to disk, never committed.

use std::{
    env,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::Stdio,
    time::{Duration, Instant},
};

use qfcore_transport::{QuicEndpoint, TestTls, DEFAULT_HANDSHAKE_TIMEOUT};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
};

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("odd-length hex".to_owned());
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or("bad hex digit")?;
        let lo = (pair[1] as char).to_digit(16).ok_or("bad hex digit")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn print_flush(line: &str) {
    println!("{line}");
    let _ = std::io::stdout().flush();
}

async fn run_child() -> Result<(), Box<dyn std::error::Error>> {
    let cert_hex = env::var("QFCORE_TEST_CERT_HEX").map_err(|_| "missing QFCORE_TEST_CERT_HEX")?;
    let key_hex = env::var("QFCORE_TEST_KEY_HEX").map_err(|_| "missing QFCORE_TEST_KEY_HEX")?;
    let tls = TestTls::from_parts(
        hex_decode(&cert_hex).map_err(|e| format!("bad cert hex: {e}"))?,
        hex_decode(&key_hex).map_err(|e| format!("bad key hex: {e}"))?,
    )?;
    let server = QuicEndpoint::server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &tls,
        None,
    )?;
    let addr = server.local_addr()?;
    print_flush(&format!("[child] READY {addr}"));

    let accepted = tokio::time::timeout(Duration::from_secs(30), server.accept())
        .await
        .map_err(|_| "timed out waiting for the parent connection")?
        .ok_or("endpoint closed before accept")?;
    let conn = accepted?;
    print_flush(&format!(
        "[child] connection accepted from {} (stable_id={})",
        conn.remote_address(),
        conn.stable_id()
    ));
    let (mut send, mut recv) = conn.accept_bi().await?;
    let frame = recv.recv_frame().await?;
    print_flush(&format!("[child] received frame of {} bytes", frame.len()));
    send.send_frame(&frame).await?;
    print_flush("[child] echoed frame back");
    let closed = conn.closed().await;
    print_flush(&format!("[child] connection closed: {closed}"));
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => {
            if u64::from(close.error_code) != 0x51 || close.reason.as_ref() != b"dual-process-done"
            {
                return Err(format!("unexpected close: {close}").into());
            }
        }
        other => return Err(format!("expected graceful close, got {other}").into()),
    }
    print_flush("[child] RESULT: DUAL_PROCESS_CHILD_PASS");
    Ok(())
}

async fn run_parent() -> Result<(), Box<dyn std::error::Error>> {
    let tls = TestTls::generate()?;
    let (cert_der, key_der) = tls.to_parts();
    let exe = env::current_exe()?;
    let mut child = Command::new(exe)
        .arg("serve")
        .env("QFCORE_TEST_CERT_HEX", hex_encode(&cert_der))
        .env("QFCORE_TEST_KEY_HEX", hex_encode(&key_der))
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let result = run_parent_session(&mut child, &tls).await;
    if result.is_err() {
        // Never leave the server child behind on failure (for example,
        // when UDP is blocked and the handshake times out).
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    result
}

async fn run_parent_session(
    child: &mut tokio::process::Child,
    tls: &TestTls,
) -> Result<(), Box<dyn std::error::Error>> {
    let stdout = child.stdout.take().ok_or("child stdout not piped")?;
    let mut lines = BufReader::new(stdout).lines();

    let ready = tokio::time::timeout(Duration::from_secs(10), lines.next_line())
        .await??
        .ok_or("child produced no READY line")?;
    let addr_text = ready
        .strip_prefix("[child] READY ")
        .ok_or(format!("unexpected child first line: {ready}"))?;
    let server_addr: SocketAddr = addr_text.parse()?;
    println!("[parent] server ready at {server_addr} (loopback UDP)");

    let client = QuicEndpoint::client(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        tls,
        None,
    )?;
    let started = Instant::now();
    let conn = client
        .connect(server_addr, DEFAULT_HANDSHAKE_TIMEOUT)
        .await?;
    println!("[parent] handshake ok in {:?}", started.elapsed());

    let (mut send, mut recv) = conn.open_bi().await?;
    let payload = b"dual-process-ping";
    send.send_frame(payload).await?;
    let echoed = recv.recv_frame().await?;
    assert_eq!(echoed, payload, "echo mismatch");
    println!(
        "[parent] echo ok: sent {} bytes, got {} bytes back",
        payload.len(),
        echoed.len()
    );

    conn.close(0x51, b"dual-process-done");
    println!("[parent] graceful close sent (code 0x51, reason dual-process-done)");

    let status = tokio::time::timeout(Duration::from_secs(10), child.wait()).await??;
    assert!(status.success(), "child exited with {status}");
    println!("[parent] child exited successfully: {status}");
    println!("[parent] RESULT: DUAL_PROCESS_LOOPBACK_PASS (channel: loopback UDP 127.0.0.1)");
    Ok(())
}

#[tokio::main]
async fn main() {
    let result = if env::args().nth(1).as_deref() == Some("serve") {
        run_child().await
    } else {
        run_parent().await
    };
    if let Err(e) = result {
        eprintln!("quic_loopback_dual_process FAILED: {e}");
        std::process::exit(1);
    }
}

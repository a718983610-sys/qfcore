//! Dual-process QUIC handshake experiment (Sprint 04, L3).
//!
//! The strongest form of the QUIC handshake evidence: two separate
//! OS processes talking the real S-01 Protobuf handshake over QUIC
//! on 127.0.0.1 — the device half in the child, the controller half
//! in the parent, sharing nothing but the loopback UDP socket.
//!
//! ```text
//! $ cargo run -p qfcore-transport --example quic_handshake_dual_process
//! ```
//!
//! Parent (no argument): mints a fresh TEST-ONLY device identity
//! (P-256 key K, endpoint certificate minted FROM K — K-01 mode a),
//! spawns itself as the child server, reads the child's `READY`
//! line, connects, runs the full controller handshake
//! (`run_controller_handshake`: version, device proof, short-term
//! authorization, generation), asserts the negotiated version,
//! session, generation and granted capabilities, sends the
//! first-frame marker, closes gracefully, and waits for the child to
//! exit 0.
//!
//! Child (`serve` argument): binds 127.0.0.1:0, prints
//! `READY 127.0.0.1:<port>`, accepts one connection, serves it with
//! `DeviceServer::serve_connection`, and exits 0 only if the device
//! report shows a completed handshake that ended Closed with no
//! error.
//!
//! The TEST-ONLY certificate, key and device signing key are passed
//! to the child as hex in environment variables
//! (`QFCORE_TEST_CERT_HEX` / `QFCORE_TEST_KEY_HEX` /
//! `QFCORE_TEST_DEVICE_KEY_HEX`) — in memory only, never written to
//! disk, never committed.
//!
//! The handshake flow is synchronous and drives the QUIC stream with
//! `Handle::block_on`, which must never run on a runtime worker
//! thread — so both halves run inside `tokio::task::spawn_blocking`
//! (plain OS threads, same rule as the `s04_quic_handshake` test
//! harness), while connection setup and process supervision stay
//! async in the parent/child.
//!
//! On a machine where UDP send is blocked (sandbox seccomp) this
//! fails with a handshake timeout instead of passing — that is the
//! honest outcome; real evidence comes from a CI run on
//! ubuntu-latest loopback.

use std::{
    env,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::Stdio,
    time::{Duration, Instant},
};

use p256::ecdsa::SigningKey as P256SigningKey;
use qfcore_protocol::{
    credential::{
        test_only_issuer_signing_key, test_only_issuer_verifying_key, IssuedAuthorization,
    },
    handshake::{
        now_unix_ms, run_controller_handshake, ControllerParams, DeviceParams, DeviceServer,
        FrameReply, HandshakeChannel, HandshakeConfig, HandshakeError,
    },
    signature::{device_kid_from_uncompressed_point, AuthorizationPayloadV1},
    Capability, SessionState,
};
use qfcore_transport::{
    QuicEndpoint, QuicRecvStream, QuicSendStream, TestTls, TransportError,
    DEFAULT_HANDSHAKE_TIMEOUT,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
};

const DEVICE_ID: &str = "dev-1";
const ACCOUNT_ID: &str = "acct-1";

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

/// PKCS#8 DER of a P-256 signing key (the form
/// `TestTls::generate_for_device_key` takes).
fn device_key_pkcs8_der(signing_key: &P256SigningKey) -> Vec<u8> {
    use p256::pkcs8::EncodePrivateKey;
    let secret = p256::SecretKey::from_slice(&signing_key.to_bytes()).expect("device key scalar");
    secret
        .to_pkcs8_der()
        .expect("PKCS#8 DER")
        .as_bytes()
        .to_vec()
}

/// `kid` (SHA-256 of the uncompressed public point) for a signing key.
fn kid_of(signing_key: &P256SigningKey) -> [u8; 32] {
    device_kid_from_uncompressed_point(signing_key.verifying_key().to_sec1_point(false).as_bytes())
        .expect("device key point")
}

/// One QUIC bidirectional stream as a handshake channel (same frozen
/// single-LP4 path as the `s04_quic_handshake` harness: `send_frame`
/// adds the one prefix, `recv_frame` strips it).
struct QuicChannel {
    send: QuicSendStream,
    recv: QuicRecvStream,
    handle: tokio::runtime::Handle,
}

impl std::fmt::Debug for QuicChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicChannel").finish_non_exhaustive()
    }
}

impl QuicChannel {
    fn new(send: QuicSendStream, recv: QuicRecvStream, handle: tokio::runtime::Handle) -> Self {
        Self { send, recv, handle }
    }
}

impl HandshakeChannel for QuicChannel {
    fn write_wire_frame(&mut self, wire: &[u8]) -> Result<(), HandshakeError> {
        if wire.len() <= 4 {
            return Err(HandshakeError::new(
                "MALFORMED_FRAME",
                "cannot send an empty frame",
            ));
        }
        let declared = u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
        if declared != wire.len() - 4 {
            return Err(HandshakeError::new(
                "MALFORMED_FRAME",
                "wire frame length prefix does not match the envelope",
            ));
        }
        self.handle
            .block_on(self.send.send_frame(&wire[4..]))
            .map_err(|error| match error {
                TransportError::FrameTooLarge { size } => HandshakeError::new(
                    "FRAME_TOO_LARGE",
                    format!("envelope of {size} bytes exceeds the 1 MiB frame cap"),
                ),
                other => {
                    HandshakeError::new("TRANSPORT_LOST", format!("QUIC send failed: {other}"))
                }
            })
    }

    fn read_wire_frame(&mut self, deadline: Instant) -> Result<Vec<u8>, HandshakeError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(HandshakeError::new(
                "FRAME_TIMEOUT",
                "read deadline already passed",
            ));
        }
        let result = self
            .handle
            .block_on(async { tokio::time::timeout(remaining, self.recv.recv_frame()).await });
        match result {
            Err(_) => Err(HandshakeError::new("FRAME_TIMEOUT", "QUIC read timed out")),
            Ok(Err(error)) => Err(match error {
                TransportError::FrameTooLarge { size } => HandshakeError::new(
                    "FRAME_TOO_LARGE",
                    format!("declared frame of {size} bytes exceeds the 1 MiB frame cap"),
                ),
                TransportError::MalformedFrame(_) => {
                    HandshakeError::new("MALFORMED_FRAME", "zero-length frame prefix")
                }
                other => {
                    HandshakeError::new("TRANSPORT_LOST", format!("QUIC receive failed: {other}"))
                }
            }),
            Ok(Ok(body)) => Ok(body),
        }
    }
}

fn granted_capabilities() -> Vec<Capability> {
    vec![
        Capability::ViewDesktop,
        Capability::InputPointer,
        Capability::FileWrite,
    ]
}

fn fresh_credential(session: [u8; 16]) -> IssuedAuthorization {
    let now = now_unix_ms();
    let payload = AuthorizationPayloadV1 {
        issuer: "qf-coordinator-1".to_string(),
        kid: "key-2026-11-a".to_string(),
        account_id: ACCOUNT_ID.to_string(),
        device_id: DEVICE_ID.to_string(),
        session_id: session,
        generation: 1,
        capabilities: granted_capabilities(),
        issued_at_ms: now,
        not_before_ms: now,
        expires_at_ms: now + 120_000,
        credential_id: [0x10; 16],
        has_unknown_security_field: false,
    };
    IssuedAuthorization::issue(payload, &test_only_issuer_signing_key()).unwrap()
}

async fn run_child() -> Result<(), Box<dyn std::error::Error>> {
    let cert_hex = env::var("QFCORE_TEST_CERT_HEX").map_err(|_| "missing QFCORE_TEST_CERT_HEX")?;
    let key_hex = env::var("QFCORE_TEST_KEY_HEX").map_err(|_| "missing QFCORE_TEST_KEY_HEX")?;
    let device_key_hex =
        env::var("QFCORE_TEST_DEVICE_KEY_HEX").map_err(|_| "missing QFCORE_TEST_DEVICE_KEY_HEX")?;
    let tls = TestTls::from_parts(
        hex_decode(&cert_hex).map_err(|e| format!("bad cert hex: {e}"))?,
        hex_decode(&key_hex).map_err(|e| format!("bad key hex: {e}"))?,
    )?;
    let device_key_bytes =
        hex_decode(&device_key_hex).map_err(|e| format!("bad device key hex: {e}"))?;
    let device_key = P256SigningKey::from_bytes(
        &device_key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "device key hex is not 32 bytes".to_string())?,
    )
    .map_err(|e| format!("bad device key: {e}"))?;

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
    let (send, recv) = conn.accept_bi().await?;
    print_flush("[child] bidi stream accepted, serving the handshake");

    let device = DeviceServer::new(
        DeviceParams {
            device_id: DEVICE_ID.to_string(),
            signing_key: device_key,
            issuer_verifying_key: test_only_issuer_verifying_key(),
        },
        HandshakeConfig::short_timeouts(),
    );
    let handle = tokio::runtime::Handle::current();
    // Synchronous flow on a plain thread (see module docs).
    let report = tokio::task::spawn_blocking(move || {
        device.serve_connection(QuicChannel::new(send, recv, handle))
    })
    .await?;
    print_flush(&format!(
        "[child] device report: completed_handshake={} final_state={:?} error={:?}",
        report.completed_handshake, report.final_state, report.error
    ));
    if !report.completed_handshake {
        return Err("device handshake did not complete".into());
    }
    if report.final_state != SessionState::Closed {
        return Err(format!(
            "device session did not end Closed, got {:?}",
            report.final_state
        )
        .into());
    }
    if report.error.is_some() {
        return Err(format!("device session ended with error: {:?}", report.error).into());
    }
    let snapshot = report
        .granted_snapshot
        .as_ref()
        .ok_or("device report has no grant snapshot")?;
    if !snapshot.grants(qfcore_protocol::Action::ViewDesktop) {
        return Err("device did not grant ViewDesktop".into());
    }
    print_flush("[child] RESULT: DUAL_PROCESS_CHILD_PASS");
    Ok(())
}

async fn run_parent() -> Result<(), Box<dyn std::error::Error>> {
    // Device identity key K; the endpoint certificate is minted FROM
    // K, so its public key IS the device identity key (K-01 mode a).
    let device_key = P256SigningKey::from_bytes(&[0x42; 32].into())?;
    let kid = kid_of(&device_key);
    let tls = TestTls::generate_for_device_key(&device_key_pkcs8_der(&device_key))?;
    let (cert_der, key_der) = tls.to_parts();
    let exe = env::current_exe()?;
    let mut child = Command::new(exe)
        .arg("serve")
        .env("QFCORE_TEST_CERT_HEX", hex_encode(&cert_der))
        .env("QFCORE_TEST_KEY_HEX", hex_encode(&key_der))
        .env(
            "QFCORE_TEST_DEVICE_KEY_HEX",
            hex_encode(&device_key.to_bytes()),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let result = run_parent_session(&mut child, &tls, &device_key, kid).await;
    if result.is_err() {
        // Never leave the server child behind on failure (for
        // example, when UDP is blocked and the handshake times out).
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    result
}

async fn run_parent_session(
    child: &mut tokio::process::Child,
    tls: &TestTls,
    device_key: &P256SigningKey,
    kid: [u8; 32],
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
    println!("[parent] QUIC handshake ok in {:?}", started.elapsed());

    let (send, recv) = conn.open_bi().await?;
    let session = [0x01; 16];
    let params = ControllerParams {
        account_id: ACCOUNT_ID.to_string(),
        device_id: DEVICE_ID.to_string(),
        session_id: session,
        generation: 1,
        requested_capabilities: granted_capabilities(),
        challenge: [0xAA; 16],
        device_verifying_key: *device_key.verifying_key(),
        device_kid: kid,
        issued: fresh_credential(session),
        attempt_zero_rtt: false,
        tls_cert_kid: Some(kid),
        early_data: Vec::new(),
    };
    let config = HandshakeConfig::short_timeouts();
    let handle = tokio::runtime::Handle::current();
    // Synchronous flow on a plain thread (see module docs); only
    // plain data crosses back.
    let summary = tokio::task::spawn_blocking(move || {
        let channel = QuicChannel::new(send, recv, handle);
        let mut controller = run_controller_handshake(channel, &params, config)?;
        let negotiated = controller.negotiated;
        let controller_session = controller.session_id;
        let generation = controller.generation;
        let granted = controller.granted_capabilities.clone();
        let first_frame_acked = matches!(
            controller.send_first_frame_marker()?,
            FrameReply::Ack {
                state: SessionState::FirstFrame
            }
        );
        controller.send_close()?;
        Ok::<((u16, u16), [u8; 16], u64, Vec<Capability>, bool), HandshakeError>((
            negotiated,
            controller_session,
            generation,
            granted,
            first_frame_acked,
        ))
    })
    .await?
    .map_err(|e| format!("controller handshake failed: {e:?}"))?;
    let (negotiated, controller_session, generation, granted, first_frame_acked) = summary;
    assert_eq!(negotiated, (0, 1), "negotiated version");
    assert_eq!(controller_session, session, "session id");
    assert_eq!(generation, 1, "generation");
    assert_eq!(granted, granted_capabilities(), "granted capabilities");
    assert!(first_frame_acked, "first-frame marker was ACKed");
    println!("[parent] S-01 handshake over QUIC ok: version {negotiated:?}, session {session:02x?}, generation {generation}");
    println!("[parent] close sent; waiting for the child to finish (connection held open)");

    // Hold the QUIC connection open until the child has finished
    // serving: dropping it first could discard the CLOSE frame
    // before the device reads it.
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait()).await??;
    assert!(status.success(), "child exited with {status}");
    // Drain and print the child's remaining lines as evidence.
    while let Some(line) = lines.next_line().await? {
        println!("{line}");
    }
    drop(conn);
    println!("[parent] child exited successfully: {status}");
    println!("[parent] RESULT: DUAL_PROCESS_QUIC_HANDSHAKE_PASS (channel: loopback UDP 127.0.0.1)");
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
        eprintln!("quic_handshake_dual_process FAILED: {e}");
        std::process::exit(1);
    }
}

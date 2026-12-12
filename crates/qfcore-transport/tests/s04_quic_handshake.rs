//! Sprint 04 L3: the S-01 Protobuf handshake over real QUIC.
//!
//! The same `qfcore_protocol::handshake` flow that Sprint 02 proved
//! over loopback TCP now runs over the Sprint 03 QUIC adapter, on
//! real UDP sockets (127.0.0.1, ephemeral ports). The flow is shared
//! code — [`qfcore_protocol::handshake::HandshakeChannel`] — so these
//! tests prove the *transport* half, not a second handshake: the
//! version negotiation, device proof, credential, accept and version
//! confirm are the same functions the TCP tests exercise.
//!
//! Channel type, recorded here and in the Sprint 04 report:
//! **loopback UDP (127.0.0.1)**. The QUIC half of the frozen
//! single-LP4 path runs here: bare `Envelope` bytes go through
//! `QuicSendStream::send_frame` (the one LP4) and come back through
//! `QuicRecvStream::recv_frame` into `decode_trusted_envelope`
//! (see [`QuicChannel`]).
//!
//! Environment gate: same as `tests/s03_quic.rs` — the local sandbox
//! blocks UDP transmission (seccomp EPERM), so these tests are
//! #[ignore]d by default (NOT_RUN, never counted passed). CI sets
//! QFCORE_REQUIRE_UDP=1 and runs --include-ignored; unavailable UDP
//! there panics and fails the test.
//!
//! Threading: the tests are plain `#[test]`s with an explicit tokio
//! runtime. The accept loop runs on a std thread (it drives the
//! async endpoint with `Handle::block_on`); the controller runs on
//! the test thread, whose blocking handshake calls are also driven
//! with `Handle::block_on` — never from inside the async runtime.
//! Device threads are bounded by the handshake timeouts, and every
//! report collection has a 60 s deadline, so a stuck test fails
//! loudly instead of hanging the suite.
//!
//! Tests (S-04-Q1…Q14):
//! 1. `s04_q01_legal_handshake_over_quic` — full handshake, first
//!    frame ack, input refused, graceful close.
//! 2. `s04_q02_version_mismatch_over_quic` — four bad versions.
//! 3. `s04_q03_forged_device_identity_over_quic` — wrong key / kid.
//! 4. `s04_q04_expired_and_reused_credentials_over_quic`.
//! 5. `s04_q05_zero_rtt_probe_over_quic` — R-0, business layer.
//! 6. `s04_q06_double_lp4_rejected_over_quic` — L1 freeze, receiver.
//! 7. `s04_q07_oversized_prefix_rejected_over_quic` — >1 MiB prefix.
//! 8. `s04_q08_control_64kib_boundary_over_quic` — inner 65,536 / 65,537.
//! 9. `s04_q09_unknown_enum_illegal_alg_duplicate_field_over_quic`.
//! 10. `s04_q10_lease_expiry_over_quic`.
//! 11. `s04_q11a_k01_matching_cert_key_passes` / `s04_q11b_k01_other_cert_key_refused`.
//! 12. `s04_q12_revocation_blocks_new_handshake_over_quic`.
//! 13. `s04_q13_closed_session_and_old_generation_over_quic` — close
//!     drain, closed-id reuse, generation-2 hello refused.
//! 14. `s04_q14_default_idle_timeout_is_15s` — X-12 behavioural.
//!
//! Explicitly NOT covered here (recorded OPEN in the report):
//! same-session-id generation-increment recovery (ADR-007 §2.3 step
//! 5 — the server still requires generation 1 for a new session, so
//! a generation-2 hello is refused; see Q13c) and wire lease renewal
//! (no renewal message exists in `.proto` v1; renewal is model-only
//! in `revocation.rs`).

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::mpsc,
    time::{Duration, Instant},
};

use p256::ecdsa::SigningKey as P256SigningKey;
use prost::Message;
use qfcore_protocol::{
    authorization::{Action, Capability},
    credential::{
        test_only_issuer_signing_key, test_only_issuer_verifying_key, IssuedAuthorization,
    },
    frame::CONTROL_PAYLOAD_MAX_BYTES,
    handshake::{
        now_unix_ms, read_error_reply, run_controller_handshake, send_raw_hello, ControllerParams,
        DeviceConnectionReport, DeviceParams, DeviceServer, FrameReply, HandshakeChannel,
        HandshakeConfig, HandshakeError,
    },
    proto::{
        encode_frame, Control as ProtoControl, Envelope as ProtoEnvelope,
        Handshake as ProtoHandshake,
    },
    signature::{
        device_kid_from_uncompressed_point, test_device_kid, test_device_signing_key,
        test_device_verifying_key, AuthorizationPayloadV1,
    },
    SessionState,
};
use qfcore_transport::{
    QuicConnection, QuicEndpoint, QuicRecvStream, QuicSendStream, TestTls, TransportError,
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_IDLE_TIMEOUT, MAX_WIRE_FRAME_BYTES,
};

const DEVICE_ID: &str = "dev-1";
const ACCOUNT_ID: &str = "acct-1";

/// Bound for collecting device reports: a stuck device thread fails
/// the test loudly instead of hanging the suite.
const REPORT_TIMEOUT: Duration = Duration::from_secs(60);

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
}

/// Probe whether this process can actually send UDP datagrams (same
/// probe as `tests/s03_quic.rs`: a send to the discard port proves
/// transmission works here).
async fn udp_available() -> bool {
    let Ok(sock) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
        return false;
    };
    sock.send_to(b"qfcore-udp-probe", "127.0.0.1:9")
        .await
        .is_ok()
}

/// Fail the calling test when UDP transmission is unavailable.
/// #[ignore]d by default (NOT_RUN); CI requires real execution.
macro_rules! require_udp {
    ($rt:expr) => {
        if !$rt.block_on(udp_available()) {
            panic!(
                "NOT_RUN: UDP send blocked in this environment; \
                 QFCORE_REQUIRE_UDP={:?} - UDP tests are #[ignore]d by default and \
                 must really run in CI (QFCORE_REQUIRE_UDP=1, --include-ignored)",
                std::env::var("QFCORE_REQUIRE_UDP").ok()
            );
        }
    };
}

fn loopback() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

// ---------------------------------------------------------------------------
// QuicChannel: the QUIC implementation of HandshakeChannel.
// ---------------------------------------------------------------------------

/// One QUIC bidirectional stream as a handshake channel.
///
/// The frozen single-LP4 path (Sprint 04 L1) runs here:
/// `write_wire_frame` receives `encode_frame` output (one LP4 +
/// envelope), verifies the prefix, and hands the BARE envelope to
/// `QuicSendStream::send_frame`, which adds the one and only LP4;
/// `read_wire_frame` strips that LP4 via `QuicRecvStream::recv_frame`
/// and returns bare envelope bytes for `decode_trusted_envelope`.
/// The async stream operations are driven with `Handle::block_on`
/// from a plain OS thread — never from inside the async runtime — so
/// the synchronous handshake flow can use them unchanged.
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

    /// Send bare envelope bytes (test use: raw probes that bypass the
    /// handshake flow's `write_frame`, e.g. a double-prefixed frame).
    fn send_bare(&mut self, body: &[u8]) -> Result<(), TransportError> {
        self.handle.block_on(self.send.send_frame(body))
    }

    /// Write raw bytes without framing (test use: illegal length
    /// prefixes).
    fn write_raw(&mut self, data: &[u8]) -> Result<(), TransportError> {
        self.handle.block_on(self.send.write_raw(data))
    }

    /// Send FIN on this stream (test use: after an illegal prefix).
    fn finish(&mut self) -> Result<(), TransportError> {
        self.handle.block_on(self.send.finish())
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
        // Single LP4: the bare envelope goes to send_frame, which
        // adds the one prefix. encode_frame output must never be
        // passed to send_frame directly (double prefix) — that case
        // is tested by s04_q06 (receiver refuses it).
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

// ---------------------------------------------------------------------------
// Harness: device server on a std thread, controller on the test thread.
// ---------------------------------------------------------------------------

/// Start a QUIC device: bind server + client endpoints sharing one
/// TEST-ONLY identity, serve `max_connections` QUIC connections on a
/// std thread (each on its own device thread), and return the server
/// address, the client endpoint, the device server (kept for
/// revocation), and a receiver for the device reports in accept
/// order.
#[allow(clippy::too_many_arguments)]
fn start_quic_device(
    handle: &tokio::runtime::Handle,
    tls: &TestTls,
    device_signing_key: P256SigningKey,
    config: HandshakeConfig,
    max_connections: usize,
    idle_timeout: Option<Duration>,
) -> (
    SocketAddr,
    QuicEndpoint,
    DeviceServer,
    mpsc::Receiver<Result<Vec<DeviceConnectionReport>, String>>,
) {
    // quinn endpoint construction needs a tokio runtime context
    // (Handle::current); the plain #[test] thread has none, so
    // construct both endpoints inside block_on (CI 45001712772:
    // all 15 tests panicked here with "no async runtime found").
    let (server_ep, client_ep) = handle.block_on(async {
        let server = QuicEndpoint::server(loopback(), tls, idle_timeout).expect("server bind");
        let client = QuicEndpoint::client(loopback(), tls, idle_timeout).expect("client bind");
        (server, client)
    });
    let addr = server_ep.local_addr().expect("server addr");
    let device = DeviceServer::new(
        DeviceParams {
            device_id: DEVICE_ID.to_string(),
            signing_key: device_signing_key,
            issuer_verifying_key: test_only_issuer_verifying_key(),
        },
        config,
    );
    let (tx, rx) = mpsc::channel();
    let endpoint = server_ep.clone();
    let server = device.clone();
    let handle = handle.clone();
    std::thread::spawn(move || {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut threads = Vec::new();
            for _ in 0..max_connections {
                let accepted = handle.block_on(endpoint.accept());
                let Some(accepted) = accepted else {
                    return Err("server endpoint closed before accept".to_string());
                };
                let conn = accepted.map_err(|e| format!("server accept failed: {e}"))?;
                let (send, recv) = handle
                    .block_on(conn.accept_bi())
                    .map_err(|e| format!("server accept_bi failed: {e}"))?;
                let server = server.clone();
                let handle = handle.clone();
                // The device-side connection MUST live in the device
                // thread until serving ends: dropping a quinn
                // Connection sends CONNECTION_CLOSE (code 0), and
                // dropping it here — right after accept_bi — races
                // the error/hello frames the device still has to
                // send (CI 45002241150: 10/15 failed with "closed by
                // peer: 0", the other 5 won the race).
                threads.push(std::thread::spawn(move || {
                    let report =
                        server.serve_connection(QuicChannel::new(send, recv, handle.clone()));
                    // Do NOT drop the connection yet: dropping a
                    // quinn Connection sends CONNECTION_CLOSE at once
                    // and can discard the error/hello frames still
                    // queued behind it. Wait for the peer to close
                    // first (it does so after reading its reply),
                    // bounded so a peer that never closes cannot hang
                    // the suite (CI 45002947178: 9/15 TRANSPORT_LOST
                    // after the accept-loop drop was fixed).
                    let _ = handle.block_on(async {
                        tokio::time::timeout(Duration::from_secs(10), conn.closed()).await
                    });
                    drop(conn);
                    report
                }));
            }
            let mut reports = Vec::new();
            for thread in threads {
                reports.push(
                    thread
                        .join()
                        .map_err(|_| "device thread panicked".to_string())?,
                );
            }
            Ok(reports)
        }));
        let _ = tx.send(match outcome {
            Ok(result) => result,
            Err(_) => Err("accept loop panicked".to_string()),
        });
    });
    (addr, client_ep, device, rx)
}

/// Collect the device reports, failing loudly on timeout or on an
/// accept-loop failure (a stuck device thread must not hang the
/// suite).
fn collect_reports(
    rx: mpsc::Receiver<Result<Vec<DeviceConnectionReport>, String>>,
) -> Vec<DeviceConnectionReport> {
    rx.recv_timeout(REPORT_TIMEOUT)
        .expect("device reports arrived in time")
        .expect("device accept loop succeeded")
}

/// Connect the controller side: QUIC handshake + one bidi stream,
/// returned with the connection (held alive by the caller for as
/// long as the channel is used).
fn connect_channel(
    handle: &tokio::runtime::Handle,
    client_ep: &QuicEndpoint,
    addr: SocketAddr,
) -> (QuicConnection, QuicChannel) {
    let conn = handle
        .block_on(client_ep.connect(addr, DEFAULT_HANDSHAKE_TIMEOUT))
        .expect("controller QUIC connect");
    let (send, recv) = handle
        .block_on(conn.open_bi())
        .expect("controller open bidi");
    let channel = QuicChannel::new(send, recv, handle.clone());
    (conn, channel)
}

// ---------------------------------------------------------------------------
// Credential helpers (mirror tests/s02_handshake.rs).
// ---------------------------------------------------------------------------

fn session_id(byte: u8) -> [u8; 16] {
    [byte; 16]
}

fn credential_id(byte: u8) -> [u8; 16] {
    [byte; 16]
}

fn granted_capabilities() -> Vec<Capability> {
    vec![
        Capability::ViewDesktop,
        Capability::InputPointer,
        Capability::FileWrite,
    ]
}

fn credential_payload(
    session: [u8; 16],
    credential: [u8; 16],
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> AuthorizationPayloadV1 {
    AuthorizationPayloadV1 {
        issuer: "qf-coordinator-1".to_string(),
        kid: "key-2026-11-a".to_string(),
        account_id: ACCOUNT_ID.to_string(),
        device_id: DEVICE_ID.to_string(),
        session_id: session,
        generation: 1,
        capabilities: granted_capabilities(),
        issued_at_ms,
        not_before_ms: issued_at_ms,
        expires_at_ms,
        credential_id: credential,
        has_unknown_security_field: false,
    }
}

fn issue(payload: AuthorizationPayloadV1) -> IssuedAuthorization {
    IssuedAuthorization::issue(payload, &test_only_issuer_signing_key()).unwrap()
}

/// A fresh, currently-valid credential for `session` / `credential`.
fn fresh_credential(session: [u8; 16], credential: [u8; 16]) -> IssuedAuthorization {
    let now = now_unix_ms();
    issue(credential_payload(session, credential, now, now + 120_000))
}

#[allow(clippy::too_many_arguments)]
fn controller_params(
    session: [u8; 16],
    issued: IssuedAuthorization,
    device_verifying_key: p256::ecdsa::VerifyingKey,
    device_kid: [u8; 32],
    tls_cert_kid: Option<[u8; 32]>,
) -> ControllerParams {
    ControllerParams {
        account_id: ACCOUNT_ID.to_string(),
        device_id: DEVICE_ID.to_string(),
        session_id: session,
        generation: 1,
        requested_capabilities: granted_capabilities(),
        challenge: [0xAA; 16],
        device_verifying_key,
        device_kid,
        issued,
        attempt_zero_rtt: false,
        tls_cert_kid,
        early_data: Vec::new(),
    }
}

fn error_code(error: &HandshakeError) -> &'static str {
    error.code
}

// ---------------------------------------------------------------------------
// K-01 helpers: device key <-> certificate key.
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Q01: legal handshake over QUIC.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q01_legal_handshake_over_quic() {
    let rt = runtime();
    require_udp!(rt);
    let config = HandshakeConfig::short_timeouts();
    let tls = TestTls::generate().expect("test cert generation");
    let (addr, client_ep, _device, reports_rx) = start_quic_device(
        rt.handle(),
        &tls,
        test_device_signing_key(),
        config,
        1,
        None,
    );
    let session = session_id(0x01);
    let params = controller_params(
        session,
        fresh_credential(session, credential_id(0x10)),
        test_device_verifying_key(),
        test_device_kid(),
        None,
    );
    let (conn, channel) = connect_channel(rt.handle(), &client_ep, addr);
    let mut controller =
        run_controller_handshake(channel, &params, config).expect("QUIC handshake");
    assert_eq!(controller.negotiated, (0, 1));
    assert_eq!(controller.session_id, session);
    assert_eq!(controller.generation, 1);
    assert_eq!(controller.granted_capabilities, granted_capabilities());
    assert_eq!(
        controller.send_first_frame_marker().unwrap(),
        FrameReply::Ack {
            state: SessionState::FirstFrame
        }
    );
    assert_eq!(
        controller.send_input_attempt().unwrap_err().code,
        "INPUT_NOT_READY"
    );
    controller.send_close().unwrap();
    drop(controller);
    drop(conn);
    let reports = collect_reports(reports_rx);
    assert_eq!(reports.len(), 1);
    let report = &reports[0];
    assert!(report.completed_handshake);
    assert!(report.reached_transport_ready);
    assert_eq!(report.final_state, SessionState::Closed);
    assert!(report.error.is_none());
    let snapshot = report.granted_snapshot.as_ref().unwrap();
    assert!(snapshot.grants(Action::ViewDesktop));
    assert!(!snapshot.grants(Action::InputKeyboard));
    assert_eq!(snapshot.session_id(), session);
}

// ---------------------------------------------------------------------------
// Q02: version mismatch over QUIC.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q02_version_mismatch_over_quic() {
    let rt = runtime();
    require_udp!(rt);
    let config = HandshakeConfig::short_timeouts();
    let tls = TestTls::generate().expect("test cert generation");
    let (addr, client_ep, _device, reports_rx) = start_quic_device(
        rt.handle(),
        &tls,
        test_device_signing_key(),
        config,
        4,
        None,
    );
    // (major present, major, minor present, minor)
    let cases: [(bool, u16, bool, u16); 4] = [
        (true, 1, true, 1),  // different major
        (true, 0, true, 2),  // unreviewed minor: no silent downgrade
        (false, 0, true, 1), // missing major field
        (true, 0, false, 1), // missing minor field
    ];
    for (index, (major_present, major, minor_present, minor)) in cases.into_iter().enumerate() {
        let (conn, mut channel) = connect_channel(rt.handle(), &client_ep, addr);
        send_raw_hello(
            &mut channel,
            major_present,
            major,
            minor_present,
            minor,
            session_id(0x02),
            ACCOUNT_ID,
            DEVICE_ID,
            1,
            &granted_capabilities(),
            [0xAA; 16],
            false,
            &[],
        )
        .unwrap();
        let error = read_error_reply(&mut channel, Duration::from_secs(2)).unwrap();
        assert_eq!(error_code(&error), "INCOMPATIBLE_VERSION", "case {index}");
        drop(channel);
        drop(conn);
    }
    let reports = collect_reports(reports_rx);
    assert_eq!(reports.len(), 4);
    for report in &reports {
        assert!(!report.completed_handshake);
        assert_eq!(
            error_code(report.error.as_ref().unwrap()),
            "INCOMPATIBLE_VERSION"
        );
    }
}

// ---------------------------------------------------------------------------
// Q03: forged device identity over QUIC.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q03_forged_device_identity_over_quic() {
    let rt = runtime();
    require_udp!(rt);
    let config = HandshakeConfig::short_timeouts();
    let tls = TestTls::generate().expect("test cert generation");
    let (addr, client_ep, _device, reports_rx) = start_quic_device(
        rt.handle(),
        &tls,
        test_device_signing_key(),
        config,
        2,
        None,
    );
    let session = session_id(0x03);
    // A controller that trusts a DIFFERENT device key: the device's
    // proof cannot verify against it.
    let other_key = P256SigningKey::from_bytes(&[0x52; 32].into()).unwrap();
    let mut params = controller_params(
        session,
        fresh_credential(session, credential_id(0x11)),
        test_device_verifying_key(),
        test_device_kid(),
        None,
    );
    params.device_verifying_key = *other_key.verifying_key();
    let (conn, channel) = connect_channel(rt.handle(), &client_ep, addr);
    let error = run_controller_handshake(channel, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    drop(conn);
    // A controller expecting a different kid refuses the proof before
    // any crypto runs.
    let session = session_id(0x04);
    let mut params = controller_params(
        session,
        fresh_credential(session, credential_id(0x12)),
        test_device_verifying_key(),
        test_device_kid(),
        None,
    );
    params.device_kid = [0u8; 32];
    let (conn, channel) = connect_channel(rt.handle(), &client_ep, addr);
    let error = run_controller_handshake(channel, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    drop(conn);
    let reports = collect_reports(reports_rx);
    assert_eq!(reports.len(), 2);
    for report in &reports {
        assert!(!report.completed_handshake);
        assert!(!report.reached_transport_ready);
    }
}

// ---------------------------------------------------------------------------
// Q04: expired and reused credentials over QUIC.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q04_expired_and_reused_credentials_over_quic() {
    let rt = runtime();
    require_udp!(rt);
    let config = HandshakeConfig::short_timeouts();
    let tls = TestTls::generate().expect("test cert generation");
    let (addr, client_ep, _device, reports_rx) = start_quic_device(
        rt.handle(),
        &tls,
        test_device_signing_key(),
        config,
        3,
        None,
    );
    // Expired: issued 130 s ago, expired 10 s ago (over the 120 s max).
    let now = now_unix_ms();
    let expired_session = session_id(0x05);
    let expired = issue(credential_payload(
        expired_session,
        credential_id(0x13),
        now - 130_000,
        now - 10_000,
    ));
    let params = controller_params(
        expired_session,
        expired,
        test_device_verifying_key(),
        test_device_kid(),
        None,
    );
    let (conn, channel) = connect_channel(rt.handle(), &client_ep, addr);
    let error = run_controller_handshake(channel, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "SESSION_EXPIRED");
    drop(conn);

    // Reuse: the same credential presented twice while the first
    // session is still alive. The second presentation is a replay.
    let session = session_id(0x06);
    let issued = fresh_credential(session, credential_id(0x14));
    let params = controller_params(
        session,
        issued.clone(),
        test_device_verifying_key(),
        test_device_kid(),
        None,
    );
    let (conn1, channel1) = connect_channel(rt.handle(), &client_ep, addr);
    let mut first = run_controller_handshake(channel1, &params, config).unwrap();
    let params2 = controller_params(
        session,
        issued,
        test_device_verifying_key(),
        test_device_kid(),
        None,
    );
    let (conn2, channel2) = connect_channel(rt.handle(), &client_ep, addr);
    let error = run_controller_handshake(channel2, &params2, config).unwrap_err();
    assert_eq!(error_code(&error), "NONCE_REPLAY");
    drop(conn2);
    first.send_close().unwrap();
    drop(first);
    drop(conn1);
    let reports = collect_reports(reports_rx);
    assert_eq!(reports.len(), 3);
    assert_eq!(
        error_code(reports[0].error.as_ref().unwrap()),
        "SESSION_EXPIRED"
    );
    assert!(reports[1].completed_handshake);
    assert_eq!(
        error_code(reports[2].error.as_ref().unwrap()),
        "NONCE_REPLAY"
    );
    assert!(!reports[2].completed_handshake);
}

// ---------------------------------------------------------------------------
// Q05: 0-RTT probe over QUIC (R-0, business layer).
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q05_zero_rtt_probe_over_quic() {
    let rt = runtime();
    require_udp!(rt);
    let config = HandshakeConfig::short_timeouts();
    let tls = TestTls::generate().expect("test cert generation");
    let (addr, client_ep, _device, reports_rx) = start_quic_device(
        rt.handle(),
        &tls,
        test_device_signing_key(),
        config,
        2,
        None,
    );
    // 0-RTT flag set.
    let session = session_id(0x09);
    let mut params = controller_params(
        session,
        fresh_credential(session, credential_id(0x18)),
        test_device_verifying_key(),
        test_device_kid(),
        None,
    );
    params.attempt_zero_rtt = true;
    let (conn, channel) = connect_channel(rt.handle(), &client_ep, addr);
    let error = run_controller_handshake(channel, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    drop(conn);
    // Early data attached without the flag: still 0-RTT, still refused.
    let session = session_id(0x0A);
    let mut params = controller_params(
        session,
        fresh_credential(session, credential_id(0x19)),
        test_device_verifying_key(),
        test_device_kid(),
        None,
    );
    params.early_data = b"early input".to_vec();
    let (conn, channel) = connect_channel(rt.handle(), &client_ep, addr);
    let error = run_controller_handshake(channel, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    drop(conn);
    let reports = collect_reports(reports_rx);
    assert_eq!(reports.len(), 2);
    for report in &reports {
        assert!(!report.completed_handshake);
        assert_eq!(error_code(report.error.as_ref().unwrap()), "POLICY_DENIED");
    }
}

// ---------------------------------------------------------------------------
// Q06: double LP4 rejected over QUIC (L1 freeze, receiver side).
// ---------------------------------------------------------------------------

/// A valid hello envelope, built with the generated types, for
/// probes that need raw envelope bytes instead of the handshake flow.
fn hello_envelope_bytes(session: [u8; 16]) -> Vec<u8> {
    let inner = ProtoHandshake {
        device_id: DEVICE_ID.as_bytes().to_vec(),
        account_id: ACCOUNT_ID.as_bytes().to_vec(),
        challenge: vec![0xAA; 16],
        challenge_response: Vec::new(),
        protocol_major: Some(0),
        protocol_minor: Some(1),
        requested_capabilities: vec![1, 3],
        generation: 1,
        accepted: false,
        error_code: 0,
        error_detail: String::new(),
        device_signature_alg: -7,
        device_key_id: Vec::new(),
    };
    let envelope = ProtoEnvelope {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        message_type: 1, // MESSAGE_TYPE_HANDSHAKE
        request_id: vec![0xAA; 16],
        session_id: session.to_vec(),
        generation: 1,
        frame_seq: 0,
        input_seq: 0,
        payload: inner.encode_to_vec(),
    };
    envelope.encode_to_vec()
}

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q06_double_lp4_rejected_over_quic() {
    let rt = runtime();
    require_udp!(rt);
    let config = HandshakeConfig::short_timeouts();
    let tls = TestTls::generate().expect("test cert generation");
    let (addr, client_ep, _device, reports_rx) = start_quic_device(
        rt.handle(),
        &tls,
        test_device_signing_key(),
        config,
        1,
        None,
    );
    let (conn, mut channel) = connect_channel(rt.handle(), &client_ep, addr);
    // The mistake under test: hand encode_frame output (already one
    // LP4 + envelope) to send_frame, which adds a second LP4. The
    // receiver must refuse the doubled frame MALFORMED_FRAME — the
    // L1 freeze is enforced at the receiver, not by sniffing at the
    // sender (send_frame takes opaque bytes).
    let wire = encode_frame(
        &ProtoEnvelope::decode(hello_envelope_bytes(session_id(0x20)).as_slice()).unwrap(),
    );
    channel
        .send_bare(&wire)
        .expect("send double-prefixed frame");
    let error = read_error_reply(&mut channel, Duration::from_secs(2)).unwrap();
    assert_eq!(error_code(&error), "MALFORMED_FRAME");
    drop(channel);
    drop(conn);
    let reports = collect_reports(reports_rx);
    assert_eq!(reports.len(), 1);
    assert!(!reports[0].completed_handshake);
    assert_eq!(
        error_code(reports[0].error.as_ref().unwrap()),
        "MALFORMED_FRAME"
    );
}

// ---------------------------------------------------------------------------
// Q07: oversized length prefix rejected over QUIC.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q07_oversized_prefix_rejected_over_quic() {
    let rt = runtime();
    require_udp!(rt);
    let config = HandshakeConfig::short_timeouts();
    let tls = TestTls::generate().expect("test cert generation");
    let (addr, client_ep, _device, reports_rx) = start_quic_device(
        rt.handle(),
        &tls,
        test_device_signing_key(),
        config,
        1,
        None,
    );
    let (conn, mut channel) = connect_channel(rt.handle(), &client_ep, addr);
    // Illegal prefix only; the payload never arrives. The receiver
    // must refuse without allocating a >1 MiB buffer for it, and the
    // refusal must come back as FRAME_TOO_LARGE with no session.
    channel
        .write_raw(&(MAX_WIRE_FRAME_BYTES as u32 + 1).to_be_bytes())
        .expect("write illegal prefix");
    channel.finish().expect("finish stream");
    let error = read_error_reply(&mut channel, Duration::from_secs(2)).unwrap();
    assert_eq!(error_code(&error), "FRAME_TOO_LARGE");
    drop(channel);
    drop(conn);
    let reports = collect_reports(reports_rx);
    assert_eq!(reports.len(), 1);
    assert!(!reports[0].completed_handshake);
    assert_eq!(
        error_code(reports[0].error.as_ref().unwrap()),
        "FRAME_TOO_LARGE"
    );
}

// ---------------------------------------------------------------------------
// Q08: Control 64 KiB boundary over QUIC (L1 bare-entry sub-limit).
// ---------------------------------------------------------------------------

/// A `CONTROL` envelope whose inner message is `parameters_len`
/// bytes of parameters (prost-measured: input_type 2 B + input_seq
/// 2 B + parameters tag/length 4 B + parameters N B + generation 2 B;
/// N = 65,526 makes the inner exactly 65,536). Mirrors
/// `tests/s04_single_lp4.rs`.
fn control_envelope_bytes(parameters_len: usize, session: [u8; 16]) -> Vec<u8> {
    let control = ProtoControl {
        input_type: 1, // INPUT_TYPE_POINTER_MOVE
        input_seq: 1,
        parameters: vec![0x41u8; parameters_len],
        authorization_context_ref: vec![],
        generation: 1,
    };
    let envelope = ProtoEnvelope {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        message_type: 3, // MESSAGE_TYPE_CONTROL
        request_id: vec![0xAA; 16],
        session_id: session.to_vec(),
        generation: 1,
        frame_seq: 0,
        input_seq: 1,
        payload: control.encode_to_vec(),
    };
    envelope.encode_to_vec()
}

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q08_control_64kib_boundary_over_quic() {
    let rt = runtime();
    require_udp!(rt);
    let config = HandshakeConfig::short_timeouts();
    let tls = TestTls::generate().expect("test cert generation");
    let (addr, client_ep, _device, reports_rx) = start_quic_device(
        rt.handle(),
        &tls,
        test_device_signing_key(),
        config,
        2,
        None,
    );
    // At the limit (inner exactly 65,536) the bare-entry size check
    // passes and decoding proceeds: the frame is then refused as a
    // hello for the wrong reason (not a HANDSHAKE inner) — proving
    // the size check did NOT fire.
    let (conn, mut channel) = connect_channel(rt.handle(), &client_ep, addr);
    channel
        .send_bare(&control_envelope_bytes(65_526, session_id(0x21)))
        .expect("send at-limit control frame");
    let error = read_error_reply(&mut channel, Duration::from_secs(2)).unwrap();
    assert_eq!(error_code(&error), "MALFORMED_FRAME");
    assert_eq!(CONTROL_PAYLOAD_MAX_BYTES, 65_536);
    drop(channel);
    drop(conn);
    // One byte over (inner 65,537) the bare-entry Control sub-limit
    // fires on the QUIC receive chain: FRAME_TOO_LARGE.
    let (conn, mut channel) = connect_channel(rt.handle(), &client_ep, addr);
    channel
        .send_bare(&control_envelope_bytes(65_527, session_id(0x22)))
        .expect("send over-limit control frame");
    let error = read_error_reply(&mut channel, Duration::from_secs(2)).unwrap();
    assert_eq!(error_code(&error), "FRAME_TOO_LARGE");
    drop(channel);
    drop(conn);
    let reports = collect_reports(reports_rx);
    assert_eq!(reports.len(), 2);
    for report in &reports {
        assert!(!report.completed_handshake);
    }
    assert_eq!(
        error_code(reports[0].error.as_ref().unwrap()),
        "MALFORMED_FRAME"
    );
    assert_eq!(
        error_code(reports[1].error.as_ref().unwrap()),
        "FRAME_TOO_LARGE"
    );
}

// ---------------------------------------------------------------------------
// Q09: unknown enum / illegal alg / duplicate field over QUIC.
// ---------------------------------------------------------------------------

/// A hello envelope with caller-chosen capability numbers and
/// device-signature alg, for negative probes the normal path cannot
/// express.
fn hello_envelope_with(capabilities: Vec<i32>, alg: i32, session: [u8; 16]) -> Vec<u8> {
    let inner = ProtoHandshake {
        device_id: DEVICE_ID.as_bytes().to_vec(),
        account_id: ACCOUNT_ID.as_bytes().to_vec(),
        challenge: vec![0xAA; 16],
        challenge_response: Vec::new(),
        protocol_major: Some(0),
        protocol_minor: Some(1),
        requested_capabilities: capabilities,
        generation: 1,
        accepted: false,
        error_code: 0,
        error_detail: String::new(),
        device_signature_alg: alg,
        device_key_id: Vec::new(),
    };
    let envelope = ProtoEnvelope {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        message_type: 1, // MESSAGE_TYPE_HANDSHAKE
        request_id: vec![0xAA; 16],
        session_id: session.to_vec(),
        generation: 1,
        frame_seq: 0,
        input_seq: 0,
        payload: inner.encode_to_vec(),
    };
    envelope.encode_to_vec()
}

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q09_unknown_enum_illegal_alg_duplicate_field_over_quic() {
    let rt = runtime();
    require_udp!(rt);
    let config = HandshakeConfig::short_timeouts();
    let tls = TestTls::generate().expect("test cert generation");
    let (addr, client_ep, _device, reports_rx) = start_quic_device(
        rt.handle(),
        &tls,
        test_device_signing_key(),
        config,
        3,
        None,
    );
    // Unknown / forbidden capability 8 (reserved automation): the
    // strict scanner refuses it before any prost object exists.
    let (conn, mut channel) = connect_channel(rt.handle(), &client_ep, addr);
    channel
        .send_bare(&hello_envelope_with(vec![8], -7, session_id(0x23)))
        .expect("send unknown-capability hello");
    let error = read_error_reply(&mut channel, Duration::from_secs(2)).unwrap();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    drop(channel);
    drop(conn);
    // Illegal device signature alg -19 (Ed25519): only -7 (ES256) is
    // allowed in a Handshake (Q-11-4 / ADR-013 v2 §三.4).
    let (conn, mut channel) = connect_channel(rt.handle(), &client_ep, addr);
    channel
        .send_bare(&hello_envelope_with(vec![1, 3], -19, session_id(0x24)))
        .expect("send illegal-alg hello");
    let error = read_error_reply(&mut channel, Duration::from_secs(2)).unwrap();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    drop(channel);
    drop(conn);
    // Duplicate should-be-unique field (Envelope.session_id twice,
    // same value): the rule is "no duplicates", not "no conflicting
    // duplicates" (§2.10.4). Mirrors tests/s03_prost.rs.
    let mut wire = hello_envelope_bytes(session_id(0x25));
    wire.extend_from_slice(&[0x2A, 0x10]);
    wire.extend_from_slice(&[0x25u8; 16]);
    let (conn, mut channel) = connect_channel(rt.handle(), &client_ep, addr);
    channel
        .send_bare(&wire)
        .expect("send duplicate-field hello");
    let error = read_error_reply(&mut channel, Duration::from_secs(2)).unwrap();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    drop(channel);
    drop(conn);
    let reports = collect_reports(reports_rx);
    assert_eq!(reports.len(), 3);
    for report in &reports {
        assert!(!report.completed_handshake);
        assert_eq!(error_code(report.error.as_ref().unwrap()), "POLICY_DENIED");
    }
}

// ---------------------------------------------------------------------------
// Q10: lease expiry over QUIC.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q10_lease_expiry_over_quic() {
    let rt = runtime();
    require_udp!(rt);
    // Custom timing: a 2 s lease with a 5 s first-frame window, so
    // the lease — not the first-frame timer — fires first.
    let config = HandshakeConfig {
        connect_timeout: Duration::from_millis(500),
        first_frame_timeout: Duration::from_secs(5),
        lease_timeout: Duration::from_secs(2),
        close_drain_timeout: Duration::from_millis(500),
    };
    let tls = TestTls::generate().expect("test cert generation");
    let (addr, client_ep, _device, reports_rx) = start_quic_device(
        rt.handle(),
        &tls,
        test_device_signing_key(),
        config,
        1,
        None,
    );
    let session = session_id(0x0C);
    let params = controller_params(
        session,
        fresh_credential(session, credential_id(0x1B)),
        test_device_verifying_key(),
        test_device_kid(),
        None,
    );
    let (conn, channel) = connect_channel(rt.handle(), &client_ep, addr);
    let mut controller =
        run_controller_handshake(channel, &params, config).expect("QUIC handshake");
    // At the exact lease deadline the device reports LEASE_EXPIRED.
    let error = controller.read_reply(Duration::from_secs(5)).unwrap_err();
    assert_eq!(error_code(&error), "LEASE_EXPIRED");
    // Afterwards the session is Closed: the next frame is answered
    // SESSION_EXPIRED, never LEASE_EXPIRED again.
    let error = controller.send_first_frame_marker().unwrap_err();
    assert_eq!(error_code(&error), "SESSION_EXPIRED");
    drop(controller);
    drop(conn);
    let reports = collect_reports(reports_rx);
    assert_eq!(reports.len(), 1);
    assert!(reports[0].completed_handshake);
    assert_eq!(
        error_code(reports[0].error.as_ref().unwrap()),
        "LEASE_EXPIRED"
    );
    assert!(reports[0].frames_after_close_answered >= 1);
}

// ---------------------------------------------------------------------------
// Q11: K-01 certificate / device identity binding over QUIC.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q11a_k01_matching_cert_key_passes() {
    let rt = runtime();
    require_udp!(rt);
    let config = HandshakeConfig::short_timeouts();
    // Device identity key K; the endpoint certificate is minted FROM
    // K, so its public key IS the device identity key (K-01 mode a).
    let device_key = P256SigningKey::from_bytes(&[0x42; 32].into()).unwrap();
    let kid = kid_of(&device_key);
    let device_verifying_key = *device_key.verifying_key();
    let tls = TestTls::generate_for_device_key(&device_key_pkcs8_der(&device_key))
        .expect("mint cert from device key");
    let (cert_der, _) = tls.to_parts();
    let (addr, client_ep, _device, reports_rx) =
        start_quic_device(rt.handle(), &tls, device_key, config, 1, None);
    let session = session_id(0x26);
    let params = controller_params(
        session,
        fresh_credential(session, credential_id(0x21)),
        device_verifying_key,
        kid,
        Some(kid),
    );
    let (conn, channel) = connect_channel(rt.handle(), &client_ep, addr);
    // The certificate the peer actually presented is the pinned one:
    // with exact-cert pinning, that is the certificate whose key the
    // K-01 gate compares against the device key.
    assert_eq!(
        conn.peer_identity_der(),
        Some(vec![cert_der]),
        "presented certificate must be the pinned certificate"
    );
    let mut controller =
        run_controller_handshake(channel, &params, config).expect("QUIC handshake");
    // Synchronize with the device before closing: the first-frame
    // marker round-trips through the device, which only answers it
    // after consuming VERSION_CONFIRM, so an Ack proves the device
    // completed the handshake. Closing immediately after Ok can
    // discard the still-queued confirm (quinn drops unsent stream
    // data with the connection, cf. CI 45002947178) and the device
    // then times out waiting for it — flake, 3 of 6 full runs failed
    // at reports[0].completed_handshake below (run 45008432347
    // attempt 1, job 137165113980). Q01 uses the same round trip
    // before closing and never flaked.
    assert_eq!(
        controller.send_first_frame_marker().unwrap(),
        FrameReply::Ack {
            state: SessionState::FirstFrame
        }
    );
    controller.send_close().unwrap();
    drop(controller);
    drop(conn);
    let reports = collect_reports(reports_rx);
    assert_eq!(reports.len(), 1);
    assert!(reports[0].completed_handshake);
    assert!(reports[0].error.is_none());
}

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q11b_k01_other_cert_key_refused() {
    let rt = runtime();
    require_udp!(rt);
    let config = HandshakeConfig::short_timeouts();
    // Device proves with key K, but the endpoint certificate is
    // minted from a DIFFERENT key J. TLS itself succeeds (the client
    // pins J's certificate and J's certificate is presented), so the
    // refusal must come from the K-01 gate — not from TLS.
    let device_key = P256SigningKey::from_bytes(&[0x42; 32].into()).unwrap();
    let device_verifying_key = *device_key.verifying_key();
    let device_kid = kid_of(&device_key);
    let cert_key = P256SigningKey::from_bytes(&[0x43; 32].into()).unwrap();
    let tls = TestTls::generate_for_device_key(&device_key_pkcs8_der(&cert_key))
        .expect("mint cert from other key");
    let (cert_der, _) = tls.to_parts();
    let (addr, client_ep, _device, reports_rx) =
        start_quic_device(rt.handle(), &tls, device_key, config, 1, None);
    let session = session_id(0x27);
    let params = controller_params(
        session,
        fresh_credential(session, credential_id(0x22)),
        device_verifying_key,
        device_kid,
        Some(kid_of(&cert_key)),
    );
    let (conn, channel) = connect_channel(rt.handle(), &client_ep, addr);
    assert_eq!(
        conn.peer_identity_der(),
        Some(vec![cert_der]),
        "presented certificate must be the other key's certificate"
    );
    let error = run_controller_handshake(channel, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    assert!(
        error.detail.contains("K-01"),
        "refusal must name the K-01 binding: {}",
        error.detail
    );
    drop(conn);
    let reports = collect_reports(reports_rx);
    assert_eq!(reports.len(), 1);
    assert!(!reports[0].completed_handshake);
}

// ---------------------------------------------------------------------------
// Q12: revocation blocks a new handshake over QUIC.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q12_revocation_blocks_new_handshake_over_quic() {
    let rt = runtime();
    require_udp!(rt);
    let config = HandshakeConfig::short_timeouts();
    let tls = TestTls::generate().expect("test cert generation");
    let (addr, client_ep, device, reports_rx) = start_quic_device(
        rt.handle(),
        &tls,
        test_device_signing_key(),
        config,
        2,
        None,
    );
    // The revocation notice arrives (S-06 coordinator channel) before
    // any handshake: both attempts are refused DEVICE_REVOKED, and
    // the refusal is per-device, not per-credential.
    device.revoke_device(DEVICE_ID);
    let session = session_id(0x0E);
    let params = controller_params(
        session,
        fresh_credential(session, credential_id(0x1D)),
        test_device_verifying_key(),
        test_device_kid(),
        None,
    );
    let (conn, channel) = connect_channel(rt.handle(), &client_ep, addr);
    let error = run_controller_handshake(channel, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "DEVICE_REVOKED");
    drop(conn);
    let session = session_id(0x0F);
    let params = controller_params(
        session,
        fresh_credential(session, credential_id(0x1E)),
        test_device_verifying_key(),
        test_device_kid(),
        None,
    );
    let (conn, channel) = connect_channel(rt.handle(), &client_ep, addr);
    let error = run_controller_handshake(channel, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "DEVICE_REVOKED");
    drop(conn);
    let reports = collect_reports(reports_rx);
    assert_eq!(reports.len(), 2);
    for report in &reports {
        assert!(!report.completed_handshake);
        assert_eq!(error_code(report.error.as_ref().unwrap()), "DEVICE_REVOKED");
    }
}

// ---------------------------------------------------------------------------
// Q13: closed session and old generation over QUIC.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q13_closed_session_and_old_generation_over_quic() {
    let rt = runtime();
    require_udp!(rt);
    let config = HandshakeConfig::short_timeouts();
    let tls = TestTls::generate().expect("test cert generation");
    let (addr, client_ep, _device, reports_rx) = start_quic_device(
        rt.handle(),
        &tls,
        test_device_signing_key(),
        config,
        3,
        None,
    );
    // (a) Graceful close: a frame sent on the same connection after
    // close is answered SESSION_EXPIRED (drain window), not executed.
    let session = session_id(0x08);
    let params = controller_params(
        session,
        fresh_credential(session, credential_id(0x16)),
        test_device_verifying_key(),
        test_device_kid(),
        None,
    );
    let (conn, channel) = connect_channel(rt.handle(), &client_ep, addr);
    let mut controller =
        run_controller_handshake(channel, &params, config).expect("QUIC handshake");
    controller.send_close().unwrap();
    assert_eq!(
        controller.send_first_frame_marker().unwrap_err().code,
        "SESSION_EXPIRED"
    );
    drop(controller);
    drop(conn);
    // (b) A new handshake reusing the closed session id is refused,
    // even with a fresh credential: Closed is never reactivated.
    let params = controller_params(
        session,
        fresh_credential(session, credential_id(0x17)),
        test_device_verifying_key(),
        test_device_kid(),
        None,
    );
    let (conn, channel) = connect_channel(rt.handle(), &client_ep, addr);
    let error = run_controller_handshake(channel, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "SESSION_EXPIRED");
    drop(conn);
    // (c) A generation-2 hello for a fresh session id is refused:
    // a new session must start at generation 1. Same-session-id
    // generation-increment recovery (ADR-007 §2.3 step 5) is NOT
    // implemented in this server — this refusal is the containment
    // that proves an old/new generation cannot sneak in; the
    // recovery itself stays OPEN (see the module docs).
    let (conn, mut channel) = connect_channel(rt.handle(), &client_ep, addr);
    send_raw_hello(
        &mut channel,
        true,
        0,
        true,
        1,
        session_id(0x30),
        ACCOUNT_ID,
        DEVICE_ID,
        2,
        &granted_capabilities(),
        [0xAA; 16],
        false,
        &[],
    )
    .unwrap();
    let error = read_error_reply(&mut channel, Duration::from_secs(2)).unwrap();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    drop(channel);
    drop(conn);
    let reports = collect_reports(reports_rx);
    assert_eq!(reports.len(), 3);
    assert!(reports[0].completed_handshake);
    assert!(reports[0].frames_after_close_answered >= 1);
    assert!(!reports[1].completed_handshake);
    assert_eq!(
        error_code(reports[1].error.as_ref().unwrap()),
        "SESSION_EXPIRED"
    );
    assert!(!reports[2].completed_handshake);
    assert_eq!(
        error_code(reports[2].error.as_ref().unwrap()),
        "POLICY_DENIED"
    );
}

// ---------------------------------------------------------------------------
// Q14: default idle timeout is 15 s (X-12, behavioural).
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn s04_q14_default_idle_timeout_is_15s() {
    let rt = runtime();
    require_udp!(rt);
    let tls = TestTls::generate().expect("test cert generation");
    // Default config on both ends (idle_timeout None -> X-12 15 s).
    // Same runtime-context rule as start_quic_device: construct
    // inside block_on (CI 45001712772: "no async runtime found").
    let (server, client) = rt.block_on(async {
        let server = QuicEndpoint::server(loopback(), &tls, None).expect("server bind");
        let client = QuicEndpoint::client(loopback(), &tls, None).expect("client bind");
        (server, client)
    });
    let addr = server.local_addr().expect("server addr");
    let (server_closed_tx, server_closed_rx) = mpsc::channel::<quinn::ConnectionError>();
    let handle = rt.handle().clone();
    let server_task = std::thread::spawn(move || {
        let conn = handle
            .block_on(server.accept())
            .expect("server accept")
            .expect("server handshake");
        let err = handle.block_on(conn.closed());
        let _ = server_closed_tx.send(err);
    });
    let started = Instant::now();
    let conn = rt
        .block_on(client.connect(addr, DEFAULT_HANDSHAKE_TIMEOUT))
        .expect("handshake");
    // No streams, no data: both sides must observe the idle timeout
    // at ~15 s (X-12 default), not quinn's 30 s and not a shorter
    // value that would kill quiet sessions.
    let client_err =
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(25), conn.closed()).await });
    let client_err = client_err.expect("client observed the idle timeout in time");
    let server_err = server_closed_rx
        .recv_timeout(Duration::from_secs(25))
        .expect("server observed the idle timeout in time");
    let elapsed = started.elapsed();
    assert!(
        matches!(client_err, quinn::ConnectionError::TimedOut),
        "client: expected TimedOut, got {client_err:?}"
    );
    assert!(
        matches!(server_err, quinn::ConnectionError::TimedOut),
        "server: expected TimedOut, got {server_err:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(14_000),
        "idle timeout fired too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(25),
        "idle timeout fired too late: {elapsed:?}"
    );
    assert_eq!(DEFAULT_MAX_IDLE_TIMEOUT, Duration::from_secs(15));
    let _ = server_task.join();
}

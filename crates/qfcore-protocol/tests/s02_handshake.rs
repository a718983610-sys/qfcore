//! Sprint 02 S-01 integration tests: the real handshake over a
//! loopback TCP experiment channel.
//!
//! Every test runs a real device server thread and a real controller
//! over `TcpStream` on 127.0.0.1. The channel is plain loopback TCP —
//! NOT the QUIC adapter (Sprint 03) — and the report states this.
//! In-memory single-process calls are not used as evidence here.
//!
//! All keys are TEST-ONLY fixed seeds. Nothing here is a production
//! key, and no test writes a key anywhere.

use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use qfcore_protocol::authorization::Capability;
use qfcore_protocol::credential::{
    test_only_issuer_signing_key, test_only_issuer_verifying_key, IssuedAuthorization,
};
use qfcore_protocol::handshake::{
    now_unix_ms, read_error_reply, run_controller_handshake, send_raw_hello, ControllerParams,
    ControllerSession, DeviceConnectionReport, DeviceParams, DeviceServer, FrameReply,
    HandshakeConfig, HandshakeError,
};
use qfcore_protocol::signature::{
    test_device_kid, test_device_signing_key, test_device_verifying_key, AuthorizationPayloadV1,
};
use qfcore_protocol::SessionState;

const DEVICE_ID: &str = "dev-1";
const ACCOUNT_ID: &str = "acct-1";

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

fn controller_params(session: [u8; 16], issued: IssuedAuthorization) -> ControllerParams {
    ControllerParams {
        account_id: ACCOUNT_ID.to_string(),
        device_id: DEVICE_ID.to_string(),
        session_id: session,
        generation: 1,
        requested_capabilities: granted_capabilities(),
        challenge: [0xAA; 16],
        device_verifying_key: test_device_verifying_key(),
        device_kid: test_device_kid(),
        issued,
        attempt_zero_rtt: false,
        tls_cert_kid: None,
        early_data: Vec::new(),
    }
}

/// Start a device server on a loopback listener; returns the address
/// and a handle for its reports. The server serves `max_connections`
/// connections, one thread each.
fn start_device(
    config: HandshakeConfig,
    max_connections: usize,
) -> (SocketAddr, JoinHandle<Vec<DeviceConnectionReport>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = DeviceServer::new(
        DeviceParams {
            device_id: DEVICE_ID.to_string(),
            signing_key: test_device_signing_key(),
            issuer_verifying_key: test_only_issuer_verifying_key(),
        },
        config,
    );
    let handle = thread::spawn(move || server.serve_listener(&listener, max_connections));
    (addr, handle)
}

fn connect_controller(
    addr: SocketAddr,
    params: &ControllerParams,
    config: HandshakeConfig,
) -> Result<ControllerSession, HandshakeError> {
    let stream = TcpStream::connect(addr).unwrap();
    run_controller_handshake(stream, params, config)
}

fn error_code(error: &HandshakeError) -> &'static str {
    error.code
}

// --- S-01-T1: legal handshake --------------------------------------------

#[test]
fn s01_t1_legal_handshake_reaches_transport_ready() {
    let config = HandshakeConfig::short_timeouts();
    let (addr, device) = start_device(config, 1);
    let session = session_id(0x01);
    let params = controller_params(session, fresh_credential(session, credential_id(0x10)));
    let mut controller = connect_controller(addr, &params, config).unwrap();
    assert_eq!(controller.negotiated, (0, 1));
    assert_eq!(controller.session_id, session);
    assert_eq!(controller.generation, 1);
    assert_eq!(controller.granted_capabilities, granted_capabilities());
    controller.send_close().unwrap();
    drop(controller);
    let reports = device.join().unwrap();
    assert_eq!(reports.len(), 1);
    let report = &reports[0];
    assert!(report.completed_handshake);
    assert!(report.reached_transport_ready);
    assert_eq!(report.final_state, SessionState::Closed);
    assert!(report.error.is_none());
    // The verified credential became a read-only snapshot granting
    // exactly the issued capabilities.
    let snapshot = report.granted_snapshot.as_ref().unwrap();
    assert!(snapshot.grants(qfcore_protocol::authorization::Action::ViewDesktop));
    assert!(!snapshot.grants(qfcore_protocol::authorization::Action::InputKeyboard));
    assert_eq!(snapshot.session_id(), session);
}

// --- S-01-T2: version incompatibility ------------------------------------

#[test]
fn s01_t2_version_mismatch_returns_incompatible_version() {
    let config = HandshakeConfig::short_timeouts();
    let (addr, device) = start_device(config, 4);
    // (major present, major, minor present, minor)
    let cases: [(bool, u16, bool, u16); 4] = [
        (true, 1, true, 1),  // different major
        (true, 0, true, 2),  // unreviewed minor: no silent downgrade
        (false, 0, true, 1), // missing major field
        (true, 0, false, 1), // missing minor field
    ];
    for (index, (major_present, major, minor_present, minor)) in cases.into_iter().enumerate() {
        let mut stream = TcpStream::connect(addr).unwrap();
        send_raw_hello(
            &mut stream,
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
        let error = read_error_reply(&mut stream, Duration::from_secs(2)).unwrap();
        assert_eq!(error_code(&error), "INCOMPATIBLE_VERSION", "case {index}");
    }
    let reports = device.join().unwrap();
    assert_eq!(reports.len(), 4);
    for report in &reports {
        assert!(!report.completed_handshake);
        assert_eq!(
            error_code(report.error.as_ref().unwrap()),
            "INCOMPATIBLE_VERSION"
        );
    }
}

// --- S-01-T3: forged device identity --------------------------------------

#[test]
fn s01_t3_forged_device_identity_is_refused() {
    let config = HandshakeConfig::short_timeouts();
    let (addr, device) = start_device(config, 2);
    let session = session_id(0x03);
    // A controller that trusts a DIFFERENT device key: the device's
    // proof cannot verify against it.
    let other_key = p256::ecdsa::SigningKey::from_bytes(&[0x52; 32].into()).unwrap();
    let mut params = controller_params(session, fresh_credential(session, credential_id(0x11)));
    params.device_verifying_key = *other_key.verifying_key();
    let error = connect_controller(addr, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    // A controller expecting a different kid refuses the proof before
    // any crypto runs.
    let session = session_id(0x04);
    let mut params = controller_params(session, fresh_credential(session, credential_id(0x12)));
    params.device_kid = [0u8; 32];
    let error = connect_controller(addr, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    let reports = device.join().unwrap();
    assert_eq!(reports.len(), 2);
    for report in &reports {
        assert!(!report.completed_handshake);
        assert!(!report.reached_transport_ready);
    }
}

// --- S-01-T4: expired / reused credentials --------------------------------

#[test]
fn s01_t4_expired_and_reused_credentials_are_refused() {
    let config = HandshakeConfig::short_timeouts();
    let (addr, device) = start_device(config, 3);
    // Expired: issued 130 s ago, expired 10 s ago (over the 120 s max).
    let now = now_unix_ms();
    let expired_session = session_id(0x05);
    let expired = issue(credential_payload(
        expired_session,
        credential_id(0x13),
        now - 130_000,
        now - 10_000,
    ));
    let params = controller_params(expired_session, expired);
    let error = connect_controller(addr, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "SESSION_EXPIRED");

    // Reuse: the same credential presented twice while the first
    // session is still alive. The second presentation is a replay.
    let session = session_id(0x06);
    let issued = fresh_credential(session, credential_id(0x14));
    let params = controller_params(session, issued.clone());
    let mut first = connect_controller(addr, &params, config).unwrap();
    let params2 = controller_params(session, issued);
    let error = connect_controller(addr, &params2, config).unwrap_err();
    assert_eq!(error_code(&error), "NONCE_REPLAY");
    first.send_close().unwrap();
    drop(first);
    let reports = device.join().unwrap();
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

// --- S-01-T5: input before InputReady -------------------------------------

#[test]
fn s01_t5_input_before_input_ready_is_refused() {
    let config = HandshakeConfig::short_timeouts();
    let (addr, device) = start_device(config, 1);
    let session = session_id(0x07);
    let params = controller_params(session, fresh_credential(session, credential_id(0x15)));
    let mut controller = connect_controller(addr, &params, config).unwrap();
    // In TransportReady, an input attempt is refused.
    assert_eq!(
        controller.send_input_attempt().unwrap_err().code,
        "INPUT_NOT_READY"
    );
    // A first-frame marker moves the device to FirstFrame (no pixels,
    // no input channel) — and input is still refused there.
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
    let reports = device.join().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].input_attempts_rejected, 2);
    assert!(reports[0].completed_handshake);
}

// --- S-01-T6: Closed sessions ----------------------------------------------

#[test]
fn s01_t6_closed_session_returns_session_expired_and_cannot_reactivate() {
    let config = HandshakeConfig::short_timeouts();
    let (addr, device) = start_device(config, 2);
    let session = session_id(0x08);
    let params = controller_params(session, fresh_credential(session, credential_id(0x16)));
    let mut controller = connect_controller(addr, &params, config).unwrap();
    controller.send_close().unwrap();
    // A frame sent on the same connection after close is answered
    // SESSION_EXPIRED (drain window), not executed.
    assert_eq!(
        controller.send_first_frame_marker().unwrap_err().code,
        "SESSION_EXPIRED"
    );
    drop(controller);
    // A new handshake reusing the closed session id is refused, even
    // with a fresh credential: Closed is never reactivated.
    let params = controller_params(session, fresh_credential(session, credential_id(0x17)));
    let error = connect_controller(addr, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "SESSION_EXPIRED");
    let reports = device.join().unwrap();
    assert_eq!(reports.len(), 2);
    assert!(reports[0].completed_handshake);
    assert!(reports[0].frames_after_close_answered >= 1);
    assert!(!reports[1].completed_handshake);
    assert_eq!(
        error_code(reports[1].error.as_ref().unwrap()),
        "SESSION_EXPIRED"
    );
}

// --- 0-RTT negative (hard line R-0) ----------------------------------------

#[test]
fn s01_zero_rtt_attempt_is_refused() {
    let config = HandshakeConfig::short_timeouts();
    let (addr, device) = start_device(config, 2);
    // 0-RTT flag set.
    let session = session_id(0x09);
    let mut params = controller_params(session, fresh_credential(session, credential_id(0x18)));
    params.attempt_zero_rtt = true;
    let error = connect_controller(addr, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    // Early data attached without the flag: still 0-RTT, still refused.
    let session = session_id(0x0A);
    let mut params = controller_params(session, fresh_credential(session, credential_id(0x19)));
    params.early_data = b"early input".to_vec();
    let error = connect_controller(addr, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    let reports = device.join().unwrap();
    assert_eq!(reports.len(), 2);
    for report in &reports {
        assert!(!report.completed_handshake);
        assert_eq!(error_code(report.error.as_ref().unwrap()), "POLICY_DENIED");
    }
}

// --- Timeouts (F-06) --------------------------------------------------------

#[test]
fn s01_connect_timeout_closes_the_session() {
    let config = HandshakeConfig::short_timeouts();
    let (addr, device) = start_device(config, 1);
    // Connect and say nothing: the device must time out the connect
    // (500 ms in this test config; 30 s in production config) and
    // close the socket.
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    std::thread::sleep(Duration::from_millis(900));
    let mut byte = [0u8; 1];
    let read = stream.read(&mut byte);
    assert!(
        matches!(read, Ok(0)),
        "silent peer must see EOF after the connect timeout, got {read:?}"
    );
    let reports = device.join().unwrap();
    assert_eq!(reports.len(), 1);
    assert!(!reports[0].completed_handshake);
    assert_eq!(
        error_code(reports[0].error.as_ref().unwrap()),
        "FRAME_TIMEOUT"
    );
}

#[test]
fn s01_first_frame_timeout_closes_the_session() {
    let config = HandshakeConfig::short_timeouts();
    let (addr, device) = start_device(config, 1);
    let session = session_id(0x0B);
    let params = controller_params(session, fresh_credential(session, credential_id(0x1A)));
    let mut controller = connect_controller(addr, &params, config).unwrap();
    // Send nothing after the handshake: the device must time out the
    // first frame (500 ms here; 15 s in production config).
    let error = controller.read_reply(Duration::from_secs(3)).unwrap_err();
    assert_eq!(error_code(&error), "FRAME_TIMEOUT");
    drop(controller);
    let reports = device.join().unwrap();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].completed_handshake);
    assert_eq!(
        error_code(reports[0].error.as_ref().unwrap()),
        "FRAME_TIMEOUT"
    );
}

#[test]
fn s01_lease_expiry_reports_lease_expired_once() {
    // Custom timing: a 2 s lease with a 5 s first-frame window, so the
    // lease — not the first-frame timer — fires first.
    let config = HandshakeConfig {
        connect_timeout: Duration::from_millis(500),
        first_frame_timeout: Duration::from_secs(5),
        lease_timeout: Duration::from_secs(2),
        close_drain_timeout: Duration::from_millis(500),
    };
    let (addr, device) = start_device(config, 1);
    let session = session_id(0x0C);
    let params = controller_params(session, fresh_credential(session, credential_id(0x1B)));
    let mut controller = connect_controller(addr, &params, config).unwrap();
    // At the exact lease deadline the device reports LEASE_EXPIRED.
    let error = controller.read_reply(Duration::from_secs(5)).unwrap_err();
    assert_eq!(error_code(&error), "LEASE_EXPIRED");
    // Afterwards the session is Closed: the next frame is answered
    // SESSION_EXPIRED, never LEASE_EXPIRED again.
    let error = controller.send_first_frame_marker().unwrap_err();
    assert_eq!(error_code(&error), "SESSION_EXPIRED");
    drop(controller);
    let reports = device.join().unwrap();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].completed_handshake);
    assert_eq!(
        error_code(reports[0].error.as_ref().unwrap()),
        "LEASE_EXPIRED"
    );
    assert!(reports[0].frames_after_close_answered >= 1);
}

// --- Credential binding -----------------------------------------------------

#[test]
fn s01_credential_binding_mismatch_is_refused() {
    let config = HandshakeConfig::short_timeouts();
    let (addr, device) = start_device(config, 1);
    // The credential is validly signed, but for a different device.
    let now = now_unix_ms();
    let mut payload = credential_payload(session_id(0x0D), credential_id(0x1C), now, now + 120_000);
    payload.device_id = "dev-2".to_string();
    let issued = issue(payload);
    let params = controller_params(session_id(0x0D), issued);
    let error = connect_controller(addr, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    let reports = device.join().unwrap();
    assert_eq!(reports.len(), 1);
    assert!(!reports[0].completed_handshake);
}

// --- Revocation admission (Sprint 04 L3) -----------------------------------

#[test]
fn s01_revoked_device_handshake_is_refused() {
    let config = HandshakeConfig::short_timeouts();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = DeviceServer::new(
        DeviceParams {
            device_id: DEVICE_ID.to_string(),
            signing_key: test_device_signing_key(),
            issuer_verifying_key: test_only_issuer_verifying_key(),
        },
        config,
    );
    let handle = thread::spawn({
        let server = server.clone();
        move || server.serve_listener(&listener, 2)
    });
    // The revocation notice arrives before any handshake: both
    // attempts are refused DEVICE_REVOKED (PROTOCOL-v1 §8), and the
    // refusal is per-device, not per-credential — a fresh credential
    // for the same device is refused the same way.
    server.revoke_device(DEVICE_ID);
    let session = session_id(0x0E);
    let issued = fresh_credential(session, credential_id(0x1D));
    let params = controller_params(session, issued);
    let error = connect_controller(addr, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "DEVICE_REVOKED");
    let session = session_id(0x0F);
    let issued = fresh_credential(session, credential_id(0x1E));
    let params = controller_params(session, issued);
    let error = connect_controller(addr, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "DEVICE_REVOKED");
    let reports = handle.join().unwrap();
    assert_eq!(reports.len(), 2);
    for report in &reports {
        assert!(!report.completed_handshake);
        assert_eq!(
            error_code(report.error.as_ref().unwrap()),
            "DEVICE_REVOKED"
        );
    }
    // The refusal did not spend the credential: the same issued
    // credential verifies on a fresh (unrevoked) device server.
    let (addr, device) = start_device(config, 1);
    let session = session_id(0x0E);
    let params = controller_params(session, fresh_credential(session, credential_id(0x1D)));
    let mut controller = connect_controller(addr, &params, config).unwrap();
    controller.send_close().unwrap();
    drop(controller);
    let reports = device.join().unwrap();
    assert!(reports[0].completed_handshake);
}

// --- K-01 certificate binding (Sprint 04 L3) --------------------------------

#[test]
fn s01_tls_cert_kid_mismatch_is_refused() {
    let config = HandshakeConfig::short_timeouts();
    let (addr, device) = start_device(config, 2);
    // The transport reports a certificate key that is NOT the device
    // identity key: the controller refuses before verifying the
    // device proof, even though the proof itself is valid.
    let session = session_id(0x10);
    let mut params = controller_params(session, fresh_credential(session, credential_id(0x1F)));
    params.tls_cert_kid = Some([0x77u8; 32]);
    let error = connect_controller(addr, &params, config).unwrap_err();
    assert_eq!(error_code(&error), "POLICY_DENIED");
    assert!(
        error.detail.contains("K-01"),
        "refusal must name the K-01 binding: {}",
        error.detail
    );
    // The matching certificate key passes the gate: the handshake
    // completes exactly as with no certificate (tls_cert_kid None).
    let session = session_id(0x11);
    let mut params = controller_params(session, fresh_credential(session, credential_id(0x20)));
    params.tls_cert_kid = Some(test_device_kid());
    let mut controller = connect_controller(addr, &params, config).unwrap();
    controller.send_close().unwrap();
    drop(controller);
    let reports = device.join().unwrap();
    assert_eq!(reports.len(), 2);
    assert!(!reports[0].completed_handshake);
    assert!(reports[1].completed_handshake);
}

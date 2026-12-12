//! Sprint 02 S-01 experiment controller (control end).
//!
//! Connects to the `s02_device` example over loopback TCP, issues a
//! fresh TEST-ONLY authorization credential, runs the real handshake,
//! then proves the session stops at `TransportReady`: a first-frame
//! marker is acknowledged, an input attempt is refused with
//! `INPUT_NOT_READY`, and the session is closed gracefully.
//! TEST-ONLY keys throughout; never point this at a production device.
//!
//! Usage (in two terminals):
//!   `cargo run -p qfcore-protocol --example s02_device`
//!   `cargo run -p qfcore-protocol --example s02_controller`

use qfcore_protocol::authorization::Capability;
use qfcore_protocol::credential::{test_only_issuer_signing_key, IssuedAuthorization};
use qfcore_protocol::handshake::{
    now_unix_ms, random_challenge, run_controller_handshake, ControllerParams, HandshakeConfig,
};
use qfcore_protocol::signature::{
    test_device_kid, test_device_verifying_key, AuthorizationPayloadV1,
};
use std::net::TcpStream;

fn main() {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:18443".to_string());
    eprintln!("QFCORE S-02 experiment controller (TEST-ONLY keys, loopback TCP only)");
    let session_id = random_challenge().expect("OS CSPRNG required");
    let credential_id = random_challenge().expect("OS CSPRNG required");
    let now = now_unix_ms();
    let payload = AuthorizationPayloadV1 {
        issuer: "qf-coordinator-1".to_string(),
        kid: "key-2026-11-a".to_string(),
        account_id: "acct-1".to_string(),
        device_id: "dev-1".to_string(),
        session_id,
        generation: 1,
        capabilities: vec![
            Capability::ViewDesktop,
            Capability::InputPointer,
            Capability::FileWrite,
        ],
        issued_at_ms: now,
        not_before_ms: now,
        expires_at_ms: now + 120_000,
        credential_id,
        has_unknown_security_field: false,
    };
    let issued = match IssuedAuthorization::issue(payload, &test_only_issuer_signing_key()) {
        Ok(issued) => issued,
        Err(error) => {
            eprintln!("cannot issue the test credential: {}", error.reason());
            std::process::exit(1);
        }
    };
    let params = ControllerParams {
        account_id: "acct-1".to_string(),
        device_id: "dev-1".to_string(),
        session_id,
        generation: 1,
        requested_capabilities: vec![
            Capability::ViewDesktop,
            Capability::InputPointer,
            Capability::FileWrite,
        ],
        challenge: random_challenge().expect("OS CSPRNG required"),
        device_verifying_key: test_device_verifying_key(),
        device_kid: test_device_kid(),
        issued,
        attempt_zero_rtt: false,
        tls_cert_kid: None,
        early_data: Vec::new(),
    };
    let stream = match TcpStream::connect(&addr) {
        Ok(stream) => stream,
        Err(error) => {
            eprintln!("cannot connect to {addr}: {error} (is s02_device running?)");
            std::process::exit(1);
        }
    };
    let mut session = match run_controller_handshake(stream, &params, HandshakeConfig::default()) {
        Ok(session) => session,
        Err(error) => {
            eprintln!("handshake failed: {} {}", error.code, error.detail);
            std::process::exit(1);
        }
    };
    println!(
        "handshake ok: session={:02x?} generation={} version={}.{} granted={:?}",
        session.session_id,
        session.generation,
        session.negotiated.0,
        session.negotiated.1,
        session.granted_capabilities,
    );
    match session.send_first_frame_marker() {
        Ok(reply) => println!("first-frame marker acknowledged: {reply:?}"),
        Err(error) => {
            eprintln!("first-frame marker failed: {} {}", error.code, error.detail);
            std::process::exit(1);
        }
    }
    match session.send_input_attempt() {
        Ok(_) => {
            eprintln!("BUG: input was accepted before InputReady");
            std::process::exit(1);
        }
        Err(error) => println!("input refused as expected: {} {}", error.code, error.detail),
    }
    if let Err(error) = session.send_close() {
        eprintln!("close failed: {} {}", error.code, error.detail);
        std::process::exit(1);
    }
    println!("session closed gracefully");
}

//! Sprint 02 S-01 experiment device (controlled end).
//!
//! Listens on loopback TCP and serves real handshakes with the
//! `s02_controller` example (or the integration tests' controller).
//! TEST-ONLY keys throughout: the device proves its identity with the
//! fixed-seed P-256 test key and trusts the fixed-seed Ed25519 test
//! issuance key. Never point this at a real network or a production
//! key.
//!
//! Usage: `cargo run -p qfcore-protocol --example s02_device
//! -- 127.0.0.1:18443`

use qfcore_protocol::credential::test_only_issuer_verifying_key;
use qfcore_protocol::handshake::{DeviceParams, DeviceServer, HandshakeConfig};
use qfcore_protocol::signature::test_device_signing_key;
use std::net::TcpListener;

fn main() {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:18443".to_string());
    eprintln!("QFCORE S-02 experiment device (TEST-ONLY keys, loopback TCP only)");
    eprintln!("device id: dev-1 | listening on {addr} | Ctrl-C to stop");
    let listener = match TcpListener::bind(&addr) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("cannot bind {addr}: {error}");
            std::process::exit(1);
        }
    };
    let server = DeviceServer::new(
        DeviceParams {
            device_id: "dev-1".to_string(),
            signing_key: test_device_signing_key(),
            issuer_verifying_key: test_only_issuer_verifying_key(),
        },
        HandshakeConfig::default(),
    );
    // Serves forever (until killed); each connection is reported on
    // stderr when it ends.
    let reports = server.serve_listener(&listener, usize::MAX);
    for report in reports {
        eprintln!(
            "connection session={:02x?} completed={} transport_ready={} final_state={:?} error={:?}",
            report.session_id,
            report.completed_handshake,
            report.reached_transport_ready,
            report.final_state,
            report.error.as_ref().map(|error| error.code),
        );
    }
}

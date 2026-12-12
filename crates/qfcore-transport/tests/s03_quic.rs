//! Sprint 03 QUIC adapter: isolated loopback experiment over real UDP.
//!
//! Every test binds real UDP sockets on 127.0.0.1 (two endpoints, two
//! tokio tasks); no test uses an in-memory shortcut, and no test grants
//! any capability beyond the byte channel. Channel type is recorded here
//! and in the Sprint 03 report: **loopback UDP (127.0.0.1, ephemeral
//! ports)**.
//!
//! Environment gate: the local sandbox blocks UDP transmission with
//! EPERM (seccomp; proven with a dependency-free Rust program —
//! `send_to` on a loopback UDP socket fails with os error 1, while TCP
//! loopback works). Tests that need real UDP therefore probe first with
//! [`udp_available`]. These tests are #[ignore]d by default, so a
//! local run reports them ignored / NOT_RUN, never passed. CI sets
//! QFCORE_REQUIRE_UDP=1 and runs --include-ignored (ubuntu-latest,
//! loopback UDP works); if UDP is unavailable there the probe
//! panics and the test fails instead of skipping.
//!
//! Tests:
//! 1. `handshake_and_bidi_echo` — TLS handshake + bidirectional frame echo.
//! 2. `graceful_close_propagates_code_and_reason` — clean close, code + reason.
//! 3. `handshake_timeout_blackhole` — 2 s adapter deadline vs. a socket
//!    that swallows packets.
//! 4. `idle_timeout_closes_both_sides` — 2 s idle timeout, both ends.
//! 5. `zero_rtt_not_offered_after_prior_session` — R-0 negative (plus a
//!    control proving the probe can detect 0-RTT when it is enabled).
//! 6. `unknown_server_cert_rejected` — wrong self-signed cert fails fast.
//! 7. `frame_too_large_send_rejected` — >1,048,572 B send refused,
//!    channel alive (Sprint 04 boundary: payload cap is
//!    `MAX_ENVELOPE_BYTES`, wire total exactly 1 MiB).
//! 8. `frame_roundtrip_64kib_binary` — 64 KiB binary payload echo.
//! 9. `oversized_length_prefix_rejected_on_recv` — >1,048,572 B prefix
//!    refused without allocating.
//! 10. `empty_frame_rejected` — zero-length frame refused on both sides.
//! 11. `frame_boundary_max_envelope_accepted` (Sprint 04 L1 修订 2) —
//!     exactly 1,048,572 B payload echoes whole (send + recv accept).
//! 12. `frame_single_lp4_bare_envelope_echoes_unchanged` (Sprint 04 L1
//!     修订 3) — a bare Envelope sent via `send_frame` comes back byte
//!     identical: the transport added exactly one length prefix.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use qfcore_transport::{
    QuicConnection, QuicEndpoint, TestTls, TransportError, ZeroRttOutcome,
    DEFAULT_HANDSHAKE_TIMEOUT, MAX_ENVELOPE_BYTES, MAX_WIRE_FRAME_BYTES,
};
use tokio::task::JoinHandle;

/// Probe whether this process can actually send UDP datagrams.
///
/// Binds a loopback socket and sends one datagram to the discard port
/// (9): no listener, but the kernel accepts the datagram, so a
/// successful send proves transmission works here. Uses the same tokio
/// UDP path quinn uses (`sendmsg` under the hood), so the probe cannot
/// disagree with the tests about availability.
async fn udp_available() -> bool {
    let Ok(sock) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
        return false;
    };
    sock.send_to(b"qfcore-udp-probe", "127.0.0.1:9")
        .await
        .is_ok()
}

/// Fail the calling test when UDP transmission is unavailable.
///
/// The test is #[ignore]d by default (NOT_RUN locally, reported as
/// ignored, never passed); CI runs it with QFCORE_REQUIRE_UDP=1 and
/// --include-ignored, where unavailable UDP is a hard failure.
macro_rules! require_udp {
    () => {
        if !udp_available().await {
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

/// Build a (server, client) endpoint pair sharing one TEST-ONLY identity.
fn pair(idle_timeout: Option<Duration>) -> (QuicEndpoint, SocketAddr, QuicEndpoint) {
    let tls = TestTls::generate().expect("test cert generation");
    pair_with_tls(&tls, idle_timeout)
}

fn pair_with_tls(
    tls: &TestTls,
    idle_timeout: Option<Duration>,
) -> (QuicEndpoint, SocketAddr, QuicEndpoint) {
    let server = QuicEndpoint::server(loopback(), tls, idle_timeout).expect("server bind");
    let addr = server.local_addr().expect("server addr");
    let client = QuicEndpoint::client(loopback(), tls, idle_timeout).expect("client bind");
    (server, addr, client)
}

/// Echo server: accept connections forever; on every bidi stream, read a
/// frame and send it back until the stream or connection ends.
fn start_echo_server(server: QuicEndpoint) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(accepted) = server.accept().await {
            let Ok(conn) = accepted else { continue };
            tokio::spawn(async move {
                loop {
                    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                        break;
                    };
                    let frame = match recv.recv_frame().await {
                        Ok(frame) => frame,
                        Err(_) => break,
                    };
                    if send.send_frame(&frame).await.is_err() {
                        break;
                    }
                }
            });
        }
    })
}

async fn connect_client(
    client: &QuicEndpoint,
    addr: SocketAddr,
) -> Result<QuicConnection, TransportError> {
    client.connect(addr, DEFAULT_HANDSHAKE_TIMEOUT).await
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn handshake_and_bidi_echo() {
    require_udp!();
    let (server, addr, client) = pair(None);
    let echo = start_echo_server(server);
    let started = Instant::now();

    let conn = connect_client(&client, addr).await.expect("handshake");
    let handshake_elapsed = started.elapsed();
    assert!(
        handshake_elapsed < Duration::from_secs(5),
        "handshake took {handshake_elapsed:?}"
    );

    // Client -> server -> client on one stream.
    let (mut send, mut recv) = conn.open_bi().await.expect("open bidi");
    send.send_frame(b"hello-quic").await.expect("send frame");
    let echoed = recv.recv_frame().await.expect("recv echo");
    assert_eq!(echoed, b"hello-quic");

    // A second stream in the same connection works too.
    let (mut send2, mut recv2) = conn.open_bi().await.expect("open second bidi");
    send2
        .send_frame(b"second-stream")
        .await
        .expect("send frame 2");
    assert_eq!(
        recv2.recv_frame().await.expect("recv echo 2"),
        b"second-stream"
    );

    echo.abort();
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn graceful_close_propagates_code_and_reason() {
    require_udp!();
    let (server, addr, client) = pair(None);
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<quinn::ConnectionError>();
    let server_task = tokio::spawn(async move {
        let accepted = server.accept().await.expect("server accept");
        let conn = accepted.expect("server handshake");
        let err = conn.closed().await;
        let _ = closed_tx.send(err);
    });

    let conn = connect_client(&client, addr).await.expect("handshake");
    conn.close(0x51, b"test-done");

    let err = tokio::time::timeout(Duration::from_secs(10), closed_rx)
        .await
        .expect("server observed the close in time")
        .expect("server close report");
    match err {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(u64::from(close.error_code), 0x51);
            assert_eq!(close.reason.as_ref(), b"test-done");
        }
        other => panic!("expected ApplicationClosed, got {other:?}"),
    }
    server_task.abort();
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn handshake_timeout_blackhole() {
    require_udp!();
    // A real UDP socket that never reads and never replies: packets go
    // in and nothing comes back. This is a genuine timeout, not a fast
    // refusal (a closed port would answer ICMP port-unreachable).
    let blackhole = std::net::UdpSocket::bind(loopback()).expect("blackhole bind");
    let blackhole_addr = blackhole.local_addr().expect("blackhole addr");

    let tls = TestTls::generate().expect("test cert generation");
    let client = QuicEndpoint::client(loopback(), &tls, None).expect("client bind");
    let started = Instant::now();
    let err = client
        .connect(blackhole_addr, Duration::from_secs(2))
        .await
        .expect_err("connect to a black hole must fail");
    let elapsed = started.elapsed();
    match err {
        TransportError::HandshakeTimeout { after } => {
            assert_eq!(after, Duration::from_secs(2));
        }
        other => panic!("expected HandshakeTimeout, got {other:?}"),
    }
    assert!(
        elapsed >= Duration::from_millis(1900),
        "timeout fired too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "timeout fired too late: {elapsed:?}"
    );
    drop(blackhole);
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn idle_timeout_closes_both_sides() {
    require_udp!();
    let idle = Some(Duration::from_secs(2));
    let (server, addr, client) = pair(idle);
    let (server_closed_tx, server_closed_rx) =
        tokio::sync::oneshot::channel::<quinn::ConnectionError>();
    let server_task = tokio::spawn(async move {
        let accepted = server.accept().await.expect("server accept");
        let conn = accepted.expect("server handshake");
        let err = conn.closed().await;
        let _ = server_closed_tx.send(err);
    });

    let started = Instant::now();
    let conn = connect_client(&client, addr).await.expect("handshake");
    // No streams, no data: both sides must observe the idle timeout.
    let client_err = tokio::time::timeout(Duration::from_secs(10), conn.closed())
        .await
        .expect("client observed the idle timeout in time");
    let server_err = tokio::time::timeout(Duration::from_secs(10), server_closed_rx)
        .await
        .expect("server observed the idle timeout in time")
        .expect("server close report");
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
        elapsed >= Duration::from_millis(1500),
        "idle timeout fired too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "idle timeout fired too late: {elapsed:?}"
    );
    server_task.abort();
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn zero_rtt_not_offered_after_prior_session() {
    require_udp!();
    let (server, addr, client) = pair(None);
    let echo = start_echo_server(server);

    // First full session: this is what gives the client a resumption
    // ticket. Without it the probe would be vacuous (no ticket, no 0-RTT
    // even if it were enabled). The ticket arrives from the server just
    // after the handshake, so settle for 1 s before probing — and keep
    // the first connection open while probing, so the close timing cannot
    // explain the outcome either way. The control test below proves this
    // exact timing is enough for the endpoint to cache a ticket; this
    // test reuses the same timing, so its `NotOffered` cannot be
    // explained away by "no ticket yet".
    let first = connect_client(&client, addr)
        .await
        .expect("first handshake");
    let (mut send, mut recv) = first.open_bi().await.expect("first open bidi");
    send.send_frame(b"ticket-seed").await.expect("first send");
    assert_eq!(recv.recv_frame().await.expect("first echo"), b"ticket-seed");
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Second connection on the SAME client endpoint (ticket holder):
    // 0-RTT must not be offered.
    let outcome = client
        .try_0rtt(addr, DEFAULT_HANDSHAKE_TIMEOUT)
        .await
        .expect("second connect attempt");
    let conn = match outcome {
        ZeroRttOutcome::NotOffered(conn) => conn,
        ZeroRttOutcome::Offered { .. } => {
            panic!("R-0 violated: 0-RTT was offered on the v1 control channel")
        }
    };
    // The connection itself still works: the refusal is about early data
    // only, not about connectivity.
    let (mut send, mut recv) = conn.open_bi().await.expect("second open bidi");
    send.send_frame(b"after-r0").await.expect("second send");
    assert_eq!(recv.recv_frame().await.expect("second echo"), b"after-r0");

    first.close(0, b"first done");
    conn.close(0, b"second done");
    echo.abort();
}

/// Control for the R-0 negative: the same probe, with early data enabled
/// on both sides, MUST report 0-RTT as offered and accepted. If this
/// control failed, the negative above would prove nothing (the probe
/// might simply never detect 0-RTT). Raw quinn is used here on purpose:
/// the adapter itself offers no way to enable early data.
#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn zero_rtt_control_probe_detects_offered_early_data() {
    require_udp!();
    let tls = TestTls::generate().expect("test cert generation");

    // Server that accepts early data. rustls QUIC requires
    // `max_early_data_size` to be exactly 0 or u32::MAX (2^32-1); any
    // other value makes quinn panic when the first session starts
    // (rustls error "QUIC sessions must set a max early data of 0 or
    // 2^32-1"). u32::MAX means "unlimited" here, not a 4 GiB budget.
    let mut server_rustls = tls.rustls_server_config().expect("server rustls config");
    server_rustls.max_early_data_size = u32::MAX;
    let server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_rustls))
        .expect("server crypto config");
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
    server_config.transport_config(Arc::new(quinn::TransportConfig::default()));
    let server = quinn::Endpoint::server(server_config, loopback()).expect("server bind");
    let addr = server.local_addr().expect("server addr");
    // The control server only needs to complete handshakes; no streams
    // are opened. Holding the accepted connection until it closes keeps
    // the endpoint alive for the second connection.
    let server_task = tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            if let Ok(conn) = incoming.await {
                tokio::spawn(async move {
                    let _ = conn.closed().await;
                });
            }
        }
    });

    // Client that sends early data.
    let mut client_rustls = tls.rustls_client_config().expect("client rustls config");
    client_rustls.enable_early_data = true;
    let client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client_rustls))
        .expect("client crypto config");
    let mut client = quinn::Endpoint::client(loopback()).expect("client bind");
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(client_crypto)));

    // First full session (ticket). Settle 1 s so the server's
    // post-handshake session ticket arrives and is cached — the same
    // timing the R-0 test uses, so this control proves that timing is
    // enough for a ticket to be cached.
    let first = client
        .connect(addr, "localhost")
        .expect("control connect")
        .await
        .expect("control first handshake");
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Second connection: 0-RTT must be offered and accepted. Retry a few
    // times if the ticket is late on a slow runner: a failed probe
    // returns the `Connecting`, which we finish normally, close, and try
    // again — the ticket only has to land once for the control to pass.
    let mut offered = None;
    for _ in 0..6 {
        let connecting = client
            .connect(addr, "localhost")
            .expect("control connect 2");
        match connecting.into_0rtt() {
            Ok((conn, accepted)) => {
                offered = Some((conn, accepted));
                break;
            }
            Err(connecting) => {
                let conn = connecting.await.expect("control retry handshake");
                conn.close(quinn::VarInt::from_u32(0), b"control retry done");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
    let (conn, accepted) =
        offered.expect("control: 0-RTT must be offered once the ticket is cached");
    assert!(
        tokio::time::timeout(Duration::from_secs(10), accepted)
            .await
            .expect("0-RTT acceptance resolved in time"),
        "control: server must accept the 0-RTT data"
    );
    drop(conn);
    first.close(quinn::VarInt::from_u32(0), b"control first done");
    server_task.abort();
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn unknown_server_cert_rejected() {
    require_udp!();
    let server_tls = TestTls::generate().expect("server cert");
    let client_tls = TestTls::generate().expect("different client-pinned cert");
    let (server, addr, _) = pair_with_tls(&server_tls, None);
    let echo = start_echo_server(server);
    let client = QuicEndpoint::client(loopback(), &client_tls, None).expect("client bind");

    let started = Instant::now();
    let err = client
        .connect(addr, Duration::from_secs(5))
        .await
        .expect_err("a certificate the client does not pin must fail");
    let elapsed = started.elapsed();
    // Fast TLS failure, not a timeout: the server answered, the client
    // rejected its certificate.
    assert!(
        !matches!(err, TransportError::HandshakeTimeout { .. }),
        "expected a TLS failure, not a timeout: {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "rejection took too long: {elapsed:?}"
    );
    echo.abort();
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn frame_too_large_send_rejected() {
    require_udp!();
    let (server, addr, client) = pair(None);
    let echo = start_echo_server(server);
    let conn = connect_client(&client, addr).await.expect("handshake");
    let (mut send, mut recv) = conn.open_bi().await.expect("open bidi");

    let oversized = vec![0u8; MAX_ENVELOPE_BYTES + 1];
    match send
        .send_frame(&oversized)
        .await
        .expect_err("oversized send must fail")
    {
        TransportError::FrameTooLarge { size } => assert_eq!(size, MAX_ENVELOPE_BYTES + 1),
        other => panic!("expected FrameTooLarge, got {other:?}"),
    }
    // The refusal happened before anything was written: the stream and
    // the connection are still usable.
    send.send_frame(b"still-alive")
        .await
        .expect("send after refusal");
    assert_eq!(
        recv.recv_frame().await.expect("echo after refusal"),
        b"still-alive"
    );
    echo.abort();
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn frame_roundtrip_64kib_binary() {
    require_udp!();
    let (server, addr, client) = pair(None);
    let echo = start_echo_server(server);
    let conn = connect_client(&client, addr).await.expect("handshake");
    let (mut send, mut recv) = conn.open_bi().await.expect("open bidi");

    // Deterministic pseudo-random binary payload (not ASCII text).
    let payload: Vec<u8> = (0..65_536).map(|i| ((i * 31 + 17) % 251) as u8).collect();
    send.send_frame(&payload).await.expect("send 64 KiB");
    let echoed = recv.recv_frame().await.expect("recv 64 KiB echo");
    assert_eq!(echoed, payload);
    echo.abort();
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn oversized_length_prefix_rejected_on_recv() {
    require_udp!();
    let (server, addr, client) = pair(None);
    let (report_tx, report_rx) = tokio::sync::oneshot::channel::<Result<Vec<u8>, TransportError>>();
    let server_task = tokio::spawn(async move {
        let accepted = server.accept().await.expect("server accept");
        let conn = accepted.expect("server handshake");
        let (mut _send, mut recv) = conn.accept_bi().await.expect("server accept bidi");
        let result = recv.recv_frame().await;
        let _ = report_tx.send(result);
    });

    let conn = connect_client(&client, addr).await.expect("handshake");
    let (mut send, _recv) = conn.open_bi().await.expect("open bidi");
    // Illegal prefix only; the payload never arrives. The receiver must
    // refuse without allocating a >1,048,572 B buffer for it.
    send.write_raw(&(MAX_ENVELOPE_BYTES as u32 + 1).to_be_bytes())
        .await
        .expect("write illegal prefix");
    send.finish().await.expect("finish stream");

    let result = tokio::time::timeout(Duration::from_secs(10), report_rx)
        .await
        .expect("server reported in time")
        .expect("server report");
    match result.expect_err("oversized prefix must fail") {
        TransportError::FrameTooLarge { size } => {
            assert_eq!(size, MAX_ENVELOPE_BYTES + 1);
        }
        other => panic!("expected FrameTooLarge, got {other:?}"),
    }
    server_task.abort();
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn empty_frame_rejected() {
    require_udp!();
    // Sender side: the adapter refuses to write an empty frame.
    let (server, addr, client) = pair(None);
    let echo = start_echo_server(server);
    let conn = connect_client(&client, addr).await.expect("handshake");
    let (mut send, _recv) = conn.open_bi().await.expect("open bidi");
    match send
        .send_frame(&[])
        .await
        .expect_err("empty send must fail")
    {
        TransportError::MalformedFrame(_) => {}
        other => panic!("expected MalformedFrame, got {other:?}"),
    }
    echo.abort();

    // Receiver side: a zero length prefix on the wire is refused.
    let (server, addr, client) = pair(None);
    let (report_tx, report_rx) = tokio::sync::oneshot::channel::<Result<Vec<u8>, TransportError>>();
    let server_task = tokio::spawn(async move {
        let accepted = server.accept().await.expect("server accept");
        let conn = accepted.expect("server handshake");
        let (mut _send, mut recv) = conn.accept_bi().await.expect("server accept bidi");
        let _ = report_tx.send(recv.recv_frame().await);
    });
    let conn = connect_client(&client, addr).await.expect("handshake");
    let (mut send, _recv) = conn.open_bi().await.expect("open bidi");
    send.write_raw(&[0, 0, 0, 0])
        .await
        .expect("write zero prefix");
    send.finish().await.expect("finish stream");
    let result = tokio::time::timeout(Duration::from_secs(10), report_rx)
        .await
        .expect("server reported in time")
        .expect("server report");
    match result.expect_err("zero prefix must fail") {
        TransportError::MalformedFrame(_) => {}
        other => panic!("expected MalformedFrame, got {other:?}"),
    }
    server_task.abort();
}

// ===========================================================================
// Sprint 04 L1 修订 2 / 修订 3 — 边界与单次 LP4（QFCORE-G2-002 §二）。
// ===========================================================================

/// Sprint 04 L1 修订 2：恰好 `MAX_ENVELOPE_BYTES`（1,048,572）的载荷
/// 必须被收发两端接受——线缆总长恰好 `MAX_WIRE_FRAME_BYTES`（1 MiB）。
/// 旧常量也会接受这个尺寸，所以判别性在 +1 拒绝侧（测试 7 与 9）；
/// 本测试把“接受侧边界”钉死。
#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn frame_boundary_max_envelope_accepted() {
    require_udp!();
    let (server, addr, client) = pair(None);
    let echo = start_echo_server(server);
    let conn = connect_client(&client, addr).await.expect("handshake");
    let (mut send, mut recv) = conn.open_bi().await.expect("open bidi");

    let payload: Vec<u8> = (0..MAX_ENVELOPE_BYTES)
        .map(|i| ((i * 31 + 17) % 251) as u8)
        .collect();
    assert_eq!(
        payload.len() + 4,
        MAX_WIRE_FRAME_BYTES,
        "payload at cap + prefix is exactly the 1 MiB wire total"
    );
    send.send_frame(&payload).await.expect("send max envelope");
    let echoed = recv.recv_frame().await.expect("recv max envelope echo");
    assert_eq!(echoed, payload);
    echo.abort();
}

/// Minimal legal bare `Envelope` (101 B), ADR-003 §2.10.6 — the same
/// golden vector as the protocol crate's `s03_prost.rs`. Opaque bytes
/// here: the transport never parses them.
const BASE_ENVELOPE_HEX: &str = "08001001180122100102030405060708090a0b0c0d0e0f102a101112131415161718191a1b1c1d1e1f203001380040004a3328003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    let hex = hex.as_bytes();
    assert_eq!(hex.len() % 2, 0, "odd-length hex literal");
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).unwrap();
        let lo = (pair[1] as char).to_digit(16).unwrap();
        out.push(((hi << 4) | lo) as u8);
    }
    out
}

/// Sprint 04 L1 修订 3：裸 Envelope 经 `send_frame` 发出、经回显原样
/// 返回——传输层恰好加了一个长度前缀。`recv_frame` 剥掉的也恰好是
/// 这一个前缀：返回字节与发出的裸 Envelope 逐字节相等，无多余前缀。
#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn frame_single_lp4_bare_envelope_echoes_unchanged() {
    require_udp!();
    let (server, addr, client) = pair(None);
    let echo = start_echo_server(server);
    let conn = connect_client(&client, addr).await.expect("handshake");
    let (mut send, mut recv) = conn.open_bi().await.expect("open bidi");

    let bare_envelope = hex_to_bytes(BASE_ENVELOPE_HEX);
    send.send_frame(&bare_envelope)
        .await
        .expect("send bare envelope");
    let echoed = recv.recv_frame().await.expect("recv echo");
    assert_eq!(
        echoed, bare_envelope,
        "transport must add exactly one length prefix and strip exactly one"
    );
    echo.abort();
}

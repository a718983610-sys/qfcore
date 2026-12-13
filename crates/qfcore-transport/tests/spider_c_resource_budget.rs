//! Spider audit C group (2026-12-13) transport regressions:
//! C-01 QUIC stream/window limits, C-02 accept must not serialise
//! on one handshake. Real UDP loopback, same ignore gate as
//! s03_quic.rs (NOT_RUN locally, CI runs --include-ignored).

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use qfcore_transport::{QuicEndpoint, TestTls, DEFAULT_HANDSHAKE_TIMEOUT};

async fn udp_available() -> bool {
    let Ok(sock) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
        return false;
    };
    sock.send_to(b"qfcore-udp-probe", "127.0.0.1:9")
        .await
        .is_ok()
}

macro_rules! require_udp {
    () => {
        if !udp_available().await {
            panic!("NOT_RUN: UDP send blocked in this environment");
        }
    };
}

fn loopback() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn endpoints() -> (QuicEndpoint, SocketAddr, TestTls) {
    let tls = TestTls::generate().expect("test cert");
    let server = QuicEndpoint::server(loopback(), &tls, None).expect("server bind");
    let addr = server.local_addr().expect("server addr");
    (server, addr, tls)
}

/// C-02: a first connection whose handshake the server has not
/// driven yet must not block accepting + establishing a second.
#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn half_open_handshake_does_not_block_accept_c02() {
    require_udp!();
    let (server, addr, tls) = endpoints();
    let client1 = QuicEndpoint::client(loopback(), &tls, None).expect("client1 bind");
    let client2 = QuicEndpoint::client(loopback(), &tls, None).expect("client2 bind");

    // Client 1 starts connecting; server accepts the attempt but
    // deliberately does not drive its handshake (half-open).
    let connect1 =
        tokio::spawn(async move { client1.connect(addr, DEFAULT_HANDSHAKE_TIMEOUT).await });
    let first = tokio::time::timeout(Duration::from_secs(5), server.accept_incoming())
        .await
        .expect("first attempt accepted")
        .expect("endpoint open");

    // Client 2 must still be accepted and establish promptly.
    let connect2 =
        tokio::spawn(async move { client2.connect(addr, DEFAULT_HANDSHAKE_TIMEOUT).await });
    let second = tokio::time::timeout(Duration::from_secs(5), server.accept_incoming())
        .await
        .expect("second attempt accepted despite half-open first")
        .expect("endpoint open");
    let conn2 = second
        .establish(DEFAULT_HANDSHAKE_TIMEOUT)
        .await
        .expect("second handshake completes");
    connect2.await.expect("join").expect("client2 connected");

    // The first handshake still completes when finally driven.
    let _conn1 = first
        .establish(DEFAULT_HANDSHAKE_TIMEOUT)
        .await
        .expect("first handshake completes when driven");
    connect1.await.expect("join").expect("client1 connected");
    drop(conn2);
}

/// C-01: the peer may open exactly the four channel streams; a
/// fifth concurrent bidi stream is refused by flow control
/// (open_bi pends), proving max_concurrent_bidi_streams is set.
#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn fifth_bidi_stream_blocked_c01() {
    require_udp!();
    let (server, addr, tls) = endpoints();
    let client = QuicEndpoint::client(loopback(), &tls, None).expect("client bind");
    let server_task = tokio::spawn(async move {
        let connecting = server.accept_incoming().await.expect("attempt");
        connecting
            .establish(DEFAULT_HANDSHAKE_TIMEOUT)
            .await
            .expect("server handshake")
    });
    let conn = client
        .connect(addr, DEFAULT_HANDSHAKE_TIMEOUT)
        .await
        .expect("client connected");
    let _server_conn = server_task.await.expect("join");

    let mut streams = Vec::new();
    for _ in 0..4 {
        streams.push(conn.open_bi().await.expect("channel stream opens"));
    }
    let fifth = tokio::time::timeout(Duration::from_millis(500), conn.open_bi()).await;
    assert!(
        fifth.is_err(),
        "5th concurrent bidi stream must be blocked by the C-01 limit"
    );
    drop(streams);
}

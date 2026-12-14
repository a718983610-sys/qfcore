//! Session channel layer over real QUIC loopback (127.0.0.1 UDP).
//!
//! Same environment gate as `qfcore-transport` tests: where UDP send is
//! blocked (local sandbox seccomp EPERM) these tests are #[ignore]d
//! by default (NOT_RUN, never counted passed). CI sets
//! QFCORE_REQUIRE_UDP=1 and runs --include-ignored; unavailable UDP
//! there panics and fails the test.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use qfcore_session::{
    ChannelKind, EventReceiver, Session, SessionConfig, SessionError, SessionEvent,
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
    "127.0.0.1:0".parse().expect("addr")
}

/// Raw channel probes are not QFCT messages. Tags 1..=47 are QFCT
/// type numbers; a non-QFCT payload under one of them is a terminal
/// `MALFORMED_FRAME` (D-01). Reserved tags (>= 100) are the
/// contract's non-QFCT space (handshake 100, relay key 101, helper 200).
const PROBE_TAG: u16 = 200;

/// Establish a session pair over real QUIC loopback.
/// Returns (client session, server session); endpoints are leaked into
/// the returned guard so sockets stay alive for the test.
async fn session_pair(
    client_config: SessionConfig,
    server_config: SessionConfig,
) -> (Session, Session, (QuicEndpoint, QuicEndpoint)) {
    let tls = TestTls::generate().expect("test tls");
    let server_ep = QuicEndpoint::server(loopback(), &tls, None).expect("server endpoint");
    let server_addr = server_ep.local_addr().expect("server addr");
    let client_ep = QuicEndpoint::client(loopback(), &tls, None).expect("client endpoint");

    let server_task = {
        let ep = server_ep.clone();
        tokio::spawn(async move {
            let conn = ep
                .accept()
                .await
                .expect("incoming")
                .expect("server connection");
            Session::accept(conn, server_config)
                .await
                .expect("server session")
        })
    };
    let client_conn = client_ep
        .connect(server_addr, DEFAULT_HANDSHAKE_TIMEOUT)
        .await
        .expect("client connection");
    let client = Session::open(client_conn, client_config)
        .await
        .expect("client session");
    let server = server_task.await.expect("server task");
    (client, server, (client_ep, server_ep))
}

async fn next_event(rx: &mut EventReceiver, timeout: Duration) -> Option<SessionEvent> {
    tokio::time::timeout(timeout, rx.recv())
        .await
        .ok()
        .flatten()
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn four_channels_concurrent_roundtrip() {
    require_udp!();
    let config = SessionConfig {
        queue_capacity: 256,
        desktop_queue_capacity: 256,
        ..SessionConfig::default()
    };
    let (client, server, _eps) = session_pair(config, config).await;

    // Echo task per channel on the server side.
    let mut echo_tasks = Vec::new();
    for kind in ChannelKind::ALL {
        let mut rx = server.take_receiver(kind).expect("server receiver");
        let tx = server.sender(kind);
        echo_tasks.push(tokio::spawn(async move {
            while let Ok(Some(msg)) = rx.recv().await {
                if tx.send(msg.tag, msg.payload).await.is_err() {
                    break;
                }
            }
        }));
    }

    const N: u64 = 50;
    let client = Arc::new(client);
    let mut tasks = Vec::new();
    for kind in ChannelKind::ALL {
        let client = Arc::clone(&client);
        tasks.push(tokio::spawn(async move {
            let tx = client.sender(kind);
            let mut rx = client.take_receiver(kind).expect("client receiver");
            for i in 1..=N {
                let payload = format!("{kind}-{i}").into_bytes();
                tx.send(PROBE_TAG, payload).await.expect("send");
            }
            let mut last_seq = 0;
            for i in 1..=N {
                let msg = tokio::time::timeout(Duration::from_secs(10), rx.recv())
                    .await
                    .expect("echo within timeout")
                    .expect("recv ok")
                    .expect("echo present");
                assert_eq!(msg.tag, PROBE_TAG);
                assert_eq!(msg.payload, format!("{kind}-{i}").into_bytes());
                assert!(msg.seq > last_seq, "echo seq must increase");
                last_seq = msg.seq;
            }
            let stats = client.stats(kind);
            assert_eq!(stats.messages_sent, N);
            assert_eq!(stats.messages_received, N);
            assert!(stats.bytes_sent > 0 && stats.bytes_received > 0);
            assert_eq!(stats.dropped_oldest, 0);
        }));
    }
    for task in tasks {
        task.await.expect("channel task");
    }
    for task in echo_tasks {
        task.abort();
    }
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn desktop_drop_oldest_keeps_newest() {
    require_udp!();
    let config = SessionConfig {
        desktop_queue_capacity: 4,
        ..SessionConfig::default()
    };
    let (client, server, _eps) = session_pair(config, SessionConfig::default()).await;
    let tx = client.sender(ChannelKind::Desktop);

    // Server does not read: flow control stalls the writer, the
    // bounded queue fills, and drop-oldest must engage. Desktop send
    // never blocks.
    const N: u64 = 200;
    for i in 1..=N {
        let mut payload = vec![0u8; 64 * 1024];
        payload[..8].copy_from_slice(&i.to_be_bytes());
        tx.send(PROBE_TAG, payload)
            .await
            .expect("desktop send never blocks");
    }
    let stats = client.stats(ChannelKind::Desktop);
    assert!(
        stats.dropped_oldest > 0,
        "drop-oldest must engage under pressure, stats={stats:?}"
    );

    // Now drain: sequence strictly increases and the newest frame
    // (seq N) is delivered — old frames were dropped, not the new.
    let mut rx = server
        .take_receiver(ChannelKind::Desktop)
        .expect("server desktop receiver");
    let mut last = 0u64;
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(15), rx.recv())
            .await
            .expect("drain within timeout")
            .expect("recv ok")
            .expect("frame present");
        assert!(msg.seq > last, "desktop seq must strictly increase");
        last = msg.seq;
        if last == N {
            break;
        }
    }
    assert!(server.stats(ChannelKind::Desktop).seq_gap_messages > 0);
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn reliable_channel_backpressures_without_loss() {
    require_udp!();
    let config = SessionConfig {
        queue_capacity: 2,
        ..SessionConfig::default()
    };
    let (client, server, _eps) = session_pair(config, SessionConfig::default()).await;
    let tx = client.sender(ChannelKind::Input);

    // Server does not read input yet: sends must eventually block
    // (backpressure), never drop.
    const N: u64 = 100;
    let send_task = tokio::spawn(async move {
        for _ in 1..=N {
            tx.send(PROBE_TAG, vec![7u8; 256 * 1024])
                .await
                .expect("input send");
        }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !send_task.is_finished(),
        "reliable send must backpressure when the peer is not reading"
    );
    assert_eq!(client.stats(ChannelKind::Input).dropped_oldest, 0);

    // Start reading: every message arrives, in order, no gaps.
    let mut rx = server
        .take_receiver(ChannelKind::Input)
        .expect("server input receiver");
    for expected in 1..=N {
        let msg = tokio::time::timeout(Duration::from_secs(15), rx.recv())
            .await
            .expect("recv within timeout")
            .expect("recv ok")
            .expect("message present");
        assert_eq!(msg.seq, expected, "reliable channel: no loss, in order");
    }
    tokio::time::timeout(Duration::from_secs(10), send_task)
        .await
        .expect("send task completes after drain")
        .expect("send task join");
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn local_oversize_refused_received_oversize_terminal() {
    require_udp!();
    // Server cap deliberately tiny; client keeps protocol defaults.
    let server_config = SessionConfig {
        max_payload_bytes: Some(16),
        ..SessionConfig::default()
    };
    let (client, server, _eps) = session_pair(SessionConfig::default(), server_config).await;

    // Send-side refusal: control cap is 64 KiB by protocol alignment.
    let control = client.sender(ChannelKind::Control);
    let err = control
        .send(PROBE_TAG, vec![0u8; 65_537])
        .await
        .expect_err("oversize control must be refused");
    assert!(matches!(err, SessionError::Oversize { .. }));

    // Channel still alive after the refusal.
    control
        .send(PROBE_TAG, b"ping".to_vec())
        .await
        .expect("control send");
    let mut server_control = server
        .take_receiver(ChannelKind::Control)
        .expect("server control receiver");
    let msg = server_control.recv().await.expect("recv").expect("present");
    assert_eq!(msg.payload, b"ping");

    // Receive-side violation (P0-08): client sends 100 B file message
    // (within client cap), server cap is 16 B -> terminal protocol
    // violation, channel ended, nothing further delivered.
    let file = client.sender(ChannelKind::File);
    file.send(PROBE_TAG, vec![1u8; 100])
        .await
        .expect("file send");
    file.send(PROBE_TAG, b"ok".to_vec())
        .await
        .expect("file send 2");
    let mut server_file = server
        .take_receiver(ChannelKind::File)
        .expect("server file receiver");
    let err = server_file
        .recv()
        .await
        .expect_err("oversize peer message must be a terminal violation");
    assert!(matches!(err, SessionError::ProtocolViolation { .. }));
    assert_eq!(err.protocol_code(), "FRAME_TOO_LARGE");
    assert!(err.is_terminal_violation());
    assert!(server_file.is_ended());
    assert!(
        server_file
            .recv()
            .await
            .expect("recv after violation")
            .is_none(),
        "nothing delivered after terminal violation"
    );
    assert_eq!(server.stats(ChannelKind::File).oversize_rejected, 1);
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn transport_lost_discards_input_and_releases_keys() {
    require_udp!();
    let config = SessionConfig {
        queue_capacity: 4,
        ..SessionConfig::default()
    };
    let (client, server, _eps) = session_pair(config, SessionConfig::default()).await;
    let mut events = client.take_event_receiver().expect("client events");
    // Drain open events.
    while next_event(&mut events, Duration::from_millis(50))
        .await
        .is_some()
    {}

    // Queue up unwritten input: server never reads, sends backpressure.
    let tx = client.sender(ChannelKind::Input);
    let send_task = tokio::spawn(async move {
        let mut sent = 0u64;
        for _ in 0..100 {
            if tx.send(PROBE_TAG, vec![9u8; 256 * 1024]).await.is_err() {
                break;
            }
            sent += 1;
        }
        sent
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!send_task.is_finished());
    assert!(client.sender(ChannelKind::Input).queued_len() > 0);

    // Hard teardown from the server side.
    server.abort();

    let mut saw_lost = false;
    let mut saw_release = false;
    let mut discarded = 0u64;
    for _ in 0..20 {
        match next_event(&mut events, Duration::from_secs(10)).await {
            Some(SessionEvent::TransportLost { .. }) => saw_lost = true,
            Some(SessionEvent::ReleaseLogicalKeys) => saw_release = true,
            Some(SessionEvent::InputDiscarded { count }) => discarded = count,
            Some(_) => {}
            None => break,
        }
        if saw_lost && saw_release && discarded > 0 {
            break;
        }
    }
    assert!(saw_lost, "TransportLost event required");
    assert!(saw_release, "ReleaseLogicalKeys event required");
    assert!(discarded > 0, "unwritten input must be discarded+counted");
    assert_eq!(client.state(), qfcore_protocol::SessionState::TransportLost);
    assert_eq!(client.stats(ChannelKind::Input).input_discarded, discarded);

    // Pending sends fail instead of hanging; recovery is upper-layer.
    tokio::time::timeout(Duration::from_secs(10), send_task)
        .await
        .expect("send task ends after loss")
        .expect("send task join");
    client.mark_recovering();
    assert_eq!(client.state(), qfcore_protocol::SessionState::Recovering);
    let mut saw_recovering = false;
    for _ in 0..10 {
        match next_event(&mut events, Duration::from_secs(5)).await {
            Some(SessionEvent::Recovering) => {
                saw_recovering = true;
                break;
            }
            Some(_) => {}
            None => break,
        }
    }
    assert!(saw_recovering);
}

#[tokio::test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
async fn half_close_keeps_reverse_direction() {
    require_udp!();
    let (client, server, _eps) =
        session_pair(SessionConfig::default(), SessionConfig::default()).await;

    let file_tx = client.sender(ChannelKind::File);
    file_tx
        .send(PROBE_TAG, b"chunk".to_vec())
        .await
        .expect("file send");
    file_tx.close();
    // Sends after half-close fail; the channel object stays usable
    // for stats, and other channels are unaffected.
    assert!(matches!(
        file_tx.send(PROBE_TAG, b"late".to_vec()).await,
        Err(SessionError::ChannelClosed { .. })
    ));

    let mut server_file = server
        .take_receiver(ChannelKind::File)
        .expect("server file receiver");
    let msg = server_file.recv().await.expect("recv").expect("present");
    assert_eq!(msg.payload, b"chunk");
    let end = tokio::time::timeout(Duration::from_secs(10), server_file.recv())
        .await
        .expect("FIN within timeout")
        .expect("recv ok");
    assert!(
        end.is_none(),
        "peer half-close must surface as end-of-stream"
    );

    // Reverse direction of the same stream still works.
    server
        .sender(ChannelKind::File)
        .send(PROBE_TAG, b"ack".to_vec())
        .await
        .expect("reverse file send");
    let mut client_file = client
        .take_receiver(ChannelKind::File)
        .expect("client file receiver");
    let msg = tokio::time::timeout(Duration::from_secs(10), client_file.recv())
        .await
        .expect("ack within timeout")
        .expect("recv ok")
        .expect("present");
    assert_eq!(msg.payload, b"ack");

    // Other channels unaffected by the file half-close.
    client
        .sender(ChannelKind::Control)
        .send(PROBE_TAG, b"still-alive".to_vec())
        .await
        .expect("control send");
    let mut server_control = server
        .take_receiver(ChannelKind::Control)
        .expect("server control receiver");
    let msg = server_control.recv().await.expect("recv").expect("present");
    assert_eq!(msg.payload, b"still-alive");
}

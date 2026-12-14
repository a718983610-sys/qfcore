//! Sprint 04 L4 (E8): the Sprint 03 weak-network matrix re-run on the
//! real QUIC path (quinn 0.11.12, real loopback UDP, CI authoritative).
//!
//! # What runs where
//!
//! The damage model is unchanged from Sprint 03 L5
//! (`qfcore_protocol::weaknet`: seeded application-layer fault
//! injection — loss / delay / jitter / reorder / blackout / UDP
//! block, virtual time, same seeds and parameters as
//! `tests/s03_weaknet.rs`), so every scenario is directly comparable
//! to its TCP-matrix twin. The one difference is the wire: every
//! frame the fault channel delivers is sent over a real QUIC
//! bidirectional stream and echoed back byte-for-byte
//! ([`EchoConn::roundtrip`]) before it reaches the session, via
//! [`WeaknetHarness::deliver_due_via_wire`]. A frame the channel
//! drops never touches QUIC; a frame it delivers provably traverses
//! real QUIC (TLS 1.3, quinn streams, 4-byte length prefix).
//!
//! # Tool boundary — read before citing these numbers
//!
//! The damage is still **application-layer fault injection above
//! QUIC's reliable ordered stream**, not kernel netem (the sandbox
//! has no `CAP_NET_ADMIN`; `tc` answers `Operation not permitted` —
//! Sprint 03 L5, verified). What this proves: the session's safety
//! rules hold when the input-frame stream above QUIC is damaged,
//! and every delivered frame really crosses QUIC. What it does NOT
//! prove: packet-level loss inside QUIC (quinn's own loss recovery
//! is exercised only implicitly — a QUIC delivery failure would
//! break the echo byte-equality check), WAN UDP behaviour, or real
//! interface down/up. Three tests add genuine QUIC-transport-level
//! evidence beyond the channel model: E8-Q-W8/W8b (a blackout longer
//! than `max_idle_timeout` kills the QUIC connection — observed
//! `TimedOut` on both ends), E8-Q-W11 (interface switch = old
//! connection closed, new connection + re-auth), E8-Q-W12 (true
//! path migration: the SAME connection survives a client `rebind`
//! to a new local port, server observes the new remote address).
//!
//! # Matrix (E8-Q-W1…W12, mirrors Sprint 03 W1…W12)
//!
//! | # | Scenario | QUIC evidence beyond the channel model |
//! |---|----------|----------------------------------------|
//! | W1 | clean direct | 20 frames echo through QUIC, 0 retransmit |
//! | W2 | loss 5% | retransmission converges, exactly-once |
//! | W3 | loss 20% | same, more rounds |
//! | W4 | loss 50% | converges, then TransportLost → re-auth |
//! | W5 | delay 100 ms ± 20 ms jitter | in-order execution |
//! | W6 | delay 500 ms ± 50 ms jitter | in-order execution |
//! | W7 | reorder 50% + 100 ms hold | reorder buffer absorbs |
//! | W7b | out-of-order frame direct submit | `SEQUENCE_VIOLATION` (model-only) |
//! | W8 | blackout 5 s, idle timeout 2 s | QUIC `TimedOut` both ends, new connection recovers |
//! | W8b | blackout 16 s, idle timeout default 15 s | QUIC `TimedOut` at the frozen X-12 default |
//! | W9 | blackout 40 s (> 30 s lease) | QUIC `TimedOut`, 3 failures → `Closed` |
//! | W9b | lease expiry during recovery | `LEASE_EXPIRED` → `Closed` (model-only) |
//! | W9c | backoff 1 s / 2 s / 4 s | `RecoveryController` schedule (model-only) |
//! | W9d | permanent rejection | no retry, 0 attempts (model-only) |
//! | W10 | UDP blocked (datagrams) | datagrams drop, QUIC control frames execute |
//! | W10b | UDP blackholed | QUIC connect `HandshakeTimeout`, no input executes |
//! | W11 | interface switch | old QUIC connection closed, new connection + re-auth |
//! | W12 | connection migration | same QUIC connection survives `rebind` |
//! | X1 | stale input after loss | never executed (QUIC wire for live inputs) |
//! | X2 | Closed never revives | terminal state irreversible |
//! | REAL | 100 frames, loss 20%, delay 20 ms | every delivered frame echoes through QUIC in order |
//!
//! Spec mapping (every scenario): ADR-007 §2.3 (30 s lease, 10 s
//! renewal cadence, at most 3 recovery attempts, backoff 1 s / 2 s /
//! 4 s, recovery path `TransportLost → Recovering → Authorized →
//! Connecting → TransportReady → FirstFrame → InputReady`);
//! PROTOCOL-v1 §8 (wire codes `SEQUENCE_VIOLATION` / `INPUT_NOT_READY` /
//! `SESSION_EXPIRED` / `LEASE_EXPIRED` / `SEQUENCE_VIOLATION`);
//! PROTOCOL-v1 §2.2 (1 MiB wire frame); TRANSPORT-QUIC-ADAPTER-v1
//! X-12 (`max_idle_timeout` 15 s default) and R-0 (0-RTT disabled).
//! Liveness under bad networks (smooth video) is explicitly NOT
//! asserted here — same scope as Sprint 03.
//!
//! Environment gate: same as `tests/s03_quic.rs` — the local sandbox
//! blocks UDP transmission (seccomp EPERM), so these tests are
//! #[ignore]d by default (NOT_RUN, never counted passed). CI sets
//! QFCORE_REQUIRE_UDP=1 and runs --include-ignored; unavailable UDP
//! there panics and fails the test.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use qfcore_protocol::{
    recovery::{RecoveryAction, RecoveryCloseReason, RecoveryController},
    revocation::RevocationReason,
    weaknet::{
        decode_input, encode_input, ChannelKind, FaultChannel, WeaknetConfig, WeaknetHarness,
    },
    SessionEvent, SessionState,
};
use qfcore_transport::{
    QuicConnection, QuicEndpoint, QuicRecvStream, QuicSendStream, TestTls, TransportError,
    DEFAULT_HANDSHAKE_TIMEOUT,
};

/// Bound for collecting a QUIC close reason: a stuck connection
/// fails the test loudly instead of hanging the suite.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Per-frame echo round-trip deadline (loopback; normally < 10 ms).
const ECHO_TIMEOUT: Duration = Duration::from_secs(5);

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime")
}

/// Serialize the QUIC tests in this binary: each test builds its own
/// runtime + echo server, and libtest runs tests in parallel — without
/// this, several runtimes compete on the shared CI runner and a
/// 500 ms handshake deadline in a parallel binary (`s04_q11a`,
/// CI 45007200492) can be starved past its deadline. The guard is
/// held for the whole test; model-only tests (no runtime, no UDP)
/// skip it. Poisoning is tolerated: a test that panics while holding
/// the guard must not fail every later test.
fn serial_guard() -> std::sync::MutexGuard<'static, ()> {
    static E8_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    E8_SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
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
// QUIC echo link: server echoes every frame back on the same stream.
// ---------------------------------------------------------------------------

/// What the echo server observed (shared with the test thread).
#[derive(Debug, Default)]
struct EchoReport {
    /// Server-side remote address recorded for each received frame.
    observed_remotes: Vec<SocketAddr>,
    /// Frames echoed back to the client.
    frames_echoed: usize,
    /// How each server-side connection ended (`TimedOut`, …).
    terminations: Vec<String>,
}

/// One QUIC echo server: a server endpoint + a client endpoint sharing
/// one TEST-ONLY identity, with an accept loop that echoes every frame
/// on every stream. The server stays alive for the whole test; the
/// test opens one connection per link (recovery / interface switch
/// open a fresh connection against the same server).
struct EchoServer {
    handle: tokio::runtime::Handle,
    server_ep: QuicEndpoint,
    client_ep: QuicEndpoint,
    addr: SocketAddr,
    report: Arc<Mutex<EchoReport>>,
    /// Held so the TEST-ONLY identity outlives the endpoints (the
    /// quinn configs own their key material, but the identity must
    /// stay alive as long as a test reconnects from it).
    tls: TestTls,
}

impl EchoServer {
    fn start(
        handle: &tokio::runtime::Handle,
        tls: TestTls,
        idle_timeout: Option<Duration>,
    ) -> Self {
        // quinn endpoint construction needs a tokio runtime context
        // (Handle::current); the plain #[test] thread has none, so
        // construct both endpoints inside block_on (Sprint 04 L3,
        // CI 45001712772).
        let (server_ep, client_ep) = handle.block_on(async {
            let server = QuicEndpoint::server(loopback(), &tls, idle_timeout).expect("server bind");
            let client = QuicEndpoint::client(loopback(), &tls, idle_timeout).expect("client bind");
            (server, client)
        });
        let addr = server_ep.local_addr().expect("server addr");
        let report = Arc::new(Mutex::new(EchoReport::default()));
        let server2 = server_ep.clone();
        let report2 = Arc::clone(&report);
        handle.spawn(async move {
            loop {
                let Some(accepted) = server2.accept().await else {
                    break;
                };
                let Ok(conn) = accepted else {
                    continue;
                };
                let report3 = Arc::clone(&report2);
                tokio::spawn(async move {
                    loop {
                        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                            break;
                        };
                        while let Ok(frame) = recv.recv_frame().await {
                            {
                                let mut rep = report3.lock().unwrap();
                                rep.observed_remotes.push(conn.remote_address());
                            }
                            if send.send_frame(&frame).await.is_err() {
                                break;
                            }
                            report3.lock().unwrap().frames_echoed += 1;
                        }
                    }
                    let reason = conn
                        .close_reason()
                        .map(|e| format!("{e:?}"))
                        .unwrap_or_else(|| "none".to_string());
                    report3.lock().unwrap().terminations.push(reason);
                });
            }
        });
        Self {
            handle: handle.clone(),
            server_ep,
            client_ep,
            addr,
            report,
            tls,
        }
    }

    /// Open a fresh connection + bidi stream from the server's client
    /// endpoint.
    fn connect(&self) -> EchoConn {
        let conn = self
            .handle
            .block_on(self.client_ep.connect(self.addr, DEFAULT_HANDSHAKE_TIMEOUT))
            .expect("client QUIC connect");
        let (send, recv) = self
            .handle
            .block_on(conn.open_bi())
            .expect("client open bidi");
        EchoConn {
            handle: self.handle.clone(),
            conn,
            send,
            recv,
        }
    }

    /// Open a fresh connection from a NEW client endpoint (new local
    /// UDP port = new interface): the interface-switch path (W11).
    /// The caller must keep the returned endpoint alive for as long
    /// as the connection is used.
    fn connect_new_endpoint(&self, idle_timeout: Option<Duration>) -> (QuicEndpoint, EchoConn) {
        let client_ep = self
            .handle
            .block_on(async { QuicEndpoint::client(loopback(), &self.tls, idle_timeout) })
            .expect("new client endpoint bind");
        let conn = self
            .handle
            .block_on(client_ep.connect(self.addr, DEFAULT_HANDSHAKE_TIMEOUT))
            .expect("client QUIC connect from new endpoint");
        let (send, recv) = self
            .handle
            .block_on(conn.open_bi())
            .expect("client open bidi");
        (
            client_ep,
            EchoConn {
                handle: self.handle.clone(),
                conn,
                send,
                recv,
            },
        )
    }

    /// Rebind the client endpoint to a new UDP socket (new local
    /// port): the true-migration path (W12). Existing connections
    /// keep working — their next packet from the new address is a
    /// QUIC migration, not a reconnect.
    ///
    /// Must be called from within a tokio runtime context (e.g.
    /// inside `Handle::block_on`): quinn wraps the new socket in a
    /// tokio UDP socket and panics ("no reactor running") without
    /// one — same lesson as endpoint construction (Sprint 04 L3,
    /// CI 45001712772); first hit here in CI 45006793243.
    fn rebind_client(&self) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("migration socket bind");
        let new_addr = socket.local_addr().expect("migration socket addr");
        self.handle
            .block_on(async { self.client_ep.rebind(socket) })
            .expect("client endpoint rebind");
        new_addr
    }

    fn client_local_addr(&self) -> SocketAddr {
        self.client_ep.local_addr().expect("client addr")
    }

    /// Wait up to `timeout` for the server to record a termination
    /// containing `needle` (e.g. `"TimedOut"`).
    fn wait_for_termination(&self, needle: &str, timeout: Duration) -> bool {
        let started = Instant::now();
        while started.elapsed() < timeout {
            {
                let rep = self.report.lock().unwrap();
                if rep.terminations.iter().any(|t| t.contains(needle)) {
                    return true;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    }

    fn close(&self) {
        self.server_ep.close();
        self.client_ep.close();
    }
}

/// One client-side QUIC connection + bidi stream against an
/// [`EchoServer`].
struct EchoConn {
    handle: tokio::runtime::Handle,
    conn: QuicConnection,
    send: QuicSendStream,
    recv: QuicRecvStream,
}

impl EchoConn {
    /// Send one frame and read its echo back. Returns the echoed
    /// bytes, or `None` when the QUIC path itself failed (send/recv
    /// error or echo timeout) — the caller treats that as a wire
    /// loss, never as an executed input. A byte mismatch is a hard
    /// failure: QUIC delivered different bytes than were sent, so
    /// the test panics instead of silently accepting corruption.
    fn roundtrip(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        let result = self.handle.block_on(async {
            tokio::time::timeout(ECHO_TIMEOUT, async {
                self.send.send_frame(payload).await?;
                self.recv.recv_frame().await
            })
            .await
        });
        match result {
            Ok(Ok(bytes)) => {
                assert_eq!(
                    bytes, payload,
                    "QUIC echo must return the sent bytes unchanged"
                );
                Some(bytes)
            }
            _ => None,
        }
    }

    /// A wire probe that is NOT an input frame: proves the QUIC path
    /// carries bytes (used after migration, before any session input
    /// crosses the new path).
    fn probe(&mut self, marker: &[u8]) {
        let echoed = self.roundtrip(marker).expect("migration probe must echo");
        assert_eq!(echoed, marker);
    }

    /// Wait for this connection to close (idle timeout, peer close,
    /// …). Returns the reason and the real time waited, or `None`
    /// on timeout — a stuck connection fails loudly, never hangs.
    fn wait_closed(&self, timeout: Duration) -> Option<(quinn::ConnectionError, Duration)> {
        let started = Instant::now();
        let result = self
            .handle
            .block_on(async { tokio::time::timeout(timeout, self.conn.closed()).await });
        match result {
            Ok(reason) => Some((reason, started.elapsed())),
            Err(_) => None,
        }
    }

    fn close(&self) {
        self.conn.close(0, b"e8 test close");
    }
}

// ---------------------------------------------------------------------------
// Driver: same as Sprint 03, but delivery crosses the QUIC wire.
// ---------------------------------------------------------------------------

/// Send `new_inputs` inputs, then loop `advance(step_ms) → deliver
/// over QUIC → resend-missing` until all of them execute, the session
/// leaves `InputReady`, or `max_rounds` is spent. Returns rounds used.
/// `new_inputs` counts only the inputs sent by this call (the
/// harness may already hold executed inputs from an earlier
/// generation).
fn drive_quic(
    harness: &mut WeaknetHarness,
    wire: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
    new_inputs: u64,
    step_ms: u64,
    max_rounds: usize,
) -> usize {
    let target = harness.executed.len() + new_inputs as usize;
    let mut max_seq = 0;
    for _ in 0..new_inputs {
        max_seq = harness.send_input();
    }
    let mut rounds = 0;
    while harness.executed.len() < target && rounds < max_rounds {
        if harness.state() != SessionState::InputReady {
            break;
        }
        harness.advance(step_ms);
        harness.deliver_due_via_wire(wire);
        if harness.executed.len() >= target {
            break;
        }
        if harness.state() != SessionState::InputReady {
            break;
        }
        harness.resend_missing(max_seq);
        rounds += 1;
    }
    rounds
}

/// Executed sequences must be exactly `1..=total`, once each, in
/// order — no gap, no duplicate, no out-of-order execution.
fn assert_executed_exactly_once(harness: &WeaknetHarness, total: u64) {
    let expected: Vec<u64> = (1..=total).collect();
    assert_eq!(
        harness.executed, expected,
        "executed inputs must be exactly 1..={total} once each, in order"
    );
}

/// Loss runs must measure near the configured rate (wide band: the
/// seeded PRNG is deterministic, but the band keeps the test honest
/// about the tool instead of pinning one draw).
fn assert_loss_near(stats_loss: f64, configured: f64, band: f64) {
    assert!(
        (configured - band..=configured + band).contains(&stats_loss),
        "measured loss {stats_loss:.1}% must be within ±{band}pp of {configured}%"
    );
}

/// Fresh harness + QUIC echo link (2 s idle timeout unless stated).
/// Returns `(harness, server, conn)`; the caller keeps `server` alive
/// for the whole test (dropping it closes the endpoints).
fn setup(
    rt: &tokio::runtime::Runtime,
    config: WeaknetConfig,
    idle_timeout: Option<Duration>,
) -> (WeaknetHarness, EchoServer, EchoConn) {
    let tls = TestTls::generate().expect("test cert generation");
    let server = EchoServer::start(rt.handle(), tls, idle_timeout);
    let conn = server.connect();
    let harness = WeaknetHarness::new(config, "lo");
    (harness, server, conn)
}

/// The wire closure for one echo connection: every delivered frame
/// round-trips through real QUIC.
fn wire_for(conn: &mut EchoConn) -> impl FnMut(&[u8]) -> Option<Vec<u8>> + '_ {
    move |payload| conn.roundtrip(payload)
}

// ---------------------------------------------------------------------------
// E8-Q-W1 直连正常 / W2–W4 丢包 5% / 20% / 50% (QUIC wire)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_w1_direct_connection_all_inputs_execute_in_order() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    let (mut harness, server, mut conn) =
        setup(&rt, WeaknetConfig::default(), Some(Duration::from_secs(2)));
    let rounds = drive_quic(&mut harness, &mut wire_for(&mut conn), 20, 10, 5);
    assert_eq!(rounds, 0, "clean channel needs no retransmission round");
    assert_executed_exactly_once(&harness, 20);
    assert!(harness.rejected.is_empty());
    assert_eq!(harness.channel.stats().dropped_loss, 0);
    assert_eq!(harness.state(), SessionState::InputReady);
    assert_eq!(harness.channel.stats().reordered_deliveries, 0);
    assert_eq!(
        server.report.lock().unwrap().frames_echoed,
        20,
        "all 20 frames must have echoed through real QUIC"
    );
    server.close();
}

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_w2_loss_5_percent_retransmission_recovers_everything_once() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    let config = WeaknetConfig::new(5, 0, 0, 0, 0).unwrap().with_seed(42);
    let (mut harness, server, mut conn) = setup(&rt, config, Some(Duration::from_secs(2)));
    let rounds = drive_quic(&mut harness, &mut wire_for(&mut conn), 60, 50, 60);
    assert_executed_exactly_once(&harness, 60);
    assert!(
        harness.rejected.is_empty(),
        "rejected: {:?}",
        harness.rejected
    );
    assert_eq!(harness.state(), SessionState::InputReady);
    let stats = harness.channel.stats();
    assert_loss_near(stats.measured_loss_percent(), 5.0, 5.0);
    assert!(
        stats.dropped_loss > 0,
        "5% loss over 60+ sends must drop at least one frame"
    );
    assert!(
        rounds >= 1,
        "loss must force at least one retransmission round"
    );
    assert_eq!(
        server.report.lock().unwrap().frames_echoed as u64,
        stats.delivered,
        "every channel-delivered frame must have echoed through QUIC"
    );
    server.close();
}

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_w3_loss_20_percent_retransmission_recovers_everything_once() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    let config = WeaknetConfig::new(20, 0, 0, 0, 0).unwrap().with_seed(42);
    let (mut harness, server, mut conn) = setup(&rt, config, Some(Duration::from_secs(2)));
    let rounds = drive_quic(&mut harness, &mut wire_for(&mut conn), 60, 50, 60);
    assert_executed_exactly_once(&harness, 60);
    assert!(
        harness.rejected.is_empty(),
        "rejected: {:?}",
        harness.rejected
    );
    assert_eq!(harness.state(), SessionState::InputReady);
    let stats = harness.channel.stats();
    assert_loss_near(stats.measured_loss_percent(), 20.0, 6.0);
    assert!(
        rounds >= 2,
        "20% loss must force several retransmission rounds"
    );
    assert_eq!(
        server.report.lock().unwrap().frames_echoed as u64,
        stats.delivered,
        "every channel-delivered frame must have echoed through QUIC"
    );
    server.close();
}

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_w4_loss_50_percent_recovers_then_reauth_after_loss() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    let config = WeaknetConfig::new(50, 0, 0, 0, 0).unwrap().with_seed(21);
    let (mut harness, server, mut conn) = setup(&rt, config, Some(Duration::from_secs(2)));
    let rounds = drive_quic(&mut harness, &mut wire_for(&mut conn), 40, 50, 60);
    assert_executed_exactly_once(&harness, 40);
    assert!(
        harness.rejected.is_empty(),
        "rejected: {:?}",
        harness.rejected
    );
    assert_eq!(harness.state(), SessionState::InputReady);
    let stats = harness.channel.stats();
    assert_loss_near(stats.measured_loss_percent(), 50.0, 8.0);
    assert!(
        rounds >= 3,
        "50% loss must force many retransmission rounds"
    );
    // Heavy loss degrades to a detected transport loss: input stops
    // at once, keys release, and only a fresh re-auth resumes input.
    assert!(harness.session.press_logical_key());
    assert!(harness.session.queue_unconfirmed_input());
    let lease_before = harness.lease_deadline();
    harness.trigger_transport_lost();
    assert_eq!(harness.state(), SessionState::TransportLost);
    assert!(!harness.session.logical_keys_held());
    assert_eq!(harness.session.dropped_unconfirmed_total(), 1);
    assert_eq!(harness.lease_deadline(), lease_before);
    harness.recover_to_input_ready();
    assert_eq!(harness.generation(), 2);
    assert_eq!(harness.state(), SessionState::InputReady);
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn), 3, 50, 60);
    assert_eq!(&harness.executed[40..], &[1, 2, 3]);
    server.close();
}

// ---------------------------------------------------------------------------
// E8-Q-W5–W6 延迟 100ms / 500ms + 抖动 (QUIC wire)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_w5_delay_100ms_with_jitter_all_inputs_execute_in_order() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    let config = WeaknetConfig::new(0, 100, 20, 0, 0).unwrap().with_seed(7);
    let (mut harness, server, mut conn) = setup(&rt, config, Some(Duration::from_secs(2)));
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn), 10, 200, 5);
    assert_executed_exactly_once(&harness, 10);
    assert!(harness.rejected.is_empty());
    assert_eq!(harness.state(), SessionState::InputReady);
    let stats = harness.channel.stats();
    assert!(
        (80.0..=120.0).contains(&stats.mean_delay_ms()),
        "mean delay must be 80–120 ms, got {:.1}",
        stats.mean_delay_ms()
    );
    assert!(
        stats.max_delay_ms <= 120,
        "max delay must be <= 120 ms, got {}",
        stats.max_delay_ms
    );
    assert_eq!(
        server.report.lock().unwrap().frames_echoed,
        10,
        "all 10 frames must have echoed through real QUIC"
    );
    server.close();
}

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_w6_delay_500ms_with_jitter_all_inputs_execute_in_order() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    let config = WeaknetConfig::new(0, 500, 50, 0, 0).unwrap().with_seed(7);
    let (mut harness, server, mut conn) = setup(&rt, config, Some(Duration::from_secs(2)));
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn), 10, 700, 5);
    assert_executed_exactly_once(&harness, 10);
    assert!(harness.rejected.is_empty());
    assert_eq!(harness.state(), SessionState::InputReady);
    let stats = harness.channel.stats();
    assert!(
        (450.0..=550.0).contains(&stats.mean_delay_ms()),
        "mean delay must be 450–550 ms, got {:.1}",
        stats.mean_delay_ms()
    );
    assert!(
        stats.max_delay_ms <= 550,
        "max delay must be <= 550 ms, got {}",
        stats.max_delay_ms
    );
    assert_eq!(
        server.report.lock().unwrap().frames_echoed,
        10,
        "all 10 frames must have echoed through real QUIC"
    );
    server.close();
}

// ---------------------------------------------------------------------------
// E8-Q-W7 乱序 / W7b 乱序直提
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_w7_reorder_arrives_out_of_order_but_executes_in_order() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    let config = WeaknetConfig::new(0, 0, 0, 50, 100).unwrap().with_seed(11);
    let (mut harness, server, mut conn) = setup(&rt, config, Some(Duration::from_secs(2)));
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn), 20, 150, 5);
    assert_executed_exactly_once(&harness, 20);
    assert!(
        harness.rejected.is_empty(),
        "rejected: {:?}",
        harness.rejected
    );
    assert_eq!(harness.state(), SessionState::InputReady);
    assert!(
        harness.channel.stats().reordered_deliveries > 0,
        "channel must prove out-of-order delivery happened"
    );
    assert_eq!(
        server.report.lock().unwrap().frames_echoed,
        20,
        "all 20 frames must have echoed through real QUIC"
    );
    server.close();
}

#[test]
fn e8q_w7b_out_of_order_frame_submitted_directly_is_rejected() {
    // Model-only (transport-agnostic session rule, identical on TCP
    // and QUIC): no QUIC traffic is involved, the assertion is that
    // the session refuses an out-of-order frame before it executes.
    let mut harness = WeaknetHarness::new(WeaknetConfig::default(), "lo");
    // Submit seq 3 while seq 1 is expected: rejected, nothing runs.
    let stale = encode_input(1, 3, 999);
    assert_eq!(harness.submit_raw(&stale), Err("SEQUENCE_VIOLATION"));
    assert!(harness.executed.is_empty());
    assert_eq!(harness.session.sequence_violations(), 1);
    // The in-order frames then execute normally.
    let _ = drive_quic(
        &mut harness,
        &mut |payload| Some(payload.to_vec()),
        3,
        10,
        5,
    );
    assert_eq!(harness.executed, vec![1, 2, 3]);
}

// ---------------------------------------------------------------------------
// E8-Q-W8 短时中断 5s：QUIC 空闲超时先杀连接，再重鉴别恢复
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_w8_short_blackout_5s_quic_idle_timeout_kills_connection_then_reauth() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    // Explicit 2 s idle timeout (test parameter, not the frozen
    // default — the default is proven by W8b): the 5 s blackout must
    // kill the QUIC connection long before the 30 s lease ends.
    let config = WeaknetConfig::new(0, 0, 0, 0, 0)
        .unwrap()
        .with_blackout(2000, 5000)
        .with_seed(9);
    let (mut harness, server, mut conn) = setup(&rt, config, Some(Duration::from_secs(2)));
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn), 5, 100, 5);
    assert_executed_exactly_once(&harness, 5);
    assert!(harness.session.press_logical_key());
    assert!(harness.session.queue_unconfirmed_input());
    let lease_before = harness.lease_deadline();
    assert_eq!(lease_before, Some(30_000));
    // Into the blackout: inputs are dropped by the channel.
    harness.advance(2000);
    for _ in 0..3 {
        harness.send_input();
    }
    assert_eq!(harness.channel.stats().dropped_blackout, 3);
    harness.deliver_due_via_wire(&mut |payload| Some(payload.to_vec()));
    assert_eq!(
        harness.executed.len(),
        5,
        "blackout inputs must not execute"
    );
    // Real QUIC evidence: with no traffic for the 2 s idle timeout,
    // the connection itself dies — observed TimedOut on the client,
    // and the server records the same termination. This is the
    // transport half of "transport lost", not a model event.
    let (reason, waited) = conn
        .wait_closed(CLOSE_TIMEOUT)
        .expect("QUIC connection must close on idle timeout");
    assert!(
        matches!(reason, quinn::ConnectionError::TimedOut),
        "blackout must kill the QUIC connection with TimedOut, got {reason:?}"
    );
    assert!(
        waited >= Duration::from_millis(1500),
        "idle timeout must really wait out ~2 s, closed after {waited:?}"
    );
    assert!(
        waited < Duration::from_secs(10),
        "idle timeout fired too late: {waited:?}"
    );
    assert!(
        server.wait_for_termination("TimedOut", Duration::from_secs(5)),
        "server side must also record TimedOut; terminations: {:?}",
        server.report.lock().unwrap().terminations
    );
    // Loss is detected: input capability dies at once, the logical
    // key is released, the unconfirmed input is dropped, never replayed.
    harness.trigger_transport_lost();
    assert_eq!(harness.state(), SessionState::TransportLost);
    assert!(!harness.session.logical_keys_held());
    assert_eq!(harness.session.dropped_unconfirmed_total(), 1);
    assert_eq!(harness.lease_deadline(), lease_before);
    // A frame sent during the blackout must not execute while lost.
    let during = encode_input(1, 6, 4242);
    assert_eq!(harness.submit_raw(&during), Err("INPUT_NOT_READY"));
    assert_eq!(harness.executed.len(), 5);
    // Blackout over: recovery needs a NEW QUIC connection (the old
    // one is dead by idle timeout) plus re-authentication.
    harness.advance(5000);
    harness.recover_to_input_ready();
    assert_eq!(harness.generation(), 2);
    assert_eq!(harness.state(), SessionState::InputReady);
    assert_eq!(harness.lease_deadline(), Some(harness.now_ms + 30_000));
    let mut conn2 = server.connect();
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn2), 3, 100, 5);
    assert_eq!(&harness.executed[5..], &[1, 2, 3]);
    // The old-generation frame is now rejected as stale, not executed.
    assert_eq!(harness.submit_raw(&during), Err("SEQUENCE_VIOLATION"));
    assert_eq!(harness.executed.len(), 8);
    server.close();
}

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_w8b_default_idle_timeout_15s_blackout_kills_connection() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    // Frozen X-12 default (max_idle_timeout = 15 s, None here): a
    // 16 s blackout must kill the QUIC connection at the default.
    // Q14 already proved the 15 s default in isolation; this proves
    // it fires in the weak-network context, before the 30 s lease.
    let config = WeaknetConfig::new(0, 0, 0, 0, 0)
        .unwrap()
        .with_blackout(2000, 16_000)
        .with_seed(9);
    let (mut harness, server, mut conn) = setup(&rt, config, None);
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn), 5, 100, 5);
    assert_executed_exactly_once(&harness, 5);
    harness.advance(2000);
    for _ in 0..2 {
        harness.send_input();
    }
    assert_eq!(harness.channel.stats().dropped_blackout, 2);
    harness.deliver_due_via_wire(&mut |payload| Some(payload.to_vec()));
    assert_eq!(harness.executed.len(), 5);
    let (reason, waited) = conn
        .wait_closed(CLOSE_TIMEOUT)
        .expect("QUIC connection must close on the default idle timeout");
    assert!(
        matches!(reason, quinn::ConnectionError::TimedOut),
        "blackout must kill the QUIC connection with TimedOut, got {reason:?}"
    );
    assert!(
        waited >= Duration::from_secs(14),
        "default 15 s idle timeout must really wait ~15 s, closed after {waited:?}"
    );
    assert!(
        waited < CLOSE_TIMEOUT,
        "idle timeout fired too late: {waited:?}"
    );
    assert!(
        server.wait_for_termination("TimedOut", Duration::from_secs(5)),
        "server side must also record TimedOut; terminations: {:?}",
        server.report.lock().unwrap().terminations
    );
    harness.trigger_transport_lost();
    assert_eq!(harness.state(), SessionState::TransportLost);
    harness.advance(16_000);
    harness.recover_to_input_ready();
    assert_eq!(harness.generation(), 2);
    let mut conn2 = server.connect();
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn2), 2, 100, 5);
    assert_eq!(&harness.executed[5..], &[1, 2]);
    server.close();
}

// ---------------------------------------------------------------------------
// E8-Q-W9 长期中断 > 租约 30s / W9b 恢复中租约到期
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_w9_long_blackout_three_transient_failures_close_session() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    let config = WeaknetConfig::new(0, 0, 0, 0, 0)
        .unwrap()
        .with_blackout(1000, 40_000)
        .with_seed(9);
    let (mut harness, server, mut conn) = setup(&rt, config, Some(Duration::from_secs(2)));
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn), 2, 100, 5);
    assert_executed_exactly_once(&harness, 2);
    harness.advance(1000);
    harness.trigger_transport_lost();
    // Real QUIC evidence: the connection dies on the 2 s idle
    // timeout while the blackout continues.
    let (reason, _) = conn
        .wait_closed(CLOSE_TIMEOUT)
        .expect("QUIC connection must close on idle timeout");
    assert!(
        matches!(reason, quinn::ConnectionError::TimedOut),
        "long blackout must kill the QUIC connection with TimedOut, got {reason:?}"
    );
    // Three transient re-auth failures, backoff 1 s / 2 s / 4 s.
    harness.advance(1000);
    harness.recovery_transient_failure();
    assert_eq!(harness.state(), SessionState::TransportLost);
    assert_eq!(harness.session.recovery_attempts(), 1);
    assert_eq!(harness.session.next_recovery_delay_ms(), Some(2_000));
    harness.advance(2000);
    harness.recovery_transient_failure();
    assert_eq!(harness.state(), SessionState::TransportLost);
    assert_eq!(harness.session.recovery_attempts(), 2);
    assert_eq!(harness.session.next_recovery_delay_ms(), Some(4_000));
    harness.advance(4000);
    harness.recovery_transient_failure();
    assert_eq!(harness.state(), SessionState::Closed);
    assert_eq!(harness.session.recovery_attempts(), 3);
    assert_eq!(harness.session.next_recovery_delay_ms(), None);
    // The lease was never extended by the outage.
    assert_eq!(harness.lease_deadline(), Some(30_000));
    // Even after the blackout ends, Closed never revives.
    harness.advance(40_000);
    assert_eq!(harness.state(), SessionState::Closed);
    assert!(harness
        .session
        .apply(SessionEvent::ConnectRequested)
        .is_err());
    let dead = encode_input(1, 3, 777);
    assert_eq!(harness.submit_raw(&dead), Err("SESSION_EXPIRED"));
    assert_eq!(harness.executed.len(), 2);
    let fresh = harness
        .session
        .reopen_after_closed()
        .expect("Closed session reopens only as a fresh session");
    assert_ne!(fresh.session_id(), harness.session.session_id());
    assert_eq!(fresh.generation(), 1);
    assert_eq!(fresh.lease_deadline(), None);
    server.close();
}

#[test]
fn e8q_w9b_lease_expiry_during_recovery_closes_session() {
    // Model-only (transport-agnostic): the lease deadline never moves
    // while the network is down, so recovery past the deadline fails
    // closed — same rule on TCP and QUIC.
    let config = WeaknetConfig::new(0, 0, 0, 0, 0)
        .unwrap()
        .with_blackout(1000, 40_000)
        .with_seed(9);
    let mut harness = WeaknetHarness::new(config, "lo");
    let _ = drive_quic(
        &mut harness,
        &mut |payload| Some(payload.to_vec()),
        1,
        100,
        5,
    );
    harness.advance(1000);
    harness.trigger_transport_lost();
    harness.advance(1000);
    harness.recovery_transient_failure();
    harness.advance(2000);
    harness.recovery_transient_failure();
    assert_eq!(harness.state(), SessionState::TransportLost);
    // The lease deadline never moved while the network was down.
    assert_eq!(harness.lease_deadline(), Some(30_000));
    // Past the deadline, any guarded operation fails closed.
    harness.advance(27_000);
    assert_eq!(harness.now_ms, 31_100);
    let late = encode_input(1, 2, 888);
    assert_eq!(harness.submit_raw(&late), Err("LEASE_EXPIRED"));
    assert_eq!(harness.state(), SessionState::Closed);
    assert_eq!(harness.executed.len(), 1);
}

// ---------------------------------------------------------------------------
// Recovery controller: backoff schedule + permanent rejection
// (model-only, transport-agnostic — identical on TCP and QUIC)
// ---------------------------------------------------------------------------

#[test]
fn e8q_w9c_recovery_backoff_is_1s_2s_4s_then_closed() {
    let mut controller = RecoveryController::new([2u8; 16], 1, 30_000);
    controller.queue_unconfirmed();
    controller.transport_lost(0);
    assert_eq!(controller.state(), SessionState::TransportLost);
    assert_eq!(controller.next_backoff_ms(), Some(1_000));
    controller.start_recovery().unwrap();
    assert_eq!(
        controller.reauth_transient_failure(),
        RecoveryAction::RetryAfterMs(1_000)
    );
    assert_eq!(controller.next_backoff_ms(), Some(2_000));
    controller.start_recovery().unwrap();
    assert_eq!(
        controller.reauth_transient_failure(),
        RecoveryAction::RetryAfterMs(2_000)
    );
    assert_eq!(controller.next_backoff_ms(), Some(4_000));
    controller.start_recovery().unwrap();
    assert_eq!(
        controller.reauth_transient_failure(),
        RecoveryAction::Closed(RecoveryCloseReason::AttemptsExhausted)
    );
    assert_eq!(controller.state(), SessionState::Closed);
    assert_eq!(controller.attempts(), 3);
    assert_eq!(controller.next_backoff_ms(), None);
    assert_eq!(controller.dropped_unconfirmed_total(), 1);
    assert!(controller.unconfirmed_replay_list().is_empty());
}

#[test]
fn e8q_w9d_permanent_rejection_closes_at_once_without_retry() {
    let mut controller = RecoveryController::new([2u8; 16], 1, 30_000);
    controller.transport_lost(0);
    controller.start_recovery().unwrap();
    assert_eq!(
        controller.reauth_permanent_rejection(RevocationReason::AdminRevoked),
        RecoveryAction::Closed(RecoveryCloseReason::PermanentRejection(
            RevocationReason::AdminRevoked
        ))
    );
    assert_eq!(controller.state(), SessionState::Closed);
    assert_eq!(
        controller.attempts(),
        0,
        "permanent rejection burns no attempt"
    );
    assert!(controller.start_recovery().is_err());
}

// ---------------------------------------------------------------------------
// E8-Q-W10 UDP 不通
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_w10_udp_blocked_datagrams_drop_control_channel_unaffected() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    // Boundary, read carefully: this proves the APPLICATION-level
    // datagram kind is independent of the reliable control channel
    // on an ESTABLISHED QUIC connection. It does NOT prove the
    // control channel survives UDP loss — over QUIC the control
    // channel rides UDP itself, so a UDP blackhole kills it too
    // (W10b proves that, fail-closed). Sprint 03's "control channel
    // does not depend on UDP" held for the TCP experiment channel
    // only and must not be cited for QUIC.
    let config = WeaknetConfig::new(0, 0, 0, 0, 0)
        .unwrap()
        .with_udp_blocked()
        .with_seed(5);
    let (mut harness, server, mut conn) = setup(&rt, config, Some(Duration::from_secs(2)));
    for _ in 0..10 {
        harness
            .channel
            .send(vec![0xAA], ChannelKind::Datagram, harness.now_ms);
    }
    assert_eq!(harness.channel.stats().dropped_udp_blocked, 10);
    assert_eq!(harness.channel.stats().delivered, 0);
    // The reliable control channel on the same QUIC connection is
    // unaffected: its frames echo through QUIC and execute.
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn), 5, 10, 5);
    assert_executed_exactly_once(&harness, 5);
    assert_eq!(harness.state(), SessionState::InputReady);
    assert_eq!(
        server.report.lock().unwrap().frames_echoed,
        5,
        "all 5 control frames must have echoed through real QUIC"
    );
    server.close();
}

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_w10b_udp_blackhole_quic_cannot_connect_no_input_executes() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    // A real UDP socket that never reads and never replies: packets
    // go in and nothing comes back (mirrors
    // `tests/s03_quic.rs::handshake_timeout_blackhole`). Over QUIC
    // there is no non-UDP control channel to fall back to, so a UDP
    // blackhole means no connection, no session, no input — the
    // fail-closed half of W10.
    let blackhole = UdpSocket::bind(loopback()).expect("blackhole bind");
    let blackhole_addr = blackhole.local_addr().expect("blackhole addr");
    let tls = TestTls::generate().expect("test cert generation");
    let client = rt
        .block_on(async { QuicEndpoint::client(loopback(), &tls, None) })
        .expect("client bind");
    let started = Instant::now();
    let err = rt
        .block_on(client.connect(blackhole_addr, Duration::from_secs(2)))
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

// ---------------------------------------------------------------------------
// E8-Q-W11 网络接口切换 / E8-Q-W12 连接迁移
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_w11_interface_switch_new_quic_connection_requires_reauth() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    let config = WeaknetConfig::new(0, 500, 0, 0, 0).unwrap().with_seed(4);
    let (mut harness, server, mut conn) = setup(&rt, config, Some(Duration::from_secs(2)));
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn), 5, 600, 5);
    assert_executed_exactly_once(&harness, 5);
    // Two frames are still in flight on the old interface.
    harness.send_input();
    harness.send_input();
    assert_eq!(harness.channel.pending(), 2);
    // Real interface switch: the old QUIC connection is closed, and
    // a new one is opened from a NEW client endpoint (new local UDP
    // port). The server must observe the old connection's graceful
    // close — no silent reuse of the old path.
    let old_client_addr = server.client_local_addr();
    conn.close();
    assert!(
        server.wait_for_termination("ApplicationClosed", Duration::from_secs(5)),
        "server must observe the old connection close; terminations: {:?}",
        server.report.lock().unwrap().terminations
    );
    let (new_ep, mut conn2) = server.connect_new_endpoint(Some(Duration::from_secs(2)));
    let new_client_addr = new_ep.local_addr().expect("new endpoint addr");
    assert_ne!(
        new_client_addr, old_client_addr,
        "the new interface must have a different local address"
    );
    // Session level: the old path dies with the switch.
    let old_path = harness.switch_interface(WeaknetConfig::default(), "lo:1");
    assert_eq!(
        old_path.len(),
        2,
        "both in-flight frames die with the old path"
    );
    assert_eq!(harness.interface_id, "lo:1");
    assert_eq!(harness.state(), SessionState::TransportLost);
    // A late frame from the old path is rejected, never executed.
    let late = old_path.into_iter().next().expect("one old-path frame");
    assert_eq!(harness.submit_raw(&late), Err("INPUT_NOT_READY"));
    harness.recover_to_input_ready();
    assert_eq!(harness.generation(), 2);
    assert_eq!(
        harness.submit_raw(&encode_input(1, 6, 31337)),
        Err("SEQUENCE_VIOLATION")
    );
    // The new path works with the new generation, over the new QUIC
    // connection.
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn2), 3, 10, 5);
    assert_eq!(&harness.executed[5..], &[1, 2, 3]);
    drop(new_ep);
    server.close();
}

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_w12_connection_migration_same_quic_connection_survives_rebind() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    let config = WeaknetConfig::new(0, 500, 0, 0, 0).unwrap().with_seed(4);
    let (mut harness, server, mut conn) = setup(&rt, config, Some(Duration::from_secs(2)));
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn), 5, 600, 5);
    assert_executed_exactly_once(&harness, 5);
    // One frame is in flight on the old peer path when the client
    // migrates (local address change).
    harness.send_input(); // seq 6, generation 1, due at now+500
    assert_eq!(harness.channel.pending(), 1);
    // REAL QUIC migration (not a reconnect): rebind the client
    // endpoint to a new UDP socket. The SAME connection must survive
    // — no new handshake — and the server must observe the new
    // remote address on that connection. quinn-proto accepts
    // migration by default (`ServerConfig.migration` is `true`).
    let old_client_addr = server.client_local_addr();
    let new_client_addr = server.rebind_client();
    assert_ne!(
        new_client_addr, old_client_addr,
        "rebind must change the local address"
    );
    assert_eq!(server.client_local_addr(), new_client_addr);
    // A wire probe on the EXISTING connection/stream proves the
    // migrated path carries bytes (path validation is quinn's job).
    conn.probe(b"e8-w12-migration-probe");
    {
        let rep = server.report.lock().unwrap();
        assert!(
            rep.observed_remotes.contains(&old_client_addr),
            "server must have seen the old address: {:?}",
            rep.observed_remotes
        );
        assert!(
            rep.observed_remotes.contains(&new_client_addr),
            "server must have seen the migrated address: {:?}",
            rep.observed_remotes
        );
    }
    // Session level: the migration still forces TransportLost +
    // re-authentication — a surviving QUIC connection does not
    // silently carry the old generation forward (ADR-007 §2.3).
    harness.log(&format!(
        "PEER-MIGRATION old={old_client_addr} new={new_client_addr}"
    ));
    let old_path = harness.switch_interface(WeaknetConfig::default(), "lo");
    assert_eq!(old_path.len(), 1);
    assert_eq!(harness.state(), SessionState::TransportLost);
    harness.recover_to_input_ready();
    assert_eq!(harness.generation(), 2);
    // The migrated-away frame arrives late on the old path: rejected.
    let late = old_path.into_iter().next().expect("one old-path frame");
    assert_eq!(harness.submit_raw(&late), Err("SEQUENCE_VIOLATION"));
    assert_eq!(harness.executed.len(), 5);
    // The new path works with the new generation, sequences from 1 —
    // over the SAME (migrated) QUIC connection, no reconnect.
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn), 4, 10, 5);
    assert_eq!(&harness.executed[5..], &[1, 2, 3, 4]);
    server.close();
}

// ---------------------------------------------------------------------------
// Cross-cutting: stale input after loss, Closed never revives
// (live inputs cross the QUIC wire; the terminal-state rules are
// transport-agnostic)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_stale_input_after_loss_is_never_executed() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    let (mut harness, server, mut conn) =
        setup(&rt, WeaknetConfig::default(), Some(Duration::from_secs(2)));
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn), 3, 10, 5);
    assert!(harness.session.press_logical_key());
    assert!(harness.session.queue_unconfirmed_input());
    harness.trigger_transport_lost();
    assert!(!harness.session.logical_keys_held());
    assert_eq!(harness.session.dropped_unconfirmed_total(), 1);
    // Stale frame while lost: input capability is dead.
    let stale = encode_input(1, 4, 5150);
    assert_eq!(harness.submit_raw(&stale), Err("INPUT_NOT_READY"));
    harness.recover_to_input_ready();
    // Same stale frame after recovery: wrong generation now.
    assert_eq!(harness.submit_raw(&stale), Err("SEQUENCE_VIOLATION"));
    assert_eq!(harness.executed, vec![1, 2, 3]);
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn), 2, 10, 5);
    assert_eq!(&harness.executed[3..], &[1, 2]);
    server.close();
}

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_closed_session_never_revives() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    let (mut harness, server, mut conn) =
        setup(&rt, WeaknetConfig::default(), Some(Duration::from_secs(2)));
    let _ = drive_quic(&mut harness, &mut wire_for(&mut conn), 1, 10, 5);
    let id_before = harness.session.session_id();
    harness
        .session
        .apply(SessionEvent::ClosedByUser)
        .expect("close by user");
    assert_eq!(harness.state(), SessionState::Closed);
    assert!(!harness.session.logical_keys_held());
    assert!(harness
        .session
        .apply(SessionEvent::ConnectRequested)
        .is_err());
    assert!(harness
        .session
        .apply(SessionEvent::AuthorizationApproved)
        .is_err());
    assert_eq!(
        harness.session.apply(SessionEvent::ClosedByUser),
        Ok(SessionState::Closed),
        "closing twice stays Closed"
    );
    let dead = encode_input(1, 2, 606);
    assert_eq!(harness.submit_raw(&dead), Err("SESSION_EXPIRED"));
    assert_eq!(harness.executed.len(), 1);
    let fresh = harness.session.reopen_after_closed().expect("fresh reopen");
    assert_ne!(fresh.session_id(), id_before);
    assert_eq!(fresh.generation(), 1);
    assert_eq!(fresh.lease_deadline(), None);
    assert!(!fresh.has_authorization());
    server.close();
}

// ---------------------------------------------------------------------------
// Real QUIC round-trip: the same frames through real 127.0.0.1 QUIC
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires UDP loopback (NOT_RUN by default); CI: QFCORE_REQUIRE_UDP=1 cargo test -- --include-ignored"]
fn e8q_real_quic_roundtrip_loss_matches_injected_rate() {
    let _serial = serial_guard();
    let rt = runtime();
    require_udp!(rt);
    let config = WeaknetConfig::new(20, 20, 0, 0, 0).unwrap().with_seed(42);
    let mut channel = FaultChannel::new(config);
    let total = 100u64;
    // Send all frames through the fault channel (virtual time).
    for seq in 1..=total {
        channel.send(
            encode_input(1, seq, u128::from(seq)),
            ChannelKind::ReliableControl,
            0,
        );
    }
    channel.poll(0);
    let delivered = channel.poll(25);
    let stats = channel.stats();
    assert_loss_near(stats.measured_loss_percent(), 20.0, 6.0);
    assert_eq!(delivered.len() as u64, stats.delivered);

    // Move exactly the delivered frames through real QUIC echo, in
    // channel delivery order.
    let tls = TestTls::generate().expect("test cert generation");
    let server = EchoServer::start(rt.handle(), tls, Some(Duration::from_secs(2)));
    let mut conn = server.connect();
    let mut received: Vec<u64> = Vec::new();
    for (payload, _, _, _) in &delivered {
        let echoed = conn
            .roundtrip(payload)
            .expect("QUIC echo must deliver every channel-delivered frame");
        let (_, seq, _) = decode_input(&echoed).expect("payload decodes");
        received.push(seq);
    }
    // QUIC stream order == channel delivery order; payloads intact;
    // no duplicates; every delivered frame arrived exactly once.
    let expected: Vec<u64> = delivered
        .iter()
        .map(|(payload, _, _, _)| decode_input(payload).expect("payload decodes").1)
        .collect();
    assert_eq!(received, expected);
    assert!(received.windows(2).all(|w| w[0] < w[1]));
    assert!((70..=90).contains(&received.len()));
    server.close();
}

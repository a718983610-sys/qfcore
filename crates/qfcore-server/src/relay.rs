//! session, per channel (desktop/input/file, both directions).
//!
//! The relay is *terminating*: the server holds one session to the
//! controller and one to the agent and forwards QFCT messages
//! (tag + payload) between them, applying QoS rate limiting
//! (P1-02). Sequence numbers are per-hop; end-to-end
//! ordering/integrity for desktop frames rides inside QFCT
//! `DESKTOP_FRAME`, input ordering inside `INPUT_EVENT`, file
//! integrity inside manifests/hashes.
//!
//! QoS classes (per session, both directions share one bucket, so
//! sessions are isolated from each other — per-session fairness):
//! - **Priority** (input; control is server-terminated, never
//!   relayed): its own reserved pool, never waits on bulk debt, so
//!   input latency stays bounded while a file transfer saturates
//!   the session. Capped at 1/8 of the session rate (floor
//!   32 KiB/s) so a flooding input channel cannot starve bulk.
//! - **Media** (desktop): guaranteed 5/8 of the session rate.
//! - **File**: guaranteed 3/8 of the session rate; a full-speed
//!   transfer can therefore never starve input or media.
//!
//! Unused guaranteed share is not lent across classes: the
//! guarantee is the point, and the default session rate
//! (25 MB/s) leaves file transfer ample headroom.
//!
//! Above the per-session buckets sits one global bucket shared
//! by every session (C-13): aggregate relay bandwidth is capped
//! (default 100 MB/s, config `global_bandwidth_bytes_per_sec`)
//! so many sessions cannot saturate the host link without
//! bound. QoS charges payload plus per-message wire overhead
//! (`budget::QOS_WIRE_OVERHEAD_BYTES`), so floods of tiny
//! messages no longer ride free.
//!
//! TODO(relay-contract): the frozen design calls for a transparent
//! (end-to-end encrypted) relay; this terminating relay is the
//! bring-up implementation and is registered for the final ruling.
//! It must not be described as end-to-end encrypted.

use qfcore_protocol::sync::MutexExt as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

use qfcore_session::{ChannelKind, ChannelReceiver, ChannelSender};

use crate::transparent::{relay_accepts, RelayMode};
use tokio::sync::watch;

/// QoS class of a relayed channel.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum QosClass {
    Priority,
    Media,
    File,
}

impl QosClass {
    pub fn of(kind: ChannelKind) -> Self {
        match kind {
            ChannelKind::Control | ChannelKind::Input => QosClass::Priority,
            ChannelKind::Desktop => QosClass::Media,
            ChannelKind::File => QosClass::File,
        }
    }

    fn index(self) -> usize {
        match self {
            QosClass::Priority => 0,
            QosClass::Media => 1,
            QosClass::File => 2,
        }
    }
}

/// Per-class relay counters (observability + QoS test evidence).
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
pub struct QosStatsSnapshot {
    pub bytes: [u64; 3],
    pub waits: [u64; 3],
    pub wait_ms: [u64; 3],
}

struct BucketState {
    tokens: [f64; 3],
    last: Instant,
}

/// Priority-aware token bucket shared by all relay directions of
/// one session. `None` rate = unlimited (QoS classes still counted).
pub struct TokenBucket {
    /// Per-class refill rate, bytes/second (0 = unlimited).
    rates: [f64; 3],
    state: StdMutex<BucketState>,
    bytes: [AtomicU64; 3],
    waits: [AtomicU64; 3],
    wait_ms: [AtomicU64; 3],
    /// Global aggregate bucket charged in addition to this
    /// session bucket (C-13); `None` on the global bucket itself
    /// and in unit tests.
    parent: Option<Arc<TokenBucket>>,
    /// Single-pool mode (the global bucket): every class charges
    /// pool 0 at the aggregate rate.
    single_pool: bool,
}

impl TokenBucket {
    pub fn new(bytes_per_sec: Option<u64>) -> Self {
        let rates = match bytes_per_sec {
            None | Some(0) => [0.0; 3],
            Some(rate) => {
                let rate = rate as f64;
                [
                    (rate / 8.0).max(32.0 * 1024.0),
                    rate * 5.0 / 8.0,
                    rate * 3.0 / 8.0,
                ]
            }
        };
        Self {
            state: StdMutex::new(BucketState {
                // Start each pool with one second of burst.
                tokens: rates,
                last: Instant::now(),
            }),
            rates,
            bytes: Default::default(),
            waits: Default::default(),
            wait_ms: Default::default(),
            parent: None,
            single_pool: false,
        }
    }

    /// The global aggregate bucket (C-13): one pool for all
    /// classes/sessions. `None`/0 = unlimited.
    pub fn new_global(bytes_per_sec: Option<u64>) -> Self {
        let rate = match bytes_per_sec {
            None | Some(0) => 0.0,
            Some(rate) => rate as f64,
        };
        Self {
            state: StdMutex::new(BucketState {
                tokens: [rate, 0.0, 0.0],
                last: Instant::now(),
            }),
            rates: [rate, 0.0, 0.0],
            bytes: Default::default(),
            waits: Default::default(),
            wait_ms: Default::default(),
            parent: None,
            single_pool: true,
        }
    }

    /// Attach the global bucket charged after this session
    /// bucket on every acquire (C-13).
    pub fn with_parent(mut self, parent: Arc<TokenBucket>) -> Self {
        self.parent = Some(parent);
        self
    }

    pub fn stats(&self) -> QosStatsSnapshot {
        let load = |a: &[AtomicU64; 3]| {
            [
                a[0].load(Ordering::Relaxed),
                a[1].load(Ordering::Relaxed),
                a[2].load(Ordering::Relaxed),
            ]
        };
        QosStatsSnapshot {
            bytes: load(&self.bytes),
            waits: load(&self.waits),
            wait_ms: load(&self.wait_ms),
        }
    }

    /// Wait until `bytes` of `class` traffic may pass. A class only
    /// ever waits on its own pool: bulk (media/file) debt can never
    /// delay priority (input) traffic.
    pub async fn acquire(&self, class: QosClass, bytes: usize) {
        // Charge the global aggregate first (C-13) so a session
        // cannot spend its own burst while the host link is
        // already saturated by other sessions. The parent is the
        // global bucket (no parent of its own by construction),
        // so this is a direct call — no boxed future allocation
        // per relayed message.
        if let Some(parent) = &self.parent {
            debug_assert!(parent.parent.is_none(), "relay bucket chain deeper than 2");
            parent.acquire_local(class, bytes).await;
        }
        self.acquire_local(class, bytes).await;
    }

    async fn acquire_local(&self, class: QosClass, bytes: usize) {
        let index = if self.single_pool { 0 } else { class.index() };
        self.bytes[index].fetch_add(bytes as u64, Ordering::Relaxed);
        let rate = self.rates[index];
        if rate <= 0.0 {
            return;
        }
        let wait = {
            let mut state = self.state.lock_recover();
            let now = Instant::now();
            let elapsed = now.duration_since(state.last).as_secs_f64();
            state.last = now;
            for (tokens, refill) in state.tokens.iter_mut().zip(self.rates) {
                if refill > 0.0 {
                    *tokens = (*tokens + elapsed * refill).min(refill);
                }
            }
            state.tokens[index] -= bytes as f64;
            if state.tokens[index] < 0.0 {
                Duration::from_secs_f64(-state.tokens[index] / rate)
            } else {
                Duration::ZERO
            }
        };
        if !wait.is_zero() {
            self.waits[index].fetch_add(1, Ordering::Relaxed);
            self.wait_ms[index].fetch_add(wait.as_millis() as u64, Ordering::Relaxed);
            tokio::time::sleep(wait).await;
        }
    }
}

/// Why [`relay_direction`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayOutcome {
    /// The receiving side closed its channel (that peer ended
    /// the direction).
    RecvClosed,
    /// Sending to the far peer failed (that peer's transport is
    /// gone, even though this direction's receiver is fine).
    /// Controller disappearance surfaces this way on the
    /// agent-to-controller direction, so the supervisor must not
    /// read it as an agent-initiated close.
    SendFailed,
    /// The session cancel fired; a close/parking decision was
    /// already taken elsewhere and must not be overridden.
    Cancelled,
    /// Transparent mode saw plaintext it must not forward. The
    /// caller closes the session with an explicit reason; the
    /// bytes are not silently discarded while the session stays up.
    ModeMismatch,
}

/// Pre-seal desktop frames the transparent relay may drop before
/// treating further plaintext as a mode mismatch. The agent can
/// emit frames during key exchange (30 fps); the budget covers a
/// slow exchange without forwarding any of them. One forwarded
/// envelope ends the budget: later plaintext is immediate.
pub(crate) const DESKTOP_PLAINTEXT_STARTUP_BUDGET: u32 = 300;

/// Forward messages from `recv` to `send` until the channel closes,
/// the send fails, `cancel` flips true, or transparent mode rejects
/// a mismatched payload. Returns the receiver so the caller can
/// drain and return it to its pool for the next session on the same
/// connection, plus forwarded byte count and why the direction stopped.
///
/// Backpressure: reliable channels await send capacity; the desktop
/// channel's bounded lossy queue drops oldest frames instead.
/// Rate limiting is per QoS class of `kind` (see module docs).
pub async fn relay_direction(
    mut recv: ChannelReceiver,
    send: ChannelSender,
    bucket: Arc<TokenBucket>,
    kind: ChannelKind,
    mode: RelayMode,
    mut cancel: watch::Receiver<bool>,
) -> (ChannelReceiver, u64, RelayOutcome) {
    recv.set_validate_tags(mode != RelayMode::Transparent);
    let class = QosClass::of(kind);
    let mut forwarded: u64 = 0;
    let mut saw_envelope = false;
    let mut plaintext_drops: u32 = 0;
    loop {
        if *cancel.borrow() {
            return (recv, forwarded, RelayOutcome::Cancelled);
        }
        let message = tokio::select! {
            _ = cancel.changed() => return (recv, forwarded, RelayOutcome::Cancelled),
            result = recv.recv() => match result {
                Ok(Some(message)) => message,
                _ => return (recv, forwarded, RelayOutcome::RecvClosed),
            },
        };
        // Transparent mode: forward ciphertext verbatim. Plaintext
        // is never forwarded. Reliable channels reject it at once.
        // Desktop may drop a bounded startup burst (pre-seal frames);
        // past that, or after any envelope, the direction stops so
        // the session is closed explicitly instead of black-holing.
        if mode == RelayMode::Transparent && !relay_accepts(kind, &message.payload) {
            let startup_drop = kind.is_lossy()
                && !saw_envelope
                && plaintext_drops < DESKTOP_PLAINTEXT_STARTUP_BUDGET;
            if startup_drop {
                plaintext_drops += 1;
                continue;
            }
            return (recv, forwarded, RelayOutcome::ModeMismatch);
        }
        if mode == RelayMode::Transparent {
            saw_envelope = true;
        }
        tokio::select! {
            biased;
            _ = cancel.changed() => return (recv, forwarded, RelayOutcome::Cancelled),
            // C-13: charge wire overhead too, not payload only.
            _ = bucket.acquire(
                class,
                message.payload.len() + qfcore_protocol::budget::QOS_WIRE_OVERHEAD_BYTES,
            ) => {}
        }
        if *cancel.borrow() {
            return (recv, forwarded, RelayOutcome::Cancelled);
        }
        let bytes = message.payload.len() as u64;
        let send_result = tokio::select! {
            _ = cancel.changed() => return (recv, forwarded, RelayOutcome::Cancelled),
            result = send.send(message.tag, message.payload) => result,
        };
        if send_result.is_err() {
            return (recv, forwarded, RelayOutcome::SendFailed);
        }
        forwarded += bytes;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qfcore_session::{Session, SessionConfig};

    #[tokio::test]
    async fn priority_never_waits_on_bulk_debt() {
        // 64 KiB/s session: file pool 24 KiB/s, priority floor 32 KiB/s.
        let bucket = TokenBucket::new(Some(64 * 1024));
        // Saturate file pool into deep debt (concurrent acquires).
        let bucket = Arc::new(bucket);
        let mut flood = Vec::new();
        for _ in 0..8 {
            let b = Arc::clone(&bucket);
            flood.push(tokio::spawn(async move {
                b.acquire(QosClass::File, 32 * 1024).await;
            }));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let start = Instant::now();
        bucket.acquire(QosClass::Priority, 128).await;
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "input waited {:?} behind file debt",
            start.elapsed()
        );
        let stats = bucket.stats();
        assert_eq!(stats.waits[QosClass::Priority.index()], 0);
        assert!(stats.waits[QosClass::File.index()] > 0);
        for task in flood {
            task.abort();
        }
    }

    #[tokio::test]
    async fn input_delivered_while_file_saturates_relay() {
        // controller --relay--> agent over memory sessions.
        let (controller, relay_in) = Session::pair_memory(SessionConfig::default());
        let (relay_out, agent) = Session::pair_memory(SessionConfig::default());
        let bucket = Arc::new(TokenBucket::new(Some(64 * 1024)));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let mut agent_file = agent.take_receiver(ChannelKind::File).unwrap();
        let mut agent_input = agent.take_receiver(ChannelKind::Input).unwrap();
        for kind in [ChannelKind::File, ChannelKind::Input] {
            tokio::spawn(relay_direction(
                relay_in.take_receiver(kind).unwrap(),
                relay_out.sender(kind),
                Arc::clone(&bucket),
                kind,
                RelayMode::TerminatingDevCandidate,
                cancel_rx.clone(),
            ));
        }
        // Flood file: 8 x 32 KiB at a 24 KiB/s file pool takes ~10 s
        // to drain; input must still land promptly.
        let file_send = controller.sender(ChannelKind::File);
        tokio::spawn(async move {
            for _ in 0..8 {
                let _ = file_send
                    .send_qfct({
                        let mut w = qfcore_session::wire::Writer::new(17);
                        let payload = vec![1u8; 32 * 1024 - 10];
                        w.bytes(&payload);
                        w.finish()
                    })
                    .await;
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let start = Instant::now();
        controller
            .sender(ChannelKind::Input)
            .send_qfct({
                let mut w = qfcore_session::wire::Writer::new(11);
                w.bytes(&[2u8; 54]);
                w.finish()
            })
            .await
            .unwrap();
        let msg = tokio::time::timeout(Duration::from_secs(2), agent_input.recv())
            .await
            .expect("input within 2 s under file flood")
            .unwrap()
            .expect("input message");
        assert_eq!(msg.tag, 11);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "input latency {:?} under file flood",
            start.elapsed()
        );
        // File traffic is progressing, just rate-limited.
        let first = tokio::time::timeout(Duration::from_secs(2), agent_file.recv())
            .await
            .expect("first file chunk within 2 s")
            .unwrap()
            .expect("file message");
        assert_eq!(first.payload.len(), 32 * 1024);
        let stats = bucket.stats();
        assert!(stats.bytes[QosClass::File.index()] >= 32 * 1024);
        assert_eq!(stats.waits[QosClass::Priority.index()], 0);
    }

    #[test]
    fn qos_class_ordering() {
        assert_eq!(QosClass::of(ChannelKind::Control), QosClass::Priority);
        assert_eq!(QosClass::of(ChannelKind::Input), QosClass::Priority);
        assert_eq!(QosClass::of(ChannelKind::Desktop), QosClass::Media);
        assert_eq!(QosClass::of(ChannelKind::File), QosClass::File);
        assert!(ChannelKind::Control.qos_priority() > ChannelKind::Input.qos_priority());
        assert!(ChannelKind::Input.qos_priority() > ChannelKind::Desktop.qos_priority());
        assert!(ChannelKind::Desktop.qos_priority() > ChannelKind::File.qos_priority());
    }

    #[tokio::test]
    async fn cancel_interrupts_bandwidth_wait_and_returns_receiver() {
        let (source, relay_source) = Session::pair_memory(SessionConfig::default());
        let (relay_dest, dest) = Session::pair_memory(SessionConfig::default());
        let recv = relay_source.take_receiver(ChannelKind::File).unwrap();
        let send = relay_dest.sender(ChannelKind::File);
        let bucket = Arc::new(TokenBucket::new(Some(1)));
        let (cancel, cancel_rx) = watch::channel(false);
        source
            .sender(ChannelKind::File)
            .send_qfct({
                let mut w = qfcore_session::wire::Writer::new(17);
                w.bytes(&[7u8; 90]);
                w.finish()
            })
            .await
            .unwrap();
        let task = tokio::spawn(relay_direction(
            recv,
            send,
            Arc::clone(&bucket),
            ChannelKind::File,
            RelayMode::TerminatingDevCandidate,
            cancel_rx,
        ));

        // Wait until the relay is actually inside its ~99 second
        // bandwidth wait, rather than racing cancellation with recv.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if bucket.state.lock_recover().tokens[QosClass::File.index()] < 0.0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("relay entered bandwidth wait");
        cancel.send(true).unwrap();
        let (mut recv, forwarded, outcome) = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("cancellation must interrupt the wait")
            .expect("relay task");
        assert_eq!(outcome, RelayOutcome::Cancelled);
        assert_eq!(forwarded, 0);
        assert!(!recv.is_ended(), "receiver remains available for pooling");
        assert_eq!(dest.stats(ChannelKind::File).messages_received, 0);

        source
            .sender(ChannelKind::File)
            .send_qfct({
                let mut w = qfcore_session::wire::Writer::new(17);
                w.bytes(b"next");
                w.finish()
            })
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), recv.recv())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .payload,
            {
                let mut w = qfcore_session::wire::Writer::new(17);
                w.bytes(b"next");
                w.finish()
            }
        );
        source.close();
        relay_source.close();
        relay_dest.close();
        dest.close();
    }
    #[tokio::test]
    async fn transparent_relay_forwards_ciphertext_drops_plaintext() {
        use crate::transparent::{Direction, EndpointKeys};
        let (controller, relay_in) = Session::pair_memory(SessionConfig::default());
        let (relay_out, agent) = Session::pair_memory(SessionConfig::default());
        let bucket = Arc::new(TokenBucket::new(None));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let mut agent_desktop = agent.take_receiver(ChannelKind::Desktop).unwrap();
        agent_desktop.set_validate_tags(false); // ciphertext endpoint; opened payload validated in prod
        tokio::spawn(relay_direction(
            relay_in.take_receiver(ChannelKind::Desktop).unwrap(),
            relay_out.sender(ChannelKind::Desktop),
            bucket,
            ChannelKind::Desktop,
            RelayMode::Transparent,
            cancel_rx,
        ));
        let session = [9u8; 16];
        let a = EndpointKeys::generate().unwrap();
        let b = EndpointKeys::generate().unwrap();
        let (a_pub, b_pub) = (a.public_key.clone(), b.public_key.clone());
        let mut seal = a
            .into_cipher(
                &b_pub,
                &session,
                ChannelKind::Desktop,
                Direction::ControllerToAgent,
            )
            .unwrap();
        let mut open = b
            .into_cipher(
                &a_pub,
                &session,
                ChannelKind::Desktop,
                Direction::AgentToController,
            )
            .unwrap();
        let send = controller.sender(ChannelKind::Desktop);
        // Plaintext must be dropped by the transparent gate.
        send.send(26, b"plaintext-frame".to_vec()).await.unwrap();
        let envelope = seal.seal(&{
            let mut w = qfcore_session::wire::Writer::new(26);
            w.u64(1);
            w.finish()
        });
        send.send(26, envelope.clone()).await.unwrap();
        let msg = tokio::time::timeout(Duration::from_secs(2), agent_desktop.recv())
            .await
            .expect("envelope within 2 s")
            .unwrap()
            .expect("envelope message");
        // Byte-identical ciphertext: relay neither read nor rewrote it.
        assert_eq!(msg.payload, envelope);
        assert_eq!(
            qfcore_session::wire::message_type(&open.open(&msg.payload).unwrap()),
            Some(26)
        );
    }

    #[tokio::test]
    async fn transparent_relay_rejects_reliable_plaintext() {
        let (controller, relay_in) = Session::pair_memory(SessionConfig::default());
        let (relay_out, _agent) = Session::pair_memory(SessionConfig::default());
        let bucket = Arc::new(TokenBucket::new(None));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        controller
            .sender(ChannelKind::Input)
            .send(200, b"plaintext-input".to_vec())
            .await
            .unwrap();
        let (_recv, forwarded, outcome) = relay_direction(
            relay_in.take_receiver(ChannelKind::Input).unwrap(),
            relay_out.sender(ChannelKind::Input),
            bucket,
            ChannelKind::Input,
            RelayMode::Transparent,
            cancel_rx,
        )
        .await;
        assert_eq!(outcome, RelayOutcome::ModeMismatch);
        assert_eq!(forwarded, 0);
        assert_eq!(relay_out.stats(ChannelKind::Input).messages_received, 0);
    }

    #[tokio::test]
    async fn transparent_relay_rejects_desktop_plaintext_flood() {
        let config = SessionConfig {
            desktop_queue_capacity: (DESKTOP_PLAINTEXT_STARTUP_BUDGET as usize) + 8,
            ..SessionConfig::default()
        };
        let (controller, relay_in) = Session::pair_memory(config);
        let (relay_out, _agent) = Session::pair_memory(SessionConfig::default());
        let bucket = Arc::new(TokenBucket::new(None));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let send = controller.sender(ChannelKind::Desktop);
        for _ in 0..=DESKTOP_PLAINTEXT_STARTUP_BUDGET {
            send.send(200, b"p".to_vec()).await.unwrap();
        }
        let (_recv, forwarded, outcome) = relay_direction(
            relay_in.take_receiver(ChannelKind::Desktop).unwrap(),
            relay_out.sender(ChannelKind::Desktop),
            bucket,
            ChannelKind::Desktop,
            RelayMode::Transparent,
            cancel_rx,
        )
        .await;
        assert_eq!(outcome, RelayOutcome::ModeMismatch);
        assert_eq!(forwarded, 0);
        assert_eq!(relay_out.stats(ChannelKind::Desktop).messages_received, 0);
    }

    #[tokio::test]
    async fn transparent_relay_rejects_plaintext_after_envelope() {
        use crate::transparent::{Direction, EndpointKeys};
        let (controller, relay_in) = Session::pair_memory(SessionConfig::default());
        let (relay_out, agent) = Session::pair_memory(SessionConfig::default());
        let bucket = Arc::new(TokenBucket::new(None));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let mut agent_desktop = agent.take_receiver(ChannelKind::Desktop).unwrap();
        agent_desktop.set_validate_tags(false);
        let task = tokio::spawn(relay_direction(
            relay_in.take_receiver(ChannelKind::Desktop).unwrap(),
            relay_out.sender(ChannelKind::Desktop),
            bucket,
            ChannelKind::Desktop,
            RelayMode::Transparent,
            cancel_rx,
        ));
        let session = [3u8; 16];
        let a = EndpointKeys::generate().unwrap();
        let b = EndpointKeys::generate().unwrap();
        let envelope = a
            .into_cipher(
                &b.public_key,
                &session,
                ChannelKind::Desktop,
                Direction::ControllerToAgent,
            )
            .unwrap()
            .seal(b"sealed");
        let send = controller.sender(ChannelKind::Desktop);
        send.send(200, envelope.clone()).await.unwrap();
        let msg = tokio::time::timeout(Duration::from_secs(2), agent_desktop.recv())
            .await
            .expect("envelope forwarded")
            .unwrap()
            .unwrap();
        assert_eq!(msg.payload, envelope);
        send.send(200, b"plaintext-after-seal".to_vec())
            .await
            .unwrap();
        let (_recv, _forwarded, outcome) = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("relay stops after post-seal plaintext")
            .unwrap();
        assert_eq!(outcome, RelayOutcome::ModeMismatch);
    }

    #[tokio::test]
    async fn global_bucket_caps_aggregate_across_sessions_c13() {
        // Two session buckets (unlimited per-session) sharing a
        // 64 KiB/s global bucket: the first spends the 1 s burst,
        // the second session's acquire must wait on the global
        // pool even though its own bucket is unlimited.
        let global = Arc::new(TokenBucket::new_global(Some(64 * 1024)));
        let a = TokenBucket::new(None).with_parent(Arc::clone(&global));
        let b = TokenBucket::new(None).with_parent(Arc::clone(&global));
        a.acquire(QosClass::File, 64 * 1024).await;
        let start = Instant::now();
        b.acquire(QosClass::Media, 32 * 1024).await;
        assert!(
            start.elapsed() >= Duration::from_millis(400),
            "second session not throttled by global bucket: {:?}",
            start.elapsed()
        );
        // Global stats count both sessions, all classes in pool 0.
        assert_eq!(global.stats().bytes[0], 96 * 1024);
    }

    #[tokio::test]
    async fn qos_charges_wire_overhead_not_payload_only_c13() {
        let (controller, relay_in) = Session::pair_memory(SessionConfig::default());
        let (relay_out, agent) = Session::pair_memory(SessionConfig::default());
        let bucket = Arc::new(TokenBucket::new(None));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let mut agent_input = agent.take_receiver(ChannelKind::Input).unwrap();
        tokio::spawn(relay_direction(
            relay_in.take_receiver(ChannelKind::Input).unwrap(),
            relay_out.sender(ChannelKind::Input),
            Arc::clone(&bucket),
            ChannelKind::Input,
            RelayMode::TerminatingDevCandidate,
            cancel_rx,
        ));
        let mut w = qfcore_session::wire::Writer::new(11);
        w.bytes(&[7u8; 100]);
        let payload = w.finish();
        controller
            .sender(ChannelKind::Input)
            .send(11, payload.clone())
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), agent_input.recv())
            .await
            .expect("relayed")
            .unwrap()
            .expect("message");
        assert_eq!(
            bucket.stats().bytes[QosClass::Priority.index()],
            (payload.len() + qfcore_protocol::budget::QOS_WIRE_OVERHEAD_BYTES) as u64
        );
    }
}

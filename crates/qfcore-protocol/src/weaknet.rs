//! Sprint 03 E8: weak-network simulation tool + scenario matrix.
//!
//! The sandbox has no `CAP_NET_ADMIN`: `tc qdisc … netem` on `lo`
//! fails with `RTNETLINK answers: Operation not permitted` (verified
//! 2026-11-22), so kernel-level impairment is unavailable here. This
//! module is therefore an **application-layer fault-injection channel**
//! (`FaultChannel`) plus a session harness (`WeaknetHarness`) that
//! drives the real [`Session`] state machine through it.
//!
//! Equivalence boundary (read before citing these results as network
//! evidence):
//! * What is real: loss / delay / jitter / reorder / blackout are
//!   applied to real numbered input frames; the receiver enforces the
//!   production rules — strict `input_seq` continuity, generation
//!   match, nonce replay, lease expiry, 3-attempt recovery with
//!   1 s / 2 s / 4 s backoff — on the real [`Session`] model, and the
//!   loopback-TCP proxy test (`tests/s03_weaknet.rs`) moves the same
//!   frames through real `127.0.0.1` sockets.
//! * What is NOT proven here: kernel/IP behaviour (real packet loss
//!   on a NIC, real UDP non-delivery on a WAN path, real interface
//!   down/up events, real QUIC migration). Interface switch and
//!   connection migration are simulated by swapping the channel
//!   endpoint and re-authenticating; UDP blocking is simulated by
//!   dropping every datagram plus a real-socket blackhole probe.
//! * QUIC: the matrix was re-run on the real QUIC adapter in
//!   Sprint 04 L4 (`crates/qfcore-transport/tests/s04_quic_weaknet.rs`,
//!   E8-Q-W1…W12): every frame the channel delivers crosses a real
//!   QUIC stream (echo round-trip) before it reaches the session.
//!   The damage itself is still application-layer fault injection
//!   above the transport — the same boundary as above — so packet-
//!   level QUIC loss recovery is exercised only implicitly (a QUIC
//!   delivery failure would break the echo byte-equality check).
//!   True path migration (same connection surviving a client
//!   rebind) is proven by E8-Q-W12; interface switch (new
//!   connection) by E8-Q-W11.
//!
//! Determinism: the channel PRNG is a seeded xorshift64star, so every
//! scenario reproduces exactly. The seed is part of the scenario
//! record. Virtual time (`now_ms`) is caller-supplied; no test sleeps
//! except the two real-socket probes, which use bounded timeouts.

use crate::authorization::{AuthorizationSnapshot, Capability};
use crate::{Action, Session, SessionEvent, SessionState};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Why a [`WeaknetConfig`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WeaknetConfigError(pub &'static str);

/// Network-impairment parameters for one [`FaultChannel`].
///
/// All rates are whole percents in `0..=100`. `blackout` is an
/// optional `(start_ms, duration_ms)` window (virtual time) during
/// which every message is dropped. `udp_blocked` drops every
/// [`ChannelKind::Datagram`] message while leaving the reliable
/// control channel alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WeaknetConfig {
    /// Percent of messages dropped by loss (0..=100).
    pub loss_percent: u64,
    /// Base one-way delay applied to every delivered message (ms).
    pub base_delay_ms: u64,
    /// Symmetric jitter: actual delay is uniform in
    /// `[base - jitter, base + jitter]` (clamped at 0).
    pub jitter_ms: u64,
    /// Percent of messages held back by `reorder_delay_ms` so a later
    /// message can overtake them (0..=100).
    pub reorder_percent: u64,
    /// Extra delay for a reordered (held) message (ms).
    pub reorder_delay_ms: u64,
    /// Optional total-blackout window `(start_ms, duration_ms)`.
    pub blackout: Option<(u64, u64)>,
    /// Drop every datagram (models "UDP 不通").
    pub udp_blocked: bool,
    /// Deterministic PRNG seed; part of the scenario record.
    pub seed: u64,
}

impl Default for WeaknetConfig {
    /// Clean direct connection: no loss, no delay, no reorder.
    fn default() -> Self {
        Self {
            loss_percent: 0,
            base_delay_ms: 0,
            jitter_ms: 0,
            reorder_percent: 0,
            reorder_delay_ms: 0,
            blackout: None,
            udp_blocked: false,
            seed: 0x5EED,
        }
    }
}

impl WeaknetConfig {
    /// Validated constructor; rejects out-of-range percents.
    pub fn new(
        loss_percent: u64,
        base_delay_ms: u64,
        jitter_ms: u64,
        reorder_percent: u64,
        reorder_delay_ms: u64,
    ) -> Result<Self, WeaknetConfigError> {
        if loss_percent > 100 {
            return Err(WeaknetConfigError("loss_percent must be 0..=100"));
        }
        if reorder_percent > 100 {
            return Err(WeaknetConfigError("reorder_percent must be 0..=100"));
        }
        Ok(Self {
            loss_percent,
            base_delay_ms,
            jitter_ms,
            reorder_percent,
            reorder_delay_ms,
            blackout: None,
            udp_blocked: false,
            seed: 0x5EED,
        })
    }

    /// Total-blackout window `(start_ms, duration_ms)`.
    pub fn with_blackout(mut self, start_ms: u64, duration_ms: u64) -> Self {
        self.blackout = Some((start_ms, duration_ms));
        self
    }

    /// Drop every datagram (models "UDP 不通").
    pub fn with_udp_blocked(mut self) -> Self {
        self.udp_blocked = true;
        self
    }

    /// Deterministic PRNG seed.
    pub fn with_seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    fn in_blackout(&self, now_ms: u64) -> bool {
        match self.blackout {
            Some((start, duration)) => now_ms >= start && now_ms < start.saturating_add(duration),
            None => false,
        }
    }
}

/// Channel kind. v1 has exactly one input channel — the reliable,
/// ordered control channel. Datagrams exist only so the "UDP 不通"
/// scenario can prove the control channel does not depend on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelKind {
    ReliableControl,
    Datagram,
}

// ---------------------------------------------------------------------------
// Deterministic PRNG (xorshift64star)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    fn new(seed: u64) -> Self {
        // Zero is a fixed point for xorshift; map it to a nonzero state.
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform value in `0..n` (`n > 0`).
    fn next_below(&mut self, n: u64) -> u64 {
        debug_assert!(n > 0);
        self.next_u64() % n
    }

    /// Uniform whole percent in `0..=99`.
    fn roll_100(&mut self) -> u64 {
        self.next_below(100)
    }
}

// ---------------------------------------------------------------------------
// Fault channel
// ---------------------------------------------------------------------------

/// One queued message inside a [`FaultChannel`].
#[derive(Debug, Clone)]
struct Queued {
    channel_seq: u64,
    sent_at_ms: u64,
    deliver_at_ms: u64,
    payload: Vec<u8>,
    kind: ChannelKind,
}

/// Counters for one channel run. Every number is observable evidence.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChannelStats {
    pub sent: u64,
    pub delivered: u64,
    pub dropped_loss: u64,
    pub dropped_blackout: u64,
    pub dropped_udp_blocked: u64,
    /// Messages taken out of the channel by an endpoint swap
    /// (interface switch / migration); never delivered afterwards.
    pub dropped_migration: u64,
    /// Deliveries whose channel sequence is below the highest sequence
    /// already delivered (proof that reorder really happened).
    pub reordered_deliveries: u64,
    /// Total one-way delay observed on delivered messages (ms).
    pub total_delay_ms: u64,
    /// Max one-way delay observed on a delivered message (ms).
    pub max_delay_ms: u64,
}

impl ChannelStats {
    /// Measured loss rate over sent messages (loss drops only;
    /// blackout / UDP-blocked / migration drops are counted apart).
    pub fn measured_loss_percent(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }
        self.dropped_loss as f64 * 100.0 / self.sent as f64
    }

    /// Mean one-way delay over delivered messages (ms).
    pub fn mean_delay_ms(&self) -> f64 {
        if self.delivered == 0 {
            return 0.0;
        }
        self.total_delay_ms as f64 / self.delivered as f64
    }
}

/// Application-layer fault-injection channel.
///
/// `send` applies, in order: UDP blocking (datagrams only), total
/// blackout, random loss, then delay + jitter (+ reorder hold).
/// `poll(now_ms)` returns every message due at `now_ms`, in delivery
/// order. Time is virtual and caller-supplied.
#[derive(Debug)]
pub struct FaultChannel {
    config: WeaknetConfig,
    rng: XorShift64,
    next_seq: u64,
    inflight: Vec<Queued>,
    stats: ChannelStats,
    max_delivered_seq: Option<u64>,
}

impl FaultChannel {
    pub fn new(config: WeaknetConfig) -> Self {
        Self {
            rng: XorShift64::new(config.seed),
            config,
            next_seq: 0,
            inflight: Vec::new(),
            stats: ChannelStats::default(),
            max_delivered_seq: None,
        }
    }

    pub fn config(&self) -> WeaknetConfig {
        self.config
    }

    pub fn stats(&self) -> ChannelStats {
        self.stats
    }

    /// Messages still in flight (not yet delivered or dropped).
    pub fn pending(&self) -> usize {
        self.inflight.len()
    }

    /// Send one message. Returns the channel sequence number, or
    /// `None` when the message was dropped by impairment.
    pub fn send(&mut self, payload: Vec<u8>, kind: ChannelKind, now_ms: u64) -> Option<u64> {
        self.stats.sent += 1;
        if kind == ChannelKind::Datagram && self.config.udp_blocked {
            self.stats.dropped_udp_blocked += 1;
            return None;
        }
        if self.config.in_blackout(now_ms) {
            self.stats.dropped_blackout += 1;
            return None;
        }
        if self.rng.roll_100() < self.config.loss_percent {
            self.stats.dropped_loss += 1;
            return None;
        }
        let mut delay = self.config.base_delay_ms;
        if self.config.jitter_ms > 0 {
            let span = self.config.jitter_ms.saturating_mul(2).saturating_add(1);
            let sample = self.rng.next_below(span);
            delay = delay
                .saturating_add(sample)
                .saturating_sub(self.config.jitter_ms);
        }
        if self.rng.roll_100() < self.config.reorder_percent {
            delay = delay.saturating_add(self.config.reorder_delay_ms);
        }
        let channel_seq = self.next_seq;
        self.next_seq += 1;
        self.inflight.push(Queued {
            channel_seq,
            sent_at_ms: now_ms,
            deliver_at_ms: now_ms.saturating_add(delay),
            payload,
            kind,
        });
        Some(channel_seq)
    }

    /// Deliver every message due at `now_ms`, in delivery order
    /// (`deliver_at_ms`, then channel sequence). Returns
    /// `(payload, kind, channel_seq, one_way_delay_ms)`.
    pub fn poll(&mut self, now_ms: u64) -> Vec<(Vec<u8>, ChannelKind, u64, u64)> {
        let mut due: Vec<Queued> = Vec::new();
        let mut rest: Vec<Queued> = Vec::new();
        for message in self.inflight.drain(..) {
            if message.deliver_at_ms <= now_ms {
                due.push(message);
            } else {
                rest.push(message);
            }
        }
        self.inflight = rest;
        due.sort_by_key(|m| (m.deliver_at_ms, m.channel_seq));
        let mut out = Vec::with_capacity(due.len());
        for message in due {
            self.stats.delivered += 1;
            let delay = message.deliver_at_ms.saturating_sub(message.sent_at_ms);
            self.stats.total_delay_ms += delay;
            if delay > self.stats.max_delay_ms {
                self.stats.max_delay_ms = delay;
            }
            if let Some(max) = self.max_delivered_seq {
                if message.channel_seq < max {
                    self.stats.reordered_deliveries += 1;
                }
            }
            self.max_delivered_seq = Some(match self.max_delivered_seq {
                Some(max) => max.max(message.channel_seq),
                None => message.channel_seq,
            });
            out.push((message.payload, message.kind, message.channel_seq, delay));
        }
        out
    }

    /// Take every in-flight message out of the channel (endpoint swap:
    /// interface switch / connection migration). They are counted as
    /// migration drops and are never delivered afterwards; the caller
    /// may keep one payload aside to prove a stale-path message is
    /// rejected if it ever arrives.
    pub fn take_pending(&mut self) -> Vec<Vec<u8>> {
        let pending: Vec<Vec<u8>> = self
            .inflight
            .drain(..)
            .map(|message| message.payload)
            .collect();
        self.stats.dropped_migration += pending.len() as u64;
        pending
    }
}

// ---------------------------------------------------------------------------
// Input-frame payload: generation | input_seq | nonce (32 bytes, BE)
// ---------------------------------------------------------------------------

/// Encode one numbered input frame for the channel.
pub fn encode_input(generation: u64, input_seq: u64, nonce: u128) -> Vec<u8> {
    let mut payload = Vec::with_capacity(32);
    payload.extend_from_slice(&generation.to_be_bytes());
    payload.extend_from_slice(&input_seq.to_be_bytes());
    payload.extend_from_slice(&nonce.to_be_bytes());
    payload
}

/// Decode one numbered input frame. `None` on a malformed payload.
pub fn decode_input(payload: &[u8]) -> Option<(u64, u64, u128)> {
    if payload.len() != 32 {
        return None;
    }
    let generation = u64::from_be_bytes(payload[0..8].try_into().ok()?);
    let input_seq = u64::from_be_bytes(payload[8..16].try_into().ok()?);
    let nonce = u128::from_be_bytes(payload[16..32].try_into().ok()?);
    Some((generation, input_seq, nonce))
}

// ---------------------------------------------------------------------------
// Session harness: real Session driven through a FaultChannel
// ---------------------------------------------------------------------------

/// Full-capability synthetic authorization for one generation
/// (model-only: represents an already-verified credential).
pub fn full_authorization(session_id: [u8; 16], generation: u64) -> AuthorizationSnapshot {
    AuthorizationSnapshot::synthetic(
        "acct-1",
        "dev-1",
        session_id,
        generation,
        &[
            Capability::ViewDesktop,
            Capability::InputKeyboard,
            Capability::InputPointer,
            Capability::ClipboardRead,
            Capability::ClipboardWrite,
            Capability::FileRead,
            Capability::FileWrite,
        ],
        [1u8; 16],
        0,
        120_000,
    )
    .expect("synthetic full authorization is well-formed")
}

/// Drives a real [`Session`] through a [`FaultChannel`] with virtual
/// time, the way a reliable ordered control channel would:
///
/// * the sender numbers inputs consecutively per generation;
/// * the receiver holds out-of-order deliveries in a reorder buffer
///   and submits only the next expected sequence to the session —
///   a gap never executes, never advances the sequence, and is
///   closed by retransmission, exactly like a TCP-style reliable
///   channel; a stale-generation frame is submitted at once so the
///   session can reject it with `GenerationMismatch`;
/// * every step is appended to [`WeaknetHarness::evidence`] with its
///   virtual timestamp, so a scenario run is re-checkable from the
///   log alone.
#[derive(Debug)]
pub struct WeaknetHarness {
    pub session: Session,
    pub channel: FaultChannel,
    pub now_ms: u64,
    /// Input sequences executed, in execution order (must be exactly
    /// `1..=N` with no gap and no duplicate for a clean run).
    pub executed: Vec<u64>,
    /// `(input_seq, error code)` for every rejected submission.
    pub rejected: Vec<(u64, &'static str)>,
    /// Timestamped evidence log (`t=<now_ms> …`).
    pub evidence: Vec<String>,
    /// Logical interface the channel is currently bound to
    /// (loopback simulation: `lo`, `lo:1`, …).
    pub interface_id: String,
    next_seq: u64,
    next_nonce: u128,
    recv_buffer: BTreeMap<u64, (u64, u128)>,
}

impl WeaknetHarness {
    /// Fresh session in `InputReady` on a clean channel, at `t = 0`.
    pub fn new(config: WeaknetConfig, interface_id: &str) -> Self {
        let mut session = Session::new();
        let session_id = session.session_id();
        session.attach_authorization(full_authorization(session_id, 1));
        for event in [
            SessionEvent::AuthorizationApproved,
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            session.apply(event).expect("drive to InputReady");
        }
        debug_assert_eq!(session.state(), SessionState::InputReady);
        let mut harness = Self {
            session,
            channel: FaultChannel::new(config),
            now_ms: 0,
            executed: Vec::new(),
            rejected: Vec::new(),
            evidence: Vec::new(),
            interface_id: interface_id.to_string(),
            next_seq: 1,
            next_nonce: 1,
            recv_buffer: BTreeMap::new(),
        };
        harness.log(&format!(
            "INIT interface={interface_id} state=InputReady generation=1 lease_deadline={:?}",
            harness.session.lease_deadline()
        ));
        harness
    }

    pub fn log(&mut self, message: &str) {
        self.evidence.push(format!("t={} {}", self.now_ms, message));
    }

    pub fn generation(&self) -> u64 {
        self.session.generation()
    }

    pub fn state(&self) -> SessionState {
        self.session.state()
    }

    pub fn lease_deadline(&self) -> Option<u64> {
        self.session.lease_deadline()
    }

    /// Advance virtual time (session clock moves with it).
    pub fn advance(&mut self, ms: u64) {
        self.now_ms = self.now_ms.saturating_add(ms);
        self.session.advance_clock(ms);
    }

    /// Send one numbered input on the current generation. Returns its
    /// `input_seq`. The frame may be dropped / delayed / reordered by
    /// the channel; the caller retransmits gaps with
    /// [`WeaknetHarness::resend_missing`].
    pub fn send_input(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        let nonce = self.next_nonce;
        self.next_nonce += 1;
        let payload = encode_input(self.generation(), seq, nonce);
        let delivered = self
            .channel
            .send(payload, ChannelKind::ReliableControl, self.now_ms)
            .is_some();
        self.log(&format!(
            "SEND input_seq={seq} generation={} channel_delivered={delivered}",
            self.generation()
        ));
        seq
    }

    /// Retransmit every not-yet-executed sequence up to `max_seq`
    /// (fresh nonce per retransmission; a frame the session already
    /// accepted is never resent). Returns how many were (re)sent.
    pub fn resend_missing(&mut self, max_seq: u64) -> usize {
        let mut resent = 0;
        let mut seq = self.session.last_input_seq() + 1;
        while seq <= max_seq {
            if self.recv_buffer.contains_key(&seq) {
                // Already delivered and buffered behind a gap; the gap
                // is what needs retransmission, not this one.
                seq += 1;
                continue;
            }
            let nonce = self.next_nonce;
            self.next_nonce += 1;
            let payload = encode_input(self.generation(), seq, nonce);
            self.channel
                .send(payload, ChannelKind::ReliableControl, self.now_ms);
            resent += 1;
            seq += 1;
        }
        if resent > 0 {
            self.log(&format!(
                "RESEND missing_count={resent} up_to_seq={max_seq}"
            ));
        }
        resent
    }

    /// Submit one raw frame to the session immediately (stale-path /
    /// replay probe). Returns the rejection code, or `Ok(())`.
    pub fn submit_raw(&mut self, payload: &[u8]) -> Result<(), &'static str> {
        let Some((generation, seq, nonce)) = decode_input(payload) else {
            self.log("SUBMIT malformed payload rejected by decoder");
            return Err("MALFORMED");
        };
        match self
            .session
            .accept_input(Action::InputPointer, generation, nonce, seq)
        {
            Ok(()) => {
                self.executed.push(seq);
                self.log(&format!(
                    "EXECUTED-RAW input_seq={seq} generation={generation}"
                ));
                Ok(())
            }
            Err(rejection) => {
                let code = rejection.error_code();
                self.rejected.push((seq, code));
                self.log(&format!(
                    "REJECTED-RAW input_seq={seq} generation={generation} reason={code}"
                ));
                Err(code)
            }
        }
    }

    /// Deliver everything due at the current virtual time: stale
    /// generations are submitted at once (rejection proof); current
    /// generation frames go through the reorder buffer and only the
    /// next expected sequence reaches the session.
    pub fn deliver_due(&mut self) {
        let due = self.channel.poll(self.now_ms);
        self.deliver_payloads(due);
    }

    /// Same as [`WeaknetHarness::deliver_due`], but every due payload
    /// first crosses a real wire: `wire` receives the channel bytes
    /// and returns the bytes as they arrived at the far end, or
    /// `None` when the wire itself lost them (a wire loss is logged
    /// as `WIRE-LOST` and the frame is never submitted — it counts
    /// as lost in transit, not as executed).
    ///
    /// Sprint 04 L4 (E8 QUIC re-verification) uses this to send each
    /// delivered frame over a real QUIC stream (echo round-trip) so
    /// the matrix runs on the real QUIC path while the damage model
    /// (seed, rates, timing) stays identical to Sprint 03. The
    /// damage is still application-layer fault injection above the
    /// transport — see the module docs — not kernel netem.
    pub fn deliver_due_via_wire(&mut self, wire: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>) {
        let due = self.channel.poll(self.now_ms);
        let mut through_wire = Vec::with_capacity(due.len());
        for (payload, kind, channel_seq, delay_ms) in due {
            match wire(&payload) {
                Some(received) => {
                    self.log(&format!("WIRE-OK channel_seq={channel_seq}"));
                    through_wire.push((received, kind, channel_seq, delay_ms));
                }
                None => {
                    self.log(&format!(
                        "WIRE-LOST channel_seq={channel_seq} dropped by the wire, never submitted"
                    ));
                }
            }
        }
        self.deliver_payloads(through_wire);
    }

    /// Submit already-delivered payloads to the session: stale
    /// generations at once (rejection proof); current-generation
    /// frames through the reorder buffer, only the next expected
    /// sequence reaching the session.
    fn deliver_payloads(&mut self, due: Vec<(Vec<u8>, ChannelKind, u64, u64)>) {
        for (payload, _kind, channel_seq, delay_ms) in due {
            let Some((generation, seq, nonce)) = decode_input(&payload) else {
                self.log(&format!("DROP-MALFORMED channel_seq={channel_seq}"));
                continue;
            };
            self.log(&format!(
                "ARRIVE channel_seq={channel_seq} input_seq={seq} generation={generation} delay_ms={delay_ms}"
            ));
            if generation != self.generation() {
                // Stale generation: never buffered, never executed —
                // submitted at once so the rejection is on record.
                let _ = self.submit_raw(&payload);
                continue;
            }
            if self.recv_buffer.insert(seq, (generation, nonce)).is_some() {
                self.log(&format!("DUPLICATE-DELIVERY input_seq={seq} ignored"));
            }
        }
        self.drain_buffer();
    }

    /// Submit buffered frames in sequence order while the next
    /// expected sequence is present and the session accepts input.
    fn drain_buffer(&mut self) {
        loop {
            if self.session.state() != SessionState::InputReady {
                return;
            }
            let expected = self.session.last_input_seq() + 1;
            let Some((generation, nonce)) = self.recv_buffer.get(&expected).copied() else {
                return;
            };
            match self
                .session
                .accept_input(Action::InputPointer, generation, nonce, expected)
            {
                Ok(()) => {
                    self.recv_buffer.remove(&expected);
                    self.executed.push(expected);
                    self.log(&format!("EXECUTED input_seq={expected}"));
                }
                Err(rejection) => {
                    // A gap / violation here means the buffer logic is
                    // wrong; record it and stop draining so the run
                    // stays diagnosable instead of looping.
                    self.recv_buffer.remove(&expected);
                    let code = rejection.error_code();
                    self.rejected.push((expected, code));
                    self.log(&format!("REJECTED input_seq={expected} reason={code}"));
                    return;
                }
            }
        }
    }

    /// Drive the transport-loss path: `InputReady -> TransportLost`.
    /// Logical keys are released and unconfirmed inputs dropped by the
    /// session itself; this only records the evidence.
    pub fn trigger_transport_lost(&mut self) {
        let keys_before = self.session.logical_keys_held();
        let unconfirmed_before = self.session.pending_unconfirmed();
        let lease_before = self.session.lease_deadline();
        self.session
            .apply(SessionEvent::TransportLostDetected)
            .expect("TransportLostDetected from InputReady");
        self.log(&format!(
            "TRANSPORT-LOST keys_held_before={keys_before} keys_held_after={} unconfirmed_dropped={unconfirmed_before} dropped_total={} lease_deadline_unchanged={} state={:?}",
            self.session.logical_keys_held(),
            self.session.dropped_unconfirmed_total(),
            lease_before == self.session.lease_deadline(),
            self.session.state()
        ));
    }

    /// One transient re-authentication failure inside a recovery
    /// cycle: `TransportLost -> Recovering -> TransportLost`,
    /// consuming one of the at-most-3 attempts.
    pub fn recovery_transient_failure(&mut self) {
        self.session
            .apply(SessionEvent::ReauthenticationStarted)
            .expect("ReauthenticationStarted from TransportLost");
        let state = self
            .session
            .apply(SessionEvent::ReauthenticationFailed)
            .expect("ReauthenticationFailed from Recovering");
        self.log(&format!(
            "RECOVERY-TRANSIENT-FAILURE attempts={} next_delay_ms={:?} state={:?}",
            self.session.recovery_attempts(),
            self.session.next_recovery_delay_ms(),
            state
        ));
    }

    /// Full recovery after re-authentication succeeds: new
    /// generation (+1), fresh lease, fresh authorization snapshot,
    /// then the connect flow back to `InputReady`. Buffered frames
    /// from the old generation are submitted only AFTER the
    /// generation has bumped, so their rejection is recorded as
    /// `GenerationMismatch` (not `NotInputReady`), then discarded.
    pub fn recover_to_input_ready(&mut self) {
        let stale_buffered = std::mem::take(&mut self.recv_buffer);
        let generation_before = self.generation();
        let lease_before = self.session.lease_deadline();
        self.session
            .apply(SessionEvent::ReauthenticationStarted)
            .expect("ReauthenticationStarted from TransportLost");
        self.session
            .apply(SessionEvent::ReauthenticationSucceeded)
            .expect("ReauthenticationSucceeded from Recovering");
        let generation_after = self.generation();
        let session_id = self.session.session_id();
        self.session
            .attach_authorization(full_authorization(session_id, generation_after));
        for event in [
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            self.session
                .apply(event)
                .expect("connect flow after re-auth");
        }
        self.next_seq = 1;
        self.log(&format!(
            "RECOVERED generation {generation_before}->{generation_after} lease {lease_before:?}-> {:?} state={:?}",
            self.session.lease_deadline(),
            self.session.state()
        ));
        for (seq, (generation, nonce)) in stale_buffered.into_iter() {
            let payload = encode_input(generation, seq, nonce);
            let _ = self.submit_raw(&payload);
        }
    }

    /// Swap the channel endpoint (interface switch / connection
    /// migration): in-flight frames on the old path are dropped and
    /// counted, the session enters `TransportLost`, and the caller
    /// must re-authenticate before input works again. Returns the
    /// payloads taken off the old path (the caller may keep one to
    /// prove a late stale-path frame is rejected).
    pub fn switch_interface(
        &mut self,
        new_config: WeaknetConfig,
        new_interface_id: &str,
    ) -> Vec<Vec<u8>> {
        let old_interface = std::mem::replace(&mut self.interface_id, new_interface_id.to_string());
        let pending = self.channel.take_pending();
        let dropped = pending.len();
        self.channel = FaultChannel::new(new_config);
        self.log(&format!(
            "INTERFACE-SWITCH {old_interface}->{new_interface_id} old_path_pending_dropped={dropped}"
        ));
        self.trigger_transport_lost();
        pending
    }
}

// ---------------------------------------------------------------------------
// Tool self-tests (damage parameters really take effect)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_loss_calibration_20_percent() {
        let config = WeaknetConfig::new(20, 0, 0, 0, 0).unwrap().with_seed(42);
        let mut channel = FaultChannel::new(config);
        for _ in 0..1000 {
            channel.send(vec![1], ChannelKind::ReliableControl, 0);
        }
        let stats = channel.stats();
        assert_eq!(stats.sent, 1000);
        assert_eq!(stats.delivered, 0); // nothing polled yet
        let _ = channel.poll(0);
        let stats = channel.stats();
        let measured = stats.measured_loss_percent();
        assert_eq!(stats.delivered + stats.dropped_loss, 1000);
        assert!(
            (15.0..=25.0).contains(&measured),
            "20% loss must measure 15–25%, got {measured:.1}% \
             (dropped_loss={})",
            stats.dropped_loss
        );
    }

    #[test]
    fn tool_delay_calibration_100ms_plus_minus_10ms_jitter() {
        let config = WeaknetConfig::new(0, 100, 10, 0, 0).unwrap().with_seed(7);
        let mut channel = FaultChannel::new(config);
        for _ in 0..50 {
            channel.send(vec![1], ChannelKind::ReliableControl, 0);
        }
        let delivered = channel.poll(200);
        assert_eq!(delivered.len(), 50);
        for (_, _, _, delay_ms) in &delivered {
            assert!(
                (90..=110).contains(delay_ms),
                "delay must be 90–110 ms, got {delay_ms}"
            );
        }
        let stats = channel.stats();
        assert!((95.0..=105.0).contains(&stats.mean_delay_ms()));
    }

    #[test]
    fn tool_reorder_really_reorders_delivery() {
        let config = WeaknetConfig::new(0, 0, 0, 50, 50).unwrap().with_seed(11);
        let mut channel = FaultChannel::new(config);
        for i in 0..20u8 {
            channel.send(vec![i], ChannelKind::ReliableControl, 0);
        }
        let early = channel.poll(0);
        assert!(!early.is_empty(), "some messages must arrive at t=0");
        let late = channel.poll(50);
        assert_eq!(early.len() + late.len(), 20);
        assert!(
            channel.stats().reordered_deliveries > 0,
            "reorder must produce at least one out-of-order delivery"
        );
    }

    #[test]
    fn tool_blackout_drops_everything_in_window() {
        let config = WeaknetConfig::new(0, 0, 0, 0, 0)
            .unwrap()
            .with_blackout(1000, 5000)
            .with_seed(3);
        let mut channel = FaultChannel::new(config);
        for _ in 0..10 {
            channel.send(vec![1], ChannelKind::ReliableControl, 2000);
        }
        let stats = channel.stats();
        assert_eq!(stats.dropped_blackout, 10);
        assert_eq!(stats.delivered, 0);
        assert!(channel.poll(10_000).is_empty());
    }

    #[test]
    fn tool_udp_blocked_drops_datagrams_only() {
        let config = WeaknetConfig::new(0, 0, 0, 0, 0)
            .unwrap()
            .with_udp_blocked()
            .with_seed(5);
        let mut channel = FaultChannel::new(config);
        for _ in 0..10 {
            channel.send(vec![1], ChannelKind::Datagram, 0);
        }
        for _ in 0..5 {
            channel.send(vec![2], ChannelKind::ReliableControl, 0);
        }
        let stats = channel.stats();
        assert_eq!(stats.dropped_udp_blocked, 10);
        assert_eq!(channel.poll(0).len(), 5);
    }

    #[test]
    fn tool_invalid_config_is_rejected() {
        assert!(WeaknetConfig::new(101, 0, 0, 0, 0).is_err());
        assert!(WeaknetConfig::new(0, 0, 0, 101, 0).is_err());
        assert!(WeaknetConfig::new(100, 0, 0, 100, 0).is_ok());
    }

    #[test]
    fn tool_clean_channel_delivers_in_order_without_loss() {
        let mut channel = FaultChannel::new(WeaknetConfig::default());
        for i in 0..10u8 {
            channel.send(vec![i], ChannelKind::ReliableControl, 0);
        }
        let delivered = channel.poll(0);
        assert_eq!(delivered.len(), 10);
        for (index, (payload, _, channel_seq, _)) in delivered.iter().enumerate() {
            assert_eq!(*channel_seq as usize, index);
            assert_eq!(payload[0] as usize, index);
        }
        assert_eq!(channel.stats().reordered_deliveries, 0);
    }

    #[test]
    fn tool_deliver_due_via_wire_identity_wire_executes_all() {
        // Sprint 04 L4 hook: an identity wire changes nothing.
        let mut harness = WeaknetHarness::new(WeaknetConfig::default(), "lo");
        for _ in 0..3 {
            harness.send_input();
        }
        harness.deliver_due_via_wire(&mut |payload| Some(payload.to_vec()));
        assert_eq!(harness.executed, vec![1, 2, 3]);
        assert!(harness.rejected.is_empty());
        assert!(harness.evidence.iter().any(|line| line.contains("WIRE-OK")));
    }

    #[test]
    fn tool_deliver_due_via_wire_wire_loss_never_executes() {
        // A wire that drops everything: no frame reaches the session.
        let mut harness = WeaknetHarness::new(WeaknetConfig::default(), "lo");
        for _ in 0..3 {
            harness.send_input();
        }
        harness.deliver_due_via_wire(&mut |_| None);
        assert!(harness.executed.is_empty());
        assert!(harness.rejected.is_empty());
        assert_eq!(
            harness
                .evidence
                .iter()
                .filter(|line| line.contains("WIRE-LOST"))
                .count(),
            3
        );
    }
}

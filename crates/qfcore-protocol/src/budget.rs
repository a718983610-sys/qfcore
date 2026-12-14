//! Global resource budget (P1-01): the single registry of every
//! capacity/limit constant that bounds per-process memory. Other
//! crates alias these values instead of restating literals, so the
//! budget table in `docs/RESOURCE-BUDGET.md` cannot drift from code.
//!
//! Over-budget behaviour is fixed per category ([`OverBudget`]):
//! new work is refused, lossy media drops the oldest, and rate
//! limiters throttle. Every refusal/drop path counts into
//! [`BudgetCounters`] so operators can observe budget pressure.

use std::sync::atomic::{AtomicU64, Ordering};

/// What happens when a budget line is exhausted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverBudget {
    /// Refuse the new connection/session/request (fail closed).
    RefuseNew,
    /// Drop the oldest queued item, keep the newest (lossy media).
    DropOldest,
    /// Drop the incoming item, keep what is queued (events).
    DropIncoming,
    /// Throttle the sender until capacity frees (backpressure).
    Throttle,
}

// --- Queues / inboxes (items) ---
/// Lifecycle-event queue per session. Over: DropIncoming/evict.
pub const EVENT_QUEUE_CAPACITY: usize = 128;
/// Control/input/file channel sender queues. Over: Throttle.
pub const CHANNEL_QUEUE_CAPACITY: usize = 64;
/// Lossy desktop sender queue. Over: DropOldest.
pub const DESKTOP_QUEUE_CAPACITY: usize = 8;
/// Agent control inbox. Over: Throttle.
pub const AGENT_CONTROL_INBOX_CAPACITY: usize = 64;
/// Agent handshake inbox. Over: RefuseNew.
pub const AGENT_HANDSHAKE_INBOX_CAPACITY: usize = 16;
/// Agent pending (pre-auth) request queue. Over: RefuseNew.
pub const AGENT_PENDING_REQUEST_CAPACITY: usize = 64;
/// Server incoming-channel queue per connection. Over: RefuseNew.
pub const SERVER_INCOMING_CHANNEL_CAPACITY: usize = 16;
/// Controller pending desktop frames. Over: DropOldest.
pub const CONTROLLER_PENDING_FRAME_CAPACITY: usize = 8;
/// In-memory pipe capacity (tests/dev transport). Over: Throttle.
pub const MEMORY_PIPE_CAPACITY: usize = 16;

// --- Connections / sessions ---
/// Server concurrent connection permits. Over: RefuseNew.
/// C-03 (spider audit 2026-12-13): 1,024 permits x per-session
/// queue worst case was ~139 GiB. 128 connections (agents +
/// controllers; this is a personal remote-control server, not a
/// public edge) x [`SERVER_CONNECTION_BUDGET_BYTES`] bounds the
/// server's connection-driven memory near 1.1 GiB worst case.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 64;

// --- Media / clipboard / audio (bytes) ---
/// Raw desktop frame ceiling. Over: RefuseNew (keyframe re-request).
pub const MAX_DESKTOP_RAW_BYTES: usize = 64 * 1024 * 1024;
/// Encoded desktop frame ceiling. Over: DropOldest + keyframe.
pub const MAX_DESKTOP_ENCODED_BYTES: usize = 72 * 1024 * 1024;
/// One desktop chunk payload ceiling.
pub const DESKTOP_CHUNK_DATA_MAX_BYTES: usize = 512 * 1024;
/// Clipboard text ceiling, both directions. Over: RefuseNew.
pub const CLIPBOARD_TEXT_MAX_BYTES: usize = 256 * 1024;
/// One audio frame ceiling. Over: DropOldest.
pub const AUDIO_FRAME_MAX_BYTES: usize = 64 * 1024;
/// Controller audio jitter buffer, frames. Over: DropOldest.
pub const AUDIO_JITTER_CAPACITY_FRAMES: usize = 25;

// --- Files ---
/// Concurrent transfers per agent. Over: RefuseNew.
pub const MAX_CONCURRENT_TRANSFERS: usize = 64;
/// Transfer-id tombstones retained. Over: DropOldest.
pub const MAX_TRANSFER_TOMBSTONES: usize = 1_024;
/// Controller upload window, chunks in flight. Over: Throttle.
pub const UPLOAD_WINDOW_CHUNKS: usize = 32;

// --- Per-channel sender-queue byte caps (C-03) ---
// Item-count caps alone do not bound memory: 64 queued 1 MiB
// envelopes per channel x 4 channels x 1,024 connections was the
// ~139 GiB worst case. Every sender queue therefore ALSO has a
// byte cap; reliable channels backpressure on bytes, the lossy
// desktop channel drops oldest on bytes. A single item larger
// than its channel byte cap is still admitted into an *empty*
// queue (bounded by the 1 MiB envelope cap) so no legal message
// can deadlock; that allowance is counted below.
/// Control sender queue bytes (items are <= 64 KiB). Over: Throttle.
pub const CONTROL_QUEUE_MAX_BYTES: usize = 256 * 1024;
/// Input sender queue bytes. Over: Throttle.
pub const INPUT_QUEUE_MAX_BYTES: usize = 256 * 1024;
/// Desktop sender queue bytes (16 chunks; shallower queues drop
/// chunks under relay jitter and thrash keyframe recovery, as
/// the e2e transparent-relay test showed at 1-4 MiB). Over:
/// DropOldest.
pub const DESKTOP_QUEUE_MAX_BYTES: usize = 8 * 1024 * 1024;
/// File sender queue bytes. Over: Throttle.
pub const FILE_QUEUE_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Largest single queued item (envelope cap minus header, rounded
/// up to the 1 MiB wire cap): the empty-queue allowance above.
pub const MAX_QUEUED_ITEM_BYTES: usize = 1024 * 1024;
/// Worst-case sender-queue bytes for one session (all 4 channels,
/// including the empty-queue single-item allowance on input).
pub const SESSION_QUEUE_BUDGET_BYTES: usize = CONTROL_QUEUE_MAX_BYTES
    + MAX_QUEUED_ITEM_BYTES
    + DESKTOP_QUEUE_MAX_BYTES
    + FILE_QUEUE_MAX_BYTES;

// --- QUIC transport limits (C-01) ---
// Mirrored in qfcore-transport (which is deliberately decoupled
// from this crate); a session-crate consistency test pins the two
// declarations equal. Four logical channels = four bidi streams;
// no uni streams, no datagrams are used anywhere.
/// Concurrent bidi streams per connection (the four channels).
pub const QUIC_MAX_CONCURRENT_BIDI_STREAMS: u64 = 4;
/// Per-stream receive window (one maximum envelope in flight).
pub const QUIC_STREAM_RECEIVE_WINDOW_BYTES: u64 = 1024 * 1024;
/// Connection receive window across all streams.
pub const QUIC_RECEIVE_WINDOW_BYTES: u64 = 2 * 1024 * 1024;
/// Connection send window (bytes retained from app writes).
pub const QUIC_SEND_WINDOW_BYTES: u64 = 2 * 1024 * 1024;
/// Worst-case QUIC buffering for one connection.
pub const QUIC_CONNECTION_BUDGET_BYTES: usize =
    (QUIC_RECEIVE_WINDOW_BYTES + QUIC_SEND_WINDOW_BYTES) as usize;
/// Worst-case connection-driven bytes the server can be made to
/// hold: every permit occupied by a stalled, flooding peer.
pub const SERVER_CONNECTION_BUDGET_BYTES: usize =
    MAX_CONCURRENT_CONNECTIONS * (SESSION_QUEUE_BUDGET_BYTES + QUIC_CONNECTION_BUDGET_BYTES);

// --- Controller media (C-04) ---
// Per-display caps multiplied by 16 displays were >2.6 GiB
// (16 baselines x 64 MiB + 16 partials x 72 MiB + 8 pending x
// 64 MiB). Retained media is now capped globally per component;
// over-budget evicts other displays (keyframe re-request heals).
/// Display streams tracked at once (decoder + reassembler).
pub const MAX_DISPLAY_STREAMS: usize = 16;
/// Retained decoder baselines across ALL displays. Over: evict
/// another display's baseline (it re-keyframes).
pub const DECODER_BASELINE_BUDGET_BYTES: usize = 160 * 1024 * 1024;
/// Retained partial-frame bytes across ALL displays. Over: evict
/// another display's partial (counted abandoned, re-keyframe).
/// Must exceed one maximum encoded frame or nothing could assemble.
pub const REASSEMBLER_BUDGET_BYTES: usize = 96 * 1024 * 1024;
/// Pending decoded frames retained while waiting for audio, bytes.
/// Over: DropOldest (count cap still applies too).
pub const CONTROLLER_PENDING_FRAME_MAX_BYTES: usize = 64 * 1024 * 1024;
/// Worst-case retained controller media across all displays.
pub const CONTROLLER_MEDIA_BUDGET_BYTES: usize =
    DECODER_BASELINE_BUDGET_BYTES + REASSEMBLER_BUDGET_BYTES + CONTROLLER_PENDING_FRAME_MAX_BYTES;

/// Worst-case queued-media bytes for one session: the desktop queue
/// plus one frame being reassembled. Compile-time so the budget
/// table and code agree by construction.
pub const SESSION_MEDIA_BUDGET_BYTES: usize =
    DESKTOP_QUEUE_CAPACITY * DESKTOP_CHUNK_DATA_MAX_BYTES + MAX_DESKTOP_ENCODED_BYTES;

/// Observable budget-pressure counters. One instance per process
/// component; all increments are relaxed atomics (metrics only).
#[derive(Debug, Default)]
pub struct BudgetCounters {
    pub refused_new: AtomicU64,
    pub dropped_oldest: AtomicU64,
    pub dropped_incoming: AtomicU64,
    pub throttled: AtomicU64,
}

impl BudgetCounters {
    pub fn record(&self, behaviour: OverBudget) {
        let counter = match behaviour {
            OverBudget::RefuseNew => &self.refused_new,
            OverBudget::DropOldest => &self.dropped_oldest,
            OverBudget::DropIncoming => &self.dropped_incoming,
            OverBudget::Throttle => &self.throttled,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> [u64; 4] {
        [
            self.refused_new.load(Ordering::Relaxed),
            self.dropped_oldest.load(Ordering::Relaxed),
            self.dropped_incoming.load(Ordering::Relaxed),
            self.throttled.load(Ordering::Relaxed),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_values_are_sane_and_consistent() {
        assert_eq!(EVENT_QUEUE_CAPACITY, 128);
        assert_eq!(AGENT_CONTROL_INBOX_CAPACITY, 64);
        assert_eq!(AGENT_HANDSHAKE_INBOX_CAPACITY, 16);
        const { assert!(MAX_DESKTOP_ENCODED_BYTES > MAX_DESKTOP_RAW_BYTES) };
        const { assert!(DESKTOP_CHUNK_DATA_MAX_BYTES < MAX_DESKTOP_ENCODED_BYTES) };
        assert_eq!(
            SESSION_MEDIA_BUDGET_BYTES,
            DESKTOP_QUEUE_CAPACITY * DESKTOP_CHUNK_DATA_MAX_BYTES + MAX_DESKTOP_ENCODED_BYTES
        );
        // C-03: server worst case fits the documented <1 GiB bound
        // (was ~139 GiB: 1,024 conns x 64-item x 1 MiB queues).
        const { assert!(SERVER_CONNECTION_BUDGET_BYTES <= 1024 * 1024 * 1024) };
        const { assert!(SESSION_QUEUE_BUDGET_BYTES <= 12 * 1024 * 1024) };
        // C-01: QUIC per-connection buffering is single-digit MiB,
        // not the ~245 MiB quinn defaults.
        const { assert!(QUIC_CONNECTION_BUDGET_BYTES <= 8 * 1024 * 1024) };
        const { assert!(QUIC_MAX_CONCURRENT_BIDI_STREAMS == 4) };
        // C-04: retained controller media is globally capped well
        // under the old 16-display multiplier (>2.6 GiB), and each
        // sub-budget still admits one maximum-size frame.
        const { assert!(CONTROLLER_MEDIA_BUDGET_BYTES <= 384 * 1024 * 1024) };
        const { assert!(DECODER_BASELINE_BUDGET_BYTES > MAX_DESKTOP_RAW_BYTES) };
        const { assert!(REASSEMBLER_BUDGET_BYTES > MAX_DESKTOP_ENCODED_BYTES) };
        const { assert!(CONTROLLER_PENDING_FRAME_MAX_BYTES >= MAX_DESKTOP_RAW_BYTES) };
        // Every capacity is finite and non-zero: no unbounded line.
        for cap in [
            EVENT_QUEUE_CAPACITY,
            CHANNEL_QUEUE_CAPACITY,
            DESKTOP_QUEUE_CAPACITY,
            MAX_CONCURRENT_CONNECTIONS,
            MAX_CONCURRENT_TRANSFERS,
        ] {
            assert!(cap > 0);
        }
    }

    #[test]
    fn counters_record_each_behaviour() {
        let counters = BudgetCounters::default();
        counters.record(OverBudget::RefuseNew);
        counters.record(OverBudget::DropOldest);
        counters.record(OverBudget::DropOldest);
        assert_eq!(counters.snapshot(), [1, 2, 0, 0]);
    }
}

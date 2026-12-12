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
pub const MAX_CONCURRENT_CONNECTIONS: usize = 1_024;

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

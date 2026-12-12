//! QFCore session channel layer: four logical channels over one QUIC
//! connection, shared by the server / agent / controller crates.
//!
//! # Channel mapping (selection, with reasons)
//!
//! Each logical channel ([`ChannelKind::Control`], `Desktop`, `Input`,
//! `File`) maps to its **own QUIC bidirectional stream** on the single
//! connection, not to in-stream framing on one shared stream. Reasons:
//! QUIC flow control is per-stream, so a stalled file transfer cannot
//! head-of-line block input or control; a desktop burst cannot starve
//! the control channel; and half-close (FIN) is a native per-stream
//! operation. In-stream multiplexing would need a second flow-control
//! and scheduling layer re-implementing what QUIC already provides.
//! The initiator opens the four streams and identifies each with a
//! hello frame (reserved tag [`TAG_CHANNEL_HELLO`], payload = channel
//! id byte); the acceptor classifies by hello, never by accept order.
//!
//! # Message framing
//!
//! Inside the transport's single length prefix (LP4, frozen — see
//! `qfcore-transport` docs; this layer never adds a second one) each
//! message is:
//!
//! ```text
//! +---------------+---------------+-------------------+
//! | tag: u16 BE   | seq: u64 BE   | payload: N bytes  |
//! +---------------+---------------+-------------------+
//! ```
//!
//! `tag` is an application message-type tag (0 is reserved for the
//! channel hello). `seq` is a per-channel, per-direction sequence
//! number starting at 1, assigned at enqueue time; gaps on the desktop
//! channel are how the receiver observes dropped frames. Payload caps
//! align with the protocol limits: control payloads are capped at
//! `CONTROL_PAYLOAD_MAX_BYTES` (64 KiB), every other channel at the
//! envelope cap minus this header, so the wire frame never exceeds
//! `MAX_MESSAGE_BYTES` (1 MiB). An oversize message is **rejected, not
//! fatal**: the sender refuses it before enqueueing, and a receiver
//! that gets one (peer using a larger cap) discards exactly that
//! message, counts it, and keeps the channel alive. Partial reads and
//! coalesced writes are handled by the transport's exact-read framing;
//! [`MessageDecoder`] additionally provides an incremental decoder for
//! byte-stream sources that deliver arbitrary chunk boundaries.
//!
//! # Flow control / backpressure
//!
//! Every channel sender owns a bounded queue drained by a writer task.
//! Control / input / file sends await queue space — backpressure
//! propagates to the sending task, nothing is silently dropped. The
//! desktop channel is lossy by design: when its queue is full the
//! **oldest** queued frame is dropped (counted in
//! [`ChannelStatsSnapshot::dropped_oldest`]) so the newest frame is
//! always retained; desktop `send` never blocks on a full queue.
//!
//! # Lifecycle
//!
//! [`SessionEvent`] is the event outlet, aligned with the protocol
//! state machine vocabulary (`qfcore_protocol::SessionState`):
//! `Opened` (≈ `TransportReady` for the channel layer; authorization
//! states stay above this layer), `TransportLost`, `Recovering`
//! (entered only when the upper layer drives re-authentication via
//! [`Session::mark_recovering`]), and `Closed`. On transport loss,
//! queued-but-unwritten input messages are discarded — never replayed
//! (protocol rule) — and the layer emits
//! [`SessionEvent::InputDiscarded`] plus
//! [`SessionEvent::ReleaseLogicalKeys`] so the upper layer releases
//! any logically-held keys. Actual re-dial / re-authentication is the
//! upper layer's job; this layer owns one connection's channels.
//!
//! An open channel grants no capability: authorization, leases and
//! revocation live above this layer, exactly as in `qfcore-transport`.

use std::{
    collections::VecDeque,
    fmt,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use qfcore_protocol::{frame::MAX_ENVELOPE_BYTES, SessionState, CONTROL_PAYLOAD_MAX_BYTES};
use qfcore_transport::{QuicConnection, QuicRecvStream, QuicSendStream, TransportError};
use tokio::sync::{mpsc, watch, Notify};

pub mod wire;

/// Bytes of the in-envelope message header (tag u16 + seq u64).
pub const MESSAGE_HEADER_BYTES: usize = 10;
/// Reserved message tag: channel hello, first frame on every stream.
pub const TAG_CHANNEL_HELLO: u16 = 0;
/// Default bounded-queue capacity for control / input / file senders.
pub const DEFAULT_QUEUE_CAPACITY: usize = 64;
/// Default bounded-queue capacity for the lossy desktop sender.
pub const DEFAULT_DESKTOP_QUEUE_CAPACITY: usize = 8;
/// Default capacity of the bounded lifecycle-event queue. Events are
/// small and infrequent except `OversizeRejected`, which a hostile
/// peer can trigger at line rate; the bound caps that memory and the
/// eviction policy (see [`EventReceiver`]) keeps lifecycle truth.
pub const DEFAULT_EVENT_CAPACITY: usize = 128;
/// Default deadline for opening / accepting the four channel streams.
pub const DEFAULT_CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// The four logical channels of one session.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ChannelKind {
    Control = 0,
    Desktop = 1,
    Input = 2,
    File = 3,
}

impl ChannelKind {
    pub const ALL: [ChannelKind; 4] = [
        ChannelKind::Control,
        ChannelKind::Desktop,
        ChannelKind::Input,
        ChannelKind::File,
    ];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(ChannelKind::Control),
            1 => Some(ChannelKind::Desktop),
            2 => Some(ChannelKind::Input),
            3 => Some(ChannelKind::File),
            _ => None,
        }
    }

    /// Desktop is the only lossy channel (drop-oldest under pressure).
    pub const fn is_lossy(self) -> bool {
        matches!(self, ChannelKind::Desktop)
    }

    /// Default payload cap for this channel, aligned with the protocol
    /// limits (control: 64 KiB sub-limit; others: envelope cap minus
    /// the message header, so the wire frame stays within 1 MiB).
    pub const fn default_max_payload_bytes(self) -> usize {
        match self {
            ChannelKind::Control => CONTROL_PAYLOAD_MAX_BYTES,
            _ => MAX_ENVELOPE_BYTES - MESSAGE_HEADER_BYTES,
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

impl fmt::Display for ChannelKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            ChannelKind::Control => "control",
            ChannelKind::Desktop => "desktop",
            ChannelKind::Input => "input",
            ChannelKind::File => "file",
        };
        f.write_str(name)
    }
}

/// One application message on a channel.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Message {
    pub tag: u16,
    pub seq: u64,
    pub payload: Vec<u8>,
}

/// Encode one message (header + payload) for the transport envelope.
pub fn encode_message(tag: u16, seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MESSAGE_HEADER_BYTES + payload.len());
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode one message from a whole transport envelope.
pub fn decode_message(envelope: &[u8]) -> Result<Message, SessionError> {
    if envelope.len() < MESSAGE_HEADER_BYTES {
        return Err(SessionError::Malformed("message shorter than header"));
    }
    let tag = u16::from_be_bytes([envelope[0], envelope[1]]);
    let mut seq_bytes = [0u8; 8];
    seq_bytes.copy_from_slice(&envelope[2..MESSAGE_HEADER_BYTES]);
    Ok(Message {
        tag,
        seq: u64::from_be_bytes(seq_bytes),
        payload: envelope[MESSAGE_HEADER_BYTES..].to_vec(),
    })
}

/// Incremental decoder for byte sources with arbitrary chunk
/// boundaries (partial reads / coalesced writes). Wire shape is the
/// transport LP4 frame around [`encode_message`] output. The QUIC path
/// does not need this (the transport exact-reads whole frames); it is
/// provided for stream sources above/below that deliver raw chunks and
/// is unit-tested for split and sticky frames. An oversize declared
/// length is rejected from the prefix alone, before buffering payload.
#[derive(Debug, Default)]
pub struct MessageDecoder {
    buf: Vec<u8>,
}

impl MessageDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one chunk; returns every message completed by it (possibly
    /// none, possibly several). On error the decoder is unusable and
    /// must be discarded (the byte stream is desynchronised).
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<Result<Message, SessionError>> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < 4 {
                break;
            }
            let len =
                u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
            if len == 0 || len > MAX_ENVELOPE_BYTES {
                out.push(Err(SessionError::Malformed(
                    "declared frame length out of range",
                )));
                self.buf.clear();
                break;
            }
            if self.buf.len() < 4 + len {
                break;
            }
            let frame: Vec<u8> = self.buf.drain(..4 + len).skip(4).collect();
            out.push(decode_message(&frame));
        }
        out
    }
}

/// Errors of the session channel layer.
#[derive(Debug)]
pub enum SessionError {
    /// Payload exceeds the channel cap. The channel stays alive.
    Oversize {
        kind: ChannelKind,
        size: usize,
        cap: usize,
    },
    /// Tag 0 is reserved for the channel hello.
    ReservedTag,
    /// Malformed wire data from the peer.
    Malformed(&'static str),
    /// Channel sender was closed (locally half-closed or aborted).
    ChannelClosed { kind: ChannelKind },
    /// The underlying QUIC transport failed / connection is gone.
    Transport(TransportError),
    /// Channel open/accept did not complete within the deadline.
    OpenTimeout,
    /// Peer violated the channel-open handshake (bad/duplicate hello).
    OpenRejected(&'static str),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::Oversize { kind, size, cap } => {
                write!(f, "{kind} message of {size} bytes exceeds cap {cap}")
            }
            SessionError::ReservedTag => f.write_str("tag 0 is reserved for channel hello"),
            SessionError::Malformed(why) => write!(f, "malformed message: {why}"),
            SessionError::ChannelClosed { kind } => write!(f, "{kind} channel is closed"),
            SessionError::Transport(e) => write!(f, "transport error: {e}"),
            SessionError::OpenTimeout => f.write_str("channel open timed out"),
            SessionError::OpenRejected(why) => write!(f, "channel open rejected: {why}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<TransportError> for SessionError {
    fn from(e: TransportError) -> Self {
        SessionError::Transport(e)
    }
}

/// One framed byte channel, sending half. The QUIC implementation is
/// the production path; the in-memory implementation
/// ([`Session::pair_memory`]) exists so the full server/agent/
/// controller stack can run end-to-end in one process without UDP
/// (sandbox/CI evidence). Both carry the same LP4-framed envelopes:
/// `send_frame` takes the bare envelope (header + payload), exactly
/// like `QuicSendStream::send_frame`.
pub trait FrameSender: Send {
    fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> FrameFuture<'a, ()>;
    /// Half-close: no more frames; the peer receiver sees EOF after
    /// the last queued frame.
    fn finish<'a>(&'a mut self) -> FrameFuture<'a, ()>;
}

/// One framed byte channel, receiving half. `Ok(None)` = peer
/// half-close (EOF after the last frame).
/// Boxed frame future returned by the transport traits.
pub type FrameFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, SessionError>> + Send + 'a>>;

/// Crossed close-signal pair for in-memory sessions.
type MemoryClose = (watch::Sender<Option<bool>>, watch::Receiver<Option<bool>>);

pub trait FrameReceiver: Send {
    fn recv_frame<'a>(&'a mut self) -> FrameFuture<'a, Option<Vec<u8>>>;
}

impl FrameSender for QuicSendStream {
    fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> FrameFuture<'a, ()> {
        Box::pin(async move {
            QuicSendStream::send_frame(self, frame)
                .await
                .map_err(Into::into)
        })
    }
    fn finish<'a>(&'a mut self) -> FrameFuture<'a, ()> {
        Box::pin(async move { QuicSendStream::finish(self).await.map_err(Into::into) })
    }
}

impl FrameReceiver for QuicRecvStream {
    fn recv_frame<'a>(&'a mut self) -> FrameFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            match QuicRecvStream::recv_frame(self).await {
                Ok(bytes) => Ok(Some(bytes)),
                Err(TransportError::UnexpectedEndOfStream) => Ok(None),
                Err(e) => Err(SessionError::Transport(e)),
            }
        })
    }
}

/// In-memory framed channel (bounded: backpressure is real, a slow
/// receiver fills the bound instead of unbounded memory).
struct MemoryFrameSender {
    tx: Option<mpsc::Sender<Vec<u8>>>,
}

impl FrameSender for MemoryFrameSender {
    fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> FrameFuture<'a, ()> {
        let frame = frame.to_vec();
        Box::pin(async move {
            match &self.tx {
                Some(tx) => tx
                    .send(frame)
                    .await
                    .map_err(|_| SessionError::Malformed("memory channel closed")),
                None => Err(SessionError::Malformed("memory channel finished")),
            }
        })
    }
    fn finish<'a>(&'a mut self) -> FrameFuture<'a, ()> {
        self.tx = None;
        Box::pin(async { Ok(()) })
    }
}

struct MemoryFrameReceiver {
    rx: mpsc::Receiver<Vec<u8>>,
}

impl FrameReceiver for MemoryFrameReceiver {
    fn recv_frame<'a>(&'a mut self) -> FrameFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move { Ok(self.rx.recv().await) })
    }
}

/// Direction of a channel half, for close events.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Direction {
    Send,
    Recv,
}

/// Lifecycle and channel events, aligned with the protocol state
/// machine vocabulary. Delivered on the receiver from
/// [`Session::take_event_receiver`]. The queue is bounded
/// ([`SessionConfig::event_capacity`]); emitting never blocks. When
/// full, the oldest non-critical event is evicted first, a
/// non-critical event is dropped if only critical ones are queued,
/// and a critical event evicts the oldest critical one only as a
/// last resort. Every eviction/drop is counted
/// ([`Session::dropped_events`]); lifecycle truth itself also lives
/// in [`Session::state`], which is updated synchronously and never
/// depends on the consumer draining events.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum SessionEvent {
    /// All four channels are open (channel layer ≈ `TransportReady`).
    Opened,
    ChannelOpened {
        kind: ChannelKind,
    },
    /// One channel half ended. `graceful` = clean FIN / local close.
    ChannelClosed {
        kind: ChannelKind,
        direction: Direction,
        graceful: bool,
    },
    /// Connection lost unexpectedly (≈ `TransportLost`). Queued input
    /// is discarded, never replayed; see `InputDiscarded`.
    TransportLost {
        reason: String,
    },
    /// Upper layer started recovery / re-authentication
    /// (≈ `Recovering`), via [`Session::mark_recovering`].
    Recovering,
    /// Graceful local close (≈ `Closed`).
    Closed,
    /// Unwritten input messages discarded on transport loss.
    InputDiscarded {
        count: u64,
    },
    /// Upper layer must release any logically-held keys/buttons now.
    ReleaseLogicalKeys,
    /// A peer message over the channel cap was discarded; the channel
    /// remains alive.
    OversizeRejected {
        kind: ChannelKind,
        size: usize,
        cap: usize,
    },
}

impl SessionEvent {
    /// Critical events carry lifecycle / safety truth (session ended,
    /// keys must be released, input was discarded). The bounded
    /// event queue evicts non-critical events before ever dropping
    /// one of these.
    pub const fn is_critical(&self) -> bool {
        matches!(
            self,
            SessionEvent::Opened
                | SessionEvent::TransportLost { .. }
                | SessionEvent::Recovering
                | SessionEvent::Closed
                | SessionEvent::InputDiscarded { .. }
                | SessionEvent::ReleaseLogicalKeys
        )
    }
}

/// Per-channel counters (payload bytes; header/LP4 not counted).
#[derive(Debug, Default)]
struct ChannelStats {
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    messages_sent: AtomicU64,
    messages_received: AtomicU64,
    dropped_oldest: AtomicU64,
    oversize_rejected: AtomicU64,
    seq_gap_messages: AtomicU64,
    input_discarded: AtomicU64,
}

/// Point-in-time copy of [`ChannelStats`].
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
pub struct ChannelStatsSnapshot {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub messages_sent: u64,
    pub messages_received: u64,
    /// Desktop frames dropped by the drop-oldest policy (sender side).
    pub dropped_oldest: u64,
    /// Oversize messages rejected (send-side refusal + recv discard).
    pub oversize_rejected: u64,
    /// Missing sequence numbers observed by the receiver.
    pub seq_gap_messages: u64,
    /// Input messages discarded unwritten on transport loss.
    pub input_discarded: u64,
}

impl ChannelStats {
    fn snapshot(&self) -> ChannelStatsSnapshot {
        ChannelStatsSnapshot {
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            messages_sent: self.messages_sent.load(Ordering::Relaxed),
            messages_received: self.messages_received.load(Ordering::Relaxed),
            dropped_oldest: self.dropped_oldest.load(Ordering::Relaxed),
            oversize_rejected: self.oversize_rejected.load(Ordering::Relaxed),
            seq_gap_messages: self.seq_gap_messages.load(Ordering::Relaxed),
            input_discarded: self.input_discarded.load(Ordering::Relaxed),
        }
    }
}

/// Session tuning. Defaults align with the protocol limits.
#[derive(Debug, Copy, Clone)]
pub struct SessionConfig {
    /// Bounded queue capacity for control / input / file senders.
    pub queue_capacity: usize,
    /// Bounded queue capacity for the lossy desktop sender.
    pub desktop_queue_capacity: usize,
    /// Bounded lifecycle-event queue capacity (see
    /// [`DEFAULT_EVENT_CAPACITY`]). Clamped to at least 1.
    pub event_capacity: usize,
    /// Optional payload-cap override applied to every channel
    /// (clamped to the envelope-derived maximum). `None` = protocol
    /// defaults per channel. Exists for tests and future tuning;
    /// production callers should keep the defaults so both peers agree.
    pub max_payload_bytes: Option<usize>,
    /// Deadline for opening / accepting the four channel streams.
    pub channel_open_timeout: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            desktop_queue_capacity: DEFAULT_DESKTOP_QUEUE_CAPACITY,
            event_capacity: DEFAULT_EVENT_CAPACITY,
            max_payload_bytes: None,
            channel_open_timeout: DEFAULT_CHANNEL_OPEN_TIMEOUT,
        }
    }
}

impl SessionConfig {
    fn cap_for(&self, kind: ChannelKind) -> usize {
        let hard_max = MAX_ENVELOPE_BYTES - MESSAGE_HEADER_BYTES;
        match self.max_payload_bytes {
            Some(cap) => cap.min(hard_max),
            None => kind.default_max_payload_bytes(),
        }
    }

    fn capacity_for(&self, kind: ChannelKind) -> usize {
        let cap = if kind.is_lossy() {
            self.desktop_queue_capacity
        } else {
            self.queue_capacity
        };
        cap.max(1)
    }
}

struct Queued {
    tag: u16,
    seq: u64,
    payload: Vec<u8>,
}

#[derive(Default)]
struct QueueState {
    items: VecDeque<Queued>,
    /// Local half-close: writer drains, then FIN.
    closed: bool,
    /// Transport gone: items discarded, sends fail.
    aborted: bool,
    /// Items discarded by abort, awaiting writer accounting.
    discarded: u64,
}

/// Bounded sender queue with reliable (await space) and lossy
/// (drop-oldest) enqueue policies.
struct BoundedQueue {
    state: Mutex<QueueState>,
    capacity: usize,
    not_empty: Notify,
    not_full: Notify,
}

impl BoundedQueue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(QueueState::default()),
            capacity,
            not_empty: Notify::new(),
            not_full: Notify::new(),
        }
    }

    fn len(&self) -> usize {
        self.state.lock().expect("queue lock").items.len()
    }

    /// Reliable enqueue: awaits space (backpressure to the caller).
    async fn push_reliable(&self, item: Queued) -> Result<(), ()> {
        let mut item = item;
        loop {
            let notified = self.not_full.notified();
            tokio::pin!(notified);
            {
                let mut state = self.state.lock().expect("queue lock");
                if state.closed || state.aborted {
                    return Err(());
                }
                if state.items.len() < self.capacity {
                    state.items.push_back(item);
                    drop(state);
                    self.not_empty.notify_waiters();
                    return Ok(());
                }
                // Register for wakeup while still holding the lock so
                // a concurrent pop cannot slip its notify past us.
                notified.as_mut().enable();
            }
            notified.await;
            // Re-check from the top; `item` was not consumed.
            let _ = &mut item;
        }
    }

    /// Lossy enqueue (desktop): never blocks; drops the oldest queued
    /// item when full. Returns how many items were dropped (0 or 1).
    fn push_lossy(&self, item: Queued) -> Result<u64, ()> {
        let mut state = self.state.lock().expect("queue lock");
        if state.closed || state.aborted {
            return Err(());
        }
        let mut dropped = 0;
        while state.items.len() >= self.capacity {
            state.items.pop_front();
            dropped += 1;
        }
        state.items.push_back(item);
        drop(state);
        self.not_empty.notify_waiters();
        Ok(dropped)
    }

    /// Writer side: next item, or `None` when closed-and-drained or
    /// aborted. Discarded-on-abort items are accounted via
    /// [`BoundedQueue::take_discarded`].
    async fn pop(&self) -> Option<Queued> {
        loop {
            let notified = self.not_empty.notified();
            tokio::pin!(notified);
            {
                let mut state = self.state.lock().expect("queue lock");
                if let Some(item) = state.items.pop_front() {
                    drop(state);
                    self.not_full.notify_waiters();
                    return Some(item);
                }
                if state.closed || state.aborted {
                    return None;
                }
                notified.as_mut().enable();
            }
            notified.await;
        }
    }

    /// Local half-close: no new sends; writer drains then FINs.
    fn close(&self) {
        let mut state = self.state.lock().expect("queue lock");
        state.closed = true;
        drop(state);
        self.not_empty.notify_waiters();
        self.not_full.notify_waiters();
    }

    /// Transport lost: discard everything queued, fail waiting sends.
    fn abort(&self) {
        let mut state = self.state.lock().expect("queue lock");
        if !state.aborted {
            state.aborted = true;
            state.discarded += state.items.len() as u64;
            state.items.clear();
        }
        drop(state);
        self.not_empty.notify_waiters();
        self.not_full.notify_waiters();
    }

    fn is_aborted(&self) -> bool {
        self.state.lock().expect("queue lock").aborted
    }

    fn take_discarded(&self) -> u64 {
        let mut state = self.state.lock().expect("queue lock");
        std::mem::take(&mut state.discarded)
    }
}

/// Bounded lifecycle-event queue (resource budget P1-01: at most
/// `capacity` events retained per session, regardless of peer
/// behaviour). Emitting never blocks the channel layer.
struct EventQueue {
    state: Mutex<EventQueueState>,
    notify: Notify,
    capacity: usize,
}

#[derive(Default)]
struct EventQueueState {
    items: VecDeque<SessionEvent>,
    /// Events evicted or dropped because the queue was full.
    dropped: u64,
    senders: usize,
    closed: bool,
}

impl EventQueue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(EventQueueState::default()),
            notify: Notify::new(),
            capacity: capacity.max(1),
        }
    }

    fn push(&self, event: SessionEvent) {
        {
            let mut state = self.state.lock().expect("event queue lock");
            if state.items.len() < self.capacity {
                state.items.push_back(event);
            } else if let Some(pos) = state.items.iter().position(|e| !e.is_critical()) {
                // Evict the oldest non-critical event; lifecycle
                // truth is retained ahead of diagnostics.
                state.items.remove(pos);
                state.dropped += 1;
                state.items.push_back(event);
            } else if event.is_critical() {
                // Only critical events queued: last-resort eviction
                // of the oldest, still counted, and `Session::state`
                // remains the synchronous source of truth.
                state.items.pop_front();
                state.dropped += 1;
                state.items.push_back(event);
            } else {
                state.dropped += 1;
                return;
            }
        }
        self.notify.notify_waiters();
    }

    fn dropped(&self) -> u64 {
        self.state.lock().expect("event queue lock").dropped
    }
}

/// Sending handle for the bounded event queue. Cloneable; the queue
/// closes when the last handle is dropped.
struct EventTx {
    queue: Arc<EventQueue>,
}

impl EventTx {
    fn new(queue: Arc<EventQueue>) -> Self {
        queue.state.lock().expect("event queue lock").senders += 1;
        Self { queue }
    }
}

impl Clone for EventTx {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.queue))
    }
}

impl Drop for EventTx {
    fn drop(&mut self) {
        let closed = {
            let mut state = self.queue.state.lock().expect("event queue lock");
            state.senders -= 1;
            if state.senders == 0 {
                state.closed = true;
            }
            state.closed
        };
        if closed {
            self.queue.notify.notify_waiters();
        }
    }
}

/// Receiving half of the bounded lifecycle-event queue. `recv`
/// returns `None` once every sender is gone and the queue drained.
pub struct EventReceiver {
    queue: Arc<EventQueue>,
}

impl fmt::Debug for EventReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventReceiver")
            .field("dropped", &self.dropped_events())
            .finish()
    }
}

impl EventReceiver {
    pub async fn recv(&mut self) -> Option<SessionEvent> {
        loop {
            let notified = self.queue.notify.notified();
            tokio::pin!(notified);
            {
                let mut state = self.queue.state.lock().expect("event queue lock");
                if let Some(event) = state.items.pop_front() {
                    return Some(event);
                }
                if state.closed {
                    return None;
                }
                notified.as_mut().enable();
            }
            notified.await;
        }
    }

    /// Non-blocking receive: `None` when empty (or closed-drained).
    pub fn try_recv(&mut self) -> Option<SessionEvent> {
        self.queue
            .state
            .lock()
            .expect("event queue lock")
            .items
            .pop_front()
    }

    /// Events evicted/dropped so far because the queue was full.
    pub fn dropped_events(&self) -> u64 {
        self.queue.dropped()
    }
}

fn emit(events: &EventTx, event: SessionEvent) {
    // Bounded and non-blocking: a slow or absent consumer can never
    // stall the channel layer or grow memory without limit.
    events.queue.push(event);
}

/// Sending half of one channel. Cloneable: clones share the queue,
/// sequence counter and stats. Closing any clone half-closes the
/// channel (writer drains queued messages, then sends FIN; the peer
/// receiver sees end-of-stream after the last message, while the
/// reverse direction stays open).
#[derive(Clone)]
pub struct ChannelSender {
    kind: ChannelKind,
    queue: Arc<BoundedQueue>,
    seq: Arc<AtomicU64>,
    stats: Arc<ChannelStats>,
    cap: usize,
}

impl fmt::Debug for ChannelSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelSender")
            .field("kind", &self.kind)
            .field("queued", &self.queue.len())
            .finish()
    }
}

impl ChannelSender {
    pub fn kind(&self) -> ChannelKind {
        self.kind
    }

    /// Drop queued-but-unsent messages (session teardown: stale
    /// frames must not leak into the next session on this channel).
    pub fn clear_pending(&self) {
        let mut state = self.queue.state.lock().expect("queue lock");
        state.discarded += state.items.len() as u64;
        state.items.clear();
        drop(state);
        self.queue.not_full.notify_waiters();
    }

    /// True after local half-close or transport abort.
    pub fn is_closed(&self) -> bool {
        let state = self.queue.state.lock().expect("queue lock");
        state.closed || state.aborted
    }

    /// Messages currently queued unwritten.
    pub fn queued_len(&self) -> usize {
        self.queue.len()
    }

    pub fn stats(&self) -> ChannelStatsSnapshot {
        self.stats.snapshot()
    }

    /// Enqueue one message; returns its sequence number.
    ///
    /// Control / input / file await queue space (backpressure).
    /// Desktop never blocks: a full queue drops its oldest frame.
    /// Oversize payloads and the reserved tag 0 are refused before
    /// enqueueing; the channel stays alive either way.
    pub async fn send(&self, tag: u16, payload: Vec<u8>) -> Result<u64, SessionError> {
        if tag == TAG_CHANNEL_HELLO {
            return Err(SessionError::ReservedTag);
        }
        if payload.len() > self.cap {
            self.stats.oversize_rejected.fetch_add(1, Ordering::Relaxed);
            return Err(SessionError::Oversize {
                kind: self.kind,
                size: payload.len(),
                cap: self.cap,
            });
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let item = Queued { tag, seq, payload };
        let result = if self.kind.is_lossy() {
            match self.queue.push_lossy(item) {
                Ok(dropped) => {
                    if dropped > 0 {
                        self.stats
                            .dropped_oldest
                            .fetch_add(dropped, Ordering::Relaxed);
                    }
                    Ok(())
                }
                Err(()) => Err(()),
            }
        } else {
            self.queue.push_reliable(item).await
        };
        result
            .map(|()| seq)
            .map_err(|()| SessionError::ChannelClosed { kind: self.kind })
    }

    /// Send one QFCT message: the session tag is the QFCT type
    /// number, so relays forward by tag without parsing payloads.
    pub async fn send_qfct(&self, payload: Vec<u8>) -> Result<u64, SessionError> {
        let kind = wire::message_type(&payload)
            .ok_or(SessionError::Malformed("payload is not a QFCT message"))?;
        self.send(u16::from(kind), payload).await
    }

    /// Half-close this channel's send direction: queued messages are
    /// still written, then FIN. Later sends fail with
    /// [`SessionError::ChannelClosed`]. Idempotent.
    pub fn close(&self) {
        self.queue.close();
    }
}

/// Receiving half of one channel. `recv` returns `Ok(None)` on peer
/// half-close (FIN after the last message); the reverse direction is
/// unaffected.
pub struct ChannelReceiver {
    kind: ChannelKind,
    stream: Box<dyn FrameReceiver>,
    stats: Arc<ChannelStats>,
    cap: usize,
    last_seq: Option<u64>,
    ended: bool,
    events: EventTx,
}

impl fmt::Debug for ChannelReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelReceiver")
            .field("kind", &self.kind)
            .field("ended", &self.ended)
            .finish()
    }
}

impl ChannelReceiver {
    pub fn kind(&self) -> ChannelKind {
        self.kind
    }

    /// Discard every already-queued message without blocking
    /// (session teardown drain).
    pub async fn drain(&mut self) {
        while let Ok(Ok(Some(_))) =
            tokio::time::timeout(std::time::Duration::ZERO, self.recv()).await
        {}
    }

    pub fn stats(&self) -> ChannelStatsSnapshot {
        self.stats.snapshot()
    }

    /// Receive the next message. An oversize peer message is discarded
    /// and reported as [`SessionError::Oversize`] (plus an
    /// [`SessionEvent::OversizeRejected`]); call again for the next
    /// message — the channel is still alive.
    pub async fn recv(&mut self) -> Result<Option<Message>, SessionError> {
        if self.ended {
            return Ok(None);
        }
        let envelope = match self.stream.recv_frame().await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                self.ended = true;
                emit(
                    &self.events,
                    SessionEvent::ChannelClosed {
                        kind: self.kind,
                        direction: Direction::Recv,
                        graceful: true,
                    },
                );
                return Ok(None);
            }
            Err(e) => {
                self.ended = true;
                emit(
                    &self.events,
                    SessionEvent::ChannelClosed {
                        kind: self.kind,
                        direction: Direction::Recv,
                        graceful: false,
                    },
                );
                return Err(e);
            }
        };
        let message = decode_message(&envelope)?;
        if message.tag == TAG_CHANNEL_HELLO {
            return Err(SessionError::Malformed("hello tag after channel open"));
        }
        if message.payload.len() > self.cap {
            self.stats.oversize_rejected.fetch_add(1, Ordering::Relaxed);
            emit(
                &self.events,
                SessionEvent::OversizeRejected {
                    kind: self.kind,
                    size: message.payload.len(),
                    cap: self.cap,
                },
            );
            // Still advance seq tracking so the discard is not later
            // miscounted as a sequence gap.
            self.observe_seq(message.seq);
            return Err(SessionError::Oversize {
                kind: self.kind,
                size: message.payload.len(),
                cap: self.cap,
            });
        }
        self.observe_seq(message.seq);
        self.stats
            .bytes_received
            .fetch_add(message.payload.len() as u64, Ordering::Relaxed);
        self.stats.messages_received.fetch_add(1, Ordering::Relaxed);
        Ok(Some(message))
    }

    fn observe_seq(&mut self, seq: u64) {
        if let Some(last) = self.last_seq {
            if seq > last + 1 {
                self.stats
                    .seq_gap_messages
                    .fetch_add(seq - last - 1, Ordering::Relaxed);
            }
        }
        if self.last_seq.is_none_or(|last| seq > last) {
            self.last_seq = Some(seq);
        }
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum Lifecycle {
    Open,
    TransportLost,
    Recovering,
    Closed,
}

type StreamPair = (Box<dyn FrameSender>, Box<dyn FrameReceiver>);

/// One session: four channels over one QUIC connection (or, for
/// in-process tests, over in-memory frame pipes).
///
/// Construct with [`Session::open`] (initiator) or [`Session::accept`]
/// (responder) over an established [`QuicConnection`]. The connection
/// must be dedicated to this session: the four channel streams are the
/// only streams opened/accepted on it.
pub struct Session {
    conn: Option<QuicConnection>,
    /// Local close signal: `Some(graceful)` once close()/abort() ran.
    /// For memory sessions this is also how the peer learns of the
    /// ending (QUIC sessions observe it via the connection).
    close_tx: watch::Sender<Option<bool>>,
    senders: [ChannelSender; 4],
    receivers: Mutex<[Option<ChannelReceiver>; 4]>,
    events_rx: Mutex<Option<EventReceiver>>,
    events_tx: EventTx,
    lifecycle: Arc<Mutex<Lifecycle>>,
    graceful_close: Arc<AtomicBool>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("conn", &self.conn)
            .field("state", &self.state())
            .finish()
    }
}

impl Session {
    /// Initiator side: open the four channel streams and identify each
    /// with its hello frame.
    pub async fn open(conn: QuicConnection, config: SessionConfig) -> Result<Self, SessionError> {
        let deadline = config.channel_open_timeout;
        let mut streams: [Option<StreamPair>; 4] = [None, None, None, None];
        let open_all = async {
            for kind in ChannelKind::ALL {
                let (mut send, recv) = conn.open_bi().await?;
                let hello = encode_message(TAG_CHANNEL_HELLO, 0, &[kind.as_u8()]);
                send.send_frame(&hello).await?;
                streams[kind.index()] = Some((Box::new(send), Box::new(recv)));
            }
            Ok::<(), SessionError>(())
        };
        tokio::time::timeout(deadline, open_all)
            .await
            .map_err(|_| SessionError::OpenTimeout)??;
        Ok(Self::assemble(Some(conn), None, config, streams))
    }

    /// Responder side: accept four streams and classify each by its
    /// hello frame. A bad or duplicate hello rejects the session.
    pub async fn accept(conn: QuicConnection, config: SessionConfig) -> Result<Self, SessionError> {
        let deadline = config.channel_open_timeout;
        let mut streams: [Option<StreamPair>; 4] = [None, None, None, None];
        let accept_all = async {
            for _ in 0..4 {
                let (send, mut recv) = conn.accept_bi().await?;
                let envelope = recv.recv_frame().await?;
                let hello = decode_message(&envelope)?;
                if hello.tag != TAG_CHANNEL_HELLO || hello.payload.len() != 1 {
                    return Err(SessionError::OpenRejected("first frame is not a hello"));
                }
                let kind = ChannelKind::from_u8(hello.payload[0])
                    .ok_or(SessionError::OpenRejected("unknown channel id in hello"))?;
                if streams[kind.index()].is_some() {
                    return Err(SessionError::OpenRejected("duplicate channel hello"));
                }
                streams[kind.index()] = Some((Box::new(send), Box::new(recv)));
            }
            Ok::<(), SessionError>(())
        };
        tokio::time::timeout(deadline, accept_all)
            .await
            .map_err(|_| SessionError::OpenTimeout)??;
        Ok(Self::assemble(Some(conn), None, config, streams))
    }

    /// Two sessions wired back-to-back in memory (no UDP): the same
    /// channel layer, queues, caps and lifecycle events as QUIC, over
    /// bounded in-process frame channels. This is the transport the
    /// end-to-end integration test runs on; it is not a production
    /// transport and grants no capability by itself.
    pub fn pair_memory(config: SessionConfig) -> (Self, Self) {
        // Per channel: a->b and b->a bounded frame pipes.
        let mut a_streams: [Option<StreamPair>; 4] = [None, None, None, None];
        let mut b_streams: [Option<StreamPair>; 4] = [None, None, None, None];
        for kind in ChannelKind::ALL {
            let (a_tx, b_rx) = mpsc::channel::<Vec<u8>>(64);
            let (b_tx, a_rx) = mpsc::channel::<Vec<u8>>(64);
            a_streams[kind.index()] = Some((
                Box::new(MemoryFrameSender { tx: Some(a_tx) }),
                Box::new(MemoryFrameReceiver { rx: a_rx }),
            ));
            b_streams[kind.index()] = Some((
                Box::new(MemoryFrameSender { tx: Some(b_tx) }),
                Box::new(MemoryFrameReceiver { rx: b_rx }),
            ));
        }
        // Cross close signals: each side's monitor watches the peer's
        // close_tx so close()/abort() surface on both ends.
        let (a_close_tx, a_close_rx) = watch::channel::<Option<bool>>(None);
        let (b_close_tx, b_close_rx) = watch::channel::<Option<bool>>(None);
        let a = Self::assemble(None, Some((a_close_tx, b_close_rx)), config, a_streams);
        let b = Self::assemble(None, Some((b_close_tx, a_close_rx)), config, b_streams);
        (a, b)
    }

    fn assemble(
        conn: Option<QuicConnection>,
        memory_close: Option<MemoryClose>,
        config: SessionConfig,
        streams: [Option<StreamPair>; 4],
    ) -> Self {
        let event_queue = Arc::new(EventQueue::new(config.event_capacity));
        let events_tx = EventTx::new(Arc::clone(&event_queue));
        let events_rx = EventReceiver { queue: event_queue };
        let lifecycle = Arc::new(Mutex::new(Lifecycle::Open));
        let graceful_close = Arc::new(AtomicBool::new(false));
        let (close_tx, peer_close_rx) = match memory_close {
            Some((tx, rx)) => (tx, Some(rx)),
            None => (watch::channel::<Option<bool>>(None).0, None),
        };

        let mut senders: Vec<ChannelSender> = Vec::with_capacity(4);
        let mut receivers: [Option<ChannelReceiver>; 4] = [None, None, None, None];
        let mut queues: Vec<Arc<BoundedQueue>> = Vec::with_capacity(4);

        for (index, slot) in streams.into_iter().enumerate() {
            let kind = ChannelKind::ALL[index];
            let (send_stream, recv_stream) = slot.expect("all four channels classified");
            let stats = Arc::new(ChannelStats::default());
            let queue = Arc::new(BoundedQueue::new(config.capacity_for(kind)));
            queues.push(Arc::clone(&queue));
            senders.push(ChannelSender {
                kind,
                queue: Arc::clone(&queue),
                seq: Arc::new(AtomicU64::new(0)),
                stats: Arc::clone(&stats),
                cap: config.cap_for(kind),
            });
            receivers[index] = Some(ChannelReceiver {
                kind,
                stream: recv_stream,
                stats: Arc::clone(&stats),
                cap: config.cap_for(kind),
                last_seq: None,
                ended: false,
                events: events_tx.clone(),
            });
            tokio::spawn(writer_task(
                kind,
                send_stream,
                queue,
                stats,
                events_tx.clone(),
                Arc::clone(&graceful_close),
            ));
            emit(&events_tx, SessionEvent::ChannelOpened { kind });
        }
        let senders: [ChannelSender; 4] = senders.try_into().expect("four senders");

        // Connection monitor: transport loss aborts every sender queue
        // (input accounting happens in the input writer task, the one
        // place that knows both queued and in-flight counts) and
        // surfaces TransportLost / Closed exactly once.
        {
            let conn = conn.clone();
            let events = events_tx.clone();
            let lifecycle = Arc::clone(&lifecycle);
            let graceful = Arc::clone(&graceful_close);
            let mut own_close_rx = close_tx.subscribe();
            tokio::spawn(async move {
                // Wait for the ending, whichever transport: QUIC
                // connection closed, peer memory close, or local
                // close()/abort(). Returns (graceful, reason).
                let (was_graceful, reason) = tokio::select! {
                    reason = async {
                        match &conn {
                            Some(conn) => Some(conn.closed().await),
                            None => std::future::pending().await,
                        }
                    } => {
                        let reason = reason.expect("quic branch");
                        // Graceful = we closed locally, or the peer
                        // closed with application code 0
                        // (Session::close). Any other ending (timeout,
                        // reset, abort code) is transport loss.
                        let peer_graceful = matches!(
                            &reason,
                            quinn::ConnectionError::ApplicationClosed(close)
                                if close.error_code == quinn::VarInt::from_u32(0)
                        );
                        (
                            graceful.load(Ordering::Relaxed) || peer_graceful,
                            reason.to_string(),
                        )
                    }
                    peer = async {
                        match peer_close_rx {
                            Some(mut rx) => {
                                let _ = rx.wait_for(|v| v.is_some()).await;
                                *rx.borrow()
                            }
                            None => std::future::pending().await,
                        }
                    } => (peer.unwrap_or(false), "peer closed".to_string()),
                    own = async {
                        let _ = own_close_rx.wait_for(|v| v.is_some()).await;
                        *own_close_rx.borrow()
                    } => (own.unwrap_or(false), "local close".to_string()),
                };
                for queue in &queues {
                    queue.abort();
                }
                {
                    let mut state = lifecycle.lock().expect("lifecycle lock");
                    *state = if was_graceful {
                        Lifecycle::Closed
                    } else {
                        Lifecycle::TransportLost
                    };
                }
                // Logical keys must be released on every ending.
                emit(&events, SessionEvent::ReleaseLogicalKeys);
                if was_graceful {
                    emit(&events, SessionEvent::Closed);
                } else {
                    emit(&events, SessionEvent::TransportLost { reason });
                }
            });
        }

        emit(&events_tx, SessionEvent::Opened);
        Self {
            conn,
            close_tx,
            senders,
            receivers: Mutex::new(receivers),
            events_rx: Mutex::new(Some(events_rx)),
            events_tx,
            lifecycle,
            graceful_close,
        }
    }

    /// Clone of the sender for `kind` (shares queue/seq/stats).
    pub fn sender(&self, kind: ChannelKind) -> ChannelSender {
        self.senders[kind.index()].clone()
    }

    /// Take the receiver for `kind`. Each receiver can be taken once;
    /// later calls return `None`.
    pub fn take_receiver(&self, kind: ChannelKind) -> Option<ChannelReceiver> {
        self.receivers.lock().expect("receivers lock")[kind.index()].take()
    }

    /// Take the lifecycle event receiver (once). The queue behind it
    /// is bounded; see [`SessionEvent`] for the full-queue policy.
    pub fn take_event_receiver(&self) -> Option<EventReceiver> {
        self.events_rx.lock().expect("events lock").take()
    }

    /// Lifecycle events evicted/dropped because the bounded event
    /// queue was full. Non-zero means the consumer is not keeping
    /// up; [`Session::state`] still reports lifecycle truth.
    pub fn dropped_events(&self) -> u64 {
        self.events_tx.queue.dropped()
    }

    /// Channel-layer lifecycle mapped onto the protocol vocabulary.
    /// `Open` maps to `TransportReady`: authorization states
    /// (`Authorized`, `InputReady`, …) are owned above this layer.
    pub fn state(&self) -> SessionState {
        match *self.lifecycle.lock().expect("lifecycle lock") {
            Lifecycle::Open => SessionState::TransportReady,
            Lifecycle::TransportLost => SessionState::TransportLost,
            Lifecycle::Recovering => SessionState::Recovering,
            Lifecycle::Closed => SessionState::Closed,
        }
    }

    pub fn stats(&self, kind: ChannelKind) -> ChannelStatsSnapshot {
        self.senders[kind.index()].stats()
    }

    /// Upper layer started recovery / re-authentication after
    /// transport loss. Emits [`SessionEvent::Recovering`]. Re-dialling
    /// and re-authenticating are the upper layer's job; a recovered
    /// session is a new `Session` over a new connection.
    /// TODO(session-recovery): no in-place channel rebind yet — the
    /// protocol requires a fresh handshake and generation bump before
    /// input resumes, which this layer cannot perform on its own.
    pub fn mark_recovering(&self) {
        let mut state = self.lifecycle.lock().expect("lifecycle lock");
        if *state == Lifecycle::TransportLost {
            *state = Lifecycle::Recovering;
            drop(state);
            emit(&self.events_tx, SessionEvent::Recovering);
        }
    }

    /// Graceful close: the peer observes an application close with
    /// code 0; this side emits [`SessionEvent::Closed`], not
    /// `TransportLost`. Queued unwritten messages are discarded.
    pub fn close(&self) {
        self.graceful_close.store(true, Ordering::Relaxed);
        let _ = self.close_tx.send(Some(true));
        if let Some(conn) = &self.conn {
            conn.close(0, b"session closed");
        }
    }

    /// Abrupt close (simulates / performs a hard teardown): the peer
    /// observes transport loss. This side also reports
    /// `TransportLost` unless `close()` was called first.
    pub fn abort(&self) {
        let _ = self.close_tx.send(Some(false));
        if let Some(conn) = &self.conn {
            conn.close(1, b"session aborted");
        }
    }

    /// The underlying QUIC connection, if any (address / stable id
    /// for logging). `None` for in-memory sessions.
    pub fn connection(&self) -> Option<&QuicConnection> {
        self.conn.as_ref()
    }
}

/// Drain one channel queue onto its QUIC stream. Owns input-discard
/// accounting: it alone knows queued + in-flight unwritten counts.
async fn writer_task(
    kind: ChannelKind,
    mut stream: Box<dyn FrameSender>,
    queue: Arc<BoundedQueue>,
    stats: Arc<ChannelStats>,
    events: EventTx,
    graceful_close: Arc<AtomicBool>,
) {
    let mut graceful = true;
    let mut in_flight_failed: u64 = 0;
    while let Some(item) = queue.pop().await {
        let payload_len = item.payload.len() as u64;
        let frame = encode_message(item.tag, item.seq, &item.payload);
        match stream.send_frame(&frame).await {
            Ok(()) => {
                stats.bytes_sent.fetch_add(payload_len, Ordering::Relaxed);
                stats.messages_sent.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                graceful = false;
                in_flight_failed = 1;
                queue.abort();
                break;
            }
        }
    }
    if queue.is_aborted() {
        graceful = false;
    }
    if graceful {
        // Closed-and-drained (half-close): send FIN.
        // FIN only means something if the connection is still alive;
        // ignore failure either way.
        let _ = stream.finish().await;
    }
    let discarded = queue.take_discarded() + in_flight_failed;
    if kind == ChannelKind::Input && discarded > 0 && !graceful_close.load(Ordering::Relaxed) {
        stats
            .input_discarded
            .fetch_add(discarded, Ordering::Relaxed);
        emit(&events, SessionEvent::InputDiscarded { count: discarded });
    }
    emit(
        &events,
        SessionEvent::ChannelClosed {
            kind,
            direction: Direction::Send,
            graceful,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_roundtrip_and_caps() {
        let bytes = encode_message(7, 42, b"hello");
        let msg = decode_message(&bytes).expect("decode");
        assert_eq!(
            msg,
            Message {
                tag: 7,
                seq: 42,
                payload: b"hello".to_vec()
            }
        );
        assert!(decode_message(&bytes[..5]).is_err());
        assert_eq!(
            ChannelKind::Control.default_max_payload_bytes(),
            CONTROL_PAYLOAD_MAX_BYTES
        );
        // Wire total at cap: LP4 + header + payload == 1 MiB exactly.
        assert_eq!(
            4 + MESSAGE_HEADER_BYTES + ChannelKind::File.default_max_payload_bytes(),
            qfcore_protocol::MAX_MESSAGE_BYTES
        );
    }

    #[test]
    fn decoder_handles_partial_and_sticky_frames() {
        let frame = |tag: u16, seq: u64, payload: &[u8]| {
            let body = encode_message(tag, seq, payload);
            let mut wire = (body.len() as u32).to_be_bytes().to_vec();
            wire.extend_from_slice(&body);
            wire
        };
        let mut wire = frame(1, 1, b"abc");
        wire.extend_from_slice(&frame(2, 2, b"defg"));
        let mut decoder = MessageDecoder::new();
        // One byte at a time: partial reads must not lose or merge.
        let mut got = Vec::new();
        for byte in &wire {
            got.extend(decoder.feed(&[*byte]));
        }
        let got: Vec<Message> = got.into_iter().collect::<Result<_, _>>().expect("decode");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].payload, b"abc");
        assert_eq!(got[1].seq, 2);
        // Both frames in one chunk: sticky frames split correctly.
        let mut decoder = MessageDecoder::new();
        assert_eq!(decoder.feed(&wire).len(), 2);
        // Oversize declared length rejected from the prefix alone.
        let mut decoder = MessageDecoder::new();
        let bad = ((MAX_ENVELOPE_BYTES + 1) as u32).to_be_bytes();
        assert!(matches!(
            decoder.feed(&bad).as_slice(),
            [Err(SessionError::Malformed(_))]
        ));
    }

    #[tokio::test]
    async fn memory_pair_channels_and_close_events() {
        let (a, b) = Session::pair_memory(SessionConfig::default());
        let mut b_control = b.take_receiver(ChannelKind::Control).unwrap();
        let mut b_events = b.take_event_receiver().unwrap();
        a.sender(ChannelKind::Control)
            .send_qfct(wire::error_message("X", "y", false))
            .await
            .unwrap();
        let msg = b_control.recv().await.unwrap().unwrap();
        assert_eq!(msg.tag, u16::from(wire::msg::ERROR));
        // Desktop drop-oldest still applies over memory pipes.
        let desktop = a.sender(ChannelKind::Desktop);
        for _ in 0..20 {
            desktop.send(9, vec![1u8; 8]).await.unwrap();
        }
        assert!(desktop.stats().dropped_oldest > 0);
        a.close();
        // Peer observes graceful Closed + ReleaseLogicalKeys.
        let mut saw_closed = false;
        while let Ok(event) = tokio::time::timeout(Duration::from_secs(2), b_events.recv()).await {
            match event {
                Some(SessionEvent::Closed) => {
                    saw_closed = true;
                    break;
                }
                Some(_) => continue,
                None => break,
            }
        }
        assert!(saw_closed);
        assert_eq!(b.state(), SessionState::Closed);
    }

    #[test]
    fn event_queue_bounded_evicts_non_critical_first() {
        let queue = Arc::new(EventQueue::new(3));
        let tx = EventTx::new(Arc::clone(&queue));
        let mut rx = EventReceiver {
            queue: Arc::clone(&queue),
        };
        // Flood with non-critical diagnostics (hostile peer shape).
        for _ in 0..10 {
            emit(
                &tx,
                SessionEvent::OversizeRejected {
                    kind: ChannelKind::File,
                    size: 2,
                    cap: 1,
                },
            );
        }
        assert_eq!(rx.dropped_events(), 7, "queue stays at capacity 3");
        // Critical lifecycle events evict diagnostics, never lost.
        emit(&tx, SessionEvent::ReleaseLogicalKeys);
        emit(
            &tx,
            SessionEvent::TransportLost {
                reason: "test".into(),
            },
        );
        emit(&tx, SessionEvent::Closed);
        assert_eq!(rx.dropped_events(), 10);
        assert_eq!(rx.try_recv(), Some(SessionEvent::ReleaseLogicalKeys));
        assert!(matches!(
            rx.try_recv(),
            Some(SessionEvent::TransportLost { .. })
        ));
        assert_eq!(rx.try_recv(), Some(SessionEvent::Closed));
        assert_eq!(rx.try_recv(), None);
        // Non-critical into an all-critical full queue is dropped.
        emit(&tx, SessionEvent::Closed);
        emit(&tx, SessionEvent::Closed);
        emit(&tx, SessionEvent::Closed);
        emit(
            &tx,
            SessionEvent::OversizeRejected {
                kind: ChannelKind::File,
                size: 2,
                cap: 1,
            },
        );
        assert_eq!(rx.dropped_events(), 11);
        assert_eq!(rx.try_recv(), Some(SessionEvent::Closed));
    }

    #[tokio::test]
    async fn queue_drop_oldest_and_backpressure() {
        let queue = BoundedQueue::new(2);
        let item = |seq: u64| Queued {
            tag: 1,
            seq,
            payload: vec![0; 4],
        };
        assert_eq!(queue.push_lossy(item(1)).expect("push"), 0);
        assert_eq!(queue.push_lossy(item(2)).expect("push"), 0);
        assert_eq!(queue.push_lossy(item(3)).expect("push"), 1);
        assert_eq!(queue.pop().await.expect("pop").seq, 2);
        assert_eq!(queue.pop().await.expect("pop").seq, 3);

        // Reliable push waits for space instead of dropping.
        let queue = Arc::new(BoundedQueue::new(1));
        queue.push_reliable(item(1)).await.expect("push");
        let waiter = {
            let queue = Arc::clone(&queue);
            tokio::spawn(async move { queue.push_reliable(item(2)).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiter.is_finished(), "reliable push must backpressure");
        assert_eq!(queue.pop().await.expect("pop").seq, 1);
        waiter.await.expect("join").expect("push after space");
        assert_eq!(queue.pop().await.expect("pop").seq, 2);
    }
}

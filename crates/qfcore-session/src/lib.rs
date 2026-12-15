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
//! `MAX_MESSAGE_BYTES` (1 MiB). Local send oversize is refused
//! before enqueueing and the channel stays alive; a *received*
//! oversize or otherwise illegal frame is a terminal protocol
//! violation (P0-08): the channel ends, a
//! [`SessionEvent::ProtocolViolation`] propagates to the coordinator,
//! and the session responsibility must close — never
//! discard-and-continue. Sequence numbers are enforced (start 1,
//! strictly increasing; gaps only on lossy desktop). Partial reads
//! and coalesced writes are handled by the transport's exact-read
//! framing; [`MessageDecoder`] additionally provides a
//! budget-bounded incremental decoder for byte-stream sources.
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

pub mod fuzz_oracle;
pub mod transparent;
pub mod wire;

/// Bytes of the in-envelope message header (tag u16 + seq u64).
pub const MESSAGE_HEADER_BYTES: usize = 10;
/// Reserved message tag: channel hello, first frame on every stream.
pub const TAG_CHANNEL_HELLO: u16 = 0;
/// Default bounded-queue capacity for control / input / file senders.
pub const DEFAULT_QUEUE_CAPACITY: usize = qfcore_protocol::budget::CHANNEL_QUEUE_CAPACITY;
/// Default bounded-queue capacity for the lossy desktop sender.
pub const DEFAULT_DESKTOP_QUEUE_CAPACITY: usize = qfcore_protocol::budget::DESKTOP_QUEUE_CAPACITY;
/// Default capacity of the bounded lifecycle-event queue. Events are
/// small and infrequent; a hostile
/// peer can trigger at line rate; the bound caps that memory and the
/// eviction policy (see [`EventReceiver`]) keeps lifecycle truth.
pub const DEFAULT_EVENT_CAPACITY: usize = qfcore_protocol::budget::EVENT_QUEUE_CAPACITY;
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

    /// QoS scheduling priority (P1-02): control and input must never
    /// queue behind bulk desktop/file traffic on a shared connection.
    /// Higher wins; applied to the QUIC stream priority and used by
    /// the server relay's priority-aware rate limiter.
    pub const fn qos_priority(self) -> i32 {
        match self {
            ChannelKind::Control => 30,
            ChannelKind::Input => 20,
            ChannelKind::Desktop => 10,
            ChannelKind::File => 0,
        }
    }

    /// Latency-critical channels exempt from bulk rate-limit debt.
    pub const fn is_priority(self) -> bool {
        matches!(self, ChannelKind::Control | ChannelKind::Input)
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

    /// Default sender-queue byte cap for this channel (C-03):
    /// item-count caps alone let 64 x 1 MiB envelopes queue per
    /// channel. Reliable channels backpressure on bytes, desktop
    /// drops oldest on bytes. See `qfcore_protocol::budget`.
    pub const fn default_queue_max_bytes(self) -> usize {
        match self {
            ChannelKind::Control => qfcore_protocol::budget::CONTROL_QUEUE_MAX_BYTES,
            ChannelKind::Desktop => qfcore_protocol::budget::DESKTOP_QUEUE_MAX_BYTES,
            ChannelKind::Input => qfcore_protocol::budget::INPUT_QUEUE_MAX_BYTES,
            ChannelKind::File => qfcore_protocol::budget::FILE_QUEUE_MAX_BYTES,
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

/// [`decode_message`] over an owned envelope: the payload reuses
/// the envelope allocation (header drained in place) instead of
/// allocating and copying a second buffer per received message.
pub fn decode_message_owned(mut envelope: Vec<u8>) -> Result<Message, SessionError> {
    if envelope.len() < MESSAGE_HEADER_BYTES {
        return Err(SessionError::Malformed("message shorter than header"));
    }
    let tag = u16::from_be_bytes([envelope[0], envelope[1]]);
    let mut seq_bytes = [0u8; 8];
    seq_bytes.copy_from_slice(&envelope[2..MESSAGE_HEADER_BYTES]);
    envelope.drain(..MESSAGE_HEADER_BYTES);
    Ok(Message {
        tag,
        seq: u64::from_be_bytes(seq_bytes),
        payload: envelope,
    })
}

/// Incremental decoder for byte sources with arbitrary chunk
/// boundaries (partial reads / coalesced writes). Wire shape is the
/// transport LP4 frame around [`encode_message`] output. The QUIC path
/// does not need this (the transport exact-reads whole frames); it is
/// provided for stream sources above/below that deliver raw chunks and
/// is unit-tested for split and sticky frames.
///
/// P0-08 hardening: the declared length is validated from the 4-byte
/// prefix **before** any payload is buffered; total buffered bytes
/// never exceed one maximum frame (`4 + MAX_ENVELOPE_BYTES`), no
/// matter how large a chunk the caller feeds — input is consumed
/// frame-by-frame and surplus bytes beyond a complete frame are
/// parsed as the next frame, never accumulated unboundedly. Any
/// illegal structure **poisons** the decoder terminally: every later
/// `feed`/`finish` returns the same class of error and nothing is
/// ever delivered after a violation. A truncated tail at EOF is an
/// error via [`MessageDecoder::finish`], never a partial delivery.
#[derive(Debug, Default)]
pub struct MessageDecoder {
    buf: Vec<u8>,
    poisoned: Option<&'static str>,
}

/// Hard receive-window budget for [`MessageDecoder`]: one maximum
/// wire frame. A peer can never make the receiver hold more.
pub const DECODER_MAX_BUFFERED_BYTES: usize = 4 + MAX_ENVELOPE_BYTES;

impl MessageDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes currently buffered (never exceeds
    /// [`DECODER_MAX_BUFFERED_BYTES`]).
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// True after any illegal frame: terminal, discard the decoder
    /// and close the session responsibility.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.is_some()
    }

    fn poison(&mut self, why: &'static str) -> SessionError {
        self.poisoned = Some(why);
        self.buf.clear();
        self.buf.shrink_to_fit();
        SessionError::ProtocolViolation {
            kind: None,
            code: if why == "declared frame length exceeds cap" {
                "FRAME_TOO_LARGE"
            } else {
                "MALFORMED_FRAME"
            },
            detail: why,
        }
    }

    /// Feed one chunk; returns every message completed by it (possibly
    /// none, possibly several). On error the decoder is poisoned
    /// terminally and must be discarded with the session.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<Result<Message, SessionError>> {
        if let Some(why) = self.poisoned {
            return vec![Err(SessionError::ProtocolViolation {
                kind: None,
                code: "MALFORMED_FRAME",
                detail: why,
            })];
        }
        let mut out = Vec::new();
        let mut rest = chunk;
        loop {
            // Top up only what the current frame still needs: first
            // the 4-byte prefix, then exactly the declared payload.
            // The buffer therefore never grows past one max frame,
            // however large `chunk` is.
            let want = if self.buf.len() < 4 {
                4 - self.buf.len()
            } else {
                let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]])
                    as usize;
                // Length validated before payload buffering.
                if len == 0 {
                    out.push(Err(self.poison("zero-length frame prefix")));
                    return out;
                }
                if len > MAX_ENVELOPE_BYTES {
                    out.push(Err(self.poison("declared frame length exceeds cap")));
                    return out;
                }
                4 + len - self.buf.len()
            };
            if want > 0 {
                if rest.is_empty() {
                    break;
                }
                let take = want.min(rest.len());
                self.buf.extend_from_slice(&rest[..take]);
                rest = &rest[take..];
                continue;
            }
            // Complete frame buffered: decode and deliver, or poison.
            let mut frame = std::mem::take(&mut self.buf);
            frame.drain(..4);
            match decode_message_owned(frame) {
                Ok(message) => out.push(Ok(message)),
                Err(_) => {
                    out.push(Err(self.poison("message shorter than header")));
                    return out;
                }
            }
            if rest.is_empty() {
                break;
            }
        }
        out
    }

    /// EOF: a clean end has nothing buffered. A truncated tail is a
    /// protocol violation — the partial frame is never delivered.
    pub fn finish(mut self) -> Result<(), SessionError> {
        if let Some(why) = self.poisoned {
            return Err(SessionError::ProtocolViolation {
                kind: None,
                code: "MALFORMED_FRAME",
                detail: why,
            });
        }
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(self.poison("truncated frame at end of stream"))
        }
    }
}

/// Errors of the session channel layer.
///
/// Local vs peer responsibility (P0-08): [`SessionError::Oversize`]
/// and [`SessionError::ReservedTag`] are *local send* refusals — the
/// channel stays alive. [`SessionError::ProtocolViolation`] is a
/// *received* illegal frame — terminal: the channel is ended, a
/// [`SessionEvent::ProtocolViolation`] is emitted, and the running
/// coordinator must close the corresponding session responsibility.
/// The two are never merged.
#[derive(Debug)]
pub enum SessionError {
    /// Local payload exceeds the channel cap; refused before
    /// enqueueing. The channel stays alive.
    Oversize {
        kind: ChannelKind,
        size: usize,
        cap: usize,
    },
    /// Tag 0 is reserved for the channel hello (local send refusal).
    ReservedTag,
    /// Malformed data constructed locally (never peer bytes).
    Malformed(&'static str),
    /// Received illegal frame (oversize, malformed structure, hello
    /// after open, sequence violation): terminal for the channel and
    /// the session responsibility. `code` is the PROTOCOL-v1 §8 code.
    ProtocolViolation {
        kind: Option<ChannelKind>,
        code: &'static str,
        detail: &'static str,
    },
    /// Channel sender was closed (locally half-closed or aborted).
    ChannelClosed { kind: ChannelKind },
    /// The underlying QUIC transport failed / connection is gone.
    Transport(TransportError),
    /// Channel open/accept did not complete within the deadline.
    OpenTimeout,
    /// Peer violated the channel-open handshake (bad/duplicate hello).
    OpenRejected(&'static str),
}

impl SessionError {
    /// PROTOCOL-v1 §8 semantics (裁决 6.4 registry in
    /// `docs/ERROR-CODE-MAPPING.md`).
    pub fn protocol_code(&self) -> &'static str {
        match self {
            SessionError::Oversize { .. } => "FRAME_TOO_LARGE",
            SessionError::ReservedTag | SessionError::Malformed(_) => "MALFORMED_FRAME",
            SessionError::ProtocolViolation { code, .. } => code,
            SessionError::ChannelClosed { .. } => "SESSION_EXPIRED",
            SessionError::Transport(e) => e.protocol_code(),
            SessionError::OpenTimeout => "FRAME_TIMEOUT",
            SessionError::OpenRejected(_) => "MALFORMED_FRAME",
        }
    }

    /// True when the session responsibility must close terminally:
    /// received illegal frames and illegal open handshakes. Local
    /// send refusals and ordinary transport loss are not protocol
    /// violations (transport loss follows the recovery path).
    pub fn is_terminal_violation(&self) -> bool {
        match self {
            SessionError::ProtocolViolation { .. } | SessionError::OpenRejected(_) => true,
            SessionError::Transport(e) => e.is_protocol_violation(),
            _ => false,
        }
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::Oversize { kind, size, cap } => {
                write!(f, "{kind} message of {size} bytes exceeds cap {cap}")
            }
            SessionError::ReservedTag => f.write_str("tag 0 is reserved for channel hello"),
            SessionError::Malformed(why) => write!(f, "malformed message: {why}"),
            SessionError::ProtocolViolation { kind, code, detail } => {
                write!(f, "protocol violation {code} on {kind:?}: {detail}")
            }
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
    /// Send one frame given as header + payload parts. The default
    /// concatenates (in-memory pipe); the QUIC path writes the
    /// parts straight to the stream, so the writer never copies
    /// the payload into a fresh envelope buffer per message.
    fn send_frame_parts<'a>(
        &'a mut self,
        header: &'a [u8],
        payload: &'a [u8],
    ) -> FrameFuture<'a, ()> {
        let mut frame = Vec::with_capacity(header.len() + payload.len());
        frame.extend_from_slice(header);
        frame.extend_from_slice(payload);
        Box::pin(async move { self.send_frame(&frame).await })
    }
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
    fn send_frame_parts<'a>(
        &'a mut self,
        header: &'a [u8],
        payload: &'a [u8],
    ) -> FrameFuture<'a, ()> {
        Box::pin(async move {
            QuicSendStream::send_frame_parts(self, header, payload)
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

/// In-memory pipe depth per channel direction. With the per-frame
/// envelope cap enforced below, the receive window is bounded by
/// `MEMORY_PIPE_CAPACITY * MAX_ENVELOPE_BYTES` — a peer cannot grow
/// it (P0-08 receive-window budget, same discipline as QUIC flow
/// control on the production path).
pub const MEMORY_PIPE_CAPACITY: usize = qfcore_protocol::budget::MEMORY_PIPE_CAPACITY;

/// Validate one envelope at a real receive/send entry: non-empty and
/// within the frozen envelope cap, checked before any further
/// allocation or delivery.
fn check_envelope(frame: &[u8]) -> Result<(), SessionError> {
    if frame.is_empty() {
        return Err(SessionError::ProtocolViolation {
            kind: None,
            code: "MALFORMED_FRAME",
            detail: "empty frame",
        });
    }
    if frame.len() > MAX_ENVELOPE_BYTES {
        return Err(SessionError::ProtocolViolation {
            kind: None,
            code: "FRAME_TOO_LARGE",
            detail: "frame exceeds envelope cap",
        });
    }
    Ok(())
}

/// In-memory framed channel (bounded: backpressure is real, a slow
/// receiver fills the bound instead of unbounded memory).
struct MemoryFrameSender {
    tx: Option<mpsc::Sender<Vec<u8>>>,
}

impl FrameSender for MemoryFrameSender {
    fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> FrameFuture<'a, ()> {
        // Local send refusal, same caps as the QUIC path.
        if let Err(e) = check_envelope(frame) {
            return Box::pin(async move { Err(e) });
        }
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
        Box::pin(async move {
            match self.rx.recv().await {
                // Received bytes are validated exactly like the QUIC
                // path; an illegal frame is terminal, never delivered.
                Some(frame) => check_envelope(&frame).map(|()| Some(frame)),
                None => Ok(None),
            }
        })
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
    /// A received illegal frame ended the channel terminally
    /// (P0-08). The coordinator must close the session
    /// responsibility; this is not a discard-and-continue signal.
    ProtocolViolation {
        kind: ChannelKind,
        code: &'static str,
        detail: &'static str,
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
                | SessionEvent::ProtocolViolation { .. }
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
    /// Oversize messages rejected (local send refusal + received violation).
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
    /// Sum of queued payload bytes (C-03 byte cap accounting).
    queued_bytes: usize,
    /// Last admitted sequence. Assigned under the queue lock so a
    /// cancelled/backpressured send never consumes a wire sequence.
    last_seq: u64,
    /// Local half-close: writer drains, then FIN.
    closed: bool,
    /// Transport gone: items discarded, sends fail.
    aborted: bool,
    /// Items discarded by abort, awaiting writer accounting.
    discarded: u64,
    /// Highest seq the writer has actually written to the stream.
    written_seq: u64,
    /// Highest seq discarded unwritten (abort / clear / drop-oldest
    /// / write failure): flush waiters for it fail, never hang.
    dropped_upto: u64,
}

/// Bounded sender queue with reliable (await space) and lossy
/// (drop-oldest) enqueue policies.
struct BoundedQueue {
    state: Mutex<QueueState>,
    capacity: usize,
    /// Byte cap on queued payloads (C-03). A single item larger
    /// than this is admitted into an empty queue only, so no
    /// legal (<= envelope cap) message can deadlock.
    max_bytes: usize,
    not_empty: Notify,
    not_full: Notify,
    written: Notify,
}

impl BoundedQueue {
    #[cfg(test)]
    fn new(capacity: usize) -> Self {
        Self::with_byte_cap(capacity, usize::MAX)
    }

    fn with_byte_cap(capacity: usize, max_bytes: usize) -> Self {
        Self {
            state: Mutex::new(QueueState::default()),
            capacity,
            max_bytes: max_bytes.max(1),
            not_empty: Notify::new(),
            not_full: Notify::new(),
            written: Notify::new(),
        }
    }

    /// Would `item_bytes` fit the item+byte caps right now?
    fn fits(&self, state: &QueueState, item_bytes: usize) -> bool {
        state.items.len() < self.capacity
            && (state.items.is_empty()
                || state.queued_bytes.saturating_add(item_bytes) <= self.max_bytes)
    }

    fn len(&self) -> usize {
        self.state.lock().expect("queue lock").items.len()
    }

    /// Reliable enqueue: awaits space (backpressure to the caller).
    async fn push_reliable(&self, item: Queued) -> Result<u64, ()> {
        let mut item = item;
        loop {
            let notified = self.not_full.notified();
            tokio::pin!(notified);
            {
                let mut state = self.state.lock().expect("queue lock");
                if state.closed || state.aborted {
                    return Err(());
                }
                if self.fits(&state, item.payload.len()) {
                    let seq = state.last_seq.checked_add(1).ok_or(())?;
                    item.seq = seq;
                    state.last_seq = seq;
                    state.queued_bytes += item.payload.len();
                    state.items.push_back(item);
                    drop(state);
                    self.not_empty.notify_waiters();
                    return Ok(seq);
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
    /// item when full. Returns (sequence, items dropped).
    fn push_lossy(&self, mut item: Queued) -> Result<(u64, u64), ()> {
        let mut state = self.state.lock().expect("queue lock");
        if state.closed || state.aborted {
            return Err(());
        }
        let seq = state.last_seq.checked_add(1).ok_or(())?;
        item.seq = seq;
        state.last_seq = seq;
        let mut dropped = 0;
        while !self.fits(&state, item.payload.len()) {
            let Some(old) = state.items.pop_front() else {
                break;
            };
            state.queued_bytes -= old.payload.len();
            state.dropped_upto = state.dropped_upto.max(old.seq);
            dropped += 1;
        }
        state.queued_bytes += item.payload.len();
        state.items.push_back(item);
        drop(state);
        self.not_empty.notify_waiters();
        self.written.notify_waiters();
        Ok((seq, dropped))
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
                    state.queued_bytes -= item.payload.len();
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

    /// Writer batch drain: move up to `max_items` already-queued
    /// items (and at most `max_bytes` payload, always at least
    /// one) into `out` under a single lock acquisition, notifying
    /// blocked senders once. Returns how many were moved.
    fn try_pop_batch(&self, max_items: usize, max_bytes: usize, out: &mut Vec<Queued>) -> usize {
        let mut state = self.state.lock().expect("queue lock");
        let mut bytes = 0usize;
        let mut moved = 0usize;
        while moved < max_items {
            let Some(front) = state.items.front() else {
                break;
            };
            if moved > 0 && bytes.saturating_add(front.payload.len()) > max_bytes {
                break;
            }
            let item = state.items.pop_front().expect("front checked");
            state.queued_bytes -= item.payload.len();
            bytes += item.payload.len();
            out.push(item);
            moved += 1;
        }
        if moved > 0 {
            drop(state);
            self.not_full.notify_waiters();
        }
        moved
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
            if let Some(last) = state.items.back() {
                state.dropped_upto = state.dropped_upto.max(last.seq);
            }
            state.items.clear();
            state.queued_bytes = 0;
        }
        drop(state);
        self.not_empty.notify_waiters();
        self.not_full.notify_waiters();
        self.written.notify_waiters();
    }

    /// Writer wrote `seq` to the stream: wake flush waiters.
    fn mark_written(&self, seq: u64) {
        let mut state = self.state.lock().expect("queue lock");
        state.written_seq = state.written_seq.max(seq);
        drop(state);
        self.written.notify_waiters();
    }

    /// `seq` will never be written (write failure): fail flush.
    fn mark_dropped(&self, seq: u64) {
        let mut state = self.state.lock().expect("queue lock");
        state.dropped_upto = state.dropped_upto.max(seq);
        drop(state);
        self.written.notify_waiters();
    }

    /// Wait until `seq` is written to the stream. Err if it was
    /// discarded unwritten or the transport aborted first. This is
    /// what makes an explicit SESSION_CLOSE reliable: enqueueing
    /// alone races connection teardown, which discards the queue
    /// and turns a clean close into transport-loss parking.
    async fn wait_written(&self, seq: u64) -> Result<(), ()> {
        loop {
            let notified = self.written.notified();
            tokio::pin!(notified);
            {
                let state = self.state.lock().expect("queue lock");
                if state.written_seq >= seq {
                    return Ok(());
                }
                if state.aborted || state.dropped_upto >= seq {
                    return Err(());
                }
                notified.as_mut().enable();
            }
            notified.await;
        }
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
/// Shared transparent-relay cipher slot for one channel: the
/// sender seals, the receiver opens, both see the same state.
/// `None` = terminating/plaintext mode (the default).
pub type CipherSlot = Arc<Mutex<Option<transparent::EndpointCipher>>>;

#[derive(Clone)]
pub struct ChannelSender {
    kind: ChannelKind,
    queue: Arc<BoundedQueue>,
    stats: Arc<ChannelStats>,
    cap: usize,
    cipher: CipherSlot,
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
        if !self.kind.is_lossy() {
            // Only the queued tail is discarded. The writer may
            // already own an earlier item, whose sequence is kept.
            state.last_seq -= state.items.len() as u64;
        }
        state.discarded += state.items.len() as u64;
        if let Some(last) = state.items.back() {
            state.dropped_upto = state.dropped_upto.max(last.seq);
        }
        state.items.clear();
        state.queued_bytes = 0;
        drop(state);
        self.queue.not_full.notify_waiters();
        self.queue.written.notify_waiters();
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

    /// Payload bytes currently queued unwritten (C-03: never
    /// exceeds the channel byte cap by more than one maximum
    /// item admitted into an empty queue).
    pub fn queued_bytes(&self) -> usize {
        self.queue.state.lock().expect("queue lock").queued_bytes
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
    /// True while this channel seals payloads into transparent
    /// relay envelopes (stage 3; control is never sealed).
    pub fn transparent_enabled(&self) -> bool {
        self.cipher.lock().expect("cipher lock").is_some()
    }

    /// Drop the transparent cipher (session end / transport loss:
    /// keys are per session+generation and must never seal or open
    /// traffic for a later session on pooled channels).
    pub fn clear_transparent(&self) {
        *self.cipher.lock().expect("cipher lock") = None;
    }

    pub async fn send(&self, tag: u16, payload: Vec<u8>) -> Result<u64, SessionError> {
        if tag == TAG_CHANNEL_HELLO {
            return Err(SessionError::ReservedTag);
        }
        // Transparent mode: seal inside the cap. The envelope
        // overhead is reserved so the relay (whose own channel cap
        // is the same) never sees an over-cap payload.
        let payload = if self.kind == ChannelKind::Control {
            payload
        } else {
            let mut slot = self.cipher.lock().expect("cipher lock");
            match slot.as_mut() {
                Some(cipher) => {
                    if payload.len() + transparent::ENVELOPE_OVERHEAD > self.cap {
                        self.stats.oversize_rejected.fetch_add(1, Ordering::Relaxed);
                        return Err(SessionError::Oversize {
                            kind: self.kind,
                            size: payload.len(),
                            cap: self.cap - transparent::ENVELOPE_OVERHEAD,
                        });
                    }
                    cipher.seal(&payload)
                }
                None => payload,
            }
        };
        if payload.len() > self.cap {
            self.stats.oversize_rejected.fetch_add(1, Ordering::Relaxed);
            return Err(SessionError::Oversize {
                kind: self.kind,
                size: payload.len(),
                cap: self.cap,
            });
        }
        let item = Queued {
            tag,
            seq: 0,
            payload,
        };
        let result = if self.kind.is_lossy() {
            match self.queue.push_lossy(item) {
                Ok((seq, dropped)) => {
                    if dropped > 0 {
                        self.stats
                            .dropped_oldest
                            .fetch_add(dropped, Ordering::Relaxed);
                    }
                    Ok(seq)
                }
                Err(()) => Err(()),
            }
        } else {
            self.queue.push_reliable(item).await
        };
        result.map_err(|()| SessionError::ChannelClosed { kind: self.kind })
    }

    /// Send one QFCT message: the session tag is the QFCT type
    /// number, so relays forward by tag without parsing payloads.
    pub async fn send_qfct(&self, payload: Vec<u8>) -> Result<u64, SessionError> {
        let kind = wire::message_type(&payload)
            .ok_or(SessionError::Malformed("payload is not a QFCT message"))?;
        self.send(u16::from(kind), payload).await
    }

    /// Wait until the message with `seq` (from [`ChannelSender::send`])
    /// has been written to the stream, not merely queued. Clean
    /// close must flush its SESSION_CLOSE before tearing the
    /// connection down, or the queued message is discarded and the
    /// peer sees transport loss instead of an explicit end.
    pub async fn flush(&self, seq: u64) -> Result<(), SessionError> {
        self.queue
            .wait_written(seq)
            .await
            .map_err(|()| SessionError::ChannelClosed { kind: self.kind })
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
    cipher: CipherSlot,
    last_seq: Option<u64>,
    ended: bool,
    validate_tags: bool,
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
    /// Transparent-relay server receivers forward ciphertext and
    /// cannot validate tag/type inside the envelope; endpoints
    /// validate after opening. Terminating relay keeps validation.
    pub fn set_validate_tags(&mut self, validate: bool) {
        self.validate_tags = validate;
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

    /// True once the receive direction ended (EOF, transport loss or
    /// terminal protocol violation). An ended receiver must never be
    /// pooled for a later session.
    pub fn is_ended(&self) -> bool {
        self.ended
    }

    /// Receive the next message.
    ///
    /// Received illegal frames are **terminal** (P0-08): oversize
    /// payload, malformed structure, hello tag after open, sequence
    /// zero/duplicate/regression, or a gap on a reliable channel end
    /// the channel, emit [`SessionEvent::ProtocolViolation`] plus a
    /// non-graceful `ChannelClosed`, and return
    /// [`SessionError::ProtocolViolation`] once; later calls return
    /// `Ok(None)`. Nothing illegal is delivered or silently
    /// discarded-and-continued. (Local send oversize is the opposite
    /// responsibility: refused, channel alive — see
    /// [`ChannelSender::send`].)
    pub async fn recv(&mut self) -> Result<Option<Message>, SessionError> {
        loop {
            let Some(mut message) = self.recv_raw().await? else {
                return Ok(None);
            };
            if self.kind == ChannelKind::Control {
                if self.validate_tags {
                    if let Err(d) = wire::validate_tag_payload(message.tag, &message.payload) {
                        return Err(self.violate("MALFORMED_FRAME", d));
                    }
                }
                return Ok(Some(message));
            }
            // Plaintext mode (default): payload moves through
            // untouched — no per-message clone under the cipher
            // lock. Only a sealed channel pays the open copy.
            let opened = {
                let mut slot = self.cipher.lock().expect("cipher lock");
                match slot.as_mut() {
                    None => None,
                    Some(cipher) => Some(cipher.open(&message.payload)),
                }
            };
            match opened {
                None => {
                    if self.validate_tags {
                        if let Err(d) = wire::validate_tag_payload(message.tag, &message.payload) {
                            return Err(self.violate("MALFORMED_FRAME", d));
                        }
                    }
                    return Ok(Some(message));
                }
                Some(Ok(plain)) => {
                    message.payload = plain;
                    if self.validate_tags {
                        if let Err(d) = wire::validate_tag_payload(message.tag, &message.payload) {
                            return Err(self.violate("MALFORMED_FRAME", d));
                        }
                    }
                    return Ok(Some(message));
                }
                // Lossy desktop: an unopenable envelope (tampered,
                // replayed, or a plaintext frame that beat key
                // exchange) is dropped like a lost frame; keyframe
                // recovery above this layer heals the gap. Never
                // delivered as plaintext.
                Some(Err(_)) if self.kind.is_lossy() => continue,
                // Reliable channels: envelope failure is terminal,
                // same discipline as other illegal frames (P0-08).
                Some(Err(_)) => {
                    return Err(
                        self.violate("MALFORMED_FRAME", "transparent envelope failed to open")
                    )
                }
            }
        }
    }

    async fn recv_raw(&mut self) -> Result<Option<Message>, SessionError> {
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
                if e.is_terminal_violation() {
                    emit(
                        &self.events,
                        SessionEvent::ProtocolViolation {
                            kind: self.kind,
                            code: e.protocol_code(),
                            detail: "illegal frame from transport",
                        },
                    );
                }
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
        let message = match decode_message_owned(envelope) {
            Ok(message) => message,
            Err(_) => return Err(self.violate("MALFORMED_FRAME", "message shorter than header")),
        };
        if message.tag == TAG_CHANNEL_HELLO {
            return Err(self.violate("MALFORMED_FRAME", "hello tag after channel open"));
        }
        if message.payload.len() > self.cap {
            self.stats.oversize_rejected.fetch_add(1, Ordering::Relaxed);
            return Err(self.violate("FRAME_TOO_LARGE", "payload exceeds channel cap"));
        }
        if let Err(detail) = self.check_seq(message.seq) {
            return Err(self.violate("SEQUENCE_VIOLATION", detail));
        }
        self.stats
            .bytes_received
            .fetch_add(message.payload.len() as u64, Ordering::Relaxed);
        self.stats.messages_received.fetch_add(1, Ordering::Relaxed);
        Ok(Some(message))
    }

    /// Terminal protocol violation: end the channel, notify the
    /// coordinator, and build the error to return exactly once.
    fn violate(&mut self, code: &'static str, detail: &'static str) -> SessionError {
        self.ended = true;
        emit(
            &self.events,
            SessionEvent::ProtocolViolation {
                kind: self.kind,
                code,
                detail,
            },
        );
        emit(
            &self.events,
            SessionEvent::ChannelClosed {
                kind: self.kind,
                direction: Direction::Recv,
                graceful: false,
            },
        );
        SessionError::ProtocolViolation {
            kind: Some(self.kind),
            code,
            detail,
        }
    }

    /// Sequence discipline: starts at 1, strictly increasing.
    /// Gaps are legal only on the lossy desktop channel (counted);
    /// zero, duplicates, regressions and reliable-channel gaps are
    /// sequence violations.
    fn check_seq(&mut self, seq: u64) -> Result<(), &'static str> {
        if seq == 0 {
            return Err("sequence number zero");
        }
        match self.last_seq {
            None => {
                if seq != 1 && !self.kind.is_lossy() {
                    return Err("first sequence number is not 1");
                }
                if seq > 1 {
                    self.stats
                        .seq_gap_messages
                        .fetch_add(seq - 1, Ordering::Relaxed);
                }
            }
            Some(last) => {
                if seq <= last {
                    return Err("duplicate or regressing sequence number");
                }
                if seq > last + 1 {
                    if !self.kind.is_lossy() {
                        return Err("sequence gap on reliable channel");
                    }
                    self.stats
                        .seq_gap_messages
                        .fetch_add(seq - last - 1, Ordering::Relaxed);
                }
            }
        }
        self.last_seq = Some(seq);
        Ok(())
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
                send.set_priority(kind.qos_priority());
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
                send.set_priority(kind.qos_priority());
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
            let (a_tx, b_rx) = mpsc::channel::<Vec<u8>>(MEMORY_PIPE_CAPACITY);
            let (b_tx, a_rx) = mpsc::channel::<Vec<u8>>(MEMORY_PIPE_CAPACITY);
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
            let queue = Arc::new(BoundedQueue::with_byte_cap(
                config.capacity_for(kind),
                kind.default_queue_max_bytes(),
            ));
            queues.push(Arc::clone(&queue));
            let cipher: CipherSlot = Arc::new(Mutex::new(None));
            senders.push(ChannelSender {
                kind,
                queue: Arc::clone(&queue),
                stats: Arc::clone(&stats),
                cap: config.cap_for(kind),
                cipher: Arc::clone(&cipher),
            });
            receivers[index] = Some(ChannelReceiver {
                kind,
                stream: recv_stream,
                stats: Arc::clone(&stats),
                cap: config.cap_for(kind),
                cipher,
                last_seq: None,
                ended: false,
                validate_tags: true,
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

    /// Enable transparent-relay sealing/opening on desktop, input
    /// and file (in that order) with ciphers from a completed,
    /// bound key exchange. Control stays server-terminated.
    /// Senders/receivers already taken share the slots, so this
    /// takes effect for the whole session at once.
    pub fn enable_transparent(&self, ciphers: [transparent::EndpointCipher; 3]) {
        for (kind, cipher) in [ChannelKind::Desktop, ChannelKind::Input, ChannelKind::File]
            .into_iter()
            .zip(ciphers)
        {
            *self.senders[kind.index()]
                .cipher
                .lock()
                .expect("cipher lock") = Some(cipher);
        }
    }

    /// Drop all transparent ciphers (session end, transport loss,
    /// before a pooled channel serves another session).
    pub fn disable_transparent(&self) {
        for sender in &self.senders {
            sender.clear_transparent();
        }
    }

    pub fn transparent_enabled(&self) -> bool {
        self.senders[ChannelKind::Desktop.index()].transparent_enabled()
    }

    /// Clone of the sender for `kind` (shares queue/seq/stats).
    pub fn sender(&self, kind: ChannelKind) -> ChannelSender {
        self.senders[kind.index()].clone()
    }

    /// Whether the receiver for `kind` is still available to take
    /// (A-16: callers that need a whole receiver set pre-check
    /// every kind before taking any, so a partial take can never
    /// strand the already-taken receivers).
    pub fn has_receiver(&self, kind: ChannelKind) -> bool {
        self.receivers.lock().expect("receivers lock")[kind.index()].is_some()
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
    // Batch drain: one queue lock + one mark_written + one stats
    // update per batch instead of per message, and header/payload
    // parts written without an envelope copy. Flush semantics are
    // unchanged (written_seq is a high-water mark; a failed write
    // drops the rest of the batch plus the queued remainder via
    // abort, exactly as the one-by-one loop accounted them).
    const BATCH_MAX_ITEMS: usize = 16;
    const BATCH_MAX_BYTES: usize = 256 * 1024;
    let mut graceful = true;
    let mut in_flight_failed: u64 = 0;
    let mut batch: Vec<Queued> = Vec::with_capacity(BATCH_MAX_ITEMS);
    'outer: while let Some(first) = queue.pop().await {
        batch.clear();
        batch.push(first);
        queue.try_pop_batch(BATCH_MAX_ITEMS - 1, BATCH_MAX_BYTES, &mut batch);
        let mut written_bytes: u64 = 0;
        let mut written_msgs: u64 = 0;
        let mut last_written_seq: Option<u64> = None;
        for (index, item) in batch.iter().enumerate() {
            let mut header = [0u8; MESSAGE_HEADER_BYTES];
            header[..2].copy_from_slice(&item.tag.to_be_bytes());
            header[2..].copy_from_slice(&item.seq.to_be_bytes());
            match stream.send_frame_parts(&header, &item.payload).await {
                Ok(()) => {
                    written_bytes += item.payload.len() as u64;
                    written_msgs += 1;
                    last_written_seq = Some(item.seq);
                }
                Err(_) => {
                    graceful = false;
                    // Failed item plus the unwritten batch rest;
                    // abort() accounts the still-queued remainder.
                    in_flight_failed = (batch.len() - index) as u64;
                    if written_msgs > 0 {
                        stats.bytes_sent.fetch_add(written_bytes, Ordering::Relaxed);
                        stats
                            .messages_sent
                            .fetch_add(written_msgs, Ordering::Relaxed);
                    }
                    if let Some(seq) = last_written_seq {
                        queue.mark_written(seq);
                    }
                    queue.mark_dropped(item.seq);
                    queue.abort();
                    break 'outer;
                }
            }
        }
        stats.bytes_sent.fetch_add(written_bytes, Ordering::Relaxed);
        stats
            .messages_sent
            .fetch_add(written_msgs, Ordering::Relaxed);
        if let Some(seq) = last_written_seq {
            queue.mark_written(seq);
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

    #[tokio::test]
    async fn transparent_seal_open_and_bad_frame_discipline() {
        use transparent::{Direction, EndpointKeys};
        let (a, b) = Session::pair_memory(SessionConfig::default());
        let session = [5u8; 16];
        let ka = EndpointKeys::generate().unwrap();
        let kb = EndpointKeys::generate().unwrap();
        let (pa, pb) = (ka.public_key.clone(), kb.public_key.clone());
        a.enable_transparent(
            ka.into_ciphers(&pb, &session, Direction::ControllerToAgent)
                .unwrap(),
        );
        b.enable_transparent(
            kb.into_ciphers(&pa, &session, Direction::AgentToController)
                .unwrap(),
        );
        assert!(a.transparent_enabled() && b.transparent_enabled());
        // Sealed roundtrip on a reliable channel.
        let mut b_input = b.take_receiver(ChannelKind::Input).unwrap();
        a.sender(ChannelKind::Input)
            .send_qfct({
                let mut w = wire::Writer::new(11);
                w.bytes(b"key-down");
                w.finish()
            })
            .await
            .unwrap();
        assert_eq!(
            wire::message_type(&b_input.recv().await.unwrap().unwrap().payload),
            Some(11)
        );
        // Control is never sealed.
        let mut b_control = b.take_receiver(ChannelKind::Control).unwrap();
        a.sender(ChannelKind::Control)
            .send(100, b"plain".to_vec())
            .await
            .unwrap();
        assert_eq!(b_control.recv().await.unwrap().unwrap().payload, b"plain");
        // Desktop: unopenable envelope dropped, next good frame lands.
        let mut b_desktop = b.take_receiver(ChannelKind::Desktop).unwrap();
        // Forge via a third party cipher for the same channel.
        let kc = EndpointKeys::generate().unwrap();
        let kd = EndpointKeys::generate().unwrap();
        let pd = kd.public_key.clone();
        let mut forged = kc
            .into_ciphers(&pd, &session, Direction::ControllerToAgent)
            .unwrap();
        // Inject raw: disable a's sealing, send forged envelope as
        // payload, re-enable is not possible (keys consumed), so
        // use a fresh pair for the reliable-terminal half below.
        a.disable_transparent();
        assert!(!a.transparent_enabled());
        a.sender(ChannelKind::Desktop)
            .send(9, forged[0].seal(b"forged"))
            .await
            .unwrap();
        a.sender(ChannelKind::Desktop)
            .send(9, b"plaintext-after-disable".to_vec())
            .await
            .unwrap();
        // b still sealed: both payloads unopenable on desktop =>
        // dropped, recv waits; prove with timeout, not delivery.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), b_desktop.recv())
                .await
                .is_err(),
            "unopenable desktop payloads must be dropped, never delivered"
        );
        // Reliable channel: unopenable envelope is terminal.
        a.sender(ChannelKind::Input)
            .send(11, forged[1].seal(b"forged-input"))
            .await
            .unwrap();
        assert!(matches!(
            b_input.recv().await,
            Err(SessionError::ProtocolViolation { .. })
        ));
        a.close();
        b.close();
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
            [Err(SessionError::ProtocolViolation { .. })]
        ));
    }

    #[tokio::test]
    async fn non_qfct_under_type_tag_is_terminal_reserved_tag_is_not() {
        // D-01: the QUIC channel probes used to send raw bytes under
        // tags 1..=9. Those tags are QFCT type numbers, so the
        // receiver must end the channel instead of delivering them.
        // Reserved tag 200 is the non-QFCT space and still delivers.
        let (a, b) = Session::pair_memory(SessionConfig::default());
        let mut b_desktop = b.take_receiver(ChannelKind::Desktop).unwrap();
        a.sender(ChannelKind::Desktop)
            .send(9, b"raw".to_vec())
            .await
            .unwrap();
        let err = b_desktop
            .recv()
            .await
            .expect_err("raw payload under a QFCT type tag");
        assert_eq!(err.protocol_code(), "MALFORMED_FRAME");
        assert!(err.is_terminal_violation());
        assert!(b_desktop.is_ended());
        assert!(b_desktop.recv().await.unwrap().is_none());

        let (a, b) = Session::pair_memory(SessionConfig::default());
        let mut b_file = b.take_receiver(ChannelKind::File).unwrap();
        a.sender(ChannelKind::File)
            .send(200, b"probe".to_vec())
            .await
            .unwrap();
        let msg = b_file.recv().await.unwrap().unwrap();
        assert_eq!(msg.tag, 200);
        assert_eq!(msg.payload, b"probe");
    }

    #[tokio::test]
    async fn memory_pair_channels_and_close_events() {
        let (a, b) = Session::pair_memory(SessionConfig::default());
        let mut b_control = b.take_receiver(ChannelKind::Control).unwrap();
        let mut b_events = b.take_event_receiver().unwrap();
        a.sender(ChannelKind::Control)
            .send_qfct(wire::error_message("X", "y"))
            .await
            .unwrap();
        let msg = b_control.recv().await.unwrap().unwrap();
        assert_eq!(msg.tag, u16::from(wire::msg::ERROR));
        // Desktop drop-oldest still applies over memory pipes.
        let desktop = a.sender(ChannelKind::Desktop);
        for _ in 0..20 {
            desktop
                .send_qfct(wire::Writer::new(9).finish())
                .await
                .unwrap();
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

    #[tokio::test]
    async fn flush_makes_clean_close_survive_immediate_teardown() {
        // CI fix9: SESSION_CLOSE enqueued then connection closed at
        // once was discarded, so the server parked the session for
        // recovery instead of freeing the device. Flushing the
        // close message first must deliver it even when teardown
        // follows immediately.
        let (a, b) = Session::pair_memory(SessionConfig::default());
        let mut b_control = b.take_receiver(ChannelKind::Control).unwrap();
        let control = a.sender(ChannelKind::Control);
        let mut w = wire::Writer::new(wire::msg::SESSION_CLOSE);
        w.str("closing");
        let seq = control.send_qfct(w.finish()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), control.flush(seq))
            .await
            .expect("flush within timeout")
            .expect("flushed");
        a.close();
        let msg = tokio::time::timeout(Duration::from_secs(2), b_control.recv())
            .await
            .expect("recv within timeout")
            .unwrap()
            .expect("SESSION_CLOSE delivered");
        assert_eq!(msg.tag, u16::from(wire::msg::SESSION_CLOSE));
    }

    #[tokio::test]
    async fn flush_fails_instead_of_hanging_when_discarded() {
        let (a, _b) = Session::pair_memory(SessionConfig::default());
        let control = a.sender(ChannelKind::Control);
        let seq = control
            .send_qfct(wire::error_message("X", "y"))
            .await
            .unwrap();
        control.clear_pending();
        // Either already written (Ok) or discarded (Err); never hang.
        let _ = tokio::time::timeout(Duration::from_secs(2), control.flush(seq))
            .await
            .expect("flush resolves");
        a.abort();
        // Flush of an already-resolved seq still resolves at once.
        let _ = tokio::time::timeout(Duration::from_secs(2), control.flush(seq))
            .await
            .expect("flush resolves after abort");
    }

    // ---- P0-08 attack-class tests ----

    #[test]
    fn decoder_oversize_header_terminal_and_poisoned() {
        let mut decoder = MessageDecoder::new();
        // Declared length far beyond cap: rejected from prefix alone.
        let out = decoder.feed(&u32::MAX.to_be_bytes());
        assert!(matches!(
            out.as_slice(),
            [Err(SessionError::ProtocolViolation {
                code: "FRAME_TOO_LARGE",
                ..
            })]
        ));
        assert!(decoder.is_poisoned());
        assert_eq!(decoder.buffered_len(), 0);
        // Poisoned: even a valid frame afterwards is never delivered.
        let body = encode_message(1, 1, b"ok");
        let mut wire = (body.len() as u32).to_be_bytes().to_vec();
        wire.extend_from_slice(&body);
        let out = decoder.feed(&wire);
        assert!(matches!(
            out.as_slice(),
            [Err(SessionError::ProtocolViolation { .. })]
        ));
        // Zero-length prefix is malformed, also terminal.
        let mut decoder = MessageDecoder::new();
        let out = decoder.feed(&0u32.to_be_bytes());
        assert!(matches!(
            out.as_slice(),
            [Err(SessionError::ProtocolViolation {
                code: "MALFORMED_FRAME",
                ..
            })]
        ));
    }

    #[test]
    fn decoder_window_budget_never_exceeded() {
        // Window exhaustion attack: one gigantic chunk declaring a
        // max-size frame that never completes within the chunk, then
        // endless continuation bytes. Buffered bytes stay within one
        // max frame; surplus parses as next frames and poisons.
        let mut decoder = MessageDecoder::new();
        let mut chunk = (MAX_ENVELOPE_BYTES as u32).to_be_bytes().to_vec();
        chunk.resize(4 + MAX_ENVELOPE_BYTES, 0xAB);
        let out = decoder.feed(&chunk);
        // Frame completed but body is garbage header-wise? tag/seq
        // decode succeeds structurally; payload delivered once.
        assert_eq!(out.len(), 1);
        assert!(decoder.buffered_len() <= DECODER_MAX_BUFFERED_BYTES);
        // Incomplete max frame: buffer caps at budget, no growth
        // beyond it however much is fed.
        let mut decoder = MessageDecoder::new();
        let mut chunk = (MAX_ENVELOPE_BYTES as u32).to_be_bytes().to_vec();
        chunk.resize(1024, 1);
        assert!(decoder.feed(&chunk).is_empty());
        assert_eq!(decoder.buffered_len(), 1024);
        // Feed 4 MiB more: first completes the frame, the rest is
        // parsed as following frames (illegal) — never buffered whole.
        let chunk = vec![0xFFu8; 4 * 1024 * 1024];
        let out = decoder.feed(&chunk);
        assert!(decoder.buffered_len() <= DECODER_MAX_BUFFERED_BYTES);
        assert!(out
            .iter()
            .any(|r| matches!(r, Err(SessionError::ProtocolViolation { .. }))));
        assert!(decoder.is_poisoned());
    }

    #[test]
    fn decoder_truncated_tail_never_delivered() {
        let body = encode_message(1, 1, b"hello");
        let mut wire = (body.len() as u32).to_be_bytes().to_vec();
        wire.extend_from_slice(&body[..5]); // truncated payload
        let mut decoder = MessageDecoder::new();
        assert!(
            decoder.feed(&wire).is_empty(),
            "partial frame not delivered"
        );
        let err = decoder.finish().expect_err("truncated tail must error");
        assert_eq!(err.protocol_code(), "MALFORMED_FRAME");
        // Clean EOF is fine.
        let decoder = MessageDecoder::new();
        assert!(decoder.finish().is_ok());
    }

    fn raw_receiver(
        kind: ChannelKind,
        cap: usize,
    ) -> (mpsc::Sender<Vec<u8>>, ChannelReceiver, EventReceiver) {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(MEMORY_PIPE_CAPACITY);
        let event_queue = Arc::new(EventQueue::new(DEFAULT_EVENT_CAPACITY));
        let events_tx = EventTx::new(Arc::clone(&event_queue));
        let events_rx = EventReceiver { queue: event_queue };
        let receiver = ChannelReceiver {
            kind,
            stream: Box::new(MemoryFrameReceiver { rx }),
            stats: Arc::new(ChannelStats::default()),
            cap,
            cipher: Arc::new(Mutex::new(None)),
            last_seq: None,
            ended: false,
            validate_tags: true,
            events: events_tx,
        };
        (tx, receiver, events_rx)
    }

    #[tokio::test]
    async fn receiver_illegal_frames_terminal_with_event() {
        // Oversize payload from peer.
        let (tx, mut recv, mut events) = raw_receiver(ChannelKind::File, 16);
        tx.send(encode_message(2, 1, &[1u8; 100])).await.unwrap();
        tx.send(encode_message(2, 2, b"ok")).await.unwrap();
        let err = recv.recv().await.expect_err("oversize is terminal");
        assert_eq!(err.protocol_code(), "FRAME_TOO_LARGE");
        assert!(recv.is_ended());
        assert!(
            recv.recv().await.unwrap().is_none(),
            "nothing after violation"
        );
        let mut saw_violation = false;
        while let Some(event) = events.try_recv() {
            if matches!(
                event,
                SessionEvent::ProtocolViolation {
                    code: "FRAME_TOO_LARGE",
                    ..
                }
            ) {
                saw_violation = true;
            }
        }
        assert!(saw_violation, "coordinator must be notified");

        // Hello tag after open, short header, seq violations.
        for (frame, code) in [
            (
                encode_message(TAG_CHANNEL_HELLO, 1, &[0]),
                "MALFORMED_FRAME",
            ),
            (vec![0u8; 5], "MALFORMED_FRAME"),
            (
                encode_message(2, 0, &wire::Writer::new(2).finish()),
                "SEQUENCE_VIOLATION",
            ),
            (
                encode_message(2, 7, &wire::Writer::new(2).finish()),
                "SEQUENCE_VIOLATION",
            ),
        ] {
            let (tx, mut recv, _events) = raw_receiver(ChannelKind::Control, 1024);
            tx.send(frame).await.unwrap();
            let err = recv.recv().await.expect_err("illegal frame terminal");
            assert_eq!(err.protocol_code(), code);
            assert!(recv.is_ended());
        }
        // Duplicate seq on reliable channel; gap on reliable channel.
        let (tx, mut recv, _e) = raw_receiver(ChannelKind::Input, 1024);
        tx.send(encode_message(2, 1, &wire::Writer::new(2).finish()))
            .await
            .unwrap();
        tx.send(encode_message(2, 1, &wire::Writer::new(2).finish()))
            .await
            .unwrap();
        assert!(recv.recv().await.unwrap().is_some());
        assert_eq!(
            recv.recv()
                .await
                .expect_err("duplicate seq")
                .protocol_code(),
            "SEQUENCE_VIOLATION"
        );
        let (tx, mut recv, _e) = raw_receiver(ChannelKind::Input, 1024);
        tx.send(encode_message(2, 1, &wire::Writer::new(2).finish()))
            .await
            .unwrap();
        tx.send(encode_message(2, 3, &wire::Writer::new(2).finish()))
            .await
            .unwrap();
        assert!(recv.recv().await.unwrap().is_some());
        assert_eq!(
            recv.recv().await.expect_err("reliable gap").protocol_code(),
            "SEQUENCE_VIOLATION"
        );
        // Desktop gap is legal (drop-oldest) and counted.
        let (tx, mut recv, _e) = raw_receiver(ChannelKind::Desktop, 1024);
        tx.send(encode_message(2, 1, &wire::Writer::new(2).finish()))
            .await
            .unwrap();
        tx.send(encode_message(2, 5, &wire::Writer::new(2).finish()))
            .await
            .unwrap();
        assert!(recv.recv().await.unwrap().is_some());
        assert!(recv.recv().await.unwrap().is_some());
        assert_eq!(recv.stats().seq_gap_messages, 3);
        // Envelope beyond frozen cap at the memory entry.
        let (tx, mut recv, _e) = raw_receiver(ChannelKind::File, usize::MAX);
        tx.send(vec![0u8; MAX_ENVELOPE_BYTES + 1]).await.unwrap();
        assert_eq!(
            recv.recv().await.expect_err("envelope cap").protocol_code(),
            "FRAME_TOO_LARGE"
        );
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
                SessionEvent::ChannelOpened {
                    kind: ChannelKind::File,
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
            SessionEvent::ChannelOpened {
                kind: ChannelKind::File,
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
        assert_eq!(queue.push_lossy(item(1)).expect("push"), (1, 0));
        assert_eq!(queue.push_lossy(item(2)).expect("push"), (2, 0));
        assert_eq!(queue.push_lossy(item(3)).expect("push"), (3, 1));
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

    #[tokio::test]
    async fn queue_byte_cap_bounds_memory_c03() {
        // C-03: item-count cap (64) alone would queue 64 x 1 MiB.
        // The byte cap backpressures reliable channels and drops
        // oldest on the lossy channel, regardless of item count.
        let item = |n: usize| Queued {
            tag: 1,
            seq: 0,
            payload: vec![0; n],
        };
        // Reliable: 4 x 256 KiB fit a 1 MiB byte cap; the 5th waits
        // even though the item cap is 64.
        let queue = Arc::new(BoundedQueue::with_byte_cap(64, 1024 * 1024));
        for _ in 0..4 {
            queue.push_reliable(item(256 * 1024)).await.expect("fits");
        }
        let waiter = {
            let queue = Arc::clone(&queue);
            tokio::spawn(async move { queue.push_reliable(item(256 * 1024)).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiter.is_finished(), "byte cap must backpressure");
        assert_eq!(queue.pop().await.expect("pop").payload.len(), 256 * 1024);
        waiter.await.expect("join").expect("push after drain");
        // Lossy: byte cap drops oldest, newest retained.
        let queue = BoundedQueue::with_byte_cap(64, 1024 * 1024);
        for _ in 0..4 {
            queue.push_lossy(item(256 * 1024)).expect("fits");
        }
        let (seq, dropped) = queue.push_lossy(item(256 * 1024)).expect("lossy");
        assert_eq!((seq, dropped), (5, 1));
        assert_eq!(queue.len(), 4);
        // A single item larger than the byte cap is admitted into
        // an empty queue (no deadlock for legal max-size items),
        // but a second one backpressures.
        let queue = Arc::new(BoundedQueue::with_byte_cap(64, 256 * 1024));
        queue
            .push_reliable(item(1024 * 1024))
            .await
            .expect("empty-queue allowance");
        let waiter = {
            let queue = Arc::clone(&queue);
            tokio::spawn(async move { queue.push_reliable(item(1)).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiter.is_finished());
        queue.pop().await.expect("pop");
        waiter.await.expect("join").expect("push after drain");
        // Per-session worst case across the four channels is the
        // budget constant, not 4 x 64 MiB.
        // Control items are <=64 KiB so its byte cap binds;
        // input may hold one 1 MiB item in an empty queue.
        let worst = ChannelKind::Control.default_queue_max_bytes()
            + 1024 * 1024
            + ChannelKind::Desktop.default_queue_max_bytes()
            + ChannelKind::File.default_queue_max_bytes();
        assert_eq!(worst, qfcore_protocol::budget::SESSION_QUEUE_BUDGET_BYTES);
    }

    fn queued_test_sender(kind: ChannelKind, capacity: usize) -> ChannelSender {
        ChannelSender {
            kind,
            queue: Arc::new(BoundedQueue::new(capacity)),
            stats: Arc::new(ChannelStats::default()),
            cap: kind.default_max_payload_bytes(),
            cipher: Arc::new(Mutex::new(None)),
        }
    }

    #[tokio::test]
    async fn cancelled_reliable_send_does_not_consume_sequence() {
        // No writer: the first send fills the queue deterministically.
        let sender = queued_test_sender(ChannelKind::Input, 1);
        assert_eq!(sender.send(7, b"first".to_vec()).await.unwrap(), 1);
        let clone = sender.clone();
        assert!(tokio::time::timeout(
            Duration::from_millis(10),
            clone.send(7, b"cancelled".to_vec())
        )
        .await
        .is_err());
        assert_eq!(sender.queue.pop().await.unwrap().seq, 1);
        assert_eq!(sender.send(7, b"next".to_vec()).await.unwrap(), 2);
        let next = sender.queue.pop().await.unwrap();
        assert_eq!(next.seq, 2);
        assert_eq!(next.payload, b"next");
    }

    #[tokio::test]
    async fn clearing_reliable_pending_tail_keeps_wire_sequence_contiguous() {
        for kind in [ChannelKind::Control, ChannelKind::Input, ChannelKind::File] {
            let sender = queued_test_sender(kind, 4);
            sender.send(7, b"in flight".to_vec()).await.unwrap();
            let in_flight = sender.queue.pop().await.unwrap();
            sender.send(7, b"stale 1".to_vec()).await.unwrap();
            sender.send(7, b"stale 2".to_vec()).await.unwrap();
            sender.clear_pending();
            assert_eq!(sender.send(7, b"new session".to_vec()).await.unwrap(), 2);
            let next = sender.queue.pop().await.unwrap();
            assert_eq!(in_flight.seq, 1);
            assert_eq!(next.seq, 2);
            assert_eq!(next.payload, b"new session");
        }
        // Desktop drops remain visible as sequence gaps.
        let desktop = queued_test_sender(ChannelKind::Desktop, 4);
        desktop.send(7, b"stale".to_vec()).await.unwrap();
        desktop.clear_pending();
        assert_eq!(desktop.send(7, b"new".to_vec()).await.unwrap(), 2);
    }
}

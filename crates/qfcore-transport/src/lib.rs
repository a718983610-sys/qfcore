//! QFCore QUIC transport adapter (Sprint 03, L4).
//!
//! An independent transport crate: a QUIC client / server adapter built
//! on quinn 0.11.12 (locked; designated fallback s2n-quic 1.91.0 — not a
//! dependency of this crate). It proves one thing only: that two endpoints
//! can establish a TLS 1.3 QUIC channel over real UDP sockets, exchange
//! length-prefixed frames on bidirectional streams, close gracefully,
//! and time out. Nothing more.
//!
//! # What this crate is NOT
//!
//! - **Not a session.** A channel that exists grants no capability. This
//!   crate has no session id, no authorization check, no lease, no
//!   revocation, no device identity and no handshake with the Sprint 02
//!   protocol layer (`qfcore-protocol`). The adapter is deliberately
//!   decoupled from it: the only shared fact is the 1 MiB frame cap
//!   (PROTOCOL-v1 §2.2), re-declared here as [`MAX_FRAME_BYTES`] so the
//!   two layers can evolve independently.
//! - **Not remote control.** There is no input injection, no screen
//!   capture, no file access and no command execution anywhere in this
//!   crate. The layout gate (`scripts/verify_layout.py`) and this doc
//!   both forbid those references.
//! - **Not production TLS.** All certificates are TEST-ONLY self-signed
//!   identities minted per run (see [`tls::TestTls`]); the client pins
//!   exactly that one certificate and trusts no system roots.
//! - **Not 0-RTT.** The v1 control channel disables 0-RTT (hard line
//!   R-0, QFCORE-G2-001 §三): the client config sets
//!   `enable_early_data = false`, the server config sets
//!   `max_early_data_size = 0`, and the negative test proves the
//!   behaviour (see [`tls`] docs and `tests/s03_quic.rs`).
//!
//! # How the prost line's frames ride this adapter
//!
//! The adapter carries opaque bytes. A future Protobuf frame (owned by
//! the prost line: schema in `proto/qfcore/v1/`, generated types in its
//! crate) is encoded to bytes, handed to
//! [`QuicSendStream::send_frame`](stream::QuicSendStream::send_frame),
//! and re-emerges whole from
//! [`QuicRecvStream::recv_frame`](stream::QuicRecvStream::recv_frame) on
//! the peer. The transport adds exactly one thing: a 4-byte big-endian
//! length prefix, validated before any payload buffer is allocated, with
//! the same 1 MiB cap the protocol layer enforces. The transport never
//! parses the payload, so a Protobuf schema change never touches this
//! crate, and a transport change never touches the schema. One
//! bidirectional stream carries one frame at a time; concurrent frames
//! use concurrent streams (quinn multiplexes them on one connection).
//!
//! # Evidence
//!
//! `tests/s03_quic.rs` runs the loopback experiment over real UDP
//! sockets (two tokio tasks, two endpoints, `127.0.0.1`): handshake,
//! bidirectional echo, graceful close, handshake timeout against a
//! black-hole socket, idle timeout, unknown-certificate rejection, the
//! 0-RTT negative, and frame-size limits. The dual-process variant is
//! `examples/quic_loopback_dual_process.rs` (parent + child processes).
//! In-memory, single-process calls are not evidence and are not used as
//! such here: every test binds real sockets.

mod connection;
mod endpoint;
mod error;
mod stream;
mod tls;

pub use connection::QuicConnection;
pub use endpoint::{QuicEndpoint, ZeroRttOutcome};
pub use error::TransportError;
pub use stream::{QuicRecvStream, QuicSendStream, FRAME_LEN_BYTES, MAX_FRAME_BYTES};
pub use tls::{
    TestTls, DEFAULT_HANDSHAKE_TIMEOUT, TEST_ONLY_ALPN, TEST_ONLY_CERT_CN, TEST_ONLY_SERVER_NAME,
};

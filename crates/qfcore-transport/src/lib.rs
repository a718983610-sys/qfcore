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
//!   decoupled from it: the only shared fact is the 1 MiB wire-frame cap
//!   (PROTOCOL-v1 §2.2), re-declared here as [`MAX_WIRE_FRAME_BYTES`]
//!   with the payload cap [`MAX_ENVELOPE_BYTES`] (= wire cap − 4, see
//!   [`stream`] docs, Sprint 04 L1 修订 2) so the two layers can evolve
//!   independently.
//! - **Not remote control.** There is no input injection, no screen
//!   capture, no file access and no command execution anywhere in this
//!   crate. The layout gate (`scripts/verify_layout.py`) and this doc
//!   both forbid those references.
//! - **Production TLS is pinning + self-built private CA.** The frozen
//!   ALPN `qfcore/1` is negotiated everywhere; [`production`] carries
//!   certificate pinning and the replaceable issuer configuration,
//!   and [`ca`] is the decided production trust root (2026-12-15):
//!   offline root -> intermediate -> leaf, with pin rotation and
//!   CRL revocation on the CA-anchored client path (unknown status
//!   and expired CRLs fail closed). OCSP is a second offline list:
//!   [`ocsp`] checks responses signed by this CA. A rustls 0.23
//!   staple is still not a decision — that crate does not validate
//!   it — and an empty OCSP set means OCSP was not configured, not
//!   that it passed. No root has been provisioned into a deployment yet,
//!   so until the operator runs the `qfcore-ca` ceremony issuance
//!   still fails closed instead of faking credentials. TEST-ONLY self-signed
//!   identities ([`tls::TestTls`]) remain for the loopback
//!   experiment only.
//! - **Not 0-RTT.** The v1 control channel disables 0-RTT (hard line
//!   R-0, QFCORE-G2-001 §三): the client config sets
//!   `enable_early_data = false`, the server config sets
//!   `max_early_data_size = 0`, and the negative test proves the
//!   behaviour (see [`tls`] docs and `tests/s03_quic.rs`).
//!
//! # How the prost line's frames ride this adapter (single LP4, frozen)
//!
//! The adapter carries opaque bytes. A future Protobuf frame (owned by
//! the prost line: schema in `proto/qfcore/v1/`, generated types in its
//! crate) is encoded **bare** — `Envelope::encode_to_vec()` — handed to
//! [`QuicSendStream::send_frame`](stream::QuicSendStream::send_frame),
//! and re-emerges whole from
//! [`QuicRecvStream::recv_frame`](stream::QuicRecvStream::recv_frame) on
//! the peer, where it is decoded with
//! `qfcore_protocol::proto::decode_trusted_envelope`. The transport adds
//! exactly one thing: a 4-byte big-endian length prefix, validated before
//! any payload buffer is allocated, with the payload cap
//! [`MAX_ENVELOPE_BYTES`] (1,048,572) so the wire total never exceeds
//! [`MAX_WIRE_FRAME_BYTES`] (1,048,576, PROTOCOL-v1 §2.2).
//!
//! **Never feed `proto::encode_frame` output into `send_frame`:** that
//! output already carries a length prefix, so the transport would add a
//! second one (double LP4). The receiver rejects it: the trusted
//! decoder sees the extra prefix as a malformed Envelope
//! (`MALFORMED_FRAME`), proven by
//! `crates/qfcore-protocol/tests/s04_single_lp4.rs::s04_lp4_double_prefix_rejected_at_receiver`.
//! The transport never parses the payload, so a Protobuf schema change
//! never touches this crate, and a transport change never touches the
//! schema. One bidirectional stream carries one frame at a time;
//! concurrent frames use concurrent streams (quinn multiplexes them on
//! one connection).
//!
//! # K-01 and X-12 (Sprint 04 L3)
//!
//! - **K-01**: the endpoint certificate's public key IS the device
//!   identity key (same ECDSA P-256 keypair; see
//!   [`tls::TestTls::generate_for_device_key`]). The controller-side
//!   enforcement (certificate `kid` must equal the proven device
//!   `kid`) lives in `qfcore_protocol::handshake`
//!   (`ControllerParams::tls_cert_kid`); this adapter only mints the
//!   certificate. Settled in
//!   `docs/TRANSPORT-QUIC-ADAPTER-v1.md` §K-01.
//! - **X-12**: the default QUIC idle timeout is
//!   [`tls::DEFAULT_MAX_IDLE_TIMEOUT`] (15 s, derived from ADR-007:
//!   half the 30 s lease, 1.5× the 10 s renewal cadence).
//!
//! # Evidence
//!
//! `tests/s03_quic.rs` runs the loopback experiment over real UDP
//! sockets (two tokio tasks, two endpoints, `127.0.0.1`): handshake,
//! bidirectional echo, graceful close, handshake timeout against a
//! black-hole socket, idle timeout, unknown-certificate rejection, the
//! 0-RTT negative, and frame-size limits. The dual-process variant is
//! `examples/quic_loopback_dual_process.rs` (parent + child processes).
//! The S-01 handshake over the same real UDP channel is
//! `tests/s04_quic_handshake.rs` (Sprint 04 L3). In-memory,
//! single-process calls are not evidence and are not used as
//! such here: every test binds real sockets.

pub mod ca;
mod connection;
mod endpoint;
mod error;
mod ocsp;
pub mod production;
mod stream;
mod tls;

pub use ca::{
    CaAuthority, CaIssuer, CaKind, PinSet, RevokedCertificate, CRL_MAX_VALIDITY_DAYS,
    INTERMEDIATE_MAX_VALIDITY_DAYS, LEAF_DEFAULT_VALIDITY_DAYS, LEAF_MAX_VALIDITY_DAYS,
    PIN_SET_MAX_PINS, ROOT_MAX_VALIDITY_DAYS,
};
pub use connection::QuicConnection;
pub use endpoint::{QuicConnecting, QuicEndpoint, ZeroRttOutcome};
pub use error::TransportError;
pub use ocsp::{
    classify_ocsp_response, issue_ocsp_response, require_good_ocsp, OcspCertStatus,
    OCSP_RESPONSE_MAX_BYTES,
};
pub use production::{
    CertificateIssuer, CertificatePin, IssuedCertificate, ProductionTls, ProductionTlsConfig,
    StaticIssuer, UnprovisionedIssuer, PRODUCTION_ALPN,
};
pub use stream::{
    QuicRecvStream, QuicSendStream, FRAME_LEN_BYTES, MAX_ENVELOPE_BYTES, MAX_WIRE_FRAME_BYTES,
};
pub use tls::{
    TestTls, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_IDLE_TIMEOUT, QUIC_CRYPTO_BUFFER_BYTES,
    QUIC_MAX_CONCURRENT_BIDI_STREAMS, QUIC_RECEIVE_WINDOW_BYTES, QUIC_SEND_WINDOW_BYTES,
    QUIC_STREAM_RECEIVE_WINDOW_BYTES, TEST_ONLY_ALPN, TEST_ONLY_CERT_CN, TEST_ONLY_SERVER_NAME,
};

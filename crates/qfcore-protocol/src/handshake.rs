//! Real two-process handshake over a loopback TCP channel (Sprint 02
//! S-01; PROTOCOL-v1 §3/§4, ADR-009 F-02/F-06), carrying real
//! Protobuf `Envelope` / `Handshake` / `Authorization` / `Control` /
//! `Error` messages (Sprint 03 L3: `proto/qfcore/v1/core.proto`,
//! prost 0.14.6 generated types).
//!
//! Channel shape:
//! - Two processes — a controller and a controlled device — talk over a
//!   real `TcpStream` on 127.0.0.1, or over a real QUIC channel on the
//!   same loopback (Sprint 04 L3). The handshake flow is written once
//!   against the [`HandshakeChannel`] trait; the TCP experiment
//!   channel and the QUIC adapter channel are two implementations of
//!   the same flow, so a behaviour verified on one channel is the same
//!   code path on the other. In-memory single-process calls are
//!   Sprint 01 model evidence and do NOT count as Sprint 02 evidence;
//!   every test in `tests/s02_handshake.rs` runs this module over a
//!   real loopback socket, and the report states the channel type.
//! - The channel is a plain TCP experiment channel. It is NOT the QUIC
//!   adapter (Sprint 03; P-3 selection: quinn 0.11.12 first, s2n-quic
//!   1.91.0 fallback) and it carries no TLS: authentication here is
//!   the COSE signatures themselves (device proof + authorization
//!   credential), not transport encryption.
//! - Every frame is a QFCore Control Framing v1 frame: `u32`
//!   big-endian length + `Envelope` bytes (ADR-003 §2.10.5). The
//!   experiment-only loopback TCP channel applies its own independent
//!   65,536-byte frame bound [`EXPERIMENT_FRAME_MAX_BYTES`]
//!   (read/write path only); it is numerically equal to, but a
//!   DIFFERENT rule from, the QFCore Control Framing v1
//!   inner-Control sub-limit (`CONTROL_PAYLOAD_MAX_BYTES`,
//!   QFCORE-G2-001 §四 reading B), which bounds only the inner
//!   `Control` message, not the envelope. Changing one bound must
//!   never change the other. Each frame is decoded through the trusted
//!   receive path (`proto::decode_trusted_envelope`: length pre-check
//!   → strict wire scanner → prost decode), never from raw TLV. The
//!   pre-Sprint-03 experiment-only TLV layout is gone: nothing in this
//!   file builds or parses it.
//! - `frame_seq` is per direction, first frame 0 (controller:
//!   hello 0, credential 1, version-confirm 2, post frames 3…;
//!   device: server-hello 0, accept 1, replies 2…). The handshake
//!   experiment carries the values for the record; strict
//!   `frame_seq` continuity enforcement is the S-04 line's
//!   (`frame::deliver_to_session`), not this module's.
//!
//! Message mapping (experiment flow → v1 Protobuf; see each
//! `encode_*` for the exact field mapping):
//! - HELLO (controller → device): `Envelope{message_type=HANDSHAKE}`
//!   carrying `Handshake{device_id, account_id, challenge,
//!   protocol_major=0, protocol_minor=1, requested_capabilities,
//!   generation=1, device_signature_alg=-7}` (no proof yet — the
//!   device has not proven itself; `challenge_response` and
//!   `device_key_id` are empty here).
//! - SERVER_HELLO (device → controller): `Envelope{HANDSHAKE}` +
//!   `Handshake{challenge=<echo>, challenge_response=<COSE_Sign1
//!   proof>, device_signature_alg=-7, device_key_id=<kid>}`.
//! - CREDENTIAL (controller → device): `Envelope{AUTHORIZATION}` +
//!   `Authorization{<all 12 fields from the issued credential>}`.
//! - ACCEPT (device → controller): `Envelope{HANDSHAKE}` +
//!   `Handshake{accepted=true, device_key_id=<kid>}`.
//! - VERSION_CONFIRM (controller → device): `Envelope{HANDSHAKE}` +
//!   `Handshake{accepted=true, protocol_major=0, protocol_minor=1}`.
//! - Post-handshake frames: `Envelope{CONTROL}` +
//!   `Control{input_type=POINTER_MOVE (marker) | KEY (input attempt),
//!   input_seq=<frame_seq>, parameters=<empty>,
//!   authorization_context_ref=<session_id>, generation}`.
//! - FRAME_ACK (device → controller): `Envelope{ERROR}` +
//!   `Error{error_code=UNSPECIFIED, detail="ACK TransportReady" |
//!   "ACK FirstFrame"}`. The v1 `Error` message has no dedicated ack
//!   type, so the experiment encodes the ack as an `UNSPECIFIED`-code
//!   error with a state token in `detail`; this mapping is
//!   experiment-local and must not be read as protocol semantics.
//! - CLOSE (controller → device): `Envelope{ERROR}` +
//!   `Error{error_code=UNSPECIFIED, detail="CLOSE <reason>"}`.
//!   Direction + phase disambiguate the two `UNSPECIFIED` uses.
//! - ERROR (device → controller): `Envelope{ERROR}` +
//!   `Error{error_code=<PROTOCOL-v1 §8 code>, detail}`.
//!   `INTERNAL_ERROR` has no v1 enum value and is never sent as a
//!   bare code: it travels as `error_code=UNSPECIFIED` with detail
//!   `"INTERNAL_ERROR: <detail>"`.
//! - 0-RTT: the v1 `.proto` has no 0-RTT field and no early-data
//!   field, so a 0-RTT attempt is by construction extra wire data:
//!   the probe appends unknown field 99 to the hello envelope, and
//!   the receiver's strict scanner refuses it `POLICY_DENIED` before
//!   any proof or credential processing (R-0).
//!
//! Handshake order (both proofs are mandatory):
//! 1. Version negotiation — only the registered experiment version
//!    (0, 1) is accepted. A missing version field, a different major,
//!    or an unreviewed minor is `INCOMPATIBLE_VERSION`, no downgrade,
//!    no retry (PROTOCOL-v1 §3.1: only 0.1 is in the registry).
//! 2. Device identity proof — the controller sends a fresh 16-byte
//!    challenge; the device answers with a tag-18 COSE_Sign1 + ES256
//!    (alg -7) proof over `DeviceProofPayloadV1` (purpose
//!    `"connection"`, generation >= 1). The controller verifies it
//!    against the registered device public key and `kid`.
//! 3. Session authorization credential — the controller presents the
//!    Ed25519 (alg -19) COSE_Sign1 credential issued by the experiment
//!    coordinator. The device verifies window, single-use burn and
//!    signature, and checks the credential binds the same account /
//!    device / session / generation and covers the requested
//!    capabilities. Either proof missing or invalid refuses the
//!    handshake; there is no path to `Authorized` with one proof.
//! 4. Version confirmation — the device sends `Accept` with the
//!    negotiated version, the controller answers `VersionConfirm` with
//!    the same version. Only then does the device reach
//!    `TransportReady` (Created → Authorized → Connecting →
//!    TransportReady on the `Session` model, driven in lockstep).
//!
//! Hard lines enforced here:
//! - 0-RTT is disabled on the v1 control channel (R-0). A hello that
//!   attempts 0-RTT (flag set, or early data attached) is refused with
//!   `POLICY_DENIED` and the handshake aborts; no early data is ever
//!   executed.
//! - The handshake never enters `FirstFrame` / `InputReady`, and no
//!   real desktop control is performed. Input attempts in
//!   `TransportReady` / `FirstFrame` are refused `INPUT_NOT_READY`
//!   (S-01-T5). A first-frame marker only moves the model to
//!   `FirstFrame` so that state can be tested; it carries no pixels.
//! - Timeouts use the monotonic clock (`std::time::Instant`): connect
//!   30 s, first frame 15 s, lease 30 s (F-06 defaults in
//!   [`HandshakeConfig::default`]). The `Session` model's logical clock
//!   is advanced to the firing deadline when a timer fires, so the
//!   model records the same transition the wire enforced.
//! - After `Closed`, further frames are answered `SESSION_EXPIRED`
//!   during a short drain window, and the session can never be
//!   reactivated: a new handshake reusing the closed session id is
//!   refused `SESSION_EXPIRED`, and reusing its credential is refused
//!   `NONCE_REPLAY`. The exact lease-expiry moment is reported as
//!   `LEASE_EXPIRED` once; later operations report `SESSION_EXPIRED`.
//!
//! The `Session` model's session id is a TEST-ONLY process-local
//! counter, not the wire session id: the wire id comes from the hello
//! / credential (128-bit, OS CSPRNG in the examples, fixed vectors in
//! tests). The model is used for transition legality and lease /
//! timeout transitions; wire-id binding (account / device / session /
//! generation) is enforced directly in this module against the
//! verified credential, and the read-only snapshot built from the
//! verified credential is kept in the connection report for evidence.
//! The snapshot is never attached to the model `Session` here, because
//! the model would then check it against its own TEST-ONLY id instead
//! of the wire id.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::authorization::{AuthorizationSnapshot, Capability};
use crate::contract::WireVersion;
use crate::credential::{
    verify_issued_authorization, CredentialVerificationError, IssuedAuthorization,
    SingleUseRegistry,
};
use crate::proto::{
    capabilities_to_proto, decode_trusted_envelope, encode_frame, error_code_str_to_proto,
    proto_capability_to_capability, proto_error_code_to_str, Authorization as ProtoAuthorization,
    Control as ProtoControl, Envelope as ProtoEnvelope, Error as ProtoError,
    Handshake as ProtoHandshake, TrustedFrame, TrustedInner,
};
use crate::signature::{
    sign_device_proof, verify_device_proof, DeviceProofPayloadV1, DeviceProofPurpose,
    COSE_ALG_ES256,
};
use crate::{Session, SessionEvent, SessionState};
use ed25519_dalek::VerifyingKey as Ed25519VerifyingKey;
use p256::ecdsa::{SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey};
use prost::Message;

/// Maximum body bytes of one experiment-channel frame.
///
/// Independent safety bound of this experiment-only loopback TCP
/// channel (Sprint 02 S-01, kept by Sprint 03 L3): it caps the
/// envelope body a frame may carry on `read_frame` / `write_frame`,
/// so a malicious or faulty peer cannot make the experiment reader
/// allocate an unbounded buffer. It is numerically equal to the
/// QFCore Control Framing v1 inner-Control sub-limit
/// (`CONTROL_PAYLOAD_MAX_BYTES`, 65,536 bytes) but is a DIFFERENT
/// rule: it does not implement ADR-003 §2.5, it does not apply to
/// Protobuf `Envelope` / inner messages, and changing the Control
/// sub-limit must not change this bound (nor vice versa). The value
/// is unchanged by the Sprint 03 Q3 split — no limit was relaxed.
pub const EXPERIMENT_FRAME_MAX_BYTES: usize = 65_536;

/// Connect timeout (F-06): hello → `TransportReady` must complete.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// First-frame timeout (F-06): `TransportReady` → first frame.
pub const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(15);
/// Session lease (F-06): authorization lifetime once established.
pub const LEASE_TIMEOUT: Duration = Duration::from_secs(30);

/// The only wire version accepted: the registered experiment version.
pub const NEGOTIATED_MAJOR: u16 = 0;
/// The only wire version accepted: the registered experiment version.
pub const NEGOTIATED_MINOR: u16 = 1;

/// Handshake failure.
///
/// `code` is a PROTOCOL-v1 §8 error code where one exists
/// (`INCOMPATIBLE_VERSION`, `POLICY_DENIED`, `SESSION_EXPIRED`,
/// `LEASE_EXPIRED`, `NONCE_REPLAY`, `INPUT_NOT_READY`,
/// `FRAME_TIMEOUT`, `MALFORMED_FRAME`, `FRAME_TOO_LARGE`), or one of
/// the experiment-local codes `TRANSPORT_LOST` (peer closed the
/// connection mid-handshake) and `INTERNAL_ERROR` (a local failure
/// such as device signing failing, never a protocol rejection).
/// `detail` is human-readable and never contains key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeError {
    /// Machine-readable error code (see the type docs).
    pub code: &'static str,
    /// Human-readable detail, no key or credential material.
    pub detail: String,
}

impl HandshakeError {
    /// Build an error with a code and a detail message.
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    /// The machine-readable error code.
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// The human-readable detail.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl From<std::io::Error> for HandshakeError {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                HandshakeError::new("FRAME_TIMEOUT", format!("socket read timed out: {error}"))
            }
            std::io::ErrorKind::UnexpectedEof => {
                HandshakeError::new("TRANSPORT_LOST", "peer closed the connection")
            }
            _ => HandshakeError::new("TRANSPORT_LOST", format!("transport error: {error}")),
        }
    }
}

impl From<CredentialVerificationError> for HandshakeError {
    fn from(error: CredentialVerificationError) -> Self {
        HandshakeError::new(error.error_code(), error.reason())
    }
}

/// Timing configuration for one handshake run.
///
/// Defaults are the frozen F-06 values (connect 30 s, first frame
/// 15 s, lease 30 s). Tests use [`HandshakeConfig::short_timeouts`]
/// to force timer firings without waiting out the real values; the
/// defaults themselves are asserted by a unit test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeConfig {
    /// Connect timeout: hello → `TransportReady`.
    pub connect_timeout: Duration,
    /// First-frame timeout: `TransportReady` → first frame.
    pub first_frame_timeout: Duration,
    /// Session lease lifetime once authorized.
    pub lease_timeout: Duration,
    /// How long a closed session keeps answering `SESSION_EXPIRED` to
    /// further frames before the socket is dropped.
    pub close_drain_timeout: Duration,
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        Self {
            connect_timeout: CONNECT_TIMEOUT,
            first_frame_timeout: FIRST_FRAME_TIMEOUT,
            lease_timeout: LEASE_TIMEOUT,
            close_drain_timeout: Duration::from_secs(1),
        }
    }
}

impl HandshakeConfig {
    /// Short timeouts for tests (500 ms / 500 ms / 2 s lease /
    /// 500 ms drain). Never used by the examples or any real run.
    pub fn short_timeouts() -> Self {
        Self {
            connect_timeout: Duration::from_millis(500),
            first_frame_timeout: Duration::from_millis(500),
            lease_timeout: Duration::from_secs(2),
            close_drain_timeout: Duration::from_millis(500),
        }
    }
}

// ---------------------------------------------------------------------------
// Transport channel (Sprint 04 L3).
//
// The S-01 handshake flow is written once against [`HandshakeChannel`].
// The loopback TCP experiment channel (`TcpStream`, 64 KiB experiment
// bound) and the QUIC adapter channel (single LP4, 1 MiB total per the
// Sprint 04 L1 freeze) are two implementations; the flow — version
// negotiation, device proof, credential, accept, version confirm,
// post-handshake loop — is identical on both, so a behaviour verified
// on one channel is the same code path on the other. Each
// implementation owns its frame-size bound and its read-deadline
// mechanism; the flow never assumes either. The QUIC implementation
// lives with the adapter's tests (`qfcore-transport`, which owns the
// async runtime); this crate stays synchronous and runtime-free.
// ---------------------------------------------------------------------------

/// A synchronous channel carrying complete QFCore Control Framing v1
/// wire frames (4-byte big-endian length prefix + `Envelope` bytes).
///
/// Implementations must enforce their own frame-size bound on both
/// directions and must bound every read by `deadline`: a read that
/// cannot complete in time reports `FRAME_TIMEOUT` (the flow maps it
/// to the connect / first-frame / lease timer in force), a peer that
/// goes away reports `TRANSPORT_LOST`, and a frame that violates the
/// wire shape reports the corresponding protocol error
/// (`FRAME_TOO_LARGE` / `MALFORMED_FRAME`) without side effects.
pub trait HandshakeChannel: Send + std::fmt::Debug {
    /// Write one complete wire frame (length prefix + envelope bytes).
    fn write_wire_frame(&mut self, wire: &[u8]) -> Result<(), HandshakeError>;
    /// Read one length-prefixed frame and return the envelope bytes
    /// (without the prefix), bounded by `deadline`. No decoding
    /// happens here; the caller runs the trusted receive path.
    fn read_wire_frame(&mut self, deadline: Instant) -> Result<Vec<u8>, HandshakeError>;
    /// Bound how long a single write may block. TCP-only knob: the
    /// QUIC implementation leaves the default no-op, because QUIC
    /// writes are bounded by the connection idle timeout instead.
    fn set_write_timeout(&mut self, _timeout: Duration) -> Result<(), HandshakeError> {
        Ok(())
    }
}

impl HandshakeChannel for TcpStream {
    fn write_wire_frame(&mut self, wire: &[u8]) -> Result<(), HandshakeError> {
        if wire.len() <= 4 {
            return Err(HandshakeError::new(
                "MALFORMED_FRAME",
                "cannot send an empty frame",
            ));
        }
        if wire.len() - 4 > EXPERIMENT_FRAME_MAX_BYTES {
            return Err(HandshakeError::new(
                "FRAME_TOO_LARGE",
                "frame body exceeds the experiment-frame limit",
            ));
        }
        self.write_all(wire)?;
        self.flush()?;
        Ok(())
    }

    fn read_wire_frame(&mut self, deadline: Instant) -> Result<Vec<u8>, HandshakeError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        self.set_read_timeout(Some(remaining))?;
        let mut prefix = [0u8; 4];
        match self.read_exact(&mut prefix) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(HandshakeError::new(
                    "TRANSPORT_LOST",
                    "peer closed the connection",
                ));
            }
            Err(error) => return Err(HandshakeError::from(error)),
        }
        let len = crate::frame::check_frame_prefix(&prefix).map_err(|rejection| {
            HandshakeError::new(
                rejection.error_code(),
                format!("frame length prefix rejected at {:?}", rejection.layer),
            )
        })?;
        if len > EXPERIMENT_FRAME_MAX_BYTES {
            return Err(HandshakeError::new(
                "FRAME_TOO_LARGE",
                "frame length exceeds the experiment-frame limit",
            ));
        }
        let mut body = vec![0u8; len];
        self.read_exact(&mut body).map_err(|error| {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                HandshakeError::new("MALFORMED_FRAME", "frame body is truncated")
            } else {
                HandshakeError::from(error)
            }
        })?;
        Ok(body)
    }

    fn set_write_timeout(&mut self, timeout: Duration) -> Result<(), HandshakeError> {
        TcpStream::set_write_timeout(self, Some(timeout))?;
        Ok(())
    }
}

/// Unix epoch milliseconds (wall clock).
///
/// Used ONLY for the credential validity window (`issued_at` /
/// `not_before` / `expires_at` are Unix ms). Lease and timeout
/// decisions use `Instant` (monotonic), never this value.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// One fresh 16-byte challenge nonce from the OS CSPRNG.
///
/// Fail-closed (total-review P0-03): if the OS CSPRNG is
/// unavailable this returns an error and NO challenge / credential /
/// session identity may be minted from a predictable fallback. The
/// former time-seeded xorshift fallback is deleted.
pub fn random_challenge() -> std::io::Result<[u8; 16]> {
    Ok(crate::nonce::Nonce128::try_random()?.0)
}

// ---------------------------------------------------------------------------
// Protobuf wire framing (private helpers).
//
// Every frame on this channel is a QFCore Control Framing v1 frame:
// 4-byte big-endian length prefix + `Envelope` bytes, decoded
// through the trusted receive path. There is no TLV anywhere here.
// ---------------------------------------------------------------------------

/// Post-handshake `Control.input_type` values (proto
/// `qfcore/v1/core.proto` `InputType`): a first-frame marker carries
/// no input, so it uses POINTER_MOVE with empty parameters; an input
/// attempt uses KEY.
const POST_FIRST_FRAME_MARKER: i32 = 1; // INPUT_TYPE_POINTER_MOVE
const POST_INPUT_ATTEMPT: i32 = 3; // INPUT_TYPE_KEY

/// Unknown-field bytes used ONLY by the 0-RTT probe: field 99,
/// varint, value 1 (`98 06 01`). Appending them to a hello envelope
/// makes the receiver's strict scanner refuse the hello
/// `POLICY_DENIED` — the v1 `.proto` has no 0-RTT field, so any
/// 0-RTT attempt is extra wire data by construction (R-0).
const ZERO_RTT_PROBE_SUFFIX: &[u8] = &[0x98, 0x06, 0x01];

/// Write one complete wire frame (length prefix + envelope bytes)
/// on any handshake channel. The size bound is the channel's own:
/// the TCP experiment channel enforces its 64 KiB bound, the QUIC
/// channel enforces the 1 MiB total (single LP4, Sprint 04 L1).
fn write_frame(channel: &mut dyn HandshakeChannel, wire: &[u8]) -> Result<(), HandshakeError> {
    channel.write_wire_frame(wire)
}

/// Write one envelope as a wire frame.
fn write_envelope(
    channel: &mut dyn HandshakeChannel,
    envelope: &ProtoEnvelope,
) -> Result<(), HandshakeError> {
    write_frame(channel, &encode_frame(envelope))
}

/// Read one length-prefixed frame on any handshake channel.
/// `deadline` bounds the whole read; a timeout expiry surfaces as
/// `FRAME_TIMEOUT` for the caller to classify (connect vs.
/// first-frame) by context. Returns the envelope bytes (without the
/// prefix).
fn read_frame(
    channel: &mut dyn HandshakeChannel,
    deadline: Instant,
) -> Result<Vec<u8>, HandshakeError> {
    channel.read_wire_frame(deadline)
}

/// Read one frame and run it through the trusted receive path
/// (length pre-check → strict scanner → prost decode). A scanner
/// rejection becomes a `HandshakeError` carrying the wire error code
/// and the rejection layer, so the caller can send it back as an
/// `Error` frame where the flow requires one.
fn read_trusted_frame(
    channel: &mut dyn HandshakeChannel,
    deadline: Instant,
) -> Result<TrustedFrame, HandshakeError> {
    let body = read_frame(channel, deadline)?;
    decode_trusted_envelope(&body).map_err(|rejection| {
        HandshakeError::new(
            rejection.error_code(),
            format!(
                "trusted receive path rejected the frame at {:?}",
                rejection.layer
            ),
        )
    })
}

/// Send an `ERROR` frame (best effort; failures are ignored: the peer
/// may already be gone) and return the error for the caller.
///
/// The error travels as a real Protobuf `Envelope{message_type=ERROR}` plus
/// `Error{error_code, detail}`. `INTERNAL_ERROR` has no v1 enum
/// value, so it is sent as `error_code=UNSPECIFIED` with detail
/// `"INTERNAL_ERROR: <detail>"` (see `parse_error_frame`). The
/// envelope's `frame_seq` is 0: the experiment does not sequence
/// error frames — they are terminal notifications, and the receiver
/// never checks their sequence.
fn send_error(channel: &mut dyn HandshakeChannel, error: &HandshakeError) -> HandshakeError {
    // B-11: detail is sanitized before it leaves the process (no
    // paths/OS strings); an unknown local code is contained
    // without echoing the code or its detail to the peer.
    let safe_detail = crate::contract::sanitize_wire_error_detail(&error.detail);
    let (code, detail) = if error.code == "INTERNAL_ERROR" {
        (0, format!("INTERNAL_ERROR: {safe_detail}"))
    } else {
        match error_code_str_to_proto(error.code) {
            Some(code) => (code, safe_detail),
            None => (7, "unknown local error code".to_string()), // POLICY_DENIED
        }
    };
    static TRACE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let trace_id = format!(
        "err-{}",
        TRACE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let envelope = ProtoEnvelope {
        protocol_major: Some(u32::from(NEGOTIATED_MAJOR)),
        protocol_minor: Some(u32::from(NEGOTIATED_MINOR)),
        message_type: 4,
        request_id: Vec::new(),
        session_id: Vec::new(),
        generation: 0,
        frame_seq: 0,
        input_seq: 0,
        payload: ProtoError {
            error_code: code,
            // B-16 / PROTOCOL-v1 §8: error frames carry trace_id.
            trace_id: trace_id.into_bytes(),
            session_id: Vec::new(),
            // B-03: single registry table decides retryability.
            retryable: crate::contract::wire_error_retryable(error.code).unwrap_or(false),
            detail,
        }
        .encode_to_vec(),
    };
    let _ = write_envelope(channel, &envelope);
    error.clone()
}

/// Parse a trusted `ERROR` frame into a [`HandshakeError`].
///
/// The error code arrives as a proto enum (0–14, enforced by the
/// scanner); only frozen PROTOCOL-v1 §8 codes are accepted verbatim.
/// `error_code = UNSPECIFIED` (0) is the experiment's carrier for
/// acks (`"ACK <state>"`), closes (`"CLOSE <reason>"`) and
/// `INTERNAL_ERROR` (`"INTERNAL_ERROR: <detail>"`) — the ack/close
/// paths handle those prefixes before calling this. A bare 0 with any
/// other detail is contained as `POLICY_DENIED`, never trusted as a
/// code.
fn parse_error_frame(frame: &TrustedFrame) -> Result<HandshakeError, HandshakeError> {
    let TrustedInner::Error(error) = &frame.inner else {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected an ERROR frame",
        ));
    };
    if error.error_code == 0 {
        if let Some(detail) = error.detail.strip_prefix("INTERNAL_ERROR: ") {
            return Ok(HandshakeError::new("INTERNAL_ERROR", detail.to_string()));
        }
        // B-11/B-13: do not echo untrusted peer detail back into
        // logs/callers as if it were our own diagnostic.
        return Ok(HandshakeError::new(
            "POLICY_DENIED",
            "peer sent unspecified error code",
        ));
    }
    Ok(HandshakeError::new(
        proto_error_code_to_str(error.error_code),
        error.detail.clone(),
    ))
}

/// Strict version negotiation for the experiment channel.
///
/// Only the registered version (0, 1) is accepted. This deliberately
/// does NOT reuse `contract::validate_wire_version`'s "negotiate down
/// to our minor" step: PROTOCOL-v1 §3.1 admits a minor only once it is
/// compatibility-reviewed and entered in the registry, and the
/// registry lists exactly 0.1. An unreviewed minor (e.g. 0.2, 0.9)
/// is therefore `INCOMPATIBLE_VERSION`, not a silent downgrade.
/// Presence is modelled with [`WireVersion`]: a missing field is
/// itself incompatible (explicit 0 is legal).
fn negotiate_strict(version: WireVersion) -> Result<(u16, u16), HandshakeError> {
    let major = version
        .major
        .ok_or_else(|| HandshakeError::new("INCOMPATIBLE_VERSION", "protocol_major is missing"))?;
    let minor = version
        .minor
        .ok_or_else(|| HandshakeError::new("INCOMPATIBLE_VERSION", "protocol_minor is missing"))?;
    if major != u32::from(NEGOTIATED_MAJOR) || minor != u32::from(NEGOTIATED_MINOR) {
        return Err(HandshakeError::new(
            "INCOMPATIBLE_VERSION",
            format!("unsupported wire version {major}.{minor}; only 0.1 is registered"),
        ));
    }
    Ok((NEGOTIATED_MAJOR, NEGOTIATED_MINOR))
}

// ---------------------------------------------------------------------------
// Decoded messages (real Protobuf; see the module docs for the mapping).
//
// Every `encode_*` returns a complete wire frame (4-byte big-endian
// length prefix + `Envelope` bytes). Every `decode_*` takes a
// `TrustedFrame` — i.e. bytes that already passed the trusted receive
// path — and only then interprets the generated types.
// ---------------------------------------------------------------------------

/// Build one `Envelope` for a handshake-flow frame.
fn envelope_for(
    message_type: i32,
    request_id: Vec<u8>,
    session_id: [u8; 16],
    generation: u64,
    frame_seq: u64,
    input_seq: u64,
    payload: Vec<u8>,
) -> ProtoEnvelope {
    ProtoEnvelope {
        protocol_major: Some(u32::from(NEGOTIATED_MAJOR)),
        protocol_minor: Some(u32::from(NEGOTIATED_MINOR)),
        message_type,
        request_id,
        session_id: session_id.to_vec(),
        generation,
        frame_seq,
        input_seq,
        payload,
    }
}

/// Read a 16-byte field or fail `MALFORMED_FRAME`.
fn bytes16(field: &[u8], name: &str) -> Result<[u8; 16], HandshakeError> {
    field.try_into().map_err(|_| {
        HandshakeError::new(
            "MALFORMED_FRAME",
            format!("{name} must be exactly 16 bytes"),
        )
    })
}

/// Read a UTF-8 `bytes` field or fail `MALFORMED_FRAME`.
fn utf8_field(field: &[u8], name: &str) -> Result<String, HandshakeError> {
    String::from_utf8(field.to_vec())
        .map_err(|_| HandshakeError::new("MALFORMED_FRAME", format!("{name} is not valid UTF-8")))
}

/// Narrow a wire version field to u16, failing closed
/// (spider audit B-05): a value above u16::MAX must never truncate
/// into a registered version (65537 → 1). The frame scanner
/// already admits only exactly 0.1; this is the second gate so no
/// decode path can alias even if the scanner changes.
fn version_u16(value: u32, name: &str) -> Result<u16, HandshakeError> {
    u16::try_from(value).map_err(|_| {
        HandshakeError::new(
            "INCOMPATIBLE_VERSION",
            format!("{name} {value} exceeds the u16 version range"),
        )
    })
}

/// Read a 32-byte `device_key_id` or fail `MALFORMED_FRAME`.
fn kid32(field: &[u8]) -> Result<[u8; 32], HandshakeError> {
    field
        .try_into()
        .map_err(|_| HandshakeError::new("MALFORMED_FRAME", "device kid must be exactly 32 bytes"))
}

/// A decoded `HELLO` (controller → device).
#[derive(Debug, Clone)]
struct Hello {
    major_present: bool,
    major: u16,
    minor_present: bool,
    minor: u16,
    session_id: [u8; 16],
    account_id: String,
    device_id: String,
    generation: u64,
    requested_capabilities: Vec<Capability>,
    challenge: [u8; 16],
}

/// The parameters intentionally mirror the frozen HELLO field set;
/// splitting them would obscure the one-to-one mapping, so the
/// `too_many_arguments` lint is allowed here with this justification.
#[allow(clippy::too_many_arguments)]
fn encode_hello(
    major_present: bool,
    major: u16,
    minor_present: bool,
    minor: u16,
    session_id: [u8; 16],
    account_id: &str,
    device_id: &str,
    generation: u64,
    requested_capabilities: &[Capability],
    challenge: [u8; 16],
    zero_rtt: bool,
    early_data: &[u8],
) -> Vec<u8> {
    let inner = ProtoHandshake {
        device_id: device_id.as_bytes().to_vec(),
        account_id: account_id.as_bytes().to_vec(),
        challenge: challenge.to_vec(),
        challenge_response: Vec::new(),
        protocol_major: major_present.then_some(u32::from(major)),
        protocol_minor: minor_present.then_some(u32::from(minor)),
        requested_capabilities: capabilities_to_proto(requested_capabilities),
        generation,
        accepted: false,
        error_code: 0,
        error_detail: String::new(),
        device_signature_alg: COSE_ALG_ES256 as i32,
        device_key_id: Vec::new(),
    };
    let envelope = envelope_for(
        1,
        challenge.to_vec(),
        session_id,
        generation,
        0,
        0,
        inner.encode_to_vec(),
    );
    let mut body = envelope.encode_to_vec();
    // 0-RTT probe: the v1 `.proto` has no 0-RTT field, so the attempt
    // is expressed as extra wire data (unknown field 99). The
    // receiver's strict scanner refuses it `POLICY_DENIED` before any
    // proof or credential processing (R-0).
    if zero_rtt || !early_data.is_empty() {
        body.extend_from_slice(ZERO_RTT_PROBE_SUFFIX);
    }
    let mut wire = (body.len() as u32).to_be_bytes().to_vec();
    wire.extend_from_slice(&body);
    wire
}

fn decode_hello(frame: &TrustedFrame) -> Result<Hello, HandshakeError> {
    let TrustedInner::Handshake(inner) = &frame.inner else {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected a HANDSHAKE frame",
        ));
    };
    if inner.generation != frame.envelope.generation {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "handshake generation does not match the envelope generation",
        ));
    }
    // Versions are u16 in this experiment; a value above u16::MAX
    // cannot be a version at all and is incompatible, not truncated.
    let major = version_u16(inner.protocol_major.unwrap_or(0), "protocol_major")?;
    let minor = version_u16(inner.protocol_minor.unwrap_or(0), "protocol_minor")?;
    let mut requested_capabilities = Vec::with_capacity(inner.requested_capabilities.len());
    for value in &inner.requested_capabilities {
        requested_capabilities.push(proto_capability_to_capability(*value).map_err(|_| {
            HandshakeError::new(
                "POLICY_DENIED",
                format!("unknown or forbidden capability number {value}"),
            )
        })?);
    }
    Ok(Hello {
        major_present: inner.protocol_major.is_some(),
        major,
        minor_present: inner.protocol_minor.is_some(),
        minor,
        session_id: bytes16(&frame.envelope.session_id, "session_id")?,
        account_id: utf8_field(&inner.account_id, "account_id")?,
        device_id: utf8_field(&inner.device_id, "device_id")?,
        generation: inner.generation,
        requested_capabilities,
        challenge: bytes16(&inner.challenge, "challenge")?,
    })
}

/// A decoded `SERVER_HELLO` (device → controller).
#[derive(Debug, Clone)]
struct ServerHello {
    major: u16,
    minor: u16,
    proof: Vec<u8>,
    kid: [u8; 32],
    alg: i32,
}

#[allow(clippy::too_many_arguments)]
fn encode_server_hello(
    session_id: [u8; 16],
    device_id: &str,
    account_id: &str,
    challenge: [u8; 16],
    generation: u64,
    proof: &[u8],
    kid: &[u8; 32],
) -> Vec<u8> {
    let inner = ProtoHandshake {
        device_id: device_id.as_bytes().to_vec(),
        account_id: account_id.as_bytes().to_vec(),
        challenge: challenge.to_vec(),
        challenge_response: proof.to_vec(),
        protocol_major: Some(u32::from(NEGOTIATED_MAJOR)),
        protocol_minor: Some(u32::from(NEGOTIATED_MINOR)),
        requested_capabilities: Vec::new(),
        generation,
        accepted: false,
        error_code: 0,
        error_detail: String::new(),
        device_signature_alg: COSE_ALG_ES256 as i32,
        device_key_id: kid.to_vec(),
    };
    let envelope = envelope_for(
        1,
        challenge.to_vec(),
        session_id,
        generation,
        0,
        0,
        inner.encode_to_vec(),
    );
    encode_frame(&envelope)
}

fn decode_server_hello(frame: &TrustedFrame) -> Result<ServerHello, HandshakeError> {
    let TrustedInner::Handshake(inner) = &frame.inner else {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected a HANDSHAKE frame",
        ));
    };
    let (Some(major), Some(minor)) = (inner.protocol_major, inner.protocol_minor) else {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "server hello is missing its version fields",
        ));
    };
    Ok(ServerHello {
        major: version_u16(major, "protocol_major")?,
        minor: version_u16(minor, "protocol_minor")?,
        proof: inner.challenge_response.clone(),
        kid: kid32(&inner.device_key_id)?,
        alg: inner.device_signature_alg,
    })
}

/// A decoded `CREDENTIAL` (controller → device).
#[derive(Debug, Clone)]
struct CredentialMessage {
    issued: IssuedAuthorization,
}

fn encode_credential(issued: &IssuedAuthorization) -> Vec<u8> {
    let payload = issued.payload();
    let inner = ProtoAuthorization {
        issuer: payload.issuer.as_bytes().to_vec(),
        key_id: payload.kid.as_bytes().to_vec(),
        account_id: payload.account_id.as_bytes().to_vec(),
        device_id: payload.device_id.as_bytes().to_vec(),
        session_id: payload.session_id.to_vec(),
        generation: payload.generation,
        capabilities: capabilities_to_proto(&payload.capabilities),
        issued_at_unix_ms: payload.issued_at_ms as i64,
        not_before_unix_ms: payload.not_before_ms as i64,
        expires_at_unix_ms: payload.expires_at_ms as i64,
        credential_id: payload.credential_id.to_vec(),
        signature: issued.sign1_bytes().to_vec(),
    };
    let envelope = envelope_for(
        2,
        payload.credential_id.to_vec(),
        payload.session_id,
        payload.generation,
        1,
        0,
        inner.encode_to_vec(),
    );
    encode_frame(&envelope)
}

fn decode_credential(frame: &TrustedFrame) -> Result<CredentialMessage, HandshakeError> {
    use crate::signature::AuthorizationPayloadV1;
    let TrustedInner::Authorization(inner) = &frame.inner else {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected an AUTHORIZATION frame",
        ));
    };
    if inner.session_id != frame.envelope.session_id
        || inner.generation != frame.envelope.generation
    {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "authorization session or generation does not match the envelope",
        ));
    }
    let mut capabilities = Vec::with_capacity(inner.capabilities.len());
    for value in &inner.capabilities {
        capabilities.push(proto_capability_to_capability(*value).map_err(|_| {
            HandshakeError::new(
                "POLICY_DENIED",
                format!("unknown or forbidden capability number {value}"),
            )
        })?);
    }
    let payload = AuthorizationPayloadV1 {
        issuer: utf8_field(&inner.issuer, "issuer")?,
        kid: utf8_field(&inner.key_id, "key_id")?,
        account_id: utf8_field(&inner.account_id, "account_id")?,
        device_id: utf8_field(&inner.device_id, "device_id")?,
        session_id: bytes16(&inner.session_id, "session_id")?,
        generation: inner.generation,
        capabilities,
        issued_at_ms: u64::try_from(inner.issued_at_unix_ms).map_err(|_| {
            HandshakeError::new("MALFORMED_FRAME", "issued_at_unix_ms must not be negative")
        })?,
        not_before_ms: u64::try_from(inner.not_before_unix_ms).map_err(|_| {
            HandshakeError::new("MALFORMED_FRAME", "not_before_unix_ms must not be negative")
        })?,
        expires_at_ms: u64::try_from(inner.expires_at_unix_ms).map_err(|_| {
            HandshakeError::new("MALFORMED_FRAME", "expires_at_unix_ms must not be negative")
        })?,
        credential_id: bytes16(&inner.credential_id, "credential_id")?,
        has_unknown_security_field: false,
    };
    Ok(CredentialMessage {
        issued: IssuedAuthorization::from_signed_parts(payload, inner.signature.clone()),
    })
}

/// A decoded `ACCEPT` (device → controller).
#[derive(Debug, Clone, Copy)]
struct Accept {
    major: u16,
    minor: u16,
    session_id: [u8; 16],
    generation: u64,
}

fn encode_accept(
    session_id: [u8; 16],
    device_id: &str,
    account_id: &str,
    generation: u64,
    kid: &[u8; 32],
) -> Vec<u8> {
    let inner = ProtoHandshake {
        device_id: device_id.as_bytes().to_vec(),
        account_id: account_id.as_bytes().to_vec(),
        challenge: Vec::new(),
        challenge_response: Vec::new(),
        protocol_major: Some(u32::from(NEGOTIATED_MAJOR)),
        protocol_minor: Some(u32::from(NEGOTIATED_MINOR)),
        requested_capabilities: Vec::new(),
        generation,
        accepted: true,
        error_code: 0,
        error_detail: String::new(),
        device_signature_alg: COSE_ALG_ES256 as i32,
        device_key_id: kid.to_vec(),
    };
    let envelope = envelope_for(
        1,
        session_id.to_vec(),
        session_id,
        generation,
        1,
        0,
        inner.encode_to_vec(),
    );
    encode_frame(&envelope)
}

fn decode_accept(frame: &TrustedFrame) -> Result<Accept, HandshakeError> {
    let TrustedInner::Handshake(inner) = &frame.inner else {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected a HANDSHAKE frame",
        ));
    };
    if !inner.accepted {
        return Err(HandshakeError::new(
            "POLICY_DENIED",
            "device did not accept the handshake",
        ));
    }
    let (Some(major), Some(minor)) = (inner.protocol_major, inner.protocol_minor) else {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "accept is missing its version fields",
        ));
    };
    Ok(Accept {
        major: version_u16(major, "protocol_major")?,
        minor: version_u16(minor, "protocol_minor")?,
        session_id: bytes16(&frame.envelope.session_id, "session_id")?,
        generation: frame.envelope.generation,
    })
}

fn encode_version_confirm(
    session_id: [u8; 16],
    device_id: &str,
    account_id: &str,
    generation: u64,
    kid: &[u8; 32],
) -> Vec<u8> {
    let inner = ProtoHandshake {
        device_id: device_id.as_bytes().to_vec(),
        account_id: account_id.as_bytes().to_vec(),
        challenge: Vec::new(),
        challenge_response: Vec::new(),
        protocol_major: Some(u32::from(NEGOTIATED_MAJOR)),
        protocol_minor: Some(u32::from(NEGOTIATED_MINOR)),
        requested_capabilities: Vec::new(),
        generation,
        accepted: true,
        error_code: 0,
        error_detail: String::new(),
        device_signature_alg: COSE_ALG_ES256 as i32,
        device_key_id: kid.to_vec(),
    };
    let envelope = envelope_for(
        1,
        session_id.to_vec(),
        session_id,
        generation,
        2,
        0,
        inner.encode_to_vec(),
    );
    encode_frame(&envelope)
}

fn decode_version_confirm(frame: &TrustedFrame) -> Result<(u16, u16), HandshakeError> {
    let TrustedInner::Handshake(inner) = &frame.inner else {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected a HANDSHAKE frame",
        ));
    };
    if !inner.accepted {
        return Err(HandshakeError::new(
            "POLICY_DENIED",
            "version confirm was not accepted",
        ));
    }
    let (Some(major), Some(minor)) = (inner.protocol_major, inner.protocol_minor) else {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "version confirm is missing its version fields",
        ));
    };
    Ok((
        version_u16(major, "protocol_major")?,
        version_u16(minor, "protocol_minor")?,
    ))
}

/// A decoded post-handshake frame (controller → device).
#[derive(Debug, Clone, Copy)]
struct PostFrame {
    frame_seq: u64,
    kind: i32,
}

fn encode_post_frame(frame_seq: u64, kind: i32, session_id: [u8; 16], generation: u64) -> Vec<u8> {
    let inner = ProtoControl {
        input_type: kind,
        input_seq: frame_seq,
        parameters: Vec::new(),
        authorization_context_ref: session_id.to_vec(),
        generation,
    };
    let envelope = envelope_for(
        3,
        session_id.to_vec(),
        session_id,
        generation,
        frame_seq,
        frame_seq,
        inner.encode_to_vec(),
    );
    encode_frame(&envelope)
}

fn decode_post_frame(frame: &TrustedFrame) -> Result<PostFrame, HandshakeError> {
    let TrustedInner::Control(inner) = &frame.inner else {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected a CONTROL frame",
        ));
    };
    if inner.input_seq != frame.envelope.input_seq
        || inner.generation != frame.envelope.generation
        || !inner.parameters.is_empty()
    {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "post-handshake frame fields do not agree",
        ));
    }
    match inner.input_type {
        POST_FIRST_FRAME_MARKER | POST_INPUT_ATTEMPT => Ok(PostFrame {
            frame_seq: frame.envelope.frame_seq,
            kind: inner.input_type,
        }),
        _ => Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "unknown post-handshake frame kind",
        )),
    }
}

/// Reply to a post-handshake frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameReply {
    /// The device acknowledged the frame; `state` is its current
    /// model state (`TransportReady` or `FirstFrame`).
    Ack { state: SessionState },
    /// The device refused the frame with a protocol error.
    Error(HandshakeError),
}

fn encode_frame_ack(
    state: SessionState,
    session_id: [u8; 16],
    generation: u64,
    frame_seq: u64,
) -> Vec<u8> {
    let detail = match state {
        SessionState::TransportReady => "ACK TransportReady",
        SessionState::FirstFrame => "ACK FirstFrame",
        // Any other state is not a state the handshake can ack; the
        // peer's decoder rejects it as malformed (as before).
        _ => "ACK Unknown",
    };
    let inner = ProtoError {
        error_code: 0,
        trace_id: Vec::new(),
        session_id: session_id.to_vec(),
        retryable: false,
        detail: detail.to_string(),
    };
    let envelope = envelope_for(
        4,
        session_id.to_vec(),
        session_id,
        generation,
        frame_seq,
        0,
        inner.encode_to_vec(),
    );
    encode_frame(&envelope)
}

fn decode_frame_ack(frame: &TrustedFrame) -> Result<FrameReply, HandshakeError> {
    let TrustedInner::Error(error) = &frame.inner else {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected an ERROR frame",
        ));
    };
    if error.error_code == 0 {
        return match error.detail.as_str() {
            "ACK TransportReady" => Ok(FrameReply::Ack {
                state: SessionState::TransportReady,
            }),
            "ACK FirstFrame" => Ok(FrameReply::Ack {
                state: SessionState::FirstFrame,
            }),
            _ => Err(HandshakeError::new(
                "MALFORMED_FRAME",
                "unknown acknowledged state",
            )),
        };
    }
    Err(parse_error_frame(frame)?)
}

fn encode_close(reason: &str, session_id: [u8; 16], generation: u64, frame_seq: u64) -> Vec<u8> {
    let inner = ProtoError {
        error_code: 0,
        trace_id: Vec::new(),
        session_id: session_id.to_vec(),
        retryable: false,
        detail: format!("CLOSE {reason}"),
    };
    let envelope = envelope_for(
        4,
        session_id.to_vec(),
        session_id,
        generation,
        frame_seq,
        0,
        inner.encode_to_vec(),
    );
    encode_frame(&envelope)
}

// ---------------------------------------------------------------------------
// Device side (server).
// ---------------------------------------------------------------------------

/// Static device-side parameters: which device this process is, the
/// P-256 key it proves its identity with, and the Ed25519 key it
/// trusts to issue session credentials.
pub struct DeviceParams {
    /// Controlled device identifier (must match the hello / credential).
    pub device_id: String,
    /// TEST-ONLY device signing key in the experiment. Production
    /// device keys live in the Windows KSP / TPM (S-08A line).
    pub signing_key: P256SigningKey,
    /// Issuer verifying key: the only Ed25519 key whose credentials
    /// this device accepts.
    pub issuer_verifying_key: Ed25519VerifyingKey,
}

/// Outcome of one served device connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceConnectionReport {
    /// Wire session id from the hello (zeros if no hello arrived).
    pub session_id: [u8; 16],
    /// Wire generation from the hello (0 if no hello arrived).
    pub generation: u64,
    /// Whether the full handshake completed (version confirmed).
    pub completed_handshake: bool,
    /// Whether the model reached `TransportReady`.
    pub reached_transport_ready: bool,
    /// Model state when the connection ended.
    pub final_state: SessionState,
    /// Read-only authorization snapshot from the verified credential,
    /// if a credential verified. The session can never enlarge it.
    pub granted_snapshot: Option<AuthorizationSnapshot>,
    /// Input attempts refused with `INPUT_NOT_READY`.
    pub input_attempts_rejected: u32,
    /// Frames answered `SESSION_EXPIRED` after close (drain window).
    pub frames_after_close_answered: u32,
    /// Terminal error, if the connection ended in failure.
    pub error: Option<HandshakeError>,
}

/// Device state shared across connection threads: the single-use
/// registry, the set of closed session ids, and the set of revoked
/// device ids. All live for the lifetime of the process: a credential
/// burns on first presentation, a closed session id is never
/// reactivated, and a revoked device is refused at handshake
/// admission until the process ends, even across connections.
struct DeviceShared {
    registry: SingleUseRegistry,
    closed_sessions: HashSet<[u8; 16]>,
    closed_order: std::collections::VecDeque<[u8; 16]>,
    revoked_devices: HashSet<String>,
}

/// FIFO cap on closed-session tombstones (P1-11, mirrors the
/// server's 4096): session ids are 128-bit random, so forgetting
/// the oldest tombstone cannot be exploited to reactivate a
/// session without also presenting a fresh valid credential
/// bound to that exact id.
const CLOSED_SESSION_TOMBSTONES_MAX: usize = 4_096;

/// The controlled-device side of the experiment handshake.
///
/// One server serves many connections, one thread per connection, so
/// a replayed credential can be presented while the original session
/// is still alive (the `NONCE_REPLAY` case) instead of being masked
/// by the closed-session check. Shared state is behind one mutex and
/// is only held across registry / closed-set operations, never across
/// network I/O.
#[derive(Clone)]
pub struct DeviceServer {
    device_id: String,
    signing_key: P256SigningKey,
    kid: [u8; 32],
    issuer_verifying_key: Ed25519VerifyingKey,
    shared: Arc<Mutex<DeviceShared>>,
    config: HandshakeConfig,
    /// The one recoverable session this server instance will admit
    /// at generation > 1 (P0-11): exact (session_id, generation)
    /// pair set by the agent runner from the server's recovery
    /// offer. `None` = new sessions only (generation must be 1).
    expected_recovery: Option<([u8; 16], u64)>,
}

impl DeviceServer {
    /// Build a device server from its static parameters and timing.
    pub fn new(params: DeviceParams, config: HandshakeConfig) -> Self {
        let verifying_key = *params.signing_key.verifying_key();
        let kid = crate::signature::device_kid_from_uncompressed_point(
            verifying_key.to_sec1_point(false).as_bytes(),
        )
        .expect("device signing key yields a valid public point");
        Self {
            device_id: params.device_id,
            signing_key: params.signing_key,
            kid,
            issuer_verifying_key: params.issuer_verifying_key,
            shared: Arc::new(Mutex::new(DeviceShared {
                registry: SingleUseRegistry::new(),
                closed_sessions: HashSet::new(),
                closed_order: std::collections::VecDeque::new(),
                revoked_devices: HashSet::new(),
            })),
            config,
            expected_recovery: None,
        }
    }

    /// Admit exactly one recovery handshake: the transport-lost
    /// session `session_id` re-authenticating at `generation`
    /// (previous generation + 1, decided by the coordinator, never
    /// by the connecting controller). Any other generation > 1, or
    /// a different session id at generation > 1, is refused exactly
    /// like an unannounced new session. The credential must still
    /// bind (account/device/session/generation) and verify; this
    /// only lifts the generation-1 admission rule for the one
    /// announced pair.
    pub fn expect_recovery(mut self, session_id: [u8; 16], generation: u64) -> Self {
        self.expected_recovery = Some((session_id, generation));
        self
    }

    /// The device `kid` (SHA-256 of the registered public key).
    pub const fn kid(&self) -> [u8; 32] {
        self.kid
    }

    /// Accept and serve connections until `max_connections` have been
    /// served, then return their reports in accept order. Each
    /// connection runs on its own thread.
    pub fn serve_listener(
        &self,
        listener: &TcpListener,
        max_connections: usize,
    ) -> Vec<DeviceConnectionReport> {
        let mut handles = Vec::new();
        while handles.len() < max_connections {
            match listener.accept() {
                Ok((stream, _)) => {
                    let server = self.clone();
                    handles.push(std::thread::spawn(move || server.serve_connection(stream)));
                }
                Err(_) => break,
            }
        }
        handles
            .into_iter()
            .map(|handle| handle.join().expect("device connection thread"))
            .collect()
    }

    /// Record a session id as closed (never reactivatable).
    fn mark_closed(&self, session_id: [u8; 16]) {
        let mut shared = self.shared.lock().expect("device shared state lock");
        if shared.closed_sessions.insert(session_id) {
            shared.closed_order.push_back(session_id);
            while shared.closed_order.len() > CLOSED_SESSION_TOMBSTONES_MAX {
                if let Some(old) = shared.closed_order.pop_front() {
                    shared.closed_sessions.remove(&old);
                }
            }
        }
    }

    /// Whether a session id is already closed.
    fn is_closed(&self, session_id: &[u8; 16]) -> bool {
        self.shared
            .lock()
            .expect("device shared state lock")
            .closed_sessions
            .contains(session_id)
    }

    /// Record a device id as revoked (Sprint 04 L3 admission check).
    ///
    /// Models the arrival of a revocation notice (S-06 coordinator
    /// channel): from this point on, no new handshake for that device
    /// is admitted — the refusal is `DEVICE_REVOKED` and the
    /// presented credential is NOT burned, so a notice that arrived
    /// in error does not spend a valid credential. There is no
    /// un-revoke in this experiment; a revoked device must be
    /// re-registered (PROTOCOL-v1 §8).
    pub fn revoke_device(&self, device_id: &str) {
        self.shared
            .lock()
            .expect("device shared state lock")
            .revoked_devices
            .insert(device_id.to_string());
    }

    /// Whether a device id is revoked.
    fn is_revoked(&self, device_id: &str) -> bool {
        self.shared
            .lock()
            .expect("device shared state lock")
            .revoked_devices
            .contains(device_id)
    }

    /// Serve one connection: handshake, then the post-handshake frame
    /// loop, then the closed-session drain window. The channel may be
    /// a loopback `TcpStream` or a QUIC channel; the flow is the same.
    pub fn serve_connection(&self, channel: impl HandshakeChannel) -> DeviceConnectionReport {
        self.serve_connection_observed(channel, |_| {})
    }

    /// Like [`Self::serve_connection`], but `on_authorized` runs once
    /// the handshake has completed (credential verified, version
    /// confirmed, `TransportReady`) — the point from which the agent
    /// may start desktop/input/file traffic. Before that callback the
    /// session is not authorized and no application data may flow.
    pub fn serve_connection_observed(
        &self,
        mut channel: impl HandshakeChannel,
        on_authorized: impl FnOnce(&AuthorizationSnapshot),
    ) -> DeviceConnectionReport {
        let started = Instant::now();
        let connect_deadline = started + self.config.connect_timeout;
        let mut session = Session::new();
        let mut report = DeviceConnectionReport {
            session_id: [0u8; 16],
            generation: 0,
            completed_handshake: false,
            reached_transport_ready: false,
            final_state: SessionState::Created,
            granted_snapshot: None,
            input_attempts_rejected: 0,
            frames_after_close_answered: 0,
            error: None,
        };
        match self.run_handshake(&mut channel, &mut session, &mut report, connect_deadline) {
            Ok((lease_deadline, first_frame_deadline, next_frame_seq)) => {
                report.completed_handshake = true;
                if let Some(snapshot) = &report.granted_snapshot {
                    on_authorized(snapshot);
                }
                match self.run_post_handshake(
                    &mut channel,
                    &mut session,
                    &mut report,
                    lease_deadline,
                    Some(first_frame_deadline),
                    next_frame_seq,
                ) {
                    Some(error) => {
                        report.error = Some(send_error(&mut channel, &error));
                        if session.state() != SessionState::Closed {
                            let _ = session.apply(SessionEvent::ClosedByUser);
                        }
                        self.mark_closed(report.session_id);
                        self.drain_closed(&mut channel, &mut report);
                    }
                    None => {
                        if session.state() != SessionState::Closed {
                            let _ = session.apply(SessionEvent::ClosedByUser);
                        }
                        self.mark_closed(report.session_id);
                        self.drain_closed(&mut channel, &mut report);
                    }
                }
            }
            Err(error) => {
                // A failed handshake never established a session, so the
                // session id is NOT recorded as closed: the controller
                // may retry with a fresh credential. The single-use
                // registry still burned whatever was presented.
                report.error = Some(error);
                if session.state() != SessionState::Closed {
                    let _ = session.apply(SessionEvent::ClosedByUser);
                }
            }
        }
        report.final_state = session.state();
        report
    }

    /// Answer `SESSION_EXPIRED` to any further frame for a short
    /// window after close, then drop the socket.
    fn drain_closed(
        &self,
        channel: &mut dyn HandshakeChannel,
        report: &mut DeviceConnectionReport,
    ) {
        let deadline = Instant::now() + self.config.close_drain_timeout;
        while read_frame(channel, deadline).is_ok() {
            let error = HandshakeError::new(
                "SESSION_EXPIRED",
                "session is closed and cannot be reactivated",
            );
            let _ = send_error(channel, &error);
            report.frames_after_close_answered += 1;
            if report.frames_after_close_answered >= 3 {
                break;
            }
        }
    }

    /// Run the handshake half: hello → device proof → credential →
    /// accept → version confirm. On success returns the lease and
    /// first-frame deadlines (monotonic `Instant`s) plus the device
    /// direction's next `frame_seq` (server-hello 0, accept 1, so
    /// replies start at 2).
    fn run_handshake(
        &self,
        channel: &mut dyn HandshakeChannel,
        session: &mut Session,
        report: &mut DeviceConnectionReport,
        connect_deadline: Instant,
    ) -> Result<(Instant, Instant, u64), HandshakeError> {
        // 1. HELLO (connect timeout applies from connection start).
        // A scanner rejection (unknown field, duplicate, bad version,
        // 0-RTT probe bytes, …) is sent back as an `Error` frame;
        // a transport failure just propagates.
        let hello_frame = match read_trusted_frame(channel, connect_deadline) {
            Ok(frame) => frame,
            Err(error) => {
                if error.code == "FRAME_TIMEOUT" {
                    return Err(HandshakeError::new(
                        "FRAME_TIMEOUT",
                        "connect timeout waiting for HELLO",
                    ));
                }
                return Err(send_or_propagate(channel, error));
            }
        };
        let hello = match decode_hello(&hello_frame) {
            Ok(hello) => hello,
            Err(error) => return Err(send_error(channel, &error)),
        };
        report.session_id = hello.session_id;
        report.generation = hello.generation;
        // The one announced recovery pair (P0-11) is not a
        // reactivation of a closed session: the session never
        // closed, only its transport was lost.
        let is_expected_recovery =
            self.expected_recovery == Some((hello.session_id, hello.generation));
        // A closed session id can never be reactivated.
        if !is_expected_recovery && self.is_closed(&hello.session_id) {
            let error = HandshakeError::new(
                "SESSION_EXPIRED",
                "session id is already closed and cannot be reactivated",
            );
            return Err(send_error(channel, &error));
        }
        // 2. Version negotiation (strict: only 0.1 is registered).
        let version = WireVersion {
            major: hello.major_present.then_some(u32::from(hello.major)),
            minor: hello.minor_present.then_some(u32::from(hello.minor)),
        };
        if let Err(error) = negotiate_strict(version) {
            return Err(send_error(channel, &error));
        }
        // 3. 0-RTT is disabled (R-0). There is no explicit check here
        // any more: the v1 `.proto` has no 0-RTT field, so a 0-RTT
        // attempt arrives as extra wire data (unknown field 99) and
        // the strict scanner already refused it `POLICY_DENIED` in
        // step 1, before any proof or credential processing.
        if hello.generation != 1 && !is_expected_recovery {
            let error = HandshakeError::new(
                "POLICY_DENIED",
                "a new session must start at generation 1; generation > 1                  is only admitted for the announced recovery pair",
            );
            return Err(send_error(channel, &error));
        }
        if hello.device_id != self.device_id {
            let error = HandshakeError::new(
                "POLICY_DENIED",
                "hello device id does not match this device",
            );
            return Err(send_error(channel, &error));
        }
        // 4. Device identity proof (ES256, alg -7, purpose connection).
        let proof_payload = DeviceProofPayloadV1 {
            purpose: DeviceProofPurpose::Connection,
            nonce: hello.challenge,
            device_id: self.device_id.clone(),
            generation: hello.generation,
            kid: self.kid,
        };
        let proof = sign_device_proof(&proof_payload, &self.signing_key).map_err(|error| {
            HandshakeError::new(
                "INTERNAL_ERROR",
                format!("device signing failed: {}", error.reason()),
            )
        })?;
        write_frame(
            channel,
            &encode_server_hello(
                hello.session_id,
                &self.device_id,
                &hello.account_id,
                hello.challenge,
                hello.generation,
                &proof,
                &self.kid,
            ),
        )?;
        // 5. Session authorization credential (Ed25519, alg -19).
        let credential_frame = match read_trusted_frame(channel, connect_deadline) {
            Ok(frame) => frame,
            Err(error) => {
                if error.code == "FRAME_TIMEOUT" {
                    return Err(HandshakeError::new(
                        "FRAME_TIMEOUT",
                        "connect timeout waiting for CREDENTIAL",
                    ));
                }
                return Err(send_or_propagate(channel, error));
            }
        };
        let credential = match decode_credential(&credential_frame) {
            Ok(credential) => credential,
            Err(error) => return Err(send_error(channel, &error)),
        };
        let payload = credential.issued.payload();
        // Binding is checked BEFORE the credential is burned: a
        // credential for another session must not spend this id.
        if payload.account_id != hello.account_id
            || payload.device_id != hello.device_id
            || payload.session_id != hello.session_id
            || payload.generation != hello.generation
        {
            let error = HandshakeError::new(
                "POLICY_DENIED",
                "credential does not bind this hello (account/device/session/generation mismatch)",
            );
            return Err(send_error(channel, &error));
        }
        // Revocation is checked BEFORE the credential is burned too:
        // a revoked device is refused DEVICE_REVOKED (PROTOCOL-v1
        // §8, ADR-007 §2.9) and the session never reaches Authorized.
        // The notice itself arrives over the S-06 coordinator channel;
        // this is only the admission-time enforcement of it.
        if self.is_revoked(&payload.device_id) {
            let error = HandshakeError::new("DEVICE_REVOKED", "device identity has been revoked");
            return Err(send_error(channel, &error));
        }
        let verified = {
            let mut shared = self.shared.lock().expect("device shared state lock");
            verify_issued_authorization(
                &credential.issued,
                &self.issuer_verifying_key,
                now_unix_ms(),
                &mut shared.registry,
            )
        };
        let verified = match verified {
            Ok(verified) => verified,
            Err(error) => {
                let error: HandshakeError = error.into();
                return Err(send_error(channel, &error));
            }
        };
        // Requested capabilities must be covered by the grant.
        for capability in &hello.requested_capabilities {
            if !verified.payload().capabilities.contains(capability) {
                let error = HandshakeError::new(
                    "POLICY_DENIED",
                    format!(
                        "requested capability {} is not granted by the credential",
                        capability.proto_number()
                    ),
                );
                return Err(send_error(channel, &error));
            }
        }
        let snapshot = AuthorizationSnapshot::verified(&verified).map_err(|error| {
            HandshakeError::new(
                "POLICY_DENIED",
                format!(
                    "verified credential cannot form a snapshot: {}",
                    error.reason()
                ),
            )
        })?;
        report.granted_snapshot = Some(snapshot);
        // 6. Model transitions: Created → Authorized → Connecting →
        //    TransportReady. The model lease starts here (30 s logical).
        apply_model(session, SessionEvent::AuthorizationApproved)?;
        apply_model(session, SessionEvent::ConnectRequested)?;
        apply_model(session, SessionEvent::TransportEstablished)?;
        report.reached_transport_ready = true;
        write_frame(
            channel,
            &encode_accept(
                hello.session_id,
                &hello.device_id,
                &hello.account_id,
                hello.generation,
                &self.kid,
            ),
        )?;
        // 7. Both sides confirm the negotiated version before the
        //    session is usable.
        let confirm_frame = match read_trusted_frame(channel, connect_deadline) {
            Ok(frame) => frame,
            Err(error) => {
                if error.code == "FRAME_TIMEOUT" {
                    return Err(HandshakeError::new(
                        "FRAME_TIMEOUT",
                        "connect timeout waiting for VERSION_CONFIRM",
                    ));
                }
                return Err(send_or_propagate(channel, error));
            }
        };
        let (major, minor) = match decode_version_confirm(&confirm_frame) {
            Ok(version) => version,
            Err(error) => return Err(send_error(channel, &error)),
        };
        if major != NEGOTIATED_MAJOR || minor != NEGOTIATED_MINOR {
            let error = HandshakeError::new(
                "INCOMPATIBLE_VERSION",
                format!("controller confirmed version {major}.{minor}, not 0.1"),
            );
            return Err(send_error(channel, &error));
        }
        let authorized_at = Instant::now();
        Ok((
            authorized_at + self.config.lease_timeout,
            authorized_at + self.config.first_frame_timeout,
            2,
        ))
    }

    /// Post-handshake frame loop. Returns the terminal error to send
    /// (`LEASE_EXPIRED` / `FRAME_TIMEOUT` / malformed input), or `None`
    /// for a graceful close / peer disconnect.
    fn run_post_handshake(
        &self,
        channel: &mut dyn HandshakeChannel,
        session: &mut Session,
        report: &mut DeviceConnectionReport,
        lease_deadline: Instant,
        mut first_frame_deadline: Option<Instant>,
        mut next_frame_seq: u64,
    ) -> Option<HandshakeError> {
        loop {
            // Lease expiry is checked first: at the exact deadline the
            // session reports LEASE_EXPIRED once (later operations get
            // SESSION_EXPIRED from the drain window).
            if Instant::now() >= lease_deadline {
                session.advance_clock(crate::LEASE_MAX_MS);
                let _ = session.apply(SessionEvent::LeaseExpired);
                return Some(HandshakeError::new(
                    "LEASE_EXPIRED",
                    "session lease expired",
                ));
            }
            let mut deadline = lease_deadline;
            if let Some(first_frame) = first_frame_deadline {
                deadline = deadline.min(first_frame);
            }
            match read_trusted_frame(channel, deadline) {
                Ok(frame) => match &frame.inner {
                    TrustedInner::Control(_) => {
                        let post = match decode_post_frame(&frame) {
                            Ok(post) => post,
                            Err(error) => {
                                let _ = send_error(channel, &error);
                                return Some(error);
                            }
                        };
                        // Frame-sequence enforcement is the S-04
                        // line's; the handshake only notes the
                        // value. (Reading it here keeps the field
                        // live without claiming sequence checks.)
                        let _ = post.frame_seq;
                        match post.kind {
                            POST_INPUT_ATTEMPT => {
                                report.input_attempts_rejected += 1;
                                let error = HandshakeError::new(
                                    "INPUT_NOT_READY",
                                    "input is only accepted in InputReady; the handshake never enters InputReady",
                                );
                                let _ = send_error(channel, &error);
                            }
                            POST_FIRST_FRAME_MARKER => {
                                if session.state() == SessionState::TransportReady {
                                    if let Err(error) =
                                        apply_model(session, SessionEvent::FrameDecoded)
                                    {
                                        return Some(error);
                                    }
                                    first_frame_deadline = None;
                                }
                                let _ = write_frame(
                                    channel,
                                    &encode_frame_ack(
                                        session.state(),
                                        report.session_id,
                                        report.generation,
                                        next_frame_seq,
                                    ),
                                );
                                next_frame_seq += 1;
                            }
                            _ => {
                                let error = HandshakeError::new(
                                    "MALFORMED_FRAME",
                                    "unknown post-handshake frame kind",
                                );
                                let _ = send_error(channel, &error);
                                return Some(error);
                            }
                        }
                    }
                    TrustedInner::Error(error) => {
                        // The controller's graceful close arrives as
                        // an UNSPECIFIED-code error with a "CLOSE "
                        // detail; any other peer error also ends the
                        // session (the peer is reporting failure).
                        let _ = session.apply(SessionEvent::ClosedByUser);
                        if error.error_code == 0 && error.detail.starts_with("CLOSE ") {
                            self.mark_closed(report.session_id);
                        }
                        return None;
                    }
                    _ => {
                        let error = HandshakeError::new(
                            "MALFORMED_FRAME",
                            "unexpected frame kind after handshake",
                        );
                        let _ = send_error(channel, &error);
                        return Some(error);
                    }
                },
                Err(error) => {
                    if error.code == "FRAME_TIMEOUT" {
                        let now = Instant::now();
                        if now >= lease_deadline {
                            session.advance_clock(crate::LEASE_MAX_MS);
                            let _ = session.apply(SessionEvent::LeaseExpired);
                            return Some(HandshakeError::new(
                                "LEASE_EXPIRED",
                                "session lease expired",
                            ));
                        }
                        if let Some(first_frame) = first_frame_deadline {
                            if now >= first_frame {
                                session.advance_clock(crate::FIRST_FRAME_TIMEOUT_MS);
                                let _ = session.check_timeouts();
                                return Some(HandshakeError::new(
                                    "FRAME_TIMEOUT",
                                    "first-frame timeout waiting for the first frame",
                                ));
                            }
                        }
                        // Spurious wakeup: re-check the deadlines.
                        continue;
                    }
                    if error.code == "TRANSPORT_LOST" {
                        let _ = session.apply(SessionEvent::ClosedByUser);
                        return None;
                    }
                    // A scanner rejection of a post-handshake frame
                    // (unknown field, bad enum, …) is a terminal
                    // protocol error: the caller sends it back.
                    return Some(error);
                }
            }
        }
    }
}

/// A read failure that is a protocol rejection gets sent back as an
/// `Error` frame; a transport failure (timeout / peer gone) just
/// propagates — there is nobody to send to, or nothing to send.
fn send_or_propagate(channel: &mut dyn HandshakeChannel, error: HandshakeError) -> HandshakeError {
    match error.code {
        "FRAME_TIMEOUT" | "TRANSPORT_LOST" => error,
        _ => send_error(channel, &error),
    }
}

/// Apply one event to the device `Session` model, mapping an illegal
/// transition (which must never happen on the happy path) to an
/// internal error instead of panicking.
fn apply_model(session: &mut Session, event: SessionEvent) -> Result<(), HandshakeError> {
    session.apply(event).map_err(|rejected| {
        HandshakeError::new(
            "INTERNAL_ERROR",
            format!(
                "session model rejected event {event:?} in state {:?}",
                rejected.state
            ),
        )
    })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Controller side (client).
// ---------------------------------------------------------------------------

/// Static controller-side parameters for one handshake run.
pub struct ControllerParams {
    /// Account the session is authorized for.
    pub account_id: String,
    /// Device the session targets.
    pub device_id: String,
    /// Wire session id (128-bit, from the hello / credential).
    pub session_id: [u8; 16],
    /// Session generation. A new session starts at 1.
    pub generation: u64,
    /// Capabilities the controller wants (must be granted).
    pub requested_capabilities: Vec<Capability>,
    /// Fresh 16-byte challenge the device must sign.
    pub challenge: [u8; 16],
    /// Registered device public key, for verifying the device proof.
    pub device_verifying_key: P256VerifyingKey,
    /// Registered device `kid` (SHA-256 of the public key).
    pub device_kid: [u8; 32],
    /// The issued session authorization credential to present.
    pub issued: IssuedAuthorization,
    /// Test-only 0-RTT probe: when true the hello carries extra wire
    /// data (unknown field 99) and the device must refuse it — the
    /// v1 `.proto` has no 0-RTT field. Always false on the real path.
    pub attempt_zero_rtt: bool,
    /// Test-only early data attached to the hello (0-RTT probe): any
    /// non-empty value appends the same unknown-field probe.
    pub early_data: Vec<u8>,
    /// K-01 (Sprint 04 L3): `kid` of the public key in the QUIC
    /// endpoint certificate, when the transport supplies it. The
    /// controller refuses the handshake unless the certificate key
    /// is the device identity key (`tls_cert_kid` equals the proven
    /// device `kid`). `None` on channels without a TLS certificate
    /// (loopback TCP): the check is skipped there, not defaulted.
    pub tls_cert_kid: Option<[u8; 32]>,
}

/// A controller session after a completed handshake.
///
/// The session is at `TransportReady`, never further: no
/// `FirstFrame` / `InputReady` transition happens here, and no real
/// desktop control is performed through it.
#[derive(Debug)]
pub struct ControllerSession {
    channel: Box<dyn HandshakeChannel>,
    config: HandshakeConfig,
    /// Wire session id.
    pub session_id: [u8; 16],
    /// Session generation (1 for a new session).
    pub generation: u64,
    /// Negotiated wire version, confirmed by both sides.
    pub negotiated: (u16, u16),
    /// Capabilities granted by the verified credential.
    pub granted_capabilities: Vec<Capability>,
    next_frame_seq: u64,
}

impl ControllerSession {
    /// Send a first-frame marker (moves the device model to
    /// `FirstFrame`; carries no pixels) and read the reply.
    pub fn send_first_frame_marker(&mut self) -> Result<FrameReply, HandshakeError> {
        self.send_post_frame(POST_FIRST_FRAME_MARKER)
    }

    /// Attempt one input (must be refused `INPUT_NOT_READY`: the
    /// handshake never reaches `InputReady`).
    pub fn send_input_attempt(&mut self) -> Result<FrameReply, HandshakeError> {
        self.send_post_frame(POST_INPUT_ATTEMPT)
    }

    fn send_post_frame(&mut self, kind: i32) -> Result<FrameReply, HandshakeError> {
        let frame_seq = self.next_frame_seq;
        self.next_frame_seq += 1;
        write_frame(
            &mut *self.channel,
            &encode_post_frame(frame_seq, kind, self.session_id, self.generation),
        )?;
        self.read_reply(self.config.first_frame_timeout)
    }

    /// Gracefully close the session (device records the id as closed).
    pub fn send_close(&mut self) -> Result<(), HandshakeError> {
        let frame_seq = self.next_frame_seq;
        self.next_frame_seq += 1;
        write_frame(
            &mut *self.channel,
            &encode_close(
                "controller closing the session",
                self.session_id,
                self.generation,
                frame_seq,
            ),
        )
    }

    /// Send a raw wire frame (test use: frames after close, malformed
    /// probes). `wire` must already carry its 4-byte length prefix.
    /// No reply is read.
    pub fn send_raw_frame(&mut self, wire: &[u8]) -> Result<(), HandshakeError> {
        write_frame(&mut *self.channel, wire)
    }

    /// Read one reply frame (ack or error), bounded by `timeout`.
    pub fn read_reply(&mut self, timeout: Duration) -> Result<FrameReply, HandshakeError> {
        let frame = read_trusted_frame(&mut *self.channel, Instant::now() + timeout)?;
        self.decode_reply(&frame)
    }

    fn decode_reply(&self, frame: &TrustedFrame) -> Result<FrameReply, HandshakeError> {
        match &frame.inner {
            TrustedInner::Error(_) => decode_frame_ack(frame),
            _ => Err(HandshakeError::new(
                "MALFORMED_FRAME",
                "unexpected reply kind",
            )),
        }
    }
}

/// Run the controller half of the handshake over `channel`.
///
/// Sends hello → verifies the device proof → presents the credential
/// → checks the accept → confirms the negotiated version. Returns a
/// `TransportReady` session; any failure aborts before `Authorized`.
pub fn run_controller_handshake(
    mut channel: impl HandshakeChannel + 'static,
    params: &ControllerParams,
    config: HandshakeConfig,
) -> Result<ControllerSession, HandshakeError> {
    let started = Instant::now();
    let connect_deadline = started + config.connect_timeout;
    channel.set_write_timeout(config.connect_timeout)?;
    write_frame(
        &mut channel,
        &encode_hello(
            true,
            NEGOTIATED_MAJOR,
            true,
            NEGOTIATED_MINOR,
            params.session_id,
            &params.account_id,
            &params.device_id,
            params.generation,
            &params.requested_capabilities,
            params.challenge,
            params.attempt_zero_rtt,
            &params.early_data,
        ),
    )?;
    // Device proof. A valid `Error` frame decodes fine through the
    // trusted path, so a refusal arrives here as an `Error` inner
    // message — not as a decode failure.
    let server_hello_frame = read_trusted_frame(&mut channel, connect_deadline)?;
    if let TrustedInner::Error(_) = &server_hello_frame.inner {
        return Err(parse_error_frame(&server_hello_frame)?);
    }
    let server_hello = decode_server_hello(&server_hello_frame)?;
    if server_hello.major != NEGOTIATED_MAJOR || server_hello.minor != NEGOTIATED_MINOR {
        return Err(HandshakeError::new(
            "INCOMPATIBLE_VERSION",
            format!(
                "device offered version {}.{}, not 0.1",
                server_hello.major, server_hello.minor
            ),
        ));
    }
    if server_hello.alg != COSE_ALG_ES256 as i32 {
        return Err(HandshakeError::new(
            "POLICY_DENIED",
            format!("device_signature_alg must be -7, got {}", server_hello.alg),
        ));
    }
    if server_hello.kid != params.device_kid {
        return Err(HandshakeError::new(
            "POLICY_DENIED",
            "device kid does not match the registered device key",
        ));
    }
    // K-01 (Sprint 04 L3): when the transport supplies the QUIC
    // endpoint certificate's key id, it must be the device identity
    // key — the certificate public key and the proven device key are
    // the same keypair, so a TLS channel to a different key cannot
    // be mistaken for this device even if its certificate is
    // trusted. Checked before any proof verification, like the kid.
    if let Some(cert_kid) = params.tls_cert_kid {
        if cert_kid != server_hello.kid {
            return Err(HandshakeError::new(
                "POLICY_DENIED",
                "endpoint certificate key does not match the device identity key (K-01)",
            ));
        }
    }
    let proof_payload = DeviceProofPayloadV1 {
        purpose: DeviceProofPurpose::Connection,
        nonce: params.challenge,
        device_id: params.device_id.clone(),
        generation: params.generation,
        kid: params.device_kid,
    };
    verify_device_proof(
        &server_hello.proof,
        &proof_payload,
        &params.device_verifying_key,
    )
    .map_err(|error| {
        HandshakeError::new(
            "POLICY_DENIED",
            format!("device identity proof invalid: {}", error.reason()),
        )
    })?;
    // Session authorization credential.
    write_frame(&mut channel, &encode_credential(&params.issued))?;
    let accept_frame = read_trusted_frame(&mut channel, connect_deadline)?;
    if let TrustedInner::Error(_) = &accept_frame.inner {
        return Err(parse_error_frame(&accept_frame)?);
    }
    let accept = decode_accept(&accept_frame)?;
    if accept.major != NEGOTIATED_MAJOR || accept.minor != NEGOTIATED_MINOR {
        return Err(HandshakeError::new(
            "INCOMPATIBLE_VERSION",
            format!(
                "device accepted version {}.{}, not 0.1",
                accept.major, accept.minor
            ),
        ));
    }
    if accept.session_id != params.session_id || accept.generation != params.generation {
        return Err(HandshakeError::new(
            "POLICY_DENIED",
            "accept binds a different session id or generation",
        ));
    }
    // Both sides confirm the negotiated version before use.
    write_frame(
        &mut channel,
        &encode_version_confirm(
            params.session_id,
            &params.device_id,
            &params.account_id,
            params.generation,
            &params.device_kid,
        ),
    )?;
    Ok(ControllerSession {
        channel: Box::new(channel),
        config,
        session_id: params.session_id,
        generation: params.generation,
        negotiated: (NEGOTIATED_MAJOR, NEGOTIATED_MINOR),
        granted_capabilities: params.issued.payload().capabilities.clone(),
        // Controller direction: hello 0, credential 1, confirm 2 —
        // post-handshake frames continue at 3.
        next_frame_seq: 3,
    })
}

// ---------------------------------------------------------------------------
// Raw experiment probes (test / example harness use only).
// ---------------------------------------------------------------------------

/// Send a hand-built `HELLO` on a raw channel.
///
/// `run_controller_handshake` always sends a well-formed 0.1 hello;
/// this entry exists so version-mismatch and 0-RTT probes can express
/// hellos the normal path cannot (missing version fields, another
/// major, an unreviewed minor, the 0-RTT flag, early data).
#[allow(clippy::too_many_arguments)]
pub fn send_raw_hello(
    channel: &mut dyn HandshakeChannel,
    major_present: bool,
    major: u16,
    minor_present: bool,
    minor: u16,
    session_id: [u8; 16],
    account_id: &str,
    device_id: &str,
    generation: u64,
    requested_capabilities: &[Capability],
    challenge: [u8; 16],
    zero_rtt: bool,
    early_data: &[u8],
) -> Result<(), HandshakeError> {
    write_frame(
        channel,
        &encode_hello(
            major_present,
            major,
            minor_present,
            minor,
            session_id,
            account_id,
            device_id,
            generation,
            requested_capabilities,
            challenge,
            zero_rtt,
            early_data,
        ),
    )
}

/// Read one frame from a raw channel and parse it as an `ERROR` frame.
///
/// Used by probes that expect a refusal (version mismatch, 0-RTT,
/// replayed credential). Any non-error frame is itself a failure.
pub fn read_error_reply(
    channel: &mut dyn HandshakeChannel,
    timeout: Duration,
) -> Result<HandshakeError, HandshakeError> {
    let frame = read_trusted_frame(channel, Instant::now() + timeout)?;
    match &frame.inner {
        TrustedInner::Error(_) => parse_error_frame(&frame),
        _ => Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected an ERROR frame in reply",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::WireVersion;

    #[test]
    fn handshake_timeouts_match_f06_defaults() {
        assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(30));
        assert_eq!(FIRST_FRAME_TIMEOUT, Duration::from_secs(15));
        assert_eq!(LEASE_TIMEOUT, Duration::from_secs(30));
        let config = HandshakeConfig::default();
        assert_eq!(config.connect_timeout, CONNECT_TIMEOUT);
        assert_eq!(config.first_frame_timeout, FIRST_FRAME_TIMEOUT);
        assert_eq!(config.lease_timeout, LEASE_TIMEOUT);
    }

    #[test]
    fn strict_version_negotiation_accepts_only_registered_0_1() {
        assert_eq!(negotiate_strict(WireVersion::present(0, 1)), Ok((0, 1)));
        // Explicit major 0 is legal only with minor 1 (the registered
        // version); every other combination is incompatible.
        for version in [
            WireVersion::present(1, 0),
            WireVersion::present(1, 1),
            WireVersion::present(0, 0),
            WireVersion::present(0, 2),
            WireVersion::present(0, 9),
            WireVersion::missing_major(1),
            WireVersion::missing_minor(0),
            WireVersion::missing_both(),
        ] {
            let error = negotiate_strict(version).unwrap_err();
            assert_eq!(error.code, "INCOMPATIBLE_VERSION", "{version:?}");
        }
    }

    #[test]
    fn version_aliasing_values_fail_closed_never_truncate() {
        // B-05: 65537 as u16 truncates to 1 — it must be refused
        // as INCOMPATIBLE_VERSION at every layer, never accepted
        // as the registered 0.1.
        assert_eq!(version_u16(1, "protocol_minor"), Ok(1));
        assert_eq!(
            version_u16(65_537, "protocol_minor").unwrap_err().code,
            "INCOMPATIBLE_VERSION"
        );
        assert_eq!(
            version_u16(65_536, "protocol_major").unwrap_err().code,
            "INCOMPATIBLE_VERSION"
        );

        let alias_inner = ProtoHandshake {
            protocol_major: Some(0),
            protocol_minor: Some(65_537),
            device_id: b"dev-1".to_vec(),
            account_id: b"acct-1".to_vec(),
            accepted: true,
            device_signature_alg: -7,
            device_key_id: vec![0u8; 32],
            ..Default::default()
        };
        let envelope = envelope_for(
            1,
            vec![0xAA; 16],
            [7u8; 16],
            1,
            0,
            0,
            alias_inner.encode_to_vec(),
        );
        assert_eq!(
            decode_trusted_envelope(&envelope.encode_to_vec())
                .unwrap_err()
                .error_code(),
            "INCOMPATIBLE_VERSION",
            "inner minor 65537 must not alias to 1"
        );

        // Envelope-layer alias: minor 65537 on the envelope itself.
        let good_inner = ProtoHandshake {
            protocol_major: Some(0),
            protocol_minor: Some(1),
            device_id: b"dev-1".to_vec(),
            account_id: b"acct-1".to_vec(),
            accepted: true,
            device_signature_alg: -7,
            device_key_id: vec![0u8; 32],
            ..Default::default()
        };
        let mut envelope = envelope_for(
            1,
            vec![0xAA; 16],
            [7u8; 16],
            1,
            0,
            0,
            good_inner.encode_to_vec(),
        );
        envelope.protocol_minor = Some(65_537);
        assert_eq!(
            decode_trusted_envelope(&envelope.encode_to_vec())
                .unwrap_err()
                .error_code(),
            "INCOMPATIBLE_VERSION",
            "envelope minor 65537 must not alias to 1"
        );
        // Unreviewed minor 2 is likewise refused, not negotiated.
        envelope.protocol_minor = Some(2);
        assert_eq!(
            decode_trusted_envelope(&envelope.encode_to_vec())
                .unwrap_err()
                .error_code(),
            "INCOMPATIBLE_VERSION"
        );
    }

    #[test]
    fn wire_messages_round_trip() {
        // Every message now travels as a real Protobuf `Envelope`
        // through the trusted receive path — no TLV anywhere.
        let hello_wire = encode_hello(
            true,
            0,
            true,
            1,
            [7u8; 16],
            "acct-1",
            "dev-1",
            1,
            &[Capability::ViewDesktop, Capability::InputPointer],
            [0xAA; 16],
            false,
            &[],
        );
        let hello_frame = decode_trusted_envelope(&hello_wire[4..]).unwrap();
        let decoded = decode_hello(&hello_frame).unwrap();
        assert_eq!(decoded.account_id, "acct-1");
        assert_eq!(decoded.device_id, "dev-1");
        assert_eq!(decoded.generation, 1);
        assert_eq!(decoded.challenge, [0xAA; 16]);

        // A 0-RTT probe hello never decodes: the scanner refuses the
        // extra wire data before any prost object exists.
        let probe_wire = encode_hello(
            true,
            0,
            true,
            1,
            [7u8; 16],
            "acct-1",
            "dev-1",
            1,
            &[Capability::ViewDesktop],
            [0xAA; 16],
            true,
            b"early",
        );
        assert_eq!(
            decode_trusted_envelope(&probe_wire[4..])
                .unwrap_err()
                .error_code(),
            "POLICY_DENIED"
        );

        let accept_wire = encode_accept([9u8; 16], "dev-1", "acct-1", 1, &[0u8; 32]);
        let accept_frame = decode_trusted_envelope(&accept_wire[4..]).unwrap();
        let decoded = decode_accept(&accept_frame).unwrap();
        assert_eq!(decoded.session_id, [9u8; 16]);
        assert_eq!(decoded.generation, 1);

        let confirm_wire = encode_version_confirm([9u8; 16], "dev-1", "acct-1", 1, &[0u8; 32]);
        let confirm_frame = decode_trusted_envelope(&confirm_wire[4..]).unwrap();
        assert_eq!(decode_version_confirm(&confirm_frame).unwrap(), (0, 1));

        let frame_wire = encode_post_frame(3, POST_INPUT_ATTEMPT, [9u8; 16], 1);
        let post_frame = decode_trusted_envelope(&frame_wire[4..]).unwrap();
        let decoded = decode_post_frame(&post_frame).unwrap();
        assert_eq!(decoded.frame_seq, 3);
        assert_eq!(decoded.kind, POST_INPUT_ATTEMPT);

        let ack_wire = encode_frame_ack(SessionState::FirstFrame, [9u8; 16], 1, 2);
        let ack_frame = decode_trusted_envelope(&ack_wire[4..]).unwrap();
        assert_eq!(
            decode_frame_ack(&ack_frame).unwrap(),
            FrameReply::Ack {
                state: SessionState::FirstFrame
            }
        );

        // Unknown capability numbers (including 8 = automation.execute)
        // are refused at decode time, never silently dropped.
        let bad = ProtoHandshake {
            protocol_major: Some(0),
            protocol_minor: Some(1),
            device_id: b"dev-1".to_vec(),
            account_id: b"acct-1".to_vec(),
            challenge: vec![0xAA; 16],
            requested_capabilities: vec![8],
            generation: 1,
            device_signature_alg: -7,
            device_key_id: vec![0u8; 32],
            ..Default::default()
        };
        let envelope = envelope_for(1, vec![0xAA; 16], [7u8; 16], 1, 0, 0, bad.encode_to_vec());
        assert_eq!(
            decode_trusted_envelope(&envelope.encode_to_vec())
                .unwrap_err()
                .error_code(),
            "POLICY_DENIED"
        );
    }

    #[test]
    fn error_frames_round_trip_and_unknown_codes_are_contained() {
        use std::net::TcpListener;
        // `send_error` over a real loopback pair: SESSION_EXPIRED
        // round-trips through the trusted path.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut sender = TcpStream::connect(addr).unwrap();
        let (mut receiver, _) = listener.accept().unwrap();
        let sent = HandshakeError::new("SESSION_EXPIRED", "session is closed");
        assert_eq!(send_error(&mut sender, &sent), sent);
        let frame =
            read_trusted_frame(&mut receiver, Instant::now() + Duration::from_secs(2)).unwrap();
        let error = parse_error_frame(&frame).unwrap();
        assert_eq!(error.code, "SESSION_EXPIRED");
        assert_eq!(error.detail, "session is closed");

        // INTERNAL_ERROR has no v1 enum value: it travels as
        // UNSPECIFIED + detail prefix and comes back as INTERNAL_ERROR.
        let sent = HandshakeError::new("INTERNAL_ERROR", "boom");
        assert_eq!(send_error(&mut sender, &sent), sent);
        let frame =
            read_trusted_frame(&mut receiver, Instant::now() + Duration::from_secs(2)).unwrap();
        let error = parse_error_frame(&frame).unwrap();
        assert_eq!(error.code, "INTERNAL_ERROR");
        assert_eq!(error.detail, "boom");

        // An unknown error-code enum value (99) is refused by the
        // scanner before prost runs — contained as POLICY_DENIED.
        let bad = ProtoError {
            error_code: 99,
            detail: "mystery".to_string(),
            ..Default::default()
        };
        let envelope = envelope_for(4, Vec::new(), [0u8; 16], 0, 0, 0, bad.encode_to_vec());
        let rejection = decode_trusted_envelope(&envelope.encode_to_vec()).unwrap_err();
        assert_eq!(rejection.error_code(), "POLICY_DENIED");
    }

    #[test]
    fn lease_expiry_moment_reports_lease_expired_then_session_expired() {
        // Model-level supplement to the wire test (S-01-T6): at the
        // exact lease deadline the first operation reports
        // LeaseExpired; afterwards the session is Closed and later
        // operations report SessionExpired.
        use crate::{Action, AuthorizationSnapshot, SessionEvent};
        let mut session = Session::new();
        let session_id = session.session_id();
        let authorization = AuthorizationSnapshot::synthetic(
            "acct-1",
            "dev-1",
            session_id,
            1,
            &[Capability::ViewDesktop, Capability::InputPointer],
            [1u8; 16],
            0,
            120_000,
        )
        .unwrap();
        session.attach_authorization(authorization);
        for event in [
            SessionEvent::AuthorizationApproved,
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            session.apply(event).unwrap();
        }
        session.advance_clock(crate::LEASE_MAX_MS);
        assert_eq!(
            session.accept_input(Action::InputPointer, 1, 1, 1),
            Err(crate::InputRejection::LeaseExpired)
        );
        assert_eq!(session.state(), SessionState::Closed);
        assert_eq!(
            session.accept_input(Action::InputPointer, 1, 2, 2),
            Err(crate::InputRejection::SessionExpired)
        );
    }
}

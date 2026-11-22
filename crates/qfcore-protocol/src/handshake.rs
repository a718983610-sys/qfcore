//! Real two-process handshake over a loopback TCP experiment channel
//! (Sprint 02 S-01; PROTOCOL-v1 §3/§4, ADR-009 F-02/F-06).
//!
//! Experiment shape (NOT the production wire format):
//! - Two processes — a controller and a controlled device — talk over a
//!   real `TcpStream` on 127.0.0.1. In-memory single-process calls are
//!   Sprint 01 model evidence and do NOT count as Sprint 02 evidence;
//!   every test in `tests/s02_handshake.rs` runs this module over a
//!   real loopback socket, and the report states the channel type.
//! - The channel is a plain TCP experiment channel. It is NOT the QUIC
//!   adapter (Sprint 03; P-3 selection: quinn 0.11.12 first, s2n-quic
//!   1.91.0 fallback) and it carries no TLS: authentication here is
//!   the COSE signatures themselves (device proof + authorization
//!   credential), not transport encryption.
//! - Frames are `u32` big-endian length + body, body at most
//!   [`EXPERIMENT_FRAME_MAX_BYTES`] (65,536 bytes). This is an
//!   independent safety bound of this experiment-only TCP channel,
//!   NOT the QFCore Control Framing v1 inner-Control sub-limit
//!   (`CONTROL_PAYLOAD_MAX_BYTES`, QFCORE-G2-001 §四 reading B):
//!   the two bounds only happen to share the numeric value, and
//!   changing one must never change the other. The body encoding
//!   below is an experiment-only TLV-ish layout; the
//!   frozen `proto/qfcore/v1/core.proto` wire format is documentation
//!   only in this workspace (no prost dependency) and is NOT what is
//!   encoded here. Nothing in this file claims proto interop.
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
use crate::signature::{
    sign_device_proof, verify_device_proof, DeviceProofPayloadV1, DeviceProofPurpose,
    COSE_ALG_ES256,
};
use crate::{Session, SessionEvent, SessionState};
use ed25519_dalek::VerifyingKey as Ed25519VerifyingKey;
use p256::ecdsa::{SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey};

/// Maximum body bytes of one experiment-channel frame, and maximum
/// bytes of one length-prefixed field inside such a body.
///
/// Independent safety bound of this experiment-only loopback TCP
/// channel (Sprint 02 S-01): it caps the hello / credential /
/// accept bodies and every `LP` field decoded by [`Cursor::lp`],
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

/// Message kinds on the experiment channel (first body byte).
const KIND_HELLO: u8 = 0x01;
const KIND_SERVER_HELLO: u8 = 0x02;
const KIND_CREDENTIAL: u8 = 0x03;
const KIND_ACCEPT: u8 = 0x04;
const KIND_VERSION_CONFIRM: u8 = 0x05;
const KIND_POST_FRAME: u8 = 0x06;
const KIND_FRAME_ACK: u8 = 0x07;
const KIND_CLOSE: u8 = 0x08;
const KIND_ERROR: u8 = 0x09;

/// Post-handshake frame kinds (`KIND_POST_FRAME` body).
const POST_FIRST_FRAME_MARKER: u8 = 0;
const POST_INPUT_ATTEMPT: u8 = 1;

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

/// One fresh 16-byte challenge nonce.
///
/// Reads the OS CSPRNG (`/dev/urandom`); if that is unavailable, falls
/// back to a time-seeded xorshift (experiment only — the fallback is
/// NOT production randomness and the examples log when it is used).
/// Tests pass fixed nonces explicitly and never call this.
pub fn random_challenge() -> [u8; 16] {
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        let mut nonce = [0u8; 16];
        if file.read_exact(&mut nonce).is_ok() {
            return nonce;
        }
    }
    let mut state = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15)
        ^ (std::process::id() as u64).wrapping_mul(0x9E37_79B9);
    let mut nonce = [0u8; 16];
    for chunk in nonce.as_chunks_mut::<8>().0 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        chunk.copy_from_slice(&state.to_be_bytes());
    }
    nonce
}

// ---------------------------------------------------------------------------
// Experiment wire encoding (private; NOT the proto wire format).
// ---------------------------------------------------------------------------

fn put_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

fn put_capabilities(out: &mut Vec<u8>, capabilities: &[Capability]) {
    put_u32(out, capabilities.len() as u32);
    for capability in capabilities {
        put_u16(out, capability.proto_number());
    }
}

/// Byte cursor for decoding one experiment frame body.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], HandshakeError> {
        if self.bytes.len() - self.pos < count {
            return Err(HandshakeError::new(
                "MALFORMED_FRAME",
                "frame body is truncated",
            ));
        }
        let slice = &self.bytes[self.pos..self.pos + count];
        self.pos += count;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, HandshakeError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, HandshakeError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, HandshakeError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, HandshakeError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn i32(&mut self) -> Result<i32, HandshakeError> {
        Ok(i32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn i64(&mut self) -> Result<i64, HandshakeError> {
        Ok(i64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn lp(&mut self) -> Result<&'a [u8], HandshakeError> {
        let len = self.u32()? as usize;
        if len > EXPERIMENT_FRAME_MAX_BYTES {
            return Err(HandshakeError::new(
                "FRAME_TOO_LARGE",
                "length-prefixed field exceeds the experiment-frame limit",
            ));
        }
        self.take(len)
    }

    fn lp_string(&mut self) -> Result<String, HandshakeError> {
        let bytes = self.lp()?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| HandshakeError::new("MALFORMED_FRAME", "field is not valid UTF-8"))
    }

    fn bytes16(&mut self) -> Result<[u8; 16], HandshakeError> {
        Ok(self.take(16)?.try_into().unwrap())
    }

    fn capabilities(&mut self) -> Result<Vec<Capability>, HandshakeError> {
        let count = self.u32()? as usize;
        if count > 16 {
            return Err(HandshakeError::new(
                "POLICY_DENIED",
                "capability list is implausibly long",
            ));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let number = self.u16()?;
            let capability = match number {
                1 => Capability::ViewDesktop,
                2 => Capability::InputKeyboard,
                3 => Capability::InputPointer,
                4 => Capability::ClipboardRead,
                5 => Capability::ClipboardWrite,
                6 => Capability::FileRead,
                7 => Capability::FileWrite,
                // 8 is automation.execute (reserved, v1 forbidden) and
                // any other number is unknown: both are refused, never
                // silently dropped or defaulted.
                _ => {
                    return Err(HandshakeError::new(
                        "POLICY_DENIED",
                        format!("unknown or forbidden capability number {number}"),
                    ));
                }
            };
            out.push(capability);
        }
        Ok(out)
    }

    fn expect_end(&self) -> Result<(), HandshakeError> {
        if self.pos != self.bytes.len() {
            return Err(HandshakeError::new(
                "MALFORMED_FRAME",
                "trailing bytes after the last field",
            ));
        }
        Ok(())
    }
}

/// Write one length-prefixed frame. Length is checked before sending.
fn write_frame(stream: &mut TcpStream, body: &[u8]) -> Result<(), HandshakeError> {
    if body.is_empty() || body.len() > EXPERIMENT_FRAME_MAX_BYTES {
        return Err(HandshakeError::new(
            "FRAME_TOO_LARGE",
            "frame body exceeds the experiment-frame limit",
        ));
    }
    let mut frame = Vec::with_capacity(body.len() + 4);
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(body);
    stream.write_all(&frame)?;
    stream.flush()?;
    Ok(())
}

/// Read one length-prefixed frame, enforcing the size limit before
/// allocating the payload buffer. `deadline` bounds the whole read;
/// a `WouldBlock` expiry surfaces as `FRAME_TIMEOUT` for the caller
/// to classify (connect vs. first-frame) by context.
fn read_frame(stream: &mut TcpStream, deadline: Instant) -> Result<Vec<u8>, HandshakeError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    stream.set_read_timeout(Some(remaining))?;
    let mut prefix = [0u8; 4];
    match stream.read_exact(&mut prefix) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(HandshakeError::new(
                "TRANSPORT_LOST",
                "peer closed the connection",
            ));
        }
        Err(error) => return Err(HandshakeError::from(error)),
    }
    let len = u32::from_be_bytes(prefix) as usize;
    if len == 0 {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "frame length prefix is zero",
        ));
    }
    if len > EXPERIMENT_FRAME_MAX_BYTES {
        return Err(HandshakeError::new(
            "FRAME_TOO_LARGE",
            "frame length exceeds the experiment-frame limit",
        ));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            HandshakeError::new("MALFORMED_FRAME", "frame body is truncated")
        } else {
            HandshakeError::from(error)
        }
    })?;
    Ok(body)
}

/// Send an `ERROR` frame (best effort; failures are ignored: the peer
/// may already be gone) and return the error for the caller.
fn send_error(stream: &mut TcpStream, error: &HandshakeError) -> HandshakeError {
    let mut body = vec![KIND_ERROR];
    put_lp(&mut body, error.code.as_bytes());
    put_lp(&mut body, error.detail.as_bytes());
    let _ = write_frame(stream, &body);
    error.clone()
}

/// Parse an `ERROR` frame body into a [`HandshakeError`].
fn parse_error_body(body: &[u8]) -> Result<HandshakeError, HandshakeError> {
    let mut cursor = Cursor::new(body);
    if cursor.u8()? != KIND_ERROR {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected an ERROR frame",
        ));
    }
    let code = cursor.lp_string()?;
    let detail = cursor.lp_string()?;
    cursor.expect_end()?;
    // The code comes from the peer; only frozen PROTOCOL-v1 §8 codes
    // (and the two experiment-local codes) are accepted verbatim.
    // Anything else is still an error, reported under POLICY_DENIED
    // with the received code preserved in the detail.
    match static_error_code(&code) {
        Some(static_code) => Ok(HandshakeError::new(static_code, detail)),
        None => Ok(HandshakeError::new(
            "POLICY_DENIED",
            format!("peer sent unknown error code {code}: {detail}"),
        )),
    }
}

/// Map a received error-code string to its `&'static str` form, if it
/// is one of the known PROTOCOL-v1 §8 / experiment-local codes.
fn static_error_code(code: &str) -> Option<&'static str> {
    match code {
        "INCOMPATIBLE_VERSION" => Some("INCOMPATIBLE_VERSION"),
        "POLICY_DENIED" => Some("POLICY_DENIED"),
        "SESSION_EXPIRED" => Some("SESSION_EXPIRED"),
        "LEASE_EXPIRED" => Some("LEASE_EXPIRED"),
        "NONCE_REPLAY" => Some("NONCE_REPLAY"),
        "INPUT_NOT_READY" => Some("INPUT_NOT_READY"),
        "FRAME_TIMEOUT" => Some("FRAME_TIMEOUT"),
        "MALFORMED_FRAME" => Some("MALFORMED_FRAME"),
        "FRAME_TOO_LARGE" => Some("FRAME_TOO_LARGE"),
        "TRANSPORT_LOST" => Some("TRANSPORT_LOST"),
        "INTERNAL_ERROR" => Some("INTERNAL_ERROR"),
        _ => None,
    }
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
// Decoded messages.
// ---------------------------------------------------------------------------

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
    zero_rtt: bool,
    has_early_data: bool,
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
    let mut body = vec![KIND_HELLO];
    put_u8(&mut body, u8::from(major_present));
    put_u16(&mut body, major);
    put_u8(&mut body, u8::from(minor_present));
    put_u16(&mut body, minor);
    body.extend_from_slice(&session_id);
    put_lp(&mut body, account_id.as_bytes());
    put_lp(&mut body, device_id.as_bytes());
    put_u64(&mut body, generation);
    put_capabilities(&mut body, requested_capabilities);
    put_lp(&mut body, &challenge);
    put_u8(&mut body, u8::from(zero_rtt));
    put_lp(&mut body, early_data);
    body
}

fn decode_hello(body: &[u8]) -> Result<Hello, HandshakeError> {
    let mut cursor = Cursor::new(body);
    if cursor.u8()? != KIND_HELLO {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected a HELLO frame",
        ));
    }
    // Wire order (see encode_hello): version presence + values,
    // session id, account, device, generation, capabilities,
    // challenge, 0-RTT flag, early data.
    let major_present = cursor.u8()? != 0;
    let major = cursor.u16()?;
    let minor_present = cursor.u8()? != 0;
    let minor = cursor.u16()?;
    let session_id = cursor.bytes16()?;
    let account_id = cursor.lp_string()?;
    let device_id = cursor.lp_string()?;
    let generation = cursor.u64()?;
    let requested_capabilities = cursor.capabilities()?;
    let challenge_bytes = cursor.lp()?;
    let challenge: [u8; 16] = challenge_bytes.try_into().map_err(|_| {
        HandshakeError::new("MALFORMED_FRAME", "challenge must be exactly 16 bytes")
    })?;
    let zero_rtt = cursor.u8()? != 0;
    let has_early_data = !cursor.lp()?.is_empty();
    cursor.expect_end()?;
    Ok(Hello {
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
        has_early_data,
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

fn encode_server_hello(proof: &[u8], kid: &[u8; 32]) -> Vec<u8> {
    let mut body = vec![KIND_SERVER_HELLO];
    put_u16(&mut body, NEGOTIATED_MAJOR);
    put_u16(&mut body, NEGOTIATED_MINOR);
    put_lp(&mut body, proof);
    put_lp(&mut body, kid);
    put_i32(&mut body, COSE_ALG_ES256 as i32);
    body
}

fn decode_server_hello(body: &[u8]) -> Result<ServerHello, HandshakeError> {
    let mut cursor = Cursor::new(body);
    if cursor.u8()? != KIND_SERVER_HELLO {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected a SERVER_HELLO frame",
        ));
    }
    let major = cursor.u16()?;
    let minor = cursor.u16()?;
    let proof = cursor.lp()?.to_vec();
    let kid_bytes = cursor.lp()?;
    let kid: [u8; 32] = kid_bytes.try_into().map_err(|_| {
        HandshakeError::new("MALFORMED_FRAME", "device kid must be exactly 32 bytes")
    })?;
    let alg = cursor.i32()?;
    cursor.expect_end()?;
    Ok(ServerHello {
        major,
        minor,
        proof,
        kid,
        alg,
    })
}

/// A decoded `CREDENTIAL` (controller → device).
#[derive(Debug, Clone)]
struct CredentialMessage {
    issued: IssuedAuthorization,
}

fn encode_credential(issued: &IssuedAuthorization) -> Vec<u8> {
    let payload = issued.payload();
    let mut body = vec![KIND_CREDENTIAL];
    put_lp(&mut body, payload.issuer.as_bytes());
    put_lp(&mut body, payload.kid.as_bytes());
    put_lp(&mut body, payload.account_id.as_bytes());
    put_lp(&mut body, payload.device_id.as_bytes());
    body.extend_from_slice(&payload.session_id);
    put_u64(&mut body, payload.generation);
    put_capabilities(&mut body, &payload.capabilities);
    put_i64(&mut body, payload.issued_at_ms as i64);
    put_i64(&mut body, payload.not_before_ms as i64);
    put_i64(&mut body, payload.expires_at_ms as i64);
    body.extend_from_slice(&payload.credential_id);
    put_lp(&mut body, issued.sign1_bytes());
    body
}

fn decode_credential(body: &[u8]) -> Result<CredentialMessage, HandshakeError> {
    use crate::signature::AuthorizationPayloadV1;
    let mut cursor = Cursor::new(body);
    if cursor.u8()? != KIND_CREDENTIAL {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected a CREDENTIAL frame",
        ));
    }
    let payload = AuthorizationPayloadV1 {
        issuer: cursor.lp_string()?,
        kid: cursor.lp_string()?,
        account_id: cursor.lp_string()?,
        device_id: cursor.lp_string()?,
        session_id: cursor.bytes16()?,
        generation: cursor.u64()?,
        capabilities: cursor.capabilities()?,
        issued_at_ms: cursor.i64()? as u64,
        not_before_ms: cursor.i64()? as u64,
        expires_at_ms: cursor.i64()? as u64,
        credential_id: cursor.bytes16()?,
        has_unknown_security_field: false,
    };
    let sign1 = cursor.lp()?.to_vec();
    cursor.expect_end()?;
    Ok(CredentialMessage {
        issued: IssuedAuthorization::from_signed_parts(payload, sign1),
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

fn encode_accept(session_id: [u8; 16], generation: u64) -> Vec<u8> {
    let mut body = vec![KIND_ACCEPT];
    put_u16(&mut body, NEGOTIATED_MAJOR);
    put_u16(&mut body, NEGOTIATED_MINOR);
    body.extend_from_slice(&session_id);
    put_u64(&mut body, generation);
    body
}

fn decode_accept(body: &[u8]) -> Result<Accept, HandshakeError> {
    let mut cursor = Cursor::new(body);
    if cursor.u8()? != KIND_ACCEPT {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected an ACCEPT frame",
        ));
    }
    let accept = Accept {
        major: cursor.u16()?,
        minor: cursor.u16()?,
        session_id: cursor.bytes16()?,
        generation: cursor.u64()?,
    };
    cursor.expect_end()?;
    Ok(accept)
}

fn encode_version_confirm() -> Vec<u8> {
    let mut body = vec![KIND_VERSION_CONFIRM];
    put_u16(&mut body, NEGOTIATED_MAJOR);
    put_u16(&mut body, NEGOTIATED_MINOR);
    body
}

fn decode_version_confirm(body: &[u8]) -> Result<(u16, u16), HandshakeError> {
    let mut cursor = Cursor::new(body);
    if cursor.u8()? != KIND_VERSION_CONFIRM {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected a VERSION_CONFIRM frame",
        ));
    }
    let major = cursor.u16()?;
    let minor = cursor.u16()?;
    cursor.expect_end()?;
    Ok((major, minor))
}

/// A decoded post-handshake frame (controller → device).
#[derive(Debug, Clone, Copy)]
struct PostFrame {
    frame_seq: u64,
    kind: u8,
}

fn encode_post_frame(frame_seq: u64, kind: u8) -> Vec<u8> {
    let mut body = vec![KIND_POST_FRAME];
    put_u64(&mut body, frame_seq);
    put_u8(&mut body, kind);
    body
}

fn decode_post_frame(body: &[u8]) -> Result<PostFrame, HandshakeError> {
    let mut cursor = Cursor::new(body);
    if cursor.u8()? != KIND_POST_FRAME {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected a post-handshake frame",
        ));
    }
    let frame = PostFrame {
        frame_seq: cursor.u64()?,
        kind: cursor.u8()?,
    };
    cursor.expect_end()?;
    Ok(frame)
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

fn encode_frame_ack(state: SessionState) -> Vec<u8> {
    let mut body = vec![KIND_FRAME_ACK];
    put_u8(
        &mut body,
        match state {
            SessionState::TransportReady => 0,
            SessionState::FirstFrame => 1,
            _ => 2,
        },
    );
    body
}

fn decode_frame_ack(body: &[u8]) -> Result<FrameReply, HandshakeError> {
    let mut cursor = Cursor::new(body);
    if cursor.u8()? != KIND_FRAME_ACK {
        return Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected a FRAME_ACK frame",
        ));
    }
    let state = match cursor.u8()? {
        0 => SessionState::TransportReady,
        1 => SessionState::FirstFrame,
        _ => {
            return Err(HandshakeError::new(
                "MALFORMED_FRAME",
                "unknown acknowledged state",
            ));
        }
    };
    cursor.expect_end()?;
    Ok(FrameReply::Ack { state })
}

fn encode_close(reason: &str) -> Vec<u8> {
    let mut body = vec![KIND_CLOSE];
    put_lp(&mut body, reason.as_bytes());
    body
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
/// registry and the set of closed session ids. Both live for the
/// lifetime of the process: a credential burns on first presentation
/// and a closed session id is never reactivated, even across
/// connections.
struct DeviceShared {
    registry: SingleUseRegistry,
    closed_sessions: HashSet<[u8; 16]>,
}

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
            })),
            config,
        }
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
        self.shared
            .lock()
            .expect("device shared state lock")
            .closed_sessions
            .insert(session_id);
    }

    /// Whether a session id is already closed.
    fn is_closed(&self, session_id: &[u8; 16]) -> bool {
        self.shared
            .lock()
            .expect("device shared state lock")
            .closed_sessions
            .contains(session_id)
    }

    /// Serve one connection: handshake, then the post-handshake frame
    /// loop, then the closed-session drain window.
    pub fn serve_connection(&self, stream: TcpStream) -> DeviceConnectionReport {
        let mut stream = stream;
        let started = Instant::now();
        let connect_deadline = started + self.config.connect_timeout;
        let mut session = Session::new();
        let mut report = DeviceConnectionReport {
            session_id: [0u8; 16],
            completed_handshake: false,
            reached_transport_ready: false,
            final_state: SessionState::Created,
            granted_snapshot: None,
            input_attempts_rejected: 0,
            frames_after_close_answered: 0,
            error: None,
        };
        match self.run_handshake(&mut stream, &mut session, &mut report, connect_deadline) {
            Ok((lease_deadline, first_frame_deadline)) => {
                report.completed_handshake = true;
                match self.run_post_handshake(
                    &mut stream,
                    &mut session,
                    &mut report,
                    lease_deadline,
                    Some(first_frame_deadline),
                ) {
                    Some(error) => {
                        report.error = Some(send_error(&mut stream, &error));
                        if session.state() != SessionState::Closed {
                            let _ = session.apply(SessionEvent::ClosedByUser);
                        }
                        self.mark_closed(report.session_id);
                        self.drain_closed(&mut stream, &mut report);
                    }
                    None => {
                        if session.state() != SessionState::Closed {
                            let _ = session.apply(SessionEvent::ClosedByUser);
                        }
                        self.mark_closed(report.session_id);
                        self.drain_closed(&mut stream, &mut report);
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
    fn drain_closed(&self, stream: &mut TcpStream, report: &mut DeviceConnectionReport) {
        let deadline = Instant::now() + self.config.close_drain_timeout;
        while read_frame(stream, deadline).is_ok() {
            let error = HandshakeError::new(
                "SESSION_EXPIRED",
                "session is closed and cannot be reactivated",
            );
            let _ = send_error(stream, &error);
            report.frames_after_close_answered += 1;
            if report.frames_after_close_answered >= 3 {
                break;
            }
        }
    }

    /// Run the handshake half: hello → device proof → credential →
    /// accept → version confirm. On success returns the lease and
    /// first-frame deadlines (monotonic `Instant`s).
    fn run_handshake(
        &self,
        stream: &mut TcpStream,
        session: &mut Session,
        report: &mut DeviceConnectionReport,
        connect_deadline: Instant,
    ) -> Result<(Instant, Instant), HandshakeError> {
        // 1. HELLO (connect timeout applies from connection start).
        let hello_body = read_frame(stream, connect_deadline).map_err(|error| {
            if error.code == "FRAME_TIMEOUT" {
                HandshakeError::new("FRAME_TIMEOUT", "connect timeout waiting for HELLO")
            } else {
                error
            }
        })?;
        let hello = match decode_hello(&hello_body) {
            Ok(hello) => hello,
            Err(error) => return Err(send_error(stream, &error)),
        };
        report.session_id = hello.session_id;
        // A closed session id can never be reactivated.
        if self.is_closed(&hello.session_id) {
            let error = HandshakeError::new(
                "SESSION_EXPIRED",
                "session id is already closed and cannot be reactivated",
            );
            return Err(send_error(stream, &error));
        }
        // 2. Version negotiation (strict: only 0.1 is registered).
        let version = WireVersion {
            major: hello.major_present.then_some(u32::from(hello.major)),
            minor: hello.minor_present.then_some(u32::from(hello.minor)),
        };
        if let Err(error) = negotiate_strict(version) {
            return Err(send_error(stream, &error));
        }
        // 3. 0-RTT is disabled (R-0): refuse, never execute early data.
        if hello.zero_rtt || hello.has_early_data {
            let error = HandshakeError::new(
                "POLICY_DENIED",
                "0-RTT is disabled on the v1 control channel (R-0)",
            );
            return Err(send_error(stream, &error));
        }
        if hello.generation != 1 {
            let error =
                HandshakeError::new("POLICY_DENIED", "a new session must start at generation 1");
            return Err(send_error(stream, &error));
        }
        if hello.device_id != self.device_id {
            let error = HandshakeError::new(
                "POLICY_DENIED",
                "hello device id does not match this device",
            );
            return Err(send_error(stream, &error));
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
        write_frame(stream, &encode_server_hello(&proof, &self.kid))?;
        // 5. Session authorization credential (Ed25519, alg -19).
        let credential_body = read_frame(stream, connect_deadline).map_err(|error| {
            if error.code == "FRAME_TIMEOUT" {
                HandshakeError::new("FRAME_TIMEOUT", "connect timeout waiting for CREDENTIAL")
            } else {
                error
            }
        })?;
        let credential = match decode_credential(&credential_body) {
            Ok(credential) => credential,
            Err(error) => return Err(send_error(stream, &error)),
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
            return Err(send_error(stream, &error));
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
                return Err(send_error(stream, &error));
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
                return Err(send_error(stream, &error));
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
        write_frame(stream, &encode_accept(hello.session_id, hello.generation))?;
        // 7. Both sides confirm the negotiated version before the
        //    session is usable.
        let confirm_body = read_frame(stream, connect_deadline).map_err(|error| {
            if error.code == "FRAME_TIMEOUT" {
                HandshakeError::new(
                    "FRAME_TIMEOUT",
                    "connect timeout waiting for VERSION_CONFIRM",
                )
            } else {
                error
            }
        })?;
        let (major, minor) = match decode_version_confirm(&confirm_body) {
            Ok(version) => version,
            Err(error) => return Err(send_error(stream, &error)),
        };
        if major != NEGOTIATED_MAJOR || minor != NEGOTIATED_MINOR {
            let error = HandshakeError::new(
                "INCOMPATIBLE_VERSION",
                format!("controller confirmed version {major}.{minor}, not 0.1"),
            );
            return Err(send_error(stream, &error));
        }
        let authorized_at = Instant::now();
        Ok((
            authorized_at + self.config.lease_timeout,
            authorized_at + self.config.first_frame_timeout,
        ))
    }

    /// Post-handshake frame loop. Returns the terminal error to send
    /// (`LEASE_EXPIRED` / `FRAME_TIMEOUT` / malformed input), or `None`
    /// for a graceful close / peer disconnect.
    fn run_post_handshake(
        &self,
        stream: &mut TcpStream,
        session: &mut Session,
        report: &mut DeviceConnectionReport,
        lease_deadline: Instant,
        mut first_frame_deadline: Option<Instant>,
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
            match read_frame(stream, deadline) {
                Ok(body) => {
                    if body.is_empty() {
                        return Some(HandshakeError::new(
                            "MALFORMED_FRAME",
                            "empty frame after handshake",
                        ));
                    }
                    match body[0] {
                        KIND_POST_FRAME => {
                            let frame = match decode_post_frame(&body) {
                                Ok(frame) => frame,
                                Err(error) => {
                                    let _ = send_error(stream, &error);
                                    return Some(error);
                                }
                            };
                            // Frame-sequence enforcement is the S-04
                            // line's; the handshake only notes the
                            // value. (Reading it here keeps the field
                            // live without claiming sequence checks.)
                            let _ = frame.frame_seq;
                            match frame.kind {
                                POST_INPUT_ATTEMPT => {
                                    report.input_attempts_rejected += 1;
                                    let error = HandshakeError::new(
                                        "INPUT_NOT_READY",
                                        "input is only accepted in InputReady; the handshake never enters InputReady",
                                    );
                                    let _ = send_error(stream, &error);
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
                                    let _ = write_frame(stream, &encode_frame_ack(session.state()));
                                }
                                _ => {
                                    let error = HandshakeError::new(
                                        "MALFORMED_FRAME",
                                        "unknown post-handshake frame kind",
                                    );
                                    let _ = send_error(stream, &error);
                                    return Some(error);
                                }
                            }
                        }
                        KIND_CLOSE => {
                            let _ = session.apply(SessionEvent::ClosedByUser);
                            self.mark_closed(report.session_id);
                            return None;
                        }
                        KIND_ERROR => {
                            let _ = session.apply(SessionEvent::ClosedByUser);
                            return None;
                        }
                        _ => {
                            let error = HandshakeError::new(
                                "MALFORMED_FRAME",
                                "unexpected frame kind after handshake",
                            );
                            let _ = send_error(stream, &error);
                            return Some(error);
                        }
                    }
                }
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
                    return Some(error);
                }
            }
        }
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
    /// Test-only 0-RTT probe: when true the hello carries the 0-RTT
    /// flag and the device must refuse. Always false on the real path.
    pub attempt_zero_rtt: bool,
    /// Test-only early data attached to the hello (0-RTT probe).
    pub early_data: Vec<u8>,
}

/// A controller session after a completed handshake.
///
/// The session is at `TransportReady`, never further: no
/// `FirstFrame` / `InputReady` transition happens here, and no real
/// desktop control is performed through it.
#[derive(Debug)]
pub struct ControllerSession {
    stream: TcpStream,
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

    fn send_post_frame(&mut self, kind: u8) -> Result<FrameReply, HandshakeError> {
        let frame_seq = self.next_frame_seq;
        self.next_frame_seq += 1;
        write_frame(&mut self.stream, &encode_post_frame(frame_seq, kind))?;
        self.read_reply(self.config.first_frame_timeout)
    }

    /// Gracefully close the session (device records the id as closed).
    pub fn send_close(&mut self) -> Result<(), HandshakeError> {
        write_frame(
            &mut self.stream,
            &encode_close("controller closing the session"),
        )
    }

    /// Send a raw frame body (test use: frames after close, malformed
    /// probes). No reply is read.
    pub fn send_raw_frame(&mut self, body: &[u8]) -> Result<(), HandshakeError> {
        write_frame(&mut self.stream, body)
    }

    /// Read one reply frame (ack or error), bounded by `timeout`.
    pub fn read_reply(&mut self, timeout: Duration) -> Result<FrameReply, HandshakeError> {
        let body = read_frame(&mut self.stream, Instant::now() + timeout)?;
        self.decode_reply(&body)
    }

    fn decode_reply(&self, body: &[u8]) -> Result<FrameReply, HandshakeError> {
        if body.is_empty() {
            return Err(HandshakeError::new("MALFORMED_FRAME", "empty reply frame"));
        }
        match body[0] {
            KIND_FRAME_ACK => decode_frame_ack(body),
            KIND_ERROR => Err(parse_error_body(body)?),
            _ => Err(HandshakeError::new(
                "MALFORMED_FRAME",
                "unexpected reply kind",
            )),
        }
    }

    /// Release the underlying stream (test use).
    pub fn into_stream(self) -> TcpStream {
        self.stream
    }
}

/// Run the controller half of the handshake over `stream`.
///
/// Sends hello → verifies the device proof → presents the credential
/// → checks the accept → confirms the negotiated version. Returns a
/// `TransportReady` session; any failure aborts before `Authorized`.
pub fn run_controller_handshake(
    mut stream: TcpStream,
    params: &ControllerParams,
    config: HandshakeConfig,
) -> Result<ControllerSession, HandshakeError> {
    let started = Instant::now();
    let connect_deadline = started + config.connect_timeout;
    stream.set_write_timeout(Some(config.connect_timeout))?;
    write_frame(
        &mut stream,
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
    // Device proof.
    let server_hello_body = read_frame(&mut stream, connect_deadline)?;
    let server_hello = match decode_server_hello(&server_hello_body) {
        Ok(hello) => hello,
        Err(_) if server_hello_body.first() == Some(&KIND_ERROR) => {
            return Err(parse_error_body(&server_hello_body)?);
        }
        Err(error) => return Err(error),
    };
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
    write_frame(&mut stream, &encode_credential(&params.issued))?;
    let accept_body = read_frame(&mut stream, connect_deadline)?;
    let accept = match decode_accept(&accept_body) {
        Ok(accept) => accept,
        Err(_) if accept_body.first() == Some(&KIND_ERROR) => {
            return Err(parse_error_body(&accept_body)?);
        }
        Err(error) => return Err(error),
    };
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
    write_frame(&mut stream, &encode_version_confirm())?;
    Ok(ControllerSession {
        stream,
        config,
        session_id: params.session_id,
        generation: params.generation,
        negotiated: (NEGOTIATED_MAJOR, NEGOTIATED_MINOR),
        granted_capabilities: params.issued.payload().capabilities.clone(),
        next_frame_seq: 0,
    })
}

// ---------------------------------------------------------------------------
// Raw experiment probes (test / example harness use only).
// ---------------------------------------------------------------------------

/// Send a hand-built `HELLO` on a raw stream.
///
/// `run_controller_handshake` always sends a well-formed 0.1 hello;
/// this entry exists so version-mismatch and 0-RTT probes can express
/// hellos the normal path cannot (missing version fields, another
/// major, an unreviewed minor, the 0-RTT flag, early data).
#[allow(clippy::too_many_arguments)]
pub fn send_raw_hello(
    stream: &mut TcpStream,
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
        stream,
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

/// Read one frame from a raw stream and parse it as an `ERROR` frame.
///
/// Used by probes that expect a refusal (version mismatch, 0-RTT,
/// replayed credential). Any non-error frame is itself a failure.
pub fn read_error_reply(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<HandshakeError, HandshakeError> {
    let body = read_frame(stream, Instant::now() + timeout)?;
    if body.first() == Some(&KIND_ERROR) {
        parse_error_body(&body)
    } else {
        Err(HandshakeError::new(
            "MALFORMED_FRAME",
            "expected an ERROR frame in reply",
        ))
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
    fn wire_messages_round_trip() {
        let hello = encode_hello(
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
        let decoded = decode_hello(&hello).unwrap();
        assert_eq!(decoded.account_id, "acct-1");
        assert_eq!(decoded.device_id, "dev-1");
        assert_eq!(decoded.generation, 1);
        assert_eq!(decoded.challenge, [0xAA; 16]);
        assert!(!decoded.zero_rtt);
        assert!(!decoded.has_early_data);

        let accept = encode_accept([9u8; 16], 1);
        let decoded = decode_accept(&accept).unwrap();
        assert_eq!(decoded.session_id, [9u8; 16]);
        assert_eq!(decoded.generation, 1);

        let confirm = encode_version_confirm();
        assert_eq!(decode_version_confirm(&confirm).unwrap(), (0, 1));

        let frame = encode_post_frame(0, POST_INPUT_ATTEMPT);
        let decoded = decode_post_frame(&frame).unwrap();
        assert_eq!(decoded.frame_seq, 0);
        assert_eq!(decoded.kind, POST_INPUT_ATTEMPT);

        let ack = encode_frame_ack(SessionState::FirstFrame);
        assert_eq!(
            decode_frame_ack(&ack).unwrap(),
            FrameReply::Ack {
                state: SessionState::FirstFrame
            }
        );

        // Unknown capability numbers (including 8 = automation.execute)
        // are refused at decode time, never silently dropped.
        let mut bad_caps = vec![KIND_HELLO];
        put_u8(&mut bad_caps, 1);
        put_u16(&mut bad_caps, 0);
        put_u8(&mut bad_caps, 1);
        put_u16(&mut bad_caps, 1);
        bad_caps.extend_from_slice(&[7u8; 16]);
        put_lp(&mut bad_caps, b"acct-1");
        put_lp(&mut bad_caps, b"dev-1");
        put_u64(&mut bad_caps, 1);
        put_u32(&mut bad_caps, 1);
        put_u16(&mut bad_caps, 8);
        put_lp(&mut bad_caps, &[0xAA; 16]);
        put_u8(&mut bad_caps, 0);
        put_lp(&mut bad_caps, &[]);
        assert_eq!(decode_hello(&bad_caps).unwrap_err().code, "POLICY_DENIED");
    }

    #[test]
    fn error_frames_round_trip_and_unknown_codes_are_contained() {
        let mut body = vec![KIND_ERROR];
        put_lp(&mut body, b"SESSION_EXPIRED");
        put_lp(&mut body, b"session is closed");
        let error = parse_error_body(&body).unwrap();
        assert_eq!(error.code, "SESSION_EXPIRED");
        assert_eq!(error.detail, "session is closed");

        let mut body = vec![KIND_ERROR];
        put_lp(&mut body, b"SOMETHING_ELSE");
        put_lp(&mut body, b"mystery");
        let error = parse_error_body(&body).unwrap();
        assert_eq!(error.code, "POLICY_DENIED");
        assert!(error.detail.contains("SOMETHING_ELSE"));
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

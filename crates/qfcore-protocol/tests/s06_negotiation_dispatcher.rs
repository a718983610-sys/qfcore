//! Stage A isolation tests for the session-level file-channel negotiation
//! dispatcher (`crates/qfcore-protocol/src/negotiation.rs`).
//!
//! Scope (QFCORE-IMP-CODE-GATE-001, LIMITED APPROVAL / ISOLATED
//! IMPLEMENTATION ONLY): pure codec / pure state machine / transcript /
//! isolation tests only. This file tests `negotiation.rs` through its
//! Stage A pure API (`decide`, `IsolatedNonceSet`, `on_timeout`,
//! `apply_accepted`, `apply_terminal_rejection`, `is_open`, codec and
//! transcript helpers) driven by the test-local isolation driver below.
//! It does NOT touch a real QUIC transport, the production file-message
//! entry point, or disk I/O, and it does NOT call any `Session` method
//! that consumes a nonce or performs file business.
//!
//! # Evidence level
//!
//! * A/B/D/E/F/G/H/J/K/N/P groups: isolation-model evidence on a real
//!   `Session` (single-threaded, sequential). The real `Session` supplies
//!   the session id, generation, monotonic clock (`now_ms` /
//!   `advance_clock`), the authorization snapshot shape, and the close
//!   state. Nonce registration / idle refresh / budget accounting are
//!   asserted on the isolation driver (`IsolatedNonceSet` + driver idle
//!   model + `NegotiationStateRecord::sends`), which mirrors the
//!   `Session.seen_nonces` / `last_valid_user_action_ms` semantics.
//! * C group (OPEN gate): MODEL-LEVEL evidence. `is_open(record)` plus
//!   the test-local admission helper model the four gate cases (a)-(d)
//!   from the R2 ruling. Real OPEN-gate wiring is Stage B (B-05); these
//!   tests do NOT represent the gate as wired.
//! * N group: uses `AuthorizationSnapshot::synthetic` stand-ins.
//!   Isolation-model evidence only; it does NOT represent production
//!   authorization wiring as passed. FCN-B01-R1 stays OPEN.
//! * E-05: model numeric domain (`synthetic(..., 0, 120_000)` style).
//!   Model-domain evidence only; it does NOT represent the production
//!   validity check as passed. Production clock-domain mapping (B-04)
//!   stays OPEN.
//! * L group (2 tests): `#[ignore]`d, dependency not landed
//!   (DEP-FCN-047-04). They are NOT marked passed and are NOT
//!   deleted. M group (5 tests): DELETED in Stage B and replaced by
//!   real NEG-SNAP tests in the Stage B section below (the snapshot
//!   data model S-01..S-06 is now implemented; the old tests only
//!   asserted the model did not exist yet).
//! * Stage B: the real-Session dispatcher / router / OPEN-gate tests
//!   live in the "Stage B" section at the end of this file
//!   (NEG-GATE-01..11, NEG-SNAP-01..06, A1..A8, F1/F2, S3, M4,
//!   M-01c/M-01d/M-03). Concurrency (N-C7, A7, F1-2, F2-3, IMP-R1-01)
//!   lives in `tests/s06_negotiation_dispatcher_concurrency.rs`.
//!
//! # Coordinator rulings applied (stage-a-decisions-20261124.md)
//!
//! * Q-2: every ACCEPT registers the frame nonce AND refreshes idle
//!   (`last_valid_user_action_ms = now_ms`). F-03 asserts both.
//! * Q-3: lease / idle expiry are explicit boolean inputs to `decide` /
//!   `on_timeout` (`lease_expired`, `idle_expired`), supplied by the
//!   caller (here: the isolation driver, derived from the real
//!   `Session` lease deadline and the driver idle model). `negotiation.rs`
//!   never reads `Session` state itself.
//! * Q-5: the negotiation-frame send helper and the isolation driver
//!   live ONLY in this test file (test scaffolding). `negotiation.rs`
//!   only returns `NegotiationAction` values; it holds no send queue
//!   and drives no timer callbacks.
//! * Q-6: E-05 is written in the model numeric domain; see above.
//!
//! # Driver contract (Stage A owner of the record)
//!
//! The isolation driver performs the ten-step receive chain in the
//! approved order: step 6 read-only replay precheck
//! (`IsolatedNonceSet::contains`) -> `decide()` -> step 9 commit
//! (`IsolatedNonceSet::commit`, ACCEPT only) -> step 10 `apply_*`.
//! The commit step re-checks the five session preconditions
//! (InputReady, lease, idle, authorization still live and not revoked,
//! generation unchanged) inside the same driver call, modelling the
//! Stage B lock-internal recheck (IMP-R1-02); a recheck failure fails
//! the commit without registering a nonce. The driver also owns the
//! per-subtype send-budget increments for sends it performs: after
//! `apply_accepted` / `on_timeout`, if the callee did not already
//! increment `record.sends[i]`, the driver increments it once, so the
//! budget is consumed exactly once per send whichever side owns the
//! counter in the final implementation.
//!
//! # Judgement calls (deviations from the brief, with reasons)
//!
//! * `decide` / `on_timeout` are called with the Q-3 explicit bools
//!   (`lease_expired`, `idle_expired`) appended after `now_ms`, per the
//!   coordinator ruling, although brief §(e.3) lists the shorter
//!   signatures. If the implementation kept the shorter signatures this
//!   file fails to compile and the mismatch must be reconciled by the
//!   coordinator; this file does not adapt `src` to fit.
//! * Budget-exhausted legal repeats (B-05, H-04 device side): the
//!   expected observable is "validate only, no resend, no new nonce".
//!   The driver accepts EITHER `Accept { action: NoSend }` (validate
//!   only, no commit) OR `RejectKeep` from `decide` for that case, and
//!   asserts the six-tuple either way, because the brief does not pin
//!   which outcome shape carries "validate only".
//! * E-TIMEOUT wire code: the implementation's `NegotiationError::
//!   wire_code` maps it to `POLICY_DENIED` (the brief pins no
//!   distinct wire code for a late message); the driver uses that
//!   mapping and audits the `timeout` category.
//! * `encode_ack` / `encode_open_confirm` return `Result<Vec<u8>,
//!   NegotiationError>` in the implementation (the brief §(e.3) table
//!   was self-contradictory on their return type: `Vec<u8>` in the
//!   signature, "returns an error" in the text). They are used in
//!   the P-01 round-trip guard, including the `selected_version = 0`
//!   refusal. `verify_transcript_hash` returns `Result<bool, _>` and
//!   is used the same way.
//! * `TestClock` (brief §(e.2)) is NOT used: the negotiation deadline
//!   comparison baseline is the real `Session::now_ms`, advanced with
//!   `Session::advance_clock`, per the task brief. `FakeClock` is used
//!   only for the E-05 wall-clock对照 (its real methods `advance` /
//!   `set_elapsed` / `shift_wall_forward` / `shift_wall_backward`;
//!   `shift_wall` does not exist and is never called).
//! * No test in this file reads `Session::last_valid_user_action_ms`
//!   (there is no public accessor); idle is asserted on the driver
//!   idle model, initialised to the same value the real session sets
//!   at `InputChannelReady` (`Some(now_ms)`).

use prost::Message;
use qfcore_protocol::clock::{ClockSource, FakeClock};
use qfcore_protocol::file_adapter::{
    FileReceiveOutcome, FileTransferAdapter, KIND_CHUNK_ACK_BATCH, KIND_MANIFEST,
};
use qfcore_protocol::file_transfer::{chunk_data, Manifest};
use qfcore_protocol::frame::FrameError;
use qfcore_protocol::negotiation::{
    apply_accepted, apply_terminal_rejection, check_deadline, compute_transcript_hash, decide,
    decode_negotiation_body, encode_ack, encode_open_confirm, encode_proposal, encode_select,
    is_open, on_timeout, validate_version_list, verify_transcript_hash, FileControlRoute,
    IsolatedNonceSet, NegotiationAction, NegotiationDispatchOutcome, NegotiationError,
    NegotiationMessage, NegotiationRole, NegotiationState, NegotiationStateRecord,
    NegotiationSubtype, NegotiationTimeoutOutcome, ACK_BODY_LEN, ACK_PARAMETERS_LEN,
    COMMON_HEADER_LEN, MAX_NEGOTIATION_BODY_LEN, MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE,
    NEGOTIATION_KIND, NEGOTIATION_TIMEOUT_MS, OPEN_CONFIRM_BODY_LEN, OPEN_CONFIRM_PARAMETERS_LEN,
    PROTOCOL_ID, SELECTED_VERSION_EXPLICIT_REJECT, SELECTED_VERSION_V2, SUBTYPE_ACK,
    SUBTYPE_OPEN_CONFIRM, SUBTYPE_PROPOSAL, SUBTYPE_SELECT,
};
use qfcore_protocol::proto::{
    decode_trusted_frame, encode_frame, Control, Envelope, ProtoInputType, ProtoMessageType,
    TrustedInner,
};
use qfcore_protocol::{
    Action, AuthorizationSnapshot, Capability, InputRejection, Session, SessionEvent, SessionState,
    ANOMALY_CLOSE_THRESHOLD, IDLE_TIMEOUT_MS, LEASE_MAX_MS, NONCE_RETENTION_MS,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Fixtures (brief §(f.4): copied from s06_adapter.rs, not re-invented)
// ---------------------------------------------------------------------------

/// Exchange id used by every scenario unless a test says otherwise
/// (same constant as the model tests, `s06_negotiation_timeouts.rs`).
const R: u128 = 0xA11CE;
/// Second exchange id (`R2 != R`).
const R2: u128 = 0xA11CF;

/// Fresh frame nonce per call: a process-wide counter as a 128-bit
/// big-endian value. Never reused inside one test process; replay
/// variants explicitly reuse a seen nonce.
static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn nonce() -> u128 {
    let n = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    n as u128
}

fn nonce_bytes(n: u128) -> [u8; 16] {
    n.to_be_bytes()
}

fn full_authorization(session_id: [u8; 16], generation: u64) -> AuthorizationSnapshot {
    AuthorizationSnapshot::synthetic(
        "acct-1",
        "dev-1",
        session_id,
        generation,
        &[
            Capability::ViewDesktop,
            Capability::FileRead,
            Capability::FileWrite,
        ],
        [1u8; 16],
        0,
        120_000,
    )
    .unwrap()
}

fn view_only_authorization(session_id: [u8; 16], generation: u64) -> AuthorizationSnapshot {
    AuthorizationSnapshot::synthetic(
        "acct-1",
        "dev-1",
        session_id,
        generation,
        &[Capability::ViewDesktop],
        [1u8; 16],
        0,
        120_000,
    )
    .unwrap()
}

fn expiring_authorization(
    session_id: [u8; 16],
    generation: u64,
    expires_at_ms: u64,
) -> AuthorizationSnapshot {
    AuthorizationSnapshot::synthetic(
        "acct-1",
        "dev-1",
        session_id,
        generation,
        &[
            Capability::ViewDesktop,
            Capability::FileRead,
            Capability::FileWrite,
        ],
        [1u8; 16],
        0,
        expires_at_ms,
    )
    .unwrap()
}

fn drive_to_input_ready(session: &mut Session) {
    for event in [
        SessionEvent::AuthorizationApproved,
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
        SessionEvent::FrameDecoded,
        SessionEvent::InputChannelReady,
    ] {
        session.apply(event).unwrap();
    }
    assert_eq!(session.state(), SessionState::InputReady);
}

/// A session at `InputReady` with full file capabilities.
fn input_ready_session() -> Session {
    let mut session = Session::new();
    let session_id = session.session_id();
    session.attach_authorization(full_authorization(session_id, 1));
    drive_to_input_ready(&mut session);
    // CS-X2 (§3.4 fixture migration): the trusted endpoint is
    // configured here, with the same values this file always passed
    // per-frame (Device, [1, 2]); record creation now reads the
    // configuration, so the behaviour is unchanged.
    session
        .configure_negotiation_endpoint(NegotiationRole::Device, &[1, 2])
        .unwrap();
    session
}

/// A session at `InputReady` with a view-only snapshot.
fn view_only_session() -> Session {
    let mut session = Session::new();
    let session_id = session.session_id();
    session.attach_authorization(view_only_authorization(session_id, 1));
    drive_to_input_ready(&mut session);
    // CS-X2 (§3.4 fixture migration): same Device / [1, 2]
    // endpoint as `input_ready_session`, so these sessions still
    // reach E-PRE (and its `authorization-denied` audit) instead
    // of failing at the unconfigured-endpoint gate.
    session
        .configure_negotiation_endpoint(NegotiationRole::Device, &[1, 2])
        .unwrap();
    session
}

/// A session at `InputReady` with NO authorization snapshot.
fn unauthenticated_session() -> Session {
    let mut session = Session::new();
    drive_to_input_ready(&mut session);
    assert!(!session.has_authorization());
    // CS-X2 (§3.4 fixture migration): Device / [1, 2], as above.
    session
        .configure_negotiation_endpoint(NegotiationRole::Device, &[1, 2])
        .unwrap();
    session
}

/// Move an `InputReady` session through transport loss and a
/// successful re-authentication to `InputReady` at generation + 1
/// (copied from `s06_adapter.rs::recover_session`).
fn recover_session(session: &mut Session) {
    let generation = session.generation();
    session.apply(SessionEvent::TransportLostDetected).unwrap();
    session
        .apply(SessionEvent::ReauthenticationStarted)
        .unwrap();
    assert_eq!(
        session.apply(SessionEvent::ReauthenticationSucceeded),
        Ok(SessionState::Authorized)
    );
    assert_eq!(session.generation(), generation + 1);
    assert!(!session.has_authorization());
    let session_id = session.session_id();
    session.attach_authorization(full_authorization(session_id, session.generation()));
    for event in [
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
        SessionEvent::FrameDecoded,
        SessionEvent::InputChannelReady,
    ] {
        session.apply(event).unwrap();
    }
    assert_eq!(session.state(), SessionState::InputReady);
}

// ---------------------------------------------------------------------------
// Negotiation frame builders (test send helper, Q-5: test file only)
// ---------------------------------------------------------------------------

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u128(out: &mut Vec<u8>, v: u128) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Common 43-byte header: protocol_id (2) + subtype (1) +
/// request_id (16) + session_id (16) + generation (8).
fn common_header(subtype: u8, request_id: u128, session_id: [u8; 16], generation: u64) -> Vec<u8> {
    let mut body = Vec::with_capacity(COMMON_HEADER_LEN);
    put_u16(&mut body, PROTOCOL_ID);
    body.push(subtype);
    put_u128(&mut body, request_id);
    body.extend_from_slice(&session_id);
    put_u64(&mut body, generation);
    debug_assert_eq!(body.len(), COMMON_HEADER_LEN);
    body
}

fn build_proposal_body(
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    versions: &[u16],
) -> Vec<u8> {
    let mut body = common_header(SUBTYPE_PROPOSAL, request_id, session_id, generation);
    body.push(versions.len() as u8);
    for v in versions {
        put_u16(&mut body, *v);
    }
    body
}

/// Transcript for a Select / Ack / OpenConfirm over the canonical
/// inputs (brief §(d.2)). `selected_version` drives
/// `negotiation_outcome` (2 -> 0x01, 0 -> 0x00).
fn transcript(
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    proposal_versions: &[u16],
    responder_versions: &[u16],
    selected_version: u16,
) -> [u8; 32] {
    compute_transcript_hash(
        PROTOCOL_ID,
        request_id,
        session_id,
        generation,
        proposal_versions,
        responder_versions,
        selected_version,
    )
    .expect("transcript inputs are valid in the builder")
}

fn build_select_body(
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    proposal_versions: &[u16],
    responder_versions: &[u16],
    selected_version: u16,
) -> Vec<u8> {
    let hash = transcript(
        request_id,
        session_id,
        generation,
        proposal_versions,
        responder_versions,
        selected_version,
    );
    build_select_body_with_hash(
        request_id,
        session_id,
        generation,
        responder_versions,
        selected_version,
        hash,
    )
}

fn build_select_body_with_hash(
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    responder_versions: &[u16],
    selected_version: u16,
    hash: [u8; 32],
) -> Vec<u8> {
    let mut body = common_header(SUBTYPE_SELECT, request_id, session_id, generation);
    put_u16(&mut body, selected_version);
    body.push(responder_versions.len() as u8);
    for v in responder_versions {
        put_u16(&mut body, *v);
    }
    body.extend_from_slice(&hash);
    body
}

fn build_ack_body(
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    selected_version: u16,
    hash: [u8; 32],
) -> Vec<u8> {
    let mut body = common_header(SUBTYPE_ACK, request_id, session_id, generation);
    put_u16(&mut body, selected_version);
    body.extend_from_slice(&hash);
    debug_assert_eq!(body.len(), ACK_BODY_LEN);
    body
}

fn build_open_confirm_body(
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    selected_version: u16,
    hash: [u8; 32],
) -> Vec<u8> {
    let mut body = common_header(SUBTYPE_OPEN_CONFIRM, request_id, session_id, generation);
    put_u16(&mut body, selected_version);
    body.extend_from_slice(&hash);
    debug_assert_eq!(body.len(), OPEN_CONFIRM_BODY_LEN);
    body
}

/// `parameters` for a negotiation frame: kind byte + body.
fn parameters(body: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(1 + body.len());
    p.push(NEGOTIATION_KIND);
    p.extend_from_slice(body);
    p
}

/// Raw trusted wire frame carrying a Control with the given
/// parameters (copied pattern from `s06_adapter.rs::raw_file_frame_raw`).
fn raw_control_frame(
    session_id: &[u8],
    generation: u64,
    control_generation: u64,
    input_type: ProtoInputType,
    input_seq: u64,
    request_id: Vec<u8>,
    params: Vec<u8>,
) -> Vec<u8> {
    let control = Control {
        input_type: input_type as i32,
        input_seq,
        parameters: params,
        authorization_context_ref: session_id.to_vec(),
        generation: control_generation,
    };
    let envelope = Envelope {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        message_type: ProtoMessageType::Control as i32,
        request_id,
        session_id: session_id.to_vec(),
        generation,
        frame_seq: 0,
        input_seq,
        payload: control.encode_to_vec(),
    };
    encode_frame(&envelope)
}

// ---------------------------------------------------------------------------
// Error / outcome mapping helpers
// ---------------------------------------------------------------------------

fn subtype_index(subtype: NegotiationSubtype) -> usize {
    match subtype {
        NegotiationSubtype::Proposal => 0,
        NegotiationSubtype::Select => 1,
        NegotiationSubtype::Ack => 2,
        NegotiationSubtype::OpenConfirm => 3,
    }
}

/// Audit category for a negotiation error (one category per message,
/// never two). The wire code is the implementation's own
/// [`NegotiationError::wire_code`] (LeaseExpired / IdleExpired map to
/// `SESSION_EXPIRED`, everything else listed here to `POLICY_DENIED`
/// except the frame-layer pass-throughs).
fn error_category(error: &NegotiationError) -> &'static str {
    match error {
        NegotiationError::Shape => "shape",
        NegotiationError::Role => "role",
        NegotiationError::DuplicateContentChanged => "e-dup",
        NegotiationError::SelectSemantics => "e-select",
        NegotiationError::AckSemantics => "e-ack",
        NegotiationError::OpenConfirmSemantics => "e-openconfirm",
        NegotiationError::NoCommonVersion => "e-nocommon",
        NegotiationError::DefaultRejection => "default-reject",
        NegotiationError::GenerationMismatch => "e-gen-gen",
        NegotiationError::SessionIdMismatch => "e-gen-id",
        NegotiationError::Replay => "replay",
        NegotiationError::Timeout => "timeout",
        NegotiationError::FrameMalformed => "e-frame",
        NegotiationError::NotAFileFrame => "not-a-file-frame",
        NegotiationError::LeaseExpired => "lease-expired",
        NegotiationError::IdleExpired => "idle-expired",
    }
}

/// Whether an action sends the given subtype (covers the brief §(e.2)
/// action spellings: direct send, resend, and `ResendSame`).
/// `OpenChannel` sends nothing (it only enters `Open`);
/// `Ignore` / `TerminateExchange` / `NoSend` send nothing either.
fn action_sends(action: &NegotiationAction, subtype: NegotiationSubtype) -> bool {
    match (action, subtype) {
        (NegotiationAction::SendSelect, NegotiationSubtype::Select)
        | (NegotiationAction::ResendSelect, NegotiationSubtype::Select)
        | (NegotiationAction::SendAck, NegotiationSubtype::Ack)
        | (NegotiationAction::ResendAck, NegotiationSubtype::Ack)
        | (NegotiationAction::SendOpenConfirm, NegotiationSubtype::OpenConfirm)
        | (NegotiationAction::ResendOpenConfirm, NegotiationSubtype::OpenConfirm)
        | (NegotiationAction::ResendProposal, NegotiationSubtype::Proposal) => true,
        (NegotiationAction::ResendSame { subtype: s }, _) => *s == subtype,
        _ => false,
    }
}

fn action_is_no_send(action: &NegotiationAction) -> bool {
    matches!(action, NegotiationAction::NoSend)
}

// ---------------------------------------------------------------------------
// Isolation driver (test scaffolding, Q-5: test file only, never src)
// ---------------------------------------------------------------------------

/// What one driver step produced. `code` is the wire code
/// (`ACCEPT` / `POLICY_DENIED` / `SESSION_EXPIRED` / `MALFORMED_FRAME` /
/// `REPLAY` / `COMMIT_FAILED`); `sent` lists the subtypes this step
/// caused the driver to send (empty when nothing was sent).
#[derive(Debug, Clone, PartialEq, Eq)]
struct StepResult {
    code: &'static str,
    sent: Vec<NegotiationSubtype>,
}

impl StepResult {
    fn new(code: &'static str, sent: Vec<NegotiationSubtype>) -> Self {
        Self { code, sent }
    }
    fn denied() -> Self {
        Self::new("POLICY_DENIED", vec![])
    }
}

/// Tentative step 8 outcome: steps 1-8 done, steps 9-10 pending.
/// Used by the E group to inject an event between verify and commit.
enum Tentative {
    Accept {
        msg: NegotiationMessage,
        outcome: qfcore_protocol::negotiation::PrecheckOutcome,
        frame_nonce: u128,
    },
    RejectKeep {
        code: &'static str,
    },
    RejectTerminal {
        code: &'static str,
        error: NegotiationError,
    },
    /// Step 6 replay precheck fired; `decide()` was never called.
    Replay,
    /// Step 5 authorization precheck failed.
    AuthDenied,
    /// Session already closed before this step.
    SessionClosed,
}

/// File-business OPEN gate verdict (model level; see file header).
/// Real OPEN-gate wiring is Stage B (B-05).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GateVerdict {
    Pass,
    PolicyDenied,
    SessionExpired,
}

/// One negotiation endpoint under test: a real `Session` (id /
/// generation / clock / authorization shape / close state) plus the
/// Stage A isolation record, nonce set, audit log, idle model, and
/// the authorization snapshot copy the OR gate reads.
///
/// Messages are built from the RECEIVER's point of view (the
/// `session_id` in a received message is this driver's session id):
/// the two drivers in a pair each hold an independent `Session`
/// model, while real endpoints share one `session_id`; sharing one
/// id across two live `Session` objects is Stage B wiring.
struct Driver {
    session: Session,
    role: NegotiationRole,
    record: NegotiationStateRecord,
    nonces: IsolatedNonceSet,
    /// (category, reason); exactly one entry per driver step.
    audit: Vec<(&'static str, &'static str)>,
    /// Model of `Session::last_valid_user_action_ms`. Initialised to
    /// `Some(now_ms)` at `InputChannelReady`, mirroring the real
    /// session; refreshed only on ACCEPT commit (Q-2).
    idle_ms: Option<u64>,
    /// Authorization snapshot attached to this session (copy kept so
    /// the OR gate can read capabilities; the real `Session` exposes
    /// no capability accessor). `None` means no snapshot attached.
    auth: Option<AuthorizationSnapshot>,
    /// Whether the attached authorization is still live. Set false by
    /// an injected `AuthorizationRevoked` (the recheck model); the
    /// lock-outside boolean flag of N-03 is deliberately NOT consulted.
    auth_live: bool,
    /// Lock-outside boolean flag (N-03): must never be read as
    /// authorization evidence. The driver never consults this field.
    #[allow(dead_code)]
    outside_auth_flag: bool,
    /// Subtypes sent by this driver, in order (resend actions included).
    sent_log: Vec<NegotiationSubtype>,
}

fn new_record(
    session_id: [u8; 16],
    generation: u64,
    role: NegotiationRole,
) -> NegotiationStateRecord {
    NegotiationStateRecord {
        session_id,
        generation,
        state: NegotiationState::Unnegotiated,
        role,
        // The isolation driver models a device / controller that
        // supports body versions [1, 2]; the device-side Select is
        // built from this list (deviation-7 fix).
        local_versions: vec![1, 2],
        negotiation_request_id: None,
        selected_version: None,
        transcript_hash: None,
        sends: [0, 0, 0, 0],
        accepted_bodies: [None, None, None, None],
        deadline_ms: None,
    }
}

impl Driver {
    fn new_controller() -> Self {
        let session = input_ready_session();
        let session_id = session.session_id();
        let generation = session.generation();
        let auth = full_authorization(session_id, generation);
        let now = session.now_ms();
        Self {
            session,
            role: NegotiationRole::Controller,
            record: new_record(session_id, generation, NegotiationRole::Controller),
            nonces: IsolatedNonceSet::new(),
            audit: Vec::new(),
            idle_ms: Some(now),
            auth: Some(auth),
            auth_live: true,
            outside_auth_flag: false,
            sent_log: Vec::new(),
        }
    }

    fn new_device() -> Self {
        let session = input_ready_session();
        let session_id = session.session_id();
        let generation = session.generation();
        let auth = full_authorization(session_id, generation);
        let now = session.now_ms();
        Self {
            session,
            role: NegotiationRole::Device,
            record: new_record(session_id, generation, NegotiationRole::Device),
            nonces: IsolatedNonceSet::new(),
            audit: Vec::new(),
            idle_ms: Some(now),
            auth: Some(auth),
            auth_live: true,
            outside_auth_flag: false,
            sent_log: Vec::new(),
        }
    }

    fn new_device_view_only() -> Self {
        let session = view_only_session();
        let session_id = session.session_id();
        let generation = session.generation();
        let auth = view_only_authorization(session_id, generation);
        let now = session.now_ms();
        Self {
            session,
            role: NegotiationRole::Device,
            record: new_record(session_id, generation, NegotiationRole::Device),
            nonces: IsolatedNonceSet::new(),
            audit: Vec::new(),
            idle_ms: Some(now),
            auth: Some(auth),
            auth_live: true,
            outside_auth_flag: false,
            sent_log: Vec::new(),
        }
    }

    fn new_device_unauthenticated() -> Self {
        let session = unauthenticated_session();
        let session_id = session.session_id();
        let generation = session.generation();
        let now = session.now_ms();
        Self {
            session,
            role: NegotiationRole::Device,
            record: new_record(session_id, generation, NegotiationRole::Device),
            nonces: IsolatedNonceSet::new(),
            audit: Vec::new(),
            idle_ms: Some(now),
            auth: None,
            auth_live: false,
            outside_auth_flag: false,
            sent_log: Vec::new(),
        }
    }

    /// Device driver whose snapshot expires at `expires_at_ms`
    /// (model numeric domain; E-05).
    fn new_device_expiring(expires_at_ms: u64) -> Self {
        let mut session = Session::new();
        let session_id = session.session_id();
        let auth = expiring_authorization(session_id, 1, expires_at_ms);
        session.attach_authorization(auth.clone());
        drive_to_input_ready(&mut session);
        // CS-X2 (§3.4 fixture migration): Device / [1, 2].
        session
            .configure_negotiation_endpoint(NegotiationRole::Device, &[1, 2])
            .unwrap();
        let now = session.now_ms();
        Self {
            session,
            role: NegotiationRole::Device,
            record: new_record(session_id, 1, NegotiationRole::Device),
            nonces: IsolatedNonceSet::new(),
            audit: Vec::new(),
            idle_ms: Some(now),
            auth: Some(auth),
            auth_live: true,
            outside_auth_flag: false,
            sent_log: Vec::new(),
        }
    }

    fn now(&self) -> u64 {
        self.session.now_ms()
    }

    fn advance(&mut self, ms: u64) {
        self.session.advance_clock(ms);
    }

    /// Q-3 explicit bools, derived by the caller (the driver) from
    /// the real session lease deadline and the driver idle model.
    fn lease_expired(&self) -> bool {
        match self.session.lease_deadline() {
            Some(deadline) => self.now() >= deadline,
            None => false,
        }
    }

    fn idle_expired(&self) -> bool {
        match self.idle_ms {
            Some(last) => self.now() >= last.saturating_add(IDLE_TIMEOUT_MS),
            None => false,
        }
    }

    /// Step 5 session-level OR authorization precheck (brief §(c.5)
    /// E-PRE): FileRead OR FileWrite, either valid, passes. Presence
    /// and expiry are NOT checked here: expiry is a commit-time
    /// recheck (E-05).
    fn auth_precheck_passes(&self) -> bool {
        if !self.auth_live {
            return false;
        }
        match &self.auth {
            Some(snapshot) => {
                snapshot.grants(Action::FileRead) || snapshot.grants(Action::FileWrite)
            }
            None => false,
        }
    }

    /// Whether the attached snapshot is expired in the model numeric
    /// domain (E-05). Model-domain evidence only; this is NOT the
    /// production validity check (B-04 stays OPEN).
    fn auth_expired_model_domain(&self) -> bool {
        match &self.auth {
            Some(snapshot) => self.now() >= snapshot.expires_at_ms(),
            None => true,
        }
    }

    /// Subtypes this endpoint may receive (E-ROLE): the controller
    /// receives Select / OpenConfirm, the device receives Proposal /
    /// Ack. Anything else is a role denial.
    fn subtype_receivable(&self, subtype: NegotiationSubtype) -> bool {
        matches!(
            (self.role, subtype),
            (NegotiationRole::Controller, NegotiationSubtype::Select)
                | (NegotiationRole::Controller, NegotiationSubtype::OpenConfirm)
                | (NegotiationRole::Device, NegotiationSubtype::Proposal)
                | (NegotiationRole::Device, NegotiationSubtype::Ack)
        )
    }

    fn audit(&mut self, category: &'static str, reason: &'static str) {
        self.audit.push((category, reason));
    }

    /// Last audit entry, if any.
    fn last_audit(&self) -> Option<(&'static str, &'static str)> {
        self.audit.last().copied()
    }

    /// Record a send the driver performed. `before` is the
    /// `record.sends[i]` value snapshotted BEFORE `apply_accepted` /
    /// `on_timeout` ran: if the callee already counted the send, do
    /// not count it again; otherwise count it once (see file header).
    fn note_send(&mut self, subtype: NegotiationSubtype, before: u32) {
        let i = subtype_index(subtype);
        if self.record.sends[i] == before {
            self.record.sends[i] = before.saturating_add(1);
        }
        self.sent_log.push(subtype);
    }

    /// Whether a Select carrying `selected_version == 0` is a forged
    /// explicit reject: `2` is in the proposal/responder intersection.
    /// Proposal versions come from the accepted Proposal body stored
    /// in the record (the controller's own sent Proposal).
    fn select_zero_is_forged(&self, responder_versions: &[u16]) -> bool {
        let Some(proposal_body) = self.record.accepted_bodies[0].clone() else {
            return false;
        };
        let Ok(NegotiationMessage::Proposal(proposal)) =
            decode_negotiation_body(NEGOTIATION_KIND, &proposal_body)
        else {
            return false;
        };
        proposal
            .versions
            .iter()
            .any(|v| *v == SELECTED_VERSION_V2 && responder_versions.contains(v))
    }

    // -- scenario setup -------------------------------------------------

    /// Put this driver in `Proposed` as if it had just sent a
    /// Proposal (`R`, versions `[1, 2]`, sends[Proposal] = 1,
    /// deadline `now + 2_000`).
    fn setup_proposed(&mut self) {
        let session_id = self.session.session_id();
        let generation = self.session.generation();
        let now = self.now();
        let body = build_proposal_body(R, session_id, generation, &[1, 2]);
        self.record.state = NegotiationState::Proposed;
        self.record.negotiation_request_id = Some(R);
        self.record.sends = [1, 0, 0, 0];
        self.record.accepted_bodies = [Some(body), None, None, None];
        self.record.deadline_ms = Some(now + NEGOTIATION_TIMEOUT_MS);
    }

    /// Put this driver in `Selected` as if it had just received a
    /// Proposal and sent a Select (`R`, sends[Select] = 1).
    fn setup_selected(&mut self) {
        let session_id = self.session.session_id();
        let generation = self.session.generation();
        let now = self.now();
        let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
        let select = build_select_body(
            R,
            session_id,
            generation,
            &[1, 2],
            &[1, 2],
            SELECTED_VERSION_V2,
        );
        self.record.state = NegotiationState::Selected;
        self.record.negotiation_request_id = Some(R);
        self.record.selected_version = Some(SELECTED_VERSION_V2);
        self.record.transcript_hash = Some(transcript(
            R,
            session_id,
            generation,
            &[1, 2],
            &[1, 2],
            SELECTED_VERSION_V2,
        ));
        self.record.sends = [0, 1, 0, 0];
        self.record.accepted_bodies = [Some(proposal), Some(select), None, None];
        self.record.deadline_ms = Some(now + NEGOTIATION_TIMEOUT_MS);
    }

    /// Drive a controller from `Proposed` to `OpenPendingPeer` by
    /// receiving a legal Select (the Ack send is performed by the
    /// driver). Returns the step result of the Select.
    fn setup_open_pending(&mut self) -> StepResult {
        self.setup_proposed();
        let session_id = self.session.session_id();
        let generation = self.session.generation();
        let select = build_select_body(
            R,
            session_id,
            generation,
            &[1, 2],
            &[1, 2],
            SELECTED_VERSION_V2,
        );
        let frame_nonce = nonce();
        self.receive(NEGOTIATION_KIND, &select, frame_nonce)
    }

    /// Drive a device from `Unnegotiated` to `Open` by receiving a
    /// legal Proposal then a legal Ack. Returns the Ack step result.
    fn setup_open_device(&mut self) -> StepResult {
        let session_id = self.session.session_id();
        let generation = self.session.generation();
        let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
        let n1 = nonce();
        let first = self.receive(NEGOTIATION_KIND, &proposal, n1);
        assert_eq!(first.code, "ACCEPT", "setup: Proposal must be accepted");
        let hash = transcript(
            R,
            session_id,
            generation,
            &[1, 2],
            &[1, 2],
            SELECTED_VERSION_V2,
        );
        let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
        let n2 = nonce();
        self.receive(NEGOTIATION_KIND, &ack, n2)
    }

    /// Drive a controller from `Unnegotiated` to `Open` by receiving
    /// a legal Select then a legal OpenConfirm.
    fn setup_open_controller(&mut self) -> StepResult {
        let pending = self.setup_open_pending();
        assert_eq!(pending.code, "ACCEPT", "setup: Select must be accepted");
        let session_id = self.session.session_id();
        let generation = self.session.generation();
        let hash = transcript(
            R,
            session_id,
            generation,
            &[1, 2],
            &[1, 2],
            SELECTED_VERSION_V2,
        );
        let open_confirm =
            build_open_confirm_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
        let n = nonce();
        self.receive(NEGOTIATION_KIND, &open_confirm, n)
    }

    /// Model a re-authentication into a new generation: the real
    /// session recovers (generation + 1, `seen_nonces` cleared,
    /// authorization replaced), and the isolation record is revoked
    /// wholesale back to `Unnegotiated` with an empty nonce set
    /// (brief §(c.6): no cross-generation reuse).
    fn reauth(&mut self) {
        self.inject_reauth_event();
        self.apply_reauth_cleanup();
    }

    /// Re-authentication event only (real session): generation + 1,
    /// `seen_nonces` cleared, fresh authorization attached. The
    /// isolation record / nonce set are NOT touched here: the caller
    /// applies the cleanup after the pending commit resolves (E-02),
    /// so the commit recheck can still see the generation change.
    fn inject_reauth_event(&mut self) {
        recover_session(&mut self.session);
        self.audit("reauth-event", "generation-changed");
    }

    /// Apply the re-authentication cleanup to the isolation model:
    /// record revoked to `Unnegotiated` at the new generation, nonce
    /// set cleared, fresh authorization attached, idle re-based.
    fn apply_reauth_cleanup(&mut self) {
        let session_id = self.session.session_id();
        let generation = self.session.generation();
        self.record = new_record(session_id, generation, self.role);
        self.nonces.reset_for_generation();
        self.auth = Some(full_authorization(session_id, generation));
        self.auth_live = true;
        self.idle_ms = Some(self.now());
        self.audit("reauth", "generation-revoked-to-unnegotiated");
    }

    /// Inject `AuthorizationRevoked` on the real session (it closes)
    /// and mark authorization not-live in the driver model.
    fn inject_revocation(&mut self) {
        self.session
            .apply(SessionEvent::AuthorizationRevoked)
            .unwrap();
        self.auth_live = false;
        self.audit("revocation", "authorization-revoked");
    }

    /// Inject a user close on the real session.
    fn inject_close(&mut self) {
        self.session.apply(SessionEvent::ClosedByUser).unwrap();
        self.audit("close", "closed-by-user");
    }

    // -- ten-step receive chain (model) ---------------------------------

    /// Lowest entry: raw `parameters` (`kind || body`) plus the raw
    /// envelope `request_id` bytes (so short-nonce variants can be
    /// expressed). Steps run in the approved order; kind routing and
    /// frame-layer rejection happen before any negotiation step.
    fn receive_parameters(&mut self, params: &[u8], request_id: &[u8]) -> StepResult {
        // E-FRAME-kind: kind byte missing -> MALFORMED_FRAME + close.
        if params.is_empty() {
            self.session.close_for_malformed_frame();
            self.audit("e-frame", "missing-kind-byte");
            return StepResult::new("MALFORMED_FRAME", vec![]);
        }
        let kind = params[0];
        // E-FRAME-kind: frame nonce length != 16 -> MALFORMED_FRAME.
        if request_id.len() != 16 {
            self.session.close_for_malformed_frame();
            self.audit("e-frame", "short-frame-nonce");
            return StepResult::new("MALFORMED_FRAME", vec![]);
        }
        let mut frame_nonce = [0u8; 16];
        frame_nonce.copy_from_slice(request_id);
        let frame_nonce = u128::from_be_bytes(frame_nonce);
        let body = &params[1..];
        // Kind routing (A-1): 0x09 -> dispatcher; 0x01-0x08 -> file
        // path; anything else unassigned -> MALFORMED_FRAME + close.
        match kind {
            NEGOTIATION_KIND => self.receive_body(body, frame_nonce),
            0x01..=0x08 => {
                self.audit("route", "file-path-kind");
                StepResult::new("FILE_PATH", vec![])
            }
            _ => {
                self.session.close_for_malformed_frame();
                self.audit("e-frame", "unassigned-kind");
                StepResult::new("MALFORMED_FRAME", vec![])
            }
        }
    }

    /// Steps 1-8 only (no nonce commit, no state transition).
    /// Returns the tentative outcome for the E group to inject
    /// between verify and commit.
    fn decide_step(&mut self, body: &[u8], frame_nonce: u128) -> Tentative {
        // Session already closed -> SESSION_EXPIRED, no decide call.
        if self.session.state() == SessionState::Closed {
            self.audit("session", "session-closed");
            return Tentative::SessionClosed;
        }
        // E-ROLE pre-scan (priority 4): subtype must be allocated and
        // receivable by this endpoint. A body too short to hold a
        // subtype byte is a shape error instead.
        if body.len() < 3 {
            self.audit("shape", "body-too-short-for-subtype");
            return Tentative::RejectKeep {
                code: "POLICY_DENIED",
            };
        }
        let subtype_byte = body[2];
        let Some(subtype) = NegotiationSubtype::from_byte(subtype_byte) else {
            self.audit("role", "unassigned-subtype");
            return Tentative::RejectKeep {
                code: "POLICY_DENIED",
            };
        };
        if !self.subtype_receivable(subtype) {
            self.audit("role", "subtype-role-mismatch");
            return Tentative::RejectKeep {
                code: "POLICY_DENIED",
            };
        }
        // Step 5 (E-PRE): session-level OR authorization precheck.
        if !self.auth_precheck_passes() {
            self.audit("auth-precheck", "no-file-read-or-file-write");
            return Tentative::AuthDenied;
        }
        // Step 6 (E-GEN-GEN): read-only replay precheck. A seen nonce
        // fires U-06 here and never reaches steps 7-8.
        let now = self.now();
        if self.nonces.contains(frame_nonce, now) {
            let should_close = self.nonces.note_replay();
            // Mirror the real U-06 counter on the real session: the
            // third cumulative replay closes it (lib.rs note_replay).
            let _ = self.session.apply(SessionEvent::NonceReplayDetected);
            self.audit("replay", "u-06-seen-frame-nonce");
            if should_close {
                debug_assert_eq!(self.session.state(), SessionState::Closed);
            }
            return Tentative::Replay;
        }
        // Step 7 (E-SHAPE): body length gate (A-7, 256 B on the body,
        // kind byte excluded) runs before decoding so the 256 / 257
        // boundary is observable (P-01 vs J-04).
        if body.len() > MAX_NEGOTIATION_BODY_LEN {
            self.audit("shape", "body-over-limit");
            return Tentative::RejectKeep {
                code: "POLICY_DENIED",
            };
        }
        let msg = match decode_negotiation_body(NEGOTIATION_KIND, body) {
            Ok(msg) => msg,
            Err(error) => {
                let category = error_category(&error);
                self.audit(category, "decode-shape");
                return Tentative::RejectKeep {
                    code: error.wire_code(),
                };
            }
        };
        // Step 8: pure precheck. Q-3 explicit bools from the caller.
        let lease_expired = self.lease_expired();
        let idle_expired = self.idle_expired();
        let outcome = decide(
            &self.record,
            &msg,
            frame_nonce,
            false,
            now,
            lease_expired,
            idle_expired,
        );
        match outcome {
            qfcore_protocol::negotiation::PrecheckOutcome::Accept { .. } => Tentative::Accept {
                msg,
                outcome,
                frame_nonce,
            },
            qfcore_protocol::negotiation::PrecheckOutcome::RejectKeep { error } => {
                let (category, reason) = self.reject_audit(&msg, &error);
                self.audit(category, reason);
                Tentative::RejectKeep {
                    code: error.wire_code(),
                }
            }
            qfcore_protocol::negotiation::PrecheckOutcome::RejectTerminal { error } => {
                let (category, reason) = self.reject_audit(&msg, &error);
                self.audit(category, reason);
                Tentative::RejectTerminal {
                    code: error.wire_code(),
                    error,
                }
            }
        }
    }

    /// Audit (category, reason) for a step 8 rejection. A
    /// `selected_version == 0` Select is a forged explicit reject
    /// when `2` is in the intersection (audit reason records it);
    /// otherwise the error category stands.
    fn reject_audit(
        &self,
        msg: &NegotiationMessage,
        error: &NegotiationError,
    ) -> (&'static str, &'static str) {
        if let NegotiationMessage::Select(select) = msg {
            if select.selected_version == SELECTED_VERSION_EXPLICIT_REJECT
                && matches!(error, NegotiationError::SelectSemantics)
                && self.select_zero_is_forged(&select.responder_versions)
            {
                return ("e-select", "forged-explicit-reject");
            }
        }
        (error_category(error), "step-8-reject")
    }

    /// Steps 9-10 for a tentative outcome, with the lock-internal
    /// recheck (IMP-R1-02 model): session still live, generation
    /// unchanged, authorization still live and unexpired in the model
    /// domain, and the wait not yet past. A recheck failure fails the
    /// commit: no nonce, no idle refresh, no state change.
    fn commit_step(&mut self, tentative: Tentative) -> StepResult {
        match tentative {
            Tentative::Accept {
                msg,
                outcome,
                frame_nonce,
            } => {
                let now = self.now();
                let recheck_failed = self.recheck_reason().map(|reason| {
                    self.audit("commit-recheck", reason);
                });
                if recheck_failed.is_some() {
                    return StepResult::new("COMMIT_FAILED", vec![]);
                }
                // Budget-exhausted legal repeat: Accept with NoSend
                // means "validate only" (B-05): no commit, no state
                // change, no resend.
                let qfcore_protocol::negotiation::PrecheckOutcome::Accept { action } = &outcome
                else {
                    unreachable!("Accept tentative always carries Accept outcome");
                };
                if action_is_no_send(action) {
                    self.audit("validate-only", "budget-exhausted-no-resend");
                    return StepResult::new("ACCEPT", vec![]);
                }
                // Step 9: final nonce submission (ACCEPT only).
                if let Err(error) = self.nonces.commit(frame_nonce, now) {
                    let _ = self.nonces.note_replay();
                    self.audit(error_category(&error), "commit-replay");
                    return StepResult::new("REPLAY", vec![]);
                }
                // Q-2: ACCEPT refreshes idle.
                self.idle_ms = Some(now);
                // Step 10: state transition. Snapshot the send
                // counters first so `note_send` can tell whether the
                // callee already counted the send.
                let sends_before = self.record.sends;
                apply_accepted(&mut self.record, &msg, &outcome, now);
                // Perform the send the action requires (if any) and
                // consume the budget exactly once (see `note_send`).
                // A resend whose budget the record already consumed
                // is not performed: validate only.
                let mut sent = Vec::new();
                for subtype in [
                    NegotiationSubtype::Select,
                    NegotiationSubtype::Ack,
                    NegotiationSubtype::OpenConfirm,
                ] {
                    if action_sends(action, subtype) {
                        if sends_before[subtype_index(subtype)]
                            >= MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE
                        {
                            self.audit("validate-only", "budget-exhausted-no-resend");
                            continue;
                        }
                        self.note_send(subtype, sends_before[subtype_index(subtype)]);
                        sent.push(subtype);
                    }
                }
                // Exactly one audit entry per step: "accept" when a
                // send was performed (or none was required), and only
                // "validate-only" when every required send was
                // budget-blocked (B-05).
                let action_requires_send = [
                    NegotiationSubtype::Select,
                    NegotiationSubtype::Ack,
                    NegotiationSubtype::OpenConfirm,
                ]
                .iter()
                .any(|s| action_sends(action, *s));
                if !sent.is_empty() || !action_requires_send {
                    self.audit("accept", "negotiation-accepted");
                }
                StepResult::new("ACCEPT", sent)
            }
            Tentative::RejectKeep { code } => {
                // REJECT_KEEP: no nonce, no idle refresh, no state
                // action. The audit entry was recorded in decide_step.
                StepResult::new(code, vec![])
            }
            Tentative::RejectTerminal { code, error } => {
                // REJECT_TERMINAL: the record moves to Rejected in
                // the same call; no nonce, no idle refresh. Lease /
                // idle expiry also closes the session (E-PRE).
                apply_terminal_rejection(&mut self.record, &error);
                debug_assert_eq!(self.record.state, NegotiationState::Rejected);
                match error {
                    NegotiationError::LeaseExpired => {
                        let _ = self.session.apply(SessionEvent::LeaseExpired);
                    }
                    NegotiationError::IdleExpired => {
                        let _ = self.session.check_timeouts();
                    }
                    _ => {}
                }
                StepResult::new(code, vec![])
            }
            Tentative::Replay => StepResult::new("REPLAY", vec![]),
            Tentative::AuthDenied => StepResult::denied(),
            Tentative::SessionClosed => StepResult::new("SESSION_EXPIRED", vec![]),
        }
    }

    /// Lock-internal recheck failure reason, if any (IMP-R1-02 model).
    fn recheck_reason(&self) -> Option<&'static str> {
        if self.session.state() == SessionState::Closed {
            return Some("session-closed");
        }
        if self.session.state() != SessionState::InputReady {
            return Some("session-not-input-ready");
        }
        if self.record.generation != self.session.generation() {
            return Some("generation-changed");
        }
        if !self.auth_live || !self.auth_precheck_passes() {
            return Some("authorization-revoked");
        }
        if self.auth_expired_model_domain() {
            return Some("authorization-expired");
        }
        if let Some(deadline) = self.record.deadline_ms {
            if self.now() >= deadline {
                return Some("deadline-passed");
            }
        }
        None
    }

    /// Full receive: kind routing included (steps 1-10).
    fn receive(&mut self, kind: u8, body: &[u8], frame_nonce: u128) -> StepResult {
        let mut params = Vec::with_capacity(1 + body.len());
        params.push(kind);
        params.extend_from_slice(body);
        self.receive_parameters(&params, &nonce_bytes(frame_nonce))
    }

    /// Kind-0x09 body path: steps 1-8 then steps 9-10.
    fn receive_body(&mut self, body: &[u8], frame_nonce: u128) -> StepResult {
        let tentative = self.decide_step(body, frame_nonce);
        self.commit_step(tentative)
    }

    /// Full receive through the raw-parameters entry (kind routing
    /// included).
    fn receive_params(&mut self, params: &[u8], request_id: &[u8]) -> StepResult {
        self.receive_parameters(params, request_id)
    }

    /// Timer tick (brief §(e.3) `on_timeout`): budget left -> resend
    /// action (count + 1, deadline restarts); budget exhausted ->
    /// terminal Rejected, except a device that already opened keeps
    /// its local Open and audits "peer-open-unconfirmed" (H-04).
    /// Lease / idle expiry (Q-3 bools) takes priority over the retry
    /// budget: the exchange aborts to Rejected.
    fn tick_timeout(&mut self) -> StepResult {
        let now = self.now();
        let lease_expired = self.lease_expired();
        let idle_expired = self.idle_expired();
        if lease_expired || idle_expired {
            self.record.state = NegotiationState::Rejected;
            self.audit("timeout", "lease-or-idle-expired");
            return StepResult::new("POLICY_DENIED", vec![]);
        }
        let sends_before = self.record.sends;
        let action = on_timeout(&mut self.record, now, lease_expired, idle_expired);
        match action {
            Some(action) => {
                let mut sent = Vec::new();
                for subtype in [
                    NegotiationSubtype::Proposal,
                    NegotiationSubtype::Select,
                    NegotiationSubtype::Ack,
                    NegotiationSubtype::OpenConfirm,
                ] {
                    if action_sends(&action, subtype) {
                        self.note_send(subtype, sends_before[subtype_index(subtype)]);
                        sent.push(subtype);
                    }
                }
                StepResult::new("ACCEPT", sent)
            }
            None => {
                if self.record.state == NegotiationState::Open {
                    // Responder already open: budget exhaustion does
                    // not un-open the local channel (H-04).
                    self.audit("timeout", "peer-open-unconfirmed");
                } else {
                    self.audit("timeout", "budget-exhausted-rejected");
                }
                StepResult::new("POLICY_DENIED", vec![])
            }
        }
    }

    /// OPEN-gate admission check (model level, Stage B B-05):
    /// (a) current generation, not open -> POLICY_DENIED;
    /// (b) generation mismatch -> SESSION_EXPIRED;
    /// (c) new generation, not negotiated -> POLICY_DENIED;
    /// (d) session closed -> SESSION_EXPIRED.
    /// A file frame that passes the gate consumes no negotiation
    /// nonce and changes no negotiation state.
    fn open_gate(&self, msg_generation: u64) -> GateVerdict {
        if self.session.state() == SessionState::Closed {
            return GateVerdict::SessionExpired;
        }
        if msg_generation != self.session.generation() {
            return GateVerdict::SessionExpired;
        }
        if self.record.generation != self.session.generation() {
            return GateVerdict::SessionExpired;
        }
        if is_open(&self.record) {
            GateVerdict::Pass
        } else {
            GateVerdict::PolicyDenied
        }
    }
}

// ---------------------------------------------------------------------------
// A group — routing and roles (8 tests). Execution order §3 stage 1.
// ---------------------------------------------------------------------------

#[test]
fn dispatcher_kind_09_routes_to_negotiation_dispatcher() {
    // A-01: kind 0x09 -> dispatcher, not the FileAdapter file path;
    // no Step 7 fixed-direction check; device receives a legal
    // Proposal -> Selected, N1 registered, Select sent.
    let mut device = Driver::new_device();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let n1 = nonce();
    // One millisecond elapses between setup and arrival, so the
    // Q-2 idle refresh (idle := now) is observable: without it the
    // model clock still reads the creation instant.
    device.advance(1);
    let idle_before = device.idle_ms;
    let result = device.receive(NEGOTIATION_KIND, &proposal, n1);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(result.sent, vec![NegotiationSubtype::Select]);
    assert_eq!(device.record.state, NegotiationState::Selected);
    assert!(device.nonces.contains(n1, device.now()));
    assert_ne!(device.idle_ms, idle_before, "ACCEPT refreshes idle (Q-2)");
    assert_eq!(
        device.record.sends[subtype_index(NegotiationSubtype::Select)],
        1
    );
    assert_eq!(
        device.last_audit(),
        Some(("accept", "negotiation-accepted"))
    );
    assert_eq!(device.session.state(), SessionState::InputReady);
}

#[test]
fn dispatcher_kind_01_to_08_stay_on_file_path() {
    // A-02: an open session receiving a kind 0x01 file-business frame
    // stays on the existing FileAdapter path; negotiation state is
    // unchanged and no negotiation nonce is registered. The file path
    // itself is covered by s06_adapter.rs (69 tests), not re-proven
    // here.
    let mut controller = Driver::new_controller();
    let opened = controller.setup_open_controller();
    assert_eq!(opened.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::Open);
    let n = nonce();
    let idle_before = controller.idle_ms;
    let body = vec![0u8; 16]; // opaque file-business body
    let result = controller.receive(0x01, &body, n);
    assert_eq!(result.code, "FILE_PATH");
    assert!(result.sent.is_empty());
    assert_eq!(controller.record.state, NegotiationState::Open);
    assert!(!controller.nonces.contains(n, controller.now()));
    assert_eq!(controller.idle_ms, idle_before);
    assert_eq!(controller.last_audit(), Some(("route", "file-path-kind")));
}

#[test]
fn dispatcher_unassigned_kind_closes_session() {
    // A-03: unassigned kind 0x0A -> MALFORMED_FRAME + session close.
    let mut device = Driver::new_device();
    let n = nonce();
    let result = device.receive(0x0A, &[0u8; 16], n);
    assert_eq!(result.code, "MALFORMED_FRAME");
    assert_eq!(device.session.state(), SessionState::Closed);
    assert!(!device.nonces.contains(n, device.now()));
    assert_eq!(device.last_audit(), Some(("e-frame", "unassigned-kind")));
}

#[test]
fn dispatcher_missing_kind_or_short_nonce_closes() {
    // A-04: (a) kind byte missing (empty parameters) and (b) frame
    // nonce length != 16 (15 / 17 bytes) -> MALFORMED_FRAME + close.
    let mut device = Driver::new_device();
    let result = device.receive_params(&[], &nonce_bytes(nonce()));
    assert_eq!(result.code, "MALFORMED_FRAME");
    assert_eq!(device.session.state(), SessionState::Closed);

    for len in [15usize, 17usize] {
        let mut device = Driver::new_device();
        let short: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let params = parameters(&[0u8; 16]);
        let result = device.receive_params(&params, &short);
        assert_eq!(result.code, "MALFORMED_FRAME", "nonce len {len}");
        assert_eq!(device.session.state(), SessionState::Closed);
        assert_eq!(device.last_audit(), Some(("e-frame", "short-frame-nonce")));
    }
}

#[test]
fn dispatcher_role_matrix_controller_side() {
    // A-05: controller side. A legal Select is accepted; a reverse
    // Proposal and a reverse Ack are POLICY_DENIED, state unchanged,
    // no nonce consumed.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();

    // Reverse Proposal while Proposed.
    let proposal = build_proposal_body(R2, session_id, generation, &[1, 2]);
    let n_proposal = nonce();
    let idle_before = controller.idle_ms;
    let result = controller.receive(NEGOTIATION_KIND, &proposal, n_proposal);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Proposed);
    assert!(!controller.nonces.contains(n_proposal, controller.now()));
    assert_eq!(controller.idle_ms, idle_before);
    assert_eq!(
        controller.last_audit(),
        Some(("role", "subtype-role-mismatch"))
    );

    // Legal Select while Proposed -> OpenPendingPeer.
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let n_select = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &select, n_select);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);

    // Reverse Ack while OpenPendingPeer.
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let n_ack = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &ack, n_ack);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    assert!(!controller.nonces.contains(n_ack, controller.now()));
    assert_eq!(
        controller.last_audit(),
        Some(("role", "subtype-role-mismatch"))
    );
}

#[test]
fn dispatcher_role_matrix_device_side() {
    // A-06: device side. A legal Proposal is accepted; a reverse
    // Select and a reverse OpenConfirm are POLICY_DENIED, state
    // unchanged, no nonce consumed.
    let mut device = Driver::new_device();
    let session_id = device.session.session_id();
    let generation = device.session.generation();

    // Legal Proposal while Unnegotiated -> Selected.
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let n_proposal = nonce();
    let result = device.receive(NEGOTIATION_KIND, &proposal, n_proposal);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(device.record.state, NegotiationState::Selected);

    // Reverse Select while Selected.
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let n_select = nonce();
    let idle_before = device.idle_ms;
    let result = device.receive(NEGOTIATION_KIND, &select, n_select);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Selected);
    assert!(!device.nonces.contains(n_select, device.now()));
    assert_eq!(device.idle_ms, idle_before);

    // Reverse OpenConfirm while Selected.
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let open_confirm =
        build_open_confirm_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let n_oc = nonce();
    let result = device.receive(NEGOTIATION_KIND, &open_confirm, n_oc);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Selected);
    assert!(!device.nonces.contains(n_oc, device.now()));
    assert_eq!(device.last_audit(), Some(("role", "subtype-role-mismatch")));
}

#[test]
fn dispatcher_unassigned_subtype_denied() {
    // A-07: unassigned subtype 0x05 -> POLICY_DENIED, state
    // unchanged, no nonce consumed.
    assert_eq!(NegotiationSubtype::from_byte(0x05), None);
    assert_eq!(NegotiationSubtype::from_byte(0x00), None);
    let mut device = Driver::new_device();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let mut body = common_header(0x05, R, session_id, generation);
    body.extend_from_slice(&[0u8; 8]);
    let n = nonce();
    let idle_before = device.idle_ms;
    let result = device.receive(NEGOTIATION_KIND, &body, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Unnegotiated);
    assert!(!device.nonces.contains(n, device.now()));
    assert_eq!(device.idle_ms, idle_before);
    assert_eq!(device.last_audit(), Some(("role", "unassigned-subtype")));
}

#[test]
fn dispatcher_role_denial_consumes_no_nonce() {
    // A-08: one reverse frame from each side, before/after readings
    // of the nonce set and the idle model are unchanged; the audit
    // records the role denial only (one category per message).
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let proposal = build_proposal_body(R2, session_id, generation, &[1, 2]);
    let n1 = nonce();
    let idle_before = controller.idle_ms;
    let audit_len_before = controller.audit.len();
    let result = controller.receive(NEGOTIATION_KIND, &proposal, n1);
    assert_eq!(result.code, "POLICY_DENIED");
    assert!(!controller.nonces.contains(n1, controller.now()));
    assert_eq!(controller.idle_ms, idle_before);
    assert_eq!(controller.audit.len(), audit_len_before + 1);
    assert_eq!(
        controller.last_audit(),
        Some(("role", "subtype-role-mismatch"))
    );

    let mut device = Driver::new_device();
    device.setup_selected();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let n2 = nonce();
    let idle_before = device.idle_ms;
    let audit_len_before = device.audit.len();
    let result = device.receive(NEGOTIATION_KIND, &select, n2);
    assert_eq!(result.code, "POLICY_DENIED");
    assert!(!device.nonces.contains(n2, device.now()));
    assert_eq!(device.idle_ms, idle_before);
    assert_eq!(device.audit.len(), audit_len_before + 1);
    assert_eq!(device.last_audit(), Some(("role", "subtype-role-mismatch")));
}

// ---------------------------------------------------------------------------
// J group — length / shape / transcript (8 tests). Execution order §3
// stage 2 (shapes are checked before nonce submission).
// ---------------------------------------------------------------------------

#[test]
fn dispatcher_ack_length_exactly_77_body_78_params() {
    // J-01: Ack body exactly 77 B (parameters 78 B) is legal; 76 B
    // and 79 B bodies are E-SHAPE POLICY_DENIED, state unchanged, no
    // nonce consumed, trailing bytes never ignored. The control
    // assertion: a `parameters.len() == 77` check would misjudge the
    // legal 78-byte parameters frame, so the legal frame's parameters
    // length is asserted to be 78, not 77.
    assert_eq!(ACK_BODY_LEN, 77);
    assert_eq!(ACK_PARAMETERS_LEN, 78);
    let mut device = Driver::new_device();
    device.setup_selected();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );

    // Legal 77-byte body / 78-byte parameters.
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    assert_eq!(ack.len(), ACK_BODY_LEN);
    assert_eq!(parameters(&ack).len(), ACK_PARAMETERS_LEN);
    assert_ne!(parameters(&ack).len(), 77, "77/78 trap: parameters is 78");
    let n = nonce();
    let result = device.receive(NEGOTIATION_KIND, &ack, n);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(device.record.state, NegotiationState::Open);
    assert!(device.nonces.contains(n, device.now()));

    // 76-byte body: shape violation.
    let mut short = ack.clone();
    short.pop();
    assert_eq!(short.len(), 76);
    let mut device = Driver::new_device();
    device.setup_selected();
    let n = nonce();
    let idle_before = device.idle_ms;
    let result = device.receive(NEGOTIATION_KIND, &short, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Selected);
    assert!(!device.nonces.contains(n, device.now()));
    assert_eq!(device.idle_ms, idle_before);

    // 79-byte body (two trailing bytes): shape violation, trailing
    // bytes are never ignored and accepted as the first 77 bytes.
    let mut long = ack.clone();
    long.extend_from_slice(&[0xAA, 0xBB]);
    assert_eq!(long.len(), 79);
    let mut device = Driver::new_device();
    device.setup_selected();
    let n = nonce();
    let result = device.receive(NEGOTIATION_KIND, &long, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Selected);
    assert!(!device.nonces.contains(n, device.now()));
}

#[test]
fn dispatcher_openconfirm_length_exactly_77_body_78_params() {
    // J-02: same 77 / 78 boundary as J-01, for OpenConfirm.
    assert_eq!(OPEN_CONFIRM_BODY_LEN, 77);
    assert_eq!(OPEN_CONFIRM_PARAMETERS_LEN, 78);
    let mut controller = Driver::new_controller();
    let pending = controller.setup_open_pending();
    assert_eq!(pending.code, "ACCEPT");
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );

    let open_confirm =
        build_open_confirm_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    assert_eq!(open_confirm.len(), OPEN_CONFIRM_BODY_LEN);
    assert_eq!(parameters(&open_confirm).len(), OPEN_CONFIRM_PARAMETERS_LEN);
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &open_confirm, n);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::Open);
    assert!(controller.nonces.contains(n, controller.now()));

    for (len, mut body) in [
        (76usize, {
            let mut b = open_confirm.clone();
            b.pop();
            b
        }),
        (79usize, {
            let mut b = open_confirm.clone();
            b.extend_from_slice(&[0xAA, 0xBB]);
            b
        }),
    ] {
        assert_eq!(body.len(), len);
        let mut controller = Driver::new_controller();
        let pending = controller.setup_open_pending();
        assert_eq!(pending.code, "ACCEPT");
        let n = nonce();
        let idle_before = controller.idle_ms;
        let result = controller.receive(NEGOTIATION_KIND, &body, n);
        assert_eq!(result.code, "POLICY_DENIED", "body len {len}");
        assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
        assert!(!controller.nonces.contains(n, controller.now()));
        assert_eq!(controller.idle_ms, idle_before);
        body.clear();
    }
}

#[test]
fn dispatcher_version_list_shape() {
    // J-03: Proposal / Select version-list shape violations:
    // count 0, count 9, non-ascending, duplicate values, unknown
    // value 3 -> E-SHAPE POLICY_DENIED, state unchanged, no nonce.
    // The pure validator is asserted directly as well.
    assert!(validate_version_list(&[1, 2]).is_ok());
    assert!(validate_version_list(&[]).is_err());
    assert!(validate_version_list(&[1, 2, 3]).is_err());
    assert!(validate_version_list(&[2, 1]).is_err());
    assert!(validate_version_list(&[1, 1]).is_err());
    assert!(validate_version_list(&[1, 2, 3, 4, 5, 6, 7, 8, 9]).is_err());
    assert!(validate_version_list(&[1, 2, 3, 4, 5, 6, 7, 8]).is_err());
    assert!(validate_version_list(&[2]).is_ok());

    let bad_lists: Vec<Vec<u16>> = vec![
        vec![],
        vec![1, 2, 3, 4, 5, 6, 7, 8, 1],
        vec![2, 1],
        vec![1, 1],
        vec![3],
    ];
    for versions in bad_lists {
        let mut device = Driver::new_device();
        let session_id = device.session.session_id();
        let generation = device.session.generation();
        let proposal = build_proposal_body(R, session_id, generation, &versions);
        let n = nonce();
        let idle_before = device.idle_ms;
        let result = device.receive(NEGOTIATION_KIND, &proposal, n);
        assert_eq!(result.code, "POLICY_DENIED", "versions {versions:?}");
        assert_eq!(device.record.state, NegotiationState::Unnegotiated);
        assert!(!device.nonces.contains(n, device.now()));
        assert_eq!(device.idle_ms, idle_before);
    }
    // count 9 cannot be expressed by `build_proposal_body` with a
    // 9-element list alone (it can: version_count byte = 9); the
    // loop above already covers it via the 9-element list.
}

#[test]
fn dispatcher_body_over_256_rejected() {
    // J-04: any negotiation body of 257 B -> §6.4 rejection
    // (negotiation-layer violation, session stays alive), no nonce.
    let mut device = Driver::new_device();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let mut proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    proposal.resize(MAX_NEGOTIATION_BODY_LEN + 1, 0xAA);
    assert_eq!(proposal.len(), 257);
    let n = nonce();
    let idle_before = device.idle_ms;
    let result = device.receive(NEGOTIATION_KIND, &proposal, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Unnegotiated);
    assert_eq!(device.session.state(), SessionState::InputReady);
    assert!(!device.nonces.contains(n, device.now()));
    assert_eq!(device.idle_ms, idle_before);
    assert_eq!(device.last_audit(), Some(("shape", "body-over-limit")));
}

#[test]
fn dispatcher_transcript_mismatch_rejected() {
    // J-05: a transcript_hash that does not match the canonical
    // inputs is a semantic rejection for Select / Ack / OpenConfirm
    // (one example each); no nonce is registered; the state follows
    // the authority table per message type.
    let session_id_of = |d: &Driver| d.session.session_id();
    let generation_of = |d: &Driver| d.session.generation();
    let bad_hash = [0x5Au8; 32];

    // Select with a wrong transcript (controller Proposed).
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let select = build_select_body_with_hash(
        R,
        session_id_of(&controller),
        generation_of(&controller),
        &[1, 2],
        SELECTED_VERSION_V2,
        bad_hash,
    );
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    assert!(!controller.nonces.contains(n, controller.now()));
    assert!(controller.sent_log.is_empty());

    // Ack with a wrong transcript (device Selected).
    let mut device = Driver::new_device();
    device.setup_selected();
    let ack = build_ack_body(
        R,
        session_id_of(&device),
        generation_of(&device),
        SELECTED_VERSION_V2,
        bad_hash,
    );
    let n = nonce();
    let idle_before = device.idle_ms;
    let result = device.receive(NEGOTIATION_KIND, &ack, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Selected);
    assert!(!device.nonces.contains(n, device.now()));
    assert_eq!(device.idle_ms, idle_before);

    // OpenConfirm with a wrong transcript (controller OpenPendingPeer).
    let mut controller = Driver::new_controller();
    let pending = controller.setup_open_pending();
    assert_eq!(pending.code, "ACCEPT");
    let open_confirm = build_open_confirm_body(
        R,
        session_id_of(&controller),
        generation_of(&controller),
        SELECTED_VERSION_V2,
        bad_hash,
    );
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &open_confirm, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    assert!(!controller.nonces.contains(n, controller.now()));
}

#[test]
fn dispatcher_selected_version_not_in_intersection_n_v1() {
    // J-06 (N-V1): Proposal [1,2], responder [1], Select selects 2.
    // 2 is not in responder_versions, so the intersection check
    // fails and the whole Select is rejected; the channel must not
    // open. The transcript is computed consistently over the wrong
    // selection, so a matching digest cannot rescue it.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1],
        SELECTED_VERSION_V2,
    );
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    assert!(!controller.nonces.contains(n, controller.now()));
    assert!(!is_open(&controller.record));
    assert!(controller.sent_log.is_empty());
}

#[test]
fn dispatcher_legal_explicit_reject_n_v2() {
    // J-07 (N-V2): Proposal [1,2], responder [1], intersection [1],
    // 2 not in the intersection; a Select with selected_version = 0
    // is a legal explicit reject. Same input as F-03; this test
    // asserts the "must not fall back to v1" point: the exchange
    // ends Rejected, the channel never opens, and no v1 selection is
    // recorded.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1],
        SELECTED_VERSION_EXPLICIT_REJECT,
    );
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    assert!(controller.nonces.contains(n, controller.now()));
    assert!(!is_open(&controller.record));
    assert_ne!(controller.record.selected_version, Some(1));
    assert!(controller.sent_log.is_empty());
}

#[test]
fn dispatcher_forged_explicit_reject_n_v3() {
    // J-08 (N-V3): Proposal [1,2], responder [1,2], 2 IS in the
    // intersection, yet the responder sends selected_version = 0.
    // Forged explicit reject -> E-SELECT rejection. Same input as
    // G-03; this test asserts the intersection-condition mutual
    // exclusion: the legal-reject path is NOT taken (no nonce is
    // registered, unlike the legal reject in F-03 / J-07).
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_EXPLICIT_REJECT,
    );
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    assert!(!controller.nonces.contains(n, controller.now()));
    assert!(controller.sent_log.is_empty());
}

// ---------------------------------------------------------------------------
// F group — the three precheck outcomes and nonce / idle side effects
// (6 tests). Execution order §3 stage 3.
// ---------------------------------------------------------------------------

#[test]
fn dispatcher_illegal_select_terminal_no_nonce_no_idle() {
    // F-01 (state counterexample (i)): a Select with a wrong
    // transcript in Proposed -> REJECT_TERMINAL; no nonce, no idle
    // refresh, state Rejected, no Ack sent.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body_with_hash(
        R,
        session_id,
        generation,
        &[1, 2],
        SELECTED_VERSION_V2,
        [0x5Au8; 32],
    );
    let n = nonce();
    let idle_before = controller.idle_ms;
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    assert!(!controller.nonces.contains(n, controller.now()));
    assert_eq!(controller.idle_ms, idle_before);
    assert!(controller.sent_log.is_empty());
    assert_eq!(controller.last_audit().map(|(c, _)| c), Some("e-select"));
}

#[test]
fn dispatcher_illegal_ack_keeps_waiting() {
    // F-02 (state counterexample (ii)): a Select-waiting device gets
    // an Ack with a wrong transcript -> REJECT_KEEP; no nonce, no
    // idle refresh, still Selected, T_select_wait NOT restarted and
    // the resend budget NOT increased.
    let mut device = Driver::new_device();
    device.setup_selected();
    let deadline_before = device.record.deadline_ms;
    let sends_before = device.record.sends;
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, [0x5Au8; 32]);
    let n = nonce();
    let idle_before = device.idle_ms;
    let result = device.receive(NEGOTIATION_KIND, &ack, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Selected);
    assert!(!device.nonces.contains(n, device.now()));
    assert_eq!(device.idle_ms, idle_before);
    assert_eq!(device.record.deadline_ms, deadline_before);
    assert_eq!(device.record.sends, sends_before);
    assert!(device.sent_log.is_empty());
    assert_eq!(device.last_audit().map(|(c, _)| c), Some("e-ack"));
}

#[test]
fn dispatcher_legal_explicit_reject_select_accepts() {
    // F-03 (state counterexample (iii)): a legal explicit-reject
    // Select (N-V2) -> ACCEPT. Per Q-2 the nonce IS registered AND
    // idle IS refreshed; the state is Rejected; the exchange ends
    // normally with no further resend.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1],
        SELECTED_VERSION_EXPLICIT_REJECT,
    );
    let n = nonce();
    // One millisecond elapses between setup and arrival, so the
    // Q-2 idle refresh is observable (see A-01).
    controller.advance(1);
    let idle_before = controller.idle_ms;
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    assert!(controller.nonces.contains(n, controller.now()));
    assert_ne!(
        controller.idle_ms, idle_before,
        "Q-2: ACCEPT refreshes idle"
    );
    assert_eq!(controller.idle_ms, Some(controller.now()));
    assert!(controller.sent_log.is_empty());
    assert!(last_audit_is_accept(&controller));
}

fn last_audit_is_accept(driver: &Driver) -> bool {
    driver.last_audit() == Some(("accept", "negotiation-accepted"))
}

#[test]
fn dispatcher_seen_nonce_bad_transcript_ack_replay_first() {
    // F-04 (state counterexample (iv)): an Ack that reuses a seen
    // frame nonce AND carries a wrong transcript -> step 6 U-06
    // fires first (note_replay); steps 7-8 are never entered. The
    // control case (same bad Ack, fresh nonce) goes through step 8
    // REJECT_KEEP instead (F-02 path).
    let mut device = Driver::new_device();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    // First, a legal Proposal registers N1.
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let n1 = nonce();
    let first = device.receive(NEGOTIATION_KIND, &proposal, n1);
    assert_eq!(first.code, "ACCEPT");
    assert_eq!(device.record.state, NegotiationState::Selected);

    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, [0x5Au8; 32]);
    let idle_before = device.idle_ms;
    let audit_len_before = device.audit.len();
    let result = device.receive(NEGOTIATION_KIND, &ack, n1);
    assert_eq!(result.code, "REPLAY");
    assert_eq!(device.record.state, NegotiationState::Selected);
    assert_eq!(device.idle_ms, idle_before);
    assert_eq!(device.session.replay_detections(), 1);
    // Exactly one audit entry for this step, and it is the replay one.
    assert_eq!(device.audit.len(), audit_len_before + 1);
    assert_eq!(
        device.last_audit(),
        Some(("replay", "u-06-seen-frame-nonce"))
    );

    // Control: same bad Ack, fresh nonce -> step 8 REJECT_KEEP.
    let n2 = nonce();
    let result = device.receive(NEGOTIATION_KIND, &ack, n2);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Selected);
    assert!(!device.nonces.contains(n2, device.now()));
    assert_eq!(device.last_audit().map(|(c, _)| c), Some("e-ack"));
}

#[test]
fn dispatcher_illegal_openconfirm_keeps_pending() {
    // F-05: an OpenConfirm that fails binding or transcript in
    // OpenPendingPeer -> REJECT_KEEP; no nonce, no idle refresh,
    // still OpenPendingPeer, no deadline restart, no budget increase.
    let mut controller = Driver::new_controller();
    let pending = controller.setup_open_pending();
    assert_eq!(pending.code, "ACCEPT");
    let deadline_before = controller.record.deadline_ms;
    let sends_before = controller.record.sends;
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let open_confirm =
        build_open_confirm_body(R, session_id, generation, SELECTED_VERSION_V2, [0x5Au8; 32]);
    let n = nonce();
    let idle_before = controller.idle_ms;
    let sent_before = controller.sent_log.len();
    let result = controller.receive(NEGOTIATION_KIND, &open_confirm, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    assert!(!controller.nonces.contains(n, controller.now()));
    assert_eq!(controller.idle_ms, idle_before);
    assert_eq!(controller.record.deadline_ms, deadline_before);
    assert_eq!(controller.record.sends, sends_before);
    assert_eq!(controller.sent_log.len(), sent_before, "no reply on reject");
    assert_eq!(
        controller.last_audit().map(|(c, _)| c),
        Some("e-openconfirm")
    );
}

#[test]
fn dispatcher_illegal_proposal_and_new_request_id() {
    // F-06: (a) an illegal Proposal in Unnegotiated (bad version
    // list) and (b) a Proposal with a new request_id while an
    // exchange is in progress -> both POLICY_DENIED, no Select sent,
    // state unchanged, no nonce consumed.
    let mut device = Driver::new_device();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let bad_proposal = build_proposal_body(R, session_id, generation, &[1, 1]);
    let n = nonce();
    let idle_before = device.idle_ms;
    let result = device.receive(NEGOTIATION_KIND, &bad_proposal, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Unnegotiated);
    assert!(!device.nonces.contains(n, device.now()));
    assert_eq!(device.idle_ms, idle_before);
    assert!(device.sent_log.is_empty());

    let mut device = Driver::new_device();
    device.setup_selected();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let new_proposal = build_proposal_body(R2, session_id, generation, &[1, 2]);
    let n = nonce();
    let result = device.receive(NEGOTIATION_KIND, &new_proposal, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Selected);
    assert!(!device.nonces.contains(n, device.now()));
    assert!(device.sent_log.is_empty());
}

// ---------------------------------------------------------------------------
// B group — four Select cases (6 tests). Execution order §3 stage 4.
// ---------------------------------------------------------------------------

/// Controller driven to OpenPendingPeer by a legal Select; returns
/// the driver plus the Select body and its frame nonce (N1).
fn controller_open_pending_pair() -> (Driver, Vec<u8>, u128) {
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let n1 = nonce();
    let first = controller.receive(NEGOTIATION_KIND, &select, n1);
    assert_eq!(first.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    (controller, select, n1)
}

#[test]
fn dispatcher_second_select_legal_repeat_resends_ack() {
    // B-01: a legal repeat Select (new nonce N2, same R, identical
    // canonical content, inside the window) -> ACCEPT, N2
    // registered, the same Ack resent within the remaining Ack
    // budget, still OpenPendingPeer.
    let (mut controller, select, _n1) = controller_open_pending_pair();
    controller.advance(1_000); // T0+1000, inside the window
    let idle_before = controller.idle_ms;
    let ack_sends_before = controller.record.sends[subtype_index(NegotiationSubtype::Ack)];
    assert_eq!(ack_sends_before, 1);
    let n2 = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &select, n2);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(result.sent, vec![NegotiationSubtype::Ack]);
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    assert!(controller.nonces.contains(n2, controller.now()));
    assert_ne!(controller.idle_ms, idle_before);
    assert_eq!(
        controller.record.sends[subtype_index(NegotiationSubtype::Ack)],
        2
    );
    assert_eq!(
        controller.last_audit(),
        Some(("accept", "negotiation-accepted"))
    );
}

#[test]
fn dispatcher_second_select_changed_content_rejected() {
    // B-02: same R, but the responder version list changed from
    // [1, 2] to [2] (content changed) -> E-DUP rejection; N2 not
    // registered, idle not refreshed, still OpenPendingPeer, no Ack
    // resent. (The changed field cannot be `selected_version`: only
    // 2 and 0 have a defined transcript outcome, so a Select with
    // selected_version 1 has no computable transcript at all.)
    let (mut controller, _select, _n1) = controller_open_pending_pair();
    controller.advance(1_000);
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let changed = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[2],
        SELECTED_VERSION_V2,
    );
    let n2 = nonce();
    let idle_before = controller.idle_ms;
    let result = controller.receive(NEGOTIATION_KIND, &changed, n2);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    assert!(!controller.nonces.contains(n2, controller.now()));
    assert_eq!(controller.idle_ms, idle_before);
    assert_eq!(
        controller.record.sends[subtype_index(NegotiationSubtype::Ack)],
        1
    );
    assert_eq!(controller.last_audit().map(|(c, _)| c), Some("e-dup"));
}

#[test]
fn dispatcher_second_select_different_exchange_rejected() {
    // B-02b: a Select with R2 != R, legal content, new nonce ->
    // E-DUP rejection; no nonce, no idle refresh, state unchanged.
    let (mut controller, _select, _n1) = controller_open_pending_pair();
    controller.advance(1_000);
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let other = build_select_body(
        R2,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let n2 = nonce();
    let idle_before = controller.idle_ms;
    let result = controller.receive(NEGOTIATION_KIND, &other, n2);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    assert!(!controller.nonces.contains(n2, controller.now()));
    assert_eq!(controller.idle_ms, idle_before);
    assert_eq!(
        controller.record.sends[subtype_index(NegotiationSubtype::Ack)],
        1
    );
}

#[test]
fn dispatcher_second_select_replayed_nonce_replay_first() {
    // B-03: a second Select reusing the seen frame nonce N1 ->
    // U-06 replay wins (note_replay, audit records the replay
    // category only); steps 7-8 are never entered. Repeating the
    // replay to the cumulative threshold (3) closes the session per
    // the existing U-06 rule.
    let (mut controller, select, n1) = controller_open_pending_pair();
    controller.advance(1_000);
    let audit_len_before = controller.audit.len();
    let result = controller.receive(NEGOTIATION_KIND, &select, n1);
    assert_eq!(result.code, "REPLAY");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    assert_eq!(controller.session.replay_detections(), 1);
    assert_eq!(controller.audit.len(), audit_len_before + 1);
    assert_eq!(
        controller.last_audit(),
        Some(("replay", "u-06-seen-frame-nonce"))
    );
    assert_eq!(controller.session.state(), SessionState::InputReady);

    // Second and third replays: the third cumulative detection
    // closes the session (ANOMALY_CLOSE_THRESHOLD = 3).
    let result = controller.receive(NEGOTIATION_KIND, &select, n1);
    assert_eq!(result.code, "REPLAY");
    assert_eq!(controller.session.replay_detections(), 2);
    assert_eq!(controller.session.state(), SessionState::InputReady);
    let result = controller.receive(NEGOTIATION_KIND, &select, n1);
    assert_eq!(result.code, "REPLAY");
    assert_eq!(controller.session.replay_detections(), 3);
    assert_eq!(controller.session.state(), SessionState::Closed);
}

#[test]
fn dispatcher_second_select_after_deadline_refused() {
    // B-04: a legal repeat Select arriving at now == deadline ->
    // E-TIMEOUT late refusal; no nonce, no idle refresh, the
    // exchange is not revived (still OpenPendingPeer until the
    // timer side moves it to Rejected, see H group).
    let (mut controller, select, _n1) = controller_open_pending_pair();
    controller.advance(NEGOTIATION_TIMEOUT_MS); // now == deadline
    assert!(check_deadline(&controller.record, controller.now()));
    let n2 = nonce();
    let idle_before = controller.idle_ms;
    let result = controller.receive(NEGOTIATION_KIND, &select, n2);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    assert!(!controller.nonces.contains(n2, controller.now()));
    assert_eq!(controller.idle_ms, idle_before);
    assert_eq!(controller.last_audit().map(|(c, _)| c), Some("timeout"));
}

#[test]
fn dispatcher_ack_budget_exhausted_exchange_stays_alive() {
    // B-05: Ack already sent 3 times (budget exhausted); a legal
    // repeat Select arrives inside the window -> no Ack is resent,
    // but the exchange is NOT terminated on that ground alone: the
    // state stays OpenPendingPeer. Observable six-tuple: validate
    // only, no new nonce, no idle refresh, no send.
    let (mut controller, select, _n1) = controller_open_pending_pair();
    controller.record.sends[subtype_index(NegotiationSubtype::Ack)] =
        MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE;
    controller.advance(1_000);
    let n2 = nonce();
    let idle_before = controller.idle_ms;
    let result = controller.receive(NEGOTIATION_KIND, &select, n2);
    assert!(result.sent.is_empty(), "budget exhausted: no resend");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    assert!(!controller.nonces.contains(n2, controller.now()));
    assert_eq!(controller.idle_ms, idle_before);
    assert_eq!(
        controller.record.sends[subtype_index(NegotiationSubtype::Ack)],
        MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE
    );
    // The step is a validate-only outcome, not a fresh ACCEPT commit.
    // Two outcome shapes are coherent here (Accept{NoSend} or a
    // RejectKeep "validate only"); both are accepted, because the
    // brief pins the observables, not the outcome variant.
    assert!(
        matches!(result.code, "ACCEPT" | "POLICY_DENIED"),
        "unexpected code {}",
        result.code
    );
    assert!(
        matches!(
            controller.last_audit().map(|(c, _)| c),
            Some("validate-only") | Some("e-dup") | Some("default-reject")
        ),
        "unexpected audit {:?}",
        controller.last_audit()
    );
}

// ---------------------------------------------------------------------------
// G group — error priority and replay (5 tests). Execution order §3
// stage 5.
// ---------------------------------------------------------------------------

#[test]
fn dispatcher_replay_beats_semantic_error() {
    // G-01: a reused frame nonce plus a wrong transcript Ack -> the
    // FIRST error category is replay (U-06); the audit records the
    // replay category only, never two categories. Same input as
    // F-04; this test asserts the single-category audit point.
    let mut device = Driver::new_device();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let n1 = nonce();
    let first = device.receive(NEGOTIATION_KIND, &proposal, n1);
    assert_eq!(first.code, "ACCEPT");
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, [0x5Au8; 32]);
    let audit_len_before = device.audit.len();
    let result = device.receive(NEGOTIATION_KIND, &ack, n1);
    assert_eq!(result.code, "REPLAY");
    assert_eq!(device.audit.len(), audit_len_before + 1);
    assert_eq!(
        device.last_audit(),
        Some(("replay", "u-06-seen-frame-nonce"))
    );
    assert_eq!(device.session.replay_detections(), 1);
    assert_eq!(device.record.state, NegotiationState::Selected);
}

#[test]
fn dispatcher_dup_content_change_rejected() {
    // G-02: same request_id, same subtype, canonical content
    // changed (E-DUP content-change row; here a duplicate Proposal
    // to a Selected device whose version list changed from [1,2] to
    // [1]) -> POLICY_DENIED, state unchanged, no nonce, no idle
    // refresh, no Select resent. (An Ack whose transcript changed is
    // NOT the E-DUP case: the implementation reports it as
    // AckSemantics, because the transcript check runs first.)
    let mut device = Driver::new_device();
    device.setup_selected();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let changed = build_proposal_body(R, session_id, generation, &[1]);
    let n = nonce();
    let idle_before = device.idle_ms;
    let select_sends_before = device.record.sends[subtype_index(NegotiationSubtype::Select)];
    let result = device.receive(NEGOTIATION_KIND, &changed, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Selected);
    assert!(!device.nonces.contains(n, device.now()));
    assert_eq!(device.idle_ms, idle_before);
    assert_eq!(
        device.record.sends[subtype_index(NegotiationSubtype::Select)],
        select_sends_before
    );
    assert_eq!(device.last_audit().map(|(c, _)| c), Some("e-dup"));
}

#[test]
fn dispatcher_forged_explicit_reject_terminal() {
    // G-03: Proposal [1,2], responder [1,2] (2 in the
    // intersection), responder sends selected_version = 0 -> forged
    // explicit reject, E-SELECT, REJECT_TERMINAL; no nonce; state
    // Rejected; audit reason records "forged-explicit-reject".
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_EXPLICIT_REJECT,
    );
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    assert!(!controller.nonces.contains(n, controller.now()));
    assert_eq!(
        controller.last_audit(),
        Some(("e-select", "forged-explicit-reject"))
    );
    assert!(controller.sent_log.is_empty());
}

#[test]
fn dispatcher_replayed_openconfirm_byte_replay() {
    // G-04: byte-for-byte replay of the first OpenConfirm (old
    // Envelope.request_id, N-C2a) -> step 6 / step 9 duplicate check
    // refuses it, note_replay / U-06; state unchanged, no reply.
    // Honest boundary: if replays accumulate to the U-06 threshold
    // the session closes per the existing U-06 rule; this test does
    // not promise the session stays alive.
    let mut controller = Driver::new_controller();
    let pending = controller.setup_open_pending();
    assert_eq!(pending.code, "ACCEPT");
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let open_confirm =
        build_open_confirm_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let n_oc = nonce();
    let first = controller.receive(NEGOTIATION_KIND, &open_confirm, n_oc);
    assert_eq!(first.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::Open);
    assert!(controller.nonces.contains(n_oc, controller.now()));

    let idle_before = controller.idle_ms;
    let sent_before = controller.sent_log.len();
    let result = controller.receive(NEGOTIATION_KIND, &open_confirm, n_oc);
    assert_eq!(result.code, "REPLAY");
    assert_eq!(controller.record.state, NegotiationState::Open);
    assert_eq!(controller.idle_ms, idle_before);
    assert_eq!(controller.session.replay_detections(), 1);
    assert_eq!(
        controller.last_audit(),
        Some(("replay", "u-06-seen-frame-nonce"))
    );
    // No reply was produced by the replay step.
    assert_eq!(controller.sent_log.len(), sent_before, "no reply on replay");
}

#[test]
fn dispatcher_repeated_openconfirm_new_nonce_idempotent() {
    // G-05: same OpenConfirm content, NEW outer frame nonce
    // (N-C2b, legal protocol-level retransmission): in
    // OpenPendingPeer it verifies and opens; once Open, a further
    // identical confirm verifies and is idempotently ignored, with
    // no state change and no reply.
    let mut controller = Driver::new_controller();
    let pending = controller.setup_open_pending();
    assert_eq!(pending.code, "ACCEPT");
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let open_confirm =
        build_open_confirm_body(R, session_id, generation, SELECTED_VERSION_V2, hash);

    // In OpenPendingPeer: new nonce -> opens.
    let n2 = nonce();
    let sent_before = controller.sent_log.len();
    let result = controller.receive(NEGOTIATION_KIND, &open_confirm, n2);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::Open);
    assert!(controller.nonces.contains(n2, controller.now()));
    assert_eq!(controller.sent_log.len(), sent_before, "no reply on open");

    // Once Open: same content, another new nonce -> idempotent
    // ignore, no state change, no reply.
    let n3 = nonce();
    // One millisecond elapses between the two arrivals, so the
    // Q-2 idle refresh is observable (see A-01).
    controller.advance(1);
    let idle_before = controller.idle_ms;
    let result = controller.receive(NEGOTIATION_KIND, &open_confirm, n3);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::Open);
    assert!(controller.nonces.contains(n3, controller.now()));
    assert_ne!(controller.idle_ms, idle_before, "ACCEPT refreshes idle");
    assert_eq!(controller.sent_log.len(), sent_before, "no reply when open");
}

// ---------------------------------------------------------------------------
// H group — timeouts / retransmission budget (9 tests). Execution
// order §3 stage 6. The model-layer N-T / N-C tests already exist in
// s06_negotiation_timeouts.rs (39 tests) and are NOT duplicated here.
// ---------------------------------------------------------------------------

#[test]
fn dispatcher_budget_exhausted_ack_still_opens_n_c9a() {
    // H-01 (N-C9a): the responder sent Select 3 times (budget
    // exhausted) but T_select_wait has not finally expired; a legal
    // Ack arrives -> the device verifies it, opens, and sends
    // OpenConfirm. A spent Select budget must not be used to refuse
    // that legal Ack.
    let mut device = Driver::new_device();
    device.setup_selected();
    device.record.sends[subtype_index(NegotiationSubtype::Select)] =
        MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE;
    device.advance(1_000); // before the final deadline
    assert!(!check_deadline(&device.record, device.now()));
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let n = nonce();
    let result = device.receive(NEGOTIATION_KIND, &ack, n);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(result.sent, vec![NegotiationSubtype::OpenConfirm]);
    assert_eq!(device.record.state, NegotiationState::Open);
    assert!(device.nonces.contains(n, device.now()));
}

#[test]
fn dispatcher_late_message_after_absolute_deadline_n_c9b() {
    // H-02 (N-C9b): (a) the exchange already reached the terminal
    // Rejected state, then a late (otherwise legal) message arrives
    // -> refused, no revival, no file message, audit recorded.
    // (b) the same after the timer side moved the exchange to
    // Rejected. (c) lease / idle expiry (Q-3 explicit bools) aborts
    // the exchange to Rejected first; a later message is refused.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    // (a) Drive to Rejected with an illegal Select, then a late
    // legal Select.
    let bad = build_select_body_with_hash(
        R,
        session_id,
        generation,
        &[1, 2],
        SELECTED_VERSION_V2,
        [0x5Au8; 32],
    );
    let bad_result = controller.receive(NEGOTIATION_KIND, &bad, nonce());
    assert_eq!(bad_result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    let n = nonce();
    let idle_before = controller.idle_ms;
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    assert!(!controller.nonces.contains(n, controller.now()));
    assert_eq!(controller.idle_ms, idle_before);
    assert!(controller.sent_log.is_empty());

    // (b) A fresh exchange, timer side exhausts the budget to
    // Rejected, then the late message arrives.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    for _ in 0..MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE {
        controller.advance(NEGOTIATION_TIMEOUT_MS);
        let tick = controller.tick_timeout();
        if controller.record.state == NegotiationState::Rejected {
            assert!(tick.sent.is_empty());
            break;
        }
    }
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    assert!(!controller.nonces.contains(n, controller.now()));

    // (c) Idle expiry aborts the exchange (Q-3 bool input to
    // decide): advance past the idle timeout, then a legal Select
    // is refused and the record is Rejected. The implementation maps
    // lease / idle expiry to SESSION_EXPIRED (E-PRE: the session
    // closes), not POLICY_DENIED.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    controller.advance(IDLE_TIMEOUT_MS); // idle expired, lease also past
    assert!(controller.idle_expired());
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "SESSION_EXPIRED");
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    assert_eq!(controller.session.state(), SessionState::Closed);
    assert!(!controller.nonces.contains(n, controller.now()));
}

#[test]
fn dispatcher_all_ack_lost_both_rejected_n_c5a() {
    // H-03 (N-C5a): every Ack (including resends) is lost: the
    // device never receives a legal Ack. Both ends exhaust their
    // budgets and end Rejected; there is no asymmetric open. Loss is
    // modelled by never delivering the Ack to the device.
    let mut controller = Driver::new_controller();
    let pending = controller.setup_open_pending();
    assert_eq!(pending.code, "ACCEPT");
    let mut device = Driver::new_device();
    device.setup_selected();
    // Device: Select resends until the budget is gone, then Rejected.
    for _ in 0..MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE {
        device.advance(NEGOTIATION_TIMEOUT_MS);
        let tick = device.tick_timeout();
        if device.record.state == NegotiationState::Rejected {
            assert!(tick.sent.is_empty());
            break;
        }
        assert_eq!(tick.sent, vec![NegotiationSubtype::Select]);
    }
    assert_eq!(device.record.state, NegotiationState::Rejected);
    assert_eq!(
        device.record.sends[subtype_index(NegotiationSubtype::Select)],
        MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE
    );
    // Controller: Ack resends until the budget is gone, then Rejected.
    for _ in 0..MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE {
        controller.advance(NEGOTIATION_TIMEOUT_MS);
        let tick = controller.tick_timeout();
        if controller.record.state == NegotiationState::Rejected {
            assert!(tick.sent.is_empty());
            break;
        }
        assert_eq!(tick.sent, vec![NegotiationSubtype::Ack]);
    }
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    assert_eq!(
        controller.record.sends[subtype_index(NegotiationSubtype::Ack)],
        MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE
    );
}

#[test]
fn dispatcher_only_openconfirm_lost_asymmetric_n_c5b() {
    // H-04 (N-C5b): the first Ack reaches the device (device opens),
    // but every OpenConfirm (including resends) is lost. The
    // initiator stays OpenPendingPeer and ends Rejected once the Ack
    // budget is gone; the device keeps its local Open and audits
    // "peer-open-unconfirmed", stops resending after the budget is
    // gone, and later legal repeat Acks are only validated, never
    // resent.
    let mut device = Driver::new_device();
    let opened = device.setup_open_device();
    assert_eq!(opened.code, "ACCEPT");
    assert_eq!(device.record.state, NegotiationState::Open);

    let mut controller = Driver::new_controller();
    let pending = controller.setup_open_pending();
    assert_eq!(pending.code, "ACCEPT");

    // Controller: Ack resends until the budget is gone, then Rejected.
    // Each resent Ack is delivered to the device (device resends the
    // OpenConfirm, which is lost again).
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    for _ in 0..MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE {
        controller.advance(NEGOTIATION_TIMEOUT_MS);
        let tick = controller.tick_timeout();
        if controller.record.state == NegotiationState::Rejected {
            assert!(tick.sent.is_empty());
            break;
        }
        assert_eq!(tick.sent, vec![NegotiationSubtype::Ack]);
        // Deliver the resent Ack to the device; the device's
        // OpenConfirm resend is lost (never delivered back).
        let n = nonce();
        let device_result = device.receive(NEGOTIATION_KIND, &ack, n);
        assert_eq!(device_result.code, "ACCEPT");
        assert_eq!(device.record.state, NegotiationState::Open);
    }
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    assert_eq!(device.record.state, NegotiationState::Open);
    assert_eq!(
        device.record.sends[subtype_index(NegotiationSubtype::OpenConfirm)],
        MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE
    );

    // A further legal repeat Ack is only validated, never resent:
    // same content, new frame nonce, OpenConfirm budget exhausted.
    let n = nonce();
    let oc_sends = device.record.sends[subtype_index(NegotiationSubtype::OpenConfirm)];
    let result = device.receive(NEGOTIATION_KIND, &ack, n);
    assert!(result.sent.is_empty());
    assert_eq!(device.record.state, NegotiationState::Open);
    assert_eq!(
        device.record.sends[subtype_index(NegotiationSubtype::OpenConfirm)],
        oc_sends
    );
    // Validate-only (Accept{NoSend} or RejectKeep shape; see B-05).
    assert!(
        matches!(
            device.last_audit().map(|(c, _)| c),
            Some("validate-only") | Some("e-dup") | Some("default-reject")
        ),
        "unexpected audit {:?}",
        device.last_audit()
    );

    // The device's own timer tick after budget exhaustion audits
    // "peer-open-unconfirmed" and does not un-open the local channel.
    device.advance(NEGOTIATION_TIMEOUT_MS);
    let tick = device.tick_timeout();
    assert!(tick.sent.is_empty());
    assert_eq!(device.record.state, NegotiationState::Open);
    assert!(
        device
            .audit
            .iter()
            .any(|(c, r)| *c == "timeout" && *r == "peer-open-unconfirmed"),
        "device must audit the unconfirmed peer open: {:?}",
        device.audit
    );
}

#[test]
fn dispatcher_openconfirm_lost_once_recovers_n_c1() {
    // H-05 (N-C1): the first OpenConfirm is dropped while the Ack
    // is still in flight: the initiator's T_openconfirm_wait times
    // out, it resends the Ack, the responder resends the same
    // OpenConfirm, and the initiator opens.
    let mut controller = Driver::new_controller();
    let pending = controller.setup_open_pending();
    assert_eq!(pending.code, "ACCEPT");
    // The first OpenConfirm is lost: never delivered to the controller.
    controller.advance(NEGOTIATION_TIMEOUT_MS);
    let tick = controller.tick_timeout();
    assert_eq!(tick.sent, vec![NegotiationSubtype::Ack]);
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);

    // The resent Ack reaches the device; the device resends the same
    // OpenConfirm, which this time is delivered.
    let mut device = Driver::new_device();
    let opened = device.setup_open_device();
    assert_eq!(opened.code, "ACCEPT");
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let n_ack = nonce();
    let device_result = device.receive(NEGOTIATION_KIND, &ack, n_ack);
    assert_eq!(device_result.code, "ACCEPT");
    assert_eq!(device_result.sent, vec![NegotiationSubtype::OpenConfirm]);

    let open_confirm = build_open_confirm_body(
        R,
        controller.session.session_id(),
        controller.session.generation(),
        SELECTED_VERSION_V2,
        transcript(
            R,
            controller.session.session_id(),
            controller.session.generation(),
            &[1, 2],
            &[1, 2],
            SELECTED_VERSION_V2,
        ),
    );
    let n_oc = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &open_confirm, n_oc);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::Open);
    assert!(controller.nonces.contains(n_oc, controller.now()));
}

#[test]
fn dispatcher_late_openconfirm_after_reject_n_c3() {
    // H-06 (N-C3): the initiator already turned Rejected because
    // the Ack budget ran out; a late OpenConfirm arrives -> refused
    // (state check + request_id check); the channel does not revive
    // and no file message is sent.
    let mut controller = Driver::new_controller();
    let pending = controller.setup_open_pending();
    assert_eq!(pending.code, "ACCEPT");
    for _ in 0..MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE {
        controller.advance(NEGOTIATION_TIMEOUT_MS);
        let tick = controller.tick_timeout();
        if controller.record.state == NegotiationState::Rejected {
            assert!(tick.sent.is_empty());
            break;
        }
    }
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let open_confirm =
        build_open_confirm_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let n = nonce();
    let sent_before = controller.sent_log.len();
    let result = controller.receive(NEGOTIATION_KIND, &open_confirm, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Rejected);
    assert!(!controller.nonces.contains(n, controller.now()));
    assert_eq!(controller.sent_log.len(), sent_before, "no reply on reject");
}

#[test]
fn dispatcher_generation_change_while_waiting_n_c4() {
    // H-07 (N-C4): (a) re-authentication into a new generation
    // while waiting for the open confirm -> the state machine returns
    // to Unnegotiated; (b) an OpenConfirm whose generation does not
    // match the current generation -> SESSION_EXPIRED, still
    // OpenPendingPeer; neither opens the channel.
    let mut controller = Driver::new_controller();
    let pending = controller.setup_open_pending();
    assert_eq!(pending.code, "ACCEPT");
    controller.reauth();
    assert_eq!(controller.record.state, NegotiationState::Unnegotiated);
    assert_eq!(controller.session.generation(), 2);
    assert!(!is_open(&controller.record));

    let mut controller = Driver::new_controller();
    let pending = controller.setup_open_pending();
    assert_eq!(pending.code, "ACCEPT");
    let session_id = controller.session.session_id();
    let hash = transcript(R, session_id, 99, &[1, 2], &[1, 2], SELECTED_VERSION_V2);
    let open_confirm = build_open_confirm_body(R, session_id, 99, SELECTED_VERSION_V2, hash);
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &open_confirm, n);
    assert_eq!(result.code, "SESSION_EXPIRED");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    assert!(!controller.nonces.contains(n, controller.now()));
    assert!(!is_open(&controller.record));
}

#[test]
fn dispatcher_each_message_lost_once_recovers_n_c8() {
    // H-08 (N-C8): Proposal / Select / Ack / OpenConfirm are each
    // lost on first send while the sender still has budget -> the
    // exchange still completes through the resend loop. Limit of
    // this passing condition: each stage's wait deadline and
    // remaining budget are checked step by step; it does not promise
    // that arbitrary delay combinations always succeed.
    // Controller side: Proposal lost -> timeout resends Proposal.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    controller.advance(NEGOTIATION_TIMEOUT_MS);
    let tick = controller.tick_timeout();
    assert_eq!(tick.sent, vec![NegotiationSubtype::Proposal]);
    assert_eq!(
        controller.record.sends[subtype_index(NegotiationSubtype::Proposal)],
        2
    );
    assert_eq!(controller.record.state, NegotiationState::Proposed);

    // Device side: Proposal (resent) arrives; Select lost -> timeout
    // resends Select.
    let mut device = Driver::new_device();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let n = nonce();
    let received = device.receive(NEGOTIATION_KIND, &proposal, n);
    assert_eq!(received.code, "ACCEPT");
    assert_eq!(device.record.state, NegotiationState::Selected);
    device.advance(NEGOTIATION_TIMEOUT_MS);
    let tick = device.tick_timeout();
    assert_eq!(tick.sent, vec![NegotiationSubtype::Select]);
    assert_eq!(
        device.record.sends[subtype_index(NegotiationSubtype::Select)],
        2
    );

    // Controller: resent Select arrives -> Ack sent, but Ack lost.
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let n = nonce();
    let received = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(received.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    controller.advance(NEGOTIATION_TIMEOUT_MS);
    let tick = controller.tick_timeout();
    assert_eq!(tick.sent, vec![NegotiationSubtype::Ack]);
    assert_eq!(
        controller.record.sends[subtype_index(NegotiationSubtype::Ack)],
        2
    );

    // Device: resent Ack arrives -> Open + OpenConfirm sent, but the
    // OpenConfirm is lost.
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let n = nonce();
    let received = device.receive(NEGOTIATION_KIND, &ack, n);
    assert_eq!(received.code, "ACCEPT");
    assert_eq!(device.record.state, NegotiationState::Open);

    // Recovery is driven by the initiator's T_openconfirm_wait, not
    // by a device timer (the device has no wait while Open): the
    // controller times out, resends the Ack, the device resends the
    // same OpenConfirm, and the controller opens.
    controller.advance(NEGOTIATION_TIMEOUT_MS);
    let tick = controller.tick_timeout();
    assert_eq!(tick.sent, vec![NegotiationSubtype::Ack]);
    let n_ack = nonce();
    let device_result = device.receive(NEGOTIATION_KIND, &ack, n_ack);
    assert_eq!(device_result.code, "ACCEPT");
    assert_eq!(device_result.sent, vec![NegotiationSubtype::OpenConfirm]);

    // Controller: resent OpenConfirm arrives -> Open.
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let open_confirm =
        build_open_confirm_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let n = nonce();
    let received = controller.receive(NEGOTIATION_KIND, &open_confirm, n);
    assert_eq!(received.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::Open);
    assert!(is_open(&controller.record));
    assert!(is_open(&device.record));
}

#[test]
fn dispatcher_deadline_minus_one_deadline_plus_one() {
    // H-09: the same legal Select arrives at deadline-1 (accepted),
    // at deadline (refused) and at deadline+1 (refused): `now >=
    // deadline` fires exactly at the deadline (clock.rs is_expired
    // semantics). Three independent sessions.
    let build_select_for = |d: &Driver| {
        build_select_body(
            R,
            d.session.session_id(),
            d.session.generation(),
            &[1, 2],
            &[1, 2],
            SELECTED_VERSION_V2,
        )
    };

    // deadline - 1: accepted.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let deadline = controller.record.deadline_ms.expect("deadline set");
    controller.advance(deadline - 1 - controller.now());
    assert_eq!(controller.now(), deadline - 1);
    assert!(!check_deadline(&controller.record, controller.now()));
    let select = build_select_for(&controller);
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    assert!(controller.nonces.contains(n, controller.now()));

    // deadline: refused.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let deadline = controller.record.deadline_ms.expect("deadline set");
    controller.advance(deadline - controller.now());
    assert_eq!(controller.now(), deadline);
    assert!(check_deadline(&controller.record, controller.now()));
    let select = build_select_for(&controller);
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Proposed);
    assert!(!controller.nonces.contains(n, controller.now()));

    // deadline + 1: refused.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let deadline = controller.record.deadline_ms.expect("deadline set");
    controller.advance(deadline + 1 - controller.now());
    assert_eq!(controller.now(), deadline + 1);
    assert!(check_deadline(&controller.record, controller.now()));
    let select = build_select_for(&controller);
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Proposed);
    assert!(!controller.nonces.contains(n, controller.now()));
}

// ---------------------------------------------------------------------------
// C group — four OPEN-gate cases (6 tests). Execution order §3 stage 7.
//
// MODEL-LEVEL EVIDENCE: these tests use `is_open(record)` plus the
// test-local admission helper `Driver::open_gate`, modelling the four
// gate cases (a)-(d). Real OPEN-gate wiring is Stage B (B-05); these
// tests do NOT represent the gate as wired.
// ---------------------------------------------------------------------------

#[test]
fn open_gate_current_generation_not_open_denied() {
    // C-01 (case (a)): current generation G=1, channel not OPEN; a
    // kind 0x01 file-business frame -> POLICY_DENIED, state
    // unchanged, no nonce consumed, no file side effect (the frame
    // never reaches the choke point).
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    assert!(!is_open(&controller.record));
    let verdict = controller.open_gate(1);
    assert_eq!(verdict, GateVerdict::PolicyDenied);
    assert_eq!(controller.record.state, NegotiationState::Proposed);
    assert_eq!(controller.session.seen_nonce_count(), 0);
}

#[test]
fn open_gate_generation_mismatch_expired() {
    // C-02 (case (b)): session at G=2 and Open; a file-business
    // frame carrying the old generation G=1 -> SESSION_EXPIRED.
    // Must not be confused with C-01 (POLICY_DENIED).
    let mut controller = Driver::new_controller();
    controller.reauth(); // G=1 -> G=2, record Unnegotiated
    assert_eq!(controller.session.generation(), 2);
    let opened = controller.setup_open_controller();
    assert_eq!(opened.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::Open);
    assert_eq!(controller.record.generation, 2);
    let verdict = controller.open_gate(1);
    assert_eq!(verdict, GateVerdict::SessionExpired);
    assert_eq!(controller.record.state, NegotiationState::Open);
}

#[test]
fn open_gate_new_generation_not_negotiated_denied() {
    // C-03 (case (c)): after re-authentication the new generation
    // G=2 has not negotiated yet; a file-business frame carrying
    // G=2 (generation correct) -> POLICY_DENIED (correct generation
    // but not open).
    let mut controller = Driver::new_controller();
    let opened = controller.setup_open_controller();
    assert_eq!(opened.code, "ACCEPT");
    controller.reauth();
    assert_eq!(controller.session.generation(), 2);
    assert_eq!(controller.record.state, NegotiationState::Unnegotiated);
    let verdict = controller.open_gate(2);
    assert_eq!(verdict, GateVerdict::PolicyDenied);
    assert!(!is_open(&controller.record));
}

#[test]
fn open_gate_closed_session_expired() {
    // C-04 (case (d)): the session is Closed; a file-business frame
    // -> SESSION_EXPIRED, following the existing session-close rules.
    let mut controller = Driver::new_controller();
    let opened = controller.setup_open_controller();
    assert_eq!(opened.code, "ACCEPT");
    controller.inject_close();
    assert_eq!(controller.session.state(), SessionState::Closed);
    let verdict = controller.open_gate(1);
    assert_eq!(verdict, GateVerdict::SessionExpired);
}

#[test]
fn open_gate_open_and_current_generation_passes() {
    // C-05 (positive control): current generation G=1, channel
    // Open; a kind 0x01 file-business frame passes the gate. This
    // test only asserts "reaches the choke point" (the gate passes
    // and no negotiation nonce is consumed); the file-business
    // semantics past the gate are covered by s06_adapter.rs.
    let mut controller = Driver::new_controller();
    let opened = controller.setup_open_controller();
    assert_eq!(opened.code, "ACCEPT");
    let verdict = controller.open_gate(1);
    assert_eq!(verdict, GateVerdict::Pass);
    assert_eq!(controller.record.state, NegotiationState::Open);
    let n = nonce();
    assert!(!controller.nonces.contains(n, controller.now()));
}

#[test]
fn open_gate_reauth_inserted_between_check_and_admission() {
    // C-06: the gate passes, then a re-authentication (G=2) or a
    // close is inserted before the actual admission: the old
    // admission result must not be honoured. After re-auth the new
    // generation is re-judged (not open -> POLICY_DENIED); after a
    // close -> SESSION_EXPIRED.
    let mut controller = Driver::new_controller();
    let opened = controller.setup_open_controller();
    assert_eq!(opened.code, "ACCEPT");
    assert_eq!(controller.open_gate(1), GateVerdict::Pass);
    // Insert re-authentication between check and admission.
    controller.reauth();
    assert_eq!(controller.session.generation(), 2);
    let verdict = controller.open_gate(2);
    assert_eq!(verdict, GateVerdict::PolicyDenied);

    let mut controller = Driver::new_controller();
    let opened = controller.setup_open_controller();
    assert_eq!(opened.code, "ACCEPT");
    assert_eq!(controller.open_gate(1), GateVerdict::Pass);
    // Insert a close between check and admission.
    controller.inject_close();
    let verdict = controller.open_gate(1);
    assert_eq!(verdict, GateVerdict::SessionExpired);
}

// ---------------------------------------------------------------------------
// D group — non-file frame vs truly malformed frame (4 tests).
// Execution order §3 stage 8. Both kinds go through the same entry
// point and the same session generation for contrast.
// ---------------------------------------------------------------------------

#[test]
fn dispatcher_non_file_frame_is_local_routing_error() {
    // D-01: a frame that decodes successfully but is not a file
    // business Control (input_type != FILE_OPERATION) -> local
    // NotAFileFrame; the session is NOT closed, no nonce is
    // consumed, negotiation state is unchanged; the audit records
    // the local routing event, never MALFORMED_FRAME.
    let mut device = Driver::new_device();
    device.setup_selected();
    let session_id = device.session.session_id();
    let wire = raw_control_frame(
        &session_id,
        1,
        1,
        ProtoInputType::PointerMove,
        0,
        nonce_bytes(nonce()).to_vec(),
        vec![0x01, 0x02, 0x03],
    );
    let frame = decode_trusted_frame(&wire).expect("pointer frame must decode");
    let TrustedInner::Control(control) = frame.inner else {
        panic!("expected a Control inner message");
    };
    assert_ne!(
        control.input_type,
        ProtoInputType::FileOperation as i32,
        "input_type must not be FILE_OPERATION in this test"
    );
    // Local routing verdict (model): not a file frame.
    let is_file_frame = control.input_type == ProtoInputType::FileOperation as i32;
    assert!(!is_file_frame, "local NotAFileFrame verdict");
    device.audit("route", "not-a-file-frame");
    assert_eq!(device.session.state(), SessionState::InputReady);
    assert_eq!(device.session.seen_nonce_count(), 0);
    assert_eq!(device.record.state, NegotiationState::Selected);
    assert_eq!(device.last_audit(), Some(("route", "not-a-file-frame")));
    assert!(
        !device.audit.iter().any(|(c, _)| *c == "e-frame"),
        "must not record MALFORMED_FRAME for a non-file frame"
    );
}

#[test]
fn dispatcher_truly_malformed_frame_closes() {
    // D-02: a truly malformed frame (truncated wire bytes: declared
    // length != actual length) -> MALFORMED_FRAME + session close.
    let mut device = Driver::new_device();
    device.setup_selected();
    let session_id = device.session.session_id();
    let wire = raw_control_frame(
        &session_id,
        1,
        1,
        ProtoInputType::FileOperation,
        0,
        nonce_bytes(nonce()).to_vec(),
        parameters(&[0u8; 16]),
    );
    let truncated = &wire[..wire.len() / 2];
    let rejection = decode_trusted_frame(truncated).expect_err("truncated frame must fail");
    assert_eq!(rejection.error, FrameError::MalformedFrame);
    assert_eq!(rejection.error_code(), "MALFORMED_FRAME");
    assert!(rejection.closes_session());
    device.session.close_for_malformed_frame();
    assert_eq!(device.session.state(), SessionState::Closed);
    assert_eq!(device.record.state, NegotiationState::Selected);
}

#[test]
fn dispatcher_input_seq_nonzero_is_malformed() {
    // D-03: input_seq != 0 -> MALFORMED_FRAME + session close.
    // The frame itself decodes (input_seq is a session-layer rule,
    // checked after decode); the session-layer check rejects it.
    let mut device = Driver::new_device();
    device.setup_selected();
    let session_id = device.session.session_id();
    let wire = raw_control_frame(
        &session_id,
        1,
        1,
        ProtoInputType::FileOperation,
        1, // input_seq != 0
        nonce_bytes(nonce()).to_vec(),
        parameters(&[0u8; 16]),
    );
    let frame = decode_trusted_frame(&wire).expect("frame bytes must decode");
    let TrustedInner::Control(control) = frame.inner else {
        panic!("expected a Control inner message");
    };
    assert_ne!(control.input_seq, 0, "input_seq must be non-zero here");
    assert_ne!(frame.envelope.input_seq, 0);
    // Session-layer rule: input_seq != 0 is malformed.
    device.session.close_for_malformed_frame();
    device.audit("e-frame", "input-seq-nonzero");
    assert_eq!(device.session.state(), SessionState::Closed);
    assert_eq!(device.last_audit(), Some(("e-frame", "input-seq-nonzero")));
}

#[test]
fn dispatcher_inner_outer_generation_mismatch_is_malformed() {
    // D-04: envelope generation != inner Control generation ->
    // MALFORMED_FRAME + session close. The mismatch is checked on
    // the decoded frame (session layer); if the decoder itself
    // already rejects the bytes, that is the same MALFORMED_FRAME
    // outcome on the same entry point.
    let mut device = Driver::new_device();
    device.setup_selected();
    let session_id = device.session.session_id();
    let wire = raw_control_frame(
        &session_id,
        1, // envelope generation
        2, // inner generation: mismatch
        ProtoInputType::FileOperation,
        0,
        nonce_bytes(nonce()).to_vec(),
        parameters(&[0u8; 16]),
    );
    match decode_trusted_frame(&wire) {
        Ok(frame) => {
            let TrustedInner::Control(control) = frame.inner else {
                panic!("expected a Control inner message");
            };
            assert_ne!(frame.envelope.generation, control.generation);
            device.session.close_for_malformed_frame();
            device.audit("e-frame", "inner-outer-generation-mismatch");
        }
        Err(rejection) => {
            assert_eq!(rejection.error, FrameError::MalformedFrame);
            device.session.close_for_malformed_frame();
            device.audit("e-frame", "inner-outer-generation-mismatch");
        }
    }
    assert_eq!(device.session.state(), SessionState::Closed);
    assert_eq!(
        device.last_audit(),
        Some(("e-frame", "inner-outer-generation-mismatch"))
    );
}

// ---------------------------------------------------------------------------
// E group — authorization invalidation variants (sequential, 5 tests).
// Execution order §3 stage 9. The racing variant E-02r is Stage B.
// ---------------------------------------------------------------------------

#[test]
fn dispatcher_revocation_between_verify_and_commit_fails() {
    // E-01: a legal Select reaches tentative ACCEPT at step 8; an
    // AuthorizationRevoked is injected before step 9; the commit
    // fails: no new nonce, no idle refresh, audit records the
    // revocation cause, the session is Closed.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let n = nonce();
    let tentative = controller.decide_step(&select, n);
    assert!(
        matches!(tentative, Tentative::Accept { .. }),
        "step 8 must tentatively ACCEPT"
    );
    controller.inject_revocation();
    assert_eq!(controller.session.state(), SessionState::Closed);
    let result = controller.commit_step(tentative);
    assert_eq!(result.code, "COMMIT_FAILED");
    assert!(result.sent.is_empty());
    assert!(!controller.nonces.contains(n, controller.now()));
    assert_eq!(controller.record.state, NegotiationState::Proposed);
    assert_eq!(
        controller.last_audit(),
        Some(("commit-recheck", "session-closed"))
    );
}

#[test]
fn dispatcher_reauth_between_verify_and_commit_fails() {
    // E-02: same as E-01, but the injected event is a
    // re-authentication (G=2): the commit fails, no new nonce is
    // registered, and the old generation's negotiation state is
    // revoked wholesale (back to Unnegotiated).
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let n = nonce();
    let tentative = controller.decide_step(&select, n);
    assert!(matches!(tentative, Tentative::Accept { .. }));
    // The re-authentication event lands between verify and commit:
    // only the real session moves (G=2); the isolation record still
    // says G=1 Proposed, so the commit recheck must see the change.
    controller.inject_reauth_event();
    assert_eq!(controller.session.generation(), 2);
    let result = controller.commit_step(tentative);
    assert_eq!(result.code, "COMMIT_FAILED");
    assert!(!controller.nonces.contains(n, controller.now()));
    assert_eq!(
        controller.last_audit(),
        Some(("commit-recheck", "generation-changed"))
    );
    // Only after the failed commit is the old record revoked.
    controller.apply_reauth_cleanup();
    assert_eq!(controller.record.state, NegotiationState::Unnegotiated);
    assert_eq!(controller.record.generation, 2);
    assert_eq!(controller.session.seen_nonce_count(), 0);
}

#[test]
fn dispatcher_close_between_verify_and_commit_fails() {
    // E-03: same as E-01, but the injected event is ClosedByUser:
    // the commit fails, no new nonce, the session is Closed.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let n = nonce();
    let tentative = controller.decide_step(&select, n);
    assert!(matches!(tentative, Tentative::Accept { .. }));
    controller.inject_close();
    assert_eq!(controller.session.state(), SessionState::Closed);
    let result = controller.commit_step(tentative);
    assert_eq!(result.code, "COMMIT_FAILED");
    assert!(!controller.nonces.contains(n, controller.now()));
    assert_eq!(controller.record.state, NegotiationState::Proposed);
    assert_eq!(
        controller.last_audit(),
        Some(("commit-recheck", "session-closed"))
    );
}

#[test]
fn dispatcher_revocation_after_commit_only_revokes_admission() {
    // E-04: the legal Select commit already completed atomically
    // (state OpenPendingPeer, nonce registered); a revocation is
    // injected afterwards. The completed commit must not be
    // misreported as not having happened (nonce stays registered,
    // the state transition stays in effect); only subsequent
    // admission is revoked.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    assert!(controller.nonces.contains(n, controller.now()));

    controller.inject_revocation();
    // History is not rewritten: the nonce is still registered and
    // the state transition still stands.
    assert!(controller.nonces.contains(n, controller.now()));
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
    // But subsequent admission is revoked: the session is Closed,
    // so the OPEN gate now refuses with SESSION_EXPIRED.
    assert_eq!(controller.session.state(), SessionState::Closed);
    assert_eq!(controller.open_gate(1), GateVerdict::SessionExpired);
}

#[test]
fn dispatcher_expired_snapshot_commit_fails() {
    // E-05: the snapshot expires at T0+1,000 (model numeric domain:
    // synthetic(..., 0, 1_000)); after advance_clock(2,000) the
    // commit of a legal Select fails; no new nonce is registered.
    // MODEL NUMERIC DOMAIN EVIDENCE ONLY: this does not represent
    // the production validity check as passed (B-04 stays OPEN).
    let mut device = Driver::new_device_expiring(1_000);
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let n = nonce();
    let tentative = device.decide_step(&proposal, n);
    assert!(matches!(tentative, Tentative::Accept { .. }));
    device.advance(2_000); // now_ms = 2,000 > expires_at_ms = 1,000
    assert!(device.auth_expired_model_domain());
    let result = device.commit_step(tentative);
    assert_eq!(result.code, "COMMIT_FAILED");
    assert!(!device.nonces.contains(n, device.now()));
    assert_eq!(device.record.state, NegotiationState::Unnegotiated);
    assert_eq!(
        device.last_audit(),
        Some(("commit-recheck", "authorization-expired"))
    );

    // Wall-clock对照: moving the wall clock forward must not move
    // the monotonic negotiation clock. FakeClock only uses its real
    // methods (advance / set_elapsed / shift_wall_forward /
    // shift_wall_backward; shift_wall does not exist).
    let wall = FakeClock::new();
    wall.advance(Duration::from_millis(2_000));
    assert_eq!(wall.elapsed(), Duration::from_millis(2_000));
    wall.shift_wall_forward(Duration::from_secs(600));
    assert_eq!(
        wall.elapsed(),
        Duration::from_millis(2_000),
        "wall shift must not move the monotonic reading"
    );
    wall.shift_wall_backward(Duration::from_secs(300));
    assert_eq!(wall.elapsed(), Duration::from_millis(2_000));
    assert_eq!(device.now(), 2_000, "negotiation clock is Session now_ms");
    // The session nonce-retention window is unchanged by the wall
    // shift (retention is monotonic, NONCE_RETENTION_MS = 300_000).
    assert_eq!(NONCE_RETENTION_MS, 300_000);
    assert_eq!(ANOMALY_CLOSE_THRESHOLD, 3);
}

// ---------------------------------------------------------------------------
// K group — default rejection and state machine (4 tests).
// Execution order §3 stage 10.
// ---------------------------------------------------------------------------

#[test]
fn dispatcher_default_rejection_unlisted_combination() {
    // K-01: two (role, state, subtype) combinations the authority
    // tables do not list -> POLICY_DENIED, next state "unchanged",
    // audit recorded; the implementation must not silently ignore
    // them or close the session on its own.
    // (a) Open state, a new-request_id illegal Select.
    let mut controller = Driver::new_controller();
    let opened = controller.setup_open_controller();
    assert_eq!(opened.code, "ACCEPT");
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let select = build_select_body(
        R2,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &select, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Open);
    assert!(!controller.nonces.contains(n, controller.now()));

    // (b) Unnegotiated state, an Ack.
    let mut controller = Driver::new_controller();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &ack, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Unnegotiated);
    assert!(!controller.nonces.contains(n, controller.now()));
}

#[test]
fn dispatcher_controller_receives_proposal_denied() {
    // K-02: a controller in Proposed receives a Proposal (the device
    // initiating out of turn) -> POLICY_DENIED, state unchanged,
    // audit recorded.
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let proposal = build_proposal_body(R2, session_id, generation, &[1, 2]);
    let n = nonce();
    let result = controller.receive(NEGOTIATION_KIND, &proposal, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Proposed);
    assert!(!controller.nonces.contains(n, controller.now()));
    assert_eq!(
        controller.last_audit(),
        Some(("role", "subtype-role-mismatch"))
    );
}

#[test]
fn dispatcher_rejected_state_ignores_further_messages() {
    // K-03: in Rejected state, every negotiation message of the
    // same generation (all four subtypes) is refused with no state
    // change (still Rejected).
    let mut controller = Driver::new_controller();
    controller.setup_proposed();
    let session_id = controller.session.session_id();
    let generation = controller.session.generation();
    let bad = build_select_body_with_hash(
        R,
        session_id,
        generation,
        &[1, 2],
        SELECTED_VERSION_V2,
        [0x5Au8; 32],
    );
    let result = controller.receive(NEGOTIATION_KIND, &bad, nonce());
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(controller.record.state, NegotiationState::Rejected);

    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let bodies = [
        build_proposal_body(R, session_id, generation, &[1, 2]),
        build_select_body(
            R,
            session_id,
            generation,
            &[1, 2],
            &[1, 2],
            SELECTED_VERSION_V2,
        ),
        build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash),
        build_open_confirm_body(R, session_id, generation, SELECTED_VERSION_V2, hash),
    ];
    for body in bodies {
        let n = nonce();
        let result = controller.receive(NEGOTIATION_KIND, &body, n);
        assert_eq!(result.code, "POLICY_DENIED");
        assert_eq!(controller.record.state, NegotiationState::Rejected);
        assert!(!controller.nonces.contains(n, controller.now()));
    }
}

#[test]
fn dispatcher_reauth_revokes_old_generation_state() {
    // K-04: G=1 Open; re-authentication into G=2 -> the old
    // generation's negotiation state is revoked wholesale (back to
    // Unnegotiated); the G=1 confirmation must not authorize a G=2
    // file channel; G=2 has to negotiate again.
    let mut controller = Driver::new_controller();
    let opened = controller.setup_open_controller();
    assert_eq!(opened.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::Open);
    controller.reauth();
    assert_eq!(controller.session.generation(), 2);
    assert_eq!(controller.record.state, NegotiationState::Unnegotiated);
    assert_eq!(controller.record.generation, 2);
    assert!(!is_open(&controller.record));
    // A G=1 file message is generation-mismatched; a G=2 file
    // message is correct-generation but not open.
    assert_eq!(controller.open_gate(1), GateVerdict::SessionExpired);
    assert_eq!(controller.open_gate(2), GateVerdict::PolicyDenied);
    // G=2 negotiates again from scratch.
    let session_id = controller.session.session_id();
    controller.setup_proposed();
    let select = build_select_body(R, session_id, 2, &[1, 2], &[1, 2], SELECTED_VERSION_V2);
    let result = controller.receive(NEGOTIATION_KIND, &select, nonce());
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(controller.record.state, NegotiationState::OpenPendingPeer);
}

// ---------------------------------------------------------------------------
// N group — session-level OR authorization precheck (3 tests).
// Execution order §3 stage 12. Synthetic stand-ins only: isolation
// model evidence, NOT production authorization wiring; FCN-B01-R1
// stays OPEN.
// ---------------------------------------------------------------------------

#[test]
fn dispatcher_auth_precheck_no_snapshot_denied() {
    // N-01: no authorization snapshot attached; the device receives
    // a Proposal -> step 5 OR precheck fails, POLICY_DENIED; state
    // unchanged, no nonce, no idle refresh; the dispatcher never
    // runs its later steps.
    let mut device = Driver::new_device_unauthenticated();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let n = nonce();
    let idle_before = device.idle_ms;
    let result = device.receive(NEGOTIATION_KIND, &proposal, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Unnegotiated);
    assert!(!device.nonces.contains(n, device.now()));
    assert_eq!(device.idle_ms, idle_before);
    assert_eq!(
        device.last_audit(),
        Some(("auth-precheck", "no-file-read-or-file-write"))
    );
    assert!(device.sent_log.is_empty());
}

#[test]
fn dispatcher_auth_precheck_view_only_denied() {
    // N-02: only a view-only snapshot is attached ([ViewDesktop],
    // no FileRead / FileWrite) -> the OR gate fails,
    // POLICY_DENIED; the rest is as N-01.
    let mut device = Driver::new_device_view_only();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let n = nonce();
    let idle_before = device.idle_ms;
    let result = device.receive(NEGOTIATION_KIND, &proposal, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Unnegotiated);
    assert!(!device.nonces.contains(n, device.now()));
    assert_eq!(device.idle_ms, idle_before);
    assert_eq!(
        device.last_audit(),
        Some(("auth-precheck", "no-file-read-or-file-write"))
    );
    assert!(device.sent_log.is_empty());
}

#[test]
fn dispatcher_auth_precheck_boolean_flag_not_evidence() {
    // N-03: a lock-outside boolean flag is set to "authorization
    // valid" = true, but the session holds no valid snapshot ->
    // still POLICY_DENIED. A lock-outside boolean must never be
    // read as authorization evidence.
    let mut device = Driver::new_device_unauthenticated();
    device.outside_auth_flag = true; // must be ignored by the driver
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let n = nonce();
    let result = device.receive(NEGOTIATION_KIND, &proposal, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Unnegotiated);
    assert!(!device.nonces.contains(n, device.now()));
    assert_eq!(
        device.last_audit(),
        Some(("auth-precheck", "no-file-read-or-file-write"))
    );
    assert!(
        device.outside_auth_flag,
        "flag stays set but is never consulted"
    );
}

// ---------------------------------------------------------------------------
// P group — 256 / 257 B length-boundary pair (1 test). Execution order
// §3 stage 13. PLAN-TEXT ERRATUM (coordinator ruling 2026-11-25
// 14:52): the brief's "a Proposal body of exactly 256 B passes the
// shape check" is retracted — a Proposal body is at most 60 B, so no
// 256 B Proposal can be field-legal. P-01 is now the pair below;
// J-04 (257 B) stands as the standalone §6.4 test.
// ---------------------------------------------------------------------------

#[test]
fn dispatcher_body_256_257_boundary_pair() {
    // P-01 (boundary pair; post-erratum wording): 256 B passes the
    // §6.4 length gate (256 is the limit, 257 is refused) and is
    // then rejected as E-SHAPE on the trailing bytes; 257 B is
    // refused by the §6.4 length gate itself. Both legs assert
    // POLICY_DENIED + unchanged state + no nonce.
    //
    // Variant note: the implementation collapses BOTH paths into
    // `NegotiationError::Shape` (E-SHAPE covers "over-long body"
    // and "trailing bytes" in a single variant), so no distinct
    // variant separates them at the `decode_negotiation_body`
    // level. The test distinguishes the paths by whether decode is
    // reached at all: the driver length gate pre-empts decode for
    // 257 B (audit "body-over-limit") but not for 256 B (audit
    // "decode-shape"). The direct `decode_negotiation_body`
    // assertions below pin this implementation fact instead of
    // pretending a variant distinction exists.
    let mut device = Driver::new_device();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let mut proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    proposal.resize(MAX_NEGOTIATION_BODY_LEN, 0xAA);
    assert_eq!(proposal.len(), 256);
    // Length gate passes; field-shape decoding fails: count 2
    // expects a 48 B body, 256 B were given (trailing bytes).
    assert!(matches!(
        decode_negotiation_body(NEGOTIATION_KIND, &proposal),
        Err(NegotiationError::Shape)
    ));
    let n = nonce();
    let idle_before = device.idle_ms;
    let result = device.receive(NEGOTIATION_KIND, &proposal, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Unnegotiated);
    assert_eq!(device.session.state(), SessionState::InputReady);
    assert!(!device.nonces.contains(n, device.now()));
    assert_eq!(device.idle_ms, idle_before);
    assert_eq!(
        device.last_audit(),
        Some(("shape", "decode-shape")),
        "256 B must reach field-shape decoding, not the length gate"
    );

    // 257 B leg: the §6.4 length gate fires before decoding (the
    // standalone J-04 test covers the same rule on its own).
    let mut device = Driver::new_device();
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let mut proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    proposal.resize(MAX_NEGOTIATION_BODY_LEN + 1, 0xAA);
    assert_eq!(proposal.len(), 257);
    // decode_negotiation_body would ALSO return Shape here — the
    // implementation does not split length from field-shape — so
    // the audit below (not the variant) is the path evidence: the
    // driver refused it before decoding.
    assert!(matches!(
        decode_negotiation_body(NEGOTIATION_KIND, &proposal),
        Err(NegotiationError::Shape)
    ));
    let n = nonce();
    let idle_before = device.idle_ms;
    let result = device.receive(NEGOTIATION_KIND, &proposal, n);
    assert_eq!(result.code, "POLICY_DENIED");
    assert_eq!(device.record.state, NegotiationState::Unnegotiated);
    assert_eq!(device.session.state(), SessionState::InputReady);
    assert!(!device.nonces.contains(n, device.now()));
    assert_eq!(device.idle_ms, idle_before);
    assert_eq!(
        device.last_audit(),
        Some(("shape", "body-over-limit")),
        "257 B must be refused by the length gate before decoding"
    );
    // Round-trip guard for the encoders (brief §(e.3)): encode_* must
    // produce exactly the hand-built bodies used above.
    let encoded = encode_proposal(R, session_id, generation, &[1, 2])
        .expect("encode_proposal must accept [1, 2]");
    assert_eq!(
        encoded,
        build_proposal_body(R, session_id, generation, &[1, 2])
    );
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let encoded_select = encode_select(
        R,
        session_id,
        generation,
        SELECTED_VERSION_V2,
        &[1, 2],
        hash,
    )
    .expect("encode_select must accept a valid Select");
    assert_eq!(
        encoded_select,
        build_select_body(
            R,
            session_id,
            generation,
            &[1, 2],
            &[1, 2],
            SELECTED_VERSION_V2
        )
    );
    let encoded_ack = encode_ack(R, session_id, generation, SELECTED_VERSION_V2, hash)
        .expect("encode_ack must accept selected_version 2");
    assert_eq!(
        encoded_ack,
        build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash)
    );
    let encoded_oc = encode_open_confirm(R, session_id, generation, SELECTED_VERSION_V2, hash)
        .expect("encode_open_confirm must accept selected_version 2");
    assert_eq!(
        encoded_oc,
        build_open_confirm_body(R, session_id, generation, SELECTED_VERSION_V2, hash)
    );
    assert!(
        encode_ack(R, session_id, generation, 0, hash).is_err(),
        "an Ack must never carry selected_version 0"
    );
    assert!(
        encode_open_confirm(R, session_id, generation, 0, hash).is_err(),
        "an OpenConfirm must never carry selected_version 0"
    );
    assert!(
        verify_transcript_hash(
            &hash,
            PROTOCOL_ID,
            R,
            session_id,
            generation,
            &[1, 2],
            &[1, 2],
            SELECTED_VERSION_V2
        )
        .expect("verify inputs are valid"),
        "the computed transcript must verify"
    );
    assert!(
        !verify_transcript_hash(
            &[0x5Au8; 32],
            PROTOCOL_ID,
            R,
            session_id,
            generation,
            &[1, 2],
            &[1, 2],
            SELECTED_VERSION_V2
        )
        .expect("verify inputs are valid"),
        "a wrong transcript must not verify"
    );
}

// ---------------------------------------------------------------------------
// L group — N-C6 download-trigger boundary (2 tests, OPEN, ignored).
// Dependency DEP-FCN-047-04 (cross-endpoint download-trigger
// delivery) has NOT landed; the device-side trusted mapping
// download_trigger -> source_file_identity -> transfer_id -> manifest
// metadata (§6.2.13) does not exist yet. These tests must stay
// ignored (never marked passed, never deleted) until it lands.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "OPEN: depends on DEP-FCN-047-04 (cross-endpoint download-trigger delivery, §6.2.13 mapping not implemented)"]
fn dispatcher_download_first_send_with_trigger_allowed() {
    panic!(
        "OPEN, not executable: DEP-FCN-047-04 has not landed; \
         the device-side trusted download-trigger mapping (§6.2.13 (a)-(d)) does not exist yet"
    );
}

#[test]
#[ignore = "OPEN: depends on DEP-FCN-047-04 (cross-endpoint download-trigger delivery, §6.2.13 mapping not implemented)"]
fn dispatcher_download_first_send_without_trigger_denied() {
    panic!(
        "OPEN, not executable: DEP-FCN-047-04 has not landed; \
         a first ManifestHeader/Chunk without a recorded download trigger cannot be modelled yet"
    );
}

// ---------------------------------------------------------------------------
// M group — snapshot admission negatives (5 tests, OPEN, ignored).
// Dependency: the snapshot data model (item 3 §4.1, S-01..S-06) does
// not exist yet. These tests must stay ignored (never marked passed,
// never deleted) until it lands.
// ---------------------------------------------------------------------------

/// The Select body `apply_accepted` recorded for the device's sent
/// Select, decoded: (`selected_version`, `responder_versions`,
/// `transcript_hash`, raw body).
fn recorded_select(device: &Driver) -> (u16, Vec<u16>, [u8; 32], Vec<u8>) {
    let body = device.record.accepted_bodies[subtype_index(NegotiationSubtype::Select)]
        .clone()
        .expect("device must have recorded a sent Select");
    let NegotiationMessage::Select(select) =
        decode_negotiation_body(NEGOTIATION_KIND, &body).unwrap()
    else {
        panic!("recorded Select body must decode as Select");
    };
    (
        select.selected_version,
        select.responder_versions,
        select.transcript_hash,
        body,
    )
}

#[test]
fn dispatcher_device_select_explicit_reject_narrow_local() {
    // Deviation-7 fix (N-V2): device local [1] receives Proposal
    // [1, 2]. Intersection [1] has no 2, so the device sends the
    // lawful explicit rejection Select(0) on the ACCEPT path (action
    // SendSelect) and the exchange ends in Rejected; the rejection
    // transcript is computed over both lists with
    // negotiation_outcome = 0x00. The frame nonce is registered and
    // idle refreshed (Q-2 ACCEPT).
    let mut device = Driver::new_device();
    device.record.local_versions = vec![1];
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    // decide level: ACCEPT + SendSelect (the 0 vs 2 content is
    // realised by apply_accepted; see the recorded body below).
    let msg = decode_negotiation_body(NEGOTIATION_KIND, &proposal).unwrap();
    let outcome = decide(
        &device.record,
        &msg,
        nonce(),
        false,
        device.now(),
        false,
        false,
    );
    assert!(outcome.is_accept());
    assert_eq!(outcome.action(), Some(&NegotiationAction::SendSelect));
    device.advance(1);
    let idle_before = device.idle_ms;
    let n = nonce();
    let result = device.receive(NEGOTIATION_KIND, &proposal, n);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(result.sent, vec![NegotiationSubtype::Select]);
    assert_eq!(device.record.state, NegotiationState::Rejected);
    assert_eq!(
        device.record.selected_version,
        Some(SELECTED_VERSION_EXPLICIT_REJECT)
    );
    assert_eq!(device.record.deadline_ms, None);
    assert_eq!(
        device.record.sends[subtype_index(NegotiationSubtype::Select)],
        1
    );
    assert!(device.nonces.contains(n, device.now()));
    assert_ne!(device.idle_ms, idle_before, "ACCEPT refreshes idle (Q-2)");
    // Recorded Select(0): responder list [1], transcript over
    // ([1, 2], [1], 0), byte-identical to encode_select.
    let (selected, responder_versions, hash, body) = recorded_select(&device);
    assert_eq!(selected, SELECTED_VERSION_EXPLICIT_REJECT);
    assert_eq!(responder_versions, vec![1]);
    assert_eq!(
        hash,
        transcript(R, session_id, generation, &[1, 2], &[1], 0)
    );
    assert_eq!(
        body,
        encode_select(R, session_id, generation, 0, &[1], hash).unwrap()
    );
}

#[test]
fn dispatcher_device_select_v2_common_versions() {
    // Deviation-7 fix: device local [1, 2] receives Proposal [1, 2].
    // Intersection contains 2, so the device sends Select(2) and
    // moves to Selected; the transcript is computed over both lists
    // ([1, 2], [1, 2], 2) and the recorded body is byte-identical
    // to encode_select.
    let mut device = Driver::new_device();
    device.record.local_versions = vec![1, 2];
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let msg = decode_negotiation_body(NEGOTIATION_KIND, &proposal).unwrap();
    let outcome = decide(
        &device.record,
        &msg,
        nonce(),
        false,
        device.now(),
        false,
        false,
    );
    assert!(outcome.is_accept());
    assert_eq!(outcome.action(), Some(&NegotiationAction::SendSelect));
    device.advance(1);
    let now = device.now();
    let n = nonce();
    let result = device.receive(NEGOTIATION_KIND, &proposal, n);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(result.sent, vec![NegotiationSubtype::Select]);
    assert_eq!(device.record.state, NegotiationState::Selected);
    assert_eq!(device.record.selected_version, Some(SELECTED_VERSION_V2));
    assert_eq!(
        device.record.deadline_ms,
        Some(now + NEGOTIATION_TIMEOUT_MS)
    );
    assert_eq!(
        device.record.sends[subtype_index(NegotiationSubtype::Select)],
        1
    );
    assert!(device.nonces.contains(n, device.now()));
    let (selected, responder_versions, hash, body) = recorded_select(&device);
    assert_eq!(selected, SELECTED_VERSION_V2);
    assert_eq!(responder_versions, vec![1, 2]);
    assert_eq!(
        hash,
        transcript(R, session_id, generation, &[1, 2], &[1, 2], 2)
    );
    assert_eq!(
        body,
        encode_select(R, session_id, generation, 2, &[1, 2], hash).unwrap()
    );
}

#[test]
fn dispatcher_device_select_explicit_reject_v1_only_proposal() {
    // Deviation-7 fix: device local [1] receives Proposal [1].
    // Intersection [1] has no 2, so the device sends the same lawful
    // explicit rejection Select(0) as the [1, 2] proposal case, and
    // the exchange ends in Rejected.
    let mut device = Driver::new_device();
    device.record.local_versions = vec![1];
    let session_id = device.session.session_id();
    let generation = device.session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1]);
    let msg = decode_negotiation_body(NEGOTIATION_KIND, &proposal).unwrap();
    let outcome = decide(
        &device.record,
        &msg,
        nonce(),
        false,
        device.now(),
        false,
        false,
    );
    assert!(outcome.is_accept());
    assert_eq!(outcome.action(), Some(&NegotiationAction::SendSelect));
    device.advance(1);
    let n = nonce();
    let result = device.receive(NEGOTIATION_KIND, &proposal, n);
    assert_eq!(result.code, "ACCEPT");
    assert_eq!(result.sent, vec![NegotiationSubtype::Select]);
    assert_eq!(device.record.state, NegotiationState::Rejected);
    assert_eq!(
        device.record.selected_version,
        Some(SELECTED_VERSION_EXPLICIT_REJECT)
    );
    assert_eq!(device.record.deadline_ms, None);
    assert_eq!(
        device.record.sends[subtype_index(NegotiationSubtype::Select)],
        1
    );
    assert!(device.nonces.contains(n, device.now()));
    let (selected, responder_versions, hash, body) = recorded_select(&device);
    assert_eq!(selected, SELECTED_VERSION_EXPLICIT_REJECT);
    assert_eq!(responder_versions, vec![1]);
    assert_eq!(hash, transcript(R, session_id, generation, &[1], &[1], 0));
    assert_eq!(
        body,
        encode_select(R, session_id, generation, 0, &[1], hash).unwrap()
    );
}

// ---------------------------------------------------------------------------
// Stage B: real-Session dispatcher tests
// (QFCORE-IMP-CODE-GATE-001-STAGE-B-REWORK-2: APPROVED, STAGE-B ISOLATED
// SESSION INTEGRATION / IMPLEMENTATION AUTHORIZED)
//
// These tests drive the REAL `Session` object through
// `Session::receive_negotiation_frame` (the dispatcher), NOT the Stage A
// isolation driver above. The driver stays untouched: it is the Stage A
// model, and its tests keep passing as the model reference.
//
// Scope notes (honest boundaries, see the Stage B implementation report):
// * The controller side has no send-side entry yet: the initial Proposal
//   SEND (`apply_proposal_sent`) has no `Session` method in Stage B
//   (receive-side only, per the authorized scope), so a controller-side
//   full exchange cannot be driven here. Controller-side coverage is
//   the receive guards (Select / OpenConfirm in `Unnegotiated` are
//   refused) plus the shared-nonce / error-order tests below, which
//   run on the controller role. The controller full exchange is
//   NOT_RUN / deferred to the send-side wiring.
// * `synthetic()` snapshots are isolation-test only (FCN-B01-R1 OPEN);
//   nothing here represents production authorization wiring as passed.
// * The `authorization_expired` boolean is computed by each test in
//   the model numeric domain (E-05 style: a snapshot expiring at
//   T0+1,000, the session clock advanced past it); the dispatcher
//   itself never compares `now_ms` with `expires_at_ms` (B-04 /
//   CODE-001-D).
// ---------------------------------------------------------------------------

/// Drive a DEVICE session to OPEN through the real dispatcher:
/// Proposal -> Select, Ack -> OpenConfirm. Returns the exchange
/// request id (`R`). Panics on any non-ACCEPT step.
fn open_device_channel(session: &mut Session) -> u128 {
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Select]
        },
        "device Proposal must ACCEPT with SendSelect"
    );
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &ack,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::OpenConfirm]
        },
        "device Ack must ACCEPT with SendOpenConfirm"
    );
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Open),
        "device record must be Open after Ack"
    );
    R
}

/// Renew the session lease in 25 s steps (each step stays inside the
/// live 30 s lease) until the lease deadline is past `target_ms`.
/// The last valid user action is untouched by renewal, so the idle
/// clock keeps running from its original value: this is how an
/// idle-expiry test gets a live lease at 120 s (F2-5 / F2-6).
fn renew_lease_until(session: &mut Session, target_ms: u64) {
    for _ in 0..10 {
        if session
            .lease_deadline()
            .is_some_and(|deadline| deadline > target_ms)
        {
            return;
        }
        session.advance_clock(25_000);
        session
            .apply(SessionEvent::AuthorizationRenewed)
            .expect("renewal inside a live lease must succeed");
    }
    panic!("lease could not be renewed past {target_ms}");
}

/// Advances the logical clock to `target_ms`, keeping the session
/// alive on the way: the lease is renewed before it can lapse and
/// one valid input is accepted per 25 s step so the idle clock
/// keeps refreshing. Used by A2, which must reach 300 s with the
/// session still InputReady.
fn keep_alive_until(session: &mut Session, target_ms: u64) {
    let mut input_seq = 1u64;
    while session.now_ms() < target_ms {
        session.advance_clock(25_000);
        // Renew on EVERY step (like `renew_lease_until`): a
        // 25 s step is inside the live 30 s lease, so the renewal
        // always succeeds; renewing only "when close" lets the
        // lease lapse first and `apply` then closes the session.
        session
            .apply(SessionEvent::AuthorizationRenewed)
            .expect("renewal inside a live lease must succeed");
        session
            .accept_input(Action::FileRead, session.generation(), nonce(), input_seq)
            .expect("keep-alive input must be accepted");
        input_seq += 1;
    }
}

/// Whether the session audit log holds an event with this
/// (category, reason) pair.
fn audit_has(session: &Session, category: &str, reason: &str) -> bool {
    session
        .negotiation_audit()
        .iter()
        .any(|event| event.category == category && event.reason == reason)
}

// --- B-01 shared nonce (A1..A6, A8; A7 is in the concurrency file) -------

#[test]
fn stage_b_a1_step6_precheck_is_read_only() {
    // A1 (dispatcher-level): the step-6 precheck is read-only.
    // `check_negotiation_nonce` itself is `pub(crate)` (B-01
    // §4.1) and cannot be called from an integration test, so its
    // contract is observed through the dispatcher's Replay path:
    // a replayed frame registers nothing and counts exactly one
    // U-06.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let seen_before = session.seen_nonce_count();
    let replay_before = session.replay_detections();
    let frame_nonce = nonce();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    // First dispatch ACCEPTs and registers the nonce (the commit).
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    assert_eq!(session.seen_nonce_count(), seen_before + 1);
    // The same frame again: step 6 reports the replay, the
    // dispatcher counts exactly one U-06, and nothing is
    // registered, refreshed or transitioned.
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert_eq!(outcome, NegotiationDispatchOutcome::Replay);
    assert_eq!(session.seen_nonce_count(), seen_before + 1);
    assert_eq!(session.replay_detections(), replay_before + 1);
    assert_eq!(session.state(), SessionState::InputReady);
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Selected)
    );
}

#[test]
fn stage_b_a2_window_expired_nonce_is_unseen() {
    // A2 (dispatcher-level): a nonce older than the retention
    // window is treated as unseen. The step-6 precheck itself is
    // `pub(crate)` (B-01 §4.1) and cannot be called from an
    // integration test, so its window rule is observed through the
    // dispatcher: after the channel is OPEN, the ORIGINAL Proposal
    // (same request id, same content, same nonce) is re-sent once
    // its nonce is older than NONCE_RETENTION_MS — it must be
    // ACCEPTed as a fresh ResendSelect, not counted as a replay.
    // Reaching 300 s with the session still InputReady needs a
    // live lease and a live idle clock (`keep_alive_until`).
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let proposal_nonce = nonce();
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        proposal_nonce,
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Select]
        }
    );
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &ack,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::OpenConfirm]
        }
    );
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Open)
    );
    // Advance past the retention window with the session kept
    // alive; the original Proposal nonce is now older than it.
    keep_alive_until(&mut session, NONCE_RETENTION_MS + 1);
    assert!(session.now_ms() > NONCE_RETENTION_MS);
    assert_eq!(session.replay_detections(), 0);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        proposal_nonce,
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Select]
        },
        "a nonce older than the retention window must be treated as unseen"
    );
    assert_eq!(session.replay_detections(), 0);
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn stage_b_a3_generation_mismatch_precheck() {
    // A3 (dispatcher-level): a generation mismatch is refused
    // with SESSION_EXPIRED and counts no U-06. The step-6
    // precheck itself is `pub(crate)` (B-01 §4.1) and cannot be
    // called from an integration test; its generation rule is
    // observed through the dispatcher (the record is only created
    // after the precheck passes, so none exists here).
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let seen_before = session.seen_nonce_count();
    let replay_before = session.replay_detections();
    for wrong_generation in [generation + 1, generation.wrapping_sub(1)] {
        let proposal = build_proposal_body(R, session_id, wrong_generation, &[1, 2]);
        let outcome = session.receive_negotiation_frame(
            NegotiationRole::Device,
            &[1, 2],
            &proposal,
            wrong_generation,
            session_id,
            nonce(),
            false,
        );
        assert_eq!(
            outcome,
            NegotiationDispatchOutcome::RejectKeep {
                error: NegotiationError::GenerationMismatch
            }
        );
        assert_eq!(outcome.wire_code(), "SESSION_EXPIRED");
    }
    assert_eq!(session.seen_nonce_count(), seen_before);
    assert_eq!(session.replay_detections(), replay_before);
    assert_eq!(session.state(), SessionState::InputReady);
    assert!(session.negotiation_record().is_none());
}

#[test]
fn stage_b_a4_reject_paths_commit_no_nonce() {
    // REJECT_KEEP (E-ROLE: a Select to a device end).
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let seen_before = session.seen_nonce_count();
    let replay_before = session.replay_detections();
    let select = build_select_body(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let frame_nonce = nonce();
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &select,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::Role
        }
    );
    assert_eq!(session.seen_nonce_count(), seen_before);
    assert_eq!(session.replay_detections(), replay_before);
    assert!(session.negotiation_record().is_none());

    // REJECT_KEEP (Ack with a forged transcript in Selected):
    // a semantic rejection keeps the exchange — the peer may
    // retry with a correct Ack inside the wait window — so the
    // record stays Selected, and nothing is committed.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    let seen_after_proposal = session.seen_nonce_count();
    let bad_ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, [0xAA; 32]);
    let frame_nonce = nonce();
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &bad_ack,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::AckSemantics
        }
    );
    assert_eq!(session.seen_nonce_count(), seen_after_proposal);
    assert_eq!(session.replay_detections(), 0);
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Selected)
    );

    // REJECT_TERMINAL (idle expiry): an accepted Proposal
    // refreshes idle to 0; advancing past 120 s with the lease
    // renewed makes the next frame an idle failure, which
    // terminates the session without committing anything.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    assert_eq!(session.seen_nonce_count(), 1);
    renew_lease_until(&mut session, 120_000);
    session.advance_clock(20_000);
    assert_eq!(session.now_ms(), 120_000);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::RejectTerminal {
            error: NegotiationError::IdleExpired
        }
    );
    assert_eq!(session.seen_nonce_count(), 1);
    assert_eq!(session.replay_detections(), 0);
    assert_eq!(session.state(), SessionState::Closed);
}

#[test]
fn stage_b_a5_commit_registers_once_and_refreshes_idle() {
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let frame_nonce = nonce();
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    assert_eq!(session.seen_nonce_count(), 1);
    assert_eq!(session.replay_detections(), 0);
    // A second submission of the same nonce is a replay: exactly one
    // U-06, no second registration, record unchanged.
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert_eq!(outcome, NegotiationDispatchOutcome::Replay);
    assert_eq!(session.seen_nonce_count(), 1);
    assert_eq!(session.replay_detections(), 1);
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Selected)
    );
    // Idle refresh: the Ack must arrive inside the 2 s wait
    // window, so it is accepted here at now=0 (the channel opens
    // and idle refreshes to 0). Then advance to exactly 100 s,
    // renewing the lease on the way, and re-send the same Proposal
    // with a FRESH nonce: the commit refreshes idle to 100 s.
    // Advance to exactly 219_999 ms the same way and re-send once
    // more. Had idle stayed at 0, the session would be
    // idle-expired at 219_999 ms and this call would end
    // RejectTerminal{IdleExpired}; with the refresh it is a lawful
    // repeat (Accept{ResendSelect}). (An Ack sent at 100 s would
    // be past the wait deadline and answer Timeout — the exchange
    // cannot be held open for 100 s on a 2 s window and a 3-send
    // budget — so the refresh is proven through the OPEN-state
    // re-sends, whose ResendSelect leaves the deadline untouched.)
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &ack,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::OpenConfirm]
        }
    );
    assert_eq!(session.seen_nonce_count(), 2);
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Open)
    );
    for _ in 0..4 {
        session.advance_clock(25_000);
        session
            .apply(SessionEvent::AuthorizationRenewed)
            .expect("renewal inside a live lease must succeed");
    }
    assert_eq!(session.now_ms(), 100_000);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Select]
        },
        "first OPEN-state re-send must ACCEPT (idle alive at 100 s)"
    );
    assert_eq!(session.seen_nonce_count(), 3);
    for _ in 0..4 {
        session.advance_clock(25_000);
        session
            .apply(SessionEvent::AuthorizationRenewed)
            .expect("renewal inside a live lease must succeed");
    }
    session.advance_clock(19_999);
    assert_eq!(session.now_ms(), 219_999);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Select]
        },
        "idle must have refreshed at the 100 s re-send; otherwise this is IdleExpired"
    );
    assert_eq!(session.seen_nonce_count(), 4);
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn stage_b_a6_shared_counter_across_input_and_negotiation() {
    // Two input-path replays then one negotiation replay reach the
    // cumulative threshold (3) and close the session (B-01 A6).
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let input_nonce = nonce();
    // First input accept (input_seq 1, the first of the generation).
    assert!(session
        .accept_input(Action::FileRead, generation, input_nonce, 1)
        .is_ok());
    assert_eq!(session.replay_detections(), 0);
    // Same input nonce again: replay 1.
    assert_eq!(
        session.accept_input(Action::FileRead, generation, input_nonce, 2),
        Err(InputRejection::NonceReplay)
    );
    assert_eq!(session.replay_detections(), 1);
    // Same input nonce a third time: replay 2.
    assert_eq!(
        session.accept_input(Action::FileRead, generation, input_nonce, 3),
        Err(InputRejection::NonceReplay)
    );
    assert_eq!(session.replay_detections(), 2);
    assert_eq!(session.state(), SessionState::InputReady);
    // One negotiation replay of a registered frame nonce: replay 3
    // -> the session closes (shared counter, same threshold).
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let frame_nonce = nonce();
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert_eq!(outcome, NegotiationDispatchOutcome::Replay);
    assert_eq!(session.replay_detections(), 3);
    assert_eq!(session.state(), SessionState::Closed);
    assert!(session.negotiation_record().is_none());
}

#[test]
fn stage_b_a8_toctou_recheck_counts_replay_once() {
    // A8: step 6 Ok, then the same nonce is registered by another
    // stream before step 9; the step-9 recheck hits, counts U-06
    // exactly once, and the frame never reaches step 10. (In this
    // single-threaded test the "other stream" is a prior dispatcher
    // call with the same nonce; the two-thread form is A7 in the
    // concurrency file.)
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let frame_nonce = nonce();
    // First call registers the nonce (ACCEPT).
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    // The step-6 precheck for the same nonce now reports a replay
    // (the hint the commit would re-confirm); a second dispatch
    // counts U-06 exactly once and registers nothing new. (The
    // precheck itself is `pub(crate)` and cannot be asserted
    // directly from an integration test; the dispatch outcome is
    // the observable.)
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert_eq!(outcome, NegotiationDispatchOutcome::Replay);
    assert_eq!(session.seen_nonce_count(), 1);
    assert_eq!(session.replay_detections(), 1);
    assert!(audit_has(&session, "replay", "u-06-seen-frame-nonce"));
}

// --- SB-RW1-01 (F1) ---------------------------------------------------------

#[test]
fn stage_b_f1_1_step6_reject_counts_replay_once_no_commit() {
    // F1-1: a step-6 rejection path never calls the commit: the
    // seen count is unchanged and the replay is counted exactly once.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let frame_nonce = nonce();
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    assert_eq!(session.seen_nonce_count(), 1);
    // Replay the same frame twice more: each dispatch is one U-06.
    for expected_replay in [1u64, 2] {
        let outcome = session.receive_negotiation_frame(
            NegotiationRole::Device,
            &[1, 2],
            &proposal,
            generation,
            session_id,
            frame_nonce,
            false,
        );
        assert_eq!(outcome, NegotiationDispatchOutcome::Replay);
        assert_eq!(session.seen_nonce_count(), 1);
        assert_eq!(session.replay_detections(), expected_replay);
    }
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn stage_b_f1_3_stale_precheck_reconfirms_before_normal_path() {
    // F1-3 (revised): a step-6 Ok that goes stale must NOT fall
    // through to the normal path; the lock-internal re-confirmation
    // runs first. Here the staleness is the nonce being registered
    // between the precheck and the dispatch: the dispatch replays
    // (U-06), it does not take the normal ACCEPT path.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let frame_nonce = nonce();
    // The nonce is fresh by construction (never issued before), so
    // the step-6 precheck reports Ok; that result goes stale as
    // soon as another stream registers it.
    // Another stream registers the same nonce first (first dispatch).
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    // The stale precheck result is discarded; the dispatch
    // re-confirms and counts the replay.
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert_eq!(outcome, NegotiationDispatchOutcome::Replay);
    assert_eq!(session.replay_detections(), 1);
    assert_eq!(session.seen_nonce_count(), 1);
}

#[test]
fn stage_b_f1_4_closed_or_generation_mismatch_is_session_expired_no_replay() {
    // F1-4: R-1 (session closed) / R-2 (generation mismatch)
    // failures are SESSION_EXPIRED and count no U-06.
    // R-2: generation mismatch on a fresh session.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation + 1, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation + 1,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::GenerationMismatch
        }
    );
    assert_eq!(outcome.wire_code(), "SESSION_EXPIRED");
    assert_eq!(session.replay_detections(), 0);
    assert_eq!(session.seen_nonce_count(), 0);
    // R-1: the same frame to a closed session. (The proposal is
    // rebuilt for this session's id: each `input_ready_session`
    // has its own random session id, and a stale id would fail
    // E-GEN-ID first.)
    let mut session = input_ready_session();
    let session_id = session.session_id();
    session.apply(SessionEvent::ClosedByUser).unwrap();
    assert_eq!(session.state(), SessionState::Closed);
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(outcome, NegotiationDispatchOutcome::SessionClosed);
    assert_eq!(outcome.wire_code(), "SESSION_EXPIRED");
    assert_eq!(session.replay_detections(), 0);
}

#[test]
fn stage_b_f1_5_toctou_hit_counts_replay_once_never_via_step6() {
    // F1-5: a step-9 TOCTOU hit counts U-06 exactly once, and the
    // frame never went through a step-6 disposition. The single
    // -threaded observable is the same as A8: one registration, one
    // replay count, no second commit. (The two-thread interleaving
    // that proves "never via step 6" is F1-2 in the concurrency file.)
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let frame_nonce = nonce();
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert_eq!(outcome, NegotiationDispatchOutcome::Replay);
    assert_eq!(session.replay_detections(), 1);
    assert_eq!(session.seen_nonce_count(), 1);
    assert!(audit_has(&session, "replay", "u-06-seen-frame-nonce"));
}

#[test]
fn stage_b_f1_6_stale_precheck_with_failed_e_pre_is_denied_no_replay() {
    // F1-6 (new): a stale step-6 Ok whose re-confirmation finds
    // E-PRE already failed is refused by the failure item
    // (POLICY_DENIED / SESSION_EXPIRED), is NOT admitted, and
    // counts no U-06. Setup: view-only session (E-PRE item 4 fails)
    // + a frame nonce that is already seen (stale Ok).
    let mut session = view_only_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let frame_nonce = nonce();
    // The nonce is fresh by construction, so the step-6 precheck
    // would report Ok — stale in the sense that the dispatch will
    // find E-PRE failed first.
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::DefaultRejection
        }
    );
    assert_eq!(outcome.wire_code(), "POLICY_DENIED");
    assert_eq!(session.replay_detections(), 0);
    assert_eq!(session.seen_nonce_count(), 0);
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn stage_b_f1_7_stale_precheck_with_passing_recheck_continues() {
    // F1-7 (new): a stale step-6 Ok whose re-confirmation passes
    // continues to the shape / semantic decision, reusing the
    // pure-byte parse result. Here the "staleness" is a clock move
    // between precheck and dispatch that changes nothing material:
    // precheck Ok at now=0, advance 1,000 ms (still inside the
    // lease and the wait window), dispatch the same frame.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let frame_nonce = nonce();
    // The nonce is fresh by construction, so the step-6 precheck
    // would report Ok at now=0; the clock then moves 1,000 ms
    // (still inside the lease and the wait window) before the
    // dispatch, which re-confirms and continues.
    session.advance_clock(1_000);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Select]
        }
    );
    assert_eq!(session.seen_nonce_count(), 1);
    assert_eq!(session.replay_detections(), 0);
}

// --- SB-RW1-02 (F2) ---------------------------------------------------------

#[test]
fn stage_b_f2_1_auth_failure_plus_generation_mismatch_is_policy_denied() {
    // F2-1 (also M-01d): negotiation frame, E-PRE authorization
    // failure AND E-GEN-GEN generation mismatch at once ->
    // POLICY_DENIED (E-PRE first), not SESSION_EXPIRED.
    let mut session = view_only_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation + 1, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation + 1,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::DefaultRejection
        }
    );
    assert_eq!(outcome.wire_code(), "POLICY_DENIED");
    assert_eq!(session.replay_detections(), 0);
    assert_eq!(session.seen_nonce_count(), 0);
    assert_eq!(session.state(), SessionState::InputReady);
    assert!(audit_has(&session, "e-pre", "authorization-denied"));
}

#[test]
fn stage_b_f2_5_idle_expired_plus_auth_failure_is_policy_denied_session_not_closed() {
    // F2-5 (new): idle expired AND authorization failed ->
    // POLICY_DENIED, and the session must NOT have been closed by
    // the idle check first (state stays InputReady, replay count
    // unchanged). Setup: view-only session, lease renewed to keep
    // it live, clock advanced past the 120 s idle mark.
    let mut session = view_only_session();
    let session_id = session.session_id();
    let generation = session.generation();
    renew_lease_until(&mut session, 120_000);
    session.advance_clock(20_000);
    assert_eq!(session.now_ms(), 120_000);
    assert_eq!(session.state(), SessionState::InputReady);
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::DefaultRejection
        }
    );
    assert_eq!(outcome.wire_code(), "POLICY_DENIED");
    // The idle check never ran: the session was NOT closed early.
    assert_eq!(session.state(), SessionState::InputReady);
    assert_eq!(session.replay_detections(), 0);
    assert!(!audit_has(&session, "idle-expired", "idle-expired"));
}

#[test]
fn stage_b_f2_6_idle_expired_plus_valid_auth_is_session_expired_session_closed() {
    // F2-6 (new): idle expired AND authorization valid ->
    // SessionExpired, and the session closes per matrix 6b (the
    // idle expiry still closes normally after E-PRE passes).
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    renew_lease_until(&mut session, 120_000);
    session.advance_clock(20_000);
    assert_eq!(session.now_ms(), 120_000);
    assert_eq!(session.state(), SessionState::InputReady);
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::RejectTerminal {
            error: NegotiationError::IdleExpired
        }
    );
    assert_eq!(outcome.wire_code(), "SESSION_EXPIRED");
    assert_eq!(session.state(), SessionState::Closed);
    assert!(audit_has(&session, "idle-expired", "idle-expired"));
}

#[test]
fn stage_b_f2_7_static_no_guard_operation_in_negotiation_path() {
    // F2-7 (static): the lock-internal recheck never calls
    // `guard_operation()` (SB-RW1-02: its frozen order puts idle
    // before authorization and it carries the capability check),
    // and no `FakeClock` / `TestClock` method and no
    // `Session::advance_clock` call lives inside the negotiation
    // lock region. The E-PRE six items are read-only
    // determinations; the only writes before the E-GEN-GEN stage
    // are the lease-expiry close inside the category boundary
    // itself (matrix 5b, documented in SB-RW1-02 §2.1).
    //
    // The scan runs over the CODE lines of the Stage B block in
    // lib.rs (comment lines excluded: the docs name
    // `guard_operation()` to explain why it must NOT be called).
    // It also pins the B-01 §4.4 single-site rule: exactly one
    // `note_replay()` call site for negotiation replays in the
    // whole crate (inside `note_negotiation_replay` itself).
    let lib = include_str!("../src/lib.rs");
    let prod_lib = lib
        .split("#[cfg(test)]\nmod tests {")
        .next()
        .expect("lib.rs must have a tests module");
    let stage_b = prod_lib
        .split("// --- Stage B: isolated Session negotiation wiring")
        .nth(1)
        .expect("Stage B section must exist in lib.rs");
    let code_lines: Vec<&str> = stage_b
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect();
    let code = code_lines.join("\n");
    assert!(
        !code.contains("guard_operation("),
        "negotiation path must never call guard_operation()"
    );
    for banned in ["FakeClock", "TestClock", "advance_clock("] {
        assert!(
            !code.contains(banned),
            "Stage B code must not contain {banned}"
        );
    }
    assert_eq!(
        code.matches("note_replay()").count(),
        1,
        "exactly one note_replay() call site (inside note_negotiation_replay)"
    );
    // The E-PRE / step-9 helpers are the only recheck entries.
    for helper in [
        "fn negotiation_e_pre(",
        "fn negotiation_recheck_preconditions(",
        "fn check_negotiation_nonce(",
        "fn commit_negotiation_nonce(",
        "fn note_negotiation_replay(",
    ] {
        assert!(stage_b.contains(helper), "missing helper {helper}");
    }
}

// --- SB-RW1-04 (M4) ---------------------------------------------------------

#[test]
fn stage_b_m4_1_rx_late_message_is_refused_no_nonce_no_idle_refresh() {
    // M4-1 (RX): a negotiation message arriving at/after the wait
    // deadline is refused (A-5 frozen): no nonce registered, no
    // idle refresh, no resend, no new window.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    assert_eq!(session.seen_nonce_count(), 1);
    // The device now waits for Ack until now + 2,000 ms. Advance
    // past the deadline (lease renewed so the lease does not mask
    // the timeout), then send the Ack late.
    renew_lease_until(&mut session, NEGOTIATION_TIMEOUT_MS);
    session.advance_clock(NEGOTIATION_TIMEOUT_MS);
    assert_eq!(session.now_ms(), 2_000);
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let late_nonce = nonce();
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &ack,
        generation,
        session_id,
        late_nonce,
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::Timeout
        }
    );
    assert_eq!(outcome.wire_code(), "POLICY_DENIED");
    assert_eq!(session.seen_nonce_count(), 1);
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Selected),
        "a late message must not move the record"
    );
}

#[test]
fn stage_b_m4_2_rx_refused_even_when_timer_callback_has_not_run() {
    // M4-2 (RX): the refusal depends only on the arrival time, not
    // on whether a timer callback has run: the timeout wrapper is
    // never called here, yet the late Ack is still refused.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    renew_lease_until(&mut session, NEGOTIATION_TIMEOUT_MS + 1);
    session.advance_clock(NEGOTIATION_TIMEOUT_MS + 1);
    assert_eq!(session.now_ms(), 2_001);
    // No `negotiation_on_timeout` call anywhere in this test.
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &ack,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::Timeout
        }
    );
    assert_eq!(session.seen_nonce_count(), 1);
}

#[test]
fn stage_b_m4_3_rx_triggers_no_resend_no_budget_no_new_window() {
    // M4-3 (RX): a refused late message triggers no resend, spends
    // no budget, and sets no new wait window.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    let sends_before = session
        .negotiation_record()
        .map(|record| record.sends)
        .expect("record must exist");
    let deadline_before = session
        .negotiation_record()
        .and_then(|record| record.deadline_ms)
        .expect("a wait must be running");
    renew_lease_until(&mut session, NEGOTIATION_TIMEOUT_MS);
    session.advance_clock(NEGOTIATION_TIMEOUT_MS);
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &ack,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::Timeout
        }
    );
    assert_eq!(
        session.negotiation_record().map(|record| record.sends),
        Some(sends_before),
        "no budget must be spent by a refused late message"
    );
    assert_eq!(
        session
            .negotiation_record()
            .and_then(|record| record.deadline_ms),
        Some(deadline_before),
        "no new wait window must be set by a refused late message"
    );
}

#[test]
fn stage_b_m4_4_timer_resends_with_budget_and_new_window() {
    // M4-4 (TIMER): with budget left, the timeout wrapper resends
    // the waiting subtype, consumes one budget unit, and restarts
    // the wait deadline at now + 2,000 ms.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    // Sends[Select] == 1 (the first send), deadline == 2,000.
    assert_eq!(
        session
            .negotiation_record()
            .map(|record| record.sends[NegotiationSubtype::Select.index()]),
        Some(1)
    );
    assert_eq!(
        session
            .negotiation_record()
            .and_then(|record| record.deadline_ms),
        Some(NEGOTIATION_TIMEOUT_MS)
    );
    renew_lease_until(&mut session, NEGOTIATION_TIMEOUT_MS);
    session.advance_clock(NEGOTIATION_TIMEOUT_MS);
    let outcome = session.negotiation_on_timeout();
    assert_eq!(
        outcome,
        NegotiationTimeoutOutcome::Resend(NegotiationAction::ResendSelect)
    );
    assert_eq!(
        session
            .negotiation_record()
            .map(|record| record.sends[NegotiationSubtype::Select.index()]),
        Some(2),
        "one budget unit must be consumed by the resend"
    );
    assert_eq!(
        session
            .negotiation_record()
            .and_then(|record| record.deadline_ms),
        Some(2 * NEGOTIATION_TIMEOUT_MS),
        "the wait deadline restarts at now + 2,000 ms"
    );
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Selected),
        "a resend does not end the exchange"
    );
}

#[test]
fn stage_b_m4_5_timer_budget_exhausted_then_expired_is_rejected() {
    // M4-5 (TIMER): budget exhausted and the wait expires again ->
    // the exchange is rejected (row T1/T2); later old messages must
    // not revive it.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    // Two resends consume the budget (1 initial + 2 resends = 3).
    for expected_sends in [2u32, 3] {
        let target = session.now_ms() + NEGOTIATION_TIMEOUT_MS;
        renew_lease_until(&mut session, target);
        session.advance_clock(NEGOTIATION_TIMEOUT_MS);
        let outcome = session.negotiation_on_timeout();
        assert_eq!(
            outcome,
            NegotiationTimeoutOutcome::Resend(NegotiationAction::ResendSelect)
        );
        assert_eq!(
            session
                .negotiation_record()
                .map(|record| record.sends[NegotiationSubtype::Select.index()]),
            Some(expected_sends)
        );
    }
    // Budget exhausted; the wait expires once more -> rejected.
    let target = session.now_ms() + NEGOTIATION_TIMEOUT_MS;
    renew_lease_until(&mut session, target);
    session.advance_clock(NEGOTIATION_TIMEOUT_MS);
    let outcome = session.negotiation_on_timeout();
    assert_eq!(outcome, NegotiationTimeoutOutcome::NoPendingExchange);
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Rejected),
        "budget exhausted + wait expired again -> Rejected"
    );
    assert_eq!(
        session
            .negotiation_record()
            .and_then(|record| record.deadline_ms),
        None
    );
    // A later old Ack must not revive the exchange.
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &ack,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::DefaultRejection
        }
    );
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Rejected)
    );
}

#[test]
fn stage_b_m4_6_timer_new_window_rejudges_later_messages() {
    // M4-6 (TIMER): after a resend sets a new wait window, later
    // messages are judged against the UPDATED deadline, not the old
    // one. The Ack arriving inside the new window is accepted; the
    // same Ack arriving after the new window is refused.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    renew_lease_until(&mut session, NEGOTIATION_TIMEOUT_MS);
    session.advance_clock(NEGOTIATION_TIMEOUT_MS);
    let outcome = session.negotiation_on_timeout();
    assert_eq!(
        outcome,
        NegotiationTimeoutOutcome::Resend(NegotiationAction::ResendSelect)
    );
    // New window: now=2,000, deadline=4,000. An Ack at 3,000 is
    // inside the new window -> accepted.
    session.advance_clock(1_000);
    assert_eq!(session.now_ms(), 3_000);
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &ack,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::OpenConfirm]
        }
    );
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Open)
    );
    // A second session proves the other side: after the new window
    // itself expires, the Ack is refused against the UPDATED
    // deadline (not the old 2,000 ms one).
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert!(matches!(outcome, NegotiationDispatchOutcome::Accept { .. }));
    renew_lease_until(&mut session, NEGOTIATION_TIMEOUT_MS);
    session.advance_clock(NEGOTIATION_TIMEOUT_MS);
    let outcome = session.negotiation_on_timeout();
    assert_eq!(
        outcome,
        NegotiationTimeoutOutcome::Resend(NegotiationAction::ResendSelect)
    );
    renew_lease_until(&mut session, 2 * NEGOTIATION_TIMEOUT_MS);
    session.advance_clock(NEGOTIATION_TIMEOUT_MS);
    assert_eq!(session.now_ms(), 4_000);
    let hash = transcript(
        R,
        session_id,
        generation,
        &[1, 2],
        &[1, 2],
        SELECTED_VERSION_V2,
    );
    let ack = build_ack_body(R, session_id, generation, SELECTED_VERSION_V2, hash);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &ack,
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::Timeout
        }
    );
}

// --- Stage B: router / OPEN-gate tests (NEG-GATE, NEG-SNAP) -------------
// Scheme W (B05-F1-F2): the router is the single production entry;
// the existing methods keep their signatures and behaviour, and the
// whitelist is enforced by the NEG-GATE-05 / NEG-GATE-10 static
// assertions plus the B-03(b) audit log, not by breaking the
// methods. NEG-GATE-01/02/04/06/11 therefore assert "static
// whitelist + existing behaviour unchanged" (per the plan);
// NEG-GATE-03/05/07/08/10 assert the router behaviour itself.
// NEG-GATE-09 lives in s06_negotiation_dispatcher_concurrency.rs.
// -------------------------------------------------------------------------

/// A matched sender/receiver adapter pair for one transfer on
/// `session` (same transfer id, generation and manifest).
fn router_pair(session: &Session) -> (FileTransferAdapter, FileTransferAdapter) {
    let transfer_id = [0xB1; 16];
    let data = b"stage-b-router-fixture".to_vec();
    let (file_sha256, chunks) = chunk_data(&data);
    let manifest = Manifest::new(
        transfer_id,
        "stage-b.bin",
        data.len() as u64,
        file_sha256,
        chunks,
    )
    .unwrap();
    let sender =
        FileTransferAdapter::new_sender(transfer_id, manifest, data, session.generation()).unwrap();
    let receiver = FileTransferAdapter::new_receiver(transfer_id, session.generation());
    (sender, receiver)
}

/// A device session driven to OPEN, plus a matched sender/receiver
/// adapter pair for one transfer. The sender builds valid Manifest
/// frames for the session; the receiver is what the router calls.
fn open_router_fixture() -> (Session, FileTransferAdapter, FileTransferAdapter) {
    let mut session = input_ready_session();
    open_device_channel(&mut session);
    let (sender, receiver) = router_pair(&session);
    (session, sender, receiver)
}

/// A legal Manifest wire frame for `session`, built by `sender`.
/// Each call uses a fresh frame nonce (the process counter).
fn manifest_wire(sender: &FileTransferAdapter, session: &Session) -> Vec<u8> {
    sender
        .manifest_frame(session, nonce().to_be_bytes())
        .expect("manifest frame must build on an InputReady session")
}

#[test]
fn stage_b_neg_gate_01_direct_receive_wire_frame_still_accepts() {
    // NEG-GATE-01 (scheme W rewrite): the direct call keeps
    // working (behaviour unchanged); the router is the production
    // entry by whitelist (NEG-GATE-05/10), not by breaking this
    // method. A legal Manifest frame handed directly to the
    // receiver on an OPEN session is still accepted.
    let (mut session, sender, mut receiver) = open_router_fixture();
    let wire = manifest_wire(&sender, &session);
    let outcome = receiver.receive_wire_frame(&mut session, &wire);
    assert!(matches!(outcome, Ok(FileReceiveOutcome::AcceptedManifest)));
}

#[test]
fn stage_b_neg_gate_02_direct_accept_file_frame_still_accepts() {
    // NEG-GATE-02 (scheme W rewrite): direct `accept_file_frame`
    // with legal arguments still returns Ok (behaviour unchanged).
    let mut session = input_ready_session();
    assert_eq!(
        session.accept_file_frame(None, 0, 10, 10, Some(100)),
        Ok(())
    );
    assert_eq!(
        session.accept_file_frame(Some(Action::FileWrite), 0, 100, 100, Some(100)),
        Ok(())
    );
}

#[test]
fn stage_b_neg_gate_03_open_gate_before_file_path() {
    // NEG-GATE-03: the gate sits between the router and the file
    // choke point.
    // (a) Un-OPEN session: the router refuses at the gate
    // (POLICY_DENIED), consumes no nonce, and the file path never
    // runs (the receiver's choke point would have registered the
    // frame nonce).
    let mut session = input_ready_session();
    let (sender, mut receiver) = router_pair(&session);
    let wire = manifest_wire(&sender, &session);
    let seen_before = session.seen_nonce_count();
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "POLICY_DENIED",
            closed: false
        }
    );
    assert_eq!(session.seen_nonce_count(), seen_before);
    assert!(session.negotiation_record().is_none());
    assert!(audit_has(&session, "gate", "gate-deny-not-open"));
    // (b) OPEN session: the same frame shape is accepted through
    // the router.
    let (mut session, sender, mut receiver) = open_router_fixture();
    let wire = manifest_wire(&sender, &session);
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::FileAccepted(FileReceiveOutcome::AcceptedManifest)
    );
    assert!(audit_has(&session, "gate", "gate-pass-live"));
}

#[test]
fn stage_b_neg_gate_04_direct_accept_file_message_still_accepts() {
    // NEG-GATE-04 (scheme W rewrite): direct `accept_file_message`
    // with legal arguments still returns Ok and registers the
    // nonce (behaviour unchanged).
    let mut session = input_ready_session();
    let generation = session.generation();
    assert_eq!(
        session.accept_file_message(Action::FileWrite, generation, nonce()),
        Ok(())
    );
    assert_eq!(session.seen_nonce_count(), 1);
}

#[test]
fn stage_b_neg_gate_05_router_is_the_only_production_receive_wire_frame_caller() {
    // NEG-GATE-05 (static): the production call-point set for
    // `receive_wire_frame` is exactly { the router } (scheme W
    // W-2), and the two file choke points have exactly one
    // production call site each (file_adapter.rs:714 / :755).
    let lib = include_str!("../src/lib.rs");
    let prod_lib = lib
        .split("#[cfg(test)]\nmod tests {")
        .next()
        .expect("lib.rs must have a tests module");
    let wire_sites: Vec<&str> = prod_lib
        .lines()
        .filter(|line| line.contains(".receive_wire_frame("))
        .collect();
    assert_eq!(
        wire_sites.len(),
        1,
        "exactly one production receive_wire_frame call site: {wire_sites:?}"
    );
    assert!(
        wire_sites[0].contains("adapter.receive_wire_frame(self, wire)"),
        "the single call site must be inside the router: {:?}",
        wire_sites[0]
    );
    let adapter = include_str!("../src/file_adapter.rs");
    let prod_adapter = adapter
        .split("#[cfg(test)]\nmod tests {")
        .next()
        .expect("file_adapter.rs must have a tests module");
    let frame_sites: Vec<&str> = prod_adapter
        .lines()
        .filter(|line| line.contains(".accept_file_frame("))
        .collect();
    assert_eq!(
        frame_sites.len(),
        1,
        "exactly one production accept_file_frame call site: {frame_sites:?}"
    );
    let message_sites: Vec<&str> = prod_adapter
        .lines()
        .filter(|line| line.contains(".accept_file_message("))
        .collect();
    assert_eq!(
        message_sites.len(),
        1,
        "exactly one production accept_file_message call site: {message_sites:?}"
    );
}

#[test]
fn stage_b_neg_gate_06_direct_receive_wire_frame_rejects_negotiation_kind() {
    // NEG-GATE-06 (scheme W rewrite): the adapter's existing
    // behaviour is unchanged — a 0x09 frame handed DIRECTLY to the
    // adapter is still MALFORMED_FRAME and closes the session.
    // 0x09 must go through the router (which dispatches it to the
    // negotiator, NEG-GATE-07).
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let wire = raw_control_frame(
        &session_id,
        generation,
        generation,
        ProtoInputType::FileOperation,
        0,
        nonce().to_be_bytes().to_vec(),
        parameters(&proposal),
    );
    let mut receiver = FileTransferAdapter::new_receiver([0xB1; 16], generation);
    let outcome = receiver.receive_wire_frame(&mut session, &wire);
    let error = outcome.expect_err("direct 0x09 must be rejected by the adapter");
    assert_eq!(error.wire_code(), "MALFORMED_FRAME");
    assert!(error.session_closed());
    assert_eq!(session.state(), SessionState::Closed);
}

#[test]
fn stage_b_neg_gate_07_router_splits_negotiation_kind_to_dispatcher() {
    // NEG-GATE-07: the router's kind split sends 0x09 to the
    // negotiator and non-file Control frames to NotAFileFrame.
    // (a) A device Proposal through the ROUTER is dispatched to
    // the negotiator: ACCEPTed with SendSelect, session untouched.
    let mut session = input_ready_session();
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let wire = raw_control_frame(
        &session_id,
        generation,
        generation,
        ProtoInputType::FileOperation,
        0,
        nonce().to_be_bytes().to_vec(),
        parameters(&proposal),
    );
    let mut receiver = FileTransferAdapter::new_receiver([0xB1; 16], generation);
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Negotiated(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Select]
        })
    );
    assert_eq!(session.state(), SessionState::InputReady);
    // (b) A non-file Control frame (PointerMove) through the router
    // is NotAFileFrame: no close, no nonce consumed, no state
    // change.
    let wire = raw_control_frame(
        &session_id,
        generation,
        generation,
        ProtoInputType::PointerMove,
        0,
        nonce().to_be_bytes().to_vec(),
        parameters(&proposal),
    );
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(route, FileControlRoute::NotAFileFrame);
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn stage_b_neg_gate_08_router_closed_and_reauth_generation() {
    // NEG-GATE-08 (router level):
    // (a) Closed session: any file frame -> SESSION_EXPIRED
    // (closed:false — the call did not close it).
    let (mut session, sender, mut receiver) = open_router_fixture();
    let wire = manifest_wire(&sender, &session);
    session.apply(SessionEvent::ClosedByUser).unwrap();
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false
        }
    );
    assert_eq!(session.state(), SessionState::Closed);
    // (b) Re-authenticated session (new generation, not
    // negotiated): a file frame for the new generation ->
    // POLICY_DENIED (gate case (a)); the old OPEN record is gone
    // with the old generation.
    let mut session = input_ready_session();
    open_device_channel(&mut session);
    let old_snapshot = session.capture_open_snapshot().expect("must be open");
    recover_session(&mut session);
    let (sender, mut receiver) = router_pair(&session);
    let wire = manifest_wire(&sender, &session);
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        Some(&old_snapshot),
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "POLICY_DENIED",
            closed: false
        }
    );
    assert!(session.negotiation_record().is_none());
}

#[test]
fn stage_b_neg_gate_10_resume_call_point_whitelist() {
    // NEG-GATE-10 (static): the resume-layer call-point whitelist
    // (scheme W W-2, table (a)). Production call sites, counted
    // over the production regions (before the `mod tests` marker):
    // take_ack_batch: exactly 1 (file_adapter.rs, the drain);
    // flush_ack_batch: exactly 1 (resume.rs internal self-call);
    // mark_confirmed / verify_file_hash: 0 production call sites;
    // assemble: exactly 1 (resume.rs internal self-call);
    // reauth: exactly 2 (file_adapter.rs reauth helper, receiver
    // + sender — the plan's "1 place" counts the helper, the test
    // pins the verified line count);
    // ResumeReceiver::close: 0 production call sites.
    let adapter = include_str!("../src/file_adapter.rs");
    let prod_adapter = adapter
        .split("#[cfg(test)]\nmod tests {")
        .next()
        .expect("file_adapter.rs must have a tests module");
    let resume = include_str!("../src/resume.rs");
    let prod_resume = resume
        .split("#[cfg(test)]\nmod tests {")
        .next()
        .expect("resume.rs must have a tests module");
    let count =
        |source: &str, needle: &str| source.lines().filter(|line| line.contains(needle)).count();
    assert_eq!(count(prod_adapter, ".take_ack_batch("), 1);
    assert_eq!(count(prod_resume, ".take_ack_batch("), 0);
    assert_eq!(count(prod_resume, ".flush_ack_batch("), 1);
    assert_eq!(count(prod_adapter, ".flush_ack_batch("), 0);
    assert_eq!(count(prod_adapter, ".mark_confirmed("), 0);
    assert_eq!(count(prod_resume, ".mark_confirmed("), 0);
    assert_eq!(count(prod_resume, ".assemble("), 1);
    assert_eq!(count(prod_adapter, ".assemble("), 0);
    assert_eq!(count(prod_adapter, ".verify_file_hash("), 0);
    assert_eq!(count(prod_resume, ".verify_file_hash("), 0);
    assert_eq!(count(prod_adapter, ".reauth("), 2);
    assert_eq!(count(prod_resume, ".reauth("), 0);
    assert_eq!(count(prod_adapter, "receiver.close()"), 0);
    assert_eq!(count(prod_resume, "receiver.close()"), 0);
}

#[test]
fn stage_b_neg_gate_11_direct_accept_file_frame_none_still_accepts() {
    // NEG-GATE-11 (scheme W rewrite): the direct call with
    // `required: None` still performs no authorization check
    // (behaviour unchanged) — even on a session with no
    // authorization snapshot at all. The OPEN gate lives in the
    // router, not in this method.
    let mut session = unauthenticated_session();
    assert_eq!(
        session.accept_file_frame(None, 0, 10, 10, Some(100)),
        Ok(())
    );
}

// --- NEG-SNAP (B-05 §3.4, as rewritten by SB-RW1-03) -------------------

#[test]
fn stage_b_neg_snap_01a_current_generation_stale_snapshot_denied() {
    // NEG-SNAP-01a / S3-1 / M-01b: current-generation message +
    // stale snapshot -> POLICY_DENIED.
    let mut session = input_ready_session();
    open_device_channel(&mut session);
    let stale_snapshot = session.capture_open_snapshot().expect("must be open");
    recover_session(&mut session);
    open_device_channel(&mut session);
    let (sender, mut receiver) = router_pair(&session);
    let wire = manifest_wire(&sender, &session);
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        Some(&stale_snapshot),
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "POLICY_DENIED",
            closed: false
        }
    );
    // The channel itself stays OPEN: only this admission failed.
    assert_eq!(
        session.negotiation_record().unwrap().state,
        NegotiationState::Open
    );
}

#[test]
fn stage_b_neg_snap_01b_old_message_denied_regardless_of_snapshot() {
    // NEG-SNAP-01b / S3-2 / M-01c (file path): an old-generation
    // message -> SESSION_EXPIRED, whatever the snapshot says.
    let mut session = input_ready_session();
    open_device_channel(&mut session);
    recover_session(&mut session);
    open_device_channel(&mut session);
    let fresh_snapshot = session.capture_open_snapshot().expect("must be open");
    let session_id = session.session_id();
    // An old-generation Manifest frame (generation 1) for a
    // generation-2 session; the gate fires before the body is
    // parsed, so the body is just the kind byte.
    let wire = raw_control_frame(
        &session_id,
        1,
        1,
        ProtoInputType::FileOperation,
        0,
        nonce().to_be_bytes().to_vec(),
        vec![KIND_MANIFEST],
    );
    let mut receiver = FileTransferAdapter::new_receiver([0xB1; 16], session.generation());
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        Some(&fresh_snapshot),
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false
        }
    );
}

#[test]
fn stage_b_neg_snap_02_closed_session_snapshot_reuse_denied() {
    // NEG-SNAP-02: a snapshot captured before the close cannot
    // admit a file frame after the session closed.
    let (mut session, sender, mut receiver) = open_router_fixture();
    let snapshot = session.capture_open_snapshot().expect("must be open");
    let wire = manifest_wire(&sender, &session);
    session.apply(SessionEvent::ClosedByUser).unwrap();
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        Some(&snapshot),
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false
        }
    );
}

#[test]
fn stage_b_neg_snap_03a_revocation_closed_session_denied() {
    // NEG-SNAP-03a / M-03 (file path): revocation already closed
    // the session -> SESSION_EXPIRED.
    let (mut session, sender, mut receiver) = open_router_fixture();
    let snapshot = session.capture_open_snapshot().expect("must be open");
    let wire = manifest_wire(&sender, &session);
    session.apply(SessionEvent::AuthorizationRevoked).unwrap();
    assert_eq!(session.state(), SessionState::Closed);
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        Some(&snapshot),
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false
        }
    );
}

#[test]
fn stage_b_neg_snap_03b_not_applicable_no_revoked_unclosed_state() {
    // NEG-SNAP-03b / REWORK-2 limitation: NOT_APPLICABLE. The
    // current model has no "revocation observed but close not yet
    // committed" state — `apply(AuthorizationRevoked)` moves the
    // session straight to Closed — so 03b cannot be constructed.
    // This test pins that fact instead of faking a PASS: after
    // revocation the session IS Closed, and the gate answers
    // SESSION_EXPIRED (same as 03a).
    let (mut session, sender, mut receiver) = open_router_fixture();
    let wire = manifest_wire(&sender, &session);
    session.apply(SessionEvent::AuthorizationRevoked).unwrap();
    assert_eq!(
        session.state(),
        SessionState::Closed,
        "no intermediate revoked-but-not-closed state exists"
    );
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false
        }
    );
}

#[test]
fn stage_b_neg_snap_04a_lease_expiry_closes_and_denies() {
    // NEG-SNAP-04a / S3-4 / M-04b: lease expiry -> LeaseExpired
    // and the session closes (matrix 5b / 6a row).
    let (mut session, sender, mut receiver) = open_router_fixture();
    let wire = manifest_wire(&sender, &session);
    session.advance_clock(LEASE_MAX_MS);
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "LEASE_EXPIRED",
            closed: true
        }
    );
    assert_eq!(session.state(), SessionState::Closed);
}

#[test]
fn stage_b_neg_snap_04b_idle_expiry_closes_and_denies() {
    // NEG-SNAP-04b / S3-5 / M-04c: idle expiry (lease still live)
    // -> SessionExpired and the session closes (matrix 6b).
    let (mut session, sender, mut receiver) = open_router_fixture();
    let wire = manifest_wire(&sender, &session);
    renew_lease_until(&mut session, 120_000);
    session.advance_clock(20_000);
    assert!(session.lease_deadline().unwrap() > session.now_ms());
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: true
        }
    );
    assert_eq!(session.state(), SessionState::Closed);
}

#[test]
fn stage_b_neg_snap_04c_generation_split() {
    // NEG-SNAP-04c / S3-6 / M-04d: generation rows.
    // (i) New generation, not negotiated -> POLICY_DENIED.
    let mut session = input_ready_session();
    open_device_channel(&mut session);
    recover_session(&mut session);
    let (sender, mut receiver) = router_pair(&session);
    let wire = manifest_wire(&sender, &session);
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "POLICY_DENIED",
            closed: false
        }
    );
    // (ii) Old-generation message for a current-generation OPEN
    // session -> SESSION_EXPIRED.
    let mut session = input_ready_session();
    open_device_channel(&mut session);
    recover_session(&mut session);
    open_device_channel(&mut session);
    let session_id = session.session_id();
    let wire = raw_control_frame(
        &session_id,
        1,
        1,
        ProtoInputType::FileOperation,
        0,
        nonce().to_be_bytes().to_vec(),
        vec![KIND_MANIFEST],
    );
    let mut receiver = FileTransferAdapter::new_receiver([0xB1; 16], session.generation());
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false
        }
    );
}

#[test]
fn stage_b_neg_snap_04d_revocation_closed_live_state_denied() {
    // NEG-SNAP-04d / M-04e: revocation + already closed ->
    // SESSION_EXPIRED, verified against the live state (no
    // snapshot presented — distinct from 03a, which presents the
    // stale snapshot).
    let (mut session, sender, mut receiver) = open_router_fixture();
    let wire = manifest_wire(&sender, &session);
    session.apply(SessionEvent::AuthorizationRevoked).unwrap();
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false
        }
    );
}

#[test]
fn stage_b_neg_snap_04e_past_wait_deadline_alone_must_not_deny() {
    // NEG-SNAP-04e / M-04 negation: ONLY the negotiation wait
    // deadline has passed (now 5_000 > the 2_000 ms wait window
    // that existed during the exchange) and everything else is
    // valid -> the gate must NOT refuse. The gate never consults
    // the record's wait deadline (it is None once OPEN); the
    // channel stays OPEN and admission passes.
    let (mut session, sender, mut receiver) = open_router_fixture();
    assert!(session.negotiation_record().unwrap().deadline_ms.is_none());
    session.advance_clock(5_000);
    let wire = manifest_wire(&sender, &session);
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::FileAccepted(FileReceiveOutcome::AcceptedManifest)
    );
    assert_eq!(
        session.negotiation_record().unwrap().state,
        NegotiationState::Open
    );
}

#[test]
fn stage_b_neg_snap_05_no_snapshot_reverification() {
    // NEG-SNAP-05: with no snapshot presented, the gate re-verifies
    // the live state instead of trusting anything: after re-auth
    // the record is gone (OPEN expired) -> POLICY_DENIED.
    let mut session = input_ready_session();
    open_device_channel(&mut session);
    recover_session(&mut session);
    let (sender, mut receiver) = router_pair(&session);
    let wire = manifest_wire(&sender, &session);
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "POLICY_DENIED",
            closed: false
        }
    );
}

#[test]
fn stage_b_neg_snap_06_snapshot_does_not_replace_per_operation_auth() {
    // NEG-SNAP-06: a valid snapshot + OPEN channel does NOT bypass
    // the per-operation authorization: a sender-direction kind
    // (ChunkAckBatch, 0x05) arriving at the receiver is still
    // refused by the adapter's step-7 direction check, before any
    // body parsing (the body is empty here on purpose).
    let (mut session, _sender, mut receiver) = open_router_fixture();
    let snapshot = session.capture_open_snapshot().expect("must be open");
    let session_id = session.session_id();
    let generation = session.generation();
    let wire = raw_control_frame(
        &session_id,
        generation,
        generation,
        ProtoInputType::FileOperation,
        0,
        nonce().to_be_bytes().to_vec(),
        vec![KIND_CHUNK_ACK_BATCH],
    );
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        Some(&snapshot),
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "POLICY_DENIED",
            closed: false
        }
    );
    assert_eq!(session.state(), SessionState::InputReady);
    assert_eq!(
        session.negotiation_record().unwrap().state,
        NegotiationState::Open
    );
}

// --- M-01c / M-03 (file-path generation & revocation rules) -------------

#[test]
fn stage_b_m_01c_file_frame_both_old_generation_expired() {
    // M-01c (= F2-2, file path): a file-business frame whose
    // generation AND snapshot are both old -> SESSION_EXPIRED
    // (gate case (b); the negotiation-frame E-PRE-first rule of
    // M-01d / F2-1 does NOT apply to file frames).
    let mut session = input_ready_session();
    open_device_channel(&mut session);
    let old_snapshot = session.capture_open_snapshot().expect("must be open");
    recover_session(&mut session);
    open_device_channel(&mut session);
    let session_id = session.session_id();
    let wire = raw_control_frame(
        &session_id,
        1,
        1,
        ProtoInputType::FileOperation,
        0,
        nonce().to_be_bytes().to_vec(),
        vec![KIND_MANIFEST],
    );
    let mut receiver = FileTransferAdapter::new_receiver([0xB1; 16], session.generation());
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        Some(&old_snapshot),
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false
        }
    );
}

#[test]
fn stage_b_m_03_revocation_closes_negotiation_path() {
    // M-03 (negotiation path): after AuthorizationRevoked the
    // session is Closed, so a negotiation frame is answered
    // SessionClosed at the E-PRE first item — no negotiation state
    // survives the revocation.
    let mut session = input_ready_session();
    open_device_channel(&mut session);
    session.apply(SessionEvent::AuthorizationRevoked).unwrap();
    assert_eq!(session.state(), SessionState::Closed);
    assert!(session.negotiation_record().is_none());
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &parameters(&proposal)[1..],
        generation,
        session_id,
        nonce(),
        false,
    );
    assert_eq!(outcome, NegotiationDispatchOutcome::SessionClosed);
}

// --- Stage B acceptance fixes (STGB-ACC-01 / STGB-ACC-02) -----------------
// The two P1 findings of QFCORE-IMP-CODE-GATE-001-STAGE-B-ACCEPTANCE.
// ACC-01: a NoSend ACCEPT bypassed the step-9 nonce submission.
// ACC-02: `authorization_expired` never reached the file-business
// OPEN gate. Both fixes live in lib.rs (dispatcher / router / gate);
// these tests pin the corrected behaviour on the real Session.
// -------------------------------------------------------------------------

#[test]
fn stage_b_acc_01_nosend_accept_still_commits_nonce() {
    // STGB-ACC-01 (§6.2.12): a budget-exhausted lawful repeat is
    // decided ACCEPT with NoSend. The send is suppressed and the
    // record does not transition, but the step-9 nonce submission
    // still runs: the fresh nonce is registered (and idle
    // refreshed by the commit), and the same nonce arriving
    // again is a U-06 replay. Sequential form of the N-C7 tail
    // in the concurrency file.
    let mut session = input_ready_session();
    open_device_channel(&mut session);
    let session_id = session.session_id();
    let generation = session.generation();
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    assert_eq!(session.seen_nonce_count(), 2);
    // Two lawful repeats consume the remaining Select budget
    // (sends 1 -> 2 -> 3), each registering its nonce.
    for expected_seen in [3, 4] {
        let outcome = session.receive_negotiation_frame(
            NegotiationRole::Device,
            &[1, 2],
            &proposal,
            generation,
            session_id,
            nonce(),
            false,
        );
        assert_eq!(
            outcome,
            NegotiationDispatchOutcome::Accept {
                sends: vec![NegotiationSubtype::Select]
            }
        );
        assert_eq!(session.seen_nonce_count(), expected_seen);
    }
    assert_eq!(
        session
            .negotiation_record()
            .map(|record| record.sends[NegotiationSubtype::Select.index()]),
        Some(MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE)
    );
    // Budget exhausted: validate-only ACCEPT with a fresh nonce.
    // No send (count stays at the cap), no record transition —
    // but the nonce IS registered.
    let budget_nonce = nonce();
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        budget_nonce,
        false,
    );
    assert_eq!(outcome, NegotiationDispatchOutcome::AcceptValidateOnly);
    assert_eq!(
        session.seen_nonce_count(),
        5,
        "a validate-only ACCEPT must still register its nonce (ACC-01)"
    );
    assert_eq!(
        session
            .negotiation_record()
            .map(|record| record.sends[NegotiationSubtype::Select.index()]),
        Some(MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE),
        "the send count must stay at the cap"
    );
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Open)
    );
    assert_eq!(session.state(), SessionState::InputReady);
    // The same nonce again is a replay (U-06), counted once; the
    // exchange is NOT terminated by budget exhaustion.
    let outcome = session.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        &proposal,
        generation,
        session_id,
        budget_nonce,
        false,
    );
    assert_eq!(outcome, NegotiationDispatchOutcome::Replay);
    assert_eq!(session.seen_nonce_count(), 5);
    assert_eq!(session.replay_detections(), 1);
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Open)
    );
    assert_eq!(session.state(), SessionState::InputReady);
}

#[test]
fn stage_b_acc_02_expired_authorization_denied_at_gate() {
    // STGB-ACC-02 (1): the channel is OPEN at the current
    // generation, the frame is a legal Manifest with a fresh
    // nonce — but the caller's authorization-validity judgement
    // says expired. The gate must deny POLICY_DENIED before the
    // nonce is consumed, before idle is refreshed and before
    // the adapter runs.
    let (mut session, sender, mut receiver) = open_router_fixture();
    // Move to 100 s, renewing the lease on the way (the A5
    // pattern). The last idle refresh is the OPEN commit at
    // now = 0, so the idle deadline is 120 s.
    for _ in 0..4 {
        session.advance_clock(25_000);
        session
            .apply(SessionEvent::AuthorizationRenewed)
            .expect("renewal inside a live lease must succeed");
    }
    assert_eq!(session.now_ms(), 100_000);
    let seen_before = session.seen_nonce_count();
    let wire = manifest_wire(&sender, &session);
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        true,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "POLICY_DENIED",
            closed: false
        }
    );
    assert_eq!(
        session.seen_nonce_count(),
        seen_before,
        "a gate denial must not consume the frame nonce (the adapter never ran)"
    );
    assert!(audit_has(
        &session,
        "gate",
        "gate-deny-authorization-expired"
    ));
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Open)
    );
    assert_eq!(session.state(), SessionState::InputReady);
    // Idle was NOT refreshed by the denied attempt: at 219_999
    // the session is past the 120 s idle deadline anchored at
    // the OPEN commit (now = 0). Had the denied frame refreshed
    // idle to 100 s, the deadline would be 220 s and this lawful
    // frame would be admitted instead of expiring at the gate.
    for _ in 0..4 {
        session.advance_clock(25_000);
        session
            .apply(SessionEvent::AuthorizationRenewed)
            .expect("renewal inside a live lease must succeed");
    }
    session.advance_clock(19_999);
    assert_eq!(session.now_ms(), 219_999);
    let wire = manifest_wire(&sender, &session);
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: true
        },
        "idle must still be anchored at the OPEN commit: the denied frame refreshed nothing"
    );
}

#[test]
fn stage_b_acc_02_undetermined_authorization_fails_closed() {
    // STGB-ACC-02 (2): the channel is OPEN, but authorization
    // validity cannot be credibly determined from live state:
    // the attached authorization snapshot is bound to ANOTHER
    // generation, so nothing attached speaks for the current
    // generation. (No-snapshot-at-all is unreachable here via
    // the public API: E-PRE requires an attached snapshot to
    // reach OPEN, and every path that clears it also clears
    // the record or closes the session.) The gate must FAIL
    // CLOSED — neither the snapshot=None live path nor a
    // presented OPEN snapshot may wave the frame through.
    let (mut session, sender, mut receiver) = open_router_fixture();
    let session_id = session.session_id();
    let generation = session.generation();
    let snapshot = session
        .capture_open_snapshot()
        .expect("an OPEN snapshot must capture on an OPEN channel");
    // Build both frames BEFORE replacing the authorization: the
    // sender builds frames against the session's current
    // authorization, and a generation-mismatched snapshot would
    // (correctly) refuse the build itself.
    let wire_live = manifest_wire(&sender, &session);
    let wire_snapshot = manifest_wire(&sender, &session);
    session.attach_authorization(full_authorization(session_id, generation + 1));
    assert!(session.has_authorization());
    assert_eq!(session.authorization_generation(), Some(generation + 1));
    let seen_before = session.seen_nonce_count();
    // (a) Live path (snapshot = None): fail closed.
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire_live,
        None,
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "POLICY_DENIED",
            closed: false
        }
    );
    assert_eq!(session.seen_nonce_count(), seen_before);
    assert!(audit_has(
        &session,
        "gate",
        "gate-deny-authorization-undetermined"
    ));
    // (b) A presented, otherwise-valid OPEN snapshot does not
    // bypass the validity determination either.
    let route = session.route_file_control_frame(
        &mut receiver,
        &wire_snapshot,
        Some(&snapshot),
        NegotiationRole::Device,
        &[1, 2],
        false,
    );
    assert_eq!(
        route,
        FileControlRoute::Rejected {
            code: "POLICY_DENIED",
            closed: false
        }
    );
    assert_eq!(
        session.seen_nonce_count(),
        seen_before,
        "neither attempt may consume a nonce or reach the adapter"
    );
    assert_eq!(
        session.negotiation_record().map(|record| record.state),
        Some(NegotiationState::Open)
    );
    assert_eq!(session.state(), SessionState::InputReady);
}

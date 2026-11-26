//! QFCORE-S06-CONTROLLER-SEND-GATE-001 C2: two-end isolated in-memory
//! negotiation tests (contract §12.3, CS-T01..CS-T13).
//!
//! Scope: two REAL `Session` objects (Controller + Device) completing the
//! four-message exchange (Proposal -> Select -> Ack -> OpenConfirm) purely
//! in memory. No real QUIC, socket, relay or file-channel I/O. No
//! production code is touched by this file.
//!
//! # The two-end rig (one logical session, two endpoint objects)
//!
//! `Session::new()` mints a TEST-ONLY per-object id from a process
//! counter, so two fresh objects can never share a `session_id` — yet
//! the protocol binds every message to the session id (`decide`
//! E-GEN-ID) and both ends of one logical session must carry the SAME
//! id in production (the id is the session's identity, agreed at
//! handshake). The rig therefore builds ONE base session, drives it to
//! `InputReady`, and `Clone`s it: the clone is a second, fully owned
//! `Session` object with the same logical `session_id` and generation,
//! after which each end is configured with its own role and evolves
//! independently — its own record, its own authorization snapshot
//! object, its own `seen_nonces`, its own clock. Cloning is a public
//! API (`Session: Clone`); it touches no private field and forges no
//! message. Everything after the clone point diverges: a mutation of
//! one end is never visible to the other.
//!
//! # The bridge (contract §4.3 / §4.4 / §7)
//!
//! The test-local bridge is the ONLY transfer layer:
//!
//! * It takes an immutable [`NegotiationSendIntent`] produced by a real
//!   `Session` method, checks the §7 discard predicate against the
//!   SOURCE session's live state (`deliverable`), and only then hands
//!   the intent's canonical body to the peer's real
//!   `receive_negotiation_frame` entry.
//! * It generates a FRESH outer frame nonce for every actual frame
//!   send (process counter `nonce()`); a repeat delivery of the same
//!   intent re-encapsulates with a NEW nonce. Byte-for-byte replay
//!   (same body, same nonce) is delivered only by the explicit
//!   `deliver_frame` path, which is how the U-06 tests forge it.
//! * **Send-budget ledger (CS-C3-02).** Every `deliver_intent` call is
//!   classified by a per-rig [`BridgeLedger`] keyed by (exchange id,
//!   generation, direction, subtype). A delivery is a
//!   [`DeliveryKind::LawfulNewSend`] only when it consumes one
//!   unconsumed source `Session` decision token — i.e. the source's
//!   live `sends[subtype]` count exceeds the lawful deliveries the
//!   bridge has already made for that key. Re-delivering the same
//!   intent with no new source decision is a
//!   [`DeliveryKind::FixtureDuplicate`]: the frame still reaches the
//!   peer (the receiver's lawful-repeat handling is exactly what it
//!   exercises), but it counts for nothing on the source's send
//!   budget. The ledger also logs each decision's kind (`Initial` /
//!   `Timer` / `Reactive`, §三 CS-C3-02 taxonomy) at the point the
//!   bridge observes the production, and
//!   [`BridgeLedger::assert_reconciled`] checks, per key, that lawful
//!   deliveries never exceed Session-authorized sends and that neither
//!   exceeds the frozen cap of 3. Intents for one (exchange, subtype)
//!   are byte-identical across decisions, so the ledger accounts
//!   decision *tokens*, not intent object identity: a delivery
//!   consumes the oldest unconsumed token for its key.
//! * `deliver_frame` is the RAW frame-injection path (replays,
//!   forgeries, concurrent races). It never touches the ledger and
//!   never counts as a lawful bridge delivery; a lawful first delivery
//!   must go through `deliver_intent`.
//! * Materialization happens inside the same `&mut Session` borrow
//!   that ran the receive/timer call that produced the send, with no
//!   intervening `Session` access (§4.4: the session lock IS the
//!   caller's exclusive `&mut Session` borrow; the bridge functions
//!   below hold that borrow across receive + materialize).
//! * The bridge never calls pure-layer functions (`apply_*`,
//!   `decide`, `on_timeout`), never reads or writes a `Session`
//!   private field, and never holds or merges either end's
//!   `seen_nonces`.
//! * Hand-built bodies (`build_*_body`) appear ONLY where the test
//!   must forge an unlawful inbound frame (negative inputs, T08 /
//!   T10 variants). Every lawful message in every positive flow is a
//!   real intent produced by a real `Session`.
//! * `AuthorizationSnapshot::synthetic` is the isolation-test
//!   annotation only; nothing here is production authorization
//!   evidence (contract §11 OPEN-3).
//!
//! # Clocks
//!
//! Each `Session` owns its own monotonic `now_ms`. Timer tests advance
//! ONLY the clock of the end whose timer fires: advancing both clocks
//! in lockstep would also expire the peer's wait deadline and is not a
//! faithful interleaving (production ends run separate timer tasks).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use qfcore_protocol::file_adapter::{FileReceiveOutcome, FileTransferAdapter};
use qfcore_protocol::file_transfer::{chunk_data, Manifest};
use qfcore_protocol::negotiation::{
    action_send_subtype, compute_transcript_hash, decode_negotiation_body, encode_ack,
    encode_open_confirm, is_open, FileControlRoute, NegotiationAction, NegotiationDispatchOutcome,
    NegotiationError, NegotiationMessage, NegotiationRole, NegotiationSendIntent, NegotiationState,
    NegotiationSubtype, NegotiationTimeoutOutcome, ACK_BODY_LEN, COMMON_HEADER_LEN,
    MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE, NEGOTIATION_KIND, NEGOTIATION_TIMEOUT_MS,
    OPEN_CONFIRM_BODY_LEN, PROTOCOL_ID, SELECTED_VERSION_EXPLICIT_REJECT, SELECTED_VERSION_V2,
    SUBTYPE_ACK, SUBTYPE_OPEN_CONFIRM, SUBTYPE_PROPOSAL, SUBTYPE_SELECT,
};
use qfcore_protocol::{
    Action, AuthorizationSnapshot, Capability, InputRejection, Session, SessionEvent, SessionState,
    ANOMALY_CLOSE_THRESHOLD,
};

/// Exchange id used by every scenario unless a test says otherwise
/// (same constant as `s06_negotiation_dispatcher.rs`).
const R: u128 = 0xA11CE;
/// Second exchange id (`R2 != R`).
const R2: u128 = 0xA11CF;

/// Fresh frame nonce per call: a process-wide counter as a 128-bit
/// big-endian value. Never reused inside one test process; replay
/// variants explicitly reuse a seen nonce. (Copied from
/// `s06_negotiation_dispatcher.rs`; a test counter, never production
/// randomness.)
static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn nonce() -> u128 {
    NONCE_COUNTER.fetch_add(1, Ordering::Relaxed) as u128
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u128(out: &mut Vec<u8>, v: u128) {
    out.extend_from_slice(&v.to_be_bytes());
}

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

/// Transcript for a Select / Ack / OpenConfirm over the canonical
/// inputs. Used ONLY to forge inbound bodies for negative tests.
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

/// Full-capability synthetic snapshot (copied from
/// `s06_negotiation_dispatcher.rs`). Isolation annotation only.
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

fn audit_has(session: &Session, category: &str, reason: &str) -> bool {
    session
        .negotiation_audit()
        .iter()
        .any(|event| event.category == category && event.reason == reason)
}

/// A matched sender/receiver adapter pair for one transfer on
/// `session` (copied from `s06_negotiation_dispatcher.rs`).
fn router_pair(session: &Session) -> (FileTransferAdapter, FileTransferAdapter) {
    let transfer_id = [0xB1; 16];
    let data = b"stage-b-controller-send-fixture".to_vec();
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

fn manifest_wire(sender: &FileTransferAdapter, session: &Session) -> Vec<u8> {
    sender
        .manifest_frame(session, nonce().to_be_bytes())
        .expect("manifest frame must build on an InputReady session")
}

// ---------------------------------------------------------------------------
// Two-end rig
// ---------------------------------------------------------------------------

/// Two real `Session` objects for ONE logical session: the same
/// `session_id` and generation, each with its own record,
/// authorization snapshot object, nonce set and clock (see file
/// header for why the shared id comes from `Clone`).
struct TwoEnds {
    controller: Session,
    device: Session,
    /// CS-C3-02 send-budget ledger for this rig's bridge traffic.
    /// Owned by the rig so every bridge call in a scenario shares
    /// one account; tests that destructure the ends (CS-T10/T11)
    /// ignore it with `..`.
    ledger: BridgeLedger,
}

impl TwoEnds {
    fn session_id(&self) -> [u8; 16] {
        let id = self.controller.session_id();
        debug_assert_eq!(id, self.device.session_id(), "ends share one session id");
        id
    }

    fn generation(&self) -> u64 {
        let gen = self.controller.generation();
        debug_assert_eq!(gen, self.device.generation(), "ends share one generation");
        gen
    }
}

fn two_ends_with_versions(controller_versions: &[u16], device_versions: &[u16]) -> TwoEnds {
    let mut base = Session::new();
    let session_id = base.session_id();
    base.attach_authorization(full_authorization(session_id, 1));
    drive_to_input_ready(&mut base);
    // Clone BEFORE configuring endpoints: the two objects share the
    // logical session id / generation and diverge from here on.
    let mut controller = base.clone();
    let mut device = base;
    controller
        .configure_negotiation_endpoint(NegotiationRole::Controller, controller_versions)
        .expect("controller endpoint config must succeed");
    device
        .configure_negotiation_endpoint(NegotiationRole::Device, device_versions)
        .expect("device endpoint config must succeed");
    TwoEnds {
        controller,
        device,
        ledger: BridgeLedger::default(),
    }
}

fn two_ends() -> TwoEnds {
    two_ends_with_versions(&[1, 2], &[1, 2])
}

// ---------------------------------------------------------------------------
// Record readers (terse assertions)
// ---------------------------------------------------------------------------

fn record_state(session: &Session) -> Option<NegotiationState> {
    session.negotiation_record().map(|record| record.state)
}

fn sends(session: &Session, subtype: NegotiationSubtype) -> u32 {
    session
        .negotiation_record()
        .map(|record| record.sends[subtype.index()])
        .unwrap_or(0)
}

fn deadline(session: &Session) -> Option<u64> {
    session
        .negotiation_record()
        .and_then(|record| record.deadline_ms)
}

fn session_is_open(session: &Session) -> bool {
    session.negotiation_record().map(is_open).unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Bridge (contract §4.3 / §4.4 / §7)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// CS-C3-02 send-budget ledger (test-only, per rig; ruling §三 CS-C3-02)
// ---------------------------------------------------------------------------

/// Direction of a bridge delivery, from the SOURCE end's role.
/// Statistics are kept per (exchange id, direction, subtype).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BridgeDirection {
    ControllerToDevice,
    DeviceToController,
}

impl BridgeDirection {
    /// The direction a `Session` with this endpoint role sends in.
    fn for_source_role(role: NegotiationRole) -> Self {
        match role {
            NegotiationRole::Controller => BridgeDirection::ControllerToDevice,
            NegotiationRole::Device => BridgeDirection::DeviceToController,
        }
    }

    /// The direction a delivery's RECEIVER sends its replies in.
    fn opposite(self) -> Self {
        match self {
            BridgeDirection::ControllerToDevice => BridgeDirection::DeviceToController,
            BridgeDirection::DeviceToController => BridgeDirection::ControllerToDevice,
        }
    }
}

/// The direction the intent's subtype travels in: the controller
/// sends Proposal/Ack, the device sends Select/OpenConfirm
/// (contract §8.2).
fn direction_for_subtype(subtype: NegotiationSubtype) -> BridgeDirection {
    match subtype {
        NegotiationSubtype::Proposal | NegotiationSubtype::Ack => {
            BridgeDirection::ControllerToDevice
        }
        NegotiationSubtype::Select | NegotiationSubtype::OpenConfirm => {
            BridgeDirection::DeviceToController
        }
    }
}

/// How the source `Session` produced one send decision (ruling §三
/// CS-C3-02 taxonomy). `Initial` is the `begin_controller_negotiation`
/// Proposal; `Timer` is a `negotiation_on_timeout` resend;
/// `Reactive` is a resend produced by a lawful inbound ACCEPT.
/// `UntrackedProduction` is the honest fallback: the decision was
/// produced on a path the ledger does not observe (a raw
/// `deliver_frame` injection or a direct `receive_negotiation_frame`
/// call, e.g. CS-T12c) and only becomes visible when a later lawful
/// delivery consumes its token. It never appears in scenarios that
/// drive every production through the tracked bridge / `fire_timer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendDecisionKind {
    Initial,
    Timer,
    Reactive,
    UntrackedProduction,
}

/// Classification of one bridge delivery attempt (ruling §三 CS-C3-02).
/// `delivered` still reports whether a frame reached the peer's real
/// receive entry: a `FixtureDuplicate` IS delivered (the receiver's
/// lawful-repeat handling is exactly what it exercises) — it is
/// simply not counted as a source-authorized new send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryKind {
    /// Consumed one unconsumed source decision token: the source
    /// `Session` made this send decision and spent one budget unit.
    LawfulNewSend,
    /// The same intent re-delivered with no new source decision:
    /// simulated abnormal input. The frame still reaches the peer,
    /// but it counts for nothing on the source's send budget.
    FixtureDuplicate,
    /// Byte-for-byte replay of an old outer nonce (raw-frame path
    /// only): the U-06 path, never a lawful new send.
    ByteReplay,
    /// A hand-built or concurrently injected raw frame (raw-frame path
    /// only): not a lawful bridge delivery at all.
    RawInjection,
    /// The §7 discard predicate refused the intent: no frame was
    /// sent, no nonce minted, no token consumed.
    Discarded,
}

/// One ledger key: one (exchange, generation, direction, subtype)
/// send stream. Generation is carried so a reused exchange id in a
/// new generation can never merge two exchanges' accounts; the
/// ruling's statistic is reported per (exchange, direction, subtype).
/// The subtype is stored as its `index()` because
/// `NegotiationSubtype` has no `Ord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct LedgerKey {
    exchange_id: u128,
    generation: u64,
    direction: BridgeDirection,
    subtype_index: u8,
}

impl LedgerKey {
    fn for_intent(intent: &NegotiationSendIntent, direction: BridgeDirection) -> Self {
        LedgerKey {
            exchange_id: intent.exchange_id(),
            generation: intent.generation(),
            direction,
            subtype_index: intent.subtype().index() as u8,
        }
    }

    fn subtype(self) -> NegotiationSubtype {
        match self.subtype_index {
            0 => NegotiationSubtype::Proposal,
            1 => NegotiationSubtype::Select,
            2 => NegotiationSubtype::Ack,
            _ => NegotiationSubtype::OpenConfirm,
        }
    }
}

/// Per-key account: which decisions the source `Session` made, in
/// token order, and how many of them the bridge lawfully delivered.
#[derive(Debug, Default)]
struct LedgerKeyState {
    /// Decision kinds by token index (position 0 == token 1).
    decisions: Vec<SendDecisionKind>,
    /// Lawful bridge deliveries: each consumed one distinct token.
    lawful: u32,
    /// Fixture-duplicate deliveries: frames that reached the peer
    /// with no token left to consume.
    fixture_duplicates: u32,
}

/// CS-C3-02 bridge send-budget ledger (test-only, per rig). The
/// accounting model is decision tokens, not intent object identity:
/// intents for one (exchange, subtype) are byte-identical across
/// decisions (contract §4.3 / CS-T12), so a lawful delivery consumes
/// the OLDEST unconsumed token for its key. `sends[subtype]` on the
/// source `Session` is the number of tokens minted — each decision
/// consumed exactly one budget unit (contract §8) — so lawful
/// deliveries must never exceed it, and neither may exceed the
/// frozen cap of 3.
#[derive(Debug, Default)]
struct BridgeLedger {
    entries: BTreeMap<LedgerKey, LedgerKeyState>,
}

impl BridgeLedger {
    /// Record that the source `Session` just produced one send
    /// decision of `kind` for `key`, as its `token`-th decision
    /// (1-based; the token index is the source's live
    /// `sends[subtype]` count right after the decision). Called by
    /// `fire_timer` (Timer) and by `deliver_intent` when it
    /// materializes the peer's reactive intents (Reactive). `Initial`
    /// is never recorded here: `begin_controller_negotiation` has no
    /// ledger in scope, so token 1 of a Proposal stream is back-filled
    /// (see `inferred_kind`) when an earlier token is first needed.
    fn note_decision(&mut self, key: LedgerKey, kind: SendDecisionKind, token: u32) {
        let state = self.entries.entry(key).or_default();
        // Fill any earlier tokens the ledger never saw produced.
        while state.decisions.len() as u32 + 1 < token {
            let missing = state.decisions.len() as u32 + 1;
            state.decisions.push(Self::inferred_kind(key, missing));
        }
        if state.decisions.len() as u32 + 1 == token {
            state.decisions.push(kind);
        }
        // Else this token was already recorded (back-filled at an
        // earlier consumption); the recorded kind stands. This is
        // unreachable in practice: a token exists only because its
        // decision was already made, so no production of it can
        // arrive after its consumption.
    }

    /// The kind of a token the ledger never saw produced. Token 1 is
    /// always classifiable from the subtype alone: only
    /// `begin_controller_negotiation` produces the first Proposal
    /// (`Initial`, contract §8.2: the controller never resends
    /// Proposal on inbound traffic), and the first Select/Ack/
    /// OpenConfirm is always produced by a receive (`Reactive`). A
    /// later token with no production record came from an untracked
    /// path (raw frame / direct receive) and is labelled honestly
    /// instead of guessed.
    fn inferred_kind(key: LedgerKey, token: u32) -> SendDecisionKind {
        if token == 1 {
            if key.subtype() == NegotiationSubtype::Proposal {
                SendDecisionKind::Initial
            } else {
                SendDecisionKind::Reactive
            }
        } else {
            SendDecisionKind::UntrackedProduction
        }
    }

    /// Consume one decision token for `key` if the source `Session`
    /// has made more decisions than the bridge has lawfully delivered.
    /// `authorized` is the source's live `sends[subtype]` count.
    /// Returns `true` for a lawful new send, `false` for a fixture
    /// duplicate (which is then counted, not consumed).
    fn consume_token(&mut self, key: LedgerKey, authorized: u32) -> bool {
        let state = self.entries.entry(key).or_default();
        if state.lawful < authorized {
            state.lawful += 1;
            // Back-fill kinds for tokens the ledger never saw
            // produced (see `inferred_kind`).
            while state.decisions.len() < state.lawful as usize {
                let token = state.decisions.len() + 1;
                state.decisions.push(Self::inferred_kind(key, token as u32));
            }
            true
        } else {
            state.fixture_duplicates += 1;
            false
        }
    }

    fn lawful(&self, key: LedgerKey) -> u32 {
        self.entries
            .get(&key)
            .map(|state| state.lawful)
            .unwrap_or(0)
    }

    fn fixture_duplicates(&self, key: LedgerKey) -> u32 {
        self.entries
            .get(&key)
            .map(|state| state.fixture_duplicates)
            .unwrap_or(0)
    }

    fn decisions(&self, key: LedgerKey) -> &[SendDecisionKind] {
        self.entries
            .get(&key)
            .map(|state| state.decisions.as_slice())
            .unwrap_or(&[])
    }

    /// The source `Session` for `key`'s direction.
    fn source<'a>(
        controller: &'a Session,
        device: &'a Session,
        direction: BridgeDirection,
    ) -> &'a Session {
        match direction {
            BridgeDirection::ControllerToDevice => controller,
            BridgeDirection::DeviceToController => device,
        }
    }

    /// Universal CS-C3-02 reconciliation (callable after any
    /// scenario): every lawful bridge delivery consumed a distinct
    /// `Session` decision, the ledger never claims more decisions
    /// than the `Session` made, and no (exchange, direction, subtype)
    /// stream exceeds the frozen cap of 3 — on either side.
    fn assert_reconciled(&self, controller: &Session, device: &Session) {
        for (key, state) in &self.entries {
            let src = Self::source(controller, device, key.direction);
            let authorized = sends(src, key.subtype());
            assert!(
                state.lawful <= authorized,
                "CS-C3-02: lawful bridge deliveries ({}) exceed Session-authorized sends ({}) \
                 for exchange {:#x} generation {} {:?} {:?}",
                state.lawful,
                authorized,
                key.exchange_id,
                key.generation,
                key.direction,
                key.subtype()
            );
            assert!(
                authorized <= MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE,
                "CS-C3-02: Session-authorized sends ({authorized}) exceed the frozen cap of 3 \
                 for exchange {:#x} {:?} {:?}",
                key.exchange_id,
                key.direction,
                key.subtype()
            );
            assert!(
                state.lawful <= MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE,
                "CS-C3-02: lawful bridge deliveries ({}) exceed the frozen cap of 3 \
                 for exchange {:#x} {:?} {:?}",
                state.lawful,
                key.exchange_id,
                key.direction,
                key.subtype()
            );
            assert!(
                state.decisions.len() as u32 <= authorized,
                "CS-C3-02: ledger logged more decisions ({}) than the Session made ({authorized}) \
                 for exchange {:#x} {:?} {:?}",
                state.decisions.len(),
                key.exchange_id,
                key.direction,
                key.subtype()
            );
            assert!(
                state.decisions.len() >= state.lawful as usize,
                "CS-C3-02: a consumed token has no decision kind recorded \
                 for exchange {:#x} {:?} {:?}",
                key.exchange_id,
                key.direction,
                key.subtype()
            );
        }
    }

    /// Strict form for scenarios that drive EVERY production through
    /// the tracked bridge / `fire_timer`: the decision log is
    /// complete (one entry per `Session` decision) and fully
    /// classified — no `UntrackedProduction`.
    fn assert_fully_tracked(&self, controller: &Session, device: &Session) {
        self.assert_reconciled(controller, device);
        for (key, state) in &self.entries {
            let src = Self::source(controller, device, key.direction);
            let authorized = sends(src, key.subtype());
            assert_eq!(
                state.decisions.len() as u32,
                authorized,
                "CS-C3-02: decision log incomplete ({} logged, {authorized} authorized) \
                 for exchange {:#x} {:?} {:?}",
                state.decisions.len(),
                key.exchange_id,
                key.direction,
                key.subtype()
            );
            assert!(
                !state
                    .decisions
                    .contains(&SendDecisionKind::UntrackedProduction),
                "CS-C3-02: an untracked production reached the ledger \
                 for exchange {:#x} {:?} {:?}",
                key.exchange_id,
                key.direction,
                key.subtype()
            );
        }
    }

    /// One line per key for test logs: exchange, direction, subtype,
    /// decision kinds in token order, lawful vs authorized sends,
    /// fixture duplicates.
    fn summary(&self, controller: &Session, device: &Session) -> String {
        let mut lines = String::from("CS-C3-02 LEDGER (exchange, direction, subtype | decisions | lawful/authorized | fixture-dupes):");
        for (key, state) in &self.entries {
            let src = Self::source(controller, device, key.direction);
            let authorized = sends(src, key.subtype());
            lines.push_str(&format!(
                "\n  {:#x} gen {} {:?} {:?} | {:?} | {}/{} | {}",
                key.exchange_id,
                key.generation,
                key.direction,
                key.subtype(),
                state.decisions,
                state.lawful,
                authorized,
                state.fixture_duplicates
            ));
        }
        lines
    }
}

/// One bridge delivery attempt.
struct Delivery {
    /// False when the §7 discard predicate refused the intent: no
    /// frame was sent, no nonce consumed, no peer state touched.
    delivered: bool,
    /// CS-C3-02 classification of this attempt (lawful new send vs
    /// fixture duplicate vs replay vs raw injection vs discarded).
    kind: DeliveryKind,
    /// Outer frame nonce used for the actual frame send, if any.
    frame_nonce: Option<u128>,
    /// The peer's real dispatch outcome, if delivered.
    outcome: Option<NegotiationDispatchOutcome>,
    /// Intents materialized from the peer's send list, in order.
    intents: Vec<NegotiationSendIntent>,
}

/// §7.1 discard predicate against the SOURCE session's live state
/// (CS-C3-01): D1 requires the source to be `InputReady` (which also
/// covers `Closed` and `TransportLost` / `Recovering`, where a live
/// record and authorization may still be attached); D4 is the OR
/// authorization check `authorize_action(FileRead)` or
/// `authorize_action(FileWrite)`, which verifies the live snapshot
/// still binds this session id and generation and grants a file
/// capability — snapshot presence alone (`has_authorization`) is not
/// enough. The intent's `session_id` must also equal the source's.
fn deliverable(src: &Session, intent: &NegotiationSendIntent, authorization_expired: bool) -> bool {
    if src.state() != SessionState::InputReady {
        return false; // D1 (C0 §7.2: only InputReady may send)
    }
    if intent.generation() != src.generation() {
        return false; // D2
    }
    if intent.session_id() != src.session_id() {
        return false; // intent source binding (CS-C3-01)
    }
    match src.negotiation_record() {
        Some(record)
            if record.generation == src.generation()
                && record.negotiation_request_id == Some(intent.exchange_id()) => {}
        _ => return false, // D3
    }
    if src.authorize_action(Action::FileRead).is_err()
        && src.authorize_action(Action::FileWrite).is_err()
    {
        return false; // D4 (CS-C3-01: OR authorization, bound snapshot)
    }
    if authorization_expired {
        return false; // D5
    }
    true
}

/// Deliver one raw frame body to `dst`'s real receive entry with an
/// explicit outer frame nonce, then — in the SAME `&mut Session`
/// borrow, immediately, with no intervening `Session` access (§4.4)
/// — materialize every subtype the outcome lists for sending.
/// This is the RAW frame-injection path (CS-C3-02): it never touches
/// the ledger and never counts as a lawful bridge delivery. It is
/// the only path that may reuse a nonce (replay tests), and the path
/// for hand-built unlawful bodies and concurrent races. Its
/// `DeliveryKind` is `ByteReplay` when the peer answers `Replay`
/// (U-06), else `RawInjection`.
fn deliver_frame(
    dst: &mut Session,
    role: NegotiationRole,
    body: &[u8],
    generation: u64,
    session_id: [u8; 16],
    frame_nonce: u128,
) -> Delivery {
    let outcome = dst.receive_negotiation_frame(
        role,
        &[1, 2],
        body,
        generation,
        session_id,
        frame_nonce,
        false,
    );
    let kind = if outcome == NegotiationDispatchOutcome::Replay {
        DeliveryKind::ByteReplay
    } else {
        DeliveryKind::RawInjection
    };
    let intents = match &outcome {
        NegotiationDispatchOutcome::Accept { sends } => sends
            .iter()
            .map(|subtype| {
                dst.negotiation_send_intent(*subtype)
                    .unwrap_or_else(|| panic!("listed send {subtype:?} must materialize"))
            })
            .collect(),
        _ => Vec::new(),
    };
    Delivery {
        delivered: true,
        kind,
        frame_nonce: Some(frame_nonce),
        outcome: Some(outcome),
        intents,
    }
}

/// Deliver one real intent: §7 predicate first, then a FRESH outer
/// frame nonce for this actual frame send (§4.3 item 3). A discarded
/// intent is never delivered and never re-encapsulated.
///
/// CS-C3-02: the delivery is classified against the per-rig ledger
/// BEFORE the frame is sent. It is a `LawfulNewSend` only when the
/// source `Session` still has an unconsumed send decision for this
/// (exchange, direction, subtype) — i.e. `sends[subtype]` exceeds
/// the lawful deliveries already made. Otherwise it is a
/// `FixtureDuplicate` (simulated abnormal input): the frame still
/// reaches the peer with a fresh nonce — the receiver's
/// lawful-repeat handling is exactly what that exercises — but it
/// consumes no token and counts for nothing on the source's budget.
/// The peer's materialized intents are its own new REACTIVE send
/// decisions, logged in the opposite direction. A discarded intent
/// consumes no token.
fn deliver_intent(
    src: &Session,
    dst: &mut Session,
    role: NegotiationRole,
    intent: &NegotiationSendIntent,
    authorization_expired: bool,
    ledger: &mut BridgeLedger,
) -> Delivery {
    if !deliverable(src, intent, authorization_expired) {
        return Delivery {
            delivered: false,
            kind: DeliveryKind::Discarded,
            frame_nonce: None,
            outcome: None,
            intents: Vec::new(),
        };
    }
    let direction = direction_for_subtype(intent.subtype());
    let key = LedgerKey::for_intent(intent, direction);
    let authorized = sends(src, intent.subtype());
    let lawful = ledger.consume_token(key, authorized);
    let mut delivery = deliver_frame(
        dst,
        role,
        intent.body(),
        intent.generation(),
        intent.session_id(),
        nonce(),
    );
    // The fresh nonce can never be a replay (the counter never
    // reuses a value within the process), so the token verdict is
    // the classification: no `ByteReplay` case is reachable here.
    delivery.kind = if lawful {
        DeliveryKind::LawfulNewSend
    } else {
        DeliveryKind::FixtureDuplicate
    };
    for reactive in &delivery.intents {
        // The token index is the receiver's live count for this
        // subtype right after the receive that produced the decision.
        let token = sends(dst, reactive.subtype());
        ledger.note_decision(
            LedgerKey::for_intent(reactive, direction.opposite()),
            SendDecisionKind::Reactive,
            token,
        );
    }
    delivery
}

/// Fire one negotiation timer tick on `session` and materialize the
/// resend intent (if any) in the same borrow (§4.4).
///
/// CS-C3-02: a `Resend` outcome is a new TIMER send decision for
/// this session's (exchange, direction, subtype); it is logged in
/// the ledger before the intent is materialized, so a later lawful
/// delivery of that intent can consume its token.
fn fire_timer(
    session: &mut Session,
    ledger: &mut BridgeLedger,
) -> (NegotiationTimeoutOutcome, Vec<NegotiationSendIntent>) {
    let outcome = session.negotiation_on_timeout();
    let intents = match &outcome {
        NegotiationTimeoutOutcome::Resend(action) => {
            let subtype = action_send_subtype(action)
                .unwrap_or_else(|| panic!("timer resend {action:?} must name a subtype"));
            let record = session
                .negotiation_record()
                .expect("a timer resend implies a live record");
            let exchange_id = record
                .negotiation_request_id
                .expect("a timer resend implies a bound exchange");
            let generation = record.generation;
            let direction = BridgeDirection::for_source_role(record.role);
            // The token index is the live count for this subtype
            // right after `on_timeout` consumed the budget.
            let token = record.sends[subtype.index()];
            ledger.note_decision(
                LedgerKey {
                    exchange_id,
                    generation,
                    direction,
                    subtype_index: subtype.index() as u8,
                },
                SendDecisionKind::Timer,
                token,
            );
            vec![session
                .negotiation_send_intent(subtype)
                .unwrap_or_else(|| panic!("timer resend {subtype:?} must materialize"))]
        }
        _ => Vec::new(),
    };
    (outcome, intents)
}

/// A file-business probe frame, built while the session is live.
/// The adapter refuses to BUILD a frame on a Closed session, so a
/// probe that must be routed after a close has to be prepared before
/// the close; routing itself is what exercises the OPEN gate.
struct FileProbe {
    receiver: FileTransferAdapter,
    wire: Vec<u8>,
}

fn prepare_file_probe(session: &Session) -> FileProbe {
    let (sender, receiver) = router_pair(session);
    let wire = manifest_wire(&sender, session);
    FileProbe { receiver, wire }
}

fn route_file_probe(
    session: &mut Session,
    probe: FileProbe,
    role: NegotiationRole,
) -> FileControlRoute {
    let mut receiver = probe.receiver;
    session.route_file_control_frame(&mut receiver, &probe.wire, None, role, &[1, 2], false)
}

/// Route one file-business Manifest frame through the production
/// router (the existing OPEN gate path) on `session`. Only usable
/// while the session can still build a frame; for a post-close
/// verdict, prepare the probe first and route it afterwards.
fn file_gate(session: &mut Session, role: NegotiationRole) -> FileControlRoute {
    let probe = prepare_file_probe(session);
    route_file_probe(session, probe, role)
}

/// Re-authenticate `session` into a fresh generation (copied from
/// `s06_negotiation_dispatcher_concurrency.rs`): the old record and
/// authorization are dropped, the endpoint configuration survives.
fn reauthenticate(session: &mut Session) {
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
    assert!(
        session.negotiation_record().is_none(),
        "re-authentication drops the old negotiation record"
    );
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

/// The four intents one full exchange produces, kept for later
/// assertions (staleness, body identity, replay).
struct Exchange {
    proposal: NegotiationSendIntent,
    select: NegotiationSendIntent,
    ack: NegotiationSendIntent,
    open_confirm: NegotiationSendIntent,
}

/// Drive a complete lawful exchange for `request_id` on a fresh rig.
/// Every message is a real intent produced by a real `Session`,
/// delivered by the bridge with a fresh outer frame nonce.
fn exchange_to_open(ends: &mut TwoEnds, request_id: u128) -> Exchange {
    let session_id = ends.session_id();
    let generation = ends.generation();
    let proposal = ends
        .controller
        .begin_controller_negotiation(request_id, false)
        .expect("begin must succeed on a legal controller");
    assert_eq!(proposal.exchange_id(), request_id);
    assert_eq!(proposal.session_id(), session_id);
    assert_eq!(proposal.generation(), generation);
    assert_eq!(proposal.subtype(), NegotiationSubtype::Proposal);

    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered, "Proposal must be deliverable");
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Select]
        }),
        "device Proposal must ACCEPT with SendSelect"
    );
    let select = delivery.intents.into_iter().next().expect("Select intent");
    assert_eq!(select.exchange_id(), request_id);
    assert_eq!(select.subtype(), NegotiationSubtype::Select);

    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &select,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered, "Select must be deliverable");
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Ack]
        }),
        "controller Select must ACCEPT with SendAck"
    );
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::OpenPendingPeer)
    );
    let ack = delivery.intents.into_iter().next().expect("Ack intent");
    assert_eq!(ack.exchange_id(), request_id);
    assert_eq!(ack.subtype(), NegotiationSubtype::Ack);

    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &ack,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered, "Ack must be deliverable");
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::OpenConfirm]
        }),
        "device Ack must ACCEPT with SendOpenConfirm"
    );
    assert_eq!(record_state(&ends.device), Some(NegotiationState::Open));
    let open_confirm = delivery
        .intents
        .into_iter()
        .next()
        .expect("OpenConfirm intent");
    assert_eq!(open_confirm.exchange_id(), request_id);
    assert_eq!(open_confirm.subtype(), NegotiationSubtype::OpenConfirm);

    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &open_confirm,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered, "OpenConfirm must be deliverable");
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept { sends: vec![] }),
        "controller OpenConfirm must ACCEPT with no further send"
    );
    assert_eq!(record_state(&ends.controller), Some(NegotiationState::Open));

    Exchange {
        proposal,
        select,
        ack,
        open_confirm,
    }
}

// ---------------------------------------------------------------------------
// CS-T01: two-end happy path
// ---------------------------------------------------------------------------

#[test]
fn cs_t01_two_end_happy_path() {
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let exchange = exchange_to_open(&mut ends, R);

    // Both ends Open, with identical transcript / session / generation /
    // exchange bindings.
    assert!(session_is_open(&ends.controller), "controller must be Open");
    assert!(session_is_open(&ends.device), "device must be Open");
    assert_eq!(record_state(&ends.controller), Some(NegotiationState::Open));
    assert_eq!(record_state(&ends.device), Some(NegotiationState::Open));
    let controller_record = ends.controller.negotiation_record().unwrap();
    let device_record = ends.device.negotiation_record().unwrap();
    assert_eq!(controller_record.session_id, session_id);
    assert_eq!(device_record.session_id, session_id);
    assert_eq!(controller_record.generation, generation);
    assert_eq!(device_record.generation, generation);
    assert_eq!(controller_record.negotiation_request_id, Some(R));
    assert_eq!(device_record.negotiation_request_id, Some(R));
    assert_eq!(
        controller_record.selected_version,
        Some(SELECTED_VERSION_V2)
    );
    assert_eq!(device_record.selected_version, Some(SELECTED_VERSION_V2));
    assert_eq!(
        controller_record.transcript_hash, device_record.transcript_hash,
        "both ends must agree on the exchange transcript"
    );
    assert!(controller_record.transcript_hash.is_some());

    // Exactly one send per subtype in the exchange.
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Proposal), 1);
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 1);
    assert_eq!(sends(&ends.device, NegotiationSubtype::Select), 1);
    assert_eq!(sends(&ends.device, NegotiationSubtype::OpenConfirm), 1);

    // The produced intents decode back to the same exchange facts.
    for (intent, subtype) in [
        (&exchange.proposal, NegotiationSubtype::Proposal),
        (&exchange.select, NegotiationSubtype::Select),
        (&exchange.ack, NegotiationSubtype::Ack),
        (&exchange.open_confirm, NegotiationSubtype::OpenConfirm),
    ] {
        assert_eq!(intent.subtype(), subtype);
        assert_eq!(intent.exchange_id(), R);
        assert_eq!(intent.session_id(), session_id);
        assert_eq!(intent.generation(), generation);
        let msg = decode_negotiation_body(NEGOTIATION_KIND, intent.body())
            .expect("intent body must decode");
        assert_eq!(msg.subtype(), subtype);
        assert_eq!(msg.request_id(), R);
        assert_eq!(msg.session_id(), session_id);
        assert_eq!(msg.generation(), generation);
    }
    assert_eq!(exchange.ack.body().len(), ACK_BODY_LEN);
    assert_eq!(exchange.open_confirm.body().len(), OPEN_CONFIRM_BODY_LEN);
    // The Ack body the controller materialized is exactly the canonical
    // encoding of the locked record fields.
    assert_eq!(
        exchange.ack.body(),
        encode_ack(
            R,
            session_id,
            generation,
            SELECTED_VERSION_V2,
            controller_record.transcript_hash.unwrap(),
        )
        .unwrap()
        .as_slice(),
        "materialized Ack must equal encode_ack over the record fields"
    );
    assert_eq!(
        exchange.open_confirm.body(),
        encode_open_confirm(
            R,
            session_id,
            generation,
            SELECTED_VERSION_V2,
            device_record.transcript_hash.unwrap(),
        )
        .unwrap()
        .as_slice(),
        "materialized OpenConfirm must equal encode_open_confirm over the record fields"
    );
}

// ---------------------------------------------------------------------------
// CS-T02: initiation and roles
// ---------------------------------------------------------------------------

#[test]
fn cs_t02_begin_rejections() {
    // (a) A Device end may not initiate.
    let mut ends = two_ends();
    let device_begin = ends.device.begin_controller_negotiation(R, false);
    assert_eq!(device_begin, Err(InputRejection::PolicyDenied));
    assert!(ends.device.negotiation_record().is_none());
    assert!(audit_has(
        &ends.device,
        "e-pre",
        "negotiation-endpoint-not-controller"
    ));

    // (b) No authorization snapshot at all.
    let mut session = Session::new();
    drive_to_input_ready(&mut session);
    session
        .configure_negotiation_endpoint(NegotiationRole::Controller, &[1, 2])
        .unwrap();
    assert_eq!(
        session.begin_controller_negotiation(R, false),
        Err(InputRejection::PolicyDenied)
    );
    assert!(session.negotiation_record().is_none());
    assert!(audit_has(&session, "e-pre", "authorization-denied"));

    // (c) View-only authorization (no FileRead / FileWrite).
    let mut session = Session::new();
    let session_id = session.session_id();
    session.attach_authorization(view_only_authorization(session_id, 1));
    drive_to_input_ready(&mut session);
    session
        .configure_negotiation_endpoint(NegotiationRole::Controller, &[1, 2])
        .unwrap();
    assert_eq!(
        session.begin_controller_negotiation(R, false),
        Err(InputRejection::PolicyDenied)
    );
    assert!(session.negotiation_record().is_none());
    assert!(audit_has(&session, "e-pre", "authorization-denied"));

    // (d) Not InputReady (fresh Created session).
    let mut session = Session::new();
    session
        .configure_negotiation_endpoint(NegotiationRole::Controller, &[1, 2])
        .unwrap();
    assert_eq!(
        session.begin_controller_negotiation(R, false),
        Err(InputRejection::NotInputReady)
    );
    assert!(session.negotiation_record().is_none());
    assert!(audit_has(&session, "e-pre", "session-not-input-ready"));

    // (e) Endpoint never configured.
    let mut session = Session::new();
    let session_id = session.session_id();
    session.attach_authorization(full_authorization(session_id, 1));
    drive_to_input_ready(&mut session);
    assert_eq!(
        session.begin_controller_negotiation(R, false),
        Err(InputRejection::PolicyDenied)
    );
    assert!(session.negotiation_record().is_none());
    assert!(audit_has(
        &session,
        "e-pre",
        "negotiation-endpoint-unconfigured"
    ));

    // (f) Exogenous authorization expiry.
    let mut ends = two_ends();
    assert_eq!(
        ends.controller.begin_controller_negotiation(R, true),
        Err(InputRejection::PolicyDenied)
    );
    assert!(ends.controller.negotiation_record().is_none());
    assert!(audit_has(
        &ends.controller,
        "e-pre",
        "authorization-expired"
    ));

    // (g) Repeat initiation while an exchange is in progress: refused,
    // and the first send is NOT counted twice.
    let mut ends = two_ends();
    ends.controller
        .begin_controller_negotiation(R, false)
        .expect("first begin must succeed");
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Proposal), 1);
    assert_eq!(deadline(&ends.controller), Some(NEGOTIATION_TIMEOUT_MS));
    assert_eq!(
        ends.controller.begin_controller_negotiation(R2, false),
        Err(InputRejection::PolicyDenied)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Proposal), 1);
    assert_eq!(deadline(&ends.controller), Some(NEGOTIATION_TIMEOUT_MS));
    assert_eq!(
        ends.controller
            .negotiation_record()
            .unwrap()
            .negotiation_request_id,
        Some(R),
        "the repeat must not rebind the exchange"
    );
    assert!(audit_has(
        &ends.controller,
        "e-pre",
        "negotiation-already-in-progress"
    ));

    // (h) Illegal version lists are refused at configuration time and
    // store nothing, so initiation stays refused afterwards.
    let mut session = Session::new();
    for bad in [
        Vec::new(),
        vec![2, 2],
        vec![3],
        vec![1, 2, 1, 2, 1, 2, 1, 2, 1],
    ] {
        assert_eq!(
            session.configure_negotiation_endpoint(NegotiationRole::Controller, &bad),
            Err(InputRejection::PolicyDenied),
            "version list {bad:?} must be refused"
        );
    }
    let session_id = session.session_id();
    session.attach_authorization(full_authorization(session_id, 1));
    drive_to_input_ready(&mut session);
    assert_eq!(
        session.begin_controller_negotiation(R, false),
        Err(InputRejection::PolicyDenied),
        "no legal configuration was ever stored"
    );
    // A legal configuration still works after the refused attempts,
    // and a different value afterwards is refused (endpoint identity
    // is fixed for the Session lifetime).
    session
        .configure_negotiation_endpoint(NegotiationRole::Controller, &[1, 2])
        .unwrap();
    assert_eq!(
        session.configure_negotiation_endpoint(NegotiationRole::Controller, &[1]),
        Err(InputRejection::PolicyDenied)
    );
    assert_eq!(
        session.configure_negotiation_endpoint(NegotiationRole::Controller, &[1, 2]),
        Ok(()),
        "re-setting the identical configuration is idempotent"
    );

    // (i) Positive control: a [1]-only list is legal to initiate
    // (contract §1.5: initiation does NOT require version 2).
    let mut ends = two_ends_with_versions(&[1], &[1, 2]);
    let intent = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("[1]-only begin must succeed");
    assert_eq!(intent.subtype(), NegotiationSubtype::Proposal);
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Proposal), 1);
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Proposed)
    );
}

// ---------------------------------------------------------------------------
// CS-T03: open-confirmation gate
// ---------------------------------------------------------------------------

#[test]
fn cs_t03_open_gate_before_open_confirm() {
    let mut ends = two_ends();
    // Proposed: file business is refused.
    let proposal = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Proposed)
    );
    assert_eq!(
        file_gate(&mut ends.controller, NegotiationRole::Controller),
        FileControlRoute::Rejected {
            code: "POLICY_DENIED",
            closed: false,
        },
        "Proposed must not admit file business"
    );
    assert!(audit_has(&ends.controller, "gate", "gate-deny-not-open"));

    // OpenPendingPeer: still refused, even after the DEVICE is Open.
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    let select = delivery.intents.into_iter().next().expect("Select intent");
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &select,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::OpenPendingPeer)
    );
    let ack = delivery.intents.into_iter().next().expect("Ack intent");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &ack,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(record_state(&ends.device), Some(NegotiationState::Open));
    assert_eq!(
        file_gate(&mut ends.controller, NegotiationRole::Controller),
        FileControlRoute::Rejected {
            code: "POLICY_DENIED",
            closed: false,
        },
        "OpenPendingPeer must not be admitted just because the device is Open"
    );

    // Only the lawful OpenConfirm opens the controller's gate.
    let open_confirm = delivery
        .intents
        .into_iter()
        .next()
        .expect("OpenConfirm intent");
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &open_confirm,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(record_state(&ends.controller), Some(NegotiationState::Open));
    assert_eq!(
        file_gate(&mut ends.controller, NegotiationRole::Controller),
        FileControlRoute::FileAccepted(FileReceiveOutcome::AcceptedManifest),
        "Open must admit file business through the existing OPEN gate"
    );
    assert!(audit_has(&ends.controller, "gate", "gate-pass-live"));
}

// ---------------------------------------------------------------------------
// CS-T04: Proposal loss and timer resends
// ---------------------------------------------------------------------------

#[test]
fn cs_t04_proposal_loss_and_timer_resends() {
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let proposal = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    // First send counts as 1; the delivery is LOST (never handed to
    // the device).
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Proposal), 1);
    assert_eq!(deadline(&ends.controller), Some(NEGOTIATION_TIMEOUT_MS));
    assert!(ends.device.negotiation_record().is_none());

    // 1,000 ms: too early — no resend, no budget spent, no new window.
    ends.controller.advance_clock(1_000);
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(outcome, NegotiationTimeoutOutcome::NoPendingExchange);
    assert!(intents.is_empty());
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Proposal), 1);
    assert_eq!(deadline(&ends.controller), Some(NEGOTIATION_TIMEOUT_MS));
    assert!(audit_has(&ends.controller, "timeout", "timeout-too-early"));

    // 2,000 ms: second send (budget 2), window restarts at 4,000 ms.
    // The resend body is byte-identical to the first Proposal.
    ends.controller.advance_clock(1_000);
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(
        outcome,
        NegotiationTimeoutOutcome::Resend(NegotiationAction::ResendProposal)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Proposal), 2);
    assert_eq!(deadline(&ends.controller), Some(2 * NEGOTIATION_TIMEOUT_MS));
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].body(), proposal.body());
    // Lost again.
    drop(intents);

    // 4,000 ms: third send (budget 3, the cap), window restarts at
    // 6,000 ms. Never more than 3.
    ends.controller.advance_clock(NEGOTIATION_TIMEOUT_MS);
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(
        outcome,
        NegotiationTimeoutOutcome::Resend(NegotiationAction::ResendProposal)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Proposal), 3);
    assert_eq!(deadline(&ends.controller), Some(3 * NEGOTIATION_TIMEOUT_MS));
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].body(), proposal.body());
    drop(intents);

    // 6,000 ms: budget exhausted and the wait expires again — the
    // exchange is Rejected, with no fourth send.
    ends.controller.advance_clock(NEGOTIATION_TIMEOUT_MS);
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(outcome, NegotiationTimeoutOutcome::NoPendingExchange);
    assert!(intents.is_empty());
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Rejected)
    );
    assert_eq!(deadline(&ends.controller), None);
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Proposal), 3);

    // A stale timer tick afterwards consumes nothing and changes
    // nothing.
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(outcome, NegotiationTimeoutOutcome::NoPendingExchange);
    assert!(intents.is_empty());
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Proposal), 3);

    // A late Select for the dead exchange is refused, not revived.
    let late_select = build_select_body(R, session_id, generation, &[1, 2], &[1, 2], 2);
    let delivery = deliver_frame(
        &mut ends.controller,
        NegotiationRole::Controller,
        &late_select,
        generation,
        session_id,
        nonce(),
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::DefaultRejection
        })
    );
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Rejected)
    );
}

// ---------------------------------------------------------------------------
// CS-T05: Ack / OpenConfirm loss recovery
// ---------------------------------------------------------------------------

#[test]
fn cs_t05a_ack_loss_timer_recovery() {
    let mut ends = two_ends();
    let proposal = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    let select = delivery.intents.into_iter().next().expect("Select intent");
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &select,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::OpenPendingPeer)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 1);
    // The first Ack is LOST (never handed to the device).
    let ack = delivery.intents.into_iter().next().expect("Ack intent");
    drop(ack);
    assert_eq!(record_state(&ends.device), Some(NegotiationState::Selected));

    // The controller's timer (its own clock only) resends the Ack at
    // the lawful 2,000 ms deadline; the device clock is untouched, so
    // its Select-wait deadline has not expired.
    ends.controller.advance_clock(NEGOTIATION_TIMEOUT_MS);
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(
        outcome,
        NegotiationTimeoutOutcome::Resend(NegotiationAction::ResendAck)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 2);
    let ack_resend = intents.into_iter().next().expect("resent Ack intent");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &ack_resend,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::OpenConfirm]
        }),
        "device must open on the resent Ack"
    );
    assert_eq!(record_state(&ends.device), Some(NegotiationState::Open));
    let open_confirm = delivery
        .intents
        .into_iter()
        .next()
        .expect("OpenConfirm intent");
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &open_confirm,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(record_state(&ends.controller), Some(NegotiationState::Open));
    assert!(session_is_open(&ends.controller) && session_is_open(&ends.device));
}

#[test]
fn cs_t05b_open_confirm_loss_reactive_recovery() {
    let mut ends = two_ends();
    let exchange = exchange_to_open_partial(&mut ends);
    // The device's first OpenConfirm is LOST; the controller stays in
    // OpenPendingPeer.
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::OpenPendingPeer)
    );
    assert_eq!(record_state(&ends.device), Some(NegotiationState::Open));
    assert_eq!(sends(&ends.device, NegotiationSubtype::OpenConfirm), 1);
    drop(exchange.open_confirm);

    // The controller's timer resends its Ack at 2,000 ms.
    ends.controller.advance_clock(NEGOTIATION_TIMEOUT_MS);
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(
        outcome,
        NegotiationTimeoutOutcome::Resend(NegotiationAction::ResendAck)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 2);
    let ack_resend = intents.into_iter().next().expect("resent Ack intent");
    // The device answers the lawful repeated Ack by resending its
    // OpenConfirm from its own budget (reactive resend, no timer).
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &ack_resend,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::OpenConfirm]
        }),
        "device must resend OpenConfirm for the repeated Ack"
    );
    assert_eq!(sends(&ends.device, NegotiationSubtype::OpenConfirm), 2);
    let open_confirm = delivery
        .intents
        .into_iter()
        .next()
        .expect("resent OpenConfirm intent");
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &open_confirm,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(record_state(&ends.controller), Some(NegotiationState::Open));
    assert!(session_is_open(&ends.controller) && session_is_open(&ends.device));
}

/// Like `exchange_to_open`, but the final OpenConfirm is produced and
/// NOT delivered, so the caller can drop it (loss simulation).
fn exchange_to_open_partial(ends: &mut TwoEnds) -> Exchange {
    let proposal = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    let select = delivery.intents.into_iter().next().expect("Select intent");
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &select,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    let ack = delivery.intents.into_iter().next().expect("Ack intent");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &ack,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    let open_confirm = delivery
        .intents
        .into_iter()
        .next()
        .expect("OpenConfirm intent");
    Exchange {
        proposal,
        select,
        ack,
        open_confirm,
    }
}

// ---------------------------------------------------------------------------
// CS-C3-02: bridge send-budget evidence (ruling §三 CS-C3-02).
// The gap this section closes: `deliver_intent` used to re-encapsulate
// the same already-produced intent with a fresh outer nonce and report
// success, with nothing distinguishing a lawful resend from a fixture
// duplicate delivery. The pre-fix reproduction (Session-authorized
// Select sends == 1, bridge successful deliveries == 2, no field
// telling them apart) is preserved in
// `hidden_files/sprint-06-controller-send-gate-001-c3-fix-cs-c3-02/logs/cs-c3-02-gap-repro-20261126.log`.
// The tests below assert the fixed taxonomy instead:
//   Initial   — `begin_controller_negotiation` Proposal;
//   Timer     — `negotiation_on_timeout` resend;
//   Reactive  — lawful inbound ACCEPT producing a new send decision;
//   old-frame byte replay — old outer nonce, U-06, never a new send;
//   fixture duplicate — same intent re-delivered, simulated abnormal
//     input, never counted as a source-authorized new send.
// Each test reconciles per (exchange id, direction, subtype):
// lawful bridge deliveries <= Session-authorized sends <= 3.
// ---------------------------------------------------------------------------

#[test]
fn cs_c3_02_01_duplicate_intent_is_fixture_not_new_send() {
    let mut ends = two_ends();
    let proposal = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    let select = delivery.intents.into_iter().next().expect("Select intent");
    // The device's ONLY Select send decision: budget 1.
    assert_eq!(sends(&ends.device, NegotiationSubtype::Select), 1);

    // First lawful delivery of that decision.
    let first = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &select,
        false,
        &mut ends.ledger,
    );
    assert!(first.delivered);
    assert_eq!(
        first.kind,
        DeliveryKind::LawfulNewSend,
        "the first delivery consumes the device's one Select decision token"
    );
    let first_nonce = first.frame_nonce.expect("a delivery has an outer nonce");
    assert_eq!(sends(&ends.device, NegotiationSubtype::Select), 1);
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 1);

    // Fixture duplicate: the SAME stored intent, no new Session
    // decision on the device, no new budget consumed — yet the bridge
    // re-encapsulates it with a fresh outer nonce and the frame still
    // reaches the peer (that is the point of the exercise).
    let second = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &select,
        false,
        &mut ends.ledger,
    );
    assert!(second.delivered);
    assert_eq!(
        second.kind,
        DeliveryKind::FixtureDuplicate,
        "the second delivery of the same intent is simulated abnormal input, \
         not a second source-authorized send"
    );
    let second_nonce = second
        .frame_nonce
        .expect("a duplicate delivery also mints a fresh outer nonce");
    assert_ne!(
        second_nonce, first_nonce,
        "the duplicate is re-encapsulated with a NEW outer nonce"
    );
    // The receiver lawfully treats the repeat as a repeat (Ack 1 -> 2);
    // that is receiver-side behaviour, not a second source decision.
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 2);

    // The reconciliation, in numbers (exchange R, direction
    // Device -> Controller, subtype Select): Session-authorized send
    // attempts == 1, lawful bridge deliveries == 1, fixture
    // duplicates == 1 — the duplicate is accounted for, not hidden.
    let generation = ends.generation();
    let select_key = LedgerKey {
        exchange_id: R,
        generation,
        direction: BridgeDirection::DeviceToController,
        subtype_index: NegotiationSubtype::Select.index() as u8,
    };
    assert_eq!(ends.ledger.lawful(select_key), 1);
    assert_eq!(ends.ledger.fixture_duplicates(select_key), 1);
    assert_eq!(
        ends.ledger.decisions(select_key),
        &[SendDecisionKind::Reactive]
    );
    ends.ledger
        .assert_fully_tracked(&ends.controller, &ends.device);
    eprintln!(
        "CS-C3-02 01 RECONCILIATION:\n{}",
        ends.ledger.summary(&ends.controller, &ends.device)
    );
}

#[test]
fn cs_c3_02_02_reconciliation_per_exchange_direction_subtype() {
    let mut ends = two_ends();
    let exchange = exchange_to_open_partial(&mut ends);
    // Controller in OpenPendingPeer: Ack budget 1, deadline 2,000.
    // The partial exchange already lawfully delivered one Proposal,
    // one Select and one Ack; the OpenConfirm was produced but never
    // delivered (simulated loss).
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 1);

    // TIMER resend of the Ack (decision 2), delivered: a lawful new
    // send. The Open device answers with its OpenConfirm resend.
    ends.controller.advance_clock(NEGOTIATION_TIMEOUT_MS);
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(
        outcome,
        NegotiationTimeoutOutcome::Resend(NegotiationAction::ResendAck)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 2);
    let ack_resend = intents.into_iter().next().expect("resent Ack intent");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &ack_resend,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(delivery.kind, DeliveryKind::LawfulNewSend);
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::OpenConfirm]
        })
    );
    assert_eq!(sends(&ends.device, NegotiationSubtype::OpenConfirm), 2);

    // RESPONSE resend: the repeated Select is a fixture duplicate on
    // the device side, but it triggers the controller's genuine third
    // Ack decision (reactive, budget 3). Deliver that Ack: lawful.
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &exchange.select,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(delivery.kind, DeliveryKind::FixtureDuplicate);
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Ack]
        })
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 3);
    let ack_third = delivery.intents.into_iter().next().expect("Ack intent");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &ack_third,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(delivery.kind, DeliveryKind::LawfulNewSend);
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::OpenConfirm]
        })
    );
    assert_eq!(sends(&ends.device, NegotiationSubtype::OpenConfirm), 3);

    // One more repeated Select: still a fixture duplicate, and now
    // the controller's Ack budget is exhausted, so it validates only.
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &exchange.select,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(delivery.kind, DeliveryKind::FixtureDuplicate);
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::AcceptValidateOnly)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 3);

    // Full per-key reconciliation:
    //   Proposal    C->D: decisions [Initial],            lawful 1 / authorized 1.
    //   Select      D->C: decisions [Reactive],           lawful 1 / authorized 1, fixture 2.
    //   Ack         C->D: decisions [Reactive, Timer, Reactive],
    //                                    lawful 3 / authorized 3.
    //   OpenConfirm D->C: decisions [Reactive, Reactive, Reactive],
    //                                    lawful 0 / authorized 3 (all three lost).
    let generation = ends.generation();
    let key = |direction: BridgeDirection, subtype: NegotiationSubtype| LedgerKey {
        exchange_id: R,
        generation,
        direction,
        subtype_index: subtype.index() as u8,
    };
    let proposal_key = key(
        BridgeDirection::ControllerToDevice,
        NegotiationSubtype::Proposal,
    );
    assert_eq!(
        ends.ledger.decisions(proposal_key),
        &[SendDecisionKind::Initial]
    );
    assert_eq!(ends.ledger.lawful(proposal_key), 1);
    let select_key = key(
        BridgeDirection::DeviceToController,
        NegotiationSubtype::Select,
    );
    assert_eq!(
        ends.ledger.decisions(select_key),
        &[SendDecisionKind::Reactive]
    );
    assert_eq!(ends.ledger.lawful(select_key), 1);
    assert_eq!(ends.ledger.fixture_duplicates(select_key), 2);
    let ack_key = key(BridgeDirection::ControllerToDevice, NegotiationSubtype::Ack);
    assert_eq!(
        ends.ledger.decisions(ack_key),
        &[
            SendDecisionKind::Reactive,
            SendDecisionKind::Timer,
            SendDecisionKind::Reactive
        ]
    );
    assert_eq!(ends.ledger.lawful(ack_key), 3);
    let open_confirm_key = key(
        BridgeDirection::DeviceToController,
        NegotiationSubtype::OpenConfirm,
    );
    assert_eq!(
        ends.ledger.decisions(open_confirm_key),
        &[
            SendDecisionKind::Reactive,
            SendDecisionKind::Reactive,
            SendDecisionKind::Reactive
        ]
    );
    assert_eq!(ends.ledger.lawful(open_confirm_key), 0);
    ends.ledger
        .assert_fully_tracked(&ends.controller, &ends.device);
    eprintln!(
        "CS-C3-02 02 RECONCILIATION:\n{}",
        ends.ledger.summary(&ends.controller, &ends.device)
    );
}

#[test]
fn cs_c3_02_03_timer_resend_consumes_new_token() {
    let mut ends = two_ends();
    let proposal = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    // The first Proposal decision is LOST (never delivered): a lost
    // decision still spent its budget, and lawful < authorized stays
    // reconcilable.
    drop(proposal);
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Proposal), 1);

    // TIMER resend 2 at 2,000 ms: a new decision, a lawful delivery.
    ends.controller.advance_clock(NEGOTIATION_TIMEOUT_MS);
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(
        outcome,
        NegotiationTimeoutOutcome::Resend(NegotiationAction::ResendProposal)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Proposal), 2);
    let proposal_resend = intents.into_iter().next().expect("resent Proposal");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal_resend,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(delivery.kind, DeliveryKind::LawfulNewSend);
    assert_eq!(sends(&ends.device, NegotiationSubtype::Select), 1);

    // TIMER resend 3 at 4,000 ms: again a new decision and a lawful
    // delivery. The device answers the repeated Proposal with its
    // Select resend (reactive decision 2).
    ends.controller.advance_clock(NEGOTIATION_TIMEOUT_MS);
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(
        outcome,
        NegotiationTimeoutOutcome::Resend(NegotiationAction::ResendProposal)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Proposal), 3);
    let proposal_resend = intents.into_iter().next().expect("resent Proposal");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal_resend,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(delivery.kind, DeliveryKind::LawfulNewSend);
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Select]
        })
    );
    assert_eq!(sends(&ends.device, NegotiationSubtype::Select), 2);

    // Proposal: decisions [Initial, Timer, Timer], lawful 2 of 3
    // authorized (decision 1 was lost, never delivered). Select:
    // decisions [Reactive, Reactive], lawful 0 of 2 (never delivered).
    let generation = ends.generation();
    let proposal_key = LedgerKey {
        exchange_id: R,
        generation,
        direction: BridgeDirection::ControllerToDevice,
        subtype_index: NegotiationSubtype::Proposal.index() as u8,
    };
    assert_eq!(
        ends.ledger.decisions(proposal_key),
        &[
            SendDecisionKind::Initial,
            SendDecisionKind::Timer,
            SendDecisionKind::Timer
        ]
    );
    assert_eq!(ends.ledger.lawful(proposal_key), 2);
    let select_key = LedgerKey {
        exchange_id: R,
        generation,
        direction: BridgeDirection::DeviceToController,
        subtype_index: NegotiationSubtype::Select.index() as u8,
    };
    assert_eq!(
        ends.ledger.decisions(select_key),
        &[SendDecisionKind::Reactive, SendDecisionKind::Reactive]
    );
    assert_eq!(ends.ledger.lawful(select_key), 0);
    ends.ledger
        .assert_fully_tracked(&ends.controller, &ends.device);
    eprintln!(
        "CS-C3-02 03 RECONCILIATION:\n{}",
        ends.ledger.summary(&ends.controller, &ends.device)
    );
}

#[test]
fn cs_c3_02_04_byte_replay_is_not_a_new_send() {
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let proposal = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    let select = delivery.intents.into_iter().next().expect("Select intent");

    // The one lawful Select delivery; keep its outer nonce F1.
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &select,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(delivery.kind, DeliveryKind::LawfulNewSend);
    let first_nonce = delivery.frame_nonce.expect("a delivery has an outer nonce");
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 1);
    assert_eq!(ends.controller.seen_nonce_count(), 1);

    // Byte-for-byte replay (same body, same outer nonce F1): U-06.
    // It is classified ByteReplay, spends no budget, registers no
    // nonce, and — critically — is not counted as a lawful bridge
    // delivery anywhere in the ledger.
    let delivery = deliver_frame(
        &mut ends.controller,
        NegotiationRole::Controller,
        select.body(),
        generation,
        session_id,
        first_nonce,
    );
    assert_eq!(delivery.outcome, Some(NegotiationDispatchOutcome::Replay));
    assert_eq!(delivery.kind, DeliveryKind::ByteReplay);
    assert!(delivery.intents.is_empty());
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 1);
    assert_eq!(sends(&ends.device, NegotiationSubtype::Select), 1);
    assert_eq!(ends.controller.seen_nonce_count(), 1);
    assert!(audit_has(
        &ends.controller,
        "replay",
        "u-06-seen-frame-nonce"
    ));

    let select_key = LedgerKey {
        exchange_id: R,
        generation,
        direction: BridgeDirection::DeviceToController,
        subtype_index: NegotiationSubtype::Select.index() as u8,
    };
    assert_eq!(ends.ledger.lawful(select_key), 1);
    assert_eq!(ends.ledger.fixture_duplicates(select_key), 0);
    assert_eq!(
        ends.ledger.decisions(select_key),
        &[SendDecisionKind::Reactive]
    );
    ends.ledger
        .assert_fully_tracked(&ends.controller, &ends.device);
    eprintln!(
        "CS-C3-02 04 RECONCILIATION:\n{}",
        ends.ledger.summary(&ends.controller, &ends.device)
    );
}

// ---------------------------------------------------------------------------
// CS-T06: shared budget and timer races
// ---------------------------------------------------------------------------

#[test]
fn cs_t06_shared_budget_and_timer_races() {
    let mut ends = two_ends();
    let exchange = exchange_to_open_partial(&mut ends);
    // Controller in OpenPendingPeer: Ack budget 1, deadline 2,000.
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 1);
    assert_eq!(deadline(&ends.controller), Some(NEGOTIATION_TIMEOUT_MS));

    // Early timer tick: no resend, no budget spent, no new window.
    ends.controller.advance_clock(1_000);
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(outcome, NegotiationTimeoutOutcome::NoPendingExchange);
    assert!(intents.is_empty());
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 1);
    assert_eq!(deadline(&ends.controller), Some(NEGOTIATION_TIMEOUT_MS));
    assert!(audit_has(&ends.controller, "timeout", "timeout-too-early"));

    // Timer resend at 2,000 ms: budget 2 (active resend shares the
    // budget with reactive resends), window restarts at 4,000 ms.
    ends.controller.advance_clock(1_000);
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(
        outcome,
        NegotiationTimeoutOutcome::Resend(NegotiationAction::ResendAck)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 2);
    assert_eq!(deadline(&ends.controller), Some(2 * NEGOTIATION_TIMEOUT_MS));
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].body(), exchange.ack.body());

    // Reactive resend: the repeated Select (new outer nonce) is a
    // CS-C3-02 fixture duplicate on the DEVICE side — the device made
    // no second Select decision — but the receiver lawfully treats
    // it as a repeat and its Ack resend consumes the LAST budget unit
    // (2 -> 3), a genuine new reactive decision, restarting the window.
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &exchange.select,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(
        delivery.kind,
        DeliveryKind::FixtureDuplicate,
        "CS-C3-02: the repeated Select is a fixture duplicate, not a second device send"
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Ack]
        })
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 3);
    assert_eq!(deadline(&ends.controller), Some(2 * NEGOTIATION_TIMEOUT_MS));
    assert_eq!(delivery.intents.len(), 1);
    assert_eq!(delivery.intents[0].body(), exchange.ack.body());

    // Budget exhausted: a further lawful repeat is validated only —
    // the nonce is committed, but nothing is sent and nothing counts.
    let seen_before = ends.controller.seen_nonce_count();
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &exchange.select,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(
        delivery.kind,
        DeliveryKind::FixtureDuplicate,
        "CS-C3-02: the third Select delivery is still a fixture duplicate"
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::AcceptValidateOnly)
    );
    assert!(delivery.intents.is_empty());
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 3);
    assert_eq!(deadline(&ends.controller), Some(2 * NEGOTIATION_TIMEOUT_MS));
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::OpenPendingPeer),
        "budget exhaustion alone is not terminal"
    );
    assert_eq!(
        ends.controller.seen_nonce_count(),
        seen_before + 1,
        "validate-only still commits the fresh nonce"
    );

    // The wait expires again with an empty budget: the exchange is
    // Rejected, and a further stale tick consumes nothing.
    ends.controller.advance_clock(NEGOTIATION_TIMEOUT_MS);
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(outcome, NegotiationTimeoutOutcome::NoPendingExchange);
    assert!(intents.is_empty());
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Rejected)
    );
    assert_eq!(deadline(&ends.controller), None);
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 3);
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(outcome, NegotiationTimeoutOutcome::NoPendingExchange);
    assert!(intents.is_empty());
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 3);

    // An already-Open end has no waiting exchange: its timer is a
    // no-op and the channel stays Open.
    let (outcome, intents) = fire_timer(&mut ends.device, &mut ends.ledger);
    assert_eq!(outcome, NegotiationTimeoutOutcome::NoPendingExchange);
    assert!(intents.is_empty());
    assert_eq!(record_state(&ends.device), Some(NegotiationState::Open));

    // CS-C3-02: the T06 conclusion now extends from "Session count
    // cap proven" to "lawful bridge send cap proven". The ledger
    // reconciles per (exchange, direction, subtype) — this is the
    // evidence, not a comment claim:
    //   Proposal C->D: decisions [Initial], lawful 1 / authorized 1.
    //   Select   D->C: decisions [Reactive], lawful 1 / authorized 1,
    //     plus 2 fixture duplicates (the two repeated deliveries above).
    //   Ack      C->D: decisions [Reactive, Timer, Reactive], lawful 1
    //     (the partial exchange's Ack) / authorized 3 — the timer and
    //     reactive resend decisions were made but their intents were
    //     dropped, never delivered, so lawful < authorized is legal.
    //   OpenConfirm D->C: decisions [Reactive], lawful 0 / authorized 1
    //     (produced by the partial exchange, never delivered: loss).
    let generation = ends.generation();
    let select_key = LedgerKey {
        exchange_id: R,
        generation,
        direction: BridgeDirection::DeviceToController,
        subtype_index: NegotiationSubtype::Select.index() as u8,
    };
    assert_eq!(ends.ledger.lawful(select_key), 1);
    assert_eq!(ends.ledger.fixture_duplicates(select_key), 2);
    assert_eq!(
        ends.ledger.decisions(select_key),
        &[SendDecisionKind::Reactive]
    );
    let ack_key = LedgerKey {
        exchange_id: R,
        generation,
        direction: BridgeDirection::ControllerToDevice,
        subtype_index: NegotiationSubtype::Ack.index() as u8,
    };
    assert_eq!(
        ends.ledger.decisions(ack_key),
        &[
            SendDecisionKind::Reactive,
            SendDecisionKind::Timer,
            SendDecisionKind::Reactive
        ]
    );
    assert_eq!(ends.ledger.lawful(ack_key), 1);
    ends.ledger
        .assert_fully_tracked(&ends.controller, &ends.device);
    eprintln!(
        "CS-C3-02 T06 RECONCILIATION:\n{}",
        ends.ledger.summary(&ends.controller, &ends.device)
    );
}

// ---------------------------------------------------------------------------
// CS-T07: fresh nonces, true replay, cumulative threshold
// ---------------------------------------------------------------------------

#[test]
fn cs_t07_fresh_nonce_replay_and_threshold() {
    assert_eq!(
        ANOMALY_CLOSE_THRESHOLD, 3,
        "the cumulative replay threshold is frozen at 3"
    );
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();
    // The post-close gate probe must be prepared while the session
    // is still live (the adapter will not build a frame afterwards).
    let probe = prepare_file_probe(&ends.controller);
    let proposal = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    let select = delivery.intents.into_iter().next().expect("Select intent");

    // First lawful Select, outer nonce F1: ACCEPT, Ack budget 1.
    // CS-C3-02: the first delivery of the device's only Select
    // decision goes through the tracked bridge (not the raw frame
    // path), so its outer nonce F1 is read back from the `Delivery`.
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &select,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(
        delivery.kind,
        DeliveryKind::LawfulNewSend,
        "CS-C3-02: the first delivery consumes the device's one Select decision token"
    );
    let first_nonce = delivery.frame_nonce.expect("a delivery has an outer nonce");
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Ack]
        })
    );
    let ack_first = delivery.intents.into_iter().next().expect("Ack intent");
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 1);
    assert_eq!(ends.controller.seen_nonce_count(), 1);

    // Byte-for-byte replay (same body, same outer nonce F1): U-06.
    // No resend, no budget spent, no new nonce registered.
    let delivery = deliver_frame(
        &mut ends.controller,
        NegotiationRole::Controller,
        select.body(),
        generation,
        session_id,
        first_nonce,
    );
    assert_eq!(delivery.outcome, Some(NegotiationDispatchOutcome::Replay));
    assert_eq!(
        delivery.kind,
        DeliveryKind::ByteReplay,
        "CS-C3-02: an old outer nonce is a replay, never a lawful new send"
    );
    assert!(delivery.intents.is_empty());
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 1);
    assert_eq!(ends.controller.seen_nonce_count(), 1);
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::OpenPendingPeer)
    );
    assert!(audit_has(
        &ends.controller,
        "replay",
        "u-06-seen-frame-nonce"
    ));

    // Same content, NEW outer nonce F2: the receiver ACCEPTs it as a
    // lawful repeat under the ACCEPT rules, resending the identical
    // Ack body — but CS-C3-02 classifies the DELIVERY itself as a
    // fixture duplicate: the device made no second Select decision,
    // so no second source token exists to consume. The Ack resend it
    // triggers is a genuine new reactive decision (Ack 1 -> 2).
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &select,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(
        delivery.kind,
        DeliveryKind::FixtureDuplicate,
        "CS-C3-02: re-delivering the same Select intent with no new device decision is a fixture duplicate"
    );
    let second_nonce = delivery
        .frame_nonce
        .expect("a duplicate delivery also mints a fresh outer nonce");
    assert_ne!(second_nonce, first_nonce);
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Ack]
        })
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 2);
    assert_eq!(ends.controller.seen_nonce_count(), 2);
    assert_eq!(delivery.intents.len(), 1);
    assert_eq!(delivery.intents[0].body(), ack_first.body());

    // Replay of F2 (detection 2): still OpenPendingPeer.
    let delivery = deliver_frame(
        &mut ends.controller,
        NegotiationRole::Controller,
        select.body(),
        generation,
        session_id,
        second_nonce,
    );
    assert_eq!(delivery.outcome, Some(NegotiationDispatchOutcome::Replay));
    assert_eq!(
        delivery.kind,
        DeliveryKind::ByteReplay,
        "CS-C3-02: replaying F2 is a replay, never a lawful new send"
    );
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::OpenPendingPeer)
    );

    // Replay of F1 again (detection 3): the cumulative threshold
    // closes the session; the record is gone with it.
    let delivery = deliver_frame(
        &mut ends.controller,
        NegotiationRole::Controller,
        select.body(),
        generation,
        session_id,
        first_nonce,
    );
    assert_eq!(delivery.outcome, Some(NegotiationDispatchOutcome::Replay));
    assert_eq!(
        delivery.kind,
        DeliveryKind::ByteReplay,
        "CS-C3-02: replaying F1 is a replay, never a lawful new send"
    );
    assert_eq!(ends.controller.state(), SessionState::Closed);
    assert!(ends.controller.negotiation_record().is_none());
    assert_eq!(
        route_file_probe(&mut ends.controller, probe, NegotiationRole::Controller),
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false,
        },
        "the replay-closed session admits no file business"
    );
}

// ---------------------------------------------------------------------------
// CS-T08: negative protocol inputs
// ---------------------------------------------------------------------------

#[test]
fn cs_t08a_wrong_exchange_and_bad_transcript() {
    // (a) Select for another exchange id: E-DUP, no Ack, no Open.
    // NOTE: each sub-case builds a FRESH rig with its own session
    // id, so the id/generation are re-captured per sub-case.
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();
    ends.controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    let wrong_exchange = build_select_body(R2, session_id, generation, &[1, 2], &[1, 2], 2);
    let delivery = deliver_frame(
        &mut ends.controller,
        NegotiationRole::Controller,
        &wrong_exchange,
        generation,
        session_id,
        nonce(),
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::DuplicateContentChanged
        })
    );
    assert!(delivery.intents.is_empty());
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Proposed)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 0);
    assert_eq!(ends.controller.seen_nonce_count(), 0);

    // (b) First Select with a bad transcript: terminal SelectSemantics.
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();
    ends.controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    let bad_transcript =
        build_select_body_with_hash(R, session_id, generation, &[1, 2], 2, [0xAA; 32]);
    let delivery = deliver_frame(
        &mut ends.controller,
        NegotiationRole::Controller,
        &bad_transcript,
        generation,
        session_id,
        nonce(),
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::RejectTerminal {
            error: NegotiationError::SelectSemantics
        })
    );
    assert!(delivery.intents.is_empty());
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Rejected)
    );
    assert_eq!(deadline(&ends.controller), None);

    // (c) Forged explicit rejection (claims no common version while 2
    // is in the intersection): terminal SelectSemantics.
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();
    ends.controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    let forged_reject = build_select_body(R, session_id, generation, &[1, 2], &[1, 2], 0);
    let delivery = deliver_frame(
        &mut ends.controller,
        NegotiationRole::Controller,
        &forged_reject,
        generation,
        session_id,
        nonce(),
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::RejectTerminal {
            error: NegotiationError::SelectSemantics
        })
    );
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Rejected)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 0);

    // (d) Wrong generation inside the body (envelope generation is
    // correct): E-GEN-GEN, no state change.
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();
    ends.controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    let wrong_generation = build_select_body(R, session_id, generation + 1, &[1, 2], &[1, 2], 2);
    let delivery = deliver_frame(
        &mut ends.controller,
        NegotiationRole::Controller,
        &wrong_generation,
        generation,
        session_id,
        nonce(),
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::GenerationMismatch
        })
    );
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Proposed)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 0);
}

#[test]
fn cs_t08b_wrong_role_session_and_versions() {
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();

    // (e1) A Proposal delivered to the CONTROLLER: E-ROLE.
    let proposal = build_proposal_body(R, session_id, generation, &[1, 2]);
    let delivery = deliver_frame(
        &mut ends.controller,
        NegotiationRole::Controller,
        &proposal,
        generation,
        session_id,
        nonce(),
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::Role
        })
    );
    assert!(ends.controller.negotiation_record().is_none());

    // (e2) A Select delivered to the DEVICE: E-ROLE.
    let select = build_select_body(R, session_id, generation, &[1, 2], &[1, 2], 2);
    let delivery = deliver_frame(
        &mut ends.device,
        NegotiationRole::Device,
        &select,
        generation,
        session_id,
        nonce(),
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::Role
        })
    );
    assert!(ends.device.negotiation_record().is_none());

    // (f) Body session id differs from the receiver's session:
    // E-GEN-ID at the decide layer (the envelope itself is correct).
    let mut other_id = [0u8; 16];
    other_id[0] = 0x09;
    let foreign_proposal = build_proposal_body(R, other_id, generation, &[1, 2]);
    let delivery = deliver_frame(
        &mut ends.device,
        NegotiationRole::Device,
        &foreign_proposal,
        generation,
        session_id,
        nonce(),
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::SessionIdMismatch
        })
    );
    assert_eq!(
        record_state(&ends.device),
        Some(NegotiationState::Unnegotiated)
    );
    assert_eq!(sends(&ends.device, NegotiationSubtype::Select), 0);

    // (g) Illegal versions inside a Proposal body: decode Shape. The
    // decode failure happens before record creation, so the record
    // left behind by (f) is still Unnegotiated and untouched.
    let bad_versions = build_proposal_body(R, session_id, generation, &[3]);
    let delivery = deliver_frame(
        &mut ends.device,
        NegotiationRole::Device,
        &bad_versions,
        generation,
        session_id,
        nonce(),
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::Shape
        })
    );
    assert_eq!(
        record_state(&ends.device),
        Some(NegotiationState::Unnegotiated)
    );
    assert_eq!(sends(&ends.device, NegotiationSubtype::Select), 0);
}

/// The device accepts the [1]-only Proposal with a lawful explicit-rejection
/// Select (selected_version 0, counted once); its record moves to `Rejected`,
/// and `negotiation_send_intent(Select)` materializes the Select from the
/// `Rejected` record (contract §4.2 as amended by C1-FIX per frozen §8.2:
/// the rejection Select "is still sent, counted once"). The controller
/// receives it and terminates lawfully.
#[test]
fn cs_t08d_lawful_explicit_rejection() {
    let mut ends = two_ends_with_versions(&[1], &[1, 2]);
    let proposal = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    let outcome = ends.device.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        proposal.body(),
        ends.generation(),
        ends.session_id(),
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Select]
        },
        "device must ACCEPT the [1]-only Proposal with SendSelect"
    );
    assert_eq!(record_state(&ends.device), Some(NegotiationState::Rejected));
    assert_eq!(sends(&ends.device, NegotiationSubtype::Select), 1);
    let select = ends
        .device
        .negotiation_send_intent(NegotiationSubtype::Select)
        .expect("the explicit-rejection Select must materialize for delivery");
    let decoded =
        decode_negotiation_body(NEGOTIATION_KIND, select.body()).expect("Select must decode");
    match decoded {
        NegotiationMessage::Select(select_msg) => {
            assert_eq!(
                select_msg.selected_version,
                SELECTED_VERSION_EXPLICIT_REJECT
            );
        }
        other => panic!("expected a Select, got {other:?}"),
    }
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &select,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept { sends: vec![] }),
        "lawful explicit rejection terminates with no send"
    );
    assert!(delivery.intents.is_empty());
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Rejected)
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Ack), 0);
    assert!(!session_is_open(&ends.controller));
}

#[test]
fn cs_t08c_bad_ack_and_open_confirm() {
    // (h) is cs_t08d_lawful_explicit_rejection (separate test):
    // the device's explicit-rejection Select cannot currently be
    // materialized (C1 gap, see that test).

    // (i) Bad Ack transcript to a Selected device: AckSemantics, the
    // device stays Selected and sends no OpenConfirm.
    // Fresh rig: re-capture this rig's id/generation.
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let proposal = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    assert_eq!(record_state(&ends.device), Some(NegotiationState::Selected));
    let bad_ack = build_ack_body(R, session_id, generation, 2, [0xBB; 32]);
    let delivery = deliver_frame(
        &mut ends.device,
        NegotiationRole::Device,
        &bad_ack,
        generation,
        session_id,
        nonce(),
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::AckSemantics
        })
    );
    assert!(delivery.intents.is_empty());
    assert_eq!(record_state(&ends.device), Some(NegotiationState::Selected));
    assert_eq!(sends(&ends.device, NegotiationSubtype::OpenConfirm), 0);

    // (j) Bad OpenConfirm transcript to an OpenPendingPeer controller:
    // OpenConfirmSemantics, the controller stays OpenPendingPeer.
    // Fresh rig: re-capture this rig's id/generation.
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let exchange = exchange_to_open_partial(&mut ends);
    let bad_confirm = build_open_confirm_body(R, session_id, generation, 2, [0xCC; 32]);
    let delivery = deliver_frame(
        &mut ends.controller,
        NegotiationRole::Controller,
        &bad_confirm,
        generation,
        session_id,
        nonce(),
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::OpenConfirmSemantics
        })
    );
    assert!(delivery.intents.is_empty());
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::OpenPendingPeer)
    );
    drop(exchange.open_confirm);
}

// ---------------------------------------------------------------------------
// CS-T09: re-authentication and revocation
// ---------------------------------------------------------------------------

#[test]
fn cs_t09a_reauth_mid_exchange_invalidates_intent() {
    let mut ends = two_ends();
    let proposal = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Proposed)
    );

    // The controller re-authenticates mid-exchange: new generation,
    // no record, no inherited state.
    reauthenticate(&mut ends.controller);
    assert_eq!(ends.controller.generation(), 2);
    assert!(ends.controller.negotiation_record().is_none());

    // The undelivered generation-1 Proposal intent is now stale under
    // §7 (D2/D3): the bridge discards it, the device never sees it.
    assert!(!deliverable(&ends.controller, &proposal, false));
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert!(!delivery.delivered);
    assert!(delivery.outcome.is_none());
    assert!(ends.device.negotiation_record().is_none());
    assert_eq!(ends.device.seen_nonce_count(), 0);

    // The new generation negotiates independently, with a new
    // exchange id; nothing is inherited from generation 1.
    reauthenticate(&mut ends.device);
    let exchange = exchange_to_open(&mut ends, R2);
    assert!(session_is_open(&ends.controller) && session_is_open(&ends.device));
    assert_eq!(ends.controller.generation(), 2);
    assert_eq!(
        ends.controller
            .negotiation_record()
            .unwrap()
            .negotiation_request_id,
        Some(R2)
    );
    drop(exchange);
}

#[test]
fn cs_t09b_reauth_after_open_no_inheritance() {
    let mut ends = two_ends();
    let exchange = exchange_to_open(&mut ends, R);
    assert!(session_is_open(&ends.controller) && session_is_open(&ends.device));

    // The controller re-authenticates: its Open is gone with the old
    // generation; the file gate refuses the new generation.
    reauthenticate(&mut ends.controller);
    assert_eq!(ends.controller.generation(), 2);
    assert!(ends.controller.negotiation_record().is_none());
    assert!(!session_is_open(&ends.controller));
    assert_eq!(
        file_gate(&mut ends.controller, NegotiationRole::Controller),
        FileControlRoute::Rejected {
            code: "POLICY_DENIED",
            closed: false,
        },
        "the new generation must not inherit the old Open"
    );
    // The old generation's intents are stale for the new generation.
    assert!(!deliverable(&ends.controller, &exchange.ack, false));
    assert!(!deliverable(
        &ends.controller,
        &exchange.open_confirm,
        false
    ));
    // The untouched device still shows its own old Open — the loss is
    // per-end, not a shared fiction.
    assert!(session_is_open(&ends.device));
    assert_eq!(ends.device.generation(), 1);

    // The device re-authenticates too: its Open is gone as well.
    reauthenticate(&mut ends.device);
    assert!(!session_is_open(&ends.device));
    assert_eq!(
        file_gate(&mut ends.device, NegotiationRole::Device),
        FileControlRoute::Rejected {
            code: "POLICY_DENIED",
            closed: false,
        }
    );
}

#[test]
fn cs_t09c_revocation_after_open_denies_file_access() {
    let mut ends = two_ends();
    let exchange = exchange_to_open(&mut ends, R);
    assert!(session_is_open(&ends.controller) && session_is_open(&ends.device));
    // The post-close gate probe must be prepared while the session
    // is still live (the adapter will not build a frame afterwards).
    let probe = prepare_file_probe(&ends.controller);

    ends.controller
        .apply(SessionEvent::AuthorizationRevoked)
        .expect("revocation must close the session");
    assert_eq!(ends.controller.state(), SessionState::Closed);
    assert!(ends.controller.negotiation_record().is_none());
    assert_eq!(
        route_file_probe(&mut ends.controller, probe, NegotiationRole::Controller),
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false,
        },
        "revocation must deny all later file admission"
    );
    assert!(!deliverable(&ends.controller, &exchange.ack, false));
    assert!(!deliverable(
        &ends.controller,
        &exchange.open_confirm,
        false
    ));
}

#[test]
fn cs_t09d_close_mid_exchange_invalidates_intent() {
    let mut ends = two_ends();
    let proposal = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    let probe = prepare_file_probe(&ends.controller);
    ends.controller
        .apply(SessionEvent::ClosedByUser)
        .expect("user close must close the session");
    assert_eq!(ends.controller.state(), SessionState::Closed);
    assert!(!deliverable(&ends.controller, &proposal, false));
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert!(!delivery.delivered);
    assert!(ends.device.negotiation_record().is_none());
    assert_eq!(ends.device.seen_nonce_count(), 0);
    assert_eq!(
        route_file_probe(&mut ends.controller, probe, NegotiationRole::Controller),
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false,
        }
    );
}

// ---------------------------------------------------------------------------
// CS-C3-01: bridge D4 authorization binding (C3 limited rework,
// QFCORE-S06-CONTROLLER-SEND-GATE-001 C3 acceptance ruling §三).
// The bridge must discard an intent when the SOURCE session's
// authorization snapshot no longer binds the current session id /
// generation, grants neither FileRead nor FileWrite, or the source
// has left InputReady — presence of *some* snapshot is not enough.
// ---------------------------------------------------------------------------

/// Everything a discarded delivery must leave untouched on the peer:
/// its negotiation record state, its nonce set size, and its per
/// subtype send counts.
struct PeerSnapshot {
    record: Option<NegotiationState>,
    nonces: usize,
    sends: [u32; 4],
}

fn peer_snapshot(peer: &Session) -> PeerSnapshot {
    PeerSnapshot {
        record: record_state(peer),
        nonces: peer.seen_nonce_count(),
        sends: [
            sends(peer, NegotiationSubtype::Proposal),
            sends(peer, NegotiationSubtype::Select),
            sends(peer, NegotiationSubtype::Ack),
            sends(peer, NegotiationSubtype::OpenConfirm),
        ],
    }
}

fn assert_peer_unchanged(peer: &Session, before: &PeerSnapshot) {
    assert_eq!(
        record_state(peer),
        before.record,
        "peer negotiation record must be untouched by a discarded delivery"
    );
    assert_eq!(
        peer.seen_nonce_count(),
        before.nonces,
        "peer nonce set must be untouched by a discarded delivery"
    );
    assert_eq!(
        [
            sends(peer, NegotiationSubtype::Proposal),
            sends(peer, NegotiationSubtype::Select),
            sends(peer, NegotiationSubtype::Ack),
            sends(peer, NegotiationSubtype::OpenConfirm),
        ],
        before.sends,
        "peer send counts must be untouched by a discarded delivery"
    );
}

/// The threefold no-delivery proof (ruling §三 CS-C3-01): no fresh
/// frame nonce was generated for an actual send, the peer receive
/// entry was never called, and the peer's nonce set and negotiation
/// record are unchanged.
fn assert_discarded(delivery: &Delivery, peer: &Session, before: &PeerSnapshot) {
    assert!(
        !delivery.delivered,
        "CS-C3-01: misbound/stale intent must not be delivered"
    );
    assert_eq!(
        delivery.kind,
        DeliveryKind::Discarded,
        "CS-C3-02: a discarded delivery must be classified Discarded, not counted anywhere"
    );
    assert!(
        delivery.frame_nonce.is_none(),
        "CS-C3-01: a discarded delivery must not mint a fresh frame nonce"
    );
    assert!(
        delivery.outcome.is_none(),
        "CS-C3-01: a discarded delivery must not call the peer receive entry"
    );
    assert!(
        delivery.intents.is_empty(),
        "CS-C3-01: a discarded delivery must not materialize peer intents"
    );
    assert_peer_unchanged(peer, before);
}

/// Begin a lawful Proposal on a fresh rig and return it with the rig.
fn controller_proposal(ends: &mut TwoEnds, request_id: u128) -> NegotiationSendIntent {
    let proposal = ends
        .controller
        .begin_controller_negotiation(request_id, false)
        .expect("begin must succeed on a legal controller");
    assert_eq!(proposal.exchange_id(), request_id);
    assert_eq!(proposal.subtype(), NegotiationSubtype::Proposal);
    proposal
}

#[test]
fn cs_c3_01_01_next_generation_snapshot_not_delivered() {
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let proposal = controller_proposal(&mut ends, R);
    // Swap the source snapshot for one bound to the NEXT generation.
    // The source stays InputReady, the record stays Proposed, and
    // `has_authorization()` stays true — only the binding is stale.
    ends.controller
        .attach_authorization(full_authorization(session_id, generation + 1));
    assert!(ends.controller.has_authorization());
    assert_eq!(ends.controller.state(), SessionState::InputReady);
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Proposed)
    );
    assert!(
        ends.controller.authorize_action(Action::FileRead).is_err(),
        "next-generation snapshot must not authorize FileRead for this generation"
    );
    assert!(
        ends.controller.authorize_action(Action::FileWrite).is_err(),
        "next-generation snapshot must not authorize FileWrite for this generation"
    );

    let before = peer_snapshot(&ends.device);
    assert!(!deliverable(&ends.controller, &proposal, false));
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert_discarded(&delivery, &ends.device, &before);
}

#[test]
fn cs_c3_01_02_other_session_id_snapshot_not_delivered() {
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let proposal = controller_proposal(&mut ends, R);
    // Swap the source snapshot for one bound to another session id.
    let other_session_id = [0xEEu8; 16];
    assert_ne!(other_session_id, session_id);
    ends.controller
        .attach_authorization(full_authorization(other_session_id, generation));
    assert!(ends.controller.has_authorization());
    assert_eq!(ends.controller.state(), SessionState::InputReady);
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Proposed)
    );
    assert!(
        ends.controller.authorize_action(Action::FileRead).is_err(),
        "other-session snapshot must not authorize FileRead for this session"
    );
    assert!(
        ends.controller.authorize_action(Action::FileWrite).is_err(),
        "other-session snapshot must not authorize FileWrite for this session"
    );

    let before = peer_snapshot(&ends.device);
    assert!(!deliverable(&ends.controller, &proposal, false));
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert_discarded(&delivery, &ends.device, &before);
}

#[test]
fn cs_c3_01_03_view_only_snapshot_not_delivered() {
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let proposal = controller_proposal(&mut ends, R);
    // Shrink the source authorization to ViewDesktop only: bound to
    // the right session and generation, but grants neither file
    // capability the file-channel negotiation needs.
    ends.controller
        .attach_authorization(view_only_authorization(session_id, generation));
    assert!(ends.controller.has_authorization());
    assert_eq!(ends.controller.state(), SessionState::InputReady);
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Proposed)
    );
    assert!(
        ends.controller.authorize_action(Action::FileRead).is_err(),
        "view-only snapshot must not authorize FileRead"
    );
    assert!(
        ends.controller.authorize_action(Action::FileWrite).is_err(),
        "view-only snapshot must not authorize FileWrite"
    );

    let before = peer_snapshot(&ends.device);
    assert!(!deliverable(&ends.controller, &proposal, false));
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert_discarded(&delivery, &ends.device, &before);
}

#[test]
fn cs_c3_01_04_transport_lost_and_recovering_not_delivered() {
    let mut ends = two_ends();
    let proposal = controller_proposal(&mut ends, R);
    // Transport loss leaves the record AND the authorization attached
    // (enter_transport_lost clears neither); only the state moves.
    ends.controller
        .apply(SessionEvent::TransportLostDetected)
        .expect("TransportLostDetected must apply from InputReady");
    assert_eq!(ends.controller.state(), SessionState::TransportLost);
    assert!(ends.controller.has_authorization());
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Proposed),
        "transport loss must not clear the live record (C0 §7.2)"
    );
    let before = peer_snapshot(&ends.device);
    assert!(!deliverable(&ends.controller, &proposal, false));
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert_discarded(&delivery, &ends.device, &before);

    // Recovery has started: still not InputReady, still no delivery.
    ends.controller
        .apply(SessionEvent::ReauthenticationStarted)
        .expect("ReauthenticationStarted must apply from TransportLost");
    assert_eq!(ends.controller.state(), SessionState::Recovering);
    assert!(ends.controller.has_authorization());
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Proposed)
    );
    let before = peer_snapshot(&ends.device);
    assert!(!deliverable(&ends.controller, &proposal, false));
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert_discarded(&delivery, &ends.device, &before);
}

#[test]
fn cs_c3_01_05_intent_from_other_session_not_delivered() {
    let mut ends = two_ends();
    let mut other = two_ends();
    // The foreign intent comes from another Session with the same
    // generation and exchange id, but a different session id.
    let foreign = controller_proposal(&mut other, R);
    assert_ne!(foreign.session_id(), ends.session_id());
    assert_eq!(foreign.generation(), ends.generation());
    assert_eq!(foreign.exchange_id(), R);
    // The source Session holds its OWN live record for the same
    // exchange id, so D2/D3 pass against the source — only the
    // intent/source session-id comparison can refuse this.
    let _own = controller_proposal(&mut ends, R);
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Proposed)
    );

    let before = peer_snapshot(&ends.device);
    assert!(!deliverable(&ends.controller, &foreign, false));
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &foreign,
        false,
        &mut ends.ledger,
    );
    assert_discarded(&delivery, &ends.device, &before);
}

#[test]
fn cs_c3_01_06_valid_authorization_delivers() {
    let mut ends = two_ends();
    let proposal = controller_proposal(&mut ends, R);
    assert!(deliverable(&ends.controller, &proposal, false));
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert!(
        delivery.delivered,
        "control: a bound, authorized intent must deliver"
    );
    assert!(
        delivery.frame_nonce.is_some(),
        "control: a real delivery mints a fresh frame nonce"
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Select]
        }),
        "control: device Proposal must ACCEPT with SendSelect"
    );
    assert_eq!(record_state(&ends.device), Some(NegotiationState::Selected));
    assert_eq!(ends.device.seen_nonce_count(), 1);
    assert_eq!(sends(&ends.device, NegotiationSubtype::Select), 1);
}

// ---------------------------------------------------------------------------
// CS-T10: IMP-R1-01 controller concurrency (real two-thread races)
// ---------------------------------------------------------------------------

/// One thread's race result: its real dispatch outcome plus the Ack
/// body it materialized, if any.
type RaceOutcome = Vec<(NegotiationDispatchOutcome, Option<Vec<u8>>)>;

/// Race two Select deliveries against ONE shared controller `Session`
/// behind the session lock (`Arc<Mutex<Session>>`, the Stage B lock
/// model). Both threads start together from a `Barrier(2)`; each
/// returns its real dispatch outcome plus the Ack body it
/// materialized, if any. The shared session is returned for final
/// assertions.
fn race_two_selects(
    controller: Session,
    bodies: [Vec<u8>; 2],
    frame_nonces: [u128; 2],
    session_id: [u8; 16],
    generation: u64,
) -> (Arc<Mutex<Session>>, RaceOutcome) {
    let shared = Arc::new(Mutex::new(controller));
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = bodies
        .into_iter()
        .zip(frame_nonces)
        .map(|(body, frame_nonce)| {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                let mut session = shared.lock().expect("session lock must not be poisoned");
                let delivery = deliver_frame(
                    &mut session,
                    NegotiationRole::Controller,
                    &body,
                    generation,
                    session_id,
                    frame_nonce,
                );
                let ack_body = delivery
                    .intents
                    .into_iter()
                    .next()
                    .map(|intent| intent.body().to_vec());
                (
                    delivery
                        .outcome
                        .expect("a raw delivery always has an outcome"),
                    ack_body,
                )
            })
        })
        .collect();
    let outcomes: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().expect("thread must not panic"))
        .collect();
    (shared, outcomes)
}

/// Produce a real Select intent for a Proposed controller: begin,
/// deliver the Proposal to the device, keep the Select.
fn controller_proposed_with_select() -> (TwoEnds, NegotiationSendIntent) {
    let mut ends = two_ends();
    let proposal = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    let select = delivery.intents.into_iter().next().expect("Select intent");
    (ends, select)
}

#[test]
fn cs_t10a_controller_concurrent_legal_repeat() {
    // Two threads race the SAME lawful Select with two FRESH outer
    // nonces: both ACCEPT, both resend the identical Ack, the
    // controller stays OpenPendingPeer with Ack budget 2.
    let (ends, select) = controller_proposed_with_select();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let body = select.body().to_vec();
    let TwoEnds {
        controller,
        device: _device,
        ..
    } = ends;
    let (shared, outcomes) = race_two_selects(
        controller,
        [body, select.body().to_vec()],
        [nonce(), nonce()],
        session_id,
        generation,
    );
    assert_eq!(outcomes.len(), 2);
    for (outcome, ack_body) in &outcomes {
        assert_eq!(
            *outcome,
            NegotiationDispatchOutcome::Accept {
                sends: vec![NegotiationSubtype::Ack]
            },
            "each lawful repeat must ACCEPT with SendAck"
        );
        assert!(
            ack_body.is_some(),
            "each ACCEPT must materialize an Ack intent"
        );
    }
    // The two materialized Ack bodies are byte-identical.
    assert_eq!(outcomes[0].1, outcomes[1].1);
    let session = shared.lock().unwrap();
    assert_eq!(
        record_state(&session),
        Some(NegotiationState::OpenPendingPeer)
    );
    assert_eq!(sends(&session, NegotiationSubtype::Ack), 2);
    assert_eq!(session.seen_nonce_count(), 2);
}

#[test]
fn cs_t10b_controller_concurrent_same_nonce() {
    // Two threads race the SAME frame (same outer nonce): exactly one
    // ACCEPTs, the other sees U-06 Replay; the nonce is registered
    // exactly once.
    let (ends, select) = controller_proposed_with_select();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let body = select.body().to_vec();
    let shared_nonce = nonce();
    let TwoEnds {
        controller,
        device: _device,
        ..
    } = ends;
    let (shared, outcomes) = race_two_selects(
        controller,
        [body.clone(), body],
        [shared_nonce, shared_nonce],
        session_id,
        generation,
    );
    let accepts = outcomes
        .iter()
        .filter(|(outcome, _)| matches!(outcome, NegotiationDispatchOutcome::Accept { .. }))
        .count();
    let replays = outcomes
        .iter()
        .filter(|(outcome, _)| *outcome == NegotiationDispatchOutcome::Replay)
        .count();
    assert_eq!(accepts, 1, "exactly one thread must ACCEPT");
    assert_eq!(replays, 1, "exactly one thread must see Replay");
    let session = shared.lock().unwrap();
    assert_eq!(
        record_state(&session),
        Some(NegotiationState::OpenPendingPeer)
    );
    assert_eq!(sends(&session, NegotiationSubtype::Ack), 1);
    assert_eq!(session.seen_nonce_count(), 1);
    assert!(audit_has(&session, "replay", "u-06-seen-frame-nonce"));
}

#[test]
fn cs_t10c_controller_concurrent_changed_content() {
    // One thread races the lawful Select, the other a Select whose
    // transcript byte changed. The two sequential histories are:
    //   legal-first: {Accept, RejectKeep DuplicateContentChanged},
    //     state OpenPendingPeer, Ack budget 1;
    //   changed-first: {RejectTerminal SelectSemantics,
    //     RejectKeep DefaultRejection}, state Rejected, no Ack.
    // Whichever order the scheduler picks, the outcome set, the
    // final state, the budget and the nonce count must match the
    // history that actually happened (linearization).
    let (ends, select) = controller_proposed_with_select();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let mut changed = select.body().to_vec();
    let last = changed.len() - 1;
    changed[last] ^= 0xFF;
    let TwoEnds {
        controller,
        device: _device,
        ..
    } = ends;
    let (shared, outcomes) = race_two_selects(
        controller,
        [select.body().to_vec(), changed],
        [nonce(), nonce()],
        session_id,
        generation,
    );
    let accepts = outcomes
        .iter()
        .filter(|(outcome, _)| matches!(outcome, NegotiationDispatchOutcome::Accept { .. }))
        .count();
    let session = shared.lock().unwrap();
    if accepts == 1 {
        // Legal-first history.
        assert_eq!(
            record_state(&session),
            Some(NegotiationState::OpenPendingPeer)
        );
        assert_eq!(sends(&session, NegotiationSubtype::Ack), 1);
        assert_eq!(session.seen_nonce_count(), 1);
        assert!(
            outcomes.iter().any(|(outcome, _)| *outcome
                == NegotiationDispatchOutcome::RejectKeep {
                    error: NegotiationError::DuplicateContentChanged
                }),
            "the changed repeat must be E-DUP after the legal one: {outcomes:?}"
        );
    } else {
        // Changed-first history: no Accept at all.
        assert_eq!(accepts, 0);
        assert_eq!(record_state(&session), Some(NegotiationState::Rejected));
        assert_eq!(sends(&session, NegotiationSubtype::Ack), 0);
        assert_eq!(session.seen_nonce_count(), 0);
        assert!(
            outcomes.iter().any(|(outcome, _)| *outcome
                == NegotiationDispatchOutcome::RejectTerminal {
                    error: NegotiationError::SelectSemantics
                }),
            "the changed Select first must terminate: {outcomes:?}"
        );
        assert!(
            outcomes.iter().any(|(outcome, _)| *outcome
                == NegotiationDispatchOutcome::RejectKeep {
                    error: NegotiationError::DefaultRejection
                }),
            "the legal Select after termination must be refused: {outcomes:?}"
        );
    }
}

#[test]
fn cs_t10d_controller_concurrent_wrong_exchange() {
    // One thread races the lawful Select (R), the other a well-formed
    // Select for another exchange (R2). Either order leaves exactly
    // one Accept, one E-DUP rejection, OpenPendingPeer, Ack budget 1.
    let (ends, select) = controller_proposed_with_select();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let wrong_exchange = build_select_body(R2, session_id, generation, &[1, 2], &[1, 2], 2);
    let TwoEnds {
        controller,
        device: _device,
        ..
    } = ends;
    let (shared, outcomes) = race_two_selects(
        controller,
        [select.body().to_vec(), wrong_exchange],
        [nonce(), nonce()],
        session_id,
        generation,
    );
    let accepts = outcomes
        .iter()
        .filter(|(outcome, _)| matches!(outcome, NegotiationDispatchOutcome::Accept { .. }))
        .count();
    assert_eq!(accepts, 1, "exactly one thread must ACCEPT: {outcomes:?}");
    assert!(
        outcomes.iter().any(|(outcome, _)| *outcome
            == NegotiationDispatchOutcome::RejectKeep {
                error: NegotiationError::DuplicateContentChanged
            }),
        "the wrong-exchange Select must be E-DUP: {outcomes:?}"
    );
    let session = shared.lock().unwrap();
    assert_eq!(
        record_state(&session),
        Some(NegotiationState::OpenPendingPeer)
    );
    assert_eq!(sends(&session, NegotiationSubtype::Ack), 1);
    assert_eq!(session.seen_nonce_count(), 1);
}

#[test]
fn cs_t10e_controller_concurrent_after_timeout() {
    // Both threads race the lawful Select AFTER the Proposal wait
    // expired (controller clock at the 2,000 ms deadline): both are
    // refused as late; nothing is sent, no nonce is registered.
    let (ends, select) = controller_proposed_with_select();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let TwoEnds {
        mut controller,
        device: _device,
        ..
    } = ends;
    controller.advance_clock(NEGOTIATION_TIMEOUT_MS);
    assert_eq!(controller.now_ms(), NEGOTIATION_TIMEOUT_MS);
    let (shared, outcomes) = race_two_selects(
        controller,
        [select.body().to_vec(), select.body().to_vec()],
        [nonce(), nonce()],
        session_id,
        generation,
    );
    assert_eq!(outcomes.len(), 2);
    for (outcome, ack_body) in &outcomes {
        assert_eq!(
            *outcome,
            NegotiationDispatchOutcome::RejectKeep {
                error: NegotiationError::Timeout
            },
            "a Select after the wait deadline must be refused as late"
        );
        assert!(ack_body.is_none());
    }
    let session = shared.lock().unwrap();
    assert_eq!(record_state(&session), Some(NegotiationState::Proposed));
    assert_eq!(sends(&session, NegotiationSubtype::Ack), 0);
    assert_eq!(session.seen_nonce_count(), 0);
    assert_eq!(deadline(&session), Some(NEGOTIATION_TIMEOUT_MS));
}

// ---------------------------------------------------------------------------
// CS-T11: linearization of receive-submit vs revocation
// ---------------------------------------------------------------------------

#[test]
fn cs_t11a_race_submit_vs_revoke() {
    // Two threads race on ONE shared controller Session: thread A
    // delivers the lawful Select (the submit), thread B revokes the
    // authorization (the close). Both orders are legal interleavings;
    // whichever happens, the observable facts must correlate with
    // that history (linearization):
    //   submit-first: A ACCEPTs, the audit keeps the accept, one
    //     nonce is registered, the Ack intent is stale afterwards;
    //   revoke-first: A sees SessionClosed, no accept is audited, no
    //     nonce is registered, no Ack is produced.
    // In both histories the session ends Closed and the file gate
    // refuses.
    let (ends, select) = controller_proposed_with_select();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let probe = prepare_file_probe(&ends.controller);
    let TwoEnds {
        controller,
        device: _device,
        ..
    } = ends;
    let shared = Arc::new(Mutex::new(controller));
    let barrier = Arc::new(Barrier::new(2));
    let body = select.body().to_vec();

    let submit = {
        let shared = Arc::clone(&shared);
        let barrier = Arc::clone(&barrier);
        std::thread::spawn(move || {
            barrier.wait();
            let mut session = shared.lock().expect("session lock must not be poisoned");
            let delivery = deliver_frame(
                &mut session,
                NegotiationRole::Controller,
                &body,
                generation,
                session_id,
                nonce(),
            );
            (
                delivery
                    .outcome
                    .expect("a raw delivery always has an outcome"),
                delivery.intents.into_iter().next(),
            )
        })
    };
    let revoke = {
        let shared = Arc::clone(&shared);
        let barrier = Arc::clone(&barrier);
        std::thread::spawn(move || {
            barrier.wait();
            let mut session = shared.lock().expect("session lock must not be poisoned");
            session.apply(SessionEvent::AuthorizationRevoked)
        })
    };
    let (submit_outcome, ack_intent) = submit.join().expect("submit thread must not panic");
    let revoke_result = revoke.join().expect("revoke thread must not panic");
    assert_eq!(revoke_result, Ok(SessionState::Closed));

    let mut session = shared.lock().unwrap();
    assert_eq!(session.state(), SessionState::Closed);
    let accepted = matches!(submit_outcome, NegotiationDispatchOutcome::Accept { .. });
    // The audit, the nonce count and the produced send must all agree
    // on which history happened.
    assert_eq!(
        accepted,
        audit_has(&session, "accept", "negotiation-accepted"),
        "an accepted submit must stay in the audit history"
    );
    assert_eq!(
        session.seen_nonce_count(),
        usize::from(accepted),
        "a submit before the revoke registers exactly one nonce; a submit after registers none"
    );
    if accepted {
        let ack = ack_intent.expect("an accepted submit must produce an Ack intent");
        assert!(
            !deliverable(&session, &ack, false),
            "the Ack is stale once closed"
        );
    } else {
        assert_eq!(submit_outcome, NegotiationDispatchOutcome::SessionClosed);
        assert!(
            ack_intent.is_none(),
            "a refused submit must produce no send"
        );
    }
    assert_eq!(
        route_file_probe(&mut session, probe, NegotiationRole::Controller),
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false,
        },
        "the revoked session admits no file business in either history"
    );
}

#[test]
fn cs_t11b_revoke_before_submit() {
    // Deterministic revoke-first history: the submit fails, no nonce
    // is registered, no send is produced.
    let (ends, select) = controller_proposed_with_select();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let probe = prepare_file_probe(&ends.controller);
    let TwoEnds {
        mut controller,
        device: _device,
        ..
    } = ends;
    controller
        .apply(SessionEvent::AuthorizationRevoked)
        .expect("revocation must close the session");
    assert_eq!(controller.state(), SessionState::Closed);
    let delivery = deliver_frame(
        &mut controller,
        NegotiationRole::Controller,
        select.body(),
        generation,
        session_id,
        nonce(),
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::SessionClosed)
    );
    assert!(delivery.intents.is_empty());
    assert_eq!(controller.seen_nonce_count(), 0);
    assert!(controller.negotiation_record().is_none());
    assert_eq!(
        route_file_probe(&mut controller, probe, NegotiationRole::Controller),
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false,
        }
    );
}

#[test]
fn cs_t11c_submit_before_revoke() {
    // Deterministic submit-first history: the completed submit stays
    // a historical fact in the append-only audit log even after the
    // revocation closes the session and blocks later admission.
    let (mut ends, select) = controller_proposed_with_select();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let probe = prepare_file_probe(&ends.controller);
    let delivery = deliver_frame(
        &mut ends.controller,
        NegotiationRole::Controller,
        select.body(),
        generation,
        session_id,
        nonce(),
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Ack]
        })
    );
    let ack = delivery.intents.into_iter().next().expect("Ack intent");
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::OpenPendingPeer)
    );
    ends.controller
        .apply(SessionEvent::AuthorizationRevoked)
        .expect("revocation must close the session");
    assert_eq!(ends.controller.state(), SessionState::Closed);
    assert!(
        audit_has(&ends.controller, "accept", "negotiation-accepted"),
        "the completed submit must remain in the audit history"
    );
    assert!(!deliverable(&ends.controller, &ack, false));
    assert_eq!(
        route_file_probe(&mut ends.controller, probe, NegotiationRole::Controller),
        FileControlRoute::Rejected {
            code: "SESSION_EXPIRED",
            closed: false,
        },
        "the revocation blocks later admission even though the submit completed"
    );
}

// ---------------------------------------------------------------------------
// CS-T12: send content and stale-intent protection
// ---------------------------------------------------------------------------

#[test]
fn cs_t12a_resend_body_identity() {
    // Every resend carries the byte-identical canonical body of the
    // original message, under a different outer frame nonce.
    let mut ends = two_ends();
    let generation = ends.generation();
    let proposal = ends
        .controller
        .begin_controller_negotiation(R, false)
        .expect("begin must succeed");

    // Timer resend of the Proposal: same body as the first send.
    ends.controller.advance_clock(NEGOTIATION_TIMEOUT_MS);
    let (outcome, intents) = fire_timer(&mut ends.controller, &mut ends.ledger);
    assert_eq!(
        outcome,
        NegotiationTimeoutOutcome::Resend(NegotiationAction::ResendProposal)
    );
    let proposal_resend = intents.into_iter().next().expect("resent Proposal");
    assert_eq!(proposal_resend.body(), proposal.body());
    assert_eq!(proposal_resend.exchange_id(), R);
    assert_eq!(proposal_resend.generation(), generation);

    // Deliver the RESENT Proposal (fresh outer nonce) and finish the
    // exchange; keep the first Select / Ack bodies for comparison.
    // Every delivery's outer frame nonce is recorded: a fresh nonce
    // per actual frame send (contract §4.3 item 3) is asserted below.
    let mut frame_nonces: Vec<u128> = Vec::new();
    let first_delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &proposal_resend,
        false,
        &mut ends.ledger,
    );
    assert!(first_delivery.delivered);
    frame_nonces.push(
        first_delivery
            .frame_nonce
            .expect("a delivery has an outer nonce"),
    );
    let select_first = first_delivery
        .intents
        .into_iter()
        .next()
        .expect("Select intent");
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &select_first,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    frame_nonces.push(delivery.frame_nonce.expect("a delivery has an outer nonce"));
    let ack_first = delivery.intents.into_iter().next().expect("Ack intent");
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &ack_first,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    frame_nonces.push(delivery.frame_nonce.expect("a delivery has an outer nonce"));
    let open_confirm = delivery
        .intents
        .into_iter()
        .next()
        .expect("OpenConfirm intent");
    let delivery = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &open_confirm,
        false,
        &mut ends.ledger,
    );
    assert!(delivery.delivered);
    frame_nonces.push(delivery.frame_nonce.expect("a delivery has an outer nonce"));
    assert!(session_is_open(&ends.controller) && session_is_open(&ends.device));

    // A repeat Proposal to the Open device (Select resend from Open)
    // is cs_t12c_select_resend_from_open_device (separate test): it
    // cannot currently be materialized (C1 gap, see that test).

    // Repeat the Select with a new outer nonce: the controller resends
    // the byte-identical Ack.
    let repeat = deliver_intent(
        &ends.device,
        &mut ends.controller,
        NegotiationRole::Controller,
        &select_first,
        false,
        &mut ends.ledger,
    );
    assert!(repeat.delivered);
    assert_eq!(
        repeat.kind,
        DeliveryKind::FixtureDuplicate,
        "CS-C3-02: repeating the Select with no new device decision is a fixture duplicate, \
         even though the receiver ACCEPTs it and resends the Ack"
    );
    frame_nonces.push(repeat.frame_nonce.expect("a delivery has an outer nonce"));
    assert_eq!(
        repeat.outcome,
        Some(NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Ack]
        })
    );
    assert_eq!(repeat.intents.len(), 1);
    assert_eq!(repeat.intents[0].body(), ack_first.body());

    // Five actual frame sends, five distinct outer nonces.
    assert_eq!(frame_nonces.len(), 5);
    let mut unique = frame_nonces.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(
        unique.len(),
        frame_nonces.len(),
        "every actual frame send must use a fresh outer frame nonce"
    );
}

/// The device in `Open` answers a repeated Proposal with `ResendSelect`
/// (contract §8.2: "Selected／Open＋重复 Proposal＋ResendSelect"), and
/// `negotiation_send_intent(Select)` materializes the resend from the `Open`
/// record (contract §4.2 as amended by C1-FIX per frozen §8.2).
#[test]
fn cs_t12c_select_resend_from_open_device() {
    let mut ends = two_ends();
    let exchange = exchange_to_open(&mut ends, R);
    assert!(session_is_open(&ends.controller) && session_is_open(&ends.device));
    // Repeat the ORIGINAL Proposal intent with a NEW outer nonce.
    let outcome = ends.device.receive_negotiation_frame(
        NegotiationRole::Device,
        &[1, 2],
        exchange.proposal.body(),
        ends.generation(),
        ends.session_id(),
        nonce(),
        false,
    );
    assert_eq!(
        outcome,
        NegotiationDispatchOutcome::Accept {
            sends: vec![NegotiationSubtype::Select]
        },
        "the Open device must answer the repeated Proposal with ResendSelect"
    );
    assert_eq!(record_state(&ends.device), Some(NegotiationState::Open));
    assert_eq!(sends(&ends.device, NegotiationSubtype::Select), 2);
    let select_resend = ends
        .device
        .negotiation_send_intent(NegotiationSubtype::Select)
        .expect("the resent Select must materialize for delivery");
    assert_eq!(
        select_resend.body(),
        exchange.select.body(),
        "the resent Select body must be byte-identical to the first Select"
    );
}

#[test]
fn cs_t12b_stale_intent_never_rebuilt() {
    let mut ends = two_ends();
    let session_id = ends.session_id();
    let generation = ends.generation();
    let exchange = exchange_to_open(&mut ends, R);
    assert!(session_is_open(&ends.controller) && session_is_open(&ends.device));

    // Both ends re-authenticate: generation 2, no record, no Open.
    reauthenticate(&mut ends.controller);
    reauthenticate(&mut ends.device);
    assert_eq!(ends.controller.generation(), 2);
    assert_eq!(ends.device.generation(), 2);

    // The controller begins a NEW exchange (R2). The old generation's
    // intents are stale for it (D2/D3) and must never be delivered.
    let proposal_new = ends
        .controller
        .begin_controller_negotiation(R2, false)
        .expect("a new generation may begin a new exchange");
    assert_eq!(proposal_new.exchange_id(), R2);
    assert!(!deliverable(&ends.controller, &exchange.ack, false));
    assert!(!deliverable(
        &ends.controller,
        &exchange.open_confirm,
        false
    ));
    let delivery = deliver_intent(
        &ends.controller,
        &mut ends.device,
        NegotiationRole::Device,
        &exchange.ack,
        false,
        &mut ends.ledger,
    );
    assert!(!delivery.delivered);

    // No Ack intent can be materialized from the new state: the new
    // exchange has sent no Ack.
    assert_eq!(
        ends.controller
            .negotiation_send_intent(NegotiationSubtype::Ack),
        None
    );
    // The new Proposal intent is bound to the NEW exchange, not
    // rebuilt from the old one.
    assert_eq!(proposal_new.exchange_id(), R2);
    let msg = decode_negotiation_body(NEGOTIATION_KIND, proposal_new.body())
        .expect("new Proposal must decode");
    assert_eq!(msg.request_id(), R2);
    assert_eq!(msg.generation(), 2);

    // The receiver independently refuses the old generation's
    // OpenConfirm even if it were handed over (E-GEN-GEN).
    let delivery = deliver_frame(
        &mut ends.controller,
        NegotiationRole::Controller,
        exchange.open_confirm.body(),
        generation,
        session_id,
        nonce(),
    );
    assert_eq!(
        delivery.outcome,
        Some(NegotiationDispatchOutcome::RejectKeep {
            error: NegotiationError::GenerationMismatch
        })
    );
    assert_eq!(
        record_state(&ends.controller),
        Some(NegotiationState::Proposed)
    );
    assert_eq!(
        ends.controller
            .negotiation_record()
            .unwrap()
            .negotiation_request_id,
        Some(R2),
        "the new exchange must be untouched by the stale frame"
    );
    assert_eq!(sends(&ends.controller, NegotiationSubtype::Proposal), 1);
}

// ---------------------------------------------------------------------------
// CS-T13: regression and safety audit (static part; the full-suite,
// fmt and clippy evidence is the C2 report, not this file)
// ---------------------------------------------------------------------------

#[test]
fn cs_t13_neg_gate_10_call_points_still_unique() {
    // NEG-GATE-10 (static, same shape as stage_b_neg_gate_05/10):
    // the production call-point set is unchanged by C1 and by this
    // test-only file (which adds no production call site).
    let lib = include_str!("../src/lib.rs");
    let prod_lib = lib
        .split("#[cfg(test)]\nmod tests {")
        .next()
        .expect("lib.rs must have a tests module");
    let count = |needle: &str| {
        prod_lib
            .lines()
            .filter(|line| line.contains(needle))
            .count()
    };
    // The router is still the only production receive_wire_frame
    // caller (scheme W W-2).
    assert_eq!(count(".receive_wire_frame("), 1);
    // apply_proposal_sent is called only from
    // begin_controller_negotiation (contract §8.2).
    assert_eq!(count("apply_proposal_sent("), 1);
    // apply_accepted is called only from receive_negotiation_frame.
    assert_eq!(count("apply_accepted("), 1);
    // on_timeout is called only from negotiation_on_timeout, on its
    // three paths (lease / idle / normal).
    assert_eq!(count("on_timeout(record, now"), 3);
    // No production code materializes a send intent: that is the
    // test bridge's job (contract §4.3).
    assert_eq!(count(".negotiation_send_intent("), 0);
    // NegotiationSendIntent is constructed exactly three times in
    // production: begin (Proposal) + materialize (Proposal/Select,
    // Ack/OpenConfirm).
    assert_eq!(count("NegotiationSendIntent::new("), 3);
}

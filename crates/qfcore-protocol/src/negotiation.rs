//! Session-level file-channel negotiation: pure codec, pure state machine,
//! transcript, and isolated test models (Stage A).
//!
//! Scope (QFCORE-IMP-CODE-GATE-001, LIMITED APPROVAL / ISOLATED
//! IMPLEMENTATION ONLY): this module implements the four negotiation
//! messages (Proposal / Select / Ack / OpenConfirm), the frozen wire
//! parameters (A-1..A-7), the SHA-256 transcript, and the step-8 pure
//! decision (`decide`) plus the step-10 record transitions
//! (`apply_accepted` / `apply_terminal_rejection`). It is pure: it never
//! calls any `Session` method, never reads `Session.seen_nonces` or any
//! authorization snapshot, never holds an `Arc<Mutex<Session>>`, never
//! touches real QUIC, never touches the production file-message entry
//! point, and never does disk or network I/O.
//!
//! Stage B preconditions NOT closed — DO NOT wire this module into a
//! real `Session`: CODE-001-A (shared nonce must reuse
//! `Session.seen_nonces`; `IsolatedNonceSet` below is only an isolated
//! in-memory model of that same semantics), CODE-001-B (lock boundary),
//! CODE-001-C (no blocking disk I/O inside a lock), CODE-001-D (wall-clock
//! credential expiry must never be compared with a monotonic reading),
//! and B-01..B-05 (see the ruling, section six). Closing them is the
//! Stage B limited review's job, not this module's.
//!
//! ## 锁内无阻塞 I/O（B-03 / CODE-001-C）
//!
//! 第 8～10 步临界区（同一会话锁内：第 8 步重判定 → 第 9 步最终 nonce
//! 提交 → 第 10 步状态转移）只含同步 CPU 操作。禁止在临界区内执行
//! 文件 I/O（`std::fs`、`File::create`／`write`、`sync_all`、
//! `OpenOptions`、`tokio::fs`）、网络 I/O（`std::net`、`tokio::net`、
//! `send`、`recv`）、`.await`、`std::thread::sleep`／`tokio::time::sleep`
//! 以及获取第二把锁。
//!
//! 明确排除：`PersistentNonceStore::observe()` 不得在临界区内调用。
//! 该方法每次成功返回前都执行一次文件追加写与一次 `sync_all()`
//! （`nonce.rs` 第 447–462 行），与本禁令直接冲突。`contains()` 虽为
//! 纯内存读，也不得作为协商路径的复用接口——它读的是另一套独立的
//! `(nonce, generation)` 持久化记录，与 `Session.seen_nonces` 分离，
//! 复用它将造成 Control／File 用一套重放窗口、协商用另一套的分离域
//! （CODE-001-A），同一帧 nonce 可能在一路已登记、在另一路仍被判为新
//! nonce。
//!
//! 替代方案：协商第 9 步只登记 `Session.seen_nonces`（内存
//! `Vec<(u128, u64)>`，`lib.rs` 第 343 行），登记点与
//! `accept_file_message()` 第 1246 行、`accept_input()` 第 1191 行
//! 同一集合、同一保留窗口（`NONCE_RETENTION_MS`，300,000 ms）、同一
//! `note_replay()` U-06 累计关闭规则（`lib.rs` 第 693 行）。会话重启后
//! 内存 nonce 丢失是既有 Session 合同的已知行为，不由本次隔离实施改变；
//! 持久化行为不在此次授权范围。
//!
//! Sources: Stage A implementation brief
//! (`stage-a-impl-brief-20261124.md`, sections (a)-(e), (g)); coordinator
//! decisions Q-1..Q-7 (`stage-a-decisions-20261124.md`); ruling
//! QFCORE-IMP-CODE-GATE-001 section three (Stage A authorization scope).
//! Frozen values below are taken verbatim from the brief section (b);
//! the two `request_id` values (public-header exchange identifier vs.
//! `Envelope` frame nonce) are never mixed: E-DUP compares the former,
//! replay detection uses the latter.
//!
//! Test-only models in this file are explicitly marked as such:
//! [`IsolatedNonceSet`] (in-memory replay model) and [`TestClock`]
//! ("unified test clock domain (test only)"); neither is production
//! authorization or production timing evidence.

use sha2::{Digest, Sha256};

use crate::file_adapter::FileReceiveOutcome;
use crate::{ANOMALY_CLOSE_THRESHOLD, NONCE_RETENTION_MS};

/// Negotiation kind byte (A-1): `0x09` routes to the session-level
/// negotiation dispatcher; `0x01`–`0x08` stay on the `FileAdapter` path.
pub const NEGOTIATION_KIND: u8 = 0x09;
/// Fixed protocol identifier (A-3), u16 big-endian, first two header bytes.
pub const PROTOCOL_ID: u16 = 0x0001;
/// Proposal subtype.
pub const SUBTYPE_PROPOSAL: u8 = 0x01;
/// Select subtype.
pub const SUBTYPE_SELECT: u8 = 0x02;
/// Ack subtype.
pub const SUBTYPE_ACK: u8 = 0x03;
/// OpenConfirm subtype (A-2).
pub const SUBTYPE_OPEN_CONFIRM: u8 = 0x04;
/// Common-header length in bytes: `protocol_id` (2) + `subtype` (1) +
/// `request_id` (16) + `session_id` (16) + `generation` (8).
pub const COMMON_HEADER_LEN: usize = 43;
/// Ack body length in bytes (body, kind byte excluded).
pub const ACK_BODY_LEN: usize = 77;
/// Ack parameters length in bytes (body + 1 kind byte).
pub const ACK_PARAMETERS_LEN: usize = 78;
/// OpenConfirm body length in bytes (body, kind byte excluded).
pub const OPEN_CONFIRM_BODY_LEN: usize = 77;
/// OpenConfirm parameters length in bytes (body + 1 kind byte).
pub const OPEN_CONFIRM_PARAMETERS_LEN: usize = 78;
/// Negotiation body upper bound in bytes (A-7), kind byte excluded.
/// Bodies longer than this are refused at the negotiation layer
/// (`POLICY_DENIED`, session stays alive).
pub const MAX_NEGOTIATION_BODY_LEN: usize = 256;
/// Negotiation wait / retransmission interval in ms (A-5):
/// `T_proposal = T_select_wait = T_openconfirm_wait = 2,000 ms`.
pub const NEGOTIATION_TIMEOUT_MS: u64 = 2_000;
/// Per-subtype per-exchange send cap (A-6): 1 initial send + at most
/// 2 retransmissions. Active and reactive retransmissions share one budget.
pub const MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE: u32 = 3;
/// Transcript domain separator (section (d.2), field 1).
pub const DOMAIN_SEPARATOR: &[u8; 13] = b"QFCORE-FCN-V1";
/// Defined body versions.
pub const DEFINED_VERSIONS: [u16; 2] = [1, 2];
/// The only selectable version under current policy.
pub const SELECTED_VERSION_V2: u16 = 2;
/// `selected_version` value of a lawful explicit rejection.
pub const SELECTED_VERSION_EXPLICIT_REJECT: u16 = 0;
/// Maximum version-list entry count (`count` range is `1..=8`).
pub const MAX_VERSION_COUNT: u8 = 8;
/// Transcript `initiator_role` byte: controller (section (d.2), field 6).
pub const INITIATOR_ROLE: u8 = 0x01;
/// Transcript `responder_role` byte: device (section (d.2), field 7).
pub const RESPONDER_ROLE: u8 = 0x02;

/// Which end of the exchange this record belongs to. It decides which
/// subtypes may be received (E-ROLE).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NegotiationRole {
    /// Initiator: sends Proposal / Ack, receives Select / OpenConfirm.
    Controller,
    /// Responder: receives Proposal / Ack, sends Select / OpenConfirm.
    Device,
}

/// The four negotiation subtypes (`0x01`–`0x04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NegotiationSubtype {
    Proposal,
    Select,
    Ack,
    OpenConfirm,
}

impl NegotiationSubtype {
    /// Map a subtype byte to its variant; unassigned values yield `None`
    /// (the caller treats that as E-ROLE).
    pub const fn from_byte(value: u8) -> Option<Self> {
        match value {
            SUBTYPE_PROPOSAL => Some(Self::Proposal),
            SUBTYPE_SELECT => Some(Self::Select),
            SUBTYPE_ACK => Some(Self::Ack),
            SUBTYPE_OPEN_CONFIRM => Some(Self::OpenConfirm),
            _ => None,
        }
    }

    /// The subtype's wire byte.
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Proposal => SUBTYPE_PROPOSAL,
            Self::Select => SUBTYPE_SELECT,
            Self::Ack => SUBTYPE_ACK,
            Self::OpenConfirm => SUBTYPE_OPEN_CONFIRM,
        }
    }

    /// Index into the per-subtype slots of [`NegotiationStateRecord`]
    /// (`sends` / `accepted_bodies`): Proposal 0, Select 1, Ack 2,
    /// OpenConfirm 3.
    pub const fn index(self) -> usize {
        match self {
            Self::Proposal => 0,
            Self::Select => 1,
            Self::Ack => 2,
            Self::OpenConfirm => 3,
        }
    }
}

/// Negotiation channel state. There is no "confirmed" variant: the
/// initiator's receipt of a lawful Select is transient (an Ack is sent
/// at once), so it is not modelled as a resting state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NegotiationState {
    /// Initial state; re-authentication into a new generation returns here.
    Unnegotiated,
    /// Initiator sent Proposal, waiting for Select (`T_proposal` running).
    Proposed,
    /// Responder sent Select, waiting for Ack (`T_select_wait` running).
    Selected,
    /// Initiator sent Ack, waiting for the peer's open confirmation.
    /// No file business message may be sent in this state.
    OpenPendingPeer,
    /// File channel open.
    Open,
    /// Terminal state for this generation; any further negotiation
    /// message in this generation is refused.
    Rejected,
}

/// Decoded Proposal (controller -> device, subtype `0x01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalMessage {
    pub protocol_id: u16,
    pub subtype: u8,
    pub request_id: u128,
    pub session_id: [u8; 16],
    pub generation: u64,
    /// Normalised list: strictly ascending, no duplicates, values in
    /// `{1, 2}`.
    pub versions: Vec<u16>,
}

/// Decoded Select (device -> controller, subtype `0x02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectMessage {
    pub protocol_id: u16,
    pub subtype: u8,
    pub request_id: u128,
    pub session_id: [u8; 16],
    pub generation: u64,
    /// `2` on success, `0` for a lawful explicit rejection.
    pub selected_version: u16,
    /// Responder's supported body versions (normalised, for transcript).
    pub responder_versions: Vec<u16>,
    pub transcript_hash: [u8; 32],
}

/// Decoded Ack (controller -> device, subtype `0x03`, fixed 77-byte body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckMessage {
    pub protocol_id: u16,
    pub subtype: u8,
    pub request_id: u128,
    pub session_id: [u8; 16],
    pub generation: u64,
    /// Must be `2`; `0` is never lawful in an Ack.
    pub selected_version: u16,
    pub transcript_hash: [u8; 32],
}

/// Decoded OpenConfirm (device -> controller, subtype `0x04`, fixed
/// 77-byte body). Same layout as [`AckMessage`], different subtype.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenConfirmMessage {
    pub protocol_id: u16,
    pub subtype: u8,
    pub request_id: u128,
    pub session_id: [u8; 16],
    pub generation: u64,
    /// Must be `2`.
    pub selected_version: u16,
    pub transcript_hash: [u8; 32],
}

/// A decoded negotiation message (body only; the kind byte is stripped
/// by the caller at the `parameters` layer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiationMessage {
    Proposal(ProposalMessage),
    Select(SelectMessage),
    Ack(AckMessage),
    OpenConfirm(OpenConfirmMessage),
}

impl NegotiationMessage {
    /// The message's subtype.
    pub const fn subtype(&self) -> NegotiationSubtype {
        match self {
            Self::Proposal(_) => NegotiationSubtype::Proposal,
            Self::Select(_) => NegotiationSubtype::Select,
            Self::Ack(_) => NegotiationSubtype::Ack,
            Self::OpenConfirm(_) => NegotiationSubtype::OpenConfirm,
        }
    }

    /// The public-header exchange identifier (NOT the frame nonce).
    pub const fn request_id(&self) -> u128 {
        match self {
            Self::Proposal(m) => m.request_id,
            Self::Select(m) => m.request_id,
            Self::Ack(m) => m.request_id,
            Self::OpenConfirm(m) => m.request_id,
        }
    }

    /// The session this message claims to belong to.
    pub const fn session_id(&self) -> [u8; 16] {
        match self {
            Self::Proposal(m) => m.session_id,
            Self::Select(m) => m.session_id,
            Self::Ack(m) => m.session_id,
            Self::OpenConfirm(m) => m.session_id,
        }
    }

    /// The generation this message claims to belong to.
    pub const fn generation(&self) -> u64 {
        match self {
            Self::Proposal(m) => m.generation,
            Self::Select(m) => m.generation,
            Self::Ack(m) => m.generation,
            Self::OpenConfirm(m) => m.generation,
        }
    }
}

/// Negotiation rejection categories. Each variant maps to one wire code
/// (see [`NegotiationError::wire_code`]) and one audit category; a
/// message that matches several categories is reported under the first
/// matching one only, never two at once.
///
/// `NoCommonVersion` is a marker for the lawful explicit-rejection
/// (E-NOCOMMON) ACCEPT path, not an error: `decide` never returns it as
/// a rejection. `FrameMalformed` and `NotAFileFrame` are only passed
/// through from the frame layer; this module never produces them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NegotiationError {
    /// E-SHAPE: length / count / ordering / duplicate / unknown-version /
    /// over-long body / trailing bytes.
    Shape,
    /// E-ROLE: unassigned subtype, or a subtype this end must not receive.
    Role,
    /// E-DUP: same exchange id, same subtype, normalised content changed
    /// (or a different exchange id where this exchange is in progress).
    DuplicateContentChanged,
    /// E-SELECT: Select semantics failure (intersection, transcript,
    /// forged explicit rejection).
    SelectSemantics,
    /// E-ACK: Ack semantics / binding failure.
    AckSemantics,
    /// E-OPENCONFIRM: OpenConfirm semantics / binding failure.
    OpenConfirmSemantics,
    /// E-NOCOMMON marker: lawful explicit rejection. Not an error.
    NoCommonVersion,
    /// Default rejection for (role, state, subtype) combinations the
    /// authority tables do not list.
    DefaultRejection,
    /// E-GEN-GEN: `generation` mismatch on receipt.
    GenerationMismatch,
    /// E-GEN-ID: `session_id` mismatch.
    SessionIdMismatch,
    /// U-06: frame nonce already seen (byte-for-byte replay).
    Replay,
    /// E-TIMEOUT: lawful content that arrived at or after the deadline.
    Timeout,
    /// E-FRAME (passed through only): genuinely malformed frame.
    FrameMalformed,
    /// Local routing error (passed through only): decoded, but not a
    /// file-business Control frame.
    NotAFileFrame,
    /// Lease expired (explicit boolean input; terminal for the exchange).
    LeaseExpired,
    /// Idle expired (explicit boolean input; terminal for the exchange).
    IdleExpired,
}

impl NegotiationError {
    /// The wire code this category maps to. `Replay` maps to
    /// `POLICY_DENIED` here; whether the session closes is decided by
    /// the caller's `note_replay` threshold (U-06), not by this code.
    /// `NotAFileFrame` is a local routing result, not a wire code.
    pub const fn wire_code(self) -> &'static str {
        match self {
            Self::GenerationMismatch | Self::LeaseExpired | Self::IdleExpired => "SESSION_EXPIRED",
            Self::FrameMalformed => "MALFORMED_FRAME",
            Self::NotAFileFrame => "NOT_A_FILE_FRAME",
            _ => "POLICY_DENIED",
        }
    }
}

/// What the local end should do next after an ACCEPT decision. Sending
/// (including a fresh frame nonce per frame) and timer driving belong to
/// the caller; this module holds no send queue and drives no timer
/// callbacks (decision Q-5).
///
/// `NoSend` means validate-only (B-05): it suppresses the send and
/// the record transition only — it does NOT exempt the frame from
/// the step-9 nonce submission. An ACCEPT decision carrying
/// `NoSend` still goes through the dispatcher's step-9 final check,
/// registration and idle refresh (§6.2.12, corrected by
/// STGB-ACC-01: the budget rule of §6.2.6 limits sends, it does not
/// create an unregistered-ACCEPT exception). It is NOT the action
/// for "accept but send nothing"
/// in general: a lawful explicit rejection uses [`NegotiationAction::TerminateExchange`]
/// (commit + move to `Rejected`), and an idempotent duplicate received
/// while already `Open` uses [`NegotiationAction::Ignore`] (commit, no
/// state change).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiationAction {
    /// Send a Select. The Select's content (selected version,
    /// transcript, responder versions) is built by `apply_accepted`
    /// from the record's `local_versions`: version `2` when it is in
    /// the intersection with the Proposal list, else `0` (lawful
    /// explicit rejection, E-NOCOMMON). The transcript is computed
    /// over both version lists (brief §(d.2)).
    SendSelect,
    /// Send an Ack (same transcript as the accepted Select).
    SendAck,
    /// Send an OpenConfirm (same transcript as the accepted Ack).
    SendOpenConfirm,
    /// Retransmit the same Proposal (fresh frame nonce, shared budget).
    ResendProposal,
    /// Retransmit the same Select (fresh frame nonce, shared budget).
    ResendSelect,
    /// Retransmit the same Ack (fresh frame nonce, shared budget).
    ResendAck,
    /// Retransmit the same OpenConfirm (fresh frame nonce, shared budget).
    ResendOpenConfirm,
    /// Retransmit the same message of the given subtype (fresh frame
    /// nonce, shared budget). Alternative spelling of the four
    /// `Resend*` variants above.
    ResendSame { subtype: NegotiationSubtype },
    /// Enter `Open` (no message to send).
    OpenChannel,
    /// Accept the message, commit the nonce, refresh idle, change
    /// nothing, send nothing: an idempotent duplicate received while
    /// already `Open` (e.g. a repeated OpenConfirm with a fresh frame
    /// nonce, N-C2b). Unlike `NoSend`, the step-9 commit DOES run.
    Ignore,
    /// Accept a lawful explicit rejection: commit the nonce, refresh
    /// idle, move the record to `Rejected`, send nothing. Unlike
    /// `NoSend`, the step-9 commit DOES run, so the exchange really
    /// ends (F-03 / J-07).
    TerminateExchange,
    /// Validate only: no nonce commit, no idle refresh, no state
    /// change, no send. Only for budget-exhausted lawful repeats
    /// (B-05 / H-04): the exchange stays alive on that ground alone.
    NoSend,
}

/// Step-8 precheck result (section 6.2.12). Exactly one of the three
/// kinds is produced for any one input; there is no fourth kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrecheckOutcome {
    /// Lawful new message or lawful retransmission (including a lawful
    /// explicit-rejection Select). The caller performs step 9 (final
    /// nonce submission) and then step 10 (`apply_accepted`).
    Accept { action: NegotiationAction },
    /// Unlawful message; the authority tables require the state to stay
    /// unchanged. No nonce is registered, idle is not refreshed.
    RejectKeep { error: NegotiationError },
    /// Unlawful message; the authority tables require the terminal
    /// `Rejected` state. No nonce is registered, idle is not refreshed.
    RejectTerminal { error: NegotiationError },
}

impl PrecheckOutcome {
    /// True for the ACCEPT kind.
    pub const fn is_accept(&self) -> bool {
        matches!(self, Self::Accept { .. })
    }

    /// The action for an ACCEPT outcome, `None` otherwise.
    pub const fn action(&self) -> Option<&NegotiationAction> {
        match self {
            Self::Accept { action } => Some(action),
            Self::RejectKeep { .. } | Self::RejectTerminal { .. } => None,
        }
    }
}

/// The per-(session, generation) negotiation record. Exactly one record
/// exists per session per generation; re-authentication into a new
/// generation discards the old record as a whole (state back to
/// `Unnegotiated`, nonce set cleared — see
/// [`IsolatedNonceSet::reset_for_generation`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiationStateRecord {
    pub session_id: [u8; 16],
    pub generation: u64,
    pub state: NegotiationState,
    pub role: NegotiationRole,
    /// This end's own supported body versions, in canonical order
    /// (strictly ascending, values in `{1, 2}`). The caller sets it
    /// when building the record (see [`Self::with_local_versions`]);
    /// it is the responder list the device side uses to build and
    /// check its Select (deviation-7 fix, coordinator decision
    /// appendix). Empty means "not configured": the device side then
    /// models its Select on the proposal list (the pre-fix Stage A
    /// model), so records built by [`Self::new`] keep the old
    /// behaviour until the caller configures a list.
    pub local_versions: Vec<u16>,
    /// Exchange identifier of the in-progress exchange, if any.
    pub negotiation_request_id: Option<u128>,
    /// Version actually selected (`2`), or `0` for a lawful explicit
    /// rejection; `None` before any Select is accepted / sent.
    pub selected_version: Option<u16>,
    /// Transcript of the in-progress / completed exchange, if any.
    pub transcript_hash: Option<[u8; 32]>,
    /// Per-subtype send counters, indexed by
    /// [`NegotiationSubtype::index`]. Initial send counts as 1; every
    /// retransmission (active or reactive) adds 1; capped at
    /// [`MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE`].
    pub sends: [u32; 4],
    /// First accepted canonical body per subtype, indexed by
    /// [`NegotiationSubtype::index`], for E-DUP comparison. For subtypes
    /// this end sends (Select on the device, Ack on the controller),
    /// this holds the canonical body that was sent.
    pub accepted_bodies: [Option<Vec<u8>>; 4],
    /// Absolute deadline (monotonic ms) of the current wait phase;
    /// `None` when no wait is running. `now >= deadline` means expired.
    /// Plain `u64`: negotiation timers do not enter `TimerKind`
    /// (decision Q-4).
    pub deadline_ms: Option<u64>,
}

impl NegotiationStateRecord {
    /// A fresh record: `Unnegotiated`, no exchange, no sends, no
    /// deadline, and no local version list configured (see
    /// [`Self::with_local_versions`]).
    pub const fn new(session_id: [u8; 16], generation: u64, role: NegotiationRole) -> Self {
        Self {
            session_id,
            generation,
            state: NegotiationState::Unnegotiated,
            role,
            local_versions: Vec::new(),
            negotiation_request_id: None,
            selected_version: None,
            transcript_hash: None,
            sends: [0; 4],
            accepted_bodies: [None, None, None, None],
            deadline_ms: None,
        }
    }

    /// Set this end's supported body versions (builder style). The
    /// list must already be canonical: strictly ascending, values in
    /// `{1, 2}`, `1..=8` entries (`validate_version_list`); a
    /// non-canonical list is refused by `decide` when a Proposal
    /// arrives, because no lawful Select can be built from it
    /// (brief §(d.3)(i)).
    pub fn with_local_versions(mut self, versions: Vec<u16>) -> Self {
        self.local_versions = versions;
        self
    }
}

/// Isolated in-memory replay model (test only). Reproduces the
/// `Session.seen_nonces` semantics from the same source contract —
/// `Vec<(nonce, seen_at_ms)>`, retention `NONCE_RETENTION_MS`
/// (300,000 ms, still in-window at exactly 300 s), `note_replay`
/// cumulative close at `ANOMALY_CLOSE_THRESHOLD` (3) — so Stage A
/// tests exercise the same rules without touching a real `Session`.
///
/// This is NOT `PersistentNonceStore`: no disk I/O, no `open` /
/// `contains` / `observe` calls, no separate replay domain (CODE-001-A).
/// Stage B must replace this model with the controlled `Session`
/// interface over the one shared `seen_nonces` (B-01).
#[derive(Debug, Clone, Default)]
pub struct IsolatedNonceSet {
    /// Seen frame nonces with the monotonic ms they were seen at.
    pub seen: Vec<(u128, u64)>,
    /// Cumulative replay detections (`note_replay` count).
    pub replay_detections: u64,
    /// Monotonic ms of the last accepted (ACCEPT-path) message. Refreshing
    /// this is the isolation model's idle clock; decision Q-2 requires
    /// ACCEPT to register the nonce AND refresh idle, so `commit` does both.
    pub last_valid_user_action_ms: u64,
}

impl IsolatedNonceSet {
    /// An empty set (no nonces seen, no replays, idle clock at 0).
    pub fn new() -> Self {
        Self::default()
    }

    /// Step-6 read-only precheck: true when the nonce was seen within
    /// the retention window. Registers nothing, changes no state.
    pub fn contains(&self, nonce: u128, now_ms: u64) -> bool {
        self.seen.iter().any(|&(seen_nonce, seen_at)| {
            seen_nonce == nonce && now_ms.saturating_sub(seen_at) <= NONCE_RETENTION_MS
        })
    }

    /// Step-9 final submission (ACCEPT path only): re-check freshness
    /// and register the nonce in the same call. On a replay it returns
    /// `Err(Replay)` and registers nothing; the caller then runs the
    /// `note_replay` model count. On success it also refreshes the
    /// idle clock to `now_ms` (decision Q-2).
    pub fn commit(&mut self, nonce: u128, now_ms: u64) -> Result<(), NegotiationError> {
        if self.contains(nonce, now_ms) {
            return Err(NegotiationError::Replay);
        }
        self.seen
            .retain(|&(_, seen_at)| now_ms.saturating_sub(seen_at) <= NONCE_RETENTION_MS);
        self.seen.push((nonce, now_ms));
        self.last_valid_user_action_ms = now_ms;
        Ok(())
    }

    /// Reproduce `Session::note_replay`: count one replay detection.
    /// Returns true when the cumulative count reaches
    /// `ANOMALY_CLOSE_THRESHOLD` (the caller closes the session in the
    /// real path; this model only reports, it never closes a `Session`).
    pub fn note_replay(&mut self) -> bool {
        self.replay_detections += 1;
        self.replay_detections >= ANOMALY_CLOSE_THRESHOLD
    }

    /// True when the cumulative replay count has reached the close threshold.
    pub const fn should_close(&self) -> bool {
        self.replay_detections >= ANOMALY_CLOSE_THRESHOLD
    }

    /// Reproduce the re-authentication semantics: the nonce set is
    /// cleared as a whole together with the negotiation record of the
    /// old generation. Nonce records never carry across generations.
    pub fn reset_for_generation(&mut self) {
        self.seen.clear();
        self.replay_detections = 0;
    }
}

/// Unified test clock domain (test only). A single monotonic reading in
/// ms, advanced only forward with [`TestClock::advance`]; it never goes
/// backwards. It drives negotiation deadlines and isolation tests only.
///
/// It must NEVER be compared with wall-clock credential expiry
/// (`issued_at_ms` / `expires_at_ms`): the two clocks belong to
/// different domains (CODE-001-D). Authorization-expiry validation is
/// not performed in Stage A (decision Q-6); tests that model it do so
/// in the model numeric domain only and must say so.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TestClock {
    /// Current monotonic reading in ms.
    pub now_ms: u64,
}

impl TestClock {
    /// A clock starting at 0.
    pub const fn new() -> Self {
        Self { now_ms: 0 }
    }

    /// Advance the reading by `ms` (saturating). Never moves backwards.
    pub fn advance(&mut self, ms: u64) {
        self.now_ms = self.now_ms.saturating_add(ms);
    }
}

/// One audit event. Fields: event category, session, generation,
/// exchange id, subtype, state at the time, human-readable reason, and
/// the monotonic timestamp. Never record keys, credentials, or a full
/// negotiation body here — only the category and the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditEvent {
    pub category: &'static str,
    pub session_id: [u8; 16],
    pub generation: u64,
    pub request_id: Option<u128>,
    pub subtype: Option<u8>,
    pub state: NegotiationState,
    pub reason: &'static str,
    pub now_ms: u64,
}

impl AuditEvent {
    /// Build one audit event.
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        category: &'static str,
        session_id: [u8; 16],
        generation: u64,
        request_id: Option<u128>,
        subtype: Option<u8>,
        state: NegotiationState,
        reason: &'static str,
        now_ms: u64,
    ) -> Self {
        Self {
            category,
            session_id,
            generation,
            request_id,
            subtype,
            state,
            reason,
            now_ms,
        }
    }
}

/// Validate a version list: entry count `1..=8`, strictly ascending,
/// no duplicates, every value in `{1, 2}`. Shared by the codec and the
/// transcript normalisation.
pub fn validate_version_list(versions: &[u16]) -> Result<(), NegotiationError> {
    if versions.is_empty() || versions.len() > MAX_VERSION_COUNT as usize {
        return Err(NegotiationError::Shape);
    }
    for window in versions.windows(2) {
        if window[0] >= window[1] {
            return Err(NegotiationError::Shape);
        }
    }
    if versions.iter().any(|v| !DEFINED_VERSIONS.contains(v)) {
        return Err(NegotiationError::Shape);
    }
    Ok(())
}

/// Encode the 43-byte common header: `protocol_id` (u16 BE) +
/// `subtype` (u8) + `request_id` (u128 BE) + `session_id` (16 B) +
/// `generation` (u64 BE).
fn encode_common_header(
    subtype: u8,
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
) -> [u8; COMMON_HEADER_LEN] {
    let mut header = [0u8; COMMON_HEADER_LEN];
    header[0..2].copy_from_slice(&PROTOCOL_ID.to_be_bytes());
    header[2] = subtype;
    header[3..19].copy_from_slice(&request_id.to_be_bytes());
    header[19..35].copy_from_slice(&session_id);
    header[35..43].copy_from_slice(&generation.to_be_bytes());
    header
}

/// Parse the 43-byte common header. Returns
/// `(protocol_id, subtype, request_id, session_id, generation)`.
/// A body shorter than the header, or an unassigned subtype byte, is
/// refused (`Shape` / `Role` respectively).
fn parse_common_header(
    body: &[u8],
) -> Result<(u16, NegotiationSubtype, u128, [u8; 16], u64), NegotiationError> {
    if body.len() < COMMON_HEADER_LEN {
        return Err(NegotiationError::Shape);
    }
    let protocol_id = u16::from_be_bytes([body[0], body[1]]);
    let subtype = NegotiationSubtype::from_byte(body[2]).ok_or(NegotiationError::Role)?;
    let mut request_id_bytes = [0u8; 16];
    request_id_bytes.copy_from_slice(&body[3..19]);
    let request_id = u128::from_be_bytes(request_id_bytes);
    let mut session_id = [0u8; 16];
    session_id.copy_from_slice(&body[19..35]);
    let mut generation_bytes = [0u8; 8];
    generation_bytes.copy_from_slice(&body[35..43]);
    let generation = u64::from_be_bytes(generation_bytes);
    Ok((protocol_id, subtype, request_id, session_id, generation))
}

/// Decode a negotiation body (kind byte already stripped; `body` is the
/// negotiation body, NOT `parameters`).
///
/// `kind` must be [`NEGOTIATION_KIND`] (`0x09`); any other kind is a
/// routing matter for the caller, and this function refuses it with
/// `Shape` rather than decoding it as a negotiation message. Bodies
/// longer than [`MAX_NEGOTIATION_BODY_LEN`] (256, body length) are
/// refused. Ack / OpenConfirm bodies must be exactly 77 bytes
/// (parameters 78 — the 77/78 trap: never check `parameters.len()`
/// against 77, and never check `body.len()` against 78). Proposal /
/// Select bodies are accounted field by field against the wire tables;
/// trailing bytes are refused, never ignored.
///
/// This function performs shape decoding only. It does not check
/// `selected_version` values, transcript hashes, exchange ownership, or
/// state — those are semantic checks for [`decide`].
pub fn decode_negotiation_body(
    kind: u8,
    body: &[u8],
) -> Result<NegotiationMessage, NegotiationError> {
    if kind != NEGOTIATION_KIND {
        return Err(NegotiationError::Shape);
    }
    if body.len() > MAX_NEGOTIATION_BODY_LEN {
        return Err(NegotiationError::Shape);
    }
    let (protocol_id, subtype, request_id, session_id, generation) = parse_common_header(body)?;
    if protocol_id != PROTOCOL_ID {
        return Err(NegotiationError::Shape);
    }
    match subtype {
        NegotiationSubtype::Proposal => {
            let version_count = *body.get(COMMON_HEADER_LEN).ok_or(NegotiationError::Shape)?;
            let count = version_count as usize;
            if count < 1 || count > MAX_VERSION_COUNT as usize {
                return Err(NegotiationError::Shape);
            }
            // Body: 43 header + 1 count + 2 bytes per version.
            if body.len() != COMMON_HEADER_LEN + 1 + 2 * count {
                return Err(NegotiationError::Shape);
            }
            let mut versions = Vec::with_capacity(count);
            for index in 0..count {
                let offset = COMMON_HEADER_LEN + 1 + 2 * index;
                versions.push(u16::from_be_bytes([body[offset], body[offset + 1]]));
            }
            validate_version_list(&versions)?;
            Ok(NegotiationMessage::Proposal(ProposalMessage {
                protocol_id,
                subtype: SUBTYPE_PROPOSAL,
                request_id,
                session_id,
                generation,
                versions,
            }))
        }
        NegotiationSubtype::Select => {
            // Body: 43 header + 2 selected_version + 1 count +
            // 2 bytes per responder version + 32 transcript hash.
            let responder_count = *body
                .get(COMMON_HEADER_LEN + 2)
                .ok_or(NegotiationError::Shape)?;
            let count = responder_count as usize;
            if count < 1 || count > MAX_VERSION_COUNT as usize {
                return Err(NegotiationError::Shape);
            }
            if body.len() != COMMON_HEADER_LEN + 2 + 1 + 2 * count + 32 {
                return Err(NegotiationError::Shape);
            }
            let selected_version =
                u16::from_be_bytes([body[COMMON_HEADER_LEN], body[COMMON_HEADER_LEN + 1]]);
            let mut responder_versions = Vec::with_capacity(count);
            for index in 0..count {
                let offset = COMMON_HEADER_LEN + 3 + 2 * index;
                responder_versions.push(u16::from_be_bytes([body[offset], body[offset + 1]]));
            }
            validate_version_list(&responder_versions)?;
            let hash_offset = COMMON_HEADER_LEN + 3 + 2 * count;
            let mut transcript_hash = [0u8; 32];
            transcript_hash.copy_from_slice(&body[hash_offset..hash_offset + 32]);
            Ok(NegotiationMessage::Select(SelectMessage {
                protocol_id,
                subtype: SUBTYPE_SELECT,
                request_id,
                session_id,
                generation,
                selected_version,
                responder_versions,
                transcript_hash,
            }))
        }
        NegotiationSubtype::Ack => {
            if body.len() != ACK_BODY_LEN {
                return Err(NegotiationError::Shape);
            }
            let selected_version =
                u16::from_be_bytes([body[COMMON_HEADER_LEN], body[COMMON_HEADER_LEN + 1]]);
            let mut transcript_hash = [0u8; 32];
            transcript_hash.copy_from_slice(&body[COMMON_HEADER_LEN + 2..ACK_BODY_LEN]);
            Ok(NegotiationMessage::Ack(AckMessage {
                protocol_id,
                subtype: SUBTYPE_ACK,
                request_id,
                session_id,
                generation,
                selected_version,
                transcript_hash,
            }))
        }
        NegotiationSubtype::OpenConfirm => {
            if body.len() != OPEN_CONFIRM_BODY_LEN {
                return Err(NegotiationError::Shape);
            }
            let selected_version =
                u16::from_be_bytes([body[COMMON_HEADER_LEN], body[COMMON_HEADER_LEN + 1]]);
            let mut transcript_hash = [0u8; 32];
            transcript_hash.copy_from_slice(&body[COMMON_HEADER_LEN + 2..OPEN_CONFIRM_BODY_LEN]);
            Ok(NegotiationMessage::OpenConfirm(OpenConfirmMessage {
                protocol_id,
                subtype: SUBTYPE_OPEN_CONFIRM,
                request_id,
                session_id,
                generation,
                selected_version,
                transcript_hash,
            }))
        }
    }
}

/// Encode a Proposal body (kind byte excluded; the caller prefixes it
/// at the `parameters` layer). The version list is validated first.
pub fn encode_proposal(
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    versions: &[u16],
) -> Result<Vec<u8>, NegotiationError> {
    validate_version_list(versions)?;
    let mut body = Vec::with_capacity(COMMON_HEADER_LEN + 1 + 2 * versions.len());
    body.extend_from_slice(&encode_common_header(
        SUBTYPE_PROPOSAL,
        request_id,
        session_id,
        generation,
    ));
    body.push(versions.len() as u8);
    for version in versions {
        body.extend_from_slice(&version.to_be_bytes());
    }
    Ok(body)
}

/// Encode a Select body (kind byte excluded). `selected_version` must
/// be `2` (success) or `0` (lawful explicit rejection); any other value
/// is refused. The responder version list is validated first.
pub fn encode_select(
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    selected_version: u16,
    responder_versions: &[u16],
    transcript_hash: [u8; 32],
) -> Result<Vec<u8>, NegotiationError> {
    if selected_version != SELECTED_VERSION_V2
        && selected_version != SELECTED_VERSION_EXPLICIT_REJECT
    {
        return Err(NegotiationError::SelectSemantics);
    }
    validate_version_list(responder_versions)?;
    let mut body =
        Vec::with_capacity(COMMON_HEADER_LEN + 2 + 1 + 2 * responder_versions.len() + 32);
    body.extend_from_slice(&encode_common_header(
        SUBTYPE_SELECT,
        request_id,
        session_id,
        generation,
    ));
    body.extend_from_slice(&selected_version.to_be_bytes());
    body.push(responder_versions.len() as u8);
    for version in responder_versions {
        body.extend_from_slice(&version.to_be_bytes());
    }
    body.extend_from_slice(&transcript_hash);
    Ok(body)
}

/// Encode an Ack body (kind byte excluded; exactly 77 bytes).
/// `selected_version` must be `2`; an Ack carrying `0` is never
/// encoded. Returns `Err` instead of a body when the value is wrong.
pub fn encode_ack(
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    selected_version: u16,
    transcript_hash: [u8; 32],
) -> Result<Vec<u8>, NegotiationError> {
    if selected_version != SELECTED_VERSION_V2 {
        return Err(NegotiationError::AckSemantics);
    }
    let mut body = Vec::with_capacity(ACK_BODY_LEN);
    body.extend_from_slice(&encode_common_header(
        SUBTYPE_ACK,
        request_id,
        session_id,
        generation,
    ));
    body.extend_from_slice(&selected_version.to_be_bytes());
    body.extend_from_slice(&transcript_hash);
    debug_assert_eq!(body.len(), ACK_BODY_LEN);
    Ok(body)
}

/// Encode an OpenConfirm body (kind byte excluded; exactly 77 bytes).
/// Same layout as [`encode_ack`], subtype `0x04`. `selected_version`
/// must be `2`; anything else returns `Err`.
pub fn encode_open_confirm(
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    selected_version: u16,
    transcript_hash: [u8; 32],
) -> Result<Vec<u8>, NegotiationError> {
    if selected_version != SELECTED_VERSION_V2 {
        return Err(NegotiationError::OpenConfirmSemantics);
    }
    let mut body = Vec::with_capacity(OPEN_CONFIRM_BODY_LEN);
    body.extend_from_slice(&encode_common_header(
        SUBTYPE_OPEN_CONFIRM,
        request_id,
        session_id,
        generation,
    ));
    body.extend_from_slice(&selected_version.to_be_bytes());
    body.extend_from_slice(&transcript_hash);
    debug_assert_eq!(body.len(), OPEN_CONFIRM_BODY_LEN);
    Ok(body)
}

/// Re-encode a decoded message into its canonical body. Used for
/// E-DUP comparison against the first accepted body. Returns `None`
/// if the message cannot be re-encoded (unreachable for messages that
/// passed [`decode_negotiation_body`]).
pub fn canonical_body(msg: &NegotiationMessage) -> Option<Vec<u8>> {
    match msg {
        NegotiationMessage::Proposal(m) => {
            encode_proposal(m.request_id, m.session_id, m.generation, &m.versions).ok()
        }
        NegotiationMessage::Select(m) => encode_select(
            m.request_id,
            m.session_id,
            m.generation,
            m.selected_version,
            &m.responder_versions,
            m.transcript_hash,
        )
        .ok(),
        NegotiationMessage::Ack(m) => encode_ack(
            m.request_id,
            m.session_id,
            m.generation,
            m.selected_version,
            m.transcript_hash,
        )
        .ok(),
        NegotiationMessage::OpenConfirm(m) => encode_open_confirm(
            m.request_id,
            m.session_id,
            m.generation,
            m.selected_version,
            m.transcript_hash,
        )
        .ok(),
    }
}

/// Compute the negotiation transcript hash (SHA-256) over the
/// normalised inputs, concatenated in section (d.2) field order with
/// no separators:
///
/// `domain_separator` (13 B) || `protocol_id` (u16 BE) ||
/// `request_id` (u128 BE) || `session_id` (16 B) ||
/// `generation` (u64 BE) || `initiator_role` (`0x01`) ||
/// `responder_role` (`0x02`) || `proposal_versions`
/// (count u8 + u16 BE each) || `responder_versions` (same) ||
/// `selected_version` (u16 BE) || `negotiation_outcome` (1 B).
///
/// `negotiation_outcome` is derived from `selected_version`, not a wire
/// field: `2` -> `0x01` (accept), `0` -> `0x00` (explicit rejection).
/// Any other `selected_version`, an invalid version list, or a wrong
/// `protocol_id` is refused and no hash is computed. Both version lists
/// enter the transcript; a hash computed from an old transcript that
/// omits the responder list cannot rescue a failed intersection check.
pub fn compute_transcript_hash(
    protocol_id: u16,
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    proposal_versions: &[u16],
    responder_versions: &[u16],
    selected_version: u16,
) -> Result<[u8; 32], NegotiationError> {
    if protocol_id != PROTOCOL_ID {
        return Err(NegotiationError::Shape);
    }
    validate_version_list(proposal_versions)?;
    validate_version_list(responder_versions)?;
    let outcome = match selected_version {
        SELECTED_VERSION_V2 => 0x01u8,
        SELECTED_VERSION_EXPLICIT_REJECT => 0x00u8,
        _ => return Err(NegotiationError::SelectSemantics),
    };
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_SEPARATOR);
    hasher.update(protocol_id.to_be_bytes());
    hasher.update(request_id.to_be_bytes());
    hasher.update(session_id);
    hasher.update(generation.to_be_bytes());
    hasher.update([INITIATOR_ROLE]);
    hasher.update([RESPONDER_ROLE]);
    hasher.update([proposal_versions.len() as u8]);
    for version in proposal_versions {
        hasher.update(version.to_be_bytes());
    }
    hasher.update([responder_versions.len() as u8]);
    for version in responder_versions {
        hasher.update(version.to_be_bytes());
    }
    hasher.update(selected_version.to_be_bytes());
    hasher.update([outcome]);
    Ok(hasher.finalize().into())
}

/// Recompute the transcript for the given inputs and compare it with
/// `expected`. Returns `Ok(true)` on a match, `Ok(false)` on a
/// mismatch, and `Err` when the inputs themselves are invalid (no hash
/// is computed then). A mismatch is reported as a plain boolean on
/// purpose: which semantic error it becomes (E-SELECT / E-ACK /
/// E-OPENCONFIRM) depends on the message type and current state, so
/// the caller maps it; this function does not pick the category.
#[allow(clippy::too_many_arguments)]
pub fn verify_transcript_hash(
    expected: &[u8; 32],
    protocol_id: u16,
    request_id: u128,
    session_id: [u8; 16],
    generation: u64,
    proposal_versions: &[u16],
    responder_versions: &[u16],
    selected_version: u16,
) -> Result<bool, NegotiationError> {
    let computed = compute_transcript_hash(
        protocol_id,
        request_id,
        session_id,
        generation,
        proposal_versions,
        responder_versions,
        selected_version,
    )?;
    Ok(expected == &computed)
}

/// True when `now_ms` has reached the record's wait deadline:
/// `now_ms >= deadline_ms`. A record with no deadline (`None`) is
/// never expired. Receivers must check this before processing any
/// negotiation message; a timer callback not having run yet does not
/// mean the deadline has not passed.
pub fn check_deadline(record: &NegotiationStateRecord, now_ms: u64) -> bool {
    record
        .deadline_ms
        .is_some_and(|deadline| now_ms >= deadline)
}

/// True when the file channel is open for this record: exactly
/// `state == Open`. Every other state refuses file business messages.
/// The caller must also guarantee the generation matches; this
/// function only reads the negotiation state.
pub fn is_open(record: &NegotiationStateRecord) -> bool {
    record.state == NegotiationState::Open
}

/// Record that the initiator sent the initial Proposal: store its
/// canonical body, bind the exchange id, move `Unnegotiated` ->
/// `Proposed`, count the first Proposal send, and start `T_proposal`
/// (`now_ms + 2,000`). The isolation driver calls this when it sends
/// the first Proposal; it is not a receive-path transition, so
/// [`decide`] never produces it. Callers must only call it from
/// `Unnegotiated`.
pub fn apply_proposal_sent(
    record: &mut NegotiationStateRecord,
    proposal: &ProposalMessage,
    now_ms: u64,
) {
    if let Some(body) = canonical_body(&NegotiationMessage::Proposal(proposal.clone())) {
        record.accepted_bodies[NegotiationSubtype::Proposal.index()] = Some(body);
    }
    record.negotiation_request_id = Some(proposal.request_id);
    record.state = NegotiationState::Proposed;
    record.sends[NegotiationSubtype::Proposal.index()] = 1;
    record.deadline_ms = Some(now_ms.saturating_add(NEGOTIATION_TIMEOUT_MS));
}

/// Timer-expiry handling (step 10 for the timeout path). Lease / idle
/// expiry are explicit boolean inputs from the caller (decision Q-3);
/// this module never reads `Session` state to decide them. Either one
/// being true aborts the negotiation into `Rejected` first, ahead of
/// any retransmission budget, and returns `None` (no resend).
///
/// Otherwise, in a waiting state (`Proposed` / `Selected` /
/// `OpenPendingPeer`): budget left -> return the resend action, count
/// one more send, and restart the deadline at `now_ms + 2,000`;
/// budget exhausted -> move to `Rejected` and return `None`.
/// In `Open` (notably the device side after its OpenConfirm budget is
/// exhausted) the state is kept and `None` is returned — the peer's
/// open state was never confirmed by this end, but this end stays open.
/// In `Unnegotiated` / `Rejected` nothing is pending: returns `None`
/// and changes nothing. This function never re-checks the deadline:
/// the caller invokes it when the timer fires.
pub fn on_timeout(
    record: &mut NegotiationStateRecord,
    now_ms: u64,
    lease_expired: bool,
    idle_expired: bool,
) -> Option<NegotiationAction> {
    if lease_expired || idle_expired {
        record.state = NegotiationState::Rejected;
        record.deadline_ms = None;
        return None;
    }
    let subtype = match record.state {
        NegotiationState::Proposed => NegotiationSubtype::Proposal,
        NegotiationState::Selected => NegotiationSubtype::Select,
        NegotiationState::OpenPendingPeer => NegotiationSubtype::Ack,
        _ => return None,
    };
    let index = subtype.index();
    if record.sends[index] < MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE {
        record.sends[index] += 1;
        record.deadline_ms = Some(now_ms.saturating_add(NEGOTIATION_TIMEOUT_MS));
        Some(match subtype {
            NegotiationSubtype::Proposal => NegotiationAction::ResendProposal,
            NegotiationSubtype::Select => NegotiationAction::ResendSelect,
            NegotiationSubtype::Ack => NegotiationAction::ResendAck,
            NegotiationSubtype::OpenConfirm => NegotiationAction::ResendOpenConfirm,
        })
    } else {
        record.state = NegotiationState::Rejected;
        record.deadline_ms = None;
        None
    }
}

/// Step-10 state transition for the ACCEPT path only (and only after
/// step 9, the final nonce submission, has succeeded). Applies the
/// transition the accepted message requires, stores the accepted
/// canonical body, updates the selected version / transcript, and
/// sets the next deadline. Combinations `decide` never produces leave
/// the record unchanged.
///
/// A lawful explicit-rejection Select (`TerminateExchange` from
/// `Proposed`) moves the record to `Rejected` and ends the exchange;
/// no further message is sent. A budget-exhausted lawful repeat
/// (`NoSend`) keeps the state and the deadline untouched — budget
/// exhaustion is not a terminal state (N-C9a). The record
/// transition is a no-op for `NoSend`, but the dispatcher's step-9
/// nonce submission is a separate step and still runs for it
/// (STGB-ACC-01).
pub fn apply_accepted(
    record: &mut NegotiationStateRecord,
    msg: &NegotiationMessage,
    outcome: &PrecheckOutcome,
    now_ms: u64,
) {
    let action = match outcome.action() {
        Some(action) => action,
        None => return,
    };
    let body = canonical_body(msg);
    match (record.state, msg, action) {
        // Device receives Proposal, sends Select. The selected
        // version and responder list come from the record's
        // `local_versions` (deviation-7 fix): `2` when it is in the
        // intersection with the Proposal list, else `0` (lawful
        // explicit rejection, E-NOCOMMON, brief §(a.3) / §(c.3)
        // device table). Both version lists enter the transcript
        // (§(d.2)); the rejection transcript uses
        // `negotiation_outcome = 0x00`. A selected `2` moves to
        // `Selected` and starts `T_select_wait`; a `0` ends the
        // exchange in `Rejected` (the Select is still sent, counted
        // once) with no wait. An empty `local_versions` (unconfigured)
        // models the responder list on the proposal list, as before.
        (
            NegotiationState::Unnegotiated,
            NegotiationMessage::Proposal(proposal),
            NegotiationAction::SendSelect,
        ) => {
            if let Some(proposal_body) = body {
                record.accepted_bodies[NegotiationSubtype::Proposal.index()] = Some(proposal_body);
            }
            let responder_versions = device_responder_versions(record, &proposal.versions).to_vec();
            let selected = device_selected_version(record, &proposal.versions);
            if let Ok(transcript_hash) = compute_transcript_hash(
                proposal.protocol_id,
                proposal.request_id,
                proposal.session_id,
                proposal.generation,
                &proposal.versions,
                &responder_versions,
                selected,
            ) {
                if let Ok(select_body) = encode_select(
                    proposal.request_id,
                    proposal.session_id,
                    proposal.generation,
                    selected,
                    &responder_versions,
                    transcript_hash,
                ) {
                    record.accepted_bodies[NegotiationSubtype::Select.index()] = Some(select_body);
                }
                record.selected_version = Some(selected);
                record.transcript_hash = Some(transcript_hash);
            }
            record.negotiation_request_id = Some(proposal.request_id);
            record.sends[NegotiationSubtype::Select.index()] = 1;
            if selected == SELECTED_VERSION_V2 {
                record.state = NegotiationState::Selected;
                record.deadline_ms = Some(now_ms.saturating_add(NEGOTIATION_TIMEOUT_MS));
            } else {
                record.state = NegotiationState::Rejected;
                record.deadline_ms = None;
            }
        }
        // Controller receives a lawful Select, sends Ack.
        (
            NegotiationState::Proposed,
            NegotiationMessage::Select(select),
            NegotiationAction::SendAck,
        ) => {
            if let Some(select_body) = body {
                record.accepted_bodies[NegotiationSubtype::Select.index()] = Some(select_body);
            }
            record.selected_version = Some(select.selected_version);
            record.transcript_hash = Some(select.transcript_hash);
            record.sends[NegotiationSubtype::Ack.index()] = 1;
            record.state = NegotiationState::OpenPendingPeer;
            record.deadline_ms = Some(now_ms.saturating_add(NEGOTIATION_TIMEOUT_MS));
        }
        // Controller receives a lawful explicit-rejection Select.
        (
            NegotiationState::Proposed,
            NegotiationMessage::Select(select),
            NegotiationAction::TerminateExchange,
        ) => {
            if let Some(select_body) = body {
                record.accepted_bodies[NegotiationSubtype::Select.index()] = Some(select_body);
            }
            record.selected_version = Some(select.selected_version);
            record.transcript_hash = Some(select.transcript_hash);
            record.state = NegotiationState::Rejected;
            record.deadline_ms = None;
        }
        // Controller repeats its Ack for a lawful repeated Select.
        (
            NegotiationState::OpenPendingPeer,
            NegotiationMessage::Select(_),
            NegotiationAction::ResendAck,
        ) => {
            record.sends[NegotiationSubtype::Ack.index()] += 1;
            record.deadline_ms = Some(now_ms.saturating_add(NEGOTIATION_TIMEOUT_MS));
        }
        // Controller receives a lawful OpenConfirm: channel opens.
        (
            NegotiationState::OpenPendingPeer,
            NegotiationMessage::OpenConfirm(confirm),
            NegotiationAction::OpenChannel,
        ) => {
            if let Some(confirm_body) = body {
                record.accepted_bodies[NegotiationSubtype::OpenConfirm.index()] =
                    Some(confirm_body);
            }
            debug_assert_eq!(record.transcript_hash, Some(confirm.transcript_hash));
            record.state = NegotiationState::Open;
            record.deadline_ms = None;
        }
        // Controller, already open, repeats its Ack for a repeated Select.
        (NegotiationState::Open, NegotiationMessage::Select(_), NegotiationAction::ResendAck) => {
            record.sends[NegotiationSubtype::Ack.index()] += 1;
        }
        // Controller, already open, idempotently ignores a repeated
        // OpenConfirm.
        (NegotiationState::Open, NegotiationMessage::OpenConfirm(_), NegotiationAction::Ignore) => {
            if let Some(confirm_body) = body {
                record.accepted_bodies[NegotiationSubtype::OpenConfirm.index()] =
                    Some(confirm_body);
            }
        }
        // Device receives a lawful Ack, opens and sends OpenConfirm.
        (
            NegotiationState::Selected,
            NegotiationMessage::Ack(ack),
            NegotiationAction::SendOpenConfirm,
        ) => {
            if let Some(ack_body) = body {
                record.accepted_bodies[NegotiationSubtype::Ack.index()] = Some(ack_body);
            }
            debug_assert_eq!(record.selected_version, Some(ack.selected_version));
            debug_assert_eq!(record.transcript_hash, Some(ack.transcript_hash));
            record.sends[NegotiationSubtype::OpenConfirm.index()] = 1;
            record.state = NegotiationState::Open;
            record.deadline_ms = None;
        }
        // Device repeats its Select for a lawful repeated Proposal.
        (
            NegotiationState::Selected,
            NegotiationMessage::Proposal(_),
            NegotiationAction::ResendSelect,
        )
        | (
            NegotiationState::Open,
            NegotiationMessage::Proposal(_),
            NegotiationAction::ResendSelect,
        ) => {
            record.sends[NegotiationSubtype::Select.index()] += 1;
            if record.state == NegotiationState::Selected {
                record.deadline_ms = Some(now_ms.saturating_add(NEGOTIATION_TIMEOUT_MS));
            }
        }
        // Device, already open, repeats its OpenConfirm for a lawful
        // repeated Ack.
        (
            NegotiationState::Open,
            NegotiationMessage::Ack(_),
            NegotiationAction::ResendOpenConfirm,
        ) => {
            record.sends[NegotiationSubtype::OpenConfirm.index()] += 1;
        }
        // Every other combination (including all `NoSend` cases for
        // budget-exhausted repeats) leaves the record unchanged.
        _ => {}
    }
}

/// Step-10 terminal transition for the REJECT_TERMINAL path: move the
/// record to `Rejected` in the same call and clear the deadline. No
/// nonce is registered and idle is not refreshed here; the caller
/// records the audit event from `error`. This function never sends.
pub fn apply_terminal_rejection(record: &mut NegotiationStateRecord, _error: &NegotiationError) {
    record.state = NegotiationState::Rejected;
    record.deadline_ms = None;
}

// --- `decide` helpers -------------------------------------------------

/// Whether this end may receive this subtype (E-ROLE): the controller
/// receives Select / OpenConfirm; the device receives Proposal / Ack.
///
/// Stage B: public so the Session dispatcher (`Session::
/// receive_negotiation_frame`) can run the same E-ROLE pre-scan the
/// Stage A isolation driver runs; the rule itself is unchanged.
pub fn role_accepts(role: NegotiationRole, subtype: NegotiationSubtype) -> bool {
    match role {
        NegotiationRole::Controller => matches!(
            subtype,
            NegotiationSubtype::Select | NegotiationSubtype::OpenConfirm
        ),
        NegotiationRole::Device => matches!(
            subtype,
            NegotiationSubtype::Proposal | NegotiationSubtype::Ack
        ),
    }
}

/// Whether `value` is in the intersection of the two version lists.
fn intersection_contains(a: &[u16], b: &[u16], value: u16) -> bool {
    a.contains(&value) && b.contains(&value)
}

/// The responder version list this device end sends in its Select:
/// its own `local_versions` when configured, otherwise (empty =
/// unconfigured) the proposal list — the pre-fix Stage A model kept
/// for records built by `NegotiationStateRecord::new` without a
/// local list.
fn device_responder_versions<'a>(
    record: &'a NegotiationStateRecord,
    proposal_versions: &'a [u16],
) -> &'a [u16] {
    if record.local_versions.is_empty() {
        proposal_versions
    } else {
        &record.local_versions
    }
}

/// The version this device end selects for a Proposal: `2` when `2`
/// is in the intersection of the proposal list and the responder
/// list, else `0` — the lawful explicit rejection (E-NOCOMMON,
/// brief §(a.3)): no common selectable v2, even when the
/// intersection is `[1]` (current policy only ever selects v2).
fn device_selected_version(record: &NegotiationStateRecord, proposal_versions: &[u16]) -> u16 {
    let responder_versions = device_responder_versions(record, proposal_versions);
    if intersection_contains(proposal_versions, responder_versions, SELECTED_VERSION_V2) {
        SELECTED_VERSION_V2
    } else {
        SELECTED_VERSION_EXPLICIT_REJECT
    }
}

/// The proposal versions stored from the accepted Proposal body, if the
/// record holds one. `None` means the record is internally
/// inconsistent (a controller in `Proposed` must hold its Proposal).
fn accepted_proposal_versions(record: &NegotiationStateRecord) -> Option<Vec<u16>> {
    let body = record.accepted_bodies[NegotiationSubtype::Proposal.index()].as_ref()?;
    match decode_negotiation_body(NEGOTIATION_KIND, body) {
        Ok(NegotiationMessage::Proposal(proposal)) => Some(proposal.versions),
        _ => None,
    }
}

/// E-DUP content comparison: true when the record already holds a
/// first accepted body for this subtype and the new message's canonical
/// body differs from it. Different subtypes sharing one exchange id
/// are never compared (the comparison key includes the subtype).
fn dup_content_changed(record: &NegotiationStateRecord, msg: &NegotiationMessage) -> bool {
    let stored = &record.accepted_bodies[msg.subtype().index()];
    match (stored, canonical_body(msg)) {
        (Some(previous), Some(current)) => *previous != current,
        _ => false,
    }
}

/// Step-8 pure decision (the Stage A core). Inputs are the current
/// record, the already-decoded message, the frame nonce, the step-6
/// read-only precheck result (`nonce_seen`, supplied by the isolation
/// model — a `true` value means the frame nonce is already in the
/// replay window), the monotonic `now_ms`, and the explicit lease /
/// idle expiry booleans supplied by the caller (decision Q-3; this
/// module never reads `Session` state to decide them).
///
/// The checks run in the section (c.5) priority order: session
/// binding, generation, lease / idle expiry (terminal), wait deadline
/// (checked before processing any message), replay (U-06 beats any
/// semantic error), role, then E-DUP, semantics, and the default
/// rejection. Exactly one of the three [`PrecheckOutcome`] kinds is
/// returned.
///
/// This function registers no nonce, changes no record, and refreshes
/// no idle clock: registration and the step-10 transition are the
/// caller's job (step 9, then `apply_accepted` /
/// `apply_terminal_rejection`).
///
/// Device-side Select (deviation-7 fix): the record's
/// `local_versions` is the responder list. A well-formed Proposal is
/// accepted with `SendSelect` either way — the intersection decides
/// the Select's content, realised in `apply_accepted`: `2` in the
/// intersection selects `2`, otherwise the device sends the lawful
/// explicit rejection `Select(0)` and the exchange ends in
/// `Rejected`. A non-empty but non-canonical local list is refused
/// here (`Shape`, state unchanged): no lawful Select or transcript
/// can be built from it (brief §(d.3)(i)). An empty local list is
/// "unconfigured" and models the responder list on the proposal
/// list, as before.
pub fn decide(
    record: &NegotiationStateRecord,
    msg: &NegotiationMessage,
    frame_nonce: u128,
    nonce_seen: bool,
    now_ms: u64,
    lease_expired: bool,
    idle_expired: bool,
) -> PrecheckOutcome {
    // The frame nonce itself is only carried for the contract: freshness
    // comes from the step-6 read-only result (`nonce_seen`). Referencing
    // it here keeps the parameter honest without changing the decision.
    let _frame_nonce = frame_nonce;

    // E-GEN-ID: session binding.
    if msg.session_id() != record.session_id {
        return PrecheckOutcome::RejectKeep {
            error: NegotiationError::SessionIdMismatch,
        };
    }
    // E-GEN-GEN (receipt): generation mismatch.
    if msg.generation() != record.generation {
        return PrecheckOutcome::RejectKeep {
            error: NegotiationError::GenerationMismatch,
        };
    }
    // E-PRE: lease / idle expiry aborts the exchange (terminal),
    // ahead of any retransmission budget.
    if lease_expired {
        return PrecheckOutcome::RejectTerminal {
            error: NegotiationError::LeaseExpired,
        };
    }
    if idle_expired {
        return PrecheckOutcome::RejectTerminal {
            error: NegotiationError::IdleExpired,
        };
    }
    // E-TIMEOUT: the wait deadline is checked before any message is
    // processed; a timer callback not having run yet changes nothing.
    if check_deadline(record, now_ms) {
        return PrecheckOutcome::RejectKeep {
            error: NegotiationError::Timeout,
        };
    }
    // U-06 (step 6): an already-seen frame nonce beats every semantic
    // error. The caller runs the `note_replay` model count.
    if nonce_seen {
        return PrecheckOutcome::RejectKeep {
            error: NegotiationError::Replay,
        };
    }
    // E-ROLE: subtype versus this end's role.
    if !role_accepts(record.role, msg.subtype()) {
        return PrecheckOutcome::RejectKeep {
            error: NegotiationError::Role,
        };
    }

    match (record.role, record.state) {
        (NegotiationRole::Controller, NegotiationState::Proposed) => {
            decide_controller_proposed(record, msg)
        }
        (NegotiationRole::Controller, NegotiationState::OpenPendingPeer) => {
            decide_controller_open_pending(record, msg)
        }
        (NegotiationRole::Controller, NegotiationState::Open) => {
            decide_controller_open(record, msg)
        }
        (NegotiationRole::Device, NegotiationState::Unnegotiated) => {
            decide_device_unnegotiated(record, msg)
        }
        (NegotiationRole::Device, NegotiationState::Selected) => {
            decide_device_selected(record, msg)
        }
        (NegotiationRole::Device, NegotiationState::Open) => decide_device_open(record, msg),
        // Unlisted (role, state, subtype) combinations: default
        // rejection, state unchanged. This covers the controller in
        // `Unnegotiated` receiving anything, either end in `Rejected`
        // receiving anything, and the controller in `Proposed` /
        // `OpenPendingPeer` receiving an out-of-place subtype.
        _ => PrecheckOutcome::RejectKeep {
            error: NegotiationError::DefaultRejection,
        },
    }
}

/// Controller in `Proposed` receiving a Select: E-DUP (exchange id),
/// then Select semantics. A lawful Select (version 2, transcript
/// verified) is ACCEPT + send Ack. A lawful explicit rejection
/// (`selected_version == 0`, `2` outside the intersection, rejection
/// transcript verified) is ACCEPT with no send — the exchange ends in
/// `Rejected`. Any semantic failure (including a forged explicit
/// rejection and a bad transcript) is REJECT_TERMINAL.
fn decide_controller_proposed(
    record: &NegotiationStateRecord,
    msg: &NegotiationMessage,
) -> PrecheckOutcome {
    let select = match msg {
        NegotiationMessage::Select(select) => select,
        _ => {
            return PrecheckOutcome::RejectKeep {
                error: NegotiationError::DefaultRejection,
            };
        }
    };
    if record.negotiation_request_id != Some(select.request_id) {
        return PrecheckOutcome::RejectKeep {
            error: NegotiationError::DuplicateContentChanged,
        };
    }
    if dup_content_changed(record, msg) {
        return PrecheckOutcome::RejectKeep {
            error: NegotiationError::DuplicateContentChanged,
        };
    }
    let proposal_versions = match accepted_proposal_versions(record) {
        Some(versions) => versions,
        None => {
            return PrecheckOutcome::RejectKeep {
                error: NegotiationError::Shape,
            };
        }
    };
    match select.selected_version {
        SELECTED_VERSION_V2 => {
            if !intersection_contains(&proposal_versions, &select.responder_versions, 2) {
                return PrecheckOutcome::RejectTerminal {
                    error: NegotiationError::SelectSemantics,
                };
            }
            match verify_transcript_hash(
                &select.transcript_hash,
                select.protocol_id,
                select.request_id,
                select.session_id,
                select.generation,
                &proposal_versions,
                &select.responder_versions,
                SELECTED_VERSION_V2,
            ) {
                Ok(true) => PrecheckOutcome::Accept {
                    action: NegotiationAction::SendAck,
                },
                _ => PrecheckOutcome::RejectTerminal {
                    error: NegotiationError::SelectSemantics,
                },
            }
        }
        SELECTED_VERSION_EXPLICIT_REJECT => {
            // A forged explicit rejection: version 2 IS in the
            // intersection, yet the responder claims no common version.
            if intersection_contains(&proposal_versions, &select.responder_versions, 2) {
                return PrecheckOutcome::RejectTerminal {
                    error: NegotiationError::SelectSemantics,
                };
            }
            match verify_transcript_hash(
                &select.transcript_hash,
                select.protocol_id,
                select.request_id,
                select.session_id,
                select.generation,
                &proposal_versions,
                &select.responder_versions,
                SELECTED_VERSION_EXPLICIT_REJECT,
            ) {
                Ok(true) => PrecheckOutcome::Accept {
                    action: NegotiationAction::TerminateExchange,
                },
                _ => PrecheckOutcome::RejectTerminal {
                    error: NegotiationError::SelectSemantics,
                },
            }
        }
        _ => PrecheckOutcome::RejectTerminal {
            error: NegotiationError::SelectSemantics,
        },
    }
}

/// Controller in `OpenPendingPeer`: a repeated Select for the same
/// exchange resends the same Ack within budget (or sends nothing when
/// the Ack budget is exhausted — the exchange stays alive, N-C9a); a
/// Select for another exchange, or with changed content, is E-DUP. A
/// lawful OpenConfirm (all five bindings hold) opens the channel; any
/// binding or transcript failure keeps `OpenPendingPeer` and never
/// triggers a resend.
fn decide_controller_open_pending(
    record: &NegotiationStateRecord,
    msg: &NegotiationMessage,
) -> PrecheckOutcome {
    match msg {
        NegotiationMessage::Select(select) => {
            if record.negotiation_request_id != Some(select.request_id) {
                return PrecheckOutcome::RejectKeep {
                    error: NegotiationError::DuplicateContentChanged,
                };
            }
            if dup_content_changed(record, msg) {
                return PrecheckOutcome::RejectKeep {
                    error: NegotiationError::DuplicateContentChanged,
                };
            }
            if record.sends[NegotiationSubtype::Ack.index()] < MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE {
                PrecheckOutcome::Accept {
                    action: NegotiationAction::ResendAck,
                }
            } else {
                PrecheckOutcome::Accept {
                    action: NegotiationAction::NoSend,
                }
            }
        }
        NegotiationMessage::OpenConfirm(confirm) => {
            if record.negotiation_request_id != Some(confirm.request_id)
                || confirm.selected_version != SELECTED_VERSION_V2
                || record.transcript_hash != Some(confirm.transcript_hash)
            {
                return PrecheckOutcome::RejectKeep {
                    error: NegotiationError::OpenConfirmSemantics,
                };
            }
            PrecheckOutcome::Accept {
                action: NegotiationAction::OpenChannel,
            }
        }
        _ => PrecheckOutcome::RejectKeep {
            error: NegotiationError::DefaultRejection,
        },
    }
}

/// Controller in `Open`: a repeated Select for the same exchange
/// resends the same Ack within budget (or nothing when exhausted); a
/// repeated OpenConfirm with a fresh frame nonce is idempotently
/// ignored after re-verification. Anything else is refused and never
/// reopens or closes the channel.
fn decide_controller_open(
    record: &NegotiationStateRecord,
    msg: &NegotiationMessage,
) -> PrecheckOutcome {
    match msg {
        NegotiationMessage::Select(select) => {
            if record.negotiation_request_id != Some(select.request_id) {
                return PrecheckOutcome::RejectKeep {
                    error: NegotiationError::DuplicateContentChanged,
                };
            }
            if dup_content_changed(record, msg) {
                return PrecheckOutcome::RejectKeep {
                    error: NegotiationError::DuplicateContentChanged,
                };
            }
            if record.sends[NegotiationSubtype::Ack.index()] < MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE {
                PrecheckOutcome::Accept {
                    action: NegotiationAction::ResendAck,
                }
            } else {
                PrecheckOutcome::Accept {
                    action: NegotiationAction::NoSend,
                }
            }
        }
        NegotiationMessage::OpenConfirm(confirm) => {
            if record.negotiation_request_id != Some(confirm.request_id)
                || confirm.selected_version != SELECTED_VERSION_V2
                || record.transcript_hash != Some(confirm.transcript_hash)
            {
                return PrecheckOutcome::RejectKeep {
                    error: NegotiationError::OpenConfirmSemantics,
                };
            }
            PrecheckOutcome::Accept {
                action: NegotiationAction::Ignore,
            }
        }
        _ => PrecheckOutcome::RejectKeep {
            error: NegotiationError::DefaultRejection,
        },
    }
}

/// Device in `Unnegotiated` receiving a Proposal: a well-formed
/// Proposal is accepted with `SendSelect`. Whether that Select
/// carries `2` or the lawful explicit rejection `0` is decided by
/// the proposal/local intersection in `apply_accepted` (see
/// `device_selected_version`); the verdict here is ACCEPT either
/// way, so no eighth `decide` parameter is needed. A non-empty but
/// non-canonical local list is refused (`Shape`) instead, and the
/// proposal versions are already validated by decoding, so there is
/// nothing further for this step to refuse.
fn decide_device_unnegotiated(
    record: &NegotiationStateRecord,
    msg: &NegotiationMessage,
) -> PrecheckOutcome {
    match msg {
        NegotiationMessage::Proposal(_) => {
            if !record.local_versions.is_empty() {
                if let Err(error) = validate_version_list(&record.local_versions) {
                    return PrecheckOutcome::RejectKeep { error };
                }
            }
            PrecheckOutcome::Accept {
                action: NegotiationAction::SendSelect,
            }
        }
        _ => PrecheckOutcome::RejectKeep {
            error: NegotiationError::DefaultRejection,
        },
    }
}

/// Device in `Selected`: a lawful Ack (same exchange, version 2,
/// transcript equal to the stored one) opens the channel and sends
/// OpenConfirm. An unlawful Ack never triggers a resend, never resets
/// `T_select_wait`, and never spends budget. A repeated Proposal for
/// the same exchange resends the same Select within budget (or nothing
/// when exhausted); a Proposal for another exchange, or with changed
/// content, is E-DUP.
fn decide_device_selected(
    record: &NegotiationStateRecord,
    msg: &NegotiationMessage,
) -> PrecheckOutcome {
    match msg {
        NegotiationMessage::Ack(ack) => {
            if record.negotiation_request_id != Some(ack.request_id)
                || ack.selected_version != SELECTED_VERSION_V2
                || record.transcript_hash != Some(ack.transcript_hash)
            {
                return PrecheckOutcome::RejectKeep {
                    error: NegotiationError::AckSemantics,
                };
            }
            PrecheckOutcome::Accept {
                action: NegotiationAction::SendOpenConfirm,
            }
        }
        NegotiationMessage::Proposal(_) => {
            if record.negotiation_request_id != Some(msg.request_id()) {
                return PrecheckOutcome::RejectKeep {
                    error: NegotiationError::DuplicateContentChanged,
                };
            }
            if dup_content_changed(record, msg) {
                return PrecheckOutcome::RejectKeep {
                    error: NegotiationError::DuplicateContentChanged,
                };
            }
            if record.sends[NegotiationSubtype::Select.index()] < MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE
            {
                PrecheckOutcome::Accept {
                    action: NegotiationAction::ResendSelect,
                }
            } else {
                PrecheckOutcome::Accept {
                    action: NegotiationAction::NoSend,
                }
            }
        }
        _ => PrecheckOutcome::RejectKeep {
            error: NegotiationError::DefaultRejection,
        },
    }
}

/// Device in `Open`: a lawful repeated Ack re-verifies and resends the
/// same OpenConfirm within budget (or nothing when exhausted); an
/// unlawful Ack is refused and never triggers a resend. A repeated
/// Proposal for the same exchange resends the same Select within
/// budget. Invalid post-open negotiation messages are ignored and
/// never close the open channel.
fn decide_device_open(
    record: &NegotiationStateRecord,
    msg: &NegotiationMessage,
) -> PrecheckOutcome {
    match msg {
        NegotiationMessage::Ack(ack) => {
            if record.negotiation_request_id != Some(ack.request_id)
                || ack.selected_version != SELECTED_VERSION_V2
                || record.transcript_hash != Some(ack.transcript_hash)
            {
                return PrecheckOutcome::RejectKeep {
                    error: NegotiationError::AckSemantics,
                };
            }
            if record.sends[NegotiationSubtype::OpenConfirm.index()]
                < MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE
            {
                PrecheckOutcome::Accept {
                    action: NegotiationAction::ResendOpenConfirm,
                }
            } else {
                PrecheckOutcome::Accept {
                    action: NegotiationAction::NoSend,
                }
            }
        }
        NegotiationMessage::Proposal(_) => {
            if record.negotiation_request_id != Some(msg.request_id()) {
                return PrecheckOutcome::RejectKeep {
                    error: NegotiationError::DuplicateContentChanged,
                };
            }
            if dup_content_changed(record, msg) {
                return PrecheckOutcome::RejectKeep {
                    error: NegotiationError::DuplicateContentChanged,
                };
            }
            if record.sends[NegotiationSubtype::Select.index()] < MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE
            {
                PrecheckOutcome::Accept {
                    action: NegotiationAction::ResendSelect,
                }
            } else {
                PrecheckOutcome::Accept {
                    action: NegotiationAction::NoSend,
                }
            }
        }
        _ => PrecheckOutcome::RejectKeep {
            error: NegotiationError::DefaultRejection,
        },
    }
}

// --- Stage B: isolated Session wiring types ---------------------------
// QFCORE-IMP-CODE-GATE-001-STAGE-B-REWORK-2: APPROVED (STAGE-B ISOLATED
// SESSION INTEGRATION / IMPLEMENTATION AUTHORIZED). The types below are
// the Session-facing contracts for the Stage B dispatcher
// (`Session::receive_negotiation_frame`), the router
// (`Session::route_file_control_frame`), the OPEN snapshot
// (`NegotiationOpenSnapshot`) and the timeout wrapper
// (`Session::negotiation_on_timeout`). They are pure data: they carry
// no I/O, and the dispatcher/router perform only synchronous in-memory
// work inside the caller's `&mut Session` borrow (the session lock);
// actual sends happen outside the lock (B-03 §3.2 C-4). The §6 wire
// text and the seven frozen parameters (A-1..A-7) are unchanged by
// this section.

/// Audit category for a negotiation error (the same mapping the Stage A
/// isolation driver uses). The dispatcher records exactly one audit
/// event per call, under the first matching category only.
pub fn error_category(error: &NegotiationError) -> &'static str {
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

/// One negotiation audit event (B-05 §2.6 S-10 observability). The
/// session keeps an append-only log of these; entries are stamped with
/// the session generation live when the event was recorded, so a later
/// generation cannot be confused with an earlier one. Category/reason
/// are the same short static strings the Stage A isolation driver
/// used; no event-name enum exists yet (B-05 §3.1 item 4: the name
/// set is OPEN), so tests assert on the (category, reason) pair,
/// never on a not-yet-defined enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegotiationAuditEvent {
    /// Session generation live when the event was recorded.
    pub generation: u64,
    /// Audit category (one of the `error_category` strings, or
    /// `"accept"` / `"replay"` / `"session"` / `"gate"` / `"route"`).
    pub category: &'static str,
    /// Short static reason (for example `"u-06-seen-frame-nonce"`).
    pub reason: &'static str,
}

/// An OPEN-channel admission snapshot (B-05 §2.6, S-01..S-10). Captured
/// by `Session::capture_open_snapshot` in the same session lock that
/// observed the channel OPEN, and verified by the router's OPEN gate
/// before any file frame is admitted. The snapshot is evidence, not
/// authority: verification always re-checks the live session (S-08),
/// so a snapshot can never admit a frame after the session closed,
/// re-authenticated, or let its lease/idle lapse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegotiationOpenSnapshot {
    /// Session the snapshot was captured for (S-01).
    pub session_id: [u8; 16],
    /// Generation the snapshot was captured for (S-02, S-06).
    pub generation: u64,
    /// Exchange that opened the channel (S-03).
    pub request_id: u128,
    /// Selected version; must be `SELECTED_VERSION_V2` (S-03).
    pub selected_version: u16,
    /// Whether the channel was OPEN at capture time.
    pub open: bool,
    /// Monotonic ms at capture time (S-04 anchor). Expiry itself is
    /// judged from the live lease/idle at verification time, never by
    /// comparing this value to a wall clock.
    pub captured_at_ms: u64,
}

/// Outcome of one `Session::receive_negotiation_frame` call (design §8
/// three precheck kinds, plus the dispatcher-level dispositions).
/// Exactly one variant is produced per call; there is no fourth kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiationDispatchOutcome {
    /// ACCEPT: the frame was accepted, the nonce was committed (step
    /// 9) and the record transitioned (step 10). `sends` lists, in
    /// order, the subtypes the caller must now transmit (each with a
    /// FRESH outer frame nonce; the shared send budget was already
    /// consumed); empty when the action sends nothing (`OpenChannel` /
    /// `Ignore` / `TerminateExchange`).
    Accept { sends: Vec<NegotiationSubtype> },
    /// ACCEPT with `NoSend` (validate-only, B-05): a budget-exhausted
    /// lawful repeat. The step-9 nonce submission DID run (final
    /// check, registration, idle refresh — STGB-ACC-01), but no
    /// state changed and no send is required. The exchange stays
    /// alive on that ground alone.
    AcceptValidateOnly,
    /// REJECT_KEEP: unlawful message, state unchanged; no nonce, no
    /// idle refresh.
    RejectKeep { error: NegotiationError },
    /// REJECT_TERMINAL: unlawful message, the record moved to
    /// `Rejected` in the same call; no nonce, no idle refresh.
    RejectTerminal { error: NegotiationError },
    /// U-06: the frame nonce was already seen. The replay was counted
    /// exactly once (`note_replay`); the session may have closed at
    /// the cumulative threshold. No nonce, no state transition.
    Replay,
    /// The session was already Closed when the frame arrived.
    SessionClosed,
}

impl NegotiationDispatchOutcome {
    /// Wire code for this outcome (`ACCEPT` for both accept kinds;
    /// the error's wire code for rejections; `NONCE_REPLAY` for a
    /// replay; `SESSION_EXPIRED` for an already-closed session).
    pub fn wire_code(&self) -> &'static str {
        match self {
            Self::Accept { .. } | Self::AcceptValidateOnly => "ACCEPT",
            Self::RejectKeep { error } | Self::RejectTerminal { error } => error.wire_code(),
            // U-06: the input-rejection wire code, not the generic
            // `NegotiationError::Replay` mapping (which is
            // POLICY_DENIED).
            Self::Replay => "NONCE_REPLAY",
            Self::SessionClosed => "SESSION_EXPIRED",
        }
    }
}

/// Immutable, fully-bound send intent (contract §2): one canonical
/// negotiation body plus every binding fact the bridge needs to
/// deliver it. Constructed only by `Session` methods
/// (`begin_controller_negotiation`, `negotiation_send_intent`); the
/// bridge treats it as read-only. Fields are private so the bridge
/// cannot rewrite the body or the binding facts; `Clone` lets the
/// bridge clone one intent for repeated delivery attempts (cloning
/// never changes the bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiationSendIntent {
    exchange_id: u128, // == body request_id == record.negotiation_request_id
    session_id: [u8; 16],
    generation: u64,
    subtype: NegotiationSubtype,
    body: Vec<u8>, // canonical negotiation body WITHOUT the kind byte
}

impl NegotiationSendIntent {
    /// Build an intent. Crate-private: only `Session` methods may
    /// construct one, so an intent always comes from a live record
    /// inside one `&mut self` call (contract §2.2).
    pub(crate) fn new(
        exchange_id: u128,
        session_id: [u8; 16],
        generation: u64,
        subtype: NegotiationSubtype,
        body: Vec<u8>,
    ) -> Self {
        Self {
            exchange_id,
            session_id,
            generation,
            subtype,
            body,
        }
    }

    /// Exchange identifier: the body `request_id` this intent is bound to.
    pub fn exchange_id(&self) -> u128 {
        self.exchange_id
    }

    /// Session this intent belongs to.
    pub fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    /// Generation this intent was produced in.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Subtype of the bound body.
    pub fn subtype(&self) -> NegotiationSubtype {
        self.subtype
    }

    /// Canonical negotiation body (kind byte excluded).
    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

/// Outcome of one `Session::negotiation_on_timeout` call (M-04a-TIMER).
/// (`NegotiationAction` is not `Copy`, so this enum is not either.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiationTimeoutOutcome {
    /// No exchange is waiting (no record, or the record is
    /// `Unnegotiated` / `Rejected` / already `Open`): nothing to
    /// resend, nothing changed.
    NoPendingExchange,
    /// The waiting exchange still has resend budget: the caller must
    /// transmit the action's message with a FRESH outer frame nonce.
    /// The budget was consumed and the wait deadline restarted
    /// (`now + 2,000 ms`, A-5) inside this call.
    Resend(NegotiationAction),
    /// The lease expired: the negotiation moved to `Rejected` and the
    /// session closed (M-04b).
    LeaseExpired,
    /// The idle timeout expired: the negotiation moved to `Rejected`
    /// and the session closed (M-04c).
    IdleExpired,
}

/// Outcome of one `Session::route_file_control_frame` call (design
/// §4.1). The router is the single production entry for file-control
/// frames (scheme W, W-1): every production file frame must pass
/// through it, and the OPEN gate runs inside it before any file path.
/// The router itself calls the existing file path
/// (`FileTransferAdapter::receive_wire_frame`); the caller never
/// touches it directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileControlRoute {
    /// kind `0x09`: the frame was dispatched to the negotiation
    /// dispatcher; the outcome is attached. No file path was touched.
    Negotiated(NegotiationDispatchOutcome),
    /// kind `0x01`–`0x08`: the OPEN gate passed and the existing file
    /// path accepted the frame. Carries the adapter's outcome.
    FileAccepted(FileReceiveOutcome),
    /// Rejected at the router. `code` is the wire code
    /// (`POLICY_DENIED` / `SESSION_EXPIRED` / `LEASE_EXPIRED` /
    /// `MALFORMED_FRAME` / `FRAME_TOO_LARGE`); `closed` says whether
    /// this call closed the session. No nonce was consumed and no
    /// file side effect happened.
    Rejected { code: &'static str, closed: bool },
    /// Decoded, but not a file-business Control frame (design §6.3):
    /// a local routing error, not a wire error. The session was not
    /// closed, no nonce was consumed, no negotiation state changed.
    NotAFileFrame,
}

/// The subtype an ACCEPT action requires the caller to send, if any.
/// `OpenChannel` / `Ignore` / `TerminateExchange` / `NoSend` send
/// nothing; every other action sends exactly one subtype (direct
/// sends and resends alike; `ResendSame { subtype }` spells the
/// subtype out).
pub fn action_send_subtype(action: &NegotiationAction) -> Option<NegotiationSubtype> {
    match action {
        NegotiationAction::SendSelect | NegotiationAction::ResendSelect => {
            Some(NegotiationSubtype::Select)
        }
        NegotiationAction::SendAck | NegotiationAction::ResendAck => Some(NegotiationSubtype::Ack),
        NegotiationAction::SendOpenConfirm | NegotiationAction::ResendOpenConfirm => {
            Some(NegotiationSubtype::OpenConfirm)
        }
        NegotiationAction::ResendProposal => Some(NegotiationSubtype::Proposal),
        NegotiationAction::ResendSame { subtype } => Some(*subtype),
        NegotiationAction::OpenChannel
        | NegotiationAction::Ignore
        | NegotiationAction::TerminateExchange
        | NegotiationAction::NoSend => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION_ID: [u8; 16] = [7u8; 16];
    const GENERATION: u64 = 1;
    const EXCHANGE: u128 = 0xA1B2_C3D4_E5F6_0718_192A_3B4C_5D6E_7F80;

    fn proposal_msg() -> NegotiationMessage {
        let body = encode_proposal(EXCHANGE, SESSION_ID, GENERATION, &[1, 2]).unwrap();
        decode_negotiation_body(NEGOTIATION_KIND, &body).unwrap()
    }

    fn proposal_body() -> Vec<u8> {
        encode_proposal(EXCHANGE, SESSION_ID, GENERATION, &[1, 2]).unwrap()
    }

    fn select_hash(responder_versions: &[u16], selected: u16) -> [u8; 32] {
        compute_transcript_hash(
            PROTOCOL_ID,
            EXCHANGE,
            SESSION_ID,
            GENERATION,
            &[1, 2],
            responder_versions,
            selected,
        )
        .unwrap()
    }

    fn select_msg(responder_versions: &[u16], selected: u16) -> NegotiationMessage {
        let hash = select_hash(responder_versions, selected);
        let body = encode_select(
            EXCHANGE,
            SESSION_ID,
            GENERATION,
            selected,
            responder_versions,
            hash,
        )
        .unwrap();
        decode_negotiation_body(NEGOTIATION_KIND, &body).unwrap()
    }

    fn open_confirm_msg() -> NegotiationMessage {
        let hash = select_hash(&[1, 2], SELECTED_VERSION_V2);
        let body = encode_open_confirm(EXCHANGE, SESSION_ID, GENERATION, 2, hash).unwrap();
        decode_negotiation_body(NEGOTIATION_KIND, &body).unwrap()
    }

    fn controller_proposed() -> NegotiationStateRecord {
        let mut record =
            NegotiationStateRecord::new(SESSION_ID, GENERATION, NegotiationRole::Controller);
        let NegotiationMessage::Proposal(proposal) = proposal_msg() else {
            unreachable!()
        };
        apply_proposal_sent(&mut record, &proposal, 0);
        record
    }

    fn decide_now(
        record: &NegotiationStateRecord,
        msg: &NegotiationMessage,
        frame_nonce: u128,
        now_ms: u64,
    ) -> PrecheckOutcome {
        decide(record, msg, frame_nonce, false, now_ms, false, false)
    }

    #[test]
    fn codec_round_trip_and_77_78_trap() {
        let proposal = proposal_body();
        assert_eq!(proposal.len(), 48);
        assert!(matches!(
            decode_negotiation_body(NEGOTIATION_KIND, &proposal).unwrap(),
            NegotiationMessage::Proposal(_)
        ));
        // Ack body is exactly 77; parameters (body + kind) is 78.
        let hash = select_hash(&[1, 2], 2);
        let ack = encode_ack(EXCHANGE, SESSION_ID, GENERATION, 2, hash).unwrap();
        assert_eq!(ack.len(), ACK_BODY_LEN);
        assert_eq!(ack.len() + 1, ACK_PARAMETERS_LEN);
        assert!(matches!(
            decode_negotiation_body(NEGOTIATION_KIND, &ack).unwrap(),
            NegotiationMessage::Ack(_)
        ));
        // 76 / 78 byte Ack bodies are shape errors, never accepted
        // by ignoring trailing bytes.
        assert!(decode_negotiation_body(NEGOTIATION_KIND, &ack[..76]).is_err());
        let mut long = ack.clone();
        long.push(0);
        assert!(decode_negotiation_body(NEGOTIATION_KIND, &long).is_err());
        // Ack carrying selected_version 0 is never encodable.
        assert!(encode_ack(EXCHANGE, SESSION_ID, GENERATION, 0, hash).is_err());
        // Wrong kind and over-long bodies are refused.
        assert!(decode_negotiation_body(0x01, &proposal).is_err());
        assert!(decode_negotiation_body(NEGOTIATION_KIND, &vec![0u8; 257]).is_err());
    }

    #[test]
    fn version_list_validation() {
        assert!(validate_version_list(&[1, 2]).is_ok());
        assert!(validate_version_list(&[2]).is_ok());
        assert!(validate_version_list(&[]).is_err());
        assert!(validate_version_list(&[1, 2, 3]).is_err());
        assert!(validate_version_list(&[2, 1]).is_err());
        assert!(validate_version_list(&[1, 1]).is_err());
        assert!(validate_version_list(&[1, 2, 3, 4, 5, 6, 7, 8, 9]).is_err());
    }

    #[test]
    fn transcript_outcome_derivation_and_verify() {
        let accept = select_hash(&[1, 2], 2);
        let reject = select_hash(&[1], 0);
        assert_ne!(accept, reject);
        assert!(verify_transcript_hash(
            &accept,
            PROTOCOL_ID,
            EXCHANGE,
            SESSION_ID,
            GENERATION,
            &[1, 2],
            &[1, 2],
            2
        )
        .unwrap());
        assert!(!verify_transcript_hash(
            &accept,
            PROTOCOL_ID,
            EXCHANGE,
            SESSION_ID,
            GENERATION,
            &[1, 2],
            &[1, 2],
            0
        )
        .unwrap());
        assert!(compute_transcript_hash(
            PROTOCOL_ID,
            EXCHANGE,
            SESSION_ID,
            GENERATION,
            &[1, 2],
            &[1, 2],
            1
        )
        .is_err());
    }

    #[test]
    fn happy_path_controller_opens() {
        let mut record = controller_proposed();
        assert_eq!(record.state, NegotiationState::Proposed);
        let outcome = decide_now(&record, &select_msg(&[1, 2], 2), 0x11, 100);
        assert_eq!(
            outcome,
            PrecheckOutcome::Accept {
                action: NegotiationAction::SendAck,
            }
        );
        apply_accepted(&mut record, &select_msg(&[1, 2], 2), &outcome, 100);
        assert_eq!(record.state, NegotiationState::OpenPendingPeer);
        assert_eq!(record.sends[NegotiationSubtype::Ack.index()], 1);
        assert_eq!(record.deadline_ms, Some(2100));
        let outcome = decide_now(&record, &open_confirm_msg(), 0x12, 200);
        assert_eq!(
            outcome,
            PrecheckOutcome::Accept {
                action: NegotiationAction::OpenChannel,
            }
        );
        apply_accepted(&mut record, &open_confirm_msg(), &outcome, 200);
        assert!(is_open(&record));
    }

    #[test]
    fn happy_path_device_opens() {
        let mut record =
            NegotiationStateRecord::new(SESSION_ID, GENERATION, NegotiationRole::Device);
        let outcome = decide_now(&record, &proposal_msg(), 0x21, 0);
        assert_eq!(
            outcome,
            PrecheckOutcome::Accept {
                action: NegotiationAction::SendSelect,
            }
        );
        apply_accepted(&mut record, &proposal_msg(), &outcome, 0);
        assert_eq!(record.state, NegotiationState::Selected);
        assert_eq!(record.selected_version, Some(2));
        assert_eq!(
            record.transcript_hash,
            Some(select_hash(&[1, 2], 2)),
            "device transcript is modelled on the proposal list"
        );
        let hash = select_hash(&[1, 2], 2);
        let ack_body = encode_ack(EXCHANGE, SESSION_ID, GENERATION, 2, hash).unwrap();
        let ack = decode_negotiation_body(NEGOTIATION_KIND, &ack_body).unwrap();
        let outcome = decide_now(&record, &ack, 0x22, 10);
        assert_eq!(
            outcome,
            PrecheckOutcome::Accept {
                action: NegotiationAction::SendOpenConfirm,
            }
        );
        apply_accepted(&mut record, &ack, &outcome, 10);
        assert!(is_open(&record));
    }

    #[test]
    fn legal_explicit_reject_terminates_exchange() {
        let mut record = controller_proposed();
        let select = select_msg(&[1], 0);
        let outcome = decide_now(&record, &select, 0x31, 100);
        assert_eq!(
            outcome,
            PrecheckOutcome::Accept {
                action: NegotiationAction::TerminateExchange,
            }
        );
        apply_accepted(&mut record, &select, &outcome, 100);
        assert_eq!(record.state, NegotiationState::Rejected);
        assert_eq!(record.selected_version, Some(0));
        assert!(!is_open(&record));
    }

    #[test]
    fn forged_explicit_reject_is_terminal() {
        let record = controller_proposed();
        let outcome = decide_now(&record, &select_msg(&[1, 2], 0), 0x32, 100);
        assert_eq!(
            outcome,
            PrecheckOutcome::RejectTerminal {
                error: NegotiationError::SelectSemantics,
            }
        );
    }

    #[test]
    fn select_version_not_in_intersection_is_terminal() {
        let record = controller_proposed();
        let outcome = decide_now(&record, &select_msg(&[1], 2), 0x33, 100);
        assert_eq!(
            outcome,
            PrecheckOutcome::RejectTerminal {
                error: NegotiationError::SelectSemantics,
            }
        );
    }

    #[test]
    fn idempotent_open_confirm_in_open_state_is_ignored_with_commit() {
        let mut record = controller_proposed();
        let select = select_msg(&[1, 2], 2);
        let outcome = decide_now(&record, &select, 0x41, 100);
        apply_accepted(&mut record, &select, &outcome, 100);
        let confirm = open_confirm_msg();
        let outcome = decide_now(&record, &confirm, 0x42, 200);
        apply_accepted(&mut record, &confirm, &outcome, 200);
        assert!(is_open(&record));
        // Same content, fresh frame nonce, already Open.
        let outcome = decide_now(&record, &open_confirm_msg(), 0x43, 300);
        assert_eq!(
            outcome,
            PrecheckOutcome::Accept {
                action: NegotiationAction::Ignore,
            }
        );
    }

    #[test]
    fn budget_exhausted_repeat_is_validate_only() {
        let mut record = controller_proposed();
        let select = select_msg(&[1, 2], 2);
        let outcome = decide_now(&record, &select, 0x51, 100);
        apply_accepted(&mut record, &select, &outcome, 100);
        assert_eq!(record.state, NegotiationState::OpenPendingPeer);
        record.sends[NegotiationSubtype::Ack.index()] = MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE;
        let outcome = decide_now(&record, &select_msg(&[1, 2], 2), 0x52, 200);
        assert_eq!(
            outcome,
            PrecheckOutcome::Accept {
                action: NegotiationAction::NoSend,
            }
        );
        assert_eq!(record.state, NegotiationState::OpenPendingPeer);
    }

    #[test]
    fn deadline_boundary_is_now_ge_deadline() {
        let record = controller_proposed();
        assert!(!check_deadline(&record, 1999));
        assert!(check_deadline(&record, 2000));
        let outcome = decide_now(&record, &select_msg(&[1, 2], 2), 0x61, 2000);
        assert_eq!(
            outcome,
            PrecheckOutcome::RejectKeep {
                error: NegotiationError::Timeout,
            }
        );
    }

    #[test]
    fn replay_beats_semantic_error() {
        let record = controller_proposed();
        // Same bad-transcript Select, but the frame nonce is seen.
        let hash = [0x5Au8; 32];
        let body = encode_select(EXCHANGE, SESSION_ID, GENERATION, 2, &[1, 2], hash).unwrap();
        let msg = decode_negotiation_body(NEGOTIATION_KIND, &body).unwrap();
        let outcome = decide(&record, &msg, 0x71, true, 100, false, false);
        assert_eq!(
            outcome,
            PrecheckOutcome::RejectKeep {
                error: NegotiationError::Replay,
            }
        );
    }

    #[test]
    fn dup_content_change_is_rejected() {
        let mut record = controller_proposed();
        let select = select_msg(&[1, 2], 2);
        let outcome = decide_now(&record, &select, 0x81, 100);
        apply_accepted(&mut record, &select, &outcome, 100);
        // Same exchange, changed content (responder list [1]
        // instead of [1, 2], transcript matching the new content).
        let changed = select_msg(&[1], 2);
        let outcome = decide_now(&record, &changed, 0x82, 200);
        assert_eq!(
            outcome,
            PrecheckOutcome::RejectKeep {
                error: NegotiationError::DuplicateContentChanged,
            }
        );
    }

    #[test]
    fn on_timeout_resends_then_rejects_and_lease_wins() {
        let mut record = controller_proposed();
        let action = on_timeout(&mut record, 2000, false, false).unwrap();
        assert_eq!(action, NegotiationAction::ResendProposal);
        assert_eq!(record.sends[NegotiationSubtype::Proposal.index()], 2);
        assert_eq!(record.deadline_ms, Some(4000));
        let action = on_timeout(&mut record, 4000, false, false).unwrap();
        assert_eq!(action, NegotiationAction::ResendProposal);
        assert!(on_timeout(&mut record, 6000, false, false).is_none());
        assert_eq!(record.state, NegotiationState::Rejected);

        let mut record = controller_proposed();
        assert!(on_timeout(&mut record, 2000, true, false).is_none());
        assert_eq!(record.state, NegotiationState::Rejected);
    }

    #[test]
    fn isolated_nonce_set_retention_and_close_threshold() {
        let mut set = IsolatedNonceSet::new();
        assert!(!set.contains(0x91, 0));
        set.commit(0x91, 0).unwrap();
        assert!(
            set.contains(0x91, 300_000),
            "still in window at exactly 300 s"
        );
        assert!(!set.contains(0x91, 300_001));
        assert!(set.commit(0x91, 100).is_err());
        assert!(!set.note_replay());
        assert!(!set.note_replay());
        assert!(set.note_replay(), "third cumulative replay closes");
        assert!(set.should_close());
        set.reset_for_generation();
        assert!(!set.contains(0x91, 200));
        assert!(!set.should_close());
    }

    #[test]
    fn test_clock_only_moves_forward() {
        let mut clock = TestClock::new();
        clock.advance(2000);
        assert_eq!(clock.now_ms, 2000);
        clock.advance(u64::MAX);
        assert_eq!(clock.now_ms, u64::MAX);
    }
}

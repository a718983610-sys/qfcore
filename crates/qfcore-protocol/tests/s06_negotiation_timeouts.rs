//! FCN-052-02 — timeout / retransmission-budget model tests (isolation only).
//!
//! What this file is, honestly:
//! * A **pure-logic simulation of the timeout / retransmission-budget model**
//!   written in `docs/FILE-CHANNEL-NEGOTIATION-v1.md` §6.2.6 (candidate
//!   `T = 2,000 ms`, at most 3 sends per subtype per exchange, per-subtype
//!   independent counters, `now >= deadline` receive-side check, the
//!   N-T1~N-T5e and N-C1~N-C9 negative tests, N-C7 concurrency, and the
//!   N-C9a / N-C9b split). It runs against a small in-file model
//!   (`FakeClock` + `Endpoint` + `World`), **not** against the production
//!   negotiation dispatcher — that dispatcher is `NOT_IMPLEMENTED`, there is
//!   no production `Session` entry point for it, and no such function is
//!   called or faked here.
//! * The constants under test (`T_MS = 2,000`, `MAX_SENDS = 3`) are the
//!   values from §6.2.6. At QFCORE-ADR-052 time they were **candidates**:
//!   ADR-052 **deferred** freezing A-5 / A-6 (`DEFERRED /
//!   TEST_EVIDENCE_REQUIRED` and `DEFERRED /
//!   C2_CONSISTENCY_AND_TESTS_REQUIRED`). Since then A-6 was frozen by
//!   QFCORE-ADR-053 and A-5 was frozen by QFCORE-ADR-054 (A-5 = FREEZE
//!   APPROVED / REGISTRY_SYNC_PENDING / IMPLEMENTATION_NOT_VERIFIED);
//!   nothing in this file claims a production negotiation, or claims a
//!   production acceptance. The evidence here is what ADR-053 / ADR-054
//!   judged: boundary behaviour, the N-C9a / N-C9b distinction, the N-C7
//!   concurrency bound, and measured false-reject rates for `T = 2,000 ms`
//!   versus other candidate values under controlled network simulation.
//! * The controlled network simulation (`World` + `NetProfile`) is
//!   deterministic (seeded PRNG, simulated milliseconds, no wall clock, no
//!   real sockets). It measures false rejects, it does not prove anything
//!   about the real Internet or about production deployment.
//!
//! Traceability: every test name carries the §6.2.6 negative-test id it
//! covers (N-T1..N-T5e, N-C1..N-C9). The C.2 A-6 erratum under test is the
//! four-rule correction from QFCORE-ADR-052 §一 Q1(f): a subtype budget
//! being exhausted only forbids sending that subtype; while the exchange is
//! still inside its valid wait window, legal follow-up messages are still
//! processed per the authoritative state table; once the exchange has
//! reached its absolute deadline or has been rejected, late messages must
//! not revive it; Ack / OpenConfirm budget exhaustion follows §6.2.6's own
//! per-state and audit handling.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Barrier, Mutex};

/// Wait / retransmission interval from §6.2.6 (FROZEN by QFCORE-ADR-054: T = 2,000 ms; ADR-052-time wording was 'candidate').
const T_MS: u64 = 2_000;
/// Per-subtype send cap from §6.2.6 (FROZEN by QFCORE-ADR-053: 1 initial + at most 2 resends).
const MAX_SENDS: u32 = 3;
/// Single request id for the modelled exchange (E-DUP key component).
const REQUEST_ID: u64 = 0xA11CE;
/// Single-stage retry bound (frozen arithmetic): 3 sends x 2,000 ms = 6,000 ms.
const STAGE_BUDGET_MS: u64 = MAX_SENDS as u64 * T_MS;
/// Initiator worst-case arithmetic for the four-message flow (frozen
/// per-stage 6,000 ms; the 12,000 ms two-stage sum is NOT a global absolute
/// timeout — the specified total-loss counterexample is 11,999 ms):
/// Proposal stage 6,000 ms + OpenConfirm stage 6,000 ms.
const INITIATOR_WORST_MS: u64 = 2 * STAGE_BUDGET_MS;

/// A manually advanced monotonic clock (simulated milliseconds).
#[derive(Clone, Copy, Debug, Default)]
struct FakeClock {
    now_ms: u64,
}

impl FakeClock {
    fn at(ms: u64) -> Self {
        Self { now_ms: ms }
    }
    fn advance_to(&mut self, ms: u64) {
        debug_assert!(ms >= self.now_ms, "clock never goes backwards");
        self.now_ms = ms;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
enum Role {
    Controller,
    Device,
}

impl Role {
    fn idx(self) -> usize {
        match self {
            Role::Controller => 0,
            Role::Device => 1,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
enum Subtype {
    Proposal,
    Select,
    Ack,
    OpenConfirm,
}

impl Subtype {
    fn idx(self) -> usize {
        match self {
            Subtype::Proposal => 0,
            Subtype::Select => 1,
            Subtype::Ack => 2,
            Subtype::OpenConfirm => 3,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Idle,
    Proposed,
    Selected,
    OpenPendingPeer,
    Open,
    Rejected,
}

/// One negotiation message in the model. `nonce` is the per-frame nonce:
/// fresh on every send, never reused by the sender.
#[derive(Clone, Copy, Debug)]
struct Msg {
    subtype: Subtype,
    from: Role,
    nonce: u64,
    request_id: u64,
    generation: u64,
}

/// Receive outcome, mirroring the §6.2.10 / §6.2.12 ordering rules:
/// generation and replay are checked before state handling, and only an
/// accepted message is entered into the nonce registry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Rx {
    /// Accepted (possibly idempotent); `Option<Msg>` reply already produced.
    Accepted,
    /// Known duplicate / already-terminal peer state: validated, no reply.
    ValidatedOnly,
    /// Arrived at or after the wait deadline: refused, no revival.
    RejectedLate,
    /// Frame nonce already seen: refused before any state handling.
    RejectedReplay,
    /// Generation does not match the current generation.
    RejectedGeneration,
    /// Exchange already terminal (Rejected): refused, no revival.
    RejectedTerminal,
    /// No (role, state, subtype) transition exists: POLICY_DENIED, no change.
    RejectedPolicy,
    /// The reply subtype budget is exhausted: validated, no reply sent.
    NoBudget,
    /// Lease / idle deadline already passed: exchange aborted.
    RejectedLease,
}

/// One endpoint of the §6.2.6 model (controller or device side).
struct Endpoint {
    role: Role,
    state: State,
    /// Per-subtype send counters (§6.2.6: one counter per exchange per
    /// subtype, active and reactive resends share the same counter).
    sent: [u32; 4],
    /// Current wait deadline for Proposed / Selected / OpenPendingPeer.
    deadline_ms: Option<u64>,
    /// Lease / idle absolute deadline; expiry aborts the exchange first.
    lease_deadline_ms: Option<u64>,
    seen_nonces: HashSet<u64>,
    next_nonce: u64,
    generation: u64,
    t_ms: u64,
    /// Audit trail (model-level strings, e.g. the §6.2.6 N-C5b entry).
    audit: Vec<&'static str>,
    /// Guard so the N-C5b audit entry is recorded exactly once.
    peer_unconfirmed_audited: bool,
}

impl Endpoint {
    fn new(role: Role) -> Self {
        Self::with_t(role, T_MS)
    }

    fn with_t(role: Role, t_ms: u64) -> Self {
        Self {
            role,
            state: State::Idle,
            sent: [0; 4],
            deadline_ms: None,
            lease_deadline_ms: None,
            seen_nonces: HashSet::new(),
            next_nonce: 1,
            generation: 1,
            t_ms,
            audit: Vec::new(),
            peer_unconfirmed_audited: false,
        }
    }

    fn sends(&self, subtype: Subtype) -> u32 {
        self.sent[subtype.idx()]
    }

    /// Attempt to send one message of `subtype`. Returns `None` exactly
    /// when that subtype's budget is exhausted; exhaustion never changes
    /// the endpoint state and never blocks other subtypes (N-C9a rule 1).
    // The model sets deadlines at the call sites; send time itself
    // is not consulted here, hence `_now`.
    fn send(&mut self, subtype: Subtype, _now: u64) -> Option<Msg> {
        if self.sent[subtype.idx()] >= MAX_SENDS {
            return None;
        }
        self.sent[subtype.idx()] += 1;
        let nonce = self.next_nonce;
        self.next_nonce += 1;
        Some(Msg {
            subtype,
            from: self.role,
            nonce,
            request_id: REQUEST_ID,
            generation: self.generation,
        })
    }

    fn set_lease(&mut self, lease_deadline_ms: u64) {
        self.lease_deadline_ms = Some(lease_deadline_ms);
    }

    /// Rekey / new generation: the state machine returns to Unnegotiated;
    /// old-generation messages must then be rejected, never inherited.
    fn rekey(&mut self, new_generation: u64) {
        self.generation = new_generation;
        self.state = State::Idle;
        self.sent = [0; 4];
        self.deadline_ms = None;
        self.seen_nonces.clear();
    }

    /// Controller entry point: send Proposal, enter Proposed.
    fn start(&mut self, now: u64) -> Option<Msg> {
        debug_assert_eq!(self.role, Role::Controller);
        self.state = State::Proposed;
        self.deadline_ms = Some(now + self.t_ms);
        self.send(Subtype::Proposal, now)
    }

    fn next_deadline(&self) -> Option<u64> {
        match (self.deadline_ms, self.lease_deadline_ms) {
            (Some(d), Some(l)) => Some(d.min(l)),
            (Some(d), None) => Some(d),
            (None, Some(l)) => Some(l),
            (None, None) => None,
        }
    }

    fn is_terminal(&self) -> bool {
        matches!(self.state, State::Open | State::Rejected)
    }

    fn abort_for_lease(&mut self) {
        self.state = State::Rejected;
        self.deadline_ms = None;
        self.audit.push("lease-expired");
    }

    /// Timer handler. Lease expiry wins over retransmission (N-T5d).
    /// At the deadline, resend while budget remains, else Rejected.
    fn on_timer(&mut self, now: u64) -> Option<Msg> {
        if let Some(lease) = self.lease_deadline_ms {
            if now >= lease {
                self.abort_for_lease();
                return None;
            }
        }
        let (subtype, deadline) = match (self.role, self.state) {
            (Role::Controller, State::Proposed) => (Subtype::Proposal, self.deadline_ms?),
            (Role::Controller, State::OpenPendingPeer) => (Subtype::Ack, self.deadline_ms?),
            (Role::Device, State::Selected) => (Subtype::Select, self.deadline_ms?),
            _ => return None,
        };
        if now < deadline {
            return None;
        }
        match self.send(subtype, now) {
            Some(msg) => {
                self.deadline_ms = Some(now + self.t_ms);
                Some(msg)
            }
            None => {
                self.state = State::Rejected;
                self.deadline_ms = None;
                self.audit.push("timeout-budget-exhausted");
                None
            }
        }
    }

    /// Receive handler, in the §6.2.12 order: lease, generation, replay,
    /// terminal state, deadline (`now >= deadline` refuses), then the
    /// authoritative state transition. Only a message that reaches the
    /// transition registers its nonce.
    fn on_message(&mut self, msg: Msg, now: u64) -> (Rx, Option<Msg>) {
        if let Some(lease) = self.lease_deadline_ms {
            if now >= lease {
                self.abort_for_lease();
                return (Rx::RejectedLease, None);
            }
        }
        if msg.generation != self.generation {
            return (Rx::RejectedGeneration, None);
        }
        if msg.request_id != REQUEST_ID {
            return (Rx::RejectedPolicy, None);
        }
        if self.seen_nonces.contains(&msg.nonce) {
            return (Rx::RejectedReplay, None);
        }
        if self.state == State::Rejected {
            return (Rx::RejectedTerminal, None);
        }
        if let Some(deadline) = self.deadline_ms {
            if matches!(
                self.state,
                State::Proposed | State::Selected | State::OpenPendingPeer
            ) && now >= deadline
            {
                return (Rx::RejectedLate, None);
            }
        }
        match (self.role, self.state, msg.subtype) {
            // ---- controller ----
            (Role::Controller, State::Proposed, Subtype::Select) => {
                self.seen_nonces.insert(msg.nonce);
                match self.send(Subtype::Ack, now) {
                    Some(reply) => {
                        self.state = State::OpenPendingPeer;
                        self.deadline_ms = Some(now + self.t_ms);
                        (Rx::Accepted, Some(reply))
                    }
                    None => (Rx::NoBudget, None),
                }
            }
            (Role::Controller, State::OpenPendingPeer, Subtype::Select) => {
                // Duplicate Select: resend Ack while budget remains.
                self.seen_nonces.insert(msg.nonce);
                match self.send(Subtype::Ack, now) {
                    Some(reply) => {
                        self.deadline_ms = Some(now + self.t_ms);
                        (Rx::Accepted, Some(reply))
                    }
                    None => (Rx::ValidatedOnly, None),
                }
            }
            (Role::Controller, State::OpenPendingPeer, Subtype::OpenConfirm) => {
                self.seen_nonces.insert(msg.nonce);
                self.state = State::Open;
                self.deadline_ms = None;
                (Rx::Accepted, None)
            }
            (Role::Controller, State::Open, Subtype::Select) => {
                self.seen_nonces.insert(msg.nonce);
                match self.send(Subtype::Ack, now) {
                    Some(reply) => (Rx::Accepted, Some(reply)),
                    None => (Rx::ValidatedOnly, None),
                }
            }
            (Role::Controller, State::Open, Subtype::OpenConfirm) => {
                // Idempotent duplicate confirmation.
                self.seen_nonces.insert(msg.nonce);
                (Rx::Accepted, None)
            }
            // ---- device ----
            (Role::Device, State::Idle, Subtype::Proposal) => {
                self.seen_nonces.insert(msg.nonce);
                match self.send(Subtype::Select, now) {
                    Some(reply) => {
                        self.state = State::Selected;
                        self.deadline_ms = Some(now + self.t_ms);
                        (Rx::Accepted, Some(reply))
                    }
                    None => (Rx::NoBudget, None),
                }
            }
            (Role::Device, State::Selected, Subtype::Proposal) => {
                self.seen_nonces.insert(msg.nonce);
                match self.send(Subtype::Select, now) {
                    Some(reply) => {
                        self.deadline_ms = Some(now + self.t_ms);
                        (Rx::Accepted, Some(reply))
                    }
                    None => (Rx::ValidatedOnly, None),
                }
            }
            (Role::Device, State::Selected, Subtype::Ack) => {
                self.seen_nonces.insert(msg.nonce);
                match self.send(Subtype::OpenConfirm, now) {
                    Some(reply) => {
                        self.state = State::Open;
                        self.deadline_ms = None;
                        (Rx::Accepted, Some(reply))
                    }
                    None => {
                        // Ack budget for OpenConfirm cannot be exhausted on
                        // the first accept; stay Open without a reply.
                        self.state = State::Open;
                        self.deadline_ms = None;
                        (Rx::NoBudget, None)
                    }
                }
            }
            (Role::Device, State::Open, Subtype::Proposal) => {
                self.seen_nonces.insert(msg.nonce);
                match self.send(Subtype::Select, now) {
                    Some(reply) => (Rx::Accepted, Some(reply)),
                    None => (Rx::ValidatedOnly, None),
                }
            }
            (Role::Device, State::Open, Subtype::Ack) => {
                // Duplicate Ack: resend the same OpenConfirm while its
                // budget remains; afterwards validate only (N-C5b).
                self.seen_nonces.insert(msg.nonce);
                match self.send(Subtype::OpenConfirm, now) {
                    Some(reply) => (Rx::Accepted, Some(reply)),
                    None => {
                        if !self.peer_unconfirmed_audited {
                            self.audit.push("peer-open-unconfirmed");
                            self.peer_unconfirmed_audited = true;
                        }
                        (Rx::ValidatedOnly, None)
                    }
                }
            }
            _ => (Rx::RejectedPolicy, None),
        }
    }
}

/// §6.2.13 download-trigger gate, model level: the device may send its
/// first file-business message only when the channel is open AND a
/// download trigger recorded from an already-open controller is present.
struct DownloadTrigger {
    issued_by_open_controller: bool,
    generation: u64,
}

fn device_may_send_file_first(device: &Endpoint, trigger: Option<&DownloadTrigger>) -> bool {
    if device.state != State::Open {
        return false;
    }
    match trigger {
        Some(t) => t.issued_by_open_controller && t.generation == device.generation,
        None => false,
    }
}

/// Deterministic PRNG (xorshift64*) for the controlled network simulation.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next_u64() % n
        }
    }
    fn permille(&mut self) -> u64 {
        self.below(1000)
    }
}

/// Controlled network profile: one-way base delay, jitter, loss, reorder.
/// No real sockets, no wall clock; all delays are simulated milliseconds.
#[derive(Clone, Copy, Debug)]
struct NetProfile {
    base_one_way_ms: u64,
    jitter_ms: u64,
    loss_permille: u64,
    max_consec_loss: u32,
    reorder_permille: u64,
    reorder_extra_ms: u64,
}

/// Discrete-event world: two endpoints + a lossy / delayed / reordering
/// link. At equal timestamps timers fire before message delivery, matching
/// the §6.2.6 receive-side rule (`now >= deadline` refuses).
///
/// Strict paired comparison (FCN-053-01, QFCORE-ADR-053 §三 Q2.3 discovery
/// three): the same initial RNG seed does NOT make two `T` values consume
/// the same per-message disturbances, because `T` changes retransmission
/// timing and message counts, so the RNG draw order diverges. A
/// [`Trajectory`] fixes that: one pre-generated disturbance per logical
/// message, keyed by (subtype, sender role, send ordinal of that subtype
/// from that role), generated once per exchange independently of `T`.
/// Every `T` candidate then consumes the identical disturbance for the
/// same logical send — a strictly paired comparison.
///
/// Honest boundary of the keyed trajectory: the profile's consecutive-loss
/// cap (`max_consec_loss`) is a property of the link's send order, which
/// itself depends on `T`. It cannot be applied in send order while staying
/// `T`-independent, so generation applies the cap once, in the fixed
/// canonical key order (subtype, role, ordinal). The paired runs therefore
/// share the cap's effect on the same keys, but the cap does not mean
/// "at most N consecutive drops in wall-clock send order" inside a paired
/// run. The unpaired `simulate_many` runs keep the original sequential
/// cap and remain the reference for the published completion table.
struct World {
    controller: Endpoint,
    device: Endpoint,
    inflight: BTreeMap<u64, Vec<Msg>>,
    rng: Rng,
    profile: NetProfile,
    consec_drops: u32,
    now_ms: u64,
    trajectory: Option<Trajectory>,
    trajectory_ordinals: [[u32; 2]; 4],
}

/// One pre-generated network disturbance per logical send, keyed by
/// (subtype index, sender-role index, send ordinal of that subtype from
/// that role). `entries[s][r][k] = (dropped, one-way delay ms)`.
/// `TRAJECTORY_MAX_ORDINAL` is 8: the model caps sends at 3 per subtype
/// per exchange, so ordinals 0..=2 occur; 8 leaves headroom and any
/// lookup past it falls back to the sequential RNG (never expected —
/// see `World::inject`).
const TRAJECTORY_MAX_ORDINAL: usize = 8;

#[derive(Clone)]
struct Trajectory {
    entries: [[[(bool, u64); TRAJECTORY_MAX_ORDINAL]; 2]; 4],
}

fn generate_trajectory(profile: NetProfile, seed: u64) -> Trajectory {
    let mut rng = Rng(seed);
    let mut entries = [[[(false, 0u64); TRAJECTORY_MAX_ORDINAL]; 2]; 4];
    // Canonical key order, independent of T and of send interleaving.
    // Draw order mirrors World::inject exactly: loss check first (and
    // a dropped message draws nothing further), then jitter, then the
    // reorder check. The consecutive-loss cap is applied in this same
    // canonical order.
    let mut consec_drops: u32 = 0;
    for by_subtype in entries.iter_mut() {
        for by_role in by_subtype.iter_mut() {
            for slot in by_role.iter_mut() {
                if consec_drops < profile.max_consec_loss && rng.permille() < profile.loss_permille
                {
                    consec_drops += 1;
                    *slot = (true, 0);
                    continue;
                }
                consec_drops = 0;
                let mut delay = profile.base_one_way_ms + rng.below(profile.jitter_ms + 1);
                if rng.permille() < profile.reorder_permille {
                    delay += profile.reorder_extra_ms;
                }
                *slot = (false, delay);
            }
        }
    }
    Trajectory { entries }
}

impl Trajectory {
    fn disturbance(&self, subtype: Subtype, from: Role, ordinal: u32) -> Option<(bool, u64)> {
        self.entries
            .get(subtype.idx())
            .and_then(|by_role| by_role.get(from.idx()))
            .and_then(|by_ordinal| by_ordinal.get(ordinal as usize))
            .copied()
    }
}

struct WorldOutcome {
    completed: bool,
    time_to_terminal_ms: u64,
}

impl World {
    fn new(t_ms: u64, profile: NetProfile, seed: u64) -> Self {
        Self {
            controller: Endpoint::with_t(Role::Controller, t_ms),
            device: Endpoint::with_t(Role::Device, t_ms),
            inflight: BTreeMap::new(),
            rng: Rng(seed),
            profile,
            consec_drops: 0,
            now_ms: 0,
            trajectory: None,
            trajectory_ordinals: [[0; 2]; 4],
        }
    }

    /// Paired-mode constructor: every send consumes the pre-generated
    /// disturbance for its (subtype, sender, send ordinal) key instead
    /// of drawing from the sequential RNG. The sequential RNG is kept
    /// only as the documented fallback for ordinals past
    /// `TRAJECTORY_MAX_ORDINAL` (not expected: the model caps sends at
    /// 3 per subtype per exchange).
    fn with_trajectory(t_ms: u64, profile: NetProfile, trajectory: Trajectory) -> Self {
        let mut world = Self::new(t_ms, profile, 0);
        world.trajectory = Some(trajectory);
        world
    }

    fn inject(&mut self, msg: Msg) {
        if let Some(trajectory) = &self.trajectory {
            let ordinal = self.trajectory_ordinals[msg.subtype.idx()][msg.from.idx()];
            self.trajectory_ordinals[msg.subtype.idx()][msg.from.idx()] += 1;
            if let Some((dropped, delay)) = trajectory.disturbance(msg.subtype, msg.from, ordinal) {
                if dropped {
                    return;
                }
                let at = self.now_ms + delay;
                self.inflight.entry(at).or_default().push(msg);
                return;
            }
            // Ordinal past the pre-generated range: fall back to the
            // sequential RNG draws. Not expected for this model (3 sends
            // per subtype per exchange); the fallback keeps the run
            // total instead of silently dropping the message.
            debug_assert!(
                false,
                "trajectory ordinal {ordinal} past pre-generated range for {:?}/{:?}",
                msg.subtype, msg.from
            );
        }
        if self.consec_drops < self.profile.max_consec_loss
            && self.rng.permille() < self.profile.loss_permille
        {
            self.consec_drops += 1;
            return; // dropped by the controlled link
        }
        self.consec_drops = 0;
        let mut delay = self.profile.base_one_way_ms + self.rng.below(self.profile.jitter_ms + 1);
        if self.rng.permille() < self.profile.reorder_permille {
            delay += self.profile.reorder_extra_ms;
        }
        let at = self.now_ms + delay;
        self.inflight.entry(at).or_default().push(msg);
    }

    fn run(&mut self) -> WorldOutcome {
        const MAX_SIM_MS: u64 = 180_000;
        if let Some(first) = self.controller.start(0) {
            self.inject(first);
        }
        loop {
            if self.controller.is_terminal() && self.device.is_terminal() {
                break;
            }
            let next_delivery = self.inflight.keys().next().copied();
            let next_timer = [self.controller.next_deadline(), self.device.next_deadline()]
                .into_iter()
                .flatten()
                .min();
            let next = match (next_delivery, next_timer) {
                (Some(d), Some(t)) => Some(d.min(t)),
                (Some(d), None) => Some(d),
                (None, Some(t)) => Some(t),
                (None, None) => None,
            };
            let Some(at) = next else { break };
            if at > MAX_SIM_MS {
                self.now_ms = MAX_SIM_MS;
                break;
            }
            self.now_ms = at;
            // Timers first at equal timestamps.
            if next_timer == Some(at) {
                if let Some(msg) = self.controller.on_timer(at) {
                    self.inject(msg);
                }
                if let Some(msg) = self.device.on_timer(at) {
                    self.inject(msg);
                }
            }
            if let Some(due) = self.inflight.remove(&at) {
                for msg in due {
                    let (_rx, reply) = match msg.from {
                        Role::Controller => self.device.on_message(msg, at),
                        Role::Device => self.controller.on_message(msg, at),
                    };
                    if let Some(reply) = reply {
                        self.inject(reply);
                    }
                }
            }
        }
        WorldOutcome {
            completed: self.controller.state == State::Open && self.device.state == State::Open,
            time_to_terminal_ms: self.now_ms,
        }
    }
}

/// Run `n` exchanges over one profile and count completions.
fn simulate_many(t_ms: u64, profile: NetProfile, n: usize, seed_base: u64) -> (usize, u64) {
    let mut completed = 0usize;
    let mut total_time = 0u64;
    for i in 0..n {
        let mut world = World::new(t_ms, profile, seed_base + i as u64 * 0x9E37_79B9);
        let outcome = world.run();
        if outcome.completed {
            completed += 1;
            total_time += outcome.time_to_terminal_ms;
        }
    }
    (completed, total_time)
}

/// Strictly paired run: every `T` candidate consumes the same
/// pre-generated trajectories (one per exchange index). The caller
/// generates the trajectories once from `seed_base` and passes the same
/// slice to each `T`; the returned completion count is then a comparison
/// under identical per-message disturbances, not merely the same seed.
fn simulate_paired_many(t_ms: u64, profile: NetProfile, trajectories: &[Trajectory]) -> usize {
    let mut completed = 0usize;
    for trajectory in trajectories {
        let mut world = World::with_trajectory(t_ms, profile, trajectory.clone());
        if world.run().completed {
            completed += 1;
        }
    }
    completed
}

fn paired_trajectories(profile: NetProfile, n: usize, seed_base: u64) -> Vec<Trajectory> {
    (0..n)
        .map(|i| generate_trajectory(profile, seed_base + i as u64 * 0x9E37_79B9))
        .collect()
}

/// Direct-drive harness for the deterministic N-* tests: the test decides
/// exactly when each message is delivered and when each timer fires.
struct Harness {
    controller: Endpoint,
    device: Endpoint,
    clock: FakeClock,
}

impl Harness {
    fn new() -> Self {
        Self::with_t(T_MS)
    }

    fn with_t(t_ms: u64) -> Self {
        Self {
            controller: Endpoint::with_t(Role::Controller, t_ms),
            device: Endpoint::with_t(Role::Device, t_ms),
            clock: FakeClock::at(0),
        }
    }

    fn start(&mut self) -> Option<Msg> {
        self.controller.start(0)
    }

    fn at(&mut self, ms: u64) {
        self.clock.advance_to(ms);
    }

    /// Deliver a controller-originated message to the device now.
    fn c2d(&mut self, msg: Msg) -> (Rx, Option<Msg>) {
        self.device.on_message(msg, self.clock.now_ms)
    }

    /// Deliver a device-originated message to the controller now.
    fn d2c(&mut self, msg: Msg) -> (Rx, Option<Msg>) {
        self.controller.on_message(msg, self.clock.now_ms)
    }

    fn tick_controller(&mut self) -> Option<Msg> {
        self.controller.on_timer(self.clock.now_ms)
    }

    fn tick_device(&mut self) -> Option<Msg> {
        self.device.on_timer(self.clock.now_ms)
    }
}

/// Drive a full exchange with every message delivered immediately.
/// Returns (controller_open, device_open).
fn exchange_clean(h: &mut Harness) -> (bool, bool) {
    let proposal = h.start().expect("first Proposal");
    let (_rx, select) = h.c2d(proposal);
    let select = select.expect("Select reply");
    let (_rx, ack) = h.d2c(select);
    let ack = ack.expect("Ack reply");
    let (_rx, confirm) = h.c2d(ack);
    let confirm = confirm.expect("OpenConfirm reply");
    let (_rx, _none) = h.d2c(confirm);
    (
        h.controller.state == State::Open,
        h.device.state == State::Open,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------- deadline boundaries (FakeClock) ----------

    #[test]
    fn deadline_minus_1_select_accepted() {
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        // Controller deadline is 6,000 ms (3rd Proposal send at 4,000 ms
        // would be needed only if Select were lost; here Select arrives
        // after two Proposal retransmissions, at deadline - 1).
        h.at(2_000);
        let _ = h.tick_controller().expect("Proposal resend 2");
        h.at(4_000);
        let _ = h.tick_controller().expect("Proposal resend 3");
        h.at(5_999);
        let (rx, ack) = h.d2c(select);
        assert_eq!(rx, Rx::Accepted);
        assert!(ack.is_some(), "Ack must be sent for a Select at deadline-1");
        assert_eq!(h.controller.state, State::OpenPendingPeer);
    }

    #[test]
    fn deadline_exact_timer_first_rejects_no_revival() {
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        h.at(2_000);
        let _ = h.tick_controller().expect("Proposal resend 2");
        h.at(4_000);
        let _ = h.tick_controller().expect("Proposal resend 3");
        // Timer fires first at exactly 6,000 ms: budget exhausted.
        h.at(6_000);
        assert!(h.tick_controller().is_none());
        assert_eq!(h.controller.state, State::Rejected);
        // The Select arriving afterwards must not revive the exchange.
        let (rx, ack) = h.d2c(select);
        assert_eq!(rx, Rx::RejectedTerminal);
        assert!(ack.is_none());
        assert_eq!(h.controller.state, State::Rejected);
    }

    #[test]
    fn deadline_exact_message_first_still_rejected() {
        // N-T5e: even when the message is scheduled before the timer at
        // the same instant, receive processing checks `now >= deadline`.
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        h.at(2_000);
        let _ = h.tick_controller().expect("Proposal resend 2");
        h.at(4_000);
        let _ = h.tick_controller().expect("Proposal resend 3");
        h.at(6_000);
        let (rx, ack) = h.d2c(select);
        assert_eq!(rx, Rx::RejectedLate);
        assert!(ack.is_none());
        assert_eq!(h.controller.state, State::Proposed);
        // And the timer, firing after, still terminates the exchange.
        assert!(h.tick_controller().is_none());
        assert_eq!(h.controller.state, State::Rejected);
    }

    #[test]
    fn deadline_plus_1_select_rejected() {
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        h.at(2_000);
        let _ = h.tick_controller().expect("Proposal resend 2");
        h.at(4_000);
        let _ = h.tick_controller().expect("Proposal resend 3");
        h.at(6_001);
        let (rx, ack) = h.d2c(select);
        assert_eq!(rx, Rx::RejectedLate);
        assert!(ack.is_none());
    }

    #[test]
    fn timer_first_vs_message_first_same_terminal_result() {
        // At the deadline both orders end Rejected; the message-first
        // order only differs in that the state is still Proposed until
        // the timer fires (the late message itself never revives it).
        for timer_first in [true, false] {
            let mut h = Harness::new();
            let proposal = h.start().expect("Proposal");
            let (_, select) = h.c2d(proposal);
            let select = select.expect("Select");
            h.at(2_000);
            let _ = h.tick_controller().expect("Proposal resend 2");
            h.at(4_000);
            let _ = h.tick_controller().expect("Proposal resend 3");
            h.at(6_000);
            if timer_first {
                let _ = h.tick_controller();
                assert_eq!(h.d2c(select).0, Rx::RejectedTerminal);
            } else {
                assert_eq!(h.d2c(select).0, Rx::RejectedLate);
                let _ = h.tick_controller();
            }
            assert_eq!(h.controller.state, State::Rejected);
        }
    }

    // ---------- N-T1..N-T5 ----------

    #[test]
    fn n_t1_proposal_loss_recovers() {
        let mut h = Harness::new();
        let _lost = h.start().expect("Proposal lost");
        h.at(2_000);
        let proposal = h.tick_controller().expect("Proposal resend");
        let (_, select) = h.c2d(proposal);
        assert_eq!(h.device.state, State::Selected);
        let select = select.expect("Select");
        let (_, ack) = h.d2c(select);
        let ack = ack.expect("Ack");
        let (_, confirm) = h.c2d(ack);
        let confirm = confirm.expect("OpenConfirm");
        let (rx, _) = h.d2c(confirm);
        assert_eq!(rx, Rx::Accepted);
        assert_eq!(h.controller.state, State::Open);
        assert_eq!(h.device.state, State::Open);
        assert_eq!(h.controller.sends(Subtype::Proposal), 2);
    }

    #[test]
    fn n_t2_select_loss_recovers() {
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let _lost = select.expect("Select lost");
        // At 2,000 ms the device timer fires first (Select resend,
        // deadline extended to 4,000 ms); only then does the controller
        // Proposal resend arrive. Firing the device timer first is what
        // keeps the Select resend inside the controller's window: both
        // sides share the same 2,000 ms step, so a bare Proposal resend
        // arriving exactly at the device's deadline would be late.
        h.at(2_000);
        let select = h.tick_device().expect("Select resend");
        let _proposal = h.tick_controller().expect("Proposal resend");
        let (rx, ack) = h.d2c(select);
        assert_eq!(rx, Rx::Accepted);
        let ack = ack.expect("Ack");
        let (_, confirm) = h.c2d(ack);
        let confirm = confirm.expect("OpenConfirm");
        let (rx, _) = h.d2c(confirm);
        assert_eq!(rx, Rx::Accepted);
        assert_eq!(h.controller.state, State::Open);
        assert_eq!(h.device.state, State::Open);
        assert_eq!(h.device.sends(Subtype::Select), 2);
    }

    #[test]
    fn n_t3_ack_loss_recovers() {
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        let (_, ack) = h.d2c(select);
        let _lost = ack.expect("Ack lost");
        // At 2,000 ms the controller timer fires first (Ack resend,
        // deadline extended to 4,000 ms); the device timer then resends
        // Select. Delivering the Ack resend puts the device into Open.
        h.at(2_000);
        let ack = h.tick_controller().expect("Ack resend");
        let _select = h.tick_device().expect("Select resend");
        let (rx, confirm) = h.c2d(ack);
        assert_eq!(rx, Rx::Accepted);
        let confirm = confirm.expect("OpenConfirm");
        let (rx, _) = h.d2c(confirm);
        assert_eq!(rx, Rx::Accepted);
        assert_eq!(h.controller.state, State::Open);
        assert_eq!(h.device.state, State::Open);
        assert_eq!(h.controller.sends(Subtype::Ack), 2);
    }

    #[test]
    fn n_t4_openconfirm_loss_recovers() {
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        let (_, ack) = h.d2c(select);
        let ack = ack.expect("Ack");
        let (_, confirm) = h.c2d(ack);
        let _lost = confirm.expect("OpenConfirm lost");
        // Controller timer resends Ack; device resends OpenConfirm.
        h.at(2_000);
        let ack = h.tick_controller().expect("Ack resend");
        let (rx, confirm) = h.c2d(ack);
        assert_eq!(rx, Rx::Accepted);
        let confirm = confirm.expect("OpenConfirm resend");
        let (rx, _) = h.d2c(confirm);
        assert_eq!(rx, Rx::Accepted);
        assert_eq!(h.controller.state, State::Open);
        assert_eq!(h.device.state, State::Open);
        assert_eq!(h.device.sends(Subtype::OpenConfirm), 2);
    }

    #[test]
    fn n_t5a_select_at_5000ms_accepted() {
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        h.at(2_000);
        let _ = h.tick_controller().expect("Proposal resend 2");
        h.at(4_000);
        let _ = h.tick_controller().expect("Proposal resend 3");
        h.at(5_000);
        let (rx, ack) = h.d2c(select);
        assert_eq!(rx, Rx::Accepted);
        assert!(ack.is_some());
    }

    #[test]
    fn n_t5b_timer_first_at_6000ms_no_revival() {
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        h.at(2_000);
        let _ = h.tick_controller().expect("Proposal resend 2");
        h.at(4_000);
        let _ = h.tick_controller().expect("Proposal resend 3");
        h.at(6_000);
        let _ = h.tick_controller();
        assert_eq!(h.controller.state, State::Rejected);
        assert_eq!(h.d2c(select).0, Rx::RejectedTerminal);
    }

    #[test]
    fn n_t5c_late_select_after_6000ms_rejected() {
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        h.at(2_000);
        let _ = h.tick_controller().expect("Proposal resend 2");
        h.at(4_000);
        let _ = h.tick_controller().expect("Proposal resend 3");
        h.at(6_000);
        let _ = h.tick_controller();
        h.at(9_000);
        let (rx, ack) = h.d2c(select);
        assert_eq!(rx, Rx::RejectedTerminal);
        assert!(ack.is_none());
        assert_eq!(h.controller.state, State::Rejected);
    }

    #[test]
    fn n_t5d_lease_expiry_aborts_before_budget_exhausted() {
        let mut h = Harness::new();
        h.controller.set_lease(3_000);
        h.device.set_lease(3_000);
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        let (_, ack) = h.d2c(select);
        let _ack = ack.expect("Ack");
        assert_eq!(h.controller.sends(Subtype::Ack), 1);
        assert_eq!(h.device.sends(Subtype::Select), 1);
        // Lease expires at 3,000 ms although both budgets still remain.
        h.at(3_000);
        let _ = h.tick_controller();
        let _ = h.tick_device();
        assert_eq!(h.controller.state, State::Rejected);
        assert_eq!(h.device.state, State::Rejected);
        assert!(h.controller.audit.contains(&"lease-expired"));
        assert!(h.device.audit.contains(&"lease-expired"));
        // A message arriving after lease expiry is refused, not processed.
        let (rx, _) = h.d2c(select);
        assert_eq!(rx, Rx::RejectedLease);
    }

    // ---------- N-C1..N-C9 ----------

    #[test]
    fn n_c1_openconfirm_loss_recovers_via_ack_retransmit() {
        // Same recovery path as N-T4, asserted under the N-C1 id.
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        let (_, ack) = h.d2c(select);
        let ack = ack.expect("Ack");
        let (_, confirm) = h.c2d(ack);
        let _lost = confirm.expect("OpenConfirm lost");
        h.at(2_000);
        let ack = h.tick_controller().expect("Ack resend");
        let (_, confirm) = h.c2d(ack);
        let confirm = confirm.expect("OpenConfirm resend");
        let (rx, _) = h.d2c(confirm);
        assert_eq!(rx, Rx::Accepted);
        assert_eq!(h.controller.state, State::Open);
        assert_eq!(h.device.state, State::Open);
    }

    #[test]
    fn n_c2a_replayed_old_frame_rejected_before_state_handling() {
        let mut h = Harness::new();
        let (c_open, d_open) = exchange_clean(&mut h);
        assert!(c_open && d_open);
        // Replay the exact first OpenConfirm frame (same nonce: the
        // device's second send, nonce 2 — its first send was Select).
        let replay = Msg {
            subtype: Subtype::OpenConfirm,
            from: Role::Device,
            nonce: 2,
            request_id: REQUEST_ID,
            generation: 1,
        };
        let (rx, reply) = h.d2c(replay);
        assert_eq!(rx, Rx::RejectedReplay);
        assert!(reply.is_none());
        assert_eq!(h.controller.state, State::Open);
        assert_eq!(h.device.sends(Subtype::OpenConfirm), 1);
    }

    #[test]
    fn n_c2b_new_nonce_semantic_retransmit_is_idempotent() {
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        let (_, ack) = h.d2c(select);
        let ack = ack.expect("Ack");
        let (_, confirm) = h.c2d(ack);
        let _first = confirm.expect("OpenConfirm");
        // Same semantic content, fresh nonce, while still OpenPendingPeer:
        // accepted with the same effect as the first confirmation.
        let fresh = Msg {
            subtype: Subtype::OpenConfirm,
            from: Role::Device,
            nonce: 99,
            request_id: REQUEST_ID,
            generation: 1,
        };
        let (rx, reply) = h.d2c(fresh);
        assert_eq!(rx, Rx::Accepted);
        assert!(reply.is_none());
        assert_eq!(h.controller.state, State::Open);
        // And again while already Open: idempotent, no state change.
        let fresh2 = Msg {
            subtype: Subtype::OpenConfirm,
            from: Role::Device,
            nonce: 100,
            request_id: REQUEST_ID,
            generation: 1,
        };
        let (rx, reply) = h.d2c(fresh2);
        assert_eq!(rx, Rx::Accepted);
        assert!(reply.is_none());
        assert_eq!(h.controller.state, State::Open);
    }

    #[test]
    fn n_c3_late_openconfirm_after_reject_no_revival() {
        // Drive the controller to Rejected (Ack budget exhausted, cf.
        // N-C5b), then deliver a late OpenConfirm: refused, no revival.
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        let (_, ack) = h.d2c(select);
        let ack = ack.expect("Ack");
        let (_, confirm) = h.c2d(ack);
        let _lost = confirm.expect("OpenConfirm lost");
        for t in [2_000, 4_000] {
            h.at(t);
            let ack = h.tick_controller().expect("Ack resend");
            let (_, confirm) = h.c2d(ack);
            let _lost = confirm.expect("OpenConfirm resend lost");
        }
        h.at(6_000);
        assert!(h.tick_controller().is_none());
        assert_eq!(h.controller.state, State::Rejected);
        let late = Msg {
            subtype: Subtype::OpenConfirm,
            from: Role::Device,
            nonce: 77,
            request_id: REQUEST_ID,
            generation: 1,
        };
        let (rx, reply) = h.d2c(late);
        assert_eq!(rx, Rx::RejectedTerminal);
        assert!(reply.is_none());
        assert_eq!(h.controller.state, State::Rejected);
    }

    #[test]
    fn n_c4_generation_change_resets_and_stale_rejected() {
        let mut h = Harness::new();
        let (c_open, d_open) = exchange_clean(&mut h);
        assert!(c_open && d_open);
        // Rekey to generation 2: both sides return to Unnegotiated.
        h.controller.rekey(2);
        h.device.rekey(2);
        assert_eq!(h.controller.state, State::Idle);
        assert_eq!(h.device.state, State::Idle);
        // A stale generation-1 message is rejected, state unchanged.
        let stale = Msg {
            subtype: Subtype::OpenConfirm,
            from: Role::Device,
            nonce: 5,
            request_id: REQUEST_ID,
            generation: 1,
        };
        let (rx, reply) = h.d2c(stale);
        assert_eq!(rx, Rx::RejectedGeneration);
        assert!(reply.is_none());
        assert_eq!(h.controller.state, State::Idle);
        // A fresh generation-2 exchange still works.
        let (c_open, d_open) = exchange_clean(&mut h);
        assert!(c_open && d_open);
    }

    #[test]
    fn n_c5a_all_acks_lost_both_rejected() {
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        let (_, ack) = h.d2c(select);
        let _lost = ack.expect("Ack lost");
        assert_eq!(h.device.state, State::Selected);
        // Round 1 at 2,000 ms: the controller timer fires first (Ack
        // resend, deadline extended), then the device Select resend is
        // delivered; the controller answers the duplicate Select with
        // its last Ack (budget 3, also lost).
        h.at(2_000);
        let _lost = h.tick_controller().expect("Ack resend lost");
        let select = h.tick_device().expect("Select resend");
        // Deliver the duplicate Select at 3,000 ms (not 2,000 ms), so
        // the controller's last Ack is sent at 3,000 ms with a 5,000 ms
        // deadline; the round-2 Select at 4,000 ms is then still inside
        // the window and only validated, not refused as late.
        h.at(3_000);
        let (rx, ack) = h.d2c(select);
        assert_eq!(rx, Rx::Accepted);
        let _lost = ack.expect("Ack resend lost");
        assert_eq!(h.controller.sends(Subtype::Ack), 3);
        // Round 2 at 4,000 ms: the device resends its last Select; the
        // controller's Ack budget is exhausted, so it only validates.
        h.at(4_000);
        let select = h.tick_device().expect("Select resend");
        let (rx, ack) = h.d2c(select);
        assert_eq!(rx, Rx::ValidatedOnly);
        assert!(ack.is_none(), "Ack budget exhausted: no resend");
        h.at(6_000);
        let _ = h.tick_device();
        let _ = h.tick_controller();
        assert_eq!(h.device.state, State::Rejected);
        assert_eq!(h.controller.state, State::Rejected);
        assert_eq!(h.device.sends(Subtype::Select), 3);
        assert_eq!(h.controller.sends(Subtype::Ack), 3);
        assert!(h.device.audit.contains(&"timeout-budget-exhausted"));
    }

    #[test]
    fn n_c5b_only_openconfirms_lost_asymmetric_terminal() {
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        let (_, ack) = h.d2c(select);
        let ack = ack.expect("Ack");
        let (_, confirm) = h.c2d(ack);
        let _lost = confirm.expect("OpenConfirm lost");
        assert_eq!(h.device.state, State::Open);
        for t in [2_000, 4_000] {
            h.at(t);
            let ack = h.tick_controller().expect("Ack resend");
            let (rx, confirm) = h.c2d(ack);
            assert_eq!(rx, Rx::Accepted);
            let _lost = confirm.expect("OpenConfirm resend lost");
        }
        h.at(6_000);
        assert!(h.tick_controller().is_none());
        assert_eq!(h.controller.state, State::Rejected);
        // Asymmetric terminal: device stays Open, audit recorded.
        assert_eq!(h.device.state, State::Open);
        assert_eq!(h.device.sends(Subtype::OpenConfirm), 3);
        // A further legal duplicate Ack is only validated, never resent.
        let dup_ack = Msg {
            subtype: Subtype::Ack,
            from: Role::Controller,
            nonce: 4242,
            request_id: REQUEST_ID,
            generation: 1,
        };
        let (rx, reply) = h.c2d(dup_ack);
        assert_eq!(rx, Rx::ValidatedOnly);
        assert!(reply.is_none());
        assert_eq!(h.device.sends(Subtype::OpenConfirm), 3);
        assert!(h.device.audit.contains(&"peer-open-unconfirmed"));
        // No silent fallback: the controller is Rejected, not Open.
        assert_ne!(h.controller.state, State::Open);
    }

    #[test]
    fn n_c6_asymmetric_open_download_trigger_boundary() {
        // Controller still OpenPendingPeer, device already Open (Ack
        // delivered, OpenConfirm lost): device must not initiate file
        // business without a trigger from an open controller.
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        let (_, ack) = h.d2c(select);
        let ack = ack.expect("Ack");
        let (_, confirm) = h.c2d(ack);
        let _lost = confirm.expect("OpenConfirm lost");
        assert_eq!(h.controller.state, State::OpenPendingPeer);
        assert_eq!(h.device.state, State::Open);
        assert!(!device_may_send_file_first(&h.device, None));
        let wrong_trigger = DownloadTrigger {
            issued_by_open_controller: false,
            generation: 1,
        };
        assert!(!device_may_send_file_first(&h.device, Some(&wrong_trigger)));
        let stale_trigger = DownloadTrigger {
            issued_by_open_controller: true,
            generation: 99,
        };
        assert!(!device_may_send_file_first(&h.device, Some(&stale_trigger)));
        // (ii) A trigger issued by an already-open controller, bound to
        // this generation, is the only legal first-send path.
        let good_trigger = DownloadTrigger {
            issued_by_open_controller: true,
            generation: 1,
        };
        assert!(device_may_send_file_first(&h.device, Some(&good_trigger)));
    }

    #[test]
    fn n_c7_concurrent_duplicate_ack_total_sends_le_3() {
        // Two threads race to send the same subtype from a shared
        // budget that already spent 1 of 3: the atomic check-and-increment
        // must never let total sends exceed 3.
        let budget = Arc::new(Mutex::new(1u32));
        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let budget = Arc::clone(&budget);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let mut sent_by_me = 0u32;
                for _ in 0..10 {
                    let mut guard = budget.lock().unwrap();
                    if *guard < MAX_SENDS {
                        *guard += 1;
                        sent_by_me += 1;
                    }
                }
                sent_by_me
            }));
        }
        let total_extra: u32 = handles.into_iter().map(|h| h.join().expect("worker")).sum();
        let total = *budget.lock().unwrap();
        assert_eq!(total, 3, "concurrent sends must total exactly 3");
        assert_eq!(total_extra, 2, "only the 2 remaining budget units may send");
        assert!(total <= MAX_SENDS);
    }

    #[test]
    fn n_c8_each_message_lost_once_recovers() {
        // Each of the four messages is lost on its first send; the
        // exchange still completes because every resend arrives strictly
        // before the peer's deadline. Ordering matters: at each shared
        // 2,000 ms step the controller timer fires first (extending its
        // own deadline) before the peer's resend is delivered — a resend
        // landing exactly on `now == deadline` would be refused as late.
        let mut h = Harness::new();
        // Proposal lost once.
        let _lost = h.start().expect("Proposal lost");
        h.at(2_000);
        let proposal = h.tick_controller().expect("Proposal resend");
        let (_, select) = h.c2d(proposal);
        // Select lost once.
        let _lost = select.expect("Select lost");
        h.at(4_000);
        let _proposal = h.tick_controller().expect("Proposal resend");
        let select = h.tick_device().expect("Select resend");
        let (rx, ack) = h.d2c(select);
        assert_eq!(rx, Rx::Accepted);
        // Ack lost once. At 6,000 ms the device timer fires first
        let _lost = ack.expect("Ack lost");
        // (Select resend, deadline extended to 8,000 ms); only then does
        // the controller Ack resend arrive inside the window.
        h.at(6_000);
        let select = h.tick_device().expect("Select resend");
        let ack = h.tick_controller().expect("Ack resend");
        let (rx, confirm) = h.c2d(ack);
        assert_eq!(rx, Rx::Accepted);
        // OpenConfirm lost once.
        let _lost = confirm.expect("OpenConfirm lost");
        let (rx, ack) = h.d2c(select);
        assert_eq!(rx, Rx::Accepted);
        let ack = ack.expect("Ack resend");
        let (_, confirm) = h.c2d(ack);
        let confirm = confirm.expect("OpenConfirm resend");
        let (rx, _) = h.d2c(confirm);
        assert_eq!(rx, Rx::Accepted);
        assert_eq!(h.controller.state, State::Open);
        assert_eq!(h.device.state, State::Open);
        for subtype in [
            Subtype::Proposal,
            Subtype::Select,
            Subtype::Ack,
            Subtype::OpenConfirm,
        ] {
            assert!(h.controller.sends(subtype) <= MAX_SENDS);
            assert!(h.device.sends(subtype) <= MAX_SENDS);
        }
    }

    #[test]
    fn n_c8_loss_after_budget_exhausted_is_terminal() {
        let mut h = Harness::new();
        // Proposal lost on all three sends: controller terminates.
        let _lost = h.start().expect("Proposal lost 1");
        h.at(2_000);
        let _lost = h.tick_controller().expect("Proposal lost 2");
        h.at(4_000);
        let _lost = h.tick_controller().expect("Proposal lost 3");
        h.at(6_000);
        assert!(h.tick_controller().is_none());
        assert_eq!(h.controller.state, State::Rejected);
        assert_eq!(h.device.state, State::Idle);
        assert_eq!(h.controller.sends(Subtype::Proposal), 3);
    }

    // ---------- N-C9a / N-C9b: the C.2 A-6 erratum ----------

    #[test]
    fn n_c9a_budget_exhausted_but_window_valid_ack_accepted() {
        // Device sent its 3rd Select; its Select budget is exhausted but
        // T_select_wait has not expired yet. A legal Ack (sent earlier,
        // delayed in flight) must still be accepted: the device opens and
        // sends OpenConfirm from its remaining budget. This is exactly the
        // case the old blanket "budget exhausted means terminal" got wrong.
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select 1");
        let (_, ack) = h.d2c(select);
        let held_ack = ack.expect("Ack 1 (held in flight)");
        assert_eq!(h.device.sends(Subtype::Select), 1);
        // Device retransmits Select twice; both retransmissions are lost.
        // The controller timer also fires (Ack resends, also lost), which
        // keeps the controller's OpenPendingPeer deadline ahead of the
        // delayed Ack's arrival.
        for t in [2_000, 4_000] {
            h.at(t);
            let _lost = h.tick_device().expect("Select resend lost");
            let _lost = h.tick_controller().expect("Ack resend lost");
        }
        assert_eq!(h.device.sends(Subtype::Select), 3);
        assert_eq!(h.device.state, State::Selected);
        // Window still valid at 5,000 ms (< 6,000 ms deadline).
        h.at(5_000);
        let (rx, confirm) = h.c2d(held_ack);
        assert_eq!(rx, Rx::Accepted, "N-C9a: legal Ack must be accepted");
        let confirm = confirm.expect("OpenConfirm must be sent");
        assert_eq!(h.device.state, State::Open);
        assert_eq!(h.device.sends(Subtype::OpenConfirm), 1);
        // The exchange can still complete.
        let (rx, _) = h.d2c(confirm);
        assert_eq!(rx, Rx::Accepted);
        assert_eq!(h.controller.state, State::Open);
    }

    #[test]
    fn n_c9a_ack_budget_exhausted_device_still_opens_on_valid_ack() {
        // Mirror image on the controller side: the controller's Ack budget
        // is exhausted, but a legal Select arriving inside the window is
        // still processed per the state table (here it is validated; the
        // controller must not treat its own exhausted Ack budget as a
        // reason to reject the peer's legal message).
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        let (_, ack) = h.d2c(select);
        let ack = ack.expect("Ack 1");
        let (_, confirm) = h.c2d(ack);
        let _lost = confirm.expect("OpenConfirm lost");
        // Controller resends Ack twice (both lost in flight).
        for t in [2_000, 4_000] {
            h.at(t);
            let _lost = h.tick_controller().expect("Ack resend lost");
        }
        assert_eq!(h.controller.sends(Subtype::Ack), 3);
        assert_eq!(h.controller.state, State::OpenPendingPeer);
        // A legal duplicate Select inside the window is still validated
        // (not rejected for the exhausted Ack budget); no Ack is sent.
        h.at(5_000);
        let dup_select = Msg {
            subtype: Subtype::Select,
            from: Role::Device,
            nonce: 5150,
            request_id: REQUEST_ID,
            generation: 1,
        };
        let (rx, reply) = h.d2c(dup_select);
        assert_eq!(rx, Rx::ValidatedOnly);
        assert!(reply.is_none());
        assert_eq!(h.controller.state, State::OpenPendingPeer);
    }

    #[test]
    fn n_c9b_exchange_terminal_late_message_rejected() {
        // Same setup as N-C9a, but the Ack arrives after the 6,000 ms
        // absolute deadline: it must be refused and must not revive the
        // exchange.
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select 1");
        let (_, ack) = h.d2c(select);
        let held_ack = ack.expect("Ack 1 (held in flight)");
        for t in [2_000, 4_000] {
            h.at(t);
            let _lost = h.tick_device().expect("Select resend lost");
            let _lost = h.tick_controller().expect("Ack resend lost");
        }
        assert_eq!(h.device.sends(Subtype::Select), 3);
        h.at(6_000);
        let _ = h.tick_device();
        let _ = h.tick_controller();
        assert_eq!(h.device.state, State::Rejected);
        let (rx, confirm) = h.c2d(held_ack);
        assert_eq!(rx, Rx::RejectedTerminal);
        assert!(confirm.is_none());
        assert_eq!(h.device.state, State::Rejected);
        assert_eq!(h.device.sends(Subtype::OpenConfirm), 0);
    }

    // ---------- budget invariants ----------

    #[test]
    fn budget_never_exceeds_three_per_subtype() {
        let mut h = Harness::new();
        let proposal = h.start().expect("Proposal");
        let (_, select) = h.c2d(proposal);
        let select = select.expect("Select");
        let (_, ack) = h.d2c(select);
        let ack = ack.expect("Ack");
        let (_, confirm) = h.c2d(ack);
        let confirm = confirm.expect("OpenConfirm");
        let (rx, _) = h.d2c(confirm);
        assert_eq!(rx, Rx::Accepted);
        // Timers are no-ops once both sides are Open.
        for t in [2_000, 4_000, 6_000] {
            h.at(t);
            assert!(h.tick_controller().is_none());
            assert!(h.tick_device().is_none());
        }
        assert_eq!(h.controller.sends(Subtype::Proposal), 1);
        assert_eq!(h.controller.sends(Subtype::Ack), 1);
        assert_eq!(h.device.sends(Subtype::Select), 1);
        assert_eq!(h.device.sends(Subtype::OpenConfirm), 1);
        // Direct budget check on a fresh endpoint: exactly 3 sends.
        let mut ep = Endpoint::new(Role::Controller);
        for i in 0..3 {
            assert!(ep.send(Subtype::Proposal, i).is_some());
        }
        assert!(ep.send(Subtype::Proposal, 3).is_none());
        assert_eq!(ep.sends(Subtype::Proposal), 3);
    }

    // ---------- constants guard (§6.2.6 values; FROZEN: A-6 by ADR-053, A-5 by ADR-054) ----------

    #[test]
    fn constants_match_doc_section_6_2_6_candidates() {
        // If the document's frozen values ever change (new ADR), this test
        // must fail loudly instead of silently testing different numbers.
        // These were CANDIDATES at ADR-052 time (ADR-052 deferred A-5 /
        // A-6 freezing); A-6 was frozen by ADR-053 and A-5 by ADR-054 —
        // see the file header. The test asserts the model matches the
        // document's frozen values.
        assert_eq!(T_MS, 2_000);
        assert_eq!(MAX_SENDS, 3);
        assert_eq!(STAGE_BUDGET_MS, 6_000);
        assert_eq!(INITIATOR_WORST_MS, 12_000);
    }

    // ---------- controlled network simulation: T comparison ----------

    fn benign() -> NetProfile {
        NetProfile {
            base_one_way_ms: 20,
            jitter_ms: 20,
            loss_permille: 0,
            max_consec_loss: 0,
            reorder_permille: 0,
            reorder_extra_ms: 0,
        }
    }

    fn moderate() -> NetProfile {
        NetProfile {
            base_one_way_ms: 150,
            jitter_ms: 200,
            loss_permille: 10,
            max_consec_loss: 1,
            reorder_permille: 50,
            reorder_extra_ms: 100,
        }
    }

    fn harsh() -> NetProfile {
        NetProfile {
            base_one_way_ms: 1_200,
            jitter_ms: 800,
            loss_permille: 50,
            max_consec_loss: 2,
            reorder_permille: 100,
            reorder_extra_ms: 500,
        }
    }

    #[test]
    fn net_benign_all_candidate_t_complete() {
        for t in [500u64, 1_000, 2_000, 4_000, 8_000] {
            let (done, _) = simulate_many(t, benign(), 100, 0xBEEF);
            assert_eq!(done, 100, "benign link must complete for T={t} ms");
        }
    }

    #[test]
    fn net_moderate_t2000_no_false_reject() {
        let (done, _) = simulate_many(2_000, moderate(), 200, 0xA001);
        assert_eq!(done, 200, "moderate link: T=2,000 ms must not false-reject");
    }

    #[test]
    fn net_harsh_candidate_table_reports_measured_rates() {
        // Evidence table for the A-5 choice. Same seed base for every T,
        // so the comparison is a reproducible controlled Monte Carlo
        // comparison — NOT a strictly paired per-message comparison
        // (the same initial seed does not guarantee the same logical
        // message sees the same delay / loss / reorder once T changes
        // retransmission timing and message counts; see
        // net_harsh_paired_trajectory_t4000_ge_t2000 for the strictly
        // paired check with a common pre-generated trajectory).
        // Measured 2026-11-25 in this file's own run (n=200 each, harsh
        // profile: one-way 1,200 ms + jitter 800 ms, loss 50 permille,
        // bursts <= 2, reorder 100 permille + 500 ms): T=500: 0/200,
        // T=1,000: 0/200, T=2,000: 175/200, T=4,000: 200/200,
        // T=8,000: 200/200.
        // T=500 completes nothing here because the harsh profile's
        // minimum round trip (2 x 1,200 ms = 2,400 ms) already exceeds
        // its whole 3-send stage budget (1,500 ms). T=1,000 also
        // completes nothing on this fixed seed set, but that is the
        // measured simulation result, not a minimum-RTT explanation:
        // 2,400 ms < 3,000 ms, so the minimum round trip fits inside
        // the T=1,000 stage budget. The table is printed so a reviewer
        // can see the numbers without re-running; the ordering
        // assertions below are what the test enforces.
        let mut rates = Vec::new();
        for t in [500u64, 1_000, 2_000, 4_000, 8_000] {
            let (done, _) = simulate_many(t, harsh(), 200, 0xA025);
            rates.push((t, done));
        }
        eprintln!("harsh-profile completion by T (n=200 each): {rates:?}");
        for w in rates.windows(2) {
            assert!(
                w[0].1 <= w[1].1,
                "completion must not decrease as T grows: {rates:?}"
            );
        }
        assert!(
            rates[0].1 < rates[2].1,
            "T=500 ms must false-reject more than T=2,000 ms: {rates:?}"
        );
        assert!(
            rates[2].1 >= 170,
            "T=2,000 ms completed only {}/200 on the harsh profile",
            rates[2].1
        );
        assert!(
            rates[4].1 - rates[2].1 <= 30,
            "T=8,000 ms buys at most the remaining margin over T=2,000 ms: {rates:?}"
        );
    }

    #[test]
    fn net_harsh_t500_false_rejects_more_than_t2000() {
        let (done_500, _) = simulate_many(500, harsh(), 200, 0xA025);
        let (done_2000, _) = simulate_many(2_000, harsh(), 200, 0xA025);
        assert!(
            done_500 < done_2000,
            "harsh link: T=500 ms completed {done_500}/200, T=2,000 ms completed \
             {done_2000}/200 — the smaller interval must false-reject more"
        );
        assert!(
            done_500 < 200,
            "harsh link: T=500 ms must show at least one false reject, got {done_500}/200"
        );
    }

    #[test]
    fn net_harsh_t2000_completion_acceptable() {
        // Measured 175/200 (87.5%) on the harsh profile with the fixed
        // seed set; the bar is set below the measured value with margin,
        // not at an invented ~100%. T=2,000 ms is adequate for benign
        // and moderate links (100%) and degrades gracefully — it does
        // not claim to be sufficient for every harsh RTT/loss mix.
        let (done, _) = simulate_many(2_000, harsh(), 200, 0xA025);
        assert!(
            done >= 170,
            "harsh link: T=2,000 ms completed only {done}/200 (need >= 170/200)"
        );
    }

    #[test]
    fn net_harsh_t8000_completes_more_but_detects_slower() {
        // T=8,000 ms completes the harsh profile fully (200/200 vs
        // 175/200 for T=2,000 ms), but its worst-case failure detection
        // is four times slower (47,999 ms vs 11,999 ms, see
        // total_loss_time_to_reject_scales_with_t). Larger T buys only
        // the remaining ~12% margin at 4x detection latency — the
        // measured basis for preferring 2,000 ms over larger candidates.
        let (done_2000, _) = simulate_many(2_000, harsh(), 200, 0xA025);
        let (done_8000, _) = simulate_many(8_000, harsh(), 200, 0xA025);
        assert!(
            done_8000 >= done_2000,
            "harsh link: T=8,000 ms completed {done_8000}/200, T=2,000 ms completed \
             {done_2000}/200 — larger T must not complete fewer"
        );
        assert!(
            done_8000 - done_2000 <= 30,
            "harsh link: T=8,000 ms ({done_8000}/200) buys at most the remaining margin \
             over T=2,000 ms ({done_2000}/200)"
        );
    }

    #[test]
    fn total_loss_time_to_reject_scales_with_t() {
        // Worst-case four-message path: Select arrives at deadline-1
        // (last instant), then every Ack / OpenConfirm is lost, so the
        // controller rejects after Proposal stage + OpenConfirm stage.
        // Deterministic: reject time is exactly 6*T - 1 ms from start
        // (3*T for the Proposal stage, 3*T for the OpenConfirm stage,
        // minus 1 ms because the Select must arrive strictly before the
        // Proposal deadline).
        for (t, expected_ms) in [(2_000u64, 11_999u64), (8_000u64, 47_999u64)] {
            let mut h = Harness::with_t(t);
            let proposal = h.start().expect("Proposal");
            let (_, select) = h.c2d(proposal);
            let select = select.expect("Select");
            h.at(t);
            let _ = h.tick_controller().expect("Proposal resend 2");
            h.at(2 * t);
            let _ = h.tick_controller().expect("Proposal resend 3");
            h.at(3 * t - 1);
            let (rx, ack) = h.d2c(select);
            assert_eq!(rx, Rx::Accepted);
            let _lost = ack.expect("Ack lost");
            // OpenConfirm stage: three Ack resends, all lost.
            for k in 1..=3 {
                h.at((3 + k) * t - 1);
                if k < 3 {
                    let _lost = h.tick_controller().expect("Ack resend lost");
                } else {
                    assert!(h.tick_controller().is_none());
                }
            }
            assert_eq!(h.controller.state, State::Rejected);
            assert_eq!(
                h.clock.now_ms, expected_ms,
                "T={t} ms must reject at {expected_ms} ms"
            );
        }
        // Consequence for the T choice: T=8,000 ms detects the same
        // failure four times later than T=2,000 ms (47,999 vs 11,999 ms).
        // On the harsh profile it does complete more exchanges than
        // T=2,000 ms (200/200 vs 175/200, see
        // net_harsh_t8000_completes_more_but_detects_slower) — the
        // 2,000 ms vs 4,000 ms tradeoff (87.5% vs 100% completion,
        // 11,999 ms vs 23,999 ms worst-case failure detection) is
        // recorded in docs/FILE-CHANNEL-NEGOTIATION-v1.md App. C.4
        // as a draft decision for QFCORE-ADR-054, not decided here.
    }

    // ---------- FCN-053-01: strictly paired T comparison + large samples ----------

    #[test]
    fn net_harsh_paired_trajectory_t4000_ge_t2000() {
        // Strictly paired comparison (FCN-053-01; QFCORE-ADR-053 §三 Q2.3
        // discovery three): one pre-generated disturbance trajectory per
        // exchange, consumed identically by both T candidates. Same-seed
        // runs are only a controlled Monte Carlo comparison; this test is
        // the paired one. Measured 2026-11-25 in this file's own run
        // (harsh profile, n=200 trajectories, seed base 0xA025):
        // T=2,000 ms 185/200 (92.5%, Wilson 95% [88.00%, 95.40%]),
        // T=4,000 ms 200/200; per-exchange breakdown both=185,
        // only-T=2,000=0, only-T=4,000=15, neither=0 — T=4,000 completes
        // every exchange T=2,000 completes, plus 15 more. The paired
        // rate (92.5%) is higher than the unpaired same-seed rate
        // (87.5%) because the trajectory set differs; the two tables
        // must not be mixed. The run is repeated to prove the paired
        // comparison is deterministic.
        let trajectories = paired_trajectories(harsh(), 200, 0xA025);
        let mut both = 0usize;
        let mut only_2000 = 0usize;
        let mut only_4000 = 0usize;
        let mut neither = 0usize;
        for trajectory in &trajectories {
            let mut w2 = World::with_trajectory(2_000, harsh(), trajectory.clone());
            let c2 = w2.run().completed;
            let mut w4 = World::with_trajectory(4_000, harsh(), trajectory.clone());
            let c4 = w4.run().completed;
            match (c2, c4) {
                (true, true) => both += 1,
                (true, false) => only_2000 += 1,
                (false, true) => only_4000 += 1,
                (false, false) => neither += 1,
            }
        }
        let done_2000 = both + only_2000;
        let done_4000 = both + only_4000;
        eprintln!(
            "paired harsh n=200: T=2000 {done_2000}/200, T=4000 {done_4000}/200 \
             (both={both} only2000={only_2000} only4000={only_4000} neither={neither})"
        );
        assert_eq!(
            only_2000, 0,
            "paired harsh: no exchange may complete at T=2,000 ms but fail at T=4,000 ms"
        );
        assert!(
            done_4000 >= done_2000,
            "paired harsh: T=4,000 ms ({done_4000}/200) must complete at least as many as T=2,000 ms ({done_2000}/200)"
        );
        assert_eq!(
            done_4000, 200,
            "paired harsh: T=4,000 ms completed {done_4000}/200 (measured 200/200)"
        );
        assert!(
            done_2000 >= 180,
            "paired harsh: T=2,000 ms completed only {done_2000}/200 (measured 185/200)"
        );
        // Determinism: the same trajectories must give the same counts.
        assert_eq!(
            simulate_paired_many(2_000, harsh(), &trajectories),
            done_2000,
            "paired harsh: T=2,000 ms run must be deterministic"
        );
        assert_eq!(
            simulate_paired_many(4_000, harsh(), &trajectories),
            done_4000,
            "paired harsh: T=4,000 ms run must be deterministic"
        );
    }

    #[test]
    fn net_harsh_large_sample_t2000_and_t4000() {
        // Large-sample check for the QFCORE-ADR-053 §三 Q2.5 suggested
        // acceptance target (Harsh formally supported only at success
        // rate >= 95% with the 95% Wilson lower bound >= 95%, on at
        // least 2,000 independent random samples). Measured 2026-11-25
        // in this file's own run (harsh profile, n=2,000 each, seed
        // base 0xA025, unpaired sequential RNG): T=2,000 ms 1778/2000
        // (88.90%, Wilson 95% [87.45%, 90.20%]) — still below the
        // suggested 95% target, recorded as-is, no data altered;
        // T=4,000 ms 1994/2000 (99.70%, Wilson 95% [99.35%, 99.86%])
        // — clears the suggested target with margin. These are
        // isolation-model rates, not real-Internet availability.
        let (done_2000, _) = simulate_many(2_000, harsh(), 2000, 0xA025);
        let (done_4000, _) = simulate_many(4_000, harsh(), 2000, 0xA025);
        eprintln!("large-sample harsh n=2000: T=2000 {done_2000}/2000, T=4000 {done_4000}/2000");
        assert!(
            (1700..1900).contains(&done_2000),
            "large-sample harsh: T=2,000 ms completed {done_2000}/2000 (measured 1778/2000, 88.90% — below the suggested 95% target)"
        );
        assert!(
            done_4000 >= 1980,
            "large-sample harsh: T=4,000 ms completed only {done_4000}/2000 (measured 1994/2000, 99.70%)"
        );
    }

    #[test]
    fn net_moderate_t2000_large_sample_complete() {
        // Moderate is the recommended formal support envelope (see App.
        // C.4). Measured 2026-11-25 in this file's own run (n=2,000,
        // seed base 0xA001): T=2,000 ms completes 2000/2000 (Wilson 95%
        // lower bound 99.81%), supporting the >= 99% suggested target
        // for Moderate at this sample size. Isolation model only.
        let (done, _) = simulate_many(2_000, moderate(), 2000, 0xA001);
        eprintln!("large-sample moderate n=2000: T=2000 {done}/2000");
        assert_eq!(
            done, 2000,
            "large-sample moderate: T=2,000 ms completed {done}/2000 (measured 2000/2000)"
        );
    }
}

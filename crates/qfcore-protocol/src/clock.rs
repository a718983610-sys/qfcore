//! S-05 monotonic clock (QFCORE Sprint 02, Phase A).
//!
//! All six F-06 timers — registration challenge (60 s), connect
//! credential (120 s), connect (30 s), first frame (15 s), lease
//! (30 s), idle (120 s) — plus the 10 s renewal interval and the
//! 300 s nonce retention, run on a **monotonic** clock
//! (`std::time::Instant` or an equivalent monotonic source).
//!
//! Rules (ADR-009 F-01 / F-06, taskbook §3 S-05):
//! - Wall clock (`SystemTime`) is used ONLY for logging and display,
//!   never for any deadline decision. A wall-clock jump — forward or
//!   backward, however large — cannot extend, shorten or reset a timer.
//! - Every timer runs independently: starting one timer never resets
//!   another. A transport interruption never pauses any timer: the
//!   lease keeps running while the transport is down and, on expiry,
//!   the session goes to `Closed` (never to `TransportLost` to buy
//!   more time).
//! - A deadline fires exactly when `now >= deadline` — at
//!   `deadline - 1` the timer is still live, at `deadline` it is
//!   expired. No early expiry, no grace delay.
//! - When several deadlines fire at once, safety closures win:
//!   revocation first, then lease expiry, then explicit termination,
//!   then the remaining timeouts (see [`prioritize_safety_actions`]).
//!
//! Testability: timers read time through the [`ClockSource`] trait.
//! Production code uses [`RealClock`] (an `Instant` anchor); tests use
//! [`FakeClock`], whose monotonic elapsed time and wall-clock offset
//! are adjusted independently, so a wall-clock jump can be injected
//! while the monotonic reading stands still (S-05-T1).

use crate::sync::MutexExt as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// Registration challenge validity (F-06): 60 s, single use.
pub const REGISTRATION_CHALLENGE_TIMEOUT: Duration = Duration::from_secs(60);
/// Connect credential validity (F-06): 120 s, single use.
pub const CONNECT_CREDENTIAL_TIMEOUT: Duration = Duration::from_secs(120);
/// Connect timeout (F-06): 30 s.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// First-frame timeout (F-06): 15 s.
pub const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(15);
/// Session lease lifetime (F-06): 30 s.
pub const LEASE_TIMEOUT: Duration = Duration::from_secs(30);
/// Session idle timeout (F-06): 120 s without a valid user action.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Lease renewal rhythm (F-06): the controlled end applies every 10 s.
pub const LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(10);
/// Nonce records are retained at least this long (F-06): 300 s.
/// A nonce is still unusable at exactly 300 s; only past 300 s may
/// its record be cleaned up.
pub const NONCE_RETENTION: Duration = Duration::from_secs(300);

/// One of the six independent F-06 timers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimerKind {
    /// Registration challenge, 60 s.
    RegistrationChallenge,
    /// Connect credential, 120 s.
    ConnectCredential,
    /// Connect, 30 s.
    Connect,
    /// First frame, 15 s.
    FirstFrame,
    /// Lease, 30 s.
    Lease,
    /// Idle, 120 s.
    Idle,
}

impl TimerKind {
    /// The frozen timeout for this timer (F-06).
    pub const fn timeout(self) -> Duration {
        match self {
            TimerKind::RegistrationChallenge => REGISTRATION_CHALLENGE_TIMEOUT,
            TimerKind::ConnectCredential => CONNECT_CREDENTIAL_TIMEOUT,
            TimerKind::Connect => CONNECT_TIMEOUT,
            TimerKind::FirstFrame => FIRST_FRAME_TIMEOUT,
            TimerKind::Lease => LEASE_TIMEOUT,
            TimerKind::Idle => IDLE_TIMEOUT,
        }
    }

    /// All six timers, in definition order.
    pub const ALL: [TimerKind; 6] = [
        TimerKind::RegistrationChallenge,
        TimerKind::ConnectCredential,
        TimerKind::Connect,
        TimerKind::FirstFrame,
        TimerKind::Lease,
        TimerKind::Idle,
    ];

    /// Priority among simultaneously expired timers: lower wins.
    /// The lease — the safety closure that bounds a live session —
    /// outranks every other timer. Revocation and explicit termination
    /// are not timers; they outrank all timers
    /// (see [`prioritize_safety_actions`]).
    const fn priority(self) -> u8 {
        match self {
            TimerKind::Lease => 0,
            TimerKind::Idle => 1,
            TimerKind::FirstFrame => 2,
            TimerKind::Connect => 3,
            TimerKind::ConnectCredential => 4,
            TimerKind::RegistrationChallenge => 5,
        }
    }
}

/// A source of time. `elapsed` is monotonic (never goes backward,
/// never jumps with the wall clock); `wall_now` is wall clock, for
/// logging and display only.
pub trait ClockSource: Send + Sync {
    /// Monotonic time elapsed since this clock's anchor.
    fn elapsed(&self) -> Duration;
    /// Current wall-clock time. Must NEVER be used for a deadline.
    fn wall_now(&self) -> SystemTime;
}

/// Production clock: `Instant` anchored at construction.
#[derive(Debug)]
pub struct RealClock {
    start: Instant,
    wall_anchor: SystemTime,
    start_elapsed: Duration,
}

impl RealClock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
            wall_anchor: SystemTime::now(),
            start_elapsed: Duration::ZERO,
        }
    }
}

impl Default for RealClock {
    fn default() -> Self {
        Self::new()
    }
}

impl ClockSource for RealClock {
    fn elapsed(&self) -> Duration {
        self.start_elapsed + self.start.elapsed()
    }

    fn wall_now(&self) -> SystemTime {
        self.wall_anchor + self.start.elapsed()
    }
}

/// Adjustable clock for tests (S-05-T1).
///
/// Monotonic elapsed time and the wall-clock offset are independent
/// knobs: [`FakeClock::advance`] moves only the monotonic reading,
/// [`FakeClock::shift_wall`] moves only the wall reading, so a test
/// can jump the wall clock by 10 minutes while the monotonic clock
/// stands still — exactly the S-05-T1 injection.
#[derive(Debug)]
pub struct FakeClock {
    inner: Mutex<FakeClockInner>,
}

#[derive(Debug)]
struct FakeClockInner {
    elapsed: Duration,
    wall_offset: Duration,
    wall_negative: bool,
}

impl FakeClock {
    /// A clock starting at monotonic 0 and wall time
    /// 2023-11-14T22:13:20Z (1_700_000_000 s after the epoch).
    /// The absolute wall value is arbitrary and fixed so test logs
    /// are reproducible; only wall *changes* matter.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(FakeClockInner {
                elapsed: Duration::ZERO,
                wall_offset: Duration::ZERO,
                wall_negative: false,
            }),
        }
    }

    /// Move the monotonic reading forward by `delta`.
    /// Never moves the wall reading.
    pub fn advance(&self, delta: Duration) {
        self.inner.lock_recover().elapsed += delta;
    }

    /// Set the monotonic reading directly (test convenience).
    pub fn set_elapsed(&self, elapsed: Duration) {
        self.inner.lock_recover().elapsed = elapsed;
    }

    /// Shift the wall-clock reading by `delta` (forward jump).
    /// Never moves the monotonic reading.
    pub fn shift_wall_forward(&self, delta: Duration) {
        let mut inner = self.inner.lock_recover();
        inner.wall_offset += delta;
        inner.wall_negative = false;
    }

    /// Shift the wall-clock reading backward by `delta`.
    /// Never moves the monotonic reading.
    pub fn shift_wall_backward(&self, delta: Duration) {
        let mut inner = self.inner.lock_recover();
        inner.wall_offset += delta;
        inner.wall_negative = true;
    }
}

impl Default for FakeClock {
    fn default() -> Self {
        Self::new()
    }
}

impl ClockSource for FakeClock {
    fn elapsed(&self) -> Duration {
        self.inner.lock_recover().elapsed
    }

    fn wall_now(&self) -> SystemTime {
        let inner = self.inner.lock_recover();
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000) + inner.elapsed;
        if inner.wall_negative {
            base.checked_sub(inner.wall_offset)
                .unwrap_or(SystemTime::UNIX_EPOCH)
        } else {
            base + inner.wall_offset
        }
    }
}

/// One reading of both clocks at the same instant, for test logs
/// (S-05-T1 requires the two readings before and after a wall jump
/// to be recorded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockReadings {
    /// Monotonic elapsed time — the only value deadlines use.
    pub monotonic_elapsed: Duration,
    /// Wall-clock time — logging / display only.
    pub wall_now: SystemTime,
}

/// Snapshot both clocks at once from any [`ClockSource`].
pub fn snapshot(clock: &dyn ClockSource) -> ClockReadings {
    ClockReadings {
        monotonic_elapsed: clock.elapsed(),
        wall_now: clock.wall_now(),
    }
}

/// One running timer: started at a monotonic instant, expiring at
/// `started_at + kind.timeout()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timer {
    kind: TimerKind,
    started_at: Duration,
    deadline: Duration,
}

impl Timer {
    /// Start `kind` at monotonic instant `now`.
    pub fn start(kind: TimerKind, now: Duration) -> Self {
        Self {
            kind,
            started_at: now,
            deadline: now + kind.timeout(),
        }
    }

    pub const fn kind(self) -> TimerKind {
        self.kind
    }

    pub const fn started_at(self) -> Duration {
        self.started_at
    }

    pub const fn deadline(self) -> Duration {
        self.deadline
    }

    /// Deadline rule (F-06): expired exactly when `now >= deadline`.
    pub fn is_expired(self, now: Duration) -> bool {
        now >= self.deadline
    }

    /// Time left until the deadline; zero once expired (saturating).
    pub fn remaining(self, now: Duration) -> Duration {
        self.deadline.saturating_sub(now)
    }
}

/// The six independent timers of one session, all read from one
/// monotonic [`ClockSource`]. Starting one timer never touches the
/// others; a transport interruption never touches any of them.
pub struct TimerSet {
    clock: Arc<dyn ClockSource>,
    timers: Vec<Timer>,
    /// True while the transport is down. Informational only: it has
    /// no effect on any timer (S-05-T3 — the clock does not stop).
    transport_down: bool,
}

impl TimerSet {
    pub fn new(clock: Arc<dyn ClockSource>) -> Self {
        Self {
            clock,
            timers: Vec::new(),
            transport_down: false,
        }
    }

    /// Current monotonic reading (the only value deadlines use).
    pub fn now(&self) -> Duration {
        self.clock.elapsed()
    }

    /// Snapshot both clocks (wall reading for logs only).
    pub fn snapshot(&self) -> ClockReadings {
        snapshot(self.clock.as_ref())
    }

    /// Start `kind` now. If a timer of the same kind is already
    /// running it is replaced; timers of other kinds are untouched.
    pub fn start(&mut self, kind: TimerKind) -> Timer {
        let timer = Timer::start(kind, self.now());
        self.timers.retain(|t| t.kind() != kind);
        self.timers.push(timer);
        timer
    }

    /// Start all six timers now (each from the same `now`).
    pub fn start_all(&mut self) -> Vec<Timer> {
        TimerKind::ALL.iter().map(|&k| self.start(k)).collect()
    }

    /// The running timer of `kind`, if any.
    pub fn timer(&self, kind: TimerKind) -> Option<Timer> {
        self.timers.iter().copied().find(|t| t.kind() == kind)
    }

    /// Whether the timer of `kind` is expired at the current
    /// monotonic instant (`now >= deadline`).
    pub fn is_expired(&self, kind: TimerKind) -> bool {
        self.timer(kind).is_some_and(|t| t.is_expired(self.now()))
    }

    /// Whether the timer of `kind` is expired at monotonic instant
    /// `now` (explicit instant, for boundary tests).
    pub fn is_expired_at(&self, kind: TimerKind, now: Duration) -> bool {
        self.timer(kind).is_some_and(|t| t.is_expired(now))
    }

    /// All expired timer kinds at the current instant, ordered by
    /// safety priority (lease first). Empty when nothing expired.
    pub fn expired_now(&self) -> Vec<TimerKind> {
        self.expired_at(self.now())
    }

    /// All expired timer kinds at monotonic instant `now`, ordered
    /// by safety priority (lease first).
    pub fn expired_at(&self, now: Duration) -> Vec<TimerKind> {
        let mut expired: Vec<TimerKind> = self
            .timers
            .iter()
            .copied()
            .filter(|t| t.is_expired(now))
            .map(|t| t.kind())
            .collect();
        expired.sort_by_key(|k| k.priority());
        expired
    }

    /// Record a transport interruption. This deliberately does
    /// nothing to any timer: the monotonic clock does not stop when
    /// the network drops (F-01 / S-05-T3). The flag exists only so
    /// callers and tests can observe that the interruption happened
    /// while the timers kept running.
    pub fn on_transport_lost(&mut self) {
        self.transport_down = true;
    }

    /// Record transport recovery. Also touches no timer.
    pub fn on_transport_recovered(&mut self) {
        self.transport_down = false;
    }

    pub const fn transport_down(&self) -> bool {
        self.transport_down
    }
}

/// A safety closure that may have to run when deadlines coincide.
/// Timer expiries are only part of the picture: revocation and an
/// explicit user termination are events, not timers, and they
/// outrank every timer expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SafetyAction {
    /// Authorization revoked — highest priority.
    Revocation,
    /// Lease expired — the session must close at once.
    LeaseExpired,
    /// Explicit termination (user closed the session).
    ExplicitTermination,
    /// Idle timeout fired.
    IdleExpired,
    /// Connect timeout fired.
    ConnectExpired,
    /// First-frame timeout fired.
    FirstFrameExpired,
    /// Connect credential expired.
    ConnectCredentialExpired,
    /// Registration challenge expired.
    RegistrationChallengeExpired,
}

impl SafetyAction {
    /// Priority among simultaneous safety actions: lower wins.
    const fn priority(self) -> u8 {
        match self {
            SafetyAction::Revocation => 0,
            SafetyAction::LeaseExpired => 1,
            SafetyAction::ExplicitTermination => 2,
            SafetyAction::IdleExpired => 3,
            SafetyAction::FirstFrameExpired => 4,
            SafetyAction::ConnectExpired => 5,
            SafetyAction::ConnectCredentialExpired => 6,
            SafetyAction::RegistrationChallengeExpired => 7,
        }
    }

    /// The timer kind this action corresponds to, if it is a timer
    /// expiry at all (`None` for revocation / explicit termination).
    pub const fn timer_kind(self) -> Option<TimerKind> {
        match self {
            SafetyAction::LeaseExpired => Some(TimerKind::Lease),
            SafetyAction::IdleExpired => Some(TimerKind::Idle),
            SafetyAction::FirstFrameExpired => Some(TimerKind::FirstFrame),
            SafetyAction::ConnectExpired => Some(TimerKind::Connect),
            SafetyAction::ConnectCredentialExpired => Some(TimerKind::ConnectCredential),
            SafetyAction::RegistrationChallengeExpired => Some(TimerKind::RegistrationChallenge),
            SafetyAction::Revocation | SafetyAction::ExplicitTermination => None,
        }
    }
}

/// When several safety actions are due at once, return the one to
/// execute first: revocation, then lease expiry, then explicit
/// termination, then the remaining timeouts by timer priority.
/// Returns `None` when no action is due.
pub fn prioritize_safety_actions(actions: &[SafetyAction]) -> Option<SafetyAction> {
    actions.iter().copied().min_by_key(|a| a.priority())
}

/// Whether a nonce seen at monotonic instant `seen_at` may be
/// cleaned up at monotonic instant `now`.
///
/// The retention window is 300 s and the boundary is inclusive:
/// at exactly `seen_at + 300 s` the nonce is still retained and a
/// replay must still be refused; only strictly past 300 s may the
/// record be dropped (F-06 / taskbook S-04-T2 rule, reused here so
/// the clock module owns the boundary in one place).
pub fn nonce_record_may_be_cleaned(seen_at: Duration, now: Duration) -> bool {
    now > seen_at + NONCE_RETENTION
}

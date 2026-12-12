//! Registration / login failure rate limiting (ADR-010 §三 Q-1).
//!
//! Model only: fixed-window failure buckets with an injectable
//! monotonic clock. Every method takes `now_ms: u64` explicitly —
//! there is no real clock, no sleep, and no wall time here. Tests
//! advance time by passing larger `now_ms` values (fake clock).
//!
//! The Q-1 bucket rules are the single definition in
//! [`crate::contract`] (`RATE_LIMIT_*`); this module only applies
//! them. Registration and login are counted separately; account,
//! device and source address each get an independent bucket.
//!
//! The IPC three-tier limiter ([`IpcRateLimitStore`], ADR-013 v2
//! §三.9) lives in this file too because it reuses the same
//! [`FailureBucket`] mechanism — but it is a separate limiter with
//! its own frozen rules ([`crate::contract::RATE_LIMIT_IPC_CALLER`],
//! [`crate::contract::RATE_LIMIT_IPC_BROKER_GLOBAL`]) and its own store. Q-1 buckets
//! must never be reused to stand in for IPC limits: the counted
//! objects, windows and cooldowns are all different (ADR-006
//! §2.7.2).
//!
//! Anti-lockout rules (frozen by the ruling):
//! * buckets are keyed per (identity, source): failures from a
//!   stranger source land in a different bucket and can never freeze
//!   the account's own bucket, and no bucket here ever freezes an
//!   account permanently — cooling is always time-bounded;
//! * an existing authenticated session is never invalidated by
//!   strangers' login guesses: this module holds no session state at
//!   all (see the `Session` test in this file);
//! * a refused attempt reports a uniform `retry_after_ms` and never
//!   reveals whether the account / device id exists: unknown and
//!   known identities get the identical decision shape.
//!
//! Out of model scope (deployment rules, not Rust-testable here):
//! the `source` passed in must be the real source supplied by a
//! trusted ingress — never a client-supplied `X-Forwarded-For` — and
//! in a multi-node deployment the buckets must be shared, so changing
//! node cannot clear the failure count. Both are G2 service work.

use crate::contract::{
    RateLimitRule, RATE_LIMIT_DEVICE_REGISTRATION_CHALLENGE, RATE_LIMIT_DEVICE_REGISTRATION_IP,
    RATE_LIMIT_IPC_BROKER_GLOBAL, RATE_LIMIT_IPC_CALLER, RATE_LIMIT_LOGIN_ACCOUNT,
    RATE_LIMIT_LOGIN_IP,
};
use std::collections::HashMap;

/// What a rate-limit check decided.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum RateLimitDecision {
    /// The attempt may proceed. `alert` is true once the alert
    /// threshold is reached inside the window (the attempt is still
    /// allowed — the alert is a signal, not a refusal).
    Allowed {
        /// Whether the alert threshold is reached in the window.
        alert: bool,
    },
    /// The attempt is refused until the cooldown expires.
    Cooling {
        /// Milliseconds until attempts are allowed again.
        retry_after_ms: u64,
    },
}

impl RateLimitDecision {
    /// Whether the attempt may proceed.
    pub const fn is_allowed(self) -> bool {
        matches!(self, RateLimitDecision::Allowed { .. })
    }

    /// Whether the alert threshold is reached (only meaningful when
    /// allowed; a cooling decision carries no alert flag).
    pub const fn alert(self) -> bool {
        matches!(self, RateLimitDecision::Allowed { alert: true })
    }
}

/// One fixed-window failure bucket for a single key.
#[derive(Debug, Clone)]
pub struct FailureBucket {
    rule: RateLimitRule,
    /// Failure timestamps (monotonic ms) recorded in this bucket.
    failures: Vec<u64>,
    /// Monotonic ms until which attempts are refused, if cooling.
    cooled_until_ms: Option<u64>,
}

impl FailureBucket {
    /// A fresh bucket under `rule`.
    pub fn new(rule: RateLimitRule) -> Self {
        Self {
            rule,
            failures: Vec::new(),
            cooled_until_ms: None,
        }
    }

    /// The rule this bucket applies.
    pub const fn rule(&self) -> RateLimitRule {
        self.rule
    }

    /// Failures currently counted inside the window at `now_ms`
    /// (boundary: a failure exactly `window_ms` old still counts).
    pub fn failures_in_window(&self, now_ms: u64) -> usize {
        self.failures
            .iter()
            .filter(|&&seen_at| now_ms.saturating_sub(seen_at) <= self.rule.window_ms)
            .count()
    }

    /// Check the bucket without recording anything.
    pub fn check(&self, now_ms: u64) -> RateLimitDecision {
        if let Some(until) = self.cooled_until_ms {
            if now_ms < until {
                return RateLimitDecision::Cooling {
                    retry_after_ms: until - now_ms,
                };
            }
        }
        RateLimitDecision::Allowed {
            alert: self.failures_in_window(now_ms) as u32 >= self.rule.alert_threshold,
        }
    }

    /// Record one failure at `now_ms` and return the decision for the
    /// next attempt. Reaching `max_failures` inside the window starts
    /// the cooldown at once; the cooldown ends exactly at
    /// `now_ms + cooldown_ms`, after which the bucket starts fresh.
    pub fn record_failure(&mut self, now_ms: u64) -> RateLimitDecision {
        if let Some(until) = self.cooled_until_ms {
            if now_ms < until {
                return RateLimitDecision::Cooling {
                    retry_after_ms: until - now_ms,
                };
            }
            // Cooldown expired: the bucket starts fresh.
            self.cooled_until_ms = None;
            self.failures.clear();
        }
        self.prune(now_ms);
        self.failures.push(now_ms);
        if self.failures.len() as u32 >= self.rule.max_failures {
            self.cooled_until_ms = Some(now_ms + self.rule.cooldown_ms);
            return RateLimitDecision::Cooling {
                retry_after_ms: self.rule.cooldown_ms,
            };
        }
        RateLimitDecision::Allowed {
            alert: self.failures.len() as u32 >= self.rule.alert_threshold,
        }
    }

    /// Record a verified success: the failure count for this bucket is
    /// cleared (a success proves the identity, so past failures no
    /// longer count against it). A cooling bucket is also lifted: a
    /// success can only be recorded out-of-band while cooling, and it
    /// proves the key is legitimate.
    pub fn record_success(&mut self) {
        self.failures.clear();
        self.cooled_until_ms = None;
    }

    fn prune(&mut self, now_ms: u64) {
        let window = self.rule.window_ms;
        self.failures
            .retain(|&seen_at| now_ms.saturating_sub(seen_at) <= window);
    }

    /// Idle = no failure inside the window and not cooling: the
    /// bucket decides exactly like an unknown key, so the store may
    /// forget it without changing any decision (P1-11 bound).
    fn is_idle(&self, now_ms: u64) -> bool {
        self.cooled_until_ms.is_none_or(|until| now_ms >= until)
            && self.failures_in_window(now_ms) == 0
    }

    fn is_cooling(&self, now_ms: u64) -> bool {
        self.cooled_until_ms.is_some_and(|until| now_ms < until)
    }

    fn last_activity_ms(&self) -> u64 {
        self.failures.iter().copied().max().unwrap_or(0)
    }
}

/// Hard cap on buckets per rate-limit map (P1-11): keys are
/// attacker-influenced (account/device ids, source addresses), so
/// an unbounded map is a memory-exhaustion vector. Idle buckets
/// are pruned first; at the cap the oldest-activity bucket is
/// evicted (idle, then non-cooling, then cooling last).
pub const RATE_LIMIT_MAX_BUCKETS: usize = 16_384;

/// Prune idle buckets at most once per this caller-time interval
/// (amortizes the retain scan under a key-rotation flood).
const RATE_LIMIT_PRUNE_INTERVAL_MS: u64 = 60_000;

fn bound_buckets<K: Clone + Eq + std::hash::Hash>(
    map: &mut HashMap<K, FailureBucket>,
    now_ms: u64,
    last_prune_ms: &mut u64,
) {
    if map.len() > 1_024 && now_ms.saturating_sub(*last_prune_ms) >= RATE_LIMIT_PRUNE_INTERVAL_MS {
        *last_prune_ms = now_ms;
        map.retain(|_, bucket| !bucket.is_idle(now_ms));
    }
    if map.len() >= RATE_LIMIT_MAX_BUCKETS {
        // Evict a batch (down to cap - 1024) in one pass so a
        // key-rotation flood cannot force an O(n) scan per record.
        // Prefer idle, then oldest non-cooling, then oldest cooling.
        // The per-IP/global companion bucket still charges the same
        // source, so eviction never fully resets a flooding source.
        let mut ranked: Vec<(bool, bool, u64, K)> = map
            .iter()
            .map(|(k, b)| {
                (
                    !b.is_idle(now_ms),
                    b.is_cooling(now_ms),
                    b.last_activity_ms(),
                    k.clone(),
                )
            })
            .collect();
        ranked.sort_by_key(|(non_idle, cooling, activity, _)| (*non_idle, *cooling, *activity));
        let evict = map.len() - (RATE_LIMIT_MAX_BUCKETS - 1_024);
        for (_, _, _, key) in ranked.into_iter().take(evict) {
            map.remove(&key);
        }
    }
}

/// The stricter of two decisions: cooling wins (longest retry wins),
/// otherwise an alert in either bucket raises the alert.
fn stricter(first: RateLimitDecision, second: RateLimitDecision) -> RateLimitDecision {
    match (first, second) {
        (
            RateLimitDecision::Cooling {
                retry_after_ms: first_ms,
            },
            RateLimitDecision::Cooling {
                retry_after_ms: second_ms,
            },
        ) => RateLimitDecision::Cooling {
            retry_after_ms: first_ms.max(second_ms),
        },
        (cooling @ RateLimitDecision::Cooling { .. }, _)
        | (_, cooling @ RateLimitDecision::Cooling { .. }) => cooling,
        (
            RateLimitDecision::Allowed { alert: first_alert },
            RateLimitDecision::Allowed {
                alert: second_alert,
            },
        ) => RateLimitDecision::Allowed {
            alert: first_alert || second_alert,
        },
    }
}

/// All four Q-1 buckets, keyed by identity + source.
///
/// `source` is the real source address as supplied by a trusted
/// ingress — never a client-supplied `X-Forwarded-For` (see the module
/// docs). Registration and login buckets are fully independent.
#[derive(Debug, Default)]
pub struct RateLimitStore {
    /// Device registration challenge buckets, keyed by
    /// (device_id, source).
    device_challenge: HashMap<(String, String), FailureBucket>,
    /// Device registration buckets, keyed by source IP.
    device_ip: HashMap<String, FailureBucket>,
    /// Login buckets, keyed by (account_id, source).
    login_account: HashMap<(String, String), FailureBucket>,
    /// Login buckets, keyed by source IP.
    login_ip: HashMap<String, FailureBucket>,
    /// Per-map prune stamps (a shared stamp would let the first
    /// map's prune suppress the second map's).
    last_prune_ms: [u64; 4],
}

impl RateLimitStore {
    /// An empty store (no buckets yet; unknown keys decide
    /// `Allowed { alert: false }`, exactly like known idle keys).
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a device-registration challenge failure for
    /// (`device_id`, `source`) at `now_ms`. Both the per-device and
    /// the per-IP bucket are charged; the stricter decision wins.
    pub fn record_device_registration_failure(
        &mut self,
        device_id: &str,
        source: &str,
        now_ms: u64,
    ) -> RateLimitDecision {
        bound_buckets(
            &mut self.device_challenge,
            now_ms,
            &mut self.last_prune_ms[0],
        );
        bound_buckets(&mut self.device_ip, now_ms, &mut self.last_prune_ms[1]);
        let device = self
            .device_challenge
            .entry((device_id.to_string(), source.to_string()))
            .or_insert_with(|| FailureBucket::new(RATE_LIMIT_DEVICE_REGISTRATION_CHALLENGE));
        let device_decision = device.record_failure(now_ms);
        let ip = self
            .device_ip
            .entry(source.to_string())
            .or_insert_with(|| FailureBucket::new(RATE_LIMIT_DEVICE_REGISTRATION_IP));
        let ip_decision = ip.record_failure(now_ms);
        stricter(device_decision, ip_decision)
    }

    /// Check a device-registration attempt without recording it.
    pub fn check_device_registration(
        &self,
        device_id: &str,
        source: &str,
        now_ms: u64,
    ) -> RateLimitDecision {
        let device = self
            .device_challenge
            .get(&(device_id.to_string(), source.to_string()))
            .map(|bucket| bucket.check(now_ms))
            .unwrap_or(RateLimitDecision::Allowed { alert: false });
        let ip = self
            .device_ip
            .get(source)
            .map(|bucket| bucket.check(now_ms))
            .unwrap_or(RateLimitDecision::Allowed { alert: false });
        stricter(device, ip)
    }

    /// Total buckets held across the four maps (P1-11 soak gauge).
    pub fn bucket_count(&self) -> usize {
        self.device_challenge.len()
            + self.device_ip.len()
            + self.login_account.len()
            + self.login_ip.len()
    }

    /// Record a verified device registration for (`device_id`,
    /// `source`): the per-device bucket resets. The per-IP bucket is
    /// shared with other devices and is NOT reset by one success.
    pub fn record_device_registration_success(&mut self, device_id: &str, source: &str) {
        if let Some(bucket) = self
            .device_challenge
            .get_mut(&(device_id.to_string(), source.to_string()))
        {
            bucket.record_success();
        }
    }

    /// Record a login failure for (`account_id`, `source`) at
    /// `now_ms`. Both the per-account and the per-IP bucket are
    /// charged; the stricter decision wins.
    pub fn record_login_failure(
        &mut self,
        account_id: &str,
        source: &str,
        now_ms: u64,
    ) -> RateLimitDecision {
        bound_buckets(&mut self.login_account, now_ms, &mut self.last_prune_ms[2]);
        bound_buckets(&mut self.login_ip, now_ms, &mut self.last_prune_ms[3]);
        let account = self
            .login_account
            .entry((account_id.to_string(), source.to_string()))
            .or_insert_with(|| FailureBucket::new(RATE_LIMIT_LOGIN_ACCOUNT));
        let account_decision = account.record_failure(now_ms);
        let ip = self
            .login_ip
            .entry(source.to_string())
            .or_insert_with(|| FailureBucket::new(RATE_LIMIT_LOGIN_IP));
        let ip_decision = ip.record_failure(now_ms);
        stricter(account_decision, ip_decision)
    }

    /// Check a login attempt without recording it.
    pub fn check_login(&self, account_id: &str, source: &str, now_ms: u64) -> RateLimitDecision {
        let account = self
            .login_account
            .get(&(account_id.to_string(), source.to_string()))
            .map(|bucket| bucket.check(now_ms))
            .unwrap_or(RateLimitDecision::Allowed { alert: false });
        let ip = self
            .login_ip
            .get(source)
            .map(|bucket| bucket.check(now_ms))
            .unwrap_or(RateLimitDecision::Allowed { alert: false });
        stricter(account, ip)
    }

    /// Record a verified login for (`account_id`, `source`): the
    /// per-account bucket resets. The per-IP bucket is shared with
    /// other accounts and is NOT reset by one success.
    pub fn record_login_success(&mut self, account_id: &str, source: &str) {
        if let Some(bucket) = self
            .login_account
            .get_mut(&(account_id.to_string(), source.to_string()))
        {
            bucket.record_success();
        }
    }
}

// ---------------------------------------------------------------------------
// IPC rate limiting (ADR-013 v2 §三.9, QFCORE-ADR-013 Q9, frozen;
// ADR-006 §2.7.2). Model only, same fake-clock discipline as the
// Q-1 store above: every method takes `now_ms: u64` explicitly —
// no real clock, no sleep, no wall time.
// ---------------------------------------------------------------------------

/// Which IPC channel a call arrived on. IPC-A (control) and IPC-B
/// (signature) are accounted separately: a caller cooling on one
/// channel is not cooled on the other, and failures on one channel
/// never fill the other channel's per-caller bucket. The single
/// per-Broker global bucket, by contrast, counts failures on both
/// channels: the ruling says "single Broker, 60 seconds, 30
/// failures (all callers combined)", not "per channel".
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum IpcChannel {
    /// IPC-A control channel: QFCore service ↔ new user-session Agent.
    Control,
    /// IPC-B signature channel: Agent / QFCore service ↔ Broker.
    Signature,
}

/// An IPC caller, identified only by what the operating system
/// vouches for. There is deliberately no constructor that takes a
/// client-reported PID, SID string or process name: those are
/// forgeable and must never be used as the limiter's bucket key
/// (ADR-013 v2 §三.9, "caller identification"; ADR-006 §2.7.2).
/// The trusted identity is the Windows access token / service
/// identity captured by the IPC endpoint at connection time; the
/// model stores it as an opaque string supplied by that trusted
/// endpoint, never by the caller itself.
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub enum IpcCallerId {
    /// A verified caller: the opaque identity derived from its
    /// trusted Windows access token / service identity.
    Authenticated(String),
    /// Anonymous or unidentifiable requests. All such requests share
    /// one bucket on purpose: they must never be mixed into a
    /// verified caller's bucket, and a flood of anonymous failures
    /// must never cool an authenticated caller.
    Unauthenticated,
}

impl IpcCallerId {
    /// A verified caller from its trusted token / service identity.
    pub fn authenticated(identity: &str) -> Self {
        Self::Authenticated(identity.to_string())
    }
}

/// IPC three-tier limiter for one Broker (ADR-013 Q9 frozen values,
/// see [`RATE_LIMIT_IPC_CALLER`] and
/// [`RATE_LIMIT_IPC_BROKER_GLOBAL`]).
///
/// * Per-caller buckets (档位 A + B) are keyed by
///   ([`IpcChannel`], [`IpcCallerId`]): 5 failures in 60 s refuse
///   that caller's new requests on that channel for 120 s; 3
///   failures raise the alert (a signal, not a refusal).
/// * One global bucket (档位 C) counts every failure at this Broker
///   across both channels and all callers: 30 failures in 60 s
///   limit *new unauthenticated* requests for 60 s.
/// * The global bucket never refuses an already-authenticated
///   caller's new request and never interrupts an established
///   authenticated session: this store holds no session state at
///   all, and `check_ipc_request` consults the global bucket only
///   for [`IpcCallerId::Unauthenticated`].
/// * Already-authorized emergency actions (emergency revocation,
///   session close, local safety stop-loss) bypass the limiter
///   entirely: they never consult any bucket here. The bypass is
///   explicit — see [`IpcRateLimitStore::check_emergency_action`] —
///   so a test can pin it, rather than relying on "no code path
///   happens to call the limiter".
#[derive(Debug, Default)]
pub struct IpcRateLimitStore {
    /// Per-caller buckets, keyed by (channel, caller).
    per_caller: HashMap<(IpcChannel, IpcCallerId), FailureBucket>,
    /// Single per-Broker global bucket (all callers, both channels).
    global: Option<FailureBucket>,
    last_prune_ms: u64,
}

impl IpcRateLimitStore {
    /// An empty store (no buckets yet; unknown keys decide
    /// `Allowed { alert: false }`, exactly like known idle keys).
    pub fn new() -> Self {
        Self::default()
    }

    fn per_caller_bucket(
        &mut self,
        channel: IpcChannel,
        caller: &IpcCallerId,
    ) -> &mut FailureBucket {
        self.per_caller
            .entry((channel, caller.clone()))
            .or_insert_with(|| FailureBucket::new(RATE_LIMIT_IPC_CALLER))
    }

    fn global_bucket(&mut self) -> &mut FailureBucket {
        self.global
            .get_or_insert_with(|| FailureBucket::new(RATE_LIMIT_IPC_BROKER_GLOBAL))
    }

    /// Record one IPC authentication failure for (`channel`,
    /// `caller`) at `now_ms`. Both the per-caller bucket and the
    /// global bucket are charged; the returned decision is the one
    /// that applies to the *same caller's* next new request: the
    /// per-caller decision for an authenticated caller (the global
    /// bucket never refuses them), the stricter of the two for an
    /// unauthenticated caller.
    pub fn record_ipc_failure(
        &mut self,
        channel: IpcChannel,
        caller: &IpcCallerId,
        now_ms: u64,
    ) -> RateLimitDecision {
        bound_buckets(&mut self.per_caller, now_ms, &mut self.last_prune_ms);
        let caller_decision = self
            .per_caller_bucket(channel, caller)
            .record_failure(now_ms);
        let global_decision = self.global_bucket().record_failure(now_ms);
        match caller {
            IpcCallerId::Authenticated(_) => caller_decision,
            IpcCallerId::Unauthenticated => stricter(caller_decision, global_decision),
        }
    }

    /// Check a new IPC request from (`channel`, `caller`) without
    /// recording it. An authenticated caller is judged by its
    /// per-caller bucket only; an unauthenticated caller by its
    /// shared bucket and the global bucket, stricter wins.
    pub fn check_ipc_request(
        &self,
        channel: IpcChannel,
        caller: &IpcCallerId,
        now_ms: u64,
    ) -> RateLimitDecision {
        let caller_decision = self
            .per_caller
            .get(&(channel, caller.clone()))
            .map(|bucket| bucket.check(now_ms))
            .unwrap_or(RateLimitDecision::Allowed { alert: false });
        match caller {
            IpcCallerId::Authenticated(_) => caller_decision,
            IpcCallerId::Unauthenticated => {
                let global_decision = self
                    .global
                    .as_ref()
                    .map(|bucket| bucket.check(now_ms))
                    .unwrap_or(RateLimitDecision::Allowed { alert: false });
                stricter(caller_decision, global_decision)
            }
        }
    }

    /// Record a verified IPC authentication for (`channel`,
    /// `caller`): that caller's per-caller bucket resets. The
    /// global bucket is shared with all other callers and is NOT
    /// reset by one success (same rule as the Q-1 per-IP buckets).
    pub fn record_ipc_success(&mut self, channel: IpcChannel, caller: &IpcCallerId) {
        if let Some(bucket) = self.per_caller.get_mut(&(channel, caller.clone())) {
            bucket.record_success();
        }
    }

    /// Whether an already-authorized emergency action (emergency
    /// revocation, session close, local safety stop-loss) may
    /// proceed at `now_ms`. Always allowed, by design: emergency
    /// actions travel an independent channel and are never subject
    /// to the A / C tiers, no matter how many unauthenticated
    /// failures have piled up. This method consults no bucket and
    /// records nothing; it exists so the bypass is an explicit,
    /// testable decision instead of an implicit absence of a call.
    /// `now_ms` is accepted for call-site symmetry with the other
    /// checks and is intentionally unused.
    pub fn check_emergency_action(&self, _now_ms: u64) -> RateLimitDecision {
        RateLimitDecision::Allowed { alert: false }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, AuthorizationSnapshot, Capability, Session, SessionEvent, SessionState};

    /// Full-capability synthetic authorization (MODEL ONLY, see
    /// `authorization.rs`).
    fn full_authorization(session_id: [u8; 16], generation: u64) -> AuthorizationSnapshot {
        AuthorizationSnapshot::synthetic(
            "acct-1",
            "dev-1",
            session_id,
            generation,
            &[
                Capability::ViewDesktop,
                Capability::InputKeyboard,
                Capability::InputPointer,
                Capability::ClipboardRead,
                Capability::ClipboardWrite,
                Capability::FileRead,
                Capability::FileWrite,
            ],
            [1u8; 16],
            0,
            120_000,
        )
        .unwrap()
    }

    fn reach_input_ready() -> Session {
        let mut session = Session::new();
        let session_id = session.session_id();
        session.attach_authorization(full_authorization(session_id, 1));
        for event in [
            SessionEvent::AuthorizationApproved,
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            session.apply(event).unwrap();
        }
        session
    }

    #[test]
    fn q1_device_challenge_bucket_threshold_alert_and_cooldown() {
        // Rule: 5 failures in 10 min, cool 15 min, alert at 3.
        assert_eq!(
            RATE_LIMIT_DEVICE_REGISTRATION_CHALLENGE,
            RateLimitRule {
                window_ms: 600_000,
                max_failures: 5,
                cooldown_ms: 900_000,
                alert_threshold: 3,
            }
        );
        let mut store = RateLimitStore::new();
        let mut now_ms = 0u64;
        let first = store.record_device_registration_failure("dev-1", "10.0.0.1", now_ms);
        assert_eq!(first, RateLimitDecision::Allowed { alert: false });
        now_ms += 1_000;
        assert_eq!(
            store.record_device_registration_failure("dev-1", "10.0.0.1", now_ms),
            RateLimitDecision::Allowed { alert: false }
        );
        now_ms += 1_000;
        assert_eq!(
            store.record_device_registration_failure("dev-1", "10.0.0.1", now_ms),
            RateLimitDecision::Allowed { alert: true },
            "3rd failure in 10 min raises the alert"
        );
        now_ms += 1_000;
        assert_eq!(
            store.record_device_registration_failure("dev-1", "10.0.0.1", now_ms),
            RateLimitDecision::Allowed { alert: true }
        );
        now_ms += 1_000;
        assert_eq!(
            store.record_device_registration_failure("dev-1", "10.0.0.1", now_ms),
            RateLimitDecision::Cooling {
                retry_after_ms: 900_000
            },
            "5th failure in 10 min starts the 15 min cooldown"
        );
        // 1 ms into the cooldown: still refused, Retry-After counts down.
        assert_eq!(
            store.check_device_registration("dev-1", "10.0.0.1", now_ms + 1),
            RateLimitDecision::Cooling {
                retry_after_ms: 899_999
            }
        );
        // Exactly at the cooldown end the bucket accepts again.
        assert_eq!(
            store.check_device_registration("dev-1", "10.0.0.1", now_ms + 900_000),
            RateLimitDecision::Allowed { alert: false }
        );
        // A failure after the cooldown starts a fresh count.
        assert_eq!(
            store.record_device_registration_failure("dev-1", "10.0.0.1", now_ms + 900_000),
            RateLimitDecision::Allowed { alert: false }
        );
    }

    #[test]
    fn q1_device_ip_bucket_threshold() {
        // Rule: 20 failures in 10 min from one IP, cool 10 min.
        assert_eq!(
            RATE_LIMIT_DEVICE_REGISTRATION_IP,
            RateLimitRule {
                window_ms: 600_000,
                max_failures: 20,
                cooldown_ms: 600_000,
                alert_threshold: 10,
            }
        );
        let mut store = RateLimitStore::new();
        // Vary the device per attempt so the per-device bucket never
        // trips: only the shared per-IP bucket is being exercised here.
        for attempt in 1..=20u32 {
            let device = format!("dev-{attempt}");
            let decision =
                store.record_device_registration_failure(&device, "10.0.0.9", u64::from(attempt));
            if attempt < 10 {
                assert_eq!(decision, RateLimitDecision::Allowed { alert: false });
            } else if attempt < 20 {
                assert_eq!(decision, RateLimitDecision::Allowed { alert: true });
            } else {
                assert_eq!(
                    decision,
                    RateLimitDecision::Cooling {
                        retry_after_ms: 600_000
                    }
                );
            }
        }
    }

    #[test]
    fn q1_login_account_bucket_window_is_15_minutes() {
        // Rule: 5 failures in 15 min, cool 15 min, alert at 3.
        assert_eq!(
            RATE_LIMIT_LOGIN_ACCOUNT,
            RateLimitRule {
                window_ms: 900_000,
                max_failures: 5,
                cooldown_ms: 900_000,
                alert_threshold: 3,
            }
        );
        let mut store = RateLimitStore::new();
        // Five failures spread over the 15-minute window still trip it.
        for (index, at_ms) in [0u64, 200_000, 400_000, 600_000, 800_000]
            .into_iter()
            .enumerate()
        {
            let decision = store.record_login_failure("acct-1", "10.0.0.2", at_ms);
            if index < 4 {
                assert!(decision.is_allowed());
            } else {
                assert_eq!(
                    decision,
                    RateLimitDecision::Cooling {
                        retry_after_ms: 900_000
                    }
                );
            }
        }
        // Window boundary: a failure exactly 15 min old still counts.
        let mut bucket = FailureBucket::new(RATE_LIMIT_LOGIN_ACCOUNT);
        bucket.record_failure(0);
        assert_eq!(bucket.failures_in_window(900_000), 1);
        // 1 ms past the window it no longer counts.
        assert_eq!(bucket.failures_in_window(900_001), 0);
    }

    #[test]
    fn q1_login_ip_bucket_threshold() {
        // Rule: 30 failures in 10 min from one IP, cool 10 min.
        assert_eq!(
            RATE_LIMIT_LOGIN_IP,
            RateLimitRule {
                window_ms: 600_000,
                max_failures: 30,
                cooldown_ms: 600_000,
                alert_threshold: 10,
            }
        );
        let mut store = RateLimitStore::new();
        // Vary the account per attempt so no single per-account bucket
        // trips: only the shared per-IP bucket is being exercised here.
        for attempt in 1..=30u32 {
            let account = format!("acct-{attempt}");
            let decision = store.record_login_failure(&account, "10.0.0.3", u64::from(attempt));
            if attempt < 30 {
                assert!(decision.is_allowed());
            } else {
                assert_eq!(
                    decision,
                    RateLimitDecision::Cooling {
                        retry_after_ms: 600_000
                    }
                );
            }
        }
        // A different account from the same cooled IP is refused too
        // (IP limit is an auxiliary defence), but only until the
        // 10-minute cooldown expires — never permanently.
        assert_eq!(
            store.check_login("acct-other", "10.0.0.3", 100),
            RateLimitDecision::Cooling {
                retry_after_ms: 599_930
            }
        );
        assert_eq!(
            store.check_login("acct-other", "10.0.0.3", 600_030),
            RateLimitDecision::Allowed { alert: false }
        );
    }

    #[test]
    fn q1_stranger_source_failures_never_freeze_the_account() {
        // The account bucket is keyed by (account, source): guessing
        // from a stranger IP fills a different bucket and can never
        // freeze the account's own source — and no bucket here is ever
        // permanent: after the 15-minute cooldown the stranger bucket
        // accepts attempts again.
        let mut store = RateLimitStore::new();
        for attempt in 1..=5u32 {
            store.record_login_failure("acct-1", "203.0.113.99", u64::from(attempt));
        }
        assert_eq!(
            store.check_login("acct-1", "203.0.113.99", 10),
            RateLimitDecision::Cooling {
                retry_after_ms: 899_995
            }
        );
        // The account's own source is untouched.
        assert_eq!(
            store.check_login("acct-1", "10.0.0.2", 10),
            RateLimitDecision::Allowed { alert: false }
        );
        // And the stranger bucket is time-bounded, not a permanent ban.
        assert_eq!(
            store.check_login("acct-1", "203.0.113.99", 900_005),
            RateLimitDecision::Allowed { alert: false }
        );
    }

    #[test]
    fn q1_unknown_identity_gets_the_same_decision_shape() {
        // A refused attempt must not reveal whether the account /
        // device id exists: unknown and known identities get the
        // identical decision, including the same Retry-After.
        let mut store = RateLimitStore::new();
        for attempt in 1..=5u32 {
            store.record_login_failure("acct-real", "10.0.0.4", u64::from(attempt));
            store.record_login_failure("acct-ghost", "10.0.0.4", u64::from(attempt));
        }
        assert_eq!(
            store.check_login("acct-real", "10.0.0.4", 10),
            store.check_login("acct-ghost", "10.0.0.4", 10)
        );
        assert_eq!(
            store.check_login("acct-ghost", "10.0.0.4", 10),
            RateLimitDecision::Cooling {
                retry_after_ms: 899_995
            }
        );
        // Before any failure, unknown and known look identical too.
        assert_eq!(
            store.check_login("acct-nobody", "10.0.0.5", 0),
            store.check_login("acct-real", "10.0.0.5", 0)
        );
        assert_eq!(
            store.check_login("acct-nobody", "10.0.0.5", 0),
            RateLimitDecision::Allowed { alert: false }
        );
    }

    #[test]
    fn q1_success_resets_the_identity_bucket_only() {
        let mut store = RateLimitStore::new();
        for attempt in 1..=4u32 {
            store.record_login_failure("acct-1", "10.0.0.6", u64::from(attempt));
        }
        assert_eq!(
            store.check_login("acct-1", "10.0.0.6", 10),
            RateLimitDecision::Allowed { alert: true }
        );
        store.record_login_success("acct-1", "10.0.0.6");
        assert_eq!(
            store.check_login("acct-1", "10.0.0.6", 10),
            RateLimitDecision::Allowed { alert: false }
        );
        // The next failure counts from 1 again.
        assert_eq!(
            store.record_login_failure("acct-1", "10.0.0.6", 11),
            RateLimitDecision::Allowed { alert: false }
        );
    }

    #[test]
    fn q1_stranger_login_guesses_do_not_invalidate_existing_session() {
        // An existing authenticated session must NOT fail because a
        // stranger source guesses at the same account: the rate-limit
        // module holds no session state, and the live Session keeps
        // accepting input throughout the attack.
        let mut session = reach_input_ready();
        let mut store = RateLimitStore::new();
        for attempt in 1..=5u32 {
            store.record_login_failure("acct-1", "203.0.113.99", u64::from(attempt));
        }
        assert_eq!(
            store.check_login("acct-1", "203.0.113.99", 10),
            RateLimitDecision::Cooling {
                retry_after_ms: 899_995
            }
        );
        assert_eq!(session.state(), SessionState::InputReady);
        assert!(session
            .accept_input(Action::InputPointer, session.generation(), 1, 1)
            .is_ok());
        assert_eq!(session.state(), SessionState::InputReady);
    }

    #[test]
    fn q1_registration_and_login_buckets_are_independent() {
        // Filling the registration buckets must not cool logins, and
        // vice versa: the two are counted separately.
        let mut store = RateLimitStore::new();
        for attempt in 1..=5u32 {
            store.record_device_registration_failure("dev-1", "10.0.0.7", u64::from(attempt));
        }
        assert!(!store
            .check_device_registration("dev-1", "10.0.0.7", 10)
            .is_allowed());
        assert_eq!(
            store.check_login("acct-1", "10.0.0.7", 10),
            RateLimitDecision::Allowed { alert: false }
        );
    }

    // -- IPC three-tier limits (ADR-013 v2 §三.9, T-AG-IPC-RL-01~03) --

    #[test]
    fn t_ag_ipc_rl_01_single_caller_limit() {
        // T-AG-IPC-RL-01 (档位 A): one verified caller, 5
        // authentication failures in 60 s -> that caller's new
        // requests refused for 120 s; cooling ends, no permanent ban.
        assert_eq!(
            RATE_LIMIT_IPC_CALLER,
            RateLimitRule {
                window_ms: 60_000,
                max_failures: 5,
                cooldown_ms: 120_000,
                alert_threshold: 3,
            }
        );
        let mut store = IpcRateLimitStore::new();
        let caller = IpcCallerId::authenticated("svc-qfcore/token-aaa");
        let mut now_ms = 0u64;
        for failure in 1..=5u32 {
            let decision = store.record_ipc_failure(IpcChannel::Control, &caller, now_ms);
            match failure {
                1 | 2 => assert_eq!(decision, RateLimitDecision::Allowed { alert: false }),
                3 | 4 => assert_eq!(
                    decision,
                    RateLimitDecision::Allowed { alert: true },
                    "3rd failure raises the alert (still allowed, T-AG-IPC-RL-02)"
                ),
                5 => assert_eq!(
                    decision,
                    RateLimitDecision::Cooling {
                        retry_after_ms: 120_000
                    },
                    "5th failure in 60 s triggers the 120 s refusal at once"
                ),
                _ => unreachable!(),
            }
            now_ms += 1_000;
        }
        // 1 ms into the cooldown: still refused, Retry-After counts down.
        // (5th failure landed at t=4000, so cooling runs to t=124000;
        // at t=5000 the remaining refusal is 119000 ms.)
        assert_eq!(
            store.check_ipc_request(IpcChannel::Control, &caller, now_ms),
            RateLimitDecision::Cooling {
                retry_after_ms: 119_000
            }
        );
        // Exactly at the cooldown end the caller is accepted again,
        // with a fresh count (no permanent ban).
        assert_eq!(
            store.check_ipc_request(IpcChannel::Control, &caller, now_ms + 119_000),
            RateLimitDecision::Allowed { alert: false }
        );
        assert_eq!(
            store.record_ipc_failure(IpcChannel::Control, &caller, now_ms + 119_000),
            RateLimitDecision::Allowed { alert: false }
        );

        // A different verified caller is untouched by the first
        // caller's cooling: buckets are keyed by trusted identity,
        // and there is no PID / SID-string / process-name key to
        // forge — the store's API takes only the token-derived
        // identity, so a self-reported PID cannot move a failure
        // into (or out of) another caller's bucket.
        let other = IpcCallerId::authenticated("svc-broker/token-bbb");
        assert_eq!(
            store.check_ipc_request(IpcChannel::Control, &other, now_ms),
            RateLimitDecision::Allowed { alert: false }
        );

        // IPC-A and IPC-B are accounted separately: cooling the
        // caller on the control channel does not cool the same
        // caller on the signature channel — and the same A-tier
        // trigger applies on IPC-B on its own count.
        assert_eq!(
            store.check_ipc_request(IpcChannel::Signature, &caller, now_ms),
            RateLimitDecision::Allowed { alert: false }
        );
        for failure in 1..=5u32 {
            let decision = store.record_ipc_failure(
                IpcChannel::Signature,
                &caller,
                now_ms + u64::from(failure),
            );
            if failure < 5 {
                assert!(decision.is_allowed());
            } else {
                assert_eq!(
                    decision,
                    RateLimitDecision::Cooling {
                        retry_after_ms: 120_000
                    },
                    "5th failure on IPC-B triggers its own 120 s refusal"
                );
            }
        }

        // Window boundary: failures older than 60 s no longer count.
        let mut fresh = IpcRateLimitStore::new();
        for at_ms in [0u64, 1_000, 2_000, 3_000] {
            assert!(fresh
                .record_ipc_failure(IpcChannel::Control, &caller, at_ms)
                .is_allowed());
        }
        // At 64 s all four old failures have aged out of the window
        // (the newest was at t=3000, i.e. 61000 ms old > 60000 ms),
        // so this 5th failure counts as the 1st, not the trip.
        // (Note the window boundary is inclusive, as in the Q-1
        // buckets: a failure exactly 60000 ms old still counts, so
        // probing at 61 s would still retain three of the four.)
        assert_eq!(
            fresh.record_ipc_failure(IpcChannel::Control, &caller, 64_000),
            RateLimitDecision::Allowed { alert: false }
        );

        // Unauthenticated requests share one separate bucket: five
        // anonymous failures cool anonymous callers, never a
        // verified caller.
        let mut anon = IpcRateLimitStore::new();
        for attempt in 1..=5u32 {
            let decision = anon.record_ipc_failure(
                IpcChannel::Signature,
                &IpcCallerId::Unauthenticated,
                u64::from(attempt),
            );
            if attempt < 5 {
                assert!(decision.is_allowed());
            } else {
                assert_eq!(
                    decision,
                    RateLimitDecision::Cooling {
                        retry_after_ms: 120_000
                    }
                );
            }
        }
        assert_eq!(
            anon.check_ipc_request(IpcChannel::Signature, &caller, 10),
            RateLimitDecision::Allowed { alert: false },
            "anonymous flood must never cool a verified caller"
        );
    }

    #[test]
    fn t_ag_ipc_rl_02_caller_alert() {
        // T-AG-IPC-RL-02 (档位 B): one verified caller, 3 failures
        // in 60 s -> safety alert at once. The alert is a signal,
        // not a refusal: the 3rd failure itself is still processed
        // as a normal failure (Allowed), and the alert is recorded
        // alongside the refusal bookkeeping.
        let mut store = IpcRateLimitStore::new();
        let caller = IpcCallerId::authenticated("svc-qfcore/token-aaa");
        assert_eq!(
            store.record_ipc_failure(IpcChannel::Control, &caller, 0),
            RateLimitDecision::Allowed { alert: false }
        );
        assert_eq!(
            store.record_ipc_failure(IpcChannel::Control, &caller, 1_000),
            RateLimitDecision::Allowed { alert: false }
        );
        assert_eq!(
            store.record_ipc_failure(IpcChannel::Control, &caller, 2_000),
            RateLimitDecision::Allowed { alert: true },
            "3rd failure in 60 s triggers the alert at once"
        );
        // The alert persists while the failures stay in the window
        // (a pure check shows it), and a verified success clears it.
        assert_eq!(
            store.check_ipc_request(IpcChannel::Control, &caller, 2_500),
            RateLimitDecision::Allowed { alert: true }
        );
        store.record_ipc_success(IpcChannel::Control, &caller);
        assert_eq!(
            store.check_ipc_request(IpcChannel::Control, &caller, 2_500),
            RateLimitDecision::Allowed { alert: false }
        );
        // A success on one channel does not clear the other
        // channel's bucket (channels are accounted separately).
        store.record_ipc_failure(IpcChannel::Control, &caller, 3_000);
        store.record_ipc_failure(IpcChannel::Control, &caller, 4_000);
        store.record_ipc_failure(IpcChannel::Control, &caller, 5_000);
        assert_eq!(
            store.check_ipc_request(IpcChannel::Control, &caller, 5_500),
            RateLimitDecision::Allowed { alert: true }
        );
        store.record_ipc_success(IpcChannel::Signature, &caller);
        assert_eq!(
            store.check_ipc_request(IpcChannel::Control, &caller, 5_500),
            RateLimitDecision::Allowed { alert: true },
            "success on IPC-B must not clear the IPC-A bucket"
        );
    }

    #[test]
    fn t_ag_ipc_rl_03_broker_global_limit() {
        // T-AG-IPC-RL-03 (档位 C): one Broker, 30 failures in 60 s
        // across all callers -> new unauthenticated requests limited
        // for 60 s; authenticated callers and authorized emergency
        // actions are unaffected; cooling ends, no permanent ban.
        assert_eq!(
            RATE_LIMIT_IPC_BROKER_GLOBAL,
            RateLimitRule {
                window_ms: 60_000,
                max_failures: 30,
                cooldown_ms: 60_000,
                // The ruling defines no separate alert threshold for
                // the global tier: alert == max, so the bucket raises
                // no standalone alert — the 30th failure triggers
                // the cooldown directly.
                alert_threshold: 30,
            }
        );
        let mut store = IpcRateLimitStore::new();
        // Vary the caller per attempt so no single per-caller bucket
        // trips: only the shared per-Broker global bucket is being
        // exercised here. Mix both channels: the global bucket counts
        // all failures at this Broker.
        for attempt in 1..=30u32 {
            let caller = IpcCallerId::authenticated(&format!("svc-qfcore/token-{attempt:02}"));
            let channel = if attempt % 2 == 0 {
                IpcChannel::Control
            } else {
                IpcChannel::Signature
            };
            let decision = store.record_ipc_failure(channel, &caller, u64::from(attempt));
            // Each individual caller failed only once: no per-caller
            // refusal, and no per-caller alert.
            assert_eq!(decision, RateLimitDecision::Allowed { alert: false });
            if attempt < 30 {
                assert_eq!(
                    store.check_ipc_request(
                        IpcChannel::Signature,
                        &IpcCallerId::Unauthenticated,
                        u64::from(attempt)
                    ),
                    RateLimitDecision::Allowed { alert: false }
                );
            }
        }
        // The 30th failure triggers the global limit at once: a new
        // unauthenticated request is refused for 60 s.
        assert_eq!(
            store.check_ipc_request(IpcChannel::Signature, &IpcCallerId::Unauthenticated, 30),
            RateLimitDecision::Cooling {
                retry_after_ms: 60_000
            }
        );
        // An already-authenticated caller with a clean per-caller
        // bucket is NOT refused by the global tier (tier C limits
        // only new unauthenticated requests).
        let clean = IpcCallerId::authenticated("svc-qfcore/token-clean");
        assert_eq!(
            store.check_ipc_request(IpcChannel::Control, &clean, 30),
            RateLimitDecision::Allowed { alert: false }
        );
        // An already-authorized emergency action (emergency
        // revocation, session close, local safety stop-loss) is
        // never blocked by the global tier, even while it is
        // cooling — and likewise never blocked by a per-caller
        // cooling (see below).
        assert_eq!(
            store.check_emergency_action(30),
            RateLimitDecision::Allowed { alert: false }
        );
        // Cooling ends exactly at now + 60 s: unauthenticated
        // requests are accepted again, with a fresh count.
        assert_eq!(
            store.check_ipc_request(IpcChannel::Signature, &IpcCallerId::Unauthenticated, 60_030),
            RateLimitDecision::Allowed { alert: false }
        );
        assert_eq!(
            store.record_ipc_failure(IpcChannel::Signature, &IpcCallerId::Unauthenticated, 60_030),
            RateLimitDecision::Allowed { alert: false }
        );

        // Emergency actions also bypass a per-caller (tier A)
        // cooling: drive one caller to 5 failures, then confirm the
        // emergency path is still open while that caller's normal
        // new requests are refused.
        let mut single = IpcRateLimitStore::new();
        let victim = IpcCallerId::authenticated("svc-qfcore/token-victim");
        for attempt in 1..=5u32 {
            single.record_ipc_failure(IpcChannel::Control, &victim, u64::from(attempt));
        }
        assert_eq!(
            single.check_ipc_request(IpcChannel::Control, &victim, 10),
            RateLimitDecision::Cooling {
                retry_after_ms: 119_995
            }
        );
        assert_eq!(
            single.check_emergency_action(10),
            RateLimitDecision::Allowed { alert: false },
            "tier A cooling must never block an authorized emergency action"
        );
    }
}

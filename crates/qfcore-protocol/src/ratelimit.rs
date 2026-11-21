//! Registration / login failure rate limiting (ADR-010 §三 Q-1).
//!
//! Model only: fixed-window failure buckets with an injectable
//! monotonic clock. Every method takes `now_ms: u64` explicitly —
//! there is no real clock, no sleep, and no wall time here. Tests
//! advance time by passing larger `now_ms` values (fake clock).
//!
//! The four bucket rules are the single definition in
//! [`crate::contract`] (`RATE_LIMIT_*`); this module only applies
//! them. Registration and login are counted separately; account,
//! device and source address each get an independent bucket.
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
    RATE_LIMIT_LOGIN_ACCOUNT, RATE_LIMIT_LOGIN_IP,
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
}

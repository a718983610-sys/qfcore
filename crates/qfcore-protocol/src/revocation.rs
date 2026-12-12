//! S-06 real revocation propagation (Sprint 02, Phase C).
//!
//! An independent coordination service ([`Coordinator`]) plus a device
//! endpoint ([`DeviceEndpoint`]), wired over real loopback TCP in
//! `examples/s02_coordinator.rs` + `examples/s02_revocation_device.rs`. Nothing here
//! touches a live account authorization service: the coordinator is a
//! standalone experiment process and the device ids / credentials are
//! synthetic test values (G1 Q2 S-06 boundary — never connect to the
//! production account service).
//!
//! Rules implemented (ADR-009 F-03 / F-06, TH-09, G-07):
//!
//! * Online revocation: the coordinator records the revocation and pushes
//!   a [`RevocationNotice`] to the device. The device enters `Closed`
//!   immediately on receipt and refuses every later operation and renewal
//!   (S-06-T1, P99 <= 10 s measured over repeated runs, never one run).
//! * Lost notice: if the device never receives the notice AND cannot
//!   reach the coordinator, its lease keeps running on the monotonic
//!   clock and [`DeviceEndpoint::poll`] closes it at the lease deadline
//!   — at most the remaining lease (30 s) after the revocation
//!   (S-06-T2, lease-expiry fallback).
//! * Explicit renewal refusal is faster: when the device *can* reach the
//!   coordinator, a renewal attempt after revocation is refused and the
//!   device closes at once ([`DeviceEndpoint::on_renewal_denied`]).
//!   The two paths are deliberately distinct — a refused renewal closes
//!   immediately, an unreachable coordinator closes at lease expiry.
//! * Revocation during a transport loss: recovery / renewal attempts are
//!   all refused (G-07, S-06-T3).
//! * A revoked credential cannot open a new handshake (S-06-T4). The
//!   coordinator also refuses to issue or renew a lease for a revoked
//!   device, and a revoked + lease-expired combination closes on the
//!   safe side (revocation wins as the recorded reason).
//!
//! Time bases: lease deadlines use monotonic milliseconds (the caller
//! supplies `now_mono_ms`, e.g. `Instant`-derived); revocation notices
//! carry a wall-clock Unix timestamp only for the audit trail.

use std::collections::HashMap;

/// Why an authorization was revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationReason {
    AdminRevoked,
    DeviceUnbound,
    IdentityForged,
    CredentialExpired,
}

impl RevocationReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            RevocationReason::AdminRevoked => "ADMIN_REVOKED",
            RevocationReason::DeviceUnbound => "DEVICE_UNBOUND",
            RevocationReason::IdentityForged => "IDENTITY_FORGED",
            RevocationReason::CredentialExpired => "CREDENTIAL_EXPIRED",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "ADMIN_REVOKED" => Some(RevocationReason::AdminRevoked),
            "DEVICE_UNBOUND" => Some(RevocationReason::DeviceUnbound),
            "IDENTITY_FORGED" => Some(RevocationReason::IdentityForged),
            "CREDENTIAL_EXPIRED" => Some(RevocationReason::CredentialExpired),
            _ => None,
        }
    }
}

/// Why a lease / handshake / renewal was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationError {
    /// The device (or its credential) has been revoked.
    Revoked(RevocationReason),
    /// The device holds no live lease at the coordinator.
    UnknownDevice,
    /// The presented credential was already consumed (single use).
    CredentialAlreadyUsed,
}

impl std::fmt::Display for RevocationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RevocationError::Revoked(reason) => write!(f, "revoked: {}", reason.as_str()),
            RevocationError::UnknownDevice => write!(f, "unknown device / no live lease"),
            RevocationError::CredentialAlreadyUsed => {
                write!(f, "credential already used")
            }
        }
    }
}

impl std::error::Error for RevocationError {}

/// A short-term lease held by a device (monotonic ms).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    pub device_id_hash: u64,
    pub issued_at_mono_ms: u64,
    pub expires_at_mono_ms: u64,
}

impl Lease {
    /// `now >= deadline` is expired (F-06 boundary rule).
    pub const fn is_expired(&self, now_mono_ms: u64) -> bool {
        now_mono_ms >= self.expires_at_mono_ms
    }

    /// Remaining lease in ms, saturating at 0.
    pub const fn remaining_ms(&self, now_mono_ms: u64) -> u64 {
        self.expires_at_mono_ms.saturating_sub(now_mono_ms)
    }
}

/// The revocation notice pushed from the coordinator to the device.
///
/// Wire form (one line): `REVOKED <device_id> <REASON> <issued_at_unix_ms>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationNotice {
    pub device_id: String,
    pub reason: RevocationReason,
    pub issued_at_unix_ms: u64,
}

impl RevocationNotice {
    pub fn encode(&self) -> String {
        format!(
            "REVOKED {} {} {}",
            self.device_id,
            self.reason.as_str(),
            self.issued_at_unix_ms
        )
    }

    pub fn decode(line: &str) -> Option<Self> {
        let mut parts = line.split_ascii_whitespace();
        if parts.next() != Some("REVOKED") {
            return None;
        }
        let device_id = parts.next()?.to_string();
        let reason = RevocationReason::parse(parts.next()?)?;
        let issued_at_unix_ms: u64 = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            device_id,
            reason,
            issued_at_unix_ms,
        })
    }
}

/// Independent experiment coordination service: revocation registry,
/// lease issuance / renewal, handshake admission, single-use credential
/// consumption. No live account service is involved.
#[derive(Debug, Default)]
pub struct Coordinator {
    revoked: HashMap<String, (RevocationReason, u64)>,
    leases: HashMap<String, Lease>,
    used_credentials: HashMap<String, ()>,
    used_order: std::collections::VecDeque<String>,
}

/// FIFO cap on remembered credential ids (P1-11). Credentials
/// expire within 120 s, so evicting the oldest ids after this
/// many handshakes cannot reopen a live replay; revocation
/// records are security state and are never evicted.
pub const COORDINATOR_USED_CREDENTIALS_MAX: usize = 262_144;

impl Coordinator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a revocation. The caller is responsible for pushing the
    /// notice to the device (the example coordinator does it over the
    /// live device connection); the registry alone already refuses all
    /// later lease / handshake / renewal attempts for the device.
    pub fn revoke(&mut self, device_id: &str, reason: RevocationReason, now_unix_ms: u64) {
        self.revoked
            .insert(device_id.to_string(), (reason, now_unix_ms));
        self.leases.remove(device_id);
    }

    pub fn is_revoked(&self, device_id: &str) -> Option<RevocationReason> {
        self.revoked.get(device_id).map(|(reason, _)| *reason)
    }

    pub fn revocation_count(&self) -> usize {
        self.revoked.len()
    }

    /// Issue a fresh lease. Refused for a revoked device.
    pub fn issue_lease(
        &mut self,
        device_id: &str,
        now_mono_ms: u64,
        lease_ms: u64,
    ) -> Result<Lease, RevocationError> {
        if let Some(reason) = self.is_revoked(device_id) {
            return Err(RevocationError::Revoked(reason));
        }
        let lease = Lease {
            device_id_hash: device_id_hash(device_id),
            issued_at_mono_ms: now_mono_ms,
            expires_at_mono_ms: now_mono_ms.saturating_add(lease_ms),
        };
        self.leases.insert(device_id.to_string(), lease);
        Ok(lease)
    }

    /// Renew a lease. Refused for a revoked device; refused when the
    /// device holds no live lease at the coordinator.
    pub fn renew_lease(
        &mut self,
        device_id: &str,
        now_mono_ms: u64,
        lease_ms: u64,
    ) -> Result<Lease, RevocationError> {
        if let Some(reason) = self.is_revoked(device_id) {
            return Err(RevocationError::Revoked(reason));
        }
        if !self.leases.contains_key(device_id) {
            return Err(RevocationError::UnknownDevice);
        }
        self.issue_lease(device_id, now_mono_ms, lease_ms)
    }

    /// Admit a handshake presenting a single-use credential. A revoked
    /// device is refused, and a consumed credential is refused even for
    /// a non-revoked device.
    pub fn handshake(
        &mut self,
        device_id: &str,
        credential_id: &str,
    ) -> Result<(), RevocationError> {
        if let Some(reason) = self.is_revoked(device_id) {
            return Err(RevocationError::Revoked(reason));
        }
        if self.used_credentials.contains_key(credential_id) {
            return Err(RevocationError::CredentialAlreadyUsed);
        }
        self.used_credentials.insert(credential_id.to_string(), ());
        self.used_order.push_back(credential_id.to_string());
        while self.used_order.len() > COORDINATOR_USED_CREDENTIALS_MAX {
            if let Some(old) = self.used_order.pop_front() {
                self.used_credentials.remove(&old);
            }
        }
        Ok(())
    }

    pub fn handshake_allowed(&self, device_id: &str) -> bool {
        self.is_revoked(device_id).is_none()
    }
}

fn device_id_hash(device_id: &str) -> u64 {
    // FNV-1a, test-harness only: a stable non-cryptographic tag so a
    // lease can be checked against its device without storing the id.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in device_id.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Why a device endpoint closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceCloseReason {
    /// The revocation notice arrived (online path).
    RevocationNotice(RevocationReason),
    /// The lease ran out before any notice or renewal could arrive
    /// (lost-notice fallback, S-06-T2).
    LeaseExpired,
    /// The coordinator explicitly refused a renewal (revoked).
    RenewalRefused(RevocationReason),
    /// A handshake / recovery attempt was refused after revocation.
    HandshakeRefused(RevocationReason),
}

/// Device-side endpoint state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    Active,
    Closed,
}

/// The device side of revocation propagation.
#[derive(Debug, Clone)]
pub struct DeviceEndpoint {
    device_id: String,
    state: DeviceState,
    lease: Option<Lease>,
    closed_reason: Option<DeviceCloseReason>,
    /// Renewal attempts that got no answer at all (transport failure).
    /// They do NOT close the device by themselves — the lease deadline
    /// does (S-06-T2 fallback).
    unanswered_renewals: u64,
}

impl DeviceEndpoint {
    pub fn new(device_id: &str, lease: Lease) -> Self {
        Self {
            device_id: device_id.to_string(),
            state: DeviceState::Active,
            lease: Some(lease),
            closed_reason: None,
            unanswered_renewals: 0,
        }
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub const fn state(&self) -> DeviceState {
        self.state
    }

    pub const fn is_closed(&self) -> bool {
        matches!(self.state, DeviceState::Closed)
    }

    pub const fn lease(&self) -> Option<Lease> {
        self.lease
    }

    pub const fn closed_reason(&self) -> Option<DeviceCloseReason> {
        self.closed_reason
    }

    pub const fn unanswered_renewals(&self) -> u64 {
        self.unanswered_renewals
    }

    fn close(&mut self, reason: DeviceCloseReason) {
        self.state = DeviceState::Closed;
        self.closed_reason = Some(reason);
        self.lease = None;
    }

    /// A revocation notice arrived: close immediately, whatever the
    /// remaining lease. The recorded reason is the revocation, even if
    /// the lease also happened to expire at the same moment (S-06-T4:
    /// revocation wins as the safe-side reason).
    pub fn on_revocation_notice(&mut self, notice: &RevocationNotice) {
        if self.state == DeviceState::Active {
            self.close(DeviceCloseReason::RevocationNotice(notice.reason));
        }
    }

    /// A renewal was explicitly refused by the coordinator: close at
    /// once (the coordinator has the revocation on record).
    pub fn on_renewal_denied(&mut self, reason: RevocationReason) {
        if self.state == DeviceState::Active {
            self.close(DeviceCloseReason::RenewalRefused(reason));
        }
    }

    /// A renewal attempt got no answer (transport failure, notice lost,
    /// coordinator unreachable): the device keeps running ONLY until its
    /// lease deadline. [`DeviceEndpoint::poll`] enforces that.
    pub fn on_renewal_unanswered(&mut self) {
        if self.state == DeviceState::Active {
            self.unanswered_renewals += 1;
        }
    }

    /// A renewal succeeded: replace the lease.
    pub fn on_renewal_ok(&mut self, lease: Lease) {
        if self.state == DeviceState::Active {
            self.lease = Some(lease);
        }
    }

    /// A handshake / recovery attempt after revocation was refused:
    /// close at once, never retry the same revoked credential.
    pub fn on_handshake_refused(&mut self, reason: RevocationReason) {
        if self.state == DeviceState::Active {
            self.close(DeviceCloseReason::HandshakeRefused(reason));
        }
    }

    /// Lease-expiry fallback poll. Callers must poll regularly (the
    /// example device polls every 100 ms): at `now >= deadline` the
    /// device closes even if no revocation notice ever arrived.
    pub fn poll(&mut self, now_mono_ms: u64) -> DeviceState {
        if self.state == DeviceState::Active {
            if let Some(lease) = self.lease {
                if lease.is_expired(now_mono_ms) {
                    self.close(DeviceCloseReason::LeaseExpired);
                }
            }
        }
        self.state
    }

    /// Any guarded operation: refused once closed.
    pub fn operate(&self) -> Result<(), DeviceCloseReason> {
        match self.state {
            DeviceState::Active => Ok(()),
            DeviceState::Closed => Err(self
                .closed_reason
                .unwrap_or(DeviceCloseReason::LeaseExpired)),
        }
    }
}

/// Nearest-rank percentile over measured latencies (S-06-T1: P99 over
/// repeated online-revocation runs). `None` for an empty sample.
pub fn percentile_nearest_rank(mut samples_ms: Vec<u64>, percentile: f64) -> Option<u64> {
    if samples_ms.is_empty() || !(0.0..=100.0).contains(&percentile) {
        return None;
    }
    samples_ms.sort_unstable();
    let rank = (percentile / 100.0 * samples_ms.len() as f64).ceil() as usize;
    let index = rank.saturating_sub(1).min(samples_ms.len() - 1);
    Some(samples_ms[index])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease_at(now: u64) -> Lease {
        Lease {
            device_id_hash: device_id_hash("dev-1"),
            issued_at_mono_ms: now,
            expires_at_mono_ms: now + crate::LEASE_MAX_MS,
        }
    }

    #[test]
    fn online_revocation_closes_immediately() {
        let mut device = DeviceEndpoint::new("dev-1", lease_at(0));
        device.on_revocation_notice(&RevocationNotice {
            device_id: "dev-1".to_string(),
            reason: RevocationReason::AdminRevoked,
            issued_at_unix_ms: 1_000,
        });
        assert!(device.is_closed());
        assert_eq!(
            device.closed_reason(),
            Some(DeviceCloseReason::RevocationNotice(
                RevocationReason::AdminRevoked
            ))
        );
        assert!(device.operate().is_err());
    }

    #[test]
    fn lost_notice_lease_expiry_fallback() {
        let mut device = DeviceEndpoint::new("dev-1", lease_at(0));
        // Notice lost AND coordinator unreachable: renewals unanswered.
        device.on_renewal_unanswered();
        device.on_renewal_unanswered();
        assert_eq!(device.poll(29_999), DeviceState::Active);
        assert_eq!(device.poll(30_000), DeviceState::Closed);
        assert_eq!(
            device.closed_reason(),
            Some(DeviceCloseReason::LeaseExpired)
        );
        assert!(device.operate().is_err());
    }

    #[test]
    fn renewal_refused_closes_at_once() {
        let mut coord = Coordinator::new();
        coord.issue_lease("dev-1", 0, crate::LEASE_MAX_MS).unwrap();
        coord.revoke("dev-1", RevocationReason::AdminRevoked, 1_000);
        assert_eq!(
            coord.renew_lease("dev-1", 5_000, crate::LEASE_MAX_MS),
            Err(RevocationError::Revoked(RevocationReason::AdminRevoked))
        );
        let mut device = DeviceEndpoint::new("dev-1", lease_at(0));
        device.on_renewal_denied(RevocationReason::AdminRevoked);
        assert!(device.is_closed());
        assert_eq!(
            device.closed_reason(),
            Some(DeviceCloseReason::RenewalRefused(
                RevocationReason::AdminRevoked
            ))
        );
    }

    #[test]
    fn revoked_credential_cannot_handshake() {
        let mut coord = Coordinator::new();
        coord.revoke("dev-1", RevocationReason::DeviceUnbound, 1_000);
        assert_eq!(
            coord.handshake("dev-1", "cred-1"),
            Err(RevocationError::Revoked(RevocationReason::DeviceUnbound))
        );
        // Single-use: the same credential id cannot be presented twice.
        let mut coord = Coordinator::new();
        assert!(coord.handshake("dev-2", "cred-9").is_ok());
        assert_eq!(
            coord.handshake("dev-2", "cred-9"),
            Err(RevocationError::CredentialAlreadyUsed)
        );
    }

    #[test]
    fn revocation_notice_round_trip() {
        let notice = RevocationNotice {
            device_id: "dev-1".to_string(),
            reason: RevocationReason::AdminRevoked,
            issued_at_unix_ms: 1_700_000_000_000,
        };
        assert_eq!(RevocationNotice::decode(&notice.encode()).unwrap(), notice);
        assert!(RevocationNotice::decode("REVOKED dev-1 BOGUS 1").is_none());
    }

    #[test]
    fn percentile_nearest_rank_p99() {
        let samples: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile_nearest_rank(samples, 99.0), Some(99));
        assert_eq!(percentile_nearest_rank(vec![5, 1, 3], 99.0), Some(5));
        assert_eq!(percentile_nearest_rank(vec![], 99.0), None);
    }
}

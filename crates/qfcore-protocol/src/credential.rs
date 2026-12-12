//! Single-use credential model (G-06, ADR-009 §六; PROTOCOL-v1 §4/§7).
//!
//! The device registration challenge (60 s) and the connect authorization
//! credential (120 s) are single-use: each may be presented at most once,
//! and each expires at exactly `issued_at + validity` ("current time >=
//! deadline" is expired). A credential is consumed on presentation
//! whether the use succeeds or fails — a failed or expired presentation
//! still burns the credential, so it can never be retried.
//!
//! This is a model of the credential object only. Real issuance,
//! signature verification and server-side consumption records are
//! Sprint 02 work (S-03); nothing here proves a real credential was
//! issued or verified.

use std::collections::HashMap;

use crate::signature::{
    sign_authorization, verify_authorization, AuthorizationPayloadV1, SignatureError,
};
use ed25519_dalek::{SigningKey, VerifyingKey};

/// Device registration challenge validity (ms). Single use.
pub const REGISTRATION_CHALLENGE_MS: u64 = 60_000;
/// Connect authorization credential max validity (ms). Single use.
pub const CONNECT_CREDENTIAL_MAX_MS: u64 = 120_000;

/// Why a single-use credential presentation was refused.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum CredentialError {
    /// The credential was already presented once (reuse is a replay).
    AlreadyUsed,
    /// The credential expired before presentation.
    Expired,
    /// The credential is not yet valid (`now_ms < not_before_ms`).
    NotYetValid,
    /// The credential's validity window exceeds the v1 maximum
    /// (120 s for a connect credential).
    ValidityTooLong,
    /// The consumption registry is at its hard cap with no entry
    /// old enough to prune: presentation refused fail-closed
    /// rather than evicting a live burn record (P1-11 bound).
    RegistryFull,
}

impl CredentialError {
    /// Wire error code (PROTOCOL-v1 §8) this refusal maps to.
    pub const fn error_code(self) -> &'static str {
        match self {
            CredentialError::AlreadyUsed => "NONCE_REPLAY",
            CredentialError::Expired => "SESSION_EXPIRED",
            CredentialError::NotYetValid => "POLICY_DENIED",
            CredentialError::ValidityTooLong => "POLICY_DENIED",
            CredentialError::RegistryFull => "POLICY_DENIED",
        }
    }
}

/// A single-use credential: registration challenge or connect credential.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SingleUseCredential {
    id: [u8; 16],
    issued_at_ms: u64,
    valid_ms: u64,
    used: bool,
}

impl SingleUseCredential {
    /// Build a credential with an explicit validity window.
    pub const fn new(id: [u8; 16], issued_at_ms: u64, valid_ms: u64) -> Self {
        Self {
            id,
            issued_at_ms,
            valid_ms,
            used: false,
        }
    }

    /// A device registration challenge: 60 s, single use.
    pub const fn registration_challenge(id: [u8; 16], issued_at_ms: u64) -> Self {
        Self::new(id, issued_at_ms, REGISTRATION_CHALLENGE_MS)
    }

    /// A connect authorization credential: 120 s max, single use.
    pub const fn connect_credential(id: [u8; 16], issued_at_ms: u64) -> Self {
        Self::new(id, issued_at_ms, CONNECT_CREDENTIAL_MAX_MS)
    }

    /// Present the credential at monotonic time `now_ms`.
    ///
    /// Fails with `AlreadyUsed` if it was presented before, or `Expired`
    /// if `now_ms` has reached the deadline. Either way the credential
    /// ends up consumed: a failed presentation still burns it.
    pub fn consume(&mut self, now_ms: u64) -> Result<(), CredentialError> {
        if self.used {
            return Err(CredentialError::AlreadyUsed);
        }
        // Mark consumed before judging expiry: a single use is spent
        // whether the presentation succeeds or fails.
        self.used = true;
        if self.is_expired(now_ms) {
            return Err(CredentialError::Expired);
        }
        Ok(())
    }

    /// Whether the credential is expired at `now_ms` ("now >= deadline").
    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.issued_at_ms.saturating_add(self.valid_ms)
    }

    /// Whether the credential has already been presented once.
    pub const fn is_used(&self) -> bool {
        self.used
    }

    pub const fn id(&self) -> [u8; 16] {
        self.id
    }

    pub const fn issued_at_ms(&self) -> u64 {
        self.issued_at_ms
    }

    pub const fn valid_ms(&self) -> u64 {
        self.valid_ms
    }
}

// ---------------------------------------------------------------------------
// Sprint 02 S-03: real issuance + verification of a short-term
// authorization credential (COSE_Sign1 + Ed25519, alg -19).
//
// Roles are strictly separated:
// - Issuer: the experiment coordination service. It holds the Ed25519
//   issuance key and signs `AuthorizationPayloadV1` with
//   [`IssuedAuthorization::issue`]. In this experiment the issuer key is
//   a TEST-ONLY fixed-seed key ([`test_only_issuer_signing_key`]);
//   production issuance keys are held under ADR-004 and are never
//   materialised in this crate.
// - Verifier: the controlled device. It runs
//   [`verify_issued_authorization`], which checks the validity window,
//   burns the single-use id in the registry, verifies the COSE_Sign1
//   signature, and only then yields a [`VerifiedAuthorization`] that
//   the handshake may turn into a read-only authorization snapshot.
//   Nothing unverified ever becomes a snapshot.
// ---------------------------------------------------------------------------

/// Fixed TEST-ONLY issuance seed (same vector as the Sprint 01
/// signature tests). TEST ONLY — never a production issuance key.
pub const TEST_ISSUER_SEED: [u8; 32] = [0x42; 32];

/// Derive the TEST-ONLY experiment issuance signing key.
pub fn test_only_issuer_signing_key() -> SigningKey {
    SigningKey::from_bytes(&TEST_ISSUER_SEED)
}

/// TEST-ONLY experiment issuance verifying key.
pub fn test_only_issuer_verifying_key() -> VerifyingKey {
    test_only_issuer_signing_key().verifying_key()
}

/// A signed short-term authorization credential as issued.
///
/// The payload is the canonical `AuthorizationPayloadV1`; `sign1` is
/// the detached-payload COSE_Sign1 structure bytes (Ed25519, alg -19)
/// over it. The two travel together and are verified together; the
/// payload alone (without `sign1`) authorizes nothing.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct IssuedAuthorization {
    payload: AuthorizationPayloadV1,
    sign1: Vec<u8>,
}

impl IssuedAuthorization {
    /// Issue (sign) a credential. The payload is validated by canonical
    /// encoding first: duplicates, `automation.execute`, an empty
    /// capability set or an unknown security field all fail issuance —
    /// a forbidden credential can never be signed into existence.
    pub fn issue(
        payload: AuthorizationPayloadV1,
        signing_key: &SigningKey,
    ) -> Result<Self, SignatureError> {
        let sign1 = sign_authorization(&payload, signing_key)?;
        Ok(Self { payload, sign1 })
    }

    /// Build from already-signed parts without re-signing. Used by the
    /// handshake wire layer, which carries payload fields and `sign1`
    /// separately. No verification happens here; call
    /// [`verify_issued_authorization`] before trusting it.
    pub fn from_signed_parts(payload: AuthorizationPayloadV1, sign1: Vec<u8>) -> Self {
        Self { payload, sign1 }
    }

    /// The authorization payload (fields, capabilities, validity).
    pub fn payload(&self) -> &AuthorizationPayloadV1 {
        &self.payload
    }

    /// The COSE_Sign1 structure bytes (detached payload, alg -19).
    pub fn sign1_bytes(&self) -> &[u8] {
        &self.sign1
    }
}

/// A credential that passed full verification: window, single-use
/// burn, and COSE_Sign1 signature. This — and only this — may be turned
/// into a read-only [`crate::AuthorizationSnapshot`].
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct VerifiedAuthorization {
    payload: AuthorizationPayloadV1,
}

impl VerifiedAuthorization {
    /// The verified authorization payload.
    pub fn payload(&self) -> &AuthorizationPayloadV1 {
        &self.payload
    }
}

/// Why a presented credential was refused at verification time.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum CredentialVerificationError {
    /// The COSE_Sign1 signature (or the payload encoding) is invalid.
    Signature(SignatureError),
    /// The credential was already presented once (reuse is a replay).
    AlreadyUsed,
    /// The credential expired before presentation.
    Expired,
    /// The credential is not yet valid.
    NotYetValid,
    /// The validity window exceeds the v1 maximum (120 s).
    ValidityTooLong,
    /// The consumption registry is at its hard cap with no entry
    /// old enough to prune: presentation refused fail-closed
    /// rather than evicting a live burn record (P1-11 bound).
    RegistryFull,
}

impl CredentialVerificationError {
    /// Wire error code (PROTOCOL-v1 §8) this refusal maps to.
    pub const fn error_code(self) -> &'static str {
        match self {
            CredentialVerificationError::Signature(_) => "POLICY_DENIED",
            CredentialVerificationError::AlreadyUsed => "NONCE_REPLAY",
            CredentialVerificationError::Expired => "SESSION_EXPIRED",
            CredentialVerificationError::NotYetValid => "POLICY_DENIED",
            CredentialVerificationError::ValidityTooLong => "POLICY_DENIED",
            CredentialVerificationError::RegistryFull => "POLICY_DENIED",
        }
    }

    /// Stable machine-readable reason string.
    pub const fn reason(self) -> &'static str {
        match self {
            CredentialVerificationError::Signature(error) => error.reason(),
            CredentialVerificationError::AlreadyUsed => "ALREADY_USED",
            CredentialVerificationError::Expired => "EXPIRED",
            CredentialVerificationError::NotYetValid => "NOT_YET_VALID",
            CredentialVerificationError::ValidityTooLong => "VALIDITY_TOO_LONG",
            CredentialVerificationError::RegistryFull => "REGISTRY_FULL",
        }
    }
}

impl From<SignatureError> for CredentialVerificationError {
    fn from(error: SignatureError) -> Self {
        CredentialVerificationError::Signature(error)
    }
}

impl From<CredentialError> for CredentialVerificationError {
    fn from(error: CredentialError) -> Self {
        match error {
            CredentialError::AlreadyUsed => CredentialVerificationError::AlreadyUsed,
            CredentialError::Expired => CredentialVerificationError::Expired,
            CredentialError::NotYetValid => CredentialVerificationError::NotYetValid,
            CredentialError::ValidityTooLong => CredentialVerificationError::ValidityTooLong,
            CredentialError::RegistryFull => CredentialVerificationError::RegistryFull,
        }
    }
}

/// Server-side single-use consumption record (S-03 / S-04 boundary).
///
/// The registry is the device-side memory of which credential ids have
/// been presented. A presentation burns its id whether it then
/// succeeds or fails, so a replayed id is always refused. Entries
/// are pruned once the credential is expired AND the 300 s
/// nonce-retention window has passed (P1-11): after that point a
/// re-presentation is refused as `Expired` regardless of the burn
/// record, so pruning never reopens a replay. A hard cap refuses
/// new presentations fail-closed instead of evicting live burns.
#[derive(Debug, Default)]
pub struct SingleUseRegistry {
    consumed: HashMap<[u8; 16], SingleUseCredential>,
    last_prune_ms: u64,
}

/// Hard cap on live burn records (P1-11).
pub const SINGLE_USE_REGISTRY_MAX: usize = 262_144;

impl SingleUseRegistry {
    /// Empty registry: no credential has been presented yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Present a credential id at monotonic time `now_ms`.
    ///
    /// First presentation consumes the id (and checks expiry, with
    /// `now_ms >= issued_at_ms + valid_ms` expired). Any later
    /// presentation of the same id fails with `AlreadyUsed`, whatever
    /// the first outcome was.
    pub fn present(
        &mut self,
        id: [u8; 16],
        issued_at_ms: u64,
        valid_ms: u64,
        now_ms: u64,
    ) -> Result<(), CredentialError> {
        if self.consumed.contains_key(&id) {
            return Err(CredentialError::AlreadyUsed);
        }
        // Amortized prune (at most once per 60 s of caller time,
        // or immediately when at the cap).
        if self.consumed.len() >= SINGLE_USE_REGISTRY_MAX
            || (self.consumed.len() > 1_024 && now_ms.saturating_sub(self.last_prune_ms) >= 60_000)
        {
            self.last_prune_ms = now_ms;
            self.consumed.retain(|_, c| {
                now_ms
                    < c.issued_at_ms()
                        .saturating_add(c.valid_ms())
                        .saturating_add(crate::NONCE_RETENTION_MS)
            });
        }
        if self.consumed.len() >= SINGLE_USE_REGISTRY_MAX {
            return Err(CredentialError::RegistryFull);
        }
        let mut credential = SingleUseCredential::new(id, issued_at_ms, valid_ms);
        let outcome = credential.consume(now_ms);
        // Record the burn even when the presentation failed (expired):
        // a failed presentation still spends the single use.
        self.consumed.insert(id, credential);
        outcome
    }

    /// Whether this credential id has already been presented once.
    pub fn is_consumed(&self, id: &[u8; 16]) -> bool {
        self.consumed.contains_key(id)
    }

    /// Number of credential ids burned so far.
    pub fn len(&self) -> usize {
        self.consumed.len()
    }

    /// Whether no credential has been presented yet.
    pub fn is_empty(&self) -> bool {
        self.consumed.is_empty()
    }
}

/// Verify a presented short-term authorization credential.
///
/// Checks, in order:
/// 1. the validity window is at most 120 s (`expires_at -
///    issued_at <= CONNECT_CREDENTIAL_MAX_MS`) — an over-long
///    credential is refused before any crypto runs;
/// 2. the single-use id is burned in `registry` (reuse -> `AlreadyUsed`,
///    expired -> `Expired`; either way the id is spent);
/// 3. the COSE_Sign1 signature verifies (alg -19, matching `kid`,
///    canonical payload re-encoding);
/// 4. the credential is already in force (`now_ms >= not_before_ms`).
///
/// `now_ms` is Unix epoch milliseconds (wall clock, for the credential
/// validity window only — never for lease / timeout decisions, which
/// use the monotonic clock). On success the caller receives a
/// [`VerifiedAuthorization`]; on failure nothing is trusted.
pub fn verify_issued_authorization(
    issued: &IssuedAuthorization,
    verifying_key: &VerifyingKey,
    now_ms: u64,
    registry: &mut SingleUseRegistry,
) -> Result<VerifiedAuthorization, CredentialVerificationError> {
    let payload = issued.payload();
    let validity_ms = payload.expires_at_ms.saturating_sub(payload.issued_at_ms);
    if validity_ms > CONNECT_CREDENTIAL_MAX_MS {
        return Err(CredentialVerificationError::ValidityTooLong);
    }
    registry.present(
        payload.credential_id,
        payload.issued_at_ms,
        validity_ms,
        now_ms,
    )?;
    verify_authorization(issued.sign1_bytes(), payload, verifying_key)?;
    if now_ms < payload.not_before_ms {
        return Err(CredentialVerificationError::NotYetValid);
    }
    Ok(VerifiedAuthorization {
        payload: payload.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_credential_consumes_once() {
        let mut credential = SingleUseCredential::connect_credential([7u8; 16], 1_000);
        assert!(!credential.is_used());
        assert_eq!(credential.consume(1_000), Ok(()));
        assert!(credential.is_used());
        // Second presentation — even in a "new session" — is a replay.
        assert_eq!(credential.consume(1_001), Err(CredentialError::AlreadyUsed));
        assert_eq!(CredentialError::AlreadyUsed.error_code(), "NONCE_REPLAY");
    }

    #[test]
    fn credential_expires_at_exactly_its_deadline() {
        let mut credential = SingleUseCredential::connect_credential([7u8; 16], 1_000);
        assert!(!credential.is_expired(1_000 + CONNECT_CREDENTIAL_MAX_MS - 1));
        assert!(credential.is_expired(1_000 + CONNECT_CREDENTIAL_MAX_MS));
        assert_eq!(
            credential.consume(1_000 + CONNECT_CREDENTIAL_MAX_MS),
            Err(CredentialError::Expired)
        );
        assert_eq!(CredentialError::Expired.error_code(), "SESSION_EXPIRED");
    }

    #[test]
    fn failed_presentation_still_burns_the_credential() {
        let mut credential = SingleUseCredential::connect_credential([7u8; 16], 1_000);
        // Expired presentation fails — and the credential is spent anyway.
        assert_eq!(
            credential.consume(1_000 + CONNECT_CREDENTIAL_MAX_MS + 5_000),
            Err(CredentialError::Expired)
        );
        assert!(credential.is_used());
        assert_eq!(credential.consume(1_000), Err(CredentialError::AlreadyUsed));
    }

    #[test]
    fn registration_challenge_sixty_second_boundary() {
        assert_eq!(REGISTRATION_CHALLENGE_MS, 60_000);
        let mut challenge = SingleUseCredential::registration_challenge([9u8; 16], 5_000);
        assert_eq!(challenge.consume(5_000 + 59_999), Ok(()));
        let mut challenge = SingleUseCredential::registration_challenge([9u8; 16], 5_000);
        assert_eq!(
            challenge.consume(5_000 + 60_000),
            Err(CredentialError::Expired)
        );
    }

    #[test]
    fn connect_credential_120_second_boundary() {
        assert_eq!(CONNECT_CREDENTIAL_MAX_MS, 120_000);
        let credential = SingleUseCredential::connect_credential([3u8; 16], 0);
        assert!(!credential.is_expired(119_999));
        assert!(credential.is_expired(120_000));
    }

    #[test]
    fn consumed_credential_cannot_be_reused_after_restart() {
        // G-08 / T-14 (credential half): the credential object is the
        // shared state. Consuming it in the old process makes it unusable
        // for a fresh Session after a restart — there is no second use.
        let mut credential = SingleUseCredential::connect_credential([5u8; 16], 0);
        assert_eq!(credential.consume(1_000), Ok(()));
        // Simulate the restart: a new Session, same credential id.
        let mut after_restart = credential;
        assert_eq!(
            after_restart.consume(2_000),
            Err(CredentialError::AlreadyUsed)
        );
    }
}

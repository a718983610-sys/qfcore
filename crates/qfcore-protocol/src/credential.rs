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
}

impl CredentialError {
    /// Wire error code (PROTOCOL-v1 §8) this refusal maps to.
    pub const fn error_code(self) -> &'static str {
        match self {
            CredentialError::AlreadyUsed => "NONCE_REPLAY",
            CredentialError::Expired => "SESSION_EXPIRED",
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

//! Account authority seam for the registry (P0-01).
//!
//! Shape aligned with QFRemote account sessions: an opaque session
//! token resolves to an account identity with a validity window,
//! and device bindings decide the capability ceiling. Production
//! authentication does not exist yet and nothing here contacts a
//! production account system:
//!
//! - [`UnprovisionedAccountAuthority`] refuses everything, so an
//!   unconfigured server never impersonates a real account check.
//! - [`LabAccountAuthority`] is an explicit in-memory laboratory
//!   implementation (tests/staging): only provisioned sessions and
//!   bindings authorize, expiry and revocation fail closed.
//!
//! The existing [`SessionAuthorizer`] allowlist remains the
//! development binary model; this module is the interface the
//! production account authority will implement.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use qfcore_protocol::Capability;

use crate::registry::SessionAuthorizer;

/// Authenticated account identity resolved from a session token.
/// Carries no credential material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountIdentity {
    pub account_id: String,
    pub session_id: String,
    pub expires_at_unix: u64,
}

/// Production account authority interface (P0-01, not yet closed).
pub trait AccountAuthority: Send + Sync {
    /// Resolve a session token at `now_unix`; `None` refuses.
    fn authenticate(&self, session_token: &str, now_unix: u64) -> Option<AccountIdentity>;

    /// Capability ceiling for an authenticated identity on a
    /// device; `None` denies.
    fn authorize_device(
        &self,
        identity: &AccountIdentity,
        device_id: &str,
    ) -> Option<Vec<Capability>>;

    /// Whether the identity may see the device in list queries.
    fn can_list_device(&self, identity: &AccountIdentity, device_id: &str) -> bool {
        self.authorize_device(identity, device_id).is_some()
    }
}

/// Refuses everything: the unprovisioned default.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnprovisionedAccountAuthority;

impl AccountAuthority for UnprovisionedAccountAuthority {
    fn authenticate(&self, _session_token: &str, _now_unix: u64) -> Option<AccountIdentity> {
        None
    }

    fn authorize_device(
        &self,
        _identity: &AccountIdentity,
        _device_id: &str,
    ) -> Option<Vec<Capability>> {
        None
    }
}

struct LabSession {
    identity: AccountIdentity,
    issued_at_unix: u64,
}

/// Laboratory account authority: explicitly provisioned sessions
/// and `(account, device)` bindings only, deny-by-default.
/// `automation.execute` ceilings are dropped like the allowlist.
#[derive(Default)]
pub struct LabAccountAuthority {
    sessions: Mutex<HashMap<String, LabSession>>,
    bindings: Mutex<HashMap<(String, String), Vec<Capability>>>,
    revoked_accounts: Mutex<HashSet<String>>,
}

impl LabAccountAuthority {
    pub fn new() -> Self {
        Self::default()
    }

    /// Provision one lab session token. Empty token/ids and
    /// empty/inverted windows are refused (`false`), never stored.
    pub fn provision_session(
        &self,
        session_token: impl Into<String>,
        account_id: impl Into<String>,
        session_id: impl Into<String>,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> bool {
        let session_token = session_token.into();
        let identity = AccountIdentity {
            account_id: account_id.into(),
            session_id: session_id.into(),
            expires_at_unix,
        };
        if session_token.is_empty()
            || identity.account_id.is_empty()
            || identity.session_id.is_empty()
            || expires_at_unix <= issued_at_unix
        {
            return false;
        }
        self.sessions.lock().unwrap().insert(
            session_token,
            LabSession {
                identity,
                issued_at_unix,
            },
        );
        true
    }

    /// Bind an account to a device with a capability ceiling.
    pub fn bind_device(
        &self,
        account_id: impl Into<String>,
        device_id: impl Into<String>,
        ceiling: &[Capability],
    ) -> &Self {
        let ceiling: Vec<Capability> = ceiling
            .iter()
            .copied()
            .filter(|cap| cap.is_grantable_in_v1())
            .collect();
        self.bindings
            .lock()
            .unwrap()
            .insert((account_id.into(), device_id.into()), ceiling);
        self
    }

    pub fn revoke_account(&self, account_id: &str) {
        self.revoked_accounts
            .lock()
            .unwrap()
            .insert(account_id.to_owned());
    }

    pub fn revoke_session(&self, session_token: &str) {
        self.sessions.lock().unwrap().remove(session_token);
    }
}

impl AccountAuthority for LabAccountAuthority {
    fn authenticate(&self, session_token: &str, now_unix: u64) -> Option<AccountIdentity> {
        let sessions = self.sessions.lock().unwrap();
        let session = sessions.get(session_token)?;
        if now_unix < session.issued_at_unix || now_unix >= session.identity.expires_at_unix {
            return None;
        }
        if self
            .revoked_accounts
            .lock()
            .unwrap()
            .contains(&session.identity.account_id)
        {
            return None;
        }
        Some(session.identity.clone())
    }

    fn authorize_device(
        &self,
        identity: &AccountIdentity,
        device_id: &str,
    ) -> Option<Vec<Capability>> {
        if self
            .revoked_accounts
            .lock()
            .unwrap()
            .contains(&identity.account_id)
        {
            return None;
        }
        self.bindings
            .lock()
            .unwrap()
            .get(&(identity.account_id.clone(), device_id.to_owned()))
            .cloned()
    }
}

/// Adapter: a lab authority also answers the registry's
/// [`SessionAuthorizer`] seam by account id (bindings only; session
/// authentication stays the caller's step via `authenticate`).
impl SessionAuthorizer for LabAccountAuthority {
    fn authorize(&self, account_id: &str, device_id: &str) -> Option<Vec<Capability>> {
        self.authorize_device(
            &AccountIdentity {
                account_id: account_id.to_owned(),
                session_id: String::new(),
                expires_at_unix: 0,
            },
            device_id,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unprovisioned_refuses_everything() {
        let auth = UnprovisionedAccountAuthority;
        assert!(auth.authenticate("tok", 100).is_none());
        let id = AccountIdentity {
            account_id: "alice".into(),
            session_id: "s1".into(),
            expires_at_unix: 200,
        };
        assert!(auth.authorize_device(&id, "dev-1").is_none());
        assert!(!auth.can_list_device(&id, "dev-1"));
    }

    #[test]
    fn lab_sessions_bindings_expiry_and_revocation() {
        let auth = LabAccountAuthority::new();
        assert!(!auth.provision_session("", "alice", "s1", 10, 20));
        assert!(!auth.provision_session("tok", "alice", "s1", 20, 20));
        assert!(auth.provision_session("tok", "alice", "s1", 10, 20));
        auth.bind_device(
            "alice",
            "dev-1",
            &[Capability::ViewDesktop, Capability::AutomationExecute],
        );

        assert!(auth.authenticate("tok", 9).is_none(), "not yet valid");
        let id = auth.authenticate("tok", 15).expect("valid session");
        assert_eq!(id.account_id, "alice");
        assert!(auth.authenticate("tok", 20).is_none(), "expired");
        assert!(auth.authenticate("wrong", 15).is_none());
        assert_eq!(
            auth.authorize_device(&id, "dev-1"),
            Some(vec![Capability::ViewDesktop]),
            "automation ceiling dropped"
        );
        assert!(auth.authorize_device(&id, "dev-2").is_none());
        assert!(auth.can_list_device(&id, "dev-1"));
        // Registry seam agrees by account id.
        assert_eq!(
            SessionAuthorizer::authorize(&auth, "alice", "dev-1"),
            Some(vec![Capability::ViewDesktop])
        );

        auth.revoke_account("alice");
        assert!(auth.authenticate("tok", 15).is_none(), "revoked account");
        assert!(auth.authorize_device(&id, "dev-1").is_none());
    }

    #[test]
    fn lab_session_revocation_is_immediate() {
        let auth = LabAccountAuthority::new();
        assert!(auth.provision_session("tok", "bob", "s2", 0, 100));
        assert!(auth.authenticate("tok", 50).is_some());
        auth.revoke_session("tok");
        assert!(auth.authenticate("tok", 50).is_none());
    }
}

// ---------------------------------------------------------------------
// Signed-token adapter to the QFRemote account system (P0-01 binding).
//
// Decision (2026-12-15): the account session token is verified
// locally against pinned Ed25519 public keys issued by the QFRemote
// account service; device bindings and capability ceilings travel
// inside the signed claims; revocation is linked through explicit
// revoke calls plus a hook the server wires to its session teardown.
// With no pinned key provisioned the adapter refuses everything —
// there is no fallback identity and no network call on this path.
// ---------------------------------------------------------------------

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Domain separator for the canonical token encoding.
pub const ACCOUNT_TOKEN_DOMAIN: &[u8] = b"QFCORE-ACCOUNT-TOKEN-v1";
/// Hard cap on token size; oversized tokens refuse before parsing.
pub const ACCOUNT_TOKEN_MAX_BYTES: usize = 16 * 1024;
/// Default tolerated clock skew for issued-at checks (seconds).
pub const ACCOUNT_TOKEN_DEFAULT_SKEW_SECS: u64 = 60;
/// Hard cap on device bindings inside one token.
pub const ACCOUNT_TOKEN_MAX_BINDINGS: usize = 256;

/// One device binding inside signed claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDeviceBinding {
    pub device_id: String,
    pub ceiling: Vec<Capability>,
}

/// Claims the QFRemote account service signs into a session token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountTokenClaims {
    pub kid: String,
    pub token_id: String,
    pub account_id: String,
    pub session_id: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub bindings: Vec<AccountDeviceBinding>,
}

fn put_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn canonical_claims(claims: &AccountTokenClaims) -> Option<Vec<u8>> {
    if claims.kid.is_empty()
        || claims.token_id.is_empty()
        || claims.account_id.is_empty()
        || claims.session_id.is_empty()
        || claims.expires_at_unix <= claims.issued_at_unix
        || claims.bindings.len() > ACCOUNT_TOKEN_MAX_BINDINGS
    {
        return None;
    }
    let mut out = Vec::new();
    out.extend_from_slice(ACCOUNT_TOKEN_DOMAIN);
    put_field(&mut out, claims.kid.as_bytes());
    put_field(&mut out, claims.token_id.as_bytes());
    put_field(&mut out, claims.account_id.as_bytes());
    put_field(&mut out, claims.session_id.as_bytes());
    out.extend_from_slice(&claims.issued_at_unix.to_be_bytes());
    out.extend_from_slice(&claims.expires_at_unix.to_be_bytes());
    out.extend_from_slice(&(claims.bindings.len() as u32).to_be_bytes());
    for binding in &claims.bindings {
        if binding.device_id.is_empty() {
            return None;
        }
        put_field(&mut out, binding.device_id.as_bytes());
        out.extend_from_slice(&(binding.ceiling.len() as u32).to_be_bytes());
        for cap in &binding.ceiling {
            out.extend_from_slice(&cap.proto_number().to_be_bytes());
        }
    }
    Some(out)
}

/// Issue a signed token. This is the QFRemote account-service side
/// of the format, provided for tests and the lab; production
/// issuance stays in the account service, never in this server.
/// Wire shape: `canonical_claims || ed25519_signature(64)`, hex.
pub fn issue_account_token(
    signing_key: &SigningKey,
    claims: &AccountTokenClaims,
) -> Option<String> {
    let canonical = canonical_claims(claims)?;
    let signature = signing_key.sign(&canonical);
    let mut wire = canonical;
    wire.extend_from_slice(&signature.to_bytes());
    Some(wire.iter().map(|b| format!("{b:02x}")).collect())
}

/// A parsed token whose signature has not been checked.
///
/// [`inspect_account_token`] only splits the canonical body from
/// the trailing 64 signature bytes. Callers that need to trust the
/// token still use [`SignedTokenAccountAuthority::verify_token`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedAccountToken {
    pub claims: AccountTokenClaims,
    pub signature: [u8; 64],
}

/// Parse `token` without verifying the signature, the kid, or the
/// clock. `None` means the blob is not this format. A `Some` is not
/// an authentication decision and does not close P0-01.
pub fn inspect_account_token(token: &str) -> Option<InspectedAccountToken> {
    let wire = decode_hex(token)?;
    if wire.len() <= 64 {
        return None;
    }
    let (canonical, sig_bytes) = wire.split_at(wire.len() - 64);
    let claims = parse_claims(canonical)?;
    if canonical_claims(&claims)?.as_slice() != canonical {
        return None;
    }
    let mut signature = [0u8; 64];
    signature.copy_from_slice(sig_bytes);
    Some(InspectedAccountToken { claims, signature })
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn field(&mut self) -> Option<String> {
        let len = self.u32()? as usize;
        if len == 0 || len > 1024 {
            return None;
        }
        String::from_utf8(self.take(len)?.to_vec()).ok()
    }
}

fn parse_claims(bytes: &[u8]) -> Option<AccountTokenClaims> {
    let mut reader = Reader { bytes, pos: 0 };
    if reader.take(ACCOUNT_TOKEN_DOMAIN.len())? != ACCOUNT_TOKEN_DOMAIN {
        return None;
    }
    let kid = reader.field()?;
    let token_id = reader.field()?;
    let account_id = reader.field()?;
    let session_id = reader.field()?;
    let issued_at_unix = reader.u64()?;
    let expires_at_unix = reader.u64()?;
    if expires_at_unix <= issued_at_unix {
        return None;
    }
    let count = reader.u32()? as usize;
    if count > ACCOUNT_TOKEN_MAX_BINDINGS {
        return None;
    }
    let mut bindings = Vec::with_capacity(count);
    for _ in 0..count {
        let device_id = reader.field()?;
        let caps = reader.u32()? as usize;
        if caps > 64 {
            return None;
        }
        let mut ceiling = Vec::with_capacity(caps);
        for _ in 0..caps {
            let raw = u16::from_be_bytes(reader.take(2)?.try_into().ok()?);
            ceiling.push(
                Capability::ALL
                    .iter()
                    .copied()
                    .find(|c| c.proto_number() == raw)?,
            );
        }
        bindings.push(AccountDeviceBinding { device_id, ceiling });
    }
    if reader.pos != bytes.len() {
        return None;
    }
    Some(AccountTokenClaims {
        kid,
        token_id,
        account_id,
        session_id,
        issued_at_unix,
        expires_at_unix,
        bindings,
    })
}

fn decode_hex(token: &str) -> Option<Vec<u8>> {
    if !token.len().is_multiple_of(2) || token.len() / 2 > ACCOUNT_TOKEN_MAX_BYTES {
        return None;
    }
    let bytes = token.as_bytes();
    let mut out = Vec::with_capacity(token.len() / 2);
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for pair in bytes.as_chunks::<2>().0 {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

/// Revocation linkage hook: invoked with the account id whenever
/// an account/session/token revocation lands, so the server can
/// tear down live sessions (`ServerHandle::revoke_account`).
pub type AccountRevocationHook = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

/// Signed-token account authority: the QFRemote binding adapter.
/// Deny-by-default; no pinned key, unknown kid, bad signature,
/// expiry, or revocation all refuse. Bindings are only honoured
/// for sessions that authenticated through this adapter.
#[derive(Default)]
pub struct SignedTokenAccountAuthority {
    keys: Mutex<HashMap<String, VerifyingKey>>,
    sessions: Mutex<HashMap<String, AccountTokenClaims>>,
    revoked_accounts: Mutex<HashSet<String>>,
    revoked_sessions: Mutex<HashSet<String>>,
    revoked_tokens: Mutex<HashSet<String>>,
    hook: Mutex<Option<AccountRevocationHook>>,
    skew_secs: u64,
}

impl SignedTokenAccountAuthority {
    /// No keys provisioned: refuses everything (fail closed).
    pub fn new() -> Self {
        Self {
            skew_secs: ACCOUNT_TOKEN_DEFAULT_SKEW_SECS,
            ..Self::default()
        }
    }

    /// Pin one QFRemote account-service verifying key by kid.
    /// Empty kid refuses (`false`); re-pinning a kid with a
    /// *different* key replaces it (key rotation) and drops
    /// sessions authenticated under the old key — they must
    /// re-authenticate against the new pin. Re-pinning the same
    /// key is a no-op for live sessions.
    pub fn pin_key(&self, kid: impl Into<String>, key: VerifyingKey) -> bool {
        let kid = kid.into();
        if kid.is_empty() {
            return false;
        }
        let replaced = {
            let mut keys = self.keys.lock().unwrap();
            match keys.insert(kid.clone(), key) {
                Some(old) => old != key,
                None => false,
            }
        };
        if replaced {
            self.sessions
                .lock()
                .unwrap()
                .retain(|_, claims| claims.kid != kid);
        }
        true
    }

    /// Remove a pinned key and every session authenticated under
    /// it (A2-2): unpinning must not leave live sessions that
    /// `authorize` would keep honouring from cached claims.
    pub fn unpin_key(&self, kid: &str) {
        {
            self.keys.lock().unwrap().remove(kid);
        }
        self.sessions
            .lock()
            .unwrap()
            .retain(|_, claims| claims.kid != kid);
    }

    /// Whether any account-token verifying key is pinned. The
    /// server requires a presented token whenever this is true
    /// (A1-1): a pinned authority must never be bypassed by
    /// omitting the token and self-reporting the account.
    pub fn has_pinned_keys(&self) -> bool {
        !self.keys.lock().unwrap().is_empty()
    }

    fn kid_pinned(&self, kid: &str) -> bool {
        self.keys.lock().unwrap().contains_key(kid)
    }

    /// Claims are still honourable at `now_unix`: kid still
    /// pinned, inside the signed validity window, not revoked.
    /// Checked on every authorize, not only at authenticate
    /// time (A2-2), so expiry/unpinning bite live sessions.
    fn claims_live_at(&self, claims: &AccountTokenClaims, now_unix: u64) -> bool {
        now_unix >= claims.issued_at_unix.saturating_sub(self.skew_secs)
            && now_unix < claims.expires_at_unix
            && self.kid_pinned(&claims.kid)
            && !self.is_revoked(claims)
    }

    /// `authorize_device` at an explicit clock (tests / callers
    /// with their own time source).
    pub fn authorize_device_at(
        &self,
        identity: &AccountIdentity,
        device_id: &str,
        now_unix: u64,
    ) -> Option<Vec<Capability>> {
        if now_unix >= identity.expires_at_unix {
            return None;
        }
        let sessions = self.sessions.lock().unwrap();
        let claims = sessions.get(&identity.session_id)?;
        if claims.account_id != identity.account_id
            || claims.expires_at_unix != identity.expires_at_unix
            || !self.claims_live_at(claims, now_unix)
        {
            return None;
        }
        let binding = claims.bindings.iter().find(|b| b.device_id == device_id)?;
        Some(
            binding
                .ceiling
                .iter()
                .copied()
                .filter(|cap| cap.is_grantable_in_v1())
                .collect(),
        )
    }

    /// Registry-seam authorize at an explicit clock.
    pub fn authorize_at(
        &self,
        account_id: &str,
        device_id: &str,
        now_unix: u64,
    ) -> Option<Vec<Capability>> {
        let sessions = self.sessions.lock().unwrap();
        // Any live session for this account whose signed bindings
        // cover the device authorizes; an unrelated live session
        // (other device) must not shadow it.
        sessions
            .values()
            .filter(|c| c.account_id == account_id && self.claims_live_at(c, now_unix))
            .find_map(|claims| claims.bindings.iter().find(|b| b.device_id == device_id))
            .map(|binding| {
                binding
                    .ceiling
                    .iter()
                    .copied()
                    .filter(|cap| cap.is_grantable_in_v1())
                    .collect()
            })
    }

    pub fn set_revocation_hook(&self, hook: AccountRevocationHook) {
        *self.hook.lock().unwrap() = Some(hook);
    }

    fn fire_hook(&self, account_id: &str) {
        if let Some(hook) = self.hook.lock().unwrap().clone() {
            hook(account_id);
        }
    }

    pub fn revoke_account(&self, account_id: &str) {
        self.revoked_accounts
            .lock()
            .unwrap()
            .insert(account_id.to_owned());
        self.sessions
            .lock()
            .unwrap()
            .retain(|_, claims| claims.account_id != account_id);
        self.fire_hook(account_id);
    }

    pub fn revoke_session(&self, account_id: &str, session_id: &str) {
        self.revoked_sessions
            .lock()
            .unwrap()
            .insert(session_id.to_owned());
        self.sessions.lock().unwrap().remove(session_id);
        self.fire_hook(account_id);
    }

    pub fn revoke_token(&self, account_id: &str, token_id: &str) {
        self.revoked_tokens
            .lock()
            .unwrap()
            .insert(token_id.to_owned());
        self.sessions
            .lock()
            .unwrap()
            .retain(|_, claims| claims.token_id != token_id);
        self.fire_hook(account_id);
    }

    fn is_revoked(&self, claims: &AccountTokenClaims) -> bool {
        self.revoked_accounts
            .lock()
            .unwrap()
            .contains(&claims.account_id)
            || self
                .revoked_sessions
                .lock()
                .unwrap()
                .contains(&claims.session_id)
            || self
                .revoked_tokens
                .lock()
                .unwrap()
                .contains(&claims.token_id)
    }

    /// Signature, kid, window, canonical form, and revocation.
    /// Does not record a session.
    fn verify_claims(&self, session_token: &str, now_unix: u64) -> Option<AccountTokenClaims> {
        let wire = decode_hex(session_token)?;
        if wire.len() <= 64 {
            return None;
        }
        let (canonical, sig_bytes) = wire.split_at(wire.len() - 64);
        let claims = parse_claims(canonical)?;
        // Canonical re-encoding must round-trip exactly; a token
        // whose bytes are not the canonical form refuses.
        if canonical_claims(&claims)?.as_slice() != canonical {
            return None;
        }
        let key = *self.keys.lock().unwrap().get(&claims.kid)?;
        let signature = Signature::from_slice(sig_bytes).ok()?;
        key.verify(canonical, &signature).ok()?;
        if now_unix.saturating_add(self.skew_secs) < claims.issued_at_unix
            || now_unix >= claims.expires_at_unix
        {
            return None;
        }
        if self.is_revoked(&claims) {
            return None;
        }
        Some(claims)
    }

    /// Verify a presented account token and return the account
    /// inside it. Does not record a session, so device admission
    /// stays on the registry authorizer. `None` refuses: bad
    /// signature, unknown kid, expiry, revocation, or a blob that
    /// only has the right length.
    pub fn verify_token(&self, session_token: &str, now_unix: u64) -> Option<AccountIdentity> {
        let claims = self.verify_claims(session_token, now_unix)?;
        Some(AccountIdentity {
            account_id: claims.account_id,
            session_id: claims.session_id,
            expires_at_unix: claims.expires_at_unix,
        })
    }
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl AccountAuthority for SignedTokenAccountAuthority {
    fn authenticate(&self, session_token: &str, now_unix: u64) -> Option<AccountIdentity> {
        let claims = self.verify_claims(session_token, now_unix)?;
        let identity = AccountIdentity {
            account_id: claims.account_id.clone(),
            session_id: claims.session_id.clone(),
            expires_at_unix: claims.expires_at_unix,
        };
        self.sessions
            .lock()
            .unwrap()
            .insert(claims.session_id.clone(), claims);
        Some(identity)
    }

    fn authorize_device(
        &self,
        identity: &AccountIdentity,
        device_id: &str,
    ) -> Option<Vec<Capability>> {
        // A2-2: expiry and kid pin are re-checked at authorize
        // time against the wall clock, not trusted from the
        // authenticate-time verdict cached in the session.
        self.authorize_device_at(identity, device_id, now_unix_secs())
    }
}

/// Registry seam: only accounts with a live authenticated session
/// authorize, and only up to that session's signed ceiling.
impl SessionAuthorizer for SignedTokenAccountAuthority {
    fn authorize(&self, account_id: &str, device_id: &str) -> Option<Vec<Capability>> {
        // A2-2: same expiry + kid-pin re-check as authorize_device.
        self.authorize_at(account_id, device_id, now_unix_secs())
    }
}

#[cfg(test)]
mod signed_token_tests {
    use super::*;

    fn claims() -> AccountTokenClaims {
        AccountTokenClaims {
            kid: "qfremote-2026-01".into(),
            token_id: "tok-1".into(),
            account_id: "alice".into(),
            session_id: "sess-1".into(),
            issued_at_unix: 1_000,
            expires_at_unix: 2_000,
            bindings: vec![AccountDeviceBinding {
                device_id: "dev-1".into(),
                ceiling: vec![Capability::ViewDesktop, Capability::AutomationExecute],
            }],
        }
    }

    fn authority_with_key() -> (SignedTokenAccountAuthority, SigningKey) {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let auth = SignedTokenAccountAuthority::new();
        assert!(auth.pin_key("qfremote-2026-01", signing.verifying_key()));
        (auth, signing)
    }

    #[test]
    fn no_pinned_key_refuses_everything() {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let token = issue_account_token(&signing, &claims()).unwrap();
        let auth = SignedTokenAccountAuthority::new();
        assert!(auth.authenticate(&token, 1_500).is_none());
    }

    #[test]
    fn valid_token_authenticates_and_binds_device() {
        let (auth, signing) = authority_with_key();
        let token = issue_account_token(&signing, &claims()).unwrap();
        // Registry seam refuses before authentication.
        assert!(auth.authorize_at("alice", "dev-1", 1_500).is_none());
        let id = auth.authenticate(&token, 1_500).expect("valid");
        assert_eq!(id.account_id, "alice");
        assert_eq!(
            auth.authorize_device_at(&id, "dev-1", 1_500),
            Some(vec![Capability::ViewDesktop]),
            "automation ceiling dropped"
        );
        assert!(auth.authorize_device_at(&id, "dev-2", 1_500).is_none());
        assert_eq!(
            auth.authorize_at("alice", "dev-1", 1_500),
            Some(vec![Capability::ViewDesktop])
        );
    }

    #[test]
    fn tampered_unknown_kid_and_wrong_key_refuse() {
        let (auth, signing) = authority_with_key();
        let token = issue_account_token(&signing, &claims()).unwrap();
        let mut tampered = token.clone();
        tampered.replace_range(40..42, "ff");
        assert!(auth.authenticate(&tampered, 1_500).is_none());
        let mut other_kid = claims();
        other_kid.kid = "unknown".into();
        let token2 = issue_account_token(&signing, &other_kid).unwrap();
        assert!(auth.authenticate(&token2, 1_500).is_none());
        let wrong = SigningKey::from_bytes(&[9u8; 32]);
        let token3 = issue_account_token(&wrong, &claims()).unwrap();
        assert!(auth.authenticate(&token3, 1_500).is_none());
        assert!(auth.authenticate("not-hex", 1_500).is_none());
        assert!(auth.authenticate("", 1_500).is_none());
    }

    #[test]
    fn expiry_and_skew_fail_closed() {
        let (auth, signing) = authority_with_key();
        let token = issue_account_token(&signing, &claims()).unwrap();
        assert!(auth.authenticate(&token, 2_000).is_none(), "expired");
        assert!(
            auth.authenticate(&token, 900).is_none(),
            "before skew window"
        );
        assert!(auth.authenticate(&token, 950).is_some(), "within skew");
    }

    #[test]
    fn revocation_linkage_account_session_token_and_hook() {
        let (auth, signing) = authority_with_key();
        let fired = std::sync::Arc::new(Mutex::new(Vec::new()));
        let sink = fired.clone();
        auth.set_revocation_hook(std::sync::Arc::new(move |account: &str| {
            sink.lock().unwrap().push(account.to_owned());
        }));
        let token = issue_account_token(&signing, &claims()).unwrap();
        let id = auth.authenticate(&token, 1_500).unwrap();
        auth.revoke_token("alice", "tok-1");
        assert!(auth.authorize_device_at(&id, "dev-1", 1_500).is_none());
        assert!(auth.authenticate(&token, 1_500).is_none(), "revoked token");

        let mut c2 = claims();
        c2.token_id = "tok-2".into();
        c2.session_id = "sess-2".into();
        let token2 = issue_account_token(&signing, &c2).unwrap();
        assert!(auth.authenticate(&token2, 1_500).is_some());
        auth.revoke_session("alice", "sess-2");
        assert!(
            auth.authenticate(&token2, 1_500).is_none(),
            "revoked session"
        );

        let mut c3 = claims();
        c3.token_id = "tok-3".into();
        c3.session_id = "sess-3".into();
        let token3 = issue_account_token(&signing, &c3).unwrap();
        assert!(auth.authenticate(&token3, 1_500).is_some());
        auth.revoke_account("alice");
        assert!(
            auth.authenticate(&token3, 1_500).is_none(),
            "revoked account"
        );
        assert_eq!(fired.lock().unwrap().len(), 3, "hook fired per revocation");
    }

    #[test]
    fn verify_token_checks_signature_without_granting_admission() {
        let (auth, signing) = authority_with_key();
        let token = issue_account_token(&signing, &claims()).unwrap();
        let id = auth
            .verify_token(&token, 1_500)
            .expect("signature verifies");
        assert_eq!(id.account_id, "alice");
        // Same claims, zero signature: length and account_id parse,
        // the signature does not.
        let mut shape_only = token.clone();
        shape_only.replace_range(shape_only.len() - 128.., &"00".repeat(64));
        assert!(
            auth.verify_token(&shape_only, 1_500).is_none(),
            "shape is not a signature"
        );
        let wrong = SigningKey::from_bytes(&[8u8; 32]);
        let bad = issue_account_token(&wrong, &claims()).unwrap();
        assert!(auth.verify_token(&bad, 1_500).is_none(), "wrong key");
        // Verifying must not install a session the admission seam
        // would honor. That stays authenticate + the authorizer.
        assert!(auth.authorize_at("alice", "dev-1", 1_500).is_none());
        assert!(auth.authenticate(&token, 1_500).is_some());
        assert!(auth.authorize_at("alice", "dev-1", 1_500).is_some());
    }

    #[test]
    fn inspect_parses_without_trusting_the_signature() {
        let (_, signing) = authority_with_key();
        let token = issue_account_token(&signing, &claims()).unwrap();
        let inspected = inspect_account_token(&token).expect("parse");
        assert_eq!(inspected.claims, claims());
        let mut bad = token.clone();
        bad.replace_range(
            bad.len() - 2..,
            if bad.ends_with("00") { "ff" } else { "00" },
        );
        let still = inspect_account_token(&bad).expect("bad signature still parses");
        assert_eq!(still.claims.account_id, "alice");
        assert_ne!(still.signature, inspected.signature);
        let (auth, _) = authority_with_key();
        assert!(auth.verify_token(&bad, 1_500).is_none());
    }

    #[test]
    fn authorize_rechecks_expiry_and_kid_pin_and_unpin_clears_sessions() {
        // A2-2: authenticate-time success must not be cached
        // forever. Expiry, unpinning, and re-pinning a different
        // key under the same kid all revoke authorize at once.
        let (auth, signing) = authority_with_key();
        assert!(auth.has_pinned_keys());
        let token = issue_account_token(&signing, &claims()).unwrap();
        let id = auth.authenticate(&token, 1_500).expect("valid");
        assert!(auth.authorize_device_at(&id, "dev-1", 1_500).is_some());
        assert!(auth.authorize_at("alice", "dev-1", 1_500).is_some());
        // Expiry at authorize time (both seams), even though the
        // session record is still stored.
        assert!(
            auth.authorize_device_at(&id, "dev-1", 2_000).is_none(),
            "expired identity"
        );
        assert!(
            auth.authorize_at("alice", "dev-1", 2_000).is_none(),
            "expired claims"
        );
        // Wall-clock seams agree: these claims expired in 1970.
        assert!(auth.authorize_device(&id, "dev-1").is_none());
        assert!(SessionAuthorizer::authorize(&auth, "alice", "dev-1").is_none());

        // Unpin clears the stored session, not just the key.
        auth.unpin_key("qfremote-2026-01");
        assert!(!auth.has_pinned_keys());
        assert!(
            auth.authorize_device_at(&id, "dev-1", 1_500).is_none(),
            "unpinned"
        );
        assert!(
            auth.authorize_at("alice", "dev-1", 1_500).is_none(),
            "unpinned seam"
        );
        assert!(
            auth.authenticate(&token, 1_500).is_none(),
            "no pin, no auth"
        );

        // Re-pin the same key: old session stays cleared until
        // the client re-authenticates.
        assert!(auth.pin_key("qfremote-2026-01", signing.verifying_key()));
        assert!(
            auth.authorize_device_at(&id, "dev-1", 1_500).is_none(),
            "session cleared"
        );
        let id = auth.authenticate(&token, 1_500).expect("re-auth");
        assert!(auth.authorize_device_at(&id, "dev-1", 1_500).is_some());

        // Re-pinning a different key under the same kid drops
        // sessions minted under the old key.
        let rotated = SigningKey::from_bytes(&[11u8; 32]);
        assert!(auth.pin_key("qfremote-2026-01", rotated.verifying_key()));
        assert!(
            auth.authorize_device_at(&id, "dev-1", 1_500).is_none(),
            "rotated pin"
        );
        assert!(
            auth.authorize_at("alice", "dev-1", 1_500).is_none(),
            "rotated seam"
        );
        assert!(
            auth.authenticate(&token, 1_500).is_none(),
            "old key refused"
        );
    }
}

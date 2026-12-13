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

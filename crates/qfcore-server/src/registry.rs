//! Device registry types and the authorization seam.
//!
//! Ownership and capability ceilings are *policy*, and policy data
//! (accounts, bindings, sharing) does not exist in the protocol crate
//! yet. The server therefore takes a [`SessionAuthorizer`]: the
//! production implementation will read account/device bindings from
//! durable storage; [`AllowlistAuthorizer`] is the explicit,
//! deny-by-default development implementation used by the binary's
//! `--allow` flags and by tests. Nothing is authorized by default.

use std::collections::HashMap;

use qfcore_protocol::Capability;

/// Account authority seam (P0-01, interface only — not wired to any
/// production account system).
///
/// The protocol layer already owns the reserved interface
/// [`AccountAuthority`] plus two implementations: the fail-closed
/// [`UnprovisionedAccountAuthority`] and the seedable lab authority
/// [`LabAccountAuthority`]. The server reuses that interface verbatim:
/// `SessionAuthorizer` maps an *authenticated* account to a device
/// capability ceiling, while `AccountAuthority` is the separate check
/// that an `account_id` actually names a real authenticated account
/// principal. Until a production account authority lands (P0-01
/// closed), [`LabAccountAuthority`] is the development/lab wiring and
/// [`UnprovisionedAccountAuthority`] remains the fail-closed default.
pub use qfcore_protocol::product::{
    AccountAuthority, LabAccountAuthority, UnprovisionedAccountAuthority,
};

/// Public view of one registered device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub device_id: String,
    pub name: String,
    pub platform: String,
    /// Capabilities the agent declared at registration. A session can
    /// never receive more than this set (intersection is enforced at
    /// matchmaking time, on top of the authorizer ceiling).
    pub capabilities: Vec<Capability>,
    /// Heartbeat seen within the server's heartbeat timeout.
    pub online: bool,
    /// A session is attached to this device, including one that is
    /// logically closed but still draining its relay resources:
    /// busy clears only at physical release, never early.
    pub busy: bool,
}

/// Coarse device status for display / scheduling decisions.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum DeviceStatus {
    Offline,
    Online,
    Busy,
}

impl DeviceInfo {
    pub fn status(&self) -> DeviceStatus {
        if !self.online {
            DeviceStatus::Offline
        } else if self.busy {
            DeviceStatus::Busy
        } else {
            DeviceStatus::Online
        }
    }
}

/// Decides whether an account may open a session to a device, and with
/// which capability ceiling. Returning `None` denies the session; the
/// server maps that to `UNAUTHORIZED` without revealing whether the
/// device exists (the offline check runs first and uses the same
/// outward shape for unknown devices).
pub trait SessionAuthorizer: Send + Sync {
    /// Capability ceiling for `(account_id, device_id)`, or `None` to
    /// deny. The granted set is the intersection of this ceiling, the
    /// controller's request and the agent's declared capabilities.
    fn authorize(&self, account_id: &str, device_id: &str) -> Option<Vec<Capability>>;

    /// Whether the account may see the device in list queries.
    fn can_list(&self, account_id: &str, device_id: &str) -> bool {
        self.authorize(account_id, device_id).is_some()
    }
}

/// Deny-by-default allowlist: explicit `(account, device) -> ceiling`
/// entries only. This is the binary's `--allow` model and the test
/// authorizer; it is not an account system (see crate docs TODO).
#[derive(Debug, Default)]
pub struct AllowlistAuthorizer {
    entries: HashMap<(String, String), Vec<Capability>>,
}

impl AllowlistAuthorizer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Allow `account_id` to control `device_id` with at most
    /// `ceiling` capabilities. `automation.execute` in the ceiling is
    /// dropped: it is forbidden in v1 and can never be granted, even
    /// if an operator writes it into an allowlist by mistake.
    pub fn allow(
        &mut self,
        account_id: impl Into<String>,
        device_id: impl Into<String>,
        ceiling: &[Capability],
    ) -> &mut Self {
        let ceiling: Vec<Capability> = ceiling
            .iter()
            .copied()
            .filter(|cap| cap.is_grantable_in_v1())
            .collect();
        self.entries
            .insert((account_id.into(), device_id.into()), ceiling);
        self
    }
}

impl SessionAuthorizer for AllowlistAuthorizer {
    fn authorize(&self, account_id: &str, device_id: &str) -> Option<Vec<Capability>> {
        self.entries
            .get(&(account_id.to_owned(), device_id.to_owned()))
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_is_deny_by_default_and_drops_automation() {
        let mut auth = AllowlistAuthorizer::new();
        assert!(auth.authorize("alice", "dev-1").is_none());
        auth.allow(
            "alice",
            "dev-1",
            &[Capability::ViewDesktop, Capability::AutomationExecute],
        );
        assert_eq!(
            auth.authorize("alice", "dev-1"),
            Some(vec![Capability::ViewDesktop])
        );
        assert!(auth.authorize("bob", "dev-1").is_none());
        assert!(auth.can_list("alice", "dev-1"));
        assert!(!auth.can_list("bob", "dev-1"));
    }
}

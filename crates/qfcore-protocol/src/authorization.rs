//! Session capability authorization (QFCORE-ADR-009 §三 M-04 / §二 F-05).
//!
//! The authoritative source of capabilities is a *verified* short-term
//! authorization credential. The real verification path (signature check,
//! expiry, device/account binding) is NOT implemented here — it belongs to
//! Sprint 02 (real issuance / verification). This module models the
//! *result* of that verification: a read-only authorization snapshot that
//! the `Session` stores and can never enlarge by itself.
//!
//! [`AuthorizationSnapshot::synthetic`] builds such a snapshot for model
//! tests. Constructing one does **not** perform any cryptographic
//! verification; the name `synthetic` is deliberate. Nothing in this crate
//! may treat a synthetic snapshot as proof that a real signature verified.
//!
//! Rules enforced here (PROTOCOL-v1 §5.2, STATE-MACHINE-CONTRACT §6):
//! - Every operation goes through one choke point, [`Session::authorize_action`]
//!   (called by `accept_input` and by the `file.write` model path).
//! - A missing snapshot, a snapshot bound to another generation, or a
//!   capability outside the snapshot all yield `PolicyDenied`.
//! - `automation.execute` is forbidden in QFCore v1, even if a credential
//!   erroneously carries it. [`Capability::AutomationExecute`] exists only
//!   so the model can represent — and reject — such a credential.

use std::collections::BTreeSet;

/// One individually authorized capability (PROTOCOL-v1 §5.1).
///
/// Declaration order is the canonical order (== proto `Capability` enum
/// numbers in `proto/qfcore/v1/core.proto`).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Capability {
    /// `view.desktop` (proto 1).
    ViewDesktop,
    /// `input.keyboard` (proto 2).
    InputKeyboard,
    /// `input.pointer` (proto 3).
    InputPointer,
    /// `clipboard.read` (proto 4).
    ClipboardRead,
    /// `clipboard.write` (proto 5).
    ClipboardWrite,
    /// `file.read` (proto 6).
    FileRead,
    /// `file.write` (proto 7).
    FileWrite,
    /// `automation.execute` (proto 8, reserved).
    ///
    /// Forbidden in QFCore v1 (ADR-009 F-05). The variant exists only so a
    /// credential that erroneously carries it can be represented and
    /// rejected; it is never granted.
    AutomationExecute,
    /// `audio.listen` (proto 9, P1-07): receive the device audio
    /// stream. Independent of `view.desktop` — seeing the screen
    /// never implies hearing it.
    AudioListen,
}

impl Capability {
    /// Stable proto enum number (`proto/qfcore/v1/core.proto`).
    pub const fn proto_number(self) -> u16 {
        match self {
            Capability::ViewDesktop => 1,
            Capability::InputKeyboard => 2,
            Capability::InputPointer => 3,
            Capability::ClipboardRead => 4,
            Capability::ClipboardWrite => 5,
            Capability::FileRead => 6,
            Capability::FileWrite => 7,
            Capability::AutomationExecute => 8,
            Capability::AudioListen => 9,
        }
    }

    /// Whether this capability may ever be granted in QFCore v1.
    pub const fn is_grantable_in_v1(self) -> bool {
        !matches!(self, Capability::AutomationExecute)
    }

    /// Stable product-facing capability name (P1-15 catalog).
    pub const fn name(self) -> &'static str {
        match self {
            Capability::ViewDesktop => "view.desktop",
            Capability::InputKeyboard => "input.keyboard",
            Capability::InputPointer => "input.pointer",
            Capability::ClipboardRead => "clipboard.read",
            Capability::ClipboardWrite => "clipboard.write",
            Capability::FileRead => "file.read",
            Capability::FileWrite => "file.write",
            Capability::AutomationExecute => "automation.execute",
            Capability::AudioListen => "audio.listen",
        }
    }

    /// Every capability in canonical (proto-number) order.
    pub const ALL: [Capability; 9] = [
        Capability::ViewDesktop,
        Capability::InputKeyboard,
        Capability::InputPointer,
        Capability::ClipboardRead,
        Capability::ClipboardWrite,
        Capability::FileRead,
        Capability::FileWrite,
        Capability::AutomationExecute,
        Capability::AudioListen,
    ];
}

/// One operation a caller wants to perform. Mirrors [`Capability`] plus
/// the forbidden automation operation, so the *attempt* can be checked
/// against the snapshot instead of being unrepresentable.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Action {
    /// View the remote desktop.
    ViewDesktop,
    /// Keyboard input.
    InputKeyboard,
    /// Pointer input.
    InputPointer,
    /// Read the clipboard.
    ClipboardRead,
    /// Write the clipboard.
    ClipboardWrite,
    /// Read a file.
    FileRead,
    /// Write a file.
    FileWrite,
    /// Automation execution — forbidden in v1, always denied.
    AutomationExecute,
    /// Listen to the device audio stream.
    AudioListen,
}

impl Action {
    /// The capability that authorizes this action, if any.
    /// `AutomationExecute` has none: no capability can authorize it.
    pub const fn required_capability(self) -> Option<Capability> {
        match self {
            Action::ViewDesktop => Some(Capability::ViewDesktop),
            Action::InputKeyboard => Some(Capability::InputKeyboard),
            Action::InputPointer => Some(Capability::InputPointer),
            Action::ClipboardRead => Some(Capability::ClipboardRead),
            Action::ClipboardWrite => Some(Capability::ClipboardWrite),
            Action::FileRead => Some(Capability::FileRead),
            Action::FileWrite => Some(Capability::FileWrite),
            Action::AutomationExecute => None,
            Action::AudioListen => Some(Capability::AudioListen),
        }
    }
}

/// Why a synthetic authorization snapshot could not be built.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum AuthorizationError {
    /// The capability list contained `automation.execute` (v1 forbidden).
    AutomationExecuteForbidden,
    /// The capability list was empty: capabilities are a required field.
    EmptyCapabilities,
    /// The same capability appeared twice.
    DuplicateCapability,
}

impl AuthorizationError {
    /// Stable machine-readable reason string.
    pub const fn reason(self) -> &'static str {
        match self {
            AuthorizationError::AutomationExecuteForbidden => "AUTOMATION_EXECUTE_FORBIDDEN",
            AuthorizationError::EmptyCapabilities => "EMPTY_CAPABILITIES",
            AuthorizationError::DuplicateCapability => "DUPLICATE_CAPABILITY",
        }
    }
}

/// Read-only authorization snapshot stored on a `Session`.
///
/// This is the *result* of verification, not verification itself. In the
/// Sprint 01 model it is built with [`AuthorizationSnapshot::synthetic`]
/// by tests / the simulator; in production it must come from the real
/// credential verification path (Sprint 02). The snapshot is immutable
/// once built: the `Session` can replace it wholesale on re-authentication
/// but can never add a capability to it.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AuthorizationSnapshot {
    account_id: String,
    device_id: String,
    session_id: [u8; 16],
    generation: u64,
    capabilities: BTreeSet<Capability>,
    credential_id: [u8; 16],
    issued_at_ms: u64,
    expires_at_ms: u64,
}

impl AuthorizationSnapshot {
    /// Build a MODEL-ONLY synthetic snapshot.
    ///
    /// This performs no cryptographic verification and must never be
    /// presented as evidence that a real signature verified. It validates
    /// only the *shape* of the snapshot: no `automation.execute`, no empty
    /// capability set, no duplicates.
    ///
    /// The eight parameters intentionally mirror the frozen credential
    /// field set (ADR-003 §2.9); splitting them would obscure the
    /// one-to-one mapping, so the `too_many_arguments` lint is allowed
    /// here with this justification.
    #[allow(clippy::too_many_arguments)]
    pub fn synthetic(
        account_id: impl Into<String>,
        device_id: impl Into<String>,
        session_id: [u8; 16],
        generation: u64,
        capabilities: &[Capability],
        credential_id: [u8; 16],
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, AuthorizationError> {
        if capabilities.is_empty() {
            return Err(AuthorizationError::EmptyCapabilities);
        }
        let mut set = BTreeSet::new();
        for capability in capabilities {
            if !capability.is_grantable_in_v1() {
                return Err(AuthorizationError::AutomationExecuteForbidden);
            }
            if !set.insert(*capability) {
                return Err(AuthorizationError::DuplicateCapability);
            }
        }
        Ok(Self {
            account_id: account_id.into(),
            device_id: device_id.into(),
            session_id,
            generation,
            capabilities: set,
            credential_id,
            issued_at_ms,
            expires_at_ms,
        })
    }

    /// Build a snapshot from an already-verified credential
    /// (Sprint 02 S-03).
    ///
    /// Callers must pass a [`crate::credential::VerifiedAuthorization`]:
    /// only a credential that passed window, single-use and COSE_Sign1
    /// verification may become a snapshot. The shape validation is the
    /// same as [`AuthorizationSnapshot::synthetic`]; the difference is
    /// provenance, not fields — this constructor is the one the
    /// handshake uses, and `synthetic` stays model-only.
    pub fn verified(
        verified: &crate::credential::VerifiedAuthorization,
    ) -> Result<Self, AuthorizationError> {
        let payload = verified.payload();
        Self::synthetic(
            payload.account_id.as_str(),
            payload.device_id.as_str(),
            payload.session_id,
            payload.generation,
            &payload.capabilities,
            payload.credential_id,
            payload.issued_at_ms,
            payload.expires_at_ms,
        )
    }

    /// Whether this snapshot authorizes `action`.
    pub fn grants(&self, action: Action) -> bool {
        match action.required_capability() {
            Some(capability) => self.capabilities.contains(&capability),
            None => false,
        }
    }

    /// Capabilities in canonical (proto-number ascending) order.
    pub fn capabilities(&self) -> Vec<Capability> {
        self.capabilities.iter().copied().collect()
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub const fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn credential_id(&self) -> [u8; 16] {
        self.credential_id
    }

    pub const fn issued_at_ms(&self) -> u64 {
        self.issued_at_ms
    }

    pub const fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(capabilities: &[Capability]) -> Result<AuthorizationSnapshot, AuthorizationError> {
        AuthorizationSnapshot::synthetic(
            "acct-1",
            "dev-1",
            [0u8; 16],
            1,
            capabilities,
            [1u8; 16],
            0,
            120_000,
        )
    }

    #[test]
    fn synthetic_snapshot_grants_listed_capabilities_only() {
        let auth = snapshot(&[Capability::ViewDesktop, Capability::InputPointer]).unwrap();
        assert!(auth.grants(Action::ViewDesktop));
        assert!(auth.grants(Action::InputPointer));
        assert!(!auth.grants(Action::InputKeyboard));
        assert!(!auth.grants(Action::FileWrite));
        // Canonical order: proto-number ascending, regardless of input order.
        assert_eq!(
            auth.capabilities(),
            vec![Capability::ViewDesktop, Capability::InputPointer]
        );
    }

    #[test]
    fn automation_execute_is_never_granted() {
        let auth = snapshot(&[Capability::ViewDesktop, Capability::FileWrite]).unwrap();
        assert!(!auth.grants(Action::AutomationExecute));
    }

    #[test]
    fn snapshot_rejects_automation_execute_at_construction() {
        assert_eq!(
            snapshot(&[Capability::ViewDesktop, Capability::AutomationExecute]),
            Err(AuthorizationError::AutomationExecuteForbidden)
        );
    }

    #[test]
    fn snapshot_rejects_empty_and_duplicate_capabilities() {
        assert_eq!(snapshot(&[]), Err(AuthorizationError::EmptyCapabilities));
        assert_eq!(
            snapshot(&[Capability::ViewDesktop, Capability::ViewDesktop]),
            Err(AuthorizationError::DuplicateCapability)
        );
    }
}

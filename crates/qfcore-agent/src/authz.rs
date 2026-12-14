//! Continuous per-operation authorization (P0-04).
//!
//! A verified handshake (`authorized`) is only the entry ticket:
//! every protected operation the agent executes — desktop view,
//! keyboard, pointer, file read, file write, clipboard read/write,
//! audio listen, session recovery — must pass [`authorize`]
//! immediately before
//! execution. The check consumes the live session facts: agent
//! state, revocation, handshake authorization, lease validity,
//! generation and granted capability. Lease expiry, revocation or
//! a generation advance therefore deny the *next* operation even
//! if no teardown notice ever arrives; there is no execution path
//! that bypasses this gate.
//!
//! Clipboard directions and audio listen are independent
//! capabilities, never combined into a broader grant.

use qfcore_protocol::Capability;

use crate::agent::AgentState;
use crate::error::{AgentError, AgentResult};

/// One protected operation class, mapped to its granting
/// capability. Recovery has no capability of its own: it requires
/// a live, unrevoked, lease-valid authorization and a strictly
/// advancing generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedOp {
    ViewDesktop,
    Keyboard,
    Pointer,
    FileRead,
    FileWrite,
    ClipboardRead,
    ClipboardWrite,
    AudioListen,
    Recover,
}

impl ProtectedOp {
    pub const fn capability(self) -> Option<Capability> {
        match self {
            ProtectedOp::ViewDesktop => Some(Capability::ViewDesktop),
            ProtectedOp::Keyboard => Some(Capability::InputKeyboard),
            ProtectedOp::Pointer => Some(Capability::InputPointer),
            ProtectedOp::FileRead => Some(Capability::FileRead),
            ProtectedOp::FileWrite => Some(Capability::FileWrite),
            ProtectedOp::ClipboardRead => Some(Capability::ClipboardRead),
            ProtectedOp::ClipboardWrite => Some(Capability::ClipboardWrite),
            ProtectedOp::AudioListen => Some(Capability::AudioListen),
            ProtectedOp::Recover => None,
        }
    }
}

/// Why an operation was denied. Distinct reasons, never collapsed:
/// expiry, revocation and stale generation have different
/// recovery semantics (裁决 6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthzDeny {
    /// No session authorization installed at all.
    NoSession,
    /// Session offered/accepted but handshake not yet verified.
    NotAuthorized,
    /// Authorization revoked (server notice or local decision).
    Revoked,
    /// Lease deadline reached; renewal did not arrive in time.
    LeaseExpired,
    /// Operation carries a generation other than the current one
    /// (for recovery: not strictly advancing).
    StaleGeneration,
    /// The operation's capability was not granted.
    CapabilityMissing,
    /// Agent is not in a state that may execute this operation.
    WrongState,
}

impl AuthzDeny {
    pub const fn reason(self) -> &'static str {
        match self {
            AuthzDeny::NoSession => "no session authorization",
            AuthzDeny::NotAuthorized => "handshake not authorized",
            AuthzDeny::Revoked => "authorization revoked",
            AuthzDeny::LeaseExpired => "lease expired",
            AuthzDeny::StaleGeneration => "stale generation",
            AuthzDeny::CapabilityMissing => "capability not granted",
            AuthzDeny::WrongState => "agent state forbids operation",
        }
    }

    /// PROTOCOL-v1 §8 semantics for the denial (spider audit
    /// B-14: session responsibility was confused — revocation,
    /// missing authorization, stale generation and missing
    /// capability all collapsed into UNAUTHORIZED, so a caller
    /// could not tell "re-register the device" from "re-auth"
    /// from "stale frame").
    pub const fn protocol_code(self) -> &'static str {
        match self {
            AuthzDeny::LeaseExpired => "LEASE_EXPIRED",
            AuthzDeny::Revoked => "DEVICE_REVOKED",
            AuthzDeny::NoSession | AuthzDeny::NotAuthorized => "AUTH_REQUIRED",
            AuthzDeny::StaleGeneration => "SEQUENCE_VIOLATION",
            AuthzDeny::CapabilityMissing => "POLICY_DENIED",
            AuthzDeny::WrongState => "SESSION_EXPIRED",
        }
    }

    /// Wire code when the denied operation is session recovery
    /// (B-08): permanent identity/authorization refusal is
    /// RECOVERY_DENIED; lease expiry during recovery stays
    /// LEASE_EXPIRED (PROTOCOL-v1 §11 priority rule).
    pub const fn recovery_protocol_code(self) -> &'static str {
        match self {
            AuthzDeny::LeaseExpired => "LEASE_EXPIRED",
            _ => "RECOVERY_DENIED",
        }
    }
}

impl From<AuthzDeny> for AgentError {
    fn from(deny: AuthzDeny) -> Self {
        AgentError::Unauthorized(deny)
    }
}

/// Live authorization facts for the current session. Installed
/// pending at offer acceptance, activated only by a verified
/// handshake, mutated by lease renewal / revocation / recovery,
/// dropped at close. Times are monotonic milliseconds on the
/// caller's clock (runner: elapsed since start).
#[derive(Debug, Clone)]
pub struct SessionAuthorization {
    pub session_id: [u8; 16],
    pub generation: u64,
    pub granted: Vec<Capability>,
    pub authorized: bool,
    pub revoked: bool,
    pub lease_deadline_ms: u64,
}

impl SessionAuthorization {
    /// Pending authorization at offer acceptance: nothing may
    /// execute until [`SessionAuthorization::activate`] runs after
    /// the credential handshake verifies.
    pub fn pending(session_id: [u8; 16], generation: u64, lease_deadline_ms: u64) -> Self {
        Self {
            session_id,
            generation,
            granted: Vec::new(),
            authorized: false,
            revoked: false,
            lease_deadline_ms,
        }
    }

    /// Handshake verified: record the credential's granted
    /// capabilities (the offer's list is not authoritative) and
    /// start the lease clock.
    pub fn activate(&mut self, granted: Vec<Capability>, lease_deadline_ms: u64) {
        self.granted = granted;
        self.authorized = true;
        self.lease_deadline_ms = lease_deadline_ms;
    }
}

/// The single authorization gate. `generation` is the generation
/// the operation claims (input/chunk frames); `None` means the
/// operation is bound to the current context implicitly (desktop
/// pump, file requests) and still checks every other fact.
/// Recovery passes the proposed new generation, which must
/// strictly advance.
pub fn authorize(
    state: AgentState,
    authz: Option<&SessionAuthorization>,
    op: ProtectedOp,
    generation: Option<u64>,
    now_ms: u64,
) -> Result<(), AuthzDeny> {
    let state_ok = match op {
        ProtectedOp::Recover => state == AgentState::TransportLost,
        _ => state == AgentState::InSession,
    };
    if !state_ok {
        return Err(AuthzDeny::WrongState);
    }
    let authz = authz.ok_or(AuthzDeny::NoSession)?;
    if authz.revoked {
        return Err(AuthzDeny::Revoked);
    }
    if !authz.authorized {
        return Err(AuthzDeny::NotAuthorized);
    }
    if now_ms >= authz.lease_deadline_ms {
        return Err(AuthzDeny::LeaseExpired);
    }
    if let Some(claimed) = generation {
        let generation_ok = match op {
            ProtectedOp::Recover => claimed > authz.generation,
            _ => claimed == authz.generation,
        };
        if !generation_ok {
            return Err(AuthzDeny::StaleGeneration);
        }
    }
    if let Some(capability) = op.capability() {
        if !authz.granted.contains(&capability) {
            return Err(AuthzDeny::CapabilityMissing);
        }
    }
    Ok(())
}

/// Convenience wrapper returning the agent error type.
pub fn authorize_op(
    state: AgentState,
    authz: Option<&SessionAuthorization>,
    op: ProtectedOp,
    generation: Option<u64>,
    now_ms: u64,
) -> AgentResult<()> {
    authorize(state, authz, op, generation, now_ms).map_err(|deny| {
        if op == ProtectedOp::Recover {
            AgentError::RecoveryDenied(deny)
        } else {
            AgentError::Unauthorized(deny)
        }
    })
}

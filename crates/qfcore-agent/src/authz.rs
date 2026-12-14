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
    /// The single agent-side lease deadline (spider audit A-06):
    /// set once from the server-granted remaining lease at offer
    /// acceptance / recovery, extended only by a bound
    /// LEASE_RENEW_OK. Handshake completion does NOT restart it,
    /// and the runner holds no second Instant deadline.
    pub lease_deadline_ms: u64,
    /// Whether this session generation requires the privacy
    /// lock. Carried in the authorization facts so every
    /// protected operation can be denied while the lock is not
    /// actually engaged (A-05), and recovery re-applies the new
    /// offer's requirement instead of the old generation's.
    pub lock_required: bool,
}

impl SessionAuthorization {
    /// Pending authorization at offer acceptance: nothing may
    /// execute until [`SessionAuthorization::activate`] runs after
    /// the credential handshake verifies.
    pub fn pending(
        session_id: [u8; 16],
        generation: u64,
        lease_deadline_ms: u64,
        lock_required: bool,
    ) -> Self {
        Self {
            session_id,
            generation,
            granted: Vec::new(),
            authorized: false,
            revoked: false,
            lease_deadline_ms,
            lock_required,
        }
    }

    /// Handshake verified: record the credential's granted
    /// capabilities (the offer's list is not authoritative). The
    /// lease deadline is deliberately untouched (A-06): it was
    /// fixed at offer acceptance from the server's remaining
    /// lease, so a slow handshake consumes lease instead of
    /// silently minting a fresh one the server does not share.
    pub fn activate(&mut self, granted: Vec<Capability>) {
        self.granted = granted;
        self.authorized = true;
    }
}

/// The single authorization gate. `generation` is the generation
/// the operation claims (input/chunk frames). `None` is NOT an
/// implicit-binding shortcut (spider audit A-19): it is denied as
/// a stale generation, so no caller can skip the generation check
/// by omitting it. Internal pumps pass the generation captured
/// from the live authorization at entry. Recovery passes the
/// proposed new generation, which must strictly advance.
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
    let Some(claimed) = generation else {
        return Err(AuthzDeny::StaleGeneration);
    };
    let generation_ok = match op {
        // Recovery must advance, and never to u64::MAX: a session
        // at MAX could never recover again (generation + 1 would
        // overflow), so MAX is refused as a generation outright.
        ProtectedOp::Recover => claimed > authz.generation && claimed != u64::MAX,
        _ => claimed == authz.generation,
    };
    if !generation_ok {
        return Err(AuthzDeny::StaleGeneration);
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

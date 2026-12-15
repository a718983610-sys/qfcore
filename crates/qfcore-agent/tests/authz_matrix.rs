//! Exhaustive permission matrix + revocation/lease path coverage
//! for the continuous authorization gate (P0-04).
//!
//! The matrix enumerates every combination of agent state ×
//! protected op × authorization variant × claimed generation ×
//! granted-capability subset shape, and checks the exact denial
//! reason and PROTOCOL-v1 §8 code against an oracle that encodes
//! the documented precedence independently:
//!   WrongState > NoSession > Revoked > NotAuthorized >
//!   LeaseExpired > StaleGeneration > CapabilityMissing.
//! `automation.execute` (capability 8) is included in granted
//! subsets: it must never satisfy any operation.

use qfcore_agent::agent::AgentState;
use qfcore_agent::authz::{authorize, AuthzDeny, ProtectedOp, SessionAuthorization};
use qfcore_protocol::Capability;

const OPS: [ProtectedOp; 9] = [
    ProtectedOp::ViewDesktop,
    ProtectedOp::Keyboard,
    ProtectedOp::Pointer,
    ProtectedOp::FileRead,
    ProtectedOp::FileWrite,
    ProtectedOp::ClipboardRead,
    ProtectedOp::ClipboardWrite,
    ProtectedOp::AudioListen,
    ProtectedOp::Recover,
];

const STATES: [AgentState; 5] = [
    AgentState::Idle,
    AgentState::Registered,
    AgentState::InSession,
    AgentState::TransportLost,
    AgentState::Closing,
];

const ALL_CAPS: [Capability; 9] = [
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

const GEN: u64 = 5;
const DEADLINE: u64 = 30_000;
const NOW: u64 = 10_000;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Variant {
    NoSession,
    Pending,
    Authorized,
    Revoked,
    Expired,
    RevokedAndExpired,
    PendingAndRevoked,
}

fn make_authz(variant: Variant, granted: Vec<Capability>) -> Option<SessionAuthorization> {
    if variant == Variant::NoSession {
        return None;
    }
    let deadline = match variant {
        Variant::Expired | Variant::RevokedAndExpired => NOW, // now >= deadline
        _ => DEADLINE,
    };
    let mut authz = SessionAuthorization::pending([1u8; 16], GEN, deadline, false);
    match variant {
        Variant::Pending => {}
        Variant::PendingAndRevoked => authz.revoked = true,
        _ => {
            authz.activate(granted);
            if matches!(variant, Variant::Revoked | Variant::RevokedAndExpired) {
                authz.revoked = true;
            }
        }
    }
    Some(authz)
}

/// Independent oracle: documented precedence, restated.
fn oracle(
    state: AgentState,
    variant: Variant,
    op: ProtectedOp,
    generation: Option<u64>,
    granted: &[Capability],
) -> Result<(), AuthzDeny> {
    let state_ok = match op {
        ProtectedOp::Recover => state == AgentState::TransportLost,
        _ => state == AgentState::InSession,
    };
    if !state_ok {
        return Err(AuthzDeny::WrongState);
    }
    match variant {
        Variant::NoSession => return Err(AuthzDeny::NoSession),
        Variant::Revoked | Variant::RevokedAndExpired | Variant::PendingAndRevoked => {
            return Err(AuthzDeny::Revoked)
        }
        Variant::Pending => return Err(AuthzDeny::NotAuthorized),
        Variant::Expired => return Err(AuthzDeny::LeaseExpired),
        Variant::Authorized => {}
    }
    let generation_ok = match (op, generation) {
        (_, None) => false,
        (ProtectedOp::Recover, Some(g)) => g > GEN && g != u64::MAX,
        (_, Some(g)) => g == GEN,
    };
    if !generation_ok {
        return Err(AuthzDeny::StaleGeneration);
    }
    if let Some(cap) = op.capability() {
        if !granted.contains(&cap) {
            return Err(AuthzDeny::CapabilityMissing);
        }
    }
    Ok(())
}

#[test]
fn permission_matrix_exhaustive() {
    let variants = [
        Variant::NoSession,
        Variant::Pending,
        Variant::Authorized,
        Variant::Revoked,
        Variant::Expired,
        Variant::RevokedAndExpired,
        Variant::PendingAndRevoked,
    ];
    let generations = [
        None,
        Some(0),
        Some(GEN - 1),
        Some(GEN),
        Some(GEN + 1),
        Some(u64::MAX),
    ];
    // Granted-subset shapes: empty, each single capability
    // (including forbidden automation.execute), all, all-but-one
    // for each grantable capability.
    let mut subsets: Vec<Vec<Capability>> = vec![Vec::new(), ALL_CAPS.to_vec()];
    for cap in ALL_CAPS {
        subsets.push(vec![cap]);
        subsets.push(ALL_CAPS.iter().copied().filter(|c| *c != cap).collect());
    }

    let mut checked = 0usize;
    let mut allowed = 0usize;
    for state in STATES {
        for op in OPS {
            for variant in variants {
                for generation in generations {
                    for granted in &subsets {
                        let authz = make_authz(variant, granted.clone());
                        let got = authorize(state, authz.as_ref(), op, generation, NOW);
                        let want = oracle(state, variant, op, generation, granted);
                        assert_eq!(
                            got, want,
                            "state={state:?} op={op:?} variant={variant:?} \
                             generation={generation:?} granted={granted:?}"
                        );
                        if got.is_ok() {
                            allowed += 1;
                            // An allow is only ever: right state,
                            // authorized, live lease, right
                            // generation, capability granted.
                            assert_eq!(variant, Variant::Authorized);
                        }
                        checked += 1;
                    }
                }
            }
        }
    }
    // 5 states × 9 ops × 7 variants × 6 generations × 20 subsets.
    assert_eq!(checked, 5 * 9 * 7 * 6 * 20);
    assert!(allowed > 0);
    println!("permission matrix: {checked} combinations, {allowed} allowed");
}

#[test]
fn deny_reasons_map_to_distinct_protocol_codes() {
    let cases = [
        (AuthzDeny::LeaseExpired, "LEASE_EXPIRED"),
        (AuthzDeny::Revoked, "DEVICE_REVOKED"),
        (AuthzDeny::NoSession, "AUTH_REQUIRED"),
        (AuthzDeny::NotAuthorized, "AUTH_REQUIRED"),
        (AuthzDeny::StaleGeneration, "SEQUENCE_VIOLATION"),
        (AuthzDeny::CapabilityMissing, "POLICY_DENIED"),
        (AuthzDeny::WrongState, "SESSION_EXPIRED"),
    ];
    for (deny, code) in cases {
        assert_eq!(deny.protocol_code(), code);
        assert!(!deny.reason().is_empty());
    }
    // Recovery wire code: lease expiry keeps its code, everything
    // else collapses to RECOVERY_DENIED (PROTOCOL-v1 §11).
    assert_eq!(
        AuthzDeny::LeaseExpired.recovery_protocol_code(),
        "LEASE_EXPIRED"
    );
    for deny in [
        AuthzDeny::Revoked,
        AuthzDeny::NoSession,
        AuthzDeny::StaleGeneration,
        AuthzDeny::CapabilityMissing,
    ] {
        assert_eq!(deny.recovery_protocol_code(), "RECOVERY_DENIED");
    }
}

/// Revocation / lease lifecycle paths, exercised as sequences
/// rather than single matrix cells.
#[test]
fn revocation_and_lease_lifecycle_paths() {
    let granted = ALL_CAPS.to_vec();
    let mut authz = SessionAuthorization::pending([2u8; 16], GEN, DEADLINE, false);

    // Pending: nothing executes, recovery included.
    for op in OPS {
        let state = if op == ProtectedOp::Recover {
            AgentState::TransportLost
        } else {
            AgentState::InSession
        };
        assert_eq!(
            authorize(state, Some(&authz), op, Some(GEN + 1), NOW),
            Err(AuthzDeny::NotAuthorized),
            "pending {op:?}"
        );
    }

    // Activate: every op passes at its correct generation, up to
    // (not including) the lease deadline.
    authz.activate(granted);
    for op in OPS {
        let (state, generation) = if op == ProtectedOp::Recover {
            (AgentState::TransportLost, GEN + 1)
        } else {
            (AgentState::InSession, GEN)
        };
        assert_eq!(
            authorize(state, Some(&authz), op, Some(generation), DEADLINE - 1),
            Ok(()),
            "live {op:?} just before deadline"
        );
        // At the deadline the lease is expired for every op,
        // recovery included (no grace window).
        assert_eq!(
            authorize(state, Some(&authz), op, Some(generation), DEADLINE),
            Err(AuthzDeny::LeaseExpired),
            "expired {op:?} at deadline"
        );
    }

    // Renewal (bound LEASE_RENEW_OK moves the single deadline):
    // operations pass again, then expire at the new deadline.
    authz.lease_deadline_ms = DEADLINE + 30_000;
    assert_eq!(
        authorize(
            AgentState::InSession,
            Some(&authz),
            ProtectedOp::Keyboard,
            Some(GEN),
            DEADLINE + 1
        ),
        Ok(())
    );
    assert_eq!(
        authorize(
            AgentState::InSession,
            Some(&authz),
            ProtectedOp::Keyboard,
            Some(GEN),
            DEADLINE + 30_000
        ),
        Err(AuthzDeny::LeaseExpired)
    );

    // Revocation mid-lease: every op denied immediately, and
    // revocation outranks lease expiry once both hold.
    authz.revoked = true;
    for op in OPS {
        let (state, generation) = if op == ProtectedOp::Recover {
            (AgentState::TransportLost, GEN + 1)
        } else {
            (AgentState::InSession, GEN)
        };
        assert_eq!(
            authorize(state, Some(&authz), op, Some(generation), NOW),
            Err(AuthzDeny::Revoked),
            "revoked {op:?}"
        );
        assert_eq!(
            authorize(state, Some(&authz), op, Some(generation), DEADLINE + 60_000),
            Err(AuthzDeny::Revoked),
            "revoked+expired {op:?} keeps DEVICE_REVOKED"
        );
    }

    // A fresh authorization (new session) is unaffected by the
    // old one's revocation: no cross-session bleed.
    let mut fresh = SessionAuthorization::pending([3u8; 16], 1, DEADLINE, false);
    fresh.activate(ALL_CAPS.to_vec());
    assert_eq!(
        authorize(
            AgentState::InSession,
            Some(&fresh),
            ProtectedOp::ViewDesktop,
            Some(1),
            NOW
        ),
        Ok(())
    );

    // Generation advance via recovery invalidates the old
    // generation for every op (stale frames cannot execute).
    fresh.generation = 2;
    for op in OPS.iter().filter(|op| **op != ProtectedOp::Recover) {
        assert_eq!(
            authorize(AgentState::InSession, Some(&fresh), *op, Some(1), NOW),
            Err(AuthzDeny::StaleGeneration),
            "old generation {op:?}"
        );
    }
    // Recovery must strictly advance and may not land on MAX.
    for bad in [1u64, 2, u64::MAX] {
        assert_eq!(
            authorize(
                AgentState::TransportLost,
                Some(&fresh),
                ProtectedOp::Recover,
                Some(bad),
                NOW
            ),
            Err(AuthzDeny::StaleGeneration),
            "recovery to {bad}"
        );
    }
    assert_eq!(
        authorize(
            AgentState::TransportLost,
            Some(&fresh),
            ProtectedOp::Recover,
            Some(3),
            NOW
        ),
        Ok(())
    );
}

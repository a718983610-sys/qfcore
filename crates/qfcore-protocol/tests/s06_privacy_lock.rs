//! Sprint 06 P0-3 privacy-lock model tests (QFCORE-ADR-032).
//!
//! Rust pure-model tests for `privacy_lock`: six lock states, the
//! orthogonal display substate, the `PrivacyLockSafetyFailed` contract,
//! owner authorization, per-panel simulated switch-off evidence, and
//! idempotent reconciliation.
//!
//! EVIDENCE HONESTY: every "panel is off" value here comes from
//! `PanelEvidence::simulated` — a model stand-in. A passing test proves
//! MODEL-COVERED logic only, never a Windows true-machine fact. No
//! test in this file touches a real display, a real lock, or a real
//! session.

use qfcore_protocol::privacy_lock::{
    DisplaySubstate, LockAuditKind, LockAuthz, LockError, LockEvent, LockMachine, LockSessionView,
    LockState, PanelEvidence,
};

/// One panel whose simulated switch-off evidence passed.
fn panel_ok(id: u32) -> PanelEvidence {
    PanelEvidence::simulated(id, true)
}

/// One panel whose simulated switch-off evidence did NOT pass.
fn panel_bad(id: u32) -> PanelEvidence {
    PanelEvidence::simulated(id, false)
}

fn owner() -> LockAuthz {
    LockAuthz::owner_full()
}

/// Drive a fresh machine `Unlocked -> Locking` (remote lock, op 1).
fn locking_machine() -> LockMachine {
    let mut machine = LockMachine::new(1, 100);
    let outcome = machine
        .apply(LockEvent::RemoteLock {
            op_id: 1,
            generation: 1,
            authz: owner(),
        })
        .expect("owner remote lock must be accepted");
    assert_eq!(outcome.to, LockState::Locking);
    machine
}

/// Drive a fresh machine all the way to `Locked` (one trusted panel).
fn locked_machine() -> LockMachine {
    let mut machine = locking_machine();
    let outcome = machine
        .apply(LockEvent::ProtectionEstablished {
            protection_verified: true,
            panels: vec![panel_ok(0)],
        })
        .expect("sufficient simulated evidence must enter Locked");
    assert_eq!(outcome.to, LockState::Locked);
    machine
}

/// Drive a fresh machine to `Unknown` through a recoverable crash.
fn unknown_machine() -> LockMachine {
    let mut machine = locking_machine();
    let outcome = machine
        .apply(LockEvent::ModuleCrashed {
            unrecoverable: false,
        })
        .expect("recoverable crash must enter Unknown");
    assert_eq!(outcome.to, LockState::Unknown);
    machine
}

#[test]
fn thirty_lock_unlock_cycles_no_stuck() {
    let mut machine = LockMachine::new(1, 100);
    for cycle in 0..30u64 {
        let lock_op = cycle * 2 + 1;
        let unlock_op = cycle * 2 + 2;
        let outcome = machine
            .apply(LockEvent::RemoteLock {
                op_id: lock_op,
                generation: 1,
                authz: owner(),
            })
            .expect("lock must be accepted");
        assert_eq!(outcome.to, LockState::Locking);
        let outcome = machine
            .apply(LockEvent::ProtectionEstablished {
                protection_verified: true,
                panels: vec![panel_ok(0)],
            })
            .expect("lock must complete");
        assert_eq!(outcome.to, LockState::Locked);
        let outcome = machine
            .apply(LockEvent::LocalUnlock {
                op_id: unlock_op,
                password_verified: true,
            })
            .expect("unlock must be accepted");
        assert_eq!(outcome.to, LockState::Unlocking);
        let outcome = machine
            .apply(LockEvent::ProtectionReleased)
            .expect("unlock must complete");
        assert_eq!(outcome.to, LockState::Unlocked);
        assert!(!machine.is_stuck());
    }
    assert_eq!(machine.state(), LockState::Unlocked);
    assert!(!machine.is_stuck());
    assert_eq!(machine.failed_password_attempts(), 0);
    let transitions = machine
        .audit()
        .iter()
        .filter(|entry| entry.kind == LockAuditKind::Transition)
        .count();
    assert_eq!(transitions, 30 * 4, "one transition per step, 4 per cycle");
}

#[test]
fn unlock_requires_independent_protection_verification() {
    let mut machine = locked_machine();
    // Waking the panel never changes the lock state.
    machine
        .apply(LockEvent::LocalWake)
        .expect("wake while locked must be accepted");
    assert_eq!(machine.state(), LockState::Locked);
    assert_eq!(machine.display(), DisplaySubstate::PasswordVisible);
    machine
        .apply(LockEvent::RedarkenTimeout)
        .expect("re-darken must be accepted");
    assert_eq!(machine.state(), LockState::Locked);
    assert_eq!(machine.display(), DisplaySubstate::Off);

    // Unlock requested; protection still effective -> back to Locked,
    // NOT Unlocked (PL-B01-R1: unlock is decided by protection, never
    // by panel brightness).
    machine
        .apply(LockEvent::LocalUnlock {
            op_id: 2,
            password_verified: true,
        })
        .expect("unlock must be accepted");
    assert_eq!(machine.state(), LockState::Unlocking);
    let outcome = machine
        .apply(LockEvent::ProtectionStillEffective)
        .expect("still-effective report must be accepted");
    assert_eq!(outcome.to, LockState::Locked);
    assert!(machine.protection_verified());

    // Second attempt: protection release independently verified.
    machine
        .apply(LockEvent::LocalUnlock {
            op_id: 3,
            password_verified: true,
        })
        .expect("second unlock must be accepted");
    let outcome = machine
        .apply(LockEvent::ProtectionReleased)
        .expect("release must be accepted");
    assert_eq!(outcome.to, LockState::Unlocked);
    assert!(!machine.protection_verified());
}

#[test]
fn locking_entry_vectors() {
    // QFCORE-ADR-032 §六: all six vectors.
    // (a) Everything passes -> Locked.
    let mut machine = locking_machine();
    let outcome = machine
        .apply(LockEvent::ProtectionEstablished {
            protection_verified: true,
            panels: vec![panel_ok(0), panel_ok(1)],
        })
        .expect("all panels verified must enter Locked");
    assert_eq!(outcome.to, LockState::Locked);

    // (b) Only the main panel passes -> Unknown.
    let mut machine = locking_machine();
    let outcome = machine
        .apply(LockEvent::ProtectionEstablished {
            protection_verified: true,
            panels: vec![panel_ok(0), panel_bad(1)],
        })
        .expect("partial evidence must be decided, not crash");
    assert_eq!(outcome.to, LockState::Unknown);

    // (c) Only OS-level "off" or configuration evidence (modelled as
    // a panel whose trusted evidence did NOT pass) -> Unknown.
    let mut machine = locking_machine();
    let outcome = machine
        .apply(LockEvent::ProtectionEstablished {
            protection_verified: true,
            panels: vec![panel_bad(0)],
        })
        .expect("untrusted panel evidence must be decided");
    assert_eq!(outcome.to, LockState::Unknown);

    // (d) Protection invalid -> Unknown.
    let mut machine = locking_machine();
    let outcome = machine
        .apply(LockEvent::ProtectionEstablished {
            protection_verified: false,
            panels: vec![panel_ok(0)],
        })
        .expect("invalid protection must be decided");
    assert_eq!(outcome.to, LockState::Unknown);

    // (e) No panels at all -> Unknown (empty topology proves nothing).
    let mut machine = locking_machine();
    let outcome = machine
        .apply(LockEvent::ProtectionEstablished {
            protection_verified: true,
            panels: vec![],
        })
        .expect("empty panel list must be decided");
    assert_eq!(outcome.to, LockState::Unknown);

    // (f) Simulated trusted evidence that passes -> Locked, but this is
    // MODEL-COVERED only: the evidence is simulated, never a
    // Windows true-machine proof.
    let mut machine = locking_machine();
    let outcome = machine
        .apply(LockEvent::ProtectionEstablished {
            protection_verified: true,
            panels: vec![panel_ok(0)],
        })
        .expect("passing simulated evidence must enter Locked");
    assert_eq!(outcome.to, LockState::Locked);
    assert!(machine.protection_verified());
}

#[test]
fn safety_failed_contract() {
    // With a session attached: the fault requests the frozen close.
    let mut machine = locking_machine();
    machine.set_session_attached(true);
    let outcome = machine
        .apply(LockEvent::ProtectionEstablished {
            protection_verified: false,
            panels: vec![],
        })
        .expect("insufficient evidence must be decided");
    assert_eq!(outcome.to, LockState::Unknown);
    assert!(outcome.safety_close_requested);
    assert!(machine.safety_close_pending());

    let directive = machine
        .take_safety_close()
        .expect("a pending directive must be takeable");
    assert_eq!(directive.reason, "PRIVACY_LOCK_UNVERIFIED");
    assert_eq!(directive.side_effects.len(), 4);
    assert!(directive.side_effects.contains(&"stop remote control"));
    assert!(directive.side_effects.contains(&"release logical keys"));
    assert!(directive
        .side_effects
        .contains(&"discard unconfirmed input"));
    assert!(directive.side_effects.contains(&"record audit"));
    assert!(!machine.safety_close_pending());
    assert!(machine.take_safety_close().is_none());

    // Delivery is idempotent: the session closes once, never twice.
    let mut session = LockSessionView::new();
    assert!(session.apply_safety_close(&directive));
    assert!(session.is_closed());
    assert_eq!(session.close_count(), 1);
    assert!(!session.apply_safety_close(&directive));
    assert_eq!(session.close_count(), 1);

    // With NO session attached: the same fault is recorded locally and
    // no fake session event is constructed.
    let mut machine = locking_machine();
    machine.set_session_attached(false);
    let outcome = machine
        .apply(LockEvent::ProtectionEstablished {
            protection_verified: false,
            panels: vec![],
        })
        .expect("insufficient evidence must be decided");
    assert_eq!(outcome.to, LockState::Unknown);
    assert!(!outcome.safety_close_requested);
    assert!(!machine.safety_close_pending());
    assert!(machine.take_safety_close().is_none());
}

#[test]
fn authz_blocks_shared_user_readonly_and_missing_unlock() {
    // Shared user: holding privacy.lock never substitutes for owner
    // identity (design §6.3, PL-B04).
    let mut machine = LockMachine::new(1, 100);
    let err = machine
        .apply(LockEvent::RemoteLock {
            op_id: 1,
            generation: 1,
            authz: LockAuthz::shared_user_with_lock_cap(),
        })
        .expect_err("shared user must not lock");
    assert!(matches!(err, LockError::Unauthorized(_)));
    assert_eq!(machine.state(), LockState::Unlocked);

    // Read-only session: no lock capability at all.
    let err = machine
        .apply(LockEvent::RemoteLock {
            op_id: 2,
            generation: 1,
            authz: LockAuthz::read_only(),
        })
        .expect_err("read-only session must not lock");
    assert!(matches!(err, LockError::Unauthorized(_)));
    assert_eq!(machine.state(), LockState::Unlocked);

    // Remote unlock needs the INDEPENDENT privacy.unlock: an owner
    // holding only privacy.lock must be refused.
    let mut machine = locked_machine();
    let lock_only_owner = LockAuthz {
        is_device_owner: true,
        has_lock_cap: true,
        has_unlock_cap: false,
        reauthenticated: true,
        session_input_ready: true,
        session_valid: true,
    };
    let err = machine
        .apply(LockEvent::RemoteUnlock {
            op_id: 10,
            generation: 1,
            authz: lock_only_owner,
        })
        .expect_err("privacy.lock must never imply privacy.unlock");
    assert!(matches!(err, LockError::Unauthorized(_)));
    assert_eq!(machine.state(), LockState::Locked);

    // A shared user with a lock capability must not unlock either.
    let err = machine
        .apply(LockEvent::RemoteUnlock {
            op_id: 11,
            generation: 1,
            authz: LockAuthz::shared_user_with_lock_cap(),
        })
        .expect_err("shared user must not unlock");
    assert!(matches!(err, LockError::Unauthorized(_)));
    assert_eq!(machine.state(), LockState::Locked);

    // Remote password reset needs owner identity + re-authentication.
    let err = machine
        .apply(LockEvent::RemotePasswordReset {
            op_id: 12,
            generation: 1,
            authz: LockAuthz::owner_no_reauth(),
        })
        .expect_err("reset without re-authentication must be refused");
    assert!(matches!(err, LockError::Unauthorized(_)));
    let outcome = machine
        .apply(LockEvent::RemotePasswordReset {
            op_id: 13,
            generation: 1,
            authz: owner(),
        })
        .expect("owner with re-authentication may reset");
    assert_eq!(outcome.to, LockState::Locked);
    assert!(!outcome.transitioned);
}

#[test]
fn duplicate_op_id_is_idempotent() {
    let mut machine = LockMachine::new(1, 100);
    let outcome = machine
        .apply(LockEvent::RemoteLock {
            op_id: 7,
            generation: 1,
            authz: owner(),
        })
        .expect("first lock must be accepted");
    assert_eq!(outcome.to, LockState::Locking);
    assert!(!outcome.duplicate);

    // Replaying the same operation id returns the recorded result
    // without re-executing: still Locking, flagged duplicate.
    let outcome = machine
        .apply(LockEvent::RemoteLock {
            op_id: 7,
            generation: 1,
            authz: owner(),
        })
        .expect("duplicate must return the recorded result");
    assert!(outcome.duplicate);
    assert_eq!(outcome.to, LockState::Locking);

    // The recorded result survives a state change: replaying op 7
    // after the machine reached Locked still returns the old result.
    machine
        .apply(LockEvent::ProtectionEstablished {
            protection_verified: true,
            panels: vec![panel_ok(0)],
        })
        .expect("lock must complete");
    let outcome = machine
        .apply(LockEvent::RemoteLock {
            op_id: 7,
            generation: 1,
            authz: owner(),
        })
        .expect("duplicate must return the recorded result");
    assert!(outcome.duplicate);
    assert_eq!(machine.state(), LockState::Locked);

    // A recorded REFUSAL is replayed too: no re-execution, same error.
    let mut machine = LockMachine::new(1, 100);
    let err = machine
        .apply(LockEvent::RemoteLock {
            op_id: 8,
            generation: 1,
            authz: LockAuthz::read_only(),
        })
        .expect_err("read-only lock must be refused");
    assert!(matches!(err, LockError::Unauthorized(_)));
    let err = machine
        .apply(LockEvent::RemoteLock {
            op_id: 8,
            generation: 1,
            authz: LockAuthz::read_only(),
        })
        .expect_err("duplicate refusal must be replayed, not re-executed");
    assert!(matches!(err, LockError::Unauthorized(_)));
    assert_eq!(machine.state(), LockState::Unlocked);
}

#[test]
fn old_generation_rejected() {
    let mut machine = LockMachine::new(1, 100);
    let err = machine
        .apply(LockEvent::RemoteLock {
            op_id: 1,
            generation: 0,
            authz: owner(),
        })
        .expect_err("generation 0 must be rejected");
    assert_eq!(
        err,
        LockError::OldGeneration {
            received: 0,
            current: 1
        }
    );
    assert_eq!(machine.state(), LockState::Unlocked);

    let err = machine
        .apply(LockEvent::RemoteLock {
            op_id: 1,
            generation: 2,
            authz: owner(),
        })
        .expect_err("future generation must be rejected");
    assert_eq!(
        err,
        LockError::OldGeneration {
            received: 2,
            current: 1
        }
    );

    // After a successful re-authentication the generation advances;
    // the old generation is still rejected, and op ids restart clean.
    machine.advance_generation();
    assert_eq!(machine.generation(), 2);
    let err = machine
        .apply(LockEvent::RemoteLock {
            op_id: 1,
            generation: 1,
            authz: owner(),
        })
        .expect_err("old generation must stay rejected");
    assert_eq!(
        err,
        LockError::OldGeneration {
            received: 1,
            current: 2
        }
    );
    let outcome = machine
        .apply(LockEvent::RemoteLock {
            op_id: 1,
            generation: 2,
            authz: owner(),
        })
        .expect("current generation must be accepted");
    assert_eq!(outcome.to, LockState::Locking);
    assert!(!outcome.duplicate);
}

#[test]
fn recheck_counter_rules() {
    // Three consecutive credible recheck failures -> RecoveryRequired.
    let mut machine = unknown_machine();
    for expected in 1..=3u32 {
        let outcome = machine
            .apply(LockEvent::ReconcileVerifiedLocked {
                protection_verified: false,
                panels: vec![],
            })
            .expect("failed recheck must be decided");
        assert_eq!(machine.failed_recheck_count(), expected);
        if expected < 3 {
            assert_eq!(outcome.to, LockState::Unknown);
        } else {
            assert_eq!(outcome.to, LockState::RecoveryRequired);
        }
    }

    // A successful recheck clears the counter.
    let mut machine = unknown_machine();
    machine
        .apply(LockEvent::ReconcileVerifiedLocked {
            protection_verified: false,
            panels: vec![],
        })
        .expect("first failed recheck must be decided");
    assert_eq!(machine.failed_recheck_count(), 1);
    let outcome = machine
        .apply(LockEvent::ReconcileVerifiedLocked {
            protection_verified: true,
            panels: vec![panel_ok(0)],
        })
        .expect("verified recheck must recover");
    assert_eq!(outcome.to, LockState::Locked);
    assert_eq!(machine.failed_recheck_count(), 0);

    // A session ending does NOT clear the counter: a disconnect must
    // never reset fault escalation (QFCORE-ADR-031 §七 opinion 2).
    let mut machine = unknown_machine();
    machine
        .apply(LockEvent::ReconcileVerifiedLocked {
            protection_verified: false,
            panels: vec![],
        })
        .expect("first failed recheck must be decided");
    machine
        .apply(LockEvent::SessionEnded)
        .expect("session end must be accepted");
    assert_eq!(machine.failed_recheck_count(), 1);
    machine
        .apply(LockEvent::ReconcileVerifiedLocked {
            protection_verified: false,
            panels: vec![],
        })
        .expect("second failed recheck must be decided");
    assert_eq!(machine.failed_recheck_count(), 2);
}

#[test]
fn recovery_only_local() {
    // Reach RecoveryRequired through an unrecoverable module crash.
    let mut machine = locking_machine();
    let outcome = machine
        .apply(LockEvent::ModuleCrashed {
            unrecoverable: true,
        })
        .expect("unrecoverable crash must be decided");
    assert_eq!(outcome.to, LockState::RecoveryRequired);

    // No remote operation may leave RecoveryRequired. (Fresh op ids:
    // op 1 was already consumed by locking_machine's RemoteLock, and a
    // replay would correctly return the recorded result.)
    let err = machine
        .apply(LockEvent::RemoteUnlock {
            op_id: 11,
            generation: 1,
            authz: owner(),
        })
        .expect_err("remote unlock from RecoveryRequired must be refused");
    assert!(matches!(err, LockError::InvalidTransition { .. }));
    let err = machine
        .apply(LockEvent::RemoteLock {
            op_id: 12,
            generation: 1,
            authz: owner(),
        })
        .expect_err("remote lock from RecoveryRequired must be refused");
    assert!(matches!(err, LockError::InvalidTransition { .. }));
    let err = machine
        .apply(LockEvent::LocalUnlock {
            op_id: 13,
            password_verified: true,
        })
        .expect_err("local unlock from RecoveryRequired must be refused");
    assert!(matches!(err, LockError::InvalidTransition { .. }));
    assert_eq!(machine.state(), LockState::RecoveryRequired);

    // Recovery is a local/manual matter: the state persists across a
    // snapshot round-trip; nothing remote recovers it.
    let snapshot = machine.snapshot();
    let mut restored = LockMachine::new(1, 100);
    restored
        .restore(snapshot)
        .expect("same-instance snapshot must restore");
    assert_eq!(restored.state(), LockState::RecoveryRequired);
}

#[test]
fn dlock1_session_end_keeps_lock() {
    // A session ending while locked changes nothing (D-LOCK-1).
    let mut machine = locked_machine();
    let outcome = machine
        .apply(LockEvent::SessionEnded)
        .expect("session end must be accepted");
    assert_eq!(outcome.to, LockState::Locked);
    assert!(!outcome.transitioned);
    assert!(machine
        .audit()
        .iter()
        .any(|entry| entry.kind == LockAuditKind::SessionEnded));

    // Local unlock still works after the session ended.
    machine
        .apply(LockEvent::LocalUnlock {
            op_id: 2,
            password_verified: true,
        })
        .expect("local unlock after session end must be accepted");
    assert_eq!(machine.state(), LockState::Unlocking);

    // A transition already in progress is NOT cancelled by a session
    // ending: it continues locally to its real outcome.
    let mut machine = locking_machine();
    machine
        .apply(LockEvent::SessionEnded)
        .expect("session end during Locking must be accepted");
    assert_eq!(machine.state(), LockState::Locking);
    let outcome = machine
        .apply(LockEvent::ProtectionEstablished {
            protection_verified: true,
            panels: vec![panel_ok(0)],
        })
        .expect("in-flight lock must complete after session end");
    assert_eq!(outcome.to, LockState::Locked);
}

#[test]
fn display_substate_orthogonal() {
    // UNLOCKED + OFF is a legal combination: panel darkness never
    // implies the lock is on.
    let mut machine = LockMachine::new(1, 100);
    machine
        .apply(LockEvent::DisplayObserved(DisplaySubstate::Off))
        .expect("display observation must be accepted");
    assert_eq!(machine.state(), LockState::Unlocked);
    assert_eq!(machine.display(), DisplaySubstate::Off);

    // Every display change leaves the lock state alone.
    let mut machine = locked_machine();
    machine
        .apply(LockEvent::DisplayObserved(DisplaySubstate::Off))
        .expect("display observation must be accepted");
    assert_eq!(machine.state(), LockState::Locked);
    machine
        .apply(LockEvent::DisplayObserved(DisplaySubstate::Transition))
        .expect("display observation must be accepted");
    assert_eq!(machine.state(), LockState::Locked);
    machine
        .apply(LockEvent::DisplayObserved(DisplaySubstate::Unknown))
        .expect("display observation must be accepted");
    assert_eq!(machine.state(), LockState::Locked);
    assert_eq!(machine.display(), DisplaySubstate::Unknown);
}

#[test]
fn five_password_failures_raise_policy_event_only() {
    let mut machine = locked_machine();
    machine.set_session_attached(true);
    for attempt in 1..=5u32 {
        let err = machine
            .apply(LockEvent::LocalPasswordFailed)
            .expect_err("failed password must be refused");
        assert!(matches!(err, LockError::Unauthorized(_)));
        assert_eq!(machine.failed_password_attempts(), attempt);
        assert_eq!(machine.state(), LockState::Locked);
    }
    // The fifth failure raises the safety-policy event in the audit
    // trail — and nothing else: no reboot, no session close, no lock
    // state change.
    assert!(machine
        .audit()
        .iter()
        .any(|entry| entry.kind == LockAuditKind::PolicyEvent));
    assert!(!machine.safety_close_pending());
    assert_eq!(machine.state(), LockState::Locked);

    // A sixth failure still only counts; the machine does not crash.
    let err = machine
        .apply(LockEvent::LocalPasswordFailed)
        .expect_err("sixth failure must still be refused");
    assert!(matches!(err, LockError::Unauthorized(_)));
    assert_eq!(machine.failed_password_attempts(), 6);
    assert_eq!(machine.state(), LockState::Locked);

    // A successful password resets the counter.
    machine
        .apply(LockEvent::LocalPasswordSucceeded)
        .expect("successful password must be accepted");
    assert_eq!(machine.failed_password_attempts(), 0);
    assert_eq!(machine.state(), LockState::Locked);
}

#[test]
fn missing_reports_only_expire_observation() {
    let mut machine = locked_machine();
    // Before any report, the server view is stale (Unlocked) — but the
    // device state is the truth; the mismatch is reported, not fixed
    // by rewriting the device state.
    assert!(!machine.server_matches_device());
    assert_eq!(machine.server_view(), LockState::Unlocked);

    // One missing report: nothing changes.
    machine
        .apply(LockEvent::ReportMissing)
        .expect("missing report must be accepted");
    assert!(!machine.observation_expired());
    assert_eq!(machine.state(), LockState::Locked);

    // Two in a row: only the remote observation expires. No session
    // is closed, no lock state is rewritten.
    machine
        .apply(LockEvent::ReportMissing)
        .expect("second missing report must be accepted");
    assert!(machine.observation_expired());
    assert_eq!(machine.state(), LockState::Locked);
    assert!(!machine.safety_close_pending());
    assert!(machine
        .audit()
        .iter()
        .any(|entry| entry.kind == LockAuditKind::ObservationExpired));

    // A single delayed report is alert-only, never a close.
    machine
        .apply(LockEvent::ReportDelayed)
        .expect("delayed report must be accepted");
    assert_eq!(machine.state(), LockState::Locked);
    assert!(machine.observation_expired());

    // A confirmed report synchronizes the server view and clears the
    // expiry flag.
    machine.report_to_server();
    assert!(!machine.observation_expired());
    assert!(machine.server_matches_device());
    assert_eq!(machine.server_view(), LockState::Locked);
}

#[test]
fn illegal_transition_table() {
    // Unlocked refuses everything that needs a lock or a transition.
    let mut machine = LockMachine::new(1, 100);
    for event in [
        LockEvent::RemoteUnlock {
            op_id: 1,
            generation: 1,
            authz: owner(),
        },
        LockEvent::ProtectionReleased,
        LockEvent::LocalWake,
        LockEvent::ExecTimeout,
    ] {
        let err = machine
            .apply(event)
            .expect_err("illegal transition must be refused");
        assert!(matches!(err, LockError::InvalidTransition { .. }));
        assert_eq!(machine.state(), LockState::Unlocked);
    }

    // Locked refuses a second lock and a lock-completion report.
    let mut machine = locked_machine();
    let err = machine
        .apply(LockEvent::RemoteLock {
            op_id: 9,
            generation: 1,
            authz: owner(),
        })
        .expect_err("lock while locked must be refused");
    assert!(matches!(err, LockError::InvalidTransition { .. }));
    let err = machine
        .apply(LockEvent::ProtectionEstablished {
            protection_verified: true,
            panels: vec![panel_ok(0)],
        })
        .expect_err("lock completion while locked must be refused");
    assert!(matches!(err, LockError::InvalidTransition { .. }));
    assert_eq!(machine.state(), LockState::Locked);

    // Locking refuses a second lock and a local unlock.
    let mut machine = locking_machine();
    let err = machine
        .apply(LockEvent::RemoteLock {
            op_id: 9,
            generation: 1,
            authz: owner(),
        })
        .expect_err("second lock while locking must be refused");
    assert!(matches!(err, LockError::InvalidTransition { .. }));
    let err = machine
        .apply(LockEvent::LocalUnlock {
            op_id: 9,
            password_verified: true,
        })
        .expect_err("unlock while locking must be refused");
    assert!(matches!(err, LockError::InvalidTransition { .. }));
    assert_eq!(machine.state(), LockState::Locking);

    // Unknown refuses remote lock/unlock: only reconciliation may
    // leave it.
    let mut machine = unknown_machine();
    let err = machine
        .apply(LockEvent::RemoteLock {
            op_id: 9,
            generation: 1,
            authz: owner(),
        })
        .expect_err("remote lock from Unknown must be refused");
    assert!(matches!(err, LockError::InvalidTransition { .. }));
    assert_eq!(machine.state(), LockState::Unknown);
}

#[test]
fn snapshot_round_trip() {
    // Counters survive an Agent restart: the snapshot carries the
    // failed-recheck count, and it keeps escalating after restore.
    let mut machine = unknown_machine();
    machine
        .apply(LockEvent::ReconcileVerifiedLocked {
            protection_verified: false,
            panels: vec![],
        })
        .expect("first failed recheck must be decided");
    assert_eq!(machine.failed_recheck_count(), 1);
    let snapshot = machine.snapshot();

    let mut restored = LockMachine::new(1, 100);
    restored
        .restore(snapshot)
        .expect("same-instance snapshot must restore");
    assert_eq!(restored.state(), LockState::Unknown);
    assert_eq!(restored.failed_recheck_count(), 1);
    assert_eq!(restored.generation(), 1);
    for _ in 0..2 {
        restored
            .apply(LockEvent::ReconcileVerifiedLocked {
                protection_verified: false,
                panels: vec![],
            })
            .expect("failed recheck must be decided");
    }
    assert_eq!(restored.state(), LockState::RecoveryRequired);

    // A snapshot from another lock instance is refused.
    let other = LockMachine::new(1, 999);
    let foreign = other.snapshot();
    let mut machine = LockMachine::new(1, 100);
    let err = machine
        .restore(foreign)
        .expect_err("foreign-instance snapshot must be refused");
    assert_eq!(
        err,
        LockError::InstanceMismatch {
            snapshot: 999,
            current: 100
        }
    );
    assert_eq!(machine.state(), LockState::Unlocked);
}

#[test]
fn exec_timeout_and_module_crash() {
    // Execution timeout during Locking -> Unknown + safety close.
    let mut machine = locking_machine();
    machine.set_session_attached(true);
    let outcome = machine
        .apply(LockEvent::ExecTimeout)
        .expect("timeout during Locking must be decided");
    assert_eq!(outcome.to, LockState::Unknown);
    assert!(outcome.safety_close_requested);

    // Timeout during Unlocking -> Unknown as well.
    let mut machine = locked_machine();
    machine
        .apply(LockEvent::LocalUnlock {
            op_id: 2,
            password_verified: true,
        })
        .expect("unlock must be accepted");
    let outcome = machine
        .apply(LockEvent::ExecTimeout)
        .expect("timeout during Unlocking must be decided");
    assert_eq!(outcome.to, LockState::Unknown);

    // Recoverable module crash -> Unknown; unrecoverable -> RecoveryRequired.
    let mut machine = locking_machine();
    let outcome = machine
        .apply(LockEvent::ModuleCrashed {
            unrecoverable: false,
        })
        .expect("recoverable crash must be decided");
    assert_eq!(outcome.to, LockState::Unknown);
    let mut machine = locking_machine();
    let outcome = machine
        .apply(LockEvent::ModuleCrashed {
            unrecoverable: true,
        })
        .expect("unrecoverable crash must be decided");
    assert_eq!(outcome.to, LockState::RecoveryRequired);

    // A machine stuck in a transition state past the step bound
    // reports stuck (design §5.2 STUCK).
    let mut machine = locking_machine();
    assert!(!machine.is_stuck());
    for _ in 0..=100 {
        machine
            .apply(LockEvent::ReportDelayed)
            .expect("delayed report must be accepted");
    }
    assert!(machine.is_stuck());
    assert_eq!(machine.state(), LockState::Locking);
}

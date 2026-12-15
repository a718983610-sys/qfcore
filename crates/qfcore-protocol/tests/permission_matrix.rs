//! Every grantable capability subset against every action.
//!
//! 2^8 subsets, nine actions. `automation.execute` is never granted
//! and never authorizes an action, including when it is the only
//! thing a caller tried to put in a snapshot.

use qfcore_protocol::authorization::{
    Action, AuthorizationError, AuthorizationSnapshot, Capability,
};

fn grantable() -> Vec<Capability> {
    Capability::ALL
        .into_iter()
        .filter(|capability| capability.is_grantable_in_v1())
        .collect()
}

fn actions() -> [Action; 9] {
    [
        Action::ViewDesktop,
        Action::InputKeyboard,
        Action::InputPointer,
        Action::ClipboardRead,
        Action::ClipboardWrite,
        Action::FileRead,
        Action::FileWrite,
        Action::AutomationExecute,
        Action::AudioListen,
    ]
}

#[test]
fn every_capability_subset_authorizes_only_its_actions() {
    let caps = grantable();
    assert_eq!(caps.len(), 8);
    let subsets = 1usize << caps.len();
    let mut checked = 0u64;
    for mask in 1..subsets {
        let mut granted = Vec::new();
        for (bit, capability) in caps.iter().enumerate() {
            if mask & (1 << bit) != 0 {
                granted.push(*capability);
            }
        }
        let snapshot = AuthorizationSnapshot::synthetic(
            "acct", "dev", [0u8; 16], 1, &granted, [1u8; 16], 0, 1_000,
        )
        .expect("non-empty grantable subset");
        for action in actions() {
            let allowed = action
                .required_capability()
                .is_some_and(|capability| granted.contains(&capability));
            assert_eq!(
                snapshot.grants(action),
                allowed,
                "mask {mask:#x} action {action:?}"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 255 * 9);

    assert!(matches!(
        AuthorizationSnapshot::synthetic("a", "d", [0; 16], 1, &[], [1; 16], 0, 1),
        Err(AuthorizationError::EmptyCapabilities)
    ));
    assert!(matches!(
        AuthorizationSnapshot::synthetic(
            "a",
            "d",
            [0; 16],
            1,
            &[Capability::AutomationExecute],
            [1; 16],
            0,
            1
        ),
        Err(AuthorizationError::AutomationExecuteForbidden)
    ));
    assert!(matches!(
        AuthorizationSnapshot::synthetic(
            "a",
            "d",
            [0; 16],
            1,
            &[Capability::ViewDesktop, Capability::ViewDesktop],
            [1; 16],
            0,
            1
        ),
        Err(AuthorizationError::DuplicateCapability)
    ));
}

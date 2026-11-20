use qfcore_protocol::{Action, AuthorizationSnapshot, Capability, Session, SessionEvent};

fn apply(session: &mut Session, event: SessionEvent) {
    let state = session.apply(event).expect("valid demo transition");
    println!(
        "{:?} => {:?} (generation {})",
        event,
        state,
        session.generation()
    );
}

/// MODEL-ONLY synthetic authorization (see `authorization.rs`): this
/// represents an already-verified credential for the demo. It performs no
/// cryptographic verification.
fn attach_full_authorization(session: &mut Session) {
    // The snapshot must be bound to THIS session's id; a snapshot for a
    // different (e.g. zero) id is rejected by authorize_action (G-08).
    let auth = AuthorizationSnapshot::synthetic(
        "acct-1",
        "dev-1",
        session.session_id(),
        session.generation(),
        &[
            Capability::ViewDesktop,
            Capability::InputKeyboard,
            Capability::InputPointer,
            Capability::ClipboardRead,
            Capability::ClipboardWrite,
            Capability::FileRead,
            Capability::FileWrite,
        ],
        [1u8; 16],
        0,
        120_000,
    )
    .expect("demo authorization");
    session.attach_authorization(auth);
}

fn connect_flow(session: &mut Session) {
    for event in [
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
        SessionEvent::FrameDecoded,
        SessionEvent::InputChannelReady,
    ] {
        apply(session, event);
    }
}

fn main() {
    println!("QFCore Lab: session-state simulator (NO network, NO remote control)");
    println!("--- normal sequence ---");
    let mut session = Session::new();
    attach_full_authorization(&mut session);
    apply(&mut session, SessionEvent::AuthorizationApproved);
    connect_flow(&mut session);
    assert_eq!(session.state(), qfcore_protocol::SessionState::InputReady);
    // One accepted input in generation 1, then close by user.
    assert!(session
        .accept_input(Action::InputPointer, session.generation(), 1, 1)
        .is_ok());
    apply(&mut session, SessionEvent::ClosedByUser);

    println!("--- transport lost -> recovering -> re-auth -> new generation ---");
    let mut session = Session::new();
    attach_full_authorization(&mut session);
    apply(&mut session, SessionEvent::AuthorizationApproved);
    connect_flow(&mut session);
    assert!(session.press_logical_key());
    assert!(session.queue_unconfirmed_input());
    println!(
        "before loss: keys held = {}, pending unconfirmed = {}",
        session.logical_keys_held(),
        session.pending_unconfirmed()
    );
    apply(&mut session, SessionEvent::TransportLostDetected);
    println!(
        "after loss: keys held = {}, pending unconfirmed = {}, dropped total = {}",
        session.logical_keys_held(),
        session.pending_unconfirmed(),
        session.dropped_unconfirmed_total()
    );
    assert!(!session.logical_keys_held());
    assert_eq!(session.pending_unconfirmed(), 0);
    // Old-channel input is rejected while the transport is lost.
    assert!(session
        .accept_input(Action::InputPointer, session.generation(), 2, 2)
        .is_err());
    // Illegal shortcut: no direct jump from Recovering back to InputReady.
    apply(&mut session, SessionEvent::ReauthenticationStarted);
    assert!(session.apply(SessionEvent::InputChannelReady).is_err());
    println!("illegal recovery attempt rejected (still Recovering)");
    // Re-authentication succeeds: new generation, fresh lease, reconnect.
    // The old authorization snapshot is cleared: attach a fresh one.
    apply(&mut session, SessionEvent::ReauthenticationSucceeded);
    assert_eq!(session.generation(), 2);
    assert!(!session.has_authorization());
    attach_full_authorization(&mut session);
    assert_eq!(session.last_input_seq(), 0);
    connect_flow(&mut session);
    assert_eq!(session.state(), qfcore_protocol::SessionState::InputReady);
    // Old-generation credentials are rejected; new-generation input works.
    assert!(session.accept_input(Action::InputPointer, 1, 9, 1).is_err());
    assert!(session
        .accept_input(Action::InputPointer, session.generation(), 9, 1)
        .is_ok());
    println!(
        "recovered in generation {} with a fresh lease (deadline {:?} ms)",
        session.generation(),
        session.lease_deadline()
    );
    apply(&mut session, SessionEvent::ClosedByUser);
    println!("sim done: exit 0");
}

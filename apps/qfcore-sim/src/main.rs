use qfcore_protocol::{Session, SessionEvent};

fn apply(session: &mut Session, event: SessionEvent) {
    let state = session.apply(event).expect("valid demo transition");
    println!(
        "{:?} => {:?} (generation {})",
        event,
        state,
        session.generation()
    );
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
    apply(&mut session, SessionEvent::AuthorizationApproved);
    connect_flow(&mut session);
    assert_eq!(session.state(), qfcore_protocol::SessionState::InputReady);
    // One accepted input in generation 1, then close by user.
    assert!(session.accept_input(session.generation(), 1, 1).is_ok());
    apply(&mut session, SessionEvent::ClosedByUser);

    println!("--- transport lost -> recovering -> re-auth -> new generation ---");
    let mut session = Session::new();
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
    assert!(session.accept_input(session.generation(), 2, 2).is_err());
    // Illegal shortcut: no direct jump from Recovering back to InputReady.
    apply(&mut session, SessionEvent::ReauthenticationStarted);
    assert!(session.apply(SessionEvent::InputChannelReady).is_err());
    println!("illegal recovery attempt rejected (still Recovering)");
    // Re-authentication succeeds: new generation, fresh lease, reconnect.
    apply(&mut session, SessionEvent::ReauthenticationSucceeded);
    assert_eq!(session.generation(), 2);
    assert_eq!(session.last_seq(), 0);
    connect_flow(&mut session);
    assert_eq!(session.state(), qfcore_protocol::SessionState::InputReady);
    // Old-generation credentials are rejected; new-generation input works.
    assert!(session.accept_input(1, 9, 1).is_err());
    assert!(session.accept_input(session.generation(), 9, 1).is_ok());
    println!(
        "recovered in generation {} with a fresh lease (deadline {:?} ms)",
        session.generation(),
        session.lease_deadline()
    );
    apply(&mut session, SessionEvent::ClosedByUser);
    println!("sim done: exit 0");
}

use qfcore_protocol::{Session, SessionEvent};

fn main() {
    let mut session = Session::new();
    println!("QFCore Lab: session-state simulator (NO network, NO remote control)");
    for event in [
        SessionEvent::AuthorizationApproved,
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
        SessionEvent::FrameDecoded,
        SessionEvent::InputChannelReady,
        SessionEvent::ClosedByUser,
    ] {
        let state = session.apply(event).expect("valid demo transition");
        println!("{:?} => {:?}", event, state);
    }
}

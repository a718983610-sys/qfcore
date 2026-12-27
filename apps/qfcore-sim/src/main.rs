use qfcore_protocol::{InvalidTransition, Session, SessionEvent, SessionState};

fn run_scenario(name: &str, steps: &[(SessionEvent, Option<SessionState>)]) -> Result<(), String> {
    let mut session = Session::new();
    for &(event, expected) in steps {
        let before = session.state();
        let result = session.apply(event);
        let valid = match expected {
            Some(state) => result == Ok(state) && session.state() == state,
            None => {
                result
                    == Err(InvalidTransition {
                        state: before,
                        event,
                    })
                    && session.state() == before
            }
        };
        if !valid {
            return Err(format!("{name}: {before:?} + {event:?}: {result:?}"));
        }
        println!("{name}: {event:?} => {result:?}");
    }
    Ok(())
}

fn scenarios() -> Result<(), String> {
    use SessionEvent::*;
    use SessionState::*;
    run_scenario(
        "normal",
        &[
            (AuthorizationApproved, Some(Authorized)),
            (ConnectRequested, Some(Connecting)),
            (TransportEstablished, Some(TransportReady)),
            (FrameDecoded, Some(FirstFrame)),
            (InputChannelReady, Some(InputReady)),
            (ClosedByUser, Some(Closed)),
        ],
    )?;
    run_scenario("authorization-required", &[(ConnectRequested, None)])?;
    run_scenario(
        "frame-required",
        &[
            (AuthorizationApproved, Some(Authorized)),
            (ConnectRequested, Some(Connecting)),
            (TransportEstablished, Some(TransportReady)),
            (InputChannelReady, None),
        ],
    )?;
    run_scenario(
        "revocation-and-late-events",
        &[
            (AuthorizationApproved, Some(Authorized)),
            (ConnectRequested, Some(Connecting)),
            (AuthorizationRevoked, Some(Closed)),
            (TransportEstablished, None),
            (AuthorizationApproved, None),
            (ClosedByUser, Some(Closed)),
            (ClosedByUser, Some(Closed)),
        ],
    )
}

fn main() -> Result<(), String> {
    println!("QFCore Lab: session-state simulator (NO network, NO remote control)");
    scenarios()
}

#[cfg(test)]
mod tests {
    #[test]
    fn all_offline_scenarios_match_expected_results() {
        super::scenarios().unwrap();
    }
}

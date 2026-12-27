//! QFCore Foundation: in-memory session lifecycle demonstration.
//! This crate does NOT implement authentication, transport encryption,
//! remote desktop, input injection or networking. Never use for production.

pub const PROTOCOL_MAJOR: u16 = 0;
pub const PROTOCOL_MINOR: u16 = 1;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum SessionState {
    Created,
    Authorized,
    Connecting,
    TransportReady,
    FirstFrame,
    InputReady,
    Closed,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum SessionEvent {
    /// Synthetic event for state-machine tests, NOT proof of authorization.
    AuthorizationApproved,
    ConnectRequested,
    TransportEstablished,
    FrameDecoded,
    InputChannelReady,
    ClosedByUser,
    AuthorizationRevoked,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct InvalidTransition {
    pub state: SessionState,
    pub event: SessionEvent,
}

/// A single-owner simulation value. This is not a device authorization token.
/// Copyable `SessionState` values are observations and cannot apply events.
/// Cross-task revocation still requires a real session owner and identity checks.
///
/// ```compile_fail
/// use qfcore_protocol::{Session, SessionEvent};
/// let mut original = Session::new();
/// let other = original;
/// original.apply(SessionEvent::AuthorizationRevoked).unwrap();
/// ```
#[derive(Debug, Eq, PartialEq)]
pub struct Session {
    state: SessionState,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub const fn new() -> Self {
        Self {
            state: SessionState::Created,
        }
    }

    pub const fn state(&self) -> SessionState {
        self.state
    }

    pub fn apply(&mut self, event: SessionEvent) -> Result<SessionState, InvalidTransition> {
        use SessionEvent::*;
        use SessionState::*;
        let next = match (self.state, event) {
            (Created, AuthorizationApproved) => Authorized,
            (Authorized, ConnectRequested) => Connecting,
            (Connecting, TransportEstablished) => TransportReady,
            (TransportReady, FrameDecoded) => FirstFrame,
            (FirstFrame, InputChannelReady) => InputReady,
            (Closed, ClosedByUser) | (Closed, AuthorizationRevoked) => Closed,
            (_, ClosedByUser) | (_, AuthorizationRevoked) => Closed,
            _ => {
                return Err(InvalidTransition {
                    state: self.state,
                    event,
                })
            }
        };
        self.state = next;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_sequence_reaches_input_ready() {
        let mut session = Session::new();
        for event in [
            SessionEvent::AuthorizationApproved,
            SessionEvent::ConnectRequested,
            SessionEvent::TransportEstablished,
            SessionEvent::FrameDecoded,
            SessionEvent::InputChannelReady,
        ] {
            assert!(session.apply(event).is_ok());
        }
        assert_eq!(session.state(), SessionState::InputReady);
    }

    #[test]
    fn cannot_skip_authorization() {
        let mut session = Session::new();
        assert!(session.apply(SessionEvent::ConnectRequested).is_err());
        assert_eq!(session.state(), SessionState::Created);
    }

    #[test]
    fn cannot_enable_input_before_first_frame() {
        let mut session = Session::new();
        session.apply(SessionEvent::AuthorizationApproved).unwrap();
        session.apply(SessionEvent::ConnectRequested).unwrap();
        session.apply(SessionEvent::TransportEstablished).unwrap();
        assert!(session.apply(SessionEvent::InputChannelReady).is_err());
        assert_eq!(session.state(), SessionState::TransportReady);
    }

    #[test]
    fn revoke_is_terminal() {
        let mut session = Session::new();
        session.apply(SessionEvent::AuthorizationApproved).unwrap();
        session.apply(SessionEvent::AuthorizationRevoked).unwrap();
        assert_eq!(session.state(), SessionState::Closed);
        assert!(session.apply(SessionEvent::ConnectRequested).is_err());
    }

    #[test]
    fn closing_twice_is_idempotent() {
        let mut session = Session::new();
        assert_eq!(
            session.apply(SessionEvent::ClosedByUser),
            Ok(SessionState::Closed)
        );
        assert_eq!(
            session.apply(SessionEvent::ClosedByUser),
            Ok(SessionState::Closed)
        );
    }
}

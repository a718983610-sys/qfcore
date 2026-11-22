//! One established QUIC connection (one peer, one TLS handshake done).
//!
//! A `QuicConnection` is a byte channel only. It carries no session id,
//! no authorization state and no notion of what the peer is allowed to
//! do: those decisions live above this crate, in the session layer, and
//! a connection that merely exists grants nothing.

use std::{fmt, net::SocketAddr};

use rustls::pki_types::CertificateDer;

use crate::{
    stream::{QuicRecvStream, QuicSendStream},
    TransportError,
};

/// An established QUIC connection over the loopback experiment channel.
#[derive(Clone)]
pub struct QuicConnection {
    inner: quinn::Connection,
}

impl From<quinn::Connection> for QuicConnection {
    fn from(inner: quinn::Connection) -> Self {
        Self { inner }
    }
}

// quinn::Connection has no Debug impl; report the stable id and peer.
impl fmt::Debug for QuicConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicConnection")
            .field("stable_id", &self.inner.stable_id())
            .field("remote_address", &self.inner.remote_address())
            .finish()
    }
}

impl QuicConnection {
    /// Open a new bidirectional stream to the peer.
    pub async fn open_bi(&self) -> Result<(QuicSendStream, QuicRecvStream), TransportError> {
        let (send, recv) = self.inner.open_bi().await?;
        Ok((QuicSendStream::new(send), QuicRecvStream::new(recv)))
    }

    /// Accept the next bidirectional stream opened by the peer.
    pub async fn accept_bi(&self) -> Result<(QuicSendStream, QuicRecvStream), TransportError> {
        let (send, recv) = self.inner.accept_bi().await?;
        Ok((QuicSendStream::new(send), QuicRecvStream::new(recv)))
    }

    /// Gracefully close the connection with an application error code and
    /// a short reason. The peer observes
    /// [`quinn::ConnectionError::ApplicationClosed`] with the same code
    /// and reason (see the graceful-close test).
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.inner.close(quinn::VarInt::from_u32(code), reason);
    }

    /// Wait until the connection is closed, for any reason, and report how.
    ///
    /// Returns [`quinn::ConnectionError::TimedOut`] when the idle timeout
    /// fires, `ApplicationClosed` on a graceful peer close, and
    /// `LocallyClosed` when this side closed it.
    pub async fn closed(&self) -> quinn::ConnectionError {
        self.inner.closed().await
    }

    /// How this connection already ended, if it has.
    pub fn close_reason(&self) -> Option<quinn::ConnectionError> {
        self.inner.close_reason()
    }

    /// DER bytes of the certificates the peer presented in the TLS
    /// handshake, if any (K-01 test use: prove the certificate the
    /// peer actually presented is the pinned one). For the rustls
    /// session the identity is `Vec<CertificateDer<'static>>`; any
    /// other shape yields `None` instead of a wrong answer.
    pub fn peer_identity_der(&self) -> Option<Vec<Vec<u8>>> {
        let identity = self.inner.peer_identity()?;
        let certs = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
        Some(certs.iter().map(|cert| cert.as_ref().to_vec()).collect())
    }

    /// The peer's socket address.
    pub fn remote_address(&self) -> SocketAddr {
        self.inner.remote_address()
    }

    /// Stable id quinn assigns to this connection (log correlation only).
    pub fn stable_id(&self) -> usize {
        self.inner.stable_id()
    }
}

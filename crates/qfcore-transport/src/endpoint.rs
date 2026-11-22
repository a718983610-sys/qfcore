//! A QUIC endpoint: a UDP socket that can serve or connect.
//!
//! One endpoint is one socket. A server endpoint accepts incoming
//! connections; a client endpoint connects out. Both sides use the same
//! [`TestTls`] identity in the loopback experiment (the client pins the
//! server's certificate; there is no other trust root).

use std::{fmt, net::SocketAddr, time::Duration};

use crate::{QuicConnection, TestTls, TransportError};

/// Outcome of a 0-RTT probe ([`QuicEndpoint::try_0rtt`]).
///
/// The v1 policy (R-0) is that 0-RTT is never offered and never used. The
/// probe exists so the negative can be *observed*: after a full first
/// session the client holds a resumption ticket, and a second connection
/// must still report [`ZeroRttOutcome::NotOffered`]. If a future change
/// ever made the outcome `Offered`, the R-0 test fails loudly instead of
/// silently sending early data.
pub enum ZeroRttOutcome {
    /// 0-RTT was not available for this connection (the R-0 expectation).
    ///
    /// The connection itself completed the normal 1-RTT handshake and is
    /// fully usable — only early data was unavailable.
    NotOffered(QuicConnection),
    /// 0-RTT was offered. v1 callers must not send early data on this
    /// connection; reaching this arm means the R-0 configuration regressed.
    Offered {
        /// The established connection.
        connection: QuicConnection,
        /// Resolves to `true` once the handshake completes if the server
        /// actually accepted the 0-RTT data.
        accepted: quinn::ZeroRttAccepted,
    },
}

// quinn::ZeroRttAccepted has no Debug impl; the future itself is not
// printable, so only the connection is shown.
impl fmt::Debug for ZeroRttOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotOffered(conn) => f.debug_tuple("NotOffered").field(conn).finish(),
            Self::Offered { connection, .. } => f
                .debug_struct("Offered")
                .field("connection", connection)
                .field("accepted", &"<ZeroRttAccepted future>")
                .finish(),
        }
    }
}

/// A bound QUIC endpoint (client side, server side, or both).
#[derive(Clone)]
pub struct QuicEndpoint {
    inner: quinn::Endpoint,
}

impl QuicEndpoint {
    /// Bind a server endpoint: accept incoming connections on `bind`.
    pub fn server(
        bind: SocketAddr,
        tls: &TestTls,
        idle_timeout: Option<Duration>,
    ) -> Result<Self, TransportError> {
        let endpoint = quinn::Endpoint::server(tls.server_config(idle_timeout)?, bind)?;
        Ok(Self { inner: endpoint })
    }

    /// Bind a client endpoint: connect out from `bind` (usually port 0).
    pub fn client(
        bind: SocketAddr,
        tls: &TestTls,
        idle_timeout: Option<Duration>,
    ) -> Result<Self, TransportError> {
        let mut endpoint = quinn::Endpoint::client(bind)?;
        endpoint.set_default_client_config(tls.client_config(idle_timeout)?);
        Ok(Self { inner: endpoint })
    }

    /// Local UDP address this endpoint is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.inner.local_addr()?)
    }

    /// Switch this endpoint to a new UDP socket, live (Sprint 04 L4,
    /// E8-Q-W12 connection migration).
    ///
    /// The switch affects all active connections: the next packet a
    /// connection sends from the new address is treated by the peer
    /// as a migration (quinn-proto path validation; the server side
    /// accepts migration by default — `ServerConfig.migration` is
    /// `true` unless disabled). A connection whose peer cannot be
    /// reached from the new address is lost instead. On error the
    /// old socket is retained.
    ///
    /// The caller supplies a bound [`std::net::UdpSocket`] (usually
    /// `127.0.0.1:0`); this adapter never picks a migration address
    /// on its own. Test-only use in this crate: production callers
    /// migrate only on an explicit interface-change event.
    ///
    /// Must be called from within a tokio runtime context (e.g.
    /// inside `Handle::block_on`): quinn wraps the new socket in a
    /// tokio UDP socket and panics ("no reactor running") without
    /// one — same lesson as endpoint construction (Sprint 04 L3,
    /// CI 45001712772); first hit on this method in CI 45006793243.
    pub fn rebind(&self, socket: std::net::UdpSocket) -> Result<(), TransportError> {
        Ok(self.inner.rebind(socket)?)
    }

    /// Connect to `addr` and wait for the TLS handshake, with a deadline.
    ///
    /// The deadline is enforced by the adapter (not by quinn): if the
    /// peer swallows packets or never answers, this returns
    /// [`TransportError::HandshakeTimeout`] instead of hanging. The
    /// server name is always [`crate::TEST_ONLY_SERVER_NAME`]; the client
    /// only trusts the [`TestTls`] certificate it was built with.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        handshake_timeout: Duration,
    ) -> Result<QuicConnection, TransportError> {
        let connecting = self.inner.connect(addr, crate::TEST_ONLY_SERVER_NAME)?;
        match tokio::time::timeout(handshake_timeout, connecting).await {
            Ok(Ok(connection)) => Ok(QuicConnection::from(connection)),
            Ok(Err(e)) => Err(TransportError::Connection(e)),
            Err(_) => Err(TransportError::HandshakeTimeout {
                after: handshake_timeout,
            }),
        }
    }

    /// Connect and report whether 0-RTT was available for this attempt.
    ///
    /// TEST-ONLY observability for the R-0 negative test. This is the
    /// only path that calls `into_0rtt`; [`QuicEndpoint::connect`] never
    /// does, so production-shaped callers cannot send early data by
    /// accident. When the outcome is `NotOffered`, the returned
    /// connection has completed the normal handshake.
    pub async fn try_0rtt(
        &self,
        addr: SocketAddr,
        handshake_timeout: Duration,
    ) -> Result<ZeroRttOutcome, TransportError> {
        let connecting = self.inner.connect(addr, crate::TEST_ONLY_SERVER_NAME)?;
        let connecting =
            match tokio::time::timeout(handshake_timeout, async { connecting.into_0rtt() }).await {
                Ok(Ok((connection, accepted))) => {
                    return Ok(ZeroRttOutcome::Offered {
                        connection: QuicConnection::from(connection),
                        accepted,
                    });
                }
                Ok(Err(connecting)) => connecting,
                Err(_) => {
                    return Err(TransportError::HandshakeTimeout {
                        after: handshake_timeout,
                    })
                }
            };
        match tokio::time::timeout(handshake_timeout, connecting).await {
            Ok(Ok(connection)) => Ok(ZeroRttOutcome::NotOffered(QuicConnection::from(connection))),
            Ok(Err(e)) => Err(TransportError::Connection(e)),
            Err(_) => Err(TransportError::HandshakeTimeout {
                after: handshake_timeout,
            }),
        }
    }

    /// Wait for the next incoming connection.
    ///
    /// Returns `None` when the endpoint is closed. The returned future
    /// resolves to the established connection (handshake done).
    pub async fn accept(&self) -> Option<Result<QuicConnection, TransportError>> {
        let incoming = self.inner.accept().await?;
        Some(
            incoming
                .await
                .map_err(TransportError::Connection)
                .map(QuicConnection::from),
        )
    }

    /// Close the endpoint's UDP socket.
    pub fn close(&self) {
        self.inner
            .close(quinn::VarInt::from_u32(0), b"endpoint closed");
    }
}

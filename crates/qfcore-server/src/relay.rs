//! Frame relay with backpressure and a per-session bandwidth cap.
//!
//! One relay task moves frames in one direction on one channel.
//! Backpressure is structural: the task awaits `send_frame` before
//! reading the next frame, so a slow receiver fills QUIC flow-control
//! windows instead of server memory. The token bucket is shared by
//! all six direction tasks of a session, so the cap is an aggregate
//! session cap, not a per-stream cap. Cancellation is via a `watch`
//! flag checked on every await point; when it fires the task drops
//! both stream halves, which resets the stream towards the peer.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use qfcore_transport::{QuicRecvStream, QuicSendStream};
use tokio::sync::watch;

/// Aggregate token bucket. `rate_bytes_per_sec == 0` means unlimited
/// (still bounded by QUIC flow control and the frame cap).
pub struct TokenBucket {
    rate: u64,
    state: Mutex<(f64, Instant)>,
}

impl TokenBucket {
    pub fn new(rate_bytes_per_sec: u64) -> Self {
        // Start with one second of burst so the first frames of a
        // session are not artificially delayed.
        Self {
            rate: rate_bytes_per_sec,
            state: Mutex::new((rate_bytes_per_sec as f64, Instant::now())),
        }
    }

    /// Reserve `bytes`; returns how long the caller must wait before
    /// sending. Reservation is immediate (tokens may go negative), so
    /// concurrent tasks queue in reservation order.
    pub fn reserve(&self, bytes: usize) -> Duration {
        if self.rate == 0 {
            return Duration::ZERO;
        }
        let mut guard = self.state.lock().expect("token bucket mutex");
        let (tokens, last) = &mut *guard;
        let now = Instant::now();
        let elapsed = now.duration_since(*last).as_secs_f64();
        *tokens = (*tokens + elapsed * self.rate as f64).min(self.rate as f64);
        *last = now;
        *tokens -= bytes as f64;
        if *tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-*tokens / self.rate as f64)
        }
    }
}

/// Why a relay direction stopped.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum RelayEnd {
    /// Peer finished / closed the stream or the connection.
    PeerClosed,
    /// Session teardown (close, timeout, revocation, disconnect).
    Cancelled,
}

/// Forward frames `recv -> send` until either side closes or the
/// session is cancelled. Returns the number of payload bytes moved.
pub async fn relay_direction(
    mut recv: QuicRecvStream,
    mut send: QuicSendStream,
    bucket: &TokenBucket,
    mut cancel: watch::Receiver<bool>,
) -> (RelayEnd, u64) {
    let mut moved: u64 = 0;
    loop {
        if *cancel.borrow() {
            return (RelayEnd::Cancelled, moved);
        }
        let frame = tokio::select! {
            _ = cancel.changed() => return (RelayEnd::Cancelled, moved),
            frame = recv.recv_frame() => match frame {
                Ok(frame) => frame,
                Err(_) => return (RelayEnd::PeerClosed, moved),
            },
        };
        let wait = bucket.reserve(frame.len());
        if !wait.is_zero() {
            tokio::select! {
                _ = cancel.changed() => return (RelayEnd::Cancelled, moved),
                _ = tokio::time::sleep(wait) => {}
            }
        }
        let sent = tokio::select! {
            _ = cancel.changed() => return (RelayEnd::Cancelled, moved),
            sent = send.send_frame(&frame) => sent,
        };
        if sent.is_err() {
            return (RelayEnd::PeerClosed, moved);
        }
        moved += frame.len() as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_burst_then_throttle() {
        let bucket = TokenBucket::new(1000);
        assert_eq!(bucket.reserve(1000), Duration::ZERO);
        let wait = bucket.reserve(500);
        assert!(wait > Duration::from_millis(400) && wait <= Duration::from_millis(500));
        // Reservations queue: the next one waits behind the previous.
        let wait2 = bucket.reserve(500);
        assert!(wait2 > wait);
        let unlimited = TokenBucket::new(0);
        assert_eq!(unlimited.reserve(10_000_000), Duration::ZERO);
    }
}

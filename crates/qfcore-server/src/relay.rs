//! Message-level relay between a controller session and an agent
//! session, per channel (desktop/input/file, both directions).
//!
//! The relay is *terminating*: the server holds one session to the
//! controller and one to the agent and forwards QFCT messages
//! (tag + payload) between them, applying a token-bucket rate limit.
//! Sequence numbers are per-hop; end-to-end ordering/integrity for
//! desktop frames rides inside QFCT `DESKTOP_FRAME`, input ordering
//! inside `INPUT_EVENT`, file integrity inside manifests/hashes.
//!
//! TODO(relay-contract): the frozen design calls for a transparent
//! (end-to-end encrypted) relay; this terminating relay is the
//! bring-up implementation and is registered for the final ruling.
//! It must not be described as end-to-end encrypted.

use std::sync::Arc;
use std::time::{Duration, Instant};

use qfcore_session::{ChannelReceiver, ChannelSender};
use tokio::sync::{watch, Mutex};

/// Token bucket shared by all relay directions of one session
/// (bytes/second; `None` = unlimited).
pub struct TokenBucket {
    rate: Option<u64>,
    state: Mutex<(f64, Instant)>,
}

impl TokenBucket {
    pub fn new(bytes_per_sec: Option<u64>) -> Self {
        Self {
            rate: bytes_per_sec,
            state: Mutex::new((bytes_per_sec.unwrap_or(0) as f64, Instant::now())),
        }
    }

    pub async fn acquire(&self, bytes: usize) {
        let Some(rate) = self.rate else { return };
        if rate == 0 {
            return;
        }
        let wait = {
            let mut state = self.state.lock().await;
            let now = Instant::now();
            let elapsed = now.duration_since(state.1).as_secs_f64();
            state.0 = (state.0 + elapsed * rate as f64).min(rate as f64);
            state.1 = now;
            state.0 -= bytes as f64;
            if state.0 < 0.0 {
                Duration::from_secs_f64(-state.0 / rate as f64)
            } else {
                Duration::ZERO
            }
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

/// Forward messages from `recv` to `send` until the channel closes,
/// the send fails, or `cancel` flips true. Returns the receiver so
/// the caller can drain and return it to its pool for the next
/// session on the same connection, plus forwarded byte count.
///
/// Backpressure: reliable channels await send capacity; the desktop
/// channel's bounded lossy queue drops oldest frames instead.
pub async fn relay_direction(
    mut recv: ChannelReceiver,
    send: ChannelSender,
    bucket: Arc<TokenBucket>,
    mut cancel: watch::Receiver<bool>,
) -> (ChannelReceiver, u64) {
    let mut forwarded: u64 = 0;
    loop {
        if *cancel.borrow() {
            break;
        }
        let message = tokio::select! {
            _ = cancel.changed() => break,
            result = recv.recv() => match result {
                Ok(Some(message)) => message,
                _ => break,
            },
        };
        tokio::select! {
            biased;
            _ = cancel.changed() => break,
            _ = bucket.acquire(message.payload.len()) => {}
        }
        if *cancel.borrow() {
            break;
        }
        let bytes = message.payload.len() as u64;
        let send_result = tokio::select! {
            _ = cancel.changed() => break,
            result = send.send(message.tag, message.payload) => result,
        };
        if send_result.is_err() {
            break;
        }
        forwarded += bytes;
    }
    (recv, forwarded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qfcore_session::{ChannelKind, Session, SessionConfig};

    #[tokio::test]
    async fn cancel_interrupts_bandwidth_wait_and_returns_receiver() {
        let (source, relay_source) = Session::pair_memory(SessionConfig::default());
        let (relay_dest, dest) = Session::pair_memory(SessionConfig::default());
        let recv = relay_source.take_receiver(ChannelKind::File).unwrap();
        let send = relay_dest.sender(ChannelKind::File);
        let bucket = Arc::new(TokenBucket::new(Some(1)));
        let (cancel, cancel_rx) = watch::channel(false);
        source
            .sender(ChannelKind::File)
            .send(17, vec![7; 100])
            .await
            .unwrap();
        let task = tokio::spawn(relay_direction(recv, send, Arc::clone(&bucket), cancel_rx));

        // Wait until the relay is actually inside its ~99 second
        // bandwidth wait, rather than racing cancellation with recv.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if bucket.state.lock().await.0 < 0.0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("relay entered bandwidth wait");
        cancel.send(true).unwrap();
        let (mut recv, forwarded) = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("cancellation must interrupt the wait")
            .expect("relay task");
        assert_eq!(forwarded, 0);
        assert!(!recv.is_ended(), "receiver remains available for pooling");
        assert_eq!(dest.stats(ChannelKind::File).messages_received, 0);

        source
            .sender(ChannelKind::File)
            .send(17, b"next".to_vec())
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), recv.recv())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .payload,
            b"next"
        );
        source.close();
        relay_source.close();
        relay_dest.close();
        dest.close();
    }
}

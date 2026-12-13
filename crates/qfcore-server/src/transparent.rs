//! Transparent (end-to-end encrypted) relay envelope — design +
//! switchable skeleton (see `docs/TRANSPARENT-RELAY.md`).
//!
//! The terminating relay in [`crate::relay`] is a development
//! candidate only: the server can read relayed QFCT payloads. The
//! frozen contract (`docs/TRANSPORT-RELAY-CONTRACT-v1.md`) requires
//! a transparent relay where the server forwards ciphertext it
//! cannot read or undetectably modify. This module is stage 1+2 of
//! that migration: the envelope format, endpoint seal/open, and the
//! server-side gate. It does **not** retroactively bless the
//! terminating relay, and transparent mode is not the default until
//! endpoint key exchange is wired through session setup and the
//! full test suite proves the switch.
//!
//! Envelope `QFTE` v1 (payload of one relayed message):
//! `magic "QFTE" | version u8=1 | channel u8 | seq u64 BE |
//!  ciphertext+tag`. The 14-byte header is AEAD additional data, so
//! channel/sequence cannot be rewritten by the relay. Keys are
//! per session, per channel, per direction: X25519 ephemeral
//! agreement between controller and agent (public keys relayed by
//! the server, which learns nothing from them), HKDF-SHA256 with
//! session id as salt and `qfcore-transparent-relay/v1/<channel>/
//! <direction>` as info. Nonce is the sequence number, unique per
//! key by construction; receivers reject replayed/out-of-window
//! sequences.

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use ring::rand::SystemRandom;

use qfcore_session::ChannelKind;

pub const ENVELOPE_MAGIC: &[u8; 4] = b"QFTE";
pub const ENVELOPE_VERSION: u8 = 1;
pub const ENVELOPE_HEADER_LEN: usize = 14;
const TAG_LEN: usize = 16;
/// Replay window: sequences at most this far behind the highest
/// seen are tracked; older ones are rejected outright.
const REPLAY_WINDOW: u64 = 128;

/// Relay operating mode. Default stays terminating (development
/// candidate) until the transparent switch is proven end to end.
#[derive(Debug, Copy, Clone, Default, Eq, PartialEq)]
pub enum RelayMode {
    /// Server terminates both sessions and forwards plaintext QFCT
    /// payloads. Development candidate only — NOT end-to-end
    /// encrypted, must not be described as such.
    #[default]
    TerminatingDevCandidate,
    /// Server forwards `QFTE` envelopes verbatim, validating only
    /// the header shape. Payloads are ciphertext; non-envelope
    /// payloads are dropped, never forwarded as plaintext.
    Transparent,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Direction {
    ControllerToAgent,
    AgentToController,
}

fn channel_byte(kind: ChannelKind) -> u8 {
    match kind {
        ChannelKind::Control => 0,
        ChannelKind::Desktop => 1,
        ChannelKind::Input => 2,
        ChannelKind::File => 3,
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum EnvelopeError {
    /// Payload is not a well-formed envelope (bad magic/version,
    /// truncated, channel mismatch).
    Malformed,
    /// AEAD verification failed: tampered, wrong key, wrong AAD.
    AuthenticationFailed,
    /// Sequence already seen or outside the replay window.
    Replay,
    /// Key agreement / derivation failed.
    KeyAgreement,
}

struct Key32;
impl KeyType for Key32 {
    fn len(&self) -> usize {
        32
    }
}

fn derive_key(shared: &[u8], session_id: &[u8; 16], kind: ChannelKind, dir: Direction) -> [u8; 32] {
    let salt = Salt::new(HKDF_SHA256, session_id);
    let prk = salt.extract(shared);
    let info = format!(
        "qfcore-transparent-relay/v1/{}/{}",
        channel_byte(kind),
        match dir {
            Direction::ControllerToAgent => "c2a",
            Direction::AgentToController => "a2c",
        }
    );
    let info_parts: [&[u8]; 1] = [info.as_bytes()];
    let okm = prk.expand(&info_parts, Key32).expect("hkdf expand");
    let mut key = [0u8; 32];
    okm.fill(&mut key).expect("hkdf fill");
    key
}

/// One endpoint's ephemeral keypair for a session. The public key
/// is sent to the peer via the server; the private key never
/// leaves the endpoint.
pub struct EndpointKeys {
    private: EphemeralPrivateKey,
    pub public_key: Vec<u8>,
}

impl EndpointKeys {
    pub fn generate() -> Result<Self, EnvelopeError> {
        let rng = SystemRandom::new();
        let private = EphemeralPrivateKey::generate(&X25519, &rng)
            .map_err(|_| EnvelopeError::KeyAgreement)?;
        let public_key = private
            .compute_public_key()
            .map_err(|_| EnvelopeError::KeyAgreement)?
            .as_ref()
            .to_vec();
        Ok(Self {
            private,
            public_key,
        })
    }

    /// Agree with the peer public key and build the per-channel
    /// seal/open pair for this endpoint. `send_dir` is the
    /// direction this endpoint sends in.
    pub fn into_cipher(
        self,
        peer_public_key: &[u8],
        session_id: &[u8; 16],
        kind: ChannelKind,
        send_dir: Direction,
    ) -> Result<EndpointCipher, EnvelopeError> {
        let peer = UnparsedPublicKey::new(&X25519, peer_public_key);
        let recv_dir = match send_dir {
            Direction::ControllerToAgent => Direction::AgentToController,
            Direction::AgentToController => Direction::ControllerToAgent,
        };
        let (send_key, recv_key) = agree_ephemeral(self.private, &peer, |shared| {
            (
                derive_key(shared, session_id, kind, send_dir),
                derive_key(shared, session_id, kind, recv_dir),
            )
        })
        .map_err(|_| EnvelopeError::KeyAgreement)?;
        Ok(EndpointCipher {
            kind,
            send_key: LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, &send_key)
                    .map_err(|_| EnvelopeError::KeyAgreement)?,
            ),
            recv_key: LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, &recv_key)
                    .map_err(|_| EnvelopeError::KeyAgreement)?,
            ),
            next_seq: 0,
            highest_seen: None,
            seen_window: 0,
        })
    }
}

/// Endpoint seal/open state for one channel of one session.
pub struct EndpointCipher {
    kind: ChannelKind,
    send_key: LessSafeKey,
    recv_key: LessSafeKey,
    next_seq: u64,
    highest_seen: Option<u64>,
    /// Bit i set = sequence `highest_seen - i` already opened.
    seen_window: u128,
}

fn header(kind: ChannelKind, seq: u64) -> [u8; ENVELOPE_HEADER_LEN] {
    let mut h = [0u8; ENVELOPE_HEADER_LEN];
    h[..4].copy_from_slice(ENVELOPE_MAGIC);
    h[4] = ENVELOPE_VERSION;
    h[5] = channel_byte(kind);
    h[6..].copy_from_slice(&seq.to_be_bytes());
    h
}

fn nonce(seq: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&seq.to_be_bytes());
    Nonce::assume_unique_for_key(n)
}

impl EndpointCipher {
    pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let seq = self.next_seq;
        self.next_seq += 1;
        let head = header(self.kind, seq);
        let mut body = plaintext.to_vec();
        self.send_key
            .seal_in_place_append_tag(nonce(seq), Aad::from(head), &mut body)
            .expect("seal");
        let mut out = Vec::with_capacity(ENVELOPE_HEADER_LEN + body.len());
        out.extend_from_slice(&head);
        out.extend_from_slice(&body);
        out
    }

    pub fn open(&mut self, envelope: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
        let (kind, seq) = parse_header(envelope)?;
        if kind != self.kind {
            return Err(EnvelopeError::Malformed);
        }
        // Replay check before spending AEAD work.
        if let Some(highest) = self.highest_seen {
            if seq > highest {
                // ok, advances window on success
            } else {
                let behind = highest - seq;
                if behind >= REPLAY_WINDOW || (self.seen_window >> behind) & 1 == 1 {
                    return Err(EnvelopeError::Replay);
                }
            }
        }
        let head: [u8; ENVELOPE_HEADER_LEN] =
            envelope[..ENVELOPE_HEADER_LEN].try_into().expect("header");
        let mut buf = envelope[ENVELOPE_HEADER_LEN..].to_vec();
        let plain = self
            .recv_key
            .open_in_place(nonce(seq), Aad::from(head), &mut buf)
            .map_err(|_| EnvelopeError::AuthenticationFailed)?;
        let plain = plain.to_vec();
        match self.highest_seen {
            None => {
                self.highest_seen = Some(seq);
                self.seen_window = 1;
            }
            Some(highest) if seq > highest => {
                let shift = seq - highest;
                self.seen_window = if shift >= REPLAY_WINDOW {
                    1
                } else {
                    (self.seen_window << shift) | 1
                };
                self.highest_seen = Some(seq);
            }
            Some(highest) => {
                self.seen_window |= 1u128 << (highest - seq);
            }
        }
        Ok(plain)
    }
}

/// Parse and validate only the envelope header. This is all the
/// transparent relay is allowed to look at.
pub fn parse_header(envelope: &[u8]) -> Result<(ChannelKind, u64), EnvelopeError> {
    if envelope.len() < ENVELOPE_HEADER_LEN + TAG_LEN
        || &envelope[..4] != ENVELOPE_MAGIC
        || envelope[4] != ENVELOPE_VERSION
    {
        return Err(EnvelopeError::Malformed);
    }
    let kind = match envelope[5] {
        0 => ChannelKind::Control,
        1 => ChannelKind::Desktop,
        2 => ChannelKind::Input,
        3 => ChannelKind::File,
        _ => return Err(EnvelopeError::Malformed),
    };
    let seq = u64::from_be_bytes(envelope[6..14].try_into().expect("seq"));
    Ok((kind, seq))
}

/// Server-side gate for transparent mode: forward verbatim iff the
/// payload is a well-formed envelope for this channel. The relay
/// holds no key and cannot inspect or undetectably alter content.
pub fn relay_accepts(kind: ChannelKind, payload: &[u8]) -> bool {
    matches!(parse_header(payload), Ok((k, _)) if k == kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(kind: ChannelKind) -> (EndpointCipher, EndpointCipher) {
        let session = [7u8; 16];
        let a = EndpointKeys::generate().unwrap();
        let b = EndpointKeys::generate().unwrap();
        let (a_pub, b_pub) = (a.public_key.clone(), b.public_key.clone());
        (
            a.into_cipher(&b_pub, &session, kind, Direction::ControllerToAgent)
                .unwrap(),
            b.into_cipher(&a_pub, &session, kind, Direction::AgentToController)
                .unwrap(),
        )
    }

    #[test]
    fn seal_open_roundtrip_both_directions() {
        let (mut c, mut a) = pair(ChannelKind::Desktop);
        let env = c.seal(b"frame-bytes");
        assert!(!env.windows(5).any(|w| w == b"frame"));
        assert_eq!(a.open(&env).unwrap(), b"frame-bytes");
        let env = a.seal(b"input-ack");
        assert_eq!(c.open(&env).unwrap(), b"input-ack");
    }

    #[test]
    fn tamper_wrong_channel_and_replay_rejected() {
        let (mut c, mut a) = pair(ChannelKind::Input);
        let env = c.seal(b"key-down");
        let mut bad = env.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(a.open(&bad), Err(EnvelopeError::AuthenticationFailed));
        let mut bad_head = env.clone();
        bad_head[5] = channel_byte(ChannelKind::File);
        assert_eq!(a.open(&bad_head), Err(EnvelopeError::Malformed));
        assert_eq!(a.open(&env).unwrap(), b"key-down");
        assert_eq!(a.open(&env), Err(EnvelopeError::Replay));
    }

    #[test]
    fn relay_gate_drops_plaintext_accepts_envelope() {
        let (mut c, _a) = pair(ChannelKind::File);
        let env = c.seal(b"chunk");
        assert!(relay_accepts(ChannelKind::File, &env));
        assert!(!relay_accepts(ChannelKind::Desktop, &env));
        assert!(!relay_accepts(ChannelKind::File, b"chunk"));
        assert!(!relay_accepts(ChannelKind::File, &[]));
    }

    #[test]
    fn different_session_keys_cannot_open() {
        let (mut c, _a) = pair(ChannelKind::Desktop);
        let (_c2, mut a2) = pair(ChannelKind::Desktop);
        let env = c.seal(b"secret");
        assert_eq!(a2.open(&env), Err(EnvelopeError::AuthenticationFailed));
    }
}

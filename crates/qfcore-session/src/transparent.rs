//! Transparent (end-to-end encrypted) relay envelope — design +
//! switchable skeleton (see `docs/TRANSPARENT-RELAY.md`).
//!
//! The terminating relay in [`crate::relay`] is a development
//! candidate only: the server can read relayed QFCT payloads. The
//! frozen contract (`docs/TRANSPORT-RELAY-CONTRACT-v1.md`) requires
//! a transparent relay where the server forwards ciphertext it
//! cannot read or undetectably modify. This module is stages 1-3 of
//! that migration: envelope, endpoint seal/open, server gate, and
//! endpoint key exchange wired through session setup (stage 3).
//! It does **not** retroactively bless the terminating relay, and
//! transparent mode is still not the default: endpoints and server
//! opt in explicitly until a later stage flips it.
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

use crate::ChannelKind;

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
    /// the header shape. Payloads are ciphertext. A non-envelope
    /// on a reliable channel, plaintext after a forwarded envelope,
    /// or a desktop plaintext flood past the startup budget stops
    /// that relay direction (`RelayOutcome::ModeMismatch`); the
    /// session is closed with reason `relay_mode_mismatch`. A few
    /// pre-seal desktop frames may still be dropped and are never
    /// forwarded as plaintext.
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

fn derive_labeled(shared: &[u8], session_id: &[u8; 16], info: &str) -> [u8; 32] {
    let salt = Salt::new(HKDF_SHA256, session_id);
    let prk = salt.extract(shared);
    let info_parts: [&[u8]; 1] = [info.as_bytes()];
    let okm = prk.expand(&info_parts, Key32).expect("hkdf expand");
    let mut key = [0u8; 32];
    okm.fill(&mut key).expect("hkdf fill");
    key
}

fn derive_key(shared: &[u8], session_id: &[u8; 16], kind: ChannelKind, dir: Direction) -> [u8; 32] {
    let info = format!(
        "qfcore-transparent-relay/v1/{}/{}",
        channel_byte(kind),
        match dir {
            Direction::ControllerToAgent => "c2a",
            Direction::AgentToController => "a2c",
        }
    );
    derive_labeled(shared, session_id, &info)
}

/// HKDF info for the key-exchange MAC key. Distinct from the
/// per-channel AEAD keys, so a CONFIRM/ACK tag cannot be used as
/// a data-plane key or the reverse.
const KX_MAC_INFO: &str = "qfcore-transparent-relay/v1/kx-mac";

fn kx_mac(key: &[u8; 32], label: &[u8], transcript: &[u8]) -> [u8; 32] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let mut ctx = ring::hmac::Context::with_key(&key);
    // A 0 byte separates the label from the transcript so one
    // cannot be shifted into the other.
    ctx.update(label);
    ctx.update(&[0]);
    ctx.update(transcript);
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn kx_verify(key: &[u8; 32], label: &[u8], transcript: &[u8], presented: &[u8]) -> bool {
    let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let mut msg = Vec::with_capacity(label.len() + 1 + transcript.len());
    msg.extend_from_slice(label);
    msg.push(0);
    msg.extend_from_slice(transcript);
    ring::hmac::verify(&hmac_key, &msg, presented).is_ok()
}

/// Result of one ephemeral agreement: the three data-plane ciphers
/// plus the MAC key that authenticates CONFIRM and ACK. The relay
/// never sees this key; only the two endpoints can produce a tag.
pub struct KeyAgreement {
    pub ciphers: [EndpointCipher; 3],
    mac_key: [u8; 32],
}

impl KeyAgreement {
    /// HMAC-SHA256 over `label || 0 || transcript`.
    pub fn mac(&self, label: &[u8], transcript: &[u8]) -> [u8; 32] {
        kx_mac(&self.mac_key, label, transcript)
    }

    /// Constant-time check of a peer-presented MAC.
    pub fn verify(&self, label: &[u8], transcript: &[u8], presented: &[u8]) -> bool {
        kx_verify(&self.mac_key, label, transcript, presented)
    }

    /// Copy of the MAC key. Callers install `ciphers` (which moves
    /// this value) and still need the key to verify the peer ACK.
    pub fn mac_key(&self) -> [u8; 32] {
        self.mac_key
    }
}

/// Constant-time check using a key previously copied from
/// [`KeyAgreement::mac_key`].
pub fn verify_exchange_mac(
    key: &[u8; 32],
    label: &[u8],
    transcript: &[u8],
    presented: &[u8],
) -> bool {
    kx_verify(key, label, transcript, presented)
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
    fn into_ciphers_triple_roundtrips_each_channel() {
        let session = [3u8; 16];
        let a = EndpointKeys::generate().unwrap();
        let b = EndpointKeys::generate().unwrap();
        let (a_pub, b_pub) = (a.public_key.clone(), b.public_key.clone());
        let mut ca = a
            .into_ciphers(&b_pub, &session, Direction::ControllerToAgent)
            .unwrap();
        let mut cb = b
            .into_ciphers(&a_pub, &session, Direction::AgentToController)
            .unwrap();
        for (i, kind) in [ChannelKind::Desktop, ChannelKind::Input, ChannelKind::File]
            .into_iter()
            .enumerate()
        {
            let env = ca[i].seal(b"payload");
            assert!(relay_accepts(kind, &env));
            assert_eq!(cb[i].open(&env).unwrap(), b"payload");
            // Cross-channel replay is malformed for other ciphers.
            let other = (i + 1) % 3;
            assert_eq!(cb[other].open(&env), Err(EnvelopeError::Malformed));
        }
    }

    #[test]
    fn key_exchange_codec_strict() {
        use key_exchange as kx;
        let offer = kx::Frame {
            kind: kx::OFFER,
            session_id: [1u8; 16],
            generation: 2,
            public_key: vec![9u8; 32],
            signature: Vec::new(),
        };
        assert_eq!(kx::decode(&kx::encode(&offer)), Some(offer.clone()));
        // Truncated, trailing garbage, wrong key shape, unknown
        // kind, signature on non-ACCEPT: all refused.
        let mut bytes = kx::encode(&offer);
        bytes.pop();
        assert_eq!(kx::decode(&bytes), None);
        let mut bytes = kx::encode(&offer);
        bytes.push(0);
        assert_eq!(kx::decode(&bytes), None);
        let mut bad = offer.clone();
        bad.public_key = vec![9u8; 31];
        assert_eq!(kx::decode(&kx::encode(&bad)), None);
        let mut bad = offer.clone();
        bad.kind = 9;
        assert_eq!(kx::decode(&kx::encode(&bad)), None);
        let mut bad = offer;
        bad.signature = vec![1u8; 64];
        assert_eq!(kx::decode(&kx::encode(&bad)), None);
        // CONFIRM/ACK without the HMAC, or with the ECDSA length, are refused.
        let bare_confirm = kx::Frame {
            kind: kx::CONFIRM,
            session_id: [1u8; 16],
            generation: 2,
            public_key: Vec::new(),
            signature: Vec::new(),
        };
        assert_eq!(kx::decode(&kx::encode(&bare_confirm)), None);
        let mut ecdsa_len = bare_confirm.clone();
        ecdsa_len.signature = vec![0u8; kx::SIGNATURE_LEN];
        assert_eq!(kx::decode(&kx::encode(&ecdsa_len)), None);
        let mut mac_len = bare_confirm;
        mac_len.signature = vec![7u8; kx::MAC_LEN];
        assert_eq!(kx::decode(&kx::encode(&mac_len)), Some(mac_len));
        let reject = kx::Frame {
            kind: kx::REJECT,
            session_id: [1u8; 16],
            generation: 2,
            public_key: vec![kx::REJECT_MODE_MISMATCH],
            signature: Vec::new(),
        };
        assert_eq!(kx::decode(&kx::encode(&reject)), Some(reject));
        // Transcript binds both keys + session + generation.
        let t = kx::transcript(&[1u8; 16], 2, &[9u8; 32], &[8u8; 32]);
        assert_ne!(t, kx::transcript(&[1u8; 16], 3, &[9u8; 32], &[8u8; 32]));
        assert_ne!(t, kx::transcript(&[1u8; 16], 2, &[7u8; 32], &[8u8; 32]));
        assert_ne!(t, kx::transcript(&[2u8; 16], 2, &[9u8; 32], &[8u8; 32]));
    }

    #[test]
    fn confirm_and_ack_macs_require_the_shared_secret() {
        use key_exchange as kx;
        let session = [4u8; 16];
        let a = EndpointKeys::generate().unwrap();
        let b = EndpointKeys::generate().unwrap();
        let (a_pub, b_pub) = (a.public_key.clone(), b.public_key.clone());
        let transcript = kx::transcript(&session, 1, &a_pub, &b_pub);
        let agree_a = a
            .agree(&b_pub, &session, Direction::ControllerToAgent)
            .unwrap();
        let agree_b = b
            .agree(&a_pub, &session, Direction::AgentToController)
            .unwrap();
        let confirm = agree_a.mac(kx::CONFIRM_LABEL, &transcript);
        let ack = agree_b.mac(kx::ACK_LABEL, &transcript);
        assert!(agree_b.verify(kx::CONFIRM_LABEL, &transcript, &confirm));
        assert!(agree_a.verify(kx::ACK_LABEL, &transcript, &ack));
        // Labels are not interchangeable, and a third party who
        // only saw the public keys cannot produce either tag.
        assert!(!agree_b.verify(kx::ACK_LABEL, &transcript, &confirm));
        assert!(!agree_a.verify(kx::CONFIRM_LABEL, &transcript, &ack));
        let stranger = EndpointKeys::generate().unwrap();
        let forged = stranger
            .agree(&b_pub, &session, Direction::ControllerToAgent)
            .unwrap();
        let bogus = forged.mac(kx::CONFIRM_LABEL, &transcript);
        assert!(!agree_b.verify(kx::CONFIRM_LABEL, &transcript, &bogus));
    }

    #[test]
    fn different_session_keys_cannot_open() {
        let (mut c, _a) = pair(ChannelKind::Desktop);
        let (_c2, mut a2) = pair(ChannelKind::Desktop);
        let env = c.seal(b"secret");
        assert_eq!(a2.open(&env), Err(EnvelopeError::AuthenticationFailed));
    }
}

/// Envelope overhead: header + AEAD tag. A sealed payload is this
/// many bytes longer than the plaintext; senders reserve it inside
/// the channel cap so the relay never sees an over-cap payload.
pub const ENVELOPE_OVERHEAD: usize = ENVELOPE_HEADER_LEN + TAG_LEN;

impl EndpointKeys {
    /// Agree once and derive the desktop/input/file cipher triple
    /// (in that order) for this endpoint. Control is never sealed:
    /// matchmaking, lease and revocation are server functions.
    pub fn into_ciphers(
        self,
        peer_public_key: &[u8],
        session_id: &[u8; 16],
        send_dir: Direction,
    ) -> Result<[EndpointCipher; 3], EnvelopeError> {
        Ok(self.agree(peer_public_key, session_id, send_dir)?.ciphers)
    }

    /// Agree once and derive the cipher triple plus the CONFIRM/ACK
    /// MAC key. Same agreement as [`Self::into_ciphers`]; the MAC
    /// key stays with the caller so it can authenticate the
    /// exchange after the ciphers are installed.
    pub fn agree(
        self,
        peer_public_key: &[u8],
        session_id: &[u8; 16],
        send_dir: Direction,
    ) -> Result<KeyAgreement, EnvelopeError> {
        let peer = UnparsedPublicKey::new(&X25519, peer_public_key);
        let recv_dir = match send_dir {
            Direction::ControllerToAgent => Direction::AgentToController,
            Direction::AgentToController => Direction::ControllerToAgent,
        };
        let kinds = [ChannelKind::Desktop, ChannelKind::Input, ChannelKind::File];
        let (mac_key, channel_keys) = agree_ephemeral(self.private, &peer, |shared| {
            let mac_key = derive_labeled(shared, session_id, KX_MAC_INFO);
            let channel_keys = kinds.map(|kind| {
                (
                    derive_key(shared, session_id, kind, send_dir),
                    derive_key(shared, session_id, kind, recv_dir),
                )
            });
            (mac_key, channel_keys)
        })
        .map_err(|_| EnvelopeError::KeyAgreement)?;
        let mut out = Vec::with_capacity(3);
        for (kind, (send_key, recv_key)) in kinds.into_iter().zip(channel_keys) {
            out.push(EndpointCipher {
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
            });
        }
        Ok(KeyAgreement {
            ciphers: out
                .try_into()
                .unwrap_or_else(|_| unreachable!("three ciphers")),
            mac_key,
        })
    }
}

/// Key-exchange frames (stage 3). They ride the control channel
/// under `wire::TAG_RELAY_KEY_FRAME`; the server forwards them
/// verbatim inside an active session and learns only public keys.
///
/// Binding against a substituting (MITM) server: the agent signs
/// the transcript — session id, generation, BOTH ephemeral public
/// keys — with its long-term device key, and the controller
/// verifies against the registered device public key before
/// sealing anything. Substituting either public key breaks the
/// signature or the echoed controller key. The agent accepts the
/// controller key only inside a session whose credential
/// handshake it has already verified (account/device/session/
/// generation/capabilities), so the controller key is bound to
/// that authorized session, and the signed transcript proves to
/// the controller which controller key the agent accepted.
/// Residual trust: the registered device public key itself comes
/// from the server registry (existing trust model); a server that
/// registers its own device is out of scope here and registered
/// as an honest limit in `docs/TRANSPARENT-RELAY.md`.
pub mod key_exchange {
    pub const MAGIC: &[u8; 4] = b"QFKX";
    pub const VERSION: u8 = 1;
    /// Controller -> agent: ephemeral public key offer.
    pub const OFFER: u8 = 1;
    /// Agent -> controller: ephemeral public key + device-key
    /// signature over the transcript.
    pub const ACCEPT: u8 = 2;
    /// Controller -> agent: signature verified, controller side
    /// sealed; agent may seal now. Authenticated by an HMAC over
    /// the transcript under the agreed MAC key (the relay, which
    /// sees only public keys, cannot forge it).
    pub const CONFIRM: u8 = 3;
    /// Agent -> controller: agent side sealed; data may flow.
    /// Authenticated the same way as CONFIRM, under a distinct label.
    pub const ACK: u8 = 4;
    /// Either side -> peer: the exchange is refused. Reason byte
    /// is the public-key field. Unauthenticated (the relay can
    /// already drop frames); it exists so a mismatch fails closed
    /// immediately instead of waiting out the exchange timeout.
    pub const REJECT: u8 = 5;
    /// Peer is not in transparent mode.
    pub const REJECT_MODE_MISMATCH: u8 = 1;
    /// CONFIRM HMAC did not verify.
    pub const REJECT_CONFIRM_AUTH: u8 = 2;
    pub const CONFIRM_LABEL: &[u8] = b"CONFIRM";
    pub const ACK_LABEL: &[u8] = b"ACK";
    pub const PUBLIC_KEY_LEN: usize = 32;
    /// ECDSA P-256 signature, fixed r||s.
    pub const SIGNATURE_LEN: usize = 64;
    /// HMAC-SHA256 tag on CONFIRM and ACK.
    pub const MAC_LEN: usize = 32;

    #[derive(Debug, Clone, Eq, PartialEq)]
    pub struct Frame {
        pub kind: u8,
        pub session_id: [u8; 16],
        pub generation: u64,
        pub public_key: Vec<u8>,
        /// ACCEPT only: device-key signature over [`transcript`].
        pub signature: Vec<u8>,
    }

    /// The exact bytes the agent signs and the controller verifies.
    pub fn transcript(
        session_id: &[u8; 16],
        generation: u64,
        controller_public_key: &[u8],
        agent_public_key: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + 16 + 8 + 64);
        out.extend_from_slice(b"qfcore-transparent-relay/key-exchange/v1");
        out.extend_from_slice(session_id);
        out.extend_from_slice(&generation.to_be_bytes());
        out.extend_from_slice(controller_public_key);
        out.extend_from_slice(agent_public_key);
        out
    }

    pub fn encode(frame: &Frame) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            4 + 1 + 1 + 16 + 8 + 1 + frame.public_key.len() + 1 + frame.signature.len(),
        );
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.push(frame.kind);
        out.extend_from_slice(&frame.session_id);
        out.extend_from_slice(&frame.generation.to_be_bytes());
        out.push(frame.public_key.len() as u8);
        out.extend_from_slice(&frame.public_key);
        out.push(frame.signature.len() as u8);
        out.extend_from_slice(&frame.signature);
        out
    }

    /// Strict decode: exact lengths, known kind, key/signature
    /// shapes per kind. Anything else is refused, never guessed.
    pub fn decode(bytes: &[u8]) -> Option<Frame> {
        if bytes.len() < 4 + 1 + 1 + 16 + 8 + 1 + 1 || &bytes[..4] != MAGIC || bytes[4] != VERSION {
            return None;
        }
        let kind = bytes[5];
        if !(OFFER..=REJECT).contains(&kind) {
            return None;
        }
        let session_id: [u8; 16] = bytes[6..22].try_into().ok()?;
        let generation = u64::from_be_bytes(bytes[22..30].try_into().ok()?);
        let key_len = bytes[30] as usize;
        let key_end = 31 + key_len;
        if bytes.len() < key_end + 1 {
            return None;
        }
        let public_key = bytes[31..key_end].to_vec();
        let sig_len = bytes[key_end] as usize;
        if bytes.len() != key_end + 1 + sig_len {
            return None;
        }
        let signature = bytes[key_end + 1..].to_vec();
        let shape_ok = match kind {
            OFFER | ACCEPT => key_len == PUBLIC_KEY_LEN,
            REJECT => key_len == 1,
            _ => key_len == 0,
        } && match kind {
            ACCEPT => sig_len == SIGNATURE_LEN,
            CONFIRM | ACK => sig_len == MAC_LEN,
            _ => sig_len == 0,
        };
        if !shape_ok {
            return None;
        }
        if kind == REJECT
            && !matches!(
                public_key.first().copied(),
                Some(REJECT_MODE_MISMATCH | REJECT_CONFIRM_AUTH)
            )
        {
            return None;
        }
        Some(Frame {
            kind,
            session_id,
            generation,
            public_key,
            signature,
        })
    }
}

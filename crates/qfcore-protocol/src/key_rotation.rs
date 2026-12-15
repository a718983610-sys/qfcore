//! Device identity key rotation.
//!
//! The current P-256 device key signs a statement that names the
//! replacement public key. A [`DeviceKeyRing`] accepts that statement
//! once: the new key becomes current, the old key id is retired, and
//! a replay of the same nonce is rejected. Retired keys cannot become
//! current again. This module holds no private key and does not touch
//! the disk; the agent key store stages the new scalar and commits it
//! only after a ring (the server binding) has accepted the statement.
//!
//! The statement is not a frozen `DeviceProofPayloadV1`. Registration
//! and connection proofs keep their purpose bytes. Rotation uses its
//! own domain so a proof cannot be replayed as a rotation or the
//! reverse.

use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::signature::device_kid_from_uncompressed_point;

/// Domain separator. Covered by the signature.
pub const ROTATION_DOMAIN: &str = "qfcore.device-key-rotation.v1";

/// Nonces remembered per device. Hitting the cap refuses another
/// rotation instead of forgetting a nonce (forgetting would reopen
/// a replay). Operator-scale, not a silent eviction.
pub const MAX_ROTATION_NONCES: usize = 64;

/// Retired key ids remembered per device. Same fail-closed cap.
pub const MAX_RETIRED_KIDS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotationError {
    Malformed,
    InvalidPublicKey,
    SameKey,
    SignatureInvalid,
    UnknownDevice,
    KidMismatch,
    RetiredKey,
    NonceReplay,
    NonceLogFull,
    RetiredLogFull,
    AlreadyEnrolled,
}

impl RotationError {
    pub const fn reason(&self) -> &'static str {
        match self {
            RotationError::Malformed => "malformed rotation statement",
            RotationError::InvalidPublicKey => "invalid device public key",
            RotationError::SameKey => "replacement key is the current key",
            RotationError::SignatureInvalid => "rotation signature rejected",
            RotationError::UnknownDevice => "device is not enrolled",
            RotationError::KidMismatch => "rotation key id does not match the enrolled key",
            RotationError::RetiredKey => "retired device key cannot become current",
            RotationError::NonceReplay => "rotation nonce already used",
            RotationError::NonceLogFull => "rotation nonce log is full",
            RotationError::RetiredLogFull => "retired key log is full",
            RotationError::AlreadyEnrolled => "device is already enrolled",
        }
    }
}

impl fmt::Display for RotationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for RotationError {}

/// Signed description of one device-key replacement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationStatement {
    pub device_id: String,
    pub old_kid: [u8; 32],
    pub new_kid: [u8; 32],
    pub new_public: [u8; 65],
    pub nonce: [u8; 16],
}

impl RotationStatement {
    /// Canonical bytes covered by the signature.
    pub fn canonical(&self) -> Vec<u8> {
        format!(
            "{ROTATION_DOMAIN}\ndevice_id={}\nold_kid={}\nnew_kid={}\nnew_public={}\nnonce={}\n",
            self.device_id,
            hex(&self.old_kid),
            hex(&self.new_kid),
            hex(&self.new_public),
            hex(&self.nonce),
        )
        .into_bytes()
    }

    pub fn parse(text: &str) -> Result<Self, RotationError> {
        let mut lines = text.lines().filter(|line| !line.is_empty());
        if lines.next() != Some(ROTATION_DOMAIN) {
            return Err(RotationError::Malformed);
        }
        let mut device_id = None;
        let mut old_kid = None;
        let mut new_kid = None;
        let mut new_public = None;
        let mut nonce = None;
        for line in lines {
            let (key, value) = line.split_once('=').ok_or(RotationError::Malformed)?;
            match key {
                "device_id" => {
                    if device_id.is_some() || !valid_device_id(value) {
                        return Err(RotationError::Malformed);
                    }
                    device_id = Some(value.to_string());
                }
                "old_kid" => old_kid = Some(parse_hex_array::<32>(value)?),
                "new_kid" => new_kid = Some(parse_hex_array::<32>(value)?),
                "new_public" => new_public = Some(parse_hex_array::<65>(value)?),
                "nonce" => nonce = Some(parse_hex_array::<16>(value)?),
                _ => return Err(RotationError::Malformed),
            }
        }
        Ok(Self {
            device_id: device_id.ok_or(RotationError::Malformed)?,
            old_kid: old_kid.ok_or(RotationError::Malformed)?,
            new_kid: new_kid.ok_or(RotationError::Malformed)?,
            new_public: new_public.ok_or(RotationError::Malformed)?,
            nonce: nonce.ok_or(RotationError::Malformed)?,
        })
    }

    /// Sign a replacement of `old` by `new_public` for `device_id`.
    pub fn sign(
        old: &SigningKey,
        new_public: &[u8; 65],
        device_id: &str,
        nonce: [u8; 16],
    ) -> Result<(Self, Vec<u8>), RotationError> {
        if !valid_device_id(device_id) {
            return Err(RotationError::Malformed);
        }
        let old_public = public_bytes(old)?;
        let old_kid = kid_of(&old_public)?;
        let new_kid = kid_of(new_public)?;
        if old_kid == new_kid {
            return Err(RotationError::SameKey);
        }
        let statement = Self {
            device_id: device_id.to_string(),
            old_kid,
            new_kid,
            new_public: *new_public,
            nonce,
        };
        let digest = Sha256::digest(statement.canonical());
        let signature: Signature = old
            .sign_prehash(digest.as_slice())
            .map_err(|_| RotationError::SignatureInvalid)?;
        Ok((statement, signature.to_bytes().to_vec()))
    }
}

fn valid_device_id(device_id: &str) -> bool {
    !device_id.is_empty()
        && device_id.len() <= 128
        && device_id.chars().all(|c| c.is_ascii_graphic() && c != '=')
}

fn public_bytes(key: &SigningKey) -> Result<[u8; 65], RotationError> {
    let bytes = key.verifying_key().to_sec1_bytes();
    if bytes.len() != 65 || bytes.first() != Some(&0x04) {
        return Err(RotationError::InvalidPublicKey);
    }
    let mut out = [0u8; 65];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn kid_of(public: &[u8; 65]) -> Result<[u8; 32], RotationError> {
    device_kid_from_uncompressed_point(public).map_err(|_| RotationError::InvalidPublicKey)
}

/// Public-key binding for enrolled devices.
#[derive(Debug, Clone, Default)]
pub struct DeviceKeyRing {
    devices: BTreeMap<String, Binding>,
}

#[derive(Debug, Clone)]
struct Binding {
    kid: [u8; 32],
    public: [u8; 65],
    retired: BTreeSet<[u8; 32]>,
    nonces: BTreeSet<[u8; 16]>,
}

impl DeviceKeyRing {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind `device_id` to `public` for the first time.
    pub fn enroll(
        &mut self,
        device_id: &str,
        public: &[u8; 65],
    ) -> Result<[u8; 32], RotationError> {
        if !valid_device_id(device_id) {
            return Err(RotationError::Malformed);
        }
        if self.devices.contains_key(device_id) {
            return Err(RotationError::AlreadyEnrolled);
        }
        let kid = kid_of(public)?;
        self.devices.insert(
            device_id.to_string(),
            Binding {
                kid,
                public: *public,
                retired: BTreeSet::new(),
                nonces: BTreeSet::new(),
            },
        );
        Ok(kid)
    }

    /// Restore anti-replay state for an already enrolled device.
    /// The current key must not appear in `retired`. Over-cap
    /// history fails closed instead of dropping the oldest entry.
    pub fn install_history(
        &mut self,
        device_id: &str,
        retired: impl IntoIterator<Item = [u8; 32]>,
        nonces: impl IntoIterator<Item = [u8; 16]>,
    ) -> Result<(), RotationError> {
        let Some(binding) = self.devices.get(device_id) else {
            return Err(RotationError::UnknownDevice);
        };
        let current = binding.kid;
        let mut retired_set = BTreeSet::new();
        for kid in retired {
            if kid == current {
                return Err(RotationError::KidMismatch);
            }
            retired_set.insert(kid);
        }
        if retired_set.len() > MAX_RETIRED_KIDS {
            return Err(RotationError::RetiredLogFull);
        }
        let mut nonce_set = BTreeSet::new();
        for nonce in nonces {
            nonce_set.insert(nonce);
        }
        if nonce_set.len() > MAX_ROTATION_NONCES {
            return Err(RotationError::NonceLogFull);
        }
        let binding = self
            .devices
            .get_mut(device_id)
            .ok_or(RotationError::UnknownDevice)?;
        binding.retired = retired_set;
        binding.nonces = nonce_set;
        Ok(())
    }

    pub fn current_kid(&self, device_id: &str) -> Option<[u8; 32]> {
        self.devices.get(device_id).map(|binding| binding.kid)
    }

    /// True only for the current key. Retired and unknown ids are false.
    pub fn accepts_kid(&self, device_id: &str, kid: &[u8; 32]) -> bool {
        self.devices
            .get(device_id)
            .is_some_and(|binding| binding.kid == *kid)
    }

    /// Accept one rotation. On failure the binding is unchanged.
    pub fn rotate(
        &mut self,
        statement: &RotationStatement,
        signature: &[u8],
    ) -> Result<[u8; 32], RotationError> {
        let binding = self
            .devices
            .get(&statement.device_id)
            .ok_or(RotationError::UnknownDevice)?;
        // Nonce is one-time for the device even after the key has
        // moved, so a replay of an already accepted statement is
        // NonceReplay rather than a stale-key mismatch.
        if binding.nonces.contains(&statement.nonce) {
            return Err(RotationError::NonceReplay);
        }
        if statement.old_kid != binding.kid {
            return Err(RotationError::KidMismatch);
        }
        if binding.retired.contains(&statement.new_kid) {
            return Err(RotationError::RetiredKey);
        }
        if binding.nonces.len() >= MAX_ROTATION_NONCES {
            return Err(RotationError::NonceLogFull);
        }
        if binding.retired.len() >= MAX_RETIRED_KIDS {
            return Err(RotationError::RetiredLogFull);
        }
        let parsed_kid = kid_of(&statement.new_public)?;
        if parsed_kid != statement.new_kid || statement.new_kid == statement.old_kid {
            return Err(RotationError::KidMismatch);
        }
        verify_signature(&binding.public, statement, signature)?;
        let binding = self
            .devices
            .get_mut(&statement.device_id)
            .ok_or(RotationError::UnknownDevice)?;
        binding.retired.insert(binding.kid);
        binding.nonces.insert(statement.nonce);
        binding.kid = statement.new_kid;
        binding.public = statement.new_public;
        Ok(statement.new_kid)
    }
}

fn verify_signature(
    old_public: &[u8; 65],
    statement: &RotationStatement,
    signature: &[u8],
) -> Result<(), RotationError> {
    let verifying =
        VerifyingKey::from_sec1_bytes(old_public).map_err(|_| RotationError::InvalidPublicKey)?;
    let signature =
        Signature::from_slice(signature).map_err(|_| RotationError::SignatureInvalid)?;
    let digest = Sha256::digest(statement.canonical());
    verifying
        .verify_prehash(&digest, &signature)
        .map_err(|_| RotationError::SignatureInvalid)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn parse_hex_array<const N: usize>(text: &str) -> Result<[u8; N], RotationError> {
    if text.len() != N * 2 {
        return Err(RotationError::Malformed);
    }
    let mut out = [0u8; N];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .map_err(|_| RotationError::Malformed)?;
    }
    Ok(out)
}

/// SEC1 public key of a signing key.
pub fn signing_public(key: &SigningKey) -> Result<[u8; 65], RotationError> {
    public_bytes(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_from_seed(seed: u8) -> SigningKey {
        let mut scalar = [0x11u8; 32];
        scalar[31] = seed;
        SigningKey::from_bytes(&scalar.into()).expect("test scalar")
    }

    #[test]
    fn rotate_once_then_reject_replay_retired_and_tamper() {
        let old = key_from_seed(1);
        let new = key_from_seed(2);
        let old_public = signing_public(&old).unwrap();
        let new_public = signing_public(&new).unwrap();
        let mut ring = DeviceKeyRing::new();
        let old_kid = ring.enroll("dev-1", &old_public).unwrap();
        let (statement, signature) =
            RotationStatement::sign(&old, &new_public, "dev-1", [7u8; 16]).unwrap();
        assert_eq!(statement.old_kid, old_kid);
        let text = String::from_utf8(statement.canonical()).unwrap();
        assert_eq!(RotationStatement::parse(&text).unwrap(), statement);

        let new_kid = ring.rotate(&statement, &signature).unwrap();
        assert!(ring.accepts_kid("dev-1", &new_kid));
        assert!(!ring.accepts_kid("dev-1", &old_kid));
        assert!(matches!(
            ring.rotate(&statement, &signature),
            Err(RotationError::NonceReplay)
        ));

        let third = key_from_seed(3);
        let third_public = signing_public(&third).unwrap();
        let (back, back_sig) =
            RotationStatement::sign(&new, &old_public, "dev-1", [8u8; 16]).unwrap();
        assert!(matches!(
            ring.rotate(&back, &back_sig),
            Err(RotationError::RetiredKey)
        ));
        assert_eq!(ring.current_kid("dev-1"), Some(new_kid));

        let (next, mut next_sig) =
            RotationStatement::sign(&new, &third_public, "dev-1", [9u8; 16]).unwrap();
        next_sig[0] ^= 0xff;
        assert!(matches!(
            ring.rotate(&next, &next_sig),
            Err(RotationError::SignatureInvalid)
        ));
        assert_eq!(ring.current_kid("dev-1"), Some(new_kid));
        let (_, good_sig) =
            RotationStatement::sign(&new, &third_public, "dev-1", [9u8; 16]).unwrap();
        ring.rotate(&next, &good_sig).unwrap();
        assert!(ring.accepts_kid("dev-1", &kid_of(&third_public).unwrap()));
    }

    #[test]
    fn unknown_device_and_same_key_fail_closed() {
        let key = key_from_seed(4);
        let public = signing_public(&key).unwrap();
        assert!(matches!(
            RotationStatement::sign(&key, &public, "dev-x", [1u8; 16]),
            Err(RotationError::SameKey)
        ));
        let other = signing_public(&key_from_seed(5)).unwrap();
        let (statement, signature) =
            RotationStatement::sign(&key, &other, "dev-x", [1u8; 16]).unwrap();
        let mut ring = DeviceKeyRing::new();
        assert!(matches!(
            ring.rotate(&statement, &signature),
            Err(RotationError::UnknownDevice)
        ));
        assert!(RotationStatement::parse("not-a-statement\n").is_err());
    }

    #[test]
    fn install_history_restores_replay_and_rejects_over_cap() {
        let old = key_from_seed(1);
        let new_public = signing_public(&key_from_seed(2)).unwrap();
        let mut ring = DeviceKeyRing::new();
        let kid = ring
            .enroll("dev-1", &signing_public(&old).unwrap())
            .unwrap();
        assert!(matches!(
            ring.install_history("missing", [kid], [[1u8; 16]]),
            Err(RotationError::UnknownDevice)
        ));
        assert!(matches!(
            ring.install_history("dev-1", [kid], std::iter::empty()),
            Err(RotationError::KidMismatch)
        ));
        assert_eq!(ring.current_kid("dev-1"), Some(kid));

        let retired_over: Vec<[u8; 32]> = (0..=MAX_RETIRED_KIDS)
            .map(|i| {
                let mut kid = [0u8; 32];
                kid[0] = (i % 256) as u8;
                kid[1] = (i / 256) as u8;
                kid
            })
            .collect();
        assert!(matches!(
            ring.install_history("dev-1", retired_over, [[9u8; 16]]),
            Err(RotationError::RetiredLogFull)
        ));
        let nonces_over: Vec<[u8; 16]> = (0..=MAX_ROTATION_NONCES)
            .map(|i| {
                let mut nonce = [0u8; 16];
                nonce[0] = (i % 256) as u8;
                nonce[1] = (i / 256) as u8;
                nonce
            })
            .collect();
        assert!(matches!(
            ring.install_history("dev-1", [[3u8; 32]], nonces_over),
            Err(RotationError::NonceLogFull)
        ));
        assert_eq!(ring.current_kid("dev-1"), Some(kid));

        ring.install_history("dev-1", [[4u8; 32]], [[9u8; 16]])
            .unwrap();
        let (replay, replay_sig) =
            RotationStatement::sign(&old, &new_public, "dev-1", [9u8; 16]).unwrap();
        assert!(matches!(
            ring.rotate(&replay, &replay_sig),
            Err(RotationError::NonceReplay)
        ));
        let (next, next_sig) =
            RotationStatement::sign(&old, &new_public, "dev-1", [2u8; 16]).unwrap();
        ring.rotate(&next, &next_sig).unwrap();
        assert_eq!(ring.current_kid("dev-1"), Some(next.new_kid));
    }
}

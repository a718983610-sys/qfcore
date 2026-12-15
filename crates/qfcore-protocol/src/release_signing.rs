//! Ed25519 release-signing toolchain (production-trust decision,
//! 2026-12-15): key generation, public-key provisioning manifest,
//! signing, and rotation-aware verification.
//!
//! Decision (registered in `docs/PRODUCTION-TRUST.md`): releases
//! are authorized by an **Ed25519 release key** whose private half
//! lives only in the operator's signing environment — never in
//! this repository, never in a release bundle, never on the online
//! server. What ships is the **public-key provisioning manifest**
//! ([`ReleaseKeyProvisioning`]): a canonical, digestible list of
//! `{key_id, public_key, status}` entries that verifiers consume
//! through [`crate::release::Ed25519ReleaseVerifier::production`].
//!
//! Rotation is a status dance, not a flag day:
//!
//! 1. generate the next key offline, publish a provisioning
//!    manifest with `current=active`, `next=next`;
//! 2. start signing with the next key — verifiers accept both
//!    `active` and `next` ([`ReleaseKeyProvisioning::verify_any`]
//!    reports which key matched);
//! 3. publish `next=active`, `current=retired` — retired keys are
//!    refused even if the signature is cryptographically valid.
//!
//! Hard rules enforced here:
//!
//! - the fixed in-tree test key can never be imported or generated
//!   as a production signing key, and its public key can never
//!   enter a provisioning manifest;
//! - `key_id` is derived from the public key
//!   (`qfcore-release-<sha256(pubkey)[..8] hex>`), so an entry
//!   whose id does not match its key is malformed, not a rename;
//! - provisioning text is canonical: unknown, duplicate, missing,
//!   or out-of-order fields are rejected, and the manifest digest
//!   covers the exact canonical bytes;
//! - at most [`MAX_PROVISIONED_KEYS`] entries, at most one `next`,
//!   and at least one `active` — a manifest that would brick
//!   verification (or silently widen trust) is refused.

use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt;

use crate::nonce::fill_os_random;
use crate::release::{
    sign_release_manifest, BuildManifest, Ed25519ReleaseVerifier, ReleaseError, ReleaseVerifier,
};
use crate::update::{test_update_signing_key, TEST_UPDATE_SEED};

/// Canonical provisioning-manifest schema.
pub const RELEASE_KEY_PROVISIONING_SCHEMA: &str = "qfcore.release-key-provisioning.v1";
/// Private-key file schema (operator custody only; never committed).
pub const RELEASE_PRIVATE_KEY_SCHEMA: &str = "qfcore.release-private-key.v1";
/// Upper bound on provisioned keys (active + next + retired history).
pub const MAX_PROVISIONED_KEYS: usize = 8;

/// Lifecycle status of a provisioned release key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseKeyStatus {
    /// Currently signing; signatures accepted.
    Active,
    /// Published ahead of rotation; signatures accepted.
    Next,
    /// Retired after rotation; signatures refused.
    Retired,
}

impl ReleaseKeyStatus {
    fn as_str(self) -> &'static str {
        match self {
            ReleaseKeyStatus::Active => "active",
            ReleaseKeyStatus::Next => "next",
            ReleaseKeyStatus::Retired => "retired",
        }
    }

    fn parse(text: &str) -> Result<Self, ReleaseSigningError> {
        match text {
            "active" => Ok(ReleaseKeyStatus::Active),
            "next" => Ok(ReleaseKeyStatus::Next),
            "retired" => Ok(ReleaseKeyStatus::Retired),
            _ => Err(ReleaseSigningError::Malformed("unknown key status")),
        }
    }

    fn accepts_signatures(self) -> bool {
        matches!(self, ReleaseKeyStatus::Active | ReleaseKeyStatus::Next)
    }
}

/// Derive the canonical key id for a public key. The id is a
/// fingerprint, not a label: it cannot be chosen independently.
pub fn release_key_id(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key);
    format!("qfcore-release-{}", hex(&digest[..8]))
}

/// A production release signing key. Construct only via
/// [`ReleaseSigningKey::generate`] (OS CSPRNG) or
/// [`ReleaseSigningKey::from_seed`] (operator custody import);
/// both refuse the in-tree test key.
pub struct ReleaseSigningKey {
    key: SigningKey,
}

impl fmt::Debug for ReleaseSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print seed material.
        f.debug_struct("ReleaseSigningKey")
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

impl ReleaseSigningKey {
    /// Generate a fresh key from the OS CSPRNG. Fails closed when
    /// no CSPRNG is available.
    pub fn generate() -> Result<Self, ReleaseSigningError> {
        let mut seed = [0u8; 32];
        fill_os_random(&mut seed).map_err(|_| ReleaseSigningError::RandomUnavailable)?;
        Self::from_seed(seed)
    }

    /// Import a seed from operator custody. The fixed test seed
    /// (and therefore the test public key) is refused.
    pub fn from_seed(seed: [u8; 32]) -> Result<Self, ReleaseSigningError> {
        if seed == TEST_UPDATE_SEED {
            return Err(ReleaseSigningError::TestKeyRefused);
        }
        let key = SigningKey::from_bytes(&seed);
        if key.verifying_key() == test_update_signing_key().verifying_key() {
            return Err(ReleaseSigningError::TestKeyRefused);
        }
        Ok(Self { key })
    }

    /// Canonical key id (fingerprint of the public key).
    pub fn key_id(&self) -> String {
        release_key_id(&self.public_key_bytes())
    }

    /// Public key bytes — the only half that may be published.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Seed bytes for operator-custody export. This is the secret:
    /// store it outside any repository, with restrictive
    /// permissions. The CLI enforces both by default.
    pub fn seed_bytes(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    /// Sign a release manifest (domain-separated canonical bytes,
    /// see [`crate::release::sign_release_manifest`]).
    pub fn sign_manifest(&self, manifest: &BuildManifest) -> Result<Vec<u8>, ReleaseSigningError> {
        sign_release_manifest(&self.key, manifest).map_err(ReleaseSigningError::Release)
    }

    /// Provisioning entry for this key at the given status.
    pub fn provisioning_entry(&self, status: ReleaseKeyStatus) -> ProvisionedKey {
        ProvisionedKey {
            key_id: self.key_id(),
            public_key: self.public_key_bytes(),
            status,
        }
    }

    /// Canonical private-key file text for operator custody. The
    /// header states the custody rule in the file itself.
    pub fn render_private_key_file(&self) -> String {
        format!(
            "# QFRemote release PRIVATE key - operator custody only.\n\
             # Never commit this file, never ship it in a release bundle,\n\
             # never copy it to the online server.\n\
             schema = {RELEASE_PRIVATE_KEY_SCHEMA}\n\
             key_id = {}\n\
             seed_hex = {}\n",
            self.key_id(),
            hex(&self.seed_bytes())
        )
    }

    /// Parse a private-key file produced by
    /// [`Self::render_private_key_file`]. Strict: unknown,
    /// duplicate, or missing fields, a key-id mismatch, or the
    /// test key are all refused.
    pub fn parse_private_key_file(text: &str) -> Result<Self, ReleaseSigningError> {
        let fields = parse_fields(text)?;
        expect_exact_fields(&fields, &["schema", "key_id", "seed_hex"])?;
        if field(&fields, "schema") != RELEASE_PRIVATE_KEY_SCHEMA {
            return Err(ReleaseSigningError::Malformed(
                "private key schema mismatch",
            ));
        }
        let seed = parse_hex_32(field(&fields, "seed_hex"))?;
        let key = Self::from_seed(seed)?;
        if field(&fields, "key_id") != key.key_id() {
            return Err(ReleaseSigningError::Malformed(
                "private key id does not match the seed",
            ));
        }
        Ok(key)
    }
}

/// One public-key entry in the provisioning manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedKey {
    pub key_id: String,
    pub public_key: [u8; 32],
    pub status: ReleaseKeyStatus,
}

impl ProvisionedKey {
    /// Build an entry, deriving the id from the key. The test
    /// public key is refused.
    pub fn new(
        public_key: [u8; 32],
        status: ReleaseKeyStatus,
    ) -> Result<Self, ReleaseSigningError> {
        if public_key == test_update_signing_key().verifying_key().to_bytes() {
            return Err(ReleaseSigningError::TestKeyRefused);
        }
        // Reject non-canonical / weak public keys at provisioning
        // time, not at first verification.
        VerifyingKey::from_bytes(&public_key)
            .map_err(|_| ReleaseSigningError::Malformed("public key is not a valid Ed25519 key"))?;
        Ok(Self {
            key_id: release_key_id(&public_key),
            public_key,
            status,
        })
    }
}

/// The public-key provisioning manifest: the complete set of
/// release keys a verifier trusts, with rotation status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseKeyProvisioning {
    entries: Vec<ProvisionedKey>,
}

impl ReleaseKeyProvisioning {
    /// Build from entries, enforcing the rotation invariants:
    /// 1..=[`MAX_PROVISIONED_KEYS`] entries, unique keys, at least
    /// one `active`, at most one `next`, no test key.
    pub fn new(entries: Vec<ProvisionedKey>) -> Result<Self, ReleaseSigningError> {
        if entries.is_empty() || entries.len() > MAX_PROVISIONED_KEYS {
            return Err(ReleaseSigningError::Malformed(
                "provisioning must hold 1..=8 keys",
            ));
        }
        let mut active = 0;
        let mut next = 0;
        for (index, entry) in entries.iter().enumerate() {
            // Re-derive: an entry built by hand must still obey the
            // id fingerprint and test-key rules.
            let checked = ProvisionedKey::new(entry.public_key, entry.status)?;
            if checked.key_id != entry.key_id {
                return Err(ReleaseSigningError::Malformed(
                    "provisioned key id does not match its public key",
                ));
            }
            if entries[..index]
                .iter()
                .any(|prior| prior.public_key == entry.public_key)
            {
                return Err(ReleaseSigningError::Malformed("duplicate provisioned key"));
            }
            match entry.status {
                ReleaseKeyStatus::Active => active += 1,
                ReleaseKeyStatus::Next => next += 1,
                ReleaseKeyStatus::Retired => {}
            }
        }
        if active == 0 {
            return Err(ReleaseSigningError::Malformed(
                "provisioning needs at least one active key",
            ));
        }
        if next > 1 {
            return Err(ReleaseSigningError::Malformed(
                "provisioning allows at most one next key",
            ));
        }
        Ok(Self { entries })
    }

    /// Entries in canonical (key-id sorted) order.
    pub fn entries(&self) -> &[ProvisionedKey] {
        &self.entries
    }

    /// Canonical text form. Entries are sorted by key id so the
    /// same trust set always renders (and digests) identically.
    pub fn render(&self) -> String {
        let mut sorted: Vec<&ProvisionedKey> = self.entries.iter().collect();
        sorted.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        let mut out = format!(
            "# QFRemote release public-key provisioning (public material only)\n\
             schema = {RELEASE_KEY_PROVISIONING_SCHEMA}\n"
        );
        for entry in sorted {
            out.push_str(&format!(
                "key = {} {} {}\n",
                entry.key_id,
                hex(&entry.public_key),
                entry.status.as_str()
            ));
        }
        out
    }

    /// SHA-256 of the canonical text: the fingerprint operators
    /// compare out-of-band before trusting a provisioning update.
    pub fn digest(&self) -> String {
        hex(&Sha256::digest(self.render().as_bytes()))
    }

    /// Parse canonical provisioning text. Strict like the private
    /// key file; entry order in the file must already be canonical
    /// (key-id sorted) so non-canonical text is never accepted as
    /// a signed identity.
    pub fn parse(text: &str) -> Result<Self, ReleaseSigningError> {
        let mut schema_seen = false;
        let mut entries = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (name, value) = line
                .split_once('=')
                .ok_or(ReleaseSigningError::Malformed("provisioning line has no ="))?;
            match (name.trim(), value.trim()) {
                ("schema", value) => {
                    if schema_seen || value != RELEASE_KEY_PROVISIONING_SCHEMA {
                        return Err(ReleaseSigningError::Malformed(
                            "provisioning schema mismatch",
                        ));
                    }
                    schema_seen = true;
                }
                ("key", value) => {
                    let parts: Vec<&str> = value.split_whitespace().collect();
                    if parts.len() != 3 {
                        return Err(ReleaseSigningError::Malformed(
                            "key entry must be: key = <key_id> <public_key_hex> <status>",
                        ));
                    }
                    let public_key = parse_hex_32(parts[1])?;
                    let entry =
                        ProvisionedKey::new(public_key, ReleaseKeyStatus::parse(parts[2])?)?;
                    if entry.key_id != parts[0] {
                        return Err(ReleaseSigningError::Malformed(
                            "provisioned key id does not match its public key",
                        ));
                    }
                    entries.push(entry);
                }
                _ => return Err(ReleaseSigningError::Malformed("unknown provisioning field")),
            }
        }
        if !schema_seen {
            return Err(ReleaseSigningError::Malformed(
                "provisioning schema missing",
            ));
        }
        let provisioning = Self::new(entries)?;
        // Header comment wording may differ; compare the canonical
        // body (non-comment lines) instead of the raw file.
        if canonical_body(&provisioning.render()) != canonical_body(text) {
            return Err(ReleaseSigningError::Malformed(
                "provisioning text is not in canonical form",
            ));
        }
        Ok(provisioning)
    }

    /// Production verifier for one provisioned key id, regardless
    /// of status (status policy lives in [`Self::verify_any`]).
    pub fn verifier_for(
        &self,
        key_id: &str,
    ) -> Result<Ed25519ReleaseVerifier, ReleaseSigningError> {
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.key_id == key_id)
            .ok_or(ReleaseSigningError::UnknownKeyId)?;
        let key = VerifyingKey::from_bytes(&entry.public_key)
            .map_err(|_| ReleaseSigningError::Malformed("public key is not a valid Ed25519 key"))?;
        Ok(Ed25519ReleaseVerifier::production(
            key,
            entry.key_id.clone(),
        ))
    }

    /// Verify a manifest signature against every key whose status
    /// accepts signatures (`active` + `next`). Returns the matched
    /// key id so rotation state is observable. A signature by a
    /// retired key is refused with its own error, distinct from a
    /// merely invalid signature.
    pub fn verify_any(
        &self,
        manifest: &BuildManifest,
        signature: &[u8],
    ) -> Result<String, ReleaseSigningError> {
        let mut retired_match = false;
        for entry in &self.entries {
            let verifier = self.verifier_for(&entry.key_id)?;
            if verifier.verify_signature(manifest, signature).is_ok() {
                if entry.status.accepts_signatures() {
                    return Ok(entry.key_id.clone());
                }
                retired_match = true;
            }
        }
        if retired_match {
            Err(ReleaseSigningError::RetiredKey)
        } else {
            Err(ReleaseSigningError::Release(ReleaseError::SignatureInvalid))
        }
    }
}

/// Release-signing toolchain errors. All fail closed.
#[derive(Debug)]
pub enum ReleaseSigningError {
    /// The in-tree test key was offered as a production key.
    TestKeyRefused,
    /// OS CSPRNG unavailable for key generation.
    RandomUnavailable,
    /// Malformed key/provisioning material.
    Malformed(&'static str),
    /// Key id not present in the provisioning manifest.
    UnknownKeyId,
    /// Signature is valid but the signing key is retired.
    RetiredKey,
    /// Underlying release-manifest error.
    Release(ReleaseError),
}

impl fmt::Display for ReleaseSigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReleaseSigningError::TestKeyRefused => {
                write!(
                    f,
                    "the in-tree test key must never authorize a production release"
                )
            }
            ReleaseSigningError::RandomUnavailable => {
                write!(f, "OS CSPRNG unavailable; refusing to generate a key")
            }
            ReleaseSigningError::Malformed(what) => write!(f, "malformed signing material: {what}"),
            ReleaseSigningError::UnknownKeyId => write!(f, "key id is not provisioned"),
            ReleaseSigningError::RetiredKey => {
                write!(f, "signature was made by a retired release key")
            }
            ReleaseSigningError::Release(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ReleaseSigningError {}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn parse_hex_32(text: &str) -> Result<[u8; 32], ReleaseSigningError> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(ReleaseSigningError::Malformed("expected 64 hex characters"));
    }
    let mut out = [0u8; 32];
    for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_value(pair[0])?;
        let lo = hex_value(pair[1])?;
        out[index] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_value(byte: u8) -> Result<u8, ReleaseSigningError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ReleaseSigningError::Malformed("value is not hex")),
    }
}

fn parse_fields(text: &str) -> Result<Vec<(String, String)>, ReleaseSigningError> {
    let mut fields = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once('=')
            .ok_or(ReleaseSigningError::Malformed("field line has no ="))?;
        let name = name.trim().to_owned();
        if fields.iter().any(|(prior, _)| *prior == name) {
            return Err(ReleaseSigningError::Malformed("duplicate field"));
        }
        fields.push((name, value.trim().to_owned()));
    }
    Ok(fields)
}

fn expect_exact_fields(
    fields: &[(String, String)],
    expected: &[&str],
) -> Result<(), ReleaseSigningError> {
    if fields.len() != expected.len()
        || fields
            .iter()
            .zip(expected)
            .any(|((name, _), wanted)| name != wanted)
    {
        return Err(ReleaseSigningError::Malformed(
            "fields are missing, unknown, or out of canonical order",
        ));
    }
    Ok(())
}

fn field<'a>(fields: &'a [(String, String)], name: &str) -> &'a str {
    fields
        .iter()
        .find(|(prior, _)| prior == name)
        .map(|(_, value)| value.as_str())
        .unwrap_or_default()
}

/// Non-comment lines of a provisioning text, for canonical-form
/// comparison that tolerates operator header comments.
fn canonical_body(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::{
        verify_release_bundle, ExpectedSource, ReleaseArtifact, ReleasePolicy, TestResults,
    };

    fn manifest() -> BuildManifest {
        BuildManifest {
            version: crate::update::Version::parse("3.1.0").expect("version"),
            commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            tree: "89abcdef0123456789abcdef0123456789abcdef".to_owned(),
            rustc: "1.100.0".to_owned(),
            cargo: "1.100.0".to_owned(),
            protoc: "30.2".to_owned(),
            features: Vec::new(),
            platform: "linux".to_owned(),
            target: "x86_64-unknown-linux-gnu".to_owned(),
            profile: "release".to_owned(),
            tests: TestResults {
                passed: 700,
                failed: 0,
                ignored: 0,
                not_run: 0,
            },
            artifacts: vec![ReleaseArtifact {
                name: "qfcore-agent".to_owned(),
                size: 4,
                sha256: hex(&Sha256::digest(b"bin!")),
            }],
        }
    }

    #[test]
    fn generate_sign_verify_production_bundle() {
        let key = ReleaseSigningKey::generate().expect("keygen");
        let other = ReleaseSigningKey::generate().expect("keygen 2");
        assert_ne!(key.key_id(), other.key_id());
        assert!(key.key_id().starts_with("qfcore-release-"));

        let manifest = manifest();
        let signature = key.sign_manifest(&manifest).expect("sign");
        let provisioning =
            ReleaseKeyProvisioning::new(vec![key.provisioning_entry(ReleaseKeyStatus::Active)])
                .expect("provisioning");
        assert_eq!(
            provisioning
                .verify_any(&manifest, &signature)
                .expect("verify"),
            key.key_id()
        );
        // Full production bundle verification through the provisioned key.
        let verifier = provisioning.verifier_for(&key.key_id()).expect("verifier");
        let verified = verify_release_bundle(
            &manifest,
            &signature,
            "qfcore-agent",
            b"bin!",
            &verifier,
            ReleasePolicy::Production,
            &ExpectedSource::default(),
        )
        .expect("production bundle verifies");
        assert_eq!(verified.key_id, key.key_id());
        // Tampered manifest no longer verifies.
        let mut tampered = manifest.clone();
        tampered.version = crate::update::Version::parse("3.1.1").expect("version");
        assert!(provisioning.verify_any(&tampered, &signature).is_err());
    }

    #[test]
    fn test_key_refused_everywhere() {
        assert!(matches!(
            ReleaseSigningKey::from_seed(TEST_UPDATE_SEED),
            Err(ReleaseSigningError::TestKeyRefused)
        ));
        assert!(matches!(
            ProvisionedKey::new(
                test_update_signing_key().verifying_key().to_bytes(),
                ReleaseKeyStatus::Active
            ),
            Err(ReleaseSigningError::TestKeyRefused)
        ));
        let forged = format!(
            "schema = {RELEASE_PRIVATE_KEY_SCHEMA}\nkey_id = qfcore-release-0000000000000000\nseed_hex = {}\n",
            hex(&TEST_UPDATE_SEED)
        );
        assert!(ReleaseSigningKey::parse_private_key_file(&forged).is_err());
    }

    #[test]
    fn private_key_file_round_trip_and_tamper_refused() {
        let key = ReleaseSigningKey::generate().expect("keygen");
        let text = key.render_private_key_file();
        let loaded = ReleaseSigningKey::parse_private_key_file(&text).expect("parse");
        assert_eq!(loaded.key_id(), key.key_id());
        assert_eq!(loaded.seed_bytes(), key.seed_bytes());
        // Unknown field, duplicate field, wrong id: all refused.
        assert!(ReleaseSigningKey::parse_private_key_file(&format!("{text}extra = 1\n")).is_err());
        assert!(ReleaseSigningKey::parse_private_key_file(
            &text.replace(&key.key_id(), "qfcore-release-0000000000000000")
        )
        .is_err());
    }

    #[test]
    fn provisioning_render_parse_digest_and_rotation() {
        let current = ReleaseSigningKey::generate().expect("current");
        let next = ReleaseSigningKey::generate().expect("next");
        let manifest = manifest();
        let sig_current = current.sign_manifest(&manifest).expect("sign current");
        let sig_next = next.sign_manifest(&manifest).expect("sign next");

        // Overlap: both accepted, matched id reported.
        let overlap = ReleaseKeyProvisioning::new(vec![
            current.provisioning_entry(ReleaseKeyStatus::Active),
            next.provisioning_entry(ReleaseKeyStatus::Next),
        ])
        .expect("overlap provisioning");
        assert_eq!(
            overlap
                .verify_any(&manifest, &sig_current)
                .expect("current ok"),
            current.key_id()
        );
        assert_eq!(
            overlap.verify_any(&manifest, &sig_next).expect("next ok"),
            next.key_id()
        );
        let parsed = ReleaseKeyProvisioning::parse(&overlap.render()).expect("parse");
        assert_eq!(parsed.digest(), overlap.digest());
        assert_eq!(parsed.entries().len(), 2);

        // After rotation the old key is retired and refused by name.
        let rotated = ReleaseKeyProvisioning::new(vec![
            current.provisioning_entry(ReleaseKeyStatus::Retired),
            next.provisioning_entry(ReleaseKeyStatus::Active),
        ])
        .expect("rotated provisioning");
        assert!(matches!(
            rotated.verify_any(&manifest, &sig_current),
            Err(ReleaseSigningError::RetiredKey)
        ));
        assert_eq!(
            rotated.verify_any(&manifest, &sig_next).expect("next ok"),
            next.key_id()
        );
        assert_ne!(rotated.digest(), overlap.digest());
    }

    #[test]
    fn provisioning_invariants_enforced() {
        let a = ReleaseSigningKey::generate().expect("a");
        let b = ReleaseSigningKey::generate().expect("b");
        let c = ReleaseSigningKey::generate().expect("c");
        // No active key.
        assert!(
            ReleaseKeyProvisioning::new(vec![a.provisioning_entry(ReleaseKeyStatus::Next)])
                .is_err()
        );
        // Two next keys.
        assert!(ReleaseKeyProvisioning::new(vec![
            a.provisioning_entry(ReleaseKeyStatus::Active),
            b.provisioning_entry(ReleaseKeyStatus::Next),
            c.provisioning_entry(ReleaseKeyStatus::Next),
        ])
        .is_err());
        // Duplicate key.
        assert!(ReleaseKeyProvisioning::new(vec![
            a.provisioning_entry(ReleaseKeyStatus::Active),
            a.provisioning_entry(ReleaseKeyStatus::Retired),
        ])
        .is_err());
        // Hand-forged id.
        let mut forged = a.provisioning_entry(ReleaseKeyStatus::Active);
        forged.key_id = "qfcore-release-0000000000000000".to_owned();
        assert!(ReleaseKeyProvisioning::new(vec![forged]).is_err());
        // Non-canonical text (entries out of key-id order) refused
        // when the two ids actually sort the other way.
        let provisioning = ReleaseKeyProvisioning::new(vec![
            a.provisioning_entry(ReleaseKeyStatus::Active),
            b.provisioning_entry(ReleaseKeyStatus::Next),
        ])
        .expect("provisioning");
        let rendered = provisioning.render();
        let mut lines: Vec<&str> = rendered.lines().collect();
        let key_lines: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.starts_with("key ="))
            .map(|(index, _)| index)
            .collect();
        lines.swap(key_lines[0], key_lines[1]);
        let shuffled = format!("{}\n", lines.join("\n"));
        if shuffled != rendered {
            assert!(ReleaseKeyProvisioning::parse(&shuffled).is_err());
        }
        // Unknown status / unknown field refused.
        assert!(ReleaseKeyProvisioning::parse(&rendered.replace("active", "enabled")).is_err());
        assert!(ReleaseKeyProvisioning::parse(&format!("{rendered}extra = 1\n")).is_err());
    }
}

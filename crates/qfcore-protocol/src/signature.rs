//! Canonical authorization payload + COSE_Sign1 / Ed25519 test vectors
//! (QFCORE-ADR-009 §五, PROTOCOL-v1 §13, ADR-003 §2.8–§2.9).
//!
//! COSE layer: the mature `coset` crate (RFC 9052 `COSE_Sign1`
//! structure, detached payload). The Ed25519 primitive comes from the
//! mature `ed25519-dalek` crate. Nothing here hand-rolls a signature
//! algorithm: `coset` builds the RFC 9052 `Sig_structure`, `ed25519-dalek`
//! signs / verifies it.
//!
//! Library check (2026-11-21, evidence in the stage-2 report):
//! `coset` 0.4.2 (latest at the time) defines
//! `iana::Algorithm::Ed25519 = -19` (RFC 9864) and marks the old
//! `EdDSA = -8` as deprecated, so the design target alg -19 is directly
//! supported — no substitution was needed. `coset` exposes no signing
//! primitive of its own; the caller supplies the signer / verifier, which
//! is `ed25519-dalek` here.
//!
//! The signing key used by the vectors is derived from a FIXED TEST SEED.
//! It is a test vector only, never a production key, and must never be
//! used to authorize a real session.

use crate::authorization::Capability;
use coset::{
    iana, CborSerializable, CoseSign1, CoseSign1Builder, RegisteredLabelWithPrivate,
    TaggedCborSerializable,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use p256::ecdsa::{
    signature::hazmat::{PrehashSigner, PrehashVerifier},
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use sha2::{Digest, Sha256};

/// Fixed protocol domain for session authorization (ADR-003 §2.9).
pub const AUTHORIZATION_DOMAIN: &str = "qfcore.authorization.v1";
/// Fixed purpose domain: prevents a device-registration signature from
/// being reinterpreted as a session-authorization signature.
pub const AUTHORIZATION_PURPOSE: &str = "session-authorization";
/// COSE algorithm identifier for Ed25519 (RFC 9864, fully specified).
pub const COSE_ALG_ED25519: i64 = -19;
/// Deprecated polymorphic EdDSA identifier; never a new-protocol default.
pub const COSE_ALG_EDDSA_DEPRECATED: i64 = -8;

/// External additional authenticated data for the COSE_Sign1 structures:
/// fixed empty, on both the signing and the verifying side.
pub const COSE_EXTERNAL_AAD: &[u8] = &[];

/// Why a canonical payload could not be encoded, or a signature could
/// not be verified.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum SignatureError {
    /// The capability list contained a duplicate.
    DuplicateCapability,
    /// The capability list contained `automation.execute` (v1 forbidden).
    ForbiddenCapability,
    /// The capability list was empty (a required field is missing).
    EmptyCapabilities,
    /// The payload carries an unrecognized security field.
    UnknownSecurityField,
    /// The COSE_Sign1 bytes do not parse as a COSE_Sign1 structure.
    InvalidCoseStructure,
    /// The structure carries an inline payload instead of a detached one.
    PayloadNotDetached,
    /// The protected header algorithm is not Ed25519 / alg -19.
    WrongAlgorithm,
    /// The protected header `kid` does not match the payload's `kid`.
    WrongKeyId,
    /// The Ed25519 signature does not verify (or is malformed).
    InvalidSignature,
}

impl SignatureError {
    /// Stable machine-readable reason string.
    pub const fn reason(self) -> &'static str {
        match self {
            SignatureError::DuplicateCapability => "DUPLICATE_CAPABILITY",
            SignatureError::ForbiddenCapability => "AUTOMATION_EXECUTE_FORBIDDEN",
            SignatureError::EmptyCapabilities => "EMPTY_CAPABILITIES",
            SignatureError::UnknownSecurityField => "UNKNOWN_SECURITY_FIELD",
            SignatureError::InvalidCoseStructure => "INVALID_COSE_STRUCTURE",
            SignatureError::PayloadNotDetached => "PAYLOAD_NOT_DETACHED",
            SignatureError::WrongAlgorithm => "WRONG_ALGORITHM",
            SignatureError::WrongKeyId => "WRONG_KEY_ID",
            SignatureError::InvalidSignature => "INVALID_SIGNATURE",
        }
    }
}

/// The independent canonical signature input (ADR-003 §2.9).
///
/// This is NOT the Protobuf `Authorization` message: the signature input
/// is produced by the fixed business encoding below, never by signing
/// raw Protobuf bytes. Field order is frozen; see `encode_canonical`.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AuthorizationPayloadV1 {
    /// Issuer (coordination service identity), UTF-8, length-prefixed.
    pub issuer: String,
    /// Signing key identifier, UTF-8, length-prefixed.
    pub kid: String,
    /// Authorized account, UTF-8, length-prefixed.
    pub account_id: String,
    /// Target device, UTF-8, length-prefixed.
    pub device_id: String,
    /// Session identifier, 128-bit raw bytes (16 bytes, no prefix).
    pub session_id: [u8; 16],
    /// Session generation, u64 big-endian. Initial 1.
    pub generation: u64,
    /// Capability set. Encoded in fixed (proto-number ascending) order;
    /// duplicates, unknown / forbidden capabilities and an empty set are
    /// all rejected by `encode_canonical`.
    pub capabilities: Vec<Capability>,
    /// Issued at, Unix ms, u64 big-endian.
    pub issued_at_ms: u64,
    /// Not before, Unix ms, u64 big-endian.
    pub not_before_ms: u64,
    /// Expires at, Unix ms, u64 big-endian.
    pub expires_at_ms: u64,
    /// One-time credential id, 128-bit raw bytes (16 bytes, no prefix).
    pub credential_id: [u8; 16],
    /// Models a decoded message that carried an unrecognized security
    /// field. Must be `false` for a valid payload; encoding rejects it.
    pub has_unknown_security_field: bool,
}

fn put_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

impl AuthorizationPayloadV1 {
    /// Encode the canonical signature input (ADR-003 §2.9).
    ///
    /// Fixed order: domain, protocol version (major/minor as u16
    /// big-endian), purpose, issuer, kid, account, device, session id
    /// (raw 16 bytes), generation (u64 BE), capabilities (u32 BE count +
    /// each as u16 BE proto number, ascending), issued / not-before /
    /// expires (u64 BE each), credential id (raw 16 bytes).
    pub fn encode_canonical(&self) -> Result<Vec<u8>, SignatureError> {
        if self.has_unknown_security_field {
            return Err(SignatureError::UnknownSecurityField);
        }
        if self.capabilities.is_empty() {
            return Err(SignatureError::EmptyCapabilities);
        }
        let mut capabilities = self.capabilities.clone();
        capabilities.sort_by_key(|capability| capability.proto_number());
        for pair in capabilities.windows(2) {
            if pair[0] == pair[1] {
                return Err(SignatureError::DuplicateCapability);
            }
        }
        if !capabilities
            .iter()
            .all(|capability| capability.is_grantable_in_v1())
        {
            return Err(SignatureError::ForbiddenCapability);
        }
        let mut out = Vec::new();
        put_len_prefixed(&mut out, AUTHORIZATION_DOMAIN.as_bytes());
        out.extend_from_slice(&crate::PROTOCOL_MAJOR.to_be_bytes());
        out.extend_from_slice(&crate::PROTOCOL_MINOR.to_be_bytes());
        put_len_prefixed(&mut out, AUTHORIZATION_PURPOSE.as_bytes());
        put_len_prefixed(&mut out, self.issuer.as_bytes());
        put_len_prefixed(&mut out, self.kid.as_bytes());
        put_len_prefixed(&mut out, self.account_id.as_bytes());
        put_len_prefixed(&mut out, self.device_id.as_bytes());
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&(capabilities.len() as u32).to_be_bytes());
        for capability in &capabilities {
            out.extend_from_slice(&capability.proto_number().to_be_bytes());
        }
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        out.extend_from_slice(&self.not_before_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        out.extend_from_slice(&self.credential_id);
        Ok(out)
    }
}

/// Derive a TEST-ONLY signing key from a fixed seed.
///
/// The seed is a test vector, never a production key. Production keys
/// must be generated by a CSPRNG and held under ADR-004 (CNG/TPM).
pub fn test_signing_key_from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

/// Sign an authorization payload as a detached-payload COSE_Sign1.
///
/// Protected header: `alg = Ed25519 (-19)`, `kid = payload.kid`.
/// The detached payload is the canonical encoding from
/// [`AuthorizationPayloadV1::encode_canonical`]; `external_aad` is fixed
/// empty. Returns the serialized COSE_Sign1 structure bytes.
pub fn sign_authorization(
    payload: &AuthorizationPayloadV1,
    signing_key: &SigningKey,
) -> Result<Vec<u8>, SignatureError> {
    sign_authorization_with_header(payload, signing_key, iana::Algorithm::Ed25519)
}

/// Signing entry with an explicit COSE algorithm header.
///
/// The production path must pass `iana::Algorithm::Ed25519` (see
/// [`sign_authorization`]). Any other algorithm is rejected by
/// [`verify_authorization`] with `WrongAlgorithm`; this entry exists so
/// the negative vector can build a wrong-algorithm structure. It is
/// private to this module (no public API exposure).
fn sign_authorization_with_header(
    payload: &AuthorizationPayloadV1,
    signing_key: &SigningKey,
    algorithm: iana::Algorithm,
) -> Result<Vec<u8>, SignatureError> {
    let canonical = payload.encode_canonical()?;
    let protected = coset::HeaderBuilder::new()
        .algorithm(algorithm)
        .key_id(payload.kid.as_bytes().to_vec())
        .build();
    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .create_detached_signature(&canonical, COSE_EXTERNAL_AAD, |tbs| {
            signing_key.sign(tbs).to_bytes().to_vec()
        })
        .build();
    CborSerializable::to_vec(sign1).map_err(|_| SignatureError::InvalidCoseStructure)
}

/// Verify a detached-payload COSE_Sign1 authorization.
///
/// Checks, in order: the bytes parse as COSE_Sign1; the structure
/// carries no inline payload (detached only); the protected header
/// algorithm is Ed25519 / alg -19; the protected header `kid` matches
/// the payload's `kid`; the canonical payload re-encodes cleanly; and
/// the Ed25519 signature over the RFC 9052 `Sig_structure` verifies
/// against `verifying_key` with the fixed empty `external_aad`.
pub fn verify_authorization(
    sign1_bytes: &[u8],
    payload: &AuthorizationPayloadV1,
    verifying_key: &VerifyingKey,
) -> Result<(), SignatureError> {
    let sign1 =
        CoseSign1::from_slice(sign1_bytes).map_err(|_| SignatureError::InvalidCoseStructure)?;
    if sign1.payload.is_some() {
        return Err(SignatureError::PayloadNotDetached);
    }
    // coset's Header.alg is RegisteredLabelWithPrivate<iana::Algorithm>:
    // only the Assigned(Ed25519) form (alg -19) is accepted.
    match sign1.protected.header.alg {
        Some(RegisteredLabelWithPrivate::Assigned(iana::Algorithm::Ed25519)) => {}
        _ => return Err(SignatureError::WrongAlgorithm),
    }
    // coset's Header.key_id is a plain Vec<u8> (empty == absent).
    if sign1.protected.header.key_id.as_slice() != payload.kid.as_bytes() {
        return Err(SignatureError::WrongKeyId);
    }
    let canonical = payload.encode_canonical()?;
    sign1.verify_detached_signature(&canonical, COSE_EXTERNAL_AAD, |sig, tbs| {
        let signature = Signature::from_slice(sig).map_err(|_| SignatureError::InvalidSignature)?;
        verifying_key
            .verify(tbs, &signature)
            .map_err(|_| SignatureError::InvalidSignature)
    })
}

// ---------------------------------------------------------------------------
// Device identity proof: COSE_Sign1 + ES256 (PROTOCOL-v1 §13.4,
// QFCORE-ADR-012 Q-11-1/Q-11-2/Q-11-3/Q-11-8/Q-11-9; core.proto
// Handshake fields 12/13).
//
// This is the RUST side only: it signs with a TEST-ONLY P-256 key and
// verifies signatures against a registered P-256 public key. The Windows
// side (software KSP signing via NCryptSignHash) is S-08A work on
// another line; Windows↔Rust interop is NOT claimed here. The two
// algorithms are strictly separated: server short-term authorization is
// Ed25519 / alg -19 (above); device identity is ES256 / alg -7 (here).
// A signature carrying the other algorithm identifier is rejected on
// both paths, never reinterpreted.
// ---------------------------------------------------------------------------

/// Fixed protocol domain for device identity proofs (§13.4).
pub const DEVICE_PROOF_DOMAIN: &str = "qfcore.device-proof.v1";
/// COSE algorithm identifier for ES256 (ECDSA P-256 + SHA-256, RFC 9053).
pub const COSE_ALG_ES256: i64 = -7;
/// Device public key length: 65-byte uncompressed SEC1 point `0x04‖X‖Y`.
pub const DEVICE_PUBLIC_KEY_LEN: usize = 65;
/// Device key id length: 32-byte SHA-256 digest of the public key.
pub const DEVICE_KID_LEN: usize = 32;

/// Why a device identity proof could not be built or verified.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum DeviceProofError {
    /// The purpose / generation pair is illegal (registration needs
    /// generation 0, connection needs generation >= 1).
    InvalidGeneration,
    /// The supplied public key is not a valid 65-byte uncompressed
    /// P-256 point.
    InvalidPublicKey,
    /// The COSE_Sign1 bytes do not parse (as a tag-18 structure).
    InvalidCoseStructure,
    /// The structure carries an inline payload instead of a detached one.
    PayloadNotDetached,
    /// The protected header algorithm is not ES256 / alg -7.
    WrongAlgorithm,
    /// The protected header `kid` does not match the payload's `kid`.
    WrongKeyId,
    /// The `kid` does not equal SHA-256 of the registered public key.
    KidMismatch,
    /// The ES256 signature does not verify (or is malformed / DER).
    InvalidSignature,
    /// The P-256 signing operation itself failed.
    SigningFailed,
}

impl DeviceProofError {
    /// Stable machine-readable reason string.
    pub const fn reason(self) -> &'static str {
        match self {
            DeviceProofError::InvalidGeneration => "INVALID_GENERATION",
            DeviceProofError::InvalidPublicKey => "INVALID_PUBLIC_KEY",
            DeviceProofError::InvalidCoseStructure => "INVALID_COSE_STRUCTURE",
            DeviceProofError::PayloadNotDetached => "PAYLOAD_NOT_DETACHED",
            DeviceProofError::WrongAlgorithm => "WRONG_ALGORITHM",
            DeviceProofError::WrongKeyId => "WRONG_KEY_ID",
            DeviceProofError::KidMismatch => "KID_MISMATCH",
            DeviceProofError::InvalidSignature => "INVALID_SIGNATURE",
            DeviceProofError::SigningFailed => "SIGNING_FAILED",
        }
    }
}

/// Purpose of a device identity proof (§13.4). Registration and
/// connection proofs are not interchangeable: a registration proof
/// (generation 0) can never be reinterpreted as a connection proof.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum DeviceProofPurpose {
    /// Device registration. Generation is exactly 0.
    Registration,
    /// Session connection. Generation is the real session generation
    /// (>= 1).
    Connection,
}

impl DeviceProofPurpose {
    /// Frozen purpose string carried in the canonical payload.
    pub const fn as_str(self) -> &'static str {
        match self {
            DeviceProofPurpose::Registration => "registration",
            DeviceProofPurpose::Connection => "connection",
        }
    }

    /// Whether `generation` is legal for this purpose.
    pub const fn generation_is_valid(self, generation: u64) -> bool {
        match self {
            DeviceProofPurpose::Registration => generation == 0,
            DeviceProofPurpose::Connection => generation >= 1,
        }
    }
}

/// The independent canonical device-proof input (§13.4, Q-11-9).
///
/// `DeviceProofPayloadV1 = LP4("qfcore.device-proof.v1") || LP4(purpose)
/// || nonce[16] || LP4(UTF8(device_id)) || U64_BE(generation) || kid[32]`,
/// where `LP4` is a 4-byte big-endian length plus raw bytes. Never sign
/// raw Protobuf bytes.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct DeviceProofPayloadV1 {
    /// `"registration"` or `"connection"`.
    pub purpose: DeviceProofPurpose,
    /// Challenge nonce, exactly 16 bytes, issued by the trusted
    /// coordinator for this handshake.
    pub nonce: [u8; 16],
    /// Controlled device identifier, UTF-8, length-prefixed.
    pub device_id: String,
    /// Registration: 0. Connection: the real session generation (>= 1).
    pub generation: u64,
    /// Device key id: SHA-256 of the 65-byte uncompressed public key.
    pub kid: [u8; 32],
}

impl DeviceProofPayloadV1 {
    /// Encode the canonical device-proof input (§13.4).
    pub fn encode_canonical(&self) -> Result<Vec<u8>, DeviceProofError> {
        if !self.purpose.generation_is_valid(self.generation) {
            return Err(DeviceProofError::InvalidGeneration);
        }
        let mut out = Vec::new();
        put_len_prefixed(&mut out, DEVICE_PROOF_DOMAIN.as_bytes());
        put_len_prefixed(&mut out, self.purpose.as_str().as_bytes());
        out.extend_from_slice(&self.nonce);
        put_len_prefixed(&mut out, self.device_id.as_bytes());
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.kid);
        Ok(out)
    }
}

/// Device key id: SHA-256 of the 65-byte uncompressed public key
/// (`0x04‖X‖Y`), 32 raw digest bytes, no prefix / suffix / domain
/// separation (§13.4, Q-11-3). The point must be a valid non-infinity
/// P-256 point; anything else is rejected here, not at verify time.
pub fn device_kid_from_uncompressed_point(point: &[u8]) -> Result<[u8; 32], DeviceProofError> {
    if point.len() != DEVICE_PUBLIC_KEY_LEN || point.first() != Some(&0x04) {
        return Err(DeviceProofError::InvalidPublicKey);
    }
    // Validates the point is on the P-256 curve (rejects the point at
    // infinity and off-curve values); the key itself is discarded.
    P256VerifyingKey::from_sec1_bytes(point).map_err(|_| DeviceProofError::InvalidPublicKey)?;
    let digest = Sha256::digest(point);
    let mut kid = [0u8; 32];
    kid.copy_from_slice(&digest);
    Ok(kid)
}

/// Fixed TEST-ONLY P-256 device signing key seed.
///
/// TEST VECTOR ONLY — never a production device key. Production device
/// keys live in the Windows software KSP / TPM (ADR-004) and are never
/// materialised as seed bytes in this crate.
pub const TEST_DEVICE_SEED: [u8; 32] = [0x51; 32];

/// Derive the TEST-ONLY device signing key from the fixed seed.
pub fn test_device_signing_key() -> P256SigningKey {
    P256SigningKey::from_bytes(&TEST_DEVICE_SEED.into())
        .expect("fixed test seed is a valid P-256 scalar")
}

/// TEST-ONLY device verifying (public) key for the fixed seed.
pub fn test_device_verifying_key() -> P256VerifyingKey {
    *test_device_signing_key().verifying_key()
}

/// TEST-ONLY device public key: 65-byte uncompressed point `0x04‖X‖Y`.
pub fn test_device_public_key_bytes() -> [u8; 65] {
    let point = test_device_verifying_key().to_sec1_point(false);
    let mut out = [0u8; 65];
    out.copy_from_slice(point.as_bytes());
    out
}

/// TEST-ONLY device kid: SHA-256 of the 65-byte public key.
pub fn test_device_kid() -> [u8; 32] {
    device_kid_from_uncompressed_point(&test_device_public_key_bytes())
        .expect("fixed test key yields a valid public point")
}

/// Sign a device proof as a tag-18 COSE_Sign1 with ES256 (§13.4).
///
/// Protected header (deterministic CBOR): `{1: -7, 4: kid[32]}`;
/// unprotected header empty; detached payload = canonical encoding;
/// `external_aad = h''`; `Sig_structure` per RFC 9052; the ES256
/// signature is `ECDSA(SHA-256(Sig_structure))` as a fixed 64-byte
/// `R‖S` (RFC 9053) — DER is never produced and never accepted.
/// Returns the tag-18 serialized COSE_Sign1 structure bytes.
pub fn sign_device_proof(
    payload: &DeviceProofPayloadV1,
    signing_key: &P256SigningKey,
) -> Result<Vec<u8>, DeviceProofError> {
    let canonical = payload.encode_canonical()?;
    // The ES256 signature is computed inside the closure: coset hands
    // us the exact RFC 9052 `Sig_structure` bytes (`tbs`); we hash them
    // with SHA-256 and ECDSA-sign the digest (RFC 9053, 64-byte R‖S).
    // The closure cannot report failure, so a failed prehash sign
    // yields a zeroed signature, detected below (a real ECDSA
    // signature can never be all zeros).
    let protected = coset::HeaderBuilder::new()
        .algorithm(iana::Algorithm::ES256)
        .key_id(payload.kid.to_vec())
        .build();
    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .create_detached_signature(&canonical, COSE_EXTERNAL_AAD, |tbs| {
            let digest = Sha256::digest(tbs);
            signing_key
                .sign_prehash(&digest)
                .map(|signature: P256Signature| signature.to_bytes().to_vec())
                .unwrap_or_default()
        })
        .build();
    // A zeroed signature can only come from a failed prehash sign; the
    // builder closure cannot report failure, so detect it here.
    if sign1.signature.iter().all(|byte| *byte == 0) {
        return Err(DeviceProofError::SigningFailed);
    }
    sign1
        .to_tagged_vec()
        .map_err(|_| DeviceProofError::InvalidCoseStructure)
}

/// Verify a tag-18 COSE_Sign1 ES256 device proof (§13.4).
///
/// Checks, in order: the bytes parse as a tag-18 COSE_Sign1 (an
/// untagged structure is rejected); no inline payload (detached only);
/// protected header algorithm is ES256 / alg -7; protected header `kid`
/// matches the payload's `kid`; the `kid` equals SHA-256 of the
/// registered public key; purpose / generation pairing is legal; and
/// the 64-byte `R‖S` signature verifies as
/// `ECDSA(SHA-256(Sig_structure))` against `verifying_key` with the
/// fixed empty `external_aad`.
pub fn verify_device_proof(
    sign1_bytes: &[u8],
    payload: &DeviceProofPayloadV1,
    verifying_key: &P256VerifyingKey,
) -> Result<(), DeviceProofError> {
    let sign1 = CoseSign1::from_tagged_slice(sign1_bytes)
        .map_err(|_| DeviceProofError::InvalidCoseStructure)?;
    if sign1.payload.is_some() {
        return Err(DeviceProofError::PayloadNotDetached);
    }
    match sign1.protected.header.alg {
        Some(RegisteredLabelWithPrivate::Assigned(iana::Algorithm::ES256)) => {}
        _ => return Err(DeviceProofError::WrongAlgorithm),
    }
    if sign1.protected.header.key_id.as_slice() != payload.kid.as_slice() {
        return Err(DeviceProofError::WrongKeyId);
    }
    let registered_kid =
        device_kid_from_uncompressed_point(verifying_key.to_sec1_point(false).as_bytes())?;
    if registered_kid != payload.kid {
        return Err(DeviceProofError::KidMismatch);
    }
    if !payload.purpose.generation_is_valid(payload.generation) {
        return Err(DeviceProofError::InvalidGeneration);
    }
    let canonical = payload.encode_canonical()?;
    sign1.verify_detached_signature(&canonical, COSE_EXTERNAL_AAD, |sig, tbs| {
        let signature =
            P256Signature::from_slice(sig).map_err(|_| DeviceProofError::InvalidSignature)?;
        let digest = Sha256::digest(tbs);
        verifying_key
            .verify_prehash(&digest, &signature)
            .map_err(|_| DeviceProofError::InvalidSignature)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authorization::Capability;

    /// Fixed test seed. TEST VECTOR ONLY — never a production key.
    const TEST_SEED: [u8; 32] = [0x42; 32];

    fn example_payload() -> AuthorizationPayloadV1 {
        AuthorizationPayloadV1 {
            issuer: "qf-coordinator-1".to_string(),
            kid: "key-2026-11-a".to_string(),
            account_id: "acct-1".to_string(),
            device_id: "dev-1".to_string(),
            session_id: [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ],
            generation: 1,
            capabilities: vec![
                Capability::ViewDesktop,
                Capability::InputPointer,
                Capability::FileWrite,
            ],
            issued_at_ms: 1_700_000_000_000,
            not_before_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_000_120_000,
            credential_id: [
                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
                0x1e, 0x1f,
            ],
            has_unknown_security_field: false,
        }
    }

    /// Golden canonical bytes for `example_payload()`, computed
    /// independently (Python reference implementation of ADR-003 §2.9).
    const GOLDEN_CANONICAL_HEX: &str = "000000177166636f72652e617574686f72697a6174696f6e2e7631000000010000001573657373696f6e2d617574686f72697a6174696f6e0000001071662d636f6f7264696e61746f722d310000000d6b65792d323032362d31312d6100000006616363742d31000000056465762d31000102030405060708090a0b0c0d0e0f0000000000000001000000030001000300070000018bcfe568000000018bcfe568000000018bcfe73cc0101112131415161718191a1b1c1d1e1f";

    fn hex_decode(hex: &str) -> Vec<u8> {
        let bytes = hex.as_bytes();
        (0..bytes.len())
            .step_by(2)
            .map(|i| {
                let hi = (bytes[i] as char).to_digit(16).unwrap();
                let lo = (bytes[i + 1] as char).to_digit(16).unwrap();
                ((hi << 4) | lo) as u8
            })
            .collect()
    }

    #[test]
    fn canonical_encoding_matches_golden_bytes() {
        // Vector 1 (PROTOCOL-v1 §13.3): fixed input -> fixed bytes.
        let payload = example_payload();
        let encoded = payload.encode_canonical().unwrap();
        assert_eq!(encoded.len(), 186);
        assert_eq!(encoded, hex_decode(GOLDEN_CANONICAL_HEX));
        // Spot-check the structure, not just the blob: domain length 23.
        assert_eq!(&encoded[0..4], [0, 0, 0, 23]);
        assert_eq!(&encoded[4..27], b"qfcore.authorization.v1");
        assert_eq!(&encoded[27..29], [0, 0]); // major 0
        assert_eq!(&encoded[29..31], [0, 1]); // minor 1
    }

    #[test]
    fn canonical_encoding_is_deterministic() {
        // Vector 2: the same authorization object re-encodes identically,
        // including when the input capability order differs.
        let first = example_payload().encode_canonical().unwrap();
        let second = example_payload().encode_canonical().unwrap();
        assert_eq!(first, second);
        let mut shuffled = example_payload();
        shuffled.capabilities = vec![
            Capability::FileWrite,
            Capability::ViewDesktop,
            Capability::InputPointer,
        ];
        assert_eq!(shuffled.encode_canonical().unwrap(), first);
    }

    #[test]
    fn valid_test_signature_verifies() {
        // Vector 3: a correct test signature verifies (real Ed25519 via
        // ed25519-dalek, real COSE_Sign1 via coset, alg -19).
        let payload = example_payload();
        let signing_key = test_signing_key_from_seed(&TEST_SEED);
        let sign1 = sign_authorization(&payload, &signing_key).unwrap();
        let verifying_key = signing_key.verifying_key();
        assert_eq!(
            verify_authorization(&sign1, &payload, &verifying_key),
            Ok(())
        );
    }

    #[test]
    fn field_mutations_fail_verification() {
        // Vector 4: changing device, account, capability, expiry or
        // generation any one field fails verification.
        let payload = example_payload();
        let signing_key = test_signing_key_from_seed(&TEST_SEED);
        let sign1 = sign_authorization(&payload, &signing_key).unwrap();
        let verifying_key = signing_key.verifying_key();
        let mut cases: Vec<(&str, AuthorizationPayloadV1)> = vec![
            ("device_id", {
                let mut p = example_payload();
                p.device_id = "dev-2".to_string();
                p
            }),
            ("account_id", {
                let mut p = example_payload();
                p.account_id = "acct-2".to_string();
                p
            }),
            ("capabilities", {
                let mut p = example_payload();
                p.capabilities = vec![Capability::ViewDesktop, Capability::InputPointer];
                p
            }),
            ("expires_at_ms", {
                let mut p = example_payload();
                p.expires_at_ms += 1;
                p
            }),
            ("generation", {
                let mut p = example_payload();
                p.generation = 2;
                p
            }),
        ];
        // Mutating the payload also changes its canonical bytes, so the
        // encoded form must differ too (not only the signature check).
        for (name, mutated) in cases.drain(..) {
            assert_ne!(
                mutated.encode_canonical().unwrap(),
                payload.encode_canonical().unwrap(),
                "{name} mutation must change the canonical bytes"
            );
            assert!(
                verify_authorization(&sign1, &mutated, &verifying_key).is_err(),
                "{name} mutation must fail verification"
            );
        }
    }

    #[test]
    fn invalid_payloads_are_rejected_at_encoding() {
        // Vector 5 (encoding half): unknown security field, duplicate
        // capability, forbidden capability, and empty capabilities.
        let mut payload = example_payload();
        payload.has_unknown_security_field = true;
        assert_eq!(
            payload.encode_canonical(),
            Err(SignatureError::UnknownSecurityField)
        );
        let mut payload = example_payload();
        payload.capabilities = vec![
            Capability::ViewDesktop,
            Capability::ViewDesktop,
            Capability::InputPointer,
        ];
        assert_eq!(
            payload.encode_canonical(),
            Err(SignatureError::DuplicateCapability)
        );
        let mut payload = example_payload();
        payload.capabilities = vec![Capability::ViewDesktop, Capability::AutomationExecute];
        assert_eq!(
            payload.encode_canonical(),
            Err(SignatureError::ForbiddenCapability)
        );
        let mut payload = example_payload();
        payload.capabilities = vec![];
        assert_eq!(
            payload.encode_canonical(),
            Err(SignatureError::EmptyCapabilities)
        );
    }

    #[test]
    fn wrong_algorithm_and_wrong_key_id_are_rejected() {
        // Vector 5 (header half): wrong algorithm and wrong key id.
        let payload = example_payload();
        let signing_key = test_signing_key_from_seed(&TEST_SEED);
        let verifying_key = signing_key.verifying_key();
        // Deprecated alg -8 structure: the signature itself is fine, the
        // header is not.
        let wrong_alg =
            sign_authorization_with_header(&payload, &signing_key, iana::Algorithm::EdDSA).unwrap();
        assert_eq!(
            verify_authorization(&wrong_alg, &payload, &verifying_key),
            Err(SignatureError::WrongAlgorithm)
        );
        // Right structure, wrong expected kid.
        let sign1 = sign_authorization(&payload, &signing_key).unwrap();
        let mut wrong_kid = example_payload();
        wrong_kid.kid = "key-2026-11-b".to_string();
        assert_eq!(
            verify_authorization(&sign1, &wrong_kid, &verifying_key),
            Err(SignatureError::WrongKeyId)
        );
        // A different verifying key also fails.
        let other_key = test_signing_key_from_seed(&[0x43; 32]);
        assert_eq!(
            verify_authorization(&sign1, &payload, &other_key.verifying_key()),
            Err(SignatureError::InvalidSignature)
        );
    }

    #[test]
    fn tampered_payload_or_structure_fails_verification() {
        // Vector 6: modifying the detached payload, or any protected part
        // of the signature structure, fails verification.
        let payload = example_payload();
        let signing_key = test_signing_key_from_seed(&TEST_SEED);
        let sign1 = sign_authorization(&payload, &signing_key).unwrap();
        let verifying_key = signing_key.verifying_key();
        // Tampered detached payload: one byte of the device id.
        let mut tampered = example_payload();
        tampered.device_id = "dev-2".to_string();
        assert_eq!(
            verify_authorization(&sign1, &tampered, &verifying_key),
            Err(SignatureError::InvalidSignature)
        );
        // Tampered signature value: flip the last byte (inside the
        // signature bstr at the end of the structure).
        let mut tampered_sign1 = sign1.clone();
        let last = tampered_sign1.len() - 1;
        tampered_sign1[last] ^= 0x01;
        assert!(
            verify_authorization(&tampered_sign1, &payload, &verifying_key).is_err(),
            "flipping a signature byte must fail verification"
        );
        // Tampered protected header: flip a byte in the header region.
        // Either a parse failure or a verification failure is a rejection.
        let mut tampered_header = sign1.clone();
        tampered_header[4] ^= 0x01;
        assert!(
            verify_authorization(&tampered_header, &payload, &verifying_key).is_err(),
            "flipping a protected-header byte must fail verification"
        );
        // Truncated structure does not parse.
        assert_eq!(
            verify_authorization(&sign1[..sign1.len() - 10], &payload, &verifying_key),
            Err(SignatureError::InvalidCoseStructure)
        );
        // Garbage bytes do not parse.
        assert_eq!(
            verify_authorization(b"not a cose structure", &payload, &verifying_key),
            Err(SignatureError::InvalidCoseStructure)
        );
    }

    #[test]
    fn cose_algorithm_constants_match_rfc_9864() {
        assert_eq!(COSE_ALG_ED25519, -19);
        assert_eq!(COSE_ALG_EDDSA_DEPRECATED, -8);
        assert_eq!(iana::Algorithm::Ed25519 as i64, -19);
    }
}

#[cfg(test)]
mod device_proof_tests {
    use super::*;

    fn connection_payload() -> DeviceProofPayloadV1 {
        DeviceProofPayloadV1 {
            purpose: DeviceProofPurpose::Connection,
            nonce: [0xAA; 16],
            device_id: "dev-1".to_string(),
            generation: 1,
            kid: test_device_kid(),
        }
    }

    #[test]
    fn device_kid_is_sha256_of_uncompressed_point() {
        let point = test_device_public_key_bytes();
        assert_eq!(point.len(), 65);
        assert_eq!(point[0], 0x04);
        let kid = device_kid_from_uncompressed_point(&point).unwrap();
        let digest = Sha256::digest(point);
        assert_eq!(kid.as_slice(), digest.as_slice());
        assert_eq!(kid, test_device_kid());
        // 72-byte Windows EccPublicBlob (8-byte header + point) is NOT
        // the fingerprint input: hashing it must give a different kid.
        let mut blob = [0u8; 72];
        blob[8..].copy_from_slice(&point[1..]);
        let blob_kid = Sha256::digest(blob);
        assert_ne!(kid.as_slice(), blob_kid.as_slice());
        // Bad points are rejected, not hashed.
        assert_eq!(
            device_kid_from_uncompressed_point(&point[..64]),
            Err(DeviceProofError::InvalidPublicKey)
        );
        let mut bad_prefix = point;
        bad_prefix[0] = 0x03;
        assert_eq!(
            device_kid_from_uncompressed_point(&bad_prefix),
            Err(DeviceProofError::InvalidPublicKey)
        );
        let zero_point = [0u8; 65];
        assert_eq!(
            device_kid_from_uncompressed_point(&zero_point),
            Err(DeviceProofError::InvalidPublicKey)
        );
    }

    #[test]
    fn device_proof_canonical_encoding_is_fixed() {
        // LP4("qfcore.device-proof.v1") || LP4("connection") || nonce ||
        // LP4("dev-1") || U64_BE(1) || kid[32].
        let payload = connection_payload();
        let encoded = payload.encode_canonical().unwrap();
        assert_eq!(encoded.len(), 4 + 22 + 4 + 10 + 16 + 4 + 5 + 8 + 32);
        assert_eq!(&encoded[0..4], [0, 0, 0, 22]);
        assert_eq!(&encoded[4..26], b"qfcore.device-proof.v1");
        assert_eq!(&encoded[26..30], [0, 0, 0, 10]);
        assert_eq!(&encoded[30..40], b"connection");
        assert_eq!(&encoded[40..56], [0xAA; 16]);
        assert_eq!(&encoded[56..60], [0, 0, 0, 5]);
        assert_eq!(&encoded[60..65], b"dev-1");
        assert_eq!(&encoded[65..73], [0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(&encoded[73..], payload.kid);
        // Deterministic: re-encoding is byte-identical.
        assert_eq!(payload.encode_canonical().unwrap(), encoded);
    }

    #[test]
    fn device_proof_registration_generation_rules() {
        let mut registration = connection_payload();
        registration.purpose = DeviceProofPurpose::Registration;
        registration.generation = 0;
        assert!(registration.encode_canonical().is_ok());
        // Registration with a live generation is illegal; connection
        // with generation 0 is illegal. Neither may be signed.
        let mut bad_registration = registration;
        bad_registration.generation = 1;
        assert_eq!(
            bad_registration.encode_canonical(),
            Err(DeviceProofError::InvalidGeneration)
        );
        let mut bad_connection = connection_payload();
        bad_connection.generation = 0;
        assert_eq!(
            bad_connection.encode_canonical(),
            Err(DeviceProofError::InvalidGeneration)
        );
        assert_eq!(
            sign_device_proof(&bad_connection, &test_device_signing_key()),
            Err(DeviceProofError::InvalidGeneration)
        );
    }

    #[test]
    fn valid_es256_device_proof_verifies_with_tag_18() {
        let payload = connection_payload();
        let signing_key = test_device_signing_key();
        let sign1 = sign_device_proof(&payload, &signing_key).unwrap();
        // Outer CBOR tag 18 (0xD2) is present, per §13.4.
        assert_eq!(sign1[0], 0xD2);
        let verifying_key = *signing_key.verifying_key();
        assert_eq!(
            verify_device_proof(&sign1, &payload, &verifying_key),
            Ok(())
        );
        // Deterministic: RFC 6979 ECDSA + fixed header => identical bytes.
        let second = sign_device_proof(&payload, &signing_key).unwrap();
        assert_eq!(sign1, second);
        // The signature value is a fixed 64-byte R‖S (RFC 9053).
        let parsed = CoseSign1::from_tagged_slice(&sign1).unwrap();
        assert_eq!(parsed.signature.len(), 64);
        // Protected header is the frozen deterministic CBOR
        // {1: -7, 4: kid}: A2 01 26 04 58 20 <kid[32]>.
        let mut expected_header = vec![0xA2, 0x01, 0x26, 0x04, 0x58, 0x20];
        expected_header.extend_from_slice(&payload.kid);
        assert_eq!(
            parsed.protected.original_data.as_deref(),
            Some(expected_header.as_slice())
        );
        // Unprotected header is empty.
        assert!(parsed.unprotected.key_id.is_empty());
    }

    #[test]
    fn device_proof_mutations_are_rejected() {
        let payload = connection_payload();
        let signing_key = test_device_signing_key();
        let sign1 = sign_device_proof(&payload, &signing_key).unwrap();
        let verifying_key = *signing_key.verifying_key();
        // Mutating the detached payload (device, nonce, generation).
        for mutated in [
            {
                let mut p = connection_payload();
                p.device_id = "dev-2".to_string();
                p
            },
            {
                let mut p = connection_payload();
                p.nonce = [0xBB; 16];
                p
            },
            {
                let mut p = connection_payload();
                p.generation = 2;
                p
            },
        ] {
            assert!(
                verify_device_proof(&sign1, &mutated, &verifying_key).is_err(),
                "mutated payload must fail verification"
            );
        }
        // Wrong kid on the payload side.
        let mut wrong_kid = connection_payload();
        wrong_kid.kid = [0x00; 32];
        assert_eq!(
            verify_device_proof(&sign1, &wrong_kid, &verifying_key),
            Err(DeviceProofError::WrongKeyId)
        );
        // A kid that matches the payload but not the registered key.
        let other_key = P256SigningKey::from_bytes(&[0x52; 32].into()).unwrap();
        let other_payload = DeviceProofPayloadV1 {
            kid: {
                let point = other_key.verifying_key().to_sec1_point(false);
                device_kid_from_uncompressed_point(point.as_bytes()).unwrap()
            },
            ..connection_payload()
        };
        let other_sign1 = sign_device_proof(&other_payload, &other_key).unwrap();
        // Signed by the other key, verified against ours: kid mismatch.
        assert_eq!(
            verify_device_proof(&other_sign1, &other_payload, &verifying_key),
            Err(DeviceProofError::KidMismatch)
        );
        // Same key, tampered signature byte.
        let mut tampered = sign1.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(
            verify_device_proof(&tampered, &payload, &verifying_key).is_err(),
            "flipping a signature byte must fail verification"
        );
        // Untagged structure (tag 18 stripped) is rejected.
        let untagged = CoseSign1::from_tagged_slice(&sign1)
            .unwrap()
            .to_vec()
            .unwrap();
        assert_ne!(untagged[0], 0xD2);
        assert_eq!(
            verify_device_proof(&untagged, &payload, &verifying_key),
            Err(DeviceProofError::InvalidCoseStructure)
        );
    }

    #[test]
    fn device_proof_rejects_wrong_algorithm_and_der() {
        // An Ed25519 (alg -19) authorization structure presented as a
        // device proof must be rejected, not reinterpreted.
        let auth_payload = {
            use crate::authorization::Capability;
            AuthorizationPayloadV1 {
                issuer: "qf-coordinator-1".to_string(),
                kid: "key-2026-11-a".to_string(),
                account_id: "acct-1".to_string(),
                device_id: "dev-1".to_string(),
                session_id: [0u8; 16],
                generation: 1,
                capabilities: vec![Capability::ViewDesktop],
                issued_at_ms: 1_700_000_000_000,
                not_before_ms: 1_700_000_000_000,
                expires_at_ms: 1_700_000_120_000,
                credential_id: [0u8; 16],
                has_unknown_security_field: false,
            }
        };
        let issuer_key = test_signing_key_from_seed(&[0x42; 32]);
        let auth_sign1 = sign_authorization(&auth_payload, &issuer_key).unwrap();
        let payload = connection_payload();
        assert_eq!(
            verify_device_proof(&auth_sign1, &payload, &test_device_verifying_key()),
            Err(DeviceProofError::InvalidCoseStructure)
        );
        // A DER-encoded ECDSA signature inside an otherwise valid
        // COSE_Sign1 is not a 64-byte R‖S value and must fail.
        let signing_key = test_device_signing_key();
        let canonical = payload.encode_canonical().unwrap();
        let der_sign1 = CoseSign1Builder::new()
            .protected(
                coset::HeaderBuilder::new()
                    .algorithm(iana::Algorithm::ES256)
                    .key_id(payload.kid.to_vec())
                    .build(),
            )
            .create_detached_signature(&canonical, COSE_EXTERNAL_AAD, |tbs| {
                let digest = Sha256::digest(tbs);
                signing_key
                    .sign_prehash(&digest)
                    .map(|signature: P256Signature| signature.to_der().as_bytes().to_vec())
                    .unwrap_or_default()
            })
            .build()
            .to_tagged_vec()
            .unwrap();
        // Sanity: the DER form is really not 64 bytes long.
        let parsed_der = CoseSign1::from_tagged_slice(&der_sign1).unwrap();
        assert_ne!(parsed_der.signature.len(), 64);
        assert_eq!(
            verify_device_proof(&der_sign1, &payload, &test_device_verifying_key()),
            Err(DeviceProofError::InvalidSignature)
        );
        assert_eq!(COSE_ALG_ES256, -7);
        assert_eq!(iana::Algorithm::ES256 as i64, -7);
    }
}

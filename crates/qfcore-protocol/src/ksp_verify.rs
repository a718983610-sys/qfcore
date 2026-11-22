//! S-08A Rust-side verification for the Windows software-KSP probe.
//!
//! The live proof runs on an isolated Windows machine (see
//! `docs/S08A-KSP-PROBE-PLAN.md`): a .NET `CngKey` path creates an ECDSA
//! P-256 machine key in the Microsoft Software Key Storage Provider with
//! `ExportPolicy = None`, signs a challenge, exports the 72-byte public
//! blob and is refused the private export. This module is the Rust side
//! of that proof — it does NOT run on Windows and it proves nothing by
//! itself:
//!
//! * [`ecc_public_blob_to_sec1`] — the frozen ADR-004 §2.8 B.4
//!   conversion: 72-byte `EccPublicBlob` (8-byte header + X 32 + Y 32)
//!   → 65-byte SEC1 uncompressed point `0x04‖X‖Y`.
//! * [`device_kid`] — `kid = SHA-256(65-byte SEC1 public key)`, 32 raw
//!   bytes (ADR-004 §2.8 B.4, Q-11-3).
//! * [`device_proof_payload_v1`] — the frozen normalized signing input
//!   `DeviceProofPayloadV1` (ADR-004 §2.8 B.4).
//! * [`cose_sig_structure`] + [`verify_device_proof`] — the frozen
//!   COSE_Sign1 + ES256 (alg -7) verification: `Sig_structure =
//!   CBOR(["Signature1", bstr(protected), h'', bstr(payload)])`,
//!   `digest = SHA-256(Sig_structure)`, 64-byte `r‖s` signature.
//!
//! Test vectors: the 2026-11-21 fourth-round .NET对照 run on the Tencent
//! CVM (see `docs/S08A-KSP-PROBE-PLAN.md` §1) recorded **outcomes, not
//! key bytes** — public export succeeded at exactly 72 bytes, private
//! export was refused with ".NET: 不支持请求的操作。" — and deliberately
//! recorded no key material. The tests in `tests/s02_ksp_verify.rs`
//! therefore pin those recorded outcomes as constants
//! ([`DOTNET_FOURTH_ROUND_PUB_BLOB_LEN`],
//! [`DOTNET_FOURTH_ROUND_PRIV_EXPORT_REFUSED`]) and run the real
//! cryptographic round-trip on a synthetic deterministic test key
//! (labelled as such, never presented as a Windows key). The live probe
//! run will produce real vectors (public-key hex + signature hex) to be
//! pasted into the test file afterwards — that step is still open (the
//! probe package is BLOCKED on the isolated-Windows live run).

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// `BCRYPT_ECDSA_PUBLIC_P256_MAGIC` ("ECS1" as a little-endian u32).
pub const BCRYPT_ECDSA_PUBLIC_P256_MAGIC: u32 = 0x3153_4345;
/// `BCRYPT_ECCKEY_BLOB` header: magic (4) + cbKey (4).
pub const ECC_PUBLIC_BLOB_HEADER_LEN: usize = 8;
/// A P-256 `EccPublicBlob` is exactly 72 bytes (8 header + X 32 + Y 32).
pub const ECC_PUBLIC_BLOB_LEN: usize = 72;
/// A SEC1 uncompressed P-256 point is exactly 65 bytes (`0x04‖X‖Y`).
pub const SEC1_UNCOMPRESSED_LEN: usize = 65;
/// `kid` is a 32-byte raw SHA-256 digest.
pub const KID_LEN: usize = 32;

/// Fourth-round .NET对照实测结论 (2026-11-21 22:44, Tencent CVM,
/// SYSTEM identity, PowerShell 7.2.2): the public export succeeded at
/// exactly this length.
pub const DOTNET_FOURTH_ROUND_PUB_BLOB_LEN: usize = 72;
/// Fourth-round .NET对照实测结论: the private export was refused with
/// this .NET exception message ("不支持请求的操作。"). The underlying
/// HRESULT was NOT recorded in that run — the new probe records it live
/// (see `docs/S08A-KSP-PROBE-PLAN.md`).
pub const DOTNET_FOURTH_ROUND_PRIV_EXPORT_REFUSED: bool = true;
/// The fourth-round refusal message, verbatim.
pub const DOTNET_FOURTH_ROUND_PRIV_EXPORT_MESSAGE: &str = "不支持请求的操作。";

/// Errors from the KSP verification helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KspError {
    /// Blob is not exactly 72 bytes.
    BadBlobLength(usize),
    /// `dwMagic` is not `BCRYPT_ECDSA_PUBLIC_P256_MAGIC`.
    BadMagic(u32),
    /// `cbKey` is not 32.
    BadKeyLength(u32),
    /// The 65-byte point is not a valid P-256 public key.
    InvalidPublicKey,
    /// The signature is not 64 bytes of `r‖s`.
    InvalidSignature,
    /// The signature does not verify against the digest.
    VerificationFailed,
}

impl std::fmt::Display for KspError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KspError::BadBlobLength(len) => {
                write!(f, "EccPublicBlob must be 72 bytes, got {len}")
            }
            KspError::BadMagic(magic) => {
                write!(f, "bad EccPublicBlob magic: 0x{magic:08X}")
            }
            KspError::BadKeyLength(cb) => write!(f, "bad EccPublicBlob cbKey: {cb}"),
            KspError::InvalidPublicKey => write!(f, "invalid P-256 public key"),
            KspError::InvalidSignature => write!(f, "signature must be 64 bytes r||s"),
            KspError::VerificationFailed => write!(f, "ES256 signature verification failed"),
        }
    }
}

impl std::error::Error for KspError {}

/// Convert a 72-byte `EccPublicBlob` to a 65-byte SEC1 uncompressed
/// point (ADR-004 §2.8 B.4, Q-11-2).
///
/// Checks, in order: total length exactly 72; `dwMagic` equals
/// `BCRYPT_ECDSA_PUBLIC_P256_MAGIC`; `cbKey` equals 32. The 8-byte
/// header is NOT part of the fingerprint — only the 65-byte point is
/// hashed for the `kid`.
pub fn ecc_public_blob_to_sec1(blob: &[u8]) -> Result<[u8; SEC1_UNCOMPRESSED_LEN], KspError> {
    if blob.len() != ECC_PUBLIC_BLOB_LEN {
        return Err(KspError::BadBlobLength(blob.len()));
    }
    let magic = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]);
    if magic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC {
        return Err(KspError::BadMagic(magic));
    }
    let cb_key = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
    if cb_key != 32 {
        return Err(KspError::BadKeyLength(cb_key));
    }
    let mut sec1 = [0u8; SEC1_UNCOMPRESSED_LEN];
    sec1[0] = 0x04;
    sec1[1..].copy_from_slice(&blob[ECC_PUBLIC_BLOB_HEADER_LEN..]);
    Ok(sec1)
}

/// `kid = SHA-256(65-byte SEC1 public key)` (ADR-004 §2.8 B.4, Q-11-3).
pub fn device_kid(sec1: &[u8; SEC1_UNCOMPRESSED_LEN]) -> [u8; KID_LEN] {
    let digest = Sha256::digest(sec1);
    let mut kid = [0u8; KID_LEN];
    kid.copy_from_slice(&digest);
    kid
}

/// Length-prefixed field: 4-byte big-endian length + raw bytes.
fn lp4(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

/// The frozen normalized device-proof signing input (ADR-004 §2.8 B.4):
/// `DeviceProofPayloadV1 = LP4("qfcore.device-proof.v1") ||
/// LP4(purpose) || nonce[16] || LP4(UTF8(device_id)) || U64_BE(generation)
/// || kid[32]`.
///
/// `purpose` is `registration` or `connection`; registration uses
/// `generation = 0`, connection uses `generation >= 1`.
pub fn device_proof_payload_v1(
    purpose: &str,
    nonce16: &[u8; 16],
    device_id: &str,
    generation: u64,
    kid: &[u8; KID_LEN],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(26 + 4 + purpose.len() + 16 + 4 + device_id.len() + 8 + 32);
    lp4(&mut out, b"qfcore.device-proof.v1");
    lp4(&mut out, purpose.as_bytes());
    out.extend_from_slice(nonce16);
    lp4(&mut out, device_id.as_bytes());
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(kid);
    out
}

/// The frozen COSE_Sign1 protected header (ADR-004 §2.8 B.4):
/// deterministic CBOR `{1: -7, 4: kid[32]}` — 38 bytes total
/// (6-byte prefix + 32-byte kid).
pub fn protected_header_bytes(kid: &[u8; KID_LEN]) -> [u8; 38] {
    let mut out = [0u8; 38];
    out[0] = 0xa2; // map(2)
    out[1] = 0x01; // label 1 (alg)
    out[2] = 0x26; // -7 (ES256)
    out[3] = 0x04; // label 4 (kid)
    out[4] = 0x58; // bytes(32)
    out[5] = 0x20;
    out[6..].copy_from_slice(kid);
    out
}

fn cbor_bstr(out: &mut Vec<u8>, data: &[u8]) {
    if data.len() < 24 {
        out.push(0x40 | (data.len() as u8));
    } else if data.len() < 256 {
        out.push(0x58);
        out.push(data.len() as u8);
    } else {
        out.push(0x59);
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(data);
}

/// The frozen COSE `Sig_structure` (ADR-004 §2.8 B.4):
/// `CBOR(["Signature1", bstr(protected_header), h'', bstr(payload)])`.
/// The digest to sign is `SHA-256(Sig_structure)`.
pub fn cose_sig_structure(protected_header: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 11 + 2 + protected_header.len() + 1 + 2 + payload.len());
    out.push(0x84); // array(4)
    out.push(0x6a); // text(10)
    out.extend_from_slice(b"Signature1");
    cbor_bstr(&mut out, protected_header);
    out.push(0x40); // h'' (empty byte string)
    cbor_bstr(&mut out, payload);
    out
}

/// `SHA-256(Sig_structure)` — the exact digest the Windows key signs
/// with `NCryptSignHash` (ADR-004 §2.8 B.4).
pub fn cose_sig_digest(protected_header: &[u8], payload: &[u8]) -> [u8; 32] {
    let structure = cose_sig_structure(protected_header, payload);
    let digest = Sha256::digest(&structure);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Verify a 64-byte `r‖s` ES256 signature over a precomputed 32-byte
/// digest, against a 65-byte SEC1 P-256 public key.
pub fn verify_device_proof(
    sec1: &[u8; SEC1_UNCOMPRESSED_LEN],
    digest32: &[u8; 32],
    signature_rs64: &[u8],
) -> Result<(), KspError> {
    if signature_rs64.len() != 64 {
        return Err(KspError::InvalidSignature);
    }
    let verifying_key =
        VerifyingKey::from_sec1_bytes(sec1).map_err(|_| KspError::InvalidPublicKey)?;
    let signature =
        Signature::from_slice(signature_rs64).map_err(|_| KspError::InvalidSignature)?;
    verifying_key
        .verify_prehash(digest32, &signature)
        .map_err(|_| KspError::VerificationFailed)
}

/// Whether an export failure is the expected non-exportable refusal.
///
/// The fourth-round .NET run recorded only the exception message, not
/// the HRESULT, so the live probe must record the HRESULT and this
/// helper maps the plausible refusal codes: `NTE_NOT_SUPPORTED`
/// (0x80090029) and `NTE_BAD_KEY_STATE` (0x8009000B) are the expected
/// policy refusals; anything else (including success, 0) is NOT an
/// expected refusal.
pub fn export_refusal_is_expected(hresult: i32) -> bool {
    hresult == -2_146_893_783 // 0x80090029 NTE_NOT_SUPPORTED
        || hresult == -2_146_893_813 // 0x8009000B NTE_BAD_KEY_STATE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_blob() -> [u8; 72] {
        // Deterministic synthetic blob: magic + cbKey=32 + X/Y = 1..64.
        // NOT a real Windows key — only the layout is exercised here.
        let mut blob = [0u8; 72];
        blob[0..4].copy_from_slice(&BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes());
        blob[4..8].copy_from_slice(&32u32.to_le_bytes());
        for (i, b) in blob.iter_mut().skip(8).enumerate() {
            *b = (i + 1) as u8;
        }
        blob
    }

    #[test]
    fn blob_to_sec1_layout() {
        let blob = synthetic_blob();
        let sec1 = ecc_public_blob_to_sec1(&blob).unwrap();
        assert_eq!(sec1[0], 0x04);
        assert_eq!(&sec1[1..33], &blob[8..40]);
        assert_eq!(&sec1[33..], &blob[40..72]);
        assert_eq!(
            ecc_public_blob_to_sec1(&blob[..71]),
            Err(KspError::BadBlobLength(71))
        );
        let mut bad_magic = blob;
        bad_magic[0] = 0x00;
        assert!(matches!(
            ecc_public_blob_to_sec1(&bad_magic),
            Err(KspError::BadMagic(_))
        ));
        let mut bad_cb = blob;
        bad_cb[4] = 16;
        assert_eq!(
            ecc_public_blob_to_sec1(&bad_cb),
            Err(KspError::BadKeyLength(16))
        );
    }

    #[test]
    fn kid_is_sha256_of_sec1() {
        let sec1 = ecc_public_blob_to_sec1(&synthetic_blob()).unwrap();
        let kid = device_kid(&sec1);
        let expected = Sha256::digest(sec1);
        assert_eq!(&kid[..], &expected[..]);
    }

    #[test]
    fn proof_payload_layout_matches_adr004() {
        let kid = [9u8; 32];
        let nonce = [3u8; 16];
        let payload = device_proof_payload_v1("connection", &nonce, "dev-1", 1, &kid);
        // LP4("qfcore.device-proof.v1") = 4 + 22.
        assert_eq!(&payload[0..4], &[0, 0, 0, 22]);
        assert_eq!(&payload[4..26], b"qfcore.device-proof.v1");
        // LP4("connection") = 4 + 10.
        assert_eq!(&payload[26..30], &[0, 0, 0, 10]);
        assert_eq!(&payload[30..40], b"connection");
        assert_eq!(&payload[40..56], &nonce);
        // LP4("dev-1") = 4 + 5.
        assert_eq!(&payload[56..60], &[0, 0, 0, 5]);
        assert_eq!(&payload[60..65], b"dev-1");
        assert_eq!(&payload[65..73], &1u64.to_be_bytes());
        assert_eq!(&payload[73..105], &kid);
        assert_eq!(payload.len(), 105);
    }

    #[test]
    fn protected_header_is_deterministic_cbor() {
        let kid = [7u8; 32];
        let header = protected_header_bytes(&kid);
        assert_eq!(&header[..6], &[0xa2, 0x01, 0x26, 0x04, 0x58, 0x20]);
        assert_eq!(&header[6..], &kid);
    }

    #[test]
    fn export_refusal_codes() {
        assert!(export_refusal_is_expected(-2_146_893_783)); // 0x80090029
        assert!(export_refusal_is_expected(-2_146_893_813)); // 0x8009000B
        assert!(!export_refusal_is_expected(0));
        assert!(!export_refusal_is_expected(-2_146_893_785)); // 0x80090027
    }
}

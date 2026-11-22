//! S-08A Rust-side verification for the software-KSP non-export proof
//! (Sprint 02, Phase C).
//!
//! These tests run the real cryptography on a **synthetic deterministic
//! test key** (labelled as such below — it is NOT a Windows key and must
//! never be presented as one). The live Windows proof is a separate,
//! BLOCKED step: the probe package in `tools/ksp-probe-s08a/` runs on an
//! isolated Windows machine and will produce real vectors (public-key hex
//! + signature hex) to be pasted into this file afterwards.
//!
//! What is pinned here:
//! * the frozen ADR-004 §2.8 B.4 conversions (72-byte `EccPublicBlob` →
//!   65-byte SEC1, `kid = SHA-256(SEC1)`, `DeviceProofPayloadV1` layout,
//!   38-byte protected header, COSE `Sig_structure` + SHA-256 digest);
//! * a full ES256 sign/verify round-trip over a precomputed digest;
//! * tamper failures (payload, signature, wrong key, bad lengths);
//! * the recorded outcomes of the 2026-11-21 fourth-round .NET对照 run
//!   (public export succeeded at exactly 72 bytes; private export was
//!   refused with ".NET: 不支持请求的操作。") as constants.

use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::SigningKey;
use qfcore_protocol::ksp_verify::{
    cose_sig_digest, device_kid, device_proof_payload_v1, ecc_public_blob_to_sec1,
    export_refusal_is_expected, protected_header_bytes, verify_device_proof,
    BCRYPT_ECDSA_PUBLIC_P256_MAGIC, DOTNET_FOURTH_ROUND_PRIV_EXPORT_MESSAGE,
    DOTNET_FOURTH_ROUND_PRIV_EXPORT_REFUSED, DOTNET_FOURTH_ROUND_PUB_BLOB_LEN, ECC_PUBLIC_BLOB_LEN,
    KID_LEN, SEC1_UNCOMPRESSED_LEN,
};
use sha2::{Digest, Sha256};

/// Synthetic deterministic test key. Fixed scalar, generated in-test
/// only; never a Windows KSP key, never secret material.
fn test_signing_key() -> SigningKey {
    SigningKey::from_slice(&[0x42u8; 32]).expect("fixed test scalar is a valid P-256 key")
}

/// The 72-byte `EccPublicBlob` for the test key: 8-byte header
/// (magic LE + cbKey 32 LE) + X 32 + Y 32, exactly as
/// `NCryptExportKey(BCRYPT_ECCPUBLIC_BLOB)` returns on Windows.
fn test_public_blob() -> [u8; ECC_PUBLIC_BLOB_LEN] {
    // p256 0.14: `VerifyingKey::to_encoded_point` is gone; `to_sec1_bytes`
    // returns the same 65-byte uncompressed SEC1 encoding (0x04 || X || Y).
    let sec1 = test_signing_key().verifying_key().to_sec1_bytes();
    let mut blob = [0u8; ECC_PUBLIC_BLOB_LEN];
    blob[0..4].copy_from_slice(&BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes());
    blob[4..8].copy_from_slice(&32u32.to_le_bytes());
    blob[8..40].copy_from_slice(&sec1[1..33]);
    blob[40..72].copy_from_slice(&sec1[33..65]);
    blob
}

fn test_sec1() -> [u8; SEC1_UNCOMPRESSED_LEN] {
    let sec1_bytes = test_signing_key().verifying_key().to_sec1_bytes();
    let mut sec1 = [0u8; SEC1_UNCOMPRESSED_LEN];
    sec1.copy_from_slice(&sec1_bytes);
    sec1
}

struct ProofInputs {
    nonce: [u8; 16],
    kid: [u8; KID_LEN],
    payload: Vec<u8>,
    protected: [u8; 38],
    digest: [u8; 32],
}

fn test_proof_inputs() -> ProofInputs {
    let nonce = [0xabu8; 16];
    let kid = device_kid(&test_sec1());
    let payload = device_proof_payload_v1("connection", &nonce, "dev-ksp-test", 1, &kid);
    let protected = protected_header_bytes(&kid);
    let digest = cose_sig_digest(&protected, &payload);
    ProofInputs {
        nonce,
        kid,
        payload,
        protected,
        digest,
    }
}

#[test]
fn s08a_sec1_conversion_matches_real_p256_key() {
    let blob = test_public_blob();
    let sec1 = ecc_public_blob_to_sec1(&blob).expect("72-byte test blob must convert");
    assert_eq!(sec1, test_sec1());
    assert_eq!(sec1[0], 0x04);
    assert_eq!(sec1.len(), SEC1_UNCOMPRESSED_LEN);
}

#[test]
fn s08a_sec1_conversion_rejects_bad_blobs() {
    let blob = test_public_blob();
    // Wrong length.
    assert!(ecc_public_blob_to_sec1(&blob[..71]).is_err());
    assert!(ecc_public_blob_to_sec1(&blob[..]).is_ok());
    let mut long = blob.to_vec();
    long.push(0);
    assert!(ecc_public_blob_to_sec1(&long).is_err());
    // Wrong magic.
    let mut bad_magic = blob;
    bad_magic[0] = 0x00;
    assert!(ecc_public_blob_to_sec1(&bad_magic).is_err());
    // Wrong cbKey.
    let mut bad_cbkey = blob;
    bad_cbkey[4..8].copy_from_slice(&16u32.to_le_bytes());
    assert!(ecc_public_blob_to_sec1(&bad_cbkey).is_err());
}

#[test]
fn s08a_kid_is_sha256_of_sec1() {
    let sec1 = test_sec1();
    let kid = device_kid(&sec1);
    let expected = Sha256::digest(sec1);
    assert_eq!(kid.as_slice(), expected.as_slice());
    assert_eq!(kid.len(), KID_LEN);
    // A different key gives a different kid.
    let other = SigningKey::from_slice(&[0x24u8; 32]).expect("second test scalar");
    let other_sec1_bytes = other.verifying_key().to_sec1_bytes();
    let mut other_sec1 = [0u8; SEC1_UNCOMPRESSED_LEN];
    other_sec1.copy_from_slice(&other_sec1_bytes);
    assert_ne!(device_kid(&other_sec1), kid);
}

#[test]
fn s08a_payload_layout_is_frozen() {
    let inputs = test_proof_inputs();
    let nonce = inputs.nonce;
    let kid = inputs.kid;
    let payload = inputs.payload;
    // LP4("qfcore.device-proof.v1") 26 + LP4("connection") 14 +
    // nonce 16 + LP4("dev-ksp-test") 16 + generation 8 + kid 32.
    assert_eq!(payload.len(), 26 + 14 + 16 + 16 + 8 + 32);
    assert_eq!(&payload[0..4], &22u32.to_be_bytes());
    assert_eq!(&payload[4..26], b"qfcore.device-proof.v1");
    assert_eq!(&payload[26..30], &10u32.to_be_bytes());
    assert_eq!(&payload[30..40], b"connection");
    assert_eq!(&payload[40..56], &nonce);
    assert_eq!(&payload[56..60], &12u32.to_be_bytes());
    assert_eq!(&payload[60..72], b"dev-ksp-test");
    assert_eq!(&payload[72..80], &1u64.to_be_bytes());
    assert_eq!(&payload[80..112], &kid);
    // Registration (generation 0, purpose "registration" = 12 bytes,
    // 2 longer than "connection"): same fields, generation field shifted
    // to [74..82], total length 114.
    let reg = device_proof_payload_v1("registration", &nonce, "dev-ksp-test", 0, &kid);
    assert_eq!(reg.len(), 114);
    assert_eq!(&reg[26..30], &12u32.to_be_bytes());
    assert_eq!(&reg[30..42], b"registration");
    assert_eq!(&reg[42..58], &nonce);
    assert_eq!(&reg[58..62], &12u32.to_be_bytes());
    assert_eq!(&reg[62..74], b"dev-ksp-test");
    assert_eq!(&reg[74..82], &0u64.to_be_bytes());
    assert_eq!(&reg[82..114], &kid);
}

#[test]
fn s08a_protected_header_layout_is_frozen() {
    let inputs = test_proof_inputs();
    let kid = inputs.kid;
    let protected = inputs.protected;
    assert_eq!(protected.len(), 38);
    assert_eq!(&protected[..6], &[0xa2, 0x01, 0x26, 0x04, 0x58, 0x20]);
    assert_eq!(&protected[6..], &kid);
}

#[test]
fn s08a_full_sign_verify_round_trip() {
    let inputs = test_proof_inputs();
    let payload = inputs.payload;
    let protected = inputs.protected;
    let digest = inputs.digest;
    let key = test_signing_key();
    let signature: p256::ecdsa::Signature = key.sign_prehash(&digest).expect("prehash sign");
    let sig_bytes = signature.to_bytes();
    assert_eq!(sig_bytes.len(), 64);
    let sec1 = test_sec1();
    verify_device_proof(&sec1, &digest, &sig_bytes).expect("round-trip must verify");
    // The digest is SHA-256 of the Sig_structure, not of the payload.
    assert_ne!(digest.as_slice(), Sha256::digest(&payload).as_slice());
    assert_eq!(
        digest,
        cose_sig_digest(&protected, &payload),
        "digest must be deterministic"
    );
}

#[test]
fn s08a_verify_rejects_tampering() {
    let inputs = test_proof_inputs();
    let payload = inputs.payload;
    let protected = inputs.protected;
    let digest = inputs.digest;
    let key = test_signing_key();
    let sig: p256::ecdsa::Signature = key.sign_prehash(&digest).expect("prehash sign");
    let sig_bytes = sig.to_bytes();
    let sec1 = test_sec1();
    // Tampered payload: same signature, different digest.
    let mut other_payload = payload.clone();
    other_payload[50] ^= 0x01;
    let other_digest = cose_sig_digest(&protected, &other_payload);
    assert_ne!(other_digest, digest);
    assert!(verify_device_proof(&sec1, &other_digest, &sig_bytes).is_err());
    // Tampered signature.
    let mut bad_sig = sig_bytes;
    bad_sig[10] ^= 0x01;
    assert!(verify_device_proof(&sec1, &digest, &bad_sig).is_err());
    // Wrong key.
    let other_key = SigningKey::from_slice(&[0x24u8; 32]).expect("second test scalar");
    let other_sig: p256::ecdsa::Signature = other_key.sign_prehash(&digest).expect("prehash sign");
    let other_sig = other_sig.to_bytes();
    assert!(verify_device_proof(&sec1, &digest, &other_sig).is_err());
    // Wrong lengths.
    assert!(verify_device_proof(&sec1, &digest, &sig_bytes[..63]).is_err());
    let mut bad_sec1 = sec1;
    bad_sec1[0] = 0x05;
    assert!(verify_device_proof(&bad_sec1, &digest, &sig_bytes).is_err());
}

#[test]
fn s08a_fourth_round_outcomes_are_pinned() {
    // 2026-11-21 fourth-round .NET对照 run (Tencent CVM, SYSTEM,
    // PowerShell 7.2.2): public export succeeded at exactly 72 bytes,
    // private export was refused with this message. No key bytes were
    // recorded in that run, so these pin outcomes, not vectors.
    assert_eq!(DOTNET_FOURTH_ROUND_PUB_BLOB_LEN, 72);
    assert_eq!(DOTNET_FOURTH_ROUND_PUB_BLOB_LEN, ECC_PUBLIC_BLOB_LEN);
    const {
        assert!(DOTNET_FOURTH_ROUND_PRIV_EXPORT_REFUSED);
    }
    assert_eq!(
        DOTNET_FOURTH_ROUND_PRIV_EXPORT_MESSAGE,
        "不支持请求的操作。"
    );
    // A 72-byte public blob converts, as the live run demonstrated.
    assert!(ecc_public_blob_to_sec1(&test_public_blob()).is_ok());
}

#[test]
fn s08a_export_refusal_codes() {
    // NTE_NOT_SUPPORTED (0x80090029) and NTE_BAD_KEY_STATE (0x8009000B)
    // are the expected policy refusals for a non-exportable key.
    assert!(export_refusal_is_expected(-2_146_893_783));
    assert!(export_refusal_is_expected(-2_146_893_813));
    // NTE_INVALID_PARAMETER (0x80090027) is NOT an expected refusal —
    // the earlier self-written probe failed with this code because of a
    // P/Invoke bug, not because the key was non-exportable.
    assert!(!export_refusal_is_expected(-2_146_893_785));
    // Success (0) is not a refusal at all.
    assert!(!export_refusal_is_expected(0));
}

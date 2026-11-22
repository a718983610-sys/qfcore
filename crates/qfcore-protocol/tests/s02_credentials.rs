//! Sprint 02 S-03 integration tests: credential issuance +
//! verification (COSE_Sign1 + Ed25519, alg -19).
//!
//! These tests exercise the public issuance / verification API only
//! (`credential.rs` + `signature.rs`); they do not open sockets.
//! The wire-level half of S-03 (credential presented inside a real
//! handshake) is covered by `tests/s02_handshake.rs`.
//!
//! All keys are TEST-ONLY fixed seeds. Nothing here is a production
//! issuance key, and no test writes a key anywhere.

use qfcore_protocol::authorization::{Action, Capability};
use qfcore_protocol::credential::{
    test_only_issuer_signing_key, test_only_issuer_verifying_key, verify_issued_authorization,
    CredentialVerificationError, IssuedAuthorization, SingleUseRegistry,
};
use qfcore_protocol::signature::{
    test_signing_key_from_seed, AuthorizationPayloadV1, SignatureError,
};
use qfcore_protocol::{AuthorizationSnapshot, Session, SessionEvent};

/// Fixed "now" (Unix ms) for deterministic validity windows.
const NOW: u64 = 1_700_000_000_000;

/// The standard test credential payload. Identical fields to the
/// Sprint 01 signature golden vector, so the canonical bytes below
/// are the same frozen bytes.
fn credential_payload() -> AuthorizationPayloadV1 {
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
        issued_at_ms: NOW,
        not_before_ms: NOW,
        expires_at_ms: NOW + 120_000,
        credential_id: [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ],
        has_unknown_security_field: false,
    }
}

/// Golden canonical bytes for `credential_payload()` (ADR-003 §2.9).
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

fn issue(payload: AuthorizationPayloadV1) -> IssuedAuthorization {
    IssuedAuthorization::issue(payload, &test_only_issuer_signing_key()).unwrap()
}

fn verify(
    issued: &IssuedAuthorization,
    now_ms: u64,
    registry: &mut SingleUseRegistry,
) -> Result<qfcore_protocol::credential::VerifiedAuthorization, CredentialVerificationError> {
    verify_issued_authorization(issued, &test_only_issuer_verifying_key(), now_ms, registry)
}

// --- S-03-T1: positive / negative test vectors ---------------------------

#[test]
fn s03_t1_canonical_bytes_are_fixed_and_deterministic() {
    // Fixed input -> fixed canonical bytes (golden vector).
    let encoded = credential_payload().encode_canonical().unwrap();
    assert_eq!(encoded, hex_decode(GOLDEN_CANONICAL_HEX));
    assert_eq!(encoded.len(), 186);
    // The same authorization object re-encodes identically, even when
    // the input capability order differs.
    let mut shuffled = credential_payload();
    shuffled.capabilities = vec![
        Capability::FileWrite,
        Capability::ViewDesktop,
        Capability::InputPointer,
    ];
    assert_eq!(shuffled.encode_canonical().unwrap(), encoded);
}

#[test]
fn s03_t1_valid_test_signature_verifies() {
    let issued = issue(credential_payload());
    let mut registry = SingleUseRegistry::new();
    let verified = verify(&issued, NOW, &mut registry).unwrap();
    assert_eq!(verified.payload(), &credential_payload());
    assert_eq!(registry.len(), 1);
    // The verified credential yields a snapshot granting exactly the
    // issued capabilities — nothing more.
    let snapshot = AuthorizationSnapshot::verified(&verified).unwrap();
    assert!(snapshot.grants(Action::ViewDesktop));
    assert!(snapshot.grants(Action::InputPointer));
    assert!(snapshot.grants(Action::FileWrite));
    assert!(!snapshot.grants(Action::InputKeyboard));
    assert!(!snapshot.grants(Action::AutomationExecute));
    assert_eq!(
        snapshot.capabilities(),
        vec![
            Capability::ViewDesktop,
            Capability::InputPointer,
            Capability::FileWrite
        ]
    );
}

// --- S-03-T2: tampering --------------------------------------------------

#[test]
fn s03_t2_field_mutations_fail_verification() {
    let issued = issue(credential_payload());
    // Each mutation carries its expected refusal: most fail the
    // signature, but extending the expiry past 120 s trips the
    // validity-window check first (which runs before any crypto).
    let mutations: Vec<(&str, AuthorizationPayloadV1, CredentialVerificationError)> = vec![
        (
            "device_id",
            {
                let mut p = credential_payload();
                p.device_id = "dev-2".to_string();
                p
            },
            CredentialVerificationError::Signature(SignatureError::InvalidSignature),
        ),
        (
            "account_id",
            {
                let mut p = credential_payload();
                p.account_id = "acct-2".to_string();
                p
            },
            CredentialVerificationError::Signature(SignatureError::InvalidSignature),
        ),
        (
            "capabilities",
            {
                let mut p = credential_payload();
                p.capabilities = vec![Capability::ViewDesktop, Capability::InputPointer];
                p
            },
            CredentialVerificationError::Signature(SignatureError::InvalidSignature),
        ),
        (
            "expires_at_ms",
            {
                let mut p = credential_payload();
                p.expires_at_ms += 1;
                p
            },
            CredentialVerificationError::ValidityTooLong,
        ),
        (
            "generation",
            {
                let mut p = credential_payload();
                p.generation = 2;
                p
            },
            CredentialVerificationError::Signature(SignatureError::InvalidSignature),
        ),
        (
            "session_id",
            {
                let mut p = credential_payload();
                p.session_id = [0xFF; 16];
                p
            },
            CredentialVerificationError::Signature(SignatureError::InvalidSignature),
        ),
        (
            "credential_id",
            {
                let mut p = credential_payload();
                p.credential_id = [0xFF; 16];
                p
            },
            CredentialVerificationError::Signature(SignatureError::InvalidSignature),
        ),
        (
            "issuer",
            {
                let mut p = credential_payload();
                p.issuer = "someone-else".to_string();
                p
            },
            CredentialVerificationError::Signature(SignatureError::InvalidSignature),
        ),
        (
            "kid",
            {
                let mut p = credential_payload();
                p.kid = "key-2026-11-b".to_string();
                p
            },
            CredentialVerificationError::Signature(SignatureError::WrongKeyId),
        ),
    ];
    for (name, mutated, expected) in mutations {
        // Same signature bytes, mutated payload: fresh registry per
        // case so the single-use burn cannot mask the signature error.
        let tampered =
            IssuedAuthorization::from_signed_parts(mutated, issued.sign1_bytes().to_vec());
        let mut registry = SingleUseRegistry::new();
        let error = verify(&tampered, NOW, &mut registry).unwrap_err();
        assert_eq!(error, expected, "{name} mutation must fail verification");
        // The canonical bytes must differ too, not only the signature.
        assert_ne!(
            tampered.payload().encode_canonical().unwrap(),
            credential_payload().encode_canonical().unwrap(),
            "{name} mutation must change the canonical bytes"
        );
    }
}

#[test]
fn s03_t2_tampered_signature_and_wrong_key_are_rejected() {
    let issued = issue(credential_payload());
    // Flipping a signature byte fails verification.
    let mut tampered_sign1 = issued.sign1_bytes().to_vec();
    let last = tampered_sign1.len() - 1;
    tampered_sign1[last] ^= 0x01;
    let tampered = IssuedAuthorization::from_signed_parts(credential_payload(), tampered_sign1);
    let mut registry = SingleUseRegistry::new();
    assert!(verify(&tampered, NOW, &mut registry).is_err());
    // A different verifying key fails verification.
    let other_key = test_signing_key_from_seed(&[0x43; 32]);
    let mut registry = SingleUseRegistry::new();
    assert_eq!(
        verify_issued_authorization(&issued, &other_key.verifying_key(), NOW, &mut registry),
        Err(CredentialVerificationError::Signature(
            SignatureError::InvalidSignature
        ))
    );
    // Garbage COSE bytes do not parse.
    let garbage = IssuedAuthorization::from_signed_parts(
        credential_payload(),
        b"not a cose structure".to_vec(),
    );
    let mut registry = SingleUseRegistry::new();
    assert_eq!(
        verify(&garbage, NOW, &mut registry),
        Err(CredentialVerificationError::Signature(
            SignatureError::InvalidCoseStructure
        ))
    );
}

#[test]
fn s03_t2_forbidden_payloads_cannot_be_issued() {
    // Unknown security field, duplicate capability, automation.execute
    // and an empty capability set all fail at issuance: a forbidden
    // credential can never be signed into existence.
    let mut payload = credential_payload();
    payload.has_unknown_security_field = true;
    assert_eq!(
        IssuedAuthorization::issue(payload, &test_only_issuer_signing_key()),
        Err(SignatureError::UnknownSecurityField)
    );
    let mut payload = credential_payload();
    payload.capabilities = vec![
        Capability::ViewDesktop,
        Capability::ViewDesktop,
        Capability::InputPointer,
    ];
    assert_eq!(
        IssuedAuthorization::issue(payload, &test_only_issuer_signing_key()),
        Err(SignatureError::DuplicateCapability)
    );
    let mut payload = credential_payload();
    payload.capabilities = vec![Capability::ViewDesktop, Capability::AutomationExecute];
    assert_eq!(
        IssuedAuthorization::issue(payload, &test_only_issuer_signing_key()),
        Err(SignatureError::ForbiddenCapability)
    );
    let mut payload = credential_payload();
    payload.capabilities = vec![];
    assert_eq!(
        IssuedAuthorization::issue(payload, &test_only_issuer_signing_key()),
        Err(SignatureError::EmptyCapabilities)
    );
    // An over-long validity window (over 120 s) is refused at
    // verification, before any signature check runs.
    let mut payload = credential_payload();
    payload.expires_at_ms = NOW + 120_001;
    let issued = issue(payload);
    let mut registry = SingleUseRegistry::new();
    assert_eq!(
        verify(&issued, NOW, &mut registry),
        Err(CredentialVerificationError::ValidityTooLong)
    );
    assert_eq!(
        CredentialVerificationError::ValidityTooLong.error_code(),
        "POLICY_DENIED"
    );
}

// --- S-03-T3: single use + expiry ----------------------------------------

#[test]
fn s03_t3_single_use_reuse_is_rejected() {
    let issued = issue(credential_payload());
    let mut registry = SingleUseRegistry::new();
    assert!(verify(&issued, NOW, &mut registry).is_ok());
    assert!(registry.is_consumed(&credential_payload().credential_id));
    // Second presentation — even in a "new session" — is a replay.
    assert_eq!(
        verify(&issued, NOW + 1, &mut registry),
        Err(CredentialVerificationError::AlreadyUsed)
    );
    assert_eq!(
        CredentialVerificationError::AlreadyUsed.error_code(),
        "NONCE_REPLAY"
    );
}

#[test]
fn s03_t3_expired_credential_is_rejected() {
    let issued = issue(credential_payload());
    // One millisecond before the deadline: still valid.
    let mut registry = SingleUseRegistry::new();
    assert!(verify(&issued, NOW + 119_999, &mut registry).is_ok());
    // Exactly at the deadline (now >= expires_at): expired.
    let issued = issue(credential_payload());
    let mut registry = SingleUseRegistry::new();
    assert_eq!(
        verify(&issued, NOW + 120_000, &mut registry),
        Err(CredentialVerificationError::Expired)
    );
    assert_eq!(
        CredentialVerificationError::Expired.error_code(),
        "SESSION_EXPIRED"
    );
    // A credential presented before its not-before time is refused.
    let mut payload = credential_payload();
    payload.not_before_ms = NOW + 60_000;
    let issued = issue(payload);
    let mut registry = SingleUseRegistry::new();
    assert_eq!(
        verify(&issued, NOW, &mut registry),
        Err(CredentialVerificationError::NotYetValid)
    );
}

#[test]
fn s03_t3_failed_presentation_still_burns_the_credential() {
    // A failed presentation (wrong verifying key) burns the id: the
    // correct key cannot use it afterwards either.
    let issued = issue(credential_payload());
    let mut registry = SingleUseRegistry::new();
    let other_key = test_signing_key_from_seed(&[0x43; 32]);
    assert_eq!(
        verify_issued_authorization(&issued, &other_key.verifying_key(), NOW, &mut registry),
        Err(CredentialVerificationError::Signature(
            SignatureError::InvalidSignature
        ))
    );
    assert_eq!(
        verify(&issued, NOW, &mut registry),
        Err(CredentialVerificationError::AlreadyUsed)
    );
}

#[test]
fn s03_t3_registration_challenge_sixty_second_boundary() {
    // The 60 s registration challenge obeys the same single-use +
    // boundary rule at the registry level (M-03 real layer).
    let mut registry = SingleUseRegistry::new();
    assert!(registry
        .present([9u8; 16], 5_000, 60_000, 5_000 + 59_999)
        .is_ok());
    let mut registry = SingleUseRegistry::new();
    assert_eq!(
        registry.present([9u8; 16], 5_000, 60_000, 5_000 + 60_000),
        Err(qfcore_protocol::CredentialError::Expired)
    );
}

// --- S-03-T4: read-only capability snapshot -------------------------------

fn reach_input_ready_with_snapshot(session: &mut Session, snapshot: AuthorizationSnapshot) {
    // The snapshot must bind this session's own id: the test
    // credential is issued for exactly this session.
    debug_assert_eq!(snapshot.session_id(), session.session_id());
    session.attach_authorization(snapshot);
    for event in [
        SessionEvent::AuthorizationApproved,
        SessionEvent::ConnectRequested,
        SessionEvent::TransportEstablished,
        SessionEvent::FrameDecoded,
        SessionEvent::InputChannelReady,
    ] {
        session.apply(event).unwrap();
    }
    assert_eq!(session.state(), qfcore_protocol::SessionState::InputReady);
}

#[test]
fn s03_t4_snapshot_is_read_only_and_cannot_expand() {
    // Issue the credential for this model's session id so the snapshot
    // binds it.
    let mut session = Session::new();
    let session_id = session.session_id();
    let mut payload = credential_payload();
    payload.session_id = session_id;
    let issued = issue(payload);
    let mut registry = SingleUseRegistry::new();
    let verified = verify(&issued, NOW, &mut registry).unwrap();
    let snapshot = AuthorizationSnapshot::verified(&verified).unwrap();

    reach_input_ready_with_snapshot(&mut session, snapshot);
    // Granted actions work; ungranted actions are denied.
    assert!(session.authorize_action(Action::ViewDesktop).is_ok());
    assert!(session.authorize_action(Action::FileWrite).is_ok());
    assert_eq!(
        session.authorize_action(Action::InputKeyboard),
        Err(qfcore_protocol::InputRejection::PolicyDenied)
    );
    // automation.execute is denied even as an attempt: no capability
    // can ever authorize it in v1 (F-05).
    assert_eq!(
        session.authorize_action(Action::AutomationExecute),
        Err(qfcore_protocol::InputRejection::PolicyDenied)
    );
    // There is no API to add a capability to an attached snapshot.
    // Attaching a new snapshot replaces it wholesale — here with a
    // narrower one, which narrows (never expands) the session.
    let narrow = AuthorizationSnapshot::synthetic(
        "acct-1",
        "dev-1",
        session_id,
        1,
        &[Capability::ViewDesktop],
        [1u8; 16],
        0,
        120_000,
    )
    .unwrap();
    session.attach_authorization(narrow);
    assert!(session.authorize_action(Action::ViewDesktop).is_ok());
    assert_eq!(
        session.authorize_action(Action::FileWrite),
        Err(qfcore_protocol::InputRejection::PolicyDenied)
    );
    let _ = session;
}

#[test]
fn s03_t4_automation_execute_credential_is_refused_at_the_device() {
    // A credential erroneously carrying automation.execute cannot be
    // issued (T2), so it can never reach a device — and a synthetic
    // snapshot cannot carry it either. The device side therefore has
    // no path that grants it; this asserts the refusal at both layers.
    let mut payload = credential_payload();
    payload.capabilities = vec![Capability::ViewDesktop, Capability::AutomationExecute];
    assert_eq!(
        IssuedAuthorization::issue(payload, &test_only_issuer_signing_key()),
        Err(SignatureError::ForbiddenCapability)
    );
    assert_eq!(
        SignatureError::ForbiddenCapability.reason(),
        "AUTOMATION_EXECUTE_FORBIDDEN"
    );
    assert_eq!(
        AuthorizationSnapshot::synthetic(
            "acct-1",
            "dev-1",
            [0u8; 16],
            1,
            &[Capability::ViewDesktop, Capability::AutomationExecute],
            [1u8; 16],
            0,
            120_000,
        ),
        Err(qfcore_protocol::authorization::AuthorizationError::AutomationExecuteForbidden)
    );
}

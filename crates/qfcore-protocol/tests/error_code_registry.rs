//! Spider audit B-08..B-18 regression coverage: one error-code
//! registry, containment, detail redaction, family separation and
//! protocol_code coverage for every protocol-layer error variant
//! (B-18: previously only a subset of variants was ever asserted).

use qfcore_protocol::contract::{
    contain_wire_error_code, is_registered_wire_error_code, sanitize_wire_error_detail,
    wire_error_retryable, REGISTERED_EXTENSION_ERROR_CODES, REQUIRED_ERROR_CODES,
};
use qfcore_protocol::file_transfer::FileTransferError;
use qfcore_protocol::product::error_code_catalog;
use qfcore_protocol::resume::ResumeError;
use qfcore_protocol::InputRejection;

#[test]
fn registry_catalog_and_retryable_agree() {
    let catalog = error_code_catalog();
    for code in REQUIRED_ERROR_CODES
        .iter()
        .chain(REGISTERED_EXTENSION_ERROR_CODES.iter())
    {
        assert!(catalog.contains(code), "{code} not catalogued");
        assert!(is_registered_wire_error_code(code), "{code} not registered");
        assert!(
            wire_error_retryable(code).is_some(),
            "{code} has no retryability verdict"
        );
        assert_eq!(contain_wire_error_code(code), *code);
    }
    // No duplicates in the catalog.
    let mut sorted = catalog.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), catalog.len(), "duplicate catalog codes");
    // B-10: sentinel is not a wire code.
    assert!(!catalog.contains(&"ERROR_CODE_UNSPECIFIED"));
    assert!(!is_registered_wire_error_code("ERROR_CODE_UNSPECIFIED"));
}

#[test]
fn containment_is_one_rule_for_every_receiver() {
    // B-13.
    assert_eq!(contain_wire_error_code("FILE_POLICY"), "POLICY_DENIED");
    assert_eq!(contain_wire_error_code(""), "POLICY_DENIED");
    assert_eq!(contain_wire_error_code("policy_denied"), "POLICY_DENIED");
    assert_eq!(
        contain_wire_error_code("ERROR_CODE_UNSPECIFIED"),
        "INTERNAL_ERROR"
    );
    assert_eq!(contain_wire_error_code("UNSPECIFIED"), "INTERNAL_ERROR");
    assert_eq!(
        contain_wire_error_code("RECOVERY_DENIED"),
        "RECOVERY_DENIED"
    );
    assert_eq!(wire_error_retryable("NOT_A_REAL_CODE"), None);
}

#[test]
fn detail_sanitization_redacts_paths_and_bounds_length() {
    // B-11.
    assert_eq!(
        sanitize_wire_error_detail("open /home/user/secret.txt: denied"),
        "detail redacted"
    );
    assert_eq!(
        sanitize_wire_error_detail("open C:\\Users\\x\\secret.txt"),
        "detail redacted"
    );
    assert_eq!(sanitize_wire_error_detail("lease expired"), "lease expired");
    assert_eq!(
        sanitize_wire_error_detail("transfer terminated (cancelled/revoked/session ended)"),
        "transfer terminated (cancelled/revoked/session ended)"
    );
    assert_eq!(sanitize_wire_error_detail("a\nb\tc"), "a b c");
    // B3-02: secrets are redacted first, so a secret-bearing
    // detail stays readable (not wholesale-redacted for a slash
    // inside the secret value) and never leaks the secret.
    for (input, leaked) in [
        ("auth failed token=abc123secret", "abc123secret"),
        ("auth failed token=abc/def.txt", "abc/def"),
        ("cb?x=1&token=abc123secret", "abc123secret"),
        ("password hunter2secret", "hunter2secret"),
        ("otp=123456", "123456"),
        (
            "Authorization: Basic dXNlcjpodW50ZXIyc2VjcmV0",
            "dXNlcjpodW50ZXIyc2VjcmV0",
        ),
        (
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue123",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        ),
        (
            "connect https://alice:hunter2secret@example.com/cb",
            "hunter2secret",
        ),
    ] {
        let out = sanitize_wire_error_detail(input);
        assert!(!out.contains(leaked), "{input} -> {out}");
        assert!(out.contains("[REDACTED]"), "{input} -> {out}");
        assert_ne!(out, "detail redacted", "{input} wholesale-redacted");
    }
    // B3-02: relative paths of >=2 segments are wholesale-redacted
    // even without a file extension or leading slash.
    for input in [
        "open config/credentials failed",
        "open relative/path/to/file failed",
        "open secrets/prod/key failed",
        "open config\\secret failed",
        "open ~/secrets/prod failed",
    ] {
        assert_eq!(
            sanitize_wire_error_detail(input),
            "detail redacted",
            "{input}"
        );
    }
    let long = "x".repeat(1000);
    let out = sanitize_wire_error_detail(&long);
    assert!(
        out.chars().count() <= 259,
        "detail not bounded: {}",
        out.len()
    );
}

#[test]
fn every_file_transfer_variant_has_distinct_family_code() {
    // B-12/B-18: all variants, exact codes.
    let cases: Vec<(FileTransferError, &str, bool)> = vec![
        (
            FileTransferError::InvalidFileName("x".into()),
            "MALFORMED_FRAME",
            false,
        ),
        (
            FileTransferError::InvalidManifest("x".into()),
            "MALFORMED_FRAME",
            false,
        ),
        (
            FileTransferError::HashMismatch {
                index: 0,
                expected_hex: "a".into(),
                actual_hex: "b".into(),
            },
            "FILE_INTEGRITY_ERROR",
            false,
        ),
        (
            FileTransferError::FileHashMismatch {
                expected_hex: "a".into(),
                actual_hex: "b".into(),
            },
            "FILE_INTEGRITY_ERROR",
            false,
        ),
        (
            FileTransferError::IncompleteTransfer {
                confirmed: 1,
                total: 2,
            },
            "TRANSFER_INCOMPLETE",
            true,
        ),
        (
            FileTransferError::ChunkOutOfRange { index: 9, total: 2 },
            "MALFORMED_FRAME",
            false,
        ),
        (
            FileTransferError::ChunkLengthMismatch {
                index: 0,
                expected: 4,
                actual: 3,
            },
            "MALFORMED_FRAME",
            false,
        ),
        (FileTransferError::Cancelled, "FILE_TRANSFER_STATE", false),
        (
            FileTransferError::AlreadyFinished,
            "FILE_TRANSFER_STATE",
            false,
        ),
        (
            FileTransferError::PathDenied("PATH_TRAVERSAL"),
            "POLICY_DENIED",
            false,
        ),
        (FileTransferError::Io("disk".into()), "FILE_IO_ERROR", false),
    ];
    for (err, code, retryable) in cases {
        assert_eq!(err.protocol_code(), code, "{err:?}");
        assert_eq!(wire_error_retryable(code), Some(retryable), "{code}");
        assert!(
            error_code_catalog().contains(&code),
            "{code} not catalogued"
        );
    }
}

#[test]
fn every_resume_and_input_variant_code_is_registered() {
    // B-08/B-18.
    for (err, code) in [
        (ResumeError::WrongGeneration, "SEQUENCE_VIOLATION"),
        (ResumeError::SessionClosed, "SESSION_EXPIRED"),
        (ResumeError::NotReady, "INPUT_NOT_READY"),
        (ResumeError::DuplicateChunk, "SEQUENCE_VIOLATION"),
        (ResumeError::SkippedChunk, "SEQUENCE_VIOLATION"),
        (ResumeError::ChunkHashMismatch, "MALFORMED_FRAME"),
        (ResumeError::ChunkLengthMismatch, "MALFORMED_FRAME"),
        (ResumeError::ManifestInvalid, "MALFORMED_FRAME"),
        (ResumeError::AlreadyComplete, "SEQUENCE_VIOLATION"),
        (ResumeError::FileHashMismatch, "MALFORMED_FRAME"),
    ] {
        assert_eq!(err.code(), code, "{err:?}");
        assert!(is_registered_wire_error_code(code));
    }
    for (rej, code) in [
        (InputRejection::SessionExpired, "SESSION_EXPIRED"),
        (InputRejection::NotInputReady, "INPUT_NOT_READY"),
        (InputRejection::LeaseExpired, "LEASE_EXPIRED"),
        (InputRejection::GenerationMismatch, "SEQUENCE_VIOLATION"),
        (InputRejection::NonceReplay, "NONCE_REPLAY"),
        (InputRejection::SequenceViolation, "SEQUENCE_VIOLATION"),
        (InputRejection::PolicyDenied, "POLICY_DENIED"),
    ] {
        assert_eq!(rej.error_code(), code, "{rej:?}");
        assert!(is_registered_wire_error_code(code));
    }
}

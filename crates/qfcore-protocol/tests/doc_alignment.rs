//! Spider audit D-06/D-09/D-10/D-11 (2026-12-14): documentation
//! must not drift from the code again. The product error-code
//! catalog is locked against both docs that enumerate it, and the
//! wiring-honesty statements (library-only, not wired into the
//! binaries) plus the updated legacy gaps are pinned so a future
//! edit cannot silently re-overstate them.

use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("repo root")
        .to_path_buf()
}

fn read_doc(name: &str) -> String {
    std::fs::read_to_string(workspace_root().join("docs").join(name))
        .unwrap_or_else(|e| panic!("docs/{name} must exist: {e}"))
}

/// D-06/D-11: every catalogued code appears in both enumerating
/// docs; INTERNAL_ERROR (on the wire via the handshake carrier)
/// is registered and never auto-retryable.
#[test]
fn error_catalog_matches_docs() {
    let product_api = read_doc("PRODUCT-API.md");
    let mapping = read_doc("ERROR-CODE-MAPPING.md");
    for code in qfcore_protocol::product::error_code_catalog() {
        assert!(
            product_api.contains(code),
            "docs/PRODUCT-API.md missing catalogued code {code}"
        );
        assert!(
            mapping.contains(code),
            "docs/ERROR-CODE-MAPPING.md missing catalogued code {code}"
        );
        assert!(
            qfcore_protocol::contract::wire_error_retryable(code).is_some(),
            "{code} missing from wire_error_retryable registry"
        );
    }
    assert_eq!(
        qfcore_protocol::contract::wire_error_retryable("INTERNAL_ERROR"),
        Some(false),
        "internal failures must never auto-retry"
    );
}

/// D-09: PRODUCTION-TLS / RELEASE must state the library-only,
/// not-wired-into-binaries reality instead of implying the
/// production paths already run.
#[test]
fn wiring_honesty_statements_present() {
    let tls = read_doc("PRODUCTION-TLS.md");
    assert!(
        tls.contains("库外零引用") && tls.contains("未接线"),
        "PRODUCTION-TLS.md must state production TLS is library-only / not wired"
    );
    let release = read_doc("RELEASE.md");
    assert!(
        release.contains("库外零引用") && release.contains("未接进"),
        "RELEASE.md must state release machinery is library-only / not wired"
    );
}

/// D-10: legacy gaps reflect current code (input channel decided,
/// transparent relay stage 3 wired but not default, Windows real
/// machine partially accepted) and the stale claims are gone.
#[test]
fn legacy_mapping_gaps_current() {
    let legacy = read_doc("LEGACY-MAPPING.md");
    for present in [
        "输入独立通道已定版",
        "透明中继阶段 3 已接线",
        "真机部分验收",
    ] {
        assert!(
            legacy.contains(present),
            "LEGACY-MAPPING.md missing: {present}"
        );
    }
    for stale in ["二选一未定", "透明中继合同未落地", "真机未验（P0-14）"] {
        assert!(
            !legacy.contains(stale),
            "LEGACY-MAPPING.md still carries stale claim: {stale}"
        );
    }
}

/// Takeover 2026-12-15 (error-code consistency, reverse
/// direction): every SCREAMING_SNAKE token in the mapping doc
/// is either a catalogued error code or an explicitly listed
/// non-code (message type, constant, sentinel, internal name).
/// A new code documented but never registered fails here.
#[test]
fn mapping_doc_tokens_are_registered_or_listed() {
    const NON_CODES: &[&str] = &[
        "ERROR_CODE_UNSPECIFIED", // proto sentinel, documented as never on wire
        "FILE_POLICY",            // internal reason() name, never on wire
        "INPUT_RECEIPT",
        "OFFER_RESPONSE",
        "OPEN_REQ",
        "RECOVER_OK",
        "RECOVER_REQ",
        "SESSION_CLOSE",
        "MEMORY_PIPE_CAPACITY",
        "PRODUCT_EXTENSION_ERROR_CODES",
        "PROTOCOL_ERROR_CODES",
        "REGISTERED_EXTENSION_ERROR_CODES",
    ];
    let catalog = qfcore_protocol::product::error_code_catalog();
    let mapping = read_doc("ERROR-CODE-MAPPING.md");
    for token in mapping
        .split(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
        .filter(|t| {
            t.len() > 3
                && t.contains('_')
                && !t.ends_with('_')
                && t.starts_with(|c: char| c.is_ascii_uppercase())
        })
    {
        assert!(
            catalog.contains(&token) || NON_CODES.contains(&token),
            "docs/ERROR-CODE-MAPPING.md token {token} is neither a catalogued code nor a listed non-code"
        );
    }
}

/// Takeover 2026-12-15 (doc-code consistency): capability names
/// from the catalog appear in PRODUCT-API, and the takeover
/// honesty notes stay in their docs.
#[test]
fn capability_catalog_and_takeover_notes_in_docs() {
    let product_api = read_doc("PRODUCT-API.md");
    for info in qfcore_protocol::product::capability_catalog() {
        assert!(
            product_api.contains(info.name),
            "docs/PRODUCT-API.md missing capability {}",
            info.name
        );
    }
    assert!(read_doc("DIAGNOSTICS.md").contains("Redaction coverage"));
    assert!(read_doc("MEDIA-PIPELINE.md").contains("hold-down"));
    assert!(read_doc("RELEASE.md").contains("Update crash recovery"));
}

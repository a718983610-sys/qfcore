//! Account token on AUTH_REQ. The server must verify the signature.
//! A token that only has the right shape, a signature from the wrong
//! key, or a self-reported account that disagrees with the signed
//! claims are all refused, and so is omitting the token entirely
//! outside the dev self-assert triple gate (A1-1). These fail if
//! AUTH_REQ only checks the token's shape or trusts the client's
//! account id. Device admission (the allowlist) is not what
//! these tests exercise.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use qfcore_controller::{Controller, ControllerError, ServerAuth};
use qfcore_protocol::credential::TEST_ISSUER_SEED;
use qfcore_protocol::Capability;
use qfcore_server::{
    issue_account_token, AccountTokenClaims, AllowlistAuthorizer, Server, ServerConfig,
    ServerHandle, SignedTokenAccountAuthority,
};
use qfcore_session::{Session, SessionConfig};
use qfcore_transport::TestTls;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn claims_for(account: &str) -> AccountTokenClaims {
    let now = now_unix();
    AccountTokenClaims {
        kid: "qfremote-test".into(),
        token_id: format!("tok-{account}"),
        account_id: account.into(),
        session_id: format!("sess-{account}"),
        issued_at_unix: now.saturating_sub(5),
        expires_at_unix: now + 3600,
        bindings: Vec::new(),
    }
}

fn start(pin: bool, signing: &SigningKey, dev_self_assert: bool) -> ServerHandle {
    let mut authorizer = AllowlistAuthorizer::new();
    authorizer.allow("alice", "dev-1", &[Capability::ViewDesktop]);
    authorizer.allow("bob", "dev-1", &[Capability::ViewDesktop]);
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        TestTls::generate().expect("tls"),
        SigningKey::from_bytes(&TEST_ISSUER_SEED),
        Arc::new(authorizer),
    );
    config.allow_dev_self_assert = dev_self_assert;
    if pin {
        let authority = SignedTokenAccountAuthority::new();
        assert!(authority.pin_key("qfremote-test", signing.verifying_key()));
        config.account_token_authority = Arc::new(authority);
    }
    Server::start_detached(config).expect("server")
}

async fn auth(
    handle: &ServerHandle,
    account: &str,
    token: Option<&str>,
) -> Result<Controller, ControllerError> {
    let (controller_side, server_side) = Session::pair_memory(SessionConfig::default());
    handle.serve_session(server_side);
    Controller::from_session(
        controller_side,
        ServerAuth {
            account_id: account.into(),
            credential: None,
            account_token: token.map(str::to_string),
        },
    )
    .await
}

fn remote_detail(err: &ControllerError) -> &str {
    match err {
        ControllerError::Remote { detail, .. } => detail,
        other => panic!("expected remote refusal, got {other}"),
    }
}

fn expect_refused(result: Result<Controller, ControllerError>, what: &str) -> ControllerError {
    match result {
        Err(err) => err,
        Ok(_) => panic!("{what}: server authenticated the client"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_token_authenticates_as_the_token_account() {
    let signing = SigningKey::from_bytes(&[9u8; 32]);
    let handle = start(true, &signing, false);
    let token = issue_account_token(&signing, &claims_for("alice")).unwrap();
    let mut controller = auth(&handle, "alice", Some(&token))
        .await
        .expect("signed token");
    assert_eq!(controller.account_id, "alice");
    let devices = controller
        .list_devices()
        .await
        .expect("list as verified account");
    assert!(devices.is_empty());
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shape_only_token_is_rejected() {
    let signing = SigningKey::from_bytes(&[9u8; 32]);
    let handle = start(true, &signing, false);
    let token = issue_account_token(&signing, &claims_for("alice")).unwrap();
    // Canonical claims stay (non-empty, account_id present) and the
    // 64-byte signature is replaced with zeros. A check of hex
    // length, claims, and account_id would accept this. Signature
    // verification must not.
    let mut shape_only = token;
    let sig_hex = 128;
    assert!(shape_only.len() > sig_hex);
    shape_only.replace_range(shape_only.len() - sig_hex.., &"00".repeat(64));
    let err = expect_refused(
        auth(&handle, "alice", Some(&shape_only)).await,
        "shape is not proof",
    );
    assert_eq!(err.code(), "AUTH_REQUIRED");
    assert!(
        remote_detail(&err).contains("account token rejected"),
        "{err}"
    );
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_signature_is_rejected() {
    let signing = SigningKey::from_bytes(&[9u8; 32]);
    let handle = start(true, &signing, false);
    let other = SigningKey::from_bytes(&[8u8; 32]);
    let token = issue_account_token(&other, &claims_for("alice")).unwrap();
    let err = expect_refused(auth(&handle, "alice", Some(&token)).await, "wrong key");
    assert_eq!(err.code(), "AUTH_REQUIRED");
    assert!(
        remote_detail(&err).contains("account token rejected"),
        "{err}"
    );
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mismatched_self_reported_account_is_rejected() {
    let signing = SigningKey::from_bytes(&[9u8; 32]);
    let handle = start(true, &signing, false);
    let token = issue_account_token(&signing, &claims_for("alice")).unwrap();
    // bob is allowlisted. A server that trusts the self-reported
    // account would AUTH_OK as bob. A server that ignores the
    // mismatch and adopts the token account would answer alice,
    // which is not AUTH_REQUIRED.
    let err = expect_refused(auth(&handle, "bob", Some(&token)).await, "mismatch");
    assert_eq!(err.code(), "AUTH_REQUIRED", "{err}");
    assert!(remote_detail(&err).contains("does not match"), "{err}");
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn presented_token_is_not_downgraded_to_self_report() {
    let signing = SigningKey::from_bytes(&[9u8; 32]);
    let handle = start(false, &signing, false);
    let token = issue_account_token(&signing, &claims_for("alice")).unwrap();
    let err = expect_refused(auth(&handle, "alice", Some(&token)).await, "no pinned key");
    assert_eq!(err.code(), "AUTH_REQUIRED", "{err}");
    assert!(
        remote_detail(&err).contains("account token rejected"),
        "{err}"
    );
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_token_is_rejected_when_key_pinned() {
    // A1-1: pinning an account key makes the token mandatory.
    // Omitting it and self-reporting an allowlisted account
    // must not authenticate, even with the dev opt-in set.
    let signing = SigningKey::from_bytes(&[9u8; 32]);
    for dev_self_assert in [false, true] {
        let handle = start(true, &signing, dev_self_assert);
        let err = expect_refused(auth(&handle, "alice", None).await, "pinned key, no token");
        assert_eq!(err.code(), "AUTH_REQUIRED", "{err}");
        assert!(
            remote_detail(&err).contains("account token required"),
            "{err}"
        );
        handle.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_token_is_rejected_without_dev_opt_in() {
    // A1-1: non-dev (no explicit opt-in) refuses tokenless
    // self-report even when no key is pinned.
    let signing = SigningKey::from_bytes(&[9u8; 32]);
    let handle = start(false, &signing, false);
    let err = expect_refused(auth(&handle, "alice", None).await, "no token, no dev");
    assert_eq!(err.code(), "AUTH_REQUIRED", "{err}");
    assert!(
        remote_detail(&err).contains("account token required"),
        "{err}"
    );
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_self_assert_needs_opt_in_debug_and_no_pin() {
    // The one surviving tokenless path: explicit dev opt-in,
    // debug build (this test), and no pinned key.
    let signing = SigningKey::from_bytes(&[9u8; 32]);
    let handle = start(false, &signing, true);
    let controller = auth(&handle, "alice", None).await.expect("dev self-assert");
    assert_eq!(controller.account_id, "alice");
    handle.shutdown();
}

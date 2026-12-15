//! `qfcore-ca` ceremony CLI: root -> intermediate -> leaf -> pin
//! rotation, CRL revocation, plus the private-key custody guards
//! (no overwrite, refused inside a git worktree).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use qfcore_transport::{CertificatePin, ProductionTls, ProductionTlsConfig, StaticIssuer};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qfcore-ca-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qfcore-ca"))
        .args(args)
        .output()
        .expect("run qfcore-ca")
}

fn run_ok(args: &[&str]) -> String {
    let output = run(args);
    assert!(
        output.status.success(),
        "qfcore-ca {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn path(dir: &Path, name: &str) -> String {
    dir.join(name).to_string_lossy().into_owned()
}

#[test]
fn ceremony_and_pin_rotation() {
    let dir = temp_dir("ceremony");
    run_ok(&[
        "root",
        "--cn",
        "QFRemote Root CA",
        "--out-cert",
        &path(&dir, "root.der"),
        "--out-key",
        &path(&dir, "root.key.der"),
    ]);
    run_ok(&[
        "intermediate",
        "--root-cert",
        &path(&dir, "root.der"),
        "--root-key",
        &path(&dir, "root.key.der"),
        "--cn",
        "QFRemote Issuing CA",
        "--out-cert",
        &path(&dir, "issuing.der"),
        "--out-key",
        &path(&dir, "issuing.key.der"),
    ]);
    let leaf_out = run_ok(&[
        "leaf",
        "--intermediate-cert",
        &path(&dir, "issuing.der"),
        "--intermediate-key",
        &path(&dir, "issuing.key.der"),
        "--name",
        "relay.example.invalid",
        "--out-cert",
        &path(&dir, "leaf.der"),
        "--out-key",
        &path(&dir, "leaf.key.der"),
    ]);
    let pin = run_ok(&["pin", "--cert", &path(&dir, "leaf.der")]);
    let pin = pin.trim();
    assert_eq!(pin.len(), 64);
    assert!(leaf_out.contains(pin), "leaf output publishes its pin");

    // Private keys are 0600 on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["root.key.der", "issuing.key.der", "leaf.key.der"] {
            let mode = std::fs::metadata(dir.join(name))
                .expect("key metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name} must be 0600");
        }
    }

    // No overwrite of ceremony artifacts.
    let again = run(&[
        "root",
        "--cn",
        "QFRemote Root CA",
        "--out-cert",
        &path(&dir, "root.der"),
        "--out-key",
        &path(&dir, "root2.key.der"),
    ]);
    assert!(!again.status.success());

    // Pin rotation overlap then retire.
    run_ok(&[
        "pins",
        "init",
        "--file",
        &path(&dir, "pins.txt"),
        "--pin",
        pin,
    ]);
    run_ok(&[
        "leaf",
        "--intermediate-cert",
        &path(&dir, "issuing.der"),
        "--intermediate-key",
        &path(&dir, "issuing.key.der"),
        "--name",
        "relay.example.invalid",
        "--out-cert",
        &path(&dir, "leaf2.der"),
        "--out-key",
        &path(&dir, "leaf2.key.der"),
    ]);
    let pin2 = run_ok(&["pin", "--cert", &path(&dir, "leaf2.der")]);
    let pin2 = pin2.trim();
    assert_ne!(pin, pin2);
    run_ok(&[
        "pins",
        "begin-rotation",
        "--file",
        &path(&dir, "pins.txt"),
        "--pin",
        pin2,
    ]);
    let shown = run_ok(&["pins", "show", "--file", &path(&dir, "pins.txt")]);
    assert!(shown.contains(pin) && shown.contains(pin2));
    run_ok(&[
        "pins",
        "complete-rotation",
        "--file",
        &path(&dir, "pins.txt"),
        "--pin",
        pin2,
    ]);
    let shown = run_ok(&["pins", "show", "--file", &path(&dir, "pins.txt")]);
    assert!(shown.contains(pin2) && !shown.contains(pin));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn private_key_refused_inside_git_worktree() {
    let dir = temp_dir("repo-guard");
    std::fs::create_dir_all(dir.join(".git")).expect("fake .git");
    let refused = run(&[
        "root",
        "--cn",
        "QFRemote Root CA",
        "--out-cert",
        &path(&dir, "root.der"),
        "--out-key",
        &path(&dir, "root.key.der"),
    ]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("git worktree"),
        "refusal explains itself"
    );
    assert!(!dir.join("root.key.der").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

fn read(dir: &Path, name: &str) -> Vec<u8> {
    std::fs::read(dir.join(name)).expect(name)
}

/// CLI-issued CRLs feed the production verifier: a leaf the CRL
/// lists is rejected, a leaf it does not list is accepted. The
/// check is the same WebPKI verifier the handshake installs.
#[test]
fn crl_rejects_revoked_leaf_and_accepts_valid_leaf() {
    let dir = temp_dir("crl");
    run_ok(&[
        "root",
        "--cn",
        "QFRemote Root CA",
        "--out-cert",
        &path(&dir, "root.der"),
        "--out-key",
        &path(&dir, "root.key.der"),
        "--allow-in-repo",
    ]);
    run_ok(&[
        "intermediate",
        "--root-cert",
        &path(&dir, "root.der"),
        "--root-key",
        &path(&dir, "root.key.der"),
        "--cn",
        "QFRemote Issuing CA",
        "--out-cert",
        &path(&dir, "issuing.der"),
        "--out-key",
        &path(&dir, "issuing.key.der"),
        "--allow-in-repo",
    ]);
    run_ok(&[
        "leaf",
        "--intermediate-cert",
        &path(&dir, "issuing.der"),
        "--intermediate-key",
        &path(&dir, "issuing.key.der"),
        "--name",
        "relay.example.invalid",
        "--out-cert",
        &path(&dir, "good.der"),
        "--out-key",
        &path(&dir, "good.key.der"),
        "--allow-in-repo",
    ]);
    run_ok(&[
        "leaf",
        "--intermediate-cert",
        &path(&dir, "issuing.der"),
        "--intermediate-key",
        &path(&dir, "issuing.key.der"),
        "--name",
        "relay.example.invalid",
        "--out-cert",
        &path(&dir, "revoked.der"),
        "--out-key",
        &path(&dir, "revoked.key.der"),
        "--allow-in-repo",
    ]);
    run_ok(&[
        "crl",
        "--kind",
        "root",
        "--cert",
        &path(&dir, "root.der"),
        "--key",
        &path(&dir, "root.key.der"),
        "--out",
        &path(&dir, "root.crl"),
    ]);
    run_ok(&[
        "crl",
        "--kind",
        "intermediate",
        "--cert",
        &path(&dir, "issuing.der"),
        "--key",
        &path(&dir, "issuing.key.der"),
        "--revoke-cert",
        &path(&dir, "revoked.der"),
        "--out",
        &path(&dir, "issuing.crl"),
    ]);
    let again = run(&[
        "crl",
        "--kind",
        "intermediate",
        "--cert",
        &path(&dir, "issuing.der"),
        "--key",
        &path(&dir, "issuing.key.der"),
        "--out",
        &path(&dir, "issuing.crl"),
    ]);
    assert!(
        !again.status.success(),
        "CRL output must not be overwritten"
    );

    let good = read(&dir, "good.der");
    let revoked = read(&dir, "revoked.der");
    let issuing = read(&dir, "issuing.der");
    let root = read(&dir, "root.der");
    let good_key = read(&dir, "good.key.der");
    let issuer = StaticIssuer::new(vec![good.clone(), issuing.clone()], good_key).expect("issuer");
    let tls = ProductionTls::from_issuer(
        &issuer,
        ProductionTlsConfig {
            server_name: "relay.example.invalid".to_owned(),
            pins: vec![
                CertificatePin::from_cert_der(&good),
                CertificatePin::from_cert_der(&revoked),
            ],
            roots_der: vec![root],
            crls_der: vec![read(&dir, "root.crl"), read(&dir, "issuing.crl")],
            ocsp_der: Vec::new(),
        },
    )
    .expect("production tls");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let now = i64::try_from(now).expect("clock");
    tls.verify_server_certificate(&good, &[&issuing], "relay.example.invalid", now)
        .expect("valid leaf accepted");
    let rejected = tls
        .verify_server_certificate(&revoked, &[&issuing], "relay.example.invalid", now)
        .expect_err("revoked leaf rejected");
    let rendered = rejected.to_string();
    assert!(
        rendered.contains("invalid peer certificate: Revoked"),
        "expected a revocation rejection, got {rejected}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The `ocsp` subcommand writes a response the production verifier
/// accepts when the status is good, and refuses when a revoked
/// response for the same serial is also configured. Empty of this
/// serial is not enough: both the leaf and the intermediate need
/// an in-window good response. This is not a handshake staple and
/// not a network fetch.
#[test]
fn ocsp_cli_good_leaf_accepted_and_revoked_leaf_refused() {
    let dir = temp_dir("ocsp");
    run_ok(&[
        "root",
        "--cn",
        "QFRemote Root CA",
        "--out-cert",
        &path(&dir, "root.der"),
        "--out-key",
        &path(&dir, "root.key.der"),
        "--allow-in-repo",
    ]);
    run_ok(&[
        "intermediate",
        "--root-cert",
        &path(&dir, "root.der"),
        "--root-key",
        &path(&dir, "root.key.der"),
        "--cn",
        "QFRemote Issuing CA",
        "--out-cert",
        &path(&dir, "issuing.der"),
        "--out-key",
        &path(&dir, "issuing.key.der"),
        "--allow-in-repo",
    ]);
    run_ok(&[
        "leaf",
        "--intermediate-cert",
        &path(&dir, "issuing.der"),
        "--intermediate-key",
        &path(&dir, "issuing.key.der"),
        "--name",
        "relay.example.invalid",
        "--out-cert",
        &path(&dir, "good.der"),
        "--out-key",
        &path(&dir, "good.key.der"),
        "--allow-in-repo",
    ]);
    run_ok(&[
        "crl",
        "--kind",
        "root",
        "--cert",
        &path(&dir, "root.der"),
        "--key",
        &path(&dir, "root.key.der"),
        "--out",
        &path(&dir, "root.crl"),
    ]);
    run_ok(&[
        "crl",
        "--kind",
        "intermediate",
        "--cert",
        &path(&dir, "issuing.der"),
        "--key",
        &path(&dir, "issuing.key.der"),
        "--out",
        &path(&dir, "issuing.crl"),
    ]);
    let ocsp_out = run_ok(&[
        "ocsp",
        "--kind",
        "intermediate",
        "--cert",
        &path(&dir, "issuing.der"),
        "--key",
        &path(&dir, "issuing.key.der"),
        "--subject",
        &path(&dir, "good.der"),
        "--status",
        "good",
        "--out",
        &path(&dir, "good.ocsp"),
    ]);
    assert!(
        ocsp_out.contains("rustls does not validate a handshake staple"),
        "{ocsp_out}"
    );
    run_ok(&[
        "ocsp",
        "--kind",
        "root",
        "--cert",
        &path(&dir, "root.der"),
        "--key",
        &path(&dir, "root.key.der"),
        "--subject",
        &path(&dir, "issuing.der"),
        "--status",
        "good",
        "--out",
        &path(&dir, "issuing.ocsp"),
    ]);
    run_ok(&[
        "ocsp",
        "--kind",
        "intermediate",
        "--cert",
        &path(&dir, "issuing.der"),
        "--key",
        &path(&dir, "issuing.key.der"),
        "--subject",
        &path(&dir, "good.der"),
        "--status",
        "revoked",
        "--out",
        &path(&dir, "revoked.ocsp"),
    ]);
    let again = run(&[
        "ocsp",
        "--kind",
        "intermediate",
        "--cert",
        &path(&dir, "issuing.der"),
        "--key",
        &path(&dir, "issuing.key.der"),
        "--subject",
        &path(&dir, "good.der"),
        "--status",
        "good",
        "--out",
        &path(&dir, "good.ocsp"),
    ]);
    assert!(
        !again.status.success(),
        "OCSP output must not be overwritten"
    );

    let good = read(&dir, "good.der");
    let issuing = read(&dir, "issuing.der");
    let root = read(&dir, "root.der");
    let good_key = read(&dir, "good.key.der");
    let issuer = StaticIssuer::new(vec![good.clone(), issuing.clone()], good_key).expect("issuer");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let now = i64::try_from(now).expect("clock");
    let tls = ProductionTls::from_issuer(
        &issuer,
        ProductionTlsConfig {
            server_name: "relay.example.invalid".to_owned(),
            pins: vec![CertificatePin::from_cert_der(&good)],
            roots_der: vec![root],
            crls_der: vec![read(&dir, "root.crl"), read(&dir, "issuing.crl")],
            ocsp_der: vec![read(&dir, "good.ocsp"), read(&dir, "issuing.ocsp")],
        },
    )
    .expect("production tls");
    tls.verify_server_certificate(&good, &[&issuing], "relay.example.invalid", now)
        .expect("good OCSP accepts");
    let refused = ProductionTls::from_issuer(
        &issuer,
        ProductionTlsConfig {
            server_name: "relay.example.invalid".to_owned(),
            pins: vec![CertificatePin::from_cert_der(&good)],
            roots_der: vec![read(&dir, "root.der")],
            crls_der: vec![read(&dir, "root.crl"), read(&dir, "issuing.crl")],
            ocsp_der: vec![
                read(&dir, "revoked.ocsp"),
                read(&dir, "issuing.ocsp"),
                read(&dir, "good.ocsp"),
            ],
        },
    )
    .expect("production tls");
    let rejected = refused
        .verify_server_certificate(&good, &[&issuing], "relay.example.invalid", now)
        .expect_err("revoked OCSP must not lose to a good response");
    assert!(
        rejected.to_string().contains("Revoked"),
        "expected revocation, got {rejected}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

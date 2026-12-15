//! `qfcore-release-sign` CLI: keygen -> sign -> verify, rotation
//! provisioning, and the private-key custody guards.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use qfcore_protocol::release::{BuildManifest, ReleaseArtifact, TestResults};
use qfcore_protocol::update::Version;
use sha2::{Digest, Sha256};

fn temp_dir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("qfcore-release-sign-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qfcore-release-sign"))
        .args(args)
        .output()
        .expect("run qfcore-release-sign")
}

fn run_ok(args: &[&str]) -> String {
    let output = run(args);
    assert!(
        output.status.success(),
        "qfcore-release-sign {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn path(dir: &Path, name: &str) -> String {
    dir.join(name).to_string_lossy().into_owned()
}

fn write_manifest(dir: &Path) -> String {
    let manifest = BuildManifest {
        version: Version::parse("3.1.0").expect("version"),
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
            sha256: Sha256::digest(b"bin!")
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            size: 4,
        }],
    };
    let file = path(dir, "manifest.txt");
    std::fs::write(&file, manifest.canonical_text().expect("canonical")).expect("write manifest");
    file
}

#[test]
fn keygen_sign_verify_and_rotation() {
    let dir = temp_dir("flow");
    let manifest = write_manifest(&dir);
    let keygen_out = run_ok(&[
        "keygen",
        "--out",
        &path(&dir, "release.key"),
        "--provisioning-out",
        &path(&dir, "release-keys.txt"),
    ]);
    assert!(keygen_out.contains("qfcore-release-"));
    // The provisioning manifest is public material only.
    let provisioning = std::fs::read_to_string(dir.join("release-keys.txt")).expect("provisioning");
    assert!(!provisioning.contains("seed"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("release.key"))
            .expect("key metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "private key must be 0600");
    }

    run_ok(&[
        "sign",
        "--key",
        &path(&dir, "release.key"),
        "--manifest",
        &manifest,
        "--out",
        &path(&dir, "manifest.sig"),
    ]);
    let verified = run_ok(&[
        "verify",
        "--provisioning",
        &path(&dir, "release-keys.txt"),
        "--manifest",
        &manifest,
        "--signature",
        &path(&dir, "manifest.sig"),
    ]);
    assert!(verified.contains("signature valid"));

    // Tampered manifest fails verification.
    let tampered = path(&dir, "manifest-tampered.txt");
    let text = std::fs::read_to_string(&manifest).expect("manifest text");
    std::fs::write(&tampered, text.replace("3.1.0", "3.1.1")).expect("tampered");
    let refused = run(&[
        "verify",
        "--provisioning",
        &path(&dir, "release-keys.txt"),
        "--manifest",
        &tampered,
        "--signature",
        &path(&dir, "manifest.sig"),
    ]);
    assert!(!refused.status.success());

    // Rotation: next key published, then old retired.
    run_ok(&[
        "keygen",
        "--out",
        &path(&dir, "release-next.key"),
        "--provisioning-out",
        &path(&dir, "next-only.txt"),
    ]);
    run_ok(&[
        "provision",
        "--out",
        &path(&dir, "overlap.txt"),
        "--key",
        &format!("{}:active", path(&dir, "release.key")),
        "--key",
        &format!("{}:next", path(&dir, "release-next.key")),
    ]);
    run_ok(&[
        "verify",
        "--provisioning",
        &path(&dir, "overlap.txt"),
        "--manifest",
        &manifest,
        "--signature",
        &path(&dir, "manifest.sig"),
    ]);
    run_ok(&[
        "provision",
        "--out",
        &path(&dir, "rotated.txt"),
        "--key",
        &format!("{}:retired", path(&dir, "release.key")),
        "--key",
        &format!("{}:active", path(&dir, "release-next.key")),
    ]);
    let retired = run(&[
        "verify",
        "--provisioning",
        &path(&dir, "rotated.txt"),
        "--manifest",
        &manifest,
        "--signature",
        &path(&dir, "manifest.sig"),
    ]);
    assert!(!retired.status.success());
    assert!(String::from_utf8_lossy(&retired.stderr).contains("retired"));

    // No overwrite of the private key.
    let again = run(&[
        "keygen",
        "--out",
        &path(&dir, "release.key"),
        "--provisioning-out",
        &path(&dir, "again.txt"),
    ]);
    assert!(!again.status.success());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn private_key_refused_inside_git_worktree() {
    let dir = temp_dir("repo-guard");
    std::fs::create_dir_all(dir.join(".git")).expect("fake .git");
    let refused = run(&[
        "keygen",
        "--out",
        &path(&dir, "release.key"),
        "--provisioning-out",
        &path(&dir, "release-keys.txt"),
    ]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("git worktree"));
    assert!(!dir.join("release.key").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

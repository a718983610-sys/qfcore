//! `qfcore-ca` ceremony CLI: root -> intermediate -> leaf -> pin
//! rotation, plus the private-key custody guards (no overwrite,
//! refused inside a git worktree).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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

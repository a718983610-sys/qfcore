//! Custody CLI for account tokens. Not an account service and not
//! a P0-01 close.

use std::process::Command;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_qfcore-account"))
}

fn temp(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("qfcore-account-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn keygen_issue_show_and_refuse_automation() {
    let dir = temp("cli");
    let key = dir.join("account.key");
    let token = dir.join("token.txt");
    let output = bin()
        .args(["keygen", "--out", key.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let again = bin()
        .args(["keygen", "--out", key.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !again.status.success(),
        "must not overwrite the private key"
    );

    let issued = bin()
        .args([
            "issue",
            "--key",
            key.to_str().unwrap(),
            "--kid",
            "lab-kid",
            "--token-id",
            "tok-1",
            "--account",
            "alice",
            "--session",
            "sess-1",
            "--issued-at",
            "1000",
            "--expires-at",
            "9000",
            "--bind",
            "dev-1:view.desktop,audio.listen",
            "--out",
            token.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        issued.status.success(),
        "{}",
        String::from_utf8_lossy(&issued.stderr)
    );
    assert!(
        String::from_utf8_lossy(&issued.stdout).contains("not a P0-01"),
        "{}",
        String::from_utf8_lossy(&issued.stdout)
    );

    let shown = bin()
        .args(["show", "--token", token.to_str().unwrap()])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&shown.stdout);
    assert!(
        shown.status.success(),
        "{}",
        String::from_utf8_lossy(&shown.stderr)
    );
    assert!(text.contains("signature: not checked"));
    assert!(text.contains("account: alice"));
    assert!(text.contains("view.desktop"));
    assert!(text.contains("P0-01: not closed"));

    let refused = bin()
        .args([
            "issue",
            "--key",
            key.to_str().unwrap(),
            "--kid",
            "lab-kid",
            "--token-id",
            "tok-2",
            "--account",
            "alice",
            "--session",
            "sess-2",
            "--issued-at",
            "1000",
            "--expires-at",
            "9000",
            "--bind",
            "dev-1:automation.execute",
            "--out",
            dir.join("no.txt").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("never grantable"));
    let _ = std::fs::remove_dir_all(&dir);
}

//! Update channel end-to-end (takeover 2026-12-15): manifest
//! text -> signature -> apply -> manager restart -> rollback,
//! plus crash-mid-apply recovery. Library-level; no network,
//! no production signing key (test key only, registered).
use qfcore_protocol::update::{
    sign_manifest, test_update_signing_key, Ed25519ManifestVerifier, UpdateManager, UpdateManifest,
    Version,
};
use sha2::{Digest, Sha256};

fn manifest(version: &str, artifact: &[u8]) -> UpdateManifest {
    let text = format!(
        "version={version}\nsha256={}\nsize={}\nmin_compatible=0.1.0\n",
        Sha256::digest(artifact)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        artifact.len()
    );
    UpdateManifest::parse(&text).unwrap()
}

#[test]
fn update_channel_full_cycle_and_crash_recovery() {
    let dir = std::env::temp_dir().join(format!("qfcore-update-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let verifier = Ed25519ManifestVerifier::new(test_update_signing_key().verifying_key());
    for (v, bytes) in [("1.0.0", &b"one"[..]), ("2.0.0", &b"two"[..])] {
        let m = manifest(v, bytes);
        let sig = sign_manifest(&test_update_signing_key(), &m);
        // Fresh manager each time: state survives process restart.
        UpdateManager::new(&dir)
            .apply_update(&m, &sig, bytes, &verifier, 0)
            .unwrap();
    }
    let mgr = UpdateManager::new(&dir);
    assert_eq!(
        mgr.current_version().unwrap(),
        Some(Version::parse("2.0.0").unwrap())
    );
    assert_eq!(mgr.rollback(0).unwrap(), Version::parse("1.0.0").unwrap());
    assert_eq!(std::fs::read(dir.join("current.bin")).unwrap(), b"one");

    // Simulate crash mid-apply: current renamed away, temp left.
    std::fs::rename(dir.join("current.bin"), dir.join("previous.bin")).unwrap();
    std::fs::rename(dir.join("current.version"), dir.join("previous.version")).unwrap();
    std::fs::write(dir.join("current.tmp"), b"partial").unwrap();
    assert!(mgr.recover().unwrap(), "restore must happen");
    assert_eq!(std::fs::read(dir.join("current.bin")).unwrap(), b"one");
    assert!(!dir.join("current.tmp").exists());
    assert!(!mgr.recover().unwrap(), "second recover is a no-op");
    let _ = std::fs::remove_dir_all(&dir);
}

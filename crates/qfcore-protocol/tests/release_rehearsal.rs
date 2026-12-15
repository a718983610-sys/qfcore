//! Release-package signing rehearsal.
//!
//! REHEARSAL ONLY. The key is created in a temp directory and
//! deleted before the test returns. Test counts in the manifest
//! are this drill's own checks, not a claim that workspace CI is
//! green. Production policy is expected to refuse the manifest
//! because `not_run` is not zero. Nothing here is a release
//! candidate and nothing is deployed.

use std::fs;

use ed25519_dalek::SigningKey;
use qfcore_protocol::release::{
    sign_release_manifest, verify_release_bundle, BuildManifest, Ed25519ReleaseVerifier,
    ExpectedSource, ReleaseArtifact, ReleaseError, ReleaseManager, ReleasePolicy, TestResults,
};
use qfcore_protocol::release_signing::{
    ReleaseKeyProvisioning, ReleaseKeyStatus, ReleaseSigningError, ReleaseSigningKey,
};
use qfcore_protocol::update::Version;
use sha2::{Digest, Sha256};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn rehearsal_signs_tampers_retires_and_rolls_back() {
    println!("REHEARSAL ONLY — not a release candidate, not a production ceremony");
    let dir = std::env::temp_dir().join(format!("qfcore-release-rehearsal-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("keys")).unwrap();
    fs::create_dir_all(dir.join("install/identity")).unwrap();
    fs::write(dir.join("install/identity/keep"), b"keep-me").unwrap();

    let custody = ReleaseSigningKey::generate().expect("os random");
    let private_path = dir.join("keys/rehearsal.key");
    fs::write(&private_path, custody.render_private_key_file()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&private_path).unwrap().permissions();
        perms.set_mode(0o600);
        fs::set_permissions(&private_path, perms).unwrap();
        assert_eq!(
            fs::metadata(&private_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let signing = SigningKey::from_bytes(&custody.seed_bytes());

    let artifact = b"rehearsal-payload-v1".to_vec();
    // Counts below are this drill's declared results, not a census
    // of assert macros and not an observation of workspace CI.
    // not_run stays 1 so Production policy must refuse.
    let manifest = BuildManifest {
        version: Version::parse("0.1.0-alpha").unwrap(),
        commit: "e3c5826ed6dc1d28d13168d4e1e49cb7f7ba3aa3".into(),
        tree: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        rustc: "rehearsal".into(),
        cargo: "rehearsal".into(),
        protoc: "rehearsal".into(),
        features: Vec::new(),
        platform: "linux".into(),
        target: "x86_64-unknown-linux-gnu".into(),
        profile: "rehearsal".into(),
        tests: TestResults {
            passed: 6,
            failed: 0,
            ignored: 0,
            not_run: 1,
        },
        artifacts: vec![ReleaseArtifact {
            name: "rehearsal.bin".into(),
            sha256: hex(&Sha256::digest(&artifact)),
            size: artifact.len() as u64,
        }],
    };
    let signature = sign_release_manifest(&signing, &manifest).unwrap();
    let verifier = Ed25519ReleaseVerifier::production(signing.verifying_key(), custody.key_id());
    let refused = verify_release_bundle(
        &manifest,
        &signature,
        "rehearsal.bin",
        &artifact,
        &verifier,
        ReleasePolicy::Production,
        &ExpectedSource::default(),
    );
    assert!(
        matches!(refused, Err(ReleaseError::TestsNotGreen)),
        "production policy must refuse not_run, got {refused:?}"
    );
    let verified = verify_release_bundle(
        &manifest,
        &signature,
        "rehearsal.bin",
        &artifact,
        &verifier,
        ReleasePolicy::Development,
        &ExpectedSource::default(),
    )
    .expect("development rehearsal verifies");
    assert_eq!(verified.key_id, custody.key_id());

    let mut tampered = artifact.clone();
    tampered[0] ^= 1;
    assert!(verify_release_bundle(
        &manifest,
        &signature,
        "rehearsal.bin",
        &tampered,
        &verifier,
        ReleasePolicy::Development,
        &ExpectedSource::default(),
    )
    .is_err());

    // A trust set with only a retired key is malformed: provisioning
    // requires at least one active key. Rotation retires the key
    // that signed this manifest and publishes a successor as active.
    // The old signature must then fail as RetiredKey, not as a
    // generic bad signature. The successor is also a rehearsal key.
    assert!(ReleaseKeyProvisioning::new(vec![
        custody.provisioning_entry(ReleaseKeyStatus::Retired)
    ])
    .is_err());
    let successor = ReleaseSigningKey::generate().expect("successor");
    let rotated = ReleaseKeyProvisioning::new(vec![
        custody.provisioning_entry(ReleaseKeyStatus::Retired),
        successor.provisioning_entry(ReleaseKeyStatus::Active),
    ])
    .expect("rotated rehearsal provisioning");
    assert!(matches!(
        rotated.verify_any(&manifest, &signature),
        Err(ReleaseSigningError::RetiredKey)
    ));
    let successor_sig = successor.sign_manifest(&manifest).expect("successor sign");
    assert_eq!(
        rotated
            .verify_any(&manifest, &successor_sig)
            .expect("active successor"),
        successor.key_id()
    );

    let manager = ReleaseManager::new(dir.join("install"));
    manager
        .install(&verified, &artifact, 0)
        .expect("install rehearsal artifact");
    assert_eq!(
        fs::read(dir.join("install/identity/keep")).unwrap(),
        b"keep-me"
    );
    let next_bytes = b"rehearsal-payload-v2".to_vec();
    let mut next = manifest.clone();
    next.version = Version::parse("0.1.1").unwrap();
    next.artifacts[0].sha256 = hex(&Sha256::digest(&next_bytes));
    next.artifacts[0].size = next_bytes.len() as u64;
    let next_sig = sign_release_manifest(&signing, &next).unwrap();
    let next_verified = verify_release_bundle(
        &next,
        &next_sig,
        "rehearsal.bin",
        &next_bytes,
        &verifier,
        ReleasePolicy::Development,
        &ExpectedSource::default(),
    )
    .unwrap();
    manager.install(&next_verified, &next_bytes, 0).unwrap();
    let rolled = manager.rollback(0).unwrap();
    assert_eq!(rolled, Version::parse("0.1.0-alpha").unwrap());
    assert_eq!(fs::read(dir.join("install/current.bin")).unwrap(), artifact);
    assert_eq!(
        fs::read(dir.join("install/identity/keep")).unwrap(),
        b"keep-me"
    );

    fs::remove_dir_all(&dir).unwrap();
    assert!(
        !private_path.exists(),
        "rehearsal private key must be deleted"
    );
    println!("REHEARSAL ONLY complete; private key deleted; CI was not observed");
}

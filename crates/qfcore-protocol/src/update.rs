//! Update and rollback mechanism (total-review P1-16), local logic
//! only: nothing here contacts a real update server.
//!
//! A release is described by an [`UpdateManifest`]: version, artifact
//! SHA-256, artifact size, and the minimum currently-installed
//! version the update may be applied from. The manifest is signed;
//! verification goes through the [`ManifestVerifier`] interface so
//! production can plug in the real release key. The only key in this
//! tree is a FIXED TEST KEY ([`test_update_signing_key`]) — it is
//! NOT a production key and must never authorize a real update.
//!
//! Install layout inside one directory:
//! `current.bin` / `current.version` (installed artifact) and
//! `previous.bin` / `previous.version` (the retained prior release,
//! kept for rollback). Replacement is atomic per file: write a temp
//! file in the same directory, fsync, then `rename` over the target;
//! the outgoing current release becomes `previous` first, so a
//! rollback target always exists after a successful update.
//!
//! Session handling during update (registered semantics): an update
//! is never applied under live sessions. [`UpdateManager::plan`]
//! returns [`UpdatePlan::DrainThenRestart`] while sessions are
//! active — stop accepting new sessions, drain (or cleanly close)
//! the active ones, then apply and restart. Only with zero active
//! sessions may the artifact be swapped.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Domain separator for manifest signatures.
pub const UPDATE_MANIFEST_DOMAIN: &str = "qfcore.update-manifest.v1";

/// Fixed TEST seed for update-manifest signing in tests.
/// NOT a production key; never authorize a real update with it.
pub const TEST_UPDATE_SEED: [u8; 32] = [0x51; 32];

/// The fixed test signing key (see [`TEST_UPDATE_SEED`]).
pub fn test_update_signing_key() -> SigningKey {
    SigningKey::from_bytes(&TEST_UPDATE_SEED)
}

/// A dotted numeric version (`1.2.3`, optional `-suffix` ignored for
/// ordering except that a suffixed build sorts before the release).
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Version {
    parts: [u64; 3],
    prerelease: bool,
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // A prerelease sorts before the same-numbered release.
        self.parts
            .cmp(&other.parts)
            .then(other.prerelease.cmp(&self.prerelease))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Version {
    pub fn parse(text: &str) -> Result<Version, UpdateError> {
        let (core, prerelease) = match text.split_once('-') {
            Some((core, _)) => (core, true),
            None => (text, false),
        };
        let mut parts = [0u64; 3];
        let mut count = 0;
        for piece in core.split('.') {
            if count == 3 || piece.is_empty() || !piece.bytes().all(|b| b.is_ascii_digit()) {
                return Err(UpdateError::MalformedManifest);
            }
            parts[count] = piece.parse().map_err(|_| UpdateError::MalformedManifest)?;
            count += 1;
        }
        if count == 0 {
            return Err(UpdateError::MalformedManifest);
        }
        Ok(Version { parts, prerelease })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}{}",
            self.parts[0],
            self.parts[1],
            self.parts[2],
            if self.prerelease { "-pre" } else { "" }
        )
    }
}

/// Signed description of one release artifact.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct UpdateManifest {
    pub version: Version,
    /// Lowercase hex SHA-256 of the artifact bytes.
    pub artifact_sha256: String,
    pub artifact_size: u64,
    /// Oldest installed version this update may be applied from.
    pub min_compatible: Version,
}

impl UpdateManifest {
    /// Canonical bytes covered by the signature.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        format!(
            "{UPDATE_MANIFEST_DOMAIN}\nversion={}\nsha256={}\nsize={}\nmin_compatible={}\n",
            self.version, self.artifact_sha256, self.artifact_size, self.min_compatible
        )
        .into_bytes()
    }

    /// Text form (`key=value` lines); [`UpdateManifest::parse`] is
    /// its inverse. Unknown or missing keys are rejected.
    pub fn to_text(&self) -> String {
        String::from_utf8(self.canonical_bytes())
            .expect("canonical manifest is ASCII")
            .replacen(&format!("{UPDATE_MANIFEST_DOMAIN}\n"), "", 1)
    }

    pub fn parse(text: &str) -> Result<UpdateManifest, UpdateError> {
        let (mut version, mut sha, mut size, mut min) = (None, None, None, None);
        for line in text.lines() {
            let (key, value) = line.split_once('=').ok_or(UpdateError::MalformedManifest)?;
            match key {
                "version" => version = Some(Version::parse(value)?),
                "sha256" => sha = Some(value.to_string()),
                "size" => {
                    size = Some(
                        value
                            .parse::<u64>()
                            .map_err(|_| UpdateError::MalformedManifest)?,
                    )
                }
                "min_compatible" => min = Some(Version::parse(value)?),
                _ => return Err(UpdateError::MalformedManifest),
            }
        }
        let sha = sha.ok_or(UpdateError::MalformedManifest)?;
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(UpdateError::MalformedManifest);
        }
        Ok(UpdateManifest {
            version: version.ok_or(UpdateError::MalformedManifest)?,
            artifact_sha256: sha.to_ascii_lowercase(),
            artifact_size: size.ok_or(UpdateError::MalformedManifest)?,
            min_compatible: min.ok_or(UpdateError::MalformedManifest)?,
        })
    }
}

/// Signature verification interface. Production supplies the real
/// release verifying key; tests use the fixed test key above.
pub trait ManifestVerifier {
    fn verify(&self, manifest: &UpdateManifest, signature: &[u8]) -> Result<(), UpdateError>;
}

/// Ed25519 manifest verifier.
pub struct Ed25519ManifestVerifier {
    key: VerifyingKey,
}

impl Ed25519ManifestVerifier {
    pub fn new(key: VerifyingKey) -> Self {
        Self { key }
    }
}

impl ManifestVerifier for Ed25519ManifestVerifier {
    fn verify(&self, manifest: &UpdateManifest, signature: &[u8]) -> Result<(), UpdateError> {
        let signature =
            Signature::from_slice(signature).map_err(|_| UpdateError::SignatureInvalid)?;
        self.key
            .verify(&manifest.canonical_bytes(), &signature)
            .map_err(|_| UpdateError::SignatureInvalid)
    }
}

/// Sign a manifest (release tooling / tests).
pub fn sign_manifest(key: &SigningKey, manifest: &UpdateManifest) -> Vec<u8> {
    key.sign(&manifest.canonical_bytes()).to_bytes().to_vec()
}

#[derive(Debug)]
pub enum UpdateError {
    MalformedManifest,
    SignatureInvalid,
    HashMismatch,
    SizeMismatch,
    /// Installed version is older than `min_compatible`.
    Incompatible,
    /// Update version is not newer than the installed version
    /// (downgrades go through rollback, never through update).
    NotNewer,
    /// Sessions are still active; drain before applying.
    SessionsActive,
    /// No retained previous release to roll back to.
    NoPreviousVersion,
    Io(std::io::Error),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateError::Io(e) => write!(f, "update io error: {e}"),
            other => write!(f, "update rejected: {other:?}"),
        }
    }
}

impl std::error::Error for UpdateError {}

impl From<std::io::Error> for UpdateError {
    fn from(e: std::io::Error) -> Self {
        UpdateError::Io(e)
    }
}

/// What applying an update requires right now.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum UpdatePlan {
    /// No live sessions: swap the artifact and restart.
    ApplyNow,
    /// Sessions are live: stop accepting new ones, drain/close the
    /// active ones, then apply and restart. Never swap underneath
    /// a live session.
    DrainThenRestart { active_sessions: usize },
}

/// Local install directory manager (see module docs for layout).
pub struct UpdateManager {
    dir: PathBuf,
}

impl UpdateManager {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Crash recovery (takeover 2026-12-15): an interrupted apply
    /// can leave no `current.bin` (renamed to previous, new one
    /// not yet written) and stray temp files. Restore the
    /// retained release as current and clear temps. Returns true
    /// if a restore happened. Never invents an artifact.
    pub fn recover(&self) -> Result<bool, UpdateError> {
        for tmp in [
            "current.tmp",
            "previous.tmp",
            "current.swap-tmp",
            "previous.swap-tmp",
        ] {
            let _ = fs::remove_file(self.path(tmp));
        }
        if !self.path("current.bin").exists() && self.path("previous.bin").exists() {
            rename_replace(&self.path("previous.bin"), &self.path("current.bin"))?;
            if self.path("previous.version").exists() {
                rename_replace(
                    &self.path("previous.version"),
                    &self.path("current.version"),
                )?;
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Installed version, if any artifact is present.
    pub fn current_version(&self) -> Result<Option<Version>, UpdateError> {
        read_version(&self.path("current.version"))
    }

    /// Retained rollback version, if any.
    pub fn previous_version(&self) -> Result<Option<Version>, UpdateError> {
        read_version(&self.path("previous.version"))
    }

    /// Registered session semantics: live sessions must drain
    /// before the artifact swap.
    pub fn plan(&self, active_sessions: usize) -> UpdatePlan {
        if active_sessions == 0 {
            UpdatePlan::ApplyNow
        } else {
            UpdatePlan::DrainThenRestart { active_sessions }
        }
    }

    /// Verify and install `artifact` per `manifest`. Any failed
    /// check (signature, size, hash, compatibility, not-newer,
    /// live sessions) rejects the update and leaves the installed
    /// artifact untouched.
    pub fn apply_update(
        &self,
        manifest: &UpdateManifest,
        signature: &[u8],
        artifact: &[u8],
        verifier: &dyn ManifestVerifier,
        active_sessions: usize,
    ) -> Result<(), UpdateError> {
        verifier.verify(manifest, signature)?;
        if artifact.len() as u64 != manifest.artifact_size {
            return Err(UpdateError::SizeMismatch);
        }
        if hex(&Sha256::digest(artifact)) != manifest.artifact_sha256 {
            return Err(UpdateError::HashMismatch);
        }
        if let Some(current) = self.current_version()? {
            if current < manifest.min_compatible {
                return Err(UpdateError::Incompatible);
            }
            if manifest.version <= current {
                return Err(UpdateError::NotNewer);
            }
        }
        if active_sessions > 0 {
            return Err(UpdateError::SessionsActive);
        }
        fs::create_dir_all(&self.dir)?;
        self.recover()?;
        // Retain the outgoing release as the rollback target.
        if self.path("current.bin").exists() {
            rename_replace(&self.path("current.bin"), &self.path("previous.bin"))?;
            rename_replace(
                &self.path("current.version"),
                &self.path("previous.version"),
            )?;
        }
        atomic_write(&self.path("current.bin"), artifact)?;
        atomic_write(
            &self.path("current.version"),
            manifest.version.to_string().as_bytes(),
        )?;
        Ok(())
    }

    /// Roll back to the retained previous release, swapping current
    /// and previous so the rollback itself is reversible.
    /// Returns the version now installed.
    pub fn rollback(&self, active_sessions: usize) -> Result<Version, UpdateError> {
        if active_sessions > 0 {
            return Err(UpdateError::SessionsActive);
        }
        self.recover()?;
        let previous = self
            .previous_version()?
            .ok_or(UpdateError::NoPreviousVersion)?;
        if !self.path("previous.bin").exists() {
            return Err(UpdateError::NoPreviousVersion);
        }
        swap_files(&self.path("current.bin"), &self.path("previous.bin"))?;
        swap_files(
            &self.path("current.version"),
            &self.path("previous.version"),
        )?;
        Ok(previous)
    }
}

/// `--rollback-update <dir>` command handling shared by binaries.
/// Returns `None` when the flag is absent.
pub fn run_rollback_command(args: &[String]) -> Option<Result<Version, UpdateError>> {
    let pos = args.iter().position(|a| a == "--rollback-update")?;
    let dir = args.get(pos + 1)?;
    Some(UpdateManager::new(dir).rollback(0))
}

fn read_version(path: &Path) -> Result<Option<Version>, UpdateError> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(Version::parse(text.trim())?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(UpdateError::Io(e)),
    }
}

/// Write `bytes` to `target` atomically: temp file in the same
/// directory, fsync, rename over the target.
fn atomic_write(target: &Path, bytes: &[u8]) -> Result<(), UpdateError> {
    let tmp = target.with_extension("tmp");
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    rename_replace(&tmp, target)
}

fn rename_replace(from: &Path, to: &Path) -> Result<(), UpdateError> {
    // std::fs::rename replaces the destination on Unix and Windows.
    fs::rename(from, to)?;
    Ok(())
}

fn swap_files(a: &Path, b: &Path) -> Result<(), UpdateError> {
    let tmp = a.with_extension("swap-tmp");
    rename_replace(a, &tmp)?;
    if let Err(e) = rename_replace(b, a) {
        let _ = rename_replace(&tmp, a);
        return Err(e);
    }
    rename_replace(&tmp, b)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest_for(version: &str, artifact: &[u8], min: &str) -> UpdateManifest {
        UpdateManifest {
            version: Version::parse(version).unwrap(),
            artifact_sha256: hex(&Sha256::digest(artifact)),
            artifact_size: artifact.len() as u64,
            min_compatible: Version::parse(min).unwrap(),
        }
    }

    fn verifier() -> Ed25519ManifestVerifier {
        Ed25519ManifestVerifier::new(test_update_signing_key().verifying_key())
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("qfcore-update-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn manifest_text_round_trip_and_rejects_garbage() {
        let m = manifest_for("1.2.3", b"artifact", "1.0.0");
        assert_eq!(UpdateManifest::parse(&m.to_text()).unwrap(), m);
        assert!(UpdateManifest::parse("version=1.0.0\n").is_err());
        assert!(UpdateManifest::parse(&format!("{}evil=1\n", m.to_text())).is_err());
        assert!(Version::parse("1.x.0").is_err());
        assert!(Version::parse("2.0.0").unwrap() > Version::parse("1.9.9").unwrap());
        assert!(Version::parse("1.0.0-pre").unwrap() < Version::parse("1.0.0").unwrap());
    }

    #[test]
    fn tampered_artifact_or_signature_rejected_untouched() {
        let dir = temp_dir("tamper");
        let mgr = UpdateManager::new(&dir);
        let v1 = b"release-one";
        let m1 = manifest_for("1.0.0", v1, "0.1.0");
        let sig1 = sign_manifest(&test_update_signing_key(), &m1);
        mgr.apply_update(&m1, &sig1, v1, &verifier(), 0).unwrap();

        let v2 = b"release-two";
        let m2 = manifest_for("2.0.0", v2, "1.0.0");
        let sig2 = sign_manifest(&test_update_signing_key(), &m2);
        // Tampered artifact: hash mismatch.
        assert!(matches!(
            mgr.apply_update(&m2, &sig2, b"release-twp", &verifier(), 0),
            Err(UpdateError::HashMismatch)
        ));
        // Truncated artifact: size mismatch.
        assert!(matches!(
            mgr.apply_update(&m2, &sig2, b"short", &verifier(), 0),
            Err(UpdateError::SizeMismatch)
        ));
        // Forged signature (wrong key).
        let forged = sign_manifest(&SigningKey::from_bytes(&[9u8; 32]), &m2);
        assert!(matches!(
            mgr.apply_update(&m2, &forged, v2, &verifier(), 0),
            Err(UpdateError::SignatureInvalid)
        ));
        // Installed release untouched by every rejection.
        assert_eq!(fs::read(dir.join("current.bin")).unwrap(), v1);
        assert_eq!(
            mgr.current_version().unwrap(),
            Some(Version::parse("1.0.0").unwrap())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compatibility_newer_and_session_gates() {
        let dir = temp_dir("gates");
        let mgr = UpdateManager::new(&dir);
        let v1 = b"one";
        let m1 = manifest_for("1.0.0", v1, "0.1.0");
        mgr.apply_update(
            &m1,
            &sign_manifest(&test_update_signing_key(), &m1),
            v1,
            &verifier(),
            0,
        )
        .unwrap();
        // Not newer.
        assert!(matches!(
            mgr.apply_update(
                &m1,
                &sign_manifest(&test_update_signing_key(), &m1),
                v1,
                &verifier(),
                0
            ),
            Err(UpdateError::NotNewer)
        ));
        // Installed too old for this update.
        let v3 = b"three";
        let m3 = manifest_for("3.0.0", v3, "2.0.0");
        assert!(matches!(
            mgr.apply_update(
                &m3,
                &sign_manifest(&test_update_signing_key(), &m3),
                v3,
                &verifier(),
                0
            ),
            Err(UpdateError::Incompatible)
        ));
        // Live sessions: plan says drain, apply refuses.
        assert_eq!(
            mgr.plan(2),
            UpdatePlan::DrainThenRestart { active_sessions: 2 }
        );
        assert_eq!(mgr.plan(0), UpdatePlan::ApplyNow);
        let v2 = b"two";
        let m2 = manifest_for("2.0.0", v2, "1.0.0");
        assert!(matches!(
            mgr.apply_update(
                &m2,
                &sign_manifest(&test_update_signing_key(), &m2),
                v2,
                &verifier(),
                1
            ),
            Err(UpdateError::SessionsActive)
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_replace_and_rollback_round_trip() {
        let dir = temp_dir("rollback");
        let mgr = UpdateManager::new(&dir);
        // Nothing to roll back to yet.
        assert!(matches!(
            mgr.rollback(0),
            Err(UpdateError::NoPreviousVersion)
        ));
        for (version, bytes) in [("1.0.0", &b"one"[..]), ("2.0.0", &b"two"[..])] {
            let m = manifest_for(version, bytes, "0.1.0");
            mgr.apply_update(
                &m,
                &sign_manifest(&test_update_signing_key(), &m),
                bytes,
                &verifier(),
                0,
            )
            .unwrap();
        }
        assert_eq!(fs::read(dir.join("current.bin")).unwrap(), b"two");
        assert_eq!(fs::read(dir.join("previous.bin")).unwrap(), b"one");
        assert!(!dir.join("current.tmp").exists());
        // Rollback, then roll forward again (swap is reversible).
        assert_eq!(mgr.rollback(0).unwrap(), Version::parse("1.0.0").unwrap());
        assert_eq!(fs::read(dir.join("current.bin")).unwrap(), b"one");
        assert_eq!(mgr.rollback(0).unwrap(), Version::parse("2.0.0").unwrap());
        assert_eq!(fs::read(dir.join("current.bin")).unwrap(), b"two");
        // Rollback under live sessions refuses.
        assert!(matches!(mgr.rollback(1), Err(UpdateError::SessionsActive)));
        // Command entry point.
        let args = vec![
            "--rollback-update".to_string(),
            dir.to_string_lossy().into_owned(),
        ];
        assert_eq!(
            run_rollback_command(&args).unwrap().unwrap(),
            Version::parse("1.0.0").unwrap()
        );
        assert!(run_rollback_command(&[]).is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}

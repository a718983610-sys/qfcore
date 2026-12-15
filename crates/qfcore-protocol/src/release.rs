//! Release engineering identity and transactional install
//! (re-review P1-05/P1-16, chapter 10.5).
//!
//! This module is deliberately local and fail-closed. It records a
//! complete build identity chain, verifies a signed release bundle
//! against an explicitly provisioned verifier, and installs /
//! upgrades / rolls back through a journal so an interrupted
//! operation can be recovered deterministically. Device identity and
//! configuration live outside the swapped artifact slots and are
//! never overwritten by install, upgrade, rollback, or recovery.
//!
//! Signing status: the only key shipped in this tree is the fixed
//! update TEST key from [`crate::update`]. It is registered as
//! non-production, is rejected by [`ReleasePolicy::Production`], and
//! must never authorize a real release. Production signing is
//! decided (2026-12-15, `docs/PRODUCTION-TRUST.md`): an Ed25519
//! release key generated and held in the operator signing
//! environment, provisioned to verifiers as a public-key manifest
//! via [`crate::release_signing`]; the ceremony has not been run
//! yet, and no real private key belongs in this repository or in
//! a release bundle.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use crate::update::{test_update_signing_key, Version};

/// Canonical release-manifest schema.
pub const RELEASE_MANIFEST_SCHEMA: &str = "qfcore.release-manifest.v1";
/// Domain separator covered by release signatures.
pub const RELEASE_SIGNATURE_DOMAIN: &str = "qfcore.release-bundle.v1";
/// Current product configuration schema after migration.
pub const CONFIG_SCHEMA_VERSION: u32 = 2;

/// Test outcomes bound into a build identity. `not_run` is explicit:
/// a skipped or absent test run is never reported as passed.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct TestResults {
    pub passed: u64,
    pub failed: u64,
    pub ignored: u64,
    pub not_run: u64,
}

impl TestResults {
    pub fn is_green(self) -> bool {
        self.failed == 0
    }
}

/// One artifact in a release bundle.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ReleaseArtifact {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

/// Complete identity chain for a built release candidate.
///
/// Every field is part of the canonical bytes and therefore of both
/// the identity digest and the signature. Unknown, duplicate,
/// missing, or unsafe fields are rejected when parsing.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct BuildManifest {
    pub version: Version,
    pub commit: String,
    pub tree: String,
    pub rustc: String,
    pub cargo: String,
    pub protoc: String,
    /// Sorted, de-duplicated Cargo feature names; empty means the
    /// workspace default feature set and is rendered as `default`.
    pub features: Vec<String>,
    pub platform: String,
    pub target: String,
    pub profile: String,
    pub tests: TestResults,
    pub artifacts: Vec<ReleaseArtifact>,
}

impl BuildManifest {
    pub fn validate(&self) -> Result<(), ReleaseError> {
        validate_token(&self.commit, true)?;
        validate_token(&self.tree, true)?;
        for value in [
            &self.rustc,
            &self.cargo,
            &self.protoc,
            &self.platform,
            &self.target,
            &self.profile,
        ] {
            validate_token(value, false)?;
        }
        let mut features = BTreeSet::new();
        for feature in &self.features {
            validate_token(feature, false)?;
            if feature == "default" {
                // Reserved canonical spelling of the empty/default set.
                return Err(ReleaseError::MalformedManifest);
            }
            if !features.insert(feature) {
                return Err(ReleaseError::MalformedManifest);
            }
        }
        if self.artifacts.is_empty() {
            return Err(ReleaseError::MalformedManifest);
        }
        let mut names = BTreeSet::new();
        for artifact in &self.artifacts {
            validate_artifact_name(&artifact.name)?;
            validate_sha256(&artifact.sha256)?;
            if !names.insert(&artifact.name) {
                return Err(ReleaseError::MalformedManifest);
            }
        }
        Ok(())
    }

    /// Deterministic canonical text. Features and artifacts are
    /// sorted so equivalent manifests have one identity.
    pub fn canonical_text(&self) -> Result<String, ReleaseError> {
        self.validate()?;
        let mut features = self.features.clone();
        features.sort();
        let features = if features.is_empty() {
            "default".to_string()
        } else {
            features.join(",")
        };
        let mut artifacts = self.artifacts.clone();
        artifacts.sort_by(|a, b| a.name.cmp(&b.name));
        let mut out = format!(
            "schema={RELEASE_MANIFEST_SCHEMA}\n\
             version={}\ncommit={}\ntree={}\nrustc={}\ncargo={}\nprotoc={}\n\
             features={features}\nplatform={}\ntarget={}\nprofile={}\n\
             tests_passed={}\ntests_failed={}\ntests_ignored={}\ntests_not_run={}\n",
            self.version,
            self.commit,
            self.tree,
            self.rustc,
            self.cargo,
            self.protoc,
            self.platform,
            self.target,
            self.profile,
            self.tests.passed,
            self.tests.failed,
            self.tests.ignored,
            self.tests.not_run,
        );
        for artifact in artifacts {
            out += &format!(
                "artifact={} {} {}\n",
                artifact.sha256, artifact.size, artifact.name
            );
        }
        Ok(out)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ReleaseError> {
        Ok(self.canonical_text()?.into_bytes())
    }

    /// SHA-256 identity of the complete canonical chain.
    pub fn identity_digest(&self) -> Result<String, ReleaseError> {
        Ok(hex(&Sha256::digest(self.canonical_bytes()?)))
    }

    pub fn parse(text: &str) -> Result<Self, ReleaseError> {
        let mut fields = std::collections::BTreeMap::new();
        let mut artifacts = Vec::new();
        for line in text.lines() {
            let (key, value) = line
                .split_once('=')
                .ok_or(ReleaseError::MalformedManifest)?;
            if key == "artifact" {
                let mut parts = value.split_whitespace();
                let sha256 = parts.next().ok_or(ReleaseError::MalformedManifest)?;
                let size = parts
                    .next()
                    .ok_or(ReleaseError::MalformedManifest)?
                    .parse()
                    .map_err(|_| ReleaseError::MalformedManifest)?;
                let name = parts.next().ok_or(ReleaseError::MalformedManifest)?;
                if parts.next().is_some() {
                    return Err(ReleaseError::MalformedManifest);
                }
                artifacts.push(ReleaseArtifact {
                    name: name.into(),
                    sha256: sha256.to_ascii_lowercase(),
                    size,
                });
            } else if fields.insert(key, value).is_some() {
                return Err(ReleaseError::MalformedManifest);
            }
        }
        let get = |key: &str| {
            fields
                .get(key)
                .copied()
                .ok_or(ReleaseError::MalformedManifest)
        };
        if get("schema")? != RELEASE_MANIFEST_SCHEMA || fields.len() != 15 {
            return Err(ReleaseError::MalformedManifest);
        }
        let parse_u64 = |key: &str| {
            get(key)?
                .parse::<u64>()
                .map_err(|_| ReleaseError::MalformedManifest)
        };
        let features = match get("features")? {
            "default" => Vec::new(),
            value => value.split(',').map(str::to_string).collect(),
        };
        let manifest = Self {
            version: Version::parse(get("version")?)
                .map_err(|_| ReleaseError::MalformedManifest)?,
            commit: get("commit")?.into(),
            tree: get("tree")?.into(),
            rustc: get("rustc")?.into(),
            cargo: get("cargo")?.into(),
            protoc: get("protoc")?.into(),
            features,
            platform: get("platform")?.into(),
            target: get("target")?.into(),
            profile: get("profile")?.into(),
            tests: TestResults {
                passed: parse_u64("tests_passed")?,
                failed: parse_u64("tests_failed")?,
                ignored: parse_u64("tests_ignored")?,
                not_run: parse_u64("tests_not_run")?,
            },
            artifacts,
        };
        manifest.validate()?;
        // Parsing is not a normalization back door: only canonical
        // text is accepted as a signed identity.
        if manifest.canonical_text()? != text {
            return Err(ReleaseError::MalformedManifest);
        }
        Ok(manifest)
    }
}

/// Where a verifier key came from. This is part of authorization,
/// not decoration: test provenance can never satisfy production.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum KeyProvenance {
    /// Fixed in-tree test key. Development only, non-production.
    TestOnly,
    /// Supplied by production provisioning outside this repository.
    ProductionProvisioned,
}

/// Release acceptance policy.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ReleasePolicy {
    Development,
    Production,
}

/// Signature/source verification interface. Production code plugs
/// in the provisioned release verifying key; this tree ships only
/// the test verifier constructor below.
pub trait ReleaseVerifier {
    fn provenance(&self) -> KeyProvenance;
    fn key_id(&self) -> &str;
    fn verify_signature(
        &self,
        manifest: &BuildManifest,
        signature: &[u8],
    ) -> Result<(), ReleaseError>;
}

/// Ed25519 release verifier with explicit key provenance.
pub struct Ed25519ReleaseVerifier {
    key: VerifyingKey,
    key_id: String,
    provenance: KeyProvenance,
}

impl Ed25519ReleaseVerifier {
    /// Production provisioning entry point. The caller owns key
    /// custody; only the public verifying key enters the process.
    pub fn production(key: VerifyingKey, key_id: impl Into<String>) -> Self {
        Self {
            key,
            key_id: key_id.into(),
            provenance: KeyProvenance::ProductionProvisioned,
        }
    }

    /// Fixed test verifier. Registered non-production.
    pub fn test_only() -> Self {
        Self {
            key: test_update_signing_key().verifying_key(),
            key_id: "qfcore-test-release-key".into(),
            provenance: KeyProvenance::TestOnly,
        }
    }
}

impl ReleaseVerifier for Ed25519ReleaseVerifier {
    fn provenance(&self) -> KeyProvenance {
        self.provenance
    }

    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn verify_signature(
        &self,
        manifest: &BuildManifest,
        signature: &[u8],
    ) -> Result<(), ReleaseError> {
        let signature =
            Signature::from_slice(signature).map_err(|_| ReleaseError::SignatureInvalid)?;
        self.key
            .verify(&signature_bytes(manifest)?, &signature)
            .map_err(|_| ReleaseError::SignatureInvalid)
    }
}

fn signature_bytes(manifest: &BuildManifest) -> Result<Vec<u8>, ReleaseError> {
    let mut bytes = format!("{RELEASE_SIGNATURE_DOMAIN}\n").into_bytes();
    bytes.extend(manifest.canonical_bytes()?);
    Ok(bytes)
}

/// Sign a release manifest. Release tooling/tests only; production
/// private keys must stay in the signing environment.
pub fn sign_release_manifest(
    key: &SigningKey,
    manifest: &BuildManifest,
) -> Result<Vec<u8>, ReleaseError> {
    Ok(key.sign(&signature_bytes(manifest)?).to_bytes().to_vec())
}

/// Expected source identity for a bundle. Any mismatch is a source
/// substitution and is rejected before files are touched.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct ExpectedSource {
    pub commit: Option<String>,
    pub tree: Option<String>,
    pub platform: Option<String>,
    pub target: Option<String>,
}

/// A verified bundle ready for transactional installation.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct VerifiedRelease {
    pub manifest: BuildManifest,
    pub artifact_name: String,
    pub identity_digest: String,
    pub key_id: String,
    pub provenance: KeyProvenance,
}

/// Verify signature, key provenance, expected source, test state,
/// and the exact artifact bytes. Production policy additionally
/// requires a green recorded test result and no `not_run` tests.
pub fn verify_release_bundle(
    manifest: &BuildManifest,
    signature: &[u8],
    artifact_name: &str,
    artifact: &[u8],
    verifier: &dyn ReleaseVerifier,
    policy: ReleasePolicy,
    expected: &ExpectedSource,
) -> Result<VerifiedRelease, ReleaseError> {
    manifest.validate()?;
    if policy == ReleasePolicy::Production
        && verifier.provenance() != KeyProvenance::ProductionProvisioned
    {
        return Err(ReleaseError::TestKeyNotProduction);
    }
    if policy == ReleasePolicy::Production
        && (!manifest.tests.is_green() || manifest.tests.not_run != 0)
    {
        return Err(ReleaseError::TestsNotGreen);
    }
    for (actual, wanted) in [
        (&manifest.commit, &expected.commit),
        (&manifest.tree, &expected.tree),
        (&manifest.platform, &expected.platform),
        (&manifest.target, &expected.target),
    ] {
        if wanted.as_ref().is_some_and(|wanted| wanted != actual) {
            return Err(ReleaseError::SourceMismatch);
        }
    }
    verifier.verify_signature(manifest, signature)?;
    let entry = manifest
        .artifacts
        .iter()
        .find(|entry| entry.name == artifact_name)
        .ok_or(ReleaseError::ArtifactNotInManifest)?;
    if artifact.len() as u64 != entry.size {
        return Err(ReleaseError::SizeMismatch);
    }
    if hex(&Sha256::digest(artifact)) != entry.sha256 {
        return Err(ReleaseError::HashMismatch);
    }
    Ok(VerifiedRelease {
        manifest: manifest.clone(),
        artifact_name: artifact_name.into(),
        identity_digest: manifest.identity_digest()?,
        key_id: verifier.key_id().into(),
        provenance: verifier.provenance(),
    })
}

#[derive(Debug)]
pub enum ReleaseError {
    MalformedManifest,
    SignatureInvalid,
    TestKeyNotProduction,
    TestsNotGreen,
    SourceMismatch,
    ArtifactNotInManifest,
    HashMismatch,
    SizeMismatch,
    NotNewer,
    SessionsActive,
    NoPreviousVersion,
    JournalCorrupt,
    ConfigMigration(String),
    UnsafePath,
    Io(std::io::Error),
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReleaseError::Io(error) => write!(f, "release io error: {error}"),
            ReleaseError::ConfigMigration(detail) => {
                write!(f, "config migration rejected: {detail}")
            }
            other => write!(f, "release rejected: {other:?}"),
        }
    }
}

impl std::error::Error for ReleaseError {}

impl From<std::io::Error> for ReleaseError {
    fn from(error: std::io::Error) -> Self {
        ReleaseError::Io(error)
    }
}

/// Journal phases. The journal is written before the mutation it
/// describes, so recovery can distinguish every interruption point.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum JournalPhase {
    Prepared,
    Rotating,
    Installing,
    Committed,
    RollbackPrepared,
    RollbackSwapping,
}

impl JournalPhase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Rotating => "rotating",
            Self::Installing => "installing",
            Self::Committed => "committed",
            Self::RollbackPrepared => "rollback-prepared",
            Self::RollbackSwapping => "rollback-swapping",
        }
    }

    fn parse(text: &str) -> Result<Self, ReleaseError> {
        Ok(match text {
            "prepared" => Self::Prepared,
            "rotating" => Self::Rotating,
            "installing" => Self::Installing,
            "committed" => Self::Committed,
            "rollback-prepared" => Self::RollbackPrepared,
            "rollback-swapping" => Self::RollbackSwapping,
            _ => return Err(ReleaseError::JournalCorrupt),
        })
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct Journal {
    phase: JournalPhase,
    from_version: Option<Version>,
    to_version: Version,
    artifact_sha256: String,
    identity_digest: String,
}

impl Journal {
    fn to_text(&self) -> String {
        format!(
            "schema=qfcore.release-journal.v1\nphase={}\nfrom_version={}\n\
             to_version={}\nartifact_sha256={}\nidentity_digest={}\n",
            self.phase.as_str(),
            self.from_version
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| "none".into()),
            self.to_version,
            self.artifact_sha256,
            self.identity_digest,
        )
    }

    fn parse(text: &str) -> Result<Self, ReleaseError> {
        let mut fields = std::collections::BTreeMap::new();
        for line in text.lines() {
            let (key, value) = line.split_once('=').ok_or(ReleaseError::JournalCorrupt)?;
            if fields.insert(key, value).is_some() {
                return Err(ReleaseError::JournalCorrupt);
            }
        }
        let get = |key: &str| fields.get(key).copied().ok_or(ReleaseError::JournalCorrupt);
        if get("schema")? != "qfcore.release-journal.v1" || fields.len() != 6 {
            return Err(ReleaseError::JournalCorrupt);
        }
        validate_sha256(get("artifact_sha256")?).map_err(|_| ReleaseError::JournalCorrupt)?;
        validate_sha256(get("identity_digest")?).map_err(|_| ReleaseError::JournalCorrupt)?;
        Ok(Self {
            phase: JournalPhase::parse(get("phase")?)?,
            from_version: match get("from_version")? {
                "none" => None,
                value => Some(Version::parse(value).map_err(|_| ReleaseError::JournalCorrupt)?),
            },
            to_version: Version::parse(get("to_version")?)
                .map_err(|_| ReleaseError::JournalCorrupt)?,
            artifact_sha256: get("artifact_sha256")?.into(),
            identity_digest: get("identity_digest")?.into(),
        })
    }
}

/// Outcome of deterministic interruption recovery.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum RecoveryOutcome {
    NoJournal,
    DiscardedStaging,
    RestoredPrevious,
    CompletedInstall,
    CompletedRollback,
    AlreadyCommitted,
}

/// Transactional release install directory.
///
/// Layout: `current.bin/.version`, `previous.bin/.version`,
/// `staging.bin/.version`, `release.journal`, plus preserved
/// `identity/` and `config/` directories that this manager never
/// writes during artifact transactions.
pub struct ReleaseManager {
    dir: PathBuf,
}

impl ReleaseManager {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn current_version(&self) -> Result<Option<Version>, ReleaseError> {
        read_version(&self.path("current.version"))
    }

    pub fn previous_version(&self) -> Result<Option<Version>, ReleaseError> {
        read_version(&self.path("previous.version"))
    }

    fn write_journal(&self, journal: &Journal) -> Result<(), ReleaseError> {
        atomic_write(&self.path("release.journal"), journal.to_text().as_bytes())
    }

    fn read_journal(&self) -> Result<Option<Journal>, ReleaseError> {
        match fs::read_to_string(self.path("release.journal")) {
            Ok(text) => Ok(Some(Journal::parse(&text)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn clear_journal(&self) -> Result<(), ReleaseError> {
        remove_if_exists(&self.path("release.journal"))?;
        sync_dir(&self.dir)
    }

    fn discard_staging(&self) -> Result<(), ReleaseError> {
        remove_if_exists(&self.path("staging.bin"))?;
        remove_if_exists(&self.path("staging.version"))?;
        remove_if_exists(&self.path("staging.tmp"))?;
        sync_dir(&self.dir)
    }

    /// Install or upgrade to a verified release. Live sessions block
    /// the swap. Identity/config directories are not touched.
    pub fn install(
        &self,
        verified: &VerifiedRelease,
        artifact: &[u8],
        active_sessions: usize,
    ) -> Result<(), ReleaseError> {
        if active_sessions > 0 {
            return Err(ReleaseError::SessionsActive);
        }
        self.recover()?;
        let entry = verified
            .manifest
            .artifacts
            .iter()
            .find(|entry| entry.name == verified.artifact_name)
            .ok_or(ReleaseError::ArtifactNotInManifest)?;
        if artifact.len() as u64 != entry.size {
            return Err(ReleaseError::SizeMismatch);
        }
        if hex(&Sha256::digest(artifact)) != entry.sha256 {
            return Err(ReleaseError::HashMismatch);
        }
        let from_version = self.current_version()?;
        if from_version
            .as_ref()
            .is_some_and(|current| verified.manifest.version <= *current)
        {
            return Err(ReleaseError::NotNewer);
        }
        fs::create_dir_all(&self.dir)?;
        let mut journal = Journal {
            phase: JournalPhase::Prepared,
            from_version,
            to_version: verified.manifest.version.clone(),
            artifact_sha256: entry.sha256.clone(),
            identity_digest: verified.identity_digest.clone(),
        };
        atomic_write(&self.path("staging.bin"), artifact)?;
        atomic_write(
            &self.path("staging.version"),
            journal.to_version.to_string().as_bytes(),
        )?;
        self.write_journal(&journal)?;

        journal.phase = JournalPhase::Rotating;
        self.write_journal(&journal)?;
        if self.path("current.bin").exists() {
            rename_replace(&self.path("current.bin"), &self.path("previous.bin"))?;
            rename_replace(
                &self.path("current.version"),
                &self.path("previous.version"),
            )?;
        }
        journal.phase = JournalPhase::Installing;
        self.write_journal(&journal)?;
        rename_replace(&self.path("staging.bin"), &self.path("current.bin"))?;
        rename_replace(&self.path("staging.version"), &self.path("current.version"))?;
        journal.phase = JournalPhase::Committed;
        self.write_journal(&journal)?;
        self.clear_journal()
    }

    /// Roll back through the same journal discipline. The swap is
    /// reversible and identity/config are preserved.
    pub fn rollback(&self, active_sessions: usize) -> Result<Version, ReleaseError> {
        if active_sessions > 0 {
            return Err(ReleaseError::SessionsActive);
        }
        self.recover()?;
        let current = self
            .current_version()?
            .ok_or(ReleaseError::NoPreviousVersion)?;
        let previous = self
            .previous_version()?
            .ok_or(ReleaseError::NoPreviousVersion)?;
        if !self.path("current.bin").exists() || !self.path("previous.bin").exists() {
            return Err(ReleaseError::NoPreviousVersion);
        }
        let previous_bytes = fs::read(self.path("previous.bin"))?;
        let mut journal = Journal {
            phase: JournalPhase::RollbackPrepared,
            from_version: Some(current),
            to_version: previous.clone(),
            artifact_sha256: hex(&Sha256::digest(&previous_bytes)),
            identity_digest: hex(&Sha256::digest(format!("rollback:{previous}").as_bytes())),
        };
        self.write_journal(&journal)?;
        journal.phase = JournalPhase::RollbackSwapping;
        self.write_journal(&journal)?;
        self.finish_rollback_swap()?;
        journal.phase = JournalPhase::Committed;
        self.write_journal(&journal)?;
        self.clear_journal()?;
        Ok(previous)
    }

    fn finish_rollback_swap(&self) -> Result<(), ReleaseError> {
        // staging.* is the swap slot during rollback.
        if self.path("staging.bin").exists() {
            // Interrupted after current -> staging: complete the swap.
            if self.path("previous.bin").exists() && !self.path("current.bin").exists() {
                rename_replace(&self.path("previous.bin"), &self.path("current.bin"))?;
                rename_replace(
                    &self.path("previous.version"),
                    &self.path("current.version"),
                )?;
            }
            if self.path("staging.bin").exists() && !self.path("previous.bin").exists() {
                rename_replace(&self.path("staging.bin"), &self.path("previous.bin"))?;
                rename_replace(
                    &self.path("staging.version"),
                    &self.path("previous.version"),
                )?;
            }
            return Ok(());
        }
        rename_replace(&self.path("current.bin"), &self.path("staging.bin"))?;
        rename_replace(&self.path("current.version"), &self.path("staging.version"))?;
        rename_replace(&self.path("previous.bin"), &self.path("current.bin"))?;
        rename_replace(
            &self.path("previous.version"),
            &self.path("current.version"),
        )?;
        rename_replace(&self.path("staging.bin"), &self.path("previous.bin"))?;
        rename_replace(
            &self.path("staging.version"),
            &self.path("previous.version"),
        )
    }

    /// Recover an interrupted install/rollback. Safe to call on
    /// every startup; no journal is a no-op.
    pub fn recover(&self) -> Result<RecoveryOutcome, ReleaseError> {
        let Some(journal) = self.read_journal()? else {
            return Ok(RecoveryOutcome::NoJournal);
        };
        let outcome = match journal.phase {
            JournalPhase::Prepared => {
                self.discard_staging()?;
                RecoveryOutcome::DiscardedStaging
            }
            JournalPhase::Rotating => {
                if !self.path("current.bin").exists() && self.path("previous.bin").exists() {
                    rename_replace(&self.path("previous.bin"), &self.path("current.bin"))?;
                    rename_replace(
                        &self.path("previous.version"),
                        &self.path("current.version"),
                    )?;
                    self.discard_staging()?;
                    RecoveryOutcome::RestoredPrevious
                } else {
                    self.discard_staging()?;
                    RecoveryOutcome::DiscardedStaging
                }
            }
            JournalPhase::Installing => {
                if self.path("staging.bin").exists() {
                    let staged = fs::read(self.path("staging.bin"))?;
                    if hex(&Sha256::digest(&staged)) != journal.artifact_sha256 {
                        return Err(ReleaseError::HashMismatch);
                    }
                    rename_replace(&self.path("staging.bin"), &self.path("current.bin"))?;
                    if self.path("staging.version").exists() {
                        rename_replace(
                            &self.path("staging.version"),
                            &self.path("current.version"),
                        )?;
                    } else {
                        atomic_write(
                            &self.path("current.version"),
                            journal.to_version.to_string().as_bytes(),
                        )?;
                    }
                    RecoveryOutcome::CompletedInstall
                } else if self.path("current.bin").exists() {
                    if !self.path("current.version").exists() {
                        atomic_write(
                            &self.path("current.version"),
                            journal.to_version.to_string().as_bytes(),
                        )?;
                    }
                    RecoveryOutcome::AlreadyCommitted
                } else if self.path("previous.bin").exists() {
                    rename_replace(&self.path("previous.bin"), &self.path("current.bin"))?;
                    rename_replace(
                        &self.path("previous.version"),
                        &self.path("current.version"),
                    )?;
                    RecoveryOutcome::RestoredPrevious
                } else {
                    return Err(ReleaseError::JournalCorrupt);
                }
            }
            JournalPhase::Committed => RecoveryOutcome::AlreadyCommitted,
            JournalPhase::RollbackPrepared => {
                // Swap had not begun; staging must not exist.
                if self.path("staging.bin").exists() {
                    return Err(ReleaseError::JournalCorrupt);
                }
                RecoveryOutcome::DiscardedStaging
            }
            JournalPhase::RollbackSwapping => {
                self.finish_rollback_swap()?;
                RecoveryOutcome::CompletedRollback
            }
        };
        self.clear_journal()?;
        Ok(outcome)
    }
}

/// Migrate product config text to [`CONFIG_SCHEMA_VERSION`].
///
/// V1 files have no `schema_version`; migration inserts it and
/// preserves every existing line byte-for-byte (including device
/// identity). Future schemas and duplicate schema keys fail closed.
pub fn migrate_config_text(text: &str) -> Result<String, ReleaseError> {
    let mut schema = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = trimmed.split_once('=') {
            if key.trim() == "schema_version" {
                if schema.is_some() {
                    return Err(ReleaseError::ConfigMigration(
                        "duplicate schema_version".into(),
                    ));
                }
                schema = Some(
                    value
                        .trim()
                        .parse::<u32>()
                        .map_err(|_| ReleaseError::ConfigMigration("bad schema_version".into()))?,
                );
            }
        }
    }
    match schema {
        Some(CONFIG_SCHEMA_VERSION) => Ok(text.to_string()),
        Some(1) => Ok(replace_schema_version(text)),
        Some(other) => Err(ReleaseError::ConfigMigration(format!(
            "unsupported schema_version {other}"
        ))),
        None => Ok(format!("schema_version = {CONFIG_SCHEMA_VERSION}\n{text}")),
    }
}

fn replace_schema_version(text: &str) -> String {
    let mut out = String::new();
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed
            .split_once('=')
            .is_some_and(|(key, _)| key.trim() == "schema_version")
        {
            out += &format!("schema_version = {CONFIG_SCHEMA_VERSION}\n");
        } else {
            out += line;
        }
    }
    out
}

/// Atomically migrate a config file, retaining a `.pre-migration`
/// backup. A leftover temp from an interrupted migration is
/// discarded; a missing main file with a backup is restored first.
pub fn migrate_config_file(path: &Path) -> Result<bool, ReleaseError> {
    let backup = path.with_extension("pre-migration");
    let tmp = path.with_extension("migration-tmp");
    if !path.exists() && backup.exists() {
        rename_replace(&backup, path)?;
    }
    remove_if_exists(&tmp)?;
    let text = fs::read_to_string(path)?;
    let migrated = migrate_config_text(&text)?;
    if migrated == text {
        return Ok(false);
    }
    atomic_write(&backup, text.as_bytes())?;
    atomic_write(path, migrated.as_bytes())?;
    Ok(true)
}

/// One entry in the release-directory cleanup manifest.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct CleanupEntry {
    pub relative_path: PathBuf,
    pub category: &'static str,
    /// Identity/config entries are preserved unless the operator
    /// explicitly purges identity during uninstall.
    pub preserve_unless_purge: bool,
}

/// Complete cleanup inventory for a release directory. Service
/// registration artifacts remain governed by the agent service
/// uninstall manifest; this list covers release-owned files.
pub fn cleanup_manifest() -> Vec<CleanupEntry> {
    let entry = |path: &str, category, preserve| CleanupEntry {
        relative_path: PathBuf::from(path),
        category,
        preserve_unless_purge: preserve,
    };
    vec![
        entry("current.bin", "artifact", false),
        entry("current.version", "artifact", false),
        entry("previous.bin", "rollback-artifact", false),
        entry("previous.version", "rollback-artifact", false),
        entry("staging.bin", "staging", false),
        entry("staging.version", "staging", false),
        entry("release.journal", "journal", false),
        entry("config", "configuration", true),
        entry("identity", "device-identity", true),
    ]
}

/// Execute uninstall cleanup. By default identity and configuration
/// are preserved; `purge_identity=true` is the explicit total
/// removal path. Manifest paths are fixed and escape-checked.
pub fn execute_cleanup(dir: &Path, purge_identity: bool) -> Result<Vec<PathBuf>, ReleaseError> {
    let mut removed = Vec::new();
    for entry in cleanup_manifest() {
        if entry.preserve_unless_purge && !purge_identity {
            continue;
        }
        if entry
            .relative_path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
        {
            return Err(ReleaseError::UnsafePath);
        }
        let path = dir.join(&entry.relative_path);
        if path.is_dir() {
            fs::remove_dir_all(&path)?;
            removed.push(entry.relative_path);
        } else if path.exists() {
            fs::remove_file(&path)?;
            removed.push(entry.relative_path);
        }
    }
    if dir.exists() {
        sync_dir(dir)?;
    }
    Ok(removed)
}

fn validate_token(value: &str, hex_only: bool) -> Result<(), ReleaseError> {
    if value.is_empty()
        || value.len() > 256
        || value.chars().any(|c| c.is_whitespace() || c == '=')
        || (hex_only && !value.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(ReleaseError::MalformedManifest);
    }
    Ok(())
}

fn validate_sha256(value: &str) -> Result<(), ReleaseError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ReleaseError::MalformedManifest);
    }
    Ok(())
}

fn validate_artifact_name(name: &str) -> Result<(), ReleaseError> {
    let path = Path::new(name);
    if name.is_empty()
        || path.components().count() != 1
        || !matches!(path.components().next(), Some(Component::Normal(_)))
        || name.chars().any(char::is_whitespace)
    {
        return Err(ReleaseError::MalformedManifest);
    }
    Ok(())
}

fn read_version(path: &Path) -> Result<Option<Version>, ReleaseError> {
    match fs::read_to_string(path) {
        Ok(text) => Version::parse(text.trim()).map(Some).map_err(|_| {
            ReleaseError::ConfigMigration(format!("bad version file {}", path.display()))
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn atomic_write(target: &Path, bytes: &[u8]) -> Result<(), ReleaseError> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = target.with_extension("tmp");
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    rename_replace(&tmp, target)?;
    if let Some(parent) = target.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

fn rename_replace(from: &Path, to: &Path) -> Result<(), ReleaseError> {
    fs::rename(from, to)?;
    if let Some(parent) = to.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

fn remove_if_exists(path: &Path) -> Result<(), ReleaseError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<(), ReleaseError> {
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> Result<(), ReleaseError> {
    // Directory fsync is not portable through std on Windows; file
    // fsync + same-volume rename is the available guarantee there.
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(version: &str, artifact: &[u8]) -> BuildManifest {
        BuildManifest {
            version: Version::parse(version).unwrap(),
            commit: "0123456789abcdef0123456789abcdef01234567".into(),
            tree: "89abcdef0123456789abcdef0123456789abcdef".into(),
            rustc: "1.100.0".into(),
            cargo: "1.100.0".into(),
            protoc: "30.2".into(),
            features: Vec::new(),
            platform: "linux".into(),
            target: "x86_64-unknown-linux-gnu".into(),
            profile: "release".into(),
            tests: TestResults {
                passed: 667,
                failed: 0,
                ignored: 0,
                not_run: 0,
            },
            artifacts: vec![ReleaseArtifact {
                name: "qfcore-agent".into(),
                sha256: hex(&Sha256::digest(artifact)),
                size: artifact.len() as u64,
            }],
        }
    }

    fn verified(version: &str, artifact: &[u8]) -> VerifiedRelease {
        let manifest = manifest(version, artifact);
        let signature = sign_release_manifest(&test_update_signing_key(), &manifest).unwrap();
        verify_release_bundle(
            &manifest,
            &signature,
            "qfcore-agent",
            artifact,
            &Ed25519ReleaseVerifier::test_only(),
            ReleasePolicy::Development,
            &ExpectedSource::default(),
        )
        .unwrap()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("qfcore-release-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("identity")).unwrap();
        fs::create_dir_all(dir.join("config")).unwrap();
        fs::write(dir.join("identity/device-id"), b"dev-preserved").unwrap();
        fs::write(
            dir.join("config/config.txt"),
            b"schema_version = 2\ndevice_id = dev-preserved\n",
        )
        .unwrap();
        dir
    }

    fn assert_identity_preserved(dir: &Path) {
        assert_eq!(
            fs::read(dir.join("identity/device-id")).unwrap(),
            b"dev-preserved"
        );
        assert_eq!(
            fs::read(dir.join("config/config.txt")).unwrap(),
            b"schema_version = 2\ndevice_id = dev-preserved\n"
        );
    }

    #[test]
    fn manifest_identity_chain_round_trip_and_tamper_evident() {
        let manifest = manifest("1.0.0", b"one");
        let text = manifest.canonical_text().unwrap();
        for field in [
            "commit=",
            "tree=",
            "rustc=",
            "cargo=",
            "protoc=",
            "features=",
            "platform=",
            "target=",
            "profile=",
            "tests_passed=",
            "tests_not_run=",
            "artifact=",
        ] {
            assert!(text.contains(field), "missing {field}");
        }
        assert_eq!(BuildManifest::parse(&text).unwrap(), manifest);
        assert_eq!(manifest.identity_digest().unwrap().len(), 64);
        let tampered = text.replace("tests_passed=667", "tests_passed=668");
        let parsed = BuildManifest::parse(&tampered).unwrap();
        assert_ne!(
            parsed.identity_digest().unwrap(),
            manifest.identity_digest().unwrap()
        );
        assert!(BuildManifest::parse(&format!("{text}evil=1\n")).is_err());
    }

    #[test]
    fn source_verification_rejects_test_key_in_production_and_substitution() {
        let artifact = b"one";
        let manifest = manifest("1.0.0", artifact);
        let signature = sign_release_manifest(&test_update_signing_key(), &manifest).unwrap();
        assert!(matches!(
            verify_release_bundle(
                &manifest,
                &signature,
                "qfcore-agent",
                artifact,
                &Ed25519ReleaseVerifier::test_only(),
                ReleasePolicy::Production,
                &ExpectedSource::default(),
            ),
            Err(ReleaseError::TestKeyNotProduction)
        ));
        let expected = ExpectedSource {
            commit: Some("ffffffffffffffffffffffffffffffffffffffff".into()),
            ..Default::default()
        };
        assert!(matches!(
            verify_release_bundle(
                &manifest,
                &signature,
                "qfcore-agent",
                artifact,
                &Ed25519ReleaseVerifier::test_only(),
                ReleasePolicy::Development,
                &expected,
            ),
            Err(ReleaseError::SourceMismatch)
        ));
        assert!(matches!(
            verify_release_bundle(
                &manifest,
                &signature,
                "qfcore-agent",
                b"two",
                &Ed25519ReleaseVerifier::test_only(),
                ReleasePolicy::Development,
                &ExpectedSource::default(),
            ),
            Err(ReleaseError::HashMismatch)
        ));
    }

    #[test]
    fn install_upgrade_rollback_preserve_identity_and_config() {
        let dir = temp_dir("lifecycle");
        let manager = ReleaseManager::new(&dir);
        manager
            .install(&verified("1.0.0", b"one"), b"one", 0)
            .unwrap();
        assert_identity_preserved(&dir);
        assert!(matches!(
            manager.install(&verified("2.0.0", b"two"), b"two", 1),
            Err(ReleaseError::SessionsActive)
        ));
        manager
            .install(&verified("2.0.0", b"two"), b"two", 0)
            .unwrap();
        assert_eq!(fs::read(dir.join("current.bin")).unwrap(), b"two");
        assert_eq!(fs::read(dir.join("previous.bin")).unwrap(), b"one");
        assert_identity_preserved(&dir);
        assert_eq!(
            manager.rollback(0).unwrap(),
            Version::parse("1.0.0").unwrap()
        );
        assert_eq!(fs::read(dir.join("current.bin")).unwrap(), b"one");
        assert_identity_preserved(&dir);
        assert!(!dir.join("release.journal").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn interrupted_install_recovers_each_journal_phase() {
        // Prepared: staging discarded, current untouched.
        let dir = temp_dir("recover-prepared");
        let manager = ReleaseManager::new(&dir);
        manager
            .install(&verified("1.0.0", b"one"), b"one", 0)
            .unwrap();
        fs::write(dir.join("staging.bin"), b"two").unwrap();
        fs::write(dir.join("staging.version"), b"2.0.0").unwrap();
        manager
            .write_journal(&Journal {
                phase: JournalPhase::Prepared,
                from_version: Some(Version::parse("1.0.0").unwrap()),
                to_version: Version::parse("2.0.0").unwrap(),
                artifact_sha256: hex(&Sha256::digest(b"two")),
                identity_digest: hex(&Sha256::digest(b"identity")),
            })
            .unwrap();
        assert_eq!(
            manager.recover().unwrap(),
            RecoveryOutcome::DiscardedStaging
        );
        assert_eq!(fs::read(dir.join("current.bin")).unwrap(), b"one");
        assert_identity_preserved(&dir);
        let _ = fs::remove_dir_all(&dir);

        // Installing: verified staging completes the install.
        let dir = temp_dir("recover-installing");
        let manager = ReleaseManager::new(&dir);
        manager
            .install(&verified("1.0.0", b"one"), b"one", 0)
            .unwrap();
        rename_replace(&dir.join("current.bin"), &dir.join("previous.bin")).unwrap();
        rename_replace(&dir.join("current.version"), &dir.join("previous.version")).unwrap();
        fs::write(dir.join("staging.bin"), b"two").unwrap();
        fs::write(dir.join("staging.version"), b"2.0.0").unwrap();
        manager
            .write_journal(&Journal {
                phase: JournalPhase::Installing,
                from_version: Some(Version::parse("1.0.0").unwrap()),
                to_version: Version::parse("2.0.0").unwrap(),
                artifact_sha256: hex(&Sha256::digest(b"two")),
                identity_digest: hex(&Sha256::digest(b"identity")),
            })
            .unwrap();
        assert_eq!(
            manager.recover().unwrap(),
            RecoveryOutcome::CompletedInstall
        );
        assert_eq!(fs::read(dir.join("current.bin")).unwrap(), b"two");
        assert_eq!(fs::read(dir.join("previous.bin")).unwrap(), b"one");
        assert_identity_preserved(&dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn interrupted_rollback_swap_recovers() {
        let dir = temp_dir("recover-rollback");
        let manager = ReleaseManager::new(&dir);
        manager
            .install(&verified("1.0.0", b"one"), b"one", 0)
            .unwrap();
        manager
            .install(&verified("2.0.0", b"two"), b"two", 0)
            .unwrap();
        // Crash after current -> staging, before previous -> current.
        rename_replace(&dir.join("current.bin"), &dir.join("staging.bin")).unwrap();
        rename_replace(&dir.join("current.version"), &dir.join("staging.version")).unwrap();
        manager
            .write_journal(&Journal {
                phase: JournalPhase::RollbackSwapping,
                from_version: Some(Version::parse("2.0.0").unwrap()),
                to_version: Version::parse("1.0.0").unwrap(),
                artifact_sha256: hex(&Sha256::digest(b"one")),
                identity_digest: hex(&Sha256::digest(b"rollback")),
            })
            .unwrap();
        assert_eq!(
            manager.recover().unwrap(),
            RecoveryOutcome::CompletedRollback
        );
        assert_eq!(fs::read(dir.join("current.bin")).unwrap(), b"one");
        assert_eq!(fs::read(dir.join("previous.bin")).unwrap(), b"two");
        assert_identity_preserved(&dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_migration_preserves_identity_and_rejects_future() {
        let v1 = "# cfg\naccount_id = acct-1\ndevice_id = dev-preserved\nfps = 30\n";
        let migrated = migrate_config_text(v1).unwrap();
        assert!(migrated.starts_with("schema_version = 2\n"));
        assert!(migrated.contains("device_id = dev-preserved\n"));
        assert_eq!(migrate_config_text(&migrated).unwrap(), migrated);
        assert!(migrate_config_text("schema_version = 99\n").is_err());
        assert!(migrate_config_text("schema_version = 1\nschema_version = 1\n").is_err());

        let dir = temp_dir("config-migration");
        let path = dir.join("config/config.txt");
        fs::write(&path, v1).unwrap();
        assert!(migrate_config_file(&path).unwrap());
        assert!(fs::read_to_string(&path)
            .unwrap()
            .contains("device_id = dev-preserved"));
        assert_eq!(
            fs::read_to_string(path.with_extension("pre-migration")).unwrap(),
            v1
        );
        assert!(!migrate_config_file(&path).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_preserves_identity_unless_explicit_purge() {
        let dir = temp_dir("cleanup");
        let manager = ReleaseManager::new(&dir);
        manager
            .install(&verified("1.0.0", b"one"), b"one", 0)
            .unwrap();
        let removed = execute_cleanup(&dir, false).unwrap();
        assert!(removed.contains(&PathBuf::from("current.bin")));
        assert!(!dir.join("current.bin").exists());
        assert_identity_preserved(&dir);
        execute_cleanup(&dir, true).unwrap();
        assert!(!dir.join("identity").exists());
        assert!(!dir.join("config").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}

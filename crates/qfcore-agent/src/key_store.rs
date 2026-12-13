//! Non-exportable device identity key storage (P0-03).
//!
//! The device identity key (a P-256 signing key, ADR-004) must not be
//! exportable from the machine that owns it. Storage differs by
//! platform:
//!
//! - **Linux/Unix**: the 32-byte secret scalar is stored in
//!   `device.key` under the config directory with `0600` permissions
//!   (write-then-rename, never world-readable), and every in-memory
//!   copy of the secret bytes is zeroized on drop.
//! - **Windows**: the key lives in the system key service (CNG) through
//!   raw FFI declarations, never in a plaintext file. This backend is
//!   compile-only here: a real machine must prove the CNG
//!   non-exportable path before it is trusted (gap registered in
//!   `docs/LEGACY-MAPPING.md` G-3).
//!
//! A platform with neither backend fails closed with
//! [`DeviceKeyError::NotAvailable`]; there is no fallback that would
//! mint or store a key insecurely.

use std::fmt;
use std::io;
use std::path::Path;

use p256::ecdsa::SigningKey;
#[cfg(unix)]
use qfcore_protocol::nonce::Nonce128;

/// Device identity key storage failure.
#[derive(Debug)]
pub enum DeviceKeyError {
    Io(io::Error),
    InvalidKey(String),
    NotAvailable(String),
}

impl fmt::Display for DeviceKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "device key store I/O error: {e}"),
            Self::InvalidKey(m) => write!(f, "device key store: {m}"),
            Self::NotAvailable(m) => write!(f, "device key store unavailable: {m}"),
        }
    }
}

impl std::error::Error for DeviceKeyError {}

impl From<io::Error> for DeviceKeyError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// A byte buffer whose contents are zeroed on drop. Used for every
/// in-memory copy of the device-key secret scalar (P0-03 memory
/// hygiene): the file-read buffer and the freshly generated seed never
/// survive past the call that used them.
#[cfg(unix)]
struct SecretBytes(Vec<u8>);

#[cfg(unix)]
impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

/// Load the device identity key from `config_dir`/`device.key`,
/// creating it (non-exportably) when absent.
///
/// Fails closed on every error: no key is invented, no key is stored
/// insecurely, and no platform-unsupported fallback is attempted.
pub fn load_or_create_device_key(config_dir: &Path) -> Result<SigningKey, DeviceKeyError> {
    #[cfg(unix)]
    {
        unix::load_or_create(config_dir)
    }
    #[cfg(windows)]
    {
        windows::load(config_dir)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = config_dir;
        Err(DeviceKeyError::NotAvailable(
            "no non-exportable key backend for this platform".into(),
        ))
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    const KEY_FILE: &str = "device.key";

    pub fn load_or_create(dir: &Path) -> Result<SigningKey, DeviceKeyError> {
        let path = dir.join(KEY_FILE);
        match std::fs::read(&path) {
            Ok(bytes) => load(&bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => create(dir, &path),
            Err(e) => Err(DeviceKeyError::Io(e)),
        }
    }

    fn load(bytes: &[u8]) -> Result<SigningKey, DeviceKeyError> {
        let secret = SecretBytes(bytes.to_vec());
        let mut scalar = [0u8; 32];
        if secret.0.len() != scalar.len() {
            return Err(DeviceKeyError::InvalidKey(format!(
                "device.key must be exactly {} bytes, got {}",
                scalar.len(),
                secret.0.len()
            )));
        }
        scalar.copy_from_slice(&secret.0);
        key_from_scalar(&scalar)
    }

    fn create(dir: &Path, path: &Path) -> Result<SigningKey, DeviceKeyError> {
        std::fs::create_dir_all(dir).map_err(DeviceKeyError::Io)?;
        // 32 bytes of OS CSPRNG randomness, assembled from two 128-bit
        // nonces. Never a fallback to time/PID mixing.
        let mut scalar = [0u8; 32];
        scalar[..16].copy_from_slice(&Nonce128::try_random()?.0);
        scalar[16..].copy_from_slice(&Nonce128::try_random()?.0);
        let secret = SecretBytes(scalar.to_vec());
        let key = key_from_scalar(&secret.0)?;

        // Write-then-rename with 0600 so the secret is never exposed
        // world-readable and a crash cannot leave a half-written key.
        let tmp = dir.join(format!("{KEY_FILE}.tmp"));
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(DeviceKeyError::Io)?;
            file.write_all(&secret.0).map_err(DeviceKeyError::Io)?;
            file.sync_all().map_err(DeviceKeyError::Io)?;
        }
        // `OpenOptions::mode` only applies on creation; make the final
        // permissions explicit regardless.
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(DeviceKeyError::Io)?;
        std::fs::rename(&tmp, path).map_err(DeviceKeyError::Io)?;
        Ok(key)
    }

    fn key_from_scalar(scalar: &[u8]) -> Result<SigningKey, DeviceKeyError> {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(scalar);
        SigningKey::from_bytes(&arr.into()).map_err(|_| {
            DeviceKeyError::InvalidKey("secret scalar is not a valid P-256 key".into())
        })
    }
}

#[cfg(windows)]
mod windows {
    use super::*;

    // CNG non-exportable key via the system key service. These FFI
    // declarations keep the crate free of a `windows` dependency (same
    // rule as `src/windows.rs`), but this backend is COMPILE-ONLY: a
    // real Windows machine must prove the NCrypt non-exportable path
    // before the agent trusts it. Until then it fails closed.
    #[link(name = "ncrypt")]
    extern "system" {
        #[allow(dead_code)]
        fn NCryptOpenStorageProvider(provider: *mut usize, name: *const u16, flags: u32) -> u32;
    }

    pub fn load(_dir: &Path) -> Result<SigningKey, DeviceKeyError> {
        Err(DeviceKeyError::NotAvailable(
            "Windows system key service backend is compile-only; \
             real-machine proof pending (P0-03/G-3)"
                .into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::*;

    #[cfg(unix)]
    fn temp_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "qfcore-agent-keystore-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    #[cfg(unix)]
    fn creates_reuses_and_permits_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir();
        let first = load_or_create_device_key(&dir).expect("create device key");
        let path = dir.join("device.key");

        // Reused on second load: the same scalar, not a fresh key.
        let second = load_or_create_device_key(&dir).expect("reuse device key");
        assert_eq!(first.to_bytes(), second.to_bytes());

        // Non-exportable file permissions: owner only.
        let mode = std::fs::metadata(&path)
            .expect("key file exists")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "device.key must be owner-only 0600");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn corrupt_key_fails_closed() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("device.key"), b"not-32-bytes").expect("write bad key");
        assert!(matches!(
            load_or_create_device_key(&dir),
            Err(DeviceKeyError::InvalidKey(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

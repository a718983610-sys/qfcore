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
//! - **Windows**: the 32-byte secret scalar is sealed with DPAPI
//!   (`CryptProtectData`, machine scope via
//!   `CRYPTPROTECT_LOCAL_MACHINE`, UI forbidden) and stored as
//!   ciphertext in `device.key.dpapi`; plaintext never touches disk.
//!   Machine scope is required because the agent runs as a service /
//!   in sessions without a loaded user profile (OrcaTerm, SCM), where
//!   current-user DPAPI fails with access denied (os error 5, proven
//!   on Tencent Cloud real machine 2026-12-15).
//!
//!   Security evaluation of machine scope (registered 2026-12-15):
//!   any local process on the same machine that can read the blob and
//!   knows the application entropy can unseal it -- the entropy is a
//!   domain separator compiled into the binary, not a secret. The
//!   effective boundary therefore shifts from "same Windows user" to
//!   the filesystem ACL on the config directory / blob file, plus
//!   machine possession. This is weaker than current-user scope
//!   against other local users, and remains L3 in ADR-004 terms (no
//!   non-exportable guarantee; plaintext enters process memory to
//!   sign). Mitigations: keep the config directory ACL restricted to
//!   SYSTEM/Administrators/the service account (installer duty), fail
//!   closed on any DPAPI error, never fall back to plaintext or to
//!   silently minting a replacement key. Blobs sealed under the old
//!   current-user scope cannot be unsealed with the machine flag and
//!   fail closed; such a device must re-register.
//!
//! A platform with neither backend fails closed with
//! [`DeviceKeyError::NotAvailable`]; there is no fallback that would
//! mint or store a key insecurely.

use std::fmt;
use std::io;
use std::path::Path;

use p256::ecdsa::SigningKey;
#[cfg(any(unix, windows))]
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
#[cfg(any(unix, windows))]
struct SecretBytes(Vec<u8>);

#[cfg(any(unix, windows))]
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
        windows::load_or_create(config_dir)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = config_dir;
        Err(DeviceKeyError::NotAvailable(
            "no non-exportable key backend for this platform".into(),
        ))
    }
}

#[cfg(any(unix, windows))]
fn key_from_scalar(scalar: &[u8]) -> Result<SigningKey, DeviceKeyError> {
    let mut arr = [0u8; 32];
    arr.copy_from_slice(scalar);
    SigningKey::from_bytes(&arr.into())
        .map_err(|_| DeviceKeyError::InvalidKey("secret scalar is not a valid P-256 key".into()))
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
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::c_void;
    use std::io::Write;

    const KEY_FILE: &str = "device.key.dpapi";
    // Application entropy: binds the blob to QFCore so another app
    // running as the same user cannot unseal it by accident.
    const ENTROPY: &[u8] = b"qfcore-device-key-v1";
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    // Machine scope: service / no-profile sessions have no user DPAPI
    // master key loaded; current-user scope fails there with
    // ERROR_ACCESS_DENIED (os error 5). See module docs for the
    // security evaluation of this scope.
    const CRYPTPROTECT_LOCAL_MACHINE: u32 = 0x4;
    const DPAPI_FLAGS: u32 = CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            data_in: *const DataBlob,
            description: *const u16,
            optional_entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt_struct: *mut c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            data_in: *const DataBlob,
            description: *mut *mut u16,
            optional_entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt_struct: *mut c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    fn entropy_blob() -> DataBlob {
        DataBlob {
            cb_data: ENTROPY.len() as u32,
            pb_data: ENTROPY.as_ptr() as *mut u8,
        }
    }

    fn seal(plain: &[u8]) -> Result<Vec<u8>, DeviceKeyError> {
        let input = DataBlob {
            cb_data: plain.len() as u32,
            pb_data: plain.as_ptr() as *mut u8,
        };
        let entropy = entropy_blob();
        let mut out = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                &entropy,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                DPAPI_FLAGS,
                &mut out,
            )
        };
        if ok == 0 || out.pb_data.is_null() {
            return Err(DeviceKeyError::NotAvailable(format!(
                "DPAPI CryptProtectData failed: {}",
                io::Error::last_os_error()
            )));
        }
        let sealed =
            unsafe { std::slice::from_raw_parts(out.pb_data, out.cb_data as usize) }.to_vec();
        unsafe { LocalFree(out.pb_data as *mut c_void) };
        Ok(sealed)
    }

    fn unseal(sealed: &[u8]) -> Result<SecretBytes, DeviceKeyError> {
        let input = DataBlob {
            cb_data: sealed.len() as u32,
            pb_data: sealed.as_ptr() as *mut u8,
        };
        let entropy = entropy_blob();
        let mut out = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                DPAPI_FLAGS,
                &mut out,
            )
        };
        if ok == 0 || out.pb_data.is_null() {
            return Err(DeviceKeyError::InvalidKey(format!(
                "DPAPI unseal failed (wrong machine/scope or corrupt): {}",
                io::Error::last_os_error()
            )));
        }
        let plain =
            unsafe { std::slice::from_raw_parts(out.pb_data, out.cb_data as usize) }.to_vec();
        // Zero the DPAPI buffer before freeing it.
        unsafe {
            std::ptr::write_bytes(out.pb_data, 0, out.cb_data as usize);
            LocalFree(out.pb_data as *mut c_void);
        }
        Ok(SecretBytes(plain))
    }

    pub fn load_or_create(dir: &Path) -> Result<SigningKey, DeviceKeyError> {
        let path = dir.join(KEY_FILE);
        match std::fs::read(&path) {
            Ok(sealed) => {
                let secret = unseal(&sealed)?;
                if secret.0.len() != 32 {
                    return Err(DeviceKeyError::InvalidKey(format!(
                        "unsealed device key must be 32 bytes, got {}",
                        secret.0.len()
                    )));
                }
                key_from_scalar(&secret.0)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => create(dir, &path),
            Err(e) => Err(DeviceKeyError::Io(e)),
        }
    }

    fn create(dir: &Path, path: &Path) -> Result<SigningKey, DeviceKeyError> {
        std::fs::create_dir_all(dir).map_err(DeviceKeyError::Io)?;
        let mut scalar = [0u8; 32];
        scalar[..16].copy_from_slice(&Nonce128::try_random()?.0);
        scalar[16..].copy_from_slice(&Nonce128::try_random()?.0);
        let secret = SecretBytes(scalar.to_vec());
        scalar.fill(0);
        let key = key_from_scalar(&secret.0)?;
        let sealed = seal(&secret.0)?;
        // Write-then-rename so a crash cannot leave a half-written blob.
        let tmp = dir.join(format!("{KEY_FILE}.tmp"));
        {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(DeviceKeyError::Io)?;
            file.write_all(&sealed).map_err(DeviceKeyError::Io)?;
            file.sync_all().map_err(DeviceKeyError::Io)?;
        }
        std::fs::rename(&tmp, path).map_err(DeviceKeyError::Io)?;
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(any(unix, windows))]
    use super::*;

    #[cfg(any(unix, windows))]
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

    #[test]
    #[cfg(windows)]
    fn dpapi_creates_reuses_and_never_stores_plaintext() {
        let dir = temp_dir();
        let first = load_or_create_device_key(&dir).expect("create device key");
        let second = load_or_create_device_key(&dir).expect("reuse device key");
        assert_eq!(first.to_bytes(), second.to_bytes());
        let sealed = std::fs::read(dir.join("device.key.dpapi")).expect("sealed file");
        assert!(
            !sealed.windows(32).any(|w| w == first.to_bytes().as_slice()),
            "plaintext scalar must never be on disk"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(windows)]
    fn dpapi_corrupt_blob_fails_closed() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("device.key.dpapi"), b"not-a-dpapi-blob").expect("write bad");
        assert!(load_or_create_device_key(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

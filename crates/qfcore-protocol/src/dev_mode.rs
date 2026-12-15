//! Test-key isolation (total-review P0-03).
//!
//! The protocol test keys ([`crate::credential::TEST_ISSUER_SEED`],
//! [`crate::signature::TEST_DEVICE_SEED`]) are public constants: any
//! credential signed with them is forgeable by anyone. They may only
//! be used in an explicit development mode, never in a normal
//! build/run. The decision is fail-closed and requires ALL of:
//!
//! 1. the operator explicitly passed `--test-keys`;
//! 2. a debug build (`debug_assertions` on — release builds refuse
//!    test material unconditionally, even with the flag and env);
//! 3. the environment opt-in `QFCORE_DEV_MODE=1`.
//!
//! Missing any one refuses. Conversely, normal (non-test) operation
//! must refuse known test signing material presented through normal
//! provisioning paths (e.g. an issuer seed file containing
//! `TEST_ISSUER_SEED`): see [`reject_test_issuer_seed`].
//!
//! TODO(ksp): production device keys come from the platform key
//! store. Issuer pinning and the server-certificate pin come from
//! `--provision-file` (see `provisioning`). Test keys stay refused
//! outside the three gates above.

use crate::credential::TEST_ISSUER_SEED;

/// Environment variable that opts a debug build into development
/// mode. Only the exact value `1` counts.
pub const DEV_MODE_ENV: &str = "QFCORE_DEV_MODE";

/// Pure decision core (testable without touching the environment).
pub fn evaluate_test_keys(
    flag: bool,
    debug_build: bool,
    dev_mode_env: Option<&str>,
) -> Result<(), String> {
    if !flag {
        return Err("--test-keys was not passed".into());
    }
    if !debug_build {
        return Err("test keys are refused in release builds (normal build/run isolation)".into());
    }
    if dev_mode_env != Some("1") {
        return Err(format!(
            "test keys require explicit development mode: set {DEV_MODE_ENV}=1"
        ));
    }
    Ok(())
}

/// Whether this process may use the protocol test keys. Binaries
/// call this with their parsed `--test-keys` flag before touching
/// any test material.
pub fn test_keys_allowed(flag: bool) -> Result<(), String> {
    evaluate_test_keys(
        flag,
        cfg!(debug_assertions),
        std::env::var(DEV_MODE_ENV).ok().as_deref(),
    )
}

/// Normal-operation guard: an issuer seed equal to the public test
/// seed is refused, so test signing material cannot enter through
/// the production provisioning path by accident or by copy-paste.
pub fn reject_test_issuer_seed(seed: &[u8; 32]) -> Result<(), String> {
    if *seed == TEST_ISSUER_SEED {
        return Err("issuer seed is the public TEST-ONLY seed; refused in normal operation".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keys_require_flag_debug_build_and_env() {
        // The only allowed combination.
        assert!(evaluate_test_keys(true, true, Some("1")).is_ok());
        // No explicit flag.
        assert!(evaluate_test_keys(false, true, Some("1")).is_err());
        // Release build refuses even with flag + env.
        assert!(evaluate_test_keys(true, false, Some("1")).is_err());
        // No / wrong env opt-in.
        assert!(evaluate_test_keys(true, true, None).is_err());
        assert!(evaluate_test_keys(true, true, Some("0")).is_err());
        assert!(evaluate_test_keys(true, true, Some("true")).is_err());
        assert!(evaluate_test_keys(true, true, Some("")).is_err());
    }

    #[test]
    fn normal_operation_rejects_test_issuer_seed() {
        assert!(reject_test_issuer_seed(&TEST_ISSUER_SEED).is_err());
        assert!(reject_test_issuer_seed(&[0x43; 32]).is_ok());
    }
}

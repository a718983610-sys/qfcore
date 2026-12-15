//! Provisioning file (P0-01/P0-05): the production identity bundle
//! an operator hands to agent/controller so release builds can
//! register without `--test-keys`.
//!
//! Canonical text, one `key=value` per line, strict parsing
//! (unknown/duplicate/out-of-order keys refused, like the release
//! key provisioning manifest):
//!
//! ```text
//! schema=qfcore.provisioning.v1
//! issuer_pubkey=<64 hex>          # Ed25519 issuer verifying key
//! server_cert_sha256=<64 hex>     # SHA-256 pin of server cert DER
//! account_id=<id>                 # controller account (optional)
//! account_token=<hex>             # account-authority token (optional)
//! ```
//!
//! The issuer public key is the verifying half of the server's
//! `--issuer-seed-file` seed; the test issuer key is refused.
//! The cert pin must match the `--server-cert-der` actually
//! presented, checked before connecting. No provisioning file =
//! fail closed, exactly as before.

use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};

use crate::credential::test_only_issuer_verifying_key;

pub const PROVISIONING_SCHEMA: &str = "qfcore.provisioning.v1";
const MAX_FILE_BYTES: usize = 64 * 1024;
const MAX_ACCOUNT_TOKEN_HEX: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provisioning {
    pub issuer_verifying_key: VerifyingKey,
    pub server_cert_sha256: [u8; 32],
    pub account_id: Option<String>,
    pub account_token_hex: Option<String>,
}

fn hex32(value: &str, name: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("provisioning: {name} must be 64 hex chars"));
    }
    let mut out = [0u8; 32];
    for (i, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16)
            .map_err(|_| format!("provisioning: {name} bad hex"))?;
    }
    Ok(out)
}

impl Provisioning {
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > MAX_FILE_BYTES {
            return Err("provisioning: file too large".into());
        }
        let mut schema = None;
        let mut issuer = None;
        let mut pin = None;
        let mut account_id = None;
        let mut account_token = None;
        let mut last_rank = 0usize;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("provisioning: bad line {line:?}"))?;
            let rank = match key {
                "schema" => 1,
                "issuer_pubkey" => 2,
                "server_cert_sha256" => 3,
                "account_id" => 4,
                "account_token" => 5,
                other => return Err(format!("provisioning: unknown key {other}")),
            };
            if rank <= last_rank {
                return Err(format!("provisioning: key {key} duplicate/out of order"));
            }
            last_rank = rank;
            match key {
                "schema" => schema = Some(value.to_string()),
                "issuer_pubkey" => issuer = Some(hex32(value, key)?),
                "server_cert_sha256" => pin = Some(hex32(value, key)?),
                "account_id" => {
                    if value.is_empty() || value.len() > 128 {
                        return Err("provisioning: account_id length".into());
                    }
                    account_id = Some(value.to_string());
                }
                "account_token" => {
                    if value.len() < 128
                        || value.len() > MAX_ACCOUNT_TOKEN_HEX
                        || !value.len().is_multiple_of(2)
                        || !value.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        return Err("provisioning: account_token must be hex".into());
                    }
                    account_token = Some(value.to_string());
                }
                _ => unreachable!(),
            }
        }
        if schema.as_deref() != Some(PROVISIONING_SCHEMA) {
            return Err(format!(
                "provisioning: schema must be {PROVISIONING_SCHEMA}"
            ));
        }
        let issuer_bytes = issuer.ok_or("provisioning: issuer_pubkey required")?;
        let issuer_verifying_key = VerifyingKey::from_bytes(&issuer_bytes)
            .map_err(|_| "provisioning: issuer_pubkey is not a valid Ed25519 key")?;
        if issuer_verifying_key == test_only_issuer_verifying_key() {
            return Err("provisioning: test issuer key refused in production path".into());
        }
        Ok(Self {
            issuer_verifying_key,
            server_cert_sha256: pin.ok_or("provisioning: server_cert_sha256 required")?,
            account_id,
            account_token_hex: account_token,
        })
    }

    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("provisioning: cannot read {}: {e}", path.display()))?;
        Self::parse(&text)
    }

    /// Fail closed unless the presented server cert DER hashes to
    /// the provisioned pin.
    pub fn check_server_cert_der(&self, cert_der: &[u8]) -> Result<(), String> {
        let digest: [u8; 32] = Sha256::digest(cert_der).into();
        if digest != self.server_cert_sha256 {
            return Err("provisioning: server certificate pin mismatch; refusing".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn sample() -> String {
        let issuer = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        let pin: [u8; 32] = Sha256::digest(b"cert").into();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        format!(
            "schema={PROVISIONING_SCHEMA}\nissuer_pubkey={}\nserver_cert_sha256={}\naccount_id=acct-1\n",
            hex(issuer.as_bytes()),
            hex(&pin)
        )
    }

    #[test]
    fn parse_and_pin_check() {
        let p = Provisioning::parse(&sample()).unwrap();
        assert_eq!(p.account_id.as_deref(), Some("acct-1"));
        assert!(p.check_server_cert_der(b"cert").is_ok());
        assert!(p.check_server_cert_der(b"other").is_err());
    }

    #[test]
    fn rejects_test_issuer_and_garbage() {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let test = format!(
            "schema={PROVISIONING_SCHEMA}\nissuer_pubkey={}\nserver_cert_sha256={}\n",
            hex(test_only_issuer_verifying_key().as_bytes()),
            "00".repeat(32)
        );
        assert!(Provisioning::parse(&test).is_err());
        assert!(Provisioning::parse("schema=x\n").is_err());
        assert!(Provisioning::parse(&format!("{}bogus=1\n", sample())).is_err());
    }
}

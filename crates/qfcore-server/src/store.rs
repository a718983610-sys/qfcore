//! Durable server state: device registry + revocation sets
//! (total-review P0-02/P0-10).
//!
//! The registry and the revoked-device / revoked-account sets are
//! persisted to a single file so a server restart cannot resurrect
//! a revoked or unbound device as a fresh legitimate registration,
//! and a device id stays bound to the device key it first
//! registered with. Writes are atomic (temp file in the same
//! directory + fsync + rename). A state file that exists but does
//! not parse is a hard startup error: starting empty would silently
//! drop revocations, which is exactly the failure this prevents.
//!
//! Format (line based, strings percent-encoded):
//! ```text
//! QFCORE-SERVER-STATE 1
//! device <id> <name> <platform> <caps-csv-u8> <kid-hex> <pubkey-hex>
//! revoked-device <id>
//! revoked-account <id>
//! rotation-nonce <id> <16-byte-hex>
//! retired-kid <id> <32-byte-hex>
//! ```
//! Displays are not persisted (relearned at the next session offer;
//! they carry no authorization weight). TODO(multi-node): this is
//! single-node file storage; shared revocation across nodes needs
//! the account-authority store (P0-01/P0-10 remainder).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use qfcore_protocol::Capability;
use qfcore_session::wire::{capability_from_u8, capability_to_u8};

use crate::server::{Result, ServerError};

#[derive(Debug, Clone)]
pub struct StoredDevice {
    pub device_id: String,
    pub name: String,
    pub platform: String,
    pub capabilities: Vec<Capability>,
    pub kid: [u8; 32],
    pub public_key: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct StoredState {
    pub devices: HashMap<String, StoredDevice>,
    pub revoked_devices: HashSet<String>,
    pub revoked_accounts: HashSet<String>,
    /// Nonces already accepted for a device-key rotation. Replay
    /// of one of these must fail after a restart.
    pub rotation_nonces: BTreeMap<String, BTreeSet<[u8; 16]>>,
    /// Device key ids that must not become current again.
    pub retired_kids: BTreeMap<String, BTreeSet<[u8; 32]>>,
}

fn encode_field(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn decode_field(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = value
                .get(i + 1..i + 3)
                .ok_or_else(|| corrupt("truncated percent escape"))?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| corrupt("bad percent escape"))?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| corrupt("field is not UTF-8"))
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return Err(corrupt("odd-length hex"));
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| corrupt("bad hex")))
        .collect()
}

fn hex_array<const N: usize>(value: &str) -> Result<[u8; N]> {
    let bytes = from_hex(value)?;
    bytes
        .try_into()
        .map_err(|_| corrupt("hex length does not match field"))
}

fn corrupt(detail: &str) -> ServerError {
    ServerError::Config(format!("server state file corrupt: {detail}"))
}

/// Load state from `path`. A missing file is an empty state (first
/// boot); an unreadable or malformed file is an error.
pub fn load(path: &Path) -> Result<StoredState> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(StoredState::default()),
        Err(e) => {
            return Err(ServerError::Config(format!(
                "cannot read server state {}: {e}",
                path.display()
            )))
        }
    };
    let mut lines = text.lines();
    if lines.next() != Some("QFCORE-SERVER-STATE 1") {
        return Err(corrupt("bad header"));
    }
    let mut state = StoredState::default();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split(' ').collect();
        match fields.as_slice() {
            ["device", id, name, platform, caps, kid, pubkey] => {
                let capabilities = if caps.is_empty() {
                    Vec::new()
                } else {
                    caps.split(',')
                        .map(|c| {
                            let v: u8 = c.parse().map_err(|_| corrupt("bad capability"))?;
                            let cap =
                                capability_from_u8(v).map_err(|_| corrupt("bad capability"))?;
                            // Persisted state must never carry a
                            // non-grantable capability (e.g. 8).
                            if !cap.is_grantable_in_v1() {
                                return Err(corrupt("non-grantable capability"));
                            }
                            Ok(cap)
                        })
                        .collect::<Result<Vec<_>>>()?
                };
                let kid: [u8; 32] = from_hex(kid)?
                    .try_into()
                    .map_err(|_| corrupt("kid must be 32 bytes"))?;
                let device = StoredDevice {
                    device_id: decode_field(id)?,
                    name: decode_field(name)?,
                    platform: decode_field(platform)?,
                    capabilities,
                    kid,
                    public_key: from_hex(pubkey)?,
                };
                if state
                    .devices
                    .insert(device.device_id.clone(), device)
                    .is_some()
                {
                    return Err(corrupt("duplicate device"));
                }
            }
            ["revoked-device", id] => {
                state.revoked_devices.insert(decode_field(id)?);
            }
            ["revoked-account", id] => {
                state.revoked_accounts.insert(decode_field(id)?);
            }
            ["rotation-nonce", id, hex] => {
                let id = decode_field(id)?;
                let nonce = hex_array::<16>(hex)?;
                let set = state.rotation_nonces.entry(id).or_default();
                if !set.insert(nonce) {
                    return Err(corrupt("duplicate rotation nonce"));
                }
                if set.len() > qfcore_protocol::key_rotation::MAX_ROTATION_NONCES {
                    return Err(corrupt("rotation nonce log over cap"));
                }
            }
            ["retired-kid", id, hex] => {
                let id = decode_field(id)?;
                let kid = hex_array::<32>(hex)?;
                let set = state.retired_kids.entry(id).or_default();
                if !set.insert(kid) {
                    return Err(corrupt("duplicate retired kid"));
                }
                if set.len() > qfcore_protocol::key_rotation::MAX_RETIRED_KIDS {
                    return Err(corrupt("retired key log over cap"));
                }
            }
            _ => return Err(corrupt("unknown record")),
        }
    }
    for (id, nonces) in &state.rotation_nonces {
        if !state.devices.contains_key(id) {
            return Err(corrupt("rotation nonce for unknown device"));
        }
        if nonces.is_empty() {
            return Err(corrupt("empty rotation nonce set"));
        }
    }
    for (id, kids) in &state.retired_kids {
        let Some(device) = state.devices.get(id) else {
            return Err(corrupt("retired kid for unknown device"));
        };
        if kids.contains(&device.kid) {
            return Err(corrupt("current device key is listed as retired"));
        }
    }
    Ok(state)
}

/// Atomically persist `state` to `path` (temp + fsync + rename).
pub fn save(path: &Path, state: &StoredState) -> Result<()> {
    let mut text = String::from("QFCORE-SERVER-STATE 1\n");
    let mut devices: Vec<&StoredDevice> = state.devices.values().collect();
    devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    for device in devices {
        let caps: Vec<String> = device
            .capabilities
            .iter()
            .map(|c| capability_to_u8(*c).to_string())
            .collect();
        text.push_str(&format!(
            "device {} {} {} {} {} {}\n",
            encode_field(&device.device_id),
            encode_field(&device.name),
            encode_field(&device.platform),
            caps.join(","),
            to_hex(&device.kid),
            to_hex(&device.public_key),
        ));
    }
    let mut revoked_devices: Vec<&String> = state.revoked_devices.iter().collect();
    revoked_devices.sort();
    for id in revoked_devices {
        text.push_str(&format!("revoked-device {}\n", encode_field(id)));
    }
    let mut revoked_accounts: Vec<&String> = state.revoked_accounts.iter().collect();
    revoked_accounts.sort();
    for id in revoked_accounts {
        text.push_str(&format!("revoked-account {}\n", encode_field(id)));
    }
    for (id, nonces) in &state.rotation_nonces {
        for nonce in nonces {
            text.push_str(&format!(
                "rotation-nonce {} {}\n",
                encode_field(id),
                to_hex(nonce)
            ));
        }
    }
    for (id, kids) in &state.retired_kids {
        for kid in kids {
            text.push_str(&format!(
                "retired-kid {} {}\n",
                encode_field(id),
                to_hex(kid)
            ));
        }
    }

    let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    let tmp: PathBuf = match dir {
        Some(dir) => dir.join(format!(
            ".{}.tmp-{}",
            path.file_name().unwrap_or_default().to_string_lossy(),
            std::process::id()
        )),
        None => PathBuf::from(format!(".qfcore-state.tmp-{}", std::process::id())),
    };
    let write = (|| -> std::io::Result<()> {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        if let Some(dir) = dir {
            if let Ok(dir_file) = std::fs::File::open(dir) {
                let _ = dir_file.sync_all();
            }
        }
        Ok(())
    })();
    if let Err(e) = write {
        let _ = std::fs::remove_file(&tmp);
        return Err(ServerError::Config(format!(
            "cannot persist server state {}: {e}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trips_and_corrupt_file_fails_closed() {
        let dir = std::env::temp_dir().join(format!("qfcore-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.txt");
        // Missing file = empty first boot.
        assert!(load(&path).unwrap().devices.is_empty());

        let mut state = StoredState::default();
        state.devices.insert(
            "dev 1/%".into(),
            StoredDevice {
                device_id: "dev 1/%".into(),
                name: "Desk PC".into(),
                platform: "windows".into(),
                capabilities: vec![Capability::ViewDesktop, Capability::FileRead],
                kid: [7; 32],
                public_key: vec![4, 1, 2, 3],
            },
        );
        state.revoked_devices.insert("dev-2".into());
        state.revoked_accounts.insert("alice".into());
        save(&path, &state).unwrap();

        let loaded = load(&path).unwrap();
        let device = &loaded.devices["dev 1/%"];
        assert_eq!(device.name, "Desk PC");
        assert_eq!(device.capabilities.len(), 2);
        assert_eq!(device.kid, [7; 32]);
        assert!(loaded.revoked_devices.contains("dev-2"));
        assert!(loaded.revoked_accounts.contains("alice"));

        std::fs::write(&path, "garbage\n").unwrap();
        assert!(load(&path).is_err(), "corrupt state must fail closed");

        // Capability 8 (automation.execute) in persisted state is
        // corrupt: registration never writes it, load must not revive it.
        let kid_hex = "07".repeat(32);
        std::fs::write(
            &path,
            format!("QFCORE-SERVER-STATE 1\ndevice dev-1 PC windows 1,8 {kid_hex} 04010203\n"),
        )
        .unwrap();
        assert!(
            load(&path).is_err(),
            "non-grantable capability must fail closed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_history_round_trips_and_fails_closed() {
        let dir = std::env::temp_dir().join(format!("qfcore-store-rot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.txt");
        let mut state = StoredState::default();
        state.devices.insert(
            "dev-1".into(),
            StoredDevice {
                device_id: "dev-1".into(),
                name: "lab".into(),
                platform: "linux".into(),
                capabilities: vec![],
                kid: [1; 32],
                public_key: vec![4, 9],
            },
        );
        state
            .rotation_nonces
            .entry("dev-1".into())
            .or_default()
            .insert([9u8; 16]);
        state
            .retired_kids
            .entry("dev-1".into())
            .or_default()
            .insert([2u8; 32]);
        save(&path, &state).unwrap();
        let loaded = load(&path).unwrap();
        assert!(loaded.rotation_nonces["dev-1"].contains(&[9u8; 16]));
        assert!(loaded.retired_kids["dev-1"].contains(&[2u8; 32]));

        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            format!("{text}rotation-nonce dev-1 {}\n", "09".repeat(16)),
        )
        .unwrap();
        assert!(load(&path).is_err(), "duplicate nonce");

        std::fs::write(
            &path,
            format!("{text}retired-kid dev-1 {}\n", "01".repeat(32)),
        )
        .unwrap();
        assert!(load(&path).is_err(), "current kid listed as retired");

        std::fs::write(
            &path,
            format!("{text}rotation-nonce missing {}\n", "0a".repeat(16)),
        )
        .unwrap();
        assert!(load(&path).is_err(), "nonce for unknown device");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

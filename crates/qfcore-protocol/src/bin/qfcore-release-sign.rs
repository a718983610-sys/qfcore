//! `qfcore-release-sign` — Ed25519 release-signing tool
//! (production-trust decision, 2026-12-15; see
//! `docs/PRODUCTION-TRUST.md`).
//!
//! ```text
//! qfcore-release-sign keygen    --out release.key --provisioning-out release-keys.txt
//! qfcore-release-sign provision --out release-keys.txt \
//!     --key release.key:active --key release-next.key:next
//! qfcore-release-sign sign      --key release.key --manifest manifest.txt --out manifest.sig
//! qfcore-release-sign verify    --provisioning release-keys.txt \
//!     --manifest manifest.txt --signature manifest.sig
//! qfcore-release-sign show      --provisioning release-keys.txt
//! ```
//!
//! Custody rules enforced by the tool: the private key file is
//! written `0600`, never overwrites, and is refused inside a git
//! worktree unless `--allow-in-repo` is given explicitly. Only the
//! provisioning manifest (public keys) is publishable.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use qfcore_protocol::release::BuildManifest;
use qfcore_protocol::release_signing::{
    ProvisionedKey, ReleaseKeyProvisioning, ReleaseKeyStatus, ReleaseSigningKey,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("qfcore-release-sign: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let (command, rest) = args
        .split_first()
        .ok_or("usage: qfcore-release-sign <keygen|provision|sign|verify|show> [options]")?;
    let opts = Options::parse(rest)?;
    match command.as_str() {
        "keygen" => {
            let key = ReleaseSigningKey::generate().map_err(|error| error.to_string())?;
            write_private(
                opts.require_path("out")?,
                key.render_private_key_file().as_bytes(),
                opts.flag("allow-in-repo"),
            )?;
            let provisioning =
                ReleaseKeyProvisioning::new(vec![key.provisioning_entry(ReleaseKeyStatus::Active)])
                    .map_err(|error| error.to_string())?;
            write_public(
                opts.require_path("provisioning-out")?,
                provisioning.render().as_bytes(),
            )?;
            println!("release key id: {}", key.key_id());
            println!("provisioning digest: {}", provisioning.digest());
            println!("keep the private key in the signing environment only");
            Ok(())
        }
        "provision" => {
            let mut entries = Vec::new();
            for spec in opts.all("key") {
                let (path, status) = split_status(&spec)?;
                let key = load_private_key(Path::new(path))?;
                entries.push(key.provisioning_entry(status));
            }
            for spec in opts.all("pub") {
                let (public_hex, status) = split_status(&spec)?;
                let public_key = parse_hex_32(public_hex)?;
                entries.push(
                    ProvisionedKey::new(public_key, status).map_err(|error| error.to_string())?,
                );
            }
            if entries.is_empty() {
                return Err("provision needs at least one --key or --pub entry".to_owned());
            }
            let provisioning =
                ReleaseKeyProvisioning::new(entries).map_err(|error| error.to_string())?;
            write_public(opts.require_path("out")?, provisioning.render().as_bytes())?;
            println!("provisioning digest: {}", provisioning.digest());
            Ok(())
        }
        "sign" => {
            let key = load_private_key(opts.require_path("key")?)?;
            let manifest = load_manifest(opts.require_path("manifest")?)?;
            let signature = key
                .sign_manifest(&manifest)
                .map_err(|error| error.to_string())?;
            write_public(
                opts.require_path("out")?,
                format!("{}\n", hex(&signature)).as_bytes(),
            )?;
            println!("signed by {}", key.key_id());
            Ok(())
        }
        "verify" => {
            let provisioning = load_provisioning(opts.require_path("provisioning")?)?;
            let manifest = load_manifest(opts.require_path("manifest")?)?;
            let signature_text = read_text(opts.require_path("signature")?)?;
            let signature = parse_hex(signature_text.trim())?;
            let key_id = provisioning
                .verify_any(&manifest, &signature)
                .map_err(|error| error.to_string())?;
            println!("signature valid; signed by {key_id}");
            Ok(())
        }
        "show" => {
            let provisioning = load_provisioning(opts.require_path("provisioning")?)?;
            print!("{}", provisioning.render());
            println!("digest: {}", provisioning.digest());
            Ok(())
        }
        other => Err(format!("unknown command: {other}")),
    }
}

fn split_status(spec: &str) -> Result<(&str, ReleaseKeyStatus), String> {
    let (value, status) = spec
        .rsplit_once(':')
        .ok_or_else(|| format!("entry must end with :active|:next|:retired: {spec}"))?;
    let status = match status {
        "active" => ReleaseKeyStatus::Active,
        "next" => ReleaseKeyStatus::Next,
        "retired" => ReleaseKeyStatus::Retired,
        _ => return Err(format!("unknown key status in entry: {spec}")),
    };
    Ok((value, status))
}

fn load_private_key(path: &Path) -> Result<ReleaseSigningKey, String> {
    ReleaseSigningKey::parse_private_key_file(&read_text(path)?).map_err(|error| error.to_string())
}

fn load_provisioning(path: &Path) -> Result<ReleaseKeyProvisioning, String> {
    ReleaseKeyProvisioning::parse(&read_text(path)?).map_err(|error| error.to_string())
}

fn load_manifest(path: &Path) -> Result<BuildManifest, String> {
    BuildManifest::parse(&read_text(path)?).map_err(|error| error.to_string())
}

fn read_text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))
}

fn write_public(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_new(path, bytes, false)
}

/// Private material: `0600`, no overwrite, refused inside a git
/// worktree unless explicitly overridden.
fn write_private(path: &Path, bytes: &[u8], allow_in_repo: bool) -> Result<(), String> {
    if !allow_in_repo && inside_git_worktree(path) {
        return Err(format!(
            "refusing to write a private key inside a git worktree: {} \
             (move it to the signing environment, or pass --allow-in-repo)",
            path.display()
        ));
    }
    write_new(path, bytes, true)
}

fn write_new(path: &Path, bytes: &[u8], private: bool) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(not(unix))]
    let _ = private;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("cannot create {}: {error}", path.display()))?;
    use std::io::Write;
    file.write_all(bytes)
        .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    file.sync_all()
        .map_err(|error| format!("cannot sync {}: {error}", path.display()))
}

fn inside_git_worktree(path: &Path) -> bool {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut dir = absolute.parent().map(Path::to_path_buf);
    while let Some(current) = dir {
        if current.join(".git").exists() {
            return true;
        }
        dir = current.parent().map(Path::to_path_buf);
    }
    false
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("hex value has odd length".to_owned());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((hex_value(pair[0])? << 4) | hex_value(pair[1])?);
    }
    Ok(out)
}

fn parse_hex_32(text: &str) -> Result<[u8; 32], String> {
    let bytes = parse_hex(text)?;
    bytes
        .try_into()
        .map_err(|_| "expected 64 hex characters".to_owned())
}

fn hex_value(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("value is not hex".to_owned()),
    }
}

/// Minimal `--key value` / `--flag` parser.
struct Options {
    values: Vec<(String, String)>,
    flags: Vec<String>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut values = Vec::new();
        let mut flags = Vec::new();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            match arg.strip_prefix("--") {
                Some("allow-in-repo") => flags.push("allow-in-repo".to_owned()),
                Some(name) => {
                    let value = iter
                        .next()
                        .ok_or_else(|| format!("--{name} needs a value"))?;
                    values.push((name.to_owned(), value.clone()));
                }
                None => return Err(format!("unexpected argument: {arg}")),
            }
        }
        Ok(Self { values, flags })
    }

    fn require(&self, name: &str) -> Result<&str, String> {
        self.values
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .ok_or_else(|| format!("--{name} is required"))
    }

    fn require_path(&self, name: &str) -> Result<&Path, String> {
        self.require(name).map(Path::new)
    }

    fn all(&self, name: &str) -> Vec<String> {
        self.values
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .collect()
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|flag| flag == name)
    }
}

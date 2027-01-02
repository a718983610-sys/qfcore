//! `qfcore-account` — custody tool for account-token issuance.
//!
//! ```text
//! qfcore-account keygen --out account.key
//! qfcore-account issue  --key account.key --kid k --token-id t \
//!     --account alice --session s --issued-at 1000 --expires-at 2000 \
//!     --bind dev-1:view.desktop,audio.listen --out token.txt
//! qfcore-account show   --token token.txt
//! ```
//!
//! This is the issuance-side tool that tests already had as
//! `issue_account_token`. It does not run an account service, does
//! not push revocation, and does not close P0-01. Private keys are
//! `0600`, never overwritten, and refused inside a git worktree
//! unless `--allow-in-repo` is explicit. `automation.execute` is
//! never grantable. `show` parses and does not treat a signature
//! as trusted.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ed25519_dalek::SigningKey;
use qfcore_protocol::authorization::Capability;
use qfcore_server::{
    inspect_account_token, issue_account_token, AccountDeviceBinding, AccountTokenClaims,
};

fn main() -> ExitCode {
    if std::env::args()
        .skip(1)
        .any(|a| qfcore_protocol::build_identity::is_version_arg(&a))
    {
        println!(
            "{}",
            qfcore_protocol::build_identity::version_line(
                "qfcore-account",
                env!("CARGO_PKG_VERSION")
            )
        );
        return ExitCode::SUCCESS;
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("qfcore-account: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let (command, rest) = args.split_first().ok_or(
        "usage: qfcore-account <keygen|issue|show> [options]\n\
         this tool does not close P0-01 and is not the QFRemote account service",
    )?;
    let opts = Options::parse(rest)?;
    match command.as_str() {
        "keygen" => {
            let key = generate_key();
            write_private(
                opts.require_path("out")?,
                &render_key(&key),
                opts.flag("allow-in-repo"),
            )?;
            println!("public_key={}", hex(&key.verifying_key().to_bytes()));
            println!("keep the private key in operator custody; this does not provision a server");
            Ok(())
        }
        "issue" => {
            let key = load_key(opts.require_path("key")?)?;
            let bindings = bindings_from(&opts)?;
            let claims = AccountTokenClaims {
                kid: opts.require("kid")?.to_owned(),
                token_id: opts.require("token-id")?.to_owned(),
                account_id: opts.require("account")?.to_owned(),
                session_id: opts.require("session")?.to_owned(),
                issued_at_unix: parse_u64(opts.require("issued-at")?, "issued-at")?,
                expires_at_unix: parse_u64(opts.require("expires-at")?, "expires-at")?,
                bindings,
            };
            let token = issue_account_token(&key, &claims)
                .ok_or("claims were refused by the canonical encoder")?;
            write_public(opts.require_path("out")?, format!("{token}\n").as_bytes())?;
            println!(
                "issued token for account {} session {}; signature is not a P0-01 qualification",
                claims.account_id, claims.session_id
            );
            Ok(())
        }
        "show" => {
            let text = std::fs::read_to_string(opts.require_path("token")?)
                .map_err(|error| format!("cannot read token: {error}"))?;
            let inspected = inspect_account_token(text.trim())
                .ok_or("token does not parse; show does not check the signature")?;
            println!("signature: not checked");
            println!("kid: {}", inspected.claims.kid);
            println!("token_id: {}", inspected.claims.token_id);
            println!("account: {}", inspected.claims.account_id);
            println!("session: {}", inspected.claims.session_id);
            println!("issued_at: {}", inspected.claims.issued_at_unix);
            println!("expires_at: {}", inspected.claims.expires_at_unix);
            for binding in &inspected.claims.bindings {
                let names: Vec<&str> = binding.ceiling.iter().map(|cap| cap.name()).collect();
                println!("bind: {} {}", binding.device_id, names.join(","));
            }
            println!("P0-01: not closed by this tool");
            Ok(())
        }
        other => Err(format!("unknown command: {other}")),
    }
}

fn bindings_from(opts: &Options) -> Result<Vec<AccountDeviceBinding>, String> {
    let specs = opts.all("bind");
    if specs.is_empty() {
        return Err("issue needs at least one --bind device:cap,cap".to_owned());
    }
    let mut bindings = Vec::new();
    for spec in specs {
        let (device, caps) = spec
            .split_once(':')
            .ok_or_else(|| format!("--bind must be device:cap,cap, not {spec}"))?;
        if device.is_empty() {
            return Err("--bind device id is empty".to_owned());
        }
        let mut ceiling = Vec::new();
        for name in caps.split(',') {
            if name.is_empty() {
                continue;
            }
            let cap = capability_by_name(name)?;
            if !cap.is_grantable_in_v1() {
                return Err(format!("{name} is never grantable; refusing to issue it"));
            }
            if !ceiling.contains(&cap) {
                ceiling.push(cap);
            }
        }
        if ceiling.is_empty() {
            return Err(format!("--bind {device} has no capabilities"));
        }
        bindings.push(AccountDeviceBinding {
            device_id: device.to_owned(),
            ceiling,
        });
    }
    Ok(bindings)
}

fn capability_by_name(name: &str) -> Result<Capability, String> {
    Capability::ALL
        .into_iter()
        .find(|cap| cap.name() == name)
        .ok_or_else(|| format!("unknown capability {name}"))
}

fn render_key(key: &SigningKey) -> Vec<u8> {
    format!(
        "schema=qfcore.account-key.v1\nseed_hex={}\n",
        hex(&key.to_bytes())
    )
    .into_bytes()
}

fn generate_key() -> SigningKey {
    let mut seed = [0u8; 32];
    let rng = ring::rand::SystemRandom::new();
    ring::rand::SecureRandom::fill(&rng, &mut seed).expect("system random");
    SigningKey::from_bytes(&seed)
}

fn parse_u64(text: &str, name: &str) -> Result<u64, String> {
    text.parse()
        .map_err(|_| format!("--{name} must be a unix second count"))
}

fn load_key(path: &Path) -> Result<SigningKey, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let mut seed = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| format!("bad key line: {line}"))?;
        if name.trim() == "seed_hex" {
            seed = Some(parse_hex_32(value.trim())?);
        }
    }
    let seed = seed.ok_or("account key file has no seed_hex")?;
    Ok(SigningKey::from_bytes(&seed))
}

fn parse_hex_32(text: &str) -> Result<[u8; 32], String> {
    let bytes = parse_hex(text)?;
    bytes
        .try_into()
        .map_err(|_| "seed_hex must be 32 bytes".to_owned())
}

fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err("hex length is odd".to_owned());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let nibble = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err("hex is not hexadecimal".to_owned()),
        }
    };
    for pair in bytes.chunks(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn write_public(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_new(path, bytes, false)
}

fn write_private(path: &Path, bytes: &[u8], allow_in_repo: bool) -> Result<(), String> {
    if !allow_in_repo && inside_git_worktree(path) {
        return Err(format!(
            "refusing to write a private key inside a git worktree: {} \
             (move it to operator custody, or pass --allow-in-repo)",
            path.display()
        ));
    }
    write_new(path, bytes, true)
}

fn write_new(path: &Path, bytes: &[u8], private: bool) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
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
            let Some(name) = arg.strip_prefix("--") else {
                return Err(format!("unexpected argument {arg}"));
            };
            if name == "allow-in-repo" {
                flags.push(name.to_owned());
            } else {
                let value = iter
                    .next()
                    .ok_or_else(|| format!("--{name} needs a value"))?;
                values.push((name.to_owned(), value.clone()));
            }
        }
        Ok(Self { values, flags })
    }
    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|flag| flag == name)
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
    fn all(&self, name: &str) -> Vec<&str> {
        self.values
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }
}

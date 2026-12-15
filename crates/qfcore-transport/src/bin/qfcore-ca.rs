//! `qfcore-ca` — self-built private CA ceremony tool
//! (production-trust decision, 2026-12-15; see
//! `docs/PRODUCTION-TRUST.md`).
//!
//! ```text
//! qfcore-ca root         --cn "QFRemote Root CA" --out-cert root.der --out-key root.key.der [--days 3650]
//! qfcore-ca intermediate --root-cert root.der --root-key root.key.der \
//!                        --cn "QFRemote Issuing CA" --out-cert issuing.der --out-key issuing.key.der [--days 1825]
//! qfcore-ca leaf         --intermediate-cert issuing.der --intermediate-key issuing.key.der \
//!                        --name relay.example.com [--name 203.0.113.7] \
//!                        --out-cert leaf.der --out-key leaf.key.der [--days 90]
//! qfcore-ca pin          --cert leaf.der
//! qfcore-ca pins init|show|begin-rotation|complete-rotation --file pins.txt [--pin <hex>]
//! qfcore-ca crl          --kind root|intermediate --cert issuing.der --key issuing.key.der \
//!                        --out issuing.crl [--revoke-cert leaf.der ...] [--days 7]
//! qfcore-ca ocsp         --kind root|intermediate --cert issuing.der --key issuing.key.der \
//!                        --subject leaf.der --status good|revoked|unknown --out leaf.ocsp [--days 7]
//! ```
//!
//! Custody rules enforced by the tool, not just documented:
//! private keys are written `0600`, never overwrite an existing
//! file, and are refused inside a git worktree unless
//! `--allow-in-repo` is given explicitly. Run `root` offline.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use qfcore_transport::ca::{
    CaAuthority, CaKind, PinSet, RevokedCertificate, INTERMEDIATE_MAX_VALIDITY_DAYS,
    LEAF_DEFAULT_VALIDITY_DAYS, ROOT_MAX_VALIDITY_DAYS,
};
use qfcore_transport::{CertificatePin, OcspCertStatus};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("qfcore-ca: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let (command, rest) = args
        .split_first()
        .ok_or("usage: qfcore-ca <root|intermediate|leaf|pin|pins|crl|ocsp> [options]")?;
    let opts = Options::parse(rest)?;
    match command.as_str() {
        "root" => {
            let cn = opts.require("cn")?;
            let days = opts.days("days", ROOT_MAX_VALIDITY_DAYS)?;
            let root = CaAuthority::generate_root(cn, days, now_unix()?)
                .map_err(|error| error.to_string())?;
            write_public(opts.require_path("out-cert")?, root.cert_der())?;
            write_private(
                opts.require_path("out-key")?,
                &root.key_der(),
                opts.flag("allow-in-repo"),
            )?;
            println!("root certificate pin: {}", root.cert_pin().to_hex());
            println!("keep the root key offline; it signs intermediates only");
            Ok(())
        }
        "intermediate" => {
            let root = load_authority(
                CaKind::Root,
                opts.require_path("root-cert")?,
                opts.require_path("root-key")?,
            )?;
            let cn = opts.require("cn")?;
            let days = opts.days("days", INTERMEDIATE_MAX_VALIDITY_DAYS)?;
            let intermediate = root
                .issue_intermediate(cn, days, now_unix()?)
                .map_err(|error| error.to_string())?;
            write_public(opts.require_path("out-cert")?, intermediate.cert_der())?;
            write_private(
                opts.require_path("out-key")?,
                &intermediate.key_der(),
                opts.flag("allow-in-repo"),
            )?;
            println!(
                "intermediate certificate pin: {}",
                intermediate.cert_pin().to_hex()
            );
            Ok(())
        }
        "leaf" => {
            let intermediate = load_authority(
                CaKind::Intermediate,
                opts.require_path("intermediate-cert")?,
                opts.require_path("intermediate-key")?,
            )?;
            let names = opts.all("name");
            if names.is_empty() {
                return Err("leaf needs at least one --name".to_owned());
            }
            let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
            let days = opts.days("days", LEAF_DEFAULT_VALIDITY_DAYS)?;
            let issued = intermediate
                .issue_leaf(&name_refs, days, now_unix()?)
                .map_err(|error| error.to_string())?;
            write_public(opts.require_path("out-cert")?, &issued.chain_der[0])?;
            write_private(
                opts.require_path("out-key")?,
                &issued.key_der,
                opts.flag("allow-in-repo"),
            )?;
            println!(
                "leaf certificate pin: {}",
                CertificatePin::from_cert_der(&issued.chain_der[0]).to_hex()
            );
            println!("publish this pin to clients before deploying the leaf");
            Ok(())
        }
        "pin" => {
            let cert = read_file(opts.require_path("cert")?)?;
            println!("{}", CertificatePin::from_cert_der(&cert).to_hex());
            Ok(())
        }
        "pins" => pins(&opts),
        "crl" => issue_crl(&opts),
        "ocsp" => issue_ocsp(&opts),
        other => Err(format!("unknown command: {other}")),
    }
}

fn issue_crl(opts: &Options) -> Result<(), String> {
    let kind = match opts.require("kind")? {
        "root" => CaKind::Root,
        "intermediate" => CaKind::Intermediate,
        other => return Err(format!("--kind must be root or intermediate, not {other}")),
    };
    let authority = load_authority(kind, opts.require_path("cert")?, opts.require_path("key")?)?;
    let days = opts.days("days", 7)?;
    let now = now_unix()?;
    let next = now
        .checked_add(
            i64::from(days)
                .checked_mul(86_400)
                .ok_or_else(|| "--days is out of range".to_owned())?,
        )
        .ok_or_else(|| "--days is out of range".to_owned())?;
    let mut revoked = Vec::new();
    for path in opts.all("revoke-cert") {
        let der = read_file(Path::new(&path))?;
        revoked.push(
            RevokedCertificate::from_certificate(&der, now).map_err(|error| error.to_string())?,
        );
    }
    let crl = authority
        .issue_crl(&revoked, now, next)
        .map_err(|error| error.to_string())?;
    write_public(opts.require_path("out")?, &crl)?;
    println!(
        "crl signed by {} with {} revoked serial(s); clients must receive this list with the CA root",
        kind_name(kind),
        revoked.len()
    );
    Ok(())
}

fn kind_name(kind: CaKind) -> &'static str {
    match kind {
        CaKind::Root => "root",
        CaKind::Intermediate => "intermediate",
    }
}

fn issue_ocsp(opts: &Options) -> Result<(), String> {
    let kind = match opts.require("kind")? {
        "root" => CaKind::Root,
        "intermediate" => CaKind::Intermediate,
        other => return Err(format!("--kind must be root or intermediate, not {other}")),
    };
    let authority = load_authority(kind, opts.require_path("cert")?, opts.require_path("key")?)?;
    let subject = read_file(opts.require_path("subject")?)?;
    let status = match opts.require("status")? {
        "good" => OcspCertStatus::Good,
        "unknown" => OcspCertStatus::Unknown,
        "revoked" => OcspCertStatus::Revoked {
            revoked_at_unix: now_unix()?,
        },
        other => {
            return Err(format!(
                "--status must be good, revoked, or unknown, not {other}"
            ))
        }
    };
    let days = opts.days("days", 7)?;
    let now = now_unix()?;
    let next = now
        .checked_add(
            i64::from(days)
                .checked_mul(86_400)
                .ok_or_else(|| "--days is out of range".to_owned())?,
        )
        .ok_or_else(|| "--days is out of range".to_owned())?;
    let response = qfcore_transport::issue_ocsp_response(&authority, &subject, status, now, next)
        .map_err(|error| error.to_string())?;
    write_public(opts.require_path("out")?, &response)?;
    println!(
        "ocsp response signed by {}; clients that configure OCSP must receive it with the CRLs. rustls does not validate a handshake staple",
        kind_name(kind)
    );
    Ok(())
}

fn pins(opts: &Options) -> Result<(), String> {
    let action = opts
        .positional
        .first()
        .ok_or("usage: qfcore-ca pins <init|show|begin-rotation|complete-rotation> --file pins.txt [--pin <hex>]")?
        .as_str();
    let file = opts.require_path("file")?;
    match action {
        "init" => {
            let pin = parse_pin(opts)?;
            write_public(file, PinSet::new(pin).render().as_bytes())?;
            println!("pin set initialised with {}", pin.to_hex());
            Ok(())
        }
        "show" => {
            let set = load_pin_set(file)?;
            print!("{}", set.render());
            Ok(())
        }
        "begin-rotation" => {
            let pin = parse_pin(opts)?;
            let mut set = load_pin_set(file)?;
            set.begin_rotation(pin).map_err(|error| error.to_string())?;
            rewrite_public(file, set.render().as_bytes())?;
            println!(
                "rotation overlap published: {} pin(s); deploy the new leaf, then complete-rotation",
                set.pins().len()
            );
            Ok(())
        }
        "complete-rotation" => {
            let pin = parse_pin(opts)?;
            let mut set = load_pin_set(file)?;
            set.complete_rotation(pin)
                .map_err(|error| error.to_string())?;
            rewrite_public(file, set.render().as_bytes())?;
            println!("rotation complete; only {} remains", pin.to_hex());
            Ok(())
        }
        other => Err(format!("unknown pins action: {other}")),
    }
}

fn parse_pin(opts: &Options) -> Result<CertificatePin, String> {
    CertificatePin::from_hex(opts.require("pin")?).map_err(|error| error.to_string())
}

fn load_pin_set(file: &Path) -> Result<PinSet, String> {
    let text = String::from_utf8(read_file(file)?)
        .map_err(|_| format!("{} is not UTF-8 text", file.display()))?;
    PinSet::parse(&text).map_err(|error| error.to_string())
}

fn load_authority(kind: CaKind, cert_path: &Path, key_path: &Path) -> Result<CaAuthority, String> {
    let cert_der = read_file(cert_path)?;
    let key_der = read_file(key_path)?;
    CaAuthority::from_parts(kind, cert_der, &key_der, now_unix()?)
        .map_err(|error| error.to_string())
}

fn now_unix() -> Result<i64, String> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system clock is before the Unix epoch".to_owned())?
        .as_secs();
    i64::try_from(secs).map_err(|_| "system clock is out of range".to_owned())
}

fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))
}

/// Public material: refuse to overwrite (a ceremony artifact is
/// never silently replaced).
fn write_public(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_new(path, bytes, false)
}

/// Pin-set files are living configuration: rotation rewrites them.
fn rewrite_public(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|error| format!("cannot write {}: {error}", path.display()))
}

/// Private material: `0600`, no overwrite, and refused inside a
/// git worktree unless explicitly overridden — private keys never
/// enter a repository by accident.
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

/// Minimal `--key value` / `--flag` parser; unknown options are
/// refused rather than ignored.
struct Options {
    values: Vec<(String, String)>,
    flags: Vec<String>,
    positional: Vec<String>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut values = Vec::new();
        let mut flags = Vec::new();
        let mut positional = Vec::new();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if let Some(name) = arg.strip_prefix("--") {
                if name == "allow-in-repo" {
                    flags.push(name.to_owned());
                } else {
                    let value = iter
                        .next()
                        .ok_or_else(|| format!("--{name} needs a value"))?;
                    values.push((name.to_owned(), value.clone()));
                }
            } else {
                positional.push(arg.clone());
            }
        }
        Ok(Self {
            values,
            flags,
            positional,
        })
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

    fn days(&self, name: &str, default: u32) -> Result<u32, String> {
        match self.values.iter().find(|(key, _)| key == name) {
            Some((_, value)) => value
                .parse()
                .map_err(|_| format!("--{name} must be a whole number of days")),
            None => Ok(default),
        }
    }
}

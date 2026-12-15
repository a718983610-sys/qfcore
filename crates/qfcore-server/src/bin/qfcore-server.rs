//! QFCore coordination server binary.
//!
//! Usage:
//!   qfcore-server --listen 0.0.0.0:4433 \
//!       --cert-der server-cert.der --key-der server-key.der \
//!       --issuer-seed-file issuer-seed.bin \
//!       --allow alice=dev-1:view,input,file [--allow ...] \
//!       [--bandwidth-bytes-per-sec 25000000]
//!
//! Certificate/key are DER files (the transport adapter's current
//! shape; see crate docs TODO(production-tls)). The issuer seed file
//! is exactly 32 raw bytes: the Ed25519 seed that signs short-term
//! authorization credentials. Treat it as a production secret.
//! `--allow` entries are the deny-by-default development authorizer;
//! capability names: view, keyboard, pointer, clipboard-read,
//! clipboard-write, file-read, file-write.
//! Logs are one JSON object per lifecycle event on stderr.
//!
//! `--test-keys` (development only): generate a self-signed TLS
//! identity, write its certificate DER to `--cert-out`
//! (default `qfcore-server-cert.der`) for agent/controller pinning,
//! and use the protocol test issuer seed. Never for production.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use ed25519_dalek::{SigningKey, VerifyingKey};
use qfcore_protocol::Capability;
use qfcore_server::{
    AllowlistAuthorizer, RelayMode, Server, ServerConfig, SignedTokenAccountAuthority,
};
use qfcore_transport::TestTls;

struct Args {
    listen: SocketAddr,
    cert_der: Option<PathBuf>,
    key_der: Option<PathBuf>,
    issuer_seed_file: Option<PathBuf>,
    cert_out: PathBuf,
    test_keys: bool,
    state_file: Option<PathBuf>,
    allow: Vec<String>,
    bandwidth: Option<u64>,
    transparent_relay: bool,
    print_issuer_pubkey: bool,
    print_cert_pin: Option<PathBuf>,
    /// `kid` + Ed25519 verifying key for account-token signatures.
    account_pubkeys: Vec<(String, VerifyingKey)>,
}

fn parse_args() -> Result<Args, String> {
    let mut listen = None;
    let mut cert_der = None;
    let mut key_der = None;
    let mut issuer_seed_file = None;
    let mut allow = Vec::new();
    let mut bandwidth = None;
    let mut cert_out = PathBuf::from("qfcore-server-cert.der");
    let mut test_keys = false;
    let mut transparent_relay = false;
    let mut state_file = None;
    let mut print_issuer_pubkey = false;
    let mut print_cert_pin = None;
    let mut account_pubkeys = Vec::new();
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| {
            iter.next()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        match arg.as_str() {
            "--listen" => {
                listen = Some(
                    value("--listen")?
                        .parse::<SocketAddr>()
                        .map_err(|e| format!("invalid --listen: {e}"))?,
                )
            }
            "--cert-der" => cert_der = Some(PathBuf::from(value("--cert-der")?)),
            "--key-der" => key_der = Some(PathBuf::from(value("--key-der")?)),
            "--issuer-seed-file" => {
                issuer_seed_file = Some(PathBuf::from(value("--issuer-seed-file")?))
            }
            "--allow" => allow.push(value("--allow")?),
            "--cert-out" => cert_out = PathBuf::from(value("--cert-out")?),
            "--test-keys" => test_keys = true,
            // Explicit opt-in only; default stays terminating relay.
            "--transparent-relay" => transparent_relay = true,
            "--print-issuer-pubkey" => print_issuer_pubkey = true,
            "--print-cert-pin" => print_cert_pin = Some(PathBuf::from(value("--print-cert-pin")?)),
            "--state-file" => state_file = Some(PathBuf::from(value("--state-file")?)),
            "--account-pubkey" => {
                account_pubkeys.push(parse_account_pubkey(&value("--account-pubkey")?)?)
            }
            "--bandwidth-bytes-per-sec" => {
                bandwidth = Some(
                    value("--bandwidth-bytes-per-sec")?
                        .parse::<u64>()
                        .map_err(|e| format!("invalid bandwidth: {e}"))?,
                )
            }
            "--help" | "-h" => {
                println!(
                    "usage: qfcore-server --listen <addr> --cert-der <path> --key-der <path> \
                     --issuer-seed-file <path> [--allow account=device:view,input,file] \
                     [--account-pubkey kid:<64 hex>] [--state-file <path>] \
                     [--bandwidth-bytes-per-sec <n>] [--transparent-relay]\n\
                     qfcore-server --print-issuer-pubkey --issuer-seed-file <path>\n\
                     qfcore-server --print-cert-pin <cert.der>\n\
                     development: --test-keys --listen <addr> [--cert-out <path>]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let helper = print_issuer_pubkey || print_cert_pin.is_some();
    if print_issuer_pubkey && print_cert_pin.is_some() {
        return Err("pass only one of --print-issuer-pubkey or --print-cert-pin".into());
    }
    if !test_keys
        && !helper
        && (cert_der.is_none() || key_der.is_none() || issuer_seed_file.is_none())
    {
        return Err(
            "--cert-der, --key-der and --issuer-seed-file are required (or use --test-keys)".into(),
        );
    }
    let listen = if helper {
        listen.unwrap_or_else(|| "127.0.0.1:0".parse().expect("loopback"))
    } else {
        listen.ok_or("--listen is required")?
    };
    Ok(Args {
        listen,
        cert_der,
        key_der,
        issuer_seed_file,
        cert_out,
        test_keys,
        state_file,
        allow,
        bandwidth,
        transparent_relay,
        print_issuer_pubkey,
        print_cert_pin,
        account_pubkeys,
    })
}

/// `kid:<64 hex>` Ed25519 verifying key. The kid is the `kid`
/// claim inside account tokens. Duplicate kids are refused.
fn parse_account_pubkey(spec: &str) -> Result<(String, VerifyingKey), String> {
    let (kid, hex_key) = spec
        .split_once(':')
        .ok_or("--account-pubkey wants kid:<64 hex>")?;
    if kid.is_empty()
        || kid.len() > 128
        || !kid
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
    {
        return Err(
            "--account-pubkey kid must be 1..=128 visible ASCII bytes without quotes".into(),
        );
    }
    if hex_key.len() != 64 || !hex_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("--account-pubkey key must be 64 hex chars".into());
    }
    let mut bytes = [0u8; 32];
    for (i, pair) in hex_key.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        bytes[i] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16)
            .map_err(|_| "--account-pubkey bad hex".to_string())?;
    }
    let key = VerifyingKey::from_bytes(&bytes)
        .map_err(|_| "--account-pubkey is not a valid Ed25519 key".to_string())?;
    Ok((kid.to_string(), key))
}

fn parse_capability(name: &str) -> Result<Capability, String> {
    Ok(match name {
        "view" => Capability::ViewDesktop,
        "keyboard" => Capability::InputKeyboard,
        "pointer" => Capability::InputPointer,
        "clipboard-read" => Capability::ClipboardRead,
        "clipboard-write" => Capability::ClipboardWrite,
        "file-read" => Capability::FileRead,
        "file-write" => Capability::FileWrite,
        "audio" => Capability::AudioListen,
        // "input"/"file" are operator shorthands for the pair.
        other => return Err(format!("unknown capability: {other}")),
    })
}

fn parse_allow(entry: &str, authorizer: &mut AllowlistAuthorizer) -> Result<(), String> {
    let (account, rest) = entry
        .split_once('=')
        .ok_or_else(|| format!("invalid --allow (want account=device:caps): {entry}"))?;
    let (device, caps) = rest
        .split_once(':')
        .ok_or_else(|| format!("invalid --allow (want account=device:caps): {entry}"))?;
    let mut ceiling = Vec::new();
    for name in caps.split(',').filter(|s| !s.is_empty()) {
        match name {
            "input" => ceiling.extend([Capability::InputKeyboard, Capability::InputPointer]),
            "file" => ceiling.extend([Capability::FileRead, Capability::FileWrite]),
            other => ceiling.push(parse_capability(other)?),
        }
    }
    if account.is_empty() || device.is_empty() || ceiling.is_empty() {
        return Err(format!("invalid --allow entry: {entry}"));
    }
    authorizer.allow(account, device, &ceiling);
    Ok(())
}

fn run() -> Result<(), String> {
    if std::env::args()
        .skip(1)
        .any(|a| qfcore_protocol::build_identity::is_version_arg(&a))
    {
        println!(
            "{}",
            qfcore_protocol::build_identity::version_line(
                "qfcore-server",
                env!("CARGO_PKG_VERSION")
            )
        );
        return Ok(());
    }
    let args = parse_args()?;
    if let Some(path) = &args.print_cert_pin {
        let cert =
            std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if cert.is_empty() {
            return Err(format!("certificate DER {} is empty", path.display()));
        }
        println!("{}", qfcore_protocol::provisioning::cert_sha256_hex(&cert));
        return Ok(());
    }
    if args.print_issuer_pubkey {
        // Operator helper: derive the provisioning issuer_pubkey
        // from the seed file, print hex, exit (no server start).
        let seed_path = args
            .issuer_seed_file
            .as_ref()
            .ok_or("--print-issuer-pubkey requires --issuer-seed-file")?;
        let seed = std::fs::read(seed_path)
            .map_err(|e| format!("cannot read {}: {e}", seed_path.display()))?;
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| "issuer seed file must be exactly 32 raw bytes".to_string())?;
        qfcore_protocol::dev_mode::reject_test_issuer_seed(&seed)?;
        let pubkey = SigningKey::from_bytes(&seed).verifying_key();
        println!(
            "{}",
            pubkey
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        return Ok(());
    }
    eprintln!(
        "{{{}}}",
        qfcore_protocol::build_identity::identity_json("qfcore-server", env!("CARGO_PKG_VERSION"))
    );
    // P0-03 test-key isolation: --test-keys only in explicit
    // development mode (debug build + QFCORE_DEV_MODE=1); normal
    // operation refuses the public test issuer seed.
    if args.test_keys {
        qfcore_protocol::dev_mode::test_keys_allowed(true)?;
    }
    let (tls, seed) = if args.test_keys {
        let tls = TestTls::generate().map_err(|e| format!("test TLS: {e}"))?;
        std::fs::write(&args.cert_out, tls.to_parts().0)
            .map_err(|e| format!("cannot write {}: {e}", args.cert_out.display()))?;
        eprintln!(
            "{{\"event\":\"test_keys\",\"cert_out\":\"{}\"}}",
            args.cert_out.display()
        );
        (tls, qfcore_protocol::credential::TEST_ISSUER_SEED)
    } else {
        let cert_path = args.cert_der.as_ref().expect("checked");
        let key_path = args.key_der.as_ref().expect("checked");
        let seed_path = args.issuer_seed_file.as_ref().expect("checked");
        let cert = std::fs::read(cert_path)
            .map_err(|e| format!("cannot read {}: {e}", cert_path.display()))?;
        let key = std::fs::read(key_path)
            .map_err(|e| format!("cannot read {}: {e}", key_path.display()))?;
        let tls =
            TestTls::from_parts(cert, key).map_err(|e| format!("invalid TLS material: {e}"))?;
        let seed = std::fs::read(seed_path)
            .map_err(|e| format!("cannot read {}: {e}", seed_path.display()))?;
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| "issuer seed file must be exactly 32 raw bytes".to_string())?;
        qfcore_protocol::dev_mode::reject_test_issuer_seed(&seed)?;
        (tls, seed)
    };
    let mut authorizer = AllowlistAuthorizer::new();
    for entry in &args.allow {
        parse_allow(entry, &mut authorizer)?;
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start runtime: {e}"))?;
    runtime.block_on(async move {
        let mut config = ServerConfig::new(
            args.listen,
            tls,
            SigningKey::from_bytes(&seed),
            Arc::new(authorizer),
        );
        config.verbose_logs = true;
        // A1-1: tokenless self-assert only in explicit dev mode.
        // `--test-keys` already passed the triple gate (flag +
        // debug build + QFCORE_DEV_MODE=1) above; a pinned
        // --account-pubkey still forces a token server-side.
        config.allow_dev_self_assert = args.test_keys;
        if args.transparent_relay {
            config.relay_mode = RelayMode::Transparent;
            eprintln!(
                "{{\"event\":\"transparent_relay\",\"detail\":\"opt-in enabled; endpoints must seal or plaintext is dropped\"}}"
            );
        }
        // Durable registry + revocations (P0-02/P0-10). Without a
        // state file the registry is ephemeral; warn loudly.
        match &args.state_file {
            Some(path) => config.state_path = Some(path.clone()),
            None => eprintln!(
                "{{\"event\":\"warning\",\"detail\":\"no --state-file: registry and revocations will not survive restart\"}}"
            ),
        }
        if let Some(bandwidth) = args.bandwidth {
            config.session_bandwidth_bytes_per_sec = bandwidth;
        }
        if !args.account_pubkeys.is_empty() {
            let authority = SignedTokenAccountAuthority::new();
            let mut seen = HashSet::new();
            for (kid, key) in &args.account_pubkeys {
                if !seen.insert(kid.clone()) {
                    return Err(format!("duplicate --account-pubkey kid {kid}"));
                }
                if !authority.pin_key(kid.clone(), *key) {
                    return Err(format!("refusing account pubkey kid {kid}"));
                }
                eprintln!("{{\"event\":\"account_pubkey_pinned\",\"kid\":\"{kid}\"}}");
            }
            config.account_token_authority = Arc::new(authority);
        }
        let handle = Server::start(config).map_err(|e| e.to_string())?;
        eprintln!(
            "{{\"event\":\"ready\",\"listen\":\"{}\"}}",
            handle.local_addr()
        );
        tokio::signal::ctrl_c()
            .await
            .map_err(|e| format!("signal wait failed: {e}"))?;
        handle.shutdown();
        Ok::<(), String>(())
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{{\"event\":\"fatal\",\"error\":\"{message}\"}}");
            ExitCode::FAILURE
        }
    }
}

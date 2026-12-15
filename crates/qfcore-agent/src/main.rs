//! qfcore-agent binary.
//!
//! Usage: qfcore-agent --server <ip:port> --device-name <name>
//!        [--device-id <id>] [--fps <1-240>]
//!        [--allow-read <dir>]... [--allow-write <dir>]...
//!        [--root <dir>] [--server-cert-der <file>] [--test-keys]
//!         [--mock] [--transparent-relay]
//!
//! File access is default-deny: only `--allow-read` / `--allow-write`
//! roots (or `--root`, shorthand for both) are reachable by
//! controllers. With no roots, every file operation is refused.
//!
//! Identity: `--test-keys` uses the protocol test device/issuer keys
//! (development only; mutually exclusive with `--provision-file`).
//! Without it the binary loads the platform device key and requires
//! `--provision-file` for the issuer verifying key and the server
//! certificate pin (see `docs/PROVISIONING.md`). It never invents
//! production keys. `--server-cert-der` pins the server certificate;
//! without it a fresh test identity is generated, which only matches
//! a server sharing it (in-process tests). A provisioning file
//! without that certificate is refused.
//!
//! On Windows the real backends are used (DXGI / SendInput / monitor
//! power — unverified, see lib docs). Elsewhere there is no native
//! desktop backend yet: the binary refuses to start with
//! `PLATFORM_UNSUPPORTED` rather than silently substituting mocks
//! (P1-12); `--mock` selects synthetic backends explicitly for
//! development. The capability report is printed at startup.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use qfcore_agent::agent::{run_client, AgentIdentity};
use qfcore_agent::capture::MockCaptureBackend;
use qfcore_agent::files::{AllowlistPathPolicy, FileService};
use qfcore_agent::input::MockInputBackend;
use qfcore_agent::privacy::{MockScreenPower, PrivacyLock};
use qfcore_agent::MediaPipeline;
use qfcore_agent::{Agent, AgentConfig};
use qfcore_transport::TestTls;

struct Args {
    server: SocketAddr,
    device_name: String,
    device_id: Option<String>,
    fps: u32,
    allow_read: Vec<PathBuf>,
    allow_write: Vec<PathBuf>,
    server_cert_der: Option<PathBuf>,
    test_keys: bool,
    provision_file: Option<PathBuf>,
    mock: bool,
    transparent_relay: bool,
}

fn parse_args() -> Result<Args, String> {
    use qfcore_protocol::product::{ConfigOverrides, ProductConfig};
    let mut overrides = ConfigOverrides::default();
    let mut config_path: Option<PathBuf> = None;
    let mut provision_file: Option<PathBuf> = None;
    let mut allow_read: Vec<PathBuf> = Vec::new();
    let mut allow_write: Vec<PathBuf> = Vec::new();
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| iter.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "--config" => config_path = Some(PathBuf::from(value("--config")?)),
            "--server" => {
                let v = value("--server")?;
                overrides.server = Some(
                    v.parse()
                        .map_err(|_| format!("--server {v} is not ip:port"))?,
                );
            }
            "--device-name" => overrides.device_name = Some(value("--device-name")?),
            "--device-id" => overrides.device_id = Some(value("--device-id")?),
            "--fps" => {
                let v = value("--fps")?;
                overrides.fps = Some(v.parse().map_err(|_| format!("--fps {v} invalid"))?);
            }
            "--allow-read" => allow_read.push(PathBuf::from(value("--allow-read")?)),
            "--allow-write" => allow_write.push(PathBuf::from(value("--allow-write")?)),
            "--root" => {
                let root = PathBuf::from(value("--root")?);
                allow_read.push(root.clone());
                allow_write.push(root);
            }
            "--server-cert-der" => {
                overrides.server_cert_der = Some(PathBuf::from(value("--server-cert-der")?))
            }
            "--test-keys" => overrides.test_keys = Some(true),
            "--provision-file" => provision_file = Some(PathBuf::from(value("--provision-file")?)),
            "--mock" => overrides.mock = Some(true),
            // Explicit opt-in only; default stays terminating relay.
            "--transparent-relay" => overrides.transparent_relay = Some(true),
            // Launch marker set by the service manager; service mode
            // runs the identical core as foreground mode (P1-10).
            "--service" => {}
            "--help" | "-h" => {
                return Err(
                    "usage: qfcore-agent --server <ip:port> --device-name <name> \
                     [--device-id <id>] [--fps <1-240>] [--allow-read <dir>]... \
                     [--allow-write <dir>]... [--root <dir>] \
                     [--server-cert-der <file>] [--provision-file <file>] [--test-keys] [--mock] [--transparent-relay]"
                        .into(),
                );
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if !allow_read.is_empty() {
        overrides.allow_read = Some(allow_read);
    }
    if !allow_write.is_empty() {
        overrides.allow_write = Some(allow_write);
    }
    // P1-15 unified configuration: CLI > environment > config file.
    let config = ProductConfig::resolve_from_process(config_path.as_deref(), &overrides)
        .map_err(|e| e.to_string())?;
    if config.test_keys && provision_file.is_some() {
        return Err("--test-keys and --provision-file are mutually exclusive; refusing".into());
    }
    Ok(Args {
        server: config.server.ok_or("--server is required")?,
        device_name: config.device_name.ok_or("--device-name is required")?,
        device_id: config.device_id,
        fps: config.fps,
        allow_read: config.allow_read,
        allow_write: config.allow_write,
        server_cert_der: config.server_cert_der,
        test_keys: config.test_keys,
        provision_file,
        mock: config.mock,
        transparent_relay: config.transparent_relay,
    })
}

/// First-run wizard (P1-15): `qfcore-agent init [--config-dir <dir>]
/// [--server <ip:port>] [--device-name <name>] [--test-keys]`.
/// Generates/persists identity, hands registration to the (still
/// unprovisioned, P0-01) registrar and prints the self-check.
/// Exit 0 only when no check failed.
fn init_command(argv: &[String]) -> ExitCode {
    use qfcore_protocol::product::{
        run_first_run, ConfigOverrides, FirstRunInput, UnprovisionedAccountAuthority,
        UnprovisionedRegistrar,
    };
    let mut dir = PathBuf::from(".");
    let mut overrides = ConfigOverrides::default();
    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        let parsed = match arg.as_str() {
            "--config-dir" => value("--config-dir").map(|v| dir = PathBuf::from(v)),
            "--server" => value("--server").and_then(|v| {
                v.parse()
                    .map(|server| overrides.server = Some(server))
                    .map_err(|_| format!("--server {v} is not ip:port"))
            }),
            "--device-name" => value("--device-name").map(|v| overrides.device_name = Some(v)),
            "--test-keys" => {
                overrides.test_keys = Some(true);
                Ok(())
            }
            other => Err(format!("unknown argument {other}")),
        };
        if let Err(message) = parsed {
            eprintln!("qfcore-agent init: {message}");
            return ExitCode::from(2);
        }
    }
    let input = FirstRunInput {
        dev_gate: qfcore_protocol::dev_mode::test_keys_allowed(
            overrides.test_keys.unwrap_or(false),
        ),
        overrides,
        registrar: &UnprovisionedRegistrar,
        authority: &UnprovisionedAccountAuthority,
    };
    match run_first_run(&dir, &input) {
        Ok(report) => {
            for check in &report.checks {
                println!("{:?}\t{}\t{}", check.status, check.name, check.detail);
            }
            println!("{}", report.summary());
            if report.ready_for_development() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Err(e) => {
            eprintln!("qfcore-agent init: {e}");
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    // Service management subcommands (P1-10): `qfcore-agent service
    // install|uninstall|start|stop|status|print-unit|print-commands
    // [-- <agent args>...]`. Install registers this binary with the
    // given agent arguments; the service then launches it with
    // `--service` plus those arguments, same core as foreground.
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.first().map(String::as_str) == Some("service") {
        return service_command(&raw[1..]);
    }
    if raw.first().map(String::as_str) == Some("init") {
        return init_command(&raw[1..]);
    }
    if raw
        .iter()
        .any(|a| qfcore_protocol::build_identity::is_version_arg(a))
    {
        println!(
            "{}",
            qfcore_protocol::build_identity::version_line(
                "qfcore-agent",
                env!("CARGO_PKG_VERSION")
            )
        );
        return ExitCode::SUCCESS;
    }
    // P1-16: `--rollback-update <dir>` swaps in the retained
    // previous release and exits (no session is started).
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let Some(result) = qfcore_protocol::update::run_rollback_command(&argv) {
        return match result {
            Ok(version) => {
                println!("qfcore-agent: rolled back to {version}; restart to apply");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("qfcore-agent: rollback failed: {message}");
                ExitCode::from(2)
            }
        };
    }
    let args = match parse_args() {
        Ok(args) => args,
        Err(message) => {
            eprintln!("qfcore-agent: {message}");
            return ExitCode::from(2);
        }
    };
    eprintln!(
        "qfcore-agent: {}",
        qfcore_protocol::build_identity::startup_line("qfcore-agent", env!("CARGO_PKG_VERSION"))
    );
    // P0-03: test keys only in explicit development mode. Non-test runs
    // load/create the non-exportable device key from the key store
    // (Linux 0600 file + memory zeroization; Windows DPAPI-sealed
    // device.key.dpapi, machine scope so service/no-profile sessions
    // work, plaintext never on disk; see key_store security notes).
    let device_key = if args.test_keys {
        if let Err(message) = qfcore_protocol::dev_mode::test_keys_allowed(true) {
            eprintln!("qfcore-agent: {message}");
            return ExitCode::from(2);
        }
        qfcore_protocol::signature::test_device_signing_key()
    } else {
        match qfcore_agent::key_store::load_or_create_device_key(std::path::Path::new(".")) {
            Ok(key) => key,
            Err(e) => {
                eprintln!("qfcore-agent: device key store: {e}");
                return ExitCode::from(2);
            }
        }
    };
    // Production path (P0-01/P0-05): a provisioning file supplies
    // the issuer verifying key and the server cert pin. Without
    // it (and without --test-keys) refuse, fail closed as before.
    let provisioning = if args.test_keys {
        None
    } else {
        match &args.provision_file {
            Some(path) => match qfcore_protocol::provisioning::Provisioning::load(path) {
                Ok(p) => Some(p),
                Err(e) => {
                    eprintln!("qfcore-agent: {e}");
                    return ExitCode::from(2);
                }
            },
            None => {
                eprintln!(
                    "qfcore-agent: no --provision-file; refusing to run \
                     without provisioning (or --test-keys, development only)"
                );
                return ExitCode::from(2);
            }
        }
    };
    let identity = AgentIdentity {
        device_key,
        issuer_verifying_key: match &provisioning {
            Some(p) => p.issuer_verifying_key,
            None => ed25519_dalek::SigningKey::from_bytes(
                &qfcore_protocol::credential::TEST_ISSUER_SEED,
            )
            .verifying_key(),
        },
    };
    let tls = match &args.server_cert_der {
        Some(path) => {
            let cert = match std::fs::read(path) {
                Ok(cert) => cert,
                Err(e) => {
                    eprintln!("qfcore-agent: cannot read {}: {e}", path.display());
                    return ExitCode::from(2);
                }
            };
            if let Some(p) = &provisioning {
                if let Err(e) = p.check_server_cert_der(&cert) {
                    eprintln!("qfcore-agent: {e}");
                    return ExitCode::from(2);
                }
            }
            let dummy = match TestTls::generate() {
                Ok(dummy) => dummy,
                Err(e) => {
                    eprintln!("qfcore-agent: test TLS: {e}");
                    return ExitCode::from(1);
                }
            };
            match TestTls::from_parts(cert, dummy.to_parts().1) {
                Ok(tls) => tls,
                Err(e) => {
                    eprintln!("qfcore-agent: server cert: {e}");
                    return ExitCode::from(2);
                }
            }
        }
        None if provisioning.is_some() => {
            eprintln!("qfcore-agent: --provision-file requires --server-cert-der (pin check)");
            return ExitCode::from(2);
        }
        None => match TestTls::generate() {
            Ok(tls) => tls,
            Err(e) => {
                eprintln!("qfcore-agent: test TLS: {e}");
                return ExitCode::from(1);
            }
        },
    };

    let mut config = AgentConfig::new(args.server, args.device_name);
    if let Some(device_id) = args.device_id {
        config.device_id = device_id;
    }
    config.fps = args.fps;
    config.transparent_relay = args.transparent_relay;
    if args.transparent_relay {
        eprintln!(
            "qfcore-agent: transparent relay opt-in enabled; server and controller must also enable it or the session fails closed"
        );
    }
    if args.allow_read.is_empty() && args.allow_write.is_empty() {
        eprintln!(
            "qfcore-agent: no --allow-read/--allow-write roots; \
             all file operations will be denied (default-deny)"
        );
    }
    let policy = match AllowlistPathPolicy::new(&args.allow_read, &args.allow_write) {
        Ok(policy) => policy,
        Err(e) => {
            eprintln!("qfcore-agent: {e}");
            return ExitCode::from(2);
        }
    };

    // P1-12: probe first, refuse explicitly. No native desktop
    // backend + no explicit --mock = PLATFORM_UNSUPPORTED exit,
    // never a silent mock session presented as real.
    let report = qfcore_agent::CapabilityReport::probe(args.mock);
    eprintln!("qfcore-agent capabilities:\n{}", report.render());
    if let Err(e) = report.require_desktop() {
        eprintln!("qfcore-agent: {e}");
        return ExitCode::from(2);
    }

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("qfcore-agent: runtime: {e}");
            return ExitCode::from(1);
        }
    };

    #[cfg(windows)]
    if !args.mock {
        use qfcore_agent::windows::{
            WindowsCaptureBackend, WindowsClipboard, WindowsInputBackend, WindowsScreenPower,
            WindowsWasapiSource,
        };
        let capture = match WindowsCaptureBackend::new() {
            Ok(capture) => capture,
            Err(e) => {
                eprintln!("qfcore-agent: capture backend: {e}");
                return ExitCode::from(1);
            }
        };
        let encoder = match production_encoder() {
            Ok(encoder) => encoder,
            Err(message) => {
                eprintln!("qfcore-agent: {message}");
                return ExitCode::from(1);
            }
        };
        let mut agent = match Agent::new(
            config,
            capture,
            WindowsInputBackend::new(),
            encoder,
            PrivacyLock::new(WindowsScreenPower::new()),
            FileService::new(policy),
            WindowsClipboard::new(),
        ) {
            Ok(agent) => agent,
            Err(e) => {
                eprintln!("qfcore-agent: {e}");
                return ExitCode::from(1);
            }
        };
        agent.set_audio_source(Box::new(WindowsWasapiSource::new()));
        let result = runtime.block_on(run_client(&mut agent, identity, &tls));
        agent.shutdown_files();
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("qfcore-agent: {e}");
                ExitCode::from(1)
            }
        };
    }

    // Reached only with explicit --mock (the capability gate above
    // refused otherwise on platforms without native backends).
    let encoder = match production_encoder() {
        Ok(encoder) => encoder,
        Err(message) => {
            eprintln!("qfcore-agent: {message}");
            return ExitCode::from(1);
        }
    };
    let mut agent = match Agent::new(
        config,
        MockCaptureBackend::new(),
        MockInputBackend::default(),
        encoder,
        PrivacyLock::new(MockScreenPower::default()),
        FileService::new(policy),
        qfcore_agent::MockClipboard::new(),
    ) {
        Ok(agent) => agent,
        Err(e) => {
            eprintln!("qfcore-agent: {e}");
            return ExitCode::from(1);
        }
    };
    let result = runtime.block_on(run_client(&mut agent, identity, &tls));
    agent.shutdown_files();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qfcore-agent: {e}");
            ExitCode::from(1)
        }
    }
}

/// Production desktop encoder: hardware H.264 when that encoder
/// emits an Annex-B IDR, otherwise libx264, otherwise DiffRle.
/// The refusal list is printed. Hardware is reported only when the
/// probe's encoder id is a hardware backend.
fn production_encoder() -> Result<MediaPipeline, String> {
    let pipeline = MediaPipeline::with_default_chain().map_err(|error| error.to_string())?;
    let selection = pipeline.selection();
    eprintln!(
        "qfcore-agent desktop encoder: {} backend={} degraded={}",
        selection.kind.name(),
        selection.backend.unwrap_or("none"),
        selection.degraded
    );
    for attempt in &selection.attempts {
        match &attempt.outcome {
            Ok(()) => eprintln!("  {}: ok", attempt.kind.name()),
            Err(why) => eprintln!("  {}: {why}", attempt.kind.name()),
        }
    }
    if selection.kind.is_hardware() {
        eprintln!(
            "qfcore-agent: hardware H.264 encoder {} produced an Annex-B IDR during probe",
            selection.backend.unwrap_or("unknown")
        );
    } else {
        eprintln!(
            "qfcore-agent: hardware H.264 is not active (using {})",
            selection.kind.name()
        );
    }
    Ok(pipeline)
}

/// `service <verb> [-- <agent args>...]` — see docs/SERVICE.md.
/// Registration needs admin/root; the OS error surfaces unchanged.
/// Nothing is hidden: print-unit / print-commands show exactly what
/// install would register, before anything is changed.
fn service_command(rest: &[String]) -> ExitCode {
    use qfcore_agent::service::{
        install, start, status, stop, systemd_unit, uninstall, uninstall_manifest,
        LocalServiceLayout, Platform, ServiceSpec,
    };
    let Some(verb) = rest.first().map(String::as_str) else {
        eprintln!(
            "usage: qfcore-agent service \
             install|uninstall|start|stop|status|print-unit|print-commands \
             |stage-install|stage-upgrade|stage-rollback|stage-uninstall \
             [-- <agent args>...]"
        );
        return ExitCode::from(2);
    };
    let agent_args: Vec<String> = match rest.iter().position(|a| a == "--") {
        Some(pos) => rest[pos + 1..].to_vec(),
        None => Vec::new(),
    };
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            eprintln!("qfcore-agent: current exe: {e}");
            return ExitCode::from(1);
        }
    };
    let spec = ServiceSpec::new(exe.clone(), agent_args);
    let result = match verb {
        "install" => install(&spec),
        "uninstall" => uninstall(&spec).inspect(|()| {
            // Total-removal checklist: registration is gone; state
            // and install directories are listed, never silently
            // deleted, so the owner decides on their data.
            let platform = if cfg!(windows) {
                Platform::Windows
            } else {
                Platform::Linux
            };
            eprintln!("qfcore-agent: service registration removed. Remaining artifacts:");
            for item in uninstall_manifest(&spec, platform) {
                eprintln!("  {item:?}");
            }
        }),
        "start" => start(&spec),
        "stop" => stop(&spec),
        "status" => status(&spec),
        "print-unit" => match systemd_unit(&spec) {
            Ok(unit) => {
                print!("{unit}");
                Ok(())
            }
            Err(e) => Err(e),
        },
        "print-commands" => match qfcore_agent::service::windows_commands(&spec) {
            Ok(cmds) => {
                for argv in [
                    &cmds.create,
                    &cmds.set_description,
                    &cmds.set_failure_actions,
                    &cmds.set_failure_flag,
                    &cmds.start,
                    &cmds.stop,
                    &cmds.delete,
                    &cmds.query,
                ] {
                    println!("{}", argv.join(" "));
                }
                Ok(())
            }
            Err(e) => Err(e),
        },
        "stage-install" | "stage-upgrade" | "stage-rollback" | "stage-uninstall" => {
            let Some(root) = rest.get(1) else {
                eprintln!("usage: qfcore-agent service {verb} <root> [version]");
                return ExitCode::from(2);
            };
            let layout = LocalServiceLayout::new(root);
            match verb {
                "stage-install" | "stage-upgrade" => {
                    let Some(version) = rest.get(2) else {
                        eprintln!("qfcore-agent: {verb} needs <root> <version>");
                        return ExitCode::from(2);
                    };
                    let bytes = match std::fs::read(&exe) {
                        Ok(bytes) => bytes,
                        Err(e) => {
                            eprintln!("qfcore-agent: read exe: {e}");
                            return ExitCode::from(1);
                        }
                    };
                    if verb == "stage-install" {
                        layout.install(version, &bytes)
                    } else {
                        layout.upgrade(version, &bytes)
                    }
                }
                "stage-rollback" => layout.rollback().map(|version| {
                    eprintln!("qfcore-agent: rolled back to {version}");
                }),
                "stage-uninstall" => layout.uninstall().map(|versions| {
                    eprintln!("qfcore-agent: removed local releases {versions:?}");
                }),
                _ => unreachable!(),
            }
        }
        other => {
            eprintln!("qfcore-agent: unknown service verb {other}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qfcore-agent: service {verb}: {e}");
            ExitCode::from(1)
        }
    }
}

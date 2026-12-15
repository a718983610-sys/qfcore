//! qfcore-controller CLI: list-devices / connect / get / put /
//! clip-get / clip-set / audio.
//!
//! Production runs take `--provision-file` (issuer pin, server cert
//! pin, optional account id and account token). `--test-keys` is
//! development-only and mutually exclusive with `--provision-file`.
//! When the file carries `account_token`, AUTH_REQ includes it so
//! the server can verify the signature; the account is the one
//! inside the token. `--test-keys` sends no token (see
//! `docs/PROVISIONING.md`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use qfcore_controller::frame_codec::FrameSink;
use qfcore_controller::{Controller, DownloadState, ServerAuth};
use qfcore_protocol::authorization::Capability;
use qfcore_protocol::product::{ConfigOverrides, ProductConfig};
use qfcore_transport::TestTls;

struct Args {
    command: String,
    server: SocketAddr,
    account: String,
    device: Option<String>,
    frames: usize,
    remote: Option<String>,
    text: Option<String>,
    local: Option<PathBuf>,
    server_cert_der: Option<PathBuf>,
    test_keys: bool,
    provision_file: Option<PathBuf>,
    /// Set only when `--account` was passed on the CLI. A value that
    /// disagrees with the provisioning file is refused.
    account_cli: Option<String>,
    transparent_relay: bool,
}

fn parse_args() -> Result<Args, String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let command = argv.first().cloned().ok_or_else(usage)?;
    if !matches!(
        command.as_str(),
        "list-devices" | "connect" | "get" | "put" | "clip-get" | "clip-set" | "audio"
    ) {
        return Err(usage());
    }
    let mut overrides = ConfigOverrides::default();
    let mut config_path: Option<PathBuf> = None;
    let mut a = Args {
        command,
        server: "127.0.0.1:18443".parse().unwrap(),
        account: "acct-1".into(),
        device: None,
        frames: 10,
        remote: None,
        text: None,
        local: None,
        server_cert_der: None,
        test_keys: false,
        provision_file: None,
        account_cli: None,
        transparent_relay: false,
    };
    let mut i = 1;
    while i < argv.len() {
        let flag = argv[i].as_str();
        let mut value = || {
            i += 1;
            argv.get(i)
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag {
            "--config" => config_path = Some(PathBuf::from(value()?)),
            "--server" => {
                overrides.server = Some(value()?.parse().map_err(|_| "bad --server address")?)
            }
            "--account" => overrides.account_id = Some(value()?),
            "--device" => a.device = Some(value()?),
            "--frames" => a.frames = value()?.parse().map_err(|_| "bad --frames")?,
            "--remote" => a.remote = Some(value()?),
            "--text" => a.text = Some(value()?),
            "--local" => a.local = Some(PathBuf::from(value()?)),
            "--server-cert-der" => overrides.server_cert_der = Some(PathBuf::from(value()?)),
            "--test-keys" => overrides.test_keys = Some(true),
            "--provision-file" => a.provision_file = Some(PathBuf::from(value()?)),
            // Explicit opt-in only; default stays terminating relay.
            "--transparent-relay" => overrides.transparent_relay = Some(true),
            other => return Err(format!("unknown argument {other}\n{}", usage())),
        }
        i += 1;
    }
    // P1-15 unified configuration: CLI > environment > config file.
    let config = ProductConfig::resolve_from_process(config_path.as_deref(), &overrides)
        .map_err(|e| e.to_string())?;
    if let Some(server) = config.server {
        a.server = server;
    }
    a.account = config.account_id;
    if a.device.is_none() {
        a.device = config.device_id;
    }
    a.server_cert_der = config.server_cert_der;
    a.test_keys = config.test_keys;
    a.transparent_relay = config.transparent_relay;
    a.account_cli = overrides.account_id;
    if a.test_keys && a.provision_file.is_some() {
        return Err("--test-keys and --provision-file are mutually exclusive; refusing".into());
    }
    if a.test_keys {
        // P0-03: test keys only in explicit development mode.
        qfcore_protocol::dev_mode::test_keys_allowed(true)?;
    } else if a.provision_file.is_none() {
        return Err("refusing to run: no --provision-file; pass one for the \
                    production path or --test-keys for TEST-ONLY keys"
            .into());
    }
    Ok(a)
}

fn usage() -> String {
    "usage: qfcore-controller <list-devices|connect|get|put|clip-get|clip-set|audio> \
     (--test-keys | --provision-file PATH) \
     [--config PATH] [--server IP:PORT] [--account ID] [--device ID] [--frames N] \
     [--remote PATH] [--local PATH] [--text TEXT] [--server-cert-der PATH] [--transparent-relay]"
        .into()
}

async fn run(a: Args) -> Result<(), Box<dyn std::error::Error>> {
    // Pin the server certificate when given; otherwise generate a
    // TEST-ONLY identity (only matches a server sharing it, e.g.
    // in-process tests).
    let provisioning = match &a.provision_file {
        Some(path) if !a.test_keys => {
            Some(qfcore_protocol::provisioning::Provisioning::load(path)?)
        }
        _ => None,
    };
    if provisioning.is_some() && a.server_cert_der.is_none() {
        return Err("--provision-file requires --server-cert-der (pin check)".into());
    }
    let tls = match &a.server_cert_der {
        Some(path) => {
            let cert = std::fs::read(path)?;
            if let Some(p) = &provisioning {
                p.check_server_cert_der(&cert)?;
            }
            let dummy = TestTls::generate().map_err(|e| format!("test TLS: {e}"))?;
            TestTls::from_parts(cert, dummy.to_parts().1)
                .map_err(|e| format!("server cert: {e}"))?
        }
        None => TestTls::generate().map_err(|e| format!("test TLS: {e}"))?,
    };
    let auth_account = if let Some(id) = provisioning.as_ref().and_then(|p| p.account_id.clone()) {
        if let Some(cli) = &a.account_cli {
            if cli != &id {
                return Err(format!(
                    "--account {cli} does not match provisioning account_id {id}; refusing"
                )
                .into());
            }
        } else if a.account != id
            && a.account != qfcore_protocol::product::ProductConfig::default().account_id
        {
            return Err(format!(
                "configured account_id {} does not match provisioning account_id {id}; refusing",
                a.account
            )
            .into());
        }
        id
    } else {
        a.account.clone()
    };
    let auth = ServerAuth {
        account_id: auth_account,
        credential: None,
        account_token: provisioning
            .as_ref()
            .and_then(|p| p.account_token_hex.clone()),
    };
    let mut controller = Controller::connect(a.server, &tls, auth).await?;
    // Opt-in before open_session; mismatch with server/agent
    // fails closed inside the key exchange, no plaintext fallback.
    controller.set_transparent_relay(a.transparent_relay);
    if a.command == "list-devices" {
        for d in controller.list_devices().await? {
            println!(
                "{}\t{}\t{}\t{}",
                d.id,
                d.name,
                d.platform,
                if d.online { "online" } else { "offline" }
            );
        }
        return Ok(());
    }
    let device = a.device.clone().ok_or("--device is required")?;
    let mut requested = vec![
        Capability::ViewDesktop,
        Capability::InputKeyboard,
        Capability::InputPointer,
        Capability::FileRead,
        Capability::FileWrite,
    ];
    // Clipboard directions are independent capabilities; request
    // only the direction this command uses.
    match a.command.as_str() {
        "clip-get" => requested.push(Capability::ClipboardRead),
        "clip-set" => requested.push(Capability::ClipboardWrite),
        "audio" => requested.push(Capability::AudioListen),
        _ => {}
    }
    let mut session = controller.open_session(&device, &requested).await?;
    println!(
        "session open: device={} generation={} granted={:?}",
        session.device_id, session.generation, session.granted_capabilities
    );
    match a.command.as_str() {
        "connect" => {
            struct Stats;
            impl FrameSink for Stats {
                fn on_frame(&mut self, f: &qfcore_controller::frame_codec::DecodedFrame) {
                    println!(
                        "frame seq={} {}x{} keyframe={} bgra={}B",
                        f.seq,
                        f.width,
                        f.height,
                        f.keyframe,
                        f.bgra.len()
                    );
                }
            }
            let mut sink = Stats;
            let mut got = 0;
            while got < a.frames {
                match session.desktop.next_frame(&mut sink).await {
                    Ok(_) => {
                        got += 1;
                        if got == 1 {
                            session.send_first_frame_marker().await?;
                        }
                    }
                    Err(qfcore_controller::ControllerError::FrameGap { expected, got: g }) => {
                        eprintln!("frame gap expected={expected} got={g}; requesting keyframe");
                        session.desktop.request_keyframe().await?;
                    }
                    Err(e) => return Err(Box::new(e)),
                }
            }
            let d = session.desktop.decoder();
            println!(
                "frames={} keyframes={} gaps={}",
                d.frames_decoded, d.keyframes_decoded, d.gaps_detected
            );
        }
        "get" => {
            let remote = a.remote.clone().ok_or("--remote is required")?;
            let local = a.local.clone().ok_or("--local is required")?;
            let mut state = DownloadState::new();
            session
                .file
                .download_to_file(&remote, &local, &mut state, &mut |p| {
                    eprintln!("get {}/{} chunks", p.confirmed_chunks, p.total_chunks);
                })
                .await?;
            println!("downloaded {remote} -> {}", local.display());
        }
        "put" => {
            let remote = a.remote.clone().ok_or("--remote is required")?;
            let local = a.local.clone().ok_or("--local is required")?;
            session
                .file
                .upload_file(&local, &remote, &mut |p| {
                    eprintln!("put {}/{} chunks", p.confirmed_chunks, p.total_chunks);
                })
                .await?;
            println!("uploaded {} -> {remote}", local.display());
        }
        "clip-get" => {
            let text = session.clipboard_get_text().await?;
            println!("{text}");
        }
        "clip-set" => {
            let text = a.text.clone().ok_or("--text is required")?;
            session.clipboard_set_text(&text).await?;
            println!("clipboard set ({} bytes)", text.len());
        }
        "audio" => {
            let running = session
                .desktop
                .start_audio_default()
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "audio running: format={} rate={} channels={}",
                running.format, running.sample_rate, running.channels
            );
            let mut frames = Vec::new();
            for _ in 0..a.frames {
                let frame = session
                    .next_audio_frame()
                    .await
                    .map_err(|e| e.to_string())?;
                println!(
                    "audio seq={} ts={}ms pcm={}B",
                    frame.seq,
                    frame.timestamp_ms,
                    frame.pcm.len()
                );
                frames.push(frame);
            }
            match qfcore_controller::audio::play_received_frames(&frames) {
                Ok(written) => println!("played {written} frames on the render sink"),
                Err(error) => println!("audio sink did not open: {error}"),
            }
            session.stop_audio().await.map_err(|e| e.to_string())?;
        }
        _ => unreachable!(),
    }
    session.close().await?;
    Ok(())
}

fn main() -> ExitCode {
    if std::env::args()
        .skip(1)
        .any(|a| qfcore_protocol::build_identity::is_version_arg(&a))
    {
        println!(
            "{}",
            qfcore_protocol::build_identity::version_line(
                "qfcore-controller",
                env!("CARGO_PKG_VERSION")
            )
        );
        return ExitCode::SUCCESS;
    }
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    eprintln!(
        "{}",
        qfcore_protocol::build_identity::startup_line(
            "qfcore-controller",
            env!("CARGO_PKG_VERSION")
        )
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    match rt.block_on(run(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

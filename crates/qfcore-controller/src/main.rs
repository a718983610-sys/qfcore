//! qfcore-controller CLI: list-devices / connect / get / put.
//!
//! Credential provisioning is not defined yet (TODO server-line), so
//! the CLI refuses to run without `--test-keys`, which issues
//! TEST-ONLY credentials and uses the TEST-ONLY device key, exactly
//! like the protocol examples. Never point it at production.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use qfcore_controller::frame_codec::FrameSink;
use qfcore_controller::{Controller, DownloadState, ServerAuth};
use qfcore_protocol::authorization::Capability;
use qfcore_protocol::credential::{test_only_issuer_signing_key, IssuedAuthorization};
use qfcore_protocol::handshake::{now_unix_ms, random_challenge, ControllerParams};
use qfcore_protocol::signature::{
    test_device_kid, test_device_verifying_key, AuthorizationPayloadV1,
};
use qfcore_transport::TestTls;

struct Args {
    command: String,
    server: SocketAddr,
    account: String,
    device: Option<String>,
    frames: usize,
    remote: Option<String>,
    local: Option<PathBuf>,
    test_keys: bool,
}

fn parse_args() -> Result<Args, String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let command = argv.first().cloned().ok_or_else(usage)?;
    if !matches!(command.as_str(), "list-devices" | "connect" | "get" | "put") {
        return Err(usage());
    }
    let mut a = Args {
        command,
        server: "127.0.0.1:18443".parse().unwrap(),
        account: "acct-1".into(),
        device: None,
        frames: 10,
        remote: None,
        local: None,
        test_keys: false,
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
            "--server" => a.server = value()?.parse().map_err(|_| "bad --server address")?,
            "--account" => a.account = value()?,
            "--device" => a.device = Some(value()?),
            "--frames" => a.frames = value()?.parse().map_err(|_| "bad --frames")?,
            "--remote" => a.remote = Some(value()?),
            "--local" => a.local = Some(PathBuf::from(value()?)),
            "--test-keys" => a.test_keys = true,
            other => return Err(format!("unknown argument {other}\n{}", usage())),
        }
        i += 1;
    }
    if !a.test_keys {
        return Err("refusing to run: credential provisioning is undefined; \
                    pass --test-keys for TEST-ONLY keys (loopback/mock only)"
            .into());
    }
    Ok(a)
}

fn usage() -> String {
    "usage: qfcore-controller <list-devices|connect|get|put> --test-keys \
     [--server IP:PORT] [--account ID] [--device ID] [--frames N] \
     [--remote PATH] [--local PATH]"
        .into()
}

fn issue(account: &str, device: &str, session_id: [u8; 16]) -> IssuedAuthorization {
    let now = now_unix_ms();
    let payload = AuthorizationPayloadV1 {
        issuer: "qf-coordinator-1".into(),
        kid: "key-2026-11-a".into(),
        account_id: account.into(),
        device_id: device.into(),
        session_id,
        generation: 1,
        capabilities: vec![
            Capability::ViewDesktop,
            Capability::InputKeyboard,
            Capability::InputPointer,
            Capability::FileRead,
            Capability::FileWrite,
        ],
        issued_at_ms: now,
        not_before_ms: now,
        expires_at_ms: now + 120_000,
        credential_id: random_challenge(),
        has_unknown_security_field: false,
    };
    IssuedAuthorization::issue(payload, &test_only_issuer_signing_key())
        .expect("test credential issuance")
}

async fn run(a: Args) -> Result<(), Box<dyn std::error::Error>> {
    let tls = TestTls::generate().map_err(|e| format!("test TLS: {e}"))?;
    let auth = ServerAuth {
        account_id: a.account.clone(),
        credential: issue(&a.account, "qfcore-server", random_challenge()),
    };
    let mut controller = Controller::connect(a.server, &tls, auth).await?;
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
    let session_id = random_challenge();
    let params = ControllerParams {
        account_id: a.account.clone(),
        device_id: device.clone(),
        session_id,
        generation: 1,
        requested_capabilities: vec![
            Capability::ViewDesktop,
            Capability::InputKeyboard,
            Capability::InputPointer,
            Capability::FileRead,
            Capability::FileWrite,
        ],
        challenge: random_challenge(),
        device_verifying_key: test_device_verifying_key(),
        device_kid: test_device_kid(),
        issued: issue(&a.account, &device, session_id),
        attempt_zero_rtt: false,
        early_data: Vec::new(),
        tls_cert_kid: None,
    };
    let mut session = controller.open_session(&device, params).await?;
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
                    Ok(_) => got += 1,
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
        _ => unreachable!(),
    }
    session.close().await?;
    Ok(())
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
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

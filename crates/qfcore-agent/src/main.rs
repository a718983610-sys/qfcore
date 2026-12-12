//! qfcore-agent binary.
//!
//! Usage: qfcore-agent --server <ip:port> --device-name <name>
//!        [--fps <1-240>] [--root <dir>] [--mock]
//!
//! On Windows the real backends are used (DXGI / SendInput / monitor
//! power — unverified, see lib docs); elsewhere, or with `--mock`,
//! synthetic backends run so the loop can be exercised on Linux.
//! The file-service root defaults to the current directory; it is
//! the path boundary until the allowlist line lands, so choose it
//! deliberately.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use qfcore_agent::agent::run_client;
use qfcore_agent::capture::MockCaptureBackend;
use qfcore_agent::codec::DiffRleEncoder;
use qfcore_agent::files::{FileService, RootedPathPolicy};
use qfcore_agent::input::MockInputBackend;
use qfcore_agent::privacy::{MockScreenPower, PrivacyLock};
use qfcore_agent::{Agent, AgentConfig};

struct Args {
    server: SocketAddr,
    device_name: String,
    fps: u32,
    root: PathBuf,
    mock: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut server: Option<SocketAddr> = None;
    let mut device_name: Option<String> = None;
    let mut fps: u32 = 30;
    let mut root = PathBuf::from(".");
    let mut mock = false;
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--server" => {
                let value = iter.next().ok_or("--server needs a value")?;
                server = Some(
                    value
                        .parse()
                        .map_err(|_| format!("--server {value} is not ip:port"))?,
                );
            }
            "--device-name" => {
                device_name = Some(iter.next().ok_or("--device-name needs a value")?);
            }
            "--fps" => {
                let value = iter.next().ok_or("--fps needs a value")?;
                fps = value
                    .parse()
                    .map_err(|_| format!("--fps {value} invalid"))?;
            }
            "--root" => {
                root = PathBuf::from(iter.next().ok_or("--root needs a value")?);
            }
            "--mock" => mock = true,
            "--help" | "-h" => {
                return Err(
                    "usage: qfcore-agent --server <ip:port> --device-name <name> \
                     [--fps <1-240>] [--root <dir>] [--mock]"
                        .into(),
                );
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(Args {
        server: server.ok_or("--server is required")?,
        device_name: device_name.ok_or("--device-name is required")?,
        fps,
        root,
        mock,
    })
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(message) => {
            eprintln!("qfcore-agent: {message}");
            return ExitCode::from(2);
        }
    };
    let mut config = AgentConfig::new(args.server, args.device_name);
    config.fps = args.fps;
    let policy = match RootedPathPolicy::new(&args.root) {
        Ok(policy) => policy,
        Err(e) => {
            eprintln!("qfcore-agent: {e}");
            return ExitCode::from(2);
        }
    };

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
            WindowsCaptureBackend, WindowsInputBackend, WindowsScreenPower,
        };
        let capture = match WindowsCaptureBackend::new() {
            Ok(capture) => capture,
            Err(e) => {
                eprintln!("qfcore-agent: capture backend: {e}");
                return ExitCode::from(1);
            }
        };
        let mut agent = match Agent::new(
            config,
            capture,
            WindowsInputBackend::new(),
            DiffRleEncoder::new(),
            PrivacyLock::new(WindowsScreenPower::new()),
            FileService::new(policy),
        ) {
            Ok(agent) => agent,
            Err(e) => {
                eprintln!("qfcore-agent: {e}");
                return ExitCode::from(1);
            }
        };
        return match runtime.block_on(run_client(&mut agent)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("qfcore-agent: {e}");
                ExitCode::from(1)
            }
        };
    }

    if !args.mock {
        eprintln!("qfcore-agent: no native backend on this platform; using mock backends");
    }
    let mut agent = match Agent::new(
        config,
        MockCaptureBackend::new(),
        MockInputBackend::default(),
        DiffRleEncoder::new(),
        PrivacyLock::new(MockScreenPower::default()),
        FileService::new(policy),
    ) {
        Ok(agent) => agent,
        Err(e) => {
            eprintln!("qfcore-agent: {e}");
            return ExitCode::from(1);
        }
    };
    match runtime.block_on(run_client(&mut agent)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qfcore-agent: {e}");
            ExitCode::from(1)
        }
    }
}

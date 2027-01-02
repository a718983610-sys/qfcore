//! qfcore-controller CLI: list-devices / connect / get / put /
//! clip-get / clip-set / audio / input.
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
use qfcore_controller::{Controller, DownloadState, InputEvent, ServerAuth};
use qfcore_protocol::authorization::Capability;
use qfcore_protocol::display_compat::{DisplayId, LogicalPoint};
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
    /// Parsed `--events` for the `input` command (validated in
    /// parse_args so malformed input fails before any connection).
    input_events: Vec<InputEvent>,
    input_event_count: usize,
}

fn parse_args() -> Result<Args, String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let command = argv.first().cloned().ok_or_else(usage)?;
    if !matches!(
        command.as_str(),
        "list-devices" | "connect" | "get" | "put" | "clip-get" | "clip-set" | "audio" | "input"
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
        input_events: Vec::new(),
        input_event_count: 0,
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
            "--events" => {
                let raw = value()?;
                let (events, count) = parse_input_events(&raw)?;
                a.input_events = events;
                a.input_event_count = count;
            }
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
    if a.command == "input" && a.input_event_count == 0 {
        return Err("--events '<JSON array>' is required for input".into());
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
    "usage: qfcore-controller <list-devices|connect|get|put|clip-get|clip-set|audio|input> \
     (--test-keys | --provision-file PATH) \
     [--config PATH] [--server IP:PORT] [--account ID] [--device ID] [--frames N] \
     [--remote PATH] [--local PATH] [--text TEXT] [--events JSON] \
     [--server-cert-der PATH] [--transparent-relay]"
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
    // Whatever the command outcome, close the session: an error
    // path that just exits leaves the device DEVICE_BUSY for the
    // next controller until the server lease lapses (gate-8
    // full-chain finding, 2027-01-02).
    let outcome: Result<(), Box<dyn std::error::Error>> = async {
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
                        Err(e) => return Err(Box::<dyn std::error::Error>::from(e)),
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
            "input" => {
                // Send each expanded event and wait for the agent's
                // per-event receipt; `acked` counts only receipts the
                // agent reported executed. A rejected or unconfirmed
                // event fails the command — never assumed delivered.
                let mut acked = 0usize;
                for event in &a.input_events {
                    // The agent rejects input that beats handshake
                    // authorization with AUTH_REQUIRED (file/audio
                    // queue instead). Retry that one code briefly;
                    // every other rejection is final.
                    let mut receipt = None;
                    for attempt in 0..20 {
                        let seq = session.input.send_event(event).await?;
                        let r = session
                            .input
                            .await_receipt(seq, std::time::Duration::from_secs(10))
                            .await?;
                        if r.executed || r.code != "AUTH_REQUIRED" || attempt == 19 {
                            receipt = Some((seq, r));
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    }
                    let (seq, receipt) = receipt.expect("retry loop always sets receipt");
                    if !receipt.executed {
                        return Err(format!(
                            "input event seq={seq} rejected by agent: {} (acked={acked} of {})",
                            receipt.code, a.input_event_count
                        )
                        .into());
                    }
                    acked += 1;
                }
                println!("input events={} acked={acked}", a.input_event_count);
            }
            _ => unreachable!(),
        }
        Ok(())
    }
    .await;
    let _ = session.close().await;
    outcome
}

// --- `input --events` parsing (gate-8 full-chain contract) ---
//
// Contract shared with the assistbridge adapter:
//   qfcore-controller input --device <id> --events '<JSON array>'
//   {type:'move',  x, y}            absolute pointer move (display 0 logical)
//   {type:'click', button, x?, y?}  button: left|right|middle; press+release
//   {type:'wheel', dx, dy, x?, y?}  scroll deltas
//   {type:'key',   key, down?}      key name; omitted down = press+release,
//                                   explicit down = that single transition
//   {type:'text',  text}            literal text input
// Malformed JSON, unknown types/fields/buttons/keys fail closed here,
// before any connection is opened. No serde in this crate, so this is
// a deliberately small flat-object JSON reader (string/number/bool
// values only); anything richer is rejected, never guessed.

#[derive(Debug, Clone, PartialEq)]
enum JsonVal {
    Str(String),
    Num(i64),
    Bool(bool),
}

struct JsonReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonReader<'a> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Result<u8, String> {
        self.ws();
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "unexpected end of --events JSON".to_string())
    }
    fn expect(&mut self, b: u8) -> Result<(), String> {
        if self.peek()? == b {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' in --events JSON", b as char))
        }
    }
    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or("unterminated string in --events JSON")?;
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self
                        .bytes
                        .get(self.pos)
                        .ok_or("unterminated escape in --events JSON")?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or("bad \\u escape in --events JSON")?;
                            let hex = std::str::from_utf8(hex).map_err(|_| "bad \\u escape")?;
                            let code =
                                u32::from_str_radix(hex, 16).map_err(|_| "bad \\u escape")?;
                            self.pos += 4;
                            out.push(char::from_u32(code).ok_or("bad \\u codepoint")?);
                        }
                        _ => return Err("unknown escape in --events JSON".into()),
                    }
                }
                _ => {
                    // Reassemble one UTF-8 scalar from the raw bytes.
                    let start = self.pos - 1;
                    let width = if b < 0x80 {
                        1
                    } else if b >= 0xf0 {
                        4
                    } else if b >= 0xe0 {
                        3
                    } else {
                        2
                    };
                    let end = start + width;
                    let chunk = self
                        .bytes
                        .get(start..end)
                        .ok_or("invalid UTF-8 in --events JSON")?;
                    out.push_str(
                        std::str::from_utf8(chunk).map_err(|_| "invalid UTF-8 in --events")?,
                    );
                    self.pos = end;
                }
            }
        }
    }
    fn value(&mut self) -> Result<JsonVal, String> {
        match self.peek()? {
            b'"' => Ok(JsonVal::Str(self.string()?)),
            b't' => {
                self.literal("true")?;
                Ok(JsonVal::Bool(true))
            }
            b'f' => {
                self.literal("false")?;
                Ok(JsonVal::Bool(false))
            }
            b'-' | b'0'..=b'9' => {
                let start = self.pos;
                if self.bytes[self.pos] == b'-' {
                    self.pos += 1;
                }
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'.' | b'e' | b'E')
                {
                    return Err("non-integer number in --events JSON".into());
                }
                let text = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "bad number in --events JSON")?;
                text.parse::<i64>()
                    .map(JsonVal::Num)
                    .map_err(|_| "bad number in --events JSON".to_string())
            }
            other => Err(format!(
                "unsupported value '{}' in --events JSON",
                other as char
            )),
        }
    }
    fn literal(&mut self, lit: &str) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("bad literal in --events JSON".into())
        }
    }
    fn object(&mut self) -> Result<Vec<(String, JsonVal)>, String> {
        self.expect(b'{')?;
        let mut fields = Vec::new();
        if self.peek()? == b'}' {
            self.pos += 1;
            return Ok(fields);
        }
        loop {
            let key = self.string()?;
            self.expect(b':')?;
            let val = self.value()?;
            if fields.iter().any(|(k, _)| *k == key) {
                return Err(format!("duplicate field {key} in --events JSON"));
            }
            fields.push((key, val));
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Ok(fields);
                }
                _ => return Err("expected ',' or '}' in --events JSON".into()),
            }
        }
    }
}

/// Windows VK code for a key name (wire convention, see agent input.rs).
fn key_code(name: &str) -> Result<u32, String> {
    let lower = name.to_ascii_lowercase();
    let code = match lower.as_str() {
        "backspace" => 0x08,
        "tab" => 0x09,
        "enter" | "return" => 0x0d,
        "shift" => 0x10,
        "ctrl" | "control" => 0x11,
        "alt" => 0x12,
        "pause" => 0x13,
        "capslock" | "caps_lock" => 0x14,
        "escape" | "esc" => 0x1b,
        "space" => 0x20,
        "pageup" | "page_up" => 0x21,
        "pagedown" | "page_down" => 0x22,
        "end" => 0x23,
        "home" => 0x24,
        "left" => 0x25,
        "up" => 0x26,
        "right" => 0x27,
        "down" => 0x28,
        "printscreen" => 0x2c,
        "insert" => 0x2d,
        "delete" | "del" => 0x2e,
        "win" | "meta" | "super" => 0x5b,
        "menu" => 0x5d,
        "numlock" => 0x90,
        "scrolllock" => 0x91,
        "semicolon" => 0xba,
        "equal" | "equals" => 0xbb,
        "comma" => 0xbc,
        "minus" => 0xbd,
        "period" | "dot" => 0xbe,
        "slash" => 0xbf,
        "backquote" | "grave" => 0xc0,
        "bracketleft" => 0xdb,
        "backslash" => 0xdc,
        "bracketright" => 0xdd,
        "quote" | "apostrophe" => 0xde,
        _ => {
            let bytes = lower.as_bytes();
            if bytes.len() == 1 && bytes[0].is_ascii_alphanumeric() {
                u32::from(bytes[0].to_ascii_uppercase())
            } else if lower.len() >= 2
                && lower.starts_with('f')
                && lower[1..].chars().all(|c| c.is_ascii_digit())
            {
                let n: u32 = lower[1..].parse().map_err(|_| "bad function key")?;
                if (1..=24).contains(&n) {
                    0x70 + n - 1
                } else {
                    return Err(format!("unknown key {name}"));
                }
            } else {
                return Err(format!("unknown key {name}"));
            }
        }
    };
    Ok(code)
}

fn field<'a>(fields: &'a [(String, JsonVal)], name: &str) -> Option<&'a JsonVal> {
    fields.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

fn num_field(fields: &[(String, JsonVal)], name: &str) -> Result<Option<i32>, String> {
    match field(fields, name) {
        None => Ok(None),
        Some(JsonVal::Num(n)) => i32::try_from(*n)
            .map(Some)
            .map_err(|_| format!("{name} out of range in --events")),
        Some(_) => Err(format!("{name} must be a number in --events")),
    }
}

fn point(fields: &[(String, JsonVal)]) -> Result<LogicalPoint, String> {
    Ok(LogicalPoint {
        x: num_field(fields, "x")?.unwrap_or(0),
        y: num_field(fields, "y")?.unwrap_or(0),
    })
}

/// Parse and expand `--events`. Returns the wire events plus the
/// logical event count (click / bare key expand to press+release,
/// so wire count can exceed logical count; `acked` counts wire
/// receipts, the adapter compares against its logical count only
/// for display — see REPORT).
fn parse_input_events(raw: &str) -> Result<(Vec<InputEvent>, usize), String> {
    let mut r = JsonReader {
        bytes: raw.as_bytes(),
        pos: 0,
    };
    r.expect(b'[')?;
    let mut objects = Vec::new();
    if r.peek()? == b']' {
        r.pos += 1;
    } else {
        loop {
            objects.push(r.object()?);
            match r.peek()? {
                b',' => r.pos += 1,
                b']' => {
                    r.pos += 1;
                    break;
                }
                _ => return Err("expected ',' or ']' in --events JSON".into()),
            }
        }
    }
    r.ws();
    if r.pos != r.bytes.len() {
        return Err("trailing data after --events JSON array".into());
    }
    if objects.is_empty() {
        return Err("--events must contain at least one event".into());
    }
    let logical = objects.len();
    let mut events = Vec::new();
    for fields in &objects {
        let kind = match field(fields, "type") {
            Some(JsonVal::Str(t)) => t.as_str(),
            _ => return Err("each --events item needs a string \"type\"".into()),
        };
        let allowed: &[&str] = match kind {
            "move" => &["type", "x", "y"],
            "click" => &["type", "button", "x", "y"],
            "wheel" => &["type", "dx", "dy", "x", "y"],
            "key" => &["type", "key", "down"],
            "text" => &["type", "text"],
            other => return Err(format!("unknown --events type {other}")),
        };
        for (k, _) in fields {
            if !allowed.contains(&k.as_str()) {
                return Err(format!("unknown field {k} for --events type {kind}"));
            }
        }
        match kind {
            "move" => events.push(InputEvent::PointerMove {
                display: DisplayId(0),
                logical: point(fields)?,
            }),
            "click" => {
                let button = match field(fields, "button") {
                    Some(JsonVal::Str(b)) => match b.as_str() {
                        "left" => 0u8,
                        "right" => 1,
                        "middle" => 2,
                        other => return Err(format!("unknown click button {other}")),
                    },
                    _ => return Err("click needs a string \"button\"".into()),
                };
                let logical = point(fields)?;
                for down in [true, false] {
                    events.push(InputEvent::PointerButton {
                        display: DisplayId(0),
                        logical,
                        button,
                        down,
                    });
                }
            }
            "wheel" => events.push(InputEvent::Wheel {
                display: DisplayId(0),
                logical: point(fields)?,
                delta_x: num_field(fields, "dx")?.unwrap_or(0),
                delta_y: num_field(fields, "dy")?.unwrap_or(0),
            }),
            "key" => {
                let name = match field(fields, "key") {
                    Some(JsonVal::Str(k)) => k.as_str(),
                    _ => return Err("key needs a string \"key\"".into()),
                };
                let code = key_code(name)?;
                match field(fields, "down") {
                    None => {
                        events.push(InputEvent::Key { code, down: true });
                        events.push(InputEvent::Key { code, down: false });
                    }
                    Some(JsonVal::Bool(down)) => {
                        events.push(InputEvent::Key { code, down: *down });
                    }
                    Some(_) => return Err("\"down\" must be a boolean in --events".into()),
                }
            }
            "text" => match field(fields, "text") {
                Some(JsonVal::Str(t)) => events.push(InputEvent::Text(t.clone())),
                _ => return Err("text needs a string \"text\"".into()),
            },
            _ => unreachable!(),
        }
    }
    Ok((events, logical))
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

#[cfg(test)]
mod input_events_tests {
    use super::*;

    #[test]
    fn expands_click_and_bare_key_to_press_release() {
        let (events, logical) = parse_input_events(
            r#"[{"type":"move","x":10,"y":20},{"type":"click","button":"left","x":10,"y":20},{"type":"key","key":"a"},{"type":"wheel","dy":-3},{"type":"text","text":"hi"}]"#,
        )
        .expect("valid events");
        assert_eq!(logical, 5);
        assert_eq!(events.len(), 7);
        assert!(matches!(
            events[1],
            InputEvent::PointerButton { down: true, .. }
        ));
        assert!(matches!(
            events[2],
            InputEvent::PointerButton { down: false, .. }
        ));
        assert!(matches!(
            events[3],
            InputEvent::Key {
                code: 0x41,
                down: true
            }
        ));
        assert!(matches!(
            events[4],
            InputEvent::Key {
                code: 0x41,
                down: false
            }
        ));
    }

    #[test]
    fn explicit_down_is_single_transition() {
        let (events, logical) =
            parse_input_events(r#"[{"type":"key","key":"shift","down":true}]"#).unwrap();
        assert_eq!(logical, 1);
        assert_eq!(events.len(), 1);
        assert!(matches!(
            events[0],
            InputEvent::Key {
                code: 0x10,
                down: true
            }
        ));
    }

    #[test]
    fn malformed_events_fail_closed() {
        for raw in [
            "[]",
            "{}",
            r#"[{"type":"nope"}]"#,
            r#"[{"type":"click","button":"side"}]"#,
            r#"[{"type":"key","key":"nosuchkey"}]"#,
            r#"[{"type":"move","x":1.5}]"#,
            r#"[{"type":"move","z":1}]"#,
            r#"[{"type":"text","text":1}]"#,
            r#"[{"type":"move","x":1}] trailing"#,
            r#"[{"type":"key","key":"f25"}]"#,
        ] {
            assert!(parse_input_events(raw).is_err(), "must reject: {raw}");
        }
    }

    #[test]
    fn key_names_map_to_vk() {
        assert_eq!(key_code("enter").unwrap(), 0x0d);
        assert_eq!(key_code("F5").unwrap(), 0x74);
        assert_eq!(key_code("7").unwrap(), 0x37);
        assert_eq!(key_code("Escape").unwrap(), 0x1b);
    }
}

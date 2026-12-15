//! H.264 decode for production desktop frames (codec 2).
//!
//! The decoder is a system `ffmpeg` process. Hardware decoders are
//! tried once per process, in a fixed order, against a libx264 IDR
//! this module generates itself. A hardware decoder is selected only
//! when that probe returns a full BGRA picture. Otherwise the software
//! `h264` decoder is used, and only after it too decodes the probe
//! picture. A missing ffmpeg binary is an explicit failure. This
//! module does not report a hardware decoder unless that probe
//! succeeded.

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

const HARDWARE_DECODERS: &[&str] = &["h264_cuvid", "h264_qsv", "h264_v4l2m2m"];
const SOFTWARE_DECODER: &str = "h264";
const PROBE_EDGE: u32 = 16;
const DECODE_TIMEOUT: Duration = Duration::from_secs(4);

struct Selection {
    decoder: Result<&'static str, String>,
}

pub(crate) fn selected_decoder() -> Result<&'static str, String> {
    static CACHE: OnceLock<Selection> = OnceLock::new();
    CACHE
        .get_or_init(|| Selection {
            decoder: select_decoder(),
        })
        .decoder
        .clone()
}

fn select_decoder() -> Result<&'static str, String> {
    ensure_ffmpeg()?;
    let probe = match probe_idr() {
        Ok(au) => au,
        Err(reason) => {
            return Err(format!(
                "h264 decoder unavailable: could not build a probe access unit ({reason})"
            ));
        }
    };
    let mut hardware_notes = Vec::new();
    for name in HARDWARE_DECODERS {
        match decode_with(name, &probe, PROBE_EDGE, PROBE_EDGE) {
            Ok(frames) if frames.len() == 1 && frames[0].len() == probe_bytes() => {
                return Ok(*name);
            }
            Ok(_) => hardware_notes.push(format!("{name}: probe picture size mismatch")),
            Err(reason) => hardware_notes.push(format!("{name}: {reason}")),
        }
    }
    match decode_with(SOFTWARE_DECODER, &probe, PROBE_EDGE, PROBE_EDGE) {
        Ok(frames) if frames.len() == 1 && frames[0].len() == probe_bytes() => Ok(SOFTWARE_DECODER),
        Ok(_) => Err(format!(
            "h264 decoder unavailable: software decoder picture size mismatch (hardware not used: {})",
            hardware_notes.join("; ")
        )),
        Err(reason) => Err(format!(
            "h264 decoder unavailable: software decoder failed: {reason} (hardware not used: {})",
            hardware_notes.join("; ")
        )),
    }
}

fn probe_bytes() -> usize {
    (PROBE_EDGE as usize) * (PROBE_EDGE as usize) * 4
}

fn probe_idr() -> Result<Vec<u8>, String> {
    let bgra = vec![0x40u8; probe_bytes()];
    let mut child = Command::new(ffmpeg_program())
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-nostdin",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "bgra",
            "-video_size",
            "16x16",
            "-i",
            "pipe:0",
            "-an",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-tune",
            "zerolatency",
            "-bf",
            "0",
            "-g",
            "1",
            "-frames:v",
            "1",
            "-f",
            "h264",
            "pipe:1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(spawn_reason)?;
    finish_process(&mut child, &bgra, 64 * 1024)
}

pub(crate) fn decode_annex_b(
    annex_b: &[u8],
    width: u32,
    height: u32,
) -> Result<Vec<Vec<u8>>, String> {
    if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
        return Err(format!(
            "h264 decode failed: even dimensions required, got {width}x{height}"
        ));
    }
    let frame_bytes = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| "h264 decode failed: frame size overflow".to_string())?;
    if annex_b.is_empty() {
        return Err("h264 decode failed: empty access unit".into());
    }
    let decoder = selected_decoder()?;
    let frames = decode_with(decoder, annex_b, width, height)?;
    if frames.is_empty() || frames.iter().any(|frame| frame.len() != frame_bytes) {
        return Err(format!(
            "h264 decode failed: {decoder} did not return {width}x{height} BGRA pictures"
        ));
    }
    if frames.len() > 64 {
        return Err("h264 decode failed: picture count exceeded 64".into());
    }
    Ok(frames)
}

fn decode_with(
    decoder: &str,
    annex_b: &[u8],
    width: u32,
    height: u32,
) -> Result<Vec<Vec<u8>>, String> {
    let frame_bytes = (width as usize) * (height as usize) * 4;
    let cap = frame_bytes.saturating_mul(64).saturating_add(1);
    let mut child = Command::new(ffmpeg_program())
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-nostdin",
            "-c:v",
            decoder,
            "-f",
            "h264",
            "-i",
            "pipe:0",
            "-an",
            "-pix_fmt",
            "bgra",
            "-f",
            "rawvideo",
            "pipe:1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(spawn_reason)?;
    let output = finish_process(&mut child, annex_b, cap)?;
    if output.is_empty() || output.len() % frame_bytes != 0 {
        return Err(format!(
            "{decoder} output {} bytes is not a multiple of {frame_bytes}",
            output.len()
        ));
    }
    let count = output.len() / frame_bytes;
    if count > 64 {
        return Err(format!("{decoder} emitted {count} pictures"));
    }
    Ok(output
        .chunks(frame_bytes)
        .map(|chunk| chunk.to_vec())
        .collect())
}

fn finish_process(child: &mut Child, input: &[u8], cap: usize) -> Result<Vec<u8>, String> {
    let mut stdin = child.stdin.take().ok_or("ffmpeg stdin missing")?;
    let stdout = child.stdout.take().ok_or("ffmpeg stdout missing")?;
    let stderr = child.stderr.take().ok_or("ffmpeg stderr missing")?;
    let payload = input.to_vec();
    let writer = thread::spawn(move || {
        let _ = stdin.write_all(&payload);
        let _ = stdin.flush();
    });
    let out_thread = thread::spawn(move || read_capped(stdout, cap));
    let err_thread = thread::spawn(move || read_tail(stderr, 2048));
    let status = wait_timeout(child, DECODE_TIMEOUT)?;
    let _ = writer.join();
    let output = out_thread
        .join()
        .map_err(|_| "stdout reader panicked".to_string())?;
    let err = err_thread.join().unwrap_or_default();
    if !status.success() {
        return Err(format!("exit {status}: {}", sanitize(&err)));
    }
    output
}

fn ensure_ffmpeg() -> Result<(), String> {
    match Command::new(ffmpeg_program())
        .arg("-version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("ffmpeg -version exited {status}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err("ffmpeg executable not found; no H.264 decoder process ran".into())
        }
        Err(error) => Err(format!("cannot execute ffmpeg: {error}")),
    }
}

fn ffmpeg_program() -> String {
    match std::env::var("QFCORE_FFMPEG") {
        Ok(value) if !value.is_empty() && !value.contains('\0') => value,
        _ => "ffmpeg".to_string(),
    }
}

fn spawn_reason(error: std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::NotFound {
        "h264 decoder unavailable: ffmpeg executable not found; no decoder process ran".into()
    } else {
        format!("h264 decoder unavailable: cannot execute ffmpeg: {error}")
    }
}

fn wait_timeout(child: &mut Child, limit: Duration) -> Result<std::process::ExitStatus, String> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if start.elapsed() > limit => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("timed out waiting for ffmpeg".into());
            }
            Ok(None) => thread::sleep(Duration::from_millis(15)),
            Err(error) => return Err(format!("wait failed: {error}")),
        }
    }
}

fn read_capped(mut reader: impl Read, cap: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|error| format!("read failed: {error}"))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > cap {
            return Err("ffmpeg output exceeded the frame cap".into());
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn read_tail(mut reader: impl Read, cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() > cap {
            let drop_n = out.len() - cap;
            out.drain(..drop_n);
        }
    }
    out
}

fn sanitize(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        "no ffmpeg diagnostic".to_string()
    } else if collapsed.len() > 220 {
        collapsed[collapsed.len() - 220..].to_string()
    } else {
        collapsed
    }
}

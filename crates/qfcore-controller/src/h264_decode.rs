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

use qfcore_ffmpeg::{FramedPipe, Output};
use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

const HARDWARE_DECODERS: &[&str] = &["h264_cuvid", "h264_qsv", "h264_v4l2m2m"];
const SOFTWARE_DECODER: &str = "h264";
const PROBE_EDGE: u32 = 16;
const DECODE_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Clone, Copy)]
struct Selection {
    name: &'static str,
    live: bool,
}

fn selection() -> Result<Selection, String> {
    static CACHE: OnceLock<Result<Selection, String>> = OnceLock::new();
    CACHE.get_or_init(select_decoder).clone()
}

#[cfg(test)]
pub(crate) fn selected_decoder() -> Result<&'static str, String> {
    selection().map(|s| s.name)
}

fn select_decoder() -> Result<Selection, String> {
    ensure_ffmpeg()?;
    let probe = probe_idr().map_err(|reason| {
        format!("h264 decoder unavailable: could not build a probe access unit ({reason})")
    })?;
    let candidates = HARDWARE_DECODERS.iter().copied().chain([SOFTWARE_DECODER]);
    // A decoder buffering the whole GOP until EOF cannot be used live.
    // Prefer any verified low-delay decoder over that compatibility path.
    for name in candidates.clone() {
        if qfcore_ffmpeg::unavailable_backend(name).is_some() {
            continue;
        }
        let deadline = if name == SOFTWARE_DECODER {
            DECODE_TIMEOUT
        } else {
            Duration::from_secs(1)
        };
        if let Ok(mut pipe) = start_live(name, PROBE_EDGE, PROBE_EDGE, deadline) {
            if (0..2).all(|_| {
                pipe.exchange(&probe)
                    .is_ok_and(|f| f.len() == probe_bytes())
            }) {
                return Ok(Selection { name, live: true });
            }
        }
    }
    let mut notes = Vec::new();
    for name in candidates {
        if qfcore_ffmpeg::unavailable_backend(name).is_some() {
            continue;
        }
        match decode_last(name, &probe, probe_bytes(), 0) {
            Ok(_) => return Ok(Selection { name, live: false }),
            Err(reason) => notes.push(format!("{name}: {reason}")),
        }
    }
    Err(format!("h264 decoder unavailable: {}", notes.join("; ")))
}

fn start_live(
    name: &str,
    width: u32,
    height: u32,
    deadline: Duration,
) -> Result<FramedPipe, String> {
    let mut command = Command::new(ffmpeg_program());
    command.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-nostdin",
        "-xerror",
        "-probesize",
        "32",
        "-analyzeduration",
        "1",
        "-flags",
        "low_delay",
        "-threads",
        "1",
        "-filter_threads",
        "2",
        "-c:v",
        name,
        "-f",
        "h264",
        "-i",
        "pipe:0",
        "-an",
        "-threads",
        "1",
        "-pix_fmt",
        "bgra",
        "-c:v",
        "rawvideo",
    ]);
    FramedPipe::spawn(command, Output::Bgra { width, height }, deadline)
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

#[derive(Debug)]
enum Backend {
    Live(FramedPipe),
    Compatibility { name: &'static str, gop: Vec<u8> },
}

/// A display owns its decoder and its reference pictures. Normal IDRs
/// reset the GOP counters without restarting the operating system process.
#[derive(Debug)]
pub(crate) struct Stream {
    backend: Backend,
    bytes: usize,
    pictures: u32,
}
impl Stream {
    pub(crate) fn new(width: u32, height: u32) -> Result<Self, String> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(format!("even dimensions required, got {width}x{height}"));
        }
        let Selection { name, live } = selection()?;
        let backend = if live {
            Backend::Live(start_live(name, width, height, DECODE_TIMEOUT)?)
        } else {
            Backend::Compatibility {
                name,
                gop: Vec::new(),
            }
        };
        Ok(Self {
            backend,
            bytes: 0,
            pictures: 0,
        })
    }

    pub(crate) fn picture(
        &mut self,
        au: &[u8],
        key: bool,
        expected: usize,
    ) -> Result<Vec<u8>, String> {
        if key {
            self.bytes = 0;
            self.pictures = 0;
        }
        self.bytes = self.bytes.saturating_add(au.len());
        if self.bytes > qfcore_protocol::budget::MAX_DESKTOP_ENCODED_BYTES || self.pictures >= 64 {
            return Err("GOP exceeds encoded frame or picture budget".into());
        }
        let pixels = match &mut self.backend {
            Backend::Live(pipe) => pipe.exchange(au)?,
            Backend::Compatibility { name, gop } => {
                if key {
                    gop.clear();
                }
                gop.extend_from_slice(au);
                decode_last(name, gop, expected, self.pictures)?
            }
        };
        if pixels.len() != expected {
            return Err(format!(
                "picture {} bytes, expected {expected}",
                pixels.len()
            ));
        }
        self.pictures += 1;
        Ok(pixels)
    }
}

// H.264 on this wire has no B-frames. Exactly one first slice with
// first_mb_in_slice == 0 (Exp-Golomb '1') must begin each picture.
// Additional slices are allowed. Reject a second picture before it
// could leave unread bytes in a live decoder and shift the next result.
pub(crate) fn one_picture(au: &[u8], key: bool) -> bool {
    if !(au.starts_with(&[0, 0, 0, 1]) || au.starts_with(&[0, 0, 1])) {
        return false;
    }
    let mut first = false;
    let mut pos = 0;
    while pos + 3 < au.len() {
        if au[pos..pos + 3] != [0, 0, 1] {
            pos += 1;
            continue;
        }
        pos += 3;
        let unit = au[pos] & 0x1f;
        if au[pos] & 0x80 != 0 {
            return false;
        }
        if matches!(unit, 1 | 5) {
            if (unit == 5) != key || pos + 1 >= au.len() {
                return false;
            }
            let start = au[pos + 1] & 0x80 != 0;
            if start == first {
                return false;
            }
            first = true;
        } else if !matches!(unit, 6..=9 | 12) || (first && matches!(unit, 7..=9)) {
            return false;
        }
        pos += 1;
    }
    first
}

// For older FFmpeg installations without live tee output. Select only
// the requested picture so Rust never stores 64 decoded screens.
fn decode_last(
    decoder: &str,
    annex_b: &[u8],
    frame_bytes: usize,
    index: u32,
) -> Result<Vec<u8>, String> {
    // FFmpeg renamed `-vsync 0` to `-fps_mode passthrough`
    // (5.1) and removed `-vsync` entirely by 9.x, while older
    // installs reject `-fps_mode`. Try the current spelling and
    // fall back to the legacy one only when ffmpeg itself says
    // the option is unrecognized; a real decode failure is
    // never retried into a different result.
    match decode_last_with(
        decoder,
        annex_b,
        frame_bytes,
        index,
        "-fps_mode",
        "passthrough",
    ) {
        Err(reason) if reason.contains("Unrecognized option 'fps_mode'") => {
            decode_last_with(decoder, annex_b, frame_bytes, index, "-vsync", "0")
        }
        result => result,
    }
}

fn decode_last_with(
    decoder: &str,
    annex_b: &[u8],
    frame_bytes: usize,
    index: u32,
    sync_option: &str,
    sync_value: &str,
) -> Result<Vec<u8>, String> {
    let mut child = Command::new(ffmpeg_program())
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-nostdin",
            "-xerror",
            "-c:v",
            decoder,
            "-f",
            "h264",
            "-i",
            "pipe:0",
            "-an",
            "-vf",
            &format!(r"select=gte(n\,{index})"),
            sync_option,
            sync_value,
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
    let out = finish_process(&mut child, annex_b, frame_bytes)?;
    if out.len() != frame_bytes {
        return Err(format!(
            "{decoder} output {} bytes, expected {frame_bytes}",
            out.len()
        ));
    }
    Ok(out)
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
        collapsed[collapsed.ceil_char_boundary(collapsed.len() - 220)..].to_string()
    } else {
        collapsed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exactly_one_idr_or_one_dependent_picture_per_message() {
        let idr = [0, 0, 0, 1, 0x65, 0x88, 0x22];
        let delta = [0, 0, 1, 0x41, 0x80];
        let next_slice = [0, 0, 1, 0x65, 0x45];
        assert!(one_picture(&idr, true));
        assert!(one_picture(&delta, false));
        assert!(one_picture(&[idr.as_slice(), &next_slice].concat(), true));
        assert!(!one_picture(&[idr.as_slice(), &idr].concat(), true));
        assert!(!one_picture(&[idr.as_slice(), &delta].concat(), true));
        assert!(!one_picture(&[delta, delta].concat(), false));
        assert!(!one_picture(&idr, false));
        assert!(!one_picture(&delta, true));
        assert!(!one_picture(&[0, 0, 1, 0x09, 0xf0], true));
        assert!(!one_picture(&[0, 0, 1, 0x65], true));
        assert!(!one_picture(&next_slice, true));
    }

    #[test]
    fn compatibility_decoder_selects_one_picture_and_refuses_a_missing_index() {
        if ensure_ffmpeg().is_err() {
            return;
        }
        let Ok(au) = probe_idr() else { return };
        let gop = [au.as_slice(), au.as_slice()].concat();
        let size = probe_bytes();
        let frame = decode_last(SOFTWARE_DECODER, &au, size, 0).unwrap();
        assert_eq!(decode_last(SOFTWARE_DECODER, &gop, size, 1).unwrap(), frame);
        assert!(decode_last(SOFTWARE_DECODER, &gop, size, 2).is_err());
        assert!(decode_last(SOFTWARE_DECODER, &gop, size, 0).is_err());
    }
}

//! Synchronous exchanges with one low-delay FFmpeg worker per stream.
//! A tee muxer writes one flushed framecrc line and then the packet to
//! the same local pipe. Only size, PTS and geometry are used. No quiet
//! period or byte pattern in a compressed slice is a frame boundary.
#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Skip backends known to be impossible on this host. Presence alone
/// never counts as a successful probe. Inaccessible device directories
/// and custom launchers still get a real probe.
pub fn unavailable_backend(name: &str) -> Option<&'static str> {
    if std::env::var_os("QFCORE_FFMPEG").is_some() {
        return None;
    }
    let absent = |path: &str| matches!(Path::new(path).try_exists(), Ok(false));
    let no_device = |prefix: &str| {
        std::fs::read_dir("/dev").is_ok_and(|mut entries| {
            entries.all(|f| f.is_ok_and(|e| !e.file_name().to_string_lossy().starts_with(prefix)))
        })
    };
    match name {
        "h264_mf" if !cfg!(windows) => Some("Media Foundation requires Windows"),
        "h264_videotoolbox" if !cfg!(target_vendor = "apple") => {
            Some("VideoToolbox requires Apple platforms")
        }
        "h264_v4l2m2m" if !cfg!(target_os = "linux") || no_device("video") => {
            Some("no V4L2 device")
        }
        "h264_qsv" | "h264_amf" | "h264_vaapi"
            if cfg!(target_os = "linux") && absent("/dev/dri") && absent("/dev/dxg") =>
        {
            Some("no graphics device")
        }
        "h264_cuvid" | "h264_nvenc"
            if cfg!(target_os = "linux") && no_device("nvidia") && absent("/dev/dxg") =>
        {
            Some("no NVIDIA device")
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Output {
    AnnexB { max_bytes: usize },
    Bgra { width: u32, height: u32 },
}

impl Output {
    fn muxers(self) -> &'static str {
        match self {
            Self::AnnexB { .. } => {
                "[f=framecrc:flush_packets=1]pipe:1|[f=h264:flush_packets=1]pipe:1"
            }
            Self::Bgra { .. } => {
                "[f=framecrc:flush_packets=1]pipe:1|[f=rawvideo:flush_packets=1]pipe:1"
            }
        }
    }

    fn check_length(self, size: usize) -> Result<(), String> {
        match self {
            Self::AnnexB { max_bytes } if (1..=max_bytes).contains(&size) => Ok(()),
            Self::Bgra { width, height }
                if size > 0
                    && (width as usize)
                        .checked_mul(height as usize)
                        .and_then(|n| n.checked_mul(4))
                        == Some(size) =>
            {
                Ok(())
            }
            _ => Err("invalid or excessive FFmpeg packet length".into()),
        }
    }

    fn read_packet(self, reader: &mut impl BufRead, pts: u64) -> Result<Vec<u8>, String> {
        let mut remaining = 16 * 1024u64;
        let mut line = Vec::new();
        let mut dimensions = None;
        let size = loop {
            line.clear();
            let n = reader
                .by_ref()
                .take(remaining)
                .read_until(b'\n', &mut line)
                .map_err(|e| format!("FFmpeg frame header read failed: {e}"))?;
            if n == 0 || line.last() != Some(&b'\n') {
                return Err("FFmpeg frame header missing or too long".into());
            }
            remaining -= n as u64;
            let header = std::str::from_utf8(&line)
                .map_err(|_| "invalid FFmpeg frame header")?
                .trim();
            if header.starts_with('#') && pts == 0 {
                if let Some(value) = header.strip_prefix("#dimensions 0:") {
                    if dimensions.replace(value.trim().to_owned()).is_some() {
                        return Err("duplicate dimensions".into());
                    }
                }
                continue;
            }
            if let Self::Bgra { width, height } = self {
                if pts == 0 && dimensions != Some(format!("{width}x{height}")) {
                    return Err(format!(
                        "unexpected decoded dimensions {dimensions:?}, expected {width}x{height}"
                    ));
                }
            }
            let mut columns = header.split(',').map(str::trim);
            if columns.next() != Some("0")
                || columns.next().and_then(|v| v.parse::<i64>().ok()).is_none()
                || columns.next().and_then(|v| v.parse().ok()) != Some(pts)
                || columns.next().and_then(|v| v.parse::<i64>().ok()).is_none()
            {
                return Err("invalid or out-of-order FFmpeg packet".into());
            }
            break columns
                .next()
                .and_then(|v| v.parse::<usize>().ok())
                .ok_or("invalid FFmpeg packet length")?;
        };
        self.check_length(size)?;
        let mut packet = vec![0; size];
        reader
            .read_exact(&mut packet)
            .map_err(|e| format!("short FFmpeg packet: {e}"))?;
        if matches!(self, Self::AnnexB { .. })
            && !(packet.starts_with(&[0, 0, 0, 1]) || packet.starts_with(&[0, 0, 1]))
        {
            return Err("invalid Annex-B packet".into());
        }
        Ok(packet)
    }
}

#[derive(Debug)]
struct Process(Child);

impl Process {
    fn stop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.stop();
    }
}

type Reply = (Vec<u8>, Result<Vec<u8>, String>);

#[derive(Debug)]
pub struct FramedPipe {
    child: Process,
    input: Option<mpsc::SyncSender<Vec<u8>>>,
    packets: mpsc::Receiver<Reply>,
    scratch: Vec<u8>,
    io_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<Vec<u8>>>,
    timeout: Duration,
}

impl FramedPipe {
    /// Supply the input, codec and filter arguments. Framing and pipe
    /// arguments are fixed here and are never received from a peer.
    pub fn spawn(mut command: Command, output: Output, timeout: Duration) -> Result<Self, String> {
        command.args(["-map", "0:v:0", "-f", "tee", output.muxers()]);
        Self::start(command, output, timeout)
    }

    fn start(mut command: Command, output: Output, timeout: Duration) -> Result<Self, String> {
        let mut child = Process(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("cannot execute ffmpeg: {e}"))?,
        );
        let mut stdin = child.0.stdin.take().ok_or("ffmpeg stdin missing")?;
        let mut stdout = BufReader::new(child.0.stdout.take().ok_or("ffmpeg stdout missing")?);
        let stderr = child.0.stderr.take().ok_or("ffmpeg stderr missing")?;
        let (submit, requests) = mpsc::sync_channel::<Vec<u8>>(1);
        // One reply plus at most one error notification. A backend
        // can report a fatal error and then block trying to drain stdin.
        // Both callers run FFmpeg at loglevel error.
        let (done, packets) = mpsc::sync_channel(2);
        let report = done.clone();
        let stderr_thread = thread::Builder::new()
            .spawn(move || read_tail(stderr, 2048, report))
            .map_err(|e| e.to_string())?;
        let io_thread = thread::Builder::new()
            .spawn(move || {
                for (pts, input) in (0u64..).zip(requests) {
                    let packet = stdin
                        .write_all(&input)
                        // FFmpeg's Annex-B parser needs to see the next
                        // boundary. This local AUD contains no picture and
                        // is never added to a wire payload.
                        .and_then(|()| match output {
                            Output::Bgra { .. } => stdin.write_all(&[0, 0, 0, 1, 9, 0xf0]),
                            Output::AnnexB { .. } => Ok(()),
                        })
                        .and_then(|()| stdin.flush())
                        .map_err(|e| format!("FFmpeg write failed: {e}"))
                        .and_then(|()| output.read_packet(&mut stdout, pts));
                    let failed = packet.is_err();
                    if done.send((input, packet)).is_err() || failed {
                        break;
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            child,
            input: Some(submit),
            packets,
            scratch: Vec::new(),
            io_thread: Some(io_thread),
            stderr_thread: Some(stderr_thread),
            timeout,
        })
    }

    /// Bound both directions, including writes if the child stalls.
    /// At most one request is outstanding and an error retires the pipe.
    pub fn exchange(&mut self, bytes: &[u8]) -> Result<Vec<u8>, String> {
        let tx = self.input.as_ref().ok_or("FFmpeg process has stopped")?;
        self.scratch.clear();
        self.scratch.extend_from_slice(bytes);
        let result = if tx.try_send(std::mem::take(&mut self.scratch)).is_ok() {
            match self.packets.recv_timeout(self.timeout) {
                Ok((buffer, packet)) => {
                    self.scratch = buffer;
                    packet
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    Err("timed out exchanging an FFmpeg frame".into())
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => Err("FFmpeg output closed".into()),
            }
        } else {
            Err("FFmpeg input closed".into())
        };
        result.map_err(|reason| format!("{reason}: {}", sanitize(&self.terminate())))
    }

    fn terminate(&mut self) -> Vec<u8> {
        self.input.take();
        self.child.stop();
        if let Some(thread) = self.io_thread.take() {
            let _ = thread.join();
        }
        self.stderr_thread
            .take()
            .and_then(|t| t.join().ok())
            .unwrap_or_default()
    }
}

impl Drop for FramedPipe {
    fn drop(&mut self) {
        if self.input.is_some() {
            self.terminate();
        }
    }
}

fn read_tail(mut reader: impl Read, cap: usize, report: mpsc::SyncSender<Reply>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        if out.is_empty() {
            let _ = report.try_send((Vec::new(), Err("FFmpeg reported an error".into())));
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
    const H264_STDOUT_CAP_BYTES: usize = 1024;
    const ANNEX_B: Output = Output::AnnexB {
        max_bytes: H264_STDOUT_CAP_BYTES,
    };
    #[test]
    fn split_length_records_keep_annex_b_packets_separate() {
        let data=b"#software: ffmpeg\n#tb 0: 1/60\n0,0,0,1,7,0x0000, S=1\n\0\0\0\x01\x65\x81\n0, 1, 1, 1, 5, 0x0000\n\0\0\x01\x41\x33";
        for capacity in [1, 2, 7, 256] {
            let mut r = BufReader::with_capacity(capacity, data.as_slice());
            assert_eq!(
                ANNEX_B.read_packet(&mut r, 0).unwrap(),
                [0, 0, 0, 1, 0x65, 0x81, 10]
            );
            assert_eq!(
                ANNEX_B.read_packet(&mut r, 1).unwrap(),
                [0, 0, 1, 0x41, 0x33]
            );
            assert!(ANNEX_B.read_packet(&mut r, 2).is_err());
        }
    }

    #[test]
    fn reject_oversized_out_of_order_and_truncated_live_output() {
        let oversized = format!("0,0,0,1,{},0x0000\n", H264_STDOUT_CAP_BYTES + 1);
        assert!(ANNEX_B
            .read_packet(&mut oversized.as_bytes(), 0)
            .unwrap_err()
            .contains("excessive"));
        for line in [
            "",
            "not a record\n",
            "0,0,0,1,0,0x0000\n",
            "0,0,1,1,4,0x0000\n\0\0\x01A",
            "0,0,0,1,6,0x0000\n\0\0\x01A",
            "0,0,0,1,4,0x0000\nxxxx",
        ] {
            assert!(ANNEX_B.read_packet(&mut line.as_bytes(), 0).is_err());
        }
        let too_long = "#".repeat(16384);
        assert!(ANNEX_B.read_packet(&mut too_long.as_bytes(), 0).is_err());
    }

    #[test]
    fn bgra_must_match_both_geometry_and_byte_count() {
        let format = Output::Bgra {
            width: 2,
            height: 2,
        };
        let data = "#dimensions 0: 2x2\n0,0,0,1,16,0x0\n0123456789abcdef";
        assert_eq!(
            format.read_packet(&mut data.as_bytes(), 0).unwrap(),
            b"0123456789abcdef"
        );
        for invalid in [
            data.replace("2x2", "1x4"),
            data.replace(",16,", ",15,"),
            data.replace("#dimensions 0: 2x2\n", ""),
            data.replace("abcdef", "abc"),
        ] {
            assert!(format.read_packet(&mut invalid.as_bytes(), 0).is_err());
        }
        assert!(!sanitize("中".repeat(200).as_bytes()).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn fatal_diagnostic_wakes_the_waiter_before_the_deadline() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo unavailable >&2; exec sleep 10"]);
        let mut worker = FramedPipe::start(cmd, ANNEX_B, Duration::from_secs(4)).unwrap();
        let before = std::time::Instant::now();
        assert!(worker.exchange(&[1]).unwrap_err().contains("unavailable"));
        assert!(before.elapsed() < Duration::from_secs(3));
        assert!(worker.child.0.try_wait().unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn timeout_interrupts_a_full_stdin_pipe_and_reaps_the_child() {
        let mut command = Command::new("sleep");
        command.arg("10");
        let mut worker = FramedPipe::start(command, ANNEX_B, Duration::from_millis(100)).unwrap();
        let before = std::time::Instant::now();
        assert!(worker
            .exchange(&vec![0; 2 * 1024 * 1024])
            .unwrap_err()
            .contains("timed out"));
        assert!(before.elapsed() < Duration::from_secs(3));
        assert!(worker.child.0.try_wait().unwrap().is_some());
        assert!(worker.exchange(&[1]).is_err());
    }
}

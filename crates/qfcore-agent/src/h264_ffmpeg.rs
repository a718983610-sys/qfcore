//! System-ffmpeg H.264 backend for the production encode chain.
//!
//! A candidate is usable only after `ffmpeg` actually emits an Annex-B
//! IDR from that encoder. Listing an encoder (`ffmpeg -encoders`) is
//! not success. Hardware names are tried in a fixed order and never
//! substituted with libx264 inside this probe; the caller records the
//! refusal and moves to the next chain entry. No GPU in the process
//! environment means every hardware open fails closed.
//!
//! The live encoder is one long-running ffmpeg process per display.
//! `-bf 0` and a fixed GOP keep access units in decode order. A
//! keyframe, a dimension change, or a bitrate change restarts the
//! process so the next picture is an IDR. This is not a measurement
//! of encode latency, and it is not evidence that a hardware device
//! was present.

use qfcore_ffmpeg::{FramedPipe, Output};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::codec::H264Encoder;
use crate::error::AgentResult;
use crate::media_pipeline::{encode_error, EncodeErrorCode};

/// Policy starting bitrate. Same number the media pipeline uses as its
/// initial AIMD target. Not a hardware measurement.
pub(crate) const DEFAULT_H264_BITRATE_BPS: u32 = 2_000_000;

const SOFTWARE_ENCODER: &str = "libx264";
const HARDWARE_ENCODERS: &[&str] = &[
    "h264_nvenc",
    "h264_qsv",
    "h264_amf",
    "h264_mf",
    "h264_videotoolbox",
    "h264_vaapi",
    "h264_v4l2m2m",
];

const PROBE_EDGE: u32 = 32;
const ENCODE_TIMEOUT: Duration = Duration::from_secs(4);
/// Hard cap on buffered live-encoder stdout (C1-2): one maximum
/// encoded frame. A runaway or hostile ffmpeg that emits more
/// than this without the reader draining an access unit is
/// stopped and the encode fails — the buffer never grows past
/// the cap. Same number as the wire encoded-frame ceiling.
pub(crate) const H264_STDOUT_CAP_BYTES: usize = qfcore_protocol::budget::MAX_DESKTOP_ENCODED_BYTES;
/// Bitrate deadband (C1-5): a target within +/-10% of the
/// running bitrate does not restart ffmpeg. The media pipeline
/// re-applies its AIMD target every frame (+5% probes), so
/// without this every frame restarted the encoder.
const BITRATE_DEADBAND_DIVISOR: u64 = 10;
/// Minimum interval between bitrate-driven restarts (C1-5).
/// A larger change arriving sooner is held as pending and
/// applied once the interval elapses (or piggybacked on a
/// restart happening anyway), never dropped silently.
const BITRATE_MIN_RESTART_INTERVAL: Duration = Duration::from_secs(2);

/// True when `target` is more than +/-10% away from `current`
/// (exactly +/-10% is inside the deadband).
fn bitrate_outside_deadband(current: u32, target: u32) -> bool {
    let diff = u64::from(current.abs_diff(target));
    diff * BITRATE_DEADBAND_DIVISOR > u64::from(current.max(1))
}

pub(crate) fn hardware_backend() -> Result<&'static str, String> {
    static CACHE: OnceLock<Result<&'static str, String>> = OnceLock::new();
    CACHE.get_or_init(probe_hardware_uncached).clone()
}
pub(crate) fn software_backend() -> Result<&'static str, String> {
    static CACHE: OnceLock<Result<&'static str, String>> = OnceLock::new();
    CACHE.get_or_init(probe_software_uncached).clone()
}

fn probe_hardware_uncached() -> Result<&'static str, String> {
    ensure_ffmpeg()?;
    let mut reasons = Vec::with_capacity(HARDWARE_ENCODERS.len());
    for name in HARDWARE_ENCODERS {
        match prove_encoder(name) {
            Ok(()) => return Ok(*name),
            Err(reason) => reasons.push(format!("{name}: {reason}")),
        }
    }
    Err(format!(
        "no hardware H.264 encoder produced an Annex-B IDR [{}]",
        reasons.join("; ")
    ))
}

fn probe_software_uncached() -> Result<&'static str, String> {
    ensure_ffmpeg()?;
    prove_encoder(SOFTWARE_ENCODER).map(|()| SOFTWARE_ENCODER)
}

fn prove_encoder(name: &'static str) -> Result<(), String> {
    if let Some(reason) = qfcore_ffmpeg::unavailable_backend(name) {
        return Err(reason.into());
    }
    if name == "h264_vaapi" && drm_render_node().is_none() {
        return Err("no DRM render node".into());
    }
    let bgra = vec![0x80u8; (PROBE_EDGE as usize) * (PROBE_EDGE as usize) * 4];
    // Probe the same framing, low-latency settings and live pipes that
    // production uses. Success only at EOF cannot sustain interactive use.
    let mut encoder = FfmpegH264Encoder::new(name).map_err(|e| e.to_string())?;
    let au = encoder
        .encode(PROBE_EDGE, PROBE_EDGE, &bgra, true)
        .map_err(|e| e.to_string())?;
    if !access_unit_is_idr(&au) {
        return Err("opened but did not emit an IDR access unit".into());
    }
    encoder
        .encode(PROBE_EDGE, PROBE_EDGE, &bgra, false)
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn ensure_ffmpeg() -> Result<(), String> {
    static CACHE: OnceLock<Result<(), String>> = OnceLock::new();
    CACHE.get_or_init(check_ffmpeg).clone()
}

fn check_ffmpeg() -> Result<(), String> {
    let mut cmd = Command::new(ffmpeg_program());
    cmd.arg("-version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match cmd.status() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("ffmpeg -version exited {status}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err("ffmpeg executable not found; no H.264 encoder process ran".into())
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

fn drm_render_node() -> Option<&'static str> {
    const NODES: &[&str] = &[
        "/dev/dri/renderD128",
        "/dev/dri/renderD129",
        "/dev/dri/card0",
    ];
    NODES.iter().copied().find(|path| Path::new(path).exists())
}

fn allowed_encoder(name: &str) -> bool {
    name == SOFTWARE_ENCODER || HARDWARE_ENCODERS.contains(&name)
}

pub(crate) fn access_unit_is_idr(data: &[u8]) -> bool {
    nal_types(data).contains(&5)
}

pub(crate) fn access_unit_has_vcl(data: &[u8]) -> bool {
    nal_types(data).iter().any(|kind| (1..=5).contains(kind))
}

fn nal_types(data: &[u8]) -> Vec<u8> {
    let mut types = Vec::new();
    let mut i = 0;
    while i + 3 < data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            let header = i + 3;
            if header < data.len() {
                types.push(data[header] & 0x1f);
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    types
}

/// argv after the ffmpeg program name. Hardware encoders convert
/// BGRA to nv12 (VAAPI also uploads) and videotoolbox is forbidden
/// from substituting a software encoder (`-allow_sw 0`). libx264 is
/// never placed on a hardware argv. Building this list does not
/// mean a GPU was present.
pub(crate) fn encoder_arguments(
    name: &str,
    width: u32,
    height: u32,
    bitrate_bps: u32,
    fps: u32,
    vaapi_device: Option<&str>,
) -> Vec<String> {
    let mut args = vec![
        "-hide_banner".to_string(),
        "-loglevel".to_string(),
        "error".to_string(),
        "-nostdin".to_string(),
        "-filter_threads".to_string(),
        "2".to_string(),
    ];
    if name == "h264_vaapi" {
        if let Some(node) = vaapi_device {
            args.push("-vaapi_device".to_string());
            args.push(node.to_string());
        }
    }
    args.extend([
        "-f".to_string(),
        "rawvideo".to_string(),
        "-pix_fmt".to_string(),
        "bgra".to_string(),
        "-video_size".to_string(),
        format!("{width}x{height}"),
        "-framerate".to_string(),
        fps.to_string(),
        "-i".to_string(),
        "pipe:0".to_string(),
        "-an".to_string(),
    ]);
    match name {
        "h264_vaapi" => {
            args.push("-vf".to_string());
            args.push("format=nv12,hwupload".to_string());
        }
        "h264_nvenc" | "h264_qsv" | "h264_amf" | "h264_mf" | "h264_videotoolbox"
        | "h264_v4l2m2m" => {
            args.push("-vf".to_string());
            args.push("format=nv12".to_string());
        }
        _ => {}
    }
    args.push("-c:v".to_string());
    args.push(name.to_string());
    args.extend([
        "-bf".to_string(),
        "0".to_string(),
        "-g".to_string(),
        "30".to_string(),
        "-b:v".to_string(),
        bitrate_bps.to_string(),
    ]);
    match name {
        SOFTWARE_ENCODER => args.extend([
            "-preset".to_string(),
            "ultrafast".to_string(),
            "-tune".to_string(),
            "zerolatency".to_string(),
            "-x264-params".to_string(),
            "aud=1:repeat-headers=1:scenecut=0:keyint=30:min-keyint=30".to_string(),
        ]),
        "h264_nvenc" => args.extend([
            "-preset".to_string(),
            "p1".to_string(),
            "-tune".to_string(),
            "ull".to_string(),
            "-delay".to_string(),
            "0".to_string(),
        ]),
        "h264_qsv" => args.extend(["-look_ahead".to_string(), "0".to_string()]),
        "h264_amf" => args.extend([
            "-usage".to_string(),
            "ultralowlatency".to_string(),
            "-quality".to_string(),
            "speed".to_string(),
        ]),
        "h264_videotoolbox" => args.extend([
            "-allow_sw".to_string(),
            "0".to_string(),
            "-realtime".to_string(),
            "1".to_string(),
        ]),
        _ => {}
    }
    args
}

/// Long-running ffmpeg encoder. `name` is one of the allowlisted
/// encoder ids; anything else is refused before a process starts.
pub(crate) struct FfmpegH264Encoder {
    name: &'static str,
    /// Bitrate the live (or next) ffmpeg process runs at.
    bitrate_bps: u32,
    /// Out-of-deadband target held by the C1-5 minimum restart
    /// interval; applied when due, never silently dropped.
    pending_bitrate_bps: Option<u32>,
    /// When a bitrate change last restarted (or piggybacked on
    /// a restart of) the encoder.
    last_bitrate_restart: Option<Instant>,
    fps: u32,
    live: Option<FramedPipe>,
    dims: Option<(u32, u32)>,
    restart_before_next: bool,
    force_idr: bool,
    last_idr: bool,
}

impl FfmpegH264Encoder {
    pub(crate) fn new(name: &'static str) -> AgentResult<Self> {
        if !allowed_encoder(name) {
            return Err(encode_error(
                EncodeErrorCode::EncoderUnavailable,
                format!("refusing encoder id {name}; not in the H.264 allowlist"),
            ));
        }
        Ok(Self {
            name,
            bitrate_bps: DEFAULT_H264_BITRATE_BPS,
            pending_bitrate_bps: None,
            last_bitrate_restart: None,
            fps: qfcore_protocol::product::DEFAULT_DESKTOP_FPS,
            live: None,
            dims: None,
            restart_before_next: false,
            force_idr: false,
            last_idr: false,
        })
    }

    pub(crate) fn encoder_id(&self) -> &'static str {
        self.name
    }

    pub(crate) fn last_idr(&self) -> bool {
        self.last_idr
    }

    fn retune_bitrate(&mut self, bps: u32) {
        self.retune_bitrate_at(bps, Instant::now());
    }

    fn retune_bitrate_at(&mut self, bps: u32, now: Instant) {
        let bps = bps.max(1);
        // C1-5 deadband: within +/-10% of the running bitrate
        // is not worth an ffmpeg restart (the pipeline calls
        // this every frame). Returning inside the band also
        // cancels any held pending change.
        if !bitrate_outside_deadband(self.bitrate_bps, bps) {
            self.pending_bitrate_bps = None;
            return;
        }
        if self.bitrate_restart_due(now) {
            self.apply_bitrate(bps, now);
        } else {
            // Too soon since the last bitrate restart: hold the
            // newest target; `encode` applies it when due.
            self.pending_bitrate_bps = Some(bps);
        }
    }

    fn bitrate_restart_due(&self, now: Instant) -> bool {
        match self.last_bitrate_restart {
            None => true,
            Some(last) => now.duration_since(last) >= BITRATE_MIN_RESTART_INTERVAL,
        }
    }

    fn apply_bitrate(&mut self, bps: u32, now: Instant) {
        self.bitrate_bps = bps;
        self.pending_bitrate_bps = None;
        self.restart_before_next = true;
        self.last_bitrate_restart = Some(now);
    }

    pub(crate) fn encode(
        &mut self,
        width: u32,
        height: u32,
        bgra: &[u8],
        force_keyframe: bool,
    ) -> AgentResult<Vec<u8>> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(encode_error(
                EncodeErrorCode::EncodeFailed,
                format!("H.264 requires positive even dimensions, got {width}x{height}"),
            ));
        }
        let expect = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| {
                encode_error(
                    EncodeErrorCode::EncodeFailed,
                    "frame size overflow before H.264 encode",
                )
            })?;
        if bgra.len() != expect {
            return Err(encode_error(
                EncodeErrorCode::EncodeFailed,
                format!("BGRA length {} != {expect}", bgra.len()),
            ));
        }
        let force_keyframe = force_keyframe || self.force_idr;
        self.force_idr = false;
        let mut restart = force_keyframe
            || self.restart_before_next
            || self.live.is_none()
            || self.dims != Some((width, height));
        // C1-5: a held bitrate change applies when its minimum
        // restart interval has elapsed, or piggybacks free on a
        // restart happening anyway (keyframe/dims/first frame).
        if let Some(pending) = self.pending_bitrate_bps {
            let now = Instant::now();
            if restart || self.bitrate_restart_due(now) {
                self.apply_bitrate(pending, now);
                restart = true;
            }
        }
        if restart {
            self.stop();
            self.start(width, height)?;
            self.dims = Some((width, height));
            self.restart_before_next = false;
        }
        let au = self.write_and_read(bgra)?;
        if !access_unit_has_vcl(&au) {
            self.stop();
            self.last_idr = false;
            return Err(encode_error(
                EncodeErrorCode::EncodeOutputInvalid,
                "H.264 encoder returned a buffer with no VCL NAL",
            ));
        }
        self.last_idr = access_unit_is_idr(&au);
        if force_keyframe && !self.last_idr {
            self.stop();
            return Err(encode_error(
                EncodeErrorCode::EncodeOutputInvalid,
                "forced keyframe was not an H.264 IDR access unit",
            ));
        }
        Ok(au)
    }

    fn start(&mut self, width: u32, height: u32) -> AgentResult<()> {
        let mut cmd = Command::new(ffmpeg_program());
        cmd.args(encoder_arguments(
            self.name,
            width,
            height,
            self.bitrate_bps,
            self.fps,
            if self.name == "h264_vaapi" {
                drm_render_node()
            } else {
                None
            },
        ));
        let pipe = FramedPipe::spawn(
            cmd,
            Output::AnnexB {
                max_bytes: H264_STDOUT_CAP_BYTES,
            },
            ENCODE_TIMEOUT,
        )
        .map_err(|reason| encode_error(EncodeErrorCode::EncoderInitFailed, reason))?;
        self.live = Some(pipe);
        Ok(())
    }

    fn write_and_read(&mut self, bgra: &[u8]) -> AgentResult<Vec<u8>> {
        let live = self.live.as_mut().ok_or_else(|| {
            encode_error(
                EncodeErrorCode::EncodeFailed,
                "H.264 encoder is not running",
            )
        })?;
        live.exchange(bgra).map_err(|reason| {
            self.stop();
            self.last_idr = false;
            encode_error(EncodeErrorCode::EncodeFailed, reason)
        })
    }

    fn stop(&mut self) {
        self.live.take();
        self.dims = None;
    }
}

impl H264Encoder for FfmpegH264Encoder {
    fn set_frame_rate(&mut self, fps: u32) -> AgentResult<()> {
        crate::capture::FrameRateLimiter::new(fps)?;
        if self.fps != fps {
            self.fps = fps;
            self.restart_before_next = true;
        }
        Ok(())
    }

    fn encode_bgra(
        &mut self,
        width: u32,
        height: u32,
        packed_bgra: &[u8],
        force_keyframe: bool,
    ) -> AgentResult<Vec<u8>> {
        self.encode(width, height, packed_bgra, force_keyframe)
    }

    fn request_keyframe(&mut self) {
        self.force_idr = true;
    }

    fn backend_name(&self) -> Option<&'static str> {
        Some(self.encoder_id())
    }

    fn last_access_unit_is_idr(&self) -> bool {
        self.last_idr()
    }

    fn set_bitrate_bps(&mut self, bps: u32) -> AgentResult<()> {
        self.retune_bitrate(bps);
        Ok(())
    }
}

impl Drop for FfmpegH264Encoder {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_changes_reconfigure_the_encoder_once_and_keep_gop_bounded() {
        let mut encoder = FfmpegH264Encoder::new(SOFTWARE_ENCODER).unwrap();
        assert_eq!(encoder.fps, 60);
        encoder.set_frame_rate(60).unwrap();
        assert!(!encoder.restart_before_next);
        assert!(encoder.set_frame_rate(241).is_err());
        assert_eq!(encoder.fps, 60);
        encoder.set_frame_rate(24).unwrap();
        assert!(encoder.restart_before_next);
        let args = encoder_arguments(SOFTWARE_ENCODER, 64, 64, 1_000_000, encoder.fps, None);
        assert!(args.windows(2).any(|p| p == ["-framerate", "24"]));
        assert!(args.windows(2).any(|p| p == ["-g", "30"]));
    }

    #[test]
    fn nal_parser_sees_idr_and_non_idr() {
        let au = [0u8, 0, 0, 1, 0x65, 0x88, 0, 0, 1, 0x41, 0x9a];
        assert!(access_unit_is_idr(&au));
        assert!(access_unit_has_vcl(&au));
        let pframe = [0u8, 0, 0, 1, 0x41, 0x9a, 0x22];
        assert!(!access_unit_is_idr(&pframe));
        assert!(access_unit_has_vcl(&pframe));
        assert!(!access_unit_has_vcl(&[0, 0, 0, 1, 0x09, 0xf0]));
    }

    #[test]
    fn stdout_buffer_hard_cap_c1_2() {
        assert_eq!(H264_STDOUT_CAP_BYTES, 72 * 1024 * 1024);
        // Boundary, partial reads and overrun are exercised by the
        // FramedPipe packet parser against its actual length field.
    }

    #[test]
    fn bitrate_deadband_and_min_restart_interval_c1_5() {
        // Exactly +/-10% is inside; beyond is outside.
        assert!(!bitrate_outside_deadband(2_000_000, 2_200_000));
        assert!(!bitrate_outside_deadband(2_000_000, 1_800_000));
        assert!(bitrate_outside_deadband(2_000_000, 2_200_001));
        assert!(bitrate_outside_deadband(2_000_000, 1_799_999));
        // The pipeline's +5% AIMD probe never restarts.
        assert!(!bitrate_outside_deadband(2_000_000, 2_100_000));

        let mut enc = FfmpegH264Encoder::new("libx264").unwrap();
        let t0 = Instant::now();
        // Inside deadband: no restart, no pending.
        enc.retune_bitrate_at(2_100_000, t0);
        assert!(!enc.restart_before_next);
        assert_eq!(enc.pending_bitrate_bps, None);
        assert_eq!(enc.bitrate_bps, 2_000_000);
        // First out-of-band change applies immediately.
        enc.retune_bitrate_at(4_000_000, t0);
        assert!(enc.restart_before_next);
        assert_eq!(enc.bitrate_bps, 4_000_000);
        enc.restart_before_next = false; // simulate the restart
                                         // Another big change 100 ms later is held, not applied.
        enc.retune_bitrate_at(1_000_000, t0 + Duration::from_millis(100));
        assert!(!enc.restart_before_next);
        assert_eq!(enc.bitrate_bps, 4_000_000);
        assert_eq!(enc.pending_bitrate_bps, Some(1_000_000));
        assert!(!enc.bitrate_restart_due(t0 + Duration::from_millis(100)));
        // Newest held target wins; returning inside the band
        // of the running bitrate cancels the pending change.
        enc.retune_bitrate_at(500_000, t0 + Duration::from_millis(200));
        assert_eq!(enc.pending_bitrate_bps, Some(500_000));
        enc.retune_bitrate_at(4_100_000, t0 + Duration::from_millis(300));
        assert_eq!(enc.pending_bitrate_bps, None);
        // After the 2 s interval an out-of-band change applies.
        enc.retune_bitrate_at(1_000_000, t0 + Duration::from_secs(2));
        assert!(enc.restart_before_next);
        assert_eq!(enc.bitrate_bps, 1_000_000);
        assert_eq!(enc.pending_bitrate_bps, None);
    }

    #[test]
    fn disallowed_encoder_never_starts() {
        let Err(error) = FfmpegH264Encoder::new("libx265") else {
            panic!("disallowed encoder id must not construct");
        };
        let message = error.to_string();
        assert!(message.contains("ENCODER_UNAVAILABLE"), "{message}");
        assert!(message.contains("libx265"), "{message}");
    }

    #[test]
    fn hardware_argv_converts_to_nv12_and_never_names_libx264() {
        for name in HARDWARE_ENCODERS {
            let args = encoder_arguments(name, 64, 64, 1_000_000, 30, Some("/dev/dri/renderD128"));
            assert!(
                !args.iter().any(|arg| arg == "libx264"),
                "{name} argv names libx264: {args:?}"
            );
            let codec = args.iter().position(|arg| arg == "-c:v").expect("-c:v");
            assert_eq!(args.get(codec + 1).map(String::as_str), Some(*name));
            assert!(
                args.iter().any(|arg| arg.contains("format=nv12")),
                "{name} missing nv12 conversion: {args:?}"
            );
        }
        let vt = encoder_arguments("h264_videotoolbox", 64, 64, 1, 30, None);
        let allow = vt
            .iter()
            .position(|arg| arg == "-allow_sw")
            .expect("allow_sw");
        assert_eq!(vt.get(allow + 1).map(String::as_str), Some("0"));
        let software = encoder_arguments(SOFTWARE_ENCODER, 64, 64, 1, 30, None);
        assert!(software.iter().any(|arg| arg == "libx264"));
        assert!(software.iter().any(|arg| arg == "ultrafast"));
        assert!(!software.iter().any(|arg| arg.contains("hwupload")));
        assert!(!software.iter().any(|arg| arg == "-allow_sw"));
    }
}

//! Media encode pipeline (P1-03): encoder selection with an explicit
//! fallback chain, an H.264 adapter over [`H264Encoder`], bitrate
//! adaptation, and the weak-network frame-drop policy.
//!
//! Honesty rules enforced here:
//! * Hardware H.264 is selected only when that encoder process emits
//!   an Annex-B IDR. A missing binary, a missing device, or an
//!   encoder that fails to open is an explicit `ENCODER_UNAVAILABLE`;
//!   selection then degrades and *records* the degradation. It never
//!   labels libx264 or DiffRle as hardware.
//! * The lossless DiffRle codec has no rate control; asking it to
//!   take a bitrate returns `BITRATE_UNSUPPORTED`, not a fake Ok.
//! * A mid-stream encode failure surfaces an explicit error code,
//!   does not advance `frame_seq`, and forces the next frame to be a
//!   keyframe. The codec is never swapped mid-stream (that would
//!   invalidate the decoder baseline); re-selection happens only at
//!   a session boundary.
//!
//! Unverified (see `docs/MEDIA-PIPELINE.md`): no claim is made that a
//! hardware device was present in a given run. Bitrate defaults are
//! policy values, not hardware measurements. The controller's decode
//! path is separate and reports its own decoder id.

use crate::capture::RawFrame;
use crate::codec::{DiffRleEncoder, EncodedFrame, FrameEncoder, H264Encoder};
use crate::error::{AgentError, AgentResult};
use crate::h264_ffmpeg::{self, FfmpegH264Encoder};

/// Explicit encode-failure codes. Carried as the prefix of
/// `AgentError::Encode` messages (`"<CODE>: <detail>"`) so logs and
/// diagnostics can classify without string guessing. Registered in
/// `docs/ERROR-CODE-MAPPING.md`; registered wire codes (B-17) and
/// `AgentError::protocol_code` surfaces the explicit prefix (B-12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeErrorCode {
    /// No encoder candidate was available at selection time.
    EncoderUnavailable,
    /// A candidate existed but failed to initialise.
    EncoderInitFailed,
    /// Encoding one frame failed; frame dropped, seq not advanced.
    EncodeFailed,
    /// Encoder returned structurally invalid output (e.g. empty AU).
    EncodeOutputInvalid,
    /// Bitrate control requested from a codec that has none.
    BitrateUnsupported,
}

impl EncodeErrorCode {
    pub const fn code(self) -> &'static str {
        match self {
            EncodeErrorCode::EncoderUnavailable => "ENCODER_UNAVAILABLE",
            EncodeErrorCode::EncoderInitFailed => "ENCODER_INIT_FAILED",
            EncodeErrorCode::EncodeFailed => "ENCODE_FAILED",
            EncodeErrorCode::EncodeOutputInvalid => "ENCODE_OUTPUT_INVALID",
            EncodeErrorCode::BitrateUnsupported => "BITRATE_UNSUPPORTED",
        }
    }
}

/// Build an `AgentError::Encode` carrying an explicit code prefix.
pub fn encode_error(code: EncodeErrorCode, detail: impl std::fmt::Display) -> AgentError {
    AgentError::Encode(format!("{}: {detail}", code.code()))
}

/// Extract the explicit code from an encode error, if present.
pub fn encode_error_code(error: &AgentError) -> Option<EncodeErrorCode> {
    let AgentError::Encode(message) = error else {
        return None;
    };
    [
        EncodeErrorCode::EncoderUnavailable,
        EncodeErrorCode::EncoderInitFailed,
        EncodeErrorCode::EncodeFailed,
        EncodeErrorCode::EncodeOutputInvalid,
        EncodeErrorCode::BitrateUnsupported,
    ]
    .into_iter()
    .find(|code| message.starts_with(code.code()))
}

/// Which codec a pipeline slot represents, in preference order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecKind {
    HardwareH264,
    SoftwareH264,
    /// Lossless XOR-diff + RLE; always available, no rate control.
    DiffRle,
}

impl CodecKind {
    pub const fn name(self) -> &'static str {
        match self {
            CodecKind::HardwareH264 => "h264-hardware",
            CodecKind::SoftwareH264 => "h264-software",
            CodecKind::DiffRle => "diff-rle",
        }
    }

    pub const fn is_hardware(self) -> bool {
        matches!(self, CodecKind::HardwareH264)
    }
}

/// One selection attempt, kept for diagnostics whether it won or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionAttempt {
    pub kind: CodecKind,
    /// `Ok(())` if this candidate was usable, else why not.
    pub outcome: Result<(), String>,
}

/// Result of encoder selection. `degraded` is true when the winning
/// codec is not the first preference — callers must surface this
/// (status/diagnostics), never present it as the preferred codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncoderSelection {
    pub kind: CodecKind,
    /// Concrete backend that won (`h264_nvenc`, `libx264`, `diff-rle`),
    /// or `None` for a test double that has no real encoder id.
    pub backend: Option<&'static str>,
    pub degraded: bool,
    pub attempts: Vec<SelectionAttempt>,
}

/// One candidate in the fallback chain: a kind plus either a ready
/// encoder or the explicit reason it is unavailable.
pub struct EncoderCandidate {
    pub kind: CodecKind,
    pub encoder: AgentResult<Box<dyn FrameEncoder + Send>>,
}

/// Walk the fallback chain in order; first usable candidate wins.
/// Every attempt is recorded. If none is usable, returns
/// `ENCODER_UNAVAILABLE` naming each refusal — never a silent
/// substitute outside the chain the caller supplied.
pub fn select_encoder(
    candidates: Vec<EncoderCandidate>,
) -> AgentResult<(Box<dyn FrameEncoder + Send>, EncoderSelection)> {
    let mut attempts = Vec::with_capacity(candidates.len());
    let mut first = true;
    for candidate in candidates {
        match candidate.encoder {
            Ok(encoder) => {
                let backend = encoder.backend_name();
                if candidate.kind.is_hardware() && backend == Some("libx264") {
                    attempts.push(SelectionAttempt {
                        kind: candidate.kind,
                        outcome: Err("refusing to record libx264 as a hardware encoder".into()),
                    });
                    first = false;
                    continue;
                }
                attempts.push(SelectionAttempt {
                    kind: candidate.kind,
                    outcome: Ok(()),
                });
                let selection = EncoderSelection {
                    kind: candidate.kind,
                    backend,
                    degraded: !first,
                    attempts,
                };
                return Ok((encoder, selection));
            }
            Err(error) => {
                attempts.push(SelectionAttempt {
                    kind: candidate.kind,
                    outcome: Err(error.to_string()),
                });
            }
        }
        first = false;
    }
    let reasons: Vec<String> = attempts
        .iter()
        .map(|a| match &a.outcome {
            Ok(()) => format!("{}: ok", a.kind.name()),
            Err(why) => format!("{}: {why}", a.kind.name()),
        })
        .collect();
    Err(encode_error(
        EncodeErrorCode::EncoderUnavailable,
        format!("no usable encoder candidate [{}]", reasons.join("; ")),
    ))
}

/// Probe platform hardware H.264 encoders (NVENC, QSV, AMF,
/// Media Foundation, VideoToolbox, VAAPI, V4L2). The first encoder
/// that emits an Annex-B IDR wins. Failure of every candidate is
/// `ENCODER_UNAVAILABLE` and names each refusal. libx264 is never
/// returned from this function.
pub fn probe_hardware_h264() -> AgentResult<Box<dyn FrameEncoder + Send>> {
    match h264_ffmpeg::hardware_backend() {
        Ok(name) => Ok(Box::new(H264FrameEncoder::new(open_ffmpeg(name)?))),
        Err(reason) => Err(encode_error(EncodeErrorCode::EncoderUnavailable, reason)),
    }
}

/// Probe libx264. Success means ffmpeg produced an Annex-B IDR with
/// that encoder. Any other outcome is an explicit refusal.
pub fn probe_software_h264() -> AgentResult<Box<dyn FrameEncoder + Send>> {
    match h264_ffmpeg::software_backend() {
        Ok(name) => Ok(Box::new(H264FrameEncoder::new(open_ffmpeg(name)?))),
        Err(reason) => Err(encode_error(EncodeErrorCode::EncoderUnavailable, reason)),
    }
}

fn open_ffmpeg(name: &'static str) -> AgentResult<FfmpegH264Encoder> {
    FfmpegH264Encoder::new(name)
}

/// The default fallback chain: hardware H.264 → software H.264 →
/// DiffRle. The winner is whichever probe actually produced a
/// usable encoder. Hardware that did not open is a recorded
/// refusal, not a silent success.
pub fn default_candidates() -> Vec<EncoderCandidate> {
    vec![
        EncoderCandidate {
            kind: CodecKind::HardwareH264,
            encoder: probe_hardware_h264(),
        },
        EncoderCandidate {
            kind: CodecKind::SoftwareH264,
            encoder: probe_software_h264(),
        },
        EncoderCandidate {
            kind: CodecKind::DiffRle,
            encoder: Ok(Box::new(DiffRleEncoder::new())),
        },
    ]
}

/// Adapts an [`H264Encoder`] to the desktop loop's [`FrameEncoder`]
/// contract: sequence space, keyframe forcing (start, dimension
/// change, decoder request, post-error recovery), and explicit
/// error codes. A failed encode does not advance `frame_seq` and
/// forces the next frame to be a keyframe, because the reference
/// chain after a failure is untrustworthy.
pub struct H264FrameEncoder<H: H264Encoder> {
    inner: H,
    force_keyframe: bool,
    prev_dims: Option<(u32, u32)>,
    next_seq: u64,
}

impl<H: H264Encoder> H264FrameEncoder<H> {
    pub fn new(inner: H) -> Self {
        Self {
            inner,
            force_keyframe: true,
            prev_dims: None,
            next_seq: 0,
        }
    }

    pub fn inner(&self) -> &H {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut H {
        &mut self.inner
    }
}

impl<H: H264Encoder> FrameEncoder for H264FrameEncoder<H> {
    fn set_frame_rate(&mut self, fps: u32) -> AgentResult<()> {
        self.inner.set_frame_rate(fps)
    }

    fn encode(&mut self, frame: &RawFrame) -> AgentResult<EncodedFrame> {
        frame.validate()?;
        let dims = (frame.width, frame.height);
        let mut keyframe = self.force_keyframe || self.prev_dims != Some(dims);
        let stripped;
        let pixels = if frame.stride == frame.width as usize * 4 {
            &frame.bgra
        } else {
            stripped = frame.packed_bgra();
            &stripped
        };
        let payload = match self
            .inner
            .encode_bgra(frame.width, frame.height, pixels, keyframe)
        {
            Ok(payload) if payload.is_empty() => {
                self.force_keyframe = true;
                return Err(encode_error(
                    EncodeErrorCode::EncodeOutputInvalid,
                    "H.264 encoder returned an empty access unit",
                ));
            }
            Ok(payload) => payload,
            Err(error) => {
                self.force_keyframe = true;
                // Preserve an already-coded error; wrap bare ones.
                return Err(match encode_error_code(&error) {
                    Some(_) => error,
                    None => encode_error(EncodeErrorCode::EncodeFailed, error),
                });
            }
        };
        // An IDR is a keyframe on the wire even when a bitrate restart
        // produced it without an explicit request. A test double that
        // does not report IDR keeps the policy flag.
        if self.inner.last_access_unit_is_idr() {
            keyframe = true;
        }
        let encoded = EncodedFrame {
            display: frame.display,
            frame_seq: self.next_seq,
            width: frame.width,
            height: frame.height,
            keyframe,
            captured_at_ms: frame.captured_at_ms,
            codec: qfcore_session::wire::DESKTOP_CODEC_H264,
            payload,
        };
        self.prev_dims = Some(dims);
        self.force_keyframe = false;
        self.next_seq += 1;
        Ok(encoded)
    }

    fn request_keyframe(&mut self) {
        self.force_keyframe = true;
        self.inner.request_keyframe();
    }

    fn reset(&mut self) {
        self.force_keyframe = true;
        self.prev_dims = None;
        self.next_seq = 0;
        self.inner.request_keyframe();
    }

    fn backend_name(&self) -> Option<&'static str> {
        self.inner.backend_name()
    }

    fn set_bitrate_bps(&mut self, bps: u32) -> AgentResult<()> {
        self.inner.set_bitrate_bps(bps)
    }
}

/// Deterministic mock H.264 encoder for pipeline tests. Produces a
/// clearly-marked fake access unit (Annex-B start code + `MOCK`
/// tag + geometry + a rolling checksum); it is **not** a decodable
/// H.264 bitstream and must never ship as one.
#[derive(Debug, Default)]
pub struct MockH264Encoder {
    fail_next: u32,
    always_fail: bool,
    empty_next: bool,
    keyframe_requests: u32,
    encoded: u64,
    bitrate_bps: Option<u32>,
}

impl MockH264Encoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Make the next `count` encode calls fail with `ENCODE_FAILED`.
    pub fn fail_next(&mut self, count: u32) {
        self.fail_next = count;
    }

    pub fn set_always_fail(&mut self, fail: bool) {
        self.always_fail = fail;
    }

    /// Make the next encode return an empty access unit.
    pub fn empty_next(&mut self) {
        self.empty_next = true;
    }

    pub fn keyframe_requests(&self) -> u32 {
        self.keyframe_requests
    }

    pub fn encoded_count(&self) -> u64 {
        self.encoded
    }
}

impl H264Encoder for MockH264Encoder {
    fn encode_bgra(
        &mut self,
        width: u32,
        height: u32,
        packed_bgra: &[u8],
        force_keyframe: bool,
    ) -> AgentResult<Vec<u8>> {
        if self.always_fail || self.fail_next > 0 {
            self.fail_next = self.fail_next.saturating_sub(1);
            return Err(encode_error(
                EncodeErrorCode::EncodeFailed,
                "mock H.264 encoder injected failure",
            ));
        }
        if self.empty_next {
            self.empty_next = false;
            return Ok(Vec::new());
        }
        let checksum = packed_bgra
            .iter()
            .fold(0u32, |acc, b| acc.rotate_left(5) ^ u32::from(*b));
        let mut au = vec![0, 0, 0, 1];
        au.extend_from_slice(b"MOCK");
        au.push(u8::from(force_keyframe));
        au.extend_from_slice(&width.to_be_bytes());
        au.extend_from_slice(&height.to_be_bytes());
        au.extend_from_slice(&checksum.to_be_bytes());
        self.encoded += 1;
        Ok(au)
    }

    fn request_keyframe(&mut self) {
        self.keyframe_requests += 1;
    }

    fn set_bitrate_bps(&mut self, bps: u32) -> AgentResult<()> {
        self.bitrate_bps = Some(bps);
        Ok(())
    }
}

/// Network feedback sample driving bitrate adaptation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkFeedback {
    /// Packet loss in parts per million (0..=1_000_000).
    pub loss_ppm: u32,
    /// Round-trip time, ms.
    pub rtt_ms: u32,
    /// Send-queue delay estimate, ms.
    pub queue_delay_ms: u32,
}

/// AIMD bitrate controller: multiplicative decrease on loss or
/// queue build-up, gentle increase on a clean path, always clamped
/// to `[min_bps, max_bps]`. Defaults are policy values for the
/// interface, not hardware-measured numbers (unverified).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveBitrate {
    target_bps: u32,
    min_bps: u32,
    max_bps: u32,
    /// Samples to wait after a decrease before increasing again
    /// (anti-oscillation hold-down, takeover tuning 2026-12-15).
    hold_down: u32,
}

impl AdaptiveBitrate {
    pub fn new(initial_bps: u32, min_bps: u32, max_bps: u32) -> Self {
        let min_bps = min_bps.max(1);
        let max_bps = max_bps.max(min_bps);
        Self {
            target_bps: initial_bps.clamp(min_bps, max_bps),
            min_bps,
            max_bps,
            hold_down: 0,
        }
    }

    pub fn target_bps(&self) -> u32 {
        self.target_bps
    }

    /// Fold one feedback sample in; returns the new target.
    pub fn on_feedback(&mut self, feedback: NetworkFeedback) -> u32 {
        const LOSS_DECREASE_PPM: u32 = 50_000; // 5%
        const LOSS_CLEAN_PPM: u32 = 10_000; // 1%
        const QUEUE_DECREASE_MS: u32 = 150;
        if feedback.loss_ppm > LOSS_DECREASE_PPM || feedback.queue_delay_ms > QUEUE_DECREASE_MS {
            // Scale the cut with severity, floor at 50% per sample.
            let severity_ppm = feedback.loss_ppm.min(500_000);
            let keep_ppm = 1_000_000 - severity_ppm.max(300_000);
            self.target_bps =
                ((u64::from(self.target_bps) * u64::from(keep_ppm)) / 1_000_000) as u32;
            self.hold_down = 3;
        } else if feedback.loss_ppm < LOSS_CLEAN_PPM && feedback.queue_delay_ms < 50 {
            if self.hold_down > 0 {
                self.hold_down -= 1;
            } else {
                // +5% probe (was +10%: overshoot on thin links).
                self.target_bps = self.target_bps.saturating_add(self.target_bps / 20 + 1);
            }
        } else if self.hold_down > 0 {
            self.hold_down -= 1;
        }
        self.target_bps = self.target_bps.clamp(self.min_bps, self.max_bps);
        self.target_bps
    }
}

/// Sink for bitrate targets (a real encoder's rate control).
pub trait BitrateSink {
    fn set_bitrate_bps(&mut self, bps: u32) -> AgentResult<()>;
}

/// DiffRle is lossless and has no rate control: refuse explicitly.
impl BitrateSink for DiffRleEncoder {
    fn set_bitrate_bps(&mut self, _bps: u32) -> AgentResult<()> {
        Err(encode_error(
            EncodeErrorCode::BitrateUnsupported,
            "diff-rle is lossless and has no bitrate control",
        ))
    }
}

/// Recording mock sink for tests.
#[derive(Debug, Default)]
pub struct MockBitrateSink {
    pub applied: Vec<u32>,
}

impl BitrateSink for MockBitrateSink {
    fn set_bitrate_bps(&mut self, bps: u32) -> AgentResult<()> {
        self.applied.push(bps);
        Ok(())
    }
}

/// Decision for one frame under the weak-network drop policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropDecision {
    /// Queue/send the frame.
    Send,
    /// Drop this frame and request a keyframe: the reference chain
    /// is broken (dropped deltas), so recovery needs a fresh
    /// baseline rather than a guessed picture.
    DropAndRequestKeyframe,
}

/// Weak-network frame-drop policy.
///
/// Rules:
/// * Keyframes are never dropped by this policy (the caller evicts
///   queued deltas to make room instead).
/// * A delta is dropped when the send queue is at/over its frame or
///   byte budget.
/// * Any dropped delta breaks the reference chain, so the decision
///   escalates to `DropAndRequestKeyframe` and stays escalated
///   until a keyframe is actually sent (`note_sent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameDropPolicy {
    pub max_queued_frames: usize,
    pub max_queued_bytes: usize,
    chain_broken: bool,
    pub dropped_deltas: u64,
    pub keyframe_requests: u64,
}

impl FrameDropPolicy {
    pub fn new(max_queued_frames: usize, max_queued_bytes: usize) -> Self {
        Self {
            max_queued_frames: max_queued_frames.max(1),
            max_queued_bytes: max_queued_bytes.max(1),
            chain_broken: false,
            dropped_deltas: 0,
            keyframe_requests: 0,
        }
    }

    pub fn decide(
        &mut self,
        is_keyframe: bool,
        queued_frames: usize,
        queued_bytes: usize,
    ) -> DropDecision {
        if is_keyframe {
            return DropDecision::Send;
        }
        let over_budget =
            queued_frames >= self.max_queued_frames || queued_bytes >= self.max_queued_bytes;
        if !over_budget && !self.chain_broken {
            return DropDecision::Send;
        }
        self.dropped_deltas += 1;
        if !self.chain_broken {
            self.chain_broken = true;
            self.keyframe_requests += 1;
        }
        DropDecision::DropAndRequestKeyframe
    }

    /// Record that a frame was actually queued/sent. A sent
    /// keyframe repairs the reference chain.
    pub fn note_sent(&mut self, is_keyframe: bool) {
        if is_keyframe {
            self.chain_broken = false;
        }
    }

    pub fn chain_broken(&self) -> bool {
        self.chain_broken
    }
}

/// Pipeline statistics for diagnostics/status surfaces.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PipelineStats {
    pub encoded_frames: u64,
    pub keyframes: u64,
    pub encode_errors: u64,
    pub last_error_code: Option<EncodeErrorCode>,
}

/// The assembled media pipeline: a selected encoder plus its
/// selection record, drop policy, and bitrate controller.
/// Implements [`FrameEncoder`] so the desktop loop can use it
/// wherever a bare encoder fits, while `selection()` keeps the
/// degradation visible instead of hiding it.
pub struct MediaPipeline {
    encoder: Box<dyn FrameEncoder + Send>,
    selection: EncoderSelection,
    pub drop_policy: FrameDropPolicy,
    pub bitrate: AdaptiveBitrate,
    stats: PipelineStats,
}

impl MediaPipeline {
    pub fn new(
        encoder: Box<dyn FrameEncoder + Send>,
        selection: EncoderSelection,
        drop_policy: FrameDropPolicy,
        bitrate: AdaptiveBitrate,
    ) -> Self {
        Self {
            encoder,
            selection,
            drop_policy,
            bitrate,
            stats: PipelineStats::default(),
        }
    }

    /// Select from the default chain (hardware → software →
    /// DiffRle) with default policy values.
    pub fn with_default_chain() -> AgentResult<Self> {
        let (encoder, selection) = select_encoder(default_candidates())?;
        Ok(Self::new(
            encoder,
            selection,
            FrameDropPolicy::new(8, 4 * 1024 * 1024),
            AdaptiveBitrate::new(h264_ffmpeg::DEFAULT_H264_BITRATE_BPS, 200_000, 20_000_000),
        ))
    }

    pub fn selection(&self) -> &EncoderSelection {
        &self.selection
    }

    pub fn stats(&self) -> PipelineStats {
        self.stats
    }
}

impl Default for MediaPipeline {
    fn default() -> Self {
        match Self::with_default_chain() {
            Ok(pipeline) => pipeline,
            Err(_) => {
                let (encoder, selection) = select_encoder(vec![EncoderCandidate {
                    kind: CodecKind::DiffRle,
                    encoder: Ok(Box::new(DiffRleEncoder::new())),
                }])
                .expect("diff-rle candidate is constructed usable");
                Self::new(
                    encoder,
                    selection,
                    FrameDropPolicy::new(8, 4 * 1024 * 1024),
                    AdaptiveBitrate::new(
                        h264_ffmpeg::DEFAULT_H264_BITRATE_BPS,
                        200_000,
                        20_000_000,
                    ),
                )
            }
        }
    }
}

impl FrameEncoder for MediaPipeline {
    fn set_frame_rate(&mut self, fps: u32) -> AgentResult<()> {
        self.encoder.set_frame_rate(fps)
    }

    fn encode(&mut self, frame: &RawFrame) -> AgentResult<EncodedFrame> {
        if matches!(
            self.selection.kind,
            CodecKind::HardwareH264 | CodecKind::SoftwareH264
        ) {
            self.encoder.set_bitrate_bps(self.bitrate.target_bps())?;
        }
        match self.encoder.encode(frame) {
            Ok(encoded) => {
                self.stats.encoded_frames += 1;
                if encoded.keyframe {
                    self.stats.keyframes += 1;
                }
                Ok(encoded)
            }
            Err(error) => {
                self.stats.encode_errors += 1;
                self.stats.last_error_code = encode_error_code(&error);
                Err(error)
            }
        }
    }

    fn request_keyframe(&mut self) {
        self.encoder.request_keyframe();
    }

    fn reset(&mut self) {
        self.encoder.reset();
        self.stats = PipelineStats::default();
    }

    fn backend_name(&self) -> Option<&'static str> {
        self.selection.backend
    }

    fn set_bitrate_bps(&mut self, bps: u32) -> AgentResult<()> {
        self.bitrate = AdaptiveBitrate::new(bps, 200_000, 20_000_000);
        if matches!(
            self.selection.kind,
            CodecKind::HardwareH264 | CodecKind::SoftwareH264
        ) {
            self.encoder.set_bitrate_bps(self.bitrate.target_bps())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::DisplayId;

    fn raw(width: u32, height: u32, fill: u8, captured_at_ms: u64) -> RawFrame {
        RawFrame {
            display: DisplayId(0),
            width,
            height,
            stride: width as usize * 4,
            bgra: vec![fill; width as usize * height as usize * 4],
            captured_at_ms,
        }
    }

    #[test]
    fn default_chain_records_real_probe_and_never_fakes_hardware() {
        let mut pipeline = MediaPipeline::with_default_chain().expect("diff-rle always available");
        let selection = pipeline.selection().clone();
        match selection.kind {
            CodecKind::HardwareH264 => {
                assert!(!selection.degraded, "hardware won the first slot");
                let backend = selection.backend.expect("hardware backend id");
                assert!(
                    crate::h264_ffmpeg::hardware_backend().ok() == Some(backend),
                    "selection backend {backend} was not the probe that emitted an IDR"
                );
                let frame = pipeline
                    .encode(&raw(32, 24, 40, 0))
                    .expect("hardware encode");
                assert_eq!(frame.codec, qfcore_session::wire::DESKTOP_CODEC_H264);
                assert!(frame.keyframe);
                assert!(crate::h264_ffmpeg::access_unit_is_idr(&frame.payload));
                assert!(!frame.payload.windows(4).any(|tag| tag == b"MOCK"));
            }
            CodecKind::SoftwareH264 => {
                assert!(selection.degraded, "software is a recorded fallback");
                assert!(selection.attempts[0].outcome.is_err());
                assert_eq!(selection.backend, Some("libx264"));
                assert!(!selection.kind.is_hardware());
                let frame = pipeline
                    .encode(&raw(32, 24, 40, 0))
                    .expect("libx264 encode");
                assert_eq!(frame.codec, qfcore_session::wire::DESKTOP_CODEC_H264);
                assert!(frame.keyframe);
                assert!(crate::h264_ffmpeg::access_unit_is_idr(&frame.payload));
                assert!(!frame.payload.windows(4).any(|tag| tag == b"MOCK"));
                let delta = pipeline.encode(&raw(32, 24, 200, 16)).expect("p-frame");
                assert_eq!(delta.codec, qfcore_session::wire::DESKTOP_CODEC_H264);
                assert!(
                    !delta.keyframe,
                    "second frame of a GOP is not labeled a keyframe"
                );
                assert!(!crate::h264_ffmpeg::access_unit_is_idr(&delta.payload));
            }
            CodecKind::DiffRle => {
                assert!(selection.degraded);
                assert_eq!(selection.attempts.len(), 3);
                assert!(selection.attempts[0].outcome.is_err());
                assert!(selection.attempts[1].outcome.is_err());
                assert!(selection.attempts[2].outcome.is_ok());
                assert_eq!(selection.backend, Some("diff-rle"));
                assert!(!selection.kind.is_hardware());
                let message = selection.attempts[0].outcome.as_ref().unwrap_err();
                assert!(!message.contains("MOCK"), "{message}");
            }
        }
    }

    #[test]
    fn selection_prefers_first_usable_and_records_attempts() {
        let (mut encoder, selection) = select_encoder(vec![
            EncoderCandidate {
                kind: CodecKind::HardwareH264,
                encoder: Err(encode_error(
                    EncodeErrorCode::EncoderInitFailed,
                    "mock init failure",
                )),
            },
            EncoderCandidate {
                kind: CodecKind::SoftwareH264,
                encoder: Ok(Box::new(H264FrameEncoder::new(MockH264Encoder::new()))),
            },
            EncoderCandidate {
                kind: CodecKind::DiffRle,
                encoder: Ok(Box::new(DiffRleEncoder::new())),
            },
        ])
        .expect("software candidate usable");
        assert_eq!(selection.kind, CodecKind::SoftwareH264);
        assert!(selection.degraded);
        assert_eq!(selection.attempts.len(), 2, "stops at first usable");
        let frame = encoder.encode(&raw(4, 4, 7, 0)).expect("encode");
        assert!(frame.keyframe);
        assert_eq!(frame.frame_seq, 0);
    }

    #[test]
    fn selection_with_no_usable_candidate_fails_explicitly() {
        let result = select_encoder(vec![
            EncoderCandidate {
                kind: CodecKind::HardwareH264,
                encoder: Err(encode_error(
                    EncodeErrorCode::EncoderUnavailable,
                    "hardware probe refused",
                )),
            },
            EncoderCandidate {
                kind: CodecKind::SoftwareH264,
                encoder: Err(encode_error(
                    EncodeErrorCode::EncoderUnavailable,
                    "software probe refused",
                )),
            },
        ]);
        let Err(error) = result else {
            panic!("must not invent an encoder");
        };
        assert_eq!(
            encode_error_code(&error),
            Some(EncodeErrorCode::EncoderUnavailable)
        );
        let message = error.to_string();
        assert!(message.contains("h264-hardware"), "{message}");
        assert!(message.contains("h264-software"), "{message}");
    }

    #[test]
    fn h264_adapter_keyframe_lifecycle_and_recovery() {
        let mut encoder = H264FrameEncoder::new(MockH264Encoder::new());
        let first = encoder.encode(&raw(4, 4, 1, 0)).expect("first");
        assert!(first.keyframe && first.frame_seq == 0);
        let second = encoder.encode(&raw(4, 4, 2, 16)).expect("second");
        assert!(!second.keyframe && second.frame_seq == 1);

        // Decoder-requested keyframe.
        encoder.request_keyframe();
        let third = encoder.encode(&raw(4, 4, 3, 32)).expect("third");
        assert!(third.keyframe && third.frame_seq == 2);
        assert!(encoder.inner().keyframe_requests() >= 1);

        // Dimension change forces a keyframe.
        let resized = encoder.encode(&raw(8, 4, 4, 48)).expect("resized");
        assert!(resized.keyframe);

        // Injected failure: explicit code, seq not advanced, next
        // frame forced keyframe (recovery baseline).
        encoder.inner_mut().fail_next(1);
        let error = encoder.encode(&raw(8, 4, 5, 64)).expect_err("injected");
        assert_eq!(
            encode_error_code(&error),
            Some(EncodeErrorCode::EncodeFailed)
        );
        let recovered = encoder.encode(&raw(8, 4, 6, 80)).expect("recovered");
        assert!(recovered.keyframe, "post-error frame must be keyframe");
        assert_eq!(recovered.frame_seq, resized.frame_seq + 1);

        // Empty access unit is invalid output, not a silent frame.
        encoder.inner_mut().empty_next();
        let error = encoder.encode(&raw(8, 4, 7, 96)).expect_err("empty AU");
        assert_eq!(
            encode_error_code(&error),
            Some(EncodeErrorCode::EncodeOutputInvalid)
        );

        // Reset restarts the sequence space at a keyframe.
        encoder.reset();
        let fresh = encoder.encode(&raw(8, 4, 8, 112)).expect("fresh");
        assert!(fresh.keyframe && fresh.frame_seq == 0);
    }

    #[test]
    fn bitrate_adaptation_aimd_and_clamps() {
        let mut controller = AdaptiveBitrate::new(2_000_000, 200_000, 20_000_000);
        let clean = NetworkFeedback {
            loss_ppm: 0,
            rtt_ms: 30,
            queue_delay_ms: 10,
        };
        let raised = controller.on_feedback(clean);
        assert!(raised > 2_000_000, "clean path raises target: {raised}");

        let lossy = NetworkFeedback {
            loss_ppm: 200_000,
            rtt_ms: 120,
            queue_delay_ms: 200,
        };
        let cut = controller.on_feedback(lossy);
        assert!(cut < raised, "loss cuts target: {cut} < {raised}");

        // Sustained severe loss floors at min, never below.
        for _ in 0..50 {
            controller.on_feedback(NetworkFeedback {
                loss_ppm: 900_000,
                rtt_ms: 400,
                queue_delay_ms: 500,
            });
        }
        assert_eq!(controller.target_bps(), 200_000);

        // Sustained clean path caps at max, never above.
        for _ in 0..200 {
            controller.on_feedback(clean);
        }
        assert_eq!(controller.target_bps(), 20_000_000);
    }

    /// Pinned response of the current AIMD constants to a scripted
    /// sample. This is the controller's arithmetic, not a measurement
    /// of a real network: RTT is recorded and not used, and the 5% /
    /// 150 ms thresholds are unchanged until a field trace exists.
    #[test]
    fn bitrate_scripted_curve_is_pinned() {
        let mut controller = AdaptiveBitrate::new(2_000_000, 200_000, 20_000_000);
        let steps = [
            NetworkFeedback {
                loss_ppm: 0,
                rtt_ms: 20,
                queue_delay_ms: 10,
            },
            NetworkFeedback {
                loss_ppm: 80_000,
                rtt_ms: 80,
                queue_delay_ms: 20,
            },
            NetworkFeedback {
                loss_ppm: 0,
                rtt_ms: 40,
                queue_delay_ms: 200,
            },
            NetworkFeedback {
                loss_ppm: 20_000,
                rtt_ms: 40,
                queue_delay_ms: 80,
            },
        ];
        let curve: Vec<u32> = steps
            .into_iter()
            .map(|sample| controller.on_feedback(sample))
            .collect();
        assert_eq!(curve, vec![2_100_001, 1_470_000, 1_029_000, 1_029_000]);
    }

    #[test]
    fn bitrate_hold_down_prevents_oscillation() {
        let mut c = AdaptiveBitrate::new(2_000_000, 200_000, 20_000_000);
        let clean = NetworkFeedback {
            loss_ppm: 0,
            rtt_ms: 30,
            queue_delay_ms: 10,
        };
        let lossy = NetworkFeedback {
            loss_ppm: 200_000,
            rtt_ms: 120,
            queue_delay_ms: 200,
        };
        let cut = c.on_feedback(lossy);
        // Three clean samples after a cut must not raise (hold-down).
        for _ in 0..3 {
            assert_eq!(c.on_feedback(clean), cut);
        }
        // Fourth clean sample probes up by ~5%.
        let probed = c.on_feedback(clean);
        assert!(
            probed > cut && probed <= cut + cut / 20 + 1,
            "{probed} vs {cut}"
        );
    }

    #[test]
    fn bitrate_sink_refuses_lossless_and_records_mock() {
        let mut diff = DiffRleEncoder::new();
        let error =
            BitrateSink::set_bitrate_bps(&mut diff, 1_000_000).expect_err("no rate control");
        assert_eq!(
            encode_error_code(&error),
            Some(EncodeErrorCode::BitrateUnsupported)
        );

        let mut controller = AdaptiveBitrate::new(2_000_000, 200_000, 20_000_000);
        let mut sink = MockBitrateSink::default();
        let target = controller.on_feedback(NetworkFeedback {
            loss_ppm: 300_000,
            rtt_ms: 150,
            queue_delay_ms: 250,
        });
        sink.set_bitrate_bps(target).expect("mock sink");
        assert_eq!(sink.applied, vec![target]);
    }

    #[test]
    fn drop_policy_never_drops_keyframes_and_recovers_via_keyframe() {
        let mut policy = FrameDropPolicy::new(4, 1_000_000);
        // Within budget: deltas pass.
        assert_eq!(policy.decide(false, 2, 100), DropDecision::Send);
        // Queue full: delta dropped, chain broken, keyframe asked.
        assert_eq!(
            policy.decide(false, 4, 100),
            DropDecision::DropAndRequestKeyframe
        );
        assert!(policy.chain_broken());
        assert_eq!(policy.keyframe_requests, 1);
        // Even after the queue drains, deltas keep dropping until a
        // keyframe is actually sent — no guessed picture.
        assert_eq!(
            policy.decide(false, 0, 0),
            DropDecision::DropAndRequestKeyframe
        );
        assert_eq!(policy.keyframe_requests, 1, "one request per burst");
        // Keyframe itself is never dropped, even over budget.
        assert_eq!(policy.decide(true, 99, 99_000_000), DropDecision::Send);
        policy.note_sent(true);
        assert!(!policy.chain_broken());
        assert_eq!(policy.decide(false, 0, 0), DropDecision::Send);
        assert_eq!(policy.dropped_deltas, 2);
    }

    #[test]
    fn drop_policy_byte_budget_triggers() {
        let mut policy = FrameDropPolicy::new(100, 500);
        assert_eq!(
            policy.decide(false, 1, 500),
            DropDecision::DropAndRequestKeyframe
        );
    }

    #[test]
    fn pipeline_stats_track_errors_with_codes() {
        let mut mock = MockH264Encoder::new();
        mock.fail_next(1);
        let (encoder, selection) = select_encoder(vec![EncoderCandidate {
            kind: CodecKind::SoftwareH264,
            encoder: Ok(Box::new(H264FrameEncoder::new(mock))),
        }])
        .expect("select");
        assert!(!selection.degraded, "first preference won");
        let mut pipeline = MediaPipeline::new(
            encoder,
            selection,
            FrameDropPolicy::new(8, 1_000_000),
            AdaptiveBitrate::new(2_000_000, 200_000, 20_000_000),
        );
        assert!(pipeline.encode(&raw(4, 4, 1, 0)).is_err());
        let recovered = pipeline.encode(&raw(4, 4, 2, 16)).expect("recovered");
        assert!(recovered.keyframe);
        let stats = pipeline.stats();
        assert_eq!(stats.encode_errors, 1);
        assert_eq!(stats.last_error_code, Some(EncodeErrorCode::EncodeFailed));
        assert_eq!(stats.encoded_frames, 1);
        assert_eq!(stats.keyframes, 1);
    }

    #[test]
    fn odd_h264_dimensions_fail_before_a_picture() {
        let mut encoder =
            H264FrameEncoder::new(FfmpegH264Encoder::new("libx264").expect("allowlisted id"));
        let error = encoder.encode(&raw(3, 2, 1, 0)).expect_err("odd width");
        assert_eq!(
            encode_error_code(&error),
            Some(EncodeErrorCode::EncodeFailed)
        );
        let message = error.to_string();
        assert!(message.contains("even dimensions"), "{message}");
        assert!(!message.contains("MOCK"), "{message}");
    }

    #[test]
    fn hardware_probe_failure_names_real_encoders() {
        match probe_hardware_h264() {
            Ok(encoder) => {
                let backend = encoder.backend_name().expect("hardware id");
                assert_ne!(backend, "libx264");
                assert_ne!(backend, "diff-rle");
            }
            Err(error) => {
                assert_eq!(
                    encode_error_code(&error),
                    Some(EncodeErrorCode::EncoderUnavailable)
                );
                let message = error.to_string();
                assert!(!message.contains("MOCK"), "{message}");
                assert!(
                    message.contains("h264_nvenc")
                        || message.contains("ffmpeg executable not found"),
                    "{message}"
                );
            }
        }
    }

    #[test]
    fn libx264_candidate_is_not_recorded_as_hardware() {
        let error = match select_encoder(vec![EncoderCandidate {
            kind: CodecKind::HardwareH264,
            encoder: Ok(Box::new(H264FrameEncoder::new(
                FfmpegH264Encoder::new("libx264").expect("allowlisted id"),
            ))),
        }]) {
            Err(error) => error,
            Ok(_) => panic!("libx264 must not win a hardware slot"),
        };
        let message = error.to_string();
        assert!(message.contains("libx264"), "{message}");
        assert!(message.contains("hardware"), "{message}");
        assert_eq!(
            encode_error_code(&error),
            Some(EncodeErrorCode::EncoderUnavailable)
        );
    }
}

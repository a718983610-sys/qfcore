//! Audio source (P1-07): trait + mock, and the PCM conversion used
//! by the Windows WASAPI loopback source.
//!
//! `WindowsWasapiSource` (`windows.rs`, `#[cfg(windows)]`) captures
//! the default render endpoint. Device packets are decoded, mixed,
//! and resampled here. This module does not open an audio device.
//! A passing conversion test is not WASAPI device verification.
//! The Linux host cannot call WASAPI; the COM path stays unverified
//! until it runs on a Windows machine.
//!
//! PCM s16le only, 20 ms frames. Format/rate/channel validation and
//! the `audio.listen` capability gate are enforced by the runner/core
//! (`AudioConfig::validate`, `ProtectedOp::AudioListen`), not by
//! sources. A source reports unavailability. It does not substitute
//! the mock sine.

use qfcore_protocol::sync::MutexExt as _;
use qfcore_session::wire::{AudioConfig, AudioFrame, AUDIO_FRAME_MS};

use crate::error::{AgentError, AgentResult};

pub trait AudioSource: Send {
    /// Begin capturing in `config` shape (already validated).
    /// Returns the shape actually running.
    fn start(&mut self, config: AudioConfig) -> AgentResult<AudioConfig>;
    /// Next 20 ms frame, or `None` if none is ready yet.
    /// `seq`/`timestamp_ms` are stamped by the core, not here.
    fn next_pcm(&mut self) -> AgentResult<Option<Vec<u8>>>;
    /// Stop capturing. Idempotent.
    fn stop(&mut self);
}

/// Deterministic in-memory source for Linux tests and `--mock`
/// runs: a 440 Hz sine at low amplitude, generated frame by
/// frame in whatever shape was negotiated. Clone shares the
/// fail switch so a test can force unavailability.
#[derive(Clone, Default)]
pub struct MockAudioSource {
    fail: std::sync::Arc<std::sync::Mutex<bool>>,
    config: Option<AudioConfig>,
    sample_pos: u64,
}

impl MockAudioSource {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_fail(&self, fail: bool) {
        *self.fail.lock_recover() = fail;
    }

    fn check(&self) -> AgentResult<()> {
        if *self.fail.lock_recover() {
            Err(AgentError::Audio("mock audio source unavailable".into()))
        } else {
            Ok(())
        }
    }
}

impl AudioSource for MockAudioSource {
    fn start(&mut self, config: AudioConfig) -> AgentResult<AudioConfig> {
        self.check()?;
        self.config = Some(config);
        self.sample_pos = 0;
        Ok(config)
    }

    fn next_pcm(&mut self) -> AgentResult<Option<Vec<u8>>> {
        self.check()?;
        let Some(config) = self.config else {
            return Ok(None);
        };
        let samples = (config.sample_rate * AUDIO_FRAME_MS / 1000) as usize;
        let mut pcm = Vec::with_capacity(config.frame_bytes());
        for i in 0..samples {
            let t = (self.sample_pos + i as u64) as f64 / config.sample_rate as f64;
            let value = (2.0 * std::f64::consts::PI * 440.0 * t).sin() * 4096.0;
            let sample = value as i16;
            for _ in 0..config.channels {
                pcm.extend_from_slice(&sample.to_le_bytes());
            }
        }
        self.sample_pos += samples as u64;
        Ok(Some(pcm))
    }

    fn stop(&mut self) {
        self.config = None;
    }
}

/// Stamp a captured PCM block into a wire frame.
pub fn stamp_frame(seq: u64, config: AudioConfig, pcm: Vec<u8>) -> AudioFrame {
    AudioFrame {
        seq,
        timestamp_ms: seq.saturating_mul(u64::from(AUDIO_FRAME_MS)),
        config,
        pcm,
    }
}

// Compiled into the Linux test build and the Windows agent. Linux
// `cargo build` does not link a WASAPI device; the allow covers that.
#[cfg_attr(not(windows), allow(dead_code))]
mod pcm {
    use qfcore_session::wire::AudioConfig;

    const WAVE_FORMAT_PCM: u16 = 0x0001;
    const WAVE_FORMAT_IEEE_FLOAT: u16 = 0x0003;
    const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;
    const MAX_MIX_CHANNELS: u16 = 32;
    const MAX_MIX_RATE: u32 = 384_000;
    const MAX_MIX_EXTRA: usize = 256;
    /// KSDATAFORMAT_SUBTYPE_PCM, little-endian GUID layout:
    /// `{00000001-0000-0010-8000-00aa00389b71}`.
    const SUBFORMAT_PCM: [u8; 16] = [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b,
        0x71,
    ];
    /// KSDATAFORMAT_SUBTYPE_IEEE_FLOAT:
    /// `{00000003-0000-0010-8000-00aa00389b71}`.
    const SUBFORMAT_IEEE_FLOAT: [u8; 16] = [
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b,
        0x71,
    ];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum SampleKind {
        Int,
        Float,
    }

    /// Device mix format that [`PcmPipeline`] can decode.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct PcmSourceFormat {
        sample_rate: u32,
        channels: u16,
        bits_per_sample: u16,
        valid_bits: u16,
        block_align: u16,
        kind: SampleKind,
    }

    impl PcmSourceFormat {
        pub(crate) const fn empty() -> Self {
            Self {
                sample_rate: 0,
                channels: 0,
                bits_per_sample: 0,
                valid_bits: 0,
                block_align: 0,
                kind: SampleKind::Int,
            }
        }

        pub(crate) const fn sample_rate(self) -> u32 {
            self.sample_rate
        }

        pub(crate) const fn block_align(self) -> u16 {
            self.block_align
        }
    }

    /// Parse a `WAVEFORMATEX` / `WAVEFORMATEXTENSIBLE` blob.
    ///
    /// Accepts PCM 16/24/32 and 32-bit float, including the
    /// extensible forms Windows uses for the mix format. Anything
    /// else is an error so the capture path can fail closed.
    pub(crate) fn parse_mix_format(bytes: &[u8]) -> Result<PcmSourceFormat, &'static str> {
        if bytes.len() < 18 {
            return Err("WASAPI mix format truncated");
        }
        let tag = u16::from_le_bytes([bytes[0], bytes[1]]);
        let channels = u16::from_le_bytes([bytes[2], bytes[3]]);
        let sample_rate = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let block_align = u16::from_le_bytes([bytes[12], bytes[13]]);
        let bits = u16::from_le_bytes([bytes[14], bytes[15]]);
        let extra_len = usize::from(u16::from_le_bytes([bytes[16], bytes[17]]));
        if extra_len > MAX_MIX_EXTRA || bytes.len() < 18 + extra_len {
            return Err("WASAPI mix format extra data is truncated or too large");
        }
        let (kind, valid_bits) = match tag {
            WAVE_FORMAT_PCM => (SampleKind::Int, bits),
            WAVE_FORMAT_IEEE_FLOAT => (SampleKind::Float, bits),
            WAVE_FORMAT_EXTENSIBLE => parse_extensible(&bytes[18..18 + extra_len], bits)?,
            _ => return Err("WASAPI mix format is not PCM or float"),
        };
        validate_format(kind, channels, sample_rate, block_align, bits, valid_bits)
    }

    fn parse_extensible(
        extra: &[u8],
        container_bits: u16,
    ) -> Result<(SampleKind, u16), &'static str> {
        if extra.len() < 22 {
            return Err("WASAPI extensible format truncated");
        }
        let mut valid = u16::from_le_bytes([extra[0], extra[1]]);
        if valid == 0 {
            valid = container_bits;
        }
        let subformat = &extra[6..22];
        let kind = if subformat == SUBFORMAT_PCM {
            SampleKind::Int
        } else if subformat == SUBFORMAT_IEEE_FLOAT {
            SampleKind::Float
        } else {
            return Err("WASAPI mix subformat is not PCM or float");
        };
        Ok((kind, valid))
    }

    fn validate_format(
        kind: SampleKind,
        channels: u16,
        sample_rate: u32,
        block_align: u16,
        bits: u16,
        valid_bits: u16,
    ) -> Result<PcmSourceFormat, &'static str> {
        if channels == 0 || channels > MAX_MIX_CHANNELS {
            return Err("WASAPI mix channel count is unsupported");
        }
        if sample_rate == 0 || sample_rate > MAX_MIX_RATE {
            return Err("WASAPI mix sample rate is unsupported");
        }
        if bits == 0 || !bits.is_multiple_of(8) || bits > 32 {
            return Err("WASAPI sample container is unsupported");
        }
        if valid_bits == 0 || valid_bits > bits {
            return Err("WASAPI valid bit count is unsupported");
        }
        match kind {
            SampleKind::Float => {
                if bits != 32 || valid_bits != 32 {
                    return Err("WASAPI float mix format is not 32-bit");
                }
            }
            SampleKind::Int => {
                if !matches!(bits, 16 | 24 | 32) {
                    return Err("WASAPI integer mix format is not 16, 24, or 32-bit");
                }
            }
        }
        let width = bits / 8;
        let expected = width
            .checked_mul(channels)
            .ok_or("WASAPI mix format block align overflow")?;
        if block_align != expected {
            return Err("WASAPI mix block align does not match the sample container");
        }
        Ok(PcmSourceFormat {
            sample_rate,
            channels,
            bits_per_sample: bits,
            valid_bits,
            block_align,
            kind,
        })
    }

    #[allow(clippy::cast_precision_loss)]
    fn int_to_unit(raw: i32, container_bits: u16, valid_bits: u16) -> f32 {
        let shift = u32::from(container_bits.saturating_sub(valid_bits));
        if shift >= 32 || valid_bits == 0 || valid_bits > 32 {
            return 0.0;
        }
        let aligned = raw >> shift;
        let scale = (1u32 << (u32::from(valid_bits) - 1)) as f32;
        (aligned as f32 / scale).clamp(-1.0, 1.0)
    }

    fn sign_extend_24(bytes: &[u8; 3]) -> i32 {
        let mut raw =
            i32::from(bytes[0]) | (i32::from(bytes[1]) << 8) | (i32::from(bytes[2]) << 16);
        if raw & 0x0080_0000 != 0 {
            raw |= !0x00FF_FFFF;
        }
        raw
    }

    fn read_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], &'static str> {
        let slice = bytes.get(..N).ok_or("WASAPI frame truncated")?;
        slice.try_into().map_err(|_| "WASAPI frame truncated")
    }

    fn decode_sample(fmt: &PcmSourceFormat, bytes: &[u8]) -> Result<f32, &'static str> {
        match fmt.kind {
            SampleKind::Float => {
                let raw = f32::from_le_bytes(read_array::<4>(bytes)?);
                Ok(if raw.is_finite() {
                    raw.clamp(-1.0, 1.0)
                } else {
                    0.0
                })
            }
            SampleKind::Int => {
                let raw = match fmt.bits_per_sample {
                    16 => i32::from(i16::from_le_bytes(read_array::<2>(bytes)?)),
                    24 => sign_extend_24(&read_array::<3>(bytes)?),
                    32 => i32::from_le_bytes(read_array::<4>(bytes)?),
                    _ => return Err("WASAPI integer mix format is not 16, 24, or 32-bit"),
                };
                Ok(int_to_unit(raw, fmt.bits_per_sample, fmt.valid_bits))
            }
        }
    }

    fn decode_frame(
        fmt: &PcmSourceFormat,
        frame: &[u8],
        out: &mut [f32],
    ) -> Result<(), &'static str> {
        let width = usize::from(fmt.bits_per_sample / 8);
        for (index, sample) in out.iter_mut().enumerate() {
            let start = index * width;
            let end = start + width;
            let bytes = frame.get(start..end).ok_or("WASAPI frame truncated")?;
            *sample = decode_sample(fmt, bytes)?;
        }
        Ok(())
    }

    /// Downmix to the negotiated channel count.
    ///
    /// Mono is the average of every source channel. Stereo duplicates
    /// mono, and otherwise keeps the first two channels (front left /
    /// front right in the usual `WAVEFORMATEXTENSIBLE` order).
    fn mix_into(src: &[f32], dst_channels: usize, out: &mut Vec<f32>) {
        if dst_channels == 1 {
            let mut sum = 0.0f32;
            for sample in src {
                sum += *sample;
            }
            let denom = u16::try_from(src.len()).unwrap_or(1).max(1);
            out.push(sum / f32::from(denom));
            return;
        }
        if src.len() <= 1 {
            let mono = src.first().copied().unwrap_or(0.0);
            out.push(mono);
            out.push(mono);
            return;
        }
        out.push(src[0]);
        out.push(src[1]);
    }

    fn usize_to_f64(value: usize) -> f64 {
        match u32::try_from(value) {
            Ok(value) => f64::from(value),
            Err(_) => f64::from(u32::MAX),
        }
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn floor_frames(pos: f64, limit: usize) -> Result<usize, &'static str> {
        if !pos.is_finite() || pos < 0.0 || pos >= f64::from(u32::MAX) {
            return Err("audio resampler position is not finite");
        }
        Ok((pos.floor() as usize).min(limit))
    }

    #[allow(clippy::cast_possible_truncation)]
    fn fraction(pos: f64, index: usize) -> f32 {
        (pos - usize_to_f64(index)) as f32
    }

    struct LinearResampler {
        channels: usize,
        step: f64,
        pos: f64,
        pending: Vec<f32>,
    }

    impl LinearResampler {
        fn new(channels: usize, src_rate: u32, dst_rate: u32) -> Result<Self, &'static str> {
            if channels == 0 || src_rate == 0 || dst_rate == 0 {
                return Err("audio resampler rates must be non-zero");
            }
            Ok(Self {
                channels,
                step: f64::from(src_rate) / f64::from(dst_rate),
                pos: 0.0,
                pending: Vec::new(),
            })
        }

        fn reset(&mut self) {
            self.pos = 0.0;
            self.pending.clear();
        }

        fn push(&mut self, input: &[f32]) -> Result<Vec<f32>, &'static str> {
            let channels = self.channels;
            if channels == 0 || self.step <= 0.0 {
                return Err("audio resampler is not configured");
            }
            let usable = input.len() - (input.len() % channels);
            self.pending.extend_from_slice(&input[..usable]);
            let mut out = Vec::new();
            let max_frames = (usable / channels).saturating_mul(64).saturating_add(8);
            loop {
                let available = self.pending.len() / channels;
                if self.pos + 1.0 >= usize_to_f64(available) {
                    break;
                }
                let index = floor_frames(self.pos, available)?;
                if index + 1 >= available {
                    break;
                }
                let frac = fraction(self.pos, index);
                if !frac.is_finite() {
                    return Err("audio resampler fraction is not finite");
                }
                let base = index * channels;
                for channel in 0..channels {
                    let left = self.pending[base + channel];
                    let right = self.pending[base + channels + channel];
                    out.push(left + (right - left) * frac);
                }
                if out.len() / channels > max_frames {
                    return Err("audio resampler output exceeded its input");
                }
                self.pos += self.step;
                if !self.pos.is_finite() {
                    return Err("audio resampler position is not finite");
                }
            }
            let available = self.pending.len() / channels;
            let drop = floor_frames(self.pos, available)?;
            if drop > 0 {
                self.pending.drain(..drop * channels);
                self.pos -= usize_to_f64(drop);
                if self.pos < 0.0 {
                    self.pos = 0.0;
                }
            }
            Ok(out)
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn float_to_i16(sample: f32) -> i16 {
        if !sample.is_finite() {
            return 0;
        }
        let sample = sample.clamp(-1.0, 1.0);
        let scaled = if sample >= 0.0 {
            sample * 32767.0
        } else {
            sample * 32768.0
        };
        let rounded = scaled.round();
        if rounded >= f32::from(i16::MAX) {
            i16::MAX
        } else if rounded <= f32::from(i16::MIN) {
            i16::MIN
        } else {
            rounded as i16
        }
    }

    /// Converts device packets into negotiated PCM s16le.
    ///
    /// Equal-rate 16-bit integer audio with the same channel count is
    /// copied. Every other supported mix format is decoded to float,
    /// mixed, and (when the rate differs) linearly resampled. A silent
    /// WASAPI packet becomes zeros. A discontinuity drops a partial
    /// output frame instead of interpolating across the gap. This type
    /// does not invent a tone.
    pub(crate) struct PcmPipeline {
        source: PcmSourceFormat,
        target_channels: u8,
        frame_bytes: usize,
        resampler: Option<LinearResampler>,
        pending: Vec<u8>,
    }

    impl PcmPipeline {
        pub(crate) fn new(
            source: PcmSourceFormat,
            target: AudioConfig,
        ) -> Result<Self, &'static str> {
            if source.sample_rate == 0 || source.channels == 0 || source.block_align == 0 {
                return Err("WASAPI mix format is incomplete");
            }
            if target.sample_rate == 0 || target.channels == 0 || target.frame_bytes() == 0 {
                return Err("audio target shape is empty");
            }
            let resampler = if source.sample_rate == target.sample_rate {
                None
            } else {
                Some(LinearResampler::new(
                    usize::from(target.channels),
                    source.sample_rate,
                    target.sample_rate,
                )?)
            };
            Ok(Self {
                source,
                target_channels: target.channels,
                frame_bytes: target.frame_bytes(),
                resampler,
                pending: Vec::new(),
            })
        }

        pub(crate) fn push(
            &mut self,
            packet: &[u8],
            frames: usize,
            silent: bool,
            discontinuity: bool,
        ) -> Result<(), &'static str> {
            let max_frames = usize::try_from(self.source.sample_rate).unwrap_or(usize::MAX);
            if frames > max_frames {
                return Err("WASAPI packet exceeds one second");
            }
            if discontinuity {
                self.drop_partial_frame();
                if let Some(resampler) = &mut self.resampler {
                    resampler.reset();
                }
            }
            if frames == 0 {
                return Ok(());
            }
            if silent {
                return self.push_silence(frames);
            }
            let block = usize::from(self.source.block_align);
            let need = frames
                .checked_mul(block)
                .ok_or("WASAPI packet size overflow")?;
            if packet.len() < need {
                return Err("WASAPI packet shorter than its frame count");
            }
            let packet = &packet[..need];
            if self.identical_s16() {
                self.pending.extend_from_slice(packet);
                return Ok(());
            }
            let mixed = self.mix_packet(packet, frames)?;
            self.emit_f32(&mixed)
        }

        pub(crate) fn pop_frame(&mut self) -> Option<Vec<u8>> {
            if self.pending.len() < self.frame_bytes {
                return None;
            }
            Some(self.pending.drain(..self.frame_bytes).collect())
        }

        fn identical_s16(&self) -> bool {
            self.resampler.is_none()
                && self.source.kind == SampleKind::Int
                && self.source.bits_per_sample == 16
                && self.source.valid_bits == 16
                && self.source.channels == u16::from(self.target_channels)
        }

        fn drop_partial_frame(&mut self) {
            if self.frame_bytes == 0 {
                self.pending.clear();
                return;
            }
            let keep = self.pending.len() - (self.pending.len() % self.frame_bytes);
            self.pending.truncate(keep);
        }

        fn push_silence(&mut self, frames: usize) -> Result<(), &'static str> {
            let dst = usize::from(self.target_channels);
            if self.resampler.is_none() {
                let samples = frames
                    .checked_mul(dst)
                    .ok_or("WASAPI packet size overflow")?;
                let bytes = samples
                    .checked_mul(2)
                    .ok_or("WASAPI packet size overflow")?;
                self.pending.resize(self.pending.len() + bytes, 0);
                return Ok(());
            }
            let zeros = vec![0.0f32; frames.saturating_mul(dst)];
            self.emit_f32(&zeros)
        }

        fn mix_packet(&self, packet: &[u8], frames: usize) -> Result<Vec<f32>, &'static str> {
            let src_channels = usize::from(self.source.channels);
            let dst_channels = usize::from(self.target_channels);
            let block = usize::from(self.source.block_align);
            let mut decoded = vec![0.0f32; src_channels];
            let mut mixed = Vec::with_capacity(frames.saturating_mul(dst_channels));
            for frame in packet.chunks_exact(block).take(frames) {
                decode_frame(&self.source, frame, &mut decoded)?;
                mix_into(&decoded, dst_channels, &mut mixed);
            }
            Ok(mixed)
        }

        fn emit_f32(&mut self, samples: &[f32]) -> Result<(), &'static str> {
            if let Some(resampler) = &mut self.resampler {
                for sample in resampler.push(samples)? {
                    self.append_sample(sample);
                }
            } else {
                for sample in samples {
                    self.append_sample(*sample);
                }
            }
            Ok(())
        }

        fn append_sample(&mut self, sample: f32) {
            self.pending
                .extend_from_slice(&float_to_i16(sample).to_le_bytes());
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{parse_mix_format, PcmPipeline, PcmSourceFormat, SampleKind};
        use crate::audio::AudioSource;
        use qfcore_session::wire::{audio_format, AudioConfig};

        fn target(rate: u32, channels: u8) -> AudioConfig {
            AudioConfig {
                format: audio_format::PCM_S16LE,
                sample_rate: rate,
                channels,
            }
        }

        fn wave(tag: u16, channels: u16, rate: u32, bits: u16, extra: &[u8]) -> Vec<u8> {
            let block = (bits / 8) * channels;
            let avg = rate * u32::from(block);
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&tag.to_le_bytes());
            bytes.extend_from_slice(&channels.to_le_bytes());
            bytes.extend_from_slice(&rate.to_le_bytes());
            bytes.extend_from_slice(&avg.to_le_bytes());
            bytes.extend_from_slice(&block.to_le_bytes());
            bytes.extend_from_slice(&bits.to_le_bytes());
            let extra_len = u16::try_from(extra.len()).expect("extra fits");
            bytes.extend_from_slice(&extra_len.to_le_bytes());
            bytes.extend_from_slice(extra);
            bytes
        }

        fn pcm16(channels: u16, rate: u32) -> PcmSourceFormat {
            parse_mix_format(&wave(0x0001, channels, rate, 16, &[])).expect("pcm16")
        }

        fn f32_format(channels: u16, rate: u32) -> PcmSourceFormat {
            parse_mix_format(&wave(0x0003, channels, rate, 32, &[])).expect("f32")
        }

        fn s16_bytes(samples: &[i16]) -> Vec<u8> {
            let mut out = Vec::with_capacity(samples.len() * 2);
            for sample in samples {
                out.extend_from_slice(&sample.to_le_bytes());
            }
            out
        }

        fn as_i16(bytes: &[u8]) -> Vec<i16> {
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|chunk| i16::from_le_bytes(*chunk))
                .collect()
        }

        fn f32_bytes(samples: &[f32]) -> Vec<u8> {
            let mut out = Vec::with_capacity(samples.len() * 4);
            for sample in samples {
                out.extend_from_slice(&sample.to_le_bytes());
            }
            out
        }

        #[test]
        fn s16_identity_is_byte_exact_and_frames_at_20ms() {
            let mut pipeline = PcmPipeline::new(pcm16(2, 48_000), target(48_000, 2)).unwrap();
            let mut pattern = vec![0u8; 3840];
            pattern[0] = 0x34;
            pattern[1] = 0x12;
            pattern[3838] = 0x00;
            pattern[3839] = 0x80;
            assert!(pipeline.pop_frame().is_none());
            pipeline.push(&pattern[..1000], 250, false, false).unwrap();
            assert!(pipeline.pop_frame().is_none());
            pipeline.push(&pattern[1000..], 710, false, false).unwrap();
            assert_eq!(pipeline.pop_frame().unwrap(), pattern);
            assert!(pipeline.pop_frame().is_none());
        }

        #[test]
        fn float_extremes_map_to_i16_limits_and_non_finite_is_zero() {
            let mut pipeline = PcmPipeline::new(f32_format(2, 48_000), target(48_000, 2)).unwrap();
            pipeline
                .push(
                    &f32_bytes(&[1.0, -1.0, 2.0, -2.0, f32::NAN, f32::INFINITY]),
                    3,
                    false,
                    false,
                )
                .unwrap();
            assert_eq!(
                as_i16(&pipeline.pending),
                vec![i16::MAX, i16::MIN, i16::MAX, i16::MIN, 0, 0]
            );
        }

        #[test]
        fn channel_mix_down_and_up() {
            let mut mono = PcmPipeline::new(pcm16(2, 48_000), target(48_000, 1)).unwrap();
            mono.push(&s16_bytes(&[1000, 3000]), 1, false, false)
                .unwrap();
            assert_eq!(as_i16(&mono.pending), vec![2000]);

            let mut stereo = PcmPipeline::new(pcm16(1, 48_000), target(48_000, 2)).unwrap();
            stereo.push(&s16_bytes(&[1000]), 1, false, false).unwrap();
            assert_eq!(as_i16(&stereo.pending), vec![1000, 1000]);

            let six = parse_mix_format(&wave(0x0001, 6, 48_000, 16, &[])).unwrap();
            let mut keep_front = PcmPipeline::new(six, target(48_000, 2)).unwrap();
            keep_front
                .push(
                    &s16_bytes(&[1000, 2000, 30000, 30000, 30000, 30000]),
                    1,
                    false,
                    false,
                )
                .unwrap();
            assert_eq!(as_i16(&keep_front.pending), vec![1000, 2000]);
        }

        #[test]
        fn left_aligned_24_in_32_round_trips_half_scale() {
            let mut extra = vec![];
            extra.extend_from_slice(&24u16.to_le_bytes());
            extra.extend_from_slice(&4u32.to_le_bytes());
            extra.extend_from_slice(&[
                0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38,
                0x9b, 0x71,
            ]);
            let fmt = parse_mix_format(&wave(0xFFFE, 1, 48_000, 32, &extra)).unwrap();
            assert_eq!(fmt.kind, SampleKind::Int);
            assert_eq!(fmt.valid_bits, 24);
            let mut pipeline = PcmPipeline::new(fmt, target(48_000, 1)).unwrap();
            // 0.5 and -0.5 as 24-bit values left-aligned in 32-bit words.
            let packet = [0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0xC0];
            pipeline.push(&packet, 2, false, false).unwrap();
            assert_eq!(as_i16(&pipeline.pending), vec![16_384, -16_384]);
        }

        #[test]
        fn integer_decimation_keeps_every_third_sample() {
            let mut pipeline = PcmPipeline::new(pcm16(1, 48_000), target(16_000, 1)).unwrap();
            let samples: Vec<i16> = (0..48_000)
                .map(|i| i16::try_from(i % 100).expect("sample"))
                .collect();
            pipeline
                .push(&s16_bytes(&samples), samples.len(), false, false)
                .unwrap();
            let out = as_i16(&pipeline.pending);
            assert_eq!(out.len(), 16_000);
            assert_eq!(out[0], 0);
            assert_eq!(out[1], 3);
            assert_eq!(out[15_999], 97);
        }

        #[test]
        fn linear_resample_blends_adjacent_samples() {
            let mut pipeline = PcmPipeline::new(f32_format(1, 44_100), target(48_000, 1)).unwrap();
            pipeline
                .push(&f32_bytes(&[0.0, 1.0]), 2, false, false)
                .unwrap();
            assert_eq!(as_i16(&pipeline.pending), vec![0, 30_105]);
        }

        #[test]
        fn one_second_of_44100_to_48000_has_the_linear_length() {
            let mut pipeline = PcmPipeline::new(pcm16(1, 44_100), target(48_000, 1)).unwrap();
            pipeline
                .push(&vec![0u8; 44_100 * 2], 44_100, true, false)
                .unwrap();
            assert_eq!(pipeline.pending.len(), 47_999 * 2);
            assert!(pipeline.pending.iter().all(|byte| *byte == 0));
        }

        #[test]
        fn device_silence_is_not_the_mock_sine() {
            let mut mock = crate::MockAudioSource::new();
            let shape = target(48_000, 2);
            mock.start(shape).unwrap();
            let sine = mock.next_pcm().unwrap().unwrap();
            let mut pipeline = PcmPipeline::new(f32_format(2, 48_000), shape).unwrap();
            pipeline.push(&[], 960, true, false).unwrap();
            let frame = pipeline.pop_frame().unwrap();
            assert_eq!(frame.len(), 3840);
            assert!(frame.iter().all(|byte| *byte == 0));
            assert_ne!(frame, sine);
            assert!(pipeline.pop_frame().is_none());
        }

        #[test]
        fn discontinuity_drops_a_partial_frame() {
            let mut pipeline = PcmPipeline::new(pcm16(2, 48_000), target(48_000, 2)).unwrap();
            pipeline.push(&vec![0xFF; 400], 100, false, false).unwrap();
            assert!(pipeline.pop_frame().is_none());
            pipeline.push(&vec![0u8; 3840], 960, false, true).unwrap();
            let frame = pipeline.pop_frame().unwrap();
            assert!(frame.iter().all(|byte| *byte == 0));
            assert!(pipeline.pop_frame().is_none());
        }

        #[test]
        fn short_packet_and_bad_mix_formats_fail() {
            let mut pipeline = PcmPipeline::new(pcm16(2, 48_000), target(48_000, 2)).unwrap();
            assert!(pipeline.push(&[0, 1], 2, false, false).is_err());
            assert!(parse_mix_format(&[0, 1]).is_err());
            assert!(PcmPipeline::new(PcmSourceFormat::empty(), target(48_000, 2)).is_err());
            assert!(parse_mix_format(&wave(0x0001, 2, 48_000, 8, &[])).is_err());
            let mut misaligned = wave(0x0001, 2, 48_000, 16, &[]);
            misaligned[12] = 3;
            assert!(parse_mix_format(&misaligned).is_err());
            let mut extra = vec![0u8; 22];
            extra[6] = 0x99;
            assert!(parse_mix_format(&wave(0xFFFE, 2, 48_000, 32, &extra)).is_err());
            assert!(parse_mix_format(&wave(0x0003, 2, 48_000, 16, &[])).is_err());
            assert!(PcmPipeline::new(pcm16(1, 48_000), target(0, 1)).is_err());
        }
    }
}

#[cfg_attr(not(windows), allow(dead_code, unused_imports))]
pub(crate) use pcm::{parse_mix_format, PcmPipeline, PcmSourceFormat};

#[cfg(test)]
mod tests {
    use super::*;
    use qfcore_session::wire::audio_format;

    fn cfg() -> AudioConfig {
        AudioConfig {
            format: audio_format::PCM_S16LE,
            sample_rate: 48_000,
            channels: 2,
        }
    }

    #[test]
    fn mock_frames_are_20ms_and_deterministic() {
        let mut src = MockAudioSource::new();
        assert_eq!(src.next_pcm().unwrap(), None);
        src.start(cfg()).unwrap();
        let a = src.next_pcm().unwrap().unwrap();
        assert_eq!(a.len(), 3840);
        let b = src.next_pcm().unwrap().unwrap();
        assert_ne!(a, b);
        src.stop();
        assert_eq!(src.next_pcm().unwrap(), None);
        // Restart reproduces the identical first frame.
        src.start(cfg()).unwrap();
        assert_eq!(src.next_pcm().unwrap().unwrap(), a);
    }

    #[test]
    fn mock_fail_is_audio_unavailable() {
        let mut src = MockAudioSource::new();
        src.set_fail(true);
        assert_eq!(src.start(cfg()).unwrap_err().reason(), "AUDIO_UNAVAILABLE");
    }
}

//! Audio receive path (P1-07): bounded jitter buffer for the
//! 20 ms PCM frame stream arriving on the desktop (media)
//! channel.
//!
//! Policy: frames are played in `seq` order; out-of-order
//! arrivals within the buffer window are reordered; duplicates
//! and late frames (seq already played past) are dropped; a
//! full buffer drops the oldest frame (bounded memory, live
//! audio prefers freshness over completeness); a gap is skipped
//! — never fabricated silence presented as received audio —
//! once the buffer holds later frames and the caller asks for
//! the next frame with `pop_skip_gap`, or when overflow forces
//! the oldest out. Every drop/gap is counted, never silent.

use std::collections::BTreeMap;

use qfcore_session::wire::AudioFrame;

/// Default capacity: 25 frames = 500 ms of audio.
pub const JITTER_CAPACITY_FRAMES: usize = qfcore_protocol::budget::AUDIO_JITTER_CAPACITY_FRAMES;
/// Hard ceiling on a configured jitter capacity (C2-3): larger
/// requests are clamped, never honoured, so a hostile or buggy
/// caller cannot size this buffer without bound.
pub const JITTER_MAX_CAPACITY_FRAMES: usize =
    qfcore_protocol::budget::AUDIO_JITTER_MAX_CAPACITY_FRAMES;
/// Hard ceiling on PCM retained by [`MemorySink`] (C2-3).
pub const MEMORY_SINK_MAX_BYTES: usize = qfcore_protocol::budget::AUDIO_MEMORY_SINK_MAX_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    Buffered,
    /// Seq already played or already buffered.
    DuplicateOrLate,
    /// Buffer full: oldest frame dropped to make room.
    DroppedOldest,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct JitterStats {
    pub received: u64,
    pub played: u64,
    pub duplicate_or_late: u64,
    pub dropped_oldest: u64,
    pub gap_frames_skipped: u64,
}

pub struct JitterBuffer {
    capacity: usize,
    frames: BTreeMap<u64, AudioFrame>,
    next_seq: Option<u64>,
    stats: JitterStats,
}

impl JitterBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            // C2-3: clamp into [1, JITTER_MAX_CAPACITY_FRAMES];
            // the effective capacity is observable via
            // `capacity()` so a clamped request is not silent.
            capacity: capacity.clamp(1, JITTER_MAX_CAPACITY_FRAMES),
            frames: BTreeMap::new(),
            next_seq: None,
            stats: JitterStats::default(),
        }
    }

    pub fn stats(&self) -> JitterStats {
        self.stats
    }

    /// Effective capacity after the C2-3 clamp.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.frames.len()
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Reset for a new stream (seq restarts at 0 per start).
    pub fn reset(&mut self) {
        self.frames.clear();
        self.next_seq = None;
    }

    pub fn push(&mut self, frame: AudioFrame) -> PushOutcome {
        self.stats.received = self.stats.received.saturating_add(1);
        if let Some(next) = self.next_seq {
            if frame.seq < next {
                self.stats.duplicate_or_late = self.stats.duplicate_or_late.saturating_add(1);
                return PushOutcome::DuplicateOrLate;
            }
        }
        if self.frames.contains_key(&frame.seq) {
            self.stats.duplicate_or_late = self.stats.duplicate_or_late.saturating_add(1);
            return PushOutcome::DuplicateOrLate;
        }
        let mut outcome = PushOutcome::Buffered;
        if self.frames.len() >= self.capacity {
            // Drop oldest (smallest seq); if that was the next
            // expected, the gap is accounted when playback
            // resumes past it.
            if let Some((&oldest, _)) = self.frames.iter().next() {
                self.frames.remove(&oldest);
                self.stats.dropped_oldest = self.stats.dropped_oldest.saturating_add(1);
                outcome = PushOutcome::DroppedOldest;
            }
        }
        self.frames.insert(frame.seq, frame);
        outcome
    }

    /// Next frame in seq order if the expected one is buffered.
    /// The first frame of a stream establishes the seq baseline
    /// (joining mid-stream is not a gap).
    pub fn pop(&mut self) -> Option<AudioFrame> {
        let next = match self.next_seq {
            Some(next) => next,
            None => *self.frames.keys().next()?,
        };
        let frame = self.frames.remove(&next)?;
        // u64::MAX has no successor; saturate so every later
        // frame is duplicate/late instead of wrapping to 0.
        self.next_seq = Some(next.saturating_add(1));
        self.stats.played = self.stats.played.saturating_add(1);
        Some(frame)
    }

    /// Like `pop`, but if the expected seq is missing while
    /// later frames are buffered, skip the gap (counted) and
    /// play the oldest buffered frame. Live audio must not
    /// stall forever on one lost 20 ms frame.
    pub fn pop_skip_gap(&mut self) -> Option<AudioFrame> {
        if let Some(frame) = self.pop() {
            return Some(frame);
        }
        let (&oldest, _) = self.frames.iter().next()?;
        if let Some(next) = self.next_seq {
            if oldest > next {
                self.stats.gap_frames_skipped =
                    self.stats.gap_frames_skipped.saturating_add(oldest - next);
            }
        }
        self.next_seq = Some(oldest);
        self.pop()
    }
}

impl Default for JitterBuffer {
    fn default() -> Self {
        Self::new(JITTER_CAPACITY_FRAMES)
    }
}

/// Playback failed. The sink did not accept the PCM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaybackError(pub String);

impl std::fmt::Display for PlaybackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "audio playback: {}", self.0)
    }
}

impl std::error::Error for PlaybackError {}

/// Where decoded PCM goes. A real device sink (not WASAPI — that
/// capture/render backend is a separate track) implements this.
/// Underrun is counted and is not written as if it were received audio.
pub trait PcmSink {
    fn write_pcm(&mut self, pcm: &[u8]) -> Result<(), PlaybackError>;
    fn underrun(&mut self, missing_bytes: usize);
}

/// In-memory sink used to check the playback clock. Not a speaker.
/// Retention is capped at [`MEMORY_SINK_MAX_BYTES`] (C2-3): a
/// write that would exceed the cap is refused whole (never
/// partially stored, never grown past the cap) and counted in
/// `refused_bytes`, so long playback cannot grow this without
/// bound.
#[derive(Debug, Default, Clone)]
pub struct MemorySink {
    pub pcm: Vec<u8>,
    pub underruns: u64,
    pub underrun_bytes: u64,
    pub refused_bytes: u64,
}

impl PcmSink for MemorySink {
    fn write_pcm(&mut self, pcm: &[u8]) -> Result<(), PlaybackError> {
        if self.pcm.len().saturating_add(pcm.len()) > MEMORY_SINK_MAX_BYTES {
            self.refused_bytes = self.refused_bytes.saturating_add(pcm.len() as u64);
            return Err(PlaybackError(format!(
                "memory sink cap {MEMORY_SINK_MAX_BYTES} bytes would be exceeded                  ({} retained + {} offered); write refused",
                self.pcm.len(),
                pcm.len()
            )));
        }
        self.pcm.extend_from_slice(pcm);
        Ok(())
    }

    fn underrun(&mut self, missing_bytes: usize) {
        self.underruns = self.underruns.saturating_add(1);
        self.underrun_bytes = self.underrun_bytes.saturating_add(missing_bytes as u64);
    }
}

/// Plays the jitter buffer one 20 ms frame per tick, in seq order,
/// skipping gaps the buffer has already given up on. A tick with
/// nothing ready is an underrun: silence is not invented and then
/// labeled as a received frame.
pub struct PlaybackEndpoint<S: PcmSink> {
    jitter: JitterBuffer,
    sink: S,
    frame_bytes: Option<usize>,
    underruns: u64,
    played_frames: u64,
}

impl<S: PcmSink> PlaybackEndpoint<S> {
    pub fn new(sink: S, capacity: usize) -> Self {
        Self {
            jitter: JitterBuffer::new(capacity),
            sink,
            frame_bytes: None,
            underruns: 0,
            played_frames: 0,
        }
    }

    pub fn underruns(&self) -> u64 {
        self.underruns
    }

    pub fn played_frames(&self) -> u64 {
        self.played_frames
    }

    pub fn sink(&self) -> &S {
        &self.sink
    }

    pub fn push(&mut self, frame: AudioFrame) -> PushOutcome {
        self.jitter.push(frame)
    }

    /// Play the next frame, or record an underrun.
    /// `Ok(true)` means one received frame was written.
    pub fn tick(&mut self) -> Result<bool, PlaybackError> {
        if let Some(frame) = self.jitter.pop_skip_gap() {
            let expected = frame.config.frame_bytes();
            if frame.pcm.len() != expected {
                return Err(PlaybackError(format!(
                    "frame {} is {} bytes, {} expected",
                    frame.seq,
                    frame.pcm.len(),
                    expected
                )));
            }
            self.sink.write_pcm(&frame.pcm)?;
            self.frame_bytes = Some(expected);
            self.played_frames = self.played_frames.saturating_add(1);
            return Ok(true);
        }
        self.underruns = self.underruns.saturating_add(1);
        self.sink.underrun(self.frame_bytes.unwrap_or(0));
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qfcore_session::wire::{audio_format, AudioConfig};

    fn frame(seq: u64) -> AudioFrame {
        AudioFrame {
            seq,
            timestamp_ms: seq * 20,
            config: AudioConfig {
                format: audio_format::PCM_S16LE,
                sample_rate: 48_000,
                channels: 2,
            },
            pcm: vec![seq as u8; 4],
        }
    }

    #[test]
    fn reorders_and_drops_duplicates_and_late() {
        let mut jb = JitterBuffer::new(4);
        assert_eq!(jb.push(frame(1)), PushOutcome::Buffered);
        assert_eq!(jb.push(frame(0)), PushOutcome::Buffered);
        assert_eq!(jb.push(frame(0)), PushOutcome::DuplicateOrLate);
        assert_eq!(jb.pop().unwrap().seq, 0);
        assert_eq!(jb.pop().unwrap().seq, 1);
        assert_eq!(jb.push(frame(1)), PushOutcome::DuplicateOrLate);
        assert_eq!(jb.stats().duplicate_or_late, 2);
    }

    #[test]
    fn overflow_drops_oldest_and_gap_is_counted() {
        let mut jb = JitterBuffer::new(2);
        jb.push(frame(0));
        jb.push(frame(1));
        assert_eq!(jb.push(frame(2)), PushOutcome::DroppedOldest);
        // Baseline joins at oldest buffered (1): not a gap.
        assert_eq!(jb.pop().unwrap().seq, 1);
        assert_eq!(jb.pop().unwrap().seq, 2);
        // Lose seq 3, buffer 4: pop stalls, pop_skip_gap skips.
        jb.push(frame(4));
        assert!(jb.pop().is_none());
        assert_eq!(jb.pop_skip_gap().unwrap().seq, 4);
        assert_eq!(jb.stats().gap_frames_skipped, 1);
        assert_eq!(jb.stats().dropped_oldest, 1);
    }

    #[test]
    fn jitter_capacity_is_clamped_and_counters_saturate_c2_3() {
        assert_eq!(JitterBuffer::new(0).capacity(), 1);
        assert_eq!(JitterBuffer::new(4).capacity(), 4);
        assert_eq!(
            JitterBuffer::new(usize::MAX).capacity(),
            JITTER_MAX_CAPACITY_FRAMES
        );
        // Gap counter saturates instead of wrapping/panicking:
        // play seq 0, then jump to u64::MAX.
        let mut jb = JitterBuffer::new(4);
        jb.push(frame(0));
        assert_eq!(jb.pop().unwrap().seq, 0);
        let mut last = frame(0);
        last.seq = u64::MAX; // frame() would overflow timestamp_ms
        jb.push(last);
        assert_eq!(jb.pop_skip_gap().unwrap().seq, u64::MAX);
        assert_eq!(jb.stats().gap_frames_skipped, u64::MAX - 1);
        // Late frames after MAX saturate next_seq, counted not wrapped.
        assert_eq!(jb.push(frame(0)), PushOutcome::DuplicateOrLate);
    }

    #[test]
    fn memory_sink_refuses_past_cap_c2_3() {
        let mut sink = MemorySink::default();
        // One write larger than the whole cap is refused whole.
        let oversize = vec![0u8; MEMORY_SINK_MAX_BYTES + 1];
        assert!(sink.write_pcm(&oversize).is_err());
        assert!(sink.pcm.is_empty());
        assert_eq!(sink.refused_bytes, (MEMORY_SINK_MAX_BYTES + 1) as u64);
        // Fill exactly to the cap, then one more byte is refused
        // and the retained PCM is untouched.
        sink.write_pcm(&vec![7u8; MEMORY_SINK_MAX_BYTES]).unwrap();
        assert_eq!(sink.pcm.len(), MEMORY_SINK_MAX_BYTES);
        assert!(sink.write_pcm(&[1]).is_err());
        assert_eq!(sink.pcm.len(), MEMORY_SINK_MAX_BYTES);
        assert_eq!(sink.refused_bytes, (MEMORY_SINK_MAX_BYTES + 2) as u64);
    }

    #[test]
    fn playback_writes_received_pcm_and_counts_underrun() {
        fn full(seq: u64) -> AudioFrame {
            let config = AudioConfig {
                format: audio_format::PCM_S16LE,
                sample_rate: 48_000,
                channels: 2,
            };
            AudioFrame {
                seq,
                timestamp_ms: seq * 20,
                pcm: vec![seq as u8; config.frame_bytes()],
                config,
            }
        }
        let mut play = PlaybackEndpoint::new(MemorySink::default(), 8);
        assert!(!play.tick().unwrap());
        assert_eq!(play.underruns(), 1);
        play.push(full(1));
        play.push(full(0));
        assert!(play.tick().unwrap());
        assert!(play.tick().unwrap());
        let mut expected = full(0).pcm;
        expected.extend(full(1).pcm);
        assert_eq!(play.sink().pcm, expected);
        assert!(!play.tick().unwrap());
        assert_eq!(play.played_frames(), 2);
        assert_eq!(play.sink().underruns, 2);
        let mut short = full(2);
        short.pcm.clear();
        play.push(short);
        assert!(play.tick().is_err());
    }
}

/// Playback sink: the last mile between the jitter buffer and a
/// real output device. Platform sinks (WASAPI render etc.) plug
/// in here; until one is wired the shipped sinks are explicit
/// (null / WAV file), never a silent pretend-play.
pub trait AudioSink {
    fn write_frame(&mut self, frame: &AudioFrame) -> Result<(), String>;
    fn frames_written(&self) -> u64;
}

/// Discards audio but counts it: explicit mute, not a stub.
#[derive(Debug, Default)]
pub struct NullSink {
    written: u64,
    bytes: u64,
}
impl AudioSink for NullSink {
    fn write_frame(&mut self, frame: &AudioFrame) -> Result<(), String> {
        self.written = self.written.saturating_add(1);
        self.bytes = self.bytes.saturating_add(frame.pcm.len() as u64);
        Ok(())
    }
    fn frames_written(&self) -> u64 {
        self.written
    }
}
impl NullSink {
    pub fn bytes_written(&self) -> u64 {
        self.bytes
    }
}

/// Writes a canonical 44-byte-header WAV (PCM s16le) so playback
/// can be verified byte-for-byte without an audio device.
pub struct WavFileSink {
    file: std::fs::File,
    written: u64,
    data_bytes: u32,
    sample_rate: u32,
    channels: u16,
}
impl WavFileSink {
    pub fn create(path: &std::path::Path, sample_rate: u32, channels: u16) -> Result<Self, String> {
        if sample_rate == 0 || channels == 0 {
            return Err("wav sink: sample_rate/channels must be non-zero".into());
        }
        let mut file = std::fs::File::create(path).map_err(|e| e.to_string())?;
        use std::io::Write;
        file.write_all(&wav_header(sample_rate, channels, 0))
            .map_err(|e| e.to_string())?;
        Ok(Self {
            file,
            written: 0,
            data_bytes: 0,
            sample_rate,
            channels,
        })
    }
    /// Patch header sizes; call before reading the file back.
    pub fn finish(mut self) -> Result<u64, String> {
        use std::io::{Seek, SeekFrom, Write};
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|e| e.to_string())?;
        self.file
            .write_all(&wav_header(
                self.sample_rate,
                self.channels,
                self.data_bytes,
            ))
            .map_err(|e| e.to_string())?;
        self.file.sync_all().map_err(|e| e.to_string())?;
        Ok(self.written)
    }
}
fn wav_header(sample_rate: u32, channels: u16, data_bytes: u32) -> [u8; 44] {
    let mut h = [0u8; 44];
    let byte_rate = sample_rate * u32::from(channels) * 2;
    h[0..4].copy_from_slice(b"RIFF");
    h[4..8].copy_from_slice(&(36 + data_bytes).to_le_bytes());
    h[8..12].copy_from_slice(b"WAVE");
    h[12..16].copy_from_slice(b"fmt ");
    h[16..20].copy_from_slice(&16u32.to_le_bytes());
    h[20..22].copy_from_slice(&1u16.to_le_bytes());
    h[22..24].copy_from_slice(&channels.to_le_bytes());
    h[24..28].copy_from_slice(&sample_rate.to_le_bytes());
    h[28..32].copy_from_slice(&byte_rate.to_le_bytes());
    h[32..34].copy_from_slice(&(channels * 2).to_le_bytes());
    h[34..36].copy_from_slice(&16u16.to_le_bytes());
    h[36..40].copy_from_slice(b"data");
    h[40..44].copy_from_slice(&data_bytes.to_le_bytes());
    h
}
impl AudioSink for WavFileSink {
    fn write_frame(&mut self, frame: &AudioFrame) -> Result<(), String> {
        if frame.config.sample_rate != self.sample_rate
            || u16::from(frame.config.channels) != self.channels
            || frame.config.format != qfcore_session::wire::audio_format::PCM_S16LE
        {
            return Err("wav sink: frame format does not match sink format".into());
        }
        if !frame.pcm.len().is_multiple_of(2) {
            return Err("wav sink: odd PCM byte count for s16le".into());
        }
        use std::io::Write;
        self.file.write_all(&frame.pcm).map_err(|e| e.to_string())?;
        self.data_bytes = self
            .data_bytes
            .checked_add(frame.pcm.len() as u32)
            .ok_or("wav sink: data exceeds WAV size limit")?;
        self.written = self.written.saturating_add(1);
        Ok(())
    }
    fn frames_written(&self) -> u64 {
        self.written
    }
}

/// Player: jitter buffer + sink + volume/mute. Volume scales
/// s16le samples (0..=100 percent); muted frames are counted,
/// never written as fake silence.
pub struct AudioPlayer<S: AudioSink> {
    buffer: JitterBuffer,
    sink: S,
    volume_percent: u8,
    muted: bool,
    muted_frames: u64,
}
impl<S: AudioSink> AudioPlayer<S> {
    pub fn new(sink: S) -> Self {
        Self {
            buffer: JitterBuffer::default(),
            sink,
            volume_percent: 100,
            muted: false,
            muted_frames: 0,
        }
    }
    pub fn set_volume_percent(&mut self, percent: u8) {
        self.volume_percent = percent.min(100);
    }
    pub fn set_muted(&mut self, muted: bool) {
        self.muted = muted;
    }
    pub fn muted_frames(&self) -> u64 {
        self.muted_frames
    }
    pub fn stats(&self) -> JitterStats {
        self.buffer.stats()
    }
    pub fn into_sink(self) -> S {
        self.sink
    }
    pub fn push(&mut self, frame: AudioFrame) -> PushOutcome {
        self.buffer.push(frame)
    }
    /// Play every currently playable frame (gap-skipping).
    /// Returns frames actually written to the sink.
    pub fn pump(&mut self) -> Result<usize, String> {
        let mut played: usize = 0;
        while let Some(mut frame) = self.buffer.pop_skip_gap() {
            if self.muted {
                self.muted_frames = self.muted_frames.saturating_add(1);
                continue;
            }
            if self.volume_percent != 100 {
                scale_s16le(&mut frame.pcm, self.volume_percent);
            }
            self.sink.write_frame(&frame)?;
            played = played.saturating_add(1);
        }
        Ok(played)
    }
}
fn scale_s16le(pcm: &mut [u8], percent: u8) {
    for pair in pcm.as_chunks_mut::<2>().0 {
        let sample = i16::from_le_bytes([pair[0], pair[1]]) as i32;
        let scaled = (sample * i32::from(percent) / 100).clamp(-32768, 32767) as i16;
        pair.copy_from_slice(&scaled.to_le_bytes());
    }
}

/// Convert interleaved s16le PCM to f32 in [-1, 1].
///
/// WASAPI shared mode often mixes in float. This is the pure
/// conversion the render sink uses; it does not open a device.
pub fn s16le_interleaved_to_f32(pcm: &[u8]) -> Result<Vec<f32>, String> {
    if !pcm.len().is_multiple_of(2) {
        return Err("s16le byte length is odd".to_owned());
    }
    let mut out = Vec::with_capacity(pcm.len() / 2);
    for pair in pcm.as_chunks::<2>().0 {
        let sample = i16::from_le_bytes([pair[0], pair[1]]);
        out.push(sample as f32 / 32768.0);
    }
    Ok(out)
}

/// Play received frames on a WASAPI render endpoint.
///
/// On a host that is not Windows this returns an error and does
/// not pretend a speaker played. A Linux unit test of that error
/// is not a Windows playback pass.
pub fn play_received_frames(frames: &[AudioFrame]) -> Result<u64, String> {
    #[cfg(windows)]
    {
        crate::wasapi_render::play(frames)
    }
    #[cfg(not(windows))]
    {
        let _ = frames;
        Err("WASAPI render sink did not open: this host has no Windows audio endpoint".to_owned())
    }
}

#[cfg(test)]
mod player_tests {
    use super::*;
    fn pcm_frame(seq: u64, sample: i16) -> AudioFrame {
        AudioFrame {
            seq,
            timestamp_ms: seq * 20,
            config: qfcore_session::wire::AudioConfig {
                format: qfcore_session::wire::audio_format::PCM_S16LE,
                sample_rate: 48_000,
                channels: 2,
            },
            pcm: sample.to_le_bytes().repeat(2),
        }
    }
    #[test]
    fn player_volume_mute_and_wav_round_trip() {
        let dir = std::env::temp_dir().join(format!("qfcore-wav-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out.wav");
        let sink = WavFileSink::create(&path, 48_000, 2).unwrap();
        let mut player = AudioPlayer::new(sink);
        player.set_volume_percent(50);
        player.push(pcm_frame(0, 1000));
        player.push(pcm_frame(2, 2000));
        assert_eq!(player.pump().unwrap(), 2);
        assert_eq!(player.stats().gap_frames_skipped, 1);
        player.set_muted(true);
        player.push(pcm_frame(3, 3000));
        assert_eq!(player.pump().unwrap(), 0);
        assert_eq!(player.muted_frames(), 1);
        assert_eq!(player.into_sink().finish().unwrap(), 2);
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[0..4], b"RIFF");
        assert_eq!(u32::from_le_bytes(bytes[40..44].try_into().unwrap()), 8);
        assert_eq!(i16::from_le_bytes(bytes[44..46].try_into().unwrap()), 500);
        assert_eq!(i16::from_le_bytes(bytes[48..50].try_into().unwrap()), 1000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn s16le_converts_to_unit_float_without_a_device() {
        let pcm = [0x00, 0x40]; // 16384
        let out = s16le_interleaved_to_f32(&pcm).expect("even length");
        assert!((out[0] - 0.5).abs() < 1e-6, "{}", out[0]);
        let neg = (-32768i16).to_le_bytes();
        let out = s16le_interleaved_to_f32(&neg).unwrap();
        assert!((out[0] + 1.0).abs() < 1e-6);
        assert!(s16le_interleaved_to_f32(&[0x01]).is_err());
    }

    #[test]
    #[cfg(not(windows))]
    fn wasapi_render_sink_does_not_pretend_to_open_off_windows() {
        let error = play_received_frames(&[]).expect_err("no speaker");
        assert!(
            error.contains("did not open"),
            "must say the sink did not open, got {error}"
        );
    }

    #[test]
    fn wav_sink_rejects_format_mismatch() {
        let dir = std::env::temp_dir().join(format!("qfcore-wav2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut sink = WavFileSink::create(&dir.join("x.wav"), 44_100, 1).unwrap();
        assert!(sink.write_frame(&pcm_frame(0, 1)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

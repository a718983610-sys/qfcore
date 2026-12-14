//! Audio source (P1-07): trait + mock; the Windows WASAPI
//! loopback implementation lives in `windows.rs`
//! (`#[cfg(windows)]`, unverified — registered TODO, currently
//! refuses explicitly as unavailable rather than faking a
//! stream). PCM s16le only, 20 ms frames; format/rate/channel
//! validation and the `audio.listen` capability gate are
//! enforced by the runner/core (`AudioConfig::validate`,
//! `ProtectedOp::AudioListen`), not by sources. A source only
//! captures device audio in the negotiated shape and reports
//! unavailability.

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
        *self.fail.lock().expect("audio lock") = fail;
    }

    fn check(&self) -> AgentResult<()> {
        if *self.fail.lock().expect("audio lock") {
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

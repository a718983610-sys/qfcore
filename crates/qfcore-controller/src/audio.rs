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
            capacity: capacity.max(1),
            frames: BTreeMap::new(),
            next_seq: None,
            stats: JitterStats::default(),
        }
    }

    pub fn stats(&self) -> JitterStats {
        self.stats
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
                self.stats.gap_frames_skipped += oldest - next;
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
#[derive(Debug, Default, Clone)]
pub struct MemorySink {
    pub pcm: Vec<u8>,
    pub underruns: u64,
    pub underrun_bytes: u64,
}

impl PcmSink for MemorySink {
    fn write_pcm(&mut self, pcm: &[u8]) -> Result<(), PlaybackError> {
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

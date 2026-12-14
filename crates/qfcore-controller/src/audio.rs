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
}

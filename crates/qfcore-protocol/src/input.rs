//! Reliable, ordered control-input sequencing (ADR-010 G-11, §二 D).
//!
//! v1 sends ALL mouse / keyboard input over the reliable, ordered
//! control channel: every input event gets a strictly consecutive
//! `input_seq` (first 1, then +1), enforced on receipt by
//! [`crate::Session::accept_input`] / [`crate::contract::check_input_seq`].
//! There is no unreliable input channel in v1, and no input kind may
//! bypass the sequencer.
//!
//! What this module models is the SENDER side of that rule:
//! * pointer moves that have not been sent yet may be merged into one
//!   delta BEFORE a sequence number is assigned (the merge consumes
//!   no sequence number, so it can never produce a gap);
//! * once a sequence number is assigned, the event is outstanding
//!   until acknowledged: dropping it silently is refused —
//!   [`InputSequencer::drop_numbered`] always returns an error and
//!   records the attempt, so a post-numbering drop is detected, never
//!   silently skipped. The receiver side detects the same fault as a
//!   `SEQUENCE_VIOLATION` gap (see the consistency tests).
//!
//! Ordering discipline: a pending (unflushed) pointer move must be
//! flushed before any non-move input is submitted, so a click or key
//! can never overtake the move it follows.
//!
//! This is a model only: no real input device, no network, no
//! transport. Sequence numbers are per session generation; a new
//! generation restarts at 1 (see [`InputSequencer::reset_for_new_generation`]).

use crate::contract::merge_pointer_moves;

/// One control-input kind that travels on the reliable channel.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum InputKind {
    /// Pointer move (coalescible before numbering).
    PointerMove,
    /// Pointer click / button event.
    PointerClick,
    /// Keyboard event.
    Key,
    /// Text input event.
    Text,
}

/// A numbered input event, ready to send on the reliable channel.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct NumberedInput {
    /// The input kind.
    pub kind: InputKind,
    /// Strictly consecutive sequence number (first 1, then +1).
    pub input_seq: u64,
    /// For `PointerMove`: the merged (dx, dy) delta. Otherwise (0, 0).
    pub move_delta: (i32, i32),
}

/// Why a sequencer operation was refused.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum SequencerError {
    /// A numbered input was asked to be dropped silently. Refused:
    /// post-numbering drops must be detected, never skipped. The
    /// sequence number stays outstanding.
    NumberedInputDropRefused,
    /// A non-move input was submitted while a pointer move was still
    /// pending: flush the move first so ordering is preserved.
    PendingMoveNotFlushed,
    /// No sequence number is left (`u64::MAX` was assigned).
    SequenceExhausted,
}

impl SequencerError {
    /// Stable machine-readable reason string.
    pub const fn reason(self) -> &'static str {
        match self {
            SequencerError::NumberedInputDropRefused => "NUMBERED_INPUT_DROP_REFUSED",
            SequencerError::PendingMoveNotFlushed => "PENDING_MOVE_NOT_FLUSHED",
            SequencerError::SequenceExhausted => "SEQUENCE_EXHAUSTED",
        }
    }
}

/// Sender-side sequencer for the reliable control channel.
///
/// The only channel kind in v1 is the reliable, ordered control
/// channel; there is no constructor for an unreliable one.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct InputSequencer {
    /// Next sequence number to assign (first 1). `0` is the sentinel
    /// for "exhausted": `u64::MAX` was assigned and no successor exists.
    next_seq: u64,
    /// Merged delta of queued-but-unsent pointer moves.
    pending_move: (i32, i32),
    /// How many raw moves were merged into `pending_move`.
    pending_moves_merged: usize,
    /// Sequence numbers assigned but not yet acknowledged.
    outstanding: Vec<u64>,
    /// Refused silent-drop attempts (audit counter).
    refused_drops: u64,
}

impl Default for InputSequencer {
    fn default() -> Self {
        Self::new()
    }
}

impl InputSequencer {
    /// The single v1 input channel kind. Every input event, mouse or
    /// keyboard, travels on this channel.
    pub const CHANNEL: &'static str = "reliable-ordered-control";

    /// A fresh sequencer: the next sequence number is 1.
    pub fn new() -> Self {
        Self {
            next_seq: 1,
            pending_move: (0, 0),
            pending_moves_merged: 0,
            outstanding: Vec::new(),
            refused_drops: 0,
        }
    }

    /// Next sequence number to be assigned (1 before any input).
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Merged delta of the currently pending (unsent, unnumbered)
    /// pointer moves, if any.
    pub const fn pending_move(&self) -> Option<(i32, i32)> {
        if self.pending_moves_merged == 0 {
            None
        } else {
            Some(self.pending_move)
        }
    }

    /// How many raw pointer moves were merged into the pending delta.
    pub const fn pending_moves_merged(&self) -> usize {
        self.pending_moves_merged
    }

    /// Sequence numbers assigned but not yet acknowledged.
    pub fn outstanding(&self) -> &[u64] {
        &self.outstanding
    }

    /// Refused silent-drop attempts (audit counter).
    pub const fn refused_drops(&self) -> u64 {
        self.refused_drops
    }

    /// Queue an unsent pointer move: merged into the pending delta.
    /// No sequence number is assigned or consumed, so merging can
    /// never produce a sequence gap. Uses the single contract
    /// definition [`merge_pointer_moves`].
    pub fn queue_pointer_move(&mut self, dx: i32, dy: i32) {
        self.pending_move = merge_pointer_moves(&[self.pending_move, (dx, dy)]);
        self.pending_moves_merged += 1;
    }

    /// Number and send the pending merged pointer move, if any.
    /// Returns `Ok(None)` when nothing is pending.
    pub fn flush_pending_move(&mut self) -> Result<Option<NumberedInput>, SequencerError> {
        if self.pending_moves_merged == 0 {
            return Ok(None);
        }
        let delta = self.pending_move;
        self.pending_move = (0, 0);
        self.pending_moves_merged = 0;
        Ok(Some(self.assign(InputKind::PointerMove, delta)?))
    }

    /// Submit one input event and assign it the next sequence number.
    ///
    /// * `PointerMove` submits the merged pending delta (or a zero
    ///   delta when nothing is pending).
    /// * Any other kind is refused while a pointer move is still
    ///   pending: flush the move first so ordering is preserved.
    pub fn submit(&mut self, kind: InputKind) -> Result<NumberedInput, SequencerError> {
        match kind {
            InputKind::PointerMove => {
                let delta = self.pending_move;
                self.pending_move = (0, 0);
                self.pending_moves_merged = 0;
                self.assign(kind, delta)
            }
            _ => {
                if self.pending_moves_merged != 0 {
                    return Err(SequencerError::PendingMoveNotFlushed);
                }
                self.assign(kind, (0, 0))
            }
        }
    }

    /// Mark a numbered input as delivered. Returns whether the
    /// sequence number was outstanding.
    pub fn acknowledge(&mut self, input_seq: u64) -> bool {
        if let Some(position) = self.outstanding.iter().position(|&seq| seq == input_seq) {
            self.outstanding.remove(position);
            true
        } else {
            false
        }
    }

    /// Ask to silently drop a numbered input. ALWAYS refused: once a
    /// sequence number is assigned, the event must be delivered (or
    /// the channel rebuilt) — it must never vanish without a trace.
    /// The attempt is recorded and the sequence number stays
    /// outstanding, so the receiver will see the gap as a
    /// `SEQUENCE_VIOLATION` if the sender goes ahead anyway.
    pub fn drop_numbered(&mut self, _input_seq: u64) -> Result<(), SequencerError> {
        self.refused_drops += 1;
        Err(SequencerError::NumberedInputDropRefused)
    }

    /// Rewind after a rejected receipt (spider audit A-23): the
    /// receiver does not consume the seq of a rejected input
    /// (authz/landing/inject refusal), so the sender must reuse
    /// that seq for its next input or every later input dies as
    /// a sequence gap. Only rewinds to a seq already assigned
    /// and not yet acknowledged as executed; outstanding seqs
    /// at/after it are void (they were gap-rejected receiver
    /// side). Returns whether the rewind happened.
    pub fn rewind_to_rejected(&mut self, input_seq: u64) -> bool {
        if input_seq == 0 || !self.outstanding.contains(&input_seq) {
            return false;
        }
        if self.next_seq != 0 && input_seq >= self.next_seq {
            return false;
        }
        self.outstanding.retain(|&seq| seq < input_seq);
        self.next_seq = input_seq;
        true
    }

    /// Restart sequencing for a new session generation: the next
    /// sequence number is 1 again, pending moves and outstanding
    /// numbers are discarded (the old generation is void; its
    /// unconfirmed inputs are never replayed).
    pub fn reset_for_new_generation(&mut self) {
        self.next_seq = 1;
        self.pending_move = (0, 0);
        self.pending_moves_merged = 0;
        self.outstanding.clear();
    }

    /// TEST-ONLY seam: set the next sequence number, so the `u64::MAX`
    /// exhaustion boundary can be exercised without submitting 2^64
    /// inputs. Not compiled into non-test builds.
    #[cfg(test)]
    fn set_next_seq_for_test(&mut self, seq: u64) {
        self.next_seq = seq;
    }

    fn assign(
        &mut self,
        kind: InputKind,
        delta: (i32, i32),
    ) -> Result<NumberedInput, SequencerError> {
        if self.next_seq == 0 {
            return Err(SequencerError::SequenceExhausted);
        }
        let input_seq = self.next_seq;
        // Overflow must never wrap: after u64::MAX there is no
        // successor, so the sentinel 0 marks the sequencer exhausted.
        self.next_seq = input_seq.checked_add(1).unwrap_or(0);
        self.outstanding.push(input_seq);
        Ok(NumberedInput {
            kind,
            input_seq,
            move_delta: delta,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_before_numbering_produces_no_gap() {
        // Three raw moves merge into one delta and consume exactly one
        // sequence number; the following inputs continue at 2, 3, 4.
        let mut sequencer = InputSequencer::new();
        sequencer.queue_pointer_move(10, 0);
        sequencer.queue_pointer_move(0, 5);
        sequencer.queue_pointer_move(-3, 2);
        assert_eq!(sequencer.pending_move(), Some((7, 7)));
        assert_eq!(sequencer.pending_moves_merged(), 3);
        assert_eq!(sequencer.next_seq(), 1);
        let moved = sequencer.flush_pending_move().unwrap().unwrap();
        assert_eq!(moved.kind, InputKind::PointerMove);
        assert_eq!(moved.input_seq, 1);
        assert_eq!(moved.move_delta, (7, 7));
        assert_eq!(sequencer.pending_move(), None);
        let key = sequencer.submit(InputKind::Key).unwrap();
        assert_eq!(key.input_seq, 2);
        let click = sequencer.submit(InputKind::PointerClick).unwrap();
        assert_eq!(click.input_seq, 3);
        let text = sequencer.submit(InputKind::Text).unwrap();
        assert_eq!(text.input_seq, 4);
        assert_eq!(sequencer.outstanding(), &[1, 2, 3, 4]);
    }

    #[test]
    fn unflushed_move_blocks_non_move_submit() {
        // A click must not overtake an unflushed move: submit is
        // refused until the move is flushed, preserving order.
        let mut sequencer = InputSequencer::new();
        sequencer.queue_pointer_move(5, 5);
        assert_eq!(
            sequencer.submit(InputKind::Key),
            Err(SequencerError::PendingMoveNotFlushed)
        );
        assert_eq!(sequencer.next_seq(), 1);
        let moved = sequencer.flush_pending_move().unwrap().unwrap();
        assert_eq!(moved.input_seq, 1);
        assert_eq!(sequencer.submit(InputKind::Key).unwrap().input_seq, 2);
    }

    #[test]
    fn flush_with_nothing_pending_is_a_no_op() {
        let mut sequencer = InputSequencer::new();
        assert_eq!(sequencer.flush_pending_move().unwrap(), None);
        assert_eq!(sequencer.next_seq(), 1);
    }

    #[test]
    fn numbered_drop_is_refused_and_stays_outstanding() {
        // A post-numbering drop is refused and recorded; the sequence
        // number stays outstanding, so the gap stays detectable.
        let mut sequencer = InputSequencer::new();
        let first = sequencer.submit(InputKind::Key).unwrap();
        let second = sequencer.submit(InputKind::Key).unwrap();
        assert_eq!(first.input_seq, 1);
        assert_eq!(second.input_seq, 2);
        assert_eq!(
            sequencer.drop_numbered(1),
            Err(SequencerError::NumberedInputDropRefused)
        );
        assert_eq!(sequencer.refused_drops(), 1);
        assert_eq!(sequencer.outstanding(), &[1, 2]);
        // Acknowledgement still works; dropping an already-delivered
        // number is refused the same way.
        assert!(sequencer.acknowledge(1));
        assert_eq!(
            sequencer.drop_numbered(1),
            Err(SequencerError::NumberedInputDropRefused)
        );
        assert_eq!(sequencer.refused_drops(), 2);
        assert_eq!(sequencer.outstanding(), &[2]);
        assert!(!sequencer.acknowledge(99));
    }

    #[test]
    fn all_input_kinds_share_one_reliable_channel() {
        assert_eq!(
            InputSequencer::CHANNEL,
            "reliable-ordered-control",
            "v1 has no unreliable input channel"
        );
        let mut sequencer = InputSequencer::new();
        assert_eq!(
            sequencer.submit(InputKind::PointerMove).unwrap().input_seq,
            1
        );
        assert_eq!(
            sequencer.submit(InputKind::PointerClick).unwrap().input_seq,
            2
        );
        assert_eq!(sequencer.submit(InputKind::Key).unwrap().input_seq, 3);
        assert_eq!(sequencer.submit(InputKind::Text).unwrap().input_seq, 4);
    }

    #[test]
    fn sequence_exhausted_at_u64_max_does_not_wrap() {
        let mut sequencer = InputSequencer::new();
        sequencer.set_next_seq_for_test(u64::MAX);
        let last = sequencer.submit(InputKind::Key).unwrap();
        assert_eq!(last.input_seq, u64::MAX);
        assert_eq!(
            sequencer.submit(InputKind::Key),
            Err(SequencerError::SequenceExhausted)
        );
    }

    #[test]
    fn reset_for_new_generation_restarts_at_one() {
        let mut sequencer = InputSequencer::new();
        sequencer.queue_pointer_move(1, 1);
        sequencer.submit(InputKind::Key).unwrap_err();
        sequencer.flush_pending_move().unwrap();
        sequencer.submit(InputKind::Key).unwrap();
        assert_eq!(sequencer.next_seq(), 3);
        sequencer.reset_for_new_generation();
        assert_eq!(sequencer.next_seq(), 1);
        assert_eq!(sequencer.pending_move(), None);
        assert!(sequencer.outstanding().is_empty());
        assert_eq!(sequencer.submit(InputKind::Key).unwrap().input_seq, 1);
    }
}

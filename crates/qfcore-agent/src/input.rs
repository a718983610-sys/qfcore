//! Input injection abstraction + the receiver-side sequence gate.
//!
//! Input travels on the reliable ordered control channel only
//! (protocol `input.rs`): `input_seq` strictly consecutive from 1 per
//! generation. [`InputGate`] enforces that on the agent side and owns
//! the recovery rule: **unconfirmed inputs are dropped on transport
//! loss and never replayed after recovery**; a new generation starts
//! again at seq 1 and old-generation input is rejected.
//!
//! Backends: [`MockInputBackend`] records events for assertions;
//! `WindowsInputBackend` (`src/windows.rs`, `#[cfg(windows)]`) uses
//! `SendInput`. **Unverified** on Windows (see README 未验证项).

use std::collections::BTreeSet;

use qfcore_protocol::display_compat::DisplayId;
use qfcore_protocol::input::InputKind;

use crate::error::{AgentError, AgentResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    X1,
    X2,
}

/// Virtual-key code (Windows VK numbering is the wire convention;
/// other platforms map at their backend edge).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyCode(pub u16);

impl KeyCode {
    pub const SHIFT: Self = Self(0x10);
    pub const CONTROL: Self = Self(0x11);
    pub const ALT: Self = Self(0x12);
    pub const ESCAPE: Self = Self(0x1b);
    pub const SPACE: Self = Self(0x20);
    pub const ENTER: Self = Self(0x0d);
    pub const TAB: Self = Self(0x09);
    /// Letter key A..=Z (VK codes equal ASCII uppercase).
    pub const fn letter(c: char) -> Self {
        Self(c as u16)
    }
}

/// Windows extended-key flag (KEYEVENTF_EXTENDEDKEY). One definition
/// shared with the Windows backend so the matrix and SendInput cannot
/// drift. Arrows, navigation cluster, right-hand modifiers, numpad
/// divide, and the Windows/app keys.
pub const fn is_extended_vk(key: KeyCode) -> bool {
    matches!(
        key.0,
        0x21..=0x28 | 0x2d | 0x2e | 0xa3 | 0xa5 | 0x6f | 0x5b | 0x5c | 0x5d
    )
}

/// Every virtual key the remote desktop injects: letters, digits,
/// function keys, navigation, numpad, modifiers and the OEM row.
/// This is the wire matrix (Windows VK numbers). It is not proof
/// that `SendInput` delivered them on a physical keyboard.
pub fn key_matrix() -> Vec<KeyCode> {
    let mut keys = Vec::with_capacity(128);
    const SINGLES: &[u16] = &[
        0x08, 0x09, 0x0d, 0x10, 0x11, 0x12, 0x13, 0x14, 0x1b, 0x20, 0x2c, 0x90, 0x91, 0xba, 0xbb,
        0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xdb, 0xdc, 0xdd, 0xde, 0xe2,
    ];
    keys.extend(SINGLES.iter().copied().map(KeyCode));
    for vk in 0x21..=0x28 {
        keys.push(KeyCode(vk));
    }
    keys.push(KeyCode(0x2d));
    keys.push(KeyCode(0x2e));
    for vk in 0x30..=0x39 {
        keys.push(KeyCode(vk));
    }
    for vk in 0x41..=0x5a {
        keys.push(KeyCode(vk));
    }
    for vk in 0x5b..=0x5d {
        keys.push(KeyCode(vk));
    }
    for vk in 0x60..=0x6f {
        keys.push(KeyCode(vk));
    }
    for vk in 0x70..=0x87 {
        keys.push(KeyCode(vk));
    }
    for vk in 0xa0..=0xa5 {
        keys.push(KeyCode(vk));
    }
    keys
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputEvent {
    /// Absolute move in virtual-screen physical pixels.
    MouseMove {
        x: i32,
        y: i32,
    },
    MouseButton {
        /// Landing point, virtual-screen physical pixels (P1-08:
        /// the pointer moves here before the button transition, so
        /// a click on a negative-origin display lands there).
        x: i32,
        y: i32,
        button: MouseButton,
        down: bool,
    },
    /// Wheel deltas in detents (120 units = one detent on Windows;
    /// the wire unit here is already detents, backends scale).
    Wheel {
        /// Landing point, virtual-screen physical pixels.
        x: i32,
        y: i32,
        dx: i32,
        dy: i32,
    },
    Key {
        key: KeyCode,
        down: bool,
    },
    /// Chord: keys pressed in order, released in reverse order.
    Combo {
        keys: Vec<KeyCode>,
    },
    /// Unicode text input (typed as-is; no key simulation).
    Text {
        text: String,
    },
    /// Release every logically pressed key/button (QFCT RELEASE_ALL).
    ReleaseAll,
}

impl InputEvent {
    /// Protocol channel kind for capability checks
    /// (`input.pointer` vs `input.keyboard`).
    pub const fn kind(&self) -> InputKind {
        match self {
            InputEvent::MouseMove { .. } => InputKind::PointerMove,
            InputEvent::MouseButton { .. } | InputEvent::Wheel { .. } => InputKind::PointerClick,
            InputEvent::Key { .. } | InputEvent::Combo { .. } | InputEvent::ReleaseAll => {
                InputKind::Key
            }
            InputEvent::Text { .. } => InputKind::Text,
        }
    }

    /// Pointer landing point in virtual-screen physical pixels.
    pub const fn landing(&self) -> Option<(i32, i32)> {
        match self {
            InputEvent::MouseMove { x, y }
            | InputEvent::MouseButton { x, y, .. }
            | InputEvent::Wheel { x, y, .. } => Some((*x, *y)),
            _ => None,
        }
    }

    pub const fn is_pointer(&self) -> bool {
        matches!(
            self,
            InputEvent::MouseMove { .. }
                | InputEvent::MouseButton { .. }
                | InputEvent::Wheel { .. }
        )
    }
}

/// Confirmation must cover the complete OS operation. Errors after
/// entering the backend have unknown effects unless it proves otherwise.
pub trait InputBackend {
    fn inject(&mut self, event: &InputEvent) -> AgentResult<()>;

    /// Only return true if the last failed call never reached the OS.
    /// A partial insert or missing completion signal is not retryable.
    fn failed_before_dispatch(&self) -> bool {
        false
    }

    /// Release every logically pressed key/button. Called on session
    /// end, lease expiry and transport loss — a stuck key after a
    /// drop is a safety bug, not a cosmetic one.
    fn release_all(&mut self) -> AgentResult<()>;
}

/// Recording backend for tests: keeps the full event log, the current
/// pointer position and the pressed set.
#[derive(Debug, Default, Clone)]
pub struct MockInputBackend {
    pub events: Vec<InputEvent>,
    pub pointer: (i32, i32),
    pub pressed_keys: BTreeSet<KeyCode>,
    pub pressed_buttons: BTreeSet<&'static str>,
    pub release_all_calls: u64,
    /// Test hook: next `release_all` fails (keys stay pressed).
    pub fail_next_release: bool,
    /// Test hook: next `inject` fails without recording the event.
    pub fail_next_inject: bool,
    /// Simulate a backend losing its completion signal after an OS effect.
    pub fail_after_effect: bool,
    pub rejected_before_dispatch: bool,
}

fn button_name(button: MouseButton) -> &'static str {
    match button {
        MouseButton::Left => "left",
        MouseButton::Right => "right",
        MouseButton::Middle => "middle",
        MouseButton::X1 => "x1",
        MouseButton::X2 => "x2",
    }
}

impl InputBackend for MockInputBackend {
    fn failed_before_dispatch(&self) -> bool {
        self.rejected_before_dispatch
    }

    fn inject(&mut self, event: &InputEvent) -> AgentResult<()> {
        self.rejected_before_dispatch = self.fail_next_inject;
        if self.fail_next_inject {
            self.fail_next_inject = false;
            return Err(AgentError::Input("mock inject failure".into()));
        }
        match event {
            InputEvent::MouseMove { x, y } => self.pointer = (*x, *y),
            InputEvent::MouseButton { x, y, button, down } => {
                self.pointer = (*x, *y);
                if *down {
                    self.pressed_buttons.insert(button_name(*button));
                } else {
                    self.pressed_buttons.remove(button_name(*button));
                }
            }
            InputEvent::Key { key, down } => {
                if *down {
                    self.pressed_keys.insert(*key);
                } else {
                    self.pressed_keys.remove(key);
                }
            }
            InputEvent::Combo { keys } => {
                // A chord ends fully released by construction.
                for key in keys {
                    self.pressed_keys.insert(*key);
                }
                for key in keys {
                    self.pressed_keys.remove(key);
                }
            }
            InputEvent::Wheel { x, y, .. } => self.pointer = (*x, *y),
            InputEvent::Text { .. } => {}
            InputEvent::ReleaseAll => {
                self.pressed_keys.clear();
                self.pressed_buttons.clear();
            }
        }
        self.events.push(event.clone());
        if std::mem::take(&mut self.fail_after_effect) {
            return Err(AgentError::Input("mock lost OS confirmation".into()));
        }
        Ok(())
    }

    fn release_all(&mut self) -> AgentResult<()> {
        self.release_all_calls += 1;
        if self.fail_next_release {
            self.fail_next_release = false;
            return Err(AgentError::Input("mock release_all failure".into()));
        }
        self.pressed_keys.clear();
        self.pressed_buttons.clear();
        Ok(())
    }
}

/// One input as it arrives from the controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencedInput {
    pub generation: u64,
    pub input_seq: u64,
    /// Claimed display for pointer events (P1-08); the agent
    /// validates the landing point against this display's current
    /// rectangle. `None` for keyboard/text/release.
    pub display: Option<DisplayId>,
    pub event: InputEvent,
}

/// Receiver-side gate: generation + strict sequence + unconfirmed
/// tracking, with drop-never-replay recovery semantics.
#[derive(Debug, Clone)]
pub struct InputGate {
    generation: u64,
    /// Next acceptable `input_seq` (1 at generation start).
    expected_seq: u64,
    /// Accepted-but-unconfirmed seqs of the current generation.
    unconfirmed: BTreeSet<u64>,
    dropped_unconfirmed_total: u64,
    accepting: bool,
}

impl InputGate {
    pub fn new(generation: u64) -> Self {
        Self {
            generation,
            expected_seq: 1,
            unconfirmed: BTreeSet::new(),
            dropped_unconfirmed_total: 0,
            accepting: true,
        }
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn expected_seq(&self) -> u64 {
        self.expected_seq
    }

    pub fn unconfirmed_count(&self) -> usize {
        self.unconfirmed.len()
    }

    pub const fn dropped_unconfirmed_total(&self) -> u64 {
        self.dropped_unconfirmed_total
    }

    pub const fn is_accepting(&self) -> bool {
        self.accepting
    }

    /// Validate and record one input. On success the seq becomes
    /// unconfirmed until [`InputGate::confirm`]; the caller injects
    /// only after this returns Ok. Rejection has no side effects.
    pub fn accept(&mut self, input: &SequencedInput) -> AgentResult<()> {
        if !self.accepting {
            return Err(AgentError::InputClosed(
                "input channel closed (transport lost / session ended)".into(),
            ));
        }
        if input.generation != self.generation {
            return Err(AgentError::InputSequence(format!(
                "generation mismatch: got {}, current {}",
                input.generation, self.generation
            )));
        }
        if input.input_seq == 0 || input.input_seq != self.expected_seq {
            return Err(AgentError::InputSequence(format!(
                "sequence violation: got {}, expected {}",
                input.input_seq, self.expected_seq
            )));
        }
        self.unconfirmed.insert(input.input_seq);
        // After u64::MAX there is no successor: 0 is the exhausted
        // sentinel (no real seq is 0), never a wrap to seq 1.
        self.expected_seq = input.input_seq.checked_add(1).unwrap_or(0);
        Ok(())
    }

    /// Mark an accepted input confirmed (injected + acknowledged).
    pub fn confirm(&mut self, input_seq: u64) -> bool {
        self.unconfirmed.remove(&input_seq)
    }

    /// Undo [`InputGate::accept`] for the most recent seq when
    /// injection failed (spider audit B-07): every other rejection
    /// path (authz, landing, sequence) leaves the seq unconsumed
    /// so the controller may retry it; an inject failure must do
    /// the same or the retry dies as a sequence violation and the
    /// streams desync. Only the latest accepted seq can roll back.
    pub fn rollback(&mut self, input_seq: u64) -> bool {
        if (input_seq.checked_add(1) == Some(self.expected_seq)
            || (input_seq == u64::MAX && self.expected_seq == 0))
            && self.unconfirmed.remove(&input_seq)
        {
            self.expected_seq = input_seq;
            true
        } else {
            false
        }
    }

    /// Transport lost: stop accepting, drop every unconfirmed input
    /// (counted, never replayed). Returns how many were dropped.
    pub fn on_transport_lost(&mut self) -> u64 {
        self.accepting = false;
        let dropped = self.unconfirmed.len() as u64;
        self.dropped_unconfirmed_total += dropped;
        self.unconfirmed.clear();
        dropped
    }

    /// Recovery after successful re-authentication: new generation,
    /// sequence restarts at 1, nothing from the old generation is
    /// replayed (it was already dropped at transport loss).
    pub fn on_recovered(&mut self, new_generation: u64) -> AgentResult<()> {
        if new_generation <= self.generation {
            return Err(AgentError::InputSequence(format!(
                "recovery generation {new_generation} must exceed {}",
                self.generation
            )));
        }
        self.generation = new_generation;
        self.expected_seq = 1;
        self.unconfirmed.clear();
        self.accepting = true;
        Ok(())
    }

    /// Session ended for good: stop accepting, drop unconfirmed.
    pub fn close(&mut self) -> u64 {
        self.on_transport_lost()
    }
}

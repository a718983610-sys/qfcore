//! Screen capture abstraction.
//!
//! The agent captures BGRA frames from one display at a controlled
//! rate. Display geometry reuses the protocol crate's multi-display /
//! DPI model ([`DisplayInfo`]) so capture, coordinate conversion and
//! input injection all speak the same physical-pixel space.
//!
//! Backends:
//! * [`MockCaptureBackend`] — synthetic frames, for Linux tests.
//! * `WindowsCaptureBackend` (`src/windows.rs`, `#[cfg(windows)]`) —
//!   DXGI Desktop Duplication. **Unverified**: this crate is developed
//!   and tested on Linux; the Windows code is cfg-isolated and has not
//!   been compiled or run on Windows yet (see README 未验证项).

use crate::error::{AgentError, AgentResult};

/// Display geometry types are the protocol crate's model (single
/// definition site; the earlier local mirror is deleted).
pub use qfcore_protocol::display_compat::{DisplayId, DisplayInfo, Scale};

/// One captured raw frame: tightly packed BGRA rows unless `stride`
/// says otherwise (`stride >= width * 4`, padding bytes included in
/// `bgra`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    pub display: DisplayId,
    pub width: u32,
    pub height: u32,
    /// Bytes per row in `bgra` (>= width * 4).
    pub stride: usize,
    /// BGRA pixels, `stride * height` bytes.
    pub bgra: Vec<u8>,
    /// Monotonic capture timestamp (ms, caller clock domain).
    pub captured_at_ms: u64,
}

impl RawFrame {
    /// Validate geometry; backends must return only valid frames.
    pub fn validate(&self) -> AgentResult<()> {
        if self.width == 0 || self.height == 0 {
            return Err(AgentError::Capture("zero-size frame".into()));
        }
        let row = self.width as usize * 4;
        if self.stride < row {
            return Err(AgentError::Capture(format!(
                "stride {} below row bytes {row}",
                self.stride
            )));
        }
        let expected = self
            .stride
            .checked_mul(self.height as usize)
            .ok_or_else(|| AgentError::Capture("frame size overflow".into()))?;
        if self.bgra.len() != expected {
            return Err(AgentError::Capture(format!(
                "frame buffer {} bytes, expected {expected}",
                self.bgra.len()
            )));
        }
        Ok(())
    }

    /// Tightly packed BGRA (padding stripped), `width * height * 4`.
    pub fn packed_bgra(&self) -> Vec<u8> {
        let row = self.width as usize * 4;
        if self.stride == row {
            return self.bgra.clone();
        }
        let mut out = Vec::with_capacity(row * self.height as usize);
        for y in 0..self.height as usize {
            let start = y * self.stride;
            out.extend_from_slice(&self.bgra[start..start + row]);
        }
        out
    }
}

/// Frame-rate gate: pure arithmetic on caller-supplied monotonic ms,
/// so pacing is testable without sleeping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameRateLimiter {
    interval_ms: u64,
    next_due_ms: Option<u64>,
}

impl FrameRateLimiter {
    /// `fps` must be in `1..=240`.
    pub fn new(fps: u32) -> AgentResult<Self> {
        if !(1..=240).contains(&fps) {
            return Err(AgentError::Capture(format!("fps {fps} out of range")));
        }
        Ok(Self {
            interval_ms: (1000 / u64::from(fps)).max(1),
            next_due_ms: None,
        })
    }

    pub fn set_fps(&mut self, fps: u32) -> AgentResult<()> {
        *self = Self::new(fps)?;
        Ok(())
    }

    pub const fn interval_ms(&self) -> u64 {
        self.interval_ms
    }

    /// True when a frame may be captured at `now_ms`; consumes the
    /// slot. A late caller does not accumulate burst credit: the next
    /// slot is anchored at `now_ms`, never in the past.
    pub fn try_acquire(&mut self, now_ms: u64) -> bool {
        match self.next_due_ms {
            Some(due) if now_ms < due => false,
            _ => {
                self.next_due_ms = Some(now_ms.saturating_add(self.interval_ms));
                true
            }
        }
    }

    pub fn reset(&mut self) {
        self.next_due_ms = None;
    }
}

/// Capture backend contract. Implementations are single-threaded
/// (`&mut self`): the desktop loop owns the backend.
pub trait CaptureBackend {
    /// Enumerate displays (snapshot; ids are snapshot-local).
    fn displays(&mut self) -> AgentResult<Vec<DisplayInfo>>;
    /// Capture one frame from `display` at monotonic time `now_ms`.
    fn capture(&mut self, display: DisplayId, now_ms: u64) -> AgentResult<RawFrame>;
    /// Set the target frame rate enforced by [`FrameRateLimiter`]
    /// users of this backend.
    fn set_frame_rate(&mut self, fps: u32) -> AgentResult<()>;
    fn frame_rate(&self) -> u32;
}

/// Synthetic backend: two displays, a gradient plus a moving block so
/// consecutive frames differ in a bounded region (diff-encoder tests
/// rely on most pixels staying identical).
#[derive(Debug, Clone)]
pub struct MockCaptureBackend {
    /// Shared across clones so a test can hotplug displays while
    /// the runner task owns the agent (like MockClipboard).
    displays: std::sync::Arc<std::sync::Mutex<Vec<DisplayInfo>>>,
    fps: u32,
    frame_counter: u64,
}

impl Default for MockCaptureBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockCaptureBackend {
    pub fn new() -> Self {
        Self {
            displays: std::sync::Arc::new(std::sync::Mutex::new(vec![
                DisplayInfo {
                    id: DisplayId(0),
                    origin_x: 0,
                    origin_y: 0,
                    width_px: 320,
                    height_px: 200,
                    scale: Scale::unity(),
                },
                DisplayInfo {
                    id: DisplayId(1),
                    origin_x: 320,
                    origin_y: 0,
                    width_px: 160,
                    height_px: 200,
                    scale: Scale::from_percent(150).expect("150% is a valid scale"),
                },
            ])),
            fps: 30,
            frame_counter: 0,
        }
    }

    /// Mock with a caller-supplied multi-display layout (P1-08
    /// scenarios: negative origins, mixed 100/125/150% scales).
    pub fn with_displays(displays: Vec<DisplayInfo>) -> Self {
        Self {
            displays: std::sync::Arc::new(std::sync::Mutex::new(displays)),
            fps: 30,
            frame_counter: 0,
        }
    }

    /// Simulate hotplug / resolution / scale change: the next
    /// `displays()` enumeration returns the new layout.
    pub fn set_displays(&mut self, displays: Vec<DisplayInfo>) {
        *self.displays.lock().expect("capture lock") = displays;
    }

    pub const fn frames_captured(&self) -> u64 {
        self.frame_counter
    }
}

/// Pick a display from a snapshot. `None` is the primary (origin
/// 0,0). An id that is not in the snapshot is an error, not a
/// silent fallback to another screen.
pub fn select_display(
    displays: &[DisplayInfo],
    requested: Option<DisplayId>,
) -> AgentResult<DisplayId> {
    if displays.is_empty() {
        return Err(AgentError::Capture("no displays to select".into()));
    }
    let set = qfcore_protocol::display_compat::DisplaySet::new(displays.to_vec())
        .map_err(|e| AgentError::Capture(format!("display set: {e}")))?;
    match requested {
        None => Ok(set.primary().id),
        Some(id) => {
            if set.display(id).is_some() {
                Ok(id)
            } else {
                Err(AgentError::Capture(format!(
                    "{id} is not in the current snapshot"
                )))
            }
        }
    }
}

/// DRM connectors whose `status` file says `connected`. Names
/// only. Empty means this host enumerated no connected output;
/// that is not a passed multi-monitor acceptance.
pub fn probe_connected_drm() -> Vec<String> {
    let mut names = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/drm") else {
        return names;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(status) = std::fs::read_to_string(path.join("status")) else {
            continue;
        };
        if status.trim() == "connected" {
            if let Some(name) = path.file_name() {
                names.push(name.to_string_lossy().into_owned());
            }
        }
    }
    names.sort();
    names
}

impl CaptureBackend for MockCaptureBackend {
    fn displays(&mut self) -> AgentResult<Vec<DisplayInfo>> {
        Ok(self.displays.lock().expect("capture lock").clone())
    }

    fn capture(&mut self, display: DisplayId, now_ms: u64) -> AgentResult<RawFrame> {
        let info = self
            .displays
            .lock()
            .expect("capture lock")
            .iter()
            .find(|d| d.id == display)
            .copied()
            .ok_or_else(|| AgentError::Capture(format!("unknown display {display}")))?;
        let (w, h) = (info.width_px as usize, info.height_px as usize);
        let stride = w * 4;
        let mut bgra = vec![0u8; stride * h];
        let tick = self.frame_counter;
        for y in 0..h {
            for x in 0..w {
                let i = y * stride + x * 4;
                bgra[i] = (x & 0xff) as u8; // B: horizontal gradient
                bgra[i + 1] = (y & 0xff) as u8; // G: vertical gradient
                bgra[i + 2] = 0x40; // R: constant
                bgra[i + 3] = 0xff; // A
            }
        }
        // Moving 16x16 block: the only per-frame change.
        let bx = ((tick as usize * 7) % w.saturating_sub(16).max(1)).min(w - 1);
        let by = ((tick as usize * 5) % h.saturating_sub(16).max(1)).min(h - 1);
        for y in by..(by + 16).min(h) {
            for x in bx..(bx + 16).min(w) {
                let i = y * stride + x * 4;
                bgra[i] = 0xff;
                bgra[i + 1] = 0xff;
                bgra[i + 2] = 0xff;
            }
        }
        self.frame_counter += 1;
        let frame = RawFrame {
            display,
            width: info.width_px,
            height: info.height_px,
            stride,
            bgra,
            captured_at_ms: now_ms,
        };
        frame.validate()?;
        Ok(frame)
    }

    fn set_frame_rate(&mut self, fps: u32) -> AgentResult<()> {
        FrameRateLimiter::new(fps)?;
        self.fps = fps;
        Ok(())
    }

    fn frame_rate(&self) -> u32 {
        self.fps
    }
}

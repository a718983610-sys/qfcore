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
use qfcore_protocol::sync::MutexExt as _;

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
        let mut out = Vec::new();
        self.packed_into(&mut out);
        out
    }

    /// [`Self::packed_bgra`] into caller-owned scratch: the desktop
    /// loop reuses one buffer across frames instead of allocating
    /// (and zeroing) a fresh packed frame every capture.
    pub fn packed_into(&self, out: &mut Vec<u8>) {
        let row = self.width as usize * 4;
        out.clear();
        if self.stride == row {
            out.extend_from_slice(&self.bgra);
            return;
        }
        out.reserve(row * self.height as usize);
        for y in 0..self.height as usize {
            let start = y * self.stride;
            out.extend_from_slice(&self.bgra[start..start + row]);
        }
    }
}

/// Frame-rate gate: pure arithmetic on caller-supplied monotonic ms,
/// so pacing is testable without sleeping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameRateLimiter {
    fps: u32,
    // Units of 1/fps millisecond, so a period is exactly 1000 units.
    next_due: Option<u128>,
}

impl FrameRateLimiter {
    /// `fps` must be in `1..=240`.
    pub fn new(fps: u32) -> AgentResult<Self> {
        if !(1..=240).contains(&fps) {
            return Err(AgentError::Capture(format!("fps {fps} out of range")));
        }
        Ok(Self {
            fps,
            next_due: None,
        })
    }

    pub fn set_fps(&mut self, fps: u32) -> AgentResult<()> {
        *self = Self::new(fps)?;
        Ok(())
    }

    /// Floor of one period, for callers that require whole milliseconds.
    pub const fn interval_ms(&self) -> u64 {
        1000 / self.fps as u64
    }

    /// Preserve fractional intervals and normal scheduler jitter. Allow
    /// one millisecond of timestamp rounding. Re-anchor after a missed
    /// half period so a stalled capture can never build up burst credit.
    pub fn try_acquire(&mut self, now_ms: u64) -> bool {
        let fps = u128::from(self.fps);
        let now = u128::from(now_ms) * fps;
        let due = self.next_due.unwrap_or(now);
        if now + fps < due {
            return false;
        }
        let anchor = if now.saturating_sub(due) >= 500 {
            now
        } else {
            due
        };
        self.next_due = Some(anchor + 1000);
        true
    }

    pub fn reset(&mut self) {
        self.next_due = None;
    }
}

/// Capture backend contract. Implementations are single-threaded
/// (`&mut self`): the desktop loop owns the backend.
pub trait CaptureBackend {
    /// Enumerate displays. Ids are not hardware handles. A backend
    /// that reports hotplug must not recycle an id onto a different
    /// output, or onto an output that disappeared and came back
    /// ([`HotplugIds`]). The mock returns whatever the test stored.
    fn displays(&mut self) -> AgentResult<Vec<DisplayInfo>>;
    /// Capture one frame from `display` at monotonic time `now_ms`.
    fn capture(&mut self, display: DisplayId, now_ms: u64) -> AgentResult<RawFrame>;
    /// Set the target frame rate enforced by [`FrameRateLimiter`]
    /// users of this backend.
    fn set_frame_rate(&mut self, fps: u32) -> AgentResult<()>;
    fn frame_rate(&self) -> u32;

    /// Whether this poll should re-enumerate. The default is every
    /// call, which is the behavior when no OS display watch exists.
    /// A backend that has a watch returns false until that watch
    /// moves its epoch (or the watch failed and it falls back).
    fn should_refresh_displays(&mut self) -> bool {
        true
    }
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
            fps: qfcore_protocol::product::DEFAULT_DESKTOP_FPS,
            frame_counter: 0,
        }
    }

    /// Mock with a caller-supplied multi-display layout (P1-08
    /// scenarios: negative origins, mixed 100/125/150% scales).
    pub fn with_displays(displays: Vec<DisplayInfo>) -> Self {
        Self {
            displays: std::sync::Arc::new(std::sync::Mutex::new(displays)),
            fps: qfcore_protocol::product::DEFAULT_DESKTOP_FPS,
            frame_counter: 0,
        }
    }

    /// Replace the enumerated layout. Tests use this to simulate a
    /// topology change. It does not observe a physical connector
    /// and is not physical hotplug evidence.
    pub fn set_displays(&mut self, displays: Vec<DisplayInfo>) {
        *self.displays.lock_recover() = displays;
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
        Ok(self.displays.lock_recover().clone())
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

/// One OS output before a [`DisplayId`] is assigned.
///
/// `continuity_key` is an opaque backend key (DXGI uses the display
/// device name, not a serial number). It is not copied into
/// [`DisplayInfo`] and must not be logged as identity evidence. An
/// empty key proves nothing: the same geometry keeps its id across a
/// refresh only when that match is unique. A key that left the live
/// set and comes back gets a new id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnumeratedOutput {
    pub continuity_key: Vec<u8>,
    pub origin_x: i32,
    pub origin_y: i32,
    pub width_px: u32,
    pub height_px: u32,
    pub scale: Scale,
}

/// Display-id space is a `u32` counter and does not wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotplugIdError {
    Exhausted,
}

impl std::fmt::Display for HotplugIdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("display id space exhausted")
    }
}

impl std::error::Error for HotplugIdError {}

#[derive(Clone, Debug)]
struct LiveOutput {
    key: Vec<u8>,
    info: DisplayInfo,
}

/// Assigns [`DisplayId`]s for one process.
///
/// A still-attached output keeps its id when enumeration order
/// changes. An output that disappeared is retired: the same
/// continuity key coming back is a new id, never the old number.
/// Index order is not identity.
#[derive(Debug)]
pub struct HotplugIds {
    next: u32,
    live: Vec<LiveOutput>,
}

impl Default for HotplugIds {
    fn default() -> Self {
        Self::new()
    }
}

impl HotplugIds {
    pub fn new() -> Self {
        Self {
            next: 0,
            live: Vec::new(),
        }
    }

    /// Test-only counter so exhaustion can be reached without
    /// issuing four billion ids. Not a production constructor.
    #[cfg(test)]
    fn new_at(next: u32) -> Self {
        Self {
            next,
            live: Vec::new(),
        }
    }

    /// Ids for `outputs`, in the same order. On [`HotplugIdError`]
    /// the previous live set is unchanged.
    pub fn assign(
        &mut self,
        outputs: &[EnumeratedOutput],
    ) -> Result<Vec<DisplayInfo>, HotplugIdError> {
        let mut used = vec![false; self.live.len()];
        let mut planned: Vec<Option<DisplayId>> = vec![None; outputs.len()];
        for (index, output) in outputs.iter().enumerate() {
            if output.continuity_key.is_empty() {
                continue;
            }
            if let Some(pos) = self
                .live
                .iter()
                .enumerate()
                .find(|(pos, live)| !used[*pos] && live.key == output.continuity_key)
                .map(|(pos, _)| pos)
            {
                used[pos] = true;
                planned[index] = Some(self.live[pos].info.id);
            }
        }
        for (index, output) in outputs.iter().enumerate() {
            if planned[index].is_some() || !output.continuity_key.is_empty() {
                continue;
            }
            let matches: Vec<usize> = self
                .live
                .iter()
                .enumerate()
                .filter(|(pos, live)| {
                    !used[*pos] && live.key.is_empty() && same_geometry(&live.info, output)
                })
                .map(|(pos, _)| pos)
                .collect();
            if matches.len() == 1 {
                let pos = matches[0];
                used[pos] = true;
                planned[index] = Some(self.live[pos].info.id);
            }
        }
        let mut next = self.next;
        let mut fresh = Vec::with_capacity(outputs.len());
        for (index, output) in outputs.iter().enumerate() {
            let id = if let Some(id) = planned[index] {
                id
            } else {
                let id = DisplayId(next);
                next = next.checked_add(1).ok_or(HotplugIdError::Exhausted)?;
                id
            };
            fresh.push(LiveOutput {
                key: output.continuity_key.clone(),
                info: DisplayInfo {
                    id,
                    origin_x: output.origin_x,
                    origin_y: output.origin_y,
                    width_px: output.width_px,
                    height_px: output.height_px,
                    scale: output.scale,
                },
            });
        }
        self.next = next;
        self.live = fresh;
        Ok(self.live.iter().map(|live| live.info).collect())
    }
}

fn same_geometry(info: &DisplayInfo, output: &EnumeratedOutput) -> bool {
    info.origin_x == output.origin_x
        && info.origin_y == output.origin_y
        && info.width_px == output.width_px
        && info.height_px == output.height_px
        && info.scale == output.scale
}

/// Poll gate for display enumeration.
///
/// The first [`DisplayEventGate::poll`] always refreshes. Later polls
/// refresh only when `epoch` has changed. `always` means the OS watch
/// did not start: every poll refreshes, which is the previous
/// poll-every-tick behavior, not a claim that a hotplug event was
/// observed. A physical plug or unplug is not evidenced by this type.
#[derive(Debug)]
pub struct DisplayEventGate {
    epoch: std::sync::Arc<std::sync::atomic::AtomicU64>,
    seen: u64,
    started: bool,
    always: bool,
}

impl DisplayEventGate {
    pub fn new(epoch: std::sync::Arc<std::sync::atomic::AtomicU64>, always: bool) -> Self {
        Self {
            epoch,
            seen: 0,
            started: false,
            always,
        }
    }

    pub fn epoch(&self) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
        std::sync::Arc::clone(&self.epoch)
    }

    /// True when the caller should re-enumerate.
    pub fn poll(&mut self) -> bool {
        if self.always || !self.started {
            self.started = true;
            self.seen = self.epoch.load(std::sync::atomic::Ordering::Acquire);
            return true;
        }
        let now = self.epoch.load(std::sync::atomic::Ordering::Acquire);
        if now != self.seen {
            self.seen = now;
            true
        } else {
            false
        }
    }

    pub fn bump(epoch: &std::sync::atomic::AtomicU64) {
        epoch.fetch_add(1, std::sync::atomic::Ordering::Release);
    }
}

/// UTF-16 device name with the trailing NUL cut off, as little-endian
/// bytes. An all-zero name is an empty key (no continuity).
/// The Windows backend is the caller; Linux builds keep it for tests.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn continuity_key_from_utf16(units: &[u16]) -> Vec<u8> {
    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    let mut key = Vec::with_capacity(end.saturating_mul(2));
    for unit in &units[..end] {
        key.extend_from_slice(&unit.to_le_bytes());
    }
    key
}

#[cfg(test)]
mod hotplug_id_tests {
    use super::*;

    fn keyed(key: &[u8], x: i32, w: u32, h: u32) -> EnumeratedOutput {
        EnumeratedOutput {
            continuity_key: key.to_vec(),
            origin_x: x,
            origin_y: 0,
            width_px: w,
            height_px: h,
            scale: Scale::unity(),
        }
    }

    #[test]
    fn order_change_keeps_ids_and_unplug_does_not_alias() {
        let mut ids = HotplugIds::new();
        let first = ids
            .assign(&[keyed(b"A", 0, 100, 100), keyed(b"B", 100, 80, 100)])
            .unwrap();
        let (id_a, id_b) = (first[0].id, first[1].id);
        let flipped = ids
            .assign(&[keyed(b"B", 100, 80, 100), keyed(b"A", 0, 100, 100)])
            .unwrap();
        assert_eq!(flipped[0].id, id_b);
        assert_eq!(flipped[1].id, id_a);
        // B is now the only output and would be index 0. It must
        // keep id_b, not inherit A's retired number.
        let only_b = ids.assign(&[keyed(b"B", 100, 80, 100)]).unwrap();
        assert_eq!(only_b[0].id, id_b);
        assert_ne!(only_b[0].id, id_a);
        let back = ids
            .assign(&[keyed(b"B", 100, 80, 100), keyed(b"A", 0, 100, 100)])
            .unwrap();
        assert_eq!(back[0].id, id_b);
        assert_ne!(back[1].id, id_a);
        assert_ne!(back[1].id, id_b);
    }

    #[test]
    fn resolution_change_keeps_id_replug_mints_new() {
        let mut ids = HotplugIds::new();
        let first = ids
            .assign(&[keyed(b"P", 0, 100, 100), keyed(b"S", 100, 80, 100)])
            .unwrap();
        let resized = ids
            .assign(&[keyed(b"P", 0, 100, 100), keyed(b"S", 100, 120, 100)])
            .unwrap();
        assert_eq!(resized[1].id, first[1].id);
        assert_eq!(resized[1].width_px, 120);
        let _gone = ids.assign(&[keyed(b"P", 0, 100, 100)]).unwrap();
        let back = ids
            .assign(&[keyed(b"P", 0, 100, 100), keyed(b"S", 100, 80, 100)])
            .unwrap();
        assert_eq!(back[0].id, first[0].id);
        assert_ne!(back[1].id, first[1].id);
    }

    #[test]
    fn empty_key_matches_only_unique_geometry() {
        let mut ids = HotplugIds::new();
        let first = ids
            .assign(&[keyed(b"", 0, 10, 10), keyed(b"", 10, 10, 10)])
            .unwrap();
        let again = ids
            .assign(&[keyed(b"", 0, 10, 10), keyed(b"", 10, 10, 10)])
            .unwrap();
        assert_eq!(again[0].id, first[0].id);
        assert_eq!(again[1].id, first[1].id);

        let mut ambiguous = HotplugIds::new();
        let first = ambiguous
            .assign(&[keyed(b"", 0, 10, 10), keyed(b"", 0, 10, 10)])
            .unwrap();
        let again = ambiguous
            .assign(&[keyed(b"", 0, 10, 10), keyed(b"", 0, 10, 10)])
            .unwrap();
        assert_ne!(again[0].id, first[0].id);
        assert_ne!(again[1].id, first[1].id);
        assert_ne!(again[0].id, again[1].id);
    }

    #[test]
    fn exhaustion_does_not_drop_the_live_set() {
        let mut ids = HotplugIds::new_at(u32::MAX - 1);
        let first = ids.assign(&[keyed(b"P", 0, 10, 10)]).unwrap();
        assert_eq!(first[0].id, DisplayId(u32::MAX - 1));
        let err = ids.assign(&[keyed(b"P", 0, 10, 10), keyed(b"S", 10, 10, 10)]);
        assert_eq!(err, Err(HotplugIdError::Exhausted));
        let still = ids.assign(&[keyed(b"P", 0, 10, 10)]).unwrap();
        assert_eq!(still[0].id, DisplayId(u32::MAX - 1));
    }

    #[test]
    fn utf16_name_stops_at_nul() {
        assert!(continuity_key_from_utf16(&[0, 0x41]).is_empty());
        assert_eq!(
            continuity_key_from_utf16(&[0x41, 0, 0x42]),
            vec![0x41, 0x00]
        );
    }

    #[test]
    fn display_event_gate_refreshes_once_then_only_on_epoch() {
        use std::sync::atomic::AtomicU64;
        use std::sync::Arc;
        let epoch = Arc::new(AtomicU64::new(0));
        let mut gate = DisplayEventGate::new(Arc::clone(&epoch), false);
        assert!(gate.poll(), "first poll always enumerates");
        assert!(!gate.poll(), "quiet epoch does not re-enumerate");
        DisplayEventGate::bump(&epoch);
        assert!(gate.poll(), "epoch move re-enumerates");
        assert!(!gate.poll());
        let mut fallback = DisplayEventGate::new(epoch, true);
        assert!(fallback.poll());
        assert!(
            fallback.poll(),
            "a failed OS watch falls back to polling every tick"
        );
    }
}

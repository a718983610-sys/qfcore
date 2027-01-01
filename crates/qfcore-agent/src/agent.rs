//! Agent core: registration, heartbeat, session acceptance, the
//! desktop loop (capture → encode → send; input → gate → inject),
//! file service and privacy lock, plus the QFCT/session runner.
//!
//! The core is synchronous and backend-generic so the whole loop is
//! testable on Linux with mock backends. The async runner speaks
//! QFCT v1 over the `qfcore-session` channel layer: registration by
//! device proof, heartbeat, session offer, protocol handshake
//! (credential verified by `DeviceServer` before any desktop/input/
//! file traffic flows), then the four channels. TLS identity is the
//! transport crate's pinned self-signed shape; the server
//! certificate is pinned via `--server-cert-der` in the binary.
//! ALPN is frozen `qfcore/1`; CA issuance pending product decision
//! (docs/PRODUCTION-TLS.md), pinning enforced in transport.
//! Lease (P0-09): the agent renews every `lease_renew_interval`
//! (10 s) and independently stops media/input/file and releases
//! keys at its local `lease_deadline` (30 s max) if renewals stop
//! being acknowledged — network partition, server failure or a
//! missing revocation notice cannot keep the session alive past
//! the deadline. The server's max-duration cap is separate and
//! never substitutes for this device-side lease. There is one
//! agent-side deadline (A-06): `SessionAuthorization::
//! lease_deadline_ms`, seeded from the server-granted remaining
//! lease in the offer and extended only by a LEASE_RENEW_OK bound
//! to the outstanding renewal request (session + generation +
//! sequence); handshake completion does not restart it and the
//! runner keeps no parallel Instant deadline.

use std::net::SocketAddr;
use std::time::Duration;

use crate::audio::{stamp_frame, AudioSource, MockAudioSource};
use crate::authz::{authorize_op, ProtectedOp, SessionAuthorization};
use crate::capture::{DisplayId, DisplayInfo};
use qfcore_protocol::diag::{diagnostic_bundle, HealthSnapshot, Metrics, MetricsSnapshot};
use qfcore_protocol::display_compat::{DisplaySet, PhysicalPoint};
use std::collections::{BTreeSet, HashMap};

use crate::capture::{CaptureBackend, FrameRateLimiter};
use crate::clipboard::ClipboardBackend;
use crate::codec::{EncodedFrame, FrameEncoder};
use crate::error::{AgentError, AgentResult};
use crate::files::{
    validate_download_resume, FileRequest, FileResponse, FileService, PathPolicy, TransferContext,
};
use crate::input::{InputBackend, InputEvent, InputGate, KeyCode, MouseButton, SequencedInput};
use crate::privacy::{PrivacyLock, ScreenPowerBackend};

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub server: SocketAddr,
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub capabilities: Vec<qfcore_protocol::Capability>,
    pub fps: u32,
    pub heartbeat_interval: Duration,
    pub display: DisplayId,
    /// Local lease maximum (design 30 s). Server-granted lease
    /// values are capped at this; never extended beyond it.
    pub lease_duration: Duration,
    /// Lease renewal rhythm (design 10 s).
    pub lease_renew_interval: Duration,
    /// Transparent relay (stage 3) opt-in. Default off. When on,
    /// the agent answers the controller's bound ephemeral key
    /// exchange (only inside a credential-verified session) and
    /// seals desktop/input/file end to end.
    pub transparent_relay: bool,
    /// First delay before re-registering after the server
    /// connection drops (server restart, network loss). The agent
    /// is a long-lived service: a dropped control channel must
    /// never end the process (gate-8 finding: server restart left
    /// the device offline until a human restarted the agent).
    pub reconnect_initial_delay: Duration,
    /// Cap for the exponential reconnect backoff.
    pub reconnect_max_delay: Duration,
}

impl AgentConfig {
    pub fn new(server: SocketAddr, device_name: impl Into<String>) -> Self {
        let device_name = device_name.into();
        Self {
            server,
            device_id: device_name.clone(),
            device_name,
            platform: std::env::consts::OS.to_string(),
            capabilities: vec![
                qfcore_protocol::Capability::ViewDesktop,
                qfcore_protocol::Capability::InputKeyboard,
                qfcore_protocol::Capability::InputPointer,
                qfcore_protocol::Capability::FileRead,
                qfcore_protocol::Capability::FileWrite,
                qfcore_protocol::Capability::ClipboardRead,
                qfcore_protocol::Capability::ClipboardWrite,
                qfcore_protocol::Capability::AudioListen,
            ],
            fps: qfcore_protocol::product::DEFAULT_DESKTOP_FPS,
            heartbeat_interval: Duration::from_secs(10),
            display: DisplayId(0),
            lease_duration: Duration::from_secs(30),
            lease_renew_interval: Duration::from_secs(10),
            transparent_relay: false,
            reconnect_initial_delay: Duration::from_secs(1),
            reconnect_max_delay: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentState {
    /// Not yet registered with the server.
    Idle,
    /// Registered, heartbeating, no session.
    Registered,
    /// Session active (desktop loop running).
    InSession,
    /// Transport lost; recovery (re-authentication) pending.
    TransportLost,
    /// Close decided: new operations stop immediately, cleanup
    /// sub-items (input release / privacy restore / file cancel)
    /// are being completed or retained as failed responsibilities.
    /// No new session is accepted until cleanup fully succeeds.
    Closing,
}

/// One cleanup responsibility owed when a session ends (P0-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupItem {
    InputRelease,
    PrivacyRestore,
    FileCancel,
}

impl CleanupItem {
    pub const ALL: [CleanupItem; 3] = [
        CleanupItem::InputRelease,
        CleanupItem::PrivacyRestore,
        CleanupItem::FileCancel,
    ];

    /// How a failed item is recovered (retried via
    /// [`Agent::retry_cleanup`]; completed items never repeat).
    pub const fn recovery(self) -> &'static str {
        match self {
            CleanupItem::InputRelease => {
                "retry release_all on the input backend; keys may still be pressed until it succeeds"
            }
            CleanupItem::PrivacyRestore => {
                "retry privacy reconcile to the unlocked desired state; screen may still be off until it succeeds"
            }
            CleanupItem::FileCancel => {
                "retry cancelling in-flight transfers; temp files remain until it succeeds"
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleanupStatus {
    Pending,
    Done,
    Failed {
        error: AgentError,
        recovery: &'static str,
    },
}

/// Per-item cleanup ledger. Retained on the agent after a partial
/// failure so no responsibility is lost with an early return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupReport {
    entries: Vec<(CleanupItem, CleanupStatus)>,
}

impl CleanupReport {
    fn new() -> Self {
        Self {
            entries: CleanupItem::ALL
                .into_iter()
                .map(|item| (item, CleanupStatus::Pending))
                .collect(),
        }
    }

    pub fn entries(&self) -> &[(CleanupItem, CleanupStatus)] {
        &self.entries
    }

    pub fn status(&self, item: CleanupItem) -> Option<&CleanupStatus> {
        self.entries
            .iter()
            .find(|(entry_item, _)| *entry_item == item)
            .map(|(_, status)| status)
    }

    pub fn all_done(&self) -> bool {
        self.entries
            .iter()
            .all(|(_, status)| *status == CleanupStatus::Done)
    }

    /// Any item failed and still owed (A-08: a retained failure
    /// must never be reported as success or silently dropped).
    pub fn has_failed(&self) -> bool {
        self.entries
            .iter()
            .any(|(_, status)| matches!(status, CleanupStatus::Failed { .. }))
    }

    fn set(&mut self, item: CleanupItem, status: CleanupStatus) {
        if let Some(entry) = self.entries.iter_mut().find(|(i, _)| *i == item) {
            entry.1 = status;
        }
    }

    fn summary(&self) -> String {
        self.entries
            .iter()
            .filter_map(|(item, status)| match status {
                CleanupStatus::Failed { error, .. } => Some(format!("{item:?}: {error}")),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// Display-set change event (P1-08): hotplug, resolution or DPI
/// scale change. `generation` is the new snapshot generation;
/// affected displays restart from a keyframe baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplaysChanged {
    pub generation: u64,
    pub displays: Vec<DisplayInfo>,
    pub added: Vec<DisplayId>,
    pub removed: Vec<DisplayId>,
    pub changed: Vec<DisplayId>,
}

pub struct Agent<C, I, E, S, P, B>
where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder,
    S: ScreenPowerBackend,
    P: PathPolicy,
    B: ClipboardBackend,
{
    config: AgentConfig,
    capture: C,
    input: I,
    /// Per-display encoders (P1-08): independent seq + baseline
    /// per stream; created on selection, dropped on hot-unplug or
    /// geometry/scale change (baseline rebuild).
    encoders: HashMap<DisplayId, E>,
    privacy: PrivacyLock<S>,
    files: FileService<P>,
    clipboard: B,
    /// Audio source (P1-07). Boxed trait object (not a generic
    /// parameter) so existing backend-generic signatures stay
    /// stable; defaults to the mock, the binary installs the
    /// Windows WASAPI source on Windows.
    audio: Box<dyn AudioSource>,
    audio_config: Option<qfcore_session::wire::AudioConfig>,
    audio_seq: u64,
    /// Per-display frame-rate limiters (one screen's pacing never
    /// starves another's).
    limiters: HashMap<DisplayId, FrameRateLimiter>,
    /// Current display snapshot; `None` until first enumeration.
    display_set: Option<DisplaySet>,
    /// Displays with a live frame stream (default: configured one).
    selected: BTreeSet<DisplayId>,
    gate: Option<InputGate>,
    /// Live per-operation authorization facts (P0-04); `None`
    /// outside a session, pending until the handshake verifies.
    authz: Option<SessionAuthorization>,
    state: AgentState,
    cleanup: Option<CleanupReport>,
    /// Last privacy drift check (A-05), on the caller's monotonic
    /// ms clock; `None` forces a check on the next protected op.
    last_privacy_check_ms: Option<u64>,
    heartbeats_sent: u64,
    frames_sent: u64,
    metrics: Metrics,
    started: std::time::Instant,
    last_heartbeat_ms: Option<u64>,
}

impl<C, I, E, S, P, B> Agent<C, I, E, S, P, B>
where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder + Default,
    S: ScreenPowerBackend,
    P: PathPolicy,
    B: ClipboardBackend,
{
    pub fn new(
        config: AgentConfig,
        mut capture: C,
        input: I,
        mut encoder: E,
        privacy: PrivacyLock<S>,
        files: FileService<P>,
        clipboard: B,
    ) -> AgentResult<Self> {
        // Duration extremes (spider audit A-24): a zero lease /
        // heartbeat / renewal interval would expire or spin
        // instantly, and a lease beyond the protocol maximum
        // (LEASE_MAX_MS, 30 s) would keep a session alive past
        // the design bound if renewals stop. Refuse at
        // construction instead of misbehaving per-operation.
        let lease_ms = config.lease_duration.as_millis();
        if lease_ms == 0 || lease_ms > u128::from(qfcore_protocol::LEASE_MAX_MS) {
            return Err(AgentError::State(format!(
                "lease_duration {lease_ms} ms outside 1..={} ms",
                qfcore_protocol::LEASE_MAX_MS
            )));
        }
        if config.heartbeat_interval.is_zero() || config.lease_renew_interval.is_zero() {
            return Err(AgentError::State(
                "heartbeat/lease-renew interval must be non-zero".into(),
            ));
        }
        // Note: lease_renew_interval >= lease_duration is a
        // legitimate "never renew" configuration (expiry then
        // stops the session by design), not an error.
        capture.set_frame_rate(config.fps)?;
        encoder.set_frame_rate(config.fps)?;
        let limiter = FrameRateLimiter::new(config.fps)?;
        let default_display = config.display;
        Ok(Self {
            config,
            capture,
            input,
            encoders: HashMap::from([(default_display, encoder)]),
            privacy,
            files,
            clipboard,
            audio: Box::new(MockAudioSource::new()),
            audio_config: None,
            audio_seq: 0,
            limiters: HashMap::from([(default_display, limiter)]),
            display_set: None,
            selected: BTreeSet::from([default_display]),
            gate: None,
            authz: None,
            state: AgentState::Idle,
            cleanup: None,
            last_privacy_check_ms: None,
            heartbeats_sent: 0,
            frames_sent: 0,
            metrics: Metrics::new(),
            started: std::time::Instant::now(),
            last_heartbeat_ms: None,
        })
    }

    pub const fn state(&self) -> AgentState {
        self.state
    }

    /// P1-13: metric counters snapshot.
    pub fn metrics(&self) -> MetricsSnapshot {
        self.metrics.snapshot()
    }

    /// P1-13: health snapshot; sessions_active is 1 only InSession.
    pub fn health_snapshot(&self) -> HealthSnapshot {
        HealthSnapshot {
            component: "agent".into(),
            version: qfcore_protocol::build_identity::version_line(
                "agent",
                env!("CARGO_PKG_VERSION"),
            ),
            uptime_ms: self.started.elapsed().as_millis() as u64,
            devices_online: u64::from(self.state != AgentState::Idle),
            devices_total: 1,
            sessions_active: u64::from(self.state == AgentState::InSession),
            metrics: self.metrics.snapshot(),
        }
    }

    /// P1-13: redacted diagnostic bundle (no keys/tokens/content).
    pub fn diagnostic_bundle(&self) -> String {
        diagnostic_bundle(
            &self.health_snapshot(),
            &[("device_name", &self.config.device_name)],
        )
    }

    pub fn config(&self) -> &AgentConfig {
        &self.config
    }

    pub fn capture_mut(&mut self) -> &mut C {
        &mut self.capture
    }

    pub fn input_backend(&self) -> &I {
        &self.input
    }

    pub fn input_backend_mut(&mut self) -> &mut I {
        &mut self.input
    }

    pub fn privacy_mut(&mut self) -> &mut PrivacyLock<S> {
        &mut self.privacy
    }

    pub fn privacy(&self) -> &PrivacyLock<S> {
        &self.privacy
    }

    pub fn files_mut(&mut self) -> &mut FileService<P> {
        &mut self.files
    }

    pub fn clipboard_mut(&mut self) -> &mut B {
        &mut self.clipboard
    }

    /// Install the platform audio source (binary: WASAPI on
    /// Windows; tests/mock runs keep the default mock).
    pub fn set_audio_source(&mut self, source: Box<dyn AudioSource>) {
        self.stop_audio();
        self.audio = source;
    }

    pub fn audio_active(&self) -> bool {
        self.audio_config.is_some()
    }

    /// Start the audio stream (P1-07): continuous-authorization
    /// gate first (`audio.listen`, lease, revocation,
    /// generation), then shape validation, then the source.
    /// `Err(code)` is the exact wire refusal code
    /// (`UNAUTHORIZED`/`LEASE_EXPIRED` from the gate,
    /// `AUDIO_FORMAT_UNSUPPORTED`/`FRAME_TOO_LARGE` for the
    /// shape, `AUDIO_UNAVAILABLE` from the source) — families
    /// never collapse into one another.
    pub fn start_audio(
        &mut self,
        config: qfcore_session::wire::AudioConfig,
        generation: u64,
        now_ms: u64,
    ) -> Result<qfcore_session::wire::AudioConfig, &'static str> {
        self.authorize_and_check_privacy(ProtectedOp::AudioListen, Some(generation), now_ms)
            .map_err(|e| e.protocol_code())?;
        let config = config.validate()?;
        // Restart replaces the stream: stop the old source first
        // so a failed start never leaves the old config stamped
        // over a stopped/failed source (spider audit A-21).
        self.stop_audio();
        let running = self.audio.start(config).map_err(|e| e.protocol_code())?;
        self.audio_config = Some(running);
        self.audio_seq = 0;
        Ok(running)
    }

    /// Stop the audio stream. Idempotent; also called on session
    /// close and transport loss so capture never outlives the
    /// authorization that permitted it.
    pub fn stop_audio(&mut self) {
        if self.audio_config.take().is_some() {
            self.audio.stop();
        }
    }

    /// One audio tick: gate re-checked per frame (P0-04) — lease
    /// expiry/revocation stops the stream at the next frame,
    /// not at teardown. `Ok(None)` = not streaming/no frame yet.
    pub fn pump_audio(
        &mut self,
        now_ms: u64,
    ) -> AgentResult<Option<qfcore_session::wire::AudioFrame>> {
        let Some(config) = self.audio_config else {
            return Ok(None);
        };
        // Internal pump: claim the live generation explicitly
        // (A-19: None is denied, never an implicit binding) and
        // run the privacy drift check (A-05) before any frame.
        let generation = self.authz.as_ref().map(|a| a.generation);
        if let Err(e) =
            self.authorize_and_check_privacy(ProtectedOp::AudioListen, generation, now_ms)
        {
            self.stop_audio();
            return Err(e);
        }
        match self.audio.next_pcm() {
            Ok(Some(pcm)) => {
                if pcm.len() > qfcore_session::wire::AUDIO_FRAME_MAX_BYTES {
                    self.stop_audio();
                    return Err(AgentError::Audio("FRAME_TOO_LARGE".into()));
                }
                // Exactly one 20 ms frame of the negotiated shape:
                // a short/odd block is a broken source, never
                // stamped and sent as if it were a full frame.
                if pcm.len() != config.frame_bytes() {
                    self.stop_audio();
                    return Err(AgentError::Audio(format!(
                        "audio source produced {} bytes, expected {}",
                        pcm.len(),
                        config.frame_bytes()
                    )));
                }
                let frame = stamp_frame(self.audio_seq, config, pcm);
                match self.audio_seq.checked_add(1) {
                    Some(next) => self.audio_seq = next,
                    None => {
                        // Seq space exhausted: stop rather than wrap
                        // to a seq the jitter buffer drops as late.
                        self.stop_audio();
                    }
                }
                Ok(Some(frame))
            }
            Ok(None) => Ok(None),
            Err(e) => {
                self.stop_audio();
                Err(e)
            }
        }
    }

    pub const fn heartbeats_sent(&self) -> u64 {
        self.heartbeats_sent
    }

    pub const fn frames_sent(&self) -> u64 {
        self.frames_sent
    }

    pub fn gate(&self) -> Option<&InputGate> {
        self.gate.as_ref()
    }

    /// Mark registered (the runner performs the wire registration).
    pub fn register(&mut self) -> AgentResult<()> {
        if self.state != AgentState::Idle {
            return Err(AgentError::State("already registered".into()));
        }
        self.state = AgentState::Registered;
        Ok(())
    }

    /// Current display snapshot from the capture backend.
    /// Refreshes the tracked set (hotplug-aware, P1-08).
    pub fn displays(&mut self) -> AgentResult<Vec<DisplayInfo>> {
        let _ = self.refresh_displays()?;
        Ok(self
            .display_set
            .as_ref()
            .map(|set| set.displays().to_vec())
            .unwrap_or_default())
    }

    /// Tracked display snapshot, if enumerated yet.
    pub fn display_set(&self) -> Option<&DisplaySet> {
        self.display_set.as_ref()
    }

    /// Displays with a live frame stream.
    pub fn selected_displays(&self) -> Vec<DisplayId> {
        self.selected.iter().copied().collect()
    }

    /// Re-enumerate displays and reconcile streams (P1-08
    /// hotplug / resolution / DPI scale change). Returns the
    /// change event when the set actually changed: removed or
    /// geometry/scale-changed displays lose their encoder and
    /// limiter (next frame is a fresh keyframe baseline), newly
    /// appearing displays are not auto-selected, and if every
    /// selected display vanished the primary takes over so the
    /// session never streams nothing. The backend must not recycle
    /// a departed id onto another output or onto the same output
    /// when it comes back; otherwise this match would alias.
    pub fn refresh_displays(&mut self) -> AgentResult<Option<DisplaysChanged>> {
        if !self.capture.should_refresh_displays() {
            return Ok(None);
        }
        let fresh = self.capture.displays()?;
        let new_set = match &self.display_set {
            None => DisplaySet::new(fresh)
                .map_err(|e| AgentError::Capture(format!("invalid display set: {e:?}")))?,
            Some(current) => {
                if current.displays() == fresh.as_slice() {
                    return Ok(None);
                }
                current
                    .replacing(fresh)
                    .ok_or_else(|| AgentError::Capture("display set generation exhausted".into()))?
                    .map_err(|e| AgentError::Capture(format!("invalid display set: {e:?}")))?
            }
        };
        let old: Vec<DisplayInfo> = self
            .display_set
            .as_ref()
            .map(|set| set.displays().to_vec())
            .unwrap_or_default();
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut changed = Vec::new();
        for d in new_set.displays() {
            match old.iter().find(|o| o.id == d.id) {
                None => added.push(d.id),
                Some(o) if o != d => changed.push(d.id),
                _ => {}
            }
        }
        for o in &old {
            if new_set.display(o.id).is_none() {
                removed.push(o.id);
            }
        }
        for id in removed.iter().chain(&changed) {
            self.encoders.remove(id);
            self.limiters.remove(id);
        }
        self.selected.retain(|id| new_set.display(*id).is_some());
        if self.selected.is_empty() {
            self.selected.insert(new_set.primary().id);
        }
        let event = DisplaysChanged {
            generation: new_set.generation(),
            displays: new_set.displays().to_vec(),
            added,
            removed,
            changed,
        };
        self.display_set = Some(new_set);
        Ok(Some(event))
    }

    fn display_encoder(&mut self, display: DisplayId) -> AgentResult<&mut E> {
        use std::collections::hash_map::Entry;
        match self.encoders.entry(display) {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(entry) => {
                let mut encoder = E::default();
                encoder.reset();
                encoder.set_frame_rate(self.config.fps)?;
                Ok(entry.insert(encoder))
            }
        }
    }

    /// Start/stop one display's independent frame stream
    /// (controller `SELECT_DISPLAY`). Enabling a display starts
    /// its seq at 0 with a keyframe; unknown ids are refused.
    /// Core-guarded (spider audit A-18): the same continuous
    /// authorization as viewing the desktop — a pending, revoked,
    /// expired or view-less session cannot reshape the streams
    /// by calling the core directly, bypassing the runner gate.
    pub fn select_display(
        &mut self,
        display: DisplayId,
        enabled: bool,
        now_ms: u64,
    ) -> AgentResult<()> {
        let generation = self.authz.as_ref().map(|a| a.generation);
        self.authorize_and_check_privacy(ProtectedOp::ViewDesktop, generation, now_ms)?;
        let _ = self.refresh_displays()?;
        let known = self
            .display_set
            .as_ref()
            .is_some_and(|set| set.display(display).is_some());
        if !known {
            return Err(AgentError::Capture(format!("unknown display {display}")));
        }
        if enabled {
            self.display_encoder(display)?;
            self.selected.insert(display);
            if let Ok(limiter) = FrameRateLimiter::new(self.config.fps) {
                self.limiters.entry(display).or_insert(limiter);
            }
        } else {
            self.selected.remove(&display);
            self.encoders.remove(&display);
            self.limiters.remove(&display);
        }
        Ok(())
    }

    /// Force the next desktop frame of every selected display to
    /// be a keyframe.
    pub fn request_keyframe(&mut self) {
        for encoder in self.encoders.values_mut() {
            encoder.request_keyframe();
        }
    }

    /// Force one display's next frame to be a keyframe.
    pub fn request_keyframe_display(&mut self, display: DisplayId) {
        if let Some(encoder) = self.encoders.get_mut(&display) {
            encoder.request_keyframe();
        }
    }

    fn reset_streams(&mut self) {
        for encoder in self.encoders.values_mut() {
            encoder.reset();
        }
        for limiter in self.limiters.values_mut() {
            limiter.reset();
        }
    }

    /// A-09/A-17: display selection is session-scoped. Every
    /// session boundary (accept, close, revoke, transport loss)
    /// returns to the primary display only and drops per-display
    /// encoder/limiter state, so a later session never streams
    /// displays the previous controller selected.
    fn reset_selection(&mut self) {
        let primary = self
            .display_set
            .as_ref()
            .map(|set| set.primary().id)
            .unwrap_or(self.config.display);
        self.selected = BTreeSet::from([primary]);
        self.encoders.clear();
        self.limiters.clear();
    }

    /// Heartbeat due? Produces the payload and records the send.
    /// Heartbeats never refresh any idle/lease timer (protocol rule);
    /// they only prove liveness.
    pub fn heartbeat(&mut self, now_ms: u64) -> Option<u64> {
        if matches!(self.state, AgentState::Idle) {
            return None;
        }
        let interval = self.config.heartbeat_interval.as_millis() as u64;
        let due = match self.last_heartbeat_ms {
            None => true,
            Some(last) => now_ms.saturating_sub(last) >= interval,
        };
        if !due {
            return None;
        }
        self.last_heartbeat_ms = Some(now_ms);
        self.heartbeats_sent = self.heartbeats_sent.saturating_add(1);
        Some(self.heartbeats_sent)
    }

    /// Accept a session offered by the server. Privacy lock engages
    /// first when required; if it faults, the session is refused
    /// (fail-closed), no input gate is created, and the privacy
    /// lock rolls back so the next offer can retry (A-04).
    /// `granted_lease_ms` is the server's remaining lease for this
    /// session at offer time (A-06 single clock): the deadline is
    /// fixed here, capped at the local maximum, and a zero grant
    /// (already expired at the server) refuses the offer before
    /// anything engages.
    pub fn accept_session(
        &mut self,
        session_id: [u8; 16],
        generation: u64,
        lock_required: bool,
        granted_lease_ms: u64,
        now_ms: u64,
    ) -> AgentResult<()> {
        if self.state != AgentState::Registered {
            return Err(AgentError::State(format!(
                "cannot accept session in state {:?}",
                self.state
            )));
        }
        if granted_lease_ms == 0 {
            return Err(AgentError::State("offer carries no remaining lease".into()));
        }
        // Generation 0 is the registration-proof sentinel and
        // u64::MAX can never advance for recovery (A-24).
        if generation == 0 || generation == u64::MAX {
            return Err(AgentError::State(format!(
                "invalid session generation {generation}"
            )));
        }
        if self.cleanup.as_ref().is_some_and(|r| r.has_failed()) {
            // A retained cleanup failure is still owed (A-08);
            // never discard the ledger by starting over it.
            return Err(AgentError::Cleanup(
                self.cleanup.as_ref().expect("checked").summary(),
            ));
        }
        self.privacy.on_session_start(lock_required)?;
        // Pending authorization: no protected operation may execute
        // until the credential handshake verifies (P0-04).
        let capped = granted_lease_ms.min(self.config.lease_duration.as_millis() as u64);
        self.authz = Some(SessionAuthorization::pending(
            session_id,
            generation,
            now_ms.saturating_add(capped),
            lock_required,
        ));
        self.cleanup = None;
        self.last_privacy_check_ms = None;
        self.gate = Some(InputGate::new(generation));
        let _ = self.refresh_displays();
        self.reset_selection();
        self.reset_streams();
        self.state = AgentState::InSession;
        Ok(())
    }

    /// Handshake verified: activate continuous authorization with
    /// the credential's granted capabilities. The lease deadline
    /// fixed at offer acceptance stands (A-06); a handshake that
    /// completes at/after it does not resurrect the session.
    pub fn mark_authorized(
        &mut self,
        granted: Vec<qfcore_protocol::Capability>,
        now_ms: u64,
    ) -> AgentResult<()> {
        // Core guard (A-18): activation is only the pending ->
        // authorized transition of a live session. Re-marking an
        // already-authorized session would silently replace its
        // granted capabilities without a fresh handshake, and
        // marking a revoked/expired pending session would revive
        // it; both are refused. Recovery resets `authorized`
        // first, so its fresh handshake still lands here. The
        // lease deadline fixed at offer acceptance stands
        // (A-06 single clock): activation never mints a fresh
        // deadline the server does not share.
        if self.state != AgentState::InSession {
            return Err(AgentError::State(format!(
                "cannot authorize in state {:?}",
                self.state
            )));
        }
        match self.authz.as_mut() {
            Some(authz) if authz.revoked => {
                Err(AgentError::Unauthorized(crate::authz::AuthzDeny::Revoked))
            }
            Some(authz) if authz.authorized => Err(AgentError::State(
                "session already authorized; capability change needs a fresh handshake".into(),
            )),
            Some(authz) if now_ms >= authz.lease_deadline_ms => Err(AgentError::Unauthorized(
                crate::authz::AuthzDeny::LeaseExpired,
            )),
            Some(authz) => {
                authz.activate(granted);
                Ok(())
            }
            None => Err(AgentError::State("no pending session to authorize".into())),
        }
    }

    /// Lease renewal acknowledged: extend the single authorization
    /// deadline (capped at the local maximum, never beyond).
    /// Returns false and changes nothing when the renewal cannot
    /// legitimately extend: no session, not yet authorized,
    /// revoked, already expired (a late/replayed OK never
    /// resurrects a dead lease, A-06), or a zero grant. The
    /// runner additionally binds the OK to the outstanding
    /// renewal request before calling this.
    pub fn renew_lease(&mut self, now_ms: u64, granted_lease_ms: u64) -> bool {
        if self.state != AgentState::InSession || granted_lease_ms == 0 {
            return false;
        }
        let Some(authz) = self.authz.as_mut() else {
            return false;
        };
        if !authz.authorized || authz.revoked || now_ms >= authz.lease_deadline_ms {
            return false;
        }
        let capped = granted_lease_ms.min(self.config.lease_duration.as_millis() as u64);
        authz.lease_deadline_ms = now_ms.saturating_add(capped);
        true
    }

    /// The single lease deadline (A-06), if a session exists.
    pub fn lease_deadline_ms(&self) -> Option<u64> {
        self.authz.as_ref().map(|a| a.lease_deadline_ms)
    }

    /// Revocation received: every subsequent protected operation
    /// is denied at the gate, even before teardown completes.
    /// Revocation: deny every later protected operation at the
    /// gate, and stop media, input and files immediately. The gate
    /// flag alone left in-flight transfers, pressed keys and audio
    /// running until a later teardown (A-13). `files.revoke_all`
    /// withdraws both file grants and tombstones transfers; it is
    /// the production revocation path, not only a test helper.
    pub fn revoke_authorization(&mut self) {
        if let Some(authz) = self.authz.as_mut() {
            authz.revoked = true;
        }
        self.stop_audio();
        self.reset_selection();
        self.reset_streams();
        self.files.revoke_all();
        // Ledger accuracy (A-08): file cancellation already ran
        // above, so mark it Done instead of leaving it Pending
        // for a redundant close-time repeat; input release is
        // recorded (and skipped if a prior release succeeded).
        // PrivacyRestore stays Pending: it is owed at close, and
        // unlocking mid-teardown would expose the panel early.
        let mut report = self.cleanup.take().unwrap_or_else(CleanupReport::new);
        report.set(CleanupItem::FileCancel, CleanupStatus::Done);
        self.cleanup = Some(report);
        self.record_input_release();
    }

    pub fn authorization(&self) -> Option<&SessionAuthorization> {
        self.authz.as_ref()
    }

    /// The single per-operation gate (P0-04). Every execution
    /// entry point calls this immediately before executing.
    /// Privacy linkage (A-05): when the session requires the
    /// lock (or the lock is engaged), a lock that is not
    /// actually `Locked` — faulted, transitional, or never
    /// engaged — denies the operation instead of letting media/
    /// input/file flow under a privacy claim that is false.
    /// Recovery is exempt: it re-applies the offer's
    /// `lock_required` itself.
    pub fn authorize_op(
        &self,
        op: ProtectedOp,
        generation: Option<u64>,
        now_ms: u64,
    ) -> AgentResult<()> {
        authorize_op(self.state, self.authz.as_ref(), op, generation, now_ms)?;
        if op != ProtectedOp::Recover {
            let lock_required = self.authz.as_ref().is_some_and(|a| a.lock_required);
            if (lock_required || self.privacy.desired_locked()) && !self.privacy.is_locked() {
                return Err(AgentError::Privacy(format!(
                    "privacy lock required but state is {}",
                    self.privacy.state().as_str()
                )));
            }
        }
        Ok(())
    }

    /// Privacy drift monitoring (A-05): at most once per second
    /// on the caller's clock, re-assert the desired panel state
    /// (external wake, backend drift) before a protected
    /// operation executes. Repair failure faults the lock and
    /// stops the subsystems that would leak (audio, desktop
    /// streams, pressed keys — recorded in the cleanup ledger);
    /// the caller denies the operation. Between checks the
    /// `authorize_op` state check still denies a faulted lock,
    /// so the exposure window is one check interval of physical
    /// drift, never an unbounded false-privacy session.
    pub fn check_privacy_drift(&mut self, now_ms: u64) -> AgentResult<()> {
        const PRIVACY_CHECK_INTERVAL_MS: u64 = 1_000;
        if self.state != AgentState::InSession {
            return Ok(());
        }
        let lock_required = self.authz.as_ref().is_some_and(|a| a.lock_required);
        if !lock_required && !self.privacy.desired_locked() {
            return Ok(());
        }
        let due = match self.last_privacy_check_ms {
            None => true,
            Some(last) => now_ms.saturating_sub(last) >= PRIVACY_CHECK_INTERVAL_MS,
        };
        if !due {
            return if self.privacy.is_locked() {
                Ok(())
            } else {
                Err(AgentError::Privacy(format!(
                    "privacy lock required but state is {}",
                    self.privacy.state().as_str()
                )))
            };
        }
        self.last_privacy_check_ms = Some(now_ms);
        let result = if lock_required && !self.privacy.desired_locked() {
            self.privacy.apply_desired(true)
        } else {
            self.privacy.check_and_repair()
        };
        match result {
            Ok(_) if self.privacy.is_locked() => Ok(()),
            Ok(_) => Err(AgentError::Privacy(format!(
                "privacy lock required but state is {}",
                self.privacy.state().as_str()
            ))),
            Err(e) => {
                // Linkage: stop everything that could leak or
                // act while privacy is unproven. Authorization
                // itself is not revoked — a later successful
                // drift check (backend recovered) resumes the
                // session; teardown still restores the panel.
                self.stop_audio();
                self.reset_streams();
                self.record_input_release();
                Err(e.into())
            }
        }
    }

    /// Authorization gate plus privacy drift repair (A-05), the
    /// combination every protected execution entry point uses:
    /// gate first; on a privacy-state denial, attempt one
    /// (throttled) drift repair and re-check, so a recovered
    /// backend resumes the session instead of bricking it; on
    /// gate success, run the drift check before executing so
    /// physical drift is repaired before anything leaks.
    pub fn authorize_and_check_privacy(
        &mut self,
        op: ProtectedOp,
        generation: Option<u64>,
        now_ms: u64,
    ) -> AgentResult<()> {
        match self.authorize_op(op, generation, now_ms) {
            Ok(()) => self.check_privacy_drift(now_ms),
            Err(AgentError::Privacy(_)) => {
                self.check_privacy_drift(now_ms)?;
                self.authorize_op(op, generation, now_ms)
            }
            Err(e) => Err(e),
        }
    }

    /// Release pressed keys and record the outcome in the
    /// cleanup ledger (A-08): success is `Done` and never
    /// repeated by a later close; failure stays owed. Skips the
    /// backend call when a previous release already succeeded.
    fn record_input_release(&mut self) {
        let mut report = self.cleanup.take().unwrap_or_else(CleanupReport::new);
        if report.status(CleanupItem::InputRelease) != Some(&CleanupStatus::Done) {
            let release = self.input.release_all();
            report.set(
                CleanupItem::InputRelease,
                match release {
                    Ok(()) => CleanupStatus::Done,
                    Err(error) => CleanupStatus::Failed {
                        error,
                        recovery: CleanupItem::InputRelease.recovery(),
                    },
                },
            );
        }
        self.cleanup = Some(report);
    }

    /// End the session cleanly: the close decision is unique and
    /// immediate (state `Closing`, new operations refused), then
    /// every cleanup sub-item is attempted and individually
    /// recorded. A partial failure retains the ledger
    /// ([`Agent::cleanup_report`]) and the agent stays `Closing`
    /// until [`Agent::retry_cleanup`] completes the failed items;
    /// completed items are never repeated.
    pub fn end_session(&mut self) -> AgentResult<()> {
        match self.state {
            AgentState::InSession | AgentState::Closing => self.close_session(),
            _ => Err(AgentError::State("no active session".into())),
        }
    }

    /// The retained cleanup ledger, if a close is in progress or
    /// the last close left failed items (kept after full success
    /// until the next session starts, for inspection).
    pub fn cleanup_report(&self) -> Option<&CleanupReport> {
        self.cleanup.as_ref()
    }

    /// Retry only the pending/failed cleanup items. Completed
    /// items are not repeated. On full success the agent returns
    /// to `Registered`.
    ///
    /// Outside `Closing` (A-08): a retained failed input release
    /// (revocation / transport loss / privacy fault) is retried
    /// in place — unsticking keys is always safe — and any
    /// remaining failure is returned as an error, never reported
    /// as a successful empty report. Privacy restore is not
    /// attempted mid-session; it stays owed until close.
    pub fn retry_cleanup(&mut self) -> AgentResult<CleanupReport> {
        if self.state != AgentState::Closing {
            let input_failed = matches!(
                self.cleanup
                    .as_ref()
                    .and_then(|r| r.status(CleanupItem::InputRelease)),
                Some(CleanupStatus::Failed { .. })
            );
            if input_failed {
                // record_input_release retries Failed items and
                // skips only Done ones.
                self.record_input_release();
            }
            let report = self.cleanup.clone().unwrap_or_else(CleanupReport::new);
            if report.has_failed() {
                return Err(AgentError::Cleanup(report.summary()));
            }
            return Ok(report);
        }
        self.run_cleanup()?;
        Ok(self.cleanup.clone().expect("ledger exists while closing"))
    }

    fn close_session(&mut self) -> AgentResult<()> {
        if self.state != AgentState::Closing {
            // Unique close decision: stop new operations first.
            self.state = AgentState::Closing;
            if let Some(gate) = self.gate.as_mut() {
                gate.close();
            }
            self.gate = None;
            self.authz = None;
            self.stop_audio();
            self.reset_streams();
            self.last_privacy_check_ms = None;
            self.reset_selection();
            if self.cleanup.is_none() {
                self.cleanup = Some(CleanupReport::new());
            }
        }
        self.run_cleanup()
    }

    fn run_cleanup(&mut self) -> AgentResult<()> {
        let mut report = self.cleanup.take().unwrap_or_else(CleanupReport::new);
        for item in CleanupItem::ALL {
            if report.status(item) == Some(&CleanupStatus::Done) {
                continue;
            }
            let result = match item {
                CleanupItem::InputRelease => self.input.release_all(),
                CleanupItem::PrivacyRestore => self.restore_privacy(),
                CleanupItem::FileCancel => {
                    // Ledger item covers both: cancel in-flight
                    // transfers and terminate every bound transfer
                    // context (temp files removed, ids tombstoned,
                    // session context dropped) — P0-13 + P0-17.
                    self.files.cancel_all_transfers();
                    self.files.clear_session_context();
                    Ok(())
                }
            };
            report.set(
                item,
                match result {
                    Ok(()) => CleanupStatus::Done,
                    Err(error) => CleanupStatus::Failed {
                        error,
                        recovery: item.recovery(),
                    },
                },
            );
        }
        let all_done = report.all_done();
        let summary = report.summary();
        self.cleanup = Some(report);
        if all_done {
            self.state = AgentState::Registered;
            Ok(())
        } else {
            // Stay Closing: no new session, responsibilities kept.
            Err(AgentError::Cleanup(summary))
        }
    }

    fn restore_privacy(&mut self) -> AgentResult<()> {
        // One attempt per cleanup run; a failure is recorded and
        // retried by retry_cleanup. on_session_end drives the
        // panel on from every state including Faulted (A-04/A-08)
        // and verifies the reported state.
        self.privacy.on_session_end()?;
        Ok(())
    }

    /// Agent shutdown: terminate every transfer context (temp
    /// files removed, ids tombstoned) before exit.
    pub fn shutdown_files(&mut self) {
        self.files.shutdown();
    }

    /// One desktop-loop tick for every selected display (P1-08):
    /// each stream captures/encodes on its own limiter, seq space
    /// and baseline. A display whose capture/encode fails yields
    /// no frame for that display only and does not advance its
    /// seq; other displays still flow.
    pub fn pump_frames(&mut self, now_ms: u64) -> AgentResult<Vec<EncodedFrame>> {
        let generation = self.authz.as_ref().map(|a| a.generation);
        self.authorize_and_check_privacy(ProtectedOp::ViewDesktop, generation, now_ms)?;
        let _ = self.refresh_displays()?;
        let mut out = Vec::new();
        for display in self.selected.iter().copied().collect::<Vec<_>>() {
            let limiter = match self.limiters.get_mut(&display) {
                Some(limiter) => limiter,
                None => {
                    let limiter = FrameRateLimiter::new(self.config.fps)?;
                    self.limiters.entry(display).or_insert(limiter)
                }
            };
            if !limiter.try_acquire(now_ms) {
                continue;
            }
            let raw = match self.capture.capture(display, now_ms) {
                Ok(raw) => raw,
                Err(_) => continue,
            };
            let Ok(encoder) = self.display_encoder(display) else {
                continue;
            };
            if let Ok(encoded) = encoder.encode(&raw) {
                self.frames_sent = self.frames_sent.saturating_add(1);
                out.push(encoded);
            }
        }
        Ok(out)
    }

    /// Single-frame convenience over [`Agent::pump_frames`]
    /// (first due frame; multi-display callers use pump_frames).
    pub fn pump_frame(&mut self, now_ms: u64) -> AgentResult<Option<EncodedFrame>> {
        Ok(self.pump_frames(now_ms)?.into_iter().next())
    }

    /// Handle one sequenced controller input: gate first (generation
    /// and strict seq), then inject, then confirm. A rejected input
    /// is never injected.
    pub fn handle_input(&mut self, input: SequencedInput, now_ms: u64) -> AgentResult<()> {
        // Continuous authorization before the sequence gate: a
        // revoked/expired/stale-generation context never injects.
        // ReleaseAll is a safety operation: either input capability
        // suffices, all other facts still checked.
        let op = if input.event.is_pointer() {
            ProtectedOp::Pointer
        } else {
            ProtectedOp::Keyboard
        };
        let release_all = matches!(input.event, InputEvent::ReleaseAll);
        match self.authorize_op(op, Some(input.generation), now_ms) {
            Ok(()) => {}
            Err(AgentError::Unauthorized(crate::authz::AuthzDeny::CapabilityMissing))
                if release_all =>
            {
                let other = if op == ProtectedOp::Keyboard {
                    ProtectedOp::Pointer
                } else {
                    ProtectedOp::Keyboard
                };
                match self.authorize_op(other, Some(input.generation), now_ms) {
                    Ok(()) => {}
                    // ReleaseAll is a safety operation: a privacy
                    // fault must not keep keys pressed.
                    Err(AgentError::Privacy(_)) => {}
                    Err(e) => return Err(e),
                }
            }
            // Same safety exemption on the primary capability.
            Err(AgentError::Privacy(_)) if release_all => {}
            Err(AgentError::Privacy(_)) => {
                // Faulted lock: one throttled repair attempt,
                // then the gate decides again (A-05).
                self.check_privacy_drift(now_ms)?;
                self.authorize_op(op, Some(input.generation), now_ms)?;
            }
            Err(e) => return Err(e),
        }
        // Privacy drift (A-05) before injection; a repair failure
        // denies the input (seq unconsumed, retryable) — except
        // ReleaseAll, which proceeds to unstick keys.
        if release_all {
            let _ = self.check_privacy_drift(now_ms);
        } else {
            self.check_privacy_drift(now_ms)?;
        }
        // P1-08 landing validation: a pointer event claiming a
        // display must land inside that display's *current*
        // rectangle (negative origins included). A stale display
        // (hot-unplugged) or an out-of-rectangle landing is
        // refused before the sequence gate, never injected at a
        // guessed position.
        if let (Some(display), Some((x, y))) = (input.display, input.event.landing()) {
            let _ = self.refresh_displays();
            let inside = self
                .display_set
                .as_ref()
                .and_then(|set| set.display(display))
                .is_some_and(|d| d.contains(PhysicalPoint { x, y }));
            if !inside {
                return Err(AgentError::Input(format!(
                    "pointer landing ({x},{y}) outside {display}"
                )));
            }
        }
        let gate = self
            .gate
            .as_mut()
            .ok_or_else(|| AgentError::State("no input gate".into()))?;
        gate.accept(&input)?;
        let seq = input.input_seq;
        if let Err(e) = self.input.inject(&input.event) {
            if self.input.failed_before_dispatch() {
                gate.rollback(seq);
            } else {
                // A partial insert or lost completion could already have
                // changed the desktop. Fence the entire generation before
                // best-effort release, even if release itself fails.
                gate.on_transport_lost();
                let release = self.input.release_all();
                let detail = match release {
                    Ok(()) => format!(
                        "input effect unconfirmed ({e}); input generation fenced and release attempted"
                    ),
                    Err(release_error) => format!(
                        "input effect unconfirmed ({e}); release also failed: {release_error}"
                    ),
                };
                return Err(AgentError::InputUnconfirmed(detail));
            }
            return Err(e);
        }
        if let Some(gate) = self.gate.as_mut() {
            gate.confirm(seq);
        }
        Ok(())
    }

    pub fn handle_file(&mut self, request: FileRequest, now_ms: u64) -> AgentResult<FileResponse> {
        let op = match &request {
            FileRequest::ListDir { .. } | FileRequest::Download { .. } => ProtectedOp::FileRead,
            FileRequest::UploadBegin { .. }
            | FileRequest::UploadChunk { .. }
            | FileRequest::UploadFinish { .. }
            | FileRequest::UploadCancel { .. } => ProtectedOp::FileWrite,
        };
        let generation = self.authz.as_ref().map(|a| a.generation);
        self.authorize_and_check_privacy(op, generation, now_ms)?;
        self.files.handle(request)
    }

    /// Clipboard read through the core gate (A-18/A-21): the
    /// runner no longer reaches the backend directly. Every
    /// format passes the same `clipboard.read` gate and its own
    /// size cap; oversize/malformed local content is an explicit
    /// refusal, never a truncated transfer.
    pub fn clipboard_read_format(
        &mut self,
        format: u8,
        generation: u64,
        now_ms: u64,
    ) -> AgentResult<Vec<u8>> {
        self.authorize_and_check_privacy(ProtectedOp::ClipboardRead, Some(generation), now_ms)?;
        let data = match format {
            qfcore_session::wire::clipboard_format::TEXT => {
                self.clipboard.read_text()?.into_bytes()
            }
            qfcore_session::wire::clipboard_format::IMAGE => self.clipboard.read_image()?,
            qfcore_session::wire::clipboard_format::FILE_LIST => {
                let paths = self.clipboard.read_file_list()?;
                qfcore_session::wire::encode_clipboard_file_list(&paths)
                    .map_err(|code| AgentError::Clipboard(code.into()))?
            }
            _ => return Err(AgentError::Clipboard("CLIPBOARD_FORMAT_UNSUPPORTED".into())),
        };
        qfcore_session::wire::validate_clipboard_payload(format, &data)
            .map_err(|code| AgentError::Clipboard(code.into()))?;
        Ok(data)
    }

    pub fn clipboard_read(&mut self, generation: u64, now_ms: u64) -> AgentResult<String> {
        let data = self.clipboard_read_format(
            qfcore_session::wire::clipboard_format::TEXT,
            generation,
            now_ms,
        )?;
        String::from_utf8(data).map_err(|_| AgentError::Clipboard("MALFORMED_FRAME".into()))
    }

    /// Clipboard write through the core gate (A-18/A-21), same
    /// `clipboard.write` gate for every format. Validation runs
    /// before the backend is touched, so a refused write leaves
    /// the local clipboard unchanged.
    pub fn clipboard_write_format(
        &mut self,
        format: u8,
        data: &[u8],
        generation: u64,
        now_ms: u64,
    ) -> AgentResult<()> {
        self.authorize_and_check_privacy(ProtectedOp::ClipboardWrite, Some(generation), now_ms)?;
        qfcore_session::wire::validate_clipboard_payload(format, data)
            .map_err(|code| AgentError::Clipboard(code.into()))?;
        match format {
            qfcore_session::wire::clipboard_format::TEXT => {
                let text = std::str::from_utf8(data)
                    .map_err(|_| AgentError::Clipboard("MALFORMED_FRAME".into()))?;
                self.clipboard.write_text(text)
            }
            qfcore_session::wire::clipboard_format::IMAGE => self.clipboard.write_image(data),
            qfcore_session::wire::clipboard_format::FILE_LIST => {
                let paths = qfcore_session::wire::decode_clipboard_file_list(data)
                    .map_err(|code| AgentError::Clipboard(code.into()))?;
                self.clipboard.write_file_list(&paths)
            }
            _ => Err(AgentError::Clipboard("CLIPBOARD_FORMAT_UNSUPPORTED".into())),
        }
    }

    pub fn clipboard_write(&mut self, text: &str, generation: u64, now_ms: u64) -> AgentResult<()> {
        self.clipboard_write_format(
            qfcore_session::wire::clipboard_format::TEXT,
            text.as_bytes(),
            generation,
            now_ms,
        )
    }

    /// Transport lost mid-session: stop input at once, drop
    /// unconfirmed inputs (never replayed), release pressed keys.
    /// The privacy lock stays as-is (panel remains off) until the
    /// session is recovered or ended.
    pub fn on_transport_lost(&mut self) -> u64 {
        // Transfers bind session+generation: transport loss
        // terminates them; recovery (generation+1) starts fresh
        // transfer ids, never resumes the old contexts (P0-17).
        self.files.clear_session_context();
        self.stop_audio();
        self.reset_selection();
        let dropped = match self.gate.as_mut() {
            Some(gate) => gate.on_transport_lost(),
            None => 0,
        };
        // Ledger (A-08): file contexts were terminated above, so
        // FileCancel is Done, not Pending; a failed input release
        // is a retained responsibility the eventual close (or a
        // retry_cleanup while transport-lost) retries, and a
        // success is Done and never repeated. PrivacyRestore
        // stays Pending — owed only if the session ends instead
        // of recovering.
        let mut report = self.cleanup.take().unwrap_or_else(CleanupReport::new);
        report.set(CleanupItem::FileCancel, CleanupStatus::Done);
        self.cleanup = Some(report);
        self.record_input_release();
        if self.state == AgentState::InSession {
            self.state = AgentState::TransportLost;
        }
        dropped
    }

    /// Recovery after re-authentication (protocol recovery semantics:
    /// generation +1 or more, fresh sequence space, keyframe first,
    /// unconfirmed inputs from the old generation stay dropped).
    ///
    /// Atomic (spider audit A-07): every fallible step — retained
    /// input release, gate generation pre-check, applying the new
    /// offer's `lock_required` to the physical panel (A-05) —
    /// runs before any commit. On failure the agent is exactly
    /// as before the attempt (old generation, old lease, ledger
    /// retained, still `TransportLost`), so the same generation
    /// can be retried once the backend recovers instead of dying
    /// as `StaleGeneration` against a half-advanced authz.
    /// `granted_lease_ms` is the server's remaining lease for the
    /// recovered session (A-06 single clock), capped locally.
    pub fn on_recovered(
        &mut self,
        new_generation: u64,
        lock_required: bool,
        granted_lease_ms: u64,
        now_ms: u64,
    ) -> AgentResult<()> {
        // Recovery is itself a protected operation: live, unrevoked,
        // lease-valid authorization and a strictly advancing
        // generation, checked before anything resumes (P0-04).
        self.authorize_op(ProtectedOp::Recover, Some(new_generation), now_ms)?;
        if granted_lease_ms == 0 {
            return Err(AgentError::State(
                "recovery offer carries no remaining lease".into(),
            ));
        }
        // Gate pre-check without mutating: a desynced gate must
        // fail the recovery before anything else moves.
        let gate = self
            .gate
            .as_ref()
            .ok_or_else(|| AgentError::State("no input gate".into()))?;
        if new_generation <= gate.generation() {
            return Err(AgentError::InputSequence(format!(
                "recovery generation {new_generation} must exceed {}",
                gate.generation()
            )));
        }
        // A retained failed input release must complete before new
        // input is accepted (fail-closed). Success updates the
        // ledger in place; the ledger itself is only discarded
        // at commit, so a later failure keeps every record.
        let release_failed = matches!(
            self.cleanup
                .as_ref()
                .and_then(|r| r.status(CleanupItem::InputRelease)),
            Some(CleanupStatus::Failed { .. })
        );
        if release_failed {
            self.record_input_release();
            if matches!(
                self.cleanup
                    .as_ref()
                    .and_then(|r| r.status(CleanupItem::InputRelease)),
                Some(CleanupStatus::Failed { .. })
            ) {
                let summary = self.cleanup.as_ref().expect("ledger retained").summary();
                return Err(AgentError::Cleanup(summary));
            }
        }
        // Apply the recovery offer's privacy requirement before
        // committing (A-05): engage if now required, release if
        // no longer required, verify either way. Failure leaves
        // authz/gate/state untouched for a same-generation retry.
        self.privacy.apply_desired(lock_required)?;
        // ---- commit point: nothing below can fail ----
        self.cleanup = None;
        self.last_privacy_check_ms = None;
        let gate = self.gate.as_mut().expect("gate pre-checked");
        gate.on_recovered(new_generation)
            .expect("gate generation pre-checked");
        if let Some(authz) = self.authz.as_mut() {
            authz.generation = new_generation;
            let capped = granted_lease_ms.min(self.config.lease_duration.as_millis() as u64);
            authz.lease_deadline_ms = now_ms.saturating_add(capped);
            authz.lock_required = lock_required;
            // The old generation's handshake does not authorize
            // the new one: back to pending until the fresh
            // credential handshake verifies (`mark_authorized`).
            // Otherwise frames pump before the controller's new
            // relay/decoder exist, the seq-0 keyframe is dropped
            // from the bounded desktop queue, and the first delta
            // arrives as a FrameGap (CI fix8).
            authz.authorized = false;
            authz.granted.clear();
        }
        self.reset_streams();
        self.state = AgentState::InSession;
        Ok(())
    }

    /// Give up recovery: same unique close decision and cleanup
    /// ledger as [`Agent::end_session`].
    pub fn abandon_session(&mut self) -> AgentResult<()> {
        match self.state {
            AgentState::InSession | AgentState::TransportLost | AgentState::Closing => {
                self.close_session()
            }
            AgentState::Idle | AgentState::Registered => Ok(()),
        }
    }

    /// Reset to `Idle` so the runner can re-register on a fresh
    /// connection after the server connection dropped. Any live
    /// session is abandoned through the same cleanup ledger as a
    /// normal close; if cleanup still owes a failed item the
    /// error is returned and the agent stays `Closing` — the
    /// runner retries instead of re-registering over a retained
    /// responsibility (pressed keys, privacy restore, file
    /// cancel). Authorization, input gate, streams, selection
    /// and file session contexts never survive into the next
    /// registration.
    pub fn prepare_for_reconnect(&mut self) -> AgentResult<()> {
        match self.state {
            AgentState::InSession | AgentState::TransportLost | AgentState::Closing => {
                self.close_session()?;
            }
            AgentState::Idle | AgentState::Registered => {}
        }
        self.authz = None;
        self.gate = None;
        self.stop_audio();
        self.reset_streams();
        self.reset_selection();
        self.files.clear_session_context();
        self.last_privacy_check_ms = None;
        self.state = AgentState::Idle;
        Ok(())
    }
}

/// Identity material for the runner. In production the device key
/// lives in the platform key store and the issuer key is pinned by
/// provisioning; the binary's `--test-keys` mode supplies the
/// protocol test keys (development only).
#[derive(Clone)]
pub struct AgentIdentity {
    pub device_key: p256::ecdsa::SigningKey,
    pub issuer_verifying_key: ed25519_dalek::VerifyingKey,
}

use qfcore_protocol::handshake::{
    DeviceParams, DeviceServer, HandshakeChannel, HandshakeConfig, HandshakeError,
};
use qfcore_protocol::signature::{
    device_kid_from_uncompressed_point, sign_device_proof, DeviceProofPayloadV1, DeviceProofPurpose,
};
use qfcore_protocol::Capability;
use qfcore_session::wire::{
    msg, read_audio_config, write_audio_config, AudioConfig, InputReceipt, Reader, Writer,
    AUDIO_FRAME_MS, DESKTOP_CHUNK_DATA_MAX_BYTES, MAX_DESKTOP_ENCODED_BYTES, TAG_HANDSHAKE_FRAME,
    TAG_RELAY_KEY_FRAME,
};
use qfcore_session::{ChannelKind, ChannelReceiver, ChannelSender, Message, Session};
use qfcore_transport::{QuicEndpoint, TestTls};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::Arc;
use tokio::sync::mpsc;

fn desktop_base_seq(frame: &EncodedFrame) -> u64 {
    if frame.keyframe {
        frame.frame_seq
    } else {
        frame.frame_seq.saturating_sub(1)
    }
}

/// Identity prefix shared by DESKTOP_FRAME and DESKTOP_FRAME_CHUNK.
/// The codec byte is the encoder's, not a hardcoded codec 1.
fn write_desktop_identity(w: &mut Writer, frame: &EncodedFrame) {
    w.u32(frame.display.as_u32());
    w.u64(frame.frame_seq);
    w.u32(frame.width);
    w.u32(frame.height);
    w.bool(frame.keyframe);
    w.u64(desktop_base_seq(frame));
    w.u8(frame.codec);
}

fn transport_err(e: impl std::fmt::Display) -> AgentError {
    AgentError::Transport(e.to_string())
}

async fn send_qfct(send: &ChannelSender, bytes: Vec<u8>) -> AgentResult<()> {
    send.send_qfct(bytes)
        .await
        .map(|_| ())
        .map_err(transport_err)
}

async fn send_error(
    send: &ChannelSender,
    binding: Option<([u8; 16], Option<u64>)>,
    code: &str,
    detail: &str,
) {
    // B-03/B-11/B-13/B-16: registry retryable, contained code,
    // sanitized detail, fresh trace_id on every ERROR frame.
    // B-16 session correlation: fill the real session id
    // whenever the caller knows it (None only pre-session).
    let (session_id, generation) = match binding {
        Some((sid, gen)) => (Some(sid), gen),
        None => (None, None),
    };
    let bytes = qfcore_session::wire::error_message_with_binding(
        code,
        detail,
        Some(&qfcore_session::wire::next_error_trace_id()),
        session_id,
        generation,
    );
    let _ = send_qfct(send, bytes).await;
}

/// Blocking handshake channel: writes go to the control channel,
/// reads come from the runner's inbox (the runner routes reserved
/// tag messages here; everything else stays with the runner, so
/// SESSION_CLOSED is never swallowed by the handshake task).
struct HandshakeInboxChannel {
    send: ChannelSender,
    inbox: std_mpsc::Receiver<Vec<u8>>,
    handle: tokio::runtime::Handle,
    /// A-11: set when the owning session ends. A detached
    /// handshake task must never write into a later session on
    /// the same control channel, and must not sit in a blocking
    /// write past the end of its session.
    cancelled: Arc<AtomicBool>,
}

/// Bound on one handshake-frame enqueue (A-11/A-16): a full
/// control queue fails the handshake closed instead of parking
/// the blocking task (and, through it, session teardown)
/// forever.
const HANDSHAKE_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

impl std::fmt::Debug for HandshakeInboxChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeInboxChannel")
            .finish_non_exhaustive()
    }
}

impl HandshakeChannel for HandshakeInboxChannel {
    fn write_wire_frame(&mut self, wire: &[u8]) -> Result<(), HandshakeError> {
        if wire.len() <= 4 {
            return Err(HandshakeError::new(
                "MALFORMED_FRAME",
                "empty handshake frame",
            ));
        }
        let declared = u32::from_be_bytes(wire[0..4].try_into().unwrap()) as usize;
        if declared != wire.len() - 4 {
            return Err(HandshakeError::new(
                "MALFORMED_FRAME",
                "handshake length prefix mismatch",
            ));
        }
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(HandshakeError::new(
                "TRANSPORT_LOST",
                "session ended during handshake",
            ));
        }
        let payload = wire[4..].to_vec();
        match self.handle.block_on(tokio::time::timeout(
            HANDSHAKE_WRITE_TIMEOUT,
            self.send.send(TAG_HANDSHAKE_FRAME, payload),
        )) {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(HandshakeError::new("TRANSPORT_LOST", format!("{e}"))),
            Err(_) => Err(HandshakeError::new(
                "FRAME_TIMEOUT",
                "handshake frame enqueue timed out",
            )),
        }
    }

    fn read_wire_frame(&mut self, deadline: std::time::Instant) -> Result<Vec<u8>, HandshakeError> {
        if self.cancelled.load(Ordering::SeqCst) {
            // Discard any queued frames of the dead session: they
            // must not keep the task alive (or be answered) after
            // teardown joined it.
            return Err(HandshakeError::new(
                "TRANSPORT_LOST",
                "session ended during handshake",
            ));
        }
        let timeout = deadline.saturating_duration_since(std::time::Instant::now());
        match self.inbox.recv_timeout(timeout) {
            Ok(payload) => Ok(payload),
            Err(std_mpsc::RecvTimeoutError::Timeout) => Err(HandshakeError::new(
                "FRAME_TIMEOUT",
                "handshake frame timed out",
            )),
            Err(std_mpsc::RecvTimeoutError::Disconnected) => Err(HandshakeError::new(
                "TRANSPORT_LOST",
                "session ended during handshake",
            )),
        }
    }
}

struct ActiveSession {
    session_id: [u8; 16],
    account_id: String,
    generation: u64,
    /// No lease deadline here (A-06): the single deadline lives
    /// in `SessionAuthorization::lease_deadline_ms`. This struct
    /// only tracks the renewal rhythm and the outstanding
    /// renewal request a LEASE_RENEW_OK must be bound to
    /// (generation + sequence); a stale, replayed, or
    /// previous-generation OK matches nothing and extends
    /// nothing.
    next_lease_renew: std::time::Instant,
    renew_seq: u64,
    outstanding_renew: Option<(u64, u64)>,
    granted: Vec<Capability>,
    authorized: bool,
    handshake_inbox: Option<std_mpsc::SyncSender<Vec<u8>>>,
    handshake_done: Option<tokio::task::JoinHandle<()>>,
    handshake_cancel: Option<Arc<AtomicBool>>,
    authorized_rx: Option<tokio::sync::oneshot::Receiver<qfcore_protocol::AuthorizationSnapshot>>,
    upload: Option<UploadInProgress>,
    /// Transparent-relay key exchange state for this
    /// session+generation; reset on transport loss / recovery.
    relay_keys: Option<RelayKeyState>,
}

/// Stage-3 key exchange progress on the agent side.
enum RelayKeyState {
    /// Controller ephemeral key received; waiting for credential
    /// handshake authorization before accepting it.
    Offered { controller_public_key: Vec<u8> },
    /// Accept sent (device-signed transcript); waiting for the
    /// controller confirm before sealing locally.
    Accepted {
        keys: qfcore_session::transparent::EndpointKeys,
        controller_public_key: Vec<u8>,
    },
    /// Both sides sealed; data flows as envelopes.
    Sealed,
}

struct UploadInProgress {
    transfer_id: [u8; 16],
    /// Accepted chunks since the last batched selective ACK
    /// (P1-04 pipelining): the controller keeps a window of
    /// chunks in flight instead of stop-and-wait per chunk.
    since_ack: u32,
}

/// Upload chunks accepted between batched selective ACKs. Must
/// stay below the controller's in-flight window so the window
/// never stalls waiting for an ACK that only more sends trigger.
const FILE_ACK_BATCH: u32 = 16;

/// Outcome of checking for handshake authorization completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthorizationPoll {
    /// No session, or handshake still in flight.
    Pending,
    /// Session is authorized (just activated or already was).
    Authorized,
    /// Handshake task ended without authorizing: fail closed.
    Failed,
}

/// The verified credential must be for the exact session offer the
/// agent accepted, and must not widen its capability ceiling. A
/// handshake task only sees the controller's HELLO; without this
/// binding a controller could replay an older credential (for another
/// session or account) into a fresh offer and activate the old grant.
fn authorization_matches_offer(
    snapshot: &qfcore_protocol::AuthorizationSnapshot,
    device_id: &str,
    session_id: [u8; 16],
    account_id: &str,
    generation: u64,
    offered: &[Capability],
) -> bool {
    snapshot.account_id() == account_id
        && snapshot.device_id() == device_id
        && snapshot.session_id() == session_id
        && snapshot.generation() == generation
        && snapshot
            .capabilities()
            .iter()
            .all(|capability| offered.contains(capability))
}

/// Consume a completed handshake authorization, if it has landed:
/// mark the session authorized and bind the file-transfer context
/// (P0-17). Idempotent; called at the loop top and again before
/// file/clipboard handling so a request arriving in the same
/// select! wakeup as handshake completion is not refused as
/// unauthorized.
fn poll_authorization<C, I, E, S, P, B>(
    agent: &mut Agent<C, I, E, S, P, B>,
    active: &mut Option<ActiveSession>,
    now_ms: u64,
) -> AuthorizationPoll
where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder + Default,
    S: ScreenPowerBackend,
    P: PathPolicy,
    B: ClipboardBackend,
{
    let Some(session_state) = active.as_mut() else {
        return AuthorizationPoll::Pending;
    };
    if session_state.authorized {
        return AuthorizationPoll::Authorized;
    }
    let Some(rx) = session_state.authorized_rx.as_mut() else {
        return AuthorizationPoll::Pending;
    };
    match rx.try_recv() {
        Ok(snapshot) => {
            let offered = session_state.granted.clone();
            if !authorization_matches_offer(
                &snapshot,
                &agent.config().device_id,
                session_state.session_id,
                &session_state.account_id,
                session_state.generation,
                &offered,
            ) {
                // A credential that verified cryptographically for a
                // different session/account/device or a wider grant is
                // never allowed to authorize this offer.
                session_state.authorized = false;
                session_state.authorized_rx = None;
                return AuthorizationPoll::Failed;
            }
            let granted = snapshot.capabilities();
            session_state.authorized = true;
            session_state.granted = granted.clone();
            // Activate continuous per-operation
            // authorization in the core (P0-04).
            if agent.mark_authorized(granted.clone(), now_ms).is_err() {
                // Activation failed (A-12): never report
                // authorized while the core gate is unarmed.
                session_state.authorized = false;
                session_state.authorized_rx = None;
                return AuthorizationPoll::Failed;
            }
            // A-06 single clock: authorization does not restart
            // the lease. The deadline fixed at offer acceptance
            // from the server-granted remaining lease stands;
            // there is no runner-side second deadline (the A-17
            // expiry matrix reads that same deadline).
            let device_id = agent.config().device_id.clone();
            agent.files_mut().set_session_context(TransferContext {
                account_id: session_state.account_id.clone(),
                device_id,
                session_id: session_state.session_id,
                generation: session_state.generation,
                can_read: session_state.granted.contains(&Capability::FileRead),
                can_write: session_state.granted.contains(&Capability::FileWrite),
            });
            AuthorizationPoll::Authorized
        }
        Err(tokio::sync::oneshot::error::TryRecvError::Empty) => AuthorizationPoll::Pending,
        Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
            session_state.authorized_rx = None;
            AuthorizationPoll::Failed
        }
    }
}

/// A file-channel request that arrived before handshake
/// authorization landed. The controller considers the session
/// open once its side of the handshake completes, but the final
/// handshake frame still has to be forwarded by this runner to
/// the handshake task — so a legitimate request can beat
/// authorization here, especially over real QUIC where the file
/// channel is a separate stream. Such requests queue (bounded,
/// with a deadline) instead of being refused; the runner must
/// never block waiting for authorization, because blocking
/// starves the very control-channel forwarding the handshake
/// needs to complete (the CI clipboard deadlock).
struct PendingFileRequest {
    /// Session the request belongs to, if an offer had been
    /// accepted when it arrived; `None` when it beat even the
    /// offer on the control channel.
    session_id: Option<[u8; 16]>,
    /// Session generation at queue time. A request queued under
    /// a generation that transport loss ended must never execute
    /// (or answer) inside the recovered generation: its sender
    /// is gone and any error response would be read by the new
    /// controller as the answer to its own first request.
    generation: Option<u64>,
    epoch: u64,
    message: Message,
    queued_at: std::time::Instant,
}

const PENDING_FILE_CAPACITY: usize = qfcore_protocol::budget::AGENT_PENDING_REQUEST_CAPACITY;
const PENDING_FILE_DEADLINE: Duration = Duration::from_secs(10);

/// Connect to the server over QUIC and serve until the connection
/// closes. `tls` pins the server certificate (see binary flags).
pub async fn run_client<C, I, E, S, P, B>(
    agent: &mut Agent<C, I, E, S, P, B>,
    identity: AgentIdentity,
    tls: &TestTls,
) -> AgentResult<()>
where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder + Default,
    S: ScreenPowerBackend,
    P: PathPolicy,
    B: ClipboardBackend,
{
    // Long-lived service loop: a dropped server connection
    // (server restart, network loss, idle control-channel close)
    // re-registers on a fresh connection with exponential
    // backoff instead of ending the process. Only a terminal
    // protocol violation (incompatible/malformed peer) or a
    // non-transport failure returns. Backoff resets after a
    // session that reached registration, so a healthy agent
    // reconnects within the initial delay.
    let mut delay = agent.config().reconnect_initial_delay;
    let max_delay = agent.config().reconnect_max_delay.max(delay);
    loop {
        let attempt = async {
            let endpoint =
                QuicEndpoint::client("0.0.0.0:0".parse().expect("literal addr"), tls, None)
                    .map_err(transport_err)?;
            let connection = endpoint
                .connect(agent.config().server, Duration::from_secs(10))
                .await
                .map_err(transport_err)?;
            let session = Session::open(connection, qfcore_session::SessionConfig::default())
                .await
                .map_err(transport_err)?;
            run_session(agent, identity.clone(), session).await
        }
        .await;
        let registered = agent.state() != AgentState::Idle;
        match attempt {
            Ok(()) => {
                eprintln!("qfcore-agent: server connection closed; reconnecting in {delay:?}");
            }
            Err(error) if is_terminal_transport(&error) => return Err(error),
            Err(error @ AgentError::Transport(_)) => {
                eprintln!(
                    "qfcore-agent: server connection lost ({error}); reconnecting in {delay:?}"
                );
            }
            Err(error) => return Err(error),
        }
        if registered {
            delay = agent.config().reconnect_initial_delay;
        }
        tokio::time::sleep(delay).await;
        // Cleanup owed from the dead session is retried here;
        // re-registering over it is refused until it completes.
        while let Err(error) = agent.prepare_for_reconnect() {
            eprintln!(
                "qfcore-agent: cleanup before reconnect incomplete ({error}); retrying in {delay:?}"
            );
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(max_delay);
        }
        if !registered {
            delay = (delay * 2).min(max_delay);
        }
    }
}

/// Terminal transport failures that reconnecting cannot fix:
/// the peer speaks an incompatible or malformed protocol.
fn is_terminal_transport(error: &AgentError) -> bool {
    match error {
        AgentError::Transport(detail) => {
            detail.starts_with("protocol violation") || detail.contains("INCOMPATIBLE_VERSION")
        }
        _ => false,
    }
}

// Session boundaries are not ordered across reliable data and control
// streams. Consume queued packets using the current slots before replacing
// them. A receive violation still ends the channel. Never block teardown
// on a peer that keeps writing to the retiring session.
async fn drain_retired_data(
    input: &mut qfcore_session::ChannelReceiver,
    file: &mut qfcore_session::ChannelReceiver,
) {
    let _ = tokio::time::timeout(Duration::from_millis(50), async {
        tokio::join!(input.drain(), file.drain());
    })
    .await;
}

/// Serve one established session (QUIC or in-memory transport).
/// Returns when the control channel closes.
pub async fn run_session<C, I, E, S, P, B>(
    agent: &mut Agent<C, I, E, S, P, B>,
    identity: AgentIdentity,
    session: Session,
) -> AgentResult<()>
where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder + Default,
    S: ScreenPowerBackend,
    P: PathPolicy,
    B: ClipboardBackend,
{
    let control_send = session.sender(ChannelKind::Control);
    let mut control_recv = session
        .take_receiver(ChannelKind::Control)
        .ok_or_else(|| AgentError::Transport("control receiver taken".into()))?;
    let desktop_send = session.sender(ChannelKind::Desktop);
    let mut desktop_recv = session
        .take_receiver(ChannelKind::Desktop)
        .ok_or_else(|| AgentError::Transport("desktop receiver taken".into()))?;
    let input_send = session.sender(ChannelKind::Input);
    let mut input_recv = session
        .take_receiver(ChannelKind::Input)
        .ok_or_else(|| AgentError::Transport("input receiver taken".into()))?;
    let file_send = session.sender(ChannelKind::File);
    let mut file_recv = session
        .take_receiver(ChannelKind::File)
        .ok_or_else(|| AgentError::Transport("file receiver taken".into()))?;

    register(agent, &identity, &control_send, &mut control_recv).await?;
    agent.register()?;

    // Control receiver pump: the main loop selects over this inbox
    // plus the data channels and the frame tick. Bounded (resource
    // budget): a full inbox backpressures the pump, which stops
    // reading the control channel, whose own bounded queue then
    // backpressures the peer — memory stays capped either way.
    const CONTROL_INBOX_CAPACITY: usize = qfcore_protocol::budget::AGENT_CONTROL_INBOX_CAPACITY;
    let (control_tx, mut control_rx) = mpsc::channel::<Message>(CONTROL_INBOX_CAPACITY);
    tokio::spawn(async move {
        while let Ok(Some(message)) = control_recv.recv().await {
            if control_tx.send(message).await.is_err() {
                break;
            }
        }
    });

    let started = std::time::Instant::now();
    let mut tick = tokio::time::interval(Duration::from_millis(5));
    // Drift correction (P1-11): after a stall, skip missed ticks
    // instead of bursting catch-up iterations.
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut active: Option<ActiveSession> = None;
    let mut session_epoch: u64 = 0;
    let mut pending_file: std::collections::VecDeque<PendingFileRequest> =
        std::collections::VecDeque::new();
    // Audio start that beat handshake authorization (same race
    // as pending file requests): one slot, bounded deadline,
    // processed at the loop top once authorized, failed closed
    // otherwise. Never block waiting — see PendingFileRequest.
    // Bound to the session+epoch it arrived in, like pending
    // file requests: a start queued in a dead session must never
    // execute inside the next one (spider audit A-21).
    let mut pending_audio: Option<(AudioConfig, std::time::Instant, Option<[u8; 16]>, u64)> = None;
    let mut next_audio_due = std::time::Instant::now();
    // Cleanup-ledger retry rhythm (A-08) and active-session
    // transition tracking for pending-request disposal.
    let mut next_cleanup_retry = std::time::Instant::now();
    let mut had_active = false;

    loop {
        // Session ended since the last iteration (any path:
        // close, error, lease expiry, protocol violation —
        // A-08): queued pre-authorization requests belong to the
        // dead session and must never execute in the next one.
        // Requests that beat the very first offer are unaffected
        // (no transition has happened yet).
        if had_active && active.is_none() {
            session_epoch += 1;
            pending_file.clear();
            pending_audio = None;
        }
        had_active = active.is_some();
        // No active session => no transparent ciphers may survive
        // on the pooled channels (keys are per session+generation).
        if active.is_none() && session.transparent_enabled() {
            drain_retired_data(&mut input_recv, &mut file_recv).await;
            session.disable_transparent();
        }
        // Authorization completion (handshake verified): only now
        // may desktop/input/file traffic flow.
        let poll = poll_authorization(agent, &mut active, started.elapsed().as_millis() as u64);
        // Transparent key exchange: accept a pending controller
        // key only once the credential handshake has authorized
        // this session (the binding anchor on the agent side).
        if agent.config().transparent_relay {
            maybe_accept_relay_keys(&identity, &control_send, &mut active).await;
        }
        if poll == AuthorizationPoll::Failed {
            // Handshake ended without authorizing: queued requests
            // fail closed and the session ends.
            for _ in pending_file.drain(..) {
                send_error(
                    &file_send,
                    active.as_ref().map(|s| (s.session_id, Some(s.generation))),
                    "AUTH_REQUIRED",
                    "handshake not authorized",
                )
                .await;
            }
            pending_audio = None;
            session_epoch += 1;
            if active.is_some() {
                end_active(agent, &mut active).await;
            }
        }
        // A-17 lease-expiry matrix (agent column), checked at the
        // loop top — not only on the frame tick — so a flood of
        // channel messages cannot starve expiry, and queued
        // pre-authorization work of the dead session can never
        // execute in the next one: pending file/audio cleared,
        // epoch advanced (unbound requests from before expiry
        // are stale), handshake task cancelled+joined via
        // end_active, subsystems stopped by abandon_session
        // (audio, selection, input release, privacy restore,
        // file cancel+context), transparent ciphers dropped at
        // the loop top once `active` is None.
        if active.is_some()
            && agent
                .lease_deadline_ms()
                .is_none_or(|deadline| started.elapsed().as_millis() as u64 >= deadline)
        {
            pending_file.clear();
            pending_audio = None;
            session_epoch += 1;
            let Some(expiring) = active.as_ref() else {
                continue;
            };
            let close = qfcore_session::wire::session_close_message(
                "lease_expired",
                expiring.session_id,
                expiring.generation,
            );
            end_active(agent, &mut active).await;
            let _ =
                tokio::time::timeout(Duration::from_secs(5), send_qfct(&control_send, close)).await;
            continue;
        }
        // Drain queued file/clipboard requests once authorized;
        // expire or fail requests whose session ended, was
        // replaced, or never authorized within the deadline.
        if active.is_none()
            && pending_file
                .iter()
                .any(|p| p.session_id.is_none() && p.epoch != session_epoch)
        {
            // stale unbound handled in retain below
        }
        if !pending_file.is_empty() {
            let now = std::time::Instant::now();
            let mut ready: Vec<Message> = Vec::new();
            let mut failed = 0usize;
            pending_file.retain(|pending| {
                let expired = now.duration_since(pending.queued_at) >= PENDING_FILE_DEADLINE;
                match active.as_ref() {
                    Some(session_state) if session_state.authorized => {
                        if pending.generation.is_some()
                            && pending.generation != Some(session_state.generation)
                        {
                            // Stale generation (transport loss
                            // ended it): drop silently, never
                            // answer into the recovered session.
                        } else if (pending.session_id.is_none() && pending.epoch == session_epoch)
                            || pending.session_id == Some(session_state.session_id)
                        {
                            ready.push(pending.message.clone());
                        } else {
                            failed += 1;
                        }
                        false
                    }
                    Some(session_state) => {
                        if expired && pending.session_id == Some(session_state.session_id) {
                            // Bound to the retained (transport-
                            // lost / not yet authorized) session:
                            // the peer that could receive an
                            // AUTH_REQUIRED error is gone or not
                            // yet sealed for this generation, so
                            // drop silently instead of emitting
                            // an error into a dead or mismatched
                            // data plane.
                            false
                        } else if expired
                            || (pending.session_id.is_some()
                                && pending.session_id != Some(session_state.session_id))
                        {
                            failed += 1;
                            false
                        } else {
                            true
                        }
                    }
                    None => {
                        // Session ended (or never offered): requests
                        // bound to a dead session fail at once;
                        // unbound ones may still belong to an offer
                        // in flight on the control channel.
                        if expired || pending.session_id.is_some() {
                            failed += 1;
                            false
                        } else {
                            true
                        }
                    }
                }
            });
            for _ in 0..failed {
                send_error(
                    &file_send,
                    active.as_ref().map(|s| (s.session_id, Some(s.generation))),
                    "AUTH_REQUIRED",
                    "handshake not authorized",
                )
                .await;
            }
            for message in ready {
                if let Some(code) = handle_file_message(
                    agent,
                    &mut active,
                    &file_send,
                    &message,
                    started.elapsed().as_millis() as u64,
                )
                .await
                {
                    // B-04 terminal protocol violation.
                    end_session_protocol_violation(
                        agent,
                        &mut active,
                        &control_send,
                        &file_send,
                        code,
                        "malformed or unexpected file-channel frame; session terminated",
                    )
                    .await;
                    pending_file.clear();
                    pending_audio = None;
                    break;
                }
            }
        }

        if let Some((config, queued_at, bound_session, bound_epoch)) = pending_audio {
            let expired = queued_at.elapsed() >= PENDING_FILE_DEADLINE;
            let bound_to_active = match active.as_ref() {
                Some(session_state) => {
                    (bound_session.is_none() && bound_epoch == session_epoch)
                        || bound_session == Some(session_state.session_id)
                }
                None => bound_session.is_none() && bound_epoch == session_epoch,
            };
            match active.as_ref() {
                Some(session_state) if session_state.authorized && bound_to_active => {
                    pending_audio = None;
                    let generation = session_state.generation;
                    handle_audio_start(
                        agent,
                        &desktop_send,
                        config,
                        session_state.session_id,
                        generation,
                        started.elapsed().as_millis() as u64,
                    )
                    .await;
                }
                _ if expired || !bound_to_active => {
                    pending_audio = None;
                    send_error(
                        &desktop_send,
                        active.as_ref().map(|s| (s.session_id, Some(s.generation))),
                        "AUTH_REQUIRED",
                        "handshake not authorized",
                    )
                    .await;
                }
                _ => {}
            }
        }

        // A close notice can overtake a final desktop packet on the
        // independent data stream. A pooled transparent receiver without
        // the current generation installed would interpret that packet as
        // plaintext and tear down the whole device. Leave it in the
        // bounded transport queue until the new session can validate it.
        // The existing lossy desktop receiver discards stale packets.
        // Reliable channels retain their strict validation. Keep servicing
        // control, heartbeats, cleanup and lease timers throughout.
        let data_ready = !agent.config().transparent_relay
            || (session.transparent_enabled()
                && active.as_ref().is_some_and(|s| {
                    s.authorized && matches!(s.relay_keys, Some(RelayKeyState::Sealed))
                }));

        // When recovering, the old receive slots remain attached until
        // confirmation. Drain any outstanding reliable packets under their
        // own generation; never enqueue or dispatch them into the next one.
        let retiring = !data_ready && session.transparent_enabled();
        tokio::select! {
            incoming = control_rx.recv() => {
                let Some(message) = incoming else {
                    // Control channel closed: transport lost.
                    if active.is_some() {
                        agent.on_transport_lost();
                        let _ = agent.abandon_session();
                    }
                    return Ok(());
                };
                if message.tag == TAG_RELAY_KEY_FRAME {
                    if agent.config().transparent_relay {
                        if retiring {
                            drain_retired_data(&mut input_recv, &mut file_recv).await;
                        }
                        handle_relay_key_frame(
                            &identity,
                            &control_send,
                            &session,
                            &mut active,
                            &message.payload,
                        )
                        .await;
                    } else if let Some(session_state) = active.as_ref() {
                        // Mode off is an explicit reject, not a
                        // silent ignore that leaves the controller
                        // in the exchange timeout (A-14). No
                        // plaintext fallback is negotiated.
                        if let Some(frame) = qfcore_session::transparent::key_exchange::decode(
                            &message.payload,
                        ) {
                            if frame.session_id == session_state.session_id
                                && frame.generation == session_state.generation
                            {
                                send_kx_reject(
                                    &control_send,
                                    session_state.session_id,
                                    session_state.generation,
                                    qfcore_session::transparent::key_exchange::REJECT_MODE_MISMATCH,
                                )
                                .await;
                            }
                        }
                    }
                    continue;
                }
                if message.tag == TAG_HANDSHAKE_FRAME {
                    if let Some(session_state) = active.as_ref() {
                        if let Some(inbox) = &session_state.handshake_inbox {
                            // Bounded inbox: a flooding peer's excess
                            // handshake frames are dropped (handshake
                            // then fails closed) instead of growing
                            // memory or blocking the runner.
                            let _ = inbox.try_send(message.payload);
                        }
                    }
                    continue;
                }
                // B-04: a malformed or unknown control frame is a
                // terminal protocol violation — end the session
                // and the agent connection, never silently
                // continue as if nothing arrived.
                let (kind, mut reader) = match Reader::new(&message.payload) {
                    Ok(parsed) => parsed,
                    Err(e) => {
                    send_error(
                        &control_send, active.as_ref().map(|s| (s.session_id, Some(s.generation))),
                        e.protocol_code(),
                        if e.protocol_code() == "INCOMPATIBLE_VERSION" {
                            "incompatible QFCT version; connection terminated"
                        } else {
                            "malformed control frame; connection terminated"
                        },
                    )
                    .await;
                    if active.is_some() {
                        end_active(agent, &mut active).await;
                    }
                    return Err(AgentError::Transport(
                        "protocol violation: malformed control frame".into(),
                    ));
                    }
                };
                match kind {
                    msg::LEASE_RENEW_OK => {
                        let mut reader = reader;
                        let parsed = (
                            reader.fixed::<16>(),
                            reader.u64(),
                            reader.u64(),
                            reader.u64(),
                        );
                        if !matches!(parsed, (Ok(_), Ok(_), Ok(_), Ok(_)))
                            || reader.finish().is_err()
                        {
                            send_error(
                                &control_send, active.as_ref().map(|s| (s.session_id, Some(s.generation))),
                                "MALFORMED_FRAME",
                                "malformed LEASE_RENEW_OK; connection terminated",
                            )
                            .await;
                            if active.is_some() {
                                end_active(agent, &mut active).await;
                            }
                            return Err(AgentError::Transport(
                                "protocol violation: malformed LEASE_RENEW_OK".into(),
                            ));
                        }
                        if let (Ok(lease_session), Ok(lease_gen), Ok(lease_seq), Ok(lease_ms)) =
                            parsed
                        {
                            if let Some(session_state) = active.as_mut() {
                                // Binding (A-06): only the OK echoing
                                // the outstanding request's
                                // session+generation+seq, inside an
                                // authorized live session, extends
                                // the single deadline (capped in
                                // renew_lease, which also refuses
                                // expired/revoked/zero grants).
                                // Anything else is ignored — the
                                // deadline simply stands.
                                let bound = session_state.session_id == lease_session
                                    && session_state.generation == lease_gen
                                    && session_state.authorized
                                    && session_state.outstanding_renew
                                        == Some((lease_gen, lease_seq));
                                if bound {
                                    session_state.outstanding_renew = None;
                                    if agent.renew_lease(
                                        started.elapsed().as_millis() as u64,
                                        lease_ms,
                                    ) {
                                        // Renew well inside the
                                        // granted lease even when it
                                        // is shorter than the default
                                        // rhythm (A-06).
                                        let rhythm = agent
                                            .config()
                                            .lease_renew_interval
                                            .min(Duration::from_millis(
                                                (lease_ms / 3).max(100),
                                            ));
                                        session_state.next_lease_renew =
                                            std::time::Instant::now() + rhythm;
                                    }
                                }
                            }
                        }
                    }
                    msg::ERROR => {
                        // Lease renewal refused / revoked: deny at
                        // the gate at once, then stop; do not wait
                        // for the deadline. A-10: an ERROR bound
                        // to a dead session/generation must not
                        // revoke the current session.
                        let stale = qfcore_session::wire::read_error_frame(&mut reader)
                            .map(|f| {
                                f.bound_elsewhere(
                                    active.as_ref().map(|s| (s.session_id, s.generation)),
                                )
                            })
                            .unwrap_or(false);
                        if !stale {
                            agent.revoke_authorization();
                            pending_file.clear();
                            pending_audio = None;
                            session_epoch += 1;
                            if active.is_some() {
                                end_active(agent, &mut active).await;
                            }
                        }
                    }
                    msg::SESSION_TRANSPORT_LOST => {
                        // Controller transport lost (P0-11): drop
                        // unconfirmed input, release keys, retain
                        // the session for a recovery offer at
                        // generation+1. Never replay anything.
                        let mut reader = reader;
                        let parsed = (reader.fixed::<16>(), reader.u64());
                        if !matches!(parsed, (Ok(_), Ok(_))) || reader.finish().is_err() {
                            send_error(
                                &control_send, active.as_ref().map(|s| (s.session_id, Some(s.generation))),
                                "MALFORMED_FRAME",
                                "malformed SESSION_TRANSPORT_LOST; connection terminated",
                            )
                            .await;
                            if active.is_some() {
                                end_active(agent, &mut active).await;
                            }
                            return Err(AgentError::Transport(
                                "protocol violation: malformed SESSION_TRANSPORT_LOST".into(),
                            ));
                        }
                        if let (Ok(lost_id), Ok(lost_gen)) = parsed {
                            if let Some(session_state) = active.as_mut() {
                                if session_state.session_id == lost_id
                                    && session_state.generation == lost_gen
                                {
                                    agent.on_transport_lost();
                                    session_state.authorized = false;
                                    session_state.outstanding_renew = None;
                                    session_state.upload = None;
                                    session_state.relay_keys = None;
                                    // Transparent ciphers are NOT
                                    // dropped here: sealed reliable
                                    // frames from the lost generation
                                    // may still be queued behind this
                                    // notice, and clearing the cipher
                                    // would deliver them as malformed
                                    // plaintext — a terminal violation
                                    // that kills the agent connection
                                    // and makes recovery impossible
                                    // (transparent file-upload fault).
                                    // Authorization is already off, so
                                    // opened stale frames execute
                                    // nothing: file requests queue
                                    // bound to the old generation and
                                    // are dropped silently after
                                    // recovery, input is generation-
                                    // checked. The ciphers are cleared
                                    // at the loop top when the session
                                    // ends, or replaced by the
                                    // recovery key exchange.
                                    // Queued pre-authorization requests
                                    // belong to the lost transport;
                                    // the controller re-issues after
                                    // recovery, never replay them.
                                    pending_file.clear();
                                    pending_audio = None;
                                    session_epoch += 1;
                                    // End the old handshake task and
                                    // join it before any recovery
                                    // offer can spawn a fresh one:
                                    // a detached task writing late
                                    // would contaminate the new
                                    // generation (A-11). The join is
                                    // bounded by the channel write
                                    // timeout + cancel flag.
                                    if let Some(cancel) =
                                        session_state.handshake_cancel.take()
                                    {
                                        cancel.store(true, Ordering::SeqCst);
                                    }
                                    session_state.handshake_inbox = None;
                                    if let Some(done) = session_state.handshake_done.take() {
                                        let _ = done.await;
                                    }
                                    session_state.authorized_rx = None;
                                }
                            }
                        }
                    }
                    msg::SESSION_OFFER => {
                        if handle_offer(
                            agent,
                            &identity,
                            &control_send,
                            reader,
                            &mut active,
                            started.elapsed().as_millis() as u64,
                        )
                        .await
                        {
                            send_error(
                                &control_send, active.as_ref().map(|s| (s.session_id, Some(s.generation))),
                                "MALFORMED_FRAME",
                                "malformed SESSION_OFFER; connection terminated",
                            )
                            .await;
                            if active.is_some() {
                                end_active(agent, &mut active).await;
                            }
                            return Err(AgentError::Transport(
                                "protocol violation: malformed SESSION_OFFER".into(),
                            ));
                        }
                    }
                    msg::SESSION_CLOSED => {
                        // A-10: a bound notice for a dead
                        // session/generation queued ahead of the
                        // current session must not kill it.
                        // Legacy unbound notices still apply.
                        let stale = qfcore_session::wire::read_session_closed(&mut reader)
                            .map(|n| {
                                n.bound_elsewhere(
                                    active.as_ref().map(|s| (s.session_id, s.generation)),
                                )
                            })
                            .unwrap_or(false);
                        if !stale {
                            end_active(agent, &mut active).await;
                            session_epoch = session_epoch.saturating_add(1);
                            pending_file.clear();
                            pending_audio = None;
                        }
                    }
                    msg::SESSION_CLOSE => {
                        let binding = active.as_ref().map(|s| (s.session_id, s.generation));
                        let request = qfcore_session::wire::read_session_close(&mut reader);
                        if !request.is_ok_and(|close| !close.bound_elsewhere(binding)) {
                            continue;
                        }
                        end_active(agent, &mut active).await;
                        session_epoch = session_epoch.saturating_add(1);
                        pending_file.clear();
                        pending_audio = None;
                    }
                    _ => {
                        // B-04: a known QFCT type that has no
                        // business on the agent control channel is
                        // a terminal protocol violation, not a
                        // silent no-op.
                        send_error(
                            &control_send, active.as_ref().map(|s| (s.session_id, Some(s.generation))),
                            "MALFORMED_FRAME",
                            "unexpected control message type; connection terminated",
                        )
                        .await;
                        if active.is_some() {
                            end_active(agent, &mut active).await;
                        }
                        return Err(AgentError::Transport(format!(
                            "protocol violation: unexpected control message type {kind}"
                        )));
                    }
                }
            }
            incoming = desktop_recv.recv(), if data_ready => {
                match incoming {
                    Ok(Some(message)) => {
                        // Desktop-channel control from the
                        // controller: per-display keyframe requests
                        // and stream selection (P1-08, authorized
                        // session only) plus audio start/stop
                        // (P1-07, start queues until authorized).
                        // B-04: unknown/malformed frames are a
                        // terminal protocol violation for the
                        // session, never silently dropped.
                        let parsed = Reader::new(&message.payload);
                        match parsed {
                            Ok((msg::KEYFRAME_REQ, mut reader)) => {
                                // Two encodings in the wild (D-04):
                                // {display} and {display,last_good_seq};
                                // accept exactly those, reject any
                                // other trailing bytes (B-04).
                                let parsed = reader.u32().and_then(|d| {
                                    if reader.finish_ref().is_ok() {
                                        Ok(d)
                                    } else {
                                        reader.u64()?;
                                        reader.finish().map(|()| d)
                                    }
                                });
                                match parsed {
                                    Ok(display) => {
                                        if active
                                            .as_ref()
                                            .is_some_and(|s| s.authorized)
                                        {
                                            agent.request_keyframe_display(
                                                DisplayId(display),
                                            );
                                        }
                                    }
                                    Err(_) => {
                                        end_session_protocol_violation(
                                            agent,
                                            &mut active,
                                            &control_send,
                                            &desktop_send,
                                            "MALFORMED_FRAME",
                                            "malformed KEYFRAME_REQ; session terminated",
                                        )
                                        .await;
                                        pending_file.clear();
                                        pending_audio = None;
                                    }
                                }
                            }
                            Ok((msg::SELECT_DISPLAY, mut reader)) => {
                                match (reader.u32(), reader.bool(), reader.finish()) {
                                    (Ok(display), Ok(enabled), Ok(())) => {
                                        // A-09: same continuous
                                        // authorization gate as other
                                        // protected ops, on top of the
                                        // authorized-session check.
                                        let gen = active
                                            .as_ref()
                                            .filter(|s| s.authorized)
                                            .map(|s| s.generation);
                                        if gen.is_some()
                                            && agent
                                                .authorize_and_check_privacy(
                                                    ProtectedOp::ViewDesktop,
                                                    gen,
                                                    started
                                                        .elapsed()
                                                        .as_millis()
                                                        as u64,
                                                )
                                                .is_ok()
                                        {
                                            let _ = agent.select_display(
                                                DisplayId(display),
                                                enabled,
                                                started.elapsed().as_millis() as u64,
                                            );
                                        }
                                    }
                                    _ => {
                                        end_session_protocol_violation(
                                            agent,
                                            &mut active,
                                            &control_send,
                                            &desktop_send,
                                            "MALFORMED_FRAME",
                                            "malformed SELECT_DISPLAY; session terminated",
                                        )
                                        .await;
                                        pending_file.clear();
                                        pending_audio = None;
                                    }
                                }
                            }
                            Ok((msg::AUDIO_START_REQ, mut reader)) => {
                                poll_authorization(agent, &mut active, started.elapsed().as_millis() as u64);
                                let config = read_audio_config(&mut reader)
                                    .ok()
                                    .filter(|_| reader.finish().is_ok());
                                match config {
                                    Some(config) => match active.as_ref() {
                                        Some(session_state) if session_state.authorized => {
                                            let generation = session_state.generation;
                                            handle_audio_start(
                                                agent,
                                                &desktop_send,
                                                config,
                                                session_state.session_id,
                                                generation,
                                                started.elapsed().as_millis() as u64,
                                            )
                                            .await;
                                        }
                                        _ => {
                                            pending_audio = Some((
                                                config,
                                                std::time::Instant::now(),
                                                active.as_ref().map(|s| s.session_id),
                                                session_epoch,
                                            ));
                                        }
                                    },
                                    None => {
                                        end_session_protocol_violation(
                                            agent,
                                            &mut active,
                                            &control_send,
                                            &desktop_send,
                                            "MALFORMED_FRAME",
                                            "malformed AUDIO_START_REQ; session terminated",
                                        )
                                        .await;
                                        pending_file.clear();
                                        pending_audio = None;
                                    }
                                }
                            }
                            Ok((msg::AUDIO_STOP_REQ, reader)) => {
                                if reader.finish().is_ok() {
                                    pending_audio = None;
                                    agent.stop_audio();
                                } else {
                                    end_session_protocol_violation(
                                        agent,
                                        &mut active,
                                        &control_send,
                                        &desktop_send,
                                        "MALFORMED_FRAME",
                                        "malformed AUDIO_STOP_REQ; session terminated",
                                    )
                                    .await;
                                    pending_file.clear();
                                    pending_audio = None;
                                }
                            }
                            Ok((kind, _)) => {
                                end_session_protocol_violation(
                                    agent,
                                    &mut active,
                                    &control_send,
                                    &desktop_send,
                                    "MALFORMED_FRAME",
                                    &format!(
                                        "unexpected desktop message type {kind}; session terminated"
                                    ),
                                )
                                .await;
                                pending_file.clear();
                                pending_audio = None;
                            }
                            Err(e) => {
                                end_session_protocol_violation(
                                    agent,
                                    &mut active,
                                    &control_send,
                                    &desktop_send,
                                    e.protocol_code(),
                                    if e.protocol_code() == "INCOMPATIBLE_VERSION" {
                                        "incompatible QFCT version; session terminated"
                                    } else {
                                        "malformed desktop frame; session terminated"
                                    },
                                )
                                .await;
                                pending_file.clear();
                                pending_audio = None;
                            }
                        }
                    }
                    _ => {
                        if active.is_some() {
                            agent.on_transport_lost();
                            let _ = agent.abandon_session();
                        }
                        return Ok(());
                    }
                }
            }
            incoming = input_recv.recv(), if data_ready || retiring => {
                match incoming {
                    Ok(Some(_)) if retiring => continue,
                    Ok(Some(message)) => {
                        if let Some(code) = handle_input_message(agent, active.as_ref(), &input_send, &message, started.elapsed().as_millis() as u64).await {
                            // B-04 terminal protocol violation.
                            end_session_protocol_violation(
                                agent,
                                &mut active,
                                &control_send,
                                &input_send,
                                code,
                                "malformed or unexpected input-channel frame; session terminated",
                            )
                            .await;
                            pending_file.clear();
                            pending_audio = None;
                        }
                    }
                    _ => {
                        if active.is_some() {
                            agent.on_transport_lost();
                            let _ = agent.abandon_session();
                        }
                        return Ok(());
                    }
                }
            }
            incoming = file_recv.recv(), if data_ready || retiring => {
                match incoming {
                    Ok(Some(_)) if retiring => continue,
                    Ok(Some(message)) => {
                        poll_authorization(agent, &mut active, started.elapsed().as_millis() as u64);
                        if active.as_ref().is_some_and(|s| s.authorized) {
                            if let Some(code) = handle_file_message(agent, &mut active, &file_send, &message, started.elapsed().as_millis() as u64).await {
                                // B-04 terminal protocol violation.
                                end_session_protocol_violation(
                                    agent,
                                    &mut active,
                                    &control_send,
                                    &file_send,
                                    code,
                                    "malformed or unexpected file-channel frame; session terminated",
                                )
                                .await;
                                pending_file.clear();
                                pending_audio = None;
                            }
                        } else if pending_file.len() < PENDING_FILE_CAPACITY {
                            // Beat authorization (or even the offer):
                            // queue bounded; drained at the loop top
                            // once the handshake lands, failed closed
                            // on deadline/session end. Never block
                            // here — this loop forwards the handshake
                            // frames authorization depends on.
                            pending_file.push_back(PendingFileRequest {
                                session_id: active.as_ref().map(|s| s.session_id),
                                generation: active.as_ref().map(|s| s.generation),
                                epoch: session_epoch,
                                message,
                                queued_at: std::time::Instant::now(),
                            });
                        } else {
                            send_error(&file_send, active.as_ref().map(|s| (s.session_id, Some(s.generation))), "AUTH_REQUIRED", "handshake not authorized").await;
                        }
                    }
                    _ => {
                        if active.is_some() {
                            agent.on_transport_lost();
                            let _ = agent.abandon_session();
                        }
                        return Ok(());
                    }
                }
            }
            _ = tick.tick() => {
                // Independent lease expiry (P0-09) on the single
                // deadline (A-06): checked before any
                // frame/input/file work this tick. Covers the
                // transport-lost recovery window too (authz is
                // retained until the deadline).
                if active.is_some() {
                    let now_ms = started.elapsed().as_millis() as u64;
                    let expired = agent
                        .lease_deadline_ms()
                        .is_none_or(|deadline| now_ms >= deadline);
                    if expired {
                        pending_file.clear();
                        pending_audio = None;
                        session_epoch += 1;
                        let Some(expiring) = active.as_ref() else { continue; };
                        let close = qfcore_session::wire::session_close_message(
                            "lease_expired",
                            expiring.session_id,
                            expiring.generation,
                        );
                        end_active(agent, &mut active).await;
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            send_qfct(&control_send, close),
                        )
                        .await;
                        continue;
                    }
                }
                // Cleanup retry (A-08): a close that left failed
                // items (keys pressed, panel off) is retried on
                // the tick instead of waiting for a next offer
                // that may never come; a failed input release
                // while transport-lost is retried the same way.
                // retry_cleanup is a no-op when nothing is owed.
                if matches!(
                    agent.state(),
                    AgentState::Closing | AgentState::TransportLost
                ) && std::time::Instant::now() >= next_cleanup_retry
                {
                    next_cleanup_retry =
                        std::time::Instant::now() + Duration::from_secs(1);
                    let _ = agent.retry_cleanup();
                }
                if let Some(session_state) = active.as_mut() {
                    // No renewal while transport-lost or before
                    // handshake authorization: the lease deadline
                    // bounds both windows (P0-11, A-06).
                    if agent.state() == AgentState::InSession
                        && session_state.authorized
                        && std::time::Instant::now() >= session_state.next_lease_renew
                    {
                        session_state.next_lease_renew = std::time::Instant::now()
                            + agent.config().lease_renew_interval;
                        session_state.renew_seq = session_state.renew_seq.wrapping_add(1);
                        let seq = session_state.renew_seq;
                        session_state.outstanding_renew =
                            Some((session_state.generation, seq));
                        let mut w = Writer::new(msg::LEASE_RENEW_REQ);
                        w.fixed(&session_state.session_id);
                        w.u64(session_state.generation);
                        w.u64(seq);
                        if send_qfct(&control_send, w.finish()).await.is_err() {
                            // Renewal path gone: do not extend the
                            // deadline; expiry above stops the
                            // session, transport loss ends the loop.
                            session_state.outstanding_renew = None;
                            session_state.next_lease_renew =
                                std::time::Instant::now() + agent.config().lease_renew_interval;
                        }
                    }
                }
                let now_ms = started.elapsed().as_millis() as u64;
                if let Some(counter) = agent.heartbeat(now_ms) {
                    let mut w = Writer::new(msg::HEARTBEAT);
                    w.u64(counter);
                    if send_qfct(&control_send, w.finish()).await.is_err() {
                        if active.is_some() {
                            agent.on_transport_lost();
                            let _ = agent.abandon_session();
                        }
                        return Ok(());
                    }
                }
                // DISPLAYS_CHANGED is desktop information: it must
                // not leak to a controller whose handshake has not
                // authorized yet, nor to one without view-desktop
                // (spider audit A-20). The offer response already
                // carries the initial set through the server; the
                // unsolicited change notice waits for authorization.
                // A change during the pending window is still
                // detected after authorization, because refresh is
                // skipped (not consumed) until then.
                let desktop_authorized = data_ready && active.as_ref().is_some_and(|s| s.authorized)
                    && agent
                        .authorize_op(
                            ProtectedOp::ViewDesktop,
                            active.as_ref().map(|s| s.generation),
                            now_ms,
                        )
                        .is_ok();
                if agent.state() == AgentState::InSession && desktop_authorized {
                    // Hotplug / resolution / scale change (P1-08):
                    // announce the new set before frames from it;
                    // affected displays restart as keyframes.
                    if let Ok(Some(changed)) = agent.refresh_displays() {
                        let mut w = Writer::new(msg::DISPLAYS_CHANGED);
                        w.u64(changed.generation);
                        w.displays(&changed.displays);
                        if send_qfct(&desktop_send, w.finish()).await.is_err() {
                            // Channel-end symmetry (A-25): a dead
                            // desktop send path ends the session
                            // exactly like a dead control path,
                            // instead of pumping into the void.
                            if active.is_some() {
                                agent.on_transport_lost();
                                let _ = agent.abandon_session();
                            }
                            return Ok(());
                        }
                    }
                    match agent.pump_frames(now_ms) {
                        Ok(frames) => {
                            for frame in frames {
                            if frame.payload.len() > MAX_DESKTOP_ENCODED_BYTES {
                                // Over the unified encoded cap (P1-03):
                                // drop whole, never truncate; next
                                // frame goes out as a keyframe.
                                agent.request_keyframe_display(frame.display);
                            } else if frame.payload.len() <= DESKTOP_CHUNK_DATA_MAX_BYTES {
                                let mut w = Writer::new(msg::DESKTOP_FRAME);
                                write_desktop_identity(&mut w, &frame);
                                w.bytes(&frame.payload);
                                let _ = send_qfct(&desktop_send, w.finish()).await;
                            } else {
                                // Oversize frame: chunk it (P1-03).
                                // Chunks ride the same bounded
                                // drop-oldest desktop queue; a lost
                                // chunk abandons the frame whole at
                                // the receiver, which then requests
                                // a keyframe.
                                let total = frame.payload.len();
                                let count = total.div_ceil(DESKTOP_CHUNK_DATA_MAX_BYTES);
                                for (index, part) in frame
                                    .payload
                                    .chunks(DESKTOP_CHUNK_DATA_MAX_BYTES)
                                    .enumerate()
                                {
                                    let mut w = Writer::new(msg::DESKTOP_FRAME_CHUNK);
                                    write_desktop_identity(&mut w, &frame);
                                    w.u32(index as u32);
                                    w.u32(count as u32);
                                    w.u32(total as u32);
                                    w.bytes(part);
                                    if send_qfct(&desktop_send, w.finish()).await.is_err() {
                                        break;
                                    }
                                }
                            }
                          }
                        }
                        Err(_) => {
                            // Authorization/capture failure drops
                            // this tick's frames; seqs do not advance.
                        }
                    }
                    // Audio pump (P1-07): one 20 ms frame per due
                    // tick on the same media channel; the gate is
                    // re-checked per frame inside pump_audio, so
                    // lease expiry/revocation stops the stream
                    // even if no teardown notice arrives.
                    if agent.audio_active()
                        && std::time::Instant::now() >= next_audio_due
                    {
                        next_audio_due = std::time::Instant::now()
                            + Duration::from_millis(u64::from(AUDIO_FRAME_MS));
                        match agent.pump_audio(started.elapsed().as_millis() as u64) {
                            Ok(Some(frame)) => {
                                let mut w = Writer::new(msg::AUDIO_FRAME);
                                w.u64(frame.seq);
                                w.u64(frame.timestamp_ms);
                                write_audio_config(&mut w, frame.config);
                                w.bytes(&frame.pcm);
                                let _ = send_qfct(&desktop_send, w.finish()).await;
                            }
                            Ok(None) => {}
                            Err(_) => {
                                // Gate denial or source failure:
                                // pump_audio already stopped the
                                // stream; desktop continues.
                            }
                        }
                    }
                }
            }
        }
    }
}

/// AUDIO_START_REQ handling: gate + shape + source in the core;
/// reply is AUDIO_START_OK with the negotiated shape or ERROR
/// with the exact refusal code.
async fn handle_audio_start<C, I, E, S, P, B>(
    agent: &mut Agent<C, I, E, S, P, B>,
    desktop_send: &ChannelSender,
    config: AudioConfig,
    session_id: [u8; 16],
    generation: u64,
    now_ms: u64,
) where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder + Default,
    S: ScreenPowerBackend,
    P: PathPolicy,
    B: ClipboardBackend,
{
    match agent.start_audio(config, generation, now_ms) {
        Ok(running) => {
            let mut w = Writer::new(msg::AUDIO_START_OK);
            write_audio_config(&mut w, running);
            let _ = send_qfct(desktop_send, w.finish()).await;
        }
        Err(code) => {
            send_error(
                desktop_send,
                Some((session_id, Some(generation))),
                code,
                "audio start refused",
            )
            .await;
        }
    }
}

async fn register<C, I, E, S, P, B>(
    agent: &mut Agent<C, I, E, S, P, B>,
    identity: &AgentIdentity,
    control_send: &ChannelSender,
    control_recv: &mut ChannelReceiver,
) -> AgentResult<()>
where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder + Default,
    S: ScreenPowerBackend,
    P: PathPolicy,
    B: ClipboardBackend,
{
    let config = agent.config().clone();
    let public_key = identity
        .device_key
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let mut w = Writer::new(msg::REGISTER_REQ);
    w.str(&config.device_id);
    w.str(&config.device_name);
    w.str(&config.platform);
    w.capabilities(&config.capabilities);
    w.bytes(&public_key);
    send_qfct(control_send, w.finish()).await?;

    let message = recv_control(control_recv).await?;
    let (kind, mut reader) = Reader::new(&message.payload)
        .map_err(|e| AgentError::Transport(format!("{}: {}", e.protocol_code(), e.detail)))?;
    if kind == msg::ERROR {
        let (code, detail, _) =
            qfcore_session::wire::read_error(&mut reader).map_err(transport_err)?;
        return Err(AgentError::Transport(format!(
            "registration denied {code}: {detail}"
        )));
    }
    if kind != msg::REGISTER_CHALLENGE {
        return Err(AgentError::Transport(format!(
            "expected REGISTER_CHALLENGE, got {kind}"
        )));
    }
    let nonce: [u8; 16] = reader
        .bytes()
        .map_err(transport_err)?
        .try_into()
        .map_err(|_| AgentError::Transport("challenge nonce must be 16 bytes".into()))?;
    let kid = device_kid_from_uncompressed_point(&public_key)
        .map_err(|e| AgentError::Transport(e.reason().into()))?;
    let payload = DeviceProofPayloadV1 {
        purpose: DeviceProofPurpose::Registration,
        nonce,
        device_id: config.device_id.clone(),
        generation: 0,
        kid,
    };
    let proof = sign_device_proof(&payload, &identity.device_key)
        .map_err(|e| AgentError::Transport(e.reason().into()))?;
    let mut w = Writer::new(msg::REGISTER_PROOF);
    w.bytes(&proof);
    send_qfct(control_send, w.finish()).await?;

    let message = recv_control(control_recv).await?;
    let (kind, mut reader) = Reader::new(&message.payload)
        .map_err(|e| AgentError::Transport(format!("{}: {}", e.protocol_code(), e.detail)))?;
    if kind == msg::ERROR {
        let (code, detail, _) =
            qfcore_session::wire::read_error(&mut reader).map_err(transport_err)?;
        return Err(AgentError::Transport(format!(
            "registration denied {code}: {detail}"
        )));
    }
    if kind != msg::REGISTER_OK {
        return Err(AgentError::Transport(format!(
            "expected REGISTER_OK, got {kind}"
        )));
    }
    Ok(())
}

async fn recv_control(control_recv: &mut ChannelReceiver) -> AgentResult<Message> {
    match control_recv.recv().await {
        Ok(Some(message)) => Ok(message),
        Ok(None) => Err(AgentError::Transport("control channel closed".into())),
        Err(e) => Err(transport_err(e)),
    }
}

/// Spawn the protocol handshake task. DeviceServer verifies the
/// credential before `on_authorized` fires; desktop/input/file
/// stay gated until then. `recovery` announces the one
/// (session_id, generation) pair admitted above generation 1
/// (P0-11); `None` admits new sessions only.
/// (inbox sender, authorized receiver, task handle, cancel flag)
type HandshakeTask = (
    std_mpsc::SyncSender<Vec<u8>>,
    tokio::sync::oneshot::Receiver<qfcore_protocol::AuthorizationSnapshot>,
    tokio::task::JoinHandle<()>,
    Arc<AtomicBool>,
);

fn spawn_handshake<C, I, E, S, P, B>(
    agent: &Agent<C, I, E, S, P, B>,
    identity: &AgentIdentity,
    control_send: &ChannelSender,
    recovery: Option<([u8; 16], u64)>,
) -> HandshakeTask
where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder + Default,
    S: ScreenPowerBackend,
    P: PathPolicy,
    B: ClipboardBackend,
{
    // Bounded handshake inbox (resource budget): a legitimate
    // handshake is a handful of frames; 16 is ample headroom.
    const HANDSHAKE_INBOX_CAPACITY: usize = qfcore_protocol::budget::AGENT_HANDSHAKE_INBOX_CAPACITY;
    let (inbox_tx, inbox_rx) = std_mpsc::sync_channel::<Vec<u8>>(HANDSHAKE_INBOX_CAPACITY);
    let (authorized_tx, authorized_rx) =
        tokio::sync::oneshot::channel::<qfcore_protocol::AuthorizationSnapshot>();
    let mut device_server = DeviceServer::new(
        DeviceParams {
            device_id: agent.config().device_id.clone(),
            signing_key: identity.device_key.clone(),
            issuer_verifying_key: identity.issuer_verifying_key,
        },
        HandshakeConfig::default(),
    );
    if let Some((session_id, generation)) = recovery {
        device_server = device_server.expect_recovery(session_id, generation);
    }
    let cancelled = Arc::new(AtomicBool::new(false));
    let channel = HandshakeInboxChannel {
        send: control_send.clone(),
        inbox: inbox_rx,
        handle: tokio::runtime::Handle::current(),
        cancelled: Arc::clone(&cancelled),
    };
    let handshake_done = tokio::task::spawn_blocking(move || {
        let mut authorized_tx = Some(authorized_tx);
        let _report = device_server.serve_connection_observed(channel, move |snapshot| {
            if let Some(tx) = authorized_tx.take() {
                let _ = tx.send(snapshot.clone());
            }
        });
    });
    (inbox_tx, authorized_rx, handshake_done, cancelled)
}

/// Returns true on a malformed offer frame (terminal protocol
/// violation, B-04); false when the offer was handled/refused.
async fn handle_offer<C, I, E, S, P, B>(
    agent: &mut Agent<C, I, E, S, P, B>,
    identity: &AgentIdentity,
    control_send: &ChannelSender,
    mut reader: Reader<'_>,
    active: &mut Option<ActiveSession>,
    now_ms: u64,
) -> bool
where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder + Default,
    S: ScreenPowerBackend,
    P: PathPolicy,
    B: ClipboardBackend,
{
    let parsed = (|| {
        let session_id = reader.fixed::<16>()?;
        let account_id = reader.str()?;
        let generation = reader.u64()?;
        let granted = reader.capabilities()?;
        let lock_required = reader.bool()?;
        let lease_ms = reader.u64()?;
        reader.finish()?;
        Ok::<_, qfcore_session::wire::WireError>((
            session_id,
            account_id,
            generation,
            granted,
            lock_required,
            lease_ms,
        ))
    })();
    let Ok((session_id, account_id, generation, granted, lock_required, lease_ms)) = parsed else {
        return true;
    };

    let reply = |accepted: bool, displays: &[crate::capture::DisplayInfo], detail: &str| {
        let mut w = Writer::new(msg::OFFER_RESPONSE);
        w.fixed(&session_id);
        w.bool(accepted);
        w.displays(displays);
        // B3-02: offer-response detail is wire detail too —
        // sanitize (redact secrets, wholesale-redact paths)
        // exactly like ERROR/receipt details.
        w.str(&qfcore_protocol::contract::sanitize_wire_error_detail(
            detail,
        ));
        w.finish()
    };

    // B3-05: an offer granting nothing, or granting the same
    // capability twice, is refused outright (both the recovery
    // and the fresh-session path): an empty grant would open a
    // session that can do nothing yet holds the agent busy, and
    // duplicates make the granted set ambiguous. The agent stays
    // available for a well-formed offer.
    if granted.is_empty() {
        let _ = send_qfct(
            control_send,
            reply(false, &[], "granted capabilities empty"),
        )
        .await;
        return false;
    }
    if granted
        .iter()
        .enumerate()
        .any(|(i, cap)| granted[..i].contains(cap))
    {
        let _ = send_qfct(
            control_send,
            reply(false, &[], "duplicate granted capability"),
        )
        .await;
        return false;
    }

    // Recovery offer (P0-11): same session_id, generation exactly
    // one above the retained transport-lost session, same
    // account. Anything else while a session is retained is busy
    // (a different session, a skipped generation, or a replayed
    // old generation never resumes).
    let is_recovery = active.as_ref().is_some_and(|s| {
        s.session_id == session_id
            && s.account_id == account_id
            && s.generation.checked_add(1) == Some(generation)
            && agent.state() == AgentState::TransportLost
    });
    if is_recovery {
        if !granted.iter().all(|c| c.is_grantable_in_v1()) {
            let _ = send_qfct(control_send, reply(false, &[], "capability not grantable")).await;
            return false;
        }
        if let Err(e) = agent.on_recovered(generation, lock_required, lease_ms, now_ms) {
            let _ = send_qfct(control_send, reply(false, &[], e.wire_detail())).await;
            return false;
        }
        let displays = match agent.displays() {
            Ok(displays) if !displays.is_empty() => displays,
            _ => {
                let _ = agent.abandon_session();
                *active = None;
                let _ = send_qfct(control_send, reply(false, &[], "no displays")).await;
                return false;
            }
        };
        if send_qfct(control_send, reply(true, &displays, ""))
            .await
            .is_err()
        {
            let _ = agent.abandon_session();
            *active = None;
            return false;
        }
        // A-11: if the transport-lost notice was lost, the old
        // generation's handshake task may still be attached;
        // cancel+join it before spawning the fresh one instead
        // of detaching it by overwrite.
        if let Some(session_state) = active.as_mut() {
            if let Some(cancel) = session_state.handshake_cancel.take() {
                cancel.store(true, Ordering::SeqCst);
            }
            session_state.handshake_inbox = None;
            if let Some(done) = session_state.handshake_done.take() {
                let _ = done.await;
            }
        }
        let (inbox_tx, authorized_rx, handshake_done, handshake_cancel) = spawn_handshake(
            agent,
            identity,
            control_send,
            Some((session_id, generation)),
        );
        let session_state = active.as_mut().expect("recovery session retained");
        session_state.generation = generation;
        session_state.granted = granted;
        session_state.authorized = false;
        session_state.outstanding_renew = None;
        session_state.next_lease_renew = std::time::Instant::now();
        session_state.handshake_inbox = Some(inbox_tx);
        session_state.handshake_done = Some(handshake_done);
        session_state.handshake_cancel = Some(handshake_cancel);
        session_state.authorized_rx = Some(authorized_rx);
        session_state.upload = None;
        session_state.relay_keys = None;
        return false;
    }

    // A previous close with failed cleanup items gets a retry
    // before this offer is judged: only a still-Closing agent (or
    // an active session) is busy.
    if agent.state() == AgentState::Closing {
        let _ = agent.retry_cleanup();
    }
    if active.is_some() || agent.state() != AgentState::Registered {
        let _ = send_qfct(control_send, reply(false, &[], "agent busy")).await;
        return false;
    }
    // automation.execute (and any non-grantable capability) can never
    // be granted; refuse the offer instead of recording it.
    if !granted.iter().all(|c| c.is_grantable_in_v1()) {
        let _ = send_qfct(control_send, reply(false, &[], "capability not grantable")).await;
        return false;
    }
    if let Err(e) = agent.accept_session(session_id, generation, lock_required, lease_ms, now_ms) {
        let _ = send_qfct(control_send, reply(false, &[], e.wire_detail())).await;
        return false;
    }
    let displays = match agent.displays() {
        Ok(displays) if !displays.is_empty() => displays,
        _ => {
            let _ = agent.end_session();
            let _ = send_qfct(control_send, reply(false, &[], "no displays")).await;
            return false;
        }
    };
    if send_qfct(control_send, reply(true, &displays, ""))
        .await
        .is_err()
    {
        let _ = agent.end_session();
        return false;
    }

    let (inbox_tx, authorized_rx, handshake_done, handshake_cancel) =
        spawn_handshake(agent, identity, control_send, None);

    *active = Some(ActiveSession {
        session_id,
        account_id,
        generation,
        next_lease_renew: std::time::Instant::now(),
        renew_seq: 0,
        outstanding_renew: None,
        granted,
        authorized: false,
        handshake_inbox: Some(inbox_tx),
        handshake_done: Some(handshake_done),
        handshake_cancel: Some(handshake_cancel),
        authorized_rx: Some(authorized_rx),
        upload: None,
        relay_keys: None,
    });
    false
}

/// Accept a pending transparent-relay key offer once the session
/// is credential-authorized: generate our ephemeral key, sign the
/// transcript (session, generation, both public keys) with the
/// long-term device key, and send ACCEPT. Sealing locally waits
/// for the controller CONFIRM, so no ciphertext is ever sent to
/// an unsealed peer and no plaintext into a sealed channel.
async fn maybe_accept_relay_keys(
    identity: &AgentIdentity,
    control_send: &ChannelSender,
    active: &mut Option<ActiveSession>,
) {
    use p256::ecdsa::signature::Signer;
    use qfcore_session::transparent::{key_exchange as kx, EndpointKeys};

    let Some(session_state) = active.as_mut() else {
        return;
    };
    if !session_state.authorized {
        return;
    }
    if !matches!(
        session_state.relay_keys,
        Some(RelayKeyState::Offered { .. })
    ) {
        return;
    }
    let Some(RelayKeyState::Offered {
        controller_public_key,
    }) = session_state.relay_keys.take()
    else {
        return;
    };
    let Ok(keys) = EndpointKeys::generate() else {
        return;
    };
    let transcript = kx::transcript(
        &session_state.session_id,
        session_state.generation,
        &controller_public_key,
        &keys.public_key,
    );
    let signature: p256::ecdsa::Signature = identity.device_key.sign(&transcript);
    let frame = kx::Frame {
        kind: kx::ACCEPT,
        session_id: session_state.session_id,
        generation: session_state.generation,
        public_key: keys.public_key.clone(),
        signature: signature.to_bytes().to_vec(),
    };
    if control_send
        .send(TAG_RELAY_KEY_FRAME, kx::encode(&frame))
        .await
        .is_ok()
    {
        session_state.relay_keys = Some(RelayKeyState::Accepted {
            keys,
            controller_public_key,
        });
    }
}

/// Tell the controller the exchange is refused. The frame is
/// unauthenticated on purpose: a mismatch must fail closed now,
/// and a relay that can inject this can already drop the exchange.
async fn send_kx_reject(
    control_send: &ChannelSender,
    session_id: [u8; 16],
    generation: u64,
    reason: u8,
) {
    use qfcore_session::transparent::key_exchange as kx;
    let frame = kx::Frame {
        kind: kx::REJECT,
        session_id,
        generation,
        public_key: vec![reason],
        signature: Vec::new(),
    };
    let _ = control_send
        .send(TAG_RELAY_KEY_FRAME, kx::encode(&frame))
        .await;
}

/// One transparent-relay key-exchange frame from the controller.
/// Strictly bound to the active session+generation; anything else
/// (wrong session, stale generation, duplicate offer, confirm
/// without accept) is dropped and the exchange fails closed on
/// the controller side.
async fn handle_relay_key_frame(
    identity: &AgentIdentity,
    control_send: &ChannelSender,
    session: &Session,
    active: &mut Option<ActiveSession>,
    payload: &[u8],
) {
    use qfcore_session::transparent::{key_exchange as kx, Direction};

    let Some(frame) = kx::decode(payload) else {
        return;
    };
    let Some(session_state) = active.as_mut() else {
        return;
    };
    if frame.session_id != session_state.session_id || frame.generation != session_state.generation
    {
        return;
    }
    match frame.kind {
        kx::OFFER => {
            if session_state.relay_keys.is_none() {
                session_state.relay_keys = Some(RelayKeyState::Offered {
                    controller_public_key: frame.public_key,
                });
                maybe_accept_relay_keys(identity, control_send, active).await;
            }
        }
        kx::CONFIRM => {
            let Some(RelayKeyState::Accepted {
                keys,
                controller_public_key,
            }) = session_state.relay_keys.take()
            else {
                return;
            };
            let transcript = kx::transcript(
                &session_state.session_id,
                session_state.generation,
                &controller_public_key,
                &keys.public_key,
            );
            let Ok(agreement) = keys.agree(
                &controller_public_key,
                &session_state.session_id,
                Direction::AgentToController,
            ) else {
                send_kx_reject(
                    control_send,
                    session_state.session_id,
                    session_state.generation,
                    kx::REJECT_CONFIRM_AUTH,
                )
                .await;
                return;
            };
            // The relay can inject a CONFIRM; only the controller
            // that holds the ephemeral private key can MAC it.
            if !agreement.verify(kx::CONFIRM_LABEL, &transcript, &frame.signature) {
                send_kx_reject(
                    control_send,
                    session_state.session_id,
                    session_state.generation,
                    kx::REJECT_CONFIRM_AUTH,
                )
                .await;
                return;
            }
            let ack_mac = agreement.mac(kx::ACK_LABEL, &transcript);
            session.enable_transparent(agreement.ciphers);
            session_state.relay_keys = Some(RelayKeyState::Sealed);
            let ack = kx::Frame {
                kind: kx::ACK,
                session_id: session_state.session_id,
                generation: session_state.generation,
                public_key: Vec::new(),
                signature: ack_mac.to_vec(),
            };
            let _ = control_send
                .send(TAG_RELAY_KEY_FRAME, kx::encode(&ack))
                .await;
        }
        _ => {}
    }
}

/// Terminal protocol violation on a data channel (spider audit
/// B-04): an unknown or malformed QFCT frame ends the session —
/// never silently dropped while the session runs on. The peer
/// gets an explicit MALFORMED_FRAME error on the offending
/// channel, the server gets SESSION_CLOSE so it tears the
/// session down, and local session state is ended. The agent
/// stays registered for a future session.
async fn end_session_protocol_violation<C, I, E, S, P, B>(
    agent: &mut Agent<C, I, E, S, P, B>,
    active: &mut Option<ActiveSession>,
    control_send: &ChannelSender,
    channel_send: &ChannelSender,
    code: &str,
    detail: &str,
) where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder + Default,
    S: ScreenPowerBackend,
    P: PathPolicy,
    B: ClipboardBackend,
{
    send_error(
        channel_send,
        active.as_ref().map(|s| (s.session_id, Some(s.generation))),
        code,
        detail,
    )
    .await;
    if let Some(current) = active.as_ref() {
        let close = qfcore_session::wire::session_close_message(
            "protocol_violation",
            current.session_id,
            current.generation,
        );
        let _ = send_qfct(control_send, close).await;
        end_active(agent, active).await;
    }
}

async fn end_active<C, I, E, S, P, B>(
    agent: &mut Agent<C, I, E, S, P, B>,
    active: &mut Option<ActiveSession>,
) where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder + Default,
    S: ScreenPowerBackend,
    P: PathPolicy,
    B: ClipboardBackend,
{
    if let Some(mut session_state) = active.take() {
        // A-11: cancel and JOIN the handshake task before the
        // agent can accept another session. Detaching it let a
        // task blocked on a full control queue write a stale
        // handshake frame into the next session on the same
        // connection. The join is bounded: reads observe the
        // cancel flag / closed inbox at once, and one in-flight
        // write is capped by HANDSHAKE_WRITE_TIMEOUT.
        if let Some(cancel) = session_state.handshake_cancel.take() {
            cancel.store(true, Ordering::SeqCst);
        }
        session_state.handshake_inbox = None;
        if let Some(done) = session_state.handshake_done.take() {
            let _ = done.await;
        }
        let _ = agent.abandon_session();
    }
}

/// Returns `Some(code)` on a terminal protocol violation (B-04:
/// unknown type or a header too malformed to receipt; B3-03: the
/// code follows the wire error kind, so a version mismatch is
/// `INCOMPATIBLE_VERSION`); malformed bodies with a parseable
/// generation+seq still get a rejected receipt and return `None`.
async fn handle_input_message<C, I, E, S, P, B>(
    agent: &mut Agent<C, I, E, S, P, B>,
    active: Option<&ActiveSession>,
    input_send: &ChannelSender,
    message: &Message,
    now_ms: u64,
) -> Option<&'static str>
where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder + Default,
    S: ScreenPowerBackend,
    P: PathPolicy,
    B: ClipboardBackend,
{
    let (kind, mut reader) = match Reader::new(&message.payload) {
        Ok(parsed) => parsed,
        Err(e) => return Some(e.protocol_code()),
    };
    if !matches!(kind, msg::INPUT_EVENT | msg::RELEASE_ALL) {
        return Some("MALFORMED_FRAME");
    }
    // P1-09: every sequenced input gets exactly one effect
    // receipt. Generation+seq parse first so even a malformed
    // body or a missing session is answered, never silence.
    let (Ok(generation), Ok(input_seq)) = (reader.u64(), reader.u64()) else {
        return Some("MALFORMED_FRAME");
    };
    let receipt = |executed: bool, code: &str, detail: &str| {
        if executed {
            InputReceipt::executed(generation, input_seq)
        } else {
            InputReceipt::rejected(generation, input_seq, code, detail)
        }
        .encode()
    };
    if active.is_none() {
        let _ = send_qfct(
            input_send,
            receipt(false, "SESSION_EXPIRED", "no active session"),
        )
        .await;
        return None;
    }
    // Generation rides the wire (P0-11): stale-generation input
    // is rejected by the gate, never re-stamped as current.
    let event = match kind {
        msg::INPUT_EVENT => {
            let Ok(event_kind) = reader.u8() else {
                let _ = send_qfct(
                    input_send,
                    receipt(false, "MALFORMED_FRAME", "bad input event"),
                )
                .await;
                return None;
            };
            let mut display = None;
            let event = match event_kind {
                1 => {
                    let Ok(d) = reader.u32() else {
                        let _ = send_qfct(
                            input_send,
                            receipt(false, "MALFORMED_FRAME", "bad input event"),
                        )
                        .await;
                        return None;
                    };
                    display = Some(DisplayId(d));
                    let (Ok(x), Ok(y)) = (reader.i32(), reader.i32()) else {
                        let _ = send_qfct(
                            input_send,
                            receipt(false, "MALFORMED_FRAME", "bad input event"),
                        )
                        .await;
                        return None;
                    };
                    InputEvent::MouseMove { x, y }
                }
                2 => {
                    let Ok(d) = reader.u32() else {
                        let _ = send_qfct(
                            input_send,
                            receipt(false, "MALFORMED_FRAME", "bad input event"),
                        )
                        .await;
                        return None;
                    };
                    display = Some(DisplayId(d));
                    let (Ok(x), Ok(y)) = (reader.i32(), reader.i32()) else {
                        let _ = send_qfct(
                            input_send,
                            receipt(false, "MALFORMED_FRAME", "bad input event"),
                        )
                        .await;
                        return None;
                    };
                    let Ok(button) = reader.u8() else {
                        let _ = send_qfct(
                            input_send,
                            receipt(false, "MALFORMED_FRAME", "bad input event"),
                        )
                        .await;
                        return None;
                    };
                    let Ok(down) = reader.bool() else {
                        let _ = send_qfct(
                            input_send,
                            receipt(false, "MALFORMED_FRAME", "bad input event"),
                        )
                        .await;
                        return None;
                    };
                    let button = match button {
                        0 => MouseButton::Left,
                        1 => MouseButton::Right,
                        2 => MouseButton::Middle,
                        3 => MouseButton::X1,
                        4 => MouseButton::X2,
                        _ => {
                            let _ = send_qfct(
                                input_send,
                                receipt(false, "MALFORMED_FRAME", "bad input event"),
                            )
                            .await;
                            return None;
                        }
                    };
                    InputEvent::MouseButton { x, y, button, down }
                }
                3 => {
                    let Ok(d) = reader.u32() else {
                        let _ = send_qfct(
                            input_send,
                            receipt(false, "MALFORMED_FRAME", "bad input event"),
                        )
                        .await;
                        return None;
                    };
                    display = Some(DisplayId(d));
                    let (Ok(x), Ok(y)) = (reader.i32(), reader.i32()) else {
                        let _ = send_qfct(
                            input_send,
                            receipt(false, "MALFORMED_FRAME", "bad input event"),
                        )
                        .await;
                        return None;
                    };
                    let (Ok(dx), Ok(dy)) = (reader.i32(), reader.i32()) else {
                        let _ = send_qfct(
                            input_send,
                            receipt(false, "MALFORMED_FRAME", "bad input event"),
                        )
                        .await;
                        return None;
                    };
                    InputEvent::Wheel { x, y, dx, dy }
                }
                4 => {
                    let Ok(code) = reader.u32() else {
                        let _ = send_qfct(
                            input_send,
                            receipt(false, "MALFORMED_FRAME", "bad input event"),
                        )
                        .await;
                        return None;
                    };
                    let Ok(down) = reader.bool() else {
                        let _ = send_qfct(
                            input_send,
                            receipt(false, "MALFORMED_FRAME", "bad input event"),
                        )
                        .await;
                        return None;
                    };
                    let Ok(code) = u16::try_from(code) else {
                        let _ = send_qfct(
                            input_send,
                            receipt(false, "MALFORMED_FRAME", "bad input event"),
                        )
                        .await;
                        return None;
                    };
                    InputEvent::Key {
                        key: KeyCode(code),
                        down,
                    }
                }
                5 => {
                    let Ok(text) = reader.str() else {
                        let _ = send_qfct(
                            input_send,
                            receipt(false, "MALFORMED_FRAME", "bad input event"),
                        )
                        .await;
                        return None;
                    };
                    InputEvent::Text { text }
                }
                _ => {
                    let _ = send_qfct(
                        input_send,
                        receipt(false, "MALFORMED_FRAME", "bad input event"),
                    )
                    .await;
                    return None;
                }
            };
            SequencedInput {
                generation,
                input_seq,
                display,
                event,
            }
        }
        msg::RELEASE_ALL => SequencedInput {
            generation,
            input_seq,
            display: None,
            event: InputEvent::ReleaseAll,
        },
        _ => unreachable!("kind gated above"),
    };
    // A rejected input (bad seq/generation/authz) is dropped, not
    // fatal — and answered with a rejected receipt carrying the
    // §8 code (P1-09), so the controller never mistakes silence
    // for success. Receipt send failure = transport loss; the
    // controller's unconfirmed timeout reports it.
    if reader.finish().is_err() {
        // Trailing garbage: malformed body, answered with a
        // rejected receipt and never executed (B-04).
        let _ = send_qfct(
            input_send,
            receipt(false, "MALFORMED_FRAME", "trailing bytes in input frame"),
        )
        .await;
        return None;
    }
    let bytes = match agent.handle_input(event, now_ms) {
        Ok(()) => receipt(true, "", ""),
        Err(e) => receipt(false, e.protocol_code(), e.wire_detail()),
    };
    let _ = send_qfct(input_send, bytes).await;
    None
}

/// Returns `Some(code)` on a terminal protocol violation (B-04:
/// unknown type or truncated/malformed frame fields; B3-03: the
/// code follows the wire error kind); semantic refusals are
/// answered with an ERROR frame and return `None`.
async fn handle_file_message<C, I, E, S, P, B>(
    agent: &mut Agent<C, I, E, S, P, B>,
    active: &mut Option<ActiveSession>,
    file_send: &ChannelSender,
    message: &Message,
    now_ms: u64,
) -> Option<&'static str>
where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder + Default,
    S: ScreenPowerBackend,
    P: PathPolicy,
    B: ClipboardBackend,
{
    // Caller guarantees authorization has landed (requests that
    // arrive earlier queue in the runner; see PendingFileRequest).
    // Never wait for authorization here: this runs on the runner
    // loop that forwards handshake frames, so waiting would
    // deadlock the handshake it waits for.
    let session_state = active.as_mut()?;
    let generation = session_state.generation;
    let session_id = session_state.session_id;
    let (kind, mut reader) = match Reader::new(&message.payload) {
        Ok(parsed) => parsed,
        Err(e) => return Some(e.protocol_code()),
    };
    match kind {
        msg::FILE_LIST_REQ => {
            let Ok(path) = reader.str() else {
                return Some("MALFORMED_FRAME");
            };
            if reader.finish().is_err() {
                return Some("MALFORMED_FRAME");
            }
            match agent.handle_file(FileRequest::ListDir { path }, now_ms) {
                Ok(FileResponse::Listing(entries)) => {
                    let mut w = Writer::new(msg::FILE_LIST_RESP);
                    w.u32(entries.len() as u32);
                    for entry in &entries {
                        qfcore_session::wire::write_entry(
                            &mut w,
                            &qfcore_session::wire::RemoteEntry {
                                name: entry.name.clone(),
                                is_dir: entry.is_dir,
                                size: entry.len,
                            },
                        );
                    }
                    let _ = send_qfct(file_send, w.finish()).await;
                }
                Ok(_) => {
                    send_error(
                        file_send,
                        Some((session_id, Some(generation))),
                        "MALFORMED_FRAME",
                        "unexpected response",
                    )
                    .await
                }
                Err(e) => {
                    send_error(
                        file_send,
                        Some((session_id, Some(generation))),
                        e.protocol_code(),
                        e.wire_detail(),
                    )
                    .await
                }
            }
        }
        msg::FILE_GET_REQ => {
            let Ok(path) = reader.str() else {
                return Some("MALFORMED_FRAME");
            };
            let (Ok(resume_manifest), Ok(resume_bitmap)) = (reader.opt_bytes(), reader.opt_bytes())
            else {
                return Some("MALFORMED_FRAME");
            };
            if reader.finish().is_err() {
                return Some("MALFORMED_FRAME");
            }
            let manifest = match agent.handle_file(FileRequest::Download { path }, now_ms) {
                Ok(FileResponse::DownloadManifest(manifest)) => manifest,
                Ok(_) => {
                    send_error(
                        file_send,
                        Some((session_id, Some(generation))),
                        "MALFORMED_FRAME",
                        "unexpected response",
                    )
                    .await;
                    return None;
                }
                Err(e) => {
                    send_error(
                        file_send,
                        Some((session_id, Some(generation))),
                        e.protocol_code(),
                        e.wire_detail(),
                    )
                    .await;
                    return None;
                }
            };
            // Resume (P0-17): a presented manifest+bitmap is a
            // claim bound to this source object's manifest content
            // identity. Mismatch is an error, never a silent full
            // download under a false resume claim.
            let mut confirmed: Vec<bool> = vec![false; manifest.chunk_count() as usize];
            match (resume_manifest, resume_bitmap) {
                (Some(manifest_bytes), Some(bitmap_bytes)) => {
                    let presented =
                        match qfcore_protocol::file_transfer::Manifest::decode(&manifest_bytes) {
                            Ok(presented) => presented,
                            Err(e) => {
                                send_error(
                                    file_send,
                                    Some((session_id, Some(generation))),
                                    "MALFORMED_FRAME",
                                    &e.to_string(),
                                )
                                .await;
                                agent.files_mut().finish_download(manifest.transfer_id);
                                return None;
                            }
                        };
                    let bitmap = match qfcore_protocol::file_transfer::ConfirmedBitmap::decode(
                        &bitmap_bytes,
                    ) {
                        Ok(bitmap) => bitmap,
                        Err(e) => {
                            send_error(
                                file_send,
                                Some((session_id, Some(generation))),
                                "MALFORMED_FRAME",
                                &e.to_string(),
                            )
                            .await;
                            agent.files_mut().finish_download(manifest.transfer_id);
                            return None;
                        }
                    };
                    match validate_download_resume(&presented, &bitmap, &manifest) {
                        Ok(flags) => confirmed = flags,
                        Err(e) => {
                            send_error(
                                file_send,
                                Some((session_id, Some(generation))),
                                e.protocol_code(),
                                e.wire_detail(),
                            )
                            .await;
                            agent.files_mut().finish_download(manifest.transfer_id);
                            return None;
                        }
                    }
                }
                (None, None) => {}
                _ => {
                    send_error(
                        file_send,
                        Some((session_id, Some(generation))),
                        "MALFORMED_FRAME",
                        "download resume needs both manifest and bitmap",
                    )
                    .await;
                    agent.files_mut().finish_download(manifest.transfer_id);
                    return None;
                }
            }
            let download_started = std::time::Instant::now();
            let manifest_payload = manifest.encode();
            if manifest_payload.len() > ChannelKind::File.default_max_payload_bytes() {
                // A manifest larger than one file-channel frame cannot
                // be delivered. Fail fast and close the download
                // context; otherwise the controller waits for its full
                // response timeout and each retry leaks another held
                // source handle until the session's transfer budget
                // is exhausted.
                send_error(
                    file_send,
                    Some((session_id, Some(generation))),
                    "FRAME_TOO_LARGE",
                    "file manifest exceeds the single-frame limit",
                )
                .await;
                agent.files_mut().finish_download(manifest.transfer_id);
                return None;
            }
            let mut w = Writer::new(msg::FILE_MANIFEST);
            w.bytes(&manifest_payload);
            if send_qfct(file_send, w.finish()).await.is_err() {
                agent.files_mut().finish_download(manifest.transfer_id);
                return None;
            }
            for index in 0..manifest.chunk_count() {
                if confirmed[index as usize] {
                    continue;
                }
                // Per-chunk continuous authorization with FRESH
                // time (A-02: frozen now_ms let expiry/revocation
                // pass unnoticed) against the single lease
                // deadline, plus privacy drift repair (A-05/A-06).
                let fresh_ms = now_ms.saturating_add(download_started.elapsed().as_millis() as u64);
                if let Err(e) = agent.authorize_and_check_privacy(
                    ProtectedOp::FileRead,
                    Some(generation),
                    fresh_ms,
                ) {
                    send_error(
                        file_send,
                        Some((session_id, Some(generation))),
                        e.protocol_code(),
                        e.wire_detail(),
                    )
                    .await;
                    agent.files_mut().finish_download(manifest.transfer_id);
                    return None;
                }
                match agent
                    .files_mut()
                    .download_chunk(manifest.transfer_id, index)
                {
                    Ok(data) => {
                        let frame =
                            qfcore_protocol::resume::encode_chunk_frame(generation, index, &data);
                        let mut w = Writer::new(msg::FILE_CHUNK);
                        w.bytes(&frame);
                        // Bounded send (A-02): a stalled receiver
                        // must not starve the runner loop forever;
                        // abort the download fail-closed instead.
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            send_qfct(file_send, w.finish()),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            _ => {
                                agent.files_mut().finish_download(manifest.transfer_id);
                                return None;
                            }
                        }
                        tokio::task::yield_now().await;
                    }
                    Err(e) => {
                        send_error(
                            file_send,
                            Some((session_id, Some(generation))),
                            e.protocol_code(),
                            e.wire_detail(),
                        )
                        .await;
                        return None;
                    }
                }
            }
            agent.files_mut().finish_download(manifest.transfer_id);
            let _ = send_qfct(file_send, Writer::new(msg::FILE_DONE).finish()).await;
        }
        msg::FILE_PUT_REQ => {
            let Ok(path) = reader.str() else {
                return Some("MALFORMED_FRAME");
            };
            let Ok(manifest_bytes) = reader.bytes() else {
                return Some("MALFORMED_FRAME");
            };
            if reader.finish().is_err() {
                return Some("MALFORMED_FRAME");
            }
            let manifest = match qfcore_protocol::file_transfer::Manifest::decode(&manifest_bytes) {
                Ok(manifest) => manifest,
                Err(e) => {
                    send_error(
                        file_send,
                        Some((session_id, Some(generation))),
                        "MALFORMED_FRAME",
                        &e.to_string(),
                    )
                    .await;
                    return None;
                }
            };
            let transfer_id = manifest.transfer_id;
            match agent.handle_file(
                FileRequest::UploadBegin {
                    manifest,
                    dest_dir: path,
                },
                now_ms,
            ) {
                Ok(FileResponse::UploadMissing(_)) => {
                    session_state.upload = Some(UploadInProgress {
                        transfer_id,
                        since_ack: 0,
                    });
                    match agent.files_mut().upload_bitmap(transfer_id) {
                        Ok(bitmap) => {
                            let complete = bitmap.missing().is_empty();
                            let mut w = Writer::new(msg::FILE_BITMAP);
                            w.bytes(&bitmap.encode());
                            if send_qfct(file_send, w.finish()).await.is_err() {
                                return None;
                            }
                            if complete {
                                // Resume of a fully confirmed upload:
                                // finish immediately (controller read
                                // order expects DONE after BITMAP).
                                finish_upload(agent, session_state, file_send, now_ms).await;
                            }
                        }
                        Err(e) => {
                            send_error(
                                file_send,
                                Some((session_id, Some(generation))),
                                e.protocol_code(),
                                e.wire_detail(),
                            )
                            .await
                        }
                    }
                }
                Ok(_) => {
                    send_error(
                        file_send,
                        Some((session_id, Some(generation))),
                        "MALFORMED_FRAME",
                        "unexpected response",
                    )
                    .await
                }
                Err(e) => {
                    send_error(
                        file_send,
                        Some((session_id, Some(generation))),
                        e.protocol_code(),
                        e.wire_detail(),
                    )
                    .await
                }
            }
        }
        msg::FILE_CHUNK => {
            let Ok(frame) = reader.bytes() else {
                return Some("MALFORMED_FRAME");
            };
            if reader.finish().is_err() {
                return Some("MALFORMED_FRAME");
            }
            let Some((chunk_generation, index, data)) =
                qfcore_protocol::resume::decode_chunk_frame(&frame)
            else {
                send_error(
                    file_send,
                    Some((session_id, Some(generation))),
                    "MALFORMED_FRAME",
                    "bad chunk frame",
                )
                .await;
                return None;
            };
            if chunk_generation != generation {
                // A chunk from a generation transport loss ended
                // can still be in flight when the recovered
                // session starts; its sender is gone, so drop it
                // silently instead of answering into the new
                // session's file channel. A future generation is
                // a live protocol violation and still errors.
                if chunk_generation > generation {
                    send_error(
                        file_send,
                        Some((session_id, Some(generation))),
                        "SEQUENCE_VIOLATION",
                        "chunk generation mismatch",
                    )
                    .await;
                }
                return None;
            }
            let Some(upload) = session_state.upload.as_ref() else {
                send_error(
                    file_send,
                    Some((session_id, Some(generation))),
                    "SESSION_EXPIRED",
                    "no upload in progress",
                )
                .await;
                return None;
            };
            let transfer_id = upload.transfer_id;
            match agent.handle_file(
                FileRequest::UploadChunk {
                    transfer_id,
                    index,
                    data,
                },
                now_ms,
            ) {
                Ok(FileResponse::UploadChunkAccepted { missing }) => {
                    if missing == 0 {
                        // FILE_DONE is the final acknowledgement.
                        finish_upload(agent, session_state, file_send, now_ms).await;
                    } else if let Some(upload) = session_state.upload.as_mut() {
                        upload.since_ack += 1;
                        if upload.since_ack >= FILE_ACK_BATCH {
                            upload.since_ack = 0;
                            // Batched selective ACK: the full
                            // confirmed bitmap, so the controller
                            // slides its window over exactly the
                            // chunks that landed (P1-04).
                            match agent.files_mut().upload_bitmap(transfer_id) {
                                Ok(bitmap) => {
                                    let mut w = Writer::new(msg::FILE_ACK);
                                    w.bytes(&bitmap.encode());
                                    let _ = send_qfct(file_send, w.finish()).await;
                                }
                                Err(e) => {
                                    send_error(
                                        file_send,
                                        Some((session_id, Some(generation))),
                                        e.protocol_code(),
                                        e.wire_detail(),
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                }
                Ok(_) => {
                    send_error(
                        file_send,
                        Some((session_id, Some(generation))),
                        "MALFORMED_FRAME",
                        "unexpected response",
                    )
                    .await
                }
                Err(e) => {
                    send_error(
                        file_send,
                        Some((session_id, Some(generation))),
                        e.protocol_code(),
                        e.wire_detail(),
                    )
                    .await
                }
            }
        }
        // Clipboard rides the file channel. Read/write are
        // independent capabilities; text/PNG-image/file-list all
        // pass the same gate, per-format caps and validation in
        // the agent core — unknown formats and oversize are
        // explicit refusals, never truncation.
        msg::CLIPBOARD_GET_REQ => {
            // Parse before authorization (A-21): a malformed frame
            // is a terminal protocol violation on every channel,
            // not masked as UNAUTHORIZED by an early gate check.
            let Ok(format) = reader.u8() else {
                return Some("MALFORMED_FRAME");
            };
            if reader.finish().is_err() {
                return Some("MALFORMED_FRAME");
            }
            match agent.clipboard_read_format(format, generation, now_ms) {
                Ok(data) => {
                    let mut w = Writer::new(msg::CLIPBOARD_DATA);
                    w.u8(format);
                    w.bytes(&data);
                    let _ = send_qfct(file_send, w.finish()).await;
                }
                Err(e) => {
                    send_error(
                        file_send,
                        Some((session_id, Some(generation))),
                        e.protocol_code(),
                        e.wire_detail(),
                    )
                    .await
                }
            }
        }
        msg::CLIPBOARD_SET_REQ => {
            let Ok(format) = reader.u8() else {
                return Some("MALFORMED_FRAME");
            };
            let Ok(data) = reader.bytes() else {
                return Some("MALFORMED_FRAME");
            };
            if reader.finish().is_err() {
                return Some("MALFORMED_FRAME");
            }
            match agent.clipboard_write_format(format, &data, generation, now_ms) {
                Ok(()) => {
                    let _ = send_qfct(file_send, Writer::new(msg::CLIPBOARD_SET_OK).finish()).await;
                }
                Err(e) => {
                    send_error(
                        file_send,
                        Some((session_id, Some(generation))),
                        e.protocol_code(),
                        e.wire_detail(),
                    )
                    .await
                }
            }
        }
        _ => return Some("MALFORMED_FRAME"),
    }
    None
}

async fn finish_upload<C, I, E, S, P, B>(
    agent: &mut Agent<C, I, E, S, P, B>,
    session_state: &mut ActiveSession,
    file_send: &ChannelSender,
    now_ms: u64,
) where
    C: CaptureBackend,
    I: InputBackend,
    E: FrameEncoder + Default,
    S: ScreenPowerBackend,
    P: PathPolicy,
    B: ClipboardBackend,
{
    let Some(upload) = session_state.upload.take() else {
        return;
    };
    match agent.handle_file(
        FileRequest::UploadFinish {
            transfer_id: upload.transfer_id,
        },
        now_ms,
    ) {
        Ok(FileResponse::UploadFinished { .. }) => {
            let _ = send_qfct(file_send, Writer::new(msg::FILE_DONE).finish()).await;
        }
        Ok(_) => {
            send_error(
                file_send,
                Some((session_state.session_id, Some(session_state.generation))),
                "MALFORMED_FRAME",
                "unexpected response",
            )
            .await
        }
        Err(e) => {
            send_error(
                file_send,
                Some((session_state.session_id, Some(session_state.generation))),
                e.protocol_code(),
                e.wire_detail(),
            )
            .await
        }
    }
}

#[cfg(test)]
mod handshake_cancel_tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_handshake_channel_never_writes_or_reads() {
        // A-11: once the owning session ends, the handshake task
        // must not enqueue a stale frame into the shared control
        // channel (it would land in the next session), and
        // queued frames of the dead session must not keep it
        // alive answering.
        let (session, peer) =
            qfcore_session::Session::pair_memory(qfcore_session::SessionConfig::default());
        let mut peer_control = peer.take_receiver(ChannelKind::Control).unwrap();
        let cancelled = Arc::new(AtomicBool::new(true));
        let (inbox_tx, inbox_rx) = std_mpsc::sync_channel::<Vec<u8>>(4);
        inbox_tx.send(vec![1, 2, 3]).unwrap();
        let mut channel = HandshakeInboxChannel {
            send: session.sender(ChannelKind::Control),
            inbox: inbox_rx,
            handle: tokio::runtime::Handle::current(),
            cancelled,
        };
        // write_wire_frame / read_wire_frame block_on: run them
        // off the async worker like spawn_handshake does.
        let (write_err, read_err) = tokio::task::spawn_blocking(move || {
            let wire = [0u8, 0, 0, 3, 9, 9, 9];
            let write = channel.write_wire_frame(&wire).unwrap_err();
            let read = channel
                .read_wire_frame(std::time::Instant::now() + Duration::from_secs(5))
                .unwrap_err();
            (write, read)
        })
        .await
        .unwrap();
        assert_eq!(write_err.code, "TRANSPORT_LOST");
        assert_eq!(read_err.code, "TRANSPORT_LOST");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), peer_control.recv())
                .await
                .is_err(),
            "cancelled handshake frame must never reach the peer"
        );
    }
}

#[cfg(test)]
mod desktop_wire_tests {
    use super::*;

    #[test]
    fn desktop_wire_preserves_h264_codec_byte() {
        let frame = EncodedFrame {
            display: DisplayId(7),
            frame_seq: 4,
            width: 8,
            height: 4,
            keyframe: false,
            captured_at_ms: 12,
            codec: qfcore_session::wire::DESKTOP_CODEC_H264,
            payload: vec![1, 2, 3, 4],
        };
        let mut w = Writer::new(msg::DESKTOP_FRAME);
        write_desktop_identity(&mut w, &frame);
        w.bytes(&frame.payload);
        let bytes = w.finish();
        let (kind, mut reader) = Reader::new(&bytes).expect("qfct");
        assert_eq!(kind, msg::DESKTOP_FRAME);
        assert_eq!(reader.u32().unwrap(), 7);
        assert_eq!(reader.u64().unwrap(), 4);
        assert_eq!(reader.u32().unwrap(), 8);
        assert_eq!(reader.u32().unwrap(), 4);
        assert!(!reader.bool().unwrap());
        assert_eq!(reader.u64().unwrap(), 3);
        assert_eq!(
            reader.u8().unwrap(),
            qfcore_session::wire::DESKTOP_CODEC_H264
        );
        assert_eq!(reader.bytes().unwrap(), vec![1, 2, 3, 4]);
        reader.finish().unwrap();
    }
}

#[cfg(test)]
mod offer_binding_tests {
    use super::*;

    fn snapshot_for(
        account: &str,
        device: &str,
        session_id: [u8; 16],
        generation: u64,
        caps: &[Capability],
    ) -> qfcore_protocol::AuthorizationSnapshot {
        qfcore_protocol::AuthorizationSnapshot::synthetic(
            account,
            device,
            session_id,
            generation,
            caps,
            [5u8; 16],
            0,
            u64::MAX,
        )
        .unwrap()
    }

    #[test]
    fn verified_credential_must_match_offer_identity_and_ceiling() {
        let offered = [Capability::ViewDesktop, Capability::InputKeyboard];
        let good = snapshot_for("alice", "dev-1", [1u8; 16], 1, &[Capability::ViewDesktop]);
        assert!(authorization_matches_offer(
            &good, "dev-1", [1u8; 16], "alice", 1, &offered
        ));

        let other_session =
            snapshot_for("alice", "dev-1", [2u8; 16], 1, &[Capability::ViewDesktop]);
        assert!(!authorization_matches_offer(
            &other_session,
            "dev-1",
            [1u8; 16],
            "alice",
            1,
            &offered
        ));
        let other_account = snapshot_for("bob", "dev-1", [1u8; 16], 1, &[Capability::ViewDesktop]);
        assert!(!authorization_matches_offer(
            &other_account,
            "dev-1",
            [1u8; 16],
            "alice",
            1,
            &offered
        ));
        let other_generation =
            snapshot_for("alice", "dev-1", [1u8; 16], 2, &[Capability::ViewDesktop]);
        assert!(!authorization_matches_offer(
            &other_generation,
            "dev-1",
            [1u8; 16],
            "alice",
            1,
            &offered
        ));
        let wider = snapshot_for(
            "alice",
            "dev-1",
            [1u8; 16],
            1,
            &[Capability::ViewDesktop, Capability::FileWrite],
        );
        assert!(!authorization_matches_offer(
            &wider, "dev-1", [1u8; 16], "alice", 1, &offered
        ));
    }
}

//! Stable product API over [`Controller`] (total-review P1-15).
//!
//! QFRemote product code talks to [`ProductClient`], not to wire
//! types: device list, session open, capability query, error-code
//! catalog and bounded state subscription. The surface is pinned
//! by `qfcore_protocol::product::PRODUCT_API_SURFACE` and
//! documented in `docs/PRODUCT-API.md`; renaming an entry is a
//! breaking product change.
//!
//! P0-01 is not closed: no production account authority exists
//! yet, so constructing a client still takes the caller's
//! [`ServerAuth`] (development/test identity). Product code must
//! not treat that as account authentication.

use std::collections::{HashMap, HashSet};

use qfcore_protocol::authorization::Capability;
use qfcore_protocol::product::{
    capability_catalog, error_code_catalog, CapabilityInfo, ProductConfig, ProductState, StateHub,
    StateSubscription,
};

use crate::{Controller, DeviceInfo, Result, Session};

/// Product-facing client: one authenticated controller connection
/// plus the state hub product UI subscribes to.
pub struct ProductClient {
    controller: Controller,
    config: ProductConfig,
    state: StateHub,
    /// `(session_id, generation)` pairs whose terminal `SessionClosed`
    /// event has already been published. The session id is required:
    /// a brand-new session always starts at generation 1, so
    /// `(device_id, generation)` is not unique across sessions.
    closed_notified: HashSet<([u8; 16], u64)>,
    /// Last session id seen for each `(device_id, generation)` route;
    /// lets the legacy `note_session_closed(device, generation)` API
    /// find the same identity used by the session-aware close paths.
    session_routes: HashMap<(String, u64), [u8; 16]>,
    /// Generation-only dedupe for the legacy notification path when
    /// no routed session was observed by this client.
    legacy_closed_notified: HashSet<(String, u64)>,
}

impl ProductClient {
    pub fn new(mut controller: Controller, config: ProductConfig) -> Self {
        // Product-config opt-in (default off = terminating relay).
        // Applied before any session opens; a server/agent mode
        // mismatch fails closed in the key exchange.
        controller.set_transparent_relay(config.transparent_relay);
        Self {
            controller,
            config,
            state: StateHub::new(),
            closed_notified: HashSet::new(),
            session_routes: HashMap::new(),
            legacy_closed_notified: HashSet::new(),
        }
    }

    fn remember_session(&mut self, session: &Session) {
        let route = (session.device_id.clone(), session.generation);
        self.session_routes
            .insert(route.clone(), session.session_id);
        // A fresh session resets generation to 1; it must be allowed
        // to publish its own terminal event even if an older session
        // with the same device/generation was closed before.
        self.legacy_closed_notified.remove(&route);
    }

    /// Whether transparent-relay sealing is opted in via product
    /// configuration for sessions opened through this client.
    pub fn transparent_relay(&self) -> bool {
        self.config.transparent_relay
    }

    pub fn config(&self) -> &ProductConfig {
        &self.config
    }

    /// Subscribe to product state changes (bounded, drop-oldest;
    /// see `StateSubscription::dropped`).
    pub fn subscribe_state(&self) -> StateSubscription {
        self.state.subscribe()
    }

    /// Capability query: every capability product code may request,
    /// with `automation.execute` listed but never grantable in v1.
    pub fn capabilities(&self) -> Vec<CapabilityInfo> {
        capability_catalog()
    }

    /// Every stable error code product code should handle
    /// (`ControllerError::protocol_code` values).
    pub fn error_codes(&self) -> Vec<&'static str> {
        error_code_catalog()
    }

    /// List devices visible to this account; publishes a
    /// `DeviceList` state event with online/total counts.
    pub async fn list_devices(&mut self) -> Result<Vec<DeviceInfo>> {
        let devices = self.controller.list_devices().await?;
        self.state.publish(ProductState::DeviceList {
            online: devices.iter().filter(|d| d.online).count(),
            total: devices.len(),
        });
        Ok(devices)
    }

    /// Open a session with exactly the requested capabilities
    /// (least privilege: request only what the feature uses;
    /// clipboard directions and audio are independent). Publishes
    /// `SessionOpened` on success; refusals keep the server's
    /// stable error code.
    pub async fn open_session(
        &mut self,
        device_id: &str,
        requested: &[Capability],
    ) -> Result<Session> {
        let session = self.controller.open_session(device_id, requested).await?;
        self.remember_session(&session);
        self.state.publish(ProductState::SessionOpened {
            device_id: session.device_id.clone(),
            generation: session.generation,
        });
        Ok(session)
    }

    /// Reconnect automatically after transport loss and recover the
    /// session from the pair returned by [`Session::into_recovery`].
    /// The controller-side retry is bounded (three attempts, frozen
    /// 1 s / 2 s / 4 s backoff) and publishes the recovered (new)
    /// generation as `SessionOpened`.
    pub async fn reconnect_session(
        &mut self,
        session_id: [u8; 16],
        recovery_token: [u8; 16],
    ) -> Result<Session> {
        let session = self
            .controller
            .reconnect_session(session_id, recovery_token)
            .await?;
        self.remember_session(&session);
        self.state.publish(ProductState::SessionOpened {
            device_id: session.device_id.clone(),
            generation: session.generation,
        });
        Ok(session)
    }

    /// Publish the terminal `SessionClosed` event for a session
    /// generation exactly once; repeat notifications for the
    /// same generation are suppressed.
    fn publish_closed_once(&mut self, session_id: [u8; 16], device_id: &str, generation: u64) {
        if self.closed_notified.insert((session_id, generation)) {
            self.state.publish(ProductState::SessionClosed {
                device_id: device_id.to_string(),
                generation,
            });
        }
    }

    /// Close a session opened through this client and publish
    /// `SessionClosed` exactly once for its generation, whether
    /// the clean close succeeds or fails (QFR-A01).
    pub async fn close_session(&mut self, session: Session) -> Result<()> {
        let (session_id, device_id, generation) = (
            session.session_id,
            session.device_id.clone(),
            session.generation,
        );
        self.remember_session(&session);
        let result = session.close().await;
        self.publish_closed_once(session_id, &device_id, generation);
        result
    }

    /// Abruptly disconnect a session opened through this client
    /// and publish `SessionClosed` exactly once (QFR-A01).
    pub fn disconnect_session(&mut self, session: Session) {
        let (session_id, device_id, generation) = (
            session.session_id,
            session.device_id.clone(),
            session.generation,
        );
        self.remember_session(&session);
        session.disconnect();
        self.publish_closed_once(session_id, &device_id, generation);
    }

    /// Record a terminal close observed outside the close paths
    /// above (server `SESSION_CLOSED` notice, transport loss,
    /// recovery superseding this generation) and publish
    /// `SessionClosed` exactly once for that generation
    /// (QFR-A01). Safe to call repeatedly and after
    /// `close_session`/`disconnect_session`.
    pub fn note_session_closed(&mut self, device_id: &str, generation: u64) {
        let route = (device_id.to_string(), generation);
        if let Some(session_id) = self.session_routes.get(&route).copied() {
            if self.closed_notified.contains(&(session_id, generation)) {
                return;
            }
            self.publish_closed_once(session_id, device_id, generation);
            return;
        }
        // Legacy caller has no session id (for example a raw server
        // SESSION_CLOSED notice from pre-routing code). Keep its
        // idempotence, but do not poison a later open_session: that
        // path clears this legacy marker when the new route is known.
        if self.legacy_closed_notified.insert(route) {
            self.state.publish(ProductState::SessionClosed {
                device_id: device_id.to_string(),
                generation,
            });
        }
    }

    /// Escape hatch for features not yet on the stable surface.
    /// New product features should extend `ProductClient` (and the
    /// snapshot) instead of reaching through here.
    pub fn controller_mut(&mut self) -> &mut Controller {
        &mut self.controller
    }
}

#[cfg(test)]
mod tests {
    use qfcore_protocol::product::PRODUCT_API_SURFACE;

    /// API surface snapshot: the pinned list and the product doc
    /// must agree, entry for entry.
    #[test]
    fn api_surface_snapshot_matches_doc() {
        let expected = [
            "ProductClient::list_devices",
            "ProductClient::open_session",
            "ProductClient::reconnect_session",
            "ProductClient::close_session",
            "ProductClient::disconnect_session",
            "ProductClient::note_session_closed",
            "ProductClient::capabilities",
            "ProductClient::error_codes",
            "ProductClient::subscribe_state",
            "ProductConfig::resolve",
            "capability_catalog",
            "error_code_catalog",
            "StateHub::subscribe",
            "run_first_run",
            "AccountAuthority::authorize_account",
            "AccountAuthority::validate_session",
        ];
        assert_eq!(PRODUCT_API_SURFACE, expected);
        let doc = include_str!("../../../docs/PRODUCT-API.md");
        for entry in PRODUCT_API_SURFACE {
            assert!(doc.contains(entry), "docs/PRODUCT-API.md missing {entry}");
        }
    }

    /// QFR-A01: every end path publishes exactly one terminal
    /// SessionClosed per generation; repeats are suppressed and
    /// a later generation still notifies.
    #[tokio::test]
    async fn session_closed_published_exactly_once_per_generation() {
        use std::sync::{Arc, RwLock};

        use qfcore_session::{ChannelKind, SessionConfig};
        use tokio::sync::Mutex;

        use super::*;
        use crate::display_compat::{DisplayId, DisplayInfo, DisplaySet, Scale};
        use crate::frame_codec::{FrameDecoder, FrameReassembler};
        use crate::{audio, DesktopChannel, FileChannel, InputChannel};

        let (wire, _peer) = qfcore_session::Session::pair_memory(SessionConfig::default());
        let control_send = wire.sender(ChannelKind::Control);
        let control_recv = wire.take_receiver(ChannelKind::Control).unwrap();
        let controller = Controller {
            session: wire,
            control_send: control_send.clone(),
            control_recv: Arc::new(Mutex::new(control_recv)),
            account_id: "alice".into(),
            transparent_relay: false,
            reconnect: None,
        };
        let mut client = ProductClient::new(controller, ProductConfig::default());
        let sub = client.subscribe_state();

        let make_session = |session_id: [u8; 16], generation: u64| {
            let (w, _p) = qfcore_session::Session::pair_memory(SessionConfig::default());
            let display_set = Arc::new(RwLock::new(
                DisplaySet::new(vec![DisplayInfo {
                    id: DisplayId(0),
                    origin_x: 0,
                    origin_y: 0,
                    width_px: 320,
                    height_px: 200,
                    scale: Scale::unity(),
                }])
                .unwrap(),
            ));
            Session {
                control_send: w.sender(ChannelKind::Control),
                control_recv: Arc::new(Mutex::new(w.take_receiver(ChannelKind::Control).unwrap())),
                device_id: "dev-1".into(),
                session_id,
                generation,
                recovery_token: [0; 16],
                granted_capabilities: Vec::new(),
                handshake: None,
                first_frame_marked: false,
                desktop: DesktopChannel {
                    send: w.sender(ChannelKind::Desktop),
                    recv: w.take_receiver(ChannelKind::Desktop).unwrap(),
                    decoder: FrameDecoder::new(),
                    reassembler: FrameReassembler::new(),
                    jitter: audio::JitterBuffer::default(),
                    pending_frames: std::collections::VecDeque::new(),
                    displays: Arc::clone(&display_set),
                    selected: std::collections::HashSet::new(),
                    displays_changed: Vec::new(),
                },
                input: InputChannel::new(
                    w.sender(ChannelKind::Input),
                    w.take_receiver(ChannelKind::Input).unwrap(),
                    display_set,
                    generation,
                ),
                file: FileChannel {
                    send: w.sender(ChannelKind::File),
                    recv: w.take_receiver(ChannelKind::File).unwrap(),
                    session_id,
                    generation,
                },
            }
        };

        client.disconnect_session(make_session([7; 16], 3));
        client.note_session_closed("dev-1", 3);
        client.note_session_closed("dev-1", 3);
        client.note_session_closed("dev-1", 4);
        assert_eq!(
            sub.drain(),
            vec![
                ProductState::SessionClosed {
                    device_id: "dev-1".into(),
                    generation: 3,
                },
                ProductState::SessionClosed {
                    device_id: "dev-1".into(),
                    generation: 4,
                },
            ]
        );

        // A brand-new controller session restarts at generation 1.
        // Two different logical sessions with the same device and
        // generation must each produce their own terminal event.
        client.disconnect_session(make_session([1; 16], 1));
        client.disconnect_session(make_session([2; 16], 1));
        assert_eq!(
            sub.drain(),
            vec![
                ProductState::SessionClosed {
                    device_id: "dev-1".into(),
                    generation: 1,
                },
                ProductState::SessionClosed {
                    device_id: "dev-1".into(),
                    generation: 1,
                },
            ],
            "closed-event dedupe identity must include session id"
        );
    }
}

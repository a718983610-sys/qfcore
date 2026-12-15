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

use std::collections::HashSet;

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
    /// (device_id, generation) pairs whose terminal
    /// `SessionClosed` event has already been published; the
    /// same generation must produce exactly one terminal event
    /// however the session ends (QFR-A01).
    closed_notified: HashSet<(String, u64)>,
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
        }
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
        self.state.publish(ProductState::SessionOpened {
            device_id: session.device_id.clone(),
            generation: session.generation,
        });
        Ok(session)
    }

    /// Publish the terminal `SessionClosed` event for a session
    /// generation exactly once; repeat notifications for the
    /// same generation are suppressed.
    fn publish_closed_once(&mut self, device_id: &str, generation: u64) {
        if self
            .closed_notified
            .insert((device_id.to_string(), generation))
        {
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
        let (device_id, generation) = (session.device_id.clone(), session.generation);
        let result = session.close().await;
        self.publish_closed_once(&device_id, generation);
        result
    }

    /// Abruptly disconnect a session opened through this client
    /// and publish `SessionClosed` exactly once (QFR-A01).
    pub fn disconnect_session(&mut self, session: Session) {
        let (device_id, generation) = (session.device_id.clone(), session.generation);
        session.disconnect();
        self.publish_closed_once(&device_id, generation);
    }

    /// Record a terminal close observed outside the close paths
    /// above (server `SESSION_CLOSED` notice, transport loss,
    /// recovery superseding this generation) and publish
    /// `SessionClosed` exactly once for that generation
    /// (QFR-A01). Safe to call repeatedly and after
    /// `close_session`/`disconnect_session`.
    pub fn note_session_closed(&mut self, device_id: &str, generation: u64) {
        self.publish_closed_once(device_id, generation);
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
        };
        let mut client = ProductClient::new(controller, ProductConfig::default());
        let sub = client.subscribe_state();

        let make_session = |generation: u64| {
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
                session_id: [7; 16],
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
                    session_id: [7; 16],
                    generation,
                },
            }
        };

        client.disconnect_session(make_session(3));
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
    }
}

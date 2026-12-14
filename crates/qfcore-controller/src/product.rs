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
}

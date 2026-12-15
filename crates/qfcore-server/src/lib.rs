//! QFCore coordination server and terminating session relay.
//!
//! This crate is the server half that was missing between
//! `qfcore-protocol` (identity, credentials, authorization, revocation
//! models) and `qfcore-transport` (QUIC streams):
//!
//! - **Device registry** — an agent registers over QUIC by answering a
//!   single-use registration challenge with the existing COSE_Sign1 +
//!   ES256 device proof (`qfcore_protocol::signature::verify_device_proof`,
//!   purpose `registration`, generation 0). No new authentication scheme
//!   is invented here. Heartbeats on the agent control stream drive
//!   online/offline state; [`ServerHandle::list_devices`] and the wire
//!   list query expose the registry.
//! - **Session matchmaking** — a controller asks for a device; the
//!   server checks liveness, busyness and the injected
//!   [`SessionAuthorizer`] (account/device ownership + capability
//!   ceiling), then issues a short-term authorization credential with
//!   `qfcore_protocol::credential::IssuedAuthorization::issue` and
//!   immediately runs it through `verify_issued_authorization` so the
//!   session only ever holds a verified
//!   [`qfcore_protocol::AuthorizationSnapshot`]. The agent is notified
//!   on its control stream and must accept before any channel opens.
//!   Rejections carry stable error codes ([`ServerError::code`]):
//!   `DEVICE_OFFLINE`, `UNAUTHORIZED`, `DEVICE_BUSY`, …
//! - **Relay** — desktop, input and file traffic ride the
//!   `qfcore-session` channel layer (one QUIC stream per channel per
//!   side), forwarded message-by-message by the server. Reliable
//!   channels back-pressure the sender; the desktop channel drops
//!   oldest frames under load. A shared per-session token bucket
//!   caps aggregate relay bandwidth. Session close, max-duration
//!   timeout, peer disconnect and revocation cancel every relay task,
//!   drain stale queues and notify both ends with `SESSION_CLOSED`.
//!
//! # Design decisions and open items
//!
//! - **Terminating relay, not transparent relay.** The approved
//!   `docs/TRANSPORT-RELAY-CONTRACT-v1.md` covers only transparent UDP
//!   relay and explicitly excludes a terminating (application-level)
//!   relay from the first implementation. This crate implements the
//!   terminating model because the current product direction is to
//!   finish the kernel first and take one final ruling afterwards.
//!   TODO(final-ruling): the terminating relay needs that ruling (or an
//!   end-to-end encrypted envelope design) before production use; the
//!   transparent-relay contract must not be cited as its safety basis.
//!   Consequence: the server can read relayed frames. Payload
//!   confidentiality against the server is NOT provided here.
//! - **Account authentication.** A controller `AUTH_REQ` may carry an
//!   account-authority token. The server verifies it with
//!   [`SignedTokenAccountAuthority`] (keys pinned on
//!   [`ServerConfig::account_token_authority`]) and the account is the
//!   one inside the token; a self-reported id that disagrees is
//!   refused. A token that only has the right shape does not
//!   authenticate, and with no pinned key a presented token is
//!   refused rather than falling back to the claimed account. No
//!   token is refused as well (A1-1) unless the development
//!   self-assert triple gate holds: explicit
//!   [`ServerConfig::allow_dev_self_assert`] opt-in (the binary
//!   sets it only from `--test-keys`, itself gated by flag +
//!   debug build + `QFCORE_DEV_MODE=1`), a debug build, and no
//!   pinned account-token key. Pinning a key therefore makes a
//!   verified token mandatory. *Whether* the account may
//!   use a device stays [`SessionAuthorizer`] — token device bindings
//!   are not the admission gate. Issuance stays in the account service.
//! - **TLS material**: ALPN is the frozen production `qfcore/1`
//!   everywhere; pinning + replaceable issuance live in
//!   `qfcore_transport::production` (see `docs/PRODUCTION-TLS.md`).
//!   No formal CA exists yet, so issuance fails closed and the
//!   binary loads operator DER cert/key files (or dev test keys).
//! - **Registry + revocation persist** to `ServerConfig::state_path`
//!   when set (P0-02/P0-10): restart restores device/key bindings
//!   and revoked devices/accounts; a corrupt state file fails
//!   startup closed. TODO(multi-node): shared revocation across
//!   nodes needs the account-authority store.
//! - **Lease renewal** (P0-09): the agent renews every 10 s
//!   (`LEASE_RENEW_REQ`), each renewal grants at most the 30 s
//!   lease; the server tears the session down at lease expiry and
//!   the agent independently stops at its own deadline if renewals
//!   stop being acknowledged. Session max-duration is a separate
//!   hard cap and does not substitute for the device lease.
//! - Wire format is QFCT v1 (`qfcore_session::wire`), the single
//!   application format shared by server, agent and controller.
//!   TODO(wire-schema): fold into `proto/qfcore/v1` when the schema
//!   line freezes server control messages.

mod account;
mod client;
mod registry;
mod relay;
mod server;
mod store;
pub use qfcore_session::transparent;

pub use account::{
    inspect_account_token, issue_account_token, AccountAuthority, AccountDeviceBinding,
    AccountIdentity, AccountRevocationHook, AccountTokenClaims, InspectedAccountToken,
    LabAccountAuthority, SignedTokenAccountAuthority, UnprovisionedAccountAuthority,
};
pub use client::{
    AgentClient, AgentRegistration, Channel, ControllerClient, IncomingChannel, SessionChannels,
};
pub use qfcore_session::ChannelKind;
pub use registry::{AllowlistAuthorizer, DeviceInfo, DeviceStatus, SessionAuthorizer};
pub use relay::{QosClass, QosStatsSnapshot};
pub use server::{Result, Server, ServerConfig, ServerError, ServerHandle};
pub use transparent::RelayMode;

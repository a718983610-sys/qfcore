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
//! - **Relay** — desktop, input and file traffic ride three separate
//!   QUIC bidirectional streams per side, forwarded frame-by-frame by
//!   the server. Forwarding is await-driven, so a slow receiver
//!   back-pressures the sender through QUIC flow control; a shared
//!   per-session token bucket caps aggregate relay bandwidth. Session
//!   close, idle/max-duration timeout, peer disconnect and revocation
//!   all cancel every relay task and drop every stream — no dangling
//!   streams are left behind.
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
//! - **Account authentication is injected, not invented.** There is no
//!   account credential system in the protocol crate yet, so *who* the
//!   controller is arrives as an `account_id` string and *whether* it
//!   may use a device is decided by [`SessionAuthorizer`].
//!   TODO(account-auth): bind `account_id` to a real authenticated
//!   account session (and mTLS / account proof on the controller
//!   connection) before production; until then the allowlist binary
//!   mode is a development deployment shape only.
//! - **TLS material** comes from `qfcore_transport::TestTls`
//!   (self-signed, pinned, test ALPN) because the transport adapter
//!   exposes no production certificate path yet. The binary loads DER
//!   cert/key files into that shape.
//!   TODO(production-tls): real CA-issued server certificate, frozen
//!   ALPN `qfcore/1`, PEM loading and client-certificate policy belong
//!   to the transport adapter; this crate must switch when they land.
//! - **Registry is in-memory.** Restart loses registrations; agents
//!   re-register (registration is cheap and idempotent for the same
//!   device key). TODO(persistence): durable registry + ownership
//!   binding records, shared revocation state across nodes.
//! - **Lease renewal** (30 s lease / 10 s renewal in
//!   `docs/SESSION-AUTHORIZATION-v1.md`) is modelled by session
//!   max-duration + revocation here, not by a renewal protocol.
//!   TODO(lease): agent-initiated renewal against the coordinator
//!   before production; the max-duration cap is the interim bound.
//! - Wire format is a small length-prefixed binary control protocol
//!   (see `wire` module docs), not the Protobuf envelope: control
//!   messages here are server-local and predate a frozen schema.
//!   TODO(wire-schema): fold into `proto/qfcore/v1` when the schema
//!   line freezes server control messages.

mod client;
mod registry;
mod relay;
mod server;
mod wire;

pub use client::{
    AgentClient, AgentRegistration, ChannelKind, ControllerClient, IncomingChannel, SessionChannels,
};
pub use registry::{AllowlistAuthorizer, DeviceInfo, DeviceStatus, SessionAuthorizer};
pub use server::{Server, ServerConfig, ServerError, ServerHandle};

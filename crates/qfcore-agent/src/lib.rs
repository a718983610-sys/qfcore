//! QFCore agent （被控端）: capture → encode → send, input → inject,
//! file service, privacy lock, registration/heartbeat/session loop.
//!
//! Backends are traits with mock implementations for Linux tests and
//! Windows implementations (`#[cfg(windows)]`, DXGI / SendInput /
//! monitor power) that are **unverified** — never compiled or run on
//! Windows yet. See README.md for the full unverified list and TODOs.
//! Nothing here is production-ready: wire format and TLS identity
//! are bring-up seams (see `agent` module docs).

pub mod agent;
pub mod capture;
pub mod codec;
pub mod error;
pub mod files;
pub mod input;
pub mod privacy;

#[cfg(windows)]
pub mod windows;

pub use agent::{run_client, Agent, AgentConfig, AgentState};
pub use capture::{
    CaptureBackend, DisplayId, DisplayInfo, FrameRateLimiter, MockCaptureBackend, RawFrame, Scale,
};
pub use codec::{DiffRleDecoder, DiffRleEncoder, EncodedFrame, FrameEncoder, H264Encoder};
pub use error::{AgentError, AgentResult};
pub use files::{FileRequest, FileResponse, FileService, PathPolicy, RootedPathPolicy};
pub use input::{
    InputBackend, InputEvent, InputGate, KeyCode, MockInputBackend, MouseButton, SequencedInput,
};
pub use privacy::{MockScreenPower, PrivacyLock, PrivacyState, ScreenPowerBackend};

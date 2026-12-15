//! QFCore agent （被控端）: capture → encode → send, input → inject,
//! file service, privacy lock, registration/heartbeat/session loop.
//!
//! Backends are traits with mock implementations for Linux tests and
//! Windows implementations (`#[cfg(windows)]`, DXGI / SendInput /
//! WASAPI loopback / monitor power) that are **unverified** on a real
//! device. See README.md for the full unverified list and TODOs.
//! Wire format is QFCT v1 over the session channel layer; TLS
//! identity is the transport crate's pinned self-signed shape (see
//! `agent` module docs for TODOs).

pub mod agent;
pub mod audio;
pub mod authz;
pub mod capture;
pub mod clipboard;
pub mod codec;
pub mod error;
pub mod files;
mod h264_ffmpeg;
pub mod input;
pub mod key_store;
pub mod media_pipeline;
pub mod platform;
pub mod privacy;
pub mod service;

#[cfg(windows)]
pub mod windows;

pub use agent::{
    run_client, run_session, Agent, AgentConfig, AgentIdentity, AgentState, CleanupItem,
    CleanupReport, CleanupStatus, DisplaysChanged,
};
pub use audio::{AudioSource, MockAudioSource};
pub use authz::{authorize, AuthzDeny, ProtectedOp, SessionAuthorization};
pub use capture::{
    CaptureBackend, DisplayEventGate, DisplayId, DisplayInfo, EnumeratedOutput, FrameRateLimiter,
    HotplugIdError, HotplugIds, MockCaptureBackend, RawFrame, Scale,
};
pub use clipboard::{ClipboardBackend, MockClipboard};
pub use codec::{DiffRleDecoder, DiffRleEncoder, EncodedFrame, FrameEncoder, H264Encoder};
pub use error::{AgentError, AgentResult, FileFailure};
pub use files::{
    AllowlistPathPolicy, FileRequest, FileResponse, FileService, PathPolicy, TransferContext,
};
pub use input::{
    is_extended_vk, key_matrix, InputBackend, InputEvent, InputGate, KeyCode, MockInputBackend,
    MouseButton, SequencedInput,
};
pub use media_pipeline::{
    default_candidates, encode_error, encode_error_code, probe_hardware_h264, probe_software_h264,
    select_encoder, AdaptiveBitrate, BitrateSink, CodecKind, DropDecision, EncodeErrorCode,
    EncoderCandidate, EncoderSelection, FrameDropPolicy, H264FrameEncoder, MediaPipeline,
    MockBitrateSink, MockH264Encoder, NetworkFeedback, PipelineStats, SelectionAttempt,
};
pub use platform::{Availability, CapabilityReport, Feature, PlatformKind};
pub use privacy::{MockScreenPower, PrivacyLock, PrivacyState, ScreenPowerBackend};

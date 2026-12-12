//! End-to-end integration tests for the QFCore kernel: server +
//! agent + controller wired through the session channel layer and
//! QFCT v1. The in-process suite runs over the in-memory transport
//! (no UDP); the QUIC suite is retained for CI environments where
//! loopback UDP works.

//! Build-time Protobuf code generation (Sprint 03 L3, prost integration).
//!
//! Generates Rust message types from the single source of truth
//! `proto/qfcore/v1/core.proto` into `OUT_DIR`; generated `.rs` files
//! are never committed. The generator versions are locked in
//! `Cargo.toml` (prost-build `=0.14.6`, matching prost `=0.14.6`).
//! Requires a `protoc` binary >= 3.15 (the `.proto` uses `optional`
//! scalar fields): local builds use protoc 30.2, CI installs
//! protobuf-compiler when it is missing (see `.github/workflows/ci.yml`).

fn main() {
    prost_build::Config::new()
        .compile_protos(&["../../proto/qfcore/v1/core.proto"], &["../../proto"])
        .expect("prost-build failed: is protoc (>= 3.15) on PATH or PROTOC set?");
}

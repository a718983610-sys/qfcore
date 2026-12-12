//! Build-time Protobuf code generation (Sprint 03 L3, prost integration)
//! and build-identity embedding (total-review P1-05).
//!
//! Generates Rust message types from the single source of truth
//! `proto/qfcore/v1/core.proto` into `OUT_DIR`; generated `.rs` files
//! are never committed. The generator versions are locked in
//! `Cargo.toml` (prost-build `=0.14.6`, matching prost `=0.14.6`).
//! Requires a `protoc` binary >= 3.15 (the `.proto` uses `optional`
//! scalar fields): local builds use protoc 30.2, CI installs
//! protobuf-compiler when it is missing (see `.github/workflows/ci.yml`).
//!
//! Build identity: emits `QFCORE_BUILD_COMMIT` and
//! `QFCORE_BUILD_EPOCH` for `build_identity`. Reproducible-build
//! precedence: `SOURCE_DATE_EPOCH` wins for the timestamp, then the
//! HEAD commit time, then 0 ("unknown"); `QFCORE_BUILD_COMMIT` env
//! override wins for the commit, then `git rev-parse HEAD` (with a
//! `-dirty` suffix when the worktree has uncommitted changes), then
//! "unknown". Only a commit hash and a timestamp are embedded —
//! never secrets, hostnames, or local paths.

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let text = text.trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn emit_build_identity() {
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo:rerun-if-env-changed=QFCORE_BUILD_COMMIT");
    // Re-embed when HEAD moves (worktrees keep HEAD under the git dir).
    if let Some(git_dir) = git(&["rev-parse", "--git-dir"]) {
        println!("cargo:rerun-if-changed={git_dir}/HEAD");
        println!("cargo:rerun-if-changed={git_dir}/index");
    }

    let commit = std::env::var("QFCORE_BUILD_COMMIT")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(|v| v.trim().to_string())
        .or_else(|| {
            git(&["rev-parse", "HEAD"]).map(|head| {
                let dirty = git(&["status", "--porcelain"])
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                if dirty {
                    format!("{head}-dirty")
                } else {
                    head
                }
            })
        })
        .unwrap_or_else(|| "unknown".to_string());

    let epoch = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|v| *v >= 0)
        .or_else(|| git(&["log", "-1", "--format=%ct"]).and_then(|v| v.parse::<i64>().ok()))
        .unwrap_or(0);

    println!("cargo:rustc-env=QFCORE_BUILD_COMMIT={commit}");
    println!("cargo:rustc-env=QFCORE_BUILD_EPOCH={epoch}");
}

fn main() {
    emit_build_identity();
    prost_build::Config::new()
        .compile_protos(&["../../proto/qfcore/v1/core.proto"], &["../../proto"])
        .expect("prost-build failed: is protoc (>= 3.15) on PATH or PROTOC set?");
}

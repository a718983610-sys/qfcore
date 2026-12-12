//! Artifact build identity (total-review P1-05).
//!
//! Every shipped binary (server / agent / controller) embeds the
//! same identity: crate version (supplied by the binary crate),
//! source commit, and build timestamp. The commit and timestamp
//! come from this crate's `build.rs`: `SOURCE_DATE_EPOCH` takes
//! precedence for the timestamp (reproducible builds), then the
//! HEAD commit time; `QFCORE_BUILD_COMMIT` overrides the commit,
//! then `git rev-parse HEAD` (`-dirty` suffix for a dirty
//! worktree). No secrets, hostnames, or local paths are embedded.

/// Source commit the artifact was built from, or `"unknown"`
/// outside a git checkout. May carry a `-dirty` suffix.
pub const BUILD_COMMIT: &str = env!("QFCORE_BUILD_COMMIT");

/// Build timestamp as Unix epoch seconds (SOURCE_DATE_EPOCH, else
/// HEAD commit time, else 0).
pub const BUILD_EPOCH: i64 = parse_epoch(env!("QFCORE_BUILD_EPOCH"));

/// Git tree of the source commit, or `"unknown"` outside a checkout.
pub const BUILD_TREE: &str = env!("QFCORE_BUILD_TREE");
/// Toolchain identity (`rustc --version`, spaces normalized).
pub const BUILD_RUSTC: &str = env!("QFCORE_BUILD_RUSTC");
/// Cargo identity (`cargo --version`, spaces normalized).
pub const BUILD_CARGO: &str = env!("QFCORE_BUILD_CARGO");
/// Protoc identity (`protoc --version`, spaces normalized).
pub const BUILD_PROTOC: &str = env!("QFCORE_BUILD_PROTOC");
/// Cargo target triple for this artifact.
pub const BUILD_TARGET: &str = env!("QFCORE_BUILD_TARGET");
/// Cargo profile (`debug` / `release`).
pub const BUILD_PROFILE: &str = env!("QFCORE_BUILD_PROFILE");
/// Sorted protocol-crate Cargo features, or `default`. The signed
/// release manifest records the workspace feature set separately.
pub const BUILD_FEATURES: &str = env!("QFCORE_BUILD_FEATURES");

const fn parse_epoch(text: &str) -> i64 {
    let bytes = text.as_bytes();
    let mut value: i64 = 0;
    let mut i = 0;
    while i < bytes.len() {
        value = value * 10 + (bytes[i] - b'0') as i64;
        i += 1;
    }
    value
}

/// Format Unix epoch seconds as ISO 8601 UTC
/// (`YYYY-MM-DDTHH:MM:SSZ`); epoch 0 renders as `"unknown"`.
pub fn format_epoch_utc(epoch: i64) -> String {
    if epoch <= 0 {
        return "unknown".to_string();
    }
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3_600,
        (secs % 3_600) / 60,
        secs % 60
    )
}

/// Build timestamp in ISO 8601 UTC, or `"unknown"`.
pub fn build_time_utc() -> String {
    format_epoch_utc(BUILD_EPOCH)
}

/// Unified `--version` line for every binary:
/// `<name> <version> (commit <commit>, built <iso8601-utc>)`.
pub fn version_line(name: &str, version: &str) -> String {
    format!(
        "{name} {version} (commit {BUILD_COMMIT}, built {})",
        build_time_utc()
    )
}

/// Startup identity log line (plain text; the server wraps the
/// same fields in its JSON event shape via [`identity_json`]).
pub fn startup_line(name: &str, version: &str) -> String {
    format!("identity: {}", version_line(name, version))
}

/// Identity fields as a JSON object body (no braces), for the
/// server's one-JSON-object-per-event stderr log. All values are
/// build-controlled (no user input), so no escaping is needed
/// beyond what the format guarantees.
pub fn identity_json(name: &str, version: &str) -> String {
    format!(
        "\"event\":\"identity\",\"name\":\"{name}\",\"version\":\"{version}\",\
         \"commit\":\"{BUILD_COMMIT}\",\"tree\":\"{BUILD_TREE}\",\
         \"rustc\":\"{BUILD_RUSTC}\",\"cargo\":\"{BUILD_CARGO}\",\
         \"protoc\":\"{BUILD_PROTOC}\",\"target\":\"{BUILD_TARGET}\",\
         \"profile\":\"{BUILD_PROFILE}\",\"features\":\"{BUILD_FEATURES}\",\
         \"built\":\"{}\"",
        build_time_utc()
    )
}

/// True when `arg` is a version request (`--version` / `-V`).
pub fn is_version_arg(arg: &str) -> bool {
    matches!(arg, "--version" | "-V")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_formats_iso8601_utc() {
        assert_eq!(format_epoch_utc(0), "unknown");
        assert_eq!(format_epoch_utc(-5), "unknown");
        assert_eq!(format_epoch_utc(1), "1970-01-01T00:00:01Z");
        // 2026-12-12T00:00:00Z
        assert_eq!(format_epoch_utc(1_797_033_600), "2026-12-12T00:00:00Z");
        // Leap day: 2024-02-29T12:34:56Z
        assert_eq!(format_epoch_utc(1_709_210_096), "2024-02-29T12:34:56Z");
    }

    #[test]
    fn identity_fields_are_complete_and_path_free() {
        assert!(!BUILD_COMMIT.is_empty());
        assert!(
            !BUILD_COMMIT.contains('/') && !BUILD_COMMIT.contains('\\'),
            "commit must not embed a local path: {BUILD_COMMIT}"
        );
        const { assert!(BUILD_EPOCH >= 0) };
        let built = build_time_utc();
        assert!(built == "unknown" || built.ends_with('Z'));
    }

    #[test]
    fn version_line_has_unified_format() {
        for name in ["qfcore-server", "qfcore-agent", "qfcore-controller"] {
            let line = version_line(name, "0.1.0-alpha");
            let prefix = format!("{name} 0.1.0-alpha (commit ");
            assert!(line.starts_with(&prefix), "{line}");
            assert!(line.contains(", built "), "{line}");
            assert!(line.ends_with(')'), "{line}");
            assert_eq!(
                startup_line(name, "0.1.0-alpha"),
                format!("identity: {line}")
            );
            let json = identity_json(name, "0.1.0-alpha");
            for field in [
                "\"event\":\"identity\"",
                "\"name\":",
                "\"version\":",
                "\"commit\":",
                "\"tree\":",
                "\"rustc\":",
                "\"target\":",
                "\"profile\":",
                "\"features\":",
                "\"built\":",
            ] {
                assert!(json.contains(field), "{json} missing {field}");
            }
        }
    }

    #[test]
    fn version_args_recognized() {
        assert!(is_version_arg("--version"));
        assert!(is_version_arg("-V"));
        assert!(!is_version_arg("--help"));
        assert!(!is_version_arg("version"));
    }
}

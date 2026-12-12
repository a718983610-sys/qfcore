//! P1-12 platform compatibility: capability probe + explicit
//! degradation.
//!
//! The agent must never fake success on a platform without a native
//! backend: every feature reports its availability up front
//! ([`CapabilityReport`]), and a feature that cannot really run is
//! refused with `PLATFORM_UNSUPPORTED` instead of silently falling
//! back to a mock. Mock backends are a development tool and require
//! the operator to ask for them explicitly (`--mock`); a mock
//! session is labelled as such in the report.
//!
//! Platform differences elsewhere in the kernel are encapsulated,
//! not scattered (audit in `docs/PLATFORM-COMPAT.md`): paths in
//! `qfcore_protocol::path_policy`, OS randomness in
//! `qfcore_protocol::nonce::fill_os_random`, deadlines on the
//! monotonic clock in `qfcore_protocol::clock`.

use crate::error::AgentError;

/// Operating-system family this build targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformKind {
    Windows,
    Linux,
    MacOs,
    Other,
}

impl PlatformKind {
    pub const fn current() -> Self {
        #[cfg(windows)]
        {
            PlatformKind::Windows
        }
        #[cfg(target_os = "linux")]
        {
            PlatformKind::Linux
        }
        #[cfg(target_os = "macos")]
        {
            PlatformKind::MacOs
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            PlatformKind::Other
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            PlatformKind::Windows => "windows",
            PlatformKind::Linux => "linux",
            PlatformKind::MacOs => "macos",
            PlatformKind::Other => "other",
        }
    }
}

/// Agent features whose availability varies by platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feature {
    Capture,
    Input,
    Audio,
    Clipboard,
    PrivacyLock,
    FileService,
}

impl Feature {
    pub const ALL: [Feature; 6] = [
        Feature::Capture,
        Feature::Input,
        Feature::Audio,
        Feature::Clipboard,
        Feature::PrivacyLock,
        Feature::FileService,
    ];

    pub const fn as_str(&self) -> &'static str {
        match self {
            Feature::Capture => "capture",
            Feature::Input => "input",
            Feature::Audio => "audio",
            Feature::Clipboard => "clipboard",
            Feature::PrivacyLock => "privacy_lock",
            Feature::FileService => "file_service",
        }
    }
}

/// How a feature can run on this platform/build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    /// Real OS backend. `verified` is false until the backend has
    /// passed on real hardware of that platform (Windows backends
    /// are CI-compiled only so far, P0-14).
    Native { verified: bool },
    /// No native backend; only the explicit `--mock` development
    /// backend exists. Running it without `--mock` is refused.
    MockOnly,
    /// Not available at all on this platform.
    Unsupported,
}

impl Availability {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Availability::Native { verified: true } => "native",
            Availability::Native { verified: false } => "native-unverified",
            Availability::MockOnly => "mock-only",
            Availability::Unsupported => "unsupported",
        }
    }
}

/// Per-feature availability for one platform, plus whether the
/// operator explicitly selected mock backends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityReport {
    pub platform: PlatformKind,
    pub mock_mode: bool,
    entries: [(Feature, Availability); 6],
}

impl CapabilityReport {
    /// Probe the current build. `mock_mode` records the operator's
    /// explicit `--mock` choice; it never upgrades availability.
    pub fn probe(mock_mode: bool) -> Self {
        Self::for_platform(PlatformKind::current(), mock_mode)
    }

    pub fn for_platform(platform: PlatformKind, mock_mode: bool) -> Self {
        let desktop = match platform {
            // DXGI/SendInput/WASAPI/clipboard/monitor-power FFI:
            // compiled in CI, not yet real-hardware verified.
            PlatformKind::Windows => Availability::Native { verified: false },
            PlatformKind::Linux | PlatformKind::MacOs => Availability::MockOnly,
            PlatformKind::Other => Availability::Unsupported,
        };
        // The file service is portable Rust over the allow-list
        // path policy; handle re-verification is implemented for
        // Linux (/proc/self/fd) and Windows (FFI, unverified).
        let files = match platform {
            PlatformKind::Windows => Availability::Native { verified: false },
            PlatformKind::Linux => Availability::Native { verified: true },
            PlatformKind::MacOs => Availability::Native { verified: false },
            PlatformKind::Other => Availability::Unsupported,
        };
        CapabilityReport {
            platform,
            mock_mode,
            entries: [
                (Feature::Capture, desktop),
                (Feature::Input, desktop),
                (Feature::Audio, desktop),
                (Feature::Clipboard, desktop),
                (Feature::PrivacyLock, desktop),
                (Feature::FileService, files),
            ],
        }
    }

    pub fn availability(&self, feature: Feature) -> Availability {
        self.entries
            .iter()
            .find(|(f, _)| *f == feature)
            .map(|(_, a)| *a)
            .expect("every Feature has an entry")
    }

    pub fn entries(&self) -> &[(Feature, Availability)] {
        &self.entries
    }

    /// Gate one feature: native always runs; mock-only runs only in
    /// explicit mock mode; unsupported never runs. Refusals are
    /// `PLATFORM_UNSUPPORTED`, never a silent mock substitution.
    pub fn require(&self, feature: Feature) -> Result<(), AgentError> {
        match self.availability(feature) {
            Availability::Native { .. } => Ok(()),
            Availability::MockOnly if self.mock_mode => Ok(()),
            Availability::MockOnly => Err(AgentError::PlatformUnsupported(format!(
                "{} has no native backend on {}; refusing to substitute a mock \
                 (pass --mock for development only)",
                feature.as_str(),
                self.platform.as_str()
            ))),
            Availability::Unsupported => Err(AgentError::PlatformUnsupported(format!(
                "{} is not supported on {}",
                feature.as_str(),
                self.platform.as_str()
            ))),
        }
    }

    /// Require every desktop feature (agent startup gate).
    pub fn require_desktop(&self) -> Result<(), AgentError> {
        for feature in Feature::ALL {
            self.require(feature)?;
        }
        Ok(())
    }

    /// Stable `key=value` lines for startup logs / diagnostics.
    pub fn render(&self) -> String {
        let mut out = format!(
            "platform={} mock_mode={}",
            self.platform.as_str(),
            self.mock_mode
        );
        for (feature, availability) in &self.entries {
            out.push_str(&format!(
                "\nfeature.{}={}",
                feature.as_str(),
                availability.as_str()
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_covers_every_feature_exactly_once() {
        for platform in [
            PlatformKind::Windows,
            PlatformKind::Linux,
            PlatformKind::MacOs,
            PlatformKind::Other,
        ] {
            let report = CapabilityReport::for_platform(platform, false);
            assert_eq!(report.entries().len(), Feature::ALL.len());
            for feature in Feature::ALL {
                let count = report
                    .entries()
                    .iter()
                    .filter(|(f, _)| *f == feature)
                    .count();
                assert_eq!(count, 1, "{platform:?} {feature:?}");
            }
            let rendered = report.render();
            assert!(rendered.contains(&format!("platform={}", platform.as_str())));
            for feature in Feature::ALL {
                assert!(rendered.contains(&format!("feature.{}=", feature.as_str())));
            }
        }
    }

    #[test]
    fn mock_only_refused_without_explicit_mock() {
        let report = CapabilityReport::for_platform(PlatformKind::Linux, false);
        let err = report.require(Feature::Capture).unwrap_err();
        assert_eq!(err.reason(), "PLATFORM_UNSUPPORTED");
        assert_eq!(err.protocol_code(), "PLATFORM_UNSUPPORTED");
        assert!(report.require_desktop().is_err());
        // File service is genuinely native on Linux.
        assert!(report.require(Feature::FileService).is_ok());

        let mock = CapabilityReport::for_platform(PlatformKind::Linux, true);
        assert!(mock.require_desktop().is_ok());
        // Mock mode is labelled, availability is not upgraded.
        assert_eq!(mock.availability(Feature::Capture), Availability::MockOnly);
        assert!(mock.render().contains("mock_mode=true"));
    }

    #[test]
    fn windows_native_but_unverified_and_other_unsupported() {
        let win = CapabilityReport::for_platform(PlatformKind::Windows, false);
        assert_eq!(
            win.availability(Feature::PrivacyLock),
            Availability::Native { verified: false }
        );
        assert!(win.require_desktop().is_ok());

        let other = CapabilityReport::for_platform(PlatformKind::Other, true);
        let err = other.require(Feature::Input).unwrap_err();
        assert_eq!(err.protocol_code(), "PLATFORM_UNSUPPORTED");
        assert!(other.require_desktop().is_err());
    }

    #[test]
    fn probe_matches_current_platform() {
        let report = CapabilityReport::probe(false);
        assert_eq!(report.platform, PlatformKind::current());
        assert!(!report.mock_mode);
    }
}

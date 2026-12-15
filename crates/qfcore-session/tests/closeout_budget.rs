//! In-process cost of many session pairs. Memory channels, not QUIC
//! and not a capacity claim for a deployed relay.
//!
//! QFR-A02: RSS is only measured where a real probe exists
//! (Linux `/proc/self/status`). On other platforms the RSS part
//! is explicitly NOT_RUN — a zero placeholder must never satisfy
//! the growth assertion. Session creation itself is still
//! exercised everywhere.

use std::time::Instant;

use qfcore_session::{Session, SessionConfig};

/// Real RSS probe; `None` where no reliable probe is wired.
fn vm_rss_kib() -> Option<u64> {
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                return rest.split_whitespace().next()?.parse().ok();
            }
        }
        None
    }
}

#[test]
fn thirty_two_memory_sessions_report_rss() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let before = vm_rss_kib();
        let start = Instant::now();
        let pairs: Vec<_> = (0..32)
            .map(|_| Session::pair_memory(SessionConfig::default()))
            .collect();
        let elapsed_ms = start.elapsed().as_millis();
        let after = vm_rss_kib();
        assert_eq!(pairs.len(), 32);
        match (before, after) {
            (Some(before), Some(after)) => {
                let delta = after.saturating_sub(before);
                eprintln!(
                    "closeout sessions=32 create_ms={elapsed_ms} rss_before_kib={before} rss_after_kib={after} delta_kib={delta}"
                );
                assert!(delta < 512 * 1024, "rss grew {delta} KiB");
            }
            _ => {
                // No real probe on this platform: creation is
                // verified above, RSS is NOT_RUN (QFR-A02).
                eprintln!(
                    "closeout sessions=32 create_ms={elapsed_ms} rss=NOT_RUN (no RSS probe on this platform)"
                );
            }
        }
    });
}

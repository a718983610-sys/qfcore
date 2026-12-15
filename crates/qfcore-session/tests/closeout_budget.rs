//! In-process cost of many session pairs. Memory channels, not QUIC
//! and not a capacity claim for a deployed relay.

use std::time::Instant;

use qfcore_session::{Session, SessionConfig};

fn vm_rss_kib() -> u64 {
    #[cfg(not(target_os = "linux"))]
    {
        return 0;
    }
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/self/status").expect("status");
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                return rest
                    .split_whitespace()
                    .next()
                    .unwrap_or("0")
                    .parse()
                    .unwrap_or(0);
            }
        }
        0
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
        let delta = after.saturating_sub(before);
        eprintln!(
            "closeout sessions=32 create_ms={elapsed_ms} rss_before_kib={before} rss_after_kib={after} delta_kib={delta}"
        );
        assert_eq!(pairs.len(), 32);
        assert!(delta < 512 * 1024, "rss grew {delta} KiB");
    });
}

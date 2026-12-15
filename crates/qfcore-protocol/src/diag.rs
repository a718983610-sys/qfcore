//! Diagnostics & observability (P1-13): one structured-log field
//! spec, shared metric counters, health snapshots, and a redacted
//! diagnostic-bundle export.
//!
//! Field spec (every structured log line): `ts_ms`, `event`,
//! `session_id` (hex, optional), `device_id` (optional),
//! `generation` (optional), `error_code` (optional, from the
//! ERROR-CODE-MAPPING registry), `detail` (free text, redacted).
//! Secrets never enter a log line or a bundle: values under
//! secret-shaped keys are replaced, and free text is scrubbed for
//! `key=value` secret patterns before rendering.

use crate::sync::MutexExt as _;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Keys whose values must never appear in logs or bundles.
const SECRET_KEY_MARKERS: &[&str] = &[
    "secret",
    "token",
    "password",
    "passwd",
    "private",
    "credential",
    "key",
    "content",
    "clipboard",
    "file_data",
    "payload",
    "seed",
    "authorization",
    "cookie",
    "bearer",
    "signature",
    "pin",
];

pub fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SECRET_KEY_MARKERS.iter().any(|m| lower.contains(m))
}

/// Scrub secret fragments from free text. Covers `key=value`,
/// `key: value`, JSON `"key":"value"`, `Bearer <token>`, URL
/// query `?token=...`, and bare long credential-shaped blobs
/// (>=32 chars). Heuristic by design: over-redacting a hash in
/// a log is acceptable, leaking a credential is not.
pub fn redact_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut redact_next = false;
    for token in text.split_inclusive(|c: char| c.is_whitespace() || c == ';' || c == ',') {
        let trimmed = token.trim_end_matches(|c: char| c.is_whitespace() || c == ';' || c == ',');
        let suffix = &token[trimmed.len()..];
        if redact_next {
            if trimmed.eq_ignore_ascii_case("bearer") {
                out.push_str(token);
                continue;
            }
            out.push_str("[REDACTED]");
            out.push_str(suffix);
            redact_next = false;
            continue;
        }
        if trimmed.eq_ignore_ascii_case("bearer") {
            out.push_str(token);
            redact_next = true;
            continue;
        }
        let mut handled = false;
        for sep in ['=', ':'] {
            if let Some((k, v)) = trimmed.split_once(sep) {
                let key = k.trim_matches(|c| matches!(c, '"' | '\'' | '?' | '&' | '{'));
                if is_secret_key(key) {
                    out.push_str(k);
                    out.push(sep);
                    out.push_str("[REDACTED]");
                    out.push_str(suffix);
                    if v.trim_matches('"').is_empty() {
                        redact_next = true;
                    }
                    handled = true;
                    break;
                }
            }
        }
        if handled {
            continue;
        }
        if is_credential_shaped(trimmed) {
            out.push_str("[REDACTED]");
            out.push_str(suffix);
            continue;
        }
        out.push_str(token);
    }
    redact_bearer_and_pem(&out)
}

fn redact_bearer_and_pem(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        if starts_with_ignore_ascii(&chars[i..], "bearer")
            && (i == 0 || !chars[i - 1].is_ascii_alphanumeric())
        {
            let after = i + "bearer".len();
            if after < chars.len() && chars[after].is_whitespace() {
                let mut end = after;
                while end < chars.len() && chars[end].is_whitespace() {
                    end += 1;
                }
                let token_start = end;
                while end < chars.len() && !chars[end].is_whitespace() {
                    end += 1;
                }
                if token_start < end {
                    out.push_str("Bearer [REDACTED]");
                    i = end;
                    continue;
                }
            }
        }
        if starts_with_ignore_ascii(&chars[i..], "-----begin") {
            if let Some(end) = find_pem_end(&chars[i..]) {
                out.push_str("[REDACTED-PEM]");
                i += end;
                continue;
            }
            out.push_str("[REDACTED-PEM]");
            break;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn starts_with_ignore_ascii(chars: &[char], prefix: &str) -> bool {
    let prefix: Vec<char> = prefix.chars().collect();
    if chars.len() < prefix.len() {
        return false;
    }
    chars
        .iter()
        .zip(prefix.iter())
        .all(|(c, p)| c.to_ascii_lowercase() == *p)
}

fn find_pem_end(chars: &[char]) -> Option<usize> {
    let marker: Vec<char> = "-----end".chars().collect();
    let mut i = "-----begin".len();
    while i + marker.len() <= chars.len() {
        if starts_with_ignore_ascii(&chars[i..], "-----end") {
            let mut end = i + marker.len();
            while end < chars.len() && chars[end] != '\n' {
                end += 1;
            }
            if end < chars.len() && chars[end] == '\n' {
                end += 1;
            }
            return Some(end);
        }
        i += 1;
    }
    None
}

fn is_credential_shaped(token: &str) -> bool {
    let t = token.trim_matches(|c| c == '"' || c == '\'');
    t.len() >= 32
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_'))
        && t.chars().any(|c| c.is_ascii_digit())
        && t.chars().any(|c| c.is_ascii_alphabetic())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// One structured log event per the field spec above.
#[derive(Debug, Clone, Default)]
pub struct LogEvent {
    pub ts_ms: u64,
    pub event: String,
    pub session_id: Option<[u8; 16]>,
    pub device_id: Option<String>,
    pub generation: Option<u64>,
    pub error_code: Option<String>,
    pub detail: String,
}

impl LogEvent {
    pub fn new(ts_ms: u64, event: impl Into<String>) -> Self {
        Self {
            ts_ms,
            event: event.into(),
            ..Default::default()
        }
    }
    pub fn session(mut self, id: [u8; 16]) -> Self {
        self.session_id = Some(id);
        self
    }
    pub fn device(mut self, id: impl Into<String>) -> Self {
        self.device_id = Some(id.into());
        self
    }
    pub fn generation(mut self, generation: u64) -> Self {
        self.generation = Some(generation);
        self
    }
    pub fn error_code(mut self, code: impl Into<String>) -> Self {
        self.error_code = Some(code.into());
        self
    }
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }
    /// Render one JSON line; detail is redacted first.
    pub fn render(&self) -> String {
        let mut parts = vec![
            format!("\"ts_ms\":{}", self.ts_ms),
            format!("\"event\":\"{}\"", json_escape(&self.event)),
        ];
        if let Some(id) = self.session_id {
            let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
            parts.push(format!("\"session_id\":\"{hex}\""));
        }
        if let Some(device) = &self.device_id {
            parts.push(format!("\"device_id\":\"{}\"", json_escape(device)));
        }
        if let Some(generation) = self.generation {
            parts.push(format!("\"generation\":{generation}"));
        }
        if let Some(code) = &self.error_code {
            parts.push(format!("\"error_code\":\"{}\"", json_escape(code)));
        }
        parts.push(format!(
            "\"detail\":\"{}\"",
            json_escape(&redact_text(&self.detail))
        ));
        format!("{{{}}}", parts.join(","))
    }
}

/// Shared counters: connections, sessions, rejections by error
/// code, queue drops. Cheap atomics; snapshot is a plain struct.
#[derive(Debug, Default)]
pub struct Metrics {
    pub connections_total: AtomicU64,
    pub sessions_opened: AtomicU64,
    pub sessions_closed: AtomicU64,
    pub queue_dropped: AtomicU64,
    rejections: Mutex<BTreeMap<String, u64>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub connections_total: u64,
    pub sessions_opened: u64,
    pub sessions_closed: u64,
    pub queue_dropped: u64,
    pub rejections_by_code: BTreeMap<String, u64>,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn inc_connections(&self) {
        self.connections_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_sessions_opened(&self) {
        self.sessions_opened.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_sessions_closed(&self) {
        self.sessions_closed.fetch_add(1, Ordering::Relaxed);
    }
    pub fn add_queue_dropped(&self, n: u64) {
        self.queue_dropped.fetch_add(n, Ordering::Relaxed);
    }
    pub fn inc_rejection(&self, error_code: &str) {
        let mut map = self.rejections.lock_recover();
        *map.entry(error_code.to_owned()).or_insert(0) += 1;
    }
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            connections_total: self.connections_total.load(Ordering::Relaxed),
            sessions_opened: self.sessions_opened.load(Ordering::Relaxed),
            sessions_closed: self.sessions_closed.load(Ordering::Relaxed),
            queue_dropped: self.queue_dropped.load(Ordering::Relaxed),
            rejections_by_code: self.rejections.lock_recover().clone(),
        }
    }
}

/// Health snapshot: component, uptime, live counts, metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthSnapshot {
    pub component: String,
    pub version: String,
    pub uptime_ms: u64,
    pub devices_online: u64,
    pub devices_total: u64,
    pub sessions_active: u64,
    pub metrics: MetricsSnapshot,
}

impl HealthSnapshot {
    pub fn render_json(&self) -> String {
        let rejections: Vec<String> = self
            .metrics
            .rejections_by_code
            .iter()
            .map(|(k, v)| format!("\"{}\":{}", json_escape(k), v))
            .collect();
        format!(
            "{{\"component\":\"{}\",\"version\":\"{}\",\"uptime_ms\":{},\
             \"devices_online\":{},\"devices_total\":{},\"sessions_active\":{},\
             \"metrics\":{{\"connections_total\":{},\"sessions_opened\":{},\
             \"sessions_closed\":{},\"queue_dropped\":{},\
             \"rejections_by_code\":{{{}}}}}}}",
            json_escape(&self.component),
            json_escape(&self.version),
            self.uptime_ms,
            self.devices_online,
            self.devices_total,
            self.sessions_active,
            self.metrics.connections_total,
            self.metrics.sessions_opened,
            self.metrics.sessions_closed,
            self.metrics.queue_dropped,
            rejections.join(",")
        )
    }
}

/// Export a diagnostic bundle: health snapshot plus caller-supplied
/// fields. Secret-shaped keys are dropped entirely (not masked —
/// absent), remaining values are redacted free text. The bundle
/// therefore cannot contain keys, tokens, or file/clipboard
/// content even if a caller passes them by mistake.
pub fn diagnostic_bundle(health: &HealthSnapshot, fields: &[(&str, &str)]) -> String {
    let mut extra: Vec<String> = Vec::new();
    for (key, value) in fields {
        if is_secret_key(key) {
            continue;
        }
        extra.push(format!(
            "\"{}\":\"{}\"",
            json_escape(key),
            json_escape(&redact_text(value))
        ));
    }
    format!(
        "{{\"bundle\":\"qfcore-diagnostic-v1\",\"health\":{},\"fields\":{{{}}}}}",
        health.render_json(),
        extra.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_event_renders_spec_fields_and_redacts() {
        let line = LogEvent::new(42, "session_rejected")
            .session([0xab; 16])
            .device("dev-1")
            .generation(3)
            .error_code("UNAUTHORIZED")
            .detail("token=supersecret reason=denied")
            .render();
        assert!(line.contains("\"ts_ms\":42"));
        assert!(line.contains("\"session_id\":\"abab"));
        assert!(line.contains("\"device_id\":\"dev-1\""));
        assert!(line.contains("\"generation\":3"));
        assert!(line.contains("\"error_code\":\"UNAUTHORIZED\""));
        assert!(!line.contains("supersecret"));
        assert!(line.contains("token=[REDACTED]"));
    }

    #[test]
    fn bearer_and_pem_are_stripped_from_bundles() {
        let health = HealthSnapshot {
            component: "agent".into(),
            version: "0".into(),
            uptime_ms: 1,
            devices_online: 0,
            devices_total: 0,
            sessions_active: 0,
            metrics: Metrics::new().snapshot(),
        };
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIEsecretmaterial\n-----END PRIVATE KEY-----\n";
        let bundle = diagnostic_bundle(
            &health,
            &[
                ("note", "Authorization: Bearer abc.def.ghi tail"),
                ("body", pem),
                ("token", "must-drop-the-whole-field"),
            ],
        );
        assert!(!bundle.contains("abc.def.ghi"));
        assert!(!bundle.contains("MIIEsecretmaterial"));
        assert!(!bundle.contains("must-drop"));
        assert!(bundle.contains("Bearer [REDACTED]"));
        assert!(bundle.contains("[REDACTED-PEM]"));
        assert!(bundle.contains("\"component\":\"agent\""));
    }

    #[test]
    fn metrics_count_and_snapshot() {
        let m = Metrics::new();
        m.inc_connections();
        m.inc_connections();
        m.inc_sessions_opened();
        m.inc_sessions_closed();
        m.add_queue_dropped(5);
        m.inc_rejection("UNAUTHORIZED");
        m.inc_rejection("UNAUTHORIZED");
        m.inc_rejection("DEVICE_BUSY");
        let s = m.snapshot();
        assert_eq!(s.connections_total, 2);
        assert_eq!(s.sessions_opened, 1);
        assert_eq!(s.sessions_closed, 1);
        assert_eq!(s.queue_dropped, 5);
        assert_eq!(s.rejections_by_code["UNAUTHORIZED"], 2);
        assert_eq!(s.rejections_by_code["DEVICE_BUSY"], 1);
    }

    #[test]
    fn bundle_drops_secret_fields_and_keeps_health() {
        let health = HealthSnapshot {
            component: "server".into(),
            version: "0.1.0".into(),
            uptime_ms: 1000,
            devices_online: 1,
            devices_total: 2,
            sessions_active: 1,
            metrics: MetricsSnapshot::default(),
        };
        let bundle = diagnostic_bundle(
            &health,
            &[
                ("signing_key", "PRIVATEKEYMATERIAL"),
                ("session_token", "tok-123"),
                ("clipboard_content", "hello"),
                ("note", "password=hunter2 ok"),
                ("region", "lab"),
            ],
        );
        for leaked in ["PRIVATEKEYMATERIAL", "tok-123", "hello", "hunter2"] {
            assert!(!bundle.contains(leaked), "leaked {leaked}");
        }
        assert!(bundle.contains("\"region\":\"lab\""));
        assert!(bundle.contains("\"component\":\"server\""));
        assert!(bundle.contains("\"sessions_active\":1"));
    }
}

#[cfg(test)]
mod redaction_takeover_tests {
    use super::redact_text;
    #[test]
    fn redacts_colon_json_bearer_query_and_bare_blobs() {
        for (input, leaked) in [
            ("token: abc123secret", "abc123secret"),
            ("{\"password\":\"hunter2secret\"}", "hunter2secret"),
            ("Authorization Bearer abc123secret", "abc123secret"),
            ("GET /cb?token=abc123secret&x=1", "abc123secret"),
            ("seed=deadbeefcafe", "deadbeefcafe"),
            ("blob a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6 end", "a1b2c3d4"),
        ] {
            let out = redact_text(input);
            assert!(!out.contains(leaked), "{input} -> {out}");
            assert!(out.contains("[REDACTED]"), "{input} -> {out}");
        }
        assert_eq!(redact_text("session opened ok"), "session opened ok");
    }
}

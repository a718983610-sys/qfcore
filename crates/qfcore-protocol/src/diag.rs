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
/// Substring match on the lowercased key (spider audit B3-01:
/// otp/session/recovery and friends were missing, so
/// `otp=123456`, `session=...` and `recovery_code=...` leaked).
const SECRET_KEY_MARKERS: &[&str] = &[
    "secret",
    "token",
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "pwd",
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
    "basic",
    "digest",
    "signature",
    "pin",
    "otp",
    "totp",
    "mfa",
    "session",
    "recovery",
    "verification",
    "auth_code",
    "jwt",
    "csrf",
    "xsrf",
    "nonce",
    "refresh",
    "mnemonic",
];

pub fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    // Abbreviations (`x-auth`, `sid`, `pass`): substring
    // matching them would flag `author`/`passing`, and a bare
    // `auth` segment would flag the AUTH_REQUIRED wire code —
    // so only exact or trailing-segment forms count.
    matches!(lower.as_str(), "auth" | "sid" | "pass" | "cred" | "creds")
        || [
            "-auth", "_auth", "-sid", "_sid", "-pass", "_pass", "-cred", "_cred",
        ]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
        || SECRET_KEY_MARKERS.iter().any(|m| lower.contains(m))
}

/// Bare words that, space-separated from the next token, mark
/// that token as a secret value (`password hunter2`,
/// `otp 123456`). Compound keys (`api_key`, `x-api-key`,
/// `recovery_code`) qualify via the marker table instead.
/// `session`/`recovery` are deliberately absent: they are
/// common prose words ("session opened ok") and only redact a
/// following credential-shaped token (see `Pending`).
const SPACE_SECRET_KEYS: &[&str] = &[
    "secret",
    "token",
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "pwd",
    "private",
    "credential",
    "credentials",
    "key",
    "content",
    "clipboard",
    "payload",
    "seed",
    "authorization",
    "cookie",
    "bearer",
    "signature",
    "pin",
    "otp",
    "totp",
    "mfa",
    "jwt",
    "csrf",
    "xsrf",
    "nonce",
    "refresh",
    "mnemonic",
    "apikey",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pending {
    None,
    /// Next token is a secret value, redact it unconditionally.
    Redact,
    /// Next token is a secret value only if credential-shaped
    /// (bare `session`/`recovery` followed by prose stays).
    Conditional,
}

/// Scrub secret fragments from free text. Covers `key=value`,
/// `key: value`, space-separated `key value`, JSON
/// `"key":"value"`, `Bearer`/`Basic`/`Digest` authorization,
/// URL query parameters in any position (`?x=1&token=...`),
/// URL userinfo (`scheme://user:pass@host`), bare JWTs
/// (three base64url segments), filesystem paths, PEM blocks,
/// and bare long credential-shaped blobs (>=32 chars).
/// Heuristic by design: over-redacting a hash in a log is
/// acceptable, leaking a credential is not.
pub fn redact_text(text: &str) -> String {
    redact_inner(text, true)
}

/// Secret scrubbing without path replacement. The wire-detail
/// sanitizer runs this first, then applies its own wholesale
/// path check on the result (spider audit B3-02), so a detail
/// that merely mentions a secret stays readable while a detail
/// that mentions a path is replaced wholesale.
pub(crate) fn redact_secrets(text: &str) -> String {
    redact_inner(text, false)
}

fn redact_inner(text: &str, redact_paths: bool) -> String {
    let scanned = redact_auth_and_pem(text);
    let mut out = String::with_capacity(scanned.len());
    let mut pending = Pending::None;
    for token in scanned.split_inclusive(|c: char| c.is_whitespace() || c == ';' || c == ',') {
        let trimmed = token.trim_end_matches(|c: char| c.is_whitespace() || c == ';' || c == ',');
        let suffix = &token[trimmed.len()..];
        if pending != Pending::None {
            let core = strip_affixes(trimmed).1;
            let lower = core.to_ascii_lowercase();
            // Filler between key and value: `password = hunter2`,
            // `password: hunter2`, `password is hunter2`.
            if matches!(lower.as_str(), "=" | ":" | "is" | "was" | "equals" | "->") {
                out.push_str(token);
                continue;
            }
            // `Authorization: Bearer <token>`: keep the scheme
            // word, redact what follows it.
            if matches!(lower.as_str(), "bearer" | "basic" | "digest") {
                out.push_str(token);
                pending = Pending::Redact;
                continue;
            }
            // Multi-word keys: `private key <value>`,
            // `access token <value>`, `recovery code <value>`,
            // `session token <value>` — the second key word is
            // not the value; keep waiting for the real one.
            if SPACE_SECRET_KEYS.contains(&lower.as_str())
                || matches!(lower.as_str(), "code" | "session" | "recovery" | "access")
            {
                out.push_str(token);
                pending = Pending::Redact;
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix('=') {
                if !rest.is_empty() {
                    out.push_str("=[REDACTED]");
                    out.push_str(suffix);
                    pending = Pending::None;
                    continue;
                }
            }
            // Prose after a secret noun (`account token
            // rejected`, `recovery token does not match`,
            // `otp required`) is a status phrase, not a value.
            if matches!(
                lower.as_str(),
                "rejected"
                    | "expired"
                    | "invalid"
                    | "missing"
                    | "required"
                    | "failed"
                    | "failure"
                    | "incorrect"
                    | "mismatch"
                    | "revoked"
                    | "accepted"
                    | "verified"
                    | "unknown"
                    | "empty"
                    | "duplicate"
                    | "denied"
                    | "refused"
                    | "unavailable"
                    | "unsupported"
                    | "malformed"
                    | "presented"
                    | "does"
                    | "not"
                    | "valid"
                    | "correct"
                    | "matched"
                    | "matches"
                    | "found"
                    | "exists"
                    | "present"
                    | "absent"
                    | "provided"
                    | "authorized"
                    | "authenticated"
                    | "unauthorized"
                    | "forbidden"
                    | "allowed"
                    | "granted"
                    | "issued"
                    | "rotated"
                    | "refreshed"
                    | "changed"
                    | "updated"
                    | "created"
                    | "deleted"
                    | "removed"
                    | "locked"
                    | "blocked"
                    | "disabled"
                    | "enabled"
                    | "active"
                    | "inactive"
                    | "pending"
                    | "ready"
                    | "done"
                    | "error"
                    | "status"
                    | "state"
                    | "result"
                    | "check"
                    | "policy"
                    | "management"
                    | "service"
                    | "system"
                    | "authentication"
                    | "verification"
                    | "validation"
            ) {
                out.push_str(token);
                pending = Pending::None;
                continue;
            }
            if pending == Pending::Conditional && !is_credential_like_value(core) {
                // Fall through: prose after `session`/`recovery`.
            } else {
                out.push_str("[REDACTED]");
                out.push_str(suffix);
                pending = Pending::None;
                continue;
            }
        }
        let (rendered, next) = redact_token(trimmed, redact_paths);
        out.push_str(&rendered);
        out.push_str(suffix);
        pending = next;
    }
    out
}

/// Redact one whitespace-delimited token; returns the rendered
/// token and whether the following token is a secret value.
fn redact_token(token: &str, redact_paths: bool) -> (String, Pending) {
    if token.is_empty() {
        return (String::new(), Pending::None);
    }
    let (lead, core, trail) = strip_affixes(token);
    if is_jwt(core) || is_credential_shaped(core) {
        return (format!("{lead}[REDACTED]{trail}"), Pending::None);
    }
    // key=value / key: value, including URL query parameters in
    // any position (`?x=1&token=...#y=2`): every `?`/`&`/`#`
    // segment is checked, not just the first `=` in the token.
    if let Some((rendered, pending)) = redact_params(token) {
        return (rendered, pending);
    }
    // Space-separated secret key: the value is the next token.
    let lower = core.to_ascii_lowercase();
    if SPACE_SECRET_KEYS.contains(&lower.as_str())
        || ((lower.contains('_') || lower.contains('-')) && is_secret_key(&lower))
    {
        return (token.to_string(), Pending::Redact);
    }
    if matches!(
        lower.as_str(),
        "session" | "recovery" | "verification" | "auth"
    ) {
        return (token.to_string(), Pending::Conditional);
    }
    // URL userinfo: scheme://user:pass@host -> scheme://[REDACTED]@host.
    let mut rendered = redact_userinfo(token);
    if redact_paths {
        rendered = redact_path_token(&rendered);
    }
    (rendered, Pending::None)
}

/// Split leading/trailing punctuation that is not part of the
/// token core (quotes, brackets, sentence punctuation).
fn strip_affixes(token: &str) -> (&str, &str, &str) {
    let lead_len = token
        .char_indices()
        .find(|(_, c)| !matches!(c, '"' | '\'' | '(' | '[' | '{' | '<'))
        .map_or(token.len(), |(i, _)| i);
    let (lead, rest) = token.split_at(lead_len);
    let trail_len = rest
        .char_indices()
        .rev()
        .find(|(_, c)| {
            !matches!(
                c,
                '"' | '\'' | ')' | ']' | '}' | '>' | '.' | ':' | '!' | '?'
            )
        })
        .map_or(rest.len(), |(i, c)| i + c.len_utf8());
    let (core, trail) = rest.split_at(trail_len);
    (lead, core, trail)
}

fn clean_key(key: &str) -> &str {
    key.trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | '{' | '[' | '(' | '<' | '}' | ']' | ')' | '>'
        )
    })
}

/// Redact `key=value` / `key:value` segments inside one token.
/// Segments are split on `?`, `&`, `#` so a secret parameter
/// leaks neither as the first query parameter nor as a later
/// one. Returns `None` when no secret segment was found.
fn redact_params(token: &str) -> Option<(String, Pending)> {
    let mut out = String::with_capacity(token.len());
    let mut changed = false;
    let mut pending = Pending::None;
    let mut rest = token;
    loop {
        let (segment, delim, tail) = match rest.find(['?', '&', '#']) {
            Some(at) => (&rest[..at], Some(&rest[at..at + 1]), &rest[at + 1..]),
            None => (rest, None, ""),
        };
        let (rendered, seg_pending) = redact_param_segment(segment);
        if rendered != segment {
            changed = true;
        }
        if seg_pending != Pending::None {
            pending = seg_pending;
            changed = true;
        }
        out.push_str(&rendered);
        match delim {
            Some(d) => {
                out.push_str(d);
                rest = tail;
            }
            None => break,
        }
    }
    if changed {
        Some((out, pending))
    } else {
        None
    }
}

fn redact_param_segment(segment: &str) -> (String, Pending) {
    for sep in ['=', ':'] {
        if let Some((k, v)) = segment.split_once(sep) {
            let key = clean_key(k);
            // A URL scheme (`https://...`) or a drive letter is
            // not a secret key; `is_secret_key` decides the rest.
            if key.is_empty() || !is_secret_key(key) {
                continue;
            }
            let (lead, core, trail) = strip_affixes(v);
            if core.is_empty() {
                // `password=` / `password:` — value is next token.
                return (segment.to_string(), Pending::Redact);
            }
            return (format!("{k}{sep}{lead}[REDACTED]{trail}"), Pending::None);
        }
    }
    (segment.to_string(), Pending::None)
}

/// `scheme://userinfo@host/...` — the whole userinfo (user,
/// password, or bare token) is replaced.
fn redact_userinfo(token: &str) -> String {
    let Some(scheme_end) = token.find("://") else {
        return token.to_string();
    };
    let authority_start = scheme_end + 3;
    let authority_end = token[authority_start..]
        .find(['/', '?', '#'])
        .map_or(token.len(), |at| authority_start + at);
    let authority = &token[authority_start..authority_end];
    let Some(at) = authority.rfind('@') else {
        return token.to_string();
    };
    if at == 0 {
        return token.to_string();
    }
    format!(
        "{}[REDACTED]{}",
        &token[..authority_start],
        &token[authority_start + at..]
    )
}

/// Three base64url segments (`header.payload.signature`).
/// Segment floors keep hostnames and version numbers intact.
fn is_jwt(core: &str) -> bool {
    let mut parts = core.split('.');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let seg_ok = |s: &str, min: usize| {
        s.len() >= min
            && s.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '='))
    };
    seg_ok(a, 8)
        && seg_ok(b, 8)
        && (c.is_empty() || seg_ok(c, 8))
        && (a.starts_with("eyJ")
            || (a.chars().any(|ch| ch.is_ascii_digit()) && b.chars().any(|ch| ch.is_ascii_digit())))
}

/// Value shape that makes bare `session <value>` /
/// `recovery <value>` a credential rather than prose.
fn is_credential_like_value(core: &str) -> bool {
    is_jwt(core)
        || is_credential_shaped(core)
        || (core.len() >= 8
            && core
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '/'))
            && core.chars().any(|c| c.is_ascii_digit()))
        || core.len() >= 16
}

/// Replace a filesystem path inside one token. URLs keep
/// scheme and host (userinfo/query already redacted); only a
/// multi-segment path portion is replaced. A query/fragment
/// suffix survives so already-redacted parameters stay visible.
fn redact_path_token(token: &str) -> String {
    let (lead, core, trail) = strip_affixes(token);
    let parenthesized = lead.contains('(') || trail.contains(')');
    if let Some(scheme_end) = core.find("://") {
        let authority_start = scheme_end + 3;
        let Some(path_at) = core[authority_start..].find('/') else {
            return token.to_string();
        };
        let path_start = authority_start + path_at;
        let path_end = core[path_start..]
            .find(['?', '#'])
            .map_or(core.len(), |at| path_start + at);
        let path = &core[path_start..path_end];
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if segments.len() >= 2
            || segments
                .first()
                .is_some_and(|s| s.contains('.') || is_secret_key(s))
        {
            return format!(
                "{lead}{}[REDACTED]{}{trail}",
                &core[..path_start],
                &core[path_end..]
            );
        }
        return token.to_string();
    }
    let path_end = core.find(['?', '#']).unwrap_or(core.len());
    let path = &core[..path_end];
    if is_path_core(path, parenthesized) {
        return format!("{lead}[REDACTED]{}{trail}", &core[path_end..]);
    }
    token.to_string()
}

/// True when `core` (one token, query/fragment stripped) is a
/// filesystem path: absolute, home/relative-dot, drive, UNC,
/// backslash form, a relative path of >=2 segments, or a
/// secret-shaped bare filename. A parenthesized list of pure
/// alphabetic words (`(cancelled/revoked/session ended)`) is
/// prose, not a path.
pub(crate) fn is_path_core(core: &str, parenthesized: bool) -> bool {
    if core.is_empty() || core.contains("://") {
        return false;
    }
    let lower = core.to_ascii_lowercase();
    // Secret-shaped bare filenames.
    if matches!(
        lower.as_str(),
        ".env" | "id_rsa" | "id_ed25519" | "id_ecdsa" | ".netrc" | ".npmrc"
    ) || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".keystore")
        || (core.contains('.')
            && !core.contains('/')
            && !core.contains('\\')
            && (lower.contains("secret")
                || lower.contains("credential")
                || lower.contains("password")
                || lower.contains("token")))
    {
        return true;
    }
    if core.contains('\\') {
        // Drive, UNC, or any backslash-separated relative path.
        return core.split('\\').filter(|s| !s.is_empty()).count() >= 2;
    }
    if core.starts_with("~/") || core.starts_with("../") || core.starts_with("./") {
        return core.len() > 2;
    }
    if core.len() > 2
        && core.as_bytes()[1] == b':'
        && core.as_bytes()[2] == b'/'
        && core.as_bytes()[0].is_ascii_alphabetic()
    {
        return true;
    }
    if let Some(rest) = core.strip_prefix('/') {
        let segments: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        return segments.len() >= 2 || segments.first().is_some_and(|s| s.contains('.'));
    }
    if core.contains('/') {
        let segments: Vec<&str> = core.split('/').collect();
        if segments.len() < 2 || segments.iter().any(|s| s.is_empty()) {
            return false;
        }
        let path_chars = segments.iter().all(|s| {
            s.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '%' | '+' | '-')
            })
        });
        if !path_chars {
            return false;
        }
        if parenthesized
            && segments
                .iter()
                .all(|s| s.chars().all(|c| c.is_ascii_alphabetic()))
        {
            return false;
        }
        return true;
    }
    false
}

/// True when any token in `text` is a filesystem path. URLs are
/// exempt (their userinfo/query secrets are already redacted);
/// used by the wire-detail sanitizer for wholesale replacement.
pub(crate) fn contains_path(text: &str) -> bool {
    text.split(|c: char| c.is_whitespace() || c == ';' || c == ',')
        .any(|token| {
            let (lead, core, trail) = strip_affixes(token);
            if core.contains("://") {
                return false;
            }
            let path_end = core.find(['?', '#']).unwrap_or(core.len());
            is_path_core(&core[..path_end], lead.contains('(') || trail.contains(')'))
        })
}

/// Authorization schemes and PEM blocks, scanned over the whole
/// text because their values span token boundaries
/// (`Authorization: Basic ...`, Digest parameter lists).
fn redact_auth_and_pem(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let boundary = i == 0 || !chars[i - 1].is_ascii_alphanumeric();
        if boundary {
            for scheme in ["bearer", "basic"] {
                if starts_with_ignore_ascii(&chars[i..], scheme) {
                    if let Some((start, end)) = auth_token_end(&chars, i + scheme.len()) {
                        // `basic auth failed` is prose, not a
                        // credential: Basic values are base64.
                        if scheme == "basic" {
                            let value: String = chars[start..end].iter().collect();
                            let base64ish = value.len() >= 8
                                && value.chars().all(|c| {
                                    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')
                                })
                                && value.chars().any(|c| c.is_ascii_digit() || c == '=');
                            if !base64ish {
                                continue;
                            }
                        }
                        out.push_str(if scheme == "bearer" {
                            "Bearer [REDACTED]"
                        } else {
                            "Basic [REDACTED]"
                        });
                        i = end;
                        break;
                    }
                }
            }
            if i < chars.len()
                && starts_with_ignore_ascii(&chars[i..], "digest")
                && (i + 6 >= chars.len() || !chars[i + 6].is_ascii_alphanumeric())
            {
                if let Some((rendered, end)) = redact_digest(&chars, i + 6) {
                    out.push_str("Digest");
                    out.push_str(&rendered);
                    i = end;
                    continue;
                }
            }
            if i < chars.len() && starts_with_ignore_ascii(&chars[i..], "-----begin") {
                if let Some(end) = find_pem_end(&chars[i..]) {
                    out.push_str("[REDACTED-PEM]");
                    i += end;
                    continue;
                }
                out.push_str("[REDACTED-PEM]");
                break;
            }
        }
        if i < chars.len() {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// End index of the credential token after an auth scheme word,
/// or `None` when no credential follows (`Bearer` as prose).
fn auth_token_end(chars: &[char], after_scheme: usize) -> Option<(usize, usize)> {
    let mut at = after_scheme;
    if at < chars.len() && chars[at] == ':' {
        at += 1;
    }
    if at >= chars.len() || !chars[at].is_whitespace() {
        return None;
    }
    while at < chars.len() && chars[at].is_whitespace() {
        at += 1;
    }
    let start = at;
    while at < chars.len()
        && !chars[at].is_whitespace()
        && !matches!(chars[at], ',' | ';' | '"' | '\'' | ')' | ']')
    {
        at += 1;
    }
    if start == at {
        None
    } else {
        Some((start, at))
    }
}

/// Digest parameter list after the scheme word:
/// ` username="u", realm="r", response="..."` — every
/// parameter value is replaced; parsing stops at the first
/// token that is not a `key=value` parameter so trailing prose
/// survives. Returns the rendered parameter text and the end
/// index, or `None` when no parameter list follows.
fn redact_digest(chars: &[char], after_scheme: usize) -> Option<(String, usize)> {
    let mut at = after_scheme;
    if at < chars.len() && chars[at] == ':' {
        at += 1;
    }
    if at >= chars.len() || !chars[at].is_whitespace() {
        return None;
    }
    let mut out = String::new();
    let mut params = 0usize;
    loop {
        let mut probe = at;
        while probe < chars.len() && chars[probe].is_whitespace() {
            probe += 1;
        }
        let key_start = probe;
        while probe < chars.len()
            && (chars[probe].is_ascii_alphanumeric() || matches!(chars[probe], '_' | '-'))
        {
            probe += 1;
        }
        if key_start == probe || probe >= chars.len() || chars[probe] != '=' {
            break;
        }
        let key: String = chars[key_start..probe].iter().collect();
        probe += 1; // '='
        let quoted = probe < chars.len() && chars[probe] == '"';
        if quoted {
            probe += 1;
            while probe < chars.len() && chars[probe] != '"' {
                probe += 1;
            }
            if probe < chars.len() {
                probe += 1; // closing quote
            }
        } else {
            while probe < chars.len()
                && !chars[probe].is_whitespace()
                && !matches!(chars[probe], ',' | ';')
            {
                probe += 1;
            }
        }
        // Preserve the separator whitespace before the parameter.
        out.extend(chars[at..key_start].iter());
        if quoted {
            out.push_str(&format!("{key}=\"[REDACTED]\""));
        } else {
            out.push_str(&format!("{key}=[REDACTED]"));
        }
        params += 1;
        at = probe;
        if at < chars.len() && chars[at] == ',' {
            // Continue only if another parameter follows.
            let mut next = at + 1;
            while next < chars.len() && chars[next].is_whitespace() {
                next += 1;
            }
            let mut key_end = next;
            while key_end < chars.len()
                && (chars[key_end].is_ascii_alphanumeric() || matches!(chars[key_end], '_' | '-'))
            {
                key_end += 1;
            }
            if key_end > next && key_end < chars.len() && chars[key_end] == '=' {
                out.push(',');
                at += 1;
                continue;
            }
        }
        break;
    }
    if params == 0 {
        // `Digest <blob>` with no parameter list: one token.
        let (start, end) = auth_token_end(chars, after_scheme)?;
        // `digest mismatch` is prose; only a credential-shaped
        // blob after the scheme word is a Digest value.
        let value: String = chars[start..end].iter().collect();
        if !(value.len() >= 8 && value.chars().any(|c| c.is_ascii_digit())) {
            return None;
        }
        return Some((" [REDACTED]".to_string(), end));
    }
    Some((out, at))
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

#[cfg(test)]
mod spider_b3_redaction_tests {
    use super::{is_secret_key, redact_text};

    fn assert_redacted(input: &str, leaked: &str) {
        let out = redact_text(input);
        assert!(!out.contains(leaked), "{input} -> {out}");
        assert!(out.contains("[REDACTED]"), "{input} -> {out}");
    }

    #[test]
    fn space_separated_secret_values() {
        // B3-01: `key value` with no `=`/`:` leaked before.
        assert_redacted("password hunter2secret", "hunter2secret");
        assert_redacted("token abc123secret", "abc123secret");
        assert_redacted("api_key abc123secret", "abc123secret");
        assert_redacted("x-api-key abc123secret", "abc123secret");
        assert_redacted("otp 123456", "123456");
        assert_redacted("password = hunter2secret", "hunter2secret");
        assert_redacted("password= hunter2secret", "hunter2secret");
        assert_redacted("\"password\" \"hunter2secret\"", "hunter2secret");
        assert_redacted("session abc123secret456", "abc123secret456");
        assert_redacted("recovery abc123secret456", "abc123secret456");
        // Multi-word keys: second key word is not the value.
        assert_redacted("private key abc123secret", "abc123secret");
        assert_redacted("access token abc123secret", "abc123secret");
        assert_redacted("refresh token abc123secret", "abc123secret");
        assert_redacted("session token abc123secret", "abc123secret");
        assert_redacted("recovery code abc123secret", "abc123secret");
        assert_redacted("verification code 123456", "123456");
        assert_redacted("api key abc123secret", "abc123secret");
        // Prose after bare session/recovery stays readable.
        assert_eq!(redact_text("session opened ok"), "session opened ok");
        assert_eq!(redact_text("recovery failed ok"), "recovery failed ok");
        assert_eq!(
            redact_text("verification failed ok"),
            "verification failed ok"
        );
        assert_eq!(redact_text("auth failed ok"), "auth failed ok");
        // Status phrases after a secret noun stay readable.
        assert_eq!(
            redact_text("account token rejected"),
            "account token rejected"
        );
        assert_eq!(
            redact_text("recovery token does not match"),
            "recovery token does not match"
        );
        assert_eq!(
            redact_text("AUTH_REQUIRED: account token rejected"),
            "AUTH_REQUIRED: account token rejected"
        );
    }

    #[test]
    fn url_secret_param_in_any_position() {
        // B3-01: only the first query parameter was checked.
        assert_redacted("GET /cb?x=1&token=abc123secret&y=2", "abc123secret");
        assert_redacted("GET /cb?x=1&y=2&password=hunter2secret", "hunter2secret");
        assert_redacted("cb#x=1&access_token=abc123secret", "abc123secret");
        assert_redacted("a=1&otp=123456&b=2", "123456");
        let out = redact_text("GET /cb?x=1&token=abc123secret&y=2");
        assert!(out.contains("x=1"), "{out}");
        assert!(out.contains("y=2"), "{out}");
    }

    #[test]
    fn basic_and_digest_authorization() {
        assert_redacted(
            "Authorization: Basic dXNlcjpodW50ZXIyc2VjcmV0",
            "dXNlcjpodW50ZXIyc2VjcmV0",
        );
        assert_redacted("Authorization Basic dXNlcjpwYXNz1234", "dXNlcjpwYXNz1234");
        let out = redact_text(
            "Authorization: Digest username=\"alice\", realm=\"qf\", \
             nonce=\"noncevalue123\", uri=\"/cb\", response=\"responsevalue456\" tail",
        );
        for leaked in ["alice", "noncevalue123", "responsevalue456"] {
            assert!(!out.contains(leaked), "leaked {leaked}: {out}");
        }
        assert!(out.contains("tail"), "{out}");
        // Prose uses of the scheme words survive.
        assert_eq!(redact_text("basic auth failed"), "basic auth failed");
        assert_eq!(redact_text("digest mismatch"), "digest mismatch");
    }

    #[test]
    fn bare_jwt_and_userinfo() {
        assert_redacted(
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue123",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        );
        assert_redacted(
            "connect https://alice:hunter2secret@example.com/cb",
            "hunter2secret",
        );
        assert_redacted(
            "dsn postgres://svc:hunter2secret@db.internal:5432/app",
            "hunter2secret",
        );
        assert_redacted("https://tokvalue123@example.com/cb", "tokvalue123");
        // Hostnames / versions are not JWTs.
        assert_eq!(redact_text("host www.example.com"), "host www.example.com");
        assert_eq!(redact_text("version 1.2.3 ok"), "version 1.2.3 ok");
    }

    #[test]
    fn marker_table_covers_otp_session_recovery() {
        for key in [
            "otp",
            "otp_code",
            "totp",
            "session",
            "session_id",
            "recovery_code",
            "verification_code",
            "auth_code",
            "passphrase",
            "pwd",
            "jwt",
            "csrf_token",
            "refresh",
        ] {
            assert!(is_secret_key(key), "{key} must be secret-shaped");
        }
        assert_redacted("otp=123456", "123456");
        assert_redacted("session=abc123secret", "abc123secret");
        assert_redacted("recovery_code=abc123secret", "abc123secret");
        assert_redacted("Cookie: session=abc123secret; theme=dark", "abc123secret");
        assert_redacted("x-auth: abc123secret", "abc123secret");
        assert_redacted("sid=abc123secret", "abc123secret");
        assert!(!is_secret_key("author"));
    }

    #[test]
    fn paths_are_redacted() {
        assert_redacted("open /home/alice/.ssh/id_rsa failed", "id_rsa");
        assert_redacted("open /etc/qfcore/credentials.json failed", "credentials");
        assert_redacted("open C:\\Users\\alice\\secret.txt failed", "secret.txt");
        assert_redacted("open \\\\server\\share\\secret.txt failed", "secret.txt");
        assert_redacted("open ~/secrets/prod.key failed", "prod.key");
        assert_redacted("open ../secrets/prod failed", "secrets");
        assert_redacted("open config/credentials.json failed", "credentials");
        assert_redacted("open relative/path/to/file failed", "relative/path");
        assert_redacted("open config\\secret.txt failed", "secret.txt");
        assert_redacted("read .env failed", ".env");
        // URL keeps scheme/host, loses the multi-segment path.
        let out = redact_text("GET https://example.com/home/alice/secret");
        assert!(!out.contains("alice"), "{out}");
        assert!(out.contains("example.com"), "{out}");
    }
}

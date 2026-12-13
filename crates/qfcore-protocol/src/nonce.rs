//! S-04 persistent replay protection (Sprint 02, Phase C).
//!
//! Three pieces, all experiment-grade (Linux harness, real loopback TCP in
//! `examples/s02_replay_*`; never production, never real desktop control):
//!
//! 1. [`Nonce128`] — the real 128-bit nonce type. The Sprint 01 model
//!    already carried nonces as raw `u128` (`Session::seen_nonces`,
//!    `NonceWindow`); there is no `u64` nonce placeholder left anywhere
//!    in the model — this type makes the 128-bit identity explicit, adds
//!    operating-system randomness (OS CSPRNG, fail-closed: no
//!    fallback to time/PID mixing) and a canonical hex wire form.
//! 2. [`SequenceTracker`] — `frame_seq` (first frame 0) and `input_seq`
//!    (first input 1) tracked independently, per direction / channel /
//!    generation, strictly continuous (`incoming == last + 1`). A gap, a
//!    repeat, a regression or an overflow is a [`SequenceViolation`]; the
//!    caller must terminate the violating control channel — never silently
//!    skip the missing event and continue.
//! 3. [`PersistentNonceStore`] — every accepted nonce is appended to a
//!    disk file and `fsync`ed *before* it is acknowledged, so a process
//!    restart does not reset the replay window: in-window records survive
//!    and a replay after restart is still refused (S-04-T4).
//!
//! Retention boundary (ADR-009 F-06, TH-02): a nonce record is kept while
//! its age is `<= 300_000` ms. At exactly 300 s it is still refused;
//! only strictly older records may be pruned. Old-generation messages are
//! refused by the generation check regardless of whether their nonce
//! records were pruned — the store is keyed by `(nonce, generation)`.
//!
//! Clock note: inside one process the window is judged on the monotonic
//! clock; across a restart the monotonic origin is lost, so the persisted
//! record carries a wall-clock Unix timestamp and the age on reload is
//! judged against the current wall clock. The wall clock is used ONLY
//! for this persisted-record age — never for lease or any other deadline
//! (S-05: deadlines are monotonic). If the wall clock jumps backwards
//! the record is retained *longer*, never shorter: the failure direction
//! is fail-closed (a replay stays refused, the window only widens).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
#[cfg(unix)]
use std::io::Read;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// A 128-bit replay-protection nonce (PROTOCOL-v1 §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nonce128(pub [u8; 16]);

/// Fill `bytes` from the operating system's CSPRNG: `/dev/urandom`
/// on Unix, `BCryptGenRandom` with the system-preferred RNG on
/// Windows. Fails closed on any error — never a fallback to
/// time/PID mixing (P0-03). Platforms with neither source fail
/// closed rather than inventing randomness.
///
/// (CI 48954639083: the previous unconditional `/dev/urandom`
/// open made every download manifest fail on Windows with
/// os error 3 — the path does not exist there.)
pub(crate) fn fill_os_random(bytes: &mut [u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        File::open("/dev/urandom")?.read_exact(bytes)
    }
    #[cfg(windows)]
    {
        // BCRYPT_USE_SYSTEM_PREFERRED_RNG: hAlgorithm must be NULL.
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                algorithm: *mut std::ffi::c_void,
                buffer: *mut u8,
                buffer_len: u32,
                flags: u32,
            ) -> i32;
        }
        let len = u32::try_from(bytes.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "random request too large")
        })?;
        // SAFETY: null algorithm + system-preferred flag is the
        // documented form; buffer/len describe the live slice.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(std::io::Error::other(format!(
                "BCryptGenRandom failed: NTSTATUS {status:#010x}"
            )));
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = bytes;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "no OS CSPRNG source on this platform",
        ))
    }
}

impl Nonce128 {
    /// Fresh nonce from the operating system's CSPRNG.
    ///
    /// Fails closed: any failure is an error, never a fallback to a
    /// predictable value.
    pub fn try_random() -> std::io::Result<Self> {
        let mut bytes = [0u8; 16];
        fill_os_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn from_u128(value: u128) -> Self {
        Self(value.to_be_bytes())
    }

    pub const fn as_u128(&self) -> u128 {
        u128::from_be_bytes(self.0)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Canonical lowercase hex wire form (32 characters).
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(32);
        for byte in self.0 {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    /// Parse the canonical hex form. Anything else is rejected.
    pub fn from_hex(text: &str) -> Result<Self, NonceError> {
        let bytes = text.as_bytes();
        if bytes.len() != 32 {
            return Err(NonceError::InvalidHex);
        }
        let mut out = [0u8; 16];
        for i in 0..16 {
            let hi = hex_value(bytes[2 * i]).ok_or(NonceError::InvalidHex)?;
            let lo = hex_value(bytes[2 * i + 1]).ok_or(NonceError::InvalidHex)?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

impl From<u128> for Nonce128 {
    fn from(value: u128) -> Self {
        Self::from_u128(value)
    }
}

impl From<Nonce128> for u128 {
    fn from(nonce: Nonce128) -> Self {
        nonce.as_u128()
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Current wall-clock Unix time in milliseconds.
///
/// Used ONLY to timestamp persisted nonce records (see the module docs).
/// Never used for a lease or timeout deadline.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Errors from nonce parsing / the persistent store.
#[derive(Debug)]
pub enum NonceError {
    InvalidHex,
    /// The nonce was already seen in this generation inside the window.
    Replay,
    /// In-memory index at its hard cap with nothing prunable:
    /// refused fail-closed rather than forgetting a live nonce
    /// (P1-11 bound; the append-only file is compacted by
    /// re-opening, which re-prunes on load).
    StoreFull,
    Io(std::io::Error),
    /// A line in the store file does not match the record format. The
    /// store refuses to open rather than silently dropping records.
    CorruptLine {
        line: u64,
        content: String,
    },
}

impl std::fmt::Display for NonceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NonceError::InvalidHex => write!(f, "invalid nonce hex"),
            NonceError::Replay => write!(f, "NONCE_REPLAY"),
            NonceError::StoreFull => write!(f, "nonce store at capacity"),
            NonceError::Io(err) => write!(f, "nonce store I/O error: {err}"),
            NonceError::CorruptLine { line, content } => {
                write!(f, "corrupt nonce store line {line}: {content}")
            }
        }
    }
}

impl std::error::Error for NonceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            NonceError::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for NonceError {
    fn from(err: std::io::Error) -> Self {
        NonceError::Io(err)
    }
}

/// Whether a nonce record of this age is still inside the retention
/// window. At exactly `retention_ms` it is still inside (still refused);
/// only strictly older records may be pruned.
pub fn is_within_window(seen_at_ms: u64, now_ms: u64, retention_ms: u64) -> bool {
    now_ms.saturating_sub(seen_at_ms) <= retention_ms
}

/// Cumulative anomaly threshold (PROTOCOL-v1 §9, U-06): 3 repeated nonces
/// or 3 sequence violations in one session close the session.
pub const ANOMALY_CLOSE_THRESHOLD: u64 = 3;

/// Which sequence namespace was violated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceKind {
    Frame,
    Input,
}

/// A sequence continuity violation: gap, repeat, regression or overflow.
///
/// The caller must terminate the violating control channel. The
/// violation updates no accepted sequence number and records no nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequenceViolation {
    pub kind: SequenceKind,
    /// Sequence number that was expected (`None` on overflow: there is no
    /// valid next number).
    pub expected: Option<u64>,
    pub got: u64,
}

impl std::fmt::Display for SequenceViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.expected {
            Some(expected) => write!(
                f,
                "SEQUENCE_VIOLATION ({:?}): expected {expected}, got {}",
                self.kind, self.got
            ),
            None => write!(
                f,
                "SEQUENCE_VIOLATION ({:?}): sequence overflow, got {}",
                self.kind, self.got
            ),
        }
    }
}

impl std::error::Error for SequenceViolation {}

/// Strictly-continuous sequence tracking for one channel / generation.
///
/// `frame_seq` starts at 0, `input_seq` starts at 1; the two namespaces
/// are independent and never share state.
#[derive(Debug, Clone)]
pub struct SequenceTracker {
    generation: u64,
    last_frame_seq: Option<u64>,
    last_input_seq: u64,
    frame_violations: u64,
    input_violations: u64,
}

impl SequenceTracker {
    pub fn new(generation: u64) -> Self {
        Self {
            generation,
            last_frame_seq: None,
            last_input_seq: 0,
            frame_violations: 0,
            input_violations: 0,
        }
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn last_frame_seq(&self) -> Option<u64> {
        self.last_frame_seq
    }

    pub const fn last_input_seq(&self) -> u64 {
        self.last_input_seq
    }

    pub const fn frame_violations(&self) -> u64 {
        self.frame_violations
    }

    pub const fn input_violations(&self) -> u64 {
        self.input_violations
    }

    /// Total violations across both namespaces.
    pub const fn violations(&self) -> u64 {
        self.frame_violations + self.input_violations
    }

    /// Whether the cumulative anomaly threshold is reached (close the
    /// session / terminate the channel).
    pub fn should_close(&self) -> bool {
        self.frame_violations >= ANOMALY_CLOSE_THRESHOLD
            || self.input_violations >= ANOMALY_CLOSE_THRESHOLD
    }

    /// Accept one frame sequence number (first frame of a generation is
    /// 0). On violation the accepted number is unchanged.
    pub fn accept_frame(&mut self, seq: u64) -> Result<(), SequenceViolation> {
        let expected = match self.last_frame_seq {
            None => Some(0),
            Some(last) => last.checked_add(1),
        };
        match expected {
            Some(expected) if seq == expected => {
                self.last_frame_seq = Some(seq);
                Ok(())
            }
            _ => {
                self.frame_violations += 1;
                Err(SequenceViolation {
                    kind: SequenceKind::Frame,
                    expected,
                    got: seq,
                })
            }
        }
    }

    /// Accept one input sequence number (first input of a generation is
    /// 1). On violation the accepted number is unchanged.
    pub fn accept_input(&mut self, seq: u64) -> Result<(), SequenceViolation> {
        match self.last_input_seq.checked_add(1) {
            Some(expected) if seq == expected => {
                self.last_input_seq = seq;
                Ok(())
            }
            Some(expected) => {
                self.input_violations += 1;
                Err(SequenceViolation {
                    kind: SequenceKind::Input,
                    expected: Some(expected),
                    got: seq,
                })
            }
            None => {
                self.input_violations += 1;
                Err(SequenceViolation {
                    kind: SequenceKind::Input,
                    expected: None,
                    got: seq,
                })
            }
        }
    }

    /// Start a new generation: both namespaces restart (`frame_seq` from
    /// 0, `input_seq` from 1). Violation counters are per-session, so
    /// they are kept.
    pub fn reset_for_generation(&mut self, generation: u64) {
        self.generation = generation;
        self.last_frame_seq = None;
        self.last_input_seq = 0;
    }
}

/// Disk-backed nonce replay store (S-04-T4).
///
/// File format, one record per line (append-only):
/// `<32-hex-nonce> <generation-decimal> <seen_at_unix_ms-decimal>\n`
///
/// The atomicity guarantee is: a nonce is appended and `fsync`ed
/// *before* [`PersistentNonceStore::observe`] returns `Ok`. A caller
/// that only acknowledges an input after `observe` returns `Ok` can
/// therefore never lose an accepted nonce to a crash — the record is
/// durable first. There is no batching and no in-memory-only accept.
/// Hard cap on live in-memory nonce records (P1-11).
pub const NONCE_STORE_MAX_RECORDS: usize = 262_144;

#[derive(Debug)]

pub struct PersistentNonceStore {
    path: PathBuf,
    records: HashMap<(Nonce128, u64), u64>,
    file: File,
}

impl PersistentNonceStore {
    /// Open (or create) the store at `path`, loading surviving records
    /// and pruning ones older than the retention window. A corrupt line
    /// fails the open — records are never silently dropped.
    pub fn open(path: &Path) -> Result<Self, NonceError> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let mut records: HashMap<(Nonce128, u64), u64> = HashMap::new();
        let now = now_unix_ms();
        if file.metadata()?.len() > 0 {
            let reader = BufReader::new(File::open(path)?);
            for (index, line) in reader.lines().enumerate() {
                let line = line?;
                let line_no = (index + 1) as u64;
                if line.trim().is_empty() {
                    continue;
                }
                let mut parts = line.split_ascii_whitespace();
                let nonce_text = parts.next().ok_or_else(|| NonceError::CorruptLine {
                    line: line_no,
                    content: line.clone(),
                })?;
                let generation_text = parts.next().ok_or_else(|| NonceError::CorruptLine {
                    line: line_no,
                    content: line.clone(),
                })?;
                let seen_at_text = parts.next().ok_or_else(|| NonceError::CorruptLine {
                    line: line_no,
                    content: line.clone(),
                })?;
                if parts.next().is_some() {
                    return Err(NonceError::CorruptLine {
                        line: line_no,
                        content: line,
                    });
                }
                let nonce =
                    Nonce128::from_hex(nonce_text).map_err(|_| NonceError::CorruptLine {
                        line: line_no,
                        content: line.clone(),
                    })?;
                let generation: u64 =
                    generation_text
                        .parse()
                        .map_err(|_| NonceError::CorruptLine {
                            line: line_no,
                            content: line.clone(),
                        })?;
                let seen_at: u64 = seen_at_text.parse().map_err(|_| NonceError::CorruptLine {
                    line: line_no,
                    content: line.clone(),
                })?;
                if is_within_window(seen_at, now, crate::NONCE_RETENTION_MS) {
                    records.insert((nonce, generation), seen_at);
                }
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
            records,
            file,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Number of in-window records currently held.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Whether this nonce was already seen in this generation inside the
    /// retention window. Does not record anything.
    pub fn contains(&self, nonce: Nonce128, generation: u64, now_ms: u64) -> bool {
        match self.records.get(&(nonce, generation)) {
            Some(&seen_at) => is_within_window(seen_at, now_ms, crate::NONCE_RETENTION_MS),
            None => false,
        }
    }

    /// Record a first use. Prunes expired records first; a replay inside
    /// the window is an error and records nothing. On success the record
    /// is appended and fsynced before returning.
    pub fn observe(
        &mut self,
        nonce: Nonce128,
        generation: u64,
        now_ms: u64,
    ) -> Result<(), NonceError> {
        self.prune(now_ms);
        if self.contains(nonce, generation, now_ms) {
            return Err(NonceError::Replay);
        }
        if self.records.len() >= NONCE_STORE_MAX_RECORDS {
            return Err(NonceError::StoreFull);
        }
        let line = format!("{} {generation} {now_ms}\n", nonce.to_hex());
        self.file.write_all(line.as_bytes())?;
        self.file.sync_all()?;
        self.records.insert((nonce, generation), now_ms);
        Ok(())
    }

    /// Drop records older than the retention window. Returns how many
    /// were dropped. (The file keeps the appended history; only the
    /// in-memory index is pruned — the file is append-only by design, so
    /// a later open re-prunes on load.)
    pub fn prune(&mut self, now_ms: u64) -> usize {
        let before = self.records.len();
        self.records
            .retain(|_, seen_at| is_within_window(*seen_at, now_ms, crate::NONCE_RETENTION_MS));
        before - self.records.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce128_hex_round_trip() {
        let nonce = Nonce128::from_u128(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10);
        assert_eq!(nonce.to_hex(), "0102030405060708090a0b0c0d0e0f10");
        assert_eq!(Nonce128::from_hex(&nonce.to_hex()).unwrap(), nonce);
        assert_eq!(nonce.as_u128(), 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10);
        assert!(Nonce128::from_hex("zz").is_err());
        assert!(Nonce128::from_hex("00").is_err());
    }

    #[test]
    fn nonce128_random_is_128_bit_and_varies() {
        let a = Nonce128::try_random().unwrap();
        let b = Nonce128::try_random().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.to_hex().len(), 32);
    }

    #[test]
    fn os_random_fills_buffer_and_varies() {
        // Cross-platform: Unix /dev/urandom, Windows
        // BCryptGenRandom. Regression for CI 48954639083, where
        // the unconditional /dev/urandom open broke every
        // download manifest on Windows (os error 3).
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        fill_os_random(&mut a).unwrap();
        fill_os_random(&mut b).unwrap();
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn sequence_tracker_frame_starts_at_zero_input_at_one() {
        let mut tracker = SequenceTracker::new(1);
        assert!(tracker.accept_frame(0).is_ok());
        assert!(tracker.accept_frame(1).is_ok());
        assert!(tracker.accept_input(1).is_ok());
        assert!(tracker.accept_input(2).is_ok());
        assert_eq!(tracker.last_frame_seq(), Some(1));
        assert_eq!(tracker.last_input_seq(), 2);
    }

    #[test]
    fn sequence_tracker_gap_repeat_regression_are_violations() {
        let mut tracker = SequenceTracker::new(1);
        assert!(tracker.accept_input(1).is_ok());
        // Gap 1 -> 5.
        assert!(tracker.accept_input(5).is_err());
        assert_eq!(tracker.last_input_seq(), 1);
        // Repeat 1.
        assert!(tracker.accept_input(1).is_err());
        // Regression is impossible after 1 without a gap, but 0 is one.
        assert!(tracker.accept_input(0).is_err());
        assert_eq!(tracker.input_violations(), 3);
        assert!(tracker.should_close());
    }

    #[test]
    fn sequence_tracker_overflow_does_not_wrap() {
        let mut tracker = SequenceTracker::new(1);
        tracker.last_input_seq = u64::MAX;
        assert!(tracker.accept_input(0).is_err());
        assert_eq!(tracker.last_input_seq(), u64::MAX);
    }

    #[test]
    fn window_boundary_exactly_300s_still_refused() {
        assert!(is_within_window(1_000, 1_000 + 300_000, 300_000));
        assert!(!is_within_window(1_000, 1_000 + 300_001, 300_000));
        assert!(is_within_window(1_000, 1_000 + 299_999, 300_000));
    }
}

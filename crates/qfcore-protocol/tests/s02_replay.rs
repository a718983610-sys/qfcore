//! S-04 persistent replay protection (Sprint 02, Phase C).
//!
//! Evidence channel: real loopback TCP between the controller process
//! (`s02_replay_controller`) and the device process
//! (`s02_replay_device`). Unit tests below use injectable times for the
//! 300 s boundary (a real 300 s wait is not run); the integration tests
//! use real processes and a real restart for T4.
//!
//! Threat mapping: TH-02 (control-input replay), TH-03 (sequence
//! manipulation), TH-04 (old-generation replay).

mod common;

use common::{unique_tempdir, Proc};
use qfcore_protocol::nonce::{
    is_within_window, now_unix_ms, Nonce128, NonceError, PersistentNonceStore, SequenceTracker,
};
use std::io::Write;
use std::time::Duration;

// --- Unit: persistent store, injectable time -------------------------------

#[test]
fn s04_t2_300s_boundary_299s_refused_300s_refused_beyond_pruned() {
    let dir = unique_tempdir("replay-t2");
    let path = dir.join("nonce-store.txt");
    let nonce = Nonce128::from_u128(0xaaaa);
    let t0 = 1_000_000u64;
    let mut store = PersistentNonceStore::open(&path).unwrap();
    store.observe(nonce, 1, t0).unwrap();
    // 299 s later: still refused.
    assert!(store.contains(nonce, 1, t0 + 299_000));
    assert_eq!(
        store
            .observe(nonce, 1, t0 + 299_000)
            .unwrap_err()
            .to_string(),
        "NONCE_REPLAY"
    );
    // Exactly 300 s: STILL refused (F-06 boundary: age <= 300 s is kept).
    assert!(is_within_window(t0, t0 + 300_000, 300_000));
    assert!(store.contains(nonce, 1, t0 + 300_000));
    // 300 s + 1 ms: the record may be pruned and the nonce reused.
    assert!(!is_within_window(t0, t0 + 300_001, 300_000));
    assert!(!store.contains(nonce, 1, t0 + 300_001));
    assert!(store.observe(nonce, 1, t0 + 300_001).is_ok());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn s04_t2_old_generation_nonce_scoped_per_generation() {
    // The generation check (not the nonce store) refuses old-generation
    // messages: here the store proves generation scoping, and the device
    // integration test proves the GENERATION_MISMATCH reply.
    let dir = unique_tempdir("replay-gen");
    let path = dir.join("nonce-store.txt");
    let nonce = Nonce128::from_u128(0xbbbb);
    let mut store = PersistentNonceStore::open(&path).unwrap();
    store.observe(nonce, 1, 1_000_000).unwrap();
    // Same nonce in a NEW generation is a different record: allowed.
    assert!(store.observe(nonce, 2, 1_000_001).is_ok());
    // ...but the old-generation record is still there in-window.
    assert!(store.contains(nonce, 1, 1_000_002));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn s04_store_reopen_keeps_in_window_records_simulated_restart() {
    let dir = unique_tempdir("replay-restart-unit");
    let path = dir.join("nonce-store.txt");
    let nonce = Nonce128::from_u128(0xcccc);
    {
        let mut store = PersistentNonceStore::open(&path).unwrap();
        store.observe(nonce, 1, now_unix_ms()).unwrap();
    }
    // Simulate the process restart: drop the store, re-open the file.
    let mut reopened = PersistentNonceStore::open(&path).unwrap();
    assert_eq!(reopened.len(), 1);
    assert_eq!(
        reopened
            .observe(nonce, 1, now_unix_ms())
            .unwrap_err()
            .to_string(),
        "NONCE_REPLAY"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn s04_store_corrupt_line_fails_closed() {
    let dir = unique_tempdir("replay-corrupt");
    let path = dir.join("nonce-store.txt");
    std::fs::write(&path, "this is not a record\n").unwrap();
    assert!(matches!(
        PersistentNonceStore::open(&path),
        Err(NonceError::CorruptLine { .. })
    ));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn s04_sequence_namespaces_are_independent() {
    let mut tracker = SequenceTracker::new(1);
    assert!(tracker.accept_frame(0).is_ok());
    assert!(tracker.accept_input(1).is_ok());
    // A frame violation does not move the input sequence, and vice versa.
    assert!(tracker.accept_frame(5).is_err());
    assert_eq!(tracker.last_frame_seq(), Some(0));
    assert!(tracker.accept_input(2).is_ok());
    assert_eq!(tracker.last_input_seq(), 2);
}

// --- Integration helpers --------------------------------------------------

struct Pair {
    device: Proc,
    controller: Proc,
    stdin: std::process::ChildStdin,
}

fn spawn_pair(store_path: &str) -> Pair {
    let mut device = Proc::spawn("s02_replay_device", &["--store", store_path, "--port", "0"]);
    let port = device.wait_port();
    device
        .wait_contains("READY", Duration::from_secs(15))
        .expect("device READY");
    let mut controller = Proc::spawn(
        "s02_replay_controller",
        &["--host", "127.0.0.1", "--port", &port.to_string()],
    );
    let stdin = controller.child.stdin.take().expect("controller stdin");
    std::thread::sleep(Duration::from_millis(300));
    Pair {
        device,
        controller,
        stdin,
    }
}

impl Pair {
    fn send(&mut self, line: &str) {
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
    }

    /// Next `RESP ...` line from the controller pump.
    fn next_resp(&mut self) -> String {
        let line = self
            .controller
            .wait_contains("RESP ", Duration::from_secs(15))
            .expect("no RESP from controller");
        line.strip_prefix("RESP ").unwrap().to_string()
    }

    fn stop(mut self) {
        drop(self.stdin);
        self.controller.reap();
        self.device.reap();
    }
}

// --- Integration: S-04-T1 --------------------------------------------------

#[test]
fn s04_t1_duplicate_nonce_rejected_and_third_closes_session() {
    let dir = unique_tempdir("replay-t1");
    let store = dir.join("nonce-store.txt");
    let mut pair = spawn_pair(store.to_str().unwrap());
    let nonce = "0102030405060708090a0b0c0d0e0f10";
    pair.send(&format!("INPUT 1 {nonce} 1"));
    assert_eq!(pair.next_resp(), "OK");
    // Same nonce, next sequence: replay, not accepted.
    pair.send(&format!("INPUT 1 {nonce} 2"));
    assert_eq!(pair.next_resp(), "ERR NONCE_REPLAY");
    // Second replay: still refused, session still alive.
    pair.send(&format!("INPUT 1 {nonce} 3"));
    assert_eq!(pair.next_resp(), "ERR NONCE_REPLAY");
    // Third cumulative replay: the session closes (U-06). The device
    // exits after closing; the controller exits on the CLOSED reply.
    pair.send(&format!("INPUT 1 {nonce} 4"));
    assert_eq!(pair.next_resp(), "CLOSED ANOMALY_THRESHOLD");
    pair.stop();
    std::fs::remove_dir_all(&dir).ok();
}

// --- Integration: S-04-T3 --------------------------------------------------

#[test]
fn s04_t3_sequence_gap_repeat_regression_rejected_without_state_change() {
    let dir = unique_tempdir("replay-t3");
    let store = dir.join("nonce-store.txt");
    let mut pair = spawn_pair(store.to_str().unwrap());
    let n = |i: u8| format!("{:02x}", i).repeat(16);
    pair.send(&format!("INPUT 1 {} 1", n(1)));
    assert_eq!(pair.next_resp(), "OK");
    // Gap: 1 -> 5.
    pair.send(&format!("INPUT 1 {} 5", n(2)));
    assert_eq!(pair.next_resp(), "ERR SEQUENCE_VIOLATION");
    // Repeat: 1 again.
    pair.send(&format!("INPUT 1 {} 1", n(3)));
    assert_eq!(pair.next_resp(), "ERR SEQUENCE_VIOLATION");
    // The accepted sequence did NOT move: 2 is still the next valid one,
    // and its nonce was NOT recorded by the failed attempts.
    pair.send(&format!("INPUT 1 {} 2", n(2)));
    assert_eq!(pair.next_resp(), "OK");
    // Frame namespace: first frame must be 0, not 1.
    pair.send("FRAME 1 1");
    assert_eq!(pair.next_resp(), "ERR SEQUENCE_VIOLATION");
    pair.send("FRAME 1 0");
    assert_eq!(pair.next_resp(), "OK");
    pair.send("FRAME 1 1");
    assert_eq!(pair.next_resp(), "OK");
    // Old generation is refused outright.
    pair.send("NEWGEN");
    assert_eq!(pair.next_resp(), "OK GENERATION 2");
    pair.send(&format!("INPUT 1 {} 1", n(9)));
    assert_eq!(pair.next_resp(), "ERR GENERATION_MISMATCH");
    // New generation restarts both sequences from 0 / 1.
    pair.send(&format!("INPUT 2 {} 1", n(9)));
    assert_eq!(pair.next_resp(), "OK");
    pair.send("QUIT");
    assert_eq!(pair.next_resp(), "BYE");
    pair.stop();
    std::fs::remove_dir_all(&dir).ok();
}

// --- Integration: S-04-T4 (real process restart) ---------------------------

#[test]
fn s04_t4_restart_keeps_in_window_nonce_replay_refused() {
    let dir = unique_tempdir("replay-t4");
    let store = dir.join("nonce-store.txt");
    let nonce = "deadbeefdeadbeefdeadbeefdeadbeef";
    // First process: use the nonce once.
    let mut pair = spawn_pair(store.to_str().unwrap());
    pair.send(&format!("INPUT 1 {nonce} 1"));
    assert_eq!(pair.next_resp(), "OK");
    pair.send("QUIT");
    assert_eq!(pair.next_resp(), "BYE");
    pair.stop();
    // Real restart: a new device process, same store file.
    let mut pair2 = spawn_pair(store.to_str().unwrap());
    // The in-window record survived the restart: replay still refused.
    pair2.send(&format!("INPUT 1 {nonce} 1"));
    assert_eq!(pair2.next_resp(), "ERR NONCE_REPLAY");
    // A fresh nonce still works in the new process (sequences restart).
    pair2.send("INPUT 1 01010101010101010101010101010101 1");
    assert_eq!(pair2.next_resp(), "OK");
    pair2.send("QUIT");
    assert_eq!(pair2.next_resp(), "BYE");
    pair2.stop();
    std::fs::remove_dir_all(&dir).ok();
}

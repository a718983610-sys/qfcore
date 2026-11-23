//! Sprint 05 P0-2 dual-process loopback file transfer (Sprint 02/03
//! pattern — real processes over real loopback TCP, no mocks).
//!
//! Direction A→B: four boundary files (empty, exactly one chunk,
//! cross-chunk boundary, partial last chunk) sent from one sender
//! process per file to one receiver process; direction B→A sends the
//! files received in B back to A. Every file is checked three ways:
//! the sender's `SENT sha256=`, the receiver's `RECEIVED sha256=`
//! and `file_sha256=`, and the received bytes on disk. A separate
//! cancel test proves a mid-transfer cancel leaves no temp file and
//! no final file.

mod common;

use common::{kv_fields, unique_tempdir, Proc};
use qfcore_protocol::file_transfer::{sha256_hex, sha256_of, CHUNK_SIZE};
use std::time::Duration;

fn pattern_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + 7) % 256) as u8).collect()
}

fn write_source(dir: &std::path::Path, name: &str, len: usize) -> (Vec<u8>, String) {
    let data = pattern_bytes(len);
    std::fs::write(dir.join(name), &data).unwrap();
    let hex = sha256_hex(&sha256_of(&data));
    (data, hex)
}

fn spawn_recv(dir: &std::path::Path, files: usize) -> (Proc, u16) {
    let mut recv = Proc::spawn(
        "s05_file_peer",
        &[
            "recv",
            "--dir",
            dir.to_str().unwrap(),
            "--files",
            &files.to_string(),
        ],
    );
    let port = recv.wait_port();
    (recv, port)
}

fn send_one(port: u16, file: &std::path::Path, name: &str) -> Proc {
    let mut sender = Proc::spawn(
        "s05_file_peer",
        &[
            "send",
            "--addr",
            &format!("127.0.0.1:{port}"),
            "--file",
            file.to_str().unwrap(),
            "--name",
            name,
        ],
    );
    let sent = sender
        .wait_contains("SENT ", Duration::from_secs(15))
        .expect("sender did not print SENT");
    assert!(sent.contains(&format!("name={name} ")), "SENT line: {sent}");
    sender
}

fn expect_received(recv: &mut Proc, name: &str, expected_sha: &str) {
    let line = recv
        .wait_contains(&format!("RECEIVED name={name} "), Duration::from_secs(15))
        .unwrap_or_else(|| panic!("receiver did not print RECEIVED for {name}"));
    let fields = kv_fields(&line);
    assert_eq!(fields.get("sha256").map(String::as_str), Some(expected_sha));
    assert_eq!(
        fields.get("file_sha256").map(String::as_str),
        Some(expected_sha),
        "whole-file hash must match the manifest: {line}"
    );
}

/// Four boundary cases: (file name, byte length).
fn boundary_cases() -> [(&'static str, usize); 4] {
    [
        ("empty.bin", 0),
        ("one-chunk.bin", CHUNK_SIZE),
        ("cross-boundary.bin", CHUNK_SIZE + 1),
        ("partial-tail.bin", 70_000),
    ]
}

#[test]
fn s05_t1_bidirectional_transfer_all_boundaries_hashes_match() {
    let dir_a = unique_tempdir("s05-a");
    let dir_b = unique_tempdir("s05-b");
    let cases = boundary_cases();
    let mut expected: Vec<(&str, String, Vec<u8>)> = Vec::new();
    for (name, len) in cases {
        let (data, hex) = write_source(&dir_a, name, len);
        expected.push((name, hex, data));
    }

    // Direction A -> B.
    let (mut recv_b, port_b) = spawn_recv(&dir_b, cases.len());
    for (name, hex, _) in &expected {
        let mut sender = send_one(port_b, &dir_a.join(name), name);
        let _ = sender.reap();
        expect_received(&mut recv_b, name, hex);
    }
    let done = recv_b
        .wait_contains("RECV_DONE", Duration::from_secs(15))
        .expect("receiver B did not finish");
    assert!(done.contains("count=4"));
    let _ = recv_b.reap();
    // Received bytes on disk equal the sources, byte for byte.
    for (name, _, data) in &expected {
        assert_eq!(
            std::fs::read(dir_b.join(name)).unwrap(),
            *data,
            "received bytes differ for {name}"
        );
    }

    // Direction B -> A: send the files B actually received back to A.
    let (mut recv_a, port_a) = spawn_recv(&dir_a, cases.len());
    for (name, hex, _) in &expected {
        let mut sender = send_one(port_a, &dir_b.join(name), name);
        let _ = sender.reap();
        expect_received(&mut recv_a, name, hex);
    }
    let done = recv_a
        .wait_contains("RECV_DONE", Duration::from_secs(15))
        .expect("receiver A did not finish");
    assert!(done.contains("count=4"));
    let _ = recv_a.reap();
    for (name, _, data) in &expected {
        assert_eq!(
            std::fs::read(dir_a.join(name)).unwrap(),
            *data,
            "round-tripped bytes differ for {name}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}

#[test]
fn s05_t2_cancel_mid_transfer_leaves_no_partial_file() {
    let dir_src = unique_tempdir("s05-cancel-src");
    let dir_dst = unique_tempdir("s05-cancel-dst");
    let (data, _) = write_source(&dir_src, "partial-tail.bin", 70_000);
    assert_eq!(data.len(), 70_000);

    let (mut recv, port) = spawn_recv(&dir_dst, 1);
    let mut sender = Proc::spawn(
        "s05_file_peer",
        &[
            "send",
            "--addr",
            &format!("127.0.0.1:{port}"),
            "--file",
            dir_src.join("partial-tail.bin").to_str().unwrap(),
            "--name",
            "partial-tail.bin",
            "--cancel-after",
            "1",
        ],
    );
    let cancelled = sender
        .wait_contains("SENT_CANCEL", Duration::from_secs(15))
        .expect("sender did not print SENT_CANCEL");
    assert!(cancelled.contains("after=1 of 3"));
    let _ = sender.reap();
    let line = recv
        .wait_contains("CANCELLED", Duration::from_secs(15))
        .expect("receiver did not print CANCELLED");
    assert!(line.contains("temp_gone=true"), "cancel line: {line}");
    assert!(line.contains("final_exists=false"), "cancel line: {line}");
    let _ = recv.reap();
    // No final file and no temp file remain in the destination dir.
    assert!(!dir_dst.join("partial-tail.bin").exists());
    let leftovers: Vec<_> = std::fs::read_dir(&dir_dst)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(
        leftovers.is_empty(),
        "leftovers after cancel: {leftovers:?}"
    );
    let _ = std::fs::remove_dir_all(&dir_src);
    let _ = std::fs::remove_dir_all(&dir_dst);
}

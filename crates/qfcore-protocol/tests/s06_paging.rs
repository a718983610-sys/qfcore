//! Sprint 06 P0-4 — manifest paging + batched `ChunkAck` over real
//! loopback TCP between two real processes (the Sprint 05 dual-process
//! pattern: `s05_file_peer` sender and receiver on 127.0.0.1).
//!
//! The sender runs with `--paged`: it transmits the manifest header
//! plus the manifest pages in reverse page order, then the chunks;
//! the receiver reassembles the manifest from the out-of-order pages
//! and sends one batched ack per 64 confirmed chunks, flushing the
//! remainder at DONE. Evidence is the processes' own stdout lines
//! plus the received bytes on disk. This is loopback-layer evidence,
//! not a real-machine (Windows) test.

mod common;

use common::{kv_fields, unique_tempdir, Proc};
use qfcore_protocol::file_transfer::{sha256_hex, sha256_of, CHUNK_SIZE, MANIFEST_PAGE_ENTRIES};
use qfcore_protocol::resume::CHUNK_ACK_BATCH_SIZE;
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

fn send_paged(port: u16, file: &std::path::Path, name: &str) -> Proc {
    Proc::spawn(
        "s05_file_peer",
        &[
            "send",
            "--addr",
            &format!("127.0.0.1:{port}"),
            "--file",
            file.to_str().unwrap(),
            "--name",
            name,
            "--paged",
        ],
    )
}

fn expect_line(proc: &mut Proc, needle: &str, what: &str) -> String {
    proc.wait_contains(needle, Duration::from_secs(60))
        .unwrap_or_else(|| panic!("{what} did not print {needle}; seen: {:?}", proc.seen))
}

/// Run one paged transfer and check both ends' lines plus the bytes
/// on disk. `chunks` is the chunk count of the file under test.
fn run_paged_transfer(name: &str, chunks: u32, expected_pages: u32) {
    let file_len = chunks as usize * CHUNK_SIZE;
    let expected_pages_s = expected_pages.to_string();
    let chunks_s = chunks.to_string();
    let dir_src = unique_tempdir("s06-paging-src");
    let dir_dst = unique_tempdir("s06-paging-dst");
    let (data, expected_hex) = write_source(&dir_src, name, file_len);

    let (mut recv, port) = spawn_recv(&dir_dst, 1);
    let mut sender = send_paged(port, &dir_src.join(name), name);

    // Sender: paged manifest out, then batched acks, then SENT.
    let sent_paged = expect_line(&mut sender, "SENT_PAGED ", "paged sender");
    let fields = kv_fields(&sent_paged);
    assert_eq!(
        fields.get("pages").map(String::as_str),
        Some(expected_pages_s.as_str()),
        "SENT_PAGED line: {sent_paged}"
    );
    assert_eq!(
        fields.get("chunks").map(String::as_str),
        Some(chunks_s.as_str()),
        "SENT_PAGED line: {sent_paged}"
    );
    let sent = expect_line(&mut sender, "SENT ", "paged sender");
    assert!(sent.contains(&format!("name={name} ")), "SENT line: {sent}");
    assert!(
        sent.contains(&format!("sha256={expected_hex}")),
        "SENT line: {sent}"
    );
    // Batched acks: ceil(chunks / 64) batches covering every chunk.
    let expected_batches = chunks.div_ceil(CHUNK_ACK_BATCH_SIZE as u32);
    let expected_batches_s = expected_batches.to_string();
    let ack_line = sender
        .seen
        .iter()
        .find(|l| l.contains("ACK_BATCHES received="))
        .unwrap_or_else(|| panic!("sender never printed ACK_BATCHES; seen: {:?}", sender.seen))
        .clone();
    let fields = kv_fields(&ack_line);
    assert_eq!(
        fields.get("received").map(String::as_str),
        Some(expected_batches_s.as_str()),
        "sender ACK_BATCHES line: {ack_line}"
    );
    assert_eq!(
        fields.get("total_acked").map(String::as_str),
        Some(chunks_s.as_str()),
        "sender ACK_BATCHES line: {ack_line}"
    );
    let _ = sender.reap();

    // Receiver: pages reassembled, file received with matching hash,
    // same batched-ack counts on its side.
    let done = expect_line(&mut recv, "RECV_DONE", "paged receiver");
    assert!(done.contains("count=1"), "RECV_DONE line: {done}");
    let paged_line = recv
        .seen
        .iter()
        .find(|l| l.contains("MANIFEST_PAGED "))
        .unwrap_or_else(|| {
            panic!(
                "receiver never printed MANIFEST_PAGED; seen: {:?}",
                recv.seen
            )
        })
        .clone();
    let fields = kv_fields(&paged_line);
    assert_eq!(
        fields.get("pages").map(String::as_str),
        Some(expected_pages_s.as_str()),
        "MANIFEST_PAGED line: {paged_line}"
    );
    assert_eq!(
        fields.get("chunks").map(String::as_str),
        Some(chunks_s.as_str()),
        "MANIFEST_PAGED line: {paged_line}"
    );
    let received = recv
        .seen
        .iter()
        .find(|l| l.contains(&format!("RECEIVED name={name} ")))
        .unwrap_or_else(|| panic!("receiver never printed RECEIVED for {name}"))
        .clone();
    let fields = kv_fields(&received);
    assert_eq!(
        fields.get("sha256").map(String::as_str),
        Some(expected_hex.as_str()),
        "RECEIVED line: {received}"
    );
    assert_eq!(
        fields.get("file_sha256").map(String::as_str),
        Some(expected_hex.as_str()),
        "whole-file hash must match the manifest: {received}"
    );
    let ack_line = recv
        .seen
        .iter()
        .find(|l| l.contains("ACK_BATCHES sent="))
        .unwrap_or_else(|| panic!("receiver never printed ACK_BATCHES; seen: {:?}", recv.seen))
        .clone();
    let fields = kv_fields(&ack_line);
    assert_eq!(
        fields.get("sent").map(String::as_str),
        Some(expected_batches_s.as_str()),
        "receiver ACK_BATCHES line: {ack_line}"
    );
    assert_eq!(
        fields.get("total_acked").map(String::as_str),
        Some(chunks_s.as_str()),
        "receiver ACK_BATCHES line: {ack_line}"
    );
    let _ = recv.reap();
    assert_eq!(
        std::fs::read(dir_dst.join(name)).unwrap(),
        data,
        "received bytes differ for {name}"
    );
    let _ = std::fs::remove_dir_all(&dir_src);
    let _ = std::fs::remove_dir_all(&dir_dst);
}

#[test]
fn s06_paging_loopback_multi_page_batched_acks_hashes_match() {
    // 1,025 chunks: page 0 full (1,024 entries), page 1 a single
    // entry — the multi-page / last-page-partial boundary. Batches:
    // 16 full batches of 64 + a flush of 1 = 17.
    assert_eq!(MANIFEST_PAGE_ENTRIES, 1_024);
    run_paged_transfer("multi-page.bin", 1_025, 2);
}

#[test]
fn s06_paging_loopback_exactly_one_page() {
    // Exactly 1,024 chunks = exactly one full page; 16 full
    // batches of 64, no remainder flush.
    run_paged_transfer("one-page.bin", 1_024, 1);
}

#[test]
fn s06_paging_loopback_empty_manifest_zero_pages() {
    // Empty file: header only, 0 pages, 0 chunks, 0 ack batches.
    let dir_src = unique_tempdir("s06-paging-empty-src");
    let dir_dst = unique_tempdir("s06-paging-empty-dst");
    let expected_hex = sha256_hex(&sha256_of(&[]));
    std::fs::write(dir_src.join("empty.bin"), []).unwrap();

    let (mut recv, port) = spawn_recv(&dir_dst, 1);
    let mut sender = send_paged(port, &dir_src.join("empty.bin"), "empty.bin");
    let sent_paged = expect_line(&mut sender, "SENT_PAGED ", "paged sender");
    let fields = kv_fields(&sent_paged);
    assert_eq!(
        fields.get("pages").map(String::as_str),
        Some("0"),
        "SENT_PAGED line: {sent_paged}"
    );
    assert_eq!(
        fields.get("chunks").map(String::as_str),
        Some("0"),
        "SENT_PAGED line: {sent_paged}"
    );
    let sent = expect_line(&mut sender, "SENT ", "paged sender");
    assert!(
        sent.contains(&format!("sha256={expected_hex}")),
        "SENT line: {sent}"
    );
    let ack_line = sender
        .seen
        .iter()
        .find(|l| l.contains("ACK_BATCHES received="))
        .unwrap_or_else(|| panic!("sender never printed ACK_BATCHES; seen: {:?}", sender.seen))
        .clone();
    let fields = kv_fields(&ack_line);
    assert_eq!(
        fields.get("received").map(String::as_str),
        Some("0"),
        "sender ACK_BATCHES line: {ack_line}"
    );
    assert_eq!(
        fields.get("total_acked").map(String::as_str),
        Some("0"),
        "sender ACK_BATCHES line: {ack_line}"
    );
    let _ = sender.reap();

    let done = expect_line(&mut recv, "RECV_DONE", "paged receiver");
    assert!(done.contains("count=1"), "RECV_DONE line: {done}");
    let received = recv
        .seen
        .iter()
        .find(|l| l.contains("RECEIVED name=empty.bin "))
        .unwrap_or_else(|| panic!("receiver never printed RECEIVED for empty.bin"))
        .clone();
    let fields = kv_fields(&received);
    assert_eq!(
        fields.get("sha256").map(String::as_str),
        Some(expected_hex.as_str()),
        "RECEIVED line: {received}"
    );
    let _ = recv.reap();
    assert_eq!(std::fs::read(dir_dst.join("empty.bin")).unwrap().len(), 0);
    let _ = std::fs::remove_dir_all(&dir_src);
    let _ = std::fs::remove_dir_all(&dir_dst);
}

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
use prost::Message;
use qfcore_protocol::file_transfer::{
    sha256_hex, sha256_of, Chunk, Manifest, ManifestPage, CHUNK_SIZE, CHUNK_SIZE_U32,
    MANIFEST_PAGE_ENTRIES, MANIFEST_PAGE_MAX_ENCODED,
};
use qfcore_protocol::frame::{check_control_payload_len, CONTROL_PAYLOAD_MAX_BYTES};
use qfcore_protocol::proto::{Control, Envelope, ProtoInputType, ProtoMessageType};
use qfcore_protocol::resume::{ChunkAckBatch, CHUNK_ACK_BATCH_SIZE};
use qfcore_protocol::Session;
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

// ===========================================================================
// D-05 闭合：满页清单的真实内层 Control 序列化长度（ADR-034 §十 (a)）。
//
// 背景：40,997 字节只是清单页本身的设计 bound（37 字节头 + 1,024 条目
// × 40 字节），不是生产编码保证。文件帧的真实载体是冻结的 Control
// 内层消息（PROTOCOL-v1 §9 / ADR-033 FT-033-01 / ADR-034 §三）：
// message_type=CONTROL + input_type=FILE_OPERATION + input_seq=0，页
// 字节放进 parameters；会话层以“实际序列化后内层 Control 总长度”
// 为准、≤ 65,536（frame::CONTROL_PAYLOAD_MAX_BYTES），超限必须拒绝
// 或重新分页，绝不能放宽上限。本组测试用仓库内 prost 生成的真实
// Control 类型序列化后实测，不手算 varint、不自己拼 protobuf。
//
// 注意：回环 peer（examples/s05_file_peer.rs）用的是实验本地帧
// （0x05/0x06 种别字节 + 页字节原文），不是真实 Control 载体；仓
// 库内目前没有文件帧发送方（PROTOCOL-v1 §9 明言“模型内尚无文件帧
// 发送方”）。下面 pack_file_control 按冻结载体规则构造，与
// handshake.rs 的 encode_post_frame 取值一致。
//
// 假设点（见交卷）：authorization_context_ref 与 generation 目前没
// 有文件帧发送方代码可抄，取值为：
// - authorization_context_ref = 16 字节 session_id：与
//   handshake.rs encode_post_frame 完全一致（session_id.to_vec()）；
//   .proto 注释称该字段为“授权上下文引用（凭据 ID / 会话代次）”，
//   另一候选值 credential_id 同样是 16 字节（AuthorizationSnapshot
//   ::credential_id），两种取值的编码长度相同，结论不受影响。
// - generation = 1：Session::new() 的初始代次（fresh session）。
// 对照测试另量空 ref + generation 0/1，给出开销下限。
// ===========================================================================

/// 按冻结文件帧载体规则把页字节包进真实 prost `Control`。
///
/// input_type=FILE_OPERATION (6)，input_seq=0（非输入类消息为 0，
/// PROTOCOL-v1 §2.1；文件消息同样如此），parameters=页字节。
fn pack_file_control(
    page_bytes: &[u8],
    authorization_context_ref: &[u8],
    generation: u64,
) -> Control {
    Control {
        input_type: ProtoInputType::FileOperation as i32,
        input_seq: 0,
        parameters: page_bytes.to_vec(),
        authorization_context_ref: authorization_context_ref.to_vec(),
        generation,
    }
}

/// 构造 1,024 块的清单并取其第 0 页（满页）。file_len 为
/// 1,024 × 32,768，全部块满长，最后块也不例外（1..=32,768 合法）。
fn full_page_bytes() -> (Vec<u8>, [u8; 16]) {
    let transfer_id = [0xABu8; 16];
    let chunks: Vec<Chunk> = (0..MANIFEST_PAGE_ENTRIES)
        .map(|i| Chunk {
            index: i,
            sha256: [i as u8; 32],
            len: CHUNK_SIZE_U32,
        })
        .collect();
    let manifest = Manifest::new(
        transfer_id,
        "full-page.bin",
        MANIFEST_PAGE_ENTRIES as u64 * CHUNK_SIZE as u64,
        [0x5Au8; 32],
        chunks,
    )
    .expect("1,024-chunk manifest must build");
    assert_eq!(
        manifest.page_count(),
        1,
        "1,024 chunks must be exactly one page"
    );
    let pages = manifest.pages();
    assert_eq!(pages.len(), 1);
    let page_bytes = pages[0].encode();
    // 页本身往返无损：证明这 40,997 字节是合法满页，不是凑出来的字节串。
    assert_eq!(
        ManifestPage::decode(&page_bytes).expect("full page must decode"),
        pages[0]
    );
    (page_bytes, transfer_id)
}

#[test]
fn s06_d05_full_page_control_serialized_under_64kib() {
    let (page_bytes, _transfer_id) = full_page_bytes();
    // 任何满页都是 37 + 1,024 × 40 = 40,997 字节：先断言页本身。
    assert_eq!(page_bytes.len(), 40_997);
    assert_eq!(page_bytes.len(), MANIFEST_PAGE_MAX_ENCODED);
    assert_eq!(MANIFEST_PAGE_MAX_ENCODED, 40_997);

    // 真实值：authorization_context_ref = 16 字节 session_id（见文件头
    // 假设点），generation = 1（fresh session 初始代次）。
    let session_id = [0x11u8; 16];
    let control = pack_file_control(&page_bytes, &session_id, 1);
    let control_bytes = control.encode_to_vec();
    let control_len = control_bytes.len();
    let overhead = control_len - page_bytes.len();
    let headroom = CONTROL_PAYLOAD_MAX_BYTES - control_len;
    println!(
        "D05_FULL_PAGE page_bytes={} control_total={} control_overhead={} headroom_vs_65536={} control_limit={}",
        page_bytes.len(),
        control_len,
        overhead,
        headroom,
        CONTROL_PAYLOAD_MAX_BYTES
    );

    // prost 往返：字段值与构造时一致。
    let back = Control::decode(control_bytes.as_slice()).expect("control must decode");
    assert_eq!(back.input_type, ProtoInputType::FileOperation as i32);
    assert_eq!(back.input_seq, 0);
    assert_eq!(back.parameters, page_bytes);
    assert_eq!(back.authorization_context_ref, session_id.to_vec());
    assert_eq!(back.generation, 1);

    // 核心断言：实际序列化后内层 Control 总长度 ≤ 65,536。
    assert!(
        control_len <= CONTROL_PAYLOAD_MAX_BYTES,
        "full-page Control is {control_len} bytes, over the 65,536-byte inner limit"
    );
    assert_eq!(CONTROL_PAYLOAD_MAX_BYTES, 65_536);
    assert!(check_control_payload_len(control_len).is_ok());

    // 会话层真实门禁：把 Control 装进真实 Envelope（message_type=
    // CONTROL，input_seq=0），按总线缆长度调 accept_file_frame——
    // 满页帧必须被接受（fresh session，无租约、无授权要求时仅测长度门）。
    let envelope = Envelope {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        message_type: ProtoMessageType::Control as i32,
        request_id: session_id.to_vec(),
        session_id: session_id.to_vec(),
        generation: 1,
        frame_seq: 0,
        input_seq: 0,
        payload: control_bytes,
    };
    let wire_total = 4 + envelope.encode_to_vec().len();
    let mut session = Session::new();
    assert_eq!(
        session.generation(),
        1,
        "fresh session generation must be 1"
    );
    session
        .accept_file_frame(None, 0, wire_total, wire_total, Some(control_len))
        .expect("full-page file frame must pass accept_file_frame");
    println!("D05_FULL_PAGE accept_file_frame=Ok wire_total={wire_total}");
}

#[test]
fn s06_d05_full_page_control_overhead_contrast() {
    let (page_bytes, _transfer_id) = full_page_bytes();
    assert_eq!(page_bytes.len(), 40_997);

    // 对照 1：空 authorization_context_ref、generation=0（开销下限；
    // proto3 省略默认值字段，ref 为空、generation 为 0 都不编码）。
    let floor = pack_file_control(&page_bytes, &[], 0).encode_to_vec();
    // 对照 2：空 ref、generation=1（只多 generation 一个 varint 字段）。
    let gen1 = pack_file_control(&page_bytes, &[], 1).encode_to_vec();
    // 真实值：16 字节 ref、generation=1（与主测试同一构造）。
    let real = pack_file_control(&page_bytes, &[0x11u8; 16], 1).encode_to_vec();
    for (label, bytes) in [
        ("empty_ref_gen0", &floor),
        ("empty_ref_gen1", &gen1),
        ("ref16_gen1", &real),
    ] {
        println!(
            "D05_CONTRAST {label} page_bytes={} control_total={} control_overhead={} headroom_vs_65536={}",
            page_bytes.len(),
            bytes.len(),
            bytes.len() - page_bytes.len(),
            CONTROL_PAYLOAD_MAX_BYTES - bytes.len()
        );
        assert!(
            bytes.len() <= CONTROL_PAYLOAD_MAX_BYTES,
            "{label} Control is {} bytes, over the 65,536-byte inner limit",
            bytes.len()
        );
    }
    // 开销单调：空 ref + gen0 最小；gen1 只加 generation 字段；16 字
    // 节 ref 再加 ref 字段。只断言顺序，不手算具体字节数。
    assert!(
        floor.len() < gen1.len(),
        "generation=1 must cost bytes vs 0"
    );
    assert!(
        gen1.len() < real.len(),
        "16-byte ref must cost bytes vs empty ref"
    );
    assert_eq!(
        real.len() - gen1.len(),
        18,
        "16-byte ref field is tag+len+16"
    );
    assert_eq!(
        gen1.len() - floor.len(),
        2,
        "generation=1 field is tag+varint"
    );
}

#[test]
fn s06_d05_full_chunk_ack_batch_encodes_258_bytes() {
    // 佐证：满 64 批的 ChunkAckBatch 编码（count u16 BE + 64 × u32 BE）。
    let batch = ChunkAckBatch::new((0..64).collect()).expect("64 indices must batch");
    let bytes = batch.encode();
    println!(
        "D05_ACK_BATCH batch_entries=64 encoded_bytes={} expected=258",
        bytes.len()
    );
    assert_eq!(bytes.len(), 258);
    assert_eq!(bytes.len(), 2 + 64 * 4);
    assert_eq!(
        ChunkAckBatch::decode(&bytes).expect("batch must decode"),
        batch
    );
}

//! Sprint 04 L1 修订 3：单次 LP4 冻结（QFCORE-G2-002 §二）。
//!
//! 冻结的连接方式只有一条：
//!
//! ```text
//! Envelope::encode_to_vec()            // 裸 Envelope，无前缀
//!   → QuicSendStream::send_frame()     // 传输层加唯一一次 LP4
//!   → QUIC 网络
//!   → QuicRecvStream::recv_frame()     // 剥掉唯一一次 LP4
//!   → proto::decode_trusted_envelope() // 裸 Envelope 安全解码入口
//! ```
//!
//! `proto::encode_frame` 的完整输出（LP4 + Envelope）绝不能交给
//! `send_frame`（双重前缀）。本文件证明：
//! - 正确路径：裸 Envelope → 安全解码往返通过；
//! - 错误路径：双重前缀在接收端被拒绝（`decode_trusted_frame` 与
//!   `decode_trusted_envelope` 均拒绝；冻结选择是**接收端拒绝**，
//!   传输层不嗅探载荷、不在发送端拦截——`send_frame` 的参数是不透明
//!   字节，它无法区分裸 Envelope 与已加前缀的字节）；
//! - 裸入口不绕过大小检查：外层 1,048,572 上限与内层 Control
//!   64 KiB 子限值在 `decode_trusted_envelope` 里同样执行（修订 3
//!   补上的两处检查；此前裸入口只查空与扫描，未查这两项）。
//!
//! 传输层那一半（恰好加一个前缀）由
//! `crates/qfcore-transport/tests/s03_quic.rs::frame_single_lp4_bare_envelope_echoes_unchanged`
//! 证明：同一段裸 Envelope 字节发出去、回显回来逐字节相等。

use prost::Message;
use qfcore_protocol::frame::{FrameError, CONTROL_PAYLOAD_MAX_BYTES, MAX_ENVELOPE_BYTES};
use qfcore_protocol::proto::generated::{Control, Envelope};
use qfcore_protocol::proto::{
    decode_trusted_envelope, decode_trusted_frame, encode_frame, TrustedInner,
};

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    let hex = hex.as_bytes();
    assert_eq!(hex.len() % 2, 0, "odd-length hex literal");
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).unwrap();
        let lo = (pair[1] as char).to_digit(16).unwrap();
        out.push(((hi << 4) | lo) as u8);
    }
    out
}

/// Minimal legal `Envelope` (101 B), ADR-003 §2.10.6 (same golden
/// vector as `s03_prost.rs`).
const BASE_ENVELOPE_HEX: &str = "08001001180122100102030405060708090a0b0c0d0e0f102a101112131415161718191a1b1c1d1e1f203001380040004a3328003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
/// Minimal legal `Handshake` (51 B), ADR-003 §2.10.6.
const BASE_HANDSHAKE_HEX: &str = "28003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";

/// 正确路径：裸 Envelope 经受信解码往返通过；解码出的 Envelope 再
/// 裸编码、再解码，仍通过（prost 类型层的裸路径是幂等的）。
#[test]
fn s04_lp4_bare_envelope_roundtrip_via_trusted_decode() {
    let bare = hex_to_bytes(BASE_ENVELOPE_HEX);
    let trusted = decode_trusted_envelope(&bare).expect("bare envelope must decode");
    assert!(matches!(trusted.inner, TrustedInner::Handshake(_)));
    let re_encoded = trusted.envelope.encode_to_vec();
    let again = decode_trusted_envelope(&re_encoded).expect("re-encoded bare envelope");
    assert_eq!(again.envelope, trusted.envelope);
}

/// `encode_frame` 恰好加一个前缀：输出 = 4 字节大端长度 + 裸体，
/// 且完整帧经 `decode_trusted_frame` 接受（单次前缀的正对照）。
#[test]
fn s04_lp4_encode_frame_adds_exactly_one_prefix() {
    let envelope = Envelope {
        protocol_major: Some(0),
        protocol_minor: Some(1),
        message_type: 1, // MESSAGE_TYPE_HANDSHAKE
        request_id: (1..=16).collect(),
        session_id: (17..=32).collect(),
        generation: 1,
        frame_seq: 0,
        input_seq: 0,
        payload: hex_to_bytes(BASE_HANDSHAKE_HEX),
    };
    let bare = envelope.encode_to_vec();
    let wire = encode_frame(&envelope);
    assert_eq!(wire.len(), bare.len() + 4, "exactly one 4-byte prefix");
    assert_eq!(
        u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize,
        bare.len(),
        "prefix declares the bare length"
    );
    assert_eq!(&wire[4..], bare.as_slice());
    let trusted = decode_trusted_frame(&wire).expect("single-prefixed frame must decode");
    assert!(matches!(trusted.inner, TrustedInner::Handshake(_)));
}

/// 错误路径（冻结选择：接收端拒绝）：`encode_frame` 完整输出再经
/// 一次前缀封装（模拟误交给 `send_frame` 的双重前缀），接收端两
/// 个入口都拒绝为 `MALFORMED_FRAME`。
#[test]
fn s04_lp4_double_prefix_rejected_at_receiver() {
    let bare = hex_to_bytes(BASE_ENVELOPE_HEX);
    let envelope = Envelope::decode(bare.as_slice()).expect("decode base envelope");
    let wire = encode_frame(&envelope);
    // 模拟双重前缀：再包一层长度前缀（即把 wire 交给 send_frame 后
    // 线缆上的形状）。
    let mut double = Vec::with_capacity(4 + wire.len());
    double.extend_from_slice(&(wire.len() as u32).to_be_bytes());
    double.extend_from_slice(&wire);

    // 正对照：单次前缀接受。
    decode_trusted_frame(&wire).expect("single prefix must decode");
    // 双重前缀：完整帧入口拒绝。
    let err = decode_trusted_frame(&double).expect_err("double prefix must be rejected");
    assert_eq!(err.error, FrameError::MalformedFrame, "got {err:?}");
    // 把已加前缀的 wire 直接当裸 Envelope 交给裸入口，同样拒绝
    // （裸入口不容忍前缀字节）。
    let err = decode_trusted_envelope(&wire).expect_err("prefixed bytes are not a bare envelope");
    assert_eq!(err.error, FrameError::MalformedFrame, "got {err:?}");
}

/// 裸入口不绕过外层长度检查：超过 `MAX_ENVELOPE_BYTES` 的裸字节
/// 是 `FRAME_TOO_LARGE`（长度检查先于扫描执行，故全零输入也报
/// `FrameTooLarge` 而非 `MalformedFrame`）。
#[test]
fn s04_lp4_bare_envelope_over_outer_limit_rejected() {
    let oversized = vec![0u8; MAX_ENVELOPE_BYTES + 1];
    let err = decode_trusted_envelope(&oversized).expect_err("oversized bare envelope");
    assert_eq!(err.error, FrameError::FrameTooLarge, "got {err:?}");
    // 恰好上限的空壳不由本测试判定（全零不是合法 Envelope）；上限
    // 接受侧由传输层 `frame_boundary_max_envelope_accepted` 钉死。
}

/// 裸入口不绕过内层 Control 64 KiB 子限值：内层编码长度
/// == 65,536 接受，== 65,537 拒绝。内层编码构成（prost 实测口径）：
/// input_type 2 B + input_seq 2 B + parameters 标签与变长长度 4 B
/// + parameters N B + generation 2 B；N = 65,526 时内层恰好 65,536。
#[test]
fn s04_lp4_control_64kib_boundary_on_bare_entry() {
    fn control_envelope(parameters_len: usize) -> Vec<u8> {
        let control = Control {
            input_type: 1, // INPUT_TYPE_POINTER_MOVE
            input_seq: 1,
            parameters: vec![0x41u8; parameters_len],
            authorization_context_ref: vec![],
            generation: 1,
        };
        let inner = control.encode_to_vec();
        let envelope = Envelope {
            protocol_major: Some(0),
            protocol_minor: Some(1),
            message_type: 3, // MESSAGE_TYPE_CONTROL
            request_id: (1..=16).collect(),
            session_id: (17..=32).collect(),
            generation: 1,
            frame_seq: 0,
            input_seq: 1,
            payload: inner,
        };
        envelope.encode_to_vec()
    }

    // 边界内：内层恰好 65,536（parameters 65,526），裸入口接受。
    let at_limit = control_envelope(65_526);
    let trusted = decode_trusted_envelope(&at_limit).expect("control inner == 64 KiB must decode");
    assert!(matches!(trusted.inner, TrustedInner::Control(_)));
    // 边界外：内层 65,537（parameters 65,527），裸入口拒绝。
    let over_limit = control_envelope(65_527);
    let err = decode_trusted_envelope(&over_limit).expect_err("control inner > 64 KiB");
    assert_eq!(err.error, FrameError::FrameTooLarge, "got {err:?}");
    // 同一超限帧走完整帧入口同样拒绝（两入口检查一致）。
    let envelope = Envelope::decode(over_limit.as_slice()).expect("decode over-limit envelope");
    let wire = encode_frame(&envelope);
    let err = decode_trusted_frame(&wire).expect_err("over-limit control via full chain");
    assert_eq!(err.error, FrameError::FrameTooLarge, "got {err:?}");
    assert_eq!(CONTROL_PAYLOAD_MAX_BYTES, 65_536);
}

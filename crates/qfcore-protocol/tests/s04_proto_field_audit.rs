//! Sprint 04 L1 修订 1：`.proto` 字段数自动核对（QFCORE-G2-002 §二）。
//!
//! 背景：L3 报告把字段总数写成 41，实际为 9 + 13 + 12 + 5 + 5 = **44**
//!（审计统计笔误，R1 PASS 不撤销；勘误见
//! `~/workspace/goals/qfremote-meshcentral/hidden_files/sprint-03-prost-report-20261122.md`
//! §二）。此后 `.proto` 增加字段时，严格扫描器的字段允许表必须同步
//! 更新，否则 CI 失败。
//!
//! 本测试是该核对的唯一执行点：它在编译期把
//! `proto/qfcore/v1/core.proto`（唯一正本）嵌进来，逐消息解析字段编号，
//! 与扫描器允许表（`frame::ENVELOPE_KNOWN_FIELDS`、
//! `MessageKind::known_fields`）逐项比对。比对的是**字段编号集合**，
//! 而不只是总数——只比总数会漏掉“总数不变、编号换了”的漂移。
//! 字段编号连续（1..=N）也是断言的一部分：`.proto` 冻结口径是编号
//! 唯一、稳定、永不复用，新增字段只能追加新编号。
//!
//! 负向证明（本测试会失败的构造方法，见交卷报告）：临时在 `.proto`
//! 的 `Handshake` 里加一个字段后跑本测试，测试失败；恢复后通过。
//! 证明过程不留假数据：漂移只出现在临时工作树改动里，验证完即恢复。

use qfcore_protocol::frame::{MessageKind, ENVELOPE_KNOWN_FIELDS};
use std::collections::BTreeMap;

/// `.proto` 唯一正本，编译期嵌入（与 prost-build 读的是同一文件）。
const CORE_PROTO: &str = include_str!("../../../proto/qfcore/v1/core.proto");

/// 期望的五类消息（按 `.proto` 出现顺序无所谓，只比集合）。
const EXPECTED_MESSAGES: [&str; 5] = ["Envelope", "Handshake", "Authorization", "Control", "Error"];

/// 从 `.proto` 文本解析每条 `message X { ... }` 内的字段编号集合。
///
/// 只解析消息体内的字段声明行：行内含 `=` 且以 `;` 结尾（注释已剥离）。
/// `reserved` 行、`enum` 体、`//` 注释行不在消息体内，不会进入统计。
fn parse_message_fields(proto: &str) -> BTreeMap<String, Vec<u32>> {
    let mut out: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for raw_line in proto.lines() {
        let line = raw_line.trim();
        if current.is_none() {
            if let Some(rest) = line.strip_prefix("message ") {
                let name = rest.trim_end_matches('{').trim();
                current = Some(name.to_string());
                out.entry(name.to_string()).or_default();
            }
            continue;
        }
        if line == "}" {
            current = None;
            continue;
        }
        if line.starts_with("//") || line.is_empty() {
            continue;
        }
        // 字段声明行：`<type> <name> = <N>;`（行尾注释已无 `;` 之后的内容干扰）。
        let Some(eq) = line.find('=') else { continue };
        let after_eq = &line[eq + 1..];
        let Some(semi) = after_eq.find(';') else {
            continue;
        };
        let num: String = after_eq[..semi]
            .trim()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        let Ok(n) = num.parse::<u32>() else { continue };
        out.entry(current.clone().unwrap()).or_default().push(n);
    }
    for fields in out.values_mut() {
        fields.sort_unstable();
        fields.dedup();
    }
    out
}

#[test]
fn s04_proto_field_count_is_44_and_matches_scanner_allowlist() {
    let parsed = parse_message_fields(CORE_PROTO);

    // 1. 消息集合不多不少，正好是期望的五类（BTreeMap 的键是字母
    //    序，与 `.proto` 出现顺序无关，所以按集合比较，不按顺序）。
    let names: Vec<&str> = parsed.keys().map(String::as_str).collect();
    let mut expected_names = EXPECTED_MESSAGES.to_vec();
    expected_names.sort_unstable();
    assert_eq!(
        names, expected_names,
        "proto message set drifted: got {names:?}"
    );

    // 2. 每类消息的字段编号集合 == 扫描器允许表，且连续 1..=N。
    let expected: [(&str, &[u32]); 5] = [
        ("Envelope", ENVELOPE_KNOWN_FIELDS),
        ("Handshake", MessageKind::Handshake.known_fields()),
        ("Authorization", MessageKind::Authorization.known_fields()),
        ("Control", MessageKind::Control.known_fields()),
        ("Error", MessageKind::Error.known_fields()),
    ];
    let mut total = 0usize;
    for (name, allowlist) in expected {
        let proto_fields = parsed
            .get(name)
            .unwrap_or_else(|| panic!("message {name} missing from .proto"));
        assert_eq!(
            proto_fields.as_slice(),
            allowlist,
            "{name}: .proto fields {proto_fields:?} != scanner allowlist {allowlist:?} — \
             .proto 增加字段后必须同步更新扫描器允许表"
        );
        let n = allowlist.len();
        assert_eq!(
            allowlist,
            (1..=n as u32).collect::<Vec<u32>>().as_slice(),
            "{name}: allowlist {allowlist:?} is not contiguous 1..={n}"
        );
        total += n;
    }

    // 3. 总数 44（9 + 13 + 12 + 5 + 5），不是旧报告笔误的 41。
    assert_eq!(total, 44, "total proto field count drifted: got {total}");
}

# 协议对齐登记（2026-12-13，feat/k-protoalign-fix）

`docs/PROTOCOL-v1.md` 与 `crates/qfcore-protocol`、`crates/qfcore-session`
QFCT 线格式逐项对照结果。原则：安全语义以冻结文档为准改实现；
通道形态等已定版实现形态改文档并登记理由；QFCT 不升格正式 1.0。

| # | 项 | 对照结果 | 处置 |
|---|---|---|---|
| A-01 | 输入通道归属 | 文档 §2.3/§9 写输入走控制通道；实现四通道、输入独立通道（可靠有序、input_seq、回执同通道） | 改文档：独立输入通道定版（2026-12-13 决定），严格有序语义不变 |
| A-02 | 能力表 | 文档 §5.1 缺 audio.listen；实现能力号 9 已用 | 改文档补登；8 automation.execute 保留永不可授予，两边一致 |
| A-03 | QFCT 线格式 | 文档无类型表；实现类型号 1..=47、魔数/版本/字段编码在 wire.rs | 改文档新增 §15 登记，字段布局以 wire.rs 为准 |
| A-04 | 错误码 | §8 冻结 14 码与实现 protocol_code 一致；QFCT 扩展码未在协议文档登记 | 改文档 §8 加扩展码指针，映射正本 ERROR-CODE-MAPPING.md |
| A-05 | 计时常量 | 挑战 60s、凭据 120s、租约 30s/续期 10s、nonce 300s、空闲 120s，文档与 contract.rs/clock.rs 一致 | 无差异，测试锁定 |
| A-06 | 版本 | Wire 0.1 实验版、显式 0 合法缺失非法，模型与文档一致；QFCT 版本字节 1 易混淆 | 改文档 §15 明示区分，不升格 |
| A-07 | 帧上限 | 1 MiB 总帧、控制内层 64 KiB 子上限，文档与 session 通道载荷上限一致 | 无差异 |
| A-08 | ALPN | 冻结 qfcore/1、实验 qfcore-test-v1，实现已全仓 qfcore/1 | 无差异；真证书随生产 TLS |
| A-09 | 未实现清单 | §14 仍写传输/验签/恢复未实现，与现状不符 | 改文档按现状更新，剩余项如实保留 |
| A-10 | 已知类型表 | is_known_type 1..=47 与类型常量一致 | 测试锁定 0/48 拒绝 |

对齐测试：`crates/qfcore-session/tests/protocol_alignment.rs`
（类型号全覆盖、能力号、通道形态、文档登记存在性）。

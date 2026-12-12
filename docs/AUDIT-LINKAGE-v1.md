# 审计衔接对照表（AUDIT-LINKAGE-v1）

> 本表只做「审计材料 ↔ 实现 ↔ 证据 ↔ 缺口」的逐项对应登记，**不构成审计结论**。
> 任何「已关闭」仅表示实现与登记缺口已完成代码/文档改动并附测试，不代表外部审计
> 通过；未在真机证明、未在跨语言互通门禁有证据的项一律保持「缺口」或「待真机」。

## 登记规则

- 状态词：`已解决（代码/文档）`、`部分解决`、`缺口`、`跳过（用户另行安排）`。
- `缺口` 一律给出 P0-xx / G-xx 编号与待补证据，不写「通过」。
- 本表随各 `feat/k-*` 分支维护，最后合回基准分支时由实际 CI/真机证据回填。

## 对照表

| 审计材料 | 实现位置 | 测试/证据 | 状态 |
|---|---|---|---|
| THREAT-MODEL.md（威胁模型） | `crates/qfcore-{session,server,transport,protocol}` | 单元+回环+UDP/QUIC 测试 | 缺口：模型层已覆盖，真实网络层攻击路径（TH-xx）逐项证据见 RISK-REGISTER |
| RISK-REGISTER.md（P0 风险） | 见各 P0 对应实现 | 见各 P0 | 见下「缺口登记」 |
| PROTOCOL-v1.md（线格式/状态机） | `crates/qfcore-protocol` `crates/qfcore-session/src/wire.rs` | `protocol_v1_contract` `session_contract_consistency` | 已解决：输入独立通道（P0-07/G-5，`feat/k-protocol-align`） |
| PRODUCT-API.md（账号权威） | `crates/qfcore-protocol/src/product.rs` `crates/qfcore-server/src/registry.rs` | `lab_account_authority_is_seed_only_and_fail_closed` | 部分解决：接口+实验室实现落地（P0-01），生产账号权威仍缺口 |
| TRANSPORT-QUIC-ADAPTER-v1.md（ALPN/钉扎） | `crates/qfcore-transport/src/tls.rs` | `production_alpn_is_frozen_and_distinct` 等 | 已解决：冻结 ALPN `qfcore/1`、`ProductionTls`、`CertIssuer`（P0-05/G-4，`feat/k-prod-tls`） |
| TRANSPORT-RELAY-CONTRACT-v1.md（中继） | `crates/qfcore-server/src/relay.rs` | `relay_forwarding_integrity_all_channels`（UDP，ignored） | **缺口**：终止式中继，端到端透明未落地（P0-06/G-6） |
| ksp_verify / S08A-KSP-PROBE-PLAN.md（密钥不可导出） | `crates/qfcore-agent/src/key_store.rs` | `creates_reuses_and_permits_0600` | 部分解决：Linux 0600+清零；Windows 系统密钥服务 FFI 仅编译，真机证明待补（P0-03/G-3，`feat/k-key-nonexport`） |
| G3-WINDOWS-DESKTOP-CLOSED-LOOP-v1.md（Windows 桌面） | `crates/qfcore-agent/src/windows.rs`（`#[cfg(windows)]`） | 无（未编译/未运行） | **跳过**：Windows 真机用户另行安排（P0-14/G-10） |
| 隐私锁物理灭屏 | `crates/qfcore-agent/src/privacy.rs` | mock 测试 | **跳过**：物理灭屏真机用户另行安排（P0-15/G-9） |
| MESH-DEPENDENCY-AUDIT.md / USH-AUDIT-001.md | `crates/`（复用面） | 静态审查证据 | 缺口：以 12/10 正式复用结论为准，本表不提前追认 |
| SOAK-AUDIT.md | `crates/qfcore-e2e/tests/soak.rs` | `soak_repeated_sessions_return_to_baseline` | 已解决（回归基线测试存在；长时间浸泡真机仍待补） |

## 缺口登记（本轮）

- **P0-06 / G-6 透明中继**：`relay.rs` 仍为终止式（服务器解析 QFCT tag 转发）。
  需「先设计 + 测试，再切实现」；服务器最终只转发密文，不解析应用层 tag。
- **P0-01 账号权威（生产）**：接口与实验室实现已落地，真实账号权威未连接。
- **P0-03 Windows 系统密钥服务**：FFI 仅编译，真机 NCrypt 非导出证明待补。
- **P0-05 真实 CA 发放**：`CertIssuer` 为发放接口，未接生产 CA。
- **P0-14 Windows 真机、P0-15 隐私锁物理**：用户另行安排，本线不代做、不宣布通过。

## 不自己宣布过关

本表登记的任何「已解决」均为**代码/文档层面**的解决，需由 CI 七项全绿 + 对应真机/
跨语言证据方可进入「过关」结论；未经外部审计或真机证明的项，本表一律不回填为
「通过」。

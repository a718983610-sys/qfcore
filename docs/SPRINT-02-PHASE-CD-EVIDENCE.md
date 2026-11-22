# Sprint 02 Phase C/D 证据报告（S-04 / S-06 / S-07 / S-08A）

- 分支：`feat/s02-phase-cd`（工作区 `~/workspace/qfcore-worktrees/s02-phase-cd`）
- 基线：`feat/s02-auth @ b20c9ad`；main `f429bf9` 冻结，未动。
- 构建：`CARGO_TARGET_DIR=$HOME/.cache/qfcore-s02-phase-cd`
- 通道类型：**全部集成证据均为真实回环 TCP（127.0.0.1，双进程）**；
  内存态单进程调用只用于库内单元测试，不计入集成证据。
- 全量测试：`cargo test --workspace --locked`，**216 通过，0 失败，退出码 0**
  （基线 163：lib 103＋contract 46＋consistency 14；
  新增 lib 单元 23＋集成 30）。

## 分项测试数

| 目标 | 通过 | 说明 |
| --- | --- | --- |
| lib 单元测试（`qfcore-protocol`） | 126/126 | 基线 103＋新模块 23 |
| `tests/protocol_v1_contract.rs` | 46/46 | 未动 |
| `tests/session_contract_consistency.rs` | 14/14 | 未动 |
| `tests/s02_replay.rs`（S-04） | 8/8 | 新 |
| `tests/s02_revocation.rs`（S-06） | 6/6 | 新 |
| `tests/s02_recovery.rs`（S-07） | 7/7 | 新 |
| `tests/s02_ksp_verify.rs`（S-08A） | 9/9 | 新 |
| `qfcore-sim`／doc-tests | 0/0 | 无测试 |

## S-04 持久重放保护 — 4/4 PASS

新模块 `crates/qfcore-protocol/src/nonce.rs`：`Nonce128`（真实 128-bit，
`/dev/urandom` 取随机、失败即关）、`PersistentNonceStore`（追加写＋
`fsync` 后才返回 `Ok`，损坏行失败关闭）、`SequenceTracker`（`frame_seq`
从 0、`input_seq` 从 1、各自独立命名空间）。

| 验收 | 结果 | 证据 |
| --- | --- | --- |
| S-04-T1 重复 nonce 拒绝＋异常阈值关闭 | PASS | 双进程实测：重复 nonce → `NONCE_REPLAY` ×2，第 3 次 → `CLOSED ANOMALY_THRESHOLD` |
| S-04-T2 300 秒窗口边界 | PASS | 299 s 仍拒绝；恰好 300 s 仍拒绝；300 s＋1 ms 后记录被剪枝、可重用 |
| S-04-T3 序号违规终止通道 | PASS | gap／重复／倒退均 → `SEQUENCE_VIOLATION` 且状态不变（之后 seq 2 仍有效；失败输入不记 nonce）；`FRAME` 须从 0；`NEWGEN` 后旧代次 → `GENERATION_MISMATCH`，序号重起 |
| S-04-T4 进程重启后窗口内 nonce 仍拒绝 | PASS | **真实重启实验进程**：同一 store 文件重开，窗口内 nonce 仍拒绝，新 nonce 可用 |

威胁映射：TH-04（旧代次重放）。实验程序：
`examples/s02_replay_device.rs`＋`examples/s02_replay_controller.rs`。

## S-06 真实撤销传播 — 4/4 PASS

新模块 `crates/qfcore-protocol/src/revocation.rs`：`Coordinator`（撤销
登记、租约签发／续签、单次握手）、`DeviceEndpoint`（收到撤销通知立即
进 `Closed`）、`Lease`（单调时钟，`now >= deadline` 即过期）。

| 验收 | 结果 | 证据 |
| --- | --- | --- |
| S-06-T1 在线撤销 P99 ≤ 10 s | PASS | **11 次实测**，延迟 7–9 ms，**P99 = 9 ms**（样本 7,7,7,7,7,8,8,8,8,8,9） |
| S-06-T2 撤销通知丢失，租约到期兜底 | PASS | 真实 30 s 租约＋`--drop-revoke`＋`DROP`：撤销后 **29,502 ms** 停止（≤ 30,000 ms），`CLOSED LeaseExpired` |
| S-06-T3 断线期间撤销，恢复／续签全拒 | PASS | `DROP` 后 `REVOKE`：新设备握手被拒（`HELLO_DENIED REVOKED`） |
| S-06-T4 撤销后凭据不得用于新握手 | PASS | 撤销边界时刻与被撤销设备 `HELLO_DENIED REVOKED` 均经真实套接字验证 |

威胁映射：TH-08（租约绕过）。实验程序：
`examples/s02_coordinator.rs`＋`examples/s02_device.rs`。
本线绝未接入现役账号授权。

## S-07 进程重启恢复 — 4/4 PASS

新模块 `crates/qfcore-protocol/src/recovery.rs`：`RecoveryController`
（全新 `session_id`、generation 从 1、旧租约／旧授权不继承、未确认操作
不自动重放、退避 1 s／2 s／4 s、3 次耗尽关闭）。

| 验收 | 结果 | 证据 |
| --- | --- | --- |
| S-07-T1 重启得新 session_id，旧凭据被拒 | PASS | 真实 kill＋重起进程：新 `SESSION` 与旧的不同；旧单次凭据原样重放 → `HANDSHAKE_DENIED ALREADY_USED` |
| S-07-T2 三次恢复，退避 1 s／2 s／4 s | PASS | 实测退避 **(1, 1000, 1000)、(2, 2000, 2000)、(3, 4000, 4000)**（计划值／实测值 ms），`CLOSED AttemptsExhausted` |
| S-07-T3a 临时失败耗一次恢复次数后走完整路径 | PASS | 1 次临时失败后第 2 次恢复成功；退避 (1,1000)、(2,2000)；完整路径 `TransportLost Recovering Authorized Connecting TransportReady FirstFrame InputReady`；generation 升到 2 |
| S-07-T3b 永久拒绝直接进 Closed 不循环 | PASS | `DROP` 后断线期间 `REVOKE`：重连 `HELLO_DENIED REVOKED` → `CLOSED PermanentRejection ADMIN_REVOKED`，仅 1 次退避，无第 2 次尝试 |
| S-07-T4 恢复中租约到期直接进 Closed | PASS | 6 s 租约：3 次退避睡眠都发生（1 s＋2 s＋4 s），第 3 次睡眠后租约检查关闭，`CLOSED LeaseExpiredDuringRecovery`，第 3 次握手**未运行**（无 `REAUTH_TRANSIENT attempt=3`） |

威胁映射：TH-04／TH-08／TH-10（过期输入复活）／TH-11（已终止会话复活）。
实验程序：`examples/s02_coordinator.rs`＋`examples/s02_recovery_device.rs`。
S-07-T1 另含一项实现修正：凭据须绑定到全新 session id——重启后的进程
不得重用上一进程的单次凭据（此前设备用 `cred-<id>-1` 固定计数，重启后
与已消耗凭据冲突；已改为 `cred-<id>-<session_hex>`，恢复尝试为
`cred-<id>-<session_hex>-r<attempt>`）。

## S-08A 软件 KSP 非导出证明 — BLOCKED（只做了准备）

- Rust 侧：新模块 `crates/qfcore-protocol/src/ksp_verify.rs`＋
  `tests/s02_ksp_verify.rs` **9/9 通过**（合成确定性测试密钥，
  明确标注非 Windows 密钥）：72 字节 `EccPublicBlob` → 65 字节 SEC1
  转换与真实 p256 密钥一致；`kid = SHA-256(SEC1)`；`DeviceProofPayloadV1`
  冻结布局逐字节核对；38 字节保护头；COSE `Sig_structure`＋SHA-256
  摘要上的完整 ES256 签名／验签往返；篡改（payload／签名／错密钥／
  错长度）全部被拒；第四轮常量已固定（公钥导出 72 字节、私钥导出被拒、
  消息“不支持请求的操作。”；`0x80090027` 明确不算预期拒绝）。
- 探针包：`tools/ksp-probe-s08a/`（`KspProbeS08A.cs`、
  `KspProbeS08A.ps1`、`README.md`）＋执行检查清单
  `docs/S08A-KSP-PROBE-PLAN.md`。
- **BLOCKED 原因**：live 真机执行须主代理安排浏览器任务，在隔离
  Windows 环境执行；本线无浏览器任务可用。无 TPM 环境最多记 PARTIAL，
  绝不记 PASS；没有 live 证据绝不声称已证明。
- 待办：live 跑完后，把 6 行向量（`SEC1_HEX`／`KID_HEX`／`PAYLOAD_HEX`／
  `PROTECTED_HEX`／`DIGEST_HEX`／`SIGNATURE_HEX`）贴进
  `tests/s02_ksp_verify.rs` 作 `s08a_live_vectors_*` 测试（新增，
  不改现有测试），再跑 `cargo test` 复核；私钥导出 HRESULT 是第四轮
  未记录的缺口数据，本探针会同时记录 `ex.HResult` 与消息。

## S-08B — BLOCKED，不做

假中继／MITM 测试等 ADR-005 批准。本线未执行。

## 质量门（本地 6 项，手动等价执行）

`scripts/local-quality-gate.sh` 本身已过期（硬编码 `cd ~/workspace/qfcore`
且要求分支 `feat/s01-foundation`），不能在本工作区／分支上按字面跑；
以下 6 项在工作区内手动等价执行，全部通过：

| # | 检查 | 结果 |
| --- | --- | --- |
| 1 | Layout（`python3 scripts/verify_layout.py`） | PASS |
| 2 | Rust fmt（`cargo fmt --all -- --check`） | PASS |
| 3 | Rust clippy（`cargo clippy --workspace --all-targets -- -D warnings`） | PASS |
| 4 | Rust tests（`cargo test --workspace --locked`） | PASS（216/216，退出码 0） |
| 5 | QFCore simulator（`cargo run --locked -p qfcore-sim`） | PASS |
| 6 | Gitleaks（`gitleaks git --redact --exit-code 1 .`） | PASS |

## 未改动项（按任务书）

未动 `frame.rs`、`clock.rs`、`credential.rs`、`handshake.rs`；
未动任何已有测试文件；`lib.rs` 只加了 4 行新 `mod`＋重导出；
未动 main、未合并 main、未强推。

## 未决项与下一步

1. S-08A live 执行（BLOCKED）：待主代理安排隔离 Windows 真机执行；
   之后粘贴 live 向量进 `tests/s02_ksp_verify.rs` 并复核。
2. S-08B（BLOCKED）：等 ADR-005 批准后另行安排。
3. 质量门脚本过期：`scripts/local-quality-gate.sh` 的分支门与 `cd`
   路径须由脚本所属线更新（本线未获授权改共享脚本，照实记录）。
4. 凭据绑定 session id 的实现修正（见 S-07-T1 一节）已在本线完成；
   若其他线有同类固定计数凭据，须同样复查。

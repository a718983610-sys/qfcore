# QFCore 会话状态机契约：超时、重放、连接终止与异常恢复

- 依据：GPT 裁决 QFCORE-ADR-002 之裁决 3（2026-11-20）。
- 范围：Sprint 01 —— **设计契约＋内存态模型测试**。Sprint 02 才做真实网络实现
  （真实定时器、验签、持久去重、断网/重连/进程重启测试）。
- 明确声明：**这是内存态模型测试，不是真实网络实现。模拟器测试通过不能证明
  安全通信已完成**，也不能证明真实网络下的超时、重放防护或撤权传播已生效。
- 实现落点：`crates/qfcore-protocol/src/lib.rs`（`Session` 状态机）；
  演示落点：`apps/qfcore-sim/src/main.rs`。

## 1. 状态

原有 7 状态不变，新增 2 状态，共 9 状态：

| 状态 | 含义 |
|---|---|
| `Created` | 会话对象已创建，尚未授权 |
| `Authorized` | 已获得授权，尚未建连 |
| `Connecting` | 正在建立连接 |
| `TransportReady` | 传输通道已建立 |
| `FirstFrame` | 已解出首帧 |
| `InputReady` | 可接受远程控制输入（唯一可接受输入的状态） |
| `TransportLost`（新增） | 网络意外断开。**立即停止旧通道的控制输入**，释放旧会话的逻辑按键状态，丢弃未确认的输入 |
| `Recovering`（新增） | 正在重新鉴别、重新获取有效授权；未完成前不得回到控制流程 |
| `Closed` | 终态。拒绝继续操作，要求重新授权（新建会话、重新走完整授权流程） |

### 1.1 区分：网络意外断开 vs 用户主动结束

- 网络意外断开 → `TransportLost`。这是**可恢复**的中间态，但旧通道的输入事件
  自进入该状态起一律拒绝；恢复必须走重新鉴别（见 §4），不得沿用旧通道。
- 用户主动结束（`ClosedByUser`）或授权撤销（`AuthorizationRevoked`）→ `Closed`。
  这是**终态，不可恢复**；任何恢复事件、重连事件、输入提交一律拒绝。
- 租约到期（`LeaseExpired`，或在操作时被检出过期）→ `Closed`，同样不可恢复。

## 2. 事件

原有 7 事件不变，新增 9 事件，共 16 事件：

| 事件 | 合法源状态 → 目标状态 | 说明 |
|---|---|---|
| `TransportLostDetected` | `Connecting` / `TransportReady` / `FirstFrame` / `InputReady` → `TransportLost` | 传输丢失信号。进入时释放逻辑按键、丢弃未确认输入 |
| `ReauthenticationStarted` | `TransportLost` → `Recovering` | 开始重新鉴别 |
| `ReauthenticationSucceeded` | `Recovering` → `Authorized` | 重新鉴别成功：**代次 +1**，签发新租约，清空 nonce 窗口与序号基线，回到连接流程 |
| `ReauthenticationFailed` | `Recovering` → `TransportLost` | 本次鉴别失败，可重试；不直接回 `InputReady` |
| `AuthorizationRenewed` | `Authorized` / `Connecting` / `TransportReady` / `FirstFrame` / `InputReady` → 状态不变 | 续期：租约到期点延至 `now + 30 秒`。`Created` / `TransportLost` / `Recovering` / `Closed` 下拒绝 |
| `LeaseExpired` | 任意非 `Closed` 状态 → `Closed` | 租约定时器到期 |
| `NonceReplayDetected` | 任意非 `Closed` 状态 → 状态不变 | 检测到重放：只记录（计数 +1），不改变状态；`Closed` 下拒绝 |
| `SequenceViolation` | 任意非 `Closed` 状态 → 状态不变 | 检测到序号违规：只记录（计数 +1），不改变状态；`Closed` 下拒绝 |
| `RecoveryAborted` | `TransportLost` / `Recovering` → `Closed` | 放弃恢复，进入终态 |

原有迁移规则不变（`Created → Authorized → Connecting → TransportReady →
FirstFrame → InputReady`；`ClosedByUser` / `AuthorizationRevoked` 从任意状态
进入 `Closed`，在 `Closed` 下幂等）。

### 2.1 非法迁移一律拒绝

- 未列在上表中的 `(状态, 事件)` 组合返回 `Err(InvalidTransition)`，状态不变。
- 特别地：`Recovering` 下的 `ConnectRequested` / `TransportEstablished` /
  `FrameDecoded` / `InputChannelReady` 一律拒绝——**未重新鉴别就试图回到
  `InputReady` 是非法恢复**，必须先有 `ReauthenticationSucceeded`。
- `TransportLost` 下直接发 `ReauthenticationSucceeded`（跳过
  `ReauthenticationStarted`）拒绝；必须先进入 `Recovering`。

## 3. Session 新增字段

| 字段 | 类型 | 含义 |
|---|---|---|
| `generation` | `u64` | 会话代次。新建会话为 1；每次 `ReauthenticationSucceeded` +1。旧代次的凭据/输入一律拒绝 |
| `lease_deadline` | `Option<u64>` | 租约到期点，**单调时钟毫秒值**（自会话创建起计，见 §5）。`None` 表示尚未签发租约（`Created` / `Closed`） |
| `last_seq` | `u64` | 最后接受的输入序号。新建/新代次为 0；只接受 `seq > last_seq` 的输入 |
| `seen_nonces` | `Vec<(nonce: u64, seen_at_ms: u64)>` | 最近 nonce 窗口。同一代次内同一 nonce 只接受一次 |
| `now_ms` | `u64` | 内存态单调时钟（毫秒）。测试与模拟器用 `advance_clock(ms)` 推进；真实时钟由 Sprint 02 接入 |
| `logical_keys_held` | `bool` | 逻辑按键是否处于按下状态。进入 `TransportLost` 或 `Closed` 时强制释放 |
| `pending_unconfirmed` | `u32` | 已接收但尚未确认的输入条数。进入 `TransportLost` 时丢弃（计入 `dropped_unconfirmed_total`），**恢复后不得重放** |
| `dropped_unconfirmed_total` | `u64` | 累计丢弃的未确认输入条数（只增不减，供审计） |
| `replay_detections` | `u64` | 累计 nonce 重放检出次数 |
| `sequence_violations` | `u64` | 累计序号违规检出次数 |

注：`Session` 因此不再是 `Copy`（含 `Vec` 字段），改为 `Clone`。

## 4. 恢复流程

```
InputReady ──TransportLostDetected──▶ TransportLost ──ReauthenticationStarted──▶ Recovering
                                          ▲                                       │
                                          │ ReauthenticationFailed                │ ReauthenticationSucceeded
                                          └───────────────────────────────────────┘
                                                              │
                                                              ▼
                                              Authorized（generation + 1，新租约）
                                                              │
                                              ConnectRequested → Connecting → …
                                                              │
                                                              ▼
                                                          InputReady（新代次）
```

- 重新建连**用新会话代次、新握手回到连接流程**：`ReauthenticationSucceeded`
  之后必须重新走 `Authorized → Connecting → TransportReady → FirstFrame →
  InputReady`，不允许从 `Recovering` 直跳 `InputReady`。
- 新代次建立后：`last_seq` 重置为 0，nonce 窗口清空，`lease_deadline` 重新签发
  （`now + 30 秒`），逻辑按键保持释放、未确认输入保持丢弃。
- 恢复后旧会话凭据失效：任何携带旧 `generation` 的输入提交一律拒绝
  （`InputRejection::GenerationMismatch`），与 nonce/序号是否新鲜无关。
- 断线恢复**不得自动重放**未经确认的鼠标点击、文本提交或危险操作：
  进入 `TransportLost` 时 `pending_unconfirmed` 被丢弃且只计入累计丢弃数，
  没有任何“恢复后重发”路径；用户/控制端如需重做，必须在新代次下重新提交
  （新 nonce、新序号、重新确认）。
- 放弃恢复（`RecoveryAborted`）→ `Closed`，终态。

## 5. 超时语义（初始设计取值）

| 项目 | 取值 | 说明 |
|---|---|---|
| 活跃会话授权租约最长 | 30 秒 | `LEASE_MAX_MS = 30_000`；签发与续期均按 `now + 30 秒` 计算 |
| 租约续期节奏 | 每 10 秒尝试续期 | `LEASE_RENEW_INTERVAL_MS = 10_000`；这是调用方节律，模型本身不设定时器，只提供 `AuthorizationRenewed` 事件 |
| 在线撤权传播 | 正常网络下 P99 ≤ 10 秒 | `REVOCATION_P99_MS = 10_000`；设计目标，真实网络指标由 Sprint 02 实测 |
| 撤权通知丢失时的最迟停止 | 剩余租约 30 秒内自动停止 | 靠本地单调时钟的租约到期强制执行；网络断开**不能暂停计时** |
| nonce 保留 | 至少 5 分钟 | `NONCE_RETENTION_MS = 300_000`；窗口内重复 nonce 拒绝；超期条目可剪枝 |

执行规则（fail-closed）：

- 每次 `apply()` 与每次输入提交前先检查租约：若 `lease_deadline` 已过
  （`now_ms >= lease_deadline`），会话强制进入 `Closed`：
  - 事件本身是 `LeaseExpired` / `ClosedByUser` / `AuthorizationRevoked` → 仍返回 `Ok(Closed)`；
  - 其他任何事件 → 返回 `Err(InvalidTransition)`（操作被拒绝，且状态已是 `Closed`）。
- 租约到期后**任何操作拒绝**，包括续期（`AuthorizationRenewed` 在过期后同样
  被上述检查拦截，不会把已死会话救回来）。
- `Created` 状态尚未签发租约（`lease_deadline = None`），不受过期检查影响；
  首次 `AuthorizationApproved` 签发租约（`now + 30 秒`）。

## 6. 重放防护语义

输入提交接口：`accept_input(generation, nonce, seq) -> Result<(), InputRejection>`。
按以下顺序检查，任一步失败即拒绝，且**失败的输入不产生任何副作用**
（不更新 `last_seq`、不记录 nonce、不进入待确认队列）：

1. 状态必须是 `InputReady`，否则 `NotInputReady`——覆盖“断线后旧事件拒绝”
   （`TransportLost` / `Recovering` / `Closed` 等状态下的提交一律拒绝）。
2. 租约未过期，否则强制 `Closed` 并返回 `LeaseExpired`。
3. `generation` 必须等于当前代次，否则 `GenerationMismatch`（旧代次凭据失效）。
4. `nonce` 不在当前代次的窗口内，否则计数 +1 并返回 `NonceReplay`。
5. `seq > last_seq`，否则计数 +1 并返回 `StaleSequence`。

成功时：记录 `(nonce, now_ms)`、更新 `last_seq = seq`。

补充规则：

- nonce 窗口在 `accept_input` 时惰性剪枝：保留 `now_ms - seen_at_ms <= 300_000`
  的条目（即**至少保留 5 分钟**）。剪枝后 nonce 不再可查时，序号检查是第二道防线：
  旧重放的 `seq` 必然 `<= last_seq`，仍被拒绝。
- `NonceReplayDetected` / `SequenceViolation` 事件是检测记录接口（供外部检测器
  或测试调用），与 `accept_input` 内部的计数是同一计数器；两者都不改变状态。
- 序号从 1 开始递增（`last_seq` 初始为 0，首条合法输入 `seq = 1`）；
  `seq = 0` 恒为旧序号，拒绝。

## 7. 连接终止语义

| 终止方式 | 事件 | 目标状态 | 是否可恢复 |
|---|---|---|---|
| 用户主动结束 | `ClosedByUser` | `Closed` | 否（终态） |
| 授权撤销 | `AuthorizationRevoked` | `Closed` | 否（终态；撤权后禁止新建连接与续期，旧授权到期不得继续操作） |
| 租约到期 | `LeaseExpired` / 过期检出 | `Closed` | 否（终态） |
| 网络意外断开 | `TransportLostDetected` | `TransportLost` | 是，但须重新鉴别＋新代次＋新握手 |
| 放弃恢复 | `RecoveryAborted` | `Closed` | 否（终态） |

- `Closed` 拒绝继续操作：除 `ClosedByUser` / `AuthorizationRevoked` 的幂等
  关闭外，所有事件（含 9 个新事件、`AuthorizationApproved`、`ConnectRequested`
  等）一律 `Err`。要求重新授权＝新建会话、重新走完整授权流程。
- 撤权终止后不可恢复：从 `Closed` 发 `ReauthenticationStarted` /
  `TransportLostDetected` / `AuthorizationRenewed` 等一律拒绝；不存在
  “撤权后恢复旧会话”的路径。
- 断开时必须释放旧会话的逻辑按键状态：进入 `TransportLost` 或 `Closed` 时
  `logical_keys_held` 强制置 `false`。模拟器/测试以此为准；真实按键注入由
  Sprint 02 的设备端实现。

## 8. 失败场景测试矩阵（Sprint 01）

测试位于 `crates/qfcore-protocol/src/lib.rs` 的 `tests` 模块；每类至少 1 个用例，
测试名须能看出测的是哪类：

| # | 类别 | 用例 | 预期 |
|---|---|---|---|
| 1 | 过期拒绝 | `lease_expired_input_is_rejected` | 时钟推进超过 30 秒租约后，`accept_input` 拒绝，状态变 `Closed` |
| 2 | 过期拒绝 | `lease_expired_transition_is_rejected_and_closes` | 时钟推进超过租约后，`apply(ConnectRequested)` 等事件拒绝，状态变 `Closed` |
| 3 | 重复 nonce | `duplicate_nonce_is_rejected` | 同一 nonce 第二次提交拒绝，`last_seq` 不变 |
| 4 | 旧序号 | `old_sequence_is_rejected` | `seq <= last_seq` 拒绝（含重复 seq 与 `seq = 0`） |
| 5 | 断线后旧事件拒绝 | `input_after_transport_lost_is_rejected` | 进入 `TransportLost` 后旧通道输入拒绝；`TransportLost` 下 `ConnectRequested` 也拒绝 |
| 6 | 撤权终止 | `revocation_is_terminal_and_not_recoverable` | `InputReady` 下撤权进 `Closed`；之后恢复/重连/续期事件一律拒绝 |
| 7 | 非法恢复 | `recovery_without_reauthentication_is_rejected` | `Recovering` 下直跳 `InputReady` 的事件拒绝；`TransportLost` 下跳过鉴别开始直接成功也拒绝 |
| 8 | 恢复后旧会话凭据失效 | `old_generation_credentials_rejected_after_recovery` | 新代次回到 `InputReady` 后，旧代次的输入拒绝；新代次输入正常 |
| 9 | 断开释放与不重放（支撑） | `transport_loss_releases_logical_keys_and_drops_unconfirmed` | 断开时逻辑按键释放、未确认输入丢弃且恢复后仍为 0 |
| 10 | 恢复成功路径（支撑） | `successful_recovery_uses_new_generation_and_reconnects` | 完整恢复链回到 `InputReady`，代次 +1，新租约签发 |
| 11 | 续期（支撑） | `renewal_extends_lease` | 活跃态续期延长租约；`TransportLost` 下续期拒绝 |

原有 5 个单测（`expected_sequence_reaches_input_ready`、
`cannot_skip_authorization`、`cannot_enable_input_before_first_frame`、
`revoke_is_terminal`、`closing_twice_is_idempotent`）**全部保持通过，不得删改
其预期**。

## 9. 非目标（Sprint 02 才做）

- 真实单调时钟接入与定时器（本模型用 `advance_clock` 推进的逻辑时钟）。
- 真实 nonce 验签、持久去重、跨进程/跨设备的重放防护。
- 真实网络断开检测、重连、进程重启后的恢复。
- 真实双向鉴别、凭据签发与撤权通知通道（见 ADR-002 裁决 5 的三份安全设计文档）。
- 真实按键注入与鼠标/文本输入执行（本模型只记录“应释放/应丢弃”的状态）。

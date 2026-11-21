# QFCore 会话状态机契约：超时、重放、连接终止与异常恢复

- 依据：GPT 裁决 QFCORE-ADR-002 之裁决 3（2026-11-20）。
- **QFCORE-ADR-009 修订（2026-11-21）**：本文件按 ADR-009 §二 F-01～F-06 与 §三、§八 U-14 完整版修订：恢复落点固定、失败终态分类、3 次重试与 1s/2s/4s 退避、六计时器统一定义、`frame_seq`／`input_seq` 拆分、nonce 300 秒精确边界、Closed 下 `SESSION_EXPIRED` 映射（含 `accept_input()` 检查顺序与 `apply()` 入口）。审查状态继续为 **OPEN**，未改 verdict；模型实现与测试证据由第二阶段提交（`e769bd0` 截止，见阶段二报告）。
- **QFCORE-ADR-013 修订（2026-11-22）**：本文件 §2 事件表、§4 恢复失败终态与 §8 按裁决修正——`ReauthenticationRejected` 仅可从 `Recovering` 发起，`TransportLost` 下出现该事件属非法转移、状态不变；`RECOVERY_DENIED` 拆分为临时失败与永久失败两类原因（见 §8.1）；新增 G-13-REAUTH-SOURCE 回归测试（§8 行 18–21）。审查状态仍为 **OPEN**，待 11 月 24 日针对性再审。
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

原有 7 事件不变，新增 10 事件，共 17 事件（QFCORE-ADR-010 §二 C：`ReauthenticationFailed` 仅临时失败，永久拒绝另立 `ReauthenticationRejected` 事件）：

| 事件 | 合法源状态 → 目标状态 | 说明 |
|---|---|---|
| `TransportLostDetected` | `Connecting` / `TransportReady` / `FirstFrame` / `InputReady` → `TransportLost` | 传输丢失信号。进入时释放逻辑按键、丢弃未确认输入 |
| `ReauthenticationStarted` | `TransportLost` → `Recovering` | 开始重新鉴别 |
| `ReauthenticationSucceeded` | `Recovering` → `Authorized` | 重新鉴别成功：**代次 +1**（初始代次为 1），签发新租约，清空 nonce 窗口与序号基线，回到连接流程。**须先重新验证设备身份、账号授权与新短期凭据**，三者全部通过后才进 `Authorized`；`Authorized` 不许直接输入，须重做 `ConnectRequested` 与新握手（F-02） |
| `ReauthenticationFailed` | `Recovering` → `TransportLost`（仅暂时失败） | 本次鉴别失败：暂时网络不可用／瞬时握手传输失败回 `TransportLost`，消耗一次恢复次数（F-03；QFCORE-ADR-010 §二 C 事件拆分） |
| `ReauthenticationRejected` | `Recovering` → `Closed`（永久拒绝；仅此一源状态） | 身份／授权永久拒绝：账号授权已撤销／设备已解绑／身份伪造／有效期过期／用户主动取消恢复，一律进 `Closed`（F-03；QFCORE-ADR-010 §二 C 新增事件，与 `ReauthenticationFailed` 不得混同）。**QFCORE-ADR-013：该事件仅可从 `Recovering` 发起；`TransportLost` 下出现该事件属非法转移（`Err(InvalidTransition)`），状态保持 `TransportLost`——该状态下并无进行中的重新鉴别可供拒绝；断线期间的撤权走已有的 `AuthorizationRevoked`（→ `Closed`）** |
| `AuthorizationRenewed` | `Authorized` / `Connecting` / `TransportReady` / `FirstFrame` / `InputReady` → 状态不变 | 续期：租约到期点延至 `now + 30 秒`。`Created` / `TransportLost` / `Recovering` / `Closed` 下拒绝。**续期由被控端 Agent 每 10 秒向协调服务申请**；新租约只有验签通过后才生效 |
| `LeaseExpired` | 任意非 `Closed` 状态 → `Closed` | 租约定时器到期（`now >= lease_deadline` 即过期）；**无论联网与否一律进 `Closed`**（F-01） |
| `NonceReplayDetected` | 任意非 `Closed` 状态 → 状态不变（累计 3 次关闭会话，见 §6） | 检测到重放：计数 +1；`Closed` 下拒绝 |
| `SequenceViolation` | 任意非 `Closed` 状态 → 状态不变（累计 3 次关闭会话，见 §6） | 检测到序号违规：计数 +1；`Closed` 下拒绝 |
| `RecoveryAborted` | `TransportLost` / `Recovering` → `Closed` | 放弃恢复，进入终态；第三次恢复尝试失败时立即触发（F-04） |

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
- **QFCORE-ADR-013：`TransportLost` 下的 `ReauthenticationRejected`
  一律拒绝**——返回 `Err(InvalidTransition)`，状态保持 `TransportLost`，
  不得关闭会话、不得消耗恢复次数；断线期间如需终止恢复，改用已有的
  `AuthorizationRevoked`（撤权）或 `RecoveryAborted`（放弃恢复），二者
  均从 `TransportLost` 进 `Closed`。

## 3. Session 新增字段

| 字段 | 类型 | 含义 |
|---|---|---|
| `generation` | `u64` | 会话代次。新建会话为 1；每次 `ReauthenticationSucceeded` +1。旧代次的凭据/输入一律拒绝 |
| `lease_deadline` | `Option<u64>` | 租约到期点，**单调时钟毫秒值**（自会话创建起计，见 §5）。`None` 表示尚未签发租约（`Created` / `Closed`） |
| `last_frame_seq` | `u64` | 最后接受的帧序号。新建/新代次时无已接受帧：新代次首帧须为 frame_seq=0，之后只接受 `frame_seq == last_frame_seq + 1` 的帧 |
| `last_input_seq` | `u64` | 最后接受的输入序号。新建/新代次为 0；只接受 `input_seq == last_input_seq + 1` 的输入（首条 1 允许）。**与 `last_frame_seq` 是两个独立变量，不得共用一个 `last_seq`**（ADR-009 §三；此前共用 `last_seq` 的写法已废止） |
| `recovery_attempts` | `u32` | 本次传输中断已消耗的恢复尝试次数（F-04：最多 3 次，延迟 1s/2s/4s；第三次失败立即 `RecoveryAborted → Closed`；不许同一故障反复重开三次计数） |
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
  InputReady`，不允许从 `Recovering` 直跳 `InputReady`，也不允许从 `Recovering`
  直跳 `Connecting`（固定落点 `TransportLost → Recovering → Authorized →
  Connecting → TransportReady → FirstFrame → InputReady`，F-02）。
- 新代次建立后：`last_frame_seq` 清空（新代次首帧须为 frame_seq=0，之后严格连续）、`last_input_seq` 重置为 0（新代次首条输入 input_seq=1），nonce 窗口清空，`lease_deadline` 重新签发
  （`now + 30 秒`，新租约须设备端接受有效租约后才生效），逻辑按键保持释放、未确认输入保持丢弃。
- 恢复次数与退避（F-04）：每次传输中断最多 3 次恢复尝试，延迟分别为 1 秒、2 秒、4 秒；第三次失败立即 `RecoveryAborted → Closed`；不允许同一故障反复重新开启三次计数；任意时刻租约到期、撤销或身份明确拒绝，直接停止重试；不自动重放旧鼠标点击、键盘输入或其他非幂等操作。
- 恢复失败终态（F-03；QFCORE-ADR-010 §二 C；QFCORE-ADR-013）：`ReauthenticationFailed`（暂时网络不可用／瞬时握手传输失败）→ 回 `TransportLost`（消耗一次恢复次数）；`ReauthenticationRejected`（账号授权已撤销／设备已解绑／身份伪造／有效期过期／用户拒绝许可）**仅从 `Recovering`** → `Closed` 立即终止、不再重试；`TransportLost` 下的 `ReauthenticationRejected` 属非法转移、状态不变；`RecoveryAborted`（用户主动取消恢复，或三次恢复尝试均失败）→ `Closed`；恢复过程中租约到期（`LeaseExpired`）→ `Closed`。`RECOVERY_DENIED` 的临时／永久拆分见 §8.1。
- 恢复后旧会话凭据失效：任何携带旧 `generation` 的输入提交一律拒绝
  （`InputRejection::GenerationMismatch`），与 nonce/序号是否新鲜无关。
- 会话标识（U-12，QFCORE-ADR-010 §四）：可恢复的传输中断沿用同一 `session_id`，`ReauthenticationSucceeded` 后 `generation +1`；会话进入 `Closed` 后原 ID 永久终止，重新授权须生成全新 128-bit 随机 `session_id`、`generation` 从 1 开始；进程重启不继承旧授权，账号／设备主体变化必须全新会话。有效会话身份至少绑定 (`session_id`, `generation`, `device_id`, `account_principal`)。生产 `session_id` 须由操作系统安全随机源生成；Rust 模型计数器只作测试。
- 断线恢复**不得自动重放**未经确认的鼠标点击、文本提交或危险操作：
  进入 `TransportLost` 时 `pending_unconfirmed` 被丢弃且只计入累计丢弃数，
  没有任何“恢复后重发”路径；用户/控制端如需重做，必须在新代次下重新提交
  （新 nonce、新序号、重新确认）。
- 放弃恢复（`RecoveryAborted`）→ `Closed`，终态。

## 5. 超时语义（QFCORE-ADR-009 §二 F-06 冻结值）

六个计时器统一定义（均以**本地单调时钟**执行，不得使用墙钟；**截止判断一律“当前时间 >= 截止时间”，达到边界即过期**）：

| 计时器 | 取值 | 开始计时 | 到期行为 |
|---|---|---|---|
| 设备注册挑战 | 60 秒 | 协调服务签发挑战时 | 拒绝挑战应答，须重新申请；已使用挑战不得复用 |
| 建连授权凭据 | 120 秒 | 协调服务签发凭据时 | 凭据失效，拒绝新握手；不得用过期凭据建立或恢复会话 |
| 建立连接 | 30 秒 | `ConnectRequested` 进入 `Connecting` 时 | 本次连接失败；初次连接终止当前会话，恢复阶段按 F-03/F-04 处理 |
| 首帧等待 | 15 秒 | 完成握手、进入 `TransportReady` 时 | 首帧未成功解码则建连失败；初次连接关闭，恢复阶段按重试规则处理 |
| 活跃会话租约 | 最长 30 秒 | 三方身份及业务握手完成、设备端验证并接受有效租约时 | 立即停止控制并进入 `Closed`；网络中断不得延长 |
| 会话空闲 | 120 秒 | 首次进入 `InputReady` 时，之后从最后一次有效用户操作重新计时 | 到期进入 `Closed`，释放控制资源；不得自动恢复旧会话 |

| 项目 | 取值 | 说明 |
|---|---|---|
| 租约续期节奏 | 每 10 秒尝试续期 | `LEASE_RENEW_INTERVAL_MS = 10_000`；**续期由被控端 Agent 向协调服务申请**，服务端重查设备身份、授权与撤销状态；控制端不能自行签发或延长；新租约只有验签通过后才生效 |
| 在线撤权传播 | 正常网络下 P99 ≤ 10 秒 | `REVOCATION_P99_MS = 10_000`；设计目标，真实网络指标由 Sprint 02 实测 |
| 撤权通知丢失时的最迟停止 | 剩余租约 30 秒内自动停止 | 靠本地单调时钟的租约到期强制执行；网络断开**不能暂停计时** |
| nonce 保留 | 至少 300 秒 | `NONCE_RETENTION_MS = 300_000`；**恰好 300 秒时仍不得复用，只有年龄 > 300 秒才可清理**；旧代次消息无论 nonce 是否已清理都必须拒绝 |

计时器相互关系：各计时器独立运行，连接超时与首帧超时不可互相重置；租约一旦生效，其本地单调时钟不会因为断网、重试或画面暂停而停止；多个截止条件同时成立时，优先执行撤销、租约到期和显式终止等安全关闭条件；续签（每 10 秒）不延长 120 秒空闲期限；120 秒空闲限制只属于 QFCore v1 会话。

**“有效用户操作”定义**：必须是经过鉴别授权、实际接受的人工交互或明确授权的业务操作。心跳、视频帧、自动续签、后台轮询、任务状态查询都不刷新空闲计时。只看屏幕的用户可通过明确的“保持会话”交互续活，但自动播放画面不能无限续活。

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

输入提交接口：`accept_input(generation, nonce, input_seq) -> Result<(), InputRejection>`。

**`InputRejection` 枚举完整七项**（QFCORE-ADR-009 §八 U-14 完整版，见取回补正；此前契约未列出完整枚举）：`SessionExpired`、`NotInputReady`、`LeaseExpired`、`GenerationMismatch`、`NonceReplay`、`SequenceViolation`、`PolicyDenied`。

**前置检查顺序固定**（ADR-009 取回补正完整版）：

1. 先判 Closed → `SessionExpired`（会话已终结，任何操作一律此码；不得伪装成“暂时还不能输入”）。
2. 再判租约过期 → 进入 Closed → `LeaseExpired`（到期瞬间的错误码；到期之后的操作改用 `SessionExpired`）。
3. 再判非 `InputReady` → `NotInputReady`（覆盖“断线后旧事件拒绝”：`TransportLost` / `Recovering` / `Closed` 等状态下的提交一律拒绝；但 Closed 已在第 1 步拦截，不会落到此处）。

随后按以下顺序检查，任一步失败即拒绝，且**失败的输入不产生任何副作用**
（不更新已接受序号、不记录 nonce、不进入待确认队列）：

4. `generation` 必须等于当前代次，否则 `GenerationMismatch`（旧代次凭据失效）。
5. `nonce` 不在当前代次的窗口内，否则计数 +1 并返回 `NonceReplay`。
6. `input_seq == last_input_seq + 1`，否则计数 +1 并返回 `SequenceViolation`（严格连续：首条 1 允许；1 → 2 允许；1 → 5、2 → 2、2 → 1 均拒绝；新代次从 1 重开；溢出不得回绕，须终止相关通道重建连）。序号违规时不得执行输入，不得更新已接受序号，也不得将非法 nonce 当作成功输入的记录；真正的网络实现必须终止违规控制通道，禁止静默跳过缺失事件继续执行。

帧级序号另行校验：`frame_seq` 新代次首帧须为 0，之后 `incoming_frame_seq == last_frame_seq + 1`；跳号／旧序号拒绝 `SEQUENCE_VIOLATION`。

成功时：记录 `(nonce, now_ms)`、更新 `last_input_seq = input_seq`。

**`apply()` 事件入口**：也要有可明确映射为 `SESSION_EXPIRED` 的错误结果，不能只修 `accept_input()` 而留下另一条通道语义不一致（ADR-009 §八 U-14）。`Closed` 下 `apply()` 返回的错误须能明确映射为 `SESSION_EXPIRED`，不得只返回无错误码的 `InvalidTransition`。

补充规则：

- nonce 窗口在 `accept_input` 时惰性剪枝：保留 `now_ms - seen_at_ms <= 300_000`
  的条目（即**至少保留 300 秒；恰好 300 秒时仍不得复用，只有年龄 > 300 秒才可清理**）。剪枝后 nonce 不再可查时，序号检查是第二道防线：
  旧重放的 `input_seq` 必然 `<= last_input_seq`，仍被拒绝。
- `NonceReplayDetected` / `SequenceViolation` 事件是检测记录接口（供外部检测器
  或测试调用），与 `accept_input` 内部的计数是同一计数器；**同一会话内累计 3 次重复 nonce 或累计 3 次序号违规，关闭会话**（PROTOCOL-v1 §9 要求）。**实现状态（2026-11-21 第二阶段模型线已落地）**：Rust 模型已实现关闭逻辑（`note_replay`／`note_sequence_violation`，累计 3 次即进 `Closed`），见 `lib.rs` 测试 `three_nonce_replays_close_session`、`three_sequence_violations_close_session`、`three_replay_detection_events_close_session`、`three_sequence_violation_events_close_session`；长度不符／畸形帧按 PROTOCOL-v1 §2.2 立即关闭会话（比累计 3 次更严格），见 `frame_too_large_closes_session`、`malformed_frame_closes_session`。本文档写的是契约要求，模型实现已对齐；审查 verdict 仍为 OPEN，待 11 月 24 日正式复核。
- 能力校验：`accept_input` 与文件／剪贴板操作必须实际调用统一 `authorize_action` 校验（PROTOCOL-v1 §5.2）；缺少能力或凭据错误携带 `automation.execute`（v1 禁止）时返回 `PolicyDenied`。该校验已由第二阶段模型线实现（M-04/G-01，`lib.rs` 测试 `missing_capability_is_policy_denied`、`forbidden_automation_execute_is_policy_denied` 等）。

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
  等）一律 `Err`。要求重新授权＝新建会话、重新走完整授权流程。**`Closed` 下的任何操作（`accept_input()` 与 `apply()` 事件入口）一律返回可明确映射为 `SESSION_EXPIRED` 的错误**（U-14 完整版：`accept_input()` 先判 Closed → `SessionExpired`；`apply()` 也要有可明确映射为 `SESSION_EXPIRED` 的错误结果；到期瞬间用 `LeaseExpired`，到期之后用 `SESSION_EXPIRED`）。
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
| 12 | 恢复次数与退避（F-04，第二阶段已实现） | `recovery_three_attempts_then_closed` | 每次传输中断最多 3 次恢复尝试，延迟 1s/2s/4s；第三次失败立即 `RecoveryAborted → Closed`；同一故障不重开三次计数 |
| 13 | 恢复失败分类（F-03，第二阶段已实现；QFCORE-ADR-013 修正） | `recovery_failure_destinations` | 暂时网络失败回 `TransportLost`（耗一次）；`Recovering` 下永久拒绝、恢复中租约到期一律进 `Closed`；`TransportLost` 下永久拒绝属非法转移、状态不变（见行 19）；断线期间撤权走 `AuthorizationRevoked` 进 `Closed` |
| 18 | 永久拒绝仅自 Recovering（ADR-013，G-13） | `g13_reauth_source_permanent_rejection_from_recovering_closes_and_never_retries` | `Recovering` 下永久拒绝进 `Closed`，不消耗恢复次数，之后恢复／续期事件一律拒绝，不再重试 |
| 19 | 断线态拒绝属非法转移（ADR-013，G-13） | `g13_reauth_source_rejected_from_transport_lost_is_invalid_transition` | `TransportLost` 下 `ReauthenticationRejected` 返回 `Err(InvalidTransition)`（映射 `INVALID_TRANSITION`），状态保持 `TransportLost`，之后仍可正常恢复 |
| 20 | 暂时失败耗一次尝试（ADR-013，G-13） | `g13_reauth_source_transient_failure_from_recovering_consumes_one_attempt` | `Recovering` 下暂时失败回 `TransportLost`，恰好消耗一次尝试，代次不变，可继续重试 |
| 21 | 断线态撤权直达 Closed（ADR-013，G-13） | `g13_reauth_source_revocation_from_transport_lost_closes_session` | `TransportLost` 下 `AuthorizationRevoked` 进 `Closed`，之后恢复事件一律拒绝；`TransportLost` 下 `RecoveryAborted` 同样进 `Closed`（见 `g10_recovery_aborted_closes_from_loss_states_only`） |
| 14 | Closed 错误码（U-14，第二阶段已实现） | `closed_input_returns_session_expired` | Closed 下 `accept_input` 返回 `SessionExpired`（先判 Closed）；`apply()` 事件入口错误可明确映射为 `SESSION_EXPIRED`；租约到期瞬间 `LeaseExpired`、之后 `SESSION_EXPIRED` |
| 15 | 序号严格连续（U-13，第二阶段已实现） | `input_sequence_gap_is_rejected` | `input_seq == last_input_seq + 1`：1 → 5、2 → 2、2 → 1 均拒绝；新代次从 1 重开；`frame_seq` 首帧 0、之后严格连续 |
| 16 | 计时器边界（F-06，第二阶段已实现） | `timer_boundaries` | 截止判断“当前时间 >= 截止时间”：连接 30s、首帧 15s、空闲 120s、凭据 120s、挑战 60s、nonce 保留恰好 300s 仍不得复用 |
| 17 | 断线期间撤权组合（G-07，第二阶段已实现） | `revocation_during_transport_lost_blocks_recovery` | InputReady → 断线 → 断线期间撤权 → 恢复续期／重建均拒绝；剩余租约 30 秒内自动停止 |

原有 5 个单测（`expected_sequence_reaches_input_ready`、
`cannot_skip_authorization`、`cannot_enable_input_before_first_frame`、
`revoke_is_terminal`、`closing_twice_is_idempotent`）**全部保持通过，不得删改
其预期**。

### 8.1 RECOVERY_DENIED 拆分（QFCORE-ADR-013）

`RECOVERY_DENIED`（PROTOCOL-v1 §8，不可重试）不得再笼统表示一切恢复失败，
必须按失败性质拆分为两个原因字段，二者互斥、不得混同：

| 字段 | 含义 | 后果 |
|---|---|---|
| `temporary_rejection_reason`（临时失败） | 暂时网络不可用／瞬时握手传输失败，即 `ReauthenticationFailed` | 可重试：回 `TransportLost`，消耗一次恢复尝试（F-04，最多 3 次，延迟 1s/2s/4s）；第三次失败立即 `RecoveryAborted → Closed` |
| `permanent_rejection_reason`（永久失败） | 身份／授权永久拒绝，即 `ReauthenticationRejected`：账号授权已撤销／设备已解绑／身份伪造／有效期过期／用户主动取消恢复 | 立即关闭会话：仅从 `Recovering` 进 `Closed`，**不再重试**；`TransportLost` 下出现永久拒绝不是关闭理由，而是非法转移（状态不变，见 §2.1） |

配套规则：

- 撤权用已有的 `AuthorizationRevoked`，从任意状态立即进 `Closed`（断线期间亦然）；不得凭空捏造一次 `ReauthenticationRejected` 来代替撤权。
- 恢复失败（尝试耗尽或主动放弃）用已有的 `RecoveryAborted`，从 `TransportLost` / `Recovering` 进 `Closed`。
- 永久拒绝与暂时失败是两个不同事件（`ReauthenticationRejected` vs `ReauthenticationFailed`），不得合在同一条恢复路径里：永久拒绝不消耗恢复次数、不进入退避等待、不允许重开恢复循环。
- 转移表（裁决 §三.1，全量六行）：`Recovering` + `ReauthenticationRejected`（永久拒绝）→ `Closed`；`TransportLost` + `ReauthenticationRejected` → `InvalidTransition`，保持 `TransportLost`；`TransportLost` + `AuthorizationRevoked` → `Closed`；`TransportLost` + `RecoveryAborted` → `Closed`；`Recovering` + `ReauthenticationFailed`（暂时失败）→ `TransportLost`，消耗一次尝试；`Recovering` + `ReauthenticationRejected`（永久拒绝）→ `Closed`，不再重试。

## 9. 非目标（Sprint 02 才做）

- 真实单调时钟接入与定时器（本模型用 `advance_clock` 推进的逻辑时钟）。
- 真实 nonce 验签、持久去重、跨进程/跨设备的重放防护。
- 真实网络断开检测、重连、进程重启后的恢复。
- 真实双向鉴别、凭据签发与撤权通知通道（见 ADR-002 裁决 5 的三份安全设计文档）。
- 真实按键注入与鼠标/文本输入执行（本模型只记录“应释放/应丢弃”的状态）。

## 10. 覆盖认定（QFCORE-ADR-010 §六）

### M-01～M-12 十二用例矩阵

| 用例 | 裁决后的模型覆盖 | 真实网络 |
|---|---|---|
| M-01 版本不兼容 | MODEL-COVERED（仅纯函数） | 未验证 |
| M-02 超长消息 | PARTIAL | 未验证 |
| M-03 凭据过期与复用 | MODEL-COVERED | 未验证 |
| M-04 缺少能力授权 | MODEL-COVERED | 未验证 |
| M-05 非 InputReady 输入 | MODEL-COVERED | 未验证 |
| M-06 重复 nonce | MODEL-COVERED | 未验证 |
| M-07 序号跳号 | MODEL-COVERED | 未验证 |
| M-08 传输中断 | MODEL-COVERED | 未验证 |
| M-09 旧代次恢复 | MODEL-COVERED | 未验证 |
| M-10 租约到期 | MODEL-COVERED | 未验证 |
| M-11 授权撤销 | MODEL-COVERED | 未验证 |
| M-12 Closed 后控制帧 | MODEL-COVERED | 未验证 |

合计：11/12 模型覆盖（含 M-01 纯函数），1/12 部分覆盖（M-02），0/12 真实网络验证。M-02 不改判 MODEL-COVERED：虽然新增了长度校验模块和 Session 接口，但真正接收网络字节流的解析器仍不存在，无法证明系统确实先检查长度，再进行可能导致大额分配的操作。M-01 继续注明纯函数覆盖。本次还发现 0.1 版本字段存在性矛盾，已补专项用例 G-09。

### G-01～G-12

G-01～G-08 八项原定模型补测全部完成，可认定 MODEL-GATE-PASS。这不等于其对应的真实设备、真实签发或真实网络测试已通过。新增四项针对本次发现问题的直接回归检查：

| 新编号 | 测试任务 | 期限 |
|---|---|---|
| G-09 | proto3 实验版本 0 合法、版本字段缺失拒绝 | 11/23 |
| G-10 | 临时恢复失败、永久拒绝与规范转移表一致 | 11/23 |
| G-11 | 可靠控制通道位移事件严格连续；预编号合并不产生跳号 | 11/24 |
| G-12 | session_id 恢复保持、Closed 后换新、旧代次拒绝 | 11/24 |

### AUTH-REV T-01～T-17

按更新版矩阵继续认定：模型已覆盖 12 项、模型部分 5 项、只有设计文字没有任何模型支撑 0 项、真实网络验证 0/17（见 `docs/AUTH-REVOCATION-TEST-PLAN.md`“实际证据总览”）。其中 T-04 共享用户解绑／轮换、T-11 设备解绑组合、T-13 伪造续签、T-14 撤销后进程重启等未测分支，仍不得宣称完成。

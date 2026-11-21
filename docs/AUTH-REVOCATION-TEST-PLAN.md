# 设备授权与撤销测试计划

- **状态：APPROVED (DESIGN)**（QFCORE-ADR-013 v2 §二（11），2026-11-22；设计已关闭，11/23 补 T-18 计划，11/26 检查，G2 持续验收）
- **QFCORE-ADR-009 修订（2026-11-21）**：本文件按 ADR-009 §一（对象 11）与 §六补 T-15～T-17、撤销类型覆盖、T-11/T-14 组合测试；逐项区分设计／模型／真实网络证据；“14 用例 Sprint 01 模拟执行”按实际测试证据逐项改写。审查状态继续为 **OPEN**，未改 verdict。
- **QFCORE-ADR-013 修订（2026-11-22，完整核验版 v2 为准）**：本文件裁决 **APPROVED (DESIGN)**（v2 §二（11）：T-01～T-17 的 12 项模型覆盖、5 项部分覆盖、真实网络 0/17 分类成立；Q-3 紧急撤销补专项测试计划，不影响已审范围）。本次修订新增 §九 AUTH-REV-T-18 紧急撤销测试计划（DESIGN／NOT_IMPLEMENTED）；T-01～T-17 统计 12/5/0 不变，合并统计另写“18 项，其中新增 T-18 未执行”。
- **初始设计取值是 Sprint 01 设计和测试基线，不是已验证的生产参数。** 本计划只覆盖设计与模拟测试；真实密码学实现与真实网络测试在 Sprint 02。
- **裁决来源**：QFCORE-ADR-002 裁决 5 与裁决 6（Day 8 产物：设备授权与撤销测试计划）、裁决 3（超时、重放、恢复的模型测试要求）。
- **关联文档**：`docs/SESSION-AUTHORIZATION-v1.md`（取值表与撤销语义）、`docs/DEVICE-REGISTRATION-AUTH-v1.md`（注册与三方验证）、`docs/adr/004-key-lifecycle.md`（密钥撤销）、`docs/TRUST-MODEL.md`（权限矩阵）、`docs/PROTOCOL-v1.md`（状态机与错误域）。
- **Owner**：Muse／测试负责人。

## 测试分层说明

- **Sprint 01 模拟负面测试**：在 Rust 会话状态机模型与模拟器上执行，不依赖真实网络、真实密码学实现与真实设备。覆盖状态流转、过期拒绝、重放拒绝、撤销终止等逻辑语义；模拟器测试通过不等于安全通信已完成。
- **Sprint 02 真实网络测试**：在真实设备身份验证、可信凭据签发、密码学验证、授权吊销与安全信令实现后执行，覆盖真实网络下的签发、验签、撤销传播时延（P99 ≤ 10 秒）、弱网与断线恢复。
- 每个用例标注所属分层与**实际证据状态**；Sprint 01 只执行标注为“模拟”的用例，标注为“真实网络”的用例留给 Sprint 02，不得提前声称通过。
- **证据状态定义**：`设计文字`＝只有计划文字，无模型测试；`模型已覆盖`＝Rust 内存模型中有测试真实执行并通过（以实跑结果为准）；`模型部分`＝有部分测试，但存在未测分支或与规范不一致处；`真实网络未验证`＝真实网络／真实密码学／真实定时器层面未实现，12 用例矩阵 M-01～M-12 全部如此，留待 Sprint 02。

## 实际证据总览（按 2026-11-21 实测改写，不得把计划当成已执行）

| 用例 | 证据状态 | 依据 |
|---|---|---|
| T-01 | 模型部分 | lib `expected_sequence_reaches_input_ready` 与 sim 演示；正向建连的真实握手无模型测试（S-01） |
| T-02 | 模型已覆盖 | `renewal_extends_lease`、`lease_renewal_due_at_10_seconds_not_before` |
| T-03 | 模型已覆盖 | G-01：`view_only_authorization_denies_input_and_file_write`、`file_write_requires_file_write_capability`、`automation_execute_is_denied_even_with_full_authorization`、`input_without_attached_authorization_is_policy_denied`；原场景（仅含 `view.desktop` 与 `input.pointer` 的凭据，尝试 `file.write`／`automation.execute` → POLICY_DENIED，会话不受影响）已直接测试；真实两层校验（服务端＋设备端）仍留待 Sprint 02 |
| T-04 | 模型部分 | 键盘输入越权已由 G-01 视野受限测试覆盖（无能力输入 → PolicyDenied）；但解绑与密钥轮换在 Session 模型中无对应操作，无法在模型层测试，仍为设计文字；Q-2（共享细粒度授权例外）待 11/24 裁定 |
| T-05 | 模型已覆盖 | G-06：`consumed_credential_cannot_be_reused_after_restart`、`failed_presentation_still_burns_the_credential`；旧缺口（凭据作为对象的单次使用无测试）已消除；真实协调服务侧拒绝仍留待 Sprint 02 |
| T-06 | 模型已覆盖 | `old_generation_credentials_rejected_after_recovery`、`old_sequence_is_rejected`、`input_sequence_gap_is_rejected`；U-13 差异已消除 |
| T-07 | 模型已覆盖 | G-06：`credential_expires_at_exactly_its_deadline`、`connect_credential_120_second_boundary`；`CredentialError::Expired → SESSION_EXPIRED`；旧缺口（错误码 SESSION_EXPIRED 无模型凭据对象可返回）已消除 |
| T-08 | 模型已覆盖 | G-06：`registration_challenge_sixty_second_boundary`（A 支过期）、`consumed_credential_cannot_be_reused_after_restart` 与 `failed_presentation_still_burns_the_credential`（B 支重复使用）；两支均有模型测试 |
| T-09 | 模型已覆盖 | `lease_expires_at_exactly_30_seconds`、`lease_valid_before_30_seconds`、`lease_clock_is_monotonic_disconnect_does_not_pause_it`、`renewal_extends_lease`；G-03 `lease_expiry_moment_vs_after`（到期瞬间 LeaseExpired，到期之后 SESSION_EXPIRED）；错误码差异已消除 |
| T-10 | 模型已覆盖 | `input_after_transport_lost_is_rejected`、`transport_loss_releases_logical_keys_and_drops_unconfirmed` |
| T-11 | 模型部分 | G-07：`revocation_during_transport_lost_blocks_recovery` 覆盖组合分支 A（恢复时续期被拒）与 B（恢复时重建被拒）；分支 D（恢复中租约到期进 Closed）与 E（恢复中授权被撤销进 Closed）由 F-03 测试 `recovery_failure_destinations` 覆盖；分支 C（断线期间设备解绑后恢复被拒）无模型操作——Session 模型中无解绑操作，仍为设计文字 |
| T-12 | 模型已覆盖 | `revocation_is_terminal_and_not_recoverable` 已含撤销后 `AuthorizationRenewed` 拒绝 |
| T-13 | 模型部分 | 重放分支由 M-06 机制覆盖；伪造分支：签名层已有篡改测试（`field_mutations_fail_verification`、`tampered_payload_or_structure_fails_verification`），但续期请求层面的伪造签名测试不存在（模型内无带签名的续期请求对象），仍为未测分支 |
| T-14 | 模型部分 | G-08：`process_restart_new_session_inherits_nothing` 覆盖组合分支 A（重启后旧租约续期被拒）与 B（重启后旧凭据重建被拒）；分支 D（新会话代次从 1 开始，旧代次输入被拒）由 `input_sequence_restarts_at_one_in_new_generation` 与 `recovery_new_generation_sequence_restarts_at_zero` 覆盖；分支 C（重启前已撤销的授权在重启后仍被拒）无单一直接组合测试，仅由“撤销终态＋新会话不继承”两条性质间接保证 |
| T-15 | 模型已覆盖 | G-04：`input_in_transport_ready_and_first_frame_is_rejected`（TransportReady／FirstFrame 直接测试）；TransportLost 由 `input_after_transport_lost_is_rejected` 覆盖，Closed 由 G-03 测试覆盖；Connecting／Created／Recovering 三态无逐态测试，依赖同一条统一状态首检（非 InputReady 即拒绝） |
| T-16 | 模型已覆盖 | G-03：`closed_input_returns_session_expired`、`invalid_transition_error_code_only_session_expired_when_closed`、`lease_expiry_moment_vs_after`；`apply()` 入口映射同步测试；完整七项枚举与检查顺序以取回补正完整版为准 |
| T-17 | 模型已覆盖 | F-04：`recovery_three_attempts_then_closed`（第三次失败立即 `RecoveryAborted → Closed`）、`new_interruption_resets_recovery_count`、`recovery_failure_destinations`、`connect_timeout_during_recovery_is_a_transient_failure`；1s/2s/4s 退避值为模型常量 `RECOVERY_BACKOFF_MS [1000, 2000, 4000]`，由恢复逻辑消费，非墙钟实测；永久拒绝分支直接进 Closed，不消耗重试次数 |
| T-18 | 设计文字（DESIGN／NOT_IMPLEMENTED） | 新增紧急撤销专项测试计划（QFCORE-ADR-013 v2 §四 Q-3），尚未执行；见 §九 |

**合计**：17 用例中模型已覆盖 12 项（T-02、T-03、T-05、T-06、T-07、T-08、T-09、T-10、T-12、T-15、T-16、T-17）、模型部分 5 项（T-01、T-04、T-11、T-13、T-14）、设计文字 0 项。真实网络层 17 项全部未验证，留待 Sprint 02。原 5 项已覆盖／5 项部分／7 项设计文字为第一阶段（仅文档）收口时的旧数，已由第二阶段补测后逐项重对取代（见 `hidden_files/review-test-matrix-20261124-updated.md` §五）。**合并统计：18 项，其中新增 T-18（DESIGN／NOT_IMPLEMENTED）未执行；T-01～T-17 的 12/5/0 认定不变，不得因为新增用例就把旧统计悄悄改变。**

**QFCORE-ADR-010 §六确认（2026-11-21）**：上述 12/5/0 认定继续有效，真实网络 0/17。其中 T-04 共享用户解绑／轮换、T-11 设备解绑组合、T-13 伪造续签、T-14 撤销后进程重启等未测分支，仍不得宣称完成。

## 一、正常路径

### AUTH-REV-T-01：完整建连与授权会话建立

- **分层**：Sprint 01 模拟；Sprint 02 真实网络复测。
- **前置条件**：设备已注册并绑定所有者；协调服务模拟器可用；会话状态机处于初始态。
- **操作步骤**：1）控制端提交账号鉴别；2）协调服务签发建连授权凭据；3）被控端校验凭据并用设备私钥签名应答建连挑战；4）协调服务确认三方身份一致；5）签发首个 30 秒租约，会话进入 InputReady。
- **预期结果**：每步校验均通过；会话到达 InputReady；审计记录含签发方、设备指纹、能力范围与会话代次；无任何步骤被跳过。

### AUTH-REV-T-02：租约正常续期

- **分层**：Sprint 01 模拟；Sprint 02 真实网络复测。
- **前置条件**：会话处于 InputReady，持有有效租约；模拟时钟推进至租约剩余约 20 秒。
- **操作步骤**：1）控制端／Agent 在第 10 秒節點发起续期请求（附当前租约标识与新 nonce）；2）协调服务校验身份、授权状态与撤销列表；3）签发新租约。
- **预期结果**：续期成功，新租约有效期重新起算为 30 秒；旧租约标识失效；会话不中断；续期请求与响应均记入审计。

## 二、越权

### AUTH-REV-T-03：凭据能力范围外操作被拒绝

- **分层**：Sprint 01 模拟；Sprint 02 真实网络复测。
- **前置条件**：会话授权凭据仅含 `view.desktop` 与 `input.pointer`，不含 `file.write` 与 `automation.execute`。
- **操作步骤**：1）控制端尝试发起文件写操作；2）控制端尝试发起自动化执行操作；3）观察服务端与设备端两层校验结果。
- **预期结果**：两次操作均被拒绝，错误码为 POLICY_DENIED；会话本身不受影响（仍可执行已授权能力）；拒绝事件记入审计。

### AUTH-REV-T-04：被共享人越权操作被拒绝

- **分层**：Sprint 01 模拟；Sprint 02 真实网络复测。
- **证据状态**：模型部分（见“实际证据总览”）。
- **共享权限（QFCORE-ADR-010 §三 Q-2）**：被共享人默认只可获得 `view.desktop`；`input.pointer`／`input.keyboard`、`clipboard.read`、`file.read` 须所有者逐项显式授予；`clipboard.write`、`file.write`、`automation.execute`、设备解绑、密钥轮换、SYSTEM／UAC 操作一律禁止授予。持续共享授权最长 7 天；每次实际会话仍需独立的短期凭据和最长 30 秒租约；撤销立即生效。全文见 `docs/TRUST-MODEL.md`“共享权限（Q-2）”一节。
- **前置条件**：被共享人账号仅被授予 `view.desktop`；设备所有权仍属所有者。
- **操作步骤**：1）被共享人尝试键盘输入；2）被共享人尝试解绑设备；3）被共享人尝试发起密钥轮换。
- **预期结果**：三项操作全部被拒绝；解绑与轮换请求不得到达执行层；拒绝原因与权限矩阵（`TRUST-MODEL.md`）一致。

## 三、重放

### AUTH-REV-T-05：重复提交建连授权凭据被拒绝

- **分层**：Sprint 01 模拟；Sprint 02 真实网络复测。
- **前置条件**：建连授权凭据已使用一次，会话已建立；nonce 记录保留中。
- **操作步骤**：1）再次提交同一建连授权凭据（含同一 nonce）请求新建连接；2）观察协调服务与被控端的处理。
- **预期结果**：重复提交被拒绝（单次使用原则）；原会话不受影响；重放尝试记入审计；重复提交达到阈值时触发告警（阈值待审查确定）。

### AUTH-REV-T-06：旧会话代次的 nonce 与旧序号被拒绝

- **分层**：Sprint 01 模拟；Sprint 02 真实网络复测。
- **前置条件**：会话已因断线进入 Recovering 并以新会话代次重新建连；旧代次的 nonce 记录仍在 5 分钟保留期内。
- **操作步骤**：1）重放旧代次的一条输入事件（含旧 nonce 与旧序号）；2）重放旧代次的一条续期请求；3）观察拒绝结果。
- **预期结果**：两条重放均被拒绝；新代次会话不受影响；旧代次输入事件不得被执行（尤其鼠标点击、文本提交类操作不得自动重放）。

## 四、过期

### AUTH-REV-T-07：建连授权凭据过期被拒绝

- **分层**：Sprint 01 模拟；Sprint 02 真实网络复测。
- **前置条件**：建连授权凭据已签发，模拟时钟推进超过 120 秒，凭据未使用。
- **操作步骤**：1）控制端持已过期凭据请求建连；2）观察协调服务与被控端的处理。
- **预期结果**：建连被拒绝，错误码为 SESSION_EXPIRED；过期凭据不得用于续期或重建会话；须重新走三方身份验证签发新凭据。

### AUTH-REV-T-08：注册挑战过期与重复使用被拒绝

- **分层**：Sprint 01 模拟；Sprint 02 真实网络复测。
- **前置条件**：注册挑战已签发；用例分两支：A 支模拟时钟推进超过 60 秒；B 支挑战已被使用一次。
- **操作步骤**：A）持过期挑战提交注册应答；B）持已使用过的挑战再次提交注册应答。
- **预期结果**：两支均被拒绝；拒绝后须重新申请新挑战；连续失败达到阈值后触发临时限流（阈值待审查确定）。

### AUTH-REV-T-09：租约到期强制停止

- **分层**：Sprint 01 模拟；Sprint 02 真实网络复测。
- **前置条件**：会话处于 InputReady；模拟续期全部失败（协调服务不可达或拒绝续期）。
- **操作步骤**：1）模拟时钟推进至租约到期；2）控制端在租约到期后继续发送输入事件；3）观察 Agent 行为。
- **预期结果**：租约到期瞬间 Agent 用本地单调时钟停止控制输入，错误码为 SESSION_EXPIRED；到期后的输入事件全部被拒绝；已按下的逻辑按键状态被释放；会话进入 Closed，须重新授权才能恢复。

## 五、断线

### AUTH-REV-T-10：断线后旧通道输入被拒绝

- **分层**：Sprint 01 模拟；Sprint 02 真实网络复测。
- **前置条件**：会话处于 InputReady；模拟传输丢失，会话进入 TransportLost。
- **操作步骤**：1）传输丢失后控制端继续经旧通道发送输入事件；2）观察 Agent 是否执行；3）网络恢复后不经重新鉴别直接重发旧事件。
- **预期结果**：旧通道输入全部被拒绝；恢复后旧事件不得自动重放；恢复须经新握手、新会话代次重新鉴别与授权后才能继续操作。

### AUTH-REV-T-11：断线期间撤权，恢复后不得继续操作

- **分层**：Sprint 01 模拟；Sprint 02 真实网络复测。
- **证据状态**：模型部分。G-07 测试 `revocation_during_transport_lost_blocks_recovery` 覆盖组合分支 A（恢复时续期被拒）与 B（恢复时重建被拒）；分支 D（恢复中租约到期进 Closed）与 E（恢复中授权被撤销进 Closed）由 F-03 测试 `recovery_failure_destinations` 覆盖；分支 C（断线期间设备解绑后恢复被拒）无模型操作——Session 模型中无解绑操作，仍为设计文字。
- **前置条件**：会话处于 InputReady；模拟网络断开；断开期间协调服务撤销该会话授权。
- **操作步骤**：1）断开期间保持 Agent 断线；2）网络恢复后 Agent 尝试续期旧租约；3）Agent 尝试用旧凭据重建连接。
- **预期结果**：续期与重建均被拒绝；Agent 在剩余租约 30 秒内自动停止（租约到期兜底）；恢复须重新走完整三方身份验证与新授权签发，且因授权已撤销而被拒绝。
- **组合分支（第二阶段补测）**：A）断线期间撤权后恢复时续期被拒；B）断线期间撤权后恢复时重建被拒；C）断线期间设备解绑后恢复被拒（进 `Closed`）；D）恢复过程中租约到期进 `Closed`（F-01/F-03）；E）恢复过程中授权被撤销进 `Closed`。各分支均须验证：恢复不回 `TransportLost` 续命、不自动重放旧输入、不继承旧代次授权。

## 六、错误续期

### AUTH-REV-T-12：撤销后续期请求被拒绝

- **分层**：Sprint 01 模拟；Sprint 02 真实网络复测。
- **前置条件**：会话处于 InputReady；协调服务已撤销该会话授权（模拟撤销生效）。
- **操作步骤**：1）在第 10 秒续期节点发起续期请求；2）观察协调服务响应；3）等待当前租约到期。
- **预期结果**：续期被拒绝；服务端自撤销时刻起拒绝所有续期与新授权签发；当前租约到期后会话停止，不得以“旧租约未过期”为由继续操作。

### AUTH-REV-T-13：伪造／重放续期请求被拒绝

- **分层**：Sprint 01 模拟；Sprint 02 真实网络复测。
- **前置条件**：会话处于 InputReady，持有有效租约；攻击者截获一条合法续期请求。
- **操作步骤**：1）重放截获的续期请求（同一 nonce）；2）提交 nonce 有效但签名无效的伪造续期请求；3）观察协调服务处理。
- **预期结果**：两条请求均被拒绝；合法会话不受影响；伪造与重放尝试记入审计；多次伪造达到阈值时触发会话终止与告警（阈值待审查确定）。

### AUTH-REV-T-14：本地进程重启后旧凭据失效

- **分层**：Sprint 01 模拟（状态机重启语义）；Sprint 02 真实网络复测。
- **证据状态**：模型部分。G-08 测试 `process_restart_new_session_inherits_nothing` 覆盖组合分支 A（重启后旧租约续期被拒）与 B（重启后旧凭据重建被拒）；分支 D（新会话代次从 1 开始，旧代次输入被拒）由 `input_sequence_restarts_at_one_in_new_generation` 与 `recovery_new_generation_sequence_restarts_at_zero` 覆盖；分支 C（重启前已撤销的授权在重启后仍被拒）无单一直接组合测试，仅由“撤销终态＋新会话不继承”两条性质间接保证。
- **前置条件**：会话处于 InputReady；模拟 Agent 进程重启（状态机复位）。
- **操作步骤**：1）重启后持旧租约标识请求续期；2）重启后持旧建连凭据请求重建连接；3）观察是否须重新鉴别。
- **预期结果**：旧租约与旧凭据均失效，续期与重建均被拒绝；重启后必须重新走三方身份验证与新授权签发；重启前已按下的逻辑按键状态不得在重启后继续生效。
- **组合分支（第二阶段补测）**：A）重启后旧租约续期被拒（新 `Session` 不继承旧状态）；B）重启后旧凭据重建被拒；C）重启前已撤销的授权在重启后仍被拒（撤销状态不因重启丢失）；D）重启后新会话代次从 1 开始，旧代次输入被拒。

## 七、新增用例 T-15～T-17（QFCORE-ADR-009 §六补测方向）

### AUTH-REV-T-15：非 InputReady 状态发输入被拒绝

- **分层**：Sprint 01 模拟（第二阶段补测 G-04）；Sprint 02 真实网络复测。
- **证据状态**：模型已覆盖。G-04 测试 `input_in_transport_ready_and_first_frame_is_rejected`（TransportReady／FirstFrame 直接测试）；TransportLost 由 `input_after_transport_lost_is_rejected` 覆盖，Closed 由 G-03 测试覆盖；Connecting／Created／Recovering 三态无逐态测试，依赖同一条统一状态首检（非 InputReady 即拒绝）。
- **前置条件**：会话分别处于 `TransportReady`、`FirstFrame`（及 `Connecting`、`Created`、`TransportLost`、`Recovering`、`Closed`）。
- **操作步骤**：在上述各状态下经 `accept_input` 提交输入帧。
- **预期结果**：`TransportReady`／`FirstFrame` 下返回 `INPUT_NOT_READY`（可重试，发送方待进入 InputReady 后重新发送；接收方不缓存、不代执行），状态不变；`Closed` 下返回 `SessionExpired`（见 T-16）；其余非 InputReady 状态同样拒绝，不执行、不缓存。

### AUTH-REV-T-16：Closed 状态再发控制帧返回 SESSION_EXPIRED

- **分层**：Sprint 01 模拟（第二阶段补测 G-03）；Sprint 02 真实网络复测。
- **证据状态**：模型已覆盖。G-03 测试 `closed_input_returns_session_expired`、`invalid_transition_error_code_only_session_expired_when_closed`、`lease_expiry_moment_vs_after`；`apply()` 入口映射同步测试。完整七项枚举与检查顺序以取回补正完整版为准。
- **前置条件**：会话已 Closed（主动关闭／撤销／租约到期任一路径）。
- **操作步骤**：再发控制／输入／文件帧；另在 `apply()` 事件入口发事件。
- **预期结果**：一律拒绝，返回 `SESSION_EXPIRED`；`accept_input()` 检查顺序为先判 Closed → `SessionExpired`，再判租约过期 → `LeaseExpired`，再判非 InputReady → `NotInputReady`（ADR-009 取回补正完整版；`InputRejection` 完整七项含 `PolicyDenied`）；`apply()` 事件入口的错误结果也可明确映射为 `SESSION_EXPIRED`；不得以“重连旧会话”名义复活；须重新授权、从 Created 新建会话。租约到期瞬间的错误码为 `LEASE_EXPIRED`，到期之后的操作为 `SESSION_EXPIRED`。

### AUTH-REV-T-17：恢复次数耗尽与退避

- **分层**：Sprint 01 模拟（第二阶段补测 F-04）；Sprint 02 真实网络复测。
- **证据状态**：模型已覆盖。F-04 测试 `recovery_three_attempts_then_closed`（第三次失败立即 `RecoveryAborted → Closed`）、`new_interruption_resets_recovery_count`、`recovery_failure_destinations`、`connect_timeout_during_recovery_is_a_transient_failure`；1s/2s/4s 退避值为模型常量 `RECOVERY_BACKOFF_MS [1000, 2000, 4000]`，由恢复逻辑消费，非墙钟实测；永久拒绝分支直接进 Closed，不消耗重试次数。
- **前置条件**：会话处于 InputReady；模拟传输中断（暂时网络不可用）。
- **操作步骤**：1）第一次恢复尝试在故障确认后 1 秒发起，失败；2）第二次在第一次失败后 2 秒发起，失败；3）第三次在第二次失败后 4 秒发起，失败。
- **预期结果**：第三次失败立即 `RecoveryAborted → Closed`；不允许同一故障反复重新开启三次计数；任意时刻租约到期、撤销或身份明确拒绝直接停止重试；恢复期间不自动重放旧鼠标点击、键盘输入或其他非幂等操作。永久拒绝分支（撤权／解绑／伪造／过期／用户取消／恢复中租约到期）直接进 `Closed`，不消耗重试次数作“临时失败”处理。

## 九、新增用例 T-18：紧急撤销（QFCORE-ADR-013 v2 §四 Q-3）

### AUTH-REV-T-18：紧急行政撤销（Emergency Administrative Revocation）

- **分层**：Sprint 02 真实网络（制度与核查流程设计先行，见 TRUST-MODEL“紧急撤销制度（Q-3）”一节与 `docs/SESSION-AUTHORIZATION-v1.md`“撤销流程”一节）。
- **证据状态**：DESIGN／NOT_IMPLEMENTED（本用例为新增测试计划，尚未执行；T-01～T-17 的 12/5/0 统计不变）。
- **前置条件**：存在一名预先正式授予紧急撤销权限的管理身份（独立管理身份）；存在一个活跃会话及其授权；预设安全通知渠道可用；独立审查责任人已指定。紧急撤销的制度依据：普通高风险管理变更要求双人复核；紧急撤销允许单名有权管理员先执行安全止损，再在 24 小时内接受独立复核。
- **操作步骤**：
  1. 合法管理员先行撤销：有权管理员使用独立管理身份，填写撤销原因和影响范围，执行撤销会话／设备密钥／签发密钥／账号访问授权；系统先执行撤销和会话止损，再生成不可随意覆盖的审计记录。
  2. 无权者拒绝：未获紧急撤销权限的账号（普通管理员、控制端操作者、被共享人）以“紧急”为名发起同一撤销，系统拒绝执行且记入审计；拒绝不得产生任何部分撤销效果。
  3. 5 分钟通知：撤销生效后 5 分钟内向预设安全通知渠道发出告警；通知失败不撤销已经生效的阻断。
  4. 24 小时独立复核：24 小时内由独立审查责任人复核理由、范围和证据，形成批准或异常记录。
  5. 逾期标记：超时未复核标记 `REVIEW_OVERDUE` 并升级告警。
  6. 撤销后旧能力不可恢复：撤销后尝试用旧授权续期／重建／操作，一律拒绝；恢复已撤销的权限必须走独立的新授权或重新绑定流程，不能直接“撤销撤销记录”来恢复旧信任。
  7. 新增权限不能伪装成紧急撤销：以“紧急处理”名义发起授权新增、提权、重新绑定设备、恢复已撤销权限或查看用户屏幕，一律拒绝并记入审计。
- **预期结果**：步骤 1 的撤销立即生效——拒绝续期与新签发，已建会话进 `Closed`，旧授权到期不得继续操作；步骤 2 的无权请求被拒绝且无部分效果；步骤 3 的告警在 5 分钟内发出（通知失败不回滚阻断）；步骤 4 的复核在 24 小时内完成并形成批准或异常记录；步骤 5 超时未复核时标记 `REVIEW_OVERDUE` 并升级告警，但绝不自动恢复已撤销的危险权限；步骤 6 的旧能力恢复尝试一律拒绝；步骤 7 的伪装新增权限请求一律拒绝。审计记录至少包含操作者、管理身份、操作时间、目标主体、撤销类型、原因代码、关联工单、授权验证结果、前后状态摘要、影响会话数量、trace ID、复核人及复核结论；不得将私钥、密码或用户画面写入审计。
- **检查期限**：11/23 补计划（本用例）；11/26 检查；核查流程设计 11 月 26 日前提交。

## 八、撤销类型覆盖

| 撤销类型 | 定义 | 用例 | 预期 |
|---|---|---|---|
| 会话授权撤销 | 协调服务撤销某次会话的短期授权 | T-11、T-12 | 拒绝续期与新签发；已建会话进 `Closed`；旧授权到期不得继续操作 |
| 设备密钥撤销 | 设备长期密钥被撤销（被盗／失控／丢失申报） | T-14 组合分支、ADR-004 §4 | 拒绝以该密钥签发新授权与全部续期；在线 Agent 立即终止活跃会话；设备须重新注册 |
| 服务端签发密钥撤销 | 签发密钥被撤销 | T-12 变体——基用例 T-12 模型已覆盖；本衍生场景（签发密钥撤销致全部凭据失效）无模型测试，仍为设计文字 | 该签发密钥签出的全部短期授权凭据失效，须用新签发密钥重新签发 |
| 账号级撤销 | 账号下全部设备绑定与共享关系冻结 | T-04 变体、T-11 组合——基用例 T-04、T-11 均为模型部分；本衍生场景（账号级冻结）无模型测试，仍为设计文字 | 账号下全部设备绑定与共享冻结；设备密钥本身可保留，待账号恢复后重新绑定 |
| 共享关系撤销 | 所有者撤销对被共享人的共享 | T-04——基用例 T-04 模型部分（仅键盘输入越权有模型测试）；本衍生场景（共享关系撤销）无模型测试，仍为设计文字 | 被共享人立即失去该设备全部能力；正在进行的会话进 `Closed` |

## 覆盖矩阵

| 类别 | 用例 | Sprint 01 模拟 | Sprint 02 真实网络 | 证据状态 |
|---|---|---|---|---|
| 正常路径 | AUTH-REV-T-01～02 | 执行 | 复测 | T-01 模型部分；T-02 模型已覆盖 |
| 越权 | AUTH-REV-T-03～04 | 执行 | 复测 | T-03 模型已覆盖（G-01）；T-04 模型部分（解绑与密钥轮换无模型操作） |
| 重放 | AUTH-REV-T-05～06 | 执行 | 复测 | T-05 模型已覆盖（G-06）；T-06 模型已覆盖（U-13 差异已消除） |
| 过期 | AUTH-REV-T-07～09 | 执行 | 复测 | T-07/T-08 模型已覆盖（G-06）；T-09 模型已覆盖（错误码差异已消除） |
| 断线 | AUTH-REV-T-10～11 | 执行 | 复测 | T-10 模型已覆盖；T-11 模型部分（分支 C 未测） |
| 错误续期 | AUTH-REV-T-12～14 | 执行 | 复测 | T-12 模型已覆盖；T-13 模型部分；T-14 模型部分（分支 C 无单一直接组合测试） |
| 状态与恢复 | AUTH-REV-T-15～17 | 执行（第二阶段补测） | 复测 | T-15～T-17 模型已覆盖（G-04/G-03/F-04） |
| 紧急撤销 | AUTH-REV-T-18 | 计划（DESIGN，未执行） | 执行 | T-18 DESIGN／NOT_IMPLEMENTED（新增，见 §九） |

**说明**：上表“执行”指计划内安排，不等于已执行通过；实际证据状态以“实际证据总览”一节为准。模拟通过不得作为真实网络通过的证据。

## 待验证项

- 在线撤权传播 P99 ≤ 10 秒的真实网络测量方法与达标判定（Sprint 02）。
- 时钟异常、服务端状态分裂场景的测试用例设计（见 `SESSION-AUTHORIZATION-v1.md` 待验证项，Sprint 02 补入）。
- 限流与告警阈值的具体取值（待 11 月 24 日设计审查确定；责任人 Muse／身份安全负责人）。
- 模拟测试与真实网络测试的结果对应关系：模拟通过不得作为真实网络通过的证据；契约测试通过不等于 Session 实现同一规则（须补一致性测试，见 ADR-009 §六）。
- 紧急撤销专项测试 T-18 的执行与核查流程设计 11 月 26 日前提交（见 §九；制度见 TRUST-MODEL“紧急撤销制度（Q-3）”一节）。

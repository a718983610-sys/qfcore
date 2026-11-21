# Remote Core R1 会话状态投影 v1（设计初稿）

- **状态：DRAFT**（设计初稿，待 2026-11-26 前提交；未通过审查前不得作为实现依据）
- **裁决来源**：QFCORE-ADR-010 §五（Q4，2026-11-21 正式裁决）。
- **维护方**：Remote Core R1／Host 接口负责人与 QFCore 会话负责人共同维护。
- **范围**：本规范只定义上层视图投影，不定义安全状态机、不作授权判定。
- **关联文档**：`docs/PROTOCOL-v1.md`（协议语义与九态安全状态机）、`docs/STATE-MACHINE-CONTRACT.md`（状态机契约）。本规范**引用**上述两份文档，**不复制第二套安全状态机**；凡与之不一致处，以 PROTOCOL-v1 与 STATE-MACHINE-CONTRACT 为准。

## 0. 两套状态的关系（必读）

- **QFCore 九态是安全和协议内部状态机，是内核状态正本**：`Created`、`Authorized`、`Connecting`、`TransportReady`、`FirstFrame`、`InputReady`、`TransportLost`、`Recovering`、`Closed`。只有这九态能判定授权、输入许可与会话终结。
- **Remote Core R1 五态是上层视图投影**：`CONNECTING`、`AUTHORIZING`、`WAITING_FIRST_FRAME`、`VIEW_READY`、`INPUT_READY`，外加本次新增的 `RECONNECTING`、`ENDED`、`ERROR`。它们只表达“用户可见的会话进度”，**不是另一套能够覆盖 QFCore 授权判断的安全状态机**。
- 两套状态**不是一一对应关系**：一个对外状态可能对应多个 QFCore 状态或条件；一个 QFCore 状态在不同阶段也可能投影为不同对外状态（见 §1 映射表）。
- **实际授权检查必须在获得 `Authorized` 之前完成**；不允许为了让 UI 符合旧展示顺序，把业务鉴权移到网络连接之后才做。旧 Remote Core R1／MeshCentral Adapter 可以继续使用其内部既有流程，但对外投影必须满足相同的能力和错误语义；不得以兼容旧 UI 为理由省略 QFCore 安全判断。

## 1. 正式映射表

| Remote Core／Host 对外状态 | 对应 QFCore 状态或条件 | 权限要求 |
|---|---|---|
| `CONNECTING` | `Created` 的连接准备阶段；或 `Authorized`、`Connecting` | 不允许输入 |
| `AUTHORIZING` | `Created` 中正在进行身份／授权验证；或 `Recovering` 中正在重新鉴别 | 不允许输入 |
| `WAITING_FIRST_FRAME` | `TransportReady`，等待有效首帧解码 | 不允许输入 |
| `VIEW_READY` | `FirstFrame`，且已授予 `view.desktop`；或用户选择只看模式 | 只允许经过授权的观看能力 |
| `INPUT_READY` | `InputReady`，同时存在有效输入能力、租约和控制权 | 仅允许对应被授予的输入操作 |
| `RECONNECTING`（新增） | `TransportLost`、`Recovering` | 旧通道输入全部停止 |
| `ENDED`（新增） | `Closed` | 所有旧会话操作拒绝 |
| `ERROR`／拒绝原因（新增） | 任一无法继续的失败路径，附具体错误码；终止后对应 `Closed` | 不允许输入 |

- `AUTHORIZING` 是内部认证步骤的对外投影，**不需要在 QFCore 九态中再新增一个同名状态**。它可能发生在 `Created` 内，也可能发生在 `Recovering` 内。
- `ERROR` 必须附具体错误码（见 §5），不得只显示笼统的“连接失败”；终止后的会话对应 `Closed`，须重新授权、从 `Created` 新建会话。

## 2. 展示顺序

- Q3 原五态顺序为：`CONNECTING → AUTHORIZING → WAITING_FIRST_FRAME → VIEW_READY → INPUT_READY`。它表达用户可感知的会话阶段，但**不严格等于 QFCore 的安全状态转移次序**。
- 对于新的 QFCore 适配器，批准根据真实阶段展示：`AUTHORIZING → CONNECTING → WAITING_FIRST_FRAME → VIEW_READY`，输入权限满足时再进入 `INPUT_READY`。
- 展示顺序不得改变安全检查顺序：授权检查在 `Authorized` 之前完成；`VIEW_READY` 不得早于 `FirstFrame` 与 `view.desktop` 授予；`INPUT_READY` 不得早于 `InputReady` 与全部输入前置条件（见 §4）。

## 3. 身份验证阶段

- `AUTHORIZING` 覆盖的验证内容：设备身份认证、账号授权校验、新短期凭据校验（三方验证，见 `docs/DEVICE-REGISTRATION-AUTH-v1.md`）；恢复时为重新鉴别（`Recovering` 内的 `ReauthenticationSucceeded` 前置步骤）。
- 验证失败时按失败性质投影：临时网络／握手传输失败（`ReauthenticationFailed`）→ `RECONNECTING`（消耗一次恢复次数）；身份／授权永久拒绝（`ReauthenticationRejected`）→ `ERROR`（附错误码）并终止为 `ENDED`；恢复次数用尽或主动放弃（`RecoveryAborted`）→ `ENDED`。
- 验证期间不得接受、缓存或代执行任何输入；不得显示为“已连接”或“可操作”。

## 4. 只读会话

- 只读会话可以保持 `VIEW_READY`，**绝不能因为已经收到首帧就自动进入 `INPUT_READY`**。
- 上层判断必须同时满足：`FirstFrame` 已解码 ＋ `view.desktop` 已授予 → 可观看（`VIEW_READY`）。
- 只有再满足有效输入能力、设备端策略许可、未过期租约和当前控制权，才能显示 `INPUT_READY` 并开放对应输入功能。
- 即使 UI 错误显示可输入，QFCore 设备端仍必须拒绝不具备能力的输入（`POLICY_DENIED`／`INPUT_NOT_READY`，见 PROTOCOL-v1 §5.2、§8）。

## 5. 重连

- 进入 `RECONNECTING` 的条件：QFCore 状态为 `TransportLost` 或 `Recovering`。旧通道输入全部停止：丢弃未确认输入、释放逻辑按键状态，不得重放旧输入。
- 恢复成功后按 §2 顺序重新展示：`AUTHORIZING → CONNECTING → WAITING_FIRST_FRAME → VIEW_READY → INPUT_READY`（新代次，`generation +1`，`session_id` 沿用，见 PROTOCOL-v1 §10 U-12）。
- 恢复失败时按 §3 失败性质投影为 `RECONNECTING`（继续重试）或 `ERROR`／`ENDED`（终止）。
- 重连期间 UI 须明确显示“连接已断开，正在重新鉴别”，不得显示为仍可操作。

## 6. 失败原因

- `ERROR` 必须附 PROTOCOL-v1 §8 的具体错误码，不得只给笼统文案。常用映射：
  - `INCOMPATIBLE_VERSION`：版本不兼容，须升级一端软件后重新建连；
  - `AUTH_REQUIRED`／`SESSION_EXPIRED`：缺少或过期授权，须重新授权；
  - `DEVICE_REVOKED`：设备身份已被撤销，须重新注册绑定；
  - `POLICY_DENIED`：能力未授权或未知安全授权字段，须重新授权；
  - `LEASE_EXPIRED`：租约到期（到期瞬间），会话已终止；
  - `RECOVERY_DENIED`：恢复时重新鉴别失败、无有效授权或未获得用户许可；
  - `TRANSPORT_LOST`：传输意外丢失，可走恢复流程（投影为 `RECONNECTING`，而非 `ERROR`）；
  - `FRAME_TOO_LARGE`／`MALFORMED_FRAME`：帧非法，会话已关闭。
- 错误不得泄露密钥、凭据明文与内部实现细节；客户端收到不可重试错误后不得静默循环重试。

## 7. 控制权切换

- 控制权只属于当前持有有效输入能力、未过期租约与控制权的会话主体；`INPUT_READY` 的显示以控制权为准，控制权变更时须立即重新评估投影状态。
- 控制权被他人接管、被撤销或租约到期时，投影须立即离开 `INPUT_READY`：撤销／租约到期 → `ENDED`；控制权转移中 → 回到 `VIEW_READY`（仍可观看）或 `AUTHORIZING`（须重新验证），不得继续显示可输入。
- 控制权切换不得继承旧会话的输入状态：旧 `input_seq`／`frame_seq` 不得续用，逻辑按键状态从空集重建。

## 8. 权限变化

- 会话存续期间能力范围变化（授予缩小、共享撤销、所有者撤销共享）须立即反映在投影上：失去全部输入能力时离开 `INPUT_READY`（回到 `VIEW_READY` 或 `ENDED`，视撤销性质而定）；失去 `view.desktop` 时离开 `VIEW_READY`。
- 撤销后协调服务立即禁止续期、新签发和重新建连；在线 Agent 立即停止，无法收到撤销通知时以剩余租约到期为兜底（见 TRUST-MODEL Q-2／Q-3）。
- 权限变化不得“先显示、后校验”：UI 显示可输入之前，必须已确认能力、租约与控制权三者同时有效；设备端校验是最终防线。

## 9. 超时

- 六计时器（PROTOCOL-v1 §7、STATE-MACHINE-CONTRACT §5）到期时投影的对应关系：连接超时（30 秒）／首帧超时（15 秒）→ `ERROR`（`FRAME_TIMEOUT`）后 `ENDED`；租约到期（30 秒）→ `ENDED`（`LEASE_EXPIRED` 到期瞬间，到期之后的操作为 `SESSION_EXPIRED`）；会话空闲超时（120 秒）→ `ENDED`；注册挑战（60 秒）／建连凭据（120 秒）过期 → `ERROR`（`SESSION_EXPIRED`）后 `ENDED`。
- 超时判断一律“当前时间 >= 截止时间”，达到边界即过期；断网不停表，本地单调时钟继续走。
- 超时后不得自动恢复旧会话：须重新授权、从 `Created` 新建会话（Closed 后换新 `session_id`，见 PROTOCOL-v1 §10 U-12）。

## 10. 撤销

- 撤销（会话授权撤销、设备密钥撤销、签发密钥撤销、账号级撤销、共享关系撤销）生效时，投影须立即离开 `INPUT_READY`／`VIEW_READY` 进入 `ENDED`；已撤销的授权凭据即使尚未过期也立即失效。
- 在线撤权传播目标 P99 ≤ 10 秒；通知丢失时剩余租约 30 秒内自动停止（租约到期兜底）。
- 紧急撤销制度见 TRUST-MODEL“紧急撤销制度（Q-3）”一节：单人先止损、5 分钟内告警、24 小时内独立复核、超时 `REVIEW_OVERDUE` 不自动恢复。

## 11. 事件顺序

- 对外事件须按 QFCore 安全状态的实际发生顺序发出，不得重排：`AUTHORIZING` 不得晚于实际鉴别开始；`VIEW_READY` 不得早于首帧解码与 `view.desktop` 授予；`INPUT_READY` 不得早于 `InputReady`；`ENDED` 不得晚于 `Closed`。
- 同一 QFCore 转移只产生一次对外状态变更；重复事件不得使投影来回跳动。
- 恢复路径的对外顺序固定为：`RECONNECTING → AUTHORIZING → CONNECTING → WAITING_FIRST_FRAME → VIEW_READY → INPUT_READY`（恢复成功时）；失败时按 §3／§5 收敛为 `RECONNECTING` 或 `ERROR`／`ENDED`。

## 12. 跨适配器一致性测试

- 同一业务消息经 QUIC 适配器与经 WebRTC 适配器传输后，业务层收到的语义完全相同；同一断线场景在两种传输上触发相同的状态机流转与对外投影。
- 至少覆盖：五态＋三新增态的投影映射表逐项核对；只读会话停在 `VIEW_READY`（收到首帧也不进 `INPUT_READY`）；`RECONNECTING` 期间旧输入全部停止；`ERROR` 附具体错误码；`ENDED` 后所有旧会话操作拒绝；控制权切换与权限变化立即反映；超时与撤销立即进入 `ENDED`。
- 测试在 Sprint 02 真实实现后执行；Sprint 01 只做本规范与模拟验证。本规范不代替 PROTOCOL-v1 与 STATE-MACHINE-CONTRACT 的测试矩阵（M-01～M-12、T-01～T-17、G-01～G-12）。

## 13. 项目边界

- Remote Core R1／Host：统一客户端接口与用户可见会话语义，允许现有 MeshCentral 通过兼容适配器接入。
- QFCore：未来独立自研的身份、授权、会话与传输内核，有自己的九态安全状态机。
- Q3 联合裁决不因此被推翻，但其五态不得被解释为另一套能够覆盖 QFCore 授权判断的安全状态机。

## 未闭合项

1. 本规范为设计初稿（QFCORE-ADR-010 §五要求 11 月 26 日前提交）；跨适配器一致性测试待 Sprint 02 真实实现后执行。
2. `ERROR` 的完整错误码文案（用户可见文案与错误码的对应表）待产品侧确认，不得泄露密钥、凭据明文与内部实现细节。
3. 控制权切换的具体交互（多人控制排队、控制权请求与释放流程）待后续设计，不在本初稿内冻结。

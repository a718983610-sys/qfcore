# FILE-CHANNEL-NEGOTIATION-CONTROLLER-SEND-CONTRACT-v1

- **门禁**：QFCORE-S06-CONTROLLER-SEND-GATE-001（裁决登记号同名；总裁决 APPROVED (DESIGN CONTRACT + ISOLATED IMPLEMENTATION_AUTHORIZED)，2026-11-26，思考 3m 4s）
- **阶段**：C0｜最小 API 合同落档（C0 → C1 编码 → C2 实测 → C3 验收；C0 是本次授权内的首个交付检查点）
- **分支**：`feat/s06-imp-dispatcher-impl`，派生锚点 `b917ae5`（Stage B 验收锚点；本合同不移动该锚点）
- **合同基线**：工作树 HEAD `b917ae5`，工作树干净；回归基线 855 通过／0 失败／2 忽略（C0 亲跑，日志见 `~/workspace/goals/qfremote-meshcentral/hidden_files/cargo-test-baseline-controller-send-c0-20261126.log`）
- **依据**：
  - 裁决全文 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-s06-controller-send-gate-001-ruling-20261126-full.md`（19,627 字节，SHA-256 `84569410fad77cff26dcbfe3eeb028d42ed554dd67e3a03ee1b92931267d6415`）
  - 现状盘点 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-send-s06-controller-send-gate-001-20261126/controller-send-current-state-inventory-20261126.md`
  - 分发器设计稿 `docs/FILE-CHANNEL-NEGOTIATION-DISPATCHER-DESIGN-v1.md`（APPROVED (DESIGN)）
  - §6 技术正文 `docs/FILE-CHANNEL-NEGOTIATION-v1.md`（唯一权威来源；本合同是其实施侧展开，不改判 §6）
- **范围**：只定 Session 层控制器发送侧 API 合同（类型、签名、语义、失败副作用、测试桥接责任边界）。不写生产代码，不改任何 `.rs` 文件，不改 §6，不改线缆字节，不改七项冻结参数（A-1～A-7），不改已批准核心错误语义。
- **行号基线**：以下引用的代码行号以 HEAD `b917ae5` 的工作树为准（`crates/qfcore-protocol/src/lib.rs` 4,498 行；`crates/qfcore-protocol/src/negotiation.rs` 2,509 行）。C1 实施时若行号漂移，以符号名为准重新核对，不得照抄旧行号写代码。
- **表述约定**：凡裁决已定、本合同只须落地的，写“裁决已定，本合同落地”；凡须本合同选型的，写清选型与理由，编号为 S-01…；凡从代码或裁决推不出、不能定的，列为 OPEN（§11），不得猜一个写进去充数。

---

## §0 总则：三条不可违背的线

1. **Session 拥有发起权**（裁决已定，本合同落地）：首发 Proposal 只能从真实 Session 的受控方法进入；外部调用方不得直接取得可变 `NegotiationStateRecord` 再调用 `apply_proposal_sent()`。纯层 `apply_proposal_sent()`（`negotiation.rs:1127`）返回 `()`、调用前状态合法由调用方保证——Session 的新入口不得把它直接暴露给任意调用者。
2. **不得新建第二套协商状态机**（裁决已定，本合同落地）：必须复用 `NegotiationStateRecord`、`apply_proposal_sent()`、`decide()`、`apply_accepted()`、`on_timeout()` 与规范编码函数（`encode_proposal`／`encode_select`／`encode_ack`／`encode_open_confirm`，`negotiation.rs:870`／`894`／`928`／`954`）。
3. **临界区即 `&mut self` 调用**（设计稿 §5 同步边界策略 A；`lib.rs:1312-1355` Stage B 锁模型原文）：本 crate 的 `Session` 没有内部锁，“会话锁”就是调用方的独占 `&mut Session` 借用。本合同 §1／§4／§5／§6 的全部判定、预算消费与状态提交都发生在一个 `&mut self` 调用内；调用返回后，锁即释放。本合同所说的“同一独占访问边界”就是这一个 `&mut self` 调用；桥接的材料化调用（§4.3）必须在产生它的那次调用所持有的同一把锁内完成，见 §4.4。

---

## §1 发起方法 `Session::begin_controller_negotiation`（CS-01／CS-02／CS-03／CS-X3）

### §1.1 签名（选型 S-01）

```rust
pub fn begin_controller_negotiation(
    &mut self,
    request_id: u128,
    authorization_expired: bool,
) -> Result<NegotiationSendIntent, InputRejection>
```

- **位置**：`crates/qfcore-protocol/src/lib.rs`，`impl Session` 的 Stage B 区段内（`lib.rs:1312` 起），与 `receive_negotiation_frame`（`lib.rs:1717`）、`negotiation_on_timeout`（`lib.rs:2369`）并列。
- **参数**：
  - `request_id: u128`——本次交换的协商 body `request_id`（同一交换固定）。由**调用方在临界区外生成并传入**，见 §5.1（选型 S-02）。类型取 `u128`，与四种消息结构体的 `request_id` 字段一致（`negotiation.rs:196-249`：`ProposalMessage`／`SelectMessage`／`AckMessage`／`OpenConfirmMessage` 均为 `request_id: u128`）。
  - `authorization_expired: bool`——外生布尔量，调用方在锁外计算（B-04／CODE-001-D 既有模式，与 `receive_negotiation_frame` 的同名参数、`lib.rs:1717-1746`，及 `route_file_control_frame` 的同名参数完全一致：分发器永不自行比较 `now_ms` 与 `expires_at_ms`；没有可信的过期判断时调用方必须传 `true`，即失败关闭）。
  - **不取 `role` 参数**（CS-X2）：本端角色只来自 §3 的可信配置，发起方法不接受逐调用的角色参数。
  - **不取 `local_versions` 参数**（CS-X2，同理）：版本列表只来自 §3 的可信配置。
- **返回值**：成功时返回 §4 的 `NegotiationSendIntent`（首发 Proposal 的不可变发送意图）；失败时返回 `Err(InputRejection)`，见 §1.3。
- **错误类型选型（S-01）**：复用既有 `InputRejection`（`lib.rs:271-310`，冻结的七个变体，`error_code()` 映射为线码）。不新造错误类型、不新造错误语义。理由：发起是 Session 级操作，与 `file_write`（`lib.rs:1007`）、`file_read`（`lib.rs:1024`）同为 `Result<_, InputRejection>` 的既有形态；七个变体已覆盖发起失败的全部类别（§1.3 映射表）；`NegotiationError`（`negotiation.rs:311`）没有 `NotInputReady` 变体，不能表达发起前置校验的全部失败，且它是纯层语义错误，不由 Session 发起方法返回。

### §1.2 发起前校验清单（按顺序执行，全部只读，任一失败即返回，零 mutation）

校验顺序遵循冻结的 E-PRE 顺序（设计稿 §6.2／`lib.rs:1605-1637` `negotiation_e_pre` 的子顺序：租约 → InputReady → 授权 → 授权过期 → 撤销；以及 `guard_operation`（`lib.rs:977-1005`）的冻结顺序：Closed → 租约 → 非 InputReady → idle → 能力）。**全部十项校验必须在第一次 mutation（`negotiation_record_for` 建记录）之前完成**；其中第 9 项是只读的记录状态检查（读 `self.negotiation_record`，不调用 `negotiation_record_for`，不建记录）。

| # | 校验项 | 所调既有函数／字段 | 失败返回 | 失败副作用 |
|---|---|---|---|---|
| 1 | 会话未关闭 | `self.state == SessionState::Closed`（字段 `lib.rs:311`） | `Err(InputRejection::SessionExpired)`（线码 `SESSION_EXPIRED`） | 无；记审计（§1.4） |
| 2 | 租约有效 | `self.lease_expired()`（`lib.rs:1357`，只读；`now_ms >= lease_deadline`） | 执行关闭（`self.apply(SessionEvent::LeaseExpired)`，与 `receive_negotiation_frame` 的 E-PRE 租约处置、`lib.rs:1793-1800`，同款：先定类别、再在同一边界内关闭），返回 `Err(InputRejection::LeaseExpired)`（线码 `LEASE_EXPIRED`） | 会话关闭（租约到期本身要求的终态）；不建记录、不计数 |
| 3 | 处于 InputReady | `self.state != SessionState::InputReady` | `Err(InputRejection::NotInputReady)`（线码 `INPUT_NOT_READY`） | 无 |
| 4 | idle 未到期 | `self.idle_expired()`（`lib.rs:1368`，只读；仅 InputReady 且 `now_ms >= last_valid_user_action_ms + IDLE_TIMEOUT_MS`（120,000 ms，`lib.rs:165`）时为真） | 执行关闭（`self.check_timeouts()`，与 `receive_negotiation_frame` 的 idle 处置、`lib.rs:1834-1840`，同款），返回 `Err(InputRejection::SessionExpired)`（idle 超时归 `SESSION_EXPIRED`，见 `guard_operation` 注释 `lib.rs:977-985`） | 会话关闭（idle 到期本身要求的终态）；不建记录、不计数 |
| 5 | 可信端点已配置且本端为 Controller | §3 的 `self.negotiation_endpoint` 字段；未配置或 `role != NegotiationRole::Controller` | `Err(InputRejection::PolicyDenied)`（线码 `POLICY_DENIED`） | 无 |
| 6 | 当前会话及代次授权有效且授予 FileRead 或 FileWrite | `self.precheck_negotiation_authorization(self.session_id, self.generation)`（`lib.rs:1563`，pub(crate)，设计稿 §7 的会话级 OR 授权预检入口；内部经 `authorize_action`（`lib.rs:949`）核验快照绑定本次 `session_id` 与当前代次，并取 FileRead 或 FileWrite 的 OR） | 该函数返回的 `Err` 原样返回（`NotInputReady` 不可达，因第 3 项已过；实际为 `PolicyDenied`，含无快照、快照代次／会话不符、两项能力均无） | 无 |
| 7 | 授权未过期（外生判断） | 入参 `authorization_expired`（调用方在锁外计算；无可信判断时传 `true`） | `true` → `Err(InputRejection::PolicyDenied)` | 无 |
| 8 | 版本列表合法 | `validate_version_list(&config.local_versions)`（`negotiation.rs:682`：非空、1..=8 项、严格升序、值 ∈ {1, 2}，否则 `NegotiationError::Shape`） | `Err(InputRejection::PolicyDenied)`（线码 `POLICY_DENIED`；Shape 细节只进审计 reason，不另造错误变体，见 §1.4） | 无 |
| 9 | 当前交换允许发起 | 只读检查 `self.negotiation_record`：无记录，或记录代次 ≠ 当前代次（旧代次记录，`negotiation_record_for`（`lib.rs:1397-1411`）会在创建时整体丢弃），或记录状态为 `Unnegotiated`，三者之一成立才允许；记录为 `Proposed`／`Selected`／`OpenPendingPeer`／`Open`（进行中或已开放）或 `Rejected`（本代次终态，`negotiation.rs:190-192`：“本代次任何进一步协商消息均被拒绝”）时拒绝 | `Err(InputRejection::PolicyDenied)` | 无 |
| 10 | Proposal 编码成功 | `encode_proposal(request_id, self.session_id, self.generation, &config.local_versions)`（`negotiation.rs:870`；内部先调 `validate_version_list`，协议号固定为 `PROTOCOL_ID = 0x0001`（`negotiation.rs:73`，A-3 已冻结），公共头 43 字节） | `Err(InputRejection::PolicyDenied)`（第 8 项已过时理论上不可达；失败关闭，见 §1.4） | 无 |

**校验失败的统一保证**（裁决 Q2(b)7，本合同落地）：任一校验失败时，`negotiation_record` 不被创建、不被改写、不被丢弃（旧代次记录也不动——丢弃只发生在校验全部通过后的建记录步骤）；`sends[]` 全不计数；`seen_nonces` 不变；idle 时钟不刷新；审计只追加一条失败事件（§1.4），不产生待发意图。租约／idle 到期导致的会话关闭是第 2／4 项本身要求的终态，不是校验的“半成品状态”。

### §1.3 校验通过后的提交步骤（同一 `&mut self` 调用内，顺序不可换）

1. 建记录：`self.negotiation_record_for(config.role, &config.local_versions)`（`lib.rs:1397`）。传入的是**可信配置的值**，不是调用参数（本方法没有 role／versions 参数）。旧代次记录在此处被整体丢弃（`lib.rs:1402-1406`）；新记录状态 `Unnegotiated`、本会话、本代次（`NegotiationStateRecord::new`，`negotiation.rs:502`）。
2. 构造 `ProposalMessage`：对第 10 项已编码的 body 调 `decode_negotiation_body(NEGOTIATION_KIND, &body)`（`negotiation.rs:754`）取回结构化消息（协议号、子类型、request_id、session_id、generation、versions 均与编码输入一致；解码失败为不可达路径，若发生则按 §1.4 的编码失败处置，不得继续提交）。
3. 调用 `apply_proposal_sent(record, &proposal, self.now_ms)`（`negotiation.rs:1127`）：存规范化 Proposal body（`accepted_bodies[Proposal]`）、绑定 `negotiation_request_id = Some(request_id)`、状态 `Unnegotiated → Proposed`、**计首次发送 `sends[Proposal] = 1`（`negotiation.rs:1137`）**、起 `T_proposal`（`deadline_ms = Some(now_ms + NEGOTIATION_TIMEOUT_MS)`，`NEGOTIATION_TIMEOUT_MS = 2,000`，`negotiation.rs:99`，A-5 已冻结）。
4. 构造并返回 `NegotiationSendIntent`（§4）：`exchange_id = request_id`，`session_id = self.session_id`，`generation = self.generation`，`subtype = NegotiationSubtype::Proposal`，`body` = 第 10 项编码输出的字节（与 `apply_proposal_sent` 存入 `accepted_bodies[Proposal]` 的规范化 body 同一字节串；二者必须相等，C1 须以断言保证）。
5. 记审计：成功记一条（§1.4）。**不刷新 idle 时钟**（§1.5 非规则）。

前置条件（由调用方保证，`apply_proposal_sent` 文档原文 `negotiation.rs:1127-1131`“Callers must only call it from `Unnegotiated`”）：第 3 步调用时记录状态必为 `Unnegotiated`——由第 9 项校验与第 1 步建记录共同保证；`apply_proposal_sent` 本身不设防，本方法不得在任何其他状态下调用它。

### §1.4 审计事件（类别／原因字符串定稿，C1 不得自造别名）

审计经 `audit_negotiation`（`lib.rs:1380`）追加，盖当前代次戳；审计日志是 append-only 证据，重鉴权与关闭均不清除（`lib.rs:1380-1395`）。

| 情形 | category | reason |
|---|---|---|
| 发起成功（Proposal 意图已发出） | `"send"` | `"controller-proposal-sent"` |
| 第 1 项失败（已关闭） | `"session"` | `"session-closed"` |
| 第 2 项失败（租约到期，已关闭会话） | `"lease-expired"` | `"lease-expired"` |
| 第 3 项失败（非 InputReady） | `"e-pre"` | `"session-not-input-ready"` |
| 第 4 项失败（idle 到期，已关闭会话） | `"idle-expired"` | `"idle-expired"` |
| 第 5 项失败（未配置端点，或本端非 Controller） | `"e-pre"` | `"negotiation-endpoint-unconfigured"`（未配置）／`"negotiation-endpoint-not-controller"`（角色不符） |
| 第 6 项失败（授权缺失／不绑定／无能力） | `"e-pre"` | `"authorization-denied"` |
| 第 7 项失败（授权已过期） | `"e-pre"` | `"authorization-expired"` |
| 第 8 项失败（版本列表非法） | `"shape"` | `"invalid-version-list"` |
| 第 9 项失败（交换进行中／已开放／已拒绝） | `"e-pre"` | `"negotiation-already-in-progress"`（进行中或已开放）／`"negotiation-rejected-terminal"`（本代次已拒绝） |
| 第 10 项失败（编码失败，不可达的失败关闭） | `"shape"` | `"proposal-encode-failed"` |

新类别 `"send"` 是审计本地类别，与 `NegotiationAuditEvent` 文档（`negotiation.rs:1974-1990`）所列的 `"accept"`／`"replay"`／`"session"`／`"gate"`／`"route"` 并列——该文档的列举本已非穷尽（`negotiation_on_timeout`（`lib.rs:2369`）早已使用 `"timeout"` 类别）。新增审计类别与原因字符串不是线缆改动，不触 §6。

### §1.5 明确的非规则（防止 C1 自行扩展）

- 发起**不刷新 idle 时钟**：`apply_proposal_sent`（`negotiation.rs:1127-1140`）不触 idle；idle 刷新只发生在 ACCEPT 提交（`commit_negotiation_nonce` 第 6 步，`lib.rs:1503-1540`）与既有文件操作路径。发起后若对端 120 秒无回应，idle 到期照常关闭会话——租约／idle 优先于重试预算（设计稿 §10）。
- 发起**不要求版本列表包含 2**：只要求 `validate_version_list` 通过。`[1]` 这样的合法列表会得到对端的合法明确拒绝 Select（`selected_version = 0`，走 ACCEPT／TerminateExchange），这是纯层已批准的语义（`decide_controller_proposed`，`negotiation.rs:1595-1656`；`device_selected_version`，`negotiation.rs:1446`），不是发起错误。增设“必须含 v2”属于超出裁决的新策略，本合同不定。
- 发起**不产生外层帧 nonce**：外层帧 nonce 是每次实际帧发送时由传递层生成（§5.2），不在 Session 内。

---

## §2 不可变发送意图 `NegotiationSendIntent`（CS-X1）

### §2.1 类型定义（选型 S-03）

```rust
/// Immutable, fully-bound send intent: one canonical negotiation body
/// plus every binding fact the bridge needs to deliver it. Constructed
/// only by `Session` methods (`begin_controller_negotiation`,
/// `negotiation_send_intent`); the bridge treats it as read-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiationSendIntent {
    exchange_id: u128,          // == body request_id == record.negotiation_request_id
    session_id: [u8; 16],
    generation: u64,
    subtype: NegotiationSubtype,
    body: Vec<u8>,              // canonical negotiation body WITHOUT the kind byte
}
```

- **位置**：`crates/qfcore-protocol/src/negotiation.rs`，紧邻 `NegotiationDispatchOutcome`（`negotiation.rs:2013`）；`lib.rs` 经既有 `use negotiation::{...}`（`lib.rs:137-144`）引入。`NegotiationSubtype`（`negotiation.rs:130`）与 `NegotiationStateRecord` 同模块，无新依赖。
- **字段私有＋只读访问器**（选型 S-03）：字段全部私有，对外只提供 `pub fn exchange_id(&self) -> u128`、`session_id(&self) -> [u8; 16]`、`generation(&self) -> u64`、`subtype(&self) -> NegotiationSubtype`、`body(&self) -> &[u8]`。不用 `pub` 字段（`NegotiationStateRecord` 的 `pub` 字段风格在此不适用），理由：裁决要求“不可变发送意图”，私有字段＋访问器在编译期强制桥接只读，杜绝桥接改写 body 或绑定事实；派生 `Clone`（桥接可为多次交付尝试克隆同一意图，克隆不改字节）、`Debug`／`PartialEq`／`Eq`（测试断言用）。不提供任何 setter／`Default`／字段写方法。
- **body 的含义**：规范化协商 body（kind 字节已剥离；即 `parameters[1..]`），与 `receive_negotiation_frame` 的 `body` 参数（`lib.rs:1717-1746`）、`decode_negotiation_body` 的 `body` 参数（`negotiation.rs:754`）同一口径。Proposal／Select 的 body 来自 `accepted_bodies[]` 的已存规范化字节；Ack／OpenConfirm 的 body 由 §4.3 的重建规则产生。body 长度 ≤ 256 字节（A-7，`MAX_NEGOTIATION_BODY_LEN`，`negotiation.rs:96`）；Ack／OpenConfirm 恰为 77 字节（`ACK_BODY_LEN`／`OPEN_CONFIRM_BODY_LEN`，`negotiation.rs:86`／`90`）。

### §2.2 执行点（裁决已定，本合同落地）

“在同一独占访问边界内完成状态判定、预算消费与待发绑定”——执行点就是产生意图的那次 `&mut self` 调用：

- 首发 Proposal：在 `begin_controller_negotiation` 内（§1.3 第 3–4 步）：`apply_proposal_sent` 消费预算（`sends[Proposal] = 1`）与构造意图发生在同一次 `&mut self` 调用内，意图的 body 就是本次调用内存入 `accepted_bodies[Proposal]` 的字节。
- 响应／重发（Ack／Select／OpenConfirm）：在 `receive_negotiation_frame`（`lib.rs:1717`）或收紧后的 `negotiation_on_timeout`（§6）内，`decide`／`on_timeout` 判定与 `apply_accepted` 预算消费完成后，桥接在**同一把会话锁内**立即调用 §4.3 的材料化方法取意图（§4.4 的锁持有规则）。意图一旦离开该调用即冻结：此后 Session 的任何变化都不改写已发出的意图；意图是否仍可交付，只由 §7 的丢弃谓词在交付前重新判定。

### §2.3 禁止形态（裁决已定，本合同落地）

- 禁止“仅凭旧 `NegotiationSubtype::Ack`，在未来某个时刻重读已变化的 Session 再拼另一个交换的 Ack”：桥接不得持有裸子类型（`NegotiationSubtype`）作为待发凭据；待发物只能是 §2.1 的完整意图（含 body 与全部绑定事实）。裸子类型只允许出现在 `NegotiationDispatchOutcome::Accept { sends }` 的返回值内（见 §4.1 保留决定），且必须在同一锁内经 §4.3 转为意图后才可离开 Session 边界。
- 禁止桥接改写意图的任何字段（含 body 字节、exchange_id、generation）；禁止桥接用新 Session 状态“刷新”旧意图的绑定事实；禁止把一个意图的 body 配到另一个交换、另一个代次、另一个 session_id 上交付。
- 禁止把意图当作“已取得未来代次授权”的凭据：意图只证明它产生那一刻的授权有效；交付前必须重过 §7 的丢弃谓词，接收端再独立复核代次与授权（`receive_negotiation_frame` 的 E-PRE／E-GEN-GEN，`lib.rs:1717-2004`；`open_gate`，`lib.rs:2189`）。

---

## §3 角色与版本可信配置（CS-X2）

### §3.1 现状依据

- `Session` 本体目前不保存固定角色：角色由调用方逐帧以参数传入，`negotiation_record_for(role, local_versions)`（`lib.rs:1397-1411`）只在创建新记录时使用传入值，既有记录保留创建时的值（该函数的文档原文即承认“端点角色与其支持版本是端点配置，不是每帧数据”）。
- `receive_negotiation_frame`（`lib.rs:1717`）与 `route_file_control_frame`（`lib.rs:2004`）的 `role`／`local_versions` 参数是冻结的八输入分发器合同的一部分（`lib.rs:1746-1751` 的注释：“八输入是冻结的分发器合同，捆绑会改变已批准接口，故允许参数过多 lint”）——**签名不动**，语义按 §3.3 收紧。

### §3.2 可信配置的存放位置（选型 S-04）

**选型：新增 Session 私有字段，不改 `Session::new()` 签名。**

```rust
// Session 字段（lib.rs:311-385 区段内新增）：
/// Trusted local negotiation endpoint configuration (CS-X2): this end's
/// role and supported body versions, set once by the endpoint owner
/// before any negotiation use. `None` means "not configured": every
/// negotiation entry refuses closed (see §3.3). Survives re-authentication
/// (endpoint identity does not change across generations); a new
/// `Session` object starts unconfigured.
negotiation_endpoint: Option<NegotiationEndpointConfig>,
```

```rust
/// Trusted endpoint configuration (private; constructed only via
/// `Session::configure_negotiation_endpoint`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct NegotiationEndpointConfig {
    role: NegotiationRole,
    local_versions: Vec<u16>,
}
```

- **理由**：(a) `Session::new()`（`lib.rs:397`）无参数，全树测试与示例均以无参构造会话；改构造签名会波及全部调用点，属于超出本门禁的侵入式改动。(b) 既有先例：`attach_authorization`（`lib.rs:937`）就是构造后附加可信配置的同款形态（授权快照同样在构造后附加）；角色／版本配置与授权快照同属“端点可信配置”，放同一位置最一致。(c) 字段私有：外部不得直写，只能经 §3.3 的 setter 设定；记录创建时读配置，不读调用参数。
- **新方法**（与 `attach_authorization` 并列，Stage B 区段外、Session 常规方法区）：

```rust
pub fn configure_negotiation_endpoint(
    &mut self,
    role: NegotiationRole,
    local_versions: &[u16],
) -> Result<(), InputRejection>
```

 语义：
  - 版本列表先过 `validate_version_list`（`negotiation.rs:682`）；不合法 → `Err(InputRejection::PolicyDenied)`，什么也不存。
  - 当前代次已有** live 记录**（`self.negotiation_record` 存在且 `record.generation == self.generation`）时 → `Err(InputRejection::PolicyDenied)`，不改写（协商已开始，角色／版本锁定）。
  - 已存配置且新值与已存值不同 → `Err(InputRejection::PolicyDenied)`，不改写（端点身份在 Session 生命周期内不变；重鉴权不改变本端角色与支持版本）。
  - 已存配置且新值相同 → `Ok(())`（幂等重设，不视为改写）。
  - 其余情况 → 存入配置，`Ok(())`。
  - 本方法**不建协商记录、不计数、不记审计**（纯配置操作；配置错误由调用方在发起／接收时以 §1.4／§3.3 的审计事件观测）。调用时机不限于 InputReady（端点身份与会话状态无关），但必须在第一次协商使用之前。
  - `reopen_after_closed`（`lib.rs:455`）／`reopen_after_principal_change`（`lib.rs:468`）产生的是全新 `Session` 对象，新对象从未配置开始，须重新调用本方法——旧对象的配置不继承（主体已变，继承配置等于冒认身份）。

### §3.3 发起时锁定，之后全程沿用；不一致即拒绝（裁决已定，本合同落地）

- **发起**（§1）：`begin_controller_negotiation` 只读 `negotiation_endpoint`；未配置或角色非 Controller 即拒绝（§1.2 第 5 项）。发起成功即锁定：记录的 `role`（`NegotiationStateRecord.role`，`negotiation.rs:463-476`）与 `local_versions`（同，`negotiation.rs:478-486`）取自配置，之后同 Session 的接收／定时器／发送输出一律以记录值为准。
- **接收**（`receive_negotiation_frame`，`lib.rs:1717`）：签名不变，语义收紧为——
  1. 未配置可信端点时：返回 `NegotiationDispatchOutcome::RejectKeep { error: NegotiationError::DefaultRejection }`，记审计 `("e-pre", "negotiation-endpoint-unconfigured")`；状态不变，不消耗 nonce，不刷新 idle，不建记录。这是对 CS-X2 的硬执行：没有可信配置，就没有可信的角色可供接收。本项在 E-GEN-ID（信封会话 ID 检查，`lib.rs:1730-1737`）之后、E-ROLE 预扫描（`lib.rs:1763-1783`）之前执行——未配置时无需解析子类型即可失败关闭。
  2. 已配置时，传入的 `role` 必须等于配置的 `role`，否则返回 `RejectKeep { error: NegotiationError::Role }`，记审计 `("role", "negotiation-role-mismatch")`；状态不变，不消耗 nonce。**已有记录与传入角色不一致时必须拒绝而不能默默改写状态机角色**（裁决 Q2(b)3 原文，本合同落地）。本项在 E-ROLE 预扫描（`lib.rs:1763-1783`）处执行，即在 E-PRE 之前、与子类型角色检查同一位置。
  3. 记录创建时使用**配置**的 role 与 local_versions，不使用传入值：`negotiation_record_for` 的调用点（`lib.rs:1862`）改为传入配置值；传入的 `local_versions` 参数只保留签名兼容性，创建后不再被读取（与既有记录保留创建时值的规则一致）。传入的 `local_versions` 与配置不一致时，不单独报错（创建以配置为准；第 2 项的角色一致性已足以拦截调用方混淆；版本参数在既有记录存在时本来就被忽略，见 `negotiation_record_for` 文档）。
  4. `route_file_control_frame`（`lib.rs:2004`）不另设规则：它把 role／local_versions 原样转发给分发器，上述三条在其内部同样生效。
- **定时器**（§6）：定时器入口只读记录的 `role`，不接受任何角色参数；本无角色参数可传，无新增。
- **发送输出**（§4）：意图的 `subtype` 与 body 均由记录的 `role` 决定（控制器记录只产生 Proposal／Ack，设备记录只产生 Select／OpenConfirm——由 `decide`／`on_timeout` 的角色分表保证，`negotiation.rs:1561-1567`、`1157-1204`）；桥接不得凭传入角色改写。
- **首版不得用 v1 自动回退实现“兼容”**（裁决已定，本合同落地）：`local_versions` 为 `[1]` 的端点，收到的 Proposal 交集无 2 时，设备侧按既有规则发送合法明确拒绝 Select（`selected_version = 0`，`negotiation.rs:1446-1457`），交换正常终结为 `Rejected`；不得由控制器在发起时把 `[1, 2]` 降级为 `[1]`、或由设备把 Select 的 `selected_version` 从 2 改写为 1 去“迁就”对端。版本协商的结果只由交集决定，不由任何一端单方面回退。

### §3.4 既有测试夹具迁移（C1 必须做的事，本合同定方向）

- 既有 Stage B 真实 Session 测试（`tests/s06_negotiation_dispatcher.rs` 4263 行后区段，50 个 `stage_b_` 测试）目前调用 `receive_negotiation_frame` 时只传角色参数、从未配置可信端点。§3.3 第 1 项生效后，这些测试必须先配置端点才能继续通过。
- **迁移方式**（本合同定，不留给 C1 自选）：在共享夹具 `input_ready_session()`（该文件 `:237`）等建会话辅助内增加 `configure_negotiation_endpoint` 调用（Device 角色、`[1, 2]`，与既有传入值一致），并按角色区分控制器夹具（Controller 角色、`[1, 2]`）；不得在每个测试内零散配置，不得保留“参数直通建记录”的旧路径作为回退。C1 须在报告中给出旧测试到新测试的对应关系（裁决 Q4：合法的夹具重构须给出对应关系，不得通过改变测试总数掩盖覆盖减少）。
- 纯层内联测试（`negotiation.rs:2130` 起）与阶段 A 隔离驱动（同文件前区段）不触 Session，不受影响。

---

## §4 发送意图的材料化与桥接责任边界（CS-X1／CS-06）

### §4.1 `NegotiationDispatchOutcome::Accept` 保留兼容（裁决已定，本合同落地）

`NegotiationDispatchOutcome::Accept { sends: Vec<NegotiationSubtype> }`（`negotiation.rs:2013-2032`）**保持不变**：分发器仍只返回待发子类型清单（每个子类型对应一次已消费预算的发送；预算在 `apply_accepted` 内消费，见 §8；空清单对应 `OpenChannel`／`Ignore`／`TerminateExchange`）。裁决原文：“现有 `NegotiationDispatchOutcome::Accept { sends: Vec<NegotiationSubtype> }` 可以保留兼容；但双端测试的发送桥接必须在同一个受控 Session 边界内把它转为不可变、已绑定的发送意图。”

### §4.2 材料化方法（选型 S-05）

```rust
/// Materialize the immutable send intent for `subtype` from the live
/// record, if that subtype is currently due for this exchange.
/// Read-only (`&self`): proves no mutation. Returns `None` (fail-closed)
/// when no intent is due. The caller MUST call this while still holding
/// the session lock of the `receive_negotiation_frame` /
/// `negotiation_on_timeout` call that produced the send (see §4.4).
pub fn negotiation_send_intent(
    &self,
    subtype: NegotiationSubtype,
) -> Option<NegotiationSendIntent>
```

- **位置**：`lib.rs` Stage B 区段（`negotiation_record`（`lib.rs:2408`）旁）。`&self` 共享借用本身就是无 mutation 的证明（与 `check_negotiation_nonce`（`lib.rs:1436`）的同款论证）。
- **准入谓词**（全部满足才返回 `Some`，任一不满足返回 `None`，不 panic、不记审计——材料化失败本身不是协议事件；调用方按 §4.4 处置）：
  1. 记录存在且 `record.generation == self.generation`（旧代次记录不产生意图）。
  2. 状态与子类型对应（当前交换的应发消息）：Proposal → `Proposed`；Select → `Selected` | `Open` | `Rejected`（仅当 `sends[Select] >= 1` 且已存 Select body 解码核对通过时；对应 §8.2：明确拒绝 Select 与 Open 态重发 Select）；Ack → `OpenPendingPeer` 或 `Open`；OpenConfirm → `Open`。
  3. `record.sends[subtype.index()] >= 1`（该子类型在本交换内已有至少一次已消费的合法发送——预算消费先于意图产生；`sends` 的计数点见 §8）。
  4. `record.negotiation_request_id` 为 `Some`（交换已绑定）。
  5. body 来源存在且自洽（§4.3）。
- **body 来源规则**（§4.3，选型 S-05 的一部分）：
  - Proposal：取 `record.accepted_bodies[Proposal]` 的已存规范化字节（由 `apply_proposal_sent` 存入，`negotiation.rs:1133-1135`）。不存在 → `None`。返回前以 `decode_negotiation_body(NEGOTIATION_KIND, &body)`（`negotiation.rs:754`）解码核对：解码出的 `request_id`／`session_id`／`generation` 必须分别等于记录的 `negotiation_request_id`／`self.session_id`／`self.generation`，否则 `None`。
  - Select：取 `record.accepted_bodies[Select]` 的已存规范化字节（由 `apply_accepted` 的设备分支存入，`negotiation.rs:1255-1260`，含 `encode_select` 的输出）。不存在 → `None`。同上解码核对三项绑定。
  - Ack：记录内**没有**已存的 Ack body 可取——控制器分支（`negotiation.rs:1270-1290`）只存 Select body、置 `selected_version`／`transcript_hash`、计 `sends[Ack] = 1`，不编码 Ack。材料化时从记录字段重建：`encode_ack(record.negotiation_request_id.unwrap(), self.session_id, self.generation, record.selected_version.unwrap(), record.transcript_hash.unwrap())`（`negotiation.rs:928`；`selected_version` 必须为 `SELECTED_VERSION_V2 = 2`，否则 `encode_ack` 返回 `Err`）。任一字段为 `None` 或编码失败 → `None`。
  - OpenConfirm：同理，设备分支（`negotiation.rs:1336-1350`）只存 Ack body、计 `sends[OpenConfirm] = 1`、进 `Open`，不编码 OpenConfirm。材料化时从记录字段重建：`encode_open_confirm(request_id, session_id, generation, selected_version, transcript_hash)`（`negotiation.rs:954`）。任一字段为 `None` 或编码失败 → `None`。
  - **不允许的来源**：禁止从 `record.accepted_bodies` 以外的地方取 Proposal／Select body；禁止用已存的别子类型 body 改 subtype 后冒充；禁止在记录字段缺失时以默认值（如 `selected_version = 2` 硬编码、`transcript_hash = [0u8; 32]`）补全重建——缺失即 `None`。
- **为什么 Ack／OpenConfirm 必须重建而不是复用已存 body**：这是代码事实，不是选型——`apply_accepted` 只在设备接收 Proposal 时编码并存储 Select body（`negotiation.rs:1255-1267`），控制器发送 Ack 与设备发送 OpenConfirm 的 body 在纯层转移中从未被编码存储；重建输入（request_id、session_id、generation、selected_version、transcript_hash）全部是记录内已锁定的交换事实，重建输出与对端期望的规范化 body 逐字节一致（由 `encode_ack`／`encode_open_confirm` 的确定性保证；C2 以 CS-T12 的“重发规范化 body 与原消息一致”断言覆盖）。
- **修订注记（C1-FIX，2026-11-26）**：C2 双端测试发现 §4.2 v1.0 的状态表（Select → `Selected`）与 §8.2 不一致：已冻结的纯层行为（§8.2，阶段 B 已验收）中，分发器在 `Rejected` 态（明确拒绝 Select）与 `Open` 态（重发 Select）下合法地产生 Select 发送。按已冻结纯层行为修正状态表：Select 的准入状态扩展为 `Selected` | `Open` | `Rejected`，其余准入门槛（第 1、3、4、5 项）不变；`Rejected` 态下无已存 Select body 或解码核对不通过时仍返回 `None`（由第 3、5 项保证）。本次修订不改 §6、不改线缆、不改其他条款。

### §4.3 桥接（外部内存传递层）的责任边界（裁决已定，本合同落地；桥接是 C2 的测试代码，不是生产代码）

桥接指 C2 双端测试中把一端意图交付给另一端的测试内传递层（新测试文件，见 §12.3）。其责任是且仅是：

1. **取意图**：在 §4.4 的锁持有规则下调用 §4.2 的材料化方法（或直接取 `begin_controller_negotiation` 返回的意图）；材料化返回 `None` 时，本次无发送，不得伪造意图、不得用旧意图顶替。
2. **交付前丢弃判定**：按 §7 的谓词对意图逐条判定；丢弃时记测试断言（丢弃发生且可观测），不交付、不补发。
3. **每次实际帧发送生成新外层帧 nonce**：调用 `Nonce128::try_random()`（`nonce.rs:53-60`，`/dev/urandom`，失败关闭）生成 128 位帧 nonce；或在隔离测试中使用可控的确定性注入器——复用既有测试辅助 `nonce()`（`tests/s06_negotiation_dispatcher.rs:155-163`：进程内 `AtomicU64` 计数器，永不复用；重放变体显式复用已见 nonce）。**测试计数器或固定 nonce 永远不得当作生产随机性证明**（裁决 Q2(b)5 原文，本合同落地）。
4. **封装可信帧并交付对端**：把意图 body 作为 kind `0x09` 帧的 `parameters[1..]`（body 口径，§2.1），以新外层帧 nonce调用对端的真实接收入口 `receive_negotiation_frame`（配置角色、版本、外生 `authorization_expired`，见 §3.3）。**不得用手工修改对端 `negotiation_record.state = Open` 代替消息交换**（裁决 Q3 原文）。
5. **模拟丢包／延迟／重复／乱序**（裁决 Q3）：桥接可丢弃某次交付（模拟丢包）、延迟交付、重复交付同一意图（重复交付必须用**新外层帧 nonce**重新封装——逐字节旧帧 nonce 重放是 U-06 行为，不是合法重发，见 §8 与 CS-T07）、乱序交付。所有状态变化必须通过真实 Session API 完成；桥接本身不持有、不修改任何一端的 `seen_nonces`（两端各自维护，§5.3）。
6. **禁止事项**：桥接不得调用 `apply_proposal_sent`／`apply_accepted`／`decide`／`on_timeout`（纯层函数只由 Session 方法调用）；不得读写 `Session` 的私有字段；不得跨两个 Session 合并 `seen_nonces`；不得把 `AuthorizationSnapshot::synthetic()` 的隔离测试标注当作生产授权证据（设计稿 §7 授权依赖边界）。

### §4.4 锁持有规则（本节为 §2.2 与 §4.2 的执行点说明，不新增语义）

1. **材料化必须在同一把锁内完成**：`receive_negotiation_frame` 或 `negotiation_on_timeout` 产生响应／重发意图时，桥接在产生它的那次 `&mut self` 调用所持有的同一把会话锁内立即调用 §4.2 的材料化方法取意图。`begin_controller_negotiation` 直接返回首发 Proposal 意图，不另行材料化。
2. **意图一旦离开该调用即冻结**：此后 Session 的任何变化都不改写已发出的意图；意图是否仍可交付，只由 §7 的丢弃谓词在交付前重新判定。
3. **材料化返回 `None` 时，本次该子类型无发送**：不得伪造意图、不得用旧意图顶替、不得事后在锁外重读已变化的 Session 再拼意图。

---

## §5 两种 request_id 与随机标识（CS-X1／CS-T07）

### §5.1 协商 body 的 request_id（选型 S-02）

- **语义**：同一交换固定；初始发起时生成；它是交换标识，不是帧 nonce（`NegotiationMessage::request_id()`，`negotiation.rs:272-279`，文档原文“公共头交换标识（NOT 帧 nonce）”）。
- **生成责任方（S-02）**：**调用方**（`begin_controller_negotiation` 的调用者）在临界区外生成，以 `request_id: u128` 参数传入；Session 在同一 `&mut self` 调用内验证（§1.2 第 9 项：无进行中交换）后绑定到记录（`negotiation_request_id`）。**不由 Session 在临界区内生成**。理由：生产随机源 `Nonce128::try_random()`（`nonce.rs:53-60`）内部执行 `File::open("/dev/urandom")`＋`read_exact`——这是文件 I／O；把它放进 `begin_controller_negotiation` 的临界区，会违反裁决 Q2(b)6“Session 内不执行文件 I／O”与 §9 的禁 I／O 清单（C2 的 T13 锁审计会 grep 到）。本代码库的既有模式正是“外生输入进、纯决策出”（`authorization_expired` 外生布尔量，B-04／CODE-001-D；`decide` 的 `lease_expired`／`idle_expired` 外生布尔量，`negotiation.rs:1501-1515`），request_id 遵循同一模式。
- **生产来源**：调用方必须用 `Nonce128::try_random()` 生成（OS CSPRNG，`/dev/urandom`，失败关闭：任何读取失败都是 `Err`，永不回退到可预测值，`nonce.rs:49-60`）。`/dev/urandom` 不可用时，调用方不得调用 `begin_controller_negotiation`（失败发生在 Session 外，无状态影响）。
- **隔离测试来源**：可控的确定性注入器——测试调用方传入显式计数值（如既有 `nonce()` 辅助的进程内计数器模式，`tests/s06_negotiation_dispatcher.rs:155-163`）；测试只断言交换内一致与交换间不等，不把计数值当作生产随机性证明。
- **安全性论证**（为什么调用方生成仍安全）：同一 `(session_id, generation)` 内恰一份协商记录（设计稿 §2；`negotiation_record_for`，`lib.rs:1397`），且 §1.2 第 9 项要求发起时无进行中交换——调用方传入的 request_id 不可能与一个**进行中**的交换碰撞；同一代次内重用旧 request_id 发起新交换是不可能的，因为 §1.2 第 9 项同样拒绝从 `Rejected` 终态发起（记录终态后本代次不再接受新交换）；跨代次重用时，`decide` 的代次检查（E-GEN-GEN）先于一切语义检查，且重鉴权已整体清空记录与 nonce 集（`lib.rs:871-881`），重用不可观测。唯一剩余要求是调用方每次传新值，生产上由 `Nonce128::try_random()` 保证，测试上由计数器保证。

### §5.2 外层 Envelope.request_id（裁决已定，本合同落地）

- **语义**：每次发送帧使用新的 nonce；**重发也必须更换**（裁决 Q2(b)5 表格原文）。它是帧 nonce（`Envelope.request_id`），与 §5.1 的 body request_id 是两个不同的域，不得混淆、不得互相代入。
- **生成责任方**：传递层（桥接，§4.3 第 3 项），每次实际帧发送时生成；Session 不产生外层帧 nonce（§1.5）。
- **生产来源**：`Nonce128::try_random()`（同 §5.1）；隔离测试可用确定性注入器（§4.3 第 3 项），不得当作生产随机性证明。

### §5.3 seen_nonces（裁决已定，本合同落地）

- 两端各自维护，不得合并：`Session.seen_nonces: Vec<(u128, u64)>` 是每个 Session 对象自己的字段（`lib.rs:360-363`）；`check_negotiation_nonce`（`lib.rs:1436`，只读预检）与 `commit_negotiation_nonce`（`lib.rs:1503`，ACCEPT 才提交）都是 per-Session 操作；协商与文件帧共用**同一 Session 内**的既有接收重放域（裁决 Q2(b)5 表格原文；设计稿 §9：共享 nonce 机器，`note_negotiation_replay` 为唯一的协商重放计数路径，`lib.rs:1541-1549`）。
- 保留期 300,000 ms（`NONCE_RETENTION_MS`，`lib.rs:156`）；累计重放阈值关闭（`ANOMALY_CLOSE_THRESHOLD = 3`，`lib.rs:159`；`note_replay`，`lib.rs:724-731`）。两项均为既有冻结值，本合同不改。

---

## §6 定时器入口（CS-04／CS-T04／CS-T06）

### §6.1 入口选型（S-06）：复用并收紧既有入口，不新增

**复用 `Session::negotiation_on_timeout(&mut self) -> NegotiationTimeoutOutcome`（`lib.rs:2369`）**，并在 C1 中为其加入截止时间／交换／代次／等待状态验证。**不新增**定时器方法。理由：

- 既有入口已存在且已被 Stage B 验收（M4 组，`tests/s06_negotiation_dispatcher.rs:5490-5730` 附近，`stage_b_m4_4`／`stage_b_m4_5`）；纯层 `on_timeout()`（`negotiation.rs:1157`）明确“本身不检查截止时间，由调用方保证定时器已经到期”——Session 包装层就是裁决所说的“Session 层或受控定时器入口”，收紧它正是 Q2(b)8 要求的落点。
- 另一既有定时器驱动 `Session::check_timeouts()`（`lib.rs:619`）只驱动 `TimeoutKind::{Connect, FirstFrame, Idle}`；协商定时器明确不进入 `TimerKind`（`negotiation.rs:1106-1115` 的 `deadline_ms` 文档：“协商定时器不进入 `TimerKind`（决策 Q-4）”），故不复用 `check_timeouts`。
- 回归安全实证：既有 M4 测试在调用 `negotiation_on_timeout` 之前总是先 `advance_clock(NEGOTIATION_TIMEOUT_MS)` 到恰好 deadline（`stage_b_m4_4`，该文件 `:5517`；`stage_b_m4_5`，`:5567`／`:5583`／`:5649`），即调用时恒有 `now_ms == deadline_ms`；加入 `now >= deadline` 检查后这些测试的调用点不受影响（`check_deadline`，`negotiation.rs:1106`，`now >= deadline` 即过期）。

### §6.2 收紧后的语义（C1 在 `negotiation_on_timeout` 内实现的顺序）

现有顺序保留：无记录 → `NoPendingExchange`；租约到期 → 记录进 `Rejected`＋会话关闭，返回 `LeaseExpired`；idle 到期 → 记录进 `Rejected`＋会话关闭，返回 `IdleExpired`；其余 → `on_timeout(record, now, false, false)`（`lib.rs:2369-2405`）。**新增验证插在租约／idle 检查之后、`on_timeout` 调用之前**（租约／idle 优先于重试预算，设计稿 §10）：

| # | 验证项 | 不通过时的返回与副作用 |
|---|---|---|
| V1 | 记录代次 == 当前代次（`record.generation == self.generation`；重鉴权后残留回调） | `NegotiationTimeoutOutcome::NoPendingExchange`；不触记录（不丢弃、不改写；丢弃仍由下一次 `negotiation_record_for` 执行，`lib.rs:1402-1406`）；记审计 `("timeout", "timeout-stale-record")` |
| V2 | 记录处于等待态（`Proposed`／`Selected`／`OpenPendingPeer`） | `NoPendingExchange`；状态不变；记审计 `("timeout", "timeout-no-waiting-exchange")`。`Unnegotiated`／`Rejected` 本来就无等待；`Open` 保持开放（设备侧 OpenConfirm 预算耗尽后仍保持 Open，`on_timeout` 的 `Open` 分支，`negotiation.rs:1185-1195`）——本项使该行为显式化，不依赖 `on_timeout` 的隐式 `None` |
| V3 | 当前等待有 deadline（`record.deadline_ms == Some(d)`） | `NoPendingExchange`；状态不变；记审计 `("timeout", "timeout-no-deadline")`（等待态无 deadline 是记录不一致，失败关闭） |
| V4 | 真正到期：`now_ms >= deadline_ms`（`check_deadline`，`negotiation.rs:1106`） | 过早回调（`now_ms < deadline_ms`）→ `NoPendingExchange`；**不重发、不消耗预算、不重置新期限、不改状态**；记审计 `("timeout", "timeout-too-early")`。到期 → 进入既有 `on_timeout` 路径 |

**过早／旧交换／重鉴权后残留回调均不得重发、消耗预算或重置新期限**（裁决 Q2(b)8 原文，本合同落地）。验证失败时唯一的副作用是一条审计事件（证据，不改变任何协商状态、预算、期限或会话状态）。

### §6.3 与 2,000ms／4,000ms／6,000ms 时间模型的对应（A-4／A-5，裁决已定，本合同落地）

- A-5：`T_proposal = T_select_wait = T_openconfirm_wait = 2,000 ms`（`NEGOTIATION_TIMEOUT_MS`，`negotiation.rs:99`）。`apply_proposal_sent` 起 `deadline = now + 2,000`（`negotiation.rs:1138`）；每次重发重启 `deadline = now + 2,000`（`on_timeout`，`negotiation.rs:1177`）。
- 以控制器首发 Proposal（t0 时刻，计 1 次）为例：t0＋2,000ms 定时器 → 第 2 次发送（计 2 次），期限重启至 t0＋4,000ms；t0＋4,000ms 定时器 → 第 3 次发送（计 3 次，预算耗尽），期限重启至 t0＋6,000ms；t0＋6,000ms 定时器 → 预算已空，`on_timeout` 移记录至 `Rejected`、清 deadline、返回 `None`，`negotiation_on_timeout` 返回 `NoPendingExchange`（`negotiation.rs:1178-1183`；`lib.rs:2395-2404` 的注释：预算耗尽不是孤立的终态，直到等待再次过期才进 `Rejected`——N-C9b）。**不早发、不超过 3**（裁决 Q3 CS-T04 原文）。
- 租约（`LEASE_MAX_MS = 30,000`，`lib.rs:150`）与 idle（120,000 ms，`lib.rs:165`）到期优先于重试预算（设计稿 §10；`on_timeout` 的租约／idle 优先分支，`negotiation.rs:1165-1173`）。A-4（能力证明有效期上限 300 秒）不由本定时器入口判定——它是授权有效期的外生判断，经 `authorization_expired` 布尔量进入（§1.2 第 7 项），与本节无关。
- 控制器在 `OpenPendingPeer` 的 Ack 重发用同一模型：`T_openconfirm_wait = 2,000 ms`，`on_timeout` 的 `OpenPendingPeer → ResendAck` 分支（`negotiation.rs:1167-1170` 与 `1175-1182`）；设备侧 `Selected` 的 Select 重发亦然。设备侧 `Open` 态无定时器重发（§8 末项）。

---

## §7 发送意图失效（CS-08／CS-T09／CS-T11／CS-T12）

### §7.1 桥接交付前丢弃谓词（选型 S-07）

桥接在**每次交付尝试之前**，对意图逐条判定；以下任一成立即丢弃（析取，任一作废即丢弃——失败关闭，不存在“多数通过即可交付”）：

| # | 丢弃条件（源 Session 的 live 状态） | 依据 |
|---|---|---|
| D1 | 源会话已关闭（`state == Closed`） | 关闭清除一切待发意义；`enter_closed`（`lib.rs:707`）已清记录 |
| D2 | 意图 `generation != session.generation`（重鉴权后旧代次意图） | 代次是交换的键（设计稿 §2） |
| D3 | 无 live 记录，或 `record.negotiation_request_id != Some(intent.exchange_id)`（旧交换意图；含记录已被新交换替换的情形） | 交换 ID 是意图的绑定键（§2.1） |
| D4 | 授权快照不再绑定：无快照，或快照 `generation() != session.generation`，或快照 `session_id() != session.session_id`（`AuthorizationSnapshot` 的绑定访问器，见 `open_gate` 的同款检查 `lib.rs:2283-2287`） | 授权是交付的前提（CS-X3）；快照本身由 `apply(ReauthenticationSucceeded)`（`lib.rs:871-881`）清空 |
| D5 | 调用方外生判断 `authorization_expired == true`（授权已过期／被撤销方确认失效） | 与 §1.2 第 7 项同一外生布尔量 |

**记录状态不是丢弃条件**：同一交换内的状态移动（`Proposed → OpenPendingPeer → Open`）不使意图失效；迟到的合法重复消息由接收端的 `decide()` 定夺（E-DUP／预算／期限），桥接不得以“状态已变”为由拦截合法重发（§4.3 第 5 项的合法重发语义）。丢弃是桥接的测试内判定：丢弃时记测试断言，不交付、不补发、不重试（重试只经 §6 的定时器入口或合法重复入站消息触发，见 §8）。

### §7.2 使意图失效的 Session 入口（既有关闭／撤销／重鉴权入口函数名，点名如下）

| 事件 | 入口 | 对协商记录／待发意图的影响 |
|---|---|---|
| 用户关闭／授权撤销／租约到期 | `Session::apply(SessionEvent::{ClosedByUser, AuthorizationRevoked, LeaseExpired})`（`lib.rs:759`；`(Closed, …) ｜ (_, ClosedByUser) ｜ (_, AuthorizationRevoked) => Closed`，`lib.rs:827-828`）→ `enter_closed()`（`lib.rs:707`） | `negotiation_record = None`（`lib.rs:718`）；全部未交付意图满足 D1／D3，丢弃 |
| 畸形帧关闭 | `Session::close_for_malformed_frame()`（`lib.rs:1307`）→ `enter_closed()` | 同上 |
| idle／租约超时关闭 | `Session::check_timeouts()`（`lib.rs:619`）→ `enter_closed()` | 同上 |
| 重鉴权成功（新代次） | `Session::apply(SessionEvent::ReauthenticationSucceeded)`（`lib.rs:871-881`） | `generation += 1`；`negotiation_record = None`；`seen_nonces.clear()`；`authorization = None`（旧授权随旧代次作废，须重新附加）；全部旧代次意图满足 D2／D3／D4，丢弃 |
| 重鉴权开始／传输丢失 | `Session::apply(SessionEvent::{TransportLostDetected, ReauthenticationStarted})` | 状态离开 InputReady（`TransportLost`／`Recovering`）；记录本身未清，但 §1.2 第 3 项与 §7.1 D1 的上游条件（非 InputReady）已使新发起与新交付无意义；旧意图在重鉴权成功时按上一行丢弃，在重鉴权失败时随会话关闭丢弃 |

**线性化边界**（设计稿 §5 同步边界策略 A 的提交线性化规则，本合同落地）：失效／重鉴权／关闭事件已在会话状态中生效、再尝试提交 → 本次提交必须失败（接收路径的 E-PRE／E-GEN-GEN 处置，不登记新 nonce）；协商提交已在同一 `&mut self` 调用内原子完成、随后才处理失效事件 → 后者撤销后续准入，不得把之前已完成的提交伪称为未发生（CS-T11 的两种顺序）。

### §7.3 接收端独立复核（既有位置，点名如下）

接收端不信任桥接的丢弃判定，独立复核代次与授权：

- `receive_negotiation_frame`（`lib.rs:1717`）：E-PRE（`negotiation_e_pre`，`lib.rs:1605`：租约 → InputReady → `precheck_negotiation_authorization` → 授权过期外生布尔量 → 撤销已观测）与 E-GEN-GEN（`check_negotiation_nonce`，`lib.rs:1436`：代次不符 → `GenerationMismatch`；`idle_expired` 检查，`lib.rs:1834-1840`）均在 step-9 提交前完成；step-9 的 `commit_negotiation_nonce`（`lib.rs:1503`）在同一 `&mut self` 调用内重确认 Closed／租约／InputReady／idle／代次／重放（R-3a～R-3e）。
- `open_gate`（`lib.rs:2189`）：文件业务准入时重确认代次（旧代次 → `SESSION_EXPIRED`，新代次 → `POLICY_DENIED`，`lib.rs:2210-2230`）、租约／idle、记录 OPEN、授权快照绑定（`lib.rs:2283-2287`）与外生过期判断（`lib.rs:2289-2295`）；快照不符 → `POLICY_DENIED`。新代次未协商的文件消息不得用旧 OPEN 放行（设计稿 §4.1 第 68–70 行）。

---

## §8 预算会计（CS-03／CS-T04／CS-T05／CS-T06）

### §8.1 总规则（裁决已定，本合同落地）

- 上限 `MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE = 3`（`negotiation.rs:102`，A-6 已冻结）：1 次初发＋最多 2 次重发。**定时器主动重发与合法重复消息触发的响应式重发共用同一子类型预算**（`negotiation.rs:100-102` 的注释原文；`sends: [u32; 4]`，按 `NegotiationSubtype::index()` 分槽：Proposal 0、Select 1、Ack 2、OpenConfirm 3，`negotiation.rs:160-175`）。
- **首次发送计 1**；每次重发（主动或响应式）加 1；达到 3 后不再发送（`decide` 产生 `NoSend`，或 `on_timeout` 返回 `None` 并终结等待）。
- 编码或发起前置校验失败不计数（§1.2 的零 mutation 保证；接收侧的解码／形状／语义拒绝发生在 step-9 提交之前，不产生发送、不计数，设计稿 §8.2）。
- 发送意图已合法发出但隔离传递层模拟丢包：**本次已计数，不得无界补发**——补发只能经 §6 的定时器入口（预算内重发）或对端合法重复消息触发的响应式重发（预算内），两者共享同一上限；桥接不得为模拟丢包自行重调 `begin_controller_negotiation` 或材料化方法“再发一次”。

### §8.2 各子类型计数点（复用既有计数行，行号点名）

| 子类型 | 初发（计 1） | 定时器主动重发（＋1） | 合法重复消息触发的响应式重发（＋1） | 预算耗尽时的行为 |
|---|---|---|---|---|
| Proposal | `apply_proposal_sent`，`negotiation.rs:1137`（`sends[Proposal] = 1`） | `on_timeout`，`negotiation.rs:1175`（`Proposed` 态，`sends += 1`，期限重启） | 无（控制器不因入站消息重发 Proposal；`decide` 无 `ResendProposal` 动作） | `on_timeout` 在 6,000ms 时移记录至 `Rejected`（`negotiation.rs:1178-1183`），`negotiation_on_timeout` 返回 `NoPendingExchange` |
| Select | `apply_accepted` 设备分支，`negotiation.rs:1263`（`sends[Select] = 1`，`Unnegotiated`＋Proposal＋`SendSelect`） | `on_timeout`，`negotiation.rs:1175`（`Selected` 态） | `apply_accepted`，`negotiation.rs:1362`（`Selected`／`Open`＋重复 Proposal＋`ResendSelect`，`+= 1`）；预算门在 `decide`（`negotiation.rs:1850` 与 `:1910`：`sends[Select] < MAX` 才产 `ResendSelect`，否则 `NoSend`） | `decide` 产 `NoSend`（交换存活，N-C9a；分发器仍执行 step-9 提交，STGB-ACC-01，`lib.rs:1887-1907`）；定时器侧预算耗尽＋等待再过期 → `Rejected` |
| Ack | `apply_accepted` 控制器分支，`negotiation.rs:1283`（`sends[Ack] = 1`，`Proposed`＋Select＋`SendAck`，同时进 `OpenPendingPeer`） | `on_timeout`，`negotiation.rs:1175`（`OpenPendingPeer` 态，`ResendAck`） | `apply_accepted`，`negotiation.rs:1307`（`OpenPendingPeer`＋重复 Select＋`ResendAck`，`+= 1`）与 `:1326`（`Open`＋重复 Select＋`ResendAck`，`+= 1`）；预算门在 `decide_controller_open_pending`（`negotiation.rs:1705`）与 `decide_controller_open`（`negotiation.rs:1755`）：`sends[Ack] < MAX` 才产 `ResendAck`，否则 `NoSend` | 同 Select 行 |
| OpenConfirm | `apply_accepted` 设备分支，`negotiation.rs:1347`（`sends[OpenConfirm] = 1`，`Selected`＋Ack＋`SendOpenConfirm`，同时进 `Open`） | **无**（`on_timeout` 的子类型匹配只覆盖 `Proposed`／`Selected`／`OpenPendingPeer`（`negotiation.rs:1167-1170`）；设备进 `Open` 后 `on_timeout` 返回 `None`、状态保持 `Open`（`negotiation.rs:1185-1195`）。OpenConfirm 没有定时器驱动的重发，这是设计，不是缺口） | `apply_accepted`，`negotiation.rs:1374`（`Open`＋重复 Ack＋`ResendOpenConfirm`，`+= 1`）；预算门在 `decide`（`negotiation.rs:1887`） | `decide` 产 `NoSend`（交换存活）；设备已 `Open`，无等待期限可耗尽，故无定时器终结路径 |

- **分发器的预算防卫**（第二层）：`receive_negotiation_frame` 在 step-9 提交前取 `sends_before`（`lib.rs:1891-1895`），`sends` 清单只在 `sends_before[subtype] < MAX` 时含该子类型（`lib.rs:1909-1917`）；`apply_accepted` 随后才消费预算。`decide` 永远不产生超预算动作，但分发器不信任它——两层门同时存在。
- **NoSend 的预算语义**：预算耗尽的合法重复消息走 `AcceptValidateOnly`（`lib.rs:1887-1907`）：step-9 nonce 提交照常执行（STGB-ACC-01），记录不转移、期限不动、**不计数**（计数的前提是真实发送；`NoSend` 的定义就是“不发送”，`negotiation.rs:422-427`）。

---

## §9 临界区与禁 I／O（CS-X4／CS-T13）

### §9.1 临界区范围（行号引用）

- 发起：`begin_controller_negotiation` 的整个 `&mut self` 调用（§1.2 校验＋§1.3 提交）即临界区；与 `receive_negotiation_frame`（`lib.rs:1717-2002`，steps 5–10 在一次 `&mut self` 调用内）的同款模型（Stage B 锁模型原文，`lib.rs:1337-1355`）。
- 接收处理：`receive_negotiation_frame`（`lib.rs:1717-2002`）与 `route_file_control_frame`（`lib.rs:2004-2188`）的既有临界区不变；`negotiation_on_timeout`（`lib.rs:2369-2405`）的整个调用是定时器临界区；`open_gate`（`lib.rs:2189-2335`）是文件准入临界区。
- Session 内只做：纯内存编码（`encode_*`／`canonical_body`／`decode_negotiation_body`）、状态提交（`apply_proposal_sent`／`apply_accepted`／`on_timeout`／`apply_terminal_rejection`）、审计（`audit_negotiation`）、生成待发送意图（§2／§4.2）。**禁止真实网络发送、文件 I／O、阻塞等待、`.await`**（裁决 Q2(b)6 原文，本合同落地）。

### §9.2 新增代码中禁止出现的调用形态清单（供 C2 的 CS-T13 与锁审计 grep 用）

C1 新增的 Session 方法（`begin_controller_negotiation`、`configure_negotiation_endpoint`、`negotiation_send_intent`、`negotiation_on_timeout` 的收紧部分）与 `NegotiationSendIntent` 定义中，**不得出现**以下任一形态（grep 审计时以这些模式为准；命中即 T13 失败）：

| 禁止形态 | grep 模式（示意） | 例外／说明 |
|---|---|---|
| 真实网络发送 | `std::net::`、`UdpSocket`、`TcpStream`、`quinn`、`tokio::net` | 无例外；本门禁只做隔离内存交换（裁决 §六：真实 QUIC／真实文件 I／O／真实中继／生产部署 NOT_AUTHORIZED） |
| 文件 I／O | `std::fs::`、`File::open`、`File::create`、`read_exact`、`OpenOptions`、`PersistentNonceStore` | 无例外。特别注意：`Nonce128::try_random()`（`nonce.rs:53`）内部含 `File::open`——Session 方法内**不得调用**它；随机标识由调用方／桥接在 Session 外生成（§5）。`lib.rs` 顶部的 `pub use nonce::{Nonce128, …}`（`lib.rs:128`）只是重导出，不是调用许可 |
| 阻塞等待 | `std::thread::sleep`、`thread::park`、`std::sync::mpsc` 的阻塞收发 | 无例外 |
| 异步 | `async fn`、`.await`、`tokio::`、`async-std` | 本 crate 的 Session 方法全部是同步方法；新增方法亦然 |
| 墙钟读取 | `SystemTime::now`、`Instant::now`、`now_unix_ms` | 唯一时间源是单调的 `Session::now_ms` 字段（`lib.rs:480`；Stage B 锁模型原文 `lib.rs:1352-1355`）。`advance_clock`（`lib.rs:584`）是测试时钟推进入口，不在生产路径上 |
| 第二把锁 | `Mutex`、`RwLock`、`RefCell`、`OnceLock`（在 Session 内） | Session 本身无内部锁；“会话锁”就是调用方的 `&mut Session` 借用（`lib.rs:1340-1345`） |
| 持久化 nonce | `PersistentNonceStore::observe`、`::open`、`::contains` | Stage B 已禁（`lib.rs:1323-1326`）；协商重放只用内存 `seen_nonces` |
| 低层未保护函数外泄 | `apply_proposal_sent` 在 `begin_controller_negotiation` 之外的调用点；`apply_accepted`／`on_timeout` 在 Session 方法之外的调用点 | 纯层函数只由 Session 方法调用；桥接（测试代码）不得直接调用（§4.3 第 6 项） |
| 意图字段写操作 | 对 `NegotiationSendIntent` 字段的赋值（字段私有，编译期即禁；审计 grep `intent.` 写形态作为复核） | 桥接只读（§2.1） |

- **允许的调用**（白名单，供审计对照）：`encode_proposal`／`encode_ack`／`encode_open_confirm`／`decode_negotiation_body`／`canonical_body`／`validate_version_list`／`check_deadline`／`apply_proposal_sent`／`apply_accepted`／`apply_terminal_rejection`／`decide`／`on_timeout`／`role_accepts`／`action_send_subtype`／`error_category`（`negotiation.rs` 纯函数）；`precheck_negotiation_authorization`／`check_negotiation_nonce`／`commit_negotiation_nonce`／`negotiation_record_for`／`negotiation_recheck_preconditions`／`negotiation_e_pre`／`audit_negotiation`／`lease_expired`／`idle_expired`／`authorize_action`／`apply`／`check_timeouts`／`enter_closed`（`lib.rs` Session 内方法）；`Vec`／`Option`／`Clone` 等纯内存操作。

---

## §10 与 §6／冻结参数的关系（§6 不改动确认）

逐项确认（任一合同项实际需要改动时，立即停止该项并在报告中标为 BLOCKED 向协调人报告，不得擅自改——本 C0 合同无此情形）：

| 项 | 本合同是否改动 | 确认 |
|---|---|---|
| §6 技术正文（`docs/FILE-CHANNEL-NEGOTIATION-v1.md`，215,148 字节，SHA `d123a8f12b270668fa0c465da4dc3b7ea48dae1ad9c0bf2495e36dec90ef5b53`） | 否 | 本合同只写 Session 层 API 落点；§6 的状态机、十步顺序、错误优先级、三类预检结果均只引用不改写 |
| A-1 kind `0x09` | 否 | 桥接封装 kind `0x09`（§4.3 第 4 项），值不变 |
| A-2 OpenConfirm 子类型 `0x04` | 否 | `NegotiationSubtype::OpenConfirm.as_byte() == 0x04`（`negotiation.rs:143-151`），不变 |
| A-3 protocol_id `0x0001` | 否 | `PROTOCOL_ID`（`negotiation.rs:73`），编码函数内固定，不变 |
| A-4 能力证明有效期上限 300 秒 | 否 | 不由本门禁判定；经外生 `authorization_expired` 布尔量进入（§1.2 第 7 项） |
| A-5 T = 2,000 ms | 否 | `NEGOTIATION_TIMEOUT_MS`（`negotiation.rs:99`），时间模型见 §6.3 |
| A-6 `MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE = 3` | 否 | `negotiation.rs:102`，预算会计见 §8 |
| A-7 协商 body 上限 256 字节 | 否 | `MAX_NEGOTIATION_BODY_LEN`（`negotiation.rs:96`），编码／解码函数内执行，不变 |
| 已批准核心错误语义（`InputRejection` 七变体，`lib.rs:271`；`NegotiationError`，`negotiation.rs:311`；`error_category`／`wire_code` 映射） | 否 | 复用，不新增变体、不改映射。新增的只是审计本地类别／原因字符串（§1.4／§3.3／§6.2），不是线缆错误码 |
| 冻结的分发器八输入合同（`receive_negotiation_frame` 签名） | 否 | 签名不动，只收紧语义（§3.3）；`route_file_control_frame` 签名亦不动 |
| `main` 分支 | 否 | 本合同只落档于 `feat/s06-imp-dispatcher-impl` 分支的 `docs/` 文件；不碰 `main`，不推 tag |
| 真实 QUIC／真实文件 I／O／真实中继／生产部署 | 否 | NOT_AUTHORIZED（裁决 §六）；本门禁只做隔离内存双端交换 |

---

## §11 OPEN 项（向协调人报告）

| 编号 | 不能定的事项 | 现状与理由 | 合同内的暂定口径（不等同于定稿） |
|---|---|---|---|
| OPEN-1 | **生产侧 `request_id` 生成调用方的具体落点**（未来哪个模块在临界区外调用 `Nonce128::try_random()` 并传入 `begin_controller_negotiation`） | 本代码库内不存在生产侧控制器驱动／QUIC 传输调用方（真实 QUIC 双 stream 为 NOT_VERIFIED，后续集成门禁）；从现有代码推不出调用方是哪个模块 | 接口义务已定稿（§5.1）：调用方必须在临界区外用 `Nonce128::try_random()` 生成并传入；具体调用方模块待后续生产集成门禁指定。本门禁的 C2 测试以测试调用方（确定性注入器）覆盖接口，不冒充生产调用方已接线 |
| OPEN-2 | **生产侧定时器驱动的落点**（未来哪个任务以何种周期调用收紧后的 `negotiation_on_timeout`） | 本代码库内无生产定时器任务驱动协商超时（`check_timeouts` 只驱动 Connect／FirstFrame／Idle 三种 `TimeoutKind`）；从现有代码推不出驱动周期与调度器形态 | 入口语义已定稿（§6）：`now >= deadline` 才重发；驱动落点待后续集成门禁指定。C2 测试以 `advance_clock`（`lib.rs:584`）＋显式调用覆盖入口语义，不冒充生产驱动已接线 |
| OPEN-3 | **`authorization_expired` 外生布尔量在生产侧的计算来源**（真实授权过期判断由谁计算） | 生产已认证发现源 FCN-B01-R1 为 OPEN（设计稿 §7 授权依赖边界；裁决 §六）；本门禁内无真实授权验证结果可用 | 接口义务已定稿（§1.2 第 7 项）：调用方在锁外计算、无可信判断时传 `true`；生产计算来源待 FCN-B01-R1 闭合。隔离测试用 `AuthorizationSnapshot::synthetic()` 标注凭据，结论须注明“隔离模型证据，不代表生产授权接线通过” |

除上述三项外，本合同其余条款均为可定稿项；无其他猜填项。

---

## §12 CS-01～CS-09 与 CS-X1～CS-X4 的合同映射表

### §12.1 门禁范围映射（CS-01～CS-09 → 本合同条款 → C1 方法 → C2 测试文件）

C2 测试文件定稿为新建 `crates/qfcore-protocol/tests/s06_negotiation_controller_send.rs`（与既有 `s06_negotiation_dispatcher.rs`／`s06_negotiation_dispatcher_concurrency.rs`／`s06_negotiation_timeouts.rs` 并列；只新增，不拆分既有文件）。桥接（§4.3）实现于该文件内的测试辅助模块；`NegotiationSendIntent` 的材料化与丢弃谓词由该文件的测试直接覆盖。

| 门禁项 | 本合同条款 | C1 须实现的方法／类型 | C2 测试文件与编号 |
|---|---|---|---|
| CS-01 初始 Proposal 发送入口 | §1 全节 | `Session::begin_controller_negotiation`；`NegotiationSendIntent`（§2.1） | `s06_negotiation_controller_send.rs`：CS-T01／CS-T02 |
| CS-02 Unnegotiated → Proposed、交换 ID、期限与状态初始化 | §1.2 第 9 项、§1.3 第 1–3 步；§5.1 | 同上；复用 `apply_proposal_sent`（`negotiation.rs:1127`） | CS-T01／CS-T02 |
| CS-03 首发及各类重发的统一预算登记 | §8 全节 | 复用 `apply_proposal_sent`／`apply_accepted`／`on_timeout` 的既有计数行（行号见 §8.2 表） | CS-T04／CS-T06 |
| CS-04 Proposal／Ack 定时器重发与耗尽终止 | §6 全节 | 收紧 `Session::negotiation_on_timeout`（`lib.rs:2369`）；复用 `on_timeout`（`negotiation.rs:1157`） | CS-T04／CS-T05／CS-T06 |
| CS-05 控制器真实 Session 接收 Select | §3.3（接收语义收紧） | `receive_negotiation_frame` 语义收紧（签名不动）；`configure_negotiation_endpoint`（§3.2） | CS-T01／CS-T08 |
| CS-06 合法 Select 产生 Ack 发送结果 | §2／§4（意图与材料化）；§8.2 Ack 行 | `Session::negotiation_send_intent`（§4.2）；复用 `apply_accepted`（`negotiation.rs:1283`） | CS-T01／CS-T05／CS-T12 |
| CS-07 收到合法 OpenConfirm 后才进入 Open | §3.3、§7.3（接收端复核）；设计稿开放确认门方案 B | 复用既有分发器与 `open_gate`（`lib.rs:2189`）；无新增方法 | CS-T01／CS-T03 |
| CS-08 撤销、关闭、重鉴权及旧代次发送意图失效 | §7 全节 | 复用既有 `apply`／`enter_closed`／`check_timeouts`／`close_for_malformed_frame`（行号见 §7.2 表）；桥接丢弃谓词在测试辅助内实现 | CS-T09／CS-T11／CS-T12 |
| CS-09 两个真实 Session 完整内存交换 | §4.3（桥接责任边界）、§5（两种 request_id） | 桥接（测试代码）；两端各持自己的 `seen_nonces`（§5.3） | CS-T01（顺序双端）及 CS-T10／CS-T11（双线程竞跑） |

### §12.2 横向约束映射（CS-X1～CS-X4 → 本合同条款 → C1／C2 落点）

| 横向项 | 本合同条款 | C1 须实现 | C2 须验证 |
|---|---|---|---|
| CS-X1 待发消息与交换 ID、session_id、generation、规范化消息体绑定 | §2（`NegotiationSendIntent` 五字段＋私有字段＋访问器）；§4.2（材料化准入谓词）；§4.3（桥接责任） | `NegotiationSendIntent` 类型；`negotiation_send_intent` 材料化方法 | CS-T12（重发 body 一致、外层 nonce 不同；旧交换／旧代次意图不得用新状态重构并交付）；CS-T01（transcript、session_id、generation、exchange ID 一致） |
| CS-X2 角色来自可信本端配置，不由每次传入的任意角色参数改变 | §3 全节（S-04 选型：`negotiation_endpoint` 字段＋`configure_negotiation_endpoint`；接收语义收紧三条；首版不用 v1 回退） | `negotiation_endpoint` 字段；`configure_negotiation_endpoint`；`receive_negotiation_frame` 内的角色一致性拒绝 | CS-T02（错误角色拒绝；已有记录与传入角色不一致时拒绝；未配置时拒绝）；既有 Stage B 夹具迁移（§3.4） |
| CS-X3 发送发起须通过适用的会话、授权、租约、idle 及状态门 | §1.2 校验清单十项（顺序冻结）；§7.2／§7.3（接收端与准入门复核） | `begin_controller_negotiation` 内的十项校验（复用 `lease_expired`／`idle_expired`／`precheck_negotiation_authorization`／`validate_version_list`／`encode_proposal`） | CS-T02（无授权、非 InputReady、错误角色、重复发起、非法版本列表均拒绝；失败不产生非法 Proposal 或发送计数）；CS-T03（开放确认门） |
| CS-X4 编码失败、重复发起、预算耗尽、过期定时器和撤销后的排队消息均不得造成非法发送或状态更新 | §1.2（失败零 mutation）；§6.2（过早／旧交换／残留回调不重发不计数）；§7（丢弃谓词）；§8（预算耗尽 `NoSend` 不计数）；§9（禁 I／O 清单） | 同上各方法；审计事件（§1.4／§6.2） | CS-T02／CS-T04／CS-T06／CS-T09／CS-T12；CS-T13（全量回归 855 基线、fmt、Clippy、锁审计、NEG-GATE-10） |

### §12.3 测试合同 CS-T01～CS-T13 的落点（裁决 Q3，本合同落地）

裁决 Q3 的 CS-T01～CS-T13 全部为 MUST；本合同定其 Session 层落点，测试实现归 C2：

- CS-T01／T02／T03／T04／T05／T06／T07／T08／T09／T12：顺序双端测试，新文件 `s06_negotiation_controller_send.rs`（§12.1）。
- CS-T10／T11：双线程竞跑测试，同文件；并发模型沿用既有 `Arc<Mutex<Session>>` 模式（`tests/s06_negotiation_dispatcher_concurrency.rs:4` 的文件头说明与 `:264` 的共享会话形态），以 `Barrier` 同步；CS-T10 的四类输入与 CS-T11 的两种授权线性化结果按设计稿 §5（IMP-R1-01，`FILE-CHANNEL-NEGOTIATION-DISPATCHER-DESIGN-v1.md` §5 第 90 行）与 §12.1 执行，用真实 Controller Session 补测，不得再用 Device Selected／Open 的同构测试替代。
- CS-T13：全量回归与安全审计——既有 855 项测试覆盖保持、0 failed；fmt 与 Clippy 通过；新增 Session 锁区内无 I／O、await、阻塞、第二把锁及持久化 nonce（grep 清单见 §9.2）；NEG-GATE-10 不被破坏。
- 既有测试文件不得静默删除、跳过或弱化断言（裁决 Q4）；合法的夹具重构（§3.4）须给出旧测试到新测试的对应关系。

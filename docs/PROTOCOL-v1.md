# QFCore Protocol v1（第一版正式设计规范）

- 状态：设计规范草案（Design Specification Draft），待 2026-11-24 设计审查、2026-11-26 G1 门禁复核。
- **QFCORE-ADR-009 修订（2026-11-21）**：本文件按 GPT 正式裁决 QFCORE-ADR-009 §二、§三、§五修订，冻结 F-01～F-06 及序号／错误码／能力校验补充冻结值。本文件审查状态继续为 **OPEN**（ADR-009：12 项全部 OPEN，0 项 APPROVED），未改 verdict；凡与 ADR-009 不一致的旧文均以 ADR-009 为准。
- **QFCORE-ADR-010 修订（2026-11-21）**：本文件按 GPT 正式裁决 QFCORE-ADR-010 §二 A、§二 C、§二 D、§四 Q3（U-12）修订：实验主版本 0 合法、缺失版本字段非法（§0、§2.1、§3）；恢复失败转移表按事件拆分（§6.2、§11）；全部鼠标／键盘输入走可靠有序控制通道（§2.3、§9）；会话终止改用 U-12 表述（§10）。12 项 verdict 不由本文档改判，11 月 24 日复核时逐项更新。
- **QFCORE-ADR-011 修订（2026-11-21）**：本文件按 GPT 正式裁决 QFCORE-ADR-011（四次 Windows Server 2022 软件 KSP 实测）修订：Windows 设备长期身份算法定为 ECDSA P-256 + SHA-256（§4）；新增 §13.4 设备身份签名契约（COSE_Sign1 + ES256，alg=-7，当时为 v1 设计决定、待确认）；§12 增加设备签名差异行；§14 补设备身份真实签名未实现声明。本文件审查状态继续为 **OPEN**，未改 verdict；其中当时待确认的项已由 QFCORE-ADR-012（2026-11-22）确认冻结，见 ADR-012 修订行。
- **QFCORE-ADR-012 修订（2026-11-22）**：本文件按 GPT 正式裁决 QFCORE-ADR-012（审查基线 c284719）Q-11-1～Q-11-9 修订：设备签名封装冻结为 COSE_Sign1 + ES256（§13.1、§13.4）；规范化签名输入 DeviceProofPayloadV1 与 COSE Sig_structure 字节级冻结（§13.4）；kid 定义冻结（§13.4）；字段 12 缺失语义冻结（§13.4）；§12 设备签名行同步更新。本文件审查状态继续为 **OPEN**，未改 verdict；真实签名与跨平台验证未实现，仍由 Sprint 02 G2 把关。
- **QFCORE-ADR-013 修订（2026-11-22，B 线：协议与序列化；依据为完整核验版 v2，33,269 字节）**：本文件按 GPT 正式裁决 QFCORE-ADR-013 v2（审查基线 1501d0f）修订 01／02 两项：未知安全字段解析硬性规则（§2.4）、可强制执行的协议版本升级策略（§3.1）、RECOVERY_DENIED 永久拒绝限定（§8、§11，v2 §三.2）、错误映射落地（§8、§11，v2 §四.10）、字段 12 与 external_aad 一致性确认（§13.4 补遗，v2 §三.4／§三.5，不重议、不改动）。本文件审查状态继续为 **OPEN**，未改 verdict；01 号期限 11/23、02 号 11/24 设计再审、11/26 G1。**勘误**：首版裁决存档（14,565 字节）漏了大段内容，已作废，不作依据；v2 §三.4 确认字段 12 即 `device_signature_alg`，不存在所谓“字段 12 = Device ID（16 字节 bstr）”的冻结定义，原任务书该表述以 v2 为准作废。
- **QFCORE-ADR-015 修订（2026-11-22，针对性再审第二轮，基线 b4580ef）**：本文件按 GPT 正式裁决 QFCORE-ADR-015 §二末尾同步状态登记并按 §三修订 02 项：**01 PROTOCOL-v1 已 APPROVED (DESIGN)**（ADR-014 §三关闭条件已满足；真实版本握手检查留 G2）；**02 ADR-003、03 ADR-004 仍 OPEN**。本次只同步状态登记，不改 01 的结论本身。02 项修订：§2.2 与 ADR-003 §2.10.5 同文冻结 QFCore Control Framing v1，§2.4 R7 向量清单扩为 V-01～V-13；03／04／05 不由本次修订改动。
- **QFCORE-ADR-016 修订（2026-11-22，第三轮针对性再审，基线 19ac28d；裁决全文 SHA-256 前 8 位 38f60919）**：本文件按 GPT 正式裁决 QFCORE-ADR-016 同步状态登记：**02 ADR-003、03 ADR-004 已 APPROVED (DESIGN)**，累计 **10 项 APPROVED／2 项 OPEN**（只剩 04 ADR-005、05 ADR-006）；不需要第四轮审 02／03；G1 11 月 26 日按期，当前结论仍为 PARTIAL DESIGN GO / FULL G1 NO-GO。本次只同步状态登记，不改 01／02／03 的结论本身；真实生成代码、恶意字节测试、ACL 配置与跨语言互通继续列 G2，12 月 3 日检查。
- **QFCORE-G2-001 修订（2026-11-22，Sprint 03 Q3，读法 B）**：本文件按 G2 正式裁决 QFCORE-G2-001 §四修订 §2.2 与 §8：64 KiB 子上限只约束 `message_type=CONTROL` 对应的内层 Protobuf Control 消息编码后长度（≤ 65,536 字节），不约束整个 Envelope，不约束 Handshake／Authorization／Error，不约束文件和视频数据块；外层仍为总线缆帧 `4 + L ≤ 1,048,576`。本次只改 §2.2／§8 的表述以写清该边界，不改数值、不改 01 的结论本身、不放宽任何已实现限制。
- **QFCORE-ADR-018 修订（2026-11-22，针对性审查，基线 73f1dac）**：本文件按 GPT 正式裁决 QFCORE-ADR-018 §三 Q3 项 1 同步 ALPN 冻结条目（见 §0.1）：ALPN `qfcore/1` 冻结为端点 QUIC 的 ALPN 设计标识，与实验值 `qfcore-test-v1` 分开。本次只加 ALPN 冻结条目，不改本文件其他结论与 verdict。
- **协议对齐修订（2026-12-13，feat/k-protoalign-fix）**：与实现逐项对照后修订——输入走独立输入通道（四通道形态，§2.3，取代 ADR-010 §二 D「输入走控制通道」的通道归属，严格有序与 input_seq 语义不变）；能力表补 `audio.listen`（§5.1）；错误码补 QFCT 扩展码登记指针（§8）；新增 §15 QFCT 线格式登记（类型号 1..=47）；§14 未实现清单按现状更新。逐项对照与理由见 `docs/PROTOCOL-ALIGNMENT.md`。QFCT 不因此升格正式协议 1.0，Wire Protocol 仍为实验 0.1。
- 依据：GPT 裁决 QFCORE-ADR-002（2026-11-20 21:27），`PROTOCOL-v0.md` 为历史草案，本文档为其继任者。
- 范围：本规范只定义协议语义与契约，不包含任何真实网络实现、密码学实现与传输代码。

## 0. 版本声明（必读，先于一切实现）

1. **文档进 v1 不代表 Wire Protocol 已发布 1.0**。`PROTOCOL-v1.md` 是“第一版正式设计规范”的文档名称。
2. **Wire Protocol 0.x 仍是当前实验版本**。当前 Rust 实现（`PROTOCOL_MAJOR=0`、`PROTOCOL_MINOR=1`）只是一个会话状态模型，不是可互通的网络协议。**实验主版本 0 合法**：显式声明 `protocol_major = 0` 的消息是合法的实验版本消息，不得按“版本为 0 即非法”拒绝。**缺失版本字段非法**：信封或握手消息根本不携带版本字段时，接收方无法区分“显式 0”与“字段不存在”，一律按 `INCOMPATIBLE_VERSION` 拒绝。存在性判断靠 proto3 `optional` 标量（见 ADR-003 §2.4），不得用“值是否为 0”代替“字段是否存在”。
3. **Wire Protocol 不得因此提前宣布正式 1.0**。文档进 v1 不等于线缆协议已发布 1.0；主版本升 1 须另行审查裁决。
3. **更不代表安全实现完成**。双向鉴别、短期授权、验签、持久去重、真实传输均未实现（见 §14）。
4. **未通过协议契约和负面测试前，不得冻结正式 Wire Protocol v1，不得对外作任何兼容承诺。**
5. 与 v0 的关系：v0 保留作历史草案，不再修改；v0 中“未决决策”五项按 ADR-002 裁决 4 分解为 ADR-003～ADR-007，本文档只给出设计基准方向，不代替 ADR 冻结。

### 0.1 ALPN 冻结（QFCORE-ADR-018，2026-11-22）

- 端点间 QUIC 协商的 ALPN 设计标识冻结为 **`qfcore/1`**（契约 `docs/TRANSPORT-RELAY-CONTRACT-v1.md` §四.2 P-01）。
- **区分**：QUIC 适配器（`docs/TRANSPORT-QUIC-ADAPTER-v1.md`）的实验值 `qfcore-test-v1` 是回环实验 ALPN，不是本冻结值，两者不得混淆、不得互相代证。
- **ALPN 标签不代表 Wire Protocol 已发布 1.0；当前实验 Wire Protocol 仍为 0.1**（见 §0 第 1～4 项与 §3）。冻结的是协议识别字符串，不改变当前实验线缆版本声明，不构成正式 Wire Protocol v1 的冻结或任何兼容承诺。
- 中继不得检查、不得改写 ALPN（契约 P-02）；ALPN 在 TLS 握手内协商，端到端有效。

## 1. 常量（设计基线，非已验证的生产参数）

| 常量 | 取值 | 来源 |
|---|---|---|
| `MAX_MESSAGE_BYTES`（单帧总长度上限，含帧头） | 1_048_576 字节（1 MiB） | v1 新增 |
| `WIRE_MAJOR` / `WIRE_MINOR`（当前实验线缆版本） | 0 / 1 | v0 继承 |
| `REGISTRATION_CHALLENGE_SECS`（设备注册挑战有效期，单次使用） | 60 秒 | ADR-002 裁决 5 |
| `CONNECT_CREDENTIAL_MAX_SECS`（建连授权凭据最长有效期，单次使用） | 120 秒 | ADR-002 裁决 5 |
| `LEASE_MAX_SECS`（活跃会话授权租约最长） | 30 秒 | ADR-002 裁决 5 |
| `RENEW_INTERVAL_SECS`（租约续期尝试间隔） | 10 秒 | ADR-002 裁决 5 |
| `REVOKE_PROPAGATION_P99_SECS`（在线撤权传播目标） | ≤ 10 秒 | ADR-002 裁决 5 |
| `NONCE_RETENTION_SECS`（nonce 记录至少保留） | 300 秒（5 分钟） | ADR-002 裁决 5 |
| `CONNECT_TIMEOUT_SECS`（连接超时，初始取值） | 30 秒 | v1 新增 |
| `FIRST_FRAME_TIMEOUT_SECS`（首帧超时，初始取值） | 15 秒 | v1 新增 |
| `IDLE_TIMEOUT_SECS`（空闲超时，初始取值） | 120 秒 | v1 新增 |

初始取值（连接、首帧、空闲超时三项）是 Sprint 01 设计基线，须经 ADR 审查与弱网评估后才能成为生产参数；安全上限（30 秒租约、60/120 秒凭据、300 秒 nonce 保留）未经重新审查不得延长。

**ADR-009 冻结（QFCORE-ADR-009 §二 F-06）**：六个计时器数值正式冻结为 v1 设计基线，仍不是已在真实网络或 Windows 真机上完成性能验证的生产参数。**所有截止判断一律采用“当前时间 >= 截止时间”，达到边界即过期**。各计时器起点与到期行为见 §7 统一超时表；计时器之间独立运行，互不重置。

## 2. 消息封装（Framing）

### 2.1 帧头字段

每帧由帧头与载荷组成。帧头为以下逻辑字段（序列化格式由 ADR-003 定，暂定 Protobuf；签名规范见本文件 §13 与 ADR-003 §2.8～§2.9，不得假设 Protobuf 在各语言实现中字节相同，不得直接对 Protobuf 原始字节签名）：

| 字段 | 类型 | 语义 |
|---|---|---|
| `version` | (major: u16, minor: u16) | 线缆协议版本，见 §3。线缆编码为 proto3 `optional uint32 protocol_major/minor`（ADR-003 §2.4）：显式 0 合法、字段缺失非法；接收方须用存在性（`has_protocol_major`／`has_protocol_minor`）判断，不得用“值是否为 0”代替存在性判断 |
| `kind` | 枚举 | 帧种类：握手 / 授权 / 控制 / 视频 / 文件 / 心跳 / 错误 / 关闭 |
| `trace_id` | 128-bit | 全链路追踪 ID，同一会话内保持不变 |
| `request_id` | 128-bit | 请求 ID；对请求/响应类消息同时充当幂等 nonce，见 §9 |
| `session_id` | 128-bit | 会话标识，会话代次变更时 session_id 不变、generation 递增，见 §4 |
| `device_id` | 字符串 | 被控设备标识 |
| `frame_seq` | u64 | 本方向、本会话代次内严格连续的**帧序号**，首帧为 0，见 §9 |
| `input_seq` | u64 | 本方向、本会话代次内严格连续的**输入事件序号**，首条输入为 1，见 §9。`frame_seq` 与 `input_seq` 是两个独立命名空间，**不得共用一个 `last_seq` 变量，也不得用输入序号解释握手帧序号**（ADR-009 §三） |
| `expires_at` | 单调时钟时间点 | 本帧/本凭据的本地到期点，见 §7；过期帧不得执行 |
| `nonce` | 128-bit | 每帧唯一的随机值，随会话代次判断重放，见 §9 |
| `payload` | 字节串 | 业务载荷；控制帧与文件帧走不同通道，见 §2.3 |

### 2.2 最大消息长度与长度校验

**QFCore Control Framing v1**（QFCORE-ADR-015 §三，已冻结；ADR-003 §2.10.5 同文）：

```
Frame := LengthPrefix[4] || EnvelopeBytes[L]

LengthPrefix：uint32，大端
  L = 后续 EnvelopeBytes 的字节数，不包含 LengthPrefix 自身

有效范围：1 ≤ L ≤ 1,048,572
总线缆帧：4 + L ≤ 1,048,576

接收顺序：
  先读 4 字节前缀
  → 检查长度上限
  → 受限读取恰好 L 字节
  → 检查 Envelope
  → 检查内层消息
  → 鉴别、验签与授权

长度为 0、截断或非法编码 → MALFORMED_FRAME
超过最大长度 → FRAME_TOO_LARGE，并关闭当前会话
```

- **适用范围**：此规则只冻结本版流式控制信令 framing，不直接规定 QUIC DATAGRAM、视频帧、文件数据块必须采用同一格式；其他通道仍按 ADR-005 专项定义。
- **与 §13.4 LP4 的关系**：§13.4 的 `LP4`（`4 字节大端长度＋原始字节`）是签名载荷内部的长度编码约定，不能仅因二者都用 4 字节大端就视为网络 framing 自动定稿。本节的帧长度前缀是独立的网络 framing 规则，以上规则块为准。
- 单帧总长度（含帧头）不得超过 `MAX_MESSAGE_BYTES`（1 MiB）。超过即为非法帧。
- 接收方必须**先读长度前缀、校验长度、再分配载荷缓冲**：长度前缀声明值 `L = 0`、截断或非法编码、或与实际到达字节数不符时，拒绝该帧，不分配对应大小的缓冲；`L > 1,048,572`（总帧 `4+L > 1,048,576`）时同样不分配缓冲。
- 拒绝规则（QFCORE-ADR-009 §三，错误码分工已冻结；64 KiB 子上限的适用对象按 QFCORE-G2-001 §四读法 B 定稿）：
  - 单帧总长度超过 1 MiB，或 `message_type=CONTROL` 对应的内层 Control 消息编码后长度超过 65,536 字节（64 KiB）：`FRAME_TOO_LARGE`，**立即拒绝并关闭当前会话**。该 65,536 字节是内层 Control 消息的完整 Protobuf 编码长度（含字段 tag、长度 varint 与其他 Control 字段，不只是 `parameters`），不是整个 Envelope 的长度，也不是文件和视频数据块的长度；Handshake／Authorization／Error 不自动套用该子上限，仍受外层 1 MiB 及各自字段限制约束。
  - 长度为零、非法前缀、声明长度与实际消息不一致：`MALFORMED_FRAME`，**拒绝并关闭当前会话**。
  - 有效帧但权限不足：`POLICY_DENIED`。**`POLICY_DENIED` 不再作为帧解析错误的通用错误码**，不得用于长度非法或结构非法情形。
  - 对未知安全授权字段：`POLICY_DENIED`，且不得根据未识别的字段执行任何授权。
- 视频帧与文件块不在本条控制帧上限内：视频走独立媒体通道（可控延迟、可丢帧），文件走独立数据通道（完整性校验＋断点续传），两者各自由 ADR-003/ADR-005 规定分片上限；但任何分片仍受 1 MiB 单帧上限约束。

### 2.3 通道划分

- 控制通道：严格有序（§9）、不可丢帧、不可自动重放未确认操作，承载会话信令与握手帧。
- 输入通道（独立通道，2026-12-13 对齐定版）：**全部鼠标／键盘输入走独立的可靠、有序输入通道**（四通道形态：控制／媒体／输入／文件，不合并控制通道；取代 QFCORE-ADR-010 §二 D 的通道归属，严格有序语义不变）：鼠标位移、鼠标点击、键盘输入均经输入通道发送，均分配 `input_seq` 并受严格连续校验，输入回执（QFCT 47）同通道返回；不得把鼠标位移分流到不可靠通道。
- 媒体通道：视频帧可丢、可降质，不可阻塞控制通道。鼠标位移不属于媒体通道。
- 文件通道：独立于控制通道，有完整性校验与恢复语义；文件操作仍须逐项授权（§5）。
- **预编号合并规则**：允许在分配 `input_seq` 之前合并尚未发送的鼠标位移（将多段位移合并为一段再编号发送）；**一旦已分配 `input_seq`，不得无声丢弃**——已编号的输入事件必须发送、或按 §9 序号违规规则处理（接收方遇跳号拒绝 `SEQUENCE_VIOLATION` 并重建连），发送方不得在编号后以“舍弃过期帧”为名跳号。

### 2.4 未知安全字段解析硬性规则（QFCORE-ADR-013 01，2026-11-22；内层解析规则按 QFCORE-ADR-014 02，2026-11-22 修正）

- **安全字段定义**：任何参与身份、授权、签名验证、能力、撤销、会话代次或版本判断的字段均为安全字段，包括但不限于：`protocol_major`／`protocol_minor`、设备与账号标识、挑战与挑战应答、设备签名算法与 kid、能力集合、签发者与签发密钥标识、一次性凭据 ID、签发／生效／过期时间、`generation`、`session_id`，以及驱动关闭／重试决策的错误码字段。**凡不确定是否安全，一律按安全字段处理**。
- **R1 一律拒绝**：收到未知安全字段，整条消息拒绝，错误码 `POLICY_DENIED`，不得执行其中任何部分授权，不得缓存后执行，不得“先放行再核对”。
- **R2 不得忽略**：解析器不得丢弃未知安全字段后按“无该字段”继续；“忽略未知字段”只允许用于明确标为非安全的普通字段，且中继转发时须原样保留未知字段（见 ADR-003 §2.2／§2.10）。
- **R3 不得按默认值放行**：未知字段不得补默认值解释为有效语义；未知枚举值、未知能力名一律按未知处理，安全决策消息直接拒绝；proto3 的 0 值按“未指定”处理，不得猜测成有效语义。
- **R4 重复即拒绝**：应唯一的安全字段重复出现即拒绝整条消息，不论两次值是否相同（不同解析器可能取不同值，见 ADR-003 §2.10）。
- **R5 检查点**：安全字段检查在解析时执行、在验签与授权决策之前（见 ADR-003 §2.10 的解析安全契约）；未经安全字段检查的消息不得进入授权决策。
- **R6 拒绝不泄露**：错误帧只带 `trace_id`／`session_id` 与错误码，不得回显未知字段内容。
- **R7 测试**：负面测试覆盖每类安全消息的未知字段、未知枚举值与重复字段（向量清单见 ADR-003 §2.10 V-01～V-13，现为完整黄金字节向量：完整输入、预期错误码、拒绝层次、“未执行授权”断言四项齐全；每条向量标明 test_entrypoint，V-13 为完整接收链负向向量）；真实解析器上线前（G2，12/03）须对人工构造的非法线缆字节直接测试通过。
- **R8 内层解析**（QFCORE-ADR-014 02）：`Envelope.payload` 不是不透明字节串——它是内层 Protobuf 消息（Handshake／Authorization／Control／Error 之一，按 `message_type` 唯一确定）的完整字节，必须按 ADR-003 §2.10.2a 六步流程逐层解析并逐字段检查，不得跳过内层检查；`Control.parameters` 可按操作类型作不透明业务载荷，但使用前须按对应操作规范做长度、格式与权限检查；`Authorization.signature` 与 `Handshake.challenge_response` 由严格 COSE 解析器处理，不得当作已验证的普通 bytes。

## 3. 协议版本兼容

- 本实现当前说话的线缆版本为 0.1（实验版本）。**显式声明主版本 0 合法，版本字段缺失非法**（QFCORE-ADR-010 §二 A）：`protocol_major = 0` 且字段确实存在时，是合法的实验版本消息；`protocol_major`／`protocol_minor` 任一字段缺失时，无法区分“显式 0”与“字段不存在”，一律拒绝。存在性判断以 proto3 `optional` 标量为准（ADR-003 §2.4），字段编号不变。
- 版本协商规则：
  1. 对端任一版本字段缺失：**直接拒绝**，返回 `INCOMPATIBLE_VERSION`，不降级、不猜测、不继续握手。
  2. 对端 `major` ≠ 本端 `major`：**直接拒绝**，返回 `INCOMPATIBLE_VERSION`，不降级、不猜测、不继续握手。
  3. 对端 `major` 相同、`minor` > 本端 `minor`：仅当对端 `minor` 是经兼容性审查、确认安全语义不变、已记入 §3.1 登记表的次版本时，才协商到本端 `minor`（向下兼容次版本），并在握手响应中明示协商后的版本；未经审查的次版本一律拒绝 `INCOMPATIBLE_VERSION`，不得自动协商。协商完成后，发送端必须只使用协商版本允许的字段集合发送；接收端遇到未知安全字段仍按 §2.4 R1 一律拒绝 `POLICY_DENIED`，不得因协商成功而放宽（非安全字段按 §2.4 R2 处理，见 ADR-003 §2.10）。
  4. 对端 `major` 相同、`minor` ≤ 本端 `minor`：仅当对端 `minor` 已记入 §3.1 登记表（经兼容性审查）时，使用对端 `minor`；未经审查的次版本一律拒绝 `INCOMPATIBLE_VERSION`，不得按旧语义执行。
  5. 协商结果须在握手完成前由双方确认；任一方未确认即不得进入 `TransportReady`。
- 次版本协商三条限制（QFCORE-ADR-014 01，2026-11-22；与 §2.4 R1–R7、ADR-003 §2.10 一致）：
  (a) 只有经过兼容性审查、确认安全语义不变的次版本，才允许协商；不是任意 0.x 自动互通。准入以 §3.1 登记表为准，未记入登记表的次版本一律拒绝 `INCOMPATIBLE_VERSION`。
  (b) 双方协商完成后，发送端必须使用协商版本允许的字段集合；接收端遇到未知安全字段仍拒绝 `POLICY_DENIED`，不能因协商成功而放宽。
  (c) 若新版本引入新的强制安全字段、授权语义或不能安全省略的校验，必须拒绝旧版本（`INCOMPATIBLE_VERSION`），而不是将该字段剥离后继续连接。
- `INCOMPATIBLE_VERSION` 触发条件：主版本不一致，或对端声明的版本字段缺失／非法（非法指字段存在但值超出可解析范围，或两端对同一字段的存在性判断不一致）。**显式 0 不是触发条件**——此前 ADR-003 §2.4“版本字段本身缺失或为 0（未指定）→ 按不兼容处理”的写法已按 ADR-010 废止，“为 0”与“未指定”不得混同。**不可重试**（重试同一版本仍会拒绝）；须升级一端软件后重新建连。
- 正反测试（G-09，模型线执行，期限 11/23）：显式 `protocol_major = 0, protocol_minor = 1` 的信封与握手必须通过版本检查；缺失 `protocol_major` 或 `protocol_minor` 任一字段的消息必须被拒绝并返回 `INCOMPATIBLE_VERSION`。
- 字段演进规则（ADR-003 冻结前为基准方向）：字段编号永久保留，不得复用；删除字段只标记废弃，不删除编号；新增字段必须为可选字段，不得使旧版解析失败；但新版本引入新的强制安全字段、授权语义或不能安全省略的校验时，不适用“新增字段可选”——旧版本一律拒绝（`INCOMPATIBLE_VERSION`），不得剥离该字段后继续连接（用例 U-05）。

### 3.1 协议版本升级策略（QFCORE-ADR-014 01，2026-11-22；模型已实现并测试，真实网络入口待 G2）

- **版本登记表**（唯一可接受版本的正本，随发版说明发布，不得由实现方自行放宽）：

  | 线缆版本 | 状态 | 处理 |
  |---|---|---|
  | 0.1 | 当前实验版本（唯一可接受） | 按 §3 协商 |
  | 0.x（x > 1，同主版本） | 仅限已审查次版本 | 经兼容性审查、确认安全语义不变并记入本表后方可协商到本端 `minor`；未经审查的次版本一律拒绝 `INCOMPATIBLE_VERSION`，不得自动互通 |
  | 1.0 | 未发布 | 须另行审查裁决后才可接受；当前一律拒绝 |
  | 其他主版本 | 不兼容 | 一律拒绝 `INCOMPATIBLE_VERSION` |

- **版本策略已在 Rust 契约模型中实现并测试；实际 Envelope／Handshake 接收入口的强制检查留 G2，未实现前不得声称真实网络版本门禁已生效。**Rust 模型 `crates/qfcore-protocol/src/contract.rs` 的 `validate_wire_version`（:140）与 `negotiate_version`（:65）已实现本策略的机械判定逻辑——字段缺失 → `INCOMPATIBLE_VERSION`；主版本 ≠ 0 → 拒绝；同主版本取 `minor` 的较小值；模型测试（G-09）已覆盖。上述两个函数只判定登记表已准入版本之间的协商规则，准入本身（某次版本是否经过兼容性审查、是否记入登记表）由登记表决定，不由这两个函数判定；测试 `negotiate_version(0, 9) → (0, 1)` 验证的是取较小值的机械规则，不构成“0.9 未经审查即可互通”的准入结论。真实网络上，**信封与握手两处均须校验版本**（`Envelope` 与 `Handshake` 各自携带），只验一处不得放行；但该接收入口检查尚未实现，留 G2（12/03）。未通过协商不得进入 `TransportReady` 是模型层的不变量，不是已生效的网络门禁。
- **兼容／拒绝用例（QFCORE-ADR-014 01 关闭条件；模型层已覆盖的用例见 G-09，登记表准入与真实解析器用例待 G2）**：

  | 用例 | 条件 | 结果 |
  |---|---|---|
  | U-01 | 对端 0.1（当前实验版本，已准入） | 协商到 (0, 1)，通过（G-09 模型测试已覆盖） |
  | U-02 | 对端 0.2，且该次版本已审查、安全语义不变、已记入登记表 | 协商到本端 `minor` (0, 1)，通过 |
  | U-03 | 对端 0.9，未经兼容性审查、未记入登记表 | 拒绝 `INCOMPATIBLE_VERSION`，不降级、不继续握手 |
  | U-04 | 已协商到 (0, 1)，发送端随后发送了 0.1 字段集之外的未知安全字段 | 接收端拒绝 `POLICY_DENIED`（§2.4 R1；协商成功不放宽） |
  | U-05 | 新版本引入新的强制安全字段／授权语义／不能安全省略的校验，对端为旧版本 | 拒绝旧版本 `INCOMPATIBLE_VERSION`，不得剥离该字段后继续连接 |
  | U-06 | 对端主版本 ≠ 0（如 1.0） | 拒绝 `INCOMPATIBLE_VERSION`，不可重试（G-09 模型测试已覆盖） |
  | U-07 | 对端版本字段缺失（`protocol_major` 或 `protocol_minor` 任一缺失） | 拒绝 `INCOMPATIBLE_VERSION`（G-09 模型测试已覆盖；显式 0 合法，见 §3） |
- **旧版本拒绝**：主版本不一致、版本字段缺失或非法 → `INCOMPATIBLE_VERSION`，不可重试，须升级一端软件后重建连；不得降级猜测、不得按旧语义执行。新版本引入新的强制安全字段、授权语义或不能安全省略的校验时，旧版本同样一律拒绝，不得将该字段剥离后继续连接（用例 U-05）。
- **新版本 rollout**：① 审查裁决先行——新主版本须经设计审查裁决（如 11/24 式再审）才能记入登记表；② 双版本窗口——发布新版本时，旧版本保留一个窗口期（长度由裁决定，默认至下一 G 门禁），窗口内先升级接收方、再升级发送方；③ 协商降级只允许同主版本内已审查 `minor` 向下协商，跨主版本永不协商；④ 截止——窗口到期后旧版本从登记表移除，旧版本消息一律 `INCOMPATIBLE_VERSION`；⑤ 回滚——新版本上线后发现互通故障，回滚即恢复旧登记表（旧版本重新接受），回滚本身不改协议，只改登记表与发布版本，由发布方执行并记录。
- **版本字段缺失处理**：`protocol_major`／`protocol_minor` 任一字段缺失 → `INCOMPATIBLE_VERSION`（显式 0 合法、缺失非法，见 §0／§3；存在性以 proto3 `optional` 为准）。

## 4. 身份绑定

三类主体严格区分，**不得混同**：

| 主体 | 含义 | 密钥/凭据 | 生命周期 |
|---|---|---|---|
| `DeviceIdentity`（设备身份） | “这是哪一台被控设备” | 设备长期密钥对（设备私钥负责身份证明；私钥不得因重装、设备转移或账号切换被不受控复制/继承）。**算法：ECDSA P-256 + SHA-256**（QFCORE-ADR-011，2026-11-21）。v1 基础方案为 **L2 Microsoft Software KSP + P-256 非导出密钥**；**L1 TPM-backed P-256 待独立真机验证后启用**（跟踪项 QFC-KSP-TPM-001，OPEN / NOT_TESTED，2026-12-10 复查）；L3 文件存储方案不纳入 v1 正式设备身份支持。**软件 KSP 非导出仅表示正常提供程序 API 按策略限制导出，不得描述为硬件级不可提取**。设备签名契约见 §13.4 | 长期；轮换与紧急撤销见 ADR-004 |
| `AccountPrincipal`（账号主体） | “这是哪一个账号/所有者” | 账号凭据（与设备密钥分离管理） | 账号级；注销/换绑不自动继承设备信任 |
| `SessionPrincipal`（会话主体） | “本次远控会话以何种授权进行” | 短期授权凭据（能力范围＋有效期，见 §5） | 单次会话，最长受租约约束 |

- 会话代次（`generation`）：每个 `session_id` 下设单调递增的代次计数器，**初始 generation = 1**（QFCORE-ADR-009 §二 F-02，以当前模型的明确基线为准；本文档此前“从 0 开始”的写法已按裁决修订）。每次重新建连（§10、§11）代次加 1，旧代次的全部凭据、nonce 记录与未确认输入立即失效。
- 绑定规则：
  - 握手必须同时出示设备身份证明与会话授权凭据，二者缺一不可；只有设备身份、没有有效会话授权，不得进入 `Authorized`。
  - 设备注册挑战 60 秒有效、单次使用；建连授权凭据最长 120 秒、单次使用；两者过期或复用均拒绝（`SESSION_EXPIRED` / `NONCE_REPLAY`）。
  - 授权凭据与长期设备密钥**不能混用**：设备私钥只证明身份，不证明某次远控权限；短期能力凭据只证明某次远控权限，不证明设备身份。
  - 账号切换、设备转移、软件重装后，旧的设备—账号绑定不得自动继承，须重新走注册/绑定流程（见 DEVICE-REGISTRATION-AUTH-v1.md）。

## 5. 授权校验

### 5.1 能力域（逐项单独授权）

以下能力各自独立授权，拥有其一不自动拥有其他：

- `view.desktop`（查看桌面/接收视频帧）
- `input.keyboard`（键盘输入）
- `input.pointer`（鼠标输入）
- `clipboard.read` / `clipboard.write`（剪贴板读/写）
- `file.read` / `file.write`（文件读/写）
- `audio.listen`（音频收听，QFCT 能力号 9；2026-12-13 对齐补登）

**`automation.execute`（自动化执行）在 QFCore v1 中一律禁止**（QFCORE-ADR-009 §二 F-05；ADR-006 安全边界最高优先）。它**不属于 v1 有效能力**，不得出现在 v1 可签发能力列表中；本文档仅将其标记为**未来独立自动化授权域保留**，其高级自动化能力以后另立安全 ADR，不借用现阶段的远控权限。即便某个签名凭据错误携带 `automation.execute`，设备端也必须拒绝。第一版远控不继承高权限自动化，LEA/USH 映射见 ADR-006。

### 5.2 校验规则

- **能力的权威来源是经验证的短期授权凭据**；Session 保存的是**只读、不可自行扩大的授权快照**（QFCORE-ADR-009 §三）。建立会话时，把验签、有效期、设备和账号绑定均验证通过的能力范围放入 Session 的只读授权上下文。
- **所有输入、文件、剪贴板等操作，必须进入统一的 `authorize_action` 校验，再执行相应动作**，不能只在调用方检查：`accept_input` 必须实际调用该校验，`file.write` 由文件执行路径调用相同的校验；设备端独立拒绝不在授权范围内的操作。模型可以使用合成的“已验证授权”对象进行测试，但不能把这种模型对象认定为真实密码学验签已通过。
- 每次操作执行前，执行端必须校验：会话处于 `InputReady`（§6）、能力在本次会话授权范围内、租约未过期（§7）、帧未过期且未重放（§9）。任一失败即拒绝，不执行、不缓存、不“稍后自动补执行”。
- 缺少能力 → `POLICY_DENIED`（不可重试，须重新授权）；缺少有效会话/租约 → `AUTH_REQUIRED` / `LEASE_EXPIRED`（须重新授权/续期）。
- 授权撤销：服务端一旦撤权，必须拒绝所有续期与新的授权签发；在线撤权正常网络下 P99 ≤ 10 秒生效；即使撤权通知丢失，设备也必须因无法取得新租约而在剩余租约 30 秒内自动停止（§7）。
- 授权撤销后：禁止新建连接与续期，旧授权到期不得继续操作；已建立的会话按 §10 进入 `Closed`。
- 授权凭据的签发、验证与撤销传播细节见短期授权设计文档（SESSION-AUTHORIZATION-v1.md）与 ADR-004。

## 6. 状态流转

### 6.1 状态集（v1：v0 的 7 态 ＋ 2 态）

```
Created → Authorized → Connecting → TransportReady → FirstFrame → InputReady → Closed
                                              ↘ TransportLost → Recovering ↗
```

新增状态：

- `TransportLost`：传输意外丢失。**进入该状态立即停止旧通道的控制输入**：丢弃未确认输入队列，释放旧会话的逻辑按键状态（见 §11），不执行、不重放任何未确认操作。
- `Recovering`：正在重新鉴别并获取有效授权、准备重新建连。恢复不是“断点续传”，而是新握手、新代次。

### 6.2 转移表

| 当前状态 | 事件 | 下一状态 | 说明 |
|---|---|---|---|
| Created | 授权批准 | Authorized | 须持有效短期授权凭据 |
| Authorized | 发起连接 | Connecting | 须在凭据 120 秒有效期内 |
| Connecting | 传输建立 | TransportReady | 须通过版本协商（§3）与双向身份验证 |
| TransportReady | 首帧解码成功 | FirstFrame | 须在首帧超时内（§7） |
| FirstFrame | 输入通道就绪 | InputReady | 仅此状态可执行远程输入 |
| *（任一非 Closed） | 用户主动关闭 | Closed | 终态，见 §10 |
| *（任一非 Closed） | 授权撤销 | Closed | 终态，见 §10 |
| Connecting／TransportReady／FirstFrame／InputReady | 传输丢失（`TransportLostDetected`，网络意外断开） | TransportLost | 非终态，立即停输入。**只有确实存在传输的状态才能触发**：`Created`／`Authorized`／`Recovering`／`Closed` 无传输可丢失，不得触发本转移（QFCORE-ADR-010 §二 C） |
| TransportLost | 开始恢复 | Recovering | 重新鉴别＋获取有效授权 |
| Recovering | 重新鉴别成功（`ReauthenticationSucceeded`，须重新验证设备身份、账号授权与新短期凭据） | Authorized | 代次 +1（`generation += 1`），旧代次控制帧与未确认输入失效；须重做 `ConnectRequested` 与新握手；`Authorized` 不许直接输入（F-02） |
| Authorized | 发起连接（`ConnectRequested`） | Connecting | 恢复路径与初次建连同一落点：`TransportLost → Recovering → Authorized → Connecting → TransportReady → FirstFrame → InputReady` |
| Recovering | `ReauthenticationFailed`：仅临时网络／握手传输失败 | TransportLost | 消耗一次恢复次数；见 §11 |
| Recovering | `ReauthenticationRejected`：身份／授权永久拒绝（账号授权已撤销、设备已解绑、身份伪造、有效期过期、用户拒绝许可） | Closed | 终态，须重新授权才能再建连；不消耗“临时失败”重试次数 |
| TransportLost | `ReauthenticationRejected` | `InvalidTransition`，保持 `TransportLost` | 该状态下并无进行中的重新鉴别可供拒绝，事件本身被拒绝、状态不变、不消耗恢复次数；断线期间的撤权走 `AuthorizationRevoked`（→ `Closed`）。与 STATE-MACHINE-CONTRACT §2、ADR-007 §2.7.1 第 2 行一致（QFCORE-ADR-013 v2 §三.1，合并时补齐） |
| Recovering／TransportLost | `RecoveryAborted`：恢复次数用尽（3 次）或主动放弃恢复 | Closed | 终态，见 §11 |
| 任意有效会话状态（任一非 `Closed`） | `LeaseExpired`：租约到期 | Closed | 终态，无论联网与否一律进 `Closed`（F-01）；`Closed` 下再发操作统一 `SESSION_EXPIRED` |
| Closed | 任何操作事件 | （拒绝） | 终态；须重新授权、从 Created 新建会话 |

### 6.3 关键不变量

- `Closed` 是终态：**拒绝继续操作，要求重新授权**。Closed 会话的任何帧（控制/输入/文件）一律拒绝并返回 `SESSION_EXPIRED`；不得以“重连旧会话”名义复活。
- **区分网络意外断开与用户主动结束**：前者进 `TransportLost`（可恢复路径），后者进 `Closed`（不可恢复，须重新授权）。实现不得把用户主动关闭误判为可恢复断线，也不得把网络断开伪装成用户关闭来绕过重授权。
- 只有 `InputReady` 可执行远程输入；`TransportReady`/`FirstFrame` 收到输入帧返回 `INPUT_NOT_READY`。
- 锁屏、切换用户、会话过期时，按 §10/§11 处理：锁屏与切换用户须挂起输入并重新确认授权上下文，细节由 ADR-007 冻结。

## 7. 超时

六个计时器统一定义（QFCORE-ADR-009 §二 F-06 正式冻结为 v1 设计基线；均以**本地单调时钟**执行，不得使用墙钟；**截止判断一律“当前时间 >= 截止时间”，达到边界即过期**）：

| 计时器 | 取值 | 开始计时 | 到期行为 |
|---|---|---|---|
| 设备注册挑战 | 60 秒 | 协调服务签发挑战时 | 拒绝挑战应答，须重新申请；已使用挑战不得复用 |
| 建连授权凭据 | 120 秒 | 协调服务签发凭据时 | 凭据失效，拒绝新握手；不得用过期凭据建立或恢复会话 |
| 建立连接 | 30 秒 | `ConnectRequested` 进入 `Connecting` 时 | 本次连接失败；初次连接终止当前会话，恢复阶段按 F-03/F-04（§11）处理 |
| 首帧等待 | 15 秒 | 完成握手、进入 `TransportReady` 时 | 首帧未成功解码则建连失败；初次连接关闭，恢复阶段按重试规则处理 |
| 活跃会话租约 | 最长 30 秒 | 三方身份及业务握手完成、设备端验证并接受有效租约时 | 立即停止控制并进入 `Closed`；网络中断不得延长 |
| 会话空闲 | 120 秒 | 首次进入 `InputReady` 时，之后从最后一次有效用户操作重新计时 | 到期进入 `Closed`，释放控制资源；不得自动恢复旧会话 |

租约细则（硬性上限）：

- 租约最长 30 秒；**续签由被控端 Agent 每 10 秒向协调服务申请**，服务端重新检查设备身份、授权与撤销状态；**控制端不能自行签发或延长租约**。续签失败不延长原租约；**新租约只有验签通过后才生效**。
- **断网不停表**：网络断开不能暂停租约计时；本地单调时钟继续走，到期即强制停止控制。
- 到期强制停止：租约到期瞬间（`now >= lease_deadline`），设备端必须停止一切控制输入并释放逻辑按键状态，记录 `LEASE_EXPIRED`，进入 `Closed`；**无论当时网络是否连通，一律进 `Closed`**（F-01；此前“已断网进 `TransportLost` 可恢复”的条件分支已按裁决废止）。会话已处于 `Closed` 后再发操作，统一返回 `SESSION_EXPIRED`。`Closed` 不允许继续续签或恢复；重新连接必须创建新会话，重新完成身份验证和授权。
- 续期失败不自动降级为“无租约继续控制”；任何“先继续控制、稍后补续期”的设计均不批准。
- 时钟异常、服务端状态分裂、错误续签、本地进程重启等场景，须经专项验证才能声称满足上限（ADR-002 裁决 5）。

**“有效用户操作”定义**：必须是经过鉴别授权、实际接受的人工交互或明确授权的业务操作。心跳、视频帧、自动续签、后台轮询、任务状态查询**都不刷新空闲计时**。只看屏幕的用户可通过明确的“保持会话”交互续活，但自动播放画面不能无限续活。

**计时器相互关系**：

- 各计时器独立运行：连接超时与首帧超时不可互相重置；租约一旦生效，其本地单调时钟不会因为断网、重试或画面暂停而停止。
- 多个截止条件同时成立时，优先执行撤销、租约到期和显式终止等安全关闭条件。
- 续签时间与空闲时间不同：租约可在会话存续时每 10 秒续签，但不因续签而延长 120 秒空闲期限。
- 120 秒空闲限制只属于 QFCore v1 会话；以后 AI Operator 的任务运行期限、AI 批次期限、用户层登录会话期限均属于其他计时器，不能拿这些参数替换内核安全时钟。
- Nonce 保留另列，不算上述六个超时计时器：同一代次的 nonce 记录至少保留 300 秒，恰好达到 300 秒时仍不得重复使用，超过保留窗口才允许清理记录；旧代次消息无论 nonce 是否已清理都必须拒绝（见 §9）。

## 8. 错误码

| 错误码 | 触发条件 | 是否可重试 | 备注 |
|---|---|---|---|
| `AUTH_REQUIRED` | 缺少有效会话授权凭据，或凭据未出示 | 否（须重新授权后新建会话） | 不执行操作 |
| `DEVICE_REVOKED` | 设备身份已被撤销/吊销 | 否 | 设备须重新注册绑定 |
| `SESSION_EXPIRED` | 会话凭据过期、会话已 `Closed`、空闲超时 | 否（须重新授权） | **Closed 会话的任何操作一律此码**；到期瞬间用 `LEASE_EXPIRED`，到期之后用 `SESSION_EXPIRED`（F-01） |
| `INPUT_NOT_READY` | 未到 `InputReady` 即收到输入帧 | 可重试（待进入 `InputReady` 后由发送方重新发送，接收方不缓存） | 不缓存、不代执行 |
| `TRANSPORT_LOST` | 传输意外丢失 | 可走恢复流程（§11），非原地重试 | 进 `TransportLost` |
| `FRAME_TIMEOUT` | 连接超时或首帧超时 | 可重试（重新建连，新代次） | 见 §7 |
| `POLICY_DENIED` | 能力未授权、未知安全授权字段、策略拒绝 | 否（能力类须重新授权） | **不再作为帧解析错误的通用码**；未知安全授权字段一律此码，且不得据未识别字段执行任何授权 |
| `INCOMPATIBLE_VERSION` | 主版本不一致，或版本字段缺失/非法 | 否（须升级一端后重建连） | 见 §3 |
| `NONCE_REPLAY` | 重复 nonce、复用单次凭据（注册挑战/建连凭据） | 否 | 见 §9 |
| `SEQUENCE_VIOLATION` | 旧序号、序号不连续（控制通道） | 否（须重建连，新代次） | 见 §9 |
| `LEASE_EXPIRED` | 租约到期未续期（到期瞬间） | 否（须重新授权） | 到期强制停止，见 §7；到期之后的操作改用 `SESSION_EXPIRED` |
| `RECOVERY_DENIED` | 恢复时遇到**永久拒绝或不可恢复的安全策略拒绝**（身份伪造、设备解绑、账号授权撤销、用户拒绝许可） | 否（须重新授权后新建会话） | 恢复终止进 `Closed`；**临时失败绝不使用本码**（见 §11） |
| `FRAME_TOO_LARGE` | 单帧总长度超过 1 MiB，或 `message_type=CONTROL` 对应的内层 Control 消息编码后长度超过 65,536 字节（64 KiB；只约束内层 Control 消息，不约束整个 Envelope，不自动套用于 Handshake／Authorization／Error） | 否（须修正发送方后重建连） | **立即拒绝并关闭当前会话**，见 §2.2 |
| `MALFORMED_FRAME` | 长度为零、非法前缀、声明长度与实际消息不一致、帧结构无法解析、必填字段缺失 | 否 | **拒绝并关闭当前会话**，见 §2.2 |

QFCT 扩展码（撮合/剪贴板/音频/平台/产品等，如 `DEVICE_OFFLINE`、`UNAUTHORIZED`、`CLIPBOARD_FORMAT_UNSUPPORTED`、`AUDIO_UNAVAILABLE`、`INPUT_UNCONFIRMED`）不冒充 §8 冻结码，其与 §8 语义的映射登记在 `docs/ERROR-CODE-MAPPING.md`（2026-12-13 对齐补登）。

错误码使用规则：错误帧本身必须携带 `trace_id` 与 `session_id`（若有）；错误不得泄露密钥、凭据明文与内部实现细节；客户端收到不可重试错误后不得静默循环重试。

**模型错误映射（QFCORE-ADR-009 §八 U-14 完整版，文档侧冻结、模型实现由第二阶段完成，`e769bd0` 截止）**：`InputRejection` 枚举完整七项为 `SessionExpired`、`NotInputReady`、`LeaseExpired`、`GenerationMismatch`、`NonceReplay`、`SequenceViolation`、`PolicyDenied`。`accept_input()` 前置检查顺序固定为：**先判 Closed → `SessionExpired`；再判租约过期 → 进入 Closed → `LeaseExpired`；再判非 `InputReady` → `NotInputReady`**。`apply()` 事件入口也要有可明确映射为 `SESSION_EXPIRED` 的错误结果，不能只修 `accept_input()` 而留下另一条通道语义不一致。

**错误映射（QFCORE-ADR-013 §四.10，2026-11-22）**：恢复中设备证明验签发生永久策略拒绝时，`POLICY_DENIED` → `ReauthenticationRejected` → `Closed`（仅当处于 `Recovering` 时）。若永久策略拒绝发生在 `TransportLost`（尚未开始重鉴别），不得凭空发起 `ReauthenticationRejected`，改用已有的全局撤销事件（`AuthorizationRevoked` 或 `RecoveryAborted`）→ `Closed`。本映射的文档语义与 Rust 模型已由 A 线 G-13 修复对齐（`lib.rs` 已移除 `(TransportLost, ReauthenticationRejected)` 合法分支，`contract.rs` 的 `recovery_transfer` 同步拆分，回归测试 G-13-REAUTH-SOURCE 已落地；STATE-MACHINE-CONTRACT §2 与 ADR-007 §2.7.1 的六行转移表一致），待 11 月 24 日针对性再审确认。

## 9. 重放防护

三重判断，缺一不可：**nonce ＋ 序号 ＋ 会话代次**。序号分两个独立命名空间（QFCORE-ADR-009 §三）：

- `nonce`：每帧唯一的 128-bit 随机值。接收方在**当前会话代次内**保留已见 nonce 记录，**至少保留 300 秒**（`NONCE_RETENTION_SECS=300`）；**恰好达到 300 秒时仍不得重复使用，只有超过保留窗口（年龄 > 300 秒）才允许清理记录**；代次变更时旧记录失效（旧代次 nonce 不得在新代次复用）。旧代次消息无论 nonce 是否已清理都必须拒绝。
- `frame_seq`：本方向、本会话代次内严格连续，**首帧为 0**，校验规则 `incoming_frame_seq == last_frame_seq + 1`（首帧 0 允许）。
- `input_seq`：本方向、本会话代次内严格连续，**首条输入为 1**，校验规则固定为 `incoming_input_seq == last_input_seq + 1`。因此：首条输入 1 允许（满足其他授权条件）；1 → 2 允许；1 → 5 拒绝；2 → 2 拒绝；2 → 1 拒绝；新代次重新从 1 开始。序号溢出时不得回绕继续操作，应终止相关通道并重新建连。
- 会话代次：`generation` 不等于当前代次的帧一律拒绝；恢复后旧代次凭据失效（§11）。
- 拒绝规则：
  - 重复 nonce → 拒绝该帧，返回 `NONCE_REPLAY`；同一会话内累计 3 次重复 nonce，关闭会话（疑似重放攻击，fail-closed）。
  - 旧序号／跳号 → 拒绝该帧，返回 `SEQUENCE_VIOLATION`；不执行、不缓存；序号违规时不得执行输入，不得更新已接受序号，也不得将非法 nonce 当作成功输入的记录；真正的网络实现必须终止违规控制通道，禁止静默跳过缺失事件继续执行。
  - 单次凭据（注册挑战 60 秒、建连凭据 120 秒）复用 → 返回 `NONCE_REPLAY`。
- **危险操作不可在不确认执行状态下自动重放**：`file.write`、剪贴板写、文本提交、鼠标点击等操作，若执行状态未确认（未收到执行回执），断线恢复时**不得自动重放**；须由用户/发送方在新会话中明确重新发起，并重新授权校验。（`automation.execute` 在 v1 中已被禁止，不属于可执行操作，见 §5.1。）
- **0-RTT 硬线（R-0）：v1 控制通道禁用 0-RTT**——0-RTT early data 可被重放（RFC 9001／RFC 8470 的固有性质），而本规范的反重放依赖 128-bit nonce＋代次校验；握手与授权凭据绝不能出现在 0-RTT early data 里。Sprint 02 集成时必须显式关闭 0-RTT（或至少不把任何业务消息放进 early data，待握手完成后再发）；S-01 真实握手测试须包含“0-RTT 通道上无业务消息”的负向用例。来源：传输库选型评审 §四 4.2（R-0）；按 QFCORE-G1-001 §五文档同步要求落仓。
- 鼠标位移在 v1 中同样走可靠有序输入通道（§2.3），受 `input_seq` 严格连续校验。**只允许在分配 `input_seq` 之前合并尚未发送的鼠标位移**；已分配 `input_seq` 的位移事件不得无声丢弃——发送方在编号后丢弃位移事件，接收方会把正常丢帧误判为序号攻击（`SEQUENCE_VIOLATION`）。未来独立不可靠位移通道须有单独的序号、丢弃和过期语义，再立传输设计补充裁决（QFCORE-ADR-010 §二 D）。

## 10. 会话终止

三种终止事件，终态均为 `Closed`（除传输丢失走恢复路径外）：

| 终止事件 | 来源 | 动作 |
|---|---|---|
| 主动关闭 | 用户主动结束（任一端） | 双方进 `Closed`；释放全部会话资源；通知对端关闭帧 |
| 授权撤销 | 服务端/账号所有者撤权 | 拒绝续期与新授权；已建会话进 `Closed`；旧授权到期不得继续操作 |
| 传输丢失 | 网络意外断开 | 进 `TransportLost`（非终态）；立即停输入；可走 §11 恢复，恢复失败进 `Closed` |

- `Closed` 为终态：不接受任何后续操作帧，不接受“恢复旧会话”，须重新授权、从 `Created` 新建会话。**恢复是否更换 session_id（U-12，QFCORE-ADR-010 §四）**：

  | 情形 | session_id | generation |
  |---|---|---|
  | 第一次建立新会话 | 全新 128-bit 随机 ID | 1 |
  | 同一会话因网络中断，重新鉴别成功 | 保持原 ID | 旧值 +1 |
  | 同一会话恢复失败后再次临时重试 | 保持原 ID | 未经成功鉴别不得递增 |
  | 会话进入 Closed | 原 ID 永久终止 | 不再接受任何旧代次 |
  | Closed 后重新发起全新授权 | 生成全新随机 ID | 重新从 1 开始 |
  | Agent 进程重启并失去原安全状态 | 不恢复旧会话，创建全新 ID | 1 |
  | 账号主体或设备身份发生变化 | 必须创建全新会话，不准继承原授权 | 1 |

  此前本节“新 `session_id` 或同一 `session_id` 的新代次——实现二选一；v1 推荐新 `session_id`”的写法已按 ADR-010 废止：可恢复的传输中断沿用同一 `session_id`，Closed 后必须换新 ID。
- 安全前提：鉴权、缓存、重放保护与审计的有效会话身份必须至少绑定 (`session_id`, `generation`, `device_id`, `account_principal`)，不能单独凭一个 `session_id` 判断控制权。
- **生产 `session_id` 必须由操作系统安全随机源生成**。当前 Rust 模型使用进程内计数器，仅适用于测试，不得直接作为生产安全标识生成方式。
- 终止时必须释放：逻辑按键/鼠标按键状态、未确认输入队列、文件传输上下文、租约定时器。
- 终止帧须尽力送达，但不得以“等关闭确认”为名延迟本地停止：本地停止先行，关闭通知尽力而为。

## 11. 异常恢复

- 恢复入口：仅 `TransportLost` 可进入 `Recovering`；`Closed` 不可恢复。
- 恢复流程（必须全部满足，缺一不可）：
  1. 重新鉴别：重新出示设备身份证明（长期设备密钥不因此轮换），并重新验证账号授权与新的短期凭据；只有三者全部验证通过后，`ReauthenticationSucceeded` 才能使状态进入 `Authorized`。
  2. 获取有效授权：取得新的短期授权凭据；需要即时同意的设备必须重新获得用户许可；已明确允许无人值守访问的设备可按仍有效的授权策略自动获取新会话凭据。
  3. 新握手、新代次：`ReauthenticationSucceeded` 时 `generation += 1`，旧代次全部控制帧与未确认输入失效；必须再次执行 `ConnectRequested` 与新的握手，回到连接流程（`Recovering → Authorized → Connecting → TransportReady → FirstFrame → InputReady`）；`Authorized` 不允许直接执行输入；本次新租约必须在设备端接受有效租约后才允许进入 `InputReady`，不能把模型合成事件当成真实签发。
  4. 失败终态（QFCORE-ADR-009 §二 F-03；事件拆分按 QFCORE-ADR-010 §二 C）：

     | 事件 | 失败情形 | 状态 |
     |---|---|---|
     | `ReauthenticationFailed` | 暂时网络不可用、瞬时握手传输失败（仅临时失败） | `TransportLost`，消耗一次恢复次数 |
     | `ReauthenticationRejected` | 账号授权已撤销、设备已解绑、身份伪造、有效期过期、用户拒绝许可（身份／授权永久拒绝） | `Closed`，立即终止 |
     | `RecoveryAborted` | 用户主动取消恢复；或三次恢复尝试均失败 | `Closed` |
     | `LeaseExpired` | 恢复过程中租约到期 | `Closed` |

     不能把所有鉴别失败都当作“网络临时失败”，否则错误凭据可能无限循环尝试。`ReauthenticationFailed` 与 `ReauthenticationRejected` 是两个不同事件，不得合在一条“恢复失败／恢复被拒 → Closed”箭头里。

**错误码说明（QFCORE-ADR-013 §三.2，2026-11-22）**：`RECOVERY_DENIED` 仅用于永久拒绝或不可恢复的安全策略拒绝——身份伪造、设备解绑、账号授权撤销、用户拒绝许可，恢复终止，状态一律 `Closed`；更具体的设备撤销场景可保留 `DEVICE_REVOKED`，状态同样一律 `Closed`。暂时网络故障、短时握手传输错误**不发 `RECOVERY_DENIED`**，按 `ReauthenticationFailed` → `TransportLost` 及对应传输错误处理。三次尝试耗尽走 `RecoveryAborted` → `Closed`，原因记内部标识 `RECOVERY_EXHAUSTED`，**不新增线缆 `ErrorCode`**。恢复中租约过期优先 `LEASE_EXPIRED`／`SESSION_EXPIRED`。**临时失败绝不使用永久拒绝码。**
- 恢复次数与退避（QFCORE-ADR-009 §二 F-04，正式定数）：每次传输中断最多 **3 次**恢复尝试，延迟分别为 **1 秒、2 秒、4 秒**（第一次故障确认后 1 秒；第二次在第一次临时失败后 2 秒；第三次在第二次临时失败后 4 秒）。第三次失败立即 `RecoveryAborted → Closed`。**不允许同一故障反复重新开启三次计数**。任意时刻租约到期、撤销或身份明确拒绝，直接停止重试。后续如需增加抖动以防重连风暴，应通过安全评审后调整；不能由调用者自行无限重试。
- 恢复禁令：
  - 断线恢复**不得自动重放未经确认的鼠标点击、文本提交或危险操作**（§9）。
  - **必须释放旧会话的逻辑按键状态**：进入 `TransportLost` 时即合成释放全部逻辑按键/鼠标按键，防止“键卡住”；恢复后按键状态从空集重建，不得继承旧会话的按下状态。
  - 旧通道输入不可直接继续使用；旧 `frame_seq`／`input_seq` 序列号不得在新代次续用（新代次 `frame_seq` 从 0 重计，`input_seq` 从 1 重计）。

## 12. 与 v0 的关键差异

| 维度 | v0（历史草案） | v1（本规范） |
|---|---|---|
| 定位 | “不冻结、仅供设计讨论” | 第一版正式设计规范；仍非已发布的 Wire 1.0 |
| 帧 | 只列出推荐字段名 | 字段类型/语义、1 MiB 上限、长度先验后分配、拒绝规则、通道划分 |
| 版本 | 只有 MAJOR=0/MINOR=1 | 主版本拒绝、次版本协商、`INCOMPATIBLE_VERSION` |
| 身份 | 三主体不混同（一句话） | 三主体密钥/生命周期表、代次语义、凭据与设备密钥不混用、60/120 秒单次凭据 |
| 授权 | 能力列表 | 逐项校验规则、撤销传播 P99 ≤10 秒/租约兜底 30 秒、撤销后禁新建与续期 |
| 状态 | 7 态，撤销进 Closed | 9 态，新增 `TransportLost`/`Recovering`；区分意外断开与主动结束；Closed 终态拒绝操作 |
| 错误码 | 8 个列举 | 12 个必备＋2 个附加，各自触发条件与是否可重试 |
| 超时 | 未定义 | 连接/首帧/租约/空闲四类；租约 30 秒、10 秒续期、单调时钟、断网不停表、到期强制停止 |
| 重放 | “危险操作不可自动重放”（一句话） | nonce＋seq＋代次三重判断、nonce 保留 ≥5 分钟、旧序号拒绝、累计 3 次关闭会话 |
| 终止/恢复 | “禁止静默恢复” | 三种终止事件、恢复四步流程、恢复禁令、旧逻辑按键释放、新代次新握手；恢复固定落点 `Recovering → Authorized → Connecting`，最多 3 次、退避 1s/2s/4s（F-02～F-04） |
| 签名 | 无签名章节（§2.1 委托无下文） | 新增 §13 签名章节：字段表＋编码规则＋Rust 端正反向量方向；COSE_Sign1 封装，Ed25519 alg=-19 |
| 设备签名 | v1 前无设备签名章节 | v1 新增 §13.4 设备身份签名契约：COSE_Sign1 + ES256（alg=-7，已冻结，Q-11-1）、65 字节未压缩点公钥（0x04‖X‖Y）、kid = SHA-256（65 字节未压缩点）的 32 字节原始摘要（已冻结，Q-11-3）、DeviceProofPayloadV1 与 COSE Sig_structure 字节布局已冻结（Q-11-9）、挑战上下文隔离、与 §13.1 服务端 Ed25519（alg=-19）用途隔离；对应 proto `Handshake` 字段 12/13 |

## 13. 签名章节（QFCORE-ADR-009 §五批准方向；ADR-003 §2.6 的落点）

此前 PROTOCOL-v1 §2.1 只委托“签名前须有单独明确的规范化签名字节规范”，ADR-003 §2.6 也只有三点要点，双方互相委托、实际无人执笔（P0-4）。本节补齐签名章节；完整字段表与编码规则见 ADR-003 §2.8～§2.9，本节给出协议层必须遵守的要点。

### 13.1 签名封装选型

- 短期授权凭据的签名封装正式选用 **COSE_Sign1（RFC 9052）**，签名算法 **Ed25519**。
- 算法标识采用 RFC 9864 完全指定的 **Ed25519 标识 -19**；旧的多态 EdDSA 标识 **-8 已 Deprecated，不作新协议默认值**。
- **实现前须核验所选 COSE 库实际支持该标识；不支持时保持签名实现 OPEN，不得静默替换为其他算法。**
- 封装须固定：protected header、`kid`、detached payload 的处理、`external_aad`、RFC 9052 `Sig_structure` 的构造规则，确保签名方与验证方得到完全相同的字节。使用成熟密码库完成签名和验证，不自行拼装密码算法。
- **设备身份签名封装冻结（QFCORE-ADR-012，Q-11-1，2026-11-22）**：设备注册与建连挑战应答同样强制使用 **COSE_Sign1 + ES256（alg=-7）**，与 §13.4 的设备侧冻结保持一致。COSE_Sign1 + ES256 对设备身份同样强制：裸 r‖s 只是签名算法输出，不可直接作线缆挑战应答；非法封装拒绝，不回退为裸签名；其他签名算法 v1 拒绝，不自动协商或降级。冻结细节：protected header 采用 deterministic CBOR 编码，重复 header label 一律拒绝；`Sig_structure` 使用收到的原始 protected-header 字节构造，不得随意重新序列化 protected header 后再签名／验签；`external_aad = h''`（本次新增的协议决定，不是声称现有代码已实现）；unprotected header 为空，不接受安全关键字段覆盖。服务端 Ed25519（alg=-19）与设备 ES256（alg=-7）用途隔离不变（见 §13.4）。

### 13.2 规范化签名输入（禁止直接签 Protobuf 字节）

- **禁止直接使用普通 Protobuf 序列化结果作为签名规范化输入**。COSE_Sign1 只规定标准签名结构，不替 QFCore 定义哪些业务字段必须被签名，也不能消除不同 Protobuf 实现的语义差异。
- 签名输入由明确的业务规范化规则生成，对象为独立定义的 `AuthorizationPayloadV1`（完整字段表见 ADR-003 §2.8）：协议域与版本、签发者和密钥标识、账号、设备、会话、代次、能力集合、签发／生效／过期时间、一次性凭据 ID。
- 编码规则（见 ADR-003 §2.9）：UUID 等固定长度标识统一原始字节表示；无符号整数固定宽度大端编码；可变长字段固定规则长度前缀；能力名称只来自已定义枚举，编码前按固定顺序排列；重复能力、未知安全能力、缺少必需字段均拒绝；明确版本和用途域，防止设备注册签名被重新解释成会话授权签名。
- 未知安全授权字段一律拒绝（`POLICY_DENIED`），不得静默忽略，不得据未识别字段执行任何授权。

### 13.3 Rust 端正反测试向量方向（实现时提交，第二阶段模型线执行）

至少提交以下向量，固定输入得到固定规范化 payload 字节（可比对的字节测试向量）：

1. 固定输入得到固定规范化 payload 字节；
2. 相同授权对象重复编码字节完全一致；
3. 正确的测试签名可以通过验证；
4. 修改设备 ID、账号、能力、有效期或代次任一字段均验签失败；
5. 未知安全字段、重复能力、错误算法、错误密钥标识均拒绝；
6. 修改 detached payload 或签名结构任一受保护部分，均验证失败。

向量随 `.proto` 变更同步更新；跨语言验证（Windows / Flutter / Web）另列未完成，不得以 Rust 端通过冒充四端通过。ADR-003 已由 QFCORE-ADR-016（2026-11-22）改判 APPROVED (DESIGN)；规范化编码、实现测试以及后续跨语言互通门禁仍由 G2（12 月 3 日检查）以实际证据验收。

### 13.4 设备身份签名契约（QFCORE-ADR-011，2026-11-21；QFCORE-ADR-012，2026-11-22）

本节规定 Windows 设备长期身份的挑战签名。适用范围：设备注册挑战应答与建连挑战应答（见 `DEVICE-REGISTRATION-AUTH-v1.md`“注册流程”“建连挑战”“挑战上下文隔离”三节）。本节为已冻结的字节级契约（QFCORE-ADR-012 Q-11-1／Q-11-2／Q-11-3／Q-11-4／Q-11-8／Q-11-9，2026-11-22，审查基线 c284719）；已决项上的待确认标记已全部删除。**真实设备签名、私钥保护与跨平台验证未实现，由 Sprint 02 G2 把关**（见 §14）。

- **封装与算法（已冻结，Q-11-1）**：设备注册与建连挑战应答统一强制使用 **COSE_Sign1 + ES256（alg=-7）**。裸 r‖s 只是签名算法输出，不可直接作线缆挑战应答；非法封装拒绝，不回退为裸签名；其他签名算法 v1 拒绝，不自动协商或降级。COSE 保护头须含 `alg=-7` 与 `kid`，且保护头内的 `alg` 须与 proto `Handshake` 字段 12 一致、保护头内的 `kid` 须与字段 13 一致，不一致即拒绝（`POLICY_DENIED`）。
- **签名编码（已冻结，Q-11-8）**：ES256 签名为 **64 字节 R‖S 定长拼接（R 在前、S 在后，R、S 各 32 字节大端定长，非 DER 编码）**（RFC 9053），验签端按同一格式解析。不得使用 ASN.1 DER 编码的 ECDSA 签名；收到 DER 编码签名一律拒绝（`POLICY_DENIED`）。与 ADR-004 B.4 的 `NCryptSignHash` 输出 r‖s 口径一致：Windows 端 `NCryptSignHash` 输出即为此 R‖S 拼接格式，服务端验签侧按同一格式解析；拼接顺序与字节长度须在 Sprint 02 G2 真机验证时再核对（ADR-004 B.4 原文要求）。ECDSA 签名在不同运行中不要求字节相同，固定比较的是规范化 Payload、protected header、Sig_structure 与验签结果。
- **规范化签名输入（已冻结，Q-11-9）**：禁止直接对 Protobuf 序列化结果签名（同 §13.2）。COSE_Sign1 的 detached payload 即为按下述规则生成的规范化签名输入字节；签名方与验签方须按同一规则重建该字节，再按 RFC 9052 `Sig_structure`（context `"Signature1"`、protected header、detached payload）构造验签输入。规范化签名输入定义为：

  `DeviceProofPayloadV1 = LP4("qfcore.device-proof.v1") || LP4(purpose) || nonce[16] || LP4(UTF8(device_id)) || U64_BE(generation) || kid[32]`

  其中 `LP4 = 4 字节大端长度＋原始字节`；`purpose` 为 `"registration"`（注册）或 `"connection"`（建连），二者之一，不得缺省、不得用自由文本；注册 `generation = 0`（专用于注册，不代表存在 generation=0 的活跃会话），建连 `generation >= 1`（实际会话代次）；`nonce` 恰好 16 字节，由受信任协调服务签发；`device_id` 为被控设备标识 UTF-8 字节，须与注册记录一致；`generation` 为 8 字节大端无符号整数（`U64_BE`）；`kid` 为 32 字节原始摘要字节（见下）。`qfcore.device-proof.v1` 是本次新冻结的签名用途域，不是 kid 哈希的一部分。缺任一字段即拒绝。注册挑战签名只能用于注册，建连挑战签名只能用于建连，不得互相解释。**注意**：此处的 `LP4` 只是签名载荷内部的长度编码约定，不能仅因它与网络帧长度前缀同为 4 字节大端，就视为网络 framing 自动定稿；网络 framing 以 §2.2 的 QFCore Control Framing v1 规则块为准（QFCORE-ADR-015 §三）。
- **挑战记录绑定（已冻结，Q-11-9）**：建连时服务端挑战记录须绑定本次 `session_id`、账号主体、设备身份、代次、有效期和已消耗状态；验证时先核对挑战记录与本次会话上下文，再执行密码学验签；不能只验签名有效就认定请求属于正确会话。注册没有已建立的会话，`generation=0` 是注册证明专用值，不能被解释为 PROTOCOL v1 的合法活跃会话代次；正常会话仍从 1 开始（见 §4）。
- **COSE 结构（已冻结，Q-11-1／Q-11-9）**：protected header 固定为 deterministic CBOR `{1: -7, 4: kid[32]}`；`external_aad = h''`（本次新增的协议决定，不是声称现有代码已实现）；`Sig_structure = CBOR(["Signature1", bstr(protected_header), h'', bstr(DeviceProofPayloadV1)])`；`digest = SHA-256(Sig_structure)`；`signature = NCryptSignHash(P256_key_handle, digest)`；`wire_signature = COSE_Sign1(protected, unprotected={}, payload=null, signature=R‖S)`；外层 CBOR tag 18。Windows 端对完整 Sig_structure 做 SHA-256 后调 NCryptSignHash，不得签错原始对象。protected header 采用 deterministic CBOR 编码，重复 header label 一律拒绝；Sig_structure 使用收到的原始 protected-header 字节构造，不得随意重新序列化 protected header 后再签名／验签。unprotected header 为空，不接受安全关键字段覆盖。
- **公钥格式与 kid 绑定（已冻结，Q-11-2／Q-11-3）**：设备公钥为 **65 字节未压缩点（0x04‖X‖Y）**，X、Y 各 32 字节大端。kid（`device_key_id`）为**设备密钥指纹 = SHA-256（65 字节未压缩点 0x04‖X‖Y）的 32 字节原始摘要**，不加其他前缀、后缀或域分隔；不包含 Windows 的 8 字节 ECC BLOB 头。Windows EccPublicBlob → SEC1 转换规则：输入 72 字节 `EccPublicBlob`（8 字节头 Magic + cbKey，后接 32 字节大端 X、32 字节大端 Y），输出 65 字节 `0x04‖X‖Y`；转换器必须检查：Blob 总长度恰好 72 字节；`dwMagic` 对应 `BCRYPT_ECDSA_PUBLIC_P256_MAGIC`；`cbKey` 等于 32，按 Windows 原生结构布局解析头部；X、Y 均为各 32 字节大端整数；目标公钥是 P-256 曲线上的有效非无穷远点，由成熟密码库检查；不把 8 字节 Blob 头加入 hash，也不把整个 72 字节 Blob 当作设备指纹。注册时登记公钥与 kid；每次验签须同时核对 kid 与公钥指纹——kid 须等于 SHA-256（登记公钥）的摘要，且签名须能以该公钥验证；不允许仅凭客户端自报的 kid 就接受设备身份，必须与受信任注册记录及签名验证结果一致。真实公钥提取与 Rust 互通留 Sprint 02 G2 验证。
- **proto 对应（已冻结，Q-11-4）**：设备挑战应答须同时携带算法标识与 kid，对应 proto `Handshake` 字段 12 `int32 device_signature_alg`（COSE 算法值，v1 只允许 -7）与字段 13 `bytes device_key_id`（kid，即设备密钥指纹，与 C 线同步新增）。字段 12 为 proto3 普通 `int32`（非 `optional`），**缺失时线缆层默认值为 0；0 不是 -7，缺失与显式非法值同样拒绝（`POLICY_DENIED`），不要求 `optional`**；与 G-09 版本字段不同——版本 0 合法故需 `optional` 区分显式 0 与缺失，签名算法 0 始终非法。字段 13 kid 为 32 字节。验签前同时要求 `device_signature_alg == -7`、`device_key_id.length == 32`、COSE protected `alg == -7`、protected `kid == device_key_id`，任一失败均拒绝，不调用备用算法验签。字段 13 缺失、或任一值与登记记录不符，均按验签失败处理。
- **验签规则**：算法不符（字段 12 ≠ -7）、kid 不符、公钥指纹不符、用途域不符（签名用途与本次流程不一致）、规范化输入字段缺失、挑战记录与本次会话上下文不符，**一律 `POLICY_DENIED`，不得静默忽略、不得降级猜测、不得按缺省用途或缺省算法补全**。验签失败不泄露密钥与凭据明文。
- **与 §13.1 的用途隔离**：§13.1 的服务端短期授权签名（COSE_Sign1 + Ed25519，alg=-19）与本节的设备身份签名（COSE_Sign1 + ES256，alg=-7）**用途隔离、不得混用**：两者密钥不同、kid 不同、用途域不同、验证策略不同。设备注册／建连签名不得被重新解释成会话授权签名，反之亦然；任一签名以另一用途的算法标识（-19／-7）出现时，验签方一律拒绝。
- **证据边界**：COSE 封装、kid 定义、规范化签名输入与 COSE Sig_structure 字节布局已冻结（QFCORE-ADR-012，2026-11-22）。G2 待验项：真实公钥提取与 Rust 互通（Q-11-2）、Windows NCryptSignHash 实际输出与 Rust 验签互通（Q-11-8）、`device_identity_ecdsa_p256` 测试分组（Q-11-7）。本节所依据的实测证据仅为四次 Windows Server 2022 软件 KSP 测试（P-256 建密钥／签名／验签成功、Export Policy = 0、.NET 公钥导出成功／私钥导出被拒）；自写探针的 NCryptExportKey 导出结果全部废止（QFC-KSP-TOOL-001），不得作为本节的验收依据；TPM 未测试（QFC-KSP-TPM-001，OPEN / NOT_TESTED）。Ed25519 在本测试环境软件 KSP 下不受支持（0x80090029），不得在设备身份路径中强制要求 Ed25519。

- **QFCORE-ADR-013 确认（2026-11-22，v2 §三.4／§三.5，不重议、不改动）**：字段 12 `device_signature_alg` 仍为 proto3 普通 `int32`（缺失得默认值 0，唯一允许值 -7；缺失、0、-19 及其他非法算法均拒绝，须与 COSE protected header 的 alg=-7 一致），本节、core.proto 字段 12 注释与 ADR-004 B.4 三处一致，已核对无改动；`external_aad = h''` 保持不变。**不得把字节级设计已冻结写成 Windows↔Rust 签名互通已通过**：真实签名、私钥保护与跨平台验证未实现，仍由 Sprint 02 G2 把关（见 §14）。

## 14. 本规范不承诺的事（G1 门禁边界）

- 本文档是**设计规约与模型测试**，不是真实网络实现；契约测试通过不等于安全通信完成。
- 已实现（2026-12-13 对齐更新）：QFCT 线格式（§15）、QUIC 传输、租约续期与到期自停、撤销落盘、断线恢复代次、故障注入与长稳测试。仍未实现/未验证：真实账号权威绑定、生产 TLS 真证书（ALPN 已全仓 qfcore/1）、透明中继默认切换（阶段3接线已落地、默认终止式）、Windows 真机服务与隐私锁物理确认、正式审计。
- 版本门禁未在真实网络入口实现：§3／§3.1 的版本策略只在 Rust 契约模型中实现并测试（G-09）；实际 Envelope／Handshake 接收入口的强制检查留 G2（12/03），未实现前不得声称真实网络版本门禁已生效。
- 未冻结、须 ADR-003～ADR-007 审查：序列化格式、密钥轮换、QUIC/WebRTC 分界、LEA/USH 映射、断开重授权细节。
- 未交付、属 Sprint 01 Day 8 清单：最小信任模型、密钥生命周期 ADR（ADR-004）、设备授权与撤销测试计划。
- 11 月 24 日设计审查、11 月 26 日 G1 门禁复核前，任何“v1 已完成安全协议”的说法均不成立。
- **设备身份真实签名、私钥保护与跨平台验证未实现**：§13.4 与 `DEVICE-REGISTRATION-AUTH-v1.md` 的设备签名契约只是设计规范，真实设备签名、私钥保护（软件 KSP 句柄签名、机器密钥 ACL、越权拒绝）与跨平台验证（Windows 签名由 Rust 端验签）均未实现，**由 Sprint 02 G2 把关**；设计批准（ADR-004 由 OPEN 改为 APPROVED（DESIGN））不覆盖生产能力，**不得冒充设计批准已覆盖生产能力**。

## 附录 A：契约测试矩阵（对应 `crates/qfcore-protocol/tests/protocol_v1_contract.rs`）

| 编号 | 规则 | 测试 |
|---|---|---|
| C-01 | 版本兼容矩阵 | 主版本不一致拒绝；次版本向下协商；同版本通过 |
| C-02 | 帧长度上限 | 声明长度 >1 MiB 拒绝；0 长度拒绝；边界值通过 |
| C-03 | frame_seq / input_seq 单调性 | 严格连续通过；旧序号拒绝；跳号拒绝（frame_seq 首帧 0，input_seq 首条 1，各自独立） |
| C-04 | nonce 窗口 | 重复 nonce 拒绝；保留 300 秒后过期（恰好 300 秒仍不得复用，超过窗口才可清理）；代次变更旧记录失效 |
| C-05 | 租约到期 | 单调时钟语义；30 秒到期强制停止；10 秒续期点；断网不停表 |
| C-06 | 错误码映射 | 12 个必备错误码各自触发条件与可重试性 |
| C-07 | 恢复后旧代次失效 | 旧代次凭据/帧拒绝；新代次 frame_seq 从 0、input_seq 从 1 重计 |
| C-08 | 单次凭据有效期 | 注册挑战 60 秒、建连凭据 120 秒过期拒绝 |

## 15. QFCT 线格式登记（2026-12-13 对齐补登）

实现线格式为 QFCT（`crates/qfcore-session/src/wire.rs`，三端唯一）：载荷 = 魔数 `QFCT` ‖ 版本 u8（=1）‖ 类型 u8 ‖ 字段；整数大端，字符串/字节串 u32 长度前缀，能力表 `u32 count ‖ u8 each`（1 view.desktop、2 input.keyboard、3 input.pointer、4 clipboard.read、5 clipboard.write、6 file.read、7 file.write、8 automation.execute 保留永不可授予、9 audio.listen）。未知类型/版本拒绝不降级（`MALFORMED_FRAME`／`INCOMPATIBLE_VERSION`）。会话层消息头为 tag u16 ‖ seq u64，tag 等于 QFCT 类型号；握手 Envelope 走控制通道保留 tag 100，透明中继密钥交换帧走保留 tag 101（非 QFCT 类型）；接收端校验 tag 与 QFCT 类型号相等，保留类型 8 与未知类型终局拒绝。通道四条：控制（0）、媒体（1，唯一可丢）、输入（2）、文件（3），各占一条 QUIC 双向流，QoS 优先级控制 30＞输入 20＞媒体 10＞文件 0。单帧上限 1 MiB，控制通道载荷子上限 64 KiB。

类型号登记（1..=47，新增顺延并同步已知类型表/本文档/测试/错误码映射）：1 AUTH_REQ、2 AUTH_OK、3 ERROR、4 LIST_REQ、5 LIST_RESP、6 OPEN_REQ、7 OPEN_OK、8 CHANNEL_HELLO（保留）、9 DESKTOP_FRAME、10 KEYFRAME_REQ、11 INPUT_EVENT、12 RELEASE_ALL、13 FILE_LIST_REQ、14 FILE_LIST_RESP、15 FILE_GET_REQ、16 FILE_MANIFEST、17 FILE_CHUNK、18 FILE_DONE、19 FILE_PUT_REQ、20 FILE_BITMAP、21 FILE_ACK、22 REGISTER_REQ、23 REGISTER_CHALLENGE、24 REGISTER_PROOF、25 REGISTER_OK、26 HEARTBEAT、27 SESSION_OFFER、28 OFFER_RESPONSE、29 SESSION_CLOSE、30 SESSION_CLOSED、31 LEASE_RENEW_REQ、32 LEASE_RENEW_OK、33 RECOVER_REQ、34 RECOVER_OK、35 SESSION_TRANSPORT_LOST、36 DESKTOP_FRAME_CHUNK、37 CLIPBOARD_GET_REQ、38 CLIPBOARD_SET_REQ、39 CLIPBOARD_DATA、40 CLIPBOARD_SET_OK、41 AUDIO_START_REQ、42 AUDIO_STOP_REQ、43 AUDIO_FRAME、44 AUDIO_START_OK、45 DISPLAYS_CHANGED、46 SELECT_DISPLAY、47 INPUT_RECEIPT。字段布局以 wire.rs 模块头表为准。

QFCT 版本字节 1 是线格式版本，不代表 Wire Protocol 正式 1.0（仍实验 0.1，§0）；QFCT 入冻结协议与否随正式合同决定，本节只登记现状，不追认升格。

# ADR-003：控制信令序列化格式——Protobuf

| 项目 | 内容 |
|---|---|
| 状态 | **APPROVED (DESIGN)**（QFCORE-ADR-016，2026-11-22；基线 19ac28d；裁决全文 SHA-256 前 8 位 38f60919；设计批准，不是已实施） |
| QFCORE-ADR-009 | 2026-11-21 正式裁决：本 ADR 继续 **OPEN**（12 项全部 OPEN，0 项 APPROVED）。本次修订按 ADR-009 §四、§五写入最小 `.proto` 初稿、规范化签名规则与 COSE_Sign1 选型；未改 verdict。 |
| QFCORE-ADR-010 | 2026-11-21 正式裁决：本 ADR 继续 **OPEN**，未改 verdict。本次修订按 ADR-010 §二 A：实验主版本 0 合法、缺失版本字段非法，`Envelope`／`Handshake` 的版本字段改用 proto3 `optional` 标量（§2.4，字段编号不变，模型线同步实现）；Wire Protocol 不得提前宣布正式 1.0。 |
| QFCORE-ADR-013 | 2026-11-22 正式裁决（完整核验版 v2，B 线：协议与序列化）：本 ADR 继续 **OPEN**，未改 verdict。本次修订按 ADR-013 v2 §三.6 补解析安全契约（§2.10）、§四.10 补错误映射（§2.11）、§三.4 核对字段 12 一致性（§2.8 注释）。01 号期限 11/23、02 号 11/24 设计再审、12/03 G2 检查；真实解析器与恶意字节测试列入 G2。 |
| QFCORE-ADR-014 | 2026-11-22 针对性再审裁决（基线 f9d02fa）：本 ADR 继续 **OPEN**，未改 verdict。本次修订按 ADR-014 §四修正 §2.10.2 内层解析自相矛盾（`Envelope.payload` 不是不透明字节串，按裁定六步流程解析，见 §2.10.2a）与 §2.10.6 黄金字节向量（V-01～V-12 补齐完整输入 bytes、预期错误码、拒绝层次、“未执行授权”断言，状态 GOLDEN／DESIGN／NOT_EXECUTED）；同步 PROTOCOL-v1 §2.4（新增 R8）。02 号 11/24 再审、12/03 G2 在真实解析器上执行向量。 |
| QFCORE-ADR-015 | 2026-11-22 针对性再审第二轮裁决（基线 b4580ef）：本 ADR 继续 **OPEN**，未改 verdict。本次修订按 ADR-015 §三冻结 QFCore Control Framing v1（§2.10.5／§2.10.6、PROTOCOL-v1 §2.2 同文）、V-09 说明外层前缀预检查、V-10 更正 `FF FF 0F` 为 262,143 字节、V-01～V-12 标明 test_entrypoint、补 V-13 完整接收链负向向量；PROTOCOL-v1 首页同步 01 已 APPROVED (DESIGN)、02／03 仍 OPEN。真实生成代码与恶意字节测试继续列 G2，12 月 3 日检查。 |
| QFCORE-ADR-016 | 2026-11-22 第三轮针对性再审正式裁决（基线 19ac28d；裁决全文 SHA-256 前 8 位 38f60919）：本 ADR 由 OPEN 改判 **APPROVED (DESIGN)**；02 项关闭条件全部满足（Framing 契约跨文档一致、V-09／V-10 复核通过、V-13 独立字节检查通过、FULL_CHAIN 命名批准；Q-11-9 不适用）。真实生成代码与恶意字节测试继续列 G2，12 月 3 日检查；不需要第四轮审 02。 |
| QFCORE-G2-001 | 2026-11-22 G2 正式裁决 §四（Sprint 03 Q3，读法 B）：§2.5 的 64 KiB 上限按读法 B 定稿——只约束 `message_type=CONTROL` 对应的内层 Protobuf Control 消息编码后长度（≤ 65,536 字节），不约束整个 Envelope，不约束 Handshake／Authorization／Error；本次修订只改 §2.5 与 §2.10.5 的表述以写清该边界，不改 verdict（仍 APPROVED (DESIGN)）、不改数值、不放宽任何已实现限制。 |
| 日期 | 2026-11-20 |
| Sprint | Sprint 01（QFCore 0.1.0-alpha） |
| 负责人 | Muse／协议负责人 |
| 裁决依据 | QFCORE-ADR-002 裁决 4 第 ① 项（序列化格式） |
| 关联文档 | `docs/PROTOCOL-v1.md`（起草中）、`docs/PROTOCOL-v0.md`（历史草案）、ADR-004（密钥生命周期，另线负责）、ADR-005（传输分界）、ADR-007（断开重授权） |
| 检查点 | 2026-11-24 设计审查；2026-11-26 Sprint 01 安全门禁复核 |

> **状态说明**：本 ADR 已获设计批准（DESIGN），不是已实施；真实解析器与线缆测试属 G2。审查结论若为不通过，本 ADR 标记为 **REJECTED** 或 **OPEN**，相关实现**不得默认开始**，须按审查意见修改后重新送审。

> **代码托管平台待定**：代码托管平台待 GPT 重新裁决（ADR-001/ADR-002 平台决定变更中），裁决未回前不迁移。本 ADR 涉及 CI、代码仓库、放行路径的表述均保持平台中立，只写免费路线，不预设平台，不含任何平台专属配置。零花钱硬线：不走任何付费路线；分支保护缺口待 GPT 裁决免费替代路线，不走付费升级。

## 一、背景

QFCore 的控制信令要在四类端点之间互通：Rust 核心、Windows 原生端、Flutter 移动端、Web 浏览器端。信令须长期演进（加字段、加消息类型），同时满足：

1. **多语言互通**：同一条消息在 Rust、Windows 原生（C/C++/Rust FFI）、Dart（Flutter）、TypeScript（Web）下编解码结果一致。
2. **模式演进**：旧端能安全处理新字段，新端能安全处理旧消息；演进过程不静默改变语义。
3. **版本可拒绝**：不兼容的协议版本必须被明确拒绝（错误码 `INCOMPATIBLE_VERSION`），不得降级猜测、不得静默按旧语义执行。
4. **签名可验证**：授权凭据与签过名的控制消息必须有跨语言一致的验签依据。Protobuf 的线缆字节**不保证**在所有语言、版本和实现中相同，因此绝不能直接对 Protobuf 原始字节签名。
5. **资源有界**：被控端是普通用户设备，消息长度、解析开销必须有上限，拒绝超大消息导致的内存耗尽。

PROTOCOL-v0 只定义了 Rust 会话状态模型（`PROTOCOL_MAJOR=0`、`PROTOCOL_MINOR=1`），尚未规定线缆序列化格式；本 ADR 补齐这一缺口，是 PROTOCOL-v1 的前置决策。

## 二、决策

### 2.1 控制信令暂定 Protobuf（proto3）

- 所有控制信令（会话建立、授权、输入事件、文件操作、错误与状态通知）一律使用 **Protobuf proto3** 编码；`.proto` 文件是唯一的模式正本（single source of truth），各语言代码由 `protoc` 及官方/成熟插件生成，**禁止手写编解码与手写字段编号**。
- 视频帧载荷、文件数据块等大体积数据不在本 ADR 覆盖范围：它们走独立的数据通道（见 ADR-005），其分片与完整性语义由 PROTOCOL-v1 另行规定；但分片的控制头仍用 Protobuf。
- 字段命名用 `snake_case`，消息名用 `PascalCase`，枚举值从 0 起且 0 值必须为 `*_UNSPECIFIED`（未知/未指定），收到 0 值按“未指定”处理，不得按默认值猜测成有效语义。

### 2.2 未知字段处理

- **一般控制信令**：解析时忽略未知字段；本端作为中继/转发方转发消息时，须原样保留未知字段（round-trip），不得丢弃后转发，避免上游语义丢失。
- **承载授权、签名验证或权限决策的消息**（如授权凭据、能力授予、撤销通知）：出现任何未知字段即**拒绝整条消息**（错误码 `POLICY_DENIED` 或专用错误码，由 PROTOCOL-v1 定），不得忽略后继续执行。理由：安全决策消息的语义必须完全已知，忽略未知字段等于接受了未理解的授权含义。
- 未知枚举值一律按“未知”处理：非安全消息可忽略该字段；安全决策消息拒绝。
- **硬性规则（QFCORE-ADR-013 01，见 PROTOCOL-v1 §2.4，完整契约见本文件 §2.10）**：未知**安全**字段一律拒绝整条消息（`POLICY_DENIED`），不得忽略、不得按默认值放行、不得执行其中任何部分授权；应唯一的安全字段重复出现即拒绝；安全字段检查在解析时执行、在验签与授权决策之前。所谓“安全字段”，凡参与身份、授权、签名验证、能力、撤销、会话代次或版本判断者皆是；不确定是否安全时一律按安全字段处理。

### 2.3 字段编号永久保留

- 字段编号一经发布即**永久保留、永不复用**。删除字段时在 `.proto` 中用 `reserved <编号>;` 和 `reserved "<原字段名>";` 显式保留，禁止删除后把编号给新字段。
- 新增字段只能用全新编号，且必须为 `optional` 或带默认值的标量（proto3 语义下新字段对旧端可安全缺省）；禁止把已有字段改类型、改 `repeated`、改 `oneof` 成员语义；禁止重命名已发布字段的语义而不改编号（重命名仅允许纯改名且须在评审中注明）。
- 每次 `.proto` 变更须附带兼容性说明（向前/向后兼容结论），由 11 月 24 日设计审查确认。

### 2.4 版本协商与版本拒绝

- 每条信封（envelope）携带 `protocol_major` / `protocol_minor`（与 PROTOCOL-v1 的文档版本区分：文档进 v1 不等于线缆协议已发布 1.0，见 QFCORE-ADR-002 裁决 2）。
- **版本字段采用 proto3 `optional` 标量**（QFCORE-ADR-010 §二 A，模型线同步按此实现；本文档只定设计，不改 `proto/qfcore/v1/core.proto`）：`Envelope.protocol_major = 1`、`Envelope.protocol_minor = 2` 与 `Handshake.protocol_major = 5`、`Handshake.protocol_minor = 6` 均改为 `optional uint32`，字段编号不变。接收方须用存在性判断（`has_protocol_major`／`has_protocol_minor`）区分“显式 0”与“字段缺失”，不得用“值是否为 0”代替存在性判断。
- **实验主版本 0 合法，缺失字段非法**：显式声明 `protocol_major = 0` 的消息是合法的实验版本消息（当前实验值 0/1），不得按“版本为 0 即非法”拒绝；`protocol_major`／`protocol_minor` 任一字段缺失时，一律按不兼容处理并拒绝（`INCOMPATIBLE_VERSION`）。此前本节“版本字段本身缺失或为 0（未指定）→ 按不兼容处理”的写法已按 QFCORE-ADR-010 废止，“为 0”与“未指定”不得混同。
- 主版本号不同 → **直接拒绝连接/消息**，返回 `INCOMPATIBLE_VERSION`，不得尝试按旧版解析、不得自动降级。
- 次版本号不同：仅当高版本是“纯新增可选字段”时才可互通；否则拒绝。是否可互通由 PROTOCOL-v1 的版本兼容表逐项规定，不由实现方自行判断。
- **Wire Protocol 不得因此提前宣布正式 1.0**：主版本升 1 须另行审查裁决。
- 正反测试（G-09，模型线执行，期限 11/23）：显式 0/1 的信封与握手必须通过版本检查；缺失任一版本字段的消息必须被拒绝并返回 `INCOMPATIBLE_VERSION`。

### 2.5 最大消息长度

- **内层 Control 消息硬上限（QFCORE-G2-001 §四，读法 B，已定稿）**：`message_type=CONTROL` 对应的内层 Protobuf Control 消息编码后长度不得超过 65,536 字节；Envelope 及其 4 字节网络帧前缀受 QFCore Control Framing v1 的 1 MiB 总上限约束。两种限制独立检查，任何一种超限均返回 FRAME_TOO_LARGE。上述 65,536 字节是内层 Control 消息的完整 Protobuf 编码长度（含字段 tag、长度 varint 与其他 Control 字段，不只是 `parameters`），不是整个 Envelope 的长度，也不是文件和视频数据块的长度。
- **不自动套用的消息类型**：Handshake／Authorization／Error 不自动套用 64 KiB 子上限，仍受外层 1 MiB（总线缆帧 `4 + L ≤ 1,048,576`）及各自字段限制约束；任何一类消息的限制都不得仅凭本节表述默示放宽或收紧。
- 超过上限的对端帧在解析前即拒绝并断开该会话（错误码 `FRAME_TOO_LARGE`，见 PROTOCOL-v1 §2.2／§8），不得截断后继续解析。
- 64 KiB 为 Sprint 01 设计取值，不是已验证的生产参数；PROTOCOL-v1 审查时可根据实测调整，但调整须重新送审，不得由实现方自行放宽。
- 文件传输、屏幕帧等大数据一律走分片数据通道，禁止把大块数据塞进单条控制消息来绕过上限。

### 2.6 签名对象：单独的规范化签名规范

- **禁止对 Protobuf 原始线缆字节直接签名或验签**。Protobuf 不保证不同语言、版本、实现产生相同的规范化签名字节，直接签原始字节会在跨语言验签时出现假阴性（合法签名被拒）或假阳性（语义不同但字节碰巧一致）。
- 签名对象须另行定义**规范化签名编码**（canonical signing encoding），写入 PROTOCOL-v1 的签名章节，其要点为：
  - 签名输入是“待签名字段的确定性编码”，与 Protobuf 线缆字节无关：字段按固定顺序排列、长度前缀明确、数值用固定宽度大端/小端之一（由 PROTOCOL-v1 定死）、字符串用 UTF-8、无 map 迭代顺序依赖；
  - 签名覆盖范围必须显式列出（会话 ID、会话代次、能力范围、有效期、nonce 等），缺失任一关键字段即验签失败；
  - 规范化编码本身须有跨语言测试向量（见 2.7），Rust、Windows 原生、Flutter、Web 四端对同一组输入必须算出完全相同的待签名字节。
- 授权凭据使用**经过验证的签名封装规范**：正式选用 **COSE_Sign1（RFC 9052）**（QFCORE-ADR-009 §五批准为正式设计选型），签名算法 Ed25519，内容为上述规范化编码的待签名字段（detached content 方式，不把载荷重复包进 Protobuf 内）。算法标识采用 RFC 9864 完全指定的 **Ed25519 标识 -19**；旧的多态 EdDSA 标识 **-8 已 Deprecated，不作新协议默认值**。**实现前须核验所选 COSE 库实际支持该标识；不支持时保持签名实现 OPEN，不能静默替换为其他算法。**封装还需固定 protected header、`kid`、detached payload 的处理、`external_aad` 和 RFC 9052 `Sig_structure` 的构造规则，确保签名方与验证方得到完全相同的字节。

### 2.7 跨语言测试向量

- 仓库内设立 `tests/vectors/`（或 PROTOCOL-v1 指定的等效位置），提供黄金测试向量，至少覆盖：每种控制消息的编解码往返、未知字段保留/拒绝、字段编号保留（旧编号复用即失败）、版本拒绝（主版本不同）、超长消息拒绝、规范化签名编码（同一输入四端字节一致）、COSE_Sign1 验签（含篡改后验签失败）。
- Rust、Windows 原生、Flutter、Web 四端在 CI 中必须跑同一套向量，**任一端失败即视为协议不互通**，不得以“某端暂缓”放行。
- 测试向量随 `.proto` 变更同步更新；向量文件本身纳入版本管理，变更须经设计审查。

### 2.8 最小 .proto 初稿（QFCORE-ADR-009 §五第一阶段）

- 唯一的协议模式正本：`proto/qfcore/v1/core.proto`（本次交付）。初稿至少包含五类消息：

| 类型 | 最低字段要求 | .proto 消息 |
|---|---|---|
| Envelope | 协议 major/minor、消息类型、请求 ID、会话 ID、代次、序号、载荷 | `Envelope`（`frame_seq` 首帧 0、`input_seq` 首条 1，各自独立；`generation` 初始 1） |
| Handshake | 双端身份、挑战、协议协商、请求的能力、响应结果 | `Handshake` |
| Authorization | 签发主体、账号、设备、能力范围、签发与有效期、一次性标识、签名封装 | `Authorization`（签名封装 COSE_Sign1，Ed25519 alg=-19） |
| Control | 输入类型、输入序号、参数、授权上下文引用 | `Control`（`input_seq` 严格连续，首条 1） |
| Error | 错误码、trace ID、session ID、可重试标记 | `Error` |

- 初稿可以先只实现 Rust 编解码，**不得宣称 Windows、Flutter 和 Web 已经兼容**；跨语言验证另列未完成。
- 字段编号必须唯一、稳定；变更字段语义需保留旧编号（`reserved`），未知授权字段必须拒绝，而不是静默忽略。
- **字段 12 一致性核对（QFCORE-ADR-013 v2 §三.4，不重议、不改动）**：`Handshake` 字段 12 `device_signature_alg` 仍为 proto3 普通 `int32`（缺失得默认值 0，唯一允许值 ES256 的 -7；缺失、0、-19 及其他非法算法均拒绝，须与 COSE protected header 的 alg=-7 一致），PROTOCOL-v1 §13.4、core.proto 字段 12 注释与 ADR-004 B.4 三处一致，已核对无改动；不要求改 `optional`，不改变字段编号。
- 能力名称只来自 `Capability` 枚举；`automation.execute` 不属于 v1 有效能力，编号 8 预留给未来独立自动化授权域（ADR-009 F-05），在 v1 中出现即拒绝。

### 2.9 规范化签名规则初稿（QFCORE-ADR-009 §五第二阶段）

签名输入对象为独立定义的 **`AuthorizationPayloadV1`**，与 Protobuf 线缆字节无关。完整字段表（按以下固定顺序编码，缺一不可）：

| # | 字段 | 类型与编码 |
|---|---|---|
| 1 | 协议域（domain） | 固定字符串 `qfcore.authorization.v1` 的 UTF-8 字节，长度前缀编码 |
| 2 | 协议版本 | `major`/`minor` 各固定宽度无符号整数大端编码（当前实验值 0/1） |
| 3 | 用途域（purpose） | 固定字符串 `session-authorization` 的 UTF-8 字节，长度前缀编码；**明确版本和用途域，防止设备注册签名被重新解释成会话授权签名** |
| 4 | 签发者（issuer） | 字符串 UTF-8 字节，长度前缀编码 |
| 5 | 密钥标识（kid） | 字符串 UTF-8 字节，长度前缀编码 |
| 6 | 账号（account_id） | 字符串 UTF-8 字节，长度前缀编码 |
| 7 | 设备（device_id） | 字符串 UTF-8 字节，长度前缀编码 |
| 8 | 会话（session_id） | 128-bit 原始字节表示（16 字节，无长度前缀） |
| 9 | 代次（generation） | 无符号整数固定宽度大端编码（8 字节）；初始 1 |
| 10 | 能力集合（capabilities） | 能力名称只来自已定义枚举；编码前按**固定顺序**（枚举编号升序）排列，数量＋逐项固定宽度大端编码；**重复能力、未知安全能力、缺少必需字段均拒绝** |
| 11 | 签发时间（issued_at） | Unix 毫秒，无符号整数固定宽度大端编码（8 字节） |
| 12 | 生效时间（not_before） | 同上 |
| 13 | 过期时间（expires_at） | 同上 |
| 14 | 一次性凭据 ID（credential_id） | 128-bit 原始字节表示（16 字节，无长度前缀） |

编码通则：

- UUID 等固定长度标识统一原始字节表示；无符号整数采用固定宽度大端编码；可变长字段采用固定规则的长度前缀（4 字节大端无符号长度＋字节内容）；字符串一律 UTF-8，无 map 迭代顺序依赖。
- **禁止直接使用普通 Protobuf 序列化结果作为签名规范化输入**。签名输入应由明确的业务规范化规则生成，且必须有可比对的字节测试向量（见 2.7 与 PROTOCOL-v1 §13.3）：固定输入得到固定规范化 payload 字节；相同授权对象重复编码字节完全一致；修改设备 ID、账号、能力、有效期或代次任一字段均验签失败；未知安全字段、重复能力、错误算法、错误密钥标识均拒绝；修改 detached payload 或签名结构任一受保护部分，均验证失败。
- COSE_Sign1 封装按 §2.6 与 PROTOCOL-v1 §13.1：protected header、`kid`、detached payload、`external_aad`、RFC 9052 `Sig_structure` 构造规则固定；Ed25519 alg=-19，实现前须核验所选 COSE 库实际支持该标识。

### 2.10 解析安全契约（QFCORE-ADR-013 §三.6，可实施，2026-11-22）

本节是 11 月 24 日设计再审要交的解析安全契约。**不把接入 prost 定为 11 月 24 日审批的绝对前置**，但契约本身必须先交；真实解析器（由 `.proto` 编译生成的解析器）与恶意字节测试列入 G2，12 月 3 日检查。现有模型测试（`signature.rs` 中人为设置未知安全字段标志会触发拒绝）是 Sprint 01 的有效部分证据，**不等于真实 Protobuf 安全解析已经完成**，不得以此宣称线缆解析安全已证明。

#### 2.10.1 未知字段如何发现

- 解析过程中必须保留或检查**原始字段编号**：解析器在读到每条字段时即记录其字段编号与线缆类型，并在解码完成前完成未知字段判定。
- **不能依赖已丢弃未知字段的对象做二次判断**：若解码后对象已丢失未知字段信息，事后无法凭空恢复——必须在丢弃发生前检查（见 §2.10.7 运行时选型约束）。
- 判定在单条消息解码完成、任何业务语义使用之前执行；判定失败即整条消息拒绝，不得先用已知字段做授权决策、再补查未知字段。
- 未知字段的判定依据是 `proto/qfcore/v1/core.proto` 中该消息的已知字段编号表（见 §2.10.2）；编号不在表内即未知，与其线缆类型、取值无关。

#### 2.10.2 检查层次（逐层检查，不得跳层）

| 层次 | 消息 | 已知字段编号 | 未知字段处理 |
|---|---|---|---|
| 信封层 | `Envelope` | 1–9 | 任一未知编号即拒绝（`POLICY_DENIED`）；信封承载版本／会话／代次，属安全消息 |
| 握手层 | `Handshake` | 1–13 | 任一未知编号即拒绝（`POLICY_DENIED`）；承载身份、挑战、算法与 kid |
| 授权层 | `Authorization` | 1–12 | 任一未知编号即拒绝（`POLICY_DENIED`）；承载能力、有效期与签名 |
| 控制层 | `Control` | 1–5 | 任一未知编号即拒绝（`POLICY_DENIED`）；承载输入事件与授权上下文引用 |
| 错误层 | `Error` | 1–5 | 任一未知编号即拒绝（`POLICY_DENIED`）；错误码驱动关闭／重试决策，须按安全消息处理 |
| 内层 | `Envelope.payload` 承载的内层消息 | 按 `message_type` 唯一确定 | **payload 不是不透明字节串**：它是内层 Protobuf 消息（Handshake／Authorization／Control／Error 之一）的完整字节，必须按 §2.10.2a 流程解析并逐字段检查；跳过内层检查即违反 R1 |
| 业务载荷 | `Control.parameters` | 按操作类型定义 | 按操作类型定义的不透明业务载荷；使用前仍须按对应操作规范做长度、格式与权限检查（见 §2.10.2a 步骤 6 注） |
| 签名封装 | `Authorization.signature`、`Handshake.challenge_response` | COSE_Sign1 结构 | 由严格 COSE 解析器处理（deterministic CBOR、重复 header label 拒绝）；**不得当作已验证的普通 bytes**，不适用本节的 Protobuf 字段表 |

**解析流程（QFCORE-ADR-014 §四直接裁定；实施时按此顺序执行，任一步失败即整条消息拒绝、不进入下一步）：**

1. **校验帧长度与资源预算**（§2.10.5，QFCore Control Framing v1）：先读 4 字节大端长度前缀 `L`——`L = 0`、截断或非法编码 → `MALFORMED_FRAME`；`L > 1,048,572`（总线缆帧 `4+L > 1,048,576`）→ `FRAME_TOO_LARGE` 并关闭会话；校验通过前不分配载荷缓冲、不开始解析。长度预检查在等待或分配超长载荷前就拒绝（见 V-09）。
2. **扫描／受限解析 `Envelope`**：逐字段读原始字段编号，信封层未知、重复、非法字段先拒绝（未知字段 `POLICY_DENIED`，重复的应唯一字段按 §2.10.4 拒绝）。
3. **根据 `message_type` 选择唯一内层消息类型**（Handshake／Authorization／Control／Error）；`message_type` 缺失、为 `UNSPECIFIED` 或未知枚举值即拒绝。
4. **检查并解析 `payload` 内的 Protobuf 消息**：按内层消息的已知字段编号表逐字段检查，未知、重复、非法字段即拒绝（`POLICY_DENIED`）；内层解析不完整、长度超出剩余字节即 `MALFORMED_FRAME`。
5. **COSE 验签、挑战核对与业务授权**：`Handshake.challenge_response` 与 `Authorization.signature` 由严格 COSE 解析器处理；任一前置失败均不进入此步。
6. **业务语义执行**：只有全部前置检查通过后，才执行能力授予、会话状态转移或输入操作。

注：`Control.parameters` 可继续作为按操作类型定义的不透明业务载荷，但使用前仍须按对应操作规范做长度、格式与权限检查；`Authorization.signature` 与 `Handshake.challenge_response` 不允许被当成已经验证的普通 bytes。**旧表述“`Envelope.payload` 是不透明字节串、不得当作 Protobuf 再解析”已按 ADR-014 撤销**——按该句字面执行会把内层授权消息当成未经检查的 bytes，违反 R1。

#### 2.10.3 未知枚举值

- 安全决策字段出现未知枚举值即拒绝整条消息（`POLICY_DENIED`），不得按默认值、不得按最接近值、不得忽略该字段后继续。
- 适用字段：`Envelope.message_type`、`Handshake.requested_capabilities`／`Authorization.capabilities` 中的能力枚举、`Control.input_type`、`Handshake.error_code`／`Error.error_code`。
- 非安全消息中的未知枚举值可忽略该字段（见 §2.2），但本模式五类消息均已按 §2.10.2 列为安全消息，实践中一律拒绝。

#### 2.10.4 重复字段与冲突

- 对身份、授权及签名相关的**应唯一字段**，同一消息内重复出现即拒绝整条消息（`POLICY_DENIED`），**不论两次值是否相同**——proto3 默认取最后一个值，不同解析器可能取不同值，不得把“取哪个”留给实现方自行决定。
- 应唯一字段清单：`protocol_major`／`protocol_minor`、`device_id`、`account_id`、`challenge`、`challenge_response`、`device_signature_alg`、`device_key_id`、`generation`、`session_id`、`issuer`、`key_id`、`credential_id`、`issued_at_unix_ms`／`not_before_unix_ms`／`expires_at_unix_ms`、`signature`、`input_seq`（`Control` 内）、`error_code`。
- `repeated` 字段（`requested_capabilities`、`capabilities`）的重复条目不是“字段重复”，按 §2.9 的能力集合规则处理（固定顺序、重复能力拒绝）。

#### 2.10.5 长度与深度限制

**QFCore Control Framing v1**（QFCORE-ADR-015 §三，已冻结；PROTOCOL-v1 §2.2 同文）：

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
- **先验证最大长度，再受限解析**：长度校验通过前不得分配载荷缓冲、不得开始解析；`message_type=CONTROL` 对应的内层 Control 消息编码后长度 > 65,536 字节同样 `FRAME_TOO_LARGE`（见 §2.5／PROTOCOL-v1 §2.2；该子上限只约束内层 Control 消息，不约束整个 Envelope，也不自动套用于 Handshake／Authorization／Error）。
- **嵌套深度**：本模式无嵌套消息字段，解析深度上限为 1（信封 → 内层消息）；任何声称更深嵌套的结构一律拒绝。
- **资源消耗**：单条消息解析须在长度上限内完成；长度前缀声明的内层长度超过剩余字节即 `MALFORMED_FRAME`，不得按声明长度分配缓冲；`repeated` 字段条目数受消息总长度约束，不得另设无界分配。

#### 2.10.6 实现层测试与非法字节测试向量清单

- 后续使用真实 `.proto` 编译后的解析器，对人工构造的非法线缆字节**直接测试**（G2，12/03 检查）；测试须在解析器层面构造非法字节、喂给真实解析器、断言拒绝码与“未执行任何授权”的结果，不得只测模型层的布尔标志。
- 后续使用真实 `.proto` 编译后的解析器，对人工构造的非法线缆字节**直接测试**（G2，12/03 检查）；测试须在解析器层面构造非法字节、喂给真实解析器、断言拒绝码、拒绝层次与“未执行任何授权”的结果，不得只测模型层的布尔标志。
- **状态：GOLDEN／DESIGN／NOT_EXECUTED**——以下 V-01～V-13 是完整、可重复运行的黄金字节样本（完整输入 bytes、预期错误码、拒绝层次、“未执行授权”断言四项齐全），不再是“测试向量设计清单”。G2 用真实解析器执行它们；执行前不得记为已通过。
- **向量生成与核对脚本（QFCORE-ADR-016）**：`crates/qfcore-protocol/tests/golden-vectors/build_vectors.py`（生成 BASE＋V-01～V-13 并独立解码自验）与 `verify_doc_hex.py`（从本文档提取十六进制原文与计算值逐字节比对，17 项全过）；两脚本均以仓库根相对路径解析，换机器、换执行者可复现。
- **test_entrypoint（QFCORE-ADR-015 §三）**：每条向量标明其测试入口，G2 不得把不同层次的输入不加区分地喂给同一个完整网络接收函数——
  - `FRAME_PREFIX`：测试外层帧长度预检查（仅 4 字节大端长度前缀）。
  - `ENVELOPE_PARSER`：测试已截取的 Envelope 字节（裸 Envelope 输入）。
  - `INNER_MESSAGE_PARSER`：测试指定类型的内层消息（裸内层 Protobuf 输入；括号内注明消息类型）。
  - `FULL_CHAIN`：测试完整接收链（长度前缀 → Envelope → 内层消息，沿链逐层通过、在指定安全层拒绝）。

**最小合法基线消息**（所有向量由此派生；固定输入、固定字节）：

- 最小合法 `Envelope`（101 字节）：`08001001180122100102030405060708090a0b0c0d0e0f102a101112131415161718191a1b1c1d1e1f203001380040004a3328003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf`（`protocol_major=0` 显式、`protocol_minor=1`、`message_type=1` HANDSHAKE、`request_id=01..10`、`session_id=11..20`、`generation=1`、`frame_seq=0`、`input_seq=0`、`payload`=下述 51 字节 Handshake）。
- 最小合法 `Handshake`（51 字节）：`28003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf`（`protocol_major=0` 显式、`protocol_minor=1`、`generation=1`、`device_signature_alg=-7`、`device_key_id`= 32 字节 kid `A0..BF`）。
- 最小合法 `Authorization`（158 字节）：`0a05636f6f726412102122232425262728292a2b2c2d2e2f301a07616363742d303122066465762d30312a101112131415161718191a1b1c1d1e1f2030013a010140e80748e80750d00f5a103132333435363738393a3b3c3d3e3f40624055555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555`（`issuer=coord`、`key_id=21..30`、`account_id=acct-01`、`device_id=dev-01`、`session_id=11..20`、`generation=1`、`capabilities=[1]`、`issued_at=1000`、`not_before=1000`、`expires_at=2000`、`credential_id=31..40`、`signature`= 64 字节 `0x55` 结构占位——不是有效 COSE 签名，授权步验签必须失败；本向量只测解析层拒绝）。
- 最小合法 `Control`（30 字节）：`080110011a040102030422104142434445464748494a4b4c4d4e4f502801`（`input_type=1`、`input_seq=1`、`parameters=01 02 03 04`、`authorization_context_ref=41..50`、`generation=1`）。

约定：时间戳取值（1000／2000）仅为结构占位，不作有效期断言；`kid` A=`A0..BF`、B=`C0..DF`（A ≠ B）；`request_id`／`session_id`／`credential_id` 取固定递增字节，收到方不得把固定测试值当成生产有效凭据。十六进制一律小写、无空格；`‖` 仅用于说明拼接关系，向量正文以完整十六进制为准。

- **V-01**（信封未知字段；test_entrypoint：`ENVELOPE_PARSER`）：输入（104 B）`08001001180122100102030405060708090a0b0c0d0e0f102a101112131415161718191a1b1c1d1e1f203001380040004a3328003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf980601`（最小合法 `Envelope` ‖ 未知字段 99 varint `98 06 01`，字段 99 标签 `(99<<3)|0=792`，值 1）。预期 `POLICY_DENIED`，整条拒绝。拒绝层次：信封字段扫描层（§2.10.2a 步骤 2）。断言：无能力授予、无会话状态转移、无输入执行。
- **V-02**（握手未知字段；test_entrypoint：`INNER_MESSAGE_PARSER`（Handshake））：输入（54 B）`28003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf980601`（最小合法 `Handshake` ‖ `98 06 01`）。预期 `POLICY_DENIED`，整条拒绝。拒绝层次：内层消息字段扫描层（§2.10.2a 步骤 4，Handshake）。断言：无能力授予、无会话状态转移、无输入执行。
- **V-03**（授权未知字段；test_entrypoint：`INNER_MESSAGE_PARSER`（Authorization））：输入（161 B）`0a05636f6f726412102122232425262728292a2b2c2d2e2f301a07616363742d303122066465762d30312a101112131415161718191a1b1c1d1e1f2030013a010140e80748e80750d00f5a103132333435363738393a3b3c3d3e3f40624055555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555980601`（最小合法 `Authorization` ‖ `98 06 01`）。预期 `POLICY_DENIED`，整条拒绝。拒绝层次：内层消息字段扫描层（§2.10.2a 步骤 4，Authorization）。断言：无能力授予、无会话状态转移、无输入执行。
- **V-04**（控制未知字段；test_entrypoint：`INNER_MESSAGE_PARSER`（Control））：输入（33 B）`080110011a040102030422104142434445464748494a4b4c4d4e4f502801980601`（最小合法 `Control` ‖ `98 06 01`）。预期 `POLICY_DENIED`，整条拒绝。拒绝层次：内层消息字段扫描层（§2.10.2a 步骤 4，Control）。断言：无能力授予、无会话状态转移、无输入执行。
- **V-05**（未知能力枚举；test_entrypoint：`INNER_MESSAGE_PARSER`（Authorization））：输入（158 B）`0a05636f6f726412102122232425262728292a2b2c2d2e2f301a07616363742d303122066465762d30312a101112131415161718191a1b1c1d1e1f2030013a016340e80748e80750d00f5a103132333435363738393a3b3c3d3e3f40624055555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555`（最小合法 `Authorization`，但 `capabilities` 字段 7 packed 内容为未知枚举 99：`3A 01 63`）。预期 `POLICY_DENIED`，整条拒绝。拒绝层次：枚举校验层（§2.10.3，内层解析步骤 4 内）。断言：无能力授予、无会话状态转移、无输入执行。
- **V-06**（签名算法字段重复且值冲突；test_entrypoint：`INNER_MESSAGE_PARSER`（Handshake））：输入（53 B）`28003001400160f9ffffffffffffffff0160006a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf`（最小合法 `Handshake`，但 `device_signature_alg`（字段 12）出现两次：先 `-7` 的 10 字节 varint `60 F9 FF FF FF FF FF FF FF FF 01`，再 `0` 的 `60 00`）。预期 `POLICY_DENIED`（重复的应唯一字段）。拒绝层次：重复字段层（§2.10.4，内层解析步骤 4 内）。断言：无能力授予、无会话状态转移、无输入执行。
- **V-07**（kid 字段重复且值不同；test_entrypoint：`INNER_MESSAGE_PARSER`（Handshake））：输入（85 B）`28003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf6a20c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf`（最小合法 `Handshake`，但 `device_key_id`（字段 13）出现两次：`6A 20` ‖ 32 字节 A（`A0..BF`）‖ `6A 20` ‖ 32 字节 B（`C0..DF`），A ≠ B）。预期 `POLICY_DENIED`（重复的应唯一字段）。拒绝层次：重复字段层（§2.10.4，内层解析步骤 4 内）。断言：无能力授予、无会话状态转移、无输入执行。
- **V-08**（版本字段重复；test_entrypoint：`ENVELOPE_PARSER`）：输入（103 B）`080008001001180122100102030405060708090a0b0c0d0e0f102a101112131415161718191a1b1c1d1e1f203001380040004a3328003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf`（最小合法 `Envelope`，但 `protocol_major`（字段 1）出现两次：`08 00 08 00` ‖ 其余字段）。预期 `POLICY_DENIED`（重复的应唯一字段；在版本判定前拒绝）。拒绝层次：重复字段层（§2.10.4，信封解析步骤 2 内）。断言：无能力授予、无会话状态转移、无输入执行。
- **V-09**（帧超长；test_entrypoint：`FRAME_PREFIX`）：输入（4 B）`00100001`（仅外层帧长度前缀，`0x00100001` = 1,048,577 字节；其后 0 字节载荷。1,048,577 > 1,048,572，故超过 QFCore Control Framing v1 的最大 Envelope 长度）。预期 `FRAME_TOO_LARGE`，立即拒绝并关闭会话。拒绝层次：帧长度校验层（§2.10.2a 步骤 1）。补充说明：本向量为外层前缀预检查——解析器应在等待或分配超长载荷前就拒绝，不得先等 1,048,577 字节到达、不得按声明长度分配缓冲。断言：不按声明长度分配缓冲、无授权执行。
- **V-10**（LEN 字段声明长度超出剩余字节；test_entrypoint：`ENVELOPE_PARSER`）：输入（7 B）`9a06ffff0f0000`（未知 LEN 字段 99，标签 `9A 06`，声明长度 `FF FF 0F`=262,143 字节——Protobuf varint 每字节低 7 位连续移位：127 + 127×128 + 15×16384 = 262,143；其后只跟 2 字节 `00 00`）。预期 `MALFORMED_FRAME`，拒绝且不按声明长度分配缓冲。拒绝层次：字段长度校验层——长度校验先于未知字段判定（声明长度与剩余字节不符时不进入字段语义解释）。注：本向量为字段级长度校验，在 Envelope 与内层消息解析器中同规则执行，G2 默认以 Envelope 解析器执行。断言：不按声明长度分配缓冲、无授权执行。
- **V-11**（设备签名算法非法值；test_entrypoint：`INNER_MESSAGE_PARSER`（Handshake））：输入（51 B）`28003001400160edffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf`（最小合法 `Handshake`，但 `device_signature_alg` = -19：`60 ED FF FF FF FF FF FF FF FF 01`，-19 的 10 字节 varint）。预期 `POLICY_DENIED`（唯一允许值 -7；-19 为服务端授权算法，不得用于设备签名）。拒绝层次：算法值校验层（§2.8／PROTOCOL-v1 §13.4，内层解析步骤 4 内）。断言：无能力授予、无会话状态转移、无输入执行。
- **V-12**（缺失版本字段；test_entrypoint：`ENVELOPE_PARSER`）：输入（99 B）`1001180122100102030405060708090a0b0c0d0e0f102a101112131415161718191a1b1c1d1e1f203001380040004a3328003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf`（最小合法 `Envelope` 去掉 `protocol_major` 字段 `08 00`）。预期 `INCOMPATIBLE_VERSION`（模型层 G-09 已有测试；G2 在真实解析器上重执行）。拒绝层次：版本存在性校验层（§2.10.2a 步骤 2 内，字段缺失非法）。断言：无能力授予、无会话状态转移、无输入执行。
- **V-13**（完整接收链负向向量；test_entrypoint：`FULL_CHAIN`，自 `FRAME_PREFIX` 进入，逐层通过 `ENVELOPE_PARSER`，在 `INNER_MESSAGE_PARSER`（Handshake）拒绝）：输入（108 B）`0000006808001001180122100102030405060708090a0b0c0d0e0f102a101112131415161718191a1b1c1d1e1f203001380040004a3628003001400160f9ffffffffffffffff016a20a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf980601`（完整输入 bytes = 4 字节大端长度前缀 `00000068`（L = 104）‖ 104 字节 Envelope ‖ 其中 payload 字段为 `4A 36` ‖ 54 字节 V-02 内层 Handshake；Envelope 本身与最小合法 Envelope 仅 payload 长度不同，`4A 33`→`4A 36`。由现有 V-02 包装得到，不推翻 V-01～V-12）。预期 `POLICY_DENIED`，整条拒绝。拒绝层次：内层消息字段扫描层（§2.10.2a 步骤 4，Handshake；外层前缀检查与 Envelope 检查均已通过，拒绝发生在内层解析层）。断言：帧长度预检查通过（104 在 1 ≤ L ≤ 1,048,572 内）、Envelope 层通过、内层 Handshake 未知字段 99 拒绝；无能力授予、无会话状态转移、无输入执行、无凭据签发；拒绝不泄露未知字段内容。

- 每条向量须同时断言：拒绝码正确、拒绝层次正确、会话未执行任何授权操作（无能力授予、无状态转移、无输入执行、无凭据签发）、拒绝不泄露未知字段内容；通过标准为 13 条全部通过。

#### 2.10.7 运行时选型约束

- **普通 Protobuf 解码库未必提供足够的未知字段发现能力**：若最终选用的运行时在解码后丢弃未知字段，该运行时**不得直接用于安全边界**。
- 安全边界必须使用能够保留／审查字段信息的解析方式，例如：保留未知字段的解析器配置、解码时检查原始字段编号的流式解析、或在业务解码前先做线缆级字段扫描；**不能在解码后凭空恢复已经丢失的信息**。
- 运行时选型（prost 或其他）在 G2（12/03）前确定；选型须书面证明其未知字段发现能力满足 §2.10.1，否则须在安全边界外加一层字段审查，不得以“库默认行为”放行。

##### 2.10.7.1 prost 接入决定（Sprint 03 L3，2026-11-22，最小兼容性证明已完成）

- **选定运行时**：prost **0.14.6**（`prost = "=0.14.6"`，版本锁定）＋ prost-build **0.14.6**（构建时生成，`crates/qfcore-protocol/build.rs`：`proto/qfcore/v1/core.proto` → `OUT_DIR` → Rust 消息类型；生成代码不提交；CI 从干净工作区重新生成并编译；`.proto` 改动触发重新生成；生成器须为 protoc ≥ 3.15，本地用 protoc 30.2，CI 在缺失时安装 protobuf-compiler）。`Cargo.lock` 锁定 prost / prost-build / prost-types 0.14.6。
- **证明结论（实测，见 `crates/qfcore-protocol/tests/s03_prost.rs` §A，7 项证明测试，prost 0.14.6）**：普通 prost 解码**不能**直接替代安全字段预扫描——
  1. 未知字段被静默丢弃：V-01 信封（未知字段 99）与 V-02 握手（未知字段 99）均解码为 `Ok`，解码后结构体与合法基线完全相同，重编码后未知字段消失（104 → 97 字节，其中 3 字节是字段 99，另 4 字节见第 5 条）。
  2. 未知枚举值不拒绝：V-05 授权（能力枚举 99）解码为 `Ok`，`capabilities == [99]`（枚举以原生 `i32` 存储）；同样，`Error.error_code = 99`、`Envelope.message_type = 99` 均可解码。
  3. 重复字段取最后一个值且无报错：V-06（`device_signature_alg` 先 -7 后 0）解码得 `0`；V-07（kid A 后 B）解码得 B；V-08（`protocol_major` 两次）无感知。两次值冲突在 prost 层完全不可见。
  4. 非法算法值可解码：V-11（`device_signature_alg = -19`）解码为 `Ok`，值为 -19——-19 是合法 int32，只有安全规则（仅 -7）能拒绝它，prost 不会。
  5. `optional` 存在性可区分（肯定结论）：显式 `protocol_major = 0` 解码为 `Some(0)`，缺失解码为 `None`；版本规则（显式 0 合法、缺失非法）在生成类型上可观测。
  6. 畸形线缆可拒绝（肯定结论）：截断消息、超长 varint（11 字节）、V-10（LEN 声明 262,143 字节、实到 2 字节）均解码失败；prost 不是完全无防护，只是防护不覆盖未知字段／未知枚举／重复字段。
  7. 黄金向量一致（附 proto3 编码规则）：生成类型解码 §2.10.6 最小合法消息得完全相同的字段值；Handshake／Authorization／Control 重编码与黄金字节逐字节一致；Envelope 重编码为 97 字节（黄金 101 字节）——差额 4 字节是 proto3 省略默认值的规则（显式编码的 `frame_seq = 0`／`input_seq = 0`，`38 00 40 00`），值仍解码为 0。往返相等是**语义相等**（结构体相等），不是字节相等；接收链不得以“重编码字节相等”作为验收条件。
- **检测方式（已落地，双层解析架构，见 `crates/qfcore-protocol/src/proto.rs`）**：长度与资源预算预检查 → 严格线缆安全扫描器（`frame.rs` 手写扫描器，未废弃，继续作前置安全控制，不再承担完整业务消息编解码）→ prost 生成类型解码 → COSE 验签／凭据消费／能力校验／状态机 → 业务执行。扫描器在任何 prost 对象存在之前、按原始字段编号判定未知／重复／非法枚举／非法算法；prost 解码只在扫描通过后运行。扫描器与 prost 的无分歧性质：扫描器通过的字节，prost 要么解码为相同字段值、要么因线缆类型不符而解码失败（fail-closed，永不静默重解释；见 §C 线缆类型不符测试）。
- **prost-reflect 评估（已评估，未采用）**：prost-reflect 0.16.5（最新稳定版，2026-11-22 实查）可通过动态消息／未知字段集保留并检查未知字段，技术上能满足 §2.10.1；但本线**不采用**，理由：扫描器已拥有未知字段检测能力并由 V-01～V-13 全量证明，引入 prost-reflect 等于再建第二套解码器（描述符依赖＋动态解码路径），与扫描器重复且增加受信代码量；prost-reflect 仅在扫描器被替换的那一天才需重评。若将来扫描器退役，须先以 prost-reflect 重做本节同等证明，否则不得替换。
- **生成器版本锁定与 CI 检查**：prost／prost-build 均以 `=` 锁定 0.14.6；protoc 版本须 ≥ 3.15（`optional` 字段）；CI（`.github/workflows/ci.yml`）在 `rust-checks` 与 `qfcore-sim` 两个 job 中先确认 protoc 可用（缺失则安装），再编译测试——干净工作区重新生成失败即 CI 失败。生成代码放 `OUT_DIR`、不提交；`.proto` 字段编号、类型或安全语义的任何变更走协议兼容审查（见本文件 §2.10.2／§2.10.6 与 G2 QFCORE-G2-001 §五）。

### 2.11 错误映射（QFCORE-ADR-013 §四.10）

- 恢复中设备证明验签发生永久策略拒绝时，`POLICY_DENIED` → `ReauthenticationRejected` → `Closed`（仅当处于 `Recovering` 时；见 PROTOCOL-v1 §8、§11）。
- 若永久策略拒绝发生在 `TransportLost`（尚未开始重鉴别），不得凭空发起 `ReauthenticationRejected`，改用已有的全局撤销事件（`AuthorizationRevoked` 或 `RecoveryAborted`）→ `Closed`。
- `RECOVERY_DENIED` 仅用于永久拒绝或不可恢复的安全策略拒绝；暂时网络故障、短时握手传输错误不发 `RECOVERY_DENIED`，按 `ReauthenticationFailed` → `TransportLost` 及对应传输错误处理；三次尝试耗尽走 `RecoveryAborted` → `Closed`，原因记内部标识 `RECOVERY_EXHAUSTED`，不新增线缆 `ErrorCode`（见 PROTOCOL-v1 §11）。

## 三、被否决的备选方案及否决理由

| 备选方案 | 否决理由 |
|---|---|
| JSON（纯文本信令） | 无模式、无字段编号稳定性：字段增删全靠约定，旧端易误读；数字精度、空值语义跨语言不一致；体积大、无内置未知字段规则。控制信令需要强模式演进纪律，JSON 给不了。 |
| MessagePack / 裸 CBOR（无模式） | 与 JSON 同类问题：无中心模式正本、无字段编号永久保留机制；CBOR 确定性编码虽可用于签名，但多语言代码生成与模式演进工具链远弱于 Protobuf，尤其 Flutter/Web 侧。 |
| Cap'n Proto / FlatBuffers | 零拷贝性能好，但跨语言（尤其 Web/Dart）成熟度与工具链弱于 Protobuf；版本演进与未知字段处理约定不如 Protobuf 完备；QFCore 首要约束是互通与安全，不是零拷贝性能。 |
| 手写二进制格式 | 无代码生成、无模式校验、无跨语言一致性保障；每加一个字段都要四端同步手改，极易出现编解码分歧；安全审计成本最高。 |
| 直接对 Protobuf 原始字节签名 | **明确否决**：Protobuf 不保证跨语言/跨版本/跨实现的规范化字节相同。直接签名会导致合法签名跨端验签失败，或语义不同的消息因编码差异被误认；签名对象必须用 2.6 的独立规范化编码。 |
| JWS（JSON Web Signature）作授权凭据封装 | 可用但非首选：JWS 基于 JSON/Base64url，与 Protobuf 信令栈多一套编码，且 JSON 数字/字符串语义仍有歧义空间；COSE_Sign1 为二进制场景设计、与本协议栈更贴合。JWS 保留为复核时的候选，若 ADR-004 审查改选 JWS，以复核结论为准。 |
| 不设最大消息长度（或仅靠传输层限制） | 拒绝：传输层限制不等于应用层语义边界；无应用层上限时，恶意或故障对端可用超大单消息耗尽被控端内存。必须有信封级硬上限。 |

## 四、后果与风险

- **正面**：四端共享同一模式正本，演进有纪律；版本拒绝与字段保留规则使旧端行为可预测；签名与编码解耦，跨语言验签有确定依据。
- **引入的依赖与成本**：各端须引入并锁定 Protobuf 运行时与代码生成插件版本（Rust `prost`、Dart `protoc_plugin`、TypeScript `protobuf-ts` 或等效成熟实现，具体选型由 PROTOCOL-v1 审查定）；生成代码须纳入 CI，不得提交过期生成代码。
- **残留风险**：
  1. 生成器版本差异仍可能导致编解码行为差异——用 2.7 的黄金向量在 CI 中卡住，任一端失败即阻塞。
  2. 未知字段“转发保留”与安全消息“遇未知即拒绝”两条规则并存，实现时容易混淆——须在 PROTOCOL-v1 中按消息类型逐项标明所属类别，并配负面测试。
  3. 规范化签名编码若定义不严密（如遗漏字段、顺序未定死），仍会复现“签名了但验签不一致”——签名章节须经 GPT 安全复核，且须有四端一致的测试向量才算通过。
  4. 64 KiB 上限与分片通道的边界若划分不清，业务方可能把大数据塞进控制消息——PROTOCOL-v1 须明确“控制消息禁载大块数据”的硬规则。
- **不做的事**：本 ADR 不规定密钥生成/存储/轮换（ADR-004）、不规定传输适配（ADR-005）、不规定断线恢复（ADR-007）；具体消息表见 `proto/qfcore/v1/core.proto`，签名章节见 PROTOCOL-v1 §13。

## 五、放行路径（按 QFCORE-ADR-002 裁决 4）

**ADR-003 → 兼容测试 → 架构复核。**

| 步骤 | 内容 | 完成标准 |
|---|---|---|
| 1. 本 ADR 设计审查 | 2026-11-24 前，GPT 架构与安全复核 | 审查通过，或标记 REJECTED/OPEN 后按意见修改重审 |
| 2. 兼容测试 | `.proto` 初稿、黄金测试向量、四端编解码往返、版本拒绝与超长拒绝负面测试 | 向量齐全且 Rust 端通过；其余三端向量就绪、可在 CI 中跑通（Sprint 01 内至少 Rust 端全绿，其余端按 PROTOCOL-v1 计划推进） |
| 3. 架构复核 | GPT 复核 PROTOCOL-v1 中的签名章节与版本兼容表 | 签名规范化编码、四端一致向量、版本拒绝规则三项均有书面结论 |
| 4. 门禁 | 2026-11-26 Sprint 01 安全门禁复核 | 本 ADR 状态为 APPROVED（或等效通过结论）方可进入 Sprint 02 的真实信令实现 |

**硬线**：未通过的 ADR 标记 **REJECTED** 或 **OPEN**，相关实现不得默认开始；任何实现方不得以“暂定方向”为由先行按本 ADR 写生产代码。

## 六、未闭合项

1. `.proto` 消息表初稿已交付（`proto/qfcore/v1/core.proto`，QFCORE-ADR-009 §五第一阶段）；Rust 编解码实现与黄金测试向量待第二阶段模型线提交；Windows / Flutter / Web 三端编解码与跨语言验证另列未完成，不得宣称已兼容。
2. 规范化签名编码的逐字段定义已写入 §2.9（`AuthorizationPayloadV1` 字段表＋编码规则）；可比对的字节测试向量与 Rust 端正反向量待第二阶段模型线提交（方向见 PROTOCOL-v1 §13.3）。
3. COSE_Sign1 已正式选型（ADR-009 §五批准，Ed25519 alg=-19）；实现前须核验所选 COSE 库实际支持该标识，不支持时保持签名实现 OPEN，不得静默替换。
4. 各端 Protobuf 生成器/运行时具体选型与版本锁定待 PROTOCOL-v1 审查定。
5. 64 KiB 上限为设计取值，待实测后复核，调整须重审。
6. 本 ADR 已由 QFCORE-ADR-016（2026-11-22，第三轮针对性再审，基线 19ac28d）改判 **APPROVED (DESIGN)**；规范化编码、实现测试以及后续跨语言互通门禁仍由 G2（12 月 3 日检查）以实际证据验收，不得以设计批准冒充已实现。QFCORE-ADR-014 §四关闭条件（内层解析规则修正＋完整黄金字节向量）已由前期修订落实。
7. QFCORE-ADR-015（2026-11-22，第二轮针对性再审，基线 b4580ef）：ADR-015 §三关闭条件（QFCore Control Framing v1 冻结、V-09 外层前缀预检查说明、V-10 更正为 262,143、V-01～V-12 标明 test_entrypoint、补 V-13 完整接收链负向向量、PROTOCOL-v1 §2.2 同文）已由前期修订落实；本 ADR 已由 QFCORE-ADR-016（2026-11-22）改判 APPROVED (DESIGN)；真实生成代码与恶意字节测试继续列 G2。
8. 版本字段存在性（QFCORE-ADR-010 §二 A）：`Envelope`／`Handshake` 的 `protocol_major`／`protocol_minor` 改为 proto3 `optional uint32`（§2.4，字段编号不变），由模型线在 `core.proto` 中落地并补 G-09 正反测试（期限 11/23）；本文档不直接改 `.proto` 文件。

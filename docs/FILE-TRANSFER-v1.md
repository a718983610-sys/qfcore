# QFCore 文件传输 v1（File Transfer v1）

- **状态：APPROVED (DESIGN)**——本文件是 Sprint 05 P0-1 线的设计文档。**QFCORE-ADR-030（2026-11-23，思考 3m45s）已裁决 D-01／D-02／D-04／D-07-TOCTOU 四项的技术方向**：D-01 方案 A 附条件批准、D-02 方案 A＋C 批准并 CLOSED (DESIGN)、D-04 否决 A 选 B（新增两枚线缆码）、D-07 方案 A 附条件批准；四项的正式结论已同步进本文件 §2.2／§4.3／§7.1／§7.4／§8.2／§8.3／§9 与 §14，**本文件整体仍 DRAFT，暂不整体批准**。**QFCORE-ADR-033（2026-11-23，针对性复核，最终裁决 LIMITED REWORK）**：D-01／D-02／D-04 实施落实待通过，D-07 通过；本线只落实 FT-033-01（接线契约，§2.3／§4.1／§4.3）与 FT-033-07（重试／版本门禁，见 PROTOCOL-v1 §3.1／§8），本文件整体仍 DRAFT，不改判。**QFCORE-ADR-034（2026-11-23，思考 3m16s，七项修正差异复核，Q1～Q8 全部通过）**：FT-033-01～FT-033-07 全部 CLOSED；本文件由 DRAFT 改判 **APPROVED (DESIGN)**（审查基线 feat/s06-filefix2 HEAD cfe644b）；D-01 DESIGN_CLOSED / ADAPTER_NOT_VERIFIED、D-02 CLOSED (DESIGN) / MODEL_MAPPING_VERIFIED、D-04 DESIGN_CLOSED / WIRE_MODEL_SYNCED / ADAPTER_VERIFIED（仅限本机适配器模型；QFCORE-ADR-041，2026-11-24）；D-03／D-05 仍 OPEN，D-06 仍 CLOSED (DESIGN)，D-07 仍 DESIGN_DECIDED / WINDOWS_OPEN_TIME_IMPLEMENTATION_NOT_VERIFIED；(a) 清单页编码验证已实测（回环层，见 §14.3）、(b) nonce／授权接线 OPEN（QFCORE-ADR-041：Q1-F1 仍 OPEN，方案（1）设计已批准、绑定实施已落地待复核，见 §14.2／§14.4）、(c) MALFORMED_FRAME 会话关闭消费点 CLOSED（本机适配器模型层；QFCORE-ADR-041，见 §14.2／§14.4）、真实端到端安全验收 NOT_PASSED——三处缺口阻塞真实文件传输端到端验收，不阻塞本次设计改判。
- **前置依赖**：QFCORE-ADR-027 已取回（2026-11-23；审查范围仅限 B-01 跨文件权限契约，唯一实质阻塞为 T-ISO-1 拒绝范围过宽）；QFCORE-ADR-028（2026-11-23，思考 1m42s）改判 ADR-006 APPROVED (DESIGN)，B-01～B-05 全部设计关闭，11 项 Verdict 11/11 通过。文件操作授权假设按 R-AUTH-9 特权路线（Agent → 受信任 QFCore 服务 → Broker）与 ADR-006 §2.5 矩阵；真实 Windows Agent 文件落点与负向测试仍在实施门禁验收。
- **依据**：`docs/PROTOCOL-v1.md`（帧格式、能力模型、会话／代次、恢复）、`docs/SESSION-AUTHORIZATION-v1.md`（短期授权、租约）、`docs/TRANSPORT-QUIC-ADAPTER-v1.md`（QUIC 适配器与帧搬运）、`docs/THREAT-MODEL.md` TH-06／TH-14 行（本文件只写映射，见 §13；**不改** `THREAT-MODEL.md` 与 `RISK-REGISTER.md`，那是协调人最后一步）。
- **范围**：只定义文件传输的协议语义与契约，不含任何实现代码、真实网络传输代码与密码学实现。实现线为 P0-2／P0-3／P0-4，按本文档实现前须先经设计审查。
- **非目标**：真实桌面控制（Sprint 04 G3，仍 BLOCKED）；透明中继真实 A↔R↔B 文件传输（BLOCKED，等 ADR-005 真实中继实验放行）；`automation.execute`（v1 永久禁止，见 §6.4）；隐私锁（Sprint 06）；AI Bridge／Operator 运行时（Sprint 09+）；多屏／DPI 真机实测（BLOCKED，只做设计，见任务书 P0-5）。

## 0. 术语

| 术语 | 含义 |
|---|---|
| 发送端（sender） | 拥有源文件、发出分块的一端 |
| 接收端（receiver） | 接收分块、落盘的一端 |
| 传输（transfer） | 一次文件传输，由一个 `transfer_id` 唯一标识，方向单向；双向传输 = 两次独立传输 |
| 清单（manifest） | 描述一次传输的全部元数据与每块哈希的结构，见 §2 |
| 已确认分块位图（confirmed bitmap） | 每传输一份位图，位 i = 1 表示第 i 块已收到且哈希校验通过，见 §8 |
| 临时文件（temp file） | 接收端落盘中的未完成文件，最终文件只在提交时原子重命名产生，见 §10 |

方向与能力的关系：控制器向设备传文件（上传）时，设备端执行写，需要设备侧会话具备 `file.write`；设备向控制器传文件（下载）时，设备端执行读，需要 `file.read`。能力校验在执行端做，见 §6。

## 1. 传输单元（定数）

以下全部为**定数**，实现不得自行改动；改动须经设计审查裁决。

| 常量 | 取值 | 说明 |
|---|---|---|
| `CHUNK_SIZE`（分块大小，载荷定数） | **32 KiB = 32,768 字节** | 每块载荷固定值，最后一块可不足一块 |
| `chunk.index` | u32，从 0 开始 | 块序号，严格连续，见 §3 |
| `chunk.len` | u32 | 本块实际载荷字节数；除最后一块外恒等于 32,768；最后一块 1 ≤ len ≤ 32,768；空文件无块 |
| `chunk.sha256` | `[u8; 32]` | 本块载荷字节的 SHA-256，见 §3 |
| `file_sha256` | `[u8; 32]` | 整文件字节的 SHA-256（等价于按序拼接全部块载荷后哈希），见 §3 |
| `transfer_id` | `[u8; 16]` | 每次传输随机生成，见 §7.1 |
| `chunk_count` | u32 | `ceil(file_len / 32,768)`；空文件为 0 |
| `MAX_CHUNKS_PER_TRANSFER` | u32 上限，即 chunk_count ≤ 4,294,967,295 | 由 u32 序号隐含；单传输实际文件上限由 §12 的待定项决定，不得据此宣称已支持 128 GiB 级传输 |

**确认协调人清单格式起点**：本文件**确认**协调人已定的清单格式（chunk_size 固定 32 KiB；`chunk = {index u32, sha256 [u8;32], len u32}`；`manifest = {transfer_id [u8;16] 随机，file_name（已校验、无路径），file_len u64，file_sha256，chunk_size u32=32768，chunks: 各块哈希列表}`；`confirmed` 为每传输的已确认分块位图），**不作改动**。理由：32 KiB 载荷加帧头远小于 1 MiB 单帧上限（见 §4），亦在 65,536 字节内层 Control 上限内（见 §4.1）；单块内存占用有界（先查长度再分配，复用 TH-12 帧解析规则）；固定块大小使断点续传的位图与偏移计算成为纯函数（块 i 的文件偏移恒为 `i × 32,768`），无需协商；每块独立哈希使接收端可逐块校验、逐块确认，不必等整文件收完才发现损坏。

## 2. 清单（manifest）结构

### 2.1 字段

```
manifest = {
  transfer_id:  [u8; 16],   // 随机，见 §7.1
  file_name:    string,     // 已校验、无路径的裸文件名，见 §9；非空
  file_len:     u64,        // 文件总字节数；空文件为 0
  file_sha256:  [u8; 32],   // 整文件 SHA-256；空文件为 SHA-256("") 
  chunk_size:   u32,        // 恒等于 32768；收到其他值一律拒绝
  chunk_count:  u32,        // = ceil(file_len / 32768)；须与 file_len 自洽
  chunks:       [chunk],    // 按 index 升序排列的各块哈希列表
  manifest_sha256: [u8; 32],// 清单摘要，见 §2.2
}

chunk = {
  index:  u32,        // 从 0 开始，严格连续
  sha256: [u8; 32],   // 本块载荷的 SHA-256
  len:    u32,        // 本块载荷字节数
}
```

自洽规则（接收端收到清单时逐项校验，任一不符即拒绝整份清单，不建传输上下文）：

- `chunk_size == 32768`，否则 `MALFORMED_FRAME`（§7.4）。
- `chunk_count == ceil(file_len / 32768)`；空文件时 `chunk_count == 0` 且 `chunks` 为空。
- `chunks` 长度等于 `chunk_count`，`index` 恰为 0..chunk_count-1 升序、无重复、无跳号。
- 除最后一块外每块 `len == 32768`；最后一块 `1 ≤ len ≤ 32768`；`sum(len) == file_len`。
- `file_name` 已通过 §9 路径校验（裸名、无路径分隔符、无 `..`、无盘符／UNC、非空）。
- `manifest_sha256` 与 §2.2 的计算值一致，否则整份清单拒绝。

### 2.2 清单摘要（manifest_sha256）

`manifest_sha256 = SHA-256(对每块按 index 升序拼接：U32_BE(index) || sha256[32] || U32_BE(len))`。

空文件时拼接输入为空，`manifest_sha256 = SHA-256("")`。清单摘要只覆盖块列表，不覆盖 `file_name`／`file_len`／`file_sha256`——文件名与长度由 §2.1 自洽规则与 §3 的整文件哈希校验覆盖；块列表以外的字段被篡改时，由自洽规则或整文件哈希在提交前发现（见 §3.3）。实现不得在清单摘要通过前把任何一块标记为已确认（见 §4.2）。**但 `manifest_sha256` 一致不得单独作为“两份清单完全相同”的判据（QFCORE-ADR-030 D-04）**：同一 `transfer_id` 收到第二份清单时，幂等判断须比较全部不可变字段（`file_name`、`file_len`、`file_sha256`、`chunk_size`、`chunk_count`、`manifest_sha256` 及已接受的块条目），任一不一致即 `MANIFEST_CONFLICT`（见 §7.1／§7.4）。本轮不重定义 `manifest_sha256` 的计算公式。

### 2.3 清单编码与分片（大文件）

清单本身可能超过单帧上限：每块哈希条目约 40 字节，1 GiB 文件约 32,768 块，清单约 1.3 MB，**不得为此放宽帧上限**。清单分两段传输：

1. **清单头（manifest header）**：`transfer_id`、`file_name`、`file_len`、`file_sha256`、`chunk_size`、`chunk_count`、`manifest_sha256`。单帧承载，同样以 Control 内层消息承载、受 65,536 字节内层上限约束（头字段固定＋文件名上限 255 字节，远在限内）；外层单帧总长仍 ≤ 1 MiB（文件名长度上限由 P0-3 落实，见 §9）。
2. **清单页（manifest pages）**：每页携带一段连续的 `chunks` 条目（`page_index`、`start_index`、`chunks[]`）；每页编码后 ≤ 40,997 字节，同样以 Control 内层消息承载、受 65,536 字节内层上限约束（每条目 40 字节，见 §2.1 清单格式），外层单帧总长仍 ≤ 1 MiB；实测：满页包进真实内层 Control 后总长度 41,023 字节（页 40,997＋Control 开销 26，余量 24,513；见 §14.3，回环层实测，非真机）；页可乱序到达，接收端按 `start_index` 归位；页重复到达时内容一致则幂等接受、不一致则拒绝整份清单。

接收端在收齐全部页且 `manifest_sha256` 校验通过后，才把传输置为 `ManifestReady`（见 §5）；此前收到的任何分块只可暂存于内存缓冲，**不得写入临时文件、不得标记已确认**。清单不完整或摘要不符时，传输进入 `Failed`，不建落盘上下文。

**已实现（Sprint 06 P0-4，`file_transfer.rs`）**：页条目数定为 **`MANIFEST_PAGE_ENTRIES = 1,024`**——每页最多 1,024 条 chunk 条目，编码后至多 40,997 字节（37 字节页头＋1,024×40 字节条目），远低于 1 MiB 单帧上限（上限本身不变）；按 QFCORE-ADR-034 §十 (a) 实测复核：满页包进真实内层 Control（`input_type=FILE_OPERATION`、`input_seq=0`、页字节放 `parameters`、`authorization_context_ref`=16 字节 session_id、`generation=1`，prost 真实编码）后序列化总长度 **41,023 字节**，≤ 65,536，余量 24,513——40,997 只是页本身，不能当生产编码保证，生产检查仍以实际序列化 Control 长度 ≤65,536 为准（41,023 只是指定字段值下的样本，见 §14.3）（`tests/s06_paging.rs`，`s06_d05_full_page_control_serialized_under_64kib`；对照：空 ref＋generation=0 时 41,003、空 ref＋generation=1 时 41,005；见 §14.3）；页边界是规范的（第 `p` 页起于 `p × 1,024`，最后一页可不满）；页自带 `transfer_id` 与总块数，页可乱序到达、内容一致的重复页幂等接受、内容冲突的重复页拒绝整份清单；组装器（`ManifestAssembler`）在收齐全部页且重算的 `manifest_sha256` 与清单头一致后才产出清单。清单头（`ManifestHeader`）编码后至多 358 字节，单帧承载。单体清单编解码（`Manifest::encode`／`decode`）格式未变：分页是搬运同一份清单列表的第二种方式，不是新清单格式。

## 3. 分块与哈希

### 3.1 分块规则

- 发送端按文件字节顺序切分：块 0 为字节 `[0, 32768)`，块 i 为 `[i×32768, min((i+1)×32768, file_len))`，最后一块可不足一块。
- 空文件：`chunk_count = 0`，无块，`file_sha256 = SHA-256("")`；传输仍走完整清单交换与提交流程（见 §5），提交时创建空文件。
- 恰好一块：`file_len == 32768` 时 `chunk_count = 1`，该块既是首块也是最后一块，`len == 32768`。
- 跨块边界：`file_len` 为 32768 的整数倍且大于 32768 时，最后一块仍为满块，不得产生一个空的尾块。

### 3.2 每块哈希与整文件哈希

- `chunk.sha256 = SHA-256(本块载荷的精确字节)`；接收端每收到一块，先算哈希再落盘：哈希不符则该块拒绝、不写入、不标记已确认，见 §7.4。
- `file_sha256 = SHA-256(整文件字节)`，等价于按序拼接全部块载荷后哈希；发送端在切分前（或流式切分时同步）计算，写入清单；接收端在提交前对临时文件整体重算并比对，见 §3.3。

### 3.3 提交前整体验收

接收端在全部块已确认后、提交（原子重命名，见 §10）前，必须同时满足：

1. 清单摘要校验通过（§2.2）；
2. 每块哈希均已逐块校验通过（§3.2）；
3. 临时文件长度等于 `file_len`；
4. 对临时文件整体重算的 SHA-256 等于清单 `file_sha256`。

任一不满足，传输进入 `Failed`，删除临时文件，不产生最终文件。**整文件哈希一致是提交的必要条件，不是事后抽查。**

## 4. 帧承载

### 4.1 复用已冻结帧格式，不得放宽

- 文件通道复用 QFCore Control Framing v1（PROTOCOL-v1 §2.2，已冻结）：`Frame := LengthPrefix[4] || EnvelopeBytes[L]`，`1 ≤ L ≤ 1,048,572`，总线缆帧 `4 + L ≤ 1,048,576`；接收顺序为先读 4 字节前缀 → 检查长度上限 → 受限读取恰好 L 字节 → 检查 Envelope → 检查内层消息 → 鉴别、验签与授权；先查长度再分配载荷缓冲。
- **64 KiB 定读法 B**（PROTOCOL-v1 §2.2、QFCORE-G2-001 §四；QFCORE-ADR-033 FT-033-01 修正）：65,536 字节上限约束**所有** `message_type=CONTROL` 的内层 Control 消息，**含文件承载消息**——文件消息线缆上就是 Control 内层消息（`input_type=FILE_OPERATION`），不存在“文件通道的块帧与清单页帧不受该 64 KiB 子上限约束”的例外（此前写法作废）。该上限不约束整个 Envelope，不约束 Handshake／Authorization／Error。块载荷恒为 32 KiB、清单页本身 ≤ 40,997 字节；满页包进真实内层 Control 后总长度实测 41,023 字节，同样在该上限内（余量 24,513），实际从不超限。
- **超大块分片**：本设计无超大块——单块载荷恒为 32 KiB，加帧头远小于上限，不存在需要分片的块；清单页按 §2.3 分页，每页本身 ≤ 40,997 字节、包进 Control 后实测 41,023 字节。**任何情况下不得悄悄放宽 1 MiB 上限或 64 KiB Control 子上限**；超限帧按 PROTOCOL-v1 §2.2 拒绝：内层 Control 消息（含文件承载消息）编码超 65,536 字节或单帧总长超 1 MiB，均为 `FRAME_TOO_LARGE` 并立即关闭当前会话（控制帧与文件承载帧同理，接收方按此执行）。**1,048,576 字节是外层单帧总上限（`4+L`），不是内层上限**，不得把“每页 ≤ 1 MiB”读成内层上限。

### 4.2 文件通道帧类型

文件通道在 Envelope 之上定义以下内层消息（字段编码与 proto 落点由 P0-2 实现线按 ADR-003 冻结的序列化规则落实，本文件只定语义）：

| 消息 | 方向 | 内容 |
|---|---|---|
| `ManifestHeader` | 发送端 → 接收端 | §2.3 清单头 |
| `ManifestPage` | 发送端 → 接收端 | §2.3 清单页 |
| `ManifestAck`／`ManifestReject` | 接收端 → 发送端 | 清单接受（进入 `ManifestReady`）或拒绝（带错误码，见 §7.4） |
| `Chunk` | 发送端 → 接收端 | `transfer_id`、`generation`、`index`、`len`、`sha256`、`payload`（≤ 32,768 字节） |
| `ChunkAck` | 接收端 → 发送端 | `transfer_id`、`index`、已确认位图增量或全量（见 §8.1）；线缆 body v2：`transfer_id[16] || ChunkAckBatch::encode()`（QFCORE-ADR-041） |
| `ChunkReject` | 接收端 → 发送端 | 块拒绝（哈希不符／序号非法／代次不符，带错误码） |
| `ResumeRequest`／`ResumeResponse` | 任一端 → 对端 | §8 断点续传握手，携带已确认位图；`ResumeResponse` 线缆 body v2：`transfer_id[16] || ConfirmedBitmap::encode()`，`AckRequest` 线缆 body v2：`transfer_id[16]`（QFCORE-ADR-041，见 §8.1／§8.2） |
| `TransferCancel` | 任一端 → 对端 | 取消传输，见 §7.3 |
| `TransferComplete` | 接收端 → 发送端 | 提交成功，最终文件哈希与清单一致 |
| `TransferError` | 任一端 → 对端 | 传输失败，带错误码与 `detail`（不得泄露密钥、凭据明文与内部实现细节） |

### 4.3 文件通道与控制通道的序号关系（设计决定 D-01；QFCORE-ADR-030 已裁决，方案 A 附条件批准）

- 控制通道的 `frame_seq`／`input_seq` 严格连续规则（PROTOCOL-v1 §9）**只适用于控制通道**，不直接套用于文件通道：文件分块天然支持乱序到达与重复投递，块的顺序与去重由 `(transfer_id, index, sha256)` 决定（见 §7.1），不是由 `frame_seq` 决定。**不新增独立诊断用 `file_seq`**（裁决明确不选方案 C）。
- 文件帧仍携带 Envelope 的 `session_id`、`generation`、`trace_id`、`nonce`（每帧唯一 128-bit，代次内保留 ≥ 300 秒，见 PROTOCOL-v1 §9）；代次不符的文件帧一律拒绝（见 §8.3）。文件消息的接线见 PROTOCOL-v1 §9“文件消息接线”（QFCORE-ADR-033 FT-033-01 冻结）：以 `Control` 内层消息、`input_type=FILE_OPERATION` 为载体，`input_seq` 为 0；线缆上无独立 `MESSAGE_TYPE_FILE`，所谓 kind=FILE 只是业务层称谓。`frame_seq` 命名空间与基线更新规则：发送方每方向每代次一个计数器，仅由控制帧递增；文件帧携带的 `frame_seq`＝当前控制计数器的值（即下一控制帧将使用的值），不递增、不消耗序号；接收方 `last_frame_seq` 只由控制帧推进，文件帧不执行连续性检查、也不推进；文件帧丢失不影响后续控制帧的连续性判定。接收方实现为 `Session::accept_file_frame`；发送方现为 Sprint 06 传输适配器（`file_adapter.rs`，`build_file_frame` 按冻结载体规则构造，见 §14.4；PROTOCOL-v1 §9“模型内尚无文件帧发送方”一句自适配器落地起过时）。
- **分层职责（已冻结，最小兼容处理）**：顺序规则按层分工——存储原语（P0-2 `FileReceiver::write_chunk`）接受任何合法块（验长度＋验哈希，已确认块幂等接受、不重写）；协议层（P0-4 `ResumeReceiver::accept_chunk`）只接受下一缺失块及符合幂等规则的已确认块，跳号块拒绝。**超前块**：在未定义有界重排缓存前，不得直接记入确认位图——即使存储原语具备按任意合法块索引写入临时文件指定偏移的能力，也不能因为存储层支持随机偏移，就宣称协议层已经支持乱序块确认。例子：已确认块 0、1，下一缺失块为 2，收到合法且哈希正确的块 5——存储原语能写块 5 的偏移，协议层仍拒绝块 5。确认位图只记录实际验证和接受的块，不根据发送顺序推测。未来要允许协议层乱序块进入缓存，须单独规定缓存容量、超时、顺序检查与确认时点，不得从方案 A 自动获得无限乱序缓存能力。
- **重复确认**：重复 `ChunkAck` 按 §8.3 幂等处理、不重复改变位图；§4.3 此前笼统的“重复确认拒绝”已按裁决修正，不得再读成拒绝语义。
- **续传**：跨代次续传通过重新鉴别、位图对账及新代次文件消息恢复；重新鉴别和明确的 `ResumeRequest` 是必要条件，重发未确认块必须是对同一已授权传输的受限续传（新代次、新 `nonce`），不得自动重放未确认的危险写操作，不得偷偷重新执行一次新的 `file.write`（PROTOCOL-v1 §9 禁止自动重放规则）。
- **D-01 状态（QFCORE-ADR-033 FT-033-01）**：接线契约已同步完成——PROTOCOL-v1 §2.1／§2.2／§9 与本文件 §2.3／§4.1／§4.3 口径一致，接收方 `Session::accept_file_frame` 已实现；“同步前不得改正式解析器”的冻结句已删除。发送方已由 Sprint 06 传输适配器落实（`file_adapter.rs`，见 §14.4）。QFCORE-ADR-034：FT-033-01 CLOSED，D-01 DESIGN_CLOSED / ADAPTER_NOT_VERIFIED；Sprint 06 适配器线后 D-01 改判 DESIGN_CLOSED / 适配器已验证（限定本机模型，见 §14 表）；本文件已改判 APPROVED (DESIGN)。

## 5. 传输状态机

一次传输的本地状态（发送端与接收端各自维护，状态名相同、转移由收到的帧驱动）：

```
Proposed → ManifestSent → ManifestReady → Transferring → Verifying → Committed
   ↘ Cancelled / Failed（任一非终态可进；Committed、Cancelled、Failed 为终态）
```

| 状态 | 含义 | 可接受的帧 |
|---|---|---|
| `Proposed` | 传输已创建（`transfer_id` 已生成），清单未发出 | `ManifestHeader`（发出／收到） |
| `ManifestSent` | 清单头／页已发出，待收齐与摘要校验 | `ManifestPage`、`ManifestAck`／`ManifestReject` |
| `ManifestReady` | 清单完整且摘要通过，可开始传块 | `Chunk`、`ChunkAck` |
| `Transferring` | 块传输中 | `Chunk`、`ChunkAck`、`ChunkReject`、`TransferCancel` |
| `Verifying` | 全部块已确认，正在做 §3.3 整体验收 | （内部）验收通过 → `Committed`；不通过 → `Failed` |
| `Committed` | **终态**：提交成功，最终文件已原子重命名，哈希一致 | 不再接受任何本传输帧 |
| `Cancelled` | **终态**：任一端取消，临时文件已删，无最终文件 | 不再接受任何本传输帧 |
| `Failed` | **终态**：清单／块／整体验收失败，临时文件已删 | 不再接受任何本传输帧 |

规则：

- `Committed`／`Cancelled`／`Failed` 为终态，终态传输的任何后续帧（包括迟到的块与确认）一律丢弃并记审计，不得复活。
- 传输状态与会话状态正交：传输进行中会话进入 `TransportLost` 时，传输挂起（不自动进 `Failed`），按 §8 续传；会话进入 `Closed` 时，全部未终态传输进 `Cancelled`（会话终止释放文件传输上下文，PROTOCOL-v1 §10），临时文件删除。
- 传输异常关闭时释放逻辑按键／未确认输入（复用 TH-10 语义，PROTOCOL-v1 §11）：文件传输的异常关闭不得留下已按下的逻辑按键状态，会话进 `Closed` 为终态，不得复活。

## 6. 会话绑定与能力校验

### 6.1 绑定

每次传输绑定以下五元组，缺一不可：

```
(session_id, generation, device_id, account_principal, transfer_id)
```

- `session_id`／`generation`：传输所属的会话与代次；可恢复的传输中断沿用同一 `session_id`，重新鉴别成功后 `generation +1`（PROTOCOL-v1 §10 U-12）；`Closed` 后原 ID 永久终止，重新授权须生成全新 `session_id`、`generation` 从 1 开始。
- `device_id`／`account_principal`：真实设备与真实账号；鉴权、缓存、重放保护与审计的有效会话身份必须至少绑定这四项，不能单独凭一个 `session_id` 判断控制权（PROTOCOL-v1 §10）。
- `transfer_id`：本次传输的唯一标识，见 §7.1。**线缆绑定（QFCORE-ADR-041，body v2）**：`ChunkAckBatch`／`AckRequest`／`ResumeResponse` 三类消息的 body 首部必须携带本传输的 16 字节原始 `transfer_id`（无长度前缀、无字符串编码），接收端适配器独立复核归属，不得只依赖外部路由；判定见 §8.1 接收判定表。旧格式 body（无此前缀）不得猜测回退：短 body 按 `MALFORMED_FRAME` 关闭，16 字节及以上的旧 body 按 `POLICY_DENIED` 拒绝。跨实现版本协商机制尚未裁决（见 §14.4），本仓库两端同为本适配器实现，只发 v2、只认 v2（v2-only）。
- 传输只在会话处于 `InputReady` 时进行块传输；清单交换亦须在已鉴别、已授权的会话内进行，不得在未建连的通道上交换清单或块。会话未到 `InputReady` 即收到文件帧时，按 `INPUT_NOT_READY` 拒绝，不缓存、不代执行（PROTOCOL-v1 §8）。

### 6.2 能力范围（逐项授权）

文件能力逐项单独授权，拥有其一不自动拥有其他（PROTOCOL-v1 §5.1、SESSION-AUTHORIZATION-v1 “能力范围”）：

| 操作 | 所需能力 | 校验端 |
|---|---|---|
| 设备端读文件（下载：设备 → 控制器） | `file.read` | 设备端执行前校验 |
| 设备端写文件（上传：控制器 → 设备） | `file.write` | 设备端执行前校验 |
| 控制器端读／写本地文件 | `file.read`／`file.write`（控制器侧会话授权快照中的对应项） | 控制器端执行前校验 |

- **敏感能力默认不授予**：`file.write`（与剪贴板写同列）默认不授予，须所有者显式授权（SESSION-AUTHORIZATION-v1）；共享关系默认只授予 `view.desktop`，`file.read` 须所有者逐项显式授予，`file.write` 一律禁止授予被共享人（ADR-010 Q-2）。
- 授权凭据只包含本次会话明确授予的能力；未列出的能力一律拒绝，不得以“已授权其中一项”推定其他项。

### 6.3 统一校验入口

- 每次文件操作（清单接受、读一块、写一块、提交、续传恢复）执行前，必须进入统一的 `authorize_action` 校验（状态＋能力＋租约＋帧有效性，复用 TH-06 机制，PROTOCOL-v1 §5.2），再执行相应动作；不能只在调用方检查。
- 每次操作执行前，执行端必须校验：会话处于 `InputReady`、能力在本次会话授权范围内、租约未过期（30 秒租约，10 秒续期，断网不停表，到期强制进 `Closed`）、帧未过期且未重放。任一失败即拒绝，不执行、不缓存、不“稍后自动补执行”。
- 能力的权威来源是经验证的短期授权凭据；Session 保存的是只读、不可自行扩大的授权快照（PROTOCOL-v1 §5.2）。模型可以使用合成的“已验证授权”对象进行测试，但不能把这种模型对象认定为真实密码学验签已通过。

### 6.4 禁止项

- **`automation.execute` 在 QFCore v1 中一律禁止**（PROTOCOL-v1 §5.1、QFCORE-ADR-009 F-05）：它不属于 v1 有效能力，不得出现在 v1 可签发能力列表中；即便某个签名凭据错误携带 `automation.execute`，设备端也必须拒绝；**`automation.execute` 凭据不得扩大为文件能力**（任务书 P0-3）。
- 危险操作不可在不确认执行状态下自动重放（PROTOCOL-v1 §9）：`file.write` 若执行状态未确认（未收到执行回执），断线恢复时**不得自动重放**；须由发送方在新会话中明确重新发起，并重新授权校验。已确认的块不重传（§8）与“未确认的写操作不自动重放”并不矛盾：已确认指接收端已哈希校验并落盘确认，见 §8.1。

## 7. 传输 ID、幂等、取消与错误

### 7.1 传输 ID 生成与幂等

- `transfer_id` 为 16 字节，由发起端用操作系统安全随机源生成（与生产 `session_id` 同一要求，PROTOCOL-v1 §10）；测试模型可用计数器，但不得把模型计数器当成生产生成方式。
- **幂等规则**：
  - 同一 `(session_id, generation, transfer_id)` 收到与已接受清单**全部不可变字段均一致**的清单（`file_name`、`file_len`、`file_sha256`、`chunk_size`、`chunk_count`、`manifest_sha256` 及已接受的块条目，QFCORE-ADR-030 D-04）时，幂等接受：不建重复传输上下文，返回当前状态与已确认位图。`manifest_sha256` 一致 alone 不足以证明两份清单相同（它只覆盖块列表，见 §2.2）。
  - 同一 `transfer_id` 收到任一不可变字段不同的清单时，拒绝（`MANIFEST_CONFLICT`，见 §7.4），原传输状态不变；不得用后到的清单覆盖已接受的清单，不得原地重试为新内容。
  - 同一 `(transfer_id, index)` 收到内容完全相同的块（`len`、`sha256`、`payload` 均一致）时，幂等接受：不重复落盘（可跳过写），返回 `ChunkAck`；内容不同（同序号不同哈希或不同载荷）时，拒绝该块：若该块尚未确认，返回 `CHUNK_HASH_MISMATCH`（可有界重发，见 §7.4）；若该块已确认，属清单冲突，不得覆盖原块。
  - `transfer_id` 在会话代次内唯一；新代次的续传沿用同一 `transfer_id`（见 §8），不得为续传生成新 ID；全新传输必须生成新 ID，不得复用已终态传输的 ID。

### 7.2 传输结果

每次传输以以下四种结果之一终结（接收端以 `TransferComplete`／`TransferError`／`TransferCancel` 通知发送端；发送端本地状态同步终结）：

| 结果 | 含义 |
|---|---|
| `Ok` | 提交成功，最终文件哈希与清单一致 |
| `Cancelled` | 任一端主动取消，见 §7.3 |
| `Rejected` | 清单／块／授权被拒绝，带错误码（§7.4），无文件副作用 |
| `Failed` | 清单／块／整体验收失败，带错误码（§7.4），临时文件已删 |

### 7.3 取消

- 任一端可在任何非终态随时发出 `TransferCancel`；收到后对方立即停止发送／接收，删除临时文件，传输进 `Cancelled`（终态）。
- 取消是本地立即生效：发出端不等对方确认即停止发送、清理本地上下文；接收端收到取消帧后删除临时文件，不产生最终文件。
- 传输中取消立即停、无残留半写文件：接收端写临时文件＋原子重命名（见 §10），取消时删除临时文件；最终目录下不得留下半写文件。
- 已取消的 `transfer_id` 不得复活；重新传同一文件须生成新的 `transfer_id`、走完整清单交换。

### 7.4 错误码映射

传输错误复用 PROTOCOL-v1 §8 的线缆错误码。QFCORE-ADR-030 D-04 已冻结新增两枚传输专用码（`MANIFEST_CONFLICT`、`CHUNK_HASH_MISMATCH`），编号 15／16，永不复用既有枚举值；其余未改变的安全拒绝继续使用既有码。映射如下：

| 情形 | 错误码 | 是否可重试 | 备注 |
|---|---|---|---|
| 无 `file.read`／`file.write` 能力 | `POLICY_DENIED` | 否（须重新授权） | 拒绝且无文件副作用，记审计 |
| 凭据携带 `automation.execute` 要求文件能力 | `POLICY_DENIED` | 否 | 设备端拒绝，见 §6.4 |
| 非法路径（§9） | `POLICY_DENIED` | 否 | 拒绝且无文件副作用，记审计 |
| 清单自洽失败／`chunk_size ≠ 32768`／摘要不符 | `MALFORMED_FRAME` | 否 | 拒绝整份清单，不建传输上下文 |
| 同一 `transfer_id` 的不可变清单内容冲突 | `MANIFEST_CONFLICT` | 否（不得原地重试为新内容） | 拒绝新清单，不覆盖原清单；任一不可变字段不一致即冲突（见 §7.1） |
| 块哈希不符 | `CHUNK_HASH_MISMATCH` | 可有界重发该块 | 该块不写入、不确认，其他已确认块状态不变；重发须当前会话与文件写能力仍有效、新消息与新 `nonce`、原块未确认且未产生文件副作用、同一传输 ID／块索引／清单绑定不变、重试次数有上限，反复失败终止该传输；已确认块收到不同内容属冲突，不得覆盖原块 |
| 块序号超出 `chunk_count` | `MALFORMED_FRAME` | 否 | 视为非法文件消息，按 `MALFORMED_FRAME` 的现有安全失败语义处理（拒绝并关闭当前会话）；范围内但非下一缺失块的情况按 §4.3 协议层顺序规则拒绝，不与越界索引混为一类 |
| 旧代次块／旧代次凭据重放 | `SESSION_EXPIRED` | 否（须重新授权） | 映射决定见 §14 D-02；拒绝该块，不写文件、不更新位图、不接受旧 `nonce` 或旧授权、不因旧消息关闭已进入新代次的会话；审计须记内部原因 `GENERATION_MISMATCH`、接收代次、当前代次与传输 ID |
| 凭据过期／租约到期时发起文件操作 | `SESSION_EXPIRED`／`LEASE_EXPIRED` | 否（须重新授权） | 到期瞬间用 `LEASE_EXPIRED`，到期之后用 `SESSION_EXPIRED`（PROTOCOL-v1 F-01） |
| 会话未到 `InputReady` 即收文件帧 | `INPUT_NOT_READY` | 可重试（待进入 `InputReady` 后由发送方重新发送，接收方不缓存） | 不缓存、不代执行 |
| 恢复时身份／授权永久拒绝 | `RECOVERY_DENIED` | 否（须重新授权后新建会话） | 仅永久拒绝用本码；临时失败绝不用本码（PROTOCOL-v1 §11）；旧代次消息不得用本码 |
| 单帧超 1 MiB（文件帧） | `FRAME_TOO_LARGE` | 否 | 拒绝该帧；是否关闭会话由 P0-2 实现线按 PROTOCOL-v1 §2.2 落实——控制帧超限立即关会话，文件帧超限至少拒绝该传输；本文件不把“只关传输”写成已冻结的放宽 |
| 帧结构无法解析／必填字段缺失 | `MALFORMED_FRAME` | 否 | 拒绝并关闭当前会话（PROTOCOL-v1 §2.2） |
| 重复 nonce／复用单次凭据 | `NONCE_REPLAY` | 否 | 同一会话内累计 3 次重复 nonce，关闭会话（PROTOCOL-v1 §9） |
| 设备身份已被撤销 | `DEVICE_REVOKED` | 否 | 设备须重新注册绑定 |

错误帧只带 `trace_id`／`session_id` 与错误码，不得回显未知字段内容，不得泄露密钥、凭据明文与内部实现细节（PROTOCOL-v1 §2.4 R6、§8）。**版本兼容（QFCORE-ADR-030 D-04）**：新增两枚线缆码须同步 PROTOCOL-v1 §8、协议枚举／编解码与两端契约测试；不得让不认识新码的旧客户端默认认为请求成功或可以重试；版本协商必须保证只有双方支持新语义时才启用相应文件传输消息，否则拒绝不兼容操作。

## 8. 断点续传

### 8.1 已确认分块位图（confirmed bitmap）

- 接收端为每传输维护一份已确认位图：位 i = 1 当且仅当第 i 块已收到、哈希校验通过、已落盘（写入临时文件对应偏移）。
- 位图编码：线缆编码为 `total u32 BE || 位图字节`，其中 `total = chunk_count`，位图字节长度为 `ceil(chunk_count / 8)`；位 i 存于第 `i / 8` 字节的第 `i % 8` 位（LSB-first）；空文件位图长度为 0（编码全长 4 字节，`total = 0`）。解码时先核对 `total` 与字节长度（`4 + ceil(total/8)`）再分配，长度不符即拒绝（复用 TH-12 先查长度再分配规则）。**编码说明**：协调人定稿只定“confirmed 为每传输的已确认分块位图”，未定线缆编码；本文件确认 P0-2 实现线已采用的 `total u32 BE` 前缀编码——自描述、可在分配前校验长度，与本文件其他定数无冲突，故采纳，不视为改动协调人格式。
- 接收端每确认一块即更新位图，并以 `ChunkAck` 回告发送端（可逐块回告，或按实现约定的批量回告；批量回告的窗口与超时由 P0-2／P0-4 落实，**确认语义不变**：只有收到 `ChunkAck` 覆盖的块才算发送端已知的已确认块）。
- **批量回告窗口已实现（Sprint 06 P0-4，`resume.rs`）**：批量 `ChunkAck` 定为 **`CHUNK_ACK_BATCH_SIZE = 64`**——每批至多携带 64 个新确认块序号，`ChunkAckBatch::encode()` 本体编码后至多 258 字节（`count u16 BE`＋64×`u32 BE`序号）；**v2 body 上限另计**：`transfer_id[16]` 前缀之后，`ChunkAckBatch` 的 v2 body 至多 274 字节（16＋258），两者不得混为同一上限；新 body 仍受 Control ≤ 65,536 字节与完整线缆帧 ≤ 1,048,576 字节限制。接收端用 `ChunkAckAccumulator` 累积已确认序号，满 64 即发出一批，传输结束（或调用方要求）时 `flush` 发出余数；发送端用 `apply_ack_batch` 把一批序号记入已确认位图（幂等，重复应用无状态变化）。确认语义不变：只有被一批回告覆盖的块才算发送端已知的已确认块；未覆盖的块仍视为未确认，续传时重发。
- **文件消息 body v2 与接收判定（QFCORE-ADR-041，Q1-F1 实施；适配器 `file_adapter.rs`）**：三类 body 均为 v2 编码——`ChunkAckBatch`：`transfer_id[16] || ChunkAckBatch::encode()`；`AckRequest`：`transfer_id[16]`（代次仍由 Envelope／Control 携带）；`ResumeResponse`：`transfer_id[16] || ConfirmedBitmap::encode()`。`transfer_id` 为现有 16 字节原始标识符，无长度前缀、无字符串编码；其他 kind、`.proto` 字段、九态机、既有错误码编号、D-05 冻结的 1,024／64 全部不变。接收判定（按此顺序，先于既有授权、nonce、代次及续传语义验证；`ResumeResponse` 的余码解码先于待应答检查，畸形余码不因无待应答请求而降级为 `POLICY_DENIED`）：

  | 条件 | 处理 |
  |---|---|
  | body 少于 16 字节 | `MALFORMED_FRAME`，关闭会话 |
  | `transfer_id` 与当前适配器不一致 | `POLICY_DENIED`，不关闭、不改传输状态 |
  | `AckRequest` body 超过 16 字节 | `MALFORMED_FRAME`，关闭会话 |
  | ACK／位图剩余编码不合法 | `MALFORMED_FRAME`，关闭会话 |
  | `transfer_id` 正确 | 继续既有授权、nonce、代次及续传语义验证 |
  | `ResumeResponse` 无合法待应答请求 | `POLICY_DENIED`，不恢复位图 |

  适配器须独立复核归属，不得只依赖外部路由。旧端兼容为严格版本隔离：新编码定义为文件消息 body v2；新旧双方须在建立文件通道前确认采用同一编码版本；不许按 body 长度猜测新旧格式，不许校验失败后自动回退旧格式；不支持 v2 的旧端不得与 v2 端继续交换上述三类消息，不能安全协商时该会话文件传输功能不得启用。**本仓库现状**：文件通道建立处（Manifest 交换、能力授权 FileRead／FileWrite）没有可复用的版本／能力确认点（Manifest 无编码版本字段，能力项无版本语义），且不得擅自改全局握手结构或启用新协议版本；故本适配器实行 v2-only 强制校验（两端同为本适配器实现，只发 v2、只认 v2），跨实现版本协商机制作为待裁决问题另行提交（见 §14.4），本次不擅自定。
- **非满批的前进保证（QFCORE-ADR-035 D05-R1，冻结）**：满 64 即发批、传输结束时 `flush` 发余数之外，还须保证不足 64 的确认不被无限滞留。发送端在途窗口耗尽、无新块可发、仍有未确认块时，**必须**在继续等待前发出确认请求（`ResumeSender::ack_request`）；接收端收到确认请求后**必须**立即刷新余数（`ResumeReceiver::flush_ack_on_request`），不得以“未满 64”为由保留；请求代次不符时拒绝（`SESSION_EXPIRED`），已关闭的接收端拒绝（`SESSION_EXPIRED`）。一次合法请求触发的余数须立即刷入待发送队列，调用方随后必须排空该请求所触发的所有待发送 ACK（重复取批直至无批），即使已有满批排队（QFCORE-ADR-036 D05-R1-F1）。有界空闲刷新可作为适配器侧补充，但不是本轮冻结的机制；不得用“等下一块自然到达”代替上述请求——发送窗口不足 64 且对端已无在途块时，下一块永远不会来。
- **非法确认不得推进位图（QFCORE-ADR-035 D05-R2，冻结）**：发送端维护已发送记录（本代次实际发出过的块序号）；普通 `ChunkAck` 批次先验证、再应用——批中任一序号越界（`index ≥ chunk_count`）按 `MALFORMED_FRAME` 拒绝整批，任一序号对应从未发送且未经合法续传对账确认的块按 `SEQUENCE_VIOLATION`（`UnsentChunkAck`）拒绝整批；**拒绝时整批不应用，位图一字不动，不得部分推进**。已发送块的重复批次幂等接受、不改变位图。发送端升代次（`reauth`）成功后须清空本代次已发送记录、保留已确认位图；旧代次发出过但未确认的块在新代次重发前不得被普通确认批次确认（QFCORE-ADR-036 D05-R2-F1）。经合法 `ResumeResponse` 恢复的已确认位图是另一条受信任对账路径：批次可重复确认其中已确认的块（无操作成功），但不得借此确认本代次未发送的块；普通批次绝不能无条件替代恢复对账。
- **不重传已确认块**：发送端只发送位图为 0 的块；已确认块无论断线与否一律不重传。

### 8.2 续传流程

1. 传输中断开（传输层丢失，会话进 `TransportLost`）：发送端停止发送，接收端保留临时文件与已确认位图（与会话恢复的临时状态一并保留，但**不**保留旧代次的控制帧与未确认输入，见 PROTOCOL-v1 §6.2）。
2. 会话恢复：按 PROTOCOL-v1 §11 走完整恢复流程——新握手、新代次（`generation +1`）、重新鉴别（设备身份＋账号授权＋新短期凭据三者全部验证通过），回到 `Recovering → Authorized → Connecting → TransportReady → FirstFrame → InputReady`；`Authorized` 不许直接输入／传块。
3. 续传握手：会话回到 `InputReady` 后，发送端发出 `ResumeRequest{transfer_id, manifest_sha256}`；接收端核对 `transfer_id` 与清单摘要一致后，回 `ResumeResponse{confirmed bitmap, generation}`，其线缆 body 为 v2（`transfer_id[16] || ConfirmedBitmap::encode()`，接收判定见 §8.1）；摘要不一致则拒绝（`MANIFEST_CONFLICT`），不恢复该传输。无合法待应答请求的 `ResumeResponse` 按 `POLICY_DENIED` 拒绝，不恢复位图。
4. 发送端按回告的位图只补发未确认块；补发完成后走 §3.3 整体验收与 §10 提交。
5. 续传的恢复次数与退避复用会话恢复规则（PROTOCOL-v1 §11 F-04）：每次传输中断最多 3 次恢复尝试，延迟 1 秒、2 秒、4 秒；第三次失败立即 `RecoveryAborted → Closed`；不允许同一故障反复重新开启三次计数；任意时刻租约到期、撤销或身份明确拒绝，直接停止重试。

### 8.3 续传安全规则（与会话恢复一致）

- **续传须重新鉴别**：断线后凭清单续传的前提是新代次的重新鉴别成功；未重新鉴别即发块一律拒绝。
- **旧代次凭据失效**：旧代次的全部凭据、nonce 记录与未确认块立即失效；旧代次块（`generation` ≠ 当前代次）一律拒绝（§7.4），不得写入、不得标记已确认、不得复活。
- **未确认块不复活**：只有位图为 1 的块算已确认；已发送但未收到 `ChunkAck` 的块视为未确认，续传时重发（重发时按 §7.1 幂等规则处理：接收端若实际已落盘且哈希一致，幂等接受）。
- **断点位置覆盖**：P0-4 实测须覆盖断在清单交换前／块传输中／最后确认前三种位置（任务书 P0-4）；断在清单交换前时无已确认块，续传即重走完整清单交换；断在最后确认前时，若整体验收未完成，续传后重新做 §3.3 验收，不得跳过。
- **重复确认、跳号块、旧代次块的处置**（任务书 P0-4）：重复确认（对已确认块的重复 `ChunkAck`）幂等接受但不改变位图（§8.1／§8.3 语义，QFCORE-ADR-030 D-01 已明确修正 §4.3 的笼统表述）；跳号块（`index ≥ chunk_count`，即超出清单范围）按 `MALFORMED_FRAME` 拒绝；范围内但非下一缺失块按 §4.3 协议层顺序规则拒绝；旧代次块按 §7.4 拒绝（`SESSION_EXPIRED`，不关闭新代次会话）。
- **输入状态释放**：传输异常关闭时释放逻辑按键／未确认输入（复用 TH-10 语义），会话进 `Closed` 为终态，不得复活（见 §5）。

## 9. 路径安全（契约；细则由 P0-3 落实）

本文件只写契约，不写实现细则。细则（校验算法、白名单数据结构、平台差异处理）由 P0-3 线落实；P0-3 不得放宽以下任何一条。

1. **双重校验，缺一不可**：服务端与设备端双重路径校验；任一侧拒绝即拒绝；不得只由一侧校验。
2. **裸文件名**：`manifest.file_name` 必须是已校验、无路径的裸文件名：非空；不含任何路径分隔符（`/`、`\`）；不含 `..`；不含盘符（`C:`）与 UNC 前缀（`\\`）；不含 NUL 与控制字符；长度上限由 P0-3 定（须保证清单头单帧 ≤ 1 MiB）。
3. **非法路径一律拒绝**：绝对路径逃逸（`..`、符号链接逃逸、盘符／UNC 越界）、空路径、超长路径；拒绝后无文件副作用（不创建、不写入、不删除任何文件），记审计。
4. **授权目录白名单**：可写目录须显式授权，默认拒绝；不在白名单的路径即使凭据有效也拒绝；白名单的增改须所有者授权，不得由传输对端指定。
5. **设备端落地校验**：设备端在落盘前对最终路径做规范化（canonicalization）与符号链接解析，解析后的真实路径必须仍在白名单目录内；校验与落盘之间不得留出竞态窗口。**TOCTOU 规则（QFCORE-ADR-030 D-07，方案 A 附条件批准，方案 B 明确否决）**：强制采用实际打开时的安全对象校验，而不是单纯依赖事前 `canonicalize()`。`validate_file_path()` 只做预检查（输入格式校验、路径白名单预检、纯模型层授权判断、审计及错误分类），其返回的 `PathBuf` **不得**成为生产环境可直接执行读写的安全授权凭据——校验与打开之间攻击者替换路径组件（符号链接／目录重命名／重解析点）可使已校验路径指向白名单外目标；仅靠校验时 `canonicalize` 不能关闭该窗口。**仅打开后复查路径还不够**：攻击者可在校验后把某一级目录替换成指向白名单外的重解析点，调用方用 `CREATE_ALWAYS` 打开目标路径时文件副作用（创建／截断）已经发生，事后复核即使发现越界也无法撤销；打开后的复核只能在无副作用、尚未实际读写或提交的条件下作为安全验证环节。生产设备端必须增加与已验证文件对象绑定的安全打开接口，契约示意（**未实现，不得读成已实现**）：
    ```
    validate_file_path()                    → 只做预检查，不执行文件 I/O
    secure_open_under_allowed_root()        → 取得已验证对象句柄／受限创建句柄
    read_or_write_verified_handle()         → 仅操作已验证对象
    commit_verified_temp_file()             → 在已验证目标目录内受控提交
    ```
    校验、打开、写入、提交之间应持续使用可信句柄或等效对象绑定，而不是校验一次 `PathBuf`，让调用方以后自由重新打开。**Windows 最小规则**：白名单根目录经过授权，保存可信目录句柄和对象身份；从可信根开始逐级验证，禁止未授权重解析点、`junction`、目录跳转；先以无副作用方式取得文件句柄，检查真实对象身份及路径安全；在受保护的授权目录内排他创建临时文件，不允许对端控制临时路径；只使用已经验证的临时文件句柄写块；对已验证文件句柄执行同目录受控重命名，不重新信任外部路径字符串；失败时不写入、不覆盖、不越界删除，记审计并安全停止。可采用的 Windows API 构件：`CreateFileW` 的 `FILE_FLAG_OPEN_REPARSE_POINT`（打开目录结合 `FILE_FLAG_BACKUP_SEMANTICS`）、`GetFileInformationByHandleEx` 的 `FileIdInfo`、`GetFinalPathNameByHandleW`（辅助核查）、`NtCreateFile` 的 `RootDirectory` 相对目录打开、`SetFileInformationByHandle` 配合 `FileRenameInfo`／`FileRenameInfoEx`；但不能把这些 API 名字拼在一起就宣称绝对安全，必须验证所选 Windows 版本、文件系统、目录共享模式和重解析点处理组合能否满足规则，若不能证明就应拒绝该路径上的文件操作。**除符号链接外还须覆盖**：NTFS `junction`、挂载点及其他重解析点；父目录在校验期间被重命名或替换；最终文件在打开与提交间被替换；NTFS 硬链接导致一个文件对象具有多个目录入口；备用数据流、特殊文件名及路径规范化差异；清理临时文件时错误地再次按不受信任的路径解析。Windows 文件名应对冒号、备用数据流语法、保留设备名等危险输入采取明确拒绝策略。**Linux 最小规则**：使用已打开的白名单根目录 `fd`，在该根下解析相对路径；优先采用 `openat2()` 的约束解析（`RESOLVE_BENEATH`、`RESOLVE_NO_SYMLINKS` 等）；若使用 `openat()` 与 `O_NOFOLLOW`，必须逐级打开和验证目录，不能仅在最终文件名上加 `O_NOFOLLOW`。**状态：DESIGN_DECIDED / WINDOWS_OPEN_TIME_IMPLEMENTATION_NOT_VERIFIED**——Windows 具体句柄打开组合及安全提交机制仍未在代码或真机中得到验证；如果实施前无法确定可执行的 Windows 句柄锚定和无副作用创建方案，设备端生产文件 I/O 仍须保持阻塞，不得降级到双重 `canonicalize()`。方案 C 的目录句柄锚定思路保留为必需机制，不是“以后有空再加”的纯性能加固。
6. **服务端校验**：服务端在签发／转发文件操作授权前校验目标路径与白名单；服务端拒绝的传输不得下发到设备端。
7. **错误与审计**：路径拒绝用 `POLICY_DENIED`（§7.4），记审计（含 `trace_id`、`session_id`、`transfer_id`、被拒路径的规范化形式——不得记入文件内容）。

## 10. 落盘、提交与清理

- **临时文件＋原子重命名**：接收端把块写入与最终文件同目录的临时文件（临时文件名须不可由对端指定，须含 `transfer_id` 的不可预测成分，不得与最终文件名冲突）；全部块确认且 §3.3 整体验收通过后，原子重命名为最终文件。重命名前最终路径不得存在半写文件。
- **取消／失败清理**：取消（§7.3）或失败（§7.2）时，接收端删除临时文件；最终目录下不留半写文件；清理失败本身记审计，不得静默忽略。
- **断线保留**：传输中断开但会话可恢复时，临时文件与已确认位图保留，等待 §8 续传；会话进 `Closed`（恢复失败、租约到期、撤销、主动关闭）时，删除临时文件与位图，传输进 `Cancelled`。
- **落盘偏移**：块 i 写入临时文件偏移 `i × 32,768`；乱序到达的块按偏移写入，不得按到达顺序追加。
- **最终文件权限**：落盘文件的权限／所有者由 P0-2／P0-3 实现线按平台默认安全值落实，不得放宽为全局可写；本文件不定具体 mode 值。

## 11. 审计

每次传输至少记录以下事件（服务端与设备端各自记本地审计，事件须含 `trace_id`、`session_id`、`generation`、`transfer_id`）：传输创建、清单接受／拒绝、传输完成（`Ok`，含最终文件哈希）、传输取消、传输失败／拒绝（含错误码）、续传恢复（含新代次）、路径拒绝。审计不得记录文件内容、不得记录凭据明文与密钥，不得回显未知字段内容。审计保留与上报通道由协调人另定，本文件不定。

## 12. 边界与上限

| 边界 | 规则 |
|---|---|
| 空文件 | `file_len = 0`，`chunk_count = 0`，无块；仍走清单交换与提交，提交创建空文件；`file_sha256` 与 `manifest_sha256` 均为 SHA-256("") |
| 恰好一块 | `file_len = 32768`，`chunk_count = 1`，该块 `len = 32768` |
| 跨块边界 | `file_len` 为 32768 整数倍时，最后一块为满块，不产生空尾块 |
| 最后一块不足一块 | `1 ≤ len ≤ 32767`，`sum(len) == file_len` |
| 单块内存占用有界 | 先查长度再分配，复用 TH-12 帧解析规则；单块载荷 ≤ 32,768 字节，内存占用不随文件大小增长 |
| 单传输文件上限 | **待定（§14 D-03）**：`chunk_count` 为 u32 隐含上限约 128 GiB，但实际单传输上限须由 P0-2／P0-4 按内存、磁盘与超时实测后定，不得据 u32 上限宣称已支持大文件 |

## 13. 威胁映射（TH-06／TH-14；只写映射，不改 THREAT-MODEL.md）

| 威胁 | 本文件的分项 | 对应控制 |
|---|---|---|
| TH-06 越权操作：凭据无 `file.write`／`automation.execute` 却发起该操作；被共享人越权解绑／轮换密钥 | 文件传输分项：无 `file.read` 读文件、无 `file.write` 写文件、`automation.execute` 凭据要求文件能力、被共享人要求 `file.write` | §6.2 逐项授权（`file.write` 默认不授予、被共享人禁授 `file.write`）；§6.3 每次操作前统一 `authorize_action` 校验；§6.4 `automation.execute` 一律禁止且不得扩大为文件能力；§7.4 越权一律 `POLICY_DENIED`、无文件副作用、记审计 |
| TH-14 高权限本地代理滥用：普通远控权限映射到 SYSTEM 脚本执行（LEA／USH） | 文件传输分项：文件写能力不得被解释为脚本执行／SYSTEM 操作能力；文件传输不得成为 LEA／USH 高权限链路的入口 | §6.4 `automation.execute` v1 永久禁止；文件写只产生文件，不产生执行语义——接收端落盘的文件不得被传输流程自动执行；旧 USH／LEA 不复用（REJECT_REUSE，QFCORE-G2-001 §六）；新 Agent 自研等效能力另行设计，不在本文件内 |

**实现状态声明**：本文件为设计文档，上述控制的实现状态均为 **NOT_IMPLEMENTED**（设计起步），不得填 PASS。TH-06／TH-14 行已由本轮文档同步一并更新（见 THREAT-MODEL.md Sprint 05 同步行；本线仍不改该文件）。

## 14. 未关闭项与待裁决决定（ADR-027／设计审查）

| 编号 | 问题 | 本文件立场 | 状态 |
|---|---|---|---|
| D-01 | 文件帧是否服从控制通道 `frame_seq` 严格连续 | QFCORE-ADR-030 方案 A 附条件批准（§4.3）：不套用，块去重靠 `(transfer_id, index, sha256)`；分层职责已冻结；QFCORE-ADR-033 FT-033-01 已完成接线契约同步（PROTOCOL-v1 §2.1／§2.2／§9、本文件 §2.3／§4.1／§4.3 口径一致，接收方 `Session::accept_file_frame` 已实现，发送方原为适配器契约待落实）；Sprint 06 适配器线（2026-11-24）已落实发送方接线（`file_adapter.rs`，见 §14.4） | 方案 A 已决，接线契约已同步（FT-033-01）；QFCORE-ADR-034：FT-033-01 CLOSED | DESIGN_CLOSED / ADAPTER_VERIFIED（Sprint 06 适配器线，2026-11-24：接收＋发送接线已实现并实测，见 §14.4；审查基线为本分支新 HEAD） |
| D-02 | 旧代次块的线缆错误码 | QFCORE-ADR-030 方案 A＋C 批准：`SESSION_EXPIRED`（§7.4）；模型层 `GenerationMismatch` → `SESSION_EXPIRED` 已改并补回归测试；审计记 `GENERATION_MISMATCH`／接收代次／当前代次／传输 ID | **CLOSED (DESIGN) / MODEL_MAPPING_VERIFIED / ADAPTER_VERIFIED**（QFCORE-ADR-034：FT-033-03 CLOSED，原映射残留已消除；Sprint 06 适配器线，2026-11-24：旧代次帧经 choke point → `SESSION_EXPIRED`、会话不关闭、当前代次帧仍可接受，已实测，见 §14.4） |
| D-03 | 单传输文件大小上限 | 未定；须 P0-2／P0-4 实测后定，不得据 u32 上限宣称 | Sprint 05 未实测，仍待后续 Sprint 实测后定；QFCORE-ADR-045（2026-11-24，思考 5m22s，LIMITED REWORK）：仍 OPEN；QFCORE-ADR-046（2026-11-24，思考 3m36s，LIMITED REWORK）：仍 OPEN；QFCORE-ADR-051（2026-11-24，思考 2m43s，APPROVED (WIRE DESIGN)）：仍 OPEN |
| D-04 | 是否新增传输专用线缆错误码（如清单冲突、块哈希不符的专用码） | QFCORE-ADR-030 否决 A、选 B：新增 `MANIFEST_CONFLICT`（15）、`CHUNK_HASH_MISMATCH`（16）（§7.4）；清单完整幂等判断已同步（§2.2／§7.1）；越界块索引按 `MALFORMED_FRAME` 处理 | **DESIGN_CLOSED / WIRE_MODEL_SYNCED / ADAPTER_VERIFIED**（仅限本机适配器模型；QFCORE-ADR-034：FT-033-04／05／06 CLOSED；Sprint 06 适配器线，2026-11-24：`MANIFEST_CONFLICT`／`CHUNK_HASH_MISMATCH`／`MALFORMED_FRAME` 关闭接线已实现并实测，见 §14.4；2026-11-24 差异复核（未编号，思考 3m48s）回滚：① ManifestHeader 重复提交清单冲突漏检——已接受清单后，再提交相同 transfer_id、不同 file_name 等不可变字段的 Header，适配器直接返回幂等成功，未与已接受清单全字段比较，与 §2.2／§7.1 完整清单冲突检查不一致；② 分页组装完成后重复页未区分幂等／冲突——组装器 take() 清空后，重复 ManifestPage 到达返回 INPUT_NOT_READY，未依 §2.3 区分内容一致的幂等重复与内容冲突的重复页；模型层错误码映射已实现，适配器层完整清单一致性语义未完全验证；QFCORE-ADR-041（2026-11-24，思考 4m47s）：Q1 通过，两处漏检 CLOSED，改判 ADAPTER_VERIFIED（仅限本机适配器模型，不代表真实磁盘 I/O 或生产端到端通过）） |
| D-05 | 清单页大小与批量 `ChunkAck` 窗口 | **已实现并实测（Sprint 06 P0-4）**：页条目数 `MANIFEST_PAGE_ENTRIES = 1,024`（页编码 ≤ 40,997 字节，满页 Control 总长度实测 41,023 字节，见 §14.3；上限 1 MiB 不变，见 §2.3）；批量回告窗口 `CHUNK_ACK_BATCH_SIZE = 64`（每批 ≤ 258 字节，见 §8.1）。实现在 `file_transfer.rs`（`ManifestHeader`／`ManifestPage`／`ManifestAssembler`）与 `resume.rs`（`ChunkAckBatch`／`ChunkAckAccumulator`／`ResumeSender::apply_ack_batch`）内；`.proto` 未动，未新增协议字段，未改清单单体编解码格式。测试覆盖：空清单（0 页）、恰一页（1,024 块）、多页（1,025 块，最后一页 1 条）、乱序页、冲突重复页、满 64 批／余数 flush、接收端批量回告、双进程 127.0.0.1 回环多页＋批量回告哈希一致（见 `tests/s06_paging.rs`；回环层实测，非真机） | **CLOSED (DESIGN)**（QFCORE-ADR-037，2026-11-23，思考 2m26s；D05-R1／D05-R2／D05-R1-F1／D05-R2-F1 全部 CLOSED；已实现并实测，Sprint 06 P0-4；回环层，非真机）。适配器实施状态见 §14.4；Q1-F1 绑定实施已落地、复核通过前 D-05 适配器实施仍为 IMPLEMENTATION_NOT_FULLY_VERIFIED（QFCORE-ADR-041）。QFCORE-ADR-043（2026-11-24，思考 3m19s，LIMITED REWORK）：D-05 设计 CLOSED (DESIGN) 不变；本机 v2↔v2 适配器模型 ADAPTER_MODEL_VERIFIED；整体实施证据仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；跨实现文件通道实施 NOT_VERIFIED；真实文件 I/O／端到端仍 NOT_PASSED。QFCORE-ADR-044（2026-11-24，思考 3m50s，LIMITED REWORK）：D-05 设计 CLOSED (DESIGN) 不变，本机模型 ADAPTER_MODEL_VERIFIED 不变，整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；协商线缆设计仍 NOT_APPROVED / DRAFT。QFCORE-ADR-045（2026-11-24，思考 5m22s，LIMITED REWORK）：D-05 设计 CLOSED (DESIGN) 不变，整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；FCN-B02-R3 CLOSED (DESIGN CORRECTION)，数值未冻结；协商线缆设计仍 NOT_APPROVED / DRAFT；协商实现 NOT_IMPLEMENTED。QFCORE-ADR-046（2026-11-24，思考 3m36s，LIMITED REWORK）：D-05 设计 CLOSED (DESIGN) 不变，整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；FCN-045-02 CLOSED (DESIGN CORRECTION)，R3 CLOSED (DESIGN CORRECTION)；FCN-045-01／FCN-045-05 方向批准、实施仍 OPEN；FCN-045-03 PARTIAL / OPEN，FCN-045-04 方案 B 方向批准、线缆合同 OPEN，FCN-045-06 攻击模型 CLOSED、状态一致性 OPEN；协商线缆设计仍 NOT_APPROVED / DRAFT。QFCORE-ADR-047（2026-11-24，思考 6m27s，LIMITED REWORK）：D-05 设计 CLOSED (DESIGN) 不变，本机模型 ADAPTER_MODEL_VERIFIED 不变，整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；FCN-046-01 DESIGN_CONDITIONALLY_ACCEPTED / IMPLEMENTATION_OPEN；FCN-046-02 FORMAT_ACCEPTED / DISPATCH_CONTRACT_OPEN；FCN-046-03 ACK_RECOVERY_DESIGN_CLOSED / DOWNLOAD_INITIATION_OPEN；FCN-046-04 PARTIAL / REWORK_REQUIRED；FCN-046-05 DESIGN_PARTIAL / TEST_MATRIX_OPEN；FCN-046-06 DESIGN_CONDITIONALLY_ACCEPTED / PRODUCTION_BINDING_OPEN；FCN-B01-R1／FCN-B03-R1 仍 OPEN；协商线缆设计仍 NOT_APPROVED / DRAFT；协商实现 NOT_IMPLEMENTED。QFCORE-ADR-049（2026-11-24，思考 4m 3s，LIMITED REWORK）：D-05 设计 CLOSED (DESIGN) 不变，本机模型 ADAPTER_MODEL_VERIFIED 不变，整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；FCN-048-02／FCN-048-05／FCN-048-06 设计关闭，FCN-048-01 与 FCN-048-03 仍 PARTIAL，FCN-048-04 条件接受；协商线缆设计仍 NOT_APPROVED / DRAFT；协商实现 NOT_IMPLEMENTED。QFCORE-ADR-050（2026-11-24，思考 2m48s，LIMITED REWORK）：D-05 设计 CLOSED (DESIGN) 不变，本机模型 ADAPTER_MODEL_VERIFIED 不变，整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；FCN-049-01 PARTIAL / REVOCATION_CONTRACT_OPEN，FCN-049-02 CONDITIONAL PASS / REPLAY_ORDER_OPEN，FCN-049-03 CLOSED (DESIGN CONTRACT)；协商线缆设计仍 NOT_APPROVED / DRAFT；协商实现 NOT_IMPLEMENTED。QFCORE-ADR-051（2026-11-24，思考 2m43s，APPROVED (WIRE DESIGN)）：D-05 设计 CLOSED (DESIGN) 不变，本机模型 ADAPTER_MODEL_VERIFIED 不变，整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；FCN-050-01 CLOSED (WIRE DESIGN CONTRACT)，FCN-050-02 CLOSED (DESIGN CONTRACT)；协商线缆设计改判 APPROVED (WIRE DESIGN)，仅针对 feat/s06-negotiation-fix8 HEAD edbf695 所提交的 §6 协商设计；协商实现 NOT_IMPLEMENTED；kind／子类型编号 NOT_ALLOCATED，候选常量 NOT_FROZEN。 QFCORE-ADR-052（2026-11-24，思考 3m26s，LIMITED REWORK / PARTIAL FREEZE APPROVED）：D-05 设计 CLOSED (DESIGN) 不变，本机模型 ADAPTER_MODEL_VERIFIED 不变，整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；七项分配／冻结候选中五项批准冻结（A-1 kind 0x09、A-2 OpenConfirm 子类型 0x04、A-3 protocol_id=0x0001、A-4 能力证明有效期上限 300 秒、A-7 协商 body 上限 256 字节），A-5（2,000ms）与 A-6（3 次）暂缓冻结、仍为候选；规范基线 QFCORE-FCN-WIRE-DESIGN-v1.0.0 批准登记（锚点 c85b73f，设计批准来源 edbf695）；协商线缆设计仍 APPROVED (WIRE DESIGN)，不改判；协商实现 NOT_IMPLEMENTED；FCN-B01-R1／FCN-B03-R1 仍 OPEN；DEP-FCN-047-04 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED；main／生产不变。 QFCORE-ADR-053（2026-11-25，思考 3m 11s，LIMITED REWORK / A-6 FREEZE APPROVED）：FCN-052-01 CLOSED (REGISTRY CONTRACT)，附非阻塞编辑勘误（§6 标题与附录 A 对照行时态清理、“绝对终点时刻”统一为 §6.2.6 已有术语“绝对截止时刻”）；FCN-052-02 C.2 A-6 勘误 CLOSED (DESIGN CORRECTION)，36 项隔离模型测试 PASS；A-6（每子类型 3 次，1 次初发＋最多 2 次重发）批准冻结，A-5（2,000ms）暂缓冻结、仍为候选；§6 仍 APPROVED (WIRE DESIGN)，规范基线 QFCORE-FCN-WIRE-DESIGN-v1.0.0 维持；协商实现 NOT_IMPLEMENTED；FCN-B01-R1／FCN-B03-R1 仍 OPEN；DEP-FCN-047-04 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED；main／生产不变。 QFCORE-ADR-054（2026-11-25，思考 2m 20s，APPROVED (A-5 FREEZE / DESIGN PARAMETERS COMPLETE)）：A-5（2,000ms）批准冻结，七项线缆编号与参数至此全部完成设计层冻结；FCN-053-01 CLOSED (PARAMETER DECISION)；§6 仍 APPROVED (WIRE DESIGN)，规范基线 QFCORE-FCN-WIRE-DESIGN-v1.0.0 维持；协商实现 NOT_IMPLEMENTED；FCN-B01-R1／FCN-B03-R1 仍 OPEN；DEP-FCN-047-04 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED；main／生产不变。 |
| D-06 | ADR-006 OPEN 部分的文件操作授权假设 | 已关闭（设计）：QFCORE-ADR-028 改判 ADR-006 APPROVED (DESIGN)，B-01 CLOSED (DESIGN)，P0-A DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED；文件操作授权按 R-AUTH-9 特权路线与 ADR-006 §2.5 矩阵；真实 Windows Agent 文件落点与负向测试仍在实施门禁验收 | 已关闭（设计） |
| D-07 | 最终文件权限 mode 值、临时文件命名细则、白名单数据结构、TOCTOU 处理 | 由 P0-3 落实（§9、§10）；本文件只写契约。TOCTOU：QFCORE-ADR-030 方案 A 附条件批准（§9.5）：`validate_file_path()` 只做预检查，生产安全打开接口四函数契约为示意、未实现；Windows 句柄锚定与无副作用创建方案未验证前，生产文件 I/O 仍阻塞 | 路径校验与白名单数据结构：已实现并实测（P0-3：26 项集成＋11 项单元）<br>临时文件命名细则：已实现（§10：临时文件名含 transfer_id 不可预测成分）<br>最终文件权限 mode 值：本文件不定（§10：按平台默认安全值，不得放宽为全局可写）<br>TOCTOU 设备端 open-time 规则：**DESIGN_DECIDED / WINDOWS_OPEN_TIME_IMPLEMENTATION_NOT_VERIFIED** |

### 14.1 D-01／D-02／D-04／D-07-TOCTOU 审查材料（Sprint 06 L3，未裁决）

本节只备审查材料，不作决定。以下四项的状态均为**未裁决，仍待设计审查**，不得读成已决定；推荐方案只是本线向审查方提出的建议，以裁决回文为准，裁决回完前 §4.3、§7.4、§9 的立场一字不动。

**裁决已回（QFCORE-ADR-030，2026-11-23，思考 3m45s）**：四项均已裁决，正式结论已同步进本文件 §2.2／§4.3／§7.1／§7.4／§8.2／§8.3／§9 与 §14 表，以同步后的正文为准；本节下方的候选方案与推荐意见保留为审查历史，不得再读成当前立场。裁决结果：D-01 方案 A 附条件批准（与本线推荐一致，但纠正两处：PROTOCOL-v1 正本须加 kind=FILE 限定例外；分层乱序规则须按冻结口径写，不得宣称协议层已支持乱序块确认）；D-02 方案 A＋C 批准并 CLOSED (DESIGN)（与本线推荐一致）；D-04 **否决 A、选 B**（与本线推荐不同：新增 `MANIFEST_CONFLICT`、`CHUNK_HASH_MISMATCH` 两枚线缆码；另发现清单摘要不能证明完整清单相同的漏洞，须全字段比较）；D-07 方案 A 附条件批准（与本线推荐一致，但 Windows 等价机制本次一并裁决为最小规则，方案 B 明确否决，方案 C 的目录句柄锚定保留为必需机制）。FT-R01／FT-R02／FT-R03 为四项的直接后果，随同一整改包闭合，不另立课题。本文件整体仍 DRAFT。

未裁决的证据：QFCORE-ADR-027 的审查范围仅限 B-01 跨文件权限契约，其 §六执行令只要求改 Broker-isolation-design.md §6.1 的 T-ISO-1，未提及 D-01／D-02／D-04／TOCTOU；QFCORE-ADR-028 的审查范围为 T-ISO-1 是否与 R-AUTH-9 一致、ADR-006 能否改判、两项非阻塞勘误与 11 项 Verdict，其 §二～§六同样未提及上述四项。两份裁决均未就四项中的任何一项裁决。

不在本次审查包内：D-03（单传输文件大小上限，待实测后定）、D-05（清单页大小与批量 `ChunkAck` 窗口，待 P0-2／P0-4 落实）、D-06（已关闭（设计），见上表）。D-02 与 D-04 同属“是否新增线缆码”，提请审查方一并裁决，避免各新增一个造成码表碎片化。

#### D-01——文件帧是否服从控制通道 `frame_seq` 严格连续

**现状**：本文件 §4.3 取“不套用，块去重靠 `(transfer_id, index, sha256)`”。控制通道的 `frame_seq`／`input_seq` 严格连续规则（PROTOCOL-v1 §9：本方向、本会话代次内严格连续，首帧为 0，`incoming_frame_seq == last_frame_seq + 1`；旧代次序号不得续用，新代次 `frame_seq` 从 0 重计）只适用于控制通道。文件帧仍携带 Envelope 的 `session_id`、`generation`、`trace_id`、`nonce`（每帧唯一 128-bit，代次内保留 ≥ 300 秒）；代次不符的文件帧一律拒绝（§8.3）。分层上：存储层（P0-2 `FileReceiver::write_chunk`）接受任何合法块（验长度＋验哈希，已确认块幂等接受、不重写）；协议层（P0-4 `ResumeReceiver::accept_chunk`）只接受下一缺失块，跳号块拒绝；重复确认按 §8.3 幂等接受但不改变位图（任务书 shorthand 称“重复确认一律拒绝”，以源文件 §8.3 为准，见 Sprint 05 文档同步报告 §五.4）。断点续传（§8）依赖乱序到达与位图补发：发送端只补发位图为 0 的块。

**候选方案与利弊**：

- **方案 A——维持现状，不套用 `frame_seq` 严格连续**。利：与乱序到达、重复投递、断点续传天然契合，接收端按偏移落盘，无须重排缓冲；丢一帧不触发重建连；P0-2／P0-4 已实现并实测的分层行为无须返工；正确性已有三重保障（逐块哈希、已确认位图、提交前整文件哈希）。弊：控制通道与文件通道序号语义分叉；文件帧丢失只能由位图／超时发现，不能由 `frame_seq` 缺口立即发现；审计须同时看两套序号。
- **方案 B——文件帧也服从 `frame_seq` 严格连续，按序投递，缺口即重建连**。利：序号语义全通道统一；丢帧可立即发现。弊：乱序到达的块须缓冲或丢弃重传，与 §8 位图续传重复；丢一帧即重建连，断点续传成本上升；须重写 §4.3、§8 与 P0-2／P0-4 已实现的分层行为；代次推进时 `frame_seq` 从 0 重计，续传跨代次的帧序号对照须另行定义。
- **方案 C——文件帧带独立单调 `file_seq` 仅作诊断，不强制连续**。利：保留丢帧诊断能力，不强制重建。弊：新增一处待冻结定义（`file_seq` 生成、校验、跨代次规则）；诊断价值有限（位图已能发现缺失块）；两套序号之外再加一重语义。

**推荐方案及理由**：推荐方案 A。`frame_seq` 连续不能再增加文件传输的正确性，只能加快丢帧发现速度；而方案 B 的代价是推翻已实现的分层行为与续传机制；方案 C 的诊断收益可由位图与超时覆盖，不值得新增一处冻结定义。

**提请裁决的问题**：方案 A 是否可决；若否，方案 B 或 C 哪一个为准，§4.3 与 §8 须按何种措辞改写；存储层／协议层的分层说明是否随裁决一并冻结。

#### D-02——旧代次块的线缆错误码

**现状**：三处口径目前不一致。① 本文件 §7.4：旧代次块／旧代次凭据重放 → `SESSION_EXPIRED`，不可重试（须重新授权）。② 模型层（`crates/qfcore-protocol/src/lib.rs`，`InputRejection::error_code()`）：`GenerationMismatch` → `RECOVERY_DENIED`。③ PROTOCOL-v1 §8：无线缆码 `GENERATION_MISMATCH`；`RECOVERY_DENIED` 仅用于永久拒绝或不可恢复的安全策略拒绝（身份伪造、设备解绑、账号授权撤销、用户拒绝许可），临时失败绝不用本码；三次尝试耗尽走 `RecoveryAborted` → `Closed`，原因记内部标识 `RECOVERY_EXHAUSTED`，不新增线缆 `ErrorCode`。旧代次块是可恢复情形（新代次重新鉴别成功后可续传，见 §8），用永久拒绝码会误导发送端以为不可恢复。ADR-027／ADR-028 均未就本项裁决。

**候选方案与利弊**：

- **方案 A——维持 `SESSION_EXPIRED`**。本文件 §7.4 不动；模型层 `error_code()` 的 `GenerationMismatch` → `RECOVERY_DENIED` 须随裁决改为 `SESSION_EXPIRED`（或明确文件传输旧代次块不走 `InputRejection::GenerationMismatch` 的通用映射，另行映射），并补回归测试。利：与“须重新授权”的处置一致（`SESSION_EXPIRED` 在 PROTOCOL-v1 §8 的含义即须重新授权）；不新增线缆码，不改 PROTOCOL-v1 §8 码表；旧代次块仍是可恢复情形，语义正确。弊：调用方无法从线缆码区分“旧代次块”与“会话已 `Closed`／凭据过期”；须改模型层一处映射并补回归测试。
- **方案 B——新增 `GENERATION_MISMATCH` 线缆码，旧代次块专用**。利：诊断精确；发送端可据码明确走“新代次重新鉴别后续传”分支。弊：须改 PROTOCOL-v1 §8 码表、两端编解码与测试，扩大 v1 冻结面；旧端收到未知码须有缺省处理规则；与 D-04 的新增码问题同源，须一并裁决。
- **方案 C——线缆码维持 `SESSION_EXPIRED`，审计 detail 记明代次不符**。利：零线缆改动，审计可区分。弊：线上自动化重试逻辑无法据码分支，仍须查审计；单独实施意义有限，须与方案 A 合并才完整。

**推荐方案及理由**：推荐方案 A，并随方案 A 落实方案 C 的审计区分（detail 记明代次不符）。三处口径中只有方案 A 与“可恢复、须重新授权”的处置语义一致；方案 B 的诊断收益可由审计覆盖，不值得扩大冻结面；同时 `GenerationMismatch` 不得再映射为 `RECOVERY_DENIED`，该码按 PROTOCOL-v1 只用于永久拒绝。

**提请裁决的问题**：方案 A 是否可决；模型层映射改动是否随本次裁决一并批准（改动范围：`lib.rs` 的 `error_code()` 一处映射＋回归测试）；若否，方案 B 的新码命名与 PROTOCOL-v1 §8 增补措辞为何。

#### D-04——是否新增传输专用线缆错误码

**现状**：本文件 §7.4 复用 PROTOCOL-v1 §8 现有码，不新增传输专用码。清单冲突（同一 `transfer_id`、不同 `manifest_sha256`）→ `POLICY_DENIED`，不得用后到的清单覆盖已接受的清单；块哈希不符 → `POLICY_DENIED`，可重发该块；块序号超出 `chunk_count` → `SEQUENCE_VIOLATION`；旧代次块 → `SESSION_EXPIRED`（见 D-02）。`POLICY_DENIED` 当前承载多义：能力未授权、非法路径、块哈希不符、清单冲突、凭据携带 `automation.execute` 要求文件能力（§7.4 表）；PROTOCOL-v1 §8 已明确 `POLICY_DENIED` 不再作为帧解析错误的通用码。§7.4 表已用“是否可重试”列给出发送端决策依据（块哈希不符可重发该块；清单冲突／越权／非法路径不可重试）。ADR-027／ADR-028 均未就本项裁决。

**候选方案与利弊**：

- **方案 A——维持复用现有码，不新增**。利：码表冻结面最小；发送端决策依据已有（§7.4“是否可重试”列）；不改 PROTOCOL-v1 §8；P0-2／P0-4 已按此表实现并实测通过，未见实现歧义的实证。弊：`POLICY_DENIED` 多义，发送端无法仅凭线缆码区分“可重发该块”与“须重新授权”，须查 §7.4 表实现分支；新实现方只看码容易误判。
- **方案 B——新增专用码，如 `MANIFEST_CONFLICT`（清单冲突）、`CHUNK_HASH_MISMATCH`（块哈希不符）**。利：语义精确，发送端可据码自动决策（哈希不符重发该块；清单冲突拒绝整份清单、不覆盖）。弊：须改 PROTOCOL-v1 §8 码表、两端编解码与测试；旧端收到未知码须有缺省处理规则；新增码的枚举边界须一次定清（只加这两枚，还是连同 D-02 的 `GENERATION_MISMATCH` 一并加），否则后续还会再开新增口子。
- **方案 C——只新增其中一枚（清单冲突 `MANIFEST_CONFLICT`），其余复用**。利：改动最小，针对最易混淆的一处（清单冲突不可重试、不得覆盖已接受清单，与块哈希不符可重发最容易混）。弊：码表仍不完整，标准不统一（为何清单冲突有专用码而块哈希不符没有），后续仍可能再议。

**推荐方案及理由**：推荐方案 A。§7.4 表的“是否可重试”列已把发送端决策依据写全，新增码的收益只是让发送端少查一张表；`POLICY_DENIED` 的多义在 §7.4 表内已有逐项区分，未造成实现歧义的实证。若审查方认为多义已构成实现歧义，备选方案 C（仅清单冲突），不选方案 B（一次加两枚以上须另立码表修订案）。

**提请裁决的问题**：方案 A 是否可决；若否，方案 C 还是方案 B，新增码的准确命名与 PROTOCOL-v1 §8 增补措辞为何；D-02 与 D-04 是否一并裁决。

#### D-07-TOCTOU——设备端 open-time 重检规则（`openat2`／`O_NOFOLLOW`）

**现状**：本文件 §9.5：设备端落盘前对最终路径做规范化（canonicalization）与符号链接解析，解析后的真实路径必须仍在白名单目录内；校验与落盘之间不得留出竞态窗口（TOCTOU 由 P0-3 实现线处理并测试）。`file_access.rs` 的 `validate_file_path` 只在校验时 canonicalize（元数据只读），可发现校验时刻的符号链接逃逸；但其文档注释明言生产设备端须在打开时重检（`openat2`／`O_NOFOLLOW`）以关闭 TOCTOU 窗口，该打开时规则尚未决定；gate 本身不做文件 I／O，实际读写在调用方，校验通过后由调用方打开文件。P0-3 已实现并实测的部分：路径校验与白名单数据结构（26 项集成＋11 项单元）；临时文件命名已实现（§10：临时文件名含 `transfer_id` 不可预测成分）；最终文件权限 mode 值本文件不定（§10：按平台默认安全值，不得放宽为全局可写）。攻击窗口：校验时刻与打开时刻之间，攻击者替换路径组件（符号链接／目录重命名）可使已校验路径指向白名单外目标；仅靠校验时 canonicalize 不能关闭该窗口。平台现实：`openat2` 为 Linux 专属；QFCore 真实设备端为 Windows（ADR-006 新 Agent／IPC／Broker 均为 Windows 语义），Windows 没有 `openat2`，须另定等价机制；Linux 回环实测的结论不能直接套用于 Windows 设备端。ADR-027／ADR-028 均未就本项裁决。

**候选方案与利弊**：

- **方案 A——open-time 重检强制规则，分平台落点**。校验与打开必须是同一操作（或打开后立即复核打开的句柄），中间不留窗口；Linux 落点用 `openat2`（`RESOLVE_NO_SYMLINKS`／`RESOLVE_BENEATH` 等）或 `O_NOFOLLOW` 逐级打开＋`fstatat` 复核；Windows 落点由本次裁决明确等价调用，或另立待决项。利：从规则层面关闭窗口，语义清晰；分平台落点承认 Windows 与 Linux 调用差异，不把 Linux 规则硬套 Windows。弊：Windows 等价机制未定（须明确是 `CreateFile` 加 `FILE_FLAG_OPEN_REPARSE_POINT` 后复核句柄路径，还是对象管理器语义的其他组合）；若 Windows 落点另立待决项，本次裁决只批原则不批落地，设备端仍不能据此实现。
- **方案 B——两次校验（落盘前再 canonicalize 一次）**。利：实现简单，复用现有 canonicalize；收窄窗口。弊：两次校验之间仍有窗口，未根治，只是降低竞速成功概率；不构成安全保证，不得作为最终方案。
- **方案 C——目录 fd 锚定（自白名单根目录打开 dirfd，逐级 `openat(O_NOFOLLOW)`，全程不经过路径字符串重解析）**。利：最彻底，路径替换攻击面消失。弊：实现复杂度最高，须重写落盘路径打开逻辑（逐级 `openat`）；Windows 等价实现须另行设计；与现有 `validate_file_path` 返回 `PathBuf`、调用方再 open 的结构有接口影响（须传 dirfd／相对路径或复核结果）。

**推荐方案及理由**：推荐方案 A。方案 B 不构成保证，不能作为安全规则；方案 C 最彻底但接口改动大、Windows 落点同样未定，适合作为后续加固方向，不适合在本次审查中一次冻结；方案 A 在“规则强制＋分平台落点”的框架下可决，且把 Windows 等价机制的去留交给本次裁决。

**提请裁决的问题**：方案 A 是否可决；Windows 等价机制是本次一并裁决，还是另立待决项（若另立，设备端 open-time 规则是否仍算未关闭）；方案 B 是否明确不接受为最终方案；方案 C 是否列为后续加固方向。

### 14.2 QFCORE-ADR-034 批准后状态登记（2026-11-23）

**裁决已回（QFCORE-ADR-034，2026-11-23，思考 3m16s；七项修正差异复核）**：Q1～Q8 全部通过；FT-033-01～FT-033-07 全部 CLOSED；本文件由 DRAFT 改判 **APPROVED (DESIGN)**（审查基线 feat/s06-filefix2 HEAD cfe644b）。本节记录裁决 §十一的正式状态登记：

| 项目 | QFCORE-ADR-034 后状态 |
|---|---|
| FILE-TRANSFER-v1.md | APPROVED (DESIGN) |
| FT-033-01～FT-033-07 | 7/7 CLOSED |
| D-01 | DESIGN_CLOSED / ADAPTER_NOT_VERIFIED |
| D-02 | CLOSED (DESIGN) / MODEL_MAPPING_VERIFIED |
| D-04 | DESIGN_CLOSED / WIRE_MODEL_SYNCED / ADAPTER_NOT_VERIFIED |
| D-07-TOCTOU | DESIGN_DECIDED / WINDOWS_OPEN_TIME_IMPLEMENTATION_NOT_VERIFIED（保持不变） |
| D-03 | OPEN（保持不变） |
| D-05 | **CLOSED (DESIGN)**（QFCORE-ADR-037，2026-11-23 改判；ADR-034 登记时为 OPEN） |
| D-06 | CLOSED (DESIGN)（保持不变） |
| 清单页真实编码验证（a） | NOT_VERIFIED |
| 文件帧 nonce／授权接线（b） | OPEN（2026-11-24 差异复核，Q1 不通过，回滚登记：Q1-F1 传输级绑定——ChunkAckBatch／AckRequest／ResumeResponse 的 body 不携带 transfer_id，`Session::accept_file_message` 不接受也不检查 transfer_id，同一会话内多传输时 B 的有效 ACK 交给 A 的发送适配器且索引在 A 中也属于已发送块时无机制识别错误归属，仍依赖未经证明的外部路由正确性；Q1-F2 ResumeResponse 未绑定合法待应答请求——位图解码成功且块总数一致即调 `ResumeSender::resume()`，未要求先存在合法待应答的 ResumeRequest，与 §8.2“请求—核对清单—响应—恢复”的受信任对账流程存在差距；正常接收路径的鉴权、代次与 nonce 检查已接通部分保留，见 §14.4；QFCORE-ADR-041（2026-11-24，思考 4m47s）：Q2 通过（Q1-F2／Q3-F1 CLOSED，限模型接线）、Q4 通过（Q3-F2 CLOSED，限指定边界）；Q5 未关闭——Q1-F1 OPEN：方案（1）已批准设计（三类消息 body 增加 transfer_id[16]，body v2，严格版本隔离），尚未实施；(b) 继续 OPEN；D-05 适配器实施 IMPLEMENTATION_NOT_FULLY_VERIFIED）2026-11-24 绑定实施（分支 `feat/s06-adapter-bind`，见 §14.4）：三类 body 已按方案（1）改为 v2 并实测；Q1-F1 与 (b) 能否改判一律以 GPT 差异复核裁决为准，本文件不预断；复核通过前 D-05 适配器实施仍为 IMPLEMENTATION_NOT_FULLY_VERIFIED。QFCORE-ADR-042（2026-11-24，LIMITED REWORK / FILE-CHANNEL VERSION NEGOTIATION DECISION）：Q1-F1 改判 PARTIAL VERIFIED / OPEN（编码 VERIFIED、跨实例误推进 CLOSED、绑定拒绝前 nonce 消费顺序修复后待复核）；(b) 保持 IMPLEMENTATION_PARTIAL / OPEN；D-05 适配器实施保持 IMPLEMENTATION_NOT_FULLY_VERIFIED；Q4 协商架构方向 APPROVED (DESIGN DIRECTION)，跨实现线缆设计 NOT_APPROVED / NOT_IMPLEMENTED；D-03 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED。2026-11-24 绑定顺序整改（分支 `feat/s06-adapter-fix2`，见 §14.4）：三类 body 的 transfer_id 绑定检查已移到 nonce 登记之前，绑定拒绝不再消费 nonce、不刷新 `last_valid_user_action_ms`；Q1-F1 与 (b) 能否改判一律以 GPT 差异复核裁决为准，本文件不预断。QFCORE-ADR-043（2026-11-24，思考 3m19s，LIMITED REWORK）：Q1 PASS——ADR-042 §三问题一 CLOSED；Q1-F1 拆分：本机 v2↔v2 适配器绑定 CLOSED (MODEL ONLY)，跨实现文件通道版本隔离仍 OPEN；(b) 改判 ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN（不得改写为无范围限制的 (b) CLOSED）；D-05 本机模型 ADAPTER_MODEL_VERIFIED、整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；协商层架构方向 APPROVED (DESIGN DIRECTION) 维持 ADR-042，协商线缆设计 NOT_APPROVED、机制 NOT_IMPLEMENTED；D-03 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED。QFCORE-ADR-044（2026-11-24，思考 3m50s，LIMITED REWORK）：(b) 维持 ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN 不变；FCN-B01 探针禁令 CLOSED (DESIGN RULE)，生产已认证发现来源仍 OPEN；FCN-B02 PARTIAL / REWORK_REQUIRED；FCN-B03 证据边界 ACCEPTED、完整认证设计 OPEN；协商线缆设计 NOT_APPROVED / DRAFT；§8 十二问 6、8、10、11、12 APPROVED (DESIGN)。QFCORE-ADR-045（2026-11-24，思考 5m22s，LIMITED REWORK）：(b) 仍 ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN；FCN-B01-R1 OPEN（首选带外签名能力证明）；FCN-B02-R1 PARTIAL / OPEN（剩余明确拒绝语义）；FCN-B02-R2 PARTIAL / OPEN；FCN-B02-R3 CLOSED (DESIGN CORRECTION)，数值未冻结；FCN-B03-R1 OPEN（K-01 基础已确认）；FCN-B03-R2 PARTIAL / OPEN（剩余状态表一致性）；FCN-B01 禁止探针 CLOSED (DESIGN RULE) 不变；协商架构方向 APPROVED (DESIGN DIRECTION) 不变；协商线缆设计 NOT_APPROVED / DRAFT；协商实现 NOT_IMPLEMENTED；Q1-F1 本机 CLOSED (MODEL ONLY)／跨实现 OPEN；D-05 设计 CLOSED (DESIGN) 不变、整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-03 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED。QFCORE-ADR-046（2026-11-24，思考 3m36s，LIMITED REWORK）：(b) 仍 ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN；FCN-045-01 方向批准、实施 OPEN；FCN-045-02 CLOSED (DESIGN CORRECTION)；FCN-045-03 PARTIAL / OPEN；FCN-045-04 方案 B 方向批准、线缆合同 OPEN；FCN-045-05 方向批准、实施 OPEN；FCN-045-06 攻击模型 CLOSED、状态一致性 OPEN；R3 CLOSED (DESIGN CORRECTION)；协商线缆设计仍 NOT_APPROVED / DRAFT；协商实现 NOT_IMPLEMENTED；D-05 设计 CLOSED (DESIGN) 不变、整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-03 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED。QFCORE-ADR-047（2026-11-24，思考 6m27s，LIMITED REWORK）：(b) 仍 ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN；FCN-046-01 DESIGN_CONDITIONALLY_ACCEPTED / IMPLEMENTATION_OPEN；FCN-046-02 FORMAT_ACCEPTED / DISPATCH_CONTRACT_OPEN；FCN-046-03 ACK_RECOVERY_DESIGN_CLOSED / DOWNLOAD_INITIATION_OPEN；FCN-046-04 PARTIAL / REWORK_REQUIRED；FCN-046-05 DESIGN_PARTIAL / TEST_MATRIX_OPEN；FCN-046-06 DESIGN_CONDITIONALLY_ACCEPTED / PRODUCTION_BINDING_OPEN；FCN-B01-R1／FCN-B03-R1 仍 OPEN；FCN-B01 禁止探针 CLOSED (DESIGN RULE) 不变；协商架构方向 APPROVED (DESIGN DIRECTION) 不变；协商线缆设计 NOT_APPROVED / DRAFT；协商实现 NOT_IMPLEMENTED；Q1-F1 本机 CLOSED (MODEL ONLY)／跨实现 OPEN；D-05 设计 CLOSED (DESIGN) 不变、整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-03 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED。QFCORE-ADR-048（2026-11-24，LIMITED REWORK）：(b) 仍 ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN；FCN-047-01 PARTIAL / RUNTIME_EVIDENCE_AND_REVOCATION_CONTRACT_OPEN；FCN-047-02 CONDITIONAL DESIGN ACCEPTED / AUTHORIZATION_WIRING_OPEN；FCN-047-03 REWORK REQUIRED / SEMANTIC_ADMISSION_BEFORE_NONCE_OPEN；FCN-047-04 ROLE_CONTRACT_ACCEPTED / DOWNLOAD_TRIGGER_BINDING_OPEN；FCN-047-05 TEST_MATRIX_PARTIAL / N_C9_SEMANTICS_OPEN；FCN-047-06 CONNECTION_BINDING_DESIGN_ACCEPTED / PRODUCTION_EVIDENCE_OPEN；FCN-B01-R1／FCN-B03-R1 仍 OPEN；协商架构方向 APPROVED (DESIGN DIRECTION) 不变；协商线缆设计 NOT_APPROVED / DRAFT；协商实现 NOT_IMPLEMENTED；Q1-F1 本机 CLOSED (MODEL ONLY)／跨实现 OPEN；D-05 设计 CLOSED (DESIGN) 不变、整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-03 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED。QFCORE-ADR-049（2026-11-24，思考 4m 3s，LIMITED REWORK）：(b) 仍 ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN；FCN-048-01 PARTIAL / DESIGN_CONTRACT_OPEN；FCN-048-02 CLOSED (DESIGN CONTRACT)；FCN-048-03 PARTIAL / REWORK_REQUIRED；FCN-048-04 CONDITIONAL DESIGN ACCEPTED / DEPENDENCY_OPEN；FCN-048-05 CLOSED (DESIGN CORRECTION)；FCN-048-06 CLOSED (DESIGN CONTRACT)；FCN-B01-R1／FCN-B03-R1 仍 OPEN；协商架构方向 APPROVED (DESIGN DIRECTION) 不变；协商线缆设计 NOT_APPROVED / DRAFT；协商实现 NOT_IMPLEMENTED；Q1-F1 本机 CLOSED (MODEL ONLY)／跨实现 OPEN；D-05 设计 CLOSED (DESIGN) 不变、整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-03 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED。QFCORE-ADR-050（2026-11-24，思考 2m48s，LIMITED REWORK）：(b) 仍 ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN；FCN-049-01 PARTIAL / REVOCATION_CONTRACT_OPEN；FCN-049-02 CONDITIONAL PASS / REPLAY_ORDER_OPEN，其中 ACCEPT／REJECT_KEEP／REJECT_TERMINAL 状态合同 CLOSED (DESIGN SUBRULE)；FCN-049-03 CLOSED (DESIGN CONTRACT)；FCN-B01-R1／FCN-B03-R1 仍 OPEN；协商架构方向 APPROVED (DESIGN DIRECTION) 不变；协商线缆设计 NOT_APPROVED / DRAFT；协商实现 NOT_IMPLEMENTED；Q1-F1 本机 CLOSED (MODEL ONLY)／跨实现 OPEN；D-05 设计 CLOSED (DESIGN) 不变、整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-03 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED。QFCORE-ADR-051（2026-11-24，思考 2m43s，APPROVED (WIRE DESIGN)）：(b) 仍 ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN；FCN-050-01 CLOSED (WIRE DESIGN CONTRACT)，FCN-050-02 CLOSED (DESIGN CONTRACT)；协商线缆设计改判 APPROVED (WIRE DESIGN)，仅针对 feat/s06-negotiation-fix8 HEAD edbf695 所提交的 §6 协商设计；协商实现 NOT_IMPLEMENTED；kind／子类型编号 NOT_ALLOCATED，候选常量 NOT_FROZEN；FCN-B01-R1／FCN-B03-R1 仍 OPEN；Q1-F1 本机 CLOSED (MODEL ONLY)／跨实现 OPEN；D-05 设计 CLOSED (DESIGN) 不变、整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-03 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED。 QFCORE-ADR-052（2026-11-24，思考 3m26s，LIMITED REWORK / PARTIAL FREEZE APPROVED）：(b) 仍 ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN；七项分配／冻结候选中五项批准冻结（A-1 kind 0x09、A-2 OpenConfirm 子类型 0x04、A-3 protocol_id=0x0001、A-4 能力证明有效期上限 300 秒、A-7 协商 body 上限 256 字节），A-5（2,000ms）与 A-6（3 次）暂缓冻结，A-6 另有 C.2“预算耗尽即终态”限定勘误与测试证据待补（FCN-052-02）；规范基线 QFCORE-FCN-WIRE-DESIGN-v1.0.0 批准登记（锚点 c85b73f，设计批准来源 edbf695）；协商线缆设计仍 APPROVED (WIRE DESIGN)，不改判；协商实现 NOT_IMPLEMENTED；FCN-B01-R1／FCN-B03-R1 仍 OPEN；D-05 设计 CLOSED (DESIGN) 不变、整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-03 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED；main／生产不变。 QFCORE-ADR-053（2026-11-25，思考 3m 11s，LIMITED REWORK / A-6 FREEZE APPROVED）：(b) 仍 ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN；FCN-052-01 CLOSED (REGISTRY CONTRACT) 附非阻塞编辑勘误，FCN-052-02 C.2 A-6 勘误 CLOSED (DESIGN CORRECTION)，36 项隔离模型测试 PASS；A-6（3 次）批准冻结，A-5（2,000ms）暂缓冻结、仍为候选；§6 仍 APPROVED (WIRE DESIGN)，基线 QFCORE-FCN-WIRE-DESIGN-v1.0.0 维持；协商实现 NOT_IMPLEMENTED；FCN-B01-R1／FCN-B03-R1 仍 OPEN；D-05 设计 CLOSED (DESIGN) 不变、整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-03 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED；main／生产不变。 QFCORE-ADR-054（2026-11-25，思考 2m 20s，APPROVED (A-5 FREEZE / DESIGN PARAMETERS COMPLETE)）：(b) 仍 ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN；A-5（2,000ms）批准冻结，七项全部完成设计层冻结；FCN-053-01 CLOSED (PARAMETER DECISION)；§6 仍 APPROVED (WIRE DESIGN)，基线 QFCORE-FCN-WIRE-DESIGN-v1.0.0 维持；协商实现 NOT_IMPLEMENTED；FCN-B01-R1／FCN-B03-R1 仍 OPEN；DEP-FCN-047-04 仍 OPEN；D-05 设计 CLOSED (DESIGN) 不变、整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-03 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED；main／生产不变。 |
| MALFORMED_FRAME 会话关闭消费点（c） | CLOSED（本机适配器模型层；2026-11-24 差异复核，Q2 有条件通过，验收仍 OPEN，回滚登记：关闭逻辑基本成立，但逐路径负向测试三件套不完整，缺失项——session_id 少于 16 字节的专门测试；request_id 超过 16 字节的超长测试（仅有不足测试）；空 parameters 的专门测试；多种 body 解码失败的分别覆盖（Manifest、ManifestPage、ChunkAckBatch、ResumeResponse 等）；接收侧内层 Control 超过 65,536 字节的独立接收侧测试（仅有发送侧拒绝测试）；非法 ACK 整个位图逐位不变的断言（当前只查确认数，位图由 [true, false] 变为 [false, true] 时确认数同为 1，无法检出）；畸形原始帧未全部通过统一三件套断言；QFCORE-ADR-041（2026-11-24，思考 4m47s）：Q3 通过，Q2-F1 CLOSED，(c) 改判 CLOSED（本机适配器模型层）） |
| 真实文件传输端到端安全验收 | NOT_PASSED |

三处已知缺口 (a)(b)(c) 均不阻塞设计改判，但全部阻塞相应真实文件传输能力的端到端实施验收；后续工作（传输适配器、分页编码、真实安全校验、错误关闭接线）须分别留下实际实现与测试证据，不得沿用本次 DESIGN 结论代证。D-03／D-05 的待定参数不因本次改判而自动获得批准；真实中继、Windows 设备端安全文件 I/O 亦不因此放行。

**2026-11-24 差异复核回滚登记（未编号，思考 3m48s；审查基线 feat/s06-adapter HEAD 9db48d4）**：Q1 不通过（(b) OPEN）、Q2 有条件通过（(c) 验收仍 OPEN）、Q3 不通过（D-05 适配器实施 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-05 设计 CLOSED (DESIGN) 不变）、Q4 不通过（PARTIAL ACCEPTED）；最终裁决：本包不予整体实施验收通过；已有设计裁决不撤销，未涉及的模块不重审。D-01／D-02 限定范围的验证结论保留（见 §14 表）；D-04 改 ADAPTER_NOT_FULLY_VERIFIED（见 §14 表 D-04 行）；(b)(c) 已按上表改回 OPEN。D-03 仍 OPEN；真实文件传输端到端安全验收仍 NOT_PASSED；真实文件 I／O 仍未验收。本轮整改实施中，待 GPT 差异复核裁决后登记。

**QFCORE-ADR-041 批准后状态登记（2026-11-24，思考 4m47s；整改差异复核，LIMITED REWORK / SCOPED DESIGN DECISION）**：Q1 通过（D-04 两处漏检 CLOSED，可改判 ADAPTER_VERIFIED，仅限本机模型）、Q2 通过（Q1-F2／Q3-F1 CLOSED，限模型接线）、Q3 通过（Q2-F1 CLOSED，(c) 可改判 CLOSED）、Q4 通过（Q3-F2 CLOSED，限指定边界）、Q5 未关闭（Q1-F1 OPEN；正式选方案（1）：三类消息 body 增加 transfer_id[16]，否决方案（2）；设计方案已裁决，实施缺口仍 OPEN）；(b) 继续 OPEN；D-05 适配器实施 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-01／D-02 限定范围结论不变；D-03 仍 OPEN；真实文件 I／O／端到端仍 NOT_PASSED；main／生产不变。上述 (c) 与 D-04 的改判已同步进 §14／§14.2 表。

### 14.3 D-05 分页编码实测（Sprint 06，QFCORE-ADR-035 审查包）

本节记录 QFCORE-ADR-034 §十 (a) 的实测闭合（回环层，非真机）。**D-05 本身是否改判 CLOSED (DESIGN) 仍待 QFCORE-ADR-035 裁决，本节不作改判**。

| 实测项 | 实测值 |
|---|---|
| 满页清单页字节数（37 头＋1,024×40） | 40,997（断言等于 `MANIFEST_PAGE_MAX_ENCODED`） |
| 满页包进真实内层 Control 后总长度 | **41,023**（`input_type=FILE_OPERATION`、`input_seq=0`、页字节放 `parameters`、`authorization_context_ref`=16 字节 session_id、`generation=1`；prost 真实编码，见 `tests/s06_paging.rs` 的 `s06_d05_full_page_control_serialized_under_64kib`） |
| Control 额外开销 | 26（input_type 字段 2＋parameters 长度头 4＋16 字节 ref 字段 18＋generation 字段 2；input_seq=0 按 proto3 省略） |
| 相对 65,536 的余量 | 24,513 |
| 对照：空 ref＋generation=0（开销下限） | 41,003（开销 6，余量 24,533） |
| 对照：空 ref＋generation=1 | 41,005（开销 8，余量 24,531） |
| 满 64 批 ChunkAckBatch 编码 | 258（与 §8.1“每批 ≤ 258 字节”一致） |
| 满页帧经真实 Envelope 调 `Session::accept_file_frame` | Ok（线缆总长含 4 字节前缀＋Envelope 为 41,075 字节） |

结论：**40,997 与实测 Control 总长度不一致**——40,997 只是页本身；**41,023 是指定字段值（16 字节授权上下文引用、generation=1）下的实测 Control 总长度，不是所有情况下的绝对编码上限**（generation 为变长编码，代次增大时长度可能变化）；**生产检查仍以实际序列化 Control 长度 ≤65,536 为准**。41,023 ≤ 65,536，满页帧在限内，无须拒绝或重新分页。`authorization_context_ref` 取 16 字节 session_id（与 `handshake.rs` 的 `encode_post_frame` 一致；另一候选 `credential_id` 同样 16 字节，结论不受影响）。回环 peer（`examples/s05_file_peer.rs`）用实验本地帧、不是真实 Control 载体，文件帧发送方现为 Sprint 06 适配器（`file_adapter.rs` 的 `build_file_frame`，见 §14.4），本次实测按冻结载体规则构造。§14.2 表中 (a) 的 NOT_VERIFIED 自本节起更新为**已实测（回环层）**；(b)(c) 与端到端验收状态不变；D-03 保持 OPEN 一字不动。（(b)(c) 现行状态见 §14.2 的 2026-11-24 回滚登记。）

**QFCORE-ADR-035（2026-11-23，思考 5m29s，CONDITIONAL-NO-GO）**：Q1 通过（1,024 冻结）、Q3 通过（(a) CLOSED）、Q2 数值 64 冻结但语义待通过——剩余 D05-R1（非满批前进保证）、D05-R2（非法确认不得推进位图）；D-05 保持 OPEN。本分支已实现 D05-R1／D05-R2（确认请求机制见 §8.1，`resume.rs`：`AckRequest`／`flush_ack_on_request`／已发送记录／先验证再应用；新增回归测试见 `resume.rs` 的 `d05_r1_*` 与 `d05_r2_*`），待下一轮差异复核（预期 ADR-036）确认后方可改判。

**QFCORE-ADR-037（2026-11-23，思考 2m26s，APPROVED）**：Q1～Q4 全部通过——D05-R1-F1（请求后刷新并排空 ACK）CLOSED、D05-R2-F1（跨代次清空 sent）CLOSED、§8.1 两处契约句通过；**D-05 正式改判 CLOSED (DESIGN)**（审查基线 feat/s06-paging-fix2 HEAD 96d1814；D05-R1／D05-R2 全部 CLOSED）。§14 表与 §14.2 表中 D-05 的状态已同步改判；ADR-035／036 的历史记录原貌保留。D-03 保持 OPEN；真实传输适配器、ACK 消息绑定、授权与 nonce、错误消费和实际文件 I/O 等实施门禁未因本次设计改判而验收，须分别验证。

### 14.4 Sprint 06 真实传输适配器——ADR-034 §十 (b)(c) 闭合（2026-11-24）

本节登记 QFCORE-ADR-034 §十 (b)(c) 的实施闭合。实现在 `crates/qfcore-protocol/src/file_adapter.rs`（新模块，`FileTransferAdapter`），审查基线为本分支（feat/s06-adapter）新 HEAD；回归测试在 `crates/qfcore-protocol/tests/s06_adapter.rs`（30 项集成测试）与 `file_adapter.rs` 内置单元测试（4 项）。

已实现并实测（均为本机模型层实测，非真机）：

- 接收：完整线缆帧经 `decode_trusted_frame` 全链路解码；核对 CONTROL＋FILE_OPERATION、`input_seq` 0、信封与内层代次一致、session_id 绑定、request_id 恰 16 字节作 nonce；按 kind 定 required 能力；依次过 `accept_file_frame` 与 choke point `accept_file_message`，全过才许调 `accept_chunk`／`accept_manifest`；任一失败按协议错误码拒绝、不写盘（不改重组缓冲）、不改位图；`MALFORMED_FRAME`／`FRAME_TOO_LARGE` 时内部先 `close_for_malformed_frame()` 再返回；非 FILE_OPERATION 的 Control 误入返回 `NotAFileFrame`（wire_code 为永不上线缆的 `LOCAL_ROUTING_ERROR`），不关闭会话、不改状态。
- 发送：`build_file_frame` 按冻结载体规则构造完整 LP4 帧（CONTROL＋FILE_OPERATION、input_seq 0、frame_seq 取当前控制计数器值不递增不消耗、authorization_context_ref＝session_id、每帧 nonce 由调用方提供）；Control ＞ 65,536 或整帧 ＞ 1,048,576 时拒绝构造、永不发出；另有 `next_chunk_frame`／`manifest(_header/_page)_frame`／`ack_request_frame`／`next_ack_batch_frame`／`resume_request_frame`／`resume_response_frame`；发送前同样校验 InputReady＋租约＋能力。
- ACK 绑定：ChunkAckBatch 的传输／代次绑定由适配器实例＋choke point 承担；`ResumeSender::resume()` 是唯一受信任恢复路径，不走 `apply_ack_batch`。（QFCORE-ADR-041：ResumeResponse 待应答绑定已关闭（Q1-F2／Q3-F1 CLOSED）；传输级绑定原缺独立可核验的传输关联——Q1-F1 OPEN，方案（1）设计已批准（三类 body 增加 transfer_id[16]）；绑定实施已在本分支落地（见本节末登记段），Q1-F1 与 (b) 能否改判待 GPT 差异复核，本文件不预断；见 §14.2／§14.4。）
- `parameters` 编码：`kind:u8 || body`，kind 0x01 Manifest／0x02 ManifestHeader／0x03 ManifestPage／0x04 Chunk／0x05 ChunkAckBatch／0x06 AckRequest／0x07 ResumeRequest／0x08 ResumeResponse；未知 kind → `MALFORMED_FRAME`＋关闭。§4.2 其余消息（ManifestAck／Reject、ChunkReject、TransferCancel／Complete／Error）本次不分配 kind、不实现，记为“未接线，须另行设计裁决后方可分配 kind”。

改判（2026-11-24 差异复核后回滚登记）：D-01／D-02 的限定范围验证结论保留（见 §14 表）；D-04 改回 ADAPTER_NOT_FULLY_VERIFIED（原登记已撤销，见 §14 表 D-04 行）；§14.2 表中 (b)(c) 由 CLOSED 改回 OPEN（见 §14.2）。原 2026-11-24 初版登记的 D-04／(b)(c) 关闭结论未经本次复核支持，视为提前状态登记，已撤销。

**2026-11-24 差异复核（未编号，思考 3m48s）**：提问附件 FILE-TRANSFER-v1.md、QFCORE-ADR-037 裁决全文、code-excerpt-adapter-20261124.txt；审查基线 feat/s06-adapter HEAD 9db48d4；CI（GitHub Actions 45347356226，completed／success）与 30 项集成测试为有效实施证据，但不足以覆盖以下确定性反例。本节主体准确，但状态结论过早：Q1 不通过（(b) OPEN，Q1-F1／Q1-F2 见 §14.2）、Q2 有条件通过（(c) 验收仍 OPEN，Q2-F1 见 §14.2）、Q3 不通过（D-05 适配器实施 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-05 设计 CLOSED (DESIGN) 不变）、Q4 不通过（PARTIAL ACCEPTED）；最终裁决：本包不予整体实施验收通过；已有设计裁决不撤销，未涉及的模块不重审。上述 (b)(c) 与 D-04 的回滚已同步进 §14／§14.2；整改实施中，待 GPT 差异复核裁决后登记。

**2026-11-24 整改实施登记（未裁决，仅记实施事实）**：针对上述复核的五项整改（Header 全字段比对、组装后重复页区分幂等／冲突、ResumeResponse 绑定待应答请求、Q2-F1 三件套补齐、65 块积压边界）已在分支 `feat/s06-adapter-fix` 落地（代码 HEAD `e11eddc`，`s06_adapter` 50/50、全量 653/653、质量门 6/6、Actions 45355389952 success；Q1-F1 剩余边界——B 的有效 ACK 索引恰好也在 A 已发送集合内时帧内无字段可区分——仍 OPEN，待设计裁决）。(b)(c) 与 D-04 是否改判，一律以 GPT 差异复核裁决为准，本段不作改判。

**QFCORE-ADR-041 批准后登记（2026-11-24，思考 4m47s）**：Q1～Q4 通过，Q5 未关闭；D-04 改判 ADAPTER_VERIFIED（仅限本机适配器模型），(c) 改判 CLOSED（本机适配器模型层），见 §14／§14.2；Q1-F1 OPEN，方案（1）设计已批准（三类 body 增加 transfer_id[16]，body v2，严格版本隔离），实施待下一阶段；(b) 继续 OPEN；D-05 适配器实施 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-03 仍 OPEN；真实文件 I/O／端到端仍 NOT_PASSED。

**2026-11-24 传输绑定实施登记（QFCORE-ADR-041 Q1-F1，分支 `feat/s06-adapter-bind`；未裁决，仅记实施事实）**：三类消息 body 已按方案（1）改为 v2：`ChunkAckBatch` 为 `transfer_id[16] || ChunkAckBatch::encode()`（本体上限 258 字节不变，v2 body 上限 274 字节），`AckRequest` 为 `transfer_id[16]`，`ResumeResponse` 为 `transfer_id[16] || ConfirmedBitmap::encode()`；接收判定按 §8.1 接收判定表（短 body 关闭、错 id 拒绝不关闭、超长 `AckRequest` 关闭、坏余码关闭、正确才继续既有授权／nonce／代次及续传语义验证、无合法待应答的 `ResumeResponse` 拒绝不恢复），判定顺序与既有顺序一致；旧端严格版本隔离、v2-only 强制校验；其他 kind、`.proto` 字段、九态机、既有错误码编号、D-05 冻结的 1,024／64 全部未动。代码 HEAD `bcff72c`（父 `65a7b2c`，自 `feat/s06-adapter-fix` 新 HEAD 分出；本仓库 `~/workspace/qfcore-s06-adapter-bind`，主仓库未碰，main 仍 `f429bf9`）；`s06_adapter` 66/66、全量 669/669（31 套件、0 失败）、本地质量门 6/6、clippy 零警告；GitHub Actions 45365435296（head_sha `bcff72c`，completed／success）。反向验证 10 项：逐项撤掉检查后对应新测试全部 FAIL，恢复后全部 PASS（见交卷报告）。Q1-F1 与 (b) 能否改判、D-05 适配器实施能否改判，一律以 GPT 差异复核裁决为准，本段不预断。跨实现版本协商机制未落点：文件通道建立处（Manifest 交换、能力授权 `FileRead`／`FileWrite`）无可复用的版本／能力确认点（Manifest 无编码版本字段，能力项无版本语义），未擅自编新握手、未改全局握手结构、未启用新协议版本；待裁决问题 Q4 已随复核包提交（见交卷报告），本次不擅自定。

**2026-11-24 绑定顺序整改实施登记（QFCORE-ADR-042 §三问题一，分支 `feat/s06-adapter-fix2`；未裁决，仅记实施事实）**：三类 v2 body（`ChunkAckBatch`／`AckRequest`／`ResumeResponse`）的 transfer_id 绑定检查已移到 `Session::accept_file_message` 的 nonce 登记之前：`receive_wire_frame` 在 `accept_file_frame` 之后、choke point 之前对三类 body 做绑定预检（短 body 关闭、错 id 拒绝不关闭），绑定拒绝不登记 nonce、不刷新 `last_valid_user_action_ms`、不改任何传输状态；正确才继续既有授权／nonce／代次／续传语义验证，判定顺序与 ADR-041 §三契约其余部分一致（长度预检 → 查 id → 解余码 → AckRequest 超长 → pending → resume()），只把 nonce 登记挪到绑定检查之后；分发处保留绑定复核（预检通过后恒通过）。`accept_file_message` 本身未动，其他 kind 与控制帧等其他路径的 nonce 语义不变；`.proto`、九态机、既有错误码编号、D-05 冻结的 1,024／64 全部未动。旧跨实例测试已按新语义修正（同一原始帧复用，不再以新 nonce 重建）；新增 3 项测试（AckRequest 同帧复用、ResumeResponse 同帧复用、绑定拒绝不刷新 idle 时钟——经 `check_timeouts`／`IDLE_TIMEOUT_MS` 行为观测，未放宽生产可见性、未新增 pub API）。`s06_adapter` 69/69、全量 672/672（31 套件、0 失败）、本地质量门 6/6、clippy 零警告；GitHub Actions 45376112343（head_sha `c631f88`，completed／success）。反向验证 4 项：撤掉预检后 3 项新测试与修正的跨实例测试全部 FAIL，恢复后全部 PASS（见交卷报告）。Q1-F1 与 (b) 能否改判、D-05 适配器实施能否改判，一律以 GPT 差异复核裁决为准，本段不预断；Q1-F1 仍为 PARTIAL VERIFIED / OPEN，未关闭。Q4 跨实现版本协商线缆设计仍 NOT_APPROVED / NOT_IMPLEMENTED，本次未动。

**2026-11-24 文件通道版本协商层设计稿登记（QFCORE-ADR-042 Q4(b)，分支 `feat/s06-adapter-fix2`；仅记设计稿存在，不改任何已登记状态）**：设计稿 `docs/FILE-CHANNEL-NEGOTIATION-v1.md` 已新增，状态 **DRAFT（提议待批）**，待 GPT 独立协议设计审查与明确批准后方可实施；未批准前不得据此写代码、不得占用新 kind、不得改 `.proto` 或全局握手。Q1-F1、(b)、D-05 适配器实施、D-03、真实文件 I/O／端到端等状态一律未动，以 §14／§14.2 登记为准。

**2026-11-24 协商层限定修订登记（QFCORE-ADR-043 §八，分支 `feat/s06-negotiation-fix`，设计稿修订提交 `5e62996`；仅记修订事实，不改任何已登记状态）**：`docs/FILE-CHANNEL-NEGOTIATION-v1.md` 已按 ADR-043 §八限定修订，只修 FCN-B01 安全引导（§6.1）、FCN-B02 完整协议契约（§6.2）、FCN-B03 认证与防降级（§6.3），并落实 ADR-043 §六两处勘误（§3 R9 未裁决终态细节移 §6.4、文件头“不备复核包”更正）；§6 全部内容仍标“提议待批”，§2 顺序保留“冻结顺序”，0x09 仍为未占用候选、不批准分配，全部新增数值与规则均为候选。Q1-F1 跨实现准入、(b)、D-05 整体、协商线缆设计与实施均未改判；差异复核包已备好（登记号候选 QFCORE-ADR-044），由主代理亲自发 GPT，本线不发。

**QFCORE-ADR-043 批准后登记（2026-11-24，思考 3m19s，LIMITED REWORK；裁决全文存档 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-043-ruling-20261124-full.md`，18,718 字节，SHA-256 `ddcac3bfbe415c9f812fe175a0051e772d07280d55401b3187e4318a5954b4b4`）**：Q1 nonce 顺序修复 PASS，ADR-042 §三问题一 CLOSED；Q1-F1 拆分——本机 v2↔v2 适配器绑定 CLOSED (MODEL ONLY)，跨实现文件通道版本隔离 OPEN；(b) 改判 ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN（不得改写为无范围限制的 (b) CLOSED）；D-05 设计 CLOSED (DESIGN) 不变，本机适配器模型 ADAPTER_MODEL_VERIFIED，整体实施证据仍 IMPLEMENTATION_NOT_FULLY_VERIFIED，跨实现文件通道实施 NOT_VERIFIED；协商层架构方向 APPROVED (DESIGN DIRECTION)，维持 ADR-042；`FILE-CHANNEL-NEGOTIATION-v1.md` 为 LIMITED REWORK / DRAFT，协商线缆设计 NOT_APPROVED、协商机制 NOT_IMPLEMENTED；D-03 仍 OPEN；真实 Windows 文件 I/O NOT_VERIFIED，真实文件传输端到端 NOT_PASSED；main／生产不变。§8 十二问逐项：1 kind 编号 待通过（0x09 可保留为未占用候选，不批准分配；须先解决安全引导）；2 字段与编码 待通过（字段方向合理，但缺少确定的请求关联、规范编码和安全载体）；3 状态转移 有条件通过（可保留独立文件通道状态；需补双方确认与丢失消息后的转移）；4 超时／重传 待通过（必须明确有限超时及次数上限，不能无限等待）；5 防降级校验 不通过（C1 的真实认证保证未证明，C2／C3 不能单独替代认证）；6 代次绑定 方向通过（收到协商消息、开放通道、接收文件消息时均须检查当前代次）；7 失败终态 有条件通过（文件通道拒绝、会话保留的原则批准，错误映射与重试规则待定）；8 发起方与冲突 待通过（需固定每次协商的发起角色及同时发起的裁决）；9 nonce 接线 待通过（必须防重放，先验证归属再登记；具体安全入口未定）；10 与 §8.1 的关系 方向通过（协商准入门位于文件业务判定之前）；11 多传输并发 通过设计方向（每会话每代次一次，多个传输共享协商结果）；12 矩阵更新条件 通过（无正式测试与复核前维持现行禁令）。两实质阻塞：N-01 安全引导——否决直接向未知版本端发送新 FILE_OPERATION kind（0x09 起）作为协商探针，旧端遇未知 kind 按现有规则报 MALFORMED_FRAME 并关闭整个 Session，可能牵连其他已授权能力、违反 R5，须先证明旧端可安全处理的已鉴别版本发现入口，或以经认证的带外信息证明对端支持协商协议；N-02 防降级密码学保证未证实——C1 须证明协商消息确得具有完整性和对端身份保证的传输层或消息认证保护，C2 未经认证的 transcript 哈希不能独立阻止中间人改写消息和摘要，C3 随机挑战及回显不能单独提供身份认证，最终设计须以有明确证据的已认证通道为安全基础。下一轮只修 FCN-B01 安全引导、FCN-B02 完整协议契约、FCN-B03 认证与防降级；不重审已通过的三类 body v2 编码、D-04、(c)、D-05 设计，不重复整改本轮通过的 nonce 顺序修复。本裁决不放行跨实现协商编码、真实文件 I/O、真实中继或生产部署。上述改判已同步进 §14 表 D-05 行与 §14.2 表 (b) 行；ADR-042 及更早登记的历史记录原貌保留。

**QFCORE-ADR-044 批准后登记（2026-11-24，思考 3m50s，LIMITED REWORK；裁决全文存档 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-044-ruling-20261124-full.md`，20,643 字节，SHA-256 `75cb698c81087e3ea487a991e6aed184905d4818a5ad607ba94f03e691752d88`）**：总裁决 LIMITED REWORK——协商稿 §6 未批准（NOT_APPROVED / DRAFT），协商机制继续 DRAFT，实施门禁不开启。Q1 FCN-B01：禁止未知端新 kind 探针正式 CLOSED (DESIGN RULE)（旧端 `FileMessageKind::from_byte()` 不认识 0x09，随后 `receive_wire_frame()` 执行 `close_for_malformed_frame()` 关闭整个 Session，单 kind 与多 kind 均不能靠 body 子类型绕过）；发现门、失败终态 DESIGN_ACCEPTED / IMPLEMENTATION_OPEN；生产已认证发现来源 OPEN——剩余最小整改 FCN-B01-R1：为生产明确一个旧端能够安全忽略、同时可以鉴别其来源与目标设备绑定关系的能力证明入口，不能只写“将来在握手或授权中增加通告”（全局握手仍冻结）。Q2 FCN-B02：CONTRACT_CONVERGED / DETERMINISTIC_GAPS_OPEN，四处确定性缺口——F1：N-T5 迟到 5,000ms 测试与超时状态机矛盾（t=5,000ms 时发起方仍处于已提议状态；“6 秒必在 idle 超时前终结”须改为有前置时间条件的单方候选重试上界）；F2：版本交集与 transcript 绑定不完整（transcript 未含响应方版本列表；须强制 `selected_version ∈ proposal_versions ∩ responder_versions`，`selected_version=0` 规定单独合法形状）；F3：拒绝状态与重复消息规则不一致（须统一“错误类别×当前状态×错误码×下一状态”表；响应式重发须计入上限）；F4：Ack 丢失后通道开放与重发边界（须二选一：方案 A 协商 Ack 与后续文件消息建立经验证的有序交付关系、跨 stream 加通道就绪门（推荐优先研究），或方案 B 增加响应端开放确认、controller 在取得确认前处于 OPEN_PENDING_PEER）。数值：2,000ms、3 次、count≤8、body 256 字节均只接受为候选、不冻结；43 字节头算术正确。Q3 FCN-B03：证据分层 ACCEPTED（EVIDENCE_BOUNDARIES_ACCEPTED），完整认证设计仍 OPEN（AUTHENTICATION_AND_TRANSCRIPT_OPEN）——须分开 TLS 层失败（情况 A：TLS 完整性校验应阻止篡改，不要求一律表现为 POLICY_DENIED 且会话存活）与应用层拒绝（情况 B：文件通道拒绝、尽量保留会话）；transcript 须绑定 domain_separator＋protocol_id＋request_id＋session_id＋generation＋双角色＋双方规范化版本列表＋selected_version＋outcome；C1／C2／C3 保留为候选方向，不批准“已满足主动攻击者模型”。Q4 §8 十二问：1 CONDITIONAL DESIGN ACCEPTED（单 kind＋子类型为优先方案，0x09、0x01–0x03 均不正式分配）；2 REWORK；3 REWORK；4 REWORK；5 REWORK；6 APPROVED (DESIGN)（代次绑定三处复核）；7 CONDITIONAL；8 APPROVED (DESIGN)（controller 发起、device 响应，不批准双端并行发起）；9 CONDITIONAL；10 APPROVED (DESIGN)（§8.1 前置门）；11 APPROVED (DESIGN)（多传输并发）；12 APPROVED (DESIGN)（互操作矩阵）。§6“提议待批”口径总体正确，另有四处易误读表述下一稿须修正（§6.2.3“发起方发送 Ack 后各自开放”明确为候选本地开放状态；§6.2.6“协商必在 idle 超时前终结”改为有前置时间条件的上界描述；§6.3.4 主动中间人描述加上经认证传输层与应用层攻击场景的区别；§6.2.2“全部字段定长”明确为字段类型定长、版本列表整体变长且有上限）。最小整改六项：FCN-B01-R1、FCN-B02-R1（版本交集＋Select 拒绝语义＋完整 transcript 规范化输入）、FCN-B02-R2（统一双端状态表＋非法消息拒绝后状态＋Ack 丢失开放策略）、FCN-B02-R3（统一主动／响应式重发上限＋修正 5,000ms 测试与截止时序）、FCN-B03-R1（生产端点认证与 QUIC 会话绑定证明）、FCN-B03-R2（区分 TLS 攻击失败与应用协议拒绝＋完善防降级测试）。Q1-F1 本机 v2↔v2 绑定 CLOSED (MODEL ONLY) 不变，跨实现准入 OPEN；(b) 维持 ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN；D-05 设计 CLOSED (DESIGN) 不变，本机模型 ADAPTER_MODEL_VERIFIED，整体仍 IMPLEMENTATION_NOT_FULLY_VERIFIED；D-03 仍 OPEN；真实 Windows 文件 I/O NOT_VERIFIED，真实文件传输端到端 NOT_PASSED；main／生产不变。本裁决不放行跨实现协商编码、真实文件 I/O、真实中继或生产部署。上述状态已同步进 §14 表 D-05 行与 §14.2 表 (b) 行；ADR-043 及更早登记的历史记录原貌保留。

**2026-11-24 协商层阶段二修订登记（QFCORE-ADR-044 §六，分支 `feat/s06-negotiation-fix2`；仅记修订事实，不改任何已登记状态）**：`docs/FILE-CHANNEL-NEGOTIATION-v1.md` 已按 ADR-044 §六六项最小整改修订——FCN-B01-R1（§6.1.6：生产已认证发现来源逐项核查，结论仍 OPEN 独立阻塞）、FCN-B02-R1（§6.2.2 交集强制校验与 `selected_version=0` 单独合法形状、§6.3.3 transcript 完整规范化输入表）、FCN-B02-R2（§6.2.3 方案 A 通道就绪门候选＋方案 B 已考虑未选用、§6.2.10 统一错误×状态权威表、被拒文件业务消息恢复规则）、FCN-B02-R3（§6.2.6 统一计数规则、N-T5 改为四条区分测试、6 秒改为有前置时间条件的单方候选重试上界）、FCN-B03-R1（§6.3.6：绑定方式仍缺证据，仍 OPEN 未证实）、FCN-B03-R2（§6.3.4 情况 A／B 分开、§6.3.5 防降级测试扩展）；另修 ADR-044 §五末尾四处易误读表述（§6.2.3 本地开放状态、§6.2.6 上界描述、§6.3.4 两层攻击场景、§6.2.2 字段类型定长）。§6 全部内容仍标“提议待批”，0x09 仍为未占用候选、不批准分配，全部新增数值与规则均为候选；FCN-B01-R1 与 FCN-B03-R1 仍 OPEN，未改判；其余四项的候选答案只等 GPT 裁决（登记号候选 QFCORE-ADR-045），差异复核包由协调人另备，本线不发 GPT、不备复核包。**核查注记（本线实测，非改判）**：裁决全文存档 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-044-ruling-20261124-full.md` 本线实测为 20,640 字节、SHA-256 `267a2e2c18ddb6a6d18f710ec2f0823fdadeca80447dcb88e97a25b70d630c0e`，与上行 ADR-044 登记所录的 20,643 字节／`75cb698c81087e3ea487a991e6aed184905d4818a5ad607ba94f03e691752d88` 不符（该文件 mtime 2026-11-24 12:18:08 UTC，晚于阶段一登记提交 781fa49 的 12:17:27，疑为登记后又存过一次，相差 3 字节；内容已全文亲读，与裁决 §六六项＋§五四处表述一致）。上行登记原文不动，差异留待协调人核对。

**QFCORE-ADR-045 批准后登记（2026-11-24，思考 5m22s，LIMITED REWORK；裁决全文存档 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-045-ruling-20261124-full.md`，23,345 字节，SHA-256 `f5302c42d0e853411ff09c1d18ab2a70e4cd5319f3abe65a5fc4fef70a91d631`；审查基线 `feat/s06-negotiation-fix2` HEAD `976cc65abfb6e075aca14732601d91e667931f26`，Actions 45394307545 completed／success，head_sha 与 HEAD 一致；main `f429bf9` 未变）**：总裁决 LIMITED REWORK——六项整改中已有部分可以关闭，但 §6 尚不能改判 APPROVED (WIRE DESIGN)，也不能放行协商协议编码。此前通过的三类 body v2 编码、D-04、(c)、D-05 设计、nonce 顺序修复、禁止旧端探针规则均维持原裁决。裁决 §九最终状态登记如下：

| 项目 | QFCORE-ADR-045 后状态 |
|---|---|
| FCN-B01-R1：生产已认证发现来源 | OPEN，首选带外签名能力证明 |
| FCN-B02-R1：版本交集与 transcript | PARTIAL / OPEN，剩余明确拒绝语义 |
| FCN-B02-R2：双端状态表与开放顺序 | PARTIAL / OPEN |
| FCN-B02-R3：重发及时间矛盾整改 | CLOSED (DESIGN CORRECTION)，数值未冻结 |
| FCN-B03-R1：生产 QUIC 身份绑定 | OPEN，K-01 基础已确认 |
| FCN-B03-R2：攻击分层与验证清单 | PARTIAL / OPEN，剩余状态表一致性 |
| FCN-B01 禁止旧端探针 | CLOSED (DESIGN RULE)，不变 |
| 协商架构方向 | APPROVED (DESIGN DIRECTION)，不变 |
| 协商线缆设计 | NOT_APPROVED / DRAFT |
| 协商实现 | NOT_IMPLEMENTED |
| Q1-F1 本机 v2↔v2 绑定 | CLOSED (MODEL ONLY)，不变 |
| Q1-F1 跨实现文件准入 | OPEN |
| (b) nonce／授权／传输绑定 | ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN |
| D-05 设计 | CLOSED (DESIGN)，不变 |
| D-05 本机适配器模型 | ADAPTER_MODEL_VERIFIED，不变 |
| D-05 整体实施证据 | IMPLEMENTATION_NOT_FULLY_VERIFIED |
| D-03 | OPEN |
| 真实 Windows 文件 I/O | NOT_VERIFIED |
| 真实文件传输端到端 | NOT_PASSED |
| main／生产 | 不变、未放行 |

裁决 §八十二问逐项：1 kind 编号——条件通过（单 kind＋三个子类型结构方向认可；0x09 及子类型编号不分配）；2 字段与编码——待通过（公共头及十一字段 transcript 结构认可；selected=0 条件仍需修正）；3 状态转移——待通过（双端表已有；E-GEN、非法 Ack 与重复消息仍须统一）；4 超时／重传——设计修正通过（有界重发与四项时序测试认可；数值未冻结，补接收先于定时器的边界）；5 防降级校验——待通过（情况 A／B 分层认可；生产认证绑定及状态一致性未关闭）；6 代次绑定——通过（设计）（接收、开放、文件准入三处检查维持）；7 失败终态——待通过（无版本回退、合法不兼容不关闭会话；错误类别与下一状态仍须统一）；8 发起方与冲突——通过（设计）（controller 发起、device 响应，维持）；9 nonce 接线——条件通过（不合法归属拒绝先于 nonce 登记的原则认可；实际接线尚未设计批准）；10 §8.1 判定表关系——通过（设计）（文件通道未开放时，业务消息必须在文件接收路径前被挡下）；11 多传输并发——通过（设计）（同会话同代次共享协商结果，各传输仍独立校验 ID）；12 互操作矩阵更新条件——通过（设计）（六类证据和独立复核之前，禁止扩大互操作范围）。另须消除稿中“唯一非终态例外”与其他非终态行的措辞冲突，并将 §6.3.4 的笼统终态描述与统一状态表对齐；不批准 APPROVED (WIRE DESIGN)，未获批准的新 kind、计时器、编码及认证绑定不得据此落地。

裁决 §十下一轮最小整改清单（只留尚未闭合的内容）：FCN-045-01 决定并设计已鉴别的生产能力发现入口（含目标设备绑定、实际构建真实性、新鲜度与回滚撤销处理）；FCN-045-02 修订 selected_version=0 的合法条件（无共同可选用 v2），同步版本集合和 transcript 拒绝语义；FCN-045-03 消除双端状态表、E-GEN、E-ACK、E-SHAPE 与 §6.3.4 的冲突，给出唯一错误优先级和下一状态；FCN-045-04 证明方案 A 实际所需的 Ack 与业务消息有序处理保证，无法证明时明确使用方案 B 的开放确认门槛；FCN-045-05 明确生产 TLS 端点身份与当前 QUIC 连接绑定的设计，将 K-01 的可选调用方参数变成有可信来源、可核验的连接身份输入；FCN-045-06 将情况 B 的威胁模型限定为有效认证边界内的非法语义消息，统一失败终态，补充定向负向测试。R3 不再要求重复论证 5,000ms 与 6,000ms 的旧矛盾，只需在最终编码与测试合同中补齐绝对截止边界和定时器调度顺序。

ADR-044 存档两版登记（裁决 §一）：正式登记为 SUBSTANTIVE_RULING_CONSISTENT_WITH_AVAILABLE_RECORD / BYTE_DIFF_NOT_VERIFIED——现行版 20,640 字节／SHA-256 `267a2e2c18ddb6a6d18f710ec2f0823fdadeca80447dcb88e97a25b70d630c0e`，旧版 20,643 字节／SHA-256 `75cb698c81087e3ea487a991e6aed184905d4818a5ad607ba94f03e691752d88` 保留历史记录；现行版的登记号、LIMITED REWORK 总裁决、六项整改、十二问结论及最终状态均与本次会话保留的 ADR-044 裁决一致，无影响本轮审查基线的实质性结论变化，但未取得旧版原始文件，不能证明全文仅差三个无意义字节。§14.4 上行 ADR-044 登记原文（20,643 字节／旧 SHA）不动，不得静默覆盖。

本裁决不放行跨实现协商编码、真实文件 I/O、真实中继或生产部署；main／生产不变。上述状态已同步进 §14 表 D-03／D-05 行与 §14.2 表 (b) 行；ADR-044 及更早登记的历史记录原貌保留。

**2026-11-24 协商层阶段三修订登记（QFCORE-ADR-045 §十，分支 `feat/s06-negotiation-fix3`；仅记修订事实，不改任何已登记状态）**：`docs/FILE-CHANNEL-NEGOTIATION-v1.md` 已按 ADR-045 §十六项限定整改修订——FCN-045-01（§6.1.6／§6.1.7：发行方签名能力证明候选设计，首选方向 (ii)）、FCN-045-02（§6.2.2／§6.2.3／§6.2.4／§6.2.10／§6.4：明确拒绝条件改为“无共同可选用 v2”，全稿统一旧口径）、FCN-045-03（§6.2.10：唯一错误优先级、E-GEN 拆分、E-ACK 有限恢复例外、“唯一非终态例外”只用于 E-ACK 一处，§6.3.4 失败终态引用统一表）、FCN-045-04（§6.2.3／§6.2.4：方案 A 未证可实施，保留为研究方向，未证前以方案 B 开放确认门槛为准，发起方增候选态 `OPEN_PENDING_PEER`）、FCN-045-05（§6.3.6：K-01 改为可信连接身份输入候选设计）、FCN-045-06（§6.3.4／§6.3.5：情况 B 限定为认证边界内非法语义消息，补三条定向负向测试）；R3 收尾（§6.2.6：绝对截止边界与 N-T5e）。§6 全部内容仍标“提议待批”，0x09 仍为未占用候选、不批准分配；FCN-B01-R1 与 FCN-B03-R1 仍 OPEN，未改判；其余各项的候选答案只等 GPT 裁决（登记号待协调人分配），差异复核包由协调人另备，本线不发 GPT、不备复核包。

**2026-11-24 协商层阶段四修订登记（QFCORE-ADR-046 §十一，分支 `feat/s06-negotiation-fix4`；仅记修订事实，不改任何已登记状态）**：`docs/FILE-CHANNEL-NEGOTIATION-v1.md` 已按 ADR-046 §十一六项限定整改修订——FCN-046-01（§6.1.7：签名能力证明规范编码、运行构建连续性证据、交付接口、300 秒暂定设计上限、离线撤销 FAIL CLOSED）、FCN-046-02（§6.2.1／§6.2.2：方案 B 四消息候选，OpenConfirm 子类型候选 `0x04`、字段、transcript 绑定、nonce、77 字节合法长度、接收入口与错误分类）、FCN-046-03（§6.2.3／§6.2.4：OpenConfirm 丢失后 Ack／确认重发死路修复、合法重复 Ack 有界重发开放确认、controller 独占业务发起权）、FCN-046-04（§6.2.3／§6.2.4／§6.2.10／§6.3.4／§6.4：删 §6.2.3 旧转移、OPEN_PENDING_PEER 全覆盖、相同 request_id 不同内容确定拒绝规则、按实际接收顺序重排错误优先级）、FCN-046-05（§6.2.6：新增确认阶段超时／重传合同、N-C1～N-C6）、FCN-046-06（§6.3.4／§6.3.5／§6.3.6：生产 TLS 拓扑三项书面要求、当前连接派生证书身份绑定设计与受控实测、§6.3.4 剩余笼统终态句全部改成完全引用统一表）；§8 十二问状态按 ADR-046 §九更新。§6 全部内容仍标“提议待批”，0x09 仍为未占用候选、不批准分配，0x04 子类型同样未批准分配、未冻结；FCN-B01-R1 与 FCN-B03-R1 仍 OPEN，未改判；其余各项的候选答案只等 GPT 裁决（登记号待协调人分配），差异复核包由协调人另备，本线不发 GPT、不备复核包。

**2026-11-24 协商层阶段五修订登记（QFCORE-ADR-047 §十，分支 `feat/s06-negotiation-fix5`；仅记修订事实，不改任何已登记状态）**：`docs/FILE-CHANNEL-NEGOTIATION-v1.md` 已按 ADR-047 §十唯一剩余整改清单修订——FCN-047-01（§6.1.8：可信运行构建测量、撤销记录防回滚、控制平面实际交付接口合同；实施验收另行保留）、FCN-047-02（§6.2.11：会话级协商分发器，先亲读 `file_adapter.rs` 核实固定方向检查与单 kind 双向承载冲突；§6.2.2：body 77／parameters 78 字节限定）、FCN-047-03（§6.2.10／§6.2.12：Step 8 预检链与子类型角色检查列入错误优先级、按 subtype 的幂等比较键、并发原子性、统一默认拒绝规则、nonce 提交顺序与 idle 副作用正面解决；§6.3.4 概括句修正）、FCN-047-04（§6.2.13：controller 业务发起与 device 数据发送角色合同，下载触发交付登记为独立实施依赖 DEP-FCN-047-04）、FCN-047-05（§6.2.6：N-C2 拆 N-C2a／N-C2b、N-C5 拆 N-C5a／N-C5b，补 N-C7～N-C9，device 预算耗尽审计措辞改为“对端开放状态未获本端确认”，N-C6 与下载业务合同对齐）、FCN-047-06（§6.3.6：证书信任策略、连接绑定接口、失败关闭与中继限制，kid 规范按裁决 §七；受控实测清单扩为七项＋Windows KSP 可行性检查；生产实测仍为独立门禁）；§8 十二问状态按 ADR-047 §八更新。§6 全部内容仍标“提议待批”，0x09 仍为未占用候选、不批准分配，0x04 子类型同样未批准分配、未冻结；FCN-B01-R1 与 FCN-B03-R1 仍 OPEN，未改判；其余各项的候选答案只等 GPT 裁决（登记号待协调人分配，预期 QFCORE-ADR-048），差异复核包由本线备好（`~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-send-negotiation-fix5-reverify-20261124/`），本线不发 GPT。
**QFCORE-ADR-046 批准后登记（2026-11-24，思考 3m36s，LIMITED REWORK；裁决全文存档 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-046-ruling-20261124-full.md`，22,303 字节，SHA-256 `849a4693de17b9521c01d4033b1de7ef714358fbd491a31482476e994c066749`；审查基线 `feat/s06-negotiation-fix3` HEAD `d0e207ae51a29169366d4bd61ed56bf6469e7c4c`，Actions 45410687611 completed／success，head_sha 与 HEAD 一致；main `f429bf9` 未变）**：总裁决 LIMITED REWORK——六项整改有实质进展，但仍不批准 §6 为 APPROVED (WIRE DESIGN)。版本明确拒绝条件和攻击模型分层可以关闭相应设计整改；生产发现与认证仍未验证；新引入的方案 B 开放确认流程存在确定性的丢包恢复缺口，必须修正后才能冻结线缆合同。裁决 §十最终状态登记如下：

| 项目 | QFCORE-ADR-046 后状态 |
|---|---|
| FCN-045-01 发行方签名能力证明 | DESIGN DIRECTION ACCEPTED / IMPLEMENTATION OPEN |
| FCN-B01-R1 生产已认证发现源 | OPEN |
| FCN-045-02 明确拒绝规则 | CLOSED (DESIGN CORRECTION) |
| FCN-045-03 统一状态表 | PARTIAL / OPEN |
| FCN-045-04 方案 A／B | B DIRECTION ACCEPTED / WIRE CONTRACT OPEN |
| FCN-045-05 K-01 可信连接身份输入 | DESIGN DIRECTION ACCEPTED / IMPLEMENTATION OPEN |
| FCN-B03-R1 生产认证绑定 | OPEN |
| FCN-045-06 攻击模型修订 | ATTACK MODEL CLOSED / STATE CONSISTENCY OPEN |
| R3 绝对截止边界收尾 | CLOSED (DESIGN CORRECTION) |
| FCN-B01 禁止旧端探针 | CLOSED (DESIGN RULE)，不变 |
| 协商架构方向 | APPROVED (DESIGN DIRECTION)，不变 |
| 协商线缆规范 | NOT_APPROVED / DRAFT |
| 协商协议实现 | NOT_IMPLEMENTED |
| Q1-F1 本机绑定 | CLOSED (MODEL ONLY)，不变 |
| Q1-F1 跨实现准入 | OPEN |
| (b) nonce／授权与传输绑定 | ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN |
| D-05 设计 | CLOSED (DESIGN)，不变 |
| D-05 本机模型 | ADAPTER_MODEL_VERIFIED，不变 |
| D-05 整体实施 | IMPLEMENTATION_NOT_FULLY_VERIFIED |
| D-03 | OPEN |
| 真实 Windows 文件 I/O | NOT_VERIFIED |
| 真实文件传输端到端 | NOT_PASSED |
| main／生产／真实中继 | 未修改、未放行 |

裁决 §九十二问逐项：1 kind 编号——条件通过（单 kind 结构方向保留；方案 B 新增子类型尚未定义，0x09 不分配）；2 字段与编码——待通过（版本交集与拒绝语义已修；OpenConfirm 字段及编码缺失）；3 状态转移——待通过（OPEN_PENDING_PEER 已提出，但统一表漏列新状态与确认消息，且 Ack 重发规则冲突）；4 超时／重传——条件通过（设计修正）（N-T5e 正确；新增确认阶段计时与预算未完整规定）；5 防降级校验——待通过（攻击模型分层正确；生产认证与证明机制尚未实施和验证）；6 代次绑定——通过（设计）（三处复核原则保持；新增确认消息也须遵守）；7 失败终态——待通过（统一表与 §6.3.4 残余文字不一致，Pending 终态不完整）；8 发起方与冲突——通过（设计）（controller 发起，device 响应）；9 nonce 接线——条件通过（归属先校验、错误帧不消耗 nonce；OpenConfirm 的实际接线仍需明确）；10 §8.1 前置门——通过（设计）（未协商开放不得进入正式文件消息路径）；11 多传输并发——通过（设计）（同代次共享协商，各传输 ID 独立绑定）；12 互操作矩阵更新条件——通过（设计）（六项证据不足前不得放开未知端或 v1↔v2 文件互操作）。正式答案：§6 暂不批准 APPROVED (WIRE DESIGN)，继续 DRAFT。

裁决 §十一下一轮唯一剩余整改清单（只留尚未闭合的内容）：FCN-046-01 补齐签名能力证明的规范编码、实际运行构建可信证据和不触发旧端拒绝的具体交付接口，按离线 FAIL CLOSED、暂定 300 秒上限完善设计；FCN-046-02 将方案 B 正式描述为四消息候选，补 OpenConfirm 子类型、字段、transcript 绑定、nonce、合法长度、接收入口与错误分类；FCN-046-03 修复 OpenConfirm 丢失后的 Ack／确认重发死路，统一响应端已开放态重复 Ack 行为及双向文件业务开放门槛；FCN-046-04 全面覆盖 OPEN_PENDING_PEER 的状态与错误，删去 §6.2.3 第 311 行旧转移，补相同 request_id、不同内容的确定拒绝规则，统一错误优先级与实际接收顺序；FCN-046-05 为新增确认阶段单独建立有界超时和重传合同，提供 OpenConfirm 丢失、重复、迟到、代次变化、预算耗尽与双方开放不对称的负向测试；FCN-046-06 补充生产 TLS 拓扑及当前连接派生证书身份的实际绑定设计与受控实测，将 §6.3.4 的剩余笼统终态表述改成完全引用统一表。N-V1～N-V3、情况 A／B 分类、旧端探针证明、5,000／6,000ms 旧反例不重复整改。

Q1 补充要点：方向 (ii) APPROVED (DESIGN DIRECTION)，(i) 非首选与 (iii) 普通白名单不可直接关闭均接受；离线撤销 FAIL CLOSED；证明有效期 300 秒暂定设计上限（0 < not_after − not_before ≤ 300 s，非冻结常量）；签名编码、运行构建真实性、交付接线 OPEN；FCN-B01-R1 OPEN / DESIGN DIRECTION ACCEPTED。Q3 补充：E-GEN 拆分通过，E-ACK 四条保证批准为设计约束，但 S-01（§6.2.3 第 311 行旧转移）、S-02（§6.2.10 未覆盖 OpenConfirm 各情形）、S-03（同 request_id 不同内容缺统一表落点）未闭合，错误优先级本轮不批准为最终冻结顺序。Q4 补充：方案 A 接受为 RESEARCH ONLY / NOT_PROVEN；方案 B 批准为优先设计方向，但 OpenConfirm 丢失后无法恢复（重复 Ack 规则冲突），线缆格式尚未扩展（§6.2.1／§6.2.2 仍只列三消息，OpenConfirm 第四种子类型未定义）；OPEN_PENDING_PEER 候选状态可批准，开放确认线缆形式暂不批准冻结。Q5 补充：K-01 可信连接身份输入候选设计方向批准，生产路径取不到可信证书身份时 FAIL CLOSED；中继终止 TLS 时当前连接证书可能只是中继身份，须说明身份信任边界。Q6 补充：ATTACK_MODEL_BOUNDARY CLOSED (DESIGN)，NEGATIVE_TEST_CATALOG ACCEPTED (DESIGN)，ERROR_STATE_CONSISTENCY OPEN，ACTIVE_ATTACKER_VERIFICATION NOT_EXECUTED；§6.3.4 残余笼统句须删。R3：PASS (DESIGN CORRECTION)，N-T5e 通过；新增确认阶段须另定计时合同。

本裁决不放行跨实现协商编码、真实文件 I/O、真实中继或生产部署；main／生产不变。上述状态已同步进 §14 表 D-03／D-05 行与 §14.2 表 (b) 行；ADR-045 及更早登记的历史记录原貌保留。

**QFCORE-ADR-047 批准后登记（2026-11-24，思考 6m27s，LIMITED REWORK；裁决全文存档 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-047-ruling-20261124-full.md`，31,174 字节，SHA-256 `96e6d5583bfee12e3f17c77642a86d6ee1c24bdad729103779f5eef03a94260e`；审查基线 `feat/s06-negotiation-fix4` HEAD `9989f08c285e1b4c049f4de4a36db8acbd2f1119`，Actions 45427670756 completed／success，head_sha 与 HEAD 一致；main `f429bf9` 未变）**：总裁决 LIMITED REWORK——阶段四整改有实质进展，但 `FILE-CHANNEL-NEGOTIATION-v1.md` §6 仍不能批准为 APPROVED (WIRE DESIGN)。本轮认可签名证明的编码框架、OpenConfirm 四消息方案、有限重发和 K-01 证书公钥绑定的设计进展；但单 kind 双向分发与既有适配器入口不兼容、错误状态表仍不完备、协商失败对共享 nonce／idle 状态的影响尚未明确，这些影响线缆协议能否被一致、安全地实现，不宜仅作为普通文字勘误处理。裁决 §九最终状态登记如下：

| 项目 | QFCORE-ADR-047 后状态 |
|---|---|
| FCN-046-01 签名能力证明 | DESIGN_CONDITIONALLY_ACCEPTED / IMPLEMENTATION_OPEN |
| FCN-046-02 四消息 OpenConfirm | FORMAT_ACCEPTED / DISPATCH_CONTRACT_OPEN |
| FCN-046-03 重复 Ack 与确认恢复 | ACK_RECOVERY_DESIGN_CLOSED / DOWNLOAD_INITIATION_OPEN |
| FCN-046-04 统一状态与错误顺序 | PARTIAL / REWORK_REQUIRED |
| FCN-046-05 确认阶段计时与重传 | DESIGN_PARTIAL / TEST_MATRIX_OPEN |
| FCN-046-06 TLS 与 K-01 绑定 | DESIGN_CONDITIONALLY_ACCEPTED / PRODUCTION_BINDING_OPEN |
| FCN-B01-R1 生产已认证发现源 | OPEN |
| FCN-B03-R1 生产端点身份绑定 | OPEN |
| FCN-B01 禁止未知旧端探针 | CLOSED (DESIGN RULE)，不变 |
| 文件通道协商架构方向 | APPROVED (DESIGN DIRECTION)，不变 |
| 文件通道协商线缆规范 | NOT_APPROVED / DRAFT |
| 文件通道协商实现 | NOT_IMPLEMENTED |
| Q1-F1 本机 v2↔v2 绑定 | CLOSED (MODEL ONLY)，不变 |
| Q1-F1 跨实现文件通道准入 | OPEN |
| (b) nonce／授权／传输绑定 | ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN |
| D-05 设计 | CLOSED (DESIGN)，不变 |
| D-05 本机适配器模型 | ADAPTER_MODEL_VERIFIED，不变 |
| D-05 整体实施 | IMPLEMENTATION_NOT_FULLY_VERIFIED |
| D-03 | OPEN |
| 真实 Windows 文件 I/O | NOT_VERIFIED |
| 真实文件传输端到端 | NOT_PASSED |
| 真实中继／生产 | 未放行 |
| main | 未修改 |

裁决 §八十二问逐项：1 kind 编号——条件通过（单 kind＋四子类型方向认可，不分配 0x09）；2 字段与编码——待通过（OpenConfirm 77 字节 body 设计认可，最终接收分发合同未闭合）；3 状态转移——待通过（Pending 与重复 Ack 恢复基本成立，仍缺完整错误、角色及默认拒绝合同）；4 超时／重传——条件通过（2,000ms／3 次保留候选，N-C2、N-C5 待修）；5 防降级校验——待通过（transcript 设计保留，生产已认证承载与连接绑定仍未验证）；6 代次绑定——通过（设计）（三处复核、重鉴权撤销旧代次结果继续成立）；7 失败终态——待通过（非法消息的 nonce／idle 影响与状态默认规则未闭合）；8 发起角色与冲突——通过（设计）（controller 发起协商、device 响应，维持）；9 nonce 接线——待通过（外层帧 nonce 与协商 request_id 区分正确，实际提交顺序待批准）；10 §8.1 前置门——通过（设计）（未开放文件通道不得进入正式文件传输业务路径）；11 多传输并发——通过（设计）（同代次共享协商结果，每传输独立 ID 校验）；12 互操作矩阵——通过（设计）（六项证据及独立复核未完成前，维持原有禁止范围）。正式答案：§6 不批准 APPROVED (WIRE DESIGN)，继续 DRAFT。长度限定：77 字节指 OpenConfirm body；完整 parameters（kind:u8 || body）长度为 78 字节，还不包括 Control 与 Envelope 的 Protobuf 开销；实施代码不得对 parameters.len() 错误地使用 77 字节检查。

裁决 §十下一轮唯一剩余整改清单（只留尚未闭合的内容，全文）：FCN-047-01 完成签名能力证明的可信运行构建测量、撤销记录防回滚及控制平面实际交付接口合同，关闭所需证据为规范验证输入、交付入口、失效和信任表规则，实施验收另行保留；FCN-047-02 明确会话级协商分发器：单 kind 四子类型的双向角色、权限与每代次状态所有权，给出不依赖某个 transfer_id 适配器的唯一接收调用链，明确 body 77／parameters 78 字节；FCN-047-03 关闭错误优先级、nonce 提交、idle 副作用和状态机剩余歧义，覆盖 Step 8、非法 body、错误子类型／状态组合、按 subtype 的幂等比较、并发原子性，修正 §6.3.4 概括句；FCN-047-04 补全 controller 业务发起与 device 数据发送的角色合同，说明下载时合法触发首个设备响应的授权操作，不破坏原有上传／下载能力；FCN-047-05 修正 N-C2、N-C5，补有限预算并发及四消息失败边界测试向量，原始帧重放与新 nonce 重发分开，全部 Ack 丢失与仅 OpenConfirm 丢失分开；FCN-047-06 落实生产 TLS 拓扑及 K-01 当前连接身份绑定的可验证设计，证书信任策略、连接绑定接口、失败关闭与中继限制，生产实测仍为独立门禁。整改应保持限定范围。不需要为了关闭这些条目而重新设计全部文件传输协议，也不需要触碰已冻结的九态机、现有错误码或 D-05 常量。

Q1～Q6 补充要点：Q1 签名能力证明——编码及签名覆盖设计方向通过（QFCORE-CAP-PROOF-V1 19 字节、issuer_key_id＝SHA-256(Ed25519 公钥)、P-1～P-8 字段规则、0 < not_after − not_before ≤ 300s 暂定设计上限不冻结、离线撤销 FAIL CLOSED）；复用发行方信任根不等于可直接复用 verify_issued_authorization() 验签，须独立解析及验证入口；旧密钥退役立即无效、无宽限期，要求信任表可信更新、不可回滚；运行构建连续性证据（验签时重核可信构建，或受控部署检测构建变更并撤销旧证明）仍 OPEN，须明确测量对象、来源、传播时限与无新鲜测量时的失败关闭；交付接口目前只是模块级描述，实际接口合同 OPEN。Q2 四消息——OpenConfirm 43＋2＋32＝77 字节 body 设计通过，0x09、子类型 0x04、protocol_id＝0x0001 均不冻结；现行 file_adapter.rs 对每个 kind 固定 required_action()／is_receiver_kind()，与单 kind 四子类型双向承载不兼容，须设会话级协商分发器（可信帧解析→会话归属→kind 识别→协商子类型与角色检查→授权／代次检查→nonce 检查与登记→协商状态处理），不依赖 transfer_id 适配器，不得把 FileRead 误当 FileWrite；E-OPENCONFIRM 方向合理，错误优先级待分发入口明确后定。Q3 重复 Ack——OpenConfirm 丢失恢复路径已修复（合法重复 Ack 在剩余预算内触发有界 OpenConfirm 重发，非法 Ack 不触发），设计规则通过；预算耗尽后 device 保持本端已开放为条件通过，审计措辞须用“对端开放状态未获本端确认”，不得把未知记为确定结论；controller 独占业务发起权有条件接受，但下载时 device 作为数据发送端的首个合法响应触发合同仍 OPEN，须说明什么已授权动作构成有效下载请求、device 收到什么可信信号后可合法发送首次 ManifestHeader／Chunk、如何绑定 transfer_id、当前代次与 file.read 权限。Q4 错误状态表——旧转移已删、E-GEN-ID／E-GEN-GEN 已区分等整改有效；E-DUP 比较键须限定为 (session_id, generation, negotiation_request_id, subtype)，不同子类型共享 request_id 不得互判篡改；Step 8 租约／会话状态／能力预检查未完整列入优先级，方向错判定依赖子类型而现行方向检查只依赖 kind，唯一错误顺序须由最终会话级分发器决定；Step 10 nonce 登记先于 Step 11 E-SHAPE 检查，被拒协商消息已消耗共享 nonce 并刷新 idle 时钟，须在登记前完成无副作用的归属、授权、结构与规范化检查，只有合法进入协商处理的消息才调用最终 nonce 提交入口；统一表缺默认拒绝规则（非法子类型／状态组合须定错误码与状态），§6.3.4“文件通道不开放”笼统句须改为按统一表处理。Q5 超时预算——T_openconfirm_wait＝2,000ms、Ack／OpenConfirm 各最多 3 次、6,000ms 单阶段上界均只作候选、不冻结；发送预算须每交换、每子类型独立计数、并发下原子更新；N-C1／N-C3／N-C4 方向通过；N-C2 须拆 N-C2a（原始帧逐字节重放，旧 Envelope.request_id，由既有 nonce 检查拒绝）与 N-C2b（内容相同、新 nonce 的合法语义重发，已开放时幂等忽略）；N-C5 须拆全部 Ack 丢失（device 停留已选择直至已拒绝）与仅 OpenConfirm 丢失（device 已开放、controller 已拒绝）两种情形；N-C6 条件通过，受下载业务合同影响。Q6 TLS 与 K-01——T-1～T-3 拓扑书面要求 APPROVED (DESIGN)，须描述实际部署架构；kid＝SHA256(65 字节 SEC1 非压缩 P-256 公钥)，须先验证证书公钥属于 P-256，整张证书 DER 的 SHA-256 不是 kid；peer_identity_der() 须取经 TLS 验证策略认可的身份资料并绑定同一连接握手会话，缺可信证书身份时 FAIL CLOSED，调用方 tls_cert_kid 仅作交叉检查；中继终止 TLS 时中继证书 kid 通常不等于目标设备 kid，当前方案直接拒绝为安全失败关闭，但不得登记为已支持真实中继；五项受控测试 ACCEPTED AS BASELINE，尚未执行；生产 TLS 连接身份绑定 OPEN / NOT_VERIFIED。

本裁决不放行跨实现协商编码、真实文件 I/O、真实中继或生产部署；main／生产不变。上述状态已同步进 §14 表 D-05 行与 §14.2 表 (b) 行；D-03 仍 OPEN，本轮未改动；ADR-046 及更早登记的历史记录原貌保留。

**QFCORE-ADR-048 批准后登记（2026-11-24，LIMITED REWORK；裁决全文存档 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-048-ruling-20261124-full.md`，33,582 字节，SHA-256 `5db84f33d52b684b86cbc479bce9b965683384e37f3772189dab3d8c45118262`；审查基线 `feat/s06-negotiation-fix5` HEAD `073fea13a5c1803b8881770f11f5d5f7a2a0e58d`，Actions 45447929969 completed／success，head_sha 与 HEAD 一致；main `f429bf9` 未变；裁决全文未载明思考时长）**：总裁决 LIMITED REWORK——阶段五的六项整改已有多项达到设计通过标准，但 §6 仍不能批准为 APPROVED (WIRE DESIGN)。本轮最重要的未闭合问题不是四消息编码本身，而是协商语义拒绝与共享 nonce 提交的先后顺序仍不一致；此外，撤销快照版本规则、下载触发与 ManifestHeader 的绑定、以及预算耗尽后合法消息的处理，仍存在能够构造的反例。裁决 §九最终状态登记如下：

| 项目 | QFCORE-ADR-048 后状态 |
|---|---|
| FCN-047-01 | PARTIAL / RUNTIME_EVIDENCE_AND_REVOCATION_CONTRACT_OPEN |
| FCN-047-02 | CONDITIONAL DESIGN ACCEPTED / AUTHORIZATION_WIRING_OPEN |
| FCN-047-03 | REWORK REQUIRED / SEMANTIC_ADMISSION_BEFORE_NONCE_OPEN |
| FCN-047-04 | ROLE_CONTRACT_ACCEPTED / DOWNLOAD_TRIGGER_BINDING_OPEN |
| FCN-047-05 | TEST_MATRIX_PARTIAL / N_C9_SEMANTICS_OPEN |
| FCN-047-06 | CONNECTION_BINDING_DESIGN_ACCEPTED / PRODUCTION_EVIDENCE_OPEN |
| FCN-B01-R1 生产发现源 | OPEN |
| FCN-B03-R1 生产端点身份绑定 | OPEN |
| 协商架构方向 | APPROVED (DESIGN DIRECTION) |
| 协商线缆规范 | NOT_APPROVED / DRAFT |
| 协商实现 | NOT_IMPLEMENTED |
| Q1-F1 本机 v2↔v2 绑定 | CLOSED (MODEL ONLY)，维持 |
| Q1-F1 跨实现准入 | OPEN |
| (b) nonce／授权接线 | ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN |
| D-05 设计 | CLOSED (DESIGN)，维持 |
| D-05 本机适配器模型 | ADAPTER_MODEL_VERIFIED |
| D-05 整体实施 | IMPLEMENTATION_NOT_FULLY_VERIFIED |
| D-03 | OPEN |
| 真实 Windows 文件 I/O | NOT_VERIFIED |
| 真实文件传输端到端 | NOT_PASSED |
| main | 未修改 |
| 真实中继及生产 | 未放行 |

裁决 §八十二问逐项：1 kind 编号——条件通过（单 kind 四子类型结构保留；0x09、0x04 不冻结）；2 字段与编码——条件通过（OpenConfirm 格式明确；Ack 固定长度措辞与能力证明撤销格式仍需修正）；3 状态转移——待通过（默认状态规则已有，但语义检查与 nonce 提交的顺序仍冲突）；4 超时／重传——条件通过（N-C2／N-C5 已修；N-C9 与有效等待状态冲突）；5 防降级校验——待通过（认证基础方向可接受；运行构建证明和生产绑定尚未证实）；6 代次绑定——通过（设计）（按 session、generation 记录，重鉴权撤销旧状态）；7 失败终态——待通过（默认拒绝的 nonce／idle 副作用未与权威表一致）；8 发起角色与冲突——通过（协商设计）（controller 发起协商维持；下载业务触发另记依赖）；9 nonce 接线——待通过（先检查后提交方向正确，但提交前尚未完成所有语义及状态检查）；10 §8.1 前置门——通过（设计）（文件通道未开放，不得进入文件业务路径）；11 多传输并发——通过（设计）（同代次共享协商结果，各 transfer_id 独立校验）；12 互操作矩阵——通过（设计）（正式验证与独立复核前维持原有禁止范围）。正式答案：§6 不批准 APPROVED (WIRE DESIGN)，继续 DRAFT。

裁决 §十下一轮唯一剩余整改清单（只留尚未闭合的内容，全文）：FCN-048-01 §6.1.8：将“安装记录”与“真实运行态测量”区分；统一撤销记录更新、同版本缓存使用、防回滚和撤销传播时序；给出完整签名撤销记录格式；接口上下文显式加入 generation；FCN-048-02 §6.2.11：给出真正可调用的会话级 FileRead OR FileWrite 预检，与 Step 8 的状态／租约／长度顺序协调；明确 Ack 和 OpenConfirm 均为 77 字节 body；FCN-048-03 §6.2.10～§6.2.12：将 E-DUP、语义校验与默认状态拒绝移到最终 nonce 提交前；把状态检查、nonce 重放检查、提交及状态转移纳入明确同步边界；取消未获批准的先登记后解析并行选择；FCN-048-04 §6.2.13：改成真实可执行的触发—源文件映射，不要求 ManifestHeader 承载不存在的源路径／文件 ID；约束下载触发必须由已开放的 controller 发出，并明确本地接收权限与远程 file.read 的区别；FCN-048-05 §6.2.6：拆分 N-C9 的“仅发送预算耗尽”与“交换终态”，按不同状态给出接受／拒绝和重发行为；补齐 N-C6 有效下载触发边界；FCN-048-06 §6.3.6：将“连接对象与握手、协商使用同一实例”写成绑定不变量；保留生产 TLS 拓扑、证书信任策略、七项测试及 KSP 可行性门禁。

Q1～Q6 补充要点：Q1 签名能力证明——测量对象 `(software_version, build_hash)` 与 FAIL CLOSED 规则通过；运行态真实性及撤销生效时序待通过：签名安装记录本身不能当作运行时证明，须明确可信测量机制如何证明运行态（受信任的运行时测量、硬件证明，或保证部署产物不可被未受控修改的执行环境），并二选一保证——每次发现门判定使用可靠的新鲜运行态证明，或撤销机制能在构建变化后阻止旧证明再次被成功使用，否则只能声明“存在有界撤销延迟风险”再单独申请安全裁决；撤销记录更新（版本低于最高版本必须拒绝，同版本是否允许幂等核对须明确）与使用已验证仍有效缓存快照（版本等于已见最高版本且缓存仍新鲜）须区分为两种操作语义；须给出完整签名撤销记录格式（覆盖发行方、证明序列号或完整状态集合、签名保护时间范围、接收端如何验证当前证明确实被记录覆盖）；信任表签名验证信任锚本身不能被旧表覆盖；“版本跳变一律拒绝”须说明如何从缺失中间版本恢复；接口上下文须显式加入 generation；300 秒仍为暂定设计上限、不冻结，撤销传播时限不得批准为“只要不超过 300 秒就合格”；FCN-047-01 = PARTIAL / RUNTIME_EVIDENCE_AND_REVOCATION_CONTRACT_OPEN；FCN-B01-R1 = OPEN / PRODUCTION_DISCOVERY_NOT_IMPLEMENTED。Q2 会话级协商分发器——架构方向、角色表与状态所有权通过设计方向；但 `Session::accept_file_frame(required=None)` 不执行 FileRead／FileWrite 授权检查，现有 `accept_frame_prechecks()` 的授权检查仅在 required 为 Some(action) 时执行——须明确一个独立的会话级 OR 授权预检入口，验证真实的授权快照、`session_id`、`generation` 及 InputReady 要求，不能仅检查缓存的两个布尔标志，并与 Step 8 的现有预检顺序协调一致；OpenConfirm body 77 字节／parameters 78 字节，Ack 实际也是固定长度 77 字节 body，§6.2.11“Proposal／Select／Ack 为变长消息”表述须修正；旧的“先调用文件 choke point 提交 nonce，再进入协商 body 检查”不得用于新分发器；FCN-047-02 = CONDITIONAL DESIGN ACCEPTED / AUTHORIZATION_WIRING_OPEN。Q3 nonce 提交顺序——REWORK REQUIRED：E-DUP、语义校验与默认状态拒绝须移到最终 nonce 提交前，只有被本次交换接受的合法新消息或合法语义重发才进入 nonce 原子提交；状态检查、nonce 重放检查、提交及状态转移须纳入明确同步边界，协商状态验证、nonce 提交和相应状态更新之间不被另一条 QUIC stream 插入；先登记后解析不批准作为当前线缆设计的备选路径，只留研究备注，不得成为与首选路径并列的合法实现选择；§6.2.7 与 §8 Q9 表述须按裁决改（归属、授权、形状、当前状态及协商语义拒绝均在提交前完成）；原始旧帧 nonce 重放仍触发既有共享重放检测；FCN-047-03 = PARTIAL / SEMANTIC_ADMISSION_BEFORE_NONCE_OPEN。Q4 下载触发——角色区分通过；下载触发须改为 device 端受信任映射 `download_trigger → source_file_identity → transfer_id → manifest metadata`，device 发送前验证本地映射，controller 接收时验证协议中可观察到的绑定字段，不要求 ManifestHeader 承载不存在的源路径／文件 ID，不改已冻结 ManifestHeader 编码；`file_name` 是裸文件名，不能作源文件路径可信替代；下载触发必须来源于已完成开放确认的 controller 业务动作，绑定当前会话、代次和本次传输，不得以设备本地任意触发绕过 controller 的 Pending 门槛；实施合同须区分 device 侧远程文件读取授权与 controller 本地接收／落盘权限（现有 `ManifestHeader.required_action()` 固定返回 FileWrite），不得为让下载通过而无条件要求用户额外授予 device 远程 FileWrite；DEP-FCN-047-04 仍为独立实施依赖；FCN-047-04 = ROLE_CONTRACT_ACCEPTED / DOWNLOAD_TRIGGER_BINDING_OPEN。Q5 超时与测试——N-C2、N-C5 拆分通过；N-C7 通过（设计）；N-C8 条件通过（需按各阶段等待截止与剩余预算判断）；N-C9 待通过：某子类型发送预算耗尽不等于整个交换进入终态，预算耗尽只禁再发该子类型，交换仍有效等待时合法后续消息仍按状态机处理、必要时可进入已开放并发送其他仍有预算的子类型，交换已到绝对截止或已拒绝时迟到消息不得复活状态；N-C2a 可能触发既有 U-06 累计重放处置，不能无条件承诺 Session 一定继续存活；FCN-047-05 = TEST_MATRIX_PARTIAL / N_C9_SEMANTICS_OPEN。Q6 生产 TLS 与 K-01——连接身份绑定的候选设计基本通过，生产端点认证仍 OPEN：传入接口的 `&QuicConnection` 必须就是承载本次握手和后续协商消息的连接，绑定结果关联至不可混淆的连接实例，协商接收器只处理该连接上的消息；七项受控实测清单可接受，Windows KSP 可行性检查保留，但须分开“结论已记录”与“生产方案可行”——若结论是不可行而无获批替代方案，生产连接身份绑定仍不能关闭；FCN-B03-R1 关闭条件增加“可行性评估须证明所选生产端点认证方案可实施”；FCN-047-06 = CONNECTION_BINDING_DESIGN_ACCEPTED / PRODUCTION_EVIDENCE_OPEN；FCN-B03-R1 = OPEN / K01_GATE_VERIFIED / PRODUCTION_CONNECTION_BINDING_NOT_VERIFIED。

本裁决不放行跨实现协商编码、真实文件 I/O、真实中继或生产部署；main／生产不变。上述状态已同步进 §14 表 D-05 行与 §14.2 表 (b) 行；D-03 仍 OPEN，本轮未改动；ADR-047 及更早登记的历史记录原貌保留。

**2026-11-24 协商层阶段六修订登记（QFCORE-ADR-048 §十，分支 `feat/s06-negotiation-fix6`；仅记修订事实，不改任何已登记状态）**：`docs/FILE-CHANNEL-NEGOTIATION-v1.md` 已按 ADR-048 §十唯一剩余整改清单修订——FCN-048-01（§6.1.8：区分安装记录与真实运行态测量、二选一真实保证、撤销更新／缓存双操作语义、完整签名撤销记录格式、接口上下文显式加入 generation；300 秒仍暂定上限，撤销传播时限不得批准为“只要不超过 300 秒就合格”）、FCN-048-02（§6.2.11：真正可调用的会话级 FileRead OR FileWrite 预检入口，明确 `accept_file_frame(required=None)` 不执行授权检查的代码事实；§6.2.2／§6.2.11：Ack 与 OpenConfirm 均为 77 字节 body 定长，修正“Proposal／Select／Ack 为变长消息”的错误表述）、FCN-048-03（§6.2.10／§6.2.12：E-DUP、语义校验与默认状态拒绝移到最终 nonce 提交前，状态检查、nonce 重放检查、提交及状态转移纳入明确同步边界，取消未获批准的先登记后解析并行选择，只留研究备注；§6.2.7 与 §8 Q9 表述按裁决改）、FCN-048-04（§6.2.13：真实可执行的触发—源文件映射 `download_trigger → source_file_identity → transfer_id → manifest metadata`，下载触发必须由已开放的 controller 发出，明确本地接收权限与远程 file.read 的区别；DEP-FCN-047-04 仍为独立实施依赖）、FCN-048-05（§6.2.6：N-C9 拆 N-C9a／N-C9b，补齐 N-C6 有效下载触发边界，N-C8 条件通过，N-C2a 可能触发既有 U-06 累计重放处置如实登记）、FCN-048-06（§6.3.6：连接对象与握手、协商使用同一实例写成绑定不变量，KSP 可行性结论分开“结论已记录”与“生产方案可行”，FCN-B03-R1 关闭条件增加“可行性评估须证明所选生产端点认证方案可实施”）；§8 十二问状态按 ADR-048 §八更新。§6 全部内容仍标“提议待批”，0x09 仍为未占用候选、不批准分配，0x04 子类型同样未批准分配、未冻结；FCN-B01-R1 与 FCN-B03-R1 仍 OPEN，未改判；DEP-FCN-047-04 仍 OPEN；§6.1.8 实施验收、生产 TLS 实测仍 OPEN；其余各项的候选答案只等 GPT 裁决（登记号待协调人分配，预期 QFCORE-ADR-049），差异复核包由协调人备好，本线不发 GPT。

**QFCORE-ADR-049 批准后登记（2026-11-24，思考 4m 3s，LIMITED REWORK；裁决全文存档 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-049-ruling-20261124-full.md`，26,579 字节，SHA-256 `c48bc96e309ee823c86bd7d20609a55293633812683596d4422acd9c9833599f`；审查基线 `feat/s06-negotiation-fix6` HEAD `989f268168112f28fb0e0c6475f29823e61f657f`，Actions 45459394257 completed／success，head_sha 与 HEAD 一致；main `f429bf9` 未变）**：总裁决 LIMITED REWORK——阶段六的六项整改已取得明确进展，FCN-048-02、FCN-048-05、FCN-048-06 达到设计关闭标准，FCN-048-04 条件接受，但 §6 仍不能批准为 APPROVED (WIRE DESIGN)。本轮最重要的未闭合问题是可信运行态保证的最终选择与撤销记录的唯一可互操作编码尚未定（FCN-048-01），以及拒绝结果与状态提交之间缺一条确定执行路径（FCN-048-03）；此外，下载触发的 controller 发送门责任落点与未知元数据的比对边界仍须收紧（FCN-048-04）。裁决 §九最终状态登记如下：

| 项目 | QFCORE-ADR-049 后状态 |
|---|---|
| FCN-048-01：运行态／撤销／交付接口 | PARTIAL / DESIGN_CONTRACT_OPEN |
| FCN-048-02：OR 授权预检／Ack 定长 | CLOSED (DESIGN CONTRACT) |
| FCN-048-03：语义预检／nonce／状态提交 | PARTIAL / REWORK_REQUIRED |
| FCN-048-04：下载触发映射 | CONDITIONAL DESIGN ACCEPTED / DEPENDENCY_OPEN |
| FCN-048-05：N-C9、N-C6、重发边界 | CLOSED (DESIGN CORRECTION) |
| FCN-048-06：QUIC 连接绑定不变量 | CLOSED (DESIGN CONTRACT) |
| FCN-B01-R1：生产已认证发现源 | OPEN / NOT_IMPLEMENTED |
| FCN-B03-R1：生产连接身份绑定 | OPEN / NOT_VERIFIED |
| 协商架构方向 | APPROVED (DESIGN DIRECTION) |
| 协商线缆规范 | NOT_APPROVED / DRAFT |
| 协商实现 | NOT_IMPLEMENTED |
| Q1-F1 本机 v2↔v2 绑定 | CLOSED (MODEL ONLY)，维持 |
| Q1-F1 跨实现准入 | OPEN |
| (b) nonce／授权接线 | ADAPTER_BINDING_VERIFIED / CHANNEL_NEGOTIATION_OPEN |
| D-05 设计 | CLOSED (DESIGN)，维持 |
| D-05 本机适配器模型 | ADAPTER_MODEL_VERIFIED，维持 |
| D-05 整体实施 | IMPLEMENTATION_NOT_FULLY_VERIFIED |
| D-03 | OPEN |
| 真实 Windows 文件 I/O | NOT_VERIFIED |
| 真实文件传输端到端 | NOT_PASSED |
| main、真实中继、生产部署 | 未合流、未放行 |

裁决 §八十二问逐项：1 kind 编号——条件通过（单 kind 四子类型结构保持批准方向；0x09／0x04 未分配、未冻结）；2 字段与编码——条件通过（Ack／OpenConfirm 长度已闭合；签名撤销记录的唯一规范编码尚未闭合）；3 状态转移——待通过（非法 Select 的终态拒绝与提交前预检之间缺明确执行分支）；4 超时／重传——通过（设计）（N-C9a／N-C9b 已修复；数值仍为候选，运行测试未执行）；5 防降级校验——待通过（运行态证明和撤销新鲜度合同仍有缺口；生产身份绑定仍 OPEN）；6 代次绑定——通过（设计）（按会话与代次关联，重鉴权撤销旧结果，保持原裁决）；7 失败终态——待通过（E-SELECT、E-NOCOMMON 等事件的状态提交与 nonce 副作用须统一）；8 发起角色与冲突——通过（协商设计）（controller 发起协商维持；下载触发的具体接线另记依赖）；9 nonce 接线——待通过（原子检查方向正确；合法拒绝和非法终态拒绝的提交分支尚不完整）；10 §8.1 前置门——通过（设计）（未开放时不准进入正式文件业务路径，维持）；11 多传输并发——通过（设计）（每会话每代次共享协商、各 transfer_id 独立校验，维持）；12 互操作矩阵——通过（设计）（六项实施证据及复核未完成前，不更新准入矩阵）。正式答案：§6 不批准 APPROVED (WIRE DESIGN)，继续 DRAFT。

裁决 §十下一轮仅剩三项限定整改清单（只留尚未闭合的内容，全文）：FCN-049-01 §6.1.8：完成运行态保证选择及撤销记录唯一编码——选定可核查的运行态证明方案；签名撤销记录具有唯一的字段、覆盖和编码规则；旧缓存不能在回滚后被误用；无有效证据时 FAIL CLOSED；FCN-049-02 §6.2.10～§6.2.12：修正拒绝结果与状态提交——明确合法协议拒绝、非法保持状态、非法终态拒绝三类路径；各自 nonce／idle 副作用唯一；非法 Select 进入已拒绝，非法 Ack 保持等待，合法 E-NOCOMMON 能正确完成交换；并发下状态与 nonce 原子一致；FCN-049-03 §6.2.13：收紧下载触发边界——controller OPEN 发送门明确；device 仅检验自身可观察的可信绑定；未知文件元数据不要求事先逐值比较；DEP-FCN-047-04 继续独立登记，不改 ManifestHeader。三项的关闭标准应是设计规则在相同输入下具有唯一可执行结果，而不是要求提前完成全部 Rust 实现。其中 FCN-049-03 的跨端下载触发实施依赖可以保持 OPEN，不必因此否决已经闭合的协商报文编码；但正文必须避免把尚无法由 device 独立验证的 controller 状态当成现成的接收端安全检查。FCN-048-02、FCN-048-05、FCN-048-06 已达到设计关闭标准，后续不要求重新证明设计，只保留实施验收。

Q1～Q6 补充要点：Q1 运行态测量、撤销记录与交付接口——PARTIAL：安装记录与真实运行态的区分已通过，ADR-048 的 t=12 反例已被明确禁止，但可信运行态保证尚未作最终选择：方案 A（每次发现门判定使用新鲜、可信的运行态证明）批准为优先保障方案，方案 B（构建变化后旧证明无法再被发现门使用）有条件批准（须提交阻断机制的可核查合同），只有安装记录＋最长 300 秒撤销传播不批准；撤销记录更新（低版本拒绝、同版本校验一致性、高版本更新）与缓存使用（只允许最高已知版本且未过期的已验证记录）双操作语义基本通过，版本跳变后可经发行方签名的完整快照恢复，但“完整签名撤销记录格式”还不是唯一的规范字节格式——现稿允许 revoked_serials 或 complete_state 两类覆盖结构，须明确首版必选类型、签名域、字段顺序、计数与长度、最大条目数、排序规则、签名输入与尾随字节拒绝、完整快照覆盖范围、“不在列表中”推导“未撤销”的条件、快照新鲜度与传播保证；交付接口中的 generation 通过（evaluate_capability_proof 的会话上下文已显式包含 session_id、generation、设备身份、环境和可信绝对时间；验证结果不得跨 generation 缓存复用）；FCN-048-01 = PARTIAL / RUNTIME_ASSURANCE_SELECTION_AND_REVOCATION_ENCODING_OPEN；FCN-B01-R1 = OPEN / PRODUCTION_DISCOVERY_NOT_IMPLEMENTED。Q2 会话级 OR 授权预检与定长编码——PASS（设计合同层）：Session::precheck_negotiation_authorization 候选接口合同批准，accept_frame_prechecks() 只有在 required = Some(action) 时才执行单项动作授权检查、调用 accept_file_frame(None, ...) 本身不检查 FileRead／FileWrite 的事实已正面承认；只有 FileRead、只有 FileWrite、同时拥有两项都允许进入协商，无任何文件权限则拒绝，协商 OR 授权绝不能取代文件业务阶段逐项执行的方向权限检查；Ack／OpenConfirm 均为 77 字节 body、78 字节 parameters（43＋2＋32＝77，77＋kind(1)＝78），Select 的最大合法 body 约 94 字节；E-PRE 优先级设计通过；FCN-048-02 = CLOSED (DESIGN CONTRACT) / IMPLEMENTATION_NOT_VERIFIED。Q3 语义预检、nonce 原子提交与状态转移——PARTIAL：十步调用链及旧反例已修复（第 8 步拒绝不进入第 9 步），并发同步边界通过设计规则，先登记再解析备选已明确撤回，§6.2.7／§8 Q9 原则通过；但拒绝是否改变协商状态尚缺一条确定执行路径：权威表要求非法 Select 进入已拒绝、合法 E-NOCOMMON 进入已拒绝、非法 Ack 保持已选择、非法 OpenConfirm 保持 Pending，而第 8 步直接返回错误、第 10 步只处理合法新消息时没有执行终态转移的路径，且 E-NOCOMMON 被笼统放进“语义拒绝、不消耗 nonce”的范围会造成实现分歧；唯一建议的修正规则是把第 8 步结果定义为三类——ACCEPT（合法新消息或合法重发，含合法明确拒绝 Select；先查重，再按既定合法消息规则登记，是否刷新 idle 按同一规则；原子执行对应转移）、REJECT_KEEP（非法消息、权威表要求状态不变；不登记新 nonce、不刷新 idle；已存在的 nonce 重放仍按既有 U-06 边界处理；保持当前状态）、REJECT_TERMINAL（非法消息、权威表要求已拒绝；不登记新 nonce、不刷新 idle；在同一同步边界内执行已拒绝转移），合法明确拒绝 Select 应按合法接收并终止交换处理；该修订须同步落到 §6.2.10、§6.2.11、§6.2.12 和 §8 Q9；验收至少覆盖三个状态反例（非法 Select 终态拒绝且不刷新 idle、非法 Ack 继续等待、合法拒绝 Select 可正常终止交换并具有唯一的 nonce 行为）；FCN-048-03 = PARTIAL / REJECTION_TRANSITION_COMMIT_CONTRACT_OPEN。Q4 下载触发—源文件映射——CONDITIONAL DESIGN ACCEPTED：映射与 ManifestHeader 核心修正通过（download_trigger → source_file_identity → transfer_id → manifest metadata，file_name 只是裸文件名，不是可信源路径，不改 ManifestHeader）；controller 已开放才能触发下载的规则方向通过，但责任落点须明确——controller 发送侧在同一会话级状态门内检查 OPEN，不处于 OPEN 不得创建或发送下载触发；device 接收侧验证触发来源、session_id、generation、transfer_id、授权及本端开放状态，不得把触发里未经验证的“controller 已开放”声明当作远端状态的独立证明；测试侧强行在 controller Pending 时尝试发送触发，须由 controller 发送门拒绝，且 device 不产生文件发送副作用；本地接收与远程 file.read 通过设计规则（ManifestHeader.required_action() 固定为 FileWrite 的源码事实不改变，controller 本地保存下载文件不能因此要求 device 获得额外远程 FileWrite 授权）；无触发首发与有触发下载分类通过；controller 发起下载时可能不知道目标文件的长度和 SHA-256——请求时已知的预期元数据必须匹配，请求时未知的长度和哈希由 device 建立 Manifest 后提供，再按原有 Manifest、分块哈希和整文件哈希规则校验，不应为此修改 D-05 编码；DEP-FCN-047-04 登记合理（new_sender() 和 manifest_header_frame() 已有本地构造代码，可机读、跨端、可审计的下载触发交付路径尚未实现）；FCN-048-04 = CONDITIONAL DESIGN ACCEPTED / TRIGGER_ADMISSION_AND_DEPENDENCY_OPEN。Q5 N-C9、N-C6 与超时测试——PASS（设计修正）：N-C9 拆分正确（N-C9a 发送预算耗尽但交换仍有效时合法 Ack 仍应被接受，N-C9b 交换已终态或已到绝对截止时迟到消息不得复活）；N-C6 有触发下载与无触发主动发送已拆开，最终实现应按 Q4 的责任划分在 controller 发送门验证其自身 OPEN 状态；N-C8 通过限定后的规则（四消息首次丢失不意味着任何延迟组合都必然恢复）；N-C2a 通过（原始线缆帧重放使用旧帧 nonce，累计达到 U-06 既有阈值时会按原规则关闭，不承诺始终存活）；FCN-048-05 = CLOSED (DESIGN CORRECTION) / TESTS_NOT_EXECUTED。Q6 当前 QUIC 连接绑定与生产 TLS 门禁——PASS（设计合同）：bind_current_connection_identity 候选合同通过（使用承载本次握手的实际 &QuicConnection，身份检查结果只绑定该连接，协商接收器不得接受另一连接的消息，换连接、换证书须重新验证，不得把某次成功握手报告任意拼接到其他连接对象）；生产 TLS 拓扑和七项测试保留，kid = SHA-256(65-byte SEC1 uncompressed P-256 public key) 的既有设计裁决维持，中继终止 TLS 时不能将中继证书直接冒充目标设备证书；KSP 可行性通过（“已记录 KSP 可行性检查结论”仅证明评估过程完成，“已证明所选生产 TLS 端点方案可实施”才能申请生产身份绑定验收；若不可导出设备密钥无法按设计支持生产 TLS 签名且无批准的替代方案，FCN-B03-R1 不得关闭）；实际实施仍 OPEN（未见生产拓扑实际证书签发方、信任根或 pin 的完整部署登记，也没有实现 bind_current_connection_identity 的生产代码和七项对应实施验收）；FCN-048-06 = CLOSED (DESIGN CONTRACT) / IMPLEMENTATION_OPEN；FCN-B03-R1 = OPEN / K01_GATE_VERIFIED / PRODUCTION_CONNECTION_BINDING_NOT_VERIFIED。

本裁决不放行跨实现协商编码、真实文件 I/O、真实中继或生产部署；main／生产不变。上述状态已同步进 §14 表 D-05 行与 §14.2 表 (b) 行；D-03 仍 OPEN，本轮未改动；ADR-048 及更早登记的历史记录原貌保留。

**2026-11-24 协商层阶段七修订登记（QFCORE-ADR-049 §十，分支 `feat/s06-negotiation-fix7`；仅记修订事实，不改任何已登记状态）**：`docs/FILE-CHANNEL-NEGOTIATION-v1.md` 已按 ADR-049 §十仅剩三项限定整改清单修订——FCN-049-01（§6.1.8：方案 A 定为首选生产设计，方案 B 须另交可核查的阻断机制合同，只有安装记录＋300 秒传播明确不批准；撤销记录唯一规范编码——首版必选 revoked_serials，complete_state 留作未来扩展；接口上下文 generation 核对保留）、FCN-049-02（§6.2.10～§6.2.12：三类预检结果 ACCEPT／REJECT_KEEP／REJECT_TERMINAL，合法明确拒绝 Select 走 ACCEPT，非法 Select 走 REJECT_TERMINAL、非法 Ack／非法 OpenConfirm 走 REJECT_KEEP，并发同步边界含本端等待期限与已拒绝状态复核，三项状态反例验收；§6.2.7 与 §8 Q3／Q7／Q9 表述按裁决改）、FCN-049-03（§6.2.13：controller OPEN 发送门责任落在发送侧，device 仅检验自身可观察的可信绑定，未知长度和 SHA-256 由 device 建立 Manifest 后提供、再按原有哈希规则校验；DEP-FCN-047-04 继续独立登记，不改 ManifestHeader）；§8 十二问状态按 ADR-049 §八更新。§6 全部内容仍标“提议待批”，0x09 仍为未占用候选、不批准分配，0x04 子类型同样未批准分配、未冻结；FCN-B01-R1 与 FCN-B03-R1 仍 OPEN，未改判；DEP-FCN-047-04 仍 OPEN；§6.1.8 实施验收、生产 TLS 实测仍 OPEN；其余各项的候选答案只等 GPT 裁决（登记号待协调人分配，预期 QFCORE-ADR-050），差异复核包由协调人备好，本线不发 GPT。

**QFCORE-ADR-050 批准后登记（2026-11-24，思考 2m48s，LIMITED REWORK；裁决全文存档 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-050-ruling-20261124-full.md`，21,347 字节，SHA-256 `4aa683d290bc35006a4b811318899f7631b4b7396ffd0c54c47187a27f9e1309`；审查基线 `feat/s06-negotiation-fix7` HEAD `12f8e2d7d9451568086a2d241e2bd3af39a51e94`，Actions 45469631301 completed／success，head_sha 与 HEAD 一致；main `f429bf9` 未变）**：总裁决 LIMITED REWORK——运行态方案 A 已选定；三类拒绝路径解决了此前反复出现的状态提交歧义；下载触发设计合同正式关闭。尚需整改的两处问题都有明确、可验证的关闭方式，不需要重新设计四消息方案、不需要扩大到 D-05、不需要新增第五条协商消息，也不需要修改既有冻结协议。当前继续维持 §6 NOT_APPROVED / DRAFT，0x09、0x04、protocol_id=0x0001、300 秒、2,000ms、3 次及 256 字节均不冻结，不授权占用 kind、实施协商、合流 main、真实中继或生产部署。裁决 §六正式状态登记如下：

| 登记项 | 结论 |
|---|---|
| FCN-049-01 | PARTIAL / REVOCATION_CONTRACT_OPEN |
| FCN-049-02 | CONDITIONAL PASS / REPLAY_ORDER_OPEN |
| FCN-049-03 | CLOSED (DESIGN CONTRACT) |
| FCN-048-02 | CLOSED (DESIGN CONTRACT)，不改判 |
| FCN-048-05 | CLOSED (DESIGN CORRECTION)，不改判 |
| FCN-048-06 | CLOSED (DESIGN CONTRACT)，不改判 |
| FCN-B01-R1 | OPEN / PRODUCTION_DISCOVERY_NOT_IMPLEMENTED |
| FCN-B03-R1 | OPEN / PRODUCTION_CONNECTION_BINDING_NOT_VERIFIED |
| DEP-FCN-047-04 | OPEN / CROSS-END DOWNLOAD TRIGGER_NOT_IMPLEMENTED |
| 协商架构方向 | APPROVED (DESIGN DIRECTION) |
| §6 线缆规范 | NOT_APPROVED / DRAFT |
| 协商实现 | NOT_IMPLEMENTED |
| Q1-F1 本机 v2↔v2 绑定 | CLOSED (MODEL ONLY) |
| Q1-F1 跨实现准入 | OPEN |
| D-05 设计 | CLOSED (DESIGN) |
| D-05 本机适配器模型 | ADAPTER_MODEL_VERIFIED |
| D-03／真实 Windows 文件 I/O | OPEN / NOT_VERIFIED |
| 真实文件传输端到端 | NOT_PASSED |
| 生产与真实中继 | 未放行 |
| main | 未修改 |

裁决 §五 §8 十二问再裁决逐项：1 kind 编号——条件通过（单 kind 四子类型保持；编号不冻结）；2 字段与编码——待通过（协商消息编码保持原有设计裁决，但撤销记录域分隔与完整快照格式仍不一致）；3 状态转移——通过（设计）（三类预检结果已明确终态转移与保持状态的执行路径）；4 超时／重传——通过（设计）（维持 ADR-049，数值仍候选）；5 防降级校验——待通过（撤销状态与生产发现可信度仍有未闭合设计合同）；6 代次绑定——通过（设计）（generation 绑定、重鉴权撤销与跨代次结果隔离保留）；7 失败终态——条件通过（合法拒绝／非法终态拒绝已区分；重放错误的优先级仍须同步）；8 发起角色与冲突——通过（设计）（controller 协商发起与下载发送门已明确）；9 nonce 接线——待通过（早期已见 nonce 查询、U-06 与最终提交位置尚需统一）；10 §8.1 前置门——通过（设计）（未协商开放不准进入文件业务路径）；11 多传输并发——通过（设计）（同代次共享协商、各传输独立绑定）；12 互操作矩阵——通过（设计）（未实施、未验证前维持原矩阵）。正式答案：§6 不批准 APPROVED (WIRE DESIGN)，维持 NOT_APPROVED / DRAFT。

裁决 §七下一轮仅剩两项限定整改（只留尚未闭合的内容，全文）：

| 登记号 | 只需修正的内容 | 设计关闭判据 |
|---|---|---|
| FCN-050-01 | §6.1.8：把固定撤销签名域真正加入签名输入；区分快照覆盖时点与有效期；明确签发时刻与覆盖验证；消除 1,024 项上限和“多份各自完整快照”的矛盾；使最新撤销状态的验证具有可信来源 | 同一撤销记录只有一种规范解析和签名输入；超限不得被当作完整快照；旧版、过期及未来覆盖不成立的快照都不能产生“未撤销”结论 |
| FCN-050-02 | §6.2.10～§6.2.12：明确第 6 步已见 nonce 只读预检及 U-06 处置、第 9 步原子最终登记，统一两处错误优先级；新增复用旧 nonce 且语义错误的组合测试 | 即使报文同时为 nonce 重放与 E-ACK／E-OPENCONFIRM 语义错误，也只有一个首选错误类别和安全副作用；三类状态提交原有结论不改变 |

FCN-049-03 不再列为下一轮整改，真实下载触发实施依赖继续独立 OPEN。

Q1～Q3 补充要点：Q1 FCN-049-01——PARTIAL / REVOCATION_WIRE_CONTRACT_OPEN。Q1(a) 运行态保证选择通过设计方向：§6.1.8 已明确采用方案 A（每次协商发现门判定均须取得新鲜、可信的运行态证明），安装记录不能代替运行态测量，测量来源不可达时 FAIL CLOSED，B 不作为默认生产方案，B 若启用须另行证明无旧缓存放行窗口，安装记录＋300 秒撤销传播不能作为充分保证，300 秒仍为暂定有效期上限（维持，不冻结），真实运行态测量技术、信任边界与受控实测为实施门禁 OPEN；后续如果只交付“服务器查询当前安装版本”的实现，即使该查询已签名且每次实时执行，也不能算通过方案 A；三个受控测试（测量来源不可达、构建变更后旧证据失效、跨会话／跨代次验证结果不可复用）作为基础验收项目可以接受。Q1(b) 撤销记录唯一编码存在三个问题：R-01 独立签名域没有进入签名输入——§6.1.8 写明“撤销记录签名域与能力证明签名域相互独立”，然而实际签名输入又规定为 `issuer_key_id || revocation_list_version || revoked_serials_count || revoked_serials || not_before || not_after || revocation_cache_valid_until`，没有任何实际进入签名输入的独立域分隔符；限定修法：明确一个首版固定 ASCII 撤销记录域分隔符，例如候选 `QFCORE-CAP-REVOCATION-V1`（24 字节），并规定 `signed_input = revocation_domain_separator || issuer_key_id || revocation_list_version || revoked_serials_count || revoked_serials || not_before || not_after || revocation_cache_valid_until`，可选择将固定域前缀放在线缆上，或者只在签发、验签时加入签名输入，但必须选择唯一规则，并与记录总长度校验一致，不需要改已批准的能力证明签名格式。R-02 完整快照不能声称覆盖未来签发与未来撤销——必须将 snapshot_as_of（撤销状态的实际覆盖截止时刻）与 valid_until／not_after（这份记录允许用于验证的时间边界）分开；为待查能力证明定义可验证的签发时刻，如果使用证明 P-4 not_before 代表签发时刻，必须同时规定发行时刻与 not_before 的一致性，不能无条件把未来生效时间当作实际签发时间；本地已见最高版本不等于发行方当前最新版本，须明确发现门如何取得新鲜的发行方版本状态（例如每次判定获取可信的当前版本证明，或使用具有可证明失效通知保证的控制平面机制），无法确认当前状态时 FAIL CLOSED；方案 A 的新鲜运行构建证明可以解决“设备回滚”的特定反例，但不能自动替代因凭证泄露、密钥风险或其他原因发生的独立撤销查询。R-03 1,024 项上限与“多份完整快照”自相矛盾——revoked_serials_count ≤ 1,024 可以批准为候选容量上限（不冻结），但现稿同时规定超过 1,024 项时“拆分为多份版本号递增的完整快照，每份仍为完整快照”不通过：一份只列出其中 1,024 项的记录不可能同时完整覆盖全部 1,025 项，版本递增不等于分片集合自动合并；最小安全裁决：首版保留 revoked_serials_count ≤ 1,024 候选值，当实际撤销数量超过该上限时，不得继续签发宣称完整覆盖的截断快照，应当 FAIL CLOSED，直到批准支持更大完整列表的编码，或者另行设计具有分片索引、共同快照标识、签名聚合根及完整性验证的分片协议；不批准仅靠“多份版本递增记录”替代完整快照的写法。Q1(c) 容量及完整快照裁决：首版唯一 revoked_serials 通过，complete_state 留作未来扩展、首版拒绝通过，u32 BE 计数、u64 BE 序列号通过，严格升序、无重复通过，尾随字节拒绝通过，revoked_serials_count ≤ 1,024 接受为候选上限、不冻结，超限拆成多份各自完整的快照不通过，独立签名域的实际签名输入待修正，快照覆盖时间与实际新鲜度证明待修正，信任锚不可由旧表覆盖通过。Q1(d) generation 通过：evaluate_capability_proof 的会话上下文包含 generation，验证结果不能跨会话、跨代次直接复用；这不意味着证明本身必须绑定单次 generation，现有设计区分正确。Q1 最终登记：FCN-049-01 = PARTIAL / REVOCATION_SIGNING_COVERAGE_AND_CAPACITY_OPEN；FCN-B01-R1 = OPEN / PRODUCTION_DISCOVERY_NOT_VERIFIED。Q2 FCN-049-02——CONDITIONAL PASS。Q2(a)～(d) 三类路径通过：ACCEPT（检查新鲜度后登记合法 nonce，按合法接收规则刷新 idle，执行合法消息转移）、REJECT_KEEP（不登记新 nonce、不刷新 idle，保持当前协商状态）、REJECT_TERMINAL（不登记新 nonce、不刷新 idle，执行已拒绝转移）；三个核心反例现在都有正确答案（非法 Select 进入已拒绝且不登记 nonce、不刷新 idle、不发送 Ack；非法 Ack 保持已选择，T_select_wait 不重置，重发预算不增加，继续等待合法消息或超时；合法拒绝 Select 正常接受明确拒绝，登记合法帧 nonce，原子进入已拒绝，不再重发）；合法 E-NOCOMMON 不再与非法 E-SELECT 混为一谈；三类路径也不再出现“第 8 步直接返回错误，导致第 10 步无法执行终态转移”的旧缺口；这一部分批准为设计合同。Q2(e) 同步边界通过设计审查：状态验证 → 重放检查 → nonce 登记 → 状态转移四者在同一会话同步边界内执行，不得让另一条 QUIC stream 插入；执行前还要复核本端等待截止与是否已拒绝。Q2(f) 三项测试与同步文字：三个定向状态测试已经列明，§6.2.7、§6.2.10、§6.2.11、§6.2.12 的主体改动一致；仍有一个小但具有确定执行结果差异的问题——旧 nonce 重放检查的两个位置尚未统一：§6.2.10 第 6 项 E-GEN-GEN 规定帧 nonce 重放在 guard 阶段就应被识别，§6.2.12 的 REJECT_KEEP／REJECT_TERMINAL 行也说旧 nonce 应触发 U-06，并指向“第 6 项 guard 的帧 nonce 重放检查”，但是 §6.2.11 的十步调用链第 6 步仅列出了 generation 与 idle 检查，而第 9 步又写“最终 nonce 提交（仅 ACCEPT）”；于是有一类组合输入出现分歧：发送方重复使用已经见过的帧 nonce，同时携带 transcript 错误的 Ack——如果按照 §6.2.10 执行，早期 nonce 检查先识别重放，进入既有 U-06 处置；如果按照 §6.2.11／§6.2.12 的“只有 ACCEPT 才检查最终 nonce 入口”执行，错误 Ack 在第 8 步得到 REJECT_KEEP，第 9 步不会运行，可能完全没有触发 U-06；这两个实现不能同时被视为符合唯一优先级；最小修法：在第 6 步显式增加“不登记新 nonce 的已见 nonce 查询”，发现旧 nonce 时立即执行既有重放拒绝与 note_replay／U-06 处置，新 nonce 才继续第 7、8 步，第 9 步仍在同一同步边界内重新检查新鲜度并执行最终登记；需要明确，早期检查不意味着提前消耗一个新 nonce，但检测到旧 nonce 后，既有 U-06 计数乃至会话关闭属于允许的安全副作用，不属于普通 E-ACK 的状态保持保证；同步增加一个测试：已见帧 nonce ＋ 非法 transcript → 按唯一优先级触发 U-06，不得因第 8 步 REJECT_KEEP 而绕过重放处置；这是一处明确的顺序补正，不是推翻已经通过的三类结果设计。Q2 最终登记：FCN-049-02 = CONDITIONAL PASS / EARLY_REPLAY_CHECK_ALIGNMENT_OPEN，其中 ACCEPT／REJECT_KEEP／REJECT_TERMINAL 状态合同可登记 CLOSED (DESIGN SUBRULE)。Q3 FCN-049-03——PASS / CLOSED (DESIGN CONTRACT)。Q3(a) controller OPEN 发送门通过：controller 必须在自己的会话级状态门内确认本端已开放，之后才能创建或发送下载触发，OPEN_PENDING_PEER、已拒绝、未协商等状态均不得发送；同一会话和代次中的状态变更必须由发送门处理，不得在已检查 OPEN 后跨代次复用旧触发。Q3(b) device 可观察的可信绑定通过：device 只需核验自己能够独立确认的事实（触发来源已鉴别、session_id、generation、transfer_id、file.read 授权以及本端已开放），不需要、也不能通过一条未经验证的消息字段证明 controller 本地状态必定 OPEN；该保证由 controller 发送侧负责，责任划分正确。Q3(c) Pending 强行触发测试通过：测试要求 controller Pending 时不创建、不发送触发，且 device 不构造发送端、不发送 ManifestHeader／Chunk、不改变协商状态，预期正确；有一处不阻塞设计的文字建议：§6.2.13 第 642 行“触发到达时 controller 仍在 Pending，device 不得发送”容易被读成 device 必须直接读取 controller 远端状态，建议在正式定稿时改成“此类触发应在 controller 发送门被阻断；device 仅根据本端可验证的来源和绑定检查拒绝非法触发”。Q3(d) 未知元数据通过：请求时已知的文件名、长度或哈希，接收时必须比较；请求时未知的文件长度、SHA-256 不需要预先猜测，由 device 生成 Manifest 后提供，再执行既有清单、分块和整文件完整性检查；file_name 继续只表示裸文件名，不能冒充可信的远端源路径。Q3(e) 独立实施依赖接受继续 OPEN：DEP-FCN-047-04 保留，且不修改 ManifestHeader；这项依赖阻塞真实跨端下载触发能力，不构成继续否决本次协商版本线缆编码的理由。FCN-049-03 = CLOSED (DESIGN CONTRACT) / DEP-FCN-047-04 IMPLEMENTATION_OPEN。Q4 §6 是否批准为 APPROVED (WIRE DESIGN)：不批准，维持 NOT_APPROVED / DRAFT——本轮已经可以关闭 FCN-049-03 的设计合同，FCN-049-02 的三类状态提交主干也可以关闭；仍阻塞完整线缆规范的仅有两个范围内的问题：1. FCN-049-01：撤销记录的独立签名输入、完整快照覆盖时点、超限容量与最新版本验证；2. FCN-049-02：早期已见 nonce 检查与最终 nonce 提交之间的唯一优先级；不应把 FCN-B01-R1／FCN-B03-R1 的真实生产实施尚未通过，直接等同于所有线缆设计永远不能批准，两类门禁应独立登记。

转录注记（裁决全文自带，原文照录）：R-01 段原文自带一处表述不一致——签名输入行实际列出 7 个拼接段（issuer_key_id、revocation_list_version、revoked_serials_count、revoked_serials、not_before、not_after、revocation_cache_valid_until），紧接的句子却写“仅拼接字段 (1)～(6)”；按页面原文逐字转录，未作改动。裁决来源：ChatGPT 对话“自研内核规划”https://chatgpt.com/c/6b039517-7e80-83e8-ba7d-e368deb5b4e4 对话末尾回复，登记号 QFCORE-ADR-050，思考时长 2m 48s；取回时间 2026-11-25 03:50（初查，页面显示 Response complete），三处截断原文于 04:02–04:07 经屏幕实际显示逐字补读核对：① R-01 签名输入行与 signed_input 代码块（9 行）；② Q2(f) 剩余问题段两句中断处；③ Q3(c) 第 642 行句；补读后全文无仍截断处。

本裁决不放行跨实现协商编码、真实文件 I/O、真实中继或生产部署；main／生产不变。上述状态已同步进 §14 表 D-05 行与 §14.2 表 (b) 行；D-03 仍 OPEN，本轮未改动；ADR-049 及更早登记的历史记录原貌保留。
**2026-11-24 协商层阶段八修订登记（QFCORE-ADR-050 §七，分支 `feat/s06-negotiation-fix8`；仅记修订事实，不改任何已登记状态）**：`docs/FILE-CHANNEL-NEGOTIATION-v1.md` 已按 ADR-050 §七仅剩两项限定整改修订——FCN-050-01（§6.1.8：固定撤销签名域 `QFCORE-CAP-REVOCATION-V1` 真正加入签名输入（只在签发验签时加入、不上缆、总长度校验不变），`snapshot_as_of` 与 `valid_until`／`not_after` 区分，P-4 `not_before` 即实际签发时刻，1,024 项超限 FAIL CLOSED、不得签发截断快照，最新撤销状态验证须每次判定取得新鲜发行方版本状态、无法确认时 FAIL CLOSED）、FCN-050-02（§6.2.10～§6.2.12：第 6 步已见 nonce 只读预检及 U-06 处置、第 9 步原子最终登记、统一两处错误优先级、新增复用旧 nonce 且语义错误的组合测试；§6.2.7 与 §8 Q3／Q7／Q9 表述按裁决改）；§8 十二问状态按 ADR-050 §五更新。§6 全部内容仍标“提议待批”，0x09 仍为未占用候选、不批准分配，0x04 子类型同样未批准分配、未冻结；FCN-B01-R1 与 FCN-B03-R1 仍 OPEN，未改判；DEP-FCN-047-04 仍 OPEN；§6.1.8 实施验收、生产 TLS 实测仍 OPEN；其余各项的候选答案只等 GPT 裁决（登记号待协调人分配，预期 QFCORE-ADR-051），差异复核包由本线备好，本线不发 GPT。

**QFCORE-ADR-051 批准后登记（2026-11-24，思考 2m43s，APPROVED (WIRE DESIGN)；裁决全文存档 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-051-ruling-20261124-full.md`，15,267 字节，SHA-256 `3a13d9a5c61ef7618f1ccfcf64e1eefedc1fdb49a8e04f202ab186340e8a7d0c`；审查基线 `feat/s06-negotiation-fix8` HEAD `edbf695ec743afd805cf1c148c3a37d05f2c712d`，Actions 45483126924 completed／success，head_sha 与 HEAD 一致；main `f429bf9` 未变）**：总裁决 APPROVED (WIRE DESIGN)——`FILE-CHANNEL-NEGOTIATION-v1.md` §6 的文件通道版本协商线缆设计获批，仅针对 feat/s06-negotiation-fix8 HEAD edbf695 所提交的 §6 协商设计，且继承前序已经批准的约束，不扩大到其他模块的实施验收。FCN-050-01 与 FCN-050-02 均在设计合同层关闭；ADR-050 §七所列的两个剩余设计阻塞已经完成差异复核，不再要求对同一 §6 设计稿继续进行重复整改；本轮不再生成 FCN-051 文档整改清单。裁决 §五正式状态登记如下：

| 登记对象 | 最终状态 |
|---|---|
| FCN-050-01 | CLOSED (WIRE DESIGN CONTRACT) |
| FCN-050-02 | CLOSED (DESIGN CONTRACT) |
| FCN-049-03 | CLOSED (DESIGN CONTRACT)，维持 |
| FCN-048-02 | CLOSED (DESIGN CONTRACT)，维持 |
| FCN-048-05 | CLOSED (DESIGN CORRECTION)，维持 |
| FCN-048-06 | CLOSED (DESIGN CONTRACT)，维持 |
| 文件通道协商架构 | APPROVED (DESIGN DIRECTION) |
| FILE-CHANNEL-NEGOTIATION-v1.md §6 | APPROVED (WIRE DESIGN) |
| 协商机制代码 | NOT_IMPLEMENTED |
| kind／子类型编号分配 | NOT_ALLOCATED |
| 候选常量冻结 | NOT_FROZEN |
| FCN-B01-R1 生产已认证发现源 | OPEN / IMPLEMENTATION_NOT_VERIFIED |
| FCN-B03-R1 生产端点身份绑定 | OPEN / PRODUCTION_CONNECTION_BINDING_NOT_VERIFIED |
| DEP-FCN-047-04 跨端下载触发 | OPEN / IMPLEMENTATION_NOT_VERIFIED |
| Q1-F1 本机 v2↔v2 绑定 | CLOSED (MODEL ONLY)，维持 |
| Q1-F1 跨实现准入 | OPEN |
| D-05 设计 | CLOSED (DESIGN)，维持 |
| D-05 本机适配器模型 | ADAPTER_MODEL_VERIFIED |
| D-03 | OPEN |
| 真实 Windows 文件 I/O | NOT_VERIFIED |
| 真实文件传输端到端 | NOT_PASSED |
| 真实中继 | BLOCKED |
| 生产部署 | NOT_APPROVED |
| main | 未修改 |

裁决 §四 §8 十二问最终再裁决逐项：1 kind 编号——条件通过（单 kind 四子类型已批准为设计；0x09／0x04 尚未正式分配）；2 字段与编码——通过（设计）（协商消息编码维持已通过裁决；撤销记录新增独立签名域、覆盖时刻及唯一长度规则）；3 状态转移——通过（设计）（三类预检结果及权威状态表维持，非法终态拒绝有确定执行路径）；4 超时／重传——通过（设计）（维持 ADR-049，绝对截止和预算规则明确；具体数值未冻结）；5 防降级校验——条件通过（设计证据链与撤销可信状态合同闭合；生产可信发现和连接身份绑定仍须实施验证）；6 代次绑定——通过（设计）（session／generation 绑定、重鉴权撤销和三处复核保留）；7 失败终态——通过（设计）（合法拒绝、非法保持与非法终态拒绝、旧 nonce 重放优先级一致）；8 发起角色与冲突——通过（设计）（controller 发起、device 响应及下载触发角色合同维持）；9 nonce 接线——通过（设计）（第 6 步只读预检＋U-06、第 9 步原子提交，组合测试已规定）；10 §8.1 前置门——通过（设计）（未完成协商开放不得进入文件业务路径）；11 多传输并发——通过（设计）（会话级协商共享、transfer_id 独立与同步边界保留）；12 互操作矩阵——通过（设计）（更新条件不变；真实实施及互操作验收前继续维持原矩阵）。第 1、5 问的“条件通过”不阻塞设计批准：前者涉及编号分配和冻结，后者涉及生产可信基础设施和受控验收；两者不得被误登记为已经完成。

Q1～Q3 补充要点：Q1 FCN-050-01——PASS / CLOSED (WIRE DESIGN CONTRACT)。固定撤销签名域 `QFCORE-CAP-REVOCATION-V1`（ASCII 长度确为 24 字节）真正加入签名输入（分隔符位于 Ed25519 签名输入首段，不出现在线缆记录中，接收端验签时按同一常量重构签名输入，不允许实现方自行选择是否将分隔符编码上线；原能力证明的 `QFCORE-CAP-PROOF-V1` 签名格式不变）；记录线缆长度 L = 140 + 8n（n 为 revoked_serials_count），空列表 140 B、1,024 项候选上限 8,332 B；`snapshot_as_of` 已纳入签名覆盖且表示发行方实际能够证明的撤销状态覆盖截止时刻（必须不晚于实际签发时刻、不得超过 not_after），not_after 仅表示记录的验证有效期截止，不再声称签署于过去的快照能够覆盖有效期结束前的未来签发与撤销事件；能力证明 P-4 not_before 明确规定为实际签发时刻，不允许将未来生效时间伪装成已发生的签发事实；“不在列表中 → 未撤销”的五项条件已统一使用实际覆盖截止时刻，任一不满足即 FAIL CLOSED；revoked_serials_count ≤ 1,024 接受为候选上限、不冻结，与 D-05 已冻结的 MANIFEST_PAGE_ENTRIES = 1,024 是两个不同的常量，不得混用其状态；“多份版本递增记录，每份各自声称完整”的错误方案已明确废止，实际撤销数量超过 1,024 时发行方不得签发截断后却声明完整的快照、不能把多份互不关联的快照当作完整集合、当前格式不能安全表示时发现门不得给出肯定的未撤销结论；本地最高版本号不等于发行方当前最新版本号，发现门每次判定必须获得至少一种可信当前状态（本次判定经可信交互取得的发行方当前版本证明，或具有可靠失效通知和漏通知检测保证的控制平面版本状态），无法确认当前状态时必须失败关闭。实施边界：接收端验证的是可信发行方签名声明及其覆盖规则，真实签发时刻与快照生成过程是否可靠、发行方生成快照时的完整性和超限失败关闭，还要由发行系统的实施证据证明，不能把单纯存在一个时间字段当作真实签发流程的验收；若可信发行方自己错误签署了一份“列表完整、实际却遗漏撤销项”的记录，接收端仅凭这份签名列表的字节无法独立发现发行方数据库中被遗漏的项目。Q1 最终登记：FCN-050-01 = CLOSED (WIRE DESIGN CONTRACT) / IMPLEMENTATION_NOT_VERIFIED；FCN-B01-R1 = OPEN / PRODUCTION_DISCOVERY_NOT_IMPLEMENTED。Q2 FCN-050-02——PASS / CLOSED (DESIGN CONTRACT)。§6.2.11 第 6 步只读预检：先验证 generation 与 idle guard，查询共享 seen_nonces 但不登记新的 nonce，发现旧 nonce 立即按既有重放规则拒绝、执行 note_replay／U-06，只有未见过的 nonce 才继续形状检查和语义预检；第 9 步仍须在统一同步边界内重新检查 nonce 新鲜度，只有第 8 步得到 ACCEPT 的消息才能登记 nonce、按合法消息规则刷新 idle 并执行相应状态转移，REJECT_KEEP 和 REJECT_TERMINAL 不登记新的 nonce；组合输入唯一优先级：外层 nonce 已见过 → 第 6 步识别重放、按 U-06 处置、不进入第 7、8 步、不再额外登记 E-ACK；外层 nonce 是新的 → 第 6 步通过、第 8 步识别 transcript 错误、走 REJECT_KEEP；§6.2.10 的 E-ACK、E-OPENCONFIRM 行已补上组合输入例外，错误优先级唯一，不允许分别记录两个首选错误类别；§6.2.12 已从三项定向测试扩展到四项（非法 Select → REJECT_TERMINAL；新 nonce 非法 Ack → REJECT_KEEP；合法明确拒绝 Select → ACCEPT；已见 nonce＋非法 transcript Ack → 优先 U-06）。Q2 最终登记：FCN-050-02 = CLOSED (DESIGN CONTRACT) / IMPLEMENTATION_NOT_VERIFIED；这一通过不意味着当前 `Session::accept_file_message()` 已经具备早期只读检查和后期原子提交两个新入口，现行代码仍采用旧文件消息的接收路径，新协商分发器必须在实施阶段按获批合同接线。Q3 §6 最终批准裁决 APPROVED (WIRE DESIGN)：批准依据是 FCN-050-01 已给出唯一的签名撤销记录字节格式、签名域、快照覆盖语义、超限失败关闭和可信当前版本判定要求，FCN-050-02 已统一第 6 步已见 nonce 处置与第 9 步最终提交，ADR-049、ADR-050 已通过的其他设计合同继续有效、未在本轮重新打开；这是设计批准，不是候选编号分配决定，也不是代码实施或生产放行决定；当前仓库文件头仍为 DRAFT，因为本轮没有修改文件，协调人可依据 ADR-051 同步设计批准登记；新 kind、子类型、协议编号与时间常量的正式分配和冻结，仍须走相应程序。

裁决 §六后续工作（从反复设计整改转入实施门禁，按以下顺序组织）：1. 线缆分配与基线登记——正式办理协商 kind／子类型及候选常量分配、冻结审批；更新文档状态并建立规范版本基线。2. 会话级协商实现——实现独立分发器、四消息状态机、OR 授权预检、十步接收调用链及原子 nonce 提交。3. 签名能力发现源——实现实际运行态测量、发行方签发与撤销、当前版本新鲜度查询及失败关闭测试。4. 生产 TLS 端点身份绑定——完成连接身份接口、实际证书信任策略、七项受控测试与 Windows KSP 可行性验证。5. 跨实现与真实文件传输验收——运行互操作、超时／重发、攻击负向测试以及真实 Windows 文件 I/O；下载触发按独立依赖验收。这些步骤须按现有项目门禁申请，本裁决不直接授权修改代码或部署生产。

本裁决不放行跨实现协商编码、真实文件 I/O、真实中继或生产部署；main／生产不变。上述状态已同步进 §14 表 D-03／D-05 行与 §14.2 表 (b) 行；ADR-050 及更早登记的历史记录原貌保留。

**QFCORE-ADR-052 批准后登记（2026-11-24，思考 3m26s，LIMITED REWORK / PARTIAL FREEZE APPROVED；裁决全文存档 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-052-ruling-20261124-full.md`，20,435 字节，SHA-256 `3f83fbd0cc57f61744d94a055b03f1c0480ff7e39c29243095781193bfebdbe9`；审查基线 `feat/s06-negotiation-fix9` HEAD `e15bd0129a668ab1e3f8cdbaad4cae8b32bc3e22`，Actions 45491480565 completed／success，head_sha 与 HEAD 一致；main `f429bf9` 未变）**：总裁决 LIMITED REWORK / PARTIAL FREEZE APPROVED——规范基线批准；七项分配／冻结候选中五项批准、两项暂缓；ADR-051 设计批准维持不变；本轮不重新审查 §6，APPROVED (WIRE DESIGN) 继续有效；尚待完成的是编号／参数冻结以及当前文档的登记一致性，不是再次否决协商架构。Q1 七项分配／冻结：A-1 kind 0x09 批准分配与冻结（现有文件消息 kind 表 0x01～0x08 已占用，0x09 未被占用；旧端收到未知 0x09 走 MALFORMED_FRAME 并关闭 Session；分配不等于允许向旧端发送，实施时须继续执行 §6.1 的已认证发现门，未确认对端支持新协商时不发送 0x09；如项目另有中心编号登记表，须先同步排他占用记录）；A-2 OpenConfirm subtype 0x04 批准分配与冻结（四子类型构成唯一集合 Proposal 0x01／Select 0x02／Ack 0x03／OpenConfirm 0x04；OpenConfirm body 恰为 77 字节、完整 Control.parameters 恰为 78 字节，不足或尾随额外字节均须按已批准的形状规则拒绝；subtype=0x04 与既有 FileMessageKind::Chunk=0x04 不冲突，两者属于不同命名空间，不得在实现中混淆）；A-3 protocol_id=0x0001 批准分配与冻结（协商协议第一版的永久标识；将来修改不兼容的规范应分配新的 protocol_id，而不是在 0x0001 下静默改变线缆语义）；A-4 能力证明有效期上限 300 秒批准冻结为硬上限（规则 `0 < not_after − not_before ≤ 300 s`，超限证明接收端必须拒绝，发行方可签发更短有效期；冻结只决定单份能力证明的最大生存时间，不证明生产发现源已具备五分钟自动刷新能力，不能据此推导撤销允许传播 300 秒、旧的未撤销缓存可在 300 秒内无条件放行，也与帧 nonce 的 NONCE_RETENTION_MS=300,000 安全语义不同；冻结 A-4 不关闭 FCN-B01-R1）；A-5 协商等待／重传间隔 2,000ms 暂缓冻结、保留候选（算术无误：3 次与 2,000ms 对应单阶段约 6,000ms，controller 的 Proposal 与 OpenConfirm 等待阶段合计可达约 12,000ms 候选上限；证据强度不足——附录 C 依据主要来自毫秒级本机回环，而非真实网络中的 RTT、抖动、重排、丢包或中继延迟；补证要求：FakeClock 覆盖 deadline−1／deadline／deadline＋1 及两种调度顺序，运行 N-T1～N-T5e、N-C1～N-C9 的超时和恢复断言，在受控 RTT、抖动、连续丢包和重排环境下验证 2,000ms 是否导致不合理的误拒绝，核对租约、idle、绝对终点时刻、各阶段剩余预算优先级，用实测结果说明选择 2,000ms 而不是其他候选值的理由）；A-6 每子类型发送次数上限 3 次暂缓冻结（3 次为初发 1 次、重发最多 2 次，主动和响应式重发共用同一计数器，Ack 与 OpenConfirm 各自计数，N-C7 并发原子性，均保留为已批准的设计规则；但附录 C C.2 A-6 存在一处确切错误——“预算耗尽即终态”与 ADR-048 已解决、ADR-049 已关闭的 N-C9a／N-C9b 区分不一致，例如 device 已发送第三次 Select 但 T_select_wait 最终终点时刻尚未到达时收到合法 Ack，仍须允许进入已开放并发送有剩余预算的 OpenConfirm，不能因为 Select 预算耗尽就直接拒绝整个交换；限定修正为四条：某子类型发送预算耗尽只禁止继续发送该子类型；交换仍在有效等待窗口时合法后续消息继续按权威状态表处理；交换已到绝对终点时刻或已拒绝时迟到消息不得复活；Ack／OpenConfirm 预算耗尽按 §6.2.6 各自状态及审计处理；同时补齐 N-C7 并发总发送次数 ≤3 和 N-C9a／N-C9b 的受控测试证据后，才能申请正式冻结 3 次上限；这是附录 C 的冻结说明错误，不推翻已批准的 §6 正文）；A-7 协商 body 长度上限 256 字节批准冻结（Proposal 最大 60 B、Select 最大 94 B、Ack／OpenConfirm 各 77 B 定长，256 B 余量充足，不要求放宽原有 65,536 字节 Control 上限；冻结时同时明确 body ≤256 字节不代表所有不超过 256 字节的 body 都合法，接收端既须检查总上限，也须检查每子类型的精确结构、版本条目计数和尾随字节，超长与结构不合法均按现有 E-SHAPE 候选错误映射执行；256 字节是 body 上限，在只有一个顶层 kind 字节的情形下对应 parameters 理论总上限为 257 字节，两个上限不得混用）；冻结顺序分批批准，不要求七项同批冻结——第一批 A-1／A-2／A-3／A-7（编号与编码常量冻结），第二批 A-4（能力证明安全有效期上限），第三批 A-5／A-6（继续保持候选，待超时／并发测试与 C.2 A-6 勘误通过后再冻结）；各批之间不能产生“部分实现随意选择参数”的新兼容风险，未冻结的 A-5／A-6 只能作为实施测试参数，任何跨实现正式发布仍需明确双方使用的相同参数配置，并通过剩余门禁。Q2 规范版本基线登记表 PASS / APPROVED (DESIGN BASELINE)：附录 C C.3 中的基线定义、表 C-1 和表 C-2 均可接受；c85b73f 已包含 edbf695 的全部历史，规范基线直接以 c85b73f 为不可变 Git 锚点，同时记录 edbf695 作为原始设计批准来源；表 C-1 四份历史附件字节数与 SHA-256 全部通过，两份原始规范文档的 Git blob 也分别与 edbf695 中的对应对象一致；表 C-2 两份登记后文档均通过（FILE-TRANSFER-v1.md 200,488 字节／SHA-256 38d88281…eaf4／blob 32524c7f…；FILE-CHANNEL-NEGOTIATION-v1.md 291,514 字节／SHA-256 09d8a7df…3d0d2／blob c26d17b7…），且从本轮上传的协商文档中去掉新增附录 C 并恢复父提交末尾的换行结构，可重建出恰为 291,514 字节的父版文档，其 SHA-256 和 Git blob 均与表 C-2 完全一致；Actions 45483126924（ADR-051 审查基线）、45490198754（ADR-051 登记提交）、45491480565（ADR-052 当前提交）均为 completed／success，main 仍为 f429bf9f5cbf6297b5fd7fc08f6c6d59f6d5c5f0；正式规范版本名称 QFCORE-FCN-WIRE-DESIGN-v1.0.0 建议批准登记（规范名称 QFCORE-FCN-WIRE-DESIGN，规范版本 v1.0.0，批准依据 QFCORE-ADR-051，批准内容来源 edbf695，规范登记锚点 c85b73f，线缆设计状态 APPROVED (WIRE DESIGN)，实现与发布状态 NOT_IMPLEMENTED / NOT_RELEASED）；v1.0.0 是规范文档基线版本，不是已经发布的产品版本，也不是 protocol_id=0x0001 或文件消息 body v2；维护者可以在完成登记后创建不可变 Git tag，不应复用此 tag 指向带有附录 C 或未来实现修改的不同提交。Q3 阶段一登记同步准确性 CONDITIONAL PASS / STATUS CORRECT / EDITORIAL_SYNC_OPEN：ADR-051 的状态值、§8 十二问、附录 B 和文件传输文档的裁决记录均基本准确，但仍有几处当前时态的说明未完成同步，应在归档 ADR-052 时一并修正，不影响 §6 已获批准的技术设计——(a) 文件头状态：第 5 行已正确记录范围限定为 feat/s06-negotiation-fix8 HEAD 的 §6，并同时保留 kind／subtype NOT_ALLOCATED、candidate constants NOT_FROZEN、negotiation implementation NOT_IMPLEMENTED，符合 ADR-051 登记时点的事实；但文件第 3 行仍为 DRAFT 措辞，与第 5 行的当前批准状态冲突，建议改成以下口径而不是仅删除警示：“§6 协商线缆设计已经 QFCORE-ADR-051 批准；编号分配与参数冻结按后续 ADR 单独登记；协商机制尚未实施。设计批准不得解释为已获生产部署、跨实现准入或真实中继放行。”文件头第 7～8 行还在描述 feat/s06-negotiation-fix8、旧登记阶段及“阶段六修订”，如用于表示当前工作分支应更新为阶段九，如特意保留为历史记录则须显式加“历史登记时点”标签；(b) §8 十二问：十二项裁决状态全部与 ADR-051 §四一致——1 kind 编号 条件通过（维持，本轮办理编号分配）、2 字段与编码 通过（设计）（维持）、3 状态转移 通过（设计）（维持）、4 超时／重传 通过（设计）（维持，A-5／A-6 数值暂缓冻结）、5 防降级校验 条件通过（维持，生产证据仍 OPEN）、6 代次绑定 通过（设计）（维持）、7 失败终态 通过（设计）（维持）、8 发起角色与冲突 通过（设计）（维持）、9 nonce 接线 通过（设计）（维持）、10 §8.1 前置门 通过（设计）（维持）、11 多传输并发 通过（设计）（维持）、12 互操作矩阵 通过（设计）（维持）；其中 Q1、Q5 的原“条件通过”没有阻塞 ADR-051 对 §6 的设计批准，Q1 对编号的条件会在本轮批准分配、维护者完成登记后转为已分配状态，Q5 的生产验证条件继续存在；但 §8 很多段落仍以“待裁决：是否批准？”结尾，即使开头已经登记了“通过（设计）”，容易让阅读者误以为先前已通过的十二问仍处于 DRAFT，限定修正为把这些问题明确标成“原审查提问（历史留存，ADR-051 已裁决）”，或将当前问题改为“已裁决依据／待实施验收”，不应为了消除这种编辑性矛盾重新开启十二问的技术裁决；(c) 附录 B：ADR-051 新增登记条及首条状态通过，其对 FCN-050-01、FCN-050-02、FCN-B01-R1、FCN-B03-R1 和实施状态的记录符合 ADR-051；但附录 B 中的历史句“本稿未批准前……”尚未注明其历史属性，建议标明“历史禁令（ADR-043 时点；现行状态以 ADR-051 及其后续登记为准）”，历史记录可以保留，不应直接删除，关键是不能与当前状态并列成两条同时生效的规则；(d) 文件传输文档 §14.4：通过，已核对 ADR-051 登记段落（§五完整状态登记表包含全部核心状态；§四十二问状态及理由已同步；§六后续五步顺序完整；D-03 保持 OPEN；D-05 设计及本机适配器模型状态未被错误升级为生产通过；真实 Windows 文件 I/O、真实端到端与中继依然未放行），没有发现足以要求重做 ADR-051 状态登记的差异；(e) 附录 C 的章节位置：批准继续使用附录 C，不得占用现有 §6.4（现有 §6.4 是“失败终态与重协商边界”，已被多处状态表和裁决引用，强行改号会制造额外文档风险）；最终章节结构为 §6.4 失败终态与重协商边界（保持不变）、附录 A 落点对照（保持不变）、附录 B 状态登记（保持不变）、附录 C 线缆编号、参数冻结与规范版本基线；不需要新增“§6.4 候选”，也无需将它改成 §6.5。裁决 §五正式状态登记：QFCORE-ADR-052 LIMITED REWORK / PARTIAL FREEZE APPROVED；A-1 0x09 FREEZE APPROVED / REGISTRY_SYNC_PENDING；A-2 0x04 FREEZE APPROVED / REGISTRY_SYNC_PENDING；A-3 protocol_id=0x0001 FREEZE APPROVED / REGISTRY_SYNC_PENDING；A-4 300 秒 FREEZE APPROVED / IMPLEMENTATION_OPEN；A-5 2,000ms DEFERRED / TEST_EVIDENCE_REQUIRED；A-6 3 次 DEFERRED / C2_CONSISTENCY_AND_TESTS_REQUIRED；A-7 256 B FREEZE APPROVED / REGISTRY_SYNC_PENDING；附录 C C.3 规范基线 APPROVED (DESIGN BASELINE)；ADR-051 文件头与状态登记 CORRECT / EDITORIAL_SYNC_PENDING；§6 协商线缆设计 APPROVED (WIRE DESIGN)，不改判；FCN-050-01 CLOSED (WIRE DESIGN CONTRACT)；FCN-050-02 CLOSED (DESIGN CONTRACT)；FCN-049-03 CLOSED (DESIGN CONTRACT)；FCN-B01-R1 OPEN / PRODUCTION_DISCOVERY_NOT_IMPLEMENTED；FCN-B03-R1 OPEN / PRODUCTION_CONNECTION_BINDING_NOT_VERIFIED；DEP-FCN-047-04 OPEN / CROSS-END_DOWNLOAD_TRIGGER_NOT_IMPLEMENTED；协商实现 NOT_IMPLEMENTED；跨实现准入 NOT_VERIFIED；真实文件传输端到端 NOT_PASSED；真实中继／生产部署 NOT_APPROVED；main 未修改。裁决 §六唯一剩余的阶段九整改与验收：不需要返回 §6 继续反复修改协议设计，下一轮只需处理以下两项冻结交付事项——FCN-052-01：A-1／A-2／A-3／A-4／A-7 的规范登记，及文件头、§8、附录 B 当前时态清理；关闭标准为编号与已冻结值登记唯一，历史状态不冒充当前状态，§6 正文、已有冻结值及 main 未被擅自修改；FCN-052-02：C.2 A-6“预算耗尽即终态”的限定勘误，N-T／N-C／并发计数及受控网络延迟测试证据，据此重新申请 A-5／A-6 冻结；关闭标准为 N-C9a／N-C9b 与冻结说明一致，3 次预算并发不超发，2,000ms 的选择有受控测试依据，超时边界及状态结果唯一；这里的测试可以在隔离环境中完成，但本裁决并未直接批准修改生产代码或开放跨实现文件通道。本裁决不放行跨实现协商编码、真实文件 I/O、真实中继或生产部署；main／生产不变。上述状态已同步进 §14 表 D-05 行与 §14.2 表 (b) 行；ADR-051 及更早登记的历史记录原貌保留。

**QFCORE-ADR-053 批准后登记（2026-11-25，思考 3m 11s，LIMITED REWORK / A-6 FREEZE APPROVED；裁决全文存档 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-053-ruling-20261124-full.md`，20,898 字节，SHA-256 `6eafcc0a3a5441e0404a9178466e43c545df7e2b3e79686398c207a5fe2d391c`；审查基线 `feat/s06-negotiation-fix10` HEAD `f3d61c1be49df68c8ed2373dab4838fc7914abfc`，Actions 45507318323 completed／success，head_sha 与 HEAD 一致；main `f429bf9` 未变）**：总裁决 LIMITED REWORK / A-6 FREEZE APPROVED——两项整改均有实质进展。Q1 FCN-052-01 CONDITIONAL PASS / REGISTRY_SYNC_VERIFIED：附录 C 七项状态与 ADR-052 一致（A-1／A-2／A-3／A-4／A-7 FROZEN，A-5／A-6 候选），文件头、§8 十二问与附录 B 现行状态登记通过，§14.4 ADR-052 登记通过，§14 的 D-05 与 §14.2 的 (b) 状态未被错误改判；剩余两处非技术性时态勘误不阻塞关闭——(a) §6 标题仍写“全部标提议待批”，归档时作纯编辑性勘误改为“## 6. 文件通道协商线缆规范（ADR-051 已批准；编号与常量冻结状态以附录 C 为准）”，附录 A 的“线缆设计提议（提议待批）／全部提议待批”对照行同步改为历史名称或现行规范名称，不重审 §6 技术正文；(b) “绝对终点时刻”与“绝对截止”同指同一等待期限边界（now >= deadline），统一使用 §6.2.6 已有术语“绝对截止时刻”，不构成新超时机制、不是第四种终态；FCN-052-01 = CLOSED (REGISTRY CONTRACT) / NONBLOCKING_EDITORIAL_ERRATA。Q2 FCN-052-02 PARTIAL PASS / A-6 APPROVED / A-5 DEFERRED：C.2 A-6 勘误通过，四条规则与 §6.2.6 的 N-C9a／N-C9b 区分一致（Select 已发 3 次且窗口未截止时不再发送 Select、但继续接受合法 Ack；有效窗口内收到合法 Ack 可进入 OPEN、按剩余 OpenConfirm 预算发送确认；到达绝对截止时刻迟到消息拒绝、不得复活交换；交换已 REJECTED 时不允许任何迟到消息重新开启；Ack 预算耗尽且确认仍未到达时 controller 按规定进入已拒绝；OpenConfirm 预算耗尽时 device 保持本端已开放、记录对端开放状态未确认的审计），原“一种子类型预算耗尽就立即结束整个交换”的错误解释已消除，C.2 A-6 勘误登记 CLOSED (DESIGN CORRECTION)；36 项隔离模型测试经逐项核查与独立复算通过（deadline−1／deadline／deadline＋1、N-T1～N-T5e、N-C2a／N-C2b、N-C5a／N-C5b、N-C7、N-C9a、N-C9b，受控网络仿真覆盖五个 T 候选值与三档链路画像；N-C7 实际测试的是 Arc<Mutex<u32>> 上的共享预算、不是未来真实 Session 的并发发送路径，可证明计数合同在该互斥模型中可实现，不能宣称真实 QUIC 双 stream 接线已经验证）；网络完成率独立复算与申报值完全一致（Benign 100/100；Moderate T=2,000ms 200/200；Harsh：500ms 0/200、1,000ms 0/200、2,000ms 175/200=87.5%、4,000ms 200/200=100%、8,000ms 200/200=100%；Benign 与 Moderate 数据来自各自实际执行的测试，未将未执行的 Moderate 其他 T 组合伪造为已测；Harsh 每个候选值 n=200，确定性模型结果，不代表真实公网可用率）；A-6 3 次批准冻结：MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE = 3（1 次初发＋最多 2 次重发，主动与响应式重发共同消耗预算，每交换、每子类型独立计数，Ack／OpenConfirm 各自有独立预算，强制保留 N-C9 区分），A-6 = FREEZE APPROVED / REGISTRY_SYNC_PENDING / IMPLEMENTATION_NOT_VERIFIED，实施时仍须以实际 Session 同步边界、两条并发 QUIC stream 与真实重发路径完成 N-C7 验收；A-5 2,000ms 暂缓冻结 DEFERRED / SUPPORT_ENVELOPE_AND_TRADEOFF_DECISION_OPEN——2,000ms 与 4,000ms 的直接取舍：Harsh 完成率 87.5% vs 100%（差 12.5 个百分点），失败发现最坏 11,999ms vs 23,999ms（约 12 秒、约 2 倍）；建议验收目标：Benign 成功率 ≥99%（现有 100/100 支持候选、样本较小），Moderate ≥99%（现有 200/200 支持候选），Harsh 若声明正式支持建议 ≥95%（当前 175/200 未达到，其 95% Wilson 区间约 82.2%～91.4%，建议至少 2,000 组独立随机样本、95% 置信下界达到 95%），Harsh 若明确为不保证协商成功率的压力场景则不必强制 95%、以 Moderate 为正式支持范围、2,000ms 更快失败发现为产品目标；两处测试注释与数字不符待勘误（net_harsh_candidate_table_reports_measured_rates 中 T=1,000ms 零完成不能单凭最小 RTT 大于预算解释——2,400ms < 3,000ms，零完成是固定种子样本的实际仿真结果；total_loss_time_to_reject_scales_with_t 末尾注释误称 T=8,000ms 未完成更多交换且引用不存在的 net_harsh_t8000_same_completion_as_t2000——实际 Harsh 下 T=8,000ms 完成 200/200、多于 T=2,000ms 的 175/200）；共享种子不等于严格成对网络轨迹（相同初始种子不保证相同逻辑报文经历相同延迟／丢弃／重排），现有比较为可复现的受控蒙特卡洛比较、非严格逐报文配对样本，严格配对比较须先生成独立网络轨迹再让各候选 T 消费同一轨迹、或按逻辑消息标识和发送序号固定随机扰动。Q2.6 诚实边界核验通过：新测试文件头已明确声明隔离模型属性（FakeClock／Endpoint／World 不是现有生产 Session、不调用生产协商分发器、2,000ms／3 次在本轮仍属候选、网络仿真不是真实公网测试、Harsh 87.5% 不宣称为 100%、不声称真实跨端或生产验收通过），与实际 Rust 代码一致；冻结 A-6 后也不得把测试名称或常量断言等同于生产接口已通过。Q3 规范基线与 §8 十二问：基线 QFCORE-FCN-WIRE-DESIGN-v1.0.0 维持 APPROVED (DESIGN BASELINE)，不把本轮测试提交 f3d61c1 重新定义为 v1.0.0 的原始设计批准来源；§8 十二问 ADR-051 裁决继续有效——1 kind 编号 已批准分配并冻结（ADR-051 原条件已由 ADR-052 处理）、2 字段与编码 通过（设计）维持、3 状态转移 通过（设计）维持、4 超时／重传 通过（设计）维持（A-6 批准冻结，A-5 暂缓）、5 防降级校验 条件通过（生产证据 OPEN）、6 代次绑定 通过（设计）维持（提问原文误写的第二个“nonce 接线”已在正式台账恢复为“代次绑定”）、7 失败终态 通过（设计）维持、8 发起角色与冲突 通过（设计）维持、9 nonce 接线 通过（设计）维持、10 §8.1 前置门 通过（设计）维持、11 多传输并发 通过（设计）维持（实际双 stream 测试待实施）、12 互操作矩阵 通过（设计）维持。裁决 §六正式登记表：QFCORE-ADR-053 LIMITED REWORK / A-6 FREEZE APPROVED；FCN-052-01 CLOSED (REGISTRY CONTRACT) 附非阻塞编辑勘误；FCN-052-02 C.2 A-6 勘误 CLOSED (DESIGN CORRECTION)；FCN-052-02 模型测试合同 PASS (ISOLATED MODEL EVIDENCE)；A-5 2,000ms DEFERRED / NOT_FROZEN；A-6 3 次 FREEZE APPROVED / REGISTRY_SYNC_PENDING；A-1／A-2／A-3／A-4／A-7 FROZEN，维持 ADR-052；QFCORE-FCN-WIRE-DESIGN-v1.0.0 APPROVED (DESIGN BASELINE)；§6 APPROVED (WIRE DESIGN)，不改判；实际协商实现 NOT_IMPLEMENTED；真实跨端／生产未放行。仍 OPEN：FCN-B01-R1 生产已认证发现源 OPEN、FCN-B03-R1 生产 TLS 端点身份绑定 OPEN、DEP-FCN-047-04 跨端下载触发 OPEN，跨实现版本隔离验收 NOT_VERIFIED，真实 Windows 文件 I/O NOT_VERIFIED，真实文件传输端到端 NOT_PASSED，真实中继 BLOCKED，生产部署 NOT_APPROVED，main 未改动。裁决 §六下一轮范围仅保留一项：FCN-053-01——完成 A-5 的适用网络画像、2,000ms 与 4,000ms 的明确取舍，以及模型证据中两处不准确注释的勘误；待上述内容关闭，可单独申请 A-5 冻结，不需要重审 A-6、§6 线缆协议、基线 v1.0.0 或此前已经关闭的 FCN 项。本裁决不放行跨实现协商编码、真实文件 I/O、真实中继或生产部署；main／生产不变。上述状态已同步进 §14 表 D-05 行与 §14.2 表 (b) 行；ADR-052 及更早登记的历史记录原貌保留。
**QFCORE-ADR-054 批准后登记（2026-11-25，思考 2m 20s，APPROVED (A-5 FREEZE / DESIGN PARAMETERS COMPLETE)；裁决全文存档 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-054-ruling-20261124-full.md`，14,135 字节，SHA-256 `4cdba9de5605e542e853a00f037bcf9c2033fdec5d2602cb9f321dbcab07596b`；审查基线 `feat/s06-negotiation-fix11` HEAD `e5e606c362e749c029827b8e152a32a1c35c53d9`，Actions 45514296106 completed／success，head_sha 与 HEAD 一致；main `f429bf9` 未变）**：总裁决 APPROVED (A-5 FREEZE / DESIGN PARAMETERS COMPLETE)——A-5 协商等待／重传间隔 T=2,000ms 正式冻结，FCN-053-01 CLOSED (PARAMETER DECISION)；七项线缆编号与参数至此全部获得设计层冻结批准；§6 仍 APPROVED (WIRE DESIGN)，规范基线 QFCORE-FCN-WIRE-DESIGN-v1.0.0 维持 APPROVED (DESIGN BASELINE)，不改判；协商实现 NOT_IMPLEMENTED；生产部署 NOT_APPROVED。裁决 §一独立核验：四份上传原件字节数与 SHA-256 均与申报值逐字节一致；§6 标题以下至 §7 之前的技术正文两版均为 215,148 字节、SHA-256 完全一致（`d123a8f12b270668fa0c465da4dc3b7ea48dae1ad9c0bf2495e36dec90ef5b53`），§6 技术规则没有改变，仅执行了授权的标题编辑；Actions 45511949394（登记提交 288bd26）与 45514296106（本轮 HEAD e5e606c）均为 completed／success；源码统计 39 个 #[test]，与原 36 项增加 3 项一致；main 未变。裁决 §二 Q1 FCN-053-01 PASS / CLOSED (PARAMETER DECISION)：第一版以 Benign／Moderate 为设计支持画像（Benign：单向 20ms、抖动不超过 20ms、无丢包、无重排；Moderate：单向 150ms、附加抖动不超过 200ms、丢包 1%、重排 5%），Harsh（单向 1,200ms、附加抖动不超过 800ms、丢包 5%、最多连续丢失 2 次、重排 10%＋500ms）为不保证完成率的压力场景；独立复算与 C.4 完全一致——Harsh n=2,000：T=2,000ms 完成 1,778/2,000（88.90%，95% Wilson 区间 87.45%～90.20%），T=4,000ms 完成 1,994/2,000（99.70%，95% Wilson 区间 99.35%～99.86%）；Moderate T=2,000ms 2,000/2,000，95% Wilson 下界 99.81%，满足 ≥99% 建议目标；Benign 100/100，95% 置信下界约 96.3%，不要求为冻结再机械增加 2,000 次零丢包测试；严格配对比较通过（n=200：两种 T 都成功 185、仅 2,000ms 成功 0、仅 4,000ms 成功 15、两种 T 均失败 0；结论只适用于本次生成的 200 条共同扰动轨迹，不能扩展为数学证明）；正式冻结：T_proposal = T_select_wait = T_openconfirm_wait = 2,000ms，MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE = 3，同时保留：单阶段算术相应定型为 6,000ms，相关发起方极端反例为 11,999ms，不将 12,000ms 误称为所有端点的全球绝对超时；now >= deadline 必须拒绝迟到消息；主动和响应式重发共用三次预算；某子类型预算耗尽不等于交换立即终态，N-C9a／N-C9b 区分继续有效；租约、idle、代次和其他更早终止条件仍有优先权；A-5 = FREEZE APPROVED / REGISTRY_SYNC_PENDING / IMPLEMENTATION_NOT_VERIFIED。裁决 §二 Q2 两处测试注释勘误与配对修正均通过，FCN-053-01 / EVIDENCE_ERRATA = CLOSED。裁决 §二 Q2.3 四处小项：(a)“绝对终点时刻”接受保留历史原文（协商稿现行规范已用“绝对截止”）；(b) 文件头第 8 行“阶段十”为非阻塞勘误，本轮确属阶段十一，正式登记 ADR-054 时改为“阶段十一”；(c) §8 Q4“具体数值未冻结”历史引用可保留、现行说明须同步（ADR-051 时该句属实，ADR-054 登记后 A-5／A-6 均已冻结，不得继续作为当前状态）；(d) 测试中的 ADR-052 候选说明历史描述接受、现行注释须更新。裁决额外发现（须在 ADR-054 规范登记提交中同步修正）：附录 B 第 876 行首条仍写“A-5（2,000ms）／A-6（3 次）仍为候选、未冻结”，第 878 行历史禁令括号内仍把 A-6 记为候选——两者为当前状态索引、非不可修改的历史裁决引文，正确现行口径为 A-1／A-2／A-3／A-4／A-7 ADR-052 冻结、A-6 ADR-053 冻结、A-5 ADR-054 冻结、七项均完成设计层冻结、协商机制依然 NOT_IMPLEMENTED。裁决 §三 Q3.1 规范基线维持不变：QFCORE-FCN-WIRE-DESIGN-v1.0.0，设计批准来源 edbf695ec743afd805cf1c148c3a37d05f2c712d，登记锚点 c85b73fcecede1053e552f48f0cf9367ad8078aa，设计状态 APPROVED (WIRE DESIGN)，实现状态 NOT_IMPLEMENTED，发布状态 NOT_RELEASED。裁决 §四 §8 十二问逐项：1 kind 编号——已批准分配并冻结；2 字段与编码——通过（设计）；3 状态转移——通过（设计）；4 超时／重传——通过（设计），A-5／A-6 均获准冻结；5 防降级校验——条件通过，生产证据 OPEN；6 代次绑定——通过（设计）；7 失败终态——通过（设计）；8 发起角色与冲突——通过（设计）；9 nonce 接线——通过（设计）；10 §8.1 前置门——通过（设计）；11 多传输并发——通过（设计）；12 互操作矩阵——通过（设计）。第 5 问的条件不因参数冻结而自动关闭：没有实际 TLS 连接绑定、可信运行态发现和真实跨版本测试，就不能宣称已经证明生产抗降级。裁决 §三 Q3.3 仍 OPEN：FCN-B01-R1 生产已认证发现源 OPEN、FCN-B03-R1 生产端点身份绑定 OPEN、DEP-FCN-047-04 跨端下载触发 OPEN；会话级协商分发器 NOT_IMPLEMENTED；签名发行／撤销验证生产接线 NOT_IMPLEMENTED / NOT_VERIFIED；实际 Session 计时与并发预算 NOT_VERIFIED；真实文件传输端到端 NOT_PASSED；真实中继 BLOCKED；生产部署 NOT_APPROVED；main 未修改。裁决 §三 Q3.3 末句：本轮独立模型的 711 项全量测试成功，不能替代这些实施门禁。裁决 §五正式状态登记如下：

| 登记对象 | 最终裁决 |
|---|---|
| QFCORE-ADR-054 | APPROVED (A-5 FREEZE / DESIGN PARAMETERS COMPLETE) |
| FCN-053-01 | CLOSED (PARAMETER DECISION) |
| A-5 2,000ms | FREEZE APPROVED / REGISTRY_SYNC_PENDING |
| A-6 3 次 | FROZEN，维持 ADR-053 |
| A-1／A-2／A-3／A-4／A-7 | FROZEN，维持 ADR-052 |
| 注释勘误两项 | CLOSED |
| 严格配对模型证据 | ACCEPTED (ISOLATED MODEL ONLY) |
| FCN-052-01 编辑勘误 | 已完成主要勘误；本轮新增的当前状态同步要求须登记 |
| §6 线缆设计 | APPROVED (WIRE DESIGN)，不改判 |
| 规范基线 v1.0.0 | APPROVED (DESIGN BASELINE)，不改判 |
| 协商实现 | NOT_IMPLEMENTED |
| 生产 | NOT_APPROVED |

裁决 §六：七项线缆编号与参数至此全部获得设计层冻结批准；下一阶段应从反复的线缆设计冻结复核转入既定实施门禁（ADR-051 §六五步：1 线缆分配与基线登记、2 会话级协商实现、3 签名能力发现源、4 生产 TLS 端点身份绑定、5 跨实现与真实文件传输验收），须按现有项目门禁申请，本裁决不直接授权修改代码或部署生产；本轮不再生成新的协议设计整改编号。

本裁决不放行跨实现协商编码、真实文件 I/O、真实中继或生产部署；main／生产不变。上述状态已同步进 §14 表 D-05 行与 §14.2 表 (b) 行；ADR-053 及更早登记的历史记录原貌保留。

未宣称、仍未验收（不得读成本节已通过）：真实文件 I/O（落盘提交）仍为独立门禁（D-07），未验收；真实文件传输端到端安全验收仍 `NOT_PASSED`；D-03 仍 OPEN（本节不定值）；`frame_seq` 溢出边界只覆盖了 `build_file_frame` 的计数器推导逻辑（`next_file_frame_seq(Some(u64::MAX)) == None`），未以 2^64 个控制帧实测——公有 API 无法把计数器推到该值，见测试文件头注。

后续同步提示（已同步，本线，2026-11-24）：§14.3 中“仓库内目前没有文件帧发送方”一句与 §4.3 D-01 状态行中“发送方仍为传输适配器契约待落实”一句已按本线同步改写（发送方现为本适配器）；§14.3 的 41,023 表述核对无误——指定字段值下的实测样本值，生产检查仍以实际序列化 Control ≤65,536 为准，原句保留。

## 15. 验收追溯（对照任务书 §1）

| 验收项 | 本文件对应 | 实现线 |
|---|---|---|
| 双向文件哈希一致（传完两端 SHA-256 逐字节相等） | §3.2 整文件哈希；§3.3 提交前整体验收 | P0-2 双进程回环实测 |
| 中途断网可续传（不重传已确认块，最终哈希一致） | §8 断点续传（位图＋重新鉴别＋新代次） | P0-4 断网注入实测 |
| 非法路径／越权／过期授权必须拒绝（无文件副作用，记审计） | §9 路径契约；§6 能力校验；§7.4 错误映射；§11 审计 | P0-3 安全硬门实测 |

---

*本文件完稿于 Sprint 05 P0-1 线；ADR-027／ADR-028 已取回（D-06 已关闭）；D-01／D-02／D-04 与 D-07 的 TOCTOU 部分已由 QFCORE-ADR-030（2026-11-23）裁决，正式结论见 §2.2／§4.3／§7.1／§7.4／§8.2／§8.3／§9 与 §14；状态已改判 APPROVED (DESIGN)（QFCORE-ADR-034，2026-11-23；FT-033-01～07 全部 CLOSED）。*

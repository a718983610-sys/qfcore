# 会话级协商分发器设计稿 v1（APPROVED (DESIGN)）

- **状态：APPROVED (DESIGN)（已批准的实施设计合同）**——按 QFCORE-IMP-GATE-001-R2 裁决（2026-11-25，思考 2m 5s）批准；批准对象为本稿，审核提交 `c7950673d08a52ba2ee9dd407fa42a470e82e5b0`，Git blob `ab09ee0301d9d3d9ae3523d78e702aae3e13d4fe`；批准范围为 Session 级分发器的路由、四消息状态机接线规则、十步检查顺序、错误及副作用合同、并发同步策略、文件业务 OPEN 前置门与隔离测试设计；不批准任何新线缆规则、不修改 §6 技术正文、不改变七项冻结编号与参数。批准的是实施设计合同，不是代码实施、生产部署或真实中继放行；分发器代码实施须另行申请 QFCORE-IMP-CODE-GATE-001 独立代码实施门禁，获批前不得写生产 Rust 代码。
- **修订 fix2（2026-11-25，IMP-R1-01～03 限定文字整改）**：按 QFCORE-IMP-GATE-001-R1 裁决（2026-11-24）§六限定的三处修正本稿文字（§5 第 90 行并发 Select 示例与会话前置条件线性化、§4.1 第 68～70 行代次错误码拆分与准入防竞态、§12.1 并发与 OPEN 测试预期），已由 QFCORE-IMP-GATE-001-R2 裁决（2026-11-25）确认 IMP-R1-01～03 全部 CLOSED (DESIGN CONTRACT)，本稿已转为 APPROVED (DESIGN)；本次修订只改本稿文字，不改 §6 技术正文、不改协商稿正文、不改任何代码。
- **修订 fix1（2026-11-25，IMP-001-01～03 整改）**：按 QFCORE-IMP-GATE-001 裁决（2026-11-24）三项阻塞整改本稿文字，已由 QFCORE-IMP-GATE-001-R2 裁决（2026-11-25）确认 IMP-001-01～03 全部 CLOSED (DESIGN)，本稿已转为 APPROVED (DESIGN)；本次修订只改本稿文字，不改 §6 技术正文、不改协商稿正文、不改任何代码。
- **依据**：`docs/FILE-CHANNEL-NEGOTIATION-v1.md` §6.2.11（会话级协商分发器，FCN-050-02 修订）与 §6.2.12（nonce 提交顺序与 idle 副作用）为唯一权威来源；本稿是其实施侧展开，不改判 §6、不新增线缆规则。§6 与本稿冲突时以 §6 为准。
- **基线**：原始派生基线为分支 `feat/s06-imp-dispatcher-design`，父提交 `c7eaab44`（feat/s06-negotiation-fix14 HEAD）；当前获批 HEAD 为分支 `feat/s06-imp-dispatcher-fix2`，提交 `c7950673d08a52ba2ee9dd407fa42a470e82e5b0`（Git blob `ab09ee0301d9d3d9ae3523d78e702aae3e13d4fe`），本次批准对象即该 HEAD，不得误把 `c7eaab44` 当成批准对象；§6 技术正文 215,148 字节、SHA-256 `d123a8f12b270668fa0c465da4dc3b7ea48dae1ad9c0bf2495e36dec90ef5b53`；main `f429bf9` 未变。
- **已冻结参数（本稿直接引用，不复核）**：A-1 kind `0x09`、A-2 OpenConfirm 子类型 `0x04`、A-3 protocol_id `0x0001`、A-4 能力证明有效期上限 300 秒、A-5 T = 2,000 ms（`T_proposal = T_select_wait = T_openconfirm_wait = 2,000 ms`）、A-6 `MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE = 3`、A-7 协商 body 上限 256 字节。七项均已完成设计层冻结（A-1／A-2／A-3／A-4／A-7 ADR-052；A-6 ADR-053；A-5 ADR-054）。规范基线 QFCORE-FCN-WIRE-DESIGN-v1.0.0（APPROVED (DESIGN BASELINE)，登记锚点 `c85b73f`）。

## 1. 问题重述（ADR-047 确立的核心问题）

`file_adapter.rs` 对每个 kind 有固定的方向／权限检查：`FileMessageKind::required_action()`（第 242 行）把每个 kind 固定映射为 `FileRead` 或 `FileWrite`；`is_receiver_kind()`（第 255 行）把每个 kind 固定为接收端 kind 或发送端 kind；Step 7（第 701–709 行）的方向检查只依赖 kind，不读 body、不读子类型。`from_byte()`（第 225 行）只映射 `0x01`–`0x08`，`0x09` 现无映射。

单 kind `0x09` 须按子类型承载四种交替方向消息：Proposal（controller → device）与 Select（device → controller）方向相反，Ack（controller → device）与 OpenConfirm（device → controller）方向相反。给 `0x09` 指定任一固定的 `required_action()`／`is_receiver_kind()`，都会使其中两个子类型在本端被 Step 7 拒绝。

且协商状态属于 Session／generation，而现有 `FileAdapter` 属于具体 `transfer_id`（`new_receiver` 第 443 行／`new_sender` 第 457 行均以 `transfer_id` 构造）——协商必须发生在创建或正式使用文件传输业务通道之前，不能要求已经存在某个传输适配器才能协商。因此**协商帧不得进入 `FileAdapter::receive_wire_frame` 的文件 kind 路径**；§6.2.2 上一稿“接收入口在既有帧层与 nonce 检查之后”沿用文件路径顺序的写法已废止。

（代码行号核查基线：分支 `feat/s06-negotiation-fix5`，HEAD `5e50c05`，与 §6.2.11 核查表一致；本稿未复测更新行号，实施时须以当时工作树为准。）

## 2. 落点与所有权

- 分发器归 `Session` 所有，不归任何 `FileAdapter` 所有。候选名 `Session::receive_negotiation_frame`，实施时可改名但须保持同一合同。
- 协商状态归 `Session` 所有，按 `(session_id, generation)` 键记录，与任何 `transfer_id` 无关；同一会话同一代次恰一份协商状态记录，含当前状态（按本端角色）、进行中的 `negotiation_request_id`、已选用版本、transcript、每子类型发送计数器（见 §6.2.6）、各子类型首次接受的规范化 body（供 E-DUP 比较）。
- 重鉴权进入新代次时，旧代次的协商状态记录整体撤销（状态机回未协商，见 §6.2.4），不得跨代次复用；同一会话内不存在两个代次的并行协商记录。文件消息的准入检查（§6.2.4 末段）读的就是这份会话级记录，不是某个传输适配器的字段。

## 3. 路由表：kind 分流与四子类型方向判定

### 3.1 kind 分流（Step 6，§6.2.10 第 3 项）

分流点在 kind 识别处，沿用 `receive_wire_frame` 已实测的帧层顺序（Step 1–4 可信帧解析、Step 5 会话归属）：

| kind 字节 | 去向 |
|---|---|
| 协商 kind（候选 `0x09`，已冻结） | 进入会话级协商分发器，不进入文件 kind 的 Step 7 固定方向检查 |
| `0x01`–`0x08` | 进入既有 `FileAdapter` 文件路径，Step 7 固定方向检查不变 |
| 其余未分配 kind（如旧端收到 `0x09`） | `MALFORMED_FRAME`＋关闭，与旧端行为一致 |

帧 nonce 长度 ≠16 或 kind 字节缺失 → `MALFORMED_FRAME`＋关闭。

### 3.2 四子类型路由表（E-ROLE，§6.2.10 第 4 项）

| 子类型 | 发送方 | 接收方 | 接收方权限门（候选） |
|---|---|---|---|
| Proposal `0x01` | controller | device | 会话已获 FileRead 或 FileWrite 任一授权（§2 第 2 步）；本端角色须为 device |
| Select `0x02` | device | controller | 会话已获 FileRead 或 FileWrite 任一授权；本端角色须为 controller |
| Ack `0x03` | controller | device | 会话已获 FileRead 或 FileWrite 任一授权；本端角色须为 device |
| OpenConfirm `0x04` | device | controller | 会话已获 FileRead 或 FileWrite 任一授权；本端角色须为 controller |

方向错的判定只依赖子类型，不依赖 kind——文件 kind 的 `is_receiver_kind()` 固定检查不得套用于协商帧。子类型字节缺失／未分配（非 `0x01`～`0x04` 候选值）→ `POLICY_DENIED`，状态不变，不消耗 nonce；子类型与本端角色不符（例如 controller 收到 Proposal／Ack，device 收到 Select／OpenConfirm）→ `POLICY_DENIED`，状态不变，不消耗 nonce。

**不得把 FileRead 误当 FileWrite，也不得要求只有下载权限的会话同时持有上传权限**：协商层的授权门只问“本次会话是否已获文件授权”（FileRead 或 FileWrite 任一），因为协商本身不读写文件——它只决定“是否允许使用 body v2 开启文件通道”；文件方向的权限（上传要求接收端 FileWrite、下载要求执行端 FileRead，见 §6.2.13 与 FILE-TRANSFER-v1.md §6）仍由既有文件适配器在每条文件消息上按 kind 检查，不得提前到协商层、不得把协商授权读成文件读写授权。会话同时持有两项能力时协商同样放行（不误判、不附加条件）。

### 3.3 长度规则（FCN-048-02 修订）

全部四种协商消息的长度规则一律先说明是对 body 还是对 parameters：body 长度指剥离 kind 字节后的协商 body；parameters 长度 ＝ body 长度 ＋ 1（kind:u8）。Ack 与 OpenConfirm 均为定长消息：body 恰为 77 字节（公共头 43 字节 ＋ `selected_version` 2 字节 ＋ `transcript_hash` 32 字节）、parameters 恰为 78 字节；实现不得对 `parameters.len()` 用 77 检查。Proposal／Select 为变长消息（版本列表 `count 1..=8`），其合法长度按 §6.2.2 字段表逐项核算。全部四种消息的 body 上限为 256 字节（A-7，已冻结）；长度检查同样先剥离 kind 字节再按 body 计，不得把 kind 字节计入 body 长度比较。

## 4. 与 file_adapter.rs 的边界划分

- **分发器先行分流**：kind 识别在 Step 6 完成分流；协商帧（`0x09`）自此不再进入 `FileAdapter::receive_wire_frame` 的文件 kind 路径（Step 7 固定方向检查、Step 9 transfer 绑定、Step 10 choke 点、Step 11 按 kind 分发均不适用）。
- **适配器只做 kind 内校验**：`0x01`–`0x08` 文件 kind 的既有路径一字不改——Step 7 方向检查（kind 与本端收发方向不符 → `POLICY_DENIED`，不关闭，不消耗 nonce）、Step 8 帧层检查、Step 10 `session.accept_file_message` choke 点、Step 11 按 kind 分发均维持现状；`required_action()`／`is_receiver_kind()` 的固定映射不改；`from_byte()` 不为 `0x09` 增加文件 kind 映射（`0x09` 不属于文件 kind）。
- **共享入口的复用与禁区**：分发器第 1–2 步沿用 `receive_wire_frame` 同款可信帧解析与会话归属检查（LP4／信封／Control 解码、`input_type == FILE_OPERATION`、`input_seq == 0`、信封与内层代次一致；`session_id` 逐字节一致），但不得复用其 Step 7 之后的文件 kind 顺序。`Session::accept_file_frame`／`accept_file_message` 的既有实现不改；分发器在第 5 步调用 `accept_file_frame` 的预检链时，授权检查须由 §6 的会话级 OR 授权预检入口显式执行（见 §7），不得读成“调用 `accept_file_frame(None)` 即自动完成”。
- **文件业务的开放门不变**：文件消息的准入检查读会话级协商状态记录（§2）；未开放时文件业务消息不得进入传输路径。下载触发的交付机制仍为独立实施依赖 DEP-FCN-047-04，不在本稿内解决。

### 4.1 文件业务 OPEN 前置门的会话级入口接线位置（IMP-001-03，QFCORE-IMP-GATE-001 限定整改）

可信文件 Control 帧的会话级路由入口（候选名 `Session::route_file_control_frame`，实施时可改名但须保持同一合同）是文件业务 OPEN 前置门的唯一执行位置，接线顺序如下：

1. 入口位于第 1–2 步（可信帧解析与会话归属）之后、kind 分流（第 3 步，§3.1）处：可信文件 Control 帧先进入本会话级路由入口，再按 kind 分流——kind `0x09` 进入独立协商分发器；kind `0x01`–`0x08` 先执行 OPEN 前置门检查，再进入既有 `FileAdapter`。
2. OPEN 前置门检查内容：读 §2 的会话级协商状态记录，分两步判定，不得把两类不匹配混为同一错误码——(a) 报文属于当前代次、但文件通道尚未 OPEN → 拒绝并不进入传输路径（`POLICY_DENIED`，状态不变，不消耗 nonce，不产生任何文件副作用）；(b) 报文 `generation` 与当前 Session `generation` 不符 → `SESSION_EXPIRED`（沿用 §6.1／§6.2.7 第 3 点的既有代次映射，状态不变，不消耗 nonce）；(c) 重鉴权后新代次尚未完成协商、收到该新代次文件消息 → `POLICY_DENIED`（前提是消息代次正确）；(d) 会话已 Closed → 沿用已有 `SESSION_EXPIRED` 及会话关闭规则。
3. 该检查发生在既有 `accept_file_message()` 消耗 nonce 和任何文件副作用之前——即在 `FileAdapter::receive_wire_frame` 的 Step 10 choke 点之前；未通过 OPEN 门的消息永远到不了 choke 点。
4. 该检查与重鉴权／关闭的状态变化共享同一同步边界（§5 同步边界，同一会话锁内执行）：重鉴权进入新代次或会话关闭使 OPEN 状态失效时，并发到达的文件业务帧不得在旧 OPEN 判定下进入传输路径；检查与状态变化之间不得有 await／让出／跨线程交错。OPEN／`generation` 校验必须和实际文件消息准入构成同一受保护的判定：OPEN 检查、现有会话 choke 点（`Session::accept_file_message`）和准入决定放在同一同步边界；后续文件处理会跨越该边界时，须持有会话状态快照或在准入时重新验证 OPEN／`generation`，不得凭跨越边界前的旧 OPEN 判定放行。
5. 本项只写清设计落点，不改代码：不更改 `FileMessageKind::required_action()` 或 `is_receiver_kind()`，不给 `0x09` 增加文件 kind 映射（`from_byte()` 仍只映射 `0x01`–`0x08`），不改 `Session::accept_file_frame`／`accept_file_message` 的既有实现；未来实际接线代码的修改须在单独的代码实施门禁中申请。
6. 入口唯一性：所有生产文件帧入口都必须经过本会话级路由器，不得绕过本 OPEN 门直接进入 `FileAdapter`。现有 `FileAdapter::receive_wire_frame()` 若仍可被直接调用，代码实施门禁（QFCORE-IMP-CODE-GATE-001）必须提供全部调用点审计和不可绕过证明；否则“唯一 OPEN 门”只在设计图里成立，不作实施合同。

## 5. 唯一接收调用链（十步，不得调换顺序）

以下为 §6.2.11 唯一接收调用链的实施侧复述，权威定义见 §6.2.11／§6.2.10／§6.2.12：

1. **可信帧解析**（Step 1–4）：沿用 `receive_wire_frame` 同款解码与检查；须区分两种失败（IMP-001-01，见 §6.3）：(a) 解码成功，但不是文件业务 Control，或 `input_type != FILE_OPERATION` → 本地 `NotAFileFrame`，不关闭 Session、不消耗 nonce、不改协商状态（本地路由错误，不是线上 `MALFORMED_FRAME`）；(b) LP4／Envelope／Control 真正畸形、`input_seq != 0` 或内外 generation 不一致 → `MALFORMED_FRAME`，关闭 Session。两类不得混同；
2. **会话归属**（Step 5）：`session_id` 逐字节一致；不足 16 字节按帧层关闭，其余不匹配按 E-GEN-ID 处置；
3. **kind 识别**（Step 6）：见 §3.1 分流表；
4. **协商子类型与角色检查**（E-ROLE）：见 §3.2；
5. **会话级授权与 Step 8 预检链**（E-PRE）：状态 → 租约 → 会话级授权（见 §7）→ 长度 → 控制载荷；idle 到期不在本项，由第 6 步的 guard 判定；Step 9 的 transfer 绑定仅适用于三类 v2 文件消息，协商消息不适用；
6. **代次、guard 与已见 nonce 只读预检**（E-GEN-GEN）：`generation` 与当前代次一致、idle 未到期；不符按 `SESSION_EXPIRED` 处置；已见 nonce 只读预检（FCN-050-02）：在不登记新 nonce 的前提下查询本帧 nonce 是否已见——已见 → 立即执行既有重放拒绝与 `note_replay`／U-06 处置，不进入第 7、8 步；未见（新 nonce）→ 继续第 7、8 步；早期检查不提前消耗新 nonce，但检测到旧 nonce 后，既有 U-06 计数乃至会话关闭属于允许的安全副作用，不属于普通 E-ACK 的状态保持保证；
7. **无副作用的形状、绑定与 transcript 规范化检查**（E-SHAPE）：长度、count、升序、无重复、已定义版本值、body 上限、Ack 与 OpenConfirm 的 parameters 均为 78 字节、transcript 规范化输入；本步不产生业务状态副作用；
8. **无副作用的交换归属、语义与状态预检并判定三类结果**（E-DUP 幂等比较、语义检查 E-SELECT／E-ACK／E-OPENCONFIRM、合法明确拒绝 E-NOCOMMON、默认状态拒绝）：本步在 nonce 提交之前完成；判定结果只有三类，见 §8；
9. **最终 nonce 提交（仅 ACCEPT）**：重复检查与登记在同一个同步边界内；只有第 8 步判定为 ACCEPT 的消息才调用提交入口；REJECT_KEEP 与 REJECT_TERMINAL 不调用本入口；第 6 步的只读预检不替代第 9 步的最终提交检查——第 9 步仍在同一同步边界内重新检查新鲜度并执行最终登记；
10. **协商状态处理**（ACCEPT：执行已通过预检的合法新消息或合法语义重发的状态转移；REJECT_TERMINAL：在同一同步边界内执行权威表要求的已拒绝转移，不登记新 nonce、不刷新 idle；REJECT_KEEP：无状态动作，保持当前状态；均按 §6.2.4／§6.2.10）。

**同步边界**：协商状态验证、nonce 重放检查、nonce 登记及相应状态更新，须在同一个同步边界内完成——状态验证 → 重放检查 → 登记 → 状态更新，四步之间不得有 await／让出／跨线程交错，不得被另一条 QUIC stream 的处理插入；并发到达的两帧不得各自通过重复检查后重复登记同一 nonce；并发到达的同一交换同一子类型的两条合法重复消息，须经会话接收路径串行化（见 §6.2.6 N-C7）。本端等待时限与已拒绝状态的复核也在同一同步边界内：执行第 9–10 步之前，须在该边界内复核本次交换尚未超过等待时限、且未进入已拒绝——已经超时的交换不得被并发到达的合法消息复活，已拒绝的交换不得被并发消息改变状态；复核失败时按 E-TIMEOUT／已拒绝行处置，不登记新 nonce、不刷新 idle。

**同步边界实现策略（IMP-001-02，QFCORE-IMP-GATE-001 限定整改；选定策略 A）**：本稿选定策略 A——**同一会话锁内完成所有依赖可变协商状态的第 8～10 步判定与提交**。第 8 步产生的 ACCEPT 只是暂定判定，只有在同一会话锁内随即完成第 9 步最终 nonce 提交与第 10 步状态转移后才生效；第 8 步的暂定结果不得在锁外被另一帧复用、不得跨锁提交。策略 B（第 8 步产生带状态修订号的暂定结果、第 9 步验证修订号）本次不采用，不作为并列合法选择。十步逻辑顺序不变。第 9 步的“重新检查新鲜度”就是在该同一会话锁内对以下全部依赖状态的重新执行语义判定，不是只复核 nonce：当前状态、交换 ID（`negotiation_request_id`）、已接受的规范化 body、选定版本、剩余发送预算、代次及绝对截止（`now >= deadline` 拒绝迟到消息）。除上述七项协商字段外，锁内提交前还须复核必要的会话状态与时间条件仍有效——InputReady、租约未到期、idle 未到期、真实授权有效且未被撤销——并对“仍有效”这一事实负责，不能只复核协商的七个字段；任一会话前置条件在锁内复核时已失效 → 同样丢弃暂定 ACCEPT，按 E-PRE／E-GEN-GEN 行处置，不登记新 nonce。其中任一项在锁内复核时与第 8 步暂定判定所依据的状态不一致 → 丢弃暂定 ACCEPT，重新执行依赖状态的语义判定（按重新判定后的三类结果处置；不得沿用过时的 ACCEPT 提交）。授权失效或重鉴权同样在该同一会话锁内生效：授权失效、重鉴权进入新代次、会话关闭均须先于第 9–10 步的提交被该锁内的复核观察到，不得在验证与提交之间被绕过。提交线性化边界按先后顺序解释，不得在同一同步边界内交错两个操作，也不得使用过期的锁外授权快照：(a) 失效／重鉴权／关闭事件已在会话状态中生效、再尝试提交 → 本次提交必须失败（按 E-PRE／E-GEN-GEN 行处置，不登记新 nonce）；(b) 协商提交已在同一会话锁内原子完成、随后才处理失效事件 → 后者撤销后续准入，不得把之前已完成的提交伪称为未发生。并发示例（IMP-R1-01，修正 fix1 的错误示例）：两个不同 QUIC stream 几乎同时递交同一交换的 Select，第一条合法 Select 在会话锁内完成第 8～10 步、状态转为 `OPEN_PENDING_PEER` 后，第二条 Select 进入同一锁时，须根据更新后的 `OPEN_PENDING_PEER` 状态重新执行 E-DUP、语义与预算检查——若它是新帧 nonce、同一交换 ID 且规范化内容一致的合法重复 Select，则按 §6.2.4 在剩余预算内重发相同 Ack、保持 `OPEN_PENDING_PEER`（走 ACCEPT 路径，登记其新帧 nonce）；若交换 ID 不同、内容改变、nonce 重放或等待已截止，则分别按权威错误优先级处理（E-DUP 归属／内容改变拒绝、U-06 重放优先、E-TIMEOUT 迟到拒绝），不登记新 nonce。不得沿用旧状态下的暂定 ACCEPT，也不得把合法重复 Select 一概视为默认拒绝。

## 6. 错误映射（以 §6.2.10 统一表为准）

### 6.1 E-GEN 拆分（ADR-045）

E-GEN 错误映射须拆开，不得把两类不匹配混为同一错误：

| 不匹配项 | 错误码 | 下一状态 | 依据 |
|---|---|---|---|
| `session_id` 不匹配 | `POLICY_DENIED` | 不变，不关闭会话，不消耗 nonce | 与已批准文件接收路径一致：`file_adapter.rs` Step 5 会话 ID 不匹配即 `POLICY_DENIED`；不是 `SESSION_EXPIRED` |
| `generation` 不匹配（接收时） | `SESSION_EXPIRED` | 不变 | 代次语义沿用既有过期／代次映射：`Session::accept_file_message` 代次不符即 `GenerationMismatch` → `SESSION_EXPIRED`（`lib.rs` 定义与映射；`file_adapter.rs` 第 755 行 choke 点调用） |
| `generation` 不匹配（开放时复核失败） | `SESSION_EXPIRED` | 发起端已提议 → 已拒绝；响应端已选择 → 已选择（`T_select_wait` 耗尽 → 已拒绝） | §6.2.7 第 2 点；开放复核失败即不开放 |

### 6.2 错误优先级（唯一可执行的错误判定链）

一条消息可能同时触发多个错误类别时，按以下顺序判定，取第一个匹配的类别，审计记该类别，不得同时记两个类别、不得由实现自选（§6.2.10）：

1. E-FRAME（帧层解码）→ `MALFORMED_FRAME`＋关闭；**仅限真正畸形帧**（LP4／Envelope／Control 真正畸形、`input_seq != 0` 或内外 generation 不一致，见 §6.3）。解码成功但不是文件业务 Control、或 `input_type != FILE_OPERATION` 的非文件帧不属于本项，走本地 `NotAFileFrame`（不关闭、不消耗 nonce、不改协商状态），不得按本项关闭 Session；
2. E-GEN-ID（会话绑定）→ 见 §6.1；
3. E-FRAME-kind（kind 解析与分流）→ 见 §3.1；
4. E-ROLE（子类型与角色）→ `POLICY_DENIED`，状态不变，不消耗 nonce；
5. E-PRE（Step 8 预检链：会话已关闭 → `SESSION_EXPIRED`；租约到期 → `LeaseExpired`，会话关闭；会话级授权缺失 → `POLICY_DENIED`，不关闭；帧长度／控制载荷超限 → `FRAME_TOO_LARGE`／`MALFORMED_FRAME`，会话关闭）；
6. E-GEN-GEN（代次与 guard＋已见 nonce 只读预检；重放首选类别为 U-06，见 §9）；
7. E-SHAPE（形状与规范化）→ `POLICY_DENIED`，状态不变，不消耗 nonce（与文件 body 解码失败 `MALFORMED_FRAME`＋关闭不同）；
8. E-DUP（交换归属，幂等比较键为 `(session_id, generation, negotiation_request_id, subtype)`；同一子类型的重复实例才互相比较规范化内容，不同子类型共享同一 `negotiation_request_id` 不得互相比较后判作内容篡改；合法重传允许外层帧 nonce 不同）；
9. E-SELECT／E-ACK／E-OPENCONFIRM／E-NOCOMMON（语义错误与合法明确拒绝；合法明确拒绝走 ACCEPT 路径，不是语义错误）；
10. 默认状态拒绝（§6.2.4 分表未列的组合一律 `POLICY_DENIED`，下一状态“不变”，记审计；权威表明确要求进入已拒绝的组合不属于默认拒绝，见 E-SELECT 行）。

### 6.3 非文件帧与真正畸形帧的区分（IMP-001-01，QFCORE-IMP-GATE-001 限定整改）

§5 第 1 步与本节原先“E-FRAME → `MALFORMED_FRAME`＋关闭”的概括不够准确，按现有 `FileAdapter::receive_wire_frame()` 的真实行为与权威 §6.2.10 第 1 项，须区分为以下两类，不得混同：

| 情形 | 判定 | 错误／结果 | Session | nonce | 协商状态 |
|---|---|---|---|---|---|
| LP4／Envelope／Control 真正畸形、`input_seq != 0` 或内外 generation 不一致 | 真正畸形帧 | `MALFORMED_FRAME`（E-FRAME，优先级第 1 项） | 关闭 | 按既有帧层规则 | 按既有规则 |
| 解码成功，但不是文件业务 Control，或 `input_type != FILE_OPERATION` | 非文件帧误送协商入口 | 本地 `NotAFileFrame`（本地路由错误，不是线上 wire error） | 不关闭 | 不消耗 | 不改 |

约束：非文件消息误送协商入口是本地路由错误，而非对端协议攻击，不得误判为对端协议攻击并错误关闭 Session；不新增 wire error 编号；不修改现有 `NotAFileFrame` 语义；`NotAFileFrame` 不进入 §6.2 错误优先级链作为线上错误类别记审计——审计记本地路由事件（类别 `NotAFileFrame`），不得同时记 `MALFORMED_FRAME`。本区分同样适用于 §4.1 会话级路由入口收到非文件帧的情形：路由入口的帧层解析失败仍按上表两类处置，解析成功后才按 kind 分流。

## 7. 会话级 OR 授权预检入口（FCN-048-02）

**代码事实（须正面写明）**：`Session::accept_file_frame(required=None)` 不执行 FileRead／FileWrite 授权检查；现有 `accept_frame_prechecks()` 的授权检查仅在 required 为 `Some(action)` 时执行。因此，分发器调用链第 5 步所写的“状态 → 租约 → 会话级授权 → 长度 → 控制载荷”，不能仅靠直接调用 `accept_file_frame(None, ...)` 自动实现——会话级授权须由以下独立入口显式执行，`accept_file_frame(None)` 的调用本身不提供该检查。

**入口合同（候选名 `Session::precheck_negotiation_authorization`，实施时可改名但须保持同一合同）**：输入为 (1) 真实授权快照——本次会话当前有效的授权记录原文（签发方、授权范围 FileRead／FileWrite、会话绑定、代次绑定、有效期），不是缓存的两个布尔标志；入口须实际核验该快照（签发真实性、未过期、绑定本次 `session_id` 与 `generation`），仅检查“缓存里 FileRead／FileWrite 两个布尔标志是否为真”不算完成预检；(2) `session_id`（须与当前会话逐字节一致）；(3) `generation`（须与当前代次一致）；(4) InputReady 要求——会话须处于 InputReady（见 §2 第 2 步），未就绪 → 预检拒绝。输出为二值：`Allowed`（快照核验通过且 FileRead 或 FileWrite 任一授权有效）或 `Denied(reason)`（任一核验失败，原因记审计；不得以“无授权快照”静默放行）。

**授权依赖边界（QFCORE-IMP-GATE-001 裁决 §三末段补记）**：`AuthorizationSnapshot` 的 `synthetic()` 构造入口只作隔离测试标注，本身不进行密码学签名验证，不得作为正式接线的授权证据。正式接线须要求可信验证结果及其来源（签发方真实性、未过期、绑定本次 `session_id` 与 `generation`，见本节入口合同）；没有有效的真实授权证据时必须拒绝，不得静默放行；不得用两个布尔能力标志（FileRead／FileWrite 是否为真）冒充已验证授权；不得把本门禁第 2 步（会话级协商分发器设计稿）中使用的模拟授权成功，登记为 FCN-B01-R1（生产已认证发现源）的通过证据——FCN-B01-R1 继续 OPEN，生产发现源的真实接线与验收须另行申请（见 §12.3）。隔离测试可使用清楚标注的 `synthetic` 凭据，但测试结论须注明“隔离模型证据，不代表生产授权接线通过”。

**与 Step 8 的顺序协调**：本入口在 E-PRE 子顺序的“会话级授权”位置执行，即状态检查 → 租约检查 → 本入口 → 长度检查 → 控制载荷检查（见 §6.2.10 第 5 项）；任一子项失败即按 E-PRE 行处置，不得跳过本入口直接进入代次与 guard 检查。文件业务的方向权限（上传要求接收端 FileWrite、下载要求执行端 FileRead，见 §6.2.13）仍由既有文件适配器在每条文件消息上按 kind 检查，不得提前到本入口、不得把本入口的 OR 结果读成文件读写授权。

## 8. 三类预检结果与 nonce 提交（§6.2.12）

### 8.1 三类结果（唯一）

第 8 步的判定结果只有以下三类，同一输入只产生一类结果，不得由实现自选、不得留第四种：

| 预检结果 | 适用输入 | nonce／idle 副作用（唯一） | 协商状态动作 |
|---|---|---|---|
| ACCEPT | 合法新消息或合法重发，含合法明确拒绝 Select（`selected_version = 0` 且 `2 ∉ proposal_versions ∩ responder_versions`，拒绝 transcript 通过） | 先做 nonce 重复检查，再按既定合法消息规则登记 nonce；是否刷新 idle 按同一规则 | 在同一同步边界内原子执行对应转移（合法 Select → 发 Ack 并转 `OPEN_PENDING_PEER`；合法明确拒绝 Select → 已拒绝；合法 Ack → 已开放并发送 OpenConfirm；合法 OpenConfirm → 已开放；合法重复消息 → 有界幂等处理，状态不变） |
| REJECT_KEEP | 非法消息，且权威表要求状态不变（非法 Ack、非法 OpenConfirm、非法 Proposal、新 `request_id` 的非法 Proposal、内容改变的同 `request_id` 消息、默认拒绝组合） | 不登记新 nonce，不刷新 idle；已存在的 nonce 重放仍按既有 U-06 边界处理 | 保持当前状态，无状态动作；不产生重发、不触发对方消息、不重置等待时限、不增加重发预算 |
| REJECT_TERMINAL | 非法消息，且权威表要求已拒绝（发起端已提议态收到非法 Select，含伪造的明确拒绝；其余权威表行标明“已拒绝”的非法消息） | 不登记新 nonce，不刷新 idle；已存在的 nonce 重放仍按既有 U-06 边界处理 | 在同一同步边界内执行已拒绝转移（已提议 → 已拒绝），记审计；不发送 Ack，不产生重发 |

哪一类非法消息走 REJECT_KEEP、哪一类走 REJECT_TERMINAL，一律以 §6.2.10 统一表各行的“下一状态”为准——下一状态为“不变”的行走 REJECT_KEEP，下一状态为“已拒绝”的行走 REJECT_TERMINAL；§6.2.4 分表是同一规则的分端展开。

### 8.2 nonce 提交前无副作用验证（ADR-048）

语义准入须在 nonce 提交前完成无副作用验证（ADR-048 核心要求）：在实际登记 nonce、刷新 idle 之前，完成不产生业务状态副作用的全部预检；只有被本次交换接受的合法新消息或合法语义重发才调用最终的 nonce 提交入口。具体顺序即 §5 的第 1–8 步全部通过并判定为 ACCEPT 后，才执行第 9 步最终 nonce 提交（重复检查＋登记），再执行第 10 步协商状态处理。

归属、授权、形状、当前状态及协商语义拒绝均在提交前完成——E-SHAPE 拒绝、E-ROLE 拒绝、E-PRE 拒绝、E-GEN-GEN 拒绝、E-DUP 拒绝、语义拒绝（E-SELECT／E-ACK／E-OPENCONFIRM）与默认状态拒绝的协商消息，一律不消耗 nonce、不刷新 idle；§6.2.7 第 1 点与 §8 Q9 的“拒绝发生在 nonce 提交之前”仅在该新顺序下成立。

**先登记再解析的写法不批准**：沿用旧文件路径的 Step 10 → Step 11 顺序（先登记 nonce 再解析 body）不批准作为当前线缆设计的备选路径，不得成为与首选路径（先完整校验、后原子提交）并列的合法实现选择。该写法只作为研究备注保留，记录被否决的理由（无效协商流量可无界消耗 nonce 状态、无限推迟 idle 超时）；任何实现不得选用它，不得宣称其拒绝“不消耗 nonce”。

## 9. 重放优先级与新旧 nonce 区分

- **原始旧帧 nonce 重放仍触发既有共享重放检测（FCN-050-02）**：逐字节重放的旧帧（旧 `Envelope.request_id`，N-C2a）在第 6 步只读预检即被拒绝，记 `note_replay`／U-06，不得被解释为合法语义重发；第 9 步的最终提交检查仍保留重复检查，作为同一同步边界内的二次确认。
- **唯一优先级（FCN-050-02）**：报文同时为 nonce 重放与 E-ACK／E-OPENCONFIRM 语义错误时，首选错误类别为重放（U-06），安全副作用按既有 U-06 规则执行，不另行按 REJECT_KEEP 的状态保持保证处理；审计只记重放类别，不得同时记两个类别、不得由实现自选。
- **合法语义重发（N-C2b）**：同一协商内容、新帧 nonce 的合法重传须通过重复检查——旧帧 nonce 的逐字节重放（N-C2a）仍由本检查拒绝，不得进入协商状态处理。
- **组合测试（§6.2.12 验收第 iv 项）**：device 已选择态收到复用已见帧 nonce 且 transcript 错误的 Ack → 第 6 步只读预检即触发 U-06（记 `note_replay`），不进入第 7、8 步，不得因第 8 步 REJECT_KEEP 而绕过重放处置；对照：新 nonce 的同内容非法 Ack 仍走第 8 步 REJECT_KEEP（不登记新 nonce、不刷新 idle、保持已选择）。

## 10. 与 §6 状态机／超时／重传预算的衔接

- **超时（A-5，已冻结）**：`T_proposal = T_select_wait = T_openconfirm_wait = 2,000 ms`；单阶段候选算术相应定型为 6,000 ms；相关发起方极端反例为 11,999 ms，不将 12,000 ms 误称为所有端点的全球绝对超时。`now >= deadline` 必须拒绝迟到消息。租约、idle、代次和其他更早终止条件仍有优先权。
- **重传预算（A-6，已冻结）**：`MAX_SENDS_PER_SUBTYPE_PER_EXCHANGE = 3`（1 次初发＋最多 2 次重发），主动与响应式重发共用预算；某子类型预算耗尽不等于交换立即终态，N-C9a／N-C9b 区分继续有效。
- **重发语义**：合法重复消息走有界幂等处理（原样重发对方消息，计入 §6.2.6 上限；合法重复 Ack → 响应方在预算内重发相同 OpenConfirm；非法 Ack 绝不触发开放确认重发；超限丢弃）。超时耗尽 → 终态已拒绝；租约／idle 到期优先于重试预算。
- **状态机**：转移分表见 §6.2.4（发起端与响应端分表）；统一默认拒绝规则见 §6.2.10；开放确认门（方案 B）见 §6.2.3——controller 在取得响应端开放确认之前处于 `OPEN_PENDING_PEER`，不得发出任何文件业务消息；controller 只有收到通过认证与状态检查的开放确认后才进入已开放。

## 11. 与 §8 十二问的对应

| # | 项目 | 本稿对应位置 | 状态 |
|---|---|---|---|
| 1 | kind 编号 | §3.1（`0x09` 分流；`0x01`–`0x08` 走文件路径；其余未分配 → `MALFORMED_FRAME`＋关闭） | 已批准分配并冻结 |
| 2 | 字段与编码 | §3.3（body／parameters 长度规则；Ack／OpenConfirm 定长 77／78 字节；Proposal／Select 变长，count 1..=8） | 通过（设计） |
| 3 | 状态转移 | §5 第 10 步、§8.1、§10（§6.2.4 分表＋§6.2.10 统一表） | 通过（设计） |
| 4 | 超时／重传 | §10（A-5／A-6 均已冻结） | 通过（设计） |
| 5 | 防降级校验 | §6.1（E-GEN 拆分）、§9（重放优先级）；生产证据仍 OPEN（FCN-B01-R1／FCN-B03-R1） | 条件通过，生产证据 OPEN |
| 6 | 代次绑定 | §2（状态按 `(session_id, generation)` 键记录；重鉴权撤销旧代次记录）、§5 第 6 步、§6.1 | 通过（设计） |
| 7 | 失败终态 | §8.1（三类结果；REJECT_TERMINAL 在同一同步边界内执行已拒绝转移）、§6.2（默认拒绝规则） | 通过（设计） |
| 8 | 发起角色与冲突 | §3.2（controller 发起，device 响应；E-ROLE 方向判定）、§6.2.13 角色合同 | 通过（设计） |
| 9 | nonce 接线 | §5 第 6／9 步、§8.2、§9（提交前无副作用验证；只读预检＋最终提交双重检查） | 通过（设计） |
| 10 | §8.1 前置门 | §7（会话级 OR 授权预检入口；InputReady 要求；真实授权快照核验） | 通过（设计） |
| 11 | 多传输并发 | §2（协商状态与 `transfer_id` 无关；同一会话同一代次恰一份记录）、§5 同步边界（会话接收路径串行化） | 通过（设计） |
| 12 | 互操作矩阵 | §3.1（旧端收到 `0x09` → `MALFORMED_FRAME`＋关闭）；跨实现验收仍为第 5 步门禁，不在本稿内 | 通过（设计） |

## 12. 测试计划（隔离模型先行）

### 12.1 隔离模型测试（本设计稿批准后可先行）

以现有 711 项全量测试为基线（隔离模型证据），新增分发器隔离模型测试，覆盖：

- 路由表：`0x09` → 分发器、`0x01`–`0x08` → 文件路径、未分配 kind → `MALFORMED_FRAME`＋关闭；kind 字节缺失／帧 nonce 长度 ≠16 的处置；
- E-ROLE：四子类型×双端角色的接收矩阵（合法方向放行、反向 `POLICY_DENIED`、未分配子类型 `POLICY_DENIED`），状态不变、不消耗 nonce；
- 十步调用链顺序：每一步的拒绝点断言（拒绝类别、下一状态、nonce／idle 副作用）；E-PRE 子顺序（状态 → 租约 → 会话级授权 → 长度 → 控制载荷）；
- 三类预检结果：ACCEPT／REJECT_KEEP／REJECT_TERMINAL 各自的 nonce／idle 副作用与状态动作；合法明确拒绝 Select 走 ACCEPT；
- nonce／idle 副作用：§6.2.12 四个状态反例——(i) 非法 Select 终态拒绝且不刷新 idle；(ii) 非法 Ack 继续等待（`T_select_wait` 不重启、重发预算不增加）；(iii) 合法拒绝 Select 正常终止交换并具有唯一的 nonce 行为；(iv) 已见帧 nonce ＋ 非法 transcript 组合测试（第 6 步 U-06 优先于第 8 步 REJECT_KEEP）；
- 超时／重传预算：A-5 2,000 ms 与 A-6 3 次的模型复算（Harsh／Moderate 画像沿用 §6.2.6 与附录 C C.4 的模型方法；配对比较须共同预生成扰动轨迹，不得把同种子误称为严格逐报文配对）；
- 同步边界：并发到达的两帧不得重复登记同一 nonce；并发到达的同一交换同一子类型的两条合法重复消息须经会话接收路径串行化。
- 非文件帧与真正畸形帧的区分（IMP-001-01，隔离负向测试设计，只写测试设计、不写代码）：(a) 非文件帧负向测试——构造解码成功、但 `input_type != FILE_OPERATION`（或不是文件业务 Control）的帧送入协商入口，断言结果为本地 `NotAFileFrame`，Session 不关闭、nonce 未消耗、协商状态不变、审计记本地路由事件且不记 `MALFORMED_FRAME`；(b) 真正畸形帧负向测试——构造 LP4／Envelope／Control 真正畸形（另设 `input_seq != 0` 与内外 generation 不一致两个变体）的帧送入同一入口，断言结果为 `MALFORMED_FRAME`＋关闭 Session；两测试须用同一入口、同一会话代次对照执行，以证明两类不混同。
- 并发过时预检结果（IMP-001-02，IMP-R1-01／IMP-R1-02 修正，隔离模型测试设计）：双 stream 并发递交同一交换的 Select——第一条合法 Select 在同一会话锁内完成第 8～10 步、状态转为 `OPEN_PENDING_PEER` 后，第二条进入同一锁时必须根据更新后的 `OPEN_PENDING_PEER` 状态重新执行 E-DUP、语义与预算检查、不得沿用其第 8 步暂定 ACCEPT 提交；断言分四种情形：(a) 新帧 nonce、同一交换 ID、规范化内容一致的合法重复 Select → 按 §6.2.4 在剩余预算内重发相同 Ack、保持 `OPEN_PENDING_PEER`（走 ACCEPT 路径，登记其新帧 nonce）；(b) 交换 ID 不同或规范化内容改变 → E-DUP 拒绝，保持状态，不登记新 nonce；(c) 复用已见帧 nonce → U-06 重放处置优先，不登记新 nonce；(d) 等待已截止 → E-TIMEOUT 迟到拒绝，不登记新 nonce、不复活交换；不得继续断言“第二条 Select 一律不登记新 nonce”。另设授权失效变体——在验证与提交之间注入授权失效／重鉴权／关闭，断言本次提交失败、不登记新 nonce；另设提交后失效变体——协商提交已原子完成、随后才处理失效事件，断言已完成的提交不被伪称为未发生、后者仅撤销后续准入；覆盖复核项须逐项断言：当前状态、交换 ID、已接受的规范化 body、选定版本、剩余发送预算、代次、绝对截止，以及会话前置条件 InputReady、租约、idle、真实授权有效性与撤销状态。
- 文件业务 OPEN 前置门（IMP-001-03，IMP-R1-03 修正，隔离模型测试设计）：未开放会话收到 kind `0x01`–`0x08` 文件业务帧，断言在 `accept_file_message()` 之前被会话级路由入口拒绝（`POLICY_DENIED`，状态不变，不消耗 nonce，无文件副作用）；已开放且代次一致的同一 kind 帧可进入既有 `FileAdapter` 路径；重鉴权进入新代次后，旧代次 OPEN 判定不得放行新代次的文件业务帧；kind `0x09` 帧不受本门限制、进入独立协商分发器。新增两个断言：(a) 区分当前代次未开放与旧代次消息——当前代次、通道未 OPEN 的文件消息断言 `POLICY_DENIED`，旧代次文件消息断言 `SESSION_EXPIRED`，两者不得混同；(b) 准入防竞态——在 OPEN 检查和实际准入之间插入重鉴权／关闭，断言旧准入结果不能绕过新代次或已关闭状态（重鉴权后按新代次重新判定，未开放 → `POLICY_DENIED`；会话已关闭 → 沿用 `SESSION_EXPIRED` 及会话关闭规则）。

### 12.2 真实 Session 并发路径验收（另做，不得混用模型证据）

现有 N-C7 测试只证明了 `Arc<Mutex<u32>>` 互斥模型中的计数合同，不能宣称真实 QUIC 双 stream 接线已验证（QFCORE-ADR-053 Q2 登记原文）。以下验收须在真实 Session 路径上另做，不得以隔离模型测试代替：

- 真实 Session 并发路径下的 N-C7 验收；
- 实际 Session 计时与并发预算验收（NOT_VERIFIED）；
- 真实 QUIC 双 stream 接线下的十步调用链与同步边界验证；
- 真实文件传输端到端验收（第 5 步门禁）。

### 12.3 不在本稿测试范围内的项

- 生产已认证发现源（FCN-B01-R1 OPEN）：实际运行态测量、发行方签发与撤销的真实接线、当前版本新鲜度查询及失败关闭测试；
- 生产端点身份绑定（FCN-B03-R1 OPEN）：连接身份接口、实际证书信任策略、七项受控测试、Windows KSP 可行性验证；
- 跨端下载触发（DEP-FCN-047-04 OPEN）：触发格式、交付通道、device 侧记录与防重放、触发过期与撤销；
- 真实中继放行（BLOCKED，独立门禁）。

## 13. 非目标与诚实边界

- 本稿不写 Rust 代码、不改 `.proto`、不改九态机／错误码／已冻结值、不改现有测试断言；实施代码须另行申请实施线，获批后按本稿与 §6 编写。
- 本稿不批准生产部署、不批准真实中继、不批准跨实现准入；§6 线缆设计 APPROVED (WIRE DESIGN) 不等于实现通过。
- 协商机制依然 NOT_IMPLEMENTED；会话级协商分发器 NOT_IMPLEMENTED；签名发行／撤销验证生产接线 NOT_IMPLEMENTED / NOT_VERIFIED；真实文件传输端到端 NOT_PASSED；生产部署 NOT_APPROVED；main 未修改。
- §6.2.11／§6.2.12 的“候选”标注在本稿内全部保留——分发器设计已由 QFCORE-IMP-GATE-001-R2 裁决（2026-11-25）批准为 APPROVED (DESIGN)；§6 权威规范本身的“候选”标注仍以 §6 原文为准，不由本稿改判。
- 代码行号核查基线为 `feat/s06-negotiation-fix5` HEAD `5e50c05`（§6.2.11 原文）；实施时须以当时工作树重新核对行号，不得照抄旧行号写代码。
- IMP-001-01～03 已按 QFCORE-IMP-GATE-001 裁决在本稿文字层面闭合（fix1，2026-11-25）：§5 第 1 步与 §6.3 区分非文件帧／真正畸形帧；§5 同步边界选定策略 A（同一会话锁内完成第 8～10 步判定与提交）；§4.1 明确文件业务 OPEN 前置门的会话级入口接线位置；三项均为设计文字整改，已由 QFCORE-IMP-GATE-001-R2 裁决（2026-11-25）确认全部 CLOSED (DESIGN)，本稿已转为 APPROVED (DESIGN)。
- IMP-R1-01～03 已按 QFCORE-IMP-GATE-001-R1 裁决 §六限定的三处修正本稿文字（fix2，2026-11-25）：§5 第 90 行修正并发 Select 示例（合法重复 Select 按 §6.2.4 在剩余预算内重发相同 Ack、保持 `OPEN_PENDING_PEER`，其余情形按权威错误优先级处理）并明确会话前置条件与提交线性化边界；§4.1 第 68～70 行拆开 `POLICY_DENIED` 与 `SESSION_EXPIRED`、明确 OPEN／`generation` 校验与实际准入构成同一受保护的判定及全部生产入口必经路由器；§12.1 同步修正并发与 OPEN 测试预期；三项均为限定文字整改，不改 §6 技术正文，已由 QFCORE-IMP-GATE-001-R2 裁决（2026-11-25）确认全部 CLOSED (DESIGN CONTRACT)，本稿已转为 APPROVED (DESIGN)。
- 分发器设计稿已批准（QFCORE-IMP-GATE-001-R2，2026-11-25，思考 2m 5s）：总裁决 APPROVED (DISPATCHER DESIGN CONTRACT / CODE-GATE APPLICATION PERMITTED)；批准范围为 Session 级分发器的路由、四消息状态机接线规则、十步检查顺序、错误及副作用合同、并发同步策略、文件业务 OPEN 前置门与隔离测试设计；不批准任何新线缆规则、不修改 §6 技术正文、不改变七项冻结编号与参数；代码实施门禁 QFCORE-IMP-CODE-GATE-001 申请已获许可（APPLICATION_PERMITTED），实施授权仍待该门禁批准，本稿批准不等于代码实施授权。
- `AuthorizationSnapshot::synthetic()` 只作隔离测试标注，不作正式授权证据；第 2 步设计稿中的模拟授权成功不得登记为 FCN-B01-R1 通过；FCN-B01-R1／FCN-B03-R1 继续 OPEN。

## 附录 A. 追溯表

| 事项 | 来源 |
|---|---|
| 协商层架构方向（独立文件通道开启协商层）与 v2-only 约束 | QFCORE-ADR-042 |
| N-01（否决向未知版本端发新 kind 探针）、N-02（防降级密码学保证未证实） | QFCORE-ADR-043 |
| E-GEN 错误映射拆分（会话 ID 不匹配 POLICY_DENIED、代次不匹配过期语义） | QFCORE-ADR-045（FCN-045-03） |
| 会话级协商分发器核心问题（固定方向检查与单 kind 双向承载冲突） | QFCORE-ADR-047（FCN-047-02） |
| 语义准入须在 nonce 提交前无副作用验证 | QFCORE-ADR-048（FCN-048-03） |
| 三类预检结果（ACCEPT／REJECT_KEEP／REJECT_TERMINAL）、合法明确拒绝走 ACCEPT | QFCORE-ADR-049（FCN-049-02） |
| 已见 nonce 只读预检、重放优先级 U-06、最终提交二次确认 | QFCORE-ADR-050（FCN-050-02） |
| §6 APPROVED (WIRE DESIGN)；实施门禁五步 | QFCORE-ADR-051 §六 |
| 七项分配／冻结五项、基线 QFCORE-FCN-WIRE-DESIGN-v1.0.0 登记、不可变 Git tag 建议 | QFCORE-ADR-052 |
| A-6 三次预算批准冻结；N-C7 模型限定 | QFCORE-ADR-053 |
| A-5 2,000 ms 批准冻结；七项全部完成设计层冻结 | QFCORE-ADR-054 |
| 发布标签不得擅自修改（站长离线期间） | QFCORE-ADR-003-A06 §三 |
| IMP-001-01 非文件帧与真正畸形帧的错误语义区分（§5 第 1 步、§6.3、§12.1） | QFCORE-IMP-GATE-001（fix1 整改），QFCORE-IMP-GATE-001-R2 确认 CLOSED (DESIGN) |
| IMP-001-02 并发过时预检结果，选定策略 A：同一会话锁内完成第 8～10 步判定与提交（§5 同步边界、§12.1） | QFCORE-IMP-GATE-001（fix1 整改），QFCORE-IMP-GATE-001-R2 确认 CLOSED (DESIGN) |
| IMP-001-03 文件业务 OPEN 前置门的会话级入口接线位置（§4.1、§12.1） | QFCORE-IMP-GATE-001（fix1 整改），QFCORE-IMP-GATE-001-R2 确认 CLOSED (DESIGN) |
| IMP-R1-01 并发 Select 示例修正：合法重复 Select 按 §6.2.4 重发相同 Ack、保持 `OPEN_PENDING_PEER`（§5 第 90 行、§12.1） | QFCORE-IMP-GATE-001-R1 §六（fix2 整改），QFCORE-IMP-GATE-001-R2 确认 CLOSED (DESIGN CONTRACT) |
| IMP-R1-02 会话前置条件与提交线性化边界：InputReady、租约、idle、真实授权有效性与撤销状态，失效已生效则提交失败、提交已原子完成则后续失效仅撤销后续准入（§5 第 90 行、§12.1） | QFCORE-IMP-GATE-001-R1 §六（fix2 整改），QFCORE-IMP-GATE-001-R2 确认 CLOSED (DESIGN CONTRACT) |
| IMP-R1-03 代次错误码拆分（当前代次未开放 `POLICY_DENIED`／代次不符 `SESSION_EXPIRED`／新代次未协商 `POLICY_DENIED`／已关闭沿用 `SESSION_EXPIRED`）与准入防竞态、全部生产入口必经路由器及 `receive_wire_frame()` 直接调用审计要求（§4.1 第 68～70 行、§12.1） | QFCORE-IMP-GATE-001-R1 §六（fix2 整改），QFCORE-IMP-GATE-001-R2 确认 CLOSED (DESIGN CONTRACT) |
| 分发器设计稿批准为 APPROVED (DESIGN)；IMP-001-01～03 与 IMP-R1-01～03 全部 CLOSED (DESIGN)；批准范围为路由、四消息状态机接线规则、十步检查顺序、错误及副作用合同、并发同步策略、文件业务 OPEN 前置门与隔离测试设计；不批准新线缆规则、不改 §6、不改变七项冻结编号与参数；代码实施门禁 QFCORE-IMP-CODE-GATE-001 申请已获许可（APPLICATION_PERMITTED），实施授权仍待该门禁批准 | QFCORE-IMP-GATE-001-R2（2026-11-25，思考 2m 5s；审核提交 c795067，Git blob ab09ee03…；本轮登记提交） |
| 授权依赖边界：`synthetic()` 只作隔离测试标注，正式接线须可信验证结果及其来源（§7、§13） | QFCORE-IMP-GATE-001 裁决 §三末段（fix1 补记） |

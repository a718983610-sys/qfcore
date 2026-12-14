# 施工台账（2026-12-14）

基线：`feat/k-integration` @ `95be378`。本线：`feat/k-construction-fix`。
`main`（`f429bf9`）未动。未部署、未碰现役 MeshCentral。

本地工具链与 CI 对齐：Rust 1.100.0。范围：

- 默认：`cargo test --workspace --locked` → **679 passed / 0 failed / 63 ignored**
- CI：`QFCORE_REQUIRE_UDP=1 cargo test --workspace --locked -- --include-ignored` → **742 passed / 0 failed / 0 ignored**
- `cargo fmt --all -- --check` 与 `cargo clippy --workspace --all-targets -- -D warnings` 在该树上通过

63 个 ignored 全部在 CI 范围真跑，计入 742，不把 NOT_RUN 写成 passed。
679 + 63 = 742。

## 本线改了什么

### CI（95be378 上 Linux fmt+clippy+test 与 Windows build+test 失败）

原因（自行核对，不是照抄结论）：

1. `clippy::assertions_on_constants`。`qfcore-transport` 的 QUIC 限额测试用运行时 `assert!` 钉死编译期常数。同类问题还有 `budget_consistency` 里对 `SERVER_CONNECTION_BUDGET_BYTES` 的断言。改成 `const { assert!(...) }`：限额一漂移就编译失败，检查没有放宽。
2. `session_quic` 五个失败。D-01 起，tag 1..=47 且载荷不是 QFCT 会在接收端以 `MALFORMED_FRAME`（`non-QFCT payload under QFCT type tag`）终局关闭通道。这五个测试用 tag 1..=9 发原始字节，测的是队列、背压、半关闭，不是应用帧。其中一个（四通道回声）因此收不到回包而超时。通道力学测试改走保留 tag 200（契约允许的非 QFCT 空间）。安全检查保留。回归：内存会话上 tag 9 + 原始字节必须终局 `MALFORMED_FRAME`，tag 200 仍送达。
3. 同一 `clippy -D warnings` 还会打到当时树上已有的 `while_let_loop`（`pending_authz`）和 `useless_vec`（`&vec![...]`）。一并改成等价写法，没有放宽 lint。

`edae6e4` 全绿、`95be378` 变红，是因为蜘蛛网 D-01 标签校验和 C-01 常数断言进了集成，而 QUIC 探针和 clippy 写法没跟上。不是 UDP 环境坏了。

### A-13 撤销立即停子系统 — 已做

`Agent::revoke_authorization` 以前只把 `authz.revoked` 置位。`FileService::revoke_all` 只在 `files` 的单元测试里被调用。现在撤销当时就：停音频、重置桌面编码器、`files.revoke_all`（停传输并收回读写授权）、`input.release_all`。释放失败记入清理账本，关闭时重试。回归在 `authz.rs`：按下的键被释放、进行中的下载被清掉、收回授权后直接调文件服务仍拒绝、音频停止、随后的输入/出帧是 `Revoked`。

### A-14 透明明文混用 — 已做

- CONFIRM / ACK 带 HMAC-SHA256。密钥由同一次 X25519 协定用 `qfcore-transparent-relay/v1/kx-mac` 导出，标签分别是 `CONFIRM` 和 `ACK`（中间有 0 字节，不能互相顶替）。中继只看得到公钥，造不出这个 MAC。校验失败不密封，并回 `QFKX REJECT`（原因 `REJECT_CONFIRM_AUTH`）。
- 被控端没开透明模式时，对绑定本会话的密钥帧回 `REJECT_MODE_MISMATCH`，控制端立刻失败，不再干等交换超时。
- 透明中继不再无限吞掉明文。可靠通道（输入/文件）上一帧明文就停；桌面在第一帧信封之前最多丢 300 帧（密钥交换期间被控端可能已经在出图），之后或信封之后的明文都是 `RelayOutcome::ModeMismatch`。监督任务把会话关掉，原因 `relay_mode_mismatch`，两端收到 `SESSION_CLOSED`。明文仍然不会被转发。

这是阶段 3 的 QFKX，不是冻结的 PROTOCOL-v1 §8。默认中继模式没有改成透明。

### 文档

`docs/TRANSPARENT-RELAY.md`、`docs/KERNEL-FINISHED-PRODUCT.md` 的测试口径与租约/注册表/中继现状、`README.md` 状态行、`crates/qfcore-agent/README.md` 里已经不实的「租约未实现 / Windows 从未编译 / 剪贴板音频不在本轮」已改成代码现状。没有把生产资格写成通过。

## 任务书逐项

| 项 | 状态 | 证据 / 原因 |
|---|---|---|
| CI 七项 | 本地 fmt+clippy+两套测试已过；远端以 PR CI 为准 | 见上。推送后才有 run 链接 |
| A-04 隐私锁 engage 失败不砖 | 未做 | 失败可恢复的状态机改动还没在本线验证；不在已改代码里 |
| A-05 隐私漂移与 lock_required | 未做 | 同上 |
| A-06 三套租约时钟 | 未做 | 续租仍是 agent `Instant` + authz 毫秒截止 + server `Instant`，没有收成单一时钟源 |
| A-07 恢复原子性 | 未做 | 没有新的失败不砖证明 |
| A-08 清理重试台账 | 部分 | 撤销路径会把输入释放写入既有账本；没有新的「失败项可重试」用例覆盖全部清理项 |
| A-10 SESSION_CLOSED 会话绑定 | 需决定 | 要在冻结帧上加字段才能不误杀新会话。按任务书只登记、不改冻结协议 |
| A-11 握手任务游离 | 未做 | 握手任务仍由 inbox 关闭来结束，没有新的跨会话隔离测试 |
| A-13 撤销停子系统 | 已做 | `revoke_authorization` + `authz.rs` |
| A-14 CONFIRM/ACK 与模式拒绝 | 已做 | `transparent.rs`、controller、agent、`relay.rs` |
| A-15 server 注册竞态 | 未做 | 未改注册/park 路径 |
| A-16 controller 泄漏与等待超时 | 未做 | `finish_open` 失败路径未加新的泄漏测试 |
| A-17 租约到期停止矩阵 | 未做 | 到期仍走 `end_active`；没有逐子系统的新矩阵测试 |
| A-18~A-26 | 未做 | P2，本线未展开 |
| B-08~B-18 | 未做 | 错误码家族、恢复幂等、登记表补登未在本线改 |
| C-06~C-15 | 未做 | 限流接线、预算、list_dir、长稳证据未在本线改 |
| D-06 错误码目录 | 未做 | 没有逐码对账 |
| D-09 PRODUCTION-TLS / RELEASE | 未做 | 那两份文档未改，避免没核对就改口径 |
| D-10 KERNEL / README / agent README | 部分 | 测试数、租约、注册表、中继、agent README 的过时句已改。`LEGACY-MAPPING.md` 未重写 |
| D-11 PRODUCT-API | 未做 | 未对账 |
| E-01~E-06 | 需决定 | 真实账号权威、生产 CA、透明默认切换、QFCT 升格、正式签名、AUD-04。不推进生产 |
| F-01~F-08 | 未做 | 要站长真机。模拟器和 CI 编译不是真机通过 |
| G | 未做 | 不阻断，本线不做 |

## 蜘蛛网复查（本线范围内）

对过的关联：

- 撤销后 `authorize_op` 仍拒绝，文件服务在授权门之外也拒绝（授权被收回）。关闭清理仍会 `clear_session_context`，不会把 `FileCancel` 提前标成完成。
- 输入释放成功记入账本后，关闭不再重复释放；失败仍可重试。`accept_session` 会清掉上一轮账本。
- CONFIRM/ACK 的 MAC 密钥与三通道 AEAD 密钥同一次 `agree` 导出，方向不进 MAC info，两端一致。控制端在移走 ciphers 之前拷贝 MAC 密钥，用来验 ACK。
- 透明端到端（内存和 QUIC）在 742 里通过，说明 300 帧桌面明文预算盖住了密钥交换窗口，可靠通道没有被启动期明文误杀。
- 模式不匹配测试 `transparent_mismatch_fails_closed` 通过：被控端拒绝后控制端失败，没有明文回退。

留下、需决定或未改的：

- A-10 冻结帧加会话字段：未改。
- 文件中断续传测试 `file_upload_interrupted_then_resumed_clean` 用 30 ms 切断，有时上传还没开始（同一 id 变成新传输），有时旧 `FILE_BITMAP` 漏进恢复后的通道。全量 CI 范围那一次它是通过的。试图改成「等确认块再切断」后，稳定复现成 `SEQUENCE_VIOLATION`（旧代次块），不是墓碑上的 `SESSION_EXPIRED`。该改动已撤回，不把失败藏掉。这是恢复代次和文件通道的旧竞态，不是本线新引入的行为；要修需要单独把「断线后的在途文件帧」从新代次里排掉，并加不靠墙钟的回归。
- 正式资格与真机项没有用这次测试结果顶上去。

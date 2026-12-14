# 施工台账（2026-12-14）

基线：`feat/k-integration` @ `95be378`。本线：`feat/k-construction-fix`。
`main`（`f429bf9`）未动。未部署、未碰现役 MeshCentral。

本地工具链与 CI 对齐：Rust 1.100.0。第二批改完后的范围：

- 默认：`cargo test --workspace --locked` → **689 passed / 0 failed / 63 ignored**
- CI：`QFCORE_REQUIRE_UDP=1 cargo test --workspace --locked -- --include-ignored` → **752 passed / 0 failed / 0 ignored**
- `cargo fmt --all -- --check` 与 `cargo clippy --workspace --all-targets -- -D warnings` 通过

63 个 ignored 在 CI 范围全部真跑，计入 752。689 + 63 = 752。
第一批提交 `bc82159` 的口径是 679 / 742；Linux 测试 job 随后失败，原因和修复写在下面。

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

## 第二批（同一分支，接在 bc82159 之后）

`bc82159` 的 Linux 测试 job 失败：`quic_transport_loss_recovery` 得到 `SESSION_EXPIRED`。原因是中继把「写向控制端失败」当成被控端挂断，监督任务直接拆会话。`relay_end_is_controller_loss` 把控制端读结束、以及写向控制端失败，都算可恢复的传输丢失。

| 项 | 状态 | 证据 / 原因 |
|---|---|---|
| CI 七项 | bc82159：Layout、模拟器、gitleaks、Linux Release 已绿；Linux 测试失败（见上）；Windows 测试当时已过，打包进行中。修复后的提交以新的 CI 为准 | run 304 / 305 |
| A-04 隐私锁 engage 失败不砖 | 已做 | `on_session_start` 失败回滚 `session_active`，面板能开则回到 Unlocked，可重试。`privacy.rs` 三则测试 |
| A-05 漂移与 lock_required | 已做 | `physical_drift`、`enforce_required_lock`；恢复在改代次之前强制锁。`drift_is_visible_and_required_lock_heals_it`、`recovery_privacy_fault_does_not_commit_generation` |
| A-06 租约时钟 | 部分 | 同一笔 `project_lease` 同时写授权截止和单调截止；`LEASE_RENEW_OK` 只接受「当前代次上发出的请求」（`lease_ok_binds`）。服务端时钟仍是另一台机器上的 Instant，没有改成跨主机同一时钟（那要协议带时间，未做） |
| A-07 恢复原子性 | 已做 | 隐私失败发生在 `gate.on_recovered` 之前，代次不提交，同一代次可再试 |
| A-08 清理台账 | 已做 | 既有 `cleanup_partial_failure_retains_responsibilities_and_retries_only_failed` 覆盖三项：失败保留、重试只补失败项、文件取消不因前面失败而跳过 |
| A-10 SESSION_CLOSED 绑定 | 需决定 | 冻结帧加字段才能区分新旧会话。未改协议 |
| A-11 握手任务 | 已做 | `cancel_handshake_task` 在会话结束、传输丢失、恢复替换时 abort，不再 detach 到下一次控制发送端 |
| A-13 | 已做 | 第一批 |
| A-14 | 已做 | 第一批 |
| A-15 注册竞态 | 部分 | 证明往返之后、写入注册表之前再查一次「已在线则拒绝」。接收池和 park 通知没有另改；park 仍走既有 `park_recoverable` |
| A-16 finish_open 泄漏 | 已做 | 取接收端失败时 `return_receiver` 把已取走的还回去。握手与密钥交换本来就有超时 |
| A-17 租约到期停子系统 | 已做 | `on_lease_expired` 停音频、文件授权、按键；`lease_expiry_stops_audio_files_and_input` |
| A-18~A-26 | 未做 | P2。没有在本批逐项改 core API 守卫、墓碑 id、输入序号等 |
| B-08~B-18 | 未做 | 没有新的错误码家族或恢复幂等改动。不把没对过的码写成已补 |
| C-06 每 IP 限流 | 未做 | 现有的是全局连接信号量和会话令牌桶，不是按来源 IP 分额 |
| C-07 displays_changed 有界 | 已做 | `push_bounded` 保留最新 32 份，`display_change_queue_drops_oldest` |
| C-08~C-10、C-12~C-15 | 未做 | 预算登记、文件放大、persist 锁、带宽、长稳证据未在本批改 |
| C-11 list_dir 有界 | 已做 | `MAX_LIST_DIR_ENTRIES` = 4096，超出失败关闭。`list_dir_fails_closed_past_the_entry_cap` |
| D-06 错误码目录 | 未做 | 没有逐码对 `ERROR-CODE-MAPPING.md` |
| D-09 PRODUCTION-TLS / RELEASE | 已核对、未改写 | 两份文档已经写明无正式 CA、发布 NO-GO、测试未跑不记 passed。没有发现把实验室写成生产资格的句子，所以没有为了“对齐”去改口径 |
| D-10 | 部分 | KERNEL / README / agent README 已改。`LEGACY-MAPPING.md` 只加了「正式计数不变」的说明，表内对照没有重写 |
| D-11 PRODUCT-API | 已核对、未改写 | 页首仍写 P0-01 未关、实验室账号权威不冒充生产。没有发现需要改的漂移 |
| E-01~E-06 | 需决定 | 不推进生产 |
| F-01~F-08 | 未做 | 要站长真机 |
| G | 未做 | 不阻断 |

## 蜘蛛网复查（本线范围内）

对过的关联：

- 撤销后 `authorize_op` 仍拒绝，文件服务在授权门之外也拒绝（授权被收回）。关闭清理仍会 `clear_session_context`，不会把 `FileCancel` 提前标成完成。
- 输入释放成功记入账本后，关闭不再重复释放；失败仍可重试。`accept_session` 会清掉上一轮账本。
- CONFIRM/ACK 的 MAC 密钥与三通道 AEAD 密钥同一次 `agree` 导出，方向不进 MAC info，两端一致。控制端在移走 ciphers 之前拷贝 MAC 密钥，用来验 ACK。
- 透明端到端（内存和 QUIC）在 742 里通过，说明 300 帧桌面明文预算盖住了密钥交换窗口，可靠通道没有被启动期明文误杀。
- 模式不匹配测试 `transparent_mismatch_fails_closed` 通过：被控端拒绝后控制端失败，没有明文回退。

第二批又对过：

- 恢复先处理隐私再提交代次。隐私失败时代次仍是旧值，`authorization().generation` 测试锁住这一点。
- 续租 OK 在代次已经前进、或没有在途请求时不延长租约。
- 握手任务 abort 与会话结束绑在一起。恢复替换旧任务时先 abort 再装新的。
- 控制端连接断开时，写向控制端失败不再拆掉可恢复会话。这是 run 304 Linux 测试失败的直接原因。
- 注册证明的空窗里第二路注册会被拒绝，而不是后写覆盖先写。

留下：

- A-10 冻结帧加会话字段：未改。
- 文件中断续传测试 `file_upload_interrupted_then_resumed_clean` 仍用 30 ms 切断。全量那一次它通过了。改成「等确认块再切断」会稳定变成旧代次块的 `SEQUENCE_VIOLATION`，该改动已撤回。断线后的在途文件帧还可能进新代次，没有在本批修掉。
- B 组错误码和 C 组其余预算没有逐项重做。
- 正式资格与真机项没有用这次测试结果顶上去。

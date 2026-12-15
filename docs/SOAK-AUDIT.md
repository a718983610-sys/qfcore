# P1-11 长时间稳定性审计登记

全仓无界集合/任务/定时器审计（2026-12-12，基线 feat/k-integration bc12201）。
原则：对端可控键的集合必须有硬上限＋淘汰；安全记录（撤销）不淘汰；
淘汰不得重开重放/授权；满时优先失败关闭，不静默丢弃未确认状态。

## 本批修掉的无界点

| 位置 | 问题 |  bound 与淘汰 |
|---|---|---|
| protocol ratelimit 四表 + IPC per_caller | 键为攻击者可影响的账号/设备/IP，桶永不删除 | 每表 16,384 硬上限；空闲桶（窗外且非冷却，判定与未知键等价）摊还修剪（60s 一次）；到顶批量淘汰最旧（空闲→非冷却→冷却），伴随 IP/全局桶仍计费 |
| protocol SingleUseRegistry | 烧毁记录永不删除 | 过期＋300s 保留期后修剪（此后重演必以 Expired 拒，不重开重放）；262,144 硬上限，满时 RegistryFull 失败关闭，不淘汰活记录 |
| protocol Coordinator used_credentials | 无过期信息的 id 集合无限增长 | FIFO 262,144（凭据 120s 过期，淘汰最旧不重开活重放） |
| protocol DeviceServer closed_sessions | 墓碑无限增长 | FIFO 4,096（与服务器一致；128 位随机 id＋凭据绑定） |
| protocol Session seen_nonces | Vec 每输入线性扫描，长会话二次方；窗内无上限 | HashSet 镜像 O(1)＋VecDeque 到期淘汰；300,000 硬上限，满时失败关闭不忘活 nonce |
| protocol PersistentNonceStore | 窗内记录无上限 | 262,144 硬上限 StoreFull 失败关闭（文件 append-only，重启重开时修剪） |
| server accept/serve_session | 每连接 spawn 任务，无上限 | 信号量 1,024 并发连接处理，满时丢弃不排队 |
| server sweeper/accept 任务 | 强引用 Shared，handle 丢弃后任务永生（泄漏） | Weak 引用，handle 丢弃后自停 |
| server devices | 注册表无限增长 | 100,000 上限（已知设备重注册不受限） |
| agent files downloads/uploads | 并发传输无上限（每项占文件句柄＋分块状态） | 并发合计 64，超限 Resource 拒；续传已有上传不算新 |
| controller InputChannel pending | agent 不回执时无限增长 | 4,096 上限，满时拒新输入（未确认不静默丢弃，P1-09） |
| controller InputChannel receipts | 对端灌回执/调用方不取时无限增长 | 4,096 上限，淘汰最旧未消费回执 |
| controller FrameDecoder displays | 对端可控 DisplayId，每项占整帧基线 | 16 上限（与分块 partials 一致） |

## 定时器漂移校正

- agent 主循环 5ms tick：MissedTickBehavior::Skip（停滞后不突发追赶）。
- agent 心跳：sleep-after-work 改 deadline interval + Skip（每拍不再累积发送耗时漂移）。
- server sweeper：同上 interval + Skip。

## 审计确认已有界（不改）

- session 四通道队列（64/桌面 8）、事件队列 128、解码缓冲一帧上限、内存管道 16。
- server sessions（每设备至多一忙会话，受设备数与连接上限约束）、pending_offers（回复/超时即删）、closed_sessions FIFO 4,096。
- agent pending_file 64＋10s 期限、清理账本、文件 tombstones FIFO 1,024、控制收件箱 64、握手收件箱 16。
- controller pending_frames 上限、audio jitter 容量、FrameReassembler partials 16、pressed_keys/buttons（键码空间有限，释放即删）。
- protocol nonce 记录保留期修剪、FailureBucket 窗内时间戳修剪。

## 有意持久（登记不淘汰）

- 撤销集合（server revoked_devices/accounts、Coordinator revoked、DeviceServer revoked_devices）：安全状态，淘汰等于解除撤销；增长受管理员/注册动作约束，落盘持久。
- AllowlistAuthorizer entries：运营配置，非对端可控。
- store 落盘设备表：运营数据文件；内存侧受 MAX_REGISTERED_DEVICES 约束新注册。
- weaknet harness evidence/executed：模拟器证据日志，生命周期为单次测试运行。
- agent encoders/limiters/codec prev：键为本机物理显示器，硬件有界。
- session writer/monitor 任务：随连接关闭结束；agent handshake_done 回收任务随握手任务结束。

## Soak 验证

crates/qfcore-e2e/tests/soak.rs：30 轮会话开闭＋媒体/输入/剪贴板/文件混合负载，
每轮断言 active_sessions 回 0、设备不 busy、设备表回基线；
限流桶键轮换后修剪回落；单次凭据注册表保留期后修剪且重演仍拒。

## 并发与长稳压力（P1-01/02/11、P0-12 复审补强）

crates/qfcore-e2e/tests/longrun.rs：
- 多设备并发会话（默认 4 设备 × 3 轮，媒体/输入回执/剪贴板/文件混合负载），
  每轮断言 active_sessions 回 0、设备不 busy、metrics opened==closed、
  health sessions_active=0、进程 fd 数回基线（+16 容差）。
- QoS 实测：512 KiB/s 中继上限下 2 MiB 文件饱和下载期间，输入回执
  延迟 <2s 且远早于下载完成，媒体帧同时到达（优先级池不被 bulk 债务饿死）。
- 内存预算超限：剪贴板超 256 KiB 反复拒绝、原值保留、会话存活。
- 放大：QFCORE_LONGRUN_DEVICES / QFCORE_LONGRUN_ROUNDS 环境变量
  （默认规模约 13s，CI 时限内）。

## Soak 证据扩充与透明模式故障重跑（C-15 余项，2026-12-15）

crates/qfcore-e2e/tests/soak2.rs（基线 feat/k-integration 0cc653e）：
- 混合轮次：干净关闭 / 弃连+恢复+关闭 / 弃连+恢复+弃连+恢复+关闭
  三种形状轮换（默认 12 轮），每轮媒体/输入回执/剪贴板/文件混合
  负载，每轮后全基线断言（active_sessions=0、设备 online 不 busy、
  per-IP 连接计数=0、metrics opened==closed、health sessions_active=0）；
  恢复代次逐次恰好 +1。放大：QFCORE_SOAK2_CYCLES。
- 弃连洪泛混合：原始连接即弃 + 每十个一个已认证控制器弃连
  （默认 300），排空后无会话/per-IP 残留/设备残留，metrics 未动。
  放大：QFCORE_SOAK2_ABANDONED。
- 并发弃连恢复：多设备（默认 4）并发开会话+负载、同时弃连、
  全部恢复（代次 +1）+负载+关闭，默认 2 轮，每轮全基线断言。
  放大：QFCORE_SOAK2_DEVICES / QFCORE_SOAK2_ROUNDS。
- 透明模式故障注入重跑：fault_injection.rs 四项内存场景
  （租约到期自停 P0-09、撤销拆会话 P0-10 实时半、双会话并发
  异常关闭+恢复 P0-12、文件上传中断墓碑 P0-17）在
  RelayMode::Transparent + agent/controller 双端密封下全量重跑，
  断言与终止式一致；恢复后重新密钥交换、代次恰好 +1。
  撤销落盘重启半与模式无关，已有终止式证据，不重复。
  重跑抓到真 bug 并已修：透明模式文件上传中断后恢复必失败——
  agent 在 SESSION_TRANSPORT_LOST 时清透明密码器，队列中旧代次
  密封可靠帧随后到达被当明文畸形帧终局，agent 连接死亡、恢复
  offer 无处投递。修法：停放期间保留旧密码器排空旧帧（授权已
  关、文件请求绑旧代次静默丢弃、输入代次校验），会话结束时
  清除、恢复密钥交换时替换；pending 过期绑保留会话时静默丢弃，
  不向已消失/未密封对端发错误。
- 仍登记未关：多小时墙钟 soak 须运维用上述环境变量放大实跑，
  CI 默认规模不能替代；默认中继模式仍为终止式，透明为 opt-in。

## 墙钟长稳 harness 与 30 分钟实跑（C-15，2026-12-15）

crates/qfcore-e2e/tests/wallclock.rs：环境变量控制时长
（QFCORE_WALLCLOCK_SECS，默认 20s CI 冒烟；放大可跑数小时，
上限 7 天防误设）、轮次节奏 QFCORE_WALLCLOCK_CYCLE_MS
（默认 1000）。形状：dev-1 长会话全程保活（每轮帧/输入回执/
剪贴板/文件下载，租约 30s/续租 10s 生产形状），dev-2 轮换
干净关闭/弃连+恢复/弃连+恢复+弃连+恢复；每轮断言 churn 侧
回基线（仅保活会话 active、dev-2 online 不 busy、per-IP=0、
opened==closed+1、health 一致）；fd/RSS（Linux /proc）预热后
采样，结束断言 fd ≤ 基线+16、RSS ≤ 基线+50%+64MiB。

实跑证据（基线 26211bd，Linux 本机 debug 构建，
QFCORE_WALLCLOCK_SECS=1800、QFCORE_WALLCLOCK_CYCLE_MS=5000，
2026-12-15 05:39:59–06:10:09 UTC）：elapsed=1800s、churn
305 轮、sessions_opened==sessions_closed==306、queue_dropped=0、
base_fd=10 max_fd=10、base_rss=14928KiB max_rss=18252KiB，
结束全基线断言通过，1 passed（1801.76s）。
DEVICE_BUSY 319 次为恢复停放窗内重试的预期拒绝，非故障。

仍登记未关：多小时（>30 分钟）墙钟 soak 仍须运维用
QFCORE_WALLCLOCK_SECS 放大实跑（如 14400=4h），本次 30 分钟
不冒充多小时证据。QUIC 与透明模式墙钟见下节。

## 放大迭代 soak2（2026-12-15，不是墙钟）

`QFCORE_SOAK2_CYCLES=48`、`ABANDONED=1200`、`DEVICES=16`、`ROUNDS=8`
（相对默认 12/300/4/2）。终止式与透明式各三组都打印并跑到该规模，
`cargo test -p qfcore-e2e --test soak2` 10 passed。带规模日志的一次
测试体 200.52s（2026-12-15 08:52:31Z–08:56:15Z，机器上有并行编译）。
这是迭代次数放大，不是多小时墙钟，不是 QUIC 真链路，也不改变默认中继。
详见 `docs/RELAY-SWITCH-GATE-EVIDENCE-20261215.md` 第 3b 节。

## QUIC 真链路墙钟 30 分钟（2026-12-15）

`crates/qfcore-e2e/tests/wallclock_quic.rs`，不是内存 `start_detached`。
`Server::start` 上两条 `run_client` 加上一条一直握着的
`Controller::connect`。空闲超时仍是 15 秒，没有为了让测试过关而加大。
churn 期间活连接基线是 3；保活控制端关闭后断言仍是 2（两条代理连接）；
代理任务中止后断言回到 0。测试通过，所以这三步断言都成立。
`connections_total` 是累计计数，不是活连接数。

命令：

```text
QFCORE_REQUIRE_UDP=1 QFCORE_WALLCLOCK_SECS=1800 QFCORE_WALLCLOCK_CYCLE_MS=5000 \
  cargo test -p qfcore-e2e --test wallclock_quic -- --ignored --nocapture --test-threads=1
```

2026-12-15 08:45:03Z–09:15:04Z，1 passed，1800.24s。收尾行：

```text
wallclock-quic done elapsed=1800s cycles=323 base_fd=Some(16) max_fd=Some(17)
base_rss_kib=Some(19856) max_rss_kib=Some(36888)
sessions_opened=324 sessions_closed=324 queue_dropped=0 DEVICE_BUSY=8
```

DEVICE_BUSY 8 次是恢复窗口里的预期拒绝。这是 30 分钟，不是多小时。
更早的 20 秒冒烟不能代替这一次。

## 透明模式墙钟 30 分钟（2026-12-15）

`crates/qfcore-e2e/tests/wallclock_transparent.rs`。服务器
`RelayMode::Transparent`，代理 `transparent_relay=true`，控制端
`set_transparent_relay(true)`。会话仍是内存管道，`ip_connection_count`
不因这些会话增加。这不是 QUIC 真链路。

命令：

```text
QFCORE_WALLCLOCK_SECS=1800 QFCORE_WALLCLOCK_CYCLE_MS=5000 \
  cargo test -p qfcore-e2e --test wallclock_transparent -- --nocapture --test-threads=1
```

2026-12-15 08:45:10Z–09:15:11Z，1 passed，1800.13s。收尾行：

```text
wallclock-transparent done elapsed=1800s cycles=333 base_fd=Some(11) max_fd=Some(11)
base_rss_kib=Some(18536) max_rss_kib=Some(21620)
sessions_opened=334 sessions_closed=334 queue_dropped=0 DEVICE_BUSY=334
```

DEVICE_BUSY 334 次是恢复停放窗内重试的预期拒绝，与既有内存墙钟同一形状。
fd 全程 11。这是 30 分钟，不是多小时。更早的 20 秒冒烟不能代替这一次。
默认中继没有改成透明。


# 透明中继切换门槛 8 项证据（2026-12-15）

门槛定义在 `docs/TRANSPARENT-RELAY.md` 的 “Default-switch decision (2026-12-15)”。各项下面的英文是该节原文。本文件不改写那八条，也不把默认中继切到透明。默认仍是终止式开发候选。

父提交：`26211bd8052fb9d1de144ad6b4bde8f19c2b0d86`。

本次运行环境：Linux x86_64（`Linux cursor 6.12.115+`），`rustc 1.100.0 (0ef1bc386 2026-11-09)`，`libprotoc 3.21.12`。没有 Windows 主机，没有物理显示器，没有隐私锁硬件，没有 QFRemote 账号服务，没有站长在场的生产 CA 仪式。

## 1. 真机验收

原文：Real-machine acceptance on the target Windows host: transparent session end-to-end (desktop/input/file/clipboard/audio), recovery re-exchange, revocation and lease-expiry teardown, service install/upgrade/rollback/uninstall, privacy-lock physical blanking confirmed.

**NOT_RUN。** 本环境是 Linux。`docs/QUALITY-GATES.md` 禁止用 Linux 结果宣称 Windows 真机通过。桌面、输入、剪贴板、音频、服务安装/升级/回退/卸载、隐私锁物理熄屏都没有目标 Windows 主机可以做。没有录屏、真机日志或物理熄屏记录。

## 2. Linux 与 Windows 的 CI 上 QUIC 透明端到端

原文：QUIC transparent e2e green in CI on Linux and Windows (not only in-memory transport).

**本机 Linux UDP 回环：PASS。CI：NOT_RUN。**

命令：

```text
QFCORE_REQUIRE_UDP=1 cargo +1.100.0 test -p qfcore-e2e --test end_to_end -- --include-ignored
```

`end_to_end_quic_transparent_relay` 与 `end_to_end_quic_loopback` 都实际执行并通过（不是 ignored）。同一次 `end_to_end.rs` 结果：9 passed，0 failed，0 ignored，约 5.08s。测试在 `crates/qfcore-e2e/tests/end_to_end.rs`。

这是本机回环，不是 GitHub Actions。本文件写完时，`feat/k-relaygate-fix` 的 Actions 运行尚未被观察到，所以 Linux CI 与 Windows CI 都记 **NOT_RUN**。不能把本机 PASS 写成 CI 绿。

## 3. 透明模式故障注入、放大 soak、多小时墙钟

原文：Fault-injection + soak suites green in transparent mode at amplified scale, plus one multi-hour wall-clock soak with resource baselines returning to zero.

**默认规模：PASS。放大迭代：见 3b，PASS（不是多小时）。多小时墙钟：NOT_RUN。**

命令（环境变量未设置，因此是源码里的默认规模）：

```text
QFCORE_REQUIRE_UDP=1 cargo +1.100.0 test -p qfcore-e2e --test soak2 -- --include-ignored
```

`crates/qfcore-e2e/tests/soak2.rs`：10 passed，0 failed，约 6.41s。其中透明模式：

| 测试 | 规模 | 结果 |
|---|---|---|
| `transparent_lease_expiry_stops_everything` | 既有故障重跑 | PASS |
| `transparent_revocation_tears_down` | 既有故障重跑 | PASS |
| `transparent_concurrent_abnormal_close_drains` | 既有故障重跑 | PASS |
| `transparent_file_upload_interrupted_then_resumed_clean` | 既有故障重跑 | PASS |
| `transparent_soak2_mixed_open_abandon_recover_cycles_return_to_baseline` | `QFCORE_SOAK2_CYCLES` 默认 12 | PASS |
| `transparent_soak2_abandon_flood_mixed_returns_to_baseline` | `QFCORE_SOAK2_ABANDONED` 默认 300；此形状不开会话数据面 | PASS |
| `transparent_soak2_concurrent_vanish_recover_return_to_baseline` | 设备默认 4，轮次默认 2 | PASS |

弃连洪泛只证明透明模式服务器在“连上即弃”之后回到基线，不证明密封数据面。混合轮次和并发恢复会走密封数据面，并在每轮断言会话、设备 busy、per-IP、opened==closed、health 回到基线。这是默认规模，不是放大。

放大（把上述环境变量调大）和多小时墙钟 soak **没有跑**。`docs/SOAK-AUDIT.md` 写明 CI 默认规模不能代替多小时墙钟。本次 soak2 合计约 6 秒，不能记成多小时，也不能记成资源基线在多小时后回到零。

### 3b. 放大迭代补跑（2026-12-15，本分支）

父提交仍是集成头 `e3c5826ed6dc1d28d13168d4e1e49cb7f7ba3aa3` 之上的本分支改动。工具链：`rustc 1.99.0`，`cargo 1.99.0`，`libprotoc 29.3`，`Linux 6.12.8`。这是内存会话（`start_detached` / `Session::pair_memory`），不是 QUIC 真链路，也没有设 `QFCORE_REQUIRE_UDP`。没有把默认 `RelayMode` 改成透明。

命令：

```text
QFCORE_SOAK2_CYCLES=48 QFCORE_SOAK2_ABANDONED=1200 QFCORE_SOAK2_DEVICES=16 QFCORE_SOAK2_ROUNDS=8 \
  cargo test -p qfcore-e2e --test soak2 -- --test-threads=1 --nocapture
```

相对源码默认（12 / 300 / 4 / 2）大约是周期与弃连的 4 倍、并发设备的 4 倍、轮次的 4 倍。测试自己打印了解析后的规模（两套形状都吃到了环境变量，不是只跑了默认）：

```text
soak2-scale abandon transparent=false abandoned=1200
soak2-scale concurrent transparent=false devices=16 rounds=8
soak2-scale mixed transparent=false cycles=48
soak2-scale abandon transparent=true abandoned=1200
soak2-scale concurrent transparent=true devices=16 rounds=8
soak2-scale mixed transparent=true cycles=48
```

结果：10 passed，0 failed，0 ignored，测试体 200.52s（2026-12-15 08:52:31Z–08:56:15Z）。同一命令在加上规模日志之前另跑过一次，10 passed、测试体 62.79s（08:48:31Z–08:51:33Z，当时机器没有这四路并行编译）。以打印了规模的这一次为准。200 秒是这次进程的墙钟，含并行编译争用，不是多小时 soak。

弃连洪泛仍不开数据面。混合周期与并发恢复走了密封/终止两套形状，并在每轮回到基线（断言在测试里，本次没有失败）。

仍是 **NOT_RUN**：多小时（>30 分钟）墙钟；Windows 真机；GitHub Actions；历史二进制混合版本；运行中热切换。30 分钟墙钟是另一条证据线，不由这次迭代放大代替。


## 4. P0-01 正式身份/权威资格

原文：Formal identity/authority qualification (P0-01): account session binding so the device key the controller verifies against is not solely server-registry trust.

**NOT_RUN。资格未满足。**

`docs/ACCOUNT-AUTHORITY.md` 写明：`SignedTokenAccountAuthority` 是适配层；真实 QFRemote 账号服务的公钥配给、令牌发行与撤销推送尚未接线；P0-01 正式资格仍待真实服务端联调，不因适配层自动关闭。本环境没有该账号服务，无法做这项资格证明。未把适配层单元测试写成资格通过。

## 5. 生产 TLS 与真实 CA

原文：Production TLS with a real CA and certificate issuance wired into the binaries (no test TLS on the data path).

**NOT_RUN。**

`docs/PRODUCTION-TLS.md` 的现状仍是：库与 `qfcore-ca` 工具链在，三个二进制未改走 `ProductionTlsConfig`，真实根/中间/叶子仪式未执行，须站长在场。`crates/qfcore-server/src/bin/qfcore-server.rs` 仍使用 `TestTls`。本次不生成冒充生产的 CA，不改数据面。

## 6. 正式契约对齐

原文：Formal contract alignment: transparent relay written into the frozen contract by a formal decision, not by this doc.

**NOT_RUN。决定不存在。**

冻结契约 `docs/TRANSPORT-RELAY-CONTRACT-v1.md` 中没有 QFTE、也没有这次默认切换决定。本次没有修改该契约，也没有另立正式决定把阶段 3 的透明中继写进冻结契约。`docs/TRANSPARENT-RELAY.md` 不能代替那份决定。

## 7. 混合版本：明确 REJECT / relay_mode_mismatch

原文：Mixed-version behaviour proven: old terminating-only peers get an explicit REJECT/`relay_mode_mismatch`, never a silent black hole or plaintext downgrade.

**本机 PASS，范围如下。** 证据测试在 `crates/qfcore-e2e/tests/end_to_end.rs`，与第 2 节同一次 `end_to_end.rs` 运行，三项都 ok：

| 测试 | 观察到的结果 |
|---|---|
| `transparent_mismatch_fails_closed` | 透明服务器 + 密封控制端 + 未开透明的代理。`open_session` 在 5 秒内失败（短于 10 秒密钥交换超时）。错误文本含 `transparent key exchange rejected (1)`，`1` 是 `REJECT_MODE_MISMATCH`。不是 timeout。代理输入注入次数为 0。 |
| `terminating_controller_plaintext_is_relay_mode_mismatch` | 透明服务器 + 两端都未开透明。明文按键未注入。`Session::recv_closed_notice` 读到的原因是 `relay_mode_mismatch`。`active_sessions` 为 0。 |
| `sealing_agent_rejects_terminating_controller_plaintext` | 透明服务器 + 密封代理 + 未开透明的控制端。同样：明文未注入，关闭原因是 `relay_mode_mismatch`，会话数为 0。 |

“旧对端”在这里是当前二进制把 `transparent_relay` 设为 false，不是另一次检出的历史构建。仓库对混合版本的定义就是这个配置（同文件阶段 3：未开透明的代理对 OFFER 回 REJECT）。用历史提交另编一个对端二进制：**NOT_RUN**。没有把这次结果写成所有历史版本都已证明。

控制端普通请求路径会故意跳过 `SESSION_CLOSED`（避免上一个会话的通知污染下一次请求）。关闭原因用 `Session::recv_closed_notice` 读取服务器已经发出的那条通知。这个读取不改变中继判定。

## 8. 用配置切回终止式，在途会话失败关闭

原文：Rollback switch rehearsed: flipping back to terminating by config alone, with in-flight sessions failing closed.

**进程重启演练：PASS。运行中热切换：NOT_RUN。**

测试：`rollback_config_restart_in_flight_fails_closed`（同上一次 `end_to_end.rs` 运行，ok）。

观察到的事实：

- `ProductConfig::parse_file`：`transparent_relay = true` 为开，`false` 为关，文件里没有这个键时保持关。
- 服务器没有产品配置键。二进制只在启动时看 `--transparent-relay`（`crates/qfcore-server/src/bin/qfcore-server.rs`）。测试用同一个布尔映射到 `RelayMode`。`ServerConfig.relay_mode` 只在启动时写入，没有运行中的 setter。因此“进程不重启、只改配置文件就热切换” **NOT_RUN**：没有这个控制面。
- 透明三端开会话，一枚按键已注入。然后 `ServerHandle::shutdown`（应用配置的办法是停进程再拉起）。之后不再有按键注入；`active_sessions` 为 0；在途会话收到的关闭原因是 `server_shutdown`。
- 用关掉的配置新起一台服务器，拿旧 `session_id` 与恢复令牌调用 `recover_session`：`RECOVERY_DENIED`，文本含 `closed or unknown`。旧会话没有变成新服务器上的明文会话。
- 新的终止式服务器上，仍请求密封的控制端被拒绝，错误文本含 `transparent key exchange rejected (1)`，且没有留下会话。
- 再起一组全新的终止式进程（配置为关）：新 `session_id` 与旧会话不同，桌面首帧之后的按键被执行，注入次数为 1。

在途会话的关闭原因是进程停止时的 `server_shutdown`，不是一条“热切换模式”的新原因。没有把这次演练写成默认已经切回、或已经切到透明。

## 未改动的门禁

- 默认 `RelayMode` 仍是 `TerminatingDevCandidate`。
- 八条门槛的通过条件没有放宽。
- `docs/TRANSPORT-RELAY-CONTRACT-v1.md` 未改。
- 未部署。

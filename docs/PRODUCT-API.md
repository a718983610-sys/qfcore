# QFCore 产品 API（P1-15 产品适配）

登记依据：总裁决 QFCORE-KERNEL-TOTAL-REVIEW-20261212-001 P1-15。
QFRemote 产品代码只对接本页稳定面，不直接依赖线缆类型。稳定面由
`qfcore_protocol::product::PRODUCT_API_SURFACE` 钉住，快照测试逐项核对
本页；改名/删除条目即产品破坏性变更，须同步改快照与本页。

**P0-01 未关**：尚无真实生产账号权威。`AccountAuthority::authorize_account`
与 `AccountAuthority::validate_session` 是预留接口（会话形态对齐
QFRemote 账号会话：账号 id + 会话 id + 有效期）；默认实现
`UnprovisionedAccountAuthority` 一律以
`ACCOUNT_AUTHORITY_UNPROVISIONED` 拒绝。`LabAccountAuthority` 为内存
实验室实现（显式供应会话才放行、过期/撤销失败关闭），仅供测试与
staging，不连生产账号系统、不冒充生产鉴别。服务器侧同名接口见
`qfcore-server::AccountAuthority`。不得把测试身份当账号鉴别，
不得为绕过而伪造账号会话。`--test-keys` 仅开发（debug 构建 +
`QFCORE_DEV_MODE=1` + 显式标志，release 一律拒绝，见 P0-03）。

## 稳定面条目

| 条目 | 说明 |
|---|---|
| `ProductClient::list_devices` | 设备列表（id/名称/平台/在线/忙碌/能力），同时发布 DeviceList 状态事件 |
| `ProductClient::open_session` | 按最小权限能力开会话；拒绝保留服务器稳定错误码；成功发布 SessionOpened |
| `ProductClient::reconnect_session` | 断线后自动重建 QUIC 连接并按冻结的 3 次 / 1s、2s、4s 上限恢复同一会话（新代次）；成功发布 SessionOpened，永久拒绝不重试 |
| `ProductClient::capabilities` | 能力查询（见能力目录） |
| `ProductClient::error_codes` | 稳定错误码目录（见错误码） |
| `ProductClient::subscribe_state` | 状态订阅（有界 128、丢旧计数，发布方不阻塞） |
| `ProductConfig::resolve` | 统一配置解析（优先级见下） |
| `capability_catalog` | 能力目录纯函数 |
| `error_code_catalog` | 错误码目录纯函数 |
| `StateHub::subscribe` | 状态总线订阅入口 |
| `run_first_run` | 首次运行向导（生成身份/登记交接/自检） |
| `AccountAuthority::authorize_account` | 账号权威预留接口（P0-01 未关，默认实现一律拒绝） |
| `AccountAuthority::validate_session` | 账号会话校验接口（实验室实现显式供应才放行） |

实现：`qfcore-controller::product::ProductClient`；
配置/目录/状态/向导：`qfcore-protocol::product`。

## 统一配置

优先级（高→低）：**CLI > 环境变量 > 配置文件 > 默认值**。
`ProductConfig::resolve(file_text, env, cli)` 为纯函数；
`resolve_from_process` 读真实环境与 `--config <path>` 指定文件
（显式文件缺失即报错，不静默忽略）。

配置文件 `key = value`（`#` 注释，无分节、无密钥——凭据永不进此文件），
未知键拒绝（防拼写错误静默丢设置，如白名单根）：

| 键 | 环境变量 | CLI（agent/controller） | 默认 |
|---|---|---|---|
| `server` | `QFCORE_SERVER` | `--server` | 无（须指定） |
| `account_id` | `QFCORE_ACCOUNT_ID` | `--account` | `acct-1` |
| `device_id` | `QFCORE_DEVICE_ID` | `--device-id` / `--device` | 向导生成 |
| `device_name` | `QFCORE_DEVICE_NAME` | `--device-name` | 无（agent 须指定） |
| `fps` | `QFCORE_FPS` | `--fps` | 60（1..=240） |
| `allow_read` | `QFCORE_ALLOW_READ` | `--allow-read`（可重复） | 空（默认拒绝） |
| `allow_write` | `QFCORE_ALLOW_WRITE` | `--allow-write`（可重复） | 空（默认拒绝） |
| `server_cert_der` | `QFCORE_SERVER_CERT_DER` | `--server-cert-der` | 无 |
| `test_keys` | `QFCORE_TEST_KEYS` | `--test-keys` | false（仅开发） |
| `mock` | `QFCORE_MOCK` | `--mock` | false（仅开发） |
| `transparent_relay` | `QFCORE_TRANSPARENT_RELAY` | `--transparent-relay` | false（终止式中继默认；三端都开才透明，模式不一致失败关闭） |

路径类多值在文件/环境中逗号分隔。布尔只认 `1/true/0/false`。

## 能力目录

`capability_catalog()` 按 proto 号序返回全部能力（名称/号/是否可授予）：
`view.desktop`、`input.keyboard`、`input.pointer`、`clipboard.read`、
`clipboard.write`、`file.read`、`file.write`、`automation.execute`、
`audio.listen`。剪贴板两方向与音频相互独立，按功能最小权限请求。
`automation.execute` 在 v1 永不可授予，目录中列出只为让产品界面解释
拒绝；请求它得到 `UNAUTHORIZED`，不是畸形帧。实际授予集以服务器凭据
与 agent 持续授权门为准，目录本身不授予任何东西。

## 错误码

`error_code_catalog()` = PROTOCOL-v1 §8 冻结 14 码（`AUTH_REQUIRED`、
`DEVICE_REVOKED`、`SESSION_EXPIRED`、`INPUT_NOT_READY`、`TRANSPORT_LOST`、
`FRAME_TIMEOUT`、`POLICY_DENIED`、`INCOMPATIBLE_VERSION`、`NONCE_REPLAY`、
`SEQUENCE_VIOLATION`、`LEASE_EXPIRED`、`RECOVERY_DENIED`、`FRAME_TOO_LARGE`、
`MALFORMED_FRAME`）+ 已登记 QFCT 扩展码
（`DEVICE_OFFLINE`、`UNAUTHORIZED`、`DEVICE_BUSY`、`AGENT_REJECTED`、
`REVOKED`、`REGISTRATION_DENIED`、`TIMEOUT`、`TRANSPORT`、`CONFIG`、
`SESSION_CLOSED`、`INVALID_INPUT`、`CAPTURE_UNAVAILABLE`、
`ENCODER_UNAVAILABLE`、`ENCODER_INIT_FAILED`、`ENCODE_FAILED`、
`ENCODE_OUTPUT_INVALID`、`BITRATE_UNSUPPORTED`、`FILE_IO_ERROR`、
`FILE_INTEGRITY_ERROR`、`FILE_TRANSFER_STATE`、`TRANSFER_INCOMPLETE`、
`CLEANUP_FAILED`、`FIRST_FRAME_TIMEOUT`、`SEQUENCE_EXHAUSTED`、
`CLIPBOARD_FORMAT_UNSUPPORTED`、`CLIPBOARD_UNAVAILABLE`、
`AUDIO_FORMAT_UNSUPPORTED`、`AUDIO_UNAVAILABLE`、`INPUT_UNCONFIRMED`、
`PLATFORM_UNSUPPORTED`、`CONFIG_INVALID`、
`ACCOUNT_AUTHORITY_UNPROVISIONED`、`ACCOUNT_SESSION_INVALID`、
`INTERNAL_ERROR`）。本清单与代码目录逐码对齐，由对齐测试锁定
（蜘蛛网 D-06/D-11，2026-12-14）。逐类型映射登记见
`docs/ERROR-CODE-MAPPING.md`。未知对端码被 controller 收容为
`POLICY_DENIED`，产品代码不信任未登记码。扩展码登记表单一来源为
`contract::REGISTERED_EXTENSION_ERROR_CODES`，产品目录直接引用
（蜘蛛网 B-17）。proto 哨兵 `ERROR_CODE_UNSPECIFIED` 永不上线、
不在目录内（B-10）：本地失败按家族编码，对端若发哨兵则收容为
`INTERNAL_ERROR`；`INTERNAL_ERROR` 也是握手层
本地内部失败的载体码（proto UNSPECIFIED + detail 前缀，接收方还原），
不可自动重试。

## 会话关闭

`ProductClient::close_session`（干净关闭）、
`ProductClient::disconnect_session`（ 突然断开）与
`ProductClient::note_session_closed`（服务端 SESSION_CLOSED
通知/传输丢失/恢复取代旧代次时登记）三路统一发布终态
`SessionClosed{device_id,generation}`，同代次恰好一次，
重复通知抑制（QFR-A01）。

## 状态订阅

`ProductState`：`DeviceList{online,total}`、`SessionOpened{device_id,
generation}`、`SessionClosed{device_id,generation}`、`SelfCheck{passed,warnings,
failed}`。载荷只有标识与计数，永不含凭据/令牌/文件内容。每订阅者
有界队列 128，满时丢最旧并计数（`StateSubscription::dropped`），
发布方永不被慢订阅者阻塞。

## 首次运行向导

`qfcore-agent init [--config-dir <dir>] [--server …] [--device-name …]
[--test-keys]` 或库函数 `run_first_run(dir, input)`：

1. 已有 `qfcore.conf` 则加载保留（身份跨运行稳定）；缺失则按覆盖项创建。
2. 缺 `device_id` 时用 OS CSPRNG 生成并落盘（写临时文件后 rename）。
   这只是标识，不是凭据；设备密钥来自供应/平台密钥库（P0-03），
   向导不发明生产密钥。
3. 登记交 `DeviceRegistrar`；现实现因 P0-01 拒绝，报告为警告，
   永不冒充已登记。
4. 自检：配置有效、身份存在、`--test-keys` 开发门、登记、账号权威。
   最强结论只有 `ready_for_development`；P0-01 关闭前不存在
   「生产就绪」状态。

## 画面节奏与会话结束

`fps` 是采集和编码的目标。未指定时使用 60，显式配置仍优先。调度从原定时刻推进，保留非整数毫秒的余数。长时间停顿后重新起算，避免对过期时刻连续抓屏。真实帧率受屏幕变化、采集后端、编码器、网络和控制端渲染能力影响。

FFmpeg 进程在同一配置下按流复用。编码输出通过本地 `tee` 先给出包的长度和时序，再读取对应的 H.264 数据。解码使用相同的本地分帧方式读取 BGRA。控制端只向本机 FFmpeg 追加访问单元分隔符。线上仍发送原有的访问单元，发送方不能控制命令行。缺参考帧、尺寸错误、子进程超时或输出不完整时，丢弃出错的解码状态并等待有效的关键帧。

新发送方在 `SESSION_CLOSE` 的原因字段后附会话 ID 和代次。服务端在同一把锁下核对连接归属和代次后结束会话，拒绝不完整的绑定。兼容仅含原因的旧消息时只能核对连接归属，双方升级后才有完整的防迟到保护。透明中继的控制与数据流可乱序到达。切换会话时清理已退役的数据，新的数据处理要等当前会话完成授权。断开、回收、撤销和输入释放仍走原来的收尾流程。

### 本地复测

从仓库根目录执行。需要可用的本地 UDP、protoc 和包含 libx264、H.264 解码器、tee 与 framecrc 的 FFmpeg。桌面示例在合成 BGRA 上交替刷新一块 64×64 区域，逐帧验证解码后的像素。首帧单列，稳态数据分别计时，不代表跨机端到端帧率。

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
QFCORE_REQUIRE_UDP=1 cargo test --workspace --locked --no-fail-fast -- --include-ignored --test-threads=2
QFCORE_REQUIRE_UDP=1 QFCORE_STRESS_REOPEN=1 cargo test --locked -p qfcore-e2e --test end_to_end quick_reopen_same_agent -- --exact
cargo run --locked --release -p qfcore-e2e --example desktop_media -- 1920 1080 90 decode
```

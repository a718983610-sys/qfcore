# QFCore 内核成品说明

状态：五块（server / agent / controller / session / allowlist）已接成
端到端可跑的成品，等待总裁决与全面检验。以下限制如实登记，未定项
不静默放宽。

## 架构

```
controller ──QUIC──► server (协调 + 中继) ──QUIC──► agent (被控端)
     │                    │                            │
     └──── QFCT v1 应用格式（qfcore-session::wire）─────┘
     └──── qfcore-session 通道层（control/desktop/input/file 四通道）
     └──── qfcore-protocol（凭据、握手、授权、白名单、文件清单）
```

- **通道层** `qfcore-session`：每条连接四条通道。control 可靠有序，
  desktop 有界丢旧保新，input/file 可靠背压。生产走 QUIC（每通道一
  条双向流）；测试可用内存传输 `Session::pair_memory`。
- **应用格式** QFCT v1（`qfcore_session::wire`）：三端唯一线格式。
  session tag = QFCT type 号；协议握手 Envelope 走 control 通道保留
  tag 100。消息表见 wire.rs 模块文档。
- **server** `qfcore-server`：设备注册（单次挑战 + COSE ES256 设备
  证明）、心跳在线/离线、会话撮合（授权凭据签发并验签、agent 确认、
  错误码 DEVICE_OFFLINE / UNAUTHORIZED / DEVICE_BUSY / REVOKED /
  AGENT_REJECTED）、三通道消息级中继（令牌桶限速、干净 teardown、
  SESSION_CLOSED 通知两端）。
- **agent** `qfcore-agent`：截屏 trait + Mock（Windows DXGI 后端未
  验证）、XOR 差分 + op-RLE 编码（codec 1）、输入 trait + Mock +
  序号门、文件服务（清单分块位图、断点续传、哈希校验）、隐私锁
  六态（模型在 protocol）、注册/心跳/会话全流程。桌面/输入/文件
  流量在协议握手凭据验证通过前一律不放行。
- **controller** `qfcore-controller`：连 server 鉴别、设备列表、开
  会话、桌面帧解码（丢帧检测 + 关键帧请求）、输入多屏/DPI 换算、
  文件列目录/下载续传/上传哈希校验、CLI 三子命令。
- **白名单** `qfcore-protocol::path_policy`：默认拒绝、读/写根分离、
  Windows 语义字符串校验、canonicalize 解析、链接逃逸单列
  PATH_LINK_ESCAPE。agent 文件服务已接入：列目录/下载走 check_read
  语义、上传走 check_write 语义。

## 三端怎么跑（开发模式，test keys）

```bash
# 1. server：生成自签证书并落盘供两端钉扎，allow 授权 alice 控制 dev-1
cargo run -p qfcore-server -- --listen 127.0.0.1:4433 --test-keys \
  --cert-out /tmp/qfcore-server-cert.der \
  --allow alice=dev-1:view,input,file

# 2. agent：mock 后端（Linux）或 Windows 真后端；文件根默认拒绝，
#    必须显式给 --allow-read / --allow-write（或 --root 两者同根）
cargo run -p qfcore-agent -- --server 127.0.0.1:4433 \
  --device-name "Desk PC" --device-id dev-1 --test-keys --mock \
  --server-cert-der /tmp/qfcore-server-cert.der \
  --allow-read /srv/share --allow-write /srv/share

# 3. controller：列设备 / 连桌面 / 传文件
cargo run -p qfcore-controller -- list-devices \
  --server 127.0.0.1:4433 --account alice --test-keys \
  --server-cert-der /tmp/qfcore-server-cert.der
cargo run -p qfcore-controller -- connect \
  --server 127.0.0.1:4433 --account alice --device dev-1 --test-keys \
  --server-cert-der /tmp/qfcore-server-cert.der
```

生产形状：server 用 `--cert-der` / `--key-der` / `--issuer-seed-file`
（`--print-issuer-pubkey` 打印发放用公钥，`--print-cert-pin` 打印证书
SHA-256）。agent/controller 用 `--provision-file` 加 `--server-cert-der`
即可不带 `--test-keys` 运行，见 [PROVISIONING.md](PROVISIONING.md)。
`--test-keys` 与 `--provision-file` 互斥。这不代替真实 CA 仪式。
带 `account_token` 时控制端把它放进 `AUTH_REQ`，由服务器验签。

## 端到端证据

`crates/qfcore-e2e`：内存传输版与 QUIC 回环版共用同一
`exercise_flow` 函数，断言逐字相同：注册、列表、未授权/离线拒绝、
开会话+握手、桌面关键帧解码+第二帧、输入落入 agent mock、文件
列表/下载/下载续传（只传缺失块）/上传/上传续传、白名单外路径
拒绝、干净关闭。内存版本地真跑；QUIC 版默认 `#[ignore]`
（NOT_RUN），CI 真跑（见下）。

## 测试执行真实性（P0-18）

UDP/QUIC 测试默认 `#[ignore]`，本地 `cargo test --workspace`
报告为 ignored / NOT_RUN，**不计入 passed**。2026-12-14 在
`feat/k-construction-fix`（Rust 1.100.0）实测：

- 默认范围：679 passed / 0 failed / 63 ignored
- CI 范围（`QFCORE_REQUIRE_UDP=1 cargo test --workspace --locked -- --include-ignored`）：742 passed / 0 failed / 0 ignored

63 个 ignored 在 CI 范围里全部真跑并计入上面的 742，不是跳过算过。
UDP 不可用时探针直接 panic 失败。更早的「503 passed / 59 ignored」
是总裁决前的历史口径，不再描述当前工作树。

## CI（P0-19）

`.github/workflows/ci.yml`：push 分支过滤含 `feat/k-*`；Linux
fmt/clippy/test（含 UDP 真跑）、sim、gitleaks、Linux Release
构建；Windows job（windows-latest）编译+测试全 workspace，
`cfg(windows)` 后端至少在 CI 编译过。CI 是否已绿以 GitHub
Actions 实际运行为准，本地不冒认 CI-PASS。

## 已知限制与 TODO（如实登记）

- **Windows 后端未验证**：DXGI 截屏、SendInput、熄屏原始 FFI，
  `#[cfg(windows)]` 隔离；CI 已加 windows-latest 编译+测试 job，
  但真机截屏/输入/DPI/锁屏行为仍未验证，CI 绿前连编译都不算过。
  多屏物理热插拔未执行（见 `docs/DISPLAY-HOTPLUG-LAB.md`）；模拟拔插
  与 OS 拓扑回执都不能记成物理热插拔通过。
- **TLS/ALPN**：ALPN 已全仓冻结值 qfcore/1，证书钉扎与发放接口已落地；生产 CA 真证书、PEM 加载、客户端证书策略待产品侧定 CA。
- **密钥 provisioning**：agent/controller 通过 `--provision-file`
  拿到 issuer 公钥和服务器证书钉扎后可以不带 `--test-keys` 运行；
  设备钥匙走平台钥匙库（Windows DPAPI，机器范围）。真实 CA 发证
  仍未完成。控制端 provisioning 里的 `account_token` 进入
  `AUTH_REQ`，服务器按钉扎公钥验签（kid、签名、有效期、撤销）；
  自报 `account_id` 与令牌账号不一致即拒绝。文件加载时的形态校验
  不再是唯一检查。`--test-keys` 不带令牌时账号仍是自报。
- **账号鉴别**：出示账号令牌时身份来自验签结果，不再采信自报账号。
  无令牌时 account_id 仍为自报、靠 authorizer 把关。设备准入
  （门禁）仍是 `SessionAuthorizer`，令牌里的设备绑定不代替它。
  真实 QFRemote 的发行与撤销推送仍在账号服务；服务器用
  `--account-pubkey` 钉扎验签公钥，验签本身不发起网络调用。
- **注册表**：未设 `ServerConfig::state_path` 时只在内存，重启丢
  注册；设了路径则注册与撤销落盘（坏文件启动失败关闭）。跨节点
  共享撤销仍未做（正式资格，未推进生产）。
- **租约**：agent 每 10 秒 `LEASE_RENEW_REQ`，服务端单次授予不超过
  30 秒；到期 agent 自行停会话。真网断租、真机恢复不在本次
  开发测试里，不算通过。
- **中继**：默认仍是终止式开发候选，server 可读中继内容，不宣称
  端到端加密。透明模式（`RelayMode::Transparent`）可选：端点
  X25519，CONFIRM/ACK 用共享密钥 HMAC，模式不一致明确拒绝
  （`relay_mode_mismatch` / QFKX REJECT）。默认未切换，阶段 4
  与正式契约对齐未做。
- **白名单对象授权（P0-16 已整改）**：打开后按句柄最终路径＋
  文件身份复核（Linux `/proc/self/fd` 已测；Windows
  `GetFinalPathNameByHandleW` FFI 已实现、未验证），校验后替换/
  移动/删除对象、预埋符号链接均拒绝；读写根分离校验。
- **续传身份绑定（P0-17 已整改）**：传输绑定清单内容哈希、账号/
  设备、读写权限、会话与代次、目标对象身份；取消/撤销/会话结束/
  断线即终态（临时文件清除、id 墓碑，恢复拒绝）；恢复时已确认
  块逐块复哈希。跨会话上传续传不支持（新会话须新 transfer id
  重传）；下载续传为控制端状态＋清单身份校验。
- **桌面编码**：codec 1 为 XOR 差分 + op-RLE 无损编码；codec 2 为
  H.264 Annex-B（系统 ffmpeg：硬件编码器实际吐出 IDR 才选用，
  否则 libx264，再否则 DiffRle，降级写入选择记录）。无 GPU 或
  ffmpeg 时不得写成硬件编码。大帧分块/瓦片编码 TODO。
- **控制面 wire schema**：QFCT v1 未入 proto，待 schema 线冻结。
- **剪贴板（P1-06 已整改）**：QFCT 37–40 走文件通道（集成顺延：33–35 恢复、36 媒体分块），读写独立
  能力（`clipboard.read`/`clipboard.write` 分别授予、分别拒绝）；
  文本（256 KiB）、PNG 图片（768 KiB）、文件列表（编码 256 KiB /
  256 条 / 路径 4 KiB）三格式跨端传输已实现，同能力门、同校验
  （超限 `FRAME_TOO_LARGE`、畸形 `MALFORMED_FRAME`、未知格式
  `CLIPBOARD_FORMAT_UNSUPPORTED`，大内容走文件传输）；后端不可用
  `CLIPBOARD_UNAVAILABLE`。agent trait＋Mock 已测，Windows
  CF_UNICODETEXT / 注册 PNG 格式 / CF_HDROP FFI 已实现、未验证
  （CI 仅编译）。

## 资源预算（P1-01 登记，2026-12-12 整改）

所有事件/通知通道有界，满时策略明确，不靠消费者自觉：

- **session 生命周期事件**：每 session 上限 128 条
  （`SessionConfig::event_capacity`）。满时先淘汰最旧非关键事件
  （通道开关、超限拒绝等诊断类），关键事件（Opened/TransportLost/
  Recovering/Closed/InputDiscarded/ReleaseLogicalKeys）只在队列
  全为关键事件时才淘汰最旧一条；淘汰/丢弃计数经
  `Session::dropped_events` 可见，生命周期真相另由
  `Session::state` 同步维护，不依赖消费者排空。
- **agent 控制收件箱**：64 条，满时泵停读控制通道、背压传导到
  对端有界发送队列。
- **agent 握手收件箱**：16 条，满时丢弃多余握手帧（握手失败
  关闭），不阻塞 runner、不无界增长。
- **server**：无无界通道（watch/oneshot 天然有界）；会话资源
  关闭分 Active/Closing/Draining/Released，排空完成前设备保持
  busy、不报可用（P0-12）。
- **agent 清理**：关闭决定唯一、新操作立即停；输入释放/隐私
  恢复/文件取消逐项登记账本，部分失败保留责任与恢复方式，
  重试只补失败项（P0-13）。

## 2026-12-26 内核深优化

见 [KERNEL-OPT-20261226.md](KERNEL-OPT-20261226.md)。该轮把已验证凭据绑定到
Agent 实际接受的 OFFER、续租重查动态 `SessionAuthorizer`、未知输入效果
fence 为 `INPUT_UNCONFIRMED`、下载不误覆盖远端同名本地文件、恢复后重绑
下载代次、提交时重读磁盘整文件哈希、上传幂等重放绑定原目标目录，并新增
`Controller::reconnect_session` / `ProductClient::reconnect_session` 的
有界自动重连（3 次、1s/2s/4s）。Windows 原生真机、多机弱网与生产资格
仍按本文件及 KERNEL-OPT 文档所列边界保持未验证。

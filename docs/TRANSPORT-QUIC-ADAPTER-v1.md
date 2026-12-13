# QFCore QUIC 传输适配器 v1（Sprint 03 L4）

独立 crate：`crates/qfcore-transport`。只证明一件事：两端能用真实 UDP
套接字建立 TLS 1.3 QUIC 通道、收发定长帧、优雅关闭、超时。**不接入
生产远控，不授予任何远控能力。**

## 锁定版本（以 `Cargo.lock` 为准）

| 角色 | 锁定版本 | 备注 |
|---|---|---|
| 第一实现 | quinn **0.11.12**（`=` 精确锁定；同代 quinn-proto 0.11.19 由 quinn 依赖解析） | QFCORE-G2-001 §三 / SPRINT-02-MODULE-ADMISSION |
| 指定回退 | s2n-quic **1.91.0** | 未接入；切换面限定在本适配器内部，须另行评审 |
| 异步运行时 | tokio 1.54.1 | quinn 的 runtime-tokio 后端 |
| TLS | rustls 0.23.46（ring） | 与 quinn 0.11 同代，配置类型一致 |
| 实验证书 | rcgen 0.14.10 | 仅生成 TEST-ONLY 自签证书 |

## 硬线 R-0：v1 控制通道禁用 0-RTT

- 客户端配置：`enable_early_data = false`（显式设置，见
  `crates/qfcore-transport/src/tls.rs`）。
- 服务端配置：`max_early_data_size = 0`（显式设置）。
- 证据两层：配置层单元测试（`tls.rs` 内）＋行为层负向测试
  （`tests/s03_quic.rs::zero_rtt_not_offered_after_prior_session`：
  首次完整会话拿到恢复票据后，第二次连接的 `into_0rtt` 仍报告
  `NotOffered`；另有对照测试证明该探针在开启 early data 时确实能
  检测到 0-RTT，从而排除“探针本身失灵”的假阴性）。
- 唯一调用 `into_0rtt` 的路径是 `QuicEndpoint::try_0rtt`（TEST-ONLY
  观测用）；正常连接路径 `QuicEndpoint::connect` 永不调用它。

本文档只记录代码层面的 R-0 落地；ADR-005 本身仍 OPEN（改判权在
GPT），不得据此声称仓库已冻结该硬线。

## 通道与帧

- 通道类型：**回环 UDP（127.0.0.1，临时端口）**，双进程示例见
  `crates/qfcore-transport/examples/quic_loopback_dual_process.rs`。
- TLS：实验用自签证书，现签现用，CN 为 `QFCORE-TEST-ONLY`，SAN 为
  `localhost` / `127.0.0.1`；客户端只信任该一张证书（无系统根、无
  `dangerous()` 绕过）；ALPN 现为正式值 `qfcore/1`（实验值 `qfcore-test-v1` 已退役，仅负测保留）。
- 帧格式：4 字节大端长度前缀＋载荷（裸 Envelope）；空帧拒绝，载荷
  超过 `MAX_ENVELOPE_BYTES`（1,048,572）拒绝，长度前缀先校验再分配
  载荷缓冲。冻结规则是 `4 + L <= 1_048_576`（PROTOCOL-v1 §2.2）：
  线缆总帧上限 `MAX_WIRE_FRAME_BYTES`（1,048,576，含前缀）与裸
  Envelope 上限 `MAX_ENVELOPE_BYTES`（1,048,572）是两个名字、两个
  值，不得混用（Sprint 04 L1 修订 2：旧单常量 `MAX_FRAME_BYTES` 已
  删，它曾把 1,048,576 当载荷上限、实际放行 1,048,580 线缆字节）。
  两常量与协议层的 `MAX_MESSAGE_BYTES`／`MAX_ENVELOPE_BYTES` 同值，
  在本 crate 内独立声明，以便与 Sprint 02 握手／帧解析层解耦。
- 超时：握手超时由适配器层强制（`connect` 的 `handshake_timeout`
  参数）；空闲超时由 quinn `TransportConfig::max_idle_timeout` 执行，
  默认值 **15 秒**（X-12，见下）。

## 与 prost 线的接口（单次 LP4，冻结）

适配器只搬运不透明字节。冻结的连接方式只有一条（Sprint 04 L1
修订 3，QFCORE-G2-002 §二）：

```text
Envelope::encode_to_vec()            // 裸 Envelope，无前缀
  → QuicSendStream::send_frame()     // 传输层加唯一一次 LP4
  → QUIC 网络
  → QuicRecvStream::recv_frame()     // 剥掉唯一一次 LP4
  → proto::decode_trusted_envelope() // 裸 Envelope 安全解码入口
```

`proto::encode_frame` 的完整输出（LP4 + Envelope）绝不能交给
`send_frame`——它已带前缀，再经传输层会造成双重前缀。双重前缀
在接收端被拒绝（`decode_trusted_frame` 报 `MALFORMED_FRAME`；
裸入口 `decode_trusted_envelope` 收到带前缀字节同样拒绝；冻结
选择是接收端拒绝，传输层不嗅探载荷）。裸解码入口执行与完整帧
入口相同的大小检查：外层 `MAX_ENVELOPE_BYTES`（1,048,572）与内
层 Control 64 KiB 子限值（`CONTROL_PAYLOAD_MAX_BYTES`）。一次一帧
用一个双向流；并发帧用并发流（quinn 在同一连接上多路复用）。
Schema 变化不碰本 crate，传输变化不碰 schema。

## K-01：端点证书与设备身份绑定（Sprint 04 L3 落定）

落定方式：**同一密钥对（same keypair）**——端点证书的公钥就是
该设备的长期身份密钥（ECDSA P-256，ADR-004）。备选的“背书”方式
（设备身份密钥签名一个独立的 TLS 密钥）被否决：它是新的协议面，
而同一密钥对是最强、最容易验证的绑定。

- TLS 层：客户端只信任该一张证书（实验期精确证书 pinning），因此
  TLS 握手本身已保证对端出示的证书就是登记的那一张。
- 业务层：控制器在 `run_controller_handshake` 前核对
  `ControllerParams.tls_cert_kid`（该证书公钥的 kid，即未压缩公钥
  点的 SHA-256）是否等于已验证设备身份的 kid；不等则在任何证明
  校验之前以 `POLICY_DENIED`（detail 注明 K-01）拒绝。没有 TLS
  证书的通道（如回环 TCP）传 `None`，跳过此检查。
- 实验签发：`TestTls::generate_for_device_key(pkcs8_der)`
  （`crates/qfcore-transport/src/tls.rs`）从设备 P-256 密钥的
  PKCS#8 DER 直接签发证书；`QuicConnection::peer_identity_der()`
  返回对端实际出示的证书 DER，供测试证明“出示的就是 pin 的那张”。
- 证据：`tests/s04_quic_handshake.rs::s04_q11a_k01_matching_cert_key_passes`
  （匹配通过）与 `s04_q11b_k01_other_cert_key_refused`（证书由另一
  密钥签发 → `POLICY_DENIED`，注明 K-01）。本地沙箱 UDP 受限时两
  测试均 SKIP，实证以 CI 为准。
- 诚实边界：实验用精确证书 pinning，下“出示证书 DER 等于登记证书
  DER”等价于 SPKI 相等；生产环境须从出示的证书链中提取 SPKI 再
  比较 kid，不得把“DER 相等”当成生产断言。
- 契约同步：`docs/TRANSPORT-RELAY-CONTRACT-v1.md` §四.1 K-01 与
  §八.2 项 4 已改为 SETTLED（本方式）。

## X-12：QUIC 空闲超时 max_idle_timeout = 15 秒（Sprint 04 L3 落定）

取值：**15 秒**（`crates/qfcore-transport/src/lib.rs` 的
`DEFAULT_MAX_IDLE_TIMEOUT`；`transport_config(None)` 的默认值，
替代 quinn 默认 30 秒；显式传入的值不受影响）。

依据（ADR-007 的数字）：租约 30 秒、续期节奏 10 秒、恢复退避
1s／2s／4s。15 秒是租约的一半——单向失效在租约还剩 ≥15 秒时即被
检出，留出恢复时间；又是续期节奏的 1.5 倍——正常续期的会话永不
触发（5 秒抖动／丢包余量）。≥租约的值会让 `LeaseExpired` 抢在
`TransportLost` 之前；≤续期节奏的值会杀死安静但健康的会话。
quinn-proto 0.11.19 没有公开的取值 getter（字段为 `pub(crate)`，
只有 setter；quinn 默认 30,000 ms，RFC 9308 §3.2），因此默认值用
行为证明：`tests/s04_quic_handshake.rs::s04_q14_default_idle_timeout_is_15s`
（默认配置、无流量、双向均 `TimedOut`，耗时 ∈ [14s, 25s)）。
单元测试 `tls.rs::default_idle_timeout_is_15s_x12` 锁定该默认值。

注意：本值是 QUIC 传输层空闲超时，不是 ADR-007 应用层计时器
（租约 30 秒、空闲 120 秒）——两者独立运行，传输层事件不得重置
或延长应用层计时器（契约 U-05）。中继分配空闲超时（60 秒，L-03）
也不受本值影响。契约同步：`docs/TRANSPORT-RELAY-CONTRACT-v1.md`
§五 X-12 与 §八.2 项 10 已改为 SETTLED（本值）。

## E8：QUIC 弱网矩阵重验（Sprint 04 L4）

Sprint 03 L5 的弱网矩阵（12 类场景，TCP 实验通道 PASS）在真实
QUIC 路径上重跑：`tests/s04_quic_weaknet.rs`（E8-Q-W1…W12＋交叉
2 项＋真实通道 1 项，共 21 项），损伤模型与种子、参数与 Sprint
03 完全相同，每帧交付前先过真实 QUIC 双向流回显
（`WeaknetHarness::deliver_due_via_wire`），三项超出通道模型
的传输层实证：

- 黑洞长于空闲超时即杀连接：W8（显式 2 秒超时）与 W8b（冻结
  默认 15 秒，X-12）均在两端观测到 `TimedOut`，恢复须建新 QUIC
  连接＋重鉴别（代次＋1），旧代帧 `RECOVERY_DENIED`。
- 接口切换（W11）：旧 QUIC 连接优雅关闭（服务端观测
  `ApplicationClosed`），新端点＋新连接＋重鉴别，旧路在途帧作废。
- 真迁移（W12）：`QuicEndpoint::rebind`（新增，quinn 0.11
  `Endpoint::rebind` 的薄封装）把客户端点换到新 UDP 套接字后，
  同一连接继续承载流量，服务端在同一连接上先后观测到新旧两个远
  端地址（quinn-proto 服务端迁移默认允许，`ServerConfig.migration`
  为 `true`）；会话层仍须重鉴别，旧代帧拒绝。

工具边界（引用结论时必须带上）：损伤仍是故障通道之上的应用层
注入，不是内核 netem；QUIC 包级丢包恢复只被隐式锻炼（回显字
节相等断言）。W10 的 QUIC 修正：应用层数据报可丢而不影响已建
QUIC 连接上的控制帧，但 UDP 本身黑洞时 QUIC 无法建连
（`HandshakeTimeout`），控制通道同样不可用——Sprint 03 “控制通
道不依赖 UDP”只对 TCP 实验通道成立，不得引用于 QUIC。

## 环境门

本地沙箱禁 UDP 发送（seccomp，`send_to` 报 EPERM，Rust 最小程
序已证实，与 quinn 无关；TCP 回环正常）。集成测试先跑 UDP 可用
性探针，无 UDP 时打印 `SKIPPED` 并返回，不伪造通过；本地 SKIP
不是证据。权威运行是 GitHub Actions（ubuntu-latest，回环 UDP
正常），运行编号与逐项结果见交卷报告
`~/workspace/goals/qfremote-meshcentral/hidden_files/sprint-03-quic-report-20261122.md`。

## 不在范围内

中继实验、S-08B、会话授权、远控能力（输入注入／画面采集）一律
不在本适配器内；适配器内不得出现上述入口。

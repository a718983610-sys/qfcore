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
  `dangerous()` 绕过）；ALPN 为实验值 `qfcore-test-v1`。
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
  参数）；空闲超时由 quinn `TransportConfig::max_idle_timeout` 执行。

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

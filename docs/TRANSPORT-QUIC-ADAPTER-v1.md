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
- 帧格式：4 字节大端长度前缀＋载荷；空帧拒绝、超过 1 MiB 拒绝，
  长度前缀先校验再分配载荷缓冲。上限与 PROTOCOL-v1 §2.2 的
  `MAX_MESSAGE_BYTES`（1 MiB）一致，但在本 crate 内独立声明
  （`MAX_FRAME_BYTES`），以便与 Sprint 02 握手／帧解析层解耦。
- 超时：握手超时由适配器层强制（`connect` 的 `handshake_timeout`
  参数）；空闲超时由 quinn `TransportConfig::max_idle_timeout` 执行。

## 与 prost 线的接口

适配器只搬运不透明字节。prost 线的 Protobuf 帧（schema 在
`proto/qfcore/v1/`）编码成字节后经 `QuicSendStream::send_frame`
发送、对端经 `QuicRecvStream::recv_frame` 原样取出；传输层不解析
载荷。一次一帧用一个双向流；并发帧用并发流（quinn 在同一连接上
多路复用）。Schema 变化不碰本 crate，传输变化不碰 schema。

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

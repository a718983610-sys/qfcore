# 错误码映射登记（裁决 6.4 / P0-08）

登记依据：总裁决 QFCORE-KERNEL-TOTAL-REVIEW-20261212-001 §6.4、P0-08。
冻结协议文本不动；本表只登记实现层错误类型到 PROTOCOL-v1 §8 正式语义的映射。
§8 共 14 码：AUTH_REQUIRED、DEVICE_REVOKED、SESSION_EXPIRED、INPUT_NOT_READY、
TRANSPORT_LOST、FRAME_TIMEOUT、POLICY_DENIED、INCOMPATIBLE_VERSION、NONCE_REPLAY、
SEQUENCE_VIOLATION、LEASE_EXPIRED、RECOVERY_DENIED、FRAME_TOO_LARGE、MALFORMED_FRAME
（登记表 `qfcore_protocol::frame::PROTOCOL_ERROR_CODES`）。
`ERROR_CODE_UNSPECIFIED` 只标记本地失败、无 §8 语义；无 §8 含义可映射时
（文件 IO、采集/编码、服务器配置）作为已登记扩展码发送，接收方原样呈现、
不塌缩为 POLICY_DENIED（蜘蛛网 B-01/B-02，2026-12-13）。
身份拒绝、Closed 终态、租约到期、网络故障、序号错误、非法协议、文件失败
（授权/完整性/资源/IO）互不混用，无通用兜底桶。

## 帧解析终局纪律（P0-08）

- 长度在载荷分配前验证（transport LP4、session MessageDecoder、内存入口统一）。
- 单帧上限冻结 1 MiB；接收窗口有预算：解码器缓冲 ≤ 一帧上限，
  内存管道深度 `MEMORY_PIPE_CAPACITY` × envelope 上限，QUIC 流控同理。
- 本地发送超长 = 拒绝、通道存活（`SessionError::Oversize`）。
- 接收非法帧（超长/结构非法/hello 后置/序号零·重复·倒退·可靠通道缺口/
  未知 QFCT 类型/未知安全字段）= 终局协议违规：通道结束、
  `SessionEvent::ProtocolViolation` 传播协调器关闭对应责任、不交付、不丢弃续跑。
- 版本不兼容 = INCOMPATIBLE_VERSION，不降级。截断帧不交付（EOF 截断报错）。
- 已结束接收器不得回池给下一会话（server 回池前查 `is_ended`）。

## qfcore-protocol

| 类型 | §8 码 |
|---|---|
| FrameError::FrameTooLarge | FRAME_TOO_LARGE |
| FrameError::MalformedFrame | MALFORMED_FRAME |
| FrameError::PolicyDenied | POLICY_DENIED |
| FrameError::SequenceViolation | SEQUENCE_VIOLATION |
| FrameError::SessionExpired | SESSION_EXPIRED |
| FrameError::LeaseExpired | LEASE_EXPIRED |
| FrameError::IncompatibleVersion | INCOMPATIBLE_VERSION |
| FileTransferError::PathDenied（授权） | POLICY_DENIED |
| FileTransferError::HashMismatch/FileHashMismatch（完整性） | MALFORMED_FRAME |
| FileTransferError::InvalidFileName/InvalidManifest/ChunkOutOfRange/ChunkLengthMismatch（结构） | MALFORMED_FRAME |
| FileTransferError::IncompleteTransfer/Cancelled/AlreadyFinished（状态/资源） | SESSION_EXPIRED |
| FileTransferError::Io | ERROR_CODE_UNSPECIFIED（本地） |

## qfcore-transport `TransportError::protocol_code`

FrameTooLarge→FRAME_TOO_LARGE；MalformedFrame→MALFORMED_FRAME；
HandshakeTimeout→FRAME_TIMEOUT；Io/Connect/Connection/Tls/UnexpectedEndOfStream/
StreamClosed/ZeroRttRejected→TRANSPORT_LOST；
Certificate/InvalidValue→ERROR_CODE_UNSPECIFIED（本地配置）。

## qfcore-session

`SessionError::protocol_code`：Oversize（本地发送）→FRAME_TOO_LARGE；
ReservedTag/Malformed（本地构造）→MALFORMED_FRAME；
ProtocolViolation（接收非法，终局）→其携带 §8 码；
ChannelClosed→SESSION_EXPIRED；Transport→内层映射；
OpenTimeout→FRAME_TIMEOUT；OpenRejected→MALFORMED_FRAME。
`wire::WireError`：Malformed→MALFORMED_FRAME；
IncompatibleVersion→INCOMPATIBLE_VERSION。

## qfcore-server `ServerError`

线路码 `code()` 保留 QFCT 撮合扩展码（不冒充 §8）；`protocol_code()` 登记 §8 语义：

| 变体 | 线路码 | §8 语义 |
|---|---|---|
| DeviceOffline | DEVICE_OFFLINE | TRANSPORT_LOST |
| Unauthorized | UNAUTHORIZED | POLICY_DENIED |
| DeviceBusy | DEVICE_BUSY | POLICY_DENIED |
| AgentRejected | AGENT_REJECTED | POLICY_DENIED |
| Timeout | TIMEOUT | FRAME_TIMEOUT |
| Revoked | REVOKED | DEVICE_REVOKED |
| RegistrationDenied | REGISTRATION_DENIED | AUTH_REQUIRED |
| Protocol{code} | §8 码本身 | 同左 |
| Remote{code} | 对端码 | §8 码透传，未知码收容 POLICY_DENIED |
| Transport | TRANSPORT | TRANSPORT_LOST |
| Config | CONFIG | ERROR_CODE_UNSPECIFIED（本地） |

## qfcore-agent `AgentError::protocol_code`

Capture/Encode→ERROR_CODE_UNSPECIFIED（本地媒体）；Encode 另带显式
本地码前缀（P1-03，`media_pipeline::EncodeErrorCode`）：
ENCODER_UNAVAILABLE（无可用编码器候选）/ ENCODER_INIT_FAILED /
ENCODE_FAILED（单帧失败、序号不推进）/ ENCODE_OUTPUT_INVALID /
BITRATE_UNSUPPORTED（无损编码器无码率控制）；
Input→INPUT_NOT_READY；InputSequence→SEQUENCE_VIOLATION；
InputClosed/State/Cleanup→SESSION_EXPIRED（Closed 终态/清理账本）；
Privacy→POLICY_DENIED；Transport→TRANSPORT_LOST；
Clipboard→CLIPBOARD_UNAVAILABLE（QFCT 扩展码，P1-06）；
Audio→AUDIO_UNAVAILABLE（QFCT 扩展码，P1-07）；
PlatformUnsupported→PLATFORM_UNSUPPORTED（QFCT 扩展码，P1-12：
无原生后端且未显式 --mock 时启动拒绝，绝不静默 mock 冒充）。
音频 runner 拒绝码：无 audio.listen 能力→UNAUTHORIZED（扩展码）；
保留格式（Opus）/不支持采样率/声道→AUDIO_FORMAT_UNSUPPORTED
（扩展码）；单帧 PCM 超 64 KiB 上限→FRAME_TOO_LARGE（§8）；
音源不可用→AUDIO_UNAVAILABLE（扩展码）。
持续授权 `Unauthorized(AuthzDeny)`（P0-04）：LeaseExpired→LEASE_EXPIRED；
NoSession/WrongState→SESSION_EXPIRED；
NotAuthorized/Revoked/StaleGeneration/CapabilityMissing→UNAUTHORIZED。
剪贴板 runner 拒绝码：无对应方向能力→UNAUTHORIZED（扩展码）；
保留格式（图片/文件列表）未实现→CLIPBOARD_FORMAT_UNSUPPORTED
（扩展码）；文本超 256 KiB 上限→FRAME_TOO_LARGE（§8）；
非 UTF-8 文本→MALFORMED_FRAME（§8）。
输入效果回执（P1-09，QFCT 47 INPUT_RECEIPT）：agent 拒绝回执带
§8 码（UNAUTHORIZED/SEQUENCE_VIOLATION/SESSION_EXPIRED/
MALFORMED_FRAME/INPUT_NOT_READY）；controller 回执超时本地上报
INPUT_UNCONFIRMED（QFCT 扩展码，非对端声称，不假定已执行）。
文件 `FileFailure`：Policy（授权）→POLICY_DENIED；
Integrity（完整性）→MALFORMED_FRAME；Resource（资源/状态）→SESSION_EXPIRED；
Io→ERROR_CODE_UNSPECIFIED（本地）；Protocol（结构）→MALFORMED_FRAME。

## qfcore-controller `ControllerError::protocol_code`

Remote→§8/注册扩展码透传，未知码收容 POLICY_DENIED；
Transport/Session/Handshake→内层映射（租约 LEASE_EXPIRED、Closed SESSION_EXPIRED
等由协议层原样带出）；Decode→携带码（MALFORMED_FRAME/INCOMPATIBLE_VERSION）；
FrameGap→SEQUENCE_VIOLATION；HashMismatch（完整性）→MALFORMED_FRAME；
Io（本地文件）→ERROR_CODE_UNSPECIFIED；InvalidInput（本地拒绝）→POLICY_DENIED。

## qfcore-protocol `product::ProductError`（P1-15）

配置解析/校验/向导落盘失败→CONFIG_INVALID（扩展码，本地）；
账号权威未供应（P0-01 未关，含登记交接拒绝）→
ACCOUNT_AUTHORITY_UNPROVISIONED（扩展码，本地拒绝，永不冒充已鉴别）；
实验室账号会话未供应/过期/撤销/记录不符→ACCOUNT_SESSION_INVALID
（扩展码，本地拒绝）。
产品错误码目录 `error_code_catalog()` = §8 冻结码 + 已登记扩展码，
对外说明见 `docs/PRODUCT-API.md`。

## retryable 单一来源（蜘蛛网 B-03，2026-12-13）

`qfcore_protocol::contract::wire_error_retryable` 是唯一登记表：§8 十四码
加全部已登记 QFCT 扩展码。发送方（agent/server/handshake 的 ERROR 帧）
由此派生 `retryable` 标志；接收方（controller）按码重算、不信任对端标志；
controller 本地构造的 Remote 错误同样由此派生。未知码一律不可重试。
可重试：INPUT_NOT_READY、TRANSPORT_LOST（仅 §11 恢复流程）、FRAME_TIMEOUT、
DEVICE_OFFLINE、DEVICE_BUSY、TIMEOUT、TRANSPORT、SESSION_CLOSED（新会话）。
INPUT_UNCONFIRMED 不可自动重试（可能已执行）。

## agent 线路码与终局纪律（蜘蛛网 B-01/B-04，2026-12-13）

agent 文件/剪贴板 ERROR 帧一律发 `protocol_code()`，不再发内部
`reason()`（FILE_POLICY 等内部名永不上线）；字面量 `FILE` 已废除
（结构错误 MALFORMED_FRAME、代际不符 SEQUENCE_VIOLATION、无上传
SESSION_EXPIRED、内部意外 ERROR_CODE_UNSPECIFIED）。server 的
TIMEOUT/TRANSPORT/CONFIG 与 SESSION_CLOSED 已登记进产品目录与
controller 白名单，不再被塌缩为 POLICY_DENIED。未知/畸形 QFCT 帧：
agent 控制通道终局断开连接，桌面/输入/文件通道终局结束会话
（MALFORMED_FRAME 回复 + SESSION_CLOSE），server 对畸形
OPEN_REQ/RECOVER_REQ/HEARTBEAT/OFFER_RESPONSE 终局断开连接；
语义拒绝仍以 ERROR 帧回复、会话继续。

## 握手层 `INTERNAL_ERROR`（蜘蛛网 D-06，2026-12-14）

握手本地内部失败以 `INTERNAL_ERROR` 表示：上线形态为 proto
`error_code=UNSPECIFIED` + detail 前缀 `INTERNAL_ERROR: `，接收方
还原为该码。此前它已上线却未进产品目录与 retryable 登记表，现已
补登：目录 `PRODUCT_EXTENSION_ERROR_CODES` 含之，
`wire_error_retryable("INTERNAL_ERROR") = Some(false)`（内部失败
盲重试无意义）。裸 UNSPECIFIED 无此前缀仍收容为 `POLICY_DENIED`。

## 未决登记

- 中继架构维持开发候选（P0-06），本表不追认终止式中继合同。
- QFCT 撮合扩展码入冻结协议与否随 P0-07 决定，本表只登记语义对应。

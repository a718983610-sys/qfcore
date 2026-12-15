# 错误码映射登记（裁决 6.4 / P0-08）

登记依据：总裁决 QFCORE-KERNEL-TOTAL-REVIEW-20261212-001 §6.4、P0-08。
冻结协议文本不动；本表只登记实现层错误类型到 PROTOCOL-v1 §8 正式语义的映射。
§8 共 14 码：AUTH_REQUIRED、DEVICE_REVOKED、SESSION_EXPIRED、INPUT_NOT_READY、
TRANSPORT_LOST、FRAME_TIMEOUT、POLICY_DENIED、INCOMPATIBLE_VERSION、NONCE_REPLAY、
SEQUENCE_VIOLATION、LEASE_EXPIRED、RECOVERY_DENIED、FRAME_TOO_LARGE、MALFORMED_FRAME
（登记表 `qfcore_protocol::frame::PROTOCOL_ERROR_CODES`）。
`ERROR_CODE_UNSPECIFIED` 是 proto 哨兵（无码），**永不上线、已移出目录**
（蜘蛛网 B-10，2026-12-14）：本地失败按家族用已登记扩展码
（INTERNAL_ERROR / FILE_IO_ERROR / CAPTURE_UNAVAILABLE / ENCODER_* /
CONFIG_INVALID 等），接收方收到哨兵时收容为 INTERNAL_ERROR。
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
| FileTransferError::HashMismatch/FileHashMismatch（完整性） | FILE_INTEGRITY_ERROR |
| FileTransferError::InvalidFileName/InvalidManifest/ChunkOutOfRange/ChunkLengthMismatch（结构） | MALFORMED_FRAME |
| FileTransferError::IncompleteTransfer（可重试） | TRANSFER_INCOMPLETE |
| FileTransferError::Cancelled/AlreadyFinished（终局状态） | FILE_TRANSFER_STATE |
| FileTransferError::Io | FILE_IO_ERROR |

## qfcore-transport `TransportError::protocol_code`

FrameTooLarge→FRAME_TOO_LARGE；MalformedFrame→MALFORMED_FRAME；
HandshakeTimeout→FRAME_TIMEOUT；Io/Connect/Connection/Tls/UnexpectedEndOfStream/
StreamClosed/ZeroRttRejected→TRANSPORT_LOST；
Certificate/InvalidValue/CaNotProvisioned→CONFIG_INVALID（本地配置）。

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
| Config | CONFIG | CONFIG（本地） |
| RecoveryDenied | RECOVERY_DENIED | RECOVERY_DENIED |

## qfcore-agent `AgentError::protocol_code`

Capture→CAPTURE_UNAVAILABLE；Encode→显式编码器码（无前缀时 ENCODE_FAILED）；Encode 另带显式
本地码前缀（P1-03，`media_pipeline::EncodeErrorCode`）：
ENCODER_UNAVAILABLE（无可用编码器候选）/ ENCODER_INIT_FAILED /
ENCODE_FAILED（单帧失败、序号不推进）/ ENCODE_OUTPUT_INVALID /
BITRATE_UNSUPPORTED（无损编码器无码率控制）；
Input→INPUT_NOT_READY；InputSequence→SEQUENCE_VIOLATION；
InputClosed/State→SESSION_EXPIRED（Closed 终态）；Cleanup→CLEANUP_FAILED；
Privacy→POLICY_DENIED；Transport→TRANSPORT_LOST；
Clipboard→CLIPBOARD_UNAVAILABLE（QFCT 扩展码，P1-06）；
Audio→AUDIO_UNAVAILABLE（QFCT 扩展码，P1-07）；
PlatformUnsupported→PLATFORM_UNSUPPORTED（QFCT 扩展码，P1-12：
无原生后端且未显式 --mock 时启动拒绝，绝不静默 mock 冒充）。
音频 runner 拒绝码：无 audio.listen 能力→POLICY_DENIED（§8）；
保留格式（Opus）/不支持采样率/声道→AUDIO_FORMAT_UNSUPPORTED
（扩展码）；单帧 PCM 超 64 KiB 上限→FRAME_TOO_LARGE（§8）；
音源不可用→AUDIO_UNAVAILABLE（扩展码）。
持续授权 `Unauthorized(AuthzDeny)`（P0-04）：LeaseExpired→LEASE_EXPIRED；
LeaseExpired→LEASE_EXPIRED；Revoked→DEVICE_REVOKED；
NoSession/NotAuthorized→AUTH_REQUIRED；StaleGeneration→SEQUENCE_VIOLATION；
CapabilityMissing→POLICY_DENIED；WrongState→SESSION_EXPIRED（B-14 责任分开）。
恢复操作被拒（ProtectedOp::Recover）→RECOVERY_DENIED，租约到期仍 LEASE_EXPIRED（B-08）。
剪贴板 runner 拒绝码：无对应方向能力→POLICY_DENIED（§8）；
保留格式（图片/文件列表）未实现→CLIPBOARD_FORMAT_UNSUPPORTED
（扩展码）；文本超 256 KiB 上限→FRAME_TOO_LARGE（§8）；
非 UTF-8 文本→MALFORMED_FRAME（§8）。
输入效果回执（P1-09，QFCT 47 INPUT_RECEIPT）：agent 拒绝回执带
§8 码（POLICY_DENIED/AUTH_REQUIRED/DEVICE_REVOKED/SEQUENCE_VIOLATION/SESSION_EXPIRED/
MALFORMED_FRAME/INPUT_NOT_READY）；controller 回执超时本地上报
INPUT_UNCONFIRMED（QFCT 扩展码，非对端声称，不假定已执行）。
文件 `FileFailure`：Policy（授权）→POLICY_DENIED；
Integrity（完整性）→FILE_INTEGRITY_ERROR；Resource（状态）→FILE_TRANSFER_STATE；
Incomplete→TRANSFER_INCOMPLETE（可重试）；Io→FILE_IO_ERROR；Protocol（结构）→MALFORMED_FRAME。

## qfcore-controller `ControllerError::protocol_code`

Remote→§8/注册扩展码透传，未知码收容 POLICY_DENIED；
Transport/Session/Handshake→内层映射（租约 LEASE_EXPIRED、Closed SESSION_EXPIRED
等由协议层原样带出）；Decode→携带码（MALFORMED_FRAME/INCOMPATIBLE_VERSION）；
FrameGap→SEQUENCE_VIOLATION；HashMismatch（完整性）→FILE_INTEGRITY_ERROR；
Io（本地文件）→FILE_IO_ERROR；InvalidInput（本地拒绝）→INVALID_INPUT。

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
FILE_TRANSFER_STATE、内部意外 INTERNAL_ERROR）。server 的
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

## B-08~B-18（2026-12-14）

- B-08 RECOVERY_DENIED 归位：只用于恢复永久拒绝（server recover_session
  终局失败、agent Recover 授权拒绝）；旧代次帧/输入/文件块改
  SEQUENCE_VIOLATION，不再冒充永久拒绝。恢复中租约到期 LEASE_EXPIRED。
- B-09 恢复幂等/retryable 不说谎：恢复终局失败一律 RECOVERY_DENIED
  （不可重试），不再用 DEVICE_BUSY/TIMEOUT/DEVICE_OFFLINE 承诺
  不可能成功的重试。已消费恢复令牌在完成恢复的同一连接上重发是
  幂等成功（同一 RECOVER_OK，代次与轮换后的令牌都不再变）；其它
  连接的重复呈现仍是 RECOVERY_DENIED，不会开出第二次恢复。
  TRANSFER_INCOMPLETE 可重试。
- B-10 哨兵不上线：ERROR_CODE_UNSPECIFIED 移出目录，本地失败按家族编码。
- B-11 detail 泄漏面：上线前 `sanitize_wire_error_detail`——含路径分隔符
  整段脱敏、控制字符压平、256 字符上限；握手 ERROR 同样处理，未知码不回显。
- B-12 家族不塌缩：完整性/状态/未完成/IO/采集/编码/清理/本地输入各有码。
- B-13 未知码收容统一：`contract::contain_wire_error_code` 三端共用——
  已登记透传、哨兵→INTERNAL_ERROR、其余→POLICY_DENIED；controller 构造时
  即收容，server code()/protocol_code() 同规则。
- B-14 session 责任分开：见 AuthzDeny 映射（撤销/未授权/旧代次/缺能力各异）。
- B-15 文件恢复幂等交叉：finish 成功后重复 finish、相同绑定 re-begin
  幂等成功（墓碑记 outcome）；换数据重绑仍拒绝；resume reauth 同代次幂等。
- B-16 错误帧关联标识：QFCT ERROR 追加 trace_id + session_id（可选字段，
  旧帧可读）；握手 ERROR 填 trace_id（PROTOCOL-v1 §8）。
- B-17 登记表单一来源：`contract::REGISTERED_EXTENSION_ERROR_CODES`，
  产品目录直接引用（补登编码器家族等漏登码）。
- B-18 protocol_code 覆盖：`tests/error_code_registry.rs` 穷举协议层变体，
  agent/server/controller 目录测试同步扩围。

## 未决登记

- 中继架构维持开发候选（P0-06），本表不追认终止式中继合同。
- QFCT 撮合扩展码入冻结协议与否随 P0-07 决定，本表只登记语义对应。
- 合入对齐补登：`FIRST_FRAME_TIMEOUT`（首帧等待超时，可重试）、
  `SEQUENCE_EXHAUSTED`（序号空间耗尽，不可重试，须新会话）已在
  B-17 单一登记表与 retryable 表内，此处补齐映射登记。

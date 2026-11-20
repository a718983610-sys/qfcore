# QFCore Protocol v0（不冻结、仅供设计讨论）

## 版本化

现有工作区仅提供 session-state 的 Rust 模型：`PROTOCOL_MAJOR=0`、`PROTOCOL_MINOR=1`。它不是可线上互通的线缆协议。

未来帧推荐具备：`version / kind / trace_id / request_id / session_id / device_id / seq / expires_at / payload`。

- **身份域**：DeviceIdentity、AccountPrincipal、SessionPrincipal 不混同。
- **控制域**：Created → Authorized → Connecting → TransportReady → FirstFrame → InputReady → Closed；撤销进入 Closed，禁止静默恢复。
- **能力域**：view.desktop、input.keyboard、input.pointer、clipboard.read/write、file.read/write、automation.execute 单独授权。
- **消息流**：输入按键和点击要顺序可控；鼠标位移可舍弃过期帧；视频帧需可控延迟；文件是有完整性/恢复语义的独立数据通道。
- **错误域**：AUTH_REQUIRED、DEVICE_REVOKED、SESSION_EXPIRED、INPUT_NOT_READY、TRANSPORT_LOST、FRAME_TIMEOUT、POLICY_DENIED、INCOMPATIBLE_VERSION 等，不以“connected=true”代替真实可操作状态。
- **幂等域**：危险操作不可在不确认执行状态的情况下自动重放。

## 未决决策（进入 M1 前讨论）

1. 消息序列化的最终格式（可评估 Protobuf），与流版本兼容策略。
2. 设备公钥注册与密钥轮换模型；有争议的信任状态应 fail-closed。
3. 传输适配 QUIC / WebRTC 数据通道的协议分界。
4. 授权策略如何映射到已有 LEA/USH，但不会赋予不必要的高权限。
5. 断开、锁屏、切换用户、会话过期及网络恢复后，哪些动作必须重新授权。

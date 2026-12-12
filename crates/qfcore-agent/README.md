# qfcore-agent（被控端）

截屏 → 编码 → 发送、输入注入、文件服务、隐私锁、注册/心跳/会话/断线恢复。

## 结构

| 模块 | 内容 |
|---|---|
| `capture` | `CaptureBackend` trait（枚举显示器、抓 BGRA 帧、帧率控制）+ `MockCaptureBackend` 合成帧 + `FrameRateLimiter` |
| `codec` | `FrameEncoder` trait；`DiffRleEncoder/Decoder`（XOR 差分 + RLE，纯 Rust 无损）；`H264Encoder` 接口（未接外部库） |
| `input` | `InputBackend` trait（鼠标/按键/滚轮/组合键/文本）+ `MockInputBackend` 记录断言 + `InputGate`（代次+严格序号+未确认丢弃不重放） |
| `files` | `FileService`：列目录/下载/上传（清单/分块/位图续传走 protocol `file_transfer`）；`AllowlistPathPolicy` 接 protocol `path_policy` 白名单（默认拒绝、读/写根分离） |
| `privacy` | 六态机模型在 protocol（`qfcore_protocol::privacy`），本 crate re-export + Mock 后端 |
| `agent` | 核心状态机 + 桌面环 + QFCT v1/session 通道 runner（注册证明、offer、协议握手门控） |
| `windows` | `#[cfg(windows)]` 真后端：DXGI Desktop Duplication、SendInput、SC_MONITORPOWER 熄屏（原始 FFI，无 windows crate 依赖） |
| `main` | 二进制：`--server --device-name [--device-id] [--fps] [--allow-read/--allow-write/--root] [--server-cert-der] [--test-keys] [--mock]` |

## 选型登记

- **编码**：本轮纯 Rust XOR 差分 + RLE。理由：零新依赖（锁文件不新增压缩家族）、确定性无损可逐像素断言、桌面静止画面差分以零游程为主压缩足够。非最终方案：无运动补偿、无有损码率控制。H.264 硬编（Media Foundation）留 `H264Encoder` 接口，后续轮次接。
- **Windows FFI**：不用 `windows` crate，手写 COM vtable/Win32 声明，避免为只能在 Windows 编译的代码给工作区锁文件新增依赖家族。

## 未验证项（重要）

- **Windows 后端全部未验证**：本机 Linux，无 windows target，`src/windows.rs` 从未编译/运行。COM vtable 布局、GUID、结构体打包、DXGI access-lost 恢复、SendInput 绝对坐标归一化、熄屏/唤醒行为都须真机核对后才算数。
- **TLS 仍是自签钉扎形状**：线格式已统一 QFCT v1 并走 protocol 握手/授权；生产 CA 证书、冻结 ALPN、设备密钥 provisioning 待落地（无 `--test-keys` 拒绝运行）。租约续期未实现，会话受 30 秒租约约束。
- **隐私锁六态模型**已移入 protocol 并导出，agent 改用之（集成轮完成）。
- **文件白名单已接**：`AllowlistPathPolicy` 默认拒绝，`--allow-read/--allow-write` 配置根；TOCTOU 窗口为已知限制。
- 熄屏后外部唤醒（本地键鼠）检测未做（`windows.rs` TODO）；对账只能发现命令失败，不能发现外部唤醒。
- 剪贴板、音频、多会话并发、UAC 安全桌面处理均不在本轮。

## 验收（本轮）

```sh
PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH" PROTOC="$HOME/.local/bin/protoc" \
CARGO_TARGET_DIR=~/.cache/qfcore-target-agent cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --check
```

Mock 后端覆盖：桌面环帧流逐像素往返+帧率限制、输入落点与拒收不注入、文件往返+续传+坏块拒收、路径穿越/符号链接逃逸拒收、隐私锁六态转换+对账+故障 fail-closed、断线丢未确认+恢复不重放+旧代次拒收。

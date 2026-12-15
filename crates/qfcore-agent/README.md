# qfcore-agent（被控端）

截屏 → 编码 → 发送、输入注入、文件服务、隐私锁、注册/心跳/会话/断线恢复。

## 结构

| 模块 | 内容 |
|---|---|
| `capture` | `CaptureBackend` trait（枚举显示器、抓 BGRA 帧、帧率控制）+ `MockCaptureBackend` 合成帧 + `FrameRateLimiter` |
| `codec` | `FrameEncoder` trait；`DiffRleEncoder/Decoder`（XOR 差分 + RLE，纯 Rust 无损，codec 1）；`H264Encoder` 由系统 ffmpeg 接生产链（codec 2，硬件仅在探针吐出 IDR 时） |
| `input` | `InputBackend` trait（鼠标/按键/滚轮/组合键/文本）+ `MockInputBackend` 记录断言 + `InputGate`（代次+严格序号+未确认丢弃不重放） |
| `files` | `FileService`：列目录/下载/上传（清单/分块/位图续传走 protocol `file_transfer`）；`AllowlistPathPolicy` 接 protocol `path_policy` 白名单（默认拒绝、读/写根分离） |
| `privacy` | 六态机模型在 protocol（`qfcore_protocol::privacy`），本 crate re-export + Mock 后端 |
| `agent` | 核心状态机 + 桌面环 + QFCT v1/session 通道 runner（注册证明、offer、协议握手门控） |
| `windows` | `#[cfg(windows)]` 真后端：DXGI Desktop Duplication、SendInput、WASAPI loopback、SC_MONITORPOWER 熄屏（原始 FFI，无 windows crate 依赖） |
| `main` | 二进制：`--server --device-name [--device-id] [--fps] [--allow-read/--allow-write/--root] [--server-cert-der] [--test-keys] [--mock]` |

## 选型登记

- **编码**：默认链是硬件 H.264 → libx264 → XOR 差分 + RLE。H.264 走系统 `ffmpeg`，不把新的编解码库写进锁文件。硬件只在该编码器实际打开并吐出 Annex-B IDR 时入选；否则显式降级，不把软件或 DiffRle 说成硬件。DiffRle 仍用于无损单测和没有 ffmpeg 的环境。
- **Windows FFI**：不用 `windows` crate，手写 COM vtable/Win32 声明，避免为只能在 Windows 编译的代码给工作区锁文件新增依赖家族。

## 未验证项（重要）

- **Windows 后端未在真机验收**：`src/windows.rs` 由 CI 的 windows-latest job 编译并跑测试；DXGI 截屏、SendInput、WASAPI loopback、物理熄屏仍须站长真机核对，CI 编译通过不等于真机通过。多屏物理热插拔未执行：模拟枚举和 OS 拓扑回执都不能记成物理拔插通过，见 `docs/DISPLAY-HOTPLUG-LAB.md`。
- **TLS**：ALPN 已是冻结值 `qfcore/1`，证书钉扎与发放接口在 transport。生产 CA 未定版，无 `--test-keys` 时拒绝用测试钥匙冒充生产。租约已实现：每 10 秒续租，单次不超过 30 秒，到期即停。
- **隐私锁六态模型**在 protocol，agent 使用它。engage 失败砖化与漂移监测（A-04/A-05）本次未改。物理熄屏未验收。
- **文件白名单已接**：`AllowlistPathPolicy` 默认拒绝，`--allow-read/--allow-write` 配置根。撤销走 `files.revoke_all`（停传输并收回读写授权），不是只在测试里调用。
- 熄屏后外部唤醒（本地键鼠）检测未做；对账只能发现命令失败，不能发现外部唤醒。
- 剪贴板文本与音频（PCM）已有 agent 路径和 mock 测试。Windows 默认渲染端点的 WASAPI loopback 已实现（混音格式解码、声道变换、采样率线性重采样到协商的 PCM s16le / 20 ms），开发环境不能打开 WASAPI 设备，真机采集未验收。图片/文件剪贴板、多会话并发、UAC 安全桌面不在已验收范围。

## 验收（本轮）

```sh
PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH" PROTOC="$HOME/.local/bin/protoc" \
CARGO_TARGET_DIR=~/.cache/qfcore-target-agent cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --check
```

Mock 后端覆盖：桌面环帧流逐像素往返+帧率限制、输入落点与拒收不注入、文件往返+续传+坏块拒收、路径穿越/符号链接逃逸拒收、隐私锁六态转换+对账+故障 fail-closed、断线丢未确认+恢复不重放+旧代次拒收。

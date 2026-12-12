# qfcore-agent（被控端）

截屏 → 编码 → 发送、输入注入、文件服务、隐私锁、注册/心跳/会话/断线恢复。

## 结构

| 模块 | 内容 |
|---|---|
| `capture` | `CaptureBackend` trait（枚举显示器、抓 BGRA 帧、帧率控制）+ `MockCaptureBackend` 合成帧 + `FrameRateLimiter` |
| `codec` | `FrameEncoder` trait；`DiffRleEncoder/Decoder`（XOR 差分 + RLE，纯 Rust 无损）；`H264Encoder` 接口（未接外部库） |
| `input` | `InputBackend` trait（鼠标/按键/滚轮/组合键/文本）+ `MockInputBackend` 记录断言 + `InputGate`（代次+严格序号+未确认丢弃不重放） |
| `files` | `FileService`：列目录/下载/上传（清单/分块/位图续传走 protocol `file_transfer`）；`PathPolicy` 接口 + `RootedPathPolicy`（规范化+拒绝穿越+符号链接逃逸） |
| `privacy` | 六态机（Unlocked/Locking/Locked/Unlocking/Reconciling/Faulted）接会话生命周期；`ScreenPowerBackend` trait + Mock |
| `agent` | 核心状态机 + 桌面环 + QUIC client runner（内部 bring-up 线格式） |
| `windows` | `#[cfg(windows)]` 真后端：DXGI Desktop Duplication、SendInput、SC_MONITORPOWER 熄屏（原始 FFI，无 windows crate 依赖） |
| `main` | 二进制：`--server --device-name [--fps] [--root] [--mock]` |

## 选型登记

- **编码**：本轮纯 Rust XOR 差分 + RLE。理由：零新依赖（锁文件不新增压缩家族）、确定性无损可逐像素断言、桌面静止画面差分以零游程为主压缩足够。非最终方案：无运动补偿、无有损码率控制。H.264 硬编（Media Foundation）留 `H264Encoder` 接口，后续轮次接。
- **Windows FFI**：不用 `windows` crate，手写 COM vtable/Win32 声明，避免为只能在 Windows 编译的代码给工作区锁文件新增依赖家族。

## 未验证项（重要）

- **Windows 后端全部未验证**：本机 Linux，无 windows target，`src/windows.rs` 从未编译/运行。COM vtable 布局、GUID、结构体打包、DXGI access-lost 恢复、SendInput 绝对坐标归一化、熄屏/唤醒行为都须真机核对后才算数。
- **线格式与 TLS 是 bring-up 接缝**：内部 tag 格式非冻结协议；TLS 为 transport 的 TEST-ONLY 自签身份。生产须走 protocol 的 Envelope/握手/授权/租约路径与设备密钥证书，见 `agent.rs` 模块 TODO。
- **隐私锁六态模型位置**：任务书称 protocol 有六态模型，基线 `dc188e9` 实查无此模型（仅文档提旧锁桥），故六态机暂落本 crate，待 protocol 侧模型出现后对齐合并（`privacy.rs` TODO）。
- **文件白名单未做**：本轮只有根目录 confinement；目录白名单由另一条线做，接口 `PathPolicy` 已预留。根目录即边界，部署时须慎选。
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

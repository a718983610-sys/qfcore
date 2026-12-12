# 平台兼容矩阵与降级（P1-12）

总裁决 QFCORE-KERNEL-TOTAL-REVIEW-20261212-001 的 P1-12 落地件。
原则：**不支持就明确报错，绝不假成功**——无原生后端时不静默
换 mock 冒充真实会话；mock 只能由操作者显式 `--mock` 选择，
且启动报告如实标注 `mock_mode=true`、可用性不升级。

## 能力探测

`qfcore_agent::platform::CapabilityReport::probe(mock_mode)` 逐项
报告截屏 / 输入 / 音频 / 剪贴板 / 隐私锁 / 文件服务六项可用性，
agent 启动时打印并过 `require_desktop()` 门：

- `native`：真实 OS 后端且已真机验证；
- `native-unverified`：真实后端代码存在、CI 编译通过，未真机验证；
- `mock-only`：无原生后端，仅显式 `--mock` 开发后端；
- `unsupported`：该平台不可用。

拒绝统一 `AgentError::PlatformUnsupported`，线路码
`PLATFORM_UNSUPPORTED`（QFCT 扩展码，登记于
`docs/ERROR-CODE-MAPPING.md`），进程退出码 2。

## 矩阵

| 功能 | Windows | Linux | macOS | 其他 |
|---|---|---|---|---|
| 截屏 | native-unverified（DXGI） | mock-only | mock-only | unsupported |
| 输入 | native-unverified（SendInput） | mock-only | mock-only | unsupported |
| 音频 | native-unverified（WASAPI） | mock-only | mock-only | unsupported |
| 剪贴板 | native-unverified（CF_UNICODETEXT） | mock-only | mock-only | unsupported |
| 隐私锁 | native-unverified（熄屏 FFI） | mock-only | mock-only | unsupported |
| 文件服务 | native-unverified（句柄 FFI 复核） | native（/proc/self/fd 复核） | native-unverified | unsupported |

Windows 真机验证仍欠（P0-14）；隐私锁物理状态确认仍欠（P0-15）：
`native-unverified` 不得对外宣称已验证。Linux/macOS 原生桌面
后端未实现，属后续工作，不在本件范围冒充。

## 平台差异封装核查

差异集中封装、失败关闭，不散落各调用点：

- 路径：`qfcore_protocol::path_policy`（盘符/UNC/8.3 短名/
  `\\?\` 前缀同形化、符号链接逃逸拒绝、打开对象复核）；
- 随机：`qfcore_protocol::nonce::fill_os_random`（Unix
  `/dev/urandom`、Windows `BCryptGenRandom`、其他平台失败关闭，
  无时间种子后备）；
- 时间：`qfcore_protocol::clock` 单调时钟管全部期限，墙钟只
  作日志展示；
- 文件句柄身份：Linux `/proc/self/fd`、Windows FFI，未实现
  平台拒绝而非跳过复核；
- 示例/测试二进制后缀、UDP 超时错误种类等测试层差异已在
  CI 修复中逐项对齐（K-CI-FIX5/6）。

## CI 矩阵

`.github/workflows/ci.yml`：

| Job | Runner | 内容 |
|---|---|---|
| Layout / Simulator / Gitleaks | ubuntu-latest | 布局、模拟器、全历史密钥扫描 |
| Rust fmt + clippy + test | ubuntu-latest | fmt、clippy -D warnings、全量测试含 UDP/QUIC 真跑 |
| Linux Release build | ubuntu-latest | Release 构建 + 产物身份清单 |
| Windows build + test | windows-latest | 全量构建（cfg(windows) 后端编译）+ 测试含 UDP/QUIC |
| macOS compile check | macos-latest | `cargo check --workspace --all-targets --locked`（只验编译，不冒充运行验证） |

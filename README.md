# QFCore Lab — 独立内核研发起点

项目状态：**0.1.0-alpha / Foundation / 未实现真实远控**  
目标产品：QFRemote 4.0 的候选内核（是否集成由质量门禁决定）  
运行环境：**本地离线实验室优先**，不触及 QFRemote 正式安装包、服务端与生产数据库。

## 第一天怎么运行（Windows PowerShell）

需要 Git、Python 3.11+、Rust stable。Windows 还需要 Visual Studio C++ Build Tools 和 Rust MSVC 工具链。

```powershell
git clone https://github.com/a718983610-sys/qfcore.git
Set-Location qfcore
python scripts/verify_layout.py
python -m unittest discover -s scripts -p "test_*.py"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run -p qfcore-sim --locked
```

已有检出先确认工作区状态，再更新开发分支。上述检查不会初始化仓库或创建提交。
格式需要修改时可单独运行 `cargo fmt --all`，检查差异后提交。

`qfcore-sim` 演示内存中的状态转换以及预期拒绝场景。它不监听端口，也没有真实设备身份、画面、输入或网络传输能力。
`Session` 采用单一所有权，`SessionState` 仅是可复制的观察值。将来接入跨任务通信时仍需会话标识、代次和统一撤销处理。

CI 分别检查 Linux 与 Windows stable，并记录工具链、架构和提交版本。依赖按 Cargo.lock 构建。
`build-logs/` 保留历史阶段的记录，不能证明后续提交已通过验证。每次修改以对应提交的新测试结果为准。
当前 CI 使用浮动 stable，固定发布工具链及真实设备验收仍需在发布阶段落实。

## 开发禁令

- 不引用现有生产数据库、不使用真实密钥和令牌。
- 不连接生产 MeshCentral、不占用它的端口、不向 `qfremote-app` 写文件。
- 不开发隐藏控制、锁屏绕过、UAC 绕过、未经授权的操作。
- 在真实网络通信上线前必须有成熟 TLS/QUIC 库、设备双向身份校验、短期会话权限与审计。
- 禁止把 `localhost` 原型包装成具备端到端加密或真正远控的产品。

## 计划里程碑

M0: 设计及隔离 -> M1: 模拟会话状态机 -> M2: localhost 安全信令与模拟端点 -> M3: 独立 Windows 实验 Agent 首帧/输入 -> M4: 远程中继与弱网 -> M5: Android/Web -> M6: 4.0 候选门禁。

最先阅读：`docs/PROJECT-CHARTER.md`、`docs/ARCHITECTURE.md`、`docs/QUALITY-GATES.md`、`docs/SPRINT-01.md`。

# QFCore Lab — 独立内核研发起点

项目状态：**0.1.0-alpha / 内核成品已接通（server/agent/controller/session/allowlist），待总裁决**  
成品说明：[docs/KERNEL-FINISHED-PRODUCT.md](docs/KERNEL-FINISHED-PRODUCT.md)  
目标产品：QFRemote 4.0 的候选内核（是否集成由质量门禁决定）  
运行环境：**本地离线实验室优先**，不触及 QFRemote 正式安装包、服务端与生产数据库。

## 第一天怎么运行（Windows PowerShell）

1. 安装 Git、Python 3.11+、Rust stable（rustup）；Windows 建议安装 Visual Studio C++ Build Tools / Rust MSVC 所需工具链。请使用可信官方渠道。
2. 把整个 `qfcore` 文件夹解压到 `D:\QFProjects\qfcore`，不要覆盖 `qfremote-app`。
3. 在 PowerShell 运行：

```powershell
Set-Location D:\QFProjects\qfcore
py .\scripts\verify_layout.py
cargo fmt --all
cargo fmt --all -- --check
cargo test --workspace
cargo run -p qfcore-sim
git init -b main
git add .
git commit -m "chore: bootstrap QFCore Lab foundation"
```

`qfcore-sim` 仅演示**内存中的会话状态流转**。它没有监听端口、没有设备控制权限、没有截图、没有密钥或真实用户身份验证；不能将它当成远控系统。

> 这一份起点是代码和设计脚手架，不是可用的独立远控内核。由于当前制作环境没有 Rust 编译器，Rust 代码需要在安装 Rust 的开发机上执行上面的 cargo 检验。

## 开发禁令

- 不引用现有生产数据库、不使用真实密钥和令牌。
- 不连接生产 MeshCentral、不占用它的端口、不向 `qfremote-app` 写文件。
- 不开发隐藏控制、锁屏绕过、UAC 绕过、未经授权的操作。
- 在真实网络通信上线前必须有成熟 TLS/QUIC 库、设备双向身份校验、短期会话权限与审计。
- 禁止把 `localhost` 原型包装成具备端到端加密或真正远控的产品。

## 计划里程碑

M0: 设计及隔离 -> M1: 模拟会话状态机 -> M2: localhost 安全信令与模拟端点 -> M3: 独立 Windows 实验 Agent 首帧/输入 -> M4: 远程中继与弱网 -> M5: Android/Web -> M6: 4.0 候选门禁。

最先阅读：`docs/PROJECT-CHARTER.md`、`docs/ARCHITECTURE.md`、`docs/QUALITY-GATES.md`、`docs/SPRINT-01.md`。

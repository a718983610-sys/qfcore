# QFCore Lab — 独立内核研发起点

项目状态：**0.1.0-alpha / 开发成品（server/agent/controller/session/allowlist 已接通）。生产替换 NO-GO。`main` 冻结，集成线是 `feat/k-integration`。**  
成品说明：[docs/KERNEL-FINISHED-PRODUCT.md](docs/KERNEL-FINISHED-PRODUCT.md)  
目标产品：QFRemote 4.0 的候选内核（是否集成由质量门禁决定）  
运行环境：**本地离线实验室优先**，不触及 QFRemote 正式安装包、服务端与生产数据库。

## 从这里开始

| 想做什么 | 读哪一份 |
|---|---|
| 第一次运行、不接真实设备，了解界面之外的状态含义 | [用户手册：本地模拟器](docs/handbook/user.md) |
| 准备隔离环境、核对构建身份、为交接留证 | [部署手册：候选实验环境](docs/handbook/deployment.md) |
| 构建失败、断连、检查结果或产物身份不一致 | [故障排查](docs/handbook/troubleshooting.md) |
| 2026-12-26 内核深优化范围、回归测试与诚实边界 | [内核深优化记录](docs/KERNEL-OPT-20261226.md) |

内核已有组件接线；本地模拟器只演示内存状态机，并不是可安装的 QFRemote 成品。不要在现有仓库里重新初始化 Git 或改写主分支。

## 开发禁令

- 不引用现有生产数据库、不使用真实密钥和令牌。
- 不连接任何现役远程控制服务、不占用其端口、不向旧产品仓库写文件。
- QFCore 运行时代码、构建与 CI 不依赖旧远程控制平台；历史审计出处不算运行依赖。
- 不开发隐藏控制、锁屏绕过、UAC 绕过、未经授权的操作。
- 在真实网络通信上线前必须有成熟 TLS/QUIC 库、设备双向身份校验、短期会话权限与审计。
- 禁止把 `localhost` 原型包装成具备端到端加密或真正远控的产品。

## 计划里程碑

M0: 设计及隔离 -> M1: 模拟会话状态机 -> M2: localhost 安全信令与模拟端点 -> M3: 独立 Windows 实验 Agent 首帧/输入 -> M4: 远程中继与弱网 -> M5: Android/Web -> M6: 4.0 候选门禁。

最先阅读：`docs/PROJECT-CHARTER.md`、`docs/ARCHITECTURE.md`、`docs/QUALITY-GATES.md`、`docs/SPRINT-01.md`。

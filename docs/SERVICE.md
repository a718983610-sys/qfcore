# QFCore Agent 系统服务（P1-10）

被控端可以装成一个普通的、可见的系统服务。服务模式与前台模式是
同一个核心：服务管理器只是用 `--service` 标记启动同一个二进制，
参数与前台运行完全一致。没有隐藏、没有伪装名称、没有防卸载；
卸载按清单全清。

## 命令

```text
qfcore-agent service install   -- <agent 参数...>   # 注册服务（需管理员/root）
qfcore-agent service uninstall                     # 停服务并删除注册
qfcore-agent service start|stop|status
qfcore-agent service print-unit                    # 预览 systemd unit，不改系统
qfcore-agent service print-commands                # 预览 sc.exe 命令，不改系统
qfcore-agent service stage-install <root> <version>
qfcore-agent service stage-upgrade <root> <version>
qfcore-agent service stage-rollback <root>
qfcore-agent service stage-uninstall <root>
```

`stage-*` 只改 `<root>` 里的 `current/` 与 `previous/`（原子改名、失败把上一版放回）。
不调用 systemctl / sc.exe，也不表示服务已经装上或已经切到新二进制。
注册仍走 `install`，真机 SCM / systemd 仍未在此环境执行。

## Windows

- 服务名 `QFCoreAgent`，显示名 `QFCore Agent`，描述如实说明用途，
  在 services.msc 里可见、可停、可禁用。
- 经 `sc.exe create/description/failure/failureflag/start/stop/delete`
  管理；`print-commands` 可先看全部命令再决定。
- 默认账户 `NT AUTHORITY\LocalService`（最小权限）。LocalSystem
  仅在机主明确需要时才用，且仍然是 session 0。
- **session 0 限制（说实话）**：Windows 服务运行在 session 0，
  截不到、也注入不了交互用户桌面。服务形态适合常驻注册、心跳、
  文件服务；桌面控制需要登录用户会话内的 agent 进程。不得把
  服务当作绕过会话隔离的手段。
- 崩溃重启：失败后 5 秒、15 秒、60 秒梯度重启，计数每日重置
  （`sc failure reset= 86400 actions= restart/5000/restart/15000/restart/60000`）。

## Linux（systemd）

- unit `qfcore-agent.service` 装到 `/etc/systemd/system/`，
  `systemctl enable` 开机自启，`WantedBy=multi-user.target`。
- 专用系统账户 `qfcore-agent`（非 root），unit 带硬化项：
  `NoNewPrivileges`、`ProtectSystem=strict`、`ProtectHome`、
  `PrivateTmp`、`PrivateDevices`、空 `CapabilityBoundingSet`、
  地址族限于 AF_INET/AF_INET6/AF_UNIX。
- 状态目录 `/var/lib/qfcore-agent`、配置目录 `/etc/qfcore-agent`
  经 `StateDirectory`/`ConfigurationDirectory` 由 systemd 管理。
- 崩溃重启：`Restart=on-failure`，`RestartSec=5s`；机主主动
  `systemctl stop` 是干净停止，不会被拉起。

## 卸载全清清单

`service uninstall` 删除服务注册，并打印剩余产物清单供机主确认
（数据目录不静默删除，由机主决定）。清单由代码
`uninstall_manifest` 固定并有测试钉住，新增产物必须先登记：

| 平台 | 产物 | 处理 |
|---|---|---|
| Windows | 服务注册 `QFCoreAgent` | `sc.exe delete` |
| Windows | 注册表 `HKLM\SYSTEM\CurrentControlSet\Services\QFCoreAgent` | 随服务删除 |
| Windows | `C:\ProgramData\QFCore\Agent` 状态目录 | 清单列出，机主删除 |
| Windows | 安装目录（exe 所在目录） | 清单列出，机主删除 |
| Linux | `/etc/systemd/system/qfcore-agent.service` | 删除 + daemon-reload |
| Linux | `/var/lib/qfcore-agent`、`/etc/qfcore-agent` | 清单列出，机主删除 |
| Linux | 系统账户 `qfcore-agent` | 清单列出，机主删除 |

明确**不创建**的东西（清单里以 NotCreated 登记，可核查）：
防火墙规则、计划任务/cron、注册表自启项、事件日志源、
shell profile 钩子。

## 验证状态

命令构造、unit 生成、卸载清单完整性、参数转义均有单元测试
（全平台跑）。实际注册执行层：Windows `sc.exe` 包装
`#[cfg(windows)]`、systemd 写 unit + `systemctl`，均**未在真实
SCM/systemd 上验证**（CI 只编译），真机验收时补。

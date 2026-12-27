# MeshCentral 依赖清点台账（待验证）

> 这是基于 2026-11-20 公开 `qfremote-app` 仓库的初始线索，绝非完整依赖分析。服务器真实配置、运行进程、非公开 Agent 和部署细节尚未核验。

| 现有位置 | 可能的耦合点 | 调研动作 | 状态 |
|---|---|---|---|
| `server/meshcentral/` | 页面模板及公共资源覆盖 | 找出真正运行的 MeshCentral 进程、配置和源代码版本 | 待核验 |
| `server/webapp/` | 设备列表、桌面会话 UI | 列出每个设备/会话 API、WebSocket、页面状态绑定 | 待核验 |
| `server/ext/server.js` | 扩展业务服务与 MeshCentral 事件/用户耦合 | 静态搜索依赖、分类替换成本 | 待核验 |
| `server/ext/files-core.js` | 文件相关服务及权限 | 分清业务文件与远程设备传输 | 待核验 |
| `server/ext/events-core.js` | 在线/事件逻辑 | 标注旧协议事件来源 | 待核验 |
| `server/friends/` | 设备共享和授权映射 | 核对共享记录如何落到设备/组权限 | 待核验 |
| `server/register/`, `server/loginshim/` | 账号及登录 | 将认证与设备会话身份隔离 | 待核验 |
| `windows/main.js`, `windows/watchdog.js` | Electron WebView 控制台、重连 | 区分页面自动恢复与真正传输恢复 | 待核验 |
| `windows/lea/`, `windows/ush/` | 本地执行与 UI 交互 | 列可复用接口；保留高权限边界 | 待核验 |
| `android-app/lib/` | Flutter 登录/控制台/诊断 | 列 WebView 依赖并定位原生解码需求 | 待核验 |

必须最终产出：**调用图、协议清单、状态数据迁移图、旧 ID 到新 ID 映射表、替换顺序、撤销/回滚计划**。不得凭“代码已覆盖页面”误判远控底座已经独立。

## 当前源码基线

当前核对表见 [MC-DEPENDENCIES-CURRENT.md](MC-DEPENDENCIES-CURRENT.md)。旧冻结矩阵保留为历史记录，切换前需要按双仓候选提交重新核对。

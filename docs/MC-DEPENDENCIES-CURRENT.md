# 当前主仓的 MC 依赖核对

基线为 qfremote-app 5f16ff3f046452908e134a0c7e22020dcf1f389e。
内核起点为 f429bf9f5cbf6297b5fd7fc08f6c6d59f6d5c5f0。本表以源码调用为证据。

历史矩阵保留在原文件。本文中的路径相对主仓，行号对应主仓基线。修复后请按符号重新定位。
本表用于确定迁移范围，各模块的真实设备兼容性仍需专项验收。

```text
三、给 K08 与 M12 使用的现版本依赖核对表
----------------------------------------------------------------
  以下路径相对于 qfremote-app @ 5f16ff3。仅作只读对照，不是向主仓提交代码的指令。
  01 设备清单    windows/devices.js:27,62-106 及 server/webapp/app.js:501-584
     两端仍依赖控制通道与 nodes。新模型须保留稳定身份、组关系与复合连接状态。
  02 远程会话    windows/main.js:98-100、windows/devices.js:37-51、
                 server/webapp/app.js:2291-2340,2450-2509
     Windows 和网页用不同深链入口进入引擎。桌面、终端、设备文件须分别盘点，不能只换 URL。
  03 安卓状态    android-app/lib/core/session_stage.dart:85-115,187 起
     页面探针和预检共同驱动状态。需要受版本控制的原生桥事件和错误码表。
  04 在线观测    server/ext/server.js:1573-1615,1742-1769,1793-1832,2858-2865
     MC 清单观测时间与设备实际心跳需分开。参考主仓 D06、D07。
  05 注册登录    server/register/server.js:151-168、server/loginshim/server.js:357-412、
                 server/ext/server.js:784-816,908-917
     建号、会话核验与业务登录尚有 MC 依赖。替换桌面通道不会自动消除这些依赖。
  06 账号与停服  server/ext/server.js:95-100,427 起,1118-1166
     账号状态变更还依赖外部管理脚本和服务状态。外部脚本未入本次代码范围，参见主仓 R01。
  07 共享关系    server/friends/server.js:529-533,702-710
     共享以设备组权限为基础。不能将单个显示名直接映射成整组权限。撤销与到期须单测。
  08 文件投递    server/ext/files-core.js:347-395,430-499、server/ext/server.js:2788-2817
     仓内有同账号暂存与回执；旧矩阵列出的 server/ext/transfer-core.js 在当前提交未找到。
  09 业务扩展    server/ext/lea/lea-channel.js:125,206、server/friends/lock-bridge.js、
                 windows/privacy-lock/、windows/ush/
     现有扩展和隐私锁另有依赖。是否支持须按产品范围单独决定，不并入默认桌面权限。
  10 发布与入口  server/nginx/qfremote-proxy:87-99,234-239,250-280,321-343,381-411,478，
                 server/meshcentral/public/release.json、windows/update.js:165-198
     旧矩阵中默认代理全部未列出路径的描述已过时。新方案须分别核对下载、清单、静态页和登录。
  11 旧文件指针  原矩阵的 app-7005a01d.js 现应对照 server/webapp/app.js。
     当前提交未找到 server/ext/recording-core.js、relay-core.js、quality-core.js 及
     android-app/lib/app/session/session_coordinator.dart 这些旧路径。不能由文件名缺失
     推论线上完全没有对应能力，须记录现存实现或外置依赖的实际证据。
  12 仍需外部核验  实际 MC 版本和配置、上游源码差异、Agent 安装来源、托管与恢复机制、
     设备组权限、备份可恢复性、独立官网和正式构建来源。只收脱敏的版本与验收结果。

```

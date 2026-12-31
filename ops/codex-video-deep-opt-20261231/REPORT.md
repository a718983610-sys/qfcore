# 独立内核视频候选记录

这是 QFRemote 视频深优化任务的内核小件。未合 main、未部署、未产出正式二进制，正式验收仍为 **0/8**。

- 分支：`candidate/codex-video-deep-opt-20261231`。
- 开工来源：`origin/codex/kernel-session-stability`，`1be20e378a2dfbb79a832ad05161ded79e91e291`。
- 实测代码提交：`3ccd848c684fe3523f98aa85397d5bf318b205c5`；交付再加本报告/证据提交。最终分支完整头见交付消息和远端 ref。
- 生产源码只改 `crates/qfcore-controller/src/frame_codec.rs`，没有改 license、版本号、协议签名、宿主权限或安装/下载件。

## C01：完成帧的迟到分块重新分配内存

复现：先完整接收显示器 0 的 seq=7，再送同一帧旧分块。父版本仅收到第一块就重新保留 **524288 字节**；预期是 0，已经完成的帧不能再次发给解码器。见 [父版本红灯](evidence/core-late-chunks-red.log)。

修复：按显示器保留有界完成序号水位，在分配 partial 前丢弃已完成或更旧的序号；显式忘记显示器时一起清水位。显示器之间的序号不互相影响，新会话创建新 reassembler，显示器移除/几何变更仍走现有 forget 路径。不删除真实缺块、预算或权限检查。

新增回归 `frame_codec::tests::reassembler_ignores_completed_frame_retransmissions_without_retaining_old_chunks` 同时验证：旧块不分配、不重复发帧、显示器独立、显式重置可重建。单项父版本 0 通过 / 1 失败；修复后控制器套件 38 通过。整个工作区最终 **904 通过 / 0 失败 / 68 ignored**。原始结果见 evidence。

## 实跑范围和计数

| 范围 | 通过 | 失败 | 未运行 | 口径 |
| --- | ---: | ---: | ---: | --- |
| 来源基线 workspace，`--no-default-features` | 903 | 0 | 68 ignored | 真实编译与测试；不是 Windows 宿主 |
| 候选 workspace，同参数 | 904 | 0 | 68 ignored | 包含新增回归；89 个 test-program 汇总 |
| 额外启用 wallclock QUIC 测试 | 1 | 0 | 0 | 从上述 ignored 中实际启用一个；UDP/QUIC 回环，MockCapture/MockInput |

去除重复运行后，候选实际执行通过 **905 个不同测试**，仍有 **67 个不同 ignored 测试未运行**。不能把 ignored 写成通过或 TODO=0。

QUIC 压测实跑 120.94 秒，72 次 churn，147 次连接，73 个会话开/关，fd 基线/最大均 15；RSS 基线 19712 KiB、最大 35960 KiB。它证明真实 QUIC 回环和模拟媒体/输入的这段行为，没有证明真实 Windows 采集、OS 注入或 WAN。

工作区测试命令：

```sh
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test --workspace --no-default-features
QFCORE_REQUIRE_UDP=1 QFCORE_WALLCLOCK_SECS=120 cargo test -p qfcore-e2e --test wallclock_quic -- --include-ignored --nocapture
```

Cloud 另装了 Rust、protoc 和锁定依赖，路径由环境变量提供。初次默认 debug 构建因磁盘不足出现 linker BusError；清理本任务 target 并用上述 compact 参数后重新完整通过。这是工具/容量失败，不算产品基线测试失败，也没有删掉失败测试来过关。

## 仍需父线处理

应用仓库的 `server/product-session/NATIVE-SOFTWARE-VIEW.zh-Hans.md` 指向内核 `317d0f2e548bb16182e08884891105e0633a4fad`。该对象不在本任务已获取的内核对象中。本分支不能冒充其批准构建件；父线必须取得实际采用的源码/ABI/二进制校验值后逐件移植、构建、回归和批准部署。

三端正式渲染接线、真实宿主执行回执、光标位置/热点、多用户控制权、生产字节和真实 WAN 未因此完成。完整应用侧报告、分段原始数据、36 分钟模拟宿主记录和服务端三方/部署回滚清单在 [应用候选 REPORT.md](https://github.com/a718983610-sys/qfremote-app/blob/candidate/codex-video-deep-opt-20261231/ops/codex-video-deep-opt-20261231/REPORT.md)。

建议只挑 C01 小件到父线批准的内核源码，验证分块重复/乱序、显示器热插拔、会话重连和预算，再走批准的打包流程。回滚恢复原解码器源码并重新构建匹配件；不替换冻结 license 或拿模拟构建当正式安装件。本任务没有执行部署。

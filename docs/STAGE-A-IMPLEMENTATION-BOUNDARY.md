# Stage A 实施边界登记（P0）

- 登记日期：2026-11-25（CST）
- 实施分支：`feat/s06-imp-dispatcher-impl`
- 派生基线：`f3e2c3c2afe35552b9224dd47828749fd3abd302`
  （R2 登记提交，`feat/s06-imp-dispatcher-r2-reg` HEAD；
  提交信息：`docs: register QFCORE-IMP-GATE-001-R2 approval (dispatcher design APPROVED (DESIGN))`）
- 基线父提交：`c7950673d08a52ba2ee9dd407fa42a470e82e5b0`（已核实）
- 基线核实：`c7eaab44..f3e2c3c` 恰为 4 个提交，仅新增／修改一份设计稿
  `docs/FILE-CHANNEL-NEGOTIATION-DISPATCHER-DESIGN-v1.md`（净 +263 行），
  无生产源码、无 `.proto`、无配置／CI 差异。
- 设计依据：`docs/FILE-CHANNEL-NEGOTIATION-DISPATCHER-DESIGN-v1.md`
  （QFCORE-IMP-GATE-001-R2，dispatcher 设计 APPROVED (DESIGN)，仅限设计层批准）
- 工作树：`~/workspace/qfcore-s06-imp-dispatcher-impl`
- 基线实跑（本分支 HEAD = f3e2c3c，未改代码前）：
  `cargo test --workspace`：711 通过、0 失败、32 个结果集（30 个测试二进制＋2 个 doc-test 集），EXIT=0；
  `cargo fmt --check`：干净，EXIT=0；
  `cargo clippy --workspace --all-targets`：干净，EXIT=0。
  构建环境：cargo/rustc 1.100.0，protoc 30.2（`~/.cache/protoc/protoc-30.2/bin/protoc`，
  经 `PROTOC` 指向；首轮实跑因 PATH 无 protoc 失败 EXIT=101，属环境缺失、非基线代码问题，
  补齐后重跑全绿，未改任何代码）。
  目标目录：`~/.cache/qfcore-target-imp-dispatcher-impl`；
  临时目录：`~/.cache/qfcore-tmp`。

## 允许新增／修改的文件清单（仅此清单，超出须另行登记批准）

1. `crates/qfcore-protocol/src/negotiation.rs`（新增，dispatcher 实现本体）
2. `crates/qfcore-protocol/tests/s06_negotiation_dispatcher.rs`（新增，功能测试）
3. `crates/qfcore-protocol/tests/s06_negotiation_dispatcher_concurrency.rs`（新增，并发测试）
4. `crates/qfcore-protocol/src/lib.rs`（仅加一行 `pub mod negotiation;` 导出行）

## 禁止项

- 不改任何 `.proto` 文件。
- 不改九态机（九态会话状态机语义与转移）。
- 不改七项冻结值。
- 不改 §6 技术正文（`FILE-CHANNEL-NEGOTIATION` §6 协商技术正文）。
- 不改 `.github/workflows/ci.yml`。
- 不合 main（不得把 main 合入本分支；本分支也不得合入 main）。
- 不开真实中继（不接真实 MeshCentral／真实中继链路）。
- 不启用真实文件 I/O（实现与测试均只用内存／模拟通道）。
- 不接 Session 共享状态（不与既有 Session 共享可变状态）。
- 不接生产文件消息入口。
- 不做磁盘 I/O。

## 回退纪律

- 回退优先 `git revert`（保留历史、可追溯）。
- 不得擅自删除远程分支、不得硬重置（`git reset --hard`）、不得强制推送（`git push --force`）。
- R2 登记分支 `feat/s06-imp-dispatcher-r2-reg`（`f3e2c3c`）不得被重置或强制推送。
- 基线测试若出现失败：立即停下、如实记录失败项与日志位置，不得改代码“修基线”，向协调人汇报。

## 本文件说明

- 本文件为 P0 阶段唯一提交内容（单独提交，不含任何代码）。
- 实施线后续每一步改动都必须落在“允许清单”内；边界外改动须先停下、登记、获批。

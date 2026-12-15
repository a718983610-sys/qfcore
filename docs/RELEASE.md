# QFCore 发布工程登记（P1-05 / P1-16 / 复审第十章 10.5）

状态：开发候选发布工程库内实现完成；正式发布资格未通过。生产替换与
同步发布仍为 NO-GO。

## 接线现状（勿高估，蜘蛛网 D-09，2026-12-14）

- `BuildManifest` / `ReleaseVerifier` / `verify_release_bundle` /
  `ReleaseManager` / `migrate_config_*` / `cleanup_manifest` 目前
  **库外零引用**：三个二进制与 CI 均未调用它们，安装/升级/回退/
  配置迁移/卸载清理只有库内实现与单元测试，未接进任何实际发布或
  安装路径。
- CI 实际在用的只有 `scripts/artifact_manifest.py`（Linux Release
  与 Windows job 生成 `artifact-manifest.txt`），且测试计数未注入、
  为显式 not_run（见 §6）。「发布工程已接线」只指这条清单生成，
  不指签名验证、事务安装或回退已在真实发布中运行。

## 1. 正式产物身份链

`qfcore_protocol::release::BuildManifest` 是发布清单正本，schema 为
`qfcore.release-manifest.v1`。规范文本逐项绑定：

- 版本、源码 commit、Git tree；
- rustc、cargo、protoc 工具链版本；
- Cargo feature 集合（空集合规范写作 `default`，该词保留不用作真实 feature 名）；
- platform、target triple、profile；
- 测试 passed / failed / ignored / not_run 四项计数；
- 每个产物的名称、字节数、SHA-256。

规范文本的 SHA-256 是 `identity_digest`。解析器拒绝未知、重复、缺失字段，
拒绝非规范排序，拒绝带路径的产物名；任一字段被改都会改变身份摘要并使签名失效。

`scripts/artifact_manifest.py` 生成同一规范文本并附身份摘要注释。CI 的 Linux
Release job 用它生成 `artifact-manifest.txt`。测试计数须由实际测试运行注入
`QFCORE_TESTS_PASSED/FAILED/IGNORED/NOT_RUN`；未注入时默认 `not_run=1`，
明确表示未记录，绝不冒充通过。生产策略要求 failed=0 且 not_run=0。

二进制内嵌身份除 commit/时间外，现含 tree、rustc、cargo、protoc、target、
profile 与 protocol crate feature 集合。工作区 feature 集合以签名发布清单为准。

## 2. 签名接口与来源验证

`ReleaseVerifier` 是签名/来源验证接口，`Ed25519ReleaseVerifier::production`
只接收生产配给的公钥与 key id。`verify_release_bundle` 在触碰安装目录前依次核：

1. 清单结构与规范身份；
2. 密钥来源与策略：生产策略拒绝测试密钥；
3. 生产策略下测试结果必须全绿且无 not_run；
4. 期望 commit/tree/platform/target 与清单一致，防来源替换；
5. Ed25519 签名覆盖域名分隔符与完整规范清单；
6. 待装产物在清单内且大小、SHA-256 精确一致。

**测试密钥登记**：树内唯一发布签名密钥是 `update::TEST_UPDATE_SEED` 派生的固定
测试密钥，key id `qfcore-test-release-key`，来源 `TestOnly`，**非生产**。
它不得授权真实发布，生产策略会直接拒绝。真实私钥不得进仓库、不得进发布包，
只能留在正式签名环境；正式公钥配给与轮换尚未完成，是发布资格未关项。

## 3. 安装、升级、回退与中断恢复

`ReleaseManager` 布局：`current.bin/.version`、`previous.bin/.version`、
`staging.bin/.version`、`release.journal`，以及独立的 `identity/`、`config/`。

- 安装/升级先验签与哈希，再写 staging 与 journal；journal 在每次变更前落盘
  并 fsync，阶段为 prepared → rotating → installing → committed。
- 旧 current 转 previous 后才装新版，回退目标始终保留；有活会话拒绝交换。
- 回退走同一 journal 纪律（rollback-prepared → rollback-swapping），可逆。
- `recover()` 按 journal 阶段确定性恢复：prepared 丢弃 staging；rotating
  恢复旧 current；installing 先复核 staging 哈希再完成安装，哈希不符失败关闭；
  rollback-swapping 完成交换。启动时应先 recover 再接受会话。
- `identity/` 与 `config/` 不在产物槽内，安装、升级、回退、恢复均不写它们，
  设备身份与配置因此保全；测试逐字节核对。

## 4. 配置迁移

配置 schema 现为 2。`migrate_config_text`：无 schema 的 v1 文件插入
`schema_version = 2` 且原行逐字节保留（含 device_id）；schema=1 就地升 2；
schema=2 幂等；未来 schema、重复 schema 键失败关闭。
`migrate_config_file` 原子写并保留 `.pre-migration` 备份；中断残留临时文件
会被清掉，主文件丢失而备份存在时先恢复备份再迁移。

## 5. 卸载清理清单

`cleanup_manifest` 登记发布目录全部自有文件：current/previous/staging
产物与版本、journal、config、identity。`execute_cleanup` 默认只删产物类，
保留 identity 与 config；只有显式 `purge_identity=true` 才全清。清单路径
固定且做逃逸检查。系统服务注册项仍以 agent `service::uninstall_manifest`
为准，两份清单共同构成总卸载面。

## 6. 未关项

- 正式签名已定版 Ed25519（2026-12-15，`docs/PRODUCTION-TRUST.md`）：
  密钥生成、公钥配给清单、轮换与验签工具已实现
  （`qfcore_protocol::release_signing` + `qfcore-release-sign`）；
  真实发布密钥未生成、签名环境未建立，仪式须站长在场；
- CI Release job 的测试计数尚未由测试 job 实际注入（现为显式 not_run）；
- Windows 真机安装/升级/回退/服务卸载未验收；
- 正式安装包、生产部署与 MeshCentral 迁移清理未执行、未授权。

## Update crash recovery (2026-12-15 takeover)
`UpdateManager::recover()` restores the retained release when
an interrupted apply left no `current.bin`, and clears temp
files. Covered end-to-end (manifest -> sign -> apply ->
restart -> rollback -> crash recovery) in
`crates/qfcore-protocol/tests/update_e2e.rs`. Library-level;
production signing ceremony remains an operations step.

## 签名流程演练（2026-12-15，REHEARSAL ONLY）

`crates/qfcore-protocol/tests/release_rehearsal.rs` 在临时目录生成一把
演练私钥（0600），签一份 `BuildManifest`（schema `qfcore.release-manifest.v1`，
版本 `0.1.0-alpha`，commit 为集成头 `e3c5826ed6dc1d28d13168d4e1e49cb7f7ba3aa3`，
测试计数 `passed=6 failed=0 ignored=0 not_run=1`），然后删除该私钥。

本次本机 `cargo test -p qfcore-protocol --test release_rehearsal`：1 passed，0.14s。
标准输出含 `REHEARSAL ONLY` 与 `CI was not observed`。观察到的断言：

- `ReleasePolicy::Production` 拒绝该清单，错误是 `TestsNotGreen`（因为 `not_run` 不是 0）。没有把这次演练写成 CI 全绿。
- `ReleasePolicy::Development` 验签通过，key id 与保管密钥一致。
- 改产物首字节后验签失败。
- 只有退役密钥、没有仍有效密钥的配给被拒绝（`provisioning needs at least one active key`）。轮换后旧密钥为 retired、后继密钥为 active：旧签名是 `RetiredKey`，后继签名被接受。后继密钥同样是演练密钥，不是生产配给。
- `ReleaseManager` 安装 `0.1.0-alpha`，升级到 `0.1.1`，回退回到 `0.1.0-alpha`，`identity/keep` 字节不变。
- 函数返回前临时目录被删除，私钥路径不存在。

这不是发布候选，不是站长在场的生产仪式，没有部署，没有观察 GitHub Actions。
正式签名环境与真实发布密钥仍是 §6 的未关项。

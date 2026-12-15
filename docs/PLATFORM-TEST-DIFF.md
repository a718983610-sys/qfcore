# Platform test-count reconciliation (Linux vs Windows)

## 当前对账（基线 b5c6869，CI run 49523437027，2026-12-15）

同 SHA 两平台原始日志（`cargo test --workspace --locked --
--include-ignored`，`QFCORE_REQUIRE_UDP=1`）：Linux **923
passed / 0 failed / 0 ignored**，Windows **921 / 0 / 0**，差 2。
按测试名集合：Linux 独有 4 项（3 项 key_store、1 项非
Windows 音频后端），Windows 独有 2 项（DPAPI key_store）；
集合去重 907 / 905（同名跨测试目标合并，不代替 Cargo
汇总行）。859 / 742 等数字是不同时点/口径（本地默认跑、
含忽略项差异），不与本表混算。macOS 仅 `cargo check`，
不计入运行对账。下文 667/658 为历史基线（9a44f0c）对账，
保留不覆盖；其中「无 Windows 专属测试」在当前基线已不
成立（DPAPI 2 项）。

## 历史对账（基线 9a44f0c）

复审裁决 -002 指出 CI 原始日志统计 Linux 667 passed、Windows
658 passed，差 9 项未逐名对账。本文件逐项登记，结论：差额
全部来自平台门控测试，无 Windows 专属测试，无遗漏/失败冒充。

## 差额构成（基线 9a44f0c，667 − 658 = 9）

| # | 测试 | 位置 | 原门控 | 门控原因 | 处置 |
|---|------|------|--------|----------|------|
| 1 | `download_source_swapped_after_begin_denied` | qfcore-agent/tests/agent.rs | linux | 句柄最终路径复核只有 Linux `/proc/self/fd` 路径被测过 | 已放开 Windows：`GetFinalPathNameByHandleW` FFI 已实现，同一断言 |
| 2 | `listing_does_not_disclose_escaping_symlink_metadata` | qfcore-agent/tests/agent.rs | linux | `std::os::unix::fs::symlink` 建链 | 已放开 Windows：`symlink_file` 等价建链 |
| 3 | `authorized_receiver_planted_temp_symlink_denied_outside_untouched` | qfcore-protocol/src/file_transfer.rs | linux | 同上 | 已放开 Windows：`symlink_file` |
| 4 | `authorized_receiver_swapped_temp_object_denied_at_finish` | qfcore-protocol/src/file_transfer.rs | linux | 句柄身份/最终路径复核 | 已放开 Windows：`GetFileInformationByHandle` + 最终路径 FFI |
| 5 | `symlink_escape_denied_and_inside_link_allowed` | qfcore-protocol/src/path_policy.rs | unix | unix 建链 API | 已放开 Windows：`symlink_dir` |
| 6 | `short_name_root_link_escape_still_denied` | qfcore-protocol/src/path_policy.rs | unix | unix 建链 API | 已放开 Windows：`symlink_dir` |
| 7 | `opened_object_verified_and_read_write_separated` | qfcore-protocol/src/path_policy.rs | linux | 句柄复核 | 已放开 Windows（含 `open_dir` 的 `FILE_FLAG_BACKUP_SEMANTICS` 路径） |
| 8 | `opened_object_symlink_escape_and_planted_link_denied` | qfcore-protocol/src/path_policy.rs | linux | unix 建链 + 句柄复核 | 已放开 Windows：`symlink_file` |
| 9 | `opened_object_replaced_or_unlinked_after_check_denied` | qfcore-protocol/src/path_policy.rs | linux | 句柄复核 | 已放开 Windows |

7 项 linux-only + 2 项 unix-only = 9，与差额逐项吻合。
Windows-only 测试：0 项（`qfcore-agent/src/windows.rs` 与
`path_policy::windows_handle` 均无 `#[test]`，其覆盖靠上述
放开后的等价测试 + CI 编译）。

另有一处不计数的覆盖差异已一并补齐：
`path_traversal_and_symlink_escape_rejected`（agent.rs）原
symlink 段落 `#[cfg(unix)]`，测试在两平台都计数但 Windows
少跑 symlink 断言；现改为 `#[cfg(any(unix, windows))]`。

## 放开后的预期

- Linux / Windows 测试总数应相等（同一基线 667 / 667；
  后续新增测试若无平台门控，两平台同步增减）。以 CI 原始
  日志逐名对账为准，本文件不预先冒认 CI 结果。
- Windows symlink 创建需要特权或开发者模式。测试 helper
  `make_symlink` 创建失败即硬失败（panic），绝不静默跳过
  冒充通过；CI windows-latest runner 具备该权限，普通开发机
  若无权限会明确报错，属环境问题而非覆盖缺失。
- rename 已打开文件：Rust std 在 Windows 默认
  `FILE_SHARE_READ|WRITE|DELETE`，与 POSIX 语义一致，
  #1/#4/#9 的 swap 步骤在 Windows 可执行，断言不变。

## 不能补齐 / 保留差异

- macOS：#5/#6（unix）可跑；#1–#4、#7–#9 不跑。
  原因：非 Linux Unix 无 std 句柄最终路径 API，
  `handle_final_path` 按设计 fail-closed 返回 `None`
  （对象复核拒绝而非冒充通过）。macOS 在 CI 仅做编译
  检查（macos compile check），不计入测试数对账。
  真机/平台补齐需 macOS 专用 FFI（如 `F_GETPATH`），
  属后续平台工作，不在本对账范围冒认。
- Windows 真机后端（DXGI/SendInput/WASAPI/剪贴板/服务
  SCM）仍无真机测试，登记在 P0-14，不因本文件关闭；
  本文件只对账测试计数差，不宣称真机验收。
- `#[ignore]` 的 UDP/QUIC 测试两平台同数、CI 同口径
  `--include-ignored` 真跑，不构成差额。

## 复核方法

```sh
grep -rn -E '#\[cfg\([^]]*(target_os|windows|unix)' crates --include='*.rs'
```

逐个 cfg 门控的 `#[test]` 与上表核对；新增平台门控测试
必须同步登记本文件，否则计数差重新出现且无据可查。

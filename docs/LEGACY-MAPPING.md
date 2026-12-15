# 历史责任继承映射（P1-17）

总裁决 QFCORE-KERNEL-TOTAL-REVIEW-20261212-001 的 P1-17：隔离模型与实际实现对应核查。
正式计数不变：S06 12/21、RT-1 5/6、RT-2A 3/6、RT-3 3/5、RT-4 1/4、IC-3 G-01 4/5、
KC 0/8、S07 0/8、S07 专项 0/56、一起发 0/11。本表只做对应核查，不改计数、
不改模型文档追认实现；偏离处登记为缺口。

2026-12-14 蜘蛛网 D-10 对齐：G-3/G-5/G-6/G-10 按代码现状更新
（密钥非导出已落地、输入独立通道已定版、透明中继阶段 3 已接线、
Windows 真机部分验收），正式计数仍不变，缺口不因文档更新关闭。

标记约定（自动核查测试解析）：impl: 后跟仓库相对路径，必须存在；
test: 后跟测试函数名，必须在 crates/ 源码中出现。

## 会话状态机（STATE-MACHINE-CONTRACT / PROTOCOL-v1 §6）

| 模型要求 | 实现位置 | 测试证据 | 缺口 |
|---|---|---|---|
| 9 状态、17 事件、非法迁移拒绝 | `impl:crates/qfcore-protocol/src/lib.rs` | `test:cannot_skip_authorization` `test:cannot_enable_input_before_first_frame` | 无 |
| 租约 30s、续期 10s 申请、到期 Closed | `impl:crates/qfcore-protocol/src/lib.rs` `impl:crates/qfcore-agent/src/agent.rs` | `test:lease_expired_input_is_rejected` `test:renewal_extends_lease` | 无 |
| 恢复：原 session_id、代次恰好 +1、Closed 换新 | `impl:crates/qfcore-protocol/src/recovery.rs` `impl:crates/qfcore-server/src/server.rs` | `test:g12_recovery_keeps_session_id_and_bumps_generation_only_on_success` `test:transport_loss_recovery_generation_exactly_one` | 无 |
| 恢复 3 次、1s/2s/4s 退避、失败分类（F-03/F-04、ADR-013） | `impl:crates/qfcore-protocol/src/lib.rs` | `test:recovery_three_attempts_then_closed` `test:recovery_failure_destinations` `test:g13_reauth_source_rejected_from_transport_lost_is_invalid_transition` | 无 |
| 断线释放按键、丢未确认、不重放 | `impl:crates/qfcore-agent/src/agent.rs` | `test:transport_loss_releases_logical_keys_and_drops_unconfirmed` | 无 |
| Closed 下 SESSION_EXPIRED（U-14） | `impl:crates/qfcore-protocol/src/lib.rs` `impl:docs/ERROR-CODE-MAPPING.md` | `test:closed_input_returns_session_expired` | 无 |
| 六计时器冻结值（F-06） | `impl:crates/qfcore-protocol/src/clock.rs` | `test:timer_boundaries` | 无 |

## 授权与撤销（SESSION-AUTHORIZATION-v1 / AUTH-REV T-01～T-17）

| 模型要求 | 实现位置 | 测试证据 | 缺口 |
|---|---|---|---|
| 能力逐项授权、统一校验入口 | `impl:crates/qfcore-protocol/src/authorization.rs` `impl:crates/qfcore-agent/src/authz.rs` | `test:missing_capability_denies_only_that_operation` | 无 |
| automation.execute v1 永不可授予 | `impl:crates/qfcore-protocol/src/authorization.rs` `impl:crates/qfcore-session/src/wire.rs` | `test:matchmaking_rejections_offline_unauthorized_busy` | 无 |
| 持续授权：每操作查租约/撤销/代次（P0-04） | `impl:crates/qfcore-agent/src/authz.rs` | `test:missing_capability_denies_only_that_operation` | 无 |
| 撤销落盘、重启后仍拒、异钥匙不接管 | `impl:crates/qfcore-server/src/store.rs` `impl:crates/qfcore-server/src/registry.rs` | `test:revocation_is_terminal_and_not_recoverable` | 缺口 G-1：账号权威绑定未做（P0-01），多节点共享撤销登记未做 |
| 断线期间撤权组合（T-11） | `impl:crates/qfcore-protocol/src/lib.rs` | `test:revocation_during_transport_lost_blocks_recovery` | 无 |
| 共享用户越权（T-04）、伪造续期（T-13）、重启旧凭据（T-14） | `impl:crates/qfcore-protocol/src/credential.rs` `impl:crates/qfcore-protocol/src/revocation.rs` | `test:revoke_is_terminal` | 缺口 G-2：T-04/T-13/T-14 模型部分覆盖，真实组合未全测（与 AUTH-REV 矩阵一致） |
| 设备密钥不可导出（KSP） | `impl:crates/qfcore-protocol/src/ksp_verify.rs` | `test:timer_boundaries` | 部分解决（2026-12-13）：新增 `qfcore-agent::key_store`（Linux 0600 文件 + 内存清零，Windows 走 DPAPI 密封（device.key.dpapi，机器域 CRYPTPROTECT_LOCAL_MACHINE——服务/无配置文件会话下当前用户域报拒绝访问 os error 5，2026-12-15 腾讯云真机实证；安全性评估：同机可读 blob 的本地进程凭应用熵即可解封，边界落在配置文件 ACL+机器持有，弱于当前用户域、仍属 ADR-004 L3，明文不落盘、失败关闭，详见 key_store 模块文档）），见 `feat/k-key-nonexport`。原缺口 G-3（P0-03）Windows 后端已实现，机器域修复后待腾讯云真机复测证明 |

## 帧与重放（PROTOCOL-v1 §2/§9、M-01/M-02/M-06/M-07）

| 模型要求 | 实现位置 | 测试证据 | 缺口 |
|---|---|---|---|
| 长度先验、缓冲上限、非法毒化终局（M-02） | `impl:crates/qfcore-session/src/wire.rs` `impl:crates/qfcore-transport/src/lib.rs` | `test:input_sequence_gap_is_rejected` | 无（M-02 模型部分→实现已补，计数不因此改） |
| nonce 128 位、300s 精确边界、持久去重 | `impl:crates/qfcore-protocol/src/nonce.rs` | `test:duplicate_nonce_is_rejected` `test:timer_boundaries` | 无 |
| input_seq/frame_seq 严格连续（U-13） | `impl:crates/qfcore-session/src/lib.rs` | `test:old_sequence_is_rejected` `test:input_sequence_gap_is_rejected` | 无 |
| 版本不兼容拒绝不降级（M-01） | `impl:crates/qfcore-session/src/wire.rs` | `test:cannot_skip_authorization` | 无 |
| ALPN 冻结 qfcore/1（ADR-018） | `impl:crates/qfcore-transport/src/tls.rs` | `test:timer_boundaries` | 缺口 G-4：ALPN 已全仓 qfcore/1（实验值退役仅负测），生产真证书未定（P0-05） |
| 通道划分（PROTOCOL §2.3） | `impl:crates/qfcore-session/src/wire.rs` | `test:end_to_end_quic_loopback` | 缺口 G-5：输入独立通道已定版（2026-12-13 协议对齐，见 docs/PROTOCOL-ALIGNMENT.md）；QFCT v1 升格正式协议仍未定（P0-07） |
| 中继合同 | `impl:crates/qfcore-server/src/relay.rs` `impl:crates/qfcore-session/src/transparent.rs` `impl:docs/TRANSPARENT-RELAY.md` `impl:docs/TRANSPORT-RELAY-CONTRACT-v1.md` | `test:matchmaking_rejections_offline_unauthorized_busy` | 缺口 G-6：透明中继阶段 3 已接线（QFTE 信封+密钥交换+CONFIRM/ACK 认证，opt-in），默认仍终止式、未切换；正式合同决定未下（P0-06） |

## 文件传输（FILE-TRANSFER-v1，ADR-034）

| 模型要求 | 实现位置 | 测试证据 | 缺口 |
|---|---|---|---|
| 清单/分块哈希/提交前验收 | `impl:crates/qfcore-protocol/src/file_transfer.rs` | `test:file_round_trip_list_download_upload_resume` | 无 |
| 打开对象复核、防符号链接逃逸（P0-16） | `impl:crates/qfcore-protocol/src/path_policy.rs` `impl:crates/qfcore-agent/src/files.rs` | `test:path_traversal_and_symlink_escape_rejected` | 缺口 G-7：Windows 句柄复核已实现未真机验证（P0-14） |
| 续传身份绑定（P0-17） | `impl:crates/qfcore-protocol/src/resume.rs` | `test:file_round_trip_list_download_upload_resume` | 缺口 G-8：跨会话上传续传不支持，须新 id 重传（已登记） |

## 隐私锁与平台（ADR-032 / P0-14/P0-15）

| 模型要求 | 实现位置 | 测试证据 | 缺口 |
|---|---|---|---|
| 隐私锁六态对账 | `impl:crates/qfcore-protocol/src/privacy.rs` `impl:crates/qfcore-agent/src/privacy.rs` | `test:closing_twice_is_idempotent` | 缺口 G-9：物理熄屏状态确认未做，未确认不得宣称 LOCKED（P0-15） |
| Windows 后端 DXGI/SendInput | `impl:crates/qfcore-agent/src/windows.rs` | `test:end_to_end_quic_loopback` | 缺口 G-10：CI 编译+测试过；真机部分验收（2026-12-13：输入注入、剪贴板往返、隐私锁指令、显示器枚举通过；DXGI 截屏 vtable 修复后未复测、服务安装/卸载未测、回环帧流未测）（P0-14） |

## 缺口汇总

共 10 项缺口（G-1～G-10），全部对应既有 P0 或已登记限制，无新增未登记偏离；
模型文档未作任何追认修改。缺口关闭条件随对应 P0 整改与再次送审核销。

# QFCore 内核深优化（2026-12-26）

基线：`feat/k-integration` + PR #17 输入隔离候选头 `7ace2e8`。本线只在独立分支
`feat/k-kernel-opt-20261226` 修改；不改变生产部署、正式资格或真机验收状态。

## 已改问题

1. **旧凭据不能激活新的 SESSION_OFFER。** Agent 的握手完成回调现在回传完整的
   `AuthorizationSnapshot`；激活前核对 account/device/session/generation 与 OFFER
   一致，并要求凭据能力集合不超出 OFFER 授予集。旧会话、旧账号或更宽权限的
   已验签凭据不再能借握手任务的 HELLO 绑定进入当前 OFFER。
2. **续租复核动态授权。** `renew_lease` 不再只查撤销集合和截止时间：每次续租
   都与 `claim_relay`/恢复一样向 `SessionAuthorizer` 取当前 ceiling，原 granted
   必须全部被覆盖，否则拒绝并触发当前会话 teardown。收窄、令牌过期或 unpin
   不再靠 8 小时硬上限兜底。
3. **输入结果未知按失败关闭处理。** 已进入后端、但未确认完整宿主操作的输入
   返回 `INPUT_UNCONFIRMED` 并封闭当前输入代次；不再伪装成可重试的
   `INPUT_NOT_READY`。控制器收到 `INPUT_UNCONFIRMED`/`SESSION_EXPIRED` 等终态
   回执时清 pending、释放本地按键，不回退序号。重试同一序号前清理旧回执，
   避免把上一轮的拒绝回执当作新一轮结果。Windows 键/鼠标按下先记入释放集
   再 `SendInput`，部分插入失败也能在清理时释放。
4. **文件下载/续传/提交加固。**
   - 流式下载直接以调用方本地文件名为提交路径，不再先覆盖目录里与远端同名的
     无关联文件；临时文件用 create-new 创建。
   - `DownloadState` 可在恢复后的新代次上重绑；断线恢复后同一 partial 下载可继续，
     只取缺失块。
   - `FileReceiver::finish` 始终通过已验对象句柄重读磁盘并重算整文件 SHA-256；
     写入时哈希/内存前缀摘要不再被当作提交时真相。
   - 已完成上传的幂等 re-begin 必须同时匹配原目标目录；换目录重放同一
     transfer id 不再返回假成功。
   - 单帧放不下的文件清单立即返回 `FRAME_TOO_LARGE` 并关闭/墓碑下载上下文，
     不再等对端 120 秒超时并逐次泄漏传输上下文。
5. **断开自动接回。** `Controller::reconnect_session` 在同一个控制器对象内关闭旧
   连接、新建并认证 QUIC 连接、调用原 `recover_session`；默认按冻结的每次中断
   最多 3 次、1s/2s/4s 退避执行，永久拒绝立即停止，耗尽返回 `RECOVERY_DENIED`。
   `ProductClient::reconnect_session` 暴露产品稳定面并发布新代次 `SessionOpened`。
   不自动重放旧输入；恢复仍是完整重新鉴别与代次 +1。
6. **运行时不保留 MC 依赖。** QFCore 生产 crates/apps 无 MeshCentral 代码/客户端/
   生产地址；`verify_layout.py` 继续把旧生产引用作为硬失败项。历史审计文档保留
   原出处，不作为运行依赖或部署入口。
7. **设备管理两处状态缝。** `ProductClient` 的终态去重键纳入 session_id，同一设备
   新建会话的 generation 再次为 1 时也会各发一次 SessionClosed；并发重注册的
   `durable=false` 提交中记录不会再被第二个连接覆盖，避免同一设备两个 REGISTER_OK。

## 回归测试（随代码入仓）

- `authorization_matches_offer`：错账号/设备/会话/代次或更宽权限均拒绝。
- `lease_renewal_rechecks_dynamic_authorizer_ceiling`：收窄后下一轮续租返回 teardown 判定。
- `unknown_injection_effect_cannot_enter_backend_again`：未知效果返回
  `INPUT_UNCONFIRMED`，同代次再次输入返回 `SESSION_EXPIRED`。
- controller `input_channel_receipt_tests`：终态回执不回退序号；重用序号不命中旧回执。
- `finish_rehashes_disk_after_external_mutation`：提交前外部改一字节必须哈希失败。
- `big_file_streaming_round_trip_and_resume`：不同本地名下载不覆盖远端同名旧文件；
  换目录幂等重放被拒。
- `download_state_resumes_after_recovery_generation_advance`：恢复后 partial 下载续传。
- `reconnect_auto::controller_auto_reconnects_and_download_resumes`：真实 QUIC 回环上
  同一控制器自动重连 + 恢复 + 下载续传；默认标 `#[ignore]`，CI 以
  `QFCORE_REQUIRE_UDP=1 --include-ignored` 实跑。
- `session_closed_published_exactly_once_per_generation` 增补两个不同 session_id、
  同为 generation 1 的新会话终态事件断言。

## 边界（不冒充）

- 本机验证若通过，只能证明本机编译/测试；最终公开证据以该分支 GitHub Actions
  新头运行结果为准。
- 上述内存/UDP 回环测试不是多机真网、Windows 真机、物理键鼠回显或原生 DXGI/WASAPI
  验收。`SendInput` 成功仍表示宿主 API 接受全部事件，不等于目标窗口 UI 已消费；
  Windows 原生运行未在本环境实测。
- 跨代次上传续传仍未开放（原协议明确 `transport lost` 终止上传上下文）；本次修的是
  同代恢复后的下载续传和下载状态重绑。

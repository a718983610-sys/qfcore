# 安全与性能接手登记（2026-12-15）

基线 `abc5b76`，分支 `feat/k-takeover2-fix`。六项全部以可复跑测试落地，
不引入新依赖（模糊用固定种子 xorshift64*，基准用 std 计时）。

## 1. 模糊测试帧解析
`crates/qfcore-session/tests/fuzz_wire.rs`
- 随机缓冲（半数带合法 QFCT 头）、合法帧变异（位翻转/截断/扩展/
  长度字段腐败/头攻击）、敌意长度前缀（u32::MAX 等）、剪贴板与音频
  载荷、合法帧每个截断点。
- 不变量：不 panic、不超输入缓冲分配、未知/保留类型与版本不符必拒、
  解析成功的帧以自身类型为 tag 必过 `validate_tag_payload`、
  尾随字节必拒。默认 20,000 轮/项，`QFCORE_FUZZ_ITERS` 放大。

## 2. 权限矩阵全组合
`crates/qfcore-agent/tests/authz_matrix.rs::permission_matrix_exhaustive`
- 5 状态 × 9 操作 × 7 授权变体 × 6 代次 × 20 能力子集形状
  = 37,800 组合，逐组合核对拒绝原因与独立 oracle 的优先序
  WrongState > NoSession > Revoked > NotAuthorized >
  LeaseExpired > StaleGeneration > CapabilityMissing。
- 能力子集含 `automation.execute` 单授与全授：永不满足任何操作。

## 3. 撤销/租约全路径
同文件 `revocation_and_lease_lifecycle_paths` +
`deny_reasons_map_to_distinct_protocol_codes`
- pending 全拒 → 激活全通 → 截止前 1ms 通、截止时刻全拒（含恢复）→
  续租再通、再到期 → 租期内撤销全拒、撤销+过期保持 DEVICE_REVOKED →
  新会话不受旧撤销污染 → 代次推进后旧代次全拒 → 恢复必须严格推进
  且不得落 u64::MAX。
- 拒绝原因到 PROTOCOL-v1 §8 码逐项核对；恢复线码 LEASE_EXPIRED
  保留、其余 RECOVERY_DENIED。

## 4. 帧延迟基准
`crates/qfcore-e2e/tests/perf_bench.rs::frame_pipeline_latency`
- 640×360 关键帧编码/解码 + 30 帧 delta 编码/解码往返，
  逐帧断言解码字节与原帧一致，报 mean/p50/p95/p99/max。
- 回归界：delta 往返 p95 < 1000ms（未优化 CI 构建的宽松回归界，release 数字见打印百分位）。`QFCORE_PERF_FRAMES` 放大。

## 5. 并发压测
同文件 `concurrent_session_stress`
- 默认 8 设备并发开会话：首帧、输入回执、关闭，报开会话/首帧/
  输入回执延迟分布与总墙钟；结束断言会话计数开=关、活跃归零。
  `QFCORE_PERF_DEVICES` 放大。

## 6. 内存预算实测
同文件 `memory_budget_measured`
- 重组器喂近上限帧逐块核对 retained_bytes 与预算
  `REASSEMBLER_BUDGET_BYTES`，超预算头在分配前拒绝且零保留；
  1080p 解码基线核对 `DECODER_BASELINE_BUDGET_BYTES`。

## 诚实边界
- 模糊是确定性种子回归，不是覆盖率引导的 libFuzzer 长跑；
  放大轮数靠环境变量，CI 默认轮数只防回归。
- 延迟数字是本机内存传输 + XOR-RLE 编解码，不含真网卡、
  H.264 硬件与 DXGI 截屏；并发是内存会话，不是 QUIC 真链路。
- 内存实测核对的是登记预算与保留字节账目，不是进程 RSS 上限证明。

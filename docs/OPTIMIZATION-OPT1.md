# 深度优化 opt1（2026-12-15）

基线 `b5c6869`，分支 `feat/k-opt1-fix`。不改线格式、不改语义：
RLE op 分段与旧编码器逐字节一致（A/B 基准内断言），失败关闭与
错误优先级保持，flush/丢弃记账保持。

## 热点与改动

### 帧编解码（agent codec + controller frame_codec）
- RLE 压缩逐字节扫描 → 字宽扫描：run 检测 8 字节广播比较，
  literal 扫描 SWAR 相邻相等检测一次跳 7 字节。桌面 delta
  以长零 run 为主、关键帧以 literal 为主，两条路径都覆盖。
- XOR diff 逐字节迭代 → u64 字宽；agent 编码器 diff/packed
  缓冲复用（spare 交换），每帧零分配（payload 除外）。
- `RawFrame::packed_into` 复用缓冲，不再每帧 clone 整帧。
- Delta 解码三重拷贝（diff 缓冲 + collect + 基线 clone）→
  先校验 op 结构（错误优先级与基线不动语义不变），再原地
  XOR 到取出的基线，只剩新基线一次拷贝。agent 解码器同。

### 会话（qfcore-session）
- 明文模式 recv 每消息在 cipher 锁内 clone payload → 直接
  move，锁内只判有无 cipher。
- `decode_message_owned`：payload 复用 envelope 分配，
  不再二次分配拷贝；MessageDecoder 同路。
- Writer 批量排空：一次锁取至多 16 条/256KiB，stats 与
  mark_written 每批一次（原每消息一次锁+notify+两次原子加）。
- `send_frame_parts`：header/payload 分段写，QUIC 路径不再
  把 payload 拷贝进新 envelope 缓冲（内存管道默认拼接）。

### 中继（qfcore-server relay）
- TokenBucket acquire 每消息 `Box::pin` 递归分配 → 父桶
  （全局桶，无父级）直接调用，零分配。

### 传输（qfcore-transport stream）
- `read_into_buffer` 每 fill 分配清零 64KiB → 复用 scratch。
- `send_frame_parts`：单 LP4 前缀 + header + payload 三段写。

## 基准

`crates/qfcore-e2e/tests/opt_bench.rs`（`#[ignore]`，显式跑）：
`cargo test --release -p qfcore-e2e --test opt_bench -- --ignored --nocapture --test-threads=1`

机器为共享 CPU 且多线并行编译，墙钟绝对值不可比（优化前
load≈13、优化后 load 更高且中途 VM 重启）；可信证据是同进程
交替轮次 A/B：

| 项 | 优化前 | 优化后 | 说明 |
|---|---|---|---|
| RLE 压缩 A/B（关键帧+delta，120 iter 交替） | 22.06s | 5.97s | **3.70x**，op 流逐字节一致 |
| 关键帧编码 1080p（墙钟，load 不齐） | 7.47ms/帧 | — | 绝对值受负载污染，不作结论 |
| delta 编码 1080p（墙钟） | 5.23ms/帧 | — | 同上 |
| 会话 file 管道 64KiB（墙钟） | 49.1µs/条，1273MiB/s | — | 同上 |
| 会话 input 管道 32B（墙钟） | 3.81µs/条 | — | 同上 |

分配削减（结构性，不依赖墙钟）：delta 解码 3 次整帧分配拷贝
→1 次；agent 编码每帧 2 次整帧分配（packed clone + diff）
→0；明文 recv 每消息 1 次 payload clone →0；writer 每消息
1 次 envelope 分配拷贝 →0（QUIC）；中继 acquire 每消息
1 次 Box 分配 →0；transport 每 fill 1 次 64KiB 分配清零 →0。
锁：writer 每消息 queue 锁+notify → 每批一次；recv cipher
锁内不再拷贝。

## 未做（登记）
- 纯色关键帧 RLE 压不动（BGRA 四字节重复无字节 run，1080p
  纯色 payload≈8.29MB≈原帧）：需像素 run op，属线格式变更，
  旧解码器会拒未知 op，须走 codec 版本/裁决，不在本优化内。
- FrameBuffer take_frame 仍 drain+collect 拷贝；零拷贝需
  Bytes 化 Message payload，API 面大，另议。
- H.264 路径、真网卡/真机帧率未测，不冒充。

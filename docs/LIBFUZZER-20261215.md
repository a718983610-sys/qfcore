# libFuzzer 线格式长跑（2026-12-15）

这是覆盖引导的 libFuzzer，不是 `crates/qfcore-session/tests/fuzz_wire.rs` 里的固定种子 xorshift。那份测试仍然在，跑过（5 passed），不能记成 libFuzzer。

## 引擎

- 目标：`fuzz/fuzz_targets/wire_fuzz.rs`，调用 `qfcore_session::fuzz_oracle::exercise_wire`。
- `libfuzzer-sys` 0.4.13 自带的 libFuzzer 运行时链进 `wire_fuzz`。没有再传 `-fsanitize=fuzzer`。
- 覆盖插桩只打在 `qfcore_session` 和 `wire_fuzz` 上（`fuzz/sancov-rustc`）。构建脚本会链接的库如果也插桩，链接会缺 `__sanitizer_cov_*`，所以没有给它们插桩。
- 构建：`RUSTC_WRAPPER=$PWD/sancov-rustc PROTOC=... cargo build --release --bin wire_fuzz`（在 `fuzz/` 里，它是独立 workspace）。`rustls` 锁在 0.23.46，与主仓库一致，否则 `warnings = deny` 会因较新 rustls 的弃用告警失败。
- 启动横幅：`Running with entropic power schedule`，`246 inline 8-bit counters`。这 246 个计数器就是这次插桩的范围，不是整个工作区。
- 没有链 ASan/UBSan。启动时有三条警告：找不到 `__sanitizer_acquire_crash_state`、`__sanitizer_print_stack_trace`、`__sanitizer_set_death_callback`。崩溃栈因此不会由 ASan 打印。本次没有崩溃。

## 30 分钟

命令：

```text
./target/release/wire_fuzz <corpus> -max_total_time=1800 -print_final_stats=1 -rss_limit_mb=2048 -timeout=10
```

语料目录用了先跑 15 秒得到的种子接着搜。时钟是这次进程自己的 1800 秒，不是把 15 秒说成长跑。

2026-12-15 09:05:29Z–09:35:30Z，退出码 0。收尾：

```text
DONE  cov: 118 ft: 436 corp: 102/23Kb lim: 4096 exec/s: 203256 rss: 27Mb
Done 366064619 runs in 1801 second(s)
stat::number_of_executed_units: 366064619
stat::average_exec_per_sec:     203256
stat::new_units_added:          185
stat::slowest_unit_time_sec:    0
stat::peak_rss_mb:              27
```

边覆盖停在 118，没有继续涨。没有 panic，没有超时输入。这不是全覆盖证明，也不是多小时。没有把 xorshift 的 8000 次记进这次数字。

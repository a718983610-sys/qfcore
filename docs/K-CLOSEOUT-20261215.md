# K 线收口记录（2026-12-15）

父提交是 `feat/k-integration` 的 `26211bd8052fb9d1de144ad6b4bde8f19c2b0d86`。
本记录只写这次在 Linux 上真正跑过的结果。没有物理键盘、没有
Windows SCM、没有 DXGI / SendInput / WASAPI、没有真面板熄屏、
没有真网卡丢包。这些项不是通过。

未做、也不在本分支里重复的：把 token 接进 `AUTH_REQ`、多小时浸泡、
H.264、WASAPI、多屏热插拔、CRL/OCSP、恢复幂等、透明中继阈值。

## 这次跑过

| 项 | 结果 |
|---|---|
| 本地发布目录 install / upgrade / rollback / uninstall | 通过。只改调用者给的目录里的 `current/` 与 `previous/`。不调用 systemctl / sc.exe |
| 大文件下载断点续传 + 上传续传 + 撤销后拒绝继续拉块 | 通过（约 4 MiB 与 2 MiB 两套，进程内文件服务） |
| 虚拟键矩阵按下再松开 | 通过（`MockInputBackend`，120 个 VK）。不是 `SendInput` |
| 剪贴板图片 / 文件列表 | 通过（格式校验与 mock 后端）。不是两台机器的系统剪贴板 |
| 多屏选择 | 通过：未知编号拒绝，`None` 选主屏。`/sys/class/drm` 枚举结果 `drm=[]` |
| 帧环回时延 | debug 构建、模拟画面 `display:1`、24 帧 DiffRle 编解码：`p50_us=8798` `p95_us=9030`。不是 DXGI，也不是 release 基准 |
| 隐私锁 | 临时目录里的 sysfs 亮度文件可关可恢复。宿主机 `backlight_probe count=0`，`physical_blank=NOT_RUN` |
| 撤销与租约到期 | 每个 `ProtectedOp`（含 Recover）都被拒绝。不是多小时租约浸泡 |
| 音频播放端 | Linux 上 `play_received_frames` 返回「did not open」，单测通过，没有假装出声。Windows `wasapi_render` 是共享模式 IAudioRenderClient 代码，本机未编译、未对扬声器执行，UNVERIFIED。`MemorySink` 仍不是扬声器 |
| AIMD | 脚本曲线钉死为 `[2200001, 1540000, 1078000, 1078000]`。阈值没有改，不是现网测量 |
| 更新 | 已有 `apply_update` / `rollback` 单测通过（清单、校验、原子替换、回滚）。不是线上更新通道 |
| 诊断包 | Bearer 与 PEM 从导出文本里去掉 |
| 产品向导 / 首次运行 | 已有 `first_run_generates_identity_and_self_checks` 通过 |
| 错误码与文档对齐 | `error_code_registry` 5 项、`doc_alignment` 3 项通过。没有新增线上错误码 |
| 帧解析变异 | 固定种子 8000 次，解析器没有 panic。不是 libFuzzer |
| 权限矩阵 | 255 个可授予子集 × 9 个动作。`automation.execute` 不能进快照 |
| 设备密钥轮换 | 环先接受签名声明，重放 / 退役 / 篡改拒绝；代理在环接受之后才把标量提交到 `device.key`（0600）。服务器 `rotate_device_key` 只接受已落盘、离线、无会话的设备，nonce 和退役 kid 写入状态文件，重启后重放和回退仍拒绝。不是新的 QFCT 帧，`REGISTER_REQ` 仍不能换钥匙。不是 Windows KSP/DPAPI 真机 |
| 32 路内存会话 | `create_ms=2`，`VmRSS` 3688 → 4840 KiB（`delta_kib=1152`）。内存管道，不是 QUIC，不是中继容量 |

## 这次没跑，不能写成通过

- Windows 服务注册、升级、回滚、卸载（本机没有 `systemctl`，也没有 SCM）
- 物理屏幕熄灭、DXGI 截屏、`SendInput`、WASAPI 采集回环与 WASAPI 渲染播放（渲染代码已接线，本机不是 Windows，没有扬声器实测）
- 真网卡丢包。仓内 `s04_quic_weaknet` 是 UDP 环回上的丢包注入，默认 `#[ignore]`；本记录不把「没跑」写成通过
- 多屏热插拔、H.264、CRL/OCSP、多小时浸泡、把 token 接进 `AUTH_REQ`


## 当前状态注记（QFR-A04，基线 b5c6869 后）

上文「token 接入 AUTH_REQ 本轮未做」是该分支时点记录；
当前集成线已合入 authtoken（令牌进 AUTH_REQ、服务端验签）
与 issuance（发行侧），见 docs/ACCOUNT-AUTHORITY.md。真实
账号服务发行/撤销推送联调仍未关（P0-01），不因适配接线
关闭。历史段落保留不覆盖。

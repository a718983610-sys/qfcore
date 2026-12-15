# 媒体编码管线（P1-03）

实现：`crates/qfcore-agent/src/media_pipeline.rs`。

## 已落地（可测）

- **编码器选择/回退链**：硬件 H.264 → 软件 H.264 → DiffRle（无损
  XOR 差分+RLE）。每次尝试逐项登记（`SelectionAttempt`）；赢家不是
  第一选择时 `EncoderSelection.degraded=true`，调用方必须如实呈现，
  不许把降级说成硬件编码在跑。无可用候选时显式
  `ENCODER_UNAVAILABLE` 并列明各候选拒绝原因，不发明替代编码器。
- **H.264 适配器** `H264FrameEncoder<H: H264Encoder>`：接桌面环的
  `FrameEncoder` 契约——独立序号空间、首帧/尺寸变化/解码端请求/
  出错后恢复均强制关键帧；编码失败不推进 `frame_seq`；空访问单元
  判 `ENCODE_OUTPUT_INVALID`。流中途绝不换编码器（会作废解码端
  基线），重选只在会话边界。
- **显式错误码**：`ENCODER_UNAVAILABLE` / `ENCODER_INIT_FAILED` /
  `ENCODE_FAILED` / `ENCODE_OUTPUT_INVALID` / `BITRATE_UNSUPPORTED`，
  以 `"<CODE>: <detail>"` 前缀携带于 `AgentError::Encode`，登记于
  `docs/ERROR-CODE-MAPPING.md`（本地媒体码，无线路语义）。
- **码率自适应接口**：`AdaptiveBitrate`（AIMD：丢包>5% 或排队
  延迟>150ms 乘性下调，干净路径缓升，钳制 [min,max]）+
  `BitrateSink`。DiffRle 无码率控制，请求码率显式回
  `BITRATE_UNSUPPORTED`，不假装接受。
- **弱网丢帧策略** `FrameDropPolicy`：关键帧永不被策略丢弃；
  发送队列帧数/字节超预算丢 delta；任一 delta 被丢即参考链断裂，
  决策升级为丢弃+请求关键帧，且在关键帧真正发出前持续丢 delta
  （不伪造画面）；每轮断裂只请求一次关键帧。
- **Mock**：`MockH264Encoder`（确定性假访问单元，带 MOCK 标记，
  可注入失败/空输出）、`MockBitrateSink`，仅供测试。

## 生产接线（codec 2）

桌面发送环把编码器写在帧上的 codec 字节原样放进 QFCT
（`DESKTOP_CODEC_XOR_RLE = 1`，`DESKTOP_CODEC_H264 = 2`），不再写死
codec 1。`probe_hardware_h264` / `probe_software_h264` 调用系统
`ffmpeg`（可用 `QFCORE_FFMPEG` 指定可执行文件）：

- 硬件候选按固定顺序实际打开并要求吐出 Annex-B IDR：
  `h264_nvenc`、`h264_qsv`、`h264_amf`、`h264_mf`、
  `h264_videotoolbox`、`h264_vaapi`（需 DRM 渲染节点）、
  `h264_v4l2m2m`。第一个成功的留下，其余拒绝原因记在
  `SelectionAttempt`。探针失败不会改用 libx264 冒充硬件。
- 软件候选只接受 `libx264` 实际吐出的 IDR。
- 两者都失败时链落到 DiffRle，`degraded=true`。
- 控制端 codec 2 用同一 `ffmpeg` 解码。硬件解码器
  （`h264_cuvid`、`h264_qsv`、`h264_v4l2m2m`）只在自生成的
  libx264 IDR 探针解出完整 BGRA 后才选用；否则用软件 `h264`
  解码器，并且该探针也必须成功。进程中途不更换解码器。

Mock 访问单元仍然不是 H.264 码流，只供管线单测。

## 未验证项（登记，不冒充）

- 本接线不证明某次运行使用了硬件。没有设备、驱动或允许的设备
  节点时，硬件探针显式失败，日志写「hardware H.264 is not active」。
  不得把 libx264 或 DiffRle 的结果写成硬件编码。
- 码率默认值（初始 2 Mbps、[200 kbps, 20 Mbps]）与 AIMD 阈值是
  接口策略值，未经真机/真网测量，冻结参数前须实测（G3 U-01）。
  桌面环没有把真实网络反馈送进 AIMD。
- 丢帧策略已单测，未在真实弱网（丢包/抖动注入）下端到端验证。
- 解码对当前 GOP 自关键帧起整段重解，取最后一帧。这不是低时延
  硬件解码测量，也没有在 1080p 实况流上验收。
- 奇数宽高的帧显式 `ENCODE_FAILED`，不裁剪、不补边后假装成功。
- Windows Media Foundation / DXGI 纹理直进编码器仍未在真机验收。
- 硬件 argv 现在把 BGRA 转成 nv12（VAAPI 另加 `hwupload` 与
  `-vaapi_device`），NVENC/QSV/AMF/VideoToolbox 带低时延参数，
  VideoToolbox 带 `-allow_sw 0`。libx264 仍是 ultrafast/zerolatency，
  不带 hwupload 或 allow_sw。`select_encoder` 拒绝把 `backend_name`
  为 libx264 的候选记成硬件。这是参数与选择规则，本机没有 GPU，
  没有跑通任何硬件编码器，不能写成硬件编码已验证。

## 软件 H.264 离线实物验证（Python 实验，不代替生产探针）

[合成媒体验证入口](../tools/media_h264_lab/README.md) 直接通过 PyAV/libavcodec
调用 libx264，并将新产生的 Annex-B 字节交回 H.264 解码器逐帧比较；另有
系统 FFmpeg 路径供交叉检查。它不修改 Rust 桌面环的选择结果。生产链是否
用上 H.264，只看上一节的 ffmpeg 探针回执。硬件支持按指定后端的实跑回执
判断，不以枚举代替。

## Adaptive bitrate tuning (2026-12-15 takeover)
AIMD with anti-oscillation hold-down: after a decrease, three
clean samples must pass before probing up, and the probe is
+5% (was +10%). Still interface-policy values, not measured on
a real network; freeze only after real-network measurement.

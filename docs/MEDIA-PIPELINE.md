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

## 未验证项（登记，不冒充）

- 无真硬件/软件 H.264 库链接：Media Foundation / NVENC / QSV /
  软件编码器均未实现，`probe_hardware_h264` /
  `probe_software_h264` 恒显式失败；默认链当前恒降级 DiffRle。
- Mock 访问单元不是可解码的 H.264 码流；控制端无 H.264 解码器。
- 码率默认值（初始 2 Mbps、[200 kbps, 20 Mbps]）与 AIMD 阈值是
  接口策略值，未经真机/真网测量，冻结参数前须实测（G3 U-01）。
- 丢帧策略已单测，未在真实弱网（丢包/抖动注入）下端到端验证。

## 软件 H.264 离线实物验证（不改变默认桌面编码器）

[合成媒体验证入口](../tools/media_h264_lab/README.md) 直接通过 PyAV/libavcodec
调用 libx264，并将新产生的 Annex-B 字节交回 H.264 解码器逐帧比较；另有
系统 FFmpeg 路径供交叉检查。这里证明真实库能处理合成视频，不代表上文的
Rust 桌面探针已接线。硬件支持按指定后端的实跑回执判断，不以枚举代替。

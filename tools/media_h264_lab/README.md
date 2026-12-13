# H.264 本地编解码验证

只生成 128×96、20 fps 的 12 帧 YUV420p 色块，逐帧改变亮度和色度。没有屏幕采集、麦克风、设备控制、账户、网络流、任意输入路径或信令。不会改变桌面流默认编码器。

## 运行

在仓库根，使用独立 Python 环境（实测 Python 3.12、PyAV 16.1.0）：

    python -m pip install --only-binary=:all: av==16.1.0
    python tools/media_h264_lab/binding_roundtrip.py

这个入口**直接调用库**，不启动 ffmpeg 命令。libx264 编码后先合并为 Annex-B，再用 libavcodec 重新解析和解码，正确冲刷编解码缓存，按平面行跨度还原像素。检查画面数量、大小、顺序及最差单帧 PSNR（30 dB 是固定夹具的验错阈值，不是产品指标）。输出当前的库版本、实际编码器、字节数及 SHA-256。编解码库版本不同可以产生不同的合格码流，摘要不是跨版本金样。

安装有 FFmpeg、FFprobe 且启用了 libx264 时，可另跑：

    python tools/media_h264_lab/roundtrip.py
    python -m unittest discover -s tools/media_h264_lab -v

默认软件模式必须实际产生可解码码流。选择硬件时，例：`python tools/media_h264_lab/binding_roundtrip.py --backend nvenc` 或 `--backend qsv`。后端不能初始化时返回非零、报告指定编码器；绝不悄悄回退。驱动、平台能力和像素格式协商需在有对应设备的环境另测。此实验不证明硬件、端到端时延、Rust 默认路径或全仓验收。

## 依赖与交付边界

不将二进制、驱动或 Python wheel 纳入此仓库或发行物。FFmpeg 各构建的配置和许可不同；正式分发前单独审查所选构建及 x264 的许可、再分发和相关专利条件。本地验证不是发布授权。参考 [PyAV CodecContext](https://pyav.org/docs/stable/api/codec.html) 和 [FFmpeg 官方许可说明](https://ffmpeg.org/legal.html)。

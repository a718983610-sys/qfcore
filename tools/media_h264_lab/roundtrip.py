"""Real H.264 codec test, strictly offline synthetic YUV frames; no capture or input URLs."""
import argparse
import hashlib
import json
import math
import subprocess

W, H, N = 128, 96, 12
BACKENDS = {"software": "libx264", "nvenc": "h264_nvenc", "qsv": "h264_qsv"}
COMMON = ["-hide_banner", "-v", "error", "-nostdin", "-protocol_whitelist", "pipe"]


def frames():
    # Distinct luma and chroma patterns; black, frozen and reordered outputs must not pass.
    return [bytes(16 + ((x // 8 * 29 + y // 8 * 17 + n * 47) % 220)
                  for y in range(H) for x in range(W))
            + bytes([64 + n * 7]) * (W * H // 4)
            + bytes([190 - n * 9]) * (W * H // 4) for n in range(N)]


class ToolFailure(RuntimeError):
    pass


def run(argv, data=b""):
    try:
        p = subprocess.run(argv, input=data, capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ToolFailure(f"cannot execute {argv[0]}: {exc}") from exc
    if p.returncode:
        raise ToolFailure(f"{argv[0]} exit {p.returncode}: "
                          + p.stderr.decode(errors="replace")[-1000:].strip())
    return p.stdout


def assess(raw, originals):
    size = W * H * 3 // 2
    if len(raw) != size * len(originals):
        raise ValueError("decoded byte count mismatch")
    errors = [sum((a-b)**2 for a,b in zip(frame, raw[i*size:(i+1)*size]))/size
              for i, frame in enumerate(originals)]
    worst = max(errors)
    if worst > 65.025:  # 30 dB fixture guard, not a product quality target
        raise ValueError(f"wrong frame order/content or excessive loss (worst MSE {worst:.3f})")
    return round(10*math.log10(255**2/worst), 3) if worst else "lossless"


def roundtrip(backend):
    name = BACKENDS[backend]
    src = frames()
    pkt = run(["ffmpeg", *COMMON, "-f", "rawvideo", "-pixel_format", "yuv420p",
               "-video_size", f"{W}x{H}", "-framerate", "20", "-i", "pipe:0",
               "-an", "-c:v", name, "-b:v", "2M", "-g", "6", "-bf", "0",
               "-threads", "1", "-frames:v", str(N), "-f", "h264", "pipe:1"], b"".join(src))
    streams = json.loads(run(["ffprobe", "-v", "error", "-protocol_whitelist", "pipe",
                             "-f", "h264", "-show_streams", "-count_frames", "-of", "json",
                             "pipe:0"], pkt))["streams"]
    if len(streams) != 1 or (streams[0]["codec_name"],streams[0]["width"],streams[0]["height"],
        int(streams[0]["nb_read_frames"])) != ("h264", W,H,N):
        raise ValueError("stream metadata does not match generated input")
    raw = run(["ffmpeg", *COMMON, "-f", "h264", "-c:v", "h264", "-i", "pipe:0",
               "-pix_fmt", "yuv420p", "-threads", "1", "-f", "rawvideo", "pipe:1"], pkt)
    psnr = assess(raw, src)
    return {"result":"PASS", "encoder":name, "decoder":"h264", "ffmpeg":run(
        ["ffmpeg","-version"]).decode().splitlines()[0], "source":"synthetic YUV420p",
        "width":W, "height":H, "frames":N, "input_bytes":sum(map(len,src)),
        "annex_b_bytes":len(pkt), "decoded_bytes":len(raw), "worst_frame_psnr_db":psnr,
        "bitstream_sha256":hashlib.sha256(pkt).hexdigest(),
        "decoded_sha256":hashlib.sha256(raw).hexdigest()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=BACKENDS, default="software")
    args = parser.parse_args()
    try:
        print(json.dumps(roundtrip(args.backend), indent=2, ensure_ascii=False))
    except (RuntimeError, ValueError, KeyError) as exc:
        print(json.dumps({"result":"FAILED", "requested_encoder":BACKENDS[args.backend],
                          "reason":str(exc)}, ensure_ascii=False))
        raise SystemExit(1)

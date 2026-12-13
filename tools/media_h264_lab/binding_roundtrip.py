"""In-process libavcodec encode/decode on generated frames; no capture, network or external input."""
import argparse
import hashlib
import json
from fractions import Fraction

import av
from roundtrip import BACKENDS, W, H, N, frames, assess


def fill_frame(raw, pts):
    frame = av.VideoFrame(W, H, 'yuv420p')
    offset = 0
    for plane in frame.planes:
        buf = bytearray(plane.buffer_size)
        for y in range(plane.height):
            a = y * plane.line_size
            buf[a:a+plane.width] = raw[offset:offset+plane.width]
            offset += plane.width
        plane.update(buf)
    if offset != len(raw):
        raise ValueError("plane byte count")
    frame.pts = pts
    frame.time_base = Fraction(1, 20)
    return frame


def unpack(frame):
    if (frame.width, frame.height, frame.format.name) != (W, H, 'yuv420p'):
        raise ValueError("unexpected decoded format/size")
    out = bytearray()
    for plane in frame.planes:
        buf = bytes(plane)
        for y in range(plane.height):
            start = y*plane.line_size
            out.extend(buf[start:start+plane.width])
    return bytes(out)


def prove(backend):
    encoder = av.CodecContext.create(BACKENDS[backend], 'w')
    encoder.width, encoder.height, encoder.pix_fmt = W, H, 'yuv420p'
    encoder.time_base = Fraction(1, 20)
    encoder.framerate = Fraction(20, 1)
    encoder.bit_rate = 2_000_000
    encoder.thread_count = 1
    encoder.gop_size = 6
    encoder.max_b_frames = 0
    encoder.open()  # Fail explicitly; never fall back to another encoder.
    original = frames()
    packets = []
    for pts, raw in enumerate(original):
        packets.extend(encoder.encode(fill_frame(raw, pts)))
    packets.extend(encoder.encode(None))
    bitstream = b''.join(bytes(p) for p in packets)
    if not bitstream.startswith((b'\x00\x00\x01', b'\x00\x00\x00\x01')):
        raise ValueError("not Annex-B")
    decoder = av.CodecContext.create('h264', 'r')
    decoder.thread_count = 1
    decoded = []
    # Reparse a byte stream instead of carrying encoder AVPacket metadata through.
    for packet in decoder.parse(bitstream) + decoder.parse(b''):
        decoded.extend(decoder.decode(packet))
    decoded.extend(decoder.decode(None))
    packed = b''.join(unpack(frame) for frame in decoded)
    quality = assess(packed, original)
    return {"result":"PASS", "library":"PyAV "+av.__version__,
            "libavcodec":list(av.library_versions['libavcodec']),
            "encoder":encoder.name, "decoder":decoder.name,
            "decoded_frames":len(decoded), "raw_bytes":len(packed),
            "annex_b_bytes":len(bitstream), "bitstream_sha256":hashlib.sha256(bitstream).hexdigest(),
            "worst_frame_psnr_db":quality}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--backend', choices=BACKENDS, default='software')
    a = p.parse_args()
    try:
        print(json.dumps(prove(a.backend), indent=2))
    except (ValueError, av.error.FFmpegError) as exc:
        print(json.dumps({"result":"FAILED", "requested_encoder":BACKENDS[a.backend], "reason": str(exc)}))
        raise SystemExit(1)

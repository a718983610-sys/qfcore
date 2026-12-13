"""Offline QFCore Python reference/packaging microbenchmarks."""
import argparse
import contextlib
import hashlib
import io
import json
import platform
import runpy
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WIRE = "crates/qfcore-protocol/tests/golden-vectors/build_vectors.py"
MANIFEST = "scripts/artifact_manifest.py"


def measure(fn, samples, warmup, batch):
    if not (1 <= samples <= 200 and 0 <= warmup <= 50 and batch >= 1):
        raise ValueError("samples 1..200, warmup 0..50, positive batch required")
    data = []
    for n in range(warmup + samples):
        start = time.perf_counter_ns()
        for _ in range(batch):
            fn()
        elapsed = time.perf_counter_ns() - start
        if n >= warmup:
            data.append(elapsed / batch)
    ordered = sorted(data)
    return {"unit": "ns/op", "batch": batch, "raw": data,
            "p50": ordered[(samples * 50 + 99) // 100 - 1],
            "p95": ordered[(samples * 95 + 99) // 100 - 1]}


def benchmark(samples=15, warmup=3):
    with contextlib.redirect_stdout(io.StringIO()):
        wire = runpy.run_path(str(ROOT / WIRE))
    artifact = runpy.run_path(str(ROOT / MANIFEST))["artifact_entry"]
    fixture = bytes(range(256)) * 4
    def encode():
        return wire["f_varint"](1, 300) + wire["f_len"](2, fixture)
    encoded = encode()
    def decode():
        return wire["decode_fields"](encoded)
    if decode() != [(1, 0, 300), (2, 2, fixture)]:
        raise ValueError("wire fixture differs")
    cases = {}
    for key, fn in (("wire-ref-encode", encode), ("wire-ref-decode", decode)):
        cases[key] = measure(fn, samples, warmup, 200)
    with tempfile.TemporaryDirectory() as tmp:
        for size in (4096, 1048576):
            path = Path(tmp) / "artifact.bin"
            data = fixture * (size // len(fixture))
            path.write_bytes(data)
            if artifact(path) != (hashlib.sha256(data).hexdigest(), size, path.name):
                raise ValueError("artifact manifest hash differs")
            cases[f"artifact-{size}B"] = measure(lambda: artifact(path), samples, warmup, 4)
    return {"schema": "qfcore.offline-perf.v1", "python": platform.python_version(),
            "os": platform.system(), "arch": platform.machine(),
            "clock": "perf_counter_ns", "warmup": warmup, "samples": samples,
            "wire_bytes": len(encoded), "source_sha256": {
                p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in (WIRE, MANIFEST)},
            "cases": cases}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=15)
    parser.add_argument("--warmup", type=int, default=3)
    opts = parser.parse_args()
    try:
        print(json.dumps(benchmark(opts.samples, opts.warmup), sort_keys=True))
    except ValueError as exc:
        parser.error(str(exc))

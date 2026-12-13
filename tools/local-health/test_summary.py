import json
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("summary.py").resolve()


def sample():
    return {
        "component": "example-private-identifier", "version": "private-build-label",
        "uptime_ms": 5100, "devices_online": 2, "devices_total": 4, "sessions_active": 1,
        "extra": "private note",
        "metrics": {"connections_total": 5, "sessions_opened": 2,
                    "sessions_closed": 1, "queue_dropped": 3,
                    "rejections_by_code": {"OPAQUE_PRIVATE_LABEL": 2, "OTHER": 1}},
    }


def invoke(data):
    return subprocess.run([sys.executable, "-I", str(SCRIPT)], input=data,
                          capture_output=True, check=False, timeout=5)


class TestSnapshot(unittest.TestCase):
    def test_frozen_fields_only(self):
        r = invoke(json.dumps(sample()).encode())
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stderr, b"")
        self.assertEqual(json.loads(r.stdout), {
            "uptime_ms": 5100, "devices_online": 2, "devices_total": 4,
            "sessions_active": 1, "connections_total": 5, "sessions_opened": 2,
            "sessions_closed": 1, "queue_dropped": 3, "rejections_total": 3,
        })

    def test_counter_ranges(self):
        for v in [False, True, -1, 1.5, 1 << 64, "123", None]:
            with self.subTest(v=v):
                obj = sample()
                obj["metrics"]["queue_dropped"] = v
                self.rejected(json.dumps(obj).encode())

    def test_rejection_sum_overflow(self):
        obj = sample()
        obj["metrics"]["rejections_by_code"] = {"x": (1 << 64) - 1, "y": 1}
        self.rejected(json.dumps(obj).encode())

    def test_invalid_and_duplicate(self):
        for raw in [b"", b'{"private info":', b"\xff", b"[]" , b"x"*65537,
                    json.dumps({"bundle": "qfcore-diagnostic-v1", "health": sample()}).encode(),
                    json.dumps(sample()).replace('"uptime_ms":', '"uptime_ms":0,"uptime_ms":').encode()]:
            with self.subTest(length=len(raw)):
                self.rejected(raw)

    def test_zero_and_max(self):
        obj = sample()
        obj["metrics"].update(queue_dropped=(1 << 64)-1, rejections_by_code={})
        out = json.loads(invoke(json.dumps(obj).encode()).stdout)
        self.assertEqual(out["queue_dropped"], (1 << 64)-1)
        self.assertEqual(out["rejections_total"], 0)

    def rejected(self, raw):
        r = invoke(raw)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stdout, b"")
        self.assertEqual(r.stderr, b"invalid QFCore health snapshot\n")


if __name__ == "__main__":
    unittest.main()

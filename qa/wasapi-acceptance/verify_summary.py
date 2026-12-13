"""Validate an operator's redacted Windows audio acceptance summary, never a recording."""
import argparse
import json
import re
from pathlib import Path

REQUIRED = {
    "status", "candidate_sha", "platform", "backend", "local_consent",
    "synthetic_tone_only", "recording_saved", "sample_rate", "channels",
    "frame_ms", "sample_format", "frame_count", "frame_bytes",
    "frames_after_stop", "unavailable_does_not_fake", "raw_receipt_sha256",
}
EXPECTED = {
    "status": "PASS", "platform": "windows", "backend": "WASAPI",
    "local_consent": True, "synthetic_tone_only": True, "recording_saved": False,
    "sample_rate": 48000, "channels": 2, "frame_ms": 20,
    "sample_format": "s16le", "frame_bytes": 3840, "frames_after_stop": 0,
    "unavailable_does_not_fake": True,
}


def check(document, sha):
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("invalid expected candidate")
    if not isinstance(document, dict) or set(document) != REQUIRED:
        raise ValueError("unexpected receipt shape; audio payloads are not accepted")
    if document["candidate_sha"] != sha:
        raise ValueError("receipt does not identify this candidate")
    for k, expected in EXPECTED.items():
        got = document[k]
        if type(got) is not type(expected) or got != expected:
            raise ValueError(f"{k} has not met the stated condition")
    count = document["frame_count"]
    if type(count) is not int or not 10 <= count <= 10_000:
        raise ValueError("invalid test frame count")
    pin = document["raw_receipt_sha256"]
    if not isinstance(pin, str) or not re.fullmatch(r"[0-9a-f]{64}", pin) or pin == "0" * 64:
        raise ValueError("missing receipt identity")


def no_duplicates(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate receipt field")
        result[k] = v
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sha", required=True)
    p.add_argument("summary", type=Path)
    args = p.parse_args()
    try:
        with args.summary.open("rb") as f:
            b = f.read(8193)
        if len(b) > 8192:
            raise ValueError("summary exceeds 8192 bytes")
        check(json.loads(b, object_pairs_hook=no_duplicates), args.sha)
    except (OSError, ValueError) as e:
        p.exit(1, f"RECEIPT NOT ACCEPTED: {e}\n")
    print("Receipt fields and candidate match. Independent Windows device test not verified.")


if __name__ == "__main__":
    main()

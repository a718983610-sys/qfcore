#!/usr/bin/env python3
"""Verify the hex published in docs/adr/003-serialization.md §2.10.6 matches
the independently computed golden vectors: extract every long hex literal
from the section and check it against the vectors computed by the sibling
build_vectors.py.

Paths are resolved relative to this script, anchored at the repository root
(script directory parents[3]), so the check works from any checkout path,
any machine, and any invoking user. No absolute paths are used anywhere.

Run from this directory: python3 verify_doc_hex.py
"""
import re
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[3]  # crates/qfcore-protocol/tests/golden-vectors -> repo root
BUILD_VECTORS = SCRIPT_DIR / "build_vectors.py"
DOC_PATH = REPO_ROOT / "docs" / "adr" / "003-serialization.md"

# Load the vector definitions from build_vectors.py without running its
# trailing print block; decode_fields is re-used here as the wire reader.
exec(BUILD_VECTORS.read_text(encoding="utf-8").split(
    "# ---- independent verification")[0].replace('print(', '# print('))

doc = DOC_PATH.read_text(encoding="utf-8")
sec = doc.split("#### 2.10.6")[1].split("#### 2.10.7")[0]

# long hex literals (code spans) in the section
hexes = re.findall(r"`([0-9a-f]{8,})`", sec)
print(f"found {len(hexes)} long hex literals")
by_len = {}
for h in hexes:
    by_len.setdefault(len(h) // 2, []).append(h)

# expected byte lengths: base env 101, hs 51, auth 158, ctrl 30,
# V-01 104, V-02 54, V-03 161, V-04 33, V-05 158, V-06 53, V-07 85,
# V-08 103, V-09 4, V-10 7, V-11 51, V-12 99, V-13 108
expected = {
    "BASE Envelope": (101, ENVELOPE),
    "BASE Handshake": (51, HANDSHAKE),
    "BASE Authorization": (158, AUTHORIZATION),
    "BASE Control": (30, CONTROL),
    "V-01": (104, V["V-01"]), "V-02": (54, V["V-02"]),
    "V-03": (161, V["V-03"]), "V-04": (33, V["V-04"]),
    "V-05": (158, V["V-05"]), "V-06": (53, V["V-06"]),
    "V-07": (85, V["V-07"]), "V-08": (103, V["V-08"]),
    "V-09": (4, V["V-09"]), "V-10": (7, V["V-10"]),
    "V-11": (51, V["V-11"]), "V-12": (99, V["V-12"]),
    "V-13": (108, V["V-13"]),
}
found = {}
for h in hexes:
    found.setdefault(bytes.fromhex(h), []).append(h)
missing = []
for name, (n, b) in expected.items():
    if b not in found:
        missing.append(name)
    else:
        print(f"OK {name}: {n} B present in doc, byte-identical")
assert not missing, f"missing from doc: {missing}"
# also decode each doc hex to prove well-formed wire bytes
for h in hexes:
    b = bytes.fromhex(h)
    if len(b) in (4, 7):
        continue  # V-09 prefix / V-10 partial stream handled separately
    if len(b) == 108:
        # V-13 full-chain vector: 4-byte big-endian length prefix + Envelope.
        # Strip the prefix, then decode the Envelope and its inner payload.
        assert int.from_bytes(b[:4], "big") == len(b) - 4 == 104
        env_fs = decode_fields(b[4:])
        assert [f[0] for f in env_fs] == [1, 2, 3, 4, 5, 6, 7, 8, 9]
        inner = [f for f in env_fs if f[0] == 9][0][2]
        assert inner == V["V-02"]
        assert decode_fields(inner)[-1] == (99, 0, 1)
        continue
    fs = decode_fields(b)
    assert fs, h[:20]
print("DOC HEX VERIFICATION PASSED")

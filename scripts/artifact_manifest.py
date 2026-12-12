#!/usr/bin/env python3
"""Artifact manifest generator (total-review P1-05).

Usage: artifact_manifest.py <file> [<file> ...]

Prints a deterministic manifest to stdout, one line per artifact,
sorted by file name:

    <sha256-hex>  <size-bytes>  <file-name>

Only base names are recorded — never local paths. Exits non-zero
if any artifact is missing or unreadable, so CI fails instead of
publishing an incomplete manifest.
"""

import hashlib
import os
import sys


def manifest_line(path: str) -> str:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
            size += len(chunk)
    return f"{digest.hexdigest()}  {size}  {os.path.basename(path)}"


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: artifact_manifest.py <file> [<file> ...]", file=sys.stderr)
        return 2
    lines = []
    for path in argv:
        try:
            lines.append(manifest_line(path))
        except OSError as error:
            print(f"artifact_manifest: {path}: {error}", file=sys.stderr)
            return 1
    for line in sorted(lines, key=lambda entry: entry.rsplit("  ", 1)[-1]):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

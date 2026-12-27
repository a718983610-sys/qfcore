#!/usr/bin/env python3
"""QFCore Lab foundation integrity / isolation sanity check (not a security audit)."""
from pathlib import Path
import sys
root = Path(__file__).resolve().parent.parent
required = [
    'Cargo.toml', 'README.md', 'crates/qfcore-protocol/src/lib.rs',
    'apps/qfcore-sim/src/main.rs', 'docs/PROJECT-CHARTER.md',
    'docs/ARCHITECTURE.md', 'docs/PROTOCOL-v0.md',
    'docs/THREAT-MODEL.md', 'docs/QUALITY-GATES.md',
    'docs/MESH-DEPENDENCY-AUDIT.md', 'docs/MIGRATION-PLAN.md',
]
missing = [p for p in required if not (root / p).is_file()]
if missing:
    sys.exit("Missing: " + ", ".join(missing))
for section in ['crates', 'apps']:
    for path in (root / section).rglob('*'):
        if not path.is_file():
            continue
        contents = path.read_text(encoding='utf-8')
        for forbidden in ['app.qfremote.top', 'qfremote-app/', '/opt/meshcentral/',
                          'CreateRemoteThread', 'VirtualAllocEx']:
            if forbidden in contents:
                raise AssertionError(f"Unexpected production/sensitive reference: {path} -> {forbidden}")
print('PASS: QFCore Lab file layout and basic source isolation checks')
print('NOTE: no Rust build or security testing is performed by this Python script')

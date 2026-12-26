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
]
missing = [p for p in required if not (root / p).is_file()]
assert not missing, f"Missing: {missing}"

# Runtime, build, CI and dependency inputs must not retain the retired
# MeshCentral control plane. Historical audit/provenance documents are
# not runtime inputs and are intentionally excluded from this scan.
runtime_files = []
for section in ['crates', 'apps', '.github', 'proto']:
    for path in (root / section).rglob('*'):
        if path.is_file():
            runtime_files.append(path)
runtime_files += [root / name for name in ['Cargo.toml', 'Cargo.lock', '.gitlab-ci.yml']]
for path in runtime_files:
    contents = path.read_text(encoding='utf-8', errors='ignore').casefold()
    for forbidden in ['app.qfremote.top', 'qfremote-app/', '/opt/meshcentral/',
                      'createremotethread', 'virtualallocex',
                      'meshcentral', 'mesh agent', 'meshagent', 'meshrelay', 'meshcore']:
        if forbidden in contents:
            raise AssertionError(f"Unexpected production/sensitive reference: {path} -> {forbidden}")
print('PASS: QFCore Lab file layout and basic source isolation checks')
print('NOTE: no Rust build or security testing is performed by this Python script')

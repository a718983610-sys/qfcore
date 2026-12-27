#!/usr/bin/env python3
"""QFCore Lab foundation integrity / isolation sanity check (not a security audit)."""
from pathlib import Path
import sys
import tomllib
root = Path(__file__).resolve().parent.parent
required = [
    'Cargo.toml', 'README.md', 'crates/qfcore-protocol/src/lib.rs',
    'apps/qfcore-sim/src/main.rs', 'docs/PROJECT-CHARTER.md',
    'docs/ARCHITECTURE.md', 'docs/PROTOCOL-v0.md',
    'docs/THREAT-MODEL.md', 'docs/QUALITY-GATES.md',
    'docs/MESH-DEPENDENCY-AUDIT.md', 'docs/MIGRATION-PLAN.md',
]
required += ['Cargo.lock', '.github/workflows/ci.yml']
try:
    workspace = tomllib.loads((root / 'Cargo.toml').read_text(encoding='utf-8'))
    for pattern in workspace['workspace']['members']:
        members = list(root.glob(pattern))
        if not members:
            sys.exit('Missing workspace member: ' + pattern)
        for member in members:
            manifest = member / 'Cargo.toml'
            required.append(str(manifest.relative_to(root)))
            if manifest.is_file():
                package = tomllib.loads(manifest.read_text(encoding='utf-8'))
                entrypoints = [member / 'src/lib.rs', member / 'src/main.rs']
                if 'lib' in package:
                    entrypoints.append(member / package['lib'].get('path', 'src/lib.rs'))
                entrypoints += [member / b.get('path', 'src/main.rs') for b in package.get('bin', [])]
                if not any(p.is_file() for p in entrypoints):
                    sys.exit('Missing Rust entrypoint: ' + str(member.relative_to(root)))
except (OSError, ValueError, KeyError) as error:
    sys.exit('Invalid workspace manifest: ' + str(error))
missing = [p for p in required if not (root / p).is_file()]
if missing:
    sys.exit("Missing: " + ", ".join(missing))
for section in ['crates', 'apps']:
    for path in (root / section).rglob('*'):
        if not path.is_file():
            continue
        # Scan defined source/config formats. Binary fixtures have no text semantics.
        if path.suffix.lower() not in {'.rs', '.toml', '.md', '.txt', '.json', '.yaml', '.yml', '.py', '.sh', '.ps1'}:
            continue
        try:
            contents = path.read_text(encoding='utf-8')
        except (UnicodeError, OSError) as error:
            sys.exit(f"Unreadable source text: {path.relative_to(root)} ({type(error).__name__})")
        for forbidden in ['app.qfremote.top', 'qfremote-app/', '/opt/meshcentral/',
                          'CreateRemoteThread', 'VirtualAllocEx']:
            if forbidden in contents:
                raise AssertionError(f"Unexpected production/sensitive reference: {path} -> {forbidden}")
print('PASS: QFCore Lab file layout and basic source isolation checks')
print('NOTE: no Rust build or security testing is performed by this Python script')

#!/usr/bin/env python3
"""Canonical QFCore release build manifest (P1-05).

Usage: artifact_manifest.py <file> [<file> ...]

Prints exact qfcore.release-manifest.v1 canonical text parsed by
qfcore_protocol::release::BuildManifest, followed by its SHA-256
identity digest as a comment. Inputs come from checkout/toolchain
and QFCORE_* environment overrides. Test counts default to
passed/failed/ignored=0 and not_run=1: unrecorded tests are explicit,
never silently green. Only base artifact names are recorded.
"""
import hashlib, os, platform, re, subprocess, sys

def command_lines(argv):
    try:
        out = subprocess.run(argv, check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError):
        return []
    return [line.strip() for line in out.stdout.splitlines() if line.strip()]

def command_text(argv):
    lines = command_lines(argv)
    return lines[0].replace(" ", "-") if lines else "unknown"

def host_target():
    for line in command_lines(["rustc", "-vV"]):
        if line.startswith("host:"):
            return line.split(":", 1)[1].strip()
    return "unknown"

def env_or(name, fallback):
    return os.environ.get(name, "").strip() or fallback

def workspace_version():
    try:
        text = open("Cargo.toml", encoding="utf-8").read()
    except OSError:
        return "0.0.0"
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
    return match.group(1) if match else "0.0.0"

def count_env(name, fallback):
    value = os.environ.get(name, "").strip()
    if not value:
        return fallback
    if not value.isdigit():
        raise ValueError(f"{name} must be a non-negative integer")
    return int(value)

def artifact_entry(path):
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk); size += len(chunk)
    return digest.hexdigest(), size, os.path.basename(path)

def main(argv):
    if not argv:
        print("usage: artifact_manifest.py <file> [<file> ...]", file=sys.stderr); return 2
    try:
        artifacts = sorted((artifact_entry(p) for p in argv), key=lambda x: x[2])
        features = env_or("QFCORE_RELEASE_FEATURES", "default")
        if features != "default":
            parts = sorted({x.strip() for x in features.split(",") if x.strip()})
            if not parts or "default" in parts:
                raise ValueError("QFCORE_RELEASE_FEATURES is invalid")
            features = ",".join(parts)
        lines = [
            "schema=qfcore.release-manifest.v1",
            f"version={env_or('QFCORE_RELEASE_VERSION', workspace_version())}",
            f"commit={env_or('QFCORE_BUILD_COMMIT', command_text(['git','rev-parse','HEAD']))}",
            f"tree={env_or('QFCORE_BUILD_TREE', command_text(['git','rev-parse','HEAD^{tree}']))}",
            f"rustc={command_text(['rustc','--version'])}",
            f"cargo={command_text(['cargo','--version'])}",
            f"protoc={command_text([os.environ.get('PROTOC','protoc'),'--version'])}",
            f"features={features}",
            f"platform={env_or('QFCORE_RELEASE_PLATFORM', platform.system().lower())}",
            f"target={env_or('QFCORE_RELEASE_TARGET', host_target())}",
            f"profile={env_or('QFCORE_RELEASE_PROFILE', 'release')}",
            f"tests_passed={count_env('QFCORE_TESTS_PASSED', 0)}",
            f"tests_failed={count_env('QFCORE_TESTS_FAILED', 0)}",
            f"tests_ignored={count_env('QFCORE_TESTS_IGNORED', 0)}",
            f"tests_not_run={count_env('QFCORE_TESTS_NOT_RUN', 1)}",
        ]
        lines += [f"artifact={sha} {size} {name}" for sha, size, name in artifacts]
    except (OSError, ValueError) as error:
        print(f"artifact_manifest: {error}", file=sys.stderr); return 1
    text = "\n".join(lines) + "\n"
    sys.stdout.write(text)
    print(f"# identity_digest={hashlib.sha256(text.encode()).hexdigest()}")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

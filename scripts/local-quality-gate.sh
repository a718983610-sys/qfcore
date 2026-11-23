#!/usr/bin/env bash
# QFCore Local Quality Gate — QFCORE-ADR-003-A03 §四
# GitLab CI 被身份验证阻塞期间的过渡检查；本地通过只记 LOCAL-PASS，绝不记 CI-PASS。
# 用法：从干净工作树运行 ./scripts/local-quality-gate.sh
set -euo pipefail

# 固定工具链路径（本机 cargo 在 /home/hatch/.cargo/bin，gitleaks 在 ~/.local/bin）
export PATH="/home/hatch/.cargo/bin:$HOME/.local/bin:$PATH"

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# 只验证正常开发分支（Sprint 01 主分支与 Sprint 02 主分支及各并行线分支，
# Sprint 03 各线 feat/s03-*，Sprint 04 主分支 feat/s04-win 及各线 feat/s04-*，
# Sprint 05 主分支 feat/s05-file 及各线 feat/s05-*，
# Sprint 06 主分支 feat/s06-base 及各线 feat/s06-*）
BRANCH="$(git branch --show-current)"
case "$BRANCH" in
  feat/s01-foundation|feat/s02-auth|feat/s02-*|feat/s03-quic|feat/s03-*|feat/s04-win|feat/s04-*|feat/s05-file|feat/s05-*|feat/s06-base|feat/s06-*) ;;
  *) echo "unexpected branch: $BRANCH" >&2; exit 1 ;;
esac

# 确保工作区干净
test -z "$(git status --porcelain)"

echo "[1/6] Layout"
python3 scripts/verify_layout.py

echo "[2/6] Rust fmt"
cargo fmt --all -- --check

echo "[3/6] Rust clippy"
cargo clippy --workspace --all-targets -- -D warnings

echo "[4/6] Rust tests"
cargo test --workspace --locked

echo "[5/6] QFCore simulator"
cargo run --locked -p qfcore-sim

echo "[6/6] Gitleaks"
command -v gitleaks >/dev/null || {
  echo "Gitleaks unavailable - quality gate incomplete"
  exit 78
}

gitleaks git --redact --exit-code 1 .

echo "LOCAL QUALITY CHECKS PASSED"

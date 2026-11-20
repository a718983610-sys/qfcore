#!/usr/bin/env bash
# QFCore pre-push guard — 本地防误操作（QFCORE-ADR-003-A06 §三）
#
# 作用：拒绝向 main 推送、拒绝推送任何 tag。main 继续操作性冻结：
# 不得直接推送 main、不得自动合并进 main、不得修改发布标签。
#
# 明确口径：这只是本地防误操作，不是服务器端强制保护。
# GitHub Free 私有库不支持强制分支保护（QFC-BRANCH-001 仍在），
# 换一台机器、删掉 hook 就能绕过；正式集成门禁仍须另行解决。
#
# 安装（本仓库、当前机器）：
#   cp scripts/pre-push-guard.sh .git/hooks/pre-push
#   chmod +x .git/hooks/pre-push
# 注意：.git/hooks 不进版本控制，换机器/重克隆后须重新安装一次。
#
# 自测（均不产生真实推送）：
#   git push --dry-run origin HEAD:refs/heads/main   # 应被拒绝
#   git push --dry-run origin HEAD:refs/tags/v9.9.9  # 应被拒绝
#   git push --dry-run origin HEAD:refs/heads/feat/s01-foundation  # 应放行
set -euo pipefail

while read -r _local_ref _local_sha remote_ref _remote_sha; do
  case "$remote_ref" in
    refs/heads/main)
      echo "BLOCKED: pushing to main is frozen (QFCore main 操作性冻结，见 ADR-003-A06 §三)" >&2
      echo "开发分支请推 feat/s01-foundation；合入 main 须走 PR ＋独立审查，站长离线期间不合入。" >&2
      exit 1
      ;;
    refs/tags/*)
      echo "BLOCKED: pushing tags is frozen (发布标签不得擅自修改，见 ADR-003-A06 §三)" >&2
      exit 1
      ;;
  esac
done

exit 0

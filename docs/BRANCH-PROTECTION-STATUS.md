# QFCore main 分支保护状态与升级验证清单

- 归属：分支纪律线（QFCORE-ADR-002 裁决 1）
- 日期：2026-11-20（核查时间 21:30 CST）
- 仓库：`a718983610-sys/qfcore`（私有，见下文核查）
- 远程：`https://github.com/a718983610-sys/qfcore.git`
- 裁决来源：`~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-002-ruling-20261120.md`
  （裁决 1：main 分支保护选 GitHub Pro；人工纪律落选、公开仓库落选）
- 本文件性质：**只做核查与记录**。不改代码、不提交、不合并、不动 main。

> **作废注记（协调人 2026-11-20 21:36 追加）**：本站长 21:33 立零花钱硬线——要花钱的一律不要，不许用任何付费服务、付费套餐、付费 CI 分钟或付费账号升级（包括 GitHub Pro）。本文档中“升级 GitHub Pro（约 $4/月）后验证分支保护”的整条路径**作废**，任何人不得按本文档去升级或代付。main 分支保护缺口改列为未闭合项，待 GPT 裁决免费替代路线（另：站长 21:31 选定 GitHub→GitLab 免费版迁移，裁决未回，迁移前不动作）。本文档的核查实证部分（§1 的 SHA、远端指向、403 返回）仍有效。

## 1. 当前状态（2026-11-20 21:30 核查实证）

**结论：main 未受任何服务器端保护。** 以下为实测结果，不是推断。

### 1.1 本地分支

| 分支 | 最新提交 | 说明 |
|---|---|---|
| `main` | `f429bf9f5cbf6297b5fd7fc08f6c6d59f6d5c5f0` | `docs: add build verification logs (Sprint 01 checkpoint 11/21)` |
| `feat/s01-foundation` | `f429bf9f5cbf6297b5fd7fc08f6c6d59f6d5c5f0` | 与 main 同一提交 |
| `HEAD` | `f429bf9f5cbf6297b5fd7fc08f6c6d59f6d5c5f0` | 当前检出 `feat/s01-foundation` |

- 当前工作区在 `feat/s01-foundation`（`git status -sb`：`## feat/s01-foundation...origin/feat/s01-foundation`）。
- 工作区干净：`git status --porcelain` 无输出；`git diff` / `git diff --cached` 均为空。
- 本地历史共 2 个提交：`f429bf9`、`5b4f0e6`（Sprint 01 foundation）。`main` 与 `feat/s01-foundation` 之间 `git diff` 为空，无分叉。
- **自基线 `f429bf9` 以来，main 无新增提交、无合并。**

### 1.2 远端指向（`git ls-remote origin`，2026-11-20 21:30）

| 引用 | 指向 |
|---|---|
| `HEAD` | `f429bf9f5cbf6297b5fd7fc08f6c6d59f6d5c5f0` |
| `refs/heads/main` | `f429bf9f5cbf6297b5fd7fc08f6c6d59f6d5c5f0` |
| `refs/heads/feat/s01-foundation` | `f429bf9f5cbf6297b5fd7fc08f6c6d59f6d5c5f0` |

- `git ls-remote --symref origin HEAD`：`ref: refs/heads/main`，默认分支仍为 `main`。
- `git fetch --dry-run origin`：无输出，本地与远端已同步，无待拉取内容。
- 远端只有上述两个分支，无其他分支引用。
- **并行线核查**：远端除 `main` 与 `feat/s01-foundation` 外无其他分支；两个分支均停在基线 `f429bf9`，无任何提交落在 `main` 之外的新提交上。其他四条并行线的工作只发生在 `feat/s01-foundation`（本线未替任何线提交、合并或推送）。

### 1.3 GitHub 保护查询（真实返回，原样记录）

仓库可见性（`gh api repos/a718983610-sys/qfcore`）：

```json
{"name": "qfcore", "private": true, "visibility": "private",
 "default_branch": "main", "fork": false,
 "created_at": "2026-11-20T13:14:49Z",
 "pushed_at": "2026-11-20T13:15:49Z"}
```

**仓库仍为 Private，确认无误。**

分支保护查询（`gh api repos/a718983610-sys/qfcore/branches/main/protection`）：

```json
{"message": "Upgrade to GitHub Pro or make this repository public to enable this feature.",
 "documentation_url": "https://docs.github.com/rest/branches/branch-protection#get-branch-protection",
 "status": "403"}
```

`gh` 退出码 1（HTTP 403）。

Rulesets 查询（`gh api repos/a718983610-sys/qfcore/rulesets`）：

```json
{"message": "Upgrade to GitHub Pro or make this repository public to enable this feature.",
 "documentation_url": "https://docs.github.com/rest/repos/rules#get-all-repository-rulesets",
 "status": "403"}
```

`gh` 退出码 1（HTTP 403）。

必需状态检查查询（`.../branches/main/protection/required_status_checks`）：同样 403，同一条升级提示。

分支元数据（`gh api repos/a718983610-sys/qfcore/branches/main`）：

```json
{"name": "main", "protected": false,
 "protection_url": "https://api.github.com/repos/a718983610-sys/qfcore/branches/main/protection"}
```

**判定：`main` 的 `protected` 为 `false`；分支保护与 Ruleset 均因免费账号私有库限制返回 403，无有效保护配置。不要声称 main 已受保护。**

### 1.4 升级前临时纪律（裁决 1 原文，有效直至保护验证通过）

- `main` 暂停新增直接提交和合并。
- 所有工作只在 `feat/s01-foundation` 继续。
- `f429bf9` 保留为已报告的工程基线，不重写历史（不 force-push、不 rebase 改写已推送提交）。

## 2. ~~GitHub Pro 升级步骤~~（已作废——站长 21:33 零花钱硬线：不许任何付费升级，本节步骤一律不得执行，仅作历史记录保留）

> **作废：本节全部步骤作废。** 零花钱硬线下 GitHub Pro 升级（约 $4/月）不得由任何人执行、不得代付。分支保护缺口改待 GPT 裁决免费替代路线。

> **红线：GitHub Pro 升级是账户持有人本人的付费操作（约 $4/月）。分支纪律线不购买、不代付、不使用任何支付方式、不代填支付信息。**

1. 账户持有人（`a718983610-sys` 账号持有人）本人登录 GitHub。
2. 进入 Settings → Billing and plans（或账户设置中的 Plans / Upgrade 路径），将个人账户从 GitHub Free 升级为 **GitHub Pro**（约 $4/月，按 GitHub 当时标价为准）。
3. 完成付款后，确认账户计划显示为 GitHub Pro。
4. **升级后仓库保持 Private，不得改为 Public。**（QFCore 已明确独立私有研发，不为省升级费改变代码可见性。）
5. 升级完成后通知分支纪律线进行第 3 节验证；升级本身不等于保护已启用，须完成验证才算闭合。

## 3. 升级后须验证的清单（由分支纪律线执行并记录）

逐项核对，全部通过才算闭合；任何一项未验证通过，状态仍为“未闭合”。

| # | 验证项 | 验证方法 | 通过标准 |
|---|---|---|---|
| V1 | 对 `main` 启用分支保护或有效 Ruleset | `gh api repos/a718983610-sys/qfcore/branches/main/protection` 或 `.../rulesets` 返回非 403 的有效配置；`branches/main` 的 `protected` 为 `true` | GitHub 返回有效保护配置，且规则目标分支明确为 `main` |
| V2 | 禁止强制推送（force push）到 `main` | 保护配置中 `allow_force_pushes.enabled` 为 `false`（或等效 Ruleset 规则：禁止 force push） | 配置明文禁止 |
| V3 | 禁止删除 `main` 分支 | 保护配置中 `allow_deletions.enabled` 为 `false`（或等效 Ruleset 规则） | 配置明文禁止 |
| V4 | 禁止绕过必要检查直接合并 | 保护配置中 `required_status_checks.enforcement_level` 为 `non_offenders` 或更严，且无面向开发者的 bypass 豁免；或等效 Ruleset | 无人可绕过必需检查直接合入 `main` |
| V5 | 要求 PR 合并（禁止直接推送到 `main`） | 保护配置要求 pull request（`required_pull_request_reviews` 在位或等效 Ruleset 规则）；直接推送到 `main` 应被拒绝 | 直接推送被拒，只能经 PR 合入 |
| V6 | 要求 CI 通过：Rust fmt、clippy、test | 必需状态检查包含 CI 工作流 `QFCore Lab CI`（`.github/workflows/ci.yml`）的 `foundation` 作业，该作业跑 `cargo fmt --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`；检查须设为 `strict`（要求分支为最新） | CI 作业成为合并必需条件；任一检查失败则 PR 无法合并 |
| V7 | 要求秘密扫描（secret scanning）通过 | 在保护/规则配置或仓库安全设置中确认秘密扫描处于启用且为合并必需条件 | 秘密扫描启用并实际拦截含密钥的推送/合并 |
| V8 | 规则同时覆盖管理员（include administrators / 规则作用于所有人） | 保护配置中 `enforce_admins.enabled` 为 `true`（或 Ruleset 的 enforcement 覆盖管理员，无管理员豁免） | 管理员同样受规则约束，无豁免 |
| V9 | 规则实际作用于 `main`（行为验证，不只读配置） | 以一次受控的负面测试验证：向 `main` 的直接推送被拒绝；或创建一个故意令 CI 失败的 PR，确认其无法合并 | 负面测试结果与配置一致，规则真实生效 |

**关于 V7 的说明（待升级后核实，不预设结论）：** 秘密扫描在私有仓库的可用性可能另需 GitHub Advanced Security，裁决 1 未明确该项是否包含在 Pro 内。验证时如实记录：若 Pro 下不可用，记为缺口并上报 GPT/账户持有人定夺，**不得谎称已启用**。

**关于 PR 批准人数（裁决 1 明确）：** 目前只有一个真实开发者，**暂不设“必须由另一人批准 PR”**。待有独立审查账号后再加。此项不列入本次验收。

## 4. 验收标准

同时满足以下三条，裁决 1 才算闭合：

1. **GitHub 返回有效保护配置**：V1–V8 的配置查询均返回非 403 的有效内容，且与上表“通过标准”逐项相符。
2. **CI 成为合并必需条件**：V6 的 `foundation` 作业（fmt / clippy / test）被列为必需状态检查，失败即不可合并。
3. **核对规则实际作用于 `main`**：V9 负面测试通过，证明规则不是纸面配置。

**单纯创建配置文件（如只写一个 `.github` 下的 YAML）不算完成。** 没有 GitHub 侧返回的有效保护配置 + 负面测试证据，验收不通过。

## 5. 未闭合项

- [ ] **main 分支保护待 GPT 裁决免费替代路线**：截至 2026-11-20 21:30，`main` 仍未受保护（`protected: false`，保护/Ruleset 查询均 403）。原“待账户升级后验证”路径已于 21:33 作废（零花钱硬线，不许付费升级）；改待 GPT 裁决免费替代路线，裁决回来后再按新路径验证并更新本文件。
- [ ] 平台裁决待定：站长 21:31 选定 GitHub→GitLab 免费版迁移，GPT 重新裁决未回；裁决回来后本文件第 2–4 节按定下的平台重写。
- [ ] V7 秘密扫描可用性待核实（见第 3 节说明）。

## 6. 证据索引

- 裁决原文：`~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-adr-002-ruling-20261120.md`（裁决 1）
- 本次核查命令（只读，未做任何写操作）：
  - `git status -sb` / `git status --porcelain` / `git log --oneline -5 main` / `git log --oneline -5 feat/s01-foundation`
  - `git rev-parse main feat/s01-foundation HEAD`
  - `git ls-remote origin` / `git ls-remote --symref origin HEAD` / `git fetch --dry-run origin`
  - `gh api repos/a718983610-sys/qfcore` / `.../branches/main` / `.../branches/main/protection` / `.../rulesets` / `.../branches/main/protection/required_status_checks`
- CI 工作流：`.github/workflows/ci.yml`（`QFCore Lab CI`，作业 `foundation`）


## 当前核对（QFR-A05，2026-12-15，基线 b5c6869）

仓库已公开（2026-12-13 起，免费 Actions）。实查：
`gh api repos/a718983610-sys/qfcore/branches/feat/k-integration`
返回 `protected: false`，`required_status_checks`
enforcement `off`；`gh api .../rulesets` 无规则集；提交
unsigned。传统分支保护与 ruleset 均未启用——现在公开库
可免费启用，不再受私有免费限制。建议父线/站长定政策后
启用：集成线要求同 SHA CI 七项全绿才可合入 main、禁止
强推；启用前不得声称分支受保护。本线只核对登记，未擅自
改仓库治理设置（会改变合入流程，须站长点头）。

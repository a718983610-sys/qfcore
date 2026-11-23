# QFCore 风险登记

> **本文件为 ADR-008 §八必交管理文件之一；11/24 正式复核与 11/26 G1 门禁后定稿。**
>
> - 底稿：`~/workspace/goals/qfremote-meshcentral/hidden_files/risk-register-draft-20261121.md`（2026-11-21 起草）；本次定稿版按 QFCORE-ADR-012（2026-11-22）更新，新增 §5（ADR-012 跟踪项）与 §6（11/24 审查残余风险 S-01～S-12，见 `hidden_files/REVIEW-2026-11-24.md` §五、§六.7）；§9 按 QFCORE-ADR-017（2026-11-22）新增 QFC-USH-SELFBIND-001。
> - 依据：QFCORE-ADR-008（2026-11-21）§四、§七；QFCORE-ADR-009（2026-11-21）§一、§六、§七、§八；QFCORE-ADR-010（2026-11-21）§三；QFCORE-ADR-012（2026-11-22）§八、§十二、§十三；QFCORE-ADR-013（2026-11-22 提前正式复核，完整核验版 v2 为准，见本文件 §8）；11/24 设计审查准备汇总 `hidden_files/review-prep-report-20261121.md`；ADR-009 修复汇总 `hidden_files/adr009-fix-report-20261122.md`；审查包定稿 `hidden_files/REVIEW-2026-11-24.md`。
> - 状态词：OPEN（未解决）、FIXED_PENDING_REVIEW（已修复、待 11/24 正式复核）、CLOSED（已关闭，有证据）、CLOSED_SUPERSEDED（原事项被后续裁决取代，残余风险另有登记项承接）。
> - TH-01～TH-21 威胁登记在 `docs/THREAT-MODEL.md` 内，本文件不重复登记，只在相关风险项中引用编号。
> - **verdict 由 11/24 正式复核判定，本登记不代替审查结论。** QFCORE-ADR-013 已于 2026-11-22 提前完成原定 11/24 的正式复核（完整核验版 v2 为准；5 项 APPROVED、7 项 OPEN、0 项 REJECTED），其结论登记见本文件 §8；11/24 只对整改完成的 OPEN 项作针对性再审，11/26 G1 按期执行。§8 以外各节的历史状态词（FIXED_PENDING_REVIEW 等）在 11/24 针对性再审前保持原样，不得擅自改成 APPROVED。

## 1. 平台与分支保护风险

### QFC-BRANCH-001 — GitHub Free 私有库缺少平台强制 main 保护

- **描述：** GitHub Free 私有仓库无法获得 Pro/Team 等计划的受保护分支与强制 Rulesets 能力（GitHub Docs 引用，见 ADR-007/A07）。现有补偿控制（本地 pre-push 防误推、最小权限凭据、操作纪律、PR＋CI＋差异审查＋风险记录、独立发布门禁、凭据隔离、异常监测）**不能防止具备直接写入权限的人绕开 PR 流程**（ADR-008 §四明确）。
- **严重度：** 高（正式集成 NO-GO；研发可 GO）。
- **状态：** OPEN（ADR-008 不批准关闭，保持 OPEN）。
- **已落实的补偿控制：**
  - 本地 pre-push 防护已装（`.git/hooks/pre-push`，`scripts/pre-push-guard.sh`）：拒推 main 与 tag，放行 feat；已自测。明确只是本地防误操作，不是服务器端强制保护；换机器/重克隆须重装。
  - B4 探针重建已验证：PR #1（目标 main）Actions 运行 44804740628 结论 failure，失败确实来自故意断言；关闭前 mergeable MERGEABLE、mergeStateStatus UNSTABLE——检查失败但 GitHub 仍允许合并。结论 B4-CI-NEGATIVE = PASS、B4-BRANCH-ENFORCEMENT = NOT_AVAILABLE。PR 已关闭未合并，探针分支已删。
  - 操作纪律：Muse 仅写功能分支，不合并、不强推、不删除 main；拟进 main 的改动须 PR＋CI＋差异审查＋风险记录。
- **关闭条件（全部满足才可重评，缺一不可）：** 独立发布机制真正实现并经安全评审；能阻止未授权 SHA 进入正式客户端；有可核验签名来源、指定 commit SHA、独立审查、回退演练。站长断线且无预先合法授权的独立放行责任人时，正式发布保持等待，Muse 不得自签自发。
- **Owner：** 安全负责人（职能建议）。

### QFC-CI-001 — 真实 CI 与合并门禁未跑通（GitLab 路线）

- **描述：** 原风险为 GitLab 共享 Runner 因账号身份验证未完成而无法运行真实 CI 流水线（B6：流水线 #3095238003 Failed、0 个 Job，`Identity verification is required`），进而合并门禁无法实证。后续经 A03/A04/A05 处置、A06 解冻 GitHub、A07 最终裁决完全放弃 GitLab。
- **严重度：** 原 P0（集成阻塞，指 QFCore 接入 4.0 的阻塞、不是 4.0 发布本身的阻塞）。
- **状态：** CLOSED_SUPERSEDED（被 A07 取代）。
- **关闭证据：** A07 批准完全放弃 GitLab、继续用 GitHub Free 私有仓库 a718983610-sys/qfcore、CI 改 GitHub Actions＋本地质量检查；GitLab 项目已删（审计记录 `hidden_files/gitlab-exit-audit-20261121.md`），本地收尾完成（gitlab-verify 远端已删、Deploy Key 密钥对已删、ssh config 专属段已清空）；GitHub Actions 已接通，运行 44849678985 在 HEAD 1963ee5 上 success。
- **关闭证据补充（ADR-012，2026-11-22）：** GitHub Actions 运行 **44918515520** 在 HEAD **c284719** 上 success（4/4 job 成功；Rust 测试 159/159 通过，见 ADR-012 裁决 §一）。本补充只证明 GitHub Actions 路线在新 HEAD 上仍可跑通，不改变本项 CLOSED_SUPERSEDED 状态，不证明 P-256／COSE 的 Windows↔Rust 互通已完成（ADR-012 §一明确：159/159 不能直接证明互通）。
- **残余风险承接：** 原风险的实质（“无强制 CI 门禁可实证”）未消失，并入 QFC-BRANCH-001（平台无强制保护）与独立发布门禁（待实现）；12 月 5 日检查点已改为检查 GitHub 研发与独立发布门禁落实情况，不再研究 GitLab Runner。
- **Owner：** 安全负责人（职能建议）。

## 2. 已修复的模型缺陷（关闭项）

### U-13 — 输入序号跳号会被接受

- **描述：** 模型 `accept_input` 只查 `seq <= last_seq`，跳号（1→5）会被 Session 接受，与 PROTOCOL-v1 §9 严格连续矛盾；契约测试却拒绝跳号，两份实现漂移。ADR-009 §八确认实现缺陷，P0。
- **严重度：** P0（已修复）。
- **状态：** CLOSED（模型层）。
- **关闭证据：** 修复提交位于 55d8254..504a9ac（G-02：`accept_input` 改为严格连续校验，`expected = last_input_seq.checked_add(1)`，跳号/重复/倒退均返回 SequenceViolation；违规时不执行输入、不更新已接受序号、不把非法 nonce 记为成功输入）；回归测试在 112/112 内（lib 70＋契约 35＋一致性 7，含契约与真实 Session 一致性测试 7 项）；本地质量门 6/6、Actions 运行 44819690967 success；修复汇总 `hidden_files/adr009-fix-report-20261122.md`。
- **残余与后续：** 模型层关闭不等于真实网络层关闭；真实层验证属 Sprint 02 S-02/S-04（真实帧解析、持久重放保护），见任务书 §3；真实网络实现须终止违规控制通道，禁止静默跳过缺失事件继续执行。
- **Owner：** Rust 状态机负责人（职能建议）。

### U-14 — Closed 状态返回错误码不正确

- **描述：** 模型 `accept_input` 在 Closed 状态返回 NotInputReady，把“会话已终结”伪装成“暂时不能输入”，上层可能错误重试；InputRejection 枚举根本没有 SessionExpired 变体。ADR-009 §八确认，P0。
- **严重度：** P0（已修复）。
- **状态：** CLOSED（模型层）。
- **关闭证据：** 修复提交位于 55d8254..504a9ac（G-03：InputRejection 增加 SessionExpired 变体，完整七项 SessionExpired、NotInputReady、LeaseExpired、GenerationMismatch、NonceReplay、SequenceViolation、PolicyDenied；accept_input() 前置检查顺序先判 Closed → SessionExpired、再判租约过期 → enter_closed() → LeaseExpired、再判非 InputReady → NotInputReady；`apply()` 事件入口同步映射 SESSION_EXPIRED）；回归测试在 112/112 内；本地质量门 6/6、Actions 运行 44819690967 success；取回补正 `hidden_files/adr-009-retrieval-addendum-20261121.md`。
- **残余与后续：** 模型层关闭；真实层验证属 Sprint 02 S-01（真实握手，Closed 再发帧返回 SESSION_EXPIRED），见任务书 §3。
- **Owner：** Rust 状态机负责人（职能建议）。

## 3. 设计审查 P0 阻塞项（ADR-009 冻结＋修复后，待 11/24 正式复核）

以下 P0 项出自 11/24 设计审查准备（`hidden_files/review-prep-report-20261121.md`）；ADR-009 已逐项冻结，修复已在 913673f..504a9ac 落地，verdict 待 11/24 正式复核。**在 11/24 正式判定前，本节各项不得写成 APPROVED。**

### P0-1 — 租约到期去向矛盾

- **描述：** 审查前 PROTOCOL-v1、ADR-007、状态机契约对租约到期去向说法不一（联网进 Closed、断网进 TransportLost 的条件分支）。
- **严重度：** P0。
- **状态：** FIXED_PENDING_REVIEW。
- **修复依据与证据：** ADR-009 F-01 冻结——无论联网与否，租约到期一律 Closed，触发 LEASE_EXPIRED，之后 Closed 操作返回 SESSION_EXPIRED，Closed 不续签不恢复，断网不暂停租约计时；修复提交 913673f..504a9ac（文档统一 12 提交＋模型 G-03、六计时器与 300s nonce 边界）；测试 112/112、Actions 44819690967 success。
- **关闭条件：** 11/24 正式复核确认 PROTOCOL-v1、ADR-007、STATE-MACHINE-CONTRACT 三处一致且模型测试通过。
- **Owner：** 会话负责人（职能建议）。

### P0-2 — 恢复落点不一致

- **描述：** 审查前各文档对恢复成功后的状态落点说法不一。
- **严重度：** P0。
- **状态：** FIXED_PENDING_REVIEW。
- **修复依据与证据：** ADR-009 F-02 冻结——恢复落点固定 Recovering → Authorized → Connecting，完整路径 TransportLost → Recovering → Authorized → Connecting → TransportReady → FirstFrame → InputReady；重新鉴别＋新短期凭据后才进 Authorized，generation += 1，初始 generation = 1；修复提交 913673f..504a9ac。
- **关闭条件：** 11/24 正式复核确认各文档落点一致且模型测试通过。
- **Owner：** 会话负责人（职能建议）。

### P0-3 / P0-6 — 恢复失败终态两种答案

- **描述：** 审查前恢复失败的最终去向有两种答案，ADR-007 内部 §2.3 与 §2.7 也不一致（暂时失败与永久拒绝混同）。
- **严重度：** P0。
- **状态：** FIXED_PENDING_REVIEW。
- **修复依据与证据：** ADR-009 F-03 冻结——暂时网络不可用/瞬时握手传输失败回 TransportLost（耗一次恢复次数）；授权撤销、设备解绑、身份伪造、有效期过期、用户主动取消、三次均失败、恢复中租约到期一律 Closed；F-04 冻结恢复最多 3 次、延迟 1s/2s/4s，第三次失败立即 RecoveryAborted → Closed；修复提交 913673f..504a9ac（恢复 3 次＋退避、F-03 去向）。
- **更新（QFCORE-ADR-013 v2，2026-11-22）：** v2 §三.1 冻结六行事件转移表（`TransportLost`＋`ReauthenticationRejected → InvalidTransition` 保持 `TransportLost` 等，见 ADR-007 §2.7.1），§三.2 要求 `RECOVERY_DENIED` 仅用于永久拒绝、三次耗尽原因记为内部标识 `RECOVERY_EXHAUSTED`（不新增线缆 ErrorCode）；对应 06（ADR-007）与 10（STATE-MACHINE-CONTRACT）继续 OPEN，见本文件 §8。Rust 模型与 PROTOCOL-v1／STATE-MACHINE-CONTRACT 的同步修正及回归测试属 A 线，11/24 针对性再审。**本项不得直接关闭**：本次发现的同一恢复语义冲突（文档／模型／契约测试不一致，见 QFC-STATE-001）仍 OPEN，须按单项整改证据逐项更新。
- **关闭条件：** 11/24 正式复核确认 ADR-007 内外一致且模型测试通过；真实层验证属 Sprint 02 S-07。
- **Owner：** 会话负责人（职能建议）。

### P0-4 — 签名章节缺失

- **描述：** 审查前 PROTOCOL-v1 与 ADR-003 缺少签名章节，COSE_Sign1 只有选型名，无字段表、编码规则与测试向量。
- **严重度：** P0。
- **状态：** FIXED_PENDING_REVIEW。
- **修复依据与证据：** ADR-009 §五冻结——最小 `.proto` 初稿（`proto/qfcore/v1/core.proto`，五类消息，159 行）；规范化签名规则（AuthorizationPayloadV1 14 字段表，写入 ADR-003 §2.9 与 PROTOCOL-v1 §13）；COSE_Sign1 封装选型，Ed25519 alg = -19 为设计目标（coset 0.4.2 源码核实支持 -19）；黄金字节 186 B 由 Python 独立算出、Rust 编码一次对上；签名向量六条全部交付；修复提交 913673f..504a9ac。
- **关闭条件：** 11/24 正式复核确认签名章节完整且向量测试通过；ADR-003 继续 OPEN 直到跨语言互通门禁有实际证据（不在本 Sprint 关闭）。
- **Owner：** 协议与密码学负责人（职能建议）。

### P0-5 — 规范化签名输入不存在

- **描述：** 审查前无规范化签名输入定义，存在直接用普通 Protobuf 序列化结果签名的风险；能力名、字段编码、未知字段规则均未定。
- **严重度：** P0。
- **状态：** FIXED_PENDING_REVIEW。
- **修复依据与证据：** ADR-009 §五第二阶段冻结——独立定义 AuthorizationPayloadV1 完整字段表；固定长度标识原始字节、无符号整数固定宽度大端、可变长字段固定长度前缀；能力名只来自已定义枚举、编码前固定排序，重复/未知安全能力/缺必需字段均拒绝；版本与用途域防跨用途重解释；禁止直接用普通 Protobuf 序列化结果作签名规范化输入；修复提交 913673f..504a9ac。
- **关闭条件：** 11/24 正式复核确认规范化规则与测试向量齐全；跨语言对照属 Sprint 02 后续门禁。
- **Owner：** 协议与密码学负责人（职能建议）。

## 4. Sprint 02 新增风险

### R-S02-01 — 真实网络实现风险（模型覆盖 ≠ 真实网络覆盖）

- **描述：** Sprint 01 的 112/112 是内存态模型与契约测试，真实网络层 0/12。Sprint 02 首次把 Session、握手、帧解析、凭据验签搬到真实套接字上；最常见的失败模式是把模型测试通过误读为真实网络通过，或用无网络 mock 实验代替真实远控证据。
- **严重度：** 高。
- **状态：** OPEN。
- **控制措施：** 任务书 §3 统一实验形态（双进程实验程序＋真实套接字，内存态单进程调用不计入 Sprint 02 证据）；每个验收用例须有测试编号、输入条件、预期结果、实际执行证据及对应规范条款；M-01～M-12 真实网络层逐项判定，不得提前记通过。
- **关闭条件：** G2 门禁证据清单（任务书 §4）E1～E16 逐项有真实执行证据；E8/E14 的 PARTIAL 项有明确的 Sprint 03 承接记录。
- **Owner：** 会话负责人＋测试负责人（职能建议）。

### R-S02-02 — 密码学实现风险（COSE_Sign1 / Ed25519 -19）

- **描述：** 规范化签名输入、COSE_Sign1 封装、Ed25519 alg = -19 均为 Sprint 01 模型与测试向量层面的交付，真实签发与验签尚未在真实网络上跑通。风险点：所选 COSE 库实际不支持 -19；规范化编码在两端实现不一致；测试密钥与生产密钥管理混淆；自拼算法替代成熟密码库。
- **严重度：** 高。
- **状态：** OPEN。
- **控制措施：** S-03 第一步先核验库支持 -19，不支持时签名实现保持 OPEN、不得静默换算法；用 RFC 9052 结构与成熟密码库，不自拼算法；测试密钥固定种子、标注 TEST-ONLY，不得写入生产路径；正反测试向量全过才算 S-03 通过。
- **关闭条件：** S-03-T1～T4 全过且有真实双进程签发/验签证据；跨语言互通门禁另列，不在本 Sprint 关闭（ADR-003 继续 OPEN）。
- **Owner：** 协议与密码学负责人（职能建议）。

### R-S02-03 — Windows 真机前置风险（S-08 证明受限）

- **描述：** Sprint 02 是非生产实验实现，沙箱内无 Windows 真机；S-08 的设备密钥非导出证明依赖 CNG/TPM，实验环境可能无 TPM；隐私锁 P0（QFLockUI 真机卡死、服务端与设备端状态对不上）仍未解决，不得提前声称已修好。
- **严重度：** 中。
- **状态：** OPEN。
- **控制措施：** S-08 分两部分：与密钥存储无关的证明（假中继拒绝、身份伪造拒绝）先做；密钥存储实现冻结，待 ADR-004 修订 APPROVED 后再接；无 TPM 时按降级分级书面记录残余风险，S-08-T2 记 PARTIAL，不得记 PASS；不得把“文件加密”写成“密钥永远无法导出”。
- **关闭条件：** S-08-T1 全过；S-08-T2 有实测记录或书面降级记录＋残余风险登记；真机证明延期项写入 Sprint 02 验收报告并带入 Sprint 04。
- **Owner：** 身份安全负责人＋Windows 安全负责人（职能建议）。

### R-S02-04 — 传输库选型评审未完成风险

- **描述：** ADR-008 要求具体网络库选型在 Sprint 02 开始前完成评审；评审由并行线出，截止起草时尚未归档。选型未定则 S-01 握手实验无确定通道，存在先建后改、证据口径混乱的风险。
- **严重度：** 中。
- **状态：** OPEN。
- **控制措施：** 任务书 P-3 启动前置：评审结论归档前 S-01 只能在本地回环 TCP 实验通道上起步，QUIC 适配器工作仍属 Sprint 03；评审结论一到，实验通道按结论调整并记录 diff，不得静默改通道。
- **关闭条件：** 评审结论归档（文件路径＋SHA 记入 Sprint 02 启动记录）；S-01 实验通道与结论一致。
- **Owner：** 传输负责人（职能建议）。

### R-S02-05 — 11/24 未决项带入风险（Q-1～Q-3、ADR-004）

- **描述：** ADR-009 §七三个待决问题（注册与登录失败限流阈值 Q-1、共享用户细粒度授权例外 Q-2、管理员紧急撤销是否双人复核 Q-3）须有责任人与后续截止点，批准前不得默认开放对应高风险能力；ADR-004 设备密钥“不可导出”技术证明在 11/24 未定稿时，S-08 密钥存储部分冻结。
- **严重度：** 中。
- **状态：** OPEN。
- **更新（ADR-012，2026-11-22）：** Q-1～Q-3 已由 QFCORE-ADR-010 §三正式裁决（四桶限流定数、共享不设例外、紧急撤销单人先止损＋事后复核），定数已写入相关文档，见 `docs/THREAT-MODEL.md` 待决问题表；ADR-004 仍 OPEN，待 11/24 正式复核（Q-11-9 OPEN：六项设计门禁须全部落实后方可改判 APPROVED (DESIGN)）。本项状态继续 OPEN——ADR-004 的 11/24 复核结果未出，S-08 密钥存储部分仍冻结，不得提前记通过。
- **控制措施：** 任务书 P-4 启动前置确认 Q-1～Q-3 在 11/24 的裁定去向；未裁定前对应能力按“默认拒绝”写死；Sprint 02 验收报告逐项标明“已带入 / 仍 OPEN / 已阻塞”。
- **关闭条件：** Q-1～Q-3 逐项有裁定去向与责任人、截止点（ADR-010 已裁决，本条件中 Q-1～Q-3 部分已满足）；ADR-004 修订 APPROVED 或明确带入 Sprint 03 的计划。
- **Owner：** 安全架构负责人（职能建议）。

### R-S02-06 — 费用与 CI 额度风险

- **描述：** GitHub Free 私有库每月含 $12 计算用量额度＋500 MB Actions 存储额度；超额停止预算须账号所有者本人在 GitHub 网页设（Settings → Billing and plans → Budgets and alerts，Actions $0、勾选达到上限停止使用），CLI/API 无接口，截至起草时尚未设置；额度用完则云端 CI 暂停。
- **严重度：** 低（短期无超额风险：每次运行约数分钟；11 月账号实付 $0.00）。
- **状态：** OPEN。
- **控制措施：** 额度用完时门禁标 CI-UNAVAILABLE，本地测试可继续、不得冒充云端通过；等站长回来再设超额停止，不得替他点涉及付款的设置。
- **关闭条件：** 超额停止已设置并验证生效（须账号所有者本人操作）。
- **Owner：** 站长本人（须本人操作，助手不得代办）。

## 5. ADR-012 新增跟踪项（QFCORE-ADR-012，2026-11-22）

### QFC-KSP-TPM-001 — TPM 硬件增强未实测（L1）

- **描述：** TPM 支持的 P-256 尚未证明。L1 验收清单 TPM-01～TPM-10 已写入 ADR-004（Q-11-5 APPROVED，清单本身已冻结：硬件和提供程序识别、算法支持、硬件密钥生成、导出策略、私钥导出拒绝、签名与验签、持久性、权限隔离、失败处理、轮换与撤销）；TPM 实测保留独立 OPEN。TPM 存在 ≠ 密钥由 TPM 保护，须确认所创建和重新打开的密钥实际属于 Platform Crypto Provider，不得仅凭 Get-Tpm 报告 TPM 存在就将 L1 标为通过。
- **严重度：** 中（不阻塞 L2 基础路线；L1 未验证前不得启用、不得默认开启、不得宣传“TPM 硬件保护已支持”）。
- **状态：** OPEN / NOT_TESTED。
- **证据与判定人：** 裁决 QFCORE-ADR-012 §七（Q-11-5 APPROVED，2026-11-22）；ADR-011 §2.8 B.5（四次实测本机无 TPM，`NCryptOpenStorageProvider` 报 0x80090030，结论 PROVIDER_UNAVAILABLE，未证明、非否定）。判定人：Muse／Windows 密码学负责人（裁决 Owner）。
- **关闭条件：** 在可用的独立非生产硬件上按 TPM-01～TPM-10 完成真机测试并通过；2026-12-10 首次复查；无可用非生产 TPM 机器时继续 OPEN，不阻塞 L2，**不得花钱购买测试资源**；L1 验收不得依赖生产腾讯 CVM。
- **Owner：** Muse／Windows 密码学负责人。

### QFC-KSP-TOOL-001 — 原生 NCryptExportKey 探针缺陷

- **描述：** 原生 `NCryptExportKey` 调用错误，探针 bug 的具体根因尚未定位（高度怀疑在探针的 P/Invoke 声明、参数封送或调用方式，但未定位具体哪一个参数错误）。三次实测中自写探针的 `NCryptExportKey` 对所有算法、所有 BLOB 类型、NULL 查询与实缓冲、机器密钥与用户密钥、Administrator 与 SYSTEM 身份，一律报 0x80090027；.NET 对照在同一台机、同一密钥库上公钥导出成功，证明该报错是探针自身的 P/Invoke 调法问题，不是这台机软件密钥库的行为。
- **严重度：** 中（工具缺陷；不影响建密钥、签名、验签、`IsAlgSupported` 等其他探针结果的可信度）。
- **状态：** OPEN。
- **证据与判定人：** 裁决 QFCORE-ADR-012 §十二（原生 NCryptExportKey 探针修复保留独立状态 OPEN / TOOL_DEFECT）；ADR-011 §2.8 B.5（探针源码 KspProbe.cs，SHA-256 `5b281061b13bdcead38cd69b8c09887af24b97e2c9585f8b2b0070f7c16cb934`）。判定人：Muse／Windows 密码学负责人（裁决 Owner）。
- **关闭条件：** 定位并修复探针导出调用根因，探针源码解除 EXPORT_PATH_UNRELIABLE 标记；**修复前不得复用其导出测试作为验收依据**（当前导出失败证据改以 .NET `CngKey.Export` 路径为准）；工具修复不作为 ADR-004 设计批准的前置条件。
- **Owner：** Muse／Windows 密码学负责人。

### QFC-KSP-ADMIN-001 — 软件 KSP 管理员级剩余风险（L2，不防御管理员／SYSTEM 攻击者）

- **跟踪编号：** QFC-KSP-ADMIN-001（协调人 2026-11-22 为登记追踪所编；风险本身见 ADR-004 §2、TH-15 与 ADR-012 §八／§十二，非新风险）。
- **描述：** L2（Microsoft Software KSP ＋ P-256 非导出密钥）为 v1 基础方案；软件 KSP 的“不可导出”仅表示正常提供程序 API 按导出策略（Export Policy = 0）拒绝导出，**不等于硬件级不可提取，不防御已取得管理员／SYSTEM 控制权的攻击者**。直接以 SYSTEM 持有机器密钥时，仅以 SYSTEM 身份作 ACL 允许条件无法实现“只有 QFCore 进程能签名”，须服务身份隔离＋Broker 入口控制（见 ADR-004 §2 与 ADR-006 §2.7.1）；L2 也不能声称同级恶意 SYSTEM 永远无法调用或操纵软件密钥。
- **严重度：** 高（威胁边界声明，非实现缺陷；见 TH-15，残余风险仍高）。
- **状态：** OPEN（剩余风险，已识别并登记；不是待修复的缺陷项）。
- **证据与判定人：** 裁决 QFCORE-ADR-012 §八 Q-11-6（安全边界）与 §十二（风险台账保留软件 KSP 管理员级剩余风险）；ADR-004 §2 分级表与 ADR-011。判定人：Muse／Windows 安全与身份负责人（裁决 Owner）。
- **关闭条件：** 不适用“修复后关闭”——本项为威胁边界声明，随 L2 方案一直保留；L1（TPM）经 TPM-01～TPM-10 验证启用后，硬件级保护部分才可另行登记；任何情况下不得把 L2 写成硬件保护。
- **Owner：** Muse／Windows 安全与身份负责人。

## 6. 11/24 审查残余风险 S-01～S-12（REVIEW-2026-11-24 §五）

按 REVIEW-2026-11-24 §六.7 要求登记。以下 12 项全部出自 REVIEW 包 §五（出处逐项注明），不发明新风险。已在草稿或 THREAT-MODEL 中覆盖的只作引用，不重复登记；未覆盖的按本文件已有格式新增。

### S-01 — 真实网络测试 M-01～M-12（真实网络层 0/12）

- **出处：** REVIEW-2026-11-24 §五 S-01。
- **处置：** 已覆盖，引用登记——见本文件 R-S02-01（真实网络实现风险），不重复登记。
- **状态：** OPEN（承接 R-S02-01）。

### S-02 — AUTH-REV 17 项真实网络层（0/17）

- **出处：** REVIEW-2026-11-24 §五 S-02（2026-11-21 已按最新代码逐项重对并回填计划文件：模型已覆盖 12 项、模型部分 5 项、设计文字 0 项；原 5/5/7 为第一阶段旧数）。
- **描述：** AUTH-REVOCATION-TEST-PLAN 17 项用例（T-01～T-17）真实网络层 0/17；模型层已覆盖 12 项（T-02、T-03、T-05、T-06、T-07、T-08、T-09、T-10、T-12、T-15、T-16、T-17）、模型部分 5 项（T-01、T-04、T-11、T-13、T-14）、设计文字 0 项。草稿 R-S02-01 只登记 M-01～M-12 真实网络层，未单独立项 AUTH-REV 17 项；TH-09／TH-11 只涉撤销传播与错误码，未登记 0/17 整体缺口，故本项新增登记。
- **严重度：** 高。
- **状态：** OPEN。
- **控制措施：** Sprint 02 真实网络层逐项执行，不得把模型覆盖读成真实网络通过；在线撤权 P99 ≤10 秒实测见 S-09。
- **关闭条件：** T-01～T-17 真实网络层逐项有真实执行证据。
- **Owner：** 测试负责人（职能建议）。

### S-03 — 生产密码学签发与验证

- **出处：** REVIEW-2026-11-24 §五 S-03。
- **处置：** 已覆盖，引用登记——见本文件 R-S02-02（密码学实现风险：真实签发与验签尚未在真实网络上跑通；测试种子密钥 `[0x42; 32]`，TEST-ONLY）与 P0-4 残余，不重复登记。
- **状态：** OPEN（承接 R-S02-02）。

### S-04 — 跨语言对照

- **出处：** REVIEW-2026-11-24 §五 S-04。
- **处置：** 已覆盖，引用登记——见本文件 R-S02-02（规范化编码在两端实现不一致为风险点；关闭条件“跨语言互通门禁另列，不在本 Sprint 关闭”）与 P0-4 关闭条件（跨语言对照属 Sprint 02 后续门禁），不重复登记。
- **状态：** OPEN（承接 R-S02-02／P0-4）。

### S-05 — `session_id` 真随机

- **出处：** REVIEW-2026-11-24 §五 S-05；关联待裁决 U-12（§四：PROTOCOL-v1 §10 推荐新 `session_id`；`lib.rs` 同一 `Session` 对象代次 +1，隐含同一 `session_id`）。
- **描述：** 模型内 `session_id` 是进程内计数器（明确标注 NOT random、NOT 安全 id）；生产 id 必须用 CSPRNG；`Session::new` 的计数器实现不得直接搬进生产。草稿与 THREAT-MODEL 均未登记本项，故新增登记。
- **严重度：** 中。
- **状态：** OPEN。
- **控制措施：** 生产实现前改用 CSPRNG 生成 `session_id`；U-12 复用选择已由 QFCORE-ADR-010 §四 Q3 裁决（可恢复中断沿用同一 `session_id`、generation +1；Closed 后新随机 ID、generation 从 1；见 `docs/SESSION-AUTHORIZATION-v1.md`“会话身份绑定”一节与 PROTOCOL-v1 §10），不待 11/24 再裁定。
- **关闭条件：** 生产 `session_id` 改用 CSPRNG 并有证据（U-12 裁定去向已有，见上）。
- **Owner：** 会话负责人（职能建议）。

### S-06 — USH 复用评估

- **出处：** REVIEW-2026-11-24 §五 S-06；ADR-006 §2.6／§六.1。
- **描述：** USH 复用评估未开展（框架 E-1～E-5 已立：会话边界、调用方身份校验、无历史越权路径、最小权限、审计；评估未做），结论须书面化并经 GPT 安全复核。草稿未登记本项，故新增登记。
- **严重度：** 高（设计未闭合，非单纯实测缺口；ADR-006 因此仍建议 OPEN）。
- **状态：** OPEN。
- **控制措施：** 11/24 设计审查后立项评估；评估结论书面化并经 GPT 安全复核后方可复用；复用不等于“照搬”，须按 QFCore 的 IPC 校验与审计要求改造。
- **关闭条件：** USH 复用评估开展并有书面结论（通过／不通过均须书面化）。
- **更新（QFCORE-ADR-013 v2，2026-11-22）：** 对应 05（ADR-006）继续 OPEN，见本文件 §8。USH 复用安全审计 QFC-USH-AUDIT-001 已于 11/22 启动（审计文件 `docs/USH-AUDIT-001.md`）：11/26 检查交付调用入口清单、E-1～E-5 审计计划及第一批静态审查证据；12/10 提交正式复用结论（REUSE_APPROVED／REUSE_WITH_REWORK／REJECT_REUSE）。IPC 限流定数已由 v2 §三.9 当场冻结（单调用主体 60 秒内 5 次鉴别失败拒新请求 120 秒；主体告警 60 秒内 3 次失败；单 Broker 全局 60 秒内 30 次失败则新未鉴别请求限流 60 秒；单调时钟；冷却后恢复，不永久封禁；不得阻断已有授权的撤销与安全止损路径），以 C 线落地为准。
- **Owner：** 安全架构负责人（职能建议）。

### S-07 — ADR-005 分片实测值与中继最终选型

- **出处：** REVIEW-2026-11-24 §五 S-07；§三 04（ADR-005 仍建议 OPEN）。
- **描述：** 分片上限实测值未出；中继最终选型未定（属设计未闭合，非单纯实测缺口）。本项与 R-S02-04（传输库选型评审未完成）部分重叠：中继选型未定与 R-S02-04 关联，不重复展开；分片上限实测值未出为本项新增登记内容。
- **严重度：** 中。
- **状态：** OPEN。
- **控制措施：** 11/24 先定中继选型方向（或书面接受延期并定截止点），再谈 ADR-005 APPROVED；分片上限（单帧 1 MiB、控制帧 64 KiB、文件分片按“两者较严格者”）待实测。
- **关闭条件：** 中继最终选型有结论且归档；分片上限实测值已出。
- **更新（QFCORE-ADR-013 v2，2026-11-22）：** 对应 04（ADR-005）继续 OPEN，见本文件 §8。ADR-005 §2.8 已按 v2 §二（04）／Canvas §五写清传输层与应用层职责严格分离；中继方向已定稿（ADR-010 §七 Q6-1），待定的是库选型与部署拓扑，见 `docs/TRANSPORT-RELAY-SELECTION-v1.md`（11/23 候选调研、11/26 初稿、12/03 选型门禁）；分片上限实测值仍待 Sprint 02/03。04 号期限：11/26 初稿、12/03 选型门禁；11/24 针对性再审。
- **Owner：** 传输负责人（职能建议）。

### S-08 — ADR-004 真机证明

- **出处：** REVIEW-2026-11-24 §五 S-08。
- **处置：** 已覆盖，引用登记——见本文件 R-S02-03（Windows 真机前置风险）与本文件 §5 QFC-KSP-TPM-001，不重复登记。
- **状态：** OPEN（承接 R-S02-03）。

### S-09 — 撤销在线传播 P99 ≤10 秒实测

- **出处：** REVIEW-2026-11-24 §五 S-09。
- **处置：** 已覆盖，引用登记——见 `docs/THREAT-MODEL.md` TH-09（真实传播 P99、服务端拒签 NOT_IMPLEMENTED，Sprint 02；断线期间撤权组合场景 NOT_IMPLEMENTED，G-07），不重复登记。
- **状态：** OPEN（承接 TH-09）。

### S-10 — 真实握手与版本协商、真实帧解析、持久 nonce 去重、真实断线检测与真实定时器、进程重启真实恢复语义、MITM／假中继与设备密钥不可导出证明

- **出处：** REVIEW-2026-11-24 §五 S-10。
- **处置：** 已覆盖，引用登记——真实握手／帧解析／持久去重／断线检测／定时器／进程重启恢复语义见本文件 R-S02-01；MITM／假中继见 `docs/THREAT-MODEL.md` TH-01；设备密钥不可导出证明见 TH-15，不重复登记。
- **状态：** OPEN（承接 R-S02-01／TH-01／TH-15）。

### S-11 — TH-14/TH-16 高权限与 AI 相关项

- **出处：** REVIEW-2026-11-24 §五 S-11。
- **处置：** 已覆盖，引用登记——见 `docs/THREAT-MODEL.md` TH-14（NOT_IMPLEMENTED；`automation.execute` 在 v1 一律禁止）与 TH-16（NOT_IMPLEMENTED；AI Bridge／AI Operator 高级自动化能力以后另立安全 ADR），不重复登记。
- **状态：** OPEN（承接 TH-14／TH-16）。

### S-12 — Actions 工作流小提示

- **出处：** REVIEW-2026-11-24 §五 S-12。
- **描述：** 两条 annotation 称工作流 `toolchain` 输入不在 `actions/setup` 的有效输入列表内——既有工作流写法小毛病，非阻塞。草稿与 THREAT-MODEL 均未登记本项，故新增登记。
- **严重度：** 低。
- **状态：** OPEN。
- **控制措施：** 后续顺手清理，不阻塞 11/24 复核与 11/26 G1。
- **关闭条件：** 工作流写法修正且 annotation 消除。
- **Owner：** Muse（CI 落实，职能建议）。

## 7. 登记维护规则

- 本登记随 Sprint 02 验收报告更新：每项状态变化须写明证据（提交 SHA、测试名、Actions 运行号）与判定人，不得只改状态词。
- 12 个设计审查对象（PROTOCOL-v1、ADR-003～007、DEVICE-REGISTRATION-AUTH-v1、SESSION-AUTHORIZATION-v1、TRUST-MODEL、STATE-MACHINE-CONTRACT、AUTH-REVOCATION-TEST-PLAN、THREAT-MODEL）的 verdict 由 11/24 正式复核判定，本登记不代替审查结论。
- TH-01～TH-21 的实现状态在 `docs/THREAT-MODEL.md` 内逐项更新，未实现防护写 NOT_IMPLEMENTED，不得填 PASS；本登记只引用，不复制。
- QFCORE-ADR-013 的 12 项 verdict 登记见本文件 §8；§8 的状态变化须按 ADR-013 期限（11/23 文档修复、11/24 针对性再审、11/26 G1、12/03 G2 检查、12/10 最终结论）逐项写明证据与判定人。

## 8. QFCORE-ADR-013 提前正式复核登记（2026-11-22，完整核验版 v2 为准）

QFCORE-ADR-013 于 2026-11-22 提前完成原定 11/24 的正式复核（思考 4m 9s；基线 feat/s01-foundation = 1501d0f；GitHub Actions 运行 44938634291 success；Rust 测试 159/159 通过：99＋46＋14）。结论（ADR-013 当时）：**5 项 APPROVED、7 项 OPEN、0 项 REJECTED**。经三轮针对性再审——ADR-014（06、10）、ADR-015（01）、ADR-016（02、03）——累计为 **10 项 APPROVED、2 项 OPEN、0 项 REJECTED**（QFCORE-ADR-016，2026-11-22）。11/24 只对整改完成的 OPEN 项作针对性再审；11/26 G1 按期执行，绝不顺延；main 继续冻结（f429bf9）。

裁决依据以完整核验版 v2 为准：`~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-review-1124-final-ruling-20261122-full-v2.md`（33,269 字节）。首版存档（14,565 字节）漏了大段内容，仅作取回过程记录，不作裁决依据。Canvas 部分与首版 Canvas 存档 `gpt-review-1124-final-ruling-20261122.md` 内容一致。

**G1 总体状态（v2 §五）：截至 1501d0f 为 NO-GO · 待整改，不允许把整体安全协议与设备身份链宣布为 G1 全面通过；若 11/26 仍有阻塞项，结论为 PARTIAL DESIGN GO / FULL G1 NO-GO，不因为日程到了就自动通过。**

### 8.1 十二项 verdict 总表（基线为裁决 v2 §二；01、06、10、02、03 行已按 ADR-014／ADR-015／ADR-016 更新，04 行已按 ADR-026 更新，05 行已按 ADR-028 更新，见 8.5）

| 编号 | 检查项 | 裁决 | 负责人／期限（v2 §二） | 状态 |
|---|---|---|---|---|
| 01 | PROTOCOL-v1 | APPROVED | Muse／协议与会话；QFCORE-ADR-015 改判 APPROVED (DESIGN)，真实版本握手检查留 G2（12/03 检查） | APPROVED（见 8.3） |
| 02 | ADR-003 序列化 | APPROVED | Muse／协议与序列化；QFCORE-ADR-016 改判 APPROVED (DESIGN)，12/03 G2 检查（真实生成代码与恶意字节测试） | APPROVED（见 8.3） |
| 03 | ADR-004 密钥生命周期 | APPROVED | Muse／Windows 安全与身份；QFCORE-ADR-016 改判 APPROVED (DESIGN)，Q-11-9 六项全部 PASS (DESIGN)，12/03 G2 检查 | APPROVED（见 8.3） |
| 04 | ADR-005 传输分界 | APPROVED | Muse／传输负责人；QFCORE-ADR-026（2026-11-23）改判 APPROVED (DESIGN)，五项设计阻塞全部关闭（B-01 ADR-020、B-02／B-03／B-05 ADR-024、B-04 ADR-026）；契约 §八.2 项 4 已 DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED、项 5 同、项 9 B-03 已 DESIGN_CLOSED 且 R-08 仍实施前置、N12～N18 设计测试全部 PASS（实际执行仍 NOT_TESTED）；实施、实验和生产风险仍按各自证据保留 OPEN | APPROVED（见 8.2） |
| 05 | ADR-006 LEA/USH | APPROVED | Muse／Windows 安全负责人；QFCORE-ADR-028 改判 APPROVED (DESIGN)，2026-11-23 | APPROVED（见 8.3） |
| 06 | ADR-007 断线重授权 | APPROVED | Muse／会话负责人；QFCORE-ADR-014 改判 APPROVED (DESIGN)，12/03 G2 检查（真实恢复鉴别等） | APPROVED（见 8.3） |
| 07 | DEVICE-REGISTRATION-AUTH-v1 | APPROVED | Muse／身份安全；11/23 文字收尾，12/03 G2 检查 | APPROVED（见 8.3） |
| 08 | SESSION-AUTHORIZATION-v1 | APPROVED | Muse／会话授权；设计已关闭，12/03 G2 检查 | APPROVED（见 8.3） |
| 09 | TRUST-MODEL | APPROVED | Muse／安全架构；设计已关闭，11/23 清理引用 | APPROVED（见 8.3） |
| 10 | STATE-MACHINE-CONTRACT | APPROVED | Muse／Rust 状态机；QFCORE-ADR-014 恢复 APPROVED (DESIGN)，12/03 G2 检查 | APPROVED（见 8.3） |
| 11 | AUTH-REVOCATION-TEST-PLAN | APPROVED | Muse／测试与安全；11/23 补计划，11/26 检查 | APPROVED（见 8.3） |
| 12 | THREAT-MODEL | APPROVED | Muse／安全负责人；11/23 文字修订，G2 持续验收 | APPROVED（见 8.3） |

### 8.2 七项 OPEN（历史记述：ADR-013 当时（2026-11-22）的七项逐项登记，问题编号、来源、影响范围、缓解措施、负责人、完成时间如当时所记；其中 01、02、03、06、10 已由 ADR-014／ADR-015／ADR-016 关闭设计，05 已由 QFCORE-ADR-028 关闭设计，04 已由 QFCORE-ADR-026 关闭设计，见 §8.5；当前 12 项设计审查已全部关闭，见 §8.1）

#### ADR013-01 — PROTOCOL-v1：未知安全字段解析行为未硬性限定，缺可强制执行的协议版本升级策略；§6.2 与 Rust 对 `ReauthenticationRejected` 源状态不一致，§8 的 `RECOVERY_DENIED` 仍混淆临时与永久失败

- **问题编号：** ADR013-01（对应裁决 01 PROTOCOL-v1）。
- **来源：** QFCORE-ADR-013（v2）§二（01）、§三.1／§三.2（2026-11-22 提前正式复核）。
- **影响范围：** 全协议：未知安全字段若可被静默接受或误解释，授权语义可能被绕过；无强制版本升级策略则旧版本客户端无法被可验证地淘汰；状态机源状态不一致则文档批准的转移与实现接受的转移分歧。
- **缓解措施：** 在 PROTOCOL-v1 中以硬性规则限定未知安全字段的解析行为（未知安全授权字段一律 `POLICY_DENIED`，不得据未识别字段执行任何授权）；补一个已实施、可强制执行的协议版本升级策略（版本协商与不兼容拒绝见 PROTOCOL-v1 §3）；修正文档和模型（§6.2 显式冻结六行转移表，§8 的 `RECOVERY_DENIED` 仅用于永久拒绝）并补回归测试。
- **负责人：** Muse／协议与会话负责人。
- **完成时间：** **11/23**；11/24 针对性再审；最终结论 12/10。
- **关闭登记：** 已由 QFCORE-ADR-015（2026-11-22，基线 b4580ef）改判 APPROVED (DESIGN)，设计已关闭；真实版本握手检查留 G2（12/03 检查）。

#### ADR013-02 — ADR-003 序列化：字段 12 已冻结但未知安全字段真实解析路径未证明

- **问题编号：** ADR013-02（对应裁决 02 ADR-003 序列化）。
- **来源：** QFCORE-ADR-013（v2）§二（02）、§三.6（2026-11-22 提前正式复核）。
- **影响范围：** 序列化安全解析：`.proto`、规范化签名和 Rust 向量已有，但未知安全字段只有模型拒绝，未证明真实 Protobuf 解析路径能识别未知字段；普通 Protobuf 解码库未必提供足够的未知字段发现能力。
- **缓解措施：** 补一份真正可实施的解析安全契约（解析过程中必须保留或检查原始字段编号；Envelope、Handshake、Authorization、Control 及嵌套安全消息逐层检查；安全决策字段出现未知枚举值即拒绝；身份／授权／签名相关应唯一字段重复出现时拒绝；先验证最大长度再受限解析，限制嵌套深度和资源消耗；后续用真实 `.proto` 编译后的解析器对人工构造的非法线缆字节直接测试）。字段 12 冻结定义（Device ID，bstr，固定 16 字节，CBOR 字节串）已由 ADR-012 落地，不重新争议。线缆实测留 G2。
- **负责人：** Muse／协议与序列化负责人。
- **完成时间：** **11/24 设计再审**（提交解析器安全设计、覆盖消息清单和非法字节测试向量，复核后允许 ADR-003 获得 APPROVED (DESIGN)）；**12/03 G2 检查**（接入真实生成代码及解析器，完成直接线缆测试）。
- **关闭登记：** 已由 QFCORE-ADR-016（2026-11-22，基线 19ac28d）改判 APPROVED (DESIGN)，设计已关闭；真实生成代码与恶意字节测试继续列 G2（12/03 检查）。

#### ADR013-03 — ADR-004 密钥生命周期：Q-11-9 六项门禁中安全威胁边界仍 OPEN（缺口 A／B）

- **问题编号：** ADR013-03（对应裁决 03 ADR-004 密钥生命周期；缺口 Q-11-9）。
- **来源：** QFCORE-ADR-013（v2）§二（03）、§三.7（2026-11-22 提前正式复核）。
- **影响范围：** Broker 签名密钥：缺口 A——同一专用服务身份下不同进程不能由密钥 ACL 自动区别对待（Windows 访问检查基于安全描述符与访问令牌身份权限，不凭进程名区分）；缺口 B——首次注册不能要求已有的远控会话凭据，但也不能因此允许任意本地程序无限调用机器密钥签名。
- **缓解措施：** 修改 ADR-004 §2.7、ADR-006 §2.7.1 与 DEVICE 注册规范：Broker 使用独立的服务安全主体和专用服务 SID，密钥 DACL 只允许该身份取得必要的签名使用权，其他 QFCore 服务、USH、普通用户进程不共享 Broker 的授权身份；明确两种授权路径（首次设备注册：受信任协调服务签发的注册挑战＋有效注册流程上下文＋必要的本地注册同意或预先授权的安装／注册策略；已注册设备重新建连：已登记设备身份、有效建连挑战、对应账号／会话授权、当前设备端策略）；Broker 须可信验证挑战确实来自协调服务或其可验证记录，重复、过期、错误用途和未经授权的注册请求一律拒绝。交付 `Broker-isolation-design.md` 与密钥 DACL 隔离测试。禁令：不修改现役 USH／LEA 生产服务，不直接继承高权限调用能力。
- **负责人：** Muse／Windows 安全与身份负责人。
- **完成时间：** **11/23 提交修订及对应负向测试计划；11/24 快速设计再审**；`Broker-isolation-design.md` 与隔离测试 11/26 G1 检查交付；最终结论 12/10。
- **关闭登记：** 已由 QFCORE-ADR-016（2026-11-22，基线 19ac28d）改判 APPROVED (DESIGN)，Q-11-9 六项全部 PASS (DESIGN)，设计已关闭；真实 ACL 配置、未授权密钥使用拒绝、Windows↔Rust 互通继续列 G2（12/03 检查）。

#### ADR013-04 — ADR-005 传输分界：传输层与应用层职责未严格分离；QUIC 中继选型未闭合

- **问题编号：** ADR013-04（对应裁决 04 ADR-005 传输分界）。
- **来源：** QFCORE-ADR-013（v2）§二（04）、§三.8（2026-11-22 提前正式复核）。
- **影响范围：** 传输与业务分界：重传、排序、超时逻辑若与应用层职责混同，适配器可能越界做授权／状态机判断，安全边界无法单点审计；中继选型未闭合则 Sprint 03 无可实施的中继方案。
- **缓解措施：** 按 v2 §二（04）／Canvas §五严格分离并写入 ADR-005 §2.8：传输层仅负责可靠传输、重传、排序、超时（含拥塞／流量控制）；应用层仅负责业务逻辑、状态机、授权（含会话生命周期与租约／空闲／凭据／挑战计时器）；两层之间不存在职责重叠；写清接口边界、越界示例与拒绝／告警规则。中继方向已定稿（ADR-010 §七 Q6-1），选型见 `docs/TRANSPORT-RELAY-SELECTION-v1.md`（11/23 候选调研、11/26 初稿、12/03 选型门禁）。
- **负责人：** Muse／传输负责人。
- **完成时间：** 证据满足即提交针对性复核，不排期（站长 2026-11-22 取消一切按期；原 11/26 初稿、12/03 选型门禁日期作废）。
- **更新（QFCORE-ADR-018，2026-11-22，基线 73f1dac）：** ADR-005 继续 OPEN（DESIGN_REWORK_REQUIRED），不批准 APPROVED (DESIGN)，不判 REJECTED；五项阻塞 B-01 CID 路由歧义、B-02 STUN／TURN 标准兼容、B-03 撤销后刷新可无限续期、B-04 TLS Broker 签名接口、B-05 单向断流与 RSS 硬约束。差异修订已按裁决 §五最小证据清单交付（契约 §一～§八、选型文件、PROTOCOL-v1 ALPN 冻结、ADR-005 状态页）：新增规则 C-09、C-10、D-09、K-06，新增设计测试 N12～N16；ALPN `qfcore/1` 已冻结；Broker 侧 TLS 签名接口在 ADR-004 §2.7 暂无对应条目、状态 OPEN。补齐后立即针对性复核，不重审已成立方向；复核前真实中继安全验收与 S-08B 继续 BLOCKED。**更新（QFCORE-ADR-020，2026-11-22，基线 9ff582c）：** ADR-005 继续 OPEN（DESIGN_REWORK_REQUIRED），五项 1 CLOSED（B-01）／4 OPEN（B-02～B-05）／0 REJECTED；B-02～B-05 差异修订已交付（A-05 按用途分类放行 IPv6 邻居发现、D-07 公式修正为 T_allocation_end ≤ T_created+3600s、T-07 选定 TURN 服务端鉴权钩子路径 (a)、D-09 补签名覆盖／受众绑定／ES256／信任根、K-06 补 Broker 可信上下文来源并新建 docs/Broker-tls-cert-verify-interface.md、X-12 冻结心跳载体、R-06 原子预留与运行期分级策略、CPU 70% 方向订正、N9／N10／N13～N18 已补），待第二轮针对性复核；真实中继安全验收与 S-08B 继续 BLOCKED。
- **关闭登记：** 已由 QFCORE-ADR-026（2026-11-23，第四轮针对性复核，思考 2m38s，基线 e5c2cd8）改判 APPROVED (DESIGN)，五项设计阻塞全部关闭（B-01 ADR-020、B-02／B-03／B-05 ADR-024、B-04 ADR-026），N12～N18 设计测试全部 PASS（DESIGN）；设计已关闭，见 §8.5 04 关闭登记；真实中继安全验收与 S-08B 仍 BLOCKED，须独立实验审批；中继服务端实现、Windows CNG／KSP TLS 签名真机互通未验证。

#### ADR013-05 — ADR-006 LEA/USH：USH E-1～E-5 尚未审计，IPC 限流已定数待落地

- **问题编号：** ADR013-05（对应裁决 05 ADR-006 LEA/USH）。
- **来源：** QFCORE-ADR-013（v2）§二（05）、§三.9、Canvas §六（2026-11-22 提前正式复核）。
- **影响范围：** LEA／USH 复用：16 项权限矩阵、v1 禁止高权限自动化、IPC 双重鉴权已明确，但 USH E-1～E-5 尚未审计，复用即可能继承历史越权路径与高权限调用能力。
- **缓解措施：** USH 复用安全审计 QFC-USH-AUDIT-001 已于 11/22 启动（审计文件 `docs/USH-AUDIT-001.md`）：逐项满足 ADR-006 §2.6 的 E-1～E-5（用户会话边界、调用方身份校验、无历史 LEA 越权链、最小权限、操作审计），任何关键项失败或证据不足均不得复用该能力；11/26 检查交付调用入口清单、E-1～E-5 审计计划及第一批静态审查证据；12/10 提交正式复用结论。IPC 限流定数已由 v2 §三.9 当场冻结（单调用主体 60 秒内 5 次鉴别失败拒新请求 120 秒；主体告警 60 秒内 3 次失败；单 Broker 全局 60 秒内 30 次失败则新未鉴别请求限流 60 秒；单调时钟，到达阈值即触发；冷却后恢复，不永久封禁；调用主体须按可信 Windows 访问令牌／服务身份识别，匿名或无法识别的请求用单独的未鉴别限流桶，不得依赖客户端自报 PID、SID 字符串或进程名；不得因未鉴别请求量过大而阻止已有授权的紧急撤销、关闭会话和本地安全止损操作），以 C 线落地为准；数值冻结不代表 USH 复用审计已通过。禁令：不修改现役 USH／LEA 生产服务，不直接继承高权限调用能力。
- **负责人：** Muse／Windows 安全负责人。
- **完成时间：** **11/23 计划；12/10 审计结论**；11/26 检查交付审计计划与第一批证据。
- **关闭登记：** 已由 QFCORE-ADR-028（2026-11-23，第五轮针对性复核，思考 1m42s，基线 c394a64）改判 APPROVED (DESIGN)，设计已关闭；11 项 Verdict 11/11 通过（DESIGN）；真实 Windows Agent／IPC／Broker 实现与负向测试留 G2 单独验收。

#### ADR013-06 — ADR-007 断线重授权：§2.3 步骤 2 仍把所有鉴别失败写为 Closed，且模型允许文档不允许的源状态

- **问题编号：** ADR013-06（对应裁决 06 ADR-007 断线重授权）。
- **来源：** QFCORE-ADR-013（v2）§二（06）、§三.1／§三.2／§三.3（2026-11-22 提前正式复核）。
- **影响范围：** 断线恢复：永久拒绝与暂时失败未区分时，永久拒绝可被重试恢复，违反“永久拒绝后必须关闭”；未完成鉴别被误判为永久拒绝时，暂时网络抖动会错误终结可恢复会话；`TransportLost` 下 `ReauthenticationRejected` 的去向未显式冻结时，文档与 Rust 模型不一致。
- **缓解措施：** 按 v2 §三.3 替换 ADR-007 §2.3 步骤 2（明确的永久身份／授权拒绝 → `ReauthenticationRejected → Closed`；暂时网络不可用或握手传输失败而未完成鉴别 → `ReauthenticationFailed`，按步骤 7 回 `TransportLost` 并消耗一次尝试；不得把未完成鉴别误判为永久鉴别拒绝），并修正文件头 U-12 交叉引用为 §2.8；按 §三.1 新增六行事件转移表（ADR-007 §2.7.1，含 `TransportLost`＋`ReauthenticationRejected → InvalidTransition` 保持 `TransportLost`）；按 §三.2 在 ADR-007 §2.9 把 `RECOVERY_DENIED` 拆分为 `temporary_rejection_reason`／`permanent_rejection_reason`（临时失败绝不使用永久拒绝码；三次耗尽原因记为内部标识 `RECOVERY_EXHAUSTED`，不新增线缆 ErrorCode）。PROTOCOL-v1 §6.2／§8／§11、STATE-MACHINE-CONTRACT §2／§8 与 Rust 模型的同步修正及两类回归测试（`Recovering` 下永久拒绝、`TransportLost` 下非法转移；建议 G-13-REAUTH-SOURCE）由 A 线落地，对象 06 须完成该同步才能改判 APPROVED。
- **负责人：** Muse／会话负责人。
- **完成时间：** **11/23**；11/24 针对性再审；最终结论 12/10。
- **关闭登记：** 已由 QFCORE-ADR-014（2026-11-22，基线 f9d02fa）改判 APPROVED (DESIGN)，设计已关闭；真实恢复鉴别等留 G2（12/03 检查）。

#### ADR013-10 — STATE-MACHINE-CONTRACT：文档与 Rust 模型对 `ReauthenticationRejected` 合法源状态不一致；回归测试把无效转移当作成功结果

- **问题编号：** ADR013-10（对应裁决 10 STATE-MACHINE-CONTRACT；原 APPROVED 暂停改为 OPEN）。
- **来源：** QFCORE-ADR-013（v2）§二（10）、§三.1（2026-11-22 提前正式复核）。
- **影响范围：** 状态机契约与实现：契约 §2 将 `ReauthenticationRejected` 限定为 `Recovering`，并在 §2.1 规定未列出的组合必须拒绝；但 1501d0f 中 `lib.rs:712` 接受 `TransportLost` 和 `Recovering` 两种源状态，`contract.rs` 的 `recovery_transfer()` 也接受两种，相应测试将该扩展判定为正确。规范、实现与测试对允许行为的定义存在分歧。
- **缓解措施：** 收紧模型、保持规范语义（不批准为适应错误模型而把三份文档放宽到 `TransportLost`／`Recovering`）：`lib.rs` 移除 `(TransportLost, ReauthenticationRejected)` 合法分支；`contract.rs` 的 `PermanentRejection` 只接受 `Recovering`，`Aborted` 仍可从两种恢复状态关闭；相关测试把原先“`TransportLost` 永久拒绝合法”的预期改为非法迁移（旧测试不是直接删掉，而是保留测试场景并修正符合新契约的预期），同时增加撤权从 `TransportLost` 直达 `Closed` 的独立测试；建议新增回归编号 G-13-REAUTH-SOURCE。ADR-007 侧的模型定义见 ADR-007 §2.7.1／§2.9（D 线已写入，A 线负责模型落地）。
- **负责人：** Muse／Rust 状态机负责人。
- **完成时间：** **11/23 修复复测**；11/24 针对性再审；最终结论 12/10。11/26 G1 须看到：文档和模型自洽、所有 P0 状态机问题有直接回归测试。
- **关闭登记：** 已由 QFCORE-ADR-014（2026-11-22，基线 f9d02fa）恢复 APPROVED (DESIGN)，设计已关闭；真实恢复鉴别等留 G2（12/03 检查）。

### 8.3 十一项 APPROVED（状态更新：已批准，不再 OPEN）

以下十一项累计 APPROVED：其中 07、08、09、11、12 由 QFCORE-ADR-013（v2）§二正式裁决 APPROVED；01 由 QFCORE-ADR-015、06／10 由 QFCORE-ADR-014、02／03 由 QFCORE-ADR-016、05 由 QFCORE-ADR-028 改判 APPROVED (DESIGN)。本登记相应更新状态，**不得再写成仍 OPEN**：

| 编号 | 检查项 | 裁决要点 | 期限／跟进（v2 §二） | 状态 |
|---|---|---|---|---|
| 01 | PROTOCOL-v1 | ADR-015 §二：ADR-014 §三关闭条件已满足（未知安全字段硬性规则、版本升级策略、RECOVERY_DENIED 永久拒绝限定、错误映射落地）；真实版本握手检查留 G2 | ADR-015 改判 2026-11-22（基线 b4580ef），G2 12/03 检查 | APPROVED |
| 02 | ADR-003 序列化 | ADR-016 §二：Framing 契约跨文档一致（§2.10.5／PROTOCOL-v1 §2.2 同文）、V-09／V-10 复核通过、V-13 独立字节检查通过、FULL_CHAIN 命名批准；真实生成代码与恶意字节测试留 G2 | ADR-016 改判 2026-11-22（基线 19ac28d），G2 12/03 检查 | APPROVED |
| 03 | ADR-004 密钥生命周期 | ADR-016 §三：三阶段启动逻辑自洽（PRECHECK → VERIFYING → ACTIVE）、T-ISO-4a／4b／4c 测试分组批准、Q-11-9 六项全部 PASS (DESIGN)；真实 ACL 配置、未授权密钥使用拒绝、Windows↔Rust 互通留 G2 | ADR-016 改判 2026-11-22（基线 19ac28d），G2 12/03 检查 | APPROVED |
| 05 | ADR-006 LEA/USH | ADR-028 §二／§三：T-ISO-1 与 R-AUTH-9 一致 CLOSED (DESIGN)，B-01～B-05 五项阻塞全部设计关闭，11 项 Verdict 11/11 通过（DESIGN）；真实 Windows Agent／IPC／Broker 实现与负向测试留 G2 | ADR-028 改判 2026-11-23（基线 c394a64），G2 单独验收 | APPROVED |
| 06 | ADR-007 断线重授权 | ADR-014 §八：恢复事件、失败分类、U-12 与 Rust 模型已一致；真实恢复鉴别、授权验签、超时、撤销、重试与进程重启测试留 G2 | ADR-014 改判 2026-11-22（基线 f9d02fa），G2 12/03 检查 | APPROVED |
| 07 | DEVICE-REGISTRATION-AUTH-v1 | 5 项检查全部通过；证书的生成、存储与传输均有可验证的运行证据。两处旧“待裁定／待提交”文字须清理（Q-1）；真实签名与密钥权限仍受 G2 约束 | 11/23 文字收尾（C 线），12/03 G2 检查 | APPROVED |
| 08 | SESSION-AUTHORIZATION-v1 | 5 项检查全部通过；六计时器、30 秒租约、10 秒续签、能力快照、撤销、U-12 一致；无新增设计阻塞。真实签发、验签、撤销传播尚未验收 | 设计已关闭，12/03 G2 检查 | APPROVED |
| 09 | TRUST-MODEL | Q-2 共享权限已写入，M-04 已有模型能力校验；T-04 保留 MODEL-PARTIAL 正确，且未声称设备解绑／轮换已有实现 | 设计已关闭，11/23 清理引用（D 线：TRUST-MODEL T-04 保留 MODEL-PARTIAL，见该文件 ADR-013 注） | APPROVED |
| 10 | STATE-MACHINE-CONTRACT | ADR-014 §九：原暂停原因已消除，G-13 四项直接回归及契约一致性证据成立；文档与模型自洽，真实恢复鉴别等留 G2 | ADR-014 恢复批准 2026-11-22（基线 f9d02fa），G2 12/03 检查 | APPROVED |
| 11 | AUTH-REVOCATION-TEST-PLAN | T-01～T-17 的 12 项模型覆盖、5 项部分覆盖、真实网络 0/17 分类成立；缺测分支明确登记。Q-3 紧急撤销应补专项测试计划，不影响已审范围 | 11/23 补计划（D 线：新增 AUTH-REV-T-18，DESIGN／NOT_IMPLEMENTED），11/26 检查 | APPROVED |
| 12 | THREAT-MODEL | TH-01～TH-21 风险登记完整，未将真实控制措施虚报通过；TH-15／TH-21 已同步软件 KSP 和 TPM 边界。TH-19、20、09 的模型覆盖描述需要更新 | 11/23 文字修订（D 线：TH-19／TH-20／TH-09／TH-15／TH-21 订正），G2 持续验收 | APPROVED |

### 8.4 ADR-012 跟踪项保持跟踪（不得删）

- **QFC-KSP-TPM-001**（TPM 硬件增强未实测，L1）：继续 OPEN／NOT_TESTED；**2026-12-10 首次复查**；无可用非生产 TPM 机器时继续 OPEN，不阻塞 L2，不得花钱购买测试资源。
- **QFC-KSP-TOOL-001**（原生 `NCryptExportKey` 探针缺陷）：继续 OPEN；修复前不得复用其导出测试作为验收依据；工具修复不作为 ADR-004 设计批准的前置条件。
- **QFC-KSP-ADMIN-001**（软件 KSP 管理员级剩余风险，L2）：继续 OPEN（剩余风险，已识别并登记；不是待修复的缺陷项）；随 L2 方案一直保留，任何情况下不得把 L2 写成硬件保护。

### 8.5 针对性再审关闭登记（ADR-014／ADR-015／ADR-016／ADR-026／ADR-028）

本节登记针对性再审关闭设计的七项（01、02、03、04、05、06、10）；05 由第五轮针对性复核 QFCORE-ADR-028 关闭设计，见下；12 项设计审查至此全部关闭设计，见 8.1／8.3。设计关闭不等于 G2 已验证：真实解析器、真实 ACL 配置、真实恢复鉴别与跨语言互通仍由 12 月 3 日 G2 检查验收。

- **01 PROTOCOL-v1**：关闭日期 **2026-11-22**，裁决 **QFCORE-ADR-015**（第二轮针对性再审），基线 **b4580ef**（b4580ef997a74f3e44309e40e99050720030c494）；关闭依据为 ADR-014 §三关闭条件已满足。G2 跟进：真实版本握手检查，**12/03 检查**。
- **06 ADR-007 断线重授权**：关闭日期 **2026-11-22**，裁决 **QFCORE-ADR-014**（第一轮针对性再审），基线 **f9d02fa**（f9d02fa1d6f23854634ec06af841f8db93b79de7）；关闭依据为恢复事件、失败分类、U-12 与 Rust 模型已一致。G2 跟进：真实恢复鉴别、授权验签、超时、撤销、重试与进程重启测试，**12/03 检查**。
- **10 STATE-MACHINE-CONTRACT**：关闭日期 **2026-11-22**，裁决 **QFCORE-ADR-014**（第一轮针对性再审），基线 **f9d02fa**（f9d02fa1d6f23854634ec06af841f8db93b79de7）；关闭依据为原暂停原因已消除，G-13 四项直接回归及契约一致性证据成立。G2 跟进：真实恢复鉴别等，**12/03 检查**。
- **02 ADR-003 序列化**：关闭日期 **2026-11-22**，裁决 **QFCORE-ADR-016**（第三轮针对性再审，原 11 月 24 日审查提前完成），基线 **19ac28d**（19ac28d9710e5da2075885cf97f737f73376e06b），裁决全文 SHA-256 前 8 位 **38f60919**；关闭依据为 Framing 契约跨文档一致、V-09／V-10 复核通过、V-13 独立字节检查通过、FULL_CHAIN 命名批准。G2 跟进：真实生成代码、V-01～V-13 恶意字节测试、跨语言互通、权限副作用与实际解析资源上限，**12/03 检查**。不需要第四轮审 02。
- **03 ADR-004 密钥生命周期**：关闭日期 **2026-11-22**，裁决 **QFCORE-ADR-016**（第三轮针对性再审，原 11 月 24 日审查提前完成），基线 **19ac28d**（19ac28d9710e5da2075885cf97f737f73376e06b），裁决全文 SHA-256 前 8 位 **38f60919**；关闭依据为三阶段启动逻辑自洽、T-ISO-4a／4b／4c 测试分组批准、Q-11-9 六项全部 PASS (DESIGN)。QFC-KSP-ACL-001 相应记为 DESIGN_CLOSED / G2_NOT_VERIFIED（见 8.7）。G2 跟进：真实密钥 DACL、专用服务 SID、Windows 签名及 Windows↔Rust 互通，**12/03 检查**。不需要第四轮审 03。
- **04 ADR-005 传输分界**：关闭日期 **2026-11-23**，裁决 **QFCORE-ADR-026**（第四轮针对性复核，思考 2m38s），基线 **e5c2cd8**（e5c2cd8851e62d8dc0a3e4f0f17fb7525887c6ce）；关闭依据为 B-04-A 与 B-04-B 均 CLOSED (DESIGN)，五项设计阻塞全部关闭（B-01 ADR-020、B-02／B-03／B-05 ADR-024、B-04 ADR-026），N12～N18 设计测试全部 PASS。G2 跟进：真实中继安全验收与 S-08B 仍 BLOCKED，须独立实验审批；中继服务端实现、Windows CNG／KSP TLS 签名真机互通未验证。针对性设计审查正式结束，不需要第五轮设计复核。
- **05 ADR-006 LEA/USH**：关闭日期 **2026-11-23**，裁决 **QFCORE-ADR-028**（第五轮针对性复核，思考 1m42s），基线 **c394a64**（完整 c394a6489906cdcf1bab6dbc12d601da832bea1d）；关闭依据为 T-ISO-1 与 R-AUTH-9 一致 CLOSED (DESIGN)，11 项 Verdict 11/11 通过（DESIGN）。G2 跟进：真实 Windows Agent／IPC／Broker 实现与负向测试，实施门禁单独验收。

### 8.6 期限总览（v2 §二）

| 期限 | 内容 |
|---|---|
| 2026-11-23 | 文档修复日：01／03／06／10 修复复测；05 审计计划；07 文字收尾；09 清理引用；11 补 T-18 计划；12 文字修订；ADR-007 §2.3 步骤 2、PROTOCOL-v1 §8／§11 错误码说明 |
| 2026-11-24 | 针对性再审：只对整改完成的 OPEN 项（01–06、10）作针对性再审，不再重复举行相同内容的全量评审；02 设计再审（解析器安全设计、覆盖消息清单、非法字节测试向量）；03 快速设计再审 |
| 2026-11-26 | G1 按期执行，绝不顺延；04 中继选型初稿（`docs/TRANSPORT-RELAY-SELECTION-v1.md`）；11 检查 T-18 计划；`Broker-isolation-design.md` 与密钥 DACL 隔离测试、LEA 服务身份与权限检查、USH 审计调用入口清单与 E-1～E-5 审计计划及第一批静态审查证据检查交付 |
| 2026-12-03 | G2 检查：02 真实解析器与恶意字节测试；04 选型安全复核与 Sprint 03 实施准备；07／08 真实签名与密钥权限；IPC 安全实现检查 |
| 2026-12-10 | 最终结论：05 USH 复用正式结论（REUSE_APPROVED／REUSE_WITH_REWORK／REJECT_REUSE）；03 Broker 隔离最终结论（同格式）；QFC-KSP-TPM-001 首次复查 |

### 8.7 ADR-013 新增跟踪项（v2 §五；QFC-STATE-001 仍 OPEN，QFC-KSP-ACL-001 设计已关闭／G2 未验证，见 8.5）

#### QFC-STATE-001 — `ReauthenticationRejected` 文档／模型／契约测试不一致

- **问题编号：** QFC-STATE-001。
- **来源：** QFCORE-ADR-013（v2）§五（2026-11-22 提前正式复核新增跟踪）。
- **影响范围：** 恢复语义一致性：STATE-MACHINE-CONTRACT §2 限定 `ReauthenticationRejected` 仅从 `Recovering` 发起，但 `lib.rs:712` 与 `contract.rs` 的 `recovery_transfer()` 接受 `TransportLost` 与 `Recovering` 两种源状态，测试还认定该扩展合法；§8 的 `RECOVERY_DENIED` 仍混淆临时与永久失败。同一恢复语义在文档、模型、测试三处说法不一。
- **缓解措施：** 按 v2 §三.1／§三.2 收紧模型、保持规范语义：移除 `(TransportLost, ReauthenticationRejected)` 合法分支，`PermanentRejection` 只接受 `Recovering`；`RECOVERY_DENIED` 仅用于永久拒绝；修正相关测试预期（保留场景、修正预期），增加撤权从 `TransportLost` 直达 `Closed` 的独立测试（建议 G-13-REAUTH-SOURCE）；ADR-007 侧定义见 ADR-007 §2.7.1／§2.9。模型落地属 A 线。
- **负责人：** Muse／Rust 状态机负责人。
- **完成时间：** 11/23 修复复测；11/24 针对性再审；修复复核完成前保持 OPEN。
- **状态：** OPEN。

#### QFC-KSP-ACL-001 — Broker 服务身份、机器密钥 ACL 与首次设备注册授权边界（设计已关闭，G2 未验证）

- **问题编号：** QFC-KSP-ACL-001。
- **来源：** QFCORE-ADR-013（v2）§五（2026-11-22 提前正式复核新增跟踪；对应 v2 §三.7 缺口 A／B）。
- **影响范围：** Broker 签名边界：缺口 A——同一专用服务身份下不同进程不能由密钥 ACL 自动区别对待；缺口 B——首次注册不能要求已有的远控会话凭据，但也不能允许任意本地程序无限调用机器密钥签名。两处均涉 ADR-004 §2.7 与 ADR-006 §2.7.1 的设计闭合。
- **缓解措施：** 修改 ADR-004 §2.7、ADR-006 §2.7.1 与 DEVICE 注册规范：独立服务安全主体＋专用服务 SID＋可审核的密钥 DACL；首次注册走独立的注册授权／协调服务挑战验证路径，不要求已存在的远控租约；Broker 可信验证挑战来源，重复、过期、错误用途和未经授权的注册请求一律拒绝。修改位置属 B／C 线（ADR-004／ADR-006），本线只登记跟踪，不擅自改动他线文件。
- **负责人：** Muse／Windows 安全与身份负责人。
- **完成时间：** 设计关闭 **2026-11-22**（QFCORE-ADR-016 改判 Q-11-9 ⑤ PASS (DESIGN)，ADR-004 APPROVED (DESIGN)）；G2 验证 **2026-12-03 检查**（真实密钥 DACL、专用服务 SID、Windows 签名及 Windows↔Rust 互通）。
- **状态：** **DESIGN_CLOSED / G2_NOT_VERIFIED**（QFCORE-ADR-016 依据；本条目保留，不删除）。

### 8.8 G1 当天证据清单对照（v2 §五；仅列 D 线内交付物对应情况）

| G1 证据（v2 §五） | D 线对应情况 |
|---|---|
| 最新 HEAD、实际修改 diff | 本分支 `fix/adr013-d-transport-reauth`，新 HEAD 见交卷回报；diff 仅本线文件 |
| 恢复模型一致性回归 | 属 A 线（Rust 模型与契约测试同步）；D 线已在 ADR-007 §2.7.1／§2.9 写清模型定义，回归测试建议 G-13-REAUTH-SOURCE 已登记（QFC-STATE-001） |
| ADR-004 ACL 修订 | 属 B／C 线；D 线只在 QFC-KSP-ACL-001 登记跟踪 |
| ADR-003 安全解析契约 | 属 B 线；D 线不碰 |
| ADR-005 中继候选初稿 | D 线已交：`docs/TRANSPORT-RELAY-SELECTION-v1.md`（11/23 候选调研完成，11/26 前补齐初稿其余部分，见该文件 §八） |
| USH 审计计划 | D 线已交：`docs/USH-AUDIT-001.md`（QFC-USH-AUDIT-001；11/26 检查交付调用入口清单、E-1～E-5 审计计划及第一批静态审查证据） |
| 更新后的 12 项 verdict | D 线已交：本文件 §8.1 总表（5 APPROVED／7 OPEN／0 REJECTED，与 v2 §二一致） |
| M-01～M-12 和撤销测试矩阵 | M-01～M-12 属模型线；撤销测试矩阵 D 线已更新：新增 AUTH-REV-T-18（DESIGN／NOT_IMPLEMENTED），T-01～T-17 统计 12/5/0 不变 |
| 风险台账实际更新结果 | D 线已交：本文件 §8（7 项 OPEN 逐项登记、5 项 APPROVED 状态更新、QFC-KSP 三项保持跟踪、新增 QFC-STATE-001／QFC-KSP-ACL-001 均为 OPEN） |

## 9. QFCORE-ADR-017 新增跟踪项（2026-11-22）

### QFC-USH-SELFBIND-001 — USH 自助绑定密钥与 QFCore 设备身份密钥边界未定（证据不足）

- **描述：** 现役 USH 新版副本（`work-recovery241/windows/ush/`）新增自助绑定 C1：CNG 用户密钥库设备 P-256 持久密钥 `"QFR-LEA-DeviceKey"`，签名规范串、WinHTTP 直连服务端 complete／renew、DPAPI 存凭据，不进会话门。是否构成 ADR-004 意义上的第二把设备长期身份密钥，目前无法证明：服务端到底把该公钥登记为什么身份、允许它签署哪些请求、是否能借它取得设备级远控授权，均未核实。QFCORE-ADR-017（2026-11-22）选择（c）证据不足，身份归类 OPEN；QFCore v1 不复用该密钥，不引入现役 USH 自助绑定 C1 能力。
- **严重度：** 高（身份信任根边界未定；复用即可能引入第二条远控身份通道）。
- **状态：** OPEN／REUSE_BLOCKED（禁止复用，直至证据补齐并经二次判定）。
- **登记事实（未核实项，不得写成已确认）：**
  - 两份源码副本：`~/workspace/qfremote/app-src/ush/`（无自助绑定）与 `~/workspace/qfremote/work-recovery241/windows/ush/`（新增 `ush_selfbind.*`）；`ush_selfbind.h` 已读，`ush_selfbind.c` 逐行核查已完成（E-SB-01，2026-11-22，见 `docs/USH-SELFBIND-EVIDENCE-20261122.md`；私钥导出策略与多用户／重装行为仍未核实）。
  - 服务端身份映射未验：`ush_selfbind.c` 与服务端实际验签、权限映射尚未完整审查（E-SB-02／E-SB-03 为最关键证据）。
  - 生产来源不明：正式发布包随附哪份 USH 副本未核对（E-SB-06）；不得凭工作区副本推定生产二进制。
  - 真机缺测：E-1～E-5 全部 NOT_EVIDENCED；自助绑定负向测试（实际建钥、重复绑定、解绑后拒绝、换用户、锁屏、错误服务端、被撤销凭据重用）未执行（E-SB-07）。
- **证据计划：** E-SB-01～E-SB-07 见 `docs/USH-AUDIT-001.md` §八.4；11/26 证据初查，12/10 与 USH 复用审计一起作正式检查。二次判定规则：服务端只接受该密钥证明旧系统绑定操作→可归类为（b）独立绑定凭据，但复用仍须单独安全审查；服务端把它作为另一把 QFCore 设备身份根、或它能绕过 Broker 建连→判为（a）冲突，禁止直接复用，需身份迁移专项设计；证据仍不足→继续（c），维持不复用。期限到达而关键证据仍缺失时，继续禁用，不得因时间到了默认选择（b）。
- **关联：** `docs/USH-AUDIT-001.md` EV-014／§三 U-04／§七／§八.4／§八.6；`docs/adr/006-lea-ush-mapping.md` §2.5／§2.6／§2.7.1 自助绑定边界；`docs/adr/004-key-lifecycle.md` §1 身份域适用范围；`docs/THREAT-MODEL.md` TH-14／TH-15／TH-16（ADR-017 补充场景）。ADR-004 维持 APPROVED (DESIGN)，ADR-006 继续 OPEN；11/26 G1 维持 PARTIAL DESIGN GO / FULL G1 NO-GO（04／05 仍未关闭时）。
- **关闭条件：** E-SB-01～E-SB-07 证据补齐并经二次判定为（a）或（b），且复用（如有）经单独安全审查批准；证据不足时本项继续 OPEN／REUSE_BLOCKED，不得关闭。
- **Owner：** Muse／Windows 安全负责人，服务端身份负责人共同复核。

## 10. QFCORE-G1-001 正式裁决登记（2026-11-22）

- **裁决**：QFCORE-G1-001，**PARTIAL DESIGN GO / FULL G1 NO-GO**。12 项设计审查 **10 APPROVED (DESIGN)／2 OPEN／0 REJECTED**（04 ADR-005、05 ADR-006 仍 OPEN）；Sprint 01 整体不得宣布全面 GO，不得进入正式集成或生产发布。
- **HEAD 与证据口径**：最终 HEAD `2230e6e11c7bfa13e8263601b091fd9ecd7bf6ae`；测试 HEAD `1c212433defdcd11f6c8ecf456e04aa6580a9aba`；证据口径 **CI-PASS @ 1c21243 + DOC-ONLY-DIFF-VERIFIED → G1 CODE-EQUIVALENT EVIDENCE ACCEPTED**（`1c21243`→`2230e6e` 仅 2 个线性文档提交，只改 `docs/SPRINT-01-GATE-2026-11-26.md`；绝不写成“Actions 已在 2230e6e 运行通过”）。
- **继续追踪（分别登记，不因测试全绿自动关闭）**：
  - **04 ADR-005**：仍 OPEN，见 §8.2 ADR013-04；S-08B 假中继／MITM 测试 BLOCKED，待 ADR-005 批准后方可进行；s2n-quic 1.91.0 存在性已由 GPT 独立核实（2026-10-14 发布），正式接入仍须核对包校验和与锁定依赖，选型与实现仍 OPEN。
  - **05 ADR-006**：仍 OPEN，见 §8.2 ADR013-05；USH／LEA 复用任务继续暂缓；两条关闭路线（A 有限复用／B 独立自研）均有效，第三条路线（未完成审计直接复制权限敏感实现或复用 LEA SYSTEM 执行入口）不批准。
  - **分支保护 QFC-BRANCH-001**：仍 OPEN（见 §1）；研发测试全绿不等于平台强制保护通过，正式发布／集成门仍 NO-GO。
  - **费用控制 R-S02-06**：仍 OPEN；GitHub 超额停止预算未核实（须账号所有者本人在网页设置），不得因测试全绿自动消失；额度用完则门禁标 CI-UNAVAILABLE。
  - **真实网络安全**：真实网络层仍 0/12、撤销传播仍 0/17（见 §6 S-01／S-02）；S-01～S-12 仍 OPEN，不得把模型成绩读成真实网络已验证。
  - **ADR-017**：QFC-USH-SELFBIND-001 仍 OPEN／REUSE_BLOCKED，见 §9；E-SB-01 逐行核查已完成，E-SB-02／E-SB-03 仅服务端快照副本部分核实、生产仍 NOT_EVIDENCED，E-SB-04／05／07 仍未完成，E-SB-06 生产来源仍未核实。补充 A（间接授权链审查：`issueSelfBindTicket → completeSelfBind → grantMuse/generateKey → admit`）与补充 B（解绑与撤销后凭据失效）直接归入 E-SB-02／E-SB-03／E-SB-04／E-SB-07，不另建编号；两项为快照中的待核实授权风险，不是已证明生产提权漏洞。
- **Sprint 02 准入**：S-01～S-07、S-08A 可启动；S-08B 暂缓；准入资格不等于 Day 0 前置 P-1～P-4 已签署 PASS，执行前逐项核对。

## 11. QFCORE-G2-001 §六路线 B 新增跟踪项（2026-11-22，Sprint 03 L7 线）

### QFC-ADR006-ROUTEB-001 — 路线 B 选择自研的理由与遗留组件不复用

- **描述：** QFCORE-G2-001 §六批准路线 B（独立自研）不等待现役 USH E-1～E-5 的真机审计结论；ADR-006 复用结论正式改判 REJECT_REUSE。理由：E-1～E-5 五项源码级结论均为 NOT_EVIDENCED（机制已核对、真机证据缺失）；E-2 缺失业务层短期调用凭据一层、E-3 证伪不完整（QFRLEA.c 未全量审读、历史版本移除证据缺失）、E-4 未逐项对照矩阵且新版自助绑定能力超出矩阵、E-5 无真机日志抽查；按“任何关键项失败或证据不足均不得复用”的复用铁律，结论只能是 REJECT_REUSE。
- **遗留组件不复用清单：** 旧 USH（用户会话交互实现）、LEA（高权限执行服务与 SYSTEM 执行入口）、自助绑定 C1（`"QFR-LEA-DeviceKey"`，ADR-017 选择（c））、SYSTEM 执行入口、`script.run`／白名单脚本执行。旧 USH 的实现细节不得复制，只引用已核实审计结论作对照（命名管道、SDDL、token、调用方路径校验，见 `docs/USH-AUDIT-001.md`）；新 Agent 的命令集、鉴别与审计按 `docs/QFCORE-USER-SESSION-AGENT-v1.md` 与 `docs/QFCORE-IPC-SECURITY-v1.md` 重新设计。
- **严重度：** 高（复用即可能引入历史越权路径与第二条远控身份通道）。
- **状态：** OPEN／DESIGN（设计已交付，待 ADR-006 重新审查 APPROVED (DESIGN)；真实 Windows Agent 实现与 IPC 负向测试仍在实施门禁单独验收）。ADR-028 同步（2026-11-23）：设计维度已满足（QFCORE-ADR-028 改判 ADR-006 APPROVED (DESIGN)），真实实现与负向测试仍在实施门禁验收（另行关闭，不属于本项设计关闭条件）。
- **关联：** ADR-006 §2.6／§2.9／§2.10；`docs/QFCORE-USER-SESSION-AGENT-v1.md` §8；`docs/QFCORE-IPC-SECURITY-v1.md`；TH-14／TH-22／TH-23；QFC-USH-SELFBIND-001（§9，仍 OPEN／REUSE_BLOCKED）。
- **关闭条件：** ADR-006 重新审查改判 APPROVED (DESIGN)；新 Agent 真实 Windows 实现与 IPC 负向测试在实施门禁验收通过（另行关闭，不属于本项设计关闭条件）。
- **Owner：** Muse／Windows 安全负责人。

### QFC-ADR006-ROUTEB-002 — 路线 B 未实现防护与后续验证门禁

- **描述：** 路线 B 本线只交付设计，以下防护与验证均未实现，不得虚报完成：
  1. 真实 Windows 新 Agent 实现未开始；IPC 负向测试（T-AG-01～T-AG-15）只交付测试设计，真机执行属实施门禁（G2），在非生产 Windows 环境执行。
  2. IPC 三档限流模型层已交付、真实实现仍缺：模型层三档限流桶与测试（T-AG-IPC-RL-01～03）已于 Sprint 04 L6 交付并通过（`crates/qfcore-protocol/src/ratelimit.rs` 的 `IpcRateLimitStore`，ADR-013 冻结定数 60 秒窗口、120／60 秒冷却；`ipc` 字串在 `crates/` 内不再零命中）；TH-19 的 11 项模型测试针对 Q-1，不覆盖 IPC 定数。真实 Windows IPC 实现与负向测试（T-AG-01～T-AG-15）仍未执行，属实施门禁，不得把模型通过冒充真机已验证。
  3. QFCore 服务（新 Agent 启动方）的服务身份、专用 SID 与启动权限已按 ADR-019 B-02 建档（见 `docs/QFCORE-USER-SESSION-AGENT-v1.md` §3A 启动服务权限模型；运行账户、服务 SID、令牌权限与最小化方案已冻结，不得与 Broker、LEA／USH 身份重叠），但真实 `CreateProcessAsUser` 启动验证仍属实施门禁（须在非生产 Windows 环境执行 `WTSQueryUserToken`→`CreateProcessAsUser` 真机验证），未验证前不得把设计建档读成启动已验证。（QFCORE-ADR-021 同步：本项所涉 B-02 设计部分已关，残余 P1；建档不等于真机验证一句仍有效，真机验证仍属实施门禁。）
  4. Agent 退出时的逻辑按键释放与危险操作不重放，真实层未单独实测（TH-10 残余风险）；模型层已覆盖，真实桌面输入通道待实施门禁验证。
  5. USH 复用安全审计 QFC-USH-AUDIT-001 继续走到 2026-12-10 交付正式结论作证据收口（E-1～E-5、E-SB-02～E-SB-07），结论不改变 REJECT_REUSE 改判、不阻塞路线 B；但 12/10 前不得以审计未完成为名拖延路线 B 设计审查。
- **严重度：** 高（任一未实现防护被虚报为已实现，即等于 P0 安全缺口未交代）。
- **状态：** OPEN。
- **关联：** ADR-006 §六第 2／7 项；`docs/QFCORE-IPC-SECURITY-v1.md` 附录（T-AG-IPC-RL-01～03 已于 Sprint 04 L6 改为 MODEL-COVERED，模型层）；`docs/QFCORE-USER-SESSION-AGENT-v1.md` §9；TH-22／TH-23（NOT_IMPLEMENTED）。
- **关闭条件：** 上述 5 项逐项在实施门禁验收通过并留证据；任一项未通过即本项继续 OPEN，不得关闭。
- **Owner：** Muse／Windows 安全负责人。

### QFC-ADR006-ROUTEB-003 — 路线 B 两项潜在 P0 设计风险（ADR-019 §六，2026-11-22）

- **描述：** ADR-019 针对性安全审查识别的两项潜在设计级安全风险，**不是已证实的生产漏洞**（当前无生产实现、无真机证据证明已发生；也不得反向读成“已证明不存在”）：
  1. IPC 主体与 Agent 实例鉴别风险：已连接 IPC 句柄可转交，`GetNamedPipeClientProcessId` 不能证明实际逐消息写入主体；当前 token 失窃、管道句柄转交与旧实例退出检测仍可能使 Broker 错误信任请求（QFCORE-ADR-023 §六）。同用户、同登录会话内的其他进程可能具有与 Agent 相同的相关 SID，仅凭用户 SID／登录 ID／会话 ID 的 ACL 不足以鉴别唯一 Agent 进程；合法 Agent 存活时其已连接管道句柄被复制给同用户恶意进程后，Broker 仍可能看到原始合法 Agent 的 PID 与创建时间；实例退出后 `OpenProcess` 成功＋进程创建时间相符也不能证明进程仍存活。现有设计未证明该身份边界如何由 Windows 强制建立。（旧表述“token 可能存入同用户可读文件”已删除，不再作为本项主要风险：初次 token 交付问题已有设计解决方案——R-ST-3 受限继承句柄交付，见 QFCORE-ADR-023 §六。）
  2. 紧急操作错误接线风险：如果实施方把 `check_emergency_action() == Allowed` 当作业务授权通过，未经授权的请求可能借紧急通道绕过普通访问控制。限流决策仅决定是否执行限流拒绝，不提供业务授权；绕过 A／C 限流 ≠ 绕过操作主体身份验证、业务授权、范围限制及审计。模型本身没有该问题实际发生的证据，但设计须明确阻止这种调用方式。
- **严重度：** 潜在 P0（设计级；第 1 项设计已关（DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED）、残余风险仍须真机验证，第 2 项设计已关、残余 P1，见 ADR-021 分项登记）。
- **状态：** DESIGN_CLOSED（仅设计维度；两项设计均已关闭，真机验证仍在实施门禁单独验收，不得读成已验证）。
- **QFCORE-ADR-021 分项登记（L2 线）**：第 1 项 IPC 主体与 Agent 实例鉴别风险（B-01，P0-A）仍为潜在 P0／DESIGN_OPEN（裁决 §三 B-01-C、§六 P0-A，仓内自建整改映射别名 R-003／R-007）；第 2 项紧急操作错误接线风险（B-04，P0-B）设计已关（DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED）、残余 P1（裁决 §二 B-04 CLOSED，仓内自建整改映射别名 R-009；紧急通道授权前提 B-04-R1～R3 已冻结，见 IPC 安全文件 §5／§7）。条目整体仍 DESIGN_OPEN，不得写成已关闭；两项均不是已证实的生产漏洞（当前无生产实现、无真机证据证明已发生，也不得反向读成“已证明不存在”）。
- **QFCORE-ADR-023 同步（L3 线）**：第 1 项（B-01，P0-A）仍为潜在 P0／DESIGN_OPEN，风险描述已按裁决 §六更新（见上：已连接 IPC 句柄可转交、`GetNamedPipeClientProcessId` 不能证明实际逐消息写入主体、当前 token 失窃／管道句柄转交／旧实例退出检测仍可能使 Broker 错误信任请求）；第 2 项（B-04，P0-B）设计已关（DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED）、残余 P1；条目整体仍 DESIGN_OPEN。T-AG-18(c)／(d) 与 T-AG-21(b) 的测试设计已按裁决 §四／§五增强（见 IPC 安全文件附录），状态仍为 DESIGN，未执行、未做 Windows 真机测试。
- **QFCORE-ADR-025 同步（L4 线，登记号 QFCORE-ADR-025，思考 3m25s，2026-11-23）**：第 1 项（B-01，P0-A）仍为潜在 P0／DESIGN_OPEN——B-01 核心技术设计已闭合（R-AUTH-9、R-ST-7／R-AUTH-8、R-AUTH-6、T-AG-18／21 均通过，裁决 §二／§七），唯一剩余阻塞为 B-01 跨文件权限契约 OPEN（新服务特权授权路线与旧 Broker／ADR-004／TRUST-MODEL 有效权限声明未同步，本轮已做限制性同步，待第四轮复核确认）；一旦同步经第四轮复核通过，P0-A 才可改 DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED，在此之前不得改判。第 2 项（B-04，P0-B）设计已关（DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED）、残余 P1；条目整体仍 DESIGN_OPEN。真实 Windows IPC 实现与负向测试仍属实施门禁，不得把设计状态读成真机已验证。
- **QFCORE-ADR-027 同步（L3 线，登记号 QFCORE-ADR-027，思考 2m41s，2026-11-23）**：第 1 项（B-01，P0-A）仍为潜在 P0／DESIGN_OPEN——B-01 核心机制维持 CLOSED，唯一剩余阻塞为 T-ISO-1 拒绝范围与 R-AUTH-9 矛盾，本轮已按裁决 §三改写，待第五轮复核确认；T-ISO-1 修订经针对性复核关闭后，P0-A 方可改 DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED，ROUTEB-003 方可关闭设计维度，在此之前不得改判。第 2 项（B-04，P0-B）仍 DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED、残余 P1；条目整体仍 DESIGN_OPEN。
- **QFCORE-ADR-028 同步（L2 线，登记号 QFCORE-ADR-028，思考 1m42s，2026-11-23）**：第 1 项（B-01，P0-A）已改 DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED——T-ISO-1 与 R-AUTH-9 一致经第五轮复核确认（QFCORE-ADR-028，思考 1m42s，2026-11-23）；第 2 项（B-04，P0-B）仍 DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED、残余 P1；条目整体改 DESIGN_CLOSED（仅设计维度）。
- **状态词说明：** DESIGN_OPEN ≠ NOT_VERIFIED。DESIGN_OPEN＝设计规则未冻结（本项两项风险须先在 ADR-019 B-01／B-04 设计修订中闭合：冻结实例鉴别与紧急通道授权前提）；NOT_VERIFIED＝设计已冻结、规则已定，但真机验证尚未执行（属实施门禁）。本项关闭只解决设计层，关闭后真机验证仍须在实施门禁单独验收，不得混写。
- **关联：** ADR-019 §三 B-01／B-04、§六；ADR-006 §2.10；`docs/QFCORE-IPC-SECURITY-v1.md` R-AUTH-5／R-AUTH-6／附录 T-AG-01～T-AG-27；`docs/QFCORE-USER-SESSION-AGENT-v1.md` §2 R-ID-3／R-ID-5、§3 R-ST-3；TH-22／TH-23。
- **关闭条件：** B-04 部分已满足（紧急通道授权前提已冻结并通过针对性复核，设计已关）；B-01 部分已满足（T-ISO-1 拒绝范围与 R-AUTH-9 一致经 QFCORE-ADR-028 确认，P0-A 已改 DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED）；真机验证（同用户恶意进程冒用、旧 token 重用、未授权紧急操作等负向测试执行）另属实施门禁，不属于本项设计关闭条件。QFCORE-ADR-025 同步：B-01 核心机制已闭合，剩余关闭动作改为裁决 §四第 1～5 项限制性同步经第四轮针对性复核通过；复核通过后 P0-A 方可改 DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED。
- **Owner：** Muse／Windows 安全负责人。

### QFC-ADR006-REVIEW-MAP — 仓内自建整改映射（ADR-021／ADR-023／ADR-025 同步；原名 QFC-ADR006-ADR021-SYNC）

- **说明：** 下表所用 R-002、R-003、R-004、R-007、R-008、R-009 是**仓内自建的整改映射别名，不是 GPT 裁决原始编号**——按 QFCORE-ADR-023 §七核对，这六个编号并未出现在本次上传的 ADR-021 复读版裁决正文中，不得作为 GPT 裁决原始编号引用；原表名 QFC-ADR006-ADR021-SYNC 易误读为裁决侧标签，已按裁决 §七改称仓内自建的整改映射别名（原名保留于本行备查）。下表逐项把映射别名对应到本仓实际条目并登记状态，保留现有 B 项与正式风险 ID 的对应关系；映射本身待复核。降级只解决设计层残余风险等级，真实 Windows 实现与负向测试仍属实施门禁，不得把设计关闭读成真机已验证。

| 映射别名（仓内自建，非裁决原文编号） | 对应 B 项 | 本仓实际条目 | 裁决结论 | 状态 |
|---|---|---|---|---|
| R-002 | B-02 启动服务权限模型 | Agent 文件 §3A（运行账户 LocalSystem、独立服务 SID、SeTcb／SeIncreaseQuota／SeAssignPrimaryToken 前置条件、提权入口阻断、目标会话与完整性限制、可执行文件核验、失败重拉 fail-closed）与 ADR-006 §2.9.1；负向测试 T-AG-19 | CLOSED | 残余 P1（设计已关；首次注册组件身份与目标令牌受限核验等实施前置仍待实现门禁） |
| R-003 | B-01 实例鉴别（TH-22／23 相关） | 本文件 QFC-ADR006-ROUTEB-003 第 1 项；TH-22／TH-23 | CLOSED (DESIGN) | 潜在 P0（P0-A）DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED（QFCORE-ADR-028）；真实验证另验，不得降级为已验证 |
| R-004 | B-03 窗口能力授权映射 | ADR-006 §2.5 第 6／7 行冻结映射（B-03-R1 只读枚举须 `view.desktop`、B-03-R2 窗口切换须 `input.pointer`＋InputReady、B-03-R3 冻结映射不得自行解释）与 Agent 文件 §6、IPC 附录 T-AG-22／T-AG-23 | CLOSED | 残余 P1（设计已关；真实设备端未验证） |
| R-007 | B-01 实例鉴别（Agent R-ST-3／R-ST-7 相关） | 本文件 QFC-ADR006-ROUTEB-003 第 1 项；Agent 文件 §3 R-ST-3／R-ST-7（已按裁决 §七第 1 项修订） | CLOSED (DESIGN) | 潜在 P0（P0-A）DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED（QFCORE-ADR-028）；真实验证另验，不得降级为已验证 |
| R-008 | B-05 威胁、测试与风险交叉闭环 | TH-22／TH-23 四条攻击路径与 T-AG-01～27／T-AG-IPC-RL-01～03 交叉核对、T-AG-11 内外错误码区分、ROUTEB-003 登记（裁决 §五）；ADR-006 §2.5 引言与 §2.10 表格的 T-AG 引用范围已更新为 01～27 | CLOSED | 残余 P1（证据与登记层已关；B-01 设计已关（QFCORE-ADR-028），真实执行另验） |
| R-009 | B-04 紧急操作授权与限流豁免 | 本文件 QFC-ADR006-ROUTEB-003 第 2 项；IPC 安全文件 §5／§7（B-04-R1～R3）；`crates/qfcore-protocol/src/ratelimit.rs`（`IpcRateLimitStore`，模型层） | CLOSED | 残余 P1（设计已关，对应 §六 P0-B DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED；真实 Windows IPC 实现与负向测试仍属实施门禁） |

- **Owner：** Muse／Windows 安全负责人。

- **QFCORE-ADR-023 同步（L3 线，登记号 QFCORE-ADR-023，思考 2m47s）**：本表已按裁决 §七改称仓内自建的整改映射别名（见上）；B 项与正式风险 ID 的对应关系不变——R-003／R-007 仍对应 B-01（P0-A，DESIGN_OPEN），R-009 仍对应 B-04（P0-B，DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED）；ROUTEB-003 第 1 项风险描述已按裁决 §六更新；T-AG-18(c)／(d) 与 T-AG-21(b) 的测试设计已增强（见 IPC 安全文件附录），状态仍为 DESIGN，未执行、未做 Windows 真机测试。

- **QFCORE-ADR-025 同步（L4 线，登记号 QFCORE-ADR-025，思考 3m25s，2026-11-23）**：B 项与正式风险 ID 的对应关系不变——R-003／R-007 仍对应 B-01（P0-A，DESIGN_OPEN；B-01 核心机制已闭合，跨文件权限契约 OPEN，一旦同步经第四轮复核通过才可改 DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED），R-009 仍对应 B-04（P0-B，DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED）；R-002／R-004／R-008 维持 CLOSED；ROUTEB-003 条目整体仍 DESIGN_OPEN。

- **QFCORE-ADR-027 同步（L3 线，登记号 QFCORE-ADR-027，思考 2m41s，2026-11-23）**：B 项与正式风险 ID 的对应关系不变——R-003／R-007 仍对应 B-01（P0-A，DESIGN_OPEN；T-ISO-1 拒绝范围已按裁决 §三改写，待第五轮复核确认），R-009 仍对应 B-04（P0-B，DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED）；R-002／R-004／R-008 维持 CLOSED；ROUTEB-003 条目整体仍 DESIGN_OPEN。
- **QFCORE-ADR-028 同步（L2 线，登记号 QFCORE-ADR-028，思考 1m42s，2026-11-23）**：R-003／R-007 已改 CLOSED (DESIGN)（P0-A DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED）；R-002／R-004／R-008／R-009 维持 CLOSED；ROUTEB-003 条目整体改 DESIGN_CLOSED（仅设计维度）。

## 12. Sprint 05 文件传输风险（2026-11-23）

本节登记 Sprint 05（分支 feat/s05-file，HEAD bba283a）文件传输与异常恢复引入的三项新风险，依据 Sprint 05 执行报告（`hidden_files/sprint-05-execution-report-20261123.md`）与 `docs/FILE-TRANSFER-v1.md`。以下状态均为回环实测通过、Windows 真机未验证；不得把回环实测读成真机已验证。

### R-S05-01 — 路径逃逸（传输对端指定恶意路径越出授权目录）

- **描述：** 传输对端在清单 `file_name` 或路径参数中指定 `..`、绝对路径、符号链接、盘符／UNC 等逃逸路径，试图把文件写到授权目录之外。控制点见 FILE-TRANSFER-v1.md §9：服务端与设备端双重校验、裸文件名（无分隔符／`..`／盘符／UNC／NUL）、非法路径一律拒绝且无文件副作用、白名单默认拒绝、设备端落地前最终路径规范化（canonicalization）与符号链接解析。
- **严重度：** 高。
- **状态：** 回环实测通过、Windows 真机未验证。P0-3 路径测试 26 项集成＋11 项单元全部通过（`..` 逃逸、绝对路径、符号链接、盘符 UNC、空／超长／NUL 拒绝且无文件副作用；拒绝后既有文件不变）。P0-A 已 DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED（QFCORE-ADR-028，见 §8.5 05 关闭登记）。
- **关闭证据：** Sprint 05 执行报告 §四验收 3（`tests/s05_file_access.rs` 26 项集成＋11 项单元）；全量测试 544/544（基线 449＋新增 95），0 失败。Windows 真机路径负向测试尚未执行，不作关闭证据。
- **残余风险：** Windows 真机路径负向测试未执行；open-time 重检规则未裁决（ADR-027／ADR-028 未涉及，仍待设计审查）。
- **Owner：** Muse／Windows 安全负责人。

### R-S05-02 — 续传状态篡改（旧代次／跳号／重复确认伪造续传进度）

- **描述：** 断线续传时对端伪造已确认位图、旧代次块、跳号块或重复确认，试图跳过未传块或复活已失效传输。控制点见 FILE-TRANSFER-v1.md §8：已确认位图（confirmed bitmap）＋续传重新鉴别＋新代次（generation +1）；旧代次块／跳号块一律拒绝且状态不变，重复确认幂等接受、不改变位图；整文件 SHA-256 提交前验收（§3.3）。
- **严重度：** 中。
- **状态：** 回环实测通过。P0-4 15 项集成＋3 项单元全部通过，含真实回环 TCP 丢 socket 后续传（只续发未确认块，已确认块零重发）。P0-A 已 DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED（QFCORE-ADR-028，见 §8.5 05 关闭登记）。
- **关闭证据：** Sprint 05 执行报告 §四验收 2（`p04_resume_mid_transfer_no_retransmit_of_confirmed`、`p04_real_loopback_tcp_drop_mid_transfer_then_resume` 等 15 项集成＋3 项单元）；全量测试 544/544，0 失败。
- **残余风险：** 透明中继真实 A↔R↔B 文件传输 BLOCKED（未验证）；清单分页未实现（FILE-TRANSFER-v1.md §2.3 已知缺口，留后续 Sprint）。
- **Owner：** Muse／协议与会话负责人。

### R-S05-03 — 半写文件（中断／取消后最终路径残留未完成文件）

- **描述：** 传输中断、取消或失败后，最终路径残留半写文件，被误当作完整文件使用。控制点见 FILE-TRANSFER-v1.md §10：临时文件＋原子重命名（重命名前最终路径不得存在半写文件）、取消／失败清理临时文件、断线保留临时文件与位图、会话进 `Closed` 时删除临时文件与位图。
- **严重度：** 中。
- **状态：** 回环实测通过。P0-4 异常关闭／取消测试与 P0-3 `denied-write-leaves-existing-file-unchanged` 全部通过。P0-A 已 DESIGN_CLOSED／IMPLEMENTATION_NOT_VERIFIED（QFCORE-ADR-028，见 §8.5 05 关闭登记）。
- **关闭证据：** Sprint 05 执行报告 §四验收 2（`p04_abnormal_close_releases_input_and_closed_is_terminal` 等）与验收 3（`s05_p03_denied_write_leaves_existing_file_unchanged`）；全量测试 544/544，0 失败。
- **残余风险：** 最终文件权限 mode 值不定（按平台默认安全值，FILE-TRANSFER-v1.md §10）；Windows 真机未验。
- **Owner：** Muse／协议与会话负责人。

---
*本文件以 2026-11-21 草稿为底稿，按 QFCORE-ADR-012（2026-11-22）定稿修订，并按 QFCORE-ADR-013（2026-11-22 提前正式复核，完整核验版 v2 为准，§8）刷新 12 项 verdict、期限与两项新增跟踪；11/24 针对性再审与 11/26 G1 门禁后定稿。*

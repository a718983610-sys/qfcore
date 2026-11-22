# 威胁模型（可审计威胁登记）

- **状态：APPROVED (DESIGN)**（QFCORE-ADR-013 v2 §二（12），2026-11-22；设计已关闭，11/23 文字修订，G2 持续验收）
- **QFCORE-ADR-010 修订（2026-11-21，E 项）**：本文件按 ADR-010 §三新增 TH-19（Q-1 限流）、TH-20（协议版本存在性）、TH-21（KSP 算法兼容），并按 §二更新待决问题 Q-1/Q-2/Q-3 为已裁决。审查状态继续为 **OPEN**，未改 verdict。
- **QFCORE-ADR-010 修订（2026-11-21，H 项）**：本文件按 ADR-010 §六更新 TH-03／TH-05／TH-07／TH-11 为 MODEL-COVERED（模型层，G-02／G-06／G-04／G-03 已落地；真实网络未验证）。审查状态继续为 **OPEN**，未改 verdict。
- **QFCORE-ADR-012 修订（2026-11-22）**：本文件按 ADR-012 §八 Q-11-6 修订 TH-15（机器密钥 ACL／Broker 设计已补，见 ADR-004 §2；真实 ACL 配置与越权拒绝真机验证待 Sprint 02 G2），按 §三／§五／§七／§十一修订 TH-21（kid = SHA-256(0x04‖X‖Y) 与 COSE_Sign1 + ES256 字节级契约已冻结；L1 验收清单 TPM-01～TPM-10 已写入 ADR-004，QFC-KSP-TPM-001 仍 OPEN / NOT_TESTED，2026-12-10 复查）；TH-15 关闭证据栏括号措辞改为“（最终产品代码真机证明未做）”。审查状态继续为 **OPEN**，未改 verdict；实现状态与残余风险均不动，不得冒充通过。
- **QFCORE-ADR-011 修订（2026-11-21）**：本文件按 ADR-011 修订 TH-15／TH-21：设备长期身份算法已决为 ECDSA P-256 + SHA-256，L2（软件 KSP＋P-256 非导出密钥）为 v1 基础方案，L1（TPM）待独立真机验证（QFC-KSP-TPM-001，OPEN / NOT_TESTED），L3 不纳入 v1；软件 KSP 非导出不等于硬件级不可提取；自写探针导出结果全部废止（QFC-KSP-TOOL-001）。审查状态继续为 **OPEN**，未改 verdict。
- **QFCORE-ADR-013 修订（2026-11-22，完整核验版 v2 为准）**：本文件裁决 **APPROVED (DESIGN)**（v2 §二（12）：TH-01～TH-21 风险登记完整，未将真实控制措施虚报通过；TH-15／TH-21 已同步软件 KSP 和 TPM 边界）。本次修订按 v2 §四订正模型覆盖状态：TH-19 限流 11 项模型测试已通过、真实控制平面仍 NOT_IMPLEMENTED；TH-20 G-09 版本存在性测试已完成、真实 Protobuf 握手解析仍未实现；TH-09 G-07 已有断线期间撤权的模型测试、真实撤权传播 P99 仍未测；TH-15／TH-21 澄清证据范围（四次软件 KSP 探针已完成，最终产品代码真机证明未完成）。
- **QFCORE-ADR-017 修订（2026-11-22，专项裁决：USH 自助绑定密钥与 QFCore 设备身份密钥边界）**：本文件按 ADR-017 §五补充 TH-14／TH-15／TH-16 关联的用户级绑定密钥风险场景（旁路身份、重复信任根、越权续期；未证实、未利用，不虚报为已利用漏洞），见登记表后“ADR-017 补充场景”一节；风险登记 QFC-USH-SELFBIND-001 见 `docs/RISK-REGISTER.md` §9。审查状态继续为 **APPROVED (DESIGN)**，未改 verdict；实现状态与残余风险均不动，不得冒充通过。
- 每项包含 ID／威胁／资产／信任边界／控制措施／测试编号／实现状态／残余风险／Owner／关闭证据 10 个字段。**状态统一从 DRAFT / NOT_VERIFIED 起步；未实现的防护统一写 NOT_IMPLEMENTED，不得填 PASS。**
- 审查状态：**APPROVED (DESIGN)**（QFCORE-ADR-013 v2 §二（12），2026-11-22；G2 持续验收）。

## 资产

设备私钥、设备绑定/所有权、会话授权、屏幕画面、输入事件、剪贴板、文件、日志、用户隐私。

## 信任边界

控制端 ↔ 控制平面；控制平面 ↔ 测试 Agent；Agent ↔ OS 会话；设备 ↔ 中继；业务账户 ↔ 设备授权。均属于独立的鉴别／授权边界。

## 严格边界

未完成可验证的设备身份校验和最小权限审批之前，不允许实现真正远程控制入口。任何 mock 的 `AuthorizationApproved` 事件仅供内存状态机测试，不是验证通过的授权凭证。

上线前至少参照 OWASP ASVS 的身份/会话/访问控制要求，实施独立威胁建模与渗透测试。禁止以文档检查代替真正测试。

## 威胁登记 TH-01～TH-21

残余风险评级：高＝无控制或控制未验证且影响大；中＝模型层有控制、真实层未验证；低＝模型层已测且无已知差异。“关闭证据”栏为“无”时，该项不得视为已关闭。

| ID | 威胁（攻击路径） | 资产 | 信任边界 | 控制措施 | 测试编号 | 实现状态 | 残余风险 | Owner | 关闭证据 |
|---|---|---|---|---|---|---|---|---|---|
| TH-01 | 中间人／假中继：攻击者搭建假协调服务或假中继，窃听／篡改／伪造会话 | 会话授权、屏幕画面、输入事件、设备身份 | 控制端 ↔ 控制平面；设备 ↔ 中继 | 端点身份鉴别＋成熟传输加密＋密钥协商；不只依赖 TLS 网站身份；QUIC 为第一传输实现 | NOT_IMPLEMENTED（真实网络；Sprint 02／03） | NOT_IMPLEMENTED | 高 | GPT（裁定传输与鉴别方案）、Muse（实现）、站长（最终批准） | 无 |
| TH-02 | 控制输入重放：攻击者截获合法输入帧，同一代次内原样重发 | 输入事件（鼠标点击、文本提交等非幂等操作） | 控制通道（控制端 ↔ Agent） | nonce 唯一＋代次内保留 ≥300 秒（恰好 300 秒仍不得复用，超过窗口才可清理）；重复 nonce 拒绝并计数；累计 3 次关闭会话 | `duplicate_nonce_is_rejected`（lib）、`nonce_duplicate_within_window_is_rejected` 等 5 项契约测试 | MODEL-COVERED（模型层）；持久去重 NOT_IMPLEMENTED | 中（模型低；无持久去重、无签名） | Muse（模型＋Sprint 02 持久化） | 无（模型测试通过，真实持久去重未实现） |
| TH-03 | 序号操纵：重发旧序号帧，或跳号注入伪造帧，扰乱控制通道顺序 | 输入事件、会话一致性 | 控制通道 | 控制通道 `frame_seq`／`input_seq` 各自严格连续（frame_seq 首帧 0，input_seq 首条 1，`incoming == last + 1`）；旧序号与跳号均拒绝 `SEQUENCE_VIOLATION` | 契约层：`seq_old_sequence_number_is_rejected`、`seq_gap_is_rejected`；Session 层：`old_sequence_is_rejected`（旧序号）、`input_sequence_gap_is_rejected`（跳号，G-02，MODEL-COVERED，模型层） | MODEL-COVERED（模型层）；真实网络未验证 | 中（模型低；真实网络未验证） | Muse（修模型）、GPT（裁定 seq 起点与严格连续语义） | 无（模型测试通过，真实网络未实现） |
| TH-04 | 旧代次重放：断线恢复后，用旧代次的凭据／nonce／序号重发输入 | 输入事件、会话授权 | 会话代次边界（旧代次 ↔ 新代次） | 代次递增（+1，初始 1）；旧代次凭据／nonce／未确认输入全部失效；新代次 `frame_seq` 从 0、`input_seq` 从 1 重计 | `old_generation_credentials_rejected_after_recovery`、`recovery_old_generation_credential_is_invalid`、`recovery_new_generation_sequence_restarts_at_zero` | MODEL-COVERED（模型层）；真实重新鉴别 NOT_IMPLEMENTED | 中（模型低；真实重新鉴别未实现） | Muse | 无（真实重新鉴别未实现） |
| TH-05 | 过期／复用凭据：持已过期 120 秒建连凭据或 60 秒注册挑战建连；复用单次凭据 | 会话授权、设备注册／绑定 | 控制平面 ↔ Agent；业务账号 ↔ 设备授权 | 凭据最长 120／60 秒、单次使用；过期或复用拒绝；须重新三方验证；截止判断“当前时间 >= 截止时间” | 时间规则：`connect_credential_expires_after_120_seconds`、`registration_challenge_expires_after_60_seconds`；单次使用：G-06 模型测试（`consumed_credential_cannot_be_reused_after_restart` 等，MODEL-COVERED，模型层）；真实协调服务侧验签未验证 | MODEL-COVERED（模型层）；真实网络未验证 | 中（模型低；真实验签未验证） | Muse（模型单次使用测试 G-06）、GPT（签名方案裁定） | 无（模型测试通过，真实验签未实现） |
| TH-06 | 越权操作：凭据无 `file.write`／`automation.execute` 却发起该操作；被共享人越权解绑／轮换密钥 | 文件、自动化执行能力、设备所有权 | 控制平面 ↔ Agent（服务端与设备端双重校验）；业务账号 ↔ 设备授权 | 能力逐项单独授权；每次操作前统一 `authorize_action` 校验（状态＋能力＋租约＋帧有效性）；服务端与设备端双重校验；`automation.execute` 在 v1 中一律禁止 | `view_only_authorization_denies_input_and_file_write`、`file_write_requires_file_write_capability`、`automation_execute_is_denied_even_with_full_authorization`、`input_without_attached_authorization_is_policy_denied`（G-01，模型层） | MODEL-COVERED（模型层，M-04／G-01 已落地；真实设备端未验证） | 高（模型低；真实设备端校验未验证） | GPT（裁定能力校验设计）、Muse（实现＋测试）、站长（权限矩阵最终批准） | 无（模型测试通过，真实设备端未验证） |
| TH-07 | 未就绪输入：非 InputReady 状态下注入输入帧，利用状态机混乱提前执行输入 | 输入事件、会话状态机完整性 | Agent 内部状态边界 | 只有 InputReady 可执行输入；其余状态返回 `INPUT_NOT_READY`，不缓存、不代执行 | `input_after_transport_lost_is_rejected`（TransportLost）、`revocation_is_terminal_and_not_recoverable`（Closed 内含）；G-04 `input_in_transport_ready_and_first_frame_is_rejected`（TransportReady／FirstFrame，MODEL-COVERED，模型层） | MODEL-COVERED（模型层）；真实网络未验证 | 低～中（模型低；真实网络未验证） | Muse | 无（模型测试通过，真实网络未实现） |
| TH-08 | 租约绕过：租约到期后继续控制；或断网期间“断线延长”租约 | 会话授权、输入事件 | 会话授权边界（本地单调时钟） | 租约最长 30 秒、10 秒续签（被控端 Agent 发起）；到期强制停止并进 Closed（无论联网与否）；断网不停表；续期失败不降级为无租约控制 | `lease_expired_input_is_rejected`、`lease_expired_transition_is_rejected_and_closes`、`lease_expires_at_exactly_30_seconds`、`lease_clock_is_monotonic_disconnect_does_not_pause_it` | MODEL-COVERED（模型层）；真实定时器 NOT_IMPLEMENTED | 中（模型低；真实定时器未实现；“不能断线延长”无正向攻击测试） | Muse | 无（真实定时器未实现） |
| TH-09 | 撤销绕过：撤权后继续续期／新建／操作；或利用撤权通知丢失继续控制 | 会话授权、设备控制权 | 控制平面 ↔ Agent | 撤权即禁续期与新签发；已建会话进 Closed；在线撤权 P99 ≤10 秒；通知丢失时剩余租约 30 秒内自动停止 | `revocation_is_terminal_and_not_recoverable`、`revoke_is_terminal`；G-07 `revocation_during_transport_lost_blocks_recovery`（断线期间撤权的模型测试：组合分支 A／B 已覆盖，分支 D／E 由 F-03 测试 `recovery_failure_destinations` 覆盖，分支 C 无模型操作仍为设计文字）；**真实撤权传播 P99、服务端拒签 NOT_IMPLEMENTED（Sprint 02，仍未测）** | PARTIAL | 中 | Muse、GPT（P99 指标与阈值裁定） | 无（真实传播未实现） |
| TH-10 | 断线旧输入复活：传输中断后旧通道输入继续执行；未确认危险操作断线后自动重放；按键卡住 | 输入事件、逻辑按键状态、文件操作 | 传输域 ↔ 会话域 | 进入 TransportLost 立即停输入、释放逻辑按键、丢弃未确认输入（只计数）；恢复须新握手＋新代次＋重新鉴别；危险操作不自动重放 | `input_after_transport_lost_is_rejected`、`transport_loss_releases_logical_keys_and_drops_unconfirmed`、`dangerous_unconfirmed_operation_must_not_auto_replay` | MODEL-COVERED（模型层）；真实断线检测 NOT_IMPLEMENTED | 低（模型）；中（真实断线检测未实现） | Muse | 无（真实断线检测未实现） |
| TH-11 | 已终结会话复活：Closed 会话重发控制帧，或以“重连旧会话”名义复活 | 会话授权、输入事件 | 会话终态边界 | Closed 为终态；任何帧一律拒绝 `SESSION_EXPIRED`；须重新授权、从 Created 新建会话 | 拒绝本身：`revocation_is_terminal_and_not_recoverable`、`closing_twice_is_idempotent`；错误码映射：G-03 `closed_input_returns_session_expired` 等（MODEL-COVERED，模型层；完整七项枚举与检查顺序见 PROTOCOL-v1 §8） | MODEL-COVERED（模型层）；真实网络未验证 | 中（模型低；真实网络未验证） | Muse（修映射）、GPT（裁定错误码映射表） | 无（模型测试通过，真实网络未实现） |
| TH-12 | 超大帧内存耗尽：发送声明长度 >1 MiB 的控制帧，诱使接收方先分配超大内存 | 被控端可用性（内存／DoS） | 传输域 ↔ 解析器 | 先读长度前缀、校验长度、再分配载荷缓冲；非法长度拒绝；控制帧载荷另有 64 KiB 子上限；超长 `FRAME_TOO_LARGE` 立即拒绝并关闭会话；非法结构 `MALFORMED_FRAME` 拒绝并关闭会话 | 契约纯函数：`frame_length_over_one_mib_is_rejected_with_frame_too_large`、`frame_length_zero_declared_is_rejected`、`control_payload_over_64kib_is_rejected`；**真实解析器 NOT_IMPLEMENTED（Sprint 02／03）** | PARTIAL | 中 | Muse、GPT（裁定错误码口径——已按 ADR-009 §三冻结） | 无（真实解析器未实现） |
| TH-13 | 版本降级／不兼容对端：高版本／低版本对端诱使协商到不安全版本，或缺失版本字段蒙混过关 | 协议完整性、会话安全 | 握手版本协商边界 | 主版本不一致直接拒绝 `INCOMPATIBLE_VERSION`，不降级；次版本向下协商并明示；版本字段缺失／非法拒绝 | `version_major_mismatch_is_rejected_with_incompatible_version`、`version_major_mismatch_rejected_for_any_other_major`、`version_peer_newer_minor_negotiates_down_to_local_minor` | MODEL-COVERED（模型层）；真实握手 NOT_IMPLEMENTED | 中（模型低；真实握手未实现） | Muse | 无（真实握手未实现） |
| TH-14 | 高权限本地代理滥用：普通远控权限映射到 SYSTEM 脚本执行（LEA／USH） | 操作系统域、整机控制权 | Agent ↔ OS 会话（远控域与高权限域分域） | 远控与 SYSTEM 自动化永久分域；第一版远控不继承 LEA 高权限；`automation.execute` 在 v1 中一律禁止；USH 能力逐项审查后复用 | NOT_IMPLEMENTED（ADR-006 未过审查；Sprint 06） | NOT_IMPLEMENTED | 高 | GPT（ADR-006 裁定）、站长（最终批准）、安全负责人（独立审查） | 无 |
| TH-15 | 失窃设备／密钥导出：拿到已注册设备，导出私钥冒充设备身份 | 设备私钥、设备身份 | 设备域 ↔ 受保护存储 | 私钥存受保护存储，L2（软件 KSP＋P-256 非导出密钥）为 v1 基础方案，L1（TPM）待真机验证后启用，L3 不纳入 v1；软件 KSP 非导出仅表示正常 API 按策略拒绝导出，不等于硬件级不可提取、不防御已取得管理员／SYSTEM 控制权的攻击者；DPAPI 加密文件不等于硬件不可导出；丢失即可服务端撤销；本地策略拒绝优先；机器密钥 ACL／Broker 设计已补（见 ADR-004 §2，Q-11-6 设计关闭条件 G1 部分；IPC 侧落点见 ADR-006 §2.7.1） | ACL／Broker 设计已写入 ADR-004 §2，真实 ACL 配置与越权拒绝真机验证待 Sprint 02 G2；四次软件 KSP 探针已完成（建密钥／签名／验签、Export Policy=0、.NET 公钥导出成功／私钥导出被拒），最终产品代码真机证明未完成 | NOT_IMPLEMENTED | 高 | GPT（裁决密钥保护策略）、站长（批准）、安全负责人 | 无（最终产品代码真机证明未做） |
| TH-16 | 恶意插件／自动化与 AI 操作越权：插件或 AI 会话超范围操作、敏感动作无人确认 | 屏幕、文件、自动化执行、用户隐私 | AI／插件 ↔ QFCore 底座 | 默认无权限，显式授予、可停止、可审计、敏感动作确认；AI 操作绑定真实设备／账号／会话与独立能力范围；高风险操作须确认 | NOT_IMPLEMENTED（QFCORE-AI-001 只在 Sprint 02 出接口兼容性草案；运行时入口不开发；Sprint 09+ 才建 AI Bridge／Operator） | NOT_IMPLEMENTED | 高（但在 Sprint 01 范围外，属已知延期项） | GPT（AI 阶段裁决）、站长 | 无 |
| TH-17 | 服务端数据泄露冒用：拿到协调服务数据库快照，冒用设备身份 | 设备身份、会话授权 | 协调服务域 | 服务端只存设备公钥与指纹，不存设备私钥；签发密钥与设备密钥分离存储；泄露后可单点撤销 | NOT_IMPLEMENTED（无服务端实现；Sprint 02） | NOT_IMPLEMENTED | 中 | Muse（Sprint 02 实现）、安全负责人 | 无 |
| TH-18 | 供应链／依赖投毒：恶意依赖或泄露的机密进入构建产物 | 构建产物、发布完整性 | 构建／发布边界 | 依赖清单、签名、机密扫描（CI Gitleaks）、构建产物可核对；CI 固定 Runner 与 Rust 1.100.0 基线 | CI 侧（非本线实测范围）：`.github/workflows/ci.yml` 含 Gitleaks；本次只读审查未执行 CI，本线不作结论 | NOT_VERIFIED | 中（待 CI 实际验收，ADR-008 §四） | Muse（CI 落实）、站长 | 无（CI 未实际验收） |
| TH-19 | 注册／登录暴力猜测与限流绕过：攻击者批量猜测账号密码或注册挑战，伪造来源头绕过限流，或利用限流锁死正常账号 | 账号凭据、设备注册、协调服务可用性 | 控制平面 ↔ 业务账号／设备 | Q-1 四桶限流（设备注册挑战同设备＋来源 10 分钟 5 次／冷 15 分钟；设备注册同 IP 10 分钟 20 次／冷 10 分钟；登录同账号＋来源 15 分钟 5 次／冷 15 分钟；登录同 IP 10 分钟 30 次／冷 10 分钟；告警目标身份 10 分钟 3 次／来源 IP 10 分钟 10 次）；不永久封禁、防账号锁死、统一 Retry-After、不暴露存在性、IP 只是辅助、反向代理只信任受控入口、多节点共享限流状态、限流不取代签名验证 | 限流 11 项模型测试已通过（四桶定数见 `docs/DEVICE-REGISTRATION-AUTH-v1.md`“限流”一节；边界和防账号锁死模型测试 11 月 26 日前提交）；真实控制平面仍 NOT_IMPLEMENTED（真实服务限流压测进入 G2） | PARTIAL（限流 11 项模型测试已通过；真实控制平面 NOT_IMPLEMENTED） | 高 | Muse（身份安全负责人） | 无（定数已冻结，模型测试通过，真实控制平面未实现） |
| TH-20 | 协议版本存在性混淆：缺失版本字段的消息蒙混过关，或显式实验版本 0 被错误拒绝 | 协议完整性、会话安全 | 握手版本协商边界 | 实验主版本 0 合法、缺失字段非法；版本字段用 proto3 `optional` 标量（`has_protocol_major`／`has_protocol_minor` 存在性判断）；缺失字段返回 `INCOMPATIBLE_VERSION`；Wire Protocol 不得提前宣布正式 1.0 | G-09 版本存在性测试已完成：显式 0 合法、缺失字段拒绝的正反测试已通过（模型线执行，期限 11/23 已达成）；真实 Protobuf 握手解析仍未实现 | PARTIAL（G-09 模型测试已完成；真实 Protobuf 握手解析 NOT_IMPLEMENTED） | 中 | Muse（协议负责人） | 无（G-09 模型测试已完成，真实解析未实现） |
| TH-21 | Windows 设备密钥算法不兼容（残留风险）：未验证的目标 KSP／Windows 版本上 ECDSA P-256 不可用，或 TPM（L1）未验证、公钥／kid 提取路径未验证，导致设备身份无法以非导出方式创建或签名 | 设备私钥、设备身份 | 设备域 ↔ 受保护存储 | 设备长期身份算法已决为 ECDSA P-256 + SHA-256（QFCORE-ADR-011）；软件 KSP（L2）路线已由四次真机实测证明（建密钥／签名／验签、Export Policy=0、.NET 公钥导出成功／私钥导出被拒）；L1（TPM）待独立真机验证（QFC-KSP-TPM-001，2026-12-10 复查）；公钥／kid 提取路径与最终产品代码验证待 Sprint 02 G2；禁止为保算法降级为可导出软件私钥；kid = SHA-256(0x04‖X‖Y) 与 COSE_Sign1 + ES256 字节级契约已冻结（QFCORE-ADR-012，2026-11-22）；L1 验收清单 TPM-01～TPM-10 已写入 ADR-004（QFC-KSP-TPM-001 仍 OPEN / NOT_TESTED，2026-12-10 复查） | 四次软件 KSP 探针已完成（ADR-004 §2.8 实测登记；软件 KSP 选型已证明）；最终产品代码真机证明未完成，验证待 Sprint 02 G2 | NOT_IMPLEMENTED | 高 | Muse（Windows 密码学负责人） | 无（四次探针已完成；最终产品代码真机证明未做） |

### ADR-017 补充场景（2026-11-22；关联 TH-14／TH-15／TH-16，不新增威胁编号）

QFCORE-ADR-017 选择（c）证据不足：现役 USH 自助绑定密钥 `"QFR-LEA-DeviceKey"` 是否构成 QFCore 第二把设备身份根密钥尚未证明，身份归类 OPEN；QFCore v1 不复用该密钥，不引入自助绑定 C1 能力。以下为**风险场景（未证实、未利用）**，不是已利用漏洞，不得虚报为已发生攻击：

- **旁路身份（关联 TH-14／TH-15）**：若服务端将自助绑定公钥登记为可证明 QFCore 设备身份、建立远控会话或获得设备级权限的长期信任根，该密钥将成为绕过 Broker 的第二条远控身份通道；USH 与 Broker 各持一把都能代表同一设备身份的主密钥，ADR-004 的单一设备身份根设计即被破坏。当前证据（头文件级）未证明服务端赋予了这种权力，场景仍为待证实。
- **重复信任根（关联 TH-15）**：同一台物理设备上并存两把长期密钥——QFCore 机器级身份根与 USH 用户级绑定凭据——若两者信任域未隔离、服务端验签存在跨用途接受，任一密钥失控都可能冒充设备身份；用户级 CNG 密钥库与机器级 Software KSP 的存储边界、导出策略、换用户／重装后的行为均未核实（E-SB-01／E-SB-04）。
- **越权续期（关联 TH-14／TH-16）**：自助绑定不走 UI 会话门、可在锁屏时执行 complete／renew；若续期请求能延长或重建超出绑定操作本身的授权（如远控会话授权、租约），锁屏与会话门的防护即被绕过。H03 token 获取范围、锁屏时操作授权、请求重放防护均未核实（E-SB-05）。
- **处置**：上述场景在 E-SB-01～E-SB-07 证据补齐并二次判定前一律按未证实登记；QFCore v1 不复用、不引入；风险登记见 `docs/RISK-REGISTER.md` QFC-USH-SELFBIND-001（OPEN／REUSE_BLOCKED）。

## 待决问题（ADR-009 §七：各定责任人与后续截止点；QFCORE-ADR-010 §三已裁决，更新如下）

以下三项已由 QFCORE-ADR-010 §三正式裁决，定数写入相关文档（见下表）；在批准前不得默认开放对应高风险能力的禁令随裁决解除，改为按裁决定数执行。

| # | 待决问题 | 裁决（QFCORE-ADR-010 §三） | 责任人 | 后续截止点 |
|---|---|---|---|---|
| Q-1 | 注册与登录失败限流阈值（连续失败多少次后临时限流、限流时长、误伤恢复路径） | 已裁决：四桶定数＋安全规则写入 `docs/DEVICE-REGISTRATION-AUTH-v1.md`“限流”一节与本文件 TH-19；边界和防账号锁死模型测试 11 月 26 日前提交，真实服务限流压测进入 G2 | Muse／身份安全负责人 | 2026-11-23 写入文档（已完成）；2026-11-26 模型测试 |
| Q-2 | 共享用户的细粒度授权例外（被共享人是否可获得剪贴板写、文件写等能力的例外情形） | 已裁决：v1 不允许突破最小权限矩阵的特殊例外；默认只看，输入／剪贴板读／文件读须所有者逐项显式授予，写能力与自动化、解绑、轮换、SYSTEM／UAC 一律禁止；持续共享最长 7 天。写入 `docs/TRUST-MODEL.md`“共享权限（Q-2）”与 `docs/SESSION-AUTHORIZATION-v1.md` | Muse／安全架构负责人 | 2026-11-23 写入文档（已完成） |
| Q-3 | 管理员紧急撤销是否必须双人复核（紧急撤销的操作流程与复核要求） | 已裁决：普通高风险变更双人复核；紧急撤销单人先止损、5 分钟内告警、24 小时内独立复核、超时 `REVIEW_OVERDUE` 不自动恢复。写入 `docs/TRUST-MODEL.md`“紧急撤销制度（Q-3）”与 `docs/SESSION-AUTHORIZATION-v1.md` | 站长＋安全负责人 | 2026-11-23 写入文档（已完成）；2026-11-26 核查流程设计 |

**ADR-012 跟踪说明（2026-11-22，不改上表 Q-1～Q-3 已裁决内容）**：QFC-KSP-TPM-001（OPEN / NOT_TESTED，TPM-01～TPM-10 验收清单已写入 ADR-004，2026-12-10 首次复查）、QFC-KSP-TOOL-001（OPEN，原生 NCryptExportKey 探针缺陷）与 Q-11-6 的 G2 验证项（真实 ACL 配置、越权拒绝真机验证、公钥／kid 提取路径与最终产品代码验证）待 Sprint 02 G2；跟踪登记见 `docs/RISK-REGISTER.md` §5。

## 核对记录（本次写入前对照附录逐条核对）

- 核对来源：`~/workspace/goals/qfremote-meshcentral/hidden_files/review-test-matrix-20261121.md` 附录“威胁登记扩展草案（TH-01～TH-18）”。
- 核对结果：**18 项全部找到，无遗漏、无重号、无编号错位**。TH-01～TH-18 的编号、攻击路径、影响资产、信任边界、控制措施、测试编号、残余风险、责任人均与附录一致；以下为按 ADR-009 冻结值做的必要更新（不属遗漏）：
  - TH-02：nonce 保留补“恰好 300 秒仍不得复用，超过窗口才可清理”（ADR-009 F-06）。
  - TH-03：序号规则改为 `frame_seq` 首帧 0／`input_seq` 首条 1 各自严格连续（ADR-009 §三）。
  - TH-06：控制措施补统一 `authorize_action` 校验与 F-05 禁止 `automation.execute`。
  - TH-08：续签发起方明确为被控端 Agent 每 10 秒；租约到期一律 Closed（F-01）。
  - TH-11：错误码映射补完整七项枚举与检查顺序的指向（PROTOCOL-v1 §8，ADR-009 取回补正完整版）。
  - TH-12：错误码分工按 ADR-009 §三冻结（`FRAME_TOO_LARGE`／`MALFORMED_FRAME` 立即关闭会话，`POLICY_DENIED` 不再作通用帧解析错误码）。
  - TH-15：密钥保护策略按 ADR-004 重写后的 CNG/TPM 首选＋L1/L2/L3 分级表述，DPAPI 不等于硬件不可导出。
- 本登记中“默认拒绝”“使用 TLS”“禁止越权”均有可验证的落点或明确标为 NOT_IMPLEMENTED；无法验证的项没有写成已缓解。

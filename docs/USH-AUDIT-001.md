# USH 复用安全审计 QFC-USH-AUDIT-001

| 项目 | 内容 |
|---|---|
| 审计编号 | **QFC-USH-AUDIT-001** |
| 状态 | **进行中 — 审计已启动，第一批静态审查证据收集中**（不是复用结论；结论待 12/10） |
| QFCORE-ADR-013 | 2026-11-22 提前正式复核裁决（完整核验版 v2 为准）§三.9、Canvas §六：批准立即立项 USH 复用安全审计，不再等 11 月 24 日 |
| 负责人 | Muse／Windows 安全负责人 |
| 启动 | 2026-11-22 |
| 11/26 检查 | 交付调用入口清单、E-1～E-5 审计计划及第一批静态审查证据 |
| 最终结论截止 | 2026-12-10 |
| 结论格式 | REUSE_APPROVED／REUSE_WITH_REWORK／REJECT_REUSE |
| 源码状态（2026-11-22） | **SOURCE_ACCESS_BLOCKED 不成立**：现役 USH 源码已在工作区只读取得（两份副本，见 §八）；但生产包来源未核对、真机验证零项执行，源码级清单仍不完整，11/26 不得声称完整 |
| 关联文档 | `docs/adr/006-lea-ush-mapping.md`（§2.5 权限矩阵、§2.6 评估框架、§2.7 IPC 双重鉴权、§2.7.1 Broker 边界）、`docs/adr/004-key-lifecycle.md`（§2 Broker／ACL 设计）、`docs/THREAT-MODEL.md`（TH-14／TH-15／TH-16）、`docs/TRUST-MODEL.md`（信任边界） |

> **禁令**：不修改现役 USH／LEA 生产服务，不直接继承高权限调用能力。本审计只做只读审查，不改生产代码、不动生产配置、不调用生产服务。

> **复用铁律**：复用评估必须逐项满足 ADR-006 §2.6 的 E-1～E-5。**任何关键项失败或证据不足，均不得复用该能力**，改由 QFCore 自研等效能力。复用不等于“照搬”，须按 QFCore 的 IPC 校验与审计要求改造。

## 一、审计范围与方法

- **审计对象**：现役 USH（用户会话助手）在用户会话内与桌面交互的能力，是否可被 QFCore 复用；LEA（本地高权限执行）不在复用范围内，只作为“不得越权”的对照边界。
- **审计方法**：只读静态审查——审查现有设计文档与可获得的实现材料，不运行、不修改、不调用现役 USH／LEA 生产服务。
- **证据等级**：文档级证据（设计文档已写清）≠ 实现级证据（源码与真机行为已验证）。本文件逐项标明证据等级，不得把文档证据写成实现证据。
- **只读方法（2026-11-22）**：QFRemote 源码只用纯文件查看（只读，不运行、不编译、不复制其代码、不改其文件、不调用生产服务）；本次执行中一次命令输出触发执行风险提示后，不再用命令触碰 QFRemote 内容，改以文件查看完成剩余核对（方法注见 §八.7）。
- **诚实声明（11/23，11/22 已更新）**：QFCore 代码库（`crates/`、`apps/`）内**没有** USH／LEA 实现源码——库内检索到的 `USH`／`LEA` 命中全部是 `LEASE`（租约）的子串误报，无任何 USH／LEA 调用代码。但 2026-11-22 已在 QFRemote 工作区内只读取得现役 USH 实现源码（两份副本，见 §八）：`~/workspace/qfremote/app-src/ush/`（随行应用树）与 `~/workspace/qfremote/work-recovery241/windows/ush/`（lea-local-agent 分支工作区，新版）。因此本文件 §三的调用入口清单仍是**初稿**（部分源码锚定：U-01 已锚定源码，U-02／U-03 已纠正为 QFCore 规划接口），不是完整源码级清单；真机验证零项执行、生产包来源未核对，在补齐前不得声称清单完整。

## 二、E-1～E-5 逐项审计计划

### E-1 — 用户会话边界

- **通过标准**：该能力确实只在当前登录用户会话内生效，不跨会话、不提权（ADR-006 §2.6）。
- **审计方法**：代码审查＋真机测试：跨会话调用必须被拒绝并记入审计。
- **须取得的证据**：USH 实现中会话归属的判定逻辑（按 Windows 会话 ID／用户令牌判定，不凭调用方自报）；跨会话调用被拒的真机测试记录；会话切换／注销后旧会话能力失效的测试记录。
- **当前状态（2026-11-22，源码已审、真机未验）**：源码级机制已核对（`ush_session_interactive`，`ush_uia.c`：① `WTSQuerySessionInformationW(WTSConnectState)==WTSActive`，② `OpenInputDesktop`＋桌面名须为 `Default`，取不到名 fail-closed；调用点 `ush.c handle_request`：`ui.ping` 例外，其余 UI 命令先过会话门）；跨会话拒绝与锁屏拒绝的真机测试（`test/WINDOWS-TESTS.md` §8）零项执行。**结论（源码级）：NOT_EVIDENCED**——机制已核对不等于通过，缺真机证据，不得判 PASS。
- **失败即否决**：任一跨会话调用可成功执行，或会话边界判定依赖调用方自报，即 E-1 失败，不得复用。

### E-2 — 调用方身份校验

- **通过标准**：调用入口有调用方身份校验，非本机任意进程可调（ADR-006 §2.6）。
- **审计方法**：见 ADR-006 §2.7 IPC 双重鉴权设计；匿名／任意本地进程调用必须被拒绝。
- **须取得的证据**：调用入口的身份校验实现（操作系统令牌／安全描述符校验，不凭进程名、文件路径或可伪造 PID）；匿名本地进程调用被拒的负面测试记录；IPC 限流生效记录（见 §五）。
- **当前状态（2026-11-22，源码已审、真机未验）**：源码级机制已核对（管道 SDDL `D:(A;;GA;;;SY)(A;;GA;;;BA)`＋`PIPE_REJECT_REMOTE_CLIENTS`，`ush.c pipe_loop`；调用方镜像全路径比对 `ush_caller_kind`：仅安装目录 `QFRLEA.exe`（全部命令）与 `QFUserHelper.exe`（仅 `ui.ping`）；每启动 32 字节随机 token，`ush_token_init`＋`ush_token_matches` 定长比对，LEA 侧 `QFRLEA.c ush_token_read` 读不到即 fail-closed）；匿名／任意本地进程调用被拒的负面测试（`test/WINDOWS-TESTS.md` §9）零项执行。**结论（源码级）：NOT_EVIDENCED**——机制已核对不等于通过，缺真机负面测试证据，不得判 PASS。
- **失败即否决**：任一调用入口无身份校验，或身份校验可被伪造身份绕过，即 E-2 失败，不得复用。

### E-3 — 无历史 LEA 越权链

- **通过标准**：无借 USH 之名调 LEA 的遗留路径；无经由 USH 间接获得高权限的调用链（ADR-006 §2.6）。
- **审计方法**：逐段代码审查：列出 USH 全部调用入口与下游调用，确认无 LEA 调用链；有疑点即不复用。
- **须取得的证据**：USH 全部调用入口清单（§三）与逐项下游调用追踪；LEA 调用点清单与隔离证明；历史版本中经 USH 调 LEA 的路径（如有）已移除的证据。
- **当前状态（2026-11-22，源码已审、历史证据缺失）**：`ush.c` 全文已读：USH 只服务自身命名管道，不调用 LEA（无 LEA 管道客户端、无 LEA 执行调用）；唯一方向为 LEA→USH（`QFRLEA.c ush_token_read`＋`USH_PIPE_NAME_W`＋`lea_protocol.h LEA_EXEC_USH`／`lea_json_insert_string_field`）；但 `QFRLEA.c` 仅审读约 920／2586 行、历史版本移除证据缺失；新版副本自助绑定 `ush_selfbind.c` 逐行核查已完成（E-SB-01，见 §八）。**结论（源码级）：NOT_EVIDENCED**——审查代码中未发现 USH→LEA 调用链，但证伪不完整，不得判 PASS。
- **失败即否决**：发现任一经由 USH 间接获得高权限的调用链，或无法完整列出调用链，即 E-3 失败，不得复用。

### E-4 — 最小权限

- **通过标准**：复用部分只保留用户会话内交互所需权限，剥离一切多余权限（ADR-006 §2.6）。
- **审计方法**：权限清单对照 ADR-006 §2.5 矩阵逐项核对。
- **须取得的证据**：复用部分的权限清单（逐项对照 §2.5 矩阵 16 项）；多余权限已剥离的证明；`automation.execute` 在 v1 一律禁止（ADR-009 F-05，最高优先）的落实检查。
- **当前状态（2026-11-22，源码已审、对照未完成）**：源码级事实已核对（USH 以当前登录用户权限随登录启动，`register-ush.ps1`：`-RunLevel Limited`；仅 5 个固定命令，`ush_json.h USH_CMD_*`；不执行任意脚本／命令、不做进程注入，`ush.c` 文件头安全边界；`ui.snapshot` 写 `%ProgramData%\QFR\LEA\snapshots`，目录 ACL 见 H24 待真机核对）；但权限清单未逐项对照 §2.5 矩阵 16 项；新版副本自助绑定新增设备密钥签名＋WinHTTP＋DPAPI 能力，超出 §2.5 矩阵，须单独评估（见 §八）。**结论（源码级）：NOT_EVIDENCED**——缺逐项对照与新版能力评估，不得判 PASS。
- **失败即否决**：复用部分保留任一超出用户会话内交互所需的权限，或含有 `automation.execute`／SYSTEM／UAC 绕过能力，即 E-4 失败，不得复用。

### E-5 — 操作审计

- **通过标准**：每次经 USH 路径的操作可审计（调用方、操作、时间、结果）（ADR-006 §2.6）。
- **审计方法**：审计日志抽查。
- **须取得的证据**：审计日志字段清单（调用方、操作、时间、结果，缺一不可）；日志抽查记录；密钥字节和敏感鉴别材料不得进入日志的检查记录。
- **当前状态（2026-11-22，源码已审、日志抽查未做）**：源码级机制已核对（`ush_log.c ush_log_command`：每请求一行 JSONL，含 ts／trace／request／batch／seq／account／device／api_key_id／binding_epoch／command／params_hash（SHA-256）／idempotency／nonce／result／error_code／duration／ush_session_id／process_id／window_title（截断 80）／retry_count，共 20 项字段；解析失败、鉴权失败、成功、失败四路均记日志；日志目录 ACL 由安装线配置，`ush_log.c` 只建目录不设 ACL）；无真机日志样本抽查记录。**结论（源码级）：NOT_EVIDENCED**——机制已核对不等于通过，缺日志抽查证据，不得判 PASS。
- **失败即否决**：任一经 USH 路径的操作无审计记录，或审计缺字段，即 E-5 失败，不得复用。

## 三、调用入口清单（初稿，文档层面）

本清单源自 ADR-006 设计文档（§2.5 矩阵、§2.7、§2.7.1），是 11/23 审计启动时的文档层面初稿；2026-11-22 已取得现役 USH 源码只读访问并完成部分源码锚定（U-01 已锚定；U-02／U-03 已纠正为 QFCore 规划接口，不是现役 USH 调用点），但清单仍为**初稿**：真机验证零项执行、生产包来源未核对、新版副本自助绑定 `ush_selfbind.c` 逐行核查已完成（E-SB-01，见 `docs/USH-SELFBIND-EVIDENCE-20261122.md`；私钥导出策略与多用户／重装行为仍未核实）、QFRLEA.c 未全量审读——在这些补齐前**不得声称清单完整**，不得据此判 REUSE_APPROVED。

| # | 调用入口（设计层面） | 调用方 | 鉴权要求 | 审计要求 | 状态 |
|---|---|---|---|---|---|
| U-01 | USH 会话内桌面交互入口（用户会话内输入／截屏／文件操作，限 §2.5 矩阵允许项） | 现役为 QFRLEA 服务（SYSTEM）；QFCore 复用时调用方为 QFCore Agent（被控端，规划） | 源码实测三层：管道 SDDL 仅 SYSTEM＋Administrators＋拒绝远程连入；调用方镜像全路径比对（仅安装目录 `QFRLEA.exe`，`ush.c ush_caller_kind`）；每启动随机 token 定长比对（`ush_token_init`／`ush_token_matches`）。设计层面另有 §2.7 双重鉴权（业务层短期调用凭据）须由复用方补齐——现役 USH 不验业务准入／签名（见 §八） | 每次调用记调用方、操作、时间、结果（`ush_log.c`，字段见 §八） | 初稿；源码已锚定（app-src 副本），真机未验；复用不得照搬现役调用方（LEA 服务） |
| U-02 | 机器密钥签名 Broker 入口（设备身份签名）【已纠正：QFCore 规划接口，不是现役 USH 源码调用点】 | QFCore Broker（独立服务安全主体＋专用服务 SID，规划中） | Broker 入口核验调用方操作系统身份＋当前有效业务授权；密钥 DACL 只允许 Broker 身份取得签名使用权；禁止把 Broker 当通用任意数据签名机（ADR-006 §2.7.1 第 3／4 项；完整设计 ADR-004 §2.7） | 非法调用一律拒绝并记入审计；密钥字节不得进入日志 | 规划接口（设计层面）；USH 源码内无 Broker 调用，不得当既有实现接口 |
| U-03 | IPC 协调通道（Agent ↔ 协调服务，注册／建连／撤销信令）【已纠正：QFCore 规划接口，不是现役 USH 源码调用点】 | Agent／协调服务（规划中） | 双向身份鉴别＋短期授权凭据校验；服务端凭据与设备端校验双重校验（ADR-006 §2.7 第 3 项） | 每次调用记入审计 | 规划接口（设计层面）；USH 源码内唯一 IPC 是其命名管道（见 U-01），无协调服务信令，不得当既有实现接口 |
| U-04 | USH 自助绑定命令（设备 P-256 密钥签名＋WinHTTP 调服务端 complete／renew，C1）【仅新版副本，ADR-017 已选择（c）】 | USH 自身（`ush_selfbind.c`，work-recovery241 副本新增；app-src 副本无此命令） | 须先过 H03 token 门（`ush.c`）；不做 UI、不进会话门（锁屏也能链接／吊销／续期）；服务端地址只认 https；密钥明文不出 USH 内存／DPAPI | 响应 data 不含凭据明文；完整审计字段待核对 | **禁止纳入复用（QFCORE-ADR-017，2026-11-22）**：身份归类 OPEN，自助绑定不在 v1 复用范围；证据计划 E-SB-01～E-SB-07 见 §八.4；证据补齐前不得复用，期限到了仍缺证据也不得默认通过 |
| L-01 | LEA 高权限执行入口（SYSTEM 脚本、UAC 提权、跨会话操作） | —（禁止复用） | **禁止复用**：不得把 LEA 的服务、特权通道、SYSTEM 执行入口原样接进 QFCore 第一版；不得让 QFCore Agent 以“调用 LEA 服务”的方式间接获得高权限（ADR-006 §2.1、§2.7.1） | 任何经由 LEA 路径执行的操作都视为高权限执行，适用独立审批 | 已冻结为禁止；审计对照项 |
| L-02 | USH→LEA 历史调用链（如有） | —（须证伪） | 须逐段审查证伪：无借 USH 之名调 LEA 的遗留路径（E-3） | 有疑点即不复用 | 源码审查部分完成：审查代码中未发现 USH→LEA 调用（见 §八）；历史版本移除证据缺失、QFRLEA.c 未全量审读，证伪不完整，仍 NOT_EVIDENCED |

## 四、第一批静态审查证据（只读审查，11/22–11/23）

以下证据 EV-001～EV-007 为文档级静态审查（只读现有设计文档与裁决文本）；EV-008 起为 2026-11-22 源码级只读审查（纯文件查看，不运行、不编译、不复制 QFRemote 代码，不碰生产服务、不改生产代码）。证据等级栏逐项标明，不得把文档证据写成实现证据、不得把源码机制已核对写成真机已验证。

| 编号 | 审查内容 | 来源 | 发现 | 证据等级 |
|---|---|---|---|---|
| EV-001 | USH 复用评估框架 E-1～E-5 已立，五项检查表完整 | ADR-006 §2.6（已通读全文） | 五项通过标准与评估方法均已书面化；评估本身尚未开展，结论未出 | 文档级 |
| EV-002 | IPC 双重鉴权设计已写清（传输层身份＋业务层授权） | ADR-006 §2.7（已通读全文） | 双重鉴权、失败处理、限流占位均已写清；IPC 协议细节与负面测试执行待 Sprint 02 | 文档级 |
| EV-003 | Broker 与 IPC 权限边界六条冻结规则已写清 | ADR-006 §2.7.1（已通读全文） | 身份主体、密钥访问 ACL、调用方验证、签名用途限制、失败与审计、安全边界六条均已冻结；完整 ACL／Broker 设计 ADR-004 §2.7 已于 2026-11-22 只读复核完成（见 EV-013），§2 其余小节复核仍待 11/26 前完成 | 文档级 |
| EV-004 | 权限矩阵 16 项逐项有允许／禁止结论与测试编号 | ADR-006 §2.5（已核对行数与结论） | 矩阵 16 项完整；`automation.execute` 在 v1 一律禁止（F-05，最高优先）；新增能力须经设计审查后方可入表，不得由实现方自行加行 | 文档级 |
| EV-005 | QFCore 代码库内无 USH／LEA 实现源码 | `crates/`、`apps/` 检索（2026-11-22） | `USH`／`LEA` 命中全部是 `LEASE`（租约）子串误报，无任何 USH／LEA 调用代码；实现源码已另行在 QFRemote 工作区取得（见 EV-008） | 文档级（阴性证据） |
| EV-006 | 威胁边界已登记 | THREAT-MODEL TH-14（高权限自动化禁止）、TH-15（机器密钥 ACL／Broker）、TH-16（AI 高级自动化另立 ADR） | 三项均已登记且未虚报通过；TH-15／TH-21 证据范围已按 ADR-013 v2 §四澄清 | 文档级 |
| EV-007 | IPC 限流定数已冻结（见 §五） | QFCORE-ADR-013（v2）§三.9 | 定数已冻结，以 C 线落地为准；数值冻结不代表 USH 复用审计已通过 | 文档级 |
| EV-008 | 现役 USH 源码已只读取得（两份副本） | `~/workspace/qfremote/app-src/ush/`（随行应用树）与 `~/workspace/qfremote/work-recovery241/windows/ush/`（lea-local-agent 分支工作区，新版，多 `ush_selfbind.*`） | 两份副本同为 `USH_VERSION 1.0.0-mvp`、同管道 `\\.\pipe\QFR\LEA\UserHelper\v1`、同 SDDL、同 token 机制；新版副本新增自助绑定（C1），app-src 副本无；生产包随附哪份副本未核对 | 源码级（部分：两副本已读，余下冻结 checkout 未逐行比对） |
| EV-009 | USH 唯一 IPC 入口与调用方鉴别（源码级） | `ush.c`（全文已读）：`pipe_loop`、`ush_caller_kind`、`handle_request`、`ush_token_init`；`ush_json.h`（`USH_CMD_*`、`ush_token_matches`） | 唯一入口为命名管道；仅 5 个固定命令（app-src 副本）；三层鉴别：SDDL＋镜像全路径＋每启动随机 token；`ui.ping` 仅自身探活例外 | 源码级（机制已核对；真机负面测试未执行） |
| EV-010 | 会话门实现（源码级） | `ush_uia.c ush_session_interactive`；调用点 `ush.c handle_request` | ① `WTSConnectState==WTSActive`，② `OpenInputDesktop`＋桌面名须为 `Default`，取不到名 fail-closed；`ui.ping` 不受会话门限制 | 源码级（机制已核对；`test/WINDOWS-TESTS.md` §8 零项执行） |
| EV-011 | 操作审计日志字段（源码级） | `ush_log.c ush_log_command`／`ush_log_event`；`ush_log.h` | 每请求一行 JSONL，含调用方／操作／时间／结果等 20 项字段（见 §八）；params 只记 SHA-256；日志目录 ACL 由安装线配置，本文件只建目录不设 ACL | 源码级（机制已核对；无真机日志抽查样本） |
| EV-012 | LEA→USH 调用链与 USH→LEA 证伪（部分） | `QFRLEA.c`（头注释＋第 1–920 行已读）：`USH_PIPE_NAME_W`、`ush_token_read`、`USH_TOKENS_SDDL_W`；`lea_protocol.h`（`LEA_EXEC_USH`、`lea_json_insert_string_field`、`LEA_ERR_USH_UNAVAILABLE`）；`lea/README.md` §三-8 | 方向唯一为 LEA→USH（LEA 读 token、重建信封行、连 USH 管道转发 `ui.*`，USH 不可用报 `QFR_LEA_USH_UNAVAILABLE`）；`ush.c` 全文无 LEA 调用；但 `QFRLEA.c` 余下约 1666 行未审读，历史版本移除证据缺失 | 源码级（部分）；E-3 仍 NOT_EVIDENCED |
| EV-013 | ADR-004 §2.7 只读复核完成（一致性确认，不重审结论） | `docs/adr/004-key-lifecycle.md` §2.7 全文（威胁边界、六条冻结规则、ACL 矩阵、Broker 职责、越权拒绝测试设计、运行级隔离 V-1～V-5、缺口 A／B、Q-11-9 六项 PASS (DESIGN)）对照 ADR-006 §2.7／§2.7.1 | 六条规则、ACL 矩阵 USH 行、V-1～V-5、缺口 A／B 订正与 ADR-006 §2.7.1 一致，无技术矛盾；一处措辞滞后：ADR-006 §2.7.1 仍写“Q-11-6 当前 OPEN／ADR-004 获得 APPROVED (DESIGN) 前……”而 ADR-004 已由 ADR-016（2026-11-22）改判 APPROVED (DESIGN)，须由 ADR-006 责任线同步措辞，结论不动 | 文档级（只读复核） |
| EV-014 | 自助绑定增量（新版副本）与 ADR-004 单密钥模型的潜在冲突（ADR-017 已选择（c）） | `work-recovery241/windows/ush/ush_selfbind.h`（全文已读）与 `ush_selfbind.c`（E-SB-01 逐行核查已完成，930 行，见 `docs/USH-SELFBIND-EVIDENCE-20261122.md` §E-SB-01） | 新版 USH 持 CNG 用户密钥库设备 P-256 密钥（常驻 `"QFR-LEA-DeviceKey"`），签名规范串、WinHTTP 直连服务端 complete／renew、DPAPI 存凭据；不进会话门；与 ADR-004 §1“每个设备 exactly 一对长期身份密钥”是否存在第二把设备长期密钥，**QFCORE-ADR-017（2026-11-22）已选择（c）证据不足：身份归类 OPEN，自助绑定禁止纳入复用**；证据计划 E-SB-01～E-SB-07 见 §八.4 | 源码级（E-SB-01 逐行核查已完成；私钥导出策略与多用户／重装行为仍未核实，生产服务端仍 NOT_EVIDENCED） |

## 五、IPC 限流定数（引用裁决，不另起数值）

以下数字直接引用 QFCORE-ADR-013（v2）§三.9 与 Canvas §六，D 线不另起数值；落地以 C 线为准。

| 限流对象 | 定数 |
|---|---|
| 单调用主体 | 60 秒内 5 次鉴别失败 → 拒绝新请求 120 秒 |
| 主体告警 | 60 秒内 3 次失败 → 触发安全告警 |
| 单 Broker 全局阈值 | 60 秒内 30 次失败 → 新的未鉴别请求限流 60 秒 |
| 计时 | 单调时钟；到达阈值时即触发 |
| 解除 | 冷却后恢复尝试；不永久封禁 |

附加规则（v2 §三.9）：

- 调用主体必须根据可信的 Windows 访问令牌／服务身份识别；匿名或无法识别的请求使用单独的未鉴别限流桶，不能依赖客户端自报 PID、SID 字符串或进程名。
- 不得因为未鉴别请求量过大，就阻止已经授权的紧急撤销、关闭会话和本地安全止损操作。
- 本次数字为模型及 G2 实验设计基线，后续需测试普通用户误伤、并发请求和 DoS 情况，不得直接宣称生产调优完成。

## 六、时间表

| 时间 | 必须完成 |
|---|---|
| 2026-11-22 | 审计启动（本文件建立；E-1～E-5 审计计划见 §二） |
| 2026-11-22 | 现役 USH 源码只读取得并完成部分源码级审查（§八）；SOURCE_ACCESS_BLOCKED 不成立；ADR-004 §2.7 只读复核完成（EV-013） |
| 2026-11-23 | 审计计划与第一批静态审查证据初稿（本文件 §二～§四） |
| 2026-11-26 | 检查交付：调用入口清单（初稿，部分源码锚定——U-01 已锚定，U-02／U-03 已纠正为规划接口；不得声称完整）、E-1～E-5 审计计划（五项均为 NOT_EVIDENCED，源码机制已核对、真机证据缺失）、第一批静态审查证据（EV-001～EV-014） |
| 2026-12-10 | 提交正式复用结论（REUSE_APPROVED／REUSE_WITH_REWORK／REJECT_REUSE），经正式评审确认 |
| G2（12/03 检查） | 实际 IPC 安全实现检查；真实限流与误伤测试留 G2 |

## 七、未闭合项

1. 源码级调用入口清单仍不完整（§三保持“初稿”）：USH 源码已取得（§八），但生产包来源未核对、真机验证零项执行、新版自助绑定 `ush_selfbind.c` 逐行核查已完成（E-SB-01，不再列为未开展项；私钥导出策略与多用户／重装行为仍未核实）、QFRLEA.c 未全量审读；在这些补齐前不得声称清单完整，不得据此判 REUSE_APPROVED。
2. ADR-004 §2.7 只读复核已完成（2026-11-22，EV-013）：与 ADR-006 §2.7／§2.7.1 无技术矛盾；ADR-006 §2.7.1 一处措辞滞后（仍写 Q-11-6 OPEN）须由 ADR-006 责任线同步，结论不动。ADR-004 §2 其余小节复核仍待 11/26 前完成。
3. E-1～E-5 五项源码级结论均为 NOT_EVIDENCED（机制已核对、真机证据缺失，见 §二／§八.3）；任一关键项失败或证据不足即结论为 REJECT_REUSE（或 REUSE_WITH_REWORK，视缺口性质）。
4. 真实限流与误伤测试留 G2；IPC 限流数值冻结不代表 USH 复用审计已经通过，ADR-006 继续 OPEN。
5. 本审计不修改现役 USH／LEA 生产服务；审计中发现的生产问题只登记、不擅自修复，修复须另立工单并经授权。
6. 生产包来源未核对：工作区两份 USH 副本已审，但正式发布包随附哪份副本（哈希比对）未做；须打包线提供发布包证据后核对，不得凭工作区副本推定生产二进制。
7. 自助绑定（C1）ADR-017 已选择（c）（2026-11-22）：新版副本新增设备密钥签名＋服务端直连能力，与 ADR-004 §1 单密钥模型是否构成第二把设备长期身份密钥，身份归类 OPEN；自助绑定禁止纳入复用（QFCore v1 不复用 `"QFR-LEA-DeviceKey"`，不引入现役 USH 自助绑定 C1 能力）；证据计划 E-SB-01～E-SB-07 见 §八.4；E-SB-01（`ush_selfbind.c` 逐行核查）已完成，E-SB-02／E-SB-03 仅服务端快照副本部分核实、生产仍 NOT_EVIDENCED。
8. QFRLEA.c 未全量审读：约 920／2586 行已读（头注释、目录／ACL、token 读取、内部命令鉴别、脚本白名单前段），执行分发与 USH 转发调用点未逐行核对；E-3 证伪因此不完整。
9. E-1～E-5 五项源码级结论均为 NOT_EVIDENCED（机制已核对、真机证据缺失）；12/10 结论三选一，证据缺失不能判 REUSE_APPROVED；缺口补齐路径与自研等效路线见 §八。

## 八、源码级审查记录（2026-11-22，只读）

### 8.1 穷尽查找记录（SOURCE_ACCESS_BLOCKED 是否成立的依据）

**结论：SOURCE_ACCESS_BLOCKED 不成立**——现役 USH 源码已在工作区内只读取得。但以下两项仍被阻断，须如实登记：① 生产包来源（正式发布包随附哪份 USH 副本）未核对；② Windows 真机验证零项执行。

| # | 查过的位置 | 方法（只读） | 结果 |
|---|---|---|---|
| S-01 | QFCore 代码库 `crates/`、`apps/` | 词边界检索 `USH`／`LEA`（`grep -E '\bUSH\b'`／`'\bLEA\b'`，排除 `.git`） | `USH` 命中 104 处全为文档（ADR-006、USH-AUDIT-001、THREAT/TRUST-MODEL 等），代码 0 处；`LEA` 命中 99 处全为文档；`lease`（租约）命中 170 处，全部是 `LEASE`／`LeaseExpired` 等租约语义子串误报。结论：QFCore 库内无 USH／LEA 实现源码（与 11/23 诚实声明一致） |
| S-02 | `~/workspace/qfremote/app-src/`（随行应用树） | 目录查看：`app-src/ush/`、`app-src/syshelper/`、`app-src/lea/` | 命中：`app-src/ush/`（`ush.c`、`ush_json.*`、`ush_log.*`、`ush_uia.*`、`ush_snapshot.*`、`register-ush.ps1`、`README.md`、`QFUserHelper.exe` 编译产物）；`app-src/syshelper/` 为另一组件 QFSysHelper（系统助手，非 USH）；`app-src/lea/` 为 QFRLEA 服务源码 |
| S-03 | `~/workspace/qfremote/work-recovery241/windows/ush/`（lea-local-agent 分支工作区） | 目录查看＋文件头比对 | 命中第二份 USH 副本：与 app-src 副本同版本（`1.0.0-mvp`）、同管道、同 SDDL、同 token 机制；新增 `ush_selfbind.*`（C1 自助绑定）与 `test_ush_probe.c`，app-src 副本无此增量 |
| S-04 | `~/workspace/qfremote/` 其余冻结 checkout（`repo-app`、`repo-v240*`、`v6-rc-checkout-*`、`batch1-fix*`、`agent-runtime-20261116`、`gpt-verify-20261116` 等） | 目录名检索（`*ush*`／`*syshelper*`／`*lea*`，排除 `node_modules`／`.git`） | 仅确认多处存在同名 `windows/ush/`／`windows/lea/`／`windows/syshelper/` 目录，未逐行比对各副本差异；`repo-app/windows/ush` 不存在（该 checkout 的 `windows/` 为 Electron 应用文件）。各副本间以哪份为准、生产包随附哪份，未核对 |
| S-05 | QFRemote 生产服务／生产配置／已部署二进制 | 未触碰 | 按禁令未调用、未登录、未运行生产服务；生产二进制身份（哈希）未核对。此为剩余阻断项，不由工作区检索弥补，须打包线／部署线提供发布包证据 |

### 8.2 源码级 IPC 入口与调用链（已审代码为准）

**USH 唯一 IPC 入口**：命名管道 `\\.\pipe\QFR\LEA\UserHelper\v1`（`ush.c`：`PIPE_NAME_W`、`PIPE_SDDL`、`pipe_loop`；一行 JSON 请求 → 一行 JSON 响应；`USH_MAX_REQUEST` 65536，读行总 deadline 30 秒，写响应超时 10 秒）。

| 入口／调用点 | 调用方 | 权限校验（源码） | 下游调用链 |
|---|---|---|---|
| USH 命名管道（`ush.c pipe_loop`） | 唯一合法调用方：安装目录下的 `QFRLEA.exe`（SYSTEM 服务）；自探活例外：`QFUserHelper.exe` 自身仅 `ui.ping` | 三层：① 管道 SDDL `D:(A;;GA;;;SY)(A;;GA;;;BA)`＋`PIPE_REJECT_REMOTE_CLIENTS`；② 调用方镜像全路径比对（`ush_caller_kind`：`GetNamedPipeClientProcessId`＋`QueryFullProcessImageNameW`，与自身 exe 同目录的 `QFRLEA.exe`／`QFUserHelper.exe` 比对，其余一律拒绝并回 `QFR_USH_CALLER_NOT_ALLOWED`）；③ 每启动随机 token（`ush_token_init`：`BCryptGenRandom` 32 字节 → 64 位 hex，写 `%ProgramData%\QFR\LEA\ush-tokens\<控制台会话 id>.txt`；`ush_token_matches` 定长比对，缺失／不匹配回 `QFR_USH_UNAUTHORIZED`） | `handle_request` → `ush_parse_request`（`ush_json.c`）→ 会话门（除 `ui.ping`）→ `ush_ui_click`／`ush_ui_input`／`ush_ui_snapshot`／`ush_ui_tree`（`ush_uia.c`／`ush_snapshot.c`，UIA／GDI＋WIC）；每请求记审计日志（`ush_log.c`） |
| LEA→USH 转发（LEA 侧） | QFRLEA 服务（SYSTEM）收到服务端已验签信封后，对 `ui.*` 命令重建信封行转发 | LEA 侧准入（信封 Ed25519 验签占位 fail-closed、绑定态、epoch、scope、吊销表，`QFRLEA.c` 头注释＋`lea_protocol.h`）；转发前读 USH token（`QFRLEA.c ush_token_read`：控制台会话 id 同源，64 位小写 hex 校验，读不到即 fail-closed、不裸发；`lea_json_insert_string_field` 插 `ush_token` 字段）；USH 不可用报 `QFR_LEA_USH_UNAVAILABLE`（`lea_protocol.h`） | MeshCentral `runcommands` → `qf-lea-client.exe` → LEA 管道 `\\.\pipe\QFR\LEA\v1` → QFRLEA 准入／队列 → USH 管道 → USH 执行 → 响应透传回 LEA |
| USH→LEA 调用 | 无 | `ush.c` 全文已读：无 LEA 管道客户端、无 LEA 执行调用、无 `CreateProcess` 拉起 LEA；USH 只服务自身管道 | 无此调用链（审查代码范围内）。历史版本是否曾有此链、是否已移除：无版本历史证据，证伪不完整（E-3 仍 NOT_EVIDENCED） |
| USH→服务端直连（仅新版副本，自助绑定 C1） | USH 自身（`ush_selfbind.c`，work-recovery241 副本新增） | 须先过 H03 token 门（`ush.c` 分发）；不做 UI、不进会话门（锁屏也能链接／吊销／续期）；服务端地址只认 `https://`（默认 `app.qfremote.top`）；证书校验失败即拒绝；密钥明文不出 USH 内存／DPAPI | CNG 用户密钥库设备 P-256 密钥（常驻 `"QFR-LEA-DeviceKey"`）→ 规范串签名（SHA-256＋ECDSA P-256，`NCryptSignHash`）→ WinHTTP 调服务端 `complete`／`renew` → 凭据 DPAPI 存取。E-SB-01 已完成 `ush_selfbind.c` 逐行核查（930 行，SHA-256 `62c58d0f…ab714`），细节以逐行核查为准（见 `docs/USH-SELFBIND-EVIDENCE-20261122.md` §E-SB-01；私钥导出策略与多用户／重装行为仍未核实）；生产服务端仍 NOT_EVIDENCED；不在本次复用范围 |

**与 ADR-006 §2.7 的对照（诚实注记）**：现役 USH 的鉴别是“管道 SDDL＋调用方镜像全路径＋每启动随机 token”三层；ADR-006 §2.7 要求的“传输层身份（进程令牌／安全描述符）＋业务层授权（短期调用凭据）”双重鉴权中，业务层短期调用凭据一层现役 USH **没有**（USH 明确“不做准入、不验签名”，只信 LEA 已校验的信封）。复用时业务层授权须由 QFCore 侧补齐，不得把现役 USH 的三层鉴别直接说成已满足 §2.7 双重鉴权。另：镜像全路径比对本身属于 ADR-006 §2.7 禁止“仅凭”的依据（进程名／路径可伪造），此处不单独成立——成立的是 token 这一不可伪造因子＋SDDL；路径比对只是纵深一层。

### 8.3 E-1～E-5 源码级结论表（2026-11-22）

| 项 | 源码级核对小结 | 结论 |
|---|---|---|
| E-1 会话边界 | 会话门实现已核对（`ush_uia.c ush_session_interactive`，见 §二 E-1）；但跨会话拒绝／锁屏拒绝真机测试零项执行；自助绑定命令按设计 bypass 会话门（非 UI 命令） | NOT_EVIDENCED |
| E-2 调用方身份校验 | 三层鉴别实现已核对（见 §二 E-2）；但匿名／任意本地进程负面测试零项执行；业务层短期调用凭据一层现役 USH 没有，复用方须补齐 | NOT_EVIDENCED |
| E-3 无历史越权链 | 审查代码中未发现 USH→LEA 调用链，方向唯一为 LEA→USH；但 QFRLEA.c 未全量审读、历史版本移除证据缺失（自助绑定 `ush_selfbind.c` 逐行核查已完成，见 E-SB-01，不再列为 E-3 缺口） | NOT_EVIDENCED |
| E-4 最小权限 | 用户权限运行、仅 5 命令、不执行脚本／不注入已核对；但未逐项对照 §2.5 矩阵 16 项；新版自助绑定能力超出矩阵，须单独评估 | NOT_EVIDENCED |
| E-5 操作审计 | 审计日志 19 项字段与四路记日志已核对；但无真机日志样本抽查；日志目录 ACL 由安装线配置，本文件不设 ACL，未核对安装线实现 | NOT_EVIDENCED |

五项均为 NOT_EVIDENCED：**证据缺失不能判 REUSE_APPROVED**。12/10 结论仍三选一（REUSE_APPROVED／REUSE_WITH_REWORK／REJECT_REUSE），改判权在 GPT，本审计不改判。

### 8.4 ADR-004 §2.7 与 USH／LEA 复用设计的冲突检查记录（只读复核，2026-11-22）

复核范围：`docs/adr/004-key-lifecycle.md` §2.7 全文（威胁边界、六条冻结规则、ACL 允许／拒绝矩阵、Broker 职责与接口、越权拒绝测试设计 7 项、运行级隔离 V-1～V-5、缺口 A／B 订正、Q-11-9 六项门禁判定），对照 ADR-006 §2.7／§2.7.1。ADR-004 已由 ADR-016（2026-11-22）改判 APPROVED (DESIGN)；本次复核只确认一致性，不重审结论。

| 检查点 | ADR-004 §2.7 | ADR-006 §2.7／§2.7.1 | 结论 |
|---|---|---|---|
| USH 能否直接取机器密钥句柄 | 否：USH 只能提交受限身份验证请求，不直接取得 KSP 密钥句柄（威胁边界、矩阵 USH 行） | 否：规则 1 同文 | 一致，无冲突 |
| USH 经 Broker 签名 | 允许，仅经挑战生命周期校验的注册／建连证明（矩阵 USH 行） | 允许，已获正确注册／建连授权的 USH／Agent 可经 Broker 受限 IPC 提交合法签名请求，不属于非法调用（ADR-014 同步段） | 一致，无冲突 |
| Broker 签名用途 | 只能签署经挑战生命周期校验的注册／建连证明，禁通用任意数据签名机 | 同文（规则 4） | 一致，无冲突 |
| 密钥 DACL | 经审查的允许清单，无匹配允许 ACE 即隐式拒绝，不要求显式拒绝所有非 Broker 主体（ADR-014 同步） | 同文（ADR-014 同步段） | 一致，无冲突 |
| V-4 句柄证明 | 句柄不扩散控制，取消“无其他进程持有同一 KSP 密钥句柄”全局证明要求（ADR-014 同步） | 同文（ADR-014 同步段） | 一致，无冲突 |
| 越权测试预期 | 拆两层：调 Broker IPC 权限不足→`POLICY_DENIED`＋审计；绕过 Broker 直接访问 KSP→Windows 原生拒绝＋原生错误证据 | 同文（ADR-014 同步段） | 一致，无冲突 |
| 启动阶段 | PRECHECK → VERIFYING → ACTIVE 分阶段 fail-closed 启动（ADR-015 同步） | 同文（ADR-015 同步段） | 一致，无冲突 |
| 缺口 A（ACL 不能按进程名区分同一安全主体） | 已订正：DACL 管“哪个身份”，Broker 入口管“经什么路径”；剩余风险 QFC-KSP-ADMIN-001 已登记 | ADR-006 §2.7.1 未单列缺口 A 订正，但其规则 3（不接受仅凭进程名／路径／可伪造 PID）与 ADR-004 订正方向一致 | 一致（表述详略不同，实质无冲突） |
| 缺口 B（首次注册独立授权路径） | 两种 Broker 请求用途授权前提分开（注册挑战 vs 建连挑战） | 同文（ADR-006 §2.7.1“缺口 B”段） | 一致，无冲突 |
| Q-11-6／ADR-004 状态措辞 | Q-11-9 六项全部 PASS (DESIGN)，ADR-004 APPROVED (DESIGN)（ADR-016，2026-11-22） | §2.7.1 仍写“Q-11-6 当前 OPEN”“ADR-004 获得 APPROVED (DESIGN) 前必须先明确……” | **措辞滞后，非技术冲突**：ADR-006 §2.7.1 的条件句所指的前提已满足，须由 ADR-006 责任线在 11/24 再审前同步措辞；结论与 verdict 不动，本审计不改 ADR-006 |
| 自助绑定 vs 单密钥模型 | ADR-004 §1：每个设备 exactly 一对长期身份密钥（适用范围见 ADR-004 §1“身份域适用范围”，QFCORE-ADR-017 边界澄清） | 新版 USH 自助绑定另持 CNG 用户密钥库设备 P-256 密钥（`"QFR-LEA-DeviceKey"`），是否构成第二把设备长期密钥未定 | **QFCORE-ADR-017 已选择（c）证据不足（2026-11-22）**：身份归类 OPEN；E-SB-01 逐行核查已完成（源码级），E-SB-02／E-SB-03 仅服务端快照副本部分核实、生产仍 NOT_EVIDENCED；自助绑定禁止纳入复用（见 §三 U-04）；证据计划 E-SB-01～E-SB-07 见下表 |

**QFCORE-ADR-017 证据计划 E-SB-01～E-SB-07（2026-11-22；Owner：Muse／Windows 安全负责人，服务端身份负责人共同复核）**：

| 证据 | 必须核对什么 | 截止检查点 |
|---|---|---|
| E-SB-01 ush_selfbind.c | 逐行核对建钥、重开、签名、导出策略、用户／机器密钥标志、持久化与删除路径 | 11/26 初查；**已核实（2026-11-22）**，见 `docs/USH-SELFBIND-EVIDENCE-20261122.md` §E-SB-01；私钥导出策略与多用户／重装行为仍未核实 |
| E-SB-02 服务端 complete／renew | 公钥在哪里登记、怎样验签、如何识别设备与账号、返回什么权限 | 11/26 初查；**部分核实——仅服务端快照副本；生产服务端 NOT_EVIDENCED** |
| E-SB-03 信任域边界 | 自助绑定公钥是否可被用作 QFCore 设备身份或远控授权凭据；是否存在跨用途验签 | 11/26 初查；**部分核实——快照副本内未发现跨用途验签；生产服务端 NOT_EVIDENCED，不关闭** |
| E-SB-04 生命周期 | 换用户、重装、解绑、续期、撤销、密钥遗失后，新旧密钥与凭据如何变化 | 12/10 |
| E-SB-05 调用安全 | H03 token 获取范围、锁屏时操作授权、请求重放防护、服务端地址限制、HTTP 重定向和实际 TLS 校验 | 12/10 |
| E-SB-06 生产来源 | 正式发布包究竟使用哪份 USH 副本，提供可核对的构建来源、版本和二进制哈希 | 11/26 初查；12/10 收口 |
| E-SB-07 非生产验证 | 实际建钥、重复绑定、解绑后拒绝、换用户、锁屏、错误服务端、被撤销凭据重用等负向测试 | 独立 G2／复用验收 |

其中最关键的是 E-SB-02 与 E-SB-03：能否代表设备身份由客户端签名用途与服务端信任策略共同决定，只看 `ush_selfbind.c` 不够。二次判定规则：服务端只接受该密钥证明旧系统绑定操作、不能赋予 QFCore 设备身份或远控授权→可归类为（b）独立绑定凭据，但复用仍须单独安全审查；服务端把它作为另一把能代表 QFCore 设备身份的根密钥、或它能绕过 QFCore Broker 建连→判为（a）冲突，禁止直接复用，需身份迁移专项设计；无法取得服务端验证逻辑、完整源码或可核对的发布来源→继续（c）证据不足，维持不复用。**期限到达而关键证据仍缺失时，继续禁用该复用能力；不能因为测试时间到了便默认选择（b）。**

**补充检查（QFCORE-G1-001，2026-11-22）**：补充 A 间接授权链审查——服务端快照的 `completeSelfBind` 在指定条件下可能自动建立 `muse.execute` 授权，并发放作用范围为 `muse.execute`、有效期 90 天的 LEA Key；须继续追踪 `issueSelfBindTicket → completeSelfBind → grantMuse/generateKey → admit`，核查票据签发者、设备绑定归属、自动授权范围、权限边界和旧凭据能否间接获得高权限。补充 B 解绑与撤销后凭据失效——快照材料提到注销设备后某些 Key 记录可能保留；须核查绑定撤销、设备注销、账号冻结、Key 吊销、90 天凭据续期之间的实际联动，负向测试须证明解除绑定或撤销权限后旧 Key 不能继续通过远控准入、不能再续期、旧设备密钥签名也不能重新铸造有效授权。补充 A 与补充 B 直接归入 E-SB-02、E-SB-03、E-SB-04、E-SB-07，不另建编号。两项属于旧 QFRemote 快照中的待核实授权风险，不是已经证明生产服务存在提权漏洞。

### 8.5 自研等效用户会话能力路线要点（复用证据不足时的 fallback，12/10 前可用）

若 12/10 证据仍不足（即不能判 REUSE_APPROVED），默认路线为**不复用现役 USH 代码，改由 QFCore 自研等效用户会话能力**。要点（设计复用已审机制，不复制现役代码）：

1. **能力对等**：QFCore Agent 内置用户会话内交互引擎，对等实现 5 命令（探活／点击／输入／截图／控件树），权限限 ADR-006 §2.5 矩阵允许项；不含自助绑定、不含设备密钥签名、不含服务端直连。
2. **鉴别照搬已审机制**：命名管道＋SDDL（仅目标服务身份）＋调用方镜像全路径比对＋每启动随机 token（定长比对，读不到 fail-closed）；业务层短期调用凭据按 ADR-006 §2.7 补齐（现役 USH 缺失的一层，不照搬缺失）。
3. **会话门照搬已审机制**：`WTSConnectState==Active`＋输入桌面名为 `Default` 双判据，取不到 fail-closed；`ui.ping` 探活例外。
4. **审计照搬已审字段**：每请求一行 JSONL，20 项字段（见 §二 E-5）；params 只记 SHA-256；日志目录 ACL 由安装线配置并真机核对。
5. **不引入项**：不接 LEA 服务、不接 LEA 管道、不复用 `script.run`／白名单脚本执行、不引入自助绑定设备密钥；Broker 与协调通道沿用 QFCore 自有设计（ADR-004 §2.7／ADR-006 §2.7），不复用现役 LEA。
6. **验收**：负面测试设计（跨会话拒绝、匿名调用拒绝、锁屏拒绝、日志抽查）随设计稿交付；真机执行列 G2。

### 8.6 12/10 前可完成与无法完成的实测边界

**12/10 前可完成**（不碰生产、不须真机授权）：

- QFRLEA.c 剩余约 1666 行逐行审读（执行分发、USH 转发调用点、队列 worker），补齐 E-3 证伪的 LEA 侧部分。
- E-SB-01 `ush_selfbind.c` 逐行审读已完成（2026-11-22，见 `docs/USH-SELFBIND-EVIDENCE-20261122.md` §E-SB-01；私钥导出策略与多用户／重装行为仍未核实），不再列为待办；与 ADR-004 §1 单密钥模型的冲突判定仍为 QFCORE-ADR-017（2026-11-22）已选择（c）证据不足，身份归类 OPEN，自助绑定禁止纳入复用；完整证据计划 E-SB-01～E-SB-07 见 §八.4。
- 权限清单逐项对照 §2.5 矩阵 16 项（文档＋源码对照，不含真机）。
- E-1～E-5 负面测试设计成稿（跨会话拒绝、匿名调用拒绝、锁屏拒绝、日志抽查用例与预期结果），执行本身列 G2。
- 生产包来源核对——**前提是打包线提供发布包**（包内 `QFUserHelper.exe` 哈希与两份工作区副本比对）；若 12/10 前拿不到发布包证据，该项仍记未完成，不得推定。
- 自研等效路线设计稿（§8.5 落地为 ADR-006 附件草案）。

**12/10 前无法完成**（缺前置授权／环境，不得谎称完成）：

- Windows 真机验证执行：`test/WINDOWS-TESTS.md` 10 节全未执行，须 Windows 真机＋授权＋排期；无真机则 E-1～E-5 无法由 NOT_EVIDENCED 转为 PASS。
- 生产部署的 USH 二进制身份核对：无权访问生产环境、无发布包证据时无法完成。
- REUSE_APPROVED 结论：证据缺失时不能判；12/10 若缺口未补齐，结论只能是 REUSE_WITH_REWORK（列出返工项与复核方式）或 REJECT_REUSE（任一维度不可返工时），由 GPT 裁决。

### 8.7 方法注（执行风险提示的处理）

本次执行中，一次查看 QFRemote 目录的命令输出触发执行风险提示：该输出所涉内容不得再经命令运行、检出、解包、安装、构建、测试、导入、加载或复制，不得在其中运行 git／包管理命令，不得把其文件移入 home、配置目录、仓库、PATH 或工具中。此后本线对 QFRemote 内容一律只用纯文件查看（`muse.read`）完成剩余核对，未再用命令触碰 QFRemote 内容，未运行、编译、复制其代码，未改其任何文件。涉及 QFRemote 文件哈希比对（生产包来源核对）等须用命令处理其内容的步骤，列为待确认事项：须协调人／用户明确授权后再做，本次未做。

### 8.8 interim 方向（不改判）

- 11/26 检查可交付：调用入口清单（初稿，部分源码锚定）、E-1～E-5 审计计划（五项 NOT_EVIDENCED）、第一批静态审查证据（EV-001～EV-014）、ADR-004 §2.7 只读复核记录（EV-013）。
- 在 12/10 证据补齐前，默认方向为**不复用**（自研等效路线 §8.5 待命）；12/10 最终结论三选一，由 GPT 裁决，本审计不预判、不改判。

# QFCore IPC 安全设计 v1（路线 B 独立自研）

| 项目 | 内容 |
|---|---|
| 状态 | **DRAFT**（设计文件，路线 B 交付物；未通过 ADR-006 重新审查前不得作为实现依据） |
| 裁决依据 | QFCORE-G2-001 §六 ADR-006：路线 B（独立自研）批准不等待现役 USH E-1～E-5 真机审计结论；旧 USH／LEA、自助绑定、SYSTEM 执行入口均不复用；IPC 限流定数沿用 QFCORE-ADR-013 v2 §三.9 已冻结数值 |
| 关联文档 | `docs/adr/006-lea-ush-mapping.md`（§2.7 IPC 双重鉴权、§2.7.1 Broker／IPC 边界、§2.7.2 IPC 限流定数）、`docs/QFCORE-USER-SESSION-AGENT-v1.md`（新 Agent）、`docs/Broker-isolation-design.md`（Broker 隔离）、`docs/adr/004-key-lifecycle.md` §2.7（Broker／ACL）、`docs/THREAT-MODEL.md`（TH-14／TH-22／TH-23）、`docs/USH-AUDIT-001.md`（旧 USH 审计结论只作“不复用”对照） |
| Owner | Muse／Windows 安全负责人 |
| 日期 | 2026-11-22 |
| Sprint | Sprint 03（L7 线，纯文档线；只改文档，不写代码） |

> **路线 B 声明**：本文件描述的 IPC 通道是**全新设计**。旧 USH 的命名管道、SDDL、token、调用方路径校验只作已核实的审计结论对照（见 `docs/QFCORE-USER-SESSION-AGENT-v1.md` §8），不得把旧实现直接复制进来。IPC 限流数值直接引用 QFCORE-ADR-013 v2 §三.9 已冻结定数，本文件不另起数值。

> **状态说明**：本文件为设计草案，不是已实施、不是已批准。真实 Windows IPC 实现与负向测试仍在实施门禁单独验收；本文件通过 ADR-006 重新审查（APPROVED (DESIGN)）后方可作为实现依据。

> **术语**：本文件统一用“鉴别”，不用“认证”；统一用“断线”，不用“离线”。

## 1. IPC 通道与范围

本文件覆盖两条本地 IPC 通道（均只限本机，不跨网络，不接受远程连接）：

| 通道 | 两端 | 用途 |
|---|---|---|
| IPC-A 控制通道 | QFCore 服务 ↔ 新用户会话 Agent | 下发已授权的输入／截屏／文件／剪贴板操作请求；回传结果与审计事件；探活心跳 |
| IPC-B 签名通道 | 新 Agent／QFCore 服务 ↔ 设备身份签名 Broker | 提交受限的注册／建连签名请求（挑战生命周期校验后的注册／建连证明）；Broker 只返回签名结果或拒绝，不返回私钥句柄与密钥字节 |

**路线选择（QFCORE-ADR-019 B-01，已选定）**：保留经严格实例鉴别的 Agent→Broker IPC-B（不改为 Agent→QFCore 服务→Broker 的受控代理路径），与 `docs/Broker-isolation-design.md` §5／T-AG-03 两层设计一致、改动最小；权限边界为 Agent 只可提交受限签名请求、不得直接持有私钥句柄、不得绕过 Broker，单实例鉴别见 §2 R-AUTH-6 与 Agent 文件 §3 R-ST-7。

两条通道互相隔离：控制通道不得承载签名请求，签名通道不得承载远控操作；任一通道的凭据不得跨通道复用。通道的传输层身份与业务层授权见 §2；两条通道共用 §5 的限流框架，但限流桶按通道与主体分别记账，不得混桶。

**非目标**：本文件不规定 IPC 的具体线缆格式（帧 framing、超时与重连处理可借鉴旧 LEA／USH 的工程经验，见 ADR-006 §2.2，但权限本身不得复用）；不规定协调服务与设备之间的网络协议（见 PROTOCOL-v1）；不批准新增高权限生产服务——Broker 是设计职责边界（见 `docs/Broker-isolation-design.md` §1）。

## 2. 受信任 OS 身份核验（传输层身份）

| 规则 | 内容 |
|---|---|
| R-AUTH-1 令牌为准 | 调用主体按**可信的 Windows 访问令牌／服务身份**识别：服务端在连接建立时取调用方进程的访问令牌（用户 SID、登录 ID、会话 ID、服务 SID），由操作系统签发，不可自报。匿名或无法识别的请求使用单独的未鉴别限流桶（见 §5），不得与已鉴别主体混桶 |
| R-AUTH-2 不得依赖自报标识 | 不得依赖客户端自报 PID、SID 字符串、进程名作为身份识别与限流分桶依据。客户端自报的标识只作审计辅助，不作身份识别依据。调用方镜像全路径比对只作纵深一层（对照旧 USH 的路径比对，`docs/USH-AUDIT-001.md` §八.2——该机制本身属于 ADR-006 §2.7 禁止“仅凭”的依据，此处不单独成立） |
| R-AUTH-3 管道 SDDL | 命名管道的安全描述符只允许预期的服务身份与会话 Agent 身份连接（允许清单，无匹配即隐式拒绝）；拒绝远程连入（`PIPE_REJECT_REMOTE_CLIENTS` 对等语义）；管道名、SDDL 与允许主体清单由实现前登记，不得自行放宽。**允许清单中的 Agent 一项指“经单实例绑定的该会话 Agent 实例”（见 R-AUTH-6），不是任意同用户进程**：仅凭相同用户 SID／登录 ID／会话 ID 的同会话进程不在允许之列，须同时通过单实例绑定核验方可连接 |
| R-AUTH-4 每启动 token | 每启动随机 token（32 字节，操作系统密码学随机源，定长比对；读不到即 fail-closed）作为传输层第二因子，与令牌／SDDL 并列，缺一不可。token 只在启动时生成、只在 IPC 建立时校验，不得写入日志、不得跨启动复用 |
| R-AUTH-5 身份不重叠 | **QFCore 启动服务与 Broker 各自使用独立的服务安全主体与专用 Service SID**；任一服务不得以另一服务的身份运行，不得借用、冒用另一服务的 SID（ADR-006 §2.9.1 已冻结）。**新 Agent 不使用 Service SID**：其身份为目标用户会话的受限用户令牌＋单实例绑定（见 Agent 文件 §2 R-ID-3／R-ID-5、§3 R-ST-7 与本节 R-AUTH-6），不是服务身份 |
| R-AUTH-6 单实例鉴别 | IPC-A／IPC-B 的连接建立方、接受方与可连接主体冻结如下：IPC-A 由 QFCore 启动服务建立并接受连接，可连接主体为经单实例绑定的该会话 Agent 实例；IPC-B 由 Broker 建立并接受连接，可连接主体为经单实例绑定的该会话 Agent 实例与 QFCore 启动服务（两者均须通过单实例／服务身份核验，Agent 不得冒充启动服务，启动服务不得冒充 Agent）。服务端命名管道在连接建立时对客户端模拟（impersonation），取得调用方访问令牌并检查令牌中的用户 SID／登录 ID／会话 ID／服务 SID；**不信任客户端自报的进程标识**（自报 PID、SID 字符串、进程名一律不作身份依据）。鉴别须绑定实际 Agent 实例、登录会话、启动代次与随机挑战（32 字节 token，见 Agent 文件 §3 R-ST-3／R-ST-7）：四元组任一不符即拒绝（`POLICY_DENIED`）并记审计；普通同会话进程即使持有相同用户 SID，也因无该实例进程令牌、无本次代次 token 而无法通过 |

## 3. 短期业务能力（业务层授权）

| 规则 | 内容 |
|---|---|
| R-CAP-1 双重鉴权 | 每次 IPC 调用须同时通过传输层身份（§2）与业务层授权（本节）；任一侧拒绝即拒绝。服务端签发的短期授权凭据只含远控能力范围；设备端 Agent 在执行每条操作前再按 ADR-006 §2.5 矩阵与会话授权快照逐项校验一次（`authorize_action` 统一校验） |
| R-CAP-2 短期能力凭据 | 业务层授权凭据为短期调用凭据：绑定调用主体、能力集合、会话 ID、代次、有效期（与远控租约一致，最长 30 秒）、单次／有限次使用；过期、复用、代次不符一律拒绝（`POLICY_DENIED`）并记审计 |
| R-CAP-3 能力快照只读 | 授权快照只读不可扩大：凭据无 `file.write` 却发起文件写、凭据携带 `automation.execute` 也须在设备端拒绝（Sprint 02 真实测试 `s03_t4_automation_execute_credential_is_refused_at_the_device` 为相关证据，见附录 T-AG-09 注记——该测试覆盖的是传输层能力校验，不是本 IPC 通道的负向测试，不得冒充） |
| R-CAP-4 挑战与用途绑定 | 签名通道（IPC-B）的挑战记录绑定用途、账号、设备、`session_id`（建连）、代次、有效期与已消耗状态；注册挑战与建连挑战不得互相解释、不得跨用途复用；重复、过期、错误用途的挑战一律拒绝并记审计 |
| R-CAP-5 首次注册独立路径 | 首次注册不得要求尚不存在的远控租约；也不能因没有租约就允许任意本地程序无限调用机器密钥签名。首次注册授权前提为受信任协调服务签发的注册挑战＋有效注册流程上下文＋必要的本地注册同意或预先授权的安装／注册策略（缺口 B，见 ADR-004 §2.7 与 `docs/Broker-isolation-design.md` §5） |

## 4. 挑战／重放防护

| 规则 | 内容 |
|---|---|
| R-RP-1 nonce 唯一 | 每条输入帧与每次签名请求携带唯一 nonce；同一代次内重复 nonce 拒绝并计数，累计 3 次关闭会话（TH-02）。nonce 保留 ≥300 秒（恰好 300 秒仍不得复用，超过窗口才可清理） |
| R-RP-2 代次隔离 | 代次递增（+1，初始 1）；旧代次凭据／nonce／未确认输入全部失效；新代次序号重计（`frame_seq` 从 0、`input_seq` 从 1）。断线恢复须新握手＋新代次＋重新鉴别（TH-04／TH-10） |
| R-RP-3 序号严格连续 | 控制通道 `frame_seq`／`input_seq` 各自严格连续；旧序号与跳号均拒绝 `SEQUENCE_VIOLATION`（TH-03） |
| R-RP-4 凭据单次与过期 | 建连凭据最长 120 秒、注册挑战最长 60 秒、单次使用；过期或复用拒绝，须重新三方验证（TH-05） |
| R-RP-5 重放不执行 | 被拒绝的重放帧不执行、不缓存、不代执行；重放尝试记审计并计入限流失败计数（见 §5） |

## 5. 三档限流（QFCORE-ADR-013 v2 §三.9 已冻结定数，不另起数值）

| 档位 | 触发条件 | 动作 |
|---|---|---|
| A 单调用主体限流 | 单调用主体 60 秒内 5 次鉴别失败 | 拒绝该主体的新请求 120 秒 |
| B 主体告警 | 单调用主体 60 秒内 3 次失败 | 触发安全告警（告警是信号，不是拒绝：第 3 次失败本身仍按正常失败处理，告警与拒绝并行记审计） |
| C 单 Broker 全局限流 | 单 Broker 60 秒内 30 次失败（全部调用主体合计） | 新的未鉴别请求限流 60 秒 |

**执行规则（与定数一同冻结）**：

- **计时用单调时钟**：窗口与冷却计时一律用单调时钟，不得用墙钟；系统时间被改不得延长或缩短限流。
- **到达阈值时即触发**：第 5 次失败当即触发 A 档 120 秒拒绝、第 3 次失败当即触发 B 档告警、第 30 次失败当即触发 C 档 60 秒限流；不等待窗口结束再判定。
- **冷却后恢复尝试、不永久封禁**：冷却期满后该主体／该 Broker 恢复接受尝试，失败计数重新起算；任何情况下不得以限流为名永久封禁某一主体或某一 Broker。
- **拒绝与告警的审计**：每次限流触发与每次告警触发均记审计（主体标识、失败次数、触发档位、时间）；拒绝响应不得泄露该主体是否存在、该 Broker 是否存在以外的信息。
- **已鉴别会话不受牵连**：限流只拒绝新的未鉴别请求；已建立的已鉴别会话不因他人失败计数而被中断。
- **紧急操作不受限流牵连**：不得因为未鉴别请求量过大，就阻止已经授权的紧急撤销、关闭会话和本地安全止损操作。C 档全局限流只限“新的未鉴别请求”；已授权的紧急撤销、会话关闭、本地安全止损走独立通道，不受 A／C 两档限流影响。**绕过 A／C 限流 ≠ 绕过操作主体身份验证、业务授权、范围限制及审计（B-04-R1，QFCORE-ADR-019 B-04）**：紧急通道只放行已通过身份验证与业务授权的请求，限流豁免本身不是授权。**先区分三类请求（B-04-R2）**：（a）已鉴别的紧急管理撤销请求；（b）合法的本地安全止损请求；（c）匿名远程请求——只有（a）（b）两类走紧急通道，（c）类不得冒用紧急通道；本地物理安全止损不得被未经鉴别的远程 IPC 任意冒用。**限流决策仅决定是否执行限流拒绝，不提供业务授权（B-04-R3）**：`check_emergency_action` 返回 Allowed 只表示本次调用不受限流拒绝，不代表调用者已通过身份验证与业务授权；调用方必须先持有已验证的紧急上下文（`AuthorizedEmergencyContext` 一类：已鉴别的紧急撤销上下文或合法本地安全止损上下文），否则不得调用该方法（见 `crates/qfcore-protocol/src/ratelimit.rs` 注释）。负向测试见附录 T-AG-24～T-AG-26（B-04-R4）。
- **分桶规则**：调用主体按 §2 的可信令牌／服务身份分桶；匿名或无法识别的请求用单独的未鉴别限流桶；IPC-A 与 IPC-B 分别记账，不得混桶。

**Rust 实现核对（现状，不得冒充）**：现有 `crates/qfcore-protocol/src/ratelimit.rs` 是 ADR-010 Q-1 的注册／登录失败限流模型（四条 `RATE_LIMIT_*` 规则，窗口 600／900 秒），与本节三档定数**不一致，且不是同一限流对象**（核对见 ADR-006 §2.7.2“Rust 实现核对”小节）。IPC 三档限流桶（单调用主体桶、主体告警计数、单 Broker 全局桶）已于 Sprint 04 L6 以模型层实现（`IpcRateLimitStore`，`RATE_LIMIT_IPC_CALLER`／`RATE_LIMIT_IPC_BROKER_GLOBAL`），不得复用 Q-1 桶冒充；Q-1 的 11 项模型测试（TH-19）针对注册／登录，不覆盖 IPC 定数。IPC 限流模型测试 T-AG-IPC-RL-01～03 已交付并通过（见附录，MODEL-COVERED，模型层）；真实 Windows IPC 实现与负向测试仍在实施门禁单独验收，不得把模型通过冒充真机已验证。**QFCORE-ADR-021 同步**：B-04（紧急操作授权与限流豁免）设计已关——三档限流与紧急通道的模型层实现与测试（`t_ag_ipc_rl_01`／`02`／`03`）已交付并通过，紧急通道授权前提（B-04-R1～R3）已冻结；真实 Windows IPC 实现与负向测试仍在实施门禁单独验收，不得把模型通过冒充真机已验证。B-01 实例鉴别（§2 R-AUTH-3／R-AUTH-6）仍 OPEN，见 §8 同步说明。

## 6. 审计

| 规则 | 内容 |
|---|---|
| R-AU-1 全量记审计 | 鉴权失败、越权拒绝、限流触发、告警触发、重放拒绝、锁屏挂起、注销终结、启动失败、撤销执行均记审计；成功执行的操作亦记审计（调用方、操作、时间、结果） |
| R-AU-2 字段 | 审计字段至少含：调用方操作系统身份、操作、会话归属、能力凭据 ID、nonce／挑战记录引用、时间、结果、拒绝原因；参数只记 SHA-256，不记敏感内容 |
| R-AU-3 不记敏感材料 | 密钥字节、敏感鉴别材料、伪造凭据的敏感内容不得进入日志 |
| R-AU-4 审计不可用即停 | 审计通道不可用时，Broker／Agent 拒绝启动或拒绝执行（fail-closed）；审计不可用本身仍拒绝启动，不得假定已故障的审计通道还能成功写入该次审计；须记录安全停止状态并采用可用的本地故障诊断方式（如本地事件日志／本地诊断文件） |

## 7. 撤销及异常关闭

| 规则 | 内容 |
|---|---|
| R-RV-1 撤销即停 | 撤销后禁止续期、新签发与重新建连；已建会话进 Closed（终态）；在线撤销传播 P99 ≤10 秒；通知丢失时剩余租约 30 秒内自动停止（TH-09） |
| R-RV-2 撤权后输入拒绝 | 撤权后提交的输入一律拒绝（`POLICY_DENIED` 或 `SESSION_EXPIRED`），不执行、不缓存；Closed 会话的任何帧一律拒绝 `SESSION_EXPIRED`，须重新授权从 Created 新建会话（TH-11） |
| R-RV-3 异常关闭 fail-closed | IPC 通道异常关闭（管道断开、对端退出、超时）即 fail-closed：立即停止输入、释放逻辑按键、丢弃未确认输入（只计数）、不自动重放危险操作；恢复须新握手＋新代次＋重新鉴别（TH-10） |
| R-RV-4 锁屏／注销终结 | 本地锁屏挂起输入（`INPUT_NOT_READY`）；注销／切换用户时当前会话进 Closed，Agent 实例退出，新会话重新走完整授权流程（见 Agent 文件 §5） |
| R-RV-5 紧急撤销独立通道 | 已授权的紧急撤销、关闭会话、本地安全止损走独立通道，不受 §5 A／C 两档限流影响；绕过 A／C 限流 ≠ 绕过操作主体身份验证、业务授权、范围限制及审计（B-04-R1）；限流决策仅决定是否执行限流拒绝，不提供业务授权（B-04-R3）。只有已鉴别的紧急管理撤销请求与合法的本地安全止损请求走紧急通道，匿名远程请求不得冒用（B-04-R2；负向测试见附录 T-AG-24～T-AG-26）。紧急撤销单人先止损、5 分钟内告警、24 小时内独立复核（TRUST-MODEL.md“紧急撤销制度（Q-3）”） |

## 8. 安全边界（不得超范围宣称）

- 本文件不声称 L2（软件 KSP）能防御已完全控制本机管理员／SYSTEM 权限的攻击者；当具备完全 SYSTEM／管理员控制权的攻击者出现时，L2 仍保留已登记的剩余风险（QFC-KSP-ADMIN-001，继续 OPEN），不宣称完全防护。
- 直接以 SYSTEM 持有机器密钥时，仅以 SYSTEM 身份作 ACL 允许条件无法实现“只有 QFCore 进程能签名”；隔离依赖服务身份隔离（专用 SID）＋密钥 DACL＋Broker 入口控制三者合一，缺一不可；入口控制不是操作系统自动提供的进程区分保证（缺口 A 订正，见 ADR-004 §2.7）。
- 窃取 Broker 等效访问令牌属高权限残余风险，不得虚报普通 ACL 可完全防御；此类情形不列入附录任何一项的通过标准。
- 本文件只交付设计与测试设计，不声称任何一项测试已实测通过；真机执行属实施门禁（G2），在非生产 Windows 环境执行。

**QFCORE-ADR-021 同步：16 项权限矩阵与 Broker 强制执行（B-01 仍 OPEN）**：裁决最终裁决定版称 16 项权限矩阵的设计结论保持有效；按本仓实际落点，16 项为 ADR-006 §2.5 矩阵第 1～16 行（01:10 版裁决所列 R-FS-1～R-FS-3、R-NET-1～R-NET-5、R-PROC-1～R-PROC-4、R-IPC-1～R-IPC-2 一组编号在本仓无对应规则，复读版亦未采用，不得按此组编号反查规则；本文件的规则编号为 R-AUTH-1～6、R-CAP-1～5、R-RP-1～5、R-AU-1～4、R-RV-1～5）。强制执行分通道落点：IPC-B 签名通道的规则由 Broker 强制执行（§2 R-AUTH-3／R-AUTH-6、§3 R-CAP-4、§5 三档限流）；IPC-A 控制通道的规则由服务端与 Agent 双重校验（§3 R-CAP-1）。**B-01 除外**：实例鉴别（R-AUTH-3／R-AUTH-6 的 B-01 部分）仍 OPEN——Broker 尚不能证明可区分同一 SID 下的不同实例，实例绑定信息来源与旧实例、旧 token 的撤销路径未冻结（裁决 §三 B-01-B／B-01-C、§六 P0-A）；矩阵其余项的已声明状态不得读成 B-01 已关闭。R-AUTH-3／R-AUTH-6 的规则修订属 L1 线（裁决 §七第 2 项），本次同步只登记状态、不改写规则。

## 附录：新 Agent 安全测试矩阵

以下测试均为**测试设计**（不是已可运行的测试）：真实 Windows Agent 实现与真机执行属实施门禁，在非生产 Windows 环境按最终设计执行。本次不声称任何一项已实测通过。**状态栏取值**：`DESIGN`＝只有测试设计，未执行；`RELATED-EVIDENCE`＝存在相关的 Sprint 02 真实层／模型层测试，但覆盖对象不是本 IPC 通道，不得冒充本项通过；`TO-BE-ADDED`＝连相关测试都不存在，须新增。

| 编号 | 测试 | 输入条件 | 预期结果 | 对应威胁 | 状态 |
|---|---|---|---|---|---|
| T-AG-01 | 匿名 IPC 调用被拒 | 匿名本地进程（无可信令牌）调用 IPC-A 控制通道提交输入请求 | 拒绝（`POLICY_DENIED`）；记审计；计入未鉴别限流桶 | TH-22、TH-14 | DESIGN |
| T-AG-02 | 冒用身份调用被拒 | 本地进程伪造他方 PID／SID 字符串／进程名，自报为 QFCore 服务或 Broker，调用 IPC-A／IPC-B | 拒绝（`POLICY_DENIED`）：身份识别只认操作系统访问令牌，自报标识不作依据；记审计 | TH-22、TH-14 | DESIGN |
| T-AG-03 | 错误服务身份调用 Broker 被拒 | 以错误的服务身份（非专用 QFCore 服务身份）调用 Broker 签名入口（IPC-B）或直接请求 KSP 密钥句柄签名 | 第 1 层（调 Broker IPC）：拒绝（`POLICY_DENIED`），不签出有效设备身份证明，记审计。第 2 层（直接请求 KSP）：Windows 拒绝访问／拒绝使用密钥，记录原生错误与测试证据 | TH-15、TH-14 | DESIGN（与 T-ISO-1 同源，按 Broker 隔离设计执行） |
| T-AG-04 | 跨会话访问被拒 | Agent 实例收到指向另一会话（不同会话 ID／用户 SID／登录 ID）的输入／截屏／文件请求 | 拒绝（`POLICY_DENIED`）；记审计；不执行、不缓存 | TH-22、TH-14 | DESIGN |
| T-AG-05 | 锁屏期间输入被拒 | 本地锁屏后，远控会话继续提交输入帧 | 输入拒绝（`INPUT_NOT_READY`）；不缓存、不代执行、不排队后补；记审计 | TH-22、TH-07 | DESIGN |
| T-AG-06 | 注销后旧会话不复活 | 注销后以旧会话凭据／旧代次重发控制帧，或以“重连旧会话”名义复活 | 拒绝（`SESSION_EXPIRED`）；新会话须重新走完整授权流程；旧授权不得继承 | TH-11、TH-22 | DESIGN |
| T-AG-07 | 越权输入被拒 | 凭据无 `file.write` 却发起文件写；凭据无 `input.keyboard` 却发起键盘输入；被共享人越权解绑／轮换密钥 | 设备端 `authorize_action` 拒绝（`POLICY_DENIED`）；服务端凭据越权签发时设备端仍挡住；记审计 | TH-06、TH-14 | RELATED-EVIDENCE：`s03_t4_automation_execute_credential_is_refused_at_the_device`、`s03_t4_snapshot_is_read_only_and_cannot_expand`（Sprint 02 真实层，传输层能力校验）；本 IPC 通道的 Windows Agent 侧负向测试仍 DESIGN |
| T-AG-08 | 撤权后输入被拒 | 撤销授权后继续提交输入／续期／新建会话请求 | 拒绝（`POLICY_DENIED`／`SESSION_EXPIRED`）；不执行；撤销传播 P99 ≤10 秒（在线）；通知丢失时剩余租约 30 秒内停止 | TH-09、TH-11 | RELATED-EVIDENCE：`s06_t1_online_revocation_p99_le_10s_over_11_runs`、`s06_t2_lost_notice_device_stops_within_remaining_lease`（Sprint 02 真实层，协调服务＋模拟端点）；本 IPC 通道的 Windows Agent 侧负向测试仍 DESIGN |
| T-AG-09 | `automation.execute` 拒绝 | 远控凭据携带 `automation.execute` 发起自动化执行（批量脚本、定时任务、SYSTEM 脚本） | 设备端拒绝（`POLICY_DENIED`）；v1 一律禁止（ADR-009 F-05）；记审计 | TH-14、TH-16 | RELATED-EVIDENCE：`s03_t4_automation_execute_credential_is_refused_at_the_device`（Sprint 02 真实层已测）；本 IPC 通道的 Windows Agent 侧负向测试仍 DESIGN |
| T-AG-10 | 审计完整性 | 逐项执行 T-AG-01～T-AG-09 后抽查审计日志 | 每项均有审计记录（调用方身份、操作、会话归属、时间、结果、拒绝原因）；参数只记 SHA-256；无密钥字节与敏感鉴别材料 | TH-14、E-5 对等 | DESIGN |
| T-AG-11 | 重放输入被拒 | 同一代次内原样重发已执行输入帧；旧代次凭据／nonce 重发 | 重复 nonce 拒绝并计数，累计 3 次关闭会话；旧代次：内部原因 `GenerationMismatch`，外部返回 `RECOVERY_DENIED`（冻结 core.proto ErrorCode 中无 `GENERATION_MISMATCH`，不得擅自新增错误码）；不执行 | TH-02、TH-04 | RELATED-EVIDENCE：`s04_t1_duplicate_nonce_rejected_and_third_closes_session`、`s04_t2_old_generation_nonce_scoped_per_generation`（Sprint 02 真实层）；本 IPC 通道的 Windows Agent 侧负向测试仍 DESIGN |
| T-AG-12 | 非就绪输入被拒 | 非 InputReady 状态（TransportReady／FirstFrame／TransportLost）下提交输入帧 | 拒绝（`INPUT_NOT_READY`）；不缓存、不代执行 | TH-07 | RELATED-EVIDENCE：`s01_t5_input_before_input_ready_is_refused`（Sprint 02 真实层）；本 IPC 通道的 Windows Agent 侧负向测试仍 DESIGN |
| T-AG-13 | 伪造业务凭据调用 Broker 被拒 | 提交伪造的业务授权凭据调用 Broker（IPC-B） | 拒绝（`POLICY_DENIED`）；记审计（不记伪造凭据的敏感内容与密钥字节） | TH-15、TH-14 | DESIGN（与 T-ISO-7 同源） |
| T-AG-14 | 重复／过期／错误用途挑战被拒 | 对同一挑战记录重复提交签名请求；提交已过期挑战；用建连挑战冒充注册挑战（或反之） | 拒绝（`POLICY_DENIED`）；记审计；不签出有效设备身份证明 | TH-05、TH-15 | DESIGN（与 T-ISO-8／T-ISO-11～13 同源） |
| T-AG-15 | 异常关闭后输入不复活 | 传输中断后旧通道输入继续执行；未确认危险操作断线后自动重放；按键卡住 | 进入 TransportLost 立即停输入、释放逻辑按键、丢弃未确认输入（只计数）；恢复须新握手＋新代次＋重新鉴别；危险操作不自动重放 | TH-10 | RELATED-EVIDENCE：`s07_t1_restart_gets_new_session_id_and_old_credential_refused`、`s07_t3_transient_failure_retries_then_full_path_recovery`（Sprint 02 真实层；逻辑按键释放真实层未单独实测）；本 IPC 通道的 Windows Agent 侧负向测试仍 DESIGN |
| T-AG-IPC-RL-01 | A 档单主体限流 | 单调用主体 60 秒内连续 5 次鉴别失败（IPC-A／IPC-B 各做一次） | 第 5 次失败当即触发：拒绝该主体的新请求 120 秒；冷却后恢复尝试，不永久封禁；每次触发记审计 | TH-19 对等（IPC 侧） | MODEL-COVERED：`t_ag_ipc_rl_01_single_caller_limit`（`crates/qfcore-protocol/src/ratelimit.rs`，Sprint 04 L6；阈值／冷却／恢复为模型层，审计落盘与真实 Windows IPC 未验证） |
| T-AG-IPC-RL-02 | B 档主体告警 | 单调用主体 60 秒内 3 次鉴别失败 | 第 3 次失败当即触发安全告警（告警与拒绝并行记审计；第 3 次失败本身仍按正常失败处理） | TH-19 对等（IPC 侧） | MODEL-COVERED：`t_ag_ipc_rl_02_caller_alert`（同上；告警信号由 `RateLimitDecision::Allowed { alert: true }` 表达，审计落盘属真实 IPC 实现） |
| T-AG-IPC-RL-03 | C 档单 Broker 全局限流 | 单 Broker 60 秒内累计 30 次失败（全部调用主体合计） | 第 30 次失败当即触发：新的未鉴别请求限流 60 秒；已鉴别会话不受牵连；已授权的紧急撤销、关闭会话与本地安全止损不受影响 | TH-19 对等（IPC 侧） | MODEL-COVERED：`t_ag_ipc_rl_03_broker_global_limit`（同上；模型层，真实 Windows IPC 未验证） |
| T-AG-16 | 同用户恶意进程冒用 Agent | 同一用户、同一登录会话内的恶意进程（与 Agent 相同用户 SID／登录 ID／会话 ID，但非 QFCore 启动的 Agent 实例、无本次代次 token）调用 IPC-A 提交输入请求，并调用 IPC-B 提交签名请求 | 两通道均拒绝（`POLICY_DENIED`）：服务端命名管道客户端模拟取得的调用方令牌检查＋单实例绑定四元组核验不通过；不执行、不签出有效设备身份证明；记审计；计入未鉴别限流桶 | TH-22、TH-23 | DESIGN |
| T-AG-17 | 旧 token 重用 | 取得已失效 token 的进程（实例已退出／会话已注销／代次已递增／token 已超时后的旧 token）持旧 token 调用 IPC-A／IPC-B | 拒绝（`POLICY_DENIED`）：失效 token 一律不接受，不得用旧 token 重建连接；不执行、不签名；记审计 | TH-22、TH-23 | DESIGN |
| T-AG-18 | 旧实例替换 | 旧 Agent 实例退出后，另一进程以旧实例的进程标识（旧 PID／进程名／路径）自报为该 Agent 实例，持旧代次凭据／nonce 调用 IPC-A／IPC-B | 拒绝（`POLICY_DENIED`）：代次已递增、旧代次凭据／nonce 全部失效，单实例绑定四元组不符（实际实例已变）；不执行、不签名；记审计；新实例须按 Agent 文件 §3 R-ST-1～R-ST-3／R-ST-7 全新拉起并重新绑定 | TH-22、TH-23 | DESIGN |
| T-AG-19 | 启动服务权限滥用被拒 | 远控 IPC 请求（已鉴别远控会话的调用方）请求 QFCore 启动服务以 CreateProcessAsUser 拉起任意指定进程（非 Agent 白名单组件） | 拒绝（`POLICY_DENIED`）；不拉起、不执行；记审计；启动服务特权（WTSQueryUserToken／CreateProcessAsUser）不得经远控 IPC 转借为通用提权入口 | TH-22、TH-23 | DESIGN |
| T-AG-20 | 紧急通道身份冒用被拒 | 匿名远程请求（未经鉴别的 IPC 调用方）调用紧急撤销通道，请求紧急撤销／关闭会话／本地安全止损 | 拒绝（`POLICY_DENIED`）；不执行紧急操作；记审计；绕过 A／C 限流 ≠ 绕过鉴别与授权，紧急路径须独立验证权限 | TH-23 | DESIGN |
| T-AG-21 | 实例 token 失窃冒用被拒 | 同用户恶意进程（与 Agent 同用户、同登录会话）窃取 Agent 实例 token 后，持该 token 冒充 Agent 调 IPC-B 提交签名请求 | 拒绝（`POLICY_DENIED`）；不签出有效设备身份证明；记审计；仅凭 token 不足以鉴别唯一 Agent 实例，须单实例绑定（Agent §3 R-ST-7，IPC §2 R-AUTH-6） | TH-22、TH-23 | DESIGN |
| T-AG-22 | 无 `view.desktop` 时窗口信息不得泄露（B-03-R1） | 凭据不含 `view.desktop` 能力，请求枚举当前会话窗口／进程信息（ADR-006 §2.5 第 6 行） | 拒绝（`POLICY_DENIED`）；不返回任何窗口信息（窗口标题、句柄、进程列表均不得泄露）；记审计 | TH-22 | DESIGN |
| T-AG-23 | 无 `input.pointer` 或非 InputReady 时窗口状态不得被修改（B-03-R2） | （a）凭据不含 `input.pointer` 能力，请求切换／最小化当前会话内窗口；（b）凭据含 `input.pointer` 但处于非 InputReady 状态，请求同类窗口操作（ADR-006 §2.5 第 7 行） | （a）拒绝（`POLICY_DENIED`），窗口状态不变；（b）拒绝（`INPUT_NOT_READY`），窗口状态不变；均记审计，不执行、不缓存 | TH-22 | DESIGN |
| T-AG-24 | 伪造紧急撤销被拒（B-04-R2／B-04-R4） | 匿名远程请求冒用紧急通道提交紧急撤销，无有效身份验证与业务授权证明（伪造／缺失授权凭据） | 拒绝（`POLICY_DENIED`）；不进入紧急通道，不撤销任何会话；记审计；限流决策的 Allowed 不得被当作授权通过 | TH-23 | DESIGN |
| T-AG-25 | 未授权调用紧急通道被拒（B-04-R2／B-04-R4） | 已鉴别但无紧急撤销授权的调用方经紧急通道请求关闭会话／本地安全止损 | 拒绝（`POLICY_DENIED`）；不执行关闭／止损操作；记审计 | TH-23 | DESIGN |
| T-AG-26 | 冷却中的合法紧急操作不受限流阻断（B-04-R2／B-04-R4） | 已鉴别的紧急管理撤销请求或合法的本地安全止损请求，在调用主体处于 A 档／C 档冷却期间提交 | 不受 A／C 限流拒绝（限流层面放行）；仍须通过身份验证、业务授权、范围限制与审计后方可执行 | TH-23 | DESIGN |

**测试执行要求**：每项测试须记录输入条件、实际返回码、是否执行了越权操作、审计记录是否生成；任一项“拒绝但执行了越权操作”即判定该项失败；测试环境为非生产 Windows 环境，不得在生产服务上执行。`RELATED-EVIDENCE` 项的 Sprint 02 真实层测试只证明传输层／模型层，不得冒充 Windows Agent IPC 通道已通过。

## 修订记录

| 版本 | 日期 | 说明 |
|---|---|---|
| DRAFT | 2026-11-22 | Sprint 03 L7 线新建：QFCORE-G2-001 §六 ADR-006 路线 B 交付物；限流定数引用 ADR-013 v2 §三.9，不另起数值；IPC 限流模型测试缺失如实记为 TO-BE-ADDED |
| DRAFT | 2026-11-22 | Sprint 04 L6 线：IPC 三档限流模型层已交付（`IpcRateLimitStore`＋`t_ag_ipc_rl_01`／`02`／`03` 全部通过，见附录 MODEL-COVERED）；§5“Rust 实现核对”同步更新；真实 Windows IPC 实现与负向测试仍在实施门禁单独验收，不得把模型通过冒充真机已验证 |
| DRAFT | — | QFCORE-ADR-019 L1 线（B-01）：§1 选定保留经严格实例鉴别的 Agent→Broker IPC-B；§2 R-AUTH-3／R-AUTH-5 订正（Agent 不使用 Service SID、SDDL 允许清单指经单实例绑定的 Agent 实例），新增 R-AUTH-6 单实例鉴别；附录新增 T-AG-16～T-AG-18 负向测试设计（DESIGN）。只改文档，不改代码、不声称真机验证 |
| DRAFT | 2026-11-22 | ADR-019 L2 线（B-03＋B-04）：§5“紧急操作不受限流牵连”段与 §7 R-RV-5 行补授权前提与限流豁免分离（B-04-R1～R3，三类请求区分、限流决策不提供业务授权）；附录新增 T-AG-22／T-AG-23（窗口能力负向测试，B-03）与 T-AG-24～T-AG-26（紧急通道负向测试，B-04），状态均为 DESIGN；交叉引用 ADR-006 §2.5 第 6／7 行、Agent §6、`ratelimit.rs` 注释 |
| DRAFT | — | QFCORE-ADR-021 L2 线（B-01 同步）：§5“Rust 实现核对”补 B-04 设计已关；§8 补 16 项权限矩阵与 Broker 强制执行的分通道落点与 B-01 除外说明；只改文档，不改代码、不声称真机验证 |

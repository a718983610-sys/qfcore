# Sprint 02 模块准入表（Day 0 前置核对 P-1～P-4）

> **性质**：Day 0 核对文档，只做核对与记录，不改代码、不改任何 verdict、不批准任何真实中继上线、不碰生产 / 3.0 / GitLab；零新增费用。
>
> **核对基线**：GitHub Free 私有仓库 `a718983610-sys/qfcore`，`origin`；`main` 为 `f429bf9`（冻结，未动）；工作分支 `feat/s02-day0`，分自 `feat/s02-auth @ b20c9ad`；本表编写时工作区 HEAD 为 `b20c9ad`（其祖先含 G1 审查提交 `2230e6e`）。
>
> **依据**：QFCORE-G1-001 正式裁决全文（`hidden_files/gpt-g1-ruling-20261122-full.md`）、Sprint 02 任务书（`hidden_files/sprint-02-taskbook-20261121.md`）、传输库选型评审（`hidden_files/transport-library-selection-review-20261121.md`，28,455 字节，SHA-256 `c136a5b75147651d6607a4c6cc098007538f7b60afc19e0f9f942c4dd164b645`——已实测与任务书 §6 所载一致）、仓库 `docs/` 下实际文件状态（逐项 grep 核对，见各行“仓库实证”）。
>
> **任务书基线数字已过期**：任务书 §0 所写 HEAD `1963ee5`、测试 112/112、周期 11/27–12/03 均已作废；实际当前 HEAD `2230e6e`、测试 **163/163**；周期按取消按期口径作废，做完即推进、不排期。本表一律以 G1 裁决实测值为准。
>
> **总口径（G1 裁决原文）**：Day 0 的 P-1～P-4 前置证据本次 G1 附件没提供——**批准的是准入资格，不是替未核实项签 PASS**。本表逐项核对后，不满足的只阻塞其依赖的实际操作，在准入表中明确标出，不得替未核实项签 PASS。

## 0. G1 结论（P-2 总览）

| 项 | 结论 |
|---|---|
| 裁决编号 | QFCORE-G1-001 |
| 正式结论 | **PARTIAL DESIGN GO / FULL G1 NO-GO** |
| 12 项设计审查 | **10 APPROVED (DESIGN)／2 OPEN／0 REJECTED**（04 ADR-005、05 ADR-006 仍 OPEN） |
| Rust 模型和契约 | 163/163 通过（G1 裁决实测值；本表编写时未在本 HEAD 上重跑，重跑见质量门与 Actions 证据） |
| GitHub Actions | 4/4 Job 成功（运行 44965596135，HEAD `1c21243`；后续两次提交为纯文档，G1 口径：CI-PASS @ `1c21243` + DOC-ONLY-DIFF-VERIFIED，不得写成“Actions 已在 `2230e6e` 运行通过”） |
| 真实网络与撤销传播 | 仍为 **0/12、0/17** |
| 正式发布／集成门 | NO-GO（分支保护与独立发布控制仍有未关闭风险；QFC-BRANCH-001 仍 OPEN） |
| 可启动模块 | S-01～S-07 GO；S-08 拆为 **S-08A GO、S-08B BLOCKED**（等 ADR-005）；涉及 USH 复用的部分一律暂缓（等 ADR-006） |
| APPROVED 的含义 | 仅为设计批准（DESIGN），不是已实施；真实实现与真实网络验收属 G2 及后续门禁，不得以设计批准冒充已实现 |

## 1. P-1：12 项设计审查 verdict 逐项核对

逐项对照仓库 `docs/` 实际文件状态。裁决编号与核查要点引自 `docs/SPRINT-01-GATE-2026-11-26.md` §2.1（G1 定稿映射表）；“仓库实证”栏为本次 Day 0 在工作区实测 grep 的结果。

| # | 审查对象 | 正式 verdict | 裁决编号与来源 | 仓库实证（本次核对） | Sprint 02 准入 |
|---|---|---|---|---|---|
| 01 | PROTOCOL-v1 | **APPROVED (DESIGN)** | QFCORE-ADR-015（第二轮针对性再审，基线 `b4580ef`；裁决全文 SHA-256 前 8 位 `f1a4623f`） | `docs/PROTOCOL-v1.md` 首页登记“01 已 APPROVED (DESIGN)”；F-01～F-06、U-14、次版本协商三条限制已写入 §3／§3.1 | GO（对应 S-01、S-02、S-04） |
| 02 | ADR-003 序列化 | **APPROVED (DESIGN)** | QFCORE-ADR-016（第三轮针对性再审，基线 `19ac28d`；裁决全文 SHA-256 `38f609196c9bb8c05bc1e9b065607a2f3d6eba6cfead446aa03b46a3c02317a4`） | `docs/adr/003-serialization.md` 状态行登记 APPROVED (DESIGN)；V-01～V-13、§2.10.2a 六步流程已写入；黄金字节向量脚本已入仓 `crates/qfcore-protocol/tests/golden-vectors/` | GO（对应 S-01、S-02、S-03）。附加条件：跨语言互通仍 OPEN（S-04），真实生成代码与恶意字节测试留 G2 |
| 03 | ADR-004 密钥生命周期 | **APPROVED (DESIGN)** | QFCORE-ADR-016（同 02 裁决） | `docs/adr/004-key-lifecycle.md` 状态行登记 APPROVED (DESIGN)；Q-11-9 六项全部 PASS (DESIGN)；QFC-KSP-ACL-001 记 DESIGN_CLOSED / G2_NOT_VERIFIED；设备算法已决 ECDSA P-256 + SHA-256（ADR-011），Ed25519 只留服务端签发 | GO（对应 S-03、S-08A）。附加条件：真实 ACL 配置、未授权密钥使用拒绝、Windows↔Rust 互通留 G2；**QFC-KSP-TPM-001 继续独立 OPEN / NOT_TESTED**（2026-12-10 复查），TPM 硬件保证不得宣称已验证 |
| 04 | ADR-005 传输分界 | **OPEN** | 未改判（QFCORE-ADR-013 v2 提前复核仍 OPEN；11/24 针对性再审未改判） | `docs/adr/005-transport-boundary.md` 多处登记继续 OPEN；OPEN 原因：中继最终选型未定、传输层与应用层职责分离 §2.8 已补但选型未闭合 | **BLOCKED**（对应 S-08B；S-01 正式 QUIC／中继接入亦依赖 04，见 §2） |
| 05 | ADR-006 LEA／USH | **OPEN** | 未改判 | `docs/adr/006-lea-ush-mapping.md` 登记继续 OPEN；E-1～E-5 仍全部 NOT_EVIDENCED（`docs/USH-AUDIT-001.md`）；QFC-USH-AUDIT-001 进行中；IPC 限流数值已由 ADR-013 v2 §三.9 冻结，但该冻结不改变 05 OPEN | **BLOCKED**（涉及 USH 复用的全部内容一律暂缓；两条关闭路线见 G1 裁决 Q3：路线 A 有限复用须 E-1～E-5 全过，路线 B 独立自研须 ADR-006 设复用为禁止路径；第三条路线——未审完旧 USH 就复制权限敏感实现或复用 LEA SYSTEM 入口——不批准） |
| 06 | ADR-007 断线重授权 | **APPROVED (DESIGN)** | QFCORE-ADR-014（针对性再审，基线 `f9d02fa`；裁决全文 SHA-256 前 8 位 `ffb7053c`） | `docs/adr/007-disconnect-reauth.md` 状态行登记 APPROVED (DESIGN)，关闭日期 2026-11-22；G-13 已修复（`RECOVERY_DENIED` 仅用于永久拒绝） | GO（对应 S-01、S-04、S-05、S-07） |
| 07 | DEVICE-REGISTRATION-AUTH-v1 | **APPROVED (DESIGN)** | QFCORE-ADR-013 v2 §二（07）（2026-11-22 提前正式复核） | `docs/DEVICE-REGISTRATION-AUTH-v1.md` 登记 APPROVED (DESIGN)；Q-1 四桶表已写入“限流”一节（见 §4）；11 项模型测试已有证据 | GO（对应 S-01、S-03）。附加条件：真实签名与密钥权限留 G2；真实服务限流压测进 G2 |
| 08 | SESSION-AUTHORIZATION-v1 | **APPROVED (DESIGN)** | QFCORE-ADR-013 v2 §二（08） | `docs/SESSION-AUTHORIZATION-v1.md` 登记 APPROVED (DESIGN)；六计时器、续签发起方、签发与撤销流程已写入并有模型测试 | GO（对应 S-01、S-03、S-05、S-06） |
| 09 | TRUST-MODEL | **APPROVED (DESIGN)** | QFCORE-ADR-013 v2 §二（09） | `docs/TRUST-MODEL.md` 登记 APPROVED (DESIGN)；Q-2 已写入“共享权限（Q-2）”一节，Q-3 已写入“紧急撤销制度（Q-3）”一节（见 §4）；`automation.execute` v1 一律禁止 | GO（对应 S-06）。附加条件：T-04 保留 MODEL-PARTIAL，不得升级 MODEL-COVERED |
| 10 | STATE-MACHINE-CONTRACT | **APPROVED (DESIGN)** | QFCORE-ADR-014（同 06 裁决） | `docs/STATE-MACHINE-CONTRACT.md` 登记 APPROVED (DESIGN)；U-13/U-14/U-06/U-15 已消除；一致性测试 14 项通过 | GO（对应 S-02、S-05、S-07） |
| 11 | AUTH-REVOCATION-TEST-PLAN | **APPROVED (DESIGN)** | QFCORE-ADR-013 v2 §二（11） | `docs/AUTH-REVOCATION-TEST-PLAN.md` 登记 APPROVED (DESIGN)；T-01～T-17：模型已覆盖 12、模型部分 5、设计文字 0；真实网络 0/17；新增 T-18 为 DESIGN／NOT_IMPLEMENTED | GO（对应 S-04、S-06、S-07）。附加条件：真实网络 0/17，T-18 未执行 |
| 12 | THREAT-MODEL | **APPROVED (DESIGN)** | QFCORE-ADR-013 v2 §二（12） | `docs/THREAT-MODEL.md` 登记 APPROVED (DESIGN)；TH-01～TH-18 10 字段齐全，无一填 PASS；TH-14/TH-16 为 NOT_IMPLEMENTED | GO（对应全部 S 项威胁映射）。附加条件：每个负向用例须挂 TH 编号；无对应威胁登记的测试不计入 G2 证据 |

**P-1 结论：通过。** 12 项逐项核对与门禁文件 §2.1 一致：**10 APPROVED (DESIGN)／2 OPEN（04 ADR-005、05 ADR-006）／0 REJECTED**，无新改判、无仓库实证矛盾。OPEN 项只阻塞其依赖的实际操作（§2），不阻塞其他无依赖工作。

## 2. P-2：G1 结论与可启动模块清单核对

| 模块 | 依赖审查对象（verdict） | 准入结论 | 执行边界与附加条件（G1 裁决 Q2 原文口径） |
|---|---|---|---|
| S-01 真实握手 | 01、02、06、08（全部 APPROVED） | **GO** | 可建设真实握手收发、双向身份鉴别、版本协商；在受控传输适配器下测试。正式 QUIC／中继接入仍依赖 ADR-005（04 OPEN）。实验通道先用本地回环 TCP 起步（见 §3），QUIC 适配器属 Sprint 03 |
| S-02 真实帧解析 | 01、02、10（全部 APPROVED） | **GO** | 实现 4 字节长度前缀、真实 Protobuf 解析、未知字段拒绝；执行 V-01～V-13，必须先验证长度再分配缓冲区 |
| S-03 凭据签发验签 | 02、03、08（全部 APPROVED） | **GO** | 分离服务端 Ed25519／COSE 与 Windows 设备 P-256／ES256；测试签发、验签、kid、轮换及 ACL，不得使用生产私钥 |
| S-04 持久重放保护 | 01、06、11（全部 APPROVED） | **GO** | 完成一次性凭据消耗、持久 nonce 去重、重启后不可重放；数据库写入与凭据消费必须具有明确的原子性保证 |
| S-05 单调时钟 | 06、08、10（全部 APPROVED） | **GO** | 实现有效期、租约、重试与超时。明确进程重启及系统重启时的时间基准处理，不得借重启延长租约 |
| S-06 真实撤销传播 | 08、09、11（全部 APPROVED） | **GO** | 可用独立协调服务与模拟端点实现撤销传播；验证新签发拒绝、续期拒绝和失联兜底，不得接入现役账号授权。涉未决部分按“默认拒绝”写死（见 §4） |
| S-07 进程重启恢复 | 06、10、11（全部 APPROVED） | **GO** | 验证旧会话安全终止、旧代次及旧凭据拒绝；失去安全状态后以新 session_id 建立新会话，不得自动恢复原控制权 |
| S-08A 设备密钥非导出证明 | 03（APPROVED）、12（APPROVED）；不依赖 04 | **GO** | 已获批准的 ADR-004 不依赖中继选型，可立即在隔离 Windows 环境实现并测试：P-256 持久建钥、重新打开、签名、Rust 验签、公钥提取、导出拒绝、服务身份和 Broker 越权拒绝。范围限定为**软件 KSP（L2）**路线——`docs/adr/004-key-lifecycle.md` §2.8 B.5 登记四次真机实测已证明软件 KSP P-256 路线；**TPM（L1）部分不在 S-08A 内**，QFC-KSP-TPM-001 仍 OPEN / NOT_TESTED，不得宣称 TPM 硬件保护已验证 |
| S-08B 假中继／MITM 安全测试 | 04（OPEN） | **BLOCKED** | 等待 ADR-005 完成传输与透明中继安全设计批准，并具备受控实验拓扑后，再运行真实攻击测试。S-08 总体验收仍是 NOT_VERIFIED，但 S-08A 无需因 S-08B 受阻而停工 |
| 涉及 USH 复用的部分 | 05（OPEN） | **BLOCKED** | 一律暂缓，待 12/10 正式复用结论（REUSE_APPROVED／REUSE_WITH_REWORK／REJECT_REUSE）后再审；或走独立自研路线 B |

**P-2 结论：通过（附一项同步缺口）。** G1 结论 QFCORE-G1-001（PARTIAL DESIGN GO / FULL G1 NO-GO）与可启动模块清单核对一致。但发现一处**未同步缺口**：G1 裁决 §五要求门禁文件 `docs/SPRINT-01-GATE-2026-11-26.md` §2.3 将 S-08 拆为 S-08A／S-08B，而该文件当前 §2.3 仍为单行 S-08“暂缓（依赖 04 ADR-005 仍 OPEN；待 12/03 选型门禁后再审）”，未体现 S-08A 可启动。**本表以 G1 裁决的拆分为准**（S-08A GO、S-08B BLOCKED）；门禁文件的同步修订属 G1 收尾项，不在本 Day 0 任务范围内，记为 OPEN 同步项，不得把门禁文件旧表述当作 S-08A 仍暂缓的依据。

## 3. P-3：传输库选型评审结论归档核对

| 核对项 | 结论 | 证据 |
|---|---|---|
| 评审文件归档 | **通过** | `hidden_files/transport-library-selection-review-20261121.md`，28,455 字节，SHA-256 `c136a5b75147651d6607a4c6cc098007538f7b60afc19e0f9f942c4dd164b645`，与任务书 §6 所载完全一致；任务书 §6 已引用该评审结论 |
| 第一实现 | **quinn 0.11.12**（锁定确切版本接入） | 评审 §一、§三 3.1；`docs/TRANSPORT-RELAY-SELECTION-v1.md` §十四核对一致（推荐 quinn 0.11.12） |
| 指定回退 | **s2n-quic 1.91.0**，仅当 quinn 在 Sprint 02/03 出现无法修复的阻塞时切换，切换面限定在 transport 适配器内部 | 评审 §一、§三 3.3、§七 R-1；`docs/TRANSPORT-RELAY-SELECTION-v1.md` §十四核对一致 |
| s2n-quic 1.91.0 存在性 | **已证实存在，但仓库内文件仍写旧疑问——记为 OPEN 同步项，不得签 PASS** | GPT 已独立核实 1.91.0 确实存在，2026-10-14 发布（G1 裁决 Q3）；但仓库内 `docs/TRANSPORT-RELAY-SELECTION-v1.md` §13.1 仍写“本轮检索直接证实 1.86.0 与 1.92.0 存在，未直接命中 1.91.0”，并列为 §十一未闭合项 6。G1 裁决 §五已要求该文件按核查证据订正；订正尚未落仓。正式接入时仍应核对包校验和、是否被撤回及锁定依赖 |
| 0-RTT 硬线 R-0 | **评审文件内已定，但仓库内无任何落地——记为 OPEN 缺口，不得签 PASS** | 评审 §四 4.2（R-0）：v1 控制通道禁用 0-RTT，S-01 须含 0-RTT 负向用例。本次 grep 实测：`docs/TRANSPORT-RELAY-SELECTION-v1.md`、`docs/PROTOCOL-v1.md`、`docs/adr/005-transport-boundary.md` 三文件内 “0-RTT” 出现次数均为 **0**。即 R-0 目前只存在于评审文件（hidden_files），未写入任何仓库文档。S-01 实现时须按任务书 §6 执行该负向用例；R-0 落仓（ADR-005 或选型文件）之前，不得声称仓库已冻结该硬线 |
| S-01 实验通道 | **本地回环 TCP 起步；QUIC 适配器属 Sprint 03** | 任务书 §3 S-01 与 §6：P-3 归档后 S-01 按结论调整；未归档时用本地回环 TCP 起步并在报告中写明通道类型。评审 §五步骤 1–2（建 `crates/qfcore-transport`、锁定依赖）为 Sprint 02 实验连通步骤，但 QUIC 适配器完整实现与中继属 Sprint 03（任务书 §1 非目标表）。双进程实验程序经真实套接字通信；内存态单进程调用不计入 Sprint 02 证据 |
| 其他选型结论 | 已归档，供 Sprint 03 引用 | 原生 WebRTC 第一实现 webrtc-rs 0.20.3、TURN 服务 coturn、QUIC 中继模式透明 UDP 数据报转发（终止式中继不进入首版）；Sprint 03 默认 Cubic，BBR 只作对照实验；WebSocket 只作信令和受限网络后备 |

**P-3 结论：有条件通过。** 选型结论本身已归档且 SHA 核对一致，S-01 可按“本地回环 TCP 起步”开工；但两项仓库同步缺口（1.91.0 存在性订正未落仓、R-0 未落仓）只阻塞其依赖的实际操作——即**不得以仓库已冻结的名义写 QUIC 生产路径、不得在 QUIC 适配器实现中断言 R-0 已落仓**；不阻塞 S-01 回环 TCP 起步与 S-02～S-07 的无依赖工作。

## 4. P-4：ADR-010 裁定的 Q-1～Q-3 去向记录核对

| 待决项 | ADR-010 裁定去向（2026-11-21） | 落在仓库文档的具体位置（本次逐项核对） | 状态 |
|---|---|---|---|
| Q-1 注册与登录失败限流阈值 | 限流四桶定数（见下表）＋七条安全规则冻结 | `docs/DEVICE-REGISTRATION-AUTH-v1.md`“限流（QFCORE-ADR-010 §三 Q-1 正式定数，2026-11-21 裁决）”一节；登记见 `docs/SPRINT-01-GATE-2026-11-26.md` §2.5 Q-1 行；威胁台账 TH-19（见该文件头注）；模型测试 11 项已完成（`crates/qfcore-protocol/src/ratelimit.rs` 9 项＋契约一致性测试 2 项） | **已裁定并已落仓**。真实服务限流压测进 G2，未实测前不得声称限流已在线上验证 |
| Q-2 共享用户细粒度授权例外 | **v1 无例外**：不允许突破最小权限矩阵的特殊例外；默认仅 `view.desktop`，其余须所有者逐项显式授予；`clipboard.write`、`file.write`、`automation.execute`、设备解绑、密钥轮换、SYSTEM／UAC 一律禁止授予；持续共享最长 7 天；每次会话仍需独立短期凭据＋最长 30 秒租约 | `docs/TRUST-MODEL.md`“共享权限（Q-2，QFCORE-ADR-010 §三）”一节（全文）；`docs/SESSION-AUTHORIZATION-v1.md`“能力范围”一节（Q-2 摘要，指向 TRUST-MODEL 全文）；`docs/AUTH-REVOCATION-TEST-PLAN.md` §“共享权限”条目与 T-04 对应；登记见门禁文件 §2.5 Q-2 行 | **已裁定并已落仓**。T-04 保留 MODEL-PARTIAL（共享用户解绑／密钥轮换无 Session 模型对应操作），不得升级 MODEL-COVERED |
| Q-3 管理员紧急撤销是否双人复核 | 普通高风险管理变更要求双人复核；**紧急撤销允许单名有权管理员先行止损，再在 24 小时内接受独立复核**；5 分钟内向预设安全通知渠道发出告警（通知失败不撤销已生效的阻断）；超时未复核标记 `REVIEW_OVERDUE` 并升级告警，绝不自动恢复已撤销权限；紧急单人操作严格限于撤销会话／设备密钥／签发密钥／账号访问授权，不得借紧急名义新增授权、提权、重新绑定、恢复已撤销权限或查看用户屏幕 | `docs/TRUST-MODEL.md`“紧急撤销制度（Q-3，QFCORE-ADR-010 §三）”一节（制度全文＋审计字段清单）；`docs/SESSION-AUTHORIZATION-v1.md`“签发与撤销流程”一节（Q-3 摘要，制度全文见 TRUST-MODEL）；`docs/AUTH-REVOCATION-TEST-PLAN.md` §九新增用例 T-18（紧急撤销专项测试计划，DESIGN／NOT_IMPLEMENTED）；登记见门禁文件 §2.5 Q-3 行 | **已裁定并已落仓（制度层）；执行层 OPEN**。T-18 尚未执行；TRUST-MODEL 注明“核查流程设计 11 月 26 日前提交”——该日期表述按取消按期口径已作废，核查流程设计本身仍未提交，记为 OPEN，不得签 PASS |

**Q-1 四桶定数（ADR-010 §三，已冻结，逐项与仓库表核对一致）：**

| 场景 | 触发阈值 | 冷却时间 | 告警阈值 |
|---|---|---|---|
| 设备注册挑战失败：同一设备身份＋来源 | 10 分钟内 5 次 | 15 分钟 | 10 分钟内 3 次 |
| 设备注册：同一来源 IP | 10 分钟内 20 次 | 10 分钟 | 10 分钟内 10 次 |
| 登录：同一账号＋来源组合 | 15 分钟内 5 次 | 15 分钟 | 10 分钟内 3 次 |
| 登录：同一来源 IP | 10 分钟内 30 次 | 10 分钟 | 10 分钟内 10 次 |

安全规则（与 `docs/DEVICE-REGISTRATION-AUTH-v1.md`“限流”一节逐项一致）：不得仅凭陌生 IP 猜错就永久冻结账号；现有已鉴别会话不因陌生来源登录猜测自动失效；达阈值后拒绝新尝试并给统一 `Retry-After`，不暴露账号／设备 ID 是否存在；同一代理出口多用户不得因一人错误被永久封禁；反向代理只信任受控入口提供的真实来源信息，不得直接信任客户端 `X-Forwarded-For`；多协调节点须共享一致限流状态；限流不能取代签名验证、身份鉴别或设备所有者确认。

**S-06 实现中的“默认拒绝”写死项：**

- Q-3 未决执行部分（核查流程设计未提交、T-18 未执行）：S-06 不得实现“紧急撤销双人复核流程”或假定复核已就绪；紧急撤销路径在实现中按**默认拒绝**处理——除制度已裁定的单人先行止损语义外，任何涉及“恢复已撤销权限”“撤销撤销记录”的操作一律拒绝，恢复权限必须走独立的新授权或重新绑定流程。
- Q-2：被共享人越权（`clipboard.write`／`file.write`／`automation.execute`／设备解绑／密钥轮换／SYSTEM／UAC）一律拒绝，不得在实现中留例外开关；将来确需开放须另立 ADR。
- Q-1：限流实现未做真实服务压测前，不得声称在线限流已验证；模型测试 11 项只证明模型层。
- 撤销通知丢失兜底：设备端因无法取得新租约而在剩余租约 30 秒内自动停止（任务书 S-06-T2），不得以“通知可能稍后到达”为由延长租约。

**P-4 结论：通过（制度层）／执行层一项 OPEN。** Q-1～Q-3 裁定去向均已记录在案且落仓位置逐项核对一致；唯一 OPEN 为 Q-3 核查流程设计未提交＋T-18 未执行，只阻塞 S-06 中依赖该流程的实际操作，不阻塞 S-06 其他无依赖工作。

## 5. Day 0 前置总判定与阻塞映射

| 前置项 | 结论 | 阻塞范围 |
|---|---|---|
| P-1 12 项 verdict 映射 | **通过** | 无新增阻塞。04／05 OPEN 只阻塞 S-08B 与 USH 复用部分（见 §2） |
| P-2 G1 结论与可启动清单 | **通过（附同步缺口）** | 门禁文件 §2.3 未拆 S-08A／S-08B（OPEN 同步项）；以 G1 裁决拆分为准，不阻塞 S-08A 开工 |
| P-3 传输库选型归档 | **有条件通过** | 1.91.0 存在性订正未落仓、R-0 未落仓：只阻塞“以仓库已冻结名义写 QUIC 生产路径／断言 R-0 已落仓”；不阻塞 S-01 回环 TCP 起步与 S-02～S-07 |
| P-4 Q-1～Q-3 去向 | **通过（执行层一项 OPEN）** | Q-3 核查流程设计未提交＋T-18 未执行：只阻塞 S-06 中依赖该流程的实际操作；S-06 其余部分与 S-01～S-05、S-07、S-08A 可按“默认拒绝”写死后开工 |

**Day 0 总结论：前置核对完成，S-01～S-07 与 S-08A 具备开工资格；S-08B 与 USH 复用部分 BLOCKED。** 本表批准的是准入资格；G2 真实网络验收（M-01～M-12 真实层、AUTH-REV T-01～T-18 真实层）仍为 0，任何真实实现证据缺失时不得记 PASS。

## 6. 本表之外的 G1 收尾同步项（非本 Day 0 任务范围，仅登记）

以下为 G1 裁决 §五要求修订、但不在本次 Day 0 任务书范围内、故本表只登记不执行的项：

1. `docs/SPRINT-01-GATE-2026-11-26.md` §2.3 拆 S-08A／S-08B；§3、§6、页尾删除“到指定日期才启动／检查”的执行要求（只保留提交时间作为历史审计信息）。
2. `docs/TRANSPORT-RELAY-SELECTION-v1.md`：s2n-quic 1.91.0 存在性疑问按 GPT 核查证据订正（见 §3）。
3. `docs/USH-AUDIT-001.md`：同步 E-SB-01 已完成的源码核查和 E-SB-02／03 部分核查，避免历史状态覆盖新证据。
4. `docs/RISK-REGISTER.md`：记录 G1 部分放行（**本表未改该文件，属另一条线负责**）。

## 7. 核对方法与证据口径

- 本表所有 verdict 均以 G1 正式裁决全文与门禁文件 §2.1 定稿映射为准，未用 11/24 审查包 REVIEW 的“建议方向”代替正式裁决。
- “仓库实证”均为本次在工作区 `~/workspace/qfcore-worktrees/s02-day0`（HEAD `b20c9ad`）上实测 grep 的结果；文件不存在或 grep 命中 0 次的项已如实记为缺口，未替未核实项签 PASS。
- 数字口径：163/163、Actions 44965596135（HEAD `1c21243`，4/4 Job 成功）、真实网络 0/12、撤销传播 0/17，均引自 G1 裁决实测值；本表编写时未在当前 HEAD 上重跑测试，重跑证据见质量门与 Actions 运行记录。
- 排期口径：本表不写任何执行日期；文件中残留的旧日期表述（如“11 月 26 日前提交”“12 月 3 日检查”“12 月 10 日复查”）均为历史审计信息或复查点引用，按取消按期口径不作为开始／截止承诺；完成一项、核验一项、立即推进下一项。

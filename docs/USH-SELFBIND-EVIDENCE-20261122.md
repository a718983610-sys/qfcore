# QFCORE-ADR-017｜USH 自助绑定证据初查报告（E-SB-01～07）

- 裁决：QFCORE-ADR-017（2026-11-22），全文见 `~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-ush-key-conflict-ruling-20261122-full.md`
- 专项编号：QFC-USH-SELFBIND-001
- 初查日期：2026-11-22
- 执行线：B 线（证据初查，11/26 检查点）
- 方法：只读核对，不改生产、不花钱、不推断；取不到的记 `NOT_EVIDENCED`
- 基线：QFCore `feat 7744a0b`（`~/workspace/qfcore` 当前 HEAD）；本报告分支 `feat/adr017-evidence`

## 状态一览

| 证据 | 内容 | 状态 | 截止 |
| E-SB-01 | `ush_selfbind.c` 逐行核对 | **已核实**（客户端实现；两项未核实见 §E-SB-01 末尾） | 11/26 |
| E-SB-02 | 服务端 complete／renew 验签及权限映射 | **部分核实**——仅对工作区内一份服务端快照副本核实；**生产服务端 NOT_EVIDENCED** | 11/26 初查 |
| E-SB-03 | 信任域边界（自助绑定公钥能否用作 QFCore 设备身份／远控授权凭据；跨用途验签） | **部分核实**——快照副本内未发现跨用途验签；**生产服务端 NOT_EVIDENCED**，不关闭 | 11/26 初查 |
| E-SB-04 | 生命周期（换用户、重装、解绑、续期、撤销、密钥遗失） | **待 12/10**（本次不做） | 12/10 |
| E-SB-05 | 调用安全（H03 取值范围、锁屏授权、重放防护、服务端地址限制、TLS 校验） | **待 12/10**（本次不做；其中 H03 门与 HTTPS/TLS 的客户端代码事实已在 E-SB-01 中记录，不作 E-SB-05 结论） | 12/10 |
| E-SB-06 | 生产来源（正式发布包用哪份 USH 副本） | **初查 NOT_EVIDENCED**（两份候选副本哈希已登记；生产 2.4.4 包未在工作区找到） | 11/26 初查；12/10 收口 |
| E-SB-07 | 非生产验证（建钥、重复绑定、解绑后拒绝、换用户、锁屏、错误服务端、被撤销凭据重用等负向测试） | **待 12/10**（本次不做；E-1～E-5 真机测试仍全部 NOT_EVIDENCED） | 独立 G2／复用验收 |

结论方向：本次初查未改变 ADR-017 的（c）证据不足。QFCore v1 仍不复用 `"QFR-LEA-DeviceKey"`。

---

## E-SB-01：`ush_selfbind.c` 逐行核对 — 已核实

核对对象：`~/workspace/qfremote/work-recovery241/windows/ush/ush_selfbind.c`
（930 行，SHA-256 `62c58d0f22ab8cc96bca3ca9ab1854ffd7cd08da7bf99dae3014dd2eb96ab714`，44,647 字节）
对照头文件：`~/workspace/qfremote/work-recovery241/windows/ush/ush_selfbind.h`
（41 行，SHA-256 `07a8521a0e8964c7efafb4d5e8fe5faa2958c1b98b5efa2e20958375bb11c67b`）

### 1. 建钥

| 核对项 | 函数／行号 | 结论 |
| 密钥名 | `#define SB_KEY_NAME`，`ush_selfbind.c:20` | `L"QFR-LEA-DeviceKey"`，与裁决一致 |
| 算法 | `sb_open_device_key`，`ush_selfbind.c:140-141` | `NCryptCreatePersistedKey(hProv, &hKey, NCRYPT_ECDSA_P256_ALGORITHM, SB_KEY_NAME, 0, 0)`：ECDSA P-256 持久密钥 |
| 密钥库 | `sb_open_device_key`，`ush_selfbind.c:128` | `NCryptOpenStorageProvider(&hProv, MS_KEY_STORAGE_PROVIDER, 0)`；打开／创建调用的 flags 全为 `0`（`ush_selfbind.c:130, 140-141`）。全文件 grep `NCRYPT_MACHINE_KEY_FLAG`、`NCRYPT_OVERWRITE_KEY_FLAG` 均为 0 命中：**未设置机器密钥标志**，按 CNG 调用语义为当前 Windows 用户密钥库（用户级），非机器级 |
| 用户／机器标志 | 同上 | 用户密钥库；机器密钥标志缺席（代码事实，非推断） |
| 密钥用途 | `sb_open_device_key`，`ush_selfbind.c:143-145` | 创建后仅设置 `NCRYPT_KEY_USAGE_PROPERTY = NCRYPT_ALLOW_SIGNING_FLAG`（只许签名）；未设置解密／密钥交换用途 |
| 持久化 | `sb_open_device_key`，`ush_selfbind.c:151` | `NCryptFinalizeKey(hKey, 0)`：持久化完成，密钥常驻用户密钥库 |
| 重开 | `sb_open_device_key`，`ush_selfbind.c:130-135` | 先 `NCryptOpenKey(hProv, &hKey, SB_KEY_NAME, 0, 0)`；成功即复用既有密钥；仅当返回 `NTE_NO_KEY` 且 `create=1` 时新建（`ush_selfbind.c:137`） |
| 建钥调用点 | `sb_device_pubkey`，`ush_selfbind.c:160` | `sb_open_device_key(&hKey, 1)`：取公钥时不存在即创建。签名路径 `sb_device_sign`（`ush_selfbind.c:193`）用 `create=0`：不存在即失败，绝不新建。注销路径注释（`ush_selfbind.c:784`）与实现一致 |

### 2. 签名

| 核对项 | 函数／行号 | 结论 |
| 哈希 | `sb_device_sign`，`ush_selfbind.c:200-203` | `BCryptOpenAlgorithmProvider(BCRYPT_SHA256_ALGORITHM)`＋`BCryptHashData`＋`BCryptFinishHash`：SHA-256，32 字节摘要 |
| 签名算法 | `sb_device_sign`，`ush_selfbind.c:204-206` | `NCryptSignHash(hKey, NULL, hash, 32, sig, 64, &cbSig, 0)`；注释（L204）与实现一致：ECDSA P-256，输出 IEEE P1363 格式 `r\|\|s` 64 字节，`cbSig != 64` 即失败；输出标准 base64 |
| 规范串 complete | `sb_cmd_deliver`，`ush_selfbind.c:455-461` | `qfr-lea-selfbind-v1\n<account_id>\n<device_id裸形>\n<ticket>\n<challenge>\n<nonce>\n<device_pubkey>\n<expires_at>`；`device_id` 先经 `sb_bare_device_id` 去 `node//` 前缀（`ush_selfbind.c:113-118`，调用处 L449） |
| 规范串 renew | `sb_cmd_renew`，`ush_selfbind.c:656-661` | `qfr-lea-selfbind-v1-renew\n<account_id>\n<device_id裸形>\n<key_id>\n<nonce>\n<timestamp>`；nonce 与时间戳与 HTTP header 共用同一份（注释 L650） |
| 规范串 deregister | `ush_selfbind_deregister`，`ush_selfbind.c:836-840`；常量定义 L223 | `qfr-lea-deregister-v1\n<account_id>\n<device_id裸形>\n<nonce>\n<timestamp>` |
| nonce | `sb_random_nonce`，`ush_selfbind.c:97-106` | 16 字节 `BCryptGenRandom(BCRYPT_USE_SYSTEM_PREFERRED_RNG)`，base64url；`sb_nonce_valid`（L117-131）校验 8..128 位 `[A-Za-z0-9_-]` |
| 签名调用点 | `sb_cmd_deliver` L467；`sb_cmd_renew` L667；`ush_selfbind_deregister` L846 | 三处均复用 `sb_device_sign`，同一私钥、同一 P1363 编码 |

### 3. 导出策略

| 核对项 | 函数／行号 | 结论 |
| 公钥导出 | `sb_device_pubkey`，`ush_selfbind.c:162-169` | `NCryptExportKey(hKey, 0, BCRYPT_ECCPUBLIC_BLOB, ...)`：仅导出公钥；解析为 65 字节未压缩点 `0x04\|\|X\|\|Y`（L174-184），标准 base64 上报服务端 |
| 私钥导出 | 全文件 grep | **无任何私钥导出调用**（无 `BCRYPT_ECCPRIVATE_BLOB`／`NCRYPT_PKCS8_PRIVATE_KEY_BLOB` 等）。但注意：这只证明本模块不导出私钥 |
| Export Policy | 全文件 grep `NCRYPT_EXPORT_POLICY_PROPERTY`／`NCRYPT_ALLOW_EXPORT_FLAG`／`NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG` | **0 命中：代码从未设置导出策略属性**。因此私钥是否可导出**未核实**——本文件既不能证明不可导出，也不能证明可导出；不得从“未设置”推断默认值 |
| 删除路径（CNG 密钥） | 全文件 grep `NCryptDeleteKey` | **0 命中：本模块没有任何删除 CNG 设备密钥的代码路径**。`sb_cmd_clear`（L580-590）只删凭据文件＋元数据文件；`ush_selfbind_deregister`（L793-906）只调服务端注销＋本地不删密钥 |

### 4. 凭据存储（DPAPI）

| 核对项 | 函数／行号 | 结论 |
| DPAPI 保护对象 | `sb_credential_store`，`ush_selfbind.c:347-357` | `CryptProtectData(..., L"QFR-LEA credential", NULL, NULL, NULL, 0, ...)`，flags 为 0（当前用户默认）。保护的是服务端 complete 返回的 **LEA Key 明文 JSON**（`{"key","key_id","expires_at"}`，组装处 L533-541），**不是 CNG 私钥材料**——私钥始终留在 CNG 密钥库内，从不进入 DPAPI 文件 |
| DPAPI 解开 | `sb_credential_load`，`ush_selfbind.c:359-379` | `CryptUnprotectData`，flags 0 |
| 文件位置 | `sb_lea_dir_w` L40-48；`SB_CRED_FILE`／`SB_META_FILE` L22-23 | `%ProgramData%\QFR\LEA\ush-credential.bin`（DPAPI 密文）与 `%ProgramData%\QFR\LEA\ush-credential.json`（元数据明文：key_id／expires_at／binding_epoch／device／account／设备名／平台／server_base，L381-404 写读，L397-404 删） |
| 凭据删除 | `sb_cred_delete`／`sb_meta_delete`，`ush_selfbind.c:397-404` | 仅 `DeleteFileW` 删上述两个文件；CNG 密钥保留（见 §3） |
| 响应 data | `sb_cmd_deliver` L570-573；头文件 L8-9 | 返回 data 只含 `key_id`／`expires_at`／`binding_epoch`，不含 Key 明文 |

### 5. 传输与调用门（客户端代码事实，供 E-SB-05 参考，不作其结论）

- `sb_https_post`（`ush_selfbind.c:253-332`）：`server_base` 必须以 `https://` 开头（L262），否则拒绝；`WinHttpOpenRequest` 带 `WINHTTP_FLAG_SECURE`（L294）；全文件无任何证书忽略标志。默认服务端 `https://app.qfremote.top`（L21）；`server_base` 参数可覆盖（`sb_cmd_deliver` L443-446，`sb_cmd_renew` L642-645）。
- H03 token 门在调用方 `ush.c`（非本文件）：`ush.c:329-345` 解析通过后、执行前校验 `ush_token`；自助绑定四命令分流在 `ush.c:372-377`（`USH_CMD_SELFBIND*`，枚举见 `ush_json.h:37-40`）。头文件（`ush_selfbind.h:14-16`）称“自助命令不做 UI、不进会话门（锁屏也能链接／吊销／续期），但调用方须先过 H03 token 门；本模块不验 token”——该描述与 `ush.c` 实现一致。
- 注销红线：`ush_selfbind_deregister`（L793-906）永不读 `ush-credential.bin`、永不发送 Key 明文、永不新建密钥（`create=0`）、best-effort 失败不阻断卸载；返回码 0=已接受／1=noop／2=失败。

### 6. E-SB-01 未核实项

- **私钥导出策略未核实**：代码未设置 `NCRYPT_EXPORT_POLICY_PROPERTY`；CNG 默认导出策略不在本文件证据范围内，须 Windows 真机或微软文档核对（E-SB-07 范围），不得推断。
- **多用户／重装后密钥行为未核实**：代码只证明密钥位于当前用户密钥库；同一机器不同 Windows 用户是否各持不同密钥实例、重装／注销用户后密钥能否重开，均须真机验证（E-SB-04／07 范围）。
- **真机行为未核实**：本文件为源码静态核对，未在 Windows 真机编译运行（E-SB-07）。

---

## E-SB-02：服务端 complete／renew 验签及权限映射 — 部分核实（快照副本），生产 NOT_EVIDENCED

### 核对到的服务端源码（快照副本）

- `~/workspace/qfremote/meshcentral-dual-channel-server/server/ext/lea/lea-core.js`
  （3,342 行，SHA-256 `7e1adcbf8bf9f724c94648bb1814f32821b6bcee779112ba46759707c0b5b172`，MD5 `7e3e74215adc6d70016f6a78d5f50d10`）
- `~/workspace/qfremote/meshcentral-dual-channel-server/server/ext/lea/lea-routes.js`
  （1,566 行，SHA-256 `ffb5b7d31a2f92c1448da6c8b77586afcb178ab9caac8a8f9fb6ba978de2eee2`）
- 目录时间戳 2026-11-18。**这是一份工作区快照副本，不是已验证的生产服务端代码。**

### 生产服务端未取得的证据（NOT_EVIDENCED）

- 同一工作区内另有两份 `lea-core.js` 均**不含任何自助绑定代码**：
  - `~/workspace/qfremote/t02-hotfix-s11-impl-20261121/evidence/production-copy-20261121/lea-core.js`（1,530 行，grep `selfBind|self-bind` 0 命中；目录时间戳 2026-11-20，名为 production-copy）
  - `~/workspace/qfremote/t02-hotfix-phase2-20261121/staging/lea/lea-core.js`（1,778 行，0 命中）
- 工作区内未找到 2.4.4 生产服务端的权威来源（`repo-release240/server` 内 grep `selfBind|self-bind` 0 命中；`server-backups/` 只有 meshcentral-data tar 包，未拆验）。
- 因此：以下 E-SB-02／E-SB-03 的服务端结论**只适用于上述 meshcentral-dual-channel-server 快照副本**；生产服务端是否运行同一份代码、是否部署了自助绑定路由，**NOT_EVIDENCED**。

### complete（快照副本内已核实）

- 路由：`lea-routes.js:1533`，`POST /api/lea/v1/self-bind/complete` → `handleSelfBindComplete`（L1065-1091）。**无控制台会话要求**（注释 L1066-1067：“只许 USH 调用，无控制台会话要求，USH 不是浏览器”）；只认票据＋设备签名。
- 核心：`completeSelfBind`（`lea-core.js:1703-1760`）：
  - 票据校验（L1710-1721）：格式须 `sbt_` 前缀；票据须存在、未消费、未过期、账号／设备／nonce 与存量票据一致；否则分别抛 `QFR_TICKET_INVALID`／`QFR_TICKET_REUSED`／`QFR_TICKET_EXPIRED`／`QFR_TICKET_MISMATCH`。
  - 验签（L1723-1729）：`selfBindVerifySignature`（L1689-1701）——`selfBindParseDevicePubkey`（L1677-1687）只认 65 字节未压缩点（首字节 `0x04`），转 P-256 JWK；签名须为 64 字节 P1363，经 `ecdsaP1363ToDer`（L1644-1656）转 DER 后 `crypto.verify('sha256', ...)`。规范串 `selfBindCompleteSigningBytes`（L1632-1639）为 `qfr-lea-selfbind-v1\n<account_id>\n<device_id>\n<ticket>\n<challenge>\n<nonce>\n<device_pubkey>\n<expires_at>`，与客户端 `ush_selfbind.c:455-461` 逐字段一致（challenge／expires_at 取服务端存量值，不用客户端传值，注释 L1722-1723）。`device_id` 先 `bareNodeId` 归一化（L1706）。
  - 公钥登记（TOFU，L1733-1737）：验签通过后，把客户端上报的 `device_pubkey` 写入绑定记录 `bindings[deviceId].device_pubkey`（同时更新 `device_name`／`platform`）。注意：该写盘包在 `try/catch` 内、失败静默忽略；**无绑定记录时不新建绑定，且 complete 仍继续执行**——即公钥登记依赖登录时已建立的绑定记录，complete 本身不新建绑定。
  - 权限映射（D4，L1739-1746）：若账号尚无授权（`!hasGrant(accountId)`），调用 `grantMuse(accountId, accountId, {})` 自动建立授权（注释：“不含 dangerous”），并记审计 `lea-selfbind-granted`。即：**一次成功的 complete 可在账号无授权时为其建立 `muse.execute` 授权**。
  - 发放凭据（L1744-1757）：`generateKey(accountId, { device_scope: deviceId, scopes: ['muse.execute'], expires_in_days: 90, self_bind: true, confirmMethod: 'self-bind' })`；常量 `SELFBIND_KEY_DAYS = 90`（L93）。返回 `{ key, record, binding_epoch }`，Key 明文仅本次响应返回一次。
- 票据签发（前置门）：`issueSelfBindTicket`（L1569-1620）要求设备已绑定到该账号且 `ACTIVE`（L1588-1593），否则 `QFR_LEA_NOT_BOUND`；路由层 `handleSelfBindIssue`（`lea-routes.js:1042-1044`）要求控制台会话（`consoleAuth`）。速率限制：同设备 5 秒内不重复签发、每（账号，设备）未消费票据 ≤5（L1595-1606）；票据 `sbt_`＋32 字节随机，challenge 16 字节随机，TTL 300 秒（`SELFBIND_TICKET_TTL_S = 300`，L92；`SELFBIND_TICKET_PREFIX = 'sbt_'`，L91）。

### renew（快照副本内已核实）

- 路由：`lea-routes.js:1535`，`POST /api/lea/v1/self-bind/renew` → `handleSelfBindRenew`（L1099-1140）。Bearer Key 鉴权（`bearerAuth`，L1101）；`X-QFR-Timestamp` 须与 body `timestamp` 严格相等（L1111-1113）。
- 核心：`renewSelfBindKey`（`lea-core.js:1770-1833`）：
  - Key 须存在、为 `self_bind`、在效、`device_scope` 与 `device_id` 一致（L1776-1787）。
  - 时间戳须在 ±60 秒内（`SELFBIND_RENEW_SKEW_S = 60`，L99）；nonce 8..128 位 `[A-Za-z0-9_-]`（L1790-1792）；重放防护说明（L1793-1798）：nonce 去重由路由层 Bearer 鉴权做，设备签名把 nonce＋timestamp 入串。
  - 绑定须 `ACTIVE`、归属该账号、且存有 `device_pubkey`（L1794）；账号须仍有授权，否则 `QFR_GRANT_REVOKED`（L1797-1799）。
  - 验签（L1800-1816）：用**绑定记录存量公钥**验签规范串 `selfBindRenewSigningBytes`（L1763-1769）：`qfr-lea-selfbind-v1-renew\n<account_id>\n<device_id>\n<key_id>\n<nonce>\n<timestamp>`，与客户端 `ush_selfbind.c:656-661` 一致。
  - 续期窗口：仅到期前 7 天内可续（`SELFBIND_RENEW_WINDOW_MS = 7*24*3600*1000`，L94），过早 409 带 `renewable_at`；续期延长 90 天（`SELFBIND_RENEW_DAYS = 90`，L95）。成功后更新 `expires_at`，Key 明文不变。
- 注销（`deregisterDevice`，L2224-2283；路由 `lea-routes.js:1337-1382, 1522`）：用绑定记录或注销墓碑中的存量公钥验签 `qfr-lea-deregister-v1` 规范串；成功后删绑定、写墓碑（`deregistered.json`，含 `device_pubkey`，L2279）；注释称“Key 不动”（`lea-routes.js:49`）。
- 吊销：`revokeSelfBindKey`／`revokeAllSelfBindKeys`（L1862-1891）只限 `self_bind` Key，走控制台会话。

### E-SB-02 未核实项（NOT_EVIDENCED）

- 生产服务端运行的 `lea-core.js`／`lea-routes.js` 是否与上述快照一致（或是否根本未部署自助绑定）：**NOT_EVIDENCED**（见本节开头两份无自助绑定代码的副本）。
- 服务端数据文件（bindings／keys／grants／tickets 台账）的实际内容与线上状态：未取到，只读核对未覆盖。
- `generateKey`／`hasGrant`／`grantMuse`／`admit` 的完整实现：本次只核对了自助绑定函数体与调用点，未逐行审查授权与准入全链（属 E-SB-03／ADR-006 范围）。

---

## E-SB-03：信任域边界 — 部分核实（快照副本），生产 NOT_EVIDENCED，不关闭

核对方法：在上述快照副本 `lea-core.js`（3,342 行）内全文 grep `device_pubkey`，并核对每一处命中所在的函数。

### 已核实（快照副本内）

`device_pubkey` 在 `lea-core.js` 内全部命中如下（除注释 L257／L1625／L1629 外）：

| 行号 | 位置 | 用途 |
| L1693, L1700 | `selfBindVerifySignature` | complete 验签：用客户端本次上报的公钥验签 |
| L1708, L1725 | `completeSelfBind` | 取客户端上报公钥、验签 |
| L1736 | `completeSelfBind` | TOFU：存入绑定记录 |
| L1794, L1801 | `renewSelfBindKey` | 取绑定记录存量公钥、验签续期 |
| L2251-2252, L2255-2256, L2279 | `deregisterDevice`／墓碑 | 取绑定记录或墓碑存量公钥验签注销；墓碑保存公钥 |

**未发现跨用途验签（快照副本内）**：`device_pubkey` 未出现在信封验签（`envelopeSigningBytes`／验签，L784-870，验签用 LEA Key 凭据）与远控准入／admit 相关代码中；grep 未命中任何以设备公钥建立远控会话、签署 LEA 信封或绕过 Broker 的调用点。

**但存在一条间接授权链（快照副本内已核实，须如实记录）**：

1. 票据签发须控制台会话＋设备已绑定（`issueSelfBindTicket` L1588-1593；`handleSelfBindIssue` L1042-1044）。
2. 持票据＋设备私钥签名调 complete，可换得 90 天 `scopes: ['muse.execute']` 的 LEA Key（`completeSelfBind` L1744-1752），且账号无授权时 complete 会自动建立 `muse.execute` 授权（L1739-1746，不含 dangerous）。
3. 该 LEA Key（而非设备公钥本身）是后续远控信封签名的凭据。

即：在快照副本内，设备公钥本身不是远控授权凭据，但它是铸造一张远控 Key 的证明要素之一；铸造的前提是控制台会话签发的、5 分钟有效的一次性票据与既存 ACTIVE 绑定。

### 未核实／不关闭的理由（NOT_EVIDENCED）

- 上述结论只适用于 meshcentral-dual-channel-server 快照副本；生产服务端代码未取得，**不能排除生产实现存在不同的身份映射或跨用途验签**。
- `admit`／信封验签全链未逐行审查（本次只做了 `device_pubkey` 全文 grep 的阴性核对）；QFCore 设备身份根（ADR-004）与该 LEA Key 体系的关系仍按 ADR-017 保持 OPEN。
- 因此 E-SB-03 初查结论为：**快照内未发现跨用途验签；生产待证，不关闭**。复用仍 NO-GO。

---

## E-SB-04：生命周期 — 待 12/10

本次不做。登记计划：换用户、重装、解绑、续期、撤销、密钥遗失后，新旧密钥与凭据如何变化。须结合 E-SB-01 已记录的事实（CNG 密钥无删除路径、DPAPI 文件与密钥分离、renew 只认存量公钥）与 E-SB-07 真机测试共同核对。截止 12/10。

## E-SB-05：调用安全 — 待 12/10

本次不做。登记计划：H03 token 获取范围、锁屏时操作授权、请求重放防护、服务端地址限制、HTTP 重定向和实际 TLS 校验。已记录的客户端代码事实（`ush_selfbind.c` L262 https 强制、L294 `WINHTTP_FLAG_SECURE`、无证书忽略标志；`ush.c` L329-345 H03 门）仅作参考，不作 E-SB-05 结论。截止 12/10。

## E-SB-06：生产来源 — 初查 NOT_EVIDENCED

### 已核实：两份 USH 副本确实不同

| 副本 | 源码 | 构建脚本 | 二进制 SHA-256 | 大小／日期 |
| 随行应用树 `~/workspace/qfremote/app-src/ush/` | **无** `ush_selfbind.c`／`ush_selfbind.h` | `build.sh`：编译 `ush.c ush_json.c ush_log.c ush_uia.c ush_snapshot.c`，链接库无 `-lwinhttp -lncrypt -lcrypt32` | `33107c9cb7f9e151386a51a71f6216aa98fbe14379218489d682efeab03d2320` | 552,692 B，2026-11-13 |
| 新版副本 `~/workspace/qfremote/work-recovery241/windows/ush/` | 有 `ush_selfbind.c`（930 行）／`ush_selfbind.h` | `build.sh`：另编译 `ush_selfbind.c`，链接库含 `-lwinhttp -lncrypt -lcrypt32`（注释注明“C1：winhttp=自助绑定调服务端 complete/renew；ncrypt=CNG 设备 P-256 密钥；crypt32=DPAPI 凭据存取”） | `334abe542eda70a23f1c5ab05ca5a5f6c03250fec469a6e2d9347899f24f5d41` | 602,407 B，2026-11-17 |

### 已核实：两份安装器都按相对路径打包 USH

- `~/workspace/qfremote/app-src/installer.nsi:270`：`File "ush\QFUserHelper.exe"`（Section "LEA 本地代理"，注释 L261：USH 为 ush 线 build.sh 产物）。
- `~/workspace/qfremote/work-recovery241/windows/installer.nsi:491`：同样 `File "ush\QFUserHelper.exe"`；另 L693-699 卸载时调 `QFUserHelper.exe --deregister`。
- 即：正式包用哪份 USH，取决于安装器从哪棵树构建；两份安装器脚本本身不标明构建树。

### 初查 NOT_EVIDENCED：生产 2.4.4 包未找到

- 工作区内最新的安装器成品是 `~/workspace/qfremote/app-src/dist/QFRemote-Setup-v2.3.1.exe`（2026-10-25）。实测：其内嵌 `app.7z`（72 个文件）中 `LEA`／`ush`／`QFUserHelper` 均为 0 命中——**2.3.1 包内根本没有 USH**，与自助绑定无关。
- `app-src/dist/` 内只有 2.0.1～2.3.1 的包与 `.nsis.7z`（其中 2.3.0 的 `.nsis.7z` 同样只有 Electron 应用树，无 LEA）；工作区内未找到 2.4.4 安装器（`find` 匹配 `*2.4.4*`／`*Setup-v2.4*` 0 命中）。
- `~/workspace/qfremote/repo-release240/windows/` 无 `ush/` 目录，其 `installer.nsi` 内 `QFUserHelper` 0 命中。
- 因此：**正式发布包究竟使用哪份 USH 副本，初查无法核对，记 NOT_EVIDENCED**。12/10 收口须取得 2.4.4 正式包（或官网下载包）并比对内含 `QFUserHelper.exe` 的哈希与上述两份候选值。

---

## E-SB-07：非生产验证 — 待 12/10

本次不做。登记计划：实际建钥、重复绑定、解绑后拒绝、换用户、锁屏、错误服务端、被撤销凭据重用等负向测试。E-1～E-5 真机测试继续全部 NOT_EVIDENCED。须在独立 G2／复用验收下执行；12/10 检查点前完成证据登记。

---

## 附：证据来源清单（全部只读取得）

1. 裁决全文：`~/workspace/goals/qfremote-meshcentral/hidden_files/gpt-ush-key-conflict-ruling-20261122-full.md`
2. 客户端：`~/workspace/qfremote/work-recovery241/windows/ush/ush_selfbind.c`（SHA-256 `62c58d0f…ab714`）、`ush_selfbind.h`（SHA-256 `07a8521a…11c67b`）、`ush.c`（H03 门 L329-345；自助分流 L372-377）、`ush_json.h:37-40`（命令枚举）、两份 `build.sh`
3. 服务端快照：`~/workspace/qfremote/meshcentral-dual-channel-server/server/ext/lea/lea-core.js`（SHA-256 `7e1adcbf…b172`）、`lea-routes.js`（SHA-256 `ffb5b7d3…2eee2`）
4. 反证副本：`~/workspace/qfremote/t02-hotfix-s11-impl-20261121/evidence/production-copy-20261121/lea-core.js`（1,530 行，无自助绑定代码）、`~/workspace/qfremote/t02-hotfix-phase2-20261121/staging/lea/lea-core.js`（1,778 行，无自助绑定代码）
5. 生产来源：`~/workspace/qfremote/app-src/installer.nsi:270`、`~/workspace/qfremote/work-recovery241/windows/installer.nsi:491`、两份 `QFUserHelper.exe`（SHA-256 `33107c9c…2320`／`334abe54…f5d41`）、`~/workspace/qfremote/app-src/dist/QFRemote-Setup-v2.3.1.exe` 内嵌 `app.7z` 清单核查（72 文件，LEA 0 命中）
6. 参考文档：`~/workspace/qfremote/local-agent/evidence-r13-verify-20261112/r13-retest/out-of-box-implementation-20261113/c1-api-oneclick/C1-IMPLEMENTATION-REPORT.md`（仅作线索索引，未采信其结论为证据）

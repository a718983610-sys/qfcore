# S-08A 软件 KSP 非导出证明：探针执行检查清单

> 状态：**BLOCKED**——live 真机执行待主代理安排浏览器任务，在隔离
> Windows 环境执行。本文件只做准备；没有 live 证据，**绝不声称已证明**。
>
> 范围（G2 QFCORE-G2-001 §六 Q5）：本探针只证明 L2（Microsoft Software
> KSP）。无 TPM 不妨碍 L2 完整通过：L2 的真实建钥、签名、导出拒绝、权限
> 隔离及 Rust 互通全部通过，S-08A L2 可以记 PASS；TPM 不存在时，L1 继续
> OPEN／NOT_TESTED；**绝不把 L2 PASS 描述为硬件级私钥不可提取**。
> 旧口径“无 TPM 的环境最多记 PARTIAL，绝不记 PASS”已被 G2 纠正作废，
> 本文件其余各节均已按新口径改写。

## §1 背景与目标

QFCore v1 的设备长期身份密钥是 ECDSA P-256（ADR-004 §2.8 B.4），
L2 基线是 Microsoft Software Key Storage Provider 中的**非导出**持久
机器密钥。S-08A 要求在隔离 Windows 环境里证明：

1. P-256 持久机器密钥可建（`CngKey.Create`，`ExportPolicy=None`，数值 0）。
2. 密钥可关句柄后按名重开并再次签名（持久性）。
3. 公钥导出成功，恰好 72 字节（`EccPublicBlob`），转成 65 字节未压缩 SEC1。
4. 私钥导出被拒，且拒绝的 **HRESULT、异常类型、消息与导出格式被记录下来**。
5. 签名可用 Rust 侧验签（`crates/qfcore-protocol/tests/s02_ksp_verify.rs`，
   COSE_Sign1 + ES256）。
6. 服务身份与密钥文件 DACL 被记录；Broker 越权拒绝被手动验证。
7. 测试密钥清除成功，无遗留凭据；探针版本与源码 SHA-256、进程退出码
   记入执行记录。

### 已知基线（2026-11-21 第四轮 .NET 对照实测）

- 环境：腾讯 CVM，Windows Server 2022 Datacenter，SYSTEM 身份，
  PowerShell 7.2.2。
- `CngKey.Create(ECDsaP256, "qfcore-cng-test", Provider=
  MicrosoftSoftwareKeyStorageProvider, KeyUsage=Signing,
  KeyCreationOptions=MachineKey, ExportPolicy=None)`。
- 公钥导出成功，长度 72 字节；私钥导出被拒，.NET 消息
  “不支持请求的操作。”；**HRESULT 未记录**；未记录任何密钥字节。
- 该机无 TPM（`Get-Tpm: TpmPresent=False`，Platform Crypto Provider
  `0x80090030`）；Ed25519 在软件 KSP 上为 `NOT_SUPPORTED`（`0x80090029`）。
- 旧自写 NCrypt 探针曾全导出报 `0x80090027`（`NTE_INVALID_PARAMETER`）——
  是探针 P/Invoke 调用问题，不是密钥可导出；本探针走 .NET 托管路径，
  不复用那段代码。`0x80090027` 在 Rust 侧
  `export_refusal_is_expected` 里明确不算预期拒绝。

## §2 隔离前置检查清单（执行前逐项确认，任一项不满足即保持 BLOCKED）

> 硬线（G2 QFCORE-G2-001 §六 Q5）：拟用的腾讯 CVM（159.75.127.43）上
> 还有现役 QFRLEA，**不能仅因测试密钥取了新名字就认定已隔离**；没有
> 独立来宾系统或其他受控测试 Windows 环境时保持 BLOCKED，**不得在
> 现役生产 OS 上直接执行高权限密钥和 ACL 负向实验**；也不得新增付费
> 机器强行完成。**该 CVM 不是执行目标**，以下清单就是它的排除依据。

- [ ] 执行环境是独立测试 Windows 系统（独立来宾系统或其他受控测试
      环境），与生产、与任何现役账号隔离；建议 Windows Server 2022
      或 Windows 10/11 64 位。
- [ ] 已确认 QFRLEA 不在同一 OS 上；若在同一 OS 上，必须先有书面确认
      的隔离方式（独立来宾系统／快照回滚／专用测试机），只改密钥名
      不算隔离。
- [ ] 未为本次执行新增任何付费机器（零新增费用）。
- [ ] 探针包已拷到隔离机：`tools/ksp-probe-s08a/` 整个目录
      （`KspProbeS08A.cs`、`KspProbeS08A.ps1`、`README.md`）；目标目录
      可写，例如 `C:\qfcore-ksp-test\`（放探针包与日志）。
- [ ] 已核对探针源码 SHA-256 与执行记录里包装器打印的
      `探针源码 SHA-256=` 一致（日志首行也有同一值）。
- [ ] 能以 SYSTEM 身份执行（第四轮对照即 SYSTEM；可用 `psexec -s`）。
      若只能管理员身份，照实记录身份，结论降级说明。
- [ ] PowerShell 5.1+ 或 7.x；有 `csc.exe` 最好，没有也行（包装器走
      Add-Type 备用路线）。
- [ ] 测试密钥名确认为 `qfcore-s08a-test`（固定名；改名须在执行记录里
      写明原因，新名字本身不构成隔离证据）。
- [ ] 清理验证方式已确认：跑完后能以 SYSTEM 身份执行 §3 步骤 4 清理并验证
      无残留（`certutil -delkey` 与容器目录复查）。

## §3 执行步骤

### 步骤 0 — 环境记录（PowerShell，管理员或 SYSTEM）

```powershell
Get-Tpm | Format-List TpmPresent, TpmReady, ManufacturerVersion
[Environment]::OSVersion.VersionString
$PSVersionTable.PSVersion
whoami /user
```

预期：逐项记入执行记录。TPM 状态只作环境记录，不作 L2 门禁：
`TpmPresent=False` 时 L2 判定不受影响，L1 另记 OPEN／NOT_TESTED
（G2 已纠正旧口径“无 TPM 则上限 PARTIAL”）。

### 步骤 1 — 完整流程（SYSTEM 身份）

```powershell
cd C:\qfcore-ksp-test\ksp-probe-s08a
.\KspProbeS08A.ps1
```

或不用包装器，直接：

```powershell
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /out:KspProbeS08A.exe KspProbeS08A.cs
.\KspProbeS08A.exe ksp-s08a.log --source-sha256 <Get-FileHash 得出的 SHA-256>
```

预期结果（对照 `ksp-s08a.log`）：

| 检查项 | 预期 |
| --- | --- |
| 探针版本／源码 SHA-256 | 日志首行有版本 `s03-s08a-1.0` 与 SHA-256（与 §2 核对的值一致） |
| KSP 名 | `Microsoft Software Key Storage Provider`（L2） |
| `CngKey.Create` | SUCCESS，`IsMachineKey=True`，`IsEphemeral=False`，`ExportPolicy=None`（数值 0） |
| 公钥导出 | SUCCESS，长度 **72** 字节 |
| `SEC1_HEX=` | 130 个十六进制字符，以 `04` 开头 |
| `KID_HEX=` | 64 个十六进制字符 |
| 签名 | SUCCESS，长度 **64** 字节；本地 `VerifyHash` SUCCESS |
| 重开＋再签名 | 原句柄已关后按名重开 SUCCESS，再签名 SUCCESS |
| 私钥导出 | 被拒；HRESULT 为 `0x80090029`（`NTE_NOT_SUPPORTED`）或 `0x8009000B`（`NTE_BAD_KEY_STATE`）；异常类型、消息与导出格式（`EccPrivateBlob`）记入日志 |
| 删除＋删除验证 | `Delete` SUCCESS；重开被拒（预期 `0x80090011`） |
| 退出码 | 日志末行 `退出码=0`；`$LASTEXITCODE` 也是 0 |
| 判定行 | `SUPPORTED_NONEXPORTABLE`（L2 范围） |

**任一不符**：不改预期、不删记录，照实记 `INCONCLUSIVE` 及逐项 HRESULT，
带回复核。私钥导出若意外 SUCCESS：只记长度，判
`SUPPORTED_EXPORTABLE`（不符合要求），**绝不记录私钥字节**。私钥导出
若报了预期之外的错误码（例如 `0x80090027`）：同样判 `INCONCLUSIVE`
并分析，不得把“导出失败了”一概当成拒绝成功。

### 步骤 2 — 退出码与日志归档

```powershell
echo $LASTEXITCODE   # 预期 0（判定本身不是失败；1 = 探针自身异常）
```

把 `ksp-s08a.log` 全文带回；另单独抄出 §6 所列 6 行向量。日志末行
的 `退出码=` 须与 `$LASTEXITCODE` 一致，不一致时照实记并复核。

### 步骤 3 — Broker 越权拒绝（手动步骤，另一身份）

1. 先以 SYSTEM 身份建一个密钥并**保留不删**（完整流程默认删钥；
   用 `--keep` 留钥匙）：
   ```powershell
   .\KspProbeS08A.ps1 -Keep
   ```
   该次运行的判定仍按 §4 计，但清理项记为“已延期，须手工清理后补记”。
2. 换一个**非 SYSTEM、非管理员**的普通用户身份登录／运行：
   ```powershell
   .\KspProbeS08A.ps1 -OpenOnly
   ```
3. 预期两种可能，**都是数据，照实记**：
   - 打开或签名被拒：记异常类型、HRESULT（预期 `E_ACCESSDENIED 0x80070005`、
     `NTE_NOT_FOUND` 或 `NTE_PERM` 之一）与消息；
   - 居然能打开并签名：记下来并复核密钥文件 DACL（步骤 1 日志里有），
     说明该身份本就有权，不算证明失败，但须写明。
4. 做完后以 SYSTEM 身份清理残留密钥（见 §3 步骤 4），并把清理结果补记进
   执行记录；`--keep` 那次的清理未补记前，live 记录不完整。

### 步骤 4 — 清理

探针每次跑完自删密钥并验证（清理失败会把判定拉成 `INCONCLUSIVE`）。
若中途崩溃残留，或 `--keep` 那次留了钥匙：

```powershell
certutil -delkey -machine qfcore-s08a-test
Get-ChildItem C:\ProgramData\Microsoft\Crypto\Keys | Where-Object { $_.Name -like "*qfcore*" }
```

预期：无 `qfcore-s08a-test` 残留；有残留时手工删除容器文件并记录。
清理结果（删除成功、重开被拒的 HRESULT）须写进执行记录。

## §4 判定口径（L2 范围；L1 另记）

| 判定 | 条件 |
| --- | --- |
| `SUPPORTED_NONEXPORTABLE`（L2） | 建钥／关句柄后重开／签名／本地验签全过，公钥导出 72 字节，私钥导出被拒（HRESULT 为 `0x80090029` 或 `0x8009000B`），清理 OK（已删除且重开被拒；`--keep` 时为清理已延期＋事后手工清理已补记） |
| `SUPPORTED_EXPORTABLE`（L2） | 密钥可用但私钥导出成功——**不符合**设备身份要求 |
| `INCONCLUSIVE` | 其他错误组合，须人工复核逐项 HRESULT；包括：私钥导出报了预期之外的错误码、清理失败、探针自身异常（退出码 1） |
| L2 `PASS` | 判 `SUPPORTED_NONEXPORTABLE` 且 Rust 侧复核（§7）通过后，S-08A L2 记 PASS；无 TPM 不影响此结论 |
| L1 | TPM 硬件保护另记 OPEN／NOT_TESTED；L2 PASS 绝不描述为硬件级私钥不可提取 |

## §5 阻塞项

- **live 执行 BLOCKED**：本线无浏览器任务可用；隔离 Windows 真机执行
  待主代理另行安排。未执行前，S-08A 记 BLOCKED，不记通过。
- **解锁条件**：§2 隔离前置检查清单逐项满足（独立测试环境就绪、
  QFRLEA 不在同一 OS 或隔离方式已书面确认、零新增费用），方可执行；
  仍不满足时继续 BLOCKED，不得在现役生产 OS 上强行执行。
- **Rust 侧向量待粘贴**：live 跑完后，把 §7 的 6 行向量贴进
  `crates/qfcore-protocol/tests/s02_ksp_verify.rs`（新增一个
  `s08a_live_vectors_*` 测试，不改现有测试），再跑 `cargo test` 复核。

## §6 带回清单（执行者逐项打勾）

- [ ] `ksp-s08a.log` 全文
- [ ] 探针版本与源码 SHA-256（日志首行，与 §2 核对的值一致）
- [ ] KSP 名（`Microsoft Software Key Storage Provider`）、密钥名、
      `ExportPolicy=0`
- [ ] 进程身份：用户／SID／是否 SYSTEM／管理员、进程 PID／进程名、
      访问令牌组
- [ ] `SEC1_HEX=`（130 字符，以 `04` 开头）
- [ ] `KID_HEX=`（64 字符）
- [ ] `PAYLOAD_HEX=`
- [ ] `PROTECTED_HEX=`（76 字符，以 `a2012604 5820` 开头）
- [ ] `DIGEST_HEX=`（64 字符）
- [ ] `SIGNATURE_HEX=`（128 字符）
- [ ] 私钥导出异常类型、HRESULT 与消息、导出格式（`EccPrivateBlob`）
- [ ] 判定行（`SUPPORTED_NONEXPORTABLE` / `SUPPORTED_EXPORTABLE` / `INCONCLUSIVE`）
- [ ] 探针退出码（日志末行 `退出码=` 与 `$LASTEXITCODE` 一致）
- [ ] `Get-Tpm` 结果（`TpmPresent`；只作环境记录，L1 另记 OPEN／NOT_TESTED）
- [ ] Broker 步骤：打开／签名结果与异常类型＋HRESULT
- [ ] 清理确认：删除成功＋重开被拒的 HRESULT，无残留密钥
      （`--keep` 时为手工清理记录）

## §7 live 向量贴入 Rust 测试（格式与复核步骤）

live 跑完后，把 §6 的 6 行原样贴进
`crates/qfcore-protocol/tests/s02_ksp_verify.rs`，新增一个
`s08a_live_vectors_*` 测试（不改现有测试；该文件目前只有合成确定性
测试密钥的测试，没有 live 向量占位）。

### 粘贴格式

```rust
// Live vectors below come from ONE isolated-Windows run of
// tools/ksp-probe-s08a/ (probe version + source SHA-256 + log date in
// the execution record). Public data only — never paste private-key bytes.
const LIVE_SEC1_HEX: &str = "<SEC1_HEX= 的 130 字符>";
const LIVE_KID_HEX: &str = "<KID_HEX= 的 64 字符>";
const LIVE_PAYLOAD_HEX: &str = "<PAYLOAD_HEX= 的内容>";
const LIVE_PROTECTED_HEX: &str = "<PROTECTED_HEX= 的 76 字符>";
const LIVE_DIGEST_HEX: &str = "<DIGEST_HEX= 的 64 字符>";
const LIVE_SIGNATURE_HEX: &str = "<SIGNATURE_HEX= 的 128 字符>";

#[test]
fn s08a_live_vectors_verify() {
    // 1. 解码并检查长度与格式：SEC1 65 字节且以 0x04 开头；
    //    kid 32 字节；保护头 38 字节且以 a2 01 26 04 58 20 开头；
    //    摘要 32 字节；签名 64 字节。
    // 2. kid == SHA-256(SEC1)（用 device_kid 比对）。
    // 3. payload == device_proof_payload_v1("connection", nonce,
    //    device_id, 1, kid)；protected == protected_header_bytes(kid)；
    //    digest == cose_sig_digest(protected, payload)。
    //    nonce 与 device_id 取日志里的实际值；未改参数时 nonce 为
    //    16 字节 0xAB、device_id 为 "s08a-probe-device"。
    // 4. verify_device_proof(sec1, digest, signature) 必须通过。
    // 5. 篡改后拒绝：改一位签名或改一位 payload 再验签，必须失败。
}
```

### 复核步骤（执行者／复核者逐项做）

1. 核对 6 行 hex 长度与前缀（见上），长度不对先停下复核日志原文，
   不得手工补位。
2. 用 `device_kid`、`device_proof_payload_v1`、`protected_header_bytes`、
   `cose_sig_digest` 四个已冻结函数重算 kid／payload／保护头／摘要，
   与贴入值逐项比对；payload 的 nonce 与 device_id 必须取日志里的
   实际值（默认值见上），不得默认填。
3. `verify_device_proof(sec1, digest, signature)` 必须通过；
   篡改一位签名、改一位 payload 后再验签，必须失败。
4. **不逐字节比对签名**：ECDSA 签名不要求不同执行之间产生完全相同
   的签名 bytes。复核只验证固定载荷、保护头、摘要、签名格式及 Rust
   验签结果；下一次 Windows 签名与本次签名逐字节不同是正常的，
   不得因此判失败，也不得把本次签名写成“黄金签名”要求后人复现。
5. 跑 `cargo test --workspace`（或至少
   `cargo test -p qfcore-protocol --test s02_ksp_verify`），新测试
   与原有 9 项合成密钥测试须全部通过。
6. 执行记录里写明：探针版本、源码 SHA-256、live 运行日期、L2 判定、
   L1（OPEN／NOT_TESTED）——L2 PASS 不得写成硬件级不可提取。

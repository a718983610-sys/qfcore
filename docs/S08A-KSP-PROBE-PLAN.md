# S-08A 软件 KSP 非导出证明：探针执行检查清单

> 状态：**BLOCKED**——live 真机执行待主代理安排浏览器任务，在隔离
> Windows 环境执行。本文件只做准备；没有 live 证据，**绝不声称已证明**。
> 无 TPM 的环境最多记 PARTIAL，绝不记 PASS。

## §1 背景与目标

QFCore v1 的设备长期身份密钥是 ECDSA P-256（ADR-004 §2.8 B.4），
L2 基线是 Microsoft Software Key Storage Provider 中的**非导出**持久
机器密钥。S-08A 要求在隔离 Windows 环境里证明：

1. P-256 持久机器密钥可建（`CngKey.Create`，`ExportPolicy=None`）。
2. 密钥可按名重开并再次签名（持久性）。
3. 公钥导出成功，恰好 72 字节（`EccPublicBlob`）。
4. 私钥导出被拒，且拒绝的 **HRESULT 被记录下来**。
5. 签名可用 Rust 侧验签（`tests/s02_ksp_verify.rs`，COSE_Sign1 + ES256）。
6. 服务身份与密钥文件 DACL 被记录；Broker 越权拒绝被手动验证。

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
  不复用那段代码。

## §2 前置条件

- [ ] 隔离 Windows 环境（与生产、与任何现役账号隔离；建议 Windows
      Server 2022 或 Windows 10/11 64 位）。
- [ ] 能以 SYSTEM 身份执行（第四轮对照即 SYSTEM；可用 `psexec -s`）。
      若只能管理员身份，照实记录身份，结论降级说明。
- [ ] PowerShell 5.1+ 或 7.x；有 `csc.exe` 最好，没有也行（包装器走
      Add-Type 备用路线）。
- [ ] 探针包已拷到隔离机：`tools/ksp-probe-s08a/` 整个目录
      （`KspProbeS08A.cs`、`KspProbeS08A.ps1`、`README.md`）。
- [ ] 目标目录可写，例如 `C:\qfcore-ksp-test\`（放探针包与日志）。
- [ ] 先跑 `Get-Tpm` 并记录 `TpmPresent`（只作环境记录，不作门禁；
      无 TPM 记 PARTIAL）。

## §3 执行步骤

### 步骤 0 — 环境记录（PowerShell，管理员或 SYSTEM）

```powershell
Get-Tpm | Format-List TpmPresent, TpmReady, ManufacturerVersion
[Environment]::OSVersion.VersionString
$PSVersionTable.PSVersion
whoami /user
```

预期：逐项记入执行记录；`TpmPresent=False` 时本轮结论上限为 PARTIAL。

### 步骤 1 — 完整流程（SYSTEM 身份）

```powershell
cd C:\qfcore-ksp-test\ksp-probe-s08a
.\KspProbeS08A.ps1
```

或不用包装器，直接：

```powershell
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /out:KspProbeS08A.exe KspProbeS08A.cs
.\KspProbeS08A.exe ksp-s08a.log
```

预期结果（对照 `ksp-s08a.log`）：

| 检查项 | 预期 |
| --- | --- |
| `CngKey.Create` | SUCCESS，`IsMachineKey=True`，`IsEphemeral=False` |
| 公钥导出 | SUCCESS，长度 **72** 字节 |
| `SEC1_HEX=` | 130 个十六进制字符，以 `04` 开头 |
| `KID_HEX=` | 64 个十六进制字符 |
| 签名 | SUCCESS，长度 **64** 字节；本地 `VerifyHash` SUCCESS |
| 重开＋再签名 | SUCCESS |
| 私钥导出 | 被拒；HRESULT 为 `0x80090029`（`NTE_NOT_SUPPORTED`）或 `0x8009000B`（`NTE_BAD_KEY_STATE`）；消息记入日志 |
| 删除＋删除验证 | `Delete` SUCCESS；重开被拒（预期 `0x80090011`） |
| 判定行 | `SUPPORTED_NONEXPORTABLE` |

**任一不符**：不改预期、不删记录，照实记 `INCONCLUSIVE` 及逐项 HRESULT，
带回复核。私钥导出若意外 SUCCESS：只记长度，判
`SUPPORTED_EXPORTABLE`（不符合要求），**绝不记录私钥字节**。

### 步骤 2 — 退出码与日志归档

```powershell
echo $LASTEXITCODE   # 预期 0（判定本身不是失败；1 = 探针自身异常）
```

把 `ksp-s08a.log` 全文带回；另单独抄出 §6 所列 6 行向量。

### 步骤 3 — Broker 越权拒绝（手动步骤，另一身份）

1. 先以 SYSTEM 身份建一个密钥并**不删除**（本探针的完整流程默认删钥；
   为做这一步，可先用完整流程确认建钥可行，再单独建一次留待本步，
   或直接用 `--open-only` 配合一个已存在的同名密钥）。
2. 换一个**非 SYSTEM、非管理员**的普通用户身份登录／运行：

```powershell
.\KspProbeS08A.ps1 -OpenOnly
```

3. 预期两种可能，**都是数据，照实记**：
   - 打开或签名被拒：记 HRESULT（预期 `E_ACCESSDENIED 0x80070005`、
     `NTE_NOT_FOUND` 或 `NTE_PERM` 之一）与消息；
   - 居然能打开并签名：记下来并复核密钥文件 DACL（步骤 1 日志里有），
     说明该身份本就有权，不算证明失败，但须写明。
4. 做完后以 SYSTEM 身份清理残留密钥（见 §4）。

### 步骤 4 — 清理

探针每次跑完自删密钥并验证。若中途崩溃残留：

```powershell
certutil -delkey -machine qfcore-s08a-test
Get-ChildItem C:\ProgramData\Microsoft\Crypto\Keys | Where-Object { $_.Name -like "*qfcore*" }
```

预期：无 `qfcore-s08a-test` 残留；有残留时手工删除容器文件并记录。

## §4 判定口径

| 判定 | 条件 |
| --- | --- |
| `SUPPORTED_NONEXPORTABLE` | 建钥／重开／签名／本地验签全过，公钥导出 72 字节，私钥导出被拒（HRESULT 为 `0x80090029` 或 `0x8009000B`） |
| `SUPPORTED_EXPORTABLE` | 密钥可用但私钥导出成功——**不符合**设备身份要求 |
| `INCONCLUSIVE` | 其他错误组合，须人工复核逐项 HRESULT |
| `PARTIAL`（环境上限） | 无 TPM 的环境：即使判 `SUPPORTED_NONEXPORTABLE`，本轮也只记 PARTIAL，绝不记 PASS |

## §5 阻塞项

- **live 执行 BLOCKED**：本线无浏览器任务可用；隔离 Windows 真机执行
  待主代理另行安排。未执行前，S-08A 记 BLOCKED，不记通过。
- **Rust 侧向量待粘贴**：live 跑完后，把 §6 的 6 行向量贴进
  `tests/s02_ksp_verify.rs`（新增一个 `s08a_live_vectors_*` 测试，
  不改现有测试），再跑 `cargo test` 复核。

## §6 带回清单（执行者逐项打勾）

- [ ] `ksp-s08a.log` 全文
- [ ] `SEC1_HEX=`（130 字符，以 `04` 开头）
- [ ] `KID_HEX=`（64 字符）
- [ ] `PAYLOAD_HEX=`
- [ ] `PROTECTED_HEX=`（76 字符，以 `a2012604 5820` 开头）
- [ ] `DIGEST_HEX=`（64 字符）
- [ ] `SIGNATURE_HEX=`（128 字符）
- [ ] 私钥导出 HRESULT 与消息
- [ ] 判定行（`SUPPORTED_NONEXPORTABLE` / `SUPPORTED_EXPORTABLE` / `INCONCLUSIVE`）
- [ ] `Get-Tpm` 结果（`TpmPresent`）
- [ ] Broker 步骤：打开／签名结果与 HRESULT
- [ ] 清理确认：无残留密钥

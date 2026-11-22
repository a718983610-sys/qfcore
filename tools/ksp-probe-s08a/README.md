# S-08A 探针包（软件 KSP 非导出证明，.NET 路径）

## 这是什么

QFCore Sprint 02 S-08A 的 Windows 探针包：用 .NET `CngKey` 在
Microsoft Software Key Storage Provider（L2 软件 KSP）里建一个
ECDSA P-256 持久机器密钥（`ExportPolicy=None`），证明它**可建、可重开、
可签名、公钥能导出 72 字节、私钥导出被拒**，并输出 Rust 可验签的向量。

> 状态：**BLOCKED**——live 真机执行须主代理另行安排浏览器任务，在隔离
> Windows 环境执行。本包只做准备，没有 live 证据，**绝不声称已证明**。
> 范围：本探针只证明 L2（Microsoft Software KSP）。无 TPM 不妨碍 L2
> 完整通过（G2 QFCORE-G2-001 §六 Q5）；L1（TPM 硬件保护）另记
> OPEN／NOT_TESTED；绝不把 L2 PASS 描述为硬件级私钥不可提取。

## 文件

| 文件 | 说明 |
| --- | --- |
| `KspProbeS08A.cs` | 探针本体（C# 5 兼容语法，csc.exe 与 Add-Type 都能编）。 |
| `KspProbeS08A.ps1` | 包装器：优先 csc.exe 编译运行，无 csc.exe 时走 Add-Type。 |
| `README.md` | 本文件。 |

完整执行步骤、预期结果与清理见仓库 `docs/S08A-KSP-PROBE-PLAN.md`。

## 在隔离 Windows 机上跑（摘要）

```powershell
# 1. 把整个 tools/ksp-probe-s08a 目录拷到隔离机，例如 C:\qfcore-ksp-test\
# 2. 以 SYSTEM 身份跑完整流程（与 2026-11-21 第四轮对照一致）：
.\KspProbeS08A.ps1
# 3. Broker 越权拒绝手动步骤（另开一个非 SYSTEM／非管理员身份）：
#    先以 SYSTEM 身份留一把钥匙（--keep，跑完不删除），再换身份打开：
.\KspProbeS08A.ps1 -Keep
.\KspProbeS08A.ps1 -OpenOnly
#    做完后以 SYSTEM 身份清理残留密钥（见检查清单 §3 步骤 3／步骤 4）。
```

## 探针输出什么（进日志 `ksp-s08a.log`）

- 探针版本与源码 SHA-256（包装器用 `Get-FileHash` 算出后传入；直接跑
  exe 时记“未传入”）。
- KSP 名称（`Microsoft Software Key Storage Provider`，L2）、密钥名、
  建钥参数（ECDSA P-256、Signing、机器密钥、`ExportPolicy=None` 数值 0）。
- 服务身份：当前用户／SID／是否 SYSTEM／是否管理员、访问令牌组 SID、
  进程 PID／进程名、OS 与 CLR 版本。
- 密钥文件 DACL：`C:\ProgramData\Microsoft\Crypto\Keys\<容器名>` 的 Owner 与规则。
- `SEC1_HEX=`：65 字节 SEC1 公钥（`0x04‖X‖Y`）。
- `KID_HEX=`：`kid = SHA-256(SEC1)`，32 字节。
- `PAYLOAD_HEX=`：`DeviceProofPayloadV1`（ADR-004 §2.8 B.4 冻结布局）。
- `PROTECTED_HEX=`：38 字节 COSE 保护头 `{1:-7, 4:kid}`。
- `DIGEST_HEX=`：`SHA-256(Sig_structure)`。
- `SIGNATURE_HEX=`：64 字节 `r‖s` 签名（ECDSA P-256，P1363）。
- 私钥导出：记异常类型、HRESULT 与消息、导出格式（`EccPrivateBlob`），
  预期 `0x80090029` 或 `0x8009000B`；意外错误码判 `INCONCLUSIVE`。
  **私钥字节永不进日志**；若私钥导出意外成功，只记长度并判
  `SUPPORTED_EXPORTABLE`（不符合要求）。
- 清理结果：删除成功与否、删除验证（重开被拒的 HRESULT）；`--keep`
  时记“清理已延期，须手工清理后补记”。
- 退出码：`0`=探针跑完，`1`=探针自身异常（日志末行与包装器都记）。
- 判定行：`SUPPORTED_NONEXPORTABLE` / `SUPPORTED_EXPORTABLE` / `INCONCLUSIVE`
  （只覆盖 L2；L1 另记 OPEN／NOT_TESTED）。

## 跑完后要带回来的东西

把日志里以下 6 行原样贴回，供 Rust 侧复核（`crates/qfcore-protocol/tests/s02_ksp_verify.rs`
新增一个 `s08a_live_vectors_*` 测试，见 `docs/S08A-KSP-PROBE-PLAN.md` §7）：

```
SEC1_HEX=
KID_HEX=
PAYLOAD_HEX=
PROTECTED_HEX=
DIGEST_HEX=
SIGNATURE_HEX=
```

另带回：判定行、私钥导出异常类型＋HRESULT＋消息、KSP 名、密钥名、
`ExportPolicy=0`、进程 PID／进程名、访问令牌组、探针版本与源码 SHA-256、
探针退出码、TPM 有无（`Get-Tpm`）、Broker 步骤的打开／签名结果与
HRESULT、清理确认（删除成功＋重开被拒的 HRESULT，或 `--keep` 后的手工
清理记录）。

## 与上一轮的关系

- 2026-11-21 第四轮 .NET 对照实测（腾讯 CVM，SYSTEM，PowerShell 7.2.2）：
  公钥导出成功 72 字节、私钥导出被拒、消息“不支持请求的操作。”、
  **HRESULT 未记录**。本探针补的就是这个缺口：私钥导出失败时同时记录
  异常类型、`ex.HResult` 与消息（非 `CryptographicException` 时记类型
  与消息并判 `INCONCLUSIVE`，因其无 HRESULT 可记）。
- 旧探针 `KspProbe.cs`（NCrypt P/Invoke 路径）曾因自写的
  `NCryptExportKey` 调用报 `0x80090027`（`NTE_INVALID_PARAMETER`）——
  那是探针自身的 P/Invoke 问题，不是密钥可导出。本探针走 .NET 托管路径，
  不再复用那段 P/Invoke 导出代码；`0x80090027` 在 Rust 侧
  `export_refusal_is_expected` 里明确不算预期拒绝。
- Ed25519 不在 S-08A 范围内：软件 KSP 上 Ed25519 为 `NOT_SUPPORTED`
 （`0x80090029`），已由旧探针确认；S-08A 只做 ECDSA P-256。

## 清理

探针每次跑完都会删除测试密钥并验证删干净（重开被拒），清理失败会把
判定拉成 `INCONCLUSIVE`。例外：`--keep` 那次不删除（仅供 Broker 越权
步骤留钥匙），做完 Broker 步骤后必须以 SYSTEM 身份手工清理并补记
清理结果，否则 live 记录不完整。若中途崩溃残留，手工清理：

```powershell
certutil -delkey -machine qfcore-s08a-test
# 再确认 C:\ProgramData\Microsoft\Crypto\Keys 下无同名容器文件残留
```

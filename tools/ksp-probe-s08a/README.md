# S-08A 探针包（软件 KSP 非导出证明，.NET 路径）

## 这是什么

QFCore Sprint 02 S-08A 的 Windows 探针包：用 .NET `CngKey` 在
Microsoft Software Key Storage Provider（L2 软件 KSP）里建一个
ECDSA P-256 持久机器密钥（`ExportPolicy=None`），证明它**可建、可重开、
可签名、公钥能导出 72 字节、私钥导出被拒**，并输出 Rust 可验签的向量。

> 状态：**BLOCKED**——live 真机执行须主代理另行安排浏览器任务，在隔离
> Windows 环境执行。本包只做准备，没有 live 证据，**绝不声称已证明**。
> 无 TPM 的环境最多记 PARTIAL，绝不记 PASS。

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
.\KspProbeS08A.ps1 -OpenOnly
```

## 探针输出什么（进日志 `ksp-s08a.log`）

- 服务身份：当前用户／SID／是否 SYSTEM／是否管理员、OS 与 CLR 版本。
- 密钥文件 DACL：`C:\ProgramData\Microsoft\Crypto\Keys\<容器名>` 的 Owner 与规则。
- `SEC1_HEX=`：65 字节 SEC1 公钥（`0x04‖X‖Y`）。
- `KID_HEX=`：`kid = SHA-256(SEC1)`，32 字节。
- `PAYLOAD_HEX=`：`DeviceProofPayloadV1`（ADR-004 §2.8 B.4 冻结布局）。
- `PROTECTED_HEX=`：38 字节 COSE 保护头 `{1:-7, 4:kid}`。
- `DIGEST_HEX=`：`SHA-256(Sig_structure)`。
- `SIGNATURE_HEX=`：64 字节 `r‖s` 签名（ECDSA P-256，P1363）。
- 私钥导出：只记 HRESULT 与异常消息（预期 `0x80090029` 或 `0x8009000B`），
  **私钥字节永不进日志**；若私钥导出意外成功，只记长度并判
  `SUPPORTED_EXPORTABLE`（不符合要求）。
- 判定行：`SUPPORTED_NONEXPORTABLE` / `SUPPORTED_EXPORTABLE` / `INCONCLUSIVE`。

## 跑完后要带回来的东西

把日志里以下 6 行原样贴回，供 Rust 侧复核（`tests/s02_ksp_verify.rs`
预留了粘贴位置，见 `docs/S08A-KSP-PROBE-PLAN.md` §6）：

```
SEC1_HEX=
KID_HEX=
PAYLOAD_HEX=
PROTECTED_HEX=
DIGEST_HEX=
SIGNATURE_HEX=
```

另带回：判定行、私钥导出 HRESULT、TPM 有无（`Get-Tpm`）、
Broker 步骤的打开／签名结果与 HRESULT。

## 与上一轮的关系

- 2026-11-21 第四轮 .NET 对照实测（腾讯 CVM，SYSTEM，PowerShell 7.2.2）：
  公钥导出成功 72 字节、私钥导出被拒、消息“不支持请求的操作。”、
  **HRESULT 未记录**。本探针补的就是这个缺口：私钥导出失败时同时记录
  `ex.HResult` 与消息。
- 旧探针 `KspProbe.cs`（NCrypt P/Invoke 路径）曾因自写的
  `NCryptExportKey` 调用报 `0x80090027`（`NTE_INVALID_PARAMETER`）——
  那是探针自身的 P/Invoke 问题，不是密钥可导出。本探针走 .NET 托管路径，
  不再复用那段 P/Invoke 导出代码；`0x80090027` 在 Rust 侧
  `export_refusal_is_expected` 里明确不算预期拒绝。
- Ed25519 不在 S-08A 范围内：软件 KSP 上 Ed25519 为 `NOT_SUPPORTED`
 （`0x80090029`），已由旧探针确认；S-08A 只做 ECDSA P-256。

## 清理

探针每次跑完都会删除测试密钥并验证删干净（重开被拒）。若中途崩溃残留，
手工清理：

```powershell
certutil -delkey -machine qfcore-s08a-test
# 再确认 C:\ProgramData\Microsoft\Crypto\Keys 下无同名容器文件残留
```

# KspProbeS08A.ps1 — S-08A 软件 KSP 非导出证明探针包装器
#
# 用法（在隔离 Windows 机器上，PowerShell 里跑）：
#   .\KspProbeS08A.ps1
#   .\KspProbeS08A.ps1 -LogPath C:\qfcore-ksp-test\ksp-s08a.log -KeyName qfcore-s08a-test
#   .\KspProbeS08A.ps1 -OpenOnly            # Broker 越权拒绝手动步骤（见检查清单 §3 步骤 3）
#   .\KspProbeS08A.ps1 -Keep                # 建钥后保留测试密钥不删除，仅供 Broker 步骤留钥匙；
#                                            # 用完必须按检查清单手工清理并补记清理结果
#
# 行为：
#   1. 优先用 csc.exe 编译 KspProbeS08A.cs 为 KspProbeS08A.exe 再运行；
#      没有 csc.exe 时改走 Add-Type 直接加载源码运行（须 PowerShell 5.1+）。
#   2. 退出码透传探针的退出码（0=探针跑完，1=探针自身异常）。
#      注意：旧版 Add-Type 路径写的是 `exit $env:ExitCode`，$env:ExitCode
#      不是 PowerShell 自动变量，恒为空，恒以 0 退出，探针自身异常会被
#      吞掉；本版改为取 [Environment]::ExitCode（Sprint 03 复核修）。
#   3. 先算探针源码的 SHA-256（Get-FileHash），经 --source-sha256 传给
#      探针记进日志首行，使一次 live 运行能对应回 exactly 这份源码。
#   4. 日志同时写控制台与 -LogPath 指定的文件。
#
# 安全边界：只建一个固定名测试密钥，跑完必删（除非显式 -Keep 供 Broker
# 步骤留钥匙）；私钥字节永不进日志。

param(
    [string]$LogPath = (Join-Path (Get-Location) "ksp-s08a.log"),
    [string]$KeyName = "qfcore-s08a-test",
    [string]$DeviceId = "s08a-probe-device",
    [string]$NonceHex = "",
    [switch]$OpenOnly,
    [switch]$Keep
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$cs = Join-Path $here "KspProbeS08A.cs"
if (-not (Test-Path $cs)) { throw "找不到探针源码：$cs" }

# 探针源码 SHA-256：live 记录须能对应回 exactly 这份源码（G2 Q5 必记项）。
$sourceSha256 = (Get-FileHash -Algorithm SHA256 -Path $cs).Hash
Write-Host "[wrapper] 探针源码 SHA-256=$sourceSha256"

$argsList = @($LogPath, "--key-name", $KeyName, "--device-id", $DeviceId, "--source-sha256", $sourceSha256)
if ($NonceHex -ne "") { $argsList += @("--nonce-hex", $NonceHex) }
if ($OpenOnly) { $argsList += "--open-only" }
if ($Keep) { $argsList += "--keep" }

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (Test-Path $csc) {
    Write-Host "[wrapper] 用 csc.exe 编译 KspProbeS08A.exe"
    $exe = Join-Path $here "KspProbeS08A.exe"
    & $csc /nologo /out:$exe $cs
    if ($LASTEXITCODE -ne 0) { throw "csc.exe 编译失败，退出码 $LASTEXITCODE" }
    Write-Host "[wrapper] 运行 $exe"
    & $exe @argsList
    $code = $LASTEXITCODE
    Write-Host "[wrapper] 探针退出码=$code（0=探针跑完，1=探针自身异常）"
    exit $code
}

Write-Host "[wrapper] 未找到 csc.exe，改走 Add-Type 直接加载源码"
Add-Type -Path $cs -ErrorAction Stop
$nonce16 = New-Object byte[] 16
for ($i = 0; $i -lt 16; $i++) { $nonce16[$i] = 0xAB }
if ($NonceHex -ne "") {
    if ($NonceHex.Length -ne 32) { throw "NonceHex 须为 32 个十六进制字符" }
    for ($i = 0; $i -lt 16; $i++) { $nonce16[$i] = [Convert]::ToByte($NonceHex.Substring($i * 2, 2), 16) }
}
[KspProbeS08A]::SourceSha256 = $sourceSha256
[KspProbeS08A]::Run($LogPath, $KeyName, $DeviceId, $nonce16, [bool]$OpenOnly, [bool]$Keep)
# 探针经 Environment.ExitCode 返回退出码；必须从这里取，不得用 $env:ExitCode
#（它不是 PowerShell 自动变量，旧版因此恒以 0 退出）。
$code = [Environment]::ExitCode
Write-Host "[wrapper] 探针退出码=$code（0=探针跑完，1=探针自身异常）"
exit $code

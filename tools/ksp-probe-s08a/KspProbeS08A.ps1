# KspProbeS08A.ps1 — S-08A 软件 KSP 非导出证明探针包装器
#
# 用法（在隔离 Windows 机器上，PowerShell 里跑）：
#   .\KspProbeS08A.ps1
#   .\KspProbeS08A.ps1 -LogPath C:\qfcore-ksp-test\ksp-s08a.log -KeyName qfcore-s08a-test
#   .\KspProbeS08A.ps1 -OpenOnly            # Broker 越权拒绝手动步骤（见检查清单 §5）
#
# 行为：
#   1. 优先用 csc.exe 编译 KspProbeS08A.cs 为 KspProbeS08A.exe 再运行；
#      没有 csc.exe 时改走 Add-Type 直接加载源码运行（须 PowerShell 5.1+）。
#   2. 退出码透传探针的退出码（0=探针跑完，1=探针自身异常）。
#   3. 日志同时写控制台与 -LogPath 指定的文件。
#
# 安全边界：只建一个固定名测试密钥，跑完必删；私钥字节永不进日志。

param(
    [string]$LogPath = (Join-Path (Get-Location) "ksp-s08a.log"),
    [string]$KeyName = "qfcore-s08a-test",
    [string]$DeviceId = "s08a-probe-device",
    [string]$NonceHex = "",
    [switch]$OpenOnly
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$cs = Join-Path $here "KspProbeS08A.cs"
if (-not (Test-Path $cs)) { throw "找不到探针源码：$cs" }

$argsList = @($LogPath, "--key-name", $KeyName, "--device-id", $DeviceId)
if ($NonceHex -ne "") { $argsList += @("--nonce-hex", $NonceHex) }
if ($OpenOnly) { $argsList += "--open-only" }

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (Test-Path $csc) {
    Write-Host "[wrapper] 用 csc.exe 编译 KspProbeS08A.exe"
    $exe = Join-Path $here "KspProbeS08A.exe"
    & $csc /nologo /out:$exe $cs
    if ($LASTEXITCODE -ne 0) { throw "csc.exe 编译失败，退出码 $LASTEXITCODE" }
    Write-Host "[wrapper] 运行 $exe"
    & $exe @argsList
    exit $LASTEXITCODE
}

Write-Host "[wrapper] 未找到 csc.exe，改走 Add-Type 直接加载源码"
Add-Type -Path $cs -ErrorAction Stop
$nonce16 = New-Object byte[] 16
for ($i = 0; $i -lt 16; $i++) { $nonce16[$i] = 0xAB }
if ($NonceHex -ne "") {
    if ($NonceHex.Length -ne 32) { throw "NonceHex 须为 32 个十六进制字符" }
    for ($i = 0; $i -lt 16; $i++) { $nonce16[$i] = [Convert]::ToByte($NonceHex.Substring($i * 2, 2), 16) }
}
[KspProbeS08A]::Run($LogPath, $KeyName, $DeviceId, $nonce16, [bool]$OpenOnly)
exit $env:ExitCode

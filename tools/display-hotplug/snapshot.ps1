# One invocation = one foreground, local-only OS observation. No screenshot/EDID/user/device IDs.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('before','removed','restored')][string]$Phase,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{40}$')][string]$Candidate,
    [Parameter(Mandatory=$true)][string]$OutputPath
)
$ErrorActionPreference='Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or -not [Environment]::UserInteractive) {
    throw 'Requires interactive Windows on an authorized lab desktop.'
}
Add-Type -AssemblyName System.Windows.Forms
if ([System.Windows.Forms.SystemInformation]::TerminalServerSession) {
    throw 'Remote desktop session cannot attest physical connectors.'
}
$rows=@(foreach ($s in [System.Windows.Forms.Screen]::AllScreens) {
    [ordered]@{x=$s.Bounds.X;y=$s.Bounds.Y;w=$s.Bounds.Width;h=$s.Bounds.Height;primary=[bool]$s.Primary}
})
if ($rows.Count -lt 1) { throw 'No active display.' }
$doc=[ordered]@{schema=1;kind='operator-os-observation';phase=$Phase;candidate=$Candidate;
    utc=[DateTimeOffset]::UtcNow.ToString('o');coordinate_units='WinForms process bounds';screens=$rows}
# Never overwrite an earlier receipt.
$path=[IO.Path]::GetFullPath($OutputPath)
$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($doc|ConvertTo-Json -Depth 4))
$f=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try {$f.Write($bytes,0,$bytes.Length)} finally {$f.Dispose()}

# KindGuard One-Step Windows Installer (Zero Admin Rights Required!)
# Copies kindguard.exe to %LOCALAPPDATA%\KindGuard, registers it to run quietly at Windows login,
# and opens the calm Family Setup Dashboard so you can set your Family Contact & PIN.

$ErrorActionPreference = 'Stop'
$InstallDir = Join-Path $env:LOCALAPPDATA "KindGuard"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$SrcExe = Join-Path $PSScriptRoot "..\daemon\target\release\kindguard.exe"
if (-not (Test-Path $SrcExe)) {
    $SrcExe = Join-Path $PSScriptRoot "..\kindguard.exe"
}
if (-not (Test-Path $SrcExe)) {
    throw "Could not find kindguard.exe. Run 'cargo build --release' inside daemon\ first (or download from GitHub Releases)."
}

$DstExe = Join-Path $InstallDir "kindguard.exe"
Copy-Item -Force $SrcExe $DstExe

Write-Host "[KindGuard] Installed to $DstExe" -ForegroundColor Green
& $DstExe --install-startup
Write-Host "[KindGuard] Starting KindGuard and opening your Calm Family Dashboard..." -ForegroundColor Cyan
Start-Process -FilePath $DstExe -WindowStyle Hidden
Write-Host "[KindGuard] Done! Remember to also load the Chrome/Edge extension from the 'extension\' folder." -ForegroundColor Green

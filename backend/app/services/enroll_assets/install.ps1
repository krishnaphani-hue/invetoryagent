# Installs the Inventory Agent from this package as the Windows service "InventoryAgent".
# Run it from an administrator PowerShell:  powershell -ExecutionPolicy Bypass -File .\install.ps1
$ErrorActionPreference = 'Stop'

function Stop-Install([string]$Message) {
    Write-Host $Message -ForegroundColor Red
    exit 1
}

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Stop-Install 'Run this script from an administrator PowerShell.'
}
if (-not [Environment]::Is64BitOperatingSystem) { Stop-Install 'This package is for 64-bit Windows.' }

# Every file must match SHA256SUMS.txt before anything is installed.
$sums = Join-Path $here 'SHA256SUMS.txt'
if (-not (Test-Path $sums)) { Stop-Install 'SHA256SUMS.txt is missing; the package is incomplete.' }
$checked = 0
foreach ($line in Get-Content $sums) {
    if ($line -match '^([0-9a-f]{64}) \*(.+)$') {
        $file = Join-Path $here ($Matches[2] -replace '/', '\')
        if (-not (Test-Path $file)) { Stop-Install "Missing file: $($Matches[2])" }
        if ((Get-FileHash -Algorithm SHA256 -Path $file).Hash.ToLower() -ne $Matches[1]) {
            Stop-Install "Checksum mismatch: $($Matches[2]). Do not install this package."
        }
        $checked++
    }
}
Write-Host "Checked $checked files against SHA256SUMS.txt."

$existing = Join-Path $env:ProgramFiles 'InventoryAgent\config.ini'
if (Test-Path $existing) {
    Write-Host "An agent is already installed. Its settings file is kept: $existing" -ForegroundColor Yellow
    Write-Host 'Replace it with agent\config.ini from this package if you want the new connection settings.' -ForegroundColor Yellow
}

# The agent installs itself (copies its folder to Program Files, registers the service). It is a GUI-subsystem
# program, so start it and wait for it instead of calling it directly.
$exe = Join-Path $here 'agent\InventoryAgent.exe'
$p = Start-Process -FilePath $exe -ArgumentList '--install' -Wait -PassThru
$svc = Get-Service -Name InventoryAgent -ErrorAction SilentlyContinue
if ($p.ExitCode -ne 0 -or -not $svc) { Stop-Install "Install failed (exit code $($p.ExitCode)). See C:\ProgramData\InventoryAgent\agent.log" }
Write-Host "Inventory Agent service: $($svc.Status). Log: C:\ProgramData\InventoryAgent\agent.log"
exit 0

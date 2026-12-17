<#
.SYNOPSIS
  Asset Inventory enrollment: tells the inventory server what this computer is, waits for a person to approve,
  then downloads the matching agent package and checks its SHA-256.

.DESCRIPTION
  It sends facts only: operating system name, version and build, CPU architecture, whether you are an administrator,
  whether the agent is already installed, and the computer name. It installs NOTHING unless you pass -Install
  (which needs an administrator PowerShell). Windows PowerShell 5.1 or newer.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\bootstrap.ps1
  powershell -ExecutionPolicy Bypass -File .\bootstrap.ps1 -Install
#>
[CmdletBinding()]
param(
    [string]$ServerUrl = '__SERVER_URL__',
    [string]$ApiKey = '',          # only if the server has INGEST_API_KEY set
    [int]$WaitMinutes = 30,        # how long to wait for the approval
    [string]$OutDir = '',          # where the package is unpacked (default: a folder under %TEMP%)
    [switch]$Install               # run install.ps1 after the download (needs administrator rights)
)

$ErrorActionPreference = 'Stop'
$ServerUrl = $ServerUrl.TrimEnd('/')
$headers = @{}
if ($ApiKey) { $headers['X-API-Key'] = $ApiKey }

function Stop-Script([string]$Message, [int]$Code) {
    Write-Host $Message -ForegroundColor Red
    exit $Code
}

function Get-Facts {
    $isCore = $PSVersionTable.PSEdition -eq 'Core'
    if ((-not $isCore) -or $IsWindows) {
        $os = Get-CimInstance Win32_OperatingSystem
        $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
        $me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        return @{
            os_family       = 'windows'
            os_caption      = [string]$os.Caption
            os_version      = [string]$os.Version
            os_build        = [int]$os.BuildNumber
            product_type    = [int]$os.ProductType
            cpu_arch        = [string]$cpu.Architecture
            os_arch         = [string]$os.OSArchitecture
            is_admin        = [bool]$me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            agent_installed = [bool](Get-Service -Name InventoryAgent -ErrorAction SilentlyContinue)
            hostname        = [string]$env:COMPUTERNAME
        }
    }
    # PowerShell 7 on Linux or macOS: report what it is so the server can say "no agent for this OS".
    $caption = ''
    if (Test-Path /etc/os-release) {
        $line = Get-Content /etc/os-release | Where-Object { $_ -like 'PRETTY_NAME=*' } | Select-Object -First 1
        if ($line) { $caption = $line.Substring(12).Trim('"') }
    }
    $machine = [string](& uname -m)
    return @{
        os_family  = ([string](& uname -s)).ToLower()
        os_caption = $caption
        cpu_arch   = $machine
        os_arch    = $machine
        hostname   = [string](& hostname)
    }
}

if ($ServerUrl -like 'http://*' -and $ServerUrl -notmatch '^http://(localhost|127\.0\.0\.1)') {
    Write-Host 'Note: this server address is plain http. The package contains a database password; prefer https.' -ForegroundColor Yellow
}

# 1. report facts, get the diagnosis
$facts = Get-Facts
Write-Host "Reporting this computer to $ServerUrl ..."
try {
    $json = $facts | ConvertTo-Json -Compress
    $plan = Invoke-RestMethod -Method Post -Uri "$ServerUrl/api/v1/enroll/diagnose" -Headers $headers `
        -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($json)) -TimeoutSec 120
} catch {
    Stop-Script "Could not get a diagnosis from the server: $($_.Exception.Message)" 1
}

Write-Host ''
Write-Host "Diagnosis:  OS = $($plan.os_family)   architecture = $($plan.arch)   package = $(if ($plan.variant) { $plan.variant } else { 'none' })"
foreach ($n in $plan.notes) { Write-Host "  $n" }
foreach ($w in $plan.warnings) { Write-Host "  Warning: $w" -ForegroundColor Yellow }
if (-not $plan.supported) { Stop-Script 'No agent package fits this computer.' 2 }

# 2. wait for a person to approve
Write-Host ''
Write-Host "Waiting for approval. Open $ServerUrl/enroll and approve request $($plan.id) ..."
$deadline = (Get-Date).AddMinutes($WaitMinutes)
$state = $null
do {
    $state = Invoke-RestMethod -Uri "$ServerUrl/api/v1/enroll/$($plan.id)" -Headers $headers -TimeoutSec 30
    if ($state.status -eq 'approved') { break }
    if ($state.status -eq 'rejected') { Stop-Script 'The request was rejected.' 3 }
    Start-Sleep -Seconds 10
} while ((Get-Date) -lt $deadline)
if ($state.status -ne 'approved') { Stop-Script 'Timed out waiting for approval. Run this script again.' 4 }

# 3. download and verify
if (-not $OutDir) { $OutDir = Join-Path ([IO.Path]::GetTempPath()) ('InventoryAgent-' + $plan.id.Substring(0, 8)) }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$zip = Join-Path $OutDir 'InventoryAgentPackage.zip'
Write-Host 'Approved. Downloading the package ...'
$resp = Invoke-WebRequest -Uri "$ServerUrl/api/v1/enroll/$($plan.id)/package" -Headers $headers -OutFile $zip -PassThru -UseBasicParsing -TimeoutSec 300
$actual = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash.ToLower()
$fromHeader = ([string]$resp.Headers['X-Package-SHA256']).ToLower()
if ($actual -ne ([string]$state.package_sha256).ToLower() -or $actual -ne $fromHeader) {
    Remove-Item $zip -Force
    Stop-Script 'The downloaded package does not match the approved SHA-256. It was deleted.' 5
}
Write-Host "SHA-256 matches the approved package: $actual"
Expand-Archive -Path $zip -DestinationPath $OutDir -Force
$installer = Join-Path $OutDir 'install.ps1'

# 4. install (only on request)
if ($Install) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer
    exit $LASTEXITCODE
}
Write-Host ''
Write-Host "Package verified and unpacked to $OutDir"
Write-Host 'To install it, run this in an administrator PowerShell:'
Write-Host "  powershell -ExecutionPolicy Bypass -File `"$installer`""

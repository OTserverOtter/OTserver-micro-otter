#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs and registers the OTserver Micro-Otter Windows service.
.DESCRIPTION
    Deploys the executable to Program Files, protects service data and copies the
    initial configuration, then invokes the CLI installer to register the service.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$BinaryPath,

    [Parameter(Mandatory = $false)]
    [string]$ConfigSource = (Join-Path $PSScriptRoot "..\..\examples\default.json"),

    [Parameter(Mandatory = $false)]
    [string]$ServiceName = "MicroOtter",

    [Parameter(Mandatory = $false)]
    [switch]$NoStart,

    [Parameter(Mandatory = $false)]
    [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"

$TargetExe  = Join-Path $env:ProgramFiles "Micro-Otter\micro-otter.exe"
$DataDir    = Join-Path $env:ProgramData "Micro-Otter"
$TargetCfg  = Join-Path $DataDir "config.json"

if (-not $BinaryPath) {
    $BinaryPath = Join-Path $PSScriptRoot "..\..\micro-otter.exe"
    if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
        $BinaryPath = Join-Path $PSScriptRoot "..\..\target\release\micro-otter.exe"
    }
}
if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
    throw "Binary not found at '$BinaryPath'. Build with 'cargo build --release' or pass -BinaryPath."
}
$BinaryPath = (Get-Item -LiteralPath $BinaryPath).FullName

# Stop existing service if running before replacing binary
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing -and $existing.Status -ne "Stopped") {
    Write-Host "Stopping existing service '$ServiceName'..."
    Stop-Service -Name $ServiceName -Force
    $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
}

$powershell = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
& $powershell -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot "install-service-binary.ps1") `
    -Source $BinaryPath -Destination $TargetExe
if ($LASTEXITCODE -ne 0) {
    throw "Failed to install the protected service executable (exit code $LASTEXITCODE)."
}

$dataArgs = @("-DataDirectory", $DataDir, "-Config", $TargetCfg)
if ($ConfigSource) {
    $dataArgs += @("-InitialConfig", $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigSource))
}
& $powershell -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot "protect-service-data.ps1") @dataArgs
if ($LASTEXITCODE -ne 0) {
    throw "Failed to prepare protected service data (exit code $LASTEXITCODE)."
}

$installArgs = @("install", "--service-name", $ServiceName, "--config", $TargetCfg, "--data-dir", $DataDir)
if ($NonInteractive) {
    $installArgs += "--non-interactive"
}
& $TargetExe @installArgs
if ($LASTEXITCODE -ne 0) {
    throw "Failed to install service '$ServiceName' (micro-otter exit code $LASTEXITCODE)."
}

if (-not $NoStart) {
    Start-Service -Name $ServiceName
    Write-Host "Started service '$ServiceName'."
}

#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Stops and removes the OTserver Micro-Otter Windows service.
.DESCRIPTION
    Stops and deletes the MicroOtter Windows service and removes C:\Program Files\Micro-Otter\.
    By default preserves C:\ProgramData\Micro-Otter\ (configuration, TLS keys, secrets);
    pass -PurgeData to delete C:\ProgramData\Micro-Otter\ as well.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$ServiceName = "MicroOtter",

    [Parameter(Mandatory = $false)]
    [switch]$PurgeData
)

$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:ProgramFiles "Micro-Otter"
$DataDir    = Join-Path $env:ProgramData "Micro-Otter"

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    $TargetExe = Join-Path $InstallDir "micro-otter.exe"
    & $TargetExe uninstall --service-name $ServiceName
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to remove service '$ServiceName' (micro-otter exit code $LASTEXITCODE)."
    }
} else {
    Write-Host "Service '$ServiceName' is not installed."
}

if (Test-Path -LiteralPath $InstallDir) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
    Write-Host "Removed '$InstallDir'."
}

if ($PurgeData -and (Test-Path -LiteralPath $DataDir)) {
    Remove-Item -LiteralPath $DataDir -Recurse -Force
    Write-Host "Purged data directory '$DataDir'."
} elseif (Test-Path -LiteralPath $DataDir) {
    Write-Host "Preserved configuration and data in '$DataDir' (pass -PurgeData to remove)."
}

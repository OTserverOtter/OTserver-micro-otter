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

$InstallDir = "C:\Program Files\Micro-Otter"
$DataDir    = "C:\ProgramData\Micro-Otter"

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne "Stopped") {
        Write-Host "Stopping service '$ServiceName'..."
        Stop-Service -Name $ServiceName -Force
        $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
    }

    Write-Host "Removing Windows service '$ServiceName'..."
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to delete service '$ServiceName' (sc.exe exit code $LASTEXITCODE)."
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

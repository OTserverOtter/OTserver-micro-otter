#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs and registers the OTserver Micro-Otter Windows service.
.DESCRIPTION
    Creates C:\Program Files\Micro-Otter\ and C:\ProgramData\Micro-Otter\{tls,secrets},
    copies the micro-otter.exe binary and default configuration (if not present),
    applies restricted NTFS ACLs (SYSTEM and Administrators only on secrets/tls),
    and registers/starts the MicroOtter Windows service.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$BinaryPath = (Join-Path $PSScriptRoot "..\..\target\release\micro-otter.exe"),

    [Parameter(Mandatory = $false)]
    [string]$ConfigSource = (Join-Path $PSScriptRoot "..\..\examples\default.json"),

    [Parameter(Mandatory = $false)]
    [string]$ServiceName = "MicroOtter",

    [Parameter(Mandatory = $false)]
    [switch]$NoStart
)

$ErrorActionPreference = "Stop"

$InstallDir = "C:\Program Files\Micro-Otter"
$DataDir    = "C:\ProgramData\Micro-Otter"
$TlsDir     = Join-Path $DataDir "tls"
$SecretsDir = Join-Path $DataDir "secrets"
$TargetExe  = Join-Path $InstallDir "micro-otter.exe"
$TargetCfg  = Join-Path $DataDir "config.json"

if (-not (Test-Path -LiteralPath $BinaryPath)) {
    throw "Binary not found at '$BinaryPath'. Build with 'cargo build --release' or pass -BinaryPath."
}

# Create directories
foreach ($dir in @($InstallDir, $DataDir, $TlsDir, $SecretsDir)) {
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
}

# Helper to lock down sensitive directories to SYSTEM + Administrators only
function Set-RestrictedAcl {
    param([Parameter(Mandatory = $true)][string]$Path)
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false) # Disable inheritance, remove inherited rules
    $systemSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18") # NT AUTHORITY\SYSTEM
    $adminSid  = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544") # BUILTIN\Administrators
    $flags = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
             [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop  = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full  = [System.Security.AccessControl.FileSystemRights]::FullControl

    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($systemSid, $full, $flags, $prop, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($adminSid, $full, $flags, $prop, $allow)))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

Set-RestrictedAcl -Path $DataDir
Set-RestrictedAcl -Path $TlsDir
Set-RestrictedAcl -Path $SecretsDir

# Stop existing service if running before replacing binary
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing -and $existing.Status -ne "Stopped") {
    Write-Host "Stopping existing service '$ServiceName'..."
    Stop-Service -Name $ServiceName -Force
    $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
}

Copy-Item -LiteralPath $BinaryPath -Destination $TargetExe -Force

if (-not (Test-Path -LiteralPath $TargetCfg)) {
    if (Test-Path -LiteralPath $ConfigSource) {
        Copy-Item -LiteralPath $ConfigSource -Destination $TargetCfg -Force
        Write-Host "Installed default configuration to '$TargetCfg'."
    } else {
        Write-Warning "Default configuration source '$ConfigSource' not found; create '$TargetCfg' before starting the service."
    }
}

$binCommand = "`"$TargetExe`" serve --config `"$TargetCfg`""

if (-not $existing) {
    New-Service -Name $ServiceName `
        -BinaryPathName $binCommand `
        -DisplayName "OTserver Micro-Otter Inventory Agent" `
        -Description "Standalone read-only endpoint inventory agent serving deterministic JSON over post-quantum TLS 1.3." `
        -StartupType Automatic | Out-Null

    # Configure automatic recovery on failure
    & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
    Write-Host "Registered Windows service '$ServiceName'."
} else {
    & sc.exe config $ServiceName binPath= $binCommand start= auto | Out-Null
    Write-Host "Updated existing Windows service '$ServiceName'."
}

if (-not $NoStart) {
    Start-Service -Name $ServiceName
    Write-Host "Started service '$ServiceName'."
}

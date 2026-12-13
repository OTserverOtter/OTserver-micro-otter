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
$TlsDir     = Join-Path $DataDir "tls"
$SecretsDir = Join-Path $DataDir "secrets"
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

function Set-RestrictedAcl {
    param([Parameter(Mandatory = $true)][string]$Path)
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $systemSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18") # NT AUTHORITY\SYSTEM
    $adminSid  = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544") # BUILTIN\Administrators
    $flags = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
             [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop  = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full  = [System.Security.AccessControl.FileSystemRights]::FullControl

    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($systemSid, $full, $flags, $prop, $allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($adminSid, $full, $flags, $prop, $allow)))
    $acl.SetOwner($adminSid)
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Expected an ordinary directory at '$Path'."
        }
        $owner = (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier])
        if ($owner -ne $systemSid -and $owner -ne $adminSid -and
            $owner -ne [System.Security.Principal.WindowsIdentity]::GetCurrent().User) {
            throw "Expected SYSTEM or Administrators to own '$Path'."
        }
        Set-Acl -LiteralPath $Path -AclObject $acl
    } else {
        if ($PSVersionTable.PSEdition -eq "Core") {
            [IO.FileSystemAclExtensions]::CreateDirectory([IO.DirectoryInfo]::new($Path), $acl) | Out-Null
        } else {
            [IO.Directory]::CreateDirectory($Path, $acl) | Out-Null
        }
    }
}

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

Set-RestrictedAcl -Path $DataDir
Set-RestrictedAcl -Path $TlsDir
Set-RestrictedAcl -Path $SecretsDir

foreach ($file in @($TargetCfg, (Join-Path $DataDir "agent-id"), (Join-Path $DataDir "password"),
                    (Join-Path $TlsDir "server.crt.pem"), (Join-Path $TlsDir "server.key.pem"))) {
    if ((Test-Path -LiteralPath $file) -and
        ((Get-Item -LiteralPath $file -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected an ordinary file at '$file'."
    }
}

if (-not (Test-Path -LiteralPath $TargetCfg)) {
    if (Test-Path -LiteralPath $ConfigSource) {
        Copy-Item -LiteralPath $ConfigSource -Destination $TargetCfg -Force
        Write-Host "Installed default configuration to '$TargetCfg'."
    }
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

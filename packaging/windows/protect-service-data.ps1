param(
    [string]$DataDirectory = $env:MICRO_OTTER_INSTALL_DATA_DIR,
    [string]$Config = $env:MICRO_OTTER_INSTALL_CONFIG,
    [string]$InitialConfig,
    [switch]$CheckOnly = ($env:MICRO_OTTER_CHECK_SERVICE_DATA -eq '1')
)

$ErrorActionPreference = 'Stop'
if ($PSScriptRoot) { . (Join-Path $PSScriptRoot 'protect-service-paths.ps1') }
$root = (Get-LocalServicePath $DataDirectory).TrimEnd('\')
if ($root.Length -le 2) { throw 'Service data needs its own directory.' }
$Config = Get-LocalServicePath $Config
$defaultDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Micro-Otter'

Assert-ProtectedDirectoryChain ([IO.Directory]::GetParent($root).FullName) -AllowCreateChildren
if (-not $CheckOnly -and $root -eq $defaultDir -and -not [IO.Directory]::Exists($root)) {
    New-ProtectedDirectory $root
}
Assert-ProtectedPath $root $true -1

$configParent = [IO.Path]::GetDirectoryName($Config)
Assert-ProtectedDirectoryChain $configParent -AllowCreateChildren
Assert-ProtectedPath $configParent $true -1
Assert-ProtectedPath $Config $false -1 -Optional:(-not $CheckOnly)

foreach ($dir in @('tls', 'secrets')) {
    Assert-ProtectedPath (Join-Path $root $dir) $true -1 -Optional
}
foreach ($file in @('password', 'agent-id', 'tls\server.key.pem', 'tls\server.crt.pem')) {
    Assert-ProtectedPath (Join-Path $root $file) $false -1 -Optional
}

if (-not $CheckOnly -and $InitialConfig -and [IO.File]::Exists($InitialConfig) -and
    -not [IO.File]::Exists($Config)) {
    Copy-ProtectedFile $InitialConfig $Config
    Assert-ProtectedPath $Config $false -1
}

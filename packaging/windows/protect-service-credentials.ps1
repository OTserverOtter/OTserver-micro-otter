$ErrorActionPreference = 'Stop'
if ($PSScriptRoot) { . (Join-Path $PSScriptRoot 'protect-service-paths.ps1') }

$files = @{
    MICRO_OTTER_SERVICE_PASSWORD_FILE = -1
    MICRO_OTTER_SERVICE_CERT_FILE = $writeRights
    MICRO_OTTER_SERVICE_KEY_FILE = -1
    MICRO_OTTER_SERVICE_CLIENT_CA_FILE = $writeRights
}
foreach ($name in $files.Keys) {
    $configured = [Environment]::GetEnvironmentVariable($name)
    if ($null -ne $configured) {
        $path = Get-LocalServicePath $configured
        Assert-ProtectedDirectoryChain ([IO.Path]::GetDirectoryName($path)) -AllowCreateChildren
        Assert-ProtectedPath $path $false $files[$name]
    }
}

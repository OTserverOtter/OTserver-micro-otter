#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'protect-service-paths.ps1')
$programData = [Environment]::GetFolderPath('CommonApplicationData')
Assert-ProtectedDirectoryChain $programData -AllowCreateChildren
$testRoot = Join-Path $programData ('Micro-Otter-path-test-' + [Guid]::NewGuid())
$parent = Join-Path $testRoot 'parent'
$data = Join-Path $parent 'data'
$config = Join-Path $data 'config.json'
$initialConfig = Join-Path $testRoot 'default.json'
$junction = Join-Path $testRoot 'junction'
$check = Join-Path $PSScriptRoot 'protect-service-data.ps1'
$checkCredentials = Join-Path $PSScriptRoot 'protect-service-credentials.ps1'
$credentialNames = @(
    'MICRO_OTTER_SERVICE_PASSWORD_FILE',
    'MICRO_OTTER_SERVICE_CERT_FILE',
    'MICRO_OTTER_SERVICE_KEY_FILE',
    'MICRO_OTTER_SERVICE_CLIENT_CA_FILE'
)

function Assert-Rejected([scriptblock]$checkPath, [string]$message) {
    try { & $checkPath }
    catch {
        if ($_.Exception.Message -like "$message*") { return }
        throw
    }
    throw "Expected rejection: $message"
}

New-ProtectedDirectory $testRoot
try {
    New-ProtectedDirectory $parent
    New-ProtectedDirectory $data
    [IO.File]::WriteAllText($initialConfig, '{}')
    & $check -DataDirectory $data -Config $config -InitialConfig $initialConfig
    if ([IO.File]::ReadAllText($config) -ne '{}') { throw 'Initial service config was not copied.' }
    & $check -DataDirectory $data -Config $config -CheckOnly

    $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    $acl = Get-Acl -LiteralPath $parent
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($users, 'CreateDirectories', 'Allow'))
    Set-Acl -LiteralPath $parent -AclObject $acl
    & $check -DataDirectory $data -Config $config -CheckOnly

    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($users, 'DeleteSubdirectoriesAndFiles', 'Allow'))
    Set-Acl -LiteralPath $parent -AclObject $acl
    Assert-Rejected { & $check -DataDirectory $data -Config $config -CheckOnly } "Untrusted access on '$parent'."
    Assert-Rejected { & $check -DataDirectory $testRoot -Config $config -CheckOnly } "Untrusted access on '$parent'."

    $external = Join-Path $testRoot 'external.pem'
    Copy-ProtectedFile $initialConfig $external
    New-Item -ItemType Junction -Path $junction -Target $parent | Out-Null
    $previous = @{}
    try {
        Assert-Rejected {
            & $check -DataDirectory (Join-Path $junction 'data') -Config $config -CheckOnly
        } "Expected an ordinary filesystem item at '$junction'."
        foreach ($name in $credentialNames) {
            $previous[$name] = [Environment]::GetEnvironmentVariable($name)
            [Environment]::SetEnvironmentVariable($name, $external)
        }
        & $checkCredentials

        foreach ($name in $credentialNames) {
            [Environment]::SetEnvironmentVariable($name, $config)
            Assert-Rejected { & $checkCredentials } "Untrusted access on '$parent'."
            [Environment]::SetEnvironmentVariable($name, (Join-Path $junction 'data\config.json'))
            Assert-Rejected { & $checkCredentials } "Expected an ordinary filesystem item at '$junction'."
            [Environment]::SetEnvironmentVariable($name, $external)
        }

        $acl = Get-Acl -LiteralPath $external
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($users, 'ReadAndExecute', 'Allow'))
        Set-Acl -LiteralPath $external -AclObject $acl
        foreach ($name in @('MICRO_OTTER_SERVICE_PASSWORD_FILE', 'MICRO_OTTER_SERVICE_KEY_FILE')) {
            Assert-Rejected { & $checkCredentials } "Untrusted access on '$external'."
            [Environment]::SetEnvironmentVariable($name, $null)
        }
        & $checkCredentials
    } finally {
        foreach ($name in $previous.Keys) {
            [Environment]::SetEnvironmentVariable($name, $previous[$name])
        }
        [IO.Directory]::Delete($junction)
    }
    Write-Output 'Windows service path protection passed.'
} finally {
    [IO.Directory]::Delete($testRoot, $true)
}

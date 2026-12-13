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

    New-Item -ItemType Junction -Path $junction -Target $parent | Out-Null
    try {
        Assert-Rejected {
            & $check -DataDirectory (Join-Path $junction 'data') -Config $config -CheckOnly
        } "Expected an ordinary filesystem item at '$junction'."
    } finally {
        [IO.Directory]::Delete($junction)
    }
    Write-Output 'Windows service path protection passed.'
} finally {
    [IO.Directory]::Delete($testRoot, $true)
}

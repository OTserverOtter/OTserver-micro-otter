$trustedSids = @(
    'S-1-5-18',
    'S-1-5-32-544',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' # TrustedInstaller
)
$rights = [Security.AccessControl.FileSystemRights]
$genericWriteOrAll = 0x50000000
$replaceRights = $rights::Delete -bor $rights::DeleteSubdirectoriesAndFiles -bor
    $rights::ChangePermissions -bor $rights::TakeOwnership -bor $genericWriteOrAll
$redirectRights = $replaceRights -bor $rights::WriteAttributes -bor $rights::WriteExtendedAttributes
$writeRights = $redirectRights -bor $rights::WriteData -bor $rights::AppendData

function Get-LocalServicePath([string]$path) {
    if ($path -notmatch '^[A-Za-z]:[\\/]' -or
        $path.Substring(3) -match '[:*?"<>|]|[. ](?:[\\/]|$)') {
        throw "Expected an ordinary absolute local path: '$path'."
    }
    return [IO.Path]::GetFullPath($path)
}

function Assert-ProtectedPath(
    [string]$path, [bool]$directory, [int]$blockedRights, [switch]$Optional
) {
    try {
        $attributes = [IO.File]::GetAttributes($path)
    } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
        if ($Optional) { return }
        throw
    }
    if ([bool]($attributes -band [IO.FileAttributes]::Directory) -ne $directory -or
        ($attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected an ordinary filesystem item at '$path'."
    }
    $item = if ($directory) { [IO.DirectoryInfo]::new($path) } else { [IO.FileInfo]::new($path) }
    $acl = $item.GetAccessControl()
    $sidType = [Security.Principal.SecurityIdentifier]
    if ($acl.GetOwner($sidType).Value -notin $trustedSids) {
        throw "Untrusted owner on '$path'."
    }
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    if ($null -eq $descriptor.DiscretionaryAcl) {
        throw "Missing access restrictions on '$path'."
    }
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        # Private directories must also protect files created later.
        if ($blockedRights -ne -1 -and ($ace.AceFlags -band [Security.AccessControl.AceFlags]::InheritOnly)) {
            continue
        }
        if ($ace -isnot [Security.AccessControl.QualifiedAce] -or
            ($ace.AceQualifier -eq 'AccessAllowed' -and
             ($ace.AccessMask -band $blockedRights) -and $ace.SecurityIdentifier.Value -notin $trustedSids)) {
            throw "Untrusted access on '$path'."
        }
    }
}

function Assert-ProtectedDirectoryChain([string]$path, [switch]$AllowCreateChildren) {
    $ancestors = [Collections.Generic.Stack[string]]::new()
    for ($dir = [IO.DirectoryInfo]::new($path); $null -ne $dir; $dir = $dir.Parent) {
        $ancestors.Push($dir.FullName)
    }
    # Windows volume roots and ProgramData can allow users to add siblings.
    Assert-ProtectedPath ($ancestors.Pop()) $true $redirectRights
    $programData = [Environment]::GetFolderPath('CommonApplicationData')
    foreach ($dir in $ancestors) {
        if ($AllowCreateChildren -and $dir -eq $programData) {
            # Stock ProgramData allows attribute writes. Its protected Microsoft directory
            # keeps it nonempty, so it cannot be converted into a reparse point.
            Assert-ProtectedPath $dir $true $replaceRights
            Assert-ProtectedPath (Join-Path $dir 'Microsoft') $true $replaceRights
        } else {
            $blockedRights = if ($AllowCreateChildren) { $redirectRights } else { $writeRights }
            Assert-ProtectedPath $dir $true $blockedRights
        }
    }
}

function New-ProtectedDirectory([string]$path) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    [IO.Directory]::CreateDirectory($path, $acl) | Out-Null
}

function Copy-ProtectedFile([string]$source, [string]$destination, [switch]$Replace) {
    $staging = [IO.Path]::Combine([IO.Path]::GetDirectoryName($destination), [Guid]::NewGuid().ToString() + '.tmp')
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    $inputFile = [IO.File]::OpenRead($source)
    try {
        $outputFile = [IO.FileStream]::new($staging, 'CreateNew', 'Write', 'None', 65536, 'None', $acl)
        try { $inputFile.CopyTo($outputFile); $outputFile.Flush($true) }
        finally { $outputFile.Dispose() }
        if ($Replace) {
            [IO.File]::Replace($staging, $destination, [NullString]::Value)
        } else {
            [IO.File]::Move($staging, $destination)
        }
    } finally {
        $inputFile.Dispose()
        [IO.File]::Delete($staging)
    }
}

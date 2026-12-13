param(
    [string]$Source = $env:MICRO_OTTER_INSTALL_BINARY_SOURCE,
    [string]$Destination = $env:MICRO_OTTER_INSTALL_BINARY_DESTINATION
)

$ErrorActionPreference = 'Stop'
$programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
if ($programFiles -notmatch '^[A-Za-z]:\\') {
    throw 'Expected a local Program Files directory.'
}
$installDir = [IO.Path]::Combine($programFiles, 'Micro-Otter')
if ($Destination -cne [IO.Path]::Combine($installDir, 'micro-otter.exe')) {
    throw 'The service executable must be installed in the system Program Files directory.'
}

$trustedSids = @(
    'S-1-5-18',
    'S-1-5-32-544',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' # TrustedInstaller
)
$rights = [Security.AccessControl.FileSystemRights]
$genericWriteOrAll = 0x50000000
$replaceRights = $rights::Delete -bor $rights::DeleteSubdirectoriesAndFiles -bor
    $rights::WriteAttributes -bor $rights::WriteExtendedAttributes -bor
    $rights::ChangePermissions -bor $rights::TakeOwnership -bor $genericWriteOrAll
$writeRights = $replaceRights -bor $rights::WriteData -bor $rights::AppendData

function Assert-ProtectedPath([string]$path, [bool]$directory, [int]$blockedRights) {
    $item = if ($directory) { [IO.DirectoryInfo]::new($path) } else { [IO.FileInfo]::new($path) }
    if (-not $item.Exists -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected an ordinary filesystem item at '$path'."
    }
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
        if ($ace.AceFlags -band [Security.AccessControl.AceFlags]::InheritOnly) {
            continue
        }
        if ($ace -isnot [Security.AccessControl.QualifiedAce] -or
            ($ace.AceQualifier -eq 'AccessAllowed' -and
             ($ace.AccessMask -band $blockedRights) -and $ace.SecurityIdentifier.Value -notin $trustedSids)) {
            throw "Untrusted write access on '$path'."
        }
    }
}

# Check ancestors from the volume down before touching the destination.
$ancestors = [Collections.Generic.Stack[string]]::new()
for ($dir = [IO.DirectoryInfo]::new($programFiles); $null -ne $dir; $dir = $dir.Parent) {
    $ancestors.Push($dir.FullName)
}
# The volume root may allow ordinary users to create their own directories.
Assert-ProtectedPath ($ancestors.Pop()) $true $replaceRights
foreach ($dir in $ancestors) {
    Assert-ProtectedPath $dir $true $writeRights
}
if (-not [IO.Directory]::Exists($installDir)) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    [IO.Directory]::CreateDirectory($installDir, $acl) | Out-Null
}
Assert-ProtectedPath $installDir $true $writeRights
$exists = [IO.File]::Exists($Destination)
if ($exists) {
    Assert-ProtectedPath $destination $false $writeRights
}

if ([string]::Equals($Source, $Destination, [StringComparison]::OrdinalIgnoreCase)) {
    if (-not $exists) { throw 'The installed service executable is missing.' }
    return
}

# Stage protected bytes before replacing an existing service image.
$staging = [IO.Path]::Combine($installDir, [Guid]::NewGuid().ToString() + '.tmp')
$acl = [Security.AccessControl.FileSecurity]::new()
$acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
$inputFile = [IO.File]::OpenRead($Source)
try {
    $outputFile = [IO.FileStream]::new($staging, 'CreateNew', 'Write', 'None', 65536, 'None', $acl)
    try { $inputFile.CopyTo($outputFile); $outputFile.Flush($true) }
    finally { $outputFile.Dispose() }
    if ($exists) {
        [IO.File]::Replace($staging, $destination, [NullString]::Value)
    } else {
        [IO.File]::Move($staging, $destination)
    }
    Assert-ProtectedPath $destination $false $writeRights
} finally {
    $inputFile.Dispose()
    [IO.File]::Delete($staging)
}

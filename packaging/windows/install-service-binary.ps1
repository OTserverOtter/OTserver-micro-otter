param(
    [string]$Source = $env:MICRO_OTTER_INSTALL_BINARY_SOURCE,
    [string]$Destination = $env:MICRO_OTTER_INSTALL_BINARY_DESTINATION
)

$ErrorActionPreference = 'Stop'
if ($PSScriptRoot) { . (Join-Path $PSScriptRoot 'protect-service-paths.ps1') }
$programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
if ($programFiles -notmatch '^[A-Za-z]:\\') {
    throw 'Expected a local Program Files directory.'
}
$installDir = [IO.Path]::Combine($programFiles, 'Micro-Otter')
if ($Destination -cne [IO.Path]::Combine($installDir, 'micro-otter.exe')) {
    throw 'The service executable must be installed in the system Program Files directory.'
}

Assert-ProtectedDirectoryChain $programFiles
if (-not [IO.Directory]::Exists($installDir)) {
    New-ProtectedDirectory $installDir
}
Assert-ProtectedPath $installDir $true $writeRights
Assert-ProtectedPath $Destination $false $writeRights -Optional
$exists = [IO.File]::Exists($Destination)

if ([string]::Equals($Source, $Destination, [StringComparison]::OrdinalIgnoreCase)) {
    if (-not $exists) { throw 'The installed service executable is missing.' }
    return
}

Copy-ProtectedFile $Source $Destination -Replace:$exists
Assert-ProtectedPath $Destination $false $writeRights

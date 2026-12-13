$ErrorActionPreference = "Stop"
$root = $env:MICRO_OTTER_INSTALL_DATA_DIR
$config = $env:MICRO_OTTER_INSTALL_CONFIG
$defaultDir = Join-Path $env:ProgramData "Micro-Otter"
$system = [System.Security.Principal.SecurityIdentifier]::new("S-1-5-18")
$admins = [System.Security.Principal.SecurityIdentifier]::new("S-1-5-32-544")
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function Assert-ProtectedItem([string]$path, [bool]$directory) {
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -ne $directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unexpected file type at '$path'."
    }
    $acl = Get-Acl -LiteralPath $path
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier])
    if ($owner -ne $system -and $owner -ne $admins -and (-not $isAdmin -or $owner -ne $identity.User)) {
        throw "Expected SYSTEM or Administrators to own '$path'."
    }
    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq "Allow" -and
            $rule.IdentityReference -ne $system -and $rule.IdentityReference -ne $admins) {
            throw "Unexpected access rule on '$path'."
        }
    }
}

if ($root -eq $defaultDir -and -not (Test-Path -LiteralPath $root)) {
    $acl = [System.Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
    [IO.Directory]::CreateDirectory($root, $acl) | Out-Null
}
Assert-ProtectedItem $root $true
Assert-ProtectedItem (Split-Path -LiteralPath $config) $true
foreach ($dir in @("tls", "secrets")) {
    $path = Join-Path $root $dir
    if (Test-Path -LiteralPath $path) {
        Assert-ProtectedItem $path $true
    }
}
foreach ($file in @($config, (Join-Path $root "password"), (Join-Path $root "agent-id"),
                    (Join-Path $root "tls\server.key.pem"), (Join-Path $root "tls\server.crt.pem"))) {
    if (Test-Path -LiteralPath $file) {
        Assert-ProtectedItem $file $false
    }
}

# Windows service deployment

## Directory Layout

| Path | Purpose | ACL |
|---|---|---|
| `C:\Program Files\Micro-Otter\micro-otter.exe` | Agent binary | Only trusted system principals can modify it |
| `C:\ProgramData\Micro-Otter\config.json` | Agent configuration | `SYSTEM` & `Administrators` only |
| `C:\ProgramData\Micro-Otter\tls\` | Server ML-DSA-65 cert/key & client CA | `SYSTEM` & `Administrators` only |
| `C:\ProgramData\Micro-Otter\password` | Password file created during setup | `SYSTEM` & `Administrators` only |
| `C:\ProgramData\Micro-Otter\agent-id` | Persistent agent UUID | `SYSTEM` & `Administrators` only |

## PowerShell Service Installation

Run from the extracted release archive, or build first with `cargo build --release`.
From an elevated PowerShell terminal:

```powershell
.\packaging\windows\install-service.ps1
```

Enter and confirm the password when prompted. Input is hidden, the default username is `otter`,
and installations that already use password or mutual TLS authentication keep their settings.
Both the PowerShell wrapper and direct `micro-otter.exe install` copy the executable to
`%ProgramFiles%\Micro-Otter` before registering it with the Service Control Manager. Setup rejects
redirected or user-writable executable paths. The default configuration and data paths are under
`%ProgramData%\Micro-Otter`.
Installation and service startup reject reparse points or replaceable ancestors in config and data
paths. Custom data and config directories must be pre-created with private permissions for trusted
system principals.
Configured password, server certificate, private key, and client CA files must use absolute local
paths and be protected from replacement, including when stored outside ProgramData. Only trusted
system principals may access password and private key files.

Optional parameters:
- `-BinaryPath <path>`: Path to `micro-otter.exe`
- `-ConfigSource <path>`: Initial configuration file (copied only if `C:\ProgramData\Micro-Otter\config.json` does not already exist)
- `-NoStart`: Register the service without starting it immediately
- `-NonInteractive`: Preserve the configured authentication mode and skip the prompt. With the
  shipped default configuration this starts the service in `none` mode.

For unattended password provisioning, install with `-NoStart -NonInteractive`, pipe the
password from your secret store into `micro-otter.exe init --password-stdin` using the paths
below, then start `MicroOtter`. The password should never be part of a service command line.

```powershell
$exe = Join-Path $env:ProgramFiles "Micro-Otter\micro-otter.exe"
$data = Join-Path $env:ProgramData "Micro-Otter"
$cfg = Join-Path $data "config.json"
# Run with the password piped on standard input:
# & $exe init --config $cfg --data-dir $data --password-stdin
Start-Service MicroOtter
```

### Uninstalling

```powershell
.\packaging\windows\uninstall-service.ps1
```

Pass `-PurgeData` to also remove `C:\ProgramData\Micro-Otter\`.

## Building the WiX v4 MSI Installer

Requires the [WiX Toolset v4](https://wixtoolset.org/) CLI (`wix`) and the `WixToolset.Util.wixext`
and `WixToolset.UI.wixext` extensions:

```powershell
cargo build --release
wix extension add -g WixToolset.Util.wixext/4.0.5
wix extension add -g WixToolset.UI.wixext/4.0.5
wix build packaging\windows\micro-otter.wxs `
    -ext WixToolset.Util.wixext `
    -ext WixToolset.UI.wixext `
    -arch x64 `
    -d ProductVersion=0.2.3 `
    -d BinaryPath=..\..\target\release\micro-otter.exe `
    -o target\release\micro-otter-v0.2.3-windows-x86_64.msi
```

### Interactive MSI Installation

Double-click the `.msi` package (or run `msiexec /i micro-otter-<tag>-windows-x86_64.msi`) to launch
the setup wizard. The **Security & Authentication Configuration** screen lets you configure any of
the supported security modes before initialization:

- **Password authentication (`password`, default)**: defaults to username `otter` and requires entering
  and confirming a custom password.
- **Mutual Post-Quantum TLS (`mtls_pq`)**: requires the path to the client CA PEM file (for example
  `C:\ProgramData\Micro-Otter\tls\client-ca.pem`).
- **None (`none`)**: unauthenticated evaluation mode (not recommended for production).

During a fresh install, the MSI secures `C:\ProgramData\Micro-Otter`, runs `micro-otter.exe init` to
create `config.json`, `agent-id`, credentials (if applicable), and the self-signed ML-DSA-65 TLS
certificate, registers `MicroOtter` for automatic startup, and starts the service (unless unchecked).
MSI upgrades preserve the existing configuration, agent UUID, and TLS material.

### Silent / CLI MSI Install & Uninstall

All security modes can be configured from the command line using public MSI properties:

| Property | Default | Description |
|---|---|---|
| `AUTH_MODE` | `password` | Security mode: `password`, `mtls_pq`, or `none` |
| `AUTH_USERNAME` | `otter` | Username for `password` mode |
| `AUTH_PASSWORD` | *(required in `password` mode)* | Password for `password` mode (marked hidden so MSI logs redact it) |
| `CLIENT_CA_FILE` | *(required in `mtls_pq` mode)* | Path to client CA PEM file for `mtls_pq` mode |
| `START_SERVICE` | `1` | Set to `0` to register `MicroOtter` without starting it during install |

```powershell
# Password mode (default user: otter)
msiexec /i micro-otter-v0.2.3-windows-x86_64.msi /qn AUTH_PASSWORD="YourStrongPassword"

# Password mode with custom username
msiexec /i micro-otter-v0.2.3-windows-x86_64.msi /qn AUTH_MODE=password AUTH_USERNAME=customuser AUTH_PASSWORD="YourStrongPassword"

# Mutual Post-Quantum TLS (set START_SERVICE=0 if deploying client-ca.pem afterward)
msiexec /i micro-otter-v0.2.3-windows-x86_64.msi /qn AUTH_MODE=mtls_pq CLIENT_CA_FILE="C:\ProgramData\Micro-Otter\tls\client-ca.pem"

# None (evaluation / low-security mode)
msiexec /i micro-otter-v0.2.3-windows-x86_64.msi /qn AUTH_MODE=none

# Silent uninstall (preserves C:\ProgramData\Micro-Otter)
msiexec /x micro-otter-v0.2.3-windows-x86_64.msi /qn
```

### Verify the service

Run `.\packaging\windows\test-service-paths.ps1` in elevated Windows PowerShell to check the stock
ProgramData path, a custom path with a create-only ancestor, an ancestor granting child deletion,
a junction, and external credential paths. The test uses a disposable directory and does not
register a service.

On a Windows test host, run the direct installer from a temporary directory, then use
`sc.exe qc MicroOtter` to check that `BINARY_PATH_NAME` points to the Program Files copy. Check
that a standard user cannot replace that copy or rename its parent directory. Repeat the check
after updating with the PowerShell wrapper and `-NoStart`. Then run `Start-Service MicroOtter`,
`Stop-Service MicroOtter`, and `Start-Service MicroOtter` from an elevated PowerShell terminal.
Use `Get-Service MicroOtter` after each command to check `Running`, `Stopped`, and `Running`
respectively. Run `micro-otter.exe certificate fingerprint` with the explicit service paths before
and after restart; the fingerprint must be unchanged. Uninstall and verify `Get-Service MicroOtter`
no longer finds the service and the ProgramData directory is still present.

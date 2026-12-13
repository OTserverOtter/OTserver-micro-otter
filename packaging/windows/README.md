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

Requires the [WiX Toolset v4](https://wixtoolset.org/) CLI (`wix`) and the `WixToolset.Util.wixext` extension:

```powershell
cargo build --release
wix extension add WixToolset.Util.wixext
wix build packaging\windows\micro-otter.wxs `
    -ext WixToolset.Util.wixext `
    -d ProductVersion=0.1.0 `
    -o target\release\micro-otter-0.1.0-x64.msi
```

### Silent MSI Install / Uninstall

```powershell
msiexec /i micro-otter-0.1.0-x64.msi /qn
msiexec /x micro-otter-0.1.0-x64.msi /qn
```

The MSI registers `MicroOtter` for manual startup so you can set authentication before it first
listens. From an elevated terminal, run:

```powershell
$exe = Join-Path $env:ProgramFiles "Micro-Otter\micro-otter.exe"
$data = Join-Path $env:ProgramData "Micro-Otter"
& $exe init --config (Join-Path $data "config.json") --data-dir $data
Set-Service MicroOtter -StartupType Automatic
Start-Service MicroOtter
```

In unattended deployments, use `init --password-stdin` or `init --non-interactive` before starting
the service. Reapply the desired startup type and start the service after an MSI upgrade.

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

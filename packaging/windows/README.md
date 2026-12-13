# Windows service deployment

## Directory Layout

| Path | Purpose | ACL |
|---|---|---|
| `C:\Program Files\Micro-Otter\micro-otter.exe` | Agent binary | Standard Program Files |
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
The installer registers the native `MicroOtter` service with both configuration and data paths
under `%ProgramData%\Micro-Otter`.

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

On a Windows test host, install with `-NoStart`, then run `Start-Service MicroOtter`,
`Stop-Service MicroOtter`, and `Start-Service MicroOtter` from an elevated PowerShell terminal.
Use `Get-Service MicroOtter` after each command to check `Running`, `Stopped`, and `Running`
respectively. Run `micro-otter.exe certificate fingerprint` with the explicit service paths before
and after restart; the fingerprint must be unchanged. Uninstall and verify `Get-Service MicroOtter`
no longer finds the service and the ProgramData directory is still present.

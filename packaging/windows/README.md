# Windows Packaging & Service Deployment — OTserver Micro-Otter

## Directory Layout

| Path | Purpose | ACL |
|---|---|---|
| `C:\Program Files\Micro-Otter\micro-otter.exe` | Agent binary | Standard Program Files |
| `C:\ProgramData\Micro-Otter\config.json` | Agent configuration | `SYSTEM` & `Administrators` only |
| `C:\ProgramData\Micro-Otter\tls\` | Server ML-DSA-65 cert/key & client CA | `SYSTEM` & `Administrators` only |
| `C:\ProgramData\Micro-Otter\secrets\` | Password file (when using `password` mode) | `SYSTEM` & `Administrators` only |

## PowerShell Service Installation

Build the release binary first (`cargo build --release`), then run from an elevated PowerShell prompt:

```powershell
.\packaging\windows\install-service.ps1
```

Optional parameters:
- `-BinaryPath <path>`: Path to `micro-otter.exe`
- `-ConfigSource <path>`: Initial configuration file (copied only if `C:\ProgramData\Micro-Otter\config.json` does not already exist)
- `-NoStart`: Register the service without starting it immediately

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

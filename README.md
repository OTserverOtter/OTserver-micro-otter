# OTserver Micro-Otter

**OTserver Micro-Otter** is a standalone, read-only Rust endpoint inventory agent for Linux and Windows. It collects host identity, hardware, operating system, network, installed software, and optional security posture information in the background and exposes a deterministic, schema-validated JSON API over mandatory post-quantum TLS 1.3.

## Key Properties

- **Strictly Read-Only**: Only `GET` and `HEAD` HTTP requests are supported. Requests never trigger live collection, disk writes, or command execution; every response is served from an in-memory atomic cache snapshot.
- **Mandatory Post-Quantum TLS 1.3**: Enforces TLS 1.3 with hybrid **X25519MLKEM768** key exchange and **ML-DSA-65** certificates. Automatically generates a self-signed ML-DSA-65 certificate when none is configured.
- **Flexible Authentication**: Supports `mtls_pq` (mutual post-quantum TLS), `password` (HTTP Basic over PQ-TLS with constant-time verification), and `none` (evaluation mode with prominent startup warning), combined with CIDR network allow-lists.
- **Deterministic & Cache-Friendly**: Canonical compact JSON serialization with strong SHA-256 `ETag` headers, `If-None-Match` / `304 Not Modified` support, and optional `gzip` compression.
- **Extensible & Safe**: Supports administrator-defined `custom` attributes and schema-validated field `overrides` from `static`, `file`, or opt-in bounded `command` sources, plus `exclude_fields` redaction.

## Contracts & Specifications

- **Inventory Schema (v1)**: [`contracts/inventory-v1.schema.json`](contracts/inventory-v1.schema.json)
- **Configuration Schema (v1)**: [`contracts/configuration-v1.schema.json`](contracts/configuration-v1.schema.json)
- **Wire Protocol & API Spec**: [`contracts/protocol.md`](contracts/protocol.md)

## API Endpoints

Default listener: `https://<host>:7984`

| Endpoint | Description |
|---|---|
| `GET /` | Agent version, persistent UUID, and endpoint index |
| `GET /api/v1/all` | Full inventory document (supports `?include=identity,hardware,os,network,software,security,custom,overrides,status`) |
| `GET /api/v1/identity` | Hostname, FQDN, manufacturer, model, serial, SMBIOS UUID, asset tag, virtualization |
| `GET /api/v1/hardware` | CPU, memory, DIMMs, motherboard, BIOS, storage, graphics, TPM |
| `GET /api/v1/os` | OS family, distribution, edition, version, build, kernel, install & boot times |
| `GET /api/v1/network` | Interfaces, MACs, IPv4/IPv6 addresses, gateways, DNS servers |
| `GET /api/v1/software` | Installed packages and applications (Linux package managers & Windows registry/MSI/AppX) |
| `GET /api/v1/security` | Secure Boot, TPM, firewall, disk encryption, security software, OS updates (opt-in) |
| `GET /api/v1/custom` | Administrator-defined custom attributes |
| `GET /api/v1/status` | Per-collector health, timestamps, durations, and sanitized error states |

## Example Configurations

Ready-to-use configuration examples are provided in [`examples/`](examples/):

- [`examples/default.json`](examples/default.json) — Default settings (`authentication.mode: "none"`, self-signed ML-DSA-65 cert)
- [`examples/password.json`](examples/password.json) — HTTP Basic auth over PQ-TLS with CIDR restrictions
- [`examples/mtls-pq.json`](examples/mtls-pq.json) — Mutual post-quantum TLS (`mtls_pq`) with ML-DSA-65 certificates
- [`examples/custom-linux.json`](examples/custom-linux.json) — Linux custom attributes and overrides (`static`, `file`, `command`)
- [`examples/custom-windows.json`](examples/custom-windows.json) — Windows custom attributes, PowerShell command source, and `exclude_fields`

## Building & Running

### Prebuilt Release Packages & Binaries

Tagged releases (`vX.Y.Z`) automatically publish installers, native Linux packages, standalone archives, and `SHA256SUMS.txt` on GitHub Releases:

| Artifact | Target | Runtime Compatibility / Format |
|---|---|---|
| `micro-otter-<tag>-windows-x86_64.msi` | `x86_64-pc-windows-msvc` (`+crt-static`) | Windows MSI installer (GUI + silent CLI, initializes config & Windows service) |
| `micro-otter-<tag>-windows-x86_64.zip` | `x86_64-pc-windows-msvc` (`+crt-static`) | Portable archive — Windows 10/11, Server & IoT LTSC (no VC++ Redistributable required) |
| `micro-otter-<tag>-linux-x86_64.deb` / `.rpm` | `x86_64-unknown-linux-musl` | APT (`.deb`) and RPM (`.rpm`) packages with systemd unit, sysusers, and tmpfiles |
| `micro-otter-<tag>-linux-arm64.deb` / `.rpm` | `aarch64-unknown-linux-musl` | APT (`.deb`) and RPM (`.rpm`) packages for 64-bit ARM |
| `micro-otter-<tag>-linux-armv7.deb` / `.rpm` | `armv7-unknown-linux-musleabihf` | APT (`.deb`) and RPM (`.rpm`) packages for hard-float ARMv7 (`armhf` / `armv7hl`) |
| `micro-otter-<tag>-linux-{x86_64,arm64,armv7}.tar.gz` | `*-unknown-linux-musl*` | Standalone static ELF binary archives — no `glibc` dependency |

Verify downloads before deploying:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

#### Installing on Linux (APT / RPM)

```bash
# Debian / Ubuntu (APT)
sudo apt install ./micro-otter-<tag>-linux-x86_64.deb

# RHEL / Rocky / AlmaLinux / Fedora / SUSE (RPM)
sudo dnf install ./micro-otter-<tag>-linux-x86_64.rpm
# or: sudo rpm -Uvh ./micro-otter-<tag>-linux-x86_64.rpm

# Initialize global config, credentials, persistent UUID, and ML-DSA-65 cert, then enable the service
sudo micro-otter init --global
sudo systemctl enable --now micro-otter.service
```

#### Installing on Windows (MSI)

Run `micro-otter-<tag>-windows-x86_64.msi` interactively to choose the security mode (`password` with default user `otter` and a custom password, `mtls_pq`, or `none`), initialize `C:\ProgramData\Micro-Otter\config.json` and TLS material, and register the `MicroOtter` Windows service.

For silent / CLI deployment via `msiexec`:

```powershell
# Default password mode (username defaults to 'otter')
msiexec /i micro-otter-<tag>-windows-x86_64.msi /qn AUTH_PASSWORD="YourStrongPassword"

# Password mode with custom username
msiexec /i micro-otter-<tag>-windows-x86_64.msi /qn AUTH_MODE=password AUTH_USERNAME=customuser AUTH_PASSWORD="YourStrongPassword"

# Mutual Post-Quantum TLS (mtls_pq)
msiexec /i micro-otter-<tag>-windows-x86_64.msi /qn AUTH_MODE=mtls_pq CLIENT_CA_FILE="C:\ProgramData\Micro-Otter\tls\client-ca.pem"

# Evaluation mode (no authentication)
msiexec /i micro-otter-<tag>-windows-x86_64.msi /qn AUTH_MODE=none
```

See [Windows service deployment](packaging/windows/README.md) for all MSI properties and PowerShell scripts.

### Building from Source

OTserver Micro-Otter runs cleanly **without root or Administrator privileges** by default (listening on unprivileged port `7984` and storing config/state in user directories):

```bash
cargo build --release

# Initialize user config, persistent UUID, and self-signed ML-DSA-65 cert (no root needed)
./target/release/micro-otter init

# Run the read-only HTTPS inventory server
./target/release/micro-otter serve

# Or initialize system-wide global configuration (requires sudo / Administrator)
sudo ./target/release/micro-otter init --global
```

In a terminal, `init` asks you to enter and confirm a password when authentication is unset or
set to `none`. Input is hidden, the default username is `otter`, and existing password and mTLS
configurations are preserved. You can also select any security mode explicitly via
`--auth-mode <password|mtls_pq|none>` (with `--username <user>`, `--password-stdin`, or
`--client-ca-file <path>`). Use `init --non-interactive` to keep the current authentication
settings or initialize a new configuration in `none` mode. Both cases can still start the agent.
`serve` requires an existing configuration; run `init` first on a new installation.

### Configuration & Data Directory Resolution

When `--config` is not explicitly provided, Micro-Otter resolves paths in **user-first, global-fallback** order:

1. **User config** (if it exists)
2. **Global config** (if it exists)
3. **User config path** (the destination for `init` on first run)

| Platform | Scope | Config File | Persistent Data Directory (UUID & TLS) |
|---|---|---|---|
| **Linux** | User (default) | `$XDG_CONFIG_HOME/micro-otter/config.json` (fallback: `$HOME/.config/micro-otter/config.json`) | `$XDG_DATA_HOME/micro-otter` (fallback: `$HOME/.local/share/micro-otter`) |
| **Linux** | Global (`init --global`) | `/etc/micro-otter/config.json` | `/var/lib/micro-otter` |
| **Windows** | User (default) | `%APPDATA%\Micro-Otter\config.json` (fallback: `%USERPROFILE%\.config\micro-otter\config.json`) | `%LOCALAPPDATA%\Micro-Otter` (fallback: `%USERPROFILE%\.local\share\micro-otter`) |
| **Windows** | Global (`init --global`) | `C:\ProgramData\Micro-Otter\config.json` | `C:\ProgramData\Micro-Otter` |

When `--data-dir` is omitted, the data directory is paired with the resolved config scope (user config -> user data dir, global config -> global data dir, with automatic fallback to user data dir if a non-root process cannot write to the global data directory). Pass `--config <path>` and/or `--data-dir <path>` to override either location explicitly (`init --global` cannot be combined with `--config`).

### Updating Configuration via CLI

Use `micro-otter config` to inspect or update common settings without manually editing JSON (all changes are schema-validated before saving atomically, and global Linux service permissions are preserved):

```bash
# Inspect current settings
sudo micro-otter config --global show

# Switch to password mode (interactive hidden prompt or --password-stdin / --generate-password)
sudo micro-otter config --global set --auth-mode password --username otter --prompt-password

# Restrict allowed hosts/CIDRs (bare IPs are normalized to /32 or /128)
sudo micro-otter config --global set --allowed-host 10.10.0.25 --allowed-network 192.168.10.0/24

# Configure mutual PQ-TLS or custom ML-DSA-65 server certificates
sudo micro-otter config --global set --auth-mode mtls_pq --client-ca-file /etc/micro-otter/certs/client-ca.pem
sudo micro-otter config --global set --certificate-file /etc/micro-otter/certs/server.pem --private-key-file /etc/micro-otter/certs/server.key

# Enable optional collectors (e.g., security) and validate
sudo micro-otter config --global set --enable-collector security
sudo micro-otter config --global validate
```

### Install as a service

On Linux with systemd, run from the release directory:

```bash
sudo ./micro-otter install
sudo systemctl start micro-otter.service
```

`install` enables the service at boot and prompts for a password in a terminal when needed.
It installs the executable into `/usr/local/bin` and runs it as the dedicated `micro-otter`
account. Configuration and its installer-managed password are root-owned and readable by the
service group under `/etc/micro-otter`; the agent creates its UUID and TLS material in
`/var/lib/micro-otter`. Use `install --non-interactive` to preserve an existing configuration
or provision a new one in `none` mode, or pipe a password into `install --password-stdin`.

Service paths are explicit. If using a custom Linux `--config`, place it under a root-owned
directory that the service can traverse. A custom `--data-dir` must already be a private `0700`
directory owned by `micro-otter`. Use the same `--config` and `--data-dir` when inspecting
service state with `doctor` or `certificate info`. Stop the service before changing its
configuration or replacing its registration. `sudo micro-otter uninstall` removes the
CLI-installed systemd unit and preserves configuration and state.

When upgrading an older Linux service, check its effective data directory before starting the
new unit. A packaged unit that omitted `--data-dir` may have stored `agent-id` and `tls/` in
`/var/lib/micro-otter/.local/share/micro-otter`. With the service stopped, move those files into
`/var/lib/micro-otter` if the corresponding files are absent there. Preserve their ownership
and permissions, and keep any paths referenced in the configuration accessible to the service.

On Windows, run `packaging\windows\install-service.ps1` from an elevated PowerShell terminal.
It installs the executable, restricts access to service data, prompts for a password if needed,
and starts the native `MicroOtter` service. See [Windows service deployment](packaging/windows/README.md)
for unattended and MSI installation.

## Using as a Rust Library (Otter Integration)

OTserver Otter and other Rust applications can import `micro-otter` as a library crate with fine-grained Cargo features:

| Feature | Description |
|---|---|
| *(none / `default-features = false`)* | Pure `inventory-v1` serde types (`InventoryDocument`, `InventorySection`, ...) and typed envelope parser (`parse_inventory_str`, `parse_inventory_slice`). |
| `schema` | Draft 2020-12 JSON Schema validation against `contracts/inventory-v1.schema.json` (`InventoryValidator`, `parse_and_validate_inventory_*`, `validate_inventory_document`). |
| `collect` | In-process host inventory collection (`collect_inventory(&CollectOptions)`) honoring section selection, with no HTTP server, TLS stack, or CLI dependencies. Implies `schema`. |
| `client` | Mandatory PQ-TLS 1.3 (`X25519MLKEM768` + `ML-DSA-65`) HTTPS client (`MicroOtterClient`) for polling remote agents over `/api/v1/all`. Implies `schema`. |
| `server` | Embedded PQ-TLS HTTPS server, background scheduler, and `micro_otter::app` lifecycle helpers. Implies `collect`. |
| `cli` | Enables the `micro-otter` binary (`clap`, `tracing-subscriber`). Implies `server`. |

```toml
[dependencies]
micro-otter = { path = "../OTserver-micro-otter", default-features = false, features = ["collect", "client"] }
```

### Collecting Local Host Inventory In-Process

```rust,no_run
use micro_otter::{CollectOptions, InventorySection, collect_inventory, validate_inventory_document};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let opts = CollectOptions::with_sections([
    InventorySection::Identity,
    InventorySection::Hardware,
    InventorySection::Os,
    InventorySection::Network,
    InventorySection::Software,
]);
let doc = collect_inventory(&opts).await?;
validate_inventory_document(&doc)?;
# Ok(())
# }
```

### Polling an Endpoint Over Mandatory PQ-TLS 1.3

```rust,no_run
use micro_otter::{
    ClientAuth, ClientTrustPolicy, FetchOutcome, InventorySection,
    MicroOtterClient, MicroOtterClientConfig,
};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let cfg = MicroOtterClientConfig::new(
    "192.168.10.25",
    7984,
    ClientTrustPolicy::PinnedFingerprint {
        sha256_hex: "aa:bb:cc:...".into(),
    },
    ClientAuth::Password {
        username: "otter".into(),
        password: "super-secret-password".into(),
    },
);

let client = MicroOtterClient::new(cfg)?;
let root = client.fetch_root().await?;
println!("Agent {} (v{})", root.agent.id, root.agent.version);

match client.fetch_all(Some(&[InventorySection::Identity, InventorySection::Os]), None).await? {
    FetchOutcome::Modified { data, etag } => {
        println!("Fetched inventory (ETag: {etag:?}), host={:?}", data.identity);
    }
    FetchOutcome::NotModified { .. } => {}
}
# Ok(())
# }
```

You can also embed the full agent lifecycle or offline collection directly via `micro_otter::app` (`init_installation`, `collect_inventory_once`, `validate_config_file`, `run_doctor`, `start_agent`).

## Security

See [`SECURITY.md`](SECURITY.md) for the security model, post-quantum TLS requirements, hardening recommendations, and vulnerability disclosure process.

## License

- **Micro-Otter Agent Implementation**: Licensed under the **GNU Affero General Public License v3.0 (AGPLv3)** (`AGPL-3.0-only`) or a commercial license for proprietary use without AGPLv3 copyleft obligations. For commercial licensing, enterprise features, or managed hosting, visit otserver.org/enterprise. See [`LICENSE`](LICENSE).
- **Protocol & Specifications (`contracts/`)**: The wire protocol specification and all JSON schemas and specifications under [`contracts/`](contracts/) are licensed under the **MIT License** (`MIT`). See [`contracts/LICENSE`](contracts/LICENSE).

# Security Policy — OTserver Micro-Otter

## Security Model

OTserver Micro-Otter is designed as a minimal-privilege, strictly read-only inventory agent:

1. **No Remote Mutation or Execution**:
   - The HTTP server accepts only `GET` and `HEAD`.
   - Incoming HTTP requests never trigger inventory collection, filesystem reads, or subprocess execution; all responses are served from an in-memory snapshot updated asynchronously by the background scheduler.
2. **Mandatory Post-Quantum TLS 1.3**:
   - Plaintext HTTP is never served.
   - Only TLS 1.3 with hybrid **X25519MLKEM768** key exchange and **ML-DSA-65** signatures is negotiated.
   - Classical-only TLS handshakes and TLS versions below 1.3 are rejected.
3. **Fail-Closed Configuration Validation**:
   - Invalid CIDR blocks, mismatched certificate/key pairs, missing `password_file` (in `password` mode), missing `client_ca_file` (in `mtls_pq` mode), or overrides targeting protected paths (`schema`, `schema_version`, `agent`, `status`, `overrides`, `authentication`) cause startup to fail closed.
4. **Bounded Opt-In Command Sources**:
   - `commands.enabled` defaults to `false`.
   - When enabled, command sources run only on their configured background schedule (never on HTTP request), with bounded concurrency (`commands.max_concurrent`), strict execution timeouts (`timeout_ms`) that terminate hung child processes, capped stdout capture (`max_output_bytes`), and non-interactive/no-profile shell flags.
5. **Sanitized Telemetry**:
   - Collector and source errors exposed via `/api/v1/status` are sanitized and must not include secrets, credentials, or sensitive host paths.

## Hardening Recommendations for Production

- **Use `mtls_pq` Authentication**: Prefer `authentication.mode = "mtls_pq"` with an organization-managed ML-DSA-65 client CA. Avoid `authentication.mode = "none"` outside isolated evaluation environments.
- **Restrict `server.allowed_networks`**: Limit CIDR ranges to your inventory collector / OTserver management subnets rather than `0.0.0.0/0` and `::/0`.
- **Keep `commands.enabled = false`** unless custom command sources are explicitly required. When enabled, prefer direct `executable` + `arguments` over shell invocations and protect the configuration file with root/SYSTEM-only write permissions (`0600` on Linux, restrictive ACLs on Windows).
- **Protect Credential Files**: Store `tls.private_key_file` and `authentication.password_file` with strict permissions readable only by the Micro-Otter service account.
- **Least Privilege**: Run Micro-Otter under a dedicated service account with only the read permissions needed for enabled collectors.
- **Redact Sensitive Fields**: Use `exclude_fields` to omit fields such as hardware serial numbers if not required by your inventory policy.

## Reporting a Vulnerability

If you discover a security vulnerability in OTserver Micro-Otter, please report it privately to the maintainers rather than opening a public issue. Include:

- A description of the vulnerability and its potential impact.
- Steps to reproduce or a minimal proof of concept.
- Affected version and operating system details.

We will acknowledge receipt promptly and coordinate remediation and disclosure.

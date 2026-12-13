# AGENTS.md — OTserver Micro-Otter Engineering Guardrails

OTserver Micro-Otter is a standalone, read-only, post-quantum HTTPS endpoint inventory agent designed for long-running deployment on resource-constrained OT, industrial, and enterprise systems. Every change MUST respect the invariants below.

---

## 1. Low Resource Impact & OT Suitability Guards

- **Resource budgets**:
  - Idle CPU: `< 0.1%` (strictly event-driven / timer-driven; zero busy loops or continuous polling).
  - Idle RAM: `< 20 MB` RSS (keep Tokio runtime worker threads bounded, e.g. `worker_threads = 2`, and avoid duplicating large buffers).
  - Release binary size: `< 15 MB` (preserve `[profile.release]` `lto = "thin"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`).
- **Targeted `sysinfo` usage ONLY**:
  - **NEVER** call `sysinfo::System::new_all()`, `refresh_all()`, `refresh_processes()`, or enumerate OS processes/users/unrelated subsystems (which scan `/proc/[pid]` and spike CPU/RAM).
  - Always construct `System::new()` and call only the minimal targeted refresh (`CpuRefreshKind::nothing()`, `MemoryRefreshKind::nothing().with_ram()`).
- **Zero work on the HTTP hot path**:
  - **NEVER** perform live inventory collection, disk I/O, or subprocess execution inside HTTP request handlers (`src/server/routes.rs`).
  - Serve exclusively from the preassembled atomic `InventorySnapshot` in `InventoryCache`, checking `If-None-Match` (`304 Not Modified`) before copying or compressing bodies.
- **Bound every in-memory structure and concurrency limit**:
  - Every per-IP map, rate limiter, cache, queue, and buffer MUST enforce a hard upper bound and prune expired entries (e.g. `MAX_TRACKED_AUTH_IPS`, `MAX_TRACKED_CONN_IPS`, `max_connections`, `max_header_bytes`, `max_output_bytes`).
  - Never insert into a rate-limiter map on read-only checks for valid requests.
- **Minimal, bounded external I/O & dependencies**:
  - **NEVER** perform unrestricted/recursive filesystem scans.
  - **NEVER** refresh package repositories or make outbound network calls (read local package databases directly whenever possible).
  - Bound every subprocess with a strict timeout, `Stdio::null()` stdin, `kill_on_drop(true)`, and stdout/stderr byte caps.
  - Avoid adding new crate dependencies unless strictly necessary; prefer stdlib or existing crates.

---

## 2. Compatibility & Contract Guards

- **v1 Schema & API backward compatibility**:
  - `contracts/inventory-v1.schema.json` and `contracts/configuration-v1.schema.json` are stable v1 contracts. Never remove, rename, or change the type of existing v1 fields or endpoints (`/`, `/api/v1/all`, `/api/v1/{section}`, `/api/v1/status`).
  - Keep `src/overrides.rs::built_in_inventory_schema()` synchronized with `contracts/inventory-v1.schema.json`.
- **Deterministic output & ETags**:
  - All JSON responses MUST be canonically ordered (normalized arrays, sorted keys) so identical logical state produces byte-identical JSON and identical strong SHA-256 `ETag`s.
  - Never include wall-clock timestamps or request-specific jitter inside inventory payloads (timestamps belong in `/api/v1/status` or OS lifecycle fields only).
- **Failure safety (never mask errors as empty `ok` inventories)**:
  - A collector failure MUST NEVER emit an empty array/object with `status = "ok"`.
  - If prior valid data exists in cache, preserve it and transition the collector state to `stale`; otherwise emit `error` with a sanitized, single-line, length-bounded message.
  - Never guess Package URLs (PURLs): omit `purl` whenever distro/namespace or version is unknown.

---

## 3. Security & Cryptographic Guards

- **Mandatory Post-Quantum TLS 1.3**:
  - Enforce TLS 1.3 ONLY with hybrid key exchange `X25519MLKEM768`, `ML-DSA-65` (FIPS 204, OID `2.16.840.1.101.3.4.3.18`) certificates and signatures, and `TLS13_AES_256_GCM_SHA384` / `TLS13_CHACHA20_POLY1305_SHA256` ciphers. Disable TLS 0-RTT (`max_early_data_size = 0`).
  - **NEVER** enable the `tls12` feature on `rustls` in `[dependencies]` (permitted only in `[dev-dependencies]` for negative downgrade tests).
- **Memory safety**:
  - Preserve `#![forbid(unsafe_code)]` at the crate root in both `src/lib.rs` and `src/main.rs`.
- **Strictly read-only agent**:
  - Allow only `GET` and `HEAD` HTTP methods (`405 Method Not Allowed` with `Allow: GET, HEAD` for all others). No write endpoints, no CORS headers, no remote command execution APIs.
  - Enforce pre-TLS IP CIDR allowlists strictly on the TCP peer socket IP (never trust `X-Forwarded-For` or other HTTP forwarding headers).
  - Compare credentials in constant time (`subtle::ConstantTimeEq`) and never log secrets or expose them in `Debug` output.
- **Windows safety**:
  - **NEVER** query WMI `Win32_Product` (which triggers MSI consistency checks and repairs on endpoints). Read the HKLM Uninstall registry keys read-only instead.

---

## 4. Testing Discipline

- Keep the test suite lean, deterministic, and focused on **critical invariants**:
  - v1 JSON schema & API contract compatibility
  - Deterministic normalization & ETag stability
  - PQ-TLS 1.3 enforcement & downgrade rejection, auth, CIDR allowlist, and rate-limit bounds
  - Collector failure safety (preserving stale data, rejecting corrupt DBs without emitting empty `ok`)
- Do **not** bloat the test suite with redundant tests for trivial getters, formatting helpers, or uncritical paths.
- Before finishing any change, verify with:
  ```bash
  cargo fmt --check
  cargo clippy --offline --all-targets -- -D warnings
  cargo test --offline --lib
  ```

---

## 5. Release & GitHub Actions Guardrails

- **Keep `Cargo.toml`, `Cargo.lock`, and git tags strictly synchronized**:
  - `.github/workflows/release.yml` enforces that the pushed tag (`vX.Y.Z`) exactly matches `Cargo.toml` `package.version` (`X.Y.Z`) and executes all checks and builds with `--locked`.
  - Whenever bumping `package.version`, update `Cargo.lock` in the same commit and verify with `cargo clippy --locked --offline --all-targets -- -D warnings` before tagging.
- **`rust-musl-cross` toolchain reinstall**:
  - `ghcr.io/rust-cross/rust-musl-cross:*` containers strip `share/doc` (e.g., `share/doc/clippy/README.md`) from the pre-installed `stable` toolchain, causing in-place `rustup toolchain install stable` upgrades to fail when uninstalling `clippy-preview`.
  - Preserve the `rm -rf "$(rustup show home)/toolchains/stable-"*` step before `rustup toolchain install stable --profile minimal --no-self-update` in `.github/workflows/release.yml`.
- **Dry-run before tagging**:
  - Validate release workflow or cross-compilation changes using `gh workflow run release.yml --ref main` (`workflow_dispatch`) to verify all four targets (`linux-x86_64`, `linux-arm64`, `linux-armv7`, `windows-x86_64`) and `SHA256SUMS.txt` before pushing a `vX.Y.Z` tag.

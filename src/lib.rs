//! OTserver Micro-Otter core library.
//!
//! Can be embedded directly by **OTserver Otter** or other Rust applications with
//! `default-features = false` (omitting CLI-only dependencies like `clap` and
//! `tracing-subscriber`).
//!
//! # Architecture
//! - [`app`] — High-level reusable agent lifecycle, offline collection, config validation,
//!   password generation, diagnostics, and `RunningAgent` handle.
//! - [`client`] — Mandatory Post-Quantum TLS 1.3 (`X25519MLKEM768` + `ML-DSA-65`) HTTP client
//!   for polling Micro-Otter endpoints with CA bundle or constant-time SHA-256 fingerprint pinning,
//!   HTTP Basic or `mtls_pq` auth, gzip, `ETag`/`304`, and v1 JSON Schema validation.
//! - [`inventory`] — Platform-independent v1 inventory schema types (`InventoryDocument`,
//!   `InventorySection`, `RootIdentification`, `StatusResponse`).
//! - [`config`] — Fail-closed v1 configuration model and path resolution.
//! - [`cache`] — Atomic in-memory inventory snapshot cache and deterministic ETag renderer.
//! - [`collectors`] — Platform collector trait definitions and implementations.
//! - [`overrides`] — 7-step override & assembly pipeline with built-in v1 JSON Schema validation.
//! - [`scheduler`] — Background periodic inventory collection scheduler.
//! - [`server`] — Mandatory PQ-TLS 1.3 read-only HTTPS server, certificates, auth, and CIDR allowlist.
//! - [`sources`] — Unified `static`, `file`, and bounded `command` source evaluators.

#![forbid(unsafe_code)]

pub mod app;
pub mod cache;
pub mod client;
pub mod collectors;
pub mod config;
pub mod inventory;
pub mod overrides;
pub mod platform;
pub mod scheduler;
pub mod server;
pub mod sources;

// Convenient top-level re-exports for Rust library consumers (e.g. OTserver Otter).
pub use crate::app::{AppError, DoctorReport, InitResult, RunningAgent};
pub use crate::client::{
    ClientAuth, ClientError, ClientTrustPolicy, FetchOutcome, MicroOtterClient,
    MicroOtterClientConfig,
};
pub use crate::config::{AuthMode, Config, ConfigError, ResolvedPaths};
pub use crate::inventory::{
    AgentInfo, CollectorState, InventoryDocument, InventorySection, RootIdentification,
    StatusResponse,
};

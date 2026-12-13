//! OTserver Micro-Otter core library.
//!
//! Can be embedded directly by **OTserver Otter** or other Rust applications with fine-grained
//! Cargo features:
//! - Default features (`["collect", "client", "server", "cli"]`): full agent binary & library.
//! - `default-features = false`: zero-bloat `inventory-v1` serde types + envelope parser
//!   ([`inventory`], [`schema`]).
//! - `features = ["schema"]`: Draft 2020-12 JSON Schema validation against
//!   `contracts/inventory-v1.schema.json` ([`InventoryValidator`]).
//! - `features = ["collect"]`: in-process host inventory collection ([`collect_inventory`],
//!   [`CollectOptions`]) with no HTTP server, TLS stack, or CLI dependencies.
//! - `features = ["client"]`: mandatory Post-Quantum TLS 1.3 (`X25519MLKEM768` + `ML-DSA-65`)
//!   HTTPS client ([`MicroOtterClient`]) for polling remote Micro-Otter agents.
//! - `features = ["server"]`: embedded PQ-TLS HTTPS server, background scheduler, and [`app`]
//!   lifecycle helpers.
//! - `features = ["cli"]`: enables the `micro-otter` binary (`clap` + `tracing-subscriber`).
//!
//! # Architecture
//! - [`inventory`] — Platform-independent v1 inventory schema types (`InventoryDocument`,
//!   `InventorySection`, `RootIdentification`, `StatusResponse`).
//! - [`schema`] — Authoritative `contracts/inventory-v1.schema.json` parser & validator.
//! - [`collect`] (`feature = "collect"`) — In-process host inventory collector API.
//! - [`client`] (`feature = "client"`) — Mandatory PQ-TLS 1.3 HTTP client for polling agents.
//! - [`pq_tls`] (`feature = "client"` or `"server"`) — Shared PQ-TLS crypto provider & X.509
//!   ML-DSA-65 certificate inspection helpers.
//! - [`config`], [`cache`], [`collectors`], [`overrides`], [`platform`], [`sources`]
//!   (`feature = "collect"`) — Collection, normalization, override, and caching internals.
//! - [`app`], [`scheduler`], [`server`] (`feature = "server"`) — Full embedded agent lifecycle,
//!   periodic scheduler, and read-only PQ-TLS HTTPS server.

#![forbid(unsafe_code)]

pub mod inventory;
#[cfg(any(feature = "client", feature = "collect"))]
mod protocol;
pub mod schema;

#[cfg(any(feature = "client", feature = "server"))]
pub mod pq_tls;

#[cfg(feature = "collect")]
pub mod cache;
#[cfg(feature = "collect")]
pub mod collect;
#[cfg(feature = "collect")]
pub mod collectors;
#[cfg(feature = "collect")]
pub mod config;
#[cfg(feature = "collect")]
pub mod overrides;
#[cfg(feature = "collect")]
pub mod platform;
#[cfg(feature = "collect")]
pub mod sources;

#[cfg(feature = "client")]
pub mod client;

#[cfg(feature = "server")]
pub mod app;
#[cfg(feature = "server")]
pub mod scheduler;
#[cfg(feature = "server")]
pub mod server;

// Always-available v1 inventory data model and typed parser re-exports.
pub use crate::inventory::{
    AgentInfo, CollectorState, InventoryDocument, InventorySection, RootIdentification,
    StatusResponse,
};
pub use crate::schema::{
    INVENTORY_SCHEMA_JSON, InventoryValidationError, parse_inventory_slice, parse_inventory_str,
    parse_inventory_value, validate_inventory_envelope,
};

// JSON Schema Draft 2020-12 validation re-exports (`feature = "schema"`).
#[cfg(feature = "schema")]
pub use crate::schema::{
    InventoryValidator, parse_and_validate_inventory_slice, parse_and_validate_inventory_str,
    parse_and_validate_inventory_value, validate_inventory_document, validate_inventory_value,
};

// Shared PQ-TLS certificate/crypto metadata re-exports (`feature = "client"` or `"server"`).
#[cfg(any(feature = "client", feature = "server"))]
pub use crate::pq_tls::{CertificateError, CertificateInfo, OID_ML_DSA_65, sha256_fingerprint_hex};

// In-process host collection & config re-exports (`feature = "collect"`).
#[cfg(feature = "collect")]
pub use crate::collect::{
    CollectError, CollectOptions, DEFAULT_COLLECTOR_TIMEOUT, collect_inventory,
    collect_inventory_with_config,
};
#[cfg(feature = "collect")]
pub use crate::config::{Config, ConfigError, ResolvedPaths};
#[cfg(any(feature = "client", feature = "collect"))]
pub use crate::protocol::AuthMode;

// Remote PQ-TLS HTTPS client re-exports (`feature = "client"`).
#[cfg(feature = "client")]
pub use crate::client::{
    ClientAuth, ClientError, ClientTrustPolicy, DEFAULT_CLIENT_PORT, FetchOutcome,
    MicroOtterClient, MicroOtterClientConfig,
};

// Embedded agent & server lifecycle re-exports (`feature = "server"`).
#[cfg(feature = "server")]
pub use crate::app::{AppError, DoctorReport, InitOptions, InitResult, InitSecurity, RunningAgent};

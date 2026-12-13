use serde::{Deserialize, Serialize};

/// Supported client authentication modes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    #[default]
    None,
    Password,
    MtlsPq,
}

#[cfg(any(feature = "client", feature = "server"))]
pub(crate) const ENCRYPTION_HEADER: &str = "micro-otter-encryption";
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) const AUTH_MODE_HEADER: &str = "micro-otter-auth-mode";
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) const PQ_TLS_13: &str = "pq-tls-1.3";

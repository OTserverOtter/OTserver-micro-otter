//! Mandatory Post-Quantum TLS 1.3 configuration (`rustls` + `aws-lc-rs`).
//!
//! Enforces:
//! - TLS 1.3 ONLY (no TLS 1.2 or earlier)
//! - Hybrid post-quantum key exchange `X25519MLKEM768` ONLY (no conventional fallback)
//! - `ML-DSA-65` (FIPS 204) certificate & handshake signature verification ONLY
//! - Strong AEAD ciphers ONLY (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`)
//! - TLS 0-RTT disabled (`max_early_data_size = 0`)

use std::sync::Arc;

use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use thiserror::Error;

use crate::config::{AuthMode, Config};
use crate::server::certificates::{
    CertificateError, LoadedCertificateMaterial, load_and_validate_ca_bundle,
};

pub use crate::pq_tls::strict_pq_crypto_provider;

/// Errors building the mandatory PQ-TLS configuration.
#[derive(Debug, Error)]
pub enum TlsError {
    #[error("certificate error: {0}")]
    Certificate(#[from] CertificateError),

    #[error("tls.client_ca_file is required for authentication.mode = 'mtls_pq'")]
    MissingClientCa,

    #[error("failed to build rustls TLS configuration: {0}")]
    Rustls(#[from] rustls::Error),

    #[error("failed to build client certificate verifier: {0}")]
    ClientVerifier(String),
}

/// Builds the mandatory PQ-TLS 1.3 [`rustls::ServerConfig`] for Micro-Otter.
pub fn build_server_tls_config(
    config: &Config,
    cert_material: &LoadedCertificateMaterial,
) -> Result<Arc<ServerConfig>, TlsError> {
    let provider = strict_pq_crypto_provider();
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;

    let mut server_cfg = match config.authentication.mode {
        AuthMode::None | AuthMode::Password => builder
            .with_no_client_auth()
            .with_single_cert(cert_material.certs.clone(), cert_material.key.clone_key())?,
        AuthMode::MtlsPq => {
            let ca_path = config
                .tls
                .client_ca_file
                .as_deref()
                .ok_or(TlsError::MissingClientCa)?;
            let ca_certs = load_and_validate_ca_bundle(ca_path)?;
            let mut root_store = RootCertStore::empty();
            for ca in ca_certs {
                root_store.add(ca)?;
            }
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider)
                    .build()
                    .map_err(|e| TlsError::ClientVerifier(e.to_string()))?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(cert_material.certs.clone(), cert_material.key.clone_key())?
        }
    };

    // Explicitly disable TLS 0-RTT early data.
    server_cfg.max_early_data_size = 0;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok(Arc::new(server_cfg))
}

/// Builds a strict PQ-TLS 1.3 [`rustls::ClientConfig`] (useful for tests and PQ client tooling).
pub fn build_strict_pq_client_config(
    server_roots: Arc<RootCertStore>,
    client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<Arc<ClientConfig>, TlsError> {
    let provider = strict_pq_crypto_provider();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(server_roots);

    let mut cfg = match client_auth {
        Some((certs, key)) => builder.with_client_auth_cert(certs, key)?,
        None => builder.with_no_client_auth(),
    };
    cfg.enable_early_data = false;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok(Arc::new(cfg))
}

//! Shared mandatory Post-Quantum TLS 1.3 (`X25519MLKEM768` + `ML-DSA-65`) crypto provider
//! and X.509 certificate inspection/validation utilities used by both the `client` and `server`
//! modules.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ::time::OffsetDateTime;
use aws_lc_rs::digest::{self, SHA256};
use rustls::SignatureScheme;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs as rustls_aws_lc};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::warn;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

/// FIPS 204 OID for ML-DSA-65 (`id-ml-dsa-65`).
pub const OID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";

/// Warn when a loaded certificate expires within this many days.
pub const EXPIRY_WARNING_DAYS: i64 = 30;

/// Verification algorithm set restricted strictly to ML-DSA-65 (FIPS 204).
pub(crate) static ML_DSA_65_VERIFY_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::aws_lc_rs::ML_DSA_65],
    mapping: &[(SignatureScheme::ML_DSA_65, &[webpki::aws_lc_rs::ML_DSA_65])],
};

/// Errors arising from certificate generation, loading, or validation.
#[derive(Debug, Error)]
pub enum CertificateError {
    #[error("I/O error on '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to generate ML-DSA-65 certificate: {0}")]
    Generation(String),

    #[error("failed to parse PEM from '{path}': {message}")]
    PemParse { path: PathBuf, message: String },

    #[error("certificate file '{path}' contains no certificates")]
    EmptyChain { path: PathBuf },

    #[error("failed to parse X.509 DER certificate from '{path}': {message}")]
    X509Parse { path: PathBuf, message: String },

    #[error(
        "certificate in '{path}' uses unsupported algorithm (sig={sig_oid}, pk={pk_oid}); \
         mandatory ML-DSA-65 ({OID_ML_DSA_65}) is required"
    )]
    UnsupportedAlgorithm {
        path: PathBuf,
        sig_oid: String,
        pk_oid: String,
    },

    #[error("certificate in '{path}' is expired (not_after={not_after})")]
    Expired { path: PathBuf, not_after: String },

    #[error("certificate in '{path}' is not yet valid (not_before={not_before})")]
    NotYetValid { path: PathBuf, not_before: String },
}

/// Extracted metadata for a validated ML-DSA-65 X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateInfo {
    pub subject: String,
    pub sans: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub algorithm_oid: String,
    pub sha256_fingerprint: String,
    pub days_until_expiry: i64,
    pub is_self_signed: bool,
    pub certificate_path: PathBuf,
}

/// Constructs the strict mandatory PQ-TLS [`CryptoProvider`]:
/// - Key exchange: `X25519MLKEM768` only
/// - Ciphers: `TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256` only
/// - Signature verification: `ML_DSA_65` only
pub fn strict_pq_crypto_provider() -> Arc<CryptoProvider> {
    let default = rustls_aws_lc::default_provider();
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            rustls_aws_lc::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls_aws_lc::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![rustls_aws_lc::kx_group::X25519MLKEM768],
        signature_verification_algorithms: ML_DSA_65_VERIFY_ALGS,
        secure_random: default.secure_random,
        key_provider: default.key_provider,
    })
}

/// Computes the colon-separated lowercase SHA-256 fingerprint of DER-encoded certificate bytes.
pub fn sha256_fingerprint_hex(der: &[u8]) -> String {
    let d = digest::digest(&SHA256, der);
    d.as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Parses and validates a single DER-encoded X.509 certificate, enforcing ML-DSA-65 and validity.
pub fn inspect_and_validate_der(
    der: &[u8],
    path: &Path,
) -> Result<CertificateInfo, CertificateError> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| CertificateError::X509Parse {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;

    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let pk_oid = cert.public_key().algorithm.algorithm.to_id_string();
    if sig_oid != OID_ML_DSA_65 || pk_oid != OID_ML_DSA_65 {
        return Err(CertificateError::UnsupportedAlgorithm {
            path: path.to_path_buf(),
            sig_oid,
            pk_oid,
        });
    }

    let validity = cert.validity();
    let not_before_dt = validity.not_before.to_datetime();
    let not_after_dt = validity.not_after.to_datetime();
    let now = OffsetDateTime::now_utc();

    let not_before = format_rfc3339(not_before_dt);
    let not_after = format_rfc3339(not_after_dt);

    if now < not_before_dt {
        return Err(CertificateError::NotYetValid {
            path: path.to_path_buf(),
            not_before,
        });
    }
    if now > not_after_dt {
        return Err(CertificateError::Expired {
            path: path.to_path_buf(),
            not_after,
        });
    }

    let days_until_expiry = (not_after_dt - now).whole_days();

    let mut sans = Vec::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => sans.push(format!("DNS:{dns}")),
                GeneralName::IPAddress(bytes) => {
                    if bytes.len() == 4 {
                        let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                        sans.push(format!("IP:{ip}"));
                    } else if bytes.len() == 16 {
                        let mut arr = [0u8; 16];
                        arr.copy_from_slice(bytes);
                        let ip = Ipv6Addr::from(arr);
                        sans.push(format!("IP:{ip}"));
                    }
                }
                other => sans.push(format!("{other:?}")),
            }
        }
    }

    Ok(CertificateInfo {
        subject: cert.subject().to_string(),
        sans,
        not_before,
        not_after,
        algorithm_oid: sig_oid,
        sha256_fingerprint: sha256_fingerprint_hex(der),
        days_until_expiry,
        is_self_signed: cert.issuer() == cert.subject(),
        certificate_path: path.to_path_buf(),
    })
}

fn format_rfc3339(dt: OffsetDateTime) -> String {
    let utc = dt.to_offset(::time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

/// Loads and validates a CA certificate bundle from a PEM file, requiring every CA
/// certificate to use ML-DSA-65 and be within its validity window.
pub fn load_and_validate_ca_bundle(
    ca_path: &Path,
) -> Result<Vec<CertificateDer<'static>>, CertificateError> {
    let iter = CertificateDer::pem_file_iter(ca_path).map_err(|e| CertificateError::PemParse {
        path: ca_path.to_path_buf(),
        message: e.to_string(),
    })?;

    let mut certs = Vec::new();
    for item in iter {
        let der = item.map_err(|e| CertificateError::PemParse {
            path: ca_path.to_path_buf(),
            message: e.to_string(),
        })?;
        let info = inspect_and_validate_der(der.as_ref(), ca_path)?;
        if info.days_until_expiry <= EXPIRY_WARNING_DAYS {
            warn!(
                path = %ca_path.display(),
                days_until_expiry = info.days_until_expiry,
                not_after = %info.not_after,
                "CA certificate is expiring soon"
            );
        }
        certs.push(der);
    }

    if certs.is_empty() {
        return Err(CertificateError::EmptyChain {
            path: ca_path.to_path_buf(),
        });
    }

    Ok(certs)
}

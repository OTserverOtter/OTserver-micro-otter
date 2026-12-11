//! ML-DSA-65 (FIPS 204) X.509 certificate generation, PEM persistence, validation,
//! metadata extraction, and expiry monitoring.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use ::time::{Duration, OffsetDateTime};
use aws_lc_rs::digest::{self, SHA256};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, PKCS_ML_DSA_65, SanType,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

use crate::config::TlsConfig;

/// FIPS 204 OID for ML-DSA-65 (`id-ml-dsa-65`).
pub const OID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";

/// Default validity period (in days) for auto-generated self-signed server certificates.
pub const DEFAULT_CERT_VALIDITY_DAYS: i64 = 365;

/// Warn when a loaded certificate expires within this many days.
pub const EXPIRY_WARNING_DAYS: i64 = 30;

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

/// Loaded and validated server certificate chain, private key, and metadata.
#[derive(Debug)]
pub struct LoadedCertificateMaterial {
    pub certs: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub info: CertificateInfo,
}

/// Returns the default managed TLS certificate and private key paths under `state_dir`.
pub fn default_tls_paths(state_dir: &Path) -> (PathBuf, PathBuf) {
    let tls_dir = state_dir.join("tls");
    (
        tls_dir.join("server.crt.pem"),
        tls_dir.join("server.key.pem"),
    )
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

/// Collects default DNS and IP Subject Alternative Names for auto-generated server certs.
pub fn collect_default_sans(listen_addresses: &[String]) -> (Vec<String>, Vec<IpAddr>) {
    let mut dns_set = BTreeSet::new();
    dns_set.insert("localhost".to_string());
    if let Some(host) = sysinfo::System::host_name() {
        let trimmed = host.trim();
        if !trimmed.is_empty() {
            dns_set.insert(trimmed.to_string());
        }
    }

    let mut ip_set = BTreeSet::new();
    ip_set.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ip_set.insert(IpAddr::V6(Ipv6Addr::LOCALHOST));
    for addr_str in listen_addresses {
        if let Ok(ip) = IpAddr::from_str(addr_str)
            && !ip.is_unspecified()
        {
            ip_set.insert(ip);
        }
    }

    (dns_set.into_iter().collect(), ip_set.into_iter().collect())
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

/// Generates a new self-signed ML-DSA-65 server certificate and private key, persists them
/// as PEM files with restricted permissions (`0600` for private key on Unix), and returns
/// the validated [`LoadedCertificateMaterial`].
pub fn generate_self_signed_mldsa65(
    cert_path: &Path,
    key_path: &Path,
    dns_names: &[String],
    ip_addrs: &[IpAddr],
    validity_days: i64,
) -> Result<LoadedCertificateMaterial, CertificateError> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    let cn = dns_names
        .iter()
        .find(|n| n.as_str() != "localhost")
        .or_else(|| dns_names.first())
        .map(String::as_str)
        .unwrap_or("micro-otter");
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;

    let mut sans = Vec::new();
    for dns in dns_names {
        let ia5 = dns
            .clone()
            .try_into()
            .map_err(|e| CertificateError::Generation(format!("invalid DNS SAN '{dns}': {e}")))?;
        sans.push(SanType::DnsName(ia5));
    }
    for &ip in ip_addrs {
        sans.push(SanType::IpAddress(ip));
    }
    params.subject_alt_names = sans;

    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(validity_days.max(1));
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let key_pair = KeyPair::generate_for(&PKCS_ML_DSA_65)
        .map_err(|e| CertificateError::Generation(e.to_string()))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| CertificateError::Generation(e.to_string()))?;

    write_pem_file(cert_path, cert.pem().as_bytes(), false)?;
    write_pem_file(key_path, key_pair.serialize_pem().as_bytes(), true)?;

    info!(
        cert_path = %cert_path.display(),
        key_path = %key_path.display(),
        "generated self-signed ML-DSA-65 TLS server certificate"
    );

    load_and_validate_pem(cert_path, key_path)
}

/// Loads a PEM certificate chain and private key from disk, enforcing ML-DSA-65 on every
/// certificate in the chain and checking validity bounds.
pub fn load_and_validate_pem(
    cert_path: &Path,
    key_path: &Path,
) -> Result<LoadedCertificateMaterial, CertificateError> {
    let cert_iter =
        CertificateDer::pem_file_iter(cert_path).map_err(|e| CertificateError::PemParse {
            path: cert_path.to_path_buf(),
            message: e.to_string(),
        })?;

    let mut certs = Vec::new();
    for item in cert_iter {
        let der = item.map_err(|e| CertificateError::PemParse {
            path: cert_path.to_path_buf(),
            message: e.to_string(),
        })?;
        certs.push(der);
    }

    if certs.is_empty() {
        return Err(CertificateError::EmptyChain {
            path: cert_path.to_path_buf(),
        });
    }

    // Validate every certificate in the chain strictly uses ML-DSA-65 and is within validity
    let mut leaf_info = None;
    for (idx, cert_der) in certs.iter().enumerate() {
        let info = inspect_and_validate_der(cert_der.as_ref(), cert_path)?;
        if idx == 0 {
            if info.days_until_expiry <= EXPIRY_WARNING_DAYS {
                warn!(
                    path = %cert_path.display(),
                    days_until_expiry = info.days_until_expiry,
                    not_after = %info.not_after,
                    "TLS server certificate is expiring soon"
                );
            }
            leaf_info = Some(info);
        }
    }

    let key = PrivateKeyDer::from_pem_file(key_path).map_err(|e| CertificateError::PemParse {
        path: key_path.to_path_buf(),
        message: e.to_string(),
    })?;

    Ok(LoadedCertificateMaterial {
        certs,
        key,
        info: leaf_info.expect("non-empty chain checked above"),
    })
}

/// Loads and validates a client CA certificate bundle (for `mtls_pq`), requiring every CA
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
                "client CA certificate is expiring soon"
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

/// Loads configured server TLS certificates (failing closed on any error — never replacing
/// explicitly configured certificates) or auto-generates and reuses a managed self-signed
/// ML-DSA-65 certificate under `state_dir/tls/` when none are configured.
pub fn load_or_generate_server_cert(
    tls_cfg: &TlsConfig,
    state_dir: &Path,
    listen_addresses: &[String],
) -> Result<LoadedCertificateMaterial, CertificateError> {
    if let (Some(cert_path), Some(key_path)) =
        (&tls_cfg.certificate_file, &tls_cfg.private_key_file)
    {
        // Explicitly configured: fail closed, never silently regenerate.
        return load_and_validate_pem(cert_path, key_path);
    }

    let (cert_path, key_path) = default_tls_paths(state_dir);
    if cert_path.exists() || key_path.exists() {
        return load_and_validate_pem(&cert_path, &key_path);
    }

    let (dns_names, ip_addrs) = collect_default_sans(listen_addresses);
    generate_self_signed_mldsa65(
        &cert_path,
        &key_path,
        &dns_names,
        &ip_addrs,
        DEFAULT_CERT_VALIDITY_DAYS,
    )
}

/// Explicitly regenerates the managed self-signed ML-DSA-65 server certificate and key
/// in `state_dir/tls/`.
pub fn regenerate_certificate(
    state_dir: &Path,
    listen_addresses: &[String],
) -> Result<LoadedCertificateMaterial, CertificateError> {
    let (cert_path, key_path) = default_tls_paths(state_dir);
    let (dns_names, ip_addrs) = collect_default_sans(listen_addresses);
    generate_self_signed_mldsa65(
        &cert_path,
        &key_path,
        &dns_names,
        &ip_addrs,
        DEFAULT_CERT_VALIDITY_DAYS,
    )
}

fn write_pem_file(path: &Path, contents: &[u8], is_secret: bool) -> Result<(), CertificateError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| CertificateError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if is_secret { 0o600 } else { 0o644 });
    }

    let mut file = opts.open(path).map_err(|source| CertificateError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(contents)
        .map_err(|source| CertificateError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.sync_all().map_err(|source| CertificateError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    #[cfg(unix)]
    if is_secret {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            CertificateError::Io {
                path: path.to_path_buf(),
                source,
            }
        })?;
    }

    #[cfg(not(unix))]
    let _ = is_secret;

    Ok(())
}

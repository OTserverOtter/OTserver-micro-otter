//! Reusable mandatory Post-Quantum TLS 1.3 client for querying OTserver Micro-Otter agents.
//!
//! Designed for OTserver Otter and other Rust consumers that need to poll Micro-Otter
//! endpoints over:
//! - TLS 1.3 ONLY (no TLS 1.2 or earlier)
//! - Hybrid post-quantum key exchange `X25519MLKEM768` ONLY
//! - `ML-DSA-65` (FIPS 204) certificate & handshake signature verification ONLY
//! - Strong AEAD ciphers (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`)
//! - 0-RTT disabled
//!
//! Supports CA-bundle verification, constant-time SHA-256 leaf fingerprint pinning (with full
//! ML-DSA-65 cryptographic handshake verification), HTTP Basic auth, mutual PQ-TLS (`mtls_pq`),
//! bounded `gzip` decompression, `ETag` / `If-None-Match` (`304 Not Modified`), and optional
//! v1 JSON Schema validation.

use std::fmt;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, ETAG, HOST, IF_NONE_MATCH, RETRY_AFTER,
};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::verify_tls13_signature;
use rustls::{
    CipherSuite, ClientConfig, DigitallySignedStruct, NamedGroup, OtherError, PeerIncompatible,
    ProtocolVersion, RootCertStore, SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::inventory::{
    INVENTORY_SCHEMA_VERSION, InventoryDocument, InventorySection, ROOT_SCHEMA_NAME,
    RootIdentification, StatusResponse,
};
use crate::pq_tls::{
    CertificateError, ML_DSA_65_VERIFY_ALGS, inspect_and_validate_der, load_and_validate_ca_bundle,
    strict_pq_crypto_provider,
};
use crate::protocol::{AUTH_MODE_HEADER, AuthMode, ENCRYPTION_HEADER, PQ_TLS_13};
use crate::schema::{InventoryValidationError, InventoryValidator, parse_inventory_slice};

/// Default Micro-Otter HTTPS port.
pub const DEFAULT_CLIENT_PORT: u16 = 7984;

/// Default maximum decompressed HTTP response size (32 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// Errors returned by [`MicroOtterClient`].
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("invalid client configuration: {0}")]
    InvalidConfig(String),

    #[error("certificate error: {0}")]
    Certificate(#[from] CertificateError),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("request timed out")]
    Timeout,

    #[error("HTTP protocol error: {0}")]
    Http(String),

    #[error("authentication failed (HTTP 401 Unauthorized)")]
    Unauthorized,

    #[error("rate limited by server (HTTP 429 Too Many Requests)")]
    RateLimited { retry_after_secs: Option<u64> },

    #[error("unexpected HTTP status {status}: {body}")]
    UnexpectedStatus { status: u16, body: String },

    #[error("response body exceeded maximum allowed size of {limit} bytes")]
    ResponseTooLarge { limit: usize },

    #[error("gzip decompression failed: {0}")]
    Decompression(String),

    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("inventory v1 schema validation failed: {0}")]
    SchemaValidation(String),
}

/// Server certificate trust policy for [`MicroOtterClient`].
#[derive(Debug, Clone)]
pub enum ClientTrustPolicy {
    /// Verify the server's ML-DSA-65 certificate chain against PEM-encoded CA trust anchors.
    CaBundlePem(Vec<u8>),
    /// Verify the server's ML-DSA-65 certificate chain against a PEM CA bundle file on disk.
    CaBundleFile(PathBuf),
    /// Verify the server's ML-DSA-65 certificate validity & TLS 1.3 handshake signature AND
    /// verify the leaf certificate's SHA-256 fingerprint in constant time.
    ///
    /// Accepts either colon-separated (`aa:bb:...`) or plain 64-character hex (case-insensitive).
    PinnedFingerprint { sha256_hex: String },
    /// Accept any valid, in-window ML-DSA-65 server certificate without a CA bundle or
    /// pre-configured fingerprint pin.
    ///
    /// Still enforces mandatory TLS 1.3 with `X25519MLKEM768` key exchange, validates the
    /// server leaf certificate's ML-DSA-65 OID and validity window, verifies the TLS 1.3
    /// handshake signature using `ML-DSA-65` only, and rejects TLS 1.2 unconditionally.
    AcceptAnyMlDsa65,
}

/// Client authentication credentials for [`MicroOtterClient`].
#[derive(Clone)]
pub enum ClientAuth {
    /// No client authentication (for agents running in `authentication.mode = "none"`).
    None,
    /// HTTP Basic authentication over mandatory PQ-TLS 1.3.
    Password { username: String, password: String },
    /// Mutual Post-Quantum TLS (`mtls_pq`) using in-memory PEM certificate chain and private key.
    MtlsPq { cert_pem: Vec<u8>, key_pem: Vec<u8> },
    /// Mutual Post-Quantum TLS (`mtls_pq`) using PEM certificate chain and private key files.
    MtlsPqFiles {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
}

impl fmt::Debug for ClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientAuth::None => f.write_str("ClientAuth::None"),
            ClientAuth::Password { username, .. } => f
                .debug_struct("ClientAuth::Password")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            ClientAuth::MtlsPq { cert_pem, .. } => f
                .debug_struct("ClientAuth::MtlsPq")
                .field("cert_pem_len", &cert_pem.len())
                .field("key_pem", &"[REDACTED]")
                .finish(),
            ClientAuth::MtlsPqFiles {
                cert_path,
                key_path,
            } => f
                .debug_struct("ClientAuth::MtlsPqFiles")
                .field("cert_path", cert_path)
                .field("key_path", key_path)
                .finish(),
        }
    }
}

/// Configuration for [`MicroOtterClient`].
#[derive(Debug, Clone)]
pub struct MicroOtterClientConfig {
    /// Target hostname or IP address (e.g. `"127.0.0.1"` or `"plc-gateway.local"`).
    pub host: String,
    /// Target HTTPS port (defaults to [`DEFAULT_CLIENT_PORT`] = `7984`).
    pub port: u16,
    /// Optional TLS SNI / hostname verification override (defaults to `host`).
    pub server_name: Option<String>,
    /// Server trust policy (CA bundle or SHA-256 fingerprint pin).
    pub trust: ClientTrustPolicy,
    /// Client authentication mode.
    pub auth: ClientAuth,
    /// TCP + PQ-TLS handshake timeout.
    pub connect_timeout: Duration,
    /// HTTP request + response body read timeout.
    pub request_timeout: Duration,
    /// Advertise `Accept-Encoding: gzip` and transparently decompress gzip responses.
    pub accept_gzip: bool,
    /// Validate `/api/v1/all` payloads against the built-in `inventory-v1.schema.json`.
    pub validate_schema: bool,
    /// Hard upper bound on response body size (compressed and decompressed).
    pub max_response_bytes: usize,
}

impl MicroOtterClientConfig {
    /// Creates a new configuration with safe defaults for the given `host`, `port`, `trust`,
    /// and `auth`.
    pub fn new(
        host: impl Into<String>,
        port: u16,
        trust: ClientTrustPolicy,
        auth: ClientAuth,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            server_name: None,
            trust,
            auth,
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            accept_gzip: true,
            validate_schema: true,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

/// Outcome of a conditional (`If-None-Match`) inventory fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchOutcome<T> {
    /// Server returned `200 OK` with a parsed payload and optional strong `ETag`.
    Modified { data: T, etag: Option<String> },
    /// Server returned `304 Not Modified` matching the supplied `If-None-Match` ETag.
    NotModified { etag: Option<String> },
}

/// Validated `GET /` root identification and advertised security requirements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootDiscovery {
    pub root: RootIdentification,
    /// Advertised authentication mode from `micro-otter-auth-mode`, or `None` for legacy agents.
    pub auth_mode: Option<AuthMode>,
}

/// Mandatory Post-Quantum TLS 1.3 client for OTserver Micro-Otter endpoints.
pub struct MicroOtterClient {
    host: String,
    port: u16,
    host_header: HeaderValue,
    server_name: ServerName<'static>,
    tls_config: Arc<ClientConfig>,
    basic_auth_header: Option<HeaderValue>,
    connect_timeout: Duration,
    request_timeout: Duration,
    accept_gzip: bool,
    schema_validator: Option<InventoryValidator>,
    max_response_bytes: usize,
}

impl fmt::Debug for MicroOtterClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MicroOtterClient")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("accept_gzip", &self.accept_gzip)
            .field("validate_schema", &self.schema_validator.is_some())
            .field("has_basic_auth", &self.basic_auth_header.is_some())
            .finish()
    }
}

impl MicroOtterClient {
    /// Validates the client configuration, constructs the strict PQ-TLS 1.3 `rustls::ClientConfig`,
    /// and pre-compiles the v1 JSON Schema validator if enabled.
    pub fn new(config: MicroOtterClientConfig) -> Result<Self, ClientError> {
        let host = config.host.trim().to_string();
        if host.is_empty() {
            return Err(ClientError::InvalidConfig(
                "host must not be empty".to_string(),
            ));
        }
        if config.port == 0 {
            return Err(ClientError::InvalidConfig(
                "port must be in 1..=65535".to_string(),
            ));
        }
        if config.max_response_bytes == 0 {
            return Err(ClientError::InvalidConfig(
                "max_response_bytes must be > 0".to_string(),
            ));
        }

        let sni_source = config
            .server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&host);
        let server_name = ServerName::try_from(sni_source.to_string()).map_err(|e| {
            ClientError::InvalidConfig(format!("invalid server name '{sni_source}': {e}"))
        })?;

        let host_header_str = if IpAddr::from_str(&host).is_ok_and(|ip| ip.is_ipv6()) {
            format!("[{host}]:{}", config.port)
        } else {
            format!("{host}:{}", config.port)
        };
        let host_header = HeaderValue::from_str(&host_header_str).map_err(|e| {
            ClientError::InvalidConfig(format!("invalid Host header '{host_header_str}': {e}"))
        })?;

        // Prepare client auth (HTTP Basic or mTLS PQ)
        let (basic_auth_header, mtls_credentials) = match &config.auth {
            ClientAuth::None => (None, None),
            ClientAuth::Password { username, password } => {
                if username.contains(':') {
                    return Err(ClientError::InvalidConfig(
                        "HTTP Basic username must not contain ':'".to_string(),
                    ));
                }
                let encoded = BASE64_STANDARD.encode(format!("{username}:{password}"));
                let val = HeaderValue::from_str(&format!("Basic {encoded}")).map_err(|e| {
                    ClientError::InvalidConfig(format!("invalid Basic auth header: {e}"))
                })?;
                (Some(val), None)
            }
            ClientAuth::MtlsPq { cert_pem, key_pem } => {
                let creds = load_client_creds_from_pem(cert_pem, key_pem)?;
                (None, Some(creds))
            }
            ClientAuth::MtlsPqFiles {
                cert_path,
                key_path,
            } => {
                let cert_pem = std::fs::read(cert_path)?;
                let key_pem = std::fs::read(key_path)?;
                let creds = load_client_creds_from_pem(&cert_pem, &key_pem)?;
                (None, Some(creds))
            }
        };

        // Build strict PQ-TLS 1.3 ClientConfig
        let tls_config = build_client_tls_config(&config.trust, mtls_credentials)?;

        // Pre-compile authoritative inventory-v1 JSON Schema validator if requested
        let schema_validator = if config.validate_schema {
            let compiled = InventoryValidator::new().map_err(|e| {
                ClientError::SchemaValidation(format!("failed to compile v1 schema: {e}"))
            })?;
            Some(compiled)
        } else {
            None
        };

        Ok(Self {
            host,
            port: config.port,
            host_header,
            server_name,
            tls_config,
            basic_auth_header,
            connect_timeout: config.connect_timeout,
            request_timeout: config.request_timeout,
            accept_gzip: config.accept_gzip,
            schema_validator,
            max_response_bytes: config.max_response_bytes,
        })
    }

    /// Fetches `GET /` (root agent identification and endpoint index).
    pub async fn fetch_root(&self) -> Result<RootIdentification, ClientError> {
        let resp = self.send_get("/", None, true).await?;
        match resp {
            RawFetchResponse::Ok { body, .. } => Ok(serde_json::from_slice(&body)?),
            RawFetchResponse::NotModified { .. } => Err(ClientError::Http(
                "unexpected 304 Not Modified without If-None-Match".to_string(),
            )),
        }
    }

    /// Reads the server's root identification and advertised authentication requirement without
    /// sending a Basic authorization header. `auth_mode: None` means a legacy agent did not
    /// advertise security requirements.
    pub async fn fetch_root_discovery(&self) -> Result<RootDiscovery, ClientError> {
        let RawFetchResponse::Ok { body, headers, .. } = self.send_get("/", None, false).await?
        else {
            return Err(ClientError::Http(
                "unexpected 304 Not Modified without If-None-Match".into(),
            ));
        };
        parse_root_discovery(&body, &headers)
    }

    /// Reads the server's authentication requirement without sending a Basic authorization header.
    /// `None` means a legacy agent did not advertise security requirements.
    pub async fn fetch_auth_requirement(&self) -> Result<Option<AuthMode>, ClientError> {
        Ok(self.fetch_root_discovery().await?.auth_mode)
    }

    /// Fetches `GET /api/v1/all` (optionally filtered by `include` sections and/or conditional
    /// on `if_none_match` ETag).
    pub async fn fetch_all(
        &self,
        include: Option<&[InventorySection]>,
        if_none_match: Option<&str>,
    ) -> Result<FetchOutcome<InventoryDocument>, ClientError> {
        let path = match include {
            Some(sections) if !sections.is_empty() => {
                let joined = sections
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                format!("/api/v1/all?include={joined}")
            }
            _ => "/api/v1/all".to_string(),
        };

        match self.send_get(&path, if_none_match, true).await? {
            RawFetchResponse::NotModified { etag } => Ok(FetchOutcome::NotModified { etag }),
            RawFetchResponse::Ok { body, etag, .. } => {
                let doc = if let Some(validator) = &self.schema_validator {
                    validator
                        .parse_and_validate_slice(&body)
                        .map_err(map_validation_error)?
                } else {
                    parse_inventory_slice(&body).map_err(map_validation_error)?
                };
                Ok(FetchOutcome::Modified { data: doc, etag })
            }
        }
    }

    /// Fetches `GET /api/v1/status` (per-collector health, timestamps, durations, and errors).
    pub async fn fetch_status(&self) -> Result<StatusResponse, ClientError> {
        let resp = self.send_get("/api/v1/status", None, true).await?;
        match resp {
            RawFetchResponse::Ok { body, .. } => Ok(serde_json::from_slice(&body)?),
            RawFetchResponse::NotModified { .. } => Err(ClientError::Http(
                "unexpected 304 Not Modified without If-None-Match".to_string(),
            )),
        }
    }

    /// Fetches a single section endpoint (`GET /api/v1/{section}`) as raw JSON, supporting
    /// `If-None-Match` -> [`FetchOutcome::NotModified`].
    pub async fn fetch_section_raw(
        &self,
        section: InventorySection,
        if_none_match: Option<&str>,
    ) -> Result<FetchOutcome<serde_json::Value>, ClientError> {
        let path = format!("/api/v1/{}", section.as_str());
        match self.send_get(&path, if_none_match, true).await? {
            RawFetchResponse::NotModified { etag } => Ok(FetchOutcome::NotModified { etag }),
            RawFetchResponse::Ok { body, etag, .. } => {
                let value: serde_json::Value = serde_json::from_slice(&body)?;
                Ok(FetchOutcome::Modified { data: value, etag })
            }
        }
    }

    async fn send_get(
        &self,
        path_and_query: &str,
        if_none_match: Option<&str>,
        send_basic_auth: bool,
    ) -> Result<RawFetchResponse, ClientError> {
        let connect_target = (self.host.as_str(), self.port);
        let tcp = tokio::time::timeout(self.connect_timeout, TcpStream::connect(connect_target))
            .await
            .map_err(|_| ClientError::Timeout)??;
        let _ = tcp.set_nodelay(true);

        let connector = TlsConnector::from(Arc::clone(&self.tls_config));
        let tls = tokio::time::timeout(
            self.connect_timeout,
            connector.connect(self.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| ClientError::Timeout)?
        .map_err(|e| ClientError::Tls(e.to_string()))?;

        // Defense-in-depth: verify negotiated PQ-TLS 1.3 parameters after handshake
        {
            let (_, conn) = tls.get_ref();
            if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
                return Err(ClientError::Tls(
                    "negotiated TLS protocol is not TLS 1.3".to_string(),
                ));
            }
            if conn.negotiated_key_exchange_group().map(|g| g.name())
                != Some(NamedGroup::X25519MLKEM768)
            {
                return Err(ClientError::Tls(
                    "negotiated key exchange is not X25519MLKEM768".to_string(),
                ));
            }
            if !matches!(
                conn.negotiated_cipher_suite().map(|s| s.suite()),
                Some(
                    CipherSuite::TLS13_AES_256_GCM_SHA384
                        | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                )
            ) {
                return Err(ClientError::Tls(
                    "negotiated cipher suite is not an approved PQ-TLS 1.3 AEAD suite".to_string(),
                ));
            }
        }

        let mut req_builder = Request::builder()
            .method(Method::GET)
            .uri(path_and_query)
            .header(HOST, self.host_header.clone());

        if self.accept_gzip {
            req_builder = req_builder.header(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        }
        if send_basic_auth && let Some(auth_val) = &self.basic_auth_header {
            req_builder = req_builder.header(AUTHORIZATION, auth_val.clone());
        }
        if let Some(etag) = if_none_match {
            let val = HeaderValue::from_str(etag).map_err(|e| {
                ClientError::InvalidConfig(format!("invalid If-None-Match header '{etag}': {e}"))
            })?;
            req_builder = req_builder.header(IF_NONE_MATCH, val);
        }

        let request = req_builder
            .body(Empty::<Bytes>::new())
            .map_err(|e| ClientError::Http(e.to_string()))?;

        let io = TokioIo::new(tls);
        let response_fut = async {
            let (mut sender, conn_driver) = http1::handshake(io)
                .await
                .map_err(|e| ClientError::Http(e.to_string()))?;

            let driver_task = tokio::spawn(async move {
                let _ = conn_driver.await;
            });

            let resp = sender
                .send_request(request)
                .await
                .map_err(|e| ClientError::Http(e.to_string()))?;

            let status = resp.status();
            let headers = resp.headers().clone();
            let etag = headers
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);

            if status == StatusCode::NOT_MODIFIED {
                drop(sender);
                let _ = driver_task.await;
                return Ok(RawFetchResponse::NotModified { etag });
            }

            // Read response body with a strict upper bound
            let mut body_stream = resp.into_body();
            let mut raw_body = Vec::new();
            while let Some(frame_res) = body_stream.frame().await {
                let frame = frame_res.map_err(|e| ClientError::Http(e.to_string()))?;
                if let Some(chunk) = frame.data_ref() {
                    if raw_body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                        return Err(ClientError::ResponseTooLarge {
                            limit: self.max_response_bytes,
                        });
                    }
                    raw_body.extend_from_slice(chunk);
                }
            }

            drop(sender);
            let _ = driver_task.await;

            match status {
                StatusCode::OK => {
                    let is_gzip = headers
                        .get(CONTENT_ENCODING)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|enc| {
                            enc.split(',')
                                .any(|p| p.trim().eq_ignore_ascii_case("gzip"))
                        });
                    let decoded = if is_gzip {
                        decompress_gzip_bounded(&raw_body, self.max_response_bytes)?
                    } else {
                        raw_body
                    };
                    Ok(RawFetchResponse::Ok {
                        body: decoded,
                        etag,
                        headers,
                    })
                }
                StatusCode::UNAUTHORIZED => Err(ClientError::Unauthorized),
                StatusCode::TOO_MANY_REQUESTS => {
                    let retry_after_secs = headers
                        .get(RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok());
                    Err(ClientError::RateLimited { retry_after_secs })
                }
                other => {
                    let snippet = String::from_utf8_lossy(&raw_body);
                    let truncated: String = snippet.chars().take(512).collect();
                    Err(ClientError::UnexpectedStatus {
                        status: other.as_u16(),
                        body: truncated,
                    })
                }
            }
        };

        tokio::time::timeout(self.request_timeout, response_fut)
            .await
            .map_err(|_| ClientError::Timeout)?
    }
}

enum RawFetchResponse {
    Ok {
        body: Vec<u8>,
        etag: Option<String>,
        headers: HeaderMap,
    },
    NotModified {
        etag: Option<String>,
    },
}

fn parse_root_discovery(body: &[u8], headers: &HeaderMap) -> Result<RootDiscovery, ClientError> {
    let root: RootIdentification = serde_json::from_slice(body)?;
    if root.schema != ROOT_SCHEMA_NAME
        || root.schema_version != INVENTORY_SCHEMA_VERSION
        || !root.endpoints.iter().any(|path| path == "/api/v1/all")
    {
        return Err(ClientError::Http(
            "unrecognized Micro-Otter root response".into(),
        ));
    }

    let encryption = headers.get_all(ENCRYPTION_HEADER);
    let mut encryption = encryption.iter();
    let mode = headers.get_all(AUTH_MODE_HEADER);
    let mut mode = mode.iter();
    let invalid = || ClientError::Http("invalid Micro-Otter root security requirements".into());
    let auth_mode = match (encryption.next(), mode.next()) {
        (None, None) => None,
        (Some(encrypted), Some(auth))
            if encrypted == PQ_TLS_13 && encryption.next().is_none() && mode.next().is_none() =>
        {
            match auth.to_str().ok() {
                Some("none") => Some(AuthMode::None),
                Some("password") => Some(AuthMode::Password),
                Some("mtls_pq") => Some(AuthMode::MtlsPq),
                _ => return Err(invalid()),
            }
        }
        _ => return Err(invalid()),
    };

    Ok(RootDiscovery { root, auth_mode })
}

#[cfg(test)]
fn parse_auth_requirement(
    body: &[u8],
    headers: &HeaderMap,
) -> Result<Option<AuthMode>, ClientError> {
    Ok(parse_root_discovery(body, headers)?.auth_mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_advertisement_accepts_legacy_but_rejects_partial_or_conflicting_metadata() {
        let legacy_root = br#"{
            "schema": "micro-otter.root",
            "schema_version": 1,
            "agent": { "version": "0.1.0", "id": "550e8400-e29b-41d4-a716-446655440000" },
            "endpoints": ["/api/v1/all"]
        }"#;
        let mut headers = HeaderMap::new();
        assert_eq!(parse_auth_requirement(legacy_root, &headers).unwrap(), None);
        assert!(parse_auth_requirement(b"{}", &headers).is_err());
        headers.insert(AUTH_MODE_HEADER, HeaderValue::from_static("password"));
        assert!(parse_auth_requirement(legacy_root, &headers).is_err());
        headers.insert(ENCRYPTION_HEADER, HeaderValue::from_static("tls-1.2"));
        assert!(parse_auth_requirement(legacy_root, &headers).is_err());
        headers.insert(ENCRYPTION_HEADER, HeaderValue::from_static(PQ_TLS_13));
        assert_eq!(
            parse_auth_requirement(legacy_root, &headers).unwrap(),
            Some(AuthMode::Password)
        );
        headers.append(AUTH_MODE_HEADER, HeaderValue::from_static("none"));
        assert!(parse_auth_requirement(legacy_root, &headers).is_err());
    }
}

fn map_validation_error(err: InventoryValidationError) -> ClientError {
    match err {
        InventoryValidationError::Json(e) => ClientError::Json(e),
        other => ClientError::SchemaValidation(other.to_string()),
    }
}

/// Decompresses gzip bytes with a hard output size cap to guard against gzip bombs.
fn decompress_gzip_bounded(input: &[u8], limit: usize) -> Result<Vec<u8>, ClientError> {
    let decoder = GzDecoder::new(input);
    let mut limited = decoder.take((limit as u64).saturating_add(1));
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| ClientError::Decompression(e.to_string()))?;
    if out.len() > limit {
        return Err(ClientError::ResponseTooLarge { limit });
    }
    Ok(out)
}

/// Parses a colon-separated or plain 64-character SHA-256 hex fingerprint into 32 raw bytes.
fn parse_sha256_fingerprint(input: &str) -> Result<[u8; 32], ClientError> {
    let cleaned: String = input
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '\t' | '\n' | '\r'))
        .collect();
    let decoded = hex::decode(&cleaned).map_err(|e| {
        ClientError::InvalidConfig(format!("invalid SHA-256 fingerprint hex '{input}': {e}"))
    })?;
    let bytes: [u8; 32] = decoded.try_into().map_err(|v: Vec<u8>| {
        ClientError::InvalidConfig(format!(
            "SHA-256 fingerprint must be 32 bytes (64 hex chars), got {} bytes",
            v.len()
        ))
    })?;
    Ok(bytes)
}

/// Loads and validates a client ML-DSA-65 certificate chain + private key from PEM bytes.
fn load_client_creds_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), ClientError> {
    let virtual_cert_path = Path::new("<client-cert-pem>");
    let virtual_key_path = Path::new("<client-key-pem>");

    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(cert_pem) {
        let der = item.map_err(|e| CertificateError::PemParse {
            path: virtual_cert_path.to_path_buf(),
            message: e.to_string(),
        })?;
        let _ = inspect_and_validate_der(der.as_ref(), virtual_cert_path)?;
        certs.push(der);
    }
    if certs.is_empty() {
        return Err(CertificateError::EmptyChain {
            path: virtual_cert_path.to_path_buf(),
        }
        .into());
    }

    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| CertificateError::PemParse {
        path: virtual_key_path.to_path_buf(),
        message: e.to_string(),
    })?;

    Ok((certs, key))
}

/// Loads and validates a CA bundle from in-memory PEM bytes, enforcing ML-DSA-65 on each CA.
fn load_ca_bundle_from_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, ClientError> {
    let virtual_path = Path::new("<ca-bundle-pem>");
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem) {
        let der = item.map_err(|e| CertificateError::PemParse {
            path: virtual_path.to_path_buf(),
            message: e.to_string(),
        })?;
        let _ = inspect_and_validate_der(der.as_ref(), virtual_path)?;
        certs.push(der);
    }
    if certs.is_empty() {
        return Err(CertificateError::EmptyChain {
            path: virtual_path.to_path_buf(),
        }
        .into());
    }
    Ok(certs)
}

/// Builds the strict mandatory PQ-TLS 1.3 [`ClientConfig`] for the chosen trust policy and auth.
fn build_client_tls_config(
    trust: &ClientTrustPolicy,
    client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<Arc<ClientConfig>, ClientError> {
    let provider = strict_pq_crypto_provider();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ClientError::Tls(e.to_string()))?;

    let mut cfg = match trust {
        ClientTrustPolicy::CaBundlePem(pem) => {
            let ca_certs = load_ca_bundle_from_pem(pem)?;
            let mut root_store = RootCertStore::empty();
            for ca in ca_certs {
                root_store
                    .add(ca)
                    .map_err(|e| ClientError::Tls(e.to_string()))?;
            }
            let with_roots = builder.with_root_certificates(Arc::new(root_store));
            match client_auth {
                Some((certs, key)) => with_roots
                    .with_client_auth_cert(certs, key)
                    .map_err(|e| ClientError::Tls(e.to_string()))?,
                None => with_roots.with_no_client_auth(),
            }
        }
        ClientTrustPolicy::CaBundleFile(path) => {
            let ca_certs = load_and_validate_ca_bundle(path)?;
            let mut root_store = RootCertStore::empty();
            for ca in ca_certs {
                root_store
                    .add(ca)
                    .map_err(|e| ClientError::Tls(e.to_string()))?;
            }
            let with_roots = builder.with_root_certificates(Arc::new(root_store));
            match client_auth {
                Some((certs, key)) => with_roots
                    .with_client_auth_cert(certs, key)
                    .map_err(|e| ClientError::Tls(e.to_string()))?,
                None => with_roots.with_no_client_auth(),
            }
        }
        ClientTrustPolicy::PinnedFingerprint { sha256_hex } => {
            let expected_sha256 = parse_sha256_fingerprint(sha256_hex)?;
            let verifier = Arc::new(MlDsa65Verifier {
                expected_sha256: Some(expected_sha256),
            });
            let with_verifier = builder
                .dangerous()
                .with_custom_certificate_verifier(verifier);
            match client_auth {
                Some((certs, key)) => with_verifier
                    .with_client_auth_cert(certs, key)
                    .map_err(|e| ClientError::Tls(e.to_string()))?,
                None => with_verifier.with_no_client_auth(),
            }
        }
        ClientTrustPolicy::AcceptAnyMlDsa65 => {
            let verifier = Arc::new(MlDsa65Verifier {
                expected_sha256: None,
            });
            let with_verifier = builder
                .dangerous()
                .with_custom_certificate_verifier(verifier);
            match client_auth {
                Some((certs, key)) => with_verifier
                    .with_client_auth_cert(certs, key)
                    .map_err(|e| ClientError::Tls(e.to_string()))?,
                None => with_verifier.with_no_client_auth(),
            }
        }
    };

    cfg.enable_early_data = false;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok(Arc::new(cfg))
}

/// Custom TLS 1.3 certificate verifier that:
/// 1. Validates the peer leaf certificate is a valid, in-window ML-DSA-65 X.509 certificate.
/// 2. Optionally compares the leaf certificate's SHA-256 digest against a pinned fingerprint in
///    constant time (`subtle::ConstantTimeEq`).
/// 3. Cryptographically verifies the TLS 1.3 handshake signature using `ML-DSA-65` ONLY.
/// 4. Rejects TLS 1.2 unconditionally.
#[derive(Debug)]
struct MlDsa65Verifier {
    expected_sha256: Option<[u8; 32]>,
}

#[derive(Debug)]
struct PinVerificationError(String);

impl fmt::Display for PinVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PinVerificationError {}

impl ServerCertVerifier for MlDsa65Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // 1. Enforce ML-DSA-65 OID and certificate validity window.
        inspect_and_validate_der(end_entity.as_ref(), Path::new("<peer-cert>")).map_err(|e| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::Other(OtherError(
                Arc::new(PinVerificationError(e.to_string())),
            )))
        })?;

        // 2. Constant-time SHA-256 fingerprint pin check when pinned.
        if let Some(expected_sha256) = self.expected_sha256 {
            let actual = Sha256::digest(end_entity.as_ref());
            let matches: bool = actual.as_slice().ct_eq(&expected_sha256).into();
            if !matches {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Other(OtherError(Arc::new(PinVerificationError(
                        "peer certificate SHA-256 fingerprint does not match pinned fingerprint"
                            .to_string(),
                    )))),
                ));
            }
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ML_DSA_65 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ));
        }
        verify_tls13_signature(message, cert, dss, &ML_DSA_65_VERIFY_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65]
    }
}

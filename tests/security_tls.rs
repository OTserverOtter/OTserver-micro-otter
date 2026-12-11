//! End-to-end PQ-TLS 1.3, mTLS, CIDR allowlist, and certificate lifecycle security tests.

use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65, SanType,
};
use rustls::crypto::{CryptoProvider, aws_lc_rs as rustls_aws_lc};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{CipherSuite, ClientConfig, NamedGroup, ProtocolVersion, RootCertStore};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use micro_otter::cache::InventoryCache;
use micro_otter::config::{AuthMode, Config};
use micro_otter::inventory::AgentInfo;
use micro_otter::overrides::OverrideEngine;
use micro_otter::server::HttpsServer;
use micro_otter::server::certificates::{
    OID_ML_DSA_65, default_tls_paths, load_or_generate_server_cert, regenerate_certificate,
};
use micro_otter::server::tls::build_strict_pq_client_config;
use micro_otter::sources::SourceEvaluator;

fn test_cache(cfg: Arc<Config>) -> Arc<InventoryCache> {
    let agent = AgentInfo {
        version: "0.1.0".to_string(),
        id: uuid::Uuid::new_v4(),
    };
    let evaluator = SourceEvaluator::new(cfg.commands.clone());
    let overrides = Arc::new(OverrideEngine::new(evaluator).unwrap());
    Arc::new(InventoryCache::new(agent, cfg, overrides))
}

fn load_roots_from_pem(path: &Path) -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(path).unwrap() {
        store.add(cert.unwrap()).unwrap();
    }
    Arc::new(store)
}

fn gen_mldsa65_ca_and_client(
    dir: &Path,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "test-mldsa65-client-ca");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, &ca_key);

    let mut client_params = CertificateParams::default();
    let mut client_dn = DistinguishedName::new();
    client_dn.push(DnType::CommonName, "test-mldsa65-client");
    client_params.distinguished_name = client_dn;
    client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();

    let ca_path = dir.join("client-ca.crt.pem");
    let cert_path = dir.join("client.crt.pem");
    let key_path = dir.join("client.key.pem");
    fs::write(&ca_path, ca_cert.pem()).unwrap();
    fs::write(&cert_path, client_cert.pem()).unwrap();
    fs::write(&key_path, client_key.serialize_pem()).unwrap();
    (ca_path, cert_path, key_path)
}

fn gen_ecdsa_cert_pair(
    dir: &Path,
    prefix: &str,
    is_server: bool,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, prefix);
    params.distinguished_name = dn;
    if is_server {
        params.subject_alt_names = vec![SanType::DnsName("localhost".try_into().unwrap())];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    } else {
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    }
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_path = dir.join(format!("{prefix}.crt.pem"));
    let key_path = dir.join(format!("{prefix}.key.pem"));
    fs::write(&cert_path, cert.pem()).unwrap();
    fs::write(&key_path, key.serialize_pem()).unwrap();
    (cert_path, key_path)
}

async fn send_https_request(
    addr: SocketAddr,
    client_cfg: Arc<ClientConfig>,
    req: Request<Empty<Bytes>>,
) -> (StatusCode, http::HeaderMap, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let connector = TlsConnector::from(client_cfg);
    let sni = ServerName::try_from("localhost".to_string()).unwrap();
    let tls = connector.connect(sni, tcp).await.expect("tls connect");

    let (_, conn) = tls.get_ref();
    assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        conn.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert!(matches!(
        conn.negotiated_cipher_suite().map(|s| s.suite()),
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
    ));

    let io = TokioIo::new(tls);
    let (mut sender, conn_driver) = http1::handshake(io).await.expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn_driver.await;
    });

    let resp = sender.send_request(req).await.expect("send request");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

#[tokio::test]
async fn pq_tls_server_only_and_rejects_classical_tls12_plain_http_and_aes128() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = Config::default();
    cfg.server.listen_addresses = vec!["127.0.0.1".to_string()];
    cfg.server.allowed_networks = vec!["127.0.0.0/8".to_string()];
    cfg.authentication.mode = AuthMode::None;

    let cfg = Arc::new(cfg);
    let cache = test_cache(cfg.clone());
    let server = HttpsServer::bind_with_port_override(cfg, cache, tmp.path(), Some(0))
        .await
        .expect("bind server");
    let addr = server.local_addrs()[0];
    let cert_path = server.cert_info().certificate_path.clone();
    assert_eq!(server.cert_info().algorithm_oid, OID_ML_DSA_65);
    assert!(server.cert_info().is_self_signed);
    let handle = server.start();

    let server_roots = load_roots_from_pem(&cert_path);

    // 1. Strict PQ-TLS 1.3 client succeeds
    let pq_client = build_strict_pq_client_config(server_roots.clone(), None).unwrap();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header("host", "localhost")
        .body(Empty::new())
        .unwrap();
    let (status, _, _) = send_https_request(addr, pq_client, req).await;
    assert_eq!(status, StatusCode::OK);

    // 2. Conventional-only TLS 1.3 client (X25519 + P-256, NO X25519MLKEM768) MUST FAIL
    let classical_provider = Arc::new(CryptoProvider {
        kx_groups: vec![
            rustls_aws_lc::kx_group::X25519,
            rustls_aws_lc::kx_group::SECP256R1,
        ],
        ..rustls_aws_lc::default_provider()
    });
    let classical_cfg = Arc::new(
        ClientConfig::builder_with_provider(classical_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(server_roots.clone())
            .with_no_client_auth(),
    );
    let tcp = TcpStream::connect(addr).await.unwrap();
    let res = TlsConnector::from(classical_cfg)
        .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp)
        .await;
    assert!(
        res.is_err(),
        "classical-only TLS 1.3 client MUST be rejected"
    );

    // 3. TLS 1.2 client MUST FAIL
    let tls12_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(rustls_aws_lc::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(server_roots.clone())
            .with_no_client_auth(),
    );
    let tcp = TcpStream::connect(addr).await.unwrap();
    let res = TlsConnector::from(tls12_cfg)
        .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp)
        .await;
    assert!(res.is_err(), "TLS 1.2 client MUST be rejected");

    // 4. Plain HTTP client MUST FAIL (server sends TLS alert / closes connection, never HTTP response)
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let n = tcp.read(&mut buf).await.unwrap_or(0);
    assert!(
        !buf[..n].starts_with(b"HTTP/"),
        "plain HTTP MUST NOT receive an HTTP response"
    );

    // 5. AES-128-GCM-only TLS 1.3 client (even with X25519MLKEM768) MUST FAIL
    let aes128_provider = Arc::new(CryptoProvider {
        cipher_suites: vec![rustls_aws_lc::cipher_suite::TLS13_AES_128_GCM_SHA256],
        kx_groups: vec![rustls_aws_lc::kx_group::X25519MLKEM768],
        ..rustls_aws_lc::default_provider()
    });
    let aes128_cfg = Arc::new(
        ClientConfig::builder_with_provider(aes128_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(server_roots)
            .with_no_client_auth(),
    );
    let tcp = TcpStream::connect(addr).await.unwrap();
    let res = TlsConnector::from(aes128_cfg)
        .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp)
        .await;
    assert!(
        res.is_err(),
        "AES-128-GCM-only TLS 1.3 client MUST be rejected"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn pq_tls_password_mode_auth_enforcement() {
    let tmp = TempDir::new().unwrap();
    let pw_path = tmp.path().join("api.password");
    let mut f = fs::File::create(&pw_path).unwrap();
    writeln!(f, "ultra-secret-password").unwrap();

    let mut cfg = Config::default();
    cfg.server.listen_addresses = vec!["127.0.0.1".to_string()];
    cfg.authentication.mode = AuthMode::Password;
    cfg.authentication.password_file = Some(pw_path);
    cfg.authentication.username = "otter".to_string();

    let cfg = Arc::new(cfg);
    let cache = test_cache(cfg.clone());
    let server = HttpsServer::bind_with_port_override(cfg, cache, tmp.path(), Some(0))
        .await
        .unwrap();
    let addr = server.local_addrs()[0];
    let server_roots = load_roots_from_pem(&server.cert_info().certificate_path);
    let handle = server.start();

    let pq_client = build_strict_pq_client_config(server_roots, None).unwrap();

    // `/` is accessible without app-level auth in password mode
    let req = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header("host", "localhost")
        .body(Empty::new())
        .unwrap();
    let (status, _, _) = send_https_request(addr, pq_client.clone(), req).await;
    assert_eq!(status, StatusCode::OK);

    // `/api/v1/all` without auth -> 401 + WWW-Authenticate
    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/all")
        .header("host", "localhost")
        .body(Empty::new())
        .unwrap();
    let (status, headers, _) = send_https_request(addr, pq_client.clone(), req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok()),
        Some("Basic realm=\"micro-otter\"")
    );

    // `/api/v1/all` with valid Basic auth -> 200 OK
    let token = BASE64_STANDARD.encode("otter:ultra-secret-password");
    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/all")
        .header("host", "localhost")
        .header("authorization", format!("Basic {token}"))
        .body(Empty::new())
        .unwrap();
    let (status, _, _) = send_https_request(addr, pq_client, req).await;
    assert_eq!(status, StatusCode::OK);

    handle.shutdown().await;
}

#[tokio::test]
async fn pq_tls_mtls_mode_accepts_mldsa65_and_rejects_missing_or_ecdsa_client_cert() {
    let tmp = TempDir::new().unwrap();
    let (ca_path, client_cert_path, client_key_path) = gen_mldsa65_ca_and_client(tmp.path());

    let mut cfg = Config::default();
    cfg.server.listen_addresses = vec!["127.0.0.1".to_string()];
    cfg.authentication.mode = AuthMode::MtlsPq;
    cfg.tls.client_ca_file = Some(ca_path);

    let cfg = Arc::new(cfg);
    let cache = test_cache(cfg.clone());
    let server = HttpsServer::bind_with_port_override(cfg, cache, tmp.path(), Some(0))
        .await
        .unwrap();
    let addr = server.local_addrs()[0];
    let server_roots = load_roots_from_pem(&server.cert_info().certificate_path);
    let handle = server.start();

    // 1. Valid ML-DSA-65 client cert succeeds
    let client_cert = CertificateDer::from_pem_file(&client_cert_path).unwrap();
    let client_key = PrivateKeyDer::from_pem_file(&client_key_path).unwrap();
    let mtls_client =
        build_strict_pq_client_config(server_roots.clone(), Some((vec![client_cert], client_key)))
            .unwrap();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/all")
        .header("host", "localhost")
        .body(Empty::new())
        .unwrap();
    let (status, _, _) = send_https_request(addr, mtls_client, req).await;
    assert_eq!(status, StatusCode::OK);

    // 2. Client with NO cert is rejected
    let no_cert_client = build_strict_pq_client_config(server_roots.clone(), None).unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = TlsConnector::from(no_cert_client)
        .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp)
        .await;
    // In TLS 1.3, server alert on client cert failure may arrive during connect or first read/write
    let mut failed = tls.is_err();
    if let Ok(mut stream) = tls {
        let _ = stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await;
        let mut buf = [0u8; 32];
        let res = stream.read(&mut buf).await;
        failed = res.is_err() || matches!(res, Ok(0));
    }
    assert!(failed, "mTLS server MUST reject client without certificate");

    // 3. Client with conventional ECDSA P-256 cert is rejected
    let (ecdsa_cert_path, ecdsa_key_path) = gen_ecdsa_cert_pair(tmp.path(), "ecdsa-client", false);
    let ecdsa_cert = CertificateDer::from_pem_file(&ecdsa_cert_path).unwrap();
    let ecdsa_key = PrivateKeyDer::from_pem_file(&ecdsa_key_path).unwrap();
    let ecdsa_client_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(rustls_aws_lc::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(server_roots)
            .with_client_auth_cert(vec![ecdsa_cert], ecdsa_key)
            .unwrap(),
    );
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = TlsConnector::from(ecdsa_client_cfg)
        .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp)
        .await;
    let mut ecdsa_failed = tls.is_err();
    if let Ok(mut stream) = tls {
        let _ = stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await;
        let mut buf = [0u8; 32];
        let res = stream.read(&mut buf).await;
        ecdsa_failed = res.is_err() || matches!(res, Ok(0));
    }
    assert!(
        ecdsa_failed,
        "mTLS server MUST reject conventional ECDSA client certificate"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn cidr_allowlist_rejects_disallowed_ip_before_tls() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = Config::default();
    cfg.server.listen_addresses = vec!["127.0.0.1".to_string()];
    // Only allow 10.0.0.0/8 (excludes 127.0.0.1)
    cfg.server.allowed_networks = vec!["10.0.0.0/8".to_string()];

    let cfg = Arc::new(cfg);
    let cache = test_cache(cfg.clone());
    let server = HttpsServer::bind_with_port_override(cfg, cache, tmp.path(), Some(0))
        .await
        .unwrap();
    let addr = server.local_addrs()[0];
    let server_roots = load_roots_from_pem(&server.cert_info().certificate_path);
    let handle = server.start();

    let pq_client = build_strict_pq_client_config(server_roots, None).unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let res = TlsConnector::from(pq_client)
        .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp)
        .await;
    assert!(
        res.is_err(),
        "connection from disallowed IP MUST be dropped before TLS handshake completes"
    );

    handle.shutdown().await;
}

#[test]
fn certificate_persistence_regeneration_and_fail_closed_on_configured_invalid_cert() {
    let tmp = TempDir::new().unwrap();
    let cfg = Config::default();

    // 1. Auto-generate on first run
    let first = load_or_generate_server_cert(&cfg.tls, tmp.path(), &cfg.server.listen_addresses)
        .expect("initial cert generation");
    assert_eq!(first.info.algorithm_oid, OID_ML_DSA_65);
    let (cert_path, key_path) = default_tls_paths(tmp.path());
    assert!(cert_path.exists() && key_path.exists());

    // 2. Reuse across restarts (identical fingerprint)
    let second = load_or_generate_server_cert(&cfg.tls, tmp.path(), &cfg.server.listen_addresses)
        .expect("reuse cert");
    assert_eq!(
        first.info.sha256_fingerprint,
        second.info.sha256_fingerprint
    );

    // 3. Explicit regeneration produces a new ML-DSA-65 cert with different fingerprint
    let regen =
        regenerate_certificate(tmp.path(), &cfg.server.listen_addresses).expect("regenerate cert");
    assert_eq!(regen.info.algorithm_oid, OID_ML_DSA_65);
    assert_ne!(first.info.sha256_fingerprint, regen.info.sha256_fingerprint);

    // 4. Explicitly configured conventional ECDSA cert MUST fail closed (never silently replaced)
    let (ecdsa_cert, ecdsa_key) = gen_ecdsa_cert_pair(tmp.path(), "bad-ecdsa-srv", true);
    let mut bad_cfg = Config::default();
    bad_cfg.tls.certificate_file = Some(ecdsa_cert.clone());
    bad_cfg.tls.private_key_file = Some(ecdsa_key);
    let err =
        load_or_generate_server_cert(&bad_cfg.tls, tmp.path(), &bad_cfg.server.listen_addresses);
    assert!(
        err.is_err(),
        "configured non-ML-DSA-65 cert MUST fail closed"
    );
    // Ensure the configured file was not overwritten
    let contents = fs::read_to_string(&ecdsa_cert).unwrap();
    assert!(contents.contains("BEGIN CERTIFICATE"));
}

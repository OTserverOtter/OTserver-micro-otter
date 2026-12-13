//! Focused end-to-end tests for the reusable `micro_otter::client` PQ-TLS 1.3 library API
//! against a live `HttpsServer`.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use chrono::Utc;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, SanType,
};
use tempfile::TempDir;

use micro_otter::cache::InventoryCache;
use micro_otter::collectors::{CollectorOutput, CollectorPayload};
use micro_otter::config::{AuthMode, Config};
use micro_otter::inventory::{AgentInfo, IdentityInfo, InventorySection, OsFamily, OsInfo};
use micro_otter::overrides::OverrideEngine;
use micro_otter::server::HttpsServer;
use micro_otter::sources::SourceEvaluator;
use micro_otter::{
    ClientAuth, ClientError, ClientTrustPolicy, FetchOutcome, MicroOtterClient,
    MicroOtterClientConfig,
};

async fn seeded_cache(cfg: Arc<Config>) -> Arc<InventoryCache> {
    let agent = AgentInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        id: uuid::Uuid::new_v4(),
    };
    let evaluator = SourceEvaluator::new(cfg.commands.clone());
    let overrides = Arc::new(OverrideEngine::new(evaluator).unwrap());
    let cache = Arc::new(InventoryCache::new(agent, cfg, overrides));

    let now = Utc::now();
    cache
        .record_collector_success(
            InventorySection::Identity,
            CollectorOutput::ok(CollectorPayload::Identity(IdentityInfo {
                hostname: Some("otter-node-01".to_string()),
                fqdn: Some("otter-node-01.ot.local".to_string()),
                manufacturer: Some("Siemens".to_string()),
                model: Some("IPC427E".to_string()),
                ..Default::default()
            })),
            now,
            5,
        )
        .await;
    cache
        .record_collector_success(
            InventorySection::Os,
            CollectorOutput::ok(CollectorPayload::Os(OsInfo {
                family: Some(OsFamily::Linux),
                distribution: Some("debian".to_string()),
                version: Some("12".to_string()),
                ..Default::default()
            })),
            now,
            4,
        )
        .await;
    cache.refresh_overrides().await;
    cache
}

fn gen_mldsa65_pki(
    dir: &Path,
) -> (
    std::path::PathBuf, // ca_cert
    std::path::PathBuf, // server_cert
    std::path::PathBuf, // server_key
    std::path::PathBuf, // client_cert
    std::path::PathBuf, // client_key
) {
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "otter-test-mldsa65-ca");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, &ca_key);

    let mut srv_params = CertificateParams::default();
    let mut srv_dn = DistinguishedName::new();
    srv_dn.push(DnType::CommonName, "localhost");
    srv_params.distinguished_name = srv_dn;
    srv_params.subject_alt_names = vec![
        SanType::DnsName("localhost".try_into().unwrap()),
        SanType::IpAddress("127.0.0.1".parse().unwrap()),
    ];
    srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let mut cli_params = CertificateParams::default();
    let mut cli_dn = DistinguishedName::new();
    cli_dn.push(DnType::CommonName, "otter-scanner");
    cli_params.distinguished_name = cli_dn;
    cli_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

    let ca_path = dir.join("ca.crt.pem");
    let srv_cert_path = dir.join("server.crt.pem");
    let srv_key_path = dir.join("server.key.pem");
    let cli_cert_path = dir.join("client.crt.pem");
    let cli_key_path = dir.join("client.key.pem");

    fs::write(&ca_path, ca_cert.pem()).unwrap();
    fs::write(&srv_cert_path, srv_cert.pem()).unwrap();
    fs::write(&srv_key_path, srv_key.serialize_pem()).unwrap();
    fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
    fs::write(&cli_key_path, cli_key.serialize_pem()).unwrap();

    (
        ca_path,
        srv_cert_path,
        srv_key_path,
        cli_cert_path,
        cli_key_path,
    )
}

#[tokio::test]
async fn client_none_mode_with_fingerprint_pinning_accepts_match_and_rejects_mismatch() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = Config::default();
    cfg.server.listen_addresses = vec!["127.0.0.1".to_string()];
    cfg.server.allowed_networks = vec!["127.0.0.0/8".to_string()];
    cfg.authentication.mode = AuthMode::None;

    let cfg = Arc::new(cfg);
    let cache = seeded_cache(Arc::clone(&cfg)).await;
    let server = HttpsServer::bind_with_port_override(cfg, cache, tmp.path(), Some(0))
        .await
        .expect("bind server");
    let port = server.local_addrs()[0].port();
    let valid_fp = server.cert_info().sha256_fingerprint.clone();
    let handle = server.start();

    // 1. Valid SHA-256 fingerprint pin succeeds (full ML-DSA-65 signature + constant-time pin)
    let good_client = MicroOtterClient::new(MicroOtterClientConfig::new(
        "127.0.0.1",
        port,
        ClientTrustPolicy::PinnedFingerprint {
            sha256_hex: valid_fp,
        },
        ClientAuth::None,
    ))
    .expect("build pinned client");

    let root = good_client.fetch_root().await.expect("fetch_root");
    assert_eq!(root.schema, "micro-otter.root");
    assert_eq!(root.schema_version, 1);
    assert_eq!(
        good_client.fetch_auth_requirement().await.unwrap(),
        Some(AuthMode::None)
    );

    let all = good_client.fetch_all(None, None).await.expect("fetch_all");
    let FetchOutcome::Modified { data, etag } = all else {
        panic!("expected Modified");
    };
    assert!(etag.is_some());
    assert_eq!(
        data.identity.as_ref().and_then(|i| i.hostname.as_deref()),
        Some("otter-node-01")
    );

    // 1b. Unpinned ML-DSA-65 trust succeeds against self-signed PQ-TLS 1.3 server without a pin
    let unpinned_client = MicroOtterClient::new(MicroOtterClientConfig::new(
        "127.0.0.1",
        port,
        ClientTrustPolicy::AcceptAnyMlDsa65,
        ClientAuth::None,
    ))
    .expect("build unpinned ML-DSA-65 client");
    let unpinned_all = unpinned_client
        .fetch_all(None, None)
        .await
        .expect("unpinned fetch_all");
    assert!(matches!(unpinned_all, FetchOutcome::Modified { .. }));

    let status = good_client.fetch_status().await.expect("fetch_status");
    assert_eq!(status.schema_version, 1);

    let section = good_client
        .fetch_section_raw(InventorySection::Identity, None)
        .await
        .expect("fetch_section_raw");
    let FetchOutcome::Modified {
        data: sec_val,
        etag: sec_etag,
    } = section
    else {
        panic!("expected Modified section");
    };
    assert_eq!(sec_val["identity"]["hostname"], "otter-node-01");
    assert!(sec_etag.is_some());

    // 2. Wrong SHA-256 fingerprint MUST be rejected at TLS verification
    let wrong_fp = "00:".repeat(31) + "00";
    let bad_client = MicroOtterClient::new(MicroOtterClientConfig::new(
        "127.0.0.1",
        port,
        ClientTrustPolicy::PinnedFingerprint {
            sha256_hex: wrong_fp,
        },
        ClientAuth::None,
    ))
    .expect("build bad pinned client");

    let err = bad_client
        .fetch_auth_requirement()
        .await
        .expect_err("wrong fingerprint must fail");
    assert!(
        matches!(err, ClientError::Tls(_)),
        "expected ClientError::Tls, got {err:?}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn client_password_mode_supports_gzip_etag_include_and_rejects_wrong_password() {
    let tmp = TempDir::new().unwrap();
    let pw_file = tmp.path().join("agent.pw");
    let secret_password = "super-secret-256bit-test-password-value";
    fs::write(&pw_file, format!("{secret_password}\n")).unwrap();

    let mut cfg = Config::default();
    cfg.server.listen_addresses = vec!["127.0.0.1".to_string()];
    cfg.server.allowed_networks = vec!["127.0.0.0/8".to_string()];
    cfg.server.compression = true;
    cfg.authentication.mode = AuthMode::Password;
    cfg.authentication.username = "otter".to_string();
    cfg.authentication.password_file = Some(pw_file);

    let cfg = Arc::new(cfg);
    let cache = seeded_cache(Arc::clone(&cfg)).await;
    let server = HttpsServer::bind_with_port_override(cfg, cache, tmp.path(), Some(0))
        .await
        .expect("bind server");
    let port = server.local_addrs()[0].port();
    let fp = server.cert_info().sha256_fingerprint.clone();
    let handle = server.start();

    // Ensure Debug output redacts the password
    let auth = ClientAuth::Password {
        username: "otter".to_string(),
        password: secret_password.to_string(),
    };
    let debug_repr = format!("{auth:?}");
    assert!(!debug_repr.contains(secret_password));
    assert!(debug_repr.contains("[REDACTED]"));

    let mut client_cfg = MicroOtterClientConfig::new(
        "127.0.0.1",
        port,
        ClientTrustPolicy::PinnedFingerprint {
            sha256_hex: fp.clone(),
        },
        auth,
    );
    client_cfg.accept_gzip = true;
    client_cfg.validate_schema = true;
    let client = MicroOtterClient::new(client_cfg).expect("build password client");

    // 1. Full fetch with gzip + schema validation
    let first = client.fetch_all(None, None).await.expect("first fetch_all");
    let FetchOutcome::Modified { data, etag } = first else {
        panic!("expected Modified on initial fetch");
    };
    let etag = etag.expect("server must return strong ETag");
    assert_eq!(data.schema, "micro-otter.inventory");
    assert!(data.identity.is_some());
    assert!(data.os.is_some());

    // 2. Conditional fetch with If-None-Match -> 304 Not Modified
    let second = client
        .fetch_all(None, Some(&etag))
        .await
        .expect("conditional fetch_all");
    assert!(matches!(second, FetchOutcome::NotModified { .. }));

    // 3. Selective ?include=identity returns identity only and still passes v1 schema validation
    let partial = client
        .fetch_all(Some(&[InventorySection::Identity]), None)
        .await
        .expect("partial fetch_all");
    let FetchOutcome::Modified {
        data: partial_doc, ..
    } = partial
    else {
        panic!("expected Modified on partial fetch");
    };
    assert!(partial_doc.identity.is_some());
    assert!(partial_doc.os.is_none());

    // 4. Wrong password -> ClientError::Unauthorized
    let bad_client = MicroOtterClient::new(MicroOtterClientConfig::new(
        "127.0.0.1",
        port,
        ClientTrustPolicy::PinnedFingerprint { sha256_hex: fp },
        ClientAuth::Password {
            username: "otter".to_string(),
            password: "wrong-password".to_string(),
        },
    ))
    .expect("build wrong-password client");

    assert_eq!(
        bad_client.fetch_auth_requirement().await.unwrap(),
        Some(AuthMode::Password)
    );
    let err = bad_client
        .fetch_all(None, None)
        .await
        .expect_err("wrong password must fail");
    assert!(
        matches!(err, ClientError::Unauthorized),
        "expected ClientError::Unauthorized, got {err:?}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn client_mtls_pq_mode_with_ca_bundle_and_mldsa65_client_cert() {
    let tmp = TempDir::new().unwrap();
    let (ca_path, srv_cert, srv_key, cli_cert, cli_key) = gen_mldsa65_pki(tmp.path());

    let mut cfg = Config::default();
    cfg.server.listen_addresses = vec!["127.0.0.1".to_string()];
    cfg.server.allowed_networks = vec!["127.0.0.0/8".to_string()];
    cfg.authentication.mode = AuthMode::MtlsPq;
    cfg.tls.certificate_file = Some(srv_cert);
    cfg.tls.private_key_file = Some(srv_key);
    cfg.tls.client_ca_file = Some(ca_path.clone());

    let cfg = Arc::new(cfg);
    let cache = seeded_cache(Arc::clone(&cfg)).await;
    let server = HttpsServer::bind_with_port_override(cfg, cache, tmp.path(), Some(0))
        .await
        .expect("bind mtls_pq server");
    let port = server.local_addrs()[0].port();
    let handle = server.start();

    // 1. Valid CA bundle + ML-DSA-65 client cert succeeds
    let client = MicroOtterClient::new(MicroOtterClientConfig::new(
        "127.0.0.1",
        port,
        ClientTrustPolicy::CaBundleFile(ca_path.clone()),
        ClientAuth::MtlsPqFiles {
            cert_path: cli_cert,
            key_path: cli_key,
        },
    ))
    .expect("build mtls_pq client");

    let root = client.fetch_root().await.expect("mtls fetch_root");
    assert_eq!(root.schema_version, 1);
    assert_eq!(
        client.fetch_auth_requirement().await.unwrap(),
        Some(AuthMode::MtlsPq)
    );

    let all = client.fetch_all(None, None).await.expect("mtls fetch_all");
    assert!(matches!(all, FetchOutcome::Modified { .. }));

    // 2. Missing client cert is rejected at PQ-TLS handshake
    let no_cert_client = MicroOtterClient::new(MicroOtterClientConfig::new(
        "127.0.0.1",
        port,
        ClientTrustPolicy::CaBundlePem(fs::read(&ca_path).unwrap()),
        ClientAuth::None,
    ))
    .expect("build no-cert client");

    let err = no_cert_client
        .fetch_auth_requirement()
        .await
        .expect_err("mtls_pq without client cert must fail");
    assert!(
        matches!(
            err,
            ClientError::Tls(_) | ClientError::Io(_) | ClientError::Http(_)
        ),
        "expected TLS/connection rejection, got {err:?}"
    );

    handle.shutdown().await;
}

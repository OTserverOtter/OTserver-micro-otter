//! High-signal v1 backward-compatibility test suite.
//!
//! Guards against breaking changes to critical v1 contracts:
//! - Golden v1 `InventoryDocument` deserialization, round-trip, field omission, and JSON Schema validation
//! - Golden v1 `Config` examples deserialization, `Config::validate()`, and JSON Schema validation
//! - Critical HTTP/JSON wire contract (`/`, `/api/v1/all`, `?include=`, deterministic `ETag` / `304`, `HEAD`, `405`, gzip)
//! - Critical collector failure invariant (failed `software` collector never produces an empty `ok` list)

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use chrono::{Duration, Utc};
use flate2::read::GzDecoder;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use micro_otter::cache::InventoryCache;
use micro_otter::collectors::{CollectorOutput, CollectorPayload};
use micro_otter::config::{AuthMode, CommandsConfig, Config};
use micro_otter::inventory::{
    AgentInfo, CollectorState, INVENTORY_SCHEMA_NAME, INVENTORY_SCHEMA_VERSION, IdentityInfo,
    InventoryDocument, InventorySection, OsFamily, OsInfo, ROOT_SCHEMA_NAME, SoftwareRecord,
};
use micro_otter::overrides::OverrideEngine;
use micro_otter::server::HttpsServer;
use micro_otter::server::tls::build_strict_pq_client_config;
use micro_otter::sources::SourceEvaluator;

fn repo_path(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
}

fn load_validator(schema_rel_path: &str) -> jsonschema::Validator {
    let raw = fs::read_to_string(repo_path(schema_rel_path)).expect("read schema file");
    let schema: Value = serde_json::from_str(&raw).expect("parse schema json");
    jsonschema::validator_for(&schema).expect("compile json schema")
}

#[test]
fn golden_v1_inventory_document_deserializes_roundtrips_and_matches_schema() {
    let validator = load_validator("contracts/inventory-v1.schema.json");

    let golden_json = json!({
        "schema": "micro-otter.inventory",
        "schema_version": 1,
        "agent": {
            "version": "0.1.0",
            "id": "550e8400-e29b-41d4-a716-446655440000"
        },
        "identity": {
            "hostname": "ot-plc-gw-01",
            "fqdn": "ot-plc-gw-01.plant.local",
            "manufacturer": "OtterCorp",
            "model": "Rugged-2000",
            "serial_number": "SN-998877",
            "smbios_uuid": "11111111-2222-3333-4444-555555555555",
            "sku": "OT-R2K",
            "asset_tag": "PLANT-A-042",
            "asset_type": "server",
            "virtualized": false
        },
        "hardware": {
            "cpu": {
                "manufacturer": "AMD",
                "model": "EPYC Embedded 3251",
                "architecture": "x86_64",
                "cores": 8,
                "threads": 16
            },
            "memory_bytes": 34359738368u64,
            "memory_modules": [
                {
                    "capacity_bytes": 17179869184u64,
                    "manufacturer": "Micron",
                    "part_number": "MTA18ASF2G72PDZ",
                    "speed_mhz": 3200,
                    "type": "DDR4"
                }
            ],
            "motherboard": {
                "manufacturer": "OtterBoards",
                "model": "OB-X1",
                "serial_number": "MB-1234"
            },
            "bios": {
                "manufacturer": "AMI",
                "version": "2.4.1",
                "release_date": "2025-02-10"
            },
            "storage": [
                {
                    "device": "/dev/nvme0n1",
                    "manufacturer": "Samsung",
                    "model": "PM9A3",
                    "serial_number": "S64NNE0R",
                    "type": "nvme",
                    "capacity_bytes": 960197124096u64
                }
            ],
            "graphics": [
                {
                    "manufacturer": "ASPEED",
                    "model": "AST2500",
                    "memory_bytes": 67108864u64
                }
            ],
            "tpm": {
                "present": true,
                "enabled": true,
                "version": "2.0",
                "manufacturer": "IFX"
            }
        },
        "os": {
            "family": "linux",
            "name": "Debian GNU/Linux 12 (bookworm)",
            "distribution": "debian",
            "version": "12",
            "kernel_version": "6.1.0-31-amd64",
            "architecture": "x86_64",
            "last_boot_time": "2026-01-15T08:30:00Z"
        },
        "network": {
            "interfaces": [
                {
                    "name": "eth0",
                    "type": "ethernet",
                    "mac": "00:11:22:33:44:55",
                    "addresses": [
                        { "ip": "10.20.30.40", "prefix": 24 },
                        { "ip": "fd00::40", "prefix": 64 }
                    ],
                    "status": "up",
                    "virtual": false,
                    "speed_mbps": 1000
                }
            ],
            "default_gateways": ["10.20.30.1"],
            "dns_servers": ["10.20.30.53"]
        },
        "software": [
            {
                "name": "openssl",
                "version": "3.0.15-1~deb12u1",
                "vendor": "Debian",
                "package_id": "openssl",
                "manager": "dpkg",
                "architecture": "amd64",
                "scope": "system"
            }
        ],
        "security": {
            "secure_boot": true,
            "tpm": {
                "present": true,
                "enabled": true,
                "version": "2.0"
            },
            "firewall": {
                "enabled": true,
                "status": "active",
                "profiles": [
                    {
                        "name": "nftables",
                        "enabled": true,
                        "status": "active"
                    }
                ]
            },
            "disk_encryption": {
                "enabled": true,
                "status": "luks2",
                "volumes": [
                    {
                        "device": "/dev/mapper/root",
                        "mount_point": "/",
                        "status": "encrypted",
                        "method": "luks2"
                    }
                ]
            },
            "security_software": [
                {
                    "name": "clamav",
                    "type": "antivirus",
                    "enabled": true,
                    "up_to_date": true
                }
            ],
            "os_updates": {
                "last_checked": "2026-01-16T00:00:00Z",
                "pending_count": 0,
                "installed_count": 412
            }
        },
        "custom": {
            "site_code": "PLANT-WEST-01",
            "criticality": 1
        },
        "overrides": {
            "identity.asset_tag": {
                "source": "file",
                "original_value": "DEFAULT-TAG"
            }
        },
        "status": {
            "identity": "ok",
            "hardware": "ok",
            "os": "ok",
            "network": "ok",
            "software": "ok",
            "security": "ok",
            "custom": "ok"
        }
    });

    assert!(
        validator.validate(&golden_json).is_ok(),
        "golden v1 inventory fixture must satisfy contracts/inventory-v1.schema.json"
    );

    let doc: InventoryDocument = serde_json::from_value(golden_json.clone())
        .expect("deserialize golden v1 InventoryDocument");
    assert_eq!(doc.schema, INVENTORY_SCHEMA_NAME);
    assert_eq!(doc.schema_version, INVENTORY_SCHEMA_VERSION);
    assert_eq!(
        doc.identity.as_ref().and_then(|i| i.hostname.as_deref()),
        Some("ot-plc-gw-01")
    );
    assert_eq!(
        doc.os.as_ref().and_then(|o| o.family),
        Some(OsFamily::Linux)
    );
    assert_eq!(doc.software.as_ref().map(Vec::len), Some(1));

    let roundtripped = serde_json::to_value(&doc).expect("serialize InventoryDocument");
    assert!(
        validator.validate(&roundtripped).is_ok(),
        "roundtripped InventoryDocument must satisfy contracts/inventory-v1.schema.json"
    );
    assert_eq!(
        roundtripped, golden_json,
        "v1 InventoryDocument serialization must preserve all golden field names and values"
    );

    // Omission of unavailable optional fields (no nulls, no absent optional sections)
    let mut minimal = InventoryDocument::new(AgentInfo {
        version: "0.1.0".to_string(),
        id: Uuid::nil(),
    });
    let minimal_val = serde_json::to_value(&minimal).expect("serialize minimal doc");
    assert!(
        validator.validate(&minimal_val).is_ok(),
        "minimal InventoryDocument must satisfy v1 schema"
    );
    let obj = minimal_val.as_object().expect("document is JSON object");
    assert_eq!(obj["status"], json!({}));
    for absent in [
        "identity",
        "hardware",
        "os",
        "network",
        "software",
        "security",
        "custom",
        "overrides",
    ] {
        assert!(
            !obj.contains_key(absent),
            "unavailable optional section '{absent}' must be omitted"
        );
    }

    // Within a section, unavailable optional fields must also be omitted (never null)
    minimal.identity = Some(IdentityInfo {
        hostname: Some("only-host".to_string()),
        ..Default::default()
    });
    let partial_val = serde_json::to_value(&minimal).expect("serialize partial doc");
    assert!(validator.validate(&partial_val).is_ok());
    let id_obj = partial_val["identity"].as_object().unwrap();
    assert_eq!(id_obj.len(), 1);
    assert_eq!(id_obj["hostname"], json!("only-host"));
}

#[test]
fn golden_v1_config_examples_deserialize_validate_and_match_schema() {
    let validator = load_validator("contracts/configuration-v1.schema.json");

    for example in [
        "examples/default.json",
        "examples/password.json",
        "examples/mtls-pq.json",
        "examples/custom-windows.json",
        "examples/custom-linux.json",
    ] {
        let raw = fs::read_to_string(repo_path(example))
            .unwrap_or_else(|e| panic!("failed to read {example}: {e}"));
        let value: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse {example} as JSON: {e}"));

        if let Err(err) = validator.validate(&value) {
            panic!("{example} failed configuration-v1.schema.json validation: {err}");
        }

        let cfg: Config = serde_json::from_value(value)
            .unwrap_or_else(|e| panic!("{example} failed Config deserialization: {e}"));
        assert_eq!(cfg.config_version, 1, "{example} must declare v1 config");
        cfg.validate()
            .unwrap_or_else(|e| panic!("{example} failed Config::validate(): {e}"));
    }
}

fn load_roots(path: &Path) -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(path).unwrap() {
        store.add(cert.unwrap()).unwrap();
    }
    Arc::new(store)
}

#[tokio::test]
async fn v1_http_wire_contract_root_all_include_etag_304_head_405_and_gzip() {
    let inv_validator = load_validator("contracts/inventory-v1.schema.json");

    let tmp = TempDir::new().unwrap();
    let mut cfg = Config::default();
    cfg.server.listen_addresses = vec!["127.0.0.1".to_string()];
    cfg.server.compression = true;
    cfg.authentication.mode = AuthMode::None;

    let cfg = Arc::new(cfg);
    let agent_id = Uuid::new_v4();
    let agent = AgentInfo {
        version: "0.1.0".to_string(),
        id: agent_id,
    };
    let overrides =
        Arc::new(OverrideEngine::new(SourceEvaluator::new(cfg.commands.clone())).unwrap());
    let cache = Arc::new(InventoryCache::new(agent, cfg.clone(), overrides));
    let now = Utc::now();

    cache
        .record_collector_success(
            InventorySection::Identity,
            CollectorOutput::ok(CollectorPayload::Identity(IdentityInfo {
                hostname: Some("compat-host-01".to_string()),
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
                name: Some("Debian 12".to_string()),
                ..Default::default()
            })),
            now,
            4,
        )
        .await;
    let software: Vec<SoftwareRecord> = (0..10)
        .map(|i| SoftwareRecord {
            name: format!("compat-pkg-{i:02}"),
            version: Some(format!("2.{i}.0")),
            manager: Some("dpkg".to_string()),
            ..Default::default()
        })
        .collect();
    cache
        .record_collector_success(
            InventorySection::Software,
            CollectorOutput::ok(CollectorPayload::Software(software)),
            now,
            15,
        )
        .await;

    let server = HttpsServer::bind_with_port_override(cfg, cache, tmp.path(), Some(0))
        .await
        .unwrap();
    let addr = server.local_addrs()[0];
    let roots = load_roots(&server.cert_info().certificate_path);
    let handle = server.start();

    let client_cfg = build_strict_pq_client_config(roots, None).unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = TlsConnector::from(client_cfg)
        .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn_driver) = http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn_driver.await;
    });

    async fn send(
        sender: &mut http1::SendRequest<Empty<Bytes>>,
        method: Method,
        uri: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, http::HeaderMap, Vec<u8>) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "localhost");
        for &(k, v) in headers {
            req = req.header(k, v);
        }
        let resp = sender
            .send_request(req.body(Empty::new()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let hdrs = resp.headers().clone();
        let body = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, hdrs, body)
    }

    // 1. GET / root identification contract
    let (status, _, body) = send(&mut sender, Method::GET, "/", &[]).await;
    assert_eq!(status, StatusCode::OK);
    let root: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(root["schema"], ROOT_SCHEMA_NAME);
    assert_eq!(root["schema_version"], 1);
    assert_eq!(root["agent"]["version"], "0.1.0");
    assert_eq!(root["agent"]["id"], agent_id.to_string());
    let endpoints: Vec<&str> = root["endpoints"]
        .as_array()
        .expect("root endpoints array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for expected in [
        "/api/v1/all",
        "/api/v1/identity",
        "/api/v1/hardware",
        "/api/v1/os",
        "/api/v1/network",
        "/api/v1/software",
        "/api/v1/security",
        "/api/v1/custom",
        "/api/v1/status",
    ] {
        assert!(
            endpoints.contains(&expected),
            "root identification missing endpoint {expected}"
        );
    }

    // 2. GET /api/v1/all schema validity & deterministic SHA-256 ETag
    let (status, hdrs, all_body) = send(&mut sender, Method::GET, "/api/v1/all", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        hdrs.get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/json; charset=utf-8")
    );
    let all_val: Value = serde_json::from_slice(&all_body).unwrap();
    assert!(
        inv_validator.validate(&all_val).is_ok(),
        "/api/v1/all response must validate against inventory-v1.schema.json"
    );
    let expected_etag = format!("\"{}\"", hex::encode(Sha256::digest(&all_body)));
    let etag = hdrs
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .expect("ETag header");
    assert_eq!(etag, expected_etag);

    // Repeat request must yield identical ETag
    let (_, hdrs2, _) = send(&mut sender, Method::GET, "/api/v1/all", &[]).await;
    assert_eq!(
        hdrs2.get("etag").and_then(|v| v.to_str().ok()),
        Some(expected_etag.as_str())
    );

    // 3. ?include= filtering stays schema-valid and projects only requested sections
    let (status, _, inc_body) = send(
        &mut sender,
        Method::GET,
        "/api/v1/all?include=identity,os",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let inc_val: Value = serde_json::from_slice(&inc_body).unwrap();
    assert!(inv_validator.validate(&inc_val).is_ok());
    assert!(inc_val.get("identity").is_some());
    assert!(inc_val.get("os").is_some());
    assert!(inc_val.get("software").is_none());

    // 4. If-None-Match -> 304 Not Modified
    let (status, hdrs304, body304) = send(
        &mut sender,
        Method::GET,
        "/api/v1/all",
        &[("if-none-match", &expected_etag)],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(body304.is_empty());
    assert_eq!(
        hdrs304.get("etag").and_then(|v| v.to_str().ok()),
        Some(expected_etag.as_str())
    );

    // 5. HEAD /api/v1/all
    let (status, head_hdrs, head_body) = send(&mut sender, Method::HEAD, "/api/v1/all", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(head_body.is_empty());
    assert_eq!(
        head_hdrs.get("etag").and_then(|v| v.to_str().ok()),
        Some(expected_etag.as_str())
    );
    assert_eq!(
        head_hdrs
            .get("content-length")
            .and_then(|v| v.to_str().ok()),
        Some(all_body.len().to_string().as_str())
    );

    // 6. Write methods -> 405 Method Not Allowed with Allow: GET, HEAD
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        let (status, m_hdrs, _) = send(&mut sender, method, "/api/v1/all", &[]).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            m_hdrs.get("allow").and_then(|v| v.to_str().ok()),
            Some("GET, HEAD")
        );
    }

    // 7. Gzip negotiation preserves ETag and decompresses to exact uncompressed body
    let (status, gz_hdrs, gz_body) = send(
        &mut sender,
        Method::GET,
        "/api/v1/all",
        &[("accept-encoding", "gzip")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        gz_hdrs
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    assert_eq!(
        gz_hdrs.get("vary").and_then(|v| v.to_str().ok()),
        Some("Accept-Encoding")
    );
    assert_eq!(
        gz_hdrs.get("etag").and_then(|v| v.to_str().ok()),
        Some(expected_etag.as_str())
    );
    let mut decompressed = Vec::new();
    GzDecoder::new(&gz_body[..])
        .read_to_end(&mut decompressed)
        .unwrap();
    assert_eq!(decompressed, all_body);

    handle.shutdown().await;
}

#[tokio::test]
async fn v1_software_collector_failure_never_produces_empty_ok_list() {
    let inv_validator = load_validator("contracts/inventory-v1.schema.json");
    let cfg = Arc::new(Config::default());
    let engine =
        Arc::new(OverrideEngine::new(SourceEvaluator::new(CommandsConfig::default())).unwrap());
    let cache = InventoryCache::new(
        AgentInfo {
            version: "0.1.0".to_string(),
            id: Uuid::nil(),
        },
        cfg,
        engine,
    );

    let t0 = Utc::now();

    // 1. Failure with no prior data -> software omitted (not []), status = error (not ok)
    cache
        .record_collector_failure(InventorySection::Software, "dpkg database locked", t0, 10)
        .await;
    let snap1 = cache.snapshot().await;
    assert!(inv_validator.validate(&snap1.document).is_ok());
    assert!(
        snap1.document.get("software").is_none(),
        "failed software collector must omit software rather than emit []"
    );
    assert_eq!(
        snap1.status_response.collectors[&InventorySection::Software].state,
        CollectorState::Error
    );

    // 2. Valid collection populates software and sets status = ok
    cache
        .record_collector_success(
            InventorySection::Software,
            CollectorOutput::ok(CollectorPayload::Software(vec![SoftwareRecord {
                name: "ca-certificates".to_string(),
                version: Some("20240203".to_string()),
                ..Default::default()
            }])),
            t0 + Duration::seconds(10),
            20,
        )
        .await;
    let snap2 = cache.snapshot().await;
    assert!(inv_validator.validate(&snap2.document).is_ok());
    assert_eq!(snap2.document["software"].as_array().unwrap().len(), 1);
    assert_eq!(
        snap2.status_response.collectors[&InventorySection::Software].state,
        CollectorState::Ok
    );

    // 3. Later failure preserves previous packages and sets status = stale (never empty ok)
    cache
        .record_collector_failure(
            InventorySection::Software,
            "package query timed out",
            t0 + Duration::seconds(60),
            3000,
        )
        .await;
    let snap3 = cache.snapshot().await;
    assert!(inv_validator.validate(&snap3.document).is_ok());
    assert_eq!(
        snap3.document["software"].as_array().unwrap().len(),
        1,
        "subsequent failure must preserve last valid software list"
    );
    assert_eq!(
        snap3.status_response.collectors[&InventorySection::Software].state,
        CollectorState::Stale
    );
}

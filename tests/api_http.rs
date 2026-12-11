//! End-to-end HTTP/1.1 API tests over mandatory PQ-TLS 1.3:
//! routes, `?include=`, `HEAD`, `405`, `404`, `ETag`/`304`, gzip compression,
//! absence of CORS headers, and HTTP/1.1 keep-alive.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use flate2::read::GzDecoder;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use micro_otter::cache::InventoryCache;
use micro_otter::collectors::{CollectorOutput, CollectorPayload};
use micro_otter::config::{AuthMode, Config};
use micro_otter::inventory::{
    AgentInfo, IdentityInfo, InventorySection, OsFamily, OsInfo, SoftwareRecord,
};
use micro_otter::overrides::OverrideEngine;
use micro_otter::server::HttpsServer;
use micro_otter::server::tls::build_strict_pq_client_config;
use micro_otter::sources::SourceEvaluator;

fn load_roots(path: &Path) -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(path).unwrap() {
        store.add(cert.unwrap()).unwrap();
    }
    Arc::new(store)
}

async fn populated_cache(cfg: Arc<Config>) -> Arc<InventoryCache> {
    let agent = AgentInfo {
        version: "0.1.0".to_string(),
        id: uuid::Uuid::new_v4(),
    };
    let evaluator = SourceEvaluator::new(cfg.commands.clone());
    let overrides = Arc::new(OverrideEngine::new(evaluator).unwrap());
    let cache = Arc::new(InventoryCache::new(agent, cfg, overrides));
    let now = chrono::Utc::now();

    cache
        .record_collector_success(
            InventorySection::Identity,
            CollectorOutput::ok(CollectorPayload::Identity(IdentityInfo {
                hostname: Some("otter-node-01".to_string()),
                fqdn: Some("otter-node-01.example.internal".to_string()),
                manufacturer: Some("OtterCorp".to_string()),
                model: Some("MicroServer-X".to_string()),
                ..Default::default()
            })),
            now,
            12,
        )
        .await;

    cache
        .record_collector_success(
            InventorySection::Os,
            CollectorOutput::ok(CollectorPayload::Os(OsInfo {
                family: Some(OsFamily::Linux),
                name: Some("Ubuntu 24.04 LTS".to_string()),
                distribution: Some("ubuntu".to_string()),
                version: Some("24.04".to_string()),
                architecture: Some("x86_64".to_string()),
                ..Default::default()
            })),
            now,
            8,
        )
        .await;

    // Add enough software records so `/api/v1/all` exceeds 256 bytes and triggers gzip
    let software: Vec<SoftwareRecord> = (0..12)
        .map(|i| SoftwareRecord {
            name: format!("pkg-example-{i:02}"),
            version: Some(format!("1.{i}.0")),
            vendor: Some("Example Vendor".to_string()),
            manager: Some("dpkg".to_string()),
            architecture: Some("amd64".to_string()),
            ..Default::default()
        })
        .collect();

    cache
        .record_collector_success(
            InventorySection::Software,
            CollectorOutput::ok(CollectorPayload::Software(software)),
            now,
            25,
        )
        .await;

    cache
}

#[tokio::test]
async fn end_to_end_http_api_routes_etag_gzip_methods_and_keepalive() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = Config::default();
    cfg.server.listen_addresses = vec!["127.0.0.1".to_string()];
    cfg.server.compression = true;
    cfg.authentication.mode = AuthMode::None;

    let cfg = Arc::new(cfg);
    let cache = populated_cache(cfg.clone()).await;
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
    let io = TokioIo::new(tls);
    let (mut sender, conn_driver) = http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn_driver.await;
    });

    // Helper reusing the SAME keep-alive HTTP/1.1 connection across all requests
    async fn do_req(
        sender: &mut http1::SendRequest<Empty<Bytes>>,
        method: Method,
        uri: &str,
        extra_headers: &[(&str, &str)],
    ) -> (StatusCode, http::HeaderMap, Vec<u8>) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "localhost");
        for &(k, v) in extra_headers {
            builder = builder.header(k, v);
        }
        let resp = sender
            .send_request(builder.body(Empty::new()).unwrap())
            .await
            .unwrap();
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

    // 1. GET /
    let (status, headers, body) = do_req(&mut sender, Method::GET, "/", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get("access-control-allow-origin").is_none());
    let root_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(root_json["schema"], "micro-otter.root");

    // 2. GET /api/v1/all (uncompressed)
    let (status, headers, all_body) = do_req(&mut sender, Method::GET, "/api/v1/all", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/json; charset=utf-8")
    );
    let all_etag = headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .expect("missing ETag")
        .to_string();
    assert!(all_body.len() >= 256, "expected >= 256 bytes for gzip test");

    // 3. If-None-Match -> 304 Not Modified
    let (status, headers, body) = do_req(
        &mut sender,
        Method::GET,
        "/api/v1/all",
        &[("if-none-match", &all_etag)],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(body.is_empty());
    assert_eq!(
        headers.get("etag").and_then(|v| v.to_str().ok()),
        Some(all_etag.as_str())
    );

    // 4. Gzip compression when Accept-Encoding: gzip
    let (status, headers, gz_body) = do_req(
        &mut sender,
        Method::GET,
        "/api/v1/all",
        &[("accept-encoding", "gzip")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    assert_eq!(
        headers.get("vary").and_then(|v| v.to_str().ok()),
        Some("Accept-Encoding")
    );
    // ETag must remain identical to uncompressed ETag
    assert_eq!(
        headers.get("etag").and_then(|v| v.to_str().ok()),
        Some(all_etag.as_str())
    );
    let mut decoder = GzDecoder::new(&gz_body[..]);
    let mut decompressed = Vec::new();
    decoder.read_to_end(&mut decompressed).unwrap();
    assert_eq!(decompressed, all_body);

    // 5. HEAD /api/v1/all
    let (status, headers, body) = do_req(&mut sender, Method::HEAD, "/api/v1/all", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());
    assert_eq!(
        headers.get("etag").and_then(|v| v.to_str().ok()),
        Some(all_etag.as_str())
    );
    assert_eq!(
        headers.get("content-length").and_then(|v| v.to_str().ok()),
        Some(all_body.len().to_string().as_str())
    );

    // 6. ?include= filtering & strict whitelist validation
    let (status, _, body) = do_req(
        &mut sender,
        Method::GET,
        "/api/v1/all?include=identity,os",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let filtered: Value = serde_json::from_slice(&body).unwrap();
    assert!(filtered.get("identity").is_some());
    assert!(filtered.get("os").is_some());
    assert!(filtered.get("software").is_none());

    let (status, _, _) = do_req(&mut sender, Method::GET, "/api/v1/all?include=bogus", &[]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = do_req(&mut sender, Method::GET, "/api/v1/all?include=", &[]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 7. Individual section endpoints + status
    for endpoint in [
        "/api/v1/identity",
        "/api/v1/hardware",
        "/api/v1/os",
        "/api/v1/network",
        "/api/v1/software",
        "/api/v1/security",
        "/api/v1/custom",
        "/api/v1/status",
    ] {
        let (status, _, body) = do_req(&mut sender, Method::GET, endpoint, &[]).await;
        assert_eq!(status, StatusCode::OK, "endpoint {endpoint} failed");
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["schema"], "micro-otter.inventory");
    }

    // 8. 404 Not Found
    let (status, _, _) = do_req(&mut sender, Method::GET, "/api/v1/unknown", &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 9. 405 Method Not Allowed (POST, PUT, DELETE)
    for method in [Method::POST, Method::PUT, Method::DELETE] {
        let (status, headers, _) = do_req(&mut sender, method, "/api/v1/all", &[]).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            headers.get("allow").and_then(|v| v.to_str().ok()),
            Some("GET, HEAD")
        );
    }

    handle.shutdown().await;
}

//! Strictly read-only HTTP/1.1 API router serving exclusively from [`InventoryCache`].
//!
//! Enforces:
//! - `GET` and `HEAD` methods only (`405 Method Not Allowed` with `Allow: GET, HEAD`)
//! - Zero CORS headers
//! - Application-level auth (`none`, `password`, `mtls_pq`)
//! - Strict `?include=` whitelist on `/api/v1/all`
//! - Strong `ETag` and `If-None-Match` -> `304 Not Modified`
//! - Conditional gzip compression (`Content-Encoding: gzip`, `Vary: Accept-Encoding`)

use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_NONE_MATCH,
    RETRY_AFTER, VARY, WWW_AUTHENTICATE,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use serde_json::json;

use crate::cache::{InventoryCache, RenderedPayload, parse_include_param};
use crate::inventory::InventorySection;
use crate::protocol::{AUTH_MODE_HEADER, AuthMode, ENCRYPTION_HEADER, PQ_TLS_13};
use crate::server::auth::{AuthDecision, Authenticator};
use crate::server::compression::try_compress;

/// Shared immutable state passed to every HTTP request handler.
pub struct RouterState {
    pub cache: Arc<InventoryCache>,
    pub authenticator: Arc<Authenticator>,
    pub compression_enabled: bool,
    pub max_header_bytes: usize,
}

/// Handles a single incoming HTTP request strictly from the in-memory [`InventoryCache`].
pub async fn handle_request<B>(
    req: Request<B>,
    peer_ip: IpAddr,
    state: Arc<RouterState>,
) -> Response<Full<Bytes>> {
    // Defense-in-depth header byte budget check
    if estimated_header_bytes(&req) > state.max_header_bytes {
        return json_error(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request_header_fields_too_large",
            "Request headers exceed server.max_header_bytes",
            None,
        );
    }

    // Strictly read-only: allow only GET and HEAD
    let is_head = match *req.method() {
        Method::GET => false,
        Method::HEAD => true,
        _ => {
            let mut resp = json_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "Only GET and HEAD methods are permitted",
                None,
            );
            resp.headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            return resp;
        }
    };

    let path = req.uri().path();
    let security_headers = |builder: http::response::Builder| {
        if path != "/" {
            return builder;
        }
        let auth_mode = match state.authenticator.mode() {
            AuthMode::None => "none",
            AuthMode::Password => "password",
            AuthMode::MtlsPq => "mtls_pq",
        };
        builder
            .header(ENCRYPTION_HEADER, PQ_TLS_13)
            .header(AUTH_MODE_HEADER, auth_mode)
    };

    // Application-level authentication
    match state
        .authenticator
        .authenticate(peer_ip, path, req.headers())
    {
        AuthDecision::Allowed => {}
        AuthDecision::Unauthorized => {
            let mut resp = json_error(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "Authentication required",
                None,
            );
            resp.headers_mut().insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"micro-otter\""),
            );
            return resp;
        }
        AuthDecision::RateLimited { retry_after_secs } => {
            let mut resp = json_error(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_requests",
                "Too many failed authentication attempts; retry later",
                None,
            );
            if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                resp.headers_mut().insert(RETRY_AFTER, val);
            }
            return resp;
        }
    }

    // Read immutable snapshot — NEVER triggers live collection!
    let snapshot = state.cache.snapshot().await;

    let rendered: RenderedPayload<'_> = match path {
        "/" => snapshot.render_root_borrowed(),
        "/api/v1/all" => match req.uri().query() {
            None | Some("") => snapshot.render_all_borrowed(),
            Some(query) => match parse_all_query(query) {
                Ok(None) => snapshot.render_all_borrowed(),
                Ok(Some(fields)) => snapshot.render_included_payload(&fields),
                Err(msg) => {
                    return json_error(StatusCode::BAD_REQUEST, "bad_request", &msg, None);
                }
            },
        },
        "/api/v1/identity" => snapshot.render_section_borrowed(InventorySection::Identity),
        "/api/v1/hardware" => snapshot.render_section_borrowed(InventorySection::Hardware),
        "/api/v1/os" => snapshot.render_section_borrowed(InventorySection::Os),
        "/api/v1/network" => snapshot.render_section_borrowed(InventorySection::Network),
        "/api/v1/software" => snapshot.render_section_borrowed(InventorySection::Software),
        "/api/v1/security" => snapshot.render_section_borrowed(InventorySection::Security),
        "/api/v1/custom" => snapshot.render_section_borrowed(InventorySection::Custom),
        "/api/v1/status" => snapshot.render_status_borrowed(),
        _ => {
            return json_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "Unknown endpoint path",
                None,
            );
        }
    };

    // Conditional ETag check (`If-None-Match` -> `304 Not Modified`) before any body copy/compression
    if if_none_match_satisfied(req.headers(), rendered.etag()) {
        let mut builder = Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(CACHE_CONTROL, "no-cache")
            .header("x-content-type-options", "nosniff");
        if let Ok(etag_val) = HeaderValue::from_str(rendered.etag()) {
            builder = builder.header(ETAG, etag_val);
        }
        return security_headers(builder)
            .body(Full::new(Bytes::new()))
            .expect("valid 304 response");
    }

    // Optional gzip compression (zero extra copy when uncompressed)
    let compressed_buf = try_compress(rendered.bytes(), state.compression_enabled, req.headers());
    let compressed = compressed_buf.is_some();
    let content_len = compressed_buf
        .as_ref()
        .map_or_else(|| rendered.bytes().len(), Vec::len);

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header(CACHE_CONTROL, "no-cache")
        .header("x-content-type-options", "nosniff")
        .header(CONTENT_LENGTH, content_len.to_string());

    if let Ok(etag_val) = HeaderValue::from_str(rendered.etag()) {
        builder = builder.header(ETAG, etag_val);
    }
    if compressed {
        builder = builder
            .header(CONTENT_ENCODING, "gzip")
            .header(VARY, "Accept-Encoding");
    }

    let payload = if is_head {
        Bytes::new()
    } else if let Some(buf) = compressed_buf {
        Bytes::from(buf)
    } else {
        rendered.into_bytes()
    };

    security_headers(builder)
        .body(Full::new(payload))
        .expect("valid 200 response")
}

fn estimated_header_bytes<B>(req: &Request<B>) -> usize {
    let uri = req.uri();
    let uri_len = uri.scheme_str().map_or(0, |s| s.len() + 3)
        + uri.authority().map_or(0, |a| a.as_str().len())
        + uri.path().len()
        + uri.query().map_or(0, |q| q.len() + 1);
    let mut total = req.method().as_str().len() + uri_len + 12;
    for (name, value) in req.headers() {
        total += name.as_str().len() + value.as_bytes().len() + 4;
    }
    total
}

fn parse_all_query(query: &str) -> Result<Option<Vec<crate::cache::IncludeField>>, String> {
    let mut include_raw: Option<String> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((key, val)) = pair.split_once('=') else {
            return Err(format!("malformed query parameter '{pair}'"));
        };
        if key != "include" {
            return Err(format!("unsupported query parameter '{key}'"));
        }
        if include_raw.is_some() {
            return Err("duplicate 'include' query parameter".to_string());
        }
        let decoded = percent_decode_simple(val)?;
        include_raw = Some(decoded);
    }

    match include_raw {
        None => Ok(None),
        Some(raw) => parse_include_param(&raw).map(Some),
    }
}

fn percent_decode_simple(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("malformed percent-encoding in query string".to_string());
            }
            let hex_pair = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "malformed percent-encoding in query string".to_string())?;
            let val = u8::from_str_radix(hex_pair, 16)
                .map_err(|_| "malformed percent-encoding in query string".to_string())?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "non-UTF-8 query string".to_string())
}

fn if_none_match_satisfied(headers: &HeaderMap, current_etag: &str) -> bool {
    let current_clean = strip_weak_prefix(current_etag);
    for val in headers.get_all(IF_NONE_MATCH) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for tag in raw.split(',') {
            let trimmed = tag.trim();
            if trimmed == "*" || strip_weak_prefix(trimmed) == current_clean {
                return true;
            }
        }
    }
    false
}

fn strip_weak_prefix(tag: &str) -> &str {
    tag.strip_prefix("W/").unwrap_or(tag)
}

fn json_error(
    status: StatusCode,
    code: &str,
    message: &str,
    extra_header: Option<(&'static str, &'static str)>,
) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&json!({
        "error": code,
        "message": message,
    }))
    .unwrap_or_else(|_| b"{\"error\":\"internal_error\",\"message\":\"error\"}".to_vec());

    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header(CONTENT_LENGTH, body.len().to_string())
        .header("x-content-type-options", "nosniff");

    if let Some((k, v)) = extra_header {
        builder = builder.header(k, v);
    }

    builder
        .body(Full::new(Bytes::from(body)))
        .expect("valid error response")
}

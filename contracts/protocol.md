# OTserver Micro-Otter Wire Protocol & HTTP API Specification (v1)

> **License**: This protocol specification and all JSON schemas and specifications in [`contracts/`](.) are licensed under the **MIT License** (see [`contracts/LICENSE`](LICENSE)).

The key words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** in this document are to be interpreted as described in RFC 2119.

## 1. Transport & Post-Quantum TLS Profile

Micro-Otter serves its API exclusively over HTTPS. Plaintext HTTP is **MUST NOT** be served.

### 1.1 Mandatory PQ-TLS Profile
- **Protocol Version**: TLS 1.3 only (RFC 8446). TLS 1.2 and earlier **MUST** be rejected.
- **Key Exchange**: Hybrid post-quantum key exchange **X25519MLKEM768** (ML-KEM-768 + X25519) **MUST** be required. Classical-only key exchange groups **MUST NOT** be negotiated.
- **Server & Client Signatures**: **ML-DSA-65** (FIPS 204) certificates and signatures **MUST** be used.
  - When `tls.certificate_file` and `tls.private_key_file` are omitted (`null`), the agent **MUST** generate and persist a self-signed ML-DSA-65 certificate and key on first startup.
  - Specifying only one of `certificate_file` or `private_key_file` is a fatal configuration error.
- **Default Port**: TCP `7984` (`server.port`).
- **Network Allow-List**: Incoming connections whose peer IP is not matched by `server.allowed_networks` **MUST** be rejected before serving any API response.

## 2. Authentication Modes

Configured via `authentication.mode`:

| Mode | Wire Mechanism | Requirements & Behavior |
|---|---|---|
| `none` | No client credentials required | Default for quick evaluation. Agent **MUST** log a prominent security warning on startup. |
| `password` | HTTP Basic (`Authorization: Basic <base64(user:pass)>`) over PQ-TLS | Requires `authentication.password_file`. Default username is `otter` (`authentication.username`). Password comparison **MUST** be constant-time. Failures return `401 Unauthorized` with `WWW-Authenticate: Basic realm="micro-otter"`. |
| `mtls_pq` | Mutual TLS 1.3 with ML-DSA-65 client certificates | Requires `tls.client_ca_file`. Clients without a valid certificate chained to the configured CA are rejected during the TLS handshake. |

## 3. HTTP Methods, Headers & Caching

- **Allowed Methods**: `GET` and `HEAD` only. All other methods (`POST`, `PUT`, `PATCH`, `DELETE`, etc.) **MUST** return `405 Method Not Allowed` with `Allow: GET, HEAD`.
- **Read-Only Guarantee**: HTTP requests **MUST NEVER** trigger live inventory collection, file I/O, or command execution. Responses are served strictly from the in-memory atomic cache snapshot.
- **Content Type**: All JSON responses **MUST** set `Content-Type: application/json; charset=utf-8`.
- **Deterministic Serialization & ETag**:
  - Responses are serialized as deterministic compact JSON (keys and inventory arrays deterministically ordered).
  - Each response **MUST** include a strong `ETag` header computed as `"<lowercase-hex-sha256>"` over the uncompressed compact JSON response body.
  - Clients **MAY** send `If-None-Match: "<etag>"` (or a comma-separated list of ETags, or `*`). If matched, the server **MUST** return `304 Not Modified` with an empty body and the matching `ETag` header.
- **Compression**:
  - When `server.compression` is `true` and the client sends `Accept-Encoding` containing `gzip`, the server **SHOULD** compress the response body with gzip and include `Content-Encoding: gzip` and `Vary: Accept-Encoding`.
  - `ETag` is computed over the canonical uncompressed JSON body so conditional requests remain consistent regardless of compression.
- **Limits**:
  - Connections exceeding `server.max_connections` are rejected or shed gracefully.
  - Requests exceeding `server.max_header_bytes` return `431 Request Header Fields Too Large`.
  - Requests exceeding `server.request_timeout_ms` return `408 Request Timeout`.

## 4. Endpoints

All endpoints are read-only and support both `GET` and `HEAD`.

### 4.1 `GET /`
Lightweight agent identification endpoint. Returns agent metadata and available API endpoints without inventory payload data.

Successful root responses, including conditional `304` responses, advertise
`Micro-Otter-Encryption: pq-tls-1.3` and `Micro-Otter-Auth-Mode` with the configured value `none`,
`password`, or `mtls_pq`. The headers do not change the root JSON body or its `ETag`. The
password mode does not require HTTP Basic on this endpoint; the network allow-list and PQ-TLS
still apply, including client certificate verification in `mtls_pq` mode. Older agents may omit
both headers. Clients must keep the same TLS verification and configured authentication policy
when the headers are absent.

**Response (`200 OK`)**:
```json
{
  "schema": "micro-otter.root",
  "schema_version": 1,
  "agent": {
    "version": "0.1.0",
    "id": "550e8400-e29b-41d4-a716-446655440000"
  },
  "endpoints": [
    "/api/v1/all",
    "/api/v1/identity",
    "/api/v1/hardware",
    "/api/v1/os",
    "/api/v1/network",
    "/api/v1/software",
    "/api/v1/security",
    "/api/v1/custom",
    "/api/v1/status"
  ]
}
```

### 4.2 `GET /api/v1/all`
Returns the full inventory document conforming to [`inventory-v1.schema.json`](inventory-v1.schema.json).

#### Optional Query Parameter: `?include=`
- Accepts a comma-separated list of section names: `identity`, `hardware`, `os`, `network`, `software`, `security`, `custom`, `overrides`, `status`.
- Always includes the envelope fields (`schema`, `schema_version`, `agent`) plus only the requested sections (if present in the snapshot).
- Unknown or empty section names in `?include=` **MUST** return `400 Bad Request` with a JSON error object.

### 4.3 Section Endpoints
Returns the inventory envelope (`schema`, `schema_version`, `agent`) containing only the requested section (and its status/overrides where applicable), conforming to `inventory-v1.schema.json`:

| Endpoint | Section Returned |
|---|---|
| `GET /api/v1/identity` | `identity` |
| `GET /api/v1/hardware` | `hardware` |
| `GET /api/v1/os` | `os` |
| `GET /api/v1/network` | `network` |
| `GET /api/v1/software` | `software` |
| `GET /api/v1/security` | `security` |
| `GET /api/v1/custom` | `custom` |

### 4.4 `GET /api/v1/status`
Returns detailed operational health and per-collector telemetry, including last attempt/success timestamps, collection duration, current state (`ok`, `partial`, `disabled`, `unsupported`, `error`, `stale`, `pending`), and sanitized error summaries (never leaking secrets or raw stack traces).

## 5. Error Responses

Error responses use standard HTTP status codes and a JSON body:

```json
{
  "error": "bad_request",
  "message": "Unknown section in include parameter: foo"
}
```

| Status | Condition |
|---|---|
| `400 Bad Request` | Malformed query string or unknown `?include=` section |
| `401 Unauthorized` | Missing or invalid HTTP Basic credentials (`password` mode) |
| `403 Forbidden` | Peer IP outside `server.allowed_networks` |
| `404 Not Found` | Unknown endpoint path |
| `405 Method Not Allowed` | HTTP method other than `GET` or `HEAD` |
| `408 Request Timeout` | Client exceeded `server.request_timeout_ms` |
| `431 Request Header Fields Too Large` | Headers exceeded `server.max_header_bytes` |
| `503 Service Unavailable` | Connection limit exceeded |

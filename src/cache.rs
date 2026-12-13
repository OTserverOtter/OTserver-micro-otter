//! Atomic in-memory inventory cache and deterministic response renderer.
//!
//! HTTP handlers read immutable [`InventorySnapshot`] instances via [`InventoryCache::snapshot`]
//! and NEVER trigger live collection, file reads, or command execution.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

#[cfg(feature = "server")]
use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};
use tracing::warn;

use crate::collectors::{CollectorOutput, CollectorPayload, sanitize_error_message};
use crate::config::Config;
use crate::inventory::{
    AgentInfo, CollectorState, CollectorStatusDetail, INVENTORY_SCHEMA_NAME,
    INVENTORY_SCHEMA_VERSION, InventoryDocument, InventorySection, RootIdentification,
    StatusResponse, canonicalize_json_value,
};
use crate::overrides::{OverrideEngine, SourceValueCache};

/// Pre-rendered compact JSON response body and its strong SHA-256 ETag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedResponse {
    pub bytes: Vec<u8>,
    pub etag: String,
}

/// Borrowed or owned response payload used on the HTTP hot path to avoid redundant
/// copies on `304 Not Modified`, `HEAD`, and uncompressed `GET` responses.
#[cfg(feature = "server")]
pub(crate) enum RenderedPayload<'a> {
    Borrowed { bytes: &'a [u8], etag: &'a str },
    Owned { bytes: Vec<u8>, etag: String },
}

#[cfg(feature = "server")]
impl<'a> RenderedPayload<'a> {
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            RenderedPayload::Borrowed { bytes, .. } => bytes,
            RenderedPayload::Owned { bytes, .. } => bytes,
        }
    }

    pub(crate) fn etag(&self) -> &str {
        match self {
            RenderedPayload::Borrowed { etag, .. } => etag,
            RenderedPayload::Owned { etag, .. } => etag,
        }
    }

    pub(crate) fn into_bytes(self) -> Bytes {
        match self {
            RenderedPayload::Borrowed { bytes, .. } => Bytes::copy_from_slice(bytes),
            RenderedPayload::Owned { bytes, .. } => Bytes::from(bytes),
        }
    }
}

/// Computes a strong HTTP ETag (`"<lowercase-hex-sha256>"`) over uncompressed JSON bytes.
pub fn compute_etag(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("\"{}\"", hex::encode(digest))
}

/// Valid section/field names accepted by `/api/v1/all?include=...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IncludeField {
    Section(InventorySection),
    Overrides,
    Status,
}

impl IncludeField {
    pub const fn as_str(self) -> &'static str {
        match self {
            IncludeField::Section(s) => s.as_str(),
            IncludeField::Overrides => "overrides",
            IncludeField::Status => "status",
        }
    }
}

impl FromStr for IncludeField {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        match trimmed {
            "overrides" => Ok(IncludeField::Overrides),
            "status" => Ok(IncludeField::Status),
            other => InventorySection::from_str(other).map(IncludeField::Section),
        }
    }
}

/// Parses a comma-separated `?include=` query value into deduplicated [`IncludeField`] items.
/// Rejects empty or unknown field names per `contracts/protocol.md`.
pub fn parse_include_param(raw: &str) -> Result<Vec<IncludeField>, String> {
    if raw.trim().is_empty() {
        return Err("include parameter must not be empty".to_string());
    }
    let mut fields = Vec::new();
    for part in raw.split(',') {
        let field = IncludeField::from_str(part)?;
        if !fields.contains(&field) {
            fields.push(field);
        }
    }
    Ok(fields)
}

/// Immutable, preassembled snapshot served to all concurrent HTTP requests.
#[derive(Debug, Clone)]
pub struct InventorySnapshot {
    pub revision: u64,
    pub document: Value,
    pub all_bytes: Vec<u8>,
    pub all_etag: String,
    pub status_response: StatusResponse,
    pub status_bytes: Vec<u8>,
    pub status_etag: String,
    pub root_bytes: Vec<u8>,
    pub root_etag: String,
    section_responses: BTreeMap<InventorySection, RenderedResponse>,
}

impl InventorySnapshot {
    /// Renders `GET /` (agent identification).
    pub fn render_root(&self) -> RenderedResponse {
        RenderedResponse {
            bytes: self.root_bytes.clone(),
            etag: self.root_etag.clone(),
        }
    }

    /// Borrows preassembled `GET /` bytes and ETag without allocating.
    #[cfg(feature = "server")]
    pub(crate) fn render_root_borrowed(&self) -> RenderedPayload<'_> {
        RenderedPayload::Borrowed {
            bytes: &self.root_bytes,
            etag: &self.root_etag,
        }
    }

    /// Renders `GET /api/v1/all` from preassembled bytes (zero serialization cost).
    pub fn render_all(&self) -> RenderedResponse {
        RenderedResponse {
            bytes: self.all_bytes.clone(),
            etag: self.all_etag.clone(),
        }
    }

    /// Borrows preassembled `GET /api/v1/all` bytes and ETag without allocating.
    #[cfg(feature = "server")]
    pub(crate) fn render_all_borrowed(&self) -> RenderedPayload<'_> {
        RenderedPayload::Borrowed {
            bytes: &self.all_bytes,
            etag: &self.all_etag,
        }
    }

    /// Renders `GET /api/v1/all?include=...` containing envelope fields plus requested fields.
    pub fn render_included(&self, fields: &[IncludeField]) -> RenderedResponse {
        let mut projected = envelope(&self.document);

        for &field in fields {
            let key = field.as_str();
            if let Some(value) = self.document.get(key) {
                projected.insert(key, value);
            }
        }

        render_value(&projected)
    }

    /// Renders `GET /api/v1/all?include=...` as an owned [`RenderedPayload`].
    #[cfg(feature = "server")]
    pub(crate) fn render_included_payload(
        &self,
        fields: &[IncludeField],
    ) -> RenderedPayload<'static> {
        let rendered = self.render_included(fields);
        RenderedPayload::Owned {
            bytes: rendered.bytes,
            etag: rendered.etag,
        }
    }

    /// Renders an individual section endpoint (`GET /api/v1/{section}`) from preassembled bytes.
    ///
    /// Includes the inventory envelope (`schema`, `schema_version`, `agent`), the requested
    /// section (if present), the section's entry in `status`, and any `overrides` targeting
    /// that section.
    pub fn render_section(&self, section: InventorySection) -> RenderedResponse {
        self.section_responses
            .get(&section)
            .cloned()
            .unwrap_or_else(|| render_section_value(&self.document, section))
    }

    /// Borrows preassembled `GET /api/v1/{section}` bytes and ETag without allocating.
    #[cfg(feature = "server")]
    pub(crate) fn render_section_borrowed(&self, section: InventorySection) -> RenderedPayload<'_> {
        if let Some(resp) = self.section_responses.get(&section) {
            RenderedPayload::Borrowed {
                bytes: &resp.bytes,
                etag: &resp.etag,
            }
        } else {
            let rendered = render_section_value(&self.document, section);
            RenderedPayload::Owned {
                bytes: rendered.bytes,
                etag: rendered.etag,
            }
        }
    }

    /// Renders `GET /api/v1/status` from preassembled bytes.
    pub fn render_status(&self) -> RenderedResponse {
        RenderedResponse {
            bytes: self.status_bytes.clone(),
            etag: self.status_etag.clone(),
        }
    }

    /// Borrows preassembled `GET /api/v1/status` bytes and ETag without allocating.
    #[cfg(feature = "server")]
    pub(crate) fn render_status_borrowed(&self) -> RenderedPayload<'_> {
        RenderedPayload::Borrowed {
            bytes: &self.status_bytes,
            etag: &self.status_etag,
        }
    }
}

fn build_section_responses(document: &Value) -> BTreeMap<InventorySection, RenderedResponse> {
    let mut map = BTreeMap::new();
    for section in InventorySection::ALL {
        map.insert(section, render_section_value(document, section));
    }
    map
}

fn render_section_value(document: &Value, section: InventorySection) -> RenderedResponse {
    #[derive(Serialize)]
    #[serde(untagged)]
    enum Field<'a> {
        Value(&'a Value),
        Object(BTreeMap<&'a str, &'a Value>),
    }

    let mut projected: BTreeMap<_, _> = envelope(document)
        .into_iter()
        .map(|(key, value)| (key, Field::Value(value)))
        .collect();
    let key = section.as_str();
    if let Some(src_obj) = document.as_object() {
        if let Some(value) = src_obj.get(key) {
            projected.insert(key, Field::Value(value));
        }

        // Include matching section status
        if let Some(status_obj) = src_obj.get("status").and_then(Value::as_object)
            && let Some(sec_status) = status_obj.get(key)
        {
            projected.insert("status", Field::Object(BTreeMap::from([(key, sec_status)])));
        }

        // Include matching overrides provenance for this section
        if let Some(overrides_obj) = src_obj.get("overrides").and_then(Value::as_object) {
            let prefix = format!("{key}.");
            let filtered_overrides: BTreeMap<_, _> = overrides_obj
                .iter()
                .filter(|(path, _)| path.as_str() == key || path.starts_with(&prefix))
                .map(|(path, rec)| (path.as_str(), rec))
                .collect();
            if !filtered_overrides.is_empty() {
                projected.insert("overrides", Field::Object(filtered_overrides));
            }
        }
    }

    render_value(&projected)
}

fn envelope(document: &Value) -> BTreeMap<&str, &Value> {
    ["agent", "schema", "schema_version"]
        .into_iter()
        .filter_map(|key| document.get(key).map(|value| (key, value)))
        .collect()
}

fn render_value(value: &impl Serialize) -> RenderedResponse {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let etag = compute_etag(&bytes);
    RenderedResponse { bytes, etag }
}

/// Internal mutable state guarded by a writer mutex.
struct CacheState {
    document: InventoryDocument,
    started_at: DateTime<Utc>,
    revision: u64,
    last_all_etag: String,
    collectors: BTreeMap<InventorySection, CollectorStatusDetail>,
    source_cache: SourceValueCache,
}

impl CacheState {
    fn new(agent: AgentInfo, config: &Config, started_at: DateTime<Utc>) -> Self {
        let mut collectors = BTreeMap::new();
        for section in InventorySection::COLLECTORS {
            let enabled = config
                .collection
                .schedule_for(section)
                .map(|s| s.enabled)
                .unwrap_or(false);
            collectors.insert(
                section,
                if enabled {
                    CollectorStatusDetail::pending()
                } else {
                    CollectorStatusDetail::disabled()
                },
            );
        }
        collectors.insert(
            InventorySection::Custom,
            if config.custom.is_empty() {
                CollectorStatusDetail::disabled()
            } else {
                CollectorStatusDetail::pending()
            },
        );

        let mut document = InventoryDocument::new(agent);
        document.status.extend(
            collectors
                .iter()
                .map(|(&section, detail)| (section, detail.state)),
        );
        Self {
            document,
            started_at,
            revision: 0,
            last_all_etag: String::new(),
            collectors,
            source_cache: SourceValueCache::default(),
        }
    }

    fn has_valid_data(&self, section: InventorySection) -> bool {
        match section {
            InventorySection::Identity => self.document.identity.is_some(),
            InventorySection::Hardware => self.document.hardware.is_some(),
            InventorySection::Os => self.document.os.is_some(),
            InventorySection::Network => self.document.network.is_some(),
            InventorySection::Software => self.document.software.is_some(),
            InventorySection::Security => self.document.security.is_some(),
            InventorySection::Custom => !self.source_cache.custom.is_empty(),
        }
    }

    fn apply_payload(&mut self, payload: CollectorPayload) {
        match payload {
            CollectorPayload::Identity(v) => self.document.identity = Some(v),
            CollectorPayload::Hardware(v) => self.document.hardware = Some(v),
            CollectorPayload::Os(v) => self.document.os = Some(v),
            CollectorPayload::Network(v) => self.document.network = Some(v),
            CollectorPayload::Software(v) => self.document.software = Some(v),
            CollectorPayload::Security(v) => self.document.security = Some(v),
        }
    }

    fn normalize_document(&mut self) {
        for (&section, detail) in &self.collectors {
            self.document.status.insert(section, detail.state);
        }
        self.document.normalize();
    }
}

/// Thread-safe, atomic inventory cache with preassembled JSON + SHA-256 ETag snapshots.
pub struct InventoryCache {
    config: Arc<Config>,
    override_engine: Arc<OverrideEngine>,
    state: Mutex<CacheState>,
    snapshot: RwLock<Arc<InventorySnapshot>>,
}

impl InventoryCache {
    /// Creates a new [`InventoryCache`] initialized with all enabled collectors in `pending` state
    /// and disabled collectors in `disabled` state.
    pub fn new(
        agent: AgentInfo,
        config: Arc<Config>,
        override_engine: Arc<OverrideEngine>,
    ) -> Self {
        let started_at = Utc::now();
        let state = CacheState::new(agent.clone(), &config, started_at);
        let mut initial_val = serde_json::to_value(&state.document).unwrap_or(Value::Null);
        canonicalize_json_value(&mut initial_val);
        let all_rendered = render_value(&initial_val);

        let status_response = StatusResponse {
            schema: INVENTORY_SCHEMA_NAME.to_string(),
            schema_version: INVENTORY_SCHEMA_VERSION,
            agent: agent.clone(),
            revision: 0,
            etag: all_rendered.etag.clone(),
            started_at,
            collectors: state.collectors.clone(),
            override_errors: BTreeMap::new(),
        };
        let status_rendered =
            render_value(&serde_json::to_value(&status_response).unwrap_or(Value::Null));
        let root_rendered = render_value(
            &serde_json::to_value(RootIdentification::new(&agent)).unwrap_or(Value::Null),
        );

        let section_responses = build_section_responses(&initial_val);

        let snapshot = Arc::new(InventorySnapshot {
            revision: 0,
            document: initial_val,
            all_bytes: all_rendered.bytes,
            all_etag: all_rendered.etag,
            status_response,
            status_bytes: status_rendered.bytes,
            status_etag: status_rendered.etag,
            root_bytes: root_rendered.bytes,
            root_etag: root_rendered.etag,
            section_responses,
        });

        Self {
            config,
            override_engine,
            state: Mutex::new(state),
            snapshot: RwLock::new(snapshot),
        }
    }

    /// Returns the current immutable [`InventorySnapshot`] atomically (never triggers collection).
    pub async fn snapshot(&self) -> Arc<InventorySnapshot> {
        Arc::clone(&*self.snapshot.read().await)
    }

    /// Records a successful or partially successful collector run and atomically publishes
    /// a newly assembled [`InventorySnapshot`].
    pub async fn record_collector_success(
        &self,
        section: InventorySection,
        output: CollectorOutput,
        attempt_time: DateTime<Utc>,
        duration_ms: u64,
    ) {
        let current = matches!(
            output.status.state,
            CollectorState::Ok | CollectorState::Partial
        );
        if current
            && output
                .payload
                .as_ref()
                .is_none_or(|payload| payload.section() != section)
        {
            self.record_collector_failure(
                section,
                "collector did not return a matching section payload",
                attempt_time,
                duration_ms,
            )
            .await;
            return;
        }
        let mut state = self.state.lock().await;

        if current && let Some(payload) = output.payload {
            state.apply_payload(payload);
        }

        let has_prior = state.has_valid_data(section);
        let entry = state
            .collectors
            .entry(section)
            .or_insert_with(CollectorStatusDetail::pending);
        entry.state = if has_prior && output.status.state == CollectorState::Error {
            CollectorState::Stale
        } else {
            output.status.state
        };
        entry.last_attempt = Some(attempt_time);
        entry.duration_ms = Some(duration_ms);
        entry.error = output.status.message;
        if current {
            entry.last_success = Some(attempt_time);
        }

        self.rebuild_and_publish(&mut state, attempt_time).await;
    }

    /// Records a collector failure without overwriting any prior valid cached data.
    ///
    /// If prior valid data exists for `section`, it is preserved and the collector state
    /// transitions to `stale`; otherwise it transitions to `error`.
    pub async fn record_collector_failure(
        &self,
        section: InventorySection,
        error: &str,
        attempt_time: DateTime<Utc>,
        duration_ms: u64,
    ) {
        let mut state = self.state.lock().await;
        let has_prior = state.has_valid_data(section);
        let sanitized = sanitize_error_message(error);

        let entry = state
            .collectors
            .entry(section)
            .or_insert_with(CollectorStatusDetail::pending);
        entry.state = if has_prior {
            CollectorState::Stale
        } else {
            CollectorState::Error
        };
        entry.last_attempt = Some(attempt_time);
        entry.duration_ms = Some(duration_ms);
        entry.error = Some(sanitized);

        self.rebuild_and_publish(&mut state, attempt_time).await;
    }

    /// Re-evaluates configured overrides and custom sources against the currently cached
    /// collector data and atomically publishes a fresh snapshot.
    pub async fn refresh_overrides(&self) {
        let mut state = self.state.lock().await;
        self.rebuild_and_publish(&mut state, Utc::now()).await;
    }

    async fn rebuild_and_publish(&self, state: &mut CacheState, now: DateTime<Utc>) {
        state.normalize_document();
        let assembled = match self
            .override_engine
            .assemble_normalized(&state.document, &self.config, &mut state.source_cache, now)
            .await
        {
            Ok(a) => a,
            Err(err) => {
                warn!(error = %err, "assembly pipeline failed; retaining previous snapshot");
                return;
            }
        };

        // Update custom collector status detail
        let custom_entry = state
            .collectors
            .entry(InventorySection::Custom)
            .or_insert_with(CollectorStatusDetail::disabled);
        custom_entry.state = assembled.custom_state;
        if !self.config.custom.is_empty() {
            custom_entry.last_attempt = Some(now);
            if matches!(
                assembled.custom_state,
                CollectorState::Ok | CollectorState::Partial
            ) {
                custom_entry.last_success = Some(now);
            }
        }

        let all_rendered = render_value(&assembled.document_value);
        if all_rendered.etag != state.last_all_etag {
            state.revision += 1;
            state.last_all_etag = all_rendered.etag.clone();
        }

        let status_response = StatusResponse {
            schema: INVENTORY_SCHEMA_NAME.to_string(),
            schema_version: INVENTORY_SCHEMA_VERSION,
            agent: state.document.agent.clone(),
            revision: state.revision,
            etag: all_rendered.etag.clone(),
            started_at: state.started_at,
            collectors: state.collectors.clone(),
            override_errors: assembled.override_errors,
        };
        let status_rendered =
            render_value(&serde_json::to_value(&status_response).unwrap_or(Value::Null));
        let root_rendered = render_value(
            &serde_json::to_value(RootIdentification::new(&state.document.agent))
                .unwrap_or(Value::Null),
        );

        let section_responses = build_section_responses(&assembled.document_value);

        let new_snapshot = Arc::new(InventorySnapshot {
            revision: state.revision,
            document: assembled.document_value,
            all_bytes: all_rendered.bytes,
            all_etag: all_rendered.etag,
            status_response,
            status_bytes: status_rendered.bytes,
            status_etag: status_rendered.etag,
            root_bytes: root_rendered.bytes,
            root_etag: root_rendered.etag,
            section_responses,
        });

        let mut guard = self.snapshot.write().await;
        *guard = new_snapshot;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CommandsConfig;
    use crate::inventory::{IdentityInfo, SoftwareRecord};
    use crate::sources::SourceEvaluator;
    use uuid::Uuid;

    fn make_cache() -> InventoryCache {
        let cfg = Arc::new(Config::default());
        let engine =
            Arc::new(OverrideEngine::new(SourceEvaluator::new(CommandsConfig::default())).unwrap());
        InventoryCache::new(
            AgentInfo {
                version: "0.1.0".to_string(),
                id: Uuid::nil(),
            },
            cfg,
            engine,
        )
    }

    #[tokio::test]
    async fn etag_is_deterministic_regardless_of_input_array_order() {
        let cache_a = make_cache();
        let cache_b = make_cache();
        let now = Utc::now();

        let sw_a = vec![
            SoftwareRecord {
                name: "zlib".to_string(),
                version: Some("1.3".to_string()),
                ..SoftwareRecord::default()
            },
            SoftwareRecord {
                name: "bash".to_string(),
                version: Some("5.2".to_string()),
                ..SoftwareRecord::default()
            },
        ];
        let sw_b = vec![
            SoftwareRecord {
                name: "bash".to_string(),
                version: Some("5.2".to_string()),
                ..SoftwareRecord::default()
            },
            SoftwareRecord {
                name: "zlib".to_string(),
                version: Some("1.3".to_string()),
                ..SoftwareRecord::default()
            },
        ];

        cache_a
            .record_collector_success(
                InventorySection::Software,
                CollectorOutput::ok(CollectorPayload::Software(sw_a)),
                now,
                10,
            )
            .await;
        cache_b
            .record_collector_success(
                InventorySection::Software,
                CollectorOutput::ok(CollectorPayload::Software(sw_b)),
                now,
                25,
            )
            .await;

        let snap_a = cache_a.snapshot().await;
        let snap_b = cache_b.snapshot().await;
        assert_eq!(snap_a.all_bytes, snap_b.all_bytes);
        assert_eq!(snap_a.all_etag, snap_b.all_etag);
        assert!(snap_a.all_etag.starts_with('"') && snap_a.all_etag.ends_with('"'));
    }

    #[tokio::test]
    async fn failed_software_collector_preserves_prior_valid_data_and_marks_stale() {
        let cache = make_cache();
        let now = Utc::now();

        let sw = vec![SoftwareRecord {
            name: "openssl".to_string(),
            version: Some("3.5.0".to_string()),
            ..SoftwareRecord::default()
        }];
        cache
            .record_collector_success(
                InventorySection::Software,
                CollectorOutput::ok(CollectorPayload::Software(sw)),
                now,
                15,
            )
            .await;

        let snap1 = cache.snapshot().await;
        assert_eq!(snap1.document["software"].as_array().unwrap().len(), 1);
        assert_eq!(
            snap1.status_response.collectors[&InventorySection::Software].state,
            CollectorState::Ok
        );

        // Now software collector fails
        cache
            .record_collector_failure(InventorySection::Software, "dpkg database locked", now, 5)
            .await;

        let snap2 = cache.snapshot().await;
        // Prior valid software array MUST still be present!
        assert_eq!(snap2.document["software"].as_array().unwrap().len(), 1);
        // Status MUST NOT be ok; must be stale with sanitized error
        let sw_status = &snap2.status_response.collectors[&InventorySection::Software];
        assert_eq!(sw_status.state, CollectorState::Stale);
        assert_eq!(sw_status.error.as_deref(), Some("dpkg database locked"));
    }

    #[tokio::test]
    async fn renders_include_projection_and_section_endpoints() {
        let cache = make_cache();
        let now = Utc::now();
        cache
            .record_collector_success(
                InventorySection::Identity,
                CollectorOutput::ok(CollectorPayload::Identity(IdentityInfo {
                    hostname: Some("otter-node-1".to_string()),
                    ..IdentityInfo::default()
                })),
                now,
                4,
            )
            .await;

        let snap = cache.snapshot().await;
        let fields = parse_include_param("identity,status").unwrap();
        let included = snap.render_included(&fields);
        let parsed: Value = serde_json::from_slice(&included.bytes).unwrap();
        assert_eq!(parsed["identity"]["hostname"], "otter-node-1");
        assert!(parsed.get("status").is_some());
        assert!(parsed.get("hardware").is_none());

        let section_resp = snap.render_section(InventorySection::Identity);
        let sec_val: Value = serde_json::from_slice(&section_resp.bytes).unwrap();
        assert_eq!(sec_val["identity"]["hostname"], "otter-node-1");
        assert_eq!(sec_val["status"]["identity"], "ok");
        assert!(parse_include_param("unknown_section").is_err());
    }

    #[test]
    fn section_bytes_keep_canonical_order_and_only_matching_provenance() {
        let mut document = serde_json::json!({
            "schema": INVENTORY_SCHEMA_NAME,
            "identity": {"manufacturer": "OT", "hostname": "otter"},
            "overrides": {
                "software": {"source": "static"},
                "identity.manufacturer": {"source": "file"},
                "identity": {"source": "static"},
            },
            "status": {"software": "ok", "identity": "ok"},
        });
        canonicalize_json_value(&mut document);
        let response = render_section_value(&document, InventorySection::Identity);
        let expected = concat!(
            r#"{"identity":{"hostname":"otter","manufacturer":"OT"},"overrides":"#,
            r#"{"identity":{"source":"static"},"identity.manufacturer":{"source":"file"}},"#,
            r#""schema":"micro-otter.inventory","status":{"identity":"ok"}}"#,
        );
        assert_eq!(response.bytes, expected.as_bytes());
        assert_eq!(response.etag, compute_etag(expected.as_bytes()));
    }
}

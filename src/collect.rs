//! In-process host inventory collection API (no HTTP server, TLS stack, or config files required).
//!
//! Designed for library consumers such as **OTserver Otter** that want to collect the exact
//! canonical Micro-Otter `inventory-v1` document for the local host in-process with
//! `default-features = false, features = ["collect"]`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use thiserror::Error;
use uuid::Uuid;

use crate::cache::InventoryCache;
use crate::collectors::build_collectors;
use crate::config::{Config, ConfigError, SourceConfig};
use crate::inventory::{AgentInfo, InventoryDocument, InventorySection};
use crate::overrides::{OverrideEngine, OverrideError};
use crate::sources::SourceEvaluator;

/// Default per-collector execution timeout for in-process collection (30 seconds).
pub const DEFAULT_COLLECTOR_TIMEOUT: Duration = Duration::from_secs(30);

/// Errors returned by in-process inventory collection.
#[derive(Debug, Error)]
pub enum CollectError {
    #[error("invalid collection options: {0}")]
    InvalidOptions(String),

    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),

    #[error("override engine error: {0}")]
    Override(#[from] OverrideError),

    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Options controlling in-process host inventory collection via [`collect_inventory`].
#[derive(Debug, Clone)]
pub struct CollectOptions {
    /// Agent installation UUID recorded in `document.agent.id`.
    ///
    /// Defaults to a freshly generated UUIDv4; callers with a persistent scanner/host UUID
    /// should set this explicitly via [`CollectOptions::with_agent_id`].
    pub agent_id: Uuid,
    /// Optional override for `document.agent.version`.
    ///
    /// Defaults to `None`, which records this crate's `CARGO_PKG_VERSION`.
    pub agent_version: Option<String>,
    /// Inventory sections to collect.
    ///
    /// Defaults to `[Identity, Hardware, Os, Network, Software]` (matching Micro-Otter's
    /// default configuration where `security` is opt-in). Sections not listed here are not
    /// executed and appear as `disabled` in `document.status`.
    pub sections: Vec<InventorySection>,
    /// Hard upper bound on execution time for each individual collector.
    pub collector_timeout: Duration,
    /// Optional static custom key-value attributes emitted under `document.custom`.
    ///
    /// Whenever non-empty, these fields are canonicalized and included in `document.custom`
    /// even if `InventorySection::Custom` is not listed in `sections`.
    pub custom: BTreeMap<String, serde_json::Value>,
}

impl Default for CollectOptions {
    fn default() -> Self {
        Self {
            agent_id: Uuid::new_v4(),
            agent_version: None,
            sections: vec![
                InventorySection::Identity,
                InventorySection::Hardware,
                InventorySection::Os,
                InventorySection::Network,
                InventorySection::Software,
            ],
            collector_timeout: DEFAULT_COLLECTOR_TIMEOUT,
            custom: BTreeMap::new(),
        }
    }
}

impl CollectOptions {
    /// Creates options enabling all six built-in collectors (including `security`).
    pub fn all_sections() -> Self {
        Self {
            sections: InventorySection::COLLECTORS.to_vec(),
            ..Self::default()
        }
    }

    /// Creates options collecting only the specified `sections`.
    pub fn with_sections(sections: impl IntoIterator<Item = InventorySection>) -> Self {
        Self {
            sections: sections.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Sets the `agent.id` UUID recorded in the resulting inventory document.
    pub fn with_agent_id(mut self, agent_id: Uuid) -> Self {
        self.agent_id = agent_id;
        self
    }

    /// Overrides the `agent.version` string recorded in the resulting inventory document.
    pub fn with_agent_version(mut self, version: impl Into<String>) -> Self {
        self.agent_version = Some(version.into());
        self
    }

    /// Sets the per-collector timeout.
    pub fn with_collector_timeout(mut self, timeout: Duration) -> Self {
        self.collector_timeout = timeout;
        self
    }

    /// Adds a static custom attribute emitted under `document.custom`.
    pub fn with_custom_field(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
        self.custom.insert(key.into(), value);
        self
    }
}

/// Runs a bounded, in-process host inventory collection pass honoring [`CollectOptions`] and
/// returning a canonical, deterministic [`InventoryDocument`] conforming to
/// `contracts/inventory-v1.schema.json`.
///
/// Requires no server listener, no TLS material, and no on-disk configuration files.
pub async fn collect_inventory(
    options: &CollectOptions,
) -> Result<InventoryDocument, CollectError> {
    if options.collector_timeout.is_zero() {
        return Err(CollectError::InvalidOptions(
            "collector_timeout must be greater than zero".to_string(),
        ));
    }

    let agent_version = match &options.agent_version {
        Some(v) => {
            if v.trim().is_empty() {
                return Err(CollectError::InvalidOptions(
                    "agent_version must not be empty".to_string(),
                ));
            }
            v.clone()
        }
        None => env!("CARGO_PKG_VERSION").to_string(),
    };

    let has = |section: InventorySection| options.sections.contains(&section);

    let mut config = Config::default();
    config.collection.identity.enabled = has(InventorySection::Identity);
    config.collection.hardware.enabled = has(InventorySection::Hardware);
    config.collection.os.enabled = has(InventorySection::Os);
    config.collection.network.enabled = has(InventorySection::Network);
    config.collection.software.enabled = has(InventorySection::Software);
    config.collection.security.enabled = has(InventorySection::Security);

    for (key, value) in &options.custom {
        config.custom.insert(
            key.clone(),
            SourceConfig::Static {
                value: value.clone(),
            },
        );
    }

    let agent_info = AgentInfo {
        version: agent_version,
        id: options.agent_id,
    };

    collect_inventory_internal(Arc::new(config), agent_info, options.collector_timeout)
        .await
        .map(|(document, _)| document)
}

/// Runs a single bounded in-process inventory collection pass using an explicit [`Config`] and
/// agent UUID, returning the canonical, override-applied [`InventoryDocument`].
pub async fn collect_inventory_with_config(
    config: Arc<Config>,
    agent_id: Uuid,
) -> Result<InventoryDocument, CollectError> {
    collect_inventory_with_status(config, agent_id)
        .await
        .map(|(document, _)| document)
}

/// Returns the one-shot inventory and collector details from the same snapshot.
pub async fn collect_inventory_with_status(
    config: Arc<Config>,
    agent_id: Uuid,
) -> Result<(InventoryDocument, crate::StatusResponse), CollectError> {
    let agent_info = AgentInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        id: agent_id,
    };
    collect_inventory_internal(config, agent_info, DEFAULT_COLLECTOR_TIMEOUT).await
}

async fn collect_inventory_internal(
    config: Arc<Config>,
    agent_info: AgentInfo,
    collector_timeout: Duration,
) -> Result<(InventoryDocument, crate::StatusResponse), CollectError> {
    config.validate()?;

    let evaluator = SourceEvaluator::new(config.commands.clone());
    let override_engine = Arc::new(OverrideEngine::new(evaluator)?);
    let cache = Arc::new(InventoryCache::new(
        agent_info,
        Arc::clone(&config),
        override_engine,
    ));

    let collectors = build_collectors(&config);
    for collector in collectors {
        let section = collector.section();
        let attempt_time = Utc::now();
        let start = Instant::now();
        let res = tokio::time::timeout(collector_timeout, collector.collect()).await;
        let duration_ms = start.elapsed().as_millis() as u64;
        match res {
            Ok(Ok(output)) => {
                cache
                    .record_collector_success(section, output, attempt_time, duration_ms)
                    .await;
            }
            Ok(Err(err)) => {
                cache
                    .record_collector_failure(section, &err.sanitized(), attempt_time, duration_ms)
                    .await;
            }
            Err(_) => {
                cache
                    .record_collector_failure(
                        section,
                        "collector timed out",
                        attempt_time,
                        duration_ms,
                    )
                    .await;
            }
        }
    }

    cache.refresh_overrides().await;
    let snapshot = cache.snapshot().await;
    let doc: InventoryDocument = serde_json::from_value(snapshot.document.clone())?;
    Ok((doc, snapshot.status_response.clone()))
}

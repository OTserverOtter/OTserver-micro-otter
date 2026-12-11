//! Custom attributes collector (`custom`) and collector set factory.
//!
//! Evaluates administrator-defined `custom` entries (`static`, `file`, `command`) using
//! the shared [`SourceEvaluator`] while preserving deterministic key ordering and
//! sanitized per-key diagnostics.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;

use crate::collectors::hardware::HardwareCollector;
use crate::collectors::identity::IdentityCollector;
use crate::collectors::network::NetworkCollector;
use crate::collectors::os::OsCollector;
use crate::collectors::security::SecurityCollector;
use crate::collectors::software::SoftwareCollector;
use crate::collectors::{Collector, sanitize_error_message};
use crate::config::{Config, SourceConfig};
use crate::inventory::CollectorState;
use crate::sources::SourceEvaluator;

/// Result of evaluating all configured `custom` fields.
#[derive(Debug, Clone, PartialEq)]
pub struct CustomCollectionResult {
    pub values: BTreeMap<String, Value>,
    pub state: CollectorState,
    pub errors: BTreeMap<String, String>,
}

/// Evaluates configured `custom` inventory attributes via [`SourceEvaluator`].
#[derive(Debug, Clone)]
pub struct CustomCollector {
    sources: BTreeMap<String, SourceConfig>,
    evaluator: SourceEvaluator,
}

impl CustomCollector {
    /// Builds a [`CustomCollector`] from the agent configuration.
    pub fn from_config(config: &Config) -> Self {
        Self {
            sources: config.custom.clone(),
            evaluator: SourceEvaluator::new(config.commands.clone()),
        }
    }

    /// Evaluates all configured custom sources and returns canonical values plus status.
    pub async fn collect_custom(&self) -> CustomCollectionResult {
        if self.sources.is_empty() {
            return CustomCollectionResult {
                values: BTreeMap::new(),
                state: CollectorState::Ok,
                errors: BTreeMap::new(),
            };
        }

        let mut values = BTreeMap::new();
        let mut errors = BTreeMap::new();

        for (key, source) in &self.sources {
            match self.evaluator.evaluate(source).await {
                Ok(val) => {
                    values.insert(key.clone(), val);
                }
                Err(err) => {
                    errors.insert(key.clone(), sanitize_error_message(&err.to_string()));
                }
            }
        }

        let state = if errors.is_empty() {
            CollectorState::Ok
        } else if !values.is_empty() {
            CollectorState::Partial
        } else {
            CollectorState::Error
        };

        CustomCollectionResult {
            values,
            state,
            errors,
        }
    }
}

/// Instantiates all enabled system collectors configured in [`Config::collection`].
///
/// Collectors are returned in canonical section order (`identity`, `hardware`, `os`,
/// `network`, `software`, `security`), omitting any collector with `enabled: false`.
pub fn build_collectors(config: &Config) -> Vec<Arc<dyn Collector>> {
    let mut list: Vec<Arc<dyn Collector>> = Vec::new();
    if config.collection.identity.enabled {
        list.push(Arc::new(IdentityCollector::new()));
    }
    if config.collection.hardware.enabled {
        list.push(Arc::new(HardwareCollector::new()));
    }
    if config.collection.os.enabled {
        list.push(Arc::new(OsCollector::new()));
    }
    if config.collection.network.enabled {
        list.push(Arc::new(NetworkCollector::new()));
    }
    if config.collection.software.enabled {
        list.push(Arc::new(SoftwareCollector::new()));
    }
    if config.collection.security.enabled {
        list.push(Arc::new(SecurityCollector::new()));
    }
    list
}

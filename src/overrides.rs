//! 7-step inventory assembly pipeline: overrides, custom fields, field exclusion,
//! schema validation, provenance recording, and `max_stale_seconds` fallback retention.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use jsonschema::Validator;
use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::collectors::sanitize_error_message;
use crate::config::{Config, SourceConfig, is_protected_override_path};
use crate::inventory::{
    CollectorState, InventoryDocument, InventorySection, OverrideRecord, OverrideSourceKind,
    canonicalize_json_value,
};
use crate::sources::{SourceError, SourceEvaluator};

/// Errors returned by the override/assembly engine.
#[derive(Debug, Error)]
pub enum OverrideError {
    #[error("failed to compile inventory JSON Schema: {0}")]
    SchemaCompilation(String),

    #[error("failed to serialize inventory document: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("final inventory document failed JSON Schema validation: {0}")]
    FinalSchemaValidation(String),
}

/// Cached last-known-good value for a file or command source.
#[derive(Debug, Clone)]
pub struct CachedSourceValue {
    pub value: Value,
    pub source_kind: OverrideSourceKind,
    pub updated_at: DateTime<Utc>,
}

/// Persistent cache of last-known-good evaluated override and custom source values
/// used to honor `max_stale_seconds` when a source temporarily fails.
#[derive(Debug, Default, Clone)]
pub struct SourceValueCache {
    pub overrides: BTreeMap<String, CachedSourceValue>,
    pub custom: BTreeMap<String, CachedSourceValue>,
}

/// Result of running the 7-step assembly pipeline.
#[derive(Debug, Clone)]
pub struct AssembledInventory {
    /// Final schema-validated, canonicalized JSON document.
    pub document_value: Value,
    /// Map of override/custom path -> sanitized error message (reported via `/api/v1/status`).
    pub override_errors: BTreeMap<String, String>,
    /// Derived status for the `custom` section.
    pub custom_state: CollectorState,
}

/// Evaluates overrides and custom fields and executes the 7-step assembly pipeline.
pub struct OverrideEngine {
    validator: Validator,
    evaluator: SourceEvaluator,
}

impl OverrideEngine {
    /// Creates an [`OverrideEngine`] using the built-in v1 inventory JSON Schema.
    pub fn new(evaluator: SourceEvaluator) -> Result<Self, OverrideError> {
        Self::with_schema(&built_in_inventory_schema(), evaluator)
    }

    /// Creates an [`OverrideEngine`] using a caller-supplied JSON Schema document.
    pub fn with_schema(schema: &Value, evaluator: SourceEvaluator) -> Result<Self, OverrideError> {
        let validator = jsonschema::validator_for(schema)
            .map_err(|e| OverrideError::SchemaCompilation(e.to_string()))?;
        Ok(Self {
            validator,
            evaluator,
        })
    }

    /// Executes the 7-step assembly pipeline:
    /// 1. Start from collected inventory sections.
    /// 2. Evaluate configured `overrides` and `custom` sources (with `max_stale_seconds` retention).
    /// 3. Apply valid overrides (rejecting protected paths and validating against the JSON Schema).
    /// 4. Attach `custom` info.
    /// 5. Apply `exclude_fields` dot-paths (protecting mandatory header fields and scrubbing provenance).
    /// 6. Attach override provenance (`overrides` map, optional `original_value`) and validate final JSON against schema.
    /// 7. Return the canonicalized, schema-valid assembled inventory.
    pub async fn assemble(
        &self,
        base_document: &InventoryDocument,
        config: &Config,
        cache: &mut SourceValueCache,
        now: DateTime<Utc>,
    ) -> Result<AssembledInventory, OverrideError> {
        let mut normalized = base_document.clone();
        normalized.normalize();
        self.assemble_normalized(&normalized, config, cache, now)
            .await
    }

    pub(crate) async fn assemble_normalized(
        &self,
        base_document: &InventoryDocument,
        config: &Config,
        cache: &mut SourceValueCache,
        now: DateTime<Utc>,
    ) -> Result<AssembledInventory, OverrideError> {
        // Step 1: Take normalized collected sections as a JSON Value
        let mut doc = serde_json::to_value(base_document)?;
        let mut override_errors: BTreeMap<String, String> = BTreeMap::new();
        let mut applied_overrides: BTreeMap<String, OverrideRecord> = BTreeMap::new();

        // Step 2 & 3: Evaluate override sources and apply valid overrides with schema validation
        for (path, source_cfg) in &config.overrides {
            if is_protected_override_path(path) {
                override_errors.insert(
                    path.clone(),
                    "rejected: targets a protected inventory path".to_string(),
                );
                continue;
            }

            let resolved = self
                .evaluate_with_stale_fallback(path, source_cfg, &mut cache.overrides, now)
                .await;

            let (value, source_kind, stale_warning) = match resolved {
                SourceResolution::Value {
                    value,
                    source_kind,
                    stale_warning,
                } => (value, source_kind, stale_warning),
                SourceResolution::Skipped => continue,
                SourceResolution::Failed(err_msg) => {
                    override_errors.insert(path.clone(), err_msg);
                    continue;
                }
            };

            if let Some(warn) = stale_warning {
                override_errors.insert(path.clone(), warn);
            }

            let original_value = get_dot_path(&doc, path).cloned();

            // Validate candidate document against the inventory JSON Schema before committing
            let mut candidate = doc.clone();
            if let Err(err_msg) = set_dot_path(&mut candidate, path, value.clone()) {
                override_errors.insert(path.clone(), err_msg);
                continue;
            }

            if let Err(validation_err) = self.validator.validate(&candidate) {
                override_errors.insert(
                    path.clone(),
                    sanitize_error_message(&format!(
                        "schema validation rejected override: {validation_err}"
                    )),
                );
                continue;
            }

            // Commit validated override
            doc = candidate;
            applied_overrides.insert(
                path.clone(),
                OverrideRecord {
                    source: source_kind,
                    original_value: if config.include_original_values {
                        original_value
                    } else {
                        None
                    },
                },
            );
        }

        // Step 4: Evaluate and attach `custom` info
        let custom_state = if config.custom.is_empty() {
            CollectorState::Disabled
        } else {
            let mut custom_obj = Map::new();
            let mut total_applicable = 0usize;
            let mut succeeded = 0usize;
            let mut stale_count = 0usize;

            for (key, source_cfg) in &config.custom {
                let err_key = format!("custom.{key}");
                match self
                    .evaluate_with_stale_fallback(key, source_cfg, &mut cache.custom, now)
                    .await
                {
                    SourceResolution::Value {
                        value,
                        stale_warning,
                        ..
                    } => {
                        total_applicable += 1;
                        succeeded += 1;
                        if let Some(warn) = stale_warning {
                            stale_count += 1;
                            override_errors.insert(err_key, warn);
                        }
                        custom_obj.insert(key.clone(), value);
                    }
                    SourceResolution::Skipped => {}
                    SourceResolution::Failed(err_msg) => {
                        total_applicable += 1;
                        override_errors.insert(err_key, err_msg);
                    }
                }
            }

            if !custom_obj.is_empty()
                && let Some(root_obj) = doc.as_object_mut()
            {
                root_obj.insert("custom".to_string(), Value::Object(custom_obj));
            }

            if total_applicable == 0 {
                CollectorState::Unsupported
            } else if succeeded == total_applicable && stale_count == 0 {
                CollectorState::Ok
            } else if succeeded == 0 {
                CollectorState::Error
            } else if stale_count == succeeded && succeeded == total_applicable {
                CollectorState::Stale
            } else {
                CollectorState::Partial
            }
        };

        // Update `status.custom` inside document
        if let Some(status_obj) = doc.get_mut("status").and_then(Value::as_object_mut) {
            status_obj.insert(
                InventorySection::Custom.as_str().to_string(),
                Value::String(custom_state.as_str().to_string()),
            );
        }

        // Step 5: Apply `exclude_fields` dot-paths (protecting mandatory top-level fields)
        for path in &config.exclude_fields {
            if is_mandatory_root_field(path) {
                continue;
            }
            remove_dot_path(&mut doc, path);
            // Never leak excluded field values via `overrides.*.original_value`
            applied_overrides.retain(|override_path, _| {
                override_path != path && !override_path.starts_with(&format!("{path}."))
            });
        }

        // Step 6: Record override provenance (`overrides` map)
        if !applied_overrides.is_empty()
            && let Some(root_obj) = doc.as_object_mut()
        {
            root_obj.insert(
                "overrides".to_string(),
                serde_json::to_value(&applied_overrides)?,
            );
        }

        // Canonicalize key ordering before final schema validation
        canonicalize_json_value(&mut doc);

        // Step 7: Final JSON Schema validation
        if let Err(err) = self.validator.validate(&doc) {
            return Err(OverrideError::FinalSchemaValidation(
                sanitize_error_message(&err.to_string()),
            ));
        }

        Ok(AssembledInventory {
            document_value: doc,
            override_errors,
            custom_state,
        })
    }

    async fn evaluate_with_stale_fallback(
        &self,
        key: &str,
        source_cfg: &SourceConfig,
        cache: &mut BTreeMap<String, CachedSourceValue>,
        now: DateTime<Utc>,
    ) -> SourceResolution {
        let source_kind = source_cfg.override_source_kind();
        match self.evaluator.evaluate(source_cfg).await {
            Ok(value) => {
                cache.insert(
                    key.to_string(),
                    CachedSourceValue {
                        value: value.clone(),
                        source_kind,
                        updated_at: now,
                    },
                );
                SourceResolution::Value {
                    value,
                    source_kind,
                    stale_warning: None,
                }
            }
            Err(SourceError::PlatformMismatch(_)) => SourceResolution::Skipped,
            Err(err) => {
                let sanitized = sanitize_error_message(&err.to_string());
                if let Some(max_stale) = source_cfg.max_stale_seconds()
                    && let Some(cached) = cache.get(key)
                {
                    let age_secs = now.signed_duration_since(cached.updated_at).num_seconds();
                    if age_secs >= 0 && (age_secs as u64) <= max_stale {
                        return SourceResolution::Value {
                            value: cached.value.clone(),
                            source_kind: cached.source_kind,
                            stale_warning: Some(format!(
                                "retained stale value (age {age_secs}s <= {max_stale}s): {sanitized}"
                            )),
                        };
                    }
                }
                SourceResolution::Failed(sanitized)
            }
        }
    }
}

enum SourceResolution {
    Value {
        value: Value,
        source_kind: OverrideSourceKind,
        stale_warning: Option<String>,
    },
    Skipped,
    Failed(String),
}

fn is_mandatory_root_field(path: &str) -> bool {
    matches!(
        path.split('.').next().unwrap_or(""),
        "schema" | "schema_version" | "agent" | "status"
    )
}

/// Reads a value from a nested JSON object using a dot-delimited path.
pub fn get_dot_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = root;
    for segment in path.split('.') {
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

/// Sets a value inside a nested JSON object using a dot-delimited path,
/// creating intermediate objects when absent.
pub fn set_dot_path(root: &mut Value, path: &str, value: Value) -> Result<(), String> {
    let segments: Vec<&str> = path.split('.').collect();
    if segments.is_empty() || segments.iter().any(|s| s.is_empty()) {
        return Err(format!("invalid dot-path '{path}'"));
    }

    let mut current = root;
    for &segment in &segments[..segments.len() - 1] {
        let obj = current
            .as_object_mut()
            .ok_or_else(|| format!("cannot traverse non-object segment '{segment}' in '{path}'"))?;
        current = obj
            .entry(segment.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !current.is_object() {
            return Err(format!(
                "intermediate segment '{segment}' in '{path}' is not a JSON object"
            ));
        }
    }

    let leaf = segments[segments.len() - 1];
    let obj = current
        .as_object_mut()
        .ok_or_else(|| format!("target parent in '{path}' is not a JSON object"))?;
    obj.insert(leaf.to_string(), value);
    Ok(())
}

/// Removes a field from a nested JSON object using a dot-delimited path.
pub fn remove_dot_path(root: &mut Value, path: &str) -> bool {
    let segments: Vec<&str> = path.split('.').collect();
    if segments.is_empty() || segments.iter().any(|s| s.is_empty()) {
        return false;
    }

    let mut current = root;
    for &segment in &segments[..segments.len() - 1] {
        let Some(next) = current.as_object_mut().and_then(|o| o.get_mut(segment)) else {
            return false;
        };
        current = next;
    }

    let leaf = segments[segments.len() - 1];
    current
        .as_object_mut()
        .and_then(|o| o.remove(leaf))
        .is_some()
}

/// Built-in Draft 2020-12 JSON Schema for the v1 inventory document.
///
/// Mirrors `contracts/inventory-v1.schema.json` so override validation and final
/// document validation work self-contained without runtime file dependencies.
pub fn built_in_inventory_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": ["schema", "schema_version", "agent", "status"],
        "properties": {
            "schema": { "const": "micro-otter.inventory" },
            "schema_version": { "const": 1 },
            "agent": {
                "type": "object",
                "additionalProperties": false,
                "required": ["version", "id"],
                "properties": {
                    "version": { "type": "string", "minLength": 1 },
                    "id": { "type": "string", "minLength": 1 }
                }
            },
            "identity": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "hostname": { "type": "string" },
                    "fqdn": { "type": "string" },
                    "manufacturer": { "type": "string" },
                    "model": { "type": "string" },
                    "serial_number": { "type": "string" },
                    "smbios_uuid": { "type": "string" },
                    "sku": { "type": "string" },
                    "asset_tag": { "type": "string" },
                    "asset_type": { "type": "string" },
                    "virtualized": { "type": "boolean" },
                    "hypervisor": { "type": "string" }
                }
            },
            "hardware": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "cpu": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "manufacturer": { "type": "string" },
                            "model": { "type": "string" },
                            "architecture": { "type": "string" },
                            "cores": { "type": "integer", "minimum": 0 },
                            "threads": { "type": "integer", "minimum": 0 }
                        }
                    },
                    "memory_bytes": { "type": "integer", "minimum": 0 },
                    "memory_modules": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "properties": {
                                "capacity_bytes": { "type": "integer", "minimum": 0 },
                                "manufacturer": { "type": "string" },
                                "part_number": { "type": "string" },
                                "serial_number": { "type": "string" },
                                "speed_mhz": { "type": "integer", "minimum": 0 },
                                "type": { "type": "string" }
                            }
                        }
                    },
                    "motherboard": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "manufacturer": { "type": "string" },
                            "model": { "type": "string" },
                            "serial_number": { "type": "string" }
                        }
                    },
                    "bios": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "manufacturer": { "type": "string" },
                            "version": { "type": "string" },
                            "release_date": { "type": "string" }
                        }
                    },
                    "storage": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "properties": {
                                "device": { "type": "string" },
                                "manufacturer": { "type": "string" },
                                "model": { "type": "string" },
                                "serial_number": { "type": "string" },
                                "type": { "type": "string" },
                                "capacity_bytes": { "type": "integer", "minimum": 0 }
                            }
                        }
                    },
                    "graphics": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "properties": {
                                "manufacturer": { "type": "string" },
                                "model": { "type": "string" },
                                "memory_bytes": { "type": "integer", "minimum": 0 }
                            }
                        }
                    },
                    "tpm": { "$ref": "#/$defs/tpm" }
                }
            },
            "os": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "family": { "type": "string", "enum": ["windows", "linux"] },
                    "name": { "type": "string" },
                    "distribution": { "type": "string" },
                    "edition": { "type": "string" },
                    "version": { "type": "string" },
                    "build": { "type": "string" },
                    "revision": { "type": "string" },
                    "kernel_version": { "type": "string" },
                    "architecture": { "type": "string" },
                    "install_date": { "type": "string" },
                    "last_boot_time": { "type": "string" }
                }
            },
            "network": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "interfaces": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["name"],
                            "properties": {
                                "name": { "type": "string" },
                                "description": { "type": "string" },
                                "type": { "type": "string" },
                                "mac": { "type": "string" },
                                "addresses": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "additionalProperties": false,
                                        "required": ["ip", "prefix"],
                                        "properties": {
                                            "ip": { "type": "string" },
                                            "prefix": { "type": "integer", "minimum": 0, "maximum": 128 }
                                        }
                                    }
                                },
                                "status": { "type": "string" },
                                "virtual": { "type": "boolean" },
                                "speed_mbps": { "type": "integer", "minimum": 0 },
                                "vlan_id": { "type": "integer", "minimum": 0, "maximum": 4095 }
                            }
                        }
                    },
                    "default_gateways": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "dns_servers": {
                        "type": "array",
                        "items": { "type": "string" }
                    }
                }
            },
            "software": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["name"],
                    "properties": {
                        "name": { "type": "string" },
                        "version": { "type": "string" },
                        "vendor": { "type": "string" },
                        "package_id": { "type": "string" },
                        "manager": { "type": "string" },
                        "architecture": { "type": "string" },
                        "install_date": { "type": "string" },
                        "scope": { "type": "string" },
                        "purl": { "type": "string" },
                        "source": { "type": "string" }
                    }
                }
            },
            "security": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "secure_boot": { "type": "boolean" },
                    "tpm": { "$ref": "#/$defs/tpm" },
                    "firewall": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "enabled": { "type": "boolean" },
                            "status": { "type": "string" },
                            "profiles": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "additionalProperties": false,
                                    "required": ["name"],
                                    "properties": {
                                        "name": { "type": "string" },
                                        "enabled": { "type": "boolean" },
                                        "status": { "type": "string" }
                                    }
                                }
                            }
                        }
                    },
                    "disk_encryption": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "enabled": { "type": "boolean" },
                            "status": { "type": "string" },
                            "volumes": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "additionalProperties": false,
                                    "properties": {
                                        "device": { "type": "string" },
                                        "mount_point": { "type": "string" },
                                        "status": { "type": "string" },
                                        "method": { "type": "string" }
                                    }
                                }
                            }
                        }
                    },
                    "security_software": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["name"],
                            "properties": {
                                "name": { "type": "string" },
                                "vendor": { "type": "string" },
                                "type": { "type": "string" },
                                "enabled": { "type": "boolean" },
                                "up_to_date": { "type": "boolean" },
                                "version": { "type": "string" }
                            }
                        }
                    },
                    "os_updates": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "last_checked": { "type": "string" },
                            "pending_count": { "type": "integer", "minimum": 0 },
                            "installed_count": { "type": "integer", "minimum": 0 }
                        }
                    }
                }
            },
            "custom": {
                "type": "object"
            },
            "overrides": {
                "type": "object",
                "additionalProperties": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["source"],
                    "properties": {
                        "source": { "type": "string", "enum": ["static", "file", "command"] },
                        "original_value": {}
                    }
                }
            },
            "status": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "identity": { "$ref": "#/$defs/collector_state" },
                    "hardware": { "$ref": "#/$defs/collector_state" },
                    "os": { "$ref": "#/$defs/collector_state" },
                    "network": { "$ref": "#/$defs/collector_state" },
                    "software": { "$ref": "#/$defs/collector_state" },
                    "security": { "$ref": "#/$defs/collector_state" },
                    "custom": { "$ref": "#/$defs/collector_state" }
                }
            }
        },
        "$defs": {
            "collector_state": {
                "type": "string",
                "enum": ["ok", "partial", "disabled", "unsupported", "error", "stale", "pending"]
            },
            "tpm": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "present": { "type": "boolean" },
                    "enabled": { "type": "boolean" },
                    "version": { "type": "string" },
                    "manufacturer": { "type": "string" }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CommandsConfig, OutputType};
    use crate::inventory::{AgentInfo, IdentityInfo};
    use chrono::Duration;
    use tempfile::tempdir;
    use uuid::Uuid;

    fn sample_doc() -> InventoryDocument {
        let mut doc = InventoryDocument::new(AgentInfo {
            version: "0.1.0".to_string(),
            id: Uuid::nil(),
        });
        doc.identity = Some(IdentityInfo {
            hostname: Some("orig-host".to_string()),
            asset_tag: Some("OLD-TAG".to_string()),
            serial_number: Some("SN-SECRET".to_string()),
            ..IdentityInfo::default()
        });
        doc.status
            .insert(InventorySection::Identity, CollectorState::Ok);
        doc
    }

    #[tokio::test]
    async fn applies_valid_override_rejects_schema_invalid_and_excludes_fields() {
        let engine = OverrideEngine::new(SourceEvaluator::new(CommandsConfig::default())).unwrap();
        let mut cfg = Config {
            include_original_values: true,
            ..Default::default()
        };
        cfg.overrides.insert(
            "identity.asset_tag".to_string(),
            SourceConfig::Static {
                value: json!("NEW-TAG"),
            },
        );
        // Invalid type: hardware.memory_bytes expects non-negative integer, not string
        cfg.overrides.insert(
            "hardware.memory_bytes".to_string(),
            SourceConfig::Static {
                value: json!("not-a-number"),
            },
        );
        cfg.custom.insert(
            "site".to_string(),
            SourceConfig::Static {
                value: json!("plant-north"),
            },
        );
        cfg.exclude_fields = vec!["identity.serial_number".to_string()];

        let mut cache = SourceValueCache::default();
        let assembled = engine
            .assemble(&sample_doc(), &cfg, &mut cache, Utc::now())
            .await
            .unwrap();

        assert_eq!(
            get_dot_path(&assembled.document_value, "identity.asset_tag"),
            Some(&json!("NEW-TAG"))
        );
        assert_eq!(
            get_dot_path(&assembled.document_value, "identity.serial_number"),
            None
        );
        assert_eq!(
            get_dot_path(&assembled.document_value, "custom.site"),
            Some(&json!("plant-north"))
        );
        assert_eq!(
            get_dot_path(&assembled.document_value, "overrides.identity.asset_tag"),
            None
        );
        // Overrides map uses the literal dot-path as a key inside `overrides`
        let overrides_map = assembled
            .document_value
            .get("overrides")
            .unwrap()
            .as_object()
            .unwrap();
        let rec = overrides_map.get("identity.asset_tag").unwrap();
        assert_eq!(rec.get("source"), Some(&json!("static")));
        assert_eq!(rec.get("original_value"), Some(&json!("OLD-TAG")));
        assert!(
            assembled
                .override_errors
                .contains_key("hardware.memory_bytes")
        );
        assert_eq!(assembled.custom_state, CollectorState::Ok);
    }

    #[tokio::test]
    async fn retains_stale_override_until_max_stale_expires_then_falls_back() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("asset_tag.txt");
        std::fs::write(&path, "TAG-FROM-FILE\n").unwrap();

        let engine = OverrideEngine::new(SourceEvaluator::new(CommandsConfig::default())).unwrap();
        let mut cfg = Config::default();
        cfg.overrides.insert(
            "identity.asset_tag".to_string(),
            SourceConfig::File {
                path: path.clone(),
                output_type: OutputType::String,
                interval_seconds: None,
                max_stale_seconds: Some(60),
            },
        );

        let mut cache = SourceValueCache::default();
        let t0 = Utc::now();
        let first = engine
            .assemble(&sample_doc(), &cfg, &mut cache, t0)
            .await
            .unwrap();
        assert_eq!(
            get_dot_path(&first.document_value, "identity.asset_tag"),
            Some(&json!("TAG-FROM-FILE"))
        );
        assert!(first.override_errors.is_empty());

        // Delete file so subsequent evaluations fail
        std::fs::remove_file(&path).unwrap();

        // Within max_stale_seconds (30s <= 60s): retain previous valid override value + report error
        let second = engine
            .assemble(&sample_doc(), &cfg, &mut cache, t0 + Duration::seconds(30))
            .await
            .unwrap();
        assert_eq!(
            get_dot_path(&second.document_value, "identity.asset_tag"),
            Some(&json!("TAG-FROM-FILE"))
        );
        assert!(second.override_errors.contains_key("identity.asset_tag"));

        // Past max_stale_seconds (120s > 60s): fall back to collected value + report error
        let third = engine
            .assemble(&sample_doc(), &cfg, &mut cache, t0 + Duration::seconds(120))
            .await
            .unwrap();
        assert_eq!(
            get_dot_path(&third.document_value, "identity.asset_tag"),
            Some(&json!("OLD-TAG"))
        );
        assert!(third.override_errors.contains_key("identity.asset_tag"));
    }

    #[tokio::test]
    async fn assembled_document_validates_against_contract_schema() {
        let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("contracts")
            .join("inventory-v1.schema.json");
        if !schema_path.is_file() {
            return;
        }
        let schema_raw = std::fs::read_to_string(&schema_path).unwrap();
        let schema_val: Value = serde_json::from_str(&schema_raw).unwrap();
        let engine = OverrideEngine::with_schema(
            &schema_val,
            SourceEvaluator::new(CommandsConfig::default()),
        )
        .unwrap();

        let mut cfg = Config::default();
        cfg.overrides.insert(
            "identity.asset_tag".to_string(),
            SourceConfig::Static {
                value: json!("CONTRACT-TAG"),
            },
        );
        let mut cache = SourceValueCache::default();
        let assembled = engine
            .assemble(&sample_doc(), &cfg, &mut cache, Utc::now())
            .await
            .unwrap();
        assert_eq!(
            get_dot_path(&assembled.document_value, "identity.asset_tag"),
            Some(&json!("CONTRACT-TAG"))
        );
    }
}

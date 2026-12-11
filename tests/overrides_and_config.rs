//! Integration tests for configuration validation, static/file/command overrides,
//! schema rejection, stale retention, field exclusion, and collector failure semantics.

use std::sync::Arc;

use chrono::{Duration, Utc};
use serde_json::json;
use tempfile::tempdir;
use uuid::Uuid;

use micro_otter::cache::InventoryCache;
use micro_otter::collectors::{CollectorOutput, CollectorPayload};
use micro_otter::config::{CommandShell, CommandsConfig, Config, OutputType, SourceConfig};
use micro_otter::inventory::{
    AgentInfo, CollectorState, IdentityInfo, InventoryDocument, InventorySection, SoftwareRecord,
};
use micro_otter::overrides::{OverrideEngine, SourceValueCache, get_dot_path};
use micro_otter::sources::SourceEvaluator;

fn base_doc() -> InventoryDocument {
    let mut doc = InventoryDocument::new(AgentInfo {
        version: "0.1.0".to_string(),
        id: Uuid::nil(),
    });
    doc.identity = Some(IdentityInfo {
        hostname: Some("collected-host".to_string()),
        asset_tag: Some("COLLECTED-TAG".to_string()),
        serial_number: Some("SENSITIVE-SN-123".to_string()),
        ..IdentityInfo::default()
    });
    doc.status
        .insert(InventorySection::Identity, CollectorState::Ok);
    doc
}

#[tokio::test]
async fn static_file_and_command_overrides_with_schema_rejection_and_exclude_fields() {
    let dir = tempdir().unwrap();
    let tag_file = dir.path().join("asset_tag.txt");
    std::fs::write(&tag_file, "  FILE-ASSET-99 \n").unwrap();

    let mut cfg = Config::default();
    cfg.commands.enabled = true;
    cfg.include_original_values = true;

    // Valid static override
    cfg.overrides.insert(
        "identity.sku".to_string(),
        SourceConfig::Static {
            value: json!("OT-SKU-42"),
        },
    );
    // Valid file override
    cfg.overrides.insert(
        "identity.asset_tag".to_string(),
        SourceConfig::File {
            path: tag_file,
            output_type: OutputType::String,
            interval_seconds: Some(60),
            max_stale_seconds: Some(300),
        },
    );
    // Valid command override (Unix)
    #[cfg(unix)]
    cfg.overrides.insert(
        "identity.hostname".to_string(),
        SourceConfig::Command {
            platform: None,
            executable: None,
            arguments: vec![],
            shell: Some(CommandShell::Sh),
            command: Some("echo cmd-host".to_string()),
            output_type: OutputType::String,
            interval_seconds: Some(60),
            timeout_ms: Some(2000),
            max_output_bytes: Some(1024),
            max_stale_seconds: Some(120),
        },
    );

    // Invalid overrides that MUST be rejected by JSON Schema validation:
    // 1. Wrong type (string for integer field)
    cfg.overrides.insert(
        "hardware.memory_bytes".to_string(),
        SourceConfig::Static {
            value: json!("16GB"),
        },
    );
    // 2. Invalid enum value for os.family
    cfg.overrides.insert(
        "os.family".to_string(),
        SourceConfig::Static {
            value: json!("solaris"),
        },
    );
    // 3. Unknown property under additionalProperties: false
    cfg.overrides.insert(
        "identity.made_up_field".to_string(),
        SourceConfig::Static {
            value: json!("nope"),
        },
    );

    // Exclude sensitive field (and even if overridden, original_value must not leak)
    cfg.overrides.insert(
        "identity.serial_number".to_string(),
        SourceConfig::Static {
            value: json!("OVERRIDDEN-SN"),
        },
    );
    cfg.exclude_fields = vec!["identity.serial_number".to_string()];

    assert!(cfg.validate().is_ok());

    let engine = OverrideEngine::new(SourceEvaluator::new(cfg.commands.clone())).unwrap();
    let mut cache = SourceValueCache::default();
    let assembled = engine
        .assemble(&base_doc(), &cfg, &mut cache, Utc::now())
        .await
        .unwrap();

    // Valid overrides applied
    assert_eq!(
        get_dot_path(&assembled.document_value, "identity.sku"),
        Some(&json!("OT-SKU-42"))
    );
    assert_eq!(
        get_dot_path(&assembled.document_value, "identity.asset_tag"),
        Some(&json!("FILE-ASSET-99"))
    );
    #[cfg(unix)]
    assert_eq!(
        get_dot_path(&assembled.document_value, "identity.hostname"),
        Some(&json!("cmd-host"))
    );

    // Invalid overrides rejected and reported in override_errors
    assert!(
        assembled
            .override_errors
            .contains_key("hardware.memory_bytes")
    );
    assert!(assembled.override_errors.contains_key("os.family"));
    assert!(
        assembled
            .override_errors
            .contains_key("identity.made_up_field")
    );
    assert_eq!(
        get_dot_path(&assembled.document_value, "identity.made_up_field"),
        None
    );

    // Excluded field removed AND scrubbed from `overrides` provenance map
    assert_eq!(
        get_dot_path(&assembled.document_value, "identity.serial_number"),
        None
    );
    let overrides_map = assembled.document_value["overrides"].as_object().unwrap();
    assert!(
        !overrides_map.contains_key("identity.serial_number"),
        "excluded field must not leak in overrides provenance"
    );
    assert_eq!(
        overrides_map["identity.asset_tag"]["original_value"],
        json!("COLLECTED-TAG")
    );
    assert_eq!(overrides_map["identity.asset_tag"]["source"], json!("file"));
}

#[tokio::test]
async fn command_override_refused_when_commands_disabled() {
    let mut cfg = Config::default();
    cfg.commands.enabled = false;
    cfg.overrides.insert(
        "identity.asset_tag".to_string(),
        SourceConfig::Command {
            platform: None,
            executable: None,
            arguments: vec![],
            shell: Some(CommandShell::Sh),
            command: Some("echo SHOULD-NOT-RUN".to_string()),
            output_type: OutputType::String,
            interval_seconds: None,
            timeout_ms: None,
            max_output_bytes: None,
            max_stale_seconds: None,
        },
    );

    let engine = OverrideEngine::new(SourceEvaluator::new(cfg.commands.clone())).unwrap();
    let mut cache = SourceValueCache::default();
    let assembled = engine
        .assemble(&base_doc(), &cfg, &mut cache, Utc::now())
        .await
        .unwrap();

    // Must fall back to collected value and report commands disabled error
    assert_eq!(
        get_dot_path(&assembled.document_value, "identity.asset_tag"),
        Some(&json!("COLLECTED-TAG"))
    );
    assert!(
        assembled.override_errors["identity.asset_tag"].contains("disabled"),
        "unexpected error: {:?}",
        assembled.override_errors
    );
}

#[tokio::test]
async fn protected_override_paths_rejected_in_config_and_engine() {
    for path in [
        "schema",
        "schema_version",
        "agent",
        "agent.id",
        "status",
        "status.software",
        "overrides",
        "authentication",
    ] {
        let mut cfg = Config::default();
        cfg.overrides.insert(
            path.to_string(),
            SourceConfig::Static {
                value: json!("tampered"),
            },
        );
        assert!(
            cfg.validate().is_err(),
            "Config::validate() must reject protected path '{path}'"
        );

        // Even if someone bypasses Config::validate(), OverrideEngine rejects it too
        let engine = OverrideEngine::new(SourceEvaluator::new(CommandsConfig::default())).unwrap();
        let mut cache = SourceValueCache::default();
        let assembled = engine
            .assemble(&base_doc(), &cfg, &mut cache, Utc::now())
            .await
            .unwrap();
        assert!(
            assembled.override_errors.contains_key(path),
            "OverrideEngine must reject protected path '{path}'"
        );
    }
}

#[tokio::test]
async fn stale_override_fallback_retains_value_until_expiry() {
    let dir = tempdir().unwrap();
    let file_path = dir.path().join("tag.txt");
    std::fs::write(&file_path, "FRESH-TAG\n").unwrap();

    let mut cfg = Config::default();
    cfg.overrides.insert(
        "identity.asset_tag".to_string(),
        SourceConfig::File {
            path: file_path.clone(),
            output_type: OutputType::String,
            interval_seconds: None,
            max_stale_seconds: Some(100),
        },
    );

    let engine = OverrideEngine::new(SourceEvaluator::new(CommandsConfig::default())).unwrap();
    let mut cache = SourceValueCache::default();
    let t0 = Utc::now();

    let r1 = engine
        .assemble(&base_doc(), &cfg, &mut cache, t0)
        .await
        .unwrap();
    assert_eq!(
        get_dot_path(&r1.document_value, "identity.asset_tag"),
        Some(&json!("FRESH-TAG"))
    );

    std::fs::remove_file(&file_path).unwrap();

    // Still within max_stale_seconds (50s <= 100s) -> retained
    let r2 = engine
        .assemble(&base_doc(), &cfg, &mut cache, t0 + Duration::seconds(50))
        .await
        .unwrap();
    assert_eq!(
        get_dot_path(&r2.document_value, "identity.asset_tag"),
        Some(&json!("FRESH-TAG"))
    );
    assert!(r2.override_errors.contains_key("identity.asset_tag"));

    // Past max_stale_seconds (101s > 100s) -> falls back to collected value
    let r3 = engine
        .assemble(&base_doc(), &cfg, &mut cache, t0 + Duration::seconds(101))
        .await
        .unwrap();
    assert_eq!(
        get_dot_path(&r3.document_value, "identity.asset_tag"),
        Some(&json!("COLLECTED-TAG"))
    );
    assert!(r3.override_errors.contains_key("identity.asset_tag"));
}

#[tokio::test]
async fn collector_error_never_replaces_software_inventory_with_empty_array() {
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

    let now = Utc::now();

    // Case 1: Collector fails before ever succeeding -> `software` absent, state = `error`
    cache
        .record_collector_failure(InventorySection::Software, "rpm db unreadable", now, 8)
        .await;
    let snap_err = cache.snapshot().await;
    assert!(snap_err.document.get("software").is_none());
    assert_eq!(
        snap_err.status_response.collectors[&InventorySection::Software].state,
        CollectorState::Error
    );

    // Case 2: Collector succeeds with real packages -> state = `ok`, 2 packages cached
    cache
        .record_collector_success(
            InventorySection::Software,
            CollectorOutput::ok(CollectorPayload::Software(vec![
                SoftwareRecord {
                    name: "curl".to_string(),
                    version: Some("8.9.0".to_string()),
                    ..SoftwareRecord::default()
                },
                SoftwareRecord {
                    name: "openssl".to_string(),
                    version: Some("3.5.0".to_string()),
                    ..SoftwareRecord::default()
                },
            ])),
            now,
            45,
        )
        .await;
    let snap_ok = cache.snapshot().await;
    assert_eq!(snap_ok.document["software"].as_array().unwrap().len(), 2);
    assert_eq!(
        snap_ok.status_response.collectors[&InventorySection::Software].state,
        CollectorState::Ok
    );

    // Case 3: Collector fails later -> MUST preserve 2 packages and set state = `stale` (NOT `ok`, NOT `[]`)
    cache
        .record_collector_failure(
            InventorySection::Software,
            "package manager locked",
            now + Duration::seconds(60),
            12,
        )
        .await;
    let snap_stale = cache.snapshot().await;
    assert_eq!(
        snap_stale.document["software"].as_array().unwrap().len(),
        2,
        "failed collector must preserve prior valid software inventory"
    );
    assert_eq!(
        snap_stale.status_response.collectors[&InventorySection::Software].state,
        CollectorState::Stale
    );
    assert_eq!(
        snap_stale.status_response.collectors[&InventorySection::Software]
            .error
            .as_deref(),
        Some("package manager locked")
    );
}

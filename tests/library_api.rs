//! Focused tests for Micro-Otter's reusable library crate surface across feature combinations:
//! - Always (`--no-default-features`): serde v1 types and envelope parsing.
//! - `schema`: Draft 2020-12 JSON Schema validation against `contracts/inventory-v1.schema.json`.
//! - `collect`: in-process `collect_inventory(&CollectOptions)` honoring section selection and
//!   validating directly against `contracts/inventory-v1.schema.json`.
//! - `client`: `MicroOtterClient` configuration, trust policy validation, and secret redaction
//!   without the `server` feature.

use serde_json::json;

use micro_otter::{
    CollectorState, INVENTORY_SCHEMA_JSON, InventorySection, InventoryValidationError,
    parse_inventory_slice, parse_inventory_str, parse_inventory_value,
};

#[cfg(feature = "schema")]
#[test]
fn shared_inventory_conformance_cases() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("../contracts/inventory-v1.conformance.json")).unwrap();
    let validator = micro_otter::InventoryValidator::new().unwrap();
    for case in fixtures["cases"].as_array().unwrap() {
        let mut document = fixtures["base"].as_object().unwrap().clone();
        document.extend(case["patch"].as_object().unwrap().clone());
        let result = validator.parse_and_validate_value(serde_json::Value::Object(document));
        assert_eq!(
            result.is_ok(),
            case["valid"].as_bool().unwrap(),
            "{}: {result:?}",
            case["name"]
        );
    }
}

fn sample_valid_inventory_json() -> serde_json::Value {
    json!({
        "schema": "micro-otter.inventory",
        "schema_version": 1,
        "agent": {
            "version": "0.1.0",
            "id": "550e8400-e29b-41d4-a716-446655440000"
        },
        "identity": {
            "hostname": "plc-gw-01",
            "manufacturer": "Siemens",
            "model": "IPC427E"
        },
        "os": {
            "family": "linux",
            "distribution": "debian",
            "version": "12"
        },
        "status": {
            "identity": "ok",
            "hardware": "disabled",
            "os": "ok",
            "network": "disabled",
            "software": "disabled",
            "security": "disabled"
        }
    })
}

#[test]
fn parse_inventory_accepts_valid_v1_and_rejects_bad_envelope() {
    let valid = sample_valid_inventory_json();
    let valid_str = serde_json::to_string(&valid).unwrap();

    let from_str = parse_inventory_str(&valid_str).expect("valid v1 str must parse");
    let from_slice =
        parse_inventory_slice(valid_str.as_bytes()).expect("valid v1 bytes must parse");
    let from_val = parse_inventory_value(valid.clone()).expect("valid v1 value must parse");
    assert_eq!(from_str, from_slice);
    assert_eq!(from_str, from_val);
    assert_eq!(
        from_str
            .identity
            .as_ref()
            .and_then(|i| i.hostname.as_deref()),
        Some("plc-gw-01")
    );
    assert_eq!(
        from_str.status.get(&InventorySection::Identity),
        Some(&CollectorState::Ok)
    );

    let mut wrong_schema = valid.clone();
    wrong_schema["schema"] = json!("other.inventory");
    assert!(matches!(
        parse_inventory_value(wrong_schema),
        Err(InventoryValidationError::InvalidSchemaName { .. })
    ));

    let mut wrong_version = valid.clone();
    wrong_version["schema_version"] = json!(2);
    assert!(matches!(
        parse_inventory_value(wrong_version),
        Err(InventoryValidationError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 2
        })
    ));

    let mut empty_agent_ver = valid;
    empty_agent_ver["agent"]["version"] = json!("   ");
    assert!(matches!(
        parse_inventory_value(empty_agent_ver),
        Err(InventoryValidationError::EmptyAgentVersion)
    ));
}

#[test]
fn embedded_schema_matches_contract_file_on_disk() {
    let contract_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("contracts")
        .join("inventory-v1.schema.json");
    let on_disk = std::fs::read_to_string(contract_path).expect("read contracts schema");
    let embedded_val: serde_json::Value =
        serde_json::from_str(INVENTORY_SCHEMA_JSON).expect("parse embedded schema");
    let on_disk_val: serde_json::Value =
        serde_json::from_str(&on_disk).expect("parse on-disk schema");
    assert_eq!(embedded_val, on_disk_val);
}

#[cfg(feature = "schema")]
#[test]
fn schema_validator_enforces_contracts_inventory_v1_schema() {
    use micro_otter::{
        AgentInfo, InventoryDocument, InventoryValidator, parse_and_validate_inventory_slice,
        parse_and_validate_inventory_str, validate_inventory_document, validate_inventory_value,
    };
    use uuid::Uuid;

    let validator = InventoryValidator::new().expect("compile contract schema");

    // 1. Full document passes
    let valid = sample_valid_inventory_json();
    let valid_str = serde_json::to_string(&valid).unwrap();
    let doc = parse_and_validate_inventory_str(&valid_str).expect("valid full document");
    validate_inventory_document(&doc).expect("typed document validates");
    let doc_bytes = parse_and_validate_inventory_slice(valid_str.as_bytes()).expect("bytes pass");
    assert_eq!(doc, doc_bytes);

    // 2. Filtered ?include=identity document (no status object) passes contracts/inventory-v1.schema.json
    let filtered = json!({
        "schema": "micro-otter.inventory",
        "schema_version": 1,
        "agent": {
            "version": "0.1.0",
            "id": Uuid::new_v4().to_string()
        },
        "identity": {
            "hostname": "edge-01"
        }
    });
    validator
        .parse_and_validate_value(filtered)
        .expect("filtered projection must satisfy contract schema");

    // 3. Unknown top-level property MUST fail additionalProperties: false
    let mut extra_prop = valid.clone();
    extra_prop["unexpected_field"] = json!("nope");
    assert!(matches!(
        validate_inventory_value(&extra_prop),
        Err(InventoryValidationError::SchemaViolation(_))
    ));

    // 4. Negative byte count MUST fail non_negative_int constraint
    let mut bad_mem = valid.clone();
    bad_mem["hardware"] = json!({ "memory_bytes": -1 });
    assert!(matches!(
        validate_inventory_value(&bad_mem),
        Err(InventoryValidationError::SchemaViolation(_))
    ));

    // 5. Invalid collector state MUST fail enum constraint
    let mut bad_status = valid;
    bad_status["status"]["identity"] = json!("bogus_state");
    assert!(matches!(
        validate_inventory_value(&bad_status),
        Err(InventoryValidationError::SchemaViolation(_))
    ));

    // 6. Empty InventoryDocument constructed in Rust validates cleanly
    let minimal = InventoryDocument::new(AgentInfo {
        version: "0.1.0".to_string(),
        id: Uuid::new_v4(),
    });
    validate_inventory_document(&minimal).expect("minimal InventoryDocument validates");
}

#[cfg(feature = "collect")]
#[tokio::test]
async fn collect_inventory_honors_section_selection_and_validates_against_contract_schema() {
    use std::time::Duration;

    use micro_otter::{
        CollectError, CollectOptions, collect_inventory, validate_inventory_document,
    };
    use uuid::Uuid;

    // Load contracts/inventory-v1.schema.json directly from disk for independent verification
    let contract_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("contracts")
        .join("inventory-v1.schema.json");
    let contract_schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(contract_path).unwrap()).unwrap();
    let disk_validator = jsonschema::validator_for(&contract_schema).unwrap();

    // 1. Default in-process collection with explicit agent metadata and custom field
    let agent_id = Uuid::new_v4();
    let opts = CollectOptions::default()
        .with_agent_id(agent_id)
        .with_agent_version("otter-self-report-0.4.0")
        .with_custom_field("role", json!("otter-scanner"));

    let full_doc = collect_inventory(&opts)
        .await
        .expect("default in-process collection must succeed");

    assert_eq!(full_doc.schema, "micro-otter.inventory");
    assert_eq!(full_doc.schema_version, 1);
    assert_eq!(full_doc.agent.id, agent_id);
    assert_eq!(full_doc.agent.version, "otter-self-report-0.4.0");
    assert_eq!(
        full_doc.status.get(&InventorySection::Security),
        Some(&CollectorState::Disabled)
    );
    assert!(full_doc.security.is_none());
    assert_eq!(
        full_doc.custom.as_ref().and_then(|c| c.get("role")),
        Some(&json!("otter-scanner"))
    );

    validate_inventory_document(&full_doc).expect("library validator accepts collected document");
    let full_val = serde_json::to_value(&full_doc).unwrap();
    assert!(
        disk_validator.is_valid(&full_val),
        "collected document must validate against contracts/inventory-v1.schema.json"
    );

    // 2. Selective section collection skips unselected collectors cleanly
    let subset_opts =
        CollectOptions::with_sections([InventorySection::Identity, InventorySection::Os])
            .with_agent_id(agent_id);
    let subset_doc = collect_inventory(&subset_opts)
        .await
        .expect("subset in-process collection must succeed");

    assert!(subset_doc.hardware.is_none());
    assert!(subset_doc.network.is_none());
    assert!(subset_doc.software.is_none());
    assert!(subset_doc.security.is_none());
    assert!(subset_doc.custom.is_none());
    assert_eq!(
        subset_doc.status.get(&InventorySection::Hardware),
        Some(&CollectorState::Disabled)
    );
    assert_eq!(
        subset_doc.status.get(&InventorySection::Network),
        Some(&CollectorState::Disabled)
    );
    assert_eq!(
        subset_doc.status.get(&InventorySection::Software),
        Some(&CollectorState::Disabled)
    );
    assert_eq!(
        subset_doc.status.get(&InventorySection::Security),
        Some(&CollectorState::Disabled)
    );

    validate_inventory_document(&subset_doc).expect("subset document validates");
    let subset_val = serde_json::to_value(&subset_doc).unwrap();
    assert!(
        disk_validator.is_valid(&subset_val),
        "subset collected document must validate against contracts/inventory-v1.schema.json"
    );

    // 3. Invalid options fail closed
    let zero_timeout = CollectOptions::default().with_collector_timeout(Duration::ZERO);
    assert!(matches!(
        collect_inventory(&zero_timeout).await,
        Err(CollectError::InvalidOptions(_))
    ));

    let empty_ver = CollectOptions::default().with_agent_version("   ");
    assert!(matches!(
        collect_inventory(&empty_ver).await,
        Err(CollectError::InvalidOptions(_))
    ));
}

#[cfg(feature = "client")]
#[test]
fn client_config_validates_inputs_and_redacts_secrets_without_server_feature() {
    use micro_otter::{
        ClientAuth, ClientError, ClientTrustPolicy, DEFAULT_CLIENT_PORT, MicroOtterClient,
        MicroOtterClientConfig,
    };

    assert_eq!(DEFAULT_CLIENT_PORT, 7984);

    let auth = ClientAuth::Password {
        username: "otter".to_string(),
        password: "super-secret-value".to_string(),
    };
    let dbg = format!("{auth:?}");
    assert!(!dbg.contains("super-secret-value"));
    assert!(dbg.contains("[REDACTED]"));

    let valid_cfg = MicroOtterClientConfig::new(
        "127.0.0.1",
        DEFAULT_CLIENT_PORT,
        ClientTrustPolicy::PinnedFingerprint {
            sha256_hex: "aa:".repeat(31) + "bb",
        },
        auth,
    );
    let client = MicroOtterClient::new(valid_cfg).expect("valid client config builds");
    assert!(format!("{client:?}").contains("MicroOtterClient"));

    let bad_host = MicroOtterClientConfig::new(
        "   ",
        DEFAULT_CLIENT_PORT,
        ClientTrustPolicy::PinnedFingerprint {
            sha256_hex: "00".repeat(32),
        },
        ClientAuth::None,
    );
    assert!(matches!(
        MicroOtterClient::new(bad_host),
        Err(ClientError::InvalidConfig(_))
    ));

    let bad_fp = MicroOtterClientConfig::new(
        "127.0.0.1",
        DEFAULT_CLIENT_PORT,
        ClientTrustPolicy::PinnedFingerprint {
            sha256_hex: "not-hex".to_string(),
        },
        ClientAuth::None,
    );
    assert!(matches!(
        MicroOtterClient::new(bad_fp),
        Err(ClientError::InvalidConfig(_))
    ));
}

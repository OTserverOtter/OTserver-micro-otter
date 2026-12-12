//! Typed parser and Draft 2020-12 JSON Schema validator for Micro-Otter v1 inventory documents.
//!
//! Always exposes [`INVENTORY_SCHEMA_JSON`] and structural envelope parsing
//! ([`parse_inventory_str`], [`parse_inventory_slice`], [`parse_inventory_value`]).
//! When the `schema` feature is enabled (included by `collect`, `client`, `server`, and
//! `default`), also exposes full JSON Schema validation against `contracts/inventory-v1.schema.json`
//! via [`InventoryValidator`] and the convenience functions
//! [`validate_inventory_document`], [`validate_inventory_value`],
//! [`parse_and_validate_inventory_str`], [`parse_and_validate_inventory_slice`], and
//! [`parse_and_validate_inventory_value`].

#[cfg(feature = "schema")]
use std::fmt;
#[cfg(feature = "schema")]
use std::sync::OnceLock;

use serde_json::Value;
use thiserror::Error;

use crate::inventory::{INVENTORY_SCHEMA_NAME, INVENTORY_SCHEMA_VERSION, InventoryDocument};

/// Authoritative embedded JSON Schema (`contracts/inventory-v1.schema.json`).
pub const INVENTORY_SCHEMA_JSON: &str = include_str!("../contracts/inventory-v1.schema.json");

/// Errors returned when parsing or validating an inventory-v1 document.
#[derive(Debug, Error)]
pub enum InventoryValidationError {
    #[error("JSON parse/serialize error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid inventory schema name: expected '{expected}', got '{actual}'")]
    InvalidSchemaName {
        expected: &'static str,
        actual: String,
    },

    #[error("unsupported inventory schema version: expected {expected}, got {actual}")]
    UnsupportedSchemaVersion { expected: u32, actual: u32 },

    #[error("inventory agent.version must not be empty")]
    EmptyAgentVersion,

    #[error("failed to compile inventory-v1 JSON Schema: {0}")]
    SchemaCompile(String),

    #[error("inventory-v1 schema validation failed: {0}")]
    SchemaViolation(String),
}

/// Verifies the mandatory v1 envelope invariants (`schema`, `schema_version`, and non-empty
/// `agent.version`) on a deserialized [`InventoryDocument`].
pub fn validate_inventory_envelope(
    doc: &InventoryDocument,
) -> Result<(), InventoryValidationError> {
    if doc.schema != INVENTORY_SCHEMA_NAME {
        return Err(InventoryValidationError::InvalidSchemaName {
            expected: INVENTORY_SCHEMA_NAME,
            actual: doc.schema.clone(),
        });
    }
    if doc.schema_version != INVENTORY_SCHEMA_VERSION {
        return Err(InventoryValidationError::UnsupportedSchemaVersion {
            expected: INVENTORY_SCHEMA_VERSION,
            actual: doc.schema_version,
        });
    }
    if doc.agent.version.trim().is_empty() {
        return Err(InventoryValidationError::EmptyAgentVersion);
    }
    Ok(())
}

/// Parses a JSON string into a typed [`InventoryDocument`] and checks mandatory v1 envelope
/// invariants.
pub fn parse_inventory_str(json: &str) -> Result<InventoryDocument, InventoryValidationError> {
    let doc: InventoryDocument = serde_json::from_str(json)?;
    validate_inventory_envelope(&doc)?;
    Ok(doc)
}

/// Parses JSON bytes into a typed [`InventoryDocument`] and checks mandatory v1 envelope
/// invariants.
pub fn parse_inventory_slice(bytes: &[u8]) -> Result<InventoryDocument, InventoryValidationError> {
    let doc: InventoryDocument = serde_json::from_slice(bytes)?;
    validate_inventory_envelope(&doc)?;
    Ok(doc)
}

/// Parses a [`serde_json::Value`] into a typed [`InventoryDocument`] and checks mandatory v1
/// envelope invariants.
pub fn parse_inventory_value(value: Value) -> Result<InventoryDocument, InventoryValidationError> {
    let doc: InventoryDocument = serde_json::from_value(value)?;
    validate_inventory_envelope(&doc)?;
    Ok(doc)
}

/// Pre-compiled Draft 2020-12 JSON Schema validator backed by `contracts/inventory-v1.schema.json`.
#[cfg(feature = "schema")]
pub struct InventoryValidator {
    validator: jsonschema::Validator,
}

#[cfg(feature = "schema")]
impl fmt::Debug for InventoryValidator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InventoryValidator")
            .field("schema", &INVENTORY_SCHEMA_NAME)
            .field("schema_version", &INVENTORY_SCHEMA_VERSION)
            .finish()
    }
}

#[cfg(feature = "schema")]
impl InventoryValidator {
    /// Compiles the embedded `contracts/inventory-v1.schema.json` contract schema.
    pub fn new() -> Result<Self, InventoryValidationError> {
        let schema: Value = serde_json::from_str(INVENTORY_SCHEMA_JSON)?;
        let validator = jsonschema::validator_for(&schema)
            .map_err(|e| InventoryValidationError::SchemaCompile(e.to_string()))?;
        Ok(Self { validator })
    }

    /// Validates a raw JSON value against `contracts/inventory-v1.schema.json`.
    pub fn validate_value(&self, value: &Value) -> Result<(), InventoryValidationError> {
        self.validator
            .validate(value)
            .map_err(|e| InventoryValidationError::SchemaViolation(e.to_string()))
    }

    /// Serializes `doc` and validates it against `contracts/inventory-v1.schema.json` plus
    /// envelope invariants.
    pub fn validate_document(
        &self,
        doc: &InventoryDocument,
    ) -> Result<(), InventoryValidationError> {
        validate_inventory_envelope(doc)?;
        let value = serde_json::to_value(doc)?;
        self.validate_value(&value)
    }

    /// Validates a JSON value against `contracts/inventory-v1.schema.json` and deserializes it
    /// into a typed [`InventoryDocument`].
    pub fn parse_and_validate_value(
        &self,
        value: Value,
    ) -> Result<InventoryDocument, InventoryValidationError> {
        self.validate_value(&value)?;
        parse_inventory_value(value)
    }

    /// Parses and validates a JSON string against `contracts/inventory-v1.schema.json`.
    pub fn parse_and_validate_str(
        &self,
        json: &str,
    ) -> Result<InventoryDocument, InventoryValidationError> {
        let value: Value = serde_json::from_str(json)?;
        self.parse_and_validate_value(value)
    }

    /// Parses and validates JSON bytes against `contracts/inventory-v1.schema.json`.
    pub fn parse_and_validate_slice(
        &self,
        bytes: &[u8],
    ) -> Result<InventoryDocument, InventoryValidationError> {
        let value: Value = serde_json::from_slice(bytes)?;
        self.parse_and_validate_value(value)
    }
}

#[cfg(feature = "schema")]
fn shared_validator() -> Result<&'static InventoryValidator, InventoryValidationError> {
    static VALIDATOR: OnceLock<Result<InventoryValidator, String>> = OnceLock::new();
    match VALIDATOR.get_or_init(|| InventoryValidator::new().map_err(|e| e.to_string())) {
        Ok(v) => Ok(v),
        Err(msg) => Err(InventoryValidationError::SchemaCompile(msg.clone())),
    }
}

/// Validates a raw JSON value against `contracts/inventory-v1.schema.json` using a cached
/// compiled validator.
#[cfg(feature = "schema")]
pub fn validate_inventory_value(value: &Value) -> Result<(), InventoryValidationError> {
    shared_validator()?.validate_value(value)
}

/// Validates a typed [`InventoryDocument`] against `contracts/inventory-v1.schema.json` using a
/// cached compiled validator.
#[cfg(feature = "schema")]
pub fn validate_inventory_document(
    doc: &InventoryDocument,
) -> Result<(), InventoryValidationError> {
    shared_validator()?.validate_document(doc)
}

/// Parses and validates a JSON string against `contracts/inventory-v1.schema.json` into a typed
/// [`InventoryDocument`].
#[cfg(feature = "schema")]
pub fn parse_and_validate_inventory_str(
    json: &str,
) -> Result<InventoryDocument, InventoryValidationError> {
    shared_validator()?.parse_and_validate_str(json)
}

/// Parses and validates JSON bytes against `contracts/inventory-v1.schema.json` into a typed
/// [`InventoryDocument`].
#[cfg(feature = "schema")]
pub fn parse_and_validate_inventory_slice(
    bytes: &[u8],
) -> Result<InventoryDocument, InventoryValidationError> {
    shared_validator()?.parse_and_validate_slice(bytes)
}

/// Validates a [`serde_json::Value`] against `contracts/inventory-v1.schema.json` and
/// deserializes it into a typed [`InventoryDocument`].
#[cfg(feature = "schema")]
pub fn parse_and_validate_inventory_value(
    value: Value,
) -> Result<InventoryDocument, InventoryValidationError> {
    shared_validator()?.parse_and_validate_value(value)
}

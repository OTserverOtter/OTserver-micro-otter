//! Static value source evaluator.

use serde_json::Value;

use crate::inventory::canonicalize_json_value;

use super::SourceError;

/// Evaluates a static JSON value source, returning a canonicalized copy.
pub fn evaluate_static(value: &Value) -> Result<Value, SourceError> {
    let mut cloned = value.clone();
    canonicalize_json_value(&mut cloned);
    Ok(cloned)
}

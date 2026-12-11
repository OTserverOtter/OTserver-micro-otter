//! File-backed source evaluator with bounded read size and strict type parsing.

use std::path::Path;

use serde_json::Value;
use tokio::io::AsyncReadExt;

use crate::config::OutputType;

use super::{SourceError, parse_output_value};

/// Maximum file size (bytes) read by a file source if no smaller limit is configured.
pub const DEFAULT_MAX_FILE_BYTES: usize = 1024 * 1024;

/// Reads a UTF-8 file up to `max_bytes` and parses its contents according to `output_type`.
pub async fn evaluate_file(
    path: &Path,
    output_type: OutputType,
    max_bytes: usize,
) -> Result<Value, SourceError> {
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|e| SourceError::Io(format!("failed to open '{}': {e}", path.display())))?;

    let mut buf = Vec::new();
    let limit = max_bytes.max(1);
    file.take((limit + 1) as u64)
        .read_to_end(&mut buf)
        .await
        .map_err(|e| SourceError::Io(format!("failed to read '{}': {e}", path.display())))?;

    if buf.len() > limit {
        return Err(SourceError::OutputTooLarge { limit });
    }

    let raw = String::from_utf8(buf)
        .map_err(|e| SourceError::InvalidUtf8(format!("file '{}': {e}", path.display())))?;

    parse_output_value(&raw, output_type)
}

//! Unified source evaluator for `static`, `file`, and `command` sources.

pub mod command;
pub mod file;
pub mod static_value;

use std::sync::Arc;

use serde_json::{Number, Value};
use thiserror::Error;
use tokio::sync::Semaphore;

use crate::config::{CommandPlatform, CommandsConfig, OutputType, SourceConfig};
use crate::inventory::canonicalize_json_value;

use self::command::{CommandSpec, evaluate_command};
use self::file::{DEFAULT_MAX_FILE_BYTES, evaluate_file};
use self::static_value::evaluate_static;

/// Errors produced when evaluating a configured source.
#[derive(Debug, Error)]
pub enum SourceError {
    #[error("command sources are disabled by configuration (commands.enabled = false)")]
    CommandsDisabled,

    #[error("command source skipped: platform '{0:?}' does not match current OS")]
    PlatformMismatch(CommandPlatform),

    #[error("I/O error: {0}")]
    Io(String),

    #[error("invalid UTF-8 output: {0}")]
    InvalidUtf8(String),

    #[error("output exceeded maximum allowed size of {limit} bytes")]
    OutputTooLarge { limit: usize },

    #[error("command timed out after {timeout_ms} ms")]
    Timeout { timeout_ms: u64 },

    #[error("command execution error: {0}")]
    Execution(String),

    #[error("command exited with code {exit_code:?}: {stderr}")]
    CommandFailed {
        exit_code: Option<i32>,
        stderr: String,
    },

    #[error("failed to parse output as {expected:?}: {detail}")]
    ParseError {
        expected: OutputType,
        detail: String,
    },
}

/// Evaluates `static`, `file`, and `command` sources with shared concurrency limits.
#[derive(Debug, Clone)]
pub struct SourceEvaluator {
    commands_policy: CommandsConfig,
    command_semaphore: Arc<Semaphore>,
    max_file_bytes: usize,
}

impl SourceEvaluator {
    /// Creates a new evaluator bound to the given global `commands` policy.
    pub fn new(commands_policy: CommandsConfig) -> Self {
        let permits = commands_policy.max_concurrent.max(1);
        Self {
            commands_policy,
            command_semaphore: Arc::new(Semaphore::new(permits)),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }

    /// Evaluates a single [`SourceConfig`] and returns the resulting canonical JSON value.
    pub async fn evaluate(&self, source: &SourceConfig) -> Result<Value, SourceError> {
        match source {
            SourceConfig::Static { value } => evaluate_static(value),
            SourceConfig::File {
                path, output_type, ..
            } => evaluate_file(path, *output_type, self.max_file_bytes).await,
            SourceConfig::Command {
                platform,
                executable,
                arguments,
                shell,
                command,
                output_type,
                timeout_ms,
                max_output_bytes,
                ..
            } => {
                let spec = CommandSpec {
                    platform: *platform,
                    executable: executable.as_deref(),
                    arguments,
                    shell: *shell,
                    command: command.as_deref(),
                    output_type: *output_type,
                    timeout_ms: *timeout_ms,
                    max_output_bytes: *max_output_bytes,
                };
                evaluate_command(spec, &self.commands_policy, &self.command_semaphore).await
            }
        }
    }
}

/// Strictly parses raw text output into a JSON [`Value`] matching `output_type`.
pub fn parse_output_value(raw: &str, output_type: OutputType) -> Result<Value, SourceError> {
    let trimmed = raw.trim();
    match output_type {
        OutputType::String => Ok(Value::String(trimmed.to_string())),
        OutputType::Integer => {
            let parsed = trimmed
                .parse::<i64>()
                .map_err(|e| SourceError::ParseError {
                    expected: OutputType::Integer,
                    detail: e.to_string(),
                })?;
            Ok(Value::Number(Number::from(parsed)))
        }
        OutputType::Number => {
            let parsed = trimmed
                .parse::<f64>()
                .map_err(|e| SourceError::ParseError {
                    expected: OutputType::Number,
                    detail: e.to_string(),
                })?;
            let num = Number::from_f64(parsed).ok_or_else(|| SourceError::ParseError {
                expected: OutputType::Number,
                detail: "non-finite floating point value".to_string(),
            })?;
            Ok(Value::Number(num))
        }
        OutputType::Boolean => match trimmed.to_ascii_lowercase().as_str() {
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            other => Err(SourceError::ParseError {
                expected: OutputType::Boolean,
                detail: format!("expected 'true' or 'false', got '{other}'"),
            }),
        },
        OutputType::Object => {
            let mut val: Value =
                serde_json::from_str(trimmed).map_err(|e| SourceError::ParseError {
                    expected: OutputType::Object,
                    detail: e.to_string(),
                })?;
            if !val.is_object() {
                return Err(SourceError::ParseError {
                    expected: OutputType::Object,
                    detail: "parsed JSON value is not an object".to_string(),
                });
            }
            canonicalize_json_value(&mut val);
            Ok(val)
        }
        OutputType::Array => {
            let mut val: Value =
                serde_json::from_str(trimmed).map_err(|e| SourceError::ParseError {
                    expected: OutputType::Array,
                    detail: e.to_string(),
                })?;
            if !val.is_array() {
                return Err(SourceError::ParseError {
                    expected: OutputType::Array,
                    detail: "parsed JSON value is not an array".to_string(),
                });
            }
            canonicalize_json_value(&mut val);
            Ok(val)
        }
        OutputType::Null => {
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
                Ok(Value::Null)
            } else {
                Err(SourceError::ParseError {
                    expected: OutputType::Null,
                    detail: format!("expected empty string or 'null', got '{trimmed}'"),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CommandShell;
    use tempfile::tempdir;

    #[test]
    fn parses_all_output_types_strictly() {
        assert_eq!(
            parse_output_value("  hello \n", OutputType::String).unwrap(),
            Value::String("hello".to_string())
        );
        assert_eq!(
            parse_output_value("42\n", OutputType::Integer).unwrap(),
            serde_json::json!(42)
        );
        assert!(parse_output_value("42.5", OutputType::Integer).is_err());
        assert_eq!(
            parse_output_value("3.5\n", OutputType::Number).unwrap(),
            serde_json::json!(3.5)
        );
        assert!(parse_output_value("NaN", OutputType::Number).is_err());
        assert_eq!(
            parse_output_value("TRUE\n", OutputType::Boolean).unwrap(),
            Value::Bool(true)
        );
        assert!(parse_output_value("yes", OutputType::Boolean).is_err());
        assert_eq!(
            parse_output_value(r#"{"b":1,"a":2}"#, OutputType::Object).unwrap(),
            serde_json::json!({"a": 2, "b": 1})
        );
        assert!(parse_output_value("[1,2]", OutputType::Object).is_err());
        assert_eq!(
            parse_output_value("[1,2,3]", OutputType::Array).unwrap(),
            serde_json::json!([1, 2, 3])
        );
        assert!(parse_output_value("{}", OutputType::Array).is_err());
        assert_eq!(
            parse_output_value("null", OutputType::Null).unwrap(),
            Value::Null
        );
        assert!(parse_output_value("something", OutputType::Null).is_err());
    }

    #[test]
    fn shell_invocations_disable_profiles_and_interactivity() {
        assert_eq!(
            command::shell_invocation(CommandShell::Powershell, "Get-Date"),
            (
                "powershell",
                vec!["-NoProfile", "-NonInteractive", "-Command", "Get-Date"]
            )
        );
        assert_eq!(
            command::shell_invocation(CommandShell::Pwsh, "Get-Date"),
            (
                "pwsh",
                vec!["-NoProfile", "-NonInteractive", "-Command", "Get-Date"]
            )
        );
        assert_eq!(
            command::shell_invocation(CommandShell::Bash, "echo hi"),
            ("bash", vec!["--noprofile", "--norc", "-c", "echo hi"])
        );
        assert_eq!(
            command::shell_invocation(CommandShell::Zsh, "echo hi"),
            ("zsh", vec!["-f", "-c", "echo hi"])
        );
    }

    #[tokio::test]
    async fn evaluates_static_and_file_sources() {
        let eval = SourceEvaluator::new(CommandsConfig::default());
        let static_val = eval
            .evaluate(&SourceConfig::Static {
                value: serde_json::json!({"z": 1, "a": 2}),
            })
            .await
            .unwrap();
        assert_eq!(static_val, serde_json::json!({"a": 2, "z": 1}));

        let dir = tempdir().unwrap();
        let file_path = dir.path().join("rack.txt");
        std::fs::write(&file_path, "  rack-42 \n").unwrap();
        let file_val = eval
            .evaluate(&SourceConfig::File {
                path: file_path,
                output_type: OutputType::String,
                interval_seconds: None,
                max_stale_seconds: None,
            })
            .await
            .unwrap();
        assert_eq!(file_val, serde_json::json!("rack-42"));
    }

    #[tokio::test]
    async fn refuses_command_when_disabled() {
        let eval = SourceEvaluator::new(CommandsConfig {
            enabled: false,
            ..CommandsConfig::default()
        });
        let err = eval
            .evaluate(&SourceConfig::Command {
                platform: None,
                executable: None,
                arguments: vec![],
                shell: Some(CommandShell::Sh),
                command: Some("echo hello".to_string()),
                output_type: OutputType::String,
                interval_seconds: None,
                timeout_ms: None,
                max_output_bytes: None,
                max_stale_seconds: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, SourceError::CommandsDisabled));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn executes_command_enforces_timeout_and_output_limit() {
        let eval = SourceEvaluator::new(CommandsConfig {
            enabled: true,
            max_concurrent: 1,
            default_timeout_ms: 2000,
            max_output_bytes: 16,
        });

        // Happy path
        let val = eval
            .evaluate(&SourceConfig::Command {
                platform: Some(CommandPlatform::Linux),
                executable: None,
                arguments: vec![],
                shell: Some(CommandShell::Sh),
                command: Some("echo 123".to_string()),
                output_type: OutputType::Integer,
                interval_seconds: None,
                timeout_ms: None,
                max_output_bytes: None,
                max_stale_seconds: None,
            })
            .await
            .unwrap();
        assert_eq!(val, serde_json::json!(123));

        // Platform mismatch
        let mismatch = eval
            .evaluate(&SourceConfig::Command {
                platform: Some(CommandPlatform::Windows),
                executable: None,
                arguments: vec![],
                shell: Some(CommandShell::Sh),
                command: Some("echo hi".to_string()),
                output_type: OutputType::String,
                interval_seconds: None,
                timeout_ms: None,
                max_output_bytes: None,
                max_stale_seconds: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            mismatch,
            SourceError::PlatformMismatch(CommandPlatform::Windows)
        ));

        // Output too large
        let too_large = eval
            .evaluate(&SourceConfig::Command {
                platform: None,
                executable: None,
                arguments: vec![],
                shell: Some(CommandShell::Sh),
                command: Some("printf '0123456789abcdefghijklmnopqrstuvwxyz'".to_string()),
                output_type: OutputType::String,
                interval_seconds: None,
                timeout_ms: None,
                max_output_bytes: Some(10),
                max_stale_seconds: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            too_large,
            SourceError::OutputTooLarge { limit: 10 }
        ));

        // Timeout
        let timed_out = eval
            .evaluate(&SourceConfig::Command {
                platform: None,
                executable: None,
                arguments: vec![],
                shell: Some(CommandShell::Sh),
                command: Some("sleep 5".to_string()),
                output_type: OutputType::String,
                interval_seconds: None,
                timeout_ms: Some(100),
                max_output_bytes: None,
                max_stale_seconds: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            timed_out,
            SourceError::Timeout { timeout_ms: 100 }
        ));
    }
}

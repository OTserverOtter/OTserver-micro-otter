//! Bounded, non-interactive command source evaluator.

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Semaphore;

use crate::collectors::sanitize_error_message;
use crate::config::{CommandPlatform, CommandShell, CommandsConfig, OutputType};

use super::{SourceError, parse_output_value};

/// Parameters for executing a single command source.
#[derive(Debug, Clone)]
pub struct CommandSpec<'a> {
    pub platform: Option<CommandPlatform>,
    pub executable: Option<&'a str>,
    pub arguments: &'a [String],
    pub shell: Option<CommandShell>,
    pub command: Option<&'a str>,
    pub output_type: OutputType,
    pub timeout_ms: Option<u64>,
    pub max_output_bytes: Option<usize>,
}

/// Evaluates a command source subject to global `commands` policy, concurrency semaphore,
/// platform filter, bounded stdout size, and strict timeout with child termination.
pub async fn evaluate_command(
    spec: CommandSpec<'_>,
    policy: &CommandsConfig,
    semaphore: &Arc<Semaphore>,
) -> Result<Value, SourceError> {
    if !policy.enabled {
        return Err(SourceError::CommandsDisabled);
    }

    if let Some(platform) = spec.platform
        && !platform.matches_current_os()
    {
        return Err(SourceError::PlatformMismatch(platform));
    }

    let timeout_ms = spec.timeout_ms.unwrap_or(policy.default_timeout_ms);
    let max_output_bytes = spec
        .max_output_bytes
        .unwrap_or(policy.max_output_bytes)
        .min(policy.max_output_bytes);

    let _permit =
        semaphore.clone().acquire_owned().await.map_err(|_| {
            SourceError::Execution("command concurrency semaphore closed".to_string())
        })?;

    let mut cmd = build_command(&spec)?;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| SourceError::Execution(format!("failed to spawn command: {e}")))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| SourceError::Execution("failed to capture command stdout".to_string()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| SourceError::Execution("failed to capture command stderr".to_string()))?;

    let run_future = async move {
        let stdout_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let read_res = stdout
                .take((max_output_bytes + 1) as u64)
                .read_to_end(&mut buf)
                .await;
            read_res.map(|_| buf)
        });

        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = stderr.take(4096).read_to_end(&mut buf).await;
            buf
        });

        let stdout_bytes = stdout_task
            .await
            .map_err(|e| SourceError::Execution(format!("stdout reader task failed: {e}")))?
            .map_err(|e| SourceError::Io(format!("failed reading command stdout: {e}")))?;

        if stdout_bytes.len() > max_output_bytes {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(SourceError::OutputTooLarge {
                limit: max_output_bytes,
            });
        }

        let status = child
            .wait()
            .await
            .map_err(|e| SourceError::Execution(format!("failed waiting on command: {e}")))?;

        let stderr_bytes = stderr_task.await.unwrap_or_default();

        if !status.success() {
            let stderr_text = sanitize_error_message(&String::from_utf8_lossy(&stderr_bytes));
            return Err(SourceError::CommandFailed {
                exit_code: status.code(),
                stderr: stderr_text,
            });
        }

        let stdout_text = String::from_utf8(stdout_bytes)
            .map_err(|e| SourceError::InvalidUtf8(format!("command stdout: {e}")))?;

        parse_output_value(&stdout_text, spec.output_type)
    };

    match tokio::time::timeout(Duration::from_millis(timeout_ms), run_future).await {
        Ok(res) => res,
        Err(_) => Err(SourceError::Timeout { timeout_ms }),
    }
}

/// Constructs a `tokio::process::Command` with non-interactive / no-profile shell flags.
pub(crate) fn build_command(spec: &CommandSpec<'_>) -> Result<Command, SourceError> {
    if let Some(executable) = spec.executable {
        let mut cmd = Command::new(executable);
        cmd.args(spec.arguments);
        return Ok(cmd);
    }

    if let (Some(shell), Some(script)) = (spec.shell, spec.command) {
        let (bin, args) = shell_invocation(shell, script);
        let mut cmd = Command::new(bin);
        cmd.args(args);
        return Ok(cmd);
    }

    Err(SourceError::Execution(
        "command source requires either 'executable' or both 'shell' and 'command'".to_string(),
    ))
}

/// Maps a [`CommandShell`] and script string to its non-interactive executable + arguments.
pub fn shell_invocation(shell: CommandShell, script: &str) -> (&'static str, Vec<&str>) {
    match shell {
        CommandShell::Powershell => (
            "powershell",
            vec!["-NoProfile", "-NonInteractive", "-Command", script],
        ),
        CommandShell::Pwsh => (
            "pwsh",
            vec!["-NoProfile", "-NonInteractive", "-Command", script],
        ),
        CommandShell::Cmd => ("cmd", vec!["/D", "/C", script]),
        CommandShell::Bash => ("bash", vec!["--noprofile", "--norc", "-c", script]),
        CommandShell::Zsh => ("zsh", vec!["-f", "-c", script]),
        CommandShell::Sh => ("sh", vec!["-c", script]),
    }
}

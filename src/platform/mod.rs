//! Cross-platform backend abstractions and shared parsing/normalization helpers
//! for OTserver Micro-Otter collectors.
//!
//! Pure parsers in [`linux::parsers`] and [`windows::parsers`] are compiled on all
//! targets so unit tests can validate both Linux and Windows parsing logic regardless
//! of the host OS.

pub mod linux;
pub mod windows;

use std::process::Stdio;
use std::time::Duration;

use chrono::{DateTime, NaiveDate, SecondsFormat, TimeZone, Utc};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use uuid::Uuid;

/// Common firmware/SMBIOS placeholder strings that should be omitted rather than emitted.
const PLACEHOLDER_VALUES: &[&str] = &[
    "to be filled by o.e.m.",
    "to be filled by oem",
    "default string",
    "not specified",
    "not available",
    "none",
    "n/a",
    "unknown",
    "system manufacturer",
    "system product name",
    "system serial number",
    "system version",
    "chassis asset tag",
    "chassis serial number",
    "base board serial number",
    "invalid",
    "empty",
    "fill by oem",
    "00000000",
    "0000000000000000",
];

/// Trims a string and returns `None` if it is empty or contains only whitespace/NULs.
pub fn clean_non_empty(raw: &str) -> Option<String> {
    let trimmed = raw.trim_matches(|c: char| c.is_whitespace() || c == '\0');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Cleans a DMI/SMBIOS or registry hardware string, filtering out empty and placeholder values.
pub fn clean_dmi_value(raw: &str) -> Option<String> {
    let cleaned = clean_non_empty(raw)?;
    let lower = cleaned.to_ascii_lowercase();
    if PLACEHOLDER_VALUES.contains(&lower.as_str()) {
        return None;
    }
    // Reject strings composed entirely of spaces, dashes, underscores, zeros, or 0xFF markers
    if lower
        .chars()
        .all(|c| matches!(c, '0' | 'f' | '-' | '_' | '.' | ' '))
        && lower.len() >= 4
    {
        return None;
    }
    Some(cleaned)
}

/// Validates and normalizes an SMBIOS UUID into lowercase hyphenated RFC 4122 form.
/// Returns `None` for invalid, nil (`0000...`), or all-ones (`ffff...`) UUIDs.
pub fn normalize_uuid(raw: &str) -> Option<String> {
    let cleaned = clean_non_empty(raw)?;
    let parsed = Uuid::parse_str(&cleaned).ok()?;
    if parsed.is_nil() || parsed == Uuid::max() {
        return None;
    }
    Some(parsed.hyphenated().to_string())
}

/// Normalizes a MAC address to lowercase colon-separated hex (`aa:bb:cc:dd:ee:ff`).
/// Returns `None` for empty, malformed, or all-zero MAC addresses.
pub fn normalize_mac(raw: &str) -> Option<String> {
    let cleaned = clean_non_empty(raw)?;
    let hex_only: String = cleaned
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if hex_only.len() != 12 {
        return None;
    }
    if hex_only == "000000000000" {
        return None;
    }
    let mut out = String::with_capacity(17);
    for (i, chunk) in hex_only.as_bytes().chunks(2).enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push(chunk[0] as char);
        out.push(chunk[1] as char);
    }
    Some(out)
}

/// Normalizes common BIOS release date formats (such as `MM/DD/YYYY` from SMBIOS/DMI)
/// into ISO 8601 `YYYY-MM-DD`. Returns the trimmed input if already ISO-like or unrecognized
/// non-placeholder text.
pub fn normalize_bios_date(raw: &str) -> Option<String> {
    let cleaned = clean_dmi_value(raw)?;
    if let Ok(d) = NaiveDate::parse_from_str(&cleaned, "%Y-%m-%d") {
        return Some(d.format("%Y-%m-%d").to_string());
    }
    if let Ok(d) = NaiveDate::parse_from_str(&cleaned, "%m/%d/%Y") {
        return Some(d.format("%Y-%m-%d").to_string());
    }
    if let Ok(d) = NaiveDate::parse_from_str(&cleaned, "%Y/%m/%d") {
        return Some(d.format("%Y-%m-%d").to_string());
    }
    if let Ok(d) = NaiveDate::parse_from_str(&cleaned, "%m/%d/%y") {
        return Some(d.format("%Y-%m-%d").to_string());
    }
    Some(cleaned)
}

/// Formats a Unix epoch timestamp (seconds) as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_unix_epoch_utc(secs: i64) -> Option<String> {
    if secs <= 0 {
        return None;
    }
    Utc.timestamp_opt(secs, 0)
        .single()
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true))
}

/// Formats a `DateTime<Utc>` as canonical UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_datetime(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Parses a `YYYYMMDD` date string (common in Windows Uninstall `InstallDate`) into
/// UTC RFC 3339 midnight (`YYYY-MM-DDT00:00:00Z`).
pub fn parse_yyyymmdd_to_utc(raw: &str) -> Option<String> {
    let cleaned = clean_non_empty(raw)?;
    if cleaned.len() != 8 || !cleaned.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let date = NaiveDate::parse_from_str(&cleaned, "%Y%m%d").ok()?;
    let dt = date.and_hms_opt(0, 0, 0)?;
    Some(format_utc_datetime(Utc.from_utc_datetime(&dt)))
}

/// Percent-encodes a single PURL path/version/qualifier component per the Package URL spec.
pub fn purl_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let ch = *byte as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '~') {
            out.push(ch);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

/// Constructs a Package URL (PURL) only when all required fields (`pkg_type`, `name`, `version`)
/// are non-empty. Never guesses missing namespaces or versions.
///
/// Format: `pkg:<type>[/<namespace>]/<name>@<version>[?k=v&...]`
pub fn build_purl(
    pkg_type: &str,
    namespace: Option<&str>,
    name: &str,
    version: &str,
    qualifiers: &[(&str, &str)],
) -> Option<String> {
    let pkg_type = clean_non_empty(pkg_type)?;
    let name = clean_non_empty(name)?;
    let version = clean_non_empty(version)?;

    let mut purl = String::with_capacity(64);
    purl.push_str("pkg:");
    purl.push_str(&pkg_type.to_ascii_lowercase());
    if let Some(ns) = namespace.and_then(clean_non_empty) {
        purl.push('/');
        purl.push_str(&purl_encode(&ns.to_ascii_lowercase()));
    }
    purl.push('/');
    purl.push_str(&purl_encode(&name));
    purl.push('@');
    purl.push_str(&purl_encode(&version));

    let valid_quals: Vec<(String, String)> = qualifiers
        .iter()
        .filter_map(|(k, v)| {
            let k = clean_non_empty(k)?;
            let v = clean_non_empty(v)?;
            Some((k.to_ascii_lowercase(), purl_encode(&v)))
        })
        .collect();

    if !valid_quals.is_empty() {
        purl.push('?');
        for (idx, (k, v)) in valid_quals.iter().enumerate() {
            if idx > 0 {
                purl.push('&');
            }
            purl.push_str(k);
            purl.push('=');
            purl.push_str(v);
        }
    }

    Some(purl)
}

/// Output captured from a bounded read-only subprocess invocation.
#[derive(Debug, Clone)]
pub struct ReadonlyCommandOutput {
    pub status_code: Option<i32>,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs an external read-only command with a strict timeout and stdout/stderr byte cap.
///
/// Returns `Ok(None)` if the executable does not exist (`NotFound`), `Ok(Some(output))`
/// if it ran to completion, or `Err(reason)` on timeout, spawn failure, or output cap breach.
pub async fn run_readonly_command(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_stdout_bytes: usize,
) -> Result<Option<ReadonlyCommandOutput>, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("failed to spawn '{program}': {err}")),
    };

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| format!("failed to capture stdout for '{program}'"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| format!("failed to capture stderr for '{program}'"))?;

    const MAX_STDERR_BYTES: usize = 16 * 1024;

    let read_stdout = async move {
        let mut buf = Vec::new();
        let mut limited = stdout_pipe.take((max_stdout_bytes as u64).saturating_add(1));
        limited
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("stdout read error for '{program}': {e}"))?;
        if buf.len() > max_stdout_bytes {
            return Err(format!(
                "stdout from '{program}' exceeded {max_stdout_bytes} bytes"
            ));
        }
        Ok::<Vec<u8>, String>(buf)
    };

    let read_stderr = async move {
        let mut buf = Vec::new();
        let mut limited = stderr_pipe.take(MAX_STDERR_BYTES as u64);
        let _ = limited.read_to_end(&mut buf).await;
        buf
    };

    let wait_all = async {
        let (stdout_res, stderr_bytes, status_res) =
            tokio::join!(read_stdout, read_stderr, child.wait());
        let stdout_bytes = stdout_res?;
        let status = status_res.map_err(|e| format!("wait failed for '{program}': {e}"))?;
        Ok::<ReadonlyCommandOutput, String>(ReadonlyCommandOutput {
            status_code: status.code(),
            success: status.success(),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        })
    };

    match tokio::time::timeout(timeout, wait_all).await {
        Ok(res) => res.map(Some),
        Err(_) => {
            let _ = child.kill().await;
            Err(format!(
                "command '{program}' timed out after {} ms",
                timeout.as_millis()
            ))
        }
    }
}

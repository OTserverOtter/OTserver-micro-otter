//! Pure, side-effect-free parsers for Windows read-only Registry (`reg.exe query`)
//! and `netsh` outputs.
//!
//! Compiled on all targets so fixture-based unit tests run on both Linux and Windows.

use std::collections::BTreeMap;

use super::super::{
    clean_dmi_value, clean_non_empty, format_unix_epoch_utc, normalize_bios_date,
    parse_yyyymmdd_to_utc,
};
use crate::inventory::{FirewallInfo, FirewallProfile, SoftwareRecord};

/// Parses `reg.exe query` output into a map of `KeyPath -> (ValueName -> RawValue)`.
pub fn parse_reg_query_blocks(output: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut blocks: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current_key: Option<String> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            if line.starts_with("HKEY_") || line.starts_with("HKLM\\") || line.starts_with("HKCU\\")
            {
                let key = line.trim().to_string();
                blocks.entry(key.clone()).or_default();
                current_key = Some(key);
            }
            continue;
        }

        let Some(ref key) = current_key else {
            continue;
        };

        // Registry value lines look like:
        // "    DisplayName    REG_SZ    Mozilla Firefox"
        let trimmed = line.trim_start();
        if let Some((name, val)) = split_reg_value_line(trimmed)
            && let Some(map) = blocks.get_mut(key)
        {
            map.insert(name, val);
        }
    }

    blocks
}

fn split_reg_value_line(trimmed: &str) -> Option<(String, String)> {
    const REG_TYPES: &[&str] = &[
        "REG_EXPAND_SZ",
        "REG_MULTI_SZ",
        "REG_BINARY",
        "REG_DWORD",
        "REG_QWORD",
        "REG_NONE",
        "REG_SZ",
    ];

    for reg_type in REG_TYPES {
        let needle = format!("    {reg_type}");
        if let Some(pos) = trimmed.find(&needle) {
            let name = trimmed[..pos].trim();
            let rest = &trimmed[pos + needle.len()..];
            // Value may be empty or preceded by 4 spaces
            let val = rest.strip_prefix("    ").unwrap_or(rest).trim();
            if !name.is_empty() {
                return Some((name.to_string(), val.to_string()));
            }
        }
    }
    None
}

/// Parses a Windows `REG_DWORD` / `REG_QWORD` value (hex `0x...` or decimal).
pub fn parse_reg_dword(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// Parsed subset of `HKLM\HARDWARE\DESCRIPTION\System\BIOS`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsBiosRegInfo {
    pub system_manufacturer: Option<String>,
    pub system_product_name: Option<String>,
    pub system_sku: Option<String>,
    pub baseboard_manufacturer: Option<String>,
    pub baseboard_product: Option<String>,
    pub bios_vendor: Option<String>,
    pub bios_version: Option<String>,
    pub bios_release_date: Option<String>,
}

/// Parses `reg query HKLM\HARDWARE\DESCRIPTION\System\BIOS`.
pub fn parse_windows_bios_reg(output: &str) -> WindowsBiosRegInfo {
    let blocks = parse_reg_query_blocks(output);
    let mut info = WindowsBiosRegInfo::default();
    let Some(vals) = blocks.values().next() else {
        return info;
    };

    info.system_manufacturer = vals
        .get("SystemManufacturer")
        .and_then(|s| clean_dmi_value(s));
    info.system_product_name = vals
        .get("SystemProductName")
        .and_then(|s| clean_dmi_value(s));
    info.system_sku = vals.get("SystemSKU").and_then(|s| clean_dmi_value(s));
    info.baseboard_manufacturer = vals
        .get("BaseBoardManufacturer")
        .and_then(|s| clean_dmi_value(s));
    info.baseboard_product = vals
        .get("BaseBoardProduct")
        .and_then(|s| clean_dmi_value(s));
    info.bios_vendor = vals.get("BIOSVendor").and_then(|s| clean_dmi_value(s));
    info.bios_version = vals.get("BIOSVersion").and_then(|s| clean_dmi_value(s));
    info.bios_release_date = vals
        .get("BIOSReleaseDate")
        .and_then(|s| normalize_bios_date(s));
    info
}

/// Parsed subset of `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsOsRegInfo {
    pub product_name: Option<String>,
    pub display_version: Option<String>,
    pub edition_id: Option<String>,
    pub current_build: Option<String>,
    pub ubr: Option<String>,
    pub install_date: Option<String>,
}

/// Parses `reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"`.
pub fn parse_windows_current_version(output: &str) -> WindowsOsRegInfo {
    let blocks = parse_reg_query_blocks(output);
    let mut info = WindowsOsRegInfo::default();
    let Some(vals) = blocks.values().next() else {
        return info;
    };

    info.product_name = vals.get("ProductName").and_then(|s| clean_non_empty(s));
    info.display_version = vals
        .get("DisplayVersion")
        .and_then(|s| clean_non_empty(s))
        .or_else(|| vals.get("ReleaseId").and_then(|s| clean_non_empty(s)));
    info.edition_id = vals.get("EditionID").and_then(|s| clean_non_empty(s));
    info.current_build = vals
        .get("CurrentBuild")
        .and_then(|s| clean_non_empty(s))
        .or_else(|| {
            vals.get("CurrentBuildNumber")
                .and_then(|s| clean_non_empty(s))
        });
    info.ubr = vals
        .get("UBR")
        .and_then(|s| parse_reg_dword(s))
        .map(|n| n.to_string());
    info.install_date = vals
        .get("InstallDate")
        .and_then(|s| parse_reg_dword(s))
        .and_then(|secs| format_unix_epoch_utc(secs as i64));

    info
}

/// Parses `reg query <UninstallKey> /s` output into [`SoftwareRecord`] items.
///
/// Filters out hidden `SystemComponent=1` entries, entries with `ParentKeyName` (sub-updates),
/// and entries missing `DisplayName`. Never guesses PURLs and preserves `DisplayVersion` verbatim.
pub fn parse_windows_uninstall_blocks(
    output: &str,
    arch_hint: &str,
    hive_source: &str,
) -> Vec<SoftwareRecord> {
    let blocks = parse_reg_query_blocks(output);
    let mut records = Vec::new();

    for (key_path, vals) in blocks {
        let Some(display_name) = vals.get("DisplayName").and_then(|s| clean_non_empty(s)) else {
            continue;
        };

        // Skip internal system components and child patch entries
        if vals.get("SystemComponent").and_then(|s| parse_reg_dword(s)) == Some(1) {
            continue;
        }
        if vals
            .get("ParentKeyName")
            .and_then(|s| clean_non_empty(s))
            .is_some()
        {
            continue;
        }

        let version = vals.get("DisplayVersion").and_then(|s| clean_non_empty(s));
        let vendor = vals.get("Publisher").and_then(|s| clean_non_empty(s));
        let install_date = vals
            .get("InstallDate")
            .and_then(|s| parse_yyyymmdd_to_utc(s));

        let key_leaf = key_path.rsplit('\\').next().and_then(clean_non_empty);

        let is_msi = vals
            .get("WindowsInstaller")
            .and_then(|s| parse_reg_dword(s))
            == Some(1);
        let manager = if is_msi { "msi" } else { "registry" };

        let scope = if key_path.starts_with("HKEY_CURRENT_USER") || key_path.starts_with("HKCU\\") {
            "user"
        } else {
            "system"
        };

        records.push(SoftwareRecord {
            name: display_name,
            version,
            vendor,
            package_id: key_leaf,
            manager: Some(manager.to_string()),
            architecture: clean_non_empty(arch_hint),
            install_date,
            scope: Some(scope.to_string()),
            purl: None,
            source: clean_non_empty(hive_source),
        });
    }

    records
}

/// Parses `netsh advfirewall show allprofiles state` output into [`FirewallInfo`].
pub fn parse_windows_firewall_netsh(output: &str) -> Option<FirewallInfo> {
    let mut profiles = Vec::new();
    let mut current_profile: Option<String> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("domain profile settings") {
            current_profile = Some("domain".to_string());
        } else if lower.contains("private profile settings") {
            current_profile = Some("private".to_string());
        } else if lower.contains("public profile settings") {
            current_profile = Some("public".to_string());
        } else if lower.starts_with("state")
            && let Some(profile_name) = current_profile.take()
        {
            let state_token = line
                .split_whitespace()
                .last()
                .unwrap_or("")
                .to_ascii_lowercase();
            let enabled = match state_token.as_str() {
                "on" => Some(true),
                "off" => Some(false),
                _ => None,
            };
            profiles.push(FirewallProfile {
                name: profile_name,
                enabled,
                status: clean_non_empty(&state_token),
            });
        }
    }

    if profiles.is_empty() {
        return None;
    }

    let any_enabled = profiles.iter().any(|p| p.enabled == Some(true));
    let all_enabled = profiles.iter().all(|p| p.enabled == Some(true));
    let status = if all_enabled {
        "enabled"
    } else if any_enabled {
        "partial"
    } else {
        "disabled"
    };

    Some(FirewallInfo {
        enabled: Some(any_enabled),
        status: Some(status.to_string()),
        profiles: Some(profiles),
    })
}

//! Pure, side-effect-free parsers for Linux `/proc`, `/sys`, `/etc`, and local
//! package database files.
//!
//! Compiled on all targets so fixture-based unit tests run on both Linux and Windows.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use serde::Deserialize;

use super::super::{build_purl, clean_non_empty, format_unix_epoch_utc};
use crate::inventory::{IpAddress, SoftwareRecord};

/// Parsed representation of `/etc/os-release`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsRelease {
    pub id: Option<String>,
    pub name: Option<String>,
    pub pretty_name: Option<String>,
    pub version_id: Option<String>,
    pub version: Option<String>,
    pub build_id: Option<String>,
    pub variant: Option<String>,
    pub variant_id: Option<String>,
    pub id_like: Option<String>,
}

/// Parses `/etc/os-release` key=value lines (handling single/double quotes and escaped chars).
pub fn parse_os_release(content: &str) -> OsRelease {
    let mut out = OsRelease::default();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = unquote_os_release_value(raw_val.trim());
        let val = clean_non_empty(&val);
        match key {
            "ID" => out.id = val,
            "NAME" => out.name = val,
            "PRETTY_NAME" => out.pretty_name = val,
            "VERSION_ID" => out.version_id = val,
            "VERSION" => out.version = val,
            "BUILD_ID" => out.build_id = val,
            "VARIANT" => out.variant = val,
            "VARIANT_ID" => out.variant_id = val,
            "ID_LIKE" => out.id_like = val,
            _ => {}
        }
    }
    out
}

fn unquote_os_release_value(raw: &str) -> String {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(c);
            }
        }
        out
    } else {
        raw.to_string()
    }
}

/// Parsed subset of `/proc/cpuinfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcCpuInfo {
    pub vendor: Option<String>,
    pub model_name: Option<String>,
    pub logical_processors: u32,
    pub physical_cores: Option<u32>,
    pub has_hypervisor_flag: bool,
}

/// Parses `/proc/cpuinfo` for CPU manufacturer, model name, core/thread counts,
/// and the `hypervisor` CPUID flag.
pub fn parse_proc_cpuinfo(content: &str) -> ProcCpuInfo {
    let mut out = ProcCpuInfo::default();
    let mut current_phys_id: Option<String> = None;
    let mut current_core_id: Option<String> = None;
    let mut physical_core_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut cpu_cores_fallback: Option<u32> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            if let (Some(pid), Some(cid)) = (current_phys_id.take(), current_core_id.take()) {
                physical_core_pairs.insert((pid, cid));
            } else {
                current_phys_id = None;
                current_core_id = None;
            }
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "processor" => {
                out.logical_processors = out.logical_processors.saturating_add(1);
            }
            "vendor_id" | "CPU implementer" if out.vendor.is_none() => {
                out.vendor = normalize_cpu_vendor(val);
            }
            "model name" | "Model" | "Hardware" if out.model_name.is_none() => {
                out.model_name = clean_non_empty(val);
            }
            "physical id" => {
                current_phys_id = clean_non_empty(val);
            }
            "core id" => {
                current_core_id = clean_non_empty(val);
            }
            "cpu cores" if cpu_cores_fallback.is_none() => {
                cpu_cores_fallback = val.parse::<u32>().ok().filter(|&n| n > 0);
            }
            "flags" | "Features" if val.split_whitespace().any(|f| f == "hypervisor") => {
                out.has_hypervisor_flag = true;
            }
            _ => {}
        }
    }
    if let (Some(pid), Some(cid)) = (current_phys_id, current_core_id) {
        physical_core_pairs.insert((pid, cid));
    }

    if !physical_core_pairs.is_empty() {
        out.physical_cores = Some(physical_core_pairs.len() as u32);
    } else if cpu_cores_fallback.is_some() {
        out.physical_cores = cpu_cores_fallback;
    }

    out
}

/// Normalizes x86 CPUID vendor strings and ARM implementer IDs to readable manufacturer names.
pub fn normalize_cpu_vendor(raw: &str) -> Option<String> {
    let cleaned = clean_non_empty(raw)?;
    let normalized = match cleaned.as_str() {
        "GenuineIntel" => "Intel",
        "AuthenticAMD" => "AMD",
        "HygonGenuine" => "Hygon",
        "CentaurHauls" | "VIA VIA VIA " => "VIA",
        "0x41" => "ARM",
        "0x42" => "Broadcom",
        "0x43" => "Cavium",
        "0x4e" => "NVIDIA",
        "0x51" => "Qualcomm",
        "0x61" => "Apple",
        "0xc0" => "Ampere",
        _ => return Some(cleaned),
    };
    Some(normalized.to_string())
}

/// Parses `btime <unix_epoch_secs>` from `/proc/stat`.
pub fn parse_proc_stat_btime(content: &str) -> Option<i64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            return rest.trim().parse::<i64>().ok();
        }
    }
    None
}

/// Maps SMBIOS chassis type code (from `/sys/class/dmi/id/chassis_type`) to a canonical `asset_type`.
pub fn map_chassis_type(code: u32) -> Option<&'static str> {
    match code {
        // Desktop / Workstation
        3 | 4 | 5 | 6 | 7 | 13 | 15 | 16 | 35 | 36 => Some("workstation"),
        // Portable / Laptop / Notebook / Tablet
        8 | 9 | 10 | 11 | 12 | 14 | 30 | 31 | 32 => Some("laptop"),
        // Server / Rack / Blade / Mainframe
        17 | 23 | 25 | 28 | 29 => Some("server"),
        // Embedded / IoT
        33 | 34 => Some("embedded"),
        _ => None,
    }
}

/// Detects virtualization and hypervisor name from DMI strings, CPUID hypervisor flag,
/// and container hints.
pub fn detect_virtualization(
    sys_vendor: Option<&str>,
    product_name: Option<&str>,
    bios_vendor: Option<&str>,
    has_cpu_hypervisor_flag: bool,
    is_container: bool,
    container_runtime: Option<&str>,
) -> (Option<bool>, Option<String>) {
    if is_container {
        return (
            Some(true),
            container_runtime
                .map(ToString::to_string)
                .or_else(|| Some("container".to_string())),
        );
    }

    let combined = [sys_vendor, product_name, bios_vendor]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();

    let hypervisor = if combined.contains("vmware") {
        Some("vmware")
    } else if combined.contains("virtualbox") || combined.contains("innotek") {
        Some("virtualbox")
    } else if combined.contains("microsoft corporation") && combined.contains("virtual machine")
        || combined.contains("hyper-v")
    {
        Some("hyper-v")
    } else if combined.contains("kvm") {
        Some("kvm")
    } else if combined.contains("qemu") || combined.contains("bochs") {
        Some("qemu")
    } else if combined.contains("xen") {
        Some("xen")
    } else if combined.contains("amazon ec2") || combined.contains("aws") {
        Some("aws")
    } else if combined.contains("google compute engine") {
        Some("gcp")
    } else if combined.contains("parallels") {
        Some("parallels")
    } else if combined.contains("bhyve") {
        Some("bhyve")
    } else if combined.contains("proxmox") {
        Some("proxmox")
    } else if combined.contains("nutanix") || combined.contains("ahv") {
        Some("nutanix")
    } else if combined.contains("openstack")
        || combined.contains("ovirt")
        || combined.contains("rhev")
    {
        Some("kvm")
    } else {
        None
    };

    if let Some(hv) = hypervisor {
        (Some(true), Some(hv.to_string()))
    } else if has_cpu_hypervisor_flag {
        (Some(true), None)
    } else {
        (Some(false), None)
    }
}

/// Checks `/proc/1/cgroup` content for container runtime markers.
pub fn detect_container_from_cgroup(cgroup_content: &str) -> Option<&'static str> {
    let lower = cgroup_content.to_ascii_lowercase();
    if lower.contains("docker") {
        Some("docker")
    } else if lower.contains("kubepods") || lower.contains("containerd") {
        Some("containerd")
    } else if lower.contains("libpod") || lower.contains("podman") {
        Some("podman")
    } else if lower.contains("lxc") {
        Some("lxc")
    } else {
        None
    }
}

/// Parses IPv4 default gateways from `/proc/net/route`.
///
/// Format: `Iface Destination Gateway Flags RefCnt Use Metric Mask ...`
/// Default route has `Destination == "00000000"`, `Mask == "00000000"`, and `RTF_GATEWAY` (0x2) set.
pub fn parse_proc_net_route_gateways(content: &str) -> Vec<String> {
    let mut gateways = BTreeSet::new();
    for (idx, line) in content.lines().enumerate() {
        if idx == 0 {
            continue; // Header row
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let dest = cols[1];
        let gw_hex = cols[2];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        let mask = cols[7];

        // RTF_UP (0x1) | RTF_GATEWAY (0x2)
        if dest == "00000000"
            && mask == "00000000"
            && (flags & 0x3) == 0x3
            && let Ok(raw_u32) = u32::from_str_radix(gw_hex, 16)
        {
            let bytes = raw_u32.to_ne_bytes();
            let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
            if !ip.is_unspecified() {
                gateways.insert(ip.to_string());
            }
        }
    }
    gateways.into_iter().collect()
}

/// Parses `nameserver <ip>` lines from `/etc/resolv.conf`.
pub fn parse_resolv_conf(content: &str) -> Vec<String> {
    let mut servers = Vec::new();
    let mut seen = BTreeSet::new();
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        let line = line.split(';').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(ip_str) = parts.next()
            && let Ok(ip) = ip_str.parse::<IpAddr>()
        {
            let s = ip.to_string();
            if seen.insert(s.clone()) {
                servers.push(s);
            }
        }
    }
    servers
}

#[derive(Debug, Deserialize)]
struct IpJsonInterface {
    ifname: String,
    #[serde(default)]
    addr_info: Vec<IpJsonAddr>,
    #[serde(default)]
    linkinfo: Option<IpJsonLinkInfo>,
}

#[derive(Debug, Deserialize)]
struct IpJsonAddr {
    #[serde(default)]
    local: Option<String>,
    #[serde(default)]
    prefixlen: Option<u8>,
}

#[derive(Debug, Deserialize)]
struct IpJsonLinkInfo {
    #[serde(default)]
    info_kind: Option<String>,
    #[serde(default)]
    info_data: Option<IpJsonLinkData>,
}

#[derive(Debug, Deserialize)]
struct IpJsonLinkData {
    #[serde(default)]
    id: Option<u16>,
}

/// Parsed per-interface details from `ip -j -d addr` / `ip -j addr`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpJsonParsedInterface {
    pub addresses: Vec<IpAddress>,
    pub link_kind: Option<String>,
    pub vlan_id: Option<u16>,
}

/// Parses JSON output from `ip -j addr` (or `ip -j -d addr`).
pub fn parse_ip_json_addr(
    json_str: &str,
) -> Result<BTreeMap<String, IpJsonParsedInterface>, String> {
    let entries: Vec<IpJsonInterface> = serde_json::from_str(json_str)
        .map_err(|e| format!("failed to parse ip -j addr JSON: {e}"))?;
    let mut map = BTreeMap::new();
    for entry in entries {
        let mut addrs = Vec::new();
        for ai in entry.addr_info {
            if let (Some(ip_raw), Some(prefix)) = (ai.local, ai.prefixlen)
                && let Ok(ip) = ip_raw.parse::<IpAddr>()
                && ((ip.is_ipv4() && prefix <= 32) || (ip.is_ipv6() && prefix <= 128))
            {
                addrs.push(IpAddress {
                    ip: ip.to_string(),
                    prefix,
                });
            }
        }
        let link_kind = entry.linkinfo.as_ref().and_then(|li| li.info_kind.clone());
        let vlan_id = entry
            .linkinfo
            .as_ref()
            .filter(|li| li.info_kind.as_deref() == Some("vlan"))
            .and_then(|li| li.info_data.as_ref())
            .and_then(|d| d.id)
            .filter(|&id| id <= 4095);

        map.insert(
            entry.ifname,
            IpJsonParsedInterface {
                addresses: addrs,
                link_kind,
                vlan_id,
            },
        );
    }
    Ok(map)
}

/// Maps common PCI vendor hex IDs (e.g. `0x8086`) to manufacturer names.
pub fn pci_vendor_name(vendor_hex: &str) -> Option<String> {
    let lower = vendor_hex.trim().to_ascii_lowercase();
    let name = match lower.as_str() {
        "0x8086" => "Intel",
        "0x10de" => "NVIDIA",
        "0x1002" | "0x1022" => "AMD",
        "0x1af4" => "Red Hat / VirtIO",
        "0x15ad" => "VMware",
        "0x1234" => "QEMU / Bochs",
        "0x1414" => "Microsoft",
        "0x1013" => "Cirrus Logic",
        "0x102b" => "Matrox",
        "0x1a03" => "ASPEED",
        "0x5143" => "Qualcomm",
        _ => return clean_non_empty(vendor_hex),
    };
    Some(name.to_string())
}

/// Direct read-only parser for Debian/Ubuntu `/var/lib/dpkg/status`.
///
/// Only includes packages whose `Status:` field indicates `installed` (e.g., `install ok installed`).
/// Generates `pkg:deb/<distro>/<name>@<version>?arch=<arch>` ONLY when `distro`, `name`, and
/// `version` are all known. Preserves original version strings verbatim.
///
/// Returns `Err` if the file is non-empty and contains corrupt/unparseable stanzas (never silently
/// returns an empty `Ok(vec![])` on a corrupted database).
pub fn parse_dpkg_status(
    content: &str,
    distro_id: Option<&str>,
) -> Result<Vec<SoftwareRecord>, String> {
    let mut records = Vec::new();
    let mut saw_any_stanza = false;
    let mut saw_valid_stanza = false;

    for raw_stanza in content.split("\n\n") {
        let trimmed = raw_stanza.trim();
        if trimmed.is_empty() {
            continue;
        }
        saw_any_stanza = true;

        let mut package: Option<String> = None;
        let mut status: Option<String> = None;
        let mut version: Option<String> = None;
        let mut arch: Option<String> = None;
        let mut maintainer: Option<String> = None;
        let mut source: Option<String> = None;
        let mut current_field: Option<&str> = None;

        for line in trimmed.lines() {
            if line.starts_with(' ') || line.starts_with('\t') {
                // Continuation line for multi-line fields (e.g., Description) — ignore for our fields
                let _ = current_field;
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                return Err(format!(
                    "malformed dpkg status line (missing ':'): {}",
                    line.chars().take(60).collect::<String>()
                ));
            };
            let key = k.trim();
            let val = v.trim();
            current_field = Some(key);
            match key {
                "Package" => package = clean_non_empty(val),
                "Status" => status = clean_non_empty(val),
                "Version" => version = clean_non_empty(val),
                "Architecture" => arch = clean_non_empty(val),
                "Maintainer" => maintainer = clean_non_empty(val),
                "Source" => source = clean_non_empty(val),
                _ => {}
            }
        }

        let Some(pkg_name) = package else {
            return Err("malformed dpkg status stanza: missing Package field".to_string());
        };
        saw_valid_stanza = true;

        // Only include actively installed packages (status third token == "installed")
        let is_installed = status
            .as_deref()
            .is_some_and(|s| s.split_whitespace().last() == Some("installed"));
        if !is_installed {
            continue;
        }

        let purl = match (distro_id, version.as_deref()) {
            (Some(distro), Some(ver)) => {
                let mut quals = Vec::new();
                if let Some(a) = arch.as_deref() {
                    quals.push(("arch", a));
                }
                build_purl("deb", Some(distro), &pkg_name, ver, &quals)
            }
            _ => None,
        };

        records.push(SoftwareRecord {
            name: pkg_name.clone(),
            version,
            vendor: maintainer,
            package_id: Some(pkg_name),
            manager: Some("dpkg".to_string()),
            architecture: arch,
            install_date: None,
            scope: Some("system".to_string()),
            purl,
            source: source.or_else(|| Some("dpkg".to_string())),
        });
    }

    if saw_any_stanza && !saw_valid_stanza {
        return Err("dpkg status database contained no valid package stanzas".to_string());
    }

    Ok(records)
}

/// Parses `dpkg-query -W -f=${Package}\t${Version}\t${Architecture}\t${Maintainer}\t${Status}\n`.
pub fn parse_dpkg_query_output(
    output: &str,
    distro_id: Option<&str>,
) -> Result<Vec<SoftwareRecord>, String> {
    let mut records = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 5 {
            return Err("unexpected dpkg-query column format".to_string());
        }
        let status = cols[4].trim();
        if status.split_whitespace().last() != Some("installed") {
            continue;
        }
        let Some(name) = clean_non_empty(cols[0]) else {
            continue;
        };
        let version = clean_non_empty(cols[1]);
        let arch = clean_non_empty(cols[2]);
        let vendor = clean_non_empty(cols[3]);

        let purl = match (distro_id, version.as_deref()) {
            (Some(distro), Some(ver)) => {
                let mut quals = Vec::new();
                if let Some(a) = arch.as_deref() {
                    quals.push(("arch", a));
                }
                build_purl("deb", Some(distro), &name, ver, &quals)
            }
            _ => None,
        };

        records.push(SoftwareRecord {
            name: name.clone(),
            version,
            vendor,
            package_id: Some(name),
            manager: Some("dpkg".to_string()),
            architecture: arch,
            install_date: None,
            scope: Some("system".to_string()),
            purl,
            source: Some("dpkg".to_string()),
        });
    }
    Ok(records)
}

/// Parses tab-delimited `rpm -qa --qf '%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{VENDOR}\t%{INSTALLTIME}\n'`.
///
/// Preserves the native RPM version string (`[epoch:]version-release`) and only emits
/// `pkg:rpm/<distro>/<name>@<version>?arch=<arch>` when `distro_id` is known.
pub fn parse_rpm_qa_output(
    output: &str,
    distro_id: Option<&str>,
) -> Result<Vec<SoftwareRecord>, String> {
    let mut records = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 7 {
            return Err("unexpected rpm query output format".to_string());
        }
        let Some(name) = clean_non_empty(cols[0]) else {
            continue;
        };
        // Skip pseudo-packages like gpg-pubkey
        if name == "gpg-pubkey" {
            continue;
        }
        let epoch_raw = cols[1].trim();
        let epoch = if epoch_raw.is_empty() || epoch_raw == "(none)" {
            None
        } else {
            Some(epoch_raw)
        };
        let ver_part = clean_non_empty(cols[2]);
        let rel_part = clean_non_empty(cols[3]);
        let version = match (ver_part, rel_part) {
            (Some(v), Some(r)) => Some(match epoch {
                Some(e) => format!("{e}:{v}-{r}"),
                None => format!("{v}-{r}"),
            }),
            (Some(v), None) => Some(v),
            _ => None,
        };
        let arch = clean_non_empty(cols[4]).filter(|a| a != "(none)");
        let vendor = clean_non_empty(cols[5]).filter(|v| v != "(none)");
        let install_date = cols[6]
            .trim()
            .parse::<i64>()
            .ok()
            .and_then(format_unix_epoch_utc);

        let purl = match (distro_id, version.as_deref()) {
            (Some(distro), Some(ver)) => {
                let mut quals = Vec::new();
                if let Some(a) = arch.as_deref() {
                    quals.push(("arch", a));
                }
                build_purl("rpm", Some(distro), &name, ver, &quals)
            }
            _ => None,
        };

        records.push(SoftwareRecord {
            name: name.clone(),
            version,
            vendor,
            package_id: Some(name),
            manager: Some("rpm".to_string()),
            architecture: arch,
            install_date,
            scope: Some("system".to_string()),
            purl,
            source: Some("rpm".to_string()),
        });
    }
    Ok(records)
}

/// Direct read-only parser for Alpine `/lib/apk/db/installed`.
///
/// Each stanza is separated by a blank line, with single-letter keys (`P:` name, `V:` version,
/// `A:` arch, `m:` maintainer, `o:` origin). Generates `pkg:apk/alpine/<name>@<version>?arch=<arch>`.
pub fn parse_apk_installed(content: &str) -> Result<Vec<SoftwareRecord>, String> {
    let mut records = Vec::new();
    let mut saw_any = false;
    let mut saw_valid = false;

    for raw_stanza in content.split("\n\n") {
        let trimmed = raw_stanza.trim();
        if trimmed.is_empty() {
            continue;
        }
        saw_any = true;
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut arch: Option<String> = None;
        let mut maintainer: Option<String> = None;
        let mut origin: Option<String> = None;

        for line in trimmed.lines() {
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                return Err(format!(
                    "malformed apk database line: {}",
                    line.chars().take(60).collect::<String>()
                ));
            };
            match k {
                "P" => name = clean_non_empty(v),
                "V" => version = clean_non_empty(v),
                "A" => arch = clean_non_empty(v),
                "m" => maintainer = clean_non_empty(v),
                "o" => origin = clean_non_empty(v),
                _ => {}
            }
        }

        let Some(pkg_name) = name else {
            return Err("malformed apk stanza: missing P: package name".to_string());
        };
        saw_valid = true;

        let purl = version.as_deref().and_then(|ver| {
            let mut quals = Vec::new();
            if let Some(a) = arch.as_deref() {
                quals.push(("arch", a));
            }
            build_purl("apk", Some("alpine"), &pkg_name, ver, &quals)
        });

        records.push(SoftwareRecord {
            name: pkg_name.clone(),
            version,
            vendor: maintainer,
            package_id: Some(pkg_name),
            manager: Some("apk".to_string()),
            architecture: arch,
            install_date: None,
            scope: Some("system".to_string()),
            purl,
            source: origin.or_else(|| Some("apk".to_string())),
        });
    }

    if saw_any && !saw_valid {
        return Err("apk database contained no valid package stanzas".to_string());
    }
    Ok(records)
}

/// Direct read-only parser for a single Arch Linux `/var/lib/pacman/local/<pkg>/desc` file.
///
/// Generates `pkg:alpm/arch/<name>@<version>?arch=<arch>`.
pub fn parse_pacman_desc(content: &str) -> Result<SoftwareRecord, String> {
    let mut section: Option<&str> = None;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut arch: Option<String> = None;
    let mut packager: Option<String> = None;
    let mut install_date: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            section = None;
            continue;
        }
        if line.starts_with('%') && line.ends_with('%') && line.len() > 2 {
            section = Some(&line[1..line.len() - 1]);
            continue;
        }
        match section {
            Some("NAME") if name.is_none() => name = clean_non_empty(line),
            Some("VERSION") if version.is_none() => version = clean_non_empty(line),
            Some("ARCH") if arch.is_none() => arch = clean_non_empty(line),
            Some("PACKAGER") if packager.is_none() => packager = clean_non_empty(line),
            Some("INSTALLDATE") if install_date.is_none() => {
                install_date = line.parse::<i64>().ok().and_then(format_unix_epoch_utc);
            }
            _ => {}
        }
    }

    let pkg_name = name.ok_or_else(|| "malformed pacman desc: missing %NAME%".to_string())?;
    let purl = version.as_deref().and_then(|ver| {
        let mut quals = Vec::new();
        if let Some(a) = arch.as_deref() {
            quals.push(("arch", a));
        }
        build_purl("alpm", Some("arch"), &pkg_name, ver, &quals)
    });

    Ok(SoftwareRecord {
        name: pkg_name.clone(),
        version,
        vendor: packager,
        package_id: Some(pkg_name),
        manager: Some("pacman".to_string()),
        architecture: arch,
        install_date,
        scope: Some("system".to_string()),
        purl,
        source: Some("pacman".to_string()),
    })
}

/// Parses `snap list` tabular output (skipping the header line).
pub fn parse_snap_list(output: &str) -> Vec<SoftwareRecord> {
    let mut records = Vec::new();
    for (idx, line) in output.lines().enumerate() {
        if idx == 0 && line.starts_with("Name") {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Some(name) = clean_non_empty(cols[0]) else {
            continue;
        };
        let version = clean_non_empty(cols[1]);
        let publisher = cols.get(4).and_then(|s| clean_non_empty(s));
        records.push(SoftwareRecord {
            name: name.clone(),
            version,
            vendor: publisher,
            package_id: Some(name),
            manager: Some("snap".to_string()),
            architecture: None,
            install_date: None,
            scope: Some("system".to_string()),
            purl: None,
            source: Some("snap".to_string()),
        });
    }
    records
}

/// Parses `flatpak list --columns=application,version,arch,origin,installation` output.
pub fn parse_flatpak_list(output: &str) -> Vec<SoftwareRecord> {
    let mut records = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        let Some(app_id) = cols.first().and_then(|s| clean_non_empty(s)) else {
            continue;
        };
        let version = cols.get(1).and_then(|s| clean_non_empty(s));
        let arch = cols.get(2).and_then(|s| clean_non_empty(s));
        let origin = cols.get(3).and_then(|s| clean_non_empty(s));
        let scope = cols.get(4).and_then(|s| {
            let s = s.trim().to_ascii_lowercase();
            if s.starts_with("user") {
                Some("user".to_string())
            } else if s.starts_with("system") {
                Some("system".to_string())
            } else {
                None
            }
        });
        records.push(SoftwareRecord {
            name: app_id.clone(),
            version,
            vendor: None,
            package_id: Some(app_id),
            manager: Some("flatpak".to_string()),
            architecture: arch,
            install_date: None,
            scope,
            purl: None,
            source: origin.or_else(|| Some("flatpak".to_string())),
        });
    }
    records
}

/// Parses `ufw status` output into `(enabled, status_label)`.
pub fn parse_ufw_status(output: &str) -> Option<(bool, String)> {
    for line in output.lines() {
        let lower = line.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("status:") {
            let state = rest.trim();
            if state == "active" {
                return Some((true, "active (ufw)".to_string()));
            } else if state == "inactive" {
                return Some((false, "inactive (ufw)".to_string()));
            }
        }
    }
    None
}

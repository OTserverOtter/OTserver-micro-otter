//! Windows platform collector implementations using `sysinfo` and read-only
//! Registry (`reg.exe query`) / `netsh.exe` queries.
//!
//! NEVER queries WMI `Win32_Product` (which triggers MSI consistency repairs).

pub mod parsers;

#[cfg(target_os = "windows")]
use std::time::Duration;

#[cfg(target_os = "windows")]
use sysinfo::{Networks, System};

#[cfg(target_os = "windows")]
use super::linux::parsers::{detect_virtualization, normalize_cpu_vendor};
#[cfg(target_os = "windows")]
use super::{clean_non_empty, format_unix_epoch_utc, normalize_mac, run_readonly_command};
#[cfg(target_os = "windows")]
use crate::collectors::{CollectorError, CollectorOutput, CollectorPayload};
#[cfg(target_os = "windows")]
use crate::inventory::{
    BiosInfo, CpuInfo, HardwareInfo, IdentityInfo, IpAddress, MotherboardInfo, NetworkInfo,
    NetworkInterface, OsFamily, OsInfo, SecurityInfo, SoftwareRecord, sort_software_records,
};

#[cfg(target_os = "windows")]
use self::parsers::{
    parse_reg_dword, parse_reg_query_blocks, parse_windows_bios_reg, parse_windows_current_version,
    parse_windows_firewall_netsh, parse_windows_uninstall_blocks,
};

#[cfg(target_os = "windows")]
async fn query_bios_reg() -> parsers::WindowsBiosRegInfo {
    match run_readonly_command(
        "reg.exe",
        &["query", r"HKLM\HARDWARE\DESCRIPTION\System\BIOS"],
        Duration::from_secs(5),
        256 * 1024,
    )
    .await
    {
        Ok(Some(out)) if out.success => parse_windows_bios_reg(&out.stdout),
        _ => parsers::WindowsBiosRegInfo::default(),
    }
}

/// Collects host identity, BIOS/SMBIOS registry metadata, and virtualization hints on Windows.
#[cfg(target_os = "windows")]
pub async fn collect_identity() -> Result<CollectorOutput, CollectorError> {
    let bios = query_bios_reg().await;

    let raw_host = System::host_name().and_then(|s| clean_non_empty(&s));
    let dns_domain = std::env::var("USERDNSDOMAIN")
        .ok()
        .and_then(|s| clean_non_empty(&s));
    let fqdn = match (&raw_host, &dns_domain) {
        (Some(h), Some(d)) if !h.contains('.') => Some(format!("{h}.{}", d.to_ascii_lowercase())),
        (Some(h), _) if h.contains('.') => Some(h.clone()),
        _ => None,
    };
    let hostname = raw_host.map(|h| h.split('.').next().unwrap_or(&h).to_string());

    let (virtualized, hypervisor) = detect_virtualization(
        bios.system_manufacturer.as_deref(),
        bios.system_product_name.as_deref(),
        bios.bios_vendor.as_deref(),
        false,
        false,
        None,
    );

    let asset_type = if virtualized == Some(true) {
        Some("virtual_machine".to_string())
    } else {
        None
    };

    let info = IdentityInfo {
        hostname,
        fqdn,
        manufacturer: bios.system_manufacturer,
        model: bios.system_product_name,
        serial_number: None,
        smbios_uuid: None,
        sku: bios.system_sku,
        asset_tag: None,
        asset_type,
        virtualized,
        hypervisor,
    };

    Ok(CollectorOutput::ok(CollectorPayload::Identity(info)))
}

/// Collects CPU, memory, motherboard, and BIOS hardware metadata on Windows.
#[cfg(target_os = "windows")]
pub async fn collect_hardware() -> Result<CollectorOutput, CollectorError> {
    let bios_reg = query_bios_reg().await;

    let (cpu, memory_bytes) = tokio::task::spawn_blocking(|| {
        let mut sys = System::new();
        sys.refresh_cpu_list(sysinfo::CpuRefreshKind::nothing());
        sys.refresh_memory_specifics(sysinfo::MemoryRefreshKind::nothing().with_ram());

        let first = sys.cpus().first();
        let cpu = CpuInfo {
            manufacturer: first.map(|c| c.vendor_id()).and_then(normalize_cpu_vendor),
            model: first.and_then(|c| clean_non_empty(c.brand())),
            architecture: Some(std::env::consts::ARCH.to_string()),
            cores: sys.physical_core_count().map(|n| n as u32),
            threads: {
                let n = sys.cpus().len() as u32;
                (n > 0).then_some(n)
            },
        };
        let total_mem = sys.total_memory();
        (Some(cpu), (total_mem > 0).then_some(total_mem))
    })
    .await
    .map_err(|e| CollectorError::failed(format!("hardware task join error: {e}")))?;

    let motherboard =
        if bios_reg.baseboard_manufacturer.is_some() || bios_reg.baseboard_product.is_some() {
            Some(MotherboardInfo {
                manufacturer: bios_reg.baseboard_manufacturer,
                model: bios_reg.baseboard_product,
                serial_number: None,
            })
        } else {
            None
        };

    let bios = if bios_reg.bios_vendor.is_some()
        || bios_reg.bios_version.is_some()
        || bios_reg.bios_release_date.is_some()
    {
        Some(BiosInfo {
            manufacturer: bios_reg.bios_vendor,
            version: bios_reg.bios_version,
            release_date: bios_reg.bios_release_date,
        })
    } else {
        None
    };

    let mut hw = HardwareInfo {
        cpu,
        memory_bytes,
        memory_modules: None,
        motherboard,
        bios,
        storage: None,
        graphics: None,
        tpm: None,
    };
    hw.normalize();

    Ok(CollectorOutput::ok(CollectorPayload::Hardware(hw)))
}

/// Collects operating system metadata from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`.
#[cfg(target_os = "windows")]
pub async fn collect_os() -> Result<CollectorOutput, CollectorError> {
    let reg_os = match run_readonly_command(
        "reg.exe",
        &[
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        ],
        Duration::from_secs(5),
        256 * 1024,
    )
    .await
    {
        Ok(Some(out)) if out.success => parse_windows_current_version(&out.stdout),
        _ => parsers::WindowsOsRegInfo::default(),
    };

    let last_boot_time = {
        let bt = System::boot_time();
        (bt > 0)
            .then_some(bt as i64)
            .and_then(format_unix_epoch_utc)
    };

    let info = OsInfo {
        family: Some(OsFamily::Windows),
        name: reg_os.product_name.or_else(System::long_os_version),
        distribution: Some("windows".to_string()),
        edition: reg_os.edition_id,
        version: reg_os.display_version.or_else(System::os_version),
        build: reg_os.current_build,
        revision: reg_os.ubr,
        kernel_version: System::kernel_version(),
        architecture: Some(std::env::consts::ARCH.to_string()),
        install_date: reg_os.install_date,
        last_boot_time,
    };

    Ok(CollectorOutput::ok(CollectorPayload::Os(info)))
}

/// Collects network interfaces on Windows via `sysinfo::Networks` (read-only).
#[cfg(target_os = "windows")]
pub async fn collect_network() -> Result<CollectorOutput, CollectorError> {
    tokio::task::spawn_blocking(|| {
        let networks = Networks::new_with_refreshed_list();
        let mut interfaces = Vec::new();
        for (name, data) in &networks {
            let mac = normalize_mac(&data.mac_address().to_string());
            let addresses: Vec<IpAddress> = data
                .ip_networks()
                .iter()
                .map(|net| IpAddress {
                    ip: net.addr.to_string(),
                    prefix: net.prefix,
                })
                .collect();

            interfaces.push(NetworkInterface {
                name: name.clone(),
                description: None,
                interface_type: None,
                mac,
                addresses,
                status: None,
                is_virtual: None,
                speed_mbps: None,
                vlan_id: None,
            });
        }

        let mut info = NetworkInfo {
            interfaces,
            default_gateways: None,
            dns_servers: None,
        };
        info.normalize();
        Ok(CollectorOutput::ok(CollectorPayload::Network(info)))
    })
    .await
    .map_err(|e| CollectorError::failed(format!("network task join error: {e}")))?
}

/// Collects installed software from 64-bit and 32-bit HKLM Uninstall registry keys (read-only).
/// NEVER queries WMI `Win32_Product`.
#[cfg(target_os = "windows")]
pub async fn collect_software() -> Result<CollectorOutput, CollectorError> {
    let mut records: Vec<SoftwareRecord> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    let hives: &[(&str, &str, &str)] = &[
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "x86_64",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            "x86",
            "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
    ];

    for &(key, arch_hint, source) in hives {
        match run_readonly_command(
            "reg.exe",
            &["query", key, "/s"],
            Duration::from_secs(15),
            32 * 1024 * 1024,
        )
        .await
        {
            Ok(Some(out)) if out.success => {
                records.extend(parse_windows_uninstall_blocks(
                    &out.stdout,
                    arch_hint,
                    source,
                ));
            }
            Ok(Some(out)) => {
                errors.push(format!(
                    "reg query {key} failed (exit {:?})",
                    out.status_code
                ));
            }
            Ok(None) => errors.push("reg.exe not found".to_string()),
            Err(e) => errors.push(format!("reg query {key}: {e}")),
        }
    }

    if !errors.is_empty() && records.is_empty() {
        return Err(CollectorError::failed(errors.join("; ")));
    }

    sort_software_records(&mut records);

    if !errors.is_empty() {
        return Ok(CollectorOutput::partial(
            CollectorPayload::Software(records),
            errors.join("; "),
        ));
    }

    Ok(CollectorOutput::ok(CollectorPayload::Software(records)))
}

/// Collects read-only host security posture on Windows (Secure Boot registry, Firewall profiles).
#[cfg(target_os = "windows")]
pub async fn collect_security() -> Result<CollectorOutput, CollectorError> {
    let secure_boot = match run_readonly_command(
        "reg.exe",
        &[
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State",
            "/v",
            "UEFISecureBootEnabled",
        ],
        Duration::from_secs(3),
        16 * 1024,
    )
    .await
    {
        Ok(Some(out)) if out.success => {
            let blocks = parse_reg_query_blocks(&out.stdout);
            blocks
                .values()
                .next()
                .and_then(|vals| vals.get("UEFISecureBootEnabled"))
                .and_then(|v| parse_reg_dword(v))
                .map(|v| v == 1)
        }
        _ => None,
    };

    let firewall = match run_readonly_command(
        "netsh.exe",
        &["advfirewall", "show", "allprofiles", "state"],
        Duration::from_secs(5),
        64 * 1024,
    )
    .await
    {
        Ok(Some(out)) if out.success => parse_windows_firewall_netsh(&out.stdout),
        _ => None,
    };

    let mut info = SecurityInfo {
        secure_boot,
        tpm: None,
        firewall,
        disk_encryption: None,
        security_software: None,
        os_updates: None,
    };
    info.normalize();

    Ok(CollectorOutput::ok(CollectorPayload::Security(info)))
}

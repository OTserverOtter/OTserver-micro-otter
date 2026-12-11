//! Linux platform collector implementations (read-only `/sys`, `/proc`, `/etc`,
//! local package databases, and bounded read-only CLI fallbacks).

pub mod parsers;

#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::time::{Duration, UNIX_EPOCH};

#[cfg(target_os = "linux")]
use chrono::{DateTime, Utc};
#[cfg(target_os = "linux")]
use sysinfo::{Networks, System};

#[cfg(target_os = "linux")]
use super::{
    clean_dmi_value, clean_non_empty, format_unix_epoch_utc, format_utc_datetime,
    normalize_bios_date, normalize_mac, normalize_uuid, run_readonly_command,
};
#[cfg(target_os = "linux")]
use crate::collectors::{CollectorError, CollectorOutput, CollectorPayload};
#[cfg(target_os = "linux")]
use crate::inventory::{
    BiosInfo, CpuInfo, DiskEncryptionInfo, DiskEncryptionVolume, FirewallInfo, GraphicsAdapter,
    HardwareInfo, IdentityInfo, IpAddress, MotherboardInfo, NetworkInfo, NetworkInterface,
    OsFamily, OsInfo, OsUpdatesInfo, SecurityInfo, SecuritySoftwareRecord, SoftwareRecord,
    StorageDevice, TpmInfo, sort_software_records,
};

#[cfg(target_os = "linux")]
use self::parsers::{
    detect_container_from_cgroup, detect_virtualization, map_chassis_type, parse_apk_installed,
    parse_dpkg_query_output, parse_dpkg_status, parse_flatpak_list, parse_ip_json_addr,
    parse_os_release, parse_pacman_desc, parse_proc_cpuinfo, parse_proc_net_route_gateways,
    parse_proc_stat_btime, parse_resolv_conf, parse_rpm_qa_output, parse_snap_list,
    parse_ufw_status, pci_vendor_name,
};

#[cfg(target_os = "linux")]
fn read_trimmed_file(path: &str) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| clean_non_empty(&s))
}

#[cfg(target_os = "linux")]
fn read_dmi_field(field: &str) -> Option<String> {
    let path = format!("/sys/class/dmi/id/{field}");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| clean_dmi_value(&s))
}

#[cfg(target_os = "linux")]
fn read_dmi_raw(field: &str) -> Option<String> {
    let path = format!("/sys/class/dmi/id/{field}");
    read_trimmed_file(&path)
}

#[cfg(target_os = "linux")]
fn read_os_release() -> Option<parsers::OsRelease> {
    let raw = fs::read_to_string("/etc/os-release")
        .or_else(|_| fs::read_to_string("/usr/lib/os-release"))
        .ok()?;
    Some(parse_os_release(&raw))
}

#[cfg(target_os = "linux")]
fn collect_tpm_info() -> Option<TpmInfo> {
    let tpm_dir = Path::new("/sys/class/tpm/tpm0");
    if !tpm_dir.exists() {
        if Path::new("/dev/tpm0").exists() || Path::new("/dev/tpmrm0").exists() {
            return Some(TpmInfo {
                present: Some(true),
                enabled: Some(true),
                version: None,
                manufacturer: None,
            });
        }
        return Some(TpmInfo {
            present: Some(false),
            enabled: Some(false),
            version: None,
            manufacturer: None,
        });
    }

    let major = read_trimmed_file("/sys/class/tpm/tpm0/tpm_version_major");
    let version = match major.as_deref() {
        Some("2") => Some("2.0".to_string()),
        Some("1") => Some("1.2".to_string()),
        Some(other) => Some(other.to_string()),
        None => None,
    };

    let enabled = match read_trimmed_file("/sys/class/tpm/tpm0/device/enabled").as_deref() {
        Some("0") => Some(false),
        Some("1") => Some(true),
        _ => Some(true),
    };

    let manufacturer = read_trimmed_file("/sys/class/tpm/tpm0/device/description")
        .or_else(|| read_trimmed_file("/sys/class/tpm/tpm0/device/id"));

    Some(TpmInfo {
        present: Some(true),
        enabled,
        version,
        manufacturer,
    })
}

/// Collects host identity, DMI/SMBIOS metadata, and virtualization/hypervisor hints on Linux.
#[cfg(target_os = "linux")]
pub async fn collect_identity() -> Result<CollectorOutput, CollectorError> {
    tokio::task::spawn_blocking(collect_identity_sync)
        .await
        .map_err(|e| CollectorError::failed(format!("identity task join error: {e}")))?
}

#[cfg(target_os = "linux")]
fn collect_identity_sync() -> Result<CollectorOutput, CollectorError> {
    let raw_hostname = read_trimmed_file("/proc/sys/kernel/hostname")
        .or_else(|| read_trimmed_file("/etc/hostname"))
        .or_else(System::host_name);

    let (hostname, mut fqdn) = match raw_hostname {
        Some(h) if h.contains('.') => {
            let short = h.split('.').next().map(ToString::to_string);
            (short, Some(h))
        }
        other => (other, None),
    };

    if fqdn.is_none()
        && let Some(ref short) = hostname
        && let Ok(hosts) = fs::read_to_string("/etc/hosts")
    {
        for line in hosts.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let mut cols = line.split_whitespace();
            let _ip = cols.next();
            for name in cols {
                if name.starts_with(short.as_str())
                    && name.as_bytes().get(short.len()) == Some(&b'.')
                {
                    fqdn = Some(name.to_string());
                    break;
                }
            }
            if fqdn.is_some() {
                break;
            }
        }
    }

    let manufacturer = read_dmi_field("sys_vendor");
    let model = read_dmi_field("product_name");
    let serial_number = read_dmi_field("product_serial");
    let smbios_uuid = read_dmi_raw("product_uuid").and_then(|u| normalize_uuid(&u));
    let sku = read_dmi_field("product_sku");
    let asset_tag = read_dmi_field("chassis_asset_tag");
    let bios_vendor = read_dmi_field("bios_vendor");

    let cpu_has_hv = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .is_some_and(|c| parse_proc_cpuinfo(&c).has_hypervisor_flag);

    let mut is_container = false;
    let mut container_runtime: Option<&str> = None;
    if Path::new("/.dockerenv").exists() {
        is_container = true;
        container_runtime = Some("docker");
    } else if Path::new("/run/.containerenv").exists() {
        is_container = true;
        container_runtime = Some("podman");
    } else if let Ok(cgroup) = fs::read_to_string("/proc/1/cgroup")
        && let Some(rt) = detect_container_from_cgroup(&cgroup)
    {
        is_container = true;
        container_runtime = Some(rt);
    }

    let (virtualized, hypervisor) = detect_virtualization(
        manufacturer.as_deref(),
        model.as_deref(),
        bios_vendor.as_deref(),
        cpu_has_hv,
        is_container,
        container_runtime,
    );

    let asset_type = if is_container {
        Some("container".to_string())
    } else if virtualized == Some(true) {
        Some("virtual_machine".to_string())
    } else {
        read_dmi_raw("chassis_type")
            .and_then(|s| s.parse::<u32>().ok())
            .and_then(map_chassis_type)
            .map(ToString::to_string)
    };

    let info = IdentityInfo {
        hostname,
        fqdn,
        manufacturer,
        model,
        serial_number,
        smbios_uuid,
        sku,
        asset_tag,
        asset_type,
        virtualized,
        hypervisor,
    };

    Ok(CollectorOutput::ok(CollectorPayload::Identity(info)))
}

/// Collects CPU, memory, motherboard, BIOS, storage, graphics, and TPM inventory on Linux.
#[cfg(target_os = "linux")]
pub async fn collect_hardware() -> Result<CollectorOutput, CollectorError> {
    tokio::task::spawn_blocking(collect_hardware_sync)
        .await
        .map_err(|e| CollectorError::failed(format!("hardware task join error: {e}")))?
}

#[cfg(target_os = "linux")]
fn collect_hardware_sync() -> Result<CollectorOutput, CollectorError> {
    let mut sys = System::new();
    sys.refresh_cpu_list(sysinfo::CpuRefreshKind::nothing());
    sys.refresh_memory_specifics(sysinfo::MemoryRefreshKind::nothing().with_ram());

    let proc_cpu = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .map(|raw| parse_proc_cpuinfo(&raw))
        .unwrap_or_default();

    let first_cpu = sys.cpus().first();
    let cpu_manufacturer = proc_cpu.vendor.or_else(|| {
        first_cpu
            .map(|c| c.vendor_id())
            .and_then(parsers::normalize_cpu_vendor)
    });
    let cpu_model = proc_cpu
        .model_name
        .or_else(|| first_cpu.and_then(|c| clean_non_empty(c.brand())));

    let threads = if proc_cpu.logical_processors > 0 {
        Some(proc_cpu.logical_processors)
    } else {
        let count = sys.cpus().len() as u32;
        (count > 0).then_some(count)
    };
    let cores = proc_cpu
        .physical_cores
        .or_else(|| sys.physical_core_count().map(|n| n as u32));

    let cpu = Some(CpuInfo {
        manufacturer: cpu_manufacturer,
        model: cpu_model,
        architecture: Some(std::env::consts::ARCH.to_string()),
        cores,
        threads,
    });

    let total_mem = sys.total_memory();
    let memory_bytes = (total_mem > 0).then_some(total_mem);

    let mb_vendor = read_dmi_field("board_vendor");
    let mb_model = read_dmi_field("board_name");
    let mb_serial = read_dmi_field("board_serial");
    let motherboard = if mb_vendor.is_some() || mb_model.is_some() || mb_serial.is_some() {
        Some(MotherboardInfo {
            manufacturer: mb_vendor,
            model: mb_model,
            serial_number: mb_serial,
        })
    } else {
        None
    };

    let bios_vendor = read_dmi_field("bios_vendor");
    let bios_version = read_dmi_field("bios_version");
    let bios_date = read_dmi_raw("bios_date").and_then(|d| normalize_bios_date(&d));
    let bios = if bios_vendor.is_some() || bios_version.is_some() || bios_date.is_some() {
        Some(BiosInfo {
            manufacturer: bios_vendor,
            version: bios_version,
            release_date: bios_date,
        })
    } else {
        None
    };

    let storage = collect_linux_storage();
    let graphics = collect_linux_graphics();
    let tpm = collect_tpm_info();

    let mut hw = HardwareInfo {
        cpu,
        memory_bytes,
        memory_modules: None,
        motherboard,
        bios,
        storage: (!storage.is_empty()).then_some(storage),
        graphics: (!graphics.is_empty()).then_some(graphics),
        tpm,
    };
    hw.normalize();

    Ok(CollectorOutput::ok(CollectorPayload::Hardware(hw)))
}

#[cfg(target_os = "linux")]
fn collect_linux_storage() -> Vec<StorageDevice> {
    let mut devices = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/block") else {
        return devices;
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("loop")
            || name.starts_with("ram")
            || name.starts_with("zram")
            || name.starts_with("dm-")
            || name.starts_with("md")
            || name.starts_with("sr")
            || name.starts_with("fd")
            || name.starts_with("nbd")
        {
            continue;
        }

        let base = entry.path();
        let sectors = fs::read_to_string(base.join("size"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        if sectors == 0 {
            continue;
        }
        let capacity_bytes = sectors.checked_mul(512);

        let model = fs::read_to_string(base.join("device/model"))
            .ok()
            .and_then(|s| clean_dmi_value(&s));
        let manufacturer = fs::read_to_string(base.join("device/vendor"))
            .ok()
            .and_then(|s| clean_dmi_value(&s));
        let serial_number = fs::read_to_string(base.join("device/serial"))
            .ok()
            .and_then(|s| clean_dmi_value(&s));

        let storage_type = if name.starts_with("nvme") {
            Some("nvme".to_string())
        } else if name.starts_with("vd") || name.starts_with("xvd") {
            Some("virtual".to_string())
        } else {
            match fs::read_to_string(base.join("queue/rotational"))
                .ok()
                .as_deref()
                .map(str::trim)
            {
                Some("0") => Some("ssd".to_string()),
                Some("1") => Some("hdd".to_string()),
                _ => None,
            }
        };

        devices.push(StorageDevice {
            device: Some(format!("/dev/{name}")),
            manufacturer,
            model,
            serial_number,
            storage_type,
            capacity_bytes,
        });
    }

    devices
}

#[cfg(target_os = "linux")]
fn collect_linux_graphics() -> Vec<GraphicsAdapter> {
    let mut adapters = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/drm") else {
        return adapters;
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        // Only primary cards (card0, card1...), skip connectors like card0-DP-1 and renderD128
        if !name.starts_with("card") || name.contains('-') {
            continue;
        }
        let dev_dir = entry.path().join("device");
        if !dev_dir.exists() {
            continue;
        }

        // Verify PCI display class (0x03xxxx) if class file exists
        if let Ok(class_raw) = fs::read_to_string(dev_dir.join("class")) {
            let trimmed = class_raw.trim().to_ascii_lowercase();
            if !trimmed.starts_with("0x03") {
                continue;
            }
        }

        let vendor_hex = fs::read_to_string(dev_dir.join("vendor"))
            .ok()
            .and_then(|s| clean_non_empty(&s));
        let device_hex = fs::read_to_string(dev_dir.join("device"))
            .ok()
            .and_then(|s| clean_non_empty(&s));
        let manufacturer = vendor_hex.as_deref().and_then(pci_vendor_name);
        let model = fs::read_to_string(dev_dir.join("product_name"))
            .ok()
            .and_then(|s| clean_dmi_value(&s))
            .or_else(|| {
                device_hex.map(|dev| match &vendor_hex {
                    Some(v) => format!("PCI {v}:{dev}"),
                    None => format!("PCI {dev}"),
                })
            });
        let memory_bytes = fs::read_to_string(dev_dir.join("mem_info_vram_total"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&b| b > 0);

        if manufacturer.is_some() || model.is_some() || memory_bytes.is_some() {
            adapters.push(GraphicsAdapter {
                manufacturer,
                model,
                memory_bytes,
            });
        }
    }

    adapters
}

/// Collects operating system metadata on Linux.
#[cfg(target_os = "linux")]
pub async fn collect_os() -> Result<CollectorOutput, CollectorError> {
    tokio::task::spawn_blocking(collect_os_sync)
        .await
        .map_err(|e| CollectorError::failed(format!("os task join error: {e}")))?
}

#[cfg(target_os = "linux")]
fn collect_os_sync() -> Result<CollectorOutput, CollectorError> {
    let os_rel = read_os_release().unwrap_or_default();

    let name = os_rel
        .pretty_name
        .or(os_rel.name)
        .or_else(System::long_os_version)
        .or_else(System::name);
    let distribution = os_rel
        .id
        .or_else(|| clean_non_empty(&System::distribution_id()));
    let edition = os_rel.variant.or(os_rel.variant_id);
    let version = os_rel
        .version_id
        .or(os_rel.version)
        .or_else(System::os_version);
    let build = os_rel.build_id;
    let kernel_version =
        read_trimmed_file("/proc/sys/kernel/osrelease").or_else(System::kernel_version);
    let architecture = Some(std::env::consts::ARCH.to_string());

    let last_boot_time = fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|raw| parse_proc_stat_btime(&raw))
        .and_then(format_unix_epoch_utc)
        .or_else(|| {
            let bt = System::boot_time();
            (bt > 0)
                .then_some(bt as i64)
                .and_then(format_unix_epoch_utc)
        });

    let info = OsInfo {
        family: Some(OsFamily::Linux),
        name,
        distribution,
        edition,
        version,
        build,
        revision: None,
        kernel_version,
        architecture,
        install_date: None,
        last_boot_time,
    };

    Ok(CollectorOutput::ok(CollectorPayload::Os(info)))
}

/// Collects network interfaces, CIDR addresses, default gateways, and DNS resolvers on Linux.
#[cfg(target_os = "linux")]
pub async fn collect_network() -> Result<CollectorOutput, CollectorError> {
    // Try `ip -j -d addr` first for accurate IPv4/IPv6 CIDR prefixes and link kinds/VLANs.
    let ip_json_map = match run_readonly_command(
        "ip",
        &["-j", "-d", "addr"],
        Duration::from_secs(3),
        2 * 1024 * 1024,
    )
    .await
    {
        Ok(Some(out)) if out.success => parse_ip_json_addr(&out.stdout).ok(),
        _ => match run_readonly_command(
            "ip",
            &["-j", "addr"],
            Duration::from_secs(3),
            2 * 1024 * 1024,
        )
        .await
        {
            Ok(Some(out)) if out.success => parse_ip_json_addr(&out.stdout).ok(),
            _ => None,
        },
    };

    tokio::task::spawn_blocking(move || collect_network_sync(ip_json_map))
        .await
        .map_err(|e| CollectorError::failed(format!("network task join error: {e}")))?
}

#[cfg(target_os = "linux")]
fn collect_network_sync(
    ip_json_map: Option<BTreeMap<String, parsers::IpJsonParsedInterface>>,
) -> Result<CollectorOutput, CollectorError> {
    // Fallback address map via sysinfo::Networks when `ip` is not available
    let sysinfo_addrs: BTreeMap<String, Vec<IpAddress>> = if ip_json_map.is_none() {
        let networks = Networks::new_with_refreshed_list();
        let mut map = BTreeMap::new();
        for (name, data) in &networks {
            let addrs: Vec<IpAddress> = data
                .ip_networks()
                .iter()
                .map(|net| IpAddress {
                    ip: net.addr.to_string(),
                    prefix: net.prefix,
                })
                .collect();
            map.insert(name.clone(), addrs);
        }
        map
    } else {
        BTreeMap::new()
    };

    let mut interfaces = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return Err(CollectorError::failed("unable to read /sys/class/net"));
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let base = entry.path();

        let mac = fs::read_to_string(base.join("address"))
            .ok()
            .and_then(|s| normalize_mac(&s));

        let status = fs::read_to_string(base.join("operstate"))
            .ok()
            .and_then(|s| clean_non_empty(&s))
            .map(|s| s.to_ascii_lowercase());

        let speed_mbps = fs::read_to_string(base.join("speed"))
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v as u64);

        let is_virtual = !base.join("device").exists();

        let arphrd_type = fs::read_to_string(base.join("type"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());

        let ip_entry = ip_json_map.as_ref().and_then(|m| m.get(&name));
        let link_kind = ip_entry.and_then(|e| e.link_kind.as_deref());
        let vlan_id = ip_entry.and_then(|e| e.vlan_id);

        let interface_type = if arphrd_type == Some(772) || name == "lo" {
            Some("loopback".to_string())
        } else if base.join("wireless").exists() || base.join("phy80211").exists() {
            Some("wifi".to_string())
        } else if base.join("bridge").exists() || link_kind == Some("bridge") {
            Some("bridge".to_string())
        } else if matches!(
            link_kind,
            Some("tun" | "tap" | "wireguard" | "sit" | "ipip" | "gre")
        ) {
            Some("tunnel".to_string())
        } else if link_kind == Some("vlan") {
            Some("vlan".to_string())
        } else if is_virtual {
            Some("virtual".to_string())
        } else if arphrd_type == Some(1) {
            Some("ethernet".to_string())
        } else {
            None
        };

        let addresses = ip_entry
            .map(|e| e.addresses.clone())
            .or_else(|| sysinfo_addrs.get(&name).cloned())
            .unwrap_or_default();

        interfaces.push(NetworkInterface {
            name,
            description: None,
            interface_type,
            mac,
            addresses,
            status,
            is_virtual: Some(is_virtual),
            speed_mbps,
            vlan_id,
        });
    }

    let default_gateways = fs::read_to_string("/proc/net/route")
        .ok()
        .map(|raw| parse_proc_net_route_gateways(&raw))
        .filter(|g| !g.is_empty());

    let dns_servers = fs::read_to_string("/etc/resolv.conf")
        .ok()
        .map(|raw| parse_resolv_conf(&raw))
        .filter(|d| !d.is_empty());

    let mut info = NetworkInfo {
        interfaces,
        default_gateways,
        dns_servers,
    };
    info.normalize();

    Ok(CollectorOutput::ok(CollectorPayload::Network(info)))
}

/// Collects installed software packages on Linux from local package databases only.
///
/// NEVER refreshes repositories or makes network calls. Returns `Err` if a detected
/// primary package database fails to parse (never silently emits an empty `ok` list).
#[cfg(target_os = "linux")]
pub async fn collect_software() -> Result<CollectorOutput, CollectorError> {
    let distro_id = read_os_release().and_then(|r| r.id);
    let mut records: Vec<SoftwareRecord> = Vec::new();
    let mut primary_errors: Vec<String> = Vec::new();
    let mut secondary_warnings: Vec<String> = Vec::new();
    let mut detected_primary_db = false;

    // 1. Debian / Ubuntu dpkg (direct read-only parse, zero subprocesses)
    let dpkg_status_path = Path::new("/var/lib/dpkg/status");
    if dpkg_status_path.exists() {
        detected_primary_db = true;
        let distro_clone = distro_id.clone();
        let direct_res = tokio::task::spawn_blocking(move || {
            let raw = fs::read_to_string("/var/lib/dpkg/status")
                .map_err(|e| format!("failed to read /var/lib/dpkg/status: {e}"))?;
            parse_dpkg_status(&raw, distro_clone.as_deref())
        })
        .await
        .map_err(|e| format!("dpkg task join error: {e}"))
        .and_then(|r| r);

        match direct_res {
            Ok(mut pkgs) => records.append(&mut pkgs),
            Err(direct_err) => {
                // Fallback to read-only dpkg-query
                match run_readonly_command(
                    "dpkg-query",
                    &[
                        "-W",
                        "-f=${Package}\t${Version}\t${Architecture}\t${Maintainer}\t${Status}\n",
                    ],
                    Duration::from_secs(15),
                    32 * 1024 * 1024,
                )
                .await
                {
                    Ok(Some(out)) if out.success => {
                        match parse_dpkg_query_output(&out.stdout, distro_id.as_deref()) {
                            Ok(mut pkgs) => records.append(&mut pkgs),
                            Err(e) => {
                                primary_errors.push(format!("dpkg: {direct_err}; fallback: {e}"))
                            }
                        }
                    }
                    _ => primary_errors.push(format!("dpkg: {direct_err}")),
                }
            }
        }
    }

    // 2. RPM (RHEL / Fedora / SUSE / Rocky / Alma)
    if Path::new("/var/lib/rpm").exists() || Path::new("/usr/lib/sysimage/rpm").exists() {
        detected_primary_db = true;
        match run_readonly_command(
            "rpm",
            &[
                "-qa",
                "--qf",
                "%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{VENDOR}\t%{INSTALLTIME}\n",
            ],
            Duration::from_secs(15),
            32 * 1024 * 1024,
        )
        .await
        {
            Ok(Some(out)) if out.success => {
                match parse_rpm_qa_output(&out.stdout, distro_id.as_deref()) {
                    Ok(mut pkgs) => records.append(&mut pkgs),
                    Err(e) => primary_errors.push(format!("rpm parse error: {e}")),
                }
            }
            Ok(Some(out)) => {
                primary_errors.push(format!(
                    "rpm query failed (exit {:?}): {}",
                    out.status_code,
                    out.stderr.trim()
                ));
            }
            Ok(None) => {
                // RPM DB directory exists but rpm binary is absent (e.g. minimal container)
                secondary_warnings
                    .push("rpm database found but rpm binary unavailable".to_string());
            }
            Err(e) => primary_errors.push(format!("rpm error: {e}")),
        }
    }

    // 3. Alpine apk (direct read-only parse)
    if Path::new("/lib/apk/db/installed").exists() {
        detected_primary_db = true;
        let apk_res = tokio::task::spawn_blocking(|| {
            let raw = fs::read_to_string("/lib/apk/db/installed")
                .map_err(|e| format!("failed to read /lib/apk/db/installed: {e}"))?;
            parse_apk_installed(&raw)
        })
        .await
        .map_err(|e| format!("apk task join error: {e}"))
        .and_then(|r| r);

        match apk_res {
            Ok(mut pkgs) => records.append(&mut pkgs),
            Err(e) => primary_errors.push(format!("apk: {e}")),
        }
    }

    // 4. Arch pacman (direct read-only parse of /var/lib/pacman/local/*/desc)
    if Path::new("/var/lib/pacman/local").exists() {
        detected_primary_db = true;
        let pacman_res = tokio::task::spawn_blocking(read_pacman_local_db)
            .await
            .map_err(|e| format!("pacman task join error: {e}"))
            .and_then(|r| r);

        match pacman_res {
            Ok(mut pkgs) => records.append(&mut pkgs),
            Err(e) => primary_errors.push(format!("pacman: {e}")),
        }
    }

    // 5. Optional secondary managers: Snap & Flatpak (never fail overall collection if daemon stopped)
    if Path::new("/snap").exists()
        && let Ok(Some(out)) =
            run_readonly_command("snap", &["list"], Duration::from_secs(5), 4 * 1024 * 1024).await
        && out.success
    {
        records.append(&mut parse_snap_list(&out.stdout));
    }

    if Path::new("/var/lib/flatpak").exists()
        && let Ok(Some(out)) = run_readonly_command(
            "flatpak",
            &[
                "list",
                "--columns=application,version,arch,origin,installation",
            ],
            Duration::from_secs(5),
            4 * 1024 * 1024,
        )
        .await
        && out.success
    {
        records.append(&mut parse_flatpak_list(&out.stdout));
    }

    if !primary_errors.is_empty() && records.is_empty() {
        return Err(CollectorError::failed(primary_errors.join("; ")));
    }

    if !detected_primary_db && records.is_empty() {
        return Ok(CollectorOutput::partial(
            CollectorPayload::Software(records),
            "no supported local package database detected",
        ));
    }

    sort_software_records(&mut records);

    if !primary_errors.is_empty() || !secondary_warnings.is_empty() {
        let mut msgs = primary_errors;
        msgs.extend(secondary_warnings);
        return Ok(CollectorOutput::partial(
            CollectorPayload::Software(records),
            msgs.join("; "),
        ));
    }

    Ok(CollectorOutput::ok(CollectorPayload::Software(records)))
}

#[cfg(target_os = "linux")]
fn read_pacman_local_db() -> Result<Vec<SoftwareRecord>, String> {
    let entries = fs::read_dir("/var/lib/pacman/local")
        .map_err(|e| format!("failed to read /var/lib/pacman/local: {e}"))?;
    let mut records = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let desc_path = path.join("desc");
        if !desc_path.exists() {
            continue;
        }
        let raw = fs::read_to_string(&desc_path)
            .map_err(|e| format!("failed to read {}: {e}", desc_path.display()))?;
        records.push(parse_pacman_desc(&raw)?);
    }
    Ok(records)
}

/// Collects read-only host security posture on Linux (disabled by default in config).
#[cfg(target_os = "linux")]
pub async fn collect_security() -> Result<CollectorOutput, CollectorError> {
    let firewall = collect_linux_firewall().await;

    let (secure_boot, tpm, disk_encryption, security_software, os_updates) =
        tokio::task::spawn_blocking(|| {
            let sb = detect_linux_secure_boot();
            let tpm = collect_tpm_info();
            let enc = collect_linux_disk_encryption();
            let sec_sw = collect_linux_security_software();
            let updates = collect_linux_os_updates();
            (sb, tpm, enc, sec_sw, updates)
        })
        .await
        .map_err(|e| CollectorError::failed(format!("security task join error: {e}")))?;

    let mut info = SecurityInfo {
        secure_boot,
        tpm,
        firewall,
        disk_encryption,
        security_software: (!security_software.is_empty()).then_some(security_software),
        os_updates,
    };
    info.normalize();

    Ok(CollectorOutput::ok(CollectorPayload::Security(info)))
}

#[cfg(target_os = "linux")]
fn detect_linux_secure_boot() -> Option<bool> {
    let entries = fs::read_dir("/sys/firmware/efi/efivars").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("SecureBoot-")
            && let Ok(bytes) = fs::read(entry.path())
            && bytes.len() >= 5
        {
            return Some(bytes[4] == 1);
        }
    }
    None
}

#[cfg(target_os = "linux")]
async fn collect_linux_firewall() -> Option<FirewallInfo> {
    // 1. firewalld (read-only state check)
    if let Ok(Some(out)) =
        run_readonly_command("firewall-cmd", &["--state"], Duration::from_secs(3), 4096).await
    {
        let combined = format!("{} {}", out.stdout.trim(), out.stderr.trim()).to_ascii_lowercase();
        if combined.contains("running") && !combined.contains("not running") {
            return Some(FirewallInfo {
                enabled: Some(true),
                status: Some("active (firewalld)".to_string()),
                profiles: None,
            });
        } else if combined.contains("not running") {
            return Some(FirewallInfo {
                enabled: Some(false),
                status: Some("inactive (firewalld)".to_string()),
                profiles: None,
            });
        }
    }

    // 2. ufw (read-only status check; may require root on some distros)
    if let Ok(Some(out)) =
        run_readonly_command("ufw", &["status"], Duration::from_secs(3), 4096).await
        && let Some((enabled, status)) = parse_ufw_status(&out.stdout)
    {
        return Some(FirewallInfo {
            enabled: Some(enabled),
            status: Some(status),
            profiles: None,
        });
    }

    // 3. Passive kernel module presence check for nftables / iptables
    if Path::new("/sys/module/nf_tables").exists() {
        return Some(FirewallInfo {
            enabled: None,
            status: Some("nftables module loaded".to_string()),
            profiles: None,
        });
    }
    if Path::new("/proc/net/ip_tables_names").exists() {
        return Some(FirewallInfo {
            enabled: None,
            status: Some("iptables module loaded".to_string()),
            profiles: None,
        });
    }

    None
}

#[cfg(target_os = "linux")]
fn collect_linux_disk_encryption() -> Option<DiskEncryptionInfo> {
    let entries = fs::read_dir("/sys/block").ok()?;
    let mut volumes = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("dm-") {
            continue;
        }
        let dm_dir = entry.path().join("dm");
        let uuid = fs::read_to_string(dm_dir.join("uuid"))
            .ok()
            .and_then(|s| clean_non_empty(&s));
        let Some(uuid_str) = uuid else {
            continue;
        };
        let upper = uuid_str.to_ascii_uppercase();
        let method = if upper.starts_with("CRYPT-LUKS2-") {
            Some("luks2".to_string())
        } else if upper.starts_with("CRYPT-LUKS1-") {
            Some("luks1".to_string())
        } else if upper.starts_with("CRYPT-") {
            Some("dm-crypt".to_string())
        } else {
            continue;
        };

        let dm_name = fs::read_to_string(dm_dir.join("name"))
            .ok()
            .and_then(|s| clean_non_empty(&s));
        let device = dm_name
            .map(|n| format!("/dev/mapper/{n}"))
            .or_else(|| Some(format!("/dev/{name}")));

        volumes.push(DiskEncryptionVolume {
            device,
            mount_point: None,
            status: Some("encrypted".to_string()),
            method,
        });
    }

    if volumes.is_empty() {
        Some(DiskEncryptionInfo {
            enabled: Some(false),
            status: Some("none_detected".to_string()),
            volumes: None,
        })
    } else {
        Some(DiskEncryptionInfo {
            enabled: Some(true),
            status: Some("encrypted".to_string()),
            volumes: Some(volumes),
        })
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_security_software() -> Vec<SecuritySoftwareRecord> {
    let candidates: &[(&str, &str, &str, &str)] = &[
        ("/usr/sbin/clamd", "ClamAV", "Cisco", "antivirus"),
        ("/usr/bin/clamscan", "ClamAV", "Cisco", "antivirus"),
        (
            "/opt/CrowdStrike/falconctl",
            "CrowdStrike Falcon",
            "CrowdStrike",
            "edr",
        ),
        (
            "/opt/sentinelone/bin/sentinelctl",
            "SentinelOne",
            "SentinelOne",
            "edr",
        ),
        (
            "/usr/bin/mdatp",
            "Microsoft Defender for Endpoint",
            "Microsoft",
            "edr",
        ),
        (
            "/opt/wazuh-agent/bin/wazuh-control",
            "Wazuh Agent",
            "Wazuh",
            "edr",
        ),
        ("/usr/sbin/aide", "AIDE", "AIDE", "hids"),
        ("/usr/bin/rkhunter", "rkhunter", "Rootkit Hunter", "hids"),
        ("/usr/sbin/auditd", "Linux Audit", "Linux", "auditing"),
    ];

    let mut found = Vec::new();
    let mut seen_names = std::collections::BTreeSet::new();
    for &(path, name, vendor, product_type) in candidates {
        if Path::new(path).exists() && seen_names.insert(name) {
            found.push(SecuritySoftwareRecord {
                name: name.to_string(),
                vendor: Some(vendor.to_string()),
                product_type: Some(product_type.to_string()),
                enabled: None,
                up_to_date: None,
                version: None,
            });
        }
    }
    found
}

#[cfg(target_os = "linux")]
fn collect_linux_os_updates() -> Option<OsUpdatesInfo> {
    // Passive read-only mtime check on APT periodic stamp (never triggers network update)
    let stamp_paths = [
        "/var/lib/apt/periodic/update-success-stamp",
        "/var/cache/apt/pkgcache.bin",
    ];
    for path in stamp_paths {
        if let Ok(meta) = fs::metadata(path)
            && let Ok(modified) = meta.modified()
            && let Ok(dur) = modified.duration_since(UNIX_EPOCH)
        {
            let dt = DateTime::<Utc>::from_timestamp(dur.as_secs() as i64, 0);
            if let Some(dt) = dt {
                return Some(OsUpdatesInfo {
                    last_checked: Some(format_utc_datetime(dt)),
                    pending_count: None,
                    installed_count: None,
                });
            }
        }
    }
    None
}

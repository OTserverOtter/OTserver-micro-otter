//! Collector trait definitions and shared collector output/status types.
//!
//! Individual platform collectors (identity, hardware, os, network, software, security)
//! implement [`Collector`] and return a [`CollectorOutput`] without directly mutating
//! the HTTP cache.

pub use crate::platform;

pub mod custom;
pub mod hardware;
pub mod identity;
pub mod network;
pub mod os;
pub mod security;
pub mod software;

pub use custom::{CustomCollectionResult, CustomCollector, build_collectors};
pub use hardware::HardwareCollector;
pub use identity::IdentityCollector;
pub use network::NetworkCollector;
pub use os::OsCollector;
pub use security::SecurityCollector;
pub use software::SoftwareCollector;

use std::future::Future;
use std::pin::Pin;

use thiserror::Error;

use crate::inventory::{
    CollectorState, HardwareInfo, IdentityInfo, InventorySection, NetworkInfo, OsInfo,
    SecurityInfo, SoftwareRecord,
};

/// Object-safe boxed future used by [`Collector::collect`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Strongly-typed data payload returned by a collector.
#[derive(Debug, Clone, PartialEq)]
pub enum CollectorPayload {
    Identity(IdentityInfo),
    Hardware(HardwareInfo),
    Os(OsInfo),
    Network(NetworkInfo),
    Software(Vec<SoftwareRecord>),
    Security(SecurityInfo),
}

impl CollectorPayload {
    /// Returns the [`InventorySection`] corresponding to this payload variant.
    pub const fn section(&self) -> InventorySection {
        match self {
            CollectorPayload::Identity(_) => InventorySection::Identity,
            CollectorPayload::Hardware(_) => InventorySection::Hardware,
            CollectorPayload::Os(_) => InventorySection::Os,
            CollectorPayload::Network(_) => InventorySection::Network,
            CollectorPayload::Software(_) => InventorySection::Software,
            CollectorPayload::Security(_) => InventorySection::Security,
        }
    }
}

/// Outcome metadata reported by a collector run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorStatus {
    pub state: CollectorState,
    pub message: Option<String>,
}

/// Result produced by a successful or partially successful collector execution.
#[derive(Debug, Clone, PartialEq)]
pub struct CollectorOutput {
    pub payload: Option<CollectorPayload>,
    pub status: CollectorStatus,
}

impl CollectorOutput {
    /// Collector completed fully with valid data.
    pub fn ok(payload: CollectorPayload) -> Self {
        Self {
            payload: Some(payload),
            status: CollectorStatus {
                state: CollectorState::Ok,
                message: None,
            },
        }
    }

    /// Collector completed with partial data and a sanitized diagnostic note.
    pub fn partial(payload: CollectorPayload, message: impl Into<String>) -> Self {
        Self {
            payload: Some(payload),
            status: CollectorStatus {
                state: CollectorState::Partial,
                message: Some(sanitize_error_message(&message.into())),
            },
        }
    }

    /// Collector is not supported on this platform/environment.
    pub fn unsupported(reason: impl Into<String>) -> Self {
        Self {
            payload: None,
            status: CollectorStatus {
                state: CollectorState::Unsupported,
                message: Some(sanitize_error_message(&reason.into())),
            },
        }
    }
}

/// Error returned when a collector fails and cannot produce a valid payload.
#[derive(Debug, Error)]
pub enum CollectorError {
    #[error("{0}")]
    Failed(String),

    #[error("collector timed out after {0} ms")]
    Timeout(u64),
}

impl CollectorError {
    pub fn failed(msg: impl Into<String>) -> Self {
        Self::Failed(sanitize_error_message(&msg.into()))
    }

    /// Returns a sanitized, single-line, length-bounded error string safe for `/api/v1/status`.
    pub fn sanitized(&self) -> String {
        sanitize_error_message(&self.to_string())
    }
}

/// Sanitizes diagnostic/error strings by stripping control characters and bounding length.
pub fn sanitize_error_message(raw: &str) -> String {
    const MAX_LEN: usize = 256;
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.len() <= MAX_LEN {
        collapsed
    } else {
        let mut end = MAX_LEN;
        while !collapsed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &collapsed[..end])
    }
}

/// Trait implemented by each inventory section collector.
pub trait Collector: Send + Sync {
    /// Which inventory section this collector populates.
    fn section(&self) -> InventorySection;

    /// Human-readable collector name (defaults to the section name).
    fn name(&self) -> &'static str {
        self.section().as_str()
    }

    /// Whether this collector is expensive and should receive randomized startup/periodic jitter.
    fn is_expensive(&self) -> bool {
        matches!(
            self.section(),
            InventorySection::Software | InventorySection::Security
        )
    }

    /// Runs a single collection pass. Must never panic and must be safe to call periodically.
    fn collect(&self) -> BoxFuture<'_, Result<CollectorOutput, CollectorError>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::platform::linux::parsers::{
        detect_virtualization, map_chassis_type, parse_apk_installed, parse_dpkg_query_output,
        parse_dpkg_status, parse_flatpak_list, parse_ip_json_addr, parse_os_release,
        parse_pacman_desc, parse_proc_cpuinfo, parse_proc_net_route_gateways,
        parse_proc_stat_btime, parse_resolv_conf, parse_rpm_qa_output, parse_snap_list,
        parse_ufw_status,
    };
    use crate::collectors::platform::windows::parsers::{
        parse_windows_bios_reg, parse_windows_current_version, parse_windows_firewall_netsh,
        parse_windows_uninstall_blocks,
    };
    use crate::collectors::platform::{
        build_purl, clean_dmi_value, normalize_bios_date, normalize_mac, normalize_uuid,
        parse_yyyymmdd_to_utc,
    };
    use crate::config::{Config, OutputType, SourceConfig};
    #[cfg(target_os = "linux")]
    use crate::inventory::{AgentInfo, InventoryDocument, OsFamily};

    #[test]
    fn shared_normalizers_handle_placeholders_and_formats() {
        assert_eq!(clean_dmi_value("To Be Filled By O.E.M."), None);
        assert_eq!(clean_dmi_value("Default string"), None);
        assert_eq!(
            clean_dmi_value("  Dell Inc. \n"),
            Some("Dell Inc.".to_string())
        );

        assert_eq!(normalize_uuid("00000000-0000-0000-0000-000000000000"), None);
        assert_eq!(normalize_uuid("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"), None);
        assert_eq!(
            normalize_uuid("550E8400-E29B-41D4-A716-446655440000"),
            Some("550e8400-e29b-41d4-a716-446655440000".to_string())
        );

        assert_eq!(normalize_mac("00:00:00:00:00:00"), None);
        assert_eq!(
            normalize_mac("AA-BB-CC-DD-EE-FF"),
            Some("aa:bb:cc:dd:ee:ff".to_string())
        );

        assert_eq!(
            normalize_bios_date("03/15/2024"),
            Some("2024-03-15".to_string())
        );
        assert_eq!(
            parse_yyyymmdd_to_utc("20241105"),
            Some("2024-11-05T00:00:00Z".to_string())
        );
    }

    #[test]
    fn purl_generation_encodes_and_never_guesses() {
        assert_eq!(
            build_purl(
                "deb",
                Some("ubuntu"),
                "openssl",
                "3.0.2-0ubuntu1.18",
                &[("arch", "amd64")]
            ),
            Some("pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.18?arch=amd64".to_string())
        );
        // Epoch colon must be percent-encoded
        assert_eq!(
            build_purl(
                "rpm",
                Some("fedora"),
                "vim-enhanced",
                "2:9.1.700-1.fc40",
                &[("arch", "x86_64")]
            ),
            Some("pkg:rpm/fedora/vim-enhanced@2%3A9.1.700-1.fc40?arch=x86_64".to_string())
        );
        // Missing version returns None
        assert_eq!(build_purl("deb", Some("debian"), "bash", "", &[]), None);
    }

    #[test]
    fn parse_os_release_fixture() {
        let fixture = r#"
# Comment line
PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.1 LTS (Noble Numbat)"
ID=ubuntu
ID_LIKE=debian
VARIANT="Server Edition"
BUILD_ID=20240827
"#;
        let parsed = parse_os_release(fixture);
        assert_eq!(parsed.id.as_deref(), Some("ubuntu"));
        assert_eq!(parsed.pretty_name.as_deref(), Some("Ubuntu 24.04.1 LTS"));
        assert_eq!(parsed.version_id.as_deref(), Some("24.04"));
        assert_eq!(parsed.variant.as_deref(), Some("Server Edition"));
        assert_eq!(parsed.build_id.as_deref(), Some("20240827"));
    }

    #[test]
    fn parse_dpkg_status_installed_and_corrupt() {
        let fixture = "\
Package: openssl
Status: install ok installed
Priority: optional
Section: utils
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Architecture: amd64
Version: 3.0.13-0ubuntu3.4
Description: Secure Sockets Layer toolkit
 This package is part of the OpenSSL project.

Package: removed-pkg
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0-1
";
        let pkgs = parse_dpkg_status(fixture, Some("ubuntu")).expect("valid dpkg status");
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "openssl");
        assert_eq!(pkgs[0].version.as_deref(), Some("3.0.13-0ubuntu3.4"));
        assert_eq!(pkgs[0].architecture.as_deref(), Some("amd64"));
        assert_eq!(pkgs[0].manager.as_deref(), Some("dpkg"));
        assert_eq!(
            pkgs[0].purl.as_deref(),
            Some("pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.4?arch=amd64")
        );

        // Without distro, PURL must be omitted (never guessed!)
        let pkgs_no_distro = parse_dpkg_status(fixture, None).expect("valid without distro");
        assert_eq!(pkgs_no_distro[0].purl, None);

        // Corrupted database must return Err, never Ok(vec![])
        let corrupt = "this is not a valid dpkg status file at all\n";
        assert!(parse_dpkg_status(corrupt, Some("ubuntu")).is_err());
    }

    #[test]
    fn parse_dpkg_query_and_rpm_and_snap_and_flatpak() {
        let dq = "bash\t5.2.21-2ubuntu4\tamd64\tUbuntu Core Developers\tinstall ok installed\n\
                  oldpkg\t1.0\tamd64\tSomeone\tdeinstall ok config-files\n";
        let pkgs = parse_dpkg_query_output(dq, Some("ubuntu")).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "bash");
        assert_eq!(
            pkgs[0].purl.as_deref(),
            Some("pkg:deb/ubuntu/bash@5.2.21-2ubuntu4?arch=amd64")
        );

        let rpm_out = "\
bash\t(none)\t5.2.26\t3.fc40\tx86_64\tFedora Project\t1713800000
vim-enhanced\t2\t9.1.700\t1.fc40\tx86_64\tFedora Project\t1713800100
gpg-pubkey\t(none)\t1234\t5678\t(none)\t(none)\t1713800000
";
        let rpms = parse_rpm_qa_output(rpm_out, Some("fedora")).unwrap();
        assert_eq!(rpms.len(), 2);
        assert_eq!(rpms[0].version.as_deref(), Some("5.2.26-3.fc40"));
        assert_eq!(rpms[1].version.as_deref(), Some("2:9.1.700-1.fc40"));
        assert!(rpms[0].install_date.as_deref().unwrap().ends_with('Z'));
        assert_eq!(
            rpms[0].purl.as_deref(),
            Some("pkg:rpm/fedora/bash@5.2.26-3.fc40?arch=x86_64")
        );

        let snap_out = "Name    Version  Rev  Tracking       Publisher   Notes\ncore22  20240904 1621 latest/stable  canonical** base\n";
        let snaps = parse_snap_list(snap_out);
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].name, "core22");
        assert_eq!(snaps[0].manager.as_deref(), Some("snap"));

        let fp_out = "org.mozilla.firefox\t131.0\tx86_64\tflathub\tsystem\n";
        let fps = parse_flatpak_list(fp_out);
        assert_eq!(fps.len(), 1);
        assert_eq!(fps[0].name, "org.mozilla.firefox");
        assert_eq!(fps[0].scope.as_deref(), Some("system"));
    }

    #[test]
    fn parse_apk_and_pacman_fixtures() {
        let apk_fixture = "\
C:Q1abc=
P:musl
V:1.2.5-r0
A:x86_64
m:Timo Teras <timo@example.org>
o:musl

C:Q1def=
P:busybox
V:1.36.1-r29
A:x86_64
";
        let apks = parse_apk_installed(apk_fixture).expect("valid apk db");
        assert_eq!(apks.len(), 2);
        assert_eq!(
            apks[0].purl.as_deref(),
            Some("pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64")
        );
        assert!(parse_apk_installed("corrupted line without colon").is_err());

        let pacman_desc = "\
%NAME%
openssl

%VERSION%
3.3.2-1

%ARCH%
x86_64

%INSTALLDATE%
1725400000

%PACKAGER%
Arch Linux Packager <packager@archlinux.org>
";
        let pkg = parse_pacman_desc(pacman_desc).expect("valid pacman desc");
        assert_eq!(pkg.name, "openssl");
        assert_eq!(pkg.version.as_deref(), Some("3.3.2-1"));
        assert_eq!(
            pkg.purl.as_deref(),
            Some("pkg:alpm/arch/openssl@3.3.2-1?arch=x86_64")
        );
        assert!(pkg.install_date.as_deref().unwrap().ends_with('Z'));
        assert!(parse_pacman_desc("%VERSION%\n1.0\n").is_err());
    }

    #[test]
    fn parse_linux_network_and_cpu_and_virt_fixtures() {
        let route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        let gws = parse_proc_net_route_gateways(route);
        assert_eq!(gws, vec!["192.168.1.1".to_string()]);

        let resolv =
            "# generated\nnameserver 1.1.1.1\nnameserver 8.8.8.8 # google\nnameserver 1.1.1.1\n";
        assert_eq!(parse_resolv_conf(resolv), vec!["1.1.1.1", "8.8.8.8"]);

        let ip_json = r#"[{"ifname":"eth0.100","linkinfo":{"info_kind":"vlan","info_data":{"id":100}},"addr_info":[{"local":"10.0.0.5","prefixlen":24},{"local":"fe80::1","prefixlen":64}]}]"#;
        let parsed = parse_ip_json_addr(ip_json).unwrap();
        let eth = &parsed["eth0.100"];
        assert_eq!(eth.vlan_id, Some(100));
        assert_eq!(eth.addresses.len(), 2);

        let cpuinfo = "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel Xeon\nphysical id\t: 0\ncore id\t\t: 0\nflags\t\t: fpu vme hypervisor\n\nprocessor\t: 1\nvendor_id\t: GenuineIntel\nmodel name\t: Intel Xeon\nphysical id\t: 0\ncore id\t\t: 0\nflags\t\t: fpu vme hypervisor\n";
        let ci = parse_proc_cpuinfo(cpuinfo);
        assert_eq!(ci.vendor.as_deref(), Some("Intel"));
        assert_eq!(ci.logical_processors, 2);
        assert_eq!(ci.physical_cores, Some(1));
        assert!(ci.has_hypervisor_flag);

        assert_eq!(
            parse_proc_stat_btime("cpu 1 2 3\nbtime 1700000000\n"),
            Some(1700000000)
        );
        assert_eq!(map_chassis_type(23), Some("server"));
        assert_eq!(map_chassis_type(10), Some("laptop"));
        assert_eq!(
            detect_virtualization(Some("QEMU"), Some("Standard PC"), None, true, false, None),
            (Some(true), Some("qemu".to_string()))
        );
        assert_eq!(
            parse_ufw_status("Status: active\n"),
            Some((true, "active (ufw)".to_string()))
        );
    }

    #[test]
    fn parse_windows_registry_and_firewall_fixtures() {
        let bios_out = "\
HKEY_LOCAL_MACHINE\\HARDWARE\\DESCRIPTION\\System\\BIOS
    BaseBoardManufacturer    REG_SZ    LENOVO
    BaseBoardProduct    REG_SZ    20XW0056GE
    BIOSReleaseDate    REG_SZ    06/14/2024
    BIOSVendor    REG_SZ    LENOVO
    BIOSVersion    REG_SZ    N32ET92W (1.68 )
    SystemManufacturer    REG_SZ    LENOVO
    SystemProductName    REG_SZ    ThinkPad X1 Carbon Gen 9
    SystemSKU    REG_SZ    LENOVO_MT_20XW
";
        let bios = parse_windows_bios_reg(bios_out);
        assert_eq!(bios.system_manufacturer.as_deref(), Some("LENOVO"));
        assert_eq!(bios.bios_release_date.as_deref(), Some("2024-06-14"));

        let os_out = "\
HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion
    ProductName    REG_SZ    Windows 11 Pro
    DisplayVersion    REG_SZ    23H2
    EditionID    REG_SZ    Professional
    CurrentBuild    REG_SZ    22631
    UBR    REG_DWORD    0x105b
    InstallDate    REG_DWORD    0x65a00000
";
        let os = parse_windows_current_version(os_out);
        assert_eq!(os.product_name.as_deref(), Some("Windows 11 Pro"));
        assert_eq!(os.display_version.as_deref(), Some("23H2"));
        assert_eq!(os.current_build.as_deref(), Some("22631"));
        assert_eq!(os.ubr.as_deref(), Some("4187"));
        assert!(os.install_date.as_deref().unwrap().ends_with('Z'));

        let uninstall_out = "\
HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Mozilla Firefox 132.0
    DisplayName    REG_SZ    Mozilla Firefox (x64 en-US)
    DisplayVersion    REG_SZ    132.0.1
    Publisher    REG_SZ    Mozilla
    InstallDate    REG_SZ    20241101

HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{11111111-2222-3333-4444-555555555555}
    DisplayName    REG_SZ    7-Zip 24.08 (x64 edition)
    DisplayVersion    REG_SZ    24.08.00.0
    Publisher    REG_SZ    Igor Pavlov
    WindowsInstaller    REG_DWORD    0x1

HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\HiddenComponent
    DisplayName    REG_SZ    Internal System Component
    SystemComponent    REG_DWORD    0x1
";
        let sw = parse_windows_uninstall_blocks(
            uninstall_out,
            "x86_64",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        );
        assert_eq!(sw.len(), 2);
        assert_eq!(sw[0].name, "Mozilla Firefox (x64 en-US)");
        assert_eq!(sw[0].manager.as_deref(), Some("registry"));
        assert_eq!(sw[0].install_date.as_deref(), Some("2024-11-01T00:00:00Z"));
        assert_eq!(sw[0].purl, None);
        assert_eq!(sw[1].manager.as_deref(), Some("msi"));
        assert_eq!(
            sw[1].package_id.as_deref(),
            Some("{11111111-2222-3333-4444-555555555555}")
        );

        let netsh_out = "\
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON

Public Profile Settings:
----------------------------------------------------------------------
State                                 OFF
";
        let fw = parse_windows_firewall_netsh(netsh_out).expect("firewall parsed");
        assert_eq!(fw.enabled, Some(true));
        assert_eq!(fw.status.as_deref(), Some("partial"));
        assert_eq!(fw.profiles.as_ref().unwrap().len(), 3);
    }

    #[test]
    fn build_collectors_respects_config_enablement() {
        let mut cfg = Config::default();
        let default_collectors = build_collectors(&cfg);
        let sections: Vec<InventorySection> =
            default_collectors.iter().map(|c| c.section()).collect();
        assert_eq!(
            sections,
            vec![
                InventorySection::Identity,
                InventorySection::Hardware,
                InventorySection::Os,
                InventorySection::Network,
                InventorySection::Software,
            ]
        );

        cfg.collection.security.enabled = true;
        cfg.collection.software.enabled = false;
        let updated: Vec<InventorySection> =
            build_collectors(&cfg).iter().map(|c| c.section()).collect();
        assert_eq!(
            updated,
            vec![
                InventorySection::Identity,
                InventorySection::Hardware,
                InventorySection::Os,
                InventorySection::Network,
                InventorySection::Security,
            ]
        );
    }

    #[tokio::test]
    async fn custom_collector_evaluates_static_and_file_sources() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), "42\n").unwrap();

        let mut cfg = Config::default();
        cfg.custom.insert(
            "site".to_string(),
            SourceConfig::Static {
                value: serde_json::json!("plant-west"),
            },
        );
        cfg.custom.insert(
            "rack_unit".to_string(),
            SourceConfig::File {
                path: tmp.path().to_path_buf(),
                output_type: OutputType::Integer,
                interval_seconds: None,
                max_stale_seconds: None,
            },
        );

        let collector = CustomCollector::from_config(&cfg);
        let res = collector.collect_custom().await;
        assert_eq!(res.state, CollectorState::Ok);
        assert!(res.errors.is_empty());
        assert_eq!(res.values["site"], serde_json::json!("plant-west"));
        assert_eq!(res.values["rack_unit"], serde_json::json!(42));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn live_linux_collectors_smoke_and_schema_validation() {
        let id_out = IdentityCollector::new().collect().await.expect("identity");
        let hw_out = HardwareCollector::new().collect().await.expect("hardware");
        let os_out = OsCollector::new().collect().await.expect("os");
        let net_out = NetworkCollector::new().collect().await.expect("network");
        let sw_out = SoftwareCollector::new().collect().await.expect("software");
        let sec_out = SecurityCollector::new().collect().await.expect("security");

        let mut doc = InventoryDocument::new(AgentInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            id: uuid::Uuid::new_v4(),
        });

        if let Some(CollectorPayload::Identity(v)) = id_out.payload {
            assert!(v.hostname.is_some());
            doc.identity = Some(v);
        } else {
            panic!("expected identity payload");
        }
        if let Some(CollectorPayload::Hardware(v)) = hw_out.payload {
            assert!(v.cpu.is_some());
            assert!(v.memory_bytes.unwrap_or(0) > 0);
            doc.hardware = Some(v);
        } else {
            panic!("expected hardware payload");
        }
        if let Some(CollectorPayload::Os(v)) = os_out.payload {
            assert_eq!(v.family, Some(OsFamily::Linux));
            assert!(v.kernel_version.is_some());
            doc.os = Some(v);
        } else {
            panic!("expected os payload");
        }
        if let Some(CollectorPayload::Network(v)) = net_out.payload {
            assert!(!v.interfaces.is_empty());
            doc.network = Some(v);
        } else {
            panic!("expected network payload");
        }
        if let Some(CollectorPayload::Software(v)) = sw_out.payload {
            doc.software = Some(v);
        } else {
            panic!("expected software payload");
        }
        if let Some(CollectorPayload::Security(v)) = sec_out.payload {
            doc.security = Some(v);
        } else {
            panic!("expected security payload");
        }

        doc.status
            .insert(InventorySection::Identity, id_out.status.state);
        doc.status
            .insert(InventorySection::Hardware, hw_out.status.state);
        doc.status.insert(InventorySection::Os, os_out.status.state);
        doc.status
            .insert(InventorySection::Network, net_out.status.state);
        doc.status
            .insert(InventorySection::Software, sw_out.status.state);
        doc.status
            .insert(InventorySection::Security, sec_out.status.state);
        doc.normalize();

        // Validate live collected document against contracts/inventory-v1.schema.json
        let schema_str = include_str!("../../contracts/inventory-v1.schema.json");
        let schema_json: serde_json::Value = serde_json::from_str(schema_str).unwrap();
        let validator = jsonschema::validator_for(&schema_json).unwrap();
        let instance = serde_json::to_value(&doc).unwrap();
        if let Err(err) = validator.validate(&instance) {
            panic!("live inventory document failed schema validation: {err}");
        }
    }
}

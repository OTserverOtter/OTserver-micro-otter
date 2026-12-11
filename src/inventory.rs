//! Platform-independent, strongly-typed inventory data model (schema v1).
//!
//! All structs serialize with `snake_case` field names and omit unavailable optional fields
//! so compact JSON output and SHA-256 ETags remain minimal and deterministic.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Canonical schema identifier for v1 inventory documents.
pub const INVENTORY_SCHEMA_NAME: &str = "micro-otter.inventory";

/// Canonical schema version for v1 inventory documents.
pub const INVENTORY_SCHEMA_VERSION: u32 = 1;

/// Sections of the inventory document selectable via `?include=` or individual endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventorySection {
    Identity,
    Hardware,
    Os,
    Network,
    Software,
    Security,
    Custom,
}

impl InventorySection {
    /// All valid inventory sections in canonical order.
    pub const ALL: [InventorySection; 7] = [
        InventorySection::Identity,
        InventorySection::Hardware,
        InventorySection::Os,
        InventorySection::Network,
        InventorySection::Software,
        InventorySection::Security,
        InventorySection::Custom,
    ];

    /// Sections populated by periodic system collectors (excludes `custom`).
    pub const COLLECTORS: [InventorySection; 6] = [
        InventorySection::Identity,
        InventorySection::Hardware,
        InventorySection::Os,
        InventorySection::Network,
        InventorySection::Software,
        InventorySection::Security,
    ];

    /// Canonical `snake_case` name of this section.
    pub const fn as_str(self) -> &'static str {
        match self {
            InventorySection::Identity => "identity",
            InventorySection::Hardware => "hardware",
            InventorySection::Os => "os",
            InventorySection::Network => "network",
            InventorySection::Software => "software",
            InventorySection::Security => "security",
            InventorySection::Custom => "custom",
        }
    }
}

impl fmt::Display for InventorySection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InventorySection {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "identity" => Ok(InventorySection::Identity),
            "hardware" => Ok(InventorySection::Hardware),
            "os" => Ok(InventorySection::Os),
            "network" => Ok(InventorySection::Network),
            "software" => Ok(InventorySection::Software),
            "security" => Ok(InventorySection::Security),
            "custom" => Ok(InventorySection::Custom),
            other => Err(format!("unknown inventory section: '{other}'")),
        }
    }
}

/// Collection state of an individual inventory section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorState {
    Ok,
    Partial,
    Disabled,
    Unsupported,
    Error,
    Stale,
    Pending,
}

impl CollectorState {
    pub const fn as_str(self) -> &'static str {
        match self {
            CollectorState::Ok => "ok",
            CollectorState::Partial => "partial",
            CollectorState::Disabled => "disabled",
            CollectorState::Unsupported => "unsupported",
            CollectorState::Error => "error",
            CollectorState::Stale => "stale",
            CollectorState::Pending => "pending",
        }
    }
}

impl fmt::Display for CollectorState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Agent metadata included in every inventory document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    pub version: String,
    pub id: Uuid,
}

/// Top-level v1 inventory document returned by `/api/v1/all`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InventoryDocument {
    pub schema: String,
    pub schema_version: u32,
    pub agent: AgentInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware: Option<HardwareInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<OsInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software: Option<Vec<SoftwareRecord>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security: Option<SecurityInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overrides: Option<BTreeMap<String, OverrideRecord>>,
    #[serde(default)]
    pub status: BTreeMap<InventorySection, CollectorState>,
}

impl InventoryDocument {
    /// Creates an empty v1 inventory document skeleton for the given agent.
    pub fn new(agent: AgentInfo) -> Self {
        Self {
            schema: INVENTORY_SCHEMA_NAME.to_string(),
            schema_version: INVENTORY_SCHEMA_VERSION,
            agent,
            identity: None,
            hardware: None,
            os: None,
            network: None,
            software: None,
            security: None,
            custom: None,
            overrides: None,
            status: BTreeMap::new(),
        }
    }

    /// Deterministically sorts all collections inside the document so identical inventory
    /// always serializes to identical compact JSON and produces an identical ETag.
    pub fn normalize(&mut self) {
        if let Some(hw) = &mut self.hardware {
            hw.normalize();
        }
        if let Some(net) = &mut self.network {
            net.normalize();
        }
        if let Some(sw) = &mut self.software {
            sort_software_records(sw);
        }
        if let Some(sec) = &mut self.security {
            sec.normalize();
        }
        if let Some(custom) = &mut self.custom {
            for val in custom.values_mut() {
                canonicalize_json_value(val);
            }
        }
        if let Some(overrides) = &mut self.overrides {
            for rec in overrides.values_mut() {
                if let Some(orig) = &mut rec.original_value {
                    canonicalize_json_value(orig);
                }
            }
        }
    }

    /// Returns a projected copy containing only the requested sections (plus mandatory header fields).
    pub fn project(&self, sections: &[InventorySection]) -> Self {
        let mut out = Self::new(self.agent.clone());
        out.overrides = self.overrides.clone();
        for &section in sections {
            if let Some(&state) = self.status.get(&section) {
                out.status.insert(section, state);
            }
            match section {
                InventorySection::Identity => out.identity = self.identity.clone(),
                InventorySection::Hardware => out.hardware = self.hardware.clone(),
                InventorySection::Os => out.os = self.os.clone(),
                InventorySection::Network => out.network = self.network.clone(),
                InventorySection::Software => out.software = self.software.clone(),
                InventorySection::Security => out.security = self.security.clone(),
                InventorySection::Custom => out.custom = self.custom.clone(),
            }
        }
        out
    }
}

/// Host identity and chassis metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smbios_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sku: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virtualized: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hypervisor: Option<String>,
}

/// Hardware inventory section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<CpuInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_modules: Option<Vec<MemoryModule>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motherboard: Option<MotherboardInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bios: Option<BiosInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage: Option<Vec<StorageDevice>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graphics: Option<Vec<GraphicsAdapter>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tpm: Option<TpmInfo>,
}

impl HardwareInfo {
    pub fn normalize(&mut self) {
        if let Some(mods) = &mut self.memory_modules {
            mods.sort_by(|a, b| {
                a.serial_number
                    .cmp(&b.serial_number)
                    .then_with(|| a.part_number.cmp(&b.part_number))
                    .then_with(|| a.manufacturer.cmp(&b.manufacturer))
                    .then_with(|| a.capacity_bytes.cmp(&b.capacity_bytes))
                    .then_with(|| a.speed_mhz.cmp(&b.speed_mhz))
                    .then_with(|| a.memory_type.cmp(&b.memory_type))
            });
        }
        if let Some(storage) = &mut self.storage {
            storage.sort_by(|a, b| {
                a.device
                    .cmp(&b.device)
                    .then_with(|| a.serial_number.cmp(&b.serial_number))
                    .then_with(|| a.model.cmp(&b.model))
                    .then_with(|| a.manufacturer.cmp(&b.manufacturer))
                    .then_with(|| a.capacity_bytes.cmp(&b.capacity_bytes))
            });
        }
        if let Some(graphics) = &mut self.graphics {
            graphics.sort_by(|a, b| {
                a.manufacturer
                    .cmp(&b.manufacturer)
                    .then_with(|| a.model.cmp(&b.model))
                    .then_with(|| a.memory_bytes.cmp(&b.memory_bytes))
            });
        }
    }
}

/// CPU specification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cores: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threads: Option<u32>,
}

/// Individual physical memory module (DIMM).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryModule {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capacity_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_mhz: Option<u32>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub memory_type: Option<String>,
}

/// Motherboard / baseboard information.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MotherboardInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
}

/// BIOS / UEFI firmware information.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BiosInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_date: Option<String>,
}

/// Block storage device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageDevice {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub storage_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capacity_bytes: Option<u64>,
}

/// Graphics adapter / GPU.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphicsAdapter {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
}

/// Trusted Platform Module (TPM) metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub present: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
}

/// Supported OS families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    Windows,
    Linux,
}

/// Operating system metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<OsFamily>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_boot_time: Option<String>,
}

/// Network configuration inventory section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInfo {
    #[serde(default)]
    pub interfaces: Vec<NetworkInterface>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_gateways: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_servers: Option<Vec<String>>,
}

impl NetworkInfo {
    pub fn normalize(&mut self) {
        for iface in &mut self.interfaces {
            iface
                .addresses
                .sort_by(|a, b| a.ip.cmp(&b.ip).then_with(|| a.prefix.cmp(&b.prefix)));
            iface.addresses.dedup();
        }
        self.interfaces.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.mac.cmp(&b.mac))
                .then_with(|| a.description.cmp(&b.description))
        });
        if let Some(gws) = &mut self.default_gateways {
            gws.sort();
            gws.dedup();
        }
        if let Some(dns) = &mut self.dns_servers {
            dns.sort();
            dns.dedup();
        }
    }
}

/// Individual network interface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub interface_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default)]
    pub addresses: Vec<IpAddress>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(rename = "virtual", skip_serializing_if = "Option::is_none")]
    pub is_virtual: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlan_id: Option<u16>,
}

/// IP address with CIDR prefix length.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpAddress {
    pub ip: String,
    pub prefix: u8,
}

/// Installed software / package record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareRecord {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manager: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Deterministically sorts software records.
pub fn sort_software_records(records: &mut [SoftwareRecord]) {
    records.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.manager.cmp(&b.manager))
            .then_with(|| a.package_id.cmp(&b.package_id))
            .then_with(|| a.architecture.cmp(&b.architecture))
            .then_with(|| a.vendor.cmp(&b.vendor))
            .then_with(|| a.scope.cmp(&b.scope))
    });
}

/// Security posture inventory section (disabled by default).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure_boot: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tpm: Option<TpmInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall: Option<FirewallInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_encryption: Option<DiskEncryptionInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_software: Option<Vec<SecuritySoftwareRecord>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_updates: Option<OsUpdatesInfo>,
}

impl SecurityInfo {
    pub fn normalize(&mut self) {
        if let Some(fw) = &mut self.firewall
            && let Some(profiles) = &mut fw.profiles
        {
            profiles.sort_by(|a, b| a.name.cmp(&b.name));
        }
        if let Some(enc) = &mut self.disk_encryption
            && let Some(volumes) = &mut enc.volumes
        {
            volumes.sort_by(|a, b| {
                a.device
                    .cmp(&b.device)
                    .then_with(|| a.mount_point.cmp(&b.mount_point))
            });
        }
        if let Some(sw) = &mut self.security_software {
            sw.sort_by(|a, b| {
                a.name
                    .cmp(&b.name)
                    .then_with(|| a.vendor.cmp(&b.vendor))
                    .then_with(|| a.version.cmp(&b.version))
            });
        }
    }
}

/// Host firewall status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profiles: Option<Vec<FirewallProfile>>,
}

/// Individual firewall profile status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallProfile {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// Disk encryption status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskEncryptionInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volumes: Option<Vec<DiskEncryptionVolume>>,
}

/// Per-volume disk encryption record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskEncryptionVolume {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mount_point: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
}

/// Endpoint security / antivirus / EDR product record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecuritySoftwareRecord {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub product_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_to_date: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// OS patch / update posture.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsUpdatesInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_checked: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_count: Option<u64>,
}

/// Source kind that produced an applied field override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideSourceKind {
    Static,
    File,
    Command,
}

/// Provenance record for an overridden inventory field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OverrideRecord {
    pub source: OverrideSourceKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_value: Option<serde_json::Value>,
}

/// Detailed status for a single collector returned by `/api/v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorStatusDetail {
    pub state: CollectorState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_success: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_attempt: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl CollectorStatusDetail {
    pub fn pending() -> Self {
        Self {
            state: CollectorState::Pending,
            last_success: None,
            last_attempt: None,
            duration_ms: None,
            error: None,
        }
    }

    pub fn disabled() -> Self {
        Self {
            state: CollectorState::Disabled,
            last_success: None,
            last_attempt: None,
            duration_ms: None,
            error: None,
        }
    }
}

/// Response body for `GET /api/v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusResponse {
    pub schema: String,
    pub schema_version: u32,
    pub agent: AgentInfo,
    pub revision: u64,
    pub etag: String,
    pub started_at: DateTime<Utc>,
    pub collectors: BTreeMap<InventorySection, CollectorStatusDetail>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub override_errors: BTreeMap<String, String>,
}

/// Canonical schema identifier for `GET /` root identification responses.
pub const ROOT_SCHEMA_NAME: &str = "micro-otter.root";

/// Response body for `GET /` (root agent identification).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootIdentification {
    pub schema: String,
    pub schema_version: u32,
    pub agent: AgentInfo,
    pub endpoints: Vec<String>,
}

impl RootIdentification {
    pub fn new(agent: &AgentInfo) -> Self {
        Self {
            schema: ROOT_SCHEMA_NAME.to_string(),
            schema_version: INVENTORY_SCHEMA_VERSION,
            agent: agent.clone(),
            endpoints: vec![
                "/api/v1/all".to_string(),
                "/api/v1/identity".to_string(),
                "/api/v1/hardware".to_string(),
                "/api/v1/os".to_string(),
                "/api/v1/network".to_string(),
                "/api/v1/software".to_string(),
                "/api/v1/security".to_string(),
                "/api/v1/custom".to_string(),
                "/api/v1/status".to_string(),
            ],
        }
    }
}

/// Recursively canonicalizes JSON object key ordering inside `serde_json::Value`
/// (rebuilds objects via `BTreeMap` so serialization order is deterministic).
pub fn canonicalize_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            let old = std::mem::take(map);
            for (k, mut v) in old {
                canonicalize_json_value(&mut v);
                sorted.insert(k, v);
            }
            for (k, v) in sorted {
                map.insert(k, v);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                canonicalize_json_value(item);
            }
        }
        _ => {}
    }
}

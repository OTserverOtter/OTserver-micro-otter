//! Strongly-typed configuration model, defaults, fail-closed validation,
//! and persistent agent installation UUID management.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::inventory::InventorySection;

/// Supported configuration schema version.
pub const CONFIG_VERSION: u32 = 1;

/// Default HTTPS listen port for OTserver Micro-Otter.
pub const DEFAULT_PORT: u16 = 7984;

/// Default username for password authentication.
pub const DEFAULT_AUTH_USERNAME: &str = "otter";

/// Protected top-level inventory paths that cannot be targeted by overrides.
pub const PROTECTED_OVERRIDE_ROOTS: [&str; 6] = [
    "schema",
    "schema_version",
    "agent",
    "status",
    "overrides",
    "authentication",
];

/// Configuration loading and validation errors.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("I/O error reading/writing '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid JSON configuration: {0}")]
    Json(#[from] serde_json::Error),

    #[error("configuration validation failed: {0}")]
    Validation(String),

    #[error("invalid persistent agent UUID in '{path}': {message}")]
    InvalidAgentId { path: PathBuf, message: String },
}

/// Root configuration document (`config_version: 1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_config_version")]
    pub config_version: u32,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub authentication: AuthenticationConfig,
    #[serde(default)]
    pub collection: CollectionConfig,
    #[serde(default)]
    pub commands: CommandsConfig,
    #[serde(default)]
    pub exclude_fields: Vec<String>,
    #[serde(default)]
    pub include_original_values: bool,
    #[serde(default)]
    pub custom: BTreeMap<String, SourceConfig>,
    #[serde(default)]
    pub overrides: BTreeMap<String, SourceConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            config_version: CONFIG_VERSION,
            server: ServerConfig::default(),
            tls: TlsConfig::default(),
            authentication: AuthenticationConfig::default(),
            collection: CollectionConfig::default(),
            commands: CommandsConfig::default(),
            exclude_fields: Vec::new(),
            include_original_values: false,
            custom: BTreeMap::new(),
            overrides: BTreeMap::new(),
        }
    }
}

impl Config {
    /// Parses and validates a configuration JSON string (fail-closed).
    pub fn from_json_str(raw: &str) -> Result<Self, ConfigError> {
        let cfg: Self = serde_json::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Loads, parses, and validates a configuration JSON file from disk (fail-closed).
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        Self::from_json_str(&Self::read_file(path)?)
    }

    pub(crate) fn read_file(path: &Path) -> Result<String, ConfigError> {
        std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Performs strict, fail-closed validation of all configuration fields.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.config_version != CONFIG_VERSION {
            return Err(ConfigError::Validation(format!(
                "unsupported config_version {}; expected {}",
                self.config_version, CONFIG_VERSION
            )));
        }

        // Server settings
        if self.server.listen_addresses.is_empty() {
            return Err(ConfigError::Validation(
                "server.listen_addresses must contain at least one address".to_string(),
            ));
        }
        for addr in &self.server.listen_addresses {
            if IpAddr::from_str(addr).is_err() {
                return Err(ConfigError::Validation(format!(
                    "server.listen_addresses contains invalid IP address '{addr}'"
                )));
            }
        }
        if self.server.port == 0 {
            return Err(ConfigError::Validation(
                "server.port must be between 1 and 65535".to_string(),
            ));
        }
        if self.server.allowed_networks.is_empty() {
            return Err(ConfigError::Validation(
                "server.allowed_networks must contain at least one CIDR network".to_string(),
            ));
        }
        for cidr in &self.server.allowed_networks {
            if IpNet::from_str(cidr).is_err() {
                return Err(ConfigError::Validation(format!(
                    "server.allowed_networks contains invalid CIDR '{cidr}'"
                )));
            }
        }
        if self.server.max_connections == 0 {
            return Err(ConfigError::Validation(
                "server.max_connections must be at least 1".to_string(),
            ));
        }
        if self.server.request_timeout_ms == 0 {
            return Err(ConfigError::Validation(
                "server.request_timeout_ms must be greater than 0".to_string(),
            ));
        }
        if self.server.max_header_bytes < 1024 {
            return Err(ConfigError::Validation(
                "server.max_header_bytes must be at least 1024".to_string(),
            ));
        }

        // TLS certificate / key pair consistency
        let has_cert = self
            .tls
            .certificate_file
            .as_ref()
            .is_some_and(|p| !p.as_os_str().is_empty());
        let has_key = self
            .tls
            .private_key_file
            .as_ref()
            .is_some_and(|p| !p.as_os_str().is_empty());
        if has_cert != has_key {
            return Err(ConfigError::Validation(
                "tls.certificate_file and tls.private_key_file must both be specified or both omitted"
                    .to_string(),
            ));
        }

        // Authentication settings
        match self.authentication.mode {
            AuthMode::None => {}
            AuthMode::Password => {
                let has_pw = self
                    .authentication
                    .password_file
                    .as_ref()
                    .is_some_and(|p| !p.as_os_str().is_empty());
                if !has_pw {
                    return Err(ConfigError::Validation(
                        "authentication.password_file is required when authentication.mode is 'password'"
                            .to_string(),
                    ));
                }
                if self.authentication.username.trim().is_empty() {
                    return Err(ConfigError::Validation(
                        "authentication.username must not be empty in 'password' mode".to_string(),
                    ));
                }
            }
            AuthMode::MtlsPq => {
                let has_ca = self
                    .tls
                    .client_ca_file
                    .as_ref()
                    .is_some_and(|p| !p.as_os_str().is_empty());
                if !has_ca {
                    return Err(ConfigError::Validation(
                        "tls.client_ca_file is required when authentication.mode is 'mtls_pq'"
                            .to_string(),
                    ));
                }
            }
        }

        // Collection schedules
        for (name, sched) in [
            ("identity", &self.collection.identity),
            ("hardware", &self.collection.hardware),
            ("os", &self.collection.os),
            ("network", &self.collection.network),
            ("software", &self.collection.software),
            ("security", &self.collection.security),
        ] {
            if sched.interval_seconds == 0 {
                return Err(ConfigError::Validation(format!(
                    "collection.{name}.interval_seconds must be greater than 0"
                )));
            }
        }

        // Commands global limits
        if self.commands.max_concurrent == 0 {
            return Err(ConfigError::Validation(
                "commands.max_concurrent must be at least 1".to_string(),
            ));
        }
        if self.commands.default_timeout_ms == 0 {
            return Err(ConfigError::Validation(
                "commands.default_timeout_ms must be greater than 0".to_string(),
            ));
        }
        if self.commands.max_output_bytes == 0 {
            return Err(ConfigError::Validation(
                "commands.max_output_bytes must be greater than 0".to_string(),
            ));
        }

        // Exclude fields dot-path validation
        for path in &self.exclude_fields {
            validate_dot_path(path).map_err(|msg| {
                ConfigError::Validation(format!("invalid exclude_fields path '{path}': {msg}"))
            })?;
        }

        // Custom sources validation
        for (key, source) in &self.custom {
            if key.trim().is_empty() || key.contains('.') {
                return Err(ConfigError::Validation(format!(
                    "invalid custom key '{key}': must be non-empty and must not contain '.'"
                )));
            }
            source.validate(&format!("custom.{key}"))?;
        }

        // Overrides validation (including protected path rejection)
        for (path, source) in &self.overrides {
            validate_dot_path(path).map_err(|msg| {
                ConfigError::Validation(format!("invalid override path '{path}': {msg}"))
            })?;
            if is_protected_override_path(path) {
                return Err(ConfigError::Validation(format!(
                    "override path '{path}' targets a protected inventory path"
                )));
            }
            source.validate(&format!("overrides.{path}"))?;
        }

        Ok(())
    }

    /// Parses all configured `server.allowed_networks` into `IpNet` values.
    pub fn parsed_allowed_networks(&self) -> Result<Vec<IpNet>, ConfigError> {
        self.server
            .allowed_networks
            .iter()
            .map(|cidr| {
                IpNet::from_str(cidr).map_err(|_| {
                    ConfigError::Validation(format!(
                        "server.allowed_networks contains invalid CIDR '{cidr}'"
                    ))
                })
            })
            .collect()
    }

    /// Returns `true` when the agent is running in low-security mode (no client authentication).
    pub fn is_low_security_mode(&self) -> bool {
        self.authentication.mode == AuthMode::None
    }

    /// Returns a prominent warning banner message when running in low-security mode.
    pub fn low_security_warning_message(&self) -> Option<String> {
        if !self.is_low_security_mode() {
            return None;
        }
        Some(format!(
            "SECURITY WARNING: OTserver Micro-Otter is running in LOW-SECURITY MODE \
             (authentication.mode = \"none\"). Any client within allowed_networks ({}) \
             that supports PQ-TLS can read endpoint inventory without authentication. \
             Run 'micro-otter init --password \"<strong-password>\"' or configure \
             authentication.mode = \"password\" or \"mtls_pq\" and restrict \
             server.allowed_networks for production deployments.",
            self.server.allowed_networks.join(", ")
        ))
    }
}

/// Checks whether a dot-path targets a protected inventory root.
pub fn is_protected_override_path(path: &str) -> bool {
    let root = path.split('.').next().unwrap_or("");
    PROTECTED_OVERRIDE_ROOTS.contains(&root)
}

/// Validates a dot-delimited JSON field path (no empty segments, no whitespace-only segments).
pub fn validate_dot_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() {
        return Err("path must not be empty");
    }
    for segment in path.split('.') {
        if segment.is_empty() {
            return Err("path must not contain empty segments or leading/trailing dots");
        }
        if segment.trim() != segment {
            return Err("path segments must not contain leading or trailing whitespace");
        }
    }
    Ok(())
}

/// HTTP/TLS server configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_listen_addresses")]
    pub listen_addresses: Vec<String>,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_allowed_networks")]
    pub allowed_networks: Vec<String>,
    #[serde(default = "default_true")]
    pub compression: bool,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_max_header_bytes")]
    pub max_header_bytes: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addresses: default_listen_addresses(),
            port: default_port(),
            allowed_networks: default_allowed_networks(),
            compression: true,
            max_connections: default_max_connections(),
            request_timeout_ms: default_request_timeout_ms(),
            max_header_bytes: default_max_header_bytes(),
        }
    }
}

/// TLS certificate and trust anchor paths.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    #[serde(default)]
    pub certificate_file: Option<PathBuf>,
    #[serde(default)]
    pub private_key_file: Option<PathBuf>,
    #[serde(default)]
    pub client_ca_file: Option<PathBuf>,
}

pub use crate::protocol::AuthMode;

/// Authentication configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticationConfig {
    #[serde(default)]
    pub mode: AuthMode,
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    #[serde(default = "default_username")]
    pub username: String,
}

impl Default for AuthenticationConfig {
    fn default() -> Self {
        Self {
            mode: AuthMode::None,
            password_file: None,
            username: default_username(),
        }
    }
}

/// Schedule settings for a single collector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorScheduleConfig {
    pub enabled: bool,
    pub interval_seconds: u64,
}

/// Per-collector enablement and refresh intervals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectionConfig {
    #[serde(default = "default_identity_schedule")]
    pub identity: CollectorScheduleConfig,
    #[serde(default = "default_hardware_schedule")]
    pub hardware: CollectorScheduleConfig,
    #[serde(default = "default_os_schedule")]
    pub os: CollectorScheduleConfig,
    #[serde(default = "default_network_schedule")]
    pub network: CollectorScheduleConfig,
    #[serde(default = "default_software_schedule")]
    pub software: CollectorScheduleConfig,
    #[serde(default = "default_security_schedule")]
    pub security: CollectorScheduleConfig,
}

impl Default for CollectionConfig {
    fn default() -> Self {
        Self {
            identity: default_identity_schedule(),
            hardware: default_hardware_schedule(),
            os: default_os_schedule(),
            network: default_network_schedule(),
            software: default_software_schedule(),
            security: default_security_schedule(),
        }
    }
}

impl CollectionConfig {
    /// Returns the schedule configuration for a collector section (`None` for `Custom`).
    pub fn schedule_for(&self, section: InventorySection) -> Option<&CollectorScheduleConfig> {
        match section {
            InventorySection::Identity => Some(&self.identity),
            InventorySection::Hardware => Some(&self.hardware),
            InventorySection::Os => Some(&self.os),
            InventorySection::Network => Some(&self.network),
            InventorySection::Software => Some(&self.software),
            InventorySection::Security => Some(&self.security),
            InventorySection::Custom => None,
        }
    }
}

/// Global policy for command-backed custom fields and overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_max_concurrent_commands")]
    pub max_concurrent: usize,
    #[serde(default = "default_command_timeout_ms")]
    pub default_timeout_ms: u64,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
}

impl Default for CommandsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_concurrent: default_max_concurrent_commands(),
            default_timeout_ms: default_command_timeout_ms(),
            max_output_bytes: default_max_output_bytes(),
        }
    }
}

/// Expected JSON value type when parsing file or command output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputType {
    String,
    Integer,
    Number,
    Boolean,
    Object,
    Array,
    Null,
}

/// Target operating system filter for command sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandPlatform {
    Linux,
    Windows,
}

impl CommandPlatform {
    /// Returns `true` if this platform filter matches the current compilation target.
    pub fn matches_current_os(self) -> bool {
        match self {
            CommandPlatform::Linux => cfg!(target_os = "linux"),
            CommandPlatform::Windows => cfg!(target_os = "windows"),
        }
    }
}

/// Supported shells for shell-based command sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandShell {
    Powershell,
    Pwsh,
    Cmd,
    Bash,
    Zsh,
    Sh,
}

/// Unified source definition for `custom` fields and `overrides`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SourceConfig {
    Static {
        value: serde_json::Value,
    },
    File {
        path: PathBuf,
        output_type: OutputType,
        #[serde(default)]
        interval_seconds: Option<u64>,
        #[serde(default)]
        max_stale_seconds: Option<u64>,
    },
    Command {
        #[serde(default)]
        platform: Option<CommandPlatform>,
        #[serde(default)]
        executable: Option<String>,
        #[serde(default)]
        arguments: Vec<String>,
        #[serde(default)]
        shell: Option<CommandShell>,
        #[serde(default)]
        command: Option<String>,
        output_type: OutputType,
        #[serde(default)]
        interval_seconds: Option<u64>,
        #[serde(default)]
        timeout_ms: Option<u64>,
        #[serde(default)]
        max_output_bytes: Option<usize>,
        #[serde(default)]
        max_stale_seconds: Option<u64>,
    },
}

impl SourceConfig {
    /// Validates a single source definition.
    pub fn validate(&self, context: &str) -> Result<(), ConfigError> {
        match self {
            SourceConfig::Static { .. } => Ok(()),
            SourceConfig::File {
                path,
                interval_seconds,
                ..
            } => {
                if path.as_os_str().is_empty() {
                    return Err(ConfigError::Validation(format!(
                        "{context}: file source path must not be empty"
                    )));
                }
                if *interval_seconds == Some(0) {
                    return Err(ConfigError::Validation(format!(
                        "{context}: interval_seconds must be greater than 0"
                    )));
                }
                Ok(())
            }
            SourceConfig::Command {
                executable,
                arguments,
                shell,
                command,
                interval_seconds,
                timeout_ms,
                max_output_bytes,
                ..
            } => {
                let has_exec = executable.as_deref().is_some_and(|s| !s.trim().is_empty());
                let has_shell = shell.is_some();
                let has_cmd = command.as_deref().is_some_and(|s| !s.trim().is_empty());

                if has_exec && (has_shell || has_cmd) {
                    return Err(ConfigError::Validation(format!(
                        "{context}: command source cannot specify both 'executable' and 'shell'/'command'"
                    )));
                }
                if !has_exec && !(has_shell && has_cmd) {
                    return Err(ConfigError::Validation(format!(
                        "{context}: command source must specify either 'executable' or both 'shell' and 'command'"
                    )));
                }
                if has_shell && !arguments.is_empty() {
                    return Err(ConfigError::Validation(format!(
                        "{context}: 'arguments' cannot be used with 'shell'; use 'command' instead"
                    )));
                }
                if *interval_seconds == Some(0) {
                    return Err(ConfigError::Validation(format!(
                        "{context}: interval_seconds must be greater than 0"
                    )));
                }
                if *timeout_ms == Some(0) {
                    return Err(ConfigError::Validation(format!(
                        "{context}: timeout_ms must be greater than 0"
                    )));
                }
                if *max_output_bytes == Some(0) {
                    return Err(ConfigError::Validation(format!(
                        "{context}: max_output_bytes must be greater than 0"
                    )));
                }
                Ok(())
            }
        }
    }

    /// Returns `max_stale_seconds` if configured on this source.
    pub fn max_stale_seconds(&self) -> Option<u64> {
        match self {
            SourceConfig::Static { .. } => None,
            SourceConfig::File {
                max_stale_seconds, ..
            }
            | SourceConfig::Command {
                max_stale_seconds, ..
            } => *max_stale_seconds,
        }
    }

    /// Returns the source kind for override provenance records.
    pub fn override_source_kind(&self) -> crate::inventory::OverrideSourceKind {
        match self {
            SourceConfig::Static { .. } => crate::inventory::OverrideSourceKind::Static,
            SourceConfig::File { .. } => crate::inventory::OverrideSourceKind::File,
            SourceConfig::Command { .. } => crate::inventory::OverrideSourceKind::Command,
        }
    }
}

/// Loads the persistent installation UUID from `state_file`, or generates a new UUIDv4
/// and persists it to `state_file` (creating parent directories as needed).
pub fn load_or_create_agent_id(state_file: &Path) -> Result<Uuid, ConfigError> {
    use std::io::{ErrorKind, Write};

    let io_error = |source| ConfigError::Io {
        path: state_file.to_path_buf(),
        source,
    };
    let parse_id = |raw: String| {
        Uuid::parse_str(raw.trim()).map_err(|e| ConfigError::InvalidAgentId {
            path: state_file.to_path_buf(),
            message: e.to_string(),
        })
    };
    match std::fs::read_to_string(state_file) {
        Ok(raw) => return parse_id(raw),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(error)),
    }

    if let Some(parent) = state_file.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let id = Uuid::new_v4();
    let staging = state_file.with_extension(format!("{id}.tmp"));
    let mut file = std::fs::File::create_new(&staging).map_err(io_error)?;
    let result = writeln!(file, "{id}").and_then(|()| file.sync_all());
    drop(file);
    // Publish the complete file without replacing an ID created by a concurrent process.
    let result = result.and_then(|()| std::fs::hard_link(&staging, state_file));
    let _ = std::fs::remove_file(staging);
    match result {
        Ok(()) => Ok(id),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            parse_id(std::fs::read_to_string(state_file).map_err(io_error)?)
        }
        Err(error) => Err(io_error(error)),
    }
}

/// Indicates which scope a resolved configuration or data path came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathScope {
    /// Explicitly supplied via CLI flag (`--config` or `--data-dir`).
    Explicit,
    /// User-scoped directory (`$XDG_CONFIG_HOME` / `$HOME/.config` or `%APPDATA%`).
    User,
    /// System-wide global directory (`/etc/micro-otter` or `C:\ProgramData\Micro-Otter`).
    Global,
}

/// Resolved configuration file and persistent data directory paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPaths {
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub config_scope: PathScope,
    pub data_scope: PathScope,
}

/// Returns the system-wide global configuration file path.
pub fn global_config_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\ProgramData\Micro-Otter\config.json")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/etc/micro-otter/config.json")
    }
}

/// Returns the system-wide global persistent data directory path.
pub fn global_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\ProgramData\Micro-Otter")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/var/lib/micro-otter")
    }
}

fn non_empty_env<F>(get_env: &F, key: &str) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<String>,
{
    get_env(key)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Computes the user-scoped configuration file path using the provided environment lookup.
pub fn user_config_path_from_env<F>(get_env: F) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<String>,
{
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = non_empty_env(&get_env, "APPDATA") {
            return Some(appdata.join("Micro-Otter").join("config.json"));
        }
        non_empty_env(&get_env, "USERPROFILE").map(|profile| {
            profile
                .join(".config")
                .join("micro-otter")
                .join("config.json")
        })
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(xdg) = non_empty_env(&get_env, "XDG_CONFIG_HOME") {
            return Some(xdg.join("micro-otter").join("config.json"));
        }
        non_empty_env(&get_env, "HOME")
            .map(|home| home.join(".config").join("micro-otter").join("config.json"))
    }
}

/// Computes the user-scoped persistent data directory path using the provided environment lookup.
pub fn user_data_dir_from_env<F>(get_env: F) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<String>,
{
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = non_empty_env(&get_env, "LOCALAPPDATA") {
            return Some(local.join("Micro-Otter"));
        }
        non_empty_env(&get_env, "USERPROFILE")
            .map(|profile| profile.join(".local").join("share").join("micro-otter"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(xdg) = non_empty_env(&get_env, "XDG_DATA_HOME") {
            return Some(xdg.join("micro-otter"));
        }
        non_empty_env(&get_env, "HOME")
            .map(|home| home.join(".local").join("share").join("micro-otter"))
    }
}

/// Returns the user-scoped configuration file path from the current process environment.
pub fn user_config_path() -> Option<PathBuf> {
    user_config_path_from_env(|k| std::env::var(k).ok())
}

/// Returns the user-scoped persistent data directory path from the current process environment.
pub fn user_data_dir() -> Option<PathBuf> {
    user_data_dir_from_env(|k| std::env::var(k).ok())
}

/// Resolves config and data paths with user-first -> global fallback semantics.
///
/// Lookup order when `explicit_config` is `None`:
/// 1. `user_config` if available and it exists on disk
/// 2. `global_config` if it exists on disk
/// 3. `user_config` if available (non-root first-run default), otherwise `global_config`
///
/// When `explicit_data_dir` is `None`, the data directory is paired with the resolved
/// config scope: global config -> `global_data`, otherwise `user_data` (falling back
/// to `global_data` only if no user home directory can be determined).
pub fn resolve_paths_with(
    explicit_config: Option<PathBuf>,
    explicit_data_dir: Option<PathBuf>,
    user_config: Option<PathBuf>,
    user_data: Option<PathBuf>,
    global_config: PathBuf,
    global_data: PathBuf,
) -> ResolvedPaths {
    let (config_path, config_scope) = if let Some(path) = explicit_config {
        (path, PathScope::Explicit)
    } else if let Some(ref uc) = user_config
        && uc.exists()
    {
        (uc.clone(), PathScope::User)
    } else if global_config.exists() {
        (global_config, PathScope::Global)
    } else if let Some(uc) = user_config {
        (uc, PathScope::User)
    } else {
        (global_config, PathScope::Global)
    };

    let (data_dir, data_scope) = if let Some(dir) = explicit_data_dir {
        (dir, PathScope::Explicit)
    } else if config_scope == PathScope::Global {
        (global_data, PathScope::Global)
    } else if let Some(ud) = user_data {
        (ud, PathScope::User)
    } else {
        (global_data, PathScope::Global)
    };

    ResolvedPaths {
        config_path,
        data_dir,
        config_scope,
        data_scope,
    }
}

/// Resolves config and data paths for `micro-otter init` / `micro-otter init --global`.
///
/// - When `global` is `true`, always targets `global_config` (and `global_data` unless
///   `explicit_data_dir` is provided).
/// - When `global` is `false`, targets `explicit_config` if given, otherwise `user_config`
///   (falling back to `global_config` only if no user home directory can be determined).
pub fn resolve_init_paths_with(
    global: bool,
    explicit_config: Option<PathBuf>,
    explicit_data_dir: Option<PathBuf>,
    user_config: Option<PathBuf>,
    user_data: Option<PathBuf>,
    global_config: PathBuf,
    global_data: PathBuf,
) -> ResolvedPaths {
    if global {
        let (data_dir, data_scope) = match explicit_data_dir {
            Some(dir) => (dir, PathScope::Explicit),
            None => (global_data, PathScope::Global),
        };
        return ResolvedPaths {
            config_path: global_config,
            data_dir,
            config_scope: PathScope::Global,
            data_scope,
        };
    }

    let (config_path, config_scope) = if let Some(path) = explicit_config {
        (path, PathScope::Explicit)
    } else if let Some(uc) = user_config {
        (uc, PathScope::User)
    } else {
        (global_config, PathScope::Global)
    };

    let (data_dir, data_scope) = if let Some(dir) = explicit_data_dir {
        (dir, PathScope::Explicit)
    } else if let Some(ud) = user_data {
        (ud, PathScope::User)
    } else {
        (global_data, PathScope::Global)
    };

    ResolvedPaths {
        config_path,
        data_dir,
        config_scope,
        data_scope,
    }
}

/// Resolves config and data paths using the current process environment.
pub fn resolve_paths(
    explicit_config: Option<PathBuf>,
    explicit_data_dir: Option<PathBuf>,
) -> ResolvedPaths {
    resolve_paths_with(
        explicit_config,
        explicit_data_dir,
        user_config_path(),
        user_data_dir(),
        global_config_path(),
        global_data_dir(),
    )
}

/// Resolves config and data paths for `init` using the current process environment.
pub fn resolve_init_paths(
    global: bool,
    explicit_config: Option<PathBuf>,
    explicit_data_dir: Option<PathBuf>,
) -> ResolvedPaths {
    resolve_init_paths_with(
        global,
        explicit_config,
        explicit_data_dir,
        user_config_path(),
        user_data_dir(),
        global_config_path(),
        global_data_dir(),
    )
}

fn default_config_version() -> u32 {
    CONFIG_VERSION
}

fn default_listen_addresses() -> Vec<String> {
    vec!["0.0.0.0".to_string(), "::".to_string()]
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

fn default_allowed_networks() -> Vec<String> {
    vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
}

fn default_true() -> bool {
    true
}

fn default_max_connections() -> usize {
    16
}

fn default_request_timeout_ms() -> u64 {
    5000
}

fn default_max_header_bytes() -> usize {
    8192
}

fn default_username() -> String {
    DEFAULT_AUTH_USERNAME.to_string()
}

fn default_identity_schedule() -> CollectorScheduleConfig {
    CollectorScheduleConfig {
        enabled: true,
        interval_seconds: 3600,
    }
}

fn default_hardware_schedule() -> CollectorScheduleConfig {
    CollectorScheduleConfig {
        enabled: true,
        interval_seconds: 3600,
    }
}

fn default_os_schedule() -> CollectorScheduleConfig {
    CollectorScheduleConfig {
        enabled: true,
        interval_seconds: 3600,
    }
}

fn default_network_schedule() -> CollectorScheduleConfig {
    CollectorScheduleConfig {
        enabled: true,
        interval_seconds: 300,
    }
}

fn default_software_schedule() -> CollectorScheduleConfig {
    CollectorScheduleConfig {
        enabled: true,
        interval_seconds: 21600,
    }
}

fn default_security_schedule() -> CollectorScheduleConfig {
    CollectorScheduleConfig {
        enabled: false,
        interval_seconds: 3600,
    }
}

fn default_max_concurrent_commands() -> usize {
    1
}

fn default_command_timeout_ms() -> u64 {
    3000
}

fn default_max_output_bytes() -> usize {
    65536
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn default_config_is_valid_and_matches_spec_defaults() {
        let cfg = Config::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.config_version, 1);
        assert_eq!(cfg.server.listen_addresses, vec!["0.0.0.0", "::"]);
        assert_eq!(cfg.server.port, 7984);
        assert_eq!(cfg.server.allowed_networks, vec!["0.0.0.0/0", "::/0"]);
        assert!(cfg.server.compression);
        assert_eq!(cfg.server.max_connections, 16);
        assert_eq!(cfg.server.request_timeout_ms, 5000);
        assert_eq!(cfg.server.max_header_bytes, 8192);
        assert_eq!(cfg.authentication.mode, AuthMode::None);
        assert_eq!(cfg.authentication.username, "otter");
        assert!(cfg.collection.identity.enabled);
        assert_eq!(cfg.collection.identity.interval_seconds, 3600);
        assert_eq!(cfg.collection.network.interval_seconds, 300);
        assert_eq!(cfg.collection.software.interval_seconds, 21600);
        assert!(!cfg.collection.security.enabled);
        assert!(!cfg.commands.enabled);
        assert_eq!(cfg.commands.max_concurrent, 1);
        assert_eq!(cfg.commands.default_timeout_ms, 3000);
        assert_eq!(cfg.commands.max_output_bytes, 65536);
        assert!(cfg.is_low_security_mode());
        assert!(cfg.low_security_warning_message().is_some());
    }

    #[test]
    fn rejects_invalid_config_version() {
        let cfg = Config {
            config_version: 2,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_invalid_cidr() {
        let mut cfg = Config::default();
        cfg.server.allowed_networks = vec!["10.0.0.0/99".to_string()];
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_password_mode_without_password_file() {
        let mut cfg = Config::default();
        cfg.authentication.mode = AuthMode::Password;
        assert!(cfg.validate().is_err());

        cfg.authentication.password_file = Some(PathBuf::from("/etc/micro-otter/password"));
        assert!(cfg.validate().is_ok());
        assert!(!cfg.is_low_security_mode());
        assert!(cfg.low_security_warning_message().is_none());
    }

    #[test]
    fn rejects_mtls_pq_without_client_ca() {
        let mut cfg = Config::default();
        cfg.authentication.mode = AuthMode::MtlsPq;
        assert!(cfg.validate().is_err());

        cfg.tls.client_ca_file = Some(PathBuf::from("/etc/micro-otter/ca.pem"));
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_mismatched_tls_cert_key_pair() {
        let mut cfg = Config::default();
        cfg.tls.certificate_file = Some(PathBuf::from("/etc/micro-otter/cert.pem"));
        assert!(cfg.validate().is_err());

        cfg.tls.private_key_file = Some(PathBuf::from("/etc/micro-otter/key.pem"));
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_protected_override_paths() {
        for protected in [
            "schema",
            "schema_version",
            "agent",
            "agent.id",
            "status",
            "status.identity",
            "overrides",
            "authentication",
        ] {
            let mut cfg = Config::default();
            cfg.overrides.insert(
                protected.to_string(),
                SourceConfig::Static {
                    value: serde_json::json!("x"),
                },
            );
            assert!(
                cfg.validate().is_err(),
                "expected protected path '{protected}' to be rejected"
            );
        }
    }

    #[test]
    fn rejects_invalid_intervals_and_timeouts() {
        let mut cfg = Config::default();
        cfg.collection.network.interval_seconds = 0;
        assert!(cfg.validate().is_err());

        let mut cfg = Config::default();
        cfg.commands.default_timeout_ms = 0;
        assert!(cfg.validate().is_err());

        let mut cfg = Config::default();
        cfg.server.request_timeout_ms = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn persists_and_reloads_agent_uuid() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state").join("agent-id");
        let first = load_or_create_agent_id(&path).unwrap();
        let second = load_or_create_agent_id(&path).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn parses_all_workspace_example_configs() {
        let examples_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
        if !examples_dir.is_dir() {
            return;
        }
        for entry in std::fs::read_dir(&examples_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                Config::from_file(&path).unwrap_or_else(|e| {
                    panic!("example '{}' failed validation: {e}", path.display())
                });
            }
        }
    }

    #[test]
    fn path_resolution_explicit_config_wins() {
        let dir = tempdir().unwrap();
        let user_cfg = dir.path().join("user/config.json");
        let user_data = dir.path().join("user/data");
        let global_cfg = dir.path().join("global/config.json");
        let global_data = dir.path().join("global/data");
        let explicit_cfg = dir.path().join("custom/config.json");

        std::fs::create_dir_all(user_cfg.parent().unwrap()).unwrap();
        std::fs::create_dir_all(global_cfg.parent().unwrap()).unwrap();
        std::fs::write(&user_cfg, "{}").unwrap();
        std::fs::write(&global_cfg, "{}").unwrap();

        let resolved = resolve_paths_with(
            Some(explicit_cfg.clone()),
            None,
            Some(user_cfg),
            Some(user_data.clone()),
            global_cfg,
            global_data,
        );
        assert_eq!(resolved.config_path, explicit_cfg);
        assert_eq!(resolved.config_scope, PathScope::Explicit);
        assert_eq!(resolved.data_dir, user_data);
        assert_eq!(resolved.data_scope, PathScope::User);
    }

    #[test]
    fn path_resolution_user_beats_global_when_both_exist() {
        let dir = tempdir().unwrap();
        let user_cfg = dir.path().join("user/config.json");
        let user_data = dir.path().join("user/data");
        let global_cfg = dir.path().join("global/config.json");
        let global_data = dir.path().join("global/data");

        std::fs::create_dir_all(user_cfg.parent().unwrap()).unwrap();
        std::fs::create_dir_all(global_cfg.parent().unwrap()).unwrap();
        std::fs::write(&user_cfg, "{}").unwrap();
        std::fs::write(&global_cfg, "{}").unwrap();

        let resolved = resolve_paths_with(
            None,
            None,
            Some(user_cfg.clone()),
            Some(user_data.clone()),
            global_cfg,
            global_data,
        );
        assert_eq!(resolved.config_path, user_cfg);
        assert_eq!(resolved.config_scope, PathScope::User);
        assert_eq!(resolved.data_dir, user_data);
        assert_eq!(resolved.data_scope, PathScope::User);
    }

    #[test]
    fn path_resolution_falls_back_to_global_when_only_global_exists() {
        let dir = tempdir().unwrap();
        let user_cfg = dir.path().join("user/config.json");
        let user_data = dir.path().join("user/data");
        let global_cfg = dir.path().join("global/config.json");
        let global_data = dir.path().join("global/data");

        std::fs::create_dir_all(global_cfg.parent().unwrap()).unwrap();
        std::fs::write(&global_cfg, "{}").unwrap();

        let resolved = resolve_paths_with(
            None,
            None,
            Some(user_cfg),
            Some(user_data),
            global_cfg.clone(),
            global_data.clone(),
        );
        assert_eq!(resolved.config_path, global_cfg);
        assert_eq!(resolved.config_scope, PathScope::Global);
        assert_eq!(resolved.data_dir, global_data);
        assert_eq!(resolved.data_scope, PathScope::Global);
    }

    #[test]
    fn path_resolution_defaults_to_user_when_neither_exists() {
        let dir = tempdir().unwrap();
        let user_cfg = dir.path().join("user/config.json");
        let user_data = dir.path().join("user/data");
        let global_cfg = dir.path().join("global/config.json");
        let global_data = dir.path().join("global/data");

        let resolved = resolve_paths_with(
            None,
            None,
            Some(user_cfg.clone()),
            Some(user_data.clone()),
            global_cfg,
            global_data,
        );
        assert_eq!(resolved.config_path, user_cfg);
        assert_eq!(resolved.config_scope, PathScope::User);
        assert_eq!(resolved.data_dir, user_data);
        assert_eq!(resolved.data_scope, PathScope::User);
    }

    #[test]
    fn init_global_selects_global_paths_and_default_init_selects_user_paths() {
        let dir = tempdir().unwrap();
        let user_cfg = dir.path().join("user/config.json");
        let user_data = dir.path().join("user/data");
        let global_cfg = global_config_path();
        let global_data = global_data_dir();

        // init --global always selects global paths even if user config exists
        std::fs::create_dir_all(user_cfg.parent().unwrap()).unwrap();
        std::fs::write(&user_cfg, "{}").unwrap();

        let init_global = resolve_init_paths_with(
            true,
            None,
            None,
            Some(user_cfg.clone()),
            Some(user_data.clone()),
            global_cfg.clone(),
            global_data.clone(),
        );
        assert_eq!(init_global.config_path, global_cfg);
        assert_eq!(init_global.config_scope, PathScope::Global);
        assert_eq!(init_global.data_dir, global_data);
        assert_eq!(init_global.data_scope, PathScope::Global);

        // init without --global always selects user paths
        let init_user = resolve_init_paths_with(
            false,
            None,
            None,
            Some(user_cfg.clone()),
            Some(user_data.clone()),
            global_cfg,
            global_data,
        );
        assert_eq!(init_user.config_path, user_cfg);
        assert_eq!(init_user.config_scope, PathScope::User);
        assert_eq!(init_user.data_dir, user_data);
        assert_eq!(init_user.data_scope, PathScope::User);
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn unix_user_paths_honor_xdg_and_fall_back_to_home() {
        let cfg_xdg = user_config_path_from_env(|k| match k {
            "XDG_CONFIG_HOME" => Some("/tmp/xdg-cfg".to_string()),
            "HOME" => Some("/home/alice".to_string()),
            _ => None,
        });
        assert_eq!(
            cfg_xdg,
            Some(PathBuf::from("/tmp/xdg-cfg/micro-otter/config.json"))
        );

        let data_xdg = user_data_dir_from_env(|k| match k {
            "XDG_DATA_HOME" => Some("/tmp/xdg-data".to_string()),
            "HOME" => Some("/home/alice".to_string()),
            _ => None,
        });
        assert_eq!(data_xdg, Some(PathBuf::from("/tmp/xdg-data/micro-otter")));

        // Empty XDG env vars fall back to HOME
        let cfg_home = user_config_path_from_env(|k| match k {
            "XDG_CONFIG_HOME" => Some("   ".to_string()),
            "HOME" => Some("/home/alice".to_string()),
            _ => None,
        });
        assert_eq!(
            cfg_home,
            Some(PathBuf::from("/home/alice/.config/micro-otter/config.json"))
        );

        let data_home = user_data_dir_from_env(|k| match k {
            "XDG_DATA_HOME" => Some("".to_string()),
            "HOME" => Some("/home/alice".to_string()),
            _ => None,
        });
        assert_eq!(
            data_home,
            Some(PathBuf::from("/home/alice/.local/share/micro-otter"))
        );
    }
}

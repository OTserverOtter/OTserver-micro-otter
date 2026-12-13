//! Reusable high-level application and agent lifecycle API for OTserver Micro-Otter.
//!
//! All non-CLI business logic lives here so Rust consumers (such as OTserver Otter or
//! embedded agents) can initialize state, validate configurations, run one-shot offline
//! collection, inspect certificates, run diagnostics, or embed a full running PQ-TLS
//! inventory agent without invoking the CLI binary.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use rand::rngs::OsRng;
use thiserror::Error;
use tracing::{info, warn};
use uuid::Uuid;

use crate::cache::InventoryCache;
use crate::collect::CollectError;
use crate::collectors::build_collectors;
use crate::config::{
    AuthMode, Config, ConfigError, PathScope, ResolvedPaths, load_or_create_agent_id, user_data_dir,
};
use crate::inventory::{AgentInfo, InventoryDocument, InventorySection};
use crate::overrides::{OverrideEngine, OverrideError};
use crate::scheduler::{InventoryScheduler, SchedulerConfig, SchedulerHandle};
use crate::server::certificates::{
    CertificateError, CertificateInfo, EXPIRY_WARNING_DAYS, LoadedCertificateMaterial,
    default_tls_paths, load_and_validate_pem, load_or_generate_server_cert, regenerate_certificate,
};
use crate::server::tls::{TlsError, build_server_tls_config};
use crate::server::{HttpsServer, ServerError, ServerHandle};
use crate::sources::SourceEvaluator;

/// Embedded JSON Schema for `configuration-v1.schema.json`.
pub const CONFIG_SCHEMA_JSON: &str = include_str!("../contracts/configuration-v1.schema.json");

/// Errors returned by high-level [`crate::app`] operations.
#[derive(Debug, Error)]
pub enum AppError {
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),

    #[error("certificate error: {0}")]
    Certificate(#[from] CertificateError),

    #[error("TLS error: {0}")]
    Tls(#[from] TlsError),

    #[error("server error: {0}")]
    Server(#[from] ServerError),

    #[error("override engine error: {0}")]
    Override(#[from] OverrideError),

    #[error("configuration schema validation failed: {0}")]
    SchemaValidation(String),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("{0}")]
    InvalidState(String),
}

impl AppError {
    /// Returns `true` if the underlying cause is an OS `PermissionDenied` error.
    pub fn is_permission_denied(&self) -> bool {
        match self {
            AppError::Config(ConfigError::Io { source, .. })
            | AppError::Certificate(CertificateError::Io { source, .. })
            | AppError::Io { source, .. } => source.kind() == io::ErrorKind::PermissionDenied,
            AppError::Server(ServerError::Bind { source, .. }) => {
                source.kind() == io::ErrorKind::PermissionDenied
            }
            AppError::Server(ServerError::Certificate(CertificateError::Io { source, .. })) => {
                source.kind() == io::ErrorKind::PermissionDenied
            }
            _ => false,
        }
    }
}

/// Returns the canonical path to the persistent agent UUID file under `data_dir`.
pub fn agent_id_path(data_dir: &Path) -> PathBuf {
    data_dir.join("agent-id")
}

/// Security mode configuration applied during [`init_installation_with_options`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum InitSecurity {
    /// Leave existing config authentication untouched (or default `none` for a new config).
    #[default]
    KeepOrNone,
    /// Explicitly configure `authentication.mode = "none"`.
    None,
    /// Configure HTTP Basic password authentication over PQ-TLS.
    /// Writes the password to `password_file` (defaulting to `<data_dir>/password`, mode `0600`).
    Password {
        password: String,
        username: Option<String>,
        password_file: Option<PathBuf>,
    },
    /// Configure mutual PQ-TLS (`mtls_pq`) using the given client CA PEM file path.
    MtlsPq { client_ca_file: PathBuf },
}

/// Options for [`init_installation_with_options`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InitOptions {
    pub security: InitSecurity,
}

/// Result of [`init_installation`] and [`init_installation_with_options`].
#[derive(Debug, Clone)]
pub struct InitResult {
    pub config_path: PathBuf,
    pub config_existed: bool,
    pub data_dir: PathBuf,
    pub agent_id: Uuid,
    pub certificate: CertificateInfo,
    pub auth_mode: AuthMode,
    pub password_file: Option<PathBuf>,
}

/// Persists a [`Config`] to `config_path` as pretty-printed JSON.
pub fn write_config_file(config_path: &Path, config: &Config) -> Result<(), AppError> {
    let serialized = serde_json::to_string_pretty(config)?;
    write_atomic_file(config_path, format!("{serialized}\n").as_bytes(), false)
}

/// Loads an existing JSON configuration file or initializes a default one when
/// `create_if_missing` is `true`. Returns `(config, existed)`.
pub fn load_or_init_config(
    config_path: &Path,
    create_if_missing: bool,
) -> Result<(Config, bool), AppError> {
    if config_path.exists() {
        let cfg = Config::from_file(config_path)?;
        return Ok((cfg, true));
    }

    let default_cfg = Config::default();
    if create_if_missing {
        write_config_file(config_path, &default_cfg)?;
    }

    Ok((default_cfg, false))
}

/// Initializes default configuration (if absent), persistent agent UUID, and managed
/// self-signed ML-DSA-65 TLS certificate.
pub fn init_installation(paths: &ResolvedPaths) -> Result<InitResult, AppError> {
    init_installation_with_options(paths, &InitOptions::default())
}

/// Initializes default configuration (if absent), optionally applies security settings
/// (such as password authentication or mutual PQ-TLS), creates the persistent agent UUID,
/// and generates/loads the managed self-signed ML-DSA-65 TLS certificate.
pub fn init_installation_with_options(
    paths: &ResolvedPaths,
    options: &InitOptions,
) -> Result<InitResult, AppError> {
    let config_path = &paths.config_path;
    let data_dir = &paths.data_dir;

    let (mut config, config_existed) = load_or_init_config(config_path, true)?;
    let mut config_modified = false;

    match &options.security {
        InitSecurity::KeepOrNone => {}
        InitSecurity::None => {
            config.authentication.mode = AuthMode::None;
            config.authentication.password_file = None;
            config.tls.client_ca_file = None;
            config_modified = true;
        }
        InitSecurity::Password {
            password,
            username,
            password_file,
        } => {
            if password.trim().is_empty() {
                return Err(AppError::InvalidState(
                    "password must not be empty".to_string(),
                ));
            }
            let pw_path = password_file
                .clone()
                .unwrap_or_else(|| data_dir.join("password"));
            config.authentication.mode = AuthMode::Password;
            config.authentication.password_file = Some(pw_path.clone());
            config.tls.client_ca_file = None;
            if let Some(user) = username {
                let trimmed = user.trim();
                if trimmed.is_empty() {
                    return Err(AppError::InvalidState(
                        "username must not be empty".to_string(),
                    ));
                }
                config.authentication.username = trimmed.to_string();
            }
            config.validate()?;
            write_password_file(&pw_path, password)?;
            config_modified = true;
        }
        InitSecurity::MtlsPq { client_ca_file } => {
            if client_ca_file.as_os_str().is_empty() {
                return Err(AppError::InvalidState(
                    "client_ca_file must not be empty".to_string(),
                ));
            }
            config.authentication.mode = AuthMode::MtlsPq;
            config.authentication.password_file = None;
            config.tls.client_ca_file = Some(client_ca_file.clone());
            config_modified = true;
        }
    }

    if config_modified {
        config.validate()?;
        write_config_file(config_path, &config)?;
        if config.authentication.mode != AuthMode::Password {
            remove_managed_password(data_dir)?;
        }
    }

    let agent_id = load_or_create_agent_id(&agent_id_path(data_dir))?;
    let cert_material =
        load_or_generate_server_cert(&config.tls, data_dir, &config.server.listen_addresses)?;

    Ok(InitResult {
        config_path: config_path.clone(),
        config_existed,
        data_dir: data_dir.clone(),
        agent_id,
        certificate: cert_material.info,
        auth_mode: config.authentication.mode,
        password_file: config.authentication.password_file.clone(),
    })
}

/// Runs a single bounded offline inventory collection pass using an explicit [`Config`] and
/// agent UUID, returning the canonical, override-applied [`InventoryDocument`].
pub async fn collect_inventory_with_config(
    config: Arc<Config>,
    agent_id: Uuid,
) -> Result<InventoryDocument, AppError> {
    crate::collect::collect_inventory_with_config(config, agent_id)
        .await
        .map_err(|err| match err {
            CollectError::InvalidOptions(msg) => AppError::InvalidState(msg),
            CollectError::Config(e) => AppError::Config(e),
            CollectError::Override(e) => AppError::Override(e),
            CollectError::Json(e) => AppError::Json(e),
        })
}

/// Loads configuration and persistent agent UUID from `paths` (falling back cleanly to
/// defaults / user data dir / ephemeral UUID when unwritable) and runs a single offline
/// inventory collection pass.
pub async fn collect_inventory_once(paths: &ResolvedPaths) -> Result<InventoryDocument, AppError> {
    let config = if paths.config_path.exists() {
        Config::from_file(&paths.config_path)?
    } else {
        Config::default()
    };
    config.validate()?;
    let config = Arc::new(config);

    let agent_id = load_or_create_agent_id(&agent_id_path(&paths.data_dir))
        .or_else(|err| {
            if paths.data_scope == PathScope::Global
                && let Some(fallback_dir) = user_data_dir()
            {
                return load_or_create_agent_id(&agent_id_path(&fallback_dir));
            }
            Err(err)
        })
        .unwrap_or_else(|_| Uuid::new_v4());

    collect_inventory_with_config(config, agent_id).await
}

/// Collects local inventory offline and writes the serialized JSON document to `output`.
pub async fn export_inventory_to_file(
    paths: &ResolvedPaths,
    output: &Path,
    pretty: bool,
) -> Result<InventoryDocument, AppError> {
    let doc = collect_inventory_once(paths).await?;
    let json = if pretty {
        serde_json::to_string_pretty(&doc)?
    } else {
        serde_json::to_string(&doc)?
    };

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| AppError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    fs::write(output, format!("{json}\n")).map_err(|source| AppError::Io {
        path: output.to_path_buf(),
        source,
    })?;

    Ok(doc)
}

/// Validates a raw JSON configuration string against BOTH `configuration-v1.schema.json`
/// and strict fail-closed runtime validation (`Config::from_json_str`).
pub fn validate_config_json(raw: &str) -> Result<Config, AppError> {
    let schema_val: serde_json::Value = serde_json::from_str(CONFIG_SCHEMA_JSON)?;
    let validator = jsonschema::validator_for(&schema_val)
        .map_err(|e| AppError::SchemaValidation(format!("failed to compile config schema: {e}")))?;
    let instance: serde_json::Value = serde_json::from_str(raw)?;
    if let Err(err) = validator.validate(&instance) {
        return Err(AppError::SchemaValidation(err.to_string()));
    }

    let cfg = Config::from_json_str(raw)?;
    Ok(cfg)
}

/// Reads and validates a configuration file against both `configuration-v1.schema.json`
/// and strict runtime rules.
pub fn validate_config_file(config_path: &Path) -> Result<Config, AppError> {
    if !config_path.exists() {
        return Err(AppError::InvalidState(format!(
            "configuration file '{}' does not exist",
            config_path.display()
        )));
    }
    let raw = fs::read_to_string(config_path).map_err(|source| AppError::Io {
        path: config_path.to_path_buf(),
        source,
    })?;
    validate_config_json(&raw)
}

/// Generates a 256-bit high-entropy CSPRNG password (43 URL-safe base64 characters).
pub fn generate_high_entropy_password() -> String {
    let mut entropy = [0u8; 32];
    OsRng.fill_bytes(&mut entropy);
    URL_SAFE_NO_PAD.encode(entropy)
}

/// Writes `password` to `path` with restricted permissions (`0600` on Unix).
pub fn write_password_file(path: &Path, password: &str) -> Result<(), AppError> {
    write_atomic_file(path, format!("{password}\n").as_bytes(), true)
}

/// Removes the app-managed password without deleting caller-provided credential files.
pub fn remove_managed_password(data_dir: &Path) -> Result<(), AppError> {
    let path = data_dir.join("password");
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(AppError::Io { path, source }),
    }
}

fn write_atomic_file(path: &Path, bytes: &[u8], private: bool) -> Result<(), AppError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| AppError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let temporary = path.with_file_name(format!(".micro-otter-{}.tmp", Uuid::new_v4()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = if private {
            0o600
        } else {
            fs::symlink_metadata(path)
                .ok()
                .filter(|metadata| metadata.is_file())
                .map_or(0o666, |metadata| metadata.permissions().mode() & 0o777)
        };
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = private;

    let mut file = opts.open(&temporary).map_err(|source| AppError::Io {
        path: temporary.clone(),
        source,
    })?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let replaced = written.and_then(|()| fs::rename(&temporary, path));
    if replaced.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    replaced.map_err(|source| AppError::Io {
        path: path.to_owned(),
        source,
    })
}

/// Loads and validates the existing ML-DSA-65 server certificate configured in `config`
/// or managed under `data_dir/tls/`.
pub fn load_existing_certificate(
    config: &Config,
    data_dir: &Path,
) -> Result<LoadedCertificateMaterial, AppError> {
    let (cert_path, key_path) = match (&config.tls.certificate_file, &config.tls.private_key_file) {
        (Some(c), Some(k)) => (c.clone(), k.clone()),
        _ => default_tls_paths(data_dir),
    };
    if !cert_path.exists() {
        return Err(AppError::InvalidState(format!(
            "certificate '{}' not found; run 'micro-otter init' first",
            cert_path.display()
        )));
    }
    Ok(load_and_validate_pem(&cert_path, &key_path)?)
}

/// Explicitly regenerates the managed self-signed ML-DSA-65 server certificate under `data_dir`.
/// Refuses to overwrite when explicit `tls.certificate_file` or `tls.private_key_file` is set.
pub fn regenerate_managed_certificate(
    config: &Config,
    data_dir: &Path,
) -> Result<LoadedCertificateMaterial, AppError> {
    if config.tls.certificate_file.is_some() || config.tls.private_key_file.is_some() {
        return Err(AppError::InvalidState(
            "refusing to regenerate: explicit tls.certificate_file/private_key_file is configured"
                .to_string(),
        ));
    }
    Ok(regenerate_certificate(
        data_dir,
        &config.server.listen_addresses,
    )?)
}

/// Severity of an individual [`DoctorCheck`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorCheckStatus {
    Ok,
    Warn,
    Fail,
}

/// Single diagnostic finding produced by [`run_doctor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub status: DoctorCheckStatus,
    pub category: String,
    pub message: String,
}

/// Structured diagnostic report returned by [`run_doctor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    /// Returns the number of fatal (`Fail`) findings.
    pub fn fatal_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == DoctorCheckStatus::Fail)
            .count()
    }

    /// Returns `true` when no fatal (`Fail`) findings were reported.
    pub fn is_healthy(&self) -> bool {
        self.fatal_count() == 0
    }
}

/// Diagnoses configuration, security mode, persistent UUID, TLS certificate & key
/// permissions, and enabled collectors without mutating state.
pub fn run_doctor(config_path: &Path, data_dir: &Path) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Config check
    let config = if config_path.exists() {
        match Config::from_file(config_path) {
            Ok(cfg) => {
                checks.push(DoctorCheck {
                    status: DoctorCheckStatus::Ok,
                    category: "Config".to_string(),
                    message: format!("{} (valid)", config_path.display()),
                });
                cfg
            }
            Err(err) => {
                checks.push(DoctorCheck {
                    status: DoctorCheckStatus::Fail,
                    category: "Config".to_string(),
                    message: format!("{} ({err})", config_path.display()),
                });
                Config::default()
            }
        }
    } else {
        checks.push(DoctorCheck {
            status: DoctorCheckStatus::Warn,
            category: "Config".to_string(),
            message: format!("{} not found (would use defaults)", config_path.display()),
        });
        Config::default()
    };

    // 2. Security mode
    if config.is_low_security_mode() {
        checks.push(DoctorCheck {
            status: DoctorCheckStatus::Warn,
            category: "Security mode".to_string(),
            message: "LOW-SECURITY MODE (authentication.mode = \"none\"); recommend running 'micro-otter init --password \"<strong-password>\"'".to_string(),
        });
    } else {
        checks.push(DoctorCheck {
            status: DoctorCheckStatus::Ok,
            category: "Security mode".to_string(),
            message: format!("authentication.mode = {:?}", config.authentication.mode),
        });
    }

    // 3. Persistent UUID
    let id_file = agent_id_path(data_dir);
    if id_file.exists() {
        match load_or_create_agent_id(&id_file) {
            Ok(id) => checks.push(DoctorCheck {
                status: DoctorCheckStatus::Ok,
                category: "Agent ID".to_string(),
                message: format!("{id} ({})", id_file.display()),
            }),
            Err(err) => checks.push(DoctorCheck {
                status: DoctorCheckStatus::Fail,
                category: "Agent ID".to_string(),
                message: err.to_string(),
            }),
        }
    } else {
        checks.push(DoctorCheck {
            status: DoctorCheckStatus::Warn,
            category: "Agent ID".to_string(),
            message: format!("{} not initialized yet", id_file.display()),
        });
    }

    // 4. TLS certificate & key permissions
    match load_existing_certificate(&config, data_dir) {
        Ok(mat) => {
            let days = mat.info.days_until_expiry;
            if days <= EXPIRY_WARNING_DAYS {
                checks.push(DoctorCheck {
                    status: DoctorCheckStatus::Warn,
                    category: "TLS Cert".to_string(),
                    message: format!(
                        "{} expires in {days} days (SHA-256: {})",
                        mat.info.certificate_path.display(),
                        mat.info.sha256_fingerprint
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    status: DoctorCheckStatus::Ok,
                    category: "TLS Cert".to_string(),
                    message: format!(
                        "ML-DSA-65 valid ({days} days remaining, SHA-256: {})",
                        mat.info.sha256_fingerprint
                    ),
                });
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let key_path = config
                    .tls
                    .private_key_file
                    .clone()
                    .unwrap_or_else(|| default_tls_paths(data_dir).1);
                if let Ok(meta) = fs::metadata(&key_path) {
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        checks.push(DoctorCheck {
                            status: DoctorCheckStatus::Warn,
                            category: "Key permissions".to_string(),
                            message: format!(
                                "'{}' has mode {:o}; recommend 0600",
                                key_path.display(),
                                mode
                            ),
                        });
                    } else {
                        checks.push(DoctorCheck {
                            status: DoctorCheckStatus::Ok,
                            category: "Key permissions".to_string(),
                            message: format!("'{}' ({:o})", key_path.display(), mode),
                        });
                    }
                }
            }
        }
        Err(err) => {
            checks.push(DoctorCheck {
                status: DoctorCheckStatus::Warn,
                category: "TLS Cert".to_string(),
                message: err.to_string(),
            });
        }
    }

    // 5. Collectors
    let collectors = build_collectors(&config);
    let enabled_names: Vec<&str> = collectors.iter().map(|c| c.name()).collect();
    checks.push(DoctorCheck {
        status: DoctorCheckStatus::Ok,
        category: format!(
            "Collectors enabled ({}/{})",
            enabled_names.len(),
            InventorySection::COLLECTORS.len()
        ),
        message: enabled_names.join(", "),
    });

    DoctorReport { checks }
}

/// Handle to a running OTserver Micro-Otter agent (background scheduler + PQ-HTTPS server).
pub struct RunningAgent {
    agent_id: Uuid,
    config: Arc<Config>,
    active_data_dir: PathBuf,
    local_addrs: Vec<SocketAddr>,
    cert_info: CertificateInfo,
    cache: Arc<InventoryCache>,
    server_handle: ServerHandle,
    scheduler_handle: SchedulerHandle,
}

impl RunningAgent {
    /// Persistent agent UUID.
    pub fn agent_id(&self) -> Uuid {
        self.agent_id
    }

    /// Active validated configuration.
    pub fn config(&self) -> &Arc<Config> {
        &self.config
    }

    /// Active persistent data directory (after any global->user fallback).
    pub fn active_data_dir(&self) -> &Path {
        &self.active_data_dir
    }

    /// All bound TCP listener socket addresses.
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Metadata of the active ML-DSA-65 server certificate.
    pub fn cert_info(&self) -> &CertificateInfo {
        &self.cert_info
    }

    /// Shared atomic in-memory inventory cache.
    pub fn cache(&self) -> &Arc<InventoryCache> {
        &self.cache
    }

    /// Returns a prominent warning message when running in low-security (`none`) mode.
    pub fn low_security_warning(&self) -> Option<String> {
        self.config.low_security_warning_message()
    }

    /// Gracefully stops the HTTPS server and background collector scheduler.
    pub async fn shutdown(self) {
        self.server_handle.shutdown().await;
        self.scheduler_handle.shutdown().await;
    }
}

/// Validated on-disk configuration for a single startup attempt.
pub struct StartupConfig {
    contents: String,
    config: Config,
}

impl StartupConfig {
    /// Reads an existing config once, retaining the exact bytes for the startup check.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let contents = Config::read_file(path)?;
        let config = Config::from_json_str(&contents)?;
        Ok(Self { contents, config })
    }

    /// Settings for any platform-specific checks before starting the agent.
    pub fn config(&self) -> &Config {
        &self.config
    }
}

/// Wires configuration, persistent UUID, ML-DSA-65 TLS, collectors, background scheduler,
/// atomic cache, and PQ-TLS [`HttpsServer`], returning a [`RunningAgent`] handle.
pub async fn start_agent(paths: &ResolvedPaths) -> Result<RunningAgent, AppError> {
    start_agent_with_port_override(paths, None).await
}

/// Same as [`start_agent`], allowing an optional port override (e.g. `Some(0)` for
/// OS-assigned ephemeral ports in embedded or test scenarios).
pub async fn start_agent_with_port_override(
    paths: &ResolvedPaths,
    port_override: Option<u16>,
) -> Result<RunningAgent, AppError> {
    let snapshot = StartupConfig::from_file(&paths.config_path)?;
    start_agent_with_config(paths, snapshot, port_override).await
}

/// Starts from the supplied snapshot after confirming that its config file has not changed.
pub async fn start_agent_with_config(
    paths: &ResolvedPaths,
    snapshot: StartupConfig,
    port_override: Option<u16>,
) -> Result<RunningAgent, AppError> {
    if Config::read_file(&paths.config_path)? != snapshot.contents {
        return Err(AppError::InvalidState(
            "Configuration changed during startup; restart the agent.".into(),
        ));
    }
    let config = Arc::new(snapshot.config);

    // Load or generate the persistent installation UUID.
    let mut active_data_dir = paths.data_dir.clone();
    let agent_id = match load_or_create_agent_id(&agent_id_path(&active_data_dir)) {
        Ok(id) => id,
        Err(ConfigError::Io { source, .. })
            if source.kind() == io::ErrorKind::PermissionDenied
                && paths.data_scope == PathScope::Global =>
        {
            if let Some(fallback_dir) = user_data_dir() {
                warn!(
                    global_data_dir = %active_data_dir.display(),
                    user_data_dir = %fallback_dir.display(),
                    "global data directory is not accessible; falling back to user data directory"
                );
                active_data_dir = fallback_dir;
                load_or_create_agent_id(&agent_id_path(&active_data_dir))?
            } else {
                return Err(AppError::Io {
                    path: active_data_dir,
                    source,
                });
            }
        }
        Err(e) => return Err(e.into()),
    };

    let agent_info = AgentInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        id: agent_id,
    };

    // Load or generate the ML-DSA-65 server certificate.
    let cert_material = match load_or_generate_server_cert(
        &config.tls,
        &active_data_dir,
        &config.server.listen_addresses,
    ) {
        Ok(mat) => mat,
        Err(CertificateError::Io { source, .. })
            if source.kind() == io::ErrorKind::PermissionDenied
                && paths.data_scope == PathScope::Global
                && config.tls.certificate_file.is_none()
                && config.tls.private_key_file.is_none() =>
        {
            if let Some(fallback_dir) = user_data_dir()
                && fallback_dir != active_data_dir
            {
                warn!(
                    global_data_dir = %active_data_dir.display(),
                    user_data_dir = %fallback_dir.display(),
                    "global TLS data directory is not accessible; falling back to user data directory"
                );
                active_data_dir = fallback_dir;
                load_or_generate_server_cert(
                    &config.tls,
                    &active_data_dir,
                    &config.server.listen_addresses,
                )?
            } else {
                return Err(AppError::Io {
                    path: active_data_dir,
                    source,
                });
            }
        }
        Err(e) => return Err(e.into()),
    };

    if cert_material.info.days_until_expiry <= EXPIRY_WARNING_DAYS {
        warn!(
            days_remaining = cert_material.info.days_until_expiry,
            not_after = %cert_material.info.not_after,
            "server TLS certificate is expiring soon"
        );
    }

    // Validate the PQ-TLS 1.3 profile before starting collectors.
    let _ = build_server_tls_config(&config, &cert_material)?;

    // Initialize the override engine, cache, and collectors.
    let evaluator = SourceEvaluator::new(config.commands.clone());
    let override_engine = Arc::new(OverrideEngine::new(evaluator)?);
    let cache = Arc::new(InventoryCache::new(
        agent_info,
        Arc::clone(&config),
        override_engine,
    ));
    let collectors = build_collectors(&config);

    // Start the scheduler with bounded initial collection.
    let scheduler = InventoryScheduler::new(
        Arc::clone(&config),
        Arc::clone(&cache),
        collectors,
        SchedulerConfig::default(),
    );
    let scheduler_handle = scheduler.start().await;

    // Bind and start the PQ-TLS HTTPS server.
    let server = HttpsServer::bind_with_port_override(
        Arc::clone(&config),
        Arc::clone(&cache),
        &active_data_dir,
        port_override,
    )
    .await?;
    let local_addrs = server.local_addrs().to_vec();
    let cert_info = server.cert_info().clone();
    let server_handle = server.start();

    info!(
        agent_id = %agent_id,
        listeners = ?local_addrs,
        cert_fingerprint = %cert_info.sha256_fingerprint,
        "OTserver Micro-Otter serving PQ-TLS 1.3 inventory API"
    );

    Ok(RunningAgent {
        agent_id,
        config,
        active_data_dir,
        local_addrs,
        cert_info,
        cache,
        server_handle,
        scheduler_handle,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::resolve_init_paths;

    #[tokio::test]
    async fn startup_rejects_replaced_or_missing_config_before_using_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let paths = resolve_init_paths(
            false,
            Some(dir.path().join("config.json")),
            Some(dir.path().join("data")),
        );
        let mut config = Config::default();
        config.authentication.mode = AuthMode::Password;
        config.authentication.password_file = Some(dir.path().join("original-password"));
        write_config_file(&paths.config_path, &config).unwrap();
        let snapshot = StartupConfig::from_file(&paths.config_path).unwrap();
        assert_eq!(snapshot.config(), &config);

        config.authentication.password_file = Some(dir.path().join("unchecked-password"));
        write_config_file(&paths.config_path, &config).unwrap();
        assert!(matches!(
            start_agent_with_config(&paths, snapshot, Some(0)).await,
            Err(AppError::InvalidState(message)) if message.contains("Configuration changed")
        ));

        let snapshot = StartupConfig::from_file(&paths.config_path).unwrap();
        fs::remove_file(&paths.config_path).unwrap();
        assert!(matches!(
            start_agent_with_config(&paths, snapshot, Some(0)).await,
            Err(AppError::Config(ConfigError::Io { source, .. }))
                if source.kind() == io::ErrorKind::NotFound
        ));
        assert!(matches!(
            start_agent_with_port_override(&paths, Some(0)).await,
            Err(AppError::Config(ConfigError::Io { source, .. }))
                if source.kind() == io::ErrorKind::NotFound
        ));
        assert!(!paths.config_path.exists());
        assert!(!paths.data_dir.exists());
    }

    #[tokio::test]
    async fn startup_accepts_explicit_none_mode_and_preserves_its_ip_policy() {
        let dir = tempfile::tempdir().unwrap();
        let paths = resolve_init_paths(
            false,
            Some(dir.path().join("config.json")),
            Some(dir.path().join("data")),
        );
        let mut config = Config::default();
        config.server.listen_addresses = vec!["127.0.0.1".into()];
        write_config_file(&paths.config_path, &config).unwrap();

        let agent = start_agent_with_port_override(&paths, Some(0))
            .await
            .unwrap();
        assert_eq!(agent.config().as_ref(), &config);
        assert_eq!(agent.config().authentication.mode, AuthMode::None);
        assert_eq!(
            agent.config().server.allowed_networks,
            ["0.0.0.0/0", "::/0"]
        );
        agent.shutdown().await;
    }

    #[test]
    fn init_with_password_sets_auth_mode_and_writes_password_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = resolve_init_paths(
            false,
            Some(dir.path().join("config.json")),
            Some(dir.path().join("data")),
        );
        let result = init_installation_with_options(
            &paths,
            &InitOptions {
                security: InitSecurity::Password {
                    password: "super-secret-test-password".to_string(),
                    username: Some("scanner".to_string()),
                    password_file: None,
                },
            },
        )
        .expect("init with password should succeed");

        assert_eq!(result.auth_mode, AuthMode::Password);
        let pw_file = result.password_file.expect("password file path");
        assert!(pw_file.exists());
        assert_eq!(
            fs::read_to_string(&pw_file).unwrap().trim(),
            "super-secret-test-password"
        );

        let validated = validate_config_file(&result.config_path).expect("valid config");
        assert_eq!(validated.authentication.mode, AuthMode::Password);
        assert_eq!(validated.authentication.username, "scanner");
        assert_eq!(
            validated.authentication.password_file.as_ref(),
            Some(&pw_file)
        );

        let switched = init_installation_with_options(
            &paths,
            &InitOptions {
                security: InitSecurity::None,
            },
        )
        .expect("switch away from password mode");
        assert_eq!(switched.auth_mode, AuthMode::None);
        assert!(switched.password_file.is_none());
        assert!(!pw_file.exists());
    }

    #[cfg(unix)]
    #[test]
    fn password_write_replaces_a_symlink_with_a_private_file() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original");
        fs::write(&original, b"unchanged").unwrap();
        let password = dir.path().join("password");
        symlink(&original, &password).unwrap();
        write_password_file(&password, "replacement").unwrap();
        assert_eq!(fs::read_to_string(original).unwrap(), "unchanged");
        assert_eq!(fs::read_to_string(&password).unwrap(), "replacement\n");
        assert_eq!(
            fs::symlink_metadata(password).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn init_with_empty_password_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = resolve_init_paths(
            false,
            Some(dir.path().join("config.json")),
            Some(dir.path().join("data")),
        );
        let err = init_installation_with_options(
            &paths,
            &InitOptions {
                security: InitSecurity::Password {
                    password: "   ".to_string(),
                    username: None,
                    password_file: None,
                },
            },
        )
        .expect_err("empty password must fail");
        assert!(err.to_string().contains("password must not be empty"));
    }

    #[test]
    fn init_without_security_reports_none_and_doctor_recommends_password() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = resolve_init_paths(
            false,
            Some(dir.path().join("config.json")),
            Some(dir.path().join("data")),
        );
        let result = init_installation(&paths).expect("default init");
        assert_eq!(result.auth_mode, AuthMode::None);
        assert!(result.password_file.is_none());

        let report = run_doctor(&result.config_path, &result.data_dir);
        let sec = report
            .checks
            .iter()
            .find(|c| c.category == "Security mode")
            .expect("security mode check");
        assert_eq!(sec.status, DoctorCheckStatus::Warn);
        assert!(sec.message.contains("micro-otter init --password"));

        let cfg = Config::from_file(&result.config_path).unwrap();
        let warning = cfg.low_security_warning_message().expect("warning");
        assert!(warning.contains("micro-otter init --password"));
    }
}

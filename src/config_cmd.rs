use std::io::{self, IsTerminal};
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

use clap::{Args, Subcommand, ValueEnum};
use ipnet::IpNet;

use micro_otter::app::{
    generate_high_entropy_password, remove_managed_password, validate_config_json,
    write_config_file, write_password_file,
};
use micro_otter::config::{
    AuthMode, Config, ResolvedPaths, global_config_path, global_data_dir, resolve_paths,
};

use super::{
    CliAuthMode, cmd_validate_config, prompt_password_confirmed, read_password_from_stdin,
};

#[derive(Args)]
pub struct ConfigArgs {
    /// Target the global system configuration (/etc/micro-otter/config.json on Linux,
    /// C:\ProgramData\Micro-Otter\config.json on Windows).
    #[arg(long, conflicts_with = "config")]
    pub global: bool,

    #[command(subcommand)]
    pub action: ConfigAction,
}

#[derive(Subcommand)]
pub enum ConfigAction {
    /// Display the current configuration summary (or full JSON with --json).
    Show {
        /// Print raw configuration JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Update common configuration settings atomically and validate before saving.
    Set(Box<ConfigSetArgs>),
    /// Validate the configuration against both runtime rules and configuration-v1.schema.json.
    Validate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CollectorName {
    Identity,
    Hardware,
    Os,
    Network,
    Software,
    Security,
}

#[derive(Args)]
pub struct ConfigSetArgs {
    // --- Authentication ---
    /// Authentication mode (none, password, or mtls_pq).
    #[arg(long, value_enum, value_name = "MODE")]
    pub auth_mode: Option<CliAuthMode>,

    /// Username for HTTP Basic password authentication.
    #[arg(long, value_name = "USERNAME")]
    pub username: Option<String>,

    /// Set a new password from the command line (prefer --password-stdin or --prompt-password).
    #[arg(
        long,
        value_name = "PASSWORD",
        conflicts_with_all = ["password_stdin", "prompt_password", "generate_password"]
    )]
    pub password: Option<String>,

    /// Read a new password from the first line of standard input.
    #[arg(
        long,
        conflicts_with_all = ["password", "prompt_password", "generate_password"]
    )]
    pub password_stdin: bool,

    /// Interactively prompt for a new password (hidden terminal input with confirmation).
    #[arg(
        long,
        conflicts_with_all = ["password", "password_stdin", "generate_password"]
    )]
    pub prompt_password: bool,

    /// Generate a new 256-bit CSPRNG password, write it to the password file, and print it once.
    #[arg(
        long,
        conflicts_with_all = ["password", "password_stdin", "prompt_password"]
    )]
    pub generate_password: bool,

    /// Path to the password file used in password authentication mode.
    #[arg(long, value_name = "PATH")]
    pub password_file: Option<PathBuf>,

    // --- TLS / Certificates ---
    /// Path to a custom ML-DSA-65 server certificate PEM file.
    #[arg(long, value_name = "PATH", conflicts_with = "managed_certificate")]
    pub certificate_file: Option<PathBuf>,

    /// Path to a custom ML-DSA-65 server private key PEM file.
    #[arg(long, value_name = "PATH", conflicts_with = "managed_certificate")]
    pub private_key_file: Option<PathBuf>,

    /// Revert to the auto-managed self-signed ML-DSA-65 server certificate.
    #[arg(
        long,
        conflicts_with_all = ["certificate_file", "private_key_file"]
    )]
    pub managed_certificate: bool,

    /// Path to the client CA PEM file for mutual post-quantum TLS (mtls_pq).
    #[arg(long, value_name = "PATH", conflicts_with = "clear_client_ca")]
    pub client_ca_file: Option<PathBuf>,

    /// Clear tls.client_ca_file.
    #[arg(long, conflicts_with = "client_ca_file")]
    pub clear_client_ca: bool,

    // --- Server / Network ---
    /// HTTPS listen port (1-65535).
    #[arg(long, value_name = "PORT")]
    pub port: Option<u16>,

    /// Replace server.listen_addresses (repeatable or comma-separated IP addresses).
    #[arg(long = "listen-address", value_name = "IP", value_delimiter = ',')]
    pub listen_addresses: Vec<String>,

    /// Replace server.allowed_networks (repeatable or comma-separated IPs or CIDRs).
    #[arg(
        long = "allowed-network",
        alias = "allowed-host",
        value_name = "CIDR_OR_IP",
        value_delimiter = ',',
        conflicts_with_all = ["add_allowed_networks", "remove_allowed_networks"]
    )]
    pub allowed_networks: Vec<String>,

    /// Add one or more allowed IPs or CIDRs to server.allowed_networks.
    #[arg(
        long = "add-allowed-network",
        alias = "add-allowed-host",
        value_name = "CIDR_OR_IP",
        value_delimiter = ','
    )]
    pub add_allowed_networks: Vec<String>,

    /// Remove one or more allowed IPs or CIDRs from server.allowed_networks.
    #[arg(
        long = "remove-allowed-network",
        alias = "remove-allowed-host",
        value_name = "CIDR_OR_IP",
        value_delimiter = ','
    )]
    pub remove_allowed_networks: Vec<String>,

    /// Enable or disable gzip response compression.
    #[arg(long, value_name = "BOOL")]
    pub compression: Option<bool>,

    /// Maximum concurrent HTTPS connections.
    #[arg(long, value_name = "COUNT")]
    pub max_connections: Option<usize>,

    // --- Collectors & Commands ---
    /// Enable one or more collectors (repeatable or comma-separated).
    #[arg(long = "enable-collector", value_enum, value_delimiter = ',')]
    pub enable_collectors: Vec<CollectorName>,

    /// Disable one or more collectors (repeatable or comma-separated).
    #[arg(long = "disable-collector", value_enum, value_delimiter = ',')]
    pub disable_collectors: Vec<CollectorName>,

    /// Enable or disable opt-in custom/override command sources.
    #[arg(long, value_name = "BOOL")]
    pub commands_enabled: Option<bool>,
}

impl ConfigSetArgs {
    fn has_any_change(&self) -> bool {
        self.auth_mode.is_some()
            || self.username.is_some()
            || self.password.is_some()
            || self.password_stdin
            || self.prompt_password
            || self.generate_password
            || self.password_file.is_some()
            || self.certificate_file.is_some()
            || self.private_key_file.is_some()
            || self.managed_certificate
            || self.client_ca_file.is_some()
            || self.clear_client_ca
            || self.port.is_some()
            || !self.listen_addresses.is_empty()
            || !self.allowed_networks.is_empty()
            || !self.add_allowed_networks.is_empty()
            || !self.remove_allowed_networks.is_empty()
            || self.compression.is_some()
            || self.max_connections.is_some()
            || !self.enable_collectors.is_empty()
            || !self.disable_collectors.is_empty()
            || self.commands_enabled.is_some()
    }
}

pub async fn run_config(
    args: ConfigArgs,
    explicit_config: Option<PathBuf>,
    explicit_data_dir: Option<PathBuf>,
) -> Result<(), String> {
    let paths = if args.global {
        resolve_paths(
            Some(global_config_path()),
            Some(explicit_data_dir.unwrap_or_else(global_data_dir)),
        )
    } else {
        resolve_paths(explicit_config, explicit_data_dir)
    };

    match args.action {
        ConfigAction::Show { json } => cmd_config_show(&paths, json),
        ConfigAction::Validate => cmd_validate_config(&paths.config_path),
        ConfigAction::Set(set_args) => {
            #[cfg(windows)]
            if args.global {
                super::service_windows::protect_service_data(&paths).await?;
            }
            cmd_config_set(&paths, *set_args)
        }
    }
}

fn cmd_config_show(paths: &ResolvedPaths, json: bool) -> Result<(), String> {
    if !paths.config_path.exists() {
        return Err(format!(
            "configuration file '{}' does not exist; run 'micro-otter init' first",
            paths.config_path.display()
        ));
    }
    let cfg = Config::from_file(&paths.config_path).map_err(|e| e.to_string())?;
    if json {
        let formatted = serde_json::to_string_pretty(&cfg)
            .map_err(|e| format!("failed to format config JSON: {e}"))?;
        println!("{formatted}");
        return Ok(());
    }

    println!("Config File:       {}", paths.config_path.display());
    println!("Data Directory:    {}", paths.data_dir.display());
    println!();
    println!("Authentication:");
    println!("  mode:            {:?}", cfg.authentication.mode);
    println!("  username:        {}", cfg.authentication.username);
    println!(
        "  password_file:   {}",
        cfg.authentication
            .password_file
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(none)".to_string())
    );
    println!();
    println!("Server:");
    println!(
        "  listen:          {}",
        cfg.server.listen_addresses.join(", ")
    );
    println!("  port:            {}", cfg.server.port);
    println!(
        "  allowed_networks: {}",
        cfg.server.allowed_networks.join(", ")
    );
    println!("  compression:     {}", cfg.server.compression);
    println!("  max_connections: {}", cfg.server.max_connections);
    println!();
    println!("TLS:");
    println!(
        "  certificate:     {}",
        cfg.tls
            .certificate_file
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(managed self-signed)".to_string())
    );
    println!(
        "  private_key:     {}",
        cfg.tls
            .private_key_file
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(managed self-signed)".to_string())
    );
    println!(
        "  client_ca:       {}",
        cfg.tls
            .client_ca_file
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(none)".to_string())
    );
    println!();
    println!("Collectors:");
    for (name, sched) in [
        ("identity", &cfg.collection.identity),
        ("hardware", &cfg.collection.hardware),
        ("os", &cfg.collection.os),
        ("network", &cfg.collection.network),
        ("software", &cfg.collection.software),
        ("security", &cfg.collection.security),
    ] {
        let state = if sched.enabled { "enabled" } else { "disabled" };
        println!(
            "  {name:<10}       {state} (interval={}s)",
            sched.interval_seconds
        );
    }
    println!();
    println!("Commands:");
    println!("  enabled:         {}", cfg.commands.enabled);
    Ok(())
}

fn cmd_config_set(paths: &ResolvedPaths, args: ConfigSetArgs) -> Result<(), String> {
    if !args.has_any_change() {
        return Err(
            "no configuration changes specified; run 'micro-otter config set --help' for options"
                .into(),
        );
    }
    if !paths.config_path.exists() {
        return Err(format!(
            "configuration file '{}' does not exist; run 'micro-otter init' first",
            paths.config_path.display()
        ));
    }

    let mut cfg = Config::from_file(&paths.config_path).map_err(|e| e.to_string())?;
    let mut generated_password: Option<String> = None;

    // 1. Resolve any new password material first.
    let mut new_password: Option<String> = if let Some(pw) = args.password {
        Some(pw)
    } else if args.password_stdin {
        Some(read_password_from_stdin()?)
    } else if args.prompt_password {
        if !io::stdin().is_terminal() {
            return Err("--prompt-password requires an interactive terminal".into());
        }
        Some(prompt_password_confirmed()?)
    } else if args.generate_password {
        let pw = generate_high_entropy_password();
        generated_password = Some(pw.clone());
        Some(pw)
    } else {
        None
    };

    if let Some(ref pw) = new_password
        && (pw.trim().is_empty() || pw.contains(['\r', '\n']))
    {
        return Err("password must be nonempty and contain no line breaks".into());
    }

    // 2. TLS settings (apply before auth mode so --auth-mode mtls_pq sees --client-ca-file).
    if args.managed_certificate {
        cfg.tls.certificate_file = None;
        cfg.tls.private_key_file = None;
    } else {
        if let Some(cert) = args.certificate_file {
            if cert.as_os_str().is_empty() {
                return Err("--certificate-file must not be empty".into());
            }
            cfg.tls.certificate_file = Some(cert);
        }
        if let Some(key) = args.private_key_file {
            if key.as_os_str().is_empty() {
                return Err("--private-key-file must not be empty".into());
            }
            cfg.tls.private_key_file = Some(key);
        }
    }
    if args.clear_client_ca {
        cfg.tls.client_ca_file = None;
    } else if let Some(ca) = args.client_ca_file {
        if ca.as_os_str().is_empty() {
            return Err("--client-ca-file must not be empty".into());
        }
        cfg.tls.client_ca_file = Some(ca);
    }

    // 3. Authentication settings.
    if let Some(username) = args.username {
        let trimmed = username.trim();
        if trimmed.is_empty() {
            return Err("--username must not be empty".into());
        }
        cfg.authentication.username = trimmed.to_string();
    }

    if let Some(pw_file) = args.password_file {
        if pw_file.as_os_str().is_empty() {
            return Err("--password-file must not be empty".into());
        }
        cfg.authentication.password_file = Some(pw_file);
    }

    let target_auth_mode = match args.auth_mode {
        Some(CliAuthMode::None) => {
            if new_password.is_some() {
                return Err("--auth-mode none cannot be combined with a password option".into());
            }
            Some(AuthMode::None)
        }
        Some(CliAuthMode::Password) => Some(AuthMode::Password),
        Some(CliAuthMode::MtlsPq) => {
            if new_password.is_some() {
                return Err("--auth-mode mtls_pq cannot be combined with a password option".into());
            }
            Some(AuthMode::MtlsPq)
        }
        None => {
            if new_password.is_some() {
                Some(AuthMode::Password)
            } else {
                None
            }
        }
    };

    if let Some(mode) = target_auth_mode {
        cfg.authentication.mode = mode;
        match mode {
            AuthMode::None => {
                cfg.authentication.password_file = None;
                cfg.tls.client_ca_file = None;
            }
            AuthMode::Password => {
                cfg.tls.client_ca_file = None;
                if cfg.authentication.password_file.is_none() {
                    let abs_data_dir = std::path::absolute(&paths.data_dir)
                        .map_err(|e| format!("failed to resolve data directory: {e}"))?;
                    cfg.authentication.password_file = Some(abs_data_dir.join("password"));
                }
                if new_password.is_none() {
                    let pw_exists = cfg
                        .authentication
                        .password_file
                        .as_ref()
                        .is_some_and(|p| p.exists());
                    if !pw_exists {
                        if io::stdin().is_terminal() {
                            let pw = prompt_password_confirmed()?;
                            if pw.trim().is_empty() || pw.contains(['\r', '\n']) {
                                return Err(
                                    "password must be nonempty and contain no line breaks".into()
                                );
                            }
                            new_password = Some(pw);
                        } else {
                            return Err(
                                "password mode requires an existing --password-file or one of \
                                 --password, --password-stdin, --prompt-password, or --generate-password"
                                    .into(),
                            );
                        }
                    }
                }
            }
            AuthMode::MtlsPq => {
                cfg.authentication.password_file = None;
                if cfg.tls.client_ca_file.is_none() {
                    return Err("--auth-mode mtls_pq requires --client-ca-file <PATH>".into());
                }
            }
        }
    }

    // 4. Server & network settings.
    if let Some(port) = args.port {
        cfg.server.port = port;
    }
    if !args.listen_addresses.is_empty() {
        cfg.server.listen_addresses = args
            .listen_addresses
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if !args.allowed_networks.is_empty() {
        let mut normalized = Vec::new();
        for entry in args.allowed_networks {
            let cidr = normalize_allowed_network(&entry)?;
            if !normalized.contains(&cidr) {
                normalized.push(cidr);
            }
        }
        cfg.server.allowed_networks = normalized;
    } else {
        for entry in args.add_allowed_networks {
            let cidr = normalize_allowed_network(&entry)?;
            if !cfg.server.allowed_networks.contains(&cidr) {
                cfg.server.allowed_networks.push(cidr);
            }
        }
        for entry in args.remove_allowed_networks {
            let cidr = normalize_allowed_network(&entry)?;
            cfg.server.allowed_networks.retain(|existing| {
                normalize_allowed_network(existing).ok().as_deref() != Some(cidr.as_str())
                    && existing != &entry
            });
        }
    }
    if let Some(compression) = args.compression {
        cfg.server.compression = compression;
    }
    if let Some(max_connections) = args.max_connections {
        cfg.server.max_connections = max_connections;
    }

    // 5. Collector & command settings.
    for collector in &args.enable_collectors {
        if args.disable_collectors.contains(collector) {
            return Err(format!(
                "collector '{collector:?}' cannot be both enabled and disabled"
            ));
        }
        set_collector_enabled(&mut cfg, *collector, true);
    }
    for collector in &args.disable_collectors {
        set_collector_enabled(&mut cfg, *collector, false);
    }
    if let Some(enabled) = args.commands_enabled {
        cfg.commands.enabled = enabled;
    }

    // 6. Validate against BOTH runtime rules and configuration-v1.schema.json before writing.
    let serialized = serde_json::to_string_pretty(&cfg)
        .map_err(|e| format!("failed to serialize configuration: {e}"))?;
    validate_config_json(&serialized).map_err(|e| e.to_string())?;

    // 7. Persist password file (if updated) and configuration atomically.
    if let Some(ref pw) = new_password {
        let pw_path = cfg
            .authentication
            .password_file
            .as_ref()
            .ok_or("password_file is missing")?;
        write_password_file(pw_path, pw).map_err(|e| e.to_string())?;
    }

    write_config_file(&paths.config_path, &cfg).map_err(|e| e.to_string())?;

    if cfg.authentication.mode != AuthMode::Password {
        let _ = remove_managed_password(&paths.data_dir);
    }

    #[cfg(target_os = "linux")]
    super::service_linux::apply_global_permissions(
        paths,
        cfg.authentication.password_file.as_deref(),
    )?;

    println!("Updated configuration: {}", paths.config_path.display());
    println!("  auth_mode:        {:?}", cfg.authentication.mode);
    if cfg.authentication.mode == AuthMode::Password {
        println!("  username:         {}", cfg.authentication.username);
        if let Some(ref pw_file) = cfg.authentication.password_file {
            println!("  password_file:    {}", pw_file.display());
        }
    }
    println!(
        "  allowed_networks: {}",
        cfg.server.allowed_networks.join(", ")
    );
    println!(
        "  listen:           {} (port {})",
        cfg.server.listen_addresses.join(", "),
        cfg.server.port
    );
    if let Some(pw) = generated_password {
        println!("  generated_password: {pw}");
    }
    println!("Restart the micro-otter service if it is running for changes to take effect.");
    Ok(())
}

/// Normalizes either a CIDR block (`10.0.0.0/24`) or a bare host IP (`10.0.0.5`, `fd00::1`)
/// into a canonical CIDR string (`10.0.0.5/32`, `fd00::1/128`).
fn normalize_allowed_network(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("allowed network/host must not be empty".into());
    }
    if let Ok(net) = IpNet::from_str(trimmed) {
        return Ok(net.to_string());
    }
    if let Ok(ip) = IpAddr::from_str(trimmed) {
        let net = match ip {
            IpAddr::V4(v4) => IpNet::V4(ipnet::Ipv4Net::new(v4, 32).expect("valid /32")),
            IpAddr::V6(v6) => IpNet::V6(ipnet::Ipv6Net::new(v6, 128).expect("valid /128")),
        };
        return Ok(net.to_string());
    }
    Err(format!(
        "invalid IP address or CIDR network '{trimmed}' (expected e.g. '10.0.0.5' or '10.0.0.0/24')"
    ))
}

fn set_collector_enabled(cfg: &mut Config, collector: CollectorName, enabled: bool) {
    match collector {
        CollectorName::Identity => cfg.collection.identity.enabled = enabled,
        CollectorName::Hardware => cfg.collection.hardware.enabled = enabled,
        CollectorName::Os => cfg.collection.os.enabled = enabled,
        CollectorName::Network => cfg.collection.network.enabled = enabled,
        CollectorName::Software => cfg.collection.software.enabled = enabled,
        CollectorName::Security => cfg.collection.security.enabled = enabled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_allowed_network_accepts_cidrs_and_bare_ips() {
        assert_eq!(
            normalize_allowed_network("10.0.0.0/8").unwrap(),
            "10.0.0.0/8"
        );
        assert_eq!(
            normalize_allowed_network("192.168.1.42").unwrap(),
            "192.168.1.42/32"
        );
        assert_eq!(normalize_allowed_network("fd00::1").unwrap(), "fd00::1/128");
        assert_eq!(normalize_allowed_network("fd00::/8").unwrap(), "fd00::/8");
        assert!(normalize_allowed_network("not-an-ip").is_err());
        assert!(normalize_allowed_network("").is_err());
    }
}

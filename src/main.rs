//! OTserver Micro-Otter CLI and daemon entrypoint.
//!
//! Thin CLI wrapper around [`micro_otter::app`]: parses arguments with `clap`,
//! invokes reusable library functions, formats human/JSON output, and maps errors
//! to process exit codes.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
#[cfg(unix)]
use tracing::error;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use micro_otter::app::{
    AppError, DoctorCheckStatus, InitOptions, InitSecurity, collect_inventory_once,
    export_inventory_to_file, generate_high_entropy_password, init_installation_with_options,
    load_existing_certificate, regenerate_managed_certificate, run_doctor, start_agent,
    validate_config_file, write_password_file,
};
use micro_otter::config::{
    AuthMode, CONFIG_VERSION, Config, ResolvedPaths, resolve_init_paths, resolve_paths,
};
use micro_otter::inventory::{INVENTORY_SCHEMA_NAME, INVENTORY_SCHEMA_VERSION};
use micro_otter::server::certificates::EXPIRY_WARNING_DAYS;

/// OTserver Micro-Otter: standalone read-only endpoint inventory agent.
#[derive(Debug, Parser)]
#[command(
    name = "micro-otter",
    version,
    about = "OTserver Micro-Otter: read-only PQ-TLS endpoint inventory agent"
)]
struct Cli {
    /// Path to JSON configuration file (defaults to user config, falling back to global /etc).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Path to persistent agent state directory (UUID, managed TLS keys).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize default config (if absent), persistent UUID, and self-signed ML-DSA-65 cert.
    Init {
        /// Initialize in global system directories instead of user directories.
        #[arg(long, conflicts_with = "config")]
        global: bool,
        /// Configure HTTP Basic password authentication over PQ-TLS during initialization.
        #[arg(long, value_name = "PASSWORD")]
        password: Option<String>,
    },
    /// Run the read-only PQ-TLS HTTPS inventory server.
    Serve,
    /// Collect local inventory once and print JSON to stdout.
    Collect {
        /// Pretty-print JSON output.
        #[arg(long)]
        pretty: bool,
    },
    /// Collect local inventory offline and write JSON to a file without opening any port.
    Export {
        /// Output file path.
        #[arg(long, short = 'o')]
        output: PathBuf,
        /// Pretty-print JSON output.
        #[arg(long)]
        pretty: bool,
    },
    /// Install OTserver Micro-Otter as an OS service.
    Install,
    /// Uninstall the OTserver Micro-Otter OS service.
    Uninstall,
    /// Diagnose configuration, security mode, TLS certificate, permissions, and collectors.
    Doctor,
    /// Validate configuration against both runtime rules and configuration-v1.schema.json.
    ValidateConfig,
    /// Generate a >=256-bit high-entropy CSPRNG password.
    GeneratePassword {
        /// Optional file path to write the password (0600 permissions on Unix).
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
    },
    /// Manage or inspect the ML-DSA-65 server certificate.
    Certificate {
        #[command(subcommand)]
        action: CertificateAction,
    },
    /// Print agent version, API version, and mandatory PQ-TLS profile.
    Version,
}

#[derive(Debug, Subcommand)]
enum CertificateAction {
    /// Display certificate subject, SANs, OID, validity, days remaining, and SHA-256 fingerprint.
    Info,
    /// Print only the certificate SHA-256 fingerprint.
    Fingerprint,
    /// Explicitly regenerate the managed self-signed ML-DSA-65 server certificate.
    Regenerate,
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

#[tokio::main(worker_threads = 2)]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    // Only initialize tracing for daemon commands so JSON stdout commands stay pure.
    if matches!(cli.command, Commands::Serve) {
        init_tracing();
    }

    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Init { global, password } => {
            let paths = resolve_init_paths(global, cli.config, cli.data_dir);
            cmd_init(&paths, global, password)
        }
        Commands::Serve => {
            let paths = resolve_paths(cli.config, cli.data_dir);
            cmd_serve(&paths).await
        }
        Commands::Collect { pretty } => {
            let paths = resolve_paths(cli.config, cli.data_dir);
            cmd_collect(&paths, pretty).await
        }
        Commands::Export { output, pretty } => {
            let paths = resolve_paths(cli.config, cli.data_dir);
            cmd_export(&paths, &output, pretty).await
        }
        Commands::Install => {
            let paths = resolve_paths(cli.config, cli.data_dir);
            cmd_install(&paths.config_path, &paths.data_dir)
        }
        Commands::Uninstall => cmd_uninstall(),
        Commands::Doctor => {
            let paths = resolve_paths(cli.config, cli.data_dir);
            cmd_doctor(&paths.config_path, &paths.data_dir)
        }
        Commands::ValidateConfig => {
            let paths = resolve_paths(cli.config, cli.data_dir);
            cmd_validate_config(&paths.config_path)
        }
        Commands::GeneratePassword { output } => cmd_generate_password(output.as_deref()),
        Commands::Certificate { action } => {
            let paths = resolve_paths(cli.config, cli.data_dir);
            cmd_certificate(&paths.config_path, &paths.data_dir, action)
        }
        Commands::Version => {
            cmd_version();
            Ok(())
        }
    }
}

fn format_global_permission_hint(err: &AppError, global: bool) -> String {
    if global && err.is_permission_denied() {
        format!(
            "{err} (hint: 'init --global' writes to system directories; run with elevated \
             privileges such as sudo/Administrator, or omit '--global' to initialize in your user directory)"
        )
    } else {
        err.to_string()
    }
}

fn cmd_init(
    paths: &ResolvedPaths,
    global: bool,
    password: Option<String>,
) -> Result<(), String> {
    let options = match password {
        Some(password) => InitOptions {
            security: InitSecurity::Password {
                password,
                username: None,
                password_file: None,
            },
        },
        None => InitOptions::default(),
    };
    let result = init_installation_with_options(paths, &options)
        .map_err(|e| format_global_permission_hint(&e, global))?;

    println!("OTserver Micro-Otter initialized:");
    println!(
        "  config:      {} ({})",
        result.config_path.display(),
        if result.config_existed {
            "existing"
        } else {
            "created"
        }
    );
    println!("  data_dir:    {}", result.data_dir.display());
    println!("  agent_id:    {}", result.agent_id);
    println!("  auth_mode:   {:?}", result.auth_mode);
    if let Some(pw_file) = &result.password_file {
        println!("  password:    {}", pw_file.display());
    }
    println!(
        "  certificate: {}",
        result.certificate.certificate_path.display()
    );
    println!("  fingerprint: {}", result.certificate.sha256_fingerprint);
    if result.auth_mode == AuthMode::None {
        eprintln!(
            "\nWARNING: No authentication is configured (authentication.mode = \"none\").\n  \
             It is recommended to initialize with password authentication:\n    \
             micro-otter init --password \"<strong-password>\"\n"
        );
    }
    Ok(())
}

async fn cmd_serve(paths: &ResolvedPaths) -> Result<(), String> {
    let agent = start_agent(paths).await.map_err(|e| e.to_string())?;

    if let Some(warning) = agent.low_security_warning() {
        eprintln!("\n========================================================================");
        eprintln!("{warning}");
        eprintln!("========================================================================\n");
        warn!("{warning}");
    }

    wait_for_shutdown_signal().await;
    info!("shutdown signal received; stopping server and scheduler");
    agent.shutdown().await;
    info!("OTserver Micro-Otter stopped cleanly");
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => Some(s),
            Err(e) => {
                error!(error = %e, "failed to install SIGTERM handler");
                None
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn cmd_collect(paths: &ResolvedPaths, pretty: bool) -> Result<(), String> {
    let doc = collect_inventory_once(paths)
        .await
        .map_err(|e| e.to_string())?;
    let json = if pretty {
        serde_json::to_string_pretty(&doc)
    } else {
        serde_json::to_string(&doc)
    }
    .map_err(|e| format!("failed to format inventory JSON: {e}"))?;
    println!("{json}");
    Ok(())
}

async fn cmd_export(paths: &ResolvedPaths, output: &Path, pretty: bool) -> Result<(), String> {
    let _ = export_inventory_to_file(paths, output, pretty)
        .await
        .map_err(|e| e.to_string())?;
    println!("Exported offline inventory to {}", output.display());
    Ok(())
}

fn cmd_validate_config(config_path: &Path) -> Result<(), String> {
    let cfg = validate_config_file(config_path).map_err(|e| e.to_string())?;
    println!(
        "OK: configuration '{}' is valid (config_version={}, auth_mode={:?}).",
        config_path.display(),
        cfg.config_version,
        cfg.authentication.mode
    );
    Ok(())
}

fn cmd_generate_password(output: Option<&Path>) -> Result<(), String> {
    let password = generate_high_entropy_password();
    if let Some(path) = output {
        write_password_file(path, &password).map_err(|e| e.to_string())?;
        println!(
            "Generated 256-bit password and wrote it to {} (restricted permissions).",
            path.display()
        );
    } else {
        println!("{password}");
    }
    Ok(())
}

fn cmd_certificate(
    config_path: &Path,
    data_dir: &Path,
    action: CertificateAction,
) -> Result<(), String> {
    let config = if config_path.exists() {
        Config::from_file(config_path).map_err(|e| e.to_string())?
    } else {
        Config::default()
    };

    match action {
        CertificateAction::Info => {
            let mat = load_existing_certificate(&config, data_dir).map_err(|e| e.to_string())?;
            let info = &mat.info;
            println!("Certificate:     {}", info.certificate_path.display());
            println!("Subject:         {}", info.subject);
            println!("Algorithm OID:   {} (ML-DSA-65)", info.algorithm_oid);
            println!("Self-Signed:     {}", info.is_self_signed);
            println!("Not Before:      {}", info.not_before);
            println!("Not After:       {}", info.not_after);
            println!("Days Remaining:  {}", info.days_until_expiry);
            println!("SANs:            {}", info.sans.join(", "));
            println!("SHA-256:         {}", info.sha256_fingerprint);
            if info.days_until_expiry <= EXPIRY_WARNING_DAYS {
                eprintln!(
                    "WARNING: certificate expires in {} days (<= {} days threshold).",
                    info.days_until_expiry, EXPIRY_WARNING_DAYS
                );
            }
            Ok(())
        }
        CertificateAction::Fingerprint => {
            let mat = load_existing_certificate(&config, data_dir).map_err(|e| e.to_string())?;
            println!("{}", mat.info.sha256_fingerprint);
            Ok(())
        }
        CertificateAction::Regenerate => {
            let mat =
                regenerate_managed_certificate(&config, data_dir).map_err(|e| e.to_string())?;
            println!(
                "Regenerated self-signed ML-DSA-65 certificate at {}",
                mat.info.certificate_path.display()
            );
            println!("New SHA-256 Fingerprint: {}", mat.info.sha256_fingerprint);
            eprintln!(
                "WARNING: Server certificate fingerprint has changed. Update any OTserver / \
                 Otter scanner trust store or certificate pinning enrollment for this endpoint."
            );
            Ok(())
        }
    }
}

fn cmd_doctor(config_path: &Path, data_dir: &Path) -> Result<(), String> {
    let report = run_doctor(config_path, data_dir);
    println!("OTserver Micro-Otter Doctor");
    println!("---------------------------");
    for check in &report.checks {
        let tag = match check.status {
            DoctorCheckStatus::Ok => "[OK]  ",
            DoctorCheckStatus::Warn => "[WARN]",
            DoctorCheckStatus::Fail => "[FAIL]",
        };
        println!("{tag} {}: {}", check.category, check.message);
    }

    if report.is_healthy() {
        Ok(())
    } else {
        Err(format!(
            "doctor found {} fatal issue(s)",
            report.fatal_count()
        ))
    }
}

fn cmd_install(config_path: &Path, data_dir: &Path) -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("failed to determine current executable path: {e}"))?;

    #[cfg(target_os = "linux")]
    {
        let unit_path = Path::new("/etc/systemd/system/micro-otter.service");
        let unit_content = format!(
            "[Unit]\n\
             Description=OTserver Micro-Otter Endpoint Inventory Agent\n\
             After=network-online.target\n\
             Wants=network-online.target\n\
             \n\
             [Service]\n\
             Type=simple\n\
             ExecStart={} serve --config {} --data-dir {}\n\
             Restart=on-failure\n\
             RestartSec=5s\n\
             NoNewPrivileges=true\n\
             ProtectSystem=strict\n\
             ProtectHome=true\n\
             PrivateTmp=true\n\
             ReadWritePaths={}\n\
             \n\
             [Install]\n\
             WantedBy=multi-user.target\n",
            exe.display(),
            config_path.display(),
            data_dir.display(),
            data_dir.display(),
        );

        fs::write(unit_path, unit_content).map_err(|e| {
            format!(
                "failed to write systemd unit '{}' (run with root/sudo privileges): {e}",
                unit_path.display()
            )
        })?;

        let reload = std::process::Command::new("systemctl")
            .arg("daemon-reload")
            .status()
            .map_err(|e| format!("failed to run 'systemctl daemon-reload': {e}"))?;
        if !reload.success() {
            return Err("systemctl daemon-reload failed".to_string());
        }

        let enable = std::process::Command::new("systemctl")
            .args(["enable", "micro-otter.service"])
            .status()
            .map_err(|e| format!("failed to run 'systemctl enable micro-otter.service': {e}"))?;
        if !enable.success() {
            return Err("systemctl enable micro-otter.service failed".to_string());
        }

        println!(
            "Installed and enabled systemd service at {}",
            unit_path.display()
        );
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let bin_path = format!(
            "\"{}\" serve --config \"{}\" --data-dir \"{}\"",
            exe.display(),
            config_path.display(),
            data_dir.display()
        );
        let status = std::process::Command::new("sc.exe")
            .args([
                "create",
                "MicroOtter",
                "binPath=",
                &bin_path,
                "start=",
                "auto",
                "DisplayName=",
                "OTserver Micro-Otter Inventory Agent",
            ])
            .status()
            .map_err(|e| format!("failed to run sc.exe (run as Administrator): {e}"))?;
        if !status.success() {
            return Err(
                "sc.exe create MicroOtter failed (ensure Administrator privileges)".to_string(),
            );
        }
        println!("Installed Windows service 'MicroOtter'.");
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (exe, config_path, data_dir);
        Err("service installation is supported on Linux (systemd) and Windows only".to_string())
    }
}

fn cmd_uninstall() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let unit_path = Path::new("/etc/systemd/system/micro-otter.service");
        let _ = std::process::Command::new("systemctl")
            .args(["disable", "--now", "micro-otter.service"])
            .status();
        if unit_path.exists() {
            fs::remove_file(unit_path).map_err(|e| {
                format!(
                    "failed to remove systemd unit '{}' (run with root/sudo privileges): {e}",
                    unit_path.display()
                )
            })?;
        }
        let _ = std::process::Command::new("systemctl")
            .arg("daemon-reload")
            .status();
        println!("Uninstalled systemd service 'micro-otter.service'.");
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("sc.exe")
            .args(["stop", "MicroOtter"])
            .status();
        let status = std::process::Command::new("sc.exe")
            .args(["delete", "MicroOtter"])
            .status()
            .map_err(|e| format!("failed to run sc.exe (run as Administrator): {e}"))?;
        if !status.success() {
            return Err(
                "sc.exe delete MicroOtter failed (ensure Administrator privileges)".to_string(),
            );
        }
        println!("Uninstalled Windows service 'MicroOtter'.");
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err("service uninstallation is supported on Linux (systemd) and Windows only".to_string())
    }
}

fn cmd_version() {
    println!("OTserver Micro-Otter {}", env!("CARGO_PKG_VERSION"));
    println!("API Version:        v1");
    println!(
        "Inventory Schema:   {} (v{})",
        INVENTORY_SCHEMA_NAME, INVENTORY_SCHEMA_VERSION
    );
    println!("Config Version:     {}", CONFIG_VERSION);
    println!(
        "PQ-TLS Profile:     TLS 1.3 only | X25519MLKEM768 | ML-DSA-65 | AES-256-GCM / ChaCha20-Poly1305 | 0-RTT disabled"
    );
}

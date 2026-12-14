//! OTserver Micro-Otter CLI and daemon entrypoint.
//!
//! Thin CLI wrapper around [`micro_otter::app`]: parses arguments with `clap`,
//! invokes reusable library functions, formats human/JSON output, and maps errors
//! to process exit codes.

#![forbid(unsafe_code)]

use std::io::{self, BufRead, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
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

mod config_cmd;
#[cfg(target_os = "linux")]
mod service_linux;
#[cfg(windows)]
mod service_windows;

/// OTserver Micro-Otter: standalone read-only endpoint inventory agent.
#[derive(Parser)]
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

#[derive(Subcommand)]
enum Commands {
    /// Initialize default config (if absent), persistent UUID, and self-signed ML-DSA-65 cert.
    Init {
        /// Initialize in global system directories instead of user directories.
        #[arg(long, conflicts_with = "config")]
        global: bool,
        #[command(flatten)]
        password: SetupPassword,
    },
    /// Run the read-only PQ-TLS HTTPS inventory server.
    Serve {
        /// Retained for existing service registrations; serving always requires a config.
        #[arg(long = "require-config", hide = true)]
        _require_config: bool,
    },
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
    Install {
        #[command(flatten)]
        password: SetupPassword,
        #[cfg(windows)]
        #[arg(long, default_value = service_windows::DEFAULT_NAME)]
        service_name: String,
    },
    /// Uninstall the OTserver Micro-Otter OS service.
    Uninstall {
        #[cfg(windows)]
        #[arg(long, default_value = service_windows::DEFAULT_NAME)]
        service_name: String,
    },
    #[cfg(windows)]
    #[command(hide = true)]
    RunService {
        #[arg(long, default_value = service_windows::DEFAULT_NAME)]
        service_name: String,
    },
    /// Diagnose configuration, security mode, TLS certificate, permissions, and collectors.
    Doctor,
    /// Inspect or update common configuration settings (auth, passwords, TLS, allowed networks, collectors).
    Config(config_cmd::ConfigArgs),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliAuthMode {
    None,
    Password,
    #[value(name = "mtls_pq", alias = "mtls-pq")]
    MtlsPq,
}

#[derive(Args)]
struct SetupPassword {
    /// Authentication mode to configure (password, mtls_pq, or none).
    #[arg(long, value_enum, value_name = "MODE")]
    auth_mode: Option<CliAuthMode>,
    /// Username for password authentication (defaults to 'otter').
    #[arg(long, value_name = "USERNAME")]
    username: Option<String>,
    /// Set a password from the command line (prefer --password-stdin for automation).
    #[arg(long, value_name = "PASSWORD", conflicts_with = "password_stdin")]
    password: Option<String>,
    /// Set a password from the first line of standard input.
    #[arg(long, conflicts_with = "password")]
    password_stdin: bool,
    /// Client CA PEM file path for mutual post-quantum TLS (mtls_pq).
    #[arg(long, value_name = "PATH")]
    client_ca_file: Option<PathBuf>,
    /// Skip the terminal prompt and retain existing authentication (or start with none).
    #[arg(long)]
    non_interactive: bool,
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

fn main() -> ExitCode {
    let cli = Cli::parse();

    // Only initialize tracing for daemon commands so JSON stdout commands stay pure.
    if matches!(cli.command, Commands::Serve { .. }) {
        init_tracing();
    }

    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    #[cfg(windows)]
    if let Commands::RunService { service_name } = cli.command {
        let (Some(config), Some(data_dir)) = (cli.config, cli.data_dir) else {
            return Err("run-service requires --config and --data-dir".into());
        };
        return service_windows::dispatch(
            service_paths(Some(config), Some(data_dir))?,
            service_name,
        );
    }
    runtime()?.block_on(run_cli(cli))
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("failed to start runtime: {e}"))
}

async fn run_cli(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Init { global, password } => {
            let paths = resolve_init_paths(global, cli.config, cli.data_dir);
            #[cfg(windows)]
            if global {
                service_windows::protect_service_data(&paths).await?;
            }
            cmd_init(&paths, global, password)
        }
        Commands::Serve { .. } => {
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
        Commands::Install {
            password,
            #[cfg(windows)]
            service_name,
        } => {
            let paths = service_paths(cli.config, cli.data_dir)?;
            #[cfg(target_os = "linux")]
            return service_linux::install(&paths, password).await;
            #[cfg(windows)]
            return service_windows::install(&paths, password, &service_name).await;
            #[cfg(not(any(target_os = "linux", windows)))]
            {
                let _ = (paths, password);
                Err("service installation is supported on Linux (systemd) and Windows only".into())
            }
        }
        Commands::Uninstall {
            #[cfg(windows)]
            service_name,
        } => {
            #[cfg(target_os = "linux")]
            return service_linux::uninstall().await;
            #[cfg(windows)]
            return service_windows::uninstall(&service_name).await;
            #[cfg(not(any(target_os = "linux", windows)))]
            return Err(
                "service uninstallation is supported on Linux (systemd) and Windows only".into(),
            );
        }
        #[cfg(windows)]
        Commands::RunService { .. } => unreachable!("SCM dispatch does not use the CLI runtime"),
        Commands::Doctor => {
            let paths = resolve_paths(cli.config, cli.data_dir);
            cmd_doctor(&paths.config_path, &paths.data_dir)
        }
        Commands::Config(args) => config_cmd::run_config(args, cli.config, cli.data_dir).await,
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

fn service_paths(
    config: Option<PathBuf>,
    data_dir: Option<PathBuf>,
) -> Result<ResolvedPaths, String> {
    let paths = resolve_paths(
        Some(config.unwrap_or_else(micro_otter::config::global_config_path)),
        Some(data_dir.unwrap_or_else(micro_otter::config::global_data_dir)),
    );
    if !paths.config_path.is_absolute() || !paths.data_dir.is_absolute() {
        return Err("service --config and --data-dir must be absolute paths".into());
    }
    Ok(paths)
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

fn read_password_from_stdin() -> Result<String, String> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err("use init without --password-stdin for a hidden terminal prompt".into());
    }
    let mut line = Vec::new();
    use io::Read;
    stdin
        .lock()
        .take(8193)
        .read_until(b'\n', &mut line)
        .map_err(|e| format!("failed to read password from stdin: {e}"))?;
    if line.len() > 8192 {
        return Err("password input exceeds 8192 bytes".into());
    }
    Ok(String::from_utf8(line)
        .map_err(|_| "password input must be UTF-8".to_string())?
        .trim_end_matches(['\r', '\n'])
        .to_string())
}

fn prompt_password_confirmed() -> Result<String, String> {
    let password = rpassword::prompt_password("Set Micro-Otter password: ")
        .map_err(|e| format!("failed to read password from terminal: {e}"))?;
    let confirmation = rpassword::prompt_password("Confirm Micro-Otter password: ")
        .map_err(|e| format!("failed to read confirmation from terminal: {e}"))?;
    if password != confirmation {
        return Err("passwords do not match".into());
    }
    Ok(password)
}

fn validate_password_and_username(
    password: String,
    username: Option<String>,
) -> Result<InitOptions, String> {
    if password.trim().is_empty() || password.contains(['\r', '\n']) {
        return Err("password must be nonempty and contain no line breaks".into());
    }
    let username = match username {
        Some(user) => {
            let trimmed = user.trim();
            if trimmed.is_empty() {
                return Err("username must not be empty".into());
            }
            Some(trimmed.to_string())
        }
        None => None,
    };
    Ok(InitOptions {
        security: InitSecurity::Password {
            password,
            username,
            password_file: None,
        },
    })
}

fn init_options(config_path: &Path, args: SetupPassword) -> Result<InitOptions, String> {
    match args.auth_mode {
        Some(CliAuthMode::None) => {
            if args.password.is_some()
                || args.password_stdin
                || args.username.is_some()
                || args.client_ca_file.is_some()
            {
                return Err(
                    "--auth-mode none cannot be combined with --password, --password-stdin, --username, or --client-ca-file"
                        .into(),
                );
            }
            Ok(InitOptions {
                security: InitSecurity::None,
            })
        }
        Some(CliAuthMode::MtlsPq) => {
            if args.password.is_some() || args.password_stdin || args.username.is_some() {
                return Err(
                    "--auth-mode mtls_pq cannot be combined with --password, --password-stdin, or --username"
                        .into(),
                );
            }
            let Some(client_ca_file) = args.client_ca_file else {
                return Err("--auth-mode mtls_pq requires --client-ca-file <PATH>".into());
            };
            if client_ca_file.as_os_str().is_empty() {
                return Err("--client-ca-file must not be empty".into());
            }
            Ok(InitOptions {
                security: InitSecurity::MtlsPq { client_ca_file },
            })
        }
        Some(CliAuthMode::Password) => {
            if args.client_ca_file.is_some() {
                return Err("--auth-mode password cannot be combined with --client-ca-file".into());
            }
            let password = if let Some(password) = args.password {
                password
            } else if args.password_stdin {
                read_password_from_stdin()?
            } else if !args.non_interactive && io::stdin().is_terminal() {
                prompt_password_confirmed()?
            } else {
                return Err(
                    "--auth-mode password requires --password or --password-stdin when non-interactive"
                        .into(),
                );
            };
            validate_password_and_username(password, args.username)
        }
        None => {
            if let Some(client_ca_file) = args.client_ca_file {
                if args.password.is_some() || args.password_stdin || args.username.is_some() {
                    return Err(
                        "--client-ca-file cannot be combined with --password, --password-stdin, or --username"
                            .into(),
                    );
                }
                if client_ca_file.as_os_str().is_empty() {
                    return Err("--client-ca-file must not be empty".into());
                }
                return Ok(InitOptions {
                    security: InitSecurity::MtlsPq { client_ca_file },
                });
            }
            let password = if let Some(password) = args.password {
                password
            } else if args.password_stdin {
                read_password_from_stdin()?
            } else if !args.non_interactive
                && io::stdin().is_terminal()
                && config_auth_mode(config_path)? == AuthMode::None
            {
                prompt_password_confirmed()?
            } else {
                if args.username.is_some() {
                    return Err(
                        "--username requires password authentication (--password, --password-stdin, or --auth-mode password)"
                            .into(),
                    );
                }
                return Ok(InitOptions::default());
            };
            validate_password_and_username(password, args.username)
        }
    }
}

fn config_auth_mode(path: &Path) -> Result<AuthMode, String> {
    match path.try_exists() {
        Ok(true) => Config::from_file(path)
            .map(|config| config.authentication.mode)
            .map_err(|e| e.to_string()),
        Ok(false) => Ok(AuthMode::None),
        Err(e) => Err(format!("cannot inspect {}: {e}", path.display())),
    }
}

fn cmd_init(paths: &ResolvedPaths, global: bool, password: SetupPassword) -> Result<(), String> {
    let options = init_options(&paths.config_path, password)?;
    let mut paths = paths.clone();
    if matches!(options.security, InitSecurity::Password { .. }) {
        paths.data_dir = std::path::absolute(&paths.data_dir)
            .map_err(|e| format!("failed to resolve the password directory: {e}"))?;
    }
    let result = init_installation_with_options(&paths, &options)
        .map_err(|e| format_global_permission_hint(&e, global))?;
    #[cfg(target_os = "linux")]
    service_linux::apply_global_permissions(&paths, result.password_file.as_deref())?;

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
             Run 'micro-otter init' in a terminal to set a password, or use \
             'micro-otter init --password-stdin' for unattended provisioning.\n"
        );
    }
    Ok(())
}

async fn cmd_serve(paths: &ResolvedPaths) -> Result<(), String> {
    let agent = start_agent(paths).await.map_err(|e| e.to_string())?;
    warn_if_unauthenticated(&agent);
    wait_for_shutdown_signal().await;
    info!("shutdown signal received; stopping server and scheduler");
    agent.shutdown().await;
    info!("OTserver Micro-Otter stopped cleanly");
    Ok(())
}

fn warn_if_unauthenticated(agent: &micro_otter::app::RunningAgent) {
    if let Some(warning) = agent.low_security_warning() {
        eprintln!("\n========================================================================");
        eprintln!("{warning}");
        eprintln!("========================================================================\n");
        warn!("{warning}");
    }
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
        #[cfg(target_os = "linux")]
        service_linux::apply_global_password_permissions(path)?;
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
            #[cfg(target_os = "linux")]
            service_linux::apply_global_data_dir_permissions(data_dir)?;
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

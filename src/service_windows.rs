use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout};
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use super::{Config, ResolvedPaths, SetupPassword, init_options, init_tracing, runtime};
use micro_otter::app::{StartupConfig, init_installation_with_options, start_agent_with_config};
use micro_otter::config::ConfigError;

pub const DEFAULT_NAME: &str = "MicroOtter";
const SERVICE_NOT_FOUND: i32 = 1060;
const SERVICE_NOT_ACTIVE: i32 = 1062;
const STOP_TIMEOUT: Duration = Duration::from_secs(20);

static SERVICE_ARGS: OnceLock<(ResolvedPaths, String)> = OnceLock::new();
define_windows_service!(ffi_service_main, service_main);

pub fn dispatch(paths: ResolvedPaths, service_name: String) -> Result<(), String> {
    SERVICE_ARGS
        .set((paths, service_name.clone()))
        .map_err(|_| "service dispatch already initialized".to_string())?;
    service_dispatcher::start(&service_name, ffi_service_main)
        .map_err(|e| format!("failed to connect to the Windows Service Control Manager: {e}"))
}

fn service_main(_: Vec<OsString>) {
    let (paths, service_name) = SERVICE_ARGS.get().expect("service arguments");
    init_tracing();
    let (stop, mut shutdown) = mpsc::channel(1);
    let status = match service_control_handler::register(service_name, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop.try_send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) {
        Ok(status) => status,
        Err(e) => {
            tracing::error!("failed to register service controls: {e}");
            return;
        }
    };

    let result = (|| {
        report(
            status,
            ServiceState::StartPending,
            Duration::from_secs(25),
            0,
        )?;
        let runtime = runtime()?;
        let result = runtime.block_on(async {
            let agent = timeout(Duration::from_secs(20), async {
                let snapshot = check_service_data(paths, true)
                    .await?
                    .ok_or("Windows service config is required")?;
                start_agent_with_config(paths, snapshot, None)
                    .await
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|_| "service startup timed out".to_string())??;
            super::warn_if_unauthenticated(&agent);
            report(status, ServiceState::Running, Duration::ZERO, 0)?;

            shutdown.recv().await;
            report(status, ServiceState::StopPending, STOP_TIMEOUT, 0)?;
            timeout(Duration::from_secs(15), agent.shutdown())
                .await
                .map_err(|_| "service shutdown timed out".to_string())
        });
        runtime.shutdown_timeout(Duration::from_secs(2));
        result
    })();

    if let Err(ref e) = result {
        tracing::error!("service failed: {e}");
    }
    if let Err(e) = report(
        status,
        ServiceState::Stopped,
        Duration::ZERO,
        u32::from(result.is_err()),
    ) {
        tracing::error!("{e}");
    }
}

fn report(
    status: ServiceStatusHandle,
    state: ServiceState,
    wait_hint: Duration,
    exit_code: u32,
) -> Result<(), String> {
    status
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: if exit_code == 0 {
                ServiceExitCode::Win32(0)
            } else {
                ServiceExitCode::ServiceSpecific(exit_code)
            },
            checkpoint: u32::from(!wait_hint.is_zero()),
            wait_hint,
            process_id: None,
        })
        .map_err(|e| format!("failed to report {state:?} to SCM: {e}"))
}

pub async fn install(
    paths: &ResolvedPaths,
    password: SetupPassword,
    name: &str,
) -> Result<(), String> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| format!("cannot open the service manager (run as Administrator): {e}"))?;

    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS | ServiceAccess::START;
    let service = match manager.open_service(name, access) {
        Ok(service) => {
            if service
                .query_status()
                .map_err(|e| e.to_string())?
                .current_state
                != ServiceState::Stopped
            {
                return Err(format!("stop '{name}' before updating its registration"));
            }
            Some(service)
        }
        Err(e) if win32_error(&e, SERVICE_NOT_FOUND) => None,
        Err(e) => return Err(format!("cannot open '{name}': {e}")),
    };

    protect_service_data(paths).await?;
    let options = init_options(&paths.config_path, password)?;
    init_installation_with_options(paths, &options).map_err(|e| e.to_string())?;
    check_service_data(paths, true).await?;
    let executable_path = install_service_binary().await?;
    let info = ServiceInfo {
        name: name.into(),
        display_name: "OTserver Micro-Otter Inventory Agent".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path,
        launch_arguments: vec![
            "run-service".into(),
            "--service-name".into(),
            name.into(),
            "--config".into(),
            paths.config_path.as_os_str().into(),
            "--data-dir".into(),
            paths.data_dir.as_os_str().into(),
        ],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let service = if let Some(service) = service {
        service.change_config(&info).map_err(|e| e.to_string())?;
        service
    } else {
        manager
            .create_service(&info, access)
            .map_err(|e| format!("failed to register '{name}': {e}"))?
    };
    service
        .set_description("Read-only endpoint inventory over post-quantum TLS 1.3.")
        .map_err(|e| e.to_string())?;
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
            reboot_msg: None,
            command: None,
            actions: Some(
                [5, 15, 30]
                    .into_iter()
                    .map(|delay| ServiceAction {
                        action_type: ServiceActionType::Restart,
                        delay: Duration::from_secs(delay),
                    })
                    .collect(),
            ),
        })
        .map_err(|e| e.to_string())?;
    println!("Registered Windows service '{name}'.");
    Ok(())
}

pub async fn protect_service_data(paths: &ResolvedPaths) -> Result<(), String> {
    check_service_data(paths, false).await.map(|_| ())
}

async fn check_service_data(
    paths: &ResolvedPaths,
    check_only: bool,
) -> Result<Option<StartupConfig>, String> {
    let mut command = install_script(include_str!(
        "../packaging/windows/protect-service-data.ps1"
    ))?;
    command
        .env("MICRO_OTTER_INSTALL_DATA_DIR", &paths.data_dir)
        .env("MICRO_OTTER_INSTALL_CONFIG", &paths.config_path)
        .env(
            "MICRO_OTTER_CHECK_SERVICE_DATA",
            if check_only { "1" } else { "0" },
        );
    if !run_install_script(command).await? {
        return Err("Windows service config and data require private directories and ordinary local paths with protected parents".into());
    }
    let snapshot = match StartupConfig::from_file(&paths.config_path) {
        Ok(snapshot) => snapshot,
        Err(ConfigError::Io { source, .. })
            if !check_only && source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error.to_string()),
    };
    check_service_credentials(snapshot.config()).await?;
    Ok(Some(snapshot))
}

async fn check_service_credentials(config: &Config) -> Result<(), String> {
    let files = [
        (
            "MICRO_OTTER_SERVICE_PASSWORD_FILE",
            &config.authentication.password_file,
        ),
        (
            "MICRO_OTTER_SERVICE_CERT_FILE",
            &config.tls.certificate_file,
        ),
        ("MICRO_OTTER_SERVICE_KEY_FILE", &config.tls.private_key_file),
        (
            "MICRO_OTTER_SERVICE_CLIENT_CA_FILE",
            &config.tls.client_ca_file,
        ),
    ];
    if files.iter().all(|(_, path)| path.is_none()) {
        return Ok(());
    }

    let mut command = install_script(include_str!(
        "../packaging/windows/protect-service-credentials.ps1"
    ))?;
    for (name, path) in files {
        if let Some(path) = path {
            if path.as_os_str().is_empty() {
                return Err("Windows service credential file paths cannot be empty".into());
            }
            command.env(name, path);
        } else {
            command.env_remove(name);
        }
    }
    if !run_install_script(command).await? {
        return Err("Windows service credential files must be ordinary absolute local files with protected parents; password and private key files must be private".into());
    }
    Ok(())
}

async fn install_service_binary() -> Result<PathBuf, String> {
    let source = std::env::current_exe().map_err(|e| e.to_string())?;
    let program_files = std::env::var_os("ProgramFiles").ok_or("ProgramFiles is not set")?;
    let destination = PathBuf::from(program_files).join(r"Micro-Otter\micro-otter.exe");
    let mut command = install_script(include_str!(
        "../packaging/windows/install-service-binary.ps1"
    ))?;
    command
        .env("MICRO_OTTER_INSTALL_BINARY_SOURCE", source)
        .env("MICRO_OTTER_INSTALL_BINARY_DESTINATION", &destination);
    if !run_install_script(command).await? {
        return Err("could not install the service executable in Program Files; check the directory permissions and stop any Micro-Otter services using the installed executable".into());
    }
    Ok(destination)
}

fn install_script(script: &str) -> Result<tokio::process::Command, String> {
    let system_root = std::env::var_os("SystemRoot").ok_or("Windows SystemRoot is not set")?;
    let powershell = PathBuf::from(system_root).join(r"System32\WindowsPowerShell\v1.0");
    let mut command = tokio::process::Command::new(powershell.join("powershell.exe"));
    let path_checks = include_str!("../packaging/windows/protect-service-paths.ps1");
    command
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!("{path_checks}\n& {{\n{script}\n}}"))
        .env("PSModulePath", powershell.join("Modules"))
        .current_dir(&powershell)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    Ok(command)
}

async fn run_install_script(mut command: tokio::process::Command) -> Result<bool, String> {
    timeout(Duration::from_secs(15), command.status())
        .await
        .map_err(|_| "Windows service installation helper timed out".to_string())?
        .map(|status| status.success())
        .map_err(|e| format!("failed to run Windows service installation helper: {e}"))
}

pub async fn uninstall(name: &str) -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("cannot open the service manager: {e}"))?;
    match manager.open_service(
        name,
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
    ) {
        Ok(service) => {
            stop(&service)
                .await
                .map_err(|e| format!("failed to stop '{name}': {e}"))?;
            service
                .delete()
                .map_err(|e| format!("failed to delete '{name}': {e}"))?;
        }
        Err(e) if win32_error(&e, SERVICE_NOT_FOUND) => {}
        Err(e) => return Err(format!("cannot open '{name}': {e}")),
    }
    println!("Uninstalled Windows service '{name}'.");
    Ok(())
}

async fn stop(service: &Service) -> Result<(), String> {
    let deadline = Instant::now() + STOP_TIMEOUT;
    loop {
        match service
            .query_status()
            .map_err(|e| e.to_string())?
            .current_state
        {
            ServiceState::Stopped => return Ok(()),
            ServiceState::StartPending | ServiceState::StopPending => {}
            _ => match service.stop() {
                Ok(_) => {}
                Err(e) if win32_error(&e, SERVICE_NOT_ACTIVE) => {}
                Err(e) => return Err(e.to_string()),
            },
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for the service to stop".into());
        }
        sleep(Duration::from_millis(100)).await;
    }
}

fn win32_error(error: &windows_service::Error, code: i32) -> bool {
    matches!(error, windows_service::Error::Winapi(e) if e.raw_os_error() == Some(code))
}

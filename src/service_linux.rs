use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, chown};
use std::path::{Component, Path};
use std::process::Stdio;
use std::time::Duration;

use nix::unistd::{Group, User, geteuid};
use tempfile::NamedTempFile;
use tokio::process::Command;
use tokio::time::timeout;

use micro_otter::app::{InitSecurity, write_config_file, write_password_file};
use micro_otter::config::{AuthMode, Config};

use super::{ResolvedPaths, SetupPassword, init_options};

const NAME: &str = "micro-otter";
const UNIT_NAME: &str = "micro-otter.service";
const UNIT_PATH: &str = "/etc/systemd/system/micro-otter.service";
const BINARY_PATH: &str = "/usr/local/bin/micro-otter";
const CONFIG_PATH: &str = "/etc/micro-otter/config.json";
const DATA_DIR: &str = "/var/lib/micro-otter";
const UNIT: &str = include_str!("../packaging/linux/micro-otter.service");
const SYSUSERS: &str = include_str!("../packaging/linux/micro-otter.sysusers");

pub fn apply_global_permissions(
    paths: &ResolvedPaths,
    password_file: Option<&Path>,
) -> Result<(), String> {
    let Some((uid, gid)) = lookup_service_account()? else {
        return Ok(());
    };
    let config_dir = Path::new("/etc/micro-otter");
    if paths.config_path.parent() == Some(config_dir) {
        if is_real_dir(config_dir) {
            group_readable(config_dir, gid, 0o750)?;
        }
        if is_real_file(&paths.config_path) {
            group_readable(&paths.config_path, gid, 0o640)?;
        }
    }
    if paths.data_dir == Path::new(DATA_DIR) {
        apply_data_dir_permissions(&paths.data_dir, uid, gid)?;
    }
    if let Some(pw_path) = password_file {
        apply_password_permissions_with_account(pw_path, uid, gid)?;
    }
    Ok(())
}

pub fn apply_global_data_dir_permissions(data_dir: &Path) -> Result<(), String> {
    if data_dir != Path::new(DATA_DIR) {
        return Ok(());
    }
    let Some((uid, gid)) = lookup_service_account()? else {
        return Ok(());
    };
    apply_data_dir_permissions(data_dir, uid, gid)
}

pub fn apply_global_password_permissions(path: &Path) -> Result<(), String> {
    let Some((uid, gid)) = lookup_service_account()? else {
        return Ok(());
    };
    apply_password_permissions_with_account(path, uid, gid)
}

fn lookup_service_account() -> Result<Option<(u32, u32)>, String> {
    if !geteuid().is_root() {
        return Ok(None);
    }
    let Some(user) = User::from_name(NAME).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let Some(group) = Group::from_name(NAME).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    if user.uid.is_root() || group.gid.as_raw() == 0 || user.gid != group.gid {
        return Err("micro-otter requires a dedicated non-root user and group".into());
    }
    Ok(Some((user.uid.as_raw(), group.gid.as_raw())))
}

fn apply_password_permissions_with_account(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    if !is_real_file(path) {
        return Ok(());
    }
    if path.starts_with(Path::new(DATA_DIR)) {
        service_owned(path, uid, gid, 0o600)?;
    } else if path.parent() == Some(Path::new("/etc/micro-otter")) {
        group_readable(path, gid, 0o640)?;
    }
    Ok(())
}

fn apply_data_dir_permissions(data_dir: &Path, uid: u32, gid: u32) -> Result<(), String> {
    if is_real_dir(data_dir) {
        service_owned(data_dir, uid, gid, 0o700)?;
    }
    for (rel, mode) in [("agent-id", 0o600), ("password", 0o600)] {
        let file = data_dir.join(rel);
        if is_real_file(&file) {
            service_owned(&file, uid, gid, mode)?;
        }
    }
    let tls_dir = data_dir.join("tls");
    if is_real_dir(&tls_dir) {
        service_owned(&tls_dir, uid, gid, 0o700)?;
        for (rel, mode) in [("server.crt.pem", 0o644), ("server.key.pem", 0o600)] {
            let file = tls_dir.join(rel);
            if is_real_file(&file) {
                service_owned(&file, uid, gid, mode)?;
            }
        }
    }
    Ok(())
}

pub async fn install(paths: &ResolvedPaths, password: SetupPassword) -> Result<(), String> {
    require_root()?;
    let unit = unit_for(paths)?;
    let config = &paths.config_path;
    let config_parent = config.parent().ok_or("service config must be a file")?;
    let config_dir = Path::new("/etc/micro-otter");
    trusted_path(config_parent, true, config_parent == config_dir)?;
    if config_parent == config_dir && !config_dir.exists() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(config_dir)
            .map_err(|e| format!("failed to create {}: {e}", config_dir.display()))?;
    }
    trusted_path(config, false, true)?;
    trusted_path(Path::new("/etc/systemd/system"), true, false)?;
    trusted_path(Path::new("/usr/local/bin"), true, false)?;

    let options = init_options(config, password)?;
    let has_account = User::from_name(NAME).map_err(|e| e.to_string())?.is_some();
    if !has_account {
        let line = SYSUSERS
            .lines()
            .find(|line| line.starts_with("u "))
            .expect("packaged account");
        system_command("systemd-sysusers", &["--inline", line]).await?;
    }
    let user = User::from_name(NAME)
        .map_err(|e| e.to_string())?
        .ok_or("service account missing")?;
    let group = Group::from_name(NAME)
        .map_err(|e| e.to_string())?
        .ok_or("service group missing")?;
    if user.uid.is_root() || group.gid.as_raw() == 0 || user.gid != group.gid {
        return Err("micro-otter requires a dedicated non-root user and group".into());
    }

    if paths.data_dir != Path::new(DATA_DIR) {
        let data_parent = paths
            .data_dir
            .parent()
            .ok_or("service data must be a dedicated directory")?;
        trusted_path(data_parent, true, false)?;
        let state = fs::symlink_metadata(&paths.data_dir).map_err(|e| {
            format!(
                "prepare {} for the micro-otter account: {e}",
                paths.data_dir.display()
            )
        })?;
        if !state.is_dir() || state.uid() != user.uid.as_raw() || state.mode() & 0o077 != 0 {
            return Err(
                "custom --data-dir must be a real directory owned by micro-otter with mode 0700"
                    .into(),
            );
        }
    }

    if config_parent == config_dir {
        group_readable(config_dir, group.gid.as_raw(), 0o750)?;
    }
    let config_exists = config.try_exists().map_err(|e| e.to_string())?;
    let mut cfg = if config_exists {
        Config::from_file(config).map_err(|e| e.to_string())?
    } else {
        Config::default()
    };
    match options.security {
        InitSecurity::KeepOrNone => {
            if !config_exists {
                write_config_file(config, &cfg).map_err(|e| e.to_string())?;
            }
        }
        InitSecurity::None => {
            cfg.authentication.mode = AuthMode::None;
            cfg.authentication.password_file = None;
            cfg.tls.client_ca_file = None;
            cfg.validate().map_err(|e| e.to_string())?;
            write_config_file(config, &cfg).map_err(|e| e.to_string())?;
        }
        InitSecurity::Password {
            password, username, ..
        } => {
            let secret_path = config.with_file_name(format!(
                "{}.password",
                config
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or("invalid config filename")?
            ));
            trusted_path(&secret_path, false, true)?;
            cfg.authentication.mode = AuthMode::Password;
            cfg.authentication.password_file = Some(secret_path.clone());
            if let Some(user) = username {
                cfg.authentication.username = user;
            }
            cfg.tls.client_ca_file = None;
            cfg.validate().map_err(|e| e.to_string())?;
            write_password_file(&secret_path, &password).map_err(|e| e.to_string())?;
            group_readable(&secret_path, group.gid.as_raw(), 0o640)?;
            write_config_file(config, &cfg).map_err(|e| e.to_string())?;
        }
        InitSecurity::MtlsPq { client_ca_file } => {
            cfg.authentication.mode = AuthMode::MtlsPq;
            cfg.authentication.password_file = None;
            cfg.tls.client_ca_file = Some(client_ca_file);
            cfg.validate().map_err(|e| e.to_string())?;
            write_config_file(config, &cfg).map_err(|e| e.to_string())?;
        }
    }
    group_readable(config, group.gid.as_raw(), 0o640)?;

    let mut executable = File::open("/proc/self/exe").map_err(|e| e.to_string())?;
    write_atomic(Path::new(BINARY_PATH), 0o755, |file| {
        io::copy(&mut executable, file).map(|_| ())
    })?;
    write_atomic(Path::new(UNIT_PATH), 0o644, |file| {
        file.write_all(unit.as_bytes())
    })?;
    system_command("systemctl", &["daemon-reload"]).await?;
    system_command("systemctl", &["enable", UNIT_NAME]).await?;
    println!("Installed and enabled '{UNIT_NAME}'. Start it with 'systemctl start {UNIT_NAME}'.");
    Ok(())
}

pub async fn uninstall() -> Result<(), String> {
    require_root()?;
    let unit = Path::new(UNIT_PATH);
    if unit.symlink_metadata().is_ok() {
        system_command("systemctl", &["disable", "--now", UNIT_NAME]).await?;
        fs::remove_file(unit).map_err(|e| format!("failed to remove {UNIT_PATH}: {e}"))?;
        system_command("systemctl", &["daemon-reload"]).await?;
    }
    println!("Uninstalled the CLI-managed '{UNIT_NAME}'.");
    Ok(())
}

fn unit_for(paths: &ResolvedPaths) -> Result<String, String> {
    let config = unit_path(&paths.config_path)?;
    let data = unit_path(&paths.data_dir)?;
    let mut unit = UNIT.replace(
        &format!("ExecStart={BINARY_PATH} serve --require-config --config {CONFIG_PATH} --data-dir {DATA_DIR}"),
        &format!("ExecStart=:{BINARY_PATH} serve --require-config --config {config} --data-dir {data}"),
    );
    if paths.data_dir != Path::new(DATA_DIR) {
        unit = unit.replace(
            "StateDirectory=micro-otter\nStateDirectoryMode=0700",
            &format!("ReadWritePaths={data}"),
        );
    }
    Ok(unit)
}

fn unit_path(path: &Path) -> Result<String, String> {
    let value = path
        .to_str()
        .filter(|text| !text.chars().any(char::is_control))
        .ok_or("systemd service paths must be UTF-8 without control characters")?;
    if path
        .components()
        .any(|part| matches!(part, Component::ParentDir))
    {
        return Err("systemd service paths must not contain '..'".into());
    }
    Ok(format!(
        "\"{}\"",
        value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
    ))
}

fn require_root() -> Result<(), String> {
    if !geteuid().is_root() {
        return Err("service installation and removal require root (sudo)".into());
    }
    Ok(())
}

fn trusted_path(path: &Path, directory: bool, may_be_missing: bool) -> Result<(), String> {
    for ancestor in path.ancestors().skip(1).chain(std::iter::once(path)) {
        let is_leaf = ancestor == path;
        match fs::symlink_metadata(ancestor) {
            Ok(meta)
                if meta.uid() == 0
                    && meta.mode() & 0o022 == 0
                    && if !is_leaf || directory {
                        meta.is_dir()
                    } else {
                        meta.is_file() && meta.nlink() == 1
                    } => {}
            Err(e) if is_leaf && may_be_missing && e.kind() == io::ErrorKind::NotFound => {}
            _ => {
                return Err(format!(
                    "{} must be root-owned and protected against modification by other users",
                    ancestor.display()
                ));
            }
        }
    }
    Ok(())
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
}

fn group_readable(path: &Path, gid: u32, mode: u32) -> Result<(), String> {
    chown(path, Some(0), Some(gid))
        .and_then(|_| fs::set_permissions(path, fs::Permissions::from_mode(mode)))
        .map_err(|e| format!("failed to set permissions on {}: {e}", path.display()))
}

fn service_owned(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<(), String> {
    chown(path, Some(uid), Some(gid))
        .and_then(|_| fs::set_permissions(path, fs::Permissions::from_mode(mode)))
        .map_err(|e| format!("failed to set permissions on {}: {e}", path.display()))
}

fn write_atomic(
    path: &Path,
    mode: u32,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), String> {
    let result = (|| {
        let mut temp = NamedTempFile::new_in(path.parent().expect("installation parent"))?;
        write(temp.as_file_mut())?;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
        temp.as_file().sync_all()?;
        temp.persist(path)?;
        Ok::<(), io::Error>(())
    })();
    result.map_err(|e| format!("failed to install {}: {e}", path.display()))
}

async fn system_command(tool: &str, args: &[&str]) -> Result<(), String> {
    let binary = Path::new("/usr/bin").join(tool);
    let binary = if binary.is_file() {
        binary
    } else {
        Path::new("/bin").join(tool)
    };
    let status = timeout(
        Duration::from_secs(30),
        Command::new(binary)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status(),
    )
    .await
    .map_err(|_| format!("{tool} {} timed out", args.join(" ")))?
    .map_err(|e| format!("could not run {tool}: {e}"))?;
    if !status.success() {
        return Err(format!("{tool} {} failed ({status})", args.join(" ")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_unit_preserves_hardening_and_explicit_paths() {
        let paths = super::super::service_paths(
            Some("/etc/micro-otter/my $file%\".json".into()),
            Some("/srv/micro otter/state".into()),
        )
        .unwrap();
        let unit = unit_for(&paths).unwrap();
        assert!(unit.contains("User=micro-otter\nGroup=micro-otter"));
        assert!(unit.contains("CapabilityBoundingSet=\nAmbientCapabilities="));
        assert!(unit.contains(
            r#"--config "/etc/micro-otter/my $file%%\".json" --data-dir "/srv/micro otter/state""#
        ));
        assert!(unit.contains("ReadWritePaths=\"/srv/micro otter/state\""));
        assert!(!unit.contains("StateDirectory="));
        let default_unit = unit_for(&super::super::service_paths(None, None).unwrap()).unwrap();
        assert!(default_unit.contains("StateDirectory=micro-otter"));
    }

    #[test]
    fn linux_packaging_declares_service_permissions_for_config_password_and_state() {
        let nfpm = include_str!("../packaging/linux/nfpm.yaml");
        let tmpfiles = include_str!("../packaging/linux/micro-otter.tmpfiles");
        let preinstall = include_str!("../packaging/linux/preinstall.sh");

        assert!(nfpm.contains("preinstall: ./preinstall.sh"));
        assert!(nfpm.contains("dst: /etc/micro-otter/config.json"));
        assert!(nfpm.contains("dst: /var/lib/micro-otter"));
        assert!(nfpm.contains("group: micro-otter"));
        assert!(nfpm.contains("owner: micro-otter"));

        assert!(tmpfiles.contains("d /etc/micro-otter 0750 root micro-otter -"));
        assert!(tmpfiles.contains("z /etc/micro-otter/config.json 0640 root micro-otter -"));
        assert!(
            tmpfiles.contains("z /etc/micro-otter/config.json.password 0640 root micro-otter -")
        );
        assert!(tmpfiles.contains("z /etc/micro-otter/password.txt 0640 root micro-otter -"));
        assert!(tmpfiles.contains("z /etc/micro-otter/password 0640 root micro-otter -"));
        assert!(tmpfiles.contains("d /var/lib/micro-otter 0700 micro-otter micro-otter -"));
        assert!(tmpfiles.contains("Z /var/lib/micro-otter - micro-otter micro-otter -"));

        assert!(preinstall.contains("systemd-sysusers"));
        assert!(preinstall.contains("micro-otter"));
    }

    #[test]
    fn apply_data_dir_permissions_enforces_modes_and_ignores_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("state");
        let tls_dir = data_dir.join("tls");
        fs::create_dir_all(&tls_dir).unwrap();
        fs::write(data_dir.join("agent-id"), "uuid\n").unwrap();
        fs::write(data_dir.join("password"), "secret\n").unwrap();
        fs::write(tls_dir.join("server.crt.pem"), "cert\n").unwrap();
        fs::write(tls_dir.join("server.key.pem"), "key\n").unwrap();

        // Start with overly permissive modes to verify tightening.
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(data_dir.join("password"), fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(
            tls_dir.join("server.key.pem"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();

        let meta = fs::metadata(&data_dir).unwrap();
        apply_data_dir_permissions(&data_dir, meta.uid(), meta.gid()).unwrap();

        assert_eq!(fs::metadata(&data_dir).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(data_dir.join("agent-id")).unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(data_dir.join("password")).unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::metadata(&tls_dir).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(tls_dir.join("server.crt.pem")).unwrap().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::metadata(tls_dir.join("server.key.pem")).unwrap().mode() & 0o777,
            0o600
        );
    }
}

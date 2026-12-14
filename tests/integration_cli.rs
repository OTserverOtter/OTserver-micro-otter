//! End-to-end CLI integration tests for the `micro-otter` binary.

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use tempfile::tempdir;

fn micro_otter_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_micro-otter"))
}

#[test]
fn cli_version_prints_profile_and_api_version() {
    let out = micro_otter_bin().arg("version").output().unwrap();
    assert!(out.status.success(), "version failed: {:?}", out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("OTserver Micro-Otter"));
    assert!(stdout.contains("X25519MLKEM768"));
    assert!(stdout.contains("ML-DSA-65"));
    assert!(stdout.contains("API Version:"));
}

#[test]
fn cli_init_validate_doctor_and_certificate_lifecycle() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config.json");
    let data_dir = dir.path().join("data");

    // 1. init creates config, persistent UUID, and self-signed ML-DSA-65 cert
    let init_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "init",
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(cfg_path.is_file());
    assert!(data_dir.join("agent-id").is_file());
    assert!(data_dir.join("tls").join("server.crt.pem").is_file());
    assert!(data_dir.join("tls").join("server.key.pem").is_file());

    let agent_id_1 = fs::read_to_string(data_dir.join("agent-id")).unwrap();

    // 2. validate-config passes on initialized config
    let val_out = micro_otter_bin()
        .args(["--config", cfg_path.to_str().unwrap(), "validate-config"])
        .output()
        .unwrap();
    assert!(
        val_out.status.success(),
        "validate-config failed: {}",
        String::from_utf8_lossy(&val_out.stderr)
    );

    // 3. certificate info & fingerprint
    let info_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "certificate",
            "info",
        ])
        .output()
        .unwrap();
    assert!(info_out.status.success());
    let info_stdout = String::from_utf8_lossy(&info_out.stdout);
    assert!(info_stdout.contains("2.16.840.1.101.3.4.3.18"));
    assert!(info_stdout.contains("SHA-256:"));

    let fp1_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "certificate",
            "fingerprint",
        ])
        .output()
        .unwrap();
    assert!(fp1_out.status.success());
    let fp1 = String::from_utf8_lossy(&fp1_out.stdout).trim().to_string();
    assert_eq!(fp1.split(':').count(), 32);

    // 4. certificate regenerate produces a new fingerprint + prominent warning
    let regen_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "certificate",
            "regenerate",
        ])
        .output()
        .unwrap();
    assert!(regen_out.status.success());
    let regen_stderr = String::from_utf8_lossy(&regen_out.stderr);
    assert!(
        regen_stderr.contains("WARNING"),
        "expected trust/pinning warning on stderr, got: {regen_stderr}"
    );

    let fp2_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "certificate",
            "fingerprint",
        ])
        .output()
        .unwrap();
    assert!(fp2_out.status.success());
    let fp2 = String::from_utf8_lossy(&fp2_out.stdout).trim().to_string();
    assert_ne!(
        fp1, fp2,
        "regenerated certificate must have new fingerprint"
    );

    // 5. Re-running init preserves agent-id
    let init2_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "init",
        ])
        .output()
        .unwrap();
    assert!(init2_out.status.success());
    let agent_id_2 = fs::read_to_string(data_dir.join("agent-id")).unwrap();
    assert_eq!(agent_id_1, agent_id_2);

    // 6. doctor succeeds on healthy workspace
    let doc_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "doctor",
        ])
        .output()
        .unwrap();
    assert!(
        doc_out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    assert!(doc_stdout.contains("[OK]   Config:"));
    assert!(doc_stdout.contains("[OK]   TLS Cert:"));
}

#[test]
fn cli_init_with_password_and_low_security_recommendation() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config.json");
    let data_dir = dir.path().join("data");

    // Without --password, init warns and recommends --password
    let no_pw_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "init",
        ])
        .output()
        .unwrap();
    assert!(no_pw_out.status.success());
    let no_pw_stderr = String::from_utf8_lossy(&no_pw_out.stderr);
    assert!(no_pw_stderr.contains("micro-otter init --password-stdin"));

    // With --password, init configures password auth, writes password file, and does not warn
    let secret = "my-strong-init-password-123";
    let pw_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "init",
            "--password",
            secret,
        ])
        .output()
        .unwrap();
    assert!(
        pw_out.status.success(),
        "init --password failed: {}",
        String::from_utf8_lossy(&pw_out.stderr)
    );
    let pw_stdout = String::from_utf8_lossy(&pw_out.stdout);
    let pw_stderr = String::from_utf8_lossy(&pw_out.stderr);
    assert!(pw_stdout.contains("auth_mode:   Password"));
    assert!(!pw_stdout.contains(secret), "password must never be echoed");
    assert!(!pw_stderr.contains("WARNING:"));

    let pw_file = data_dir.join("password");
    assert_eq!(fs::read_to_string(&pw_file).unwrap().trim(), secret);
}

#[test]
fn cli_init_reads_unattended_password_from_stdin_and_preserves_it_on_reinit() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = tempdir().unwrap();
    let config = dir.path().join("config.json");
    let data = dir.path().join("state");
    let init = || {
        let mut command = micro_otter_bin();
        command
            .arg("init")
            .arg("--config")
            .arg(&config)
            .arg("--data-dir")
            .arg(&data);
        command
    };
    let secret = "unattended-test-password";
    let mut child = init()
        .arg("--password-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{secret}\r").unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!String::from_utf8_lossy(&result.stdout).contains(secret));
    assert!(!String::from_utf8_lossy(&result.stderr).contains(secret));

    assert!(
        init()
            .arg("--non-interactive")
            .output()
            .unwrap()
            .status
            .success()
    );
    let cfg: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    assert_eq!(cfg["authentication"]["mode"], "password");
    assert_eq!(cfg["authentication"]["username"], "otter");
    assert_eq!(
        fs::read_to_string(data.join("password"))
            .unwrap()
            .trim_end(),
        secret
    );
}

#[test]
fn cli_generate_password_stdout_and_file_permissions() {
    // Stdout mode
    let out = micro_otter_bin().arg("generate-password").output().unwrap();
    assert!(out.status.success());
    let pw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    // 32 random bytes base64url-encoded without padding = 43 characters (>= 256 bits)
    assert_eq!(pw.len(), 43);

    // File output mode
    let dir = tempdir().unwrap();
    let pw_path = dir.path().join("secrets").join("password");
    let out_file = micro_otter_bin()
        .args(["generate-password", "--output", pw_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out_file.status.success());
    let file_pw = fs::read_to_string(&pw_path).unwrap().trim().to_string();
    assert_eq!(file_pw.len(), 43);
    assert_ne!(pw, file_pw);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&pw_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "password file must have 0600 permissions");
    }
}

#[test]
fn cli_validate_config_and_doctor_fail_closed_on_invalid_config() {
    let dir = tempdir().unwrap();
    let bad_cfg = dir.path().join("bad.json");
    fs::write(
        &bad_cfg,
        r#"{"config_version": 1, "authentication": {"mode": "password"}}"#,
    )
    .unwrap();

    let val_out = micro_otter_bin()
        .args(["--config", bad_cfg.to_str().unwrap(), "validate-config"])
        .output()
        .unwrap();
    assert!(
        !val_out.status.success(),
        "validate-config must fail closed when password_file is missing"
    );

    let doc_out = micro_otter_bin()
        .args([
            "--config",
            bad_cfg.to_str().unwrap(),
            "--data-dir",
            dir.path().to_str().unwrap(),
            "doctor",
        ])
        .output()
        .unwrap();
    assert!(
        !doc_out.status.success(),
        "doctor must fail closed on invalid config"
    );
}

#[test]
fn cli_collect_and_export_produce_schema_valid_inventory() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config.json");
    let data_dir = dir.path().join("data");
    let export_path = dir.path().join("out").join("inventory.json");

    // Disable software collector to keep CLI smoke test fast while testing live collection
    fs::write(
        &cfg_path,
        r#"{
            "config_version": 1,
            "collection": {
                "software": { "enabled": false, "interval_seconds": 21600 }
            }
        }"#,
    )
    .unwrap();

    let schema_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("contracts")
        .join("inventory-v1.schema.json");
    let schema_val: Value =
        serde_json::from_str(&fs::read_to_string(&schema_path).unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema_val).unwrap();

    // collect -> stdout
    let collect_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "collect",
        ])
        .output()
        .unwrap();
    assert!(
        collect_out.status.success(),
        "collect failed: {}",
        String::from_utf8_lossy(&collect_out.stderr)
    );
    let collected_val: Value = serde_json::from_slice(&collect_out.stdout).unwrap();
    assert!(
        validator.validate(&collected_val).is_ok(),
        "collected inventory failed v1 schema validation"
    );
    assert_eq!(collected_val["schema"], "micro-otter.inventory");
    assert_eq!(collected_val["schema_version"], 1);

    // export -> offline file
    let export_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "export",
            "--output",
            export_path.to_str().unwrap(),
            "--pretty",
        ])
        .output()
        .unwrap();
    assert!(
        export_out.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let exported_val: Value =
        serde_json::from_str(&fs::read_to_string(&export_path).unwrap()).unwrap();
    assert!(
        validator.validate(&exported_val).is_ok(),
        "exported inventory failed v1 schema validation"
    );
}

#[cfg(not(target_os = "windows"))]
#[test]
fn cli_nonroot_default_xdg_paths_work_without_flags() {
    let dir = tempdir().unwrap();
    let xdg_cfg = dir.path().join("xdg-config");
    let xdg_data = dir.path().join("xdg-data");

    let run_with_xdg = |args: &[&str]| {
        micro_otter_bin()
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .env("XDG_DATA_HOME", &xdg_data)
            .args(args)
            .output()
            .unwrap()
    };

    // 1. init with zero --config / --data-dir flags creates user config & data
    let init_out = run_with_xdg(&["init"]);
    assert!(
        init_out.status.success(),
        "non-root init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let expected_cfg = xdg_cfg.join("micro-otter").join("config.json");
    let expected_data = xdg_data.join("micro-otter");
    assert!(expected_cfg.is_file(), "user config should be created");
    assert!(
        expected_data.join("agent-id").is_file(),
        "user agent-id should be created"
    );
    assert!(
        expected_data.join("tls").join("server.crt.pem").is_file(),
        "user TLS cert should be created"
    );

    // 2. validate-config works with zero flags
    let val_out = run_with_xdg(&["validate-config"]);
    assert!(
        val_out.status.success(),
        "non-root validate-config failed: {}",
        String::from_utf8_lossy(&val_out.stderr)
    );

    // 3. doctor works with zero flags
    let doc_out = run_with_xdg(&["doctor"]);
    assert!(
        doc_out.status.success(),
        "non-root doctor failed: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    assert!(doc_stdout.contains("[OK]   Config:"));
    assert!(doc_stdout.contains("[OK]   TLS Cert:"));

    // 4. certificate info works with zero flags
    let cert_out = run_with_xdg(&["certificate", "info"]);
    assert!(
        cert_out.status.success(),
        "non-root certificate info failed: {}",
        String::from_utf8_lossy(&cert_out.stderr)
    );
    assert!(String::from_utf8_lossy(&cert_out.stdout).contains("2.16.840.1.101.3.4.3.18"));

    // 5. Disable software collector in the user config to keep collect fast, then run collect with zero flags
    fs::write(
        &expected_cfg,
        r#"{
            "config_version": 1,
            "collection": {
                "software": { "enabled": false, "interval_seconds": 21600 }
            }
        }"#,
    )
    .unwrap();
    let collect_out = run_with_xdg(&["collect"]);
    assert!(
        collect_out.status.success(),
        "non-root collect failed: {}",
        String::from_utf8_lossy(&collect_out.stderr)
    );
    let collected: Value = serde_json::from_slice(&collect_out.stdout).unwrap();
    assert_eq!(collected["schema"], "micro-otter.inventory");
    assert_eq!(collected["schema_version"], 1);

    // 6. init --global conflicts with explicit --config
    let conflict_out = run_with_xdg(&[
        "--config",
        expected_cfg.to_str().unwrap(),
        "init",
        "--global",
    ]);
    assert!(
        !conflict_out.status.success(),
        "init --global combined with --config must be rejected"
    );
}

#[test]
fn cli_init_supports_all_auth_modes() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config.json");
    let data_dir = dir.path().join("data");
    let ca_path = dir.path().join("client-ca.pem");

    // 1. Explicit password mode with custom username
    let out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "init",
            "--auth-mode",
            "password",
            "--username",
            "custom-otter",
            "--password",
            "S3cure!Passw0rd",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init password mode failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(cfg["authentication"]["mode"], "password");
    assert_eq!(cfg["authentication"]["username"], "custom-otter");
    assert_eq!(
        fs::read_to_string(data_dir.join("password"))
            .unwrap()
            .trim(),
        "S3cure!Passw0rd"
    );

    // 2. Switch to mtls_pq mode
    let out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "init",
            "--auth-mode",
            "mtls_pq",
            "--client-ca-file",
            ca_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init mtls_pq mode failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(cfg["authentication"]["mode"], "mtls_pq");
    assert_eq!(cfg["tls"]["client_ca_file"], ca_path.to_str().unwrap());
    assert!(!data_dir.join("password").exists());

    // 3. Switch to explicit none mode
    let out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "init",
            "--auth-mode",
            "none",
            "--non-interactive",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init none mode failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(cfg["authentication"]["mode"], "none");

    // 4. Reject invalid combinations (mtls_pq without client-ca-file, password without secret non-interactively)
    for bad_args in [
        vec!["init", "--auth-mode", "mtls_pq"],
        vec!["init", "--auth-mode", "password", "--non-interactive"],
        vec!["init", "--auth-mode", "none", "--password", "secret"],
    ] {
        let out = micro_otter_bin()
            .args([
                "--config",
                cfg_path.to_str().unwrap(),
                "--data-dir",
                data_dir.to_str().unwrap(),
            ])
            .args(&bad_args)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "expected failure for args {bad_args:?}"
        );
    }
}

#[test]
fn cli_config_show_set_and_fail_closed_validation() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config.json");
    let data_dir = dir.path().join("data");

    // Initialize baseline config in none mode
    let init_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "init",
            "--non-interactive",
        ])
        .output()
        .unwrap();
    assert!(init_out.status.success());

    // 1. config show & config show --json
    let show_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "config",
            "show",
        ])
        .output()
        .unwrap();
    assert!(
        show_out.status.success(),
        "config show failed: {}",
        String::from_utf8_lossy(&show_out.stderr)
    );
    let show_stdout = String::from_utf8_lossy(&show_out.stdout);
    assert!(show_stdout.contains("Authentication:"));
    assert!(show_stdout.contains("allowed_networks:"));

    let show_json_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "config",
            "show",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(show_json_out.status.success());
    let parsed: Value = serde_json::from_slice(&show_json_out.stdout).unwrap();
    assert_eq!(parsed["authentication"]["mode"], "none");

    // 2. config set: password via stdin, custom username, allowed hosts/networks, port, collectors
    let mut child = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "config",
            "set",
            "--username",
            "ot-scanner",
            "--password-stdin",
            "--allowed-host",
            "10.10.0.5",
            "--allowed-network",
            "192.168.10.0/24",
            "--allowed-host",
            "fd00::1",
            "--port",
            "8443",
            "--enable-collector",
            "security",
            "--disable-collector",
            "software",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"super-secret-pass\n")
        .unwrap();
    let set_out = child.wait_with_output().unwrap();
    assert!(
        set_out.status.success(),
        "config set failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );

    let cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(cfg["authentication"]["mode"], "password");
    assert_eq!(cfg["authentication"]["username"], "ot-scanner");
    let pw_file = Path::new(cfg["authentication"]["password_file"].as_str().unwrap());
    assert_eq!(
        fs::read_to_string(pw_file).unwrap().trim(),
        "super-secret-pass"
    );
    assert_eq!(
        cfg["server"]["allowed_networks"],
        serde_json::json!(["10.10.0.5/32", "192.168.10.0/24", "fd00::1/128"])
    );
    assert_eq!(cfg["server"]["port"], 8443);
    assert_eq!(cfg["collection"]["security"]["enabled"], true);
    assert_eq!(cfg["collection"]["software"]["enabled"], false);

    // 3. add / remove allowed hosts incrementally
    let add_rm_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "config",
            "set",
            "--add-allowed-host",
            "10.20.0.1",
            "--remove-allowed-host",
            "10.10.0.5",
        ])
        .output()
        .unwrap();
    assert!(
        add_rm_out.status.success(),
        "add/remove allowed host failed: {}",
        String::from_utf8_lossy(&add_rm_out.stderr)
    );
    let cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(
        cfg["server"]["allowed_networks"],
        serde_json::json!(["192.168.10.0/24", "fd00::1/128", "10.20.0.1/32"])
    );

    // 4. custom TLS cert/key + mtls_pq, then revert to managed cert & none mode
    let cert_path = dir.path().join("server.pem");
    let key_path = dir.path().join("server.key");
    let ca_path = dir.path().join("client-ca.pem");
    let tls_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "config",
            "set",
            "--auth-mode",
            "mtls_pq",
            "--client-ca-file",
            ca_path.to_str().unwrap(),
            "--certificate-file",
            cert_path.to_str().unwrap(),
            "--private-key-file",
            key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        tls_out.status.success(),
        "config set mtls_pq/certs failed: {}",
        String::from_utf8_lossy(&tls_out.stderr)
    );
    let cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(cfg["authentication"]["mode"], "mtls_pq");
    assert!(cfg["authentication"]["password_file"].is_null());
    assert_eq!(cfg["tls"]["client_ca_file"], ca_path.to_str().unwrap());
    assert_eq!(cfg["tls"]["certificate_file"], cert_path.to_str().unwrap());
    assert_eq!(cfg["tls"]["private_key_file"], key_path.to_str().unwrap());

    let revert_out = micro_otter_bin()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "config",
            "set",
            "--managed-certificate",
            "--auth-mode",
            "none",
        ])
        .output()
        .unwrap();
    assert!(revert_out.status.success());
    let cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert!(cfg["tls"]["certificate_file"].is_null());
    assert!(cfg["tls"]["private_key_file"].is_null());
    assert!(cfg["tls"]["client_ca_file"].is_null());
    assert_eq!(cfg["authentication"]["mode"], "none");

    // 5. config validate passes
    let val_out = micro_otter_bin()
        .args(["--config", cfg_path.to_str().unwrap(), "config", "validate"])
        .output()
        .unwrap();
    assert!(val_out.status.success());

    // 6. Fail-closed: invalid updates must fail and leave on-disk config unchanged
    let before = fs::read_to_string(&cfg_path).unwrap();
    for bad_args in [
        vec!["config", "set"],
        vec!["config", "set", "--certificate-file", "/tmp/only-cert.pem"],
        vec!["config", "set", "--allowed-host", "not-an-ip"],
        vec!["config", "set", "--port", "0"],
        vec!["config", "set", "--auth-mode", "mtls_pq"],
    ] {
        let out = micro_otter_bin()
            .args([
                "--config",
                cfg_path.to_str().unwrap(),
                "--data-dir",
                data_dir.to_str().unwrap(),
            ])
            .args(&bad_args)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "expected failure for args {bad_args:?}"
        );
    }
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), before);
}

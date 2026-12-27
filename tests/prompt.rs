use std::fs;
use std::process::{Command, Stdio};

fn allkey(home: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_allkey"));
    cmd.env("ALLKEY_HOME", home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env_remove("ALLKEY_VAULT")
        .env_remove("ALLKEY_PASSPHRASE")
        .stdin(Stdio::piped());
    cmd
}

#[test]
fn redirected_run_never_reads_the_terminal_or_prompts_over_ssh() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".allkey");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("vault.age"), b"locked test vault").unwrap();
    let config = dir.join("config.json");
    fs::write(&config, r#"{"prompt":"auto"}"#).unwrap();
    for flags in [
        &[][..],
        &["--prompt", "auto"],
        &["--prompt", "tty"],
        &["--prompt", "gui"],
        &["--prompt", "never"],
        &["--non-interactive", "--prompt", "gui"],
    ] {
        let out = allkey(home.path())
            .env_remove("CI")
            .env("SSH_CONNECTION", "test")
            .env("DISPLAY", "localhost:10.0")
            .arg("run")
            .args(flags)
            .args(["--all", "--", "must-not-start"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("vault_locked"));
    }
    assert!(!home.path().join(".cache/allkey").exists());

    fs::write(&config, r#"{"prompt":"unknown"}"#).unwrap();
    for (flags, code) in [
        (&[][..], "invalid_input"),
        (&["--prompt", "never"][..], "vault_locked"),
        (&["--non-interactive"][..], "vault_locked"),
    ] {
        let out = allkey(home.path())
            .arg("run")
            .args(flags)
            .args(["--all", "--", "must-not-start"])
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&out.stderr).contains(code));
    }
}

#[test]
fn redirected_management_commands_do_not_open_the_controlling_terminal() {
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join(".allkey")).unwrap();
    fs::write(home.path().join(".allkey/vault.age"), b"locked fixture").unwrap();
    for args in [
        &["list"][..],
        &["rm", "SAMPLE"],
        &["set", "SAMPLE", "--stdin"],
        &["notes", "mask", "--stdin"],
        &["unlock"],
        &["init", "--force"],
    ] {
        let out = allkey(home.path()).args(args).arg("--json").output().unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let error: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(error["error"], "vault_locked");
    }
}

#[test]
fn available_credentials_skip_gui_preserve_stdin_and_do_not_forward_master_passphrase() {
    use std::io::Write;
    let home = tempfile::tempdir().unwrap();
    let pass = "synthetic-prompt-test";
    let status = allkey(home.path())
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["init", "--no-unlock"])
        .output()
        .unwrap()
        .status;
    assert!(status.success());
    #[cfg(unix)]
    let command = [
        "/bin/sh",
        "-c",
        "test -z \"${ALLKEY_PASSPHRASE+x}\" || exit 3; cat; exit 7",
    ];
    #[cfg(windows)]
    let command = ["powershell", "-NoProfile", "-NonInteractive", "-Command",
        "if (Test-Path Env:ALLKEY_PASSPHRASE) { exit 3 }; [Console]::Out.Write([Console]::In.ReadToEnd()); exit 7"];
    let mut child = allkey(home.path())
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["run", "--prompt", "gui", "--all", "--"])
        .args(command)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"protocol input")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(7));
    assert_eq!(out.stdout, b"protocol input");
    assert!(out.stderr.is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn missing_expiry_metadata_cannot_authorize_secret_service_lookup() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let helper = home.path().join("secret-tool");
    fs::write(&helper, "#!/bin/sh\n: > \"$ALLKEY_HOME/queried\"\n").unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let out = allkey(home.path())
        .env_remove("ALLKEY_DISABLE_KEYRING")
        .env("PATH", home.path())
        .args(["run", "--non-interactive", "--all", "--", "must-not-start"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("vault_locked"));
    assert!(!home.path().join("queried").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn non_interactive_runs_only_search_unlocked_secret_service_items() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let helper = home.path().join("secret-tool");
    fs::write(&helper, r#"#!/bin/sh
case "$1" in
    store) /bin/cat >/dev/null ;;
    search)
        [ "$#" = 5 ] && [ "$2" = service ] && [ "$3" = allkey-vault ] && [ "$4" = account ] || exit 1
        printf '[/1]\nlabel = allkey vault session\n'
        if [ -z "$LOCKED" ]; then printf 'secret = synthetic-session\n'; fi
        printf 'created = 2026-01-01 00:00:00\nmodified = \n' ;;
    *) : > "$ALLKEY_HOME/unexpected"; exit 1 ;;
esac
"#).unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let cli = || {
        let mut cmd = allkey(home.path());
        cmd.env_remove("ALLKEY_DISABLE_KEYRING")
            .env("PATH", home.path());
        cmd
    };
    let init = cli()
        .env("ALLKEY_PASSPHRASE", "synthetic-session")
        .args(["init", "--ttl", "900"])
        .output()
        .unwrap();
    assert!(init.status.success());
    for locked in ["", "1"] {
        let out = cli()
            .env("LOCKED", locked)
            .args(["run", "--non-interactive", "--all", "--", "/bin/true"])
            .output()
            .unwrap();
        assert_eq!(out.status.success(), locked.is_empty());
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).contains("vault_locked"),
            !locked.is_empty()
        );
    }
    assert!(!home.path().join("unexpected").exists());
}

#[test]
fn device_operations_require_a_local_terminal_even_with_an_environment_passphrase() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".allkey");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("vault.age"), b"locked test vault").unwrap();
    for args in [
        ["device", "enroll"],
        ["device", "revoke"],
        ["unlock", "--device"],
    ] {
        let out = allkey(home.path())
            .env("ALLKEY_PASSPHRASE", "synthetic-only")
            .env_remove("CI")
            .env_remove("SSH_CONNECTION")
            .env_remove("SSH_CLIENT")
            .env_remove("SSH_TTY")
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        let error: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(error["error"], "device_unavailable");
        assert!(!String::from_utf8_lossy(&out.stderr).contains("synthetic-only"));
    }
    assert!(!home.path().join(".cache/allkey").exists());
    let out = allkey(home.path())
        .args(["unlock", "--device", "--allow-file-cache"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn device_status_only_returns_binding_metadata() {
    let home = tempfile::tempdir().unwrap();
    let out = allkey(home.path())
        .args(["device", "status", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload.as_object().unwrap().len(), 2);
    #[cfg(target_os = "macos")]
    assert_eq!(payload["backend"], "macos-secure-enclave");
    #[cfg(windows)]
    assert_eq!(payload["backend"], "windows-hello");
    #[cfg(any(target_os = "macos", windows))]
    assert_eq!(payload["status"], "not_enrolled");
    #[cfg(not(any(target_os = "macos", windows)))]
    assert_eq!(payload["status"], "unsupported");
    assert!(!home.path().join(".cache/allkey").exists());
}

#[cfg(windows)]
#[test]
fn windows_session_uses_dpapi_without_powershell_modules() {
    let home = tempfile::tempdir().unwrap();
    let cmd = || {
        let mut command = allkey(home.path());
        command.env("PSModulePath", home.path()).env("CI", "1");
        command
    };
    let pass = " synthetic session 密码 🔒 ";
    let init = cmd()
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["init", "--no-unlock", "--json"])
        .output()
        .unwrap();
    assert!(init.status.success());
    let unlock = cmd()
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["unlock", "--ttl", "900", "--json"])
        .output()
        .unwrap();
    assert!(unlock.status.success());
    let response: serde_json::Value = serde_json::from_slice(&unlock.stdout).unwrap();
    assert_eq!(response["backend"], "windows-dpapi");
    assert!(cmd()
        .args(["list", "--json"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(cmd()
        .args(["lock", "--json"])
        .output()
        .unwrap()
        .status
        .success());
    let locked = cmd()
        .args([
            "run",
            "--non-interactive",
            "--all",
            "--",
            "cmd",
            "/c",
            "exit",
        ])
        .output()
        .unwrap();
    assert!(!locked.status.success());
    assert!(String::from_utf8_lossy(&locked.stderr).contains("vault_locked"));
}

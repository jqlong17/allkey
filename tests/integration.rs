use allkey::apply::sanitize_clash_tun;
use allkey::mcp::handle_mcp_request;
use allkey::run::Redactor;
use allkey::vault::{decrypt_vault, encrypt_vault, VaultData, VaultEntry};
use base64::Engine;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use tempfile::TempDir;

fn allkey_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_allkey"))
}

fn fake_openssh_key(body: &str) -> String {
    format!(
        "{}OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n",
        "-----BEGIN "
    )
}

fn fake_p8_key(body: &str) -> String {
    format!(
        "{}PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n",
        "-----BEGIN "
    )
}

#[test]
fn test_age_roundtrip_kv_and_multiline_files_and_wrong_passphrase() {
    let mut vault = VaultData::new();
    vault.entries.insert(
        "OPENAI_API_KEY".to_string(),
        VaultEntry::new_kv(
            "sk-test-FAKE-openai-key-987654321".to_string(),
            Some("ai".to_string()),
            Some("Codex CLI key".to_string()),
        ),
    );

    let wg_conf = b"[Interface]\nPrivateKey = FAKE_WG_PRIVATE_KEY_BASE64=\nAddress = 10.77.0.2/24\n\n[Peer]\nPublicKey = FAKE_WG_PEER_PUBKEY=\nEndpoint = vpn.example.com:51820\n";
    vault.entries.insert(
        "WG_HOME".to_string(),
        VaultEntry::new_file(
            wg_conf,
            Some("wg-home.conf".to_string()),
            Some("~/.config/wireguard/wg-home.conf".to_string()),
            Some(0o600),
            Some("vpn".to_string()),
            Some("Home WireGuard tunnel".to_string()),
        ),
    );

    let ssh_key = fake_openssh_key("FAKE_SSH_KEY_LINE_1\nFAKE_SSH_KEY_LINE_2");
    vault.entries.insert(
        "SSH_ID_ED25519".to_string(),
        VaultEntry::new_file(
            ssh_key.as_bytes(),
            Some("id_ed25519".to_string()),
            Some("~/.ssh/id_ed25519".to_string()),
            Some(0o600),
            Some("ssh".to_string()),
            Some("Primary ed25519 key".to_string()),
        ),
    );

    let p8_key = fake_p8_key("FAKE_APPLE_P8_CONTENT_LINE_1\nFAKE_APPLE_P8_CONTENT_LINE_2");
    vault.entries.insert(
        "ASC_P8_MAIN".to_string(),
        VaultEntry::new_file(
            p8_key.as_bytes(),
            Some("AuthKey_DEMO123456.p8".to_string()),
            Some("~/.appstoreconnect/private_keys/AuthKey_DEMO123456.p8".to_string()),
            Some(0o600),
            Some("apple-dev".to_string()),
            Some("App Store Connect API key".to_string()),
        ),
    );

    let ciphertext = encrypt_vault(&vault, "correct-horse-battery-staple").expect("encrypt");
    // Verify standard official `age` binary format header
    assert!(
        ciphertext.starts_with(b"age-encryption.org/v1\n"),
        "Vault must be a standard age-encryption.org/v1 file"
    );
    // Ensure plaintext secrets do NOT appear anywhere in ciphertext
    let raw_str = String::from_utf8_lossy(&ciphertext);
    assert!(!raw_str.contains("sk-test-FAKE-openai-key"));
    assert!(!raw_str.contains("FAKE_WG_PRIVATE_KEY_BASE64"));
    assert!(!raw_str.contains("FAKE_APPLE_P8_CONTENT"));

    // Wrong passphrase must fail
    let err = decrypt_vault(&ciphertext, "wrong-passphrase").expect_err("wrong password must fail");
    assert_eq!(err.code, "auth_error");

    // Correct passphrase restores exact KV and multi-line file bytes
    let restored = decrypt_vault(&ciphertext, "correct-horse-battery-staple").expect("decrypt");
    assert_eq!(
        restored.entries["OPENAI_API_KEY"].value.as_deref(),
        Some("sk-test-FAKE-openai-key-987654321")
    );
    assert_eq!(
        &*restored.entries["WG_HOME"].decode_file_bytes().unwrap(),
        wg_conf
    );
    assert_eq!(
        &*restored.entries["SSH_ID_ED25519"].decode_file_bytes().unwrap(),
        ssh_key.as_bytes()
    );
    assert_eq!(
        &*restored.entries["ASC_P8_MAIN"].decode_file_bytes().unwrap(),
        p8_key.as_bytes()
    );
}

#[test]
fn test_redactor_longest_first_and_min_length() {
    let mut map = BTreeMap::new();
    map.insert("SHORT_VAL".to_string(), "12345".to_string()); // len 5 -> not redacted
    map.insert("BASE_KEY".to_string(), "secret_token".to_string());
    map.insert("FULL_KEY".to_string(), "secret_token_extended_999".to_string());

    let redactor = Redactor::from_env_map(&map);
    let input = "using 12345 and secret_token_extended_999 and secret_token done";
    let out = redactor.redact_str(input);
    assert_eq!(
        out,
        "using 12345 and [REDACTED:FULL_KEY] and [REDACTED:BASE_KEY] done"
    );
}

#[test]
fn test_clash_tun_sanitization() {
    let yaml = "mixed-port: 7890\ntun:\n  enable: true\n  stack: system\ndns:\n  enable: true\n";
    let safe = sanitize_clash_tun(yaml);
    assert!(safe.contains("enable: false # safe default set by allkey"));
    // dns.enable: true should remain untouched
    assert!(safe.contains("dns:\n  enable: true"));
}

#[test]
fn test_cli_end_to_end_zero_leak_run_redaction_apply_sync_and_session() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let sync_folder = tmp.path().join("syncthing");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&sync_folder).unwrap();

    let vault_path = home.join(".allkey/vault.age");
    let pass = "super-secret-master-pass-2026";

    // Plant a legacy v0.1.0 session file to verify unlock/lock automatically scrubs it
    let cache_dir = home.join(".cache/allkey");
    fs::create_dir_all(&cache_dir).unwrap();
    let legacy_session = cache_dir.join("session-legacy0123456789.json");
    fs::write(
        &legacy_session,
        r#"{"payload":"bGVnYWN5","expires_at":"2099-01-01T00:00:00Z"}"#,
    )
    .unwrap();

    // 1. Init (--no-unlock first to verify explicit unlock behavior below)
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["init", "--no-unlock", "--json"])
        .output()
        .expect("init");
    assert!(out.status.success(), "init failed: {:?}", String::from_utf8_lossy(&out.stderr));
    assert!(vault_path.is_file());
    let init_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(init_json["unlocked"], false);

    // 2a. Unlock WITHOUT --allow-file-cache MUST fail when keyring is unavailable on Linux
    #[cfg(target_os = "linux")]
    {
        let out = allkey_bin()
            .env("ALLKEY_HOME", &home)
            .env("ALLKEY_PASSPHRASE", pass)
            .env("ALLKEY_DISABLE_KEYRING", "1")
            .args(["unlock", "--ttl", "3600", "--json"])
            .output()
            .expect("unlock without allow-file-cache");
        assert!(!out.status.success(), "unlock must refuse disk fallback by default");
        let err_json: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err_json["error"], "keyring_unavailable");
        // Legacy session file must have been scrubbed even on failed unlock
        assert!(!legacy_session.exists(), "legacy v0.1.0 session file must be purged");
    }

    // 2b. Unlock WITH --allow-file-cache succeeds and warns on stderr
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["unlock", "--ttl", "3600", "--allow-file-cache", "--json"])
        .output()
        .expect("unlock with allow-file-cache");
    assert!(out.status.success(), "unlock failed: {:?}", String::from_utf8_lossy(&out.stderr));
    let unlock_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(unlock_json["status"], "unlocked");
    #[cfg(target_os = "linux")]
    {
        assert_eq!(unlock_json["backend"], "session-file-0600");
        assert!(String::from_utf8_lossy(&out.stderr).contains("WARNING"));
    }

    // 3. Set KV secrets via --stdin WITHOUT passing ALLKEY_PASSPHRASE (proves unlocked session works!)
    let secret_openai = "sk-test-FAKE-OPENAI-SECRET-VALUE-777";
    let secret_cf = "cf-FAKE-token-VALUE-888999";

    let mut child = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env_remove("ALLKEY_PASSPHRASE")
        .args(["set", "OPENAI_API_KEY", "--preset", "ai", "--note", "Codex token", "--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(secret_openai.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "set OPENAI failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(!String::from_utf8_lossy(&out.stdout).contains(secret_openai));

    let mut child = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env_remove("ALLKEY_PASSPHRASE")
        .args(["set", "CLOUDFLARE_API_TOKEN", "--preset", "cloudflare", "--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(secret_cf.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());

    // 4. Create local SSH & WireGuard & Apple .p8 files and verify `scan --json` leaks NOTHING
    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    let ssh_priv_secret = fake_openssh_key("TOPSECRET_SSH_BODY_123456");
    let ssh_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakePubKey demo@example.com\n";
    fs::write(ssh_dir.join("id_ed25519"), &ssh_priv_secret).unwrap();
    fs::write(ssh_dir.join("id_ed25519.pub"), ssh_pub).unwrap();

    let wg_src = tmp.path().join("wg-home.conf");
    let wg_secret = "[Interface]\nPrivateKey = FAKE_TOPSECRET_WG_KEY_99999\n";
    fs::write(&wg_src, wg_secret).unwrap();

    let p8_src = tmp.path().join("AuthKey_TEST99.p8");
    let p8_secret = fake_p8_key("TOPSECRET_APPLE_P8_99999");
    fs::write(&p8_src, &p8_secret).unwrap();

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env_remove("ALLKEY_PASSPHRASE")
        .args(["scan", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let scan_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!scan_stdout.contains("TOPSECRET_SSH_BODY_123456"));
    let scan_json: Value = serde_json::from_str(&scan_stdout).unwrap();
    assert_eq!(scan_json["zero_leak_guarantee"], true);
    assert!(scan_json["found_count"].as_u64().unwrap() >= 2);

    // 5. Import ssh + set-file for wireguard and apple-dev
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env_remove("ALLKEY_PASSPHRASE")
        .args(["import", "ssh", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "import ssh failed: {}", String::from_utf8_lossy(&out.stderr));

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env_remove("ALLKEY_PASSPHRASE")
        .args([
            "set-file",
            "WG_HOME",
            "--file",
            wg_src.to_str().unwrap(),
            "--target",
            "~/.config/wireguard/wg-home.conf",
            "--preset",
            "vpn",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env_remove("ALLKEY_PASSPHRASE")
        .args([
            "set-file",
            "ASC_P8_TEST",
            "--file",
            p8_src.to_str().unwrap(),
            "--preset",
            "apple-dev",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    // 6. `list --json` zero-plaintext assertion
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env_remove("ALLKEY_PASSPHRASE")
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let list_stdout = String::from_utf8_lossy(&out.stdout);
    for secret in [
        secret_openai,
        secret_cf,
        "TOPSECRET_SSH_BODY_123456",
        "FAKE_TOPSECRET_WG_KEY_99999",
        "TOPSECRET_APPLE_P8_99999",
    ] {
        assert!(
            !list_stdout.contains(secret),
            "list --json MUST NOT leak plaintext secret: {secret}"
        );
    }
    let list_json: Value = serde_json::from_str(&list_stdout).unwrap();
    assert_eq!(list_json["zero_plaintext"], true);
    assert!(list_json["count"].as_u64().unwrap() >= 6);

    // 7. `run` real-time stdout & stderr redaction + exit code preservation
    let run_out = if cfg!(windows) {
        allkey_bin()
            .env("ALLKEY_HOME", &home)
            .env("ALLKEY_DISABLE_KEYRING", "1")
            .env_remove("ALLKEY_PASSPHRASE")
            .args([
                "run",
                "--preset",
                "ai",
                "-k",
                "CLOUDFLARE_API_TOKEN",
                "--",
                "powershell",
                "-NoProfile",
                "-Command",
                "Write-Output \"out:$env:OPENAI_API_KEY\"; [Console]::Error.WriteLine(\"err:$env:CLOUDFLARE_API_TOKEN\"); exit 42",
            ])
            .output()
            .unwrap()
    } else {
        allkey_bin()
            .env("ALLKEY_HOME", &home)
            .env("ALLKEY_DISABLE_KEYRING", "1")
            .env_remove("ALLKEY_PASSPHRASE")
            .args([
                "run",
                "--preset",
                "ai",
                "-k",
                "CLOUDFLARE_API_TOKEN",
                "--",
                "sh",
                "-c",
                "echo \"out:$OPENAI_API_KEY\"; echo \"err:$CLOUDFLARE_API_TOKEN\" >&2; exit 42",
            ])
            .output()
            .unwrap()
    };

    assert_eq!(run_out.status.code(), Some(42), "run must preserve child exit code");
    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    let run_stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(!run_stdout.contains(secret_openai), "stdout leaked OPENAI key!");
    assert!(!run_stderr.contains(secret_cf), "stderr leaked CF key!");
    assert!(run_stdout.contains("[REDACTED:OPENAI_API_KEY]"), "stdout missing redaction marker: {run_stdout}");
    assert!(run_stderr.contains("[REDACTED:CLOUDFLARE_API_TOKEN]"), "stderr missing redaction marker: {run_stderr}");

    // 8a. `apply` in non-TTY MUST be blocked with `tty_confirmation_required` (blocks rogue AI agent bypass)
    fs::write(ssh_dir.join("id_ed25519"), "OLD_KEY_BEFORE_APPLY").unwrap();
    let blocked = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env("ALLKEY_SKIP_EXTERNAL_CMDS", "1")
        .env_remove("ALLKEY_PASSPHRASE")
        .args(["apply", "all", "--json"])
        .output()
        .unwrap();
    assert!(!blocked.status.success(), "non-TTY apply without --yes+env must fail");
    let blocked_err: Value = serde_json::from_slice(&blocked.stderr).unwrap();
    assert_eq!(blocked_err["error"], "tty_confirmation_required");
    assert_eq!(
        fs::read_to_string(ssh_dir.join("id_ed25519")).unwrap(),
        "OLD_KEY_BEFORE_APPLY",
        "blocked apply must NOT touch disk files"
    );

    // 8b. `apply --yes` WITHOUT ALLKEY_PASSPHRASE MUST also be blocked!
    let blocked_yes = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env("ALLKEY_SKIP_EXTERNAL_CMDS", "1")
        .env_remove("ALLKEY_PASSPHRASE")
        .args(["apply", "all", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(!blocked_yes.status.success(), "apply --yes without ALLKEY_PASSPHRASE must fail");
    let blocked_yes_err: Value = serde_json::from_slice(&blocked_yes.stderr).unwrap();
    assert_eq!(blocked_yes_err["error"], "tty_confirmation_required");

    // 8c. Controlled CI `apply --yes` WITH ALLKEY_PASSPHRASE succeeds, backs up, and enforces 0600/0700
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env("ALLKEY_SKIP_EXTERNAL_CMDS", "1")
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["apply", "all", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "CI apply failed: {}", String::from_utf8_lossy(&out.stderr));
    let apply_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!apply_stdout.contains(secret_openai));
    let apply_json: Value = serde_json::from_str(&apply_stdout).unwrap();
    let actions = apply_json["actions"].as_array().unwrap();
    assert!(actions.len() >= 5);

    // Check SSH backup exists and restored file matches original secret
    let restored_ssh = fs::read_to_string(ssh_dir.join("id_ed25519")).unwrap();
    assert_eq!(restored_ssh, ssh_priv_secret);
    let has_ssh_backup = fs::read_dir(&ssh_dir)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with("id_ed25519.bak."));
    assert!(has_ssh_backup, "apply ssh must backup existing id_ed25519 before overwriting");

    // Check WireGuard and Apple .p8 restored
    let restored_wg = home.join(".config/wireguard/wg-home.conf");
    assert_eq!(fs::read_to_string(&restored_wg).unwrap(), wg_secret);
    let restored_p8 = home.join(".appstoreconnect/private_keys/AuthKey_TEST99.p8");
    assert_eq!(fs::read_to_string(&restored_p8).unwrap(), p8_secret);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&ssh_dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(ssh_dir.join("id_ed25519")).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&restored_wg).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&restored_p8).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // 9. `sync --dir` test
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["sync", "--dir", sync_folder.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let sync_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sync_json["direction"], "pushed");
    assert!(sync_folder.join("vault.age").is_file());

    // 10. `lock` clears session & any legacy session files
    let leftover = cache_dir.join("session-old999.json");
    fs::write(&leftover, "{}").unwrap();
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["lock", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!leftover.exists(), "lock must wipe legacy session-*.json files");

    // Verify MCP server refuses secret retrieval and works for metadata tools
    test_mcp_protocol(&vault_path, &home, pass, secret_openai);
}

fn test_mcp_protocol(vault_path: &Path, home: &Path, pass: &str, secret_openai: &str) {
    // Initialize
    let resp = handle_mcp_request(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        vault_path,
    )
    .expect("initialize response");
    assert_eq!(resp["result"]["serverInfo"]["name"], "allkey");

    // tools/list must ONLY expose allkey_list, allkey_scan, allkey_presets
    let resp = handle_mcp_request(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        vault_path,
    )
    .expect("tools/list response");
    let tools = resp["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["allkey_list", "allkey_scan", "allkey_presets"]);

    // tools/call allkey_presets
    let resp = handle_mcp_request(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"allkey_presets","arguments":{}}}"#,
        vault_path,
    )
    .expect("allkey_presets response");
    assert_eq!(resp["result"]["isError"], false);

    // tools/call unauthorized secret getter must be refused at protocol layer
    let resp = handle_mcp_request(
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"allkey_get","arguments":{"name":"OPENAI_API_KEY"}}}"#,
        vault_path,
    )
    .expect("policy refusal");
    assert_eq!(resp["error"]["code"], -32601);
    assert!(resp["error"]["message"].as_str().unwrap().contains("Policy refusal"));

    // End-to-end stdio `allkey mcp` process check with unlocked passphrase
    let mut mcp_child = allkey_bin()
        .env("ALLKEY_HOME", home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let payload = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#, "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"allkey_list","arguments":{}}}"#, "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"allkey_scan","arguments":{}}}"#, "\n",
    );
    mcp_child.stdin.as_mut().unwrap().write_all(payload.as_bytes()).unwrap();
    drop(mcp_child.stdin.take());
    let out = mcp_child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains(secret_openai), "MCP MUST NEVER emit plaintext secret!");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "notifications must not emit responses; expected 3 responses");
    let list_resp: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(list_resp["result"]["structuredContent"]["zero_plaintext"], true);
}

#[test]
fn test_import_github_npm_proxy_apply_dry_run_rm_and_sync_backup() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let sync_dir = tmp.path().join("icloud");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&sync_dir).unwrap();

    let pass = "pass-for-preset-tests-2026";

    // Seed local .git-credentials and .npmrc
    fs::write(
        home.join(".git-credentials"),
        "https://demo-user:ghp_FAKE_GITHUB_TOKEN_123456@github.com\n",
    )
    .unwrap();
    fs::write(
        home.join(".npmrc"),
        "//registry.npmjs.org/:_authToken=npm_FAKE_TOKEN_654321\n",
    )
    .unwrap();

    // Seed local Clash subscription file:// URL with tun.enable: true
    let sub_file = tmp.path().join("clash-sub.yaml");
    fs::write(
        &sub_file,
        "mixed-port: 7890\ntun:\n  enable: true\n  stack: mixed\n",
    )
    .unwrap();
    let sub_url = format!("file://{}", sub_file.display());

    // Init
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["init", "--no-unlock", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Import github & npm
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["import", "github", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["import", "npm", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    // Set CLASH_SUB_URL via stdin
    let mut child = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["set", "CLASH_SUB_URL", "--preset", "proxy", "--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(sub_url.as_bytes()).unwrap();
    assert!(child.wait_with_output().unwrap().status.success());

    // Dry-run apply proxy should not create config.yaml yet (and works without TTY)
    let mihomo_cfg = home.join(".config/mihomo/config.yaml");
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["apply", "proxy", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!mihomo_cfg.exists());

    // Non-TTY apply proxy WITHOUT --yes must be rejected even with ALLKEY_PASSPHRASE
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["apply", "proxy", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err_json: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err_json["error"], "tty_confirmation_required");
    assert!(!mihomo_cfg.exists());

    // Controlled CI apply proxy WITH --yes + ALLKEY_PASSPHRASE fetches file:// subscription and forces tun.enable: false
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["apply", "proxy", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let mihomo_text = fs::read_to_string(&mihomo_cfg).unwrap();
    assert!(mihomo_text.contains("enable: false # safe default set by allkey"));

    // Sync initial push -> modify local via rm -> sync again should create .bak in sync_dir
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .args(["sync", "--dir", sync_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["rm", "NPM_TOKEN", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());

    std::thread::sleep(std::time::Duration::from_millis(50));
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .args(["sync", "--dir", sync_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let sync_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sync_json["direction"], "pushed");
    assert!(sync_json["backup"].is_string(), "sync overwrite must keep .bak backup");
}

#[test]
fn test_run_blocks_base64_hex_url_and_cross_chunk_exfiltration() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let pass = "redactor-v020-passphrase";

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["init", "--no-unlock", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());

    let secret = "FAKE+secret/token=2026_v2";
    let mut child = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["set", "EXFIL_TEST_KEY", "--preset", "ai", "--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(secret.as_bytes()).unwrap();
    assert!(child.wait_with_output().unwrap().status.success());

    let b64_raw = base64::engine::general_purpose::STANDARD.encode(secret.as_bytes());
    let b64_lf = base64::engine::general_purpose::STANDARD.encode(format!("{secret}\n").as_bytes());
    let hex_low = hex::encode(secret.as_bytes());
    let hex_up = hex::encode_upper(secret.as_bytes());

    let run_out = if cfg!(windows) {
        let ps = r#"
$k = $env:EXFIL_TEST_KEY
$b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($k))
$hex = ([BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes($k))).Replace('-','')
Write-Output ("b64=" + $b64)
Write-Output ("hexup=" + $hex)
Write-Output ("hexlow=" + $hex.ToLower())
$pad = ('X' * 4090) + $k + ('Y' * 4096)
[Console]::Out.Write($pad)
"#;
        allkey_bin()
            .env("ALLKEY_HOME", &home)
            .env("ALLKEY_PASSPHRASE", pass)
            .args(["run", "-k", "EXFIL_TEST_KEY", "--", "powershell", "-NoProfile", "-Command", ps])
            .output()
            .unwrap()
    } else {
        // Tests `echo $KEY | base64`, `printf %s $KEY | base64`, hex lower/upper, and >8KB newline-less cross-chunk boundary!
        let sh_script = r#"
printf 'echo_b64='; echo "$EXFIL_TEST_KEY" | base64 | tr -d '\n'; echo
printf 'raw_b64='; printf '%s' "$EXFIL_TEST_KEY" | base64 | tr -d '\n'; echo
printf 'hex_low='; printf '%s' "$EXFIL_TEST_KEY" | od -An -tx1 | tr -d ' \n'; echo
printf 'hex_up='; printf '%s' "$EXFIL_TEST_KEY" | od -An -tx1 | tr -d ' \n' | tr 'a-f' 'A-F'; echo
# Emit 4090 'X' + secret (crossing 4096 boundary) + 4096 'Y' with NO newlines
awk 'BEGIN { for(i=0;i<4090;i++) printf "X" }'
printf '%s' "$EXFIL_TEST_KEY"
awk 'BEGIN { for(i=0;i<4096;i++) printf "Y" }'
"#;
        allkey_bin()
            .env("ALLKEY_HOME", &home)
            .env("ALLKEY_PASSPHRASE", pass)
            .args(["run", "-k", "EXFIL_TEST_KEY", "--", "sh", "-c", sh_script])
            .output()
            .unwrap()
    };

    assert!(run_out.status.success(), "run failed: {}", String::from_utf8_lossy(&run_out.stderr));
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    for forbidden in [secret, &b64_raw, &b64_lf, &hex_low, &hex_up] {
        assert!(
            !stdout.contains(forbidden),
            "allkey run leaked encoded variant '{forbidden}' in stdout!"
        );
    }
    let count = stdout.matches("[REDACTED:EXFIL_TEST_KEY]").count();
    assert!(count >= 4, "expected at least 4 redactions, got {count}: {stdout}");
}

#[test]
fn test_recovery_backup_and_decrypt_restore() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let master_pass = "original-master-passphrase-2026";

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", master_pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["init", "--no-unlock", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Add both KV and multi-line file secret
    let mut child = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", master_pass)
        .args(["set", "RESEND_API_KEY", "--preset", "email", "--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"re_FAKE_RESEND_RECOVERY_KEY_123").unwrap();
    assert!(child.wait_with_output().unwrap().status.success());

    let wg_src = tmp.path().join("wg-recovery.conf");
    let wg_body = "[Interface]\nPrivateKey = FAKE_WG_RECOVERY_KEY=\n";
    fs::write(&wg_src, wg_body).unwrap();
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", master_pass)
        .args(["set-file", "WG_RECOVERY", "--file", wg_src.to_str().unwrap(), "--preset", "vpn", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Generate default recovery backup (<vault>.recovery.age)
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", master_pass)
        .args(["recovery", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "recovery failed: {}", String::from_utf8_lossy(&out.stderr));
    let rec_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rec_json["status"], "recovery_created");
    assert_eq!(rec_json["entries_count"], 2);
    let rec_code = rec_json["recovery_code"].as_str().unwrap().to_string();
    let rec_file = Path::new(rec_json["recovery_file"].as_str().unwrap()).to_path_buf();

    assert!(rec_code.starts_with("AK-"));
    assert_eq!(rec_code.split('-').count(), 7);
    assert_eq!(rec_file, home.join(".allkey/vault.recovery.age"));
    assert!(rec_file.is_file());

    // Ensure recovery code is NOT persisted anywhere in ~/.allkey
    for entry in fs::read_dir(home.join(".allkey")).unwrap().flatten() {
        let bytes = fs::read(entry.path()).unwrap();
        let lossy = String::from_utf8_lossy(&bytes);
        assert!(!lossy.contains(&rec_code), "recovery code must never be stored on disk!");
    }

    // Master passphrase must NOT decrypt the recovery file; recovery code MUST decrypt all entries
    let raw_rec = fs::read(&rec_file).unwrap();
    assert!(decrypt_vault(&raw_rec, master_pass).is_err());
    let restored = decrypt_vault(&raw_rec, &rec_code).expect("recovery code must decrypt recovery vault");
    assert_eq!(
        restored.entries["RESEND_API_KEY"].value.as_deref(),
        Some("re_FAKE_RESEND_RECOVERY_KEY_123")
    );
    assert_eq!(
        &*restored.entries["WG_RECOVERY"].decode_file_bytes().unwrap(),
        wg_body.as_bytes()
    );

    // Verify `allkey --vault <recovery_file> list --json` works directly with recovery code
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", &rec_code)
        .args(["--vault", rec_file.to_str().unwrap(), "list", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let list_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list_json["count"], 2);

    // Custom --out path also works
    let custom_out = tmp.path().join("offsite/backup.recovery.age");
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", master_pass)
        .args(["recovery", "--out", custom_out.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(custom_out.is_file());
}

#[test]
fn test_init_auto_unlock_and_no_unlock() {
    let tmp = TempDir::new().expect("tempdir");
    let home_auto = tmp.path().join("home_auto");
    let home_no = tmp.path().join("home_no");
    fs::create_dir_all(&home_auto).unwrap();
    fs::create_dir_all(&home_no).unwrap();
    let pass = "auto-unlock-passphrase-2026";

    // 1. Default init (with --allow-file-cache when keyring disabled) auto-unlocks immediately!
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_auto)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["init", "--allow-file-cache", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "init auto-unlock failed: {}", String::from_utf8_lossy(&out.stderr));
    let init_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(init_json["unlocked"], true);

    // Subsequent `list` without ALLKEY_PASSPHRASE succeeds immediately (no third password prompt!)
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_auto)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env_remove("ALLKEY_PASSPHRASE")
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "auto-unlocked vault should be readable without env passphrase");

    // 2. `init --no-unlock` creates vault without unlocking
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_no)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["init", "--no-unlock", "--allow-file-cache", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let init_no_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(init_no_json["unlocked"], false);

    // MCP `allkey_list` (which does not prompt) sees vault_locked
    let resp = handle_mcp_request(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"allkey_list","arguments":{}}}"#,
        &home_no.join(".allkey/vault.age"),
    )
    .unwrap();
    // Since ALLKEY_PASSPHRASE isn't set in this test process and no session exists for home_no, it must report locked
    assert_eq!(resp["result"]["isError"], true);
}

#[cfg(target_os = "linux")]
#[test]
fn test_linux_keyctl_zero_disk_keyring_flow() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let fake_bin = tmp.path().join("fake_bin");
    let state_dir = tmp.path().join("keyctl_state");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&fake_bin).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    // Mock secret-tool that always fails so Linux falls through to `keyctl`
    let fake_secret_tool = fake_bin.join("secret-tool");
    fs::write(&fake_secret_tool, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&fake_secret_tool, fs::Permissions::from_mode(0o755)).unwrap();

    // Mock keyctl implementing padd, timeout, search, pipe, revoke, unlink
    let fake_keyctl = fake_bin.join("keyctl");
    let script = format!(
        r#"#!/bin/sh
STATE="{state}"
cmd="$1"
case "$cmd" in
  padd)
    # keyctl padd user <desc> @u
    desc="$3"
    printf '%s' "$desc" > "$STATE/desc"
    cat > "$STATE/payload"
    echo "987654321"
    exit 0
    ;;
  timeout)
    # keyctl timeout <id> <ttl>
    echo "$2:$3" > "$STATE/timeout"
    exit 0
    ;;
  search)
    # keyctl search @u user <desc>
    desc="$4"
    if [ -f "$STATE/desc" ] && [ "$(cat "$STATE/desc")" = "$desc" ]; then
      echo "987654321"
      exit 0
    fi
    exit 1
    ;;
  pipe)
    if [ "$2" = "987654321" ] && [ -f "$STATE/payload" ]; then
      cat "$STATE/payload"
      exit 0
    fi
    exit 1
    ;;
  revoke|unlink)
    rm -f "$STATE/desc" "$STATE/payload" "$STATE/timeout"
    exit 0
    ;;
  *)
    exit 1
    ;;
esac
"#,
        state = state_dir.display()
    );
    fs::write(&fake_keyctl, script).unwrap();
    fs::set_permissions(&fake_keyctl, fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{orig_path}", fake_bin.display());
    let pass = "keyctl-zero-disk-passphrase-2026";

    // Plant legacy session file to confirm auto-unlock scrubs it
    let cache_dir = home.join(".cache/allkey");
    fs::create_dir_all(&cache_dir).unwrap();
    let legacy = cache_dir.join("session-legacy999.json");
    fs::write(&legacy, r#"{"payload":"b2xk","expires_at":"2099-01-01T00:00:00Z"}"#).unwrap();

    // 1. `allkey init --ttl 7200 --json` auto-unlocks via `linux-keyctl` with ZERO disk session file!
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env_remove("ALLKEY_DISABLE_KEYRING")
        .env("PATH", &test_path)
        .args(["init", "--ttl", "7200", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "init with keyctl failed: {}", String::from_utf8_lossy(&out.stderr));
    let init_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(init_json["unlocked"], true);
    assert_eq!(init_json["backend"], "linux-keyctl");
    assert!(!legacy.exists(), "legacy session file must be purged");

    // Verify zero session-*.json files on disk
    let session_files: Vec<_> = fs::read_dir(&cache_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("session-"))
        .collect();
    assert!(session_files.is_empty(), "keyctl mode must write ZERO session files to disk");

    // Verify timeout was set on kernel key ID
    assert_eq!(fs::read_to_string(state_dir.join("timeout")).unwrap().trim(), "987654321:7200");

    // 2. Subsequent `list --json` works WITHOUT ALLKEY_PASSPHRASE by reading from keyctl pipe
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env_remove("ALLKEY_PASSPHRASE")
        .env_remove("ALLKEY_DISABLE_KEYRING")
        .env("PATH", &test_path)
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "list via keyctl failed: {}", String::from_utf8_lossy(&out.stderr));

    // 3. `lock --json` revokes & unlinks the keyctl key
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env_remove("ALLKEY_PASSPHRASE")
        .env_remove("ALLKEY_DISABLE_KEYRING")
        .env("PATH", &test_path)
        .args(["lock", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let lock_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(lock_json["cleared_backend"].as_str().unwrap().contains("linux-keyctl"));
    assert!(!state_dir.join("payload").exists());
}

#[test]
fn test_v010_vault_backward_compatibility() {
    // Exact v0.1.0 VaultData JSON schema (version: 1) encrypted with standard age Passphrase
    let v010_json = r#"{
  "version": 1,
  "updated_at": "2026-12-17T05:00:00Z",
  "entries": {
    "LEGACY_TOKEN": {
      "kind": "kv",
      "preset": "ai",
      "note": "Created by allkey v0.1.0",
      "value": "FAKE_V010_SECRET_VALUE_ABC",
      "created_at": "2026-12-17T05:00:00Z",
      "updated_at": "2026-12-17T05:00:00Z"
    }
  }
}"#;

    let pass = "v010-compat-passphrase";
    let encryptor = age::Encryptor::with_user_passphrase(age::secrecy::SecretString::from(
        pass.to_owned(),
    ));
    let mut ciphertext = Vec::new();
    let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
    writer.write_all(v010_json.as_bytes()).unwrap();
    writer.finish().unwrap();

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let vault_path = home.join(".allkey/vault.age");
    fs::create_dir_all(vault_path.parent().unwrap()).unwrap();
    fs::write(&vault_path, &ciphertext).unwrap();

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let list_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list_json["count"], 1);
    assert_eq!(list_json["entries"][0]["name"], "LEGACY_TOKEN");

    let run_out = if cfg!(windows) {
        allkey_bin()
            .env("ALLKEY_HOME", &home)
            .env("ALLKEY_PASSPHRASE", pass)
            .args([
                "run",
                "-k",
                "LEGACY_TOKEN",
                "--",
                "powershell",
                "-NoProfile",
                "-Command",
                "Write-Output $env:LEGACY_TOKEN",
            ])
            .output()
            .unwrap()
    } else {
        allkey_bin()
            .env("ALLKEY_HOME", &home)
            .env("ALLKEY_PASSPHRASE", pass)
            .args(["run", "-k", "LEGACY_TOKEN", "--", "sh", "-c", "echo \"$LEGACY_TOKEN\""])
            .output()
            .unwrap()
    };
    assert!(run_out.status.success());
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(stdout.contains("[REDACTED:LEGACY_TOKEN]"));
    assert!(!stdout.contains("FAKE_V010_SECRET_VALUE_ABC"));
}

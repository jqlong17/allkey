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
                "--non-interactive",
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
                "--non-interactive",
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

    // tools/list must ONLY expose AI-blind metadata and blind-migration tools (zero plaintext retrieval)
    let resp = handle_mcp_request(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        vault_path,
    )
    .expect("tools/list response");
    let tools = resp["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "allkey_list",
            "allkey_scan",
            "allkey_presets",
            "allkey_notes_list",
            "allkey_notes_mask",
            "allkey_notes_commit"
        ]
    );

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

    let vault_path = home.join(".allkey/vault.age");
    let rec_file = allkey::vault::default_recovery_path(&vault_path);
    let custom_out = tmp.path().join("offsite/backup.recovery.age");
    for json in [true, false] {
        let mut command = allkey_bin();
        command.env("ALLKEY_HOME", &home)
            .env("ALLKEY_PASSPHRASE", master_pass)
            .arg("recovery");
        if json {
            command.arg("--json").arg("--out").arg(&custom_out);
        }
        let out = command.output().unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("tty_confirmation_required"));
        assert!(!rec_file.exists() && !custom_out.exists());
    }

    // Test the format independently of the mandatory interactive CLI authorization.
    let original = allkey::vault::load_vault(&vault_path, master_pass).unwrap();
    let rec_code = allkey::vault::create_recovery_backup(&original, &rec_file).unwrap();
    assert!(rec_code.starts_with("AK-"));
    assert_eq!(rec_code.split('-').count(), 7);
    assert_eq!(rec_file, home.join(".allkey/vault.recovery.age"));
    assert!(rec_file.is_file());

    // Ensure recovery code is NOT persisted anywhere in ~/.allkey
    for entry in fs::read_dir(home.join(".allkey")).unwrap().flatten() {
        let bytes = fs::read(entry.path()).unwrap();
        let lossy = String::from_utf8_lossy(&bytes);
        assert!(!lossy.contains(rec_code.as_str()), "recovery code must never be stored on disk!");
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
        .env("ALLKEY_PASSPHRASE", rec_code.as_str())
        .args(["--vault", rec_file.to_str().unwrap(), "list", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let list_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list_json["count"], 2);

    let _code = allkey::vault::create_recovery_backup(&original, &custom_out).unwrap();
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

    // A stdio server can inherit its host's controlling terminal even with piped stdin.
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_no)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env_remove("ALLKEY_PASSPHRASE")
        .args(["run", "--all", "--", "must-not-start"])
        .stdin(Stdio::piped())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("vault_locked"));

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

fn synthetic_key(prefix: &str, body: &str) -> String {
    format!("{prefix}{body}")
}

#[test]
fn test_v030_paste_and_import_notes_apple_notes_e2e() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let pass = "notes-v030-master-passphrase";

    // Init vault
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["init", "--no-unlock", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Build realistic messy Apple Notes content with 10+ mixed formats (safe synthetic test tokens)
    let k_openai_1 = synthetic_key("sk-proj-", "FAKE_OpenAI_Main_2026_11aa");
    let k_openai_2 = synthetic_key("sk-proj-", "FAKE_OpenAI_Work_2026_22bb");
    let k_deepseek_1 = synthetic_key("sk-", "FAKE_DeepSeek_Home_2026_33cc");
    let k_deepseek_2 = synthetic_key("sk-", "FAKE_DeepSeek_Corp_2026_44dd");
    let k_silicon = synthetic_key("sk-", "FAKE_SiliconFlow_2026_55ee");
    let k_cf = synthetic_key("cfut_", "FAKE_Cloudflare_2026_66ff");
    let k_gh = synthetic_key("ghp_", "FAKE_GitHub_Demo_2026_77gg");
    let k_resend = synthetic_key("re_", "FAKE_Resend_Demo_2026_88hh");
    let k_gemini = synthetic_key("AIzaSy", "FAKE_Gemini_Demo_2026_99ii00");
    let k_anthropic = synthetic_key("sk-ant-", "FAKE_Claude_Demo_2026_00jj");
    let k_npm = synthetic_key("npm_", "FAKE_Npm_Publish_2026_12kk");

    let apple_note = format!(
        "\
我的 API 密钥备忘录（搬家前）
---
openai: {k_openai_1}
export OPENAI_API_KEY=\"{k_openai_2}\" # 团队 OpenAI 备用

deepseek key：{k_deepseek_1}

公司 DeepSeek
{k_deepseek_2}

# 硅基流动
{k_silicon}

cloudflare部署 {k_cf}
github token: {k_gh}
resend发信={k_resend}
gemini {k_gemini}
anthropic {k_anthropic}
NPM_TOKEN={k_npm}

普通备忘：下周二记得买咖啡豆，别把这行当成密钥。
"
    );

    let all_secrets = [
        &k_openai_1,
        &k_openai_2,
        &k_deepseek_1,
        &k_deepseek_2,
        &k_silicon,
        &k_cf,
        &k_gh,
        &k_resend,
        &k_gemini,
        &k_anthropic,
        &k_npm,
    ];

    // Simulate OS clipboard via test hook file
    let clipboard_file = tmp.path().join("clipboard.txt");
    fs::write(&clipboard_file, &apple_note).unwrap();

    // 1. Dry-run preview via `allkey paste --clipboard --dry-run --json`
    let dry = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_TEST_CLIPBOARD_FILE", &clipboard_file)
        .args(["paste", "--clipboard", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(dry.status.success(), "dry-run failed: {}", String::from_utf8_lossy(&dry.stderr));
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    let dry_stderr = String::from_utf8_lossy(&dry.stderr);
    for secret in all_secrets {
        assert!(!dry_stdout.contains(secret.as_str()), "dry-run stdout leaked secret!");
        assert!(!dry_stderr.contains(secret.as_str()), "dry-run stderr leaked secret!");
    }
    let dry_json: Value = serde_json::from_str(&dry_stdout).unwrap();
    assert_eq!(dry_json["status"], "dry_run");
    assert_eq!(dry_json["zero_plaintext"], true);
    assert_eq!(dry_json["count"], 11);
    // Dry-run must NOT clear clipboard
    assert!(!fs::read_to_string(&clipboard_file).unwrap().is_empty());

    // 2. Real import via `allkey paste --clipboard --yes --json` (must auto-clear clipboard!)
    let imp = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_TEST_CLIPBOARD_FILE", &clipboard_file)
        .args(["paste", "--clipboard", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(imp.status.success(), "paste import failed: {}", String::from_utf8_lossy(&imp.stderr));
    let imp_stdout = String::from_utf8_lossy(&imp.stdout);
    for secret in all_secrets {
        assert!(!imp_stdout.contains(secret.as_str()), "paste --json leaked secret!");
    }
    let imp_json: Value = serde_json::from_str(&imp_stdout).unwrap();
    assert_eq!(imp_json["status"], "imported");
    assert_eq!(imp_json["count"], 11);
    assert_eq!(imp_json["clipboard_cleared"], true);
    assert_eq!(fs::read_to_string(&clipboard_file).unwrap(), "", "clipboard must be cleared after import");

    // 3. Decrypt vault.age and verify exact names, presets, values, and Chinese context notes
    let vault_bytes = fs::read(home.join(".allkey/vault.age")).unwrap();
    let vault = decrypt_vault(&vault_bytes, pass).unwrap();
    assert_eq!(vault.entries.len(), 11);
    assert_eq!(vault.entries["OPENAI_API_KEY"].value.as_deref(), Some(k_openai_1.as_str()));
    assert_eq!(vault.entries["OPENAI_API_KEY"].preset.as_deref(), Some("ai"));
    assert_eq!(vault.entries["OPENAI_API_KEY_2"].value.as_deref(), Some(k_openai_2.as_str()));
    assert_eq!(vault.entries["DEEPSEEK_API_KEY"].value.as_deref(), Some(k_deepseek_1.as_str()));
    assert_eq!(vault.entries["DEEPSEEK_API_KEY_2"].value.as_deref(), Some(k_deepseek_2.as_str()));
    assert!(vault.entries["DEEPSEEK_API_KEY_2"].note.as_deref().unwrap().contains("公司 DeepSeek"));
    assert_eq!(vault.entries["SILICONFLOW_API_KEY"].value.as_deref(), Some(k_silicon.as_str()));
    assert!(vault.entries["SILICONFLOW_API_KEY"].note.as_deref().unwrap().contains("硅基流动"));
    assert_eq!(vault.entries["CLOUDFLARE_API_TOKEN"].value.as_deref(), Some(k_cf.as_str()));
    assert_eq!(vault.entries["CLOUDFLARE_API_TOKEN"].preset.as_deref(), Some("cloudflare"));
    assert_eq!(vault.entries["GITHUB_TOKEN"].value.as_deref(), Some(k_gh.as_str()));
    assert_eq!(vault.entries["GITHUB_TOKEN"].preset.as_deref(), Some("github"));
    assert_eq!(vault.entries["RESEND_API_KEY"].value.as_deref(), Some(k_resend.as_str()));
    assert_eq!(vault.entries["RESEND_API_KEY"].preset.as_deref(), Some("email"));
    assert_eq!(vault.entries["GEMINI_API_KEY"].value.as_deref(), Some(k_gemini.as_str()));
    assert_eq!(vault.entries["ANTHROPIC_API_KEY"].value.as_deref(), Some(k_anthropic.as_str()));
    assert_eq!(vault.entries["NPM_TOKEN"].value.as_deref(), Some(k_npm.as_str()));
    assert_eq!(vault.entries["NPM_TOKEN"].preset.as_deref(), Some("pkg"));

    // 4. Test `allkey import notes --file` adding a 3rd OpenAI key (must auto-number to OPENAI_API_KEY_3!)
    let k_openai_3 = synthetic_key("sk-proj-", "FAKE_OpenAI_Third_2026_33zz");
    let extra_file = tmp.path().join("more-notes.txt");
    fs::write(&extra_file, format!("个人备用 OpenAI:\n{k_openai_3}\n")).unwrap();

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["import", "notes", "--file", extra_file.to_str().unwrap(), "--yes", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "import notes --file failed: {}", String::from_utf8_lossy(&out.stderr));
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["items"][0]["name"], "OPENAI_API_KEY_3");
    assert_eq!(j["items"][0]["preset"], "ai");
}

#[test]
fn test_v030_cloud_dir_icloud_github_and_autosync() {
    let tmp = TempDir::new().expect("tempdir");
    let home_a = tmp.path().join("home-a");
    let home_b = tmp.path().join("home-b");
    let cloud_dir = tmp.path().join("onedrive-allkey");
    let icloud_root = tmp.path().join("mock-icloud");
    let bare_repo = tmp.path().join("allkey-vault.git");
    fs::create_dir_all(&home_a).unwrap();
    fs::create_dir_all(&home_b).unwrap();
    fs::create_dir_all(&icloud_root).unwrap();

    let pass = "cloud-v030-master-pass";

    // Init Machine A
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_a)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["init", "--no-unlock", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());

    // 1. Bind `cloud dir` -> initial push + Auto-Sync on `set` and `rm`
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_a)
        .args(["cloud", "dir", cloud_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "cloud dir failed: {}", String::from_utf8_lossy(&out.stderr));
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["provider"], "dir");
    assert_eq!(j["direction"], "pushed");
    assert_eq!(j["auto_sync"], true);
    assert!(cloud_dir.join("vault.age").is_file());

    // `set` must Auto-Sync automatically!
    let mut child = allkey_bin()
        .env("ALLKEY_HOME", &home_a)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["set", "CLOUD_TEST_KEY", "--preset", "ai", "--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"FAKE_CLOUD_SYNC_VAL_123").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let set_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(set_json["cloud_sync"]["provider"], "dir");
    assert_eq!(set_json["cloud_sync"]["status"], "pushed");

    // Verify synced folder vault.age actually contains CLOUD_TEST_KEY
    let synced_vault = decrypt_vault(&fs::read(cloud_dir.join("vault.age")).unwrap(), pass).unwrap();
    assert_eq!(
        synced_vault.entries["CLOUD_TEST_KEY"].value.as_deref(),
        Some("FAKE_CLOUD_SYNC_VAL_123")
    );

    // `cloud status --json`
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_a)
        .args(["cloud", "status", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let st: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(st["enabled"], true);
    assert_eq!(st["provider"], "dir");
    assert_eq!(st["in_sync"], true);

    // 2. Test `cloud github` with a real local bare Git repository (via ALLKEY_CLOUD_GIT_REMOTE)
    let git_init = Command::new("git")
        .args(["init", "--bare"])
        .arg(&bare_repo)
        .output()
        .expect("git init --bare");
    assert!(git_init.status.success());

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_a)
        .env("ALLKEY_CLOUD_GIT_REMOTE", bare_repo.to_str().unwrap())
        .args(["cloud", "github", "--repo", "demo/allkey-vault", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "cloud github A failed: {}", String::from_utf8_lossy(&out.stderr));
    let gh_a: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(gh_a["provider"], "github");
    assert_eq!(gh_a["direction"], "pushed");
    assert!(home_a.join(".allkey/cloud-git/vault.age").is_file());

    // Machine B (brand new machine with NO local vault.age) runs `cloud github` -> auto-pulls vault!
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_b)
        .env("ALLKEY_CLOUD_GIT_REMOTE", bare_repo.to_str().unwrap())
        .args(["cloud", "github", "--repo", "demo/allkey-vault", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "cloud github B failed: {}", String::from_utf8_lossy(&out.stderr));
    let gh_b: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(gh_b["direction"], "pulled");
    assert!(home_b.join(".allkey/vault.age").is_file());

    // Machine B unlocks & lists keys pulled from GitHub
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_b)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let list_b: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list_b["count"], 1);
    assert_eq!(list_b["entries"][0]["name"], "CLOUD_TEST_KEY");

    // Machine B adds a second key -> Auto-Sync pushes to Git; Machine A pulls with `.bak` preserved!
    let mut child = allkey_bin()
        .env("ALLKEY_HOME", &home_b)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["set", "SECOND_MACHINE_KEY", "--preset", "ai", "--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"FAKE_FROM_MACHINE_B_456").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let set_b: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(set_b["cloud_sync"]["status"], "pushed");

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_a)
        .args(["cloud", "pull", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "cloud pull A failed: {}", String::from_utf8_lossy(&out.stderr));
    let pull_a: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(pull_a["direction"], "pulled");
    assert!(pull_a["backup"].is_string(), "cloud pull must keep .bak backup before overwriting");

    // 3. Test `cloud icloud` migration + config.json update
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_a)
        .env("ALLKEY_ICLOUD_ROOT", icloud_root.to_str().unwrap())
        .args(["cloud", "icloud", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "cloud icloud failed: {}", String::from_utf8_lossy(&out.stderr));
    let ic_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(ic_json["provider"], "icloud");
    let expected_icloud_vault = icloud_root.join("allkey/vault.age");
    assert!(expected_icloud_vault.is_file());
    let cfg_raw = fs::read_to_string(home_a.join(".allkey/config.json")).unwrap();
    assert!(cfg_raw.contains("vault.age"));

    // 4. `cloud off`
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_a)
        .args(["cloud", "off", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let off_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(off_json["status"], "disabled");
    assert_eq!(off_json["previous_provider"], "icloud");
    assert!(expected_icloud_vault.is_file(), "cloud off must never delete vault.age");
}

#[test]
fn test_v030_cloud_webdav_mkcol_put_get_autosync_and_offline_resilience() {
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };

    #[derive(Default)]
    struct DavState {
        mkcol_paths: Vec<String>,
        files: BTreeMap<String, Vec<u8>>,
        put_count: usize,
        get_count: usize,
    }

    let dav_user = "demo@example.com";
    let dav_pass = "FAKE_WEBDAV_APP_PASS_2026_999";
    let expected_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{dav_user}:{dav_pass}"))
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock webdav");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let state = Arc::new(Mutex::new(DavState::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let state_srv = Arc::clone(&state);
    let stop_srv = Arc::clone(&stop);
    let auth_srv = expected_auth.clone();

    let server_thread = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).is_err() || req_line.is_empty() {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("/").to_string();

                    let mut content_len: usize = 0;
                    let mut auth_header = String::new();
                    let mut expect_100 = false;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_err() || line == "\r\n" || line == "\n" || line.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vt = v.trim();
                            if kl == "content-length" {
                                content_len = vt.parse().unwrap_or(0);
                            } else if kl == "authorization" {
                                auth_header = vt.to_string();
                            } else if kl == "expect" && vt.to_ascii_lowercase().contains("100-continue") {
                                expect_100 = true;
                            }
                        }
                    }

                    if expect_100 {
                        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
                        let _ = stream.flush();
                    }

                    let mut body = vec![0u8; content_len];
                    if content_len > 0 {
                        let _ = reader.read_exact(&mut body);
                    }

                    if auth_header != auth_srv {
                        let _ = stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        continue;
                    }

                    let mut st = state_srv.lock().unwrap();
                    match method.as_str() {
                        "MKCOL" => {
                            let already = st.mkcol_paths.contains(&path);
                            if !already {
                                st.mkcol_paths.push(path);
                                let _ = stream.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            } else {
                                let _ = stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            }
                        }
                        "PUT" => {
                            st.put_count += 1;
                            st.files.insert(path, body);
                            let _ = stream.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                        "GET" => {
                            st.get_count += 1;
                            if let Some(data) = st.files.get(&path) {
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = stream.write_all(hdr.as_bytes());
                                let _ = stream.write_all(data);
                            } else {
                                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            }
                        }
                        "HEAD" => {
                            if st.files.contains_key(&path) {
                                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            } else {
                                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            }
                        }
                        _ => {
                            let _ = stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let home_a = tmp.path().join("home-dav-a");
    let home_b = tmp.path().join("home-dav-b");
    fs::create_dir_all(&home_a).unwrap();
    fs::create_dir_all(&home_b).unwrap();
    let pass = "webdav-v030-master-pass";
    let dav_url = format!("http://127.0.0.1:{port}/dav/allkey/vault.age");

    // 1. Init Machine A
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_a)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["init", "--no-unlock", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());

    // 2. Configure WebDAV via --stdin-pass -> MKCOL + PUT encrypted vault.age
    let mut child = allkey_bin()
        .env("ALLKEY_HOME", &home_a)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args([
            "cloud",
            "webdav",
            "--url",
            &dav_url,
            "--user",
            dav_user,
            "--stdin-pass",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(dav_pass.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "cloud webdav failed: {}", String::from_utf8_lossy(&out.stderr));
    let dav_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(dav_json["provider"], "webdav");
    assert_eq!(dav_json["direction"], "pushed");

    // CRITICAL: config.json MUST NOT contain the WebDAV password!
    let cfg_raw = fs::read_to_string(home_a.join(".allkey/config.json")).unwrap();
    assert!(!cfg_raw.contains(dav_pass), "config.json MUST NEVER store plaintext WebDAV password!");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let cred_path = home_a.join(".allkey/cloud-webdav.cred");
        assert!(cred_path.is_file());
        assert_eq!(fs::metadata(&cred_path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // 3. `set` triggers Auto-Sync PUT of age ciphertext
    let mut child = allkey_bin()
        .env("ALLKEY_HOME", &home_a)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["set", "WEBDAV_SECRET", "--preset", "ai", "--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"FAKE_WEBDAV_KEY_7890").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let set_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(set_json["cloud_sync"]["provider"], "webdav");
    assert_eq!(set_json["cloud_sync"]["status"], "pushed");

    {
        let st = state.lock().unwrap();
        assert!(st.mkcol_paths.iter().any(|p| p == "/dav/allkey/"));
        assert!(st.put_count >= 2);
        let remote_blob = st.files.get("/dav/allkey/vault.age").unwrap();
        assert!(remote_blob.starts_with(b"age-encryption.org/v1\n"));
        assert!(!String::from_utf8_lossy(remote_blob).contains("FAKE_WEBDAV_KEY_7890"));
    }

    // 4. Machine B (fresh machine) runs `cloud webdav` -> GET pulls encrypted vault.age!
    let mut child = allkey_bin()
        .env("ALLKEY_HOME", &home_b)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args([
            "cloud",
            "webdav",
            "--url",
            &dav_url,
            "--user",
            dav_user,
            "--stdin-pass",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(dav_pass.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "cloud webdav pull B failed: {}", String::from_utf8_lossy(&out.stderr));
    let pull_b: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(pull_b["direction"], "pulled");

    let list_b = allkey_bin()
        .env("ALLKEY_HOME", &home_b)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert!(list_b.status.success());
    let list_b_json: Value = serde_json::from_slice(&list_b.stdout).unwrap();
    assert_eq!(list_b_json["count"], 1);
    assert_eq!(list_b_json["entries"][0]["name"], "WEBDAV_SECRET");

    // 5. Offline resilience: shut down mock WebDAV server -> local `set` MUST STILL SUCCEED with warning!
    stop.store(true, Ordering::Relaxed);
    let _ = server_thread.join();

    let mut child = allkey_bin()
        .env("ALLKEY_HOME", &home_a)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["set", "OFFLINE_SAFE_KEY", "--preset", "ai", "--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"FAKE_OFFLINE_VALUE_999").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "offline set must NOT fail when cloud is unreachable!");
    let off_set: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(off_set["status"], "saved");
    assert_eq!(off_set["cloud_sync"]["status"], "warning");

    // Verify local vault.age safely retained OFFLINE_SAFE_KEY
    let local_vault = decrypt_vault(&fs::read(home_a.join(".allkey/vault.age")).unwrap(), pass).unwrap();
    assert_eq!(
        local_vault.entries["OFFLINE_SAFE_KEY"].value.as_deref(),
        Some("FAKE_OFFLINE_VALUE_999")
    );

    // 6. `cloud off` wipes WebDAV credential file cleanly
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home_a)
        .args(["cloud", "off", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!home_a.join(".allkey/cloud-webdav.cred").exists());
}

// ===========================================================================
// v0.4.0 Tests: AI-Native 3-Step Blind Apple Notes Migration (`allkey notes`)
// ===========================================================================

#[test]
fn test_v040_notes_blind_migration_all_8_messy_cases_with_auto_sync() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home-notes-v040");
    let cloud_dir = tmp.path().join("cloud-sync-dir");
    let notes_dir = tmp.path().join("local-notes");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&cloud_dir).unwrap();
    fs::create_dir_all(notes_dir.join("日常")).unwrap();

    let pass = "v040-blind-notes-master-pass";

    // Build realistic fake tokens dynamically (zero real secrets)
    let k_cf = format!("{}{}", "cfut_", "9xK2mP7qL4nV8wR3jT6yB1cD5fG0hJ");
    let k_resend = format!("{}{}", "re_", "8aB3cD5eF7gH9iJ1kL3mN5oP7qR9sT");
    let k_ds_notta = format!("{}{}", "sk-", "1111aaaa2222bbbb3333cccc4444dddd");
    let k_ds_paper = format!("{}{}", "sk-", "2222bbbb3333cccc4444dddd5555eeee");
    let k_ds_sugar = format!("{}{}", "sk-", "3333cccc4444dddd5555eeee6666ffff");
    let k_ds_onto = format!("{}{}", "sk-", "4444dddd5555eeee6666ffff7777aaaa");
    let k_ts = format!("{}{}", "tskey-auth-", "k9X2pL8mN4qR7vB1-aBcDeFgHiJkLmNoPqR");
    let k_zhipu = format!("{}{}", "0123456789abcdef0123456789abcdef", ".AbCdEfGh12345678");
    let k_sub_tok = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW".to_string();
    let k_skip_junk = "Zp9kL2mN7qR4vW8xB1cD6fG3hJ5tY0".to_string();

    let all_real_secrets = [
        &k_cf,
        &k_resend,
        &k_ds_notta,
        &k_ds_paper,
        &k_ds_sugar,
        &k_ds_onto,
        &k_ts,
        &k_zhipu,
        &k_sub_tok,
        &k_skip_junk,
    ];

    // Construct an authentic messy Apple Notes HTML body covering all 8 real-world quirks
    let messy_html = format!(
        "<div><b>key</b></div>\
         <div>pobbot API token</div>\
         <div>请复制以下令牌并妥善保管，关闭后无法再次查看：</div>\
         <div>{k_cf}</div>\
         <div><br></div>\
         <div>https://resend.com/api-keys?new=true</div>\
         <div>{k_resend}</div>\
         <div><br></div>\
         <div>deepseek notta Mac os的 api key：{k_ds_notta}</div>\
         <div>DeepSeek paperpocket key 是 {k_ds_paper}</div>\
         <div>血糖助手，deepseek的key：{k_ds_sugar}</div>\
         <div>deepseek 的本体 onto的 key : {k_ds_onto}</div>\
         <div><br></div>\
         <div>苹果的退款 <a href=\"https://reportaproblem.apple.com/\">https://reportaproblem.apple.com/</a></div>\
         <div><br></div>\
         <div>tailscale 的 token，90天过期，11月21日注册</div>\
         <div>https://console.tailscale.com/admin/settings/keys</div>\
         <div>{k_ts}</div>\
         <div><br></div>\
         <div>智谱 Zhipu Key：{k_zhipu}</div>\
         <div>机场订阅：https://sub.example.com/api/v1/subscribe?token={k_sub_tok}&amp;flag=clash</div>\
         <div>临时一次性测试乱码（不要导入）：{k_skip_junk}</div>"
    );

    fs::write(notes_dir.join("日常/key.html"), &messy_html).unwrap();
    fs::write(
        notes_dir.join("日常/购物清单.txt"),
        "牛奶\n鸡蛋\n苹果的退款 https://reportaproblem.apple.com/\n",
    )
    .unwrap();

    // 1. Init vault + enable `cloud dir` Auto-Sync
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["init", "--no-unlock", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "init failed: {}", String::from_utf8_lossy(&out.stderr));

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["cloud", "dir", cloud_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "cloud dir failed: {}", String::from_utf8_lossy(&out.stderr));

    // 2. Step 1: `allkey notes list --dir <notes_dir> --folder 日常 --json` (strictly ZERO plaintext!)
    let list_out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .args([
            "notes",
            "list",
            "--dir",
            notes_dir.to_str().unwrap(),
            "--folder",
            "日常",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        list_out.status.success(),
        "notes list failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    for secret in &all_real_secrets {
        assert!(!list_stdout.contains(secret.as_str()), "notes list leaked plaintext!");
    }
    let notes_arr: Value = serde_json::from_str(&list_stdout).unwrap();
    let arr = notes_arr.as_array().expect("notes list --json must be an array");
    assert_eq!(arr.len(), 2);
    let key_note = arr.iter().find(|n| n["title"] == "key").expect("key note missing");
    assert_eq!(key_note["folder"], "日常");
    assert_eq!(key_note["candidate_count"], 10);
    assert!(key_note.get("body").is_none() && key_note.get("body_html").is_none());

    let shop_note = arr
        .iter()
        .find(|n| n["title"] == "购物清单")
        .expect("shopping note missing");
    assert_eq!(shop_note["candidate_count"], 0);

    // 3. Step 2: `allkey notes mask --dir <notes_dir> --title key --json`
    let mask_out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args([
            "notes",
            "mask",
            "--dir",
            notes_dir.to_str().unwrap(),
            "--title",
            "key",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        mask_out.status.success(),
        "notes mask failed: {}",
        String::from_utf8_lossy(&mask_out.stderr)
    );
    let mask_stdout = String::from_utf8_lossy(&mask_out.stdout);
    // CRITICAL: ZERO real secrets in masked output!
    for secret in &all_real_secrets {
        assert!(
            !mask_stdout.contains(secret.as_str()),
            "notes mask leaked real secret into stdout!"
        );
    }

    let mask_json: Value = serde_json::from_str(&mask_stdout).unwrap();
    let session_id = mask_json["session_id"].as_str().unwrap().to_string();
    assert_eq!(mask_json["secret_count"], 10);
    assert_eq!(mask_json["zero_plaintext"], true);
    let masked_text = mask_json["masked_text"].as_str().unwrap();

    // Ordinary URLs and Chinese context MUST be 100% preserved for AI semantic naming
    assert!(masked_text.contains("https://resend.com/api-keys?new=true"));
    assert!(masked_text.contains("苹果的退款 https://reportaproblem.apple.com/"));
    assert!(masked_text.contains("https://console.tailscale.com/admin/settings/keys"));
    assert!(masked_text.contains("deepseek notta Mac os的 api key：__SECRET_3__"));
    assert!(masked_text.contains("DeepSeek paperpocket key 是 __SECRET_4__"));
    assert!(masked_text.contains("血糖助手，deepseek的key：__SECRET_5__"));
    assert!(masked_text.contains("deepseek 的本体 onto的 key : __SECRET_6__"));
    assert!(masked_text.contains("tailscale 的 token，90天过期，11月21日注册"));
    assert!(masked_text.contains("智谱 Zhipu Key：__SECRET_8__"));
    assert!(masked_text.contains("https://sub.example.com/api/v1/subscribe?token=__SECRET_9__&flag=clash"));

    // Verify encrypted temporary session file exists in ~/.cache/allkey/notes-mask-<id>.age with 0600 & age header
    let session_file = home
        .join(".cache/allkey")
        .join(format!("notes-mask-{session_id}.age"));
    assert!(session_file.is_file(), "encrypted mask session file must exist");
    let raw_session_bytes = fs::read(&session_file).unwrap();
    assert!(raw_session_bytes.starts_with(b"age-encryption.org/v1\n"));
    let raw_session_lossy = String::from_utf8_lossy(&raw_session_bytes);
    for secret in &all_real_secrets {
        assert!(
            !raw_session_lossy.contains(secret.as_str()),
            "temporary session file must be age-encrypted with zero plaintext!"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&session_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mask session file must have 0600 permissions");
    }

    // 4. Step 3: Simulated AI semantic classification -> `allkey notes commit` (skips __SECRET_10__!)
    let mapping = serde_json::json!([
        {"placeholder": "__SECRET_1__", "name": "POBBOT_CF_API_TOKEN", "preset": "cloudflare", "note": "pobbot API token"},
        {"placeholder": "__SECRET_2__", "name": "RESEND_API_KEY", "preset": "email", "note": "Resend API key"},
        {"placeholder": "__SECRET_3__", "name": "DEEPSEEK_NOTTA_API_KEY", "preset": "ai", "note": "deepseek notta macOS"},
        {"placeholder": "__SECRET_4__", "name": "DEEPSEEK_PAPERPOCKET_API_KEY", "preset": "ai", "note": "DeepSeek paperpocket"},
        {"placeholder": "__SECRET_5__", "name": "DEEPSEEK_GLUCOSE_API_KEY", "preset": "ai", "note": "血糖助手 DeepSeek"},
        {"placeholder": "__SECRET_6__", "name": "DEEPSEEK_ONTO_API_KEY", "preset": "ai", "note": "deepseek 本体 onto"},
        {"placeholder": "__SECRET_7__", "name": "TS_AUTHKEY", "preset": "vpn", "note": "tailscale token 90天过期 11月21日注册"},
        {"placeholder": "__SECRET_8__", "name": "ZHIPU_API_KEY", "preset": "ai", "note": "智谱 Zhipu GLM"},
        {"placeholder": "__SECRET_9__", "name": "CLASH_SUB_TOKEN", "preset": "proxy", "note": "机场订阅 token"}
    ]);
    let mapping_str = serde_json::to_string(&mapping).unwrap();

    let commit_out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args([
            "notes",
            "commit",
            "--session",
            &session_id,
            "--mapping",
            &mapping_str,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        commit_out.status.success(),
        "notes commit failed: {}",
        String::from_utf8_lossy(&commit_out.stderr)
    );
    let commit_stdout = String::from_utf8_lossy(&commit_out.stdout);
    for secret in &all_real_secrets {
        assert!(
            !commit_stdout.contains(secret.as_str()),
            "notes commit MUST NEVER output plaintext secret!"
        );
    }
    let commit_json: Value = serde_json::from_str(&commit_stdout).unwrap();
    assert_eq!(commit_json["status"], "committed");
    assert_eq!(commit_json["imported_count"], 9);
    assert_eq!(commit_json["skipped_count"], 1);
    assert_eq!(commit_json["session_destroyed"], true);
    assert_eq!(commit_json["zero_plaintext"], true);
    assert_eq!(commit_json["cloud_sync"]["provider"], "dir");
    assert_eq!(commit_json["cloud_sync"]["status"], "pushed");

    // Verify temporary `.age` session file was securely destroyed!
    assert!(
        !session_file.exists(),
        "temporary mask session file must be deleted after commit"
    );

    // Re-committing same session must fail cleanly
    let replay_out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args([
            "notes",
            "commit",
            "--session",
            &session_id,
            "--mapping",
            &mapping_str,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!replay_out.status.success(), "replaying destroyed session must fail");

    // 5. Verify decrypted vault.age AND synced cloud copy hold exact real secrets under semantic names
    for vault_file in [home.join(".allkey/vault.age"), cloud_dir.join("vault.age")] {
        let vault = decrypt_vault(&fs::read(&vault_file).unwrap(), pass).unwrap();
        assert_eq!(vault.entries.len(), 9);
        assert_eq!(vault.entries["POBBOT_CF_API_TOKEN"].value.as_deref(), Some(k_cf.as_str()));
        assert_eq!(vault.entries["POBBOT_CF_API_TOKEN"].preset.as_deref(), Some("cloudflare"));
        assert_eq!(vault.entries["RESEND_API_KEY"].value.as_deref(), Some(k_resend.as_str()));
        assert_eq!(vault.entries["DEEPSEEK_NOTTA_API_KEY"].value.as_deref(), Some(k_ds_notta.as_str()));
        assert_eq!(vault.entries["DEEPSEEK_PAPERPOCKET_API_KEY"].value.as_deref(), Some(k_ds_paper.as_str()));
        assert_eq!(vault.entries["DEEPSEEK_GLUCOSE_API_KEY"].value.as_deref(), Some(k_ds_sugar.as_str()));
        assert_eq!(vault.entries["DEEPSEEK_ONTO_API_KEY"].value.as_deref(), Some(k_ds_onto.as_str()));
        assert_eq!(vault.entries["TS_AUTHKEY"].value.as_deref(), Some(k_ts.as_str()));
        assert_eq!(vault.entries["TS_AUTHKEY"].preset.as_deref(), Some("vpn"));
        assert_eq!(vault.entries["ZHIPU_API_KEY"].value.as_deref(), Some(k_zhipu.as_str()));
        assert_eq!(vault.entries["CLASH_SUB_TOKEN"].value.as_deref(), Some(k_sub_tok.as_str()));
        // Skipped junk token must NOT be present
        assert!(vault.entries.values().all(|e| e.value.as_deref() != Some(k_skip_junk.as_str())));
    }
}

#[test]
fn test_v040_mcp_notes_blind_migration_end_to_end() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home-mcp-notes");
    fs::create_dir_all(&home).unwrap();
    let pass = "mcp-v040-notes-pass";

    // Init vault
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["init", "--no-unlock", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Simulate Apple Notes HTML payload via ALLKEY_TEST_NOTES_JSON (cross-platform JXA payload test)
    let k_ds = format!("{}{}", "sk-", "9988aabb7766ccdd5544eeff33221100");
    let k_zhipu = format!("{}{}", "abcdef0123456789abcdef0123456789", ".ZzYyXx9876543210");
    let mock_notes_path = tmp.path().join("apple-notes-mock.json");
    let mock_notes = serde_json::json!([
        {
            "id": "x-coredata://NOTE-001",
            "title": "key",
            "folder": "Notes",
            "modified_at": "2026-12-17T10:00:00Z",
            "body_html": format!(
                "<div>deepseek mcp 测试：{k_ds}</div><div>智谱：{k_zhipu}</div><div>退款 https://reportaproblem.apple.com/</div>"
            )
        }
    ]);
    fs::write(&mock_notes_path, serde_json::to_string(&mock_notes).unwrap()).unwrap();

    // 1. Call MCP `allkey_notes_list` + `allkey_notes_mask` over stdio
    let mut child = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env("ALLKEY_TEST_NOTES_JSON", &mock_notes_path)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let reqs = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"allkey_notes_list","arguments":{}}}"#, "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"allkey_notes_mask","arguments":{"title":"key"}}}"#, "\n",
    );
    child.stdin.as_mut().unwrap().write_all(reqs.as_bytes()).unwrap();
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains(&k_ds), "MCP notes list/mask leaked DeepSeek key!");
    assert!(!stdout.contains(&k_zhipu), "MCP notes list/mask leaked Zhipu key!");

    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2);

    let list_resp: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(list_resp["result"]["isError"], false);
    assert_eq!(list_resp["result"]["structuredContent"]["count"], 1);
    assert_eq!(list_resp["result"]["structuredContent"]["notes"][0]["candidate_count"], 2);

    let mask_resp: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(mask_resp["result"]["isError"], false);
    let mask_sc = &mask_resp["result"]["structuredContent"];
    let session_id = mask_sc["session_id"].as_str().unwrap().to_string();
    assert_eq!(mask_sc["secret_count"], 2);
    assert_eq!(mask_sc["note_id"], "x-coredata://NOTE-001");
    let masked_text = mask_sc["masked_text"].as_str().unwrap();
    assert!(masked_text.contains("deepseek mcp 测试：__SECRET_1__"));
    assert!(masked_text.contains("智谱：__SECRET_2__"));
    assert!(masked_text.contains("https://reportaproblem.apple.com/"));

    // 2. Call MCP `allkey_notes_commit` with AI semantic mapping
    let commit_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "allkey_notes_commit",
            "arguments": {
                "session_id": session_id,
                "mapping": [
                    {"placeholder": "__SECRET_1__", "name": "DEEPSEEK_MCP_KEY", "preset": "ai", "note": "mcp test"},
                    {"placeholder": "__SECRET_2__", "name": "ZHIPU_MCP_KEY", "preset": "ai", "note": "zhipu"}
                ]
            }
        }
    });

    let mut child2 = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child2.stdin.as_mut().unwrap(), "{}", commit_req).unwrap();
    drop(child2.stdin.take());
    let out2 = child2.wait_with_output().unwrap();
    assert!(out2.status.success());
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(!stdout2.contains(&k_ds));
    assert!(!stdout2.contains(&k_zhipu));

    let commit_resp: Value = serde_json::from_str(stdout2.trim()).unwrap();
    assert_eq!(commit_resp["result"]["isError"], false);
    assert_eq!(commit_resp["result"]["structuredContent"]["imported_count"], 2);
    assert_eq!(commit_resp["result"]["structuredContent"]["session_destroyed"], true);

    let session_file = home
        .join(".cache/allkey")
        .join(format!("notes-mask-{session_id}.age"));
    assert!(!session_file.exists());

    let vault = decrypt_vault(&fs::read(home.join(".allkey/vault.age")).unwrap(), pass).unwrap();
    assert_eq!(vault.entries["DEEPSEEK_MCP_KEY"].value.as_deref(), Some(k_ds.as_str()));
    assert_eq!(vault.entries["ZHIPU_MCP_KEY"].value.as_deref(), Some(k_zhipu.as_str()));
}

#[test]
fn test_v040_notes_mask_clipboard_and_mapping_file() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home-clip-mask");
    fs::create_dir_all(&home).unwrap();
    let pass = "clip-mask-pass-v040";

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["init", "--no-unlock", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());

    let clip_file = tmp.path().join("clip.txt");
    let k_hf = format!("{}{}", "hf_", "AaBbCcDdEeFfGgHhIiJjKkLlMm1234");
    fs::write(&clip_file, format!("HuggingFace token: {k_hf}\n")).unwrap();

    let mask_out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env("ALLKEY_TEST_CLIPBOARD_FILE", &clip_file)
        .args(["notes", "mask", "--clipboard", "--json"])
        .output()
        .unwrap();
    assert!(mask_out.status.success());
    let mask_json: Value = serde_json::from_slice(&mask_out.stdout).unwrap();
    let sid = mask_json["session_id"].as_str().unwrap();
    assert_eq!(mask_json["secret_count"], 1);
    assert!(!mask_json["masked_text"].as_str().unwrap().contains(&k_hf));

    let map_file = tmp.path().join("mapping.json");
    fs::write(
        &map_file,
        r#"[{"placeholder":"__SECRET_1__","name":"HF_TOKEN","preset":"pkg","note":"from clipboard"}]"#,
    )
    .unwrap();

    let commit_out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args([
            "notes",
            "commit",
            "--session",
            sid,
            "--mapping-file",
            map_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(commit_out.status.success());

    let vault = decrypt_vault(&fs::read(home.join(".allkey/vault.age")).unwrap(), pass).unwrap();
    assert_eq!(vault.entries["HF_TOKEN"].value.as_deref(), Some(k_hf.as_str()));
    assert_eq!(vault.entries["HF_TOKEN"].preset.as_deref(), Some("pkg"));
}

#[test]
fn test_custom_vault_init_and_write_never_touch_config_or_cloud_sync() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cloud_dir = tmp.path().join("cloud");
    let custom_vault = tmp.path().join("custom/vault.age");
    fs::create_dir_all(&home).unwrap();
    let pass = "custom-vault-isolation-pass";

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["init", "--no-unlock", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .args(["cloud", "dir", cloud_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let config_path = home.join(".allkey/config.json");
    let config_before = fs::read(&config_path).unwrap();
    let synced_before = fs::read(cloud_dir.join("vault.age")).unwrap();

    // Initializing a custom vault must neither change the configured default vault nor push to cloud.
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args([
            "init",
            "--vault",
            custom_vault.to_str().unwrap(),
            "--no-unlock",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(custom_vault.is_file());
    assert_eq!(fs::read(&config_path).unwrap(), config_before);
    assert_eq!(fs::read(cloud_dir.join("vault.age")).unwrap(), synced_before);

    // Writes through --vault must not auto-sync the configured cloud vault either.
    let mut child = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args([
            "--vault",
            custom_vault.to_str().unwrap(),
            "set",
            "CUSTOM_ONLY",
            "--stdin",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"FAKE_CUSTOM_VALUE")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(j.get("cloud_sync").is_none(), "custom vault must not auto-sync: {j}");
    assert_eq!(fs::read(cloud_dir.join("vault.age")).unwrap(), synced_before);
    assert_eq!(fs::read(&config_path).unwrap(), config_before);
}

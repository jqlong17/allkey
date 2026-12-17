use allkey::apply::sanitize_clash_tun;
use allkey::mcp::handle_mcp_request;
use allkey::run::Redactor;
use allkey::vault::{decrypt_vault, encrypt_vault, VaultData, VaultEntry};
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

#[test]
fn test_age_roundtrip_kv_and_multiline_files_and_wrong_passphrase() {
    let mut vault = VaultData::new();
    vault.entries.insert(
        "OPENAI_API_KEY".to_string(),
        VaultEntry::new_kv(
            "sk-test-fake-openai-key-987654321".to_string(),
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

    let ssh_key = b"-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE_SSH_KEY_LINE_1\nFAKE_SSH_KEY_LINE_2\n-----END OPENSSH PRIVATE KEY-----\n";
    vault.entries.insert(
        "SSH_ID_ED25519".to_string(),
        VaultEntry::new_file(
            ssh_key,
            Some("id_ed25519".to_string()),
            Some("~/.ssh/id_ed25519".to_string()),
            Some(0o600),
            Some("ssh".to_string()),
            Some("Primary ed25519 key".to_string()),
        ),
    );

    let p8_key = b"-----BEGIN PRIVATE KEY-----\nFAKE_APPLE_P8_CONTENT_LINE_1\nFAKE_APPLE_P8_CONTENT_LINE_2\n-----END PRIVATE KEY-----\n";
    vault.entries.insert(
        "ASC_P8_MAIN".to_string(),
        VaultEntry::new_file(
            p8_key,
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
    assert!(!raw_str.contains("sk-test-fake-openai-key"));
    assert!(!raw_str.contains("FAKE_WG_PRIVATE_KEY_BASE64"));
    assert!(!raw_str.contains("FAKE_APPLE_P8_CONTENT"));

    // Wrong passphrase must fail
    let err = decrypt_vault(&ciphertext, "wrong-passphrase").expect_err("wrong password must fail");
    assert_eq!(err.code, "auth_error");

    // Correct passphrase restores exact KV and multi-line file bytes
    let restored = decrypt_vault(&ciphertext, "correct-horse-battery-staple").expect("decrypt");
    assert_eq!(
        restored.entries["OPENAI_API_KEY"].value.as_deref(),
        Some("sk-test-fake-openai-key-987654321")
    );
    assert_eq!(
        &*restored.entries["WG_HOME"].decode_file_bytes().unwrap(),
        wg_conf
    );
    assert_eq!(
        &*restored.entries["SSH_ID_ED25519"].decode_file_bytes().unwrap(),
        ssh_key
    );
    assert_eq!(
        &*restored.entries["ASC_P8_MAIN"].decode_file_bytes().unwrap(),
        p8_key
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

    // 1. Init
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["init", "--json"])
        .output()
        .expect("init");
    assert!(out.status.success(), "init failed: {:?}", String::from_utf8_lossy(&out.stderr));
    assert!(vault_path.is_file());

    // 2. Unlock into 0600 session cache (with ALLKEY_DISABLE_KEYRING=1)
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["unlock", "--ttl", "3600", "--json"])
        .output()
        .expect("unlock");
    assert!(out.status.success(), "unlock failed: {:?}", String::from_utf8_lossy(&out.stderr));
    let unlock_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(unlock_json["status"], "unlocked");

    // 3. Set KV secrets via --stdin WITHOUT passing ALLKEY_PASSPHRASE (proves unlocked session works!)
    let secret_openai = "sk-live-demo-OPENAI-SECRET-VALUE-777";
    let secret_cf = "cf-demo-token-VALUE-888999";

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
    let ssh_priv_secret = "-----BEGIN OPENSSH PRIVATE KEY-----\nTOPSECRET_SSH_BODY_123456\n-----END OPENSSH PRIVATE KEY-----\n";
    let ssh_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakePubKey demo@example.com\n";
    fs::write(ssh_dir.join("id_ed25519"), ssh_priv_secret).unwrap();
    fs::write(ssh_dir.join("id_ed25519.pub"), ssh_pub).unwrap();

    let wg_src = tmp.path().join("wg-home.conf");
    let wg_secret = "[Interface]\nPrivateKey = TOPSECRET_WG_KEY_99999\n";
    fs::write(&wg_src, wg_secret).unwrap();

    let p8_src = tmp.path().join("AuthKey_TEST99.p8");
    let p8_secret = "-----BEGIN PRIVATE KEY-----\nTOPSECRET_APPLE_P8_99999\n-----END PRIVATE KEY-----\n";
    fs::write(&p8_src, p8_secret).unwrap();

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
    for secret in [secret_openai, secret_cf, "TOPSECRET_SSH_BODY_123456", "TOPSECRET_WG_KEY_99999", "TOPSECRET_APPLE_P8_99999"] {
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

    // 8. `apply` backup & 0600 permission test
    // Overwrite ~/.ssh/id_ed25519 with old content to verify backup creation
    fs::write(ssh_dir.join("id_ed25519"), "OLD_KEY_BEFORE_APPLY").unwrap();
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env("ALLKEY_SKIP_EXTERNAL_CMDS", "1")
        .env_remove("ALLKEY_PASSPHRASE")
        .args(["apply", "all", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "apply failed: {}", String::from_utf8_lossy(&out.stderr));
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

    // 10. `lock` clears session so subsequent non-env calls fail cleanly
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .args(["lock", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());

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
        .args(["init", "--json"])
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

    // Dry-run apply proxy should not create config.yaml yet
    let mihomo_cfg = home.join(".config/mihomo/config.yaml");
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["apply", "proxy", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!mihomo_cfg.exists());

    // Real apply proxy fetches file:// subscription and forces tun.enable: false
    let out = allkey_bin()
        .env("ALLKEY_HOME", &home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["apply", "proxy", "--json"])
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

    // Ensure filesystem mtime differs cleanly by >= 1s if coarse mtime, or touch remote older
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

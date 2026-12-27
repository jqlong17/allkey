use allkey::access::{execute_copy_with, execute_reveal_with, ReauthProvider, SensitiveOp};
use allkey::clipboard::{
    clear_if_matches_with, run_clipboard_clear_worker_with, ClipboardBackend,
};
use allkey::error::{AppError, Result};
use allkey::mcp::handle_mcp_request;
use allkey::notes::{clear_clipboard_with, parse_notes_text, read_clipboard_text_with};
use allkey::vault::{decrypt_vault, encrypt_vault, save_vault, VaultData, VaultEntry};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;
use zeroize::Zeroizing;

fn allkey_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_allkey"));
    cmd.env("ALLKEY_HOME", home)
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("ALLKEY_DISABLE_KEYRING", "1")
        .env_remove("ALLKEY_VAULT")
        .env_remove("ALLKEY_PASSPHRASE");
    cmd
}

fn init_isolated_vault(home: &Path, pass: &str) {
    fs::create_dir_all(home).unwrap();
    let out = allkey_cmd(home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["init", "--no-unlock", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

struct TempFileClipboard {
    path: PathBuf,
}

impl TempFileClipboard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl ClipboardBackend for TempFileClipboard {
    fn write_text(&self, text: &str) -> Result<()> {
        fs::write(&self.path, text.as_bytes()).map_err(|e| AppError::io("mock clipboard write", e))
    }

    fn read_text(&self) -> Result<Option<Zeroizing<String>>> {
        if !self.path.exists() {
            return Ok(None);
        }
        let content =
            fs::read_to_string(&self.path).map_err(|e| AppError::io("mock clipboard read", e))?;
        if content.is_empty() {
            Ok(None)
        } else {
            Ok(Some(Zeroizing::new(content)))
        }
    }

    fn clear(&self) -> Result<()> {
        fs::write(&self.path, b"").map_err(|e| AppError::io("mock clipboard clear", e))
    }
}

struct StubReauth(String);

impl ReauthProvider for StubReauth {
    fn verify_passphrase(
        &self,
        _op: SensitiveOp,
        _key_name: &str,
        _vault_path: &Path,
    ) -> Result<Zeroizing<String>> {
        Ok(Zeroizing::new(self.0.clone()))
    }
}

// =========================================================================
// Slice 1: Non-sensitive metadata entries, show, list -q, MCP & notes safety
// =========================================================================

#[test]
fn test_metadata_entries_set_show_list_query_overwrite_guard_and_url_validation() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home-meta");
    let pass = "meta-entries-pass-2026";
    init_isolated_vault(&home, pass);

    // 1. `--no-secret` without any metadata field is rejected
    let out = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["set", "EMPTY_INFO", "--no-secret", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid_input"));

    // 2. `--no-secret` conflicts with `--stdin`
    let out = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args([
            "set",
            "CONFLICT_INFO",
            "--no-secret",
            "--stdin",
            "--account",
            "dev@example.com",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    // 3. Embedded password in `--url` (including `mailto:alice:secret@...`) and ANSI/BiDi in `set-file --note` are rejected
    for bad_url in [
        "https://alice:hunter2@console.example.com/login",
        "mailto:alice:hunter2@example.com",
    ] {
        let out = allkey_cmd(&home)
            .env("ALLKEY_PASSPHRASE", pass)
            .args([
                "set",
                "BAD_URL_ENTRY",
                "--no-secret",
                "--url",
                bad_url,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success(), "must reject {bad_url}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("invalid_input"));
    }

    let tmp_ansi_file = tmp.path().join("ansi-test.txt");
    fs::write(&tmp_ansi_file, b"sample").unwrap();
    let bad_file_note = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args([
            "set-file",
            "BAD_FILE_NOTE",
            "--file",
            tmp_ansi_file.to_str().unwrap(),
            "--note",
            "\x1b[31mspoof\x1b[0m",
        ])
        .output()
        .unwrap();
    assert!(!bad_file_note.status.success());
    assert!(String::from_utf8_lossy(&bad_file_note.stderr).contains("invalid_input"));

    // 4. Save a metadata-only entry (`--no-secret`)
    let out = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args([
            "set",
            "APPLE_ID_MAIN",
            "--preset",
            "apple-dev",
            "--account",
            "dev@example.com",
            "--url",
            "https://appstoreconnect.apple.com",
            "--note",
            "Main App Store Connect developer portal",
            "--no-secret",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "set --no-secret failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let saved_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(saved_json["entry"]["name"], "APPLE_ID_MAIN");
    assert_eq!(saved_json["entry"]["has_secret"], false);
    assert_eq!(saved_json["entry"]["account"], "dev@example.com");
    assert_eq!(
        saved_json["entry"]["url"],
        "https://appstoreconnect.apple.com"
    );
    assert!(saved_json["entry"].get("value").is_none());

    // 5. Save a secret KV entry with account + url metadata via `--stdin`
    let real_secret = "sk-proj-RealSecretValue_987654321";
    let mut child = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args([
            "set",
            "OPENAI_API_KEY",
            "--preset",
            "ai",
            "--account",
            "billing@example.com",
            "--url",
            "https://platform.openai.com/api-keys",
            "--note",
            "Production OpenAI key",
            "--stdin",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(real_secret.as_bytes())
        .unwrap();
    let set_out = child.wait_with_output().unwrap();
    assert!(set_out.status.success());
    let set_stdout = String::from_utf8_lossy(&set_out.stdout);
    assert!(!set_stdout.contains(real_secret));
    let set_json: Value = serde_json::from_str(&set_stdout).unwrap();
    assert_eq!(set_json["entry"]["has_secret"], true);
    assert_eq!(set_json["entry"]["account"], "billing@example.com");

    // 6. Save a file entry so we can verify `show` + `list` + overwrite guard on file entries
    let sample_file = tmp.path().join("id_ed25519");
    fs::write(&sample_file, b"FAKE-SSH-PRIVATE-KEY-CONTENT-XYZ").unwrap();
    let out = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args([
            "set-file",
            "SSH_MAIN_KEY",
            "--file",
            sample_file.to_str().unwrap(),
            "--preset",
            "ssh",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    // 7. Refuse overwriting existing secret KV or file entry with `--no-secret`
    for target in ["OPENAI_API_KEY", "SSH_MAIN_KEY"] {
        let out = allkey_cmd(&home)
            .env("ALLKEY_PASSPHRASE", pass)
            .args([
                "set",
                target,
                "--no-secret",
                "--note",
                "accidental overwrite",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success(), "must refuse --no-secret overwrite of {target}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("invalid_input"));
    }
    // Verify original secret is intact
    let vault = decrypt_vault(&fs::read(home.join(".allkey/vault.age")).unwrap(), pass).unwrap();
    assert_eq!(
        vault.entries["OPENAI_API_KEY"].value.as_deref(),
        Some(real_secret)
    );

    // 8. `allkey show` (JSON & human) — strictly zero plaintext
    let show_secret_json = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["show", "OPENAI_API_KEY", "--json"])
        .output()
        .unwrap();
    assert!(show_secret_json.status.success());
    let show_stdout = String::from_utf8_lossy(&show_secret_json.stdout);
    assert!(!show_stdout.contains(real_secret));
    let parsed: Value = serde_json::from_str(&show_stdout).unwrap();
    assert_eq!(parsed["zero_plaintext"], true);
    assert_eq!(parsed["entry"]["has_secret"], true);
    assert_eq!(parsed["entry"]["account"], "billing@example.com");
    assert!(parsed["entry"].get("value").is_none());

    let show_secret_human = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["show", "OPENAI_API_KEY"])
        .output()
        .unwrap();
    assert!(show_secret_human.status.success());
    let human_str = String::from_utf8_lossy(&show_secret_human.stdout);
    assert!(!human_str.contains(real_secret));
    assert!(human_str.contains("Type:    kv"));
    assert!(human_str.contains("Account: billing@example.com"));
    assert!(human_str.contains("allkey copy OPENAI_API_KEY"));

    let show_info_human = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["show", "APPLE_ID_MAIN"])
        .output()
        .unwrap();
    assert!(show_info_human.status.success());
    let info_str = String::from_utf8_lossy(&show_info_human.stdout);
    assert!(info_str.contains("Type:    info"));
    assert!(info_str.contains("Secret:  [none]"));

    let show_file_human = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["show", "SSH_MAIN_KEY"])
        .output()
        .unwrap();
    assert!(show_file_human.status.success());
    let file_str = String::from_utf8_lossy(&show_file_human.stdout);
    assert!(!file_str.contains("FAKE-SSH-PRIVATE-KEY-CONTENT-XYZ"));
    assert!(file_str.contains("Type:    file"));

    // 9. `allkey list -q` filtering across account / url / note / name + human `info` type
    let list_q = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["list", "-q", "APPSTORECONNECT", "--json"])
        .output()
        .unwrap();
    assert!(list_q.status.success());
    let list_json: Value = serde_json::from_slice(&list_q.stdout).unwrap();
    assert_eq!(list_json["count"], 1);
    assert_eq!(list_json["entries"][0]["name"], "APPLE_ID_MAIN");
    assert_eq!(list_json["entries"][0]["has_secret"], false);

    let list_human = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["list"])
        .output()
        .unwrap();
    assert!(list_human.status.success());
    let table = String::from_utf8_lossy(&list_human.stdout);
    assert!(!table.contains(real_secret));
    assert!(table.contains("info"));
    assert!(table.contains("dev@example.com"));

    // 10. `allkey run -k <NO_SECRET_ENTRY>` rejected; `--all` skips metadata-only entry
    let run_bad = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["run", "-k", "APPLE_ID_MAIN", "--", "echo", "hi"])
        .output()
        .unwrap();
    assert!(!run_bad.status.success());
    assert!(String::from_utf8_lossy(&run_bad.stderr).contains("invalid_input"));

    // 11. Notes parser respects metadata-only occupied names (does not collide/overwrite)
    let parsed_notes = parse_notes_text(
        "APPLE_ID_MAIN=sk-proj-FakeNewSecretToken_1234567890",
        Some(&vault),
    );
    assert_eq!(parsed_notes.len(), 1);
    assert_eq!(
        parsed_notes[0].name, "APPLE_ID_MAIN_2",
        "notes parser must avoid colliding with existing metadata-only entry name"
    );
}

#[test]
fn test_v051_vault_backward_compatibility_and_mcp_policy_boundaries() {
    let tmp = TempDir::new().unwrap();
    let vault_path = tmp.path().join("v051-vault.age");
    let pass = "compat-v051-pass";

    // Build a genuine v0.5.1 JSON vault payload (no `account` or `url` fields)
    let legacy_vault_json = r#"{
        "version": 1,
        "updated_at": "2026-03-01T12:00:00Z",
        "entries": {
            "OLD_TOKEN": {
                "kind": "kv",
                "preset": "github",
                "note": "legacy v0.5.1 entry",
                "value": "ghp_LegacySecretToken_999888777",
                "created_at": "2026-03-01T12:00:00Z",
                "updated_at": "2026-03-01T12:00:00Z"
            }
        }
    }"#;
    let legacy_data: VaultData = serde_json::from_str(legacy_vault_json).unwrap();
    let encrypted = encrypt_vault(&legacy_data, pass).unwrap();
    fs::write(&vault_path, encrypted).unwrap();

    // Add a metadata-only entry alongside it
    let mut loaded = decrypt_vault(&fs::read(&vault_path).unwrap(), pass).unwrap();
    loaded.entries.insert(
        "BILLING_PORTAL".to_string(),
        VaultEntry::new_kv_with_meta(
            None,
            Some("cloudflare".into()),
            Some("ops@example.com".into()),
            Some("https://dash.cloudflare.com".into()),
            Some("Cloudflare billing".into()),
        ),
    );
    save_vault(&vault_path, &mut loaded, pass).unwrap();

    // Verify MCP tools/list exposes `query` on `allkey_list` and NEVER exposes copy/reveal/exec/show
    let tools_list = handle_mcp_request(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
        &vault_path,
    )
    .unwrap();
    let tools = tools_list["result"]["tools"].as_array().unwrap();
    let tool_names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"allkey_list"));
    for forbidden in [
        "copy",
        "allkey_copy",
        "reveal",
        "allkey_reveal",
        "exec",
        "allkey_exec",
        "show",
        "allkey_show",
    ] {
        assert!(
            !tool_names.contains(&forbidden),
            "MCP must NEVER register {forbidden}"
        );
        let resp = handle_mcp_request(
            &format!(
                r#"{{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{{"name":"{forbidden}","arguments":{{}}}}}}"#
            ),
            &vault_path,
        )
        .unwrap();
        assert_eq!(resp["error"]["code"], -32601);
        assert!(resp["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Policy refusal"));
    }

    // Verify MCP `allkey_list` with `query` over stdio subprocess (isolated env)
    let home = tmp.path().join("home-mcp");
    fs::create_dir_all(&home).unwrap();
    let mut child = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["--vault", vault_path.to_str().unwrap(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"allkey_list","arguments":{{"query":"dash.cloudflare"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"allkey_list","arguments":{{}}}}}}"#
        )
        .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("ghp_LegacySecretToken_999888777"),
        "MCP output must NEVER contain plaintext secret"
    );
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["result"]["structuredContent"]["count"], 1);
    assert_eq!(
        lines[0]["result"]["structuredContent"]["entries"][0]["name"],
        "BILLING_PORTAL"
    );
    assert_eq!(
        lines[0]["result"]["structuredContent"]["entries"][0]["has_secret"],
        false
    );
    assert_eq!(lines[1]["result"]["structuredContent"]["count"], 2);
}

// =========================================================================
// Slice 2: Issue #5 `allkey exec`
// =========================================================================

#[test]
fn test_exec_injects_env_strips_passphrase_unredacted_pid_and_exit_code() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home-exec");
    let pass = "exec-master-pass-2026";
    init_isolated_vault(&home, pass);

    let secret_val = "sk-exec-DirectUnredactedSecret_2026";
    let mut set_child = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["set", "EXEC_DEMO_KEY", "--preset", "ai", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    set_child
        .stdin
        .take()
        .unwrap()
        .write_all(secret_val.as_bytes())
        .unwrap();
    assert!(set_child.wait_with_output().unwrap().status.success());

    // 1. Direct unredacted output, env injection, ALLKEY_PASSPHRASE stripped, Unix PID replaced, exit code 42
    #[cfg(unix)]
    let child = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args([
            "exec",
            "-k",
            "EXEC_DEMO_KEY",
            "--",
            "/bin/sh",
            "-c",
            "test -z \"${ALLKEY_PASSPHRASE+x}\" || exit 91; printf 'PID=%s VAL=%s' \"$$\" \"$EXEC_DEMO_KEY\"; exit 42",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    #[cfg(windows)]
    let child = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args([
            "exec",
            "-k",
            "EXEC_DEMO_KEY",
            "--",
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "if (Test-Path Env:ALLKEY_PASSPHRASE) { exit 91 }; [Console]::Out.Write(\"VAL=$($env:EXEC_DEMO_KEY)\"); exit 42",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    #[cfg(unix)]
    let spawned_pid = child.id();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(42), "exec must forward exit code 42");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("VAL={secret_val}")),
        "exec must pass stdout unredacted, got: {stdout}"
    );
    #[cfg(unix)]
    assert!(
        stdout.contains(&format!("PID={spawned_pid} ")),
        "on Unix, `allkey exec` must replace the process in-place keeping PID {spawned_pid}, got: {stdout}"
    );

    // 2. Non-TTY `allkey exec` MUST NOT reuse an unlocked session cache (blocks H-1 AI privilege escalation)
    let unlock = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["unlock", "--allow-file-cache", "--json"])
        .output()
        .unwrap();
    assert!(unlock.status.success());

    // Sanity check: `allkey run` CAN still use the unlocked session in non-TTY mode (with redaction)
    #[cfg(unix)]
    let run_probe = allkey_cmd(&home)
        .args(["run", "-k", "EXEC_DEMO_KEY", "--", "/bin/sh", "-c", "printf '%s' \"$EXEC_DEMO_KEY\""])
        .output()
        .unwrap();
    #[cfg(windows)]
    let run_probe = allkey_cmd(&home)
        .args([
            "run",
            "-k",
            "EXEC_DEMO_KEY",
            "--",
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::Out.Write($env:EXEC_DEMO_KEY)",
        ])
        .output()
        .unwrap();
    assert!(run_probe.status.success());
    assert_eq!(String::from_utf8_lossy(&run_probe.stdout), "[REDACTED:EXEC_DEMO_KEY]");

    // Now prove `allkey exec` under the SAME unlocked session is strictly refused in non-TTY pipes
    let marker = tmp.path().join("must-not-run.flag");
    #[cfg(unix)]
    let probe_cmd = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        format!("touch '{}' && env", marker.display()),
    ];
    #[cfg(windows)]
    let probe_cmd = vec![
        "powershell.exe".to_string(),
        "-NoProfile".to_string(),
        "-NonInteractive".to_string(),
        "-Command".to_string(),
        format!("Set-Content '{}' 'ran'; Get-ChildItem Env:", marker.display()),
    ];

    for extra_flags in [
        vec!["--all"],
        vec!["--non-interactive", "-k", "EXEC_DEMO_KEY"],
        vec!["--prompt", "auto", "-k", "EXEC_DEMO_KEY"],
        vec!["--prompt", "tty", "-k", "EXEC_DEMO_KEY"],
    ] {
        let out = allkey_cmd(&home)
            .arg("exec")
            .args(&extra_flags)
            .arg("--")
            .args(&probe_cmd)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "non-TTY exec with {extra_flags:?} must fail even when vault is unlocked"
        );
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("tty_required"),
            "expected tty_required for {extra_flags:?}, got: {stderr}"
        );
        assert!(!stderr.contains(secret_val));
        assert!(!marker.exists(), "child command must NEVER have started");
    }

    // A GUI default is not an explicit request to approve piped, unredacted execution.
    fs::write(home.join(".allkey/config.json"), r#"{"prompt":"gui"}"#).unwrap();
    for flags in [&[][..], &["--non-interactive", "--prompt", "gui"]] {
        let out = allkey_cmd(&home)
            .env("CI", "1")
            .arg("exec")
            .args(flags)
            .args(["--all", "--"])
            .args(&probe_cmd)
            .output()
            .unwrap();
        assert!(!out.status.success() && out.stdout.is_empty() && !marker.exists());
        assert!(String::from_utf8_lossy(&out.stderr).contains("tty_required"));
    }

    // Even `--prompt gui` in non-TTY over SSH/CI cannot reuse the unlocked session cache
    let gui_ssh = allkey_cmd(&home)
        .env("SSH_CONNECTION", "10.0.0.1 55555 10.0.0.2 22")
        .args(["exec", "--prompt", "gui", "-k", "EXEC_DEMO_KEY", "--"])
        .args(&probe_cmd)
        .output()
        .unwrap();
    assert!(!gui_ssh.status.success());
    assert!(String::from_utf8_lossy(&gui_ssh.stderr).contains("vault_locked"));
    assert!(!marker.exists());
    assert!(allkey_cmd(&home).arg("lock").output().unwrap().status.success());
}

// =========================================================================
// Slice 3: Issue #6 `allkey copy`, `allkey reveal`, `__clipboard-clear`
// =========================================================================

#[test]
fn test_copy_and_reveal_production_binary_strict_tty_and_no_env_backdoor() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home-copy-reveal");
    let pass = "copy-reveal-pass-2026";
    init_isolated_vault(&home, pass);

    let secret_val = "sk-SensitiveSecretForCopyReveal_999";
    let mut set_child = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["set", "SENSITIVE_KEY", "--preset", "ai", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    set_child
        .stdin
        .take()
        .unwrap()
        .write_all(secret_val.as_bytes())
        .unwrap();
    assert!(set_child.wait_with_output().unwrap().status.success());

    // Even unlock into disk cache so we prove `copy` / `reveal` cannot be bypassed by unlocked session OR ALLKEY_PASSPHRASE
    let unlock = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["unlock", "--allow-file-cache", "--json"])
        .output()
        .unwrap();
    assert!(unlock.status.success());

    // Poison file simulating an attacker setting ALLKEY_TEST_CLIPBOARD_FILE in production
    let poison_file = tmp.path().join("poison-clipboard.txt");
    fs::write(&poison_file, "ORIGINAL-SENTINEL").unwrap();

    // 1. `allkey copy` under piped stdio is rejected with `tty_required` even with ALLKEY_PASSPHRASE + unlocked session
    let copy_out = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .env("ALLKEY_TEST_CLIPBOARD_FILE", &poison_file)
        .args(["copy", "SENSITIVE_KEY"])
        .output()
        .unwrap();
    assert!(!copy_out.status.success());
    assert!(copy_out.stdout.is_empty());
    let copy_err = String::from_utf8_lossy(&copy_out.stderr);
    assert!(copy_err.contains("tty_required"), "stderr was: {copy_err}");
    assert!(!copy_err.contains(secret_val));
    assert_eq!(
        fs::read_to_string(&poison_file).unwrap(),
        "ORIGINAL-SENTINEL",
        "production binary MUST ignore ALLKEY_TEST_CLIPBOARD_FILE"
    );

    // 2. `allkey reveal` under piped stdio is rejected with `tty_required` even with ALLKEY_PASSPHRASE + unlocked session
    let rev_out = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["reveal", "SENSITIVE_KEY"])
        .output()
        .unwrap();
    assert!(!rev_out.status.success());
    assert!(rev_out.stdout.is_empty());
    let rev_err = String::from_utf8_lossy(&rev_out.stderr);
    assert!(rev_err.contains("tty_required"), "stderr was: {rev_err}");
    assert!(!rev_err.contains(secret_val));

    // 3. TTL boundary checks on production binary (`0` and `301` rejected with `invalid_input`)
    for bad_ttl in ["0", "301"] {
        let out = allkey_cmd(&home)
            .env("ALLKEY_PASSPHRASE", pass)
            .args(["copy", "SENSITIVE_KEY", "--ttl", bad_ttl])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("invalid_input"));

        let w_out = allkey_cmd(&home)
            .args(["__clipboard-clear", "--ttl", bad_ttl])
            .output()
            .unwrap();
        assert!(!w_out.status.success());
        assert!(String::from_utf8_lossy(&w_out.stderr).contains("invalid_input"));
    }

    // 4. Hidden `__clipboard-clear` ignores `ALLKEY_TEST_CLIPBOARD_FILE` and exits 0 cleanly on malformed stdin
    let mut worker = allkey_cmd(&home)
        .env("ALLKEY_TEST_CLIPBOARD_FILE", &poison_file)
        .args(["__clipboard-clear", "--ttl", "1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    worker
        .stdin
        .take()
        .unwrap()
        .write_all(b"invalid-token\n")
        .unwrap();
    let w_res = worker.wait_with_output().unwrap();
    assert!(w_res.status.success());
    assert_eq!(fs::read_to_string(&poison_file).unwrap(), "ORIGINAL-SENTINEL");

    // 5. Verify `allkey --help` does NOT display hidden `__clipboard-clear`
    let help = allkey_cmd(&home).arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(!String::from_utf8_lossy(&help.stdout).contains("__clipboard-clear"));
    assert!(allkey_cmd(&home).arg("lock").output().unwrap().status.success());
}

#[test]
fn test_copy_reveal_and_worker_dependency_injected_e2e() {
    let tmp = TempDir::new().unwrap();
    let vault_path = tmp.path().join("vault.age");
    let clip_path = tmp.path().join("mock-clipboard.txt");
    let pass = "di-copy-reveal-pass";
    let secret = "sk-InjectedClipboardTestSecret_2026";

    let mut vault = VaultData::new();
    vault.entries.insert(
        "MY_TOKEN".to_string(),
        VaultEntry::new_kv(secret.to_string(), Some("ai".into()), None),
    );
    save_vault(&vault_path, &mut vault, pass).unwrap();

    let clip = TempFileClipboard::new(clip_path.clone());
    let reauth = StubReauth(pass.to_string());

    // 1. Copy flow writes secret to mock clipboard and yields salted clear token
    let mut copy_stderr = Vec::new();
    let mut token_capture: Option<(u64, String, String)> = None;
    execute_copy_with(
        &vault_path,
        "MY_TOKEN",
        25,
        true,
        false,
        &reauth,
        &clip,
        &mut copy_stderr,
        |ttl, nonce, digest| {
            token_capture = Some((ttl, nonce.to_string(), digest.to_string()));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&clip_path).unwrap(), secret);
    assert!(!String::from_utf8(copy_stderr).unwrap().contains(secret));

    // 2. If user copies something else before TTL fires, worker MUST NOT overwrite it
    let (ttl, nonce, digest) = token_capture.unwrap();
    assert_eq!(ttl, 25);
    clip.write_text("user-replaced-clipboard").unwrap();
    let token_payload = format!("{nonce}:{digest}\n");
    run_clipboard_clear_worker_with(
        ttl,
        &mut std::io::Cursor::new(token_payload.as_bytes()),
        &clip,
        |_| {},
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(&clip_path).unwrap(),
        "user-replaced-clipboard"
    );

    // 3. When clipboard still matches secret, worker clears it
    clip.write_text(secret).unwrap();
    assert!(clear_if_matches_with(&clip, &nonce, &digest).unwrap());
    assert_eq!(fs::read_to_string(&clip_path).unwrap(), "");

    // 4. Notes clipboard adapter helpers work cleanly through explicit ClipboardBackend DI
    clip.write_text("notes-clipboard-payload").unwrap();
    assert_eq!(&*read_clipboard_text_with(&clip).unwrap(), "notes-clipboard-payload");
    clear_clipboard_with(&clip).unwrap();
    assert_eq!(&*read_clipboard_text_with(&clip).unwrap(), "");

    // 5. Reveal flow emits warning on stderr and exact single-line plaintext on stdout
    let mut rev_stdout = Vec::new();
    let mut rev_stderr = Vec::new();
    execute_reveal_with(
        &vault_path,
        "MY_TOKEN",
        true,
        &reauth,
        &mut rev_stdout,
        &mut rev_stderr,
    )
    .unwrap();
    assert_eq!(String::from_utf8(rev_stdout).unwrap(), format!("{secret}\n"));
    let rev_err_str = String::from_utf8(rev_stderr).unwrap();
    assert!(rev_err_str.contains("WARNING"));
    assert!(!rev_err_str.contains(secret));
}

#[test]
fn test_forward_compat_unknown_fields_roundtrip_and_locked_list_show_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home-forward-compat");
    let vault_dir = home.join(".allkey");
    fs::create_dir_all(&vault_dir).unwrap();
    let vault_path = vault_dir.join("vault.age");
    let pass = "forward-compat-pass-2026";

    // Seed an encrypted vault containing unknown future top-level and per-entry fields
    let future_vault_json = r#"{
        "version": 1,
        "updated_at": "2026-07-01T00:00:00Z",
        "future_vault_meta": {"v": 2, "owner": "future-client"},
        "entries": {
            "FUTURE_ENTRY": {
                "kind": "kv",
                "preset": "ai",
                "note": "known note",
                "value": "sk-future-secret-000111",
                "future_entry_field": "keep-me-future-opaque",
                "created_at": "2026-07-01T00:00:00Z",
                "updated_at": "2026-07-01T00:00:00Z"
            }
        }
    }"#;
    let future_vault: VaultData = serde_json::from_str(future_vault_json).unwrap();
    let ciphertext = encrypt_vault(&future_vault, pass).unwrap();
    fs::write(&vault_path, ciphertext).unwrap();

    // 1. Locked vault + non-TTY `list --json` and `show --json` fail closed immediately with `vault_locked`
    for args in [
        vec!["list", "--json"],
        vec!["list"],
        vec!["show", "FUTURE_ENTRY", "--json"],
        vec!["show", "FUTURE_ENTRY"],
    ] {
        let out = allkey_cmd(&home)
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!out.status.success(), "{args:?} must fail when vault is locked");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("vault_locked"),
            "expected vault_locked for {args:?}, got: {stderr}"
        );
    }

    // 2. Write a new entry via CLI (`allkey set OTHER_KEY`) and confirm unknown fields survive 100% intact
    let set_out = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args([
            "set",
            "OTHER_KEY",
            "--no-secret",
            "--note",
            "added by current version",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        set_out.status.success(),
        "set OTHER_KEY failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );

    let reloaded = decrypt_vault(&fs::read(&vault_path).unwrap(), pass).unwrap();
    assert_eq!(reloaded.extra["future_vault_meta"]["v"], 2);
    assert_eq!(reloaded.extra["future_vault_meta"]["owner"], "future-client");
    assert_eq!(
        reloaded.entries["FUTURE_ENTRY"].extra["future_entry_field"],
        "keep-me-future-opaque"
    );
    assert!(reloaded.entries.contains_key("OTHER_KEY"));

    // 3. `list --json`, `list -q`, `show --json`, and MCP `allkey_list` NEVER leak or search `extra`
    let list_out = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_str = String::from_utf8_lossy(&list_out.stdout);
    assert!(!list_str.contains("future_entry_field"));
    assert!(!list_str.contains("keep-me-future-opaque"));
    assert!(!list_str.contains("future_vault_meta"));

    let query_out = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["list", "-q", "keep-me-future", "--json"])
        .output()
        .unwrap();
    assert!(query_out.status.success());
    let query_json: Value = serde_json::from_slice(&query_out.stdout).unwrap();
    assert_eq!(query_json["count"], 0, "query must not match unknown `extra` fields");

    let show_out = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["show", "FUTURE_ENTRY", "--json"])
        .output()
        .unwrap();
    assert!(show_out.status.success());
    let show_str = String::from_utf8_lossy(&show_out.stdout);
    assert!(!show_str.contains("future_entry_field"));
    assert!(!show_str.contains("keep-me-future-opaque"));
    assert!(!show_str.contains("sk-future-secret-000111"));

    let mut mcp_child = allkey_cmd(&home)
        .env("ALLKEY_PASSPHRASE", pass)
        .args(["mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = mcp_child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"allkey_list","arguments":{{}}}}}}"#
        )
        .unwrap();
    }
    let mcp_out = mcp_child.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let mcp_str = String::from_utf8_lossy(&mcp_out.stdout);
    assert!(!mcp_str.contains("future_entry_field"));
    assert!(!mcp_str.contains("keep-me-future-opaque"));
    assert!(!mcp_str.contains("future_vault_meta"));
    assert!(!mcp_str.contains("sk-future-secret-000111"));
}

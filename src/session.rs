use crate::error::{AppError, Result};
use crate::paths::{atomic_write_secure, cache_dir, ensure_dir_secure};
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
#[cfg(unix)]
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Command, Stdio};
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_TTL_SECS: u64 = 8 * 3600; // 8 hours

#[derive(Debug, Clone, Serialize)]
pub struct SessionStatus {
    pub backend: String,
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SessionEnvelope {
    payload: String,
    expires_at: String,
    #[serde(default)]
    opt_in: bool,
}

pub(crate) fn vault_account_id(vault_path: &Path) -> String {
    let normalized = fs::canonicalize(vault_path).unwrap_or_else(|_| vault_path.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(normalized.to_string_lossy().as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("vault-{}", &digest[..16])
}

fn session_file_path(vault_path: &Path) -> Result<PathBuf> {
    let dir = cache_dir()?;
    Ok(dir.join(format!("session-{}.json", vault_account_id(vault_path))))
}

pub fn prompt_passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    if !crate::apply::is_interactive_tty() {
        return Err(vault_locked());
    }
    read_hidden(prompt)
}

pub(crate) fn read_hidden(prompt: &str) -> Result<Zeroizing<String>> {
    let pw = rpassword::prompt_password(prompt)
        .map_err(|e| AppError::io("Failed reading passphrase from terminal", e))?;
    if pw.is_empty() {
        return Err(AppError::invalid_input("Passphrase cannot be empty"));
    }
    Ok(Zeroizing::new(pw))
}

pub fn prompt_new_passphrase() -> Result<Zeroizing<String>> {
    if let Ok(env_pw) = std::env::var("ALLKEY_PASSPHRASE") {
        if !env_pw.is_empty() {
            return Ok(Zeroizing::new(env_pw));
        }
    }
    let first = prompt_passphrase("Set master passphrase: ")?;
    let second = prompt_passphrase("Confirm master passphrase: ")?;
    if *first != *second {
        return Err(AppError::invalid_input("Passphrases do not match"));
    }
    Ok(first)
}

/// Resolve passphrase using precedence:
/// 1. `ALLKEY_PASSPHRASE` environment variable
/// 2. OS-native / kernel-memory unlocked session cache
/// 3. Hidden terminal input. Device prompts require a named CLI operation.
pub fn resolve_passphrase(vault_path: &Path, allow_prompt: bool) -> Result<Zeroizing<String>> {
    if let Some(cached) = available_passphrase(vault_path)? {
        return Ok(cached);
    }

    if allow_prompt {
        return prompt_passphrase("Master passphrase: ");
    }

    Err(vault_locked())
}

pub(crate) fn available_passphrase(vault_path: &Path) -> Result<Option<Zeroizing<String>>> {
    if let Ok(env_pw) = std::env::var("ALLKEY_PASSPHRASE") {
        if !env_pw.is_empty() {
            return Ok(Some(Zeroizing::new(env_pw)));
        }
    }
    load_cached_passphrase(vault_path)
}

pub(crate) fn vault_locked() -> AppError {
    AppError::new(
        "vault_locked",
        "Vault is locked. Run `allkey unlock` in your terminal or set ALLKEY_PASSPHRASE.",
    )
}

// Use the same seconds range as keyctl on every platform.
pub(crate) fn session_ttl(seconds: u64) -> Result<u32> {
    u32::try_from(seconds.max(1))
        .map_err(|_| AppError::invalid_input("Session TTL cannot exceed 4294967295 seconds."))
}

pub fn store_passphrase(
    vault_path: &Path,
    passphrase: &str,
    ttl_secs: u64,
    allow_file_cache: bool,
) -> Result<SessionStatus> {
    let effective_ttl = session_ttl(ttl_secs)?;
    let expires = Utc::now()
        .checked_add_signed(Duration::seconds(i64::from(effective_ttl)))
        .ok_or_else(|| AppError::invalid_input("Session expiry is out of range."))?;
    let expires_str = expires.to_rfc3339();
    let account = vault_account_id(vault_path);

    // Always scrub any legacy v0.1.0 plaintext/Base64 ~/.cache/allkey/session-*.json files on unlock.
    let _ = purge_legacy_session_files();

    #[cfg(target_os = "macos")]
    {
        if store_macos_keychain(&account, passphrase).is_ok() {
            // Also record expiry metadata (without secret) in cache
            if let Err(err) = write_expiry_meta(vault_path, &expires_str) {
                let _ = clear_macos_keychain(&account);
                return Err(err);
            }
            return Ok(SessionStatus {
                backend: "macos-keychain".to_string(),
                expires_at: Some(expires_str),
                warning: None,
            });
        }
    }

    #[cfg(target_os = "windows")]
    {
        if store_windows_dpapi(vault_path, passphrase, &expires_str).is_ok() {
            return Ok(SessionStatus {
                backend: "windows-dpapi".to_string(),
                expires_at: Some(expires_str),
                warning: None,
            });
        }
    }

    #[cfg(target_os = "linux")]
    {
        let disable_keyring = std::env::var("ALLKEY_DISABLE_KEYRING").ok().as_deref() == Some("1");
        if !disable_keyring {
            if store_linux_secret_tool(&account, passphrase).is_ok() {
                if let Err(err) = write_expiry_meta(vault_path, &expires_str) {
                    let _ = clear_linux_secret_tool(&account);
                    return Err(err);
                }
                return Ok(SessionStatus {
                    backend: "linux-secret-tool".to_string(),
                    expires_at: Some(expires_str),
                    warning: None,
                });
            }
            if store_linux_keyctl(&account, passphrase, effective_ttl).is_ok() {
                // Kernel keyring owns automatic expiration; zero disk writes needed.
                let _ = remove_expiry_meta(vault_path);
                return Ok(SessionStatus {
                    backend: "linux-keyctl".to_string(),
                    expires_at: Some(expires_str),
                    warning: None,
                });
            }
        }
    }

    let _ = account;
    if !allow_file_cache {
        return Err(AppError::new(
            "keyring_unavailable",
            "No OS-native or kernel-memory keyring available (tried secret-tool and Linux keyctl). \
             Disk-based Base64 session caching is disabled by default for security. \
             Install `keyutils` (recommended, zero-disk kernel keyring) or `libsecret-tools`, \
             set `ALLKEY_PASSPHRASE` in controlled CI, or explicitly opt in with `allkey unlock --allow-file-cache`.",
        ));
    }

    store_session_file(vault_path, passphrase, &expires_str)?;
    let warning = "WARNING: Disk session cache enabled via --allow-file-cache (0600 Base64 file). \
                   Prefer macOS Keychain, Windows DPAPI, or Linux `keyctl` (`keyutils`) for zero-disk caching.";
    eprintln!("{warning}");
    Ok(SessionStatus {
        backend: "session-file-0600".to_string(),
        expires_at: Some(expires_str),
        warning: Some(warning.to_string()),
    })
}

pub fn clear_passphrase(vault_path: &Path) -> Result<SessionStatus> {
    let account = vault_account_id(vault_path);
    let mut cleared: Vec<&'static str> = Vec::new();

    #[cfg(target_os = "macos")]
    {
        if clear_macos_keychain(&account).is_ok() {
            cleared.push("macos-keychain");
        }
    }

    #[cfg(target_os = "linux")]
    {
        if clear_linux_secret_tool(&account).is_ok() {
            cleared.push("linux-secret-tool");
        }
        if matches!(clear_linux_keyctl(&account), Ok(true)) {
            cleared.push("linux-keyctl");
        }
    }

    let _ = account;
    let removed_current = remove_session_file(vault_path)?;
    let purged_legacy = purge_legacy_session_files().unwrap_or(0);
    if removed_current || purged_legacy > 0 {
        cleared.push("session-file-0600");
    }
    let _ = remove_expiry_meta(vault_path);

    let backend = if cleared.is_empty() {
        "none".to_string()
    } else {
        cleared.join("+")
    };

    Ok(SessionStatus {
        backend,
        expires_at: None,
        warning: None,
    })
}

pub fn load_cached_passphrase(vault_path: &Path) -> Result<Option<Zeroizing<String>>> {
    let account = vault_account_id(vault_path);

    #[cfg(target_os = "macos")]
    if let Some(expired) = expiry_meta_expired(vault_path) {
        if !expired {
            if let Ok(Some(pw)) = load_macos_keychain(&account) {
                return Ok(Some(pw));
            }
        } else {
            let _ = clear_macos_keychain(&account);
            let _ = remove_expiry_meta(vault_path);
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(Some(pw)) = load_windows_dpapi(vault_path) {
            return Ok(Some(pw));
        }
    }

    #[cfg(target_os = "linux")]
    {
        let disable_keyring = std::env::var("ALLKEY_DISABLE_KEYRING").ok().as_deref() == Some("1");
        if !disable_keyring {
            if let Some(expired) = expiry_meta_expired(vault_path) {
                if !expired {
                    if let Ok(Some(pw)) = load_linux_secret_tool(&account) {
                        return Ok(Some(pw));
                    }
                } else {
                    let _ = clear_linux_secret_tool(&account);
                    let _ = remove_expiry_meta(vault_path);
                }
            }

            if let Ok(Some(pw)) = load_linux_keyctl(&account) {
                return Ok(Some(pw));
            }
        }
    }

    let _ = account;
    load_session_file(vault_path)
}

fn store_session_file(vault_path: &Path, passphrase: &str, expires_str: &str) -> Result<()> {
    let dir = cache_dir()?;
    ensure_dir_secure(&dir)?;
    let path = session_file_path(vault_path)?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(passphrase.as_bytes());
    let env = SessionEnvelope {
        payload: encoded,
        expires_at: expires_str.to_string(),
        opt_in: true,
    };
    let bytes = Zeroizing::new(
        serde_json::to_vec(&env)
            .map_err(|e| AppError::new("serialize_error", format!("Failed serializing session: {e}")))?,
    );
    atomic_write_secure(&path, &bytes, 0o600)
}

fn load_session_file(vault_path: &Path) -> Result<Option<Zeroizing<String>>> {
    let path = session_file_path(vault_path)?;
    if !path.exists() {
        return Ok(None);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(&path)
            .map_err(|e| AppError::io("Failed reading session file metadata", e))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(AppError::auth(format!(
                "Refusing to read session file {} with insecure permissions {:o} (expected 0600)",
                path.display(),
                mode
            )));
        }
    }

    let raw = Zeroizing::new(
        fs::read_to_string(&path)
            .map_err(|e| AppError::io("Failed reading session file", e))?,
    );
    let env: SessionEnvelope = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => {
            let _ = remove_session_file(vault_path);
            return Ok(None);
        }
    };

    if env.payload.starts_with("dpapi:") {
        return Ok(None);
    }

    // Reject and scrub any legacy v0.1.0 Base64 cache that wasn't explicitly opted in via --allow-file-cache.
    if !env.opt_in {
        let _ = remove_session_file(vault_path);
        return Ok(None);
    }

    if is_expired(&env.expires_at) {
        let _ = remove_session_file(vault_path);
        return Ok(None);
    }

    let decoded = base64::engine::general_purpose::STANDARD
        .decode(env.payload.as_bytes())
        .map_err(|_| AppError::auth("Corrupted session cache"))?;
    let mut pw = String::from_utf8(decoded).map_err(|_| AppError::auth("Corrupted session cache"))?;
    let res = Zeroizing::new(pw.clone());
    pw.zeroize();
    Ok(Some(res))
}

fn secure_wipe_file(path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    if let Ok(meta) = fs::metadata(path) {
        let zeros = vec![0u8; meta.len().min(65536) as usize];
        let _ = fs::write(path, zeros);
    }
    fs::remove_file(path)
        .map_err(|e| AppError::io("Failed removing session file", e))?;
    Ok(true)
}

fn remove_session_file(vault_path: &Path) -> Result<bool> {
    let path = session_file_path(vault_path)?;
    secure_wipe_file(&path)
}

/// Securely overwrite and delete legacy `~/.cache/allkey/session-*.json` files.
/// On Windows, preserves DPAPI-encrypted session files (`payload: "dpapi:..."`).
pub fn purge_legacy_session_files() -> Result<usize> {
    let dir = cache_dir()?;
    if !dir.is_dir() {
        return Ok(0);
    }
    let mut removed = 0usize;
    let Ok(entries) = fs::read_dir(&dir) else {
        return Ok(0);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !(fname.starts_with("session-") && fname.ends_with(".json")) {
            continue;
        }

        #[cfg(target_os = "windows")]
        {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(env) = serde_json::from_str::<SessionEnvelope>(&raw) {
                    if env.payload.starts_with("dpapi:") {
                        continue;
                    }
                }
            }
        }

        if matches!(secure_wipe_file(&path), Ok(true)) {
            removed += 1;
        }
    }
    Ok(removed)
}

fn expiry_meta_path(vault_path: &Path) -> Result<PathBuf> {
    let dir = cache_dir()?;
    Ok(dir.join(format!("expiry-{}.txt", vault_account_id(vault_path))))
}

#[allow(dead_code)]
fn write_expiry_meta(vault_path: &Path, expires_str: &str) -> Result<()> {
    let dir = cache_dir()?;
    ensure_dir_secure(&dir)?;
    let path = expiry_meta_path(vault_path)?;
    atomic_write_secure(&path, expires_str.as_bytes(), 0o600)
}

fn remove_expiry_meta(vault_path: &Path) -> Result<()> {
    let path = expiry_meta_path(vault_path)?;
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    Ok(())
}

#[allow(dead_code)]
fn expiry_meta_expired(vault_path: &Path) -> Option<bool> {
    // Missing/unreadable metadata never authorizes a persistent keyring read.
    let text = fs::read_to_string(expiry_meta_path(vault_path).ok()?).ok()?;
    Some(is_expired(text.trim()))
}

fn is_expired(rfc3339: &str) -> bool {
    match DateTime::parse_from_rfc3339(rfc3339) {
        Ok(dt) => Utc::now() >= dt.with_timezone(&Utc),
        Err(_) => true,
    }
}

/// Format `/usr/bin/security -i` stdin command using hex-encoded `-X` parameter
/// so passphrases containing quotes, backslashes, newlines, or arbitrary UTF-8 never truncate or inject commands.
pub fn format_macos_keychain_store_cmd(account: &str, passphrase: &str) -> Zeroizing<String> {
    let hex_pw = Zeroizing::new(hex::encode(passphrase.as_bytes()));
    Zeroizing::new(format!(
        "add-generic-password -U -s allkey-vault -a \"{account}\" -X {}\n",
        &*hex_pw
    ))
}

/// Decode `/usr/bin/security find-generic-password -w` stdout.
/// macOS `security -w` emits raw UTF-8 + `\n` for printable ASCII secrets,
/// and lowercase hex + `\n` when the secret contains non-printable bytes (e.g. `\n`) or non-ASCII UTF-8.
pub fn decode_macos_keychain_output(raw: &[u8]) -> Result<Option<Zeroizing<String>>> {
    let mut s = String::from_utf8(raw.to_vec())
        .map_err(|_| AppError::auth("Invalid UTF-8 returned from Keychain"))?;
    let trimmed = s.trim_end_matches(&['\r', '\n'][..]).to_string();
    s.zeroize();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let trimmed = Zeroizing::new(trimmed);

    if trimmed.len() % 2 == 0
        && trimmed
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        if let Ok(decoded_bytes) = hex::decode(trimmed.as_bytes()) {
            let decoded_bytes = Zeroizing::new(decoded_bytes);
            if let Ok(decoded_str) = String::from_utf8(decoded_bytes.to_vec()) {
                if decoded_str
                    .bytes()
                    .any(|b| !(0x20..=0x7e).contains(&b))
                {
                    return Ok(Some(Zeroizing::new(decoded_str)));
                }
            }
        }
    }

    Ok(Some(trimmed))
}

#[cfg(target_os = "macos")]
fn store_macos_keychain(account: &str, passphrase: &str) -> Result<()> {
    // Use `security -i` over stdin with `-X <hex>` so passphrase never appears in argv/ps
    // and arbitrary special chars/newlines/quotes are handled losslessly.
    let mut child = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::io("Failed invoking /usr/bin/security", e))?;

    let cmd = format_macos_keychain_store_cmd(account, passphrase);
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(cmd.as_bytes())
            .map_err(|e| AppError::io("Failed writing to security stdin", e))?;
    }
    let status = child
        .wait()
        .map_err(|e| AppError::io("Failed waiting on security", e))?;
    if status.success() {
        Ok(())
    } else {
        Err(AppError::command("macOS Keychain store failed"))
    }
}

#[cfg(target_os = "macos")]
fn load_macos_keychain(account: &str) -> Result<Option<Zeroizing<String>>> {
    let out = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", "allkey-vault", "-a", account, "-w"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| AppError::io("Failed invoking /usr/bin/security", e))?;
    if !out.status.success() {
        return Ok(None);
    }
    decode_macos_keychain_output(&out.stdout)
}

#[cfg(target_os = "macos")]
fn clear_macos_keychain(account: &str) -> Result<()> {
    let status = Command::new("/usr/bin/security")
        .args(["delete-generic-password", "-s", "allkey-vault", "-a", account])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| AppError::io("Failed invoking /usr/bin/security", e))?;
    if status.success() {
        Ok(())
    } else {
        Err(AppError::command("No macOS Keychain entry deleted"))
    }
}

#[cfg(target_os = "linux")]
pub(crate) const SECRET_TOOL: &str = "/usr/bin/secret-tool";
#[cfg(target_os = "linux")]
const KEYCTL: &str = "/usr/bin/keyctl";

#[cfg(target_os = "linux")]
fn keyring_tool(path: &str) -> Command {
    #[cfg(test)]
    if let Some(dir) = std::env::var_os("ALLKEY_TEST_HELPERS") {
        return Command::new(Path::new(&dir).join(Path::new(path).file_name().unwrap()));
    }
    Command::new(path)
}

#[cfg(target_os = "linux")]
fn store_linux_secret_tool(account: &str, passphrase: &str) -> Result<()> {
    let mut child = keyring_tool(SECRET_TOOL)
        .args([
            "store",
            "--label=allkey vault session",
            "service",
            "allkey-vault",
            "account",
            account,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::io("secret-tool not available", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(passphrase.as_bytes())
            .map_err(|e| AppError::io("Failed piping passphrase to secret-tool", e))?;
    }
    let status = child
        .wait()
        .map_err(|e| AppError::io("Failed waiting on secret-tool", e))?;
    if status.success() {
        Ok(())
    } else {
        Err(AppError::command("secret-tool store failed"))
    }
}

#[cfg(target_os = "linux")]
fn load_linux_secret_tool(account: &str) -> Result<Option<Zeroizing<String>>> {
    // Unlike lookup, search without --unlock never requests a collection unlock.
    let output = crate::prompt::linux::exchange(
        keyring_tool(SECRET_TOOL)
            .env("LC_ALL", "C")
            .args(["search", "service", "allkey-vault", "account", account]),
        "",
        std::time::Instant::now() + std::time::Duration::from_secs(3),
    )?;
    Ok(secret_tool_password(&output).map(|p| Zeroizing::new(p.to_owned())))
}

#[cfg(any(target_os = "linux", test))]
fn secret_tool_password(output: &[u8]) -> Option<&str> {
    let (_, record) = std::str::from_utf8(output).ok()?.split_once('\n')?;
    let value = record.strip_prefix("label = allkey vault session\nsecret = ")?;
    // The secret is verbatim and can itself contain line breaks and field names.
    let (password, _) = value.rsplit_once("\ncreated = ")?;
    (!password.is_empty()).then_some(password)
}

#[cfg(target_os = "linux")]
fn clear_linux_secret_tool(account: &str) -> Result<()> {
    let status = keyring_tool(SECRET_TOOL)
        .args(["clear", "service", "allkey-vault", "account", account])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| AppError::io("secret-tool not available", e))?;
    if status.success() {
        Ok(())
    } else {
        Err(AppError::command("secret-tool clear failed"))
    }
}

#[cfg(target_os = "linux")]
fn keyctl_key_desc(account: &str) -> String {
    format!("allkey:{account}")
}

#[cfg(target_os = "linux")]
fn store_linux_keyctl(account: &str, passphrase: &str, ttl_secs: u32) -> Result<()> {
    let desc = keyctl_key_desc(account);
    let mut child = keyring_tool(KEYCTL)
        .args(["padd", "user", &desc, "@u"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::io("keyctl not available", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(passphrase.as_bytes())
            .map_err(|e| AppError::io("Failed piping passphrase to keyctl", e))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| AppError::io("Failed waiting on keyctl", e))?;
    if !out.status.success() {
        return Err(AppError::command("keyctl padd failed"));
    }

    let key_id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if key_id.is_empty() || !key_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(AppError::command("keyctl padd returned invalid key id"));
    }

    let timeout_str = ttl_secs.to_string();
    let timeout_set = keyring_tool(KEYCTL)
        .args(["timeout", &key_id, &timeout_str])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());

    if !timeout_set {
        // Avoid leaving an un-expiring key in kernel memory.
        let _ = keyring_tool(KEYCTL)
            .args(["revoke", &key_id])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = keyring_tool(KEYCTL)
            .args(["unlink", &key_id, "@u"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        return Err(AppError::command("keyctl timeout failed"));
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn search_linux_keyctl_id(account: &str) -> Result<Option<String>> {
    let desc = keyctl_key_desc(account);
    let out = keyring_tool(KEYCTL)
        .args(["search", "@u", "user", &desc])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| AppError::io("keyctl not available", e))?;
    if !out.status.success() {
        return Ok(None);
    }
    let key_id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if key_id.is_empty() {
        return Ok(None);
    }
    Ok(Some(key_id))
}

#[cfg(target_os = "linux")]
fn load_linux_keyctl(account: &str) -> Result<Option<Zeroizing<String>>> {
    let Some(key_id) = search_linux_keyctl_id(account)? else {
        return Ok(None);
    };
    let out = keyring_tool(KEYCTL)
        .args(["pipe", &key_id])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| AppError::io("keyctl pipe failed", e))?;
    if !out.status.success() {
        return Ok(None);
    }
    let raw = Zeroizing::new(out.stdout);
    let s = String::from_utf8(raw.to_vec())
        .map_err(|_| AppError::auth("Invalid UTF-8 returned from keyctl"))?;
    if s.is_empty() {
        return Ok(None);
    }
    Ok(Some(Zeroizing::new(s)))
}

#[cfg(target_os = "linux")]
fn clear_linux_keyctl(account: &str) -> Result<bool> {
    let Some(key_id) = search_linux_keyctl_id(account)? else {
        return Ok(false);
    };
    let revoked = keyring_tool(KEYCTL)
        .args(["revoke", &key_id])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let unlinked = keyring_tool(KEYCTL)
        .args(["unlink", &key_id, "@u"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    Ok(revoked || unlinked)
}

#[cfg(target_os = "windows")]
fn store_windows_dpapi(vault_path: &Path, passphrase: &str, expires_str: &str) -> Result<()> {
    let dir = cache_dir()?;
    ensure_dir_secure(&dir)?;
    let path = session_file_path(vault_path)?;

    // Preserve the Windows PowerShell SecureString format: DPAPI over UTF-16LE.
    let mut plain = Zeroizing::new(Vec::with_capacity(passphrase.len() * 2));
    plain.extend(passphrase.encode_utf16().flat_map(u16::to_le_bytes));
    let blob = hex::encode(dpapi(&mut plain, true)?.as_slice());
    let env = SessionEnvelope {
        payload: format!("dpapi:{blob}"),
        expires_at: expires_str.to_string(),
        opt_in: true,
    };
    let bytes = serde_json::to_vec(&env)
        .map_err(|e| AppError::new("serialize_error", format!("Failed serializing session: {e}")))?;
    atomic_write_secure(&path, &bytes, 0o600)
}

#[cfg(target_os = "windows")]
fn load_windows_dpapi(vault_path: &Path) -> Result<Option<Zeroizing<String>>> {
    let path = session_file_path(vault_path)?;
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| AppError::io("Failed reading DPAPI session file", e))?;
    let env: SessionEnvelope = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    if is_expired(&env.expires_at) {
        let _ = remove_session_file(vault_path);
        return Ok(None);
    }
    let Some(blob) = env.payload.strip_prefix("dpapi:") else {
        return Ok(None);
    };
    let mut bytes = hex::decode(blob).map_err(|_| AppError::auth("Invalid DPAPI session"))?;
    let plain = dpapi(&mut bytes, false)?;
    if plain.is_empty() || plain.len() % 2 != 0 {
        return Ok(None);
    }
    let units = plain.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let mut password = Zeroizing::new(String::with_capacity(plain.len() * 2));
    for ch in char::decode_utf16(units) {
        password.push(ch.map_err(|_| AppError::auth("Invalid UTF-16 from DPAPI"))?);
    }
    Ok(Some(password))
}

// Call current-user DPAPI directly; inherited PowerShell module paths can prevent
// Windows PowerShell from loading Microsoft.PowerShell.Security.
#[cfg(windows)]
fn dpapi(bytes: &mut [u8], protect: bool) -> Result<Zeroizing<Vec<u8>>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};

    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes
            .len()
            .try_into()
            .map_err(|_| AppError::auth("Invalid DPAPI input"))?,
        pbData: bytes.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        let ok = if protect {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 || output.pbData.is_null() {
            return Err(AppError::io(
                "Windows DPAPI failed",
                std::io::Error::last_os_error(),
            ));
        }
        let buffer = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let result = Zeroizing::new(buffer.to_vec());
        buffer.zeroize();
        LocalFree(output.pbData.cast());
        Ok(result)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_is_checked_before_expiry_arithmetic() {
        assert_eq!(session_ttl(0).unwrap(), 1);
        assert_eq!(session_ttl(900).unwrap(), 900);
        assert_eq!(session_ttl(u64::from(u32::MAX)).unwrap(), u32::MAX);
        for ttl in [u64::from(u32::MAX) + 1, i64::MAX as u64, u64::MAX] {
            assert_eq!(session_ttl(ttl).unwrap_err().code, "invalid_input");
        }
    }

    #[test]
    fn secret_tool_search_only_accepts_complete_unlocked_records() {
        let header = "[/1]\nlabel = allkey vault session\n";
        let dates = "created = 2026-01-01 00:00:00\nmodified = \n";
        let pass = " 口令\ncreated = example\n ";
        let output = format!("{header}secret = {pass}\n{dates}");
        assert_eq!(secret_tool_password(output.as_bytes()), Some(pass));
        assert_eq!(secret_tool_password(format!("{header}{dates}").as_bytes()), None);
        assert_eq!(secret_tool_password(format!("{header}secret = a").as_bytes()), None);
        assert_eq!(secret_tool_password(b"unstructured"), None);
    }

    #[test]
    fn test_macos_keychain_hex_command_and_decode() {
        let pw = "p@ss\"with\\slash\nand中文!";
        let cmd = format_macos_keychain_store_cmd("vault-0123456789abcdef", pw);
        let expected_hex = hex::encode(pw.as_bytes());
        assert_eq!(
            &*cmd,
            &format!(
                "add-generic-password -U -s allkey-vault -a \"vault-0123456789abcdef\" -X {expected_hex}\n"
            )
        );
        // Must not contain raw quotes/backslashes/newlines from passphrase
        assert_eq!(cmd.lines().count(), 1);

        // macOS security -w emits hex when passphrase has newline or non-ASCII
        let decoded = decode_macos_keychain_output(format!("{expected_hex}\n").as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(&*decoded, pw);

        // Printable ASCII passphrase is returned verbatim by security -w
        let ascii_pw = "deadbeef01234567";
        let decoded_ascii = decode_macos_keychain_output(format!("{ascii_pw}\n").as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(&*decoded_ascii, ascii_pw);
    }
}

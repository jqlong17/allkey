use crate::error::{AppError, Result};
use crate::paths::{atomic_write_secure, cache_dir, ensure_dir_secure};
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_TTL_SECS: u64 = 8 * 3600; // 8 hours

#[derive(Debug, Clone, Serialize)]
pub struct SessionStatus {
    pub backend: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SessionEnvelope {
    payload: String,
    expires_at: String,
}

fn vault_account_id(vault_path: &Path) -> String {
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
/// 2. OS-native unlocked session cache
/// 3. Interactive hidden prompt (if `allow_prompt` is true)
pub fn resolve_passphrase(vault_path: &Path, allow_prompt: bool) -> Result<Zeroizing<String>> {
    if let Ok(env_pw) = std::env::var("ALLKEY_PASSPHRASE") {
        if !env_pw.is_empty() {
            return Ok(Zeroizing::new(env_pw));
        }
    }

    if let Some(cached) = load_cached_passphrase(vault_path)? {
        return Ok(cached);
    }

    if allow_prompt {
        return prompt_passphrase("Master passphrase: ");
    }

    Err(AppError::new(
        "vault_locked",
        "Vault is locked. Run `allkey unlock` in your terminal or set ALLKEY_PASSPHRASE.",
    ))
}

pub fn store_passphrase(
    vault_path: &Path,
    passphrase: &str,
    ttl_secs: u64,
) -> Result<SessionStatus> {
    let expires = Utc::now() + Duration::seconds(ttl_secs as i64);
    let expires_str = expires.to_rfc3339();
    let account = vault_account_id(vault_path);

    #[cfg(target_os = "macos")]
    {
        if store_macos_keychain(&account, passphrase).is_ok() {
            // Also record expiry metadata (without secret) in cache
            let _ = write_expiry_meta(vault_path, &expires_str);
            return Ok(SessionStatus {
                backend: "macos-keychain".to_string(),
                expires_at: Some(expires_str),
            });
        }
    }

    #[cfg(target_os = "windows")]
    {
        if store_windows_dpapi(vault_path, passphrase, &expires_str).is_ok() {
            return Ok(SessionStatus {
                backend: "windows-dpapi".to_string(),
                expires_at: Some(expires_str),
            });
        }
    }

    #[cfg(target_os = "linux")]
    {
        let disable_keyring = std::env::var("ALLKEY_DISABLE_KEYRING").ok().as_deref() == Some("1");
        if !disable_keyring && store_linux_secret_tool(&account, passphrase).is_ok() {
            let _ = write_expiry_meta(vault_path, &expires_str);
            return Ok(SessionStatus {
                backend: "linux-secret-tool".to_string(),
                expires_at: Some(expires_str),
            });
        }
    }

    // Fallback: ~/.cache/allkey/session-<id>.json (0600 + expiry)
    let _ = account;
    store_session_file(vault_path, passphrase, &expires_str)?;
    Ok(SessionStatus {
        backend: "session-file-0600".to_string(),
        expires_at: Some(expires_str),
    })
}

pub fn clear_passphrase(vault_path: &Path) -> Result<SessionStatus> {
    let account = vault_account_id(vault_path);
    let mut cleared_backend = "none".to_string();

    #[cfg(target_os = "macos")]
    {
        if clear_macos_keychain(&account).is_ok() {
            cleared_backend = "macos-keychain".to_string();
        }
    }

    #[cfg(target_os = "linux")]
    {
        if clear_linux_secret_tool(&account).is_ok() {
            cleared_backend = "linux-secret-tool".to_string();
        }
    }

    let _ = account;
    if remove_session_file(vault_path)? {
        if cleared_backend == "none" {
            cleared_backend = "session-file-0600".to_string();
        }
    }
    let _ = remove_expiry_meta(vault_path);

    Ok(SessionStatus {
        backend: cleared_backend,
        expires_at: None,
    })
}

pub fn load_cached_passphrase(vault_path: &Path) -> Result<Option<Zeroizing<String>>> {
    let account = vault_account_id(vault_path);

    #[cfg(target_os = "macos")]
    {
        if !is_expiry_meta_expired(vault_path) {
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
            if !is_expiry_meta_expired(vault_path) {
                if let Ok(Some(pw)) = load_linux_secret_tool(&account) {
                    return Ok(Some(pw));
                }
            } else {
                let _ = clear_linux_secret_tool(&account);
                let _ = remove_expiry_meta(vault_path);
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

fn remove_session_file(vault_path: &Path) -> Result<bool> {
    let path = session_file_path(vault_path)?;
    if !path.exists() {
        return Ok(false);
    }
    // Overwrite before deleting
    if let Ok(meta) = fs::metadata(&path) {
        let zeros = vec![0u8; meta.len().min(4096) as usize];
        let _ = fs::write(&path, zeros);
    }
    fs::remove_file(&path)
        .map_err(|e| AppError::io("Failed removing session file", e))?;
    Ok(true)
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
fn is_expiry_meta_expired(vault_path: &Path) -> bool {
    let Ok(path) = expiry_meta_path(vault_path) else {
        return false;
    };
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    is_expired(text.trim())
}

fn is_expired(rfc3339: &str) -> bool {
    match DateTime::parse_from_rfc3339(rfc3339) {
        Ok(dt) => Utc::now() >= dt.with_timezone(&Utc),
        Err(_) => true,
    }
}

#[cfg(target_os = "macos")]
fn store_macos_keychain(account: &str, passphrase: &str) -> Result<()> {
    // Use `security -i` over stdin so the passphrase never appears in argv/ps.
    let mut child = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::io("Failed invoking /usr/bin/security", e))?;

    let escaped = passphrase.replace('\\', "\\\\").replace('"', "\\\"");
    if let Some(mut stdin) = child.stdin.take() {
        let cmd = format!(
            "add-generic-password -U -s allkey-vault -a \"{account}\" -w \"{escaped}\"\n"
        );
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
    let mut s = String::from_utf8(out.stdout)
        .map_err(|_| AppError::auth("Invalid UTF-8 returned from Keychain"))?;
    let trimmed = s.trim_end_matches(&['\r', '\n'][..]).to_string();
    s.zeroize();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(Zeroizing::new(trimmed)))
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
fn store_linux_secret_tool(account: &str, passphrase: &str) -> Result<()> {
    let mut child = Command::new("secret-tool")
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
    let out = Command::new("secret-tool")
        .args(["lookup", "service", "allkey-vault", "account", account])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| AppError::io("secret-tool not available", e))?;
    if !out.status.success() {
        return Ok(None);
    }
    let mut s = String::from_utf8(out.stdout)
        .map_err(|_| AppError::auth("Invalid UTF-8 returned from secret-tool"))?;
    let trimmed = s.trim_end_matches(&['\r', '\n'][..]).to_string();
    s.zeroize();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(Zeroizing::new(trimmed)))
}

#[cfg(target_os = "linux")]
fn clear_linux_secret_tool(account: &str) -> Result<()> {
    let status = Command::new("secret-tool")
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

#[cfg(target_os = "windows")]
fn store_windows_dpapi(vault_path: &Path, passphrase: &str, expires_str: &str) -> Result<()> {
    let dir = cache_dir()?;
    ensure_dir_secure(&dir)?;
    let path = session_file_path(vault_path)?;

    // Pass secret via stdin to PowerShell DPAPI (CurrentUser scope).
    let script = "$pw = [Console]::In.ReadToEnd(); \
        $sec = ConvertTo-SecureString -String $pw -AsPlainText -Force; \
        ConvertFrom-SecureString -SecureString $sec";
    let mut child = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::io("Failed invoking PowerShell DPAPI", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(passphrase.as_bytes())
            .map_err(|e| AppError::io("Failed writing to PowerShell stdin", e))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| AppError::io("Failed waiting on PowerShell", e))?;
    if !out.status.success() {
        return Err(AppError::command("PowerShell DPAPI encryption failed"));
    }
    let blob = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if blob.is_empty() {
        return Err(AppError::command("Empty DPAPI output"));
    }
    let env = SessionEnvelope {
        payload: format!("dpapi:{blob}"),
        expires_at: expires_str.to_string(),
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
    let script = "$blob = [Console]::In.ReadToEnd().Trim(); \
        $sec = ConvertTo-SecureString -String $blob; \
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec); \
        try { [Console]::Out.Write([Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)) } \
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }";
    let mut child = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::io("Failed invoking PowerShell DPAPI", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(blob.as_bytes())
            .map_err(|e| AppError::io("Failed piping DPAPI blob", e))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| AppError::io("Failed waiting on PowerShell DPAPI", e))?;
    if !out.status.success() {
        return Ok(None);
    }
    let mut s = String::from_utf8(out.stdout)
        .map_err(|_| AppError::auth("Invalid UTF-8 from DPAPI"))?;
    let res = Zeroizing::new(s.clone());
    s.zeroize();
    if res.is_empty() {
        return Ok(None);
    }
    Ok(Some(res))
}

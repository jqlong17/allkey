use crate::error::{AppError, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudConfig {
    /// Cloud sync provider: "icloud" | "github" | "webdav" | "dir"
    pub provider: String,
    /// Automatically push encrypted vault.age after local writes (`set`, `set-file`, `import`, `paste`, `rm`)
    #[serde(default = "default_true")]
    pub auto_sync: bool,
    /// Target path (for icloud/dir) or local git clone path (for github)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// GitHub repository slug `<owner>/<name>`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// Sanitized remote git URL (never stores credentials)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_url: Option<String>,
    /// WebDAV full URL pointing to encrypted vault.age
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_url: Option<String>,
    /// WebDAV username (password is NEVER stored in config.json)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_user: Option<String>,
    /// Storage backend where the WebDAV app password is kept
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_cred_backend: Option<String>,
    /// RFC3339 timestamp of the last successful sync
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at: Option<String>,
    /// SHA-256 hex digest of the last synced vault.age ciphertext
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_sha256: Option<String>,
    /// Direction of the last sync ("pushed" | "pulled" | "up_to_date" | "direct")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_direction: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct AllkeyConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud: Option<CloudConfig>,
    /// Preserves unknown future-version config fields across round-trip saves.
    #[serde(flatten, default)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Resolve effective home directory, honoring `ALLKEY_HOME` for safe isolated testing.
pub fn home_dir() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("ALLKEY_HOME") {
        if !custom.trim().is_empty() {
            return Ok(PathBuf::from(custom));
        }
    }
    dirs::home_dir().ok_or_else(|| AppError::new("env_error", "Unable to resolve home directory"))
}

pub fn allkey_dir() -> Result<PathBuf> {
    Ok(home_dir()?.join(".allkey"))
}

pub fn config_path() -> Result<PathBuf> {
    Ok(allkey_dir()?.join("config.json"))
}

pub fn load_config() -> AllkeyConfig {
    let Ok(path) = config_path() else {
        return AllkeyConfig::default();
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return AllkeyConfig::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_config(cfg: &AllkeyConfig) -> Result<()> {
    let dir = allkey_dir()?;
    ensure_dir_secure(&dir)?;
    let path = config_path()?;
    let bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|e| AppError::new("serialize_error", format!("Failed to serialize config: {e}")))?;
    atomic_write_secure(&path, &bytes, 0o600)
}

/// Resolve the vault path using precedence:
/// 1. CLI `--vault`
/// 2. `ALLKEY_VAULT` environment variable
/// 3. `~/.allkey/config.json` -> `vault_path`
/// 4. `~/.allkey/vault.age`
///
/// Vault cloud sync is bound to this path; CLI and environment overrides are
/// per-invocation and must never trigger auto-sync against the wrong cloud vault.
pub fn configured_vault_path() -> Result<PathBuf> {
    let cfg = load_config();
    if let Some(p) = cfg.vault_path {
        if !p.trim().is_empty() {
            return expand_tilde(&p);
        }
    }
    Ok(allkey_dir()?.join("vault.age"))
}

pub fn resolve_vault_path(cli_override: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = cli_override {
        return expand_tilde_path(p);
    }
    if let Ok(env_path) = std::env::var("ALLKEY_VAULT") {
        if !env_path.trim().is_empty() {
            return expand_tilde(&env_path);
        }
    }
    let cfg = load_config();
    if let Some(p) = cfg.vault_path {
        if !p.trim().is_empty() {
            return expand_tilde(&p);
        }
    }
    Ok(allkey_dir()?.join("vault.age"))
}

pub fn expand_tilde(input: &str) -> Result<PathBuf> {
    if input == "~" {
        return home_dir();
    }
    if let Some(rest) = input.strip_prefix("~/").or_else(|| input.strip_prefix("~\\")) {
        return Ok(home_dir()?.join(rest));
    }
    Ok(PathBuf::from(input))
}

pub fn expand_tilde_path(path: &Path) -> Result<PathBuf> {
    if let Some(s) = path.to_str() {
        return expand_tilde(s);
    }
    Ok(path.to_path_buf())
}

pub fn cache_dir() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("ALLKEY_HOME") {
        if !custom.trim().is_empty() {
            return Ok(PathBuf::from(custom).join(".cache").join("allkey"));
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = dirs::data_local_dir() {
            return Ok(local.join("allkey"));
        }
    }
    Ok(home_dir()?.join(".cache").join("allkey"))
}

pub fn ensure_dir_secure(dir: &Path) -> Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| AppError::io(&format!("Failed to create directory {}", dir.display()), e))?;
    }
    set_permissions(dir, 0o700)?;
    Ok(())
}

pub fn set_permissions(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(mode);
        fs::set_permissions(path, perms)
            .map_err(|e| AppError::io(&format!("Failed to set mode {:o} on {}", mode, path.display()), e))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

/// If `path` already exists, copy it to `<path>.bak.<timestamp>` and return the backup path.
pub fn backup_if_exists(path: &Path) -> Result<Option<PathBuf>> {
    if !path.exists() {
        return Ok(None);
    }
    let ts = Utc::now().format("%Y%m%d%H%M%S");
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let mut backup = path.with_file_name(format!("{file_name}.bak.{ts}"));
    let mut counter = 1u32;
    while backup.exists() {
        backup = path.with_file_name(format!("{file_name}.bak.{ts}.{counter}"));
        counter += 1;
    }
    fs::copy(path, &backup)
        .map_err(|e| AppError::io(&format!("Failed to backup {}", path.display()), e))?;
    #[cfg(unix)]
    {
        let _ = set_permissions(&backup, 0o600);
    }
    Ok(Some(backup))
}

/// Atomically write bytes to `path` with the desired Unix file mode (e.g. 0o600).
pub fn atomic_write_secure(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)
                .map_err(|e| AppError::io(&format!("Failed to create parent {}", parent.display()), e))?;
        }
    }

    let ts = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "tmp".to_string());
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{pid}.{ts}"));

    {
        let mut file = create_secure_file(&tmp_path, mode)?;
        file.write_all(bytes)
            .map_err(|e| AppError::io(&format!("Failed writing temp file {}", tmp_path.display()), e))?;
        file.sync_all()
            .map_err(|e| AppError::io(&format!("Failed syncing temp file {}", tmp_path.display()), e))?;
    }

    set_permissions(&tmp_path, mode)?;

    // On Windows fs::rename fails if destination exists; remove destination first after creating temp file.
    #[cfg(target_os = "windows")]
    {
        if path.exists() {
            let _ = fs::remove_file(path);
        }
    }

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        AppError::io(&format!("Failed to move {} into {}", tmp_path.display(), path.display()), e)
    })?;

    set_permissions(path, mode)?;
    Ok(())
}

fn create_secure_file(path: &Path, mode: u32) -> Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(mode)
            .open(path)
            .map_err(|e| AppError::io(&format!("Failed creating {}", path.display()), e))
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .map_err(|e| AppError::io(&format!("Failed creating {}", path.display()), e))
    }
}

pub fn current_os_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

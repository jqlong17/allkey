use crate::error::{AppError, Result};
use crate::paths::{
    allkey_dir, atomic_write_secure, backup_if_exists, configured_vault_path, ensure_dir_secure,
    expand_tilde, expand_tilde_path, home_dir, load_config, save_config, AllkeyConfig, CloudConfig,
};
use crate::session::resolve_passphrase;
use crate::vault::{load_vault, EntryKind};
use base64::Engine;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::SystemTime;
use zeroize::{Zeroize, Zeroizing};

const AGE_HEADER: &[u8] = b"age-encryption.org/v1\n";

/// Build a child `Command` with `ALLKEY_PASSPHRASE` unconditionally stripped so external
/// cloud/sync helpers (`git`, `gh`, `curl`, `security`, `secret-tool`, `powershell`) never
/// inherit the vault master passphrase from the parent environment.
fn clean_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_remove("ALLKEY_PASSPHRASE");
    cmd
}

#[derive(Debug, Clone, Serialize)]
pub struct CloudActionReport {
    pub provider: String,
    pub direction: String, // "pushed" | "pulled" | "up_to_date" | "direct" | "configured"
    pub auto_sync: bool,
    pub local_path: String,
    pub remote: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cred_backend: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CloudStatusReport {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub auto_sync: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webdav_user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webdav_cred_backend: Option<String>,
    pub local_vault: String,
    pub local_exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_synced_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_synced_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_direction: Option<String>,
    pub in_sync: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoSyncOutcome {
    pub provider: String,
    pub status: String, // "pushed" | "up_to_date" | "direct" | "warning"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Automatically push encrypted vault.age after a local vault modification if cloud auto_sync is enabled.
/// NEVER fails or rolls back a local write — network/offline errors become gentle warnings.
pub fn maybe_auto_sync(local_vault: &Path) -> Option<AutoSyncOutcome> {
    let cfg = load_config();
    let cloud = cfg.cloud?;
    if !cloud.auto_sync {
        return None;
    }
    let bound_vault = configured_vault_path().ok()?;
    if !paths_equivalent(local_vault, &bound_vault) {
        return None;
    }
    let provider = cloud.provider.clone();
    match cloud_push(local_vault) {
        Ok(report) => Some(AutoSyncOutcome {
            provider: report.provider,
            status: report.direction,
            message: report.note,
        }),
        Err(err) => Some(AutoSyncOutcome {
            provider,
            status: "warning".to_string(),
            message: Some(format!(
                "Local vault saved safely, but cloud auto-sync failed ({}). Run `allkey cloud push` when back online.",
                err.message
            )),
        }),
    }
}

pub fn setup_icloud(local_vault: &Path, auto_sync: bool) -> Result<CloudActionReport> {
    let icloud_root = resolve_icloud_root()?;
    if !icloud_root.is_dir() {
        return Err(AppError::not_found(format!(
            "iCloud Drive directory not found at {}. Enable iCloud Drive on macOS, or use `allkey cloud github`, `allkey cloud webdav`, or `allkey cloud dir <PATH>`.",
            icloud_root.display()
        )));
    }

    let icloud_dir = icloud_root.join("allkey");
    if !icloud_dir.exists() {
        fs::create_dir_all(&icloud_dir).map_err(|e| {
            AppError::io(
                &format!("Failed creating iCloud directory {}", icloud_dir.display()),
                e,
            )
        })?;
    }
    let target_vault = icloud_dir.join("vault.age");
    let same_file = paths_equivalent(local_vault, &target_vault);

    let (direction, backup, sha256, note) = if same_file {
        let sha = if target_vault.is_file() {
            Some(file_sha256(&target_vault)?)
        } else {
            None
        };
        (
            "direct".to_string(),
            None,
            sha,
            Some("Vault is already located in iCloud Drive; macOS syncs ciphertext automatically.".to_string()),
        )
    } else if local_vault.is_file() && !target_vault.is_file() {
        let bytes = fs::read(local_vault)
            .map_err(|e| AppError::io("Failed reading local vault for iCloud migration", e))?;
        validate_age_bytes(&bytes, "local vault")?;
        atomic_write_secure(&target_vault, &bytes, 0o600)?;
        (
            "pushed".to_string(),
            None,
            Some(sha256_bytes(&bytes)),
            Some(format!(
                "Migrated encrypted vault.age to iCloud Drive and updated ~/.allkey/config.json (original kept at {}).",
                local_vault.display()
            )),
        )
    } else if !local_vault.is_file() && target_vault.is_file() {
        let bytes = fs::read(&target_vault)
            .map_err(|e| AppError::io("Failed reading iCloud vault", e))?;
        validate_age_bytes(&bytes, "iCloud vault")?;
        (
            "pulled".to_string(),
            None,
            Some(sha256_bytes(&bytes)),
            Some("Connected to existing iCloud Drive vault.age. Run `allkey unlock` with your master passphrase.".to_string()),
        )
    } else if local_vault.is_file() && target_vault.is_file() {
        let (dir_str, bak, sha) = sync_local_and_file(local_vault, &target_vault)?;
        (
            dir_str,
            bak,
            Some(sha),
            Some("Synchronized local vault with iCloud Drive and switched default vault_path to iCloud Drive.".to_string()),
        )
    } else {
        (
            "configured".to_string(),
            None,
            None,
            Some("iCloud Drive path configured. Run `allkey init` to create your encrypted vault in iCloud Drive.".to_string()),
        )
    };

    let mut cfg: AllkeyConfig = load_config();
    cfg.vault_path = Some(target_vault.display().to_string());
    cfg.cloud = Some(CloudConfig {
        provider: "icloud".to_string(),
        auto_sync,
        path: Some(target_vault.display().to_string()),
        repo: None,
        remote_url: None,
        webdav_url: None,
        webdav_user: None,
        webdav_cred_backend: None,
        last_synced_at: sha256.as_ref().map(|_| Utc::now().to_rfc3339()),
        last_synced_sha256: sha256.clone(),
        last_direction: Some(direction.clone()),
    });
    save_config(&cfg)?;

    Ok(CloudActionReport {
        provider: "icloud".to_string(),
        direction,
        auto_sync,
        local_path: target_vault.display().to_string(),
        remote: target_vault.display().to_string(),
        backup,
        sha256,
        cred_backend: None,
        note,
    })
}

pub fn setup_dir(local_vault: &Path, dir_path: &Path, auto_sync: bool) -> Result<CloudActionReport> {
    let dir = expand_tilde_path(dir_path)?;
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| {
            AppError::io(&format!("Failed creating cloud sync directory {}", dir.display()), e)
        })?;
    }
    let remote_vault = dir.join("vault.age");

    let (direction, backup, sha256) = if local_vault.is_file() || remote_vault.is_file() {
        let (d, b, s) = sync_local_and_file(local_vault, &remote_vault)?;
        (d, b, Some(s))
    } else {
        ("configured".to_string(), None, None)
    };

    let mut cfg = load_config();
    cfg.cloud = Some(CloudConfig {
        provider: "dir".to_string(),
        auto_sync,
        path: Some(dir.display().to_string()),
        repo: None,
        remote_url: None,
        webdav_url: None,
        webdav_user: None,
        webdav_cred_backend: None,
        last_synced_at: sha256.as_ref().map(|_| Utc::now().to_rfc3339()),
        last_synced_sha256: sha256.clone(),
        last_direction: Some(direction.clone()),
    });
    save_config(&cfg)?;

    Ok(CloudActionReport {
        provider: "dir".to_string(),
        direction,
        auto_sync,
        local_path: local_vault.display().to_string(),
        remote: remote_vault.display().to_string(),
        backup,
        sha256,
        cred_backend: None,
        note: Some(format!(
            "Cloud folder sync enabled (auto_sync={}). Only age-encrypted vault.age is synced.",
            auto_sync
        )),
    })
}

pub fn setup_github(
    local_vault: &Path,
    repo_opt: Option<&str>,
    auto_sync: bool,
) -> Result<CloudActionReport> {
    if let Some(slug) = repo_opt {
        validate_github_repo_slug(slug)?;
    }

    let cloud_git_dir = allkey_dir()?.join("cloud-git");
    let (repo_slug, remote_url, gh_token_opt) = resolve_or_create_github_repo(local_vault, repo_opt)?;

    prepare_git_clone(
        &cloud_git_dir,
        &remote_url,
        gh_token_opt.as_deref().map(String::as_str),
    )?;
    ensure_git_repo_defaults(&cloud_git_dir)?;

    let remote_vault = cloud_git_dir.join("vault.age");
    let (direction, backup, sha256, note) = if local_vault.is_file() || remote_vault.is_file() {
        let (d, b, s) = sync_local_and_file(local_vault, &remote_vault)?;
        if d == "pushed" {
            git_commit_and_push(
                &cloud_git_dir,
                &remote_url,
                gh_token_opt.as_deref().map(String::as_str),
            )?;
        }
        let n = if d == "pulled" {
            Some("Pulled encrypted vault.age from private GitHub repo. Run `allkey unlock` with your master passphrase.".to_string())
        } else {
            Some(format!("Bound private GitHub repo {repo_slug} (auto_sync={auto_sync})."))
        };
        (d, b, Some(s), n)
    } else {
        (
            "configured".to_string(),
            None,
            None,
            Some(format!(
                "Bound private GitHub repo {repo_slug}. Run `allkey init` to create and sync your vault."
            )),
        )
    };

    let mut cfg = load_config();
    cfg.cloud = Some(CloudConfig {
        provider: "github".to_string(),
        auto_sync,
        path: Some(cloud_git_dir.display().to_string()),
        repo: Some(repo_slug.clone()),
        remote_url: Some(remote_url),
        webdav_url: None,
        webdav_user: None,
        webdav_cred_backend: None,
        last_synced_at: sha256.as_ref().map(|_| Utc::now().to_rfc3339()),
        last_synced_sha256: sha256.clone(),
        last_direction: Some(direction.clone()),
    });
    save_config(&cfg)?;

    Ok(CloudActionReport {
        provider: "github".to_string(),
        direction,
        auto_sync,
        local_path: local_vault.display().to_string(),
        remote: format!("github:{repo_slug}"),
        backup,
        sha256,
        cred_backend: None,
        note,
    })
}

pub fn setup_webdav(
    local_vault: &Path,
    raw_url: &str,
    user: &str,
    password: &str,
    auto_sync: bool,
) -> Result<CloudActionReport> {
    if user.trim().is_empty() {
        return Err(AppError::invalid_input("WebDAV username cannot be empty"));
    }
    if password.is_empty() {
        return Err(AppError::invalid_input("WebDAV password cannot be empty"));
    }
    validate_no_newlines(user, "WebDAV username")?;
    validate_no_newlines(password, "WebDAV password")?;

    let normalized_url = normalize_webdav_url(raw_url)?;
    let cred_backend = store_webdav_password(&normalized_url, user, password)?;

    // Perform initial sync: push local if remote missing, pull remote if local missing, or compare.
    let (direction, backup, sha256, note) = match webdav_get_bytes(&normalized_url, user, password)? {
        Some(remote_bytes) => {
            validate_age_bytes(&remote_bytes, "remote WebDAV vault")?;
            let remote_hash = sha256_bytes(&remote_bytes);
            if !local_vault.is_file() {
                if let Some(parent) = local_vault.parent() {
                    ensure_dir_secure(parent)?;
                }
                atomic_write_secure(local_vault, &remote_bytes, 0o600)?;
                (
                    "pulled".to_string(),
                    None,
                    Some(remote_hash),
                    Some("Pulled encrypted vault.age from WebDAV. Run `allkey unlock` with your master passphrase.".to_string()),
                )
            } else {
                let local_bytes = fs::read(local_vault)
                    .map_err(|e| AppError::io("Failed reading local vault", e))?;
                let local_hash = sha256_bytes(&local_bytes);
                if local_hash == remote_hash {
                    (
                        "up_to_date".to_string(),
                        None,
                        Some(local_hash),
                        Some("Local and remote WebDAV vault.age are already identical.".to_string()),
                    )
                } else {
                    // Local exists and differs from remote: push local to remote by default on setup
                    // (unless remote Last-Modified is strictly newer, in which case pull safely with .bak).
                    let remote_newer = webdav_remote_is_newer(&normalized_url, user, password, local_vault);
                    if remote_newer {
                        let bak = backup_if_exists(local_vault)?.map(|p| p.display().to_string());
                        atomic_write_secure(local_vault, &remote_bytes, 0o600)?;
                        (
                            "pulled".to_string(),
                            bak,
                            Some(remote_hash),
                            Some("Remote WebDAV vault was newer; pulled with local .bak backup.".to_string()),
                        )
                    } else {
                        webdav_put_file(&normalized_url, user, password, local_vault)?;
                        (
                            "pushed".to_string(),
                            None,
                            Some(local_hash),
                            Some("Pushed local encrypted vault.age to WebDAV.".to_string()),
                        )
                    }
                }
            }
        }
        None => {
            if local_vault.is_file() {
                webdav_put_file(&normalized_url, user, password, local_vault)?;
                let sha = file_sha256(local_vault)?;
                (
                    "pushed".to_string(),
                    None,
                    Some(sha),
                    Some("Uploaded encrypted vault.age to WebDAV.".to_string()),
                )
            } else {
                // Verify parent collection can be created / accessed even before init
                webdav_ensure_parent_collection(&normalized_url, user, password)?;
                (
                    "configured".to_string(),
                    None,
                    None,
                    Some("WebDAV cloud sync configured. Run `allkey init` to create and upload vault.age.".to_string()),
                )
            }
        }
    };

    let mut cfg = load_config();
    cfg.cloud = Some(CloudConfig {
        provider: "webdav".to_string(),
        auto_sync,
        path: None,
        repo: None,
        remote_url: None,
        webdav_url: Some(normalized_url.clone()),
        webdav_user: Some(user.to_string()),
        webdav_cred_backend: Some(cred_backend.clone()),
        last_synced_at: sha256.as_ref().map(|_| Utc::now().to_rfc3339()),
        last_synced_sha256: sha256.clone(),
        last_direction: Some(direction.clone()),
    });
    save_config(&cfg)?;

    Ok(CloudActionReport {
        provider: "webdav".to_string(),
        direction,
        auto_sync,
        local_path: local_vault.display().to_string(),
        remote: normalized_url,
        backup,
        sha256,
        cred_backend: Some(cred_backend),
        note,
    })
}

pub fn cloud_push(local_vault: &Path) -> Result<CloudActionReport> {
    let mut cfg = load_config();
    let cloud = cfg.cloud.clone().ok_or_else(|| {
        AppError::not_found(
            "Cloud sync is not configured. Run `allkey cloud icloud`, `allkey cloud github`, `allkey cloud webdav`, or `allkey cloud dir <PATH>`.",
        )
    })?;

    if !local_vault.is_file() {
        return Err(AppError::not_found(format!(
            "Local vault not found at {}. Run `allkey init` or `allkey cloud pull` first.",
            local_vault.display()
        )));
    }

    let local_bytes = fs::read(local_vault)
        .map_err(|e| AppError::io("Failed reading local vault", e))?;
    validate_age_bytes(&local_bytes, "local vault")?;
    let local_hash = sha256_bytes(&local_bytes);

    let report = match cloud.provider.as_str() {
        "icloud" => {
            let target = cloud
                .path
                .as_deref()
                .ok_or_else(|| AppError::invalid_input("Corrupted iCloud cloud config (missing path)"))?;
            let target_path = expand_tilde(target)?;
            if paths_equivalent(local_vault, &target_path) {
                CloudActionReport {
                    provider: "icloud".to_string(),
                    direction: "direct".to_string(),
                    auto_sync: cloud.auto_sync,
                    local_path: local_vault.display().to_string(),
                    remote: target_path.display().to_string(),
                    backup: None,
                    sha256: Some(local_hash.clone()),
                    cred_backend: None,
                    note: Some("Vault lives directly in iCloud Drive; macOS syncs ciphertext automatically.".to_string()),
                }
            } else {
                let (direction, backup) = push_file_to_target(&local_bytes, &local_hash, &target_path)?;
                CloudActionReport {
                    provider: "icloud".to_string(),
                    direction,
                    auto_sync: cloud.auto_sync,
                    local_path: local_vault.display().to_string(),
                    remote: target_path.display().to_string(),
                    backup,
                    sha256: Some(local_hash.clone()),
                    cred_backend: None,
                    note: None,
                }
            }
        }
        "dir" => {
            let dir_str = cloud
                .path
                .as_deref()
                .ok_or_else(|| AppError::invalid_input("Corrupted dir cloud config (missing path)"))?;
            let dir_path = expand_tilde(dir_str)?;
            if !dir_path.exists() {
                fs::create_dir_all(&dir_path).map_err(|e| {
                    AppError::io(&format!("Failed creating sync directory {}", dir_path.display()), e)
                })?;
            }
            let target_path = dir_path.join("vault.age");
            let (direction, backup) = push_file_to_target(&local_bytes, &local_hash, &target_path)?;
            CloudActionReport {
                provider: "dir".to_string(),
                direction,
                auto_sync: cloud.auto_sync,
                local_path: local_vault.display().to_string(),
                remote: target_path.display().to_string(),
                backup,
                sha256: Some(local_hash.clone()),
                cred_backend: None,
                note: None,
            }
        }
        "github" => {
            let repo_dir = match cloud.path.as_deref() {
                Some(p) => expand_tilde(p)?,
                None => allkey_dir()?.join("cloud-git"),
            };
            let remote_url = cloud
                .remote_url
                .as_deref()
                .ok_or_else(|| AppError::invalid_input("Corrupted github cloud config (missing remote_url)"))?;
            let repo_slug = cloud.repo.clone().unwrap_or_else(|| remote_url.to_string());
            let token_opt = resolve_github_token_optional(local_vault);

            prepare_git_clone(
                &repo_dir,
                remote_url,
                token_opt.as_deref().map(String::as_str),
            )?;
            ensure_git_repo_defaults(&repo_dir)?;

            let repo_vault = repo_dir.join("vault.age");
            let unchanged = repo_vault.is_file()
                && fs::read(&repo_vault)
                    .map(|b| sha256_bytes(&b) == local_hash)
                    .unwrap_or(false);

            let direction = if unchanged && !git_has_unpushed_commits(&repo_dir) {
                "up_to_date".to_string()
            } else {
                atomic_write_secure(&repo_vault, &local_bytes, 0o600)?;
                git_commit_and_push(
                    &repo_dir,
                    remote_url,
                    token_opt.as_deref().map(String::as_str),
                )?;
                "pushed".to_string()
            };

            CloudActionReport {
                provider: "github".to_string(),
                direction,
                auto_sync: cloud.auto_sync,
                local_path: local_vault.display().to_string(),
                remote: format!("github:{repo_slug}"),
                backup: None,
                sha256: Some(local_hash.clone()),
                cred_backend: None,
                note: None,
            }
        }
        "webdav" => {
            let url = cloud
                .webdav_url
                .as_deref()
                .ok_or_else(|| AppError::invalid_input("Corrupted webdav cloud config (missing URL)"))?;
            let user = cloud
                .webdav_user
                .as_deref()
                .ok_or_else(|| AppError::invalid_input("Corrupted webdav cloud config (missing user)"))?;
            let pass = load_webdav_password(url, user)?;
            webdav_put_file(url, user, &pass, local_vault)?;
            CloudActionReport {
                provider: "webdav".to_string(),
                direction: "pushed".to_string(),
                auto_sync: cloud.auto_sync,
                local_path: local_vault.display().to_string(),
                remote: url.to_string(),
                backup: None,
                sha256: Some(local_hash.clone()),
                cred_backend: cloud.webdav_cred_backend.clone(),
                note: None,
            }
        }
        other => {
            return Err(AppError::invalid_input(format!(
                "Unsupported cloud provider '{other}' in config.json"
            )));
        }
    };

    if let Some(ref mut c) = cfg.cloud {
        c.last_synced_at = Some(Utc::now().to_rfc3339());
        c.last_synced_sha256 = report.sha256.clone();
        c.last_direction = Some(report.direction.clone());
    }
    let _ = save_config(&cfg);

    Ok(report)
}

pub fn cloud_pull(local_vault: &Path) -> Result<CloudActionReport> {
    let mut cfg = load_config();
    let cloud = cfg.cloud.clone().ok_or_else(|| {
        AppError::not_found(
            "Cloud sync is not configured. Run `allkey cloud icloud`, `allkey cloud github`, `allkey cloud webdav`, or `allkey cloud dir <PATH>`.",
        )
    })?;

    let report = match cloud.provider.as_str() {
        "icloud" => {
            let target = cloud
                .path
                .as_deref()
                .ok_or_else(|| AppError::invalid_input("Corrupted iCloud cloud config (missing path)"))?;
            let target_path = expand_tilde(target)?;
            if !target_path.is_file() {
                return Err(AppError::not_found(format!(
                    "No encrypted vault.age found in iCloud Drive at {}",
                    target_path.display()
                )));
            }
            if paths_equivalent(local_vault, &target_path) {
                let sha = file_sha256(&target_path)?;
                CloudActionReport {
                    provider: "icloud".to_string(),
                    direction: "direct".to_string(),
                    auto_sync: cloud.auto_sync,
                    local_path: local_vault.display().to_string(),
                    remote: target_path.display().to_string(),
                    backup: None,
                    sha256: Some(sha),
                    cred_backend: None,
                    note: Some("Vault lives directly in iCloud Drive.".to_string()),
                }
            } else {
                let remote_bytes = fs::read(&target_path)
                    .map_err(|e| AppError::io("Failed reading iCloud vault", e))?;
                let (direction, backup, sha) = pull_bytes_to_local(&remote_bytes, local_vault, "iCloud vault")?;
                CloudActionReport {
                    provider: "icloud".to_string(),
                    direction,
                    auto_sync: cloud.auto_sync,
                    local_path: local_vault.display().to_string(),
                    remote: target_path.display().to_string(),
                    backup,
                    sha256: Some(sha),
                    cred_backend: None,
                    note: None,
                }
            }
        }
        "dir" => {
            let dir_str = cloud
                .path
                .as_deref()
                .ok_or_else(|| AppError::invalid_input("Corrupted dir cloud config (missing path)"))?;
            let remote_path = expand_tilde(dir_str)?.join("vault.age");
            if !remote_path.is_file() {
                return Err(AppError::not_found(format!(
                    "No encrypted vault.age found in {}",
                    remote_path.display()
                )));
            }
            let remote_bytes = fs::read(&remote_path)
                .map_err(|e| AppError::io("Failed reading cloud folder vault", e))?;
            let (direction, backup, sha) = pull_bytes_to_local(&remote_bytes, local_vault, "cloud folder vault")?;
            CloudActionReport {
                provider: "dir".to_string(),
                direction,
                auto_sync: cloud.auto_sync,
                local_path: local_vault.display().to_string(),
                remote: remote_path.display().to_string(),
                backup,
                sha256: Some(sha),
                cred_backend: None,
                note: None,
            }
        }
        "github" => {
            let repo_dir = match cloud.path.as_deref() {
                Some(p) => expand_tilde(p)?,
                None => allkey_dir()?.join("cloud-git"),
            };
            let remote_url = cloud
                .remote_url
                .as_deref()
                .ok_or_else(|| AppError::invalid_input("Corrupted github cloud config (missing remote_url)"))?;
            let repo_slug = cloud.repo.clone().unwrap_or_else(|| remote_url.to_string());
            let token_opt = resolve_github_token_optional(local_vault);

            prepare_git_clone(
                &repo_dir,
                remote_url,
                token_opt.as_deref().map(String::as_str),
            )?;
            let repo_vault = repo_dir.join("vault.age");
            if !repo_vault.is_file() {
                return Err(AppError::not_found(format!(
                    "No vault.age found in GitHub repo {repo_slug} yet."
                )));
            }
            let remote_bytes = fs::read(&repo_vault)
                .map_err(|e| AppError::io("Failed reading vault.age from git clone", e))?;
            let (direction, backup, sha) = pull_bytes_to_local(&remote_bytes, local_vault, "GitHub vault")?;
            CloudActionReport {
                provider: "github".to_string(),
                direction,
                auto_sync: cloud.auto_sync,
                local_path: local_vault.display().to_string(),
                remote: format!("github:{repo_slug}"),
                backup,
                sha256: Some(sha),
                cred_backend: None,
                note: None,
            }
        }
        "webdav" => {
            let url = cloud
                .webdav_url
                .as_deref()
                .ok_or_else(|| AppError::invalid_input("Corrupted webdav cloud config (missing URL)"))?;
            let user = cloud
                .webdav_user
                .as_deref()
                .ok_or_else(|| AppError::invalid_input("Corrupted webdav cloud config (missing user)"))?;
            let pass = load_webdav_password(url, user)?;
            let remote_bytes = webdav_get_bytes(url, user, &pass)?.ok_or_else(|| {
                AppError::not_found(format!("No vault.age found on WebDAV at {url}"))
            })?;
            let (direction, backup, sha) = pull_bytes_to_local(&remote_bytes, local_vault, "WebDAV vault")?;
            CloudActionReport {
                provider: "webdav".to_string(),
                direction,
                auto_sync: cloud.auto_sync,
                local_path: local_vault.display().to_string(),
                remote: url.to_string(),
                backup,
                sha256: Some(sha),
                cred_backend: cloud.webdav_cred_backend.clone(),
                note: None,
            }
        }
        other => {
            return Err(AppError::invalid_input(format!(
                "Unsupported cloud provider '{other}' in config.json"
            )));
        }
    };

    if let Some(ref mut c) = cfg.cloud {
        c.last_synced_at = Some(Utc::now().to_rfc3339());
        c.last_synced_sha256 = report.sha256.clone();
        c.last_direction = Some(report.direction.clone());
    }
    let _ = save_config(&cfg);

    Ok(report)
}

pub fn cloud_status(local_vault: &Path) -> Result<CloudStatusReport> {
    let cfg = load_config();
    let local_exists = local_vault.is_file();
    let local_sha256 = if local_exists {
        file_sha256(local_vault).ok()
    } else {
        None
    };

    match cfg.cloud {
        None => Ok(CloudStatusReport {
            enabled: false,
            provider: None,
            auto_sync: false,
            target: None,
            webdav_user: None,
            webdav_cred_backend: None,
            local_vault: local_vault.display().to_string(),
            local_exists,
            local_sha256,
            last_synced_at: None,
            last_synced_sha256: None,
            last_direction: None,
            in_sync: false,
        }),
        Some(cloud) => {
            let target = match cloud.provider.as_str() {
                "github" => cloud.repo.clone().or(cloud.remote_url.clone()),
                "webdav" => cloud.webdav_url.clone(),
                _ => cloud.path.clone(),
            };
            let in_sync = match (&local_sha256, &cloud.last_synced_sha256) {
                (Some(a), Some(b)) => a == b,
                _ => cloud.provider == "icloud" && local_exists,
            };
            Ok(CloudStatusReport {
                enabled: true,
                provider: Some(cloud.provider),
                auto_sync: cloud.auto_sync,
                target,
                webdav_user: cloud.webdav_user,
                webdav_cred_backend: cloud.webdav_cred_backend,
                local_vault: local_vault.display().to_string(),
                local_exists,
                local_sha256,
                last_synced_at: cloud.last_synced_at,
                last_synced_sha256: cloud.last_synced_sha256,
                last_direction: cloud.last_direction,
                in_sync,
            })
        }
    }
}

pub fn cloud_off() -> Result<Option<String>> {
    let mut cfg = load_config();
    let prev = cfg.cloud.take();
    if let Some(ref c) = prev {
        if c.provider == "webdav" {
            if let (Some(url), Some(user)) = (c.webdav_url.as_deref(), c.webdav_user.as_deref()) {
                let _ = clear_webdav_password(url, user);
            }
        }
    }
    save_config(&cfg)?;
    Ok(prev.map(|c| c.provider))
}

// ---------------------------------------------------------------------------
// File & Age Helpers
// ---------------------------------------------------------------------------

fn validate_age_bytes(bytes: &[u8], label: &str) -> Result<()> {
    if !bytes.starts_with(AGE_HEADER) {
        return Err(AppError::crypto(format!(
            "{label} is not a valid age-encrypted vault file (missing age-encryption.org/v1 header)"
        )));
    }
    Ok(())
}

fn push_file_to_target(
    local_bytes: &[u8],
    local_hash: &str,
    target: &Path,
) -> Result<(String, Option<String>)> {
    if target.is_file() {
        if let Ok(remote_bytes) = fs::read(target) {
            if sha256_bytes(&remote_bytes) == local_hash {
                return Ok(("up_to_date".to_string(), None));
            }
        }
    }
    let backup = backup_if_exists(target)?.map(|p| p.display().to_string());
    atomic_write_secure(target, local_bytes, 0o600)?;
    Ok(("pushed".to_string(), backup))
}

fn pull_bytes_to_local(
    remote_bytes: &[u8],
    local_vault: &Path,
    label: &str,
) -> Result<(String, Option<String>, String)> {
    validate_age_bytes(remote_bytes, label)?;
    let remote_hash = sha256_bytes(remote_bytes);
    if local_vault.is_file() {
        if let Ok(local_bytes) = fs::read(local_vault) {
            if sha256_bytes(&local_bytes) == remote_hash {
                return Ok(("up_to_date".to_string(), None, remote_hash));
            }
        }
    }
    let backup = backup_if_exists(local_vault)?.map(|p| p.display().to_string());
    if let Some(parent) = local_vault.parent() {
        ensure_dir_secure(parent)?;
    }
    atomic_write_secure(local_vault, remote_bytes, 0o600)?;
    Ok(("pulled".to_string(), backup, remote_hash))
}

fn sync_local_and_file(local: &Path, remote: &Path) -> Result<(String, Option<String>, String)> {
    let local_exists = local.is_file();
    let remote_exists = remote.is_file();

    if local_exists && !remote_exists {
        let bytes = fs::read(local).map_err(|e| AppError::io("Failed reading local vault", e))?;
        validate_age_bytes(&bytes, "local vault")?;
        atomic_write_secure(remote, &bytes, 0o600)?;
        return Ok(("pushed".to_string(), None, sha256_bytes(&bytes)));
    }
    if !local_exists && remote_exists {
        let bytes = fs::read(remote).map_err(|e| AppError::io("Failed reading remote vault", e))?;
        validate_age_bytes(&bytes, "remote vault")?;
        if let Some(parent) = local.parent() {
            ensure_dir_secure(parent)?;
        }
        atomic_write_secure(local, &bytes, 0o600)?;
        return Ok(("pulled".to_string(), None, sha256_bytes(&bytes)));
    }

    let local_bytes = fs::read(local).map_err(|e| AppError::io("Failed reading local vault", e))?;
    let remote_bytes = fs::read(remote).map_err(|e| AppError::io("Failed reading remote vault", e))?;
    validate_age_bytes(&local_bytes, "local vault")?;
    validate_age_bytes(&remote_bytes, "remote vault")?;

    let local_hash = sha256_bytes(&local_bytes);
    let remote_hash = sha256_bytes(&remote_bytes);
    if local_hash == remote_hash {
        return Ok(("up_to_date".to_string(), None, local_hash));
    }

    let local_mtime = fs::metadata(local)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let remote_mtime = fs::metadata(remote)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH);

    if local_mtime >= remote_mtime {
        let bak = backup_if_exists(remote)?.map(|p| p.display().to_string());
        atomic_write_secure(remote, &local_bytes, 0o600)?;
        Ok(("pushed".to_string(), bak, local_hash))
    } else {
        let bak = backup_if_exists(local)?.map(|p| p.display().to_string());
        atomic_write_secure(local, &remote_bytes, 0o600)?;
        Ok(("pulled".to_string(), bak, remote_hash))
    }
}

fn resolve_icloud_root() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("ALLKEY_ICLOUD_ROOT") {
        if !custom.trim().is_empty() {
            return expand_tilde(&custom);
        }
    }
    let default_path = home_dir()?
        .join("Library")
        .join("Mobile Documents")
        .join("com~apple~CloudDocs");
    if !cfg!(target_os = "macos") && !default_path.is_dir() {
        return Err(AppError::invalid_input(
            "iCloud Drive is natively supported on macOS. On Linux/Windows, use `allkey cloud github`, `allkey cloud webdav` (Jianguoyun/Nextcloud), or `allkey cloud dir <PATH>`.",
        ));
    }
    Ok(default_path)
}

fn paths_equivalent(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn file_sha256(path: &Path) -> Result<String> {
    let bytes = fs::read(path)
        .map_err(|e| AppError::io(&format!("Failed reading {}", path.display()), e))?;
    Ok(sha256_bytes(&bytes))
}

fn validate_no_newlines(val: &str, label: &str) -> Result<()> {
    if val.contains('\n') || val.contains('\r') || val.contains('\0') {
        return Err(AppError::invalid_input(format!(
            "{label} cannot contain newline or NUL characters"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// GitHub Cloud Helpers (gh CLI primary, GITHUB_TOKEN REST API fallback)
// ---------------------------------------------------------------------------

pub fn validate_github_repo_slug(slug: &str) -> Result<()> {
    let parts: Vec<&str> = slug.split('/').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(AppError::invalid_input(format!(
            "Invalid GitHub repo '{slug}'. Expected format: <owner>/<name> (e.g. alice/allkey-vault)"
        )));
    }
    for p in parts {
        if p == "." || p == ".." {
            return Err(AppError::invalid_input(format!("Invalid GitHub repo '{slug}'")));
        }
        if !p
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err(AppError::invalid_input(format!(
                "Invalid characters in GitHub repo '{slug}'"
            )));
        }
    }
    Ok(())
}

fn resolve_or_create_github_repo(
    local_vault: &Path,
    repo_opt: Option<&str>,
) -> Result<(String, String, Option<Zeroizing<String>>)> {
    // Offline testing hook: bind directly to a local bare Git repo without hitting GitHub API
    if let Ok(test_remote) = std::env::var("ALLKEY_CLOUD_GIT_REMOTE") {
        if !test_remote.trim().is_empty() {
            let slug = repo_opt.unwrap_or("test-user/allkey-vault").to_string();
            return Ok((slug, test_remote, None));
        }
    }

    // 1. Prefer authenticated `gh` CLI when available
    if let Some(gh_login) = gh_authenticated_login() {
        let slug = match repo_opt {
            Some(r) => r.to_string(),
            None => format!("{gh_login}/allkey-vault"),
        };
        ensure_private_repo_via_gh(&slug)?;
        let remote_url = gh_repo_clone_url(&slug);
        return Ok((slug, remote_url, None));
    }

    // 2. Fallback: GITHUB_TOKEN / GH_TOKEN from env or unlocked vault
    let token = resolve_github_token_optional(local_vault).ok_or_else(|| {
        AppError::auth(
            "GitHub authentication not found. Install & login with `gh auth login`, export `GITHUB_TOKEN`, or store `GITHUB_TOKEN` in your unlocked vault.",
        )
    })?;

    let login = github_api_login(&token)?;
    let slug = match repo_opt {
        Some(r) => r.to_string(),
        None => format!("{login}/allkey-vault"),
    };
    ensure_private_repo_via_api(&slug, &login, &token)?;
    let remote_url = format!("https://github.com/{slug}.git");
    Ok((slug, remote_url, Some(token)))
}

fn gh_authenticated_login() -> Option<String> {
    let out = clean_command("gh")
        .args(["api", "user", "--jq", ".login"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let login = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if login.is_empty() {
        None
    } else {
        Some(login)
    }
}

fn gh_repo_clone_url(slug: &str) -> String {
    if let Ok(out) = clean_command("gh")
        .args(["config", "get", "git_protocol"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        if out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "ssh" {
            return format!("git@github.com:{slug}.git");
        }
    }
    format!("https://github.com/{slug}.git")
}

fn ensure_private_repo_via_gh(slug: &str) -> Result<()> {
    let view = clean_command("gh")
        .args(["repo", "view", slug, "--json", "isPrivate"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| AppError::command(format!("Failed invoking gh CLI: {e}")))?;

    if view.status.success() {
        let json: serde_json::Value = serde_json::from_slice(&view.stdout)
            .map_err(|e| AppError::command(format!("Failed parsing gh repo view JSON: {e}")))?;
        if json.get("isPrivate").and_then(|v| v.as_bool()) != Some(true) {
            return Err(AppError::new(
                "public_repo_forbidden",
                format!(
                    "Refusing to sync encrypted vault to public GitHub repo '{slug}'. Only private repositories (--private) are allowed."
                ),
            ));
        }
        return Ok(());
    }

    // Repo does not exist yet — create strictly as --private!
    let create = clean_command("gh")
        .args([
            "repo",
            "create",
            slug,
            "--private",
            "--description",
            "Encrypted allkey vault (age ciphertext only)",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| AppError::command(format!("Failed invoking gh repo create: {e}")))?;

    if !create.status.success() {
        return Err(AppError::command(format!(
            "Failed creating private GitHub repo '{slug}': {}",
            String::from_utf8_lossy(&create.stderr).trim()
        )));
    }
    Ok(())
}

fn resolve_github_token_optional(local_vault: &Path) -> Option<Zeroizing<String>> {
    for var in ["GITHUB_TOKEN", "GH_TOKEN"] {
        if let Ok(val) = std::env::var(var) {
            if !val.trim().is_empty() {
                return Some(Zeroizing::new(val.trim().to_string()));
            }
        }
    }
    if local_vault.is_file() {
        if let Ok(pass) = resolve_passphrase(local_vault, false) {
            if let Ok(vault) = load_vault(local_vault, &pass) {
                if let Some(entry) = vault.entries.get("GITHUB_TOKEN") {
                    if entry.kind == EntryKind::Kv {
                        if let Some(val) = entry.value.as_ref() {
                            if !val.trim().is_empty() {
                                return Some(Zeroizing::new(val.trim().to_string()));
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn github_api_request(
    method: &str,
    url: &str,
    token: &str,
    body_json: Option<&str>,
) -> Result<(u16, String)> {
    validate_no_newlines(token, "GITHUB_TOKEN")?;
    let mut cmd = clean_command(curl_bin());
    cmd.args([
        "-sS",
        "-K",
        "-",
        "-X",
        method,
        "-H",
        "Accept: application/vnd.github+json",
        "-H",
        "User-Agent: allkey-cli",
        "-H",
        "X-GitHub-Api-Version: 2022-11-28",
        "--max-time",
        "20",
        "-w",
        "\n%{http_code}",
    ]);
    if let Some(body) = body_json {
        cmd.args(["-H", "Content-Type: application/json", "-d", body]);
    }
    cmd.arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::command(format!("Failed invoking curl for GitHub API: {e}")))?;

    let cfg_line = Zeroizing::new(format!(
        "header = \"Authorization: Bearer {}\"\n",
        curl_escape(token)
    ));
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(cfg_line.as_bytes())
            .map_err(|e| AppError::io("Failed writing auth config to curl stdin", e))?;
    }

    let out = child
        .wait_with_output()
        .map_err(|e| AppError::command(format!("Failed waiting on curl: {e}")))?;
    if !out.status.success() {
        return Err(AppError::command(format!(
            "GitHub API request failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, code_str) = text.rsplit_once('\n').unwrap_or(("", text.trim()));
    let status: u16 = code_str.trim().parse().unwrap_or(0);
    Ok((status, body.to_string()))
}

fn github_api_login(token: &str) -> Result<String> {
    let (status, body) = github_api_request("GET", "https://api.github.com/user", token, None)?;
    if status != 200 {
        return Err(AppError::auth(format!(
            "GitHub API authentication failed (HTTP {status}). Verify your GITHUB_TOKEN."
        )));
    }
    let json: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| AppError::command(format!("Invalid GitHub API JSON: {e}")))?;
    let login = json
        .get("login")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if login.is_empty() {
        return Err(AppError::auth("Could not determine GitHub username from token"));
    }
    Ok(login)
}

fn ensure_private_repo_via_api(slug: &str, login: &str, token: &str) -> Result<()> {
    let url = format!("https://api.github.com/repos/{slug}");
    let (status, body) = github_api_request("GET", &url, token, None)?;
    if status == 200 {
        let json: serde_json::Value = serde_json::from_str(&body)
            .map_err(|e| AppError::command(format!("Invalid GitHub repo JSON: {e}")))?;
        if json.get("private").and_then(|v| v.as_bool()) != Some(true) {
            return Err(AppError::new(
                "public_repo_forbidden",
                format!(
                    "Refusing to sync encrypted vault to public GitHub repo '{slug}'. Only private repositories are allowed."
                ),
            ));
        }
        return Ok(());
    }
    if status != 404 {
        return Err(AppError::command(format!(
            "Failed checking GitHub repo '{slug}' (HTTP {status})"
        )));
    }

    let (owner, name) = slug.split_once('/').unwrap();
    let create_url = if owner.eq_ignore_ascii_case(login) {
        "https://api.github.com/user/repos".to_string()
    } else {
        format!("https://api.github.com/orgs/{owner}/repos")
    };
    let payload = serde_json::json!({
        "name": name,
        "private": true,
        "description": "Encrypted allkey vault (age ciphertext only)",
        "auto_init": false
    })
    .to_string();
    let (c_status, _) = github_api_request("POST", &create_url, token, Some(&payload))?;
    if c_status != 201 {
        return Err(AppError::command(format!(
            "Failed creating private GitHub repo '{slug}' (HTTP {c_status}). Ensure GITHUB_TOKEN has `repo` scope."
        )));
    }
    Ok(())
}

fn apply_git_auth_env(cmd: &mut Command, remote_url: &str, token_opt: Option<&str>) {
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    if let Some(token) = token_opt {
        if remote_url.starts_with("https://github.com/") {
            let raw = Zeroizing::new(format!("x-access-token:{token}"));
            let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(raw.as_bytes()));
            cmd.env("GIT_CONFIG_COUNT", "1");
            cmd.env("GIT_CONFIG_KEY_0", "http.https://github.com/.extraheader");
            cmd.env("GIT_CONFIG_VALUE_0", format!("AUTHORIZATION: basic {}", *encoded));
        }
    }
}

fn prepare_git_clone(repo_dir: &Path, remote_url: &str, token_opt: Option<&str>) -> Result<()> {
    if repo_dir.join(".git").is_dir() {
        let current_remote = clean_command("git")
            .current_dir(repo_dir)
            .args(["remote", "get-url", "origin"])
            .stdin(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());

        if current_remote.as_deref() == Some(remote_url) {
            let mut pull = clean_command("git");
            pull.current_dir(repo_dir)
                .args(["pull", "--rebase", "--autostash"])
                .stdin(Stdio::null());
            apply_git_auth_env(&mut pull, remote_url, token_opt);
            let _ = pull.output();
            return Ok(());
        }
        // Bound to a different remote — remove and re-clone
        let _ = fs::remove_dir_all(repo_dir);
    }

    if let Some(parent) = repo_dir.parent() {
        ensure_dir_secure(parent)?;
    }

    let mut clone = clean_command("git");
    clone.args(["clone", remote_url]).arg(repo_dir).stdin(Stdio::null());
    apply_git_auth_env(&mut clone, remote_url, token_opt);
    let out = clone
        .output()
        .map_err(|e| AppError::command(format!("Failed invoking git clone: {e}")))?;

    if !out.status.success() {
        return Err(AppError::command(format!(
            "git clone failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn ensure_git_repo_defaults(repo_dir: &Path) -> Result<()> {
    let has_name = clean_command("git")
        .current_dir(repo_dir)
        .args(["config", "user.name"])
        .output()
        .map(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty())
        .unwrap_or(false);
    if !has_name {
        let _ = clean_command("git")
            .current_dir(repo_dir)
            .args(["config", "user.name", "allkey-sync"])
            .status();
    }

    let has_email = clean_command("git")
        .current_dir(repo_dir)
        .args(["config", "user.email"])
        .output()
        .map(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty())
        .unwrap_or(false);
    if !has_email {
        let _ = clean_command("git")
            .current_dir(repo_dir)
            .args(["config", "user.email", "allkey-sync@users.noreply.github.com"])
            .status();
    }

    let gitattrs = repo_dir.join(".gitattributes");
    if !gitattrs.is_file() {
        let _ = fs::write(&gitattrs, "vault.age -text binary\n");
    }
    Ok(())
}

fn git_has_unpushed_commits(repo_dir: &Path) -> bool {
    let out = clean_command("git")
        .current_dir(repo_dir)
        .args(["status", "--porcelain=v1", "-b"])
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let s = String::from_utf8_lossy(&o.stdout);
            s.contains("[ahead ")
        }
        _ => false,
    }
}

fn git_commit_and_push(repo_dir: &Path, remote_url: &str, token_opt: Option<&str>) -> Result<()> {
    let mut add_args = vec!["add", "vault.age"];
    if repo_dir.join(".gitattributes").is_file() {
        add_args.push(".gitattributes");
    }
    let add = clean_command("git")
        .current_dir(repo_dir)
        .args(&add_args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| AppError::command(format!("Failed running git add: {e}")))?;
    if !add.status.success() {
        return Err(AppError::command(format!(
            "git add failed: {}",
            String::from_utf8_lossy(&add.stderr).trim()
        )));
    }

    // Only commit if staged changes exist
    let diff_cached = clean_command("git")
        .current_dir(repo_dir)
        .args(["diff", "--cached", "--quiet"])
        .stdin(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if !diff_cached {
        let commit = clean_command("git")
            .current_dir(repo_dir)
            .args(["commit", "-m", "chore(allkey): sync encrypted vault.age"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| AppError::command(format!("Failed running git commit: {e}")))?;
        if !commit.status.success() {
            return Err(AppError::command(format!(
                "git commit failed: {}",
                String::from_utf8_lossy(&commit.stderr).trim()
            )));
        }
    }

    let mut push = clean_command("git");
    push.current_dir(repo_dir)
        .args(["push", "-u", "origin", "HEAD"])
        .stdin(Stdio::null());
    apply_git_auth_env(&mut push, remote_url, token_opt);
    let out = push
        .output()
        .map_err(|e| AppError::command(format!("Failed running git push: {e}")))?;
    if !out.status.success() {
        return Err(AppError::command(format!(
            "git push failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Zero-C-Dependency WebDAV Client (MKCOL / PUT / GET / HEAD via curl -K -)
// ---------------------------------------------------------------------------

pub fn normalize_webdav_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
        return Err(AppError::invalid_input(
            "WebDAV URL must start with https:// or http:// (e.g. https://dav.jianguoyun.com/dav/allkey/vault.age)",
        ));
    }
    validate_no_newlines(trimmed, "WebDAV URL")?;
    if trimmed.ends_with(".age") {
        Ok(trimmed.to_string())
    } else if trimmed.ends_with('/') {
        Ok(format!("{trimmed}vault.age"))
    } else {
        Ok(format!("{trimmed}/vault.age"))
    }
}

pub fn webdav_parent_url(file_url: &str) -> Option<String> {
    let scheme_end = file_url.find("://")? + 3;
    let slash_after_host = file_url[scheme_end..].find('/')? + scheme_end;
    let last_slash = file_url.rfind('/')?;
    if last_slash <= slash_after_host {
        return None;
    }
    Some(file_url[..=last_slash].to_string())
}

fn curl_bin() -> &'static str {
    if cfg!(target_os = "windows") {
        "curl.exe"
    } else {
        "curl"
    }
}

fn curl_escape(val: &str) -> String {
    val.replace('\\', "\\\\").replace('"', "\\\"")
}

fn curl_webdav_auth_config(user: &str, password: &str) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "user = \"{}:{}\"\n",
        curl_escape(user),
        curl_escape(password)
    ))
}

fn webdav_mkcol(dir_url: &str, user: &str, password: &str) -> Result<u16> {
    let mut child = clean_command(curl_bin())
        .args([
            "-sS",
            "-K",
            "-",
            "-X",
            "MKCOL",
            "--max-time",
            "20",
            "-o",
            null_device(),
            "-w",
            "%{http_code}",
            dir_url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::command(format!("Failed invoking curl for WebDAV MKCOL: {e}")))?;

    let cfg = curl_webdav_auth_config(user, password);
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(cfg.as_bytes())
            .map_err(|e| AppError::io("Failed writing WebDAV credentials to curl stdin", e))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| AppError::command(format!("Failed waiting on curl MKCOL: {e}")))?;
    if !out.status.success() {
        return Err(AppError::command(format!(
            "WebDAV MKCOL failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let code: u16 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or(0);
    if code == 401 || code == 403 {
        return Err(AppError::auth(format!(
            "WebDAV authentication failed (HTTP {code}). For Jianguoyun, generate a dedicated App Password in Security settings."
        )));
    }
    Ok(code)
}

fn webdav_ensure_parent_collection(file_url: &str, user: &str, password: &str) -> Result<()> {
    if let Some(parent) = webdav_parent_url(file_url) {
        let code = webdav_mkcol(&parent, user, password)?;
        // 409 Conflict can mean grandparent doesn't exist yet — try one level up then retry parent.
        if code == 409 {
            if let Some(grandparent) = webdav_parent_url(parent.trim_end_matches('/')) {
                let _ = webdav_mkcol(&grandparent, user, password)?;
                let _ = webdav_mkcol(&parent, user, password)?;
            }
        }
    }
    Ok(())
}

fn webdav_put_file(url: &str, user: &str, password: &str, local_vault: &Path) -> Result<()> {
    webdav_ensure_parent_collection(url, user, password)?;

    let mut child = clean_command(curl_bin())
        .args(["-sS", "-K", "-", "-X", "PUT", "--upload-file"])
        .arg(local_vault)
        .args([
            "-H",
            "Content-Type: application/octet-stream",
            "--max-time",
            "30",
            "-o",
            null_device(),
            "-w",
            "%{http_code}",
            url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::command(format!("Failed invoking curl for WebDAV PUT: {e}")))?;

    let cfg = curl_webdav_auth_config(user, password);
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(cfg.as_bytes())
            .map_err(|e| AppError::io("Failed writing WebDAV credentials to curl stdin", e))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| AppError::command(format!("Failed waiting on curl PUT: {e}")))?;
    if !out.status.success() {
        return Err(AppError::command(format!(
            "WebDAV PUT failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let code: u16 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or(0);
    match code {
        200 | 201 | 204 => Ok(()),
        401 | 403 => Err(AppError::auth(format!(
            "WebDAV authentication failed on PUT (HTTP {code}). For Jianguoyun, use an App Password."
        ))),
        _ => Err(AppError::command(format!(
            "WebDAV PUT failed with HTTP status {code}"
        ))),
    }
}

fn webdav_get_bytes(url: &str, user: &str, password: &str) -> Result<Option<Vec<u8>>> {
    let dir = allkey_dir()?;
    ensure_dir_secure(&dir)?;
    let ts = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tmp_path = dir.join(format!(".webdav-pull.{}.{}.tmp", std::process::id(), ts));

    let mut child = clean_command(curl_bin())
        .args(["-sS", "-K", "-", "-X", "GET", "--max-time", "30", "-o"])
        .arg(&tmp_path)
        .args(["-w", "%{http_code}", url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::command(format!("Failed invoking curl for WebDAV GET: {e}")))?;

    let cfg = curl_webdav_auth_config(user, password);
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(cfg.as_bytes())
            .map_err(|e| AppError::io("Failed writing WebDAV credentials to curl stdin", e))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| AppError::command(format!("Failed waiting on curl GET: {e}")))?;
    if !out.status.success() {
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::command(format!(
            "WebDAV GET failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let code: u16 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or(0);
    let res = match code {
        200 => {
            let bytes = fs::read(&tmp_path)
                .map_err(|e| AppError::io("Failed reading downloaded WebDAV file", e))?;
            Ok(Some(bytes))
        }
        404 => Ok(None),
        401 | 403 => Err(AppError::auth(format!(
            "WebDAV authentication failed on GET (HTTP {code}). For Jianguoyun, use an App Password."
        ))),
        _ => Err(AppError::command(format!(
            "WebDAV GET failed with HTTP status {code}"
        ))),
    };
    let _ = fs::remove_file(&tmp_path);
    res
}

fn webdav_remote_is_newer(url: &str, user: &str, password: &str, local_vault: &Path) -> bool {
    let Ok(local_mtime) = fs::metadata(local_vault).and_then(|m| m.modified()) else {
        return false;
    };
    let Ok(mut child) = clean_command(curl_bin())
        .args(["-sS", "-K", "-", "-I", "--max-time", "15", url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let cfg = curl_webdav_auth_config(user, password);
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg.as_bytes());
    }
    let Ok(out) = child.wait_with_output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let headers = String::from_utf8_lossy(&out.stdout);
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("last-modified") {
                if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(v.trim()) {
                    let remote_sys: SystemTime = dt.into();
                    return remote_sys > local_mtime;
                }
            }
        }
    }
    false
}

fn null_device() -> &'static str {
    if cfg!(target_os = "windows") {
        "NUL"
    } else {
        "/dev/null"
    }
}

// ---------------------------------------------------------------------------
// Secure WebDAV Credential Storage (OS Keyring -> 0600 cred file, NEVER config.json)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct WebdavCredFile {
    account: String,
    password_b64: String,
}

fn webdav_account_id(url: &str, user: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    hasher.update(b"\0");
    hasher.update(user.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("webdav-{}", &digest[..16])
}

fn webdav_cred_file_path() -> Result<PathBuf> {
    Ok(allkey_dir()?.join("cloud-webdav.cred"))
}

fn store_webdav_password(url: &str, user: &str, password: &str) -> Result<String> {
    let account = webdav_account_id(url, user);
    let disable_keyring = std::env::var("ALLKEY_DISABLE_KEYRING").ok().as_deref() == Some("1");

    if !disable_keyring {
        #[cfg(target_os = "macos")]
        {
            if store_webdav_macos_keychain(&account, password).is_ok() {
                let _ = secure_wipe_cred_file();
                return Ok("macos-keychain".to_string());
            }
        }
        #[cfg(target_os = "linux")]
        {
            if store_webdav_linux_secret_tool(&account, password).is_ok() {
                let _ = secure_wipe_cred_file();
                return Ok("linux-secret-tool".to_string());
            }
        }
        #[cfg(target_os = "windows")]
        {
            if store_webdav_windows_dpapi(&account, password).is_ok() {
                return Ok("windows-dpapi".to_string());
            }
        }
    }

    // Fallback: dedicated 0600 credential file inside ~/.allkey/ (NEVER config.json)
    let dir = allkey_dir()?;
    ensure_dir_secure(&dir)?;
    let path = webdav_cred_file_path()?;
    let env = WebdavCredFile {
        account,
        password_b64: base64::engine::general_purpose::STANDARD.encode(password.as_bytes()),
    };
    let bytes = Zeroizing::new(
        serde_json::to_vec(&env)
            .map_err(|e| AppError::new("serialize_error", format!("Failed serializing WebDAV cred: {e}")))?,
    );
    atomic_write_secure(&path, &bytes, 0o600)?;
    Ok("cred-file-0600".to_string())
}

fn load_webdav_password(url: &str, user: &str) -> Result<Zeroizing<String>> {
    if let Ok(env_pw) = std::env::var("ALLKEY_WEBDAV_PASSWORD") {
        if !env_pw.is_empty() {
            return Ok(Zeroizing::new(env_pw));
        }
    }

    let account = webdav_account_id(url, user);
    let disable_keyring = std::env::var("ALLKEY_DISABLE_KEYRING").ok().as_deref() == Some("1");

    if !disable_keyring {
        #[cfg(target_os = "macos")]
        {
            if let Ok(Some(pw)) = load_webdav_macos_keychain(&account) {
                return Ok(pw);
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(Some(pw)) = load_webdav_linux_secret_tool(&account) {
                return Ok(pw);
            }
        }
        #[cfg(target_os = "windows")]
        {
            if let Ok(Some(pw)) = load_webdav_windows_dpapi(&account) {
                return Ok(pw);
            }
        }
    }

    let path = webdav_cred_file_path()?;
    if !path.is_file() {
        return Err(AppError::auth(
            "WebDAV password not found in keyring or credential store. Re-run `allkey cloud webdav --url ... --user ...`.",
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path)
            .map_err(|e| AppError::io("Failed reading WebDAV cred metadata", e))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            return Err(AppError::auth(format!(
                "Refusing to read WebDAV credential file {} with insecure permissions {:o} (expected 0600)",
                path.display(),
                mode
            )));
        }
    }

    let raw = Zeroizing::new(
        fs::read_to_string(&path)
            .map_err(|e| AppError::io("Failed reading WebDAV credential file", e))?,
    );
    let cred: WebdavCredFile = serde_json::from_str(&raw)
        .map_err(|_| AppError::auth("Corrupted WebDAV credential file"))?;
    if cred.account != account {
        return Err(AppError::auth(
            "Stored WebDAV credential does not match configured URL/user. Re-run `allkey cloud webdav`.",
        ));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(cred.password_b64.as_bytes())
        .map_err(|_| AppError::auth("Corrupted WebDAV credential payload"))?;
    let mut pw = String::from_utf8(decoded)
        .map_err(|_| AppError::auth("Corrupted WebDAV credential payload"))?;
    let res = Zeroizing::new(pw.clone());
    pw.zeroize();
    Ok(res)
}

fn clear_webdav_password(url: &str, user: &str) -> Result<()> {
    let account = webdav_account_id(url, user);
    #[cfg(target_os = "macos")]
    {
        let _ = clean_command("/usr/bin/security")
            .args([
                "delete-generic-password",
                "-s",
                "allkey-cloud-webdav",
                "-a",
                &account,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = clean_command(crate::session::SECRET_TOOL)
            .args(["clear", "service", "allkey-cloud-webdav", "account", &account])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = account;
    secure_wipe_cred_file()
}

fn secure_wipe_cred_file() -> Result<()> {
    let path = webdav_cred_file_path()?;
    if path.exists() {
        if let Ok(meta) = fs::metadata(&path) {
            let zeros = vec![0u8; meta.len().min(65536) as usize];
            let _ = fs::write(&path, zeros);
        }
        let _ = fs::remove_file(&path);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn store_webdav_macos_keychain(account: &str, password: &str) -> Result<()> {
    let hex_pw = Zeroizing::new(hex::encode(password.as_bytes()));
    let cmd = Zeroizing::new(format!(
        "add-generic-password -U -s allkey-cloud-webdav -a \"{account}\" -X {}\n",
        *hex_pw
    ));
    let mut child = clean_command("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::io("Failed invoking /usr/bin/security", e))?;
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
fn load_webdav_macos_keychain(account: &str) -> Result<Option<Zeroizing<String>>> {
    let out = clean_command("/usr/bin/security")
        .args([
            "find-generic-password",
            "-s",
            "allkey-cloud-webdav",
            "-a",
            account,
            "-w",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| AppError::io("Failed invoking /usr/bin/security", e))?;
    if !out.status.success() {
        return Ok(None);
    }
    crate::session::decode_macos_keychain_output(&out.stdout)
}

#[cfg(target_os = "linux")]
fn store_webdav_linux_secret_tool(account: &str, password: &str) -> Result<()> {
    let mut child = clean_command(crate::session::SECRET_TOOL)
        .args([
            "store",
            "--label=allkey cloud webdav",
            "service",
            "allkey-cloud-webdav",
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
            .write_all(password.as_bytes())
            .map_err(|e| AppError::io("Failed piping WebDAV password to secret-tool", e))?;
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
fn load_webdav_linux_secret_tool(account: &str) -> Result<Option<Zeroizing<String>>> {
    let out = clean_command(crate::session::SECRET_TOOL)
        .args(["lookup", "service", "allkey-cloud-webdav", "account", account])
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

#[cfg(target_os = "windows")]
fn store_webdav_windows_dpapi(account: &str, password: &str) -> Result<()> {
    let dir = allkey_dir()?;
    ensure_dir_secure(&dir)?;
    let path = webdav_cred_file_path()?;
    let script = "$pw = [Console]::In.ReadToEnd(); \
        $sec = ConvertTo-SecureString -String $pw -AsPlainText -Force; \
        ConvertFrom-SecureString -SecureString $sec";
    let mut child = clean_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::io("Failed invoking PowerShell DPAPI", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(password.as_bytes())
            .map_err(|e| AppError::io("Failed writing to PowerShell stdin", e))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| AppError::io("Failed waiting on PowerShell", e))?;
    if !out.status.success() {
        return Err(AppError::command("PowerShell DPAPI failed"));
    }
    let blob = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if blob.is_empty() {
        return Err(AppError::command("Empty DPAPI blob"));
    }
    let env = WebdavCredFile {
        account: account.to_string(),
        password_b64: format!("dpapi:{blob}"),
    };
    let bytes = serde_json::to_vec(&env)
        .map_err(|e| AppError::new("serialize_error", format!("Failed serializing DPAPI cred: {e}")))?;
    atomic_write_secure(&path, &bytes, 0o600)
}

#[cfg(target_os = "windows")]
fn load_webdav_windows_dpapi(account: &str) -> Result<Option<Zeroizing<String>>> {
    let path = webdav_cred_file_path()?;
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| AppError::io("Failed reading DPAPI cred file", e))?;
    let cred: WebdavCredFile = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    if cred.account != account {
        return Ok(None);
    }
    let Some(blob) = cred.password_b64.strip_prefix("dpapi:") else {
        return Ok(None);
    };
    let script = "$blob = [Console]::In.ReadToEnd().Trim(); \
        $sec = ConvertTo-SecureString -String $blob; \
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec); \
        try { [Console]::Out.Write([Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)) } \
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }";
    let mut child = clean_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::io("Failed invoking PowerShell DPAPI", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(blob.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| AppError::io("Failed waiting on PowerShell", e))?;
    if !out.status.success() {
        return Ok(None);
    }
    let pw = String::from_utf8(out.stdout)
        .map_err(|_| AppError::auth("Invalid UTF-8 returned from DPAPI"))?;
    if pw.is_empty() {
        return Ok(None);
    }
    Ok(Some(Zeroizing::new(pw)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_webdav_url_and_parent() {
        assert_eq!(
            normalize_webdav_url("https://dav.jianguoyun.com/dav/allkey").unwrap(),
            "https://dav.jianguoyun.com/dav/allkey/vault.age"
        );
        assert_eq!(
            normalize_webdav_url("https://dav.jianguoyun.com/dav/allkey/").unwrap(),
            "https://dav.jianguoyun.com/dav/allkey/vault.age"
        );
        assert_eq!(
            normalize_webdav_url("https://dav.jianguoyun.com/dav/allkey/vault.age").unwrap(),
            "https://dav.jianguoyun.com/dav/allkey/vault.age"
        );
        assert_eq!(
            webdav_parent_url("https://dav.jianguoyun.com/dav/allkey/vault.age").as_deref(),
            Some("https://dav.jianguoyun.com/dav/allkey/")
        );
        assert!(normalize_webdav_url("ftp://example.com/vault.age").is_err());
    }

    #[test]
    fn test_validate_github_repo_slug() {
        assert!(validate_github_repo_slug("jqlong17/allkey-vault").is_ok());
        assert!(validate_github_repo_slug("my_org/vault.2026").is_ok());
        assert!(validate_github_repo_slug("onlyone").is_err());
        assert!(validate_github_repo_slug("a/b/c").is_err());
        assert!(validate_github_repo_slug("../evil").is_err());
    }
}

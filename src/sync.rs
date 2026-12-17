use crate::error::{AppError, Result};
use crate::paths::{allkey_dir, atomic_write_secure, backup_if_exists, ensure_dir_secure, expand_tilde_path};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::SystemTime;

#[derive(Debug, Clone, Serialize)]
pub struct SyncReport {
    pub backend: String,
    pub direction: String, // "pushed" | "pulled" | "up_to_date"
    pub local_path: String,
    pub remote_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
    pub sha256: String,
}

pub fn sync_dir(local_vault: &Path, sync_dir_path: &Path) -> Result<SyncReport> {
    let dir = expand_tilde_path(sync_dir_path)?;
    if !dir.exists() {
        fs::create_dir_all(&dir)
            .map_err(|e| AppError::io(&format!("Failed creating sync dir {}", dir.display()), e))?;
    }
    let remote_vault = dir.join("vault.age");
    sync_two_files("dir", local_vault, &remote_vault)
}

pub fn sync_git(local_vault: &Path, git_target: &str) -> Result<SyncReport> {
    let target_path = Path::new(git_target);
    let repo_dir: PathBuf = if target_path.join(".git").is_dir() {
        target_path.to_path_buf()
    } else {
        let mut hasher = Sha256::new();
        hasher.update(git_target.as_bytes());
        let id = hex::encode(hasher.finalize());
        let dir = allkey_dir()?.join("sync-git").join(&id[..12]);
        if !dir.join(".git").is_dir() {
            if let Some(parent) = dir.parent() {
                ensure_dir_secure(parent)?;
            }
            let status = Command::new("git")
                .args(["clone", git_target])
                .arg(&dir)
                .stdin(Stdio::null())
                .output()
                .map_err(|e| AppError::command(format!("Failed running git clone: {e}")))?;
            if !status.status.success() {
                return Err(AppError::command(format!(
                    "git clone failed: {}",
                    String::from_utf8_lossy(&status.stderr).trim()
                )));
            }
        }
        dir
    };

    // Pull latest if an origin remote exists
    let has_remote = Command::new("git")
        .current_dir(&repo_dir)
        .args(["remote"])
        .output()
        .map(|o| !String::from_utf8_lossy(&o.stdout).trim().is_empty())
        .unwrap_or(false);

    if has_remote {
        let _ = Command::new("git")
            .current_dir(&repo_dir)
            .args(["pull", "--rebase", "--autostash"])
            .stdin(Stdio::null())
            .output();
    }

    let remote_vault = repo_dir.join("vault.age");
    let mut report = sync_two_files("git", local_vault, &remote_vault)?;
    report.remote_path = format!("{git_target} -> {}", remote_vault.display());

    if report.direction == "pushed" {
        let add_ok = Command::new("git")
            .current_dir(&repo_dir)
            .args(["add", "vault.age"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !add_ok {
            return Err(AppError::command("git add vault.age failed"));
        }
        let _ = Command::new("git")
            .current_dir(&repo_dir)
            .args(["commit", "-m", "chore(allkey): sync encrypted vault.age"])
            .status();
        if has_remote {
            let push = Command::new("git")
                .current_dir(&repo_dir)
                .args(["push"])
                .stdin(Stdio::null())
                .output()
                .map_err(|e| AppError::command(format!("Failed running git push: {e}")))?;
            if !push.status.success() {
                return Err(AppError::command(format!(
                    "git push failed: {}",
                    String::from_utf8_lossy(&push.stderr).trim()
                )));
            }
        }
    }

    Ok(report)
}

pub fn sync_ssh(local_vault: &Path, ssh_spec: &str) -> Result<SyncReport> {
    let (host, remote_path) = ssh_spec.split_once(':').ok_or_else(|| {
        AppError::invalid_input("SSH sync target must be formatted as user@host:/path/to/vault.age")
    })?;
    let remote_file = if remote_path.ends_with('/') {
        format!("{remote_path}vault.age")
    } else {
        remote_path.to_string()
    };

    // Query remote mtime & sha256 safely (file is already age-encrypted ciphertext)
    let probe_cmd = format!(
        "if [ -f '{f}' ]; then stat -c '%Y' '{f}' 2>/dev/null || stat -f '%m' '{f}'; else echo MISSING; fi",
        f = remote_file.replace('\'', "'\\''")
    );
    let out = Command::new("ssh")
        .args([host, &probe_cmd])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| AppError::command(format!("Failed invoking ssh: {e}")))?;
    if !out.status.success() {
        return Err(AppError::command(format!(
            "ssh probe failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let remote_probe = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let local_exists = local_vault.is_file();

    if remote_probe == "MISSING" {
        if !local_exists {
            return Err(AppError::not_found(
                "Neither local nor remote vault.age exists",
            ));
        }
        scp_push(local_vault, host, &remote_file)?;
        return Ok(SyncReport {
            backend: "ssh".to_string(),
            direction: "pushed".to_string(),
            local_path: local_vault.display().to_string(),
            remote_path: format!("{host}:{remote_file}"),
            backup: None,
            sha256: file_sha256(local_vault)?,
        });
    }

    let remote_mtime: u64 = remote_probe.parse().unwrap_or(0);
    let local_mtime: u64 = if local_exists {
        file_mtime_secs(local_vault).unwrap_or(0)
    } else {
        0
    };

    if !local_exists || remote_mtime > local_mtime {
        let backup = backup_if_exists(local_vault)?.map(|p| p.display().to_string());
        if let Some(parent) = local_vault.parent() {
            ensure_dir_secure(parent)?;
        }
        scp_pull(host, &remote_file, local_vault)?;
        Ok(SyncReport {
            backend: "ssh".to_string(),
            direction: "pulled".to_string(),
            local_path: local_vault.display().to_string(),
            remote_path: format!("{host}:{remote_file}"),
            backup,
            sha256: file_sha256(local_vault)?,
        })
    } else if local_mtime > remote_mtime {
        // Backup remote file before overwriting
        let backup_cmd = format!(
            "cp -p '{f}' '{f}.bak.$(date +%Y%m%d%H%M%S)'",
            f = remote_file.replace('\'', "'\\''")
        );
        let _ = Command::new("ssh")
            .args([host, &backup_cmd])
            .stdin(Stdio::null())
            .status();
        scp_push(local_vault, host, &remote_file)?;
        Ok(SyncReport {
            backend: "ssh".to_string(),
            direction: "pushed".to_string(),
            local_path: local_vault.display().to_string(),
            remote_path: format!("{host}:{remote_file}"),
            backup: Some(format!("{host}:{remote_file}.bak.<timestamp>")),
            sha256: file_sha256(local_vault)?,
        })
    } else {
        Ok(SyncReport {
            backend: "ssh".to_string(),
            direction: "up_to_date".to_string(),
            local_path: local_vault.display().to_string(),
            remote_path: format!("{host}:{remote_file}"),
            backup: None,
            sha256: file_sha256(local_vault)?,
        })
    }
}

fn scp_push(local: &Path, host: &str, remote_file: &str) -> Result<()> {
    let out = Command::new("scp")
        .arg("-p")
        .arg(local)
        .arg(format!("{host}:{remote_file}"))
        .stdin(Stdio::null())
        .output()
        .map_err(|e| AppError::command(format!("Failed invoking scp: {e}")))?;
    if !out.status.success() {
        return Err(AppError::command(format!(
            "scp push failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn scp_pull(host: &str, remote_file: &str, local: &Path) -> Result<()> {
    let out = Command::new("scp")
        .arg("-p")
        .arg(format!("{host}:{remote_file}"))
        .arg(local)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| AppError::command(format!("Failed invoking scp: {e}")))?;
    if !out.status.success() {
        return Err(AppError::command(format!(
            "scp pull failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    #[cfg(unix)]
    {
        let _ = crate::paths::set_permissions(local, 0o600);
    }
    Ok(())
}

fn sync_two_files(backend: &str, local: &Path, remote: &Path) -> Result<SyncReport> {
    let local_exists = local.is_file();
    let remote_exists = remote.is_file();

    if !local_exists && !remote_exists {
        return Err(AppError::not_found(
            "Neither local nor remote vault.age exists. Run `allkey init` first.",
        ));
    }

    if local_exists && !remote_exists {
        let bytes = fs::read(local)
            .map_err(|e| AppError::io("Failed reading local vault", e))?;
        atomic_write_secure(remote, &bytes, 0o600)?;
        return Ok(SyncReport {
            backend: backend.to_string(),
            direction: "pushed".to_string(),
            local_path: local.display().to_string(),
            remote_path: remote.display().to_string(),
            backup: None,
            sha256: sha256_bytes(&bytes),
        });
    }

    if !local_exists && remote_exists {
        let bytes = fs::read(remote)
            .map_err(|e| AppError::io("Failed reading remote vault", e))?;
        atomic_write_secure(local, &bytes, 0o600)?;
        return Ok(SyncReport {
            backend: backend.to_string(),
            direction: "pulled".to_string(),
            local_path: local.display().to_string(),
            remote_path: remote.display().to_string(),
            backup: None,
            sha256: sha256_bytes(&bytes),
        });
    }

    let local_bytes = fs::read(local)
        .map_err(|e| AppError::io("Failed reading local vault", e))?;
    let remote_bytes = fs::read(remote)
        .map_err(|e| AppError::io("Failed reading remote vault", e))?;

    let local_hash = sha256_bytes(&local_bytes);
    let remote_hash = sha256_bytes(&remote_bytes);

    if local_hash == remote_hash {
        return Ok(SyncReport {
            backend: backend.to_string(),
            direction: "up_to_date".to_string(),
            local_path: local.display().to_string(),
            remote_path: remote.display().to_string(),
            backup: None,
            sha256: local_hash,
        });
    }

    let local_mtime = fs::metadata(local)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let remote_mtime = fs::metadata(remote)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH);

    if local_mtime >= remote_mtime {
        let backup = backup_if_exists(remote)?.map(|p| p.display().to_string());
        atomic_write_secure(remote, &local_bytes, 0o600)?;
        Ok(SyncReport {
            backend: backend.to_string(),
            direction: "pushed".to_string(),
            local_path: local.display().to_string(),
            remote_path: remote.display().to_string(),
            backup,
            sha256: local_hash,
        })
    } else {
        let backup = backup_if_exists(local)?.map(|p| p.display().to_string());
        atomic_write_secure(local, &remote_bytes, 0o600)?;
        Ok(SyncReport {
            backend: backend.to_string(),
            direction: "pulled".to_string(),
            local_path: local.display().to_string(),
            remote_path: remote.display().to_string(),
            backup,
            sha256: remote_hash,
        })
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

fn file_mtime_secs(path: &Path) -> Option<u64> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

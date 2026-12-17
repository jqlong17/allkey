use crate::error::{AppError, Result};
use crate::paths::{expand_tilde_path, home_dir};
use crate::vault::{VaultData, VaultEntry};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize)]
pub struct ImportedItem {
    pub entry_name: String,
    pub kind: String,
    pub preset: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportReport {
    pub preset: String,
    pub imported: Vec<ImportedItem>,
}

pub fn import_target(
    vault: &mut VaultData,
    target: &str,
    file_override: Option<&Path>,
) -> Result<ImportReport> {
    let target_lower = target.to_ascii_lowercase();
    let imported = match target_lower.as_str() {
        "ssh" => import_ssh(vault, file_override)?,
        "github" => import_github(vault, file_override)?,
        "npm" => import_npm(vault, file_override)?,
        "pypi" => import_pypi(vault, file_override)?,
        "wireguard" | "vpn" => import_wireguard(vault, file_override)?,
        "apple-dev" | "apple" => import_apple_dev(vault, file_override)?,
        "proxy" => import_proxy(vault, file_override)?,
        _ => {
            return Err(AppError::invalid_input(format!(
                "Unsupported import target '{target}'. Supported: ssh, github, npm, pypi, wireguard, apple-dev, proxy"
            )))
        }
    };

    if imported.is_empty() {
        return Err(AppError::not_found(format!(
            "No importable credentials found for '{target}'"
        )));
    }

    Ok(ImportReport {
        preset: normalize_preset_name(&target_lower).to_string(),
        imported,
    })
}

fn normalize_preset_name(target: &str) -> &str {
    match target {
        "wireguard" => "vpn",
        "npm" | "pypi" => "pkg",
        "apple" => "apple-dev",
        other => other,
    }
}

fn import_ssh(vault: &mut VaultData, file_override: Option<&Path>) -> Result<Vec<ImportedItem>> {
    let mut results = Vec::new();

    if let Some(custom) = file_override {
        let path = expand_tilde_path(custom)?;
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| AppError::invalid_input("Invalid SSH file path"))?
            .to_string();
        let entry_name = format!("SSH_{}", sanitize_entry_suffix(&fname));
        let mode = if fname.ends_with(".pub") { 0o644 } else { 0o600 };
        let target = format!("~/.ssh/{fname}");
        store_file_entry(
            vault,
            &entry_name,
            &path,
            Some(fname),
            Some(target.clone()),
            Some(mode),
            "ssh",
            Some("Imported SSH file".to_string()),
        )?;
        results.push(ImportedItem {
            entry_name,
            kind: "file".to_string(),
            preset: "ssh".to_string(),
            source: path.display().to_string(),
            target_path: Some(target),
        });
        return Ok(results);
    }

    let home = home_dir()?;
    let candidates = [
        ("SSH_ID_ED25519", home.join(".ssh/id_ed25519"), "id_ed25519", "~/.ssh/id_ed25519", 0o600, "SSH ed25519 private key"),
        ("SSH_ID_ED25519_PUB", home.join(".ssh/id_ed25519.pub"), "id_ed25519.pub", "~/.ssh/id_ed25519.pub", 0o644, "SSH ed25519 public key"),
        ("SSH_CONFIG", home.join(".ssh/config"), "config", "~/.ssh/config", 0o600, "SSH client config"),
    ];

    for (name, path, fname, target, mode, note) in candidates {
        if path.is_file() {
            store_file_entry(
                vault,
                name,
                &path,
                Some(fname.to_string()),
                Some(target.to_string()),
                Some(mode),
                "ssh",
                Some(note.to_string()),
            )?;
            results.push(ImportedItem {
                entry_name: name.to_string(),
                kind: "file".to_string(),
                preset: "ssh".to_string(),
                source: path.display().to_string(),
                target_path: Some(target.to_string()),
            });
        }
    }

    Ok(results)
}

fn import_github(vault: &mut VaultData, file_override: Option<&Path>) -> Result<Vec<ImportedItem>> {
    let mut results = Vec::new();
    let cred_path = match file_override {
        Some(p) => expand_tilde_path(p)?,
        None => home_dir()?.join(".git-credentials"),
    };

    if cred_path.is_file() {
        let content = Zeroizing::new(
            fs::read_to_string(&cred_path)
                .map_err(|e| AppError::io(&format!("Failed reading {}", cred_path.display()), e))?,
        );
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((user, token)) = parse_github_credential_line(trimmed) {
                vault.entries.insert(
                    "GITHUB_TOKEN".to_string(),
                    VaultEntry::new_kv(
                        token,
                        Some("github".to_string()),
                        Some("GitHub personal access token imported from .git-credentials".to_string()),
                    ),
                );
                results.push(ImportedItem {
                    entry_name: "GITHUB_TOKEN".to_string(),
                    kind: "kv".to_string(),
                    preset: "github".to_string(),
                    source: cred_path.display().to_string(),
                    target_path: None,
                });
                if !user.is_empty() && user != "x-access-token" {
                    vault.entries.insert(
                        "GITHUB_USERNAME".to_string(),
                        VaultEntry::new_kv(
                            user,
                            Some("github".to_string()),
                            Some("GitHub username imported from .git-credentials".to_string()),
                        ),
                    );
                    results.push(ImportedItem {
                        entry_name: "GITHUB_USERNAME".to_string(),
                        kind: "kv".to_string(),
                        preset: "github".to_string(),
                        source: cred_path.display().to_string(),
                        target_path: None,
                    });
                }
                return Ok(results);
            }
        }
    }

    // Fallback: try `gh auth token` if installed and no file override was given
    if file_override.is_none() {
        if let Ok(out) = Command::new("gh").args(["auth", "token"]).output() {
            if out.status.success() {
                let token = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !token.is_empty() {
                    vault.entries.insert(
                        "GITHUB_TOKEN".to_string(),
                        VaultEntry::new_kv(
                            token,
                            Some("github".to_string()),
                            Some("GitHub token imported via gh CLI".to_string()),
                        ),
                    );
                    results.push(ImportedItem {
                        entry_name: "GITHUB_TOKEN".to_string(),
                        kind: "kv".to_string(),
                        preset: "github".to_string(),
                        source: "gh auth token".to_string(),
                        target_path: None,
                    });
                }
            }
        }
    }

    Ok(results)
}

fn parse_github_credential_line(line: &str) -> Option<(String, String)> {
    // Format: https://user:token@github.com
    let rest = line
        .strip_prefix("https://")
        .or_else(|| line.strip_prefix("http://"))?;
    let (auth, host) = rest.split_once('@')?;
    let host_clean = host.split('/').next().unwrap_or(host);
    if !host_clean.eq_ignore_ascii_case("github.com") {
        return None;
    }
    let (user, token) = auth.split_once(':')?;
    if token.is_empty() {
        return None;
    }
    Some((user.to_string(), token.to_string()))
}

fn import_npm(vault: &mut VaultData, file_override: Option<&Path>) -> Result<Vec<ImportedItem>> {
    let path = match file_override {
        Some(p) => expand_tilde_path(p)?,
        None => home_dir()?.join(".npmrc"),
    };
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let content = Zeroizing::new(
        fs::read_to_string(&path)
            .map_err(|e| AppError::io(&format!("Failed reading {}", path.display()), e))?,
    );
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(idx) = trimmed.find("_authToken=") {
            let token = trimmed[idx + "_authToken=".len()..].trim().trim_matches('"');
            if !token.is_empty() {
                vault.entries.insert(
                    "NPM_TOKEN".to_string(),
                    VaultEntry::new_kv(
                        token.to_string(),
                        Some("pkg".to_string()),
                        Some("npm registry auth token imported from .npmrc".to_string()),
                    ),
                );
                return Ok(vec![ImportedItem {
                    entry_name: "NPM_TOKEN".to_string(),
                    kind: "kv".to_string(),
                    preset: "pkg".to_string(),
                    source: path.display().to_string(),
                    target_path: None,
                }]);
            }
        }
    }
    Ok(Vec::new())
}

fn import_pypi(vault: &mut VaultData, file_override: Option<&Path>) -> Result<Vec<ImportedItem>> {
    let path = match file_override {
        Some(p) => expand_tilde_path(p)?,
        None => home_dir()?.join(".pypirc"),
    };
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let content = Zeroizing::new(
        fs::read_to_string(&path)
            .map_err(|e| AppError::io(&format!("Failed reading {}", path.display()), e))?,
    );
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("password") {
                let token = v.trim();
                if !token.is_empty() {
                    vault.entries.insert(
                        "PYPI_TOKEN".to_string(),
                        VaultEntry::new_kv(
                            token.to_string(),
                            Some("pkg".to_string()),
                            Some("PyPI API token imported from .pypirc".to_string()),
                        ),
                    );
                    return Ok(vec![ImportedItem {
                        entry_name: "PYPI_TOKEN".to_string(),
                        kind: "kv".to_string(),
                        preset: "pkg".to_string(),
                        source: path.display().to_string(),
                        target_path: None,
                    }]);
                }
            }
        }
    }
    Ok(Vec::new())
}

fn import_wireguard(vault: &mut VaultData, file_override: Option<&Path>) -> Result<Vec<ImportedItem>> {
    let mut files: Vec<PathBuf> = Vec::new();
    if let Some(p) = file_override {
        files.push(expand_tilde_path(p)?);
    } else {
        let home = home_dir()?;
        for dir in [home.join(".config/wireguard"), home.join("wireguard-configs")] {
            if let Ok(entries) = fs::read_dir(&dir) {
                for e in entries.flatten() {
                    let p = e.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("conf") {
                        files.push(p);
                    }
                }
            }
        }
    }
    files.sort();

    let mut results = Vec::new();
    for path in files {
        if !path.is_file() {
            continue;
        }
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("wg0.conf")
            .to_string();
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("wg0");
        let entry_name = format!("WG_{}", sanitize_entry_suffix(stem));
        let target = format!("~/.config/wireguard/{fname}");
        store_file_entry(
            vault,
            &entry_name,
            &path,
            Some(fname),
            Some(target.clone()),
            Some(0o600),
            "vpn",
            Some("WireGuard tunnel configuration".to_string()),
        )?;
        results.push(ImportedItem {
            entry_name,
            kind: "file".to_string(),
            preset: "vpn".to_string(),
            source: path.display().to_string(),
            target_path: Some(target),
        });
    }
    Ok(results)
}

fn import_apple_dev(vault: &mut VaultData, file_override: Option<&Path>) -> Result<Vec<ImportedItem>> {
    let mut files: Vec<PathBuf> = Vec::new();
    if let Some(p) = file_override {
        files.push(expand_tilde_path(p)?);
    } else {
        let home = home_dir()?;
        for dir in [
            home.join(".appstoreconnect/private_keys"),
            home.join(".private_keys"),
        ] {
            if let Ok(entries) = fs::read_dir(&dir) {
                for e in entries.flatten() {
                    let p = e.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("p8") {
                        files.push(p);
                    }
                }
            }
        }
    }
    files.sort();

    let mut results = Vec::new();
    for path in files {
        if !path.is_file() {
            continue;
        }
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("AuthKey.p8")
            .to_string();
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("AUTHKEY");
        let entry_name = format!("ASC_P8_{}", sanitize_entry_suffix(stem));
        let target = format!("~/.appstoreconnect/private_keys/{fname}");
        store_file_entry(
            vault,
            &entry_name,
            &path,
            Some(fname),
            Some(target.clone()),
            Some(0o600),
            "apple-dev",
            Some("App Store Connect .p8 private key".to_string()),
        )?;
        results.push(ImportedItem {
            entry_name,
            kind: "file".to_string(),
            preset: "apple-dev".to_string(),
            source: path.display().to_string(),
            target_path: Some(target),
        });
    }
    Ok(results)
}

fn import_proxy(vault: &mut VaultData, file_override: Option<&Path>) -> Result<Vec<ImportedItem>> {
    let path = match file_override {
        Some(p) => expand_tilde_path(p)?,
        None => home_dir()?.join(".config/mihomo/config.yaml"),
    };
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let target = "~/.config/mihomo/config.yaml".to_string();
    store_file_entry(
        vault,
        "MIHOMO_CONFIG_YAML",
        &path,
        Some("config.yaml".to_string()),
        Some(target.clone()),
        Some(0o600),
        "proxy",
        Some("Clash/Mihomo configuration file".to_string()),
    )?;
    Ok(vec![ImportedItem {
        entry_name: "MIHOMO_CONFIG_YAML".to_string(),
        kind: "file".to_string(),
        preset: "proxy".to_string(),
        source: path.display().to_string(),
        target_path: Some(target),
    }])
}

#[allow(clippy::too_many_arguments)]
fn store_file_entry(
    vault: &mut VaultData,
    entry_name: &str,
    source_path: &Path,
    filename: Option<String>,
    target_path: Option<String>,
    mode: Option<u32>,
    preset: &str,
    note: Option<String>,
) -> Result<()> {
    let raw = Zeroizing::new(
        fs::read(source_path)
            .map_err(|e| AppError::io(&format!("Failed reading {}", source_path.display()), e))?,
    );
    let entry = VaultEntry::new_file(
        &raw,
        filename,
        target_path,
        mode,
        Some(preset.to_string()),
        note,
    );
    vault.entries.insert(entry_name.to_string(), entry);
    Ok(())
}

fn sanitize_entry_suffix(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    out.trim_matches('_').to_string()
}

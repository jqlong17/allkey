use crate::error::{AppError, Result};
use crate::paths::{
    atomic_write_secure, backup_if_exists, current_os_name, ensure_dir_secure, expand_tilde,
    home_dir,
};
use crate::vault::{EntryKind, VaultData, VaultEntry};
use serde::Serialize;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyAuthMode {
    DryRun,
    CiApproved,
    InteractiveTtyRequired,
}

/// Returns true only when BOTH stdin and stderr are attached to a real interactive terminal.
pub fn is_interactive_tty() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

/// Enforce human TTY confirmation guard on `allkey apply` so non-interactive AI agent subprocesses
/// cannot secretly materialize decrypted credentials to disk.
pub fn verify_apply_authorization(
    dry_run: bool,
    yes: bool,
    is_tty: bool,
    has_env_passphrase: bool,
) -> Result<ApplyAuthMode> {
    if dry_run {
        return Ok(ApplyAuthMode::DryRun);
    }

    if yes {
        if has_env_passphrase {
            return Ok(ApplyAuthMode::CiApproved);
        }
        return Err(AppError::new(
            "tty_confirmation_required",
            "Refusing `allkey apply --yes` without `ALLKEY_PASSPHRASE`: non-interactive `--yes` is only permitted \
             in controlled unattended CI when `ALLKEY_PASSPHRASE` is explicitly provided. \
             Run `allkey apply` in a real interactive terminal and confirm with 'y', or preview with `--dry-run`.",
        ));
    }

    if is_tty {
        Ok(ApplyAuthMode::InteractiveTtyRequired)
    } else {
        Err(AppError::new(
            "tty_confirmation_required",
            "Refusing to write decrypted credentials to disk in a non-interactive environment (stdin/stderr is not a TTY). \
             Run `allkey apply` in a real interactive terminal and confirm with 'y', preview safely with `allkey apply --dry-run`, \
             or in controlled CI set `ALLKEY_PASSPHRASE` and pass `--yes`.",
        ))
    }
}

/// Prompt a real human on stderr/stdin to explicitly confirm writing plaintext credentials to disk.
pub fn confirm_apply_interactive(preset: &str, preview: &ApplyReport) -> Result<()> {
    let mut stderr = io::stderr();
    writeln!(
        stderr,
        "WARNING: `allkey apply {preset}` will write decrypted credential(s) to disk ({} action(s)):",
        preview.actions.len()
    )
    .map_err(|e| AppError::io("Failed writing confirmation prompt", e))?;
    for act in &preview.actions {
        let perm = act
            .mode
            .as_deref()
            .map(|m| format!(" (mode {m})"))
            .unwrap_or_default();
        writeln!(stderr, "  - [{}] {} -> {}{}", act.preset, act.action, act.target, perm)
            .map_err(|e| AppError::io("Failed writing confirmation prompt", e))?;
    }
    write!(stderr, "Proceed with writing credentials to disk? [y/N]: ")
        .map_err(|e| AppError::io("Failed writing confirmation prompt", e))?;
    stderr
        .flush()
        .map_err(|e| AppError::io("Failed flushing confirmation prompt", e))?;

    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| AppError::io("Failed reading confirmation from terminal", e))?;

    if matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        Err(AppError::new(
            "aborted",
            "Apply cancelled: human confirmation was not granted.",
        ))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyAction {
    pub preset: String,
    pub action: String,
    pub target: String,
    pub status: String, // "applied" | "dry_run" | "skipped" | "warning"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyReport {
    pub os: String,
    pub dry_run: bool,
    pub requested: String,
    pub actions: Vec<ApplyAction>,
}

const ALL_PRESET_ORDER: &[&str] = &[
    "proxy",
    "vpn",
    "ssh",
    "ai",
    "github",
    "cloudflare",
    "email",
    "pkg",
    "apple-dev",
];

pub fn apply_presets(vault: &VaultData, target: &str, dry_run: bool) -> Result<ApplyReport> {
    let lower = target.to_ascii_lowercase();
    let targets: Vec<&str> = if lower == "all" {
        ALL_PRESET_ORDER.to_vec()
    } else if ALL_PRESET_ORDER.contains(&lower.as_str()) {
        vec![match lower.as_str() {
            "proxy" => "proxy",
            "vpn" => "vpn",
            "ssh" => "ssh",
            "ai" => "ai",
            "github" => "github",
            "cloudflare" => "cloudflare",
            "email" => "email",
            "pkg" => "pkg",
            "apple-dev" => "apple-dev",
            _ => unreachable!(),
        }]
    } else {
        return Err(AppError::invalid_input(format!(
            "Unknown preset '{target}'. Available: all, {}",
            ALL_PRESET_ORDER.join(", ")
        )));
    };

    let mut actions = Vec::new();
    for preset in targets {
        match preset {
            "proxy" => apply_proxy(vault, dry_run, &mut actions)?,
            "vpn" => apply_vpn(vault, dry_run, &mut actions)?,
            "ssh" => apply_ssh(vault, dry_run, &mut actions)?,
            "ai" => apply_env_preset(vault, "ai", "~/.config/allkey/ai.env", dry_run, &mut actions)?,
            "github" => apply_github(vault, dry_run, &mut actions)?,
            "cloudflare" => apply_env_preset(
                vault,
                "cloudflare",
                "~/.config/cloudflare/env",
                dry_run,
                &mut actions,
            )?,
            "email" => apply_env_preset(
                vault,
                "email",
                "~/.config/allkey/email.env",
                dry_run,
                &mut actions,
            )?,
            "pkg" => apply_pkg(vault, dry_run, &mut actions)?,
            "apple-dev" => apply_apple_dev(vault, dry_run, &mut actions)?,
            _ => {}
        }
    }

    Ok(ApplyReport {
        os: current_os_name().to_string(),
        dry_run,
        requested: lower,
        actions,
    })
}

fn apply_proxy(vault: &VaultData, dry_run: bool, actions: &mut Vec<ApplyAction>) -> Result<()> {
    let mut restored_config = false;
    for (name, entry) in entries_for_preset(vault, "proxy") {
        if entry.kind == EntryKind::File {
            let target = entry
                .target_path
                .clone()
                .unwrap_or_else(|| "~/.config/mihomo/config.yaml".to_string());
            let mode = entry.mode.unwrap_or(0o600);
            let raw = entry.decode_file_bytes()?;
            let dest = expand_tilde(&target)?;
            let action = write_restored_file("proxy", &dest, &raw, mode, dry_run, Some(format!("Restored file entry {name}")))?;
            actions.push(action);
            restored_config = true;
        }
    }

    if !restored_config {
        if let Some(sub_url) = get_kv(vault, "CLASH_SUB_URL") {
            let dest = expand_tilde("~/.config/mihomo/config.yaml")?;
            if dry_run {
                actions.push(ApplyAction {
                    preset: "proxy".to_string(),
                    action: "fetch_subscription".to_string(),
                    target: dest.display().to_string(),
                    status: "dry_run".to_string(),
                    backup: dest.exists().then(|| format!("{}.bak.<timestamp>", dest.display())),
                    mode: Some("0600".to_string()),
                    detail: Some("Would fetch CLASH_SUB_URL and sanitize tun.enable=false".to_string()),
                });
            } else {
                match fetch_subscription_text(&sub_url) {
                    Ok(yaml) => {
                        let safe_yaml = Zeroizing::new(sanitize_clash_tun(&yaml));
                        let action = write_restored_file(
                            "proxy",
                            &dest,
                            safe_yaml.as_bytes(),
                            0o600,
                            false,
                            Some("Fetched Clash/Mihomo subscription with safe default (tun.enable: false)".to_string()),
                        )?;
                        actions.push(action);
                    }
                    Err(e) => {
                        actions.push(ApplyAction {
                            preset: "proxy".to_string(),
                            action: "fetch_subscription".to_string(),
                            target: dest.display().to_string(),
                            status: "warning".to_string(),
                            backup: None,
                            mode: None,
                            detail: Some(format!("Subscription fetch skipped/failed: {e}")),
                        });
                    }
                }
            }
        }
    }

    // Export HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / NO_PROXY env file if present
    let proxy_env_keys = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"];
    let mut env_lines = Vec::new();
    for k in proxy_env_keys {
        if let Some(v) = get_kv(vault, k) {
            env_lines.push(format!("export {k}={}", shell_single_quote(&v)));
        }
    }
    if !env_lines.is_empty() {
        let dest = expand_tilde("~/.config/allkey/proxy.env")?;
        let payload = Zeroizing::new(format!(
            "# Generated by allkey apply proxy (0600)\n{}\n",
            env_lines.join("\n")
        ));
        let action = write_restored_file(
            "proxy",
            &dest,
            payload.as_bytes(),
            0o600,
            dry_run,
            Some(format!("Exported {} proxy env vars", env_lines.len())),
        )?;
        actions.push(action);
    }

    Ok(())
}

fn fetch_subscription_text(url: &str) -> Result<Zeroizing<String>> {
    if let Some(local_path) = url.strip_prefix("file://") {
        let text = fs::read_to_string(local_path)
            .map_err(|e| AppError::io("Failed reading local subscription file", e))?;
        return Ok(Zeroizing::new(text));
    }
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(AppError::invalid_input(
            "CLASH_SUB_URL must start with https://, http://, or file://",
        ));
    }
    // Use system curl (available on Linux, macOS, and Windows 10/11) without exposing URL in error messages.
    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", "20", "-A", "clash.meta/allkey"])
        .arg(url)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| AppError::command(format!("Failed invoking curl: {e}")))?;
    if !out.status.success() {
        return Err(AppError::command(format!(
            "curl exited with status {}",
            out.status.code().unwrap_or(1)
        )));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|_| AppError::command("Subscription payload is not valid UTF-8"))?;
    Ok(Zeroizing::new(text))
}

/// Ensure `tun.enable` is not force-enabled by default on a fresh machine.
pub fn sanitize_clash_tun(yaml: &str) -> String {
    let mut out = Vec::new();
    let mut in_tun_block = false;
    for line in yaml.lines() {
        let trimmed = line.trim();
        let is_top_level = !line.starts_with(' ') && !line.starts_with('\t') && !trimmed.is_empty() && !trimmed.starts_with('#');
        if is_top_level {
            in_tun_block = trimmed.starts_with("tun:");
        }
        if in_tun_block && trimmed.starts_with("enable:") && trimmed.contains("true") {
            let indent_len = line.len() - line.trim_start().len();
            let indent = &line[..indent_len];
            out.push(format!("{indent}enable: false # safe default set by allkey"));
        } else {
            out.push(line.to_string());
        }
    }
    let mut joined = out.join("\n");
    if yaml.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn apply_vpn(vault: &VaultData, dry_run: bool, actions: &mut Vec<ApplyAction>) -> Result<()> {
    let default_dir = if cfg!(target_os = "linux") {
        "~/.config/wireguard"
    } else {
        "~/wireguard-configs"
    };

    for (name, entry) in entries_for_preset(vault, "vpn") {
        if entry.kind == EntryKind::File {
            let fname = entry
                .filename
                .clone()
                .unwrap_or_else(|| format!("{}.conf", name.to_ascii_lowercase()));
            let raw = entry.decode_file_bytes()?;
            let target_str = entry
                .target_path
                .clone()
                .unwrap_or_else(|| format!("{default_dir}/{fname}"));
            let mut dest = expand_tilde(&target_str)?;

            // On Linux, if target is /etc/wireguard and we lack write permission, fall back to ~/.config/wireguard/
            #[cfg(unix)]
            if dest.starts_with("/etc/wireguard") && !dry_run {
                let probe_dir = dest.parent().unwrap_or(Path::new("/etc/wireguard"));
                if !probe_dir.exists() || fs::OpenOptions::new().write(true).open(&dest).is_err() && fs::create_dir_all(probe_dir).is_err() {
                    let fallback = expand_tilde(&format!("~/.config/wireguard/{fname}"))?;
                    dest = fallback;
                }
            }

            let mode = entry.mode.unwrap_or(0o600);
            let action = write_restored_file(
                "vpn",
                &dest,
                &raw,
                mode,
                dry_run,
                Some(format!("Exported WireGuard tunnel {name} (ready for wg-quick or GUI client import)")),
            )?;
            actions.push(action);
        }
    }

    if let Some(ts_key) = get_kv(vault, "TS_AUTHKEY") {
        if dry_run {
            actions.push(ApplyAction {
                preset: "vpn".to_string(),
                action: "tailscale_up".to_string(),
                target: "tailscale".to_string(),
                status: "dry_run".to_string(),
                backup: None,
                mode: None,
                detail: Some("Would run `tailscale up --authkey <redacted>` without shell history".to_string()),
            });
        } else if skip_external_cmds() {
            actions.push(ApplyAction {
                preset: "vpn".to_string(),
                action: "tailscale_up".to_string(),
                target: "tailscale".to_string(),
                status: "skipped".to_string(),
                backup: None,
                mode: None,
                detail: Some("Skipped external command (ALLKEY_SKIP_EXTERNAL_CMDS=1)".to_string()),
            });
        } else {
            let status = Command::new("tailscale")
                .arg("up")
                .arg("--authkey")
                .arg(&*ts_key)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            match status {
                Ok(s) if s.success() => actions.push(ApplyAction {
                    preset: "vpn".to_string(),
                    action: "tailscale_up".to_string(),
                    target: "tailscale".to_string(),
                    status: "applied".to_string(),
                    backup: None,
                    mode: None,
                    detail: Some("Authenticated Tailscale via TS_AUTHKEY (no shell history)".to_string()),
                }),
                Ok(s) => actions.push(ApplyAction {
                    preset: "vpn".to_string(),
                    action: "tailscale_up".to_string(),
                    target: "tailscale".to_string(),
                    status: "warning".to_string(),
                    backup: None,
                    mode: None,
                    detail: Some(format!(
                        "tailscale up exited with status {} (may require sudo/admin privileges)",
                        s.code().unwrap_or(1)
                    )),
                }),
                Err(_) => actions.push(ApplyAction {
                    preset: "vpn".to_string(),
                    action: "tailscale_up".to_string(),
                    target: "tailscale".to_string(),
                    status: "skipped".to_string(),
                    backup: None,
                    mode: None,
                    detail: Some("tailscale CLI not found in PATH".to_string()),
                }),
            }
        }
    }

    Ok(())
}

fn apply_ssh(vault: &VaultData, dry_run: bool, actions: &mut Vec<ApplyAction>) -> Result<()> {
    let entries = entries_for_preset(vault, "ssh");
    if entries.is_empty() {
        return Ok(());
    }
    let ssh_dir = home_dir()?.join(".ssh");
    if !dry_run {
        ensure_dir_secure(&ssh_dir)?;
    }

    for (name, entry) in entries {
        if entry.kind != EntryKind::File {
            continue;
        }
        let fname = entry
            .filename
            .clone()
            .unwrap_or_else(|| name.to_ascii_lowercase());
        let target_str = entry
            .target_path
            .clone()
            .unwrap_or_else(|| format!("~/.ssh/{fname}"));
        let dest = expand_tilde(&target_str)?;
        let default_mode = if fname.ends_with(".pub") { 0o644 } else { 0o600 };
        let mode = entry.mode.unwrap_or(default_mode);
        let raw = entry.decode_file_bytes()?;
        let action = write_restored_file(
            "ssh",
            &dest,
            &raw,
            mode,
            dry_run,
            Some(format!("Restored SSH entry {name} (~/.ssh locked to 0700)")),
        )?;
        actions.push(action);
    }

    Ok(())
}

fn apply_github(vault: &VaultData, dry_run: bool, actions: &mut Vec<ApplyAction>) -> Result<()> {
    let Some(token) = get_kv(vault, "GITHUB_TOKEN") else {
        return Ok(());
    };
    let username = get_kv(vault, "GITHUB_USERNAME")
        .map(|s| s.to_string())
        .unwrap_or_else(|| "x-access-token".to_string());

    let cred_path = home_dir()?.join(".git-credentials");
    let mut existing_lines: Vec<String> = if cred_path.is_file() {
        fs::read_to_string(&cred_path)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.contains("@github.com"))
            .map(|s| s.to_string())
            .collect()
    } else {
        Vec::new()
    };
    existing_lines.push(format!("https://{username}:{}@github.com", &*token));
    let payload = Zeroizing::new(format!("{}\n", existing_lines.join("\n")));

    let action = write_restored_file(
        "github",
        &cred_path,
        payload.as_bytes(),
        0o600,
        dry_run,
        Some("Configured ~/.git-credentials for github.com".to_string()),
    )?;
    actions.push(action);

    if dry_run {
        actions.push(ApplyAction {
            preset: "github".to_string(),
            action: "git_config".to_string(),
            target: "git config --global credential.helper store".to_string(),
            status: "dry_run".to_string(),
            backup: None,
            mode: None,
            detail: None,
        });
        actions.push(ApplyAction {
            preset: "github".to_string(),
            action: "gh_auth_login".to_string(),
            target: "gh auth login --with-token".to_string(),
            status: "dry_run".to_string(),
            backup: None,
            mode: None,
            detail: Some("Would pipe GITHUB_TOKEN over stdin if `gh` CLI is installed".to_string()),
        });
        return Ok(());
    }

    if skip_external_cmds() {
        actions.push(ApplyAction {
            preset: "github".to_string(),
            action: "external_tools".to_string(),
            target: "git / gh".to_string(),
            status: "skipped".to_string(),
            backup: None,
            mode: None,
            detail: Some("Skipped external commands (ALLKEY_SKIP_EXTERNAL_CMDS=1)".to_string()),
        });
        return Ok(());
    }

    // Configure git credential helper
    let git_status = Command::new("git")
        .args(["config", "--global", "credential.helper", "store"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match git_status {
        Ok(s) if s.success() => actions.push(ApplyAction {
            preset: "github".to_string(),
            action: "git_config".to_string(),
            target: "git config --global credential.helper store".to_string(),
            status: "applied".to_string(),
            backup: None,
            mode: None,
            detail: None,
        }),
        _ => actions.push(ApplyAction {
            preset: "github".to_string(),
            action: "git_config".to_string(),
            target: "git config --global credential.helper store".to_string(),
            status: "warning".to_string(),
            backup: None,
            mode: None,
            detail: Some("git not available or config failed".to_string()),
        }),
    }

    // Authenticate gh CLI via stdin if installed
    if let Ok(mut child) = Command::new("gh")
        .args(["auth", "login", "--with-token"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(token.as_bytes());
            let _ = stdin.write_all(b"\n");
        }
        let ok = child.wait().map(|s| s.success()).unwrap_or(false);
        actions.push(ApplyAction {
            preset: "github".to_string(),
            action: "gh_auth_login".to_string(),
            target: "gh CLI".to_string(),
            status: if ok { "applied" } else { "warning" }.to_string(),
            backup: None,
            mode: None,
            detail: Some(if ok {
                "Authenticated gh CLI via stdin".to_string()
            } else {
                "gh auth login returned non-zero status".to_string()
            }),
        });
    } else {
        actions.push(ApplyAction {
            preset: "github".to_string(),
            action: "gh_auth_login".to_string(),
            target: "gh CLI".to_string(),
            status: "skipped".to_string(),
            backup: None,
            mode: None,
            detail: Some("gh CLI not found in PATH".to_string()),
        });
    }

    Ok(())
}

fn apply_pkg(vault: &VaultData, dry_run: bool, actions: &mut Vec<ApplyAction>) -> Result<()> {
    let home = home_dir()?;

    if let Some(npm_token) = get_kv(vault, "NPM_TOKEN") {
        let dest = home.join(".npmrc");
        let mut lines: Vec<String> = if dest.is_file() {
            fs::read_to_string(&dest)
                .unwrap_or_default()
                .lines()
                .filter(|l| !l.contains("registry.npmjs.org/:_authToken="))
                .map(|s| s.to_string())
                .collect()
        } else {
            Vec::new()
        };
        lines.push(format!("//registry.npmjs.org/:_authToken={}", &*npm_token));
        let payload = Zeroizing::new(format!("{}\n", lines.join("\n")));
        actions.push(write_restored_file(
            "pkg",
            &dest,
            payload.as_bytes(),
            0o600,
            dry_run,
            Some("Configured npm registry token".to_string()),
        )?);
    }

    if let Some(pypi_token) = get_kv(vault, "PYPI_TOKEN") {
        let dest = home.join(".pypirc");
        let payload = Zeroizing::new(format!(
            "[distutils]\nindex-servers =\n    pypi\n\n[pypi]\nusername = __token__\npassword = {}\n",
            &*pypi_token
        ));
        actions.push(write_restored_file(
            "pkg",
            &dest,
            payload.as_bytes(),
            0o600,
            dry_run,
            Some("Configured PyPI API token".to_string()),
        )?);
    }

    if let Some(hf_token) = get_kv(vault, "HF_TOKEN") {
        let dest = home.join(".cache/huggingface/token");
        actions.push(write_restored_file(
            "pkg",
            &dest,
            hf_token.as_bytes(),
            0o600,
            dry_run,
            Some("Configured Hugging Face token".to_string()),
        )?);
    }

    Ok(())
}

fn apply_apple_dev(vault: &VaultData, dry_run: bool, actions: &mut Vec<ApplyAction>) -> Result<()> {
    for (name, entry) in entries_for_preset(vault, "apple-dev") {
        if entry.kind == EntryKind::File {
            let fname = entry
                .filename
                .clone()
                .unwrap_or_else(|| format!("{name}.p8"));
            let target_str = entry
                .target_path
                .clone()
                .unwrap_or_else(|| format!("~/.appstoreconnect/private_keys/{fname}"));
            let dest = expand_tilde(&target_str)?;
            let mode = entry.mode.unwrap_or(0o600);
            let raw = entry.decode_file_bytes()?;
            actions.push(write_restored_file(
                "apple-dev",
                &dest,
                &raw,
                mode,
                dry_run,
                Some(format!("Restored Apple Developer .p8 key {name}")),
            )?);
        }
    }

    apply_env_preset(
        vault,
        "apple-dev",
        "~/.config/allkey/apple-dev.env",
        dry_run,
        actions,
    )
}

fn apply_env_preset(
    vault: &VaultData,
    preset: &str,
    target_template: &str,
    dry_run: bool,
    actions: &mut Vec<ApplyAction>,
) -> Result<()> {
    let mut lines = Vec::new();
    for (name, entry) in entries_for_preset(vault, preset) {
        if entry.kind == EntryKind::Kv {
            if let Some(val) = &entry.value {
                lines.push(format!("export {name}={}", shell_single_quote(val)));
            }
        }
    }
    if lines.is_empty() {
        return Ok(());
    }
    let dest = expand_tilde(target_template)?;
    let payload = Zeroizing::new(format!(
        "# Generated by allkey apply {preset} (0600)\n{}\n",
        lines.join("\n")
    ));
    actions.push(write_restored_file(
        preset,
        &dest,
        payload.as_bytes(),
        0o600,
        dry_run,
        Some(format!("Exported {} {preset} variables", lines.len())),
    )?);
    Ok(())
}

fn write_restored_file(
    preset: &str,
    dest: &Path,
    bytes: &[u8],
    mode: u32,
    dry_run: bool,
    detail: Option<String>,
) -> Result<ApplyAction> {
    let mode_str = format!("{mode:04o}");
    if dry_run {
        return Ok(ApplyAction {
            preset: preset.to_string(),
            action: "write_file".to_string(),
            target: dest.display().to_string(),
            status: "dry_run".to_string(),
            backup: dest
                .exists()
                .then(|| format!("{}.bak.<timestamp>", dest.display())),
            mode: Some(mode_str),
            detail,
        });
    }

    let backup = backup_if_exists(dest)?.map(|p| p.display().to_string());
    atomic_write_secure(dest, bytes, mode)?;
    Ok(ApplyAction {
        preset: preset.to_string(),
        action: "write_file".to_string(),
        target: dest.display().to_string(),
        status: "applied".to_string(),
        backup,
        mode: Some(mode_str),
        detail,
    })
}

fn entries_for_preset<'a>(vault: &'a VaultData, preset: &str) -> Vec<(&'a String, &'a VaultEntry)> {
    vault
        .entries
        .iter()
        .filter(|(_, e)| {
            e.preset
                .as_deref()
                .map(|p| p.eq_ignore_ascii_case(preset))
                .unwrap_or(false)
        })
        .collect()
}

fn get_kv(vault: &VaultData, key: &str) -> Option<Zeroizing<String>> {
    vault
        .entries
        .get(key)
        .filter(|e| e.kind == EntryKind::Kv)
        .and_then(|e| e.value.as_ref())
        .map(|v| Zeroizing::new(v.clone()))
}

fn shell_single_quote(val: &str) -> String {
    format!("'{}'", val.replace('\'', "'\"'\"'"))
}

fn skip_external_cmds() -> bool {
    std::env::var("ALLKEY_SKIP_EXTERNAL_CMDS").ok().as_deref() == Some("1")
}

#[allow(dead_code)]
fn _unused_pathbuf(_: PathBuf) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_apply_authorization_matrix() {
        // Dry-run is always allowed regardless of TTY / env / --yes
        assert_eq!(
            verify_apply_authorization(true, false, false, false).unwrap(),
            ApplyAuthMode::DryRun
        );
        assert_eq!(
            verify_apply_authorization(true, true, false, false).unwrap(),
            ApplyAuthMode::DryRun
        );

        // Non-TTY without --yes MUST fail with tty_confirmation_required (even if ALLKEY_PASSPHRASE is set)
        let err = verify_apply_authorization(false, false, false, false).unwrap_err();
        assert_eq!(err.code, "tty_confirmation_required");
        let err = verify_apply_authorization(false, false, false, true).unwrap_err();
        assert_eq!(err.code, "tty_confirmation_required");

        // --yes without ALLKEY_PASSPHRASE MUST fail (even on TTY)
        let err = verify_apply_authorization(false, true, false, false).unwrap_err();
        assert_eq!(err.code, "tty_confirmation_required");
        let err = verify_apply_authorization(false, true, true, false).unwrap_err();
        assert_eq!(err.code, "tty_confirmation_required");

        // Controlled CI: --yes WITH ALLKEY_PASSPHRASE is approved
        assert_eq!(
            verify_apply_authorization(false, true, false, true).unwrap(),
            ApplyAuthMode::CiApproved
        );

        // Real human TTY without --yes requires interactive confirmation
        assert_eq!(
            verify_apply_authorization(false, false, true, false).unwrap(),
            ApplyAuthMode::InteractiveTtyRequired
        );
    }
}

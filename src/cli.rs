use crate::apply::{
    apply_presets, confirm_apply_interactive, is_interactive_tty, verify_apply_authorization,
    ApplyAuthMode,
};
use crate::error::{AppError, Result};
use crate::import::import_target;
use crate::mcp::run_mcp_stdio;
use crate::paths::{
    expand_tilde_path, load_config, resolve_vault_path, save_config, AllkeyConfig,
};
use crate::presets::{find_preset, infer_preset_for_key, PRESETS};
use crate::run::run_with_redaction;
use crate::scan::scan_local_credentials;
use crate::session::{
    clear_passphrase, prompt_new_passphrase, resolve_passphrase, store_passphrase,
    DEFAULT_TTL_SECS,
};
use crate::sync::{sync_dir, sync_git, sync_ssh};
use crate::vault::{
    create_recovery_backup, default_recovery_path, load_vault, save_vault, validate_entry_name,
    VaultData, VaultEntry,
};
use clap::{Parser, Subcommand};
use serde_json::json;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(
    name = "allkey",
    version,
    about = "One-Stop AI-Blind Secret, VPN & Dev Credential CLI for macOS, Linux, and Windows",
    long_about = "allkey encrypts all API tokens, SSH keys, WireGuard configs, Clash subscriptions, and Apple .p8 files in a single standard age (.age) vault.\nAI agents can use secrets via `allkey run` with real-time redaction while never seeing plaintext."
)]
pub struct Cli {
    /// Override vault file path (precedence: --vault > ALLKEY_VAULT > ~/.allkey/config.json > ~/.allkey/vault.age)
    #[arg(long, global = true, value_name = "PATH")]
    pub vault: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize a new age-encrypted vault with a master passphrase (auto-unlocks by default)
    Init {
        /// Overwrite existing vault file if present
        #[arg(long)]
        force: bool,
        /// Do not automatically unlock vault after initialization
        #[arg(long)]
        no_unlock: bool,
        /// Session expiration TTL in seconds for automatic unlock (default: 28800 = 8h)
        #[arg(long, default_value_t = DEFAULT_TTL_SECS)]
        ttl: u64,
        /// Allow falling back to local 0600 file cache during auto-unlock if no OS keyring is available
        #[arg(long)]
        allow_file_cache: bool,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Unlock vault into OS-native / kernel-memory credential cache (Keychain / DPAPI / secret-tool / keyctl)
    Unlock {
        /// Session expiration TTL in seconds (default: 28800 = 8h)
        #[arg(long, default_value_t = DEFAULT_TTL_SECS)]
        ttl: u64,
        /// Explicitly allow falling back to 0600 disk session cache if no OS keyring / keyctl is available (not recommended)
        #[arg(long)]
        allow_file_cache: bool,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Clear cached master passphrase from OS-native session storage
    Lock {
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Zero-leak scan of local credential files and environment variable presence
    Scan {
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Store a key-value secret securely (hidden prompt or --stdin; CLI plaintext args are forbidden)
    Set {
        /// Secret entry name (e.g. OPENAI_API_KEY, GITHUB_TOKEN)
        name: String,
        /// Optional description / usage note
        #[arg(long)]
        note: Option<String>,
        /// Preset category (proxy, vpn, ssh, ai, github, cloudflare, email, pkg, apple-dev)
        #[arg(long)]
        preset: Option<String>,
        /// Read secret value from stdin instead of interactive hidden prompt
        #[arg(long)]
        stdin: bool,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Encrypt and store a multi-line file (SSH key, WireGuard .conf, Apple .p8, Clash config.yaml)
    SetFile {
        /// Entry name (e.g. WG_HOME_CONF, ASC_P8_MAIN)
        name: String,
        /// Source file path to encrypt into vault
        #[arg(long, value_name = "PATH")]
        file: PathBuf,
        /// Restoration target path for `allkey apply` (e.g. ~/.config/wireguard/wg-home.conf)
        #[arg(long)]
        target: Option<String>,
        /// Preset category (vpn, ssh, apple-dev, proxy, pkg, ...)
        #[arg(long)]
        preset: Option<String>,
        /// Optional description / usage note
        #[arg(long)]
        note: Option<String>,
        /// Unix file mode in octal on restore (default: 600, or 644 for .pub)
        #[arg(long)]
        mode: Option<String>,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Import existing local credentials into the encrypted vault
    Import {
        /// Target preset to import: ssh, github, npm, pypi, wireguard, apple-dev, proxy
        target: String,
        /// Optional explicit file path to import
        #[arg(long, value_name = "PATH")]
        file: Option<PathBuf>,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// AI-safe catalog: list entry metadata only (zero plaintext)
    List {
        /// Filter by preset name
        #[arg(long)]
        preset: Option<String>,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// List the built-in AI-era credential presets and key templates
    Presets {
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove an entry from the vault
    Rm {
        /// Entry name to delete
        name: String,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// AI-blind execution: inject decrypted secrets into child env & redact stdout/stderr in real time
    Run {
        /// Specific secret key name(s) to inject (repeatable)
        #[arg(short = 'k', long = "key")]
        keys: Vec<String>,
        /// Inject all KV secrets belonging to preset(s) (repeatable)
        #[arg(long = "preset")]
        presets: Vec<String>,
        /// Inject all KV secrets in the vault
        #[arg(long)]
        all: bool,
        /// Command and arguments after `--`
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// One-click restore/apply credentials for the current OS (requires real TTY human confirmation)
    Apply {
        /// Preset name (`proxy`, `vpn`, `ssh`, `ai`, `github`, `cloudflare`, `email`, `pkg`, `apple-dev`) or `all`
        #[arg(default_value = "all")]
        preset: String,
        /// Preview actions without modifying files or running external commands
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive TTY confirmation (ONLY permitted in unattended CI when ALLKEY_PASSPHRASE is set)
        #[arg(long, short = 'y')]
        yes: bool,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Generate a high-entropy offline recovery code and export an emergency `.recovery.age` backup
    Recovery {
        /// Output path for the recovery-encrypted vault backup (default: <vault>.recovery.age)
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Safely bidirectional-sync the encrypted vault.age file (keeps .bak before overwriting)
    Sync {
        /// Sync with a local folder (Syncthing / iCloud Drive / Dropbox)
        #[arg(long, conflicts_with_all = ["git", "ssh"])]
        dir: Option<PathBuf>,
        /// Sync with a private Git repository (URL or local clone path)
        #[arg(long, conflicts_with_all = ["dir", "ssh"])]
        git: Option<String>,
        /// Sync over SSH/SCP (user@host:/path/to/vault.age)
        #[arg(long, conflicts_with_all = ["dir", "git"])]
        ssh: Option<String>,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Start native MCP (Model Context Protocol) stdio JSON-RPC 2.0 server (metadata-only, zero plaintext)
    Mcp,
}

pub fn execute(cli: Cli) -> Result<i32> {
    let vault_path = resolve_vault_path(cli.vault.as_deref())?;

    match cli.command {
        Commands::Init {
            force,
            no_unlock,
            ttl,
            allow_file_cache,
            json: as_json,
        } => {
            if vault_path.exists() && !force {
                return Err(AppError::invalid_input(format!(
                    "Vault already exists at {}. Pass --force to overwrite.",
                    vault_path.display()
                )));
            }
            let passphrase = prompt_new_passphrase()?;
            let mut vault = VaultData::new();
            save_vault(&vault_path, &mut vault, &passphrase)?;

            // If user explicitly passed --vault on init and ALLKEY_VAULT is not overriding, save in config.json
            if let Some(custom) = cli.vault.as_ref() {
                if std::env::var("ALLKEY_VAULT").is_err() {
                    let mut cfg: AllkeyConfig = load_config();
                    cfg.vault_path = Some(custom.display().to_string());
                    let _ = save_config(&cfg);
                }
            }

            let mut unlocked = false;
            let mut unlock_backend: Option<String> = None;
            let mut unlock_expires: Option<String> = None;
            let mut unlock_warning: Option<String> = None;

            if !no_unlock {
                match store_passphrase(&vault_path, &passphrase, ttl, allow_file_cache) {
                    Ok(status) => {
                        unlocked = true;
                        unlock_backend = Some(status.backend);
                        unlock_expires = status.expires_at;
                        unlock_warning = status.warning;
                    }
                    Err(e) => {
                        unlock_warning = Some(e.message);
                    }
                }
            }

            if as_json {
                let mut payload = json!({
                    "status": "initialized",
                    "vault": vault_path.display().to_string(),
                    "format": "age-passphrase-scrypt-chacha20poly1305",
                    "unlocked": unlocked
                });
                if let Some(b) = &unlock_backend {
                    payload["backend"] = json!(b);
                }
                if let Some(exp) = &unlock_expires {
                    payload["expires_at"] = json!(exp);
                }
                if let Some(warn) = &unlock_warning {
                    payload["unlock_warning"] = json!(warn);
                }
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            } else {
                println!("Initialized age-encrypted vault at {}", vault_path.display());
                if unlocked {
                    println!(
                        "Vault automatically unlocked via {} (expires: {})",
                        unlock_backend.as_deref().unwrap_or("keyring"),
                        unlock_expires.as_deref().unwrap_or("session")
                    );
                    println!("Next steps: run `allkey scan` to discover existing credentials or `allkey set <NAME>`.");
                } else if no_unlock {
                    println!("Auto-unlock skipped (--no-unlock). Run `allkey unlock` when ready.");
                } else {
                    if let Some(warn) = &unlock_warning {
                        eprintln!("Note: automatic unlock skipped — {warn}");
                    }
                    println!("Next steps: run `allkey scan` to discover existing credentials or `allkey unlock`.");
                }
            }
            Ok(0)
        }

        Commands::Unlock {
            ttl,
            allow_file_cache,
            json: as_json,
        } => {
            if !vault_path.exists() {
                return Err(AppError::not_found(format!(
                    "Vault not found at {}. Run `allkey init` first.",
                    vault_path.display()
                )));
            }
            let passphrase = if let Ok(env_pw) = std::env::var("ALLKEY_PASSPHRASE") {
                if !env_pw.is_empty() {
                    Zeroizing::new(env_pw)
                } else {
                    crate::session::prompt_passphrase("Master passphrase: ")?
                }
            } else {
                crate::session::prompt_passphrase("Master passphrase: ")?
            };

            // Verify passphrase against the vault before caching it
            let _ = load_vault(&vault_path, &passphrase)?;
            let status = store_passphrase(&vault_path, &passphrase, ttl, allow_file_cache)?;

            if as_json {
                let mut payload = json!({
                    "status": "unlocked",
                    "vault": vault_path.display().to_string(),
                    "backend": status.backend,
                    "expires_at": status.expires_at
                });
                if let Some(w) = &status.warning {
                    payload["warning"] = json!(w);
                }
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            } else {
                println!(
                    "Vault unlocked via {} (expires: {})",
                    status.backend,
                    status.expires_at.as_deref().unwrap_or("session")
                );
            }
            Ok(0)
        }

        Commands::Lock { json: as_json } => {
            let status = clear_passphrase(&vault_path)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "locked",
                        "vault": vault_path.display().to_string(),
                        "cleared_backend": status.backend
                    }))
                    .unwrap()
                );
            } else {
                println!("Vault locked (cleared backend: {})", status.backend);
            }
            Ok(0)
        }

        Commands::Scan { json: as_json } => {
            let report = scan_local_credentials()?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!(
                    "Local credential scan ({}) — ZERO secret contents read ({} found):",
                    report.os, report.found_count
                );
                if report.items.is_empty() {
                    println!("  (no standard local credential files or env vars detected)");
                } else {
                    for item in &report.items {
                        let extra = match (item.size_bytes, &item.unix_mode) {
                            (Some(sz), Some(m)) => format!(" ({sz}B, mode {m})"),
                            (Some(sz), None) => format!(" ({sz}B)"),
                            _ => String::new(),
                        };
                        println!(
                            "  [{preset}] {status:<17} {loc}{extra}",
                            preset = item.preset,
                            status = item.status,
                            loc = item.location
                        );
                        println!("      -> import: {}", item.import_hint);
                    }
                }
            }
            Ok(0)
        }

        Commands::Set {
            name,
            note,
            preset,
            stdin,
            json: as_json,
        } => {
            validate_entry_name(&name)?;
            let preset_resolved = resolve_preset_arg(preset.as_deref(), &name)?;
            let passphrase = resolve_passphrase(&vault_path, true)?;
            let mut vault = load_vault(&vault_path, &passphrase)?;

            let secret_val: Zeroizing<String> = if stdin {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| AppError::io("Failed reading secret from stdin", e))?;
                let trimmed = buf.trim_end_matches(&['\r', '\n'][..]).to_string();
                Zeroizing::new(trimmed)
            } else {
                crate::session::prompt_passphrase(&format!("Enter secret value for {name}: "))?
            };

            if secret_val.is_empty() {
                return Err(AppError::invalid_input("Secret value cannot be empty"));
            }

            let entry = VaultEntry::new_kv(secret_val.to_string(), preset_resolved.clone(), note.clone());
            let summary = entry.summary(&name);
            vault.entries.insert(name.clone(), entry);
            save_vault(&vault_path, &mut vault, &passphrase)?;

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "saved",
                        "entry": summary
                    }))
                    .unwrap()
                );
            } else {
                println!(
                    "Saved KV secret '{}' (preset: {})",
                    name,
                    preset_resolved.as_deref().unwrap_or("custom")
                );
            }
            Ok(0)
        }

        Commands::SetFile {
            name,
            file,
            target,
            preset,
            note,
            mode,
            json: as_json,
        } => {
            validate_entry_name(&name)?;
            let src = expand_tilde_path(&file)?;
            if !src.is_file() {
                return Err(AppError::not_found(format!(
                    "Source file not found: {}",
                    src.display()
                )));
            }
            let preset_resolved = resolve_preset_arg(preset.as_deref(), &name)?;
            let fname = src
                .file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.to_string());
            let parsed_mode = match mode {
                Some(m) => Some(
                    u32::from_str_radix(m.trim_start_matches("0o"), 8)
                        .map_err(|_| AppError::invalid_input(format!("Invalid octal mode '{m}'")))?,
                ),
                None => Some(
                    if fname.as_deref().map(|f| f.ends_with(".pub")).unwrap_or(false) {
                        0o644
                    } else {
                        0o600
                    },
                ),
            };

            let passphrase = resolve_passphrase(&vault_path, true)?;
            let mut vault = load_vault(&vault_path, &passphrase)?;
            let raw = Zeroizing::new(
                fs::read(&src)
                    .map_err(|e| AppError::io(&format!("Failed reading {}", src.display()), e))?,
            );

            let entry = VaultEntry::new_file(
                &raw,
                fname,
                target,
                parsed_mode,
                preset_resolved.clone(),
                note,
            );
            let summary = entry.summary(&name);
            vault.entries.insert(name.clone(), entry);
            save_vault(&vault_path, &mut vault, &passphrase)?;

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "saved",
                        "entry": summary
                    }))
                    .unwrap()
                );
            } else {
                println!(
                    "Saved encrypted file '{}' from {} (preset: {})",
                    name,
                    src.display(),
                    preset_resolved.as_deref().unwrap_or("custom")
                );
            }
            Ok(0)
        }

        Commands::Import {
            target,
            file,
            json: as_json,
        } => {
            let passphrase = resolve_passphrase(&vault_path, true)?;
            let mut vault = load_vault(&vault_path, &passphrase)?;
            let report = import_target(&mut vault, &target, file.as_deref())?;
            save_vault(&vault_path, &mut vault, &passphrase)?;

            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!(
                    "Imported {} item(s) into preset '{}':",
                    report.imported.len(),
                    report.preset
                );
                for item in &report.imported {
                    println!(
                        "  + {} ({}) <- {}",
                        item.entry_name, item.kind, item.source
                    );
                }
            }
            Ok(0)
        }

        Commands::List {
            preset,
            json: as_json,
        } => {
            let passphrase = resolve_passphrase(&vault_path, true)?;
            let vault = load_vault(&vault_path, &passphrase)?;
            let summaries = vault.summaries(preset.as_deref());

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "vault": vault_path.display().to_string(),
                        "count": summaries.len(),
                        "zero_plaintext": true,
                        "entries": summaries
                    }))
                    .unwrap()
                );
            } else if summaries.is_empty() {
                println!("Vault is empty (0 entries).");
            } else {
                println!(
                    "{:<24} {:<6} {:<11} {:<26} {}",
                    "NAME", "TYPE", "PRESET", "UPDATED", "NOTE"
                );
                for s in &summaries {
                    println!(
                        "{:<24} {:<6} {:<11} {:<26} {}",
                        s.name,
                        s.kind.as_str(),
                        s.preset.as_deref().unwrap_or("-"),
                        s.updated_at,
                        s.note.as_deref().unwrap_or("")
                    );
                }
            }
            Ok(0)
        }

        Commands::Presets { json: as_json } => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "presets": PRESETS })).unwrap()
                );
            } else {
                for p in PRESETS {
                    println!("[{}] {}", p.id, p.title);
                    println!("  Summary: {}", p.summary);
                    if !p.kv_keys.is_empty() {
                        println!("  Keys:    {}", p.kv_keys.join(", "));
                    }
                    if !p.file_examples.is_empty() {
                        println!("  Files:   {}", p.file_examples.join(", "));
                    }
                    println!("  Apply:   {}", p.apply_behavior);
                }
            }
            Ok(0)
        }

        Commands::Rm { name, json: as_json } => {
            let passphrase = resolve_passphrase(&vault_path, true)?;
            let mut vault = load_vault(&vault_path, &passphrase)?;
            if vault.entries.remove(&name).is_none() {
                return Err(AppError::not_found(format!(
                    "Entry '{name}' not found in vault"
                )));
            }
            save_vault(&vault_path, &mut vault, &passphrase)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "removed",
                        "name": name
                    }))
                    .unwrap()
                );
            } else {
                println!("Removed entry '{name}' from vault.");
            }
            Ok(0)
        }

        Commands::Run {
            keys,
            presets,
            all,
            command,
        } => {
            if !all && keys.is_empty() && presets.is_empty() {
                return Err(AppError::invalid_input(
                    "Specify at least one of -k <NAME>, --preset <PRESET>, or --all",
                ));
            }
            let passphrase = resolve_passphrase(&vault_path, true)?;
            let vault = load_vault(&vault_path, &passphrase)?;
            run_with_redaction(&vault, &keys, &presets, all, &command)
        }

        Commands::Apply {
            preset,
            dry_run,
            yes,
            json: as_json,
        } => {
            let has_env_passphrase = std::env::var("ALLKEY_PASSPHRASE")
                .map(|v| !v.is_empty())
                .unwrap_or(false);
            let auth_mode = verify_apply_authorization(
                dry_run,
                yes,
                is_interactive_tty(),
                has_env_passphrase,
            )?;

            let passphrase = resolve_passphrase(&vault_path, true)?;
            let vault = load_vault(&vault_path, &passphrase)?;

            if auth_mode == ApplyAuthMode::InteractiveTtyRequired {
                let preview = apply_presets(&vault, &preset, true)?;
                confirm_apply_interactive(&preset, &preview)?;
            }

            let report = apply_presets(&vault, &preset, dry_run)?;

            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                let mode_tag = if dry_run { " [DRY-RUN]" } else { "" };
                println!(
                    "allkey apply '{}' ({}){}: {} action(s)",
                    report.requested,
                    report.os,
                    mode_tag,
                    report.actions.len()
                );
                for act in &report.actions {
                    let perm = act
                        .mode
                        .as_deref()
                        .map(|m| format!(" (mode {m})"))
                        .unwrap_or_default();
                    let bak = act
                        .backup
                        .as_deref()
                        .map(|b| format!(" [backup: {b}]"))
                        .unwrap_or_default();
                    println!(
                        "  [{}] {:<8} {} -> {}{}{}",
                        act.preset, act.status, act.action, act.target, perm, bak
                    );
                    if let Some(detail) = &act.detail {
                        println!("      {detail}");
                    }
                }
            }
            Ok(0)
        }

        Commands::Recovery { out, json: as_json } => {
            let passphrase = resolve_passphrase(&vault_path, true)?;
            let vault = load_vault(&vault_path, &passphrase)?;
            let out_path = match out {
                Some(p) => expand_tilde_path(&p)?,
                None => default_recovery_path(&vault_path),
            };
            let recovery_code = create_recovery_backup(&vault, &out_path)?;

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "recovery_created",
                        "vault": vault_path.display().to_string(),
                        "recovery_file": out_path.display().to_string(),
                        "recovery_code": &*recovery_code,
                        "entries_count": vault.entries.len(),
                        "format": "age-passphrase-scrypt-chacha20poly1305",
                        "warning": "Record this recovery code offline (write on paper or photograph). It is NOT saved to disk."
                    }))
                    .unwrap()
                );
            } else {
                println!("Emergency recovery backup created: {}", out_path.display());
                println!("Encrypted entries: {}", vault.entries.len());
                println!();
                println!("================================================================");
                println!("  OFFLINE RECOVERY CODE (NOT SAVED TO DISK — RECORD IT NOW!)");
                println!("  {}", &*recovery_code);
                println!("================================================================");
                println!();
                println!("Write this code on paper or store it in a physical safe / offline photo.");
                println!("If you ever forget your master passphrase, recover all keys with:");
                println!("  allkey --vault {} unlock   (enter the recovery code)", out_path.display());
                println!("  # or without allkey: age -d {}", out_path.display());
            }
            Ok(0)
        }

        Commands::Sync {
            dir,
            git,
            ssh,
            json: as_json,
        } => {
            let report = if let Some(d) = dir {
                sync_dir(&vault_path, &d)?
            } else if let Some(g) = git {
                sync_git(&vault_path, &g)?
            } else if let Some(s) = ssh {
                sync_ssh(&vault_path, &s)?
            } else {
                return Err(AppError::invalid_input(
                    "Specify one sync target: --dir <path>, --git <repo>, or --ssh <user@host:path>",
                ));
            };

            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!(
                    "Sync [{}] {}: {} <-> {} (sha256: {}...)",
                    report.backend,
                    report.direction,
                    report.local_path,
                    report.remote_path,
                    &report.sha256[..12]
                );
                if let Some(bak) = &report.backup {
                    println!("  Backup preserved at: {bak}");
                }
            }
            Ok(0)
        }

        Commands::Mcp => {
            run_mcp_stdio(&vault_path)?;
            Ok(0)
        }
    }
}

fn resolve_preset_arg(explicit: Option<&str>, entry_name: &str) -> Result<Option<String>> {
    if let Some(p) = explicit {
        let lower = p.to_ascii_lowercase();
        if lower == "custom" || find_preset(&lower).is_some() {
            return Ok(Some(lower));
        }
        return Err(AppError::invalid_input(format!(
            "Unknown preset '{p}'. Valid presets: proxy, vpn, ssh, ai, github, cloudflare, email, pkg, apple-dev, custom"
        )));
    }
    Ok(infer_preset_for_key(entry_name).map(|s| s.to_string()))
}

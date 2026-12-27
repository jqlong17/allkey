use crate::access::{
    execute_copy, execute_reveal, is_strict_interactive_tty, DEFAULT_CLIPBOARD_TTL_SECS,
};
use crate::apply::{
    apply_presets, confirm_apply_interactive, is_interactive_tty, verify_apply_authorization,
    ApplyAuthMode,
};
use crate::clipboard::run_clipboard_clear_worker;
use crate::cloud::{
    cloud_off, cloud_pull, cloud_push, cloud_status, maybe_auto_sync, setup_dir, setup_github,
    setup_icloud, setup_webdav, AutoSyncOutcome, CloudActionReport,
};
use crate::device;
use crate::error::{AppError, Result};
use crate::import::import_target;
use crate::mcp::run_mcp_stdio;
use crate::notes::{
    apply_parsed_notes_to_vault, clear_clipboard, confirm_notes_import_interactive,
    parse_notes_text, print_masked_preview_table, read_clipboard_text, read_notes_from_file,
    read_notes_from_stdin, read_notes_interactive_tty,
};
use crate::notes_blind::{
    commit_note_session, list_notes, mask_note_and_create_session, parse_mapping_json,
    NoteMaskSource,
};
use crate::paths::{expand_tilde_path, resolve_vault_path};
use crate::presets::{resolve_preset_arg, PRESETS};
use crate::prompt::{
    load_for_run, resolve_interactive_passphrase, verify_exec_authorization, PromptMode,
};
use crate::run::{exec_direct, run_with_redaction};
use crate::scan::scan_local_credentials;
use crate::session::{
    clear_passphrase, prompt_new_passphrase, resolve_passphrase, store_passphrase,
    DEFAULT_TTL_SECS,
};
use crate::sync::{sync_dir, sync_git, sync_ssh};
use crate::ui::{execute_ui, DEFAULT_IDLE_TIMEOUT_SECS};
use crate::update::{run_update, UpdateMethod, UpdateOptions};
use crate::vault::{
    create_recovery_backup, default_recovery_path, load_vault, sanitize_terminal_display,
    save_vault, validate_entry_name, validate_metadata_field, validate_url_field, EntryKind,
    VaultData, VaultEntry,
};
use clap::{Args, Parser, Subcommand};
use serde_json::json;
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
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

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum DeviceAction {
    /// Bind this vault to the local device after fresh master passphrase and system verification
    Enroll,
    /// Check for a local binding without requesting authentication
    Status,
    /// Delete the local binding without changing the current unlock session
    Revoke,
}

/// Shared arguments for `allkey run` (redacted) and `allkey exec` (direct unredacted).
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Locked vault prompt (default: tty). Auto prefers an enrolled local device, then a TTY or desktop
    #[arg(long, value_enum)]
    pub prompt: Option<PromptMode>,
    /// Skip interactive authorization, even with a terminal or an enrolled device
    #[arg(long)]
    pub non_interactive: bool,
    /// Specific secret key name(s) to inject (repeatable)
    #[arg(short = 'k', long = "key")]
    pub keys: Vec<String>,
    /// Inject all KV secrets belonging to preset(s) (repeatable)
    #[arg(long = "preset")]
    pub presets: Vec<String>,
    /// Inject all KV secrets in the vault
    #[arg(long)]
    pub all: bool,
    /// Command and arguments after `--`
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

impl RunArgs {
    fn execute(self, path: &Path, unredacted: bool) -> Result<i32> {
        if !self.all && self.keys.is_empty() && self.presets.is_empty() {
            return Err(AppError::invalid_input(
                "Specify at least one of -k <NAME>, --preset <PRESET>, or --all",
            ));
        }
        let program = self
            .command
            .first()
            .ok_or_else(|| AppError::invalid_input("Missing command"))?;
        let mode = PromptMode::resolve(self.non_interactive, self.prompt)?;
        let exec = if unredacted {
            // A configured GUI default cannot opt a piped exec into a fresh approval.
            let explicit = self
                .prompt
                .filter(|_| !self.non_interactive)
                .unwrap_or(PromptMode::Never);
            let has_env =
                std::env::var("ALLKEY_PASSPHRASE").is_ok_and(|pw| !Zeroizing::new(pw).is_empty());
            Some(verify_exec_authorization(
                explicit,
                is_strict_interactive_tty(),
                has_env,
            )?)
        } else {
            None
        };
        let vault = load_for_run(
            path,
            mode,
            program,
            &self.keys,
            &self.presets,
            self.all,
            exec,
        )?;
        if unredacted {
            exec_direct(vault, &self.keys, &self.presets, self.all, &self.command)
        } else {
            run_with_redaction(vault, &self.keys, &self.presets, self.all, &self.command)
        }
    }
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
        /// Authenticate with an enrolled local device instead of entering the master passphrase
        #[arg(long, conflicts_with = "allow_file_cache")]
        device: bool,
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
    /// Manage per-vault device unlock on macOS or Windows
    Device {
        #[arg(value_enum)]
        action: DeviceAction,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Clear the unlock session, keeping any device enrollment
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
    /// Store a key-value secret or non-sensitive metadata entry (hidden prompt, --stdin, or --no-secret; CLI plaintext secret args are forbidden)
    Set {
        /// Secret or metadata entry name (e.g. OPENAI_API_KEY, GITHUB_TOKEN, APPLE_ID_MAIN)
        name: String,
        /// Optional non-secret account / username / email metadata
        #[arg(long)]
        account: Option<String>,
        /// Optional non-secret login or service URL metadata (embedded passwords are rejected)
        #[arg(long)]
        url: Option<String>,
        /// Optional description / usage note
        #[arg(long)]
        note: Option<String>,
        /// Preset category (proxy, vpn, ssh, ai, github, cloudflare, email, pkg, apple-dev, custom)
        #[arg(long)]
        preset: Option<String>,
        /// Read secret value from stdin instead of interactive hidden prompt
        #[arg(long, conflicts_with = "no_secret")]
        stdin: bool,
        /// Store non-sensitive metadata only (no secret value; requires --account, --url, or --note)
        #[arg(long, conflicts_with = "stdin")]
        no_secret: bool,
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
    /// Import existing local credentials or plaintext notes into the encrypted vault
    Import {
        /// Target to import: ssh, github, npm, pypi, wireguard, apple-dev, proxy, notes
        target: String,
        /// Optional explicit file path to import
        #[arg(long, value_name = "PATH")]
        file: Option<PathBuf>,
        /// Read plaintext notes directly from OS clipboard (for `import notes`)
        #[arg(long)]
        clipboard: bool,
        /// Clear OS clipboard after successful notes import
        #[arg(long)]
        clear_clipboard: bool,
        /// Keep clipboard contents when using --clipboard
        #[arg(long)]
        no_clear_clipboard: bool,
        /// Read plaintext notes from stdin (for `import notes`)
        #[arg(long)]
        stdin: bool,
        /// Preview parsed secrets (masked) without writing to vault (for `import notes`)
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt (for `import notes`)
        #[arg(long, short = 'y')]
        yes: bool,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Shortcut for `allkey import notes` — offline smart migration from Apple Notes / clipboard
    Paste {
        /// Read plaintext notes directly from OS clipboard (recommended; auto-clears clipboard on success)
        #[arg(long)]
        clipboard: bool,
        /// Clear OS clipboard after successful import
        #[arg(long)]
        clear_clipboard: bool,
        /// Keep clipboard contents when using --clipboard
        #[arg(long)]
        no_clear_clipboard: bool,
        /// Read plaintext notes from stdin
        #[arg(long)]
        stdin: bool,
        /// Read plaintext notes from an exported text/markdown file
        #[arg(long, value_name = "PATH")]
        file: Option<PathBuf>,
        /// Preview masked secrets without writing to vault
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt and write immediately
        #[arg(long, short = 'y')]
        yes: bool,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// AI-Native 3-step blind Apple Notes migration: list -> local mask -> AI classify -> local commit
    Notes {
        #[command(subcommand)]
        action: NotesCommand,
    },
    /// AI-safe catalog: list entry metadata only (zero plaintext)
    List {
        /// Filter by preset name
        #[arg(long)]
        preset: Option<String>,
        /// Case-insensitive substring filter across name, preset, account, url, and note
        #[arg(short = 'q', long = "query")]
        query: Option<String>,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// AI-safe metadata view for a single vault entry (zero plaintext)
    Show {
        /// Entry name to inspect
        name: String,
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
    /// Human-only: copy a KV secret to OS clipboard with automatic TTL clearing (strict 3-stream TTY + forced re-auth)
    Copy {
        /// KV secret entry name to copy
        name: String,
        /// Auto-clear clipboard after N seconds if unchanged (1..=300, default: 30)
        #[arg(long, default_value_t = DEFAULT_CLIPBOARD_TTL_SECS)]
        ttl: u64,
    },
    /// Human-only: display a KV secret once on your local terminal (strict 3-stream TTY + forced re-auth)
    Reveal {
        /// KV secret entry name to reveal
        name: String,
    },
    /// AI-blind execution: inject decrypted secrets into child env & redact stdout/stderr in real time
    Run(RunArgs),
    /// Direct unredacted process execution (Unix exec / Windows direct child) for trusted human interactive tools & long-running daemons (NEVER for AI agents; non-TTY calls require ALLKEY_PASSPHRASE or explicit `--prompt gui` approval)
    Exec(RunArgs),
    /// Internal detached clipboard auto-clear timer worker
    #[command(hide = true, name = "__clipboard-clear")]
    ClipboardClear {
        /// Seconds to wait before verifying and clearing clipboard (1..=300)
        #[arg(long)]
        ttl: u64,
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
    /// Export an emergency backup. Requires a terminal on all three streams and a fresh master passphrase
    Recovery {
        /// Output path for the recovery-encrypted vault backup (default: <vault>.recovery.age)
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Zero-knowledge end-to-end encrypted cloud sync (iCloud / private GitHub / WebDAV / folder) with Auto-Sync
    Cloud {
        #[command(subcommand)]
        action: CloudCommand,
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
    /// Update allkey via Homebrew (if Cellar-installed) or verified GitHub Release binary
    Update {
        /// Only check installation channel and latest version without modifying files
        #[arg(long)]
        check: bool,
        /// Target release version or tag (e.g. 0.6.0 or v0.6.0; default: latest)
        #[arg(long, value_name = "TAG")]
        version: Option<String>,
        /// Override automatic channel detection (auto, homebrew, direct)
        #[arg(long, value_enum, default_value_t = UpdateMethod::Auto)]
        method: UpdateMethod,
        /// Reinstall even if current version is already up to date
        #[arg(long)]
        force: bool,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Start native MCP (Model Context Protocol) stdio JSON-RPC 2.0 server (metadata-only, zero plaintext)
    Mcp,
    /// Human-only: launch a local loopback-only Safari-Paper web console for visual credential management
    Ui {
        /// Print the local one-time URL without automatically opening the default browser
        #[arg(long)]
        no_open: bool,
        /// Auto-lock and exit after N seconds of inactivity (30..=3600, default: 600)
        #[arg(long, default_value_t = DEFAULT_IDLE_TIMEOUT_SECS)]
        idle_timeout: u64,
    },
}

#[derive(Debug, Subcommand)]
pub enum CloudCommand {
    /// Enable native macOS iCloud Drive sync (migrates vault.age and updates ~/.allkey/config.json)
    Icloud {
        /// Disable automatic push after local edits
        #[arg(long)]
        no_auto_sync: bool,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Bind a private GitHub repository (<owner>/allkey-vault by default, strictly --private)
    Github {
        /// Private GitHub repository slug <owner>/<name> (default: <you>/allkey-vault)
        #[arg(long, value_name = "OWNER/NAME")]
        repo: Option<String>,
        /// Disable automatic push after local edits
        #[arg(long)]
        no_auto_sync: bool,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Sync encrypted vault.age over WebDAV (Jianguoyun / Nextcloud / Alist / Synology)
    Webdav {
        /// WebDAV URL (e.g. https://dav.jianguoyun.com/dav/allkey/vault.age)
        #[arg(long, value_name = "URL")]
        url: String,
        /// WebDAV username / account email
        #[arg(long, value_name = "USER")]
        user: String,
        /// Read WebDAV app password from stdin instead of hidden terminal prompt
        #[arg(long)]
        stdin_pass: bool,
        /// Disable automatic push after local edits
        #[arg(long)]
        no_auto_sync: bool,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Bind a local cloud-synced folder (OneDrive / Dropbox / Syncthing)
    Dir {
        /// Folder path where encrypted vault.age is stored
        path: PathBuf,
        /// Disable automatic push after local edits
        #[arg(long)]
        no_auto_sync: bool,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Push local encrypted vault.age to the configured cloud backend
    Push {
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Pull remote encrypted vault.age from the configured cloud backend (keeps .bak backup)
    Pull {
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Show configured cloud backend and sync status
    Status {
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Disable cloud sync and clear stored WebDAV credentials (keeps vault.age intact)
    Off {
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum NotesCommand {
    /// List unlocked Apple Notes (macOS) or local notes directory with candidate counts (zero plaintext)
    List {
        /// Filter notes by folder name
        #[arg(long)]
        folder: Option<String>,
        /// Cross-platform local directory containing .txt/.md/.html notes (alternative to macOS Apple Notes)
        #[arg(long, value_name = "PATH")]
        dir: Option<PathBuf>,
        /// Output structured JSON array
        #[arg(long)]
        json: bool,
    },
    /// Locally extract and mask secrets into __SECRET_N__ placeholders (zero plaintext skeleton for AI)
    Mask {
        /// Match an unlocked Apple Note (or --dir file) by title
        #[arg(long, conflicts_with_all = ["id", "file", "clipboard", "stdin"])]
        title: Option<String>,
        /// Match an unlocked Apple Note (or --dir file) by exact ID from `allkey notes list`
        #[arg(long, conflicts_with_all = ["title", "file", "clipboard", "stdin"])]
        id: Option<String>,
        /// Optional folder name filter when resolving --title
        #[arg(long)]
        folder: Option<String>,
        /// Cross-platform local notes directory when resolving --title or --id
        #[arg(long, value_name = "PATH")]
        dir: Option<PathBuf>,
        /// Read note content from a local text/markdown/HTML file
        #[arg(long, value_name = "PATH", conflicts_with_all = ["title", "id", "clipboard", "stdin"])]
        file: Option<PathBuf>,
        /// Read note content from the OS clipboard
        #[arg(long, conflicts_with_all = ["title", "id", "file", "stdin"])]
        clipboard: bool,
        /// Read note content from stdin
        #[arg(long, conflicts_with_all = ["title", "id", "file", "clipboard"])]
        stdin: bool,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
    /// Decrypt local mask session, apply AI semantic mapping into vault.age, and destroy session file
    Commit {
        /// Mask session ID returned by `allkey notes mask`
        #[arg(long, value_name = "SESSION_ID")]
        session: String,
        /// JSON array mapping placeholders to semantic vault entries
        #[arg(long, value_name = "JSON", conflicts_with = "mapping_file")]
        mapping: Option<String>,
        /// Path to a JSON file containing the placeholder mapping array
        #[arg(long, value_name = "PATH", conflicts_with = "mapping")]
        mapping_file: Option<PathBuf>,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
}

fn recovery_terminal(interactive: bool, stdout_tty: bool) -> bool {
    interactive && stdout_tty
}

#[test]
fn recovery_also_requires_terminal_output() {
    assert!(recovery_terminal(true, true));
    assert!(!recovery_terminal(true, false));
    assert!(!recovery_terminal(false, true));
}

pub fn execute(cli: Cli) -> Result<i32> {
    let vault_path = resolve_vault_path(cli.vault.as_deref())?;

    if let Commands::Init { ttl, .. } | Commands::Unlock { ttl, .. } = &cli.command {
        crate::session::session_ttl(*ttl)?;
    }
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

            let cloud_sync = maybe_auto_sync(&vault_path);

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
                if let Some(cs) = &cloud_sync {
                    payload["cloud_sync"] = json!(cs);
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
                    println!("Next steps: run `allkey scan` to discover existing credentials or `allkey paste --clipboard`.");
                } else if no_unlock {
                    println!("Auto-unlock skipped (--no-unlock). Run `allkey unlock` when ready.");
                } else {
                    if let Some(warn) = &unlock_warning {
                        eprintln!("Note: automatic unlock skipped — {warn}");
                    }
                    println!("Next steps: run `allkey scan` to discover existing credentials or `allkey unlock`.");
                }
                if let Some(cs) = &cloud_sync {
                    print_auto_sync_outcome(cs);
                }
            }
            Ok(0)
        }

        Commands::Device {
            action,
            json: as_json,
        } => {
            let status = match action {
                DeviceAction::Status if device::BACKEND.is_none() => "unsupported",
                DeviceAction::Status if device::enrolled(&vault_path)? => "enrolled",
                DeviceAction::Status => "not_enrolled",
                DeviceAction::Enroll => {
                    let _guard = crate::prompt::device_terminal_lock(&vault_path)?;
                    device::enroll(&vault_path)?;
                    "enrolled"
                }
                DeviceAction::Revoke => {
                    let _guard = crate::prompt::device_terminal_lock(&vault_path)?;
                    device::revoke(&vault_path)?;
                    "revoked"
                }
            };
            if as_json {
                println!("{}", json!({ "status": status, "backend": device::BACKEND }));
            } else {
                let backend = device::BACKEND.unwrap_or("none");
                println!("Device unlock ({backend}): {status}");
            }
            Ok(0)
        }

        Commands::Unlock {
            device,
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
            let device_guard = device
                .then(|| crate::prompt::device_terminal_lock(&vault_path))
                .transpose()?;
            let passphrase = if let Some((_, deadline)) = &device_guard {
                let reason = format!(
                    "{}\nShare the entire vault with this OS user for {} seconds",
                    crate::prompt::command_description(&vault_path, "unlock --device"),
                    ttl.max(1)
                );
                crate::prompt::device_passphrase(&vault_path, reason, *deadline)?
            } else if let Ok(env_pw) = std::env::var("ALLKEY_PASSPHRASE") {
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
            if device_guard
                .as_ref()
                .is_some_and(|(_, deadline)| std::time::Instant::now() >= *deadline)
            {
                return Err(crate::prompt::timeout());
            }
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
            account,
            url,
            note,
            preset,
            stdin,
            no_secret,
            json: as_json,
        } => {
            validate_entry_name(&name)?;
            let account_clean = match account {
                Some(a) => Some(validate_metadata_field("account", &a)?),
                None => None,
            };
            let url_clean = match url {
                Some(u) => Some(validate_url_field(&u)?),
                None => None,
            };
            let note_clean = match note {
                Some(n) => Some(validate_metadata_field("note", &n)?),
                None => None,
            };
            if no_secret && account_clean.is_none() && url_clean.is_none() && note_clean.is_none() {
                return Err(AppError::invalid_input(
                    "`--no-secret` requires at least one metadata field (`--account`, `--url`, or `--note`).",
                ));
            }
            let preset_resolved = resolve_preset_arg(preset.as_deref(), &name)?;
            let passphrase = resolve_interactive_passphrase(&vault_path, "set", stdin)?;
            let mut vault = load_vault(&vault_path, &passphrase)?;

            let entry = if no_secret {
                if let Some(existing) = vault.entries.get(&name) {
                    if existing.value.is_some() || existing.kind == EntryKind::File {
                        return Err(AppError::invalid_input(format!(
                            "Refusing to overwrite existing secret/file entry '{name}' with `--no-secret`. Run `allkey rm {name}` first if you intend to replace it."
                        )));
                    }
                }
                VaultEntry::new_kv_with_meta(
                    None,
                    preset_resolved.clone(),
                    account_clean,
                    url_clean,
                    note_clean,
                )
            } else {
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

                VaultEntry::new_kv_with_meta(
                    Some(secret_val.to_string()),
                    preset_resolved.clone(),
                    account_clean,
                    url_clean,
                    note_clean,
                )
            };

            let summary = entry.summary(&name);
            vault.entries.insert(name.clone(), entry);
            save_vault(&vault_path, &mut vault, &passphrase)?;
            let cloud_sync = maybe_auto_sync(&vault_path);

            if as_json {
                let mut payload = json!({
                    "status": "saved",
                    "entry": summary
                });
                if let Some(cs) = &cloud_sync {
                    payload["cloud_sync"] = json!(cs);
                }
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            } else {
                if no_secret {
                    println!(
                        "Saved metadata entry '{}' (preset: {}, no secret)",
                        name,
                        preset_resolved.as_deref().unwrap_or("custom")
                    );
                } else {
                    println!(
                        "Saved KV secret '{}' (preset: {})",
                        name,
                        preset_resolved.as_deref().unwrap_or("custom")
                    );
                }
                if let Some(cs) = &cloud_sync {
                    print_auto_sync_outcome(cs);
                }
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
            let note_clean = match note {
                Some(n) => Some(validate_metadata_field("note", &n)?),
                None => None,
            };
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

            let passphrase = resolve_interactive_passphrase(&vault_path, "set-file", false)?;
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
                note_clean,
            );
            let summary = entry.summary(&name);
            vault.entries.insert(name.clone(), entry);
            save_vault(&vault_path, &mut vault, &passphrase)?;
            let cloud_sync = maybe_auto_sync(&vault_path);

            if as_json {
                let mut payload = json!({
                    "status": "saved",
                    "entry": summary
                });
                if let Some(cs) = &cloud_sync {
                    payload["cloud_sync"] = json!(cs);
                }
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            } else {
                println!(
                    "Saved encrypted file '{}' from {} (preset: {})",
                    name,
                    src.display(),
                    preset_resolved.as_deref().unwrap_or("custom")
                );
                if let Some(cs) = &cloud_sync {
                    print_auto_sync_outcome(cs);
                }
            }
            Ok(0)
        }

        Commands::Import {
            target,
            file,
            clipboard,
            clear_clipboard: explicit_clear,
            no_clear_clipboard,
            stdin,
            dry_run,
            yes,
            json: as_json,
        } => {
            if matches!(target.to_ascii_lowercase().as_str(), "notes" | "note") {
                return execute_notes_import(
                    &vault_path,
                    "import notes",
                    clipboard,
                    explicit_clear,
                    no_clear_clipboard,
                    stdin,
                    file.as_deref(),
                    dry_run,
                    yes,
                    as_json,
                );
            }

            let passphrase = resolve_interactive_passphrase(&vault_path, "import", false)?;
            let mut vault = load_vault(&vault_path, &passphrase)?;
            let report = import_target(&mut vault, &target, file.as_deref())?;
            save_vault(&vault_path, &mut vault, &passphrase)?;
            let cloud_sync = maybe_auto_sync(&vault_path);

            if as_json {
                let mut payload = json!({
                    "preset": report.preset,
                    "imported": report.imported
                });
                if let Some(cs) = &cloud_sync {
                    payload["cloud_sync"] = json!(cs);
                }
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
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
                if let Some(cs) = &cloud_sync {
                    print_auto_sync_outcome(cs);
                }
            }
            Ok(0)
        }

        Commands::Paste {
            clipboard,
            clear_clipboard: explicit_clear,
            no_clear_clipboard,
            stdin,
            file,
            dry_run,
            yes,
            json: as_json,
        } => execute_notes_import(
            &vault_path,
            "paste",
            clipboard,
            explicit_clear,
            no_clear_clipboard,
            stdin,
            file.as_deref(),
            dry_run,
            yes,
            as_json,
        ),

        Commands::Notes { action } => execute_notes_blind(&vault_path, action),

        Commands::List {
            preset,
            query,
            json: as_json,
        } => {
            let passphrase = if as_json {
                resolve_passphrase(&vault_path, false)?
            } else {
                resolve_interactive_passphrase(&vault_path, "list", false)?
            };
            let vault = load_vault(&vault_path, &passphrase)?;
            let summaries = vault.summaries_filtered(preset.as_deref(), query.as_deref());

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
                if preset.is_some() || query.is_some() {
                    println!("No matching entries found (0 entries).");
                } else {
                    println!("Vault is empty (0 entries).");
                }
            } else {
                println!(
                    "{:<24} {:<6} {:<11} {:<24} URL / NOTE",
                    "NAME", "TYPE", "PRESET", "ACCOUNT"
                );
                for s in &summaries {
                    let url_note = match (s.url.as_deref(), s.note.as_deref()) {
                        (Some(u), Some(n)) => format!(
                            "{} — {}",
                            sanitize_terminal_display(u),
                            sanitize_terminal_display(n)
                        ),
                        (Some(u), None) => sanitize_terminal_display(u),
                        (None, Some(n)) => sanitize_terminal_display(n),
                        (None, None) => String::new(),
                    };
                    let account_disp = s
                        .account
                        .as_deref()
                        .map(sanitize_terminal_display)
                        .unwrap_or_else(|| "-".to_string());
                    println!(
                        "{:<24} {:<6} {:<11} {:<24} {}",
                        sanitize_terminal_display(&s.name),
                        s.display_type(),
                        s.preset
                            .as_deref()
                            .map(sanitize_terminal_display)
                            .unwrap_or_else(|| "-".to_string()),
                        account_disp,
                        url_note
                    );
                }
            }
            Ok(0)
        }

        Commands::Show {
            name,
            json: as_json,
        } => {
            validate_entry_name(&name)?;
            let passphrase = if as_json {
                resolve_passphrase(&vault_path, false)?
            } else {
                resolve_interactive_passphrase(&vault_path, "show", false)?
            };
            let vault = load_vault(&vault_path, &passphrase)?;
            let entry = vault.entries.get(&name).ok_or_else(|| {
                AppError::not_found(format!("Entry '{name}' not found in vault"))
            })?;
            let summary = entry.summary(&name);
            drop(vault);

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "vault": vault_path.display().to_string(),
                        "zero_plaintext": true,
                        "entry": summary
                    }))
                    .unwrap()
                );
            } else {
                println!("Name:    {}", sanitize_terminal_display(&summary.name));
                println!("Type:    {}", summary.display_type());
                println!(
                    "Preset:  {}",
                    summary
                        .preset
                        .as_deref()
                        .map(sanitize_terminal_display)
                        .unwrap_or_else(|| "-".to_string())
                );
                if let Some(acc) = &summary.account {
                    println!("Account: {}", sanitize_terminal_display(acc));
                }
                if let Some(u) = &summary.url {
                    println!("URL:     {}", sanitize_terminal_display(u));
                }
                if let Some(f) = &summary.filename {
                    println!("File:    {}", sanitize_terminal_display(f));
                }
                if let Some(t) = &summary.target_path {
                    println!("Target:  {}", sanitize_terminal_display(t));
                }
                if let Some(n) = &summary.note {
                    println!("Note:    {}", sanitize_terminal_display(n));
                }
                let secret_status = if !summary.has_secret {
                    "[none]".to_string()
                } else if summary.kind == EntryKind::File {
                    "[hidden — encrypted file; restore via `allkey apply`]".to_string()
                } else {
                    format!(
                        "[hidden — run `allkey copy {name}` or `allkey reveal {name}` in a local terminal]"
                    )
                };
                println!("Secret:  {secret_status}");
                println!("Updated: {}", summary.updated_at);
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
            let passphrase = resolve_interactive_passphrase(&vault_path, "rm", false)?;
            let mut vault = load_vault(&vault_path, &passphrase)?;
            if vault.entries.remove(&name).is_none() {
                return Err(AppError::not_found(format!(
                    "Entry '{name}' not found in vault"
                )));
            }
            save_vault(&vault_path, &mut vault, &passphrase)?;
            let cloud_sync = maybe_auto_sync(&vault_path);
            if as_json {
                let mut payload = json!({
                    "status": "removed",
                    "name": name
                });
                if let Some(cs) = &cloud_sync {
                    payload["cloud_sync"] = json!(cs);
                }
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            } else {
                println!("Removed entry '{name}' from vault.");
                if let Some(cs) = &cloud_sync {
                    print_auto_sync_outcome(cs);
                }
            }
            Ok(0)
        }

        Commands::Copy { name, ttl } => {
            execute_copy(&vault_path, &name, ttl)?;
            Ok(0)
        }

        Commands::Reveal { name } => {
            execute_reveal(&vault_path, &name)?;
            Ok(0)
        }

        Commands::ClipboardClear { ttl } => {
            run_clipboard_clear_worker(ttl)?;
            Ok(0)
        }

        Commands::Run(args) => args.execute(&vault_path, false),
        Commands::Exec(args) => args.execute(&vault_path, true),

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

            let passphrase = resolve_interactive_passphrase(&vault_path, "apply", false)?;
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
            if !recovery_terminal(is_interactive_tty(), io::stdout().is_terminal()) {
                return Err(AppError::new(
                    "tty_confirmation_required",
                    "Recovery requires an interactive terminal on stdin, stdout and stderr.",
                ));
            }
            let passphrase = crate::session::prompt_passphrase(
                "Master passphrase to export the entire vault and display its recovery code: ",
            )?;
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
                println!("  {}", *recovery_code);
                println!("================================================================");
                println!();
                println!("Write this code on paper or store it in a physical safe / offline photo.");
                println!("If you ever forget your master passphrase, recover all keys with:");
                println!("  allkey --vault {} unlock   (enter the recovery code)", out_path.display());
                println!("  # or without allkey: age -d {}", out_path.display());
            }
            Ok(0)
        }

        Commands::Cloud { action } => execute_cloud(&vault_path, action),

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

        Commands::Update {
            check,
            version,
            method,
            force,
            json: as_json,
        } => {
            let report = run_update(&UpdateOptions {
                check,
                version,
                method,
                force,
                quiet_subprocess: as_json,
            })?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!("{}", report.message);
                println!(
                    "  Channel: {} (method: {}, binary: {})",
                    report.channel.as_str(),
                    report.method_used,
                    report.canonical_path
                );
                if let Some(sha) = &report.sha256 {
                    println!("  SHA-256: {sha}");
                }
                if let Some(hint) = &report.command_hint {
                    if report.status != "updated" && report.status != "up_to_date" {
                        println!("  Command: {hint}");
                    }
                }
            }
            Ok(0)
        }

        Commands::Mcp => {
            run_mcp_stdio(&vault_path)?;
            Ok(0)
        }

        Commands::Ui {
            no_open,
            idle_timeout,
        } => execute_ui(&vault_path, no_open, idle_timeout),
    }
}

fn print_auto_sync_outcome(cs: &AutoSyncOutcome) {
    if cs.status == "warning" {
        eprintln!(
            "Warning [cloud:{}]: {}",
            cs.provider,
            cs.message
                .as_deref()
                .unwrap_or("Auto-sync failed; local vault saved safely. Run `allkey cloud push` later.")
        );
    } else {
        println!("Cloud auto-sync [{}]: {}", cs.provider, cs.status);
    }
}

fn print_cloud_report(report: &CloudActionReport) {
    let sha_short = report
        .sha256
        .as_deref()
        .map(|s| format!(" (sha256: {}...)", &s[..s.len().min(12)]))
        .unwrap_or_default();
    println!(
        "Cloud [{}] {}: {} <-> {}{}",
        report.provider, report.direction, report.local_path, report.remote, sha_short
    );
    println!("  Auto-sync: {}", if report.auto_sync { "enabled" } else { "disabled" });
    if let Some(cb) = &report.cred_backend {
        println!("  Credentials stored via: {cb}");
    }
    if let Some(bak) = &report.backup {
        println!("  Backup preserved at: {bak}");
    }
    if let Some(note) = &report.note {
        println!("  Note: {note}");
    }
}

fn execute_cloud(vault_path: &Path, action: CloudCommand) -> Result<i32> {
    match action {
        CloudCommand::Icloud {
            no_auto_sync,
            json: as_json,
        } => {
            let report = setup_icloud(vault_path, !no_auto_sync)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print_cloud_report(&report);
            }
            Ok(0)
        }
        CloudCommand::Github {
            repo,
            no_auto_sync,
            json: as_json,
        } => {
            let report = setup_github(vault_path, repo.as_deref(), !no_auto_sync)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print_cloud_report(&report);
            }
            Ok(0)
        }
        CloudCommand::Webdav {
            url,
            user,
            stdin_pass,
            no_auto_sync,
            json: as_json,
        } => {
            let password: Zeroizing<String> = if stdin_pass {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| AppError::io("Failed reading WebDAV password from stdin", e))?;
                Zeroizing::new(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
            } else if let Ok(env_pw) = std::env::var("ALLKEY_WEBDAV_PASSWORD") {
                if !env_pw.is_empty() {
                    Zeroizing::new(env_pw)
                } else {
                    crate::session::prompt_passphrase("WebDAV app password: ")?
                }
            } else {
                crate::session::prompt_passphrase("WebDAV app password: ")?
            };

            let report = setup_webdav(vault_path, &url, &user, &password, !no_auto_sync)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print_cloud_report(&report);
            }
            Ok(0)
        }
        CloudCommand::Dir {
            path,
            no_auto_sync,
            json: as_json,
        } => {
            let report = setup_dir(vault_path, &path, !no_auto_sync)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print_cloud_report(&report);
            }
            Ok(0)
        }
        CloudCommand::Push { json: as_json } => {
            let report = cloud_push(vault_path)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print_cloud_report(&report);
            }
            Ok(0)
        }
        CloudCommand::Pull { json: as_json } => {
            let report = cloud_pull(vault_path)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print_cloud_report(&report);
            }
            Ok(0)
        }
        CloudCommand::Status { json: as_json } => {
            let status = cloud_status(vault_path)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&status).unwrap());
            } else if !status.enabled {
                println!("Cloud sync: disabled");
                println!("  Local vault: {} (exists: {})", status.local_vault, status.local_exists);
                println!("  Enable with: `allkey cloud icloud`, `allkey cloud github`, `allkey cloud webdav`, or `allkey cloud dir <PATH>`");
            } else {
                println!(
                    "Cloud sync: enabled ({})",
                    status.provider.as_deref().unwrap_or("unknown")
                );
                println!("  Auto-sync:   {}", status.auto_sync);
                if let Some(t) = &status.target {
                    println!("  Target:      {t}");
                }
                if let Some(u) = &status.webdav_user {
                    println!(
                        "  WebDAV user: {u} (credentials: {})",
                        status.webdav_cred_backend.as_deref().unwrap_or("stored")
                    );
                }
                println!("  Local vault: {} (exists: {})", status.local_vault, status.local_exists);
                if let Some(last) = &status.last_synced_at {
                    println!(
                        "  Last synced: {} ({})",
                        last,
                        status.last_direction.as_deref().unwrap_or("synced")
                    );
                }
                println!("  In sync:     {}", status.in_sync);
            }
            Ok(0)
        }
        CloudCommand::Off { json: as_json } => {
            let prev = cloud_off()?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "disabled",
                        "previous_provider": prev,
                        "note": "Local vault.age and remote encrypted copies were NOT deleted."
                    }))
                    .unwrap()
                );
            } else if let Some(p) = prev {
                println!("Cloud sync disabled (was: {p}). Local vault.age was NOT deleted.");
            } else {
                println!("Cloud sync was already disabled.");
            }
            Ok(0)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_notes_import(
    vault_path: &Path,
    operation: &'static str,
    clipboard: bool,
    explicit_clear_clipboard: bool,
    no_clear_clipboard: bool,
    stdin_flag: bool,
    file_opt: Option<&Path>,
    dry_run: bool,
    yes: bool,
    as_json: bool,
) -> Result<i32> {
    let (source_label, raw_text) = if clipboard {
        ("clipboard".to_string(), read_clipboard_text()?)
    } else if let Some(file_path) = file_opt {
        let expanded = expand_tilde_path(file_path)?;
        if !expanded.is_file() {
            return Err(AppError::not_found(format!(
                "Notes file not found: {}",
                expanded.display()
            )));
        }
        (
            format!("file:{}", expanded.display()),
            read_notes_from_file(&expanded)?,
        )
    } else if stdin_flag || !io::stdin().is_terminal() {
        ("stdin".to_string(), read_notes_from_stdin()?)
    } else {
        ("tty".to_string(), read_notes_interactive_tty()?)
    };

    if raw_text.trim().is_empty() {
        return Err(AppError::invalid_input(format!(
            "No text received from {source_label}."
        )));
    }

    // For dry-run, load existing vault if unlocked (for collision awareness), but allow preview even before `init`.
    if dry_run {
        let existing_vault = if vault_path.is_file() {
            resolve_passphrase(vault_path, false)
                .ok()
                .and_then(|pw| load_vault(vault_path, &pw).ok())
        } else {
            None
        };
        let parsed = parse_notes_text(&raw_text, existing_vault.as_ref());
        let masked: Vec<_> = parsed.iter().map(|p| p.to_masked()).collect();

        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "status": "dry_run",
                    "source": source_label,
                    "count": masked.len(),
                    "zero_plaintext": true,
                    "items": masked
                }))
                .unwrap()
            );
        } else if masked.is_empty() {
            println!("No recognizable API keys or credentials found in {source_label} (0 matches).");
        } else {
            println!(
                "Dry-run preview (100% offline, zero plaintext shown) — {} secret(s) detected from {}:",
                masked.len(),
                source_label
            );
            print_masked_preview_table(&masked);
            println!("\nRun without `--dry-run` (or with `--yes`) to encrypt and save into vault.age.");
        }
        return Ok(0);
    }

    let passphrase = resolve_interactive_passphrase(
        vault_path, operation, stdin_flag && !clipboard && file_opt.is_none(),
    )?;
    let mut vault = load_vault(vault_path, &passphrase)?;
    let parsed = parse_notes_text(&raw_text, Some(&vault));

    if parsed.is_empty() {
        return Err(AppError::not_found(format!(
            "No recognizable API keys or credentials detected in {source_label}."
        )));
    }

    let masked: Vec<_> = parsed.iter().map(|p| p.to_masked()).collect();

    if !as_json {
        println!(
            "Detected {} secret(s) offline from {} (masked preview):",
            masked.len(),
            source_label
        );
        print_masked_preview_table(&masked);
    }

    if !yes {
        let confirmed = confirm_notes_import_interactive(parsed.len())?;
        if !confirmed {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "aborted",
                        "source": source_label,
                        "count": masked.len(),
                        "zero_plaintext": true,
                        "items": masked
                    }))
                    .unwrap()
                );
            } else {
                println!("Import cancelled. Vault was not modified.");
            }
            return Ok(0);
        }
    }

    apply_parsed_notes_to_vault(&mut vault, &parsed);
    save_vault(vault_path, &mut vault, &passphrase)?;
    let cloud_sync = maybe_auto_sync(vault_path);

    let should_clear = (clipboard && !no_clear_clipboard) || explicit_clear_clipboard;
    let mut clipboard_cleared = false;
    let mut clipboard_warning: Option<String> = None;
    if should_clear {
        match clear_clipboard() {
            Ok(()) => clipboard_cleared = true,
            Err(e) => clipboard_warning = Some(e.message),
        }
    }

    if as_json {
        let mut payload = json!({
            "status": "imported",
            "source": source_label,
            "count": masked.len(),
            "zero_plaintext": true,
            "clipboard_cleared": clipboard_cleared,
            "items": masked,
            "reminder": "Delete plaintext API keys from your original Apple Note / text file now."
        });
        if let Some(w) = &clipboard_warning {
            payload["clipboard_warning"] = json!(w);
        }
        if let Some(cs) = &cloud_sync {
            payload["cloud_sync"] = json!(cs);
        }
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        println!(
            "\nEncrypted and saved {} secret(s) into {}",
            masked.len(),
            vault_path.display()
        );
        if clipboard_cleared {
            println!("System clipboard cleared automatically.");
        } else if let Some(w) = &clipboard_warning {
            eprintln!("Warning: could not clear clipboard automatically ({w}).");
        }
        if let Some(cs) = &cloud_sync {
            print_auto_sync_outcome(cs);
        }
        println!("Reminder: Delete the plaintext keys from your original Apple Note now!");
    }

    Ok(0)
}

fn execute_notes_blind(vault_path: &Path, action: NotesCommand) -> Result<i32> {
    match action {
        NotesCommand::List {
            folder,
            dir,
            json: as_json,
        } => {
            let items = list_notes(folder.as_deref(), dir.as_deref())?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&items).unwrap());
            } else if items.is_empty() {
                println!("No unlocked notes found (0 items).");
            } else {
                println!(
                    "{:<28} {:<16} {:<10} {:<26} ID",
                    "TITLE", "FOLDER", "CANDIDATES", "MODIFIED"
                );
                println!("{}", "-".repeat(96));
                for item in &items {
                    println!(
                        "{:<28} {:<16} {:<10} {:<26} {}",
                        item.title,
                        item.folder,
                        item.candidate_count,
                        item.modified_at,
                        item.id
                    );
                }
            }
            Ok(0)
        }

        NotesCommand::Mask {
            title,
            id,
            folder,
            dir,
            file,
            clipboard,
            stdin,
            json: as_json,
        } => {
            let implicit_stdin = !stdin
                && !clipboard
                && file.is_none()
                && title.is_none()
                && id.is_none()
                && !io::stdin().is_terminal();
            let source = NoteMaskSource {
                title,
                id,
                folder,
                dir,
                file,
                clipboard,
                stdin: stdin || implicit_stdin,
            };
            let report = mask_note_and_create_session(vault_path, &source, !implicit_stdin)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!(
                    "Masked {} secret(s) locally (session: {}, expires: {}, zero plaintext):",
                    report.secret_count, report.session_id, report.expires_at
                );
                if let Some(t) = &report.note_title {
                    println!("Note: {t}");
                }
                println!("--- MASKED SKELETON (SAFE FOR AI) ---");
                println!("{}", report.masked_text);
                println!("--- END MASKED SKELETON ---");
                println!(
                    "\nNext: let AI classify placeholders, then run:\n  allkey notes commit --session {} --mapping '[...]'",
                    report.session_id
                );
            }
            Ok(0)
        }

        NotesCommand::Commit {
            session,
            mapping,
            mapping_file,
            json: as_json,
        } => {
            let raw_mapping = if let Some(m) = mapping {
                m
            } else if let Some(mf) = mapping_file {
                let expanded = expand_tilde_path(&mf)?;
                if !expanded.is_file() {
                    return Err(AppError::not_found(format!(
                        "Mapping file not found: {}",
                        expanded.display()
                    )));
                }
                fs::read_to_string(&expanded).map_err(|e| {
                    AppError::io(&format!("Failed reading mapping file {}", expanded.display()), e)
                })?
            } else {
                return Err(AppError::invalid_input(
                    "Specify either --mapping '<JSON>' or --mapping-file <PATH>",
                ));
            };

            let parsed = parse_mapping_json(&raw_mapping)?;
            let report = commit_note_session(vault_path, &session, &parsed, true)?;

            if as_json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!(
                    "Committed {} secret(s) into {} ({} skipped; mask session '{}' destroyed, zero plaintext):",
                    report.imported_count,
                    vault_path.display(),
                    report.skipped_count,
                    report.session_id
                );
                for entry in &report.entries {
                    println!(
                        "  + {} [{}] {}",
                        entry.name,
                        entry.preset.as_deref().unwrap_or("custom"),
                        entry.note.as_deref().unwrap_or("")
                    );
                }
                if let Some(cs) = &report.cloud_sync {
                    print_auto_sync_outcome(cs);
                }
            }
            Ok(0)
        }
    }
}

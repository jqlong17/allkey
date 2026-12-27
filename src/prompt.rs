//! Only `run` and `exec` may opt into desktop prompts. Piped input always belongs to the child.
use crate::access::{is_remote_ssh_session, is_strict_interactive_tty};
use crate::apply::is_interactive_tty;
use crate::error::{AppError, Result};
use crate::paths::{cache_dir, ensure_dir_secure, load_config};
use crate::session::{
    available_passphrase, load_cached_passphrase, prompt_passphrase, store_passphrase,
    vault_account_id, vault_locked, DEFAULT_TTL_SECS,
};
use crate::vault::{load_vault, VaultData};
use clap::ValueEnum;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as desktop;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as desktop;
#[cfg(any(target_os = "linux", all(test, unix)))]
mod linux;
#[cfg(target_os = "linux")]
use linux as desktop;

const TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum PromptMode {
    Auto,
    Gui,
    Tty,
    Never,
}

impl PromptMode {
    pub(crate) fn resolve(non_interactive: bool, cli: Option<Self>) -> Result<Self> {
        if non_interactive {
            return Ok(Self::Never);
        }
        if let Some(mode) = cli {
            return Ok(mode);
        }
        match load_config().prompt {
            None => Ok(Self::Tty),
            Some(mode) => Self::from_str(&mode, false).map_err(|_| {
                AppError::invalid_input("Invalid config prompt. Use auto, gui, tty or never.")
            }),
        }
    }

    fn route(self, tty: bool, remote: bool, ci: bool) -> Self {
        match self {
            Self::Never => Self::Never,
            Self::Auto | Self::Gui if ci => Self::Never,
            Self::Auto | Self::Tty if tty => Self::Tty,
            Self::Auto | Self::Gui if !remote => Self::Gui,
            _ => Self::Never,
        }
    }
}

struct Answer {
    password: Zeroizing<String>,
    remember: bool,
}

fn cancelled() -> AppError {
    AppError::new("prompt_cancelled", "Vault authorization was cancelled.")
}

fn timeout() -> AppError {
    AppError::new("prompt_timeout", "Vault authorization timed out.")
}

fn unavailable() -> AppError {
    AppError::new(
        "vault_locked",
        "No local desktop prompt available. Run `allkey unlock` in a terminal.",
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecAuthPlan {
    /// Real 3-stream interactive TTY or explicit `ALLKEY_PASSPHRASE`:
    /// may follow standard `load_for_run` (including reusing unlocked session cache).
    Standard,
    /// Non-TTY without `ALLKEY_PASSPHRASE` with explicit `--prompt gui`:
    /// MUST NOT reuse unlocked session cache; forces fresh local desktop approval dialog.
    ForceLocalGuiPrompt,
}

/// Pure authorization policy for `allkey exec` (unredacted direct execution).
///
/// Security invariant (blocks H-1 privilege escalation from AI agents under an unlocked session):
/// - In a real 3-stream TTY (`strict_tty`) or controlled CI/automation (`has_env_passphrase`),
///   normal credential resolution applies.
/// - In any non-TTY piped environment without `ALLKEY_PASSPHRASE`, cached unlock sessions are
///   NEVER reused for unredacted `exec`. Only explicit `--prompt gui` is allowed to request a
///   fresh interactive local desktop dialog; all other modes (`tty`, `auto`, `never`) fail closed
///   with `tty_required`.
pub fn verify_exec_authorization(
    mode: PromptMode,
    strict_tty: bool,
    has_env_passphrase: bool,
) -> Result<ExecAuthPlan> {
    if strict_tty || has_env_passphrase {
        return Ok(ExecAuthPlan::Standard);
    }
    if mode == PromptMode::Gui {
        return Ok(ExecAuthPlan::ForceLocalGuiPrompt);
    }
    Err(AppError::new(
        "tty_required",
        "Refusing `allkey exec` in a non-interactive/piped environment without explicit authorization: \
         unlocked session caches cannot be reused for unredacted execution. \
         AI agents must use `allkey run` (with real-time output redaction). \
         For trusted human-launched non-TTY services, run from a real interactive terminal, \
         set `ALLKEY_PASSPHRASE` explicitly, or pass `--prompt gui` on a local desktop for interactive approval.",
    ))
}

pub(crate) fn load_for_exec(
    path: &Path,
    mode: PromptMode,
    program: &str,
    keys: &[String],
    presets: &[String],
    all: bool,
) -> Result<VaultData> {
    let strict_tty = is_strict_interactive_tty();
    let has_env_passphrase = std::env::var("ALLKEY_PASSPHRASE")
        .map(|v| !v.is_empty())
        .unwrap_or(false);

    match verify_exec_authorization(mode, strict_tty, has_env_passphrase)? {
        ExecAuthPlan::Standard => load_for_run(path, mode, program, keys, presets, all, true),
        ExecAuthPlan::ForceLocalGuiPrompt => {
            // Strictly skip cached sessions (`available_passphrase` / `load_cached_passphrase`).
            // Also enforce SSH / CI blocks just like `PromptMode::Gui`.
            let remote = is_remote_ssh_session();
            let ci = std::env::var_os("CI").is_some();
            if PromptMode::Gui.route(false, remote, ci) != PromptMode::Gui {
                return Err(vault_locked());
            }
            if !path.is_file() {
                return Err(AppError::not_found(
                    "Vault not found. Run `allkey init` first.",
                ));
            }
            let description = request_description(program, keys, presets, all, true);
            let dir = cache_dir()?;
            ensure_dir_secure(&dir)?;
            let lock_path = dir.join(format!("prompt-{}.lock", vault_account_id(path)));
            let deadline = Instant::now() + TIMEOUT;
            let (_lock, waited) = lock_prompt(&lock_path, deadline)?;
            // Never ride another request's unlock for unredacted non-TTY exec.
            if waited {
                return Err(vault_locked());
            }
            let answer = desktop::ask(&description, deadline)?;
            if Instant::now() >= deadline {
                return Err(timeout());
            }
            if answer.password.is_empty() {
                return Err(AppError::invalid_input("Passphrase cannot be empty"));
            }
            let vault = load_vault(path, &answer.password)?;
            if answer.remember {
                store_passphrase(path, &answer.password, DEFAULT_TTL_SECS, false)?;
            }
            Ok(vault)
        }
    }
}

pub(crate) fn load_for_run(
    path: &Path,
    mode: PromptMode,
    program: &str,
    keys: &[String],
    presets: &[String],
    all: bool,
    unredacted: bool,
) -> Result<VaultData> {
    if let Some(password) = available_passphrase(path)? {
        return load_vault(path, &password);
    }

    // A piped child may still have a controlling terminal. Never open it on a pipe.
    let remote = ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"]
        .iter()
        .any(|key| std::env::var_os(key).is_some());
    match mode.route(
        is_interactive_tty(),
        remote,
        std::env::var_os("CI").is_some(),
    ) {
        PromptMode::Tty => load_vault(path, &prompt_passphrase("Master passphrase: ")?),
        PromptMode::Gui => {
            if !path.is_file() {
                return Err(AppError::not_found(
                    "Vault not found. Run `allkey init` first.",
                ));
            }
            let description = request_description(program, keys, presets, all, unredacted);
            let dir = cache_dir()?;
            ensure_dir_secure(&dir)?;
            let lock_path = dir.join(format!("prompt-{}.lock", vault_account_id(path)));
            let deadline = Instant::now() + TIMEOUT;
            let (_lock, waited) = lock_prompt(&lock_path, deadline)?;
            if let Some(password) = load_cached_passphrase(path)? {
                return load_vault(path, &password);
            }
            // A one-shot approval belongs only to the original request. Don't queue more dialogs.
            if waited {
                return Err(vault_locked());
            }
            let answer = desktop::ask(&description, deadline)?;
            if Instant::now() >= deadline {
                return Err(timeout());
            }
            if answer.password.is_empty() {
                return Err(AppError::invalid_input("Passphrase cannot be empty"));
            }
            let vault = load_vault(path, &answer.password)?;
            if answer.remember {
                store_passphrase(path, &answer.password, DEFAULT_TTL_SECS, false)?;
            }
            Ok(vault)
        }
        _ => Err(vault_locked()),
    }
}

fn lock_prompt(path: &Path, deadline: Instant) -> Result<(File, bool)> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    // Leave the empty inode in place. Closing it releases the OS lock even after a crash.
    let file = options
        .open(path)
        .map_err(|e| AppError::io("Opening prompt lock", e))?;
    let mut waited = false;
    loop {
        if Instant::now() >= deadline {
            return Err(timeout());
        }
        match file.try_lock() {
            Ok(()) => return Ok((file, waited)),
            Err(TryLockError::WouldBlock) => {
                waited = true;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(TryLockError::Error(e)) => return Err(AppError::io("Locking prompt", e)),
        }
    }
}

fn request_description(
    program: &str,
    keys: &[String],
    presets: &[String],
    all: bool,
    unredacted: bool,
) -> String {
    // Keep untrusted labels out of markup, control sequences and pinentry commands.
    fn label(text: &str) -> String {
        let mut safe: String = text
            .chars()
            .take(48)
            .map(|c| {
                if c.is_alphanumeric() || "._-+".contains(c) {
                    c
                } else {
                    '?'
                }
            })
            .collect();
        if text.chars().nth(48).is_some() {
            safe.push_str("...");
        }
        safe
    }
    let name = Path::new(program)
        .file_name()
        .and_then(|p| p.to_str())
        .unwrap_or("?");
    let mut description = if unredacted {
        format!("Program: {} (unredacted exec)\n", label(name))
    } else {
        format!("Program: {}\n", label(name))
    };
    if all {
        description.push_str("Requests ALL key-value secrets");
    } else {
        let entries = keys
            .iter()
            .map(|k| label(k))
            .chain(presets.iter().map(|p| format!("preset {}", label(p))));
        let mut names = entries.take(3).collect::<Vec<_>>().join(", ");
        let count = keys.len() + presets.len();
        if count > 3 {
            names.push_str(&format!(" (+{} more)", count - 3));
        }
        description.push_str(&format!("Requests: {names}"));
    }
    description
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod desktop {
    use super::*;
    pub(super) fn ask(_: &str, _: Instant) -> Result<Answer> {
        Err(unavailable())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PromptMode::*;

    #[test]
    fn routes_only_interactive_terminals_or_opted_in_local_desktops() {
        for remote in [true, false] {
            for tty in [true, false] {
                assert_eq!(Never.route(tty, remote, false), Never);
                assert_eq!(Tty.route(tty, remote, false), if tty { Tty } else { Never });
                assert_eq!(Auto.route(tty, remote, true), Never);
                assert_eq!(Gui.route(tty, remote, true), Never);
                assert_eq!(
                    Gui.route(tty, remote, false),
                    if remote { Never } else { Gui }
                );
                assert_eq!(
                    Auto.route(tty, remote, false),
                    if tty {
                        Tty
                    } else if remote {
                        Never
                    } else {
                        Gui
                    }
                );
            }
        }
        assert_eq!(PromptMode::resolve(true, Some(Gui)).unwrap(), Never);
    }

    #[test]
    fn exec_authorization_truth_table_blocks_non_tty_session_reuse() {
        for mode in [Auto, Gui, Tty, Never] {
            for strict_tty in [true, false] {
                for has_env in [true, false] {
                    let res = verify_exec_authorization(mode, strict_tty, has_env);
                    if strict_tty || has_env {
                        assert_eq!(
                            res.unwrap(),
                            ExecAuthPlan::Standard,
                            "expected Standard for mode={mode:?}, strict_tty={strict_tty}, has_env={has_env}"
                        );
                    } else if mode == Gui {
                        assert_eq!(
                            res.unwrap(),
                            ExecAuthPlan::ForceLocalGuiPrompt,
                            "expected ForceLocalGuiPrompt for non-TTY Gui without env"
                        );
                    } else {
                        let err = res.unwrap_err();
                        assert_eq!(
                            err.code, "tty_required",
                            "expected tty_required for mode={mode:?}, strict_tty={strict_tty}, has_env={has_env}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn description_excludes_paths_and_escapes_untrusted_labels() {
        let text = request_description(
            "/private/example/tool",
            &["API_KEY".into()],
            &["ai\nGETPIN%0a".into()],
            false,
            false,
        );
        assert_eq!(
            text,
            "Program: tool\nRequests: API_KEY, preset ai?GETPIN?0a"
        );
        assert!(request_description("tool", &[], &[], true, false).contains("ALL key-value secrets"));
        let exec_text = request_description("/usr/bin/ssh", &["SSH_TOKEN".into()], &[], false, true);
        assert_eq!(
            exec_text,
            "Program: ssh (unredacted exec)\nRequests: SSH_TOKEN"
        );
    }

    #[test]
    fn same_vault_dialog_is_exclusive_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dialog.lock");
        let (guard, waited) = lock_prompt(&path, Instant::now() + TIMEOUT).unwrap();
        assert!(!waited);
        let err = lock_prompt(&path, Instant::now() + Duration::from_millis(20)).unwrap_err();
        assert_eq!(err.code, "prompt_timeout");
        drop(guard);
        assert!(lock_prompt(&path, Instant::now() + TIMEOUT).is_ok());
        assert_eq!(std::fs::metadata(path).unwrap().len(), 0);
    }
}

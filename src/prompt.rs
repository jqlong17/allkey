//! `run` and explicitly authorized `exec` may prompt with pipes. Management commands
//! use local device verification when an enrolled local desktop terminal is available.
use crate::apply::is_interactive_tty;
use crate::error::{AppError, Result};
use crate::paths::{cache_dir, ensure_dir_secure, load_config};
use crate::session::{
    available_passphrase, load_cached_passphrase, prompt_passphrase, store_passphrase,
    vault_account_id, vault_locked,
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
pub(crate) mod linux;
#[cfg(target_os = "linux")]
use linux as desktop;

const TIMEOUT: Duration = Duration::from_secs(60);
const SHARED_MINUTES: u64 = 15;
#[cfg(target_os = "linux")]
const SCOPE_NOTE: &str =
    "Run once by default. Sharing unlocks the whole vault for other commands by this OS user.";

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

    fn route(self, tty: bool, remote: bool, ci: bool, enrolled: bool) -> Self {
        match self {
            Self::Never => Self::Never,
            Self::Auto | Self::Gui if ci => Self::Never,
            Self::Auto if !remote && enrolled => Self::Gui,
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

pub(crate) fn timeout() -> AppError {
    AppError::new("prompt_timeout", "Vault authorization timed out.")
}

fn unavailable() -> AppError {
    AppError::new(
        "vault_locked",
        "No local desktop prompt available. Run `allkey unlock` in a terminal.",
    )
}

/// Resolve a passphrase for an interactive management command. Existing env/session
/// credentials win; on an enrolled local desktop terminal, use system verification
/// before falling back to hidden terminal input.
pub(crate) fn resolve_interactive_passphrase(
    path: &Path,
    operation: &'static str,
    explicit_stdin: bool,
) -> Result<Zeroizing<String>> {
    use std::io::IsTerminal;
    if let Some(password) = available_passphrase(path)? {
        return Ok(password);
    }
    if !command_terminal(
        std::io::stdin().is_terminal(),
        std::io::stderr().is_terminal(),
        explicit_stdin,
    ) {
        return Err(vault_locked());
    }
    #[cfg(any(target_os = "macos", windows))]
    if command_may_prompt_device(
        remote_session(),
        std::env::var_os("CI").is_some(),
        path.is_file() && desktop::local_desktop(),
    ) {
        let deadline = Instant::now() + TIMEOUT;
        if device_offered(path, deadline)? {
            let (_lock, waited) = vault_prompt_lock(path, deadline)?;
            if let Some(password) = available_passphrase(path)? {
                return Ok(password);
            }
            if waited {
                return Err(vault_locked());
            }
            let description = command_description(path, operation);
            let reason = format!("{description}\nScope: this command only");
            return device_passphrase(path, reason, deadline);
        }
    }
    crate::session::read_hidden(&format!(
        "{}\nMaster passphrase: ",
        command_description(path, operation)
    ))
}

fn command_terminal(stdin_tty: bool, stderr_tty: bool, explicit_stdin: bool) -> bool {
    stderr_tty && (stdin_tty || explicit_stdin)
}

#[cfg(any(target_os = "macos", windows, test))]
fn command_may_prompt_device(remote: bool, ci: bool, local_desktop: bool) -> bool {
    !remote && !ci && local_desktop
}

pub(crate) fn command_description(path: &Path, operation: &str) -> String {
    let vault = path.file_name().and_then(|p| p.to_str()).unwrap_or("?");
    format!("allkey {operation}\nVault: {}", label(vault))
}

pub(crate) fn device_passphrase(
    path: &Path,
    reason: String,
    deadline: Instant,
) -> Result<Zeroizing<String>> {
    let vault = path.to_owned();
    wait_for_prompt(deadline, move || crate::device::unlock(&vault, &reason))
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

pub(crate) fn load_for_run(
    path: &Path,
    mode: PromptMode,
    program: &str,
    keys: &[String],
    presets: &[String],
    all: bool,
    exec: Option<ExecAuthPlan>,
) -> Result<VaultData> {
    // Piped exec must skip both cache reads, including the one after taking the prompt lock.
    let fresh = exec == Some(ExecAuthPlan::ForceLocalGuiPrompt);
    if !fresh {
        if let Some(password) = available_passphrase(path)? {
            return load_vault(path, &password);
        }
    } else if mode != PromptMode::Gui {
        return Err(vault_locked());
    }

    // A piped child may still have a controlling terminal. Never open it on a pipe.
    let remote = remote_session();
    let ci = std::env::var_os("CI").is_some();
    let deadline = Instant::now() + TIMEOUT;
    #[cfg(any(target_os = "macos", windows))]
    let enrolled = matches!(mode, PromptMode::Auto | PromptMode::Gui)
        && !remote
        && !ci
        && path.is_file()
        && desktop::local_desktop()
        && device_offered(path, deadline)?;
    #[cfg(not(any(target_os = "macos", windows)))]
    let enrolled = false;
    match mode.route(is_interactive_tty(), remote, ci, enrolled) {
        PromptMode::Tty => {
            let prompt = if exec.is_some() {
                "allkey exec (unredacted output)\nMaster passphrase: "
            } else {
                "Master passphrase: "
            };
            load_vault(path, &prompt_passphrase(prompt)?)
        }
        PromptMode::Gui => {
            if !path.is_file() {
                return Err(AppError::not_found(
                    "Vault not found. Run `allkey init` first.",
                ));
            }
            let (_lock, waited) = vault_prompt_lock(path, deadline)?;
            if !fresh {
                if let Some(password) = load_cached_passphrase(path)? {
                    return load_vault(path, &password);
                }
            }
            // A one-shot approval belongs only to the original request. Don't queue more dialogs.
            if waited {
                return Err(vault_locked());
            }
            let request = Request::new(path, program, keys, presets, all, exec.is_some());
            #[cfg(not(any(target_os = "macos", windows)))]
            let request = request.description();
            let answer = desktop::ask(path, &request, enrolled, deadline)?;
            if Instant::now() >= deadline {
                return Err(timeout());
            }
            if answer.password.is_empty() {
                return Err(AppError::invalid_input("Passphrase cannot be empty"));
            }
            let vault = load_vault(path, &answer.password)?;
            if answer.remember {
                store_passphrase(path, &answer.password, SHARED_MINUTES * 60, false)?;
            }
            Ok(vault)
        }
        _ => Err(vault_locked()),
    }
}

fn remote_session() -> bool {
    ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"]
        .iter()
        .any(|key| std::env::var_os(key).is_some())
}

pub(crate) fn device_terminal_lock(path: &Path) -> Result<(File, Instant)> {
    if !is_interactive_tty() || remote_session() || std::env::var_os("CI").is_some() {
        return Err(AppError::new(
            "device_unavailable",
            "Use a local interactive desktop terminal.",
        ));
    }
    #[cfg(any(target_os = "macos", windows))]
    if desktop::local_desktop() {
        let deadline = Instant::now() + TIMEOUT;
        let (guard, _) = vault_prompt_lock(path, deadline)?;
        if desktop::local_desktop() {
            return Ok((guard, deadline));
        }
    }
    let _ = path;
    Err(AppError::new(
        "device_unavailable",
        "Device unlock requires a local Mac or Windows desktop.",
    ))
}

#[cfg(any(target_os = "macos", windows))]
fn device_offered(path: &Path, deadline: Instant) -> Result<bool> {
    let vault = path.to_owned();
    // A missing or inaccessible binding still permits manual passphrase entry.
    wait_for_prompt(deadline, move || {
        Ok(crate::device::enrolled(&vault).unwrap_or(false))
    })
}

#[cfg(any(target_os = "macos", windows, test))]
fn device_reason(description: &str, remember: bool) -> String {
    if remember {
        format!("Share this vault for {SHARED_MINUTES} minutes with other commands by this OS user\n{description}")
    } else {
        format!("Run once\n{description}")
    }
}

#[cfg(target_os = "macos")]
fn device_answer(
    path: &Path,
    description: &str,
    remember: bool,
    deadline: Instant,
) -> Result<Answer> {
    let reason = device_reason(description, remember);
    let password = device_passphrase(path, reason, deadline)?;
    Ok(Answer { password, remember })
}

// Native authentication can outlive the dialog deadline. Only the caller can
// start a child or write a session, so a late result cannot grant access.
fn wait_for_prompt<T: Send + 'static>(
    deadline: Instant,
    verify: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    if Instant::now() >= deadline {
        return Err(timeout());
    }
    let (send, recv) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let result = if Instant::now() < deadline {
                verify()
            } else {
                Err(timeout())
            };
            let _ = send.send(result);
        })
        .map_err(|_| unavailable())?;
    match recv.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(_) if Instant::now() >= deadline => Err(timeout()),
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(timeout()),
        Err(_) => Err(unavailable()),
    }
}

fn vault_prompt_lock(path: &Path, deadline: Instant) -> Result<(File, bool)> {
    let dir = cache_dir()?;
    ensure_dir_secure(&dir)?;
    lock_prompt(
        &dir.join(format!("prompt-{}.lock", vault_account_id(path))),
        deadline,
    )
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

struct Request {
    program: String,
    vault: String,
    keys: Vec<String>,
    presets: Vec<String>,
    more: usize,
    all: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    unredacted: bool,
}

impl Request {
    const LIMIT: usize = 3;

    fn new(
        path: &Path,
        program: &str,
        keys: &[String],
        presets: &[String],
        all: bool,
        unredacted: bool,
    ) -> Self {
        let filename = |p: &Path| label(p.file_name().and_then(|s| s.to_str()).unwrap_or("?"));
        let count = keys.len() + presets.len();
        let keys: Vec<_> = keys
            .iter()
            .take(Self::LIMIT)
            .map(|key| label(key))
            .collect();
        let presets = presets
            .iter()
            .take(Self::LIMIT - keys.len())
            .map(|p| label(p))
            .collect();
        let mut program = filename(Path::new(program));
        if unredacted {
            program.push_str(" (unredacted exec)");
        }
        Self {
            program,
            vault: filename(path),
            keys,
            presets,
            more: count.saturating_sub(Self::LIMIT),
            all,
            unredacted,
        }
    }

    fn items(&self, preset: &str) -> Vec<String> {
        self.keys
            .iter()
            .cloned()
            .chain(self.presets.iter().map(|p| format!("{preset} {p}")))
            .collect()
    }

    #[cfg(any(target_os = "macos", windows, test))]
    fn display_details(&self, zh: bool) -> (String, Vec<String>) {
        let mut title = if zh {
            "请求的凭据"
        } else {
            "Requested credentials"
        }
        .to_owned();
        if self.all {
            let all = if zh {
                "全部键值凭据"
            } else {
                "All key-value secrets"
            };
            return (title, vec![all.into()]);
        }
        if self.more > 0 {
            let more = if zh {
                format!("（另有 {} 项）", self.more)
            } else {
                format!(" (+{} more)", self.more)
            };
            title.push_str(&more);
        }
        let mut items = self.items(if zh { "预设" } else { "preset" });
        for name in &mut items {
            // Only the display label gets soft line breaks. Keep the original key for lookup.
            *name = name.replace('_', "_\u{200b}");
        }
        (title, items)
    }

    fn description(&self) -> String {
        let mut text = format!("Program: {}\nVault: {}\n", self.program, self.vault);
        if self.all {
            text.push_str("Requests ALL key-value secrets");
        } else {
            text.push_str("Requests: ");
            text.push_str(&self.items("preset").join(", "));
            if self.more > 0 {
                text.push_str(&format!(" (+{} more)", self.more));
            }
        }
        text
    }
}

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

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod desktop {
    use super::*;
    pub(super) fn ask(_: &Path, _: &str, _: bool, _: Instant) -> Result<Answer> {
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
                assert_eq!(Never.route(tty, remote, false, false), Never);
                assert_eq!(
                    Tty.route(tty, remote, false, false),
                    if tty { Tty } else { Never }
                );
                assert_eq!(Auto.route(tty, remote, true, false), Never);
                assert_eq!(Gui.route(tty, remote, true, false), Never);
                assert_eq!(
                    Gui.route(tty, remote, false, false),
                    if remote { Never } else { Gui }
                );
                assert_eq!(
                    Auto.route(tty, remote, false, false),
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
    fn enrollment_only_changes_auto_on_a_local_desktop() {
        for tty in [false, true] {
            assert_eq!(Auto.route(tty, false, false, true), Gui);
            assert_eq!(
                Auto.route(tty, true, false, true),
                if tty { Tty } else { Never }
            );
            assert_eq!(Gui.route(tty, true, false, true), Never);
            assert_eq!(
                Tty.route(tty, false, false, true),
                if tty { Tty } else { Never }
            );
            assert_eq!(Never.route(tty, false, false, true), Never);
            assert_eq!(Auto.route(tty, false, true, true), Never);
            assert_eq!(Gui.route(tty, false, true, true), Never);
        }
        assert!(device_reason("tool", false).contains("Run once"));
        assert!(device_reason("tool", true).contains("15 minutes"));
    }

    #[test]
    fn management_commands_use_device_only_on_local_desktop_terminals() {
        assert!(command_terminal(true, true, false));
        assert!(command_terminal(false, true, true));
        assert!(!command_terminal(false, true, false));
        assert!(!command_terminal(true, false, false));
        assert!(!command_terminal(false, false, true));
        assert!(command_may_prompt_device(false, false, true));
        assert!(!command_may_prompt_device(true, false, true));
        assert!(!command_may_prompt_device(false, true, true));
        assert!(!command_may_prompt_device(false, false, false));
        assert_eq!(
            command_description(Path::new("/private/test\r.age"), "notes commit"),
            "allkey notes commit\nVault: test?.age"
        );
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
        let request = Request::new(
            Path::new("/private/example/demo.age"),
            "/private/example/tool",
            &["API_KEY".into()],
            &["ai\nGETPIN%0a".into()],
            false,
            false,
        );
        assert_eq!(
            request.description(),
            "Program: tool\nVault: demo.age\nRequests: API_KEY, preset ai?GETPIN?0a"
        );
        let exec = Request::new(Path::new("demo.age"), "/bin/ssh", &[], &[], true, true);
        assert_eq!(exec.program, "ssh (unredacted exec)");
        assert!(exec.description().starts_with("Program: ssh (unredacted exec)\nVault: demo.age\n"));
        assert!(Request::new(Path::new("demo.age"), "tool", &[], &[], true, false)
            .description()
            .contains("ALL key-value secrets"));
    }

    #[test]
    fn native_prompt_respects_cancellation_and_the_original_deadline() {
        let approved = wait_for_prompt(Instant::now() + TIMEOUT, || Ok(7)).unwrap();
        assert_eq!(approved, 7);
        let denied = wait_for_prompt(Instant::now() + TIMEOUT, || Err::<(), _>(cancelled()));
        assert_eq!(denied.unwrap_err().code, "prompt_cancelled");
        let expired = wait_for_prompt(
            Instant::now() - Duration::from_millis(1),
            || -> Result<()> { panic!("expired request must not invoke authentication") },
        );
        assert_eq!(expired.unwrap_err().code, "prompt_timeout");
        let expired = device_passphrase(Path::new("expired.age"), String::new(), Instant::now());
        assert_eq!(expired.err().unwrap().code, "prompt_timeout");
        let late = wait_for_prompt(Instant::now() + Duration::from_millis(10), || {
            std::thread::sleep(Duration::from_millis(100));
            Ok(7)
        });
        assert_eq!(late.unwrap_err().code, "prompt_timeout");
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

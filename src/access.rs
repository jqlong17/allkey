use crate::clipboard::{
    generate_clipboard_nonce_hex, salted_clipboard_digest, spawn_detached_clipboard_clear,
    validate_clipboard_ttl, ClipboardBackend, SystemClipboard,
};
pub use crate::clipboard::{DEFAULT_CLIPBOARD_TTL_SECS, MAX_CLIPBOARD_TTL_SECS};
use crate::error::{AppError, Result};
use crate::vault::{load_vault, validate_entry_name, EntryKind};
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitiveOp {
    Copy,
    Reveal,
}

impl SensitiveOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            SensitiveOp::Copy => "copy",
            SensitiveOp::Reveal => "reveal",
        }
    }
}

/// Strict three-stream TTY guard: ALL of stdin, stdout, and stderr must be attached to a real terminal.
/// Blocks command substitution (`$(allkey reveal ...)`), pipes (`allkey reveal ... | cat`),
/// file redirection (`allkey reveal ... > leak.txt`), and non-interactive AI agent subprocesses.
pub fn is_strict_interactive_tty() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal() && io::stderr().is_terminal()
}

/// Detect whether the current process is running inside a remote SSH session.
/// Used to block `allkey copy` from writing secrets to a remote host's physical desktop clipboard.
pub fn is_remote_ssh_session() -> bool {
    ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"]
        .iter()
        .any(|key| std::env::var_os(key).is_some_and(|v| !v.is_empty()))
}

/// Interactive re-authentication boundary for human-only sensitive plaintext operations.
///
/// Designed as a trait so future hardware user-presence providers (e.g. Touch ID / Windows Hello)
/// can plug in cleanly alongside `TtyReauthProvider`.
pub trait ReauthProvider {
    fn verify_passphrase(
        &self,
        op: SensitiveOp,
        key_name: &str,
        vault_path: &Path,
    ) -> Result<Zeroizing<String>>;
}

/// Default production re-authentication provider: forces fresh hidden master-passphrase input
/// directly from the terminal. Strictly ignores `ALLKEY_PASSPHRASE` and any unlocked session cache,
/// and never creates or refreshes a cached session.
#[derive(Debug, Default, Clone, Copy)]
pub struct TtyReauthProvider;

impl ReauthProvider for TtyReauthProvider {
    fn verify_passphrase(
        &self,
        op: SensitiveOp,
        key_name: &str,
        _vault_path: &Path,
    ) -> Result<Zeroizing<String>> {
        // Print prompt exclusively to stderr before calling `read_password()` so `allkey copy`
        // emits strictly ZERO bytes to stdout.
        let mut stderr = io::stderr();
        write!(
            stderr,
            "Master passphrase to confirm `allkey {} {}`: ",
            op.as_str(),
            key_name
        )
        .map_err(|e| AppError::io("Failed writing re-authentication prompt to stderr", e))?;
        stderr
            .flush()
            .map_err(|e| AppError::io("Failed flushing re-authentication prompt", e))?;
        let pw = rpassword::read_password()
            .map_err(|e| AppError::io("Failed reading master passphrase from terminal", e))?;
        if pw.is_empty() {
            return Err(AppError::invalid_input("Passphrase cannot be empty"));
        }
        Ok(Zeroizing::new(pw))
    }
}

/// Production entry point for `allkey copy <NAME> [--ttl <SECS>]`.
/// Hardcodes `TtyReauthProvider` and `SystemClipboard` (zero test env hooks).
pub fn execute_copy(vault_path: &Path, name: &str, ttl_secs: u64) -> Result<()> {
    let mut stderr = io::stderr();
    execute_copy_with(
        vault_path,
        name,
        ttl_secs,
        is_strict_interactive_tty(),
        is_remote_ssh_session(),
        &TtyReauthProvider,
        &SystemClipboard,
        &mut stderr,
        spawn_detached_clipboard_clear,
    )
}

/// Dependency-injected implementation of `allkey copy` for adversarial unit/integration testing.
#[allow(clippy::too_many_arguments)]
pub fn execute_copy_with<W, F>(
    vault_path: &Path,
    name: &str,
    ttl_secs: u64,
    is_strict_tty: bool,
    is_remote_ssh: bool,
    reauth: &dyn ReauthProvider,
    clipboard: &dyn ClipboardBackend,
    stderr: &mut W,
    spawn_clear: F,
) -> Result<()>
where
    W: Write,
    F: FnOnce(u64, &str, &str) -> Result<()>,
{
    validate_entry_name(name)?;
    validate_clipboard_ttl(ttl_secs)?;

    if !is_strict_tty {
        return Err(AppError::new(
            "tty_required",
            "Refusing `allkey copy`: requires a real local interactive terminal (stdin, stdout, and stderr must all be TTYs). \
             AI agents and piped/redirected commands must use `allkey run` instead.",
        ));
    }

    if is_remote_ssh {
        return Err(AppError::new(
            "remote_session_unsupported",
            "Refusing `allkey copy` in a remote SSH session: copying secrets to a remote host's desktop clipboard is blocked. \
             Use `allkey reveal <NAME>` in your interactive SSH terminal instead.",
        ));
    }

    if !vault_path.is_file() {
        return Err(AppError::not_found(format!(
            "Vault not found at {}. Run `allkey init` first.",
            vault_path.display()
        )));
    }

    writeln!(
        stderr,
        "[allkey copy] Target: {name}\n\
         Action: Copy decrypted secret to OS clipboard (auto-clear in {ttl_secs}s if unchanged).\n\
         Security: Fresh master passphrase re-authentication is required (cached sessions and ALLKEY_PASSPHRASE are ignored)."
    )
    .map_err(|e| AppError::io("Failed writing notice to stderr", e))?;
    let _ = stderr.flush();

    let passphrase = reauth.verify_passphrase(SensitiveOp::Copy, name, vault_path)?;
    let vault = load_vault(vault_path, &passphrase)?;
    drop(passphrase);

    let secret = extract_kv_secret_and_drop(vault, name, SensitiveOp::Copy)?;

    let nonce = generate_clipboard_nonce_hex();
    let digest = salted_clipboard_digest(&nonce, &secret);
    clipboard.write_text(&secret)?;
    drop(secret);

    match spawn_clear(ttl_secs, &nonce, &digest) {
        Ok(()) => {
            writeln!(
                stderr,
                "Copied '{name}' to clipboard (auto-clear scheduled in {ttl_secs}s if unchanged)."
            )
            .map_err(|e| AppError::io("Failed writing copy status to stderr", e))?;
        }
        Err(err) => {
            writeln!(
                stderr,
                "Copied '{name}' to clipboard. Warning: failed to schedule auto-clear ({err}); clear your clipboard manually."
            )
            .map_err(|e| AppError::io("Failed writing copy warning to stderr", e))?;
        }
    }
    let _ = stderr.flush();
    Ok(())
}

/// Production entry point for `allkey reveal <NAME>`.
/// Hardcodes `TtyReauthProvider` (zero test env hooks).
pub fn execute_reveal(vault_path: &Path, name: &str) -> Result<()> {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    execute_reveal_with(
        vault_path,
        name,
        is_strict_interactive_tty(),
        &TtyReauthProvider,
        &mut stdout,
        &mut stderr,
    )
}

/// Dependency-injected implementation of `allkey reveal` for adversarial unit/integration testing.
pub fn execute_reveal_with<WOut, WErr>(
    vault_path: &Path,
    name: &str,
    is_strict_tty: bool,
    reauth: &dyn ReauthProvider,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<()>
where
    WOut: Write,
    WErr: Write,
{
    validate_entry_name(name)?;

    if !is_strict_tty {
        return Err(AppError::new(
            "tty_required",
            "Refusing `allkey reveal`: requires a real local interactive terminal (stdin, stdout, and stderr must all be TTYs). \
             Command substitution, pipes, redirects, and AI agent subprocesses are strictly blocked; use `allkey run` instead.",
        ));
    }

    if !vault_path.is_file() {
        return Err(AppError::not_found(format!(
            "Vault not found at {}. Run `allkey init` first.",
            vault_path.display()
        )));
    }

    writeln!(
        stderr,
        "[allkey reveal] Target: {name}\n\
         WARNING: This will print the decrypted plaintext secret directly to your terminal!\n\
         Ensure no screen sharing, recording, or terminal logging is active.\n\
         Security: Fresh master passphrase re-authentication is required (cached sessions and ALLKEY_PASSPHRASE are ignored)."
    )
    .map_err(|e| AppError::io("Failed writing reveal warning to stderr", e))?;
    let _ = stderr.flush();

    let passphrase = reauth.verify_passphrase(SensitiveOp::Reveal, name, vault_path)?;
    let vault = load_vault(vault_path, &passphrase)?;
    drop(passphrase);

    let secret = extract_kv_secret_and_drop(vault, name, SensitiveOp::Reveal)?;

    writeln!(stdout, "{}", *secret)
        .map_err(|e| AppError::io("Failed writing revealed secret to stdout", e))?;
    stdout
        .flush()
        .map_err(|e| AppError::io("Failed flushing revealed secret to stdout", e))?;
    drop(secret);

    writeln!(
        stderr,
        "Warning: plaintext secret '{name}' was displayed on your terminal. Clear your terminal scrollback when finished."
    )
    .map_err(|e| AppError::io("Failed writing reveal footer to stderr", e))?;
    let _ = stderr.flush();
    Ok(())
}

fn extract_kv_secret_and_drop(
    vault: crate::vault::VaultData,
    name: &str,
    op: SensitiveOp,
) -> Result<Zeroizing<String>> {
    let result = match vault.entries.get(name) {
        None => Err(AppError::not_found(format!(
            "Entry '{name}' not found in vault"
        ))),
        Some(entry) if entry.kind == EntryKind::File => Err(AppError::invalid_input(format!(
            "Entry '{name}' is an encrypted file entry; `allkey {}` only supports key-value secrets. Use `allkey apply` to restore files.",
            op.as_str()
        ))),
        Some(entry) => match entry.value.as_ref() {
            Some(val) => Ok(Zeroizing::new(val.clone())),
            None => Err(AppError::invalid_input(format!(
                "Entry '{name}' is a metadata-only entry with no secret value. Run `allkey show {name}` to view its metadata."
            ))),
        },
    };
    // Explicitly drop and zeroize the entire decrypted vault immediately after extracting the target value.
    drop(vault);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clipboard::clear_if_matches_with;
    use crate::vault::{save_vault, VaultData, VaultEntry};
    use std::cell::RefCell;

    struct FixedReauth {
        password: String,
        calls: RefCell<Vec<(SensitiveOp, String)>>,
    }

    impl FixedReauth {
        fn new(password: &str) -> Self {
            Self {
                password: password.to_string(),
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl ReauthProvider for FixedReauth {
        fn verify_passphrase(
            &self,
            op: SensitiveOp,
            key_name: &str,
            _vault_path: &Path,
        ) -> Result<Zeroizing<String>> {
            self.calls.borrow_mut().push((op, key_name.to_string()));
            Ok(Zeroizing::new(self.password.clone()))
        }
    }

    #[derive(Default)]
    struct MemClipboard {
        text: RefCell<Option<String>>,
    }

    impl ClipboardBackend for MemClipboard {
        fn write_text(&self, text: &str) -> Result<()> {
            *self.text.borrow_mut() = Some(text.to_string());
            Ok(())
        }
        fn read_text(&self) -> Result<Option<Zeroizing<String>>> {
            Ok(self.text.borrow().clone().map(Zeroizing::new))
        }
        fn clear(&self) -> Result<()> {
            *self.text.borrow_mut() = None;
            Ok(())
        }
    }

    fn setup_test_vault() -> (tempfile::TempDir, std::path::PathBuf, String) {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.age");
        let pass = "access-test-pass-2026".to_string();
        let mut vault = VaultData::new();
        vault.entries.insert(
            "API_KEY".to_string(),
            VaultEntry::new_kv("sk-access-secret-99999".to_string(), Some("ai".into()), None),
        );
        vault.entries.insert(
            "NO_SECRET_INFO".to_string(),
            VaultEntry::new_kv_with_meta(
                None,
                Some("custom".into()),
                Some("alice@example.com".into()),
                Some("https://portal.example.com".into()),
                Some("portal account".into()),
            ),
        );
        vault.entries.insert(
            "SSH_KEY".to_string(),
            VaultEntry::new_file(
                b"-----BEGIN PRIVATE KEY-----\n",
                Some("id_ed25519".into()),
                Some("~/.ssh/id_ed25519".into()),
                Some(0o600),
                Some("ssh".into()),
                None,
            ),
        );
        save_vault(&vault_path, &mut vault, &pass).unwrap();
        (dir, vault_path, pass)
    }

    #[test]
    fn test_copy_rejects_non_tty_and_ssh_before_reauth() {
        let (_dir, vault_path, pass) = setup_test_vault();
        let reauth = FixedReauth::new(&pass);
        let clip = MemClipboard::default();
        let mut err_buf = Vec::new();

        let err = execute_copy_with(
            &vault_path,
            "API_KEY",
            30,
            false,
            false,
            &reauth,
            &clip,
            &mut err_buf,
            |_, _, _| panic!("must not spawn clear worker"),
        )
        .unwrap_err();
        assert_eq!(err.code, "tty_required");
        assert!(reauth.calls.borrow().is_empty(), "reauth must not be called when non-TTY");
        assert!(clip.text.borrow().is_none());

        // Remote SSH session is blocked for `copy` before reauth or touching clipboard
        let err = execute_copy_with(
            &vault_path,
            "API_KEY",
            30,
            true,
            true,
            &reauth,
            &clip,
            &mut err_buf,
            |_, _, _| panic!("must not spawn clear worker over SSH"),
        )
        .unwrap_err();
        assert_eq!(err.code, "remote_session_unsupported");
        assert!(reauth.calls.borrow().is_empty(), "reauth must not be called over SSH");
        assert!(clip.text.borrow().is_none());
    }

    #[test]
    fn test_copy_validates_ttl_file_and_metadata_only_and_clears_matching() {
        let (_dir, vault_path, pass) = setup_test_vault();
        let reauth = FixedReauth::new(&pass);
        let clip = MemClipboard::default();
        let mut err_buf = Vec::new();

        // TTL bounds
        for bad_ttl in [0u64, 301u64] {
            let err = execute_copy_with(
                &vault_path,
                "API_KEY",
                bad_ttl,
                true,
                false,
                &reauth,
                &clip,
                &mut err_buf,
                |_, _, _| Ok(()),
            )
            .unwrap_err();
            assert_eq!(err.code, "invalid_input");
        }

        // File entry rejected
        let err = execute_copy_with(
            &vault_path,
            "SSH_KEY",
            30,
            true,
            false,
            &reauth,
            &clip,
            &mut err_buf,
            |_, _, _| panic!("must not spawn for file"),
        )
        .unwrap_err();
        assert_eq!(err.code, "invalid_input");
        assert!(clip.text.borrow().is_none());

        // Metadata-only entry rejected
        let err = execute_copy_with(
            &vault_path,
            "NO_SECRET_INFO",
            30,
            true,
            false,
            &reauth,
            &clip,
            &mut err_buf,
            |_, _, _| panic!("must not spawn for metadata-only"),
        )
        .unwrap_err();
        assert_eq!(err.code, "invalid_input");
        assert!(clip.text.borrow().is_none());

        // Wrong passphrase rejected before touching clipboard
        let bad_reauth = FixedReauth::new("wrong-pass");
        let err = execute_copy_with(
            &vault_path,
            "API_KEY",
            30,
            true,
            false,
            &bad_reauth,
            &clip,
            &mut err_buf,
            |_, _, _| panic!("must not spawn on wrong passphrase"),
        )
        .unwrap_err();
        assert_eq!(err.code, "auth_error");
        assert!(clip.text.borrow().is_none());

        // Success path writes clipboard, emits zero plaintext to stderr, schedules salted clear
        err_buf.clear();
        let mut scheduled: Option<(u64, String, String)> = None;
        execute_copy_with(
            &vault_path,
            "API_KEY",
            45,
            true,
            false,
            &reauth,
            &clip,
            &mut err_buf,
            |ttl, nonce, digest| {
                scheduled = Some((ttl, nonce.to_string(), digest.to_string()));
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(clip.text.borrow().as_deref(), Some("sk-access-secret-99999"));
        let stderr_text = String::from_utf8(err_buf).unwrap();
        assert!(!stderr_text.contains("sk-access-secret-99999"));
        assert!(stderr_text.contains("45s"));

        let (ttl, nonce, digest) = scheduled.unwrap();
        assert_eq!(ttl, 45);
        assert!(clear_if_matches_with(&clip, &nonce, &digest).unwrap());
        assert!(clip.text.borrow().is_none());
    }

    #[test]
    fn test_reveal_warns_outputs_once_and_rejects_non_tty_or_file() {
        let (_dir, vault_path, pass) = setup_test_vault();
        let reauth = FixedReauth::new(&pass);

        // Non-TTY rejected
        let mut out = Vec::new();
        let mut err_buf = Vec::new();
        let err = execute_reveal_with(&vault_path, "API_KEY", false, &reauth, &mut out, &mut err_buf)
            .unwrap_err();
        assert_eq!(err.code, "tty_required");
        assert!(out.is_empty());

        // File entry rejected
        let err = execute_reveal_with(&vault_path, "SSH_KEY", true, &reauth, &mut out, &mut err_buf)
            .unwrap_err();
        assert_eq!(err.code, "invalid_input");
        assert!(out.is_empty());

        // Metadata-only entry rejected
        let err = execute_reveal_with(
            &vault_path,
            "NO_SECRET_INFO",
            true,
            &reauth,
            &mut out,
            &mut err_buf,
        )
        .unwrap_err();
        assert_eq!(err.code, "invalid_input");
        assert!(out.is_empty());

        // Success outputs plaintext once on stdout and warnings on stderr (never plaintext on stderr)
        out.clear();
        err_buf.clear();
        execute_reveal_with(&vault_path, "API_KEY", true, &reauth, &mut out, &mut err_buf).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "sk-access-secret-99999\n");
        let stderr_text = String::from_utf8(err_buf).unwrap();
        assert!(stderr_text.contains("WARNING"));
        assert!(stderr_text.contains("API_KEY"));
        assert!(!stderr_text.contains("sk-access-secret-99999"));
    }
}

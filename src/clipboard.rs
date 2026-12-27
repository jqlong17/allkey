use crate::error::{AppError, Result};
use age::secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_CLIPBOARD_TTL_SECS: u64 = 30;
pub const MAX_CLIPBOARD_TTL_SECS: u64 = 300;
pub const MAX_CLIPBOARD_READ_BYTES: usize = 16 * 1024 * 1024; // 16 MiB cap to prevent OOM
const CLIPBOARD_CMD_TIMEOUT: Duration = Duration::from_secs(5);
const CLEAR_WORKER_MAX_STDIN_BYTES: u64 = 256;

/// Validate clipboard auto-clear TTL (must be within 1..=300 seconds).
pub fn validate_clipboard_ttl(ttl_secs: u64) -> Result<u64> {
    if ttl_secs == 0 || ttl_secs > MAX_CLIPBOARD_TTL_SECS {
        return Err(AppError::invalid_input(format!(
            "Invalid clipboard TTL '{ttl_secs}'. Must be between 1 and {MAX_CLIPBOARD_TTL_SECS} seconds."
        )));
    }
    Ok(ttl_secs)
}

/// Abstract OS clipboard backend so production always uses `SystemClipboard`
/// (with zero test environment-variable hooks) while unit/integration tests can
/// explicitly inject mocks.
pub trait ClipboardBackend {
    fn write_text(&self, text: &str) -> Result<()>;
    fn read_text(&self) -> Result<Option<Zeroizing<String>>>;
    fn clear(&self) -> Result<()>;
}

/// Production OS clipboard adapter.
///
/// Security invariants:
/// - NEVER reads any test override environment variable (such as `ALLKEY_TEST_CLIPBOARD_FILE`).
/// - Uses fixed absolute OS binary paths on macOS, Linux, and Windows to resist `PATH`/CWD hijacking.
/// - Strips `ALLKEY_PASSPHRASE` from every spawned clipboard helper process.
/// - Bounds execution time (5s) and kills/reaps hung helpers; caps reads to 16 MiB to prevent OOM.
/// - Passes secret values exclusively over `stdin`, never via command-line arguments.
/// - Detaches `stdout`/`stderr` on Linux clipboard writers so background clipboard owners never hang.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClipboard;

impl ClipboardBackend for SystemClipboard {
    fn write_text(&self, text: &str) -> Result<()> {
        if text.is_empty() {
            return self.clear();
        }

        #[cfg(target_os = "macos")]
        {
            write_via_command("/usr/bin/pbcopy", &[], text.as_bytes(), "pbcopy")
        }

        #[cfg(target_os = "linux")]
        {
            let candidates = linux_write_candidates();
            for (bin, args) in candidates {
                if std::path::Path::new(bin).is_file()
                    && write_via_command(bin, args, text.as_bytes(), bin).is_ok()
                {
                    return Ok(());
                }
            }
            Err(AppError::command(
                "Unable to write Linux clipboard. Install `wl-clipboard` (Wayland) or `xclip`/`xsel` (X11).",
            ))
        }

        #[cfg(target_os = "windows")]
        {
            let ps = windows_powershell_path()?;
            let script = "[Console]::InputEncoding = [Text.UTF8Encoding]::new($false); \
                $val = [Console]::In.ReadToEnd(); \
                Set-Clipboard -Value $val";
            write_via_command(
                &ps,
                &["-NoProfile", "-NonInteractive", "-Command", script],
                text.as_bytes(),
                "powershell.exe Set-Clipboard",
            )
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = text;
            Err(AppError::new(
                "unsupported_os",
                "Clipboard writing is not supported on this OS.",
            ))
        }
    }

    fn read_text(&self) -> Result<Option<Zeroizing<String>>> {
        #[cfg(target_os = "macos")]
        {
            read_via_command("/usr/bin/pbpaste", &[], "pbpaste")
        }

        #[cfg(target_os = "linux")]
        {
            let candidates = linux_read_candidates();
            let mut last_err: Option<AppError> = None;
            for (bin, args) in candidates {
                if !std::path::Path::new(bin).is_file() {
                    continue;
                }
                match read_via_command(bin, args, bin) {
                    Ok(v) => return Ok(v),
                    Err(e) if e.code == "invalid_input" => return Err(e),
                    Err(e) => last_err = Some(e),
                }
            }
            Err(last_err.unwrap_or_else(|| {
                AppError::command(
                    "Unable to read Linux clipboard. Install `wl-clipboard` (Wayland) or `xclip`/`xsel` (X11), or pipe via `--stdin` / `--file`.",
                )
            }))
        }

        #[cfg(target_os = "windows")]
        {
            let ps = windows_powershell_path()?;
            let script = "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); \
                $val = Get-Clipboard -Raw; \
                if ($null -ne $val) { [Console]::Out.Write($val) }";
            read_via_command(
                &ps,
                &["-NoProfile", "-NonInteractive", "-Command", script],
                "powershell.exe Get-Clipboard",
            )
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            Err(AppError::new(
                "unsupported_os",
                "Clipboard reading is not supported on this OS; use --stdin or --file instead.",
            ))
        }
    }

    fn clear(&self) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            write_via_command("/usr/bin/pbcopy", &[], b"", "pbcopy")
        }

        #[cfg(target_os = "linux")]
        {
            let wayland = is_wayland_session();
            let clear_candidates: &[(&str, &[&str], bool)] = if wayland {
                &[
                    ("/usr/bin/wl-copy", &["--clear"], false),
                    ("/usr/bin/xclip", &["-i", "-selection", "clipboard"], true),
                    ("/usr/bin/xsel", &["--clipboard", "--clear"], false),
                ]
            } else {
                &[
                    ("/usr/bin/xclip", &["-i", "-selection", "clipboard"], true),
                    ("/usr/bin/xsel", &["--clipboard", "--clear"], false),
                    ("/usr/bin/wl-copy", &["--clear"], false),
                ]
            };

            for (bin, args, needs_empty_stdin) in clear_candidates {
                if !std::path::Path::new(bin).is_file() {
                    continue;
                }
                let ok = if *needs_empty_stdin {
                    write_via_command(bin, args, b"", bin).is_ok()
                } else {
                    status_via_command_with_timeout(bin, args, bin, CLIPBOARD_CMD_TIMEOUT).is_ok()
                };
                if ok {
                    return Ok(());
                }
            }
            Err(AppError::command("Unable to clear Linux clipboard"))
        }

        #[cfg(target_os = "windows")]
        {
            let ps = windows_powershell_path()?;
            status_via_command_with_timeout(
                &ps,
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Set-Clipboard -Value $null",
                ],
                "powershell.exe Set-Clipboard",
                CLIPBOARD_CMD_TIMEOUT,
            )
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            Ok(())
        }
    }
}

#[cfg(target_os = "windows")]
fn windows_powershell_path() -> Result<std::path::PathBuf> {
    let sys_root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let exe = sys_root
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if !exe.is_file() {
        return Err(AppError::command(format!(
            "Windows PowerShell not found at expected system path: {}",
            exe.display()
        )));
    }
    Ok(exe)
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn write_via_command(
    bin: impl AsRef<OsStr>,
    args: &[&str],
    payload: &[u8],
    label: &str,
) -> Result<()> {
    write_via_command_with_timeout(bin, args, payload, label, CLIPBOARD_CMD_TIMEOUT)
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn write_via_command_with_timeout(
    bin: impl AsRef<OsStr>,
    args: &[&str],
    payload: &[u8],
    label: &str,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut child = Command::new(bin)
        .args(args)
        .env_remove("ALLKEY_PASSPHRASE")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::command(format!("Failed invoking {label}: {e}")))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| AppError::command(format!("Failed opening stdin for {label}")))?;
    let payload_owned = Zeroizing::new(payload.to_vec());
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let res = stdin
            .write_all(&payload_owned)
            .and_then(|()| stdin.flush());
        drop(payload_owned);
        drop(stdin);
        let _ = tx.send(res);
    });

    let result = (|| -> Result<()> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return Err(AppError::command(format!(
                    "Failed writing to {label} stdin: {e}"
                )));
            }
            Err(_) => {
                return Err(AppError::command(format!(
                    "Timed out writing to clipboard helper {label}"
                )));
            }
        }

        loop {
            if let Some(status) = child
                .try_wait()
                .map_err(|e| AppError::command(format!("Failed waiting on {label}: {e}")))?
            {
                return if status.success() {
                    Ok(())
                } else {
                    Err(AppError::command(format!(
                        "{label} exited with non-zero status"
                    )))
                };
            }
            if Instant::now() >= deadline {
                return Err(AppError::command(format!(
                    "Timed out waiting for clipboard helper {label}"
                )));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();

    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn read_via_command(
    bin: impl AsRef<OsStr>,
    args: &[&str],
    label: &str,
) -> Result<Option<Zeroizing<String>>> {
    read_via_command_with_timeout(
        bin,
        args,
        label,
        CLIPBOARD_CMD_TIMEOUT,
        MAX_CLIPBOARD_READ_BYTES,
    )
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn read_via_command_with_timeout(
    bin: impl AsRef<OsStr>,
    args: &[&str],
    label: &str,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Option<Zeroizing<String>>> {
    let deadline = Instant::now() + timeout;
    let mut child = Command::new(bin)
        .args(args)
        .env_remove("ALLKEY_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::command(format!("Failed invoking {label}: {e}")))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::command(format!("Failed opening stdout for {label}")))?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Zeroizing::new(Vec::new());
        let cap = max_bytes.saturating_add(1) as u64;
        let res = match stdout.take(cap).read_to_end(&mut bytes) {
            Ok(_) if bytes.len() > max_bytes => Err(AppError::invalid_input(format!(
                "Clipboard content exceeds {max_bytes} byte safety limit"
            ))),
            Ok(_) => Ok(bytes),
            Err(e) => Err(AppError::command(format!(
                "Failed reading clipboard stdout: {e}"
            ))),
        };
        let _ = tx.send(res);
    });

    let result = (|| -> Result<Option<Zeroizing<String>>> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let mut bytes = match rx.recv_timeout(remaining) {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(AppError::command(format!(
                    "Timed out reading clipboard via {label}"
                )));
            }
        };

        let status = loop {
            if let Some(status) = child
                .try_wait()
                .map_err(|e| AppError::command(format!("Failed waiting on {label}: {e}")))?
            {
                break status;
            }
            if Instant::now() >= deadline {
                bytes.zeroize();
                return Err(AppError::command(format!(
                    "Timed out waiting on clipboard helper {label}"
                )));
            }
            std::thread::sleep(Duration::from_millis(10));
        };

        if !status.success() {
            bytes.zeroize();
            return Err(AppError::command(format!("{label} failed to read clipboard")));
        }
        if bytes.is_empty() {
            return Ok(None);
        }
        let raw = std::mem::take(&mut *bytes);
        match String::from_utf8(raw) {
            Ok(s) => Ok(Some(Zeroizing::new(s))),
            Err(e) => {
                let mut invalid = e.into_bytes();
                invalid.zeroize();
                Err(AppError::invalid_input(
                    "Clipboard does not contain valid UTF-8 text",
                ))
            }
        }
    })();

    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn status_via_command_with_timeout(
    bin: impl AsRef<OsStr>,
    args: &[&str],
    label: &str,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut child = Command::new(bin)
        .args(args)
        .env_remove("ALLKEY_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::command(format!("Failed invoking {label}: {e}")))?;

    let result = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    break Ok(());
                } else {
                    break Err(AppError::command(format!(
                        "{label} exited with non-zero status"
                    )));
                }
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    break Err(AppError::command(format!(
                        "Timed out waiting for clipboard helper {label}"
                    )));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                break Err(AppError::command(format!("Failed waiting on {label}: {e}")));
            }
        }
    };

    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(target_os = "linux")]
fn is_wayland_session() -> bool {
    std::env::var("WAYLAND_DISPLAY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn linux_write_candidates() -> &'static [(&'static str, &'static [&'static str])] {
    if is_wayland_session() {
        &[
            ("/usr/bin/wl-copy", &[]),
            ("/usr/bin/xclip", &["-i", "-selection", "clipboard"]),
            ("/usr/bin/xsel", &["--clipboard", "--input"]),
        ]
    } else {
        &[
            ("/usr/bin/xclip", &["-i", "-selection", "clipboard"]),
            ("/usr/bin/xsel", &["--clipboard", "--input"]),
            ("/usr/bin/wl-copy", &[]),
        ]
    }
}

#[cfg(target_os = "linux")]
fn linux_read_candidates() -> &'static [(&'static str, &'static [&'static str])] {
    if is_wayland_session() {
        &[
            ("/usr/bin/wl-paste", &["--no-newline"]),
            ("/usr/bin/xclip", &["-o", "-selection", "clipboard"]),
            ("/usr/bin/xsel", &["--clipboard", "--output"]),
        ]
    } else {
        &[
            ("/usr/bin/xclip", &["-o", "-selection", "clipboard"]),
            ("/usr/bin/xsel", &["--clipboard", "--output"]),
            ("/usr/bin/wl-paste", &["--no-newline"]),
        ]
    }
}

/// Generate a 32-byte (64-hex-char) CSPRNG nonce using `age::x25519::Identity::generate()` + SHA-256.
pub fn generate_clipboard_nonce_hex() -> Zeroizing<String> {
    let identity = age::x25519::Identity::generate();
    let raw_secret = identity.to_string();
    let mut hasher = Sha256::new();
    hasher.update(b"allkey-clipboard-nonce-v1:");
    hasher.update(raw_secret.expose_secret().as_bytes());
    let mut digest = Zeroizing::new(hasher.finalize().to_vec());
    let encoded = hex::encode(&*digest);
    digest.zeroize();
    Zeroizing::new(encoded)
}

/// Compute `SHA-256(nonce_hex + ":" + text)` encoded as 64 lowercase hex characters.
pub fn salted_clipboard_digest(nonce_hex: &str, text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(nonce_hex.as_bytes());
    hasher.update(b":");
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

/// Constant-time byte-slice comparison (zero external crate dependencies).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn is_valid_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parse `<64-hex-nonce>:<64-hex-digest>` from the detached clear worker stdin payload.
pub fn parse_clear_worker_token(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
    let (nonce, digest) = trimmed.split_once(':')?;
    if is_valid_hex_64(nonce) && is_valid_hex_64(digest) {
        Some((nonce.to_string(), digest.to_string()))
    } else {
        None
    }
}

/// Clear the clipboard ONLY if its current UTF-8 text still matches `expected_digest_hex`
/// under `nonce_hex`. If the clipboard is empty, non-UTF-8, oversized, or was overwritten
/// by the user, returns `Ok(false)` without touching the clipboard.
pub fn clear_if_matches_with(
    backend: &dyn ClipboardBackend,
    nonce_hex: &str,
    expected_digest_hex: &str,
) -> Result<bool> {
    if !is_valid_hex_64(nonce_hex) || !is_valid_hex_64(expected_digest_hex) {
        return Ok(false);
    }

    let current = match backend.read_text() {
        Ok(Some(text)) => text,
        Ok(None) => return Ok(false),
        Err(e) if e.code == "invalid_input" => return Ok(false),
        Err(e) => return Err(e),
    };

    let actual_digest = salted_clipboard_digest(nonce_hex, &current);
    drop(current);

    if constant_time_eq(actual_digest.as_bytes(), expected_digest_hex.as_bytes()) {
        backend.clear()?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Spawn a detached background `allkey __clipboard-clear --ttl <ttl_secs>` worker.
/// Passes `<nonce_hex>:<digest_hex>\n` exclusively via stdin (never argv, env, or disk).
pub fn spawn_detached_clipboard_clear(
    ttl_secs: u64,
    nonce_hex: &str,
    digest_hex: &str,
) -> Result<()> {
    validate_clipboard_ttl(ttl_secs)?;
    if !is_valid_hex_64(nonce_hex) || !is_valid_hex_64(digest_hex) {
        return Err(AppError::invalid_input(
            "Invalid clipboard clear verification token",
        ));
    }

    let exe = std::env::current_exe()
        .map_err(|e| AppError::io("Failed locating current allkey executable", e))?;
    let ttl_arg = ttl_secs.to_string();

    let mut cmd = Command::new(&exe);
    cmd.args(["__clipboard-clear", "--ttl", &ttl_arg])
        .env_remove("ALLKEY_PASSPHRASE")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid()` is async-signal-safe and detaches the timer worker from the caller's session/TTY.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::command(format!("Failed spawning clipboard clear worker: {e}")))?;

    let token = Zeroizing::new(format!("{nonce_hex}:{digest_hex}\n"));
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(token.as_bytes())
            .map_err(|e| AppError::io("Failed sending token to clipboard clear worker", e))?;
        let _ = stdin.flush();
    }
    drop(token);
    Ok(())
}

/// Entry point for the hidden `allkey __clipboard-clear --ttl <N>` worker (production).
pub fn run_clipboard_clear_worker(ttl_secs: u64) -> Result<()> {
    let stdin = io::stdin();
    let mut locked = stdin.lock();
    run_clipboard_clear_worker_with(ttl_secs, &mut locked, &SystemClipboard, std::thread::sleep)
}

/// Dependency-injected worker implementation for unit/integration tests.
pub fn run_clipboard_clear_worker_with<R, F>(
    ttl_secs: u64,
    reader: &mut R,
    backend: &dyn ClipboardBackend,
    sleep_fn: F,
) -> Result<()>
where
    R: Read,
    F: FnOnce(Duration),
{
    validate_clipboard_ttl(ttl_secs)?;

    let mut raw = Zeroizing::new(Vec::new());
    if reader
        .take(CLEAR_WORKER_MAX_STDIN_BYTES)
        .read_to_end(&mut raw)
        .is_err()
    {
        return Ok(());
    }
    let Ok(text) = std::str::from_utf8(&raw) else {
        return Ok(());
    };
    let Some((nonce, digest)) = parse_clear_worker_token(text) else {
        return Ok(());
    };
    drop(raw);

    sleep_fn(Duration::from_secs(ttl_secs));
    let _ = clear_if_matches_with(backend, &nonce, &digest);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct MockClipboard {
        content: RefCell<Option<String>>,
        non_utf8: RefCell<bool>,
        clear_count: RefCell<usize>,
    }

    impl MockClipboard {
        fn with_text(s: &str) -> Self {
            Self {
                content: RefCell::new(Some(s.to_string())),
                non_utf8: RefCell::new(false),
                clear_count: RefCell::new(0),
            }
        }

        fn current(&self) -> Option<String> {
            self.content.borrow().clone()
        }

        fn clears(&self) -> usize {
            *self.clear_count.borrow()
        }
    }

    impl ClipboardBackend for MockClipboard {
        fn write_text(&self, text: &str) -> Result<()> {
            *self.non_utf8.borrow_mut() = false;
            *self.content.borrow_mut() = Some(text.to_string());
            Ok(())
        }

        fn read_text(&self) -> Result<Option<Zeroizing<String>>> {
            if *self.non_utf8.borrow() {
                return Err(AppError::invalid_input(
                    "Clipboard does not contain valid UTF-8 text",
                ));
            }
            Ok(self.content.borrow().clone().map(Zeroizing::new))
        }

        fn clear(&self) -> Result<()> {
            *self.non_utf8.borrow_mut() = false;
            *self.content.borrow_mut() = None;
            *self.clear_count.borrow_mut() += 1;
            Ok(())
        }
    }

    #[test]
    fn test_validate_clipboard_ttl_bounds() {
        assert!(validate_clipboard_ttl(0).is_err());
        assert_eq!(validate_clipboard_ttl(1).unwrap(), 1);
        assert_eq!(validate_clipboard_ttl(30).unwrap(), 30);
        assert_eq!(validate_clipboard_ttl(300).unwrap(), 300);
        assert!(validate_clipboard_ttl(301).is_err());
    }

    #[test]
    fn test_salted_digest_nonce_and_constant_time_eq() {
        let n1 = generate_clipboard_nonce_hex();
        let n2 = generate_clipboard_nonce_hex();
        assert_eq!(n1.len(), 64);
        assert_eq!(n2.len(), 64);
        assert_ne!(&*n1, &*n2);

        let d1 = salted_clipboard_digest(&n1, "my-secret-value");
        let d2 = salted_clipboard_digest(&n2, "my-secret-value");
        assert_eq!(d1.len(), 64);
        assert_ne!(d1, d2, "different nonces must yield different digests");
        assert!(constant_time_eq(d1.as_bytes(), d1.as_bytes()));
        assert!(!constant_time_eq(d1.as_bytes(), d2.as_bytes()));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    #[test]
    fn test_clear_if_matches_clears_when_unchanged_and_preserves_when_changed() {
        let secret = "sk-test-clip-secret-12345";
        let nonce = generate_clipboard_nonce_hex();
        let digest = salted_clipboard_digest(&nonce, secret);

        // 1. Exact match -> clears clipboard
        let clip = MockClipboard::with_text(secret);
        assert!(clear_if_matches_with(&clip, &nonce, &digest).unwrap());
        assert_eq!(clip.current(), None);
        assert_eq!(clip.clears(), 1);

        // 2. User copied something else -> preserved
        let clip2 = MockClipboard::with_text("user-new-clipboard-text");
        assert!(!clear_if_matches_with(&clip2, &nonce, &digest).unwrap());
        assert_eq!(clip2.current().as_deref(), Some("user-new-clipboard-text"));
        assert_eq!(clip2.clears(), 0);

        // 3. Empty clipboard -> no-op
        let clip3 = MockClipboard::default();
        assert!(!clear_if_matches_with(&clip3, &nonce, &digest).unwrap());
        assert_eq!(clip3.clears(), 0);

        // 4. Non-UTF-8 clipboard (e.g., screenshot) -> preserved
        let clip4 = MockClipboard::default();
        *clip4.non_utf8.borrow_mut() = true;
        assert!(!clear_if_matches_with(&clip4, &nonce, &digest).unwrap());
        assert_eq!(clip4.clears(), 0);
    }

    #[test]
    fn test_worker_with_valid_and_malformed_tokens() {
        let secret = "secret-worker-value";
        let nonce = generate_clipboard_nonce_hex();
        let digest = salted_clipboard_digest(&nonce, secret);
        let clip = MockClipboard::with_text(secret);

        let token = format!("{}:{digest}\n", *nonce);
        let mut slept = None;
        run_clipboard_clear_worker_with(15, &mut io::Cursor::new(token.as_bytes()), &clip, |d| {
            slept = Some(d);
        })
        .unwrap();
        assert_eq!(slept, Some(Duration::from_secs(15)));
        assert_eq!(clip.current(), None);
        assert_eq!(clip.clears(), 1);

        // Malformed stdin exits cleanly without sleeping or clearing
        let clip2 = MockClipboard::with_text("keep-me");
        let mut slept2 = false;
        run_clipboard_clear_worker_with(
            10,
            &mut io::Cursor::new(b"not-valid-hex\n".as_slice()),
            &clip2,
            |_| slept2 = true,
        )
        .unwrap();
        assert!(!slept2);
        assert_eq!(clip2.current().as_deref(), Some("keep-me"));
        assert_eq!(clip2.clears(), 0);

        // Invalid TTL rejected
        assert!(run_clipboard_clear_worker_with(
            0,
            &mut io::Cursor::new(token.as_bytes()),
            &clip2,
            |_| {}
        )
        .is_err());
        assert!(run_clipboard_clear_worker_with(
            301,
            &mut io::Cursor::new(token.as_bytes()),
            &clip2,
            |_| {}
        )
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_clipboard_helper_timeout_reaps_hung_child_and_enforces_size_limit() {
        let start = Instant::now();
        let err = write_via_command_with_timeout(
            "/bin/sh",
            &["-c", "exec sleep 10"],
            b"secret",
            "hung-writer",
            Duration::from_millis(120),
        )
        .unwrap_err();
        assert_eq!(err.code, "command_error");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "hung writer must time out quickly and reap child"
        );

        let start_read = Instant::now();
        let err = read_via_command_with_timeout(
            "/bin/sh",
            &["-c", "exec sleep 10"],
            "hung-reader",
            Duration::from_millis(120),
            1024,
        )
        .unwrap_err();
        assert_eq!(err.code, "command_error");
        assert!(start_read.elapsed() < Duration::from_secs(2));

        let start_status = Instant::now();
        let err = status_via_command_with_timeout(
            "/bin/sh",
            &["-c", "exec sleep 10"],
            "hung-clear",
            Duration::from_millis(120),
        )
        .unwrap_err();
        assert_eq!(err.code, "command_error");
        assert!(start_status.elapsed() < Duration::from_secs(2));

        // Oversized stdout exceeds cap -> rejected with invalid_input (never OOM)
        let err = read_via_command_with_timeout(
            "/bin/sh",
            &["-c", "printf '0123456789abcdef'"],
            "big-reader",
            Duration::from_secs(2),
            8,
        )
        .unwrap_err();
        assert_eq!(err.code, "invalid_input");
    }
}

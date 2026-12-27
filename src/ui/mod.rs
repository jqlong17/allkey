pub mod api;
pub mod http;

use crate::access::{is_remote_ssh_session, is_strict_interactive_tty};
use crate::clipboard::{
    spawn_detached_clipboard_clear, ClipboardBackend, SystemClipboard,
};
use crate::error::{AppError, Result};
use crate::session::available_passphrase;
use crate::ui::api::{dispatch_request, SpawnClearFn, UiState};
use crate::ui::http::{
    read_http_request_from_stream, validate_request_security, write_503_and_close,
    ConnectionGuard, HttpResponse, MAX_CONCURRENT_CONNECTIONS, READ_TIMEOUT, WRITE_TIMEOUT,
};
use crate::vault::load_vault;
use std::io::{self, ErrorKind, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use zeroize::Zeroizing;

pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 600;
pub const MIN_IDLE_TIMEOUT_SECS: u64 = 30;
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 3600;

#[cfg(unix)]
static UI_SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_ui_termination_signal(_sig: libc::c_int) {
    UI_SIGNAL_STOP.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_signal_handlers() {
    UI_SIGNAL_STOP.store(false, Ordering::SeqCst);
    // SAFETY: `handle_ui_termination_signal` only stores to an `AtomicBool`, which is async-signal-safe.
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_ui_termination_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_ui_termination_signal as *const () as libc::sighandler_t,
        );
    }
}

fn is_ci_env() -> bool {
    std::env::var_os("CI").is_some_and(|v| !v.is_empty())
}

/// Pure launch-gate validator enforcing all 5 security preconditions for `allkey ui`.
///
/// Order:
/// 1. `idle_timeout` within `30..=3600` seconds
/// 2. Strict 3-stream interactive TTY (`stdin && stdout && stderr`)
/// 3. Not a remote SSH session
/// 4. Not a CI environment
/// 5. Vault file exists
pub fn validate_ui_launch(
    idle_timeout: u64,
    is_strict_tty: bool,
    is_remote_ssh: bool,
    is_ci: bool,
    vault_exists: bool,
) -> Result<()> {
    if !(MIN_IDLE_TIMEOUT_SECS..=MAX_IDLE_TIMEOUT_SECS).contains(&idle_timeout) {
        return Err(AppError::invalid_input(format!(
            "Invalid --idle-timeout '{idle_timeout}'. Must be between {MIN_IDLE_TIMEOUT_SECS} and {MAX_IDLE_TIMEOUT_SECS} seconds."
        )));
    }
    if !is_strict_tty {
        return Err(AppError::new(
            "tty_required",
            "Refusing `allkey ui`: requires a real local interactive terminal (stdin, stdout, and stderr must all be TTYs). \
             AI agents and non-interactive subprocesses cannot launch the local web UI.",
        ));
    }
    if is_remote_ssh {
        return Err(AppError::new(
            "remote_session_unsupported",
            "Refusing `allkey ui` inside a remote SSH session. Run `allkey ui` directly on your local desktop.",
        ));
    }
    if is_ci {
        return Err(AppError::new(
            "ci_unsupported",
            "Refusing `allkey ui` inside a CI environment.",
        ));
    }
    if !vault_exists {
        return Err(AppError::not_found(
            "Vault not found. Run `allkey init` first before starting `allkey ui`.",
        ));
    }
    Ok(())
}

/// Validate that a launch URL strictly conforms to `http://127.0.0.1:<port>/#token=<64-hex>`.
pub fn is_safe_ui_launch_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://127.0.0.1:") else {
        return false;
    };
    let Some((port_str, token)) = rest.split_once("/#token=") else {
        return false;
    };
    if port_str.is_empty()
        || !port_str.bytes().all(|b| b.is_ascii_digit())
        || port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none()
    {
        return false;
    }
    token.len() == 64 && token.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Trait abstracting OS browser launching so tests can inject mocks without spawning real browsers.
pub trait BrowserLauncher: Send + Sync {
    fn open_url(&self, url: &str) -> Result<()>;
}

#[cfg(target_os = "windows")]
#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: *mut std::ffi::c_void,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
}

/// Production browser launcher using absolute OS system paths (Unix) or native Win32
/// `ShellExecuteW` (Windows), stripping `ALLKEY_PASSPHRASE` and reaping spawned Unix helpers.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemBrowserLauncher;

impl BrowserLauncher for SystemBrowserLauncher {
    fn open_url(&self, url: &str) -> Result<()> {
        if !is_safe_ui_launch_url(url) {
            return Err(AppError::invalid_input("Refusing to open non-local UI URL."));
        }

        #[cfg(target_os = "macos")]
        {
            let mut child = Command::new("/usr/bin/open")
                .arg(url)
                .env_remove("ALLKEY_PASSPHRASE")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| {
                    AppError::command(format!("Failed launching browser via /usr/bin/open: {e}"))
                })?;
            thread::spawn(move || {
                let _ = child.wait();
            });
            Ok(())
        }

        #[cfg(target_os = "linux")]
        {
            let mut child = Command::new("/usr/bin/xdg-open")
                .arg(url)
                .env_remove("ALLKEY_PASSPHRASE")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| {
                    AppError::command(format!(
                        "Failed launching browser via /usr/bin/xdg-open: {e}"
                    ))
                })?;
            thread::spawn(move || {
                let _ = child.wait();
            });
            Ok(())
        }

        #[cfg(target_os = "windows")]
        {
            const SW_SHOWNORMAL: i32 = 1;
            let op_wide: Vec<u16> = "open\0".encode_utf16().collect();
            let url_wide: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: Both pointers are valid NUL-terminated UTF-16 buffers kept alive across the call.
            let res = unsafe {
                ShellExecuteW(
                    std::ptr::null_mut(),
                    op_wide.as_ptr(),
                    url_wide.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    SW_SHOWNORMAL,
                )
            };
            if res > 32 {
                Ok(())
            } else {
                Err(AppError::command(format!(
                    "Failed launching default browser via ShellExecuteW (code {res})"
                )))
            }
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = url;
            Err(AppError::new(
                "unsupported_os",
                "Automatic browser launch is not supported on this OS; use --no-open.",
            ))
        }
    }
}

/// Dependency-injected runtime for the local UI server (zero test-env overrides).
pub struct UiRuntime {
    pub clipboard: Arc<dyn ClipboardBackend + Send + Sync>,
    pub browser: Arc<dyn BrowserLauncher>,
    pub spawn_clipboard_clear: SpawnClearFn,
}

impl UiRuntime {
    /// Production runtime with hardcoded OS adapters and zero test environment overrides.
    pub fn production() -> Self {
        Self {
            clipboard: Arc::new(SystemClipboard),
            browser: Arc::new(SystemBrowserLauncher),
            spawn_clipboard_clear: Arc::new(spawn_detached_clipboard_clear),
        }
    }
}

/// Configuration for starting the local UI server.
pub struct UiConfig {
    pub vault_path: PathBuf,
    pub idle_timeout_secs: u64,
    pub probe_existing_session: bool,
    pub initial_passphrase: Option<Zeroizing<String>>,
    /// Optional per-request read deadline override (production uses `None` -> `READ_TIMEOUT` = 5s).
    pub read_timeout: Option<Duration>,
}

/// Handle to a running local UI HTTP server. Dropping the handle shuts down the server and zeroes memory.
pub struct UiServerHandle {
    port: u16,
    origin: String,
    api_prefix: String,
    url: Zeroizing<String>,
    bootstrap_token: Zeroizing<String>,
    state: Arc<UiState>,
    join_handle: Option<JoinHandle<()>>,
}

impl UiServerHandle {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn api_prefix(&self) -> &str {
        &self.api_prefix
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn bootstrap_token(&self) -> &str {
        &self.bootstrap_token
    }

    pub fn is_running(&self) -> bool {
        !self.state.shutdown.load(Ordering::SeqCst)
    }

    pub fn is_locked(&self) -> bool {
        self.state.is_locked()
    }

    pub fn has_summary_cache(&self) -> bool {
        self.state.has_summary_cache()
    }

    pub fn shutdown(&self) {
        self.state.wipe_and_shutdown();
    }

    pub fn wait(mut self) {
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
        self.state.wipe_and_shutdown();
    }
}

impl Drop for UiServerHandle {
    fn drop(&mut self) {
        self.state.wipe_and_shutdown();
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

/// Bind `127.0.0.1:0` and start the local embedded UI server in a background thread.
pub fn start_ui_server(config: UiConfig, runtime: UiRuntime) -> Result<UiServerHandle> {
    if config.idle_timeout_secs == 0 {
        return Err(AppError::invalid_input(
            "idle_timeout_secs must be at least 1 second.",
        ));
    }
    if !config.vault_path.is_file() {
        return Err(AppError::not_found(format!(
            "Vault not found at {}. Run `allkey init` first.",
            config.vault_path.display()
        )));
    }

    // Verify any initial passphrase against the vault before keeping it in memory
    let verified_passphrase = if let Some(pw) = config.initial_passphrase {
        if load_vault(&config.vault_path, &pw).is_ok() {
            Some(pw)
        } else {
            None
        }
    } else if config.probe_existing_session {
        match available_passphrase(&config.vault_path) {
            Ok(Some(pw)) if load_vault(&config.vault_path, &pw).is_ok() => Some(pw),
            _ => None,
        }
    } else {
        None
    };

    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| AppError::io("Failed binding local UI listener on 127.0.0.1:0", e))?;
    let port = listener
        .local_addr()
        .map_err(|e| AppError::io("Failed reading local UI socket address", e))?
        .port();
    listener
        .set_nonblocking(true)
        .map_err(|e| AppError::io("Failed configuring non-blocking local UI listener", e))?;

    let (state, bootstrap_token) = UiState::new(
        config.vault_path,
        config.idle_timeout_secs,
        verified_passphrase,
        runtime.clipboard,
        runtime.spawn_clipboard_clear,
    );
    let api_prefix = state.api_prefix.clone();
    let state = Arc::new(state);
    let origin = format!("http://127.0.0.1:{port}");
    let url = Zeroizing::new(format!("{origin}/#token={}", *bootstrap_token));
    let read_timeout = config.read_timeout.unwrap_or(READ_TIMEOUT);

    let server_state = Arc::clone(&state);
    let join_handle = thread::spawn(move || {
        run_accept_loop(listener, port, read_timeout, server_state);
    });

    Ok(UiServerHandle {
        port,
        origin,
        api_prefix,
        url,
        bootstrap_token,
        state,
        join_handle: Some(join_handle),
    })
}

fn run_accept_loop(
    listener: TcpListener,
    port: u16,
    read_timeout: Duration,
    state: Arc<UiState>,
) {
    let active_conns = Arc::new(AtomicUsize::new(0));

    while !state.shutdown.load(Ordering::SeqCst) {
        if state.is_idle_expired() {
            state.wipe_and_shutdown();
            break;
        }

        match listener.accept() {
            Ok((mut stream, _addr)) => {
                let Some(guard) =
                    ConnectionGuard::try_acquire(&active_conns, MAX_CONCURRENT_CONNECTIONS)
                else {
                    write_503_and_close(&mut stream);
                    continue;
                };

                let conn_state = Arc::clone(&state);
                thread::spawn(move || {
                    let _guard = guard;
                    handle_connection(stream, port, read_timeout, &conn_state);
                });
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(25));
            }
        }
    }

    state.wipe_and_shutdown();
}

fn handle_connection(mut stream: TcpStream, port: u16, read_timeout: Duration, state: &UiState) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));

    if state.shutdown.load(Ordering::SeqCst) {
        let resp = HttpResponse::error(
            503,
            "service_unavailable",
            "Local UI session is shutting down.",
        );
        let _ = resp.write_to(&mut stream);
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    let response = match read_http_request_from_stream(&mut stream, read_timeout) {
        Ok(None) => {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        Err(err_resp) => err_resp,
        Ok(Some(req)) => {
            if state.shutdown.load(Ordering::SeqCst) {
                HttpResponse::error(
                    503,
                    "service_unavailable",
                    "Local UI session is shutting down.",
                )
            } else {
                let (cookie_tok, api_tok) = state.auth_tokens();
                let sec_res = validate_request_security(
                    &req,
                    port,
                    &state.api_prefix,
                    &cookie_tok,
                    &api_tok,
                );
                drop(cookie_tok);
                drop(api_tok);
                match sec_res {
                    Err(err_resp) => err_resp,
                    Ok(()) => dispatch_request(&req, state),
                }
            }
        }
    };

    let _ = response.write_to(&mut stream);
    let _ = stream.shutdown(Shutdown::Both);
}

/// Production CLI entrypoint for `allkey ui [--no-open] [--idle-timeout <SECS>]`.
/// Always starts in locked state (`probe_existing_session: false`) so `allkey ui` never
/// silently reuses CLI unlock caches or triggers OS keyring prompts on launch.
pub fn execute_ui(vault_path: &Path, no_open: bool, idle_timeout: u64) -> Result<i32> {
    validate_ui_launch(
        idle_timeout,
        is_strict_interactive_tty(),
        is_remote_ssh_session(),
        is_ci_env(),
        vault_path.is_file(),
    )?;

    #[cfg(unix)]
    install_signal_handlers();

    let runtime = UiRuntime::production();
    let browser = Arc::clone(&runtime.browser);
    let handle = start_ui_server(
        UiConfig {
            vault_path: vault_path.to_path_buf(),
            idle_timeout_secs: idle_timeout,
            probe_existing_session: false,
            initial_passphrase: None,
            read_timeout: None,
        },
        runtime,
    )?;

    let mut stderr = io::stderr();
    let mut show_full_url = no_open;
    if !no_open {
        if let Err(err) = browser.open_url(handle.url()) {
            let _ = writeln!(
                stderr,
                "Warning: could not open default browser automatically ({err})."
            );
            show_full_url = true;
        }
    }

    let _ = writeln!(
        stderr,
        "allkey local UI running on {} (locked by default; idle auto-exit: {}s)",
        handle.origin(),
        idle_timeout
    );
    if show_full_url {
        let _ = writeln!(stderr, "Open this one-time URL in your local browser (expires in 60s):");
        let _ = writeln!(stderr, "  {}", handle.url());
    } else {
        let _ = writeln!(stderr, "Opened in your default browser.");
    }
    let _ = writeln!(
        stderr,
        "Press Ctrl+C here or click 'Lock & Exit' in the page to wipe memory and stop."
    );
    let _ = stderr.flush();

    while handle.is_running() {
        #[cfg(unix)]
        if UI_SIGNAL_STOP.load(Ordering::SeqCst) {
            handle.shutdown();
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    handle.wait();
    let _ = writeln!(stderr, "allkey local UI stopped and cleared memory.");
    let _ = stderr.flush();
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_ui_launch_truth_table() {
        assert_eq!(
            validate_ui_launch(29, true, false, false, true)
                .unwrap_err()
                .code,
            "invalid_input"
        );
        assert_eq!(
            validate_ui_launch(3601, true, false, false, true)
                .unwrap_err()
                .code,
            "invalid_input"
        );
        assert_eq!(
            validate_ui_launch(600, false, false, false, true)
                .unwrap_err()
                .code,
            "tty_required"
        );
        assert_eq!(
            validate_ui_launch(600, false, true, true, false)
                .unwrap_err()
                .code,
            "tty_required"
        );
        assert_eq!(
            validate_ui_launch(600, true, true, false, true)
                .unwrap_err()
                .code,
            "remote_session_unsupported"
        );
        assert_eq!(
            validate_ui_launch(600, true, false, true, true)
                .unwrap_err()
                .code,
            "ci_unsupported"
        );
        assert_eq!(
            validate_ui_launch(600, true, false, false, false)
                .unwrap_err()
                .code,
            "not_found"
        );
        assert!(validate_ui_launch(30, true, false, false, true).is_ok());
        assert!(validate_ui_launch(600, true, false, false, true).is_ok());
        assert!(validate_ui_launch(3600, true, false, false, true).is_ok());
    }

    #[test]
    fn test_is_safe_ui_launch_url() {
        let tok = "0123456789abcdef".repeat(4);
        assert!(is_safe_ui_launch_url(&format!(
            "http://127.0.0.1:43210/#token={tok}"
        )));
        assert!(!is_safe_ui_launch_url(&format!(
            "http://localhost:43210/#token={tok}"
        )));
        assert!(!is_safe_ui_launch_url(&format!(
            "https://127.0.0.1:43210/#token={tok}"
        )));
        assert!(!is_safe_ui_launch_url(&format!(
            "http://127.0.0.1:0/#token={tok}"
        )));
        assert!(!is_safe_ui_launch_url(
            "http://127.0.0.1:43210/#token=short"
        ));
        assert!(!is_safe_ui_launch_url(&format!(
            "http://127.0.0.1:43210/#token={tok}&calc.exe"
        )));
    }
}

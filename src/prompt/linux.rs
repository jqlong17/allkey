use super::*;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;

#[cfg(target_os = "linux")]
#[path = "gnome.rs"]
mod gnome;

pub(crate) fn exchange(
    command: &mut Command,
    request: &str,
    deadline: Instant,
) -> Result<Zeroizing<Vec<u8>>> {
    const LIMIT: usize = 32 * 1024;
    if Instant::now() >= deadline {
        return Err(timeout());
    }
    // Detach from the controlling terminal even if the graphical frontend falls back to curses.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .env_remove("GPG_TTY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| unavailable())?;
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Zeroizing::new(Vec::with_capacity(LIMIT + 1));
        let result = match stdout.take((LIMIT + 1) as u64).read_to_end(&mut bytes) {
            Ok(n) if n <= LIMIT => Ok(bytes),
            _ => Err(unavailable()),
        };
        let _ = tx.send(result);
    });
    let result = (|| {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(request.as_bytes())
            .map_err(|_| unavailable())?;
        let output = rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| timeout())??;
        loop {
            if let Some(status) = child.try_wait().map_err(|_| unavailable())? {
                return if status.success() {
                    Ok(output)
                } else {
                    Err(unavailable())
                };
            }
            if Instant::now() >= deadline {
                return Err(timeout());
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

fn local_session(info: &str) -> bool {
    let has = |field| info.lines().any(|line| line == field);
    has("Remote=no")
        && has("Active=yes")
        && has("LockedHint=no")
        && (has("Type=x11") || has("Type=wayland"))
}

#[cfg(target_os = "linux")]
fn check_desktop(deadline: Instant) -> Result<()> {
    let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|s| !s.is_empty());
    let x11 = std::env::var("DISPLAY").unwrap_or_default();
    if !x11.is_empty() && !x11.starts_with(':') && !x11.starts_with("unix:") {
        return Err(unavailable());
    }
    if !wayland && x11.is_empty() {
        return Err(unavailable());
    }
    if Path::new("/run/systemd/seats").is_dir() {
        // Ask logind for the caller. An environment-supplied session may belong to another login.
        let info = exchange(
            Command::new("/usr/bin/loginctl").args([
                "show-session",
                "--no-pager",
                "-p",
                "Remote",
                "-p",
                "Active",
                "-p",
                "LockedHint",
                "-p",
                "Type",
                "--",
                "self",
            ]),
            "",
            deadline,
        )?;
        if !local_session(std::str::from_utf8(&info).map_err(|_| unavailable())?) {
            return Err(unavailable());
        }
    } else if !matches!(
        std::env::var("XDG_SESSION_TYPE").as_deref(),
        Ok("x11" | "wayland")
    ) {
        return Err(unavailable());
    }
    Ok(())
}

// Assuan sends a single stream across D lines. Decode once, without normalizing spaces or '+'.
fn decode(data: &[u8], password: &mut Vec<u8>) -> Result<()> {
    let mut bytes = data.iter().copied();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let mut digit = || {
                bytes
                    .next()
                    .and_then(|b| (b as char).to_digit(16))
                    .ok_or_else(unavailable)
            };
            password.push((digit()? * 16 + digit()?) as u8);
        } else {
            password.push(byte);
        }
    }
    Ok(())
}

fn response(output: &[u8], confirm: bool) -> Result<Answer> {
    let mut password = Zeroizing::new(Vec::with_capacity(output.len()));
    let mut ok = false;
    let mut remember = false;
    for line in output.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(data) = line.strip_prefix(b"D ") {
            decode(data, &mut password)?;
            ok = false;
        } else if line == b"OK" || line.starts_with(b"OK ") {
            ok = true;
        } else if line == b"S BUTTON_INFO close" {
            return Err(cancelled());
        } else if let Some(err) = line.strip_prefix(b"ERR ") {
            let code = std::str::from_utf8(err.split(|&b| b == b' ').next().unwrap_or_default())
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or_default()
                & 0xffff;
            match code {
                // SETNOTOK only selects the next dialog. GETPIN must still explicitly approve it.
                114 if confirm => remember = true,
                62 => return Err(timeout()),
                99 | 198 => return Err(cancelled()),
                _ => return Err(unavailable()),
            }
        }
    }
    if !ok || (!confirm && password.is_empty()) {
        return Err(cancelled());
    }
    let text = std::str::from_utf8(&password).map_err(|_| unavailable())?;
    Ok(Answer {
        password: Zeroizing::new(text.to_owned()),
        remember,
    })
}

fn escape_description(text: &str) -> String {
    text.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

#[cfg(target_os = "linux")]
pub(super) fn ask(_: &Path, description: &str, _: bool, deadline: Instant) -> Result<Answer> {
    check_desktop(deadline)?;
    const GNOME: &str = "/usr/bin/pinentry-gnome3";
    let program = ["/usr/bin/pinentry-qt", GNOME, "/usr/bin/pinentry-gtk-2"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
        .ok_or_else(|| {
            AppError::new(
                "vault_locked",
                "Install graphical pinentry or run `allkey unlock` in a terminal.",
            )
        })?;
    let escaped = escape_description(description);
    let header =
        format!("SETTITLE Unlock allkey\nSETDESC {escaped}%0A%0A{SCOPE_NOTE}\nSETCANCEL Cancel\n");
    let remember = if program == GNOME {
        // pinentry-gnome3 ignores SETNOTOK. Use its system prompter only for scope.
        gnome::choose_scope(description, deadline)?
    } else {
        let scope = format!(
            "{header}SETOK Run once\nSETNOTOK Share for {SHARED_MINUTES} minutes\nCONFIRM\nBYE\n"
        );
        response(
            &exchange(&mut Command::new(program), &scope, deadline)?,
            true,
        )?
        .remember
    };
    let action = if remember {
        format!("Share for {SHARED_MINUTES} minutes and run")
    } else {
        "Run once".into()
    };
    let request = format!("{header}SETPROMPT Master passphrase:\nSETOK {action}\nGETPIN\nBYE\n");
    let mut answer = response(
        &exchange(&mut Command::new(program), &request, deadline)?,
        false,
    )?;
    answer.remember = remember;
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_active_local_graphical_session() {
        assert!(local_session(
            "Remote=no\nActive=yes\nType=wayland\nLockedHint=no"
        ));
        assert!(!local_session(
            "Remote=yes\nActive=yes\nType=x11\nLockedHint=no"
        ));
        assert!(!local_session("Remote=no\nActive=yes\nType=x11"));
        assert!(!local_session(
            "Remote=no\nActive=yes\nType=wayland\nLockedHint=unknown"
        ));
        assert!(!local_session(
            "Remote=no\nActive=no\nType=wayland\nLockedHint=no"
        ));
        assert!(!local_session(
            "Remote=no\nActive=yes\nType=x11\nLockedHint=yes"
        ));
        assert!(!local_session(
            "Remote=no\nActive=yes\nType=tty\nLockedHint=no"
        ));
    }

    #[test]
    fn pinentry_data_is_decoded_once_and_errors_cannot_approve() {
        assert_eq!(escape_description("%0A\r\n"), "%250A%0D%0A");
        let answer = response(b"OK\nD  a+%25%0A\r\nD %C3%A9 \nOK\n", false).unwrap();
        assert_eq!(*answer.password, " a+%\né ");
        assert!(!answer.remember);
        assert!(!response(b"OK\nOK\n", true).unwrap().remember);
        assert!(
            response(b"OK\nERR 83886194 Not confirmed\n", true)
                .unwrap()
                .remember
        );
        assert_eq!(
            response(b"OK\nD %0\nOK\n", false).err().unwrap().code,
            "vault_locked"
        );
        assert_eq!(
            response(b"OK\nERR 83886142\n", true).err().unwrap().code,
            "prompt_timeout"
        );
        assert_eq!(
            response(b"D partial\nERR 83886179\nOK\n", false)
                .err()
                .unwrap()
                .code,
            "prompt_cancelled"
        );
        assert!(response(b"OK\nD incomplete\n", false).is_err());
        assert!(response(b"OK\nS BUTTON_INFO close\nERR 83886194\n", true).is_err());
    }

    #[test]
    fn helper_cannot_hang_even_if_it_closes_stdout() {
        let deadline = Instant::now() + Duration::from_millis(150);
        let err = exchange(
            Command::new("/bin/sh").args(["-c", "exec 1>&-; exec sleep 10"]),
            "",
            deadline,
        )
        .unwrap_err();
        assert_eq!(err.code, "prompt_timeout");
        assert!(deadline.elapsed() < Duration::from_secs(3));
    }
}

//! Durable, opt-in authorization. Consulted only by local desktop interactive
//! prompts, never by env/session lookup or non-interactive paths.
use crate::error::{AppError, Result};
use crate::session::{prompt_passphrase, vault_account_id};
use crate::vault::load_vault;
use std::path::Path;
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
#[path = "device/macos.rs"]
mod native;
#[cfg(windows)]
#[path = "device/windows.rs"]
mod native;

#[cfg(not(any(target_os = "macos", windows)))]
mod native {
    use super::*;
    pub(super) const BACKEND: Option<&str> = None;
    pub(super) fn enrolled(_: &str) -> Result<bool> {
        Ok(false)
    }
    pub(super) fn enroll(_: &str, _: &str) -> Result<()> {
        Err(unavailable())
    }
    pub(super) fn revoke(_: &str) -> Result<()> {
        Err(unavailable())
    }
    pub(super) fn unlock(_: &str, _: &str) -> Result<Zeroizing<String>> {
        Err(unavailable())
    }
}

pub(crate) const BACKEND: Option<&str> = native::BACKEND;

fn unavailable() -> AppError {
    AppError::new(
        "device_unavailable",
        "Device authorization unavailable. Use the master passphrase or check device enrollment.",
    )
}

#[cfg(any(target_os = "macos", windows))]
fn cancelled() -> AppError {
    AppError::new("prompt_cancelled", "Device authorization was cancelled.")
}

#[cfg(any(target_os = "macos", windows, test))]
fn decode_password(buffer: &[u8], len: usize) -> Result<Zeroizing<String>> {
    let bytes = buffer
        .get(..len)
        .filter(|s| !s.is_empty())
        .ok_or_else(unavailable)?;
    let password = std::str::from_utf8(bytes).map_err(|_| unavailable())?;
    Ok(Zeroizing::new(password.to_owned()))
}

pub(crate) fn enrolled(path: &Path) -> Result<bool> {
    native::enrolled(&vault_account_id(path))
}

pub(crate) fn enroll(path: &Path) -> Result<()> {
    if !path.is_file() {
        return Err(AppError::not_found(
            "Vault not found. Run `allkey init` first.",
        ));
    }
    let account = vault_account_id(path);
    if native::enrolled(&account)? {
        return Err(AppError::invalid_input(
            "Already enrolled. Run `allkey device revoke` first.",
        ));
    }
    // Neither an existing TTL session nor an environment variable authorizes enrollment.
    let password = prompt_passphrase("Master passphrase to enable device unlock until revoked: ")?;
    load_vault(path, &password)?;
    native::enroll(&account, &password)
}

pub(crate) fn revoke(path: &Path) -> Result<()> {
    native::revoke(&vault_account_id(path))
}

pub(crate) fn unlock(path: &Path, reason: &str) -> Result<Zeroizing<String>> {
    native::unlock(&vault_account_id(path), reason)
}

#[cfg(windows)]
pub(crate) use native::Verification;

#[cfg(windows)]
pub(crate) fn unlock_for_window(
    path: &Path,
    reason: &str,
    request: &Verification,
) -> Result<Zeroizing<String>> {
    request.remaining_ms()?;
    native::unlock_for_window(&vault_account_id(path), reason, Some(request))
}

#[test]
fn device_output_requires_valid_nonempty_utf8_within_bounds() {
    assert!(decode_password(b"", 0).is_err());
    assert!(decode_password(b"x", 2).is_err());
    assert!(decode_password(&[0xff], 1).is_err());
    assert!(decode_password(" 密码 \0".as_bytes(), 8).unwrap().as_str() == " 密码 ");
}

#[cfg(all(test, any(target_os = "macos", windows)))]
#[test]
#[ignore = "requires local device approval for enrollment and unlock"]
fn device_round_trip() {
    let vault = tempfile::NamedTempFile::new().unwrap();
    let path = vault.path();
    let _guard = crate::prompt::device_terminal_lock(path).unwrap();
    assert!(!enrolled(path).unwrap());
    let password = "synthetic device test 密码";
    native::enroll(&vault_account_id(path), password).unwrap();
    let status = enrolled(path);
    let answer = unlock(path, "Approve a temporary allkey test");
    revoke(path).unwrap();
    assert!(status.unwrap());
    assert!(answer.unwrap().as_str() == password);
    assert!(!enrolled(path).unwrap());
    assert!(unlock(path, "Revoked allkey test").is_err());
}

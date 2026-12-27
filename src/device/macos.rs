use super::*;
use std::ffi::{c_char, CString};

pub(super) const BACKEND: Option<&str> = Some("macos-secure-enclave");
const MAX_BYTES: usize = 16384;

extern "C" {
    fn allkey_device_status(account: *const c_char) -> i32;
    fn allkey_device_revoke(account: *const c_char) -> i32;
    fn allkey_device_enroll(account: *const c_char, bytes: *const u8, count: usize) -> i32;
    fn allkey_device_unlock(
        account: *const c_char,
        reason: *const c_char,
        bytes: *mut u8,
        capacity: usize,
    ) -> i32;
}

fn result(status: i32) -> Result<usize> {
    match status {
        -3 => Err(AppError::new(
            "device_reenrollment_required",
            "Legacy Mac binding. Confirm you know the master passphrase, then run `allkey device revoke` and `allkey device enroll` with the same --vault path in a trusted terminal.",
        )),
        -2 => Err(cancelled()),
        n if n >= 0 => Ok(n as usize),
        _ => Err(unavailable()),
    }
}

pub(super) fn enrolled(account: &str) -> Result<bool> {
    let name = CString::new(account).map_err(|_| unavailable())?;
    Ok(result(unsafe { allkey_device_status(name.as_ptr()) })? == 1)
}

pub(super) fn revoke(account: &str) -> Result<()> {
    let name = CString::new(account).map_err(|_| unavailable())?;
    result(unsafe { allkey_device_revoke(name.as_ptr()) })?;
    Ok(())
}

pub(super) fn enroll(account: &str, password: &str) -> Result<()> {
    if password.len() > MAX_BYTES {
        return Err(AppError::invalid_input(
            "Passphrase too long for device unlock",
        ));
    }
    let name = CString::new(account).map_err(|_| unavailable())?;
    result(unsafe { allkey_device_enroll(name.as_ptr(), password.as_ptr(), password.len()) })?;
    Ok(())
}

pub(super) fn unlock(account: &str, reason: &str) -> Result<Zeroizing<String>> {
    let name = CString::new(account).map_err(|_| unavailable())?;
    let reason = CString::new(reason).map_err(|_| unavailable())?;
    let mut bytes = Zeroizing::new(vec![0; MAX_BYTES]);
    let size = result(unsafe {
        allkey_device_unlock(
            name.as_ptr(),
            reason.as_ptr(),
            bytes.as_mut_ptr(),
            bytes.len(),
        )
    })?;
    decode_password(&bytes, size)
}

#[test]
fn legacy_status_requires_explicit_reenrollment() {
    assert_eq!(result(-3).unwrap_err().code, "device_reenrollment_required");
}

#[test]
fn secure_enclave_rejects_silent_decryption_when_available() {
    use std::process::Command;
    let dir = tempfile::tempdir().unwrap();
    let test = dir.path().join("check-device");
    assert!(Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "src/device/macos.swift",
            "tests/device_macos.swift",
            "-o"
        ])
        .arg(&test)
        .status()
        .unwrap()
        .success());
    assert!(Command::new(test).status().unwrap().success());
}

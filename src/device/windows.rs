use super::*;
#[path = "webauthn.rs"]
mod webauthn;
use std::ptr::{from_ref, null_mut};
pub(crate) use webauthn::Verification;
use windows_sys::{
    core::{w, PCWSTR},
    Win32::{
        Foundation::{
            CloseHandle, GetLastError, LocalFree, ERROR_NOT_FOUND, NTE_BAD_KEYSET, NTE_NOT_FOUND,
            NTE_USER_CANCELLED,
        },
        Globalization::lstrlenW,
        Security::{
            Authorization::ConvertSidToStringSidW, Credentials::*, Cryptography::*,
            GetTokenInformation, TokenUser, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

pub(super) const BACKEND: Option<&str> = Some("windows-hello");
const BLOCK: usize = 256;
const MAX_PASSWORD: usize = BLOCK - 66;
const CACHE_TYPE: PCWSTR = w!("NgcCacheType");
const AUTH_MANDATORY: u32 = 1;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn target(account: &str) -> Vec<u16> {
    wide(&format!("allkey-device-v1:{account}"))
}

fn key_name(account: &str) -> Result<Vec<u16>> {
    #[repr(C)]
    struct User {
        token: TOKEN_USER,
        sid: [u8; SECURITY_MAX_SID_SIZE as usize],
    }
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(unavailable());
        }
        let mut user = std::mem::MaybeUninit::<User>::uninit();
        let mut size = 0;
        let ok = GetTokenInformation(
            token,
            TokenUser,
            user.as_mut_ptr().cast(),
            size_of::<User>() as u32,
            &mut size,
        );
        CloseHandle(token);
        let mut sid = null_mut();
        if ok == 0 || ConvertSidToStringSidW((*user.as_ptr()).token.User.Sid, &mut sid) == 0 {
            return Err(unavailable());
        }
        let text = String::from_utf16(std::slice::from_raw_parts(sid, lstrlenW(sid) as usize));
        LocalFree(sid.cast());
        Ok(wide(&format!(
            "{}//allkey/device-v1/{account}",
            text.map_err(|_| unavailable())?
        )))
    }
}

fn check(code: i32) -> Result<()> {
    const USER_CANCELLED: i32 = 0x800704c7u32 as i32; // HRESULT_FROM_WIN32(ERROR_CANCELLED)
    match code {
        0 => Ok(()),
        NTE_USER_CANCELLED | USER_CANCELLED => Err(cancelled()),
        _ => Err(AppError::new(
            "device_unavailable",
            format!("Windows Hello failed (0x{code:08x}). Use the master passphrase."),
        )),
    }
}

struct Handle(NCRYPT_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                NCryptFreeObject(self.0);
            }
        }
    }
}

impl Handle {
    fn provider() -> Result<Self> {
        let mut provider = 0;
        check(unsafe { NCryptOpenStorageProvider(&mut provider, MS_NGC_KEY_STORAGE_PROVIDER, 0) })?;
        Ok(Self(provider))
    }

    fn open(&self, name: &[u16]) -> Result<Option<Self>> {
        let mut key = 0;
        let status = unsafe { NCryptOpenKey(self.0, &mut key, name.as_ptr(), 0, 0) };
        if matches!(status, NTE_BAD_KEYSET | NTE_NOT_FOUND) {
            return Ok(None);
        }
        check(status)?;
        Ok(Some(Self(key)))
    }

    fn delete(mut self) -> Result<()> {
        check(unsafe { NCryptDeleteKey(self.0, 0) })?;
        self.0 = 0; // NCryptDeleteKey consumes the handle on success.
        Ok(())
    }

    fn set(&self, property: PCWSTR, value: u32) -> Result<()> {
        check(unsafe { NCryptSetProperty(self.0, property, value.to_le_bytes().as_ptr(), 4, 0) })
    }

    fn get(&self, property: PCWSTR) -> Result<u32> {
        let mut value = [0; 4];
        let mut size = 0;
        check(unsafe { NCryptGetProperty(self.0, property, value.as_mut_ptr(), 4, &mut size, 0) })?;
        if size != 4 {
            return Err(unavailable());
        }
        Ok(u32::from_le_bytes(value))
    }

    // NgcCacheType is provider-specific. Reject unsupported or permissive policies.
    fn verify_policy(&self) -> Result<()> {
        let usage = self.get(NCRYPT_KEY_USAGE_PROPERTY)?;
        if self.get(CACHE_TYPE)? != AUTH_MANDATORY
            || usage & (NCRYPT_ALLOW_DECRYPT_FLAG | NCRYPT_ALLOW_KEY_IMPORT_FLAG)
                != NCRYPT_ALLOW_DECRYPT_FLAG
            || self.get(NCRYPT_EXPORT_POLICY_PROPERTY)? != 0
        {
            return Err(unavailable());
        }
        Ok(())
    }

    fn decrypt(
        &self,
        ciphertext: &[u8; BLOCK],
        reason: &str,
        request: Option<&Verification>,
    ) -> Result<Zeroizing<String>> {
        self.verify_policy()?;
        let reason = wide(reason);
        self.set(NCRYPT_PIN_CACHE_IS_GESTURE_REQUIRED_PROPERTY, 1)?;
        let mut plain = Zeroizing::new([0; BLOCK]);
        let mut size = 0;
        let owner = request
            .map(|r| webauthn::HelloOwner::new(Some(r)))
            .transpose()?;
        unsafe {
            if let Some(owner) = &owner {
                check(NCryptSetProperty(
                    self.0,
                    NCRYPT_WINDOW_HANDLE_PROPERTY,
                    from_ref(&owner.hwnd).cast(),
                    size_of_val(&owner.hwnd) as u32,
                    0,
                ))?;
            }
            check(NCryptSetProperty(
                self.0,
                NCRYPT_USE_CONTEXT_PROPERTY,
                reason.as_ptr().cast(),
                (reason.len() * 2) as u32,
                0,
            ))?;
            if let Some(request) = request {
                request.remaining_ms()?;
            }
            check(NCryptDecrypt(
                self.0,
                ciphertext.as_ptr(),
                BLOCK as u32,
                from_ref(&padding()).cast(),
                plain.as_mut_ptr(),
                BLOCK as u32,
                &mut size,
                NCRYPT_PAD_OAEP_FLAG,
            ))?;
        }
        decode_password(&plain[..], size as usize)
    }
}

fn padding() -> BCRYPT_OAEP_PADDING_INFO {
    BCRYPT_OAEP_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
        ..Default::default()
    }
}

fn read(name: &[u16]) -> Result<Option<Vec<u8>>> {
    let mut raw = null_mut();
    unsafe {
        if CredReadW(name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut raw) == 0 {
            return if GetLastError() == ERROR_NOT_FOUND {
                Ok(None)
            } else {
                Err(unavailable())
            };
        }
        let record = raw.as_ref().ok_or_else(unavailable)?;
        let result = if record.CredentialBlobSize == 0 || record.CredentialBlob.is_null() {
            Err(unavailable())
        } else {
            Ok(Some(
                std::slice::from_raw_parts(
                    record.CredentialBlob,
                    record.CredentialBlobSize as usize,
                )
                .to_vec(),
            ))
        };
        CredFree(raw.cast());
        result
    }
}

pub(super) fn enrolled(account: &str) -> Result<bool> {
    Ok(read(&webauthn::target(account))?.is_some() || read(&target(account))?.is_some())
}

pub(super) fn enroll(account: &str, password: &str) -> Result<()> {
    // RSA-2048 OAEP with SHA-256 limits plaintext to 256 - 2*32 - 2 bytes.
    if password.len() > MAX_PASSWORD {
        return Err(AppError::invalid_input(
            "Windows Hello accepts up to 190 UTF-8 bytes",
        ));
    }
    if webauthn::supported() {
        return webauthn::enroll(account, password);
    }
    let provider = Handle::provider()?;
    let name = key_name(account)?;
    let mut key = 0;
    check(unsafe {
        NCryptCreatePersistedKey(
            provider.0,
            &mut key,
            NCRYPT_RSA_ALGORITHM,
            name.as_ptr(),
            0,
            0,
        )
    })?;
    let key = Handle(key);
    key.set(NCRYPT_LENGTH_PROPERTY, (BLOCK * 8) as u32)?;
    key.set(NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_DECRYPT_FLAG)?;
    key.set(CACHE_TYPE, AUTH_MANDATORY)?;
    check(unsafe { NCryptFinalizeKey(key.0, 0) })?;
    seal(account, &key, password).map_err(|err| rollback_error(err, key.delete()))
}

fn rollback_error(mut cause: AppError, cleanup: Result<()>) -> AppError {
    if cleanup.is_err() {
        cause
            .message
            .push_str(" Cleanup also failed. Run allkey device revoke before retrying.");
    }
    cause
}

fn seal(account: &str, key: &Handle, password: &str) -> Result<()> {
    key.verify_policy()?;
    let mut ciphertext = [0; BLOCK];
    let mut size = 0;
    check(unsafe {
        NCryptEncrypt(
            key.0,
            password.as_ptr(),
            password.len() as u32,
            from_ref(&padding()).cast(),
            ciphertext.as_mut_ptr(),
            BLOCK as u32,
            &mut size,
            NCRYPT_PAD_OAEP_FLAG,
        )
    })?;
    if size as usize != BLOCK
        || key
            .decrypt(
                &ciphertext,
                "Enable device unlock for this allkey vault until revoked",
                None,
            )?
            .as_str()
            != password
    {
        return Err(unavailable());
    }
    write(target(account), &mut ciphertext)
}

fn write(mut name: Vec<u16>, ciphertext: &mut [u8]) -> Result<()> {
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: name.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        CredentialBlobSize: ciphertext.len() as u32,
        CredentialBlob: ciphertext.as_mut_ptr(),
        ..Default::default()
    };
    if unsafe { CredWriteW(&credential, 0) } == 0 {
        return Err(unavailable());
    }
    Ok(())
}

pub(super) fn unlock(account: &str, reason: &str) -> Result<Zeroizing<String>> {
    // WebAuthn cannot show our reason. GUI requests already have a summary.
    eprintln!("{reason}");
    unlock_for_window(account, reason, None)
}

pub(super) fn unlock_for_window(
    account: &str,
    reason: &str,
    request: Option<&Verification>,
) -> Result<Zeroizing<String>> {
    if let Some(record) = read(&webauthn::target(account))? {
        return webauthn::unlock(account, &record, request);
    }
    let ciphertext = read(&target(account))?.ok_or_else(unavailable)?;
    let provider = Handle::provider()?;
    let key = provider
        .open(&key_name(account)?)?
        .ok_or_else(unavailable)?;
    key.decrypt(
        ciphertext
            .as_slice()
            .try_into()
            .map_err(|_| unavailable())?,
        reason,
        request,
    )
}

pub(super) fn revoke(account: &str) -> Result<()> {
    let modern = finish_passkey_revoke(
        webauthn::supported().then(|| webauthn::revoke(account)),
        || delete(&webauthn::target(account)),
    );
    if matches!(&modern, Err(e) if e.code == "prompt_cancelled") {
        return modern.map(drop);
    }
    let legacy = target(account);
    // A WebAuthn-only machine may not have the legacy provider.
    if !matches!(modern, Ok(false)) && matches!(read(&legacy), Ok(None)) {
        return modern.map(drop);
    }
    // Also recover interrupted legacy enrollment with a key but no record.
    let key: Result<()> = (|| {
        if let Some(key) = Handle::provider()?.open(&key_name(account)?)? {
            key.delete()?;
        }
        Ok(())
    })();
    if matches!(&key, Err(e) if e.code == "prompt_cancelled") {
        return key;
    }
    let record = delete(&legacy);
    modern.and(key).and(record).map(drop)
}

fn finish_passkey_revoke(
    passkeys: Option<Result<bool>>,
    delete_record: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    let failure = match passkeys {
        Some(Ok(removed)) => return Ok(delete_record()? || removed),
        Some(Err(err)) if err.code == "prompt_cancelled" => return Err(err),
        Some(Err(err)) => Some(err),
        None => None,
    };
    match delete_record() {
        Ok(true) => {
            let reason =
                failure.map_or_else(|| "WebAuthn is unavailable.".to_string(), |e| e.message);
            Err(AppError::new(
                "device_revocation_incomplete",
                format!("Local record removed. {reason} Retry allkey device revoke to remove remaining passkeys."),
            ))
        }
        Ok(false) => failure.map_or(Ok(false), Err),
        Err(record) => Err(failure.map_or(record, |mut err| {
            err.message.push_str(" Local record removal also failed.");
            err
        })),
    }
}

// Delete by our exact target name even when the record is empty or corrupt.
fn delete(name: &[u16]) -> Result<bool> {
    unsafe {
        if CredDeleteW(name.as_ptr(), CRED_TYPE_GENERIC, 0) != 0 {
            Ok(true)
        } else if GetLastError() == ERROR_NOT_FOUND {
            Ok(false)
        } else {
            Err(unavailable())
        }
    }
}

#[test]
fn rollback_preserves_the_enrollment_error() {
    let original = cancelled();
    let message = original.message.clone();
    let err = rollback_error(original, Err(unavailable()));
    assert_eq!(err.code, "prompt_cancelled");
    assert!(err.message.starts_with(&message) && err.message.contains("Cleanup also failed"));
    assert_eq!(rollback_error(cancelled(), Ok(())).message, message);
}

#[test]
fn passkey_revoke_cleans_local_records_except_on_user_cancellation() {
    let failed = || Some(Err(AppError::new("device_unavailable", "Lookup failed.")));
    let err = finish_passkey_revoke(failed(), || Ok(true)).unwrap_err();
    assert_eq!(err.code, "device_revocation_incomplete");
    assert!(err.message.contains("Lookup failed."));
    let err = finish_passkey_revoke(failed(), || Err(unavailable())).unwrap_err();
    assert!(err.message.contains("Lookup failed.") && err.message.contains("also failed"));
    let err = finish_passkey_revoke(Some(Err(cancelled())), || unreachable!()).unwrap_err();
    assert_eq!(err.code, "prompt_cancelled");
    assert_eq!(
        finish_passkey_revoke(None, || Ok(true)).unwrap_err().code,
        "device_revocation_incomplete"
    );
    assert!(!finish_passkey_revoke(None, || Ok(false)).unwrap());
    assert!(finish_passkey_revoke(Some(Ok(false)), || Ok(true)).unwrap());
    assert!(finish_passkey_revoke(Some(Ok(true)), || Ok(false)).unwrap());
}

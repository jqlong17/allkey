//! Local Windows Hello PRF. No web origin is contacted.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use windows_sys::Win32::{
    Foundation::{HWND, POINT, RECT},
    Graphics::Gdi::{
        GetMonitorInfoW, MonitorFromPoint, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST,
    },
    Networking::WindowsWebServices::*,
    System::Console::GetConsoleWindow,
    UI::{
        HiDpi::{
            SetThreadDpiAwarenessContext, DPI_AWARENESS_CONTEXT,
            DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
        },
        WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, GetCursorPos, GetForegroundWindow, IsWindowVisible,
            WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_POPUP,
        },
    },
};
use zeroize::Zeroize;

const RP: &str = "allkey.localhost";
const TIMEOUT_MS: u32 = 60_000;

// Older Windows releases lack some WebAuthn entry points. Resolve them only
// for device operations, so other CLI commands and legacy bindings still work.
type Create = unsafe extern "system" fn(
    HWND,
    *const WEBAUTHN_RP_ENTITY_INFORMATION,
    *const WEBAUTHN_USER_ENTITY_INFORMATION,
    *const WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
    *mut *mut WEBAUTHN_CREDENTIAL_ATTESTATION,
) -> i32;
type FreeAttestation = unsafe extern "system" fn(*const WEBAUTHN_CREDENTIAL_ATTESTATION);
type Get = unsafe extern "system" fn(
    HWND,
    PCWSTR,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    *mut *mut WEBAUTHN_ASSERTION,
) -> i32;
type FreeAssertion = unsafe extern "system" fn(*const WEBAUTHN_ASSERTION);
type List = unsafe extern "system" fn(
    *const WEBAUTHN_GET_CREDENTIALS_OPTIONS,
    *mut *mut WEBAUTHN_CREDENTIAL_DETAILS_LIST,
) -> i32;
type FreeList = unsafe extern "system" fn(*const WEBAUTHN_CREDENTIAL_DETAILS_LIST);
type Delete = unsafe extern "system" fn(u32, *const u8) -> i32;

struct Api {
    create: Create,
    free_attestation: FreeAttestation,
    get: Get,
    free_assertion: FreeAssertion,
    list: List,
    free_list: FreeList,
    delete: Delete,
}

impl Api {
    fn load() -> Option<Self> {
        use windows_sys::Win32::System::LibraryLoader::*;
        // Function types match webauthn.h. Keep the system DLL loaded for
        // the lifetime of the cached function pointers.
        unsafe {
            let dll = LoadLibraryExW(w!("webauthn.dll"), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
            if dll.is_null() {
                return None;
            }
            macro_rules! resolve {
                ($name:ident, $ty:ty) => {{
                    // Check the ABI against the SDK binding without statically importing it.
                    let _: $ty = $name;
                    let address = GetProcAddress(dll, concat!(stringify!($name), "\0").as_ptr())?;
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(address)
                }};
            }
            let version: unsafe extern "system" fn() -> u32 = resolve!(
                WebAuthNGetApiVersionNumber,
                unsafe extern "system" fn() -> u32
            );
            if version() < WEBAUTHN_API_VERSION_6 {
                return None;
            }
            Some(Self {
                create: resolve!(WebAuthNAuthenticatorMakeCredential, Create),
                free_attestation: resolve!(WebAuthNFreeCredentialAttestation, FreeAttestation),
                get: resolve!(WebAuthNAuthenticatorGetAssertion, Get),
                free_assertion: resolve!(WebAuthNFreeAssertion, FreeAssertion),
                list: resolve!(WebAuthNGetPlatformCredentialList, List),
                free_list: resolve!(WebAuthNFreePlatformCredentialList, FreeList),
                delete: resolve!(WebAuthNDeletePlatformCredential, Delete),
            })
        }
    }
}

fn api() -> Result<&'static Api> {
    static API: std::sync::OnceLock<Option<Api>> = std::sync::OnceLock::new();
    API.get_or_init(Api::load).as_ref().ok_or_else(unavailable)
}

fn work_area(parent: HWND) -> Result<RECT> {
    unsafe {
        // ConPTY's console HWND is a hidden message window near (0, 0).
        // Use the terminal to select a monitor, never to position the prompt.
        let mut reference = if parent.is_null() {
            GetConsoleWindow()
        } else {
            parent
        };
        if reference.is_null() || IsWindowVisible(reference) == 0 {
            reference = GetForegroundWindow();
        }
        let monitor = if reference.is_null() {
            let mut cursor = POINT::default();
            if GetCursorPos(&mut cursor) == 0 {
                return Err(unavailable());
            }
            MonitorFromPoint(cursor, MONITOR_DEFAULTTONEAREST)
        } else {
            MonitorFromWindow(reference, MONITOR_DEFAULTTONEAREST)
        };
        let mut info = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if GetMonitorInfoW(monitor, &mut info) == 0 {
            return Err(unavailable());
        }
        Ok(info.rcWork)
    }
}

// WebAuthn centers its own dialogs over the supplied HWND. Give it an
// invisible owner covering the work area, without moving the user's windows.
struct HelloOwner {
    hwnd: HWND,
    previous_dpi: DPI_AWARENESS_CONTEXT,
}

impl HelloOwner {
    fn new(parent: usize) -> Result<Self> {
        unsafe {
            let mut owner = Self {
                hwnd: null_mut(),
                previous_dpi: SetThreadDpiAwarenessContext(
                    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
                ),
            };
            let area = work_area(parent as HWND)?;
            owner.hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                w!("STATIC"),
                w!("allkey"),
                WS_POPUP,
                area.left,
                area.top,
                area.right - area.left,
                area.bottom - area.top,
                parent as HWND,
                null_mut(),
                null_mut(),
                std::ptr::null(),
            );
            if owner.hwnd.is_null() {
                return Err(AppError::io(
                    "Creating Windows Hello owner",
                    std::io::Error::last_os_error(),
                ));
            }
            Ok(owner)
        }
    }
}

impl Drop for HelloOwner {
    fn drop(&mut self) {
        unsafe {
            if !self.hwnd.is_null() {
                DestroyWindow(self.hwnd);
            }
            if !self.previous_dpi.is_null() {
                SetThreadDpiAwarenessContext(self.previous_dpi);
            }
        }
    }
}

fn client_data(action: &str) -> Result<Vec<u8>> {
    let mut challenge = [0; 32];
    OsRng
        .try_fill_bytes(&mut challenge)
        .map_err(|_| unavailable())?;
    Ok(serde_json::json!({
        "type": action,
        "challenge": URL_SAFE_NO_PAD.encode(challenge),
        "origin": format!("https://{RP}"),
        "crossOrigin": false
    })
    .to_string()
    .into_bytes())
}

fn client(bytes: &mut [u8]) -> WEBAUTHN_CLIENT_DATA {
    WEBAUTHN_CLIENT_DATA {
        dwVersion: 1,
        cbClientDataJSON: bytes.len() as u32,
        pbClientDataJSON: bytes.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    }
}

fn ensure_verified(data: &[u8], transport: u32) -> Result<()> {
    // UP + UV required. Reject backup-eligible or backed-up credentials.
    const USER_PRESENT: u8 = 0x01;
    const USER_VERIFIED: u8 = 0x04;
    const BACKUP_ELIGIBLE: u8 = 0x08;
    const BACKED_UP: u8 = 0x10;
    const REQUIRED: u8 = USER_PRESENT | USER_VERIFIED;
    if data.len() < 37
        || &data[..32] != Sha256::digest(RP).as_slice()
        || data[32] & (REQUIRED | BACKUP_ELIGIBLE | BACKED_UP) != REQUIRED
        || transport != WEBAUTHN_CTAP_TRANSPORT_INTERNAL
    {
        return Err(AppError::new(
            "device_unavailable",
            "Windows Hello requires a verified, device-bound local passkey.",
        ));
    }
    Ok(())
}

fn checked(op: &str, hr: i32) -> Result<()> {
    if hr == 0 {
        return Ok(());
    }
    if hr == NTE_USER_CANCELLED || hr as u32 == 0x800704c7 {
        return Err(cancelled());
    }
    Err(AppError::new(
        "device_unavailable",
        format!("Windows Hello {op} failed (0x{hr:08x}). Use the master passphrase."),
    ))
}

fn create(account: &str) -> Result<Vec<u8>> {
    let api = api()?;
    let rp_id = wide(RP);
    let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
        dwVersion: 1,
        pwszId: rp_id.as_ptr(),
        pwszName: w!("allkey"),
        ..Default::default()
    };
    let name = wide(account);
    let mut id = account.as_bytes().to_vec();
    let user = WEBAUTHN_USER_ENTITY_INFORMATION {
        dwVersion: 1,
        cbId: id.len() as u32,
        pbId: id.as_mut_ptr(),
        pwszName: name.as_ptr(),
        pwszDisplayName: name.as_ptr(),
        ..Default::default()
    };
    let mut algs = [
        WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
        WEBAUTHN_COSE_ALGORITHM_RSASSA_PKCS1_V1_5_WITH_SHA256,
    ]
    .map(|alg| WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
        dwVersion: 1,
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        lAlg: alg,
    });
    let params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
        cCredentialParameters: algs.len() as u32,
        pCredentialParameters: algs.as_mut_ptr(),
    };
    let mut json = client_data("webauthn.create")?;
    let mut enabled = 1i32;
    let mut hmac = WEBAUTHN_EXTENSION {
        pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
        cbExtension: size_of::<i32>() as u32,
        pvExtension: std::ptr::from_mut(&mut enabled).cast(),
    };
    let options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
        Extensions: WEBAUTHN_EXTENSIONS {
            cExtensions: 1,
            pExtensions: &mut hmac,
        },
        dwVersion: 6,
        dwTimeoutMilliseconds: TIMEOUT_MS,
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM,
        bRequireResidentKey: 1,
        dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
        dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        ..Default::default()
    };
    let mut raw = null_mut();
    unsafe {
        checked(
            "registration",
            (api.create)(
                HelloOwner::new(0)?.hwnd,
                &rp,
                &user,
                &params,
                &client(&mut json),
                &options,
                &mut raw,
            ),
        )?;
        let a = raw.as_ref().ok_or_else(unavailable)?;
        let result = (|| {
            if a.pbCredentialId.is_null() || !(1..=1024).contains(&a.cbCredentialId) {
                return Err(unavailable());
            }
            let id = std::slice::from_raw_parts(a.pbCredentialId, a.cbCredentialId as usize);
            // Windows can report bPrfEnabled == FALSE even when the PRF works.
            // Require an actual 32-byte PRF result before persisting anything.
            let verified = if a.dwVersion < 5 || a.pbAuthenticatorData.is_null() {
                Err(unavailable())
            } else {
                let data = std::slice::from_raw_parts(
                    a.pbAuthenticatorData,
                    a.cbAuthenticatorData as usize,
                );
                ensure_verified(data, a.dwUsedTransport)
            };
            if let Err(err) = verified {
                remove(id)?;
                return Err(err);
            }
            Ok(id.to_vec())
        })();
        (api.free_attestation)(raw);
        result
    }
}

fn derive(id: &[u8], account: &str, parent: usize) -> Result<Zeroizing<[u8; 32]>> {
    let api = api()?;
    let mut cred = WEBAUTHN_CREDENTIAL {
        dwVersion: 1,
        cbId: id.len() as u32,
        pbId: id.as_ptr().cast_mut(),
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
    };
    // Windows applies the WebAuthn PRF domain separation to this input.
    let mut input = format!("allkey/device-v2/{account}").into_bytes();
    let mut salt = WEBAUTHN_HMAC_SECRET_SALT {
        cbFirst: input.len() as u32,
        pbFirst: input.as_mut_ptr(),
        ..Default::default()
    };
    let mut salts = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
        pGlobalHmacSalt: &mut salt,
        ..Default::default()
    };
    let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: 6,
        dwTimeoutMilliseconds: TIMEOUT_MS,
        CredentialList: WEBAUTHN_CREDENTIALS {
            cCredentials: 1,
            pCredentials: &mut cred,
        },
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM,
        dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
        pHmacSecretSaltValues: &mut salts,
        ..Default::default()
    };
    let mut json = client_data("webauthn.get")?;
    let mut raw = null_mut();
    unsafe {
        checked(
            "verification",
            (api.get)(
                HelloOwner::new(parent)?.hwnd,
                wide(RP).as_ptr(),
                &client(&mut json),
                &options,
                &mut raw,
            ),
        )?;
        let a = raw.as_ref().ok_or_else(unavailable)?;
        let result = (|| {
            if a.dwVersion < 4 || a.pbAuthenticatorData.is_null() || a.Credential.pbId.is_null() {
                return Err(unavailable());
            }
            let data =
                std::slice::from_raw_parts(a.pbAuthenticatorData, a.cbAuthenticatorData as usize);
            ensure_verified(data, a.dwUsedTransport)?;
            if std::slice::from_raw_parts(a.Credential.pbId, a.Credential.cbId as usize) != id {
                return Err(unavailable());
            }
            let secret = a.pHmacSecret.as_ref().ok_or_else(|| {
                AppError::new(
                    "device_unavailable",
                    "Windows Hello did not return a PRF result. Use the master passphrase.",
                )
            })?;
            if secret.cbFirst != 32 || secret.pbFirst.is_null() {
                return Err(unavailable());
            }
            let mut key = Zeroizing::new([0; 32]);
            let bytes = std::slice::from_raw_parts_mut(secret.pbFirst, 32);
            key.copy_from_slice(bytes);
            bytes.zeroize();
            if key.iter().all(|b| *b == 0) {
                return Err(unavailable());
            }
            Ok(key)
        })();
        (api.free_assertion)(raw);
        result
    }
}

fn remove(id: &[u8]) -> Result<()> {
    let api = api()?;
    checked("deletion", unsafe {
        (api.delete)(id.len() as u32, id.as_ptr())
    })
}

pub(super) fn target(account: &str) -> Vec<u16> {
    wide(&format!("allkey-device-v2:{account}"))
}

pub(super) fn supported() -> bool {
    api().is_ok()
}

// Obtain credential IDs only from the platform for our RP and vault. A value
// in Credential Manager must never control deletion of an unrelated passkey.
fn find(account: &str) -> Result<Option<Vec<u8>>> {
    let api = api()?;
    let rp = wide(RP);
    let options = WEBAUTHN_GET_CREDENTIALS_OPTIONS {
        dwVersion: 1,
        pwszRpId: rp.as_ptr(),
        ..Default::default()
    };
    let mut raw = null_mut();
    unsafe {
        checked("local credential lookup", (api.list)(&options, &mut raw))?;
        let list = raw.as_ref().ok_or_else(unavailable)?;
        let result = (|| {
            for i in 0..list.cCredentialDetails as usize {
                let Some(item) = (*list.ppCredentialDetails.add(i)).as_ref() else {
                    continue;
                };
                let Some(user) = item.pUserInformation.as_ref() else {
                    continue;
                };
                let Some(origin) = item.pRpInformation.as_ref() else {
                    continue;
                };
                if origin.pwszId.is_null()
                    || user.pbId.is_null()
                    || item.pbCredentialID.is_null()
                    || std::slice::from_raw_parts(origin.pwszId, lstrlenW(origin.pwszId) as usize)
                        != &rp[..rp.len() - 1]
                    || std::slice::from_raw_parts(user.pbId, user.cbId as usize)
                        != account.as_bytes()
                {
                    continue;
                }
                if !(1..=1024).contains(&item.cbCredentialID) {
                    return Err(unavailable());
                }
                return Ok(Some(
                    std::slice::from_raw_parts(item.pbCredentialID, item.cbCredentialID as usize)
                        .to_vec(),
                ));
            }
            Ok(None)
        })();
        (api.free_list)(raw);
        result
    }
}

// Keep the encrypted record length independent of the passphrase length.
const PLAIN: usize = super::MAX_PASSWORD + 1;
const NONCE: usize = 12;
const TAG: usize = 16;

fn wrap(key: &[u8; 32], account: &str, password: &str) -> Result<Vec<u8>> {
    let mut nonce = [0; NONCE];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| unavailable())?;
    if password.is_empty() || password.len() >= PLAIN {
        return Err(unavailable());
    }
    let mut data = Zeroizing::new([0u8; PLAIN]);
    data[0] = password.len() as u8;
    data[1..=password.len()].copy_from_slice(password.as_bytes());
    let tag = ChaCha20Poly1305::new(key.into())
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), account.as_bytes(), &mut data[..])
        .map_err(|_| unavailable())?;
    Ok([&nonce[..], data.as_slice(), tag.as_slice()].concat())
}

fn unwrap_password(key: &[u8; 32], account: &str, record: &[u8]) -> Result<Zeroizing<String>> {
    if record.len() != NONCE + PLAIN + TAG {
        return Err(unavailable());
    }
    let (nonce, ciphertext) = record.split_at(NONCE);
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    ChaCha20Poly1305::new(key.into())
        .decrypt_in_place(Nonce::from_slice(nonce), account.as_bytes(), &mut *plain)
        .map_err(|_| unavailable())?;
    decode_password(&plain[1..], plain[0] as usize)
}

pub(super) fn enroll(account: &str, password: &str) -> Result<()> {
    if find(account)?.is_some() {
        return Err(AppError::new(
            "device_unavailable",
            "This vault has an allkey passkey. Run allkey device revoke before enrolling again.",
        ));
    }
    let id = create(account)?;
    let result = (|| {
        if find(account)?.as_deref() != Some(id.as_slice()) {
            return Err(AppError::new(
                "device_unavailable",
                "The new passkey is unavailable in local Windows Hello.",
            ));
        }
        let key = derive(&id, account, 0)?;
        let mut record = wrap(&key, account, password)?;
        if unwrap_password(&key, account, &record)?.as_str() != password {
            return Err(unavailable());
        }
        write(target(account), &mut record)
    })();
    if result.is_err() {
        remove(&id)?;
    }
    result
}

pub(super) fn unlock(account: &str, record: &[u8], parent: usize) -> Result<Zeroizing<String>> {
    let id = find(account)?.ok_or_else(unavailable)?;
    let key = derive(&id, account, parent)?;
    unwrap_password(&key, account, record)
}

pub(super) fn revoke(account: &str) -> Result<bool> {
    if let Some(id) = find(account)? {
        remove(&id)?;
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_owner_covers_work_area_without_showing_a_window() {
        use windows_sys::Win32::UI::{
            HiDpi::{AreDpiAwarenessContextsEqual, GetThreadDpiAwarenessContext},
            WindowsAndMessaging::{GetWindowRect, IsWindow},
        };
        unsafe {
            let before = GetThreadDpiAwarenessContext();
            let owner = HelloOwner::new(0).unwrap();
            let hwnd = owner.hwnd;
            assert_eq!(IsWindowVisible(hwnd), 0);
            let area = work_area(std::ptr::null_mut()).unwrap();
            let mut rect = RECT::default();
            assert_ne!(GetWindowRect(hwnd, &mut rect), 0);
            assert_eq!(
                (rect.left, rect.top, rect.right, rect.bottom),
                (area.left, area.top, area.right, area.bottom)
            );
            drop(owner);
            assert_eq!(IsWindow(hwnd), 0);
            assert_ne!(
                AreDpiAwarenessContextsEqual(before, GetThreadDpiAwarenessContext()),
                0
            );
        }
    }

    #[test]
    fn requires_local_verified_device_bound_passkey() {
        let mut data = [0; 37];
        data[..32].copy_from_slice(&Sha256::digest(RP));
        let local = WEBAUTHN_CTAP_TRANSPORT_INTERNAL;
        for flags in [0, 1, 4, 0x0d, 0x15, 0x1d] {
            data[32] = flags;
            assert!(ensure_verified(&data, local).is_err());
        }
        data[32] = 0x85;
        assert!(ensure_verified(&data, local).is_ok());
        assert!(ensure_verified(&data, 0).is_err());
        assert!(ensure_verified(&data[..36], local).is_err());
        data[0] ^= 1;
        assert!(ensure_verified(&data, local).is_err());
    }

    #[test]
    fn authenticated_record_is_scoped_to_the_vault() {
        let key = [7; 32];
        let password = " temporary 密码 ";
        let mut record = wrap(&key, "a", password).unwrap();
        assert!(unwrap_password(&key, "a", &record).unwrap().as_str() == password);
        let max = "x".repeat(super::super::MAX_PASSWORD);
        let long = wrap(&key, "a", &max).unwrap();
        assert_eq!(long.len(), record.len());
        assert!(unwrap_password(&key, "a", &long).unwrap().as_str() == max);
        assert!(wrap(&key, "a", &(max + "x")).is_err());
        assert!(unwrap_password(&key, "b", &record).is_err());
        assert!(unwrap_password(&[9; 32], "a", &record).is_err());
        assert!(unwrap_password(&key, "a", &record[..NONCE + TAG]).is_err());
        record[NONCE] ^= 1;
        assert!(unwrap_password(&key, "a", &record).is_err());
    }
}

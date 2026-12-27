use super::*;
use crate::device::Verification;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{HWND, LPARAM, RECT, WPARAM},
        Graphics::Gdi::{GetStockObject, DEFAULT_GUI_FONT},
        System::{RemoteDesktop::*, StationsAndDesktops::*},
        UI::{
            Controls::{IsDlgButtonChecked, BST_CHECKED, EM_SETLIMITTEXT},
            Input::KeyboardAndMouse::{EnableWindow, SetFocus},
            WindowsAndMessaging::*,
        },
    },
};

const PASSWORD: i32 = 10;
const REMEMBER: i32 = 11;
const SWITCH: i32 = 12;
const PASSWORD_LABEL: i32 = 13;
const TIMED_OUT: isize = 3;

// The three zero WORDs specify default menu, window class and empty title.
#[repr(C, align(4))]
struct DialogTemplate {
    header: DLGTEMPLATE,
    defaults: [u16; 3],
}

struct Dialog {
    vault: std::path::PathBuf,
    description: String,
    input: Zeroizing<Vec<u16>>,
    remember: bool,
    use_device: bool,
    deadline: Instant,
    request: Option<Arc<Verification>>,
    verification: Option<std::thread::JoinHandle<Result<Zeroizing<String>>>>,
}

unsafe fn local_session() -> bool {
    for (kind, size, expected) in [
        (
            WTSConnectState,
            size_of::<WTS_CONNECTSTATE_CLASS>(),
            WTSActive as u32,
        ),
        (WTSClientProtocolType, size_of::<u16>(), 0), // physical console
    ] {
        let mut data = null_mut();
        let mut bytes = 0;
        if WTSQuerySessionInformationW(null_mut(), WTS_CURRENT_SESSION, kind, &mut data, &mut bytes)
            == 0
            || data.is_null()
        {
            return false;
        }
        let matches = bytes as usize == size
            && if kind == WTSConnectState {
                *data.cast::<u32>() == expected
            } else {
                u32::from(*data) == expected
            };
        WTSFreeMemory(data.cast());
        if !matches {
            return false;
        }
    }
    true
}

pub(super) fn local_desktop() -> bool {
    unsafe {
        let mut flags = USEROBJECTFLAGS::default();
        if GetSystemMetrics(SM_REMOTESESSION) != 0
            || GetUserObjectInformationW(
                GetProcessWindowStation(),
                UOI_FLAGS,
                (&mut flags as *mut USEROBJECTFLAGS).cast(),
                size_of::<USEROBJECTFLAGS>() as u32,
                null_mut(),
            ) == 0
            || flags.dwFlags & WSF_VISIBLE as u32 == 0
            || !local_session()
        {
            return false;
        }
        let desktop = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
        if desktop.is_null() {
            return false;
        }
        CloseDesktop(desktop);
        true
    }
}

pub(super) fn ask(
    path: &Path,
    description: &str,
    enrolled: bool,
    deadline: Instant,
) -> Result<Answer> {
    if !local_desktop() {
        return Err(unavailable());
    }
    let template = DialogTemplate {
        header: DLGTEMPLATE {
            style: WS_POPUP | WS_CAPTION | WS_SYSMENU | (DS_MODALFRAME | DS_CENTER) as u32,
            cx: 308,
            cy: 210,
            ..Default::default()
        },
        defaults: [0; 3],
    };
    let mut dialog = Dialog {
        vault: path.to_owned(),
        description: description.to_owned(),
        input: Zeroizing::new(vec![0; 4097]),
        remember: false,
        use_device: enrolled,
        deadline,
        request: None,
        verification: None,
    };
    let response = unsafe {
        DialogBoxIndirectParamW(
            null_mut(),
            std::ptr::from_ref(&template).cast(),
            null_mut(),
            Some(dialog_proc),
            (&mut dialog as *mut Dialog) as isize,
        )
    };
    match response {
        TIMED_OUT => Err(timeout()),
        2 => Err(cancelled()),
        1 => {
            let password = if let Some(worker) = dialog.verification {
                worker.join().map_err(|_| unavailable())??
            } else {
                Zeroizing::new(
                    String::from_utf16(&dialog.input)
                        .map_err(|_| AppError::invalid_input("Invalid passphrase encoding"))?,
                )
            };
            Ok(Answer {
                password,
                remember: dialog.remember,
            })
        }
        _ => Err(unavailable()),
    }
}

unsafe extern "system" fn dialog_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Dialog;
    if msg == WM_DESTROY {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        KillTimer(hwnd, 1);
        KillTimer(hwnd, 2);
        SetDlgItemTextW(hwnd, PASSWORD, w!(""));
        if let Some(dialog) = ptr.as_ref() {
            if let (Some(request), Some(worker)) = (&dialog.request, &dialog.verification) {
                if !worker.is_finished() {
                    request.cancel();
                }
            }
        }
        return 1;
    }
    if msg != WM_INITDIALOG && ptr.is_null() {
        return 0;
    }
    match msg {
        WM_INITDIALOG => {
            let dialog = &*(lp as *const Dialog);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, lp);
            SetWindowTextW(hwnd, w!("Authorize this command"));
            let mut details = dialog.description.replace('\n', "\r\n");
            if !dialog.use_device {
                details
                    .push_str("\r\nSet up Windows Hello with allkey device enroll in a terminal.");
            }
            let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
            let details = wide(&details);
            let note = wide(SCOPE_NOTE);
            let share = wide(&format!("&Share this vault for {SHARED_MINUTES} minutes"));
            let primary = if dialog.use_device {
                w!("Windows &Hello")
            } else {
                w!("&Run")
            };
            let edit_style = WS_TABSTOP | WS_BORDER | (ES_PASSWORD | ES_AUTOHSCROLL) as u32;
            let remember_style = WS_TABSTOP | BS_AUTOCHECKBOX as u32;
            let default_style = WS_TABSTOP | BS_DEFPUSHBUTTON as u32;
            #[rustfmt::skip]
            let controls = [
                (w!("STATIC"), details.as_ptr(), 0, 0, 10, 9, 288, 74),
                (w!("STATIC"), w!("&Master passphrase"), PASSWORD_LABEL, 0, 10, 86, 288, 10),
                (w!("EDIT"), w!(""), PASSWORD, edit_style, 10, 99, 288, 15),
                (w!("BUTTON"), w!("Use &Master Passphrase"), SWITCH, WS_TABSTOP, 10, 92, 120, 18),
                (w!("BUTTON"), share.as_ptr(), REMEMBER, remember_style, 10, 122, 288, 14),
                (w!("STATIC"), note.as_ptr(), 0, 0, 10, 139, 288, 34),
                (w!("BUTTON"), primary, IDOK, default_style, 134, 180, 106, 18),
                (w!("BUTTON"), w!("Cancel"), IDCANCEL, WS_TABSTOP, 248, 180, 50, 18),
            ];
            for (class, text, id, style, x, y, width, height) in controls {
                let hidden = if dialog.use_device {
                    id == PASSWORD || id == PASSWORD_LABEL
                } else {
                    id == SWITCH
                };
                let mut rect = RECT {
                    left: x,
                    top: y,
                    right: width,
                    bottom: height,
                };
                MapDialogRect(hwnd, &mut rect);
                let control = CreateWindowExW(
                    0,
                    class,
                    text,
                    style | WS_CHILD | if hidden { 0 } else { WS_VISIBLE },
                    rect.left,
                    rect.top,
                    rect.right,
                    rect.bottom,
                    hwnd,
                    id as HMENU,
                    null_mut(),
                    null(),
                );
                if control.is_null() {
                    EndDialog(hwnd, -1);
                    return 1;
                }
                SendMessageW(
                    control,
                    WM_SETFONT,
                    GetStockObject(DEFAULT_GUI_FONT) as usize,
                    0,
                );
            }
            SendMessageW(
                GetDlgItem(hwnd, PASSWORD),
                EM_SETLIMITTEXT,
                dialog.input.len() - 1,
                0,
            );
            SendMessageW(hwnd, DM_SETDEFID, IDOK as usize, 0);
            SetFocus(GetDlgItem(
                hwnd,
                if dialog.use_device { IDOK } else { PASSWORD },
            ));
            let ms = dialog
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .max(1) as u32;
            if SetTimer(hwnd, 1, ms, None) == 0 {
                EndDialog(hwnd, -1);
            }
            return 0;
        }
        WM_TIMER if wp == 1 => {
            EndDialog(hwnd, TIMED_OUT);
        }
        WM_TIMER if wp == 2 => {
            if (*ptr)
                .verification
                .as_ref()
                .is_some_and(|worker| worker.is_finished())
            {
                EndDialog(hwnd, IDOK as isize);
            }
        }
        WM_COMMAND if wp == SWITCH as usize && (*ptr).verification.is_none() => {
            (*ptr).use_device = false;
            ShowWindow(GetDlgItem(hwnd, SWITCH), SW_HIDE);
            ShowWindow(GetDlgItem(hwnd, PASSWORD_LABEL), SW_SHOW);
            ShowWindow(GetDlgItem(hwnd, PASSWORD), SW_SHOW);
            SetDlgItemTextW(hwnd, IDOK, w!("&Run"));
            SetFocus(GetDlgItem(hwnd, PASSWORD));
        }
        WM_COMMAND if wp == IDOK as usize && (*ptr).verification.is_none() => {
            let dialog = &mut *ptr;
            dialog.remember = IsDlgButtonChecked(hwnd, REMEMBER) == BST_CHECKED;
            if dialog.use_device {
                let reason = device_reason(&dialog.description, dialog.remember);
                let path = dialog.vault.clone();
                let Ok(request) = Verification::new(hwnd, dialog.deadline) else {
                    EndDialog(hwnd, -1);
                    return 1;
                };
                let request = Arc::new(request);
                dialog.request = Some(request.clone());
                if SetTimer(hwnd, 2, 50, None) == 0 {
                    EndDialog(hwnd, -1);
                    return 1;
                }
                dialog.verification = std::thread::Builder::new()
                    .spawn(move || crate::device::unlock_for_window(&path, &reason, &request))
                    .ok();
                if dialog.verification.is_none() {
                    EndDialog(hwnd, -1);
                    return 1;
                }
                for id in [IDOK, SWITCH, REMEMBER] {
                    EnableWindow(GetDlgItem(hwnd, id), 0);
                }
            } else {
                let n = GetDlgItemTextW(
                    hwnd,
                    PASSWORD,
                    dialog.input.as_mut_ptr(),
                    dialog.input.len() as i32,
                );
                dialog.input.truncate(n as usize);
                EndDialog(hwnd, IDOK as isize);
            }
        }
        WM_CLOSE | WM_COMMAND if msg == WM_CLOSE || wp == IDCANCEL as usize => {
            EndDialog(hwnd, IDCANCEL as isize);
        }
        _ => return 0,
    }
    1
}

#[test]
fn teardown_empties_the_password_control_and_kills_both_timers() {
    unsafe {
        let hwnd = CreateWindowExW(
            0,
            w!("STATIC"),
            w!(""),
            WS_POPUP,
            0,
            0,
            100,
            50,
            null_mut(),
            null_mut(),
            null_mut(),
            null(),
        );
        assert!(!hwnd.is_null());
        let edit = CreateWindowExW(
            0,
            w!("EDIT"),
            w!("synthetic"),
            WS_CHILD | ES_PASSWORD as u32,
            0,
            0,
            80,
            20,
            hwnd,
            PASSWORD as HMENU,
            null_mut(),
            null(),
        );
        assert!(!edit.is_null());
        assert_ne!(GetWindowTextLengthW(edit), 0);
        for id in [1, 2] {
            assert_ne!(SetTimer(hwnd, id, 60000, None), 0);
        }
        dialog_proc(hwnd, WM_DESTROY, 0, 0);
        assert_eq!(GetWindowTextLengthW(edit), 0);
        for id in [1, 2] {
            assert_eq!(KillTimer(hwnd, id), 0);
        }
        DestroyWindow(hwnd);
    }
}

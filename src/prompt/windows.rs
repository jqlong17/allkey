use super::*;
use std::ptr::{null, null_mut};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{HWND, LPARAM, RECT, WPARAM},
        Graphics::Gdi::{GetStockObject, DEFAULT_GUI_FONT},
        System::{RemoteDesktop::*, StationsAndDesktops::*},
        UI::{
            Controls::{IsDlgButtonChecked, BST_CHECKED, EM_SETLIMITTEXT},
            Input::KeyboardAndMouse::SetFocus,
            WindowsAndMessaging::*,
        },
    },
};

const PASSWORD: i32 = 10;
const REMEMBER: i32 = 11;
const DEVICE: i32 = 12;
const TIMED_OUT: isize = 3;

// The three zero WORDs specify default menu, window class and empty title.
#[repr(C, align(4))]
struct DialogTemplate {
    header: DLGTEMPLATE,
    defaults: [u16; 3],
}

struct Dialog {
    description: Vec<u16>,
    input: Zeroizing<Vec<u16>>,
    remember: bool,
    enrolled: bool,
    timeout_ms: u32,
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
        {
            return false;
        }
        let mut state = null_mut();
        let mut bytes = 0;
        if WTSQuerySessionInformationW(
            null_mut(),
            WTS_CURRENT_SESSION,
            WTSConnectState,
            &mut state,
            &mut bytes,
        ) == 0
        {
            return false;
        }
        let active = bytes as usize == size_of::<WTS_CONNECTSTATE_CLASS>()
            && !state.is_null()
            && *state.cast::<WTS_CONNECTSTATE_CLASS>() == WTSActive;
        WTSFreeMemory(state.cast());
        let desktop = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
        if desktop.is_null() {
            return false;
        }
        CloseDesktop(desktop);
        active
    }
}

pub(super) fn ask(path: &Path, description: &str, deadline: Instant) -> Result<Answer> {
    if !local_desktop() {
        return Err(unavailable());
    }
    let template = DialogTemplate {
        header: DLGTEMPLATE {
            style: WS_POPUP | WS_CAPTION | WS_SYSMENU | (DS_MODALFRAME | DS_CENTER) as u32,
            cx: 260,
            cy: 145,
            ..Default::default()
        },
        defaults: [0; 3],
    };
    let mut dialog = Dialog {
        description: description
            .replace('\n', "\r\n")
            .encode_utf16()
            .chain([0])
            .collect(),
        input: Zeroizing::new(vec![0; 4097]),
        remember: false,
        enrolled: device_offered(path, deadline)?,
        timeout_ms: deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .max(1) as u32,
    };
    // DialogBox is synchronous. The template and dialog state live through the last callback.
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
        n if dialog.enrolled && n == DEVICE as isize => {
            device_answer(path, description, dialog.remember, deadline)
        }
        1 => Ok(Answer {
            password: Zeroizing::new(
                String::from_utf16(&dialog.input)
                    .map_err(|_| AppError::invalid_input("Invalid passphrase encoding"))?,
            ),
            remember: dialog.remember,
        }),
        _ => Err(unavailable()),
    }
}

unsafe extern "system" fn dialog_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    match msg {
        WM_INITDIALOG => {
            let dialog = &*(lp as *const Dialog);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, lp);
            SetWindowTextW(hwnd, w!("Unlock allkey to run this command"));
            let edit_style = WS_TABSTOP | WS_BORDER | (ES_PASSWORD | ES_AUTOHSCROLL) as u32;
            let remember_style = WS_TABSTOP | BS_AUTOCHECKBOX as u32;
            let default_style = WS_TABSTOP | BS_DEFPUSHBUTTON as u32;
            #[rustfmt::skip]
            let controls = [
                (w!("STATIC"), dialog.description.as_ptr(), 0, 0, 10, 9, 240, 48),
                (w!("STATIC"), w!("&Master passphrase"), 0, 0, 10, 60, 240, 10),
                (w!("EDIT"), w!(""), PASSWORD, edit_style, 10, 73, 240, 15),
                (w!("BUTTON"), w!("Unlock this vault for &8 hours"), REMEMBER, remember_style, 10, 94, 240, 14),
                (w!("BUTTON"), w!("Windows &Hello"), DEVICE, WS_TABSTOP, 10, 118, 110, 17),
                (w!("BUTTON"), w!("&Run"), IDOK, default_style, 142, 118, 50, 17),
                (w!("BUTTON"), w!("Cancel"), IDCANCEL, WS_TABSTOP, 200, 118, 50, 17),
            ];
            for (class, text, id, style, x, y, width, height) in controls {
                if id == DEVICE && !dialog.enrolled {
                    continue;
                }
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
                    style | WS_VISIBLE | WS_CHILD,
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
            let edit = GetDlgItem(hwnd, PASSWORD);
            SendMessageW(edit, EM_SETLIMITTEXT, dialog.input.len() - 1, 0);
            SendMessageW(hwnd, DM_SETDEFID, IDOK as usize, 0);
            SetFocus(edit);
            if SetTimer(hwnd, 1, dialog.timeout_ms, None) == 0 {
                EndDialog(hwnd, -1);
            }
            return 0;
        }
        WM_TIMER if wp == 1 => {
            EndDialog(hwnd, TIMED_OUT);
        }
        WM_COMMAND if wp == IDOK as usize || wp == DEVICE as usize => {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Dialog;
            if ptr.is_null() {
                EndDialog(hwnd, -1);
                return 1;
            }
            let dialog = &mut *ptr;
            dialog.remember = IsDlgButtonChecked(hwnd, REMEMBER) == BST_CHECKED;
            if wp == DEVICE as usize {
                SetDlgItemTextW(hwnd, PASSWORD, w!(""));
                EndDialog(hwnd, DEVICE as isize);
                return 1;
            }
            let n = GetDlgItemTextW(
                hwnd,
                PASSWORD,
                dialog.input.as_mut_ptr(),
                dialog.input.len() as i32,
            );
            dialog.input.truncate(n as usize);
            SetDlgItemTextW(hwnd, PASSWORD, w!(""));
            EndDialog(hwnd, IDOK as isize);
        }
        WM_COMMAND if wp == IDCANCEL as usize => {
            EndDialog(hwnd, IDCANCEL as isize);
        }
        _ => return 0,
    }
    1
}

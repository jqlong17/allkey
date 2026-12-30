use super::*;
use crate::device::Verification;
use ::windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use std::cell::RefCell;
use std::ptr::{null, null_mut};
use std::sync::{Arc, OnceLock};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
        Graphics::Gdi::{
            BeginPaint, CreateFontW, CreateSolidBrush, DeleteObject, EndPaint, GetMonitorInfoW,
            InvalidateRect, MonitorFromPoint, MonitorFromRect, MonitorFromWindow, ScreenToClient,
            SetBkColor, SetTextColor, UpdateWindow, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS,
            DEFAULT_CHARSET, DEFAULT_PITCH, FF_DONTCARE, FW_NORMAL, HBRUSH, HDC, HFONT,
            MONITORINFO, MONITOR_DEFAULTTONEAREST, OUT_DEFAULT_PRECIS, PAINTSTRUCT,
        },
        System::{
            Console::GetConsoleWindow, LibraryLoader::GetModuleHandleW, RemoteDesktop::*,
            StationsAndDesktops::*,
        },
        UI::{
            Controls::{EM_SETLIMITTEXT, EM_SETPASSWORDCHAR, WM_MOUSELEAVE},
            HiDpi::{
                AdjustWindowRectExForDpi, GetDpiForMonitor, GetDpiForWindow,
                SetThreadDpiAwarenessContext, DPI_AWARENESS_CONTEXT,
                DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, MDT_EFFECTIVE_DPI,
            },
            Input::KeyboardAndMouse::{
                GetKeyState, ReleaseCapture, SetCapture, SetFocus, TrackMouseEvent, TME_LEAVE,
                TRACKMOUSEEVENT, VK_ESCAPE, VK_RETURN, VK_SHIFT, VK_SPACE, VK_TAB,
            },
            WindowsAndMessaging::*,
        },
    },
};

#[path = "windows_render.rs"]
mod render;
use render::{
    apply_dwm_frame, detect_chinese_ui, hit_rect, to_wide, ControlId, Layout, Renderer, Strings,
    Theme, UiState, WINDOW_WIDTH_DIP,
};

const PASSWORD_ID: i32 = 10;
const TIMER_DEADLINE: usize = 1;
const TIMER_HELLO_POLL: usize = 2;
const EM_SETCUEBANNER: u32 = 0x1501;
const WM_APP_SUBMIT: u32 = WM_APP + 1;
const WM_APP_CANCEL: u32 = WM_APP + 2;
const WM_APP_TAB: u32 = WM_APP + 3;
const WM_APP_EDIT_FOCUS: u32 = WM_APP + 4;
const PASSWORD_CHAR: usize = 0x25CF; // ●

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Approved,
    Cancelled,
    TimedOut,
    Unavailable,
}

struct DpiContextGuard(DPI_AWARENESS_CONTEXT);

impl DpiContextGuard {
    fn enter_per_monitor_v2() -> Self {
        let prev =
            unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
        Self(prev)
    }
}

impl Drop for DpiContextGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                SetThreadDpiAwarenessContext(self.0);
            }
        }
    }
}

struct ComGuard(bool);

impl ComGuard {
    fn init() -> Result<Self> {
        const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr.is_ok() {
            Ok(Self(true))
        } else if hr.0 == RPC_E_CHANGED_MODE {
            Ok(Self(false))
        } else {
            Err(unavailable())
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

struct DialogState {
    vault: std::path::PathBuf,
    request: Request,
    description: String,
    input: Zeroizing<Vec<u16>>,
    strings: Strings,
    theme: Theme,
    renderer: Renderer,
    layout: Layout,
    ui: UiState,
    dpi: f32,
    deadline: Instant,
    edit_hwnd: HWND,
    edit_font: HFONT,
    edit_bg_brush: HBRUSH,
    edit_focused_brush: HBRUSH,
    tracking_mouse: bool,
    scrollbar_drag_anchor_y: f32,
    scrollbar_drag_start_scroll: f32,
    hello_request: Option<Arc<Verification>>,
    verification: Option<std::thread::JoinHandle<Result<Zeroizing<String>>>>,
    painted: bool,
    outcome: Option<Outcome>,
}

impl DialogState {
    fn dip_to_px(&self, dip: f32) -> i32 {
        dip_to_px(dip, self.dpi)
    }

    fn px_to_dip(&self, px: i32) -> f32 {
        px_to_dip(px, self.dpi)
    }

    fn focus_order(&self) -> Vec<ControlId> {
        focus_order(&self.ui)
    }

    fn refresh_brushes(&mut self) {
        unsafe {
            if !self.edit_bg_brush.is_null() {
                DeleteObject(self.edit_bg_brush);
            }
            if !self.edit_focused_brush.is_null() {
                DeleteObject(self.edit_focused_brush);
            }
            self.edit_bg_brush = CreateSolidBrush(self.theme.input_bg.to_colorref());
            self.edit_focused_brush = CreateSolidBrush(self.theme.input_bg_focused.to_colorref());
        }
    }

    fn refresh_edit_font(&mut self) {
        unsafe {
            if !self.edit_font.is_null() {
                DeleteObject(self.edit_font);
            }
            let height_px = -dip_to_px(13.5, self.dpi).max(12);
            let face = to_wide(self.renderer.ui_font_name);
            self.edit_font = CreateFontW(
                height_px,
                0,
                0,
                0,
                FW_NORMAL as i32,
                0,
                0,
                0,
                DEFAULT_CHARSET as u32,
                OUT_DEFAULT_PRECIS as u32,
                CLIP_DEFAULT_PRECIS as u32,
                CLEARTYPE_QUALITY as u32,
                (DEFAULT_PITCH | FF_DONTCARE) as u32,
                face.as_ptr(),
            );
            if !self.edit_hwnd.is_null() && !self.edit_font.is_null() {
                SendMessageW(self.edit_hwnd, WM_SETFONT, self.edit_font as usize, 1);
            }
        }
    }

    fn sync_edit_control(&mut self) {
        if self.edit_hwnd.is_null() {
            return;
        }
        unsafe {
            if let Some(r) = self.layout.edit_rect {
                let x = self.dip_to_px(r.left);
                let y = self.dip_to_px(r.top);
                let w = self.dip_to_px(r.right - r.left).max(1);
                let h = self.dip_to_px(r.bottom - r.top).max(1);
                SetWindowPos(
                    self.edit_hwnd,
                    null_mut(),
                    x,
                    y,
                    w,
                    h,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
                ShowWindow(self.edit_hwnd, SW_SHOW);
            } else {
                ShowWindow(self.edit_hwnd, SW_HIDE);
            }
        }
    }

    fn rebuild_layout(&mut self, hwnd: HWND, suggested: Option<RECT>) {
        self.painted = false;
        unsafe {
            let mut cur = RECT::default();
            if GetWindowRect(hwnd, &mut cur) == 0 {
                return self.finish(hwnd, Outcome::Unavailable);
            }
            let monitor = match suggested {
                Some(r) => monitor_rect_and_dpi(MonitorFromRect(&r, MONITOR_DEFAULTTONEAREST)),
                None => monitor_info_for_window(hwnd),
            };
            let Some((work, _)) = monitor else {
                return self.finish(hwnd, Outcome::Unavailable);
            };
            let dpi = self.dpi as u32;
            let Ok(layout) = self.renderer.measure_layout_capped(
                &self.request,
                &self.strings,
                &self.ui,
                client_budget(work, dpi),
            ) else {
                return self.finish(hwnd, Outcome::Unavailable);
            };
            self.layout = layout;
            self.ui.scroll_y = self.ui.scroll_y.clamp(0.0, self.layout.card_max_scroll);
            let (w, h) =
                window_outer_size(self.layout.width, self.layout.height, STYLE, EX_STYLE, dpi);
            let (x, y) = suggested
                .map_or((cur.left, cur.top + (cur.bottom - cur.top - h) / 2), |r| {
                    (r.left, r.top)
                });
            let x = x.clamp(work.left, (work.right - w).max(work.left));
            let y = y.clamp(work.top, (work.bottom - h).max(work.top));
            if h > work.bottom - work.top
                || w > work.right - work.left
                || SetWindowPos(hwnd, null_mut(), x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE) == 0
            {
                return self.finish(hwnd, Outcome::Unavailable);
            }
            // Nested WM_SIZE cannot borrow the state during SetWindowPos.
            let mut client = RECT::default();
            if GetClientRect(hwnd, &mut client) == 0 {
                return self.finish(hwnd, Outcome::Unavailable);
            }
            self.renderer.resize(
                client.right.max(1) as u32,
                client.bottom.max(1) as u32,
                self.dpi,
            );
            self.sync_edit_control();
            InvalidateRect(hwnd, null(), 0);
        }
    }

    fn apply_focus(&mut self, hwnd: HWND, target: ControlId, from_keyboard: bool) {
        self.ui.focus = target;
        self.ui.show_focus_ring = from_keyboard && target != ControlId::PasswordInput;
        unsafe {
            if target == ControlId::PasswordInput
                && !self.ui.use_device
                && !self.edit_hwnd.is_null()
            {
                self.ui.edit_focused = true;
                SetFocus(self.edit_hwnd);
            } else {
                self.ui.edit_focused = false;
                SetFocus(hwnd);
            }
            InvalidateRect(hwnd, null(), 0);
        }
    }

    fn cycle_focus(&mut self, hwnd: HWND, backwards: bool) {
        let order = self.focus_order();
        if order.is_empty() {
            return;
        }
        let next = next_focus(&order, self.ui.focus, backwards);
        self.apply_focus(hwnd, next, true);
    }

    fn toggle_mode(&mut self, hwnd: HWND) {
        if self.ui.verifying || !self.ui.enrolled {
            return;
        }
        self.ui.use_device = !self.ui.use_device;
        self.ui.hovered = None;
        self.ui.pressed = None;
        if self.ui.use_device && !self.edit_hwnd.is_null() {
            unsafe {
                SetWindowTextW(self.edit_hwnd, w!(""));
            }
            self.ui.reveal_password = false;
            unsafe {
                SendMessageW(self.edit_hwnd, EM_SETPASSWORDCHAR, PASSWORD_CHAR, 0);
            }
        }
        self.rebuild_layout(hwnd, None);
        let next_focus = if self.ui.use_device {
            ControlId::PrimaryButton
        } else {
            ControlId::PasswordInput
        };
        self.apply_focus(hwnd, next_focus, false);
    }

    fn toggle_reveal(&mut self, hwnd: HWND) {
        if self.ui.verifying || self.ui.use_device || self.edit_hwnd.is_null() {
            return;
        }
        self.ui.reveal_password = !self.ui.reveal_password;
        unsafe {
            SendMessageW(
                self.edit_hwnd,
                EM_SETPASSWORDCHAR,
                if self.ui.reveal_password {
                    0
                } else {
                    PASSWORD_CHAR
                },
                0,
            );
            InvalidateRect(self.edit_hwnd, null(), 1);
            InvalidateRect(hwnd, null(), 0);
        }
    }

    fn toggle_share(&mut self, hwnd: HWND) {
        if self.ui.verifying {
            return;
        }
        self.ui.remember = !self.ui.remember;
        self.painted = false;
        unsafe {
            InvalidateRect(hwnd, null(), 0);
        }
    }

    fn finish(&mut self, hwnd: HWND, outcome: Outcome) {
        if self.outcome.is_none() {
            self.outcome = Some(outcome);
        }
        unsafe {
            // Wake GetMessage even when this was a synchronous sent message.
            PostMessageW(hwnd, WM_NULL, 0, 0);
        }
    }

    fn submit(&mut self, hwnd: HWND) {
        if !self.painted || self.ui.verifying {
            return;
        }
        if !local_desktop() {
            self.finish(hwnd, Outcome::Unavailable);
            return;
        }
        if self.ui.use_device {
            let reason = device_reason(&self.description, self.ui.remember);
            let path = self.vault.clone();
            let Ok(request) = Verification::new(hwnd, self.deadline) else {
                self.finish(hwnd, Outcome::Unavailable);
                return;
            };
            let request = Arc::new(request);
            self.hello_request = Some(request.clone());
            if unsafe { SetTimer(hwnd, TIMER_HELLO_POLL, 50, None) } == 0 {
                self.finish(hwnd, Outcome::Unavailable);
                return;
            }
            self.verification = std::thread::Builder::new()
                .spawn(move || crate::device::unlock_for_window(&path, &reason, &request))
                .ok();
            if self.verification.is_none() {
                self.finish(hwnd, Outcome::Unavailable);
                return;
            }
            self.ui.verifying = true;
            self.ui.hovered = None;
            self.ui.pressed = None;
            self.rebuild_layout(hwnd, None);
            self.apply_focus(hwnd, ControlId::CancelButton, false);
        } else {
            let len = unsafe {
                GetWindowTextW(
                    self.edit_hwnd,
                    self.input.as_mut_ptr(),
                    self.input.len() as i32,
                )
            };
            self.input.truncate(len.max(0) as usize);
            unsafe {
                SetWindowTextW(self.edit_hwnd, w!(""));
            }
            self.finish(hwnd, Outcome::Approved);
        }
    }

    fn activate_control(&mut self, hwnd: HWND, id: ControlId) {
        match id {
            ControlId::PasswordInput => self.apply_focus(hwnd, ControlId::PasswordInput, false),
            ControlId::RevealToggle => self.toggle_reveal(hwnd),
            ControlId::ShareCheckbox => self.toggle_share(hwnd),
            ControlId::SwitchMode => self.toggle_mode(hwnd),
            ControlId::PrimaryButton => self.submit(hwnd),
            ControlId::CancelButton => self.finish(hwnd, Outcome::Cancelled),
        }
    }
}

fn dip_to_px(dip: f32, dpi: f32) -> i32 {
    (dip * dpi / 96.0).round() as i32
}

fn px_to_dip(px: i32, dpi: f32) -> f32 {
    (px as f32) * 96.0 / dpi.max(96.0)
}

fn focus_order(ui: &UiState) -> Vec<ControlId> {
    if ui.verifying {
        return vec![ControlId::CancelButton];
    }
    let mut order = Vec::with_capacity(6);
    if !ui.use_device {
        order.push(ControlId::PasswordInput);
        order.push(ControlId::RevealToggle);
    }
    order.push(ControlId::ShareCheckbox);
    if ui.enrolled {
        order.push(ControlId::SwitchMode);
    }
    order.push(ControlId::PrimaryButton);
    order.push(ControlId::CancelButton);
    order
}

fn next_focus(order: &[ControlId], current: ControlId, backwards: bool) -> ControlId {
    let pos = order.iter().position(|&id| id == current);
    match pos {
        Some(idx) if backwards => order[(idx + order.len() - 1) % order.len()],
        Some(idx) => order[(idx + 1) % order.len()],
        None => order[0],
    }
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

unsafe fn active_monitor_info() -> Option<(RECT, u32)> {
    let mut reference = GetForegroundWindow();
    if reference.is_null() || IsWindowVisible(reference) == 0 {
        reference = GetConsoleWindow();
    }
    let monitor = if !reference.is_null() && IsWindowVisible(reference) != 0 {
        MonitorFromWindow(reference, MONITOR_DEFAULTTONEAREST)
    } else {
        let mut cursor = POINT::default();
        if GetCursorPos(&mut cursor) == 0 {
            return None;
        }
        MonitorFromPoint(cursor, MONITOR_DEFAULTTONEAREST)
    };
    monitor_rect_and_dpi(monitor)
}

unsafe fn monitor_info_for_window(hwnd: HWND) -> Option<(RECT, u32)> {
    let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
    monitor_rect_and_dpi(monitor)
}

unsafe fn monitor_rect_and_dpi(
    monitor: windows_sys::Win32::Graphics::Gdi::HMONITOR,
) -> Option<(RECT, u32)> {
    if monitor.is_null() {
        return None;
    }
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    if GetMonitorInfoW(monitor, &mut info) == 0 {
        return None;
    }
    let mut dpi_x = 96u32;
    let mut dpi_y = 96u32;
    let dpi = if GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y) == 0
        && dpi_x >= 96
    {
        dpi_x
    } else {
        96
    };
    Some((info.rcWork, dpi))
}

const STYLE: u32 = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
const EX_STYLE: u32 = WS_EX_DLGMODALFRAME;

fn client_budget(work: RECT, dpi: u32) -> f32 {
    let (_, frame) = unsafe { window_outer_size(WINDOW_WIDTH_DIP, 0.0, STYLE, EX_STYLE, dpi) };
    px_to_dip((work.bottom - work.top - frame).max(0), dpi as f32).floor()
}

unsafe fn window_outer_size(
    client_w_dip: f32,
    client_h_dip: f32,
    style: u32,
    ex_style: u32,
    dpi: u32,
) -> (i32, i32) {
    let mut r = RECT {
        left: 0,
        top: 0,
        right: dip_to_px(client_w_dip, dpi as f32),
        bottom: dip_to_px(client_h_dip, dpi as f32),
    };
    AdjustWindowRectExForDpi(&mut r, style, 0, ex_style, dpi);
    (r.right - r.left, r.bottom - r.top)
}

fn ensure_window_class() -> Result<()> {
    static REGISTERED: OnceLock<bool> = OnceLock::new();
    let ok = *REGISTERED.get_or_init(|| unsafe {
        let hinstance = GetModuleHandleW(null());
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            lpszClassName: w!("AllkeyPromptD2DWindow"),
            ..Default::default()
        };
        RegisterClassExW(&wc) != 0
    });
    if ok {
        Ok(())
    } else {
        Err(unavailable())
    }
}

// The window borrows this thread's RefCell only until the guard is dropped.
// Never expose a mutable reference through GWLP_USERDATA: Win32 can dispatch
// another message synchronously inside almost any window operation.
struct PromptWindow<'a> {
    hwnd: HWND,
    state: &'a RefCell<DialogState>,
}

impl PromptWindow<'_> {
    fn attached(&self) -> bool {
        unsafe {
            GetWindowLongPtrW(self.hwnd, GWLP_USERDATA) == std::ptr::from_ref(self.state) as isize
        }
    }

    fn run(&self) {
        unsafe {
            let mut msg = MSG::default();
            while self.attached() && self.state.borrow().outcome.is_none() {
                let status = GetMessageW(&mut msg, null_mut(), 0, 0);
                if status <= 0 {
                    self.state.borrow_mut().outcome = Some(if status == 0 {
                        Outcome::Cancelled
                    } else {
                        Outcome::Unavailable
                    });
                    break;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

impl Drop for PromptWindow<'_> {
    fn drop(&mut self) {
        unsafe {
            if self.attached() && DestroyWindow(self.hwnd) == 0 {
                // Detach even if Windows refuses destruction.
                SetWindowLongPtrW(self.hwnd, GWLP_USERDATA, 0);
                clear_controls(self.hwnd);
                self.state.borrow_mut().outcome = Some(Outcome::Unavailable);
            }
        }
    }
}

unsafe fn clear_controls(hwnd: HWND) {
    KillTimer(hwnd, TIMER_DEADLINE);
    KillTimer(hwnd, TIMER_HELLO_POLL);
    SetDlgItemTextW(hwnd, PASSWORD_ID, w!(""));
}

impl Drop for DialogState {
    fn drop(&mut self) {
        if let (Some(req), Some(worker)) = (&self.hello_request, &self.verification) {
            if !worker.is_finished() {
                req.cancel();
            }
        }
        self.renderer.drop_target();
        for handle in [self.edit_font, self.edit_bg_brush, self.edit_focused_brush] {
            if !handle.is_null() {
                unsafe {
                    DeleteObject(handle);
                }
            }
        }
    }
}

pub(super) fn ask(
    path: &Path,
    request: &Request,
    enrolled: bool,
    deadline: Instant,
) -> Result<Answer> {
    if !local_desktop() {
        return Err(unavailable());
    }
    if Instant::now() >= deadline {
        return Err(timeout());
    }
    let _dpi_guard = DpiContextGuard::enter_per_monitor_v2();
    let _com_guard = ComGuard::init()?;
    ensure_window_class()?;

    let mut state = with_prompt_window(path, request, enrolled, deadline, |window| {
        let hwnd = window.hwnd;
        let cell = window.state;
        unsafe {
            let actual_dpi = GetDpiForWindow(hwnd);
            if actual_dpi >= 96 && actual_dpi != cell.borrow().dpi as u32 {
                let mut state = cell.borrow_mut();
                state.dpi = actual_dpi as f32;
                state.refresh_edit_font();
                state.rebuild_layout(hwnd, None);
            }

            let theme = cell.borrow().theme;
            apply_dwm_frame(hwnd, theme);
            ShowWindow(hwnd, SW_SHOWNORMAL);
            UpdateWindow(hwnd);
            SetForegroundWindow(hwnd);
            let focus = cell.borrow().ui.focus;
            cell.borrow_mut().apply_focus(hwnd, focus, false);
        }
        window.run();
    })?;
    match state.outcome.unwrap_or(Outcome::Cancelled) {
        Outcome::TimedOut => Err(timeout()),
        Outcome::Cancelled => Err(cancelled()),
        Outcome::Unavailable => Err(unavailable()),
        Outcome::Approved => {
            let password = if let Some(worker) = state.verification.take() {
                worker.join().map_err(|_| unavailable())??
            } else {
                Zeroizing::new(
                    String::from_utf16(&state.input)
                        .map_err(|_| AppError::invalid_input("Invalid passphrase encoding"))?,
                )
            };
            Ok(Answer {
                password,
                remember: state.ui.remember,
            })
        }
    }
}

fn with_prompt_window(
    path: &Path,
    request: &Request,
    enrolled: bool,
    deadline: Instant,
    run: impl FnOnce(&PromptWindow<'_>),
) -> Result<DialogState> {
    let zh = detect_chinese_ui();
    let strings = Strings::new(zh);
    let theme = Theme::detect();
    let renderer = Renderer::new(zh).map_err(|_| unavailable())?;
    let initial_ui = UiState {
        use_device: enrolled,
        enrolled,
        remember: false,
        reveal_password: false,
        verifying: false,
        edit_focused: !enrolled,
        focus: if enrolled {
            ControlId::PrimaryButton
        } else {
            ControlId::PasswordInput
        },
        show_focus_ring: false,
        hovered: None,
        pressed: None,
        scroll_y: 0.0,
        scrollbar_hovered: false,
        scrollbar_dragging: false,
    };
    let (work, initial_dpi) = unsafe { active_monitor_info() }.unwrap_or((
        RECT {
            left: 0,
            top: 0,
            right: 1280,
            bottom: 800,
        },
        96,
    ));
    let layout = renderer
        .measure_layout_capped(
            request,
            &strings,
            &initial_ui,
            client_budget(work, initial_dpi),
        )
        .map_err(|_| unavailable())?;
    let (outer_w, outer_h) = unsafe {
        window_outer_size(
            WINDOW_WIDTH_DIP,
            layout.height,
            STYLE,
            EX_STYLE,
            initial_dpi,
        )
    };
    if outer_h > work.bottom - work.top || outer_w > work.right - work.left {
        return Err(unavailable());
    }
    let pos_x = work.left + ((work.right - work.left - outer_w) / 2).max(0);
    let pos_y = work.top + ((work.bottom - work.top - outer_h) / 2).max(0);

    let cell = RefCell::new(DialogState {
        vault: path.to_owned(),
        request: Request {
            program: request.program.clone(),
            vault: request.vault.clone(),
            keys: request.keys.clone(),
            presets: request.presets.clone(),
            more: request.more,
            all: request.all,
            unredacted: request.unredacted,
        },
        description: request.description(),
        input: Zeroizing::new(vec![0; 4097]),
        strings,
        theme,
        renderer,
        layout,
        ui: initial_ui,
        dpi: initial_dpi as f32,
        deadline,
        edit_hwnd: null_mut(),
        edit_font: null_mut(),
        edit_bg_brush: null_mut(),
        edit_focused_brush: null_mut(),
        tracking_mouse: false,
        scrollbar_drag_anchor_y: 0.0,
        scrollbar_drag_start_scroll: 0.0,
        hello_request: None,
        verification: None,
        painted: false,
        outcome: None,
    });

    let hwnd = unsafe {
        CreateWindowExW(
            EX_STYLE,
            w!("AllkeyPromptD2DWindow"),
            w!("allkey"),
            STYLE,
            pos_x,
            pos_y,
            outer_w,
            outer_h,
            null_mut(),
            null_mut(),
            GetModuleHandleW(null()),
            std::ptr::from_ref(&cell).cast(),
        )
    };
    if hwnd.is_null() {
        return Err(unavailable());
    }

    {
        let window = PromptWindow { hwnd, state: &cell };
        run(&window);
    }
    Ok(cell.into_inner())
}

unsafe extern "system" fn edit_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    let orig = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as usize;
    let parent = GetParent(hwnd);
    match msg {
        WM_KEYDOWN => {
            let vk = wp as u16;
            if vk == VK_RETURN {
                PostMessageW(parent, WM_APP_SUBMIT, 0, 0);
                return 0;
            }
            if vk == VK_ESCAPE {
                PostMessageW(parent, WM_APP_CANCEL, 0, 0);
                return 0;
            }
            if vk == VK_TAB {
                let shift = (GetKeyState(VK_SHIFT as i32) as u16 & 0x8000) != 0;
                PostMessageW(parent, WM_APP_TAB, usize::from(shift), 0);
                return 0;
            }
        }
        WM_CHAR => {
            // Suppress system error beep on Enter/Escape/Tab inside single-line EDIT.
            if matches!(wp as u32, 0x09 | 0x0D | 0x1B) {
                return 0;
            }
        }
        WM_SETFOCUS => {
            PostMessageW(parent, WM_APP_EDIT_FOCUS, 1, 0);
        }
        WM_KILLFOCUS => {
            PostMessageW(parent, WM_APP_EDIT_FOCUS, 0, 0);
        }
        WM_NCDESTROY => {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        }
        _ => {}
    }
    if orig != 0 {
        let prev: WNDPROC = std::mem::transmute(orig);
        CallWindowProcW(prev, hwnd, msg, wp, lp)
    } else {
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<DialogState>;

    if msg == WM_DESTROY {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        clear_controls(hwnd);
        if !ptr.is_null() {
            PostMessageW(null_mut(), WM_NULL, 0, 0);
        }
        return 0;
    }

    if msg == WM_NCCREATE {
        let cs = &*(lp as *const CREATESTRUCTW);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    let Ok(mut borrow) = (*ptr).try_borrow_mut() else {
        // Default processing still delivers window position and focus changes.
        // Leave the update region pending until the outer dispatch returns.
        if msg == WM_PAINT {
            return 0;
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    };
    if borrow.outcome.is_some() {
        drop(borrow);
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    let state = &mut *borrow;
    match msg {
        WM_CREATE => {
            state.refresh_brushes();
            let edit = CreateWindowExW(
                0,
                w!("EDIT"),
                w!(""),
                WS_CHILD | (ES_PASSWORD | ES_AUTOHSCROLL) as u32,
                0,
                0,
                10,
                10,
                hwnd,
                PASSWORD_ID as HMENU,
                GetModuleHandleW(null()),
                null(),
            );
            if edit.is_null() {
                state.outcome = Some(Outcome::Unavailable);
                return -1;
            }
            state.edit_hwnd = edit;
            state.refresh_edit_font();
            SendMessageW(edit, EM_SETLIMITTEXT, state.input.len() - 1, 0);
            SendMessageW(edit, EM_SETPASSWORDCHAR, PASSWORD_CHAR, 0);
            let placeholder = to_wide(state.strings.password_placeholder);
            SendMessageW(edit, EM_SETCUEBANNER, 1, placeholder.as_ptr() as isize);
            let prev_proc =
                SetWindowLongPtrW(edit, GWLP_WNDPROC, edit_subclass_proc as *const () as isize);
            SetWindowLongPtrW(edit, GWLP_USERDATA, prev_proc);
            state.sync_edit_control();

            let ms = state
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .max(1) as u32;
            if SetTimer(hwnd, TIMER_DEADLINE, ms, None) == 0 {
                state.outcome = Some(Outcome::Unavailable);
                return -1;
            }
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            state.painted = false;
            if BeginPaint(hwnd, &mut ps).is_null() {
                state.finish(hwnd, Outcome::Unavailable);
                return 0;
            }
            let mut client = RECT::default();
            if GetClientRect(hwnd, &mut client) == 0 || client.right <= 0 || client.bottom <= 0 {
                EndPaint(hwnd, &ps);
                state.finish(hwnd, Outcome::Unavailable);
                return 0;
            }
            let w_px = (client.right - client.left).max(1) as u32;
            let h_px = (client.bottom - client.top).max(1) as u32;
            let result = state.renderer.paint(
                hwnd,
                w_px,
                h_px,
                state.dpi,
                state.theme,
                &state.request,
                &state.layout,
                &state.ui,
            );
            state.painted = EndPaint(hwnd, &ps) != 0 && result.is_ok();
            if !state.painted {
                state.finish(hwnd, Outcome::Unavailable);
            }
            0
        }
        WM_SIZE => {
            let w_px = (lp & 0xFFFF) as u32;
            let h_px = ((lp >> 16) & 0xFFFF) as u32;
            state.painted = false;
            state.renderer.resize(w_px, h_px, state.dpi);
            InvalidateRect(hwnd, null(), 0);
            0
        }
        WM_DPICHANGED => {
            let new_dpi = (wp & 0xFFFF) as u32;
            if new_dpi >= 96 {
                state.dpi = new_dpi as f32;
                let suggested = *(lp as *const RECT);
                state.refresh_edit_font();
                state.rebuild_layout(hwnd, Some(suggested));
            }
            0
        }
        WM_SETTINGCHANGE => {
            let next_theme = Theme::detect();
            if next_theme.dark != state.theme.dark {
                state.theme = next_theme;
                state.refresh_brushes();
                apply_dwm_frame(hwnd, state.theme);
                if !state.edit_hwnd.is_null() {
                    InvalidateRect(state.edit_hwnd, null(), 1);
                }
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_CTLCOLOREDIT => {
            let hdc = wp as HDC;
            let bg = if state.ui.edit_focused {
                state.theme.input_bg_focused
            } else {
                state.theme.input_bg
            };
            SetTextColor(hdc, state.theme.text_primary.to_colorref());
            SetBkColor(hdc, bg.to_colorref());
            if state.ui.edit_focused {
                state.edit_focused_brush as isize
            } else {
                state.edit_bg_brush as isize
            }
        }
        WM_SETCURSOR => {
            if (lp & 0xFFFF) as u32 == HTCLIENT {
                let mut pt = POINT::default();
                if GetCursorPos(&mut pt) != 0 && ScreenToClient(hwnd, &mut pt) != 0 {
                    let x = state.px_to_dip(pt.x);
                    let y = state.px_to_dip(pt.y);
                    let hit = state.layout.hit_test(x, y, &state.ui);
                    let over_thumb = state
                        .layout
                        .scrollbar_thumb(state.ui.scroll_y)
                        .is_some_and(|r| hit_rect(r, x, y));
                    let cursor = match hit {
                        Some(ControlId::PasswordInput) => IDC_IBEAM,
                        Some(_) => IDC_HAND,
                        None if over_thumb => IDC_HAND,
                        None => IDC_ARROW,
                    };
                    SetCursor(LoadCursorW(null_mut(), cursor));
                    return 1;
                }
            }
            drop(borrow);
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_MOUSEMOVE => {
            if !state.tracking_mouse {
                let mut tme = TRACKMOUSEEVENT {
                    cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                if TrackMouseEvent(&mut tme) != 0 {
                    state.tracking_mouse = true;
                }
            }
            let x = state.px_to_dip((lp & 0xFFFF) as i16 as i32);
            let y = state.px_to_dip(((lp >> 16) & 0xFFFF) as i16 as i32);

            if state.ui.scrollbar_dragging {
                if let (Some(track), Some(thumb)) = (
                    state.layout.scrollbar_track,
                    state.layout.scrollbar_thumb(state.ui.scroll_y),
                ) {
                    let travel = ((track.bottom - track.top) - (thumb.bottom - thumb.top)).max(1.0);
                    let delta = y - state.scrollbar_drag_anchor_y;
                    let next = state.scrollbar_drag_start_scroll
                        + (delta / travel) * state.layout.card_max_scroll;
                    state.ui.scroll_y = next.clamp(0.0, state.layout.card_max_scroll);
                    InvalidateRect(hwnd, null(), 0);
                }
                return 0;
            }

            let next_hover = state.layout.hit_test(x, y, &state.ui);
            let next_sb_hover = state
                .layout
                .scrollbar_thumb(state.ui.scroll_y)
                .is_some_and(|r| hit_rect(r, x, y));
            if next_hover != state.ui.hovered || next_sb_hover != state.ui.scrollbar_hovered {
                state.ui.hovered = next_hover;
                state.ui.scrollbar_hovered = next_sb_hover;
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_MOUSELEAVE => {
            state.tracking_mouse = false;
            if state.ui.hovered.is_some() || state.ui.scrollbar_hovered {
                state.ui.hovered = None;
                state.ui.scrollbar_hovered = false;
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_LBUTTONDOWN => {
            let x = state.px_to_dip((lp & 0xFFFF) as i16 as i32);
            let y = state.px_to_dip(((lp >> 16) & 0xFFFF) as i16 as i32);
            state.ui.show_focus_ring = false;

            if let Some(thumb) = state.layout.scrollbar_thumb(state.ui.scroll_y) {
                let wide_thumb =
                    render::rect(thumb.left - 4.0, thumb.top, thumb.right + 4.0, thumb.bottom);
                if hit_rect(wide_thumb, x, y) {
                    state.ui.scrollbar_dragging = true;
                    state.scrollbar_drag_anchor_y = y;
                    state.scrollbar_drag_start_scroll = state.ui.scroll_y;
                    SetCapture(hwnd);
                    InvalidateRect(hwnd, null(), 0);
                    return 0;
                }
            }

            if let Some(hit) = state.layout.hit_test(x, y, &state.ui) {
                if hit == ControlId::PasswordInput {
                    state.apply_focus(hwnd, ControlId::PasswordInput, false);
                } else {
                    state.ui.pressed = Some(hit);
                    SetCapture(hwnd);
                    InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_LBUTTONUP => {
            let x = state.px_to_dip((lp & 0xFFFF) as i16 as i32);
            let y = state.px_to_dip(((lp >> 16) & 0xFFFF) as i16 as i32);
            if state.ui.scrollbar_dragging {
                state.ui.scrollbar_dragging = false;
                ReleaseCapture();
                InvalidateRect(hwnd, null(), 0);
                return 0;
            }
            if let Some(pressed) = state.ui.pressed.take() {
                ReleaseCapture();
                let released_on = state.layout.hit_test(x, y, &state.ui);
                InvalidateRect(hwnd, null(), 0);
                if released_on == Some(pressed) {
                    state.activate_control(hwnd, pressed);
                }
            }
            0
        }
        WM_CAPTURECHANGED => {
            if state.ui.pressed.is_some() || state.ui.scrollbar_dragging {
                state.ui.pressed = None;
                state.ui.scrollbar_dragging = false;
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_MOUSEWHEEL => {
            if state.layout.card_max_scroll > 0.0 {
                let delta = ((wp >> 16) & 0xFFFF) as i16 as f32;
                let step = -(delta / 120.0) * 32.0;
                let next = (state.ui.scroll_y + step).clamp(0.0, state.layout.card_max_scroll);
                if (next - state.ui.scroll_y).abs() > 0.1 {
                    state.ui.scroll_y = next;
                    InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_KEYDOWN => {
            let vk = wp as u16;
            if vk == VK_ESCAPE {
                state.finish(hwnd, Outcome::Cancelled);
                return 0;
            }
            if vk == VK_TAB {
                let shift = (GetKeyState(VK_SHIFT as i32) as u16 & 0x8000) != 0;
                state.cycle_focus(hwnd, shift);
                return 0;
            }
            if vk == VK_RETURN {
                match state.ui.focus {
                    ControlId::CancelButton => state.finish(hwnd, Outcome::Cancelled),
                    ControlId::SwitchMode => state.toggle_mode(hwnd),
                    ControlId::RevealToggle => state.toggle_reveal(hwnd),
                    _ => state.submit(hwnd),
                }
                return 0;
            }
            if vk == VK_SPACE {
                match state.ui.focus {
                    ControlId::ShareCheckbox => state.toggle_share(hwnd),
                    ControlId::RevealToggle => state.toggle_reveal(hwnd),
                    ControlId::SwitchMode => state.toggle_mode(hwnd),
                    ControlId::PrimaryButton => state.submit(hwnd),
                    ControlId::CancelButton => state.finish(hwnd, Outcome::Cancelled),
                    ControlId::PasswordInput => {}
                }
                return 0;
            }
            drop(borrow);
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_APP_SUBMIT => {
            state.submit(hwnd);
            0
        }
        WM_APP_CANCEL => {
            state.finish(hwnd, Outcome::Cancelled);
            0
        }
        WM_APP_TAB => {
            state.cycle_focus(hwnd, wp != 0);
            0
        }
        WM_APP_EDIT_FOCUS => {
            let focused = wp != 0;
            if focused {
                state.ui.focus = ControlId::PasswordInput;
                state.ui.show_focus_ring = false;
            }
            if state.ui.edit_focused != focused {
                state.ui.edit_focused = focused;
                if !state.edit_hwnd.is_null() {
                    InvalidateRect(state.edit_hwnd, null(), 1);
                }
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_TIMER if wp == TIMER_DEADLINE => {
            state.finish(hwnd, Outcome::TimedOut);
            0
        }
        WM_TIMER if wp == TIMER_HELLO_POLL => {
            if state.painted
                && state
                    .verification
                    .as_ref()
                    .is_some_and(|worker| worker.is_finished())
            {
                state.finish(hwnd, Outcome::Approved);
            } else if !local_desktop() {
                state.finish(hwnd, Outcome::Unavailable);
            }
            0
        }
        WM_CLOSE => {
            state.finish(hwnd, Outcome::Cancelled);
            0
        }
        _ => {
            // Default processing can start a modal move/menu loop (including DPI changes).
            drop(borrow);
            DefWindowProcW(hwnd, msg, wp, lp)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_prompt_handles_reentry_and_early_quit() {
        let _dpi = DpiContextGuard::enter_per_monitor_v2();
        let _com = ComGuard::init().unwrap();
        ensure_window_class().unwrap();
        let path = Path::new("synthetic.age");
        let req = Request::new(path, "demo.exe", &[], &[], false, false);
        let mut handles = (null_mut(), null_mut());
        let state = with_prompt_window(
            path,
            &req,
            true,
            Instant::now() + TIMEOUT,
            |window| unsafe {
                let hwnd = window.hwnd;
                let edit = window.state.borrow().edit_hwnd;
                handles = (hwnd, edit);
                assert!(window.attached());
                // Switching modes resizes the parent and synchronously re-enters wnd_proc.
                window.state.borrow_mut().toggle_mode(hwnd);
                assert!(!window.state.borrow().ui.use_device);
                SetWindowTextW(edit, w!("synthetic"));
                assert_ne!(GetWindowTextLengthW(edit), 0);
                // A hidden prompt has no successful paint and cannot approve.
                SendMessageW(hwnd, WM_APP_SUBMIT, 0, 0);
                assert_eq!(window.state.borrow().outcome, None);
                PostQuitMessage(0);
                window.run();
            },
        )
        .unwrap();
        assert_eq!(state.outcome, Some(Outcome::Cancelled));
        unsafe {
            assert_eq!(IsWindow(handles.0), 0);
            assert_eq!(IsWindow(handles.1), 0);
        }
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
                PASSWORD_ID as HMENU,
                null_mut(),
                null(),
            );
            assert!(!edit.is_null());
            assert_ne!(GetWindowTextLengthW(edit), 0);
            for id in [TIMER_DEADLINE, TIMER_HELLO_POLL] {
                assert_ne!(SetTimer(hwnd, id, 60000, None), 0);
            }
            wnd_proc(hwnd, WM_DESTROY, 0, 0);
            assert_eq!(GetWindowTextLengthW(edit), 0);
            for id in [TIMER_DEADLINE, TIMER_HELLO_POLL] {
                assert_eq!(KillTimer(hwnd, id), 0);
            }
            DestroyWindow(hwnd);
        }
    }

    #[test]
    fn dip_scaling_and_focus_order_cover_all_modes() {
        assert_eq!(dip_to_px(100.0, 96.0), 100);
        assert_eq!(dip_to_px(100.0, 120.0), 125);
        assert_eq!(dip_to_px(100.0, 144.0), 150);
        assert_eq!(dip_to_px(100.0, 192.0), 200);
        assert!((px_to_dip(150, 144.0) - 100.0).abs() < 0.01);

        let base = UiState {
            use_device: true,
            enrolled: true,
            remember: false,
            reveal_password: false,
            verifying: false,
            edit_focused: false,
            focus: ControlId::PrimaryButton,
            show_focus_ring: false,
            hovered: None,
            pressed: None,
            scroll_y: 0.0,
            scrollbar_hovered: false,
            scrollbar_dragging: false,
        };
        let hello_order = focus_order(&base);
        assert_eq!(
            hello_order,
            vec![
                ControlId::ShareCheckbox,
                ControlId::SwitchMode,
                ControlId::PrimaryButton,
                ControlId::CancelButton,
            ]
        );
        assert_eq!(
            next_focus(&hello_order, ControlId::CancelButton, false),
            ControlId::ShareCheckbox
        );
        assert_eq!(
            next_focus(&hello_order, ControlId::ShareCheckbox, true),
            ControlId::CancelButton
        );

        let pass_enrolled = UiState {
            use_device: false,
            ..base
        };
        assert_eq!(
            focus_order(&pass_enrolled),
            vec![
                ControlId::PasswordInput,
                ControlId::RevealToggle,
                ControlId::ShareCheckbox,
                ControlId::SwitchMode,
                ControlId::PrimaryButton,
                ControlId::CancelButton,
            ]
        );

        let pass_unenrolled = UiState {
            use_device: false,
            enrolled: false,
            ..base
        };
        assert!(!focus_order(&pass_unenrolled).contains(&ControlId::SwitchMode));

        let verifying = UiState {
            verifying: true,
            ..base
        };
        assert_eq!(focus_order(&verifying), vec![ControlId::CancelButton]);
    }

    #[test]
    fn directwrite_layout_measures_cleanly_for_zh_en_exec_and_scroll() {
        let _com = ComGuard::init().unwrap();
        for zh in [false, true] {
            let renderer = Renderer::new(zh).unwrap();
            let strings = Strings::new(zh);
            let req = Request::new(
                Path::new("C:/vaults/production.age"),
                "gh.exe",
                &[
                    "VERY_LONG_PRODUCTION_GITHUB_TOKEN_NAME_FOR_WRAPPING_CHECK".into(),
                    "OPENAI_API_KEY_WITH_EXTRA_SEGMENTS_1234567890".into(),
                    "CLOUDFLARE_API_TOKEN_WITH_EXTRA_SEGMENTS_1234567890".into(),
                ],
                &["ai".into(), "ssh".into()],
                false,
                true,
            );
            let state = UiState {
                use_device: false,
                enrolled: false,
                remember: false,
                reveal_password: false,
                verifying: false,
                edit_focused: true,
                focus: ControlId::PasswordInput,
                show_focus_ring: false,
                hovered: None,
                pressed: None,
                scroll_y: 0.0,
                scrollbar_hovered: false,
                scrollbar_dragging: false,
            };
            let layout = renderer.measure_layout(&req, &strings, &state).unwrap();
            let work = RECT {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 984,
            };
            let budget = client_budget(work, 192);
            let compact = renderer
                .measure_layout_capped(&req, &strings, &state, budget)
                .unwrap();
            assert!(compact.height <= budget);
            assert!(compact.cancel_rect.bottom <= budget);
            assert!(compact.card_max_scroll > 0.0);
            assert_eq!(layout.width, WINDOW_WIDTH_DIP);
            assert!(layout.height > 300.0 && layout.height < 640.0);
            assert!(layout.unredacted_badge.is_some());
            assert!(layout.password_box_rect.is_some());
            assert!(layout.edit_rect.is_some());
            assert!(layout.reveal_rect.is_some());
            assert!(layout.enroll_hint.is_some());
            assert!(layout.primary_rect.right < layout.cancel_rect.left);
            assert!(layout.cancel_rect.right <= WINDOW_WIDTH_DIP);
        }

        // Verify card scrolling activates cleanly when long labels overflow MAX_CARD_CONTENT_DIP.
        let renderer = Renderer::new(false).unwrap();
        let strings = Strings::new(false);
        let long_req = Request::new(
            Path::new("very_long_production_environment_vault_name_2026_primary.age"),
            "very_long_executable_name_that_wraps_across_lines.exe",
            &[
                "A_VERY_LONG_CREDENTIAL_KEY_NAME_DESIGNED_TO_WRAP_1".into(),
                "B_VERY_LONG_CREDENTIAL_KEY_NAME_DESIGNED_TO_WRAP_2".into(),
                "C_VERY_LONG_CREDENTIAL_KEY_NAME_DESIGNED_TO_WRAP_3".into(),
            ],
            &["extra".into()],
            false,
            true,
        );
        let hello_state = UiState {
            use_device: true,
            enrolled: true,
            remember: true,
            reveal_password: false,
            verifying: false,
            edit_focused: false,
            focus: ControlId::PrimaryButton,
            show_focus_ring: true,
            hovered: None,
            pressed: None,
            scroll_y: 0.0,
            scrollbar_hovered: false,
            scrollbar_dragging: false,
        };
        let overflow_layout = renderer
            .measure_layout(&long_req, &strings, &hello_state)
            .unwrap();
        assert!(overflow_layout.card_max_scroll > 0.0);
        assert!(overflow_layout.scrollbar_track.is_some());
        assert!(overflow_layout.scrollbar_thumb(0.0).is_some());
        assert!(overflow_layout.switch_rect.is_some());
        assert!(overflow_layout.switch_rect.unwrap().right < overflow_layout.primary_rect.left);
    }
}

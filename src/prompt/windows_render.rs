use super::{Request, SHARED_MINUTES};
use std::ffi::c_void;
use windows::{
    core::{w, PCWSTR},
    Win32::{
        Foundation::{COLORREF, HWND},
        Graphics::{
            Direct2D::{
                Common::{
                    D2D1_ALPHA_MODE_PREMULTIPLIED, D2D1_COLOR_F, D2D1_FIGURE_BEGIN_HOLLOW,
                    D2D1_FIGURE_END_OPEN, D2D1_PIXEL_FORMAT, D2D_RECT_F, D2D_SIZE_F, D2D_SIZE_U,
                },
                D2D1CreateFactory, ID2D1Factory, ID2D1HwndRenderTarget, ID2D1SolidColorBrush,
                ID2D1StrokeStyle, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, D2D1_ARC_SEGMENT,
                D2D1_ARC_SIZE_SMALL, D2D1_CAP_STYLE_ROUND, D2D1_DRAW_TEXT_OPTIONS_CLIP,
                D2D1_DRAW_TEXT_OPTIONS_NONE, D2D1_ELLIPSE, D2D1_FACTORY_TYPE_SINGLE_THREADED,
                D2D1_HWND_RENDER_TARGET_PROPERTIES, D2D1_LINE_JOIN_ROUND, D2D1_PRESENT_OPTIONS_NONE,
                D2D1_RENDER_TARGET_PROPERTIES, D2D1_RENDER_TARGET_TYPE_DEFAULT,
                D2D1_ROUNDED_RECT, D2D1_STROKE_STYLE_PROPERTIES, D2D1_SWEEP_DIRECTION_CLOCKWISE,
                D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE,
            },
            DirectWrite::{
                DWriteCreateFactory, IDWriteFactory, IDWriteTextFormat, IDWriteTextLayout,
                DWRITE_FACTORY_TYPE_SHARED, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_WEIGHT_SEMI_BOLD,
                DWRITE_PARAGRAPH_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                DWRITE_READING_DIRECTION_LEFT_TO_RIGHT, DWRITE_TEXT_ALIGNMENT_CENTER,
                DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_TEXT_METRICS, DWRITE_WORD_WRAPPING_WRAP,
            },
            Dwm::{
                DwmSetWindowAttribute, DWMWCP_ROUND, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR,
                DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
                DWMWINDOWATTRIBUTE, DWM_WINDOW_CORNER_PREFERENCE,
            },
            Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM,
        },
        System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD},
    },
};
use windows_numerics::Vector2;
use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;

pub(super) const WINDOW_WIDTH_DIP: f32 = 432.0;
pub(super) const OUTER_PAD_DIP: f32 = 24.0;
pub(super) const CONTENT_WIDTH_DIP: f32 = WINDOW_WIDTH_DIP - OUTER_PAD_DIP * 2.0;
const MAX_CARD_CONTENT_DIP: f32 = 164.0;
const CARD_PAD_X_DIP: f32 = 14.0;
const CARD_PAD_Y_DIP: f32 = 12.0;
const SCROLLBAR_W_DIP: f32 = 4.0;
const INPUT_HEIGHT_DIP: f32 = 34.0;
const BUTTON_HEIGHT_DIP: f32 = 34.0;
const CHECKBOX_SIZE_DIP: f32 = 18.0;
const REVEAL_BTN_W_DIP: f32 = 30.0;
const D2DERR_RECREATE_TARGET_HR: i32 = 0x8899_000Cu32 as i32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ControlId {
    PasswordInput,
    RevealToggle,
    ShareCheckbox,
    SwitchMode,
    PrimaryButton,
    CancelButton,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct UiState {
    pub(super) use_device: bool,
    pub(super) enrolled: bool,
    pub(super) remember: bool,
    pub(super) reveal_password: bool,
    pub(super) verifying: bool,
    pub(super) edit_focused: bool,
    pub(super) focus: ControlId,
    pub(super) show_focus_ring: bool,
    pub(super) hovered: Option<ControlId>,
    pub(super) pressed: Option<ControlId>,
    pub(super) scroll_y: f32,
    pub(super) scrollbar_hovered: bool,
    pub(super) scrollbar_dragging: bool,
}

pub(super) struct Strings {
    pub(super) zh: bool,
    pub(super) title: &'static str,
    pub(super) subtitle: &'static str,
    pub(super) unredacted_badge: &'static str,
    pub(super) program_label: &'static str,
    pub(super) vault_label: &'static str,
    pub(super) password_label: &'static str,
    pub(super) password_placeholder: &'static str,
    pub(super) enroll_hint: &'static str,
    pub(super) share_label: String,
    pub(super) share_note: &'static str,
    pub(super) primary_hello: &'static str,
    pub(super) primary_verifying: &'static str,
    pub(super) primary_password: &'static str,
    pub(super) switch_to_password: &'static str,
    pub(super) switch_to_hello: &'static str,
    pub(super) cancel: &'static str,
}

impl Strings {
    pub(super) fn new(zh: bool) -> Self {
        if zh {
            Self {
                zh: true,
                title: "解锁 allkey",
                subtitle: "默认仅授权本次运行。",
                unredacted_badge: "不脱敏输出 (unredacted exec)",
                program_label: "程序",
                vault_label: "保险库",
                password_label: "主密码",
                password_placeholder: "输入主密码",
                enroll_hint: "在终端运行 allkey device enroll 可启用 Windows Hello。",
                share_label: format!("共享此保险库 {SHARED_MINUTES} 分钟"),
                share_note: "允许同一账户的其他命令访问整个保险库。",
                primary_hello: "使用 Windows Hello",
                primary_verifying: "正在验证…",
                primary_password: "解锁并运行",
                switch_to_password: "使用主密码…",
                switch_to_hello: "使用 Windows Hello",
                cancel: "取消",
            }
        } else {
            Self {
                zh: false,
                title: "Unlock allkey",
                subtitle: "Access is limited to this run by default.",
                unredacted_badge: "Unredacted output (exec)",
                program_label: "Program",
                vault_label: "Vault",
                password_label: "Master passphrase",
                password_placeholder: "Enter master passphrase",
                enroll_hint: "Run allkey device enroll in a terminal to enable Windows Hello.",
                share_label: format!("Share this vault for {SHARED_MINUTES} minutes"),
                share_note: "Sharing lets other commands under your account access the entire vault.",
                primary_hello: "Verify with Windows Hello",
                primary_verifying: "Verifying…",
                primary_password: "Unlock and Run",
                switch_to_password: "Use Master Passphrase…",
                switch_to_hello: "Use Windows Hello",
                cancel: "Cancel",
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Rgba {
    pub(super) r: u8,
    pub(super) g: u8,
    pub(super) b: u8,
    pub(super) a: u8,
}

impl Rgba {
    const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    pub(super) fn to_d2d(self) -> D2D1_COLOR_F {
        D2D1_COLOR_F {
            r: f32::from(self.r) / 255.0,
            g: f32::from(self.g) / 255.0,
            b: f32::from(self.b) / 255.0,
            a: f32::from(self.a) / 255.0,
        }
    }

    pub(super) fn to_colorref(self) -> u32 {
        u32::from(self.r) | (u32::from(self.g) << 8) | (u32::from(self.b) << 16)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Theme {
    pub(super) dark: bool,
    pub(super) bg: Rgba,
    pub(super) card_bg: Rgba,
    pub(super) card_border: Rgba,
    pub(super) divider: Rgba,
    pub(super) text_primary: Rgba,
    pub(super) text_secondary: Rgba,
    pub(super) text_muted: Rgba,
    pub(super) accent: Rgba,
    pub(super) accent_hover: Rgba,
    pub(super) accent_pressed: Rgba,
    pub(super) accent_disabled: Rgba,
    pub(super) accent_soft: Rgba,
    pub(super) on_accent: Rgba,
    pub(super) on_accent_disabled: Rgba,
    pub(super) btn_bg: Rgba,
    pub(super) btn_hover: Rgba,
    pub(super) btn_pressed: Rgba,
    pub(super) btn_border: Rgba,
    pub(super) btn_border_bottom: Rgba,
    pub(super) subtle_hover: Rgba,
    pub(super) subtle_pressed: Rgba,
    pub(super) input_bg: Rgba,
    pub(super) input_bg_focused: Rgba,
    pub(super) input_border: Rgba,
    pub(super) input_border_bottom: Rgba,
    pub(super) checkbox_border: Rgba,
    pub(super) checkbox_bg_hover: Rgba,
    pub(super) danger_bg: Rgba,
    pub(super) danger_border: Rgba,
    pub(super) danger_text: Rgba,
    pub(super) warn_bg: Rgba,
    pub(super) warn_text: Rgba,
    pub(super) focus_ring: Rgba,
    pub(super) scrollbar: Rgba,
    pub(super) scrollbar_hover: Rgba,
}

impl Theme {
    pub(super) fn detect() -> Self {
        if is_dark_mode() {
            Self::dark()
        } else {
            Self::light()
        }
    }

    pub(super) fn light() -> Self {
        Self {
            dark: false,
            bg: Rgba::rgb(0xF3, 0xF3, 0xF3),
            card_bg: Rgba::rgb(0xFF, 0xFF, 0xFF),
            card_border: Rgba::rgb(0xE5, 0xE5, 0xE5),
            divider: Rgba::rgb(0xEF, 0xEF, 0xEF),
            text_primary: Rgba::rgb(0x1A, 0x1A, 0x1A),
            text_secondary: Rgba::rgb(0x5D, 0x5D, 0x5D),
            text_muted: Rgba::rgb(0x70, 0x70, 0x70),
            accent: Rgba::rgb(0x00, 0x67, 0xC0),
            accent_hover: Rgba::rgb(0x19, 0x75, 0xC5),
            accent_pressed: Rgba::rgb(0x00, 0x5A, 0x9E),
            accent_disabled: Rgba::rgb(0xCC, 0xCC, 0xCC),
            accent_soft: Rgba::rgb(0xEB, 0xF3, 0xFC),
            on_accent: Rgba::rgb(0xFF, 0xFF, 0xFF),
            on_accent_disabled: Rgba::rgb(0xFF, 0xFF, 0xFF),
            btn_bg: Rgba::rgb(0xFB, 0xFB, 0xFB),
            btn_hover: Rgba::rgb(0xF5, 0xF5, 0xF5),
            btn_pressed: Rgba::rgb(0xEE, 0xEE, 0xEE),
            btn_border: Rgba::rgb(0xD4, 0xD4, 0xD4),
            btn_border_bottom: Rgba::rgb(0xBF, 0xBF, 0xBF),
            subtle_hover: Rgba::rgba(0x00, 0x00, 0x00, 0x0D),
            subtle_pressed: Rgba::rgba(0x00, 0x00, 0x00, 0x16),
            input_bg: Rgba::rgb(0xFF, 0xFF, 0xFF),
            input_bg_focused: Rgba::rgb(0xFF, 0xFF, 0xFF),
            input_border: Rgba::rgb(0xD4, 0xD4, 0xD4),
            input_border_bottom: Rgba::rgb(0x86, 0x86, 0x86),
            checkbox_border: Rgba::rgb(0x7A, 0x7A, 0x7A),
            checkbox_bg_hover: Rgba::rgba(0x00, 0x00, 0x00, 0x0B),
            danger_bg: Rgba::rgb(0xFD, 0xE7, 0xE9),
            danger_border: Rgba::rgb(0xF1, 0xAE, 0xB5),
            danger_text: Rgba::rgb(0xC4, 0x2B, 0x1C),
            warn_bg: Rgba::rgb(0xFF, 0xF4, 0xCE),
            warn_text: Rgba::rgb(0x7A, 0x51, 0x00),
            focus_ring: Rgba::rgb(0x1A, 0x1A, 0x1A),
            scrollbar: Rgba::rgba(0x00, 0x00, 0x00, 0x3D),
            scrollbar_hover: Rgba::rgba(0x00, 0x00, 0x00, 0x6B),
        }
    }

    pub(super) fn dark() -> Self {
        Self {
            dark: true,
            bg: Rgba::rgb(0x20, 0x20, 0x20),
            card_bg: Rgba::rgb(0x2B, 0x2B, 0x2B),
            card_border: Rgba::rgb(0x3D, 0x3D, 0x3D),
            divider: Rgba::rgb(0x38, 0x38, 0x38),
            text_primary: Rgba::rgb(0xFF, 0xFF, 0xFF),
            text_secondary: Rgba::rgb(0xC5, 0xC5, 0xC5),
            text_muted: Rgba::rgb(0x9E, 0x9E, 0x9E),
            accent: Rgba::rgb(0x4C, 0xC2, 0xFF),
            accent_hover: Rgba::rgb(0x47, 0xB1, 0xE8),
            accent_pressed: Rgba::rgb(0x42, 0xA1, 0xD2),
            accent_disabled: Rgba::rgb(0x45, 0x45, 0x45),
            accent_soft: Rgba::rgb(0x1F, 0x35, 0x47),
            on_accent: Rgba::rgb(0x00, 0x00, 0x00),
            on_accent_disabled: Rgba::rgb(0x9A, 0x9A, 0x9A),
            btn_bg: Rgba::rgb(0x2D, 0x2D, 0x2D),
            btn_hover: Rgba::rgb(0x35, 0x35, 0x35),
            btn_pressed: Rgba::rgb(0x27, 0x27, 0x27),
            btn_border: Rgba::rgb(0x45, 0x45, 0x45),
            btn_border_bottom: Rgba::rgb(0x3A, 0x3A, 0x3A),
            subtle_hover: Rgba::rgba(0xFF, 0xFF, 0xFF, 0x10),
            subtle_pressed: Rgba::rgba(0xFF, 0xFF, 0xFF, 0x0A),
            input_bg: Rgba::rgb(0x2D, 0x2D, 0x2D),
            input_bg_focused: Rgba::rgb(0x1F, 0x1F, 0x1F),
            input_border: Rgba::rgb(0x45, 0x45, 0x45),
            input_border_bottom: Rgba::rgb(0x9A, 0x9A, 0x9A),
            checkbox_border: Rgba::rgb(0x9A, 0x9A, 0x9A),
            checkbox_bg_hover: Rgba::rgba(0xFF, 0xFF, 0xFF, 0x10),
            danger_bg: Rgba::rgb(0x44, 0x27, 0x26),
            danger_border: Rgba::rgb(0x75, 0x33, 0x30),
            danger_text: Rgba::rgb(0xFF, 0x99, 0xA4),
            warn_bg: Rgba::rgb(0x43, 0x35, 0x19),
            warn_text: Rgba::rgb(0xFC, 0xE1, 0x00),
            focus_ring: Rgba::rgb(0xFF, 0xFF, 0xFF),
            scrollbar: Rgba::rgba(0xFF, 0xFF, 0xFF, 0x42),
            scrollbar_hover: Rgba::rgba(0xFF, 0xFF, 0xFF, 0x73),
        }
    }
}

pub(super) fn detect_chinese_ui() -> bool {
    let lang_id = unsafe { GetUserDefaultUILanguage() };
    // Primary language Chinese (0x04) with Simplified Chinese sublanguages (PRC 0x0804, SG 0x1004).
    matches!(lang_id, 0x0804 | 0x1004)
}

pub(super) fn is_dark_mode() -> bool {
    let mut value: u32 = 1;
    let mut size: u32 = size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some((&mut value as *mut u32).cast::<c_void>()),
            Some(&mut size),
        )
    };
    status.is_ok() && value == 0
}

pub(super) fn apply_dwm_frame(raw_hwnd: *mut c_void, theme: Theme) {
    let hwnd = HWND(raw_hwnd);
    let dark_flag: i32 = if theme.dark { 1 } else { 0 };
    unsafe {
        if DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark_flag as *const i32).cast(),
            size_of::<i32>() as u32,
        )
        .is_err()
        {
            // Fallback attribute ID 19 for Windows 10 builds 18362-18985.
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWINDOWATTRIBUTE(19),
                (&dark_flag as *const i32).cast(),
                size_of::<i32>() as u32,
            );
        }
        let corner: DWM_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&corner as *const DWM_WINDOW_CORNER_PREFERENCE).cast(),
            size_of::<DWM_WINDOW_CORNER_PREFERENCE>() as u32,
        );
        let caption_color = COLORREF(theme.bg.to_colorref());
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR,
            (&caption_color as *const COLORREF).cast(),
            size_of::<COLORREF>() as u32,
        );
        let text_color = COLORREF(theme.text_muted.to_colorref());
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_TEXT_COLOR,
            (&text_color as *const COLORREF).cast(),
            size_of::<COLORREF>() as u32,
        );
    }
}

pub(super) fn rect(left: f32, top: f32, right: f32, bottom: f32) -> D2D_RECT_F {
    D2D_RECT_F {
        left,
        top,
        right,
        bottom,
    }
}

pub(super) fn hit_rect(r: D2D_RECT_F, x: f32, y: f32) -> bool {
    x >= r.left && x <= r.right && y >= r.top && y <= r.bottom
}

pub(super) struct CardEntry {
    pub(super) layout: IDWriteTextLayout,
    pub(super) x: f32,
    pub(super) y: f32,
    pub(super) is_value: bool,
    pub(super) is_all_highlight: bool,
    pub(super) pill_rect: Option<D2D_RECT_F>,
}

pub(super) struct Layout {
    pub(super) width: f32,
    pub(super) height: f32,
    pub(super) icon_rect: D2D_RECT_F,
    pub(super) title_layout: IDWriteTextLayout,
    pub(super) title_pos: Vector2,
    pub(super) subtitle_layout: IDWriteTextLayout,
    pub(super) subtitle_pos: Vector2,
    pub(super) unredacted_badge: Option<(D2D_RECT_F, IDWriteTextLayout, Vector2)>,
    pub(super) card_rect: D2D_RECT_F,
    pub(super) card_inner_rect: D2D_RECT_F,
    pub(super) card_divider_y: f32,
    pub(super) card_entries: Vec<CardEntry>,
    pub(super) card_content_height: f32,
    pub(super) card_max_scroll: f32,
    pub(super) scrollbar_track: Option<D2D_RECT_F>,
    pub(super) password_label: Option<(IDWriteTextLayout, Vector2)>,
    pub(super) password_box_rect: Option<D2D_RECT_F>,
    pub(super) edit_rect: Option<D2D_RECT_F>,
    pub(super) reveal_rect: Option<D2D_RECT_F>,
    pub(super) enroll_hint: Option<(IDWriteTextLayout, Vector2)>,
    pub(super) share_box_rect: D2D_RECT_F,
    pub(super) share_label_layout: IDWriteTextLayout,
    pub(super) share_label_pos: Vector2,
    pub(super) share_hit_rect: D2D_RECT_F,
    pub(super) share_note_layout: IDWriteTextLayout,
    pub(super) share_note_pos: Vector2,
    pub(super) switch_rect: Option<D2D_RECT_F>,
    pub(super) switch_layout: Option<IDWriteTextLayout>,
    pub(super) primary_rect: D2D_RECT_F,
    pub(super) primary_layout: IDWriteTextLayout,
    pub(super) cancel_rect: D2D_RECT_F,
    pub(super) cancel_layout: IDWriteTextLayout,
}

impl Layout {
    pub(super) fn scrollbar_thumb(&self, scroll_y: f32) -> Option<D2D_RECT_F> {
        let track = self.scrollbar_track?;
        if self.card_max_scroll <= 0.0 || self.card_content_height <= 0.0 {
            return None;
        }
        let track_h = track.bottom - track.top;
        let visible_h = self.card_inner_rect.bottom - self.card_inner_rect.top;
        let thumb_h = ((visible_h / self.card_content_height) * track_h)
            .clamp(24.0, track_h);
        let ratio = (scroll_y / self.card_max_scroll).clamp(0.0, 1.0);
        let top = track.top + ratio * (track_h - thumb_h);
        Some(rect(track.left, top, track.right, top + thumb_h))
    }

    pub(super) fn hit_test(&self, x: f32, y: f32, state: &UiState) -> Option<ControlId> {
        if hit_rect(self.cancel_rect, x, y) {
            return Some(ControlId::CancelButton);
        }
        if !state.verifying && hit_rect(self.primary_rect, x, y) {
            return Some(ControlId::PrimaryButton);
        }
        if !state.verifying {
            if let Some(r) = self.switch_rect {
                if hit_rect(r, x, y) {
                    return Some(ControlId::SwitchMode);
                }
            }
            if hit_rect(self.share_hit_rect, x, y) {
                return Some(ControlId::ShareCheckbox);
            }
            if let Some(r) = self.reveal_rect {
                if hit_rect(r, x, y) {
                    return Some(ControlId::RevealToggle);
                }
            }
            if let Some(r) = self.password_box_rect {
                if hit_rect(r, x, y) {
                    return Some(ControlId::PasswordInput);
                }
            }
        }
        None
    }
}

pub(super) struct Renderer {
    d2d_factory: ID2D1Factory,
    dwrite_factory: IDWriteFactory,
    target: Option<ID2D1HwndRenderTarget>,
    round_stroke: Option<ID2D1StrokeStyle>,
    fmt_title: IDWriteTextFormat,
    fmt_subtitle: IDWriteTextFormat,
    fmt_body: IDWriteTextFormat,
    fmt_body_semibold: IDWriteTextFormat,
    fmt_caption: IDWriteTextFormat,
    fmt_caption_semibold: IDWriteTextFormat,
    fmt_mono: IDWriteTextFormat,
    fmt_button: IDWriteTextFormat,
    fmt_button_semibold: IDWriteTextFormat,
    pub(super) ui_font_name: &'static str,
}

impl Renderer {
    pub(super) fn new(zh: bool) -> windows::core::Result<Self> {
        let d2d_factory: ID2D1Factory =
            unsafe { D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)? };
        let dwrite_factory: IDWriteFactory =
            unsafe { DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)? };

        let ui_font_name = pick_font(
            &dwrite_factory,
            if zh {
                &["Microsoft YaHei UI", "Segoe UI Variable Text", "Segoe UI"]
            } else {
                &["Segoe UI Variable Text", "Segoe UI", "Microsoft YaHei UI"]
            },
            "Segoe UI",
        );
        let mono_font_name = pick_font(&dwrite_factory, &["Cascadia Mono", "Consolas"], "Consolas");
        let locale = if zh { "zh-CN" } else { "en-US" };

        let make_fmt = |family: &str,
                        weight,
                        size: f32,
                        halign,
                        valign|
         -> windows::core::Result<IDWriteTextFormat> {
            let fam = to_wide(family);
            let loc = to_wide(locale);
            unsafe {
                let fmt = dwrite_factory.CreateTextFormat(
                    PCWSTR(fam.as_ptr()),
                    None,
                    weight,
                    DWRITE_FONT_STYLE_NORMAL,
                    DWRITE_FONT_STRETCH_NORMAL,
                    size,
                    PCWSTR(loc.as_ptr()),
                )?;
                fmt.SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP)?;
                fmt.SetReadingDirection(DWRITE_READING_DIRECTION_LEFT_TO_RIGHT)?;
                fmt.SetTextAlignment(halign)?;
                fmt.SetParagraphAlignment(valign)?;
                Ok(fmt)
            }
        };

        let round_stroke = unsafe {
            let props = D2D1_STROKE_STYLE_PROPERTIES {
                startCap: D2D1_CAP_STYLE_ROUND,
                endCap: D2D1_CAP_STYLE_ROUND,
                lineJoin: D2D1_LINE_JOIN_ROUND,
                ..Default::default()
            };
            d2d_factory.CreateStrokeStyle(&props, None).ok()
        };

        Ok(Self {
            fmt_title: make_fmt(
                ui_font_name,
                DWRITE_FONT_WEIGHT_SEMI_BOLD,
                18.5,
                DWRITE_TEXT_ALIGNMENT_LEADING,
                DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
            )?,
            fmt_subtitle: make_fmt(
                ui_font_name,
                DWRITE_FONT_WEIGHT_NORMAL,
                13.0,
                DWRITE_TEXT_ALIGNMENT_LEADING,
                DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
            )?,
            fmt_body: make_fmt(
                ui_font_name,
                DWRITE_FONT_WEIGHT_NORMAL,
                13.0,
                DWRITE_TEXT_ALIGNMENT_LEADING,
                DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
            )?,
            fmt_body_semibold: make_fmt(
                ui_font_name,
                DWRITE_FONT_WEIGHT_SEMI_BOLD,
                12.5,
                DWRITE_TEXT_ALIGNMENT_LEADING,
                DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
            )?,
            fmt_caption: make_fmt(
                ui_font_name,
                DWRITE_FONT_WEIGHT_NORMAL,
                11.8,
                DWRITE_TEXT_ALIGNMENT_LEADING,
                DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
            )?,
            fmt_caption_semibold: make_fmt(
                ui_font_name,
                DWRITE_FONT_WEIGHT_SEMI_BOLD,
                11.5,
                DWRITE_TEXT_ALIGNMENT_LEADING,
                DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
            )?,
            fmt_mono: make_fmt(
                mono_font_name,
                DWRITE_FONT_WEIGHT_NORMAL,
                12.5,
                DWRITE_TEXT_ALIGNMENT_LEADING,
                DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
            )?,
            fmt_button: make_fmt(
                ui_font_name,
                DWRITE_FONT_WEIGHT_NORMAL,
                13.0,
                DWRITE_TEXT_ALIGNMENT_CENTER,
                DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            )?,
            fmt_button_semibold: make_fmt(
                ui_font_name,
                DWRITE_FONT_WEIGHT_SEMI_BOLD,
                13.0,
                DWRITE_TEXT_ALIGNMENT_CENTER,
                DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            )?,
            d2d_factory,
            dwrite_factory,
            target: None,
            round_stroke,
            ui_font_name,
        })
    }

    fn text_layout(
        &self,
        text: &str,
        fmt: &IDWriteTextFormat,
        max_w: f32,
        max_h: f32,
    ) -> windows::core::Result<(IDWriteTextLayout, DWRITE_TEXT_METRICS)> {
        let wide: Vec<u16> = text.encode_utf16().collect();
        unsafe {
            let layout = self
                .dwrite_factory
                .CreateTextLayout(&wide, fmt, max_w.max(1.0), max_h.max(1.0))?;
            let mut metrics = DWRITE_TEXT_METRICS::default();
            layout.GetMetrics(&mut metrics)?;
            Ok((layout, metrics))
        }
    }

    pub(super) fn measure_layout(
        &self,
        request: &Request,
        strings: &Strings,
        state: &UiState,
    ) -> windows::core::Result<Layout> {
        self.measure_with_card_limit(request, strings, state, MAX_CARD_CONTENT_DIP)
    }

    pub(super) fn measure_layout_capped(
        &self,
        request: &Request,
        strings: &Strings,
        state: &UiState,
        max_height: f32,
    ) -> windows::core::Result<Layout> {
        let layout = self.measure_layout(request, strings, state)?;
        let overflow = layout.height - max_height.floor();
        if overflow <= 0.0 {
            return Ok(layout);
        }

        // Keep the footer fixed and reflow the card with room for its scrollbar.
        let visible = layout.card_inner_rect.bottom - layout.card_inner_rect.top;
        let limit = (visible - overflow).max(24.0);
        if limit >= visible {
            return Ok(layout);
        }
        self.measure_with_card_limit(request, strings, state, limit)
    }

    fn measure_with_card_limit(
        &self,
        request: &Request,
        strings: &Strings,
        state: &UiState,
        card_limit: f32,
    ) -> windows::core::Result<Layout> {
        let x0 = OUTER_PAD_DIP;
        let mut y = 14.0;

        // Header: vector icon + title + subtitle (+ optional unredacted exec pill)
        let icon_size = 42.0;
        let icon_rect = rect(x0, y + 2.0, x0 + icon_size, y + 2.0 + icon_size);
        let header_x = x0 + icon_size + 14.0;
        let header_w = CONTENT_WIDTH_DIP - icon_size - 14.0;

        let (title_layout, title_m) =
            self.text_layout(strings.title, &self.fmt_title, header_w, 60.0)?;
        let title_pos = Vector2 { X: header_x, Y: y };
        let mut text_y = y + title_m.height.ceil() + 3.0;

        let (subtitle_layout, subtitle_m) =
            self.text_layout(strings.subtitle, &self.fmt_subtitle, header_w, 80.0)?;
        let subtitle_pos = Vector2 {
            X: header_x,
            Y: text_y,
        };
        text_y += subtitle_m.height.ceil();

        let unredacted_badge = if request.unredacted {
            text_y += 7.0;
            let (badge_layout, badge_m) = self.text_layout(
                strings.unredacted_badge,
                &self.fmt_caption_semibold,
                header_w - 16.0,
                40.0,
            )?;
            let bw = (badge_m.widthIncludingTrailingWhitespace.ceil() + 18.0).min(header_w);
            let bh = badge_m.height.ceil() + 7.0;
            let badge_r = rect(header_x, text_y, header_x + bw, text_y + bh);
            let badge_pos = Vector2 {
                X: header_x + 9.0,
                Y: text_y + 3.0,
            };
            text_y += bh;
            Some((badge_r, badge_layout, badge_pos))
        } else {
            None
        };

        y = text_y.max(icon_rect.bottom) + 16.0;

        // Details card (Program, Vault, Divider, Requested credentials)
        let inner_w_full = CONTENT_WIDTH_DIP - CARD_PAD_X_DIP * 2.0;
        let split_w = if strings.zh { 58.0 } else { 72.0 };
        let measure_card = |avail_w: f32| -> windows::core::Result<(Vec<CardEntry>, f32, f32)> {
            let mut entries = Vec::new();
            let mut cy = 0.0;
            let val_w = (avail_w - split_w).max(80.0);

            for (lbl, val) in [
                (strings.program_label, request.program.as_str()),
                (strings.vault_label, request.vault.as_str()),
            ] {
                let (l_layout, l_m) =
                    self.text_layout(lbl, &self.fmt_caption, split_w - 8.0, 40.0)?;
                let (v_layout, v_m) = self.text_layout(val, &self.fmt_mono, val_w, 200.0)?;
                let row_h = l_m.height.max(v_m.height).ceil();
                entries.push(CardEntry {
                    layout: l_layout,
                    x: 0.0,
                    y: cy + ((v_m.height - l_m.height).max(0.0) * 0.15),
                    is_value: false,
                    is_all_highlight: false,
                    pill_rect: None,
                });
                entries.push(CardEntry {
                    layout: v_layout,
                    x: split_w,
                    y: cy,
                    is_value: true,
                    is_all_highlight: false,
                    pill_rect: None,
                });
                cy += row_h + 6.0;
            }

            cy += 4.0;
            let divider_y = cy;
            cy += 11.0;

            let (creds_title, items) = request.display_details(strings.zh);
            let (ct_layout, ct_m) =
                self.text_layout(&creds_title, &self.fmt_caption, avail_w, 60.0)?;
            entries.push(CardEntry {
                layout: ct_layout,
                x: 0.0,
                y: cy,
                is_value: false,
                is_all_highlight: false,
                pill_rect: None,
            });
            cy += ct_m.height.ceil() + 6.0;

            for item in items {
                if request.all {
                    let (it_layout, it_m) = self.text_layout(
                        &item,
                        &self.fmt_caption_semibold,
                        avail_w - 16.0,
                        80.0,
                    )?;
                    let pw = (it_m.widthIncludingTrailingWhitespace.ceil() + 18.0).min(avail_w);
                    let ph = it_m.height.ceil() + 8.0;
                    entries.push(CardEntry {
                        layout: it_layout,
                        x: 9.0,
                        y: cy + 3.5,
                        is_value: true,
                        is_all_highlight: true,
                        pill_rect: Some(rect(0.0, cy, pw, cy + ph)),
                    });
                    cy += ph + 4.0;
                } else {
                    let bullet_x = 12.0;
                    let (it_layout, it_m) = self.text_layout(
                        &item,
                        &self.fmt_mono,
                        (avail_w - bullet_x).max(60.0),
                        240.0,
                    )?;
                    entries.push(CardEntry {
                        layout: it_layout,
                        x: bullet_x,
                        y: cy,
                        is_value: true,
                        is_all_highlight: false,
                        pill_rect: None,
                    });
                    cy += it_m.height.ceil() + 5.0;
                }
            }
            if cy > 4.0 {
                cy -= 4.0;
            }
            Ok((entries, divider_y, cy))
        };

        let (mut card_entries, mut card_divider_y, mut card_content_height) =
            measure_card(inner_w_full)?;
        let needs_scroll = card_content_height > card_limit;
        if needs_scroll {
            let (e, d, h) = measure_card(inner_w_full - 12.0)?;
            card_entries = e;
            card_divider_y = d;
            card_content_height = h;
        }
        let visible_card_h = card_content_height.min(card_limit);
        let card_rect = rect(
            x0,
            y,
            x0 + CONTENT_WIDTH_DIP,
            y + CARD_PAD_Y_DIP * 2.0 + visible_card_h,
        );
        let card_inner_rect = rect(
            card_rect.left + CARD_PAD_X_DIP,
            card_rect.top + CARD_PAD_Y_DIP,
            card_rect.right - CARD_PAD_X_DIP - if needs_scroll { 10.0 } else { 0.0 },
            card_rect.bottom - CARD_PAD_Y_DIP,
        );
        let card_max_scroll = (card_content_height - visible_card_h).max(0.0);
        let scrollbar_track = if card_max_scroll > 0.0 {
            Some(rect(
                card_rect.right - 8.0,
                card_rect.top + 8.0,
                card_rect.right - 8.0 + SCROLLBAR_W_DIP,
                card_rect.bottom - 8.0,
            ))
        } else {
            None
        };

        y = card_rect.bottom + 16.0;

        // Password input section (when in master passphrase mode)
        let (password_label, password_box_rect, edit_rect, reveal_rect, enroll_hint) =
            if !state.use_device {
                let (pl_layout, pl_m) = self.text_layout(
                    strings.password_label,
                    &self.fmt_body_semibold,
                    CONTENT_WIDTH_DIP,
                    40.0,
                )?;
                let pl_pos = Vector2 { X: x0, Y: y };
                y += pl_m.height.ceil() + 6.0;

                let box_r = rect(x0, y, x0 + CONTENT_WIDTH_DIP, y + INPUT_HEIGHT_DIP);
                let reveal_r = rect(
                    box_r.right - REVEAL_BTN_W_DIP - 3.0,
                    box_r.top + 3.0,
                    box_r.right - 3.0,
                    box_r.bottom - 3.0,
                );
                // Optically center the single-line EDIT in the 32 DIP area above the 2px bottom focus bar.
                let edit_h = 20.0;
                let edit_top = box_r.top + 6.0;
                let edit_r = rect(
                    box_r.left + 10.0,
                    edit_top,
                    reveal_r.left - 4.0,
                    edit_top + edit_h,
                );
                y = box_r.bottom;

                let hint = if !state.enrolled {
                    y += 6.0;
                    let (h_layout, h_m) = self.text_layout(
                        strings.enroll_hint,
                        &self.fmt_caption,
                        CONTENT_WIDTH_DIP,
                        60.0,
                    )?;
                    let h_pos = Vector2 { X: x0, Y: y };
                    y += h_m.height.ceil();
                    Some((h_layout, h_pos))
                } else {
                    None
                };

                y += 14.0;
                (
                    Some((pl_layout, pl_pos)),
                    Some(box_r),
                    Some(edit_r),
                    Some(reveal_r),
                    hint,
                )
            } else {
                (None, None, None, None, None)
            };

        // Share checkbox + explanatory note
        let share_text_x = x0 + CHECKBOX_SIZE_DIP + 10.0;
        let share_text_w = CONTENT_WIDTH_DIP - CHECKBOX_SIZE_DIP - 10.0;
        let (share_label_layout, share_label_m) =
            self.text_layout(&strings.share_label, &self.fmt_body, share_text_w, 60.0)?;
        let row_h = share_label_m.height.ceil().max(CHECKBOX_SIZE_DIP);
        let box_top = y + ((row_h - CHECKBOX_SIZE_DIP) * 0.5).floor();
        let share_box_rect = rect(x0, box_top, x0 + CHECKBOX_SIZE_DIP, box_top + CHECKBOX_SIZE_DIP);
        let share_label_pos = Vector2 {
            X: share_text_x,
            Y: y + ((row_h - share_label_m.height).max(0.0) * 0.5).floor(),
        };
        let share_hit_rect = rect(
            x0 - 2.0,
            y - 2.0,
            (share_text_x + share_label_m.widthIncludingTrailingWhitespace.ceil() + 6.0)
                .min(x0 + CONTENT_WIDTH_DIP),
            y + row_h + 2.0,
        );
        y += row_h + 3.0;

        let (share_note_layout, share_note_m) =
            self.text_layout(strings.share_note, &self.fmt_caption, share_text_w, 80.0)?;
        let share_note_pos = Vector2 {
            X: share_text_x,
            Y: y,
        };
        y += share_note_m.height.ceil() + 20.0;

        // Action footer bar
        let cancel_text = strings.cancel;
        let (_, cancel_m) = self.text_layout(cancel_text, &self.fmt_button, 120.0, 40.0)?;
        let cancel_w = (cancel_m.widthIncludingTrailingWhitespace.ceil() + 28.0).max(74.0);

        let primary_text = if state.verifying {
            strings.primary_verifying
        } else if state.use_device {
            strings.primary_hello
        } else {
            strings.primary_password
        };
        let (_, primary_m) =
            self.text_layout(primary_text, &self.fmt_button_semibold, 220.0, 40.0)?;
        let primary_w = (primary_m.widthIncludingTrailingWhitespace.ceil() + 30.0).max(112.0);

        let btn_gap = 8.0;
        let cancel_rect = rect(
            x0 + CONTENT_WIDTH_DIP - cancel_w,
            y,
            x0 + CONTENT_WIDTH_DIP,
            y + BUTTON_HEIGHT_DIP,
        );
        let primary_rect = rect(
            cancel_rect.left - btn_gap - primary_w,
            y,
            cancel_rect.left - btn_gap,
            y + BUTTON_HEIGHT_DIP,
        );
        let (cancel_layout, _) = self.text_layout(
            cancel_text,
            &self.fmt_button,
            cancel_rect.right - cancel_rect.left,
            BUTTON_HEIGHT_DIP,
        )?;
        let (primary_layout, _) = self.text_layout(
            primary_text,
            &self.fmt_button_semibold,
            primary_rect.right - primary_rect.left,
            BUTTON_HEIGHT_DIP,
        )?;

        let (switch_rect, switch_layout) = if state.enrolled {
            let sw_text = if state.use_device {
                strings.switch_to_password
            } else {
                strings.switch_to_hello
            };
            let max_sw = (primary_rect.left - x0 - 8.0).max(40.0);
            let (_, sw_m) = self.text_layout(sw_text, &self.fmt_button, max_sw, 40.0)?;
            let sw_w = (sw_m.widthIncludingTrailingWhitespace.ceil() + 14.0).min(max_sw);
            let sw_r = rect(x0 - 4.0, y, x0 - 4.0 + sw_w, y + BUTTON_HEIGHT_DIP);
            let (sw_layout, _) = self.text_layout(
                sw_text,
                &self.fmt_button,
                sw_r.right - sw_r.left,
                BUTTON_HEIGHT_DIP,
            )?;
            (Some(sw_r), Some(sw_layout))
        } else {
            (None, None)
        };

        y += BUTTON_HEIGHT_DIP + OUTER_PAD_DIP;

        Ok(Layout {
            width: WINDOW_WIDTH_DIP,
            height: y.ceil(),
            icon_rect,
            title_layout,
            title_pos,
            subtitle_layout,
            subtitle_pos,
            unredacted_badge,
            card_rect,
            card_inner_rect,
            card_divider_y,
            card_entries,
            card_content_height,
            card_max_scroll,
            scrollbar_track,
            password_label,
            password_box_rect,
            edit_rect,
            reveal_rect,
            enroll_hint,
            share_box_rect,
            share_label_layout,
            share_label_pos,
            share_hit_rect,
            share_note_layout,
            share_note_pos,
            switch_rect,
            switch_layout,
            primary_rect,
            primary_layout,
            cancel_rect,
            cancel_layout,
        })
    }

    pub(super) fn resize(&mut self, width_px: u32, height_px: u32, dpi: f32) {
        if let Some(rt) = &self.target {
            unsafe {
                rt.SetDpi(dpi, dpi);
                let size = D2D_SIZE_U {
                    width: width_px.max(1),
                    height: height_px.max(1),
                };
                if rt.Resize(&size).is_err() {
                    self.drop_target();
                }
            }
        }
    }

    pub(super) fn drop_target(&mut self) {
        self.target = None;
    }

    fn ensure_target(
        &mut self,
        raw_hwnd: *mut c_void,
        width_px: u32,
        height_px: u32,
        dpi: f32,
    ) -> windows::core::Result<ID2D1HwndRenderTarget> {
        if let Some(rt) = &self.target {
            unsafe {
                rt.SetDpi(dpi, dpi);
            }
            return Ok(rt.clone());
        }
        let render_props = D2D1_RENDER_TARGET_PROPERTIES {
            r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT,
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
            },
            dpiX: dpi,
            dpiY: dpi,
            ..Default::default()
        };
        let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
            hwnd: HWND(raw_hwnd),
            pixelSize: D2D_SIZE_U {
                width: width_px.max(1),
                height: height_px.max(1),
            },
            presentOptions: D2D1_PRESENT_OPTIONS_NONE,
        };
        let rt = unsafe {
            let rt = self
                .d2d_factory
                .CreateHwndRenderTarget(&render_props, &hwnd_props)?;
            rt.SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            rt.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
            rt
        };
        self.target = Some(rt.clone());
        Ok(rt)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn paint(
        &mut self,
        raw_hwnd: *mut c_void,
        width_px: u32,
        height_px: u32,
        dpi: f32,
        theme: Theme,
        request: &Request,
        layout: &Layout,
        state: &UiState,
    ) -> windows::core::Result<()> {
        let mut retried = false;
        loop {
            let result = self
                .ensure_target(raw_hwnd, width_px, height_px, dpi)
                .and_then(|rt| self.paint_frame(rt, dpi, theme, request, layout, state));
            match result {
                Err(err) if err.code().0 == D2DERR_RECREATE_TARGET_HR => {
                    self.drop_target();
                    if retried {
                        return Err(err);
                    }
                    retried = true;
                }
                other => return other,
            }
        }
    }

    fn paint_frame(
        &self,
        rt: ID2D1HwndRenderTarget,
        dpi: f32,
        theme: Theme,
        request: &Request,
        layout: &Layout,
        state: &UiState,
    ) -> windows::core::Result<()> {
        let brush = |color: Rgba| -> windows::core::Result<ID2D1SolidColorBrush> {
            unsafe { rt.CreateSolidColorBrush(&color.to_d2d(), None) }
        };

        let b_text = brush(theme.text_primary)?;
        let b_secondary = brush(theme.text_secondary)?;
        let b_muted = brush(theme.text_muted)?;
        let b_card = brush(theme.card_bg)?;
        let b_card_border = brush(theme.card_border)?;
        let b_divider = brush(theme.divider)?;
        let b_accent = brush(theme.accent)?;
        let b_accent_soft = brush(theme.accent_soft)?;
        let b_focus = brush(theme.focus_ring)?;

        let b_warn_bg = brush(theme.warn_bg)?;
        let b_warn_text = brush(theme.warn_text)?;

        let draw = || unsafe {
            rt.Clear(Some(&theme.bg.to_d2d()));

            // 1. Header vector unlock icon
            let icon_bg = if request.unredacted {
                brush(theme.danger_bg)?
            } else {
                b_accent_soft.clone()
            };
            let icon_fg = if request.unredacted {
                brush(theme.danger_text)?
            } else {
                b_accent.clone()
            };
            rt.FillRoundedRectangle(
                &D2D1_ROUNDED_RECT {
                    rect: layout.icon_rect,
                    radiusX: 10.0,
                    radiusY: 10.0,
                },
                &icon_bg,
            );
            self.draw_unlock_glyph(&rt, layout.icon_rect, &icon_fg);

            // Title & subtitle
            rt.DrawTextLayout(
                layout.title_pos,
                &layout.title_layout,
                &b_text,
                D2D1_DRAW_TEXT_OPTIONS_NONE,
            );
            rt.DrawTextLayout(
                layout.subtitle_pos,
                &layout.subtitle_layout,
                &b_secondary,
                D2D1_DRAW_TEXT_OPTIONS_NONE,
            );

            // Optional unredacted exec danger badge
            if let Some((badge_r, badge_layout, badge_pos)) = &layout.unredacted_badge {
                let b_dbg = brush(theme.danger_bg)?;
                let b_dborder = brush(theme.danger_border)?;
                let b_dtext = brush(theme.danger_text)?;
                let rr = D2D1_ROUNDED_RECT {
                    rect: *badge_r,
                    radiusX: 5.0,
                    radiusY: 5.0,
                };
                rt.FillRoundedRectangle(&rr, &b_dbg);
                rt.DrawRoundedRectangle(&rr, &b_dborder, 1.0, None);
                rt.DrawTextLayout(*badge_pos, badge_layout, &b_dtext, D2D1_DRAW_TEXT_OPTIONS_NONE);
            }

            // 2. Details card
            let card_rr = D2D1_ROUNDED_RECT {
                rect: snap_stroke_rect(layout.card_rect, dpi),
                radiusX: 8.0,
                radiusY: 8.0,
            };
            rt.FillRoundedRectangle(
                &D2D1_ROUNDED_RECT {
                    rect: layout.card_rect,
                    radiusX: 8.0,
                    radiusY: 8.0,
                },
                &b_card,
            );
            rt.DrawRoundedRectangle(&card_rr, &b_card_border, 1.0, None);

            rt.PushAxisAlignedClip(&layout.card_inner_rect, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            let base_x = layout.card_inner_rect.left;
            let base_y = layout.card_inner_rect.top - state.scroll_y;

            let div_y = snap_hairline(base_y + layout.card_divider_y, dpi);
            rt.DrawLine(
                Vector2 {
                    X: layout.card_inner_rect.left,
                    Y: div_y,
                },
                Vector2 {
                    X: layout.card_inner_rect.right,
                    Y: div_y,
                },
                &b_divider,
                1.0,
                None,
            );

            for entry in &layout.card_entries {
                if let Some(pr) = entry.pill_rect {
                    let shifted = rect(
                        base_x + pr.left,
                        base_y + pr.top,
                        base_x + pr.right,
                        base_y + pr.bottom,
                    );
                    rt.FillRoundedRectangle(
                        &D2D1_ROUNDED_RECT {
                            rect: shifted,
                            radiusX: 5.0,
                            radiusY: 5.0,
                        },
                        &b_warn_bg,
                    );
                } else if entry.is_value && entry.x > 0.0 && entry.x < 20.0 {
                    // Subtle accent bullet dot for requested key items
                    rt.FillEllipse(
                        &D2D1_ELLIPSE {
                            point: Vector2 {
                                X: base_x + 4.0,
                                Y: base_y + entry.y + 8.5,
                            },
                            radiusX: 2.0,
                            radiusY: 2.0,
                        },
                        &b_accent,
                    );
                }
                let text_brush = if entry.is_all_highlight {
                    &b_warn_text
                } else if entry.is_value {
                    &b_text
                } else {
                    &b_secondary
                };
                rt.DrawTextLayout(
                    Vector2 {
                        X: base_x + entry.x,
                        Y: base_y + entry.y,
                    },
                    &entry.layout,
                    text_brush,
                    D2D1_DRAW_TEXT_OPTIONS_CLIP,
                );
            }
            rt.PopAxisAlignedClip();

            if let Some(thumb) = layout.scrollbar_thumb(state.scroll_y) {
                let b_sb = brush(if state.scrollbar_hovered || state.scrollbar_dragging {
                    theme.scrollbar_hover
                } else {
                    theme.scrollbar
                })?;
                rt.FillRoundedRectangle(
                    &D2D1_ROUNDED_RECT {
                        rect: thumb,
                        radiusX: SCROLLBAR_W_DIP * 0.5,
                        radiusY: SCROLLBAR_W_DIP * 0.5,
                    },
                    &b_sb,
                );
            }

            // 3. Password input box (Master Passphrase mode)
            if let Some((pl_layout, pl_pos)) = &layout.password_label {
                rt.DrawTextLayout(*pl_pos, pl_layout, &b_text, D2D1_DRAW_TEXT_OPTIONS_NONE);
            }
            if let Some(box_r) = layout.password_box_rect {
                let bg = if state.edit_focused {
                    theme.input_bg_focused
                } else {
                    theme.input_bg
                };
                let b_in_bg = brush(bg)?;
                let b_in_border = brush(theme.input_border)?;
                let rr = D2D1_ROUNDED_RECT {
                    rect: box_r,
                    radiusX: 5.0,
                    radiusY: 5.0,
                };
                rt.FillRoundedRectangle(&rr, &b_in_bg);
                rt.DrawRoundedRectangle(
                    &D2D1_ROUNDED_RECT {
                        rect: snap_stroke_rect(box_r, dpi),
                        radiusX: 5.0,
                        radiusY: 5.0,
                    },
                    &b_in_border,
                    1.0,
                    None,
                );

                // Win11 Fluent signature bottom accent stroke on TextBox
                if state.edit_focused {
                    rt.PushAxisAlignedClip(&box_r, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
                    rt.DrawLine(
                        Vector2 {
                            X: box_r.left + 1.0,
                            Y: box_r.bottom - 1.0,
                        },
                        Vector2 {
                            X: box_r.right - 1.0,
                            Y: box_r.bottom - 1.0,
                        },
                        &b_accent,
                        2.0,
                        None,
                    );
                    rt.PopAxisAlignedClip();
                } else {
                    let b_in_bot = brush(theme.input_border_bottom)?;
                    rt.DrawLine(
                        Vector2 {
                            X: box_r.left + 3.0,
                            Y: box_r.bottom - 0.5,
                        },
                        Vector2 {
                            X: box_r.right - 3.0,
                            Y: box_r.bottom - 0.5,
                        },
                        &b_in_bot,
                        1.0,
                        None,
                    );
                }

                // Reveal / Hide eye icon button
                if let Some(rev_r) = layout.reveal_rect {
                    if state.pressed == Some(ControlId::RevealToggle) {
                        let b = brush(theme.subtle_pressed)?;
                        rt.FillRoundedRectangle(
                            &D2D1_ROUNDED_RECT {
                                rect: rev_r,
                                radiusX: 4.0,
                                radiusY: 4.0,
                            },
                            &b,
                        );
                    } else if state.hovered == Some(ControlId::RevealToggle) {
                        let b = brush(theme.subtle_hover)?;
                        rt.FillRoundedRectangle(
                            &D2D1_ROUNDED_RECT {
                                rect: rev_r,
                                radiusX: 4.0,
                                radiusY: 4.0,
                            },
                            &b,
                        );
                    }
                    self.draw_eye_glyph(&rt, rev_r, state.reveal_password, &b_secondary);
                    if state.show_focus_ring && state.focus == ControlId::RevealToggle {
                        draw_focus_ring(&rt, rev_r, 4.0, &b_focus);
                    }
                }
            }
            if let Some((h_layout, h_pos)) = &layout.enroll_hint {
                rt.DrawTextLayout(*h_pos, h_layout, &b_muted, D2D1_DRAW_TEXT_OPTIONS_NONE);
            }

            // 4. Share checkbox + note
            let cb_hovered = !state.verifying && state.hovered == Some(ControlId::ShareCheckbox);
            let cb_pressed = !state.verifying && state.pressed == Some(ControlId::ShareCheckbox);
            let cb_rr = D2D1_ROUNDED_RECT {
                rect: layout.share_box_rect,
                radiusX: 4.0,
                radiusY: 4.0,
            };
            if state.remember {
                let fill = if state.verifying {
                    theme.accent_disabled
                } else if cb_pressed {
                    theme.accent_pressed
                } else if cb_hovered {
                    theme.accent_hover
                } else {
                    theme.accent
                };
                let b_cb = brush(fill)?;
                let b_chk = brush(if state.verifying {
                    theme.on_accent_disabled
                } else {
                    theme.on_accent
                })?;
                rt.FillRoundedRectangle(&cb_rr, &b_cb);
                self.draw_checkmark(&rt, layout.share_box_rect, &b_chk);
            } else {
                if cb_hovered || cb_pressed {
                    let b_hov = brush(theme.checkbox_bg_hover)?;
                    rt.FillRoundedRectangle(&cb_rr, &b_hov);
                }
                let b_cb_border = brush(if state.verifying {
                    theme.card_border
                } else {
                    theme.checkbox_border
                })?;
                rt.DrawRoundedRectangle(&cb_rr, &b_cb_border, 1.2, None);
            }
            if state.show_focus_ring && state.focus == ControlId::ShareCheckbox {
                draw_focus_ring(&rt, layout.share_hit_rect, 5.0, &b_focus);
            }
            rt.DrawTextLayout(
                layout.share_label_pos,
                &layout.share_label_layout,
                if state.verifying { &b_muted } else { &b_text },
                D2D1_DRAW_TEXT_OPTIONS_NONE,
            );
            rt.DrawTextLayout(
                layout.share_note_pos,
                &layout.share_note_layout,
                &b_muted,
                D2D1_DRAW_TEXT_OPTIONS_NONE,
            );

            // 5. Footer controls
            if let (Some(sw_r), Some(sw_layout)) = (&layout.switch_rect, &layout.switch_layout) {
                if !state.verifying {
                    if state.pressed == Some(ControlId::SwitchMode) {
                        let b = brush(theme.subtle_pressed)?;
                        rt.FillRoundedRectangle(
                            &D2D1_ROUNDED_RECT {
                                rect: *sw_r,
                                radiusX: 5.0,
                                radiusY: 5.0,
                            },
                            &b,
                        );
                    } else if state.hovered == Some(ControlId::SwitchMode) {
                        let b = brush(theme.subtle_hover)?;
                        rt.FillRoundedRectangle(
                            &D2D1_ROUNDED_RECT {
                                rect: *sw_r,
                                radiusX: 5.0,
                                radiusY: 5.0,
                            },
                            &b,
                        );
                    }
                }
                let sw_brush = if state.verifying { &b_muted } else { &b_accent };
                rt.DrawTextLayout(
                    Vector2 {
                        X: sw_r.left,
                        Y: sw_r.top,
                    },
                    sw_layout,
                    sw_brush,
                    D2D1_DRAW_TEXT_OPTIONS_CLIP,
                );
                if state.show_focus_ring && state.focus == ControlId::SwitchMode {
                    draw_focus_ring(&rt, *sw_r, 5.0, &b_focus);
                }
            }

            // Primary Fluent Accent button
            let pri_bg = if state.verifying {
                theme.accent_disabled
            } else if state.pressed == Some(ControlId::PrimaryButton) {
                theme.accent_pressed
            } else if state.hovered == Some(ControlId::PrimaryButton) {
                theme.accent_hover
            } else {
                theme.accent
            };
            let b_pri_bg = brush(pri_bg)?;
            let b_pri_fg = brush(if state.verifying {
                theme.on_accent_disabled
            } else {
                theme.on_accent
            })?;
            rt.FillRoundedRectangle(
                &D2D1_ROUNDED_RECT {
                    rect: layout.primary_rect,
                    radiusX: 5.0,
                    radiusY: 5.0,
                },
                &b_pri_bg,
            );
            rt.DrawTextLayout(
                Vector2 {
                    X: layout.primary_rect.left,
                    Y: layout.primary_rect.top,
                },
                &layout.primary_layout,
                &b_pri_fg,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
            );
            if state.show_focus_ring && state.focus == ControlId::PrimaryButton {
                draw_focus_ring(&rt, layout.primary_rect, 5.0, &b_focus);
            }

            // Secondary Fluent Cancel button
            let can_bg = if state.pressed == Some(ControlId::CancelButton) {
                theme.btn_pressed
            } else if state.hovered == Some(ControlId::CancelButton) {
                theme.btn_hover
            } else {
                theme.btn_bg
            };
            let b_can_bg = brush(can_bg)?;
            let b_can_border = brush(theme.btn_border)?;
            let b_can_bot = brush(theme.btn_border_bottom)?;
            let can_rr = D2D1_ROUNDED_RECT {
                rect: layout.cancel_rect,
                radiusX: 5.0,
                radiusY: 5.0,
            };
            rt.FillRoundedRectangle(&can_rr, &b_can_bg);
            rt.DrawRoundedRectangle(
                &D2D1_ROUNDED_RECT {
                    rect: snap_stroke_rect(layout.cancel_rect, dpi),
                    radiusX: 5.0,
                    radiusY: 5.0,
                },
                &b_can_border,
                1.0,
                None,
            );
            rt.DrawLine(
                Vector2 {
                    X: layout.cancel_rect.left + 4.0,
                    Y: layout.cancel_rect.bottom - 0.5,
                },
                Vector2 {
                    X: layout.cancel_rect.right - 4.0,
                    Y: layout.cancel_rect.bottom - 0.5,
                },
                &b_can_bot,
                1.0,
                None,
            );
            rt.DrawTextLayout(
                Vector2 {
                    X: layout.cancel_rect.left,
                    Y: layout.cancel_rect.top,
                },
                &layout.cancel_layout,
                &b_text,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
            );
            if state.show_focus_ring && state.focus == ControlId::CancelButton {
                draw_focus_ring(&rt, layout.cancel_rect, 5.0, &b_focus);
            }
            Ok(())
        };

        // End the batch even when a brush allocation fails during drawing.
        unsafe {
            rt.BeginDraw();
            let result = draw();
            rt.EndDraw(None, None)?;
            result
        }
    }

    unsafe fn draw_unlock_glyph(
        &self,
        rt: &ID2D1HwndRenderTarget,
        bounds: D2D_RECT_F,
        brush: &ID2D1SolidColorBrush,
    ) {
        let cx = (bounds.left + bounds.right) * 0.5;
        let cy = (bounds.top + bounds.bottom) * 0.5;

        // Padlock body
        let body = rect(cx - 8.5, cy - 1.0, cx + 8.5, cy + 10.5);
        rt.DrawRoundedRectangle(
            &D2D1_ROUNDED_RECT {
                rect: body,
                radiusX: 2.5,
                radiusY: 2.5,
            },
            brush,
            1.8,
            self.round_stroke.as_ref(),
        );
        // Keyhole dot
        rt.FillEllipse(
            &D2D1_ELLIPSE {
                point: Vector2 { X: cx, Y: cy + 4.7 },
                radiusX: 1.6,
                radiusY: 1.6,
            },
            brush,
        );
        // Open shackle arc
        if let Ok(path) = self.d2d_factory.CreatePathGeometry() {
            if let Ok(sink) = path.Open() {
                sink.BeginFigure(
                    Vector2 {
                        X: cx - 5.0,
                        Y: cy - 1.0,
                    },
                    D2D1_FIGURE_BEGIN_HOLLOW,
                );
                sink.AddLine(Vector2 {
                    X: cx - 5.0,
                    Y: cy - 5.5,
                });
                sink.AddArc(&D2D1_ARC_SEGMENT {
                    point: Vector2 {
                        X: cx + 5.0,
                        Y: cy - 5.5,
                    },
                    size: D2D_SIZE_F {
                        width: 5.0,
                        height: 5.0,
                    },
                    rotationAngle: 0.0,
                    sweepDirection: D2D1_SWEEP_DIRECTION_CLOCKWISE,
                    arcSize: D2D1_ARC_SIZE_SMALL,
                });
                sink.EndFigure(D2D1_FIGURE_END_OPEN);
                if sink.Close().is_ok() {
                    rt.DrawGeometry(&path, brush, 1.8, self.round_stroke.as_ref());
                }
            }
        }
    }

    unsafe fn draw_checkmark(
        &self,
        rt: &ID2D1HwndRenderTarget,
        box_r: D2D_RECT_F,
        brush: &ID2D1SolidColorBrush,
    ) {
        if let Ok(path) = self.d2d_factory.CreatePathGeometry() {
            if let Ok(sink) = path.Open() {
                let x = box_r.left;
                let y = box_r.top;
                let w = box_r.right - box_r.left;
                let h = box_r.bottom - box_r.top;
                sink.BeginFigure(
                    Vector2 {
                        X: x + w * 0.24,
                        Y: y + h * 0.52,
                    },
                    D2D1_FIGURE_BEGIN_HOLLOW,
                );
                sink.AddLine(Vector2 {
                    X: x + w * 0.43,
                    Y: y + h * 0.71,
                });
                sink.AddLine(Vector2 {
                    X: x + w * 0.78,
                    Y: y + h * 0.31,
                });
                sink.EndFigure(D2D1_FIGURE_END_OPEN);
                if sink.Close().is_ok() {
                    rt.DrawGeometry(&path, brush, 1.8, self.round_stroke.as_ref());
                }
            }
        }
    }

    unsafe fn draw_eye_glyph(
        &self,
        rt: &ID2D1HwndRenderTarget,
        bounds: D2D_RECT_F,
        revealed: bool,
        brush: &ID2D1SolidColorBrush,
    ) {
        let cx = (bounds.left + bounds.right) * 0.5;
        let cy = (bounds.top + bounds.bottom) * 0.5;
        // Upper and lower eye arcs
        if let Ok(path) = self.d2d_factory.CreatePathGeometry() {
            if let Ok(sink) = path.Open() {
                sink.BeginFigure(
                    Vector2 {
                        X: cx - 7.0,
                        Y: cy,
                    },
                    D2D1_FIGURE_BEGIN_HOLLOW,
                );
                sink.AddArc(&D2D1_ARC_SEGMENT {
                    point: Vector2 {
                        X: cx + 7.0,
                        Y: cy,
                    },
                    size: D2D_SIZE_F {
                        width: 8.5,
                        height: 6.5,
                    },
                    rotationAngle: 0.0,
                    sweepDirection: D2D1_SWEEP_DIRECTION_CLOCKWISE,
                    arcSize: D2D1_ARC_SIZE_SMALL,
                });
                sink.AddArc(&D2D1_ARC_SEGMENT {
                    point: Vector2 {
                        X: cx - 7.0,
                        Y: cy,
                    },
                    size: D2D_SIZE_F {
                        width: 8.5,
                        height: 6.5,
                    },
                    rotationAngle: 0.0,
                    sweepDirection: D2D1_SWEEP_DIRECTION_CLOCKWISE,
                    arcSize: D2D1_ARC_SIZE_SMALL,
                });
                sink.EndFigure(D2D1_FIGURE_END_OPEN);
                if sink.Close().is_ok() {
                    rt.DrawGeometry(&path, brush, 1.35, self.round_stroke.as_ref());
                }
            }
        }
        rt.FillEllipse(
            &D2D1_ELLIPSE {
                point: Vector2 { X: cx, Y: cy },
                radiusX: 2.1,
                radiusY: 2.1,
            },
            brush,
        );
        if revealed {
            rt.DrawLine(
                Vector2 {
                    X: cx - 6.0,
                    Y: cy + 5.5,
                },
                Vector2 {
                    X: cx + 6.0,
                    Y: cy - 5.5,
                },
                brush,
                1.4,
                self.round_stroke.as_ref(),
            );
        }
    }
}

unsafe fn draw_focus_ring(
    rt: &ID2D1HwndRenderTarget,
    r: D2D_RECT_F,
    radius: f32,
    brush: &ID2D1SolidColorBrush,
) {
    let outer = rect(r.left - 2.0, r.top - 2.0, r.right + 2.0, r.bottom + 2.0);
    rt.DrawRoundedRectangle(
        &D2D1_ROUNDED_RECT {
            rect: outer,
            radiusX: radius + 1.5,
            radiusY: radius + 1.5,
        },
        brush,
        1.5,
        None,
    );
}

fn pick_font(factory: &IDWriteFactory, candidates: &[&'static str], fallback: &'static str) -> &'static str {
    let mut collection = None;
    if unsafe { factory.GetSystemFontCollection(&mut collection, false) }.is_err() {
        return fallback;
    }
    let Some(collection) = collection else {
        return fallback;
    };
    for &name in candidates {
        let wide = to_wide(name);
        let mut index = 0u32;
        let mut exists = windows::core::BOOL(0);
        if unsafe {
            collection
                .FindFamilyName(PCWSTR(wide.as_ptr()), &mut index, &mut exists)
                .is_ok()
        } && exists.as_bool()
        {
            return name;
        }
    }
    fallback
}

pub(super) fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn snap_hairline(dip: f32, dpi: f32) -> f32 {
    let scale = dpi / 96.0;
    ((dip * scale).floor() + 0.5) / scale
}

fn snap_stroke_rect(r: D2D_RECT_F, dpi: f32) -> D2D_RECT_F {
    // At 100% (96 DPI), a 1.0 DIP stroke on integer coords straddles two pixel rows.
    // Inset by 0.5 physical pixel so 1px borders stay razor-sharp at 100%-150% DPI.
    if dpi >= 192.0 {
        return r;
    }
    let half_px_dip = 0.5 * 96.0 / dpi.max(96.0);
    rect(
        r.left + half_px_dip,
        r.top + half_px_dip,
        r.right - half_px_dip,
        r.bottom - half_px_dip,
    )
}

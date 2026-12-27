use super::*;
use block2::RcBlock;
use objc2::{
    available, class, msg_send,
    rc::{autoreleasepool, Retained},
    MainThreadMarker,
};
use objc2_app_kit::{
    NSAlert, NSAlertFirstButtonReturn, NSApplication, NSApplicationActivationPolicy, NSBox,
    NSBoxType, NSButton, NSColor, NSControlStateValueOn, NSFont, NSImage,
    NSImageNameLockUnlockedTemplate, NSImageSymbolConfiguration, NSModalPanelRunLoopMode,
    NSModalResponseAbort, NSScrollView, NSSecureTextField, NSTextField, NSView,
};
use objc2_foundation::{
    ns_string, NSArray, NSLocale, NSPoint, NSRect, NSRunLoop, NSSize, NSString, NSTimer,
};

#[link(name = "QuartzCore", kind = "framework")]
extern "C" {}

extern "C" {
    fn allkey_active_console() -> i32;
}

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SessionGetInfo(session: u32, id: *mut u32, attributes: *mut u32) -> i32;
}

pub(super) fn local_desktop() -> bool {
    const GRAPHIC_ACCESS: u32 = 0x0010;
    const REMOTE: u32 = 0x1000;
    let mut flags = 0;
    // Security.framework AuthSession.h allows a null session ID for the caller query.
    let status = unsafe { SessionGetInfo(u32::MAX, std::ptr::null_mut(), &mut flags) };
    status == 0
        && flags & (GRAPHIC_ACCESS | REMOTE) == GRAPHIC_ACCESS
        && unsafe { allkey_active_console() == 1 }
}

fn unlock_icon(zh: bool) -> Option<Retained<NSImage>> {
    if available!(macos = 12.0) {
        if let Some(icon) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
            ns_string!("lock.open.fill"),
            Some(if zh {
                ns_string!("解锁")
            } else {
                ns_string!("Unlock")
            }),
        ) {
            let size = NSImageSymbolConfiguration::configurationWithPointSize_weight(38., 0.);
            let colors = NSImageSymbolConfiguration::configurationWithPaletteColors(
                &NSArray::from_retained_slice(&[NSColor::systemBlueColor()]),
            );
            return Some(
                icon.imageWithSymbolConfiguration(
                    &size.configurationByApplyingConfiguration(&colors),
                )
                .unwrap_or(icon),
            );
        }
    }
    NSImage::imageNamed(unsafe { NSImageNameLockUnlockedTemplate })
}

fn request_details(request: &Request, zh: bool) -> (String, Vec<String>) {
    let mut title = if zh {
        "请求的凭据"
    } else {
        "Requested credentials"
    }
    .to_owned();
    if request.all {
        let all = if zh {
            "全部键值凭据"
        } else {
            "All key-value secrets"
        };
        return (title, vec![all.into()]);
    }
    if request.more > 0 {
        let more = if zh {
            format!("（另有 {} 项）", request.more)
        } else {
            format!(" (+{} more)", request.more)
        };
        title.push_str(&more);
    }
    let mut items = request.items(if zh { "预设" } else { "preset" });
    for name in &mut items {
        // Only the display label gets soft line breaks. Keep the original key for lookup.
        *name = name.replace('_', "_\u{200b}");
    }
    (title, items)
}

fn accessory(
    mtm: MainThreadMarker,
    request: &Request,
    zh: bool,
    remember: &NSButton,
    field: Option<&NSSecureTextField>,
) -> Retained<NSView> {
    const WIDTH: f64 = 280.;
    let view = NSView::new(mtm);
    let box_view = NSBox::new(mtm);
    box_view.setBoxType(NSBoxType::Custom);
    box_view.setCornerRadius(10.);
    box_view.setBorderWidth(0.5);
    box_view.setBorderColor(&NSColor::separatorColor());
    box_view.setFillColor(&NSColor::labelColor().colorWithAlphaComponent(0.045));
    view.addSubview(&box_view);

    let caption = NSFont::systemFontOfSize(12.);
    let mono = NSFont::monospacedSystemFontOfSize_weight(11.5, 0.);
    let place = |parent: &NSView, control: &NSView, x, y, w, h| {
        control.setFrame(NSRect::new(NSPoint::new(x, y), NSSize::new(w, h)));
        parent.addSubview(control);
    };
    let text = |parent: &NSView, s: &str, x, y, width, value: bool| {
        let line = NSTextField::wrappingLabelWithString(&NSString::from_str(s), mtm);
        line.setSelectable(false);
        line.setFont(Some(if value { &mono } else { &caption }));
        if !value {
            line.setTextColor(Some(&NSColor::secondaryLabelColor()));
        }
        let h = line
            .sizeThatFits(NSSize::new(width, f64::MAX))
            .height
            .ceil();
        place(parent, &line, x, y, width, h);
        h
    };

    // AppKit coordinates start at the bottom. Grow only vertically, even for long key names.
    let scope = if zh {
        "允许同一账户的其他命令访问整个保险库。"
    } else {
        "Sharing lets other commands under your account access the entire vault."
    };
    let mut y = text(&view, scope, 20., 0., WIDTH - 20., false) + 3.;
    place(&view, remember, 0., y, WIDTH, 20.);
    y += 33.;
    // Keep the accessory below NSAlert's wide-layout threshold. The password replaces a button.
    let max_details = 230. - y - 10.;
    if let Some(input) = field {
        place(&view, input, 0., y, WIDTH, 24.);
        y += 36.;
    }

    let bottom = y;
    let details = NSView::new(mtm);
    let (title, items) = request_details(request, zh);
    let mut y = 5.;
    for name in items.iter().rev() {
        y += text(&details, name, 12., y, WIDTH - 28., true) + 4.;
    }
    y += text(&details, &title, 12., y, WIDTH - 28., false) + 9.;
    let split = if zh { 65. } else { 80. };
    for (title, value) in [
        (if zh { "保险库" } else { "Vault" }, &request.vault),
        (if zh { "程序" } else { "Program" }, &request.program),
    ] {
        let h = text(&details, value, split, y, WIDTH - split - 16., true).max(16.);
        text(&details, title, 12., y + h - 16., split - 14., false);
        y += h + 5.;
    }
    y += 1.;
    let height = y.min(max_details);
    box_view.setFrame(NSRect::new(
        NSPoint::new(0., bottom),
        NSSize::new(WIDTH, height + 10.),
    ));
    let scroll = NSScrollView::new(mtm);
    place(&view, &scroll, 0., bottom + 5., WIDTH, height);
    scroll.setDrawsBackground(false);
    scroll.setHasVerticalScroller(y > height);
    details.setFrameSize(NSSize::new(scroll.contentSize().width, y));
    scroll.setDocumentView(Some(&details));
    details.scrollPoint(NSPoint::new(0., y - height));
    view.setFrameSize(NSSize::new(WIDTH, bottom + height + 10.));
    view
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
    let mtm = MainThreadMarker::new().ok_or_else(unavailable)?;
    autoreleasepool(|_| {
        let app = NSApplication::sharedApplication(mtm);
        app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
        let zh = NSLocale::preferredLanguages()
            .firstObject()
            .is_some_and(|language| {
                let lang = language.to_string();
                lang.starts_with("zh-Hans") || lang == "zh-CN"
            });
        let text = |cn: &str, en: &str| NSString::from_str(if zh { cn } else { en });
        let mut use_device = enrolled;
        let mut share = false;
        loop {
            if !local_desktop() {
                return Err(unavailable());
            }
            let alert = NSAlert::new(mtm);
            alert.setMessageText(&text("解锁 allkey", "Unlock allkey"));
            alert.setInformativeText(&text(
                "默认仅授权本次运行。",
                "Access is limited to this run by default.",
            ));
            if let Some(icon) = unlock_icon(zh) {
                unsafe { alert.setIcon(Some(&icon)) };
            }
            let field = if use_device {
                alert.addButtonWithTitle(&text("使用 Mac 验证", "Verify with Mac"));
                None
            } else {
                let input = NSSecureTextField::new(mtm);
                input.setPlaceholderString(Some(&text("输入主密码", "Master passphrase")));
                if !enrolled {
                    input.setToolTip(Some(&text(
                        "在终端运行 allkey device enroll 可启用 Mac 验证。",
                        "To set up Mac verification, run allkey device enroll in a terminal.",
                    )));
                }
                alert.addButtonWithTitle(&text("解锁并运行", "Unlock and Run"));
                Some(input)
            };
            alert
                .addButtonWithTitle(&text("取消", "Cancel"))
                .setKeyEquivalent(ns_string!("\u{1b}"));
            if use_device {
                alert.addButtonWithTitle(&text("使用主密码…", "Use Master Passphrase…"));
            }

            let title = text(
                &format!("共享此保险库 {SHARED_MINUTES} 分钟"),
                &format!("Share this vault for {SHARED_MINUTES} minutes"),
            );
            let remember =
                unsafe { NSButton::checkboxWithTitle_target_action(&title, None, None, mtm) };
            remember.setState(if share { NSControlStateValueOn } else { 0 });
            let content = accessory(mtm, request, zh, &remember, field.as_deref());
            alert.setAccessoryView(Some(&content));
            if let Some(input) = &field {
                alert.window().setInitialFirstResponder(Some(input));
            }

            let stop = RcBlock::new(move |_| {
                if Instant::now() < deadline && local_desktop() {
                    return;
                }
                if let Some(mtm) = MainThreadMarker::new() {
                    NSApplication::sharedApplication(mtm).stopModalWithCode(NSModalResponseAbort);
                }
            });
            let seconds = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(timeout)?
                .as_secs_f64();
            // A default-mode timer would not fire inside the modal event loop.
            let timer = unsafe {
                // Poll at most a second apart, with the last tick on the original deadline.
                let interval = seconds / seconds.ceil().max(1.0);
                let timer = NSTimer::timerWithTimeInterval_repeats_block(interval, true, &stop);
                NSRunLoop::mainRunLoop().addTimer_forMode(&timer, NSModalPanelRunLoopMode);
                timer
            };
            #[allow(deprecated)]
            app.activateIgnoringOtherApps(true);
            let response = alert.runModal();
            timer.invalidate();
            // Commit the dismissal before device verification or child.wait() blocks the main loop.
            unsafe {
                let _: () = msg_send![class!(CATransaction), flush];
            }
            share = remember.state() == NSControlStateValueOn;
            if use_device && response == NSAlertFirstButtonReturn + 2 {
                use_device = false;
                continue;
            }
            if response != NSAlertFirstButtonReturn || !local_desktop() {
                if let Some(field) = field {
                    field.setStringValue(ns_string!(""));
                }
                return Err(if Instant::now() >= deadline {
                    timeout()
                } else {
                    cancelled()
                });
            }
            if let Some(field) = field {
                let password = Zeroizing::new(field.stringValue().to_string());
                field.setStringValue(ns_string!(""));
                return Ok(Answer {
                    password,
                    remember: share,
                });
            }
            return device_answer(path, &request.description(), share, deadline);
        }
    })
}

#[test]
fn key_wrapping_and_counts_are_display_only() {
    let keys = ["EXAMPLE_SEARCH_KEY".to_owned(), "B".to_owned()];
    let presets = ["ai".to_owned(), "ssh".to_owned()];
    let path = Path::new("vault.age");
    let request = Request::new(path, "sh", &keys, &presets, false, false);
    let (title, items) = request_details(&request, true);
    assert_eq!(title, "请求的凭据（另有 1 项）");
    assert_eq!(
        items,
        ["EXAMPLE_\u{200b}SEARCH_\u{200b}KEY", "B", "预设 ai"]
    );
    assert!(request
        .description()
        .ends_with("EXAMPLE_SEARCH_KEY, B, preset ai (+1 more)"));
    let all = Request::new(path, "sh", &keys, &presets, true, false);
    assert_eq!(request_details(&all, false).1, ["All key-value secrets"]);
}

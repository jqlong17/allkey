use super::*;
use block2::RcBlock;
use objc2::{class, msg_send, rc::autoreleasepool, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAlert, NSAlertFirstButtonReturn, NSApplication, NSApplicationActivationPolicy,
    NSControlStateValueOn, NSModalPanelRunLoopMode, NSModalResponseAbort, NSSecureTextField,
};
use objc2_foundation::{ns_string, NSPoint, NSRect, NSRunLoop, NSSize, NSString, NSTimer};

#[link(name = "QuartzCore", kind = "framework")]
extern "C" {}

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
    status == 0 && flags & (GRAPHIC_ACCESS | REMOTE) == GRAPHIC_ACCESS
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
    let mtm = MainThreadMarker::new().ok_or_else(unavailable)?;
    autoreleasepool(|_| {
        let app = NSApplication::sharedApplication(mtm);
        app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
        let mut use_device = enrolled;
        let mut share = false;
        loop {
            let alert = NSAlert::new(mtm);
            alert.setMessageText(ns_string!("Authorize this command"));
            let mut details = format!("{description}\n\n{SCOPE_NOTE}");
            if !enrolled {
                details.push_str(
                    "\nTo set up Mac verification, run allkey device enroll in a terminal.",
                );
            }
            alert.setInformativeText(&NSString::from_str(&details));
            let field = if use_device {
                alert.addButtonWithTitle(ns_string!("Verify with Mac"));
                alert.addButtonWithTitle(ns_string!("Cancel"));
                alert.addButtonWithTitle(ns_string!("Use Master Passphrase…"));
                None
            } else {
                let input = NSSecureTextField::initWithFrame(
                    NSSecureTextField::alloc(mtm),
                    NSRect::new(NSPoint::ZERO, NSSize::new(340., 24.)),
                );
                input.setPlaceholderString(Some(ns_string!("Master passphrase")));
                alert.setAccessoryView(Some(&input));
                alert.addButtonWithTitle(ns_string!("Run"));
                alert.addButtonWithTitle(ns_string!("Cancel"));
                alert.window().setInitialFirstResponder(Some(&input));
                Some(input)
            };
            alert.setShowsSuppressionButton(true);
            let remember = alert.suppressionButton().ok_or_else(unavailable)?;
            remember.setTitle(&NSString::from_str(&format!(
                "Share this vault for {SHARED_MINUTES} minutes"
            )));
            remember.setState(if share { NSControlStateValueOn } else { 0 });

            let stop = RcBlock::new(|_| {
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
                let timer = NSTimer::timerWithTimeInterval_repeats_block(seconds, false, &stop);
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
            if response != NSAlertFirstButtonReturn {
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
            return device_answer(path, description, share, deadline);
        }
    })
}

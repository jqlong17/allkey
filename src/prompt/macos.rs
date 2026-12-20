use super::*;
use block2::RcBlock;
use objc2::{rc::autoreleasepool, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAlert, NSAlertFirstButtonReturn, NSApplication, NSApplicationActivationPolicy,
    NSControlStateValueOn, NSModalPanelRunLoopMode, NSModalResponseAbort, NSSecureTextField,
};
use objc2_foundation::{ns_string, NSPoint, NSRect, NSRunLoop, NSSize, NSString, NSTimer};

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

pub(super) fn ask(path: &Path, description: &str, deadline: Instant) -> Result<Answer> {
    if !local_desktop() {
        return Err(unavailable());
    }
    let mtm = MainThreadMarker::new().ok_or_else(unavailable)?;
    autoreleasepool(|_| {
        let app = NSApplication::sharedApplication(mtm);
        app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
        let alert = NSAlert::new(mtm);
        alert.setMessageText(ns_string!("Unlock allkey to run this command"));
        alert.setInformativeText(&NSString::from_str(description));
        let field = NSSecureTextField::initWithFrame(
            NSSecureTextField::alloc(mtm),
            NSRect::new(NSPoint::ZERO, NSSize::new(310., 24.)),
        );
        field.setPlaceholderString(Some(ns_string!("Master passphrase")));
        alert.setAccessoryView(Some(&field));
        alert.addButtonWithTitle(ns_string!("Run"));
        alert.addButtonWithTitle(ns_string!("Cancel"));
        let enrolled = device_offered(path, deadline)?;
        if enrolled {
            alert.addButtonWithTitle(ns_string!("Verify with Mac"));
        }
        alert.setShowsSuppressionButton(true);
        let remember = alert.suppressionButton().ok_or_else(unavailable)?;
        remember.setTitle(ns_string!("Unlock this vault for 8 hours"));
        remember.setState(0);
        alert.window().setInitialFirstResponder(Some(&field));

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
        let remember = remember.state() == NSControlStateValueOn;
        let answer = if enrolled && response == NSAlertFirstButtonReturn + 2 {
            field.setStringValue(ns_string!(""));
            return device_answer(path, description, remember, deadline);
        } else if response == NSAlertFirstButtonReturn {
            Ok(Answer {
                password: Zeroizing::new(field.stringValue().to_string()),
                remember,
            })
        } else if Instant::now() >= deadline {
            Err(timeout())
        } else {
            Err(cancelled())
        };
        field.setStringValue(ns_string!(""));
        answer
    })
}

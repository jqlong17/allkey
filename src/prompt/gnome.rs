use super::*;
use std::ffi::{c_char, c_int, c_void, CString};
use std::ptr::null_mut;

pub(super) fn choose_scope(description: &str, deadline: Instant) -> Result<bool> {
    let details =
        CString::new(format!("{description}\n\n{SCOPE_NOTE}")).map_err(|_| unavailable())?;
    let label = CString::new(format!("Share this vault for {SHARED_MINUTES} minutes")).unwrap();
    wait_for_prompt(deadline, move || {
        type Ptr = *mut c_void;
        type SetText = unsafe extern "C" fn(Ptr, *const c_char);
        // GCR 3 and 4 expose the same gcr-system-prompt.h and gcr-prompt.h calls.
        // Load only on GNOME and keep the library resident for GLib's registered types.
        unsafe {
            let lib = [c"libgcr-base-3.so.1", c"libgcr-4.so.4"]
                .into_iter()
                .map(|name| libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL))
                .find(|handle| !handle.is_null())
                .ok_or_else(unavailable)?;
            macro_rules! resolve {
                ($name:ident, $ty:ty) => {{
                    let addr = libc::dlsym(lib, concat!(stringify!($name), "\0").as_ptr().cast());
                    if addr.is_null() {
                        return Err(unavailable());
                    }
                    std::mem::transmute::<Ptr, $ty>(addr)
                }};
            }
            let open = resolve!(
                gcr_system_prompt_open,
                unsafe extern "C" fn(c_int, Ptr, *mut Ptr) -> Ptr
            );
            let title = resolve!(gcr_prompt_set_title, SetText);
            let message = resolve!(gcr_prompt_set_message, SetText);
            let description = resolve!(gcr_prompt_set_description, SetText);
            let choice = resolve!(gcr_prompt_set_choice_label, SetText);
            let set_checked = resolve!(
                gcr_prompt_set_choice_chosen,
                unsafe extern "C" fn(Ptr, c_int)
            );
            let confirm = resolve!(
                gcr_prompt_confirm,
                unsafe extern "C" fn(Ptr, Ptr, *mut Ptr) -> c_int
            );
            let checked = resolve!(
                gcr_prompt_get_choice_chosen,
                unsafe extern "C" fn(Ptr) -> c_int
            );
            let close = resolve!(gcr_prompt_close, unsafe extern "C" fn(Ptr));
            let unref = resolve!(g_object_unref, unsafe extern "C" fn(Ptr));

            let seconds = deadline.saturating_duration_since(Instant::now()).as_secs();
            let prompt = open(seconds.max(1) as c_int, null_mut(), null_mut());
            if prompt.is_null() {
                return Err(unavailable());
            }
            title(prompt, c"Unlock allkey".as_ptr());
            message(prompt, c"Authorize this run".as_ptr());
            description(prompt, details.as_ptr());
            choice(prompt, label.as_ptr());
            set_checked(prompt, 0);
            let reply = confirm(prompt, null_mut(), null_mut());
            let share = checked(prompt);
            close(prompt);
            unref(prompt);
            scope_from_reply(reply, share)
        }
    })
}

fn scope_from_reply(reply: c_int, checked: c_int) -> Result<bool> {
    const GCR_PROMPT_REPLY_CONTINUE: c_int = 1;
    if reply != GCR_PROMPT_REPLY_CONTINUE {
        return Err(cancelled());
    }
    Ok(checked == 1)
}

#[test]
fn sharing_requires_both_confirmation_and_an_explicit_check() {
    assert!(!scope_from_reply(1, 0).unwrap());
    assert!(scope_from_reply(1, 1).unwrap());
    assert_eq!(scope_from_reply(0, 1).unwrap_err().code, "prompt_cancelled");
    assert!(scope_from_reply(-1, 1).is_err());
}

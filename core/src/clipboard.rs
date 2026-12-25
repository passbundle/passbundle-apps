//! Copying a secret without it passing through Dart (docs/core.md, "Memory"):
//! the core puts it on the clipboard, marked to stay out of clipboard history
//! and off the person's other devices where the OS has a way (Windows:
//! history, cloud clipboard, and clipboard monitors; macOS: the concealed type
//! clipboard managers respect, and only on this Mac, never Universal
//! Clipboard), and clears it after 30 seconds if it's still there. Phones
//! copy through the app's own native piece instead (docs/phones.md,
//! "Copying").

#[cfg(not(phone))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(phone))]
use std::sync::{mpsc, Mutex};
use std::time::Duration;

#[cfg(not(phone))]
use arboard::Clipboard;
#[cfg(not(phone))]
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const CLEAR_AFTER: Duration = Duration::from_secs(30);

// One clipboard for the process: on Linux the copying process serves the
// contents, so it must stay alive.
#[cfg(not(phone))]
static CLIPBOARD: Mutex<Option<Clipboard>> = Mutex::new(None);
// Each copy's number; a later copy cancels an earlier one's clearing.
#[cfg(not(phone))]
static GENERATION: AtomicU64 = AtomicU64::new(0);
// Ends the wait before the latest copy's clearing (`clear_now`).
#[cfg(not(phone))]
static SOONER: Mutex<Option<mpsc::Sender<()>>> = Mutex::new(None);

/// Copying a secret on a Mac. arboard can't keep it on this Mac: that's an
/// option of preparing the pasteboard, which lasts until the pasteboard is
/// next prepared or cleared (AppKit's NSPasteboard.h), and arboard clears it
/// before every write. So this prepares it and writes what arboard would, in
/// arboard's order: the text, then the concealed type.
///
/// Nothing here is `unsafe`: objc2-app-kit has these calls as safe ones.
/// Apple doesn't say that NSPasteboard is only for the main thread, or that
/// several threads may use it at once. Copies come from whichever thread the
/// app calls on, and clearing has its own, so each takes `CLIPBOARD`'s lock
/// (`with_clipboard`), and each asks for the pasteboard itself: no
/// NSPasteboard of ours goes to another thread. (arboard keeps one, and says
/// that's fine: it's `Send` and `Sync`.) What Flutter copies doesn't take
/// the lock.
#[cfg(target_os = "macos")]
mod mac {
    use objc2::rc::autoreleasepool;
    use objc2::runtime::{NSObjectProtocol, ProtocolObject};
    use objc2::sel;
    use objc2_app_kit::{NSPasteboard, NSPasteboardContentsOptions};
    use objc2_foundation::{ns_string, NSArray, NSString};

    use crate::error::{Error, Result};

    /// Puts a secret on `pasteboard`, marked concealed, for this Mac only, or
    /// not at all.
    pub fn copy_secret(pasteboard: &NSPasteboard, text: &str) -> Result<()> {
        // AppKit's own copies of the text go when this ends, not whenever
        // the thread does.
        autoreleasepool(|_| {
            if !pasteboard.respondsToSelector(sel!(prepareForNewContentsWithOptions:)) {
                return Err(Error::Clipboard);
            }
            // Preparing it raises the count of its changes, and answers it.
            let before = pasteboard.changeCount();
            let prepared = pasteboard
                .prepareForNewContentsWithOptions(NSPasteboardContentsOptions::CurrentHostOnly);
            if prepared <= before {
                return Err(Error::Clipboard);
            }
            let text = ProtocolObject::from_retained(NSString::from_str(text));
            if !pasteboard.writeObjects(&NSArray::from_retained_slice(&[text])) {
                return Err(Error::Clipboard);
            }
            pasteboard
                .setString_forType(ns_string!(""), ns_string!("org.nspasteboard.ConcealedType"));
            Ok(())
        })
    }
}

#[cfg(not(phone))]
fn with_clipboard<T, E>(f: impl FnOnce(&mut Clipboard) -> std::result::Result<T, E>) -> Result<T> {
    let mut guard = CLIPBOARD.lock().map_err(|_| Error::Clipboard)?;
    if guard.is_none() {
        *guard = Some(Clipboard::new().map_err(|_| Error::Clipboard)?);
    }
    f(guard.as_mut().expect("just made")).map_err(|_| Error::Clipboard)
}

/// Copies a secret, and clears it after `clear_after` if nothing replaced it.
#[cfg(not(phone))]
pub fn copy_secret(text: &str, clear_after: Duration) -> Result<()> {
    // arboard found the general pasteboard, so it's there to ask for.
    #[cfg(target_os = "macos")]
    with_clipboard(|_| mac::copy_secret(&objc2_app_kit::NSPasteboard::generalPasteboard(), text))?;
    #[cfg(not(target_os = "macos"))]
    with_clipboard(|c| {
        let set = c.set();
        #[cfg(target_os = "windows")]
        let set = {
            use arboard::SetExtWindows;
            set.exclude_from_history()
                .exclude_from_cloud()
                .exclude_from_monitoring()
        };
        set.text(text)
    })?;
    let mine = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    let copied = Zeroizing::new(text.to_owned());
    let (sooner, wait) = mpsc::channel();
    if let Ok(mut latest) = SOONER.lock() {
        *latest = Some(sooner);
    }
    std::thread::spawn(move || {
        let _ = wait.recv_timeout(clear_after);
        if GENERATION.load(Ordering::SeqCst) != mine {
            return;
        }
        // Only if it's still what we put there: never clear something the person copied since.
        let _ = with_clipboard(|c| {
            let now = Zeroizing::new(c.get_text().unwrap_or_default());
            if *now == *copied {
                c.clear()
            } else {
                Ok(())
            }
        });
    });
    Ok(())
}

/// Clears the secret copied last now, if it's still on the clipboard,
/// instead of when its time is up: what it was copied from is gone. Phones
/// do it in the app's native piece.
pub fn clear_now() {
    #[cfg(not(phone))]
    if let Some(sooner) = SOONER.lock().ok().and_then(|mut latest| latest.take()) {
        let _ = sooner.send(());
    }
}

/// Copies something that isn't secret (a username, a website).
#[cfg(not(phone))]
pub fn copy_text(text: &str) -> Result<()> {
    GENERATION.fetch_add(1, Ordering::SeqCst);
    with_clipboard(|c| c.set_text(text))
}

#[cfg(phone)]
pub fn copy_secret(_text: &str, _clear_after: Duration) -> Result<()> {
    Err(Error::Refused("copying isn't built for phones yet"))
}

#[cfg(phone)]
pub fn copy_text(_text: &str) -> Result<()> {
    Err(Error::Refused("copying isn't built for phones yet"))
}

#[cfg(all(test, not(phone)))]
mod tests {
    use super::*;

    /// Uses the real clipboard, so it runs only where PB_TEST_CLIPBOARD is set
    /// (CI's macOS and Windows machines), never on someone's own computer.
    #[test]
    fn clears_a_secret_later_but_never_what_was_copied_since() {
        if std::env::var_os("PB_TEST_CLIPBOARD").is_none() {
            eprintln!("PB_TEST_CLIPBOARD isn't set; skipping the clipboard test.");
            return;
        }
        let read = || with_clipboard(|c| c.get_text()).unwrap_or_default();
        copy_secret("not-a-real-password-1", Duration::from_millis(500)).unwrap();
        assert_eq!(read(), "not-a-real-password-1");
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(read(), "", "cleared after the delay");

        copy_secret("not-a-real-password-2", Duration::from_millis(500)).unwrap();
        copy_text("ana@example.test").unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(read(), "ana@example.test", "what was copied since stays");

        copy_secret("not-a-real-password-3", Duration::from_secs(60)).unwrap();
        clear_now();
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(read(), "", "cleared as soon as it's asked");
        copy_secret("not-a-real-password-4", Duration::from_secs(60)).unwrap();
        copy_text("ben@example.test").unwrap();
        clear_now();
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(
            read(),
            "ben@example.test",
            "and never what was copied since"
        );
    }

    /// What a secret's copy puts on a pasteboard: one of this test's own,
    /// with a name nobody else has, never the general one, so it runs
    /// anywhere. Nothing AppKit gives back says the pasteboard is for this
    /// Mac only (its types and counts are the same without the option), so
    /// this can't show that, or Universal Clipboard leaving it alone, which
    /// takes two devices. It does show that nothing cleared or prepared the
    /// pasteboard again after it was prepared, which is what ends the option.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_secret_on_a_mac_is_concealed_text_on_a_pasteboard_prepared_once() {
        use objc2::{msg_send, rc::Retained};
        use objc2_app_kit::{NSPasteboard, NSPasteboardTypeString};
        use objc2_foundation::{ns_string, NSString};

        struct Own(Retained<NSPasteboard>);
        impl Drop for Own {
            fn drop(&mut self) {
                // SAFETY: `releaseGlobally` takes and answers nothing, and
                // this pasteboard isn't used after it. objc2-app-kit
                // doesn't have it.
                let () = unsafe { msg_send![&self.0, releaseGlobally] };
            }
        }
        let own = Own(NSPasteboard::pasteboardWithUniqueName());
        let read = |kind: &NSString| own.0.stringForType(kind).map(|s| s.to_string());
        // SAFETY: a constant AppKit sets before anything can read it.
        let string = unsafe { NSPasteboardTypeString };
        // The second takes the place of the first.
        for text in ["not-a-real-password-3", "not-a-real-password-4"] {
            let before = own.0.changeCount();
            mac::copy_secret(&own.0, text).unwrap();
            assert_eq!(own.0.changeCount(), before + 1);
            assert_eq!(read(string).as_deref(), Some(text));
            let concealed = read(ns_string!("org.nspasteboard.ConcealedType"));
            assert_eq!(concealed.as_deref(), Some(""));
        }
    }
}

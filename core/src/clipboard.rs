//! Copying a secret without it passing through Dart (docs/core.md, "Memory"):
//! the core puts it on the clipboard, marked to stay out of clipboard history
//! and off the person's other devices where the OS has a way (Windows:
//! history, cloud clipboard, and clipboard monitors; macOS: the concealed type
//! clipboard managers respect, and only on this Mac, never Universal
//! Clipboard; Linux: KDE's mark for a password, whose history would put it
//! back once it's cleared), and clears it after 30 seconds if it's still
//! there. Phones copy through the app's own native piece instead
//! (docs/phones.md, "Copying").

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
// The latest copy's clearing: a word ends its wait (`clear_now`), and the
// other end closes once it's done (`clear_before_ending`).
#[cfg(not(phone))]
type Clearing = (mpsc::Sender<()>, mpsc::Receiver<()>);
#[cfg(not(phone))]
static SOONER: Mutex<Option<Clearing>> = Mutex::new(None);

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

/// Whether the clipboard holds `text`, read apart from `CLIPBOARD`'s lock.
#[cfg(target_os = "linux")]
fn holds(text: &str) -> bool {
    let read = Clipboard::new().and_then(|mut c| c.get_text());
    *Zeroizing::new(read.unwrap_or_default()) == *text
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
        #[cfg(target_os = "linux")]
        let set = {
            use arboard::SetExtLinux;
            set.exclude_from_history()
        };
        set.text(text)
    })?;
    let mine = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    let copied = Zeroizing::new(text.to_owned());
    let (sooner, wait) = mpsc::channel();
    let (done, cleared) = mpsc::channel();
    if let Ok(mut latest) = SOONER.lock() {
        *latest = Some((sooner, cleared));
    }
    std::thread::spawn(move || {
        // Closes as this thread ends, whichever way it does.
        let _done = done;
        let _ = wait.recv_timeout(clear_after);
        if GENERATION.load(Ordering::SeqCst) != mine {
            return;
        }
        // On Wayland, reading waits for the program that copied last, however
        // long that takes, so first without the lock that the next copy needs.
        #[cfg(target_os = "linux")]
        if !holds(&copied) || GENERATION.load(Ordering::SeqCst) != mine {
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
    if let Ok(latest) = SOONER.lock() {
        if let Some((sooner, _)) = latest.as_ref() {
            let _ = sooner.send(());
        }
    }
}

/// The app is about to end, and with it what clears the clipboard later: the
/// secret copied last is cleared now, as in `clear_now`, and this waits until
/// that's done, for `at_most` even if another program holds the clipboard.
pub fn clear_before_ending(at_most: Duration) {
    #[cfg(phone)]
    let _ = at_most;
    #[cfg(not(phone))]
    if let Some((sooner, cleared)) = SOONER.lock().ok().and_then(|mut latest| latest.take()) {
        let _ = sooner.send(());
        let _ = cleared.recv_timeout(at_most);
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

    /// KDE's mark beside what's on the clipboard, if it's there, as another
    /// program finds it: arboard only reads text.
    #[cfg(target_os = "linux")]
    fn kde_mark() -> Option<String> {
        use x11rb::connection::Connection;
        use x11rb::protocol::xproto::{AtomEnum, ConnectionExt, CreateWindowAux, WindowClass};
        use x11rb::protocol::Event;
        let (conn, screen) = x11rb::connect(None).unwrap();
        let atom = |name: &str| {
            let asked = conn.intern_atom(false, name.as_bytes()).unwrap();
            asked.reply().unwrap().atom
        };
        let (clipboard, mark) = (atom("CLIPBOARD"), atom("x-kde-passwordManagerHint"));
        let window = conn.generate_id().unwrap();
        let (root, kind) = (conn.setup().roots[screen].root, WindowClass::INPUT_ONLY);
        let looks = CreateWindowAux::new();
        conn.create_window(0, window, root, 0, 0, 1, 1, 0, kind, 0, &looks)
            .unwrap();
        conn.convert_selection(window, clipboard, mark, mark, x11rb::CURRENT_TIME)
            .unwrap();
        conn.flush().unwrap();
        loop {
            if let Event::SelectionNotify(answer) = conn.wait_for_event().unwrap() {
                if answer.property == x11rb::NONE {
                    return None;
                }
                let value = conn.get_property(false, window, mark, AtomEnum::ANY, 0, 1024);
                return Some(String::from_utf8(value.unwrap().reply().unwrap().value).unwrap());
            }
        }
    }

    /// Uses the real clipboard, so it runs only where PB_TEST_CLIPBOARD is set
    /// (CI's machines, Linux on a virtual display), never on someone's own
    /// computer.
    #[test]
    fn clears_a_secret_later_but_never_what_was_copied_since() {
        if std::env::var_os("PB_TEST_CLIPBOARD").is_none() {
            eprintln!("PB_TEST_CLIPBOARD isn't set; skipping the clipboard test.");
            return;
        }
        let read = || with_clipboard(|c| c.get_text()).unwrap_or_default();
        copy_secret("not-a-real-password-1", Duration::from_millis(500)).unwrap();
        assert_eq!(read(), "not-a-real-password-1");
        #[cfg(target_os = "linux")]
        assert_eq!(kde_mark().as_deref(), Some("secret"), "marked for KDE");
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(read(), "", "cleared after the delay");

        copy_secret("not-a-real-password-2", Duration::from_millis(500)).unwrap();
        copy_text("ana@example.test").unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(kde_mark(), None, "an ordinary copy has no mark");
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

        // The app ending: gone by the time it may end, not a while after.
        let ending = || {
            let start = std::time::Instant::now();
            clear_before_ending(Duration::from_secs(1));
            start.elapsed()
        };
        copy_secret("not-a-real-password-5", Duration::from_secs(60)).unwrap();
        assert!(ending() < Duration::from_secs(1));
        assert_eq!(read(), "", "cleared before the app ends");
        // Asked to clear just before: still waited for.
        copy_secret("not-a-real-password-6", Duration::from_secs(60)).unwrap();
        clear_now();
        ending();
        assert_eq!(read(), "", "cleared before the app ends");
        copy_secret("not-a-real-password-7", Duration::from_secs(60)).unwrap();
        copy_text("cy@example.test").unwrap();
        ending();
        assert_eq!(read(), "cy@example.test", "what was copied since stays");
        // Nothing of ours there: nothing to wait for.
        assert!(ending() < Duration::from_millis(100));
        // The clipboard doesn't answer: a second, and no longer.
        copy_secret("not-a-real-password-8", Duration::from_secs(60)).unwrap();
        let held = CLIPBOARD.lock().unwrap();
        let took = ending();
        drop(held);
        let second = Duration::from_secs(1);
        assert!(took >= second && took < second * 3 / 2, "{took:?}");
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(read(), "", "and it's still cleared once that's over");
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

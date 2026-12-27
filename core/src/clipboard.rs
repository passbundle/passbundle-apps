//! Copying a secret without it passing through Dart (docs/core.md, "Memory"):
//! the core puts it on the clipboard, marked to stay out of clipboard history
//! and off the person's other devices where the OS has a way (Windows:
//! history, cloud clipboard, and clipboard monitors; macOS: the concealed type
//! clipboard managers respect, and only on this Mac, never Universal
//! Clipboard; Linux: KDE's mark for a password, whose history would put it
//! back once it's cleared), and clears it after 30 seconds if it's still
//! there. On Windows a program can keep every other off the clipboard for a
//! while: then it's cleared as soon as that ends. Phones copy through the
//! app's own native piece instead (docs/phones.md, "Copying").

#[cfg(not(phone))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(phone))]
use std::sync::{mpsc, Mutex};
use std::time::Duration;
#[cfg(not(phone))]
use std::time::Instant;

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
// Each copy's number; a later copy cancels an earlier one's clearing. It
// changes only under `CLIPBOARD`'s lock, as what's copied does.
#[cfg(not(phone))]
static GENERATION: AtomicU64 = AtomicU64::new(0);
// The latest copy's clearing: a word ends its wait (`clear_now`), and the
// other end closes once it's done (`clear_before_ending`). Another copy takes
// this one's place, which ends its thread.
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

/// Whether PassBundle has copied something since its copy number `mine`.
#[cfg(not(phone))]
fn replaced(mine: u64) -> bool {
    GENERATION.load(Ordering::SeqCst) != mine
}

/// Clears `copied`, our copy number `mine`, if it's still on the clipboard:
/// never something copied since. `false` while another program holds the
/// clipboard, so that nobody can tell. Only Windows has that.
#[cfg(all(not(phone), not(target_os = "windows")))]
fn clear_if_still(mine: u64, copied: &str) -> bool {
    // On Wayland, reading waits for the program that copied last, however
    // long that takes, so first without the lock that the next copy needs.
    #[cfg(target_os = "linux")]
    if replaced(mine) || !holds(copied) {
        return true;
    }
    let _ = with_clipboard(|c| {
        let now = Zeroizing::new(c.get_text().unwrap_or_default());
        if !replaced(mine) && *now == *copied {
            c.clear()
        } else {
            Ok(())
        }
    });
    true
}

/// As above. The look and the clearing are in one opening of the clipboard,
/// which arboard's aren't, so nothing copied in between is cleared. What
/// makes opening it fail is another program that has it open (Microsoft's
/// page on OpenClipboard).
#[cfg(target_os = "windows")]
fn clear_if_still(mine: u64, copied: &str) -> bool {
    use clipboard_win::raw;
    with_clipboard(|_| {
        if replaced(mine) {
            return Ok(true);
        }
        let Ok(_open) = clipboard_win::Clipboard::new() else {
            return Ok::<_, ()>(false);
        };
        let mut now = Zeroizing::new(Vec::new());
        if raw::get_string(&mut now).is_ok() && now.as_slice() == copied.as_bytes() {
            let _ = raw::empty();
        }
        Ok(true)
    })
    .unwrap_or(true)
}

/// Runs `clear` until it says it's done: again every 50 ms for a second, then
/// once a second. A word from `wait` is a new start: again at once, and every
/// 50 ms. Another copy closes `wait`, and that's the end of it.
#[cfg(not(phone))]
fn until_done(wait: &mpsc::Receiver<()>, clear: impl Fn() -> bool) {
    const SECOND: Duration = Duration::from_secs(1);
    let mut start = Instant::now();
    while !clear() {
        let soon = start.elapsed() < SECOND;
        match wait.recv_timeout(if soon { SECOND / 20 } else { SECOND }) {
            Ok(()) => start = Instant::now(),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// Copies a secret, and clears it after `clear_after` if nothing replaced it.
#[cfg(not(phone))]
pub fn copy_secret(text: &str, clear_after: Duration) -> Result<()> {
    // arboard found the general pasteboard, so it's there to ask for.
    #[cfg(target_os = "macos")]
    let mine = with_clipboard(|_| {
        mac::copy_secret(&objc2_app_kit::NSPasteboard::generalPasteboard(), text)?;
        Ok::<_, Error>(GENERATION.fetch_add(1, Ordering::SeqCst) + 1)
    })?;
    #[cfg(not(target_os = "macos"))]
    let mine = with_clipboard(|c| {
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
        set.text(text)?;
        Ok::<_, arboard::Error>(GENERATION.fetch_add(1, Ordering::SeqCst) + 1)
    })?;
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
        until_done(&wait, || clear_if_still(mine, &copied));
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
/// that's done, but for `at_most`. If another program holds the clipboard for
/// longer than that, the secret stays on it.
pub fn clear_before_ending(at_most: Duration) {
    #[cfg(phone)]
    let _ = at_most;
    #[cfg(not(phone))]
    if let Ok(latest) = SOONER.lock() {
        if let Some((sooner, cleared)) = latest.as_ref() {
            let _ = sooner.send(());
            let _ = cleared.recv_timeout(at_most);
        }
    }
}

/// Copies something that isn't secret (a username, a website).
#[cfg(not(phone))]
pub fn copy_text(text: &str) -> Result<()> {
    with_clipboard(|c| {
        // If this fails, a secret copied before is still there, and still to
        // be cleared.
        c.set_text(text)?;
        GENERATION.fetch_add(1, Ordering::SeqCst);
        Ok::<_, arboard::Error>(())
    })?;
    if let Ok(mut latest) = SOONER.lock() {
        *latest = None;
    }
    Ok(())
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

    /// The real clipboard is for one test at a time.
    static REAL: Mutex<()> = Mutex::new(());

    /// The clipboard as Windows has it while another program holds it, made
    /// up, so this runs everywhere.
    #[test]
    fn a_held_clipboard_is_tried_again_until_it_is_free() {
        use std::sync::Arc;
        let ms = Duration::from_millis;
        let (word, wait) = mpsc::channel();
        // `clear` answers "held" this many times, then "done".
        let held = |times: u64| {
            let (tries, start) = (AtomicU64::new(0), Instant::now());
            until_done(&wait, || tries.fetch_add(1, Ordering::SeqCst) == times);
            (tries.load(Ordering::SeqCst), start.elapsed())
        };
        assert_eq!(held(0).0, 1, "free: once");
        let (tries, took) = held(3);
        assert_eq!(tries, 4, "and never again once it's done");
        assert!(took >= ms(150) && took < ms(2000), "{took:?}");

        // Held on and on: not so often after a second, until a word, and not
        // at all once there's another copy.
        let tries = Arc::new(AtomicU64::new(0));
        let count = tries.clone();
        let thread = std::thread::spawn(move || {
            until_done(&wait, || {
                count.fetch_add(1, Ordering::SeqCst);
                false
            });
        });
        std::thread::sleep(ms(3200));
        let so_far = tries.load(Ordering::SeqCst);
        assert!((4..=24).contains(&so_far), "{so_far} times in 3.2 s");
        word.send(()).unwrap();
        std::thread::sleep(ms(500));
        let quickly = tries.load(Ordering::SeqCst) - so_far;
        assert!((3..=12).contains(&quickly), "{quickly} times in 0.5 s");
        let start = Instant::now();
        drop(word);
        thread.join().unwrap();
        assert!(start.elapsed() < ms(500), "it doesn't wait on");
    }

    /// Another program's window that holds Windows's clipboard for `time`
    /// (OpenClipboard without a window lets others in), and maybe copies
    /// something itself just before it lets go. Holding by the time this
    /// returns.
    #[cfg(target_os = "windows")]
    fn hold(time: Duration, copies: Option<&'static str>) -> std::thread::JoinHandle<()> {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, HWND_MESSAGE,
        };
        let (holds, ready) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
            let none = std::ptr::null_mut();
            // SAFETY: a class Windows has, a name that lives past the call,
            // and no menu, module, or parameter.
            let window = unsafe {
                CreateWindowExW(
                    0,
                    class.as_ptr(),
                    std::ptr::null(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    none,
                    none,
                    std::ptr::null(),
                )
            };
            assert!(!window.is_null());
            // Windows itself may be looking at what was just copied.
            let open = (0..100).find_map(|_| {
                std::thread::sleep(Duration::from_millis(5));
                clipboard_win::Clipboard::new_for(window).ok()
            });
            assert!(open.is_some());
            holds.send(()).unwrap();
            std::thread::sleep(time);
            if let Some(text) = copies {
                clipboard_win::raw::set_string(text).unwrap();
            }
            drop(open);
            // SAFETY: this thread's own window, not used after.
            unsafe { DestroyWindow(window) };
        });
        ready.recv().unwrap();
        thread
    }

    /// Uses the real clipboard, so only where PB_TEST_CLIPBOARD is set (below).
    #[cfg(target_os = "windows")]
    #[test]
    fn a_secret_is_cleared_once_another_program_lets_go_of_the_clipboard() {
        if std::env::var_os("PB_TEST_CLIPBOARD").is_none() {
            eprintln!("PB_TEST_CLIPBOARD isn't set; skipping the held clipboard test.");
            return;
        }
        let _only = REAL.lock().unwrap_or_else(|e| e.into_inner());
        let ms = Duration::from_millis;
        let later = Duration::from_secs(60);
        let read = || with_clipboard(|c| c.get_text()).unwrap_or_default();
        let ending = || {
            let start = Instant::now();
            clear_before_ending(Duration::from_secs(1));
            start.elapsed()
        };

        // Its time is up, or its item is gone (`clear_now`), while the
        // clipboard is held.
        for (time, name) in [(500, "half a second"), (5000, "five seconds")] {
            copy_secret("not-a-real-password-11", ms(200)).unwrap();
            let held = hold(ms(time), None);
            held.join().unwrap();
            std::thread::sleep(ms(1500));
            assert_eq!(read(), "", "its time was up: held for {name}");
            copy_secret("not-a-real-password-12", later).unwrap();
            let held = hold(ms(time), None);
            clear_now();
            held.join().unwrap();
            std::thread::sleep(ms(1500));
            assert_eq!(read(), "", "its item is gone: held for {name}");
        }

        // The app closes: cleared if the clipboard is free within the second,
        // and it closes either way.
        copy_secret("not-a-real-password-13", later).unwrap();
        let held = hold(ms(500), None);
        let took = ending();
        assert!(took >= ms(400) && took < ms(1000), "{took:?}");
        assert_eq!(read(), "", "closed: held for half a second");
        held.join().unwrap();
        copy_secret("not-a-real-password-14", later).unwrap();
        let held = hold(ms(5000), None);
        let took = ending();
        assert!(took >= ms(1000) && took < ms(1500), "{took:?}");
        held.join().unwrap();
        // This process goes on, unlike the app.
        std::thread::sleep(ms(1500));
        assert_eq!(read(), "", "and it's still tried for as long as we run");

        // What another program copies as it lets go stays.
        copy_secret("not-a-real-password-15", later).unwrap();
        let held = hold(ms(500), Some("dee@example.test"));
        clear_now();
        held.join().unwrap();
        std::thread::sleep(ms(1500));
        assert_eq!(read(), "dee@example.test", "copied since");
        // An ordinary copy that fails while it's held calls nothing off.
        copy_secret("not-a-real-password-16", ms(200)).unwrap();
        let held = hold(ms(500), None);
        assert!(copy_text("eli@example.test").is_err());
        held.join().unwrap();
        std::thread::sleep(ms(1500));
        assert_eq!(read(), "", "the copy after it failed");
        // Our next copy has its own time, however long the last one's took.
        copy_secret("not-a-real-password-17", later).unwrap();
        let held = hold(ms(500), None);
        clear_now();
        held.join().unwrap();
        copy_secret("not-a-real-password-17", later).unwrap();
        std::thread::sleep(ms(1500));
        assert_eq!(
            read(),
            "not-a-real-password-17",
            "the same one, copied anew"
        );
        clear_before_ending(Duration::from_secs(1));
        assert_eq!(read(), "");
    }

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
        let _only = REAL.lock().unwrap_or_else(|e| e.into_inner());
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

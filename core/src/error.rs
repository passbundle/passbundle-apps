//! What can go wrong, in the words the apps show as they are (docs/core.md,
//! "What the apps say when something goes wrong"): plain words and what to
//! do next. Never a library's own text (io, TLS, JSON), a status number on
//! its own, or a server's answer quoted back.

use std::fmt;

use crate::net;

/// Why a server couldn't be reached (`Error::Network`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreached {
    /// Its name led nowhere: this device is offline, or the address is wrong.
    NotFound,
    /// Nothing answered there, or the connection dropped.
    NoAnswer,
    /// It didn't answer in time.
    TimedOut,
    /// Its certificate isn't one this device trusts, so nothing was sent.
    Certificate,
}

/// A server address that can't be used (`Error::BadAddress`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadAddress {
    /// Nothing typed.
    Empty,
    /// Plain HTTP to another computer: only HTTPS goes beyond this one.
    NotHttps,
    /// Not a web address at all.
    NotAnAddress,
}

/// Why a server won't make an account (`Error::NoNewAccounts`), as it says
/// with its refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoNewAccounts {
    /// It takes no new accounts.
    Closed,
    /// It takes them from some addresses, and this isn't one.
    Address,
}

/// A security key that asks for its PIN (`Error::KeyPin`;
/// security_key/client_pin.rs): the app shows the PIN's field, with the
/// tries left when the key said, and sends what's typed with the next try.
/// Never the PIN itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPin {
    /// It asks for its PIN: the first time, nothing wrong yet.
    Asks { left: Option<u32> },
    /// That wasn't its PIN.
    Wrong { left: Option<u32> },
    /// One try left, and the person didn't say to use it: nothing was sent.
    LastTry,
    /// After 3 wrong PINs in a row, the key wants unplugging (or taking away
    /// from the phone) before the next.
    FreshStart,
    /// Fewer than 4 characters: no key's PIN. Nothing was sent.
    TooShort,
    /// More than 63 bytes: no key's PIN. Nothing was sent.
    TooLong,
    /// Ends in a zero byte: no key's PIN. Nothing was sent.
    NotAPin,
}

impl KeyPin {
    /// What it is, for the app: `asks`, `wrong`, `lastTry`, `freshStart`, or
    /// `notAPin` (anything that can't be a PIN).
    pub fn why(&self) -> &'static str {
        match self {
            KeyPin::Asks { .. } => "asks",
            KeyPin::Wrong { .. } => "wrong",
            KeyPin::LastTry => "lastTry",
            KeyPin::FreshStart => "freshStart",
            KeyPin::TooShort | KeyPin::TooLong | KeyPin::NotAPin => "notAPin",
        }
    }

    /// The tries the key has left, when it said.
    pub fn left(&self) -> Option<u32> {
        match self {
            KeyPin::Asks { left } | KeyPin::Wrong { left } => *left,
            KeyPin::LastTry => Some(1),
            _ => None,
        }
    }
}

/// What the app says before the key's last PIN try (`KeyPin::LastTry`).
pub const LAST_TRY: &str = "This security key has 1 PIN try left. If the next PIN is wrong too, the key locks, and only resetting it with the app from its maker unlocks it, which erases everything on it.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The master password didn't open the user key.
    WrongPassword,
    /// Signing in: the server didn't take the email and master password
    /// together. Said the same whether or not there's an account with that
    /// email, as the server answers the same, so it never tells anyone
    /// which emails have accounts.
    WrongSignIn,
    /// The item asks for the master password before its secrets are used
    /// (docs/core.md, "Asking for the master password again").
    MasterPasswordFirst,
    /// Two-step login's code wasn't right, or has expired.
    WrongCode,
    /// The server asked for KDF settings outside the bounds in docs/core.md.
    WeakKdf(&'static str),
    /// The server's answer is larger than the app takes: the `vault`
    /// (server.rs, `MAX_VAULT`), or anything else (`MAX_ANSWER`). The server
    /// was reached and may have done what it was asked, so it's not
    /// `offline`.
    TooBig { vault: bool },
    /// An encrypted value the core won't open, or something it won't do,
    /// and why.
    Refused(&'static str),
    /// Made by a newer app: a key or format this version doesn't know.
    NewerApp,
    /// Something that should open doesn't: a wrong length, bad padding, not UTF-8.
    Damaged(&'static str),
    /// Data that isn't what the server sends.
    Malformed(String),
    /// A one-time code secret the core can't use, and why.
    Totp(&'static str),
    /// The server couldn't be reached: its name (and port), and why.
    Network { host: String, why: Unreached },
    /// A proxy this device's settings name that PassBundle can't use, so
    /// nothing was looked up or sent (net.rs, `Proxying`): a SOCKS proxy,
    /// or a setting it can't read. The setting's name, never its value,
    /// which may hold the proxy's password.
    Proxy { setting: &'static str, socks: bool },
    /// The server answered with a redirect, which PassBundle never follows
    /// (net.rs): its name (and port).
    Redirected(String),
    /// The server answered with an error, in its words.
    Server(String),
    /// The server refused a request of many items because of these, by their
    /// place in it, with its reason for each. Never an item's name
    /// (app/transfer.rs, `import_refusal`).
    NotTaken(Vec<(usize, String)>),
    /// A recovery refusal, already a complete sentence.
    Recovery(String),
    /// A recovery request made with a session the server has ended.
    RecoverySessionEnded,
    /// The server answered with an error status, and no words of its own.
    Status(u16),
    /// The server says to slow down (429).
    TooManyTries,
    /// A server address that can't be used, and why (signing in, making an
    /// account, checking a server).
    BadAddress(BadAddress),
    /// Signing in, making an account, or checking a server: something
    /// answers at the address, but not as a PassBundle server does (a web
    /// page, a missing page, an answer that isn't the server's). Its name.
    NotAServer(String),
    /// The same, for an address that redirects to another HTTPS address,
    /// which is never followed: its name, and that address (`https://` and
    /// its host, as server.rs's `moved_to` cleans it), for the person to
    /// enter instead.
    Moved { host: String, to: String },
    /// Signed out: the session ended and needs the master password again.
    SignedOut,
    /// The desktop agent isn't running here (or isn't installed).
    NoAgent,
    /// The desktop agent stopped answering partway.
    AgentStopped,
    /// The clipboard couldn't be used.
    Clipboard,
    /// What PassBundle keeps on this device couldn't be written: `full`
    /// when the device is out of space.
    Disk { full: bool },
    /// This device doesn't have the memory free for Argon2id (kdf.rs,
    /// `reserve`). Said before the password or PIN is used, so it's never a
    /// wrong one, and nothing is counted, removed, or sent.
    NoMemory,
    /// The password (and any email code) checked out, but a rule requires
    /// two-step login of them (an authenticator app, a security key or
    /// passkey, or Duo) and they haven't set it up: the server gave a setup
    /// session the web vault uses, not a sign-in. Who requires it, and the
    /// web vault's address. See DESIGN.md, "Two-step login for admins".
    SetUpTwoStepFirst {
        required_by: Vec<String>,
        web_vault: String,
    },
    /// Approving a sign-in asks for biometrics or the master password
    /// first, and they weren't given just now (docs/core.md, "Approving a
    /// sign-in").
    ConfirmFirst,
    /// Making an account got as far as the server (`sure`: it said so;
    /// otherwise the connection dropped after the account was sent), then
    /// signing in to it didn't work, and why: sign in, rather than make it
    /// again.
    AccountMade { sure: bool, why: Box<Error> },
    /// Making an account: the server takes no new accounts, or none for
    /// this address, and said which. The sign-in screen says it in the web
    /// vault's words (docs/core.md, "Making an account").
    NoNewAccounts(NoNewAccounts),
    /// Adding an account to a device that has the most it keeps
    /// (accounts.rs, `MOST`).
    TooManyAccounts,
    /// The same, where local vaults are among them: accounts and local
    /// vaults count together (DESIGN.md in the meta repo, "Beside
    /// accounts").
    TooManyAccountsAndVaults,
    /// Adding an account that's on this device already under another
    /// email or server: the server says it's the same account (its id).
    AlreadyHere,
    /// Two-step login's second step couldn't go on, in a sentence the app
    /// shows as it is: a security key that wasn't touched or holds none of
    /// the account's credentials, a Duo answer for another sign-in, a code
    /// that isn't a YubiKey's (two_step.rs, security_key).
    TwoStep(&'static str),
    /// Asking again before a passkey sign-in: a site the person typed isn't
    /// one, or there are none or too many, in the words to show
    /// (passkey_ask_again.rs).
    PasskeySites(String),
    /// Two-step login with a security key: the key asks for its PIN, or
    /// didn't take the one sent (security_key/client_pin.rs).
    KeyPin(KeyPin),
    /// An import's request failed, or its answer was lost, and so did the
    /// sync that says which items arrived, and why. Nothing more is sent
    /// until a sync does (app/transfer.rs, `save_import`).
    ImportUnsure { why: Box<Error> },
    /// The person stopped a file's upload. The apps show nothing for it.
    Canceled,
    /// Unlocking with a PIN: that wasn't the PIN, and how many tries are
    /// left before the PIN is removed (pin.rs). Never the PIN itself.
    WrongPin { left: u32 },
    /// The last wrong PIN allowed in a row: the PIN was removed, and the
    /// master password is needed.
    PinTurnedOff,
    /// There's no PIN to unlock with: it's off, or it was removed (the
    /// account's keys changed, the organization doesn't allow one, the
    /// device no longer opens what it kept).
    NoPin,
    /// Single sign-on couldn't go on, in a sentence the app shows as it is:
    /// an identifier that isn't an organization's, a canceled browser, an
    /// answer for another sign-in (sso.rs).
    Sso(&'static str),
    /// A password sign-in that an organization's "Require single sign-on"
    /// answered: sign in with its single sign-on instead, whose SSO
    /// identifier this is (DESIGN.md, "Require single sign-on").
    UseSso { identifier: String },
    /// The same, for someone not linked to it yet: the web vault links them
    /// first (its address), and the core never uses the linking session.
    LinkSsoFirst { web_vault: String },
    /// A single sign-on for an account with no master password yet (someone
    /// invited, at their first single sign-on): the web vault sets one first
    /// (its address). Nothing was kept.
    SsoNoMasterPassword { web_vault: String },
    /// A new master password the rules refuse (password_rules.rs), and the
    /// first reason, which the screens say under its field. Nothing was sent.
    MasterPassword(crate::password_rules::Refusal),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// A call that never got the server's answer, as the person reads it:
    /// which server (`url`'s name and port), and why, from what the HTTP
    /// library says, without its words.
    pub(crate) fn unreached(url: &str, e: &net::Error) -> Error {
        // Not sent at all: a proxy PassBundle can't use.
        if let Some(proxy) = net::unusable_proxy(e) {
            return Error::Proxy {
                setting: proxy.setting,
                socks: proxy.socks,
            };
        }
        Error::Network {
            host: host_of(url),
            why: why_unreached(e),
        }
    }

    /// Whether this device couldn't reach the server: offline, or the
    /// server is down. The apps then say they show this device's copy.
    pub fn offline(&self) -> bool {
        match self {
            Error::ImportUnsure { why } => why.offline(),
            e => matches!(e, Error::Network { .. }),
        }
    }

    /// Whether the session ended, and the person has to sign in again.
    pub fn signed_out(&self) -> bool {
        match self {
            Error::ImportUnsure { why } => why.signed_out(),
            e => matches!(e, Error::SignedOut | Error::RecoverySessionEnded),
        }
    }

    /// Whether it's about the server's address rather than the person's
    /// email or password: the sign-in screen shows it under the server
    /// field (docs/core.md, "Checking a server").
    pub fn about_the_server(&self) -> bool {
        matches!(
            self,
            Error::Network { .. }
                | Error::BadAddress(_)
                | Error::NotAServer(_)
                | Error::Moved { .. }
                | Error::Redirected(_)
        )
    }
}

/// A URL's host, and its port when it names one ("vault.example.com:8443"),
/// as the person typed it: without the scheme, a name and password before
/// an `@`, or the path.
pub(crate) fn host_of(url: &str) -> String {
    let rest = url
        .trim()
        .split_once("://")
        .map_or(url.trim(), |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
        .to_owned()
}

/// What kind of failure the HTTP library had, by its error, never by
/// showing its words.
fn why_unreached(e: &net::Error) -> Unreached {
    use std::io::ErrorKind;
    // The TLS errors, rustls's and the OS verifier's, say which part failed,
    // as their own error or inside an io error from the connection: a
    // certificate the OS doesn't trust (expired, for another name, from an
    // authority it doesn't know) is one this device won't send to.
    let certificate = e.to_string().to_lowercase().contains("certificate");
    match e {
        net::Error::HostNotFound => Unreached::NotFound,
        net::Error::Timeout(_) => Unreached::TimedOut,
        net::Error::Io(io) if matches!(io.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
            Unreached::TimedOut
        }
        net::Error::Io(io) if lookup_failed(io) => Unreached::NotFound,
        _ if certificate => Unreached::Certificate,
        _ => Unreached::NoAnswer,
    }
}

/// Whether looking up a server's name failed, as the standard library says
/// it: "failed to lookup address information" on Unix, and Windows' "no such
/// host" codes.
fn lookup_failed(io: &std::io::Error) -> bool {
    // WSAHOST_NOT_FOUND, WSATRY_AGAIN, WSANO_RECOVERY, WSANO_DATA.
    matches!(io.raw_os_error(), Some(11001..=11004)) || io.to_string().contains("lookup address")
}

/// A sentence from words that may not end in one. Its first letter is made
/// a capital, unless it starts with an email or web address, which is said
/// as it was ("ana@elsewhere.test isn't a member of Acme Dental.").
fn sentence(words: &str) -> String {
    let words = words.trim();
    let first_word = words.split_whitespace().next().unwrap_or("");
    let as_written = first_word.contains('@') || first_word.contains("://");
    let mut out: String = match words.chars().next() {
        Some(_) if as_written => words.to_owned(),
        Some(first) => first.to_uppercase().chain(words.chars().skip(1)).collect(),
        None => return String::new(),
    };
    if !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}

/// A refusal's reason, as a sentence. The crypto code's reasons are about
/// "it" (an encrypted value it won't open: "its integrity check failed"),
/// so they say what "it" is and what to do; the others are whole reasons
/// already ("a folder needs a name"), often with what to do.
fn refusal(f: &mut fmt::Formatter<'_>, why: &str) -> fmt::Result {
    let about_it = ["it's ", "its ", "it isn't", "it wasn't"]
        .iter()
        .any(|start| why.starts_with(start));
    if about_it {
        write!(
            f,
            "PassBundle won't open this: {why}. Sync, then try again; if it keeps happening, open it in the web vault."
        )
    } else {
        write!(f, "{}", sentence(why))
    }
}

/// What a status with no words of the server's means, and what to do.
fn status(f: &mut fmt::Formatter<'_>, code: u16) -> fmt::Result {
    match code {
        403 => write!(f, "Your server refused that (error 403). If you should have access, ask whoever runs it."),
        404 => write!(f, "Your server doesn't have that (error 404). It may need an update; if it keeps happening, ask whoever runs it."),
        408 => write!(f, "Your server didn't answer in time (error 408). Try again in a few minutes."),
        413 => write!(f, "That's larger than your server takes (error 413)."),
        502..=504 | 524 => write!(f, "Your server isn't answering right now (error {code}). Try again in a few minutes."),
        500.. => write!(f, "Your server had a problem (error {code}). Try again in a few minutes."),
        _ => write!(f, "Your server refused that (error {code}). Try again; if it keeps happening, ask whoever runs it."),
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::WrongPassword => write!(f, "That master password isn't right."),
            Error::WrongSignIn => write!(f, "That email or master password isn't right."),
            Error::MasterPasswordFirst => {
                write!(f, "This item asks for your master password first.")
            }
            Error::WrongCode => write!(f, "That code isn't right, or it's expired. Try the newest one."),
            Error::WeakKdf(why) => write!(
                f,
                "This account's security settings are weaker than PassBundle allows ({why}). Change them in the web vault, under Settings, Security, Keys."
            ),
            Error::TooBig { vault: true } => write!(f, "Your vault is too big for this app to load. It still opens in the web vault."),
            Error::TooBig { vault: false } => write!(f, "Your server's answer is too big for this app to load. Try this in the web vault."),
            Error::Refused(why) => refusal(f, why),
            Error::NewerApp => write!(f, "This was made by a newer PassBundle app. Update this one."),
            Error::Damaged(why) => match *why {
                "no such item" => write!(f, "That item isn't here anymore. Sync to see what's there now."),
                "no such folder" => write!(f, "That folder isn't here anymore. Sync to see what's there now."),
                "no such attachment" => write!(f, "That attachment isn't here anymore. Sync to see what's there now."),
                "no such Send" => write!(f, "That Send isn't here anymore. Sync to see what's there now."),
                "no such version" => write!(f, "That version isn't here anymore. Open the history again."),
                "the file couldn't be written" => write!(f, "PassBundle couldn't save that file. Check that this device has free space, then try again."),
                why => write!(f, "Something PassBundle read is damaged ({why}). Sync, then try again; if it keeps happening, open it in the web vault."),
            },
            Error::Malformed(what) => write!(
                f,
                "Your server sent something PassBundle can't read ({what}). It may need an update; if it keeps happening, ask whoever runs it."
            ),
            Error::Totp(why) => write!(f, "That one-time code secret can't be used: {why}. Check it in the item, or set it up again from the site."),
            Error::Network { host, why } => match why {
                Unreached::NotFound => write!(f, "PassBundle couldn't find {host}. Check that this device is online and the address is right."),
                Unreached::NoAnswer => write!(f, "PassBundle couldn't connect to {host}. Check that this device is online, then try again."),
                Unreached::TimedOut => write!(f, "PassBundle gave up waiting for {host}. Check that this device is online, then try again."),
                Unreached::Certificate => write!(f, "PassBundle didn't connect to {host}: its certificate isn't trusted on this device. If it's your organization's server, ask your IT team."),
            },
            Error::Proxy { setting, socks: true } => write!(f, "This device's {setting} setting names a SOCKS proxy, which PassBundle can't use, so nothing was sent. Use an HTTP proxy there, or remove the setting."),
            Error::Proxy { setting, socks: false } => write!(f, "PassBundle can't read this device's {setting} setting, so nothing was sent. Set it to a proxy's address, like http://proxy.example.com:3128, or remove it."),
            Error::Redirected(host) => write!(f, "PassBundle didn't follow a redirect from {host} to another address. If your server has moved, ask whoever runs it for its new address, and sign in there."),
            Error::Recovery(words) => f.write_str(words),
            Error::RecoverySessionEnded => f.write_str("Your session has ended, so nothing was saved. Sign in again."),
            Error::Server(message) => write!(f, "Your server said: {}", sentence(message)),
            Error::NotTaken(items) => write!(f, "Your server said: {}", sentence(items.first().map_or("", |(_, why)| why))),
            Error::Status(code) => status(f, *code),
            Error::TooManyTries => write!(f, "Too many tries. Wait a minute, then try again."),
            Error::BadAddress(BadAddress::Empty) => write!(f, "Enter your server's address, like vault.example.com."),
            Error::BadAddress(BadAddress::NotHttps) => write!(f, "Use an address that starts with https://. PassBundle talks to other computers only over HTTPS."),
            Error::BadAddress(BadAddress::NotAnAddress) => write!(f, "That isn't a server's address. Enter it like vault.example.com."),
            Error::NotAServer(host) => write!(f, "There's no PassBundle server at {host}. Check the address: it's where you open your web vault."),
            Error::Moved { host, to } => write!(f, "There's no PassBundle server at {host}: it sends visitors to {to}. If that's where you open your web vault, enter that address."),
            Error::SignedOut => write!(f, "You've been signed out. Sign in again."),
            Error::NoAgent => write!(f, "PassBundle's desktop agent isn't running. Quit PassBundle and open it again, which starts it; if that doesn't help, install PassBundle again."),
            Error::AgentStopped => write!(f, "PassBundle's desktop agent stopped answering. Quit PassBundle and open it again."),
            Error::Clipboard => write!(f, "PassBundle couldn't use the clipboard. Try copying again."),
            Error::Disk { full: true } => write!(f, "This device is out of space, so PassBundle couldn't save what it keeps here. Free some space, then try again."),
            Error::Disk { full: false } => write!(f, "PassBundle couldn't write to its folder on this device. Try again; if it keeps happening, quit PassBundle and open it again."),
            Error::NoMemory => write!(f, "This device doesn't have enough free memory right now. Close other apps, then try again."),
            Error::SetUpTwoStepFirst { required_by, web_vault } => {
                match required_by.as_slice() {
                    [] => write!(f, "Your organization requires two-step login.")?,
                    [one] => write!(f, "{one} requires two-step login.")?,
                    [a, b] => write!(f, "{a} and {b} require two-step login.")?,
                    [rest @ .., last] => write!(f, "{}, and {last} require two-step login.", rest.join(", "))?,
                }
                write!(
                    f,
                    " Set it up in the web vault at {web_vault} (an authenticator app, a security key or passkey, or Duo), then sign in here again."
                )
            }
            Error::ConfirmFirst => write!(f, "Confirm it's you first."),
            Error::AccountMade { sure: true, why } => write!(f, "Your account was made, but signing in to it didn't work: {why} Sign in with it."),
            Error::AccountMade { sure: false, why } => write!(f, "The server may have made your account before the connection dropped: {why} Try signing in with it."),
            Error::NoNewAccounts(NoNewAccounts::Closed) => write!(f, "This server isn't taking new accounts."),
            Error::NoNewAccounts(NoNewAccounts::Address) => write!(f, "New accounts aren't open for that address."),
            Error::TooManyAccounts => write!(f, "PassBundle keeps up to {} accounts on this device. Sign out of one to add another.", crate::accounts::MOST),
            Error::TooManyAccountsAndVaults => write!(f, "PassBundle keeps up to {} accounts and vaults on this device. Delete a vault or sign out of an account to add another.", crate::accounts::MOST),
            Error::AlreadyHere => write!(f, "That account is in PassBundle on this device already, under another email or server. Sign out of it there first."),
            Error::TwoStep(sentence) => write!(f, "{sentence}"),
            Error::PasskeySites(words) => write!(f, "{words}"),
            Error::KeyPin(KeyPin::Asks { .. }) => write!(f, "This security key asks for its PIN."),
            Error::KeyPin(KeyPin::Wrong { left: Some(1) }) => write!(f, "That PIN isn't right. 1 try left."),
            Error::KeyPin(KeyPin::Wrong { left: Some(left) }) => write!(f, "That PIN isn't right. {left} tries left."),
            Error::KeyPin(KeyPin::Wrong { left: None }) => write!(f, "That PIN isn't right."),
            Error::KeyPin(KeyPin::LastTry) => write!(f, "{LAST_TRY}"),
            Error::KeyPin(KeyPin::FreshStart) => write!(
                f,
                "After 3 wrong PINs in a row, a security key needs a fresh start: unplug it and plug it in again (on a phone, take it away first), then enter its PIN."
            ),
            Error::KeyPin(KeyPin::TooShort) => write!(f, "A security key's PIN has at least 4 characters."),
            Error::KeyPin(KeyPin::TooLong) => write!(f, "That's longer than a security key's PIN can be."),
            Error::KeyPin(KeyPin::NotAPin) => write!(f, "That can't be a security key's PIN. Check what you typed."),
            // Signing in forgets the import.
            Error::ImportUnsure { why } if why.signed_out() => write!(f, "{why} PassBundle can't tell which items arrived until it can sync. Once you've signed in, check what's there before you import the file again."),
            Error::ImportUnsure { why } => write!(f, "{why} PassBundle can't tell which items arrived until it can sync, so Import again syncs first, then brings in the rest."),
            Error::Canceled => write!(f, "The upload was canceled."),
            Error::WrongPin { left: 1 } => write!(f, "That PIN isn't right. 1 try left."),
            Error::WrongPin { left } => write!(f, "That PIN isn't right. {left} tries left."),
            Error::PinTurnedOff => write!(
                f,
                "Unlocking with a PIN was turned off after {} wrong tries. Use your master password.",
                crate::pin::MAX_WRONG_TRIES
            ),
            Error::NoPin => write!(f, "Unlocking with a PIN is off on this device. Use your master password."),
            Error::Sso(sentence) => write!(f, "{sentence}"),
            Error::UseSso { .. } => write!(f, "Your organization requires you to sign in with single sign-on."),
            Error::LinkSsoFirst { web_vault } => write!(
                f,
                "Your organization requires single sign-on, and your account isn't linked to it yet. Sign in to the web vault at {web_vault} with your master password, which links it, then use single sign-on here."
            ),
            Error::SsoNoMasterPassword { web_vault } => write!(
                f,
                "Your account doesn't have a master password yet. Use single sign-on once in the web vault at {web_vault}, which asks you to set one, then sign in here."
            ),
            Error::MasterPassword(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    fn io(kind: std::io::ErrorKind, words: &str) -> net::Error {
        net::Error::Io(std::io::Error::new(kind, words))
    }

    #[test]
    fn a_server_that_cant_be_reached_is_named_and_says_what_to_do() {
        let url = "https://vault.example.test:8443/api/sync?x=1";
        let said = |e: net::Error| Error::unreached(url, &e).to_string();
        assert_eq!(
            said(net::Error::HostNotFound),
            "PassBundle couldn't find vault.example.test:8443. Check that this device is online and the address is right."
        );
        // The standard library's words for a name that didn't resolve are never shown.
        let lookup = said(io(
            std::io::ErrorKind::Other,
            "failed to lookup address information: nodename nor servname provided, or not known",
        ));
        assert!(
            lookup.starts_with("PassBundle couldn't find vault.example.test:8443."),
            "{lookup}"
        );
        assert!(!lookup.contains("nodename"));
        assert_eq!(
            said(io(std::io::ErrorKind::ConnectionRefused, "Connection refused (os error 61)")),
            "PassBundle couldn't connect to vault.example.test:8443. Check that this device is online, then try again."
        );
        assert_eq!(
            said(io(std::io::ErrorKind::TimedOut, "timed out")),
            "PassBundle gave up waiting for vault.example.test:8443. Check that this device is online, then try again."
        );
        let cert = said(net::Error::Tls("invalid peer certificate: UnknownIssuer"));
        assert_eq!(
            cert,
            "PassBundle didn't connect to vault.example.test:8443: its certificate isn't trusted on this device. If it's your organization's server, ask your IT team."
        );
        // The same inside an io error from the connection, as iOS's verifier
        // gives it.
        assert_eq!(
            said(io(
                std::io::ErrorKind::InvalidData,
                "invalid peer certificate: Other(OtherError(\"not trusted\"))"
            )),
            cert
        );
        assert!(Error::unreached(url, &net::Error::HostNotFound).offline());
        assert!(Error::unreached(url, &net::Error::HostNotFound).about_the_server());
        assert!(!Error::WrongSignIn.about_the_server());
    }

    #[test]
    fn a_proxy_that_cant_be_used_or_a_redirect_says_what_to_do() {
        let socks = Error::Proxy {
            setting: "ALL_PROXY",
            socks: true,
        };
        assert_eq!(
            socks.to_string(),
            "This device's ALL_PROXY setting names a SOCKS proxy, which PassBundle can't use, so nothing was sent. Use an HTTP proxy there, or remove the setting."
        );
        let unread = Error::Proxy {
            setting: "https_proxy",
            socks: false,
        };
        assert_eq!(
            unread.to_string(),
            "PassBundle can't read this device's https_proxy setting, so nothing was sent. Set it to a proxy's address, like http://proxy.example.com:3128, or remove it."
        );
        // About this device: not offline (nothing was tried), and not the
        // server's address.
        for e in [&socks, &unread] {
            assert!(!e.offline() && !e.about_the_server() && !e.signed_out());
        }
        let redirected = Error::Redirected("vault.example.test".into());
        assert_eq!(
            redirected.to_string(),
            "PassBundle didn't follow a redirect from vault.example.test to another address. If your server has moved, ask whoever runs it for its new address, and sign in there."
        );
        let moved = Error::Moved {
            host: "vault.example.test".into(),
            to: "https://new.example.test".into(),
        };
        assert_eq!(
            moved.to_string(),
            "There's no PassBundle server at vault.example.test: it sends visitors to https://new.example.test. If that's where you open your web vault, enter that address."
        );
        for e in [&redirected, &moved] {
            assert!(e.about_the_server() && !e.offline() && !e.signed_out());
        }
    }

    #[test]
    fn hosts_are_named_as_typed_without_their_paths() {
        assert_eq!(host_of("https://vault.example.test/"), "vault.example.test");
        assert_eq!(host_of("http://127.0.0.1:8591/api"), "127.0.0.1:8591");
        assert_eq!(
            host_of("https://ana:x@vault.example.test#a"),
            "vault.example.test"
        );
        assert_eq!(host_of("vault.example.test"), "vault.example.test");
    }

    #[test]
    fn nothing_shows_a_status_on_its_own_or_a_library_s_words() {
        let words = [
            Error::Status(404),
            Error::Status(500),
            Error::Status(502),
            Error::Status(418),
            Error::TooManyTries,
            Error::Clipboard,
            Error::AgentStopped,
            Error::NoAgent,
            Error::Disk { full: true },
            Error::Disk { full: false },
            Error::NotAServer("example.test".into()),
            Error::BadAddress(BadAddress::Empty),
            Error::BadAddress(BadAddress::NotHttps),
            Error::BadAddress(BadAddress::NotAnAddress),
            Error::Refused("a folder needs a name"),
            Error::Refused("its integrity check failed"),
            Error::Damaged("no such item"),
            Error::Damaged("bad padding"),
            Error::Server("Username or password is incorrect. Try again".into()),
            Error::NoNewAccounts(NoNewAccounts::Closed),
            Error::NoNewAccounts(NoNewAccounts::Address),
            Error::Canceled,
            Error::Refused("this device doesn't have the memory free for a file that large"),
            Error::Sso(crate::sso::NO_SUCH_ORGANIZATION),
            Error::Sso(crate::sso::CANCELED),
            Error::UseSso {
                identifier: "acme".into(),
            },
            Error::LinkSsoFirst {
                web_vault: "https://vault.example.test".into(),
            },
            Error::SsoNoMasterPassword {
                web_vault: "https://vault.example.test".into(),
            },
            Error::ImportUnsure {
                why: Box::new(Error::Status(502)),
            },
            Error::ImportUnsure {
                why: Box::new(Error::SignedOut),
            },
            Error::Proxy {
                setting: "ALL_PROXY",
                socks: true,
            },
            Error::Proxy {
                setting: "https_proxy",
                socks: false,
            },
            Error::Redirected("vault.example.test".into()),
            Error::Moved {
                host: "vault.example.test".into(),
                to: "https://new.example.test".into(),
            },
        ]
        .map(|e| e.to_string());
        for w in &words {
            // A sentence, with a capital, ending in a full stop.
            assert!(w.chars().next().unwrap().is_uppercase(), "{w}");
            assert!(w.ends_with('.'), "{w}");
            assert!(!w.contains("This was refused"), "{w}");
            assert!(!w.contains("os error"), "{w}");
            assert_ne!(w, "error 404");
        }
        assert_eq!(words[14], "A folder needs a name.");
        assert!(words[15].starts_with("PassBundle won't open this: its integrity check failed."));
        assert_eq!(
            words[16],
            "That item isn't here anymore. Sync to see what's there now."
        );
        assert_eq!(
            words[18],
            "Your server said: Username or password is incorrect. Try again."
        );
        // A status number is said with what it means.
        assert!(words[0].contains("doesn't have that (error 404)"));
        assert!(words[1].contains("had a problem (error 500)"));
        assert!(words[2].contains("isn't answering right now (error 502)"));
    }

    #[test]
    fn a_wrong_sign_in_never_says_which_half_was_wrong() {
        assert_eq!(
            Error::WrongSignIn.to_string(),
            "That email or master password isn't right."
        );
        // Unlocking knows the email, so it's the master password.
        assert_eq!(
            Error::WrongPassword.to_string(),
            "That master password isn't right."
        );
    }

    #[test]
    fn a_wrong_pin_says_how_many_tries_are_left_and_the_last_says_it_was_turned_off() {
        assert_eq!(
            Error::WrongPin { left: 4 }.to_string(),
            "That PIN isn't right. 4 tries left."
        );
        assert_eq!(
            Error::WrongPin { left: 1 }.to_string(),
            "That PIN isn't right. 1 try left."
        );
        assert_eq!(
            Error::PinTurnedOff.to_string(),
            "Unlocking with a PIN was turned off after 5 wrong tries. Use your master password."
        );
        assert_eq!(
            Error::NoPin.to_string(),
            "Unlocking with a PIN is off on this device. Use your master password."
        );
        // What's refused when setting one up, as the person reads it.
        assert_eq!(
            Error::Refused("your organization doesn't allow unlocking with a PIN").to_string(),
            "Your organization doesn't allow unlocking with a PIN."
        );
        assert_eq!(
            Error::Refused("a PIN needs at least 4 characters").to_string(),
            "A PIN needs at least 4 characters."
        );
    }

    #[test]
    fn an_address_that_starts_the_servers_words_is_said_as_written() {
        assert_eq!(
            Error::Server("ana@elsewhere.test isn't a member of Acme Dental.".into()).to_string(),
            "Your server said: ana@elsewhere.test isn't a member of Acme Dental."
        );
        assert_eq!(
            Error::Server("https://vault.example.test can't be reached".into()).to_string(),
            "Your server said: https://vault.example.test can't be reached."
        );
        assert_eq!(
            Error::Server("username or password is incorrect".into()).to_string(),
            "Your server said: Username or password is incorrect."
        );
    }

    /// Not enough memory for Argon2id: about this device, never the
    /// password, a PIN, the server, or a session.
    #[test]
    fn too_little_memory_says_what_to_do_and_is_nothing_else() {
        let e = Error::NoMemory;
        assert_eq!(
            e.to_string(),
            "This device doesn't have enough free memory right now. Close other apps, then try again."
        );
        assert!(!e.signed_out() && !e.offline() && !e.about_the_server());
        for other in [
            Error::WrongPassword,
            Error::WrongSignIn,
            Error::WrongPin { left: 4 },
            Error::PinTurnedOff,
            Error::NoPin,
        ] {
            assert_ne!(e.to_string(), other.to_string());
        }
        let words = e.to_string().to_lowercase();
        assert!(
            !words.contains("password") && !words.contains("pin"),
            "{words}"
        );
    }
}

//! A local vault's file: a vault with no account and no server (DESIGN.md in
//! the meta repo, "On this device only (local vaults)": "The keys", "The
//! file", "Opening one, in order", and "The master password"; vectors in
//! tests/vectors/local-vault-v1.json, a copy of the meta repo's).
//!
//! This reads and writes the file, keeps it on the disk ("Where it lives",
//! "Saving without losing it"), and is a vault with no server ("A local
//! vault in the core (piece 4)"); the screens come later, and nothing a
//! person can reach uses it yet.
//!
//! - `password.rs`: the master password, in Unicode Normalization Form C.
//! - `keys.rs`: the keys, and the KDF's settings. `memory.rs`: its memory.
//! - `header.rs` and `body.rs`: the file's two parts, with `json.rs` for
//!   what JSON parsers don't check.
//! - `read.rs`: opening a file, in the design's order.
//! - `write.rs`: making a vault, saving one, and writing a backup.
//! - `change.rs`: a new master password.
//! - `folders.rs`: `local/` and each vault's folder in it: listing, making,
//!   opening, choosing a previous copy, and deleting.
//! - `saving.rs`: a save, in the design's order, that can't lose the vault.
//! - `disk.rs`: every file operation those make, on each system, and in
//!   the unit tests a layer under each.
//! - `vault.rs`: a local vault as the app uses one (piece 4): made, opened,
//!   locked, deleted, and given a new master password, with its items and
//!   folders. `edit.rs`: a change to its body, and the merge with another
//!   process's save. `items.rs`: its items opened, and each one's text.
//! - `backups.rs`: saving a backup where the person chose, when the last
//!   one was (`local.json`), and the reminders' rules (piece 5).
//!   `restore.rs`: restoring one, as a vault of its own or in place of the
//!   vault here that's a copy of it.
//! - Whether this device allows local vaults to be made, restored, and
//!   changed (piece 6): `vault.rs`, `may_change`, from `crate::managed`.
//! - `listed.rs`: each vault's name and color, their order, and the vault
//!   the screens show, in `local.json` (piece 7).

mod backups;
mod body;
mod change;
mod disk;
mod edit;
mod folders;
mod header;
mod items;
pub(crate) mod json;
mod keys;
pub(crate) mod listed;
pub(crate) mod memory;
mod password;
mod read;
mod remembered;
mod restore;
mod saving;
mod vault;
mod write;

#[cfg(test)]
mod tests;

pub use backups::{BackupError, LastBackup};
pub use body::{AttachmentId, Body};
pub use folders::{
    Choice, FolderId, Found, KeepError, Local, Opening, Previous, PreviousCopy, PutBack, Whole,
};
pub use header::Header;
pub use keys::Settings;
pub use password::{CantSet, MasterPassword, NewMasterPassword};
pub use read::{Attachment, Checked, Opened};
pub use remembered::Remembered;
pub use restore::{Backup, RestoreError, NEVER_SEEN};
#[cfg(feature = "test-hooks")]
pub(crate) use saving::test_hooks;
pub use saving::{Kept, Newer};
pub(crate) use vault::may_change;
pub use vault::{suggest, BackedUp, Here, IconSetting, LocalError, LocalVault, A_PIN, SERVER};
pub use write::{write_backup, File, Saved, Unlocked};

/// What a vault's file starts with, and the version this reads and writes.
const SIGNATURE: [u8; 8] = *b"KKVAULT\0";
const VERSION: u32 = 1;

/// The signature, the version, and the header's length.
const START: usize = 8 + 4 + 4;
/// The checksum, then the header's MAC, between the header and the body.
const CHECKSUM: usize = 32;
const MAC: usize = 32;

/// The largest whole number every reader has exactly, 2^53 - 1: the most any
/// number in the file may be, and the most times a vault can be saved.
const MOST_NUMBER: u64 = 9_007_199_254_740_991;

/// The limits, checked on saving and opening alike, so a file that won't
/// open is never saved.
const MOST_HEADER: u32 = 4096;
const MOST_BODY: u64 = 64 * 1024 * 1024;
const MOST_FILES: u64 = 2 * 1024 * 1024 * 1024;
const MOST_ITEMS: usize = 50_000;
const MOST_ITEM: usize = 512 * 1024;

/// The least an encrypted file is: the byte 2, the IV, the MAC, and a block.
const LEAST_ENCRYPTED: u64 = 1 + 16 + 32 + 16;

/// Whether a file in upstream's format can be this long: at least a block
/// after its head, and whole blocks.
fn is_encrypted_length(length: u64) -> bool {
    length >= LEAST_ENCRYPTED && length % 16 == 1
}

/// Why a vault's file wasn't opened, or written. Each refusal is its own, so
/// each can have its own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileError {
    /// It doesn't start as a vault does.
    NotAVault,
    /// A later version, or a header with something version 1 doesn't have.
    NewerApp,
    /// It's shorter than it says it is.
    NotWhole,
    /// Its checksum, its body's hash, or the form of a part is wrong. Said
    /// before the master password is asked for wherever it can be.
    Damaged,
    /// A part is larger than version 1 takes. Said before that part is read.
    TooLarge,
    /// KDF settings version 1 doesn't use, whatever the password. Said
    /// before anything is derived, or any memory is taken for it.
    RefusedSettings,
    /// The master password doesn't open the user key. Changed settings, a
    /// changed salt, and a changed key look the same here.
    WrongPassword {
        /// What was typed has a character this app's Unicode doesn't know,
        /// so a newer app may open the vault with it.
        unknown_character: bool,
    },
    /// The user key opened, or was given, and the header's MAC isn't that
    /// key's: something other than PassBundle changed the file.
    Changed,
    /// The vault was saved as many times as the count goes, so it's never
    /// saved again. Its file stays as it is.
    NoMoreSaves,
    /// Changing the master password stopped at a value that doesn't open
    /// with the vault's key. The vault stays as it was.
    ValueDoesntOpen,
    /// This device doesn't have the memory free.
    NoMemory,
    /// The file couldn't be read or written, and how it failed.
    Io(std::io::ErrorKind),
}

impl From<std::io::Error> for FileError {
    /// A file that ends while it's read is shorter than it was a moment
    /// ago, since its length was checked first.
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::UnexpectedEof => FileError::NotWhole,
            kind => FileError::Io(kind),
        }
    }
}

type Result<T> = std::result::Result<T, FileError>;

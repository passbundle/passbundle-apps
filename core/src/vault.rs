//! The vault: the sync as the server sends it, and opening it with the master
//! password (docs/core.md, "The keys, in order" and "Items").

use std::collections::{HashMap, HashSet};

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::crypto::{EncString, PrivateKey, SymmetricKey};
use crate::error::{Error, Result};
use crate::hybrid::{HybridKey, Purpose};
use crate::kdf::{Kdf, MasterKey, Prelogin};
use crate::restricted_types::RestrictedTypes;

// What `/api/sync` sends, as far as the core reads it. Everything else is ignored.

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sync {
    pub profile: Profile,
    #[serde(default)]
    pub folders: Vec<FolderData>,
    #[serde(default)]
    pub collections: Vec<CollectionData>,
    #[serde(default)]
    pub ciphers: Vec<CipherData>,
    /// The account's Sends (send.rs).
    #[serde(default)]
    pub sends: Vec<crate::send::SendData>,
    /// Its organizations' policies, as sent, of which opening the vault
    /// reads "Remove card item type" (restricted_types.rs).
    #[serde(default)]
    pub policies: serde_json::Value,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub id: String,
    pub email: String,
    pub key: Option<String>,
    pub private_key: Option<String>,
    /// The account's quantum-safe key pair (hybrid.rs): its private form, a
    /// type 2 string under the user key, which opens organization keys
    /// (`pq1.` wraps), and its public key, which members wrap them to.
    #[serde(default)]
    pub keykeeper_kem_private_key: Option<String>,
    #[serde(default)]
    pub keykeeper_kem_public_key: Option<String>,
    #[serde(default)]
    pub organizations: Vec<OrganizationData>,
    /// passbundle-server's memberships whose organization key hasn't
    /// reached the person yet (`organizationsNew`), as sent: read only for
    /// the policies that bind them (`Vault::keeps_items_out`), so nothing
    /// in them can keep the vault from opening.
    #[serde(default)]
    pub organizations_new: serde_json::Value,
    /// Premium of the person's own (`premium`) and through an organization
    /// or an MSP (`premiumFromOrganization`), as the server works them out:
    /// whether items' two-step codes show (codes.rs).
    #[serde(default)]
    pub premium: Option<bool>,
    #[serde(default)]
    pub premium_from_organization: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationData {
    pub id: String,
    pub name: String,
    pub key: Option<String>,
    /// The person's role there, as upstream numbers it: 0 owner, 1 admin,
    /// 2 user, 3 manager, 4 custom.
    #[serde(rename = "type", default)]
    pub role: Option<i64>,
    /// What a custom role may do (upstream's `permissions`), of which the
    /// apps read `createNewCollections`.
    #[serde(default)]
    pub permissions: Option<serde_json::Value>,
    /// The organization's email domains (its install command's and those
    /// verified for single sign-on), and the work sites its owners and
    /// admins listed: only the classifier on this device reads them
    /// (work_or_personal.rs; the meta repo's DESIGN.md, "Work and personal").
    #[serde(default, deserialize_with = "strings")]
    pub keykeeper_email_domains: Vec<String>,
    #[serde(default, deserialize_with = "strings")]
    pub keykeeper_work_sites: Vec<String>,
    /// The organization's MSP, by name, where it's an MSP's client; none
    /// otherwise (the meta repo's DESIGN.md, "Work and personal", "Saying
    /// plainly what's the company's").
    #[serde(default, deserialize_with = "text")]
    pub keykeeper_msp_name: Option<String>,
    /// Whether its event log takes what the apps report (upstream's
    /// `useEvents`; activity.rs). An organization that doesn't say doesn't.
    #[serde(default)]
    pub use_events: bool,
}

/// A string the server sent, or none for anything else: never an error
/// that would stop the sync opening.
fn text<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(value
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned))
}

/// A list of strings the server sent; anything else in it, or anything but
/// a list, is left out, never an error that would stop the sync opening.
fn strings<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(value
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .filter(|v| !v.trim().is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default())
}

impl OrganizationData {
    /// Whether the person may make shared folders there, as the server
    /// decides it (passbundle-server, `post_organization_collections`):
    /// owners and admins, and a role whose permissions say it may (the
    /// server sends that for managers with access to all items). The server
    /// refuses anyone else.
    pub fn makes_folders(&self) -> bool {
        matches!(self.role, Some(0 | 1))
            || self
                .permissions
                .as_ref()
                .and_then(|p| p["createNewCollections"].as_bool())
                == Some(true)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderData {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectionData {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    /// Upstream's three fields on the person's grant, the closest preset
    /// of their grid (`keykeeper`), for a server that sends no grid.
    #[serde(default)]
    pub read_only: Option<bool>,
    #[serde(default)]
    pub hide_passwords: Option<bool>,
    #[serde(default)]
    pub manage: Option<bool>,
    /// What the person can do in this shared folder (docs/core.md, "Folders
    /// and permissions"), as PassBundle's server sends it.
    #[serde(default)]
    pub keykeeper: Option<Grid>,
    /// The folder's icon and color, encrypted with the organization's key as
    /// its name is (docs/core.md, "Folder icons"); none for the plain folder.
    #[serde(default)]
    pub keykeeper_look: Option<String>,
    /// Upstream's collection type: 1 is a member's own folder ("default user
    /// collection"; the meta repo's DESIGN.md, "Work and personal", "Each
    /// member's own folder"), 0 any other shared folder.
    #[serde(rename = "type", default)]
    pub kind: Option<i64>,
    /// Whose own folder it is, by email, to everyone but its member, who
    /// gets none.
    #[serde(default)]
    pub default_user_collection_email: Option<String>,
}

/// What someone can do in a shared folder, or with an item: PassBundle's
/// grid of capabilities (passbundle-server's keykeeper_folder_permissions.rs,
/// passbundle-clients' folder-permissions.ts). Having the folder at all is
/// "see items". The server enforces creating, editing, deleting, managing,
/// and viewing history; the apps keep to seeing passwords and sharing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Grid {
    pub see_passwords: bool,
    pub create: bool,
    pub edit: bool,
    pub delete: bool,
    pub export: bool,
    pub share: bool,
    pub print: bool,
    pub view_history: bool,
    pub manage: bool,
}

impl Grid {
    /// Everything: the person's own items.
    pub const ALL: Grid = Grid {
        see_passwords: true,
        create: true,
        edit: true,
        delete: true,
        export: true,
        share: true,
        print: true,
        view_history: true,
        manage: true,
    };

    /// The preset upstream's three fields name, as the server reads a grant
    /// saved without a grid.
    pub fn preset(read_only: bool, hide_passwords: bool, manage: bool) -> Grid {
        if manage {
            return Grid::ALL;
        }
        let edit = !read_only;
        let see_passwords = !hide_passwords;
        Grid {
            see_passwords,
            create: edit,
            edit,
            delete: edit,
            export: false,
            share: edit && see_passwords,
            print: see_passwords,
            view_history: true,
            manage: false,
        }
    }

    /// For each capability, the more open of the two: an item in several
    /// shared folders, as the server decides.
    pub fn or(self, other: Grid) -> Grid {
        Grid {
            see_passwords: self.see_passwords || other.see_passwords,
            create: self.create || other.create,
            edit: self.edit || other.edit,
            delete: self.delete || other.delete,
            export: self.export || other.export,
            share: self.share || other.share,
            print: self.print || other.print,
            view_history: self.view_history || other.view_history,
            manage: self.manage || other.manage,
        }
    }
}

impl CollectionData {
    /// The person's own folder in its organization: one of upstream's
    /// "default user collections" whose member is the person (the server
    /// leaves the email out for them alone).
    pub fn is_own_folder(&self) -> bool {
        self.kind == Some(1) && self.default_user_collection_email.is_none()
    }

    /// The person's grid here: the server's, or the preset of upstream's
    /// fields. A field the server leaves out counts as the least access
    /// (read only, passwords hidden, no managing): the server decides, and
    /// the app never offers more than it said.
    pub fn grid(&self) -> Grid {
        self.keykeeper.unwrap_or_else(|| {
            Grid::preset(
                self.read_only.unwrap_or(true),
                self.hide_passwords.unwrap_or(true),
                self.manage.unwrap_or(false),
            )
        })
    }
}

/// What an item's upstream fields say the person may do with it, as the
/// server works them out from their shared folders.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct CipherPermissions {
    pub delete: Option<bool>,
    pub restore: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherData {
    pub id: String,
    pub organization_id: Option<String>,
    pub folder_id: Option<String>,
    #[serde(rename = "type")]
    pub kind: u8,
    pub name: Option<String>,
    pub notes: Option<String>,
    pub key: Option<String>,
    #[serde(default)]
    pub favorite: bool,
    pub deleted_date: Option<String>,
    /// When it was archived in the web vault, if it was.
    pub archived_date: Option<String>,
    pub login: Option<LoginData>,
    pub fields: Option<Vec<FieldData>>,
    #[serde(default)]
    pub collection_ids: Vec<String>,
    pub revision_date: Option<String>,
    pub creation_date: Option<String>,
    /// The person may change it (upstream's `edit`), see its passwords
    /// (`viewPassword`), and move it to the trash (`permissions.delete`).
    /// For an organization's item, each is no when the server doesn't say;
    /// the person's own items are theirs to do anything with.
    pub edit: Option<bool>,
    pub view_password: Option<bool>,
    pub permissions: Option<CipherPermissions>,
    // What an edit keeps as the server sent it (Kept).
    pub reprompt: Option<u8>,
    pub password_history: Option<serde_json::Value>,
    pub secure_note: Option<serde_json::Value>,
    pub ssh_key: Option<SshKeyData>,
    pub card: Option<CardData>,
    pub identity: Option<IdentityData>,
    /// Upstream's newer kinds (6, 7, 8), as sent: shown, not edited.
    pub bank_account: Option<serde_json::Value>,
    pub drivers_license: Option<serde_json::Value>,
    pub passport: Option<serde_json::Value>,
    #[serde(default)]
    pub attachments: Option<Vec<AttachmentData>>,
    /// Whether the item's organization gives two-step codes (codes.rs).
    #[serde(default)]
    pub organization_use_totp: Option<bool>,
    /// When an import sorted it into this account, sent to its person only
    /// (`keykeeperSortedAt`; the meta repo's DESIGN.md, "Work and personal",
    /// "Fixing a sort").
    #[serde(default)]
    pub keykeeper_sorted_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentData {
    pub id: String,
    pub file_name: Option<String>,
    pub key: Option<String>,
    /// Bytes, as a number or a string of one.
    pub size: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshKeyData {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub key_fingerprint: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CardData {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityData {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub company: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub ssn: Option<String>,
    pub username: Option<String>,
    pub passport_number: Option<String>,
    pub license_number: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginData {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    pub uris: Option<Vec<UriData>>,
    // What an edit keeps as the server sent it (Kept).
    pub fido2_credentials: Option<serde_json::Value>,
    pub autofill_on_page_load: Option<bool>,
    pub password_revision_date: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UriData {
    pub uri: Option<String>,
    /// The address's checksum, encrypted, as sent.
    #[serde(rename = "uriChecksum", default)]
    pub uri_checksum: Option<String>,
    /// How the website is matched (matching.rs); null for the default.
    #[serde(rename = "match", default)]
    pub match_type: Option<u8>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct FieldData {
    pub name: Option<String>,
    pub value: Option<String>,
    #[serde(rename = "type")]
    pub kind: u8,
    #[serde(rename = "linkedId", default)]
    pub linked_id: Option<serde_json::Value>,
}

impl Sync {
    pub fn from_json(json: &str) -> Result<Sync> {
        serde_json::from_str(json)
            .map_err(|e| Error::Malformed(format!("a sync the core can't read ({e})")))
    }
}

// The opened vault.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemKind {
    Login,
    SecureNote,
    Card,
    Identity,
    SshKey,
    /// Upstream's newer kinds, which the web vault makes where the server
    /// offers them: the apps show them.
    BankAccount,
    DriversLicense,
    Passport,
    Other(u8),
}

impl From<u8> for ItemKind {
    fn from(kind: u8) -> Self {
        match kind {
            1 => ItemKind::Login,
            2 => ItemKind::SecureNote,
            3 => ItemKind::Card,
            4 => ItemKind::Identity,
            5 => ItemKind::SshKey,
            6 => ItemKind::BankAccount,
            7 => ItemKind::DriversLicense,
            8 => ItemKind::Passport,
            other => ItemKind::Other(other),
        }
    }
}

/// A custom field. Hidden ones are secrets; yes-or-no ones hold "true" or
/// "false".
pub struct Field {
    pub name: String,
    pub value: Zeroizing<String>,
    pub hidden: bool,
    pub boolean: bool,
}

/// One of a bank account's, a driver's license's, or a passport's values
/// (upstream's newer kinds): what the view calls it, and whether it's a
/// secret, shown only when revealed, like a password.
pub struct Detail {
    /// Upstream's name for it, as `kind.property` ("bankAccount.iban").
    pub key: String,
    pub label: &'static str,
    pub value: Zeroizing<String>,
    pub secret: bool,
}

/// The values of upstream's newer kinds, in the order the web vault shows
/// them (passbundle-clients, item-versions.ts): (property, label, secret).
pub const BANK_ACCOUNT_DETAILS: [(&str, &str, bool); 10] = [
    ("bankName", "Bank name", false),
    ("nameOnAccount", "Name on account", false),
    ("accountType", "Account type", false),
    ("accountNumber", "Account number", true),
    ("routingNumber", "Routing number", false),
    ("branchNumber", "Branch number", false),
    ("pin", "PIN", true),
    ("swiftCode", "SWIFT code", true),
    ("iban", "IBAN", true),
    ("bankContactPhone", "Bank's phone", false),
];
pub const DRIVERS_LICENSE_DETAILS: [(&str, &str, bool); 11] = [
    ("firstName", "First name", false),
    ("middleName", "Middle name", false),
    ("lastName", "Last name", false),
    ("dateOfBirth", "Date of birth", false),
    ("licenseNumber", "License number", true),
    ("issuingCountry", "Issuing country", false),
    ("issuingState", "Issuing state", false),
    ("issueDate", "Issue date", false),
    ("expirationDate", "Expiration date", false),
    ("issuingAuthority", "Issuing authority", false),
    ("licenseClass", "License class", false),
];
pub const PASSPORT_DETAILS: [(&str, &str, bool); 13] = [
    ("givenName", "First name", false),
    ("surname", "Last name", false),
    ("dateOfBirth", "Date of birth", false),
    ("sex", "Sex", false),
    ("birthPlace", "Place of birth", false),
    ("nationality", "Nationality", false),
    ("issuingCountry", "Issuing country", false),
    ("passportNumber", "Passport number", true),
    ("passportType", "Passport type", false),
    ("nationalIdentificationNumber", "National ID number", true),
    ("issuingAuthority", "Issuing authority", false),
    ("issueDate", "Issue date", false),
    ("expirationDate", "Expiration date", false),
];

/// Our own data on an item, in custom fields named "keykeeper.<something>":
/// fill rules, an expiration date, a template marker (DESIGN.md, "Choosing
/// what fills where"). Never shown or edited as custom fields, and kept by an
/// edit, as the web vault and the extension do.
pub const RESERVED_FIELD_PREFIX: &str = "keykeeper.";

/// The expiration date the web vault and the extension set ("YYYY-MM-DD").
pub const EXPIRES_FIELD: &str = "keykeeper.expires";

impl Field {
    pub fn reserved(&self) -> bool {
        self.name.starts_with(RESERVED_FIELD_PREFIX)
    }

    /// Whether a name is one nobody gives a custom field, as a new field or
    /// a rename: such a field would turn into our own data, a template's
    /// definition for instance, and leave the editor (DESIGN.md, "Item
    /// templates"). Any case, any spaces around, as the web vault has it
    /// (passbundle-clients, reserved-fields.ts).
    pub fn reserved_name(name: &str) -> bool {
        name.trim()
            .to_lowercase()
            .starts_with(RESERVED_FIELD_PREFIX)
    }

    /// Whether the app's editor edits it: a named text, hidden, or yes-or-no
    /// field of the person's own (`kind`, upstream's field type, from
    /// `Kept`). Linked fields, nameless ones (or blank), and our own data stay as they are.
    pub fn edited_by_the_app(&self, kind: u8) -> bool {
        kind <= 2 && !self.reserved() && !self.name.trim().is_empty()
    }

    /// Upstream's field type: 0 text, 1 hidden, 2 yes or no.
    pub fn kind(&self) -> u8 {
        if self.hidden {
            1
        } else if self.boolean {
            2
        } else {
            0
        }
    }
}

/// An opened item. What lists and search show is plain; the secrets (notes,
/// password, one-time code secret, hidden fields) stay zeroizing and leave the
/// core only when revealed or copied (docs/core.md, "Memory").
pub struct Item {
    pub id: String,
    pub kind: ItemKind,
    pub name: String,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub favorite: bool,
    pub deleted: bool,
    /// Archived (upstream's archive): kept, but out of the way (`in_use`).
    pub archived: bool,
    pub username: Option<String>,
    pub uris: Vec<String>,
    /// How each of `uris` is matched for filling (matching.rs): None is the default.
    pub uri_matches: Vec<Option<u8>>,
    pub notes: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
    pub totp: Option<Zeroizing<String>>,
    pub fields: Vec<Field>,
    /// The server's revision, which an edit names so it can't overwrite a newer one.
    pub revision_date: Option<String>,
    /// When it was made, as the server says (ISO 8601).
    pub creation_date: Option<String>,
    /// What the server lets the person do with it (upstream's fields; see
    /// `Vault::grid`): change it, see its secrets, and move it to the trash.
    pub editable: bool,
    pub view_password: bool,
    pub deletable: bool,
    /// A card's details, for a card.
    pub card: Option<Card>,
    /// An identity's details, for an identity.
    pub identity: Option<Identity>,
    /// An SSH key's, for an SSH key.
    pub ssh_key: Option<SshKey>,
    /// Its attachments (docs/core.md, "Attachments"), each with its file's key.
    pub attachments: Vec<Attachment>,
    /// A login's passkey, if it has one (docs/core.md, "Passkeys").
    pub passkey: Option<Passkey>,
    /// A bank account's, driver's license's, or passport's values.
    pub details: Vec<Detail>,
    /// What an edit keeps that the app doesn't show or change.
    pub kept: Kept,
    /// Its organization gives two-step codes (codes.rs): the server's
    /// `organizationUseTotp`, for an organization's item.
    pub organization_use_totp: bool,
}

/// A login's passkey (docs/core.md, "Passkeys"): upstream's first
/// `fido2Credentials` entry, what lists and signing need. Its private key
/// stays encrypted until it signs (`Passkey::key`). One whose values don't
/// open is left out, and the rest of its login still opens.
pub struct Passkey {
    /// As stored: a UUID, or `b64.` and the ID in base64url.
    pub credential_id: String,
    pub rp_id: String,
    pub rp_name: Option<String>,
    /// The site's ID for the account, base64url, as stored.
    pub user_handle: Option<String>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub counter: u32,
    pub discoverable: bool,
    pub creation_date: Option<String>,
    /// ES256 (ECDSA on P-256), the only kind the core signs with.
    pub usable: bool,
    key_value: Option<EncString>,
    item_key: SymmetricKey,
}

impl Passkey {
    /// Its private key, decrypted only now.
    pub fn key(&self) -> Result<crate::passkey::Key> {
        if !self.usable {
            return Err(Error::Refused("it's a passkey that isn't ES256 (P-256)"));
        }
        let stored = self
            .key_value
            .as_ref()
            .ok_or(Error::Damaged("a passkey with no key"))?
            .decrypt_string(&self.item_key)?;
        crate::passkey::Key::from_stored(&stored)
    }

    /// The stored credentials with this one's counter set to `counter`,
    /// encrypted under the item's key, for saving.
    pub fn with_counter(&self, stored: &serde_json::Value, counter: u32) -> serde_json::Value {
        let mut stored = stored.clone();
        if let Some(first) = stored.get_mut(0) {
            first["counter"] = serde_json::Value::String(
                self.item_key.encrypt_str(&counter.to_string()).to_string(),
            );
        }
        stored
    }

    /// Opens the first credential of `stored`, upstream's encrypted
    /// `fido2Credentials`; None if there's none or it doesn't open.
    fn open(stored: Option<&serde_json::Value>, key: &SymmetricKey) -> Option<Passkey> {
        let first = stored?.as_array()?.first()?;
        let text = |name: &str| -> Option<Option<String>> {
            match first.get(name).and_then(|v| v.as_str()) {
                None => Some(None),
                Some(raw) => EncString::parse(raw)
                    .and_then(|e| e.decrypt_string(key))
                    .ok()
                    .map(|v| Some(v.as_str().to_owned())),
            }
        };
        let credential_id = text("credentialId")??;
        let rp_id = text("rpId")??;
        let kind = (text("keyType")?, text("keyAlgorithm")?, text("keyCurve")?);
        let usable = kind
            == (
                Some("public-key".to_owned()),
                Some("ECDSA".to_owned()),
                Some("P-256".to_owned()),
            );
        let counter = match text("counter")? {
            None => 0,
            Some(n) => n.trim().parse().ok()?,
        };
        Some(Passkey {
            credential_id,
            rp_id,
            rp_name: text("rpName")?,
            user_handle: text("userHandle")?,
            user_name: text("userName")?,
            user_display_name: text("userDisplayName")?,
            counter,
            discoverable: text("discoverable")?.is_some_and(|d| d.eq_ignore_ascii_case("true")),
            creation_date: first
                .get("creationDate")
                .and_then(|v| v.as_str())
                .map(str::to_owned),
            usable,
            key_value: match first.get("keyValue").and_then(|v| v.as_str()) {
                None => None,
                Some(raw) => Some(EncString::parse(raw).ok()?),
            },
            item_key: key.clone(),
        })
    }
}

/// A login's passkeys as stored (upstream's encrypted `fido2Credentials`):
/// each one's credential ID and counter, opened with `key`, and the entry
/// itself; one whose ID doesn't open is left out.
fn stored_passkeys(
    stored: Option<&serde_json::Value>,
    key: &SymmetricKey,
) -> Vec<(String, u32, serde_json::Value)> {
    let open = |entry: &serde_json::Value, name: &str| {
        entry
            .get(name)
            .and_then(|v| v.as_str())
            .and_then(|raw| EncString::parse(raw).ok())
            .and_then(|e| e.decrypt_string(key).ok())
            .map(|v| v.as_str().to_owned())
    };
    stored
        .and_then(|s| s.as_array())
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let id = open(entry, "credentialId")?;
            let counter = open(entry, "counter")
                .and_then(|c| c.trim().parse().ok())
                .unwrap_or(0);
            Some((id, counter, entry.clone()))
        })
        .collect()
}

/// A passkey's values as stored, each encrypted, but for its date.
const PASSKEY_VALUES: &[&str] = &[
    "credentialId",
    "keyType",
    "keyAlgorithm",
    "keyCurve",
    "keyValue",
    "rpId",
    "rpName",
    "userHandle",
    "userName",
    "userDisplayName",
    "counter",
    "discoverable",
];

/// An earlier password's values as stored: the password, encrypted.
const HISTORY_VALUES: &[&str] = &["password"];

/// What's plain in either: dates.
const PLAIN_VALUES: &[&str] = &["creationDate", "lastUsedDate"];

/// Stored entries (a login's passkeys, `PASSKEY_VALUES`; its earlier
/// passwords, `HISTORY_VALUES`), each value opened with `old` and encrypted
/// again with `new`, by name: an encrypted one that doesn't open, a value of
/// a kind it doesn't know, or a name it doesn't know fails, so nothing goes
/// across that wouldn't work there. Dates go as they are.
fn resealed(
    stored: &serde_json::Value,
    encrypted: &[&str],
    old: &SymmetricKey,
    new: &SymmetricKey,
) -> Result<serde_json::Value> {
    use serde_json::Value;
    let unknown = || Error::Refused("part of this login can't be opened here");
    let entries = stored.as_array().ok_or_else(unknown)?;
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let entry = entry.as_object().ok_or_else(unknown)?;
        let mut again = serde_json::Map::new();
        for (name, value) in entry {
            let value = match value {
                Value::Null => Value::Null,
                Value::String(text) if encrypted.contains(&name.as_str()) => {
                    let opened = EncString::parse(text)
                        .and_then(|e| e.decrypt_string(old))
                        .map_err(|_| unknown())?;
                    new.encrypt_str(&opened).to_string().into()
                }
                Value::String(_) if PLAIN_VALUES.contains(&name.as_str()) => value.clone(),
                _ => return Err(unknown()),
            };
            again.insert(name.clone(), value);
        }
        out.push(Value::Object(again));
    }
    Ok(Value::Array(out))
}

/// What an attachment whose name or key doesn't open is called.
pub const CANT_OPEN_ATTACHMENT: &str = "An attachment that can't be opened";

/// An attachment: its file's name and size, and the key its file opens with.
/// The file itself stays on the server until someone saves it. One whose
/// name or key doesn't open is still listed, with no key, so the rest of its
/// item still opens.
pub struct Attachment {
    pub id: String,
    pub name: String,
    pub size: Option<u64>,
    pub key: Option<SymmetricKey>,
}

/// A file about to be attached (DESIGN.md in the meta repo, "Attachments in
/// the apps"): the new key its file is encrypted with, and what the server
/// gets, which is that key and the file's name, each encrypted with its own
/// new IV under the key the item's values are under.
pub struct NewAttachment {
    pub key: SymmetricKey,
    pub wrapped_key: String,
    pub file_name: String,
}

impl NewAttachment {
    pub(crate) fn wrapped_with(
        wrapping: &SymmetricKey,
        key: SymmetricKey,
        name: &str,
        key_iv: [u8; 16],
        name_iv: [u8; 16],
    ) -> Self {
        NewAttachment {
            wrapped_key: wrapping
                .encrypt_with_iv(&key.to_bytes(), key_iv)
                .to_string(),
            file_name: wrapping
                .encrypt_with_iv(name.as_bytes(), name_iv)
                .to_string(),
            key,
        }
    }
}

/// An SSH key (docs/core.md, "Items"): its public key and fingerprint, and
/// its private key, a secret like a password. The web vault makes and edits
/// them; the apps show and copy them.
#[derive(Clone, Default)]
pub struct SshKey {
    pub public_key: Option<String>,
    pub fingerprint: Option<String>,
    pub private_key: Option<Zeroizing<String>>,
}

/// A card's, an identity's, or an SSH key's values the app copies, reveals,
/// or fills, by name: the secrets ("cardNumber", "cardCode", "ssn",
/// "passportNumber", "licenseNumber", "sshPrivateKey"), and the plain ones
/// (`PLAIN_DETAILS`), among them the parts a form can ask for one at a time
/// (Android's autofill: a card's expiry month and year, an identity's name
/// and address parts).
pub const SECRET_DETAILS: [&str; 6] = [
    "cardNumber",
    "cardCode",
    "ssn",
    "passportNumber",
    "licenseNumber",
    "sshPrivateKey",
];
pub const PLAIN_DETAILS: [&str; 23] = [
    "sshPublicKey",
    "sshFingerprint",
    "cardholderName",
    "expiration",
    "fullName",
    "company",
    "email",
    "phone",
    "identityUsername",
    "address",
    "expMonth",
    "expYear",
    "title",
    "firstName",
    "middleName",
    "lastName",
    "address1",
    "address2",
    "address3",
    "city",
    "state",
    "postalCode",
    "country",
];

impl Item {
    /// In use: neither in the trash nor archived. Only these are listed and
    /// searched, judged by Health, reminded about, and offered for filling
    /// and as passkeys (the web vault's lists, search, and autofill leave
    /// archived ones out too); the others stay in the vault as the server
    /// sent them.
    pub fn in_use(&self) -> bool {
        !self.deleted && !self.archived
    }

    /// Whether a value, by the name the app reveals and copies it with
    /// ("password", "field:2", "cardNumber", "bankAccount.iban"), is one of
    /// the item's secrets, which someone whose shared folder hides
    /// passwords is never given (docs/core.md, "Folders and permissions").
    /// Only the values known to be plain aren't: the username, the notes, a
    /// card's, an identity's, or an SSH key's plain details
    /// (`PLAIN_DETAILS`), a newer kind's plain ones, and plain text or
    /// yes-or-no custom fields. Anything else, a name added later included,
    /// is a secret.
    pub fn is_secret(&self, what: &str) -> bool {
        let plain = match what {
            "username" | "notes" => true,
            what if PLAIN_DETAILS.contains(&what) => true,
            what if what.contains('.') => self.details.iter().any(|d| d.key == what && !d.secret),
            other => other
                .strip_prefix("field:")
                .and_then(|i| i.parse::<usize>().ok())
                .and_then(|i| self.fields.get(i))
                .is_some_and(|f| !f.hidden),
        };
        !plain
    }

    /// One of a card's or an identity's values (`SECRET_DETAILS`,
    /// `PLAIN_DETAILS`); None if it hasn't that one.
    pub fn detail(&self, what: &str) -> Option<Zeroizing<String>> {
        let text = |t: &Option<String>| t.clone().filter(|t| !t.is_empty()).map(Zeroizing::new);
        let secret = |t: &Option<Zeroizing<String>>| {
            t.as_ref()
                .filter(|t| !t.is_empty())
                .map(|t| Zeroizing::new(t.as_str().to_owned()))
        };
        if let Some(key) = &self.ssh_key {
            return match what {
                "sshPrivateKey" => secret(&key.private_key),
                "sshPublicKey" => text(&key.public_key),
                "sshFingerprint" => text(&key.fingerprint),
                _ => None,
            };
        }
        if let Some(card) = &self.card {
            return match what {
                "cardNumber" => secret(&card.number),
                "cardCode" => secret(&card.code),
                "cardholderName" => text(&card.cardholder_name),
                "expiration" => card.expiration().map(Zeroizing::new),
                "expMonth" => text(&card.exp_month),
                "expYear" => text(&card.exp_year),
                _ => None,
            };
        }
        let id = self.identity.as_ref()?;
        match what {
            "ssn" => secret(&id.ssn),
            "passportNumber" => secret(&id.passport_number),
            "licenseNumber" => secret(&id.license_number),
            "fullName" => Some(id.full_name())
                .filter(|n| !n.is_empty())
                .map(Zeroizing::new),
            "company" => text(&id.company),
            "email" => text(&id.email),
            "phone" => text(&id.phone),
            "identityUsername" => text(&id.username),
            "address" => id.address().map(Zeroizing::new),
            "title" => text(&id.title),
            "firstName" => text(&id.first_name),
            "middleName" => text(&id.middle_name),
            "lastName" => text(&id.last_name),
            "address1" => text(&id.address1),
            "address2" => text(&id.address2),
            "address3" => text(&id.address3),
            "city" => text(&id.city),
            "state" => text(&id.state),
            "postalCode" => text(&id.postal_code),
            "country" => text(&id.country),
            _ => None,
        }
    }
}

/// A card's details (docs/core.md, "Items"). The number and the security
/// code are secrets, like a password.
#[derive(Clone, Default)]
pub struct Card {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub number: Option<Zeroizing<String>>,
    pub code: Option<Zeroizing<String>>,
}

impl Card {
    /// "Visa, *1111": the brand and the number's last 4 digits, as lists
    /// show a card. A number of 4 digits or fewer shows none of them.
    pub fn summary(&self) -> String {
        let last4: Option<String> = self.number.as_ref().and_then(|n| {
            let digits: Vec<char> = n.chars().filter(char::is_ascii_digit).collect();
            (digits.len() > 4).then(|| digits[digits.len() - 4..].iter().collect())
        });
        match (self.brand.as_deref().filter(|b| !b.is_empty()), last4) {
            (Some(brand), Some(last4)) => format!("{brand}, *{last4}"),
            (Some(brand), None) => brand.to_owned(),
            (None, Some(last4)) => format!("*{last4}"),
            (None, None) => String::new(),
        }
    }

    /// "07/2029", or what there is of it.
    pub fn expiration(&self) -> Option<String> {
        let month = self
            .exp_month
            .as_deref()
            .filter(|m| !m.trim().is_empty())
            .map(|m| format!("{:0>2}", m.trim()));
        match (
            month,
            self.exp_year.as_deref().filter(|y| !y.trim().is_empty()),
        ) {
            (Some(m), Some(y)) => Some(format!("{m}/{y}")),
            (Some(m), None) => Some(m),
            (None, Some(y)) => Some(y.to_owned()),
            (None, None) => None,
        }
    }
}

/// An identity's details (docs/core.md, "Items"). The Social Security,
/// passport, and license numbers are secrets, like a password.
#[derive(Clone, Default)]
pub struct Identity {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub company: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub username: Option<String>,
    pub ssn: Option<Zeroizing<String>>,
    pub passport_number: Option<Zeroizing<String>>,
    pub license_number: Option<Zeroizing<String>>,
}

impl Identity {
    /// "Ms Ana María López": the name, as lists show an identity.
    pub fn full_name(&self) -> String {
        [
            &self.title,
            &self.first_name,
            &self.middle_name,
            &self.last_name,
        ]
        .iter()
        .filter_map(|p| p.as_deref())
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
    }

    /// The address, a line each: the street lines, then "City, State
    /// Postal code", then the country.
    pub fn address(&self) -> Option<String> {
        let place = [&self.city, &self.state]
            .iter()
            .filter_map(|p| p.as_deref())
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        let place = [Some(place.as_str()), self.postal_code.as_deref()]
            .iter()
            .flatten()
            .filter(|p| !p.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
        let lines: Vec<&str> = [
            self.address1.as_deref(),
            self.address2.as_deref(),
            self.address3.as_deref(),
            Some(place.as_str()),
            self.country.as_deref(),
        ]
        .into_iter()
        .flatten()
        .filter(|l| !l.is_empty())
        .collect();
        (!lines.is_empty()).then(|| lines.join("\n"))
    }
}

/// What editing an item keeps that the app doesn't show or change
/// (docs/core.md, "Editing keeps what the app doesn't show"): the item's
/// own key, whether it asks for the master password, its password history,
/// its passkeys, and the custom fields the editor doesn't edit. The
/// encrypted parts are kept as the server sent them, under the item's key.
#[derive(Default)]
pub struct Kept {
    /// The item's own key, as sent (under its owner's key), and opened.
    pub key: Option<String>,
    pub item_key: Option<SymmetricKey>,
    /// 1: ask for the master password before its secrets are used.
    pub reprompt: u8,
    /// Earlier passwords, newest first, encrypted as sent.
    pub password_history: Vec<serde_json::Value>,
    /// A note's own data, as sent.
    pub secure_note: Option<serde_json::Value>,
    /// A login's passkeys, whether it fills on page load, and when its
    /// password last changed, as sent.
    pub fido2_credentials: Option<serde_json::Value>,
    pub autofill_on_page_load: Option<bool>,
    pub password_revision_date: Option<String>,
    /// A login's websites as sent, encrypted: an edit by someone who can't
    /// see the item's passwords sends them back exactly so (`encrypt_item_from`).
    pub uris_sent: Option<serde_json::Value>,
    /// Each of `fields`' upstream type (0 text, 1 hidden, 2 yes or no, 3
    /// linked) and what a linked one is linked to.
    pub field_kinds: Vec<(u8, Option<serde_json::Value>)>,
    /// When the person archived it, as the server sent it. Every save sends
    /// it back as it is: a save without it unarchives the item (the server's
    /// `update_cipher_from_data`).
    pub archived_date: Option<String>,
}

/// A website's checksum, as upstream writes it: base64 of the address's SHA-256.
pub(crate) fn uri_checksum(uri: &str) -> String {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    base64::engine::general_purpose::STANDARD.encode(Sha256::digest(uri.as_bytes()))
}

/// Upstream keeps the 5 newest earlier passwords.
const PASSWORD_HISTORY: usize = 5;

/// Now, as upstream's dates are written (ISO 8601, UTC, milliseconds).
pub(crate) fn now_iso8601() -> String {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    iso8601(since.as_secs(), since.subsec_millis())
}

/// Seconds since 1970 as a date, by the proleptic Gregorian calendar
/// (Howard Hinnant's days-to-civil).
pub(crate) fn iso8601(secs: u64, millis: u32) -> String {
    let days = (secs / 86_400) as i64;
    let rest = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// An item as the person edits it, before it's encrypted.
#[derive(Default)]
pub struct ItemDraft {
    /// A secure note; else a login, unless it's a card or an identity.
    pub note: bool,
    /// A card's details, for a card.
    pub card: Option<Card>,
    /// An identity's details, for an identity.
    pub identity: Option<Identity>,
    pub name: String,
    pub notes: Option<Zeroizing<String>>,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub totp: Option<Zeroizing<String>>,
    pub uris: Vec<String>,
    pub fields: Vec<Field>,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub favorite: bool,
    /// A new item from a template (templates.rs): its id and name, which go
    /// with the item as the web vault records them. An edit keeps whatever
    /// template the item came from.
    pub template: Option<(String, String)>,
    /// The editor's kinds for the fields (templates.rs, `Typing`), written
    /// into the item's template marker, or into its definition for a custom
    /// template, as the web vault's editor writes them, so a renamed field
    /// keeps its kind; None keeps them as they are. An item from no template
    /// has nowhere to keep them.
    pub typing: Option<crate::templates::Typing>,
    /// "Create template" and "Save as template": this new note is a custom
    /// template whose new items are logins or notes, with a fresh id.
    pub new_template: Option<crate::templates::Base>,
    /// The editor's "Expires" and "Remind me" (expiration.rs), replacing
    /// the item's; None keeps the item's as they are.
    pub expiration: Option<Expiration>,
    /// The editor's "Ask for master password": whether the item asks for the
    /// master password before its secrets are used, as upstream's `reprompt`;
    /// None keeps what the item (or the version restored) does, and a new
    /// item doesn't ask.
    pub reprompt: Option<bool>,
    /// The editor's "Icon" (picked_icon.rs), for a login: Some(None) takes
    /// its picked icon away, Some(Some) gives it one in the field's own
    /// form, and None keeps what the item has.
    pub icon: Option<Option<crate::picked_icon::PickedIcon>>,
}

/// An item's expiration date and when it reminds, as the editor sets them:
/// no date clears both, and the default reminder days aren't stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Expiration {
    pub date: Option<crate::expiration::Date>,
    pub remind: crate::expiration::Remind,
}

impl Expiration {
    /// The fields they're kept in, as (name, value): the date, then the
    /// reminder days unless they're the default.
    pub fn fields(&self) -> Vec<(&'static str, String)> {
        let Some(date) = self.date else {
            return Vec::new();
        };
        let mut fields = vec![(EXPIRES_FIELD, date.iso())];
        if let Some(remind) = self.remind.stored() {
            fields.push((crate::expiration::REMIND_FIELD, remind));
        }
        fields
    }
}

impl ItemDraft {
    /// What kind of item it makes.
    pub fn kind(&self) -> ItemKind {
        if self.card.is_some() {
            ItemKind::Card
        } else if self.identity.is_some() {
            ItemKind::Identity
        } else if self.note {
            ItemKind::SecureNote
        } else {
            ItemKind::Login
        }
    }

    /// A draft of an opened item, to edit.
    pub fn of(item: &Item) -> ItemDraft {
        let copy = |z: &Option<Zeroizing<String>>| {
            z.as_ref().map(|v| Zeroizing::new(v.as_str().to_owned()))
        };
        ItemDraft {
            note: item.kind == ItemKind::SecureNote,
            card: item.card.clone(),
            identity: item.identity.clone(),
            name: item.name.clone(),
            notes: copy(&item.notes),
            username: item.username.clone(),
            password: copy(&item.password),
            totp: copy(&item.totp),
            uris: item.uris.clone(),
            // The fields the editor edits: the person's own text and hidden
            // ones (Kept).
            fields: item
                .fields
                .iter()
                .zip(&item.kept.field_kinds)
                .filter(|(f, (kind, _))| f.edited_by_the_app(*kind))
                .map(|(f, _)| Field {
                    name: f.name.clone(),
                    value: Zeroizing::new(f.value.as_str().to_owned()),
                    hidden: f.hidden,
                    boolean: f.boolean,
                })
                .collect(),
            folder_id: item.folder_id.clone(),
            organization_id: item.organization_id.clone(),
            favorite: item.favorite,
            template: None,
            typing: None,
            new_template: None,
            expiration: None,
            reprompt: None,
            icon: None,
        }
    }
}

/// For the app's tests (the test-hooks feature, never in a release): items
/// given expiration dates and reminder days, and more fields, as if the web
/// vault had set them, whenever a vault opens, since a test's sample vault
/// is encrypted.
#[cfg(feature = "test-hooks")]
pub mod test_hooks {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use zeroize::Zeroizing;

    use super::{Field, Item, EXPIRES_FIELD};
    use crate::expiration::REMIND_FIELD;

    /// By item id: the date ("YYYY-MM-DD"), and the reminder days, if any.
    pub static EXPIRING: Mutex<BTreeMap<String, (String, Option<String>)>> =
        Mutex::new(BTreeMap::new());

    /// A field to add: its name, value, and upstream type.
    pub type Given = (String, String, u8);

    /// By item id: fields to add after its own, such as a template's
    /// definition or marker and its typed fields.
    pub static FIELDS: Mutex<BTreeMap<String, Vec<Given>>> = Mutex::new(BTreeMap::new());

    pub(super) fn add_fields(items: &mut [Item]) {
        let given = FIELDS.lock().unwrap_or_else(|p| p.into_inner());
        for item in items.iter_mut() {
            for (name, value, kind) in given.get(&item.id).into_iter().flatten() {
                item.fields.push(Field {
                    name: name.clone(),
                    value: Zeroizing::new(value.clone()),
                    hidden: *kind == 1,
                    boolean: *kind == 2,
                });
                item.kept.field_kinds.push((*kind, None));
            }
        }
    }

    pub(super) fn expire(items: &mut [Item]) {
        let given = EXPIRING.lock().unwrap_or_else(|p| p.into_inner());
        for item in items.iter_mut() {
            let Some((date, remind)) = given.get(&item.id) else {
                continue;
            };
            let mut at = 0;
            while at < item.fields.len() {
                if item.fields[at].name == EXPIRES_FIELD || item.fields[at].name == REMIND_FIELD {
                    item.fields.remove(at);
                    item.kept.field_kinds.remove(at);
                } else {
                    at += 1;
                }
            }
            for (name, value) in [(EXPIRES_FIELD, Some(date)), (REMIND_FIELD, remind.as_ref())] {
                if let Some(value) = value {
                    item.fields.push(Field {
                        name: name.to_owned(),
                        value: Zeroizing::new(value.clone()),
                        hidden: false,
                        boolean: false,
                    });
                    item.kept.field_kinds.push((0, None));
                }
            }
        }
    }
}

/// An item that doesn't open, and why: shown in the list as such, never guessed at.
pub struct DamagedItem {
    pub id: String,
    pub error: Error,
}

pub struct Vault {
    pub user_id: String,
    pub email: String,
    /// The person has Premium's features, of their own or through an
    /// organization or an MSP, as the last sync said (codes.rs).
    pub premium: bool,
    pub folders: HashMap<String, String>,
    pub collections: HashMap<String, String>,
    /// Each collection's organization.
    pub collection_orgs: HashMap<String, String>,
    /// What the person can do in each collection (shared folder).
    pub collection_grids: HashMap<String, Grid>,
    /// Each shared folder's icon and color, opened, for those that have one.
    pub collection_looks: HashMap<String, crate::places::Look>,
    /// The person's own folder in each organization that made them one, by
    /// organization (the meta repo's DESIGN.md, "Work and personal").
    pub own_folders: HashMap<String, String>,
    /// Each organization's email domains and work sites, for the classifier
    /// (work_or_personal.rs), together.
    pub org_domains: Vec<String>,
    pub work_sites: Vec<String>,
    /// When an import sorted each item, by id, as the server says it to
    /// the item's person (sort_fix.rs): only those it marked.
    pub sorted_at: HashMap<String, String>,
    /// The organizations with "Remove individual vault" on, in the order
    /// the profile lists them, each with its MSP's name where it's an MSP's
    /// client: what a work account's contents belong to (company_notice.rs).
    pub work_organizations: Vec<(String, Option<String>)>,
    /// A work account: one of its organizations has "Remove individual
    /// vault" on, whether or not it binds the person (the meta repo's
    /// DESIGN.md, "Work and personal", "Nudges both ways"). Any other
    /// account is a personal one.
    pub work_account: bool,
    pub organizations: HashMap<String, String>,
    /// The organizations whose key the person has where they may make shared
    /// folders (`OrganizationData::makes_folders`).
    pub makes_folders: std::collections::HashSet<String>,
    /// The organizations whose key the person has whose event log takes
    /// what the apps report about their items (upstream's `useEvents`;
    /// activity.rs): none for a local vault.
    pub uses_events: std::collections::HashSet<String>,
    pub items: Vec<Item>,
    pub damaged: Vec<DamagedItem>,
    /// The account's Sends, each opened with the user key (send.rs).
    pub sends: Vec<crate::send::Send>,
    /// The item types its organizations' "Remove card item type" policy
    /// removes (restricted_types.rs): no new item may be one.
    pub restricted: RestrictedTypes,
    /// The organization whose "Remove individual vault" policy binds the
    /// person, by name (import.rs, `keeping_items_out`): the server refuses
    /// their own items then, new ones and edits, so a passkey goes in none
    /// of their own logins (matching.rs, `passkey_target`).
    pub keeps_items_out: Option<String>,
    /// The items that policy leaves out, by id: in none of the above.
    hidden: HashSet<String>,
    keys: Keyring,
}

struct Keyring {
    user: SymmetricKey,
    /// The person's RSA private key: always there for an account
    /// (`Vault::open` refuses a profile without one), never for a local
    /// vault (`open_local`). It no longer opens organization keys: those are
    /// `pq1.` wraps to the account's quantum-safe key (DESIGN.md in the meta
    /// repo, "Quantum-safe encryption").
    private: Option<PrivateKey>,
    organizations: HashMap<String, SymmetricKey>,
    /// The account's quantum-safe key pair, once open: never for a local
    /// vault, nor for an account whose pair is missing or damaged.
    hybrid: Option<HybridKey>,
    /// Why each organization whose key didn't open didn't: "made by a newer
    /// app" for a format or suite this version doesn't know, damaged for
    /// anything else, an RSA wrap included. Its items say so.
    unopened: HashMap<String, Error>,
}

fn parse_opt(value: &Option<String>) -> Result<Option<EncString>> {
    value.as_deref().map(EncString::parse).transpose()
}

fn open_text(value: &Option<String>, key: &SymmetricKey) -> Result<Option<Zeroizing<String>>> {
    parse_opt(value)?.map(|e| e.decrypt_string(key)).transpose()
}

fn plain(value: Option<Zeroizing<String>>) -> Option<String> {
    value.map(|v| v.as_str().to_owned())
}

impl Vault {
    /// Opens a sync with the master password: the master key from the KDF the
    /// prelogin gave (checked first), then the user key, the private key,
    /// organization keys, folders, collections, and items.
    pub fn unlock(sync: &Sync, prelogin: &Prelogin, password: &str) -> Result<Vault> {
        Vault::open(sync, user_key_from_password(sync, prelogin, password)?)
    }

    /// Whether `password` is this account's master password, checked the
    /// way unlocking checks it (docs/core.md, "Asking for the master password
    /// again"): it must open the kept protected user key to the key this
    /// vault is open with. Nothing is kept or sent.
    pub fn is_master_password(
        &self,
        sync: &Sync,
        prelogin: &Prelogin,
        password: &str,
    ) -> Result<bool> {
        match user_key_from_password(sync, prelogin, password) {
            Ok(user) => Ok(user == self.keys.user),
            Err(Error::WrongPassword) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Opens a sync with the user key itself (after unlocking another way).
    pub fn open(sync: &Sync, user: SymmetricKey) -> Result<Vault> {
        let private_der = EncString::parse(
            sync.profile
                .private_key
                .as_deref()
                .ok_or(Error::Malformed("a profile with no private key".into()))?,
        )?
        .decrypt(&user)?;
        let private = PrivateKey::from_pkcs8_der(&private_der)?;
        // The quantum-safe key: an account made before it has none, and a
        // damaged one leaves its organizations' items damaged, never the
        // vault.
        let hybrid = sync
            .profile
            .keykeeper_kem_private_key
            .as_deref()
            .map(|text| HybridKey::open_private_form(text, &user));
        Ok(Vault::open_with(sync, user, Some(private), hybrid))
    }

    /// Opens a local vault's items (local/items.rs, which makes a sync of
    /// its body), as `open` opens an account's, with no RSA private key: a
    /// local vault has no organizations, so there's nothing for one to open,
    /// and an item that names an organization is damaged. Nothing in it
    /// fails as a whole: an item that doesn't open is damaged, and the rest
    /// open.
    pub fn open_local(sync: &Sync, user: SymmetricKey) -> Vault {
        Vault::open_with(sync, user, None, None)
    }

    /// What `open` and `open_local` share, once the private key, if any, is
    /// open: nothing here fails as a whole.
    fn open_with(
        sync: &Sync,
        user: SymmetricKey,
        private: Option<PrivateKey>,
        hybrid: Option<Result<HybridKey>>,
    ) -> Vault {
        let mut organizations = HashMap::new();
        let mut organization_keys = HashMap::new();
        let mut unopened = HashMap::new();
        for org in &sync.profile.organizations {
            organizations.insert(org.id.clone(), org.name.clone());
            // An organization whose key doesn't open leaves its items
            // damaged, not the vault. Its key is a `pq1.` wrap to the
            // account's quantum-safe key, for this organization and this
            // person; anything else, an RSA wrap included, is refused.
            let Some(key) = &org.key else {
                continue;
            };
            let opened = match &hybrid {
                Some(Ok(hybrid)) => hybrid.open_key(
                    key,
                    Purpose::OrganizationKey,
                    &[org.id.as_str(), sync.profile.id.as_str()],
                ),
                Some(Err(e)) => Err(e.clone()),
                None => Err(Error::Damaged("this account has no quantum-safe key")),
            };
            match opened {
                Ok(key) => {
                    organization_keys.insert(org.id.clone(), key);
                }
                Err(e) => {
                    unopened.insert(org.id.clone(), e);
                }
            }
        }
        let makes_folders = sync
            .profile
            .organizations
            .iter()
            .filter(|o| o.makes_folders() && organization_keys.contains_key(&o.id))
            .map(|o| o.id.clone())
            .collect();
        let uses_events = sync
            .profile
            .organizations
            .iter()
            .filter(|o| o.use_events && organization_keys.contains_key(&o.id))
            .map(|o| o.id.clone())
            .collect();
        let keys = Keyring {
            user,
            private,
            organizations: organization_keys,
            hybrid: hybrid.and_then(Result::ok),
            unopened,
        };

        let folders = sync
            .folders
            .iter()
            .filter_map(|f| {
                let name = EncString::parse(&f.name)
                    .and_then(|e| e.decrypt_string(&keys.user))
                    .ok()?;
                Some((f.id.clone(), name.as_str().to_owned()))
            })
            .collect();
        let collections = sync
            .collections
            .iter()
            .filter_map(|c| {
                let key = keys.organizations.get(&c.organization_id)?;
                let name = EncString::parse(&c.name)
                    .and_then(|e| e.decrypt_string(key))
                    .ok()?;
                Some((c.id.clone(), name.as_str().to_owned()))
            })
            .collect();

        let collection_orgs = sync
            .collections
            .iter()
            .map(|c| (c.id.clone(), c.organization_id.clone()))
            .collect();
        let collection_grids = sync
            .collections
            .iter()
            .map(|c| (c.id.clone(), c.grid()))
            .collect();
        // A look that doesn't open, or isn't one, is the plain folder: a
        // folder's icon is never worth an error.
        let collection_looks = sync
            .collections
            .iter()
            .filter_map(|c| {
                let key = keys.organizations.get(&c.organization_id)?;
                let text = EncString::parse(c.keykeeper_look.as_deref()?)
                    .and_then(|e| e.decrypt_string(key))
                    .ok()?;
                Some((c.id.clone(), crate::places::parse_look(&text)?))
            })
            .collect();
        // The person's own folder in each organization, where the server
        // made one and its name opens, so it's a folder they can use here.
        let own_folders = sync
            .collections
            .iter()
            .filter(|c| c.is_own_folder() && keys.organizations.contains_key(&c.organization_id))
            .map(|c| (c.organization_id.clone(), c.id.clone()))
            .collect();
        let mut org_domains: Vec<String> = sync
            .profile
            .organizations
            .iter()
            .flat_map(|o| o.keykeeper_email_domains.iter().cloned())
            .collect();
        org_domains.sort();
        org_domains.dedup();
        let mut work_sites: Vec<String> = sync
            .profile
            .organizations
            .iter()
            .flat_map(|o| o.keykeeper_work_sites.iter().cloned())
            .collect();
        work_sites.sort();
        work_sites.dedup();
        let sorted_at = sync
            .ciphers
            .iter()
            .filter_map(|c| Some((c.id.clone(), c.keykeeper_sorted_at.clone()?)))
            .collect();
        let work_organizations: Vec<(String, Option<String>)> = sync
            .profile
            .organizations
            .iter()
            .filter(|o| {
                sync.policies.as_array().into_iter().flatten().any(|p| {
                    p["type"].as_u64() == Some(5)
                        && p["enabled"] == true
                        && p["organizationId"] == o.id.as_str()
                })
            })
            .map(|o| (o.id.clone(), o.keykeeper_msp_name.clone()))
            .collect();
        let work_account = sync.policies.as_array().into_iter().flatten().any(|p| {
            p["type"].as_u64() == Some(5)
                && p["enabled"] == true
                && sync
                    .profile
                    .organizations
                    .iter()
                    .any(|o| p["organizationId"] == o.id.as_str())
        });
        let restricted = RestrictedTypes::read(
            &sync.policies,
            sync.profile.organizations.iter().map(|o| o.id.as_str()),
        );
        let memberships = sync
            .profile
            .organizations
            .iter()
            .map(|o| crate::import::Membership {
                organization: &o.id,
                name: &o.name,
                role: o.role.and_then(|r| u64::try_from(r).ok()),
            })
            .chain(
                sync.profile
                    .organizations_new
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(crate::import::Membership::of),
            );
        let keeps_items_out = crate::import::keeping_items_out(&sync.policies, memberships);
        let mut items = Vec::new();
        let mut damaged = Vec::new();
        let mut hidden = HashSet::new();
        for cipher in &sync.ciphers {
            // Left out of everything, as if it weren't there, never opened.
            if restricted.hides(cipher.kind, cipher.organization_id.as_deref()) {
                hidden.insert(cipher.id.clone());
                continue;
            }
            match keys.open_item(cipher) {
                Ok(item) => items.push(item),
                Err(error) => damaged.push(DamagedItem {
                    id: cipher.id.clone(),
                    error,
                }),
            }
        }
        items.sort_by_key(|i| i.name.to_lowercase());
        #[cfg(feature = "test-hooks")]
        {
            test_hooks::add_fields(&mut items);
            test_hooks::expire(&mut items);
        }

        Vault {
            user_id: sync.profile.id.clone(),
            email: sync.profile.email.clone(),
            premium: sync.profile.has_premium(),
            folders,
            collections,
            collection_orgs,
            collection_grids,
            collection_looks,
            own_folders,
            org_domains,
            work_sites,
            sorted_at,
            work_organizations,
            work_account,
            organizations,
            makes_folders,
            uses_events,
            items,
            damaged,
            sends: crate::send::open_all(&sync.sends, &keys.user),
            restricted,
            keeps_items_out,
            hidden,
            keys,
        }
    }

    /// The person's own folder in this organization, if it made them one.
    pub fn own_folder(&self, organization_id: &str) -> Option<&str> {
        self.own_folders.get(organization_id).map(String::as_str)
    }

    /// What this account tells the classifier as the work account
    /// (work_or_personal.rs): its organizations' email domains and work
    /// sites, the websites of the logins in its organizations' shared
    /// folders, its email, and its logins' usernames. The person's own
    /// folder isn't the organization's word on a site: what an import sorted
    /// there, wrongly perhaps, would make every login for that site Work.
    /// Items in the trash count for nothing.
    pub fn work_side(&self) -> crate::work_or_personal::WorkSide {
        let logins = self
            .items
            .iter()
            .filter(|i| i.kind == ItemKind::Login && !i.deleted);
        crate::work_or_personal::WorkSide {
            org_domains: self.org_domains.clone(),
            work_sites: self.work_sites.clone(),
            shared_websites: logins
                .clone()
                .filter(|i| i.organization_id.is_some())
                .filter(|i| {
                    i.collection_ids.is_empty()
                        || i.collection_ids
                            .iter()
                            .any(|c| !self.own_folders.values().any(|own| own == c))
                })
                .flat_map(|i| i.uris.iter().cloned())
                .collect(),
            email: self.email.clone(),
            usernames: logins.filter_map(|i| i.username.clone()).collect(),
        }
    }

    /// What this account tells the classifier as the personal account: its
    /// email and its logins' usernames, on this device only.
    pub fn personal_side(&self) -> crate::work_or_personal::PersonalSide {
        crate::work_or_personal::PersonalSide {
            email: self.email.clone(),
            usernames: self
                .items
                .iter()
                .filter(|i| i.kind == ItemKind::Login && !i.deleted)
                .filter_map(|i| i.username.clone())
                .collect(),
        }
    }

    /// Whether the item with this id is one an organization's "Remove card
    /// item type" policy leaves out: nothing may be done with it here.
    pub fn hides(&self, id: &str) -> bool {
        self.hidden.contains(id)
    }

    /// A shared folder's name, encrypted with its organization's key, as the
    /// web vault encrypts it for a new one.
    pub fn encrypt_collection_name(&self, organization_id: &str, name: &str) -> Result<String> {
        let key = self
            .keys
            .organizations
            .get(organization_id)
            .ok_or(Error::Damaged("that organization's key doesn't open"))?;
        Ok(key.encrypt_str(name).to_string())
    }

    /// One of the account's Sends.
    pub fn send(&self, id: &str) -> Option<&crate::send::Send> {
        self.sends.iter().find(|s| s.id == id)
    }

    /// What the person may do with an item (docs/core.md, "Folders and
    /// permissions"): everything with their own; with an organization's, the
    /// most open of its shared folders they have, as the server decides,
    /// held to what the server says of the item itself. An organization's
    /// item in none of the person's shared folders (an admin's view of one
    /// with no folder) goes by the item's own fields.
    /// Whether the person is a confirmed member of an organization: one
    /// whose key they have.
    pub fn in_an_organization(&self) -> bool {
        !self.keys.organizations.is_empty()
    }

    pub fn grid(&self, item: &Item) -> Grid {
        if item.organization_id.is_none() {
            return Grid::ALL;
        }
        let folders = self.item_grids(item);
        let mut grid = folders.iter().copied().reduce(Grid::or).unwrap_or(Grid {
            see_passwords: item.view_password,
            create: false,
            edit: item.editable,
            delete: item.deletable,
            export: false,
            share: item.editable && item.view_password,
            print: item.view_password,
            view_history: true,
            manage: false,
        });
        grid.edit &= item.editable;
        grid.see_passwords &= item.view_password;
        grid.delete &= item.deletable;
        grid
    }

    /// The person's grid in each of an item's shared folders they have.
    fn item_grids(&self, item: &Item) -> Vec<Grid> {
        item.collection_ids
            .iter()
            .filter_map(|c| self.collection_grids.get(c).copied())
            .collect()
    }

    /// Whether the person may clear an item's history, or delete one of its
    /// versions: as the server decides, view item history and delete in the
    /// same shared folder (or their own item).
    pub fn may_clear_history(&self, item: &Item) -> bool {
        if item.organization_id.is_none() {
            return true;
        }
        let folders = self.item_grids(item);
        if folders.is_empty() {
            return item.deletable;
        }
        folders.iter().any(|g| g.view_history && g.delete)
    }

    /// The organization that keeps this item out of Personal, by name: one
    /// of the person's own items, where an organization's "Remove individual
    /// vault" binds them (`keeps_items_out`). The server refuses any change
    /// to it then, though it may still be favorited, archived, trashed, or
    /// moved to a shared folder in the web vault.
    pub fn keeps_out(&self, item: &Item) -> Option<&str> {
        if item.organization_id.is_some() {
            return None;
        }
        self.keeps_items_out.as_deref()
    }

    /// Encrypts a draft as the server takes it (upstream's cipher request):
    /// a new item under its organization's key, or the user key, without an
    /// item key, like the other apps. Pass the item being edited, if any, so
    /// the server can refuse an edit to a version that's since changed. An
    /// edit keeps what the app doesn't show or change (`Kept`), under the
    /// item's own key if it has one, and puts a changed password, and each
    /// changed or removed hidden field, in its history, as upstream's apps do.
    pub fn encrypt_item(
        &self,
        draft: &ItemDraft,
        editing: Option<&Item>,
    ) -> Result<serde_json::Value> {
        self.encrypt_item_with(draft, editing, None)
    }

    /// The key an item's values are encrypted with: its own item key if it
    /// has one, else its owner's (the organization's, or the user's).
    pub fn value_key<'a>(
        &'a self,
        draft: &ItemDraft,
        editing: Option<&'a Item>,
    ) -> Result<&'a SymmetricKey> {
        if let Some(key) = editing.and_then(|i| i.kept.item_key.as_ref()) {
            return Ok(key);
        }
        match &draft.organization_id {
            Some(org) => self
                .keys
                .organizations
                .get(org)
                .ok_or(Error::Damaged("that organization's key doesn't open")),
            None => Ok(&self.keys.user),
        }
    }

    /// `encrypt_item`, with the login's passkeys (`fido2Credentials`, already
    /// encrypted) in place of the ones it has: a passkey's raised counter.
    pub fn encrypt_item_with(
        &self,
        draft: &ItemDraft,
        editing: Option<&Item>,
        passkeys: Option<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        self.encrypt_item_from(draft, editing, editing, passkeys)
    }

    /// One of an item's past versions (history.rs), as the server sent it,
    /// opened as the item is: under its own key, or its owner's.
    pub fn open_version(&self, cipher: &serde_json::Value) -> Result<Item> {
        let data: CipherData = serde_json::from_value(cipher.clone())
            .map_err(|e| Error::Malformed(format!("a version the core can't read ({e})")))?;
        self.keys.open_item(&data)
    }

    /// Puts an item back as one of its versions had it, as a normal edit
    /// (passbundle-clients, item-versions.ts, `restoredView`): the version's
    /// contents (its name, notes, fields, websites and how they match, its
    /// passkeys, and whether it asks for the master password), and the item
    /// as it is now for the rest (its folder, favorite, owner, shared
    /// folders, attachments, and key). The password it replaces goes into
    /// its history, as any edit's does. Refused for a version of another
    /// kind, owner, or key, which only the web vault restores.
    ///
    /// A passkey the item still has is kept as it is now, with the higher
    /// of its counters (signing in raises it, and a site refuses one that
    /// goes back); one the version doesn't have goes (`restore_drops`).
    pub fn encrypt_restore(&self, version: &Item, current: &Item) -> Result<serde_json::Value> {
        if version.kind != current.kind
            || version.organization_id != current.organization_id
            || version.kept.key != current.kept.key
        {
            return Err(Error::Refused(
                "this version is of another kind, owner, or key; restore it in the web vault",
            ));
        }
        let mut draft = ItemDraft::of(version);
        draft.folder_id = current.folder_id.clone();
        draft.favorite = current.favorite;
        let key = self.item_value_key(current)?;
        let now = stored_passkeys(current.kept.fido2_credentials.as_ref(), key);
        let passkeys = version
            .kept
            .fido2_credentials
            .as_ref()
            .and_then(|stored| stored.as_array())
            .map(|then| {
                serde_json::Value::Array(
                    then.iter()
                        .map(|entry| {
                            let opened = stored_passkeys(Some(&serde_json::json!([entry])), key);
                            let still = opened.first().and_then(|(id, counter, _)| {
                                now.iter().find(|(now_id, now_counter, _)| {
                                    now_id == id && now_counter >= counter
                                })
                            });
                            match still {
                                Some((_, _, now_entry)) => now_entry.clone(),
                                None => entry.clone(),
                            }
                        })
                        .collect(),
                )
            });
        self.encrypt_item_from(&draft, Some(current), Some(version), passkeys)
    }

    /// A login of the person's other account on this device (`from`) as a
    /// new one here (sort_fix.rs): in the organization given, or Personal,
    /// with everything it has, opened with its old key and encrypted again
    /// with its new owner's. That's what the editor shows, and what it
    /// doesn't: its passkeys, earlier passwords, how each website matches,
    /// its icon, expiration, template and fill rules, whether it asks for
    /// the master password, and whether it's archived or a favorite. Its
    /// folder stays behind (folders are each account's own), and so do its
    /// files, which the caller checks for. Refused if any of it doesn't
    /// open, so nothing goes missing unsaid.
    pub fn encrypt_moved(
        &self,
        from: &Vault,
        item: &Item,
        organization_id: Option<&str>,
    ) -> Result<serde_json::Value> {
        let old = from.item_value_key(item)?;
        let new = self.owner_key(organization_id)?;
        let mut draft = ItemDraft::of(item);
        draft.folder_id = None;
        draft.organization_id = organization_id.map(str::to_owned);
        let passkeys = item
            .kept
            .fido2_credentials
            .as_ref()
            .filter(|stored| !stored.is_null())
            .map(|stored| resealed(stored, PASSKEY_VALUES, old, new))
            .transpose()?;
        let mut body = self.encrypt_item_from(&draft, None, Some(item), passkeys)?;
        if !item.kept.password_history.is_empty() {
            let history = serde_json::Value::Array(item.kept.password_history.clone());
            body["passwordHistory"] = resealed(&history, HISTORY_VALUES, old, new)?;
        }
        body["archivedDate"] = item.kept.archived_date.clone().into();
        if let Some(login) = body.get_mut("login") {
            login["passwordRevisionDate"] = item.kept.password_revision_date.clone().into();
            // By place: the same address twice may match two ways.
            for (at, matched) in item.uri_matches.iter().enumerate() {
                login["uris"][at]["match"] = (*matched).into();
            }
        }
        Ok(body)
    }

    /// The passkeys restoring `version` would take from the item, which it
    /// has now and the version doesn't: who each is for ("shop.example.test,
    /// ana"), to warn before restoring.
    pub fn restore_drops(&self, version: &Item, current: &Item) -> Vec<String> {
        let Ok(key) = self.item_value_key(current) else {
            return Vec::new();
        };
        let then = stored_passkeys(version.kept.fido2_credentials.as_ref(), key);
        stored_passkeys(current.kept.fido2_credentials.as_ref(), key)
            .into_iter()
            .filter(|(id, _, _)| !then.iter().any(|(then_id, _, _)| then_id == id))
            .map(|(_, _, entry)| {
                let text = |name: &str| {
                    entry
                        .get(name)
                        .and_then(|v| v.as_str())
                        .and_then(|raw| EncString::parse(raw).ok())
                        .and_then(|e| e.decrypt_string(key).ok())
                        .map(|v| v.as_str().to_owned())
                        .filter(|v| !v.is_empty())
                };
                [text("rpName").or_else(|| text("rpId")), text("userName")]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .collect()
    }

    /// A new attachment for `item`, for a file called `name`: a new random
    /// key for the file, wrapped under the item's own key if it has one,
    /// else its organization's, else the person's, as the other apps do.
    pub fn new_attachment(&self, item: &Item, name: &str) -> Result<NewAttachment> {
        Ok(NewAttachment::wrapped_with(
            self.item_value_key(item)?,
            SymmetricKey::generate(),
            name,
            crate::crypto::new_iv(),
            crate::crypto::new_iv(),
        ))
    }

    /// Whether `item` lists the attachment `id` with this key and this name:
    /// what an upload checks after the sync that follows it, before anything
    /// is shown as attached.
    pub fn has_attachment(&self, item: &str, id: &str, key: &SymmetricKey, name: &str) -> bool {
        self.item(item).is_some_and(|item| {
            item.attachments
                .iter()
                .any(|a| a.id == id && a.key.as_ref() == Some(key) && a.name == name)
        })
    }

    /// The key a new item's values go under, as `value_key` has it for a
    /// new item: its organization's, or the user key.
    pub(crate) fn owner_key(&self, organization_id: Option<&str>) -> Result<&SymmetricKey> {
        match organization_id {
            Some(org) => self
                .keys
                .organizations
                .get(org)
                .ok_or(Error::Damaged("that organization's key doesn't open")),
            None => Ok(&self.keys.user),
        }
    }

    /// The key an item's values are under: its own, or its owner's.
    pub(crate) fn item_value_key<'a>(&'a self, item: &'a Item) -> Result<&'a SymmetricKey> {
        if let Some(key) = item.kept.item_key.as_ref() {
            return Ok(key);
        }
        match &item.organization_id {
            Some(org) => self
                .keys
                .organizations
                .get(org)
                .ok_or(Error::Damaged("that organization's key doesn't open")),
            None => Ok(&self.keys.user),
        }
    }

    /// `encrypt_item_with`, keeping what the editor doesn't edit (the kept
    /// values, the fields it doesn't show, and how each website matches)
    /// from `source`: the item itself, or, to restore one, its version.
    fn encrypt_item_from(
        &self,
        draft: &ItemDraft,
        editing: Option<&Item>,
        source: Option<&Item>,
        passkeys: Option<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        use serde_json::json;
        if let Some(item) = editing {
            if !matches!(
                item.kind,
                ItemKind::Login | ItemKind::SecureNote | ItemKind::Card | ItemKind::Identity
            ) {
                return Err(Error::Refused(
                    "the app edits logins, notes, cards, and identities; edit SSH keys in the web vault",
                ));
            }
            if item.kind != draft.kind() {
                return Err(Error::Refused("an item stays the kind it is"));
            }
            if item.organization_id != draft.organization_id {
                return Err(Error::Refused(
                    "moving an item between owners is for the web vault",
                ));
            }
        }
        // Nobody names a field `keykeeper.…`, as a new field or a rename
        // (`Field::reserved_name`). A field the item already has under such
        // a name, which another app left in another case or with spaces
        // around, keeps it: once for each the item (or the version being
        // restored) has, so one more by that name is a new field.
        let mut had: Vec<&str> = source
            .into_iter()
            .flat_map(|item| item.fields.iter().zip(&item.kept.field_kinds))
            .filter(|(field, (kind, _))| field.edited_by_the_app(*kind))
            .map(|(field, _)| field.name.as_str())
            .collect();
        for field in &draft.fields {
            if !Field::reserved_name(&field.name) {
                continue;
            }
            match had.iter().position(|name| *name == field.name) {
                Some(at) => {
                    had.swap_remove(at);
                }
                None => {
                    return Err(Error::Refused(
                        "field names starting with \"keykeeper.\" are reserved",
                    ))
                }
            }
        }
        // Someone who can't see the item's passwords can't change its
        // websites: autofill sends the password where they point. They go
        // back exactly as stored, encrypted, so the server can tell
        // (DESIGN.md, "Folders and permissions").
        let websites_kept = match editing {
            Some(item) if item.kind == ItemKind::Login && !self.grid(item).see_passwords => {
                if draft.uris != item.uris {
                    return Err(Error::Refused(
                        "you can't see this item's passwords, so its websites stay as they are",
                    ));
                }
                Some(
                    item.kept
                        .uris_sent
                        .clone()
                        .unwrap_or(serde_json::Value::Null),
                )
            }
            _ => None,
        };
        // The item's own: its key, its history, and when its password changed.
        let kept = editing.map(|i| &i.kept);
        // What the editor doesn't edit, from the item or the version restored.
        let from = source.map(|i| &i.kept);
        let key = self.value_key(draft, editing)?;
        let enc = |text: &str| key.encrypt_str(text).to_string();
        let enc_opt = |text: Option<&str>| text.filter(|t| !t.is_empty()).map(enc);
        let now = now_iso8601();

        // Earlier passwords, newest first: a changed password, then each
        // hidden field whose value changed or that went, each put in front,
        // as upstream keeps them.
        let mut history = kept.map(|k| k.password_history.clone()).unwrap_or_default();
        let mut password_changed = false;
        if let Some(item) = editing {
            let old = item.password.as_deref().map(String::as_str).unwrap_or("");
            let new = draft.password.as_deref().map(String::as_str).unwrap_or("");
            if draft.kind() == ItemKind::Login && !old.is_empty() && old != new {
                password_changed = true;
                history.insert(0, json!({ "password": enc(old), "lastUsedDate": now }));
            }
            for (field, (kind, _)) in item.fields.iter().zip(&item.kept.field_kinds) {
                if *kind != 1
                    || !field.edited_by_the_app(*kind)
                    || field.name.is_empty()
                    || field.value.is_empty()
                {
                    continue;
                }
                let still = draft.fields.iter().any(|f| {
                    f.hidden && f.name == field.name && f.value.as_str() == field.value.as_str()
                });
                if !still {
                    let entry = Zeroizing::new(format!("{}: {}", field.name, field.value.as_str()));
                    history.insert(0, json!({ "password": enc(&entry), "lastUsedDate": now }));
                }
            }
        }
        history.truncate(PASSWORD_HISTORY);

        let mut fields: Vec<serde_json::Value> = draft
            .fields
            .iter()
            .map(|f| {
                json!({
                    "name": enc(&f.name),
                    "value": enc(&f.value),
                    "type": f.kind(),
                    "linkedId": null,
                })
            })
            .collect();
        // A new item from a template records it, as the web vault does
        // (passbundle-clients, templates.ts): a text field after the rest,
        // with the template's typed fields.
        let typing = draft.typing.clone().unwrap_or_default();
        if let (None, Some((id, name))) = (editing, &draft.template) {
            fields.push(json!({
                "name": enc(crate::templates::TEMPLATE_FIELD),
                "value": enc(&crate::templates::marker(id, name, &typing)),
                "type": 0,
                "linkedId": null,
            }));
        }
        // A new custom template: a note with a definition (DESIGN.md, "Item
        // templates"), never an item from another template too.
        if let (None, Some(base), true) = (editing, draft.new_template, draft.note) {
            if draft.template.is_none() {
                fields.push(json!({
                    "name": enc(crate::templates::DEFINITION_FIELD),
                    "value": enc(&crate::templates::new_definition(base, &typing)),
                    "type": 0,
                    "linkedId": null,
                }));
            }
        }
        // Linked fields and nameless ones, which the editor doesn't edit, stay,
        // each where it was among the item's fields (the version's, when
        // restoring one). Our own data (`keykeeper.*`: fill rules, template
        // markers, expiration dates) is the item's as it is now: restoring a
        // version never brings back a rule or a marker taken off since.
        // The template's expiration date field, while it holds a date, is
        // the item's date too (DESIGN.md, "A date field that sets Expires"):
        // the editor keeps the two the same, and this keeps them so whatever
        // it sends. A template's own date is a default for new items.
        let linked = (draft.new_template.is_none()
            && editing.is_none_or(|item| crate::templates::definition_of(item).is_none()))
        .then(|| {
            draft
                .typing
                .as_ref()
                .and_then(|t| t.expires.clone())
                .or_else(|| editing.and_then(|item| crate::templates::typing_of(item).expires))
        })
        .flatten()
        .and_then(|label| {
            draft
                .fields
                .iter()
                .find(|f| f.name == label && !f.hidden && !f.boolean)
                .and_then(|f| crate::expiration::Date::parse_iso(f.value.trim()))
        });
        let expiration = match (linked, &draft.expiration) {
            (Some(date), Some(set)) => Some(Expiration {
                date: Some(date),
                remind: set.remind.clone(),
            }),
            (Some(date), None) => Some(Expiration {
                date: Some(date),
                remind: editing
                    .map(crate::expiration::Remind::of)
                    .unwrap_or_default(),
            }),
            (None, set) => set.clone(),
        };
        // A login's picked icon, when the editor sets or takes it away: only
        // a login has one, so for anything else the editor's is ignored.
        let icon = draft
            .icon
            .as_ref()
            .filter(|_| draft.kind() == ItemKind::Login);
        let replaced = |field: &Field| {
            (expiration.is_some()
                && (field.name == EXPIRES_FIELD || field.name == crate::expiration::REMIND_FIELD))
                || (icon.is_some() && field.name == crate::picked_icon::FIELD)
        };
        // The editor's kinds for the fields go into the item's definition, if
        // it's a custom template, or else its template's marker; the rest of
        // either stays as it is.
        let carrier = editing.map(|item| {
            if crate::templates::definition_of(item).is_some() {
                crate::templates::DEFINITION_FIELD
            } else {
                crate::templates::TEMPLATE_FIELD
            }
        });
        let typed = |field: &Field| -> Option<String> {
            let typing = draft.typing.as_ref()?;
            (Some(field.name.as_str()) == carrier)
                .then(|| crate::templates::with_typing(field.value.as_str(), typing))
                .flatten()
        };
        for (item, ours) in [(source, false), (editing.or(source), true)] {
            let Some(item) = item else { continue };
            let kinds = &item.kept.field_kinds;
            for (at, (field, (kind, linked))) in item.fields.iter().zip(kinds).enumerate() {
                if !field.edited_by_the_app(*kind) && field.reserved() == ours && !replaced(field) {
                    let value = if ours { typed(field) } else { None };
                    fields.insert(
                        at.min(fields.len()),
                        json!({
                            "name": enc_opt(Some(field.name.as_str())),
                            "value": enc_opt(Some(value.as_deref().unwrap_or(field.value.as_str()))),
                            "type": kind,
                            "linkedId": linked,
                        }),
                    );
                }
            }
        }

        // The editor's expiration date and reminder days, after the rest,
        // as the web vault adds them.
        for (name, value) in expiration.iter().flat_map(Expiration::fields) {
            fields.push(json!({
                "name": enc(name),
                "value": enc(&value),
                "type": 0,
                "linkedId": null,
            }));
        }
        // And the picked icon, hidden, in exactly its own form.
        if let Some(Some(icon)) = icon {
            fields.push(json!({
                "name": enc(crate::picked_icon::FIELD),
                "value": enc(&icon.text()),
                "type": 1,
                "linkedId": null,
            }));
        }

        let mut body = json!({
            "type": match draft.kind() {
                ItemKind::SecureNote => 2,
                ItemKind::Card => 3,
                ItemKind::Identity => 4,
                _ => 1,
            },
            "organizationId": draft.organization_id,
            "folderId": draft.folder_id,
            "name": enc(&draft.name),
            "notes": enc_opt(draft.notes.as_deref().map(String::as_str)),
            "favorite": draft.favorite,
            "reprompt": match draft.reprompt {
                Some(asks) => u8::from(asks),
                None => from.map_or(0, |k| k.reprompt),
            },
            "key": kept.and_then(|k| k.key.clone()),
            "fields": fields,
            "passwordHistory": if history.is_empty() { serde_json::Value::Null } else { history.into() },
            "encryptedFor": self.user_id,
            "lastKnownRevisionDate": editing.and_then(|i| i.revision_date.clone()),
            // Archived stays archived: the server unarchives an item saved
            // without its date. A new item isn't archived.
            "archivedDate": kept.and_then(|k| k.archived_date.clone()),
        });
        let secret =
            |text: &Option<Zeroizing<String>>| enc_opt(text.as_deref().map(String::as_str));
        let plain = |text: &Option<String>| enc_opt(text.as_deref());
        if let Some(card) = &draft.card {
            body["card"] = json!({
                "cardholderName": plain(&card.cardholder_name),
                "brand": plain(&card.brand),
                "number": secret(&card.number),
                "expMonth": plain(&card.exp_month),
                "expYear": plain(&card.exp_year),
                "code": secret(&card.code),
            });
        } else if let Some(id) = &draft.identity {
            body["identity"] = json!({
                "title": plain(&id.title),
                "firstName": plain(&id.first_name),
                "middleName": plain(&id.middle_name),
                "lastName": plain(&id.last_name),
                "address1": plain(&id.address1),
                "address2": plain(&id.address2),
                "address3": plain(&id.address3),
                "city": plain(&id.city),
                "state": plain(&id.state),
                "postalCode": plain(&id.postal_code),
                "country": plain(&id.country),
                "company": plain(&id.company),
                "email": plain(&id.email),
                "phone": plain(&id.phone),
                "ssn": secret(&id.ssn),
                "username": plain(&id.username),
                "passportNumber": secret(&id.passport_number),
                "licenseNumber": secret(&id.license_number),
            });
        } else if draft.note {
            body["secureNote"] = from
                .and_then(|k| k.secure_note.clone())
                .unwrap_or_else(|| json!({ "type": 0 }));
        } else {
            body["login"] = json!({
                "username": enc_opt(draft.username.as_deref()),
                "password": enc_opt(draft.password.as_deref().map(String::as_str)),
                "totp": enc_opt(draft.totp.as_deref().map(String::as_str)),
                // A website kept from the item being edited keeps how it's matched,
                // which the web vault can set and this app doesn't show.
                // Each with its checksum, as upstream's apps write it: an
                // item with its own key shows only websites whose checksum
                // matches, so a server can't swap one in.
                "uris": websites_kept.clone().unwrap_or_else(|| draft.uris.iter().map(|u| json!({
                    "uri": enc(u),
                    "uriChecksum": enc(&uri_checksum(u)),
                    "match": source.and_then(|i| i.uris.iter().position(|kept| kept == u).and_then(|at| i.uri_matches.get(at).copied().flatten())),
                })).collect::<Vec<_>>().into()),
                "fido2Credentials": passkeys.or_else(|| from.and_then(|k| k.fido2_credentials.clone())),
                "autofillOnPageLoad": from.and_then(|k| k.autofill_on_page_load),
                "passwordRevisionDate": if password_changed {
                    Some(now.clone())
                } else {
                    kept.and_then(|k| k.password_revision_date.clone())
                },
            });
        }
        Ok(body)
    }

    pub(crate) fn user_key(&self) -> &SymmetricKey {
        &self.keys.user
    }

    pub fn item(&self, id: &str) -> Option<&Item> {
        self.items.iter().find(|i| i.id == id)
    }

    /// The person's public key, as SPKI DER, from their private key. An
    /// account always has one; a local vault has none, and this says so
    /// (None), so nothing can take an empty key for one.
    pub fn public_key_der(&self) -> Option<Vec<u8>> {
        self.keys.private.as_ref().map(PrivateKey::public_key_der)
    }

    /// The account's quantum-safe public key (hybrid.rs, all 1,668 bytes),
    /// which organization keys are wrapped to: None for a local vault, or
    /// an account whose pair is missing or damaged.
    pub fn hybrid_public_key(&self) -> Option<&[u8]> {
        self.keys.hybrid.as_ref().map(HybridKey::public_key)
    }

    /// Items in use whose name, username, or websites contain every word of
    /// the query, ignoring case. An empty query matches every one in use.
    pub fn search<'a>(&'a self, query: &str) -> Vec<&'a Item> {
        self.found(query, Item::in_use)
    }

    /// Archived items (not in the trash) whose name, username, or websites
    /// contain every word of the query, as `search` finds items in use: the
    /// Archive view, apart from the lists, search, and filling.
    pub fn archived<'a>(&'a self, query: &str) -> Vec<&'a Item> {
        self.found(query, |i| i.archived && !i.deleted)
    }

    /// Items in the trash (archived ones too) whose name, username, or
    /// websites contain every word of the query, as `search` finds items in
    /// use: the Trash view, apart from every other list, search, count, and
    /// filling. An item an organization's policy hides isn't here either,
    /// as it's in none of `items`.
    pub fn trashed<'a>(&'a self, query: &str) -> Vec<&'a Item> {
        self.found(query, |i| i.deleted)
    }

    fn found<'a>(&'a self, query: &str, keep: impl Fn(&Item) -> bool) -> Vec<&'a Item> {
        let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
        self.items
            .iter()
            .filter(|i| keep(i))
            .filter(|i| {
                let mut haystack = format!(
                    "{} {} {}",
                    i.name.to_lowercase(),
                    i.username.as_deref().unwrap_or("").to_lowercase(),
                    i.uris.join(" ").to_lowercase()
                );
                // A card by its holder and brand; an identity by its name,
                // company, email, and username. Never by a secret.
                if let Some(card) = &i.card {
                    for part in [&card.cardholder_name, &card.brand].into_iter().flatten() {
                        haystack.push(' ');
                        haystack.push_str(&part.to_lowercase());
                    }
                }
                if let Some(id) = &i.identity {
                    haystack.push(' ');
                    haystack.push_str(&id.full_name().to_lowercase());
                    for part in [&id.company, &id.email, &id.username].into_iter().flatten() {
                        haystack.push(' ');
                        haystack.push_str(&part.to_lowercase());
                    }
                }
                words.iter().all(|w| haystack.contains(w.as_str()))
            })
            .collect()
    }
}

/// The user key the master password opens: the master key from the KDF
/// the prelogin gave (checked first), stretched, opening the profile's
/// protected user key. A wrong password is `WrongPassword`.
fn user_key_from_password(
    sync: &Sync,
    prelogin: &Prelogin,
    password: &str,
) -> Result<SymmetricKey> {
    let kdf = Kdf::from_prelogin(prelogin)?;
    let master_key = MasterKey::derive(password, &sync.profile.email, &kdf)?;
    let protected = EncString::parse(
        sync.profile
            .key
            .as_deref()
            .ok_or(Error::Malformed("a profile with no key".into()))?,
    )?;
    match protected.decrypt_key(&master_key.stretch()) {
        Err(Error::Refused(_)) => Err(Error::WrongPassword),
        other => other,
    }
}

impl Keyring {
    /// The key an item's strings are under: its own item key if it has one
    /// (opened with its owner's key), else its organization's, else the user's.
    fn key_for(&self, cipher: &CipherData) -> Result<SymmetricKey> {
        let owner = match &cipher.organization_id {
            Some(org) => match self.organizations.get(org) {
                Some(key) => key,
                // Why its organization's key didn't open: "made by a newer
                // app" stays right for a key this version can't read.
                None => {
                    return Err(self
                        .unopened
                        .get(org)
                        .cloned()
                        .unwrap_or(Error::Damaged("its organization's key doesn't open")))
                }
            },
            None => &self.user,
        };
        match &cipher.key {
            Some(item_key) => EncString::parse(item_key)?.decrypt_key(owner),
            None => Ok(owner.clone()),
        }
    }

    fn open_item(&self, c: &CipherData) -> Result<Item> {
        let key = self.key_for(c)?;
        let own = c.organization_id.is_none();
        let name = open_text(&c.name, &key)?
            .map(|n| n.as_str().to_owned())
            .unwrap_or_default();
        let notes = open_text(&c.notes, &key)?;
        let (mut username, mut password, mut totp, mut uris) = (None, None, None, Vec::new());
        let mut uri_matches = Vec::new();
        if let Some(login) = &c.login {
            username = plain(open_text(&login.username, &key)?);
            password = open_text(&login.password, &key)?;
            totp = open_text(&login.totp, &key)?;
            for uri in login.uris.iter().flatten() {
                if let Some(u) = open_text(&uri.uri, &key)? {
                    uris.push(u.as_str().to_owned());
                    uri_matches.push(uri.match_type);
                }
            }
        }
        let mut fields = Vec::new();
        let mut field_kinds = Vec::new();
        for f in c.fields.iter().flatten() {
            fields.push(Field {
                name: plain(open_text(&f.name, &key)?).unwrap_or_default(),
                value: open_text(&f.value, &key)?.unwrap_or_else(|| Zeroizing::new(String::new())),
                hidden: f.kind == 1,
                boolean: f.kind == 2,
            });
            field_kinds.push((f.kind, f.linked_id.clone()));
        }
        let open_plain =
            |text: &Option<String>| -> Result<Option<String>> { Ok(plain(open_text(text, &key)?)) };
        let card = match &c.card {
            Some(d) if ItemKind::from(c.kind) == ItemKind::Card => Some(Card {
                cardholder_name: open_plain(&d.cardholder_name)?,
                brand: open_plain(&d.brand)?,
                exp_month: open_plain(&d.exp_month)?,
                exp_year: open_plain(&d.exp_year)?,
                number: open_text(&d.number, &key)?,
                code: open_text(&d.code, &key)?,
            }),
            _ => None,
        };
        // A file with no key of its own (very old ones) is under the item's key.
        let mut attachments = Vec::new();
        for a in c.attachments.iter().flatten() {
            let name = open_plain(&a.file_name).ok().flatten();
            let file_key = match &a.key {
                Some(wrapped) => EncString::parse(wrapped)
                    .and_then(|k| k.decrypt_key(&key))
                    .ok(),
                None => Some(key.clone()),
            };
            let opens = name.is_some() && file_key.is_some();
            attachments.push(Attachment {
                id: a.id.clone(),
                name: name
                    .filter(|_| opens)
                    .unwrap_or_else(|| CANT_OPEN_ATTACHMENT.to_owned()),
                size: a.size.as_ref().and_then(|s| {
                    s.as_u64()
                        .or_else(|| s.as_str().and_then(|t| t.parse().ok()))
                }),
                key: file_key.filter(|_| opens),
            });
        }
        let ssh_key = match &c.ssh_key {
            Some(d) if ItemKind::from(c.kind) == ItemKind::SshKey => Some(SshKey {
                public_key: open_plain(&d.public_key)?,
                fingerprint: open_plain(&d.key_fingerprint)?,
                private_key: open_text(&d.private_key, &key)?,
            }),
            _ => None,
        };
        let identity = match &c.identity {
            Some(d) if ItemKind::from(c.kind) == ItemKind::Identity => Some(Identity {
                title: open_plain(&d.title)?,
                first_name: open_plain(&d.first_name)?,
                middle_name: open_plain(&d.middle_name)?,
                last_name: open_plain(&d.last_name)?,
                address1: open_plain(&d.address1)?,
                address2: open_plain(&d.address2)?,
                address3: open_plain(&d.address3)?,
                city: open_plain(&d.city)?,
                state: open_plain(&d.state)?,
                postal_code: open_plain(&d.postal_code)?,
                country: open_plain(&d.country)?,
                company: open_plain(&d.company)?,
                email: open_plain(&d.email)?,
                phone: open_plain(&d.phone)?,
                username: open_plain(&d.username)?,
                ssn: open_text(&d.ssn, &key)?,
                passport_number: open_text(&d.passport_number, &key)?,
                license_number: open_text(&d.license_number, &key)?,
            }),
            _ => None,
        };
        // A bank account's, driver's license's, or passport's values, each
        // under the item's key; one that doesn't open fails the item, as
        // any other value does.
        let mut details = Vec::new();
        let newer = match ItemKind::from(c.kind) {
            ItemKind::BankAccount => {
                Some(("bankAccount", &c.bank_account, &BANK_ACCOUNT_DETAILS[..]))
            }
            ItemKind::DriversLicense => Some((
                "driversLicense",
                &c.drivers_license,
                &DRIVERS_LICENSE_DETAILS[..],
            )),
            ItemKind::Passport => Some(("passport", &c.passport, &PASSPORT_DETAILS[..])),
            _ => None,
        };
        if let Some((part, Some(values), specs)) = newer {
            for (property, label, secret) in specs {
                let raw = values
                    .get(property)
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                if let Some(value) = open_text(&raw, &key)?.filter(|v| !v.is_empty()) {
                    details.push(Detail {
                        key: format!("{part}.{property}"),
                        label,
                        value,
                        secret: *secret,
                    });
                }
            }
        }
        let login = c.login.as_ref();
        let passkey = login
            .filter(|_| ItemKind::from(c.kind) == ItemKind::Login)
            .and_then(|l| Passkey::open(l.fido2_credentials.as_ref(), &key));
        let kept = Kept {
            key: c.key.clone(),
            item_key: c.key.as_ref().map(|_| key.clone()),
            reprompt: c.reprompt.unwrap_or(0),
            password_history: c
                .password_history
                .as_ref()
                .and_then(|h| h.as_array())
                .cloned()
                .unwrap_or_default(),
            secure_note: c.secure_note.clone(),
            fido2_credentials: login.and_then(|l| l.fido2_credentials.clone()),
            autofill_on_page_load: login.and_then(|l| l.autofill_on_page_load),
            password_revision_date: login.and_then(|l| l.password_revision_date.clone()),
            archived_date: c.archived_date.clone(),
            uris_sent: login.and_then(|l| l.uris.as_ref()).map(|uris| {
                uris.iter()
                    .map(|u| {
                        serde_json::json!({ "uri": u.uri, "uriChecksum": u.uri_checksum, "match": u.match_type })
                    })
                    .collect()
            }),
            field_kinds,
        };
        Ok(Item {
            id: c.id.clone(),
            kind: ItemKind::from(c.kind),
            name,
            folder_id: c.folder_id.clone(),
            organization_id: c.organization_id.clone(),
            collection_ids: c.collection_ids.clone(),
            favorite: c.favorite,
            deleted: c.deleted_date.is_some(),
            archived: c.archived_date.is_some(),
            username,
            uris,
            uri_matches,
            notes,
            password,
            totp,
            fields,
            revision_date: c.revision_date.clone(),
            creation_date: c.creation_date.clone(),
            // The least access where the server doesn't say (CipherData).
            editable: c.edit.unwrap_or(own),
            view_password: c.view_password.unwrap_or(own),
            deletable: c.permissions.as_ref().and_then(|p| p.delete).unwrap_or(own),
            card,
            identity,
            ssh_key,
            attachments,
            passkey,
            details,
            kept,
            organization_use_totp: c.organization_id.is_some()
                && c.organization_use_totp == Some(true),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_written_as_upstream_writes_them() {
        assert_eq!(iso8601(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso8601(951_782_400, 5), "2000-02-29T00:00:00.005Z");
        assert_eq!(iso8601(1_798_675_199, 999), "2026-12-30T23:59:59.999Z");
        assert!(now_iso8601().starts_with("20") && now_iso8601().ends_with('Z'));
    }

    #[test]
    fn cards_and_identities_read_as_lists_and_views_show_them() {
        let card = Card {
            brand: Some("Visa".into()),
            number: Some(Zeroizing::new("4111 1111 1111 1234".into())),
            exp_month: Some("7".into()),
            exp_year: Some("2029".into()),
            ..Card::default()
        };
        assert_eq!(card.summary(), "Visa, *1234");
        assert_eq!(card.expiration().as_deref(), Some("07/2029"));
        // Too short to show any of it; empty parts are left out.
        let bare = Card {
            brand: Some(String::new()),
            number: Some(Zeroizing::new("1234".into())),
            exp_month: Some(String::new()),
            exp_year: Some("2029".into()),
            ..Card::default()
        };
        assert_eq!(bare.summary(), "");
        assert_eq!(bare.expiration().as_deref(), Some("2029"));
        assert_eq!(Card::default().summary(), "");
        assert_eq!(Card::default().expiration(), None);

        let identity = Identity {
            first_name: Some("Ana".into()),
            last_name: Some("López".into()),
            address1: Some("1 Example Street".into()),
            city: Some("Springfield".into()),
            state: Some("IL".into()),
            postal_code: Some("62701".into()),
            country: Some("US".into()),
            ..Identity::default()
        };
        assert_eq!(identity.full_name(), "Ana López");
        assert_eq!(
            identity.address().as_deref(),
            Some("1 Example Street\nSpringfield, IL 62701\nUS")
        );
        assert_eq!(Identity::default().address(), None);
        assert_eq!(
            Identity {
                postal_code: Some("62701".into()),
                ..Identity::default()
            }
            .address()
            .as_deref(),
            Some("62701")
        );
    }

    #[test]
    fn owners_admins_and_roles_that_may_make_shared_folders_do() {
        let org =
            |json: serde_json::Value| -> OrganizationData { serde_json::from_value(json).unwrap() };
        let base = serde_json::json!({ "id": "o", "name": "Acme" });
        let with = |extra: serde_json::Value| {
            let mut json = base.clone();
            json.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            org(json)
        };
        assert!(with(serde_json::json!({ "type": 0 })).makes_folders());
        assert!(with(serde_json::json!({ "type": 1 })).makes_folders());
        // A member doesn't; a manager or custom role only when the server
        // says so (a manager with access to all items).
        assert!(!with(serde_json::json!({ "type": 2 })).makes_folders());
        assert!(!with(serde_json::json!({
            "type": 4,
            "permissions": { "createNewCollections": false },
        }))
        .makes_folders());
        assert!(with(serde_json::json!({
            "type": 4,
            "permissions": { "createNewCollections": true },
        }))
        .makes_folders());
        // A server that doesn't say: no.
        assert!(!org(base).makes_folders());
    }

    // The meta repo's DESIGN.md, "Work and personal": the server marks a
    // member's own folder as upstream's type 1, with its member's email to
    // everyone but them.
    #[test]
    fn a_members_own_folder_is_type_1_without_an_email() {
        let folder = |extra: serde_json::Value| -> CollectionData {
            let mut json =
                serde_json::json!({ "id": "c", "organizationId": "o", "name": "2.x|y|z" });
            for (k, v) in extra.as_object().unwrap() {
                json[k] = v.clone();
            }
            serde_json::from_value(json).unwrap()
        };
        assert!(
            folder(serde_json::json!({ "type": 1, "defaultUserCollectionEmail": null }))
                .is_own_folder()
        );
        assert!(folder(serde_json::json!({ "type": 1 })).is_own_folder());
        // Someone else's, as an owner or admin sees it.
        assert!(!folder(
            serde_json::json!({ "type": 1, "defaultUserCollectionEmail": "ana@example.test" })
        )
        .is_own_folder());
        // Any other shared folder, and a server that doesn't say.
        assert!(!folder(serde_json::json!({ "type": 0 })).is_own_folder());
        assert!(!folder(serde_json::json!({})).is_own_folder());
    }

    #[test]
    fn an_organizations_email_domains_and_work_sites_are_kept_as_sent() {
        let org =
            |json: serde_json::Value| -> OrganizationData { serde_json::from_value(json).unwrap() };
        let o = org(serde_json::json!({
            "id": "o",
            "name": "Harbor Dental",
            "keykeeperEmailDomains": ["harbor-dental.example"],
            "keykeeperWorkSites": ["intuit.com", 7, null, " ", "dentalsupply.example"],
        }));
        assert_eq!(o.keykeeper_email_domains, vec!["harbor-dental.example"]);
        assert_eq!(
            o.keykeeper_work_sites,
            vec!["intuit.com", "dentalsupply.example"]
        );
        // A server that doesn't say, or says something else: none.
        let none =
            org(serde_json::json!({ "id": "o", "name": "A", "keykeeperWorkSites": "intuit.com" }));
        assert!(none.keykeeper_email_domains.is_empty());
        assert!(none.keykeeper_work_sites.is_empty());
    }
}

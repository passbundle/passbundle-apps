//! Saying plainly what's the company's (the meta repo's DESIGN.md, "Work
//! and personal", "Saying plainly what's the company's"): in a work account
//! (its organization has "Remove individual vault" on), one sentence says
//! that the organization's admins, and its MSP's staff for an MSP's client,
//! can see everything in it, the person's own folder included, and that
//! personal passwords belong in a personal account. The apps show it once
//! with "OK" the first time the account unlocks after joining, per
//! organization on this device (`App::company_notice`), and as one line at
//! the top of the person's own folder. Only words: nothing is asked,
//! changed, or sent.

use crate::vault::Vault;

/// The notice to show once: the organization, by id, and its sentence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub organization_id: String,
    pub words: String,
}

/// The sentence, for an organization of its own or an MSP's client.
pub fn sentence(organization: &str, msp: Option<&str>) -> String {
    match msp.map(str::trim).filter(|m| !m.is_empty()) {
        Some(msp) => format!(
            "Admins at {organization} and staff at {msp} can see everything in this work account, your own folder included. Keep personal passwords in a personal account, which neither can ever see."
        ),
        None => format!(
            "Admins at {organization} can see everything in this work account, your own folder included. Keep personal passwords in a personal account, which {organization} can never see."
        ),
    }
}

/// The sentence for one of the account's organizations, where it has
/// "Remove individual vault" on; none for any other.
pub fn for_organization(vault: &Vault, organization_id: &str) -> Option<String> {
    let (_, msp) = vault
        .work_organizations
        .iter()
        .find(|(id, _)| id == organization_id)?;
    let name = vault.organizations.get(organization_id)?;
    Some(sentence(name, msp.as_deref()))
}

/// The line at the top of a shared folder: only the person's own folder,
/// in an organization with the policy on.
pub fn folder_line(vault: &Vault, collection_id: &str) -> Option<String> {
    let (organization, _) = vault
        .own_folders
        .iter()
        .find(|(_, folder)| *folder == collection_id)?;
    for_organization(vault, organization)
}

/// The notice not shown yet on this device, if any: the first work
/// organization, in the profile's order, not in `shown`.
pub fn notice(vault: &Vault, shown: &[String]) -> Option<Notice> {
    vault
        .work_organizations
        .iter()
        .filter(|(id, _)| !shown.contains(id))
        .find_map(|(id, _)| {
            Some(Notice {
                organization_id: id.clone(),
                words: for_organization(vault, id)?,
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_it_in_the_designs_words_for_an_organization_and_an_msps_client() {
        assert_eq!(
            sentence("Harbor Dental", None),
            "Admins at Harbor Dental can see everything in this work account, your own folder included. Keep personal passwords in a personal account, which Harbor Dental can never see."
        );
        assert_eq!(
            sentence("Harbor Dental", Some("Contoso IT")),
            "Admins at Harbor Dental and staff at Contoso IT can see everything in this work account, your own folder included. Keep personal passwords in a personal account, which neither can ever see."
        );
        // An MSP's name that's empty is none.
        assert_eq!(
            sentence("Harbor Dental", Some("  ")),
            sentence("Harbor Dental", None)
        );
    }
}

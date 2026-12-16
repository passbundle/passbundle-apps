//! A person's plans as the server tells them in each sync (DESIGN.md in the
//! meta repo, "Plans and billing", "How a plan reaches the clients"):
//! `keykeeperPlan` on the profile, and on each organization in it. Settings
//! shows them (app/lib/plan.dart): the person's own plan, and the plan of each
//! organization they own or are an admin of, with its state and dates. The
//! apps never sell a plan, show a price, or link to paying ("Not yet": Apple's
//! and Google's rules), so nothing here is about paying.
//!
//! Nothing is enforced from this, and nothing here works out a state, a date,
//! or what a plan gives: the server's one function does, and this carries its
//! answer. Where the server doesn't enforce plans (`enforced` isn't true on
//! the profile, as on every self-hosted server unless its operator turns
//! PLANS_ENFORCED on, or a server too old to say), there's nothing to show.
//!
//! For whoever manages a plan, the server adds its perk and its price lock
//! (DESIGN.md in the meta repo, "Perks, referral codes and the price lock"),
//! and answers its referral code when asked (`ReferralCode`). The words for
//! them are Settings' (app/lib/plan.dart).

use serde::Serialize;
use serde_json::Value;

/// Upstream's numbers for an organization's owner and admin.
const OWNER: i64 = 0;
const ADMIN: i64 = 1;

/// One plan, as the server said it at the last sync. The dates, whether it
/// renews, and a payment due are only for whoever manages the plan: for
/// anyone else the server sends none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    /// "free", "premium", "families", "business", or "msp"; none for an
    /// organization with no plan.
    pub plan: Option<String>,
    /// "trial", "active", "paymentDue", or "ended"; none with no plan.
    pub state: Option<String>,
    pub free_until: Option<String>,
    /// "trial" or "offer".
    pub free_why: Option<String>,
    pub until: Option<String>,
    pub renews: Option<bool>,
    /// The last moment the plan is in effect, where the server says it.
    pub ends_at: Option<String>,
    /// Attachments, in whole GB, as the plan gives them now.
    pub storage_gb: Option<u64>,
    /// How many people it covers; none for no limit.
    pub people: Option<u64>,
    /// The MSP whose pool covers this organization.
    pub covered_by: Option<CoveredBy>,
    pub can_manage: bool,
    /// Premium or Families free for life (or until a date), for whoever
    /// manages the plan.
    pub perk: Option<Perk>,
    /// A price that never goes up, for whoever manages the plan.
    pub price_lock: Option<PriceLock>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoveredBy {
    pub id: String,
    pub name: String,
}

/// A perk on a plan: Premium or Families, free for life unless it has an
/// end (`ends_at`), from a perk code or given by the owner by hand.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Perk {
    /// "premium" or "families".
    pub perk: String,
    /// The perk code it came from ("FAMILY"); none when given by hand.
    pub code: Option<String>,
    /// "code" or "owner".
    pub from: Option<String>,
    pub ends_at: Option<String>,
    /// On a person's own plan, for a Families perk: the family it covers,
    /// none until they make one.
    pub family: Option<Family>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Family {
    pub id: String,
    pub name: String,
}

/// A plan's price lock: the price it was locked at, or, for a plan billed
/// by the day, its seat prices. No price yet until the first payment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PriceLock {
    /// The plan whose price it is.
    pub plan: Option<String>,
    /// In the currency's cents.
    pub amount_cents: Option<u64>,
    /// As the payment provider names it, in lower case: "usd".
    pub currency: Option<String>,
    /// "year" or "month".
    pub interval: Option<String>,
    /// A plan billed by the day keeps its seat prices instead.
    pub seat_prices: bool,
    pub locked_at: Option<String>,
    /// "firstYear", "code", or "owner".
    pub from: Option<String>,
}

/// The referral code of a plan the person manages, as the server answers it
/// (`GET /api/keykeeper/referral-code`): none for a plan that isn't paying;
/// and what share of what a referred customer pays goes to whoever referred
/// them, in percent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferralCode {
    pub code: Option<String>,
    pub share_percent: u64,
}

/// An organization the person owns or is an admin of, and its plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationPlan {
    pub id: String,
    pub name: String,
    /// "owner" or "admin".
    pub role: String,
    pub plan: Plan,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Plans {
    /// Whether this server enforces plans. When not, there's nothing else.
    pub enforced: bool,
    /// The person's own plan: "free" when they have none.
    pub own: Option<Plan>,
    /// The profile's `premiumFromOrganization`: Premium's features come
    /// through an organization or an MSP.
    pub premium_from_organization: bool,
    /// The organizations they own or are an admin of, by name.
    pub organizations: Vec<OrganizationPlan>,
}

/// A text the server sent, or none for anything else.
fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_owned)
}

/// One of the values given, or none.
fn one_of(v: &Value, key: &str, values: &[&str]) -> Option<String> {
    text(v, key).filter(|t| values.contains(&t.as_str()))
}

/// A date the server sent: an RFC 3339 moment, such as
/// "2026-12-15T12:00:00.000000Z". Anything else is none.
fn date(v: &Value, key: &str) -> Option<String> {
    text(v, key).filter(|t| {
        let b = t.as_bytes();
        b.len() >= 20
            && b[4] == b'-'
            && b[7] == b'-'
            && b[10] == b'T'
            && b[13] == b':'
            && b[16] == b':'
            && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
                .iter()
                .all(|&i| b[i].is_ascii_digit())
            && (t.ends_with('Z') || t[19..].contains('+') || t[19..].contains('-'))
    })
}

impl Perk {
    /// `perk` as the server sent it, or none for one this app can't name.
    fn from_value(v: &Value) -> Option<Perk> {
        Some(Perk {
            perk: one_of(v, "perk", &["premium", "families"])?,
            code: text(v, "code").filter(|c| !c.is_empty()),
            from: one_of(v, "from", &["code", "owner"]),
            ends_at: date(v, "endsAt"),
            family: v.get("family").and_then(|f| {
                Some(Family {
                    id: text(f, "id")?,
                    name: text(f, "name")?,
                })
            }),
        })
    }
}

impl PriceLock {
    /// `priceLock` as the server sent it, or none where there isn't one.
    fn from_value(v: &Value) -> Option<PriceLock> {
        if !v.is_object() {
            return None;
        }
        Some(PriceLock {
            plan: one_of(
                v,
                "plan",
                &["free", "premium", "families", "business", "msp"],
            ),
            amount_cents: v.get("amountCents").and_then(Value::as_u64),
            // Three letters, as ISO 4217 has them.
            currency: text(v, "currency")
                .filter(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_alphabetic()))
                .map(|c| c.to_ascii_lowercase()),
            interval: one_of(v, "interval", &["year", "month"]),
            seat_prices: v.get("seatPrices").and_then(Value::as_bool) == Some(true),
            locked_at: date(v, "lockedAt"),
            from: one_of(v, "from", &["firstYear", "code", "owner"]),
        })
    }
}

impl ReferralCode {
    /// The server's answer. A code is capitals and digits, as the server
    /// makes them: anything else isn't one to show.
    pub fn from_answer(v: &Value) -> ReferralCode {
        ReferralCode {
            code: text(v, "code").filter(|c| {
                (1..=32).contains(&c.len())
                    && c.bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            }),
            share_percent: v
                .get("sharePercent")
                .and_then(Value::as_u64)
                .filter(|p| *p <= 100)
                .unwrap_or(0),
        }
    }
}

impl Plan {
    /// `keykeeperPlan` as the server sent it, or none where it doesn't say
    /// this server enforces plans.
    fn from_value(v: Option<&Value>) -> Option<Plan> {
        let v = v.filter(|v| v.get("enforced").and_then(Value::as_bool) == Some(true))?;
        let covered_by = v.get("coveredBy").and_then(|c| {
            Some(CoveredBy {
                id: text(c, "id")?,
                name: text(c, "name")?,
            })
        });
        Some(Plan {
            plan: one_of(
                v,
                "plan",
                &["free", "premium", "families", "business", "msp"],
            ),
            state: one_of(v, "state", &["trial", "active", "paymentDue", "ended"]),
            free_until: date(v, "freeUntil"),
            free_why: one_of(v, "freeWhy", &["trial", "offer"]),
            until: date(v, "until"),
            renews: v.get("renews").and_then(Value::as_bool),
            ends_at: date(v, "endsAt"),
            storage_gb: v.get("storageGb").and_then(Value::as_u64),
            people: v.get("people").and_then(Value::as_u64),
            covered_by,
            can_manage: v.get("canManage").and_then(Value::as_bool) == Some(true),
            perk: v.get("perk").and_then(Perk::from_value),
            price_lock: v.get("priceLock").and_then(PriceLock::from_value),
        })
    }
}

impl Plans {
    /// The plans in a sync (the kept `sync.json`); nothing where the server
    /// doesn't enforce plans.
    pub fn from_sync(text: &str) -> Plans {
        let Ok(sync) = serde_json::from_str::<Value>(text) else {
            return Plans::default();
        };
        let profile = sync.get("profile");
        let Some(own) = Plan::from_value(profile.and_then(|p| p.get("keykeeperPlan"))) else {
            return Plans::default();
        };
        let mut organizations: Vec<OrganizationPlan> = profile
            .and_then(|p| p.get("organizations"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|o| {
                let role = match o.get("type").and_then(Value::as_i64) {
                    Some(OWNER) => "owner",
                    Some(ADMIN) => "admin",
                    _ => return None,
                };
                Some(OrganizationPlan {
                    id: self::text(o, "id")?,
                    name: self::text(o, "name").unwrap_or_default(),
                    role: role.to_owned(),
                    plan: Plan::from_value(o.get("keykeeperPlan"))?,
                })
            })
            .collect();
        organizations.sort_by_key(|o| o.name.to_lowercase());
        Plans {
            enforced: true,
            own: Some(own),
            premium_from_organization: profile
                .and_then(|p| p.get("premiumFromOrganization"))
                .and_then(Value::as_bool)
                == Some(true),
            organizations,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const DEC_15: &str = "2026-12-15T12:00:00.000000Z";

    /// `keykeeperPlan` as the server sends it, with what a test changes.
    fn plan(fields: Value) -> Value {
        let mut v = json!({
            "enforced": true,
            "plan": "business",
            "state": "active",
            "freeUntil": null,
            "freeWhy": null,
            "until": null,
            "renews": null,
            "storageGb": 12,
            "people": null,
            "coveredBy": null,
            "canManage": true,
        });
        for (k, x) in fields.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    }

    fn sync(own: Value, organizations: Value) -> String {
        json!({ "profile": {
            "id": "user", "email": "ana@example.test",
            "keykeeperPlan": own, "organizations": organizations,
        } })
        .to_string()
    }

    #[test]
    fn nothing_where_the_server_doesnt_enforce_plans() {
        assert_eq!(Plans::from_sync("not json"), Plans::default());
        assert_eq!(Plans::from_sync("{}"), Plans::default());
        // A server too old to say.
        assert_eq!(
            Plans::from_sync(&json!({ "profile": { "id": "u", "organizations": [] } }).to_string()),
            Plans::default()
        );
        // A server that doesn't enforce them, even with organizations that
        // say otherwise.
        let off = sync(
            json!({ "enforced": false }),
            json!([{ "id": "o", "name": "Acme", "type": 0, "keykeeperPlan": plan(json!({})) }]),
        );
        assert_eq!(Plans::from_sync(&off), Plans::default());
        assert!(!Plans::from_sync(&off).enforced);
    }

    #[test]
    fn reads_the_persons_own_plan() {
        let own = plan(json!({
            "plan": "premium", "state": "paymentDue", "until": DEC_15, "renews": true,
            "storageGb": 5, "endsAt": "2026-12-29T12:00:00.000000Z",
        }));
        let plans = Plans::from_sync(&sync(own, json!([])));
        assert!(plans.enforced);
        assert_eq!(
            plans.own,
            Some(Plan {
                plan: Some("premium".into()),
                state: Some("paymentDue".into()),
                until: Some(DEC_15.into()),
                renews: Some(true),
                ends_at: Some("2026-12-29T12:00:00.000000Z".into()),
                storage_gb: Some(5),
                can_manage: true,
                ..Plan::default()
            })
        );
        assert!(plans.organizations.is_empty());
        assert!(!plans.premium_from_organization);
    }

    #[test]
    fn reads_free_and_premium_through_an_organization() {
        let mut s: Value = serde_json::from_str(&sync(
            plan(json!({ "plan": "free", "state": null, "storageGb": 5 })),
            json!([]),
        ))
        .unwrap();
        s["profile"]["premiumFromOrganization"] = true.into();
        let plans = Plans::from_sync(&s.to_string());
        let own = plans.own.unwrap();
        assert_eq!(own.plan.as_deref(), Some("free"));
        assert_eq!(own.state, None);
        assert!(plans.premium_from_organization);
    }

    #[test]
    fn reads_the_organizations_the_person_owns_or_is_an_admin_of_by_name() {
        let plans = Plans::from_sync(&sync(
            plan(json!({ "plan": "free", "state": null })),
            json!([
                { "id": "z", "name": "Zephyr", "type": 1, "keykeeperPlan": plan(json!({
                    "state": "ended", "storageGb": 0, "canManage": false,
                })) },
                { "id": "a", "name": "Acme Dental", "type": 0, "keykeeperPlan": plan(json!({
                    "state": "trial", "freeUntil": DEC_15, "freeWhy": "trial", "renews": false,
                })) },
                // A member's organization isn't listed.
                { "id": "m", "name": "Members", "type": 2, "keykeeperPlan": plan(json!({})) },
                // Nor one whose plan the server doesn't say.
                { "id": "n", "name": "No word", "type": 0 },
            ]),
        ));
        let listed: Vec<(&str, &str, Option<&str>)> = plans
            .organizations
            .iter()
            .map(|o| (o.name.as_str(), o.role.as_str(), o.plan.state.as_deref()))
            .collect();
        assert_eq!(
            listed,
            [
                ("Acme Dental", "owner", Some("trial")),
                ("Zephyr", "admin", Some("ended")),
            ]
        );
        let acme = &plans.organizations[0].plan;
        assert_eq!(acme.free_until.as_deref(), Some(DEC_15));
        assert_eq!(acme.free_why.as_deref(), Some("trial"));
        assert_eq!(acme.renews, Some(false));
        assert!(!plans.organizations[1].plan.can_manage);
    }

    #[test]
    fn reads_a_client_covered_by_its_msp() {
        let plans = Plans::from_sync(&sync(
            plan(json!({ "plan": "free", "state": null })),
            json!([{ "id": "c", "name": "Client", "type": 0, "keykeeperPlan": plan(json!({
                "plan": "msp", "canManage": false,
                "coveredBy": { "id": "msp-1", "name": "Contoso IT" },
            })) }]),
        ));
        let client = &plans.organizations[0].plan;
        assert_eq!(client.plan.as_deref(), Some("msp"));
        assert_eq!(
            client.covered_by,
            Some(CoveredBy {
                id: "msp-1".into(),
                name: "Contoso IT".into()
            })
        );
    }

    #[test]
    fn leaves_out_what_it_doesnt_understand() {
        let plans = Plans::from_sync(&sync(
            json!({
                "enforced": true, "plan": "platinum", "state": "frozen",
                "freeUntil": "soon", "freeWhy": "because", "until": 5, "renews": "yes",
                "endsAt": "2026-12-15", "storageGb": -1, "people": 2.5,
                "coveredBy": { "id": 7 }, "canManage": "true",
            }),
            json!("not a list"),
        ));
        assert!(plans.enforced);
        assert_eq!(plans.own, Some(Plan::default()));
        assert!(plans.organizations.is_empty());
    }

    #[test]
    fn reads_a_perk_and_a_price_lock_for_whoever_manages_the_plan() {
        let own = plan(json!({
            "plan": "free", "state": null,
            "perk": {
                "perk": "families", "code": "FAMILY", "from": "code", "endsAt": null,
                "family": null, "note": "the owner's, not for the apps",
            },
            "priceLock": {
                "plan": "families", "amountCents": 1500, "currency": "USD", "interval": "year",
                "seatPrices": false, "lockedAt": DEC_15, "from": "firstYear", "more": 1,
            },
        }));
        let family = plan(json!({
            "plan": "families",
            "perk": {
                "perk": "families", "code": null, "from": "owner",
                "endsAt": "2028-03-01T12:00:00.000000Z", "family": null,
            },
            "priceLock": {
                "plan": "business", "amountCents": null, "currency": null, "interval": null,
                "seatPrices": true, "lockedAt": null, "from": "code",
            },
        }));
        let plans = Plans::from_sync(&sync(
            own,
            json!([{ "id": "f", "name": "Rivera family", "type": 0, "keykeeperPlan": family }]),
        ));
        let own = plans.own.unwrap();
        assert_eq!(
            own.perk,
            Some(Perk {
                perk: "families".into(),
                code: Some("FAMILY".into()),
                from: Some("code".into()),
                ends_at: None,
                family: None,
            })
        );
        assert_eq!(
            own.price_lock,
            Some(PriceLock {
                plan: Some("families".into()),
                amount_cents: Some(1500),
                currency: Some("usd".into()),
                interval: Some("year".into()),
                seat_prices: false,
                locked_at: Some(DEC_15.into()),
                from: Some("firstYear".into()),
            })
        );
        let family = &plans.organizations[0].plan;
        assert_eq!(
            family.perk,
            Some(Perk {
                perk: "families".into(),
                code: None,
                from: Some("owner".into()),
                ends_at: Some("2028-03-01T12:00:00.000000Z".into()),
                family: None,
            })
        );
        assert_eq!(
            family.price_lock,
            Some(PriceLock {
                plan: Some("business".into()),
                amount_cents: None,
                currency: None,
                interval: None,
                seat_prices: true,
                locked_at: None,
                from: Some("code".into()),
            })
        );

        // A person's Families perk, once their family is made.
        let made = Plans::from_sync(&sync(
            plan(json!({ "plan": "free", "perk": {
                "perk": "families", "code": "FAMILY", "from": "code", "endsAt": null,
                "family": { "id": "f", "name": "Rivera family", "more": true },
            } })),
            json!([]),
        ));
        assert_eq!(
            made.own.unwrap().perk.unwrap().family,
            Some(Family {
                id: "f".into(),
                name: "Rivera family".into()
            })
        );

        // As Settings reads them.
        assert_eq!(
            serde_json::to_value(&own.perk).unwrap(),
            json!({ "perk": "families", "code": "FAMILY", "from": "code", "endsAt": null, "family": null })
        );
        assert_eq!(
            serde_json::to_value(&own.price_lock).unwrap(),
            json!({
                "plan": "families", "amountCents": 1500, "currency": "usd", "interval": "year",
                "seatPrices": false, "lockedAt": DEC_15, "from": "firstYear",
            })
        );
    }

    #[test]
    fn no_perk_and_no_price_lock_where_the_server_sends_none_or_what_it_sends_cant_be_read() {
        // Null, as for anyone who doesn't manage the plan; and not there at
        // all, as from a server from before perks.
        for fields in [json!({ "perk": null, "priceLock": null }), json!({})] {
            let own = Plans::from_sync(&sync(plan(fields.clone()), json!([])))
                .own
                .unwrap();
            assert_eq!((own.perk, own.price_lock), (None, None), "{fields}");
        }
        // A perk this app can't name, and a lock that isn't one.
        let odd = Plans::from_sync(&sync(
            plan(json!({
                "perk": { "perk": "business", "code": "BIZ", "from": "code" },
                "priceLock": "locked",
            })),
            json!([]),
        ))
        .own
        .unwrap();
        assert_eq!((odd.perk, odd.price_lock), (None, None));
        // Fields of the wrong kind are left out, and the rest is read.
        let partly = Plans::from_sync(&sync(
            plan(json!({
                "perk": {
                    "perk": "premium", "code": 7, "from": "a friend", "endsAt": "soon",
                    "family": { "id": "f" },
                },
                "priceLock": {
                    "plan": "platinum", "amountCents": -5, "currency": "dollars",
                    "interval": "week", "seatPrices": "yes", "lockedAt": 3, "from": "nowhere",
                },
            })),
            json!([]),
        ))
        .own
        .unwrap();
        assert_eq!(
            partly.perk,
            Some(Perk {
                perk: "premium".into(),
                code: None,
                from: None,
                ends_at: None,
                family: None,
            })
        );
        assert_eq!(
            partly.price_lock,
            Some(PriceLock {
                plan: None,
                amount_cents: None,
                currency: None,
                interval: None,
                seat_prices: false,
                locked_at: None,
                from: None,
            })
        );
    }

    #[test]
    fn reads_a_referral_code() {
        assert_eq!(
            ReferralCode::from_answer(&json!({ "code": "ABCD2345", "sharePercent": 20 })),
            ReferralCode {
                code: Some("ABCD2345".into()),
                share_percent: 20
            }
        );
        // A plan that isn't paying has none yet; and a server that shares
        // nothing.
        assert_eq!(
            ReferralCode::from_answer(&json!({ "code": null, "sharePercent": 20 })),
            ReferralCode {
                code: None,
                share_percent: 20
            }
        );
        assert_eq!(
            ReferralCode::from_answer(&json!({ "code": "ABCD2345", "sharePercent": 0 })),
            ReferralCode {
                code: Some("ABCD2345".into()),
                share_percent: 0
            }
        );
        // What isn't a code, or a share, isn't shown.
        for odd in [
            json!({ "code": "abcd 2345", "sharePercent": -1 }),
            json!({ "code": "<b>ABCD</b>", "sharePercent": 250 }),
            json!({ "code": "", "sharePercent": "20" }),
            json!({ "code": 12345678, "sharePercent": 2.5 }),
            json!("ABCD2345"),
            Value::Null,
        ] {
            assert_eq!(
                ReferralCode::from_answer(&odd),
                ReferralCode::default(),
                "{odd}"
            );
        }
        assert_eq!(
            serde_json::to_value(ReferralCode {
                code: Some("ABCD2345".into()),
                share_percent: 20
            })
            .unwrap(),
            json!({ "code": "ABCD2345", "sharePercent": 20 })
        );
    }

    #[test]
    fn says_it_as_settings_reads_it() {
        let plans = Plans::from_sync(&sync(
            plan(json!({ "plan": "premium", "until": DEC_15, "renews": true, "storageGb": 5 })),
            json!([]),
        ));
        assert_eq!(
            serde_json::to_value(&plans).unwrap(),
            json!({
                "enforced": true,
                "own": {
                    "plan": "premium", "state": "active", "freeUntil": null, "freeWhy": null,
                    "until": DEC_15, "renews": true, "endsAt": null, "storageGb": 5,
                    "people": null, "coveredBy": null, "canManage": true,
                    "perk": null, "priceLock": null,
                },
                "premiumFromOrganization": false,
                "organizations": [],
            })
        );
        assert_eq!(
            serde_json::to_value(Plans::default()).unwrap(),
            json!({ "enforced": false, "own": null, "premiumFromOrganization": false, "organizations": [] })
        );
    }
}

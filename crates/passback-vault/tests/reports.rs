//! Security reports on a real vault file: what is found, what is left out, and
//! that no finding carries a secret value.

use std::io::Cursor;

use passback_crypto::{kdf::KdfParams, keys::Id};
use passback_vault::{
    Vault,
    item::{FieldKind, Item, ItemType},
    items::Entry,
    paths::Paths,
    refs,
    reports::{HealthOptions, Issue, PwnedFile, Report, sha1_hex},
};
use zeroize::Zeroizing;

const DAY: u64 = 86_400_000;
/// 2026-06-01T00:00:00Z.
const T0: u64 = 1_780_272_000_000;

fn setup() -> (tempfile::TempDir, Vault) {
    let d = tempfile::tempdir().unwrap();
    let (v, _) = Vault::init(Paths::under(d.path(), false), "pw", None, true, KdfParams::MIN, 1).unwrap();
    (d, v)
}

fn z(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_owned())
}

fn add(v: &mut Vault, vault: Id, kind: ItemType, title: &str, fields: &[(&str, &str, FieldKind)], at: u64) -> Entry {
    let mut item = Item::new(kind, title, at);
    for (label, value, kind) in fields {
        item.push_field(label, z(value), kind.clone(), Default::default())
            .unwrap();
    }
    v.add_item(&vault, item, at).unwrap()
}

fn login(v: &mut Vault, title: &str, password: &str, at: u64) -> Entry {
    let vault = v.default_vault().unwrap();
    add(
        v,
        vault,
        ItemType::Login,
        title,
        &[("password", password, FieldKind::Secret)],
        at,
    )
}

/// (check, title) of every finding, sorted as the report sorts them.
fn found(r: &Report) -> Vec<(&'static str, String)> {
    r.findings.iter().map(|f| (f.issue.check(), f.title.clone())).collect()
}

fn opts(now: u64, old_days: Option<u32>) -> HealthOptions {
    HealthOptions { old_days, now_ms: now }
}

#[test]
fn health_finds_weak_and_reused_passwords_and_never_carries_their_values() {
    let (_d, mut v) = setup();
    let strong = "PB-CANARY-Xk9#mQ2v!Lp7zR4tW8yB";
    login(&mut v, "Alpha", "passw0rd", T0);
    login(&mut v, "Beta", "passw0rd", T0);
    login(&mut v, "Gamma", strong, T0);
    login(&mut v, "Delta", strong, T0);
    login(&mut v, "Unique", "PB-CANARY-another-long-unguessable-1", T0);
    // Not passwords: a PIN and a TOTP seed are never judged; a reference to Gamma's
    // password is deliberate, not reuse.
    let gamma = v.find("Gamma").unwrap();
    let vault = v.default_vault().unwrap();
    add(
        &mut v,
        vault,
        ItemType::Login,
        "Linked",
        &[
            ("pin", "PB-CANARY-pin", FieldKind::Secret),
            ("totp", "PBCANARYTOTPSEED", FieldKind::Totp),
            (
                "password",
                &refs::reference(&gamma.id, &gamma.item.fields[0].id),
                FieldKind::Reference,
            ),
        ],
        T0,
    );
    // The same value twice in one item (a confirmation field) is not reuse.
    add(
        &mut v,
        vault,
        ItemType::Login,
        "Twice",
        &[
            ("password", "PB-CANARY-twice-long-unguessable-7", FieldKind::Secret),
            (
                "confirm password",
                "PB-CANARY-twice-long-unguessable-7",
                FieldKind::Secret,
            ),
        ],
        T0,
    );
    // Trashed items are skipped, even when they share a value.
    let gone = login(&mut v, "Trashed", strong, T0);
    v.trash(&gone, T0).unwrap();

    let r = v.health(None, opts(T0, None)).unwrap();
    assert_eq!(r.checked, 7);
    assert_eq!(
        found(&r),
        [
            ("weak", "Alpha".to_owned()),
            ("weak", "Beta".to_owned()),
            ("reused", "Alpha".to_owned()),
            ("reused", "Beta".to_owned()),
            ("reused", "Delta".to_owned()),
            ("reused", "Gamma".to_owned()),
        ]
    );
    // Groups: the same number for the same value, never the value itself.
    let groups: Vec<(usize, usize)> = r
        .findings
        .iter()
        .filter_map(|f| match &f.issue {
            Issue::Reused { group, size } => Some((*group, *size)),
            _ => None,
        })
        .collect();
    assert_eq!(groups, [(1, 2), (1, 2), (2, 2), (2, 2)]);
    // Each group's members are listed once, by item and field id.
    let alpha = v.find("Alpha").unwrap();
    assert_eq!(r.groups.len(), 2);
    assert!(r.groups[0].contains(&(alpha.id, alpha.item.fields[0].id.clone())));
    let debug = format!("{r:?}");
    for secret in ["passw0rd", "PB-CANARY", "PBCANARYTOTPSEED"] {
        assert!(!debug.contains(secret), "{secret} leaked into the report");
    }
}

#[test]
fn exclusions_mark_findings_but_keep_others_reused() {
    let (_d, mut v) = setup();
    let a = login(&mut v, "Alpha", "password", T0);
    login(&mut v, "Beta", "password", T0);
    let mut item = a.item.clone();
    item.exclude = vec!["reused".into()];
    v.update_item(&a, item, T0).unwrap();

    let r = v.health(None, opts(T0, None)).unwrap();
    let marks: Vec<(&str, String, bool)> = r
        .findings
        .iter()
        .map(|f| (f.issue.check(), f.title.clone(), f.excluded))
        .collect();
    // Alpha opted out of `reused` only: Beta still shares its value, and Alpha is still weak.
    assert_eq!(
        marks,
        [
            ("weak", "Alpha".to_owned(), false),
            ("weak", "Beta".to_owned(), false),
            ("reused", "Alpha".to_owned(), true),
            ("reused", "Beta".to_owned(), false),
        ]
    );

    let a = v.find("Alpha").unwrap();
    let mut item = a.item.clone();
    item.exclude = vec!["all".into()];
    v.update_item(&a, item, T0).unwrap();
    let r = v.health(None, opts(T0, None)).unwrap();
    assert!(r.findings.iter().all(|f| f.excluded == (f.title == "Alpha")));
}

#[test]
fn age_counts_from_when_the_password_last_changed() {
    let (_d, mut v) = setup();
    let strong = "PB-CANARY-Xk9#mQ2v!Lp7zR4tW8yB";
    let e = login(&mut v, "Site", strong, T0);
    // A later edit that leaves the password alone doesn't make it newer.
    let mut item = e.item.clone();
    item.tags.push("t".into());
    item.updated = T0 + 100 * DAY;
    let e = v.update_item(&e, item, T0 + 100 * DAY).unwrap();
    let r = v.health(None, opts(T0 + 400 * DAY, Some(365))).unwrap();
    assert!(
        matches!(r.findings[..], [ref f] if f.issue == Issue::Old { days: 400, since_ms: T0 }),
        "{:?}",
        r.findings
    );

    // Changing it restarts the clock.
    let mut item = e.item.clone();
    item.fields[0].value = z("PB-CANARY-a-new-long-unguessable-value");
    item.updated = T0 + 300 * DAY;
    let e = v.update_item(&e, item, T0 + 300 * DAY).unwrap();
    assert!(
        v.health(None, opts(T0 + 400 * DAY, Some(365)))
            .unwrap()
            .findings
            .is_empty()
    );
    // Exactly at the limit counts.
    let r = v.health(None, opts(T0 + 665 * DAY, Some(365))).unwrap();
    assert_eq!(found(&r), [("old", "Site".to_owned())]);

    // Restoring the old value through history counts from the restore, not from
    // the first time it was set (the versions in between broke the run).
    let mut item = e.item.clone();
    item.fields[0].value = z(strong);
    item.updated = T0 + 500 * DAY;
    v.update_item(&e, item, T0 + 500 * DAY).unwrap();
    let r = v.health(None, opts(T0 + 600 * DAY, Some(365))).unwrap();
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    // No age check unless asked.
    assert!(
        v.health(None, opts(T0 + 9_999 * DAY, None))
            .unwrap()
            .findings
            .is_empty()
    );
}

#[test]
fn a_vault_filter_still_sees_reuse_with_other_vaults() {
    let (_d, mut v) = setup();
    let work = v.create_named_vault("Work", T0).unwrap();
    let strong = "PB-CANARY-Xk9#mQ2v!Lp7zR4tW8yB";
    login(&mut v, "Home", strong, T0);
    add(
        &mut v,
        work,
        ItemType::Login,
        "Office",
        &[("password", strong, FieldKind::Secret)],
        T0,
    );
    let r = v.health(Some(work), opts(T0, None)).unwrap();
    assert_eq!(r.checked, 1);
    assert_eq!(found(&r), [("reused", "Office".to_owned())]);
    let home = v.find("Home").unwrap();
    assert_eq!(r.findings[0].issue, Issue::Reused { group: 1, size: 2 });
    // The group lists the member in the other vault too.
    assert!(r.groups[0].iter().any(|(id, _)| *id == home.id));
}

#[test]
fn breach_finds_only_passwords_in_the_file() {
    let (_d, mut v) = setup();
    login(&mut v, "Leaked", "password", T0);
    login(&mut v, "Fine", "PB-CANARY-not-in-the-file", T0);
    let mut lines = [
        format!("{}:42", String::from_utf8(sha1_hex("password").to_vec()).unwrap()),
        format!("{}:1", "0".repeat(40)),
        format!("{}:1", "F".repeat(40)),
    ];
    lines.sort();
    let mut f = PwnedFile::new(Cursor::new(lines.join("\n").into_bytes())).unwrap();
    let r = v.breach(None, &mut f).unwrap();
    assert_eq!(r.checked, 2);
    assert_eq!(found(&r), [("breach", "Leaked".to_owned())]);
    assert_eq!(r.findings[0].issue, Issue::Breached { count: 42 });
}

#[test]
fn expiry_reports_item_dates_and_card_months_within_the_window() {
    let (_d, mut v) = setup();
    let vault = v.default_vault().unwrap();
    // T0 is 2026-06-01.
    let mut soon = Item::new(ItemType::Note, "Passport", T0);
    soon.expires = Some("2026-07-01".into()); // 30 days
    v.add_item(&vault, soon, T0).unwrap();
    let mut later = Item::new(ItemType::Note, "Licence", T0);
    later.expires = Some("2026-07-02".into()); // 31 days
    v.add_item(&vault, later, T0).unwrap();
    let mut past = Item::new(ItemType::Note, "Old visa", T0);
    past.expires = Some("2026-05-30".into()); // 2 days ago
    v.add_item(&vault, past, T0).unwrap();
    add(
        &mut v,
        vault,
        ItemType::Card,
        "Card",
        &[("expiry", "06/26", FieldKind::MonthYear)],
        T0,
    );
    // A secret month-year field is never shown, not even as an expiry date.
    add(
        &mut v,
        vault,
        ItemType::Login,
        "Secret date",
        &[("password expiry", "2001-01", FieldKind::MonthYear)],
        T0,
    );
    let mut trashed = Item::new(ItemType::Note, "Trashed", T0);
    trashed.expires = Some("2026-06-02".into());
    let t = v.add_item(&vault, trashed, T0).unwrap();
    v.trash(&t, T0).unwrap();

    let r = v.expiry(None, 30, T0).unwrap();
    let got: Vec<(String, i64, bool)> = r
        .findings
        .iter()
        .map(|f| match &f.issue {
            Issue::Expiring { days_left, .. } => (f.title.clone(), *days_left, f.field.is_some()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        got,
        [
            ("Old visa".to_owned(), -2, false),
            ("Card".to_owned(), 29, true),
            ("Passport".to_owned(), 30, false),
        ]
    );
}

#[test]
fn each_password_in_one_item_has_its_own_age() {
    let (_d, mut v) = setup();
    let vault = v.default_vault().unwrap();
    let e = add(
        &mut v,
        vault,
        ItemType::Login,
        "Two",
        &[
            ("password", "PB-CANARY-first-long-unguessable-1", FieldKind::Secret),
            (
                "backup password",
                "PB-CANARY-second-long-unguessable-2",
                FieldKind::Secret,
            ),
        ],
        T0,
    );
    // Only the second changes, at day 300; a later unrelated edit at day 350.
    let mut item = e.item.clone();
    item.fields[1].value = z("PB-CANARY-second-changed-unguessable-3");
    item.updated = T0 + 300 * DAY;
    let e = v.update_item(&e, item, T0 + 300 * DAY).unwrap();
    let mut item = e.item.clone();
    item.tags.push("t".into());
    item.updated = T0 + 350 * DAY;
    v.update_item(&e, item, T0 + 350 * DAY).unwrap();
    let r = v.health(None, opts(T0 + 400 * DAY, Some(30))).unwrap();
    let ages: Vec<(String, Issue)> = r
        .findings
        .iter()
        .map(|f| (f.field.clone().unwrap().1, f.issue.clone()))
        .collect();
    let old = |days, since_ms| Issue::Old { days, since_ms };
    assert_eq!(
        ages,
        [
            ("password".to_owned(), old(400, T0)),
            ("backup password".to_owned(), old(100, T0 + 300 * DAY)),
        ]
    );
}

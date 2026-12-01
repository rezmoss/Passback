//! Item rules on a real vault file: lookup, stale edits, trash and purge, history.

use passback_crypto::kdf::KdfParams;
use passback_vault::{
    Unlock, Vault, VaultError,
    item::{Item, ItemType},
    items::{Entry, META_ITEM},
    paths::Paths,
};
use zeroize::Zeroizing;

fn setup() -> (tempfile::TempDir, Paths, Vault) {
    let d = tempfile::tempdir().unwrap();
    let paths = Paths::under(d.path(), false);
    let (v, _) = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
    (d, paths, v)
}

fn reopen(paths: &Paths, v: Vault) -> Vault {
    drop(v);
    Vault::open(
        paths.clone(),
        Unlock {
            password: "pw",
            key_file: None,
            secret_key: None,
        },
    )
    .unwrap()
    .0
}

fn add(v: &mut Vault, title: &str, now: u64) -> Entry {
    let mut it = Item::new(ItemType::Login, title, 0);
    it.set_field("password", Zeroizing::new(format!("secret-{title}")), None)
        .unwrap();
    let vault = v.default_vault().unwrap();
    v.add_item(&vault, it, now).unwrap()
}

#[test]
fn items_are_found_by_id_prefix_or_title_and_ambiguity_is_reported() {
    let (_d, paths, mut v) = setup();
    let a = add(&mut v, "GitHub", 2);
    add(&mut v, "Twin", 3);
    add(&mut v, "twin", 4);
    // The reserved metadata item is never listed or found.
    let vault = v.default_vault().unwrap();
    v.put(&vault, &META_ITEM, b"{}", 5).unwrap();
    let v = reopen(&paths, v);

    assert_eq!(v.items().unwrap().len(), 3);
    assert_eq!(v.find(&a.id_hex()).unwrap().id, a.id);
    assert_eq!(v.find(&a.id_hex()[..6].to_uppercase()).unwrap().id, a.id);
    assert_eq!(v.find("github").unwrap().id, a.id);
    match v.find("TWIN") {
        Err(VaultError::Ambiguous(list)) => assert_eq!(list.len(), 2),
        other => panic!("expected Ambiguous, got {other:?}"),
    }
    // Too short to be treated as an id prefix.
    assert!(matches!(v.find(&a.id_hex()[..3]), Err(VaultError::NoSuchItem(_))));
    assert!(matches!(
        v.find(&hex::encode(META_ITEM)),
        Err(VaultError::NoSuchItem(_))
    ));
}

#[test]
fn stale_edits_and_stale_purges_write_nothing() {
    let (_d, paths, mut v) = setup();
    let old = add(&mut v, "A", 2);
    let mut changed = old.item.clone();
    changed.title = "B".into();
    let current = v.update_item(&old, changed.clone(), 3).unwrap();
    let on_disk = std::fs::read(&paths.vault).unwrap();

    changed.title = "C".into();
    assert!(matches!(v.update_item(&old, changed, 4), Err(VaultError::Conflict)));
    assert_eq!(
        std::fs::read(&paths.vault).unwrap(),
        on_disk,
        "a rejected edit writes nothing"
    );
    // A trashed copy kept from before a restore must not purge the restored item.
    let trashed = v.trash(&current, 5).unwrap();
    v.untrash(&trashed, 6).unwrap();
    let on_disk_after_restore = std::fs::read(&paths.vault).unwrap();
    assert!(matches!(v.purge(&trashed, 7), Err(VaultError::Conflict)));
    assert_eq!(std::fs::read(&paths.vault).unwrap(), on_disk_after_restore);

    let v = reopen(&paths, v);
    let now = v.find(&old.id_hex()).unwrap();
    assert_eq!((now.item.title.as_str(), now.item.trashed_at), ("B", None));
    assert_ne!(on_disk, on_disk_after_restore, "sanity: trash/untrash did write");
}

#[test]
fn keys_from_a_newer_passback_survive_an_edit_and_a_reopen() {
    let (_d, paths, mut v) = setup();
    let json = br#"{"v":1,"type":"login","title":"T","created":1,"updated":1,"future":{"k":[1,"x"]},
        "fields":[{"id":"f1","label":"u","kind":"text","value":"me","hint":"h"}],
        "urls":[{"url":"https://a.example","match":"domain","scheme":"strict"}]}"#;
    let vault = v.default_vault().unwrap();
    let e = v.add_item(&vault, Item::from_json(json).unwrap(), 2).unwrap();
    let mut it = e.item.clone();
    it.title = "T2".into();
    it.set_field("other", Zeroizing::new("y".into()), None).unwrap();
    v.update_item(&e, it, 3).unwrap();

    let v = reopen(&paths, v);
    let got = v.find("T2").unwrap().item;
    assert_eq!(got.extra["future"], serde_json::json!({"k": [1, "x"]}));
    assert_eq!(got.fields[0].extra["hint"], "h");
    assert_eq!(got.urls[0].extra["scheme"], "strict");
    assert_eq!(got.urls[0].match_rule.as_deref(), Some("domain"));
}

#[test]
fn trash_restore_and_purge_follow_the_rules_and_keep_history() {
    let (_d, paths, mut v) = setup();
    let e = add(&mut v, "A", 2);
    assert!(
        matches!(v.purge(&e, 3), Err(VaultError::State(_))),
        "purge needs trash first"
    );
    assert!(matches!(v.untrash(&e, 3), Err(VaultError::State(_))));

    let t = v.trash(&e, 3).unwrap();
    assert_eq!(t.item.trashed_at, Some(3));
    assert!(matches!(v.trash(&t, 4), Err(VaultError::State(_))));
    let r = v.untrash(&t, 4).unwrap();
    assert_eq!(r.item.trashed_at, None);
    assert_eq!(r.item.created, 2, "created is kept across edits");

    let t = v.trash(&r, 5).unwrap();
    v.purge(&t, 6).unwrap();
    let mut v = reopen(&paths, v);
    assert!(v.items().unwrap().is_empty());
    assert!(matches!(v.find("A"), Err(VaultError::NoSuchItem(_))));
    let hist = v.item_history(&t).unwrap();
    let deleted: Vec<bool> = hist.iter().map(|(i, _)| i.deleted).collect();
    assert_eq!(deleted, [false, false, false, false, true]);
    // Purge erased every earlier version's content; only the signed history is left.
    let erased: Vec<bool> = hist.iter().map(|(i, _)| i.erased).collect();
    assert_eq!(erased, [true, true, true, true, false]);
    assert!(hist.iter().all(|(_, item)| item.is_none()));
    assert!(v.restore_version(&t, 1, 7).is_err());
}

#[test]
fn restoring_an_old_version_appends_a_new_one() {
    let (_d, paths, mut v) = setup();
    let e1 = add(&mut v, "First", 2);
    let mut it = e1.item.clone();
    it.title = "Second".into();
    let e2 = v.update_item(&e1, it, 3).unwrap();

    let e3 = v.restore_version(&e2, 1, 4).unwrap();
    assert_eq!((e3.version, e3.item.title.as_str()), (3, "First"));
    assert!(matches!(
        v.restore_version(&e3, 9, 5),
        Err(VaultError::NoSuchVersion(9))
    ));

    let v = reopen(&paths, v);
    let hist = v.item_history(&e3).unwrap();
    let titles: Vec<String> = hist.iter().map(|(_, i)| i.as_ref().unwrap().title.clone()).collect();
    assert_eq!(titles, ["First", "Second", "First"], "history is never rewritten");
    assert_eq!(
        v.find("First").unwrap().item.field("password").unwrap().value.as_str(),
        "secret-First"
    );
}

#[test]
fn a_purged_item_cannot_be_deleted_again_or_brought_back() {
    let (_d, paths, mut v) = setup();
    let e = add(&mut v, "A", 2);
    let t = v.trash(&e, 3).unwrap();
    v.purge(&t, 4).unwrap();
    let on_disk = std::fs::read(&paths.vault).unwrap();
    assert!(matches!(v.delete(&e.vault, &e.id, 5), Err(VaultError::NoSuchItem(_))));
    assert!(matches!(
        v.put(&e.vault, &e.id, b"{}", 5),
        Err(VaultError::NoSuchItem(_))
    ));
    assert!(matches!(
        v.delete(&e.vault, &[9u8; 16], 5),
        Err(VaultError::NoSuchItem(_))
    ));
    assert_eq!(std::fs::read(&paths.vault).unwrap(), on_disk, "nothing was written");
    let v = reopen(&paths, v);
    assert!(v.items().unwrap().is_empty());
}

#[test]
fn titles_with_surrounding_spaces_are_found_and_purge_reports_its_version() {
    let (_d, paths, mut v) = setup();
    let e = add(&mut v, " Mail ", 2);
    assert_eq!(v.find("Mail").unwrap().id, e.id);
    assert_eq!(v.find(" Mail ").unwrap().id, e.id);
    assert_eq!(v.find("mail  ").unwrap().id, e.id);

    let t = v.trash(&e, 3).unwrap();
    assert_eq!(v.purge(&t, 4).unwrap(), 3, "the deletion is version 3");
    let v = reopen(&paths, v);
    let hist = v.item_history(&t).unwrap();
    assert_eq!(hist.last().map(|(i, _)| (i.version, i.deleted)), Some((3, true)));
}

#[test]
fn an_item_that_could_not_be_read_back_is_refused_and_nothing_is_written() {
    let (_d, paths, mut v) = setup();
    let on_disk = std::fs::read(&paths.vault).unwrap();
    let mut it = Item::new(ItemType::Login, "T", 0);
    it.extra.insert("title".into(), serde_json::Value::from("dup"));
    let vault = v.default_vault().unwrap();
    assert!(matches!(v.add_item(&vault, it, 2), Err(VaultError::Item(_))));
    assert_eq!(std::fs::read(&paths.vault).unwrap(), on_disk);
}

#[test]
fn opening_removes_copies_left_by_a_writer_that_died() {
    let (_d, paths, v) = setup();
    drop(v);
    let dir = paths.vault.parent().unwrap();
    let abandoned = dir.join(".vault.pbv.0123456789abcdef.tmp");
    std::fs::copy(&paths.vault, &abandoned).unwrap();
    let unrelated = dir.join("notes.txt");
    std::fs::write(&unrelated, b"mine").unwrap();
    let v = Vault::open(
        paths.clone(),
        Unlock {
            password: "pw",
            key_file: None,
            secret_key: None,
        },
    )
    .unwrap()
    .0;
    assert!(!abandoned.exists());
    assert_eq!(std::fs::read(&unrelated).unwrap(), b"mine");
    drop(v);
}

#[test]
fn an_item_from_a_newer_version_never_hides_the_others() {
    let (_d, paths, mut v) = setup();
    let a = add(&mut v, "A", 2);
    let vault = v.default_vault().unwrap();
    let newer = [7u8; 16];
    v.put(
        &vault,
        &newer,
        br#"{"v":2,"type":"login","title":"N","created":1,"updated":1}"#,
        3,
    )
    .unwrap();
    let v = reopen(&paths, v);

    assert_eq!(v.find(&a.id_hex()).unwrap().id, a.id);
    assert_eq!(v.find(&a.id_hex()[..6]).unwrap().id, a.id);
    assert_eq!(v.find("A").unwrap().id, a.id);
    let (all, unreadable) = v.items_and_unreadable().unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(unreadable.len(), 1);
    assert_eq!(unreadable[0].0, newer);
    // Asked for by id, the newer item says why it can't be read.
    assert!(matches!(v.find(&hex::encode(newer)), Err(VaultError::Item(_))));
}

#[test]
fn an_id_prefix_shared_by_two_items_is_ambiguous() {
    let (_d, paths, mut v) = setup();
    let vault = v.default_vault().unwrap();
    let mut a = [0xabu8; 16];
    let mut b = [0xabu8; 16];
    a[15] = 1;
    b[15] = 2;
    for (id, title) in [(a, "One"), (b, "Two")] {
        let json = format!(r#"{{"v":1,"type":"login","title":"{title}","created":1,"updated":1}}"#);
        v.put(&vault, &id, json.as_bytes(), 2).unwrap();
    }
    let v = reopen(&paths, v);
    match v.find("abababab") {
        Err(VaultError::Ambiguous(list)) => {
            assert_eq!(list.len(), 2);
            assert!(list.iter().any(|l| l.ends_with("One")) && list.iter().any(|l| l.ends_with("Two")));
        }
        other => panic!("expected Ambiguous, got {other:?}"),
    }
    assert_eq!(v.find(&hex::encode(a)).unwrap().item.title, "One");
}

#[test]
fn titles_match_ignoring_case_as_unicode_does() {
    let (_d, _paths, mut v) = setup();
    let final_sigma = add(&mut v, "ς", 2);
    assert_eq!(v.find("Σ").unwrap().id, final_sigma.id);
    assert_eq!(v.find("σ").unwrap().id, final_sigma.id);
    let strasse = add(&mut v, "Straße", 3);
    assert_eq!(v.find("STRASSE").unwrap().id, strasse.id);
    add(&mut v, "σ", 4);
    match v.find("Σ") {
        Err(VaultError::Ambiguous(list)) => assert_eq!(list.len(), 2),
        other => panic!("expected Ambiguous, got {other:?}"),
    }
}

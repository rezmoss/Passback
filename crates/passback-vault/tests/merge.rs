//! Merging two copies of one vault file that were changed on two devices.

use passback_crypto::{kdf::KdfParams, secret_key::SecretKey};
use passback_vault::{
    Unlock, Vault, VaultError,
    item::{FieldKind, Item, ItemType},
    items::Entry,
    merge::CONFLICT_TAG,
    paths::Paths,
};
use zeroize::Zeroizing;

struct Device {
    _dir: tempfile::TempDir,
    paths: Paths,
}

fn device() -> Device {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::under(dir.path(), false);
    Device { _dir: dir, paths }
}

fn open(d: &Device, sk: &SecretKey) -> Vault {
    let unlock = Unlock {
        password: "pw",
        key_file: None,
        secret_key: Some(SecretKey::parse(&sk.to_display()).unwrap()),
    };
    Vault::open(d.paths.clone(), unlock).unwrap().0
}

/// A vault on device A, and a copy of its file on device B.
fn two_copies(setup: impl FnOnce(&mut Vault)) -> (Device, Device, SecretKey) {
    let a = device();
    let (mut v, sk) = Vault::init(a.paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
    setup(&mut v);
    drop(v);
    let b = device();
    std::fs::create_dir_all(b.paths.vault.parent().unwrap()).unwrap();
    std::fs::copy(&a.paths.vault, &b.paths.vault).unwrap();
    (a, b, sk.unwrap())
}

fn add(v: &mut Vault, title: &str, fields: &[(&str, &str)]) -> Entry {
    let mut item = Item::new(ItemType::Login, title, 1);
    for (l, val) in fields {
        item.push_field(l, Zeroizing::new((*val).into()), FieldKind::Text, Default::default())
            .unwrap();
    }
    let vault = v.default_vault().unwrap();
    v.add_item(&vault, item, 1).unwrap()
}

fn edit(v: &mut Vault, title: &str, at: u64, f: impl FnOnce(&mut Item)) {
    let e = v.find(title).unwrap();
    let mut item = e.item.clone();
    f(&mut item);
    v.update_item(&e, item, at).unwrap();
}

fn set(item: &mut Item, label: &str, value: &str) {
    item.set_field(label, Zeroizing::new(value.into()), None).unwrap();
}

fn value(v: &Vault, title: &str, label: &str) -> String {
    v.find(title).unwrap().item.field(label).unwrap().value.to_string()
}

#[test]
fn changes_on_both_copies_are_combined() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "Shared", &[("user", "u0"), ("note", "n0")]);
        add(v, "Drop there", &[("x", "1")]);
        add(v, "Edit here, drop there", &[("x", "1")]);
        add(v, "Drop here, edit there", &[("x", "1")]);
    });
    // Device B: edits one field, adds an item, deletes two, edits one.
    let mut vb = open(&b, &sk);
    edit(&mut vb, "Shared", 10, |i| set(i, "note", "n-b"));
    add(&mut vb, "New there", &[("y", "2")]);
    for t in ["Drop there", "Edit here, drop there"] {
        let e = vb.find(t).unwrap();
        let e = vb.trash(&e, 11).unwrap();
        vb.purge(&e, 12).unwrap();
    }
    edit(&mut vb, "Drop here, edit there", 13, |i| set(i, "x", "edited there"));
    drop(vb);
    let theirs = std::fs::read(&b.paths.vault).unwrap();

    // Device A: edits another field of the same item, edits one B deleted, deletes one B edited.
    let mut va = open(&a, &sk);
    edit(&mut va, "Shared", 20, |i| set(i, "user", "u-a"));
    edit(&mut va, "Edit here, drop there", 21, |i| set(i, "x", "kept"));
    let e = va.find("Drop here, edit there").unwrap();
    let e = va.trash(&e, 22).unwrap();
    va.purge(&e, 23).unwrap();

    let r = va.merge(&theirs, "pw", None, 30).unwrap();
    assert_eq!(
        (r.added.len(), r.merged.len(), r.deleted.len(), r.conflicts.len()),
        (1, 1, 1, 2)
    );
    assert_eq!(value(&va, "Shared", "user"), "u-a");
    assert_eq!(value(&va, "Shared", "note"), "n-b");
    assert!(!va.find("Shared").unwrap().item.tags.iter().any(|t| t == CONFLICT_TAG));
    assert_eq!(value(&va, "New there", "y"), "2");
    assert!(matches!(va.find("Drop there"), Err(VaultError::NoSuchItem(_))));
    let kept = va.find("Edit here, drop there").unwrap();
    assert_eq!(kept.item.field("x").unwrap().value.as_str(), "kept");
    assert!(kept.item.tags.iter().any(|t| t == CONFLICT_TAG));
    let back = va.find("Drop here, edit there").unwrap();
    assert_eq!(back.item.field("x").unwrap().value.as_str(), "edited there");
    assert!(back.item.tags.iter().any(|t| t == CONFLICT_TAG));
    assert!(r.conflicts.contains(&back.id), "came back under a new id");

    // Merging the same copy again changes nothing; the result survives a reopen.
    let again = va.merge(&theirs, "pw", None, 40).unwrap();
    assert!(again.is_empty(), "{again:?}");
    drop(va);
    let va = open(&a, &sk);
    assert_eq!(value(&va, "Shared", "note"), "n-b");
}

#[test]
fn the_same_field_edited_twice_keeps_the_newer_and_the_older_in_history() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "Site", &[("password", "base")]);
    });
    let mut vb = open(&b, &sk);
    edit(&mut vb, "Site", 50, |i| {
        set(i, "password", "theirs");
        i.updated = 50;
    });
    drop(vb);
    let theirs = std::fs::read(&b.paths.vault).unwrap();
    let mut va = open(&a, &sk);
    edit(&mut va, "Site", 40, |i| {
        set(i, "password", "ours");
        i.updated = 40;
    });
    let r = va.merge(&theirs, "pw", None, 60).unwrap();
    assert_eq!(r.conflicts.len(), 1);
    let e = va.find("Site").unwrap();
    assert_eq!(
        e.item.field("password").unwrap().value.as_str(),
        "theirs",
        "newer side wins"
    );
    assert!(e.item.tags.iter().any(|t| t == CONFLICT_TAG));
    // The losing edit is a version in history.
    let history: Vec<String> = va
        .item_history(&e)
        .unwrap()
        .into_iter()
        .filter_map(|(_, i)| i.map(|i| i.field("password").unwrap().value.to_string()))
        .collect();
    assert!(history.contains(&"ours".to_owned()), "{history:?}");
    assert!(va.merge(&theirs, "pw", None, 70).unwrap().is_empty());
}

#[test]
fn attachments_follow_the_merge_and_detached_content_is_erased() {
    let (a, b, sk) = two_copies(|v| {
        let e = add(v, "Docs", &[("x", "1")]);
        v.attach(&e, "old.txt", b"PB-CANARY-old", 2).unwrap();
    });
    let mut vb = open(&b, &sk);
    let e = vb.find("Docs").unwrap();
    let e = vb.detach(&e, "old.txt", 3).unwrap();
    vb.attach(&e, "new.txt", b"PB-CANARY-new", 4).unwrap();
    drop(vb);
    let theirs = std::fs::read(&b.paths.vault).unwrap();
    let mut va = open(&a, &sk);
    let r = va.merge(&theirs, "pw", None, 10).unwrap();
    assert_eq!(r.updated.len(), 1);
    // A detached attachment's chunk records aren't items: nothing counts as deleted.
    assert!(r.deleted.is_empty(), "{r:?}");
    let e = va.find("Docs").unwrap();
    let names: Vec<&str> = e.item.attachments.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["new.txt"]);
    assert_eq!(
        va.read_attachment(&e, &e.item.attachments[0]).unwrap().as_slice(),
        b"PB-CANARY-new"
    );
    drop(va);
    // The detached content is gone from this copy too (after a reopen).
    let va = open(&a, &sk);
    let e = va.find("Docs").unwrap();
    let old = va.item_history(&e).unwrap()[1].1.clone().unwrap();
    let att = &old.attachments[0];
    assert_eq!(att.name, "old.txt");
    assert!(va.read_attachment(&e, att).is_err(), "detached content was erased");
}

#[test]
fn only_a_copy_of_the_same_vault_merges() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "1")]);
    });
    let theirs = std::fs::read(&b.paths.vault).unwrap();
    let mut va = open(&a, &sk);
    let before = std::fs::read(&a.paths.vault).unwrap();
    assert!(matches!(
        va.merge(&theirs, "wrong", None, 5),
        Err(VaultError::WrongFactors)
    ));
    // An unchanged copy: nothing to do.
    assert!(va.merge(&theirs, "pw", None, 5).unwrap().is_empty());
    // Another account's file is refused.
    let other = device();
    // (Same password, no Secret Key, so it unlocks: only the account id tells them apart.)
    drop(Vault::init(other.paths.clone(), "pw", None, false, KdfParams::MIN, 1).unwrap());
    let other_bytes = std::fs::read(&other.paths.vault).unwrap();
    let mut plain = {
        let d = device();
        let (v, _) = Vault::init(d.paths.clone(), "pw", None, false, KdfParams::MIN, 1).unwrap();
        (d, v)
    };
    assert!(matches!(
        plain.1.merge(&other_bytes, "pw", None, 5),
        Err(VaultError::State(_))
    ));
    assert!(va.merge(&other_bytes, "pw", None, 5).is_err());
    assert!(va.merge(b"not a vault", "pw", None, 5).is_err());
    assert_eq!(std::fs::read(&a.paths.vault).unwrap(), before);
}

#[test]
fn a_vault_created_on_the_other_copy_is_taken_over_once() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "1")]);
    });
    let mut vb = open(&b, &sk);
    let work = vb.create_named_vault("Work", 5).unwrap();
    let mut item = Item::new(ItemType::Login, "In work", 5);
    item.push_field("k", Zeroizing::new("v1".into()), FieldKind::Text, Default::default())
        .unwrap();
    vb.add_item(&work, item, 5).unwrap();
    drop(vb);
    let theirs = std::fs::read(&b.paths.vault).unwrap();
    let mut va = open(&a, &sk);
    let r = va.merge(&theirs, "pw", None, 10).unwrap();
    assert_eq!(r.vaults_added, 1);
    assert_eq!(
        va.vault_named("Work").unwrap(),
        work,
        "same vault id as on the other copy"
    );
    // Again: nothing new, no second "Work".
    assert!(va.merge(&theirs, "pw", None, 11).unwrap().is_empty());
    assert_eq!(va.vaults().unwrap().iter().filter(|v| v.name == "Work").count(), 1);
    // A later edit there merges into the same vault.
    drop(va);
    let mut vb = open(&b, &sk);
    edit(&mut vb, "In work", 20, |i| set(i, "k", "v2"));
    drop(vb);
    let theirs = std::fs::read(&b.paths.vault).unwrap();
    let mut va = open(&a, &sk);
    let r = va.merge(&theirs, "pw", None, 30).unwrap();
    assert_eq!(r.updated.len(), 1, "{r:?}");
    assert_eq!(value(&va, "In work", "k"), "v2");
    drop(va);
    assert_eq!(
        value(&open(&a, &sk), "In work", "k"),
        "v2",
        "saved and verifies on reopen"
    );
}

#[test]
fn different_attachments_added_on_both_sides_are_both_kept() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "Docs", &[("x", "1")]);
    });
    // Same item, same `updated` time on both sides: only the attachments differ.
    let mut vb = open(&b, &sk);
    let e = vb.find("Docs").unwrap();
    vb.attach(&e, "theirs.txt", b"PB-CANARY-theirs", 5).unwrap();
    drop(vb);
    let theirs = std::fs::read(&b.paths.vault).unwrap();
    let mut va = open(&a, &sk);
    let e = va.find("Docs").unwrap();
    va.attach(&e, "ours.txt", b"PB-CANARY-ours", 5).unwrap();
    va.merge(&theirs, "pw", None, 10).unwrap();
    let e = va.find("Docs").unwrap();
    let mut names: Vec<&str> = e.item.attachments.iter().map(|a| a.name.as_str()).collect();
    names.sort();
    assert_eq!(names, ["ours.txt", "theirs.txt"]);
    for att in &e.item.attachments {
        va.read_attachment(&e, att).unwrap();
    }
}

#[test]
fn a_conflict_our_side_wins_still_keeps_theirs_in_history() {
    for (ours_at, theirs_at) in [(90, 50), (50, 90)] {
        let (a, b, sk) = two_copies(|v| {
            add(v, "Site", &[("password", "base")]);
        });
        let mut vb = open(&b, &sk);
        edit(&mut vb, "Site", theirs_at, |i| {
            set(i, "password", "theirs");
            i.updated = theirs_at;
        });
        drop(vb);
        let theirs = std::fs::read(&b.paths.vault).unwrap();
        let mut va = open(&a, &sk);
        edit(&mut va, "Site", ours_at, |i| {
            set(i, "password", "ours");
            i.updated = ours_at;
        });
        let r = va.merge(&theirs, "pw", None, 100).unwrap();
        assert_eq!(r.conflicts.len(), 1, "ours at {ours_at}, theirs at {theirs_at}");
        let e = va.find("Site").unwrap();
        let winner = if ours_at > theirs_at { "ours" } else { "theirs" };
        assert_eq!(e.item.field("password").unwrap().value.as_str(), winner);
        assert!(e.item.tags.iter().any(|t| t == CONFLICT_TAG));
        let all: Vec<String> = va
            .item_history(&e)
            .unwrap()
            .into_iter()
            .filter_map(|(_, i)| i.map(|i| i.field("password").unwrap().value.to_string()))
            .collect();
        assert!(
            all.contains(&"ours".to_owned()) && all.contains(&"theirs".to_owned()),
            "{all:?}"
        );
    }
}

#[test]
fn a_change_made_there_after_an_earlier_merge_is_taken_even_back_to_the_old_value() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "0")]);
    });
    let mut vb = open(&b, &sk);
    edit(&mut vb, "X", 10, |i| set(i, "x", "1"));
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 20)
        .unwrap();
    assert_eq!(value(&va, "X", "x"), "1");
    drop(va);
    // There, the value goes back to what it was before the fork.
    let mut vb = open(&b, &sk);
    edit(&mut vb, "X", 30, |i| set(i, "x", "0"));
    drop(vb);
    let mut va = open(&a, &sk);
    let r = va
        .merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    assert_eq!(value(&va, "X", "x"), "0", "{r:?}");
}

#[test]
fn moving_one_item_to_different_vaults_never_leaves_one_id_twice() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "Mover", &[("x", "1")]);
        v.create_named_vault("Work", 2).unwrap();
        v.create_named_vault("Archive", 3).unwrap();
    });
    let mut vb = open(&b, &sk);
    let e = vb.find("Mover").unwrap();
    let archive = vb.vault_named("Archive").unwrap();
    vb.move_item(&e, &archive, 5).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    let e = va.find("Mover").unwrap();
    let work = va.vault_named("Work").unwrap();
    va.move_item(&e, &work, 6).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    let movers: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "Mover")
        .collect();
    assert_eq!(movers.len(), 2, "both moves kept");
    assert_ne!(movers[0].id, movers[1].id, "never the same id twice");
    assert!(movers.iter().any(|e| e.item.tags.iter().any(|t| t == CONFLICT_TAG)));

    // A move only there: the item leaves its vault here and arrives in the other.
    let (a, b, sk) = two_copies(|v| {
        add(v, "Moved", &[("x", "1")]);
        v.create_named_vault("Work", 2).unwrap();
    });
    let mut vb = open(&b, &sk);
    let e = vb.find("Moved").unwrap();
    let work = vb.vault_named("Work").unwrap();
    let (moved_e, _) = vb.move_item(&e, &work, 5).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    let found = va.find("Moved").unwrap();
    assert_eq!((found.id, found.vault), (moved_e.id, work));
}

#[test]
fn a_vault_deleted_there_but_added_to_here_stays() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "1")]);
        v.create_named_vault("Work", 2).unwrap();
    });
    let mut vb = open(&b, &sk);
    let work = vb.vault_named("Work").unwrap();
    vb.delete_vault(&work, 5).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    let work = va.vault_named("Work").unwrap();
    let mut item = Item::new(ItemType::Login, "In work", 6);
    item.push_field("k", Zeroizing::new("v".into()), FieldKind::Text, Default::default())
        .unwrap();
    va.add_item(&work, item, 6).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    assert_eq!(va.vault_named("Work").unwrap(), work, "still listed");
    let (json, n) = va.export_json(Some(work)).unwrap();
    assert_eq!(n, 1);
    assert!(String::from_utf8_lossy(&json).contains("In work"));
}

#[test]
fn an_item_brought_back_and_then_edited_is_not_brought_back_again() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "Y", &[("y", "1")]);
    });
    let mut vb = open(&b, &sk);
    edit(&mut vb, "Y", 10, |i| set(i, "y", "there"));
    drop(vb);
    let theirs = std::fs::read(&b.paths.vault).unwrap();
    let mut va = open(&a, &sk);
    let e = va.find("Y").unwrap();
    let e = va.trash(&e, 11).unwrap();
    va.purge(&e, 12).unwrap();
    va.merge(&theirs, "pw", None, 20).unwrap();
    edit(&mut va, "Y", 30, |i| set(i, "y", "edited here"));
    assert!(va.merge(&theirs, "pw", None, 40).unwrap().is_empty());
    assert_eq!(va.items().unwrap().iter().filter(|e| e.item.title == "Y").count(), 1);
}

#[test]
fn the_same_change_on_both_sides_still_moves_the_base() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "0")]);
    });
    for d in [&b, &a] {
        let mut v = open(d, &sk);
        edit(&mut v, "X", 10, |i| {
            set(i, "x", "1");
            i.updated = 10;
        });
    }
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 20)
        .unwrap();
    drop(va);
    let mut vb = open(&b, &sk);
    edit(&mut vb, "X", 30, |i| set(i, "x", "0"));
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    assert_eq!(value(&va, "X", "x"), "0", "the later change there is taken");
}

#[test]
fn an_item_brought_back_follows_later_edits_there() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "Y", &[("y", "1")]);
    });
    let mut vb = open(&b, &sk);
    edit(&mut vb, "Y", 10, |i| set(i, "y", "there"));
    drop(vb);
    let mut va = open(&a, &sk);
    let e = va.find("Y").unwrap();
    let e = va.trash(&e, 11).unwrap();
    va.purge(&e, 12).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 20)
        .unwrap();
    drop(va);
    let mut vb = open(&b, &sk);
    edit(&mut vb, "Y", 30, |i| set(i, "y", "there again"));
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    let ys: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "Y")
        .collect();
    assert_eq!(ys.len(), 1, "the brought-back item is updated, not copied again");
    assert_eq!(ys[0].item.field("y").unwrap().value.as_str(), "there again");
}

#[test]
fn an_item_purged_there_after_a_merge_goes_here_too() {
    let (a, b, sk) = two_copies(|_| {});
    let mut vb = open(&b, &sk);
    add(&mut vb, "Z", &[("z", "1")]);
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    assert!(va.find("Z").is_ok());
    drop(va);
    let mut vb = open(&b, &sk);
    let e = vb.find("Z").unwrap();
    let e = vb.trash(&e, 20).unwrap();
    vb.purge(&e, 21).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    let r = va
        .merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 30)
        .unwrap();
    assert!(va.find("Z").is_err(), "{r:?}");
}

#[test]
fn a_flagged_item_moved_into_a_new_vault_there_never_shares_its_id() {
    let (a, b, sk) = two_copies(|v| {
        let e = add(v, "F", &[("f", "1")]);
        let mut item = e.item.clone();
        item.tags.push(CONFLICT_TAG.into());
        v.update_item(&e, item, 2).unwrap();
    });
    let mut vb = open(&b, &sk);
    let work = vb.create_named_vault("Work", 5).unwrap();
    let e = vb.find("F").unwrap();
    vb.move_item(&e, &work, 6).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    edit(&mut va, "F", 7, |i| set(i, "f", "edited here"));
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    let fs: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "F")
        .collect();
    assert_eq!(fs.len(), 2);
    assert_ne!(fs[0].id, fs[1].id);
}

#[test]
fn deleting_every_vault_between_the_two_copies_keeps_one() {
    let (a, b, sk) = two_copies(|v| {
        v.create_named_vault("Y", 2).unwrap();
    });
    // Here: Y becomes the default and the first vault is deleted. There: Y is deleted.
    let mut vb = open(&b, &sk);
    let y = vb.vault_named("Y").unwrap();
    vb.delete_vault(&y, 5).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    let y = va.vault_named("Y").unwrap();
    let first = va.vault_named("Personal").unwrap();
    va.set_default_vault(&y, 6).unwrap();
    va.delete_vault(&first, 7).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    assert_eq!(va.vaults().unwrap().len(), 1, "one vault stays");
    let d = va.default_vault().unwrap();
    add(&mut va, "Works", &[("w", "1")]);
    assert_eq!(va.find("Works").unwrap().vault, d);
}

#[test]
fn an_edit_kept_here_survives_later_merges() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "P", &[("x", "0"), ("y", "0")]);
    });
    let mut vb = open(&b, &sk);
    edit(&mut vb, "P", 10, |i| set(i, "y", "1"));
    drop(vb);
    let mut va = open(&a, &sk);
    edit(&mut va, "P", 11, |i| set(i, "x", "1"));
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 20)
        .unwrap();
    assert_eq!((value(&va, "P", "x"), value(&va, "P", "y")), ("1".into(), "1".into()));
    drop(va);
    // Only y changes there again; x=1 must stay here.
    let mut vb = open(&b, &sk);
    edit(&mut vb, "P", 30, |i| set(i, "y", "2"));
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    assert_eq!((value(&va, "P", "x"), value(&va, "P", "y")), ("1".into(), "2".into()));
    drop(va);
    // And a purge there doesn't take the item with it: it has changes there lacks.
    let mut vb = open(&b, &sk);
    let e = vb.find("P").unwrap();
    let e = vb.trash(&e, 50).unwrap();
    vb.purge(&e, 51).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 60)
        .unwrap();
    assert_eq!(value(&va, "P", "x"), "1");
}

#[test]
fn references_follow_an_item_that_came_back_under_a_new_id() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "Target", &[("t", "1")]);
    });
    let mut vb = open(&b, &sk);
    edit(&mut vb, "Target", 10, |i| set(i, "t", "edited there"));
    let t = vb.find("Target").unwrap();
    let r = passback_vault::refs::reference(&t.id, "title");
    add(&mut vb, "Pointer", &[("to", &r)]);
    drop(vb);
    let mut va = open(&a, &sk);
    let e = va.find("Target").unwrap();
    let e = va.trash(&e, 11).unwrap();
    va.purge(&e, 12).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 20)
        .unwrap();
    let back = va.find("Target").unwrap();
    assert_ne!(back.id, t.id);
    let p = va.find("Pointer").unwrap();
    let resolved = va.resolve(&p.id, &p.item, p.item.field("to").unwrap()).unwrap();
    assert_eq!(resolved.value.as_str(), "Target", "the reference follows the new id");
}

#[test]
fn an_item_ahead_here_moved_there_never_shares_its_id() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "M", &[("x", "0"), ("y", "0")]);
        v.create_named_vault("Work", 2).unwrap();
    });
    let mut vb = open(&b, &sk);
    edit(&mut vb, "M", 10, |i| set(i, "y", "1"));
    drop(vb);
    let mut va = open(&a, &sk);
    edit(&mut va, "M", 11, |i| set(i, "x", "1"));
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 20)
        .unwrap();
    drop(va);
    // There: the item moves to Work (they never got x=1).
    let mut vb = open(&b, &sk);
    let work = vb.vault_named("Work").unwrap();
    let e = vb.find("M").unwrap();
    vb.move_item(&e, &work, 30).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    let ms: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "M")
        .collect();
    let mut ids: Vec<_> = ms.iter().map(|e| e.id).collect();
    ids.dedup();
    assert_eq!(ids.len(), ms.len(), "no id is live twice");
    assert!(
        ms.iter().any(|e| e.item.field("x").unwrap().value.as_str() == "1"),
        "the edit here is kept"
    );
}

#[test]
fn references_in_another_vault_and_here_follow_a_returning_item() {
    let (a, b, sk) = two_copies(|v| {
        let t = add(v, "Target", &[("t", "1")]);
        let r = passback_vault::refs::reference(&t.id, "title");
        add(v, "Old pointer", &[("to", &r)]);
        v.create_named_vault("Work", 2).unwrap();
    });
    let mut vb = open(&b, &sk);
    edit(&mut vb, "Target", 10, |i| set(i, "t", "edited there"));
    edit(&mut vb, "Old pointer", 11, |i| {
        i.notes = Some(Zeroizing::new("notes there".into()));
    });
    let t = vb.find("Target").unwrap();
    let work = vb.vault_named("Work").unwrap();
    let mut p = Item::new(ItemType::Login, "Work pointer", 12);
    p.push_field(
        "to",
        Zeroizing::new(passback_vault::refs::reference(&t.id, "title")),
        FieldKind::Text,
        Default::default(),
    )
    .unwrap();
    vb.add_item(&work, p, 12).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    let e = va.find("Target").unwrap();
    let e = va.trash(&e, 13).unwrap();
    va.purge(&e, 14).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 20)
        .unwrap();
    for title in ["Work pointer", "Old pointer"] {
        let p = va.find(title).unwrap();
        let r = va.resolve(&p.id, &p.item, p.item.field("to").unwrap()).unwrap();
        assert_eq!(r.value.as_str(), "Target", "{title} follows the returning item");
    }
}

#[test]
fn a_vault_renamed_here_keeps_its_name_through_later_merges() {
    let (a, b, sk) = two_copies(|v| {
        v.create_named_vault("Work", 2).unwrap();
    });
    let mut vb = open(&b, &sk);
    let work = vb.vault_named("Work").unwrap();
    vb.set_default_vault(&work, 10).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    let work = va.vault_named("Work").unwrap();
    va.rename_vault(&work, "Job", 11).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 20)
        .unwrap();
    assert_eq!(va.vault_named("Job").unwrap(), work);
    drop(va);
    // There, the default mark moves on again; the name here must not go back.
    let mut vb = open(&b, &sk);
    let personal = vb.vault_named("Personal").unwrap();
    vb.set_default_vault(&personal, 30).unwrap();
    vb.set_default_vault(&work, 31).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    assert_eq!(va.vault_named("Job").unwrap(), work, "still named Job");
}

#[test]
fn an_unchanged_pointer_follows_an_item_brought_back() {
    let (a, b, sk) = two_copies(|v| {
        let t = add(v, "Target", &[("t", "1")]);
        add(
            v,
            "Pointer",
            &[("to", &passback_vault::refs::reference(&t.id, "title"))],
        );
    });
    let mut vb = open(&b, &sk);
    edit(&mut vb, "Target", 10, |i| set(i, "t", "edited there"));
    drop(vb);
    let mut va = open(&a, &sk);
    let e = va.find("Target").unwrap();
    let e = va.trash(&e, 11).unwrap();
    va.purge(&e, 12).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 20)
        .unwrap();
    let p = va.find("Pointer").unwrap();
    let r = va.resolve(&p.id, &p.item, p.item.field("to").unwrap()).unwrap();
    assert_eq!(r.value.as_str(), "Target");
}

#[test]
fn an_item_brought_back_then_moved_there_keeps_one_identity() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "1")]);
        v.create_named_vault("Work", 2).unwrap();
    });
    let mut vb = open(&b, &sk);
    edit(&mut vb, "X", 10, |i| set(i, "x", "there"));
    drop(vb);
    let mut va = open(&a, &sk);
    let e = va.find("X").unwrap();
    let e = va.trash(&e, 11).unwrap();
    va.purge(&e, 12).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 20)
        .unwrap();
    let here = va.find("X").unwrap();
    drop(va);
    // There: X moves to Work, and something there points at it.
    let mut vb = open(&b, &sk);
    let work = vb.vault_named("Work").unwrap();
    let x = vb.find("X").unwrap();
    let (x, _) = vb.move_item(&x, &work, 30).unwrap();
    add(
        &mut vb,
        "Pointer",
        &[("to", &passback_vault::refs::reference(&x.id, "title"))],
    );
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    let xs: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .collect();
    assert_eq!(xs.len(), 1, "one X");
    assert_eq!(
        (xs[0].id, xs[0].vault),
        (here.id, work),
        "moved, under the id it has here"
    );
    let p = va.find("Pointer").unwrap();
    let r = va.resolve(&p.id, &p.item, p.item.field("to").unwrap()).unwrap();
    assert_eq!(r.value.as_str(), "X");
}

/// Purge X here, edit it there, merge: it comes back as another id.
fn bring_back(title: &str, setup: impl FnOnce(&mut Vault)) -> (Device, Device, SecretKey) {
    let (a, b, sk) = two_copies(setup);
    let mut vb = open(&b, &sk);
    edit(&mut vb, title, 10, |i| set(i, "x", "there"));
    drop(vb);
    let mut va = open(&a, &sk);
    let e = va.find(title).unwrap();
    let e = va.trash(&e, 11).unwrap();
    va.purge(&e, 12).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 20)
        .unwrap();
    (a, b, sk)
}

#[test]
fn an_item_brought_back_keeps_its_attachment_through_later_merges() {
    let (a, b, sk) = bring_back("X", |v| {
        let e = add(v, "X", &[("x", "1")]);
        v.attach(&e, "f.txt", b"PB-CANARY-file", 2).unwrap();
    });
    let mut vb = open(&b, &sk);
    edit(&mut vb, "X", 30, |i| set(i, "x", "again"));
    drop(vb);
    // Edited here too, so the merge keeps this copy's attachment entry (its chunks).
    let mut va = open(&a, &sk);
    edit(&mut va, "X", 35, |i| set(i, "z", "here"));
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    let x = va.find("X").unwrap();
    assert_eq!(x.item.field("x").unwrap().value.as_str(), "again");
    assert_eq!(x.item.field("z").unwrap().value.as_str(), "here");
    assert_eq!(x.item.attachments.len(), 1);
    assert_eq!(
        va.read_attachment(&x, &x.item.attachments[0]).unwrap().as_slice(),
        b"PB-CANARY-file"
    );
}

#[test]
fn an_item_brought_back_then_moved_into_a_new_vault_there_keeps_one_identity() {
    let (a, b, sk) = bring_back("X", |v| {
        add(v, "X", &[("x", "1")]);
    });
    let va = open(&a, &sk);
    let here = va.find("X").unwrap();
    drop(va);
    let mut vb = open(&b, &sk);
    let fresh_vault = vb.create_named_vault("New", 30).unwrap();
    let x = vb.find("X").unwrap();
    let (x, _) = vb.move_item(&x, &fresh_vault, 31).unwrap();
    add(
        &mut vb,
        "Pointer",
        &[("to", &passback_vault::refs::reference(&x.id, "title"))],
    );
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    let xs: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .collect();
    assert_eq!(xs.len(), 1, "one X");
    assert_eq!((xs[0].id, xs[0].vault), (here.id, fresh_vault));
    let p = va.find("Pointer").unwrap();
    assert_eq!(
        va.resolve(&p.id, &p.item, p.item.field("to").unwrap())
            .unwrap()
            .value
            .as_str(),
        "X"
    );
    drop(va);
    open(&a, &sk); // saved and verifies
}

#[test]
fn references_follow_an_item_that_comes_back_twice() {
    let (a, b, sk) = bring_back("X", |v| {
        add(v, "X", &[("x", "1")]);
    });
    // Here: something points at X's id here (Y); then Y is purged here, X edited there.
    let mut va = open(&a, &sk);
    let y = va.find("X").unwrap();
    add(
        &mut va,
        "Pointer",
        &[("to", &passback_vault::refs::reference(&y.id, "title"))],
    );
    let y = va.trash(&y, 30).unwrap();
    va.purge(&y, 31).unwrap();
    drop(va);
    let mut vb = open(&b, &sk);
    edit(&mut vb, "X", 40, |i| set(i, "x", "twice"));
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 50)
        .unwrap();
    let p = va.find("Pointer").unwrap();
    let r = va.resolve(&p.id, &p.item, p.item.field("to").unwrap()).unwrap();
    assert_eq!(r.value.as_str(), "X", "the pointer follows X to its newest id");
}

#[test]
fn moved_here_and_into_a_new_vault_there_never_shares_an_id() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "1")]);
        v.create_named_vault("Work", 2).unwrap();
    });
    let mut vb = open(&b, &sk);
    let archive = vb.create_named_vault("Archive", 5).unwrap();
    let x = vb.find("X").unwrap();
    vb.move_item(&x, &archive, 6).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    let work = va.vault_named("Work").unwrap();
    let x = va.find("X").unwrap();
    va.move_item(&x, &work, 7).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    let xs: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .collect();
    assert_eq!(xs.len(), 2);
    assert_ne!(xs[0].id, xs[1].id);
    drop(va);
    open(&a, &sk);
}

#[test]
fn the_newest_mapping_wins_across_vaults() {
    let (a, b, sk) = bring_back("X", |v| {
        add(v, "X", &[("x", "1")]);
        v.create_named_vault("Work", 2).unwrap();
    });
    // There: X moves to Work; merged here (Work's record maps X too).
    let mut vb = open(&b, &sk);
    let work = vb.vault_named("Work").unwrap();
    let x = vb.find("X").unwrap();
    vb.move_item(&x, &work, 30).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    // Here it is purged again; there edited: it comes back once more, a newer mapping.
    let y = va.find("X").unwrap();
    let y = va.trash(&y, 41).unwrap();
    va.purge(&y, 42).unwrap();
    drop(va);
    for (at, val) in [(50, "second"), (70, "third")] {
        let mut vb = open(&b, &sk);
        edit(&mut vb, "X", at, |i| set(i, "x", val));
        drop(vb);
        let mut va = open(&a, &sk);
        va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, at + 5)
            .unwrap();
        drop(va);
    }
    let va = open(&a, &sk);
    let xs: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .collect();
    assert_eq!(xs.len(), 1, "the newest mapping is followed, no extra copy");
    assert_eq!(xs[0].item.field("x").unwrap().value.as_str(), "third");
}

#[test]
fn a_third_copy_never_clears_what_another_copy_still_lacks() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "0"), ("y", "0")]);
    });
    // C: a third copy of the same starting file.
    let c = device();
    std::fs::create_dir_all(c.paths.vault.parent().unwrap()).unwrap();
    std::fs::copy(&b.paths.vault, &c.paths.vault).unwrap();
    let mut vb = open(&b, &sk);
    edit(&mut vb, "X", 10, |i| set(i, "y", "1"));
    drop(vb);
    let mut va = open(&a, &sk);
    edit(&mut va, "X", 11, |i| set(i, "x", "1"));
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 20)
        .unwrap();
    drop(va);
    // C makes the same edits A now has: merging C changes nothing visible.
    let mut vc = open(&c, &sk);
    // Same content and the same time as A's copy has now: nothing to write here.
    let a_x = open(&a, &sk).find("X").unwrap().item;
    edit(&mut vc, "X", a_x.updated, |i| {
        set(i, "x", "1");
        set(i, "y", "1");
        i.updated = a_x.updated;
    });
    drop(vc);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&c.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    drop(va);
    // B (which never got x=1) purges X: A keeps it.
    let mut vb = open(&b, &sk);
    let e = vb.find("X").unwrap();
    let e = vb.trash(&e, 50).unwrap();
    vb.purge(&e, 51).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 60)
        .unwrap();
    assert_eq!(value(&va, "X", "x"), "1", "the edit B lacks survives B's purge");
}

#[test]
fn a_reference_there_follows_the_copy_of_a_vault_taken_over_with_a_new_id() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "1")]);
        v.create_named_vault("Work", 2).unwrap();
    });
    let mut vb = open(&b, &sk);
    let archive = vb.create_named_vault("Archive", 5).unwrap();
    let x = vb.find("X").unwrap();
    let (x, _) = vb.move_item(&x, &archive, 6).unwrap();
    edit(&mut vb, "X", 7, |i| set(i, "x", "archived there"));
    let fid = x.item.field("x").unwrap().id.clone();
    add(
        &mut vb,
        "Pointer",
        &[("to", &passback_vault::refs::reference(&x.id, &fid))],
    );
    drop(vb);
    let mut va = open(&a, &sk);
    let work = va.vault_named("Work").unwrap();
    let x = va.find("X").unwrap();
    va.move_item(&x, &work, 8).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    let p = va.find("Pointer").unwrap();
    let r = va.resolve(&p.id, &p.item, p.item.field("to").unwrap()).unwrap();
    assert_eq!(
        r.value.as_str(),
        "archived there",
        "points at the copy from the other side"
    );
}

#[test]
fn re_keying_an_adopted_item_never_deletes_records_it_does_not_own() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "1")]);
        v.create_named_vault("Work", 2).unwrap();
    });
    let mut vb = open(&b, &sk);
    let archive = vb.create_named_vault("Archive", 5).unwrap();
    let x = vb.find("X").unwrap();
    let (x, _) = vb.move_item(&x, &archive, 6).unwrap();
    let mut other = Item::new(ItemType::Login, "Bystander", 7);
    other
        .push_field("k", Zeroizing::new("v".into()), FieldKind::Text, Default::default())
        .unwrap();
    let z = vb.add_item(&archive, other, 7).unwrap();
    // A crafted version of X (raw write) whose attachment lists a missing chunk, then
    // the bystander's id as its second chunk.
    let mut crafted = x.item.clone();
    crafted.attachments.push(passback_vault::item::Attachment {
        id: "ab".repeat(16),
        name: "f".into(),
        size: (1 << 20) + 1,
        digest: "cd".repeat(32),
        chunks: vec!["ef".repeat(16), hex::encode(z.id)],
        extra: Default::default(),
    });
    vb.put(&archive, &x.id, &crafted.to_json().unwrap(), 8).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    let work = va.vault_named("Work").unwrap();
    let x = va.find("X").unwrap();
    va.move_item(&x, &work, 9).unwrap();
    // The crafted attachment is partly missing: damage. The merge refuses it as a whole
    // (nothing written, so nothing it doesn't own is deleted either).
    let before = std::fs::read(&a.paths.vault).unwrap();
    let r = va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10);
    assert!(matches!(r, Err(VaultError::AttachmentCorrupt)), "{:?}", r.map(|_| ()));
    assert_eq!(std::fs::read(&a.paths.vault).unwrap(), before);
}

#[test]
fn a_rejected_mapping_never_redirects_references() {
    let (a, b, sk) = bring_back("X", |v| {
        add(v, "X", &[("x", "1")]);
        v.create_named_vault("Work", 2).unwrap();
    });
    // Here: X (as Y) moves to Work. There: X moves into a new vault, edited, pointed at.
    let mut va = open(&a, &sk);
    let work = va.vault_named("Work").unwrap();
    let y = va.find("X").unwrap();
    va.move_item(&y, &work, 30).unwrap();
    drop(va);
    let mut vb = open(&b, &sk);
    let archive = vb.create_named_vault("Archive", 31).unwrap();
    let x = vb.find("X").unwrap();
    let (x, _) = vb.move_item(&x, &archive, 32).unwrap();
    edit(&mut vb, "X", 33, |i| set(i, "x", "archived"));
    let fid = x.item.field("x").unwrap().id.clone();
    add(
        &mut vb,
        "Pointer",
        &[("to", &passback_vault::refs::reference(&x.id, &fid))],
    );
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    let p = va.find("Pointer").unwrap();
    let r = va.resolve(&p.id, &p.item, p.item.field("to").unwrap()).unwrap();
    assert_eq!(
        r.value.as_str(),
        "archived",
        "points at the item taken over, not at Y in Work"
    );
}

/// A copy of device `d` (same device id, same device state) with its own files.
fn clone_device(d: &Device) -> Device {
    let c = device();
    for (from, to) in [(&d.paths.vault, &c.paths.vault), (&d.paths.device, &c.paths.device)] {
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(to.parent().unwrap(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::copy(from, to).unwrap();
    }
    c
}

#[test]
fn two_copies_on_one_device_identity_are_still_told_apart() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "0"), ("y", "0")]);
    });
    // B opens once (its device state now knows the vault), then C is the same device.
    drop(open(&b, &sk));
    let c = clone_device(&b);
    let mut vb = open(&b, &sk);
    edit(&mut vb, "X", 10, |i| set(i, "y", "1"));
    drop(vb);
    let mut va = open(&a, &sk);
    edit(&mut va, "X", 11, |i| set(i, "x", "1"));
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 20)
        .unwrap();
    let a_x = va.find("X").unwrap().item;
    drop(va);
    let mut vc = open(&c, &sk);
    edit(&mut vc, "X", a_x.updated, |i| {
        set(i, "x", "1");
        set(i, "y", "1");
        i.updated = a_x.updated;
    });
    drop(vc);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&c.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    drop(va);
    let mut vb = open(&b, &sk);
    let e = vb.find("X").unwrap();
    let e = vb.trash(&e, 50).unwrap();
    vb.purge(&e, 51).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 60)
        .unwrap();
    assert_eq!(value(&va, "X", "x"), "1", "B never got x=1: its purge doesn't take it");
}

#[test]
fn dropping_a_crafted_attachment_never_erases_a_kept_one() {
    let (a, b, sk) = two_copies(|_| {});
    let mut vb = open(&b, &sk);
    let archive = vb.create_named_vault("Archive", 5).unwrap();
    let mut it = Item::new(ItemType::Note, "Doc", 5);
    it.push_field("k", Zeroizing::new("v".into()), FieldKind::Text, Default::default())
        .unwrap();
    let e = vb.add_item(&archive, it, 5).unwrap();
    let e = vb.attach(&e, "good.txt", b"PB-CANARY-good", 6).unwrap();
    // Raw write: a second attachment entry listing the good one's chunk.
    let good = e.item.attachments[0].clone();
    let mut crafted = e.item.clone();
    let mut bad = good.clone();
    bad.id = "ab".repeat(16);
    bad.name = "bad.txt".into();
    crafted.attachments.push(bad);
    let e2 = vb.find("Doc").unwrap();
    vb.put(&archive, &e2.id, &crafted.to_json().unwrap(), 7).unwrap();
    drop(vb);
    // The crafted entry's content doesn't verify (its chunk names another
    // attachment): the whole merge is refused, nothing written, nothing erased.
    let mut va = open(&a, &sk);
    let before = std::fs::read(&a.paths.vault).unwrap();
    let r = va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10);
    assert!(matches!(r, Err(VaultError::AttachmentCorrupt)), "{:?}", r.map(|_| ()));
    assert_eq!(std::fs::read(&a.paths.vault).unwrap(), before);
    drop(va);
    // There: a version without the crafted entry (raw again: it isn't a real detach).
    let mut vb = open(&b, &sk);
    vb.put(&archive, &e2.id, &e.item.to_json().unwrap(), 20).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 30)
        .unwrap();
    let d = va.find("Doc").unwrap();
    assert_eq!(d.item.attachments.len(), 1);
    assert_eq!(
        va.read_attachment(&d, &d.item.attachments[0]).unwrap().as_slice(),
        b"PB-CANARY-good"
    );
}

#[test]
fn a_re_chunked_attachment_is_not_an_edit() {
    let (a, b, sk) = bring_back("X", |v| {
        let e = add(v, "X", &[("x", "1")]);
        v.attach(&e, "f.txt", b"PB-CANARY-f", 2).unwrap();
    });
    // There: the attachment is removed (earlier); here: an unrelated field (later).
    let mut vb = open(&b, &sk);
    let x = vb.find("X").unwrap();
    vb.detach(&x, "f.txt", 40).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    edit(&mut va, "X", 50, |i| set(i, "z", "here"));
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 60)
        .unwrap();
    let x = va.find("X").unwrap();
    assert!(
        x.item.attachments.is_empty(),
        "the removal there is taken: re-chunking was no edit here"
    );
    assert_eq!(x.item.field("z").unwrap().value.as_str(), "here");
}

#[test]
fn a_counter_record_pruned_there_never_lowers_a_seed_held_here() {
    let uri = "otpauth://hotp/Ex:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0&issuer=Ex";
    let (a, b, sk) = two_copies(|v| {
        let vault = v.default_vault().unwrap();
        let mut x = Item::new(ItemType::Login, "X", 1);
        x.push_field("otp", Zeroizing::new(uri.into()), FieldKind::Totp, Default::default())
            .unwrap();
        v.add_item(&vault, x, 1).unwrap();
    });
    // Here: a second item holding the same seed.
    let mut va = open(&a, &sk);
    let vault = va.default_vault().unwrap();
    let mut y = Item::new(ItemType::Login, "Y", 2);
    y.push_field("otp", Zeroizing::new(uri.into()), FieldKind::Totp, Default::default())
        .unwrap();
    va.add_item(&vault, y, 2).unwrap();
    drop(va);
    // There: a code is used through X (counter 0), merged here.
    let mut vb = open(&b, &sk);
    let x = vb.find("X").unwrap();
    let f = x.item.fields[0].id.clone();
    vb.use_hotp(&x, &f, 3).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    drop(va);
    // There: X is purged (its counter record is pruned with it), merged here again.
    let mut vb = open(&b, &sk);
    let x = vb.find("X").unwrap();
    let x = vb.trash(&x, 20).unwrap();
    vb.purge(&x, 21).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 30)
        .unwrap();
    let y = va.find("Y").unwrap();
    let f = y.item.fields[0].id.clone();
    let (_, _, counter) = va.use_hotp(&y, &f, 40).unwrap();
    assert!(counter >= 1, "counter 0 was used there; got {counter}");
}

#[test]
fn a_third_copy_pointing_at_an_old_id_follows_its_replacement() {
    let (a, b, sk) = bring_back("X", |v| {
        add(v, "X", &[("x", "1")]);
    });
    // C: a copy of A after X came back as Y.
    let c = clone_device(&a);
    // A: Y purged; B: X edited again; merged: X comes back once more, as Z.
    let mut va = open(&a, &sk);
    let y = va.find("X").unwrap();
    let y_id = y.id;
    let y = va.trash(&y, 30).unwrap();
    va.purge(&y, 31).unwrap();
    drop(va);
    let mut vb = open(&b, &sk);
    edit(&mut vb, "X", 32, |i| set(i, "x", "again"));
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    drop(va);
    // C points at Y (the id it knows); merged into A, the pointer follows to Z.
    let mut vc = open(&c, &sk);
    add(
        &mut vc,
        "Pointer",
        &[("to", &passback_vault::refs::reference(&y_id, "title"))],
    );
    drop(vc);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&c.paths.vault).unwrap(), "pw", None, 50)
        .unwrap();
    let p = va.find("Pointer").unwrap();
    let r = va.resolve(&p.id, &p.item, p.item.field("to").unwrap()).unwrap();
    assert_eq!(r.value.as_str(), "X");
}

#[test]
fn an_edit_kept_here_while_moved_into_a_new_vault_there_keeps_its_pointers() {
    let (a, b, sk) = two_copies(|v| {
        let x = add(v, "X", &[("x", "1")]);
        add(
            v,
            "Pointer",
            &[("to", &passback_vault::refs::reference(&x.id, "title"))],
        );
    });
    let mut vb = open(&b, &sk);
    let archive = vb.create_named_vault("Archive", 5).unwrap();
    let x = vb.find("X").unwrap();
    vb.move_item(&x, &archive, 6).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    edit(&mut va, "X", 7, |i| set(i, "x", "edited here"));
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    let xs: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .collect();
    assert_eq!(xs.len(), 2);
    assert_ne!(xs[0].id, xs[1].id);
    let p = va.find("Pointer").unwrap();
    let r = va.resolve(&p.id, &p.item, p.item.field("to").unwrap()).unwrap();
    assert_eq!(r.value.as_str(), "X", "the unchanged pointer still resolves");
}

#[test]
fn an_item_this_version_cant_read_keeps_its_vault() {
    let (a, b, sk) = two_copies(|v| {
        v.create_named_vault("Work", 2).unwrap();
    });
    let mut vb = open(&b, &sk);
    let work = vb.vault_named("Work").unwrap();
    vb.delete_vault(&work, 5).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    let work = va.vault_named("Work").unwrap();
    // An item a newer Passback wrote (raw: this version can't read it).
    va.put(&work, &[9; 16], br#"{"v":99,"type":"login","title":"Newer"}"#, 6)
        .unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    assert_eq!(va.vault_named("Work").unwrap(), work, "not deleted: it holds an item");
}

#[test]
fn a_taken_over_vaults_own_merge_record_never_hides_new_mappings() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "1")]);
        v.create_named_vault("Work", 2).unwrap();
    });
    // There: X moves into a new vault Archive, and that copy merges a clone of itself
    // with its clock far ahead (its Archive gets a merge record dated in the future).
    let mut vb = open(&b, &sk);
    let archive = vb.create_named_vault("Archive", 5).unwrap();
    let x = vb.find("X").unwrap();
    vb.move_item(&x, &archive, 6).unwrap();
    drop(vb);
    let c = clone_device(&b);
    let mut vc = open(&c, &sk);
    edit(&mut vc, "X", 7, |i| set(i, "x", "from c"));
    drop(vc);
    let mut vb = open(&b, &sk);
    vb.merge(&std::fs::read(&c.paths.vault).unwrap(), "pw", None, 9_000_000_000_000)
        .unwrap();
    drop(vb);
    // Here: X moves to Work; merging takes Archive over and re-keys its X.
    let mut va = open(&a, &sk);
    let work = va.vault_named("Work").unwrap();
    let x = va.find("X").unwrap();
    va.move_item(&x, &work, 8).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    drop(va);
    // There: Archive's X edited again; here it must update the re-keyed copy.
    let mut vb = open(&b, &sk);
    edit(&mut vb, "X", 50, |i| set(i, "x", "latest"));
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 60)
        .unwrap();
    let archive_xs: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X" && e.vault == archive)
        .collect();
    assert_eq!(archive_xs.len(), 1, "one copy in Archive");
    assert_eq!(archive_xs[0].item.field("x").unwrap().value.as_str(), "latest");
}

#[test]
fn re_keying_an_adopted_item_erases_its_earlier_attachment_content() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "1")]);
        v.create_named_vault("Work", 2).unwrap();
    });
    // There: X moves into a new vault, gets an attachment, then its earlier version is
    // restored (the attachment's chunks stay, owned by X's history).
    let mut vb = open(&b, &sk);
    let archive = vb.create_named_vault("Archive", 5).unwrap();
    let x = vb.find("X").unwrap();
    let (x, _) = vb.move_item(&x, &archive, 6).unwrap();
    let before_attach = x.version;
    let x = vb.attach(&x, "secret.txt", b"PB-CANARY-history", 7).unwrap();
    let chunk: [u8; 16] = hex::decode(&x.item.attachments[0].chunks[0])
        .unwrap()
        .try_into()
        .unwrap();
    vb.restore_version(&x, before_attach, 8).unwrap();
    drop(vb);
    // Here: X moves to Work, so Archive's X is re-keyed when Archive is taken over.
    let mut va = open(&a, &sk);
    let work = va.vault_named("Work").unwrap();
    let x = va.find("X").unwrap();
    va.move_item(&x, &work, 9).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    assert!(
        va.get(&archive, &chunk).unwrap().is_none(),
        "the old id's attachment content is erased"
    );
}

#[test]
fn a_detach_there_erases_content_the_item_here_no_longer_lists() {
    let (a, b, sk) = two_copies(|v| {
        let e = add(v, "X", &[("x", "1")]);
        v.attach(&e, "f.txt", b"PB-CANARY-detached", 2).unwrap();
    });
    let vault;
    let chunk: [u8; 16];
    {
        let mut va = open(&a, &sk);
        vault = va.default_vault().unwrap();
        let x = va.find("X").unwrap();
        chunk = hex::decode(&x.item.attachments[0].chunks[0])
            .unwrap()
            .try_into()
            .unwrap();
        // Here: back to the version before the attachment.
        va.restore_version(&x, 1, 5).unwrap();
    }
    let mut vb = open(&b, &sk);
    let x = vb.find("X").unwrap();
    vb.detach(&x, "f.txt", 6).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    assert!(
        va.get(&vault, &chunk).unwrap().is_none(),
        "the detached content is erased here too"
    );
}

#[test]
fn consolidated_merge_records_merge_back_cleanly() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "1")]);
        v.create_named_vault("Work", 2).unwrap();
    });
    // Build a vault here holding two merge records (see the taken-over-vault test).
    let mut vb = open(&b, &sk);
    let archive = vb.create_named_vault("Archive", 5).unwrap();
    let x = vb.find("X").unwrap();
    vb.move_item(&x, &archive, 6).unwrap();
    drop(vb);
    let c0 = clone_device(&b);
    let mut vc = open(&c0, &sk);
    edit(&mut vc, "X", 7, |i| set(i, "x", "c0"));
    drop(vc);
    let mut vb = open(&b, &sk);
    vb.merge(&std::fs::read(&c0.paths.vault).unwrap(), "pw", None, 8)
        .unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    let work = va.vault_named("Work").unwrap();
    let x = va.find("X").unwrap();
    va.move_item(&x, &work, 9).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    drop(va);
    // C: a copy of A; it consolidates Archive's records while taking a new change in.
    let c = clone_device(&a);
    let mut vb = open(&b, &sk);
    edit(&mut vb, "X", 20, |i| set(i, "x", "b again"));
    drop(vb);
    let mut vc = open(&c, &sk);
    vc.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 30)
        .unwrap();
    drop(vc);
    // Merging C back into A must work.
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&c.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    let in_archive: Vec<Entry> = va.items().unwrap().into_iter().filter(|e| e.vault == archive).collect();
    assert_eq!(in_archive.len(), 1);
    assert_eq!(in_archive[0].item.field("x").unwrap().value.as_str(), "b again");
}

#[test]
fn a_detach_there_erases_content_re_chunked_here_under_another_id() {
    let (a, b, sk) = bring_back("X", |v| {
        add(v, "X", &[("x", "1")]);
    });
    // There: an attachment is added to X; merged here, it is re-made under X's id here.
    let mut vb = open(&b, &sk);
    let x = vb.find("X").unwrap();
    vb.attach(&x, "f.txt", b"PB-CANARY-rechunked", 30).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    let y = va.find("X").unwrap();
    let vault = y.vault;
    let chunk: [u8; 16] = hex::decode(&y.item.attachments[0].chunks[0])
        .unwrap()
        .try_into()
        .unwrap();
    // Here: back to the version without the attachment.
    let before = va
        .item_history(&y)
        .unwrap()
        .into_iter()
        .rev()
        .find(|(_, i)| i.as_ref().is_some_and(|i| i.attachments.is_empty()))
        .map(|(info, _)| info.version)
        .unwrap();
    va.restore_version(&y, before, 41).unwrap();
    drop(va);
    // There: detached.
    let mut vb = open(&b, &sk);
    let x = vb.find("X").unwrap();
    vb.detach(&x, "f.txt", 50).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 60)
        .unwrap();
    assert!(
        va.get(&vault, &chunk).unwrap().is_none(),
        "the re-made content is erased too"
    );
}

#[test]
fn reciprocal_merges_never_put_two_items_on_one_id() {
    let (a, b, sk) = bring_back("X", |v| {
        add(v, "X", &[("x", "1")]);
    });
    // B takes A in (it now has its own X and A's copy of it), then edits both.
    let mut vb = open(&b, &sk);
    vb.merge(&std::fs::read(&a.paths.vault).unwrap(), "pw", None, 30)
        .unwrap();
    let both: Vec<Entry> = vb
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .collect();
    assert_eq!(both.len(), 2);
    for (n, e) in both.iter().enumerate() {
        let mut item = e.item.clone();
        item.set_field("x", Zeroizing::new(format!("b{n}")), None).unwrap();
        vb.update_item(e, item, 31 + n as u64).unwrap();
    }
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    let xs: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .collect();
    let mut ids: Vec<_> = xs.iter().map(|e| e.id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), xs.len(), "never one id twice");
    let mut vals: Vec<String> = xs
        .iter()
        .map(|e| e.item.field("x").unwrap().value.to_string())
        .collect();
    vals.sort();
    assert!(
        vals.contains(&"b0".to_owned()) && vals.contains(&"b1".to_owned()),
        "both edits kept: {vals:?}"
    );
}

#[test]
fn after_reciprocal_merges_each_item_keeps_its_own_identity() {
    let (a, b, sk) = bring_back("X", |v| {
        add(v, "X", &[("x", "1")]);
    });
    let mut vb = open(&b, &sk);
    vb.merge(&std::fs::read(&a.paths.vault).unwrap(), "pw", None, 30)
        .unwrap();
    let both: Vec<Entry> = vb
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .collect();
    assert_eq!(both.len(), 2);
    // Each gets its own value and a pointer to it (by its id there).
    for (n, e) in both.iter().enumerate() {
        let mut item = e.item.clone();
        item.set_field("x", Zeroizing::new(format!("v{n}")), None).unwrap();
        let e = vb.update_item(e, item, 31 + n as u64).unwrap();
        let fid = e.item.field("x").unwrap().id.clone();
        add(
            &mut vb,
            &format!("P{n}"),
            &[("to", &passback_vault::refs::reference(&e.id, &fid))],
        );
    }
    drop(vb);
    let resolve = |v: &Vault, p: &str| {
        let p = v.find(p).unwrap();
        v.resolve(&p.id, &p.item, p.item.field("to").unwrap())
            .unwrap()
            .value
            .to_string()
    };
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    assert_eq!((resolve(&va, "P0"), resolve(&va, "P1")), ("v0".into(), "v1".into()));
    drop(va);
    // Both edited again there: each edit lands on its own item here.
    let mut vb = open(&b, &sk);
    let both: Vec<Entry> = vb
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .collect();
    for e in &both {
        let mut item = e.item.clone();
        let next = format!("{}+", e.item.field("x").unwrap().value.as_str());
        item.set_field("x", Zeroizing::new(next), None).unwrap();
        vb.update_item(e, item, 50).unwrap();
    }
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 60)
        .unwrap();
    assert_eq!((resolve(&va, "P0"), resolve(&va, "P1")), ("v0+".into(), "v1+".into()));
}

#[test]
fn a_replacement_alias_never_takes_over_a_distinct_item() {
    let (a, b, sk) = bring_back("X", |v| {
        add(v, "X", &[("x", "1")]);
    });
    // B takes A in: B now has X and Y (A's copy of X), two distinct items.
    let mut vb = open(&b, &sk);
    vb.merge(&std::fs::read(&a.paths.vault).unwrap(), "pw", None, 30)
        .unwrap();
    drop(vb);
    // A purges Y; B edits both; A merges: both come back, each under its own new id.
    let mut va = open(&a, &sk);
    let y = va.find("X").unwrap();
    let y = va.trash(&y, 31).unwrap();
    va.purge(&y, 32).unwrap();
    drop(va);
    let label = |vb: &mut Vault, suffix: &str, at: u64| {
        let both: Vec<Entry> = vb
            .items()
            .unwrap()
            .into_iter()
            .filter(|e| e.item.title == "X")
            .collect();
        for e in &both {
            let mut item = e.item.clone();
            let tag = format!("{}{suffix}", hex::encode(&e.id[..2]));
            item.set_field("x", Zeroizing::new(tag), None).unwrap();
            vb.update_item(e, item, at).unwrap();
        }
    };
    let mut vb = open(&b, &sk);
    label(&mut vb, "-1", 40);
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 50)
        .unwrap();
    drop(va);
    // Both edited again there: each edit reaches its own item here.
    let mut vb = open(&b, &sk);
    label(&mut vb, "-2", 60);
    let expected: std::collections::BTreeSet<String> = vb
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .map(|e| e.item.field("x").unwrap().value.to_string())
        .collect();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 70)
        .unwrap();
    let got: std::collections::BTreeSet<String> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .map(|e| e.item.field("x").unwrap().value.to_string())
        .collect();
    assert_eq!(got, expected, "each item here follows its own item there");
}

#[test]
fn two_items_moved_into_two_vaults_never_share_an_id() {
    let (a, b, sk) = bring_back("X", |v| {
        add(v, "X", &[("x", "1")]);
        v.create_named_vault("W1", 2).unwrap();
        v.create_named_vault("W2", 3).unwrap();
    });
    // B takes A in (X and Y, distinct), then moves them into two different vaults.
    let mut vb = open(&b, &sk);
    vb.merge(&std::fs::read(&a.paths.vault).unwrap(), "pw", None, 30)
        .unwrap();
    let (w1, w2) = (vb.vault_named("W1").unwrap(), vb.vault_named("W2").unwrap());
    let both: Vec<Entry> = vb
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .collect();
    assert_eq!(both.len(), 2);
    vb.move_item(&both[0], &w1, 31).unwrap();
    let second = vb
        .items()
        .unwrap()
        .into_iter()
        .find(|e| e.item.title == "X" && e.vault != w1)
        .unwrap();
    vb.move_item(&second, &w2, 32).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    let xs: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .collect();
    let ids: std::collections::BTreeSet<_> = xs.iter().map(|e| e.id).collect();
    assert_eq!(ids.len(), xs.len(), "never one id twice: {xs:?}");
    drop(va);
    open(&a, &sk);
}

#[test]
fn a_vault_taken_over_with_damaged_attachment_content_is_refused() {
    let (a, b, sk) = two_copies(|_| {});
    let mut vb = open(&b, &sk);
    let fresh_vault = vb.create_named_vault("New", 5).unwrap();
    let e = vb
        .add_item(&fresh_vault, Item::new(ItemType::Note, "Doc", 5), 5)
        .unwrap();
    let e = vb.attach(&e, "big.bin", &vec![7u8; (1 << 20) + 10], 6).unwrap();
    let first: [u8; 16] = hex::decode(&e.item.attachments[0].chunks[0])
        .unwrap()
        .try_into()
        .unwrap();
    vb.delete(&fresh_vault, &first, 7).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    let before = std::fs::read(&a.paths.vault).unwrap();
    let r = va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10);
    assert!(matches!(r, Err(VaultError::AttachmentCorrupt)), "{:?}", r.map(|_| ()));
    assert_eq!(std::fs::read(&a.paths.vault).unwrap(), before);
}

#[test]
fn a_pointer_here_stays_on_the_item_kept_here_when_moved_there() {
    let (a, b, sk) = two_copies(|v| {
        let x = add(v, "X", &[("x", "base")]);
        let fid = x.item.field("x").unwrap().id.clone();
        add(v, "Pointer", &[("to", &passback_vault::refs::reference(&x.id, &fid))]);
        v.create_named_vault("Work", 2).unwrap();
    });
    let mut vb = open(&b, &sk);
    let work = vb.vault_named("Work").unwrap();
    edit(&mut vb, "X", 5, |i| set(i, "x", "there"));
    let x = vb.find("X").unwrap();
    vb.move_item(&x, &work, 6).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    edit(&mut va, "X", 7, |i| set(i, "x", "here"));
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    let p = va.find("Pointer").unwrap();
    let r = va.resolve(&p.id, &p.item, p.item.field("to").unwrap()).unwrap();
    assert_eq!(r.value.as_str(), "here", "the unchanged pointer keeps its target here");
}

#[test]
fn reported_ids_are_the_ids_the_items_have_afterwards() {
    let (a, b, sk) = bring_back("X", |v| {
        add(v, "X", &[("x", "1")]);
    });
    let mut vb = open(&b, &sk);
    let fresh_vault = vb.create_named_vault("New", 30).unwrap();
    let x = vb.find("X").unwrap();
    vb.move_item(&x, &fresh_vault, 31).unwrap();
    drop(vb);
    let mut va = open(&a, &sk);
    let r = va
        .merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    drop(va);
    let va = open(&a, &sk);
    for id in r.added.iter().chain(&r.conflicts).chain(&r.updated).chain(&r.merged) {
        assert!(
            va.by_id(id).unwrap().is_some(),
            "reported id {} exists",
            hex::encode(id)
        );
    }
    assert!(!r.added.is_empty() || !r.conflicts.is_empty());
}

#[test]
fn a_pointer_kept_here_against_its_deletion_there_keeps_its_target() {
    let (a, b, sk) = two_copies(|v| {
        let x = add(v, "X", &[("x", "base")]);
        let fid = x.item.field("x").unwrap().id.clone();
        add(v, "Pointer", &[("to", &passback_vault::refs::reference(&x.id, &fid))]);
        v.create_named_vault("Work", 2).unwrap();
    });
    // There: X edited and moved to Work, the pointer purged.
    let mut vb = open(&b, &sk);
    let work = vb.vault_named("Work").unwrap();
    edit(&mut vb, "X", 5, |i| set(i, "x", "there"));
    let x = vb.find("X").unwrap();
    vb.move_item(&x, &work, 6).unwrap();
    let p = vb.find("Pointer").unwrap();
    let p = vb.trash(&p, 7).unwrap();
    vb.purge(&p, 8).unwrap();
    drop(vb);
    // Here: X and the pointer both edited (the pointer is kept against the deletion).
    let mut va = open(&a, &sk);
    edit(&mut va, "X", 9, |i| set(i, "x", "here"));
    edit(&mut va, "Pointer", 9, |i| set(i, "note", "kept"));
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    let p = va.find("Pointer").unwrap();
    let r = va.resolve(&p.id, &p.item, p.item.field("to").unwrap()).unwrap();
    assert_eq!(r.value.as_str(), "here");
}

#[test]
fn an_unreadable_item_in_a_vault_taken_over_never_shares_an_id() {
    let (a, b, sk) = two_copies(|v| {
        add(v, "X", &[("x", "1")]);
    });
    // B moves X into a new vault, then a newer version rewrites it there.
    let mut vb = open(&b, &sk);
    let fresh_vault = vb.create_named_vault("New", 5).unwrap();
    let x = vb.find("X").unwrap();
    let (x, _) = vb.move_item(&x, &fresh_vault, 6).unwrap();
    vb.put(&fresh_vault, &x.id, br#"{"v":99,"type":"login","title":"X"}"#, 7)
        .unwrap();
    drop(vb);
    // A edits X: the edit stays here, so X can't also be the unreadable copy's id.
    let mut va = open(&a, &sk);
    edit(&mut va, "X", 8, |i| set(i, "x", "here"));
    drop(va);
    let before = std::fs::read(&a.paths.vault).unwrap();
    let mut va = open(&a, &sk);
    let r = va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10);
    assert!(matches!(r, Err(VaultError::State(_))), "{r:?}");
    drop(va);
    assert_eq!(std::fs::read(&a.paths.vault).unwrap(), before, "nothing written");
}

#[test]
fn a_pointer_here_follows_an_adopted_item_re_keyed_off_a_gone_alias() {
    // A has X back as Y; after a reciprocal merge B has X and Y.
    let (a, b, sk) = bring_back("X", |v| {
        add(v, "X", &[("x", "1")]);
    });
    let mut vb = open(&b, &sk);
    vb.merge(&std::fs::read(&a.paths.vault).unwrap(), "pw", None, 30)
        .unwrap();
    // B moves both into a new vault and purges Y (A's id) there.
    let fresh_vault = vb.create_named_vault("New", 31).unwrap();
    let y_id = open(&a, &sk).find("X").unwrap().id;
    for e in vb.items().unwrap().into_iter().filter(|e| e.item.title == "X") {
        let (moved, _) = vb.move_item(&e, &fresh_vault, 32).unwrap();
        if moved.id == y_id {
            let t = vb.trash(&moved, 33).unwrap();
            vb.purge(&t, 34).unwrap();
        }
    }
    let x_there = vb.find("X").unwrap();
    assert_ne!(x_there.id, y_id);
    drop(vb);
    // A keeps a pointer to Y and purges Y.
    let mut va = open(&a, &sk);
    add(
        &mut va,
        "Pointer",
        &[("to", &passback_vault::refs::reference(&y_id, "title"))],
    );
    let y = va.find("X").unwrap();
    let y = va.trash(&y, 36).unwrap();
    va.purge(&y, 37).unwrap();
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    let xs: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .collect();
    assert_eq!(xs.len(), 1);
    let p = va.find("Pointer").unwrap();
    let r = va.resolve(&p.id, &p.item, p.item.field("to").unwrap()).unwrap();
    assert_eq!(r.value.as_str(), "X", "the pointer follows Y's replacement");
    drop(va);
    open(&a, &sk); // saved and verifies
}

#[test]
fn an_item_deleted_there_keeps_its_id_from_a_mapped_item() {
    // A has X back as Y; after a reciprocal merge B has X and Y.
    let (a, b, sk) = bring_back("X", |v| {
        add(v, "X", &[("x", "1")]);
    });
    let y_id = open(&a, &sk).find("X").unwrap().id;
    let mut vb = open(&b, &sk);
    vb.merge(&std::fs::read(&a.paths.vault).unwrap(), "pw", None, 30)
        .unwrap();
    // B purges Y and edits X: X (mapped onto Y by A's earlier merge) must not land on Y.
    for e in vb.items().unwrap().into_iter().filter(|e| e.item.title == "X") {
        if e.id == y_id {
            let t = vb.trash(&e, 31).unwrap();
            vb.purge(&t, 32).unwrap();
        } else {
            let mut item = e.item.clone();
            set(&mut item, "x", "edited there");
            vb.update_item(&e, item, 33).unwrap();
        }
    }
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    let xs: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .collect();
    assert_eq!(xs.len(), 1, "Y deleted, X kept");
    assert_ne!(xs[0].id, y_id);
    assert_eq!(xs[0].item.field("x").unwrap().value.as_str(), "edited there");
    drop(va);
    open(&a, &sk); // saved and verifies
}

#[test]
fn a_stale_mapped_deletion_never_removes_the_item_kept_under_that_id() {
    // A has X back as Y; after a reciprocal merge B has X and Y.
    let (a, b, sk) = bring_back("X", |v| {
        add(v, "X", &[("x", "1")]);
    });
    let y_id = open(&a, &sk).find("X").unwrap().id;
    let mut vb = open(&b, &sk);
    vb.merge(&std::fs::read(&a.paths.vault).unwrap(), "pw", None, 30)
        .unwrap();
    // B purges X (which A's earlier merge maps onto Y) and edits Y.
    for e in vb.items().unwrap().into_iter().filter(|e| e.item.title == "X") {
        if e.id == y_id {
            let mut item = e.item.clone();
            set(&mut item, "x", "Y edited there");
            vb.update_item(&e, item, 33).unwrap();
        } else {
            let t = vb.trash(&e, 31).unwrap();
            vb.purge(&t, 32).unwrap();
        }
    }
    drop(vb);
    let mut va = open(&a, &sk);
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 40)
        .unwrap();
    let xs: Vec<Entry> = va
        .items()
        .unwrap()
        .into_iter()
        .filter(|e| e.item.title == "X")
        .collect();
    assert_eq!(xs.len(), 1, "Y kept");
    assert_eq!(xs[0].id, y_id);
    assert_eq!(xs[0].item.field("x").unwrap().value.as_str(), "Y edited there");
    drop(va);
    open(&a, &sk); // saved and verifies
}

#[test]
fn their_losing_version_keeps_its_pointers_to_where_they_lead_here() {
    let (a, b, sk) = two_copies(|v| {
        let x = add(v, "X", &[("x", "1")]);
        add(
            v,
            "Pointer",
            &[("to", &passback_vault::refs::reference(&x.id, "title")), ("n", "0")],
        );
        v.create_named_vault("Work", 3).unwrap();
    });
    // B moves X into Work and edits the pointer (older).
    let mut vb = open(&b, &sk);
    let work = vb.vault_named("Work").unwrap();
    let x = vb.find("X").unwrap();
    vb.move_item(&x, &work, 5).unwrap();
    edit(&mut vb, "Pointer", 6, |i| {
        set(i, "n", "there");
        i.updated = 6;
    });
    drop(vb);
    // A edits X (kept here, so the moved copy comes in under a new id) and the
    // pointer (newer: ours wins, theirs goes to history).
    let mut va = open(&a, &sk);
    let x_here = va.find("X").unwrap().id;
    edit(&mut va, "X", 7, |i| set(i, "x", "here"));
    edit(&mut va, "Pointer", 8, |i| {
        set(i, "n", "here");
        i.updated = 8;
    });
    va.merge(&std::fs::read(&b.paths.vault).unwrap(), "pw", None, 10)
        .unwrap();
    let moved = va
        .items()
        .unwrap()
        .into_iter()
        .find(|e| e.item.title == "X" && e.vault == work)
        .unwrap();
    assert_ne!(moved.id, x_here);
    let p = va.find("Pointer").unwrap();
    assert_eq!(p.item.field("n").unwrap().value.as_str(), "here");
    let theirs_version = va
        .item_history(&p)
        .unwrap()
        .into_iter()
        .filter_map(|(_, i)| i)
        .find(|i| i.field("n").unwrap().value.as_str() == "there")
        .expect("their losing version in history");
    assert_eq!(
        theirs_version.field("to").unwrap().value.as_str(),
        passback_vault::refs::reference(&moved.id, "title"),
        "their pointer leads to their X, here under its new id"
    );
}

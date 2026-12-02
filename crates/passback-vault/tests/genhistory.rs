//! Generated-value history on a real vault file: hidden from item lookups, capped,
//! old values erased from the file when the history item is replaced or cleared.

use passback_crypto::kdf::KdfParams;
use passback_vault::{
    Unlock, Vault, VaultError,
    genhistory::HISTORY_LIMIT,
    item::{FieldKind, GENERATOR_HISTORY, Item, ItemType},
    items::Entry,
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
    let unlock = Unlock {
        password: "pw",
        key_file: None,
        secret_key: None,
    };
    Vault::open(paths.clone(), unlock).unwrap().0
}

/// Ids of every history item ever written (live or deleted), and whether deleted.
fn history_ids(v: &Vault) -> Vec<([u8; 16], bool)> {
    let vault = v.default_vault().unwrap();
    let state = v.state(&vault).unwrap();
    state
        .items()
        .map(|(id, _)| id)
        .filter(|id| {
            v.item_history(&entry(vault, **id))
                .unwrap()
                .iter()
                .any(|(_, it)| it.as_ref().is_some_and(|i| i.kind.is_hidden()))
                || state.is_deleted(id)
        })
        .map(|id| (*id, state.is_deleted(id)))
        .collect()
}

fn entry(vault: [u8; 16], id: [u8; 16]) -> Entry {
    Entry {
        vault,
        id,
        version: 0,
        item: Item::new(ItemType::Note, "x", 0),
    }
}

#[test]
fn history_is_kept_newest_first_and_never_listed_or_found() {
    let (_d, paths, mut v) = setup();
    v.record_generated("password", "PB-CANARY-gen-1", 10).unwrap();
    v.record_generated("passphrase", "PB-CANARY-gen-2", 20).unwrap();
    let v = reopen(&paths, v);

    let h = v.generator_history().unwrap();
    let got: Vec<(&str, &str, u64)> = h
        .iter()
        .map(|e| (e.kind.as_str(), e.value.as_str(), e.time_ms))
        .collect();
    assert_eq!(
        got,
        [
            ("passphrase", "PB-CANARY-gen-2", 20),
            ("password", "PB-CANARY-gen-1", 10)
        ]
    );
    assert!(format!("{h:?}").contains("<redacted>") && !format!("{h:?}").contains("CANARY"));

    assert!(v.items().unwrap().is_empty());
    assert!(matches!(v.find("Generator history"), Err(VaultError::NoSuchItem(_))));
    let [(id, false)] = history_ids(&v)[..] else {
        panic!("one live history item")
    };
    assert!(matches!(v.find(&hex::encode(id)), Err(VaultError::NoSuchItem(_))));
    assert!(matches!(v.find(&hex::encode(id)[..6]), Err(VaultError::NoSuchItem(_))));
}

#[test]
fn the_history_is_capped_and_replaced_items_have_their_content_erased() {
    let (_d, paths, mut v) = setup();
    for i in 0..=HISTORY_LIMIT as u64 {
        v.record_generated("password", &format!("value-{i}"), 100 + i).unwrap();
    }
    let v = reopen(&paths, v);
    let h = v.generator_history().unwrap();
    assert_eq!(h.len(), HISTORY_LIMIT);
    assert_eq!(h[0].value.as_str(), format!("value-{HISTORY_LIMIT}"));
    assert_eq!(h[HISTORY_LIMIT - 1].value.as_str(), "value-1");

    // The first item reached the version limit and was replaced: deleted, every
    // version erased, so value-0 is gone from the file.
    let ids = history_ids(&v);
    assert_eq!(ids.len(), 2, "{ids:?}");
    let vault = v.default_vault().unwrap();
    let (old, _) = ids.iter().find(|(_, deleted)| *deleted).unwrap();
    let versions = v.item_history(&entry(vault, *old)).unwrap();
    assert_eq!(versions.len(), HISTORY_LIMIT + 1);
    assert!(
        versions
            .iter()
            .all(|(info, item)| item.is_none() && (info.erased || info.deleted))
    );
}

#[test]
fn clearing_erases_every_version() {
    let (_d, paths, mut v) = setup();
    v.record_generated("username", "u1", 1).unwrap();
    v.record_generated("username", "u2", 2).unwrap();
    assert_eq!(v.clear_generator_history(3).unwrap(), 2);
    let mut v = reopen(&paths, v);
    assert!(v.generator_history().unwrap().is_empty());
    let vault = v.default_vault().unwrap();
    let [(id, true)] = history_ids(&v)[..] else {
        panic!("one deleted history item")
    };
    assert!(
        v.item_history(&entry(vault, id))
            .unwrap()
            .iter()
            .all(|(_, item)| item.is_none())
    );
    // Recording again starts a new item.
    v.record_generated("username", "u3", 4).unwrap();
    assert_eq!(v.generator_history().unwrap().len(), 1);
    assert_eq!(v.clear_generator_history(5).unwrap(), 1);
}

#[test]
fn two_history_items_left_by_an_interrupted_replacement_are_merged() {
    let (_d, paths, mut v) = setup();
    v.record_generated("password", "a", 1).unwrap();
    // As if a replacement stopped after writing the new item.
    let mut second = Item::new(ItemType::Other(GENERATOR_HISTORY.into()), "Generator history", 2);
    let mut extra = serde_json::Map::new();
    extra.insert("time".into(), 2.into());
    extra.insert("seq".into(), 2.into());
    second
        .push_field("password", Zeroizing::new("b".into()), FieldKind::Secret, extra)
        .unwrap();
    let vault = v.default_vault().unwrap();
    v.add_item(&vault, second, 2).unwrap();

    let values = |v: &Vault| -> Vec<String> {
        v.generator_history()
            .unwrap()
            .iter()
            .map(|e| e.value.to_string())
            .collect()
    };
    assert_eq!(values(&v), ["b", "a"]);
    v.record_generated("password", "c", 3).unwrap();
    let v = reopen(&paths, v);
    assert_eq!(values(&v), ["c", "b", "a"]);
    assert_eq!(history_ids(&v).iter().filter(|(_, deleted)| !deleted).count(), 1);
}

/// a, b, c recorded; then a replacement copied them (same field ids) into a new item
/// with d and stopped before deleting the old item.
fn interrupted_overlapping_replacement(v: &mut Vault) {
    for (i, val) in ["a", "b", "c"].iter().enumerate() {
        v.record_generated("password", val, i as u64 + 1).unwrap();
    }
    let vault = v.default_vault().unwrap();
    let [(id, false)] = history_ids(v)[..] else {
        panic!("one live history item")
    };
    let (_, current) = v.item_history(&entry(vault, id)).unwrap().pop().unwrap();
    let mut copy = current.unwrap();
    let mut extra = serde_json::Map::new();
    extra.insert("time".into(), 4.into());
    extra.insert("seq".into(), 4.into());
    copy.push_field("password", Zeroizing::new("d".into()), FieldKind::Secret, extra)
        .unwrap();
    v.add_item(&vault, copy, 4).unwrap();
}

fn values(v: &Vault) -> Vec<String> {
    v.generator_history()
        .unwrap()
        .iter()
        .map(|e| e.value.to_string())
        .collect()
}

#[test]
fn an_interrupted_replacement_with_overlapping_entries_keeps_each_value_once() {
    let (_d, paths, mut v) = setup();
    interrupted_overlapping_replacement(&mut v);
    assert_eq!(values(&v), ["d", "c", "b", "a"]);
    v.record_generated("password", "e", 5).unwrap();
    let v = reopen(&paths, v);
    assert_eq!(values(&v), ["e", "d", "c", "b", "a"]);
    assert_eq!(history_ids(&v).iter().filter(|(_, deleted)| !deleted).count(), 1);
}

#[test]
fn clearing_overlapping_items_counts_each_value_once() {
    let (_d, paths, mut v) = setup();
    interrupted_overlapping_replacement(&mut v);
    assert_eq!(v.clear_generator_history(5).unwrap(), 4);
    let v = reopen(&paths, v);
    assert!(values(&v).is_empty());
    assert!(history_ids(&v).iter().all(|(_, deleted)| *deleted));
}

#[test]
fn order_and_retention_follow_generation_not_the_clock() {
    let (_d, paths, mut v) = setup();
    for i in 0..HISTORY_LIMIT as u64 {
        v.record_generated("password", &format!("value-{i}"), 1_000_000 + i)
            .unwrap();
    }
    // The clock goes back; then two values share one timestamp.
    v.record_generated("password", "after-1", 5).unwrap();
    v.record_generated("password", "after-2", 5).unwrap();
    v.record_generated("password", "after-3", 5).unwrap();
    let v = reopen(&paths, v);
    let h = v.generator_history().unwrap();
    let got: Vec<&str> = h.iter().map(|e| e.value.as_str()).collect();
    assert_eq!(h.len(), HISTORY_LIMIT);
    assert_eq!(got[..4], ["after-3", "after-2", "after-1", "value-99"]);
    assert_eq!(got[HISTORY_LIMIT - 1], "value-3");
}

#[test]
fn an_interrupted_replacement_at_the_limit_keeps_the_newest_and_erases_the_rest() {
    let (_d, paths, mut v) = setup();
    for i in 0..HISTORY_LIMIT as u64 {
        v.record_generated("password", &format!("value-{i}"), 100 + i).unwrap();
    }
    // The old item is full; a replacement wrote the new one (oldest entry dropped,
    // "new" added) and stopped before deleting the old one.
    let vault = v.default_vault().unwrap();
    let [(old, false)] = history_ids(&v)[..] else {
        panic!("one live history item")
    };
    let (_, current) = v.item_history(&entry(vault, old)).unwrap().pop().unwrap();
    let mut copy = current.unwrap();
    copy.fields.remove(0);
    let mut extra = serde_json::Map::new();
    extra.insert("time".into(), 1000.into());
    extra.insert("seq".into(), (HISTORY_LIMIT as u64 + 1).into());
    copy.push_field("password", Zeroizing::new("new".into()), FieldKind::Secret, extra)
        .unwrap();
    v.add_item(&vault, copy, 1000).unwrap();

    let v = reopen(&paths, v);
    let h = v.generator_history().unwrap();
    assert_eq!(h.len(), HISTORY_LIMIT);
    assert_eq!(
        (h[0].value.as_str(), h[HISTORY_LIMIT - 1].value.as_str()),
        ("new", "value-1")
    );

    // The next record finishes the job: one live item, the old one's versions erased.
    let mut v = v;
    v.record_generated("password", "next", 1001).unwrap();
    let v = reopen(&paths, v);
    let h = v.generator_history().unwrap();
    assert_eq!(
        (h[0].value.as_str(), h[HISTORY_LIMIT - 1].value.as_str()),
        ("next", "value-2")
    );
    let ids = history_ids(&v);
    assert_eq!(ids.iter().filter(|(_, deleted)| !deleted).count(), 1, "{ids:?}");
    assert!(
        v.item_history(&entry(vault, old))
            .unwrap()
            .iter()
            .all(|(_, item)| item.is_none())
    );
}

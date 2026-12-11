//! HOTP counters on a real vault file: the record of used counters is internal,
//! replaced (old versions erased) as it grows, and dropped once the seed is gone.

use passback_crypto::kdf::KdfParams;
use passback_vault::{
    Unlock, Vault,
    item::{FieldKind, Item, ItemType},
    items::Entry,
    otp::OtpKind,
    paths::Paths,
};
use zeroize::Zeroizing;

const SEED: &str = "otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0";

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

/// (deleted, every version erased) of each counters item, plus each purged item (an
/// erased item can't be told apart; both must end up deleted and erased).
fn counter_items(v: &Vault) -> Vec<(bool, bool)> {
    let vault = v.default_vault().unwrap();
    let state = v.state(&vault).unwrap();
    let probe = |id: [u8; 16]| Entry {
        vault,
        id,
        version: 0,
        item: Item::new(ItemType::Note, "x", 0),
    };
    state
        .items()
        .map(|(id, _)| *id)
        .filter_map(|id| {
            let versions = v.item_history(&probe(id)).unwrap();
            let ours = versions.iter().any(|(_, i)| {
                i.as_ref()
                    .is_some_and(|i| matches!(&i.kind, ItemType::Other(t) if t == "hotp-counters"))
            });
            let erased = versions.iter().all(|(_, i)| i.is_none());
            (ours || (state.is_deleted(&id) && erased && !v.items().unwrap().iter().any(|e| e.id == id)))
                .then_some((state.is_deleted(&id), erased))
        })
        .collect()
}

fn add(v: &mut Vault, title: &str) -> Entry {
    add_seed(v, title, SEED)
}

fn add_seed(v: &mut Vault, title: &str, seed: &str) -> Entry {
    let mut item = Item::new(ItemType::Login, title, 1);
    item.push_field("otp", Zeroizing::new(seed.into()), FieldKind::Totp, Default::default())
        .unwrap();
    let vault = v.default_vault().unwrap();
    v.add_item(&vault, item, 1).unwrap()
}

#[test]
fn used_counters_are_recorded_apart_replaced_as_they_grow_and_dropped_with_the_seed() {
    let (_d, paths, mut v) = setup();
    let mut e = add(&mut v, "A");
    let fid = e.item.fields[0].id.clone();
    for want in 0..=100u64 {
        let (saved, seed, counter) = v.use_hotp(&e, &fid, 2 + want).unwrap();
        assert_eq!(counter, want);
        assert_eq!(seed.kind, OtpKind::Hotp { counter: want });
        e = saved;
    }
    let mut v = reopen(&paths, v);
    // 101 records: the first item reached its version limit and was replaced.
    let items = counter_items(&v);
    assert_eq!(items.iter().filter(|(deleted, _)| !deleted).count(), 1, "{items:?}");
    assert_eq!(
        items.iter().filter(|(deleted, erased)| *deleted && *erased).count(),
        1,
        "{items:?}"
    );
    assert!(v.items().unwrap().len() == 1, "the record is never listed");

    // The seed's last copy purged: the record goes, every version erased.
    let e = v.find("A").unwrap();
    let e = v.trash(&e, 500).unwrap();
    v.purge(&e, 501).unwrap();
    let v = reopen(&paths, v);
    let items = counter_items(&v);
    assert!(
        !items.is_empty() && items.iter().all(|(deleted, erased)| *deleted && *erased),
        "{items:?}"
    );
}

/// Live counters items, as entries.
fn live_counters(v: &Vault) -> Vec<Entry> {
    let vault = v.default_vault().unwrap();
    let state = v.state(&vault).unwrap();
    state
        .items()
        .filter_map(|(id, (version, _))| {
            let probe = Entry {
                vault,
                id: *id,
                version: *version,
                item: Item::new(ItemType::Note, "x", 0),
            };
            let (_, item) = v.item_history(&probe).unwrap().pop()?;
            let item = item?;
            matches!(&item.kind, ItemType::Other(t) if t == "hotp-counters").then_some(Entry { item, ..probe })
        })
        .collect()
}

fn use_next(v: &mut Vault, title: &str, now: u64) -> u64 {
    let e = v.find(title).unwrap();
    let fid = e.item.fields[0].id.clone();
    v.use_hotp(&e, &fid, now).unwrap().2
}

#[test]
fn an_interrupted_counters_replacement_is_merged_by_the_highest_and_cleaned_up() {
    let (_d, paths, mut v) = setup();
    add(&mut v, "A");
    assert_eq!(use_next(&mut v, "A", 2), 0);
    // As if a replacement wrote a new counters item (here with a higher counter, as
    // another copy might have recorded) and stopped before deleting the old one.
    let [old] = &live_counters(&v)[..] else {
        panic!("one counters item")
    };
    let mut copy = old.item.clone();
    copy.fields[0].value = Zeroizing::new("7".into());
    let vault = v.default_vault().unwrap();
    v.add_item(&vault, copy, 3).unwrap();
    let mut v = reopen(&paths, v);
    assert_eq!(use_next(&mut v, "A", 4), 7);
    let live = live_counters(&v);
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].item.fields[0].value.as_str(), "8");
}

#[test]
fn purging_one_seed_drops_only_its_counter_and_erases_old_records() {
    let (_d, paths, mut v) = setup();
    let other = "otpauth://hotp/y?secret=MFRGGZDFMZTWQ2LK&counter=0";
    add(&mut v, "A");
    add_seed(&mut v, "B", other);
    for now in 2..5 {
        use_next(&mut v, "A", now);
        use_next(&mut v, "B", now);
    }
    assert_eq!(live_counters(&v)[0].item.fields.len(), 2);
    let e = v.find("A").unwrap();
    let e = v.trash(&e, 10).unwrap();
    v.purge(&e, 11).unwrap();
    let mut v = reopen(&paths, v);
    let live = live_counters(&v);
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].item.fields.len(), 1, "only B's seed is left");
    assert_eq!(live[0].item.fields[0].value.as_str(), "3");
    // Every earlier counters item is deleted with all versions erased.
    let items = counter_items(&v);
    assert_eq!(items.iter().filter(|(deleted, _)| !deleted).count(), 1, "{items:?}");
    assert!(items.iter().filter(|(deleted, _)| *deleted).all(|(_, erased)| *erased));
    // B keeps counting from its floor even if its own field is set back.
    let b = v.find("B").unwrap();
    let mut item = b.item.clone();
    item.fields[0].value = Zeroizing::new(other.into());
    v.update_item(&b, item, 12).unwrap();
    assert_eq!(use_next(&mut v, "B", 13), 3);
}

/// Every live internal item of type `ty`, in any vault.
fn live_internal(v: &Vault, ty: &str) -> Vec<Entry> {
    let mut out = Vec::new();
    for vault in v.vault_ids() {
        let state = v.state(&vault).unwrap();
        for (id, (version, _)) in state.items() {
            let probe = Entry {
                vault,
                id: *id,
                version: *version,
                item: Item::new(ItemType::Note, "x", 0),
            };
            if let Some((_, Some(item))) = v.item_history(&probe).unwrap().pop()
                && matches!(&item.kind, ItemType::Other(t) if t == ty)
            {
                out.push(Entry { item, ..probe });
            }
        }
    }
    out
}

#[test]
fn internal_records_in_a_vault_other_than_the_default_are_used() {
    let (_d, paths, mut v) = setup();
    v.create_vault().unwrap();
    let mut v = reopen(&paths, v);
    let default = v.default_vault().unwrap();
    let [other] = v
        .vault_ids()
        .into_iter()
        .filter(|id| *id != default)
        .collect::<Vec<_>>()[..]
    else {
        panic!("two vaults")
    };

    // B keeps the seed only in an earlier version; A uses counter 0 and is purged,
    // so the floor of 1 is kept only by the counters record.
    add(&mut v, "A");
    let b = add(&mut v, "B");
    let mut item = b.item.clone();
    item.fields.clear();
    v.update_item(&b, item, 2).unwrap();
    assert_eq!(use_next(&mut v, "A", 3), 0);
    v.record_generated("password", "PB-CANARY-history", 4).unwrap();
    let e = v.find("A").unwrap();
    let e = v.trash(&e, 5).unwrap();
    v.purge(&e, 6).unwrap();

    // Move both records to the other vault, as if it had been the default when they
    // were written (vaults are ordered by id, so a new vault can become the default).
    for ty in ["hotp-counters", "generator-history"] {
        let [rec] = &live_internal(&v, ty)[..] else {
            panic!("one {ty}")
        };
        assert_eq!(rec.vault, default);
        v.add_item(&other, rec.item.clone(), 7).unwrap();
        v.delete(&rec.vault, &rec.id, 7).unwrap();
    }
    let mut v = reopen(&paths, v);

    let b = v.find("B").unwrap();
    let (_, first) = v.item_history(&b).unwrap().into_iter().next().unwrap();
    v.update_item(&b, first.unwrap(), 8).unwrap();
    assert_eq!(use_next(&mut v, "B", 9), 1, "the floor in the other vault applies");
    let rec = live_internal(&v, "hotp-counters");
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].vault, other, "updated where it is");

    let h = v.generator_history().unwrap();
    assert_eq!(h[0].value.as_str(), "PB-CANARY-history");
    assert_eq!(v.clear_generator_history(10).unwrap(), 1);
    let v = reopen(&paths, v);
    assert!(v.generator_history().unwrap().is_empty());
    assert!(live_internal(&v, "generator-history").is_empty());
}

#[test]
fn a_prune_cut_short_is_finished_by_the_next_record() {
    let (_d, paths, mut v) = setup();
    let other = "otpauth://hotp/y?secret=MFRGGZDFMZTWQ2LK&counter=0";
    add(&mut v, "A");
    add_seed(&mut v, "B", other);
    use_next(&mut v, "A", 2);
    use_next(&mut v, "B", 3);
    // A purged, and the prune stopped after writing the new counters item (B only)
    // but before deleting the old one (A and B). Simulated: purge without the prune
    // is not reachable, so write the leftover old item back by hand.
    let [old] = &live_counters(&v)[..] else {
        panic!("one counters item")
    };
    let leftover = old.item.clone();
    let e = v.find("A").unwrap();
    let e = v.trash(&e, 4).unwrap();
    v.purge(&e, 5).unwrap();
    let vault = v.default_vault().unwrap();
    v.add_item(&vault, leftover, 6).unwrap();
    assert_eq!(live_counters(&v).len(), 2);

    let mut v = reopen(&paths, v);
    assert_eq!(use_next(&mut v, "B", 7), 1);
    let live = live_counters(&v);
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].item.fields.len(), 1, "A's seed isn't carried over");
    assert_eq!(live[0].item.fields[0].value.as_str(), "2");
}

/// Codes shown after a backup was made never come back when that backup is
/// restored: the restored vault keeps the highest counter the current one used.
#[test]
fn restoring_a_backup_never_repeats_an_hotp_code() {
    let (_d, paths, mut v) = setup();
    let e = add(&mut v, "A");
    let fid = e.item.fields[0].id.clone();
    let backup = v.backup(86_400_000).unwrap();
    let (e, _, first) = v.use_hotp(&e, &fid, 3).unwrap();
    let (_, _, second) = v.use_hotp(&e, &fid, 4).unwrap();
    assert_eq!((first, second), (0, 1));
    drop(v);
    let unlock = || Unlock {
        password: "pw",
        key_file: None,
        secret_key: None,
    };
    passback_vault::backups::Rewind::prepare_restore(&paths, unlock(), backup.to_str().unwrap(), 5)
        .unwrap()
        .commit(2 * 86_400_000)
        .unwrap();
    let mut v = Vault::open(paths, unlock()).unwrap().0;
    let e = v.find("A").unwrap();
    let (_, _, next) = v.use_hotp(&e, &fid, 6).unwrap();
    assert_eq!(next, 2, "counters 0 and 1 were already shown");
}

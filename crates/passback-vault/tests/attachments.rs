//! Attachments, moving items between vaults and deleting vaults, on a real vault
//! file: content round-trips, is checked on read, written in one commit, erased on
//! detach and purge, and never reachable as an item.

use passback_crypto::kdf::KdfParams;
use passback_vault::{
    Unlock, Vault, VaultError,
    attachments::{MAX_ATTACHMENT, find_attachment},
    item::{ATTACHMENT_CHUNK, FieldKind, Item, ItemType},
    items::Entry,
    paths::Paths,
    refs,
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

fn add(v: &mut Vault, title: &str) -> Entry {
    let vault = v.default_vault().unwrap();
    let mut item = Item::new(ItemType::Login, title, 1);
    item.push_field("user", Zeroizing::new("me".into()), FieldKind::Text, Default::default())
        .unwrap();
    v.add_item(&vault, item, 1).unwrap()
}

/// Recognizable content: a canary repeated to `len` bytes.
fn content(len: usize, tag: &str) -> Vec<u8> {
    format!("PB-CANARY-{tag}-").bytes().cycle().take(len).collect()
}

/// Write an item version as raw record content, bypassing the item API's rules (as
/// a damaged or hand-made file could hold), to test the defenses behind them.
fn force(v: &mut Vault, e: &Entry, item: Item) -> Entry {
    let json = item.to_json().unwrap();
    v.put(&e.vault, &e.id, &json, 9).unwrap();
    v.by_id(&e.id).unwrap().unwrap()
}

fn file_has(paths: &Paths, needle: &[u8]) -> bool {
    std::fs::read(&paths.vault)
        .unwrap()
        .windows(needle.len())
        .any(|w| w == needle)
}

fn read(v: &Vault, title: &str, name: &str) -> passback_vault::Result<Zeroizing<Vec<u8>>> {
    let e = v.find(title).unwrap();
    let a = find_attachment(&e.item, name)?.clone();
    v.read_attachment(&e, &a)
}

#[test]
fn content_round_trips_at_chunk_boundaries_in_one_commit() {
    let (_d, paths, mut v) = setup();
    let chunk = ATTACHMENT_CHUNK as usize;
    let sizes = [0, 1, chunk - 1, chunk, chunk + 1, 3 * chunk + 7];
    for (i, len) in sizes.iter().enumerate() {
        let e = v.find("A").or_else(|_| Ok::<_, VaultError>(add(&mut v, "A"))).unwrap();
        let vault = e.vault;
        let seq = v.state(&vault).unwrap().seq();
        let e = v
            .attach(&e, &format!("f{i}"), &content(*len, "rt"), 10 + i as u64)
            .unwrap();
        assert_eq!(v.state(&vault).unwrap().seq(), seq + 1, "item and chunks in one commit");
        assert_eq!(e.item.attachments[i].chunks.len(), len.div_ceil(chunk).max(1));
    }
    let v = reopen(&paths, v);
    for (i, len) in sizes.iter().enumerate() {
        assert_eq!(
            &*read(&v, "A", &format!("F{i}")).unwrap(),
            content(*len, "rt").as_slice(),
            "{len}"
        );
    }
    // Chunks are never items: not listed, not found by id.
    assert_eq!(v.items().unwrap().len(), 1);
    let e = v.find("A").unwrap();
    let chunk_id = &e.item.attachments[5].chunks[0];
    assert!(matches!(v.find(chunk_id), Err(VaultError::NoSuchItem(_))));
    assert!(matches!(v.find(&chunk_id[..8]), Err(VaultError::NoSuchItem(_))));
}

#[test]
fn limits_and_names_are_enforced() {
    let (_d, _p, mut v) = setup();
    let e = add(&mut v, "A");
    let too_big = vec![0u8; MAX_ATTACHMENT as usize + 1];
    assert!(matches!(
        v.attach(&e, "big", &too_big, 2),
        Err(VaultError::Attachment(_))
    ));
    let e = v.attach(&e, "Doc.pdf", b"x", 2).unwrap();
    assert!(matches!(
        v.attach(&e, " doc.PDF ", b"y", 3),
        Err(VaultError::Attachment(_))
    ));
    assert!(matches!(v.attach(&e, "bad\u{7}", b"y", 3), Err(VaultError::Item(_))));
    // A stale entry writes nothing.
    let stale = v.find("A").unwrap();
    v.attach(&stale, "two", b"2", 4).unwrap();
    assert!(matches!(v.attach(&stale, "three", b"3", 5), Err(VaultError::Conflict)));
}

#[test]
fn swapped_borrowed_or_altered_chunks_are_detected() {
    let (_d, _p, mut v) = setup();
    let chunk = ATTACHMENT_CHUNK as usize;
    let a = add(&mut v, "A");
    let a = v.attach(&a, "one", &content(2 * chunk + 5, "one"), 2).unwrap();
    let a = v.attach(&a, "two", &content(2 * chunk + 5, "two"), 3).unwrap();
    let b = add(&mut v, "B");
    let b = v.attach(&b, "one", &content(2 * chunk + 5, "one"), 4).unwrap();

    let tamper = |v: &mut Vault, f: &dyn Fn(&mut Item)| {
        let e = v.find("A").unwrap();
        let mut item = e.item.clone();
        f(&mut item);
        force(v, &e, item);
        let got = read(v, "A", "one");
        // Put it back for the next case.
        let e = v.find("A").unwrap();
        v.restore_version(&e, a.version, 10).unwrap();
        got
    };
    let corrupt = |r: passback_vault::Result<Zeroizing<Vec<u8>>>| matches!(r, Err(VaultError::AttachmentCorrupt));
    // Reordered chunks.
    assert!(corrupt(tamper(&mut v, &|i| i.attachments[0].chunks.swap(0, 1))));
    // A chunk of another attachment of the same item, and of the same-named
    // attachment of another item (same content).
    let other = a.item.attachments[1].chunks[0].clone();
    assert!(corrupt(tamper(&mut v, &|i| i.attachments[0].chunks[0] = other.clone())));
    let borrowed = b.item.attachments[0].chunks[0].clone();
    assert!(corrupt(
        tamper(&mut v, &|i| i.attachments[0].chunks[0] = borrowed.clone())
    ));
    // Wrong digest; a size that cuts the last chunk short.
    assert!(corrupt(tamper(&mut v, &|i| i.attachments[0].digest = "00".repeat(32))));
    assert!(corrupt(tamper(&mut v, &|i| i.attachments[0].size -= 1)));
    // Untouched, it still reads.
    assert_eq!(
        &*read(&v, "A", "one").unwrap(),
        content(2 * chunk + 5, "one").as_slice()
    );
}

#[test]
fn detach_and_purge_erase_the_content_and_never_touch_other_items() {
    let (_d, paths, mut v) = setup();
    let victim = add(&mut v, "Victim");
    let a = add(&mut v, "A");
    let a = v.attach(&a, "keep", &content(5000, "keep"), 2).unwrap();
    let a = v.attach(&a, "drop", &content(5000, "drop"), 3).unwrap();
    // A crafted version of A names the other item's id as a chunk of an attachment.
    let mut item = a.item.clone();
    let mut fake = item.attachments[0].clone();
    fake.id = "ab".repeat(16);
    fake.name = "fake".into();
    fake.chunks = vec![victim.id_hex()];
    item.attachments.push(fake);
    let a = force(&mut v, &a, item);
    assert!(!file_has(&paths, b"PB-CANARY-drop-"), "content is encrypted");
    let vault = a.vault;
    let dropped: Vec<[u8; 16]> = a.item.attachments[1]
        .chunks
        .iter()
        .map(|c| hex::decode(c).unwrap().try_into().unwrap())
        .collect();
    assert!(dropped.iter().all(|id| v.get(&vault, id).unwrap().is_some()));

    let a = v.detach(&a, "drop", 5).unwrap();
    let a = v.detach(&a, "fake", 6).unwrap();
    assert!(v.by_id(&victim.id).unwrap().is_some(), "the other item is untouched");
    for id in &dropped {
        assert!(v.get(&vault, id).unwrap().is_none() && v.state(&vault).unwrap().is_deleted(id));
    }
    // The detached content is gone from the file; an old version can't bring it back.
    let v2 = reopen(&paths, v);
    let mut v = v2;
    let e = v.find("A").unwrap();
    let e = v.restore_version(&e, a.version - 2, 7).unwrap();
    // "drop" was erased, so it isn't brought back. "fake" names another item's id,
    // which was never deleted: its erasure can't be proven, so it stays listed and
    // reads as corrupt, and the other item is untouched.
    let names: Vec<&str> = e.item.attachments.iter().map(|x| x.name.as_str()).collect();
    assert_eq!(names, ["keep", "fake"]);
    assert_eq!(&*read(&v, "A", "keep").unwrap(), content(5000, "keep").as_slice());
    assert!(matches!(read(&v, "A", "fake"), Err(VaultError::AttachmentCorrupt)));
    assert!(v.by_id(&victim.id).unwrap().is_some());

    // Purge erases every chunk the item ever had, and nothing else.
    let chunk_ids: Vec<String> = e.item.attachments[0].chunks.clone();
    let e = v.trash(&e, 8).unwrap();
    v.purge(&e, 9).unwrap();
    let v = reopen(&paths, v);
    assert!(v.by_id(&victim.id).unwrap().is_some());
    let vault = v.default_vault().unwrap();
    for c in chunk_ids {
        let id: [u8; 16] = hex::decode(c).unwrap().try_into().unwrap();
        assert!(v.get(&vault, &id).unwrap().is_none(), "chunk erased");
        assert!(v.state(&vault).unwrap().is_deleted(&id));
    }
}

#[test]
fn moving_keeps_the_id_and_attachments_and_erases_the_source() {
    let (_d, paths, mut v) = setup();
    let first = v.default_vault().unwrap();
    let work = v.create_named_vault("Work", 2).unwrap();
    let a = add(&mut v, "A");
    let a = v
        .attach(&a, "doc", &content(ATTACHMENT_CHUNK as usize + 3, "mv"), 3)
        .unwrap();
    let old_chunks = a.item.attachments[0].chunks.clone();
    let r = add(&mut v, "R");
    let mut item = r.item.clone();
    item.push_field(
        "link",
        Zeroizing::new(refs::reference(&a.id, &a.item.fields[0].id)),
        FieldKind::Reference,
        Default::default(),
    )
    .unwrap();
    v.update_item(&r, item, 4).unwrap();

    let (moved, kept) = v.move_item(&a, &work, 5).unwrap();
    assert!(kept && moved.id == a.id && moved.vault == work);
    let mut v = reopen(&paths, v);
    let e = v.find("A").unwrap();
    assert_eq!(e.vault, work);
    assert_eq!(
        &*read(&v, "A", "doc").unwrap(),
        content(ATTACHMENT_CHUNK as usize + 3, "mv").as_slice()
    );
    let r = v.find("R").unwrap();
    let f = r.item.field("link").unwrap();
    assert_eq!(
        v.resolve(&r.id, &r.item, f).unwrap().value.as_str(),
        "me",
        "references still work"
    );
    for c in old_chunks {
        let id: [u8; 16] = hex::decode(c).unwrap().try_into().unwrap();
        assert!(v.get(&first, &id).unwrap().is_none(), "source chunks erased");
    }
    assert!(v.state(&first).unwrap().is_deleted(&a.id));

    // Back to a vault that used the id: a new id.
    let (back, kept) = v.move_item(&e, &first, 6).unwrap();
    assert!(!kept && back.id != a.id);
    assert_eq!(v.items().unwrap().len(), 2);
    assert!(matches!(v.move_item(&back, &first, 7), Err(VaultError::State(_))));
}

#[test]
fn only_empty_non_default_vaults_can_be_deleted() {
    let (_d, paths, mut v) = setup();
    let first = v.default_vault().unwrap();
    let work = v.create_named_vault("Work", 2).unwrap();
    assert!(matches!(v.delete_vault(&first, 3), Err(VaultError::State(_))));
    let vault = work;
    let e = v.add_item(&vault, Item::new(ItemType::Note, "N", 3), 3).unwrap();
    let e = v.trash(&e, 4).unwrap();
    assert!(
        matches!(v.delete_vault(&work, 5), Err(VaultError::State(_))),
        "trashed items count"
    );
    v.purge(&e, 6).unwrap();
    v.delete_vault(&work, 7).unwrap();
    let before = std::fs::read(&paths.vault).unwrap();
    assert!(matches!(
        v.add_item(&work, Item::new(ItemType::Note, "late", 8), 8),
        Err(VaultError::NoSuchVault)
    ));
    let mut v = reopen(&paths, v);
    assert!(matches!(
        v.add_item(&work, Item::new(ItemType::Note, "late", 8), 8),
        Err(VaultError::NoSuchVault)
    ));
    assert_eq!(std::fs::read(&paths.vault).unwrap(), before);
    assert_eq!(v.vaults().unwrap().len(), 1);
    assert!(matches!(v.vault_named("work"), Err(VaultError::NoSuchVault)));
    assert!(matches!(v.set_default_vault(&work, 8), Err(VaultError::NoSuchVault)));
    assert!(matches!(v.delete_vault(&work, 8), Err(VaultError::NoSuchVault)));
    v.create_named_vault("Work", 9).unwrap();
}

#[test]
fn a_field_must_name_an_existing_section() {
    let json = br#"{"v":1,"type":"login","title":"T","created":1,"updated":1,
        "sections":[{"id":"s1","label":"A"}],
        "fields":[{"id":"f1","label":"u","kind":"text","value":"x","section":"s2"}]}"#;
    assert!(Item::from_json(json).is_err());
    let ok = br#"{"v":1,"type":"login","title":"T","created":1,"updated":1,
        "sections":[{"id":"s1","label":"A"}],
        "fields":[{"id":"f1","label":"u","kind":"text","value":"x","section":"s1"}]}"#;
    let it = Item::from_json(ok).unwrap();
    assert_eq!(it.section_label("s1"), Some("A"));
    let dup = br#"{"v":1,"type":"login","title":"T","created":1,"updated":1,
        "sections":[{"id":"s1","label":"A"},{"id":"s1","label":"B"}]}"#;
    assert!(Item::from_json(dup).is_err());
}

#[test]
fn a_scrambled_chunk_list_is_still_fully_erased_and_never_moved_half_way() {
    let (_d, paths, mut v) = setup();
    let chunk = ATTACHMENT_CHUNK as usize;
    let work = v.create_named_vault("Work", 2).unwrap();
    let a = add(&mut v, "A");
    let a = v.attach(&a, "doc", &content(3 * chunk, "scr"), 3).unwrap();
    let listed: Vec<[u8; 16]> = a.item.attachments[0]
        .chunks
        .iter()
        .map(|c| hex::decode(c).unwrap().try_into().unwrap())
        .collect();
    let mut item = a.item.clone();
    item.attachments[0].chunks.swap(0, 2);
    let a = force(&mut v, &a, item);
    assert!(matches!(read(&v, "A", "doc"), Err(VaultError::AttachmentCorrupt)));

    // Moving refuses (nothing written) rather than dropping the attachment.
    let before = std::fs::read(&paths.vault).unwrap();
    assert!(matches!(v.move_item(&a, &work, 5), Err(VaultError::AttachmentCorrupt)));
    assert_eq!(std::fs::read(&paths.vault).unwrap(), before);
    assert_eq!(v.find("A").unwrap().vault, a.vault);

    // Detaching erases every chunk, so no old version can bring it back.
    let a = v.detach(&a, "doc", 6).unwrap();
    for id in &listed {
        assert!(v.get(&a.vault, id).unwrap().is_none(), "chunk erased");
    }
    let e = v.restore_version(&a, 2, 7).unwrap();
    assert!(e.item.attachments.is_empty());
}

#[test]
fn a_multi_vault_batch_is_one_write_and_a_failure_saves_nothing() {
    let (_d, paths, mut v) = setup();
    let first = v.default_vault().unwrap();
    let work = v.create_named_vault("Work", 2).unwrap();
    let a = add(&mut v, "A");
    let before = std::fs::read(&paths.vault).unwrap();
    let new: [u8; 16] = [9; 16];
    // The second batch fails in the format (an id twice) after the first was staged.
    let puts: &[([u8; 16], &[u8])] = &[(new, b"{}")];
    let r = v.apply_batches(&[(work, puts, &[]), (first, &[], &[a.id, a.id])], 3);
    assert!(r.is_err());
    assert_eq!(std::fs::read(&paths.vault).unwrap(), before, "nothing written");
    assert!(
        matches!(v.items(), Err(VaultError::Poisoned)),
        "the half-staged handle is unusable"
    );
    let v = reopen(&paths, v);
    assert_eq!(v.find("A").unwrap().vault, first);
    assert!(v.state(&work).unwrap().item(&new).is_none());
}

#[test]
fn a_chunk_list_pointing_only_at_another_items_chunks_never_loses_the_real_ones() {
    let (_d, paths, mut v) = setup();
    let work = v.create_named_vault("Work", 2).unwrap();
    let a = add(&mut v, "A");
    let a = v.attach(&a, "doc", &content(5000, "mine"), 3).unwrap();
    let b = add(&mut v, "B");
    let b = v.attach(&b, "doc", &content(5000, "theirs"), 4).unwrap();
    let mut item = a.item.clone();
    item.attachments[0].chunks = b.item.attachments[0].chunks.clone();
    let a = force(&mut v, &a, item);
    assert!(matches!(read(&v, "A", "doc"), Err(VaultError::AttachmentCorrupt)));
    let before = std::fs::read(&paths.vault).unwrap();
    assert!(matches!(v.move_item(&a, &work, 6), Err(VaultError::AttachmentCorrupt)));
    assert_eq!(std::fs::read(&paths.vault).unwrap(), before, "nothing moved or erased");
    // The real content is still there: restoring the version that listed it works.
    let e = v.restore_version(&a, a.version - 1, 7).unwrap();
    assert_eq!(&*read(&v, "A", "doc").unwrap(), content(5000, "mine").as_slice());
    assert_eq!(e.item.attachments.len(), 1);
    assert_eq!(&*read(&v, "B", "doc").unwrap(), content(5000, "theirs").as_slice());
}

#[test]
fn every_chunk_header_field_and_length_is_checked() {
    let (_d, _p, mut v) = setup();
    let a = add(&mut v, "A");
    let a = v.attach(&a, "doc", b"hello", 2).unwrap();
    let att = a.item.attachments[0].clone();
    let att_id: [u8; 16] = hex::decode(&att.id).unwrap().try_into().unwrap();
    let header = |owner: &[u8; 16], att: &[u8; 16], index: u32, total: u32| {
        let mut b = b"PBATT\0\0\x01".to_vec();
        b.extend_from_slice(owner);
        b.extend_from_slice(att);
        b.extend_from_slice(&index.to_be_bytes());
        b.extend_from_slice(&total.to_be_bytes());
        b
    };
    let other = [7u8; 16];
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("owner", [header(&other, &att_id, 0, 1), b"hello".to_vec()].concat()),
        ("attachment", [header(&a.id, &other, 0, 1), b"hello".to_vec()].concat()),
        ("index", [header(&a.id, &att_id, 1, 1), b"hello".to_vec()].concat()),
        ("total", [header(&a.id, &att_id, 0, 2), b"hello".to_vec()].concat()),
        ("short", [header(&a.id, &att_id, 0, 1), b"hell".to_vec()].concat()),
        ("long", [header(&a.id, &att_id, 0, 1), b"hello!".to_vec()].concat()),
        ("content", [header(&a.id, &att_id, 0, 1), b"jello".to_vec()].concat()),
        ("header cut", header(&a.id, &att_id, 0, 1)[..20].to_vec()),
    ];
    for (i, (what, bytes)) in cases.iter().enumerate() {
        let id = [0x40 + i as u8; 16];
        v.apply_batch(&a.vault, &[(id, bytes.as_slice())], &[], 3).unwrap();
        let e = v.find("A").unwrap();
        let mut forged = att.clone();
        forged.chunks = vec![hex::encode(id)];
        assert!(
            matches!(v.read_attachment(&e, &forged), Err(VaultError::AttachmentCorrupt)),
            "{what}"
        );
    }
    assert_eq!(&*read(&v, "A", "doc").unwrap(), b"hello");
}

#[test]
fn missing_chunks_are_corruption_and_only_whole_erasure_is_erased() {
    let (_d, _p, mut v) = setup();
    let chunk = ATTACHMENT_CHUNK as usize;
    let a = add(&mut v, "A");
    let a = v.attach(&a, "doc", &content(2 * chunk, "miss"), 2).unwrap();
    let ids: Vec<[u8; 16]> = a.item.attachments[0]
        .chunks
        .iter()
        .map(|c| hex::decode(c).unwrap().try_into().unwrap())
        .collect();
    // A chunk id that was never written.
    let mut forged = a.item.attachments[0].clone();
    forged.chunks[1] = "ee".repeat(16);
    assert!(matches!(
        v.read_attachment(&a, &forged),
        Err(VaultError::AttachmentCorrupt)
    ));
    // One chunk gone while the other remains.
    v.apply_batch(&a.vault, &[], &[ids[1]], 3).unwrap();
    let e = v.find("A").unwrap();
    assert!(matches!(read(&v, "A", "doc"), Err(VaultError::AttachmentCorrupt)));
    // All of it gone: erased (an ordinary error, not an integrity failure).
    v.apply_batch(&e.vault, &[], &[ids[0]], 4).unwrap();
    assert!(matches!(read(&v, "A", "doc"), Err(VaultError::Attachment(_))));
}

#[test]
fn a_rewritten_chunk_is_never_read_and_still_fully_erased() {
    let (_d, paths, mut v) = setup();
    let work = v.create_named_vault("Work", 2).unwrap();
    let a = add(&mut v, "A");
    let a = v.attach(&a, "doc", &content(4000, "rw"), 3).unwrap();
    let id: [u8; 16] = hex::decode(&a.item.attachments[0].chunks[0])
        .unwrap()
        .try_into()
        .unwrap();
    // A later version of the chunk record claims another owner.
    let forged = passback_vault::attachments::chunk_bytes(&[7; 16], &[8; 16], 0, 1, b"other");
    v.apply_batch(&a.vault, &[(id, forged.as_slice())], &[], 4).unwrap();
    assert!(matches!(read(&v, "A", "doc"), Err(VaultError::AttachmentCorrupt)));
    let before = std::fs::read(&paths.vault).unwrap();
    assert!(
        matches!(v.move_item(&a, &work, 5), Err(VaultError::AttachmentCorrupt)),
        "not dropped as erased"
    );
    assert_eq!(std::fs::read(&paths.vault).unwrap(), before);
    // Detach deletes it, so both of its versions are erased (checked on the
    // record flags, before and after reopening).
    let a = v.detach(&a, "doc", 6).unwrap();
    assert!(v.state(&a.vault).unwrap().is_deleted(&id));
    let v = reopen(&paths, v);
    assert_erased(&v, &a.vault, &id, 2);
}

/// Every version of record `id` erased (`versions` of them), then the deletion.
fn assert_erased(v: &Vault, vault: &[u8; 16], id: &[u8; 16], versions: usize) {
    let h = v
        .item_history(&Entry {
            vault: *vault,
            id: *id,
            version: 0,
            item: Item::new(ItemType::Note, "x", 0),
        })
        .unwrap();
    let flags: Vec<(bool, bool)> = h.iter().map(|(i, _)| (i.erased, i.deleted)).collect();
    let mut want = vec![(true, false); versions];
    want.push((false, true));
    assert_eq!(flags, want);
}

#[test]
fn a_changed_attachment_id_never_counts_as_erased_and_detach_still_erases() {
    let (_d, paths, mut v) = setup();
    let work = v.create_named_vault("Work", 2).unwrap();
    let a = add(&mut v, "A");
    let a = v.attach(&a, "doc", &content(3000, "id"), 3).unwrap();
    let chunk: [u8; 16] = hex::decode(&a.item.attachments[0].chunks[0])
        .unwrap()
        .try_into()
        .unwrap();
    let attached = a.version;
    let mut item = a.item.clone();
    item.attachments[0].id = "99".repeat(16);
    let a = force(&mut v, &a, item);
    let before = std::fs::read(&paths.vault).unwrap();
    assert!(matches!(v.move_item(&a, &work, 5), Err(VaultError::AttachmentCorrupt)));
    assert_eq!(
        std::fs::read(&paths.vault).unwrap(),
        before,
        "nothing dropped or purged"
    );
    // Detach finds the chunk under its earlier id and erases it.
    let a = v.detach(&a, "doc", 6).unwrap();
    let v2 = reopen(&paths, v);
    let mut v = v2;
    assert_erased(&v, &a.vault, &chunk, 1);
    let e = v.restore_version(&a, attached, 7).unwrap();
    assert!(e.item.attachments.is_empty(), "nothing to bring back");
}

#[test]
fn parsed_chunks_and_reference_tokens_never_show_content_in_debug() {
    let bytes = passback_vault::attachments::chunk_bytes(&[1; 16], &[2; 16], 0, 1, b"PB-CANARY-chunk");
    let parts = passback_vault::attachments::chunk_parts(&bytes).unwrap();
    let shown = format!("{parts:?}");
    assert!(!shown.contains("CANARY") && !shown.contains("80, 66"), "{shown}");
    let value = format!("PB-CANARY-text {}", refs::reference(&[3; 16], "PBCANARYfield"));
    let shown = format!("{:?}", refs::tokens(&value));
    assert!(!shown.contains("CANARY"), "{shown}");
}

#[test]
fn detaching_a_crafted_list_never_erases_a_sibling_attachment() {
    let (_d, paths, mut v) = setup();
    let a = add(&mut v, "A");
    let a = v.attach(&a, "keep", &content(3000, "keep"), 2).unwrap();
    let a = v.attach(&a, "drop", &content(3000, "drop"), 3).unwrap();
    let drop_chunk: [u8; 16] = hex::decode(&a.item.attachments[1].chunks[0])
        .unwrap()
        .try_into()
        .unwrap();
    let mut item = a.item.clone();
    item.attachments[1].chunks = item.attachments[0].chunks.clone();
    let a = force(&mut v, &a, item);
    v.detach(&a, "drop", 5).unwrap();
    let v = reopen(&paths, v);
    assert_eq!(
        &*read(&v, "A", "keep").unwrap(),
        content(3000, "keep").as_slice(),
        "sibling intact"
    );
    assert_erased(&v, &a.vault, &drop_chunk, 1);
}

#[test]
fn moving_never_erases_content_only_history_lists() {
    let (_d, paths, mut v) = setup();
    let work = v.create_named_vault("Work", 2).unwrap();
    let a = add(&mut v, "A");
    let a = v.attach(&a, "doc", &content(3000, "hist"), 3).unwrap();
    // The current version no longer lists it (as after restoring an older version).
    let mut item = a.item.clone();
    item.attachments.clear();
    let a = v.update_item(&a, item, 4).unwrap();
    let before = std::fs::read(&paths.vault).unwrap();
    assert!(matches!(v.move_item(&a, &work, 5), Err(VaultError::Attachment(_))));
    assert_eq!(std::fs::read(&paths.vault).unwrap(), before);
    // A chunk no version lists at all still belongs to the item: purge erases it.
    let stray = [0x55; 16];
    let att = [0x66; 16];
    let bytes = passback_vault::attachments::chunk_bytes(&a.id, &att, 0, 1, b"stray");
    v.apply_batch(&a.vault, &[(stray, bytes.as_slice())], &[], 6).unwrap();
    let e = v.find("A").unwrap();
    let e = v.trash(&e, 7).unwrap();
    v.purge(&e, 8).unwrap();
    let v = reopen(&paths, v);
    assert_erased(&v, &e.vault, &stray, 1);
}

#[test]
fn detach_erases_unlisted_chunks_of_the_attachment_and_spares_siblings() {
    let (_d, paths, mut v) = setup();
    let a = add(&mut v, "A");
    let a = v.attach(&a, "keep", &content(3000, "keep"), 2).unwrap();
    let a = v.attach(&a, "doc", &content(3000, "doc"), 3).unwrap();
    let doc_id: [u8; 16] = hex::decode(&a.item.attachments[1].id).unwrap().try_into().unwrap();
    // A record sealed as a chunk of "doc" that no version lists.
    let stray = [0x77; 16];
    let bytes = passback_vault::attachments::chunk_bytes(&a.id, &doc_id, 0, 1, b"PB-CANARY-stray");
    v.apply_batch(&a.vault, &[(stray, bytes.as_slice())], &[], 4).unwrap();
    let a = v.find("A").unwrap();
    let a = v.detach(&a, "doc", 5).unwrap();
    let v = reopen(&paths, v);
    assert_erased(&v, &a.vault, &stray, 1);
    assert_eq!(&*read(&v, "A", "keep").unwrap(), content(3000, "keep").as_slice());
}

#[test]
fn the_item_api_never_invents_or_alters_an_attachment() {
    let (_d, _p, mut v) = setup();
    let a = add(&mut v, "A");
    let a = v.attach(&a, "doc", &content(3000, "api"), 2).unwrap();
    let attached = a.version;
    let refused = |v: &mut Vault, f: &dyn Fn(&mut Item)| {
        let e = v.find("A").unwrap();
        let mut item = e.item.clone();
        f(&mut item);
        matches!(v.update_item(&e, item, 3), Err(VaultError::Attachment(_)))
    };
    assert!(refused(&mut v, &|i| i.attachments[0].id = "99".repeat(16)));
    assert!(refused(&mut v, &|i| i.attachments[0].digest = "00".repeat(32)));
    assert!(refused(&mut v, &|i| i.attachments[0].chunks = vec!["ab".repeat(16)]));
    assert!(refused(&mut v, &|i| {
        let mut extra = i.attachments[0].clone();
        extra.id = "98".repeat(16);
        extra.name = "copy".into();
        i.attachments.push(extra);
    }));
    // Renaming, dropping and restoring an earlier version are fine.
    let e = v.find("A").unwrap();
    let mut item = e.item.clone();
    item.attachments[0].name = "renamed".into();
    let e = v.update_item(&e, item, 4).unwrap();
    let mut item = e.item.clone();
    item.attachments.clear();
    let e = v.update_item(&e, item, 5).unwrap();
    let e = v.restore_version(&e, attached, 6).unwrap();
    assert_eq!(&*read(&v, "A", "doc").unwrap(), content(3000, "api").as_slice());
    assert_eq!(e.item.attachments.len(), 1);
}

#[test]
fn new_items_never_arrive_with_attachments() {
    let (_d, paths, mut v) = setup();
    let a = add(&mut v, "A");
    let a = v.attach(&a, "doc", b"x", 2).unwrap();
    let before = std::fs::read(&paths.vault).unwrap();
    let vault = a.vault;
    // A copy of an item with attachments, and a made-up manifest.
    assert!(matches!(
        v.add_item(&vault, a.item.clone(), 3),
        Err(VaultError::Attachment(_))
    ));
    let mut made_up = Item::new(ItemType::Note, "M", 3);
    let mut att = a.item.attachments[0].clone();
    att.id = "12".repeat(16);
    made_up.attachments.push(att);
    assert!(matches!(v.add_item(&vault, made_up, 3), Err(VaultError::Attachment(_))));
    assert_eq!(std::fs::read(&paths.vault).unwrap(), before);
}

#[test]
fn a_detached_empty_attachment_never_comes_back() {
    let (_d, paths, mut v) = setup();
    let a = add(&mut v, "A");
    let a = v.attach(&a, "empty", b"", 2).unwrap();
    let attached = a.version;
    assert_eq!(a.item.attachments[0].chunks.len(), 1);
    assert_eq!(&*read(&v, "A", "empty").unwrap(), b"");
    let chunk: [u8; 16] = hex::decode(&a.item.attachments[0].chunks[0])
        .unwrap()
        .try_into()
        .unwrap();
    let a = v.detach(&a, "empty", 3).unwrap();
    let mut v = reopen(&paths, v);
    assert_erased(&v, &a.vault, &chunk, 1);
    let e = v.restore_version(&a, attached, 4).unwrap();
    assert!(e.item.attachments.is_empty());
}

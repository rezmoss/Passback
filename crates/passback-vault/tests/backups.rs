//! Password change, KDF upgrade, backups, restore and device reset, through the
//! public API with real files.

use std::path::Path;

use passback_crypto::{kdf::KdfParams, secret_key::SecretKey};
use passback_format::FormatError;
use passback_vault::{
    ErrorKind, Unlock, Vault, VaultError,
    backups::{self, Rewind},
    item::{Item, ItemType},
    paths::Paths,
};

fn unlock(pw: &str) -> Unlock<'_> {
    Unlock {
        password: pw,
        key_file: None,
        secret_key: None,
    }
}

fn unlock_key<'a>(pw: &'a str, sk: &SecretKey) -> Unlock<'a> {
    Unlock {
        password: pw,
        key_file: None,
        secret_key: Some(SecretKey::from_bytes(*sk.expose())),
    }
}

fn init(dir: &Path) -> (Paths, SecretKey) {
    let paths = Paths::under(dir, false);
    let (_, sk) = Vault::init(paths.clone(), "old", None, true, KdfParams::MIN, 1).unwrap();
    (paths, sk.unwrap())
}

fn open(paths: &Paths, pw: &str) -> Result<Vault, VaultError> {
    Vault::open(paths.clone(), unlock(pw)).map(|(v, _)| v)
}

fn add(paths: &Paths, pw: &str, title: &str, at: u64) {
    let mut v = open(paths, pw).unwrap();
    let vault = v.default_vault().unwrap();
    v.add_item(&vault, Item::new(ItemType::Note, title, at), at).unwrap();
}

fn titles(v: &Vault) -> Vec<String> {
    let mut t: Vec<String> = v.items().unwrap().into_iter().map(|e| e.item.title.clone()).collect();
    t.sort();
    t
}

const DAY: u64 = 86_400_000;

#[test]
fn a_password_change_retires_the_old_password_and_every_older_copy() {
    let d = tempfile::tempdir().unwrap();
    let (paths, _) = init(d.path());
    add(&paths, "old", "PB-CANARY-pw", 2);
    let before = std::fs::read(&paths.vault).unwrap();

    let mut v = open(&paths, "old").unwrap();
    let stronger = KdfParams { t: 3, ..KdfParams::MIN };
    v.change_unlock("new", None, stronger, 3).unwrap();
    drop(v);
    assert!(matches!(open(&paths, "old").err(), Some(VaultError::WrongFactors)));
    let v = open(&paths, "new").unwrap();
    assert_eq!(titles(&v), ["PB-CANARY-pw"]);
    assert_eq!(v.account().header().unlock.kdf, stronger);
    drop(v);

    // The copy from before the change still holds the old password; a device that
    // saw the change refuses it as a rollback whatever password is typed.
    let after = std::fs::read(&paths.vault).unwrap();
    std::fs::write(&paths.vault, &before).unwrap();
    let e = open(&paths, "old").err().unwrap();
    assert!(
        matches!(e, VaultError::Integrity(FormatError::Rollback { .. })),
        "{e:?}"
    );
    assert_eq!(e.kind(), ErrorKind::Integrity);
    std::fs::write(&paths.vault, &after).unwrap();

    // The key file can't be dropped or added by a password change.
    let mut v = open(&paths, "new").unwrap();
    v.check_password("new", None).unwrap();
    assert!(matches!(v.check_password("old", None), Err(VaultError::WrongFactors)));
    assert!(matches!(
        v.check_password("new", Some(b"k")),
        Err(VaultError::WrongFactors)
    ));
    assert!(matches!(
        v.change_unlock("x", Some(b"key"), KdfParams::MIN, 4),
        Err(VaultError::State(_))
    ));
    assert!(matches!(
        v.change_unlock(
            "x",
            None,
            KdfParams {
                m_kib: 1,
                ..KdfParams::MIN
            },
            4
        ),
        Err(VaultError::Crypto(_))
    ));
    drop(v);
    assert_eq!(std::fs::read(&paths.vault).unwrap(), after, "refusals write nothing");
}

/// Another device changed the password; this device merges its own older copy
/// (still under the old password) and opens the changed file with the new one.
#[test]
fn copies_under_another_password_still_merge() {
    let a = tempfile::tempdir().unwrap();
    let (pa, sk) = init(a.path());
    add(&pa, "old", "Shared", 2);
    let b = tempfile::tempdir().unwrap();
    let pb = Paths::under(b.path(), false);
    std::fs::create_dir_all(pb.vault.parent().unwrap()).unwrap();
    std::fs::copy(&pa.vault, &pb.vault).unwrap();

    // B adds an item under the old password; A changes the password.
    let (mut vb, _) = Vault::open(pb.clone(), unlock_key("old", &sk)).unwrap();
    let vault = vb.default_vault().unwrap();
    vb.add_item(&vault, Item::new(ItemType::Note, "From B", 3), 3).unwrap();
    drop(vb);
    let mut va = open(&pa, "old").unwrap();
    va.change_unlock("new", None, KdfParams::MIN, 4).unwrap();

    let theirs = std::fs::read(&pb.vault).unwrap();
    va.merge(&theirs, 5).unwrap();
    assert_eq!(titles(&va), ["From B", "Shared"]);
    drop(va);
    assert!(open(&pa, "new").is_ok(), "the merged file keeps A's password");
}

#[test]
fn backups_are_copies_of_this_vault_listed_newest_first() {
    let d = tempfile::tempdir().unwrap();
    let (paths, _) = init(d.path());
    add(&paths, "old", "One", 2);
    let mut v = open(&paths, "old").unwrap();
    assert!(!v.changed());
    let vault = v.default_vault().unwrap();
    v.add_item(&vault, Item::new(ItemType::Note, "Two", 3), 3).unwrap();
    assert!(v.changed());
    let p = v.backup(10 * DAY).unwrap();
    assert!(!v.changed());
    assert_eq!(std::fs::read(&p).unwrap(), std::fs::read(&paths.vault).unwrap());
    #[cfg(unix)]
    assert!(passback_harden::fs::is_owner_only(&p).unwrap());
    drop(v);
    let second = backups::create(&paths, 10 * DAY + 1).unwrap();
    let third = backups::create(&paths, 10 * DAY + 1).unwrap();
    assert_ne!(second, third, "same moment, new name");

    // Files that aren't this vault's backups are never listed (or pruned).
    let other = tempfile::tempdir().unwrap();
    let (op, _) = init(other.path());
    let foreign = paths.backups.join("vault.20000101-000000-000.pbv");
    std::fs::copy(&op.vault, &foreign).unwrap();
    std::fs::write(paths.backups.join("vault.20000101-000000-001.pbv"), b"junk").unwrap();
    std::fs::write(paths.backups.join("notes.txt"), b"x").unwrap();

    let list = backups::list(&paths).unwrap();
    let names: Vec<&str> = list.iter().map(|b| b.name.as_str()).collect();
    assert_eq!(names.len(), 3, "{names:?}");
    assert_eq!(list[0].path, third);
    assert!(list.windows(2).all(|w| w[0].time_ms >= w[1].time_ms));

    backups::delete(&paths, &list[2].name).unwrap();
    assert_eq!(backups::list(&paths).unwrap().len(), 2);
    // Named like a backup of this vault but another account's (its account id isn't
    // authenticated): not listed, but deletable by name like any unreadable one.
    backups::delete(&paths, "vault.20000101-000000-000.pbv").unwrap();
    assert!(!foreign.exists());
    assert!(matches!(
        backups::delete(&paths, "vault.20990101-000000-000.pbv"),
        Err(VaultError::NoSuchBackup)
    ));
}

#[test]
fn old_backups_are_pruned_to_ten_plus_one_per_recent_day() {
    let d = tempfile::tempdir().unwrap();
    let (paths, _) = init(d.path());
    // Three a day for 40 days, then 12 more today.
    for day in 0..40 {
        for i in 0..3 {
            backups::create(&paths, day * DAY + i).unwrap();
        }
    }
    for i in 0..12 {
        backups::create(&paths, 40 * DAY + 100 + i).unwrap();
    }
    let list = backups::list(&paths).unwrap();
    assert_eq!(
        list.len(),
        10 + 29,
        "10 newest + one for each of the 29 days before today"
    );
    for day in 11..40 {
        assert_eq!(list.iter().filter(|b| b.time_ms / DAY == day).count(), 1, "day {day}");
    }
}

#[test]
fn a_backup_restores_the_contents_and_keeps_the_current_password() {
    let d = tempfile::tempdir().unwrap();
    let (paths, _) = init(d.path());
    add(&paths, "old", "Kept", 2);
    let backup = backups::create(&paths, DAY).unwrap();
    add(&paths, "old", "Added after", 3);
    let mut v = open(&paths, "old").unwrap();
    v.change_unlock("new", None, KdfParams::MIN, 4).unwrap();
    let seen = v.state(&v.default_vault().unwrap()).unwrap().seq();
    drop(v);

    let name = backup.file_name().unwrap().to_str().unwrap().to_owned();
    // The current vault's password is needed, not the backup's.
    assert!(matches!(
        Rewind::prepare_restore(&paths, unlock("old"), &name, 0).err(),
        Some(VaultError::WrongFactors)
    ));
    let plan = Rewind::prepare_restore(&paths, unlock("new"), &name, 0).unwrap();
    let c = &plan.changes()[0];
    // The backup's version 1, plus the restore's own commit.
    assert_eq!((c.seen, c.after), (Some(seen), Some(2)));
    let saved = plan.commit(2 * DAY).unwrap().expect("the replaced file is kept");

    let v = open(&paths, "new").unwrap();
    assert_eq!(titles(&v), ["Kept"]);
    drop(v);
    assert!(matches!(open(&paths, "old").err(), Some(VaultError::WrongFactors)));
    // The replaced file was saved as a backup, and restores the other way.
    let back = saved.file_name().unwrap().to_str().unwrap().to_owned();
    Rewind::prepare_restore(&paths, unlock("new"), &back, 0)
        .unwrap()
        .commit(3 * DAY)
        .unwrap();
    assert_eq!(titles(&open(&paths, "new").unwrap()), ["Added after", "Kept"]);
}

#[test]
fn a_restore_refuses_other_accounts_and_tampered_backups_and_changes_nothing() {
    let d = tempfile::tempdir().unwrap();
    let (paths, _) = init(d.path());
    add(&paths, "old", "Mine", 2);
    let backup = backups::create(&paths, DAY).unwrap();
    let vault_before = std::fs::read(&paths.vault).unwrap();
    let device_before = std::fs::read(&paths.device).unwrap();

    let other = tempfile::tempdir().unwrap();
    let op = Paths::under(other.path(), false);
    Vault::init(op.clone(), "old", None, false, KdfParams::MIN, 1).unwrap();
    let e = Rewind::prepare_restore(&paths, unlock("old"), op.vault.to_str().unwrap(), 0).err();
    assert!(
        matches!(e, Some(VaultError::Integrity(FormatError::OtherAccount))),
        "{e:?}"
    );

    let mut bytes = std::fs::read(&backup).unwrap();
    let n = bytes.len();
    bytes[n - 4000] ^= 1;
    let tampered = d.path().join("tampered.pbv");
    std::fs::write(&tampered, &bytes).unwrap();
    let e = Rewind::prepare_restore(&paths, unlock("old"), tampered.to_str().unwrap(), 0).err();
    assert_eq!(e.map(|e| e.kind()), Some(ErrorKind::Integrity));

    assert!(matches!(
        Rewind::prepare_restore(&paths, unlock("old"), "vault.20990101-000000-000.pbv", 0).err(),
        Some(VaultError::NoSuchBackup)
    ));
    // Prepared but never committed.
    drop(Rewind::prepare_restore(&paths, unlock("old"), backup.to_str().unwrap(), 0).unwrap());

    assert_eq!(std::fs::read(&paths.vault).unwrap(), vault_before);
    assert_eq!(std::fs::read(&paths.device).unwrap(), device_before);
    assert_eq!(backups::list(&paths).unwrap().len(), 1, "no copy made");
}

/// With the vault file gone, a backup restores with its own password.
#[test]
fn a_backup_restores_a_deleted_vault() {
    let d = tempfile::tempdir().unwrap();
    let (paths, _) = init(d.path());
    add(&paths, "old", "Saved", 2);
    let backup = backups::create(&paths, DAY).unwrap();
    std::fs::remove_file(&paths.vault).unwrap();
    let name = backup.file_name().unwrap().to_str().unwrap().to_owned();
    let plan = Rewind::prepare_restore(&paths, unlock("old"), &name, 0).unwrap();
    assert!(plan.commit(2 * DAY).unwrap().is_none(), "nothing to keep");
    assert_eq!(titles(&open(&paths, "old").unwrap()), ["Saved"]);
}

/// Device A restores a backup; device B, which saw the newer state, reports a
/// rollback until its user resets B's checkpoints for this vault.
#[test]
fn another_device_accepts_a_restore_only_through_a_reset() {
    let a = tempfile::tempdir().unwrap();
    let (pa, sk) = init(a.path());
    let backup = backups::create(&pa, DAY).unwrap();
    add(&pa, "old", "Later", 2);
    // Device B: same vault file, its own device state.
    let b = tempfile::tempdir().unwrap();
    let pb = Paths {
        vault: pa.vault.clone(),
        ..Paths::under(b.path(), false)
    };
    drop(Vault::open(pb.clone(), unlock_key("old", &sk)).unwrap());

    Rewind::prepare_restore(&pa, unlock("old"), backup.to_str().unwrap(), 0)
        .unwrap()
        .commit(2 * DAY)
        .unwrap();
    // The restored file has one new commit on the backup's history: a fork from
    // what B saw.
    let e = open(&pb, "old").err().unwrap();
    assert!(matches!(e, VaultError::Integrity(FormatError::Fork(1))), "{e:?}");

    assert!(matches!(
        Rewind::prepare_reset(&pb, unlock("wrong")).err(),
        Some(VaultError::WrongFactors)
    ));
    let reset = Rewind::prepare_reset(&pb, unlock("old")).unwrap();
    let c = &reset.changes()[0];
    assert_eq!((c.seen, c.after), (Some(1), Some(1)));
    assert!(reset.commit(3 * DAY).unwrap().is_none());
    let v = open(&pb, "old").unwrap();
    assert!(titles(&v).is_empty());
}

/// A device state entry edited outside Passback is refused (Tampered) until reset,
/// which keeps the Secret Key the user unlocks with.
#[test]
fn a_reset_gets_past_tampered_device_state() {
    let d = tempfile::tempdir().unwrap();
    let (paths, sk) = init(d.path());
    add(&paths, "old", "X", 2);
    let text = std::fs::read_to_string(&paths.device).unwrap();
    let mut json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let account = json["accounts"].as_object_mut().unwrap().values_mut().next().unwrap();
    account["mac"] = serde_json::Value::String("00".repeat(32));
    std::fs::write(&paths.device, json.to_string()).unwrap();
    assert_eq!(open(&paths, "old").err().map(|e| e.kind()), Some(ErrorKind::Integrity));

    Rewind::prepare_reset(&paths, unlock_key("old", &sk))
        .unwrap()
        .commit(DAY)
        .unwrap();
    assert_eq!(
        titles(&open(&paths, "old").unwrap()),
        ["X"],
        "Secret Key kept on this device"
    );
}

#[test]
fn backups_take_the_new_password_and_bad_ones_are_reported() {
    let d = tempfile::tempdir().unwrap();
    let (paths, _) = init(d.path());
    add(&paths, "old", "B", 2);
    let good = backups::create(&paths, DAY).unwrap();
    let bad = backups::create(&paths, DAY + 1).unwrap();
    let mut bytes = std::fs::read(&bad).unwrap();
    let n = bytes.len();
    bytes[n - 4000] ^= 1;
    std::fs::write(&bad, &bytes).unwrap();

    // One that can't even be read (it may be this vault's, under the old password).
    #[cfg(unix)]
    let locked = {
        use std::os::unix::fs::PermissionsExt;
        let p = backups::create(&paths, DAY + 2).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        p
    };
    #[cfg(unix)]
    let unreadable_as_root = std::fs::File::open(&locked).is_ok();

    let mut v = open(&paths, "old").unwrap();
    v.change_unlock("new", None, KdfParams::MIN, 3).unwrap();
    let failed = v.reprotect_backups().unwrap();
    let mut want = vec![bad.file_name().unwrap().to_str().unwrap().to_owned()];
    #[cfg(unix)]
    if !unreadable_as_root {
        want.push(locked.file_name().unwrap().to_str().unwrap().to_owned());
    }
    want.sort();
    let mut failed = failed;
    failed.sort();
    assert_eq!(failed, want);
    assert_eq!(std::fs::read(&bad).unwrap(), bytes, "left as it was");
    drop(v);
    // Every name reported can be deleted with that name.
    for name in &failed {
        if *name != bad.file_name().unwrap().to_str().unwrap() {
            backups::delete(&paths, name).unwrap();
        }
    }
    #[cfg(unix)]
    assert!(
        !locked.exists() || unreadable_as_root,
        "the unreadable backup was deleted"
    );

    // The good backup now opens only with the new password (restoring it on a
    // fresh copy of the vault proves that), and holds the same items.
    let other = tempfile::tempdir().unwrap();
    let po = Paths::under(other.path(), false);
    std::fs::create_dir_all(po.vault.parent().unwrap()).unwrap();
    std::fs::copy(&good, &po.vault).unwrap();
    std::fs::copy(&paths.device, {
        std::fs::create_dir_all(po.device.parent().unwrap()).unwrap();
        &po.device
    })
    .unwrap();
    let e = Vault::open(po.clone(), unlock("old")).err().unwrap();
    assert!(matches!(e, VaultError::WrongFactors), "{e:?}");
    // Its content is older than what this device saw: opening it is a rollback.
    let e = Vault::open(po, unlock("new")).err().unwrap();
    assert!(
        matches!(e, VaultError::Integrity(FormatError::Rollback { .. })),
        "{e:?}"
    );
}

/// A restore must not make older copies acceptable again: the snapshot taken under
/// the old password before a password change, and the backup file itself, are both
/// refused after restoring that backup (the restore adds its own commit on top).
#[test]
fn after_a_restore_the_restored_snapshot_and_old_password_copies_stay_refused() {
    let d = tempfile::tempdir().unwrap();
    let (paths, _) = init(d.path());
    add(&paths, "old", "X", 2);
    let backup = backups::create(&paths, DAY).unwrap();
    let snapshot = std::fs::read(&paths.vault).unwrap();
    let mut v = open(&paths, "old").unwrap();
    v.change_unlock("new", None, KdfParams::MIN, 3).unwrap();
    v.reprotect_backups().unwrap();
    drop(v);
    let name = backup.file_name().unwrap().to_str().unwrap().to_owned();
    Rewind::prepare_restore(&paths, unlock("new"), &name, 4)
        .unwrap()
        .commit(2 * DAY)
        .unwrap();
    let restored = std::fs::read(&paths.vault).unwrap();
    assert_eq!(titles(&open(&paths, "new").unwrap()), ["X"]);

    for (what, bytes) in [
        ("old-password snapshot", snapshot),
        ("backup file", std::fs::read(&backup).unwrap()),
    ] {
        std::fs::write(&paths.vault, &bytes).unwrap();
        for pw in ["old", "new"] {
            match open(&paths, pw) {
                Err(VaultError::WrongFactors) => {}
                Err(e) => assert_eq!(e.kind(), ErrorKind::Integrity, "{what} with {pw}: {e:?}"),
                Ok(_) => panic!("{what} opened with {pw} after the restore"),
            }
        }
    }
    std::fs::write(&paths.vault, &restored).unwrap();
    assert!(open(&paths, "new").is_ok());
}

/// What an interrupted backup write left behind (a staging folder holding a full
/// copy, a temp file named after a backup) is removed before backups are written,
/// moved to a new password or deleted, so no stray copy keeps an old password.
#[test]
fn leftovers_of_interrupted_backup_writes_are_removed() {
    let d = tempfile::tempdir().unwrap();
    let (paths, _) = init(d.path());
    add(&paths, "old", "X", 2);
    let b = backups::create(&paths, DAY).unwrap();
    let name = b.file_name().unwrap().to_str().unwrap().to_owned();
    let bytes = std::fs::read(&b).unwrap();
    let stage = paths.backups.join(".passback-backup-stage-0123456789abcdef");
    // Another writer's staging folder (an export written into this folder) is
    // never touched: it may be in use.
    let theirs = paths.backups.join(".passback-stage-0123456789abcdef");
    std::fs::create_dir(&theirs).unwrap();
    std::fs::write(theirs.join("export.pbv"), b"in use").unwrap();
    std::fs::create_dir(&stage).unwrap();
    std::fs::write(stage.join(&name), &bytes).unwrap();
    let temp = paths.backups.join(format!(".{name}.0123456789abcdef.tmp"));
    std::fs::write(&temp, &bytes).unwrap();
    let unrelated = paths.backups.join(".other.0123456789abcdef.tmp");
    std::fs::write(&unrelated, b"x").unwrap();

    let mut v = open(&paths, "old").unwrap();
    v.change_unlock("new", None, KdfParams::MIN, 3).unwrap();
    assert!(v.reprotect_backups().unwrap().is_empty());
    drop(v);
    assert!(!stage.exists() && !temp.exists(), "leftovers removed");
    assert!(unrelated.exists(), "only what backups leave is touched");
    assert!(
        theirs.join("export.pbv").exists(),
        "another writer's staging is left alone"
    );
    // Each remaining copy opens only with the new password.
    for b in backups::list(&paths).unwrap() {
        let h = passback_format::file::peek(&std::fs::read(&b.path).unwrap()).unwrap();
        assert_eq!(
            h.unlock,
            open(&paths, "new").unwrap().account().header().unlock,
            "{}",
            b.name
        );
    }
}

/// A damaged current vault (a flipped byte in its body, or a broken signature) is a
/// reason to restore: only its header has to authenticate, and the current password
/// is kept.
#[test]
fn a_backup_restores_over_a_damaged_vault_keeping_its_password() {
    for what in ["body", "signature"] {
        let d = tempfile::tempdir().unwrap();
        let (paths, _) = init(d.path());
        add(&paths, "old", "Saved", 2);
        let backup = backups::create(&paths, DAY).unwrap();
        let mut v = open(&paths, "old").unwrap();
        v.change_unlock("new", None, KdfParams::MIN, 3).unwrap();
        v.reprotect_backups().unwrap();
        drop(v);
        let mut bytes = std::fs::read(&paths.vault).unwrap();
        let n = bytes.len();
        let at = if what == "body" { n - 4000 } else { n - 10 };
        bytes[at] ^= 1;
        std::fs::write(&paths.vault, &bytes).unwrap();
        assert_eq!(
            open(&paths, "new").err().map(|e| e.kind()),
            Some(ErrorKind::Integrity),
            "{what}"
        );

        let name = backup.file_name().unwrap().to_str().unwrap().to_owned();
        Rewind::prepare_restore(&paths, unlock("new"), &name, 4)
            .unwrap()
            .commit(2 * DAY)
            .unwrap();
        assert_eq!(titles(&open(&paths, "new").unwrap()), ["Saved"], "{what}");
        assert!(
            matches!(open(&paths, "old").err(), Some(VaultError::WrongFactors)),
            "{what}"
        );
    }
}

/// A backup whose header no longer decodes (one damaged magic byte) can't be told
/// apart from this vault's: a password change reports it instead of skipping it,
/// since repairing the byte would give back a copy under the old password, and it
/// can be deleted by the name reported.
#[test]
fn a_backup_with_a_damaged_header_is_reported_and_deletable() {
    let d = tempfile::tempdir().unwrap();
    let (paths, sk) = init(d.path());
    add(&paths, "old", "X", 2);
    let b = backups::create(&paths, DAY).unwrap();
    let name = b.file_name().unwrap().to_str().unwrap().to_owned();
    // Damaged magic (header no longer decodes) or account id (decodes as another
    // account's): both reported, both repairable to an old-password copy.
    let good = std::fs::read(&b).unwrap();
    let id_at = 8 + 2 + 4 + 1;
    let b2 = backups::create(&paths, DAY + 1).unwrap();
    let name2 = b2.file_name().unwrap().to_str().unwrap().to_owned();
    let mut bytes = good.clone();
    bytes[0] ^= 1;
    std::fs::write(&b, &bytes).unwrap();
    let mut bytes2 = std::fs::read(&b2).unwrap();
    bytes2[id_at] ^= 1;
    std::fs::write(&b2, &bytes2).unwrap();

    let mut v = open(&paths, "old").unwrap();
    v.change_unlock("new", None, KdfParams::MIN, 3).unwrap();
    let mut failed = v.reprotect_backups().unwrap();
    failed.sort();
    let mut want = vec![name.clone(), name2.clone()];
    want.sort();
    assert_eq!(failed, want);
    drop(v);
    backups::delete(&paths, &name2).unwrap();
    assert!(!b2.exists());
    // What it hides: repaired, it is a copy under the old password.
    let repaired = good;
    let other = tempfile::tempdir().unwrap();
    let po = Paths::under(other.path(), false);
    std::fs::create_dir_all(po.vault.parent().unwrap()).unwrap();
    std::fs::write(&po.vault, &repaired).unwrap();
    assert!(Vault::open(po, unlock_key("old", &sk)).is_ok());

    backups::delete(&paths, &name).unwrap();
    assert!(!b.exists());
}

/// The public unlock fields (salt, KDF parameters) of a backup are not
/// authenticated by themselves: copied from the new file into an old-password
/// backup, they must not make it look already moved to the new password.
#[test]
fn copied_public_unlock_fields_dont_hide_an_old_password_backup() {
    let d = tempfile::tempdir().unwrap();
    let (paths, _) = init(d.path());
    add(&paths, "old", "X", 2);
    let b = backups::create(&paths, DAY).unwrap();
    let mut v = open(&paths, "old").unwrap();
    v.change_unlock("new", None, KdfParams::MIN, 3).unwrap();
    // Salt (32) and KDF parameters (12) follow magic, version, length, suite, account id.
    let at = 8 + 2 + 4 + 1 + 16;
    let current = std::fs::read(&paths.vault).unwrap();
    let mut bytes = std::fs::read(&b).unwrap();
    bytes[at..at + 44].copy_from_slice(&current[at..at + 44]);
    std::fs::write(&b, &bytes).unwrap();
    assert_eq!(
        v.reprotect_backups().unwrap(),
        [b.file_name().unwrap().to_str().unwrap()],
        "reported, not taken as done"
    );
}

/// A backup opened as a vault (`--vault backups/...`) is a live session: it is not
/// replaced, pruned or deleted under it (that would undo its edits); re-protection
/// reports it as not updated, and handles it once the session is closed.
#[test]
fn a_backup_open_as_a_vault_is_never_changed_under_its_session() {
    let d = tempfile::tempdir().unwrap();
    let (paths, sk) = init(d.path());
    add(&paths, "old", "X", 2);
    let b = backups::create(&paths, DAY).unwrap();
    let name = b.file_name().unwrap().to_str().unwrap().to_owned();
    let other = tempfile::tempdir().unwrap();
    let session_paths = Paths {
        vault: b.clone(),
        ..Paths::under(other.path(), false)
    };
    let session = Vault::open(session_paths, unlock_key("old", &sk)).unwrap().0;

    let mut v = open(&paths, "old").unwrap();
    v.change_unlock("new", None, KdfParams::MIN, 3).unwrap();
    assert_eq!(v.reprotect_backups().unwrap(), std::slice::from_ref(&name));
    drop(v);
    assert!(matches!(backups::delete(&paths, &name), Err(VaultError::Busy)));
    assert!(b.exists());

    drop(session);
    let v = open(&paths, "new").unwrap();
    assert!(v.reprotect_backups().unwrap().is_empty());
    drop(v);
    backups::delete(&paths, &name).unwrap();
    assert!(!b.exists());
    // Its lock file stays: removing it while another process may hold it open would
    // let two sessions take the lock of that name at once.
    let mut lock = b.clone().into_os_string();
    lock.push(".lock");
    assert!(std::path::Path::new(&lock).exists());
}

/// A current vault grown past the size limit (damaged; its header intact) still
/// restores: its header is authenticated from the start of the file, the password
/// is kept, and the damaged file is kept as a backup without being copied.
#[test]
fn a_backup_restores_over_an_oversized_damaged_vault() {
    let d = tempfile::tempdir().unwrap();
    let (paths, _) = init(d.path());
    add(&paths, "old", "Saved", 2);
    let backup = backups::create(&paths, DAY).unwrap();
    let mut v = open(&paths, "old").unwrap();
    v.change_unlock("new", None, KdfParams::MIN, 3).unwrap();
    v.reprotect_backups().unwrap();
    drop(v);
    // Sparse: no gigabyte written.
    let f = std::fs::OpenOptions::new().write(true).open(&paths.vault).unwrap();
    f.set_len(passback_vault::MAX_VAULT_FILE + 1).unwrap();
    drop(f);
    assert_eq!(open(&paths, "new").err().map(|e| e.kind()), Some(ErrorKind::Integrity));

    let name = backup.file_name().unwrap().to_str().unwrap().to_owned();
    assert!(matches!(
        Rewind::prepare_restore(&paths, unlock("old"), &name, 4).err(),
        Some(VaultError::WrongFactors)
    ));
    let saved = Rewind::prepare_restore(&paths, unlock("new"), &name, 4)
        .unwrap()
        .commit(2 * DAY)
        .unwrap()
        .expect("the damaged file is kept");
    assert_eq!(
        std::fs::metadata(&saved).unwrap().len(),
        passback_vault::MAX_VAULT_FILE + 1
    );
    assert_eq!(titles(&open(&paths, "new").unwrap()), ["Saved"]);
}

/// The copy of the vault a restore keeps (hard-linked) counts toward retention like
/// any backup: repeated restores never grow the folder past the policy.
#[test]
fn repeated_restores_stay_within_retention() {
    let d = tempfile::tempdir().unwrap();
    let (paths, _) = init(d.path());
    add(&paths, "old", "X", 2);
    let mut last = None;
    for i in 0..10 {
        last = Some(backups::create(&paths, 10 * DAY + i).unwrap());
    }
    let name = last.unwrap().file_name().unwrap().to_str().unwrap().to_owned();
    for i in 0..3 {
        Rewind::prepare_restore(&paths, unlock("old"), &name, 10 * DAY + 100 + i)
            .unwrap()
            .commit(10 * DAY + 100 + i)
            .unwrap();
    }
    assert_eq!(backups::list(&paths).unwrap().len(), 10);
}

/// The copy of the replaced vault a restore keeps is owner-only even when the vault
/// file itself was not (copied in readable by others): it is then copied into a new
/// owner-only file, never hard-linked with the looser permissions.
#[cfg(unix)]
#[test]
fn the_copy_a_restore_keeps_is_owner_only_whatever_the_vault_was() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let (paths, _) = init(d.path());
    add(&paths, "old", "X", 2);
    let b = backups::create(&paths, DAY).unwrap();
    add(&paths, "old", "Y", 3);
    std::fs::set_permissions(&paths.vault, std::fs::Permissions::from_mode(0o644)).unwrap();
    let current = std::fs::read(&paths.vault).unwrap();
    let saved = Rewind::prepare_restore(&paths, unlock("old"), b.to_str().unwrap(), 4)
        .unwrap()
        .commit(2 * DAY)
        .unwrap()
        .unwrap();
    assert!(passback_harden::fs::is_owner_only(&saved).unwrap());
    assert_eq!(std::fs::read(&saved).unwrap(), current);
    let staging = std::fs::read_dir(&paths.backups)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".passback-backup-stage-")
        })
        .count();
    assert_eq!(staging, 0, "no staging left behind");
}

/// Between preparing and committing a restore (while the user confirms), the vault
/// file is swapped for a symlink to this device's state (Secret Keys): nothing of it
/// may end up in the backups folder, and device state is left as it was.
#[cfg(unix)]
#[test]
fn a_vault_swapped_for_a_link_to_device_state_is_never_copied_into_backups() {
    use std::os::unix::fs::PermissionsExt;
    for loose in [false, true] {
        let d = tempfile::tempdir().unwrap();
        let (paths, _) = init(d.path());
        add(&paths, "old", "X", 2);
        let b = backups::create(&paths, DAY).unwrap();
        if loose {
            std::fs::set_permissions(&paths.vault, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let plan = Rewind::prepare_restore(&paths, unlock("old"), b.to_str().unwrap(), 3).unwrap();
        let device = std::fs::read(&paths.device).unwrap();
        std::fs::remove_file(&paths.vault).unwrap();
        std::os::unix::fs::symlink(&paths.device, &paths.vault).unwrap();
        let _ = plan.commit(2 * DAY);

        let needle = &device[..64];
        let mut stack = vec![paths.backups.clone()];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).unwrap() {
                let p = e.unwrap().path();
                let m = std::fs::symlink_metadata(&p).unwrap();
                if m.is_dir() {
                    stack.push(p);
                } else if m.is_file() {
                    let bytes = std::fs::read(&p).unwrap();
                    assert!(
                        !bytes.windows(needle.len()).any(|w| w == needle),
                        "device state copied into {p:?} (loose {loose})"
                    );
                }
            }
        }
        assert_eq!(std::fs::read(&paths.device).unwrap(), device, "loose {loose}");
    }
}

/// What breaks without it: a restore prepared, then another copy of the same account
/// moves on (or changes the password) while the user confirms; logging the restore
/// refreshes device state and the stale plan overwrites the newer checkpoints.
#[test]
fn a_plan_made_stale_by_another_copy_is_refused_when_logged() {
    let d = tempfile::tempdir().unwrap();
    let (paths, _) = init(d.path());
    add(&paths, "old", "Kept", 2);
    let backup = backups::create(&paths, DAY).unwrap();
    let name = backup.file_name().unwrap().to_str().unwrap().to_owned();
    // A second copy of the vault file, same device.
    let mut copy = paths.clone();
    copy.vault = d.path().join("copy").join("vault.pbv");
    std::fs::create_dir_all(copy.vault.parent().unwrap()).unwrap();
    std::fs::copy(&paths.vault, &copy.vault).unwrap();
    let mut plan = Rewind::prepare_restore(&paths, unlock("old"), &name, 0).unwrap();
    add(&copy, "old", "Newer", 3);
    assert!(matches!(
        plan.audit("backup-restore", "test", "", 4),
        Err(VaultError::Device(passback_vault::device::DeviceError::Stale))
    ));
    drop(plan);
    // The copy's newer state stands.
    assert_eq!(titles(&open(&copy, "old").unwrap()), ["Kept", "Newer"]);
}

/// What breaks without it: `device reset` can't repair the tampered entry it exists
/// for, because logging the reset first needs that entry to verify.
#[test]
fn a_logged_reset_repairs_a_tampered_entry() {
    let d = tempfile::tempdir().unwrap();
    let (paths, sk) = init(d.path());
    add(&paths, "old", "X", 2);
    let text = std::fs::read_to_string(&paths.device).unwrap();
    let mut json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let account = json["accounts"].as_object_mut().unwrap().values_mut().next().unwrap();
    account["mac"] = serde_json::Value::String("00".repeat(32));
    std::fs::write(&paths.device, json.to_string()).unwrap();
    let mut plan = Rewind::prepare_reset(&paths, unlock_key("old", &sk)).unwrap();
    plan.audit("device-reset", "test", "", DAY).unwrap();
    plan.commit(DAY).unwrap();
    let v = open(&paths, "old").unwrap();
    assert_eq!(titles(&v), ["X"]);
    let log = v.audit_log().unwrap();
    assert!(
        log.records
            .iter()
            .any(|r| matches!(&r.record, passback_vault::audit::Logged::Event(e) if e.action == "device-reset"))
    );
}

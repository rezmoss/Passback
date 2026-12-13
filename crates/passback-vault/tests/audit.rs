//! The audit log on a device: appended in order, verified on read, and refused
//! when cut short, edited, deleted or swapped, through the public API with real files.

use std::path::Path;

use passback_crypto::kdf::KdfParams;
use passback_format::audit::CHECKPOINT_EVERY;
use passback_vault::{
    Unlock, Vault, VaultError,
    audit::{self, Logged},
    paths::Paths,
};

fn unlock(pw: &str) -> Unlock<'_> {
    Unlock {
        password: pw,
        key_file: None,
        secret_key: None,
    }
}

fn init(dir: &Path) -> Paths {
    let paths = Paths::under(dir, false);
    drop(Vault::init(paths.clone(), "pw", None, false, KdfParams::MIN, 1).unwrap());
    paths
}

fn open(paths: &Paths) -> Vault {
    let mut v = Vault::open(paths.clone(), unlock("pw")).unwrap().0;
    v.set_client("test");
    v
}

fn actions(v: &Vault) -> Vec<String> {
    v.audit_log()
        .unwrap()
        .records
        .into_iter()
        .map(|r| match r.record {
            Logged::Event(e) => e.action,
            Logged::Failed { .. } => "failed".into(),
        })
        .collect()
}

fn log_file(paths: &Paths, v: &Vault) -> std::path::PathBuf {
    let path = v.audit_log().unwrap().path;
    assert_eq!(
        path,
        audit::log_path(&paths.prepare(false).unwrap(), &account_of(paths))
    );
    path
}

fn account_of(paths: &Paths) -> [u8; 16] {
    *passback_vault::read_header(paths).unwrap().account_id()
}

/// What breaks without it: accesses missing from the log, out of order, or carrying
/// the wrong item; a log nobody can verify.
#[test]
fn events_are_kept_in_order_with_their_details_and_checkpoints_signed() {
    let d = tempfile::tempdir().unwrap();
    let paths = init(d.path());
    let mut v = open(&paths);
    assert!(
        v.audit_log().unwrap().records.is_empty(),
        "a fresh vault has an empty log"
    );
    let vault = v.default_vault().unwrap();
    v.audit("unlock", None, None, "", 10).unwrap();
    v.audit("reveal", Some(vault), Some([9; 16]), "password", 11).unwrap();
    drop(v);
    let mut v = open(&paths);
    v.audit("edit", Some(vault), Some([9; 16]), "", 12).unwrap();
    let log = v.audit_log().unwrap();
    assert_eq!(actions(&v), ["unlock", "reveal", "edit"]);
    let Logged::Event(e) = &log.records[1].record else {
        panic!()
    };
    assert_eq!(
        (e.item, e.detail.as_str(), e.client.as_str(), e.time_ms),
        (Some([9; 16]), "password", "test", 11)
    );
    assert!(log.records.iter().all(|r| r.confirmed), "all under the recorded head");
    assert_eq!(log.checkpoints, 0);
    // Nothing readable in the file.
    let bytes = std::fs::read(&log.path).unwrap();
    assert!(!bytes.windows(8).any(|w| w == b"password" || w == b"reveal\0\0"));
    for i in 3..CHECKPOINT_EVERY {
        v.audit("view", None, None, "", 100 + i).unwrap();
    }
    assert_eq!(
        v.audit_log().unwrap().checkpoints,
        1,
        "a signed checkpoint every {CHECKPOINT_EVERY}"
    );
}

/// What breaks without it: someone removes the last entries (the ones showing what
/// they looked at) and nobody notices.
#[test]
fn a_log_cut_short_edited_or_deleted_is_refused_and_nothing_is_appended() {
    let d = tempfile::tempdir().unwrap();
    let paths = init(d.path());
    let mut v = open(&paths);
    for (i, a) in ["unlock", "reveal", "export"].iter().enumerate() {
        v.audit(a, None, None, "", i as u64).unwrap();
    }
    let path = log_file(&paths, &v);
    let good = std::fs::read(&path).unwrap();
    let device = std::fs::read(&paths.device).unwrap();

    let cut = &good[..good.len() - 10];
    let mut flipped = good.clone();
    flipped[60] ^= 1;
    for (what, bytes) in [
        ("cut", Some(cut.to_vec())),
        ("edited", Some(flipped)),
        ("deleted", None),
    ] {
        match &bytes {
            Some(b) => std::fs::write(&path, b).unwrap(),
            None => std::fs::remove_file(&path).unwrap(),
        }
        let before = std::fs::read(&path).ok();
        assert!(
            matches!(v.audit("view", None, None, "", 9), Err(VaultError::AuditDamaged(_))),
            "{what}: appended"
        );
        assert!(
            matches!(v.audit_log(), Err(VaultError::AuditDamaged(_))),
            "{what}: read"
        );
        assert_eq!(std::fs::read(&path).ok(), before, "{what}: the damaged log was changed");
        assert_eq!(
            std::fs::read(&paths.device).unwrap(),
            device,
            "{what}: device state changed"
        );
    }
    // Whole records cut off the end are caught by the head in device state.
    std::fs::write(&path, &good[..good.len() - (good.len() - 40) / 3]).unwrap();
    assert!(matches!(v.audit_log(), Err(VaultError::AuditDamaged(_))));

    // `reset` sets the damaged file aside (kept, not deleted) and logging starts over.
    let kept = audit::reset(&mut v, 50).unwrap().expect("the damaged log is kept");
    assert!(kept.exists());
    v.audit("unlock", None, None, "", 51).unwrap();
    assert_eq!(actions(&v), ["unlock"]);
}

/// What breaks without it: another account's or device's log, or an old copy of
/// this one, passes as this device's history.
#[test]
fn a_swapped_or_older_log_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let paths = init(d.path());
    let mut v = open(&paths);
    v.audit("unlock", None, None, "", 1).unwrap();
    let path = log_file(&paths, &v);
    let older = std::fs::read(&path).unwrap();
    v.audit("reveal", None, None, "", 2).unwrap();
    std::fs::write(&path, &older).unwrap();
    assert!(matches!(v.audit_log(), Err(VaultError::AuditDamaged(_))), "older copy");

    let e = tempfile::tempdir().unwrap();
    let other = init(e.path());
    let mut w = open(&other);
    w.audit("unlock", None, None, "", 1).unwrap();
    std::fs::copy(log_file(&other, &w), &path).unwrap();
    assert!(
        matches!(v.audit_log(), Err(VaultError::AuditDamaged(_))),
        "another account's log"
    );
}

/// What breaks without it: guessing passwords leaves no trace, or a failed attempt can
/// be removed later without breaking anything.
#[test]
fn failed_unlocks_are_chained_and_confirmed_by_the_next_unlock() {
    let d = tempfile::tempdir().unwrap();
    let paths = init(d.path());
    let mut v = open(&paths);
    v.audit("unlock", None, None, "", 1).unwrap();
    drop(v);
    assert!(matches!(
        Vault::open(paths.clone(), unlock("wrong")),
        Err(VaultError::WrongFactors)
    ));
    audit::record_failed_unlock(&paths, "cli", 2).unwrap();
    let mut v = open(&paths);
    let log = v.audit_log().unwrap();
    assert_eq!(actions(&v), ["unlock", "failed"]);
    assert!(!log.records[1].confirmed, "not covered by a head yet");
    v.audit("unlock", None, None, "", 3).unwrap();
    let log = v.audit_log().unwrap();
    assert!(log.records.iter().all(|r| r.confirmed));
    // Taking the failed attempt out now breaks the chain.
    let path = log.path.clone();
    let bytes = std::fs::read(&path).unwrap();
    let p = passback_format::audit::parse(&bytes).unwrap();
    let (start, end) = (p.records[0].1 as usize, p.records[1].1 as usize);
    let mut without = bytes[..start].to_vec();
    without.extend_from_slice(&bytes[end..]);
    std::fs::write(&path, without).unwrap();
    assert!(matches!(v.audit_log(), Err(VaultError::AuditDamaged(_))));
}

/// What breaks without it: a crash after appending but before recording the head
/// makes the log unusable, or two copies of the vault on one device fork the log.
#[test]
fn records_past_the_head_are_carried_on_and_copies_share_one_chain() {
    let d = tempfile::tempdir().unwrap();
    let paths = init(d.path());
    let mut v = open(&paths);
    v.audit("unlock", None, None, "", 1).unwrap();
    let device = std::fs::read(&paths.device).unwrap();
    v.audit("reveal", None, None, "", 2).unwrap();
    // As if the process died before saving the head of "reveal".
    std::fs::write(&paths.device, &device).unwrap();
    drop(v);
    let mut v = open(&paths);
    let log = v.audit_log().unwrap();
    assert_eq!(actions(&v), ["unlock", "reveal"]);
    assert!(log.records[0].confirmed && !log.records[1].confirmed);
    v.audit("view", None, None, "", 3).unwrap();
    assert!(v.audit_log().unwrap().records.iter().all(|r| r.confirmed));
    drop(v);

    // A second copy of the same vault file on this device writes to the same log.
    let copy_dir = d.path().join("copy");
    std::fs::create_dir(&copy_dir).unwrap();
    let copy = Paths {
        vault: copy_dir.join("vault.pbv"),
        ..paths.clone()
    };
    std::fs::copy(&paths.vault, &copy.vault).unwrap();
    let mut c = Vault::open(copy.clone(), unlock("pw")).unwrap().0;
    c.audit("export", None, None, "", 4).unwrap();
    drop(c);
    let v = open(&paths);
    assert_eq!(actions(&v), ["unlock", "reveal", "view", "export"]);
}

/// What breaks without it: a log grown past the size that can be read back stops
/// every access for good, because `reset` reads it first and fails too.
#[test]
fn a_log_over_the_size_limit_stops_access_until_reset() {
    let d = tempfile::tempdir().unwrap();
    let paths = init(d.path());
    let mut v = open(&paths);
    v.audit("unlock", None, None, "", 1).unwrap();
    let path = log_file(&paths, &v);
    // Sparse: no gigabyte is written.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(audit::MAX_AUDIT_FILE + 1)
        .unwrap();
    assert!(matches!(v.check_audit(), Err(VaultError::AuditDamaged(_))));
    assert!(matches!(
        v.audit("view", None, None, "", 2),
        Err(VaultError::AuditDamaged(_))
    ));
    let kept = audit::reset(&mut v, 3).unwrap().expect("the full log is kept");
    assert_eq!(std::fs::metadata(&kept).unwrap().len(), audit::MAX_AUDIT_FILE + 1);
    v.check_audit().unwrap();
    v.audit("unlock", None, None, "", 4).unwrap();
    assert_eq!(actions(&v), ["unlock"]);
}

/// What breaks without it: a damaged signed checkpoint before the recorded head goes
/// unnoticed by every access (only `audit show` fails), so a daemon keeps serving
/// secrets against a log nobody can verify.
#[test]
fn a_damaged_checkpoint_stops_access() {
    let d = tempfile::tempdir().unwrap();
    let paths = init(d.path());
    let mut v = open(&paths);
    // Exactly one checkpoint, written last.
    while v.audit_log().unwrap().checkpoints == 0 {
        v.audit("view", None, None, "", 1).unwrap();
    }
    let path = log_file(&paths, &v);
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    assert!(matches!(v.check_audit(), Err(VaultError::AuditDamaged(_))));
    assert!(matches!(
        v.audit("view", None, None, "", 2),
        Err(VaultError::AuditDamaged(_))
    ));
}

/// What breaks without it: reading the log while another copy of the vault appends
/// to it reports a healthy log as damaged. (The race window is small: this run doesn't
/// reliably hit it without the lock; it guards against the lock causing a deadlock or
/// a refusal.)
#[test]
fn reading_the_log_while_another_copy_appends_never_sees_damage() {
    let d = tempfile::tempdir().unwrap();
    let paths = init(d.path());
    let mut copy = paths.clone();
    copy.vault = d.path().join("copy").join("vault.pbv");
    std::fs::create_dir_all(copy.vault.parent().unwrap()).unwrap();
    std::fs::copy(&paths.vault, &copy.vault).unwrap();
    let reader = open(&paths);
    let mut writer = open(&copy);
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop = done.clone();
    let t = std::thread::spawn(move || {
        for i in 0..300 {
            writer.audit("view", None, None, "", i).unwrap();
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    while !done.load(std::sync::atomic::Ordering::SeqCst) {
        reader.audit_log().unwrap();
    }
    t.join().unwrap();
}

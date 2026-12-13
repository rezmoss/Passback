//! Backups of the vault file (R047), restoring one, and resetting this device's
//! checkpoints.
//!
//! A backup is a byte-for-byte copy of the vault file, so it is encrypted and signed
//! like the vault itself. Backups live next to the vault in `backups/`, named
//! `<vault file stem>.<UTC time>.pbv`; only files of that form for the same account
//! are listed, kept or pruned. After a session that changed the vault, a copy is
//! made, then old copies are pruned: the newest [`KEEP_LAST`] are kept, plus the
//! newest of each of the last [`KEEP_DAYS`] days.
//!
//! Restoring moves the vault back to an older state, which rollback protection
//! exists to refuse, so it is explicit and two-step: [`Rewind::prepare_restore`]
//! shows what changes, [`Rewind::commit`] does it. The current vault is copied to
//! the backups first, the checkpoints are rewound, then the file is replaced. The
//! restored file keeps the current password and KDF parameters (only the contents
//! come from the backup), so a restore never brings back a password changed since.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use passback_crypto::keys::Id;
use passback_format::{
    FormatError,
    account::Account,
    commit::Checkpoint,
    file::{Header, VaultFile, peek},
};

use crate::{
    MAX_VAULT_FILE, Result, Unlock, Vault, VaultError,
    device::{AccountState, DeviceState},
    fsutil,
    paths::Paths,
};

/// Backups always kept, newest first.
pub const KEEP_LAST: usize = 10;
/// Days for which the newest backup of each day is kept too.
pub const KEEP_DAYS: u64 = 30;

const DAY_MS: u64 = 86_400_000;

/// One backup file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupInfo {
    /// Its file name (what `backup restore` takes).
    pub name: String,
    /// Full path.
    pub path: PathBuf,
    /// When it was made (from its name), ms since the epoch.
    pub time_ms: u64,
    /// Size in bytes.
    pub size: u64,
    /// Number told apart backups made at the same millisecond (0, 1, ...).
    seq: u32,
}

/// `(days since 1970-01-01, ms of the day)` -> `YYYYMMDD-HHMMSS-mmm`.
fn stamp(ms: u64) -> String {
    let (days, rem) = ((ms / DAY_MS) as i64, ms % DAY_MS);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let secs = rem / 1000;
    format!(
        "{y:04}{m:02}{d:02}-{:02}{:02}{:02}-{:03}",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60,
        rem % 1000
    )
}

/// Inverse of [`stamp`] with its optional `-N` suffix: `(time, N)`; `None` for
/// anything else.
fn parse_stamp(s: &str) -> Option<(u64, u32)> {
    let core = s.get(..19)?;
    let rest = &s[19..];
    let seq = match rest.strip_prefix('-') {
        None if rest.is_empty() => 0,
        Some(n) if !n.is_empty() && !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit()) => n.parse().ok()?,
        _ => return None,
    };
    let b = core.as_bytes();
    if b[8] != b'-' || b[15] != b'-' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = core.get(r)?;
        t.bytes().all(|c| c.is_ascii_digit()).then(|| t.parse().ok())?
    };
    let (y, m, d) = (num(0..4)?, num(4..6)?, num(6..8)?);
    let (hh, mm, ss, ms) = (num(9..11)?, num(11..13)?, num(13..15)?, num(16..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    // Days from civil (inverse of the conversion in `stamp`).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let ms_total = days * DAY_MS as i64 + ((hh * 60 + mm) * 60 + ss) * 1000 + ms;
    let out = u64::try_from(ms_total).ok()?;
    (stamp(out) == core).then_some((out, seq))
}

fn stem(paths: &Paths) -> String {
    paths
        .vault
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".into())
}

/// A file's public header; only the start of the file is read.
pub(crate) fn header_of(path: &Path, follow_links: bool) -> Result<Header> {
    Ok(peek(&prefix_of(path, follow_links)?)?)
}

/// The start of a file holding its magic, format version, header and header MAC
/// (enough to read or authenticate the header), however large the file is.
fn prefix_of(path: &Path, follow_links: bool) -> Result<Vec<u8>> {
    const PREFIX: u64 = 8 + 2 + 4 + 64 * 1024 + 32;
    let f = passback_harden::fs::open_read(path, follow_links)?;
    let mut buf = Vec::new();
    f.take(PREFIX).read_to_end(&mut buf)?;
    Ok(buf)
}

/// The account a file belongs to, from its public header: `Ok(None)` if it isn't a
/// vault file, `Err` if it can't be read at all (so it can't be told apart).
fn account_of(path: &Path) -> std::io::Result<Option<Id>> {
    match header_of(path, false) {
        Ok(h) => Ok(Some(*h.account_id())),
        Err(VaultError::Io(e)) => Err(e),
        Err(_) => Ok(None),
    }
}

/// Backups of the vault at `paths` for `account`, newest first.
pub(crate) fn list_for(paths: &Paths, account: &Id) -> Result<Vec<BackupInfo>> {
    list_any(paths, Some(account))
}

/// Backups of the vault at `paths`, newest first: only `account`'s, or (`None`, when
/// there is no vault file to tell the account) any account's.
fn list_any(paths: &Paths, account: Option<&Id>) -> Result<Vec<BackupInfo>> {
    Ok(scan(paths, account)?.0)
}

/// [`list_any`], plus the names of regular files named like backups of this vault
/// whose header can't be read or decoded, so whose account can't be told (they may
/// be this vault's, damaged).
fn scan(paths: &Paths, account: Option<&Id>) -> Result<(Vec<BackupInfo>, Vec<String>)> {
    let prefix = format!("{}.", stem(paths));
    let entries = match std::fs::read_dir(&paths.backups) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((vec![], vec![])),
        Err(e) => return Err(e.into()),
    };
    let mut out = Vec::new();
    let mut unreadable = Vec::new();
    for e in entries {
        let e = e?;
        let Ok(name) = e.file_name().into_string() else {
            continue;
        };
        let Some((time_ms, seq)) = name
            .strip_prefix(&prefix)
            .and_then(|r| r.strip_suffix(".pbv"))
            .and_then(parse_stamp)
        else {
            continue;
        };
        let path = e.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => {
                unreadable.push(name);
                continue;
            }
        };
        if !meta.is_file() {
            continue;
        }
        // A header that can't be read or decoded can't be told apart from this
        // vault's (one damaged byte may be all that hides an old-password copy).
        let theirs = match account_of(&path) {
            Ok(Some(a)) => a,
            Ok(None) | Err(_) => {
                unreadable.push(name);
                continue;
            }
        };
        // Named like this vault's backup but another account's: its account id isn't
        // authenticated (one damaged byte may be all that hides an old-password copy
        // of this vault), so it is reported like an unreadable one, never ignored.
        if account.is_some_and(|a| &theirs != a) {
            unreadable.push(name);
            continue;
        }
        out.push(BackupInfo {
            name,
            path,
            time_ms,
            size: meta.len(),
            seq,
        });
    }
    out.sort_by_key(|b| std::cmp::Reverse((b.time_ms, b.seq)));
    unreadable.sort();
    Ok((out, unreadable))
}

/// The backups [`prune`] removes from `list` (newest first) at `now_ms`.
fn to_prune(list: &[BackupInfo], now_ms: u64, keep: &Path) -> Vec<PathBuf> {
    let today = now_ms / DAY_MS;
    let mut days = BTreeSet::new();
    let mut out = Vec::new();
    for (i, b) in list.iter().enumerate() {
        let day = b.time_ms / DAY_MS;
        let recent_day = today.saturating_sub(day) < KEEP_DAYS && days.insert(day);
        if i < KEEP_LAST || recent_day || b.path == keep {
            continue;
        }
        out.push(b.path.clone());
    }
    out
}

/// Take the vault lock of the file at `path` (a backup can be opened as a vault with
/// `--vault`, which holds that lock) without waiting: `None` if a session holds it.
/// Never changing or removing a backup under a live session keeps its edits.
fn lock_of_file(path: &Path) -> Result<Option<File>> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let f = passback_harden::fs::open_lock_private(Path::new(&name))?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Prefix of the staging folders backup writes use (other writers, e.g. an export
/// written into this folder, use their own, which cleanup never touches).
const STAGE_PREFIX: &str = ".passback-backup-stage-";

/// Remove what an interrupted backup write left in the backups folder: staging
/// folders of backup writes (`.passback-backup-stage-*`, holding a full copy) and
/// temp files of `write_atomic` (`.<name>.<hex>.tmp`) named after a backup of this
/// vault. Such a copy could keep a password changed since. Only regular files and
/// those folders are removed, never anything a symlink points to. The caller holds
/// the folder lock ([`folder_lock`]), which every writer of the folder holds, so
/// none is in use.
fn clean_leftovers(paths: &Paths) -> Result<()> {
    let entries = match std::fs::read_dir(&paths.backups) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let prefix = format!("{}.", stem(paths));
    let backup_name = |n: &str| {
        n.strip_prefix(&prefix)
            .and_then(|r| r.strip_suffix(".pbv"))
            .and_then(parse_stamp)
            .is_some()
    };
    let mut removed = false;
    for e in entries {
        let e = e?;
        let name = e.file_name();
        let path = e.path();
        let meta = std::fs::symlink_metadata(&path)?;
        let text = name.to_string_lossy();
        if meta.is_dir() && text.starts_with(STAGE_PREFIX) {
            for inner in std::fs::read_dir(&path)? {
                let inner = inner?.path();
                if !std::fs::symlink_metadata(&inner)?.is_dir() {
                    std::fs::remove_file(&inner)?;
                }
            }
            std::fs::remove_dir(&path)?;
            removed = true;
        } else if meta.is_file()
            && let Some(base) = fsutil::temp_base(&name)
                .and_then(|b| b.into_string().ok())
                .filter(|b| backup_name(b))
        {
            // Also what a session that opened that backup as a vault writes: only
            // while nobody holds that backup's lock.
            if let Some(_held) = lock_of_file(&paths.backups.join(base))? {
                std::fs::remove_file(&path)?;
                removed = true;
            }
        }
    }
    if removed {
        fsutil::sync_dir(&paths.backups)?;
    }
    Ok(())
}

/// Name of the lock every writer of the backups folder holds (in the folder). Vault
/// files in one directory share the folder but not their vault locks, so writing,
/// re-protecting, cleaning up and deleting backups take this one too.
const FOLDER_LOCK: &str = ".backups.lock";

/// Longest wait for another backup writer (writes are short; this only bounds a
/// stuck or hostile holder).
const FOLDER_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Take the backups folder's lock, creating the folder owner-only if needed. Waits
/// for another writer at most [`FOLDER_LOCK_WAIT`] (then `Busy`), and refuses a lock
/// file that is the vault's own lock under another name (a hard link planted in a
/// folder the storage provider may control): its holder is this very process.
fn folder_lock(paths: &Paths) -> Result<File> {
    fsutil::create_private_dir(&paths.backups)?;
    let path = paths.backups.join(FOLDER_LOCK);
    let f = passback_harden::fs::open_lock_private(&path)?;
    let mut vault_lock = paths.vault.clone().into_os_string();
    vault_lock.push(".lock");
    if fsutil::same_file(&path, Path::new(&vault_lock)) {
        return Err(VaultError::BadPaths(
            "the backups folder's lock file is the vault's own lock",
        ));
    }
    let start = std::time::Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < FOLDER_LOCK_WAIT => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(std::fs::TryLockError::WouldBlock) => return Err(VaultError::Busy),
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
    }
}

/// Copy the vault file (as on disk) into the backups, then prune. The caller holds
/// the vault lock.
fn copy_now(paths: &Paths, account: &Id, now_ms: u64) -> Result<PathBuf> {
    let _folder = folder_lock(paths)?;
    clean_leftovers(paths)?;
    let bytes = match fsutil::read_bounded(&paths.vault, MAX_VAULT_FILE)? {
        Some(b) => b,
        None => return Err(VaultError::NotInitialized(paths.vault.clone())),
    };
    if peek(&bytes)?.account_id() != account {
        return Err(VaultError::Integrity(FormatError::OtherAccount));
    }
    fsutil::create_private_dir(&paths.backups)?;
    let base = format!("{}.{}", stem(paths), stamp(now_ms));
    let mut n = 0u32;
    let path = loop {
        let name = if n == 0 {
            format!("{base}.pbv")
        } else {
            format!("{base}-{n}.pbv")
        };
        let p = paths.backups.join(name);
        match passback_harden::fs::write_new_private_staged(&p, &bytes, STAGE_PREFIX) {
            Ok(()) => break p,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 1000 => n += 1,
            Err(e) => return Err(e.into()),
        }
    };
    fsutil::sync_dir(&paths.backups)?;
    prune(paths, account, now_ms, &path)?;
    Ok(path)
}

/// Remove the backups the retention policy no longer keeps (never `keep`, the one
/// just made). The caller holds the folder lock. A backup's lock file is never
/// removed: a process may hold it open, and a new lock file at that name would let
/// two sessions take "the" lock at once.
fn prune(paths: &Paths, account: &Id, now_ms: u64, keep: &Path) -> Result<()> {
    for old in to_prune(&list_for(paths, account)?, now_ms, keep) {
        // One opened as a vault right now is kept (pruned next time).
        if let Some(_held) = lock_of_file(&old)? {
            std::fs::remove_file(&old)?;
        }
    }
    Ok(())
}

/// Save the vault file about to be replaced by a restore into the backups, without
/// reading it into memory (a damaged file of any size is kept as it is): a hard link
/// when the file is owner-only (no copy; the restore then gives the vault's name a
/// new file), otherwise a copy streamed into a new owner-only file, so the backup
/// never inherits looser permissions. The caller holds the vault lock and has
/// authenticated the file's header.
fn keep_current(paths: &Paths, account: &Id, now_ms: u64) -> Result<PathBuf> {
    let _folder = folder_lock(paths)?;
    clean_leftovers(paths)?;
    let private = passback_harden::fs::is_owner_only(&paths.vault).unwrap_or(false);
    let base = format!("{}.{}", stem(paths), stamp(now_ms));
    let mut n = 0u32;
    let p = loop {
        let name = if n == 0 {
            format!("{base}.pbv")
        } else {
            format!("{base}-{n}.pbv")
        };
        let p = paths.backups.join(name);
        let made = if private {
            std::fs::hard_link(&paths.vault, &p).or_else(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => Err(e),
                _ => stream_private(&paths.vault, &p, account),
            })
        } else {
            stream_private(&paths.vault, &p, account)
        };
        match made {
            Ok(()) => break p,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 1000 => n += 1,
            Err(e) => return Err(e.into()),
        }
    };
    fsutil::sync_dir(&paths.backups)?;
    prune(paths, account, now_ms, &p)?;
    Ok(p)
}

/// Copy `src` to a new owner-only file `dst` (never replacing anything), streamed:
/// written in a backup staging folder (see [`clean_leftovers`]), checked owner-only,
/// synced, then linked into place. `src` is opened without following a symlink or
/// reparse point (regular files only), and must be a vault file of `account`, checked
/// through that same handle: whatever was swapped in at the vault's name since its
/// header was authenticated (say, a link to device state) is never copied.
fn stream_private(src: &Path, dst: &Path, account: &Id) -> std::io::Result<()> {
    use std::io::{Seek, Write};
    let mut from = passback_harden::fs::open_read(src, false)?;
    {
        const PREFIX: u64 = 8 + 2 + 4 + 64 * 1024;
        let mut head = Vec::new();
        (&mut from).take(PREFIX).read_to_end(&mut head)?;
        if peek(&head).ok().as_ref().map(|h| *h.account_id()) != Some(*account) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the vault file changed: not this vault's any more",
            ));
        }
        from.rewind()?;
    }
    if std::fs::symlink_metadata(dst).is_ok() {
        return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
    }
    let dir = dst.parent().unwrap_or(Path::new("."));
    let rand: [u8; 8] = passback_crypto::rand::array().map_err(std::io::Error::other)?;
    let stage = dir.join(format!("{STAGE_PREFIX}{}", hex::encode(rand)));
    passback_harden::fs::create_dir_private(&stage)?;
    let staged = stage.join(dst.file_name().unwrap_or_default());
    let r = (|| {
        let mut out = passback_harden::fs::create_file_private(&staged)?;
        if !passback_harden::fs::is_owner_only(&staged)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "can't be made owner-only here",
            ));
        }
        std::io::copy(&mut from, &mut out)?;
        out.flush()?;
        out.sync_all()?;
        drop(out);
        std::fs::hard_link(&staged, dst)
    })();
    let _ = std::fs::remove_file(&staged);
    let _ = std::fs::remove_dir(&stage);
    r
}

/// The backup named `name` (as listed), or `None`.
fn find(paths: &Paths, account: Option<&Id>, name: &str) -> Result<Option<BackupInfo>> {
    Ok(list_any(paths, account)?.into_iter().find(|b| b.name == name))
}

/// Backups of the vault at `paths` (newest first). Needs no unlock: only public
/// headers are read, to list nothing but this account's.
pub fn list(paths: &Paths) -> Result<Vec<BackupInfo>> {
    let paths = paths.prepare(false)?;
    let bytes = fsutil::read_bounded(&paths.vault, MAX_VAULT_FILE)?
        .ok_or_else(|| VaultError::NotInitialized(paths.vault.clone()))?;
    list_for(&paths, peek(&bytes)?.account_id())
}

/// Back up the vault at `paths` now, without unlocking it (the copy is encrypted
/// and signed as it is). Takes the vault lock, so it never copies a file midway
/// through a write.
pub fn create(paths: &Paths, now_ms: u64) -> Result<PathBuf> {
    let paths = paths.prepare(false)?;
    let _lock = crate::lock(&paths)?;
    let bytes = fsutil::read_bounded(&paths.vault, MAX_VAULT_FILE)?
        .ok_or_else(|| VaultError::NotInitialized(paths.vault.clone()))?;
    let account = *peek(&bytes)?.account_id();
    drop(bytes);
    copy_now(&paths, &account, now_ms)
}

/// Delete the backup named `name` (as listed). Takes the vault lock.
pub fn delete(paths: &Paths, name: &str) -> Result<()> {
    let paths = paths.prepare(false)?;
    let _lock = crate::lock(&paths)?;
    let bytes = fsutil::read_bounded(&paths.vault, MAX_VAULT_FILE)?
        .ok_or_else(|| VaultError::NotInitialized(paths.vault.clone()))?;
    let _folder = folder_lock(&paths)?;
    clean_leftovers(&paths)?;
    // This vault's backups, and files named like them that can't be read (reported
    // by a password change as possibly under the old password: they must be
    // deletable by the name given there).
    let (list, unreadable) = scan(&paths, Some(peek(&bytes)?.account_id()))?;
    let path = match list.into_iter().find(|b| b.name == name) {
        Some(b) => b.path,
        None if unreadable.iter().any(|n| n == name) => paths.backups.join(name),
        None => return Err(VaultError::NoSuchBackup),
    };
    let Some(_held) = lock_of_file(&path)? else {
        return Err(VaultError::Busy);
    };
    std::fs::remove_file(&path)?;
    fsutil::sync_dir(&paths.backups)?;
    Ok(())
}

impl Vault {
    /// True if this session changed the vault file (it should be backed up).
    pub fn changed(&self) -> bool {
        self.wrote
    }

    /// Copy the vault file as saved now into the backups, then prune old ones.
    /// Returns the new backup's path.
    pub fn backup(&mut self, now_ms: u64) -> Result<PathBuf> {
        self.usable()?;
        let p = copy_now(&self.paths, self.account().account_id(), now_ms)?;
        self.wrote = false;
        Ok(p)
    }

    /// This vault's backups, newest first.
    pub fn backups(&self) -> Result<Vec<BackupInfo>> {
        list_for(&self.paths, self.account().account_id())
    }

    /// Give every backup this account's current header (after a password change or
    /// KDF upgrade), so none of them still opens with the old password. Each is
    /// verified first (so nothing unverified is ever re-signed) and replaced
    /// atomically. Returns the names of the backups that could not be updated
    /// (unreadable, or failing verification); they are left as they were. Fails as a
    /// whole only if the backups folder can't be listed.
    pub fn reprotect_backups(&self) -> Result<Vec<String>> {
        self.usable()?;
        let _folder = folder_lock(&self.paths)?;
        clean_leftovers(&self.paths)?;
        // Files named like this vault's backups that can't even be read may still be
        // under the old password: reported, never silently skipped.
        let (list, mut failed) = scan(&self.paths, Some(self.account().account_id()))?;
        for b in list {
            let ok = (|| -> Result<()> {
                // Opened as a vault by a session right now: replacing it would undo
                // that session's edits. Reported as not updated.
                let Some(_held) = lock_of_file(&b.path)? else {
                    return Err(VaultError::Busy);
                };
                let bytes = fsutil::read_bounded_no_link(&b.path, MAX_VAULT_FILE)?.ok_or(VaultError::NoSuchBackup)?;
                // Always authenticated and verified first: public header fields copied
                // from the new file must not make an old-password copy look done.
                let mut file = VaultFile::unlock_with(&bytes, self.account())?
                    .verify(&BTreeMap::new())?
                    .file;
                if file.header() == self.account().header() {
                    return Ok(());
                }
                file.protect_like(self.account())?;
                fsutil::write_atomic(&b.path, &file.to_bytes()?)?;
                Ok(())
            })();
            if ok.is_err() {
                failed.push(b.name);
            }
        }
        Ok(failed)
    }
}

/// One vault's state before and after a restore or device reset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultChange {
    /// Vault id.
    pub vault: Id,
    /// Version this device has seen (its checkpoint), if any.
    pub seen: Option<u64>,
    /// Version after the change; `None` if the vault is not in the restored file.
    pub after: Option<u64>,
}

/// A restore or device reset, prepared and not yet done. Holds the vault lock.
pub struct Rewind {
    paths: Paths,
    _lock: File,
    device: DeviceState,
    file: VaultFile,
    secret_key: Option<passback_crypto::secret_key::SecretKey>,
    /// Restore: the file to write, and whether there is a current file to back up.
    restore: Option<bool>,
    /// A reset's audit event, logged once the entry it repairs is replaced.
    deferred: Option<passback_format::audit::Event>,
    /// This device's verified checkpoints before (empty if none or damaged).
    seen: BTreeMap<Id, Checkpoint>,
    changes: Vec<VaultChange>,
}

impl Rewind {
    /// Prepare restoring the backup named `backup` (as listed by `backup list`), or a
    /// copy of this vault's file anywhere if `backup` is a path to one.
    ///
    /// `unlock` must open the **current** vault; its password stays. If the vault
    /// file is gone, it must open the backup instead. The backup has to be this
    /// account's and pass full verification (except checkpoints: it is older on
    /// purpose).
    ///
    /// The restored contents get one new signed commit on top (the first vault's
    /// metadata record rewritten unchanged, at `now_ms`), so the backup file itself,
    /// and any other copy of that state under an older password, is behind the new
    /// checkpoints: replaying one is refused as a rollback.
    pub fn prepare_restore(paths: &Paths, unlock: Unlock<'_>, backup: &str, now_ms: u64) -> Result<Self> {
        let paths = paths.prepare(true)?;
        let lock = crate::lock(&paths)?;
        let device = DeviceState::load(paths.device.clone())?;
        // A current file over the size limit (damaged) still restores: only its
        // header is read and authenticated then; its body is never trusted anyway.
        let (current, oversized) = match fsutil::read_bounded(&paths.vault, MAX_VAULT_FILE) {
            Ok(c) => (c, false),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                (Some(zeroize::Zeroizing::new(prefix_of(&paths.vault, true)?)), true)
            }
            Err(e) => return Err(e.into()),
        };

        let backup_bytes = {
            let account = match &current {
                Some(c) => Some(*peek(c)?.account_id()),
                None => None,
            };
            let named = find(&paths, account.as_ref(), backup)?;
            let path = named.map_or_else(|| PathBuf::from(backup), |b| b.path);
            fsutil::read_bounded_no_link(&path, MAX_VAULT_FILE)
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::InvalidData => VaultError::Integrity(FormatError::Limit("backup too large")),
                    _ => e.into(),
                })?
                .ok_or(VaultError::NoSuchBackup)?
        };

        // The account comes from the current file's header (its password is the one
        // kept; a damaged body or signature is a reason to restore, so only the header
        // must authenticate), or from the backup when there is no current file.
        let (account, sk, current_file): (Account, _, Option<VaultFile>) = match &current {
            Some(c) => {
                let (account, sk) = crate::unlock_header(c, unlock, &device)?;
                // Its verified state, if the whole file verifies.
                let file = if oversized {
                    Err(FormatError::Limit("vault file too large"))
                } else {
                    VaultFile::unlock_with(c, &account)
                }
                .and_then(|u| u.verify(&BTreeMap::new()))
                .ok()
                .map(|o| o.file);
                (account, sk, file)
            }
            None => {
                let (unlocked, sk, _) = crate::unlock_file(&backup_bytes, unlock, &device)?;
                (unlocked.account().duplicate()?, sk, None)
            }
        };
        let mut file = VaultFile::unlock_with(&backup_bytes, &account)?
            .verify(&BTreeMap::new())?
            .file;
        file.protect_like(&account)?;
        // HOTP codes shown since the backup was made must not come back.
        if let Some(cur) = &current_file {
            crate::hotpcounters::carry_counters(
                &mut file,
                &crate::hotpcounters::floor_of(cur),
                device.device_id(),
                now_ms,
            )?;
        }
        let first = *file.vaults().first().ok_or(VaultError::NoSuchVault)?.id();
        let meta = match file.get(&first, &crate::items::META_ITEM)? {
            Some(b) => b,
            None => zeroize::Zeroizing::new(br#"{"v":1}"#.to_vec()),
        };
        file.put(&first, &crate::items::META_ITEM, &meta, device.device_id(), now_ms)?;

        // The checkpoints the current file passes: after an earlier restore stopped
        // once its file was written, that is the pending set, which must not be lost.
        let entry = device
            .account(account.account_id(), account.account_key())
            .ok()
            .flatten();
        let seen = entry.map(|e| {
            let passes = |cps: &BTreeMap<Id, Checkpoint>| {
                current_file.as_ref().is_some_and(|f| {
                    passback_format::file::check_checkpoints(f.vaults().iter().map(|v| v.state()), cps).is_ok()
                })
            };
            match e.pending {
                Some(p) if !passes(&e.checkpoints) && passes(&p) => p,
                _ => e.checkpoints,
            }
        });
        let changes = changes(seen.as_ref(), &file.checkpoints());
        Ok(Self {
            paths,
            _lock: lock,
            device,
            file,
            secret_key: sk,
            restore: Some(current.is_some()),
            deferred: None,
            seen: seen.unwrap_or_default(),
            changes,
        })
    }

    /// Prepare trusting the vault file as it is now on this device: its checkpoints
    /// are replaced by the file's current state. For when the vault was restored on
    /// purpose elsewhere (this device then reports a rollback or fork), or this
    /// device's state for it was damaged. The file must pass every other check.
    pub fn prepare_reset(paths: &Paths, unlock: Unlock<'_>) -> Result<Self> {
        let paths = paths.prepare(false)?;
        let lock = crate::lock(&paths)?;
        let device = DeviceState::load(paths.device.clone())?;
        let bytes = fsutil::read_bounded(&paths.vault, MAX_VAULT_FILE)?
            .ok_or_else(|| VaultError::NotInitialized(paths.vault.clone()))?;
        let (unlocked, sk, _) = crate::unlock_file(&bytes, unlock, &device)?;
        let seen = device
            .account(unlocked.account().account_id(), unlocked.account().account_key())
            .ok()
            .flatten();
        let file = unlocked.verify(&BTreeMap::new())?.file;
        let seen = seen.map(|s| s.checkpoints);
        let changes = changes(seen.as_ref(), &file.checkpoints());
        Ok(Self {
            paths,
            _lock: lock,
            device,
            file,
            secret_key: sk,
            restore: None,
            deferred: None,
            seen: seen.unwrap_or_default(),
            changes,
        })
    }

    /// What changes, per vault.
    pub fn changes(&self) -> &[VaultChange] {
        &self.changes
    }

    /// Log what is about to happen in this device's audit log, before [`Rewind::commit`]
    /// (so a refused log stops it before anything changes).
    pub fn audit(&mut self, action: &str, client: &str, detail: &str, now_ms: u64) -> Result<()> {
        let event = passback_format::audit::Event {
            time_ms: now_ms,
            action: action.to_owned(),
            vault: None,
            item: None,
            client: client.to_owned(),
            detail: detail.to_owned(),
        };
        let id = *self.file.account().account_id();
        let fresh = match crate::audit::append(&self.paths, self.file.account(), &event) {
            Ok(d) => d,
            // A reset repairs an entry that no longer verifies (that is what it is for):
            // its audit head can't be trusted either, so the event is logged right after
            // the entry is replaced (see `commit`).
            Err(VaultError::Device(crate::DeviceError::Tampered)) if self.restore.is_none() => {
                self.deferred = Some(event);
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        // Only the audit head may have changed since this plan read the entry: anything
        // else (another copy advanced, or changed the password) makes the plan stale,
        // and it is refused here, not applied over the newer state.
        if !crate::device::same_but_audit(&self.device, &fresh, &id) {
            return Err(crate::DeviceError::Stale.into());
        }
        // Carrying the saved state on keeps the rewind's compare-and-replace against
        // the entry as it is now.
        self.device = fresh;
        Ok(())
    }

    /// Do it. Restore, in this order: the current file is copied to the backups; the
    /// restored state is saved as *pending* next to the current checkpoints (both
    /// files now open); the restored file is written; the pending state becomes the
    /// checkpoints. Stopped anywhere, whichever file is on disk opens (an open of the
    /// restored file finishes the last step), and the restore can be run again.
    /// Reset: the checkpoints are replaced. Returns the copy of the replaced file.
    pub fn commit(mut self, now_ms: u64) -> Result<Option<PathBuf>> {
        let account = self.file.account();
        let (id, ak) = (*account.account_id(), account.account_key());
        let saved = match self.restore {
            Some(true) => Some(keep_current(&self.paths, &id, now_ms)?),
            _ => None,
        };
        let restored = self.file.checkpoints();
        let state = |checkpoints, pending| AccountState {
            secret_key: self.secret_key.as_ref().map(crate::copy_key),
            checkpoints,
            pending,
            audit: None,
        };
        if self.restore.is_some() {
            self.device
                .rewind_account(&id, ak, &state(self.seen.clone(), Some(restored.clone())))?;
            #[cfg(test)]
            if tests::CRASH_BEFORE_WRITE.with(std::cell::Cell::get) {
                return Err(VaultError::SimulatedCrash);
            }
            fsutil::write_atomic(&self.paths.vault, &self.file.to_bytes()?)?;
            #[cfg(test)]
            if tests::CRASH_AFTER_WRITE.with(std::cell::Cell::get) {
                return Err(VaultError::SimulatedCrash);
            }
        }
        self.device.rewind_account(&id, ak, &state(restored, None))?;
        if let Some(event) = self.deferred.take() {
            crate::audit::append(&self.paths, self.file.account(), &event)?;
        }
        Ok(saved)
    }
}

fn changes(seen: Option<&BTreeMap<Id, Checkpoint>>, after: &BTreeMap<Id, Checkpoint>) -> Vec<VaultChange> {
    let mut ids: BTreeSet<Id> = after.keys().copied().collect();
    if let Some(s) = seen {
        ids.extend(s.keys().copied());
    }
    ids.into_iter()
        .map(|vault| VaultChange {
            vault,
            seen: seen.and_then(|s| s.get(&vault)).map(|c| c.seq),
            after: after.get(&vault).map(|c| c.seq),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// Makes [`Rewind::commit`] stop after rewinding the checkpoints, before
        /// writing the restored file (as if the process died there).
        pub(super) static CRASH_BEFORE_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Makes it stop after writing the file, before the pending state becomes the
        /// checkpoints.
        pub(super) static CRASH_AFTER_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// A restore stopped before or after the file write, for a target that is older
    /// than the current file, newer (a later copy of the same history) or on another
    /// history: whichever file is on disk opens without any notice or reset, an open
    /// of the restored file finishes the restore, and the restore can be run again.
    #[test]
    fn a_restore_stopped_at_any_point_leaves_a_vault_that_opens() {
        use crate::item::{Item, ItemType};
        use passback_crypto::{kdf::KdfParams, secret_key::SecretKey};
        let unlock = |sk: Option<&SecretKey>| Unlock {
            password: "pw",
            key_file: None,
            secret_key: sk.map(|k| SecretKey::from_bytes(*k.expose())),
        };
        let titles = |v: &Vault| {
            let mut t: Vec<String> = v.items().unwrap().iter().map(|e| e.item.title.clone()).collect();
            t.sort();
            t
        };
        let add = |paths: &Paths, sk: Option<&SecretKey>, title: &str| {
            let (mut v, _) = Vault::open(paths.clone(), unlock(sk)).unwrap();
            let vault = v.default_vault().unwrap();
            v.add_item(&vault, Item::new(ItemType::Note, title, 2), 2).unwrap();
        };
        // A copy of `paths`' file changed on another device (its own device state).
        let elsewhere = |paths: &Paths, sk: &SecretKey, title: &str, dir: &Path| {
            let other = Paths::under(dir, false);
            crate::fsutil::create_private_dir(other.vault.parent().unwrap()).unwrap();
            std::fs::copy(&paths.vault, &other.vault).unwrap();
            add(&other, Some(sk), title);
            other.vault
        };
        for target in ["older", "newer", "divergent"] {
            for crash in [&CRASH_BEFORE_WRITE, &CRASH_AFTER_WRITE] {
                let d = tempfile::tempdir().unwrap();
                let side = tempfile::tempdir().unwrap();
                let paths = Paths::under(d.path(), false);
                let (v, sk) = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
                let sk = sk.unwrap();
                drop(v);
                add(&paths, None, "Base");
                let (file, want) = match target {
                    "older" => {
                        let b = create(&paths, DAY_MS).unwrap();
                        add(&paths, None, "Later");
                        (b, vec!["Base"])
                    }
                    "newer" => (elsewhere(&paths, &sk, "There", side.path()), vec!["Base", "There"]),
                    _ => {
                        let f = elsewhere(&paths, &sk, "There", side.path());
                        add(&paths, None, "Here");
                        (f, vec!["Base", "There"])
                    }
                };
                let before = titles(&Vault::open(paths.clone(), unlock(None)).unwrap().0);
                let plan = Rewind::prepare_restore(&paths, unlock(None), file.to_str().unwrap(), 3).unwrap();
                crash.with(|c| c.set(true));
                let r = plan.commit(2 * DAY_MS);
                crash.with(|c| c.set(false));
                assert!(matches!(r, Err(VaultError::SimulatedCrash)), "{target}");
                let written = std::ptr::eq(crash, &CRASH_AFTER_WRITE);

                let (v, notices) = Vault::open(paths.clone(), unlock(None))
                    .unwrap_or_else(|e| panic!("{target}, written {written}: {e:?}"));
                assert!(notices.is_empty(), "{target}: {notices:?}");
                let expect: Vec<String> = if written {
                    want.iter().map(|t| t.to_string()).collect()
                } else {
                    before.clone()
                };
                assert_eq!(titles(&v), expect, "{target}");
                drop(v);
                // Opened again: the pending state was settled either way.
                Vault::open(paths.clone(), unlock(None)).unwrap();
                Rewind::prepare_restore(&paths, unlock(None), file.to_str().unwrap(), 4)
                    .unwrap()
                    .commit(3 * DAY_MS)
                    .unwrap();
                assert_eq!(titles(&Vault::open(paths, unlock(None)).unwrap().0), want, "{target}");
            }
        }
    }

    /// A restore stopped after writing its file (pending not yet settled), then
    /// retried and stopped again before the retry's write: the file on disk is still
    /// the first restore's, and it still opens (the retry kept the checkpoints it
    /// passes instead of dropping them).
    #[test]
    fn a_retried_restore_keeps_the_state_the_file_on_disk_passes() {
        use crate::item::{Item, ItemType};
        use passback_crypto::kdf::KdfParams;
        let unlock = || Unlock {
            password: "pw",
            key_file: None,
            secret_key: None,
        };
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        drop(Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap());
        let (mut v, _) = Vault::open(paths.clone(), unlock()).unwrap();
        let vault = v.default_vault().unwrap();
        v.add_item(&vault, Item::new(ItemType::Note, "One", 2), 2).unwrap();
        let backup = v.backup(DAY_MS).unwrap();
        v.add_item(&vault, Item::new(ItemType::Note, "Two", 3), 3).unwrap();
        drop(v);
        let b = backup.to_str().unwrap();

        let plan = Rewind::prepare_restore(&paths, unlock(), b, 4).unwrap();
        CRASH_AFTER_WRITE.with(|c| c.set(true));
        assert!(plan.commit(2 * DAY_MS).is_err());
        CRASH_AFTER_WRITE.with(|c| c.set(false));
        let first = std::fs::read(&paths.vault).unwrap();

        let plan = Rewind::prepare_restore(&paths, unlock(), b, 5).unwrap();
        CRASH_BEFORE_WRITE.with(|c| c.set(true));
        assert!(plan.commit(3 * DAY_MS).is_err());
        CRASH_BEFORE_WRITE.with(|c| c.set(false));
        assert_eq!(
            std::fs::read(&paths.vault).unwrap(),
            first,
            "still the first restore's file"
        );

        let (v, notices) = Vault::open(paths.clone(), unlock()).unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        let titles: Vec<String> = v.items().unwrap().iter().map(|e| e.item.title.clone()).collect();
        assert_eq!(titles, ["One"]);
    }

    /// A restore stopped after writing its file leaves a pending state; another copy
    /// of the original vault opened on this device (Secret Key given, so its
    /// checkpoints are saved) and changed there must not drop it: the restored file
    /// still opens afterwards.
    #[test]
    fn ordinary_saves_from_another_copy_keep_an_unfinished_restore() {
        use crate::item::{Item, ItemType};
        use passback_crypto::{kdf::KdfParams, secret_key::SecretKey};
        let unlock = |sk: Option<&SecretKey>| Unlock {
            password: "pw",
            key_file: None,
            secret_key: sk.map(|k| SecretKey::from_bytes(*k.expose())),
        };
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        let (v, sk) = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
        let sk = sk.unwrap();
        drop(v);
        let (mut v, _) = Vault::open(paths.clone(), unlock(None)).unwrap();
        let vault = v.default_vault().unwrap();
        v.add_item(&vault, Item::new(ItemType::Note, "One", 2), 2).unwrap();
        let backup = v.backup(DAY_MS).unwrap();
        v.add_item(&vault, Item::new(ItemType::Note, "Two", 3), 3).unwrap();
        drop(v);
        // A second copy of the current (original) file, same device state.
        let copy = Paths {
            vault: d.path().join("copy").join("vault.pbv"),
            ..paths.clone()
        };
        crate::fsutil::create_private_dir(copy.vault.parent().unwrap()).unwrap();
        std::fs::copy(&paths.vault, &copy.vault).unwrap();

        let plan = Rewind::prepare_restore(&paths, unlock(None), backup.to_str().unwrap(), 4).unwrap();
        CRASH_AFTER_WRITE.with(|c| c.set(true));
        assert!(plan.commit(2 * DAY_MS).is_err());
        CRASH_AFTER_WRITE.with(|c| c.set(false));

        let (mut c, _) = Vault::open(copy.clone(), unlock(Some(&sk))).unwrap();
        c.add_item(&vault, Item::new(ItemType::Note, "On the copy", 5), 5)
            .unwrap();
        drop(c);

        let (v, notices) = Vault::open(paths.clone(), unlock(None)).unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        let titles: Vec<String> = v.items().unwrap().iter().map(|e| e.item.title.clone()).collect();
        assert_eq!(titles, ["One"]);
        drop(v);
        // Settled: the restored file is now what this device trusts.
        assert!(Vault::open(paths, unlock(None)).is_ok());
    }

    /// A restore stopped after writing its file, then a password change through
    /// another copy of the original on this device: the restored file (under the old
    /// password) must not be accepted afterwards.
    #[test]
    fn a_password_change_cancels_an_unfinished_restore() {
        use crate::item::{Item, ItemType};
        use passback_crypto::{kdf::KdfParams, secret_key::SecretKey};
        let unlock = |pw: &'static str, sk: Option<&SecretKey>| Unlock {
            password: pw,
            key_file: None,
            secret_key: sk.map(|k| SecretKey::from_bytes(*k.expose())),
        };
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        let (v, sk) = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
        let sk = sk.unwrap();
        drop(v);
        let (mut v, _) = Vault::open(paths.clone(), unlock("pw", None)).unwrap();
        let vault = v.default_vault().unwrap();
        v.add_item(&vault, Item::new(ItemType::Note, "One", 2), 2).unwrap();
        let backup = v.backup(DAY_MS).unwrap();
        v.add_item(&vault, Item::new(ItemType::Note, "Two", 3), 3).unwrap();
        drop(v);
        let copy = Paths {
            vault: d.path().join("copy").join("vault.pbv"),
            ..paths.clone()
        };
        crate::fsutil::create_private_dir(copy.vault.parent().unwrap()).unwrap();
        std::fs::copy(&paths.vault, &copy.vault).unwrap();

        let plan = Rewind::prepare_restore(&paths, unlock("pw", None), backup.to_str().unwrap(), 4).unwrap();
        CRASH_AFTER_WRITE.with(|c| c.set(true));
        assert!(plan.commit(2 * DAY_MS).is_err());
        CRASH_AFTER_WRITE.with(|c| c.set(false));

        let (mut c, _) = Vault::open(copy, unlock("pw", Some(&sk))).unwrap();
        c.change_unlock("new", None, KdfParams::MIN, 5).unwrap();
        drop(c);
        match Vault::open(paths.clone(), unlock("pw", None)) {
            Err(e) => assert_eq!(e.kind(), crate::ErrorKind::Integrity, "{e:?}"),
            Ok(_) => panic!("the restored file under the old password was accepted"),
        }
    }

    /// Two vault files in one directory share the backups folder but not their vault
    /// locks: a backup of one waits for the folder lock another writer holds, so its
    /// cleanup can't remove a staging copy that writer is still using.
    #[test]
    fn backup_writers_of_two_vaults_in_one_folder_take_turns() {
        use passback_crypto::kdf::KdfParams;
        let d = tempfile::tempdir().unwrap();
        let a = Paths::under(d.path(), false);
        let b = Paths {
            vault: a.vault.with_file_name("other.pbv"),
            ..a.clone()
        };
        drop(Vault::init(a.clone(), "pw", None, false, KdfParams::MIN, 1).unwrap());
        drop(Vault::init(b.clone(), "pw", None, false, KdfParams::MIN, 1).unwrap());
        let a = a.prepare(false).unwrap();
        // Vault a's writer is mid-write: it holds the folder lock, its staging copy exists.
        let held = folder_lock(&a).unwrap();
        let stage = a.backups.join(".passback-backup-stage-00000000000000aa");
        std::fs::create_dir(&stage).unwrap();
        std::fs::write(stage.join("vault.20261209-000000-000.pbv"), b"in use").unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let r = create(&b, DAY_MS);
            let _ = tx.send(());
            r
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(500)).is_err(),
            "vault b's backup went ahead while the folder was locked"
        );
        assert!(stage.exists(), "the staging copy in use was removed");
        drop(held);
        rx.recv_timeout(std::time::Duration::from_secs(60)).unwrap();
        worker.join().unwrap().unwrap();
        assert!(!stage.exists(), "left over once its writer is done: cleaned");
    }

    /// The folder lock planted as a hard link to the vault's own lock: the backup
    /// after a change is refused at once instead of waiting forever on a lock this
    /// process holds. (Bounded by a channel timeout: a hang fails the test.)
    #[cfg(unix)]
    #[test]
    fn a_folder_lock_that_is_the_vault_lock_is_refused_not_waited_on() {
        use passback_crypto::kdf::KdfParams;
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        drop(Vault::init(paths.clone(), "pw", None, false, KdfParams::MIN, 1).unwrap());
        let real = paths.prepare(false).unwrap();
        crate::fsutil::create_private_dir(&real.backups).unwrap();
        let mut vault_lock = real.vault.clone().into_os_string();
        vault_lock.push(".lock");
        std::fs::hard_link(&vault_lock, real.backups.join(FOLDER_LOCK)).unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(create(&paths, DAY_MS).map(|_| ()));
        });
        let r = rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the backup hung on its own lock");
        assert!(matches!(r, Err(VaultError::BadPaths(_))), "{r:?}");
    }

    /// The password change through another copy is itself cut short after its file
    /// write (before its checkpoints): the unfinished restore was cancelled before
    /// that write, so the restored file (old password) stays refused, also after the
    /// new-password copy is reopened.
    #[test]
    fn a_password_change_cut_short_still_cancels_an_unfinished_restore() {
        use crate::item::{Item, ItemType};
        use passback_crypto::{kdf::KdfParams, secret_key::SecretKey};
        let unlock = |pw: &'static str, sk: Option<&SecretKey>| Unlock {
            password: pw,
            key_file: None,
            secret_key: sk.map(|k| SecretKey::from_bytes(*k.expose())),
        };
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        let (v, sk) = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
        let sk = sk.unwrap();
        drop(v);
        let (mut v, _) = Vault::open(paths.clone(), unlock("pw", None)).unwrap();
        let vault = v.default_vault().unwrap();
        v.add_item(&vault, Item::new(ItemType::Note, "One", 2), 2).unwrap();
        let backup = v.backup(DAY_MS).unwrap();
        v.add_item(&vault, Item::new(ItemType::Note, "Two", 3), 3).unwrap();
        drop(v);
        let copy = Paths {
            vault: d.path().join("copy").join("vault.pbv"),
            ..paths.clone()
        };
        crate::fsutil::create_private_dir(copy.vault.parent().unwrap()).unwrap();
        std::fs::copy(&paths.vault, &copy.vault).unwrap();
        let plan = Rewind::prepare_restore(&paths, unlock("pw", None), backup.to_str().unwrap(), 4).unwrap();
        CRASH_AFTER_WRITE.with(|c| c.set(true));
        assert!(plan.commit(2 * DAY_MS).is_err());
        CRASH_AFTER_WRITE.with(|c| c.set(false));

        let (mut c, _) = Vault::open(copy.clone(), unlock("pw", Some(&sk))).unwrap();
        c.crash_before_checkpoint = true;
        assert!(matches!(
            c.change_unlock("new", None, KdfParams::MIN, 5),
            Err(VaultError::SimulatedCrash)
        ));
        drop(c);
        drop(Vault::open(copy, unlock("new", None)).unwrap());
        match Vault::open(paths, unlock("pw", None)) {
            Err(e) => assert_eq!(e.kind(), crate::ErrorKind::Integrity, "{e:?}"),
            Ok(_) => panic!("the restored file under the old password was accepted"),
        }
    }

    #[test]
    fn stamps_round_trip_and_reject_anything_else() {
        for ms in [
            0,
            1,
            86_399_999,
            1_765_000_000_123,
            951_782_400_000, /* 2000-02-29 */
            4_102_444_799_999,
        ] {
            let s = stamp(ms);
            assert_eq!(parse_stamp(&s), Some((ms, 0)), "{s}");
            assert_eq!(parse_stamp(&format!("{s}-12")), Some((ms, 12)));
        }
        assert_eq!(stamp(951_782_400_000), "20000229-000000-000");
        for bad in [
            "",
            "20261209-101530-12",
            "20261209-101530-1234",
            "20261309-101530-123",
            "20250229-101530-123", // not a leap year
            "20261209-246030-123",
            "20261209-101530-123-",
            "20261209-101530-123-x",
            "20261209-101530-123-0",
            "20261209-101530-123-01",
            "2026120a-101530-123",
            "+0261209-101530-123",
        ] {
            assert_eq!(parse_stamp(bad), None, "{bad:?}");
        }
        // Names come from a folder the vault's storage provider may control: any
        // change to a valid name, multi-byte characters included, parses to the
        // name's own stamp or is refused, never panics.
        let valid = format!("{}-7", stamp(1_765_000_000_123));
        for i in 0..=valid.len() {
            for ins in ["0", "9", "-", "é", "\u{1F600}", "\0", ""] {
                for del in [0, 1] {
                    let mut t = valid.clone();
                    let end = (i + del).min(t.len());
                    t.replace_range(i..end, ins);
                    if let Some((ms, n)) = parse_stamp(&t) {
                        let back = if n == 0 {
                            stamp(ms)
                        } else {
                            format!("{}-{n}", stamp(ms))
                        };
                        assert_eq!(back, t);
                    }
                }
            }
        }
    }

    fn info(day: u64, i: u64) -> BackupInfo {
        let time_ms = day * DAY_MS + i;
        BackupInfo {
            name: format!("v.{}.pbv", stamp(time_ms)),
            path: PathBuf::from(format!("/b/{day}-{i}")),
            time_ms,
            size: 1,
            seq: 0,
        }
    }

    /// Newest 10 kept, plus the newest of each of the last 30 days; never the one
    /// just made.
    #[test]
    fn pruning_keeps_the_last_ten_and_one_per_recent_day() {
        let today = 20_000;
        // 15 today, 2 on each of the 40 days before.
        let mut list: Vec<BackupInfo> = (0..15).map(|i| info(today, 1000 - i)).collect();
        for back in 1..=40 {
            list.extend([info(today - back, 900), info(today - back, 800)]);
        }
        let gone: BTreeSet<PathBuf> = to_prune(&list, today * DAY_MS + 5000, Path::new("/none"))
            .into_iter()
            .collect();
        let kept: Vec<&BackupInfo> = list.iter().filter(|b| !gone.contains(&b.path)).collect();
        // 10 newest (all today) + the newest of each of the 29 days before.
        assert_eq!(kept.len(), 10 + 29);
        assert!(kept[..10].iter().all(|b| b.time_ms / DAY_MS == today));
        for back in 1..30 {
            let day: Vec<_> = kept.iter().filter(|b| b.time_ms / DAY_MS == today - back).collect();
            assert_eq!(day.len(), 1, "day -{back}");
            assert_eq!(day[0].time_ms % DAY_MS, 900, "the newest of the day");
        }
        assert!(kept.iter().all(|b| today - b.time_ms / DAY_MS < 30));
        // The backup just made survives even if its clock says it's old.
        let old = list.last().unwrap().path.clone();
        assert!(!to_prune(&list, today * DAY_MS, &old).contains(&old));
    }
}

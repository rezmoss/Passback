//! The audit log on this device: every unlock, read, reveal and change, appended to
//! `<device dir>/audit-<account id>.log` (format: `passback_format::audit`).
//!
//! One file per account and device, never synced. Writers take the file's own lock
//! (every process and every copy of the vault on this device appends to the same
//! file in turn), append, sync, then record the new head in device state under the
//! account's MAC. A crash between those steps leaves records past the head; the next
//! writer checks them and carries on. A file cut short of the head, missing while a
//! head is recorded, or edited anywhere is refused (`AuditDamaged`) until the user
//! sets it aside with `passback audit reset`.

use std::{
    io::{Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use passback_crypto::keys::Id;
use passback_format::audit::{self as fmt, Chain, Event, Record};

use crate::{
    Paths, Result, Vault, VaultError,
    device::{AuditHead, DeviceState},
};

/// Largest audit log read (a few million entries).
pub const MAX_AUDIT_FILE: u64 = 1 << 30;

/// The log file of `account` next to the device state in `paths`.
pub fn log_path(paths: &Paths, account: &Id) -> PathBuf {
    let dir = paths.device.parent().unwrap_or(Path::new("."));
    dir.join(format!("audit-{}.log", hex::encode(account)))
}

/// One record of a verified log, for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Logged {
    /// An access, opened and authenticated.
    Event(Event),
    /// A failed unlock (recorded without a key: authenticated only once a later
    /// signed checkpoint or recorded head covers it, see `confirmed`).
    Failed {
        /// When.
        time_ms: u64,
        /// Who tried.
        client: String,
    },
}

/// A record and whether a signed checkpoint or the head in device state covers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedRecord {
    /// Position in the chain.
    pub seq: u64,
    /// The record.
    pub record: Logged,
    /// Covered by the recorded head or a signed checkpoint.
    pub confirmed: bool,
}

/// The whole log, verified.
#[derive(Debug)]
pub struct AuditLog {
    /// Every chained record, oldest first.
    pub records: Vec<LoggedRecord>,
    /// Signed checkpoints found (all verified).
    pub checkpoints: u64,
    /// Where it is.
    pub path: PathBuf,
}

fn damaged(what: &'static str) -> VaultError {
    VaultError::AuditDamaged(what)
}

/// The log file, locked for this writer (through `<log>.lock`, so that reading a
/// missing log never creates it).
struct Locked {
    path: PathBuf,
    _lock: std::fs::File,
    bytes: Vec<u8>,
}

/// The writers' lock of the log at `path`, without reading the log (a reset must get
/// past a log too large to read).
fn lock_only(path: &Path) -> Result<std::fs::File> {
    if let Some(dir) = path.parent() {
        crate::fsutil::create_private_dir(dir)?;
    }
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let lock = passback_harden::fs::open_lock_private(Path::new(&name))?;
    lock.lock()?;
    Ok(lock)
}

fn lock_log(path: &Path) -> Result<Locked> {
    let lock = lock_only(path)?;
    let bytes = match crate::fsutil::read_bounded_no_link(path, MAX_AUDIT_FILE) {
        Ok(Some(b)) => b.to_vec(),
        Ok(None) => Vec::new(),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            return Err(damaged("the audit log is larger than the limit"));
        }
        Err(e) => return Err(e.into()),
    };
    Ok(Locked {
        path: path.to_owned(),
        _lock: lock,
        bytes,
    })
}

impl Locked {
    /// Append `data` (the header of a new file, or framed records) and sync it.
    fn write(&mut self, data: &[u8]) -> Result<u64> {
        // Never grow past what can be read back: a full log stops access (like a
        // damaged one) until `audit reset` sets it aside.
        if (self.bytes.len() + data.len()) as u64 > MAX_AUDIT_FILE {
            return Err(damaged("the audit log is full"));
        }
        let new = self.bytes.is_empty();
        // Owner-only, never through a symlink planted at the name.
        let mut file = passback_harden::fs::open_lock_private(&self.path)?;
        if file.metadata()?.len() != self.bytes.len() as u64 {
            return Err(damaged("the audit log changed while it was locked"));
        }
        file.seek(SeekFrom::End(0))?;
        file.write_all(data)?;
        file.sync_data()?;
        if new && let Some(dir) = self.path.parent() {
            // The new file's name must survive a crash too.
            crate::fsutil::sync_dir(dir)?;
        }
        self.bytes.extend_from_slice(data);
        Ok(self.bytes.len() as u64)
    }

    fn append(&mut self, recs: &[Record]) -> Result<u64> {
        let mut out = Vec::new();
        for r in recs {
            out.extend(r.framed());
        }
        self.write(&out)
    }

    /// A new file gets its header first.
    fn start(&mut self, account: &Id, device: &Id) -> Result<()> {
        if self.bytes.is_empty() {
            self.write(&fmt::header(account, device))?;
        }
        Ok(())
    }
}

/// Check the file against the recorded head and replay what follows it: the chain
/// as it stands at the end of the file.
fn chain_at_end(
    bytes: &[u8],
    account: &Id,
    device: &Id,
    head: Option<AuditHead>,
    signer: &passback_crypto::sign::VerifyingKey,
) -> Result<Chain> {
    let Some(head) = head else {
        // No head recorded on this device (first use, or device state reset): the
        // whole file must replay.
        if bytes.is_empty() {
            return Ok(Chain::new(*account, *device));
        }
        let p = fmt::parse(bytes).map_err(|_| damaged("the audit log does not parse"))?;
        check_ids(&p, account, device)?;
        let mut c = Chain::new(*account, *device);
        for (r, _) in &p.records {
            c.apply(r, signer)
                .map_err(|_| damaged("the audit log's chain is broken"))?;
        }
        return Ok(c);
    };
    if bytes.is_empty() {
        return Err(damaged("the audit log is missing"));
    }
    if (bytes.len() as u64) < head.len {
        return Err(damaged("the audit log was cut short"));
    }
    // Every append re-hashes the chain up to the recorded head and checks its
    // checkpoints' signatures (no decryption): an edit anywhere before it is refused
    // here, not only when the log is read. Entry seals are checked by
    // `Vault::audit_log`.
    let p = fmt::parse(bytes).map_err(|_| damaged("the audit log does not parse"))?;
    check_ids(&p, account, device)?;
    let mut c = Chain::new(*account, *device);
    let mut at_head = head.len == fmt::HEADER_LEN as u64 && head.count == 0;
    for (r, end) in &p.records {
        if *end <= head.len {
            // Checkpoints aren't part of the chain hash: their signatures are checked
            // here (a few per thousand entries), so a damaged one stops access too.
            c.apply(r, signer)
                .map_err(|_| damaged("the audit log's chain is broken"))?;
            if *end == head.len {
                if c.count != head.count || c.hash != head.hash {
                    return Err(damaged("the audit log does not match the head this device recorded"));
                }
                at_head = true;
            }
        } else {
            c.apply(r, signer)
                .map_err(|_| damaged("the audit log's chain is broken"))?;
        }
    }
    if !at_head {
        return Err(damaged("the audit log does not match the head this device recorded"));
    }
    Ok(c)
}

fn check_ids(p: &fmt::Parsed, account: &Id, device: &Id) -> Result<()> {
    if &p.account_id != account || &p.device_id != device {
        return Err(damaged("the audit log belongs to another account or device"));
    }
    Ok(())
}

impl Vault {
    /// Name the client in this session's audit entries (`cli`, `shell`...).
    pub fn set_client(&mut self, client: &str) {
        self.client = client.to_owned();
    }

    /// Items (vault, item) looked up one at a time since the last call (what a
    /// command touched), each once, in the order first looked up.
    pub fn take_touched(&mut self) -> Vec<(Id, Id)> {
        let mut all = std::mem::take(&mut *self.touched.lock().unwrap_or_else(|e| e.into_inner()));
        let mut seen = std::collections::HashSet::new();
        all.retain(|t| seen.insert(*t));
        all
    }

    /// Append one event to this device's audit log and record the new head (see
    /// [`append`]).
    pub fn audit(
        &mut self,
        action: &str,
        vault: Option<Id>,
        item: Option<Id>,
        detail: &str,
        now_ms: u64,
    ) -> Result<()> {
        let event = Event {
            time_ms: now_ms,
            action: action.to_owned(),
            vault,
            item,
            client: self.client.clone(),
            detail: detail.to_owned(),
        };
        self.device = append(&self.paths, self.file.account(), &event)?;
        Ok(())
    }

    /// Check that the next access can be logged: the log matches the head this device
    /// recorded (hashes only, as an append does) and has room. Run before a vault that
    /// is already unlocked (daemon, shell) serves a command, so a log damaged or
    /// removed since the unlock stops access before anything is read.
    pub fn check_audit(&self) -> Result<()> {
        let account = self.file.account();
        let id = *account.account_id();
        let log = lock_log(&log_path(&self.paths, &id))?;
        let device = DeviceState::load(self.paths.device.clone())?;
        let head = device.account(&id, account.account_key())?.and_then(|s| s.audit);
        chain_at_end(
            &log.bytes,
            &id,
            &device.device_id(),
            head,
            account.identity().sign.public(),
        )?;
        // Room for an access entry and a checkpoint.
        if log.bytes.len() as u64 + (64 << 10) > MAX_AUDIT_FILE {
            return Err(damaged("the audit log is full"));
        }
        Ok(())
    }

    /// Read and verify this device's whole log: every entry opens with the audit key,
    /// the chain is unbroken, every checkpoint is signed by the account identity, and
    /// the head recorded in device state lies on the chain.
    pub fn audit_log(&self) -> Result<AuditLog> {
        let account = *self.file.account().account_id();
        let path = log_path(&self.paths, &account);
        // The writers' lock, as appends and resets take it (log lock, then device
        // state): another copy of the vault appending meanwhile can't make a healthy
        // log read as changed, or pair an old head with a new file.
        let _lock = lock_only(&path)?;
        let ak = self.file.account().account_key();
        let device = DeviceState::load(self.paths.device.clone())?;
        let head = device.account(&account, ak)?.and_then(|s| s.audit);
        let bytes = match crate::fsutil::read_bounded_no_link(&path, MAX_AUDIT_FILE) {
            Ok(Some(b)) => b.to_vec(),
            Ok(None) if head.is_none() => {
                return Ok(AuditLog {
                    records: Vec::new(),
                    checkpoints: 0,
                    path,
                });
            }
            Ok(None) => return Err(damaged("the audit log is missing")),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                return Err(damaged("the audit log is larger than the limit"));
            }
            Err(e) => return Err(e.into()),
        };
        let p = fmt::parse(&bytes).map_err(|_| damaged("the audit log does not parse"))?;
        check_ids(&p, &account, &device.device_id())?;
        if head.is_some_and(|h| (bytes.len() as u64) < h.len) {
            return Err(damaged("the audit log was cut short"));
        }
        let signer = self.file.account().identity().sign.public();
        let key = fmt::audit_key(ak, &account);
        let mut chain = Chain::new(account, device.device_id());
        let mut records = Vec::with_capacity(p.records.len());
        let mut checkpoints = 0;
        let mut head_seen = head.is_none();
        let mut confirmed_upto = 0u64;
        for (r, end) in &p.records {
            let event = chain
                .open(&key, r)
                .map_err(|_| damaged("an audit entry does not open"))?;
            let seq = chain.count;
            chain
                .apply(r, signer)
                .map_err(|_| damaged("the audit log's chain is broken"))?;
            match (r, event) {
                (Record::Checkpoint { count, .. }, _) => {
                    checkpoints += 1;
                    confirmed_upto = confirmed_upto.max(*count);
                }
                (Record::Failed { time_ms, client, .. }, _) => records.push(LoggedRecord {
                    seq,
                    record: Logged::Failed {
                        time_ms: *time_ms,
                        client: client.clone(),
                    },
                    confirmed: false,
                }),
                (Record::Entry { .. }, Some(e)) => records.push(LoggedRecord {
                    seq,
                    record: Logged::Event(e),
                    confirmed: false,
                }),
                (Record::Entry { .. }, None) => unreachable!("an entry opens to an event"),
            }
            if let Some(h) = head
                && *end == h.len
            {
                if chain.count != h.count || chain.hash != h.hash {
                    return Err(damaged("the audit log does not match the head this device recorded"));
                }
                head_seen = true;
                confirmed_upto = confirmed_upto.max(h.count);
            }
        }
        if !head_seen {
            return Err(damaged("the audit log does not match the head this device recorded"));
        }
        for r in &mut records {
            r.confirmed = r.seq < confirmed_upto;
        }
        Ok(AuditLog {
            records,
            checkpoints,
            path,
        })
    }
}

/// Append `event` to this device's log of `account` and record the new head in
/// device state; returns device state as saved. Every [`fmt::CHECKPOINT_EVERY`]
/// records a checkpoint signed by the account identity follows. The chain up to the
/// recorded head is re-hashed first: a log edited, cut short or replaced is refused
/// (`AuditDamaged`) and nothing is written.
pub fn append(paths: &Paths, account: &passback_format::account::Account, event: &Event) -> Result<DeviceState> {
    let id = *account.account_id();
    let path = log_path(paths, &id);
    let mut log = lock_log(&path)?;
    // Device state is re-read under the log's lock: another session may have moved
    // the head since this one opened.
    let ak = account.account_key();
    let mut device = DeviceState::load(paths.device.clone())?;
    let device_id = device.device_id();
    let head = device.account(&id, ak)?.and_then(|s| s.audit);
    let identity = account.identity();
    let mut chain = chain_at_end(&log.bytes, &id, &device_id, head, identity.sign.public())?;
    let entry = chain.entry(&fmt::audit_key(ak, &id), event)?;
    chain.apply(&entry, identity.sign.public())?;
    let mut recs = vec![entry];
    if chain.count % fmt::CHECKPOINT_EVERY == 0 {
        recs.push(chain.checkpoint(&identity.sign)?);
    }
    log.start(&id, &device_id)?;
    let len = log.append(&recs)?;
    device.commit_audit(
        &id,
        ak,
        AuditHead {
            count: chain.count,
            hash: chain.hash,
            len,
        },
    )?;
    Ok(device)
}

/// Record a failed unlock of the vault at `paths` on this device. Needs no key: the
/// account comes from the vault's header, the device id from device state (nothing is
/// logged if this device has none yet). The record is chained like any other, so it
/// can't be removed later without breaking the chain.
pub fn record_failed_unlock(paths: &Paths, client: &str, now_ms: u64) -> Result<()> {
    let header = crate::read_header(paths)?;
    let account = *header.account_id();
    let paths = paths.prepare(false)?;
    if !paths.device.exists() {
        return Ok(());
    }
    let device = DeviceState::load(paths.device.clone())?;
    let device_id = device.device_id();
    let path = log_path(&paths, &account);
    let mut log = lock_log(&path)?;
    // No key, so no head to check against: chain onto the end of the file as it is
    // (the hashes need no key; signatures are checked by the next unlocked writer).
    let mut chain = Chain::new(account, device_id);
    if !log.bytes.is_empty() {
        let p = fmt::parse(&log.bytes).map_err(|_| damaged("the audit log does not parse"))?;
        check_ids(&p, &account, &device_id)?;
        for (r, _) in &p.records {
            if !matches!(r, Record::Checkpoint { .. }) {
                chain
                    .apply_unsigned(r)
                    .map_err(|_| damaged("the audit log's chain is broken"))?;
            }
        }
    }
    log.start(&account, &device_id)?;
    let rec = chain.failed(now_ms, client)?;
    log.append(&[rec])?;
    Ok(())
}

/// Set a damaged log aside (renamed with a `.damaged-<time>` suffix, never deleted)
/// and forget its head, so logging starts again. Needs the vault unlocked.
pub fn reset(v: &mut Vault, now_ms: u64) -> Result<Option<PathBuf>> {
    let account = *v.file.account().account_id();
    let path = log_path(&v.paths, &account);
    // Held through the rename: no other writer appends to the file being moved. Only
    // the lock: a log too large to read is set aside too.
    let _held = lock_only(&path)?;
    let kept = path.with_extension(format!("log.damaged-{now_ms}"));
    let moved = match std::fs::symlink_metadata(&path) {
        Ok(m) if m.len() > 0 => {
            std::fs::rename(&path, &kept)?;
            Some(kept)
        }
        _ => None,
    };
    let ak = v.file.account().account_key();
    let mut device = DeviceState::load(v.paths.device.clone())?;
    device.forget_audit(&account, ak)?;
    v.device = device;
    Ok(moved)
}

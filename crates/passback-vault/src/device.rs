//! Device state: per-account rollback checkpoints and the Secret Key.
//!
//! Lives outside the vault, in a local directory that is never synced, so whoever
//! controls the vault's storage can't roll the checkpoints back with it. Each
//! account's entry carries one HMAC (keyed from the account key) over the device id,
//! account id, Secret Key and *all* of that account's checkpoints, so editing or
//! dropping any single checkpoint is detected. Removing a whole entry looks like
//! first use on this device, which callers always report.
//!
//! Several vaults (and several processes) share one device-state file. Every update
//! goes through [`DeviceState::commit_account`]: it takes the device-state lock,
//! re-reads the file, changes only its own account's entry, refuses to lower any
//! checkpoint another process has already advanced, and writes atomically.

use std::{collections::BTreeMap, path::PathBuf};

use hmac::{Hmac, KeyInit, Mac};
use passback_crypto::{
    hash,
    keys::{AccountKey, Id, new_id},
    secret_key::SecretKey,
    wire::Writer,
};
use passback_format::commit::Checkpoint;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::fsutil;

/// Largest device-state file accepted (it holds a few checkpoints per vault).
pub const MAX_DEVICE_FILE: u64 = 1024 * 1024;

/// Device state errors.
#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    /// The file exists but can't be parsed (or is too large).
    #[error("device state file {0} is corrupt; move it aside (it may hold Secret Keys) to start over on this device")]
    Corrupt(PathBuf),
    /// An account entry's MAC doesn't verify: it was edited, or checkpoints were removed.
    #[error("device state for this vault was modified outside Passback; refusing to open")]
    Tampered,
    /// Another process (or another copy of this vault) already advanced a checkpoint
    /// beyond this session's state; writing would lower it.
    #[error("another Passback session already saw a newer state of this vault; reopen it")]
    Stale,
    /// A Secret Key here is sealed to a hardware key that doesn't open on this
    /// machine: the device state was copied from another one, or its key is gone.
    #[error(
        "this device's copy of the Secret Key is bound to another machine's Secure Enclave (device state copied \
         from another Mac?); give the Secret Key from your emergency kit"
    )]
    Bound,
    /// This location only holds a note that the device state was moved.
    #[error("device state was moved to {0}")]
    Moved(PathBuf),
    /// I/O error.
    #[error("device state: {0}")]
    Io(#[from] std::io::Error),
}

/// What is left at an old device-state location after [`move_state`]: no secrets,
/// and any process still using the old path fails instead of writing there.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MovedV1 {
    moved_to: PathBuf,
}

fn same_cps(a: &BTreeMap<String, CheckpointV1>, b: &BTreeMap<String, CheckpointV1>) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|((va, ca), (vb, cb))| va == vb && ca.seq == cb.seq && ca.head == cb.head)
}

fn same_entry(a: &EntryV1, b: &EntryV1) -> bool {
    let pending = match (&a.pending, &b.pending) {
        (None, None) => true,
        (Some(x), Some(y)) => same_cps(x, y),
        _ => false,
    };
    pending
        && a.audit == b.audit
        && a.mac == b.mac
        && a.secret_key.as_deref().map(String::as_str) == b.secret_key.as_deref().map(String::as_str)
        && same_cps(&a.vaults, &b.vaults)
}

/// Whether `a` and `b` hold the same entry for `account` apart from its audit head
/// (and the MAC that covers it): no checkpoint, pending state or Secret Key changed.
pub(crate) fn same_but_audit(a: &DeviceState, b: &DeviceState, account: &Id) -> bool {
    match (a.accounts.get(account), b.accounts.get(account)) {
        (None, None) => true,
        (Some(x), Some(y)) => {
            let pending = match (&x.pending, &y.pending) {
                (None, None) => true,
                (Some(p), Some(q)) => same_cps(p, q),
                _ => false,
            };
            pending
                && x.secret_key.as_deref().map(String::as_str) == y.secret_key.as_deref().map(String::as_str)
                && same_cps(&x.vaults, &y.vaults)
        }
        _ => false,
    }
}

/// Result of [`move_state`].
#[derive(Debug, PartialEq, Eq)]
pub enum Move {
    /// Nothing to move (no old state, or it was moved before).
    Nothing,
    /// The old state is now at the new location; only a note is left at the old one.
    Moved,
    /// Both locations hold state that can't be merged safely (another device's, or an
    /// account with different entries at the two); neither was changed.
    BothExist,
}

/// Move device state from `old` to `new`, holding both locations' locks (old first,
/// then new; [`DeviceState::commit_account`] takes only the new one, so a session
/// writing at `new` meanwhile re-reads and keeps the moved accounts). Afterwards
/// only a "moved" note is left at `old`, so a session still using `old` can't save
/// checkpoints there.
///
/// If `new` already holds state of the same device (an earlier move cut short),
/// accounts only `old` has are added. An account at both must have the same entry:
/// whether one entry's checkpoints descend from the other's can't be told here, so
/// if they differ, or `new` holds another device's state, nothing is changed
/// ([`Move::BothExist`]). The same location for both is refused.
pub fn move_state(old: &std::path::Path, new: &std::path::Path) -> Result<Move, DeviceError> {
    if crate::paths::same_location(old, new) {
        return Err(DeviceError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the old and new device-state locations are the same",
        )));
    }
    // Only a location that is really absent means "nothing to move": one that can't
    // be read (permissions, I/O) is an error, or its checkpoints would be skipped.
    match old.parent().map(std::fs::metadata) {
        Some(Ok(m)) if m.is_dir() => {}
        Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => return Ok(Move::Nothing),
    }
    // The old file itself must not be a symlink: what it points to is not device
    // state left by an earlier version, and the "moved" note would overwrite it.
    // Its directory is resolved once; the new location below too. The locks, reads
    // and writes all use those, never resolving again.
    let old = &old_location(old)?;
    let old_lock = passback_harden::fs::open_lock_private(&lock_path(old)?)?;
    old_lock.lock()?;
    // What is there decides what happens; until it is known to be device state (or
    // our "moved" note, or nothing), nothing is changed anywhere, temps included.
    let bytes = fsutil::read_bounded_no_link(old, MAX_DEVICE_FILE)?;
    let at_old = match &bytes {
        None => None,
        Some(b) if serde_json::from_slice::<MovedV1>(b).is_ok() => None,
        Some(b) => Some(DeviceState::parse(old.to_path_buf(), b)?),
    };
    // Then, every run: a copy an old process was writing when it died (it holds the
    // Secret Keys) goes, even if the move itself was done before.
    fsutil::remove_abandoned_temps(old)?;
    let (Some(bytes), Some(at_old)) = (bytes, at_old) else {
        return Ok(Move::Nothing);
    };
    if let Some(dir) = new.parent() {
        fsutil::create_private_dir(dir)?;
    }
    let new = &fsutil::canonical(new)?;
    let new_lock = passback_harden::fs::open_lock_private(&lock_path(new)?)?;
    new_lock.lock()?;
    fsutil::remove_abandoned_temps(new)?;
    match fsutil::read_bounded(new, MAX_DEVICE_FILE)? {
        None => fsutil::write_atomic(new, &bytes)?,
        Some(existing) => {
            let mut at_new = DeviceState::parse(new.to_path_buf(), &existing)?;
            if at_new.device_id != at_old.device_id {
                return Ok(Move::BothExist);
            }
            // Entries can't be checked or re-signed here (that needs each account's
            // key), only kept whole. Neither can it be told whether one entry's
            // checkpoints descend from the other's (a higher sequence may be a fork),
            // so an account present at both must be identical; otherwise nothing is
            // changed and the user decides.
            let mut changed = false;
            let mut merged = at_new.accounts.clone();
            for (id, from_old) in at_old.accounts {
                match merged.get(&id) {
                    None => {
                        merged.insert(id, from_old);
                        changed = true;
                    }
                    Some(at) if same_entry(at, &from_old) => {}
                    Some(_) => return Ok(Move::BothExist),
                }
            }
            if changed {
                at_new.accounts = merged;
                let merged = at_new.to_bytes()?;
                if merged.len() as u64 > MAX_DEVICE_FILE {
                    return Err(DeviceError::Corrupt(new.to_path_buf()));
                }
                fsutil::write_atomic(new, &merged)?;
            }
        }
    }
    let note = serde_json::to_vec(&MovedV1 {
        moved_to: new.to_path_buf(),
    })
    .map_err(std::io::Error::other)?;
    fsutil::write_atomic(old, &note)?;
    Ok(Move::Moved)
    // The locks are released on drop, new before old.
}

/// `old` with its directory resolved and its own name kept, refusing a symlink
/// (or Windows reparse point) there.
fn old_location(old: &std::path::Path) -> Result<PathBuf, DeviceError> {
    if let Ok(m) = std::fs::symlink_metadata(old)
        && (m.file_type().is_symlink() || is_reparse_point(&m))
    {
        return Err(DeviceError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the old device-state file is a symlink; not moved",
        )));
    }
    let name = old
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no file name"))?;
    let dir = old
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    Ok(std::fs::canonicalize(dir)?.join(name))
}

#[cfg(windows)]
fn is_reparse_point(m: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    m.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
}

#[cfg(not(windows))]
fn is_reparse_point(_: &std::fs::Metadata) -> bool {
    false
}

#[derive(Serialize, Deserialize)]
struct FileV1 {
    v: u32,
    device_id: String,
    #[serde(default)]
    accounts: BTreeMap<String, EntryV1>,
    /// Quick-unlock enrolments by account (see [`QuickEntry`]). Outside the
    /// accounts' MACs on purpose: a failed PIN is counted, and the kill switch
    /// removes enrolments, without the account key. Each wrap authenticates its own
    /// settings (see `crate::quick`), so editing one only breaks it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    quick: BTreeMap<String, QuickV1>,
    /// Passkey (WebAuthn PRF) enrolments by account: a second slot next to
    /// `quick`, so Touch ID or a PIN at the terminal and a passkey in the browser
    /// can both be on.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    passkeys: BTreeMap<String, QuickV1>,
    /// The hardware key Secret Keys are sealed to (see `crate::binding`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    binding: Option<crate::binding::BindingV1>,
    /// Moves on at every kill switch: an enrolment started before one (password
    /// checked, PIN still being typed) is refused instead of undoing it.
    #[serde(default, skip_serializing_if = "is_zero")]
    quick_gen: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct QuickV1 {
    kind: String,
    backend: String,
    blob: String,
    peer: String,
    salt: String,
    binding: String,
    sealed: String,
    created_ms: u64,
    fails: u32,
}

/// Which quick-unlock slot: hardware (Touch ID, PIN) or a passkey.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// Touch ID or a PIN, through this device's hardware.
    Hardware,
    /// A passkey with the WebAuthn PRF extension, through the web UI.
    Passkey,
}

/// One account's quick-unlock enrolment on this device: its account key, wrapped
/// under a key only this device's hardware (or a passkey) can give back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickEntry {
    /// `touch-id` or `pin`.
    pub kind: String,
    /// `enclave` (macOS Secure Enclave), or `software` (debug builds, for tests).
    pub backend: String,
    /// The hardware key, as the hardware gave it back (encrypted to itself).
    pub blob: Vec<u8>,
    /// The public key the hardware key agrees with.
    pub peer: Vec<u8>,
    /// Salt for stretching the PIN.
    pub salt: [u8; 32],
    /// Which header (password) the wrap was made under.
    pub binding: [u8; 32],
    /// The wrapped account key.
    pub sealed: Vec<u8>,
    /// When it was enrolled (ms since the epoch).
    pub created_ms: u64,
    /// Wrong PINs since the last success.
    pub fails: u32,
}

impl QuickEntry {
    fn to_v1(&self) -> QuickV1 {
        QuickV1 {
            kind: self.kind.clone(),
            backend: self.backend.clone(),
            blob: hex::encode(&self.blob),
            peer: hex::encode(&self.peer),
            salt: hex::encode(self.salt),
            binding: hex::encode(self.binding),
            sealed: hex::encode(&self.sealed),
            created_ms: self.created_ms,
            fails: self.fails,
        }
    }

    fn from_v1(v: &QuickV1) -> Option<Self> {
        let fixed = |s: &str| hex::decode(s).ok().and_then(|b| <[u8; 32]>::try_from(b).ok());
        Some(Self {
            kind: v.kind.clone(),
            backend: v.backend.clone(),
            blob: hex::decode(&v.blob).ok()?,
            peer: hex::decode(&v.peer).ok()?,
            salt: fixed(&v.salt)?,
            binding: fixed(&v.binding)?,
            sealed: hex::decode(&v.sealed).ok()?,
            created_ms: v.created_ms,
            fails: v.fails,
        })
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct EntryV1 {
    #[serde(default)]
    secret_key: Option<Zeroizing<String>>,
    #[serde(default)]
    vaults: BTreeMap<String, CheckpointV1>,
    /// A restore in progress (see [`AccountState::pending`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<BTreeMap<String, CheckpointV1>>,
    /// Where this device's audit log stood at its last write (see [`AccountState::audit`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audit: Option<AuditHeadV1>,
    mac: String,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct AuditHeadV1 {
    count: u64,
    hash: String,
    len: u64,
}

#[derive(Serialize, Deserialize, Clone)]
struct CheckpointV1 {
    seq: u64,
    head: String,
}

/// Verified state of one account on this device.
#[derive(Debug, Default)]
pub struct AccountState {
    /// The account's Secret Key, if this device knows it.
    pub secret_key: Option<SecretKey>,
    /// Highest verified state of each vault.
    pub checkpoints: BTreeMap<Id, Checkpoint>,
    /// A restore in progress: the state the restored file will have. A file matching
    /// it is accepted (and these become the checkpoints) even though it is behind or
    /// beside `checkpoints`; a file matching `checkpoints` still opens too. So a
    /// restore stopped between saving this and writing the file leaves both the old
    /// and the restored file openable, whichever is on disk. Ordinary saves keep it;
    /// it goes once a session on the restored history saves, or by a rewind.
    pub pending: Option<BTreeMap<Id, Checkpoint>>,
    /// Where this device's audit log of the account stood after its last write. Kept
    /// here, under the entry's MAC, so a log with records cut off its end (or
    /// replaced by an older copy) is detected. Saves never take it from the caller:
    /// they keep what is on disk; only [`DeviceState::commit_audit`] moves it.
    pub audit: Option<AuditHead>,
}

/// What a save does to the audit head.
enum AuditChange {
    Set(AuditHead),
    Forget,
}

/// A position in an audit log (see `passback_format::audit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditHead {
    /// Chained records up to here.
    pub count: u64,
    /// Chain hash after them.
    pub hash: [u8; 32],
    /// File length up to here (checkpoint records included).
    pub len: u64,
}

/// The device state file, loaded.
pub struct DeviceState {
    path: PathBuf,
    device_id: Id,
    accounts: BTreeMap<Id, EntryV1>,
    quick: BTreeMap<Id, QuickV1>,
    passkeys: BTreeMap<Id, QuickV1>,
    binding: Option<crate::binding::BindingV1>,
    quick_gen: u64,
    /// Whether `device_id` came from the file (true) or was generated because the
    /// file didn't exist yet (false, so another process may persist first).
    persisted_id: bool,
    /// Whether `path` is the resolved location (it can't be until its directory
    /// exists; then it is resolved once, at the first save).
    resolved: bool,
}

fn parse_cps(m: &BTreeMap<String, CheckpointV1>) -> Result<BTreeMap<Id, Checkpoint>, DeviceError> {
    let mut out = BTreeMap::new();
    for (vid, cp) in m {
        let vault_id = parse_id(vid).ok_or(DeviceError::Tampered)?;
        let head: [u8; 32] = hex::decode(&cp.head)
            .ok()
            .and_then(|h| h.try_into().ok())
            .ok_or(DeviceError::Tampered)?;
        out.insert(
            vault_id,
            Checkpoint {
                vault_id,
                seq: cp.seq,
                head,
            },
        );
    }
    Ok(out)
}

fn write_cps(m: &BTreeMap<Id, Checkpoint>) -> BTreeMap<String, CheckpointV1> {
    m.values()
        .map(|c| {
            (
                hex::encode(c.vault_id),
                CheckpointV1 {
                    seq: c.seq,
                    head: hex::encode(c.head),
                },
            )
        })
        .collect()
}

fn parse_id(s: &str) -> Option<Id> {
    hex::decode(s).ok()?.try_into().ok()
}

/// The lock next to `path`. Callers pass the real location, resolved once
/// (`Paths::prepare`, [`move_state`]), so every spelling takes the same lock.
fn lock_path(path: &std::path::Path) -> std::io::Result<PathBuf> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    Ok(PathBuf::from(name))
}

/// A writer into a pre-allocated buffer that fails instead of reallocating.
struct NoGrow<'a>(&'a mut Vec<u8>);

impl std::io::Write for NoGrow<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.0.len() + data.len() > self.0.capacity() {
            return Err(std::io::Error::other("device state too large"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl DeviceState {
    /// Load, or start empty with a new device id if the file doesn't exist yet.
    /// Nothing is written until [`DeviceState::commit_account`].
    pub fn load(path: PathBuf) -> Result<Self, DeviceError> {
        // Resolved once, here: the lock, the cleanup and every later save use this
        // path and never resolve it again.
        let dir_exists = path.parent().is_none_or(|d| d.as_os_str().is_empty() || d.is_dir());
        if !dir_exists {
            return Self::read(path, false);
        }
        let path = fsutil::canonical(&path)?;
        // Under the lock every writer holds: a copy a writer left when it died (it
        // holds Secret Keys) goes now, even if nothing is saved this time.
        let lock = passback_harden::fs::open_lock_private(&lock_path(&path)?)?;
        lock.lock()?;
        fsutil::remove_abandoned_temps(&path)?;
        Self::read(path, true)
    }

    /// Read `path` (the caller holds the lock, or nothing is there yet).
    fn read(path: PathBuf, resolved: bool) -> Result<Self, DeviceError> {
        match fsutil::read_bounded(&path, MAX_DEVICE_FILE) {
            Ok(Some(bytes)) => {
                let mut s = Self::parse(path, &bytes)?;
                s.resolved = resolved;
                Ok(s)
            }
            Ok(None) => {
                let device_id = new_id().map_err(std::io::Error::other)?;
                Ok(Self {
                    path,
                    device_id,
                    accounts: BTreeMap::new(),
                    quick: BTreeMap::new(),
                    passkeys: BTreeMap::new(),
                    binding: None,
                    quick_gen: 0,
                    persisted_id: false,
                    resolved,
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => Err(DeviceError::Corrupt(path)),
            Err(e) => Err(e.into()),
        }
    }

    /// Parse device-state bytes read from `path`.
    pub fn parse(path: PathBuf, bytes: &[u8]) -> Result<Self, DeviceError> {
        let corrupt = || DeviceError::Corrupt(path.clone());
        if bytes.len() as u64 > MAX_DEVICE_FILE {
            return Err(corrupt());
        }
        if let Ok(m) = serde_json::from_slice::<MovedV1>(bytes) {
            return Err(DeviceError::Moved(m.moved_to));
        }
        let f: FileV1 = serde_json::from_slice(bytes).map_err(|_| corrupt())?;
        if f.v != 1 {
            return Err(corrupt());
        }
        let device_id = parse_id(&f.device_id).ok_or_else(corrupt)?;
        let mut accounts = BTreeMap::new();
        for (k, e) in f.accounts {
            accounts.insert(parse_id(&k).ok_or_else(corrupt)?, e);
        }
        let mut quick = BTreeMap::new();
        for (k, e) in f.quick {
            quick.insert(parse_id(&k).ok_or_else(corrupt)?, e);
        }
        let mut passkeys = BTreeMap::new();
        for (k, e) in f.passkeys {
            passkeys.insert(parse_id(&k).ok_or_else(corrupt)?, e);
        }
        Ok(Self {
            path,
            device_id,
            accounts,
            quick,
            passkeys,
            binding: f.binding,
            quick_gen: f.quick_gen,
            persisted_id: true,
            resolved: false,
        })
    }

    /// This device's id.
    pub fn device_id(&self) -> Id {
        self.device_id
    }

    /// The stored Secret Key for an account, *before* unlocking (it's needed to
    /// unlock). Unverified: a wrong value just makes unlocking fail.
    /// `None` too when it is sealed to a hardware key that doesn't open here
    /// (opening then reports [`DeviceError::Bound`]).
    pub fn secret_key(&self, account: &Id) -> Option<SecretKey> {
        let text = self.accounts.get(account)?.secret_key.as_deref()?;
        self.read_secret_key(account, text).ok()
    }

    /// A stored Secret Key: plain, or sealed to this device's binding key.
    fn read_secret_key(&self, account: &Id, text: &str) -> Result<SecretKey, DeviceError> {
        if text.starts_with(crate::binding::PREFIX) {
            let b = self.binding.as_ref().ok_or(DeviceError::Bound)?;
            return crate::binding::unseal(b, &self.device_id, account, text);
        }
        SecretKey::parse(text).map_err(|_| DeviceError::Tampered)
    }

    /// How a Secret Key is stored: sealed while this device has a binding key that
    /// opens here, plain otherwise.
    fn store_secret_key(&self, account: &Id, sk: &SecretKey) -> Result<Zeroizing<String>, DeviceError> {
        match &self.binding {
            Some(b) if crate::binding::usable(b, &self.device_id) => {
                // The same key sealed already: kept as it is, so a save that changes
                // nothing else (an audit head) leaves the entry's Secret Key text alone.
                if let Some(existing) = self.accounts.get(account).and_then(|e| e.secret_key.as_ref())
                    && existing.starts_with(crate::binding::PREFIX)
                    && self
                        .read_secret_key(account, existing)
                        .is_ok_and(|k| bool::from(subtle::ConstantTimeEq::ct_eq(&k.expose()[..], &sk.expose()[..])))
                {
                    return Ok(existing.clone());
                }
                crate::binding::seal(b, &self.device_id, account, sk)
            }
            _ => Ok(sk.to_display()),
        }
    }

    /// The hardware backing this device's binding (`enclave`, `software`), if any
    /// and if it opens here.
    pub fn binding(&self) -> Option<&str> {
        self.binding
            .as_ref()
            .filter(|b| crate::binding::usable(b, &self.device_id))
            .map(|b| b.backend())
    }

    /// Whether `account`'s Secret Key is stored sealed to the binding key.
    pub fn is_bound(&self, account: &Id) -> bool {
        self.accounts
            .get(account)
            .and_then(|e| e.secret_key.as_deref())
            .is_some_and(|t| t.starts_with(crate::binding::PREFIX))
    }

    /// Give this device a binding key (once; a key that doesn't open here is
    /// replaced). Secret Keys are sealed to it as their accounts are next saved.
    /// Whether a new key was made.
    pub fn bind(&mut self) -> Result<bool, DeviceError> {
        let device = self.device_id;
        self.update(|fresh| {
            if fresh
                .binding
                .as_ref()
                .is_some_and(|b| crate::binding::usable(b, &device))
            {
                return Ok(false);
            }
            fresh.binding = Some(crate::binding::create(&device)?);
            Ok(true)
        })?
    }

    /// Verified state of an account, or `None` if this device has no entry for it.
    pub fn account(&self, account: &Id, ak: &AccountKey) -> Result<Option<AccountState>, DeviceError> {
        let Some(e) = self.accounts.get(account) else {
            return Ok(None);
        };
        let checkpoints = parse_cps(&e.vaults)?;
        let pending = e.pending.as_ref().map(parse_cps).transpose()?;
        let secret_key = match &e.secret_key {
            Some(s) => match self.read_secret_key(account, s) {
                Ok(k) => Some(k),
                // Sealed to a key that doesn't open here: the Secret Key the user
                // typed, if any, stands in (the MAC below checks it is this one).
                Err(DeviceError::Bound) => Some(crate::binding::given(account).ok_or(DeviceError::Bound)?),
                Err(e) => return Err(e),
            },
            None => None,
        };
        let audit = match &e.audit {
            Some(a) => Some(AuditHead {
                count: a.count,
                hash: hex::decode(&a.hash)
                    .ok()
                    .and_then(|h| h.try_into().ok())
                    .ok_or(DeviceError::Tampered)?,
                len: a.len,
            }),
            None => None,
        };
        let state = AccountState {
            secret_key,
            checkpoints,
            pending,
            audit,
        };
        let want = self.mac(account, &state, ak);
        let got = hex::decode(&e.mac).map_err(|_| DeviceError::Tampered)?;
        if !bool::from(subtle::ConstantTimeEq::ct_eq(&want[..], &got[..])) {
            return Err(DeviceError::Tampered);
        }
        Ok(Some(state))
    }

    /// Replace an account's entry in memory only. Use [`DeviceState::commit_account`]
    /// to persist.
    pub fn set_account(&mut self, account: &Id, ak: &AccountKey, state: &AccountState) -> Result<(), DeviceError> {
        let entry = EntryV1 {
            secret_key: state
                .secret_key
                .as_ref()
                .map(|k| self.store_secret_key(account, k))
                .transpose()?,
            vaults: write_cps(&state.checkpoints),
            pending: state.pending.as_ref().map(write_cps),
            audit: state.audit.map(|a| AuditHeadV1 {
                count: a.count,
                hash: hex::encode(a.hash),
                len: a.len,
            }),
            mac: hex::encode(self.mac(account, state, ak)),
        };
        self.accounts.insert(*account, entry);
        Ok(())
    }

    /// Persist an account's state safely next to other processes and vaults: lock the
    /// device-state file, re-read it, require every checkpoint already on disk for this
    /// account to be part of this session's verified history (`in_history`), replace
    /// only this account's entry, write atomically. A checkpoint some other session
    /// advanced past us, or onto a different history, makes this fail with `Stale`.
    pub fn commit_account(
        &mut self,
        account: &Id,
        ak: &AccountKey,
        state: &AccountState,
        in_history: &dyn Fn(&Checkpoint) -> bool,
    ) -> Result<(), DeviceError> {
        self.save_account(account, ak, state, Some(in_history), true)
    }

    /// [`DeviceState::commit_account`] that also drops an unfinished restore's pending
    /// state: after a password or KDF change, the file that restore wrote is under the
    /// old password and must not be accepted any more.
    pub fn commit_account_dropping_pending(
        &mut self,
        account: &Id,
        ak: &AccountKey,
        state: &AccountState,
        in_history: &dyn Fn(&Checkpoint) -> bool,
    ) -> Result<(), DeviceError> {
        self.save_account(account, ak, state, Some(in_history), false)
    }

    fn save_account(
        &mut self,
        account: &Id,
        ak: &AccountKey,
        state: &AccountState,
        in_history: Option<&dyn Fn(&Checkpoint) -> bool>,
        carry_pending: bool,
    ) -> Result<(), DeviceError> {
        self.save_entry(account, ak, state, in_history, carry_pending, None)
    }

    /// Record that this device's audit log of `account` now stands at `head`: same
    /// locking, re-read and atomic write as [`DeviceState::commit_account`], changing
    /// only the audit head (the rest of the entry stays as on disk). Refuses to move
    /// it back (`Stale`): two writers of one log take its lock, so a lower head on
    /// this call means another session already wrote past it.
    pub fn commit_audit(&mut self, account: &Id, ak: &AccountKey, head: AuditHead) -> Result<(), DeviceError> {
        self.save_entry(
            account,
            ak,
            &AccountState::default(),
            None,
            true,
            Some(AuditChange::Set(head)),
        )
    }

    /// Forget the audit head (after the log was set aside by `audit reset`).
    pub fn forget_audit(&mut self, account: &Id, ak: &AccountKey) -> Result<(), DeviceError> {
        self.save_entry(
            account,
            ak,
            &AccountState::default(),
            None,
            true,
            Some(AuditChange::Forget),
        )
    }

    fn save_entry(
        &mut self,
        account: &Id,
        ak: &AccountKey,
        state: &AccountState,
        in_history: Option<&dyn Fn(&Checkpoint) -> bool>,
        carry_pending: bool,
        audit: Option<AuditChange>,
    ) -> Result<(), DeviceError> {
        if let Some(dir) = self.path.parent() {
            fsutil::create_private_dir(dir)?;
        }
        if !self.resolved {
            self.path = fsutil::canonical(&self.path)?;
            self.resolved = true;
        }
        let lock = passback_harden::fs::open_lock_private(&lock_path(&self.path)?)?;
        lock.lock()?;
        fsutil::remove_abandoned_temps(&self.path)?;

        let mut fresh = Self::read(self.path.clone(), true)?;
        if fresh.persisted_id && fresh.device_id != self.device_id {
            if self.persisted_id {
                // The file we loaded was replaced under us (reset elsewhere, or tampering).
                return Err(DeviceError::Tampered);
            }
            // We started before any device state existed and another process saved
            // first: adopt its device id (our entry's MAC is recomputed below).
        } else {
            fresh.device_id = self.device_id;
        }
        // An unfinished restore's pending state (see [`AccountState::pending`]) is kept
        // by ordinary saves: dropping it would leave the restored file, if it is the
        // one written, unopenable. It goes only once this session's history contains
        // it (the restored file was opened and moved on), or by a rewind.
        let mut carried = None;
        // The audit head always comes from disk (or from `audit` when that is what
        // this save is for): a session's own copy may be behind the log.
        let on_disk_audit = fresh.account(account, ak).ok().flatten().and_then(|s| s.audit);
        if let Some(change) = audit {
            let new = match change {
                AuditChange::Set(new) => {
                    if on_disk_audit.is_some_and(|old| old.count > new.count || old.len > new.len) {
                        return Err(DeviceError::Stale);
                    }
                    Some(new)
                }
                AuditChange::Forget => None,
            };
            let current = fresh.account(account, ak)?.unwrap_or_default();
            let with = AccountState { audit: new, ..current };
            fresh.set_account(account, ak, &with)?;
            return fresh.finish_save(self);
        }
        match in_history {
            Some(in_history) => {
                if let Some(on_disk) = fresh.account(account, ak)? {
                    if on_disk.checkpoints.values().any(|cp| !in_history(cp)) {
                        return Err(DeviceError::Stale);
                    }
                    carried = on_disk
                        .pending
                        .filter(|p| carry_pending && p.values().any(|cp| !in_history(cp)));
                }
            }
            // A rewind replaces only the entry this session read: if anyone saved it
            // since, they may have advanced it, and moving it back would undo that.
            None => {
                let unchanged = match (fresh.accounts.get(account), self.accounts.get(account)) {
                    (None, None) => true,
                    (Some(a), Some(b)) => same_entry(a, b),
                    _ => false,
                };
                if !unchanged {
                    return Err(DeviceError::Stale);
                }
            }
        }
        let with = AccountState {
            secret_key: state.secret_key.as_ref().map(|k| SecretKey::from_bytes(*k.expose())),
            checkpoints: state.checkpoints.clone(),
            pending: match carried {
                Some(pending) if state.pending.is_none() => Some(pending),
                _ => state.pending.clone(),
            },
            audit: on_disk_audit,
        };
        fresh.set_account(account, ak, &with)?;
        fresh.finish_save(self)
        // `lock` (taken above) is released when this returns.
    }

    /// Write `self` (a fresh copy with one entry changed, under the lock) and make it
    /// `into`'s state.
    fn finish_save(mut self, into: &mut DeviceState) -> Result<(), DeviceError> {
        // A binding key that doesn't open here (copied from another machine, or its
        // key is gone) protects nothing on this one: Secret Keys saved from now on
        // are stored plain (see `store_secret_key`), and it goes.
        if self
            .binding
            .as_ref()
            .is_some_and(|b| !crate::binding::usable(b, &self.device_id))
        {
            self.binding = None;
        }
        let bytes = self.to_bytes()?;
        if bytes.len() as u64 > MAX_DEVICE_FILE {
            return Err(DeviceError::Corrupt(into.path.clone()));
        }
        fsutil::write_atomic(&into.path, &bytes)?;
        self.persisted_id = true;
        *into = self;
        Ok(())
    }

    /// Replace an account's checkpoints with `state` even if that moves them back:
    /// only for a backup restore or a device reset the user confirmed. Same locking,
    /// re-read and atomic write as [`DeviceState::commit_account`], without the check
    /// that refuses a lower checkpoint.
    /// An entry on disk that no longer verifies (edited outside Passback) is replaced
    /// too: this is how the user gets past [`DeviceError::Tampered`]. Compare and
    /// replace: if the entry on disk is no longer the one this handle read (or last
    /// wrote), nothing is written and the result is [`DeviceError::Stale`].
    pub fn rewind_account(&mut self, account: &Id, ak: &AccountKey, state: &AccountState) -> Result<(), DeviceError> {
        self.save_account(account, ak, state, None, false)
    }

    /// An account's quick-unlock enrolment on this device, as stored (unverified: the
    /// wrap authenticates itself when used). A malformed one reads as none.
    pub fn quick(&self, account: &Id) -> Option<QuickEntry> {
        self.quick_in(Slot::Hardware, account)
    }

    /// An account's enrolment in `slot`, as stored (see [`DeviceState::quick`]).
    pub fn quick_in(&self, slot: Slot, account: &Id) -> Option<QuickEntry> {
        self.slot(slot).get(account).and_then(QuickEntry::from_v1)
    }

    fn slot(&self, slot: Slot) -> &BTreeMap<Id, QuickV1> {
        match slot {
            Slot::Hardware => &self.quick,
            Slot::Passkey => &self.passkeys,
        }
    }

    /// Accounts with a quick-unlock enrolment here.
    pub fn quick_accounts(&self) -> Vec<Id> {
        self.quick.keys().copied().collect()
    }

    /// Change quick-unlock enrolments, persisted the way every save is (device-state
    /// lock, fresh re-read, atomic write); no account key needed. `f` gets the
    /// enrolments as on disk and returns what to keep for each account it touches.
    pub fn update_quick<R>(
        &mut self,
        f: impl FnOnce(&mut BTreeMap<Id, Option<QuickEntry>>) -> R,
    ) -> Result<R, DeviceError> {
        self.update_slot(Slot::Hardware, f)
    }

    /// [`DeviceState::update_quick`] for `slot`.
    pub fn update_slot<R>(
        &mut self,
        slot: Slot,
        f: impl FnOnce(&mut BTreeMap<Id, Option<QuickEntry>>) -> R,
    ) -> Result<R, DeviceError> {
        self.update(|fresh| {
            let map = match slot {
                Slot::Hardware => &mut fresh.quick,
                Slot::Passkey => &mut fresh.passkeys,
            };
            let mut view: BTreeMap<Id, Option<QuickEntry>> =
                map.iter().map(|(k, v)| (*k, QuickEntry::from_v1(v))).collect();
            let r = f(&mut view);
            *map = view
                .into_iter()
                .filter_map(|(k, v)| v.map(|v| (k, v.to_v1())))
                .collect();
            r
        })
    }

    /// The kill-switch generation as last read.
    pub fn quick_gen(&self) -> u64 {
        self.quick_gen
    }

    /// Add an enrolment in `slot`, unless the kill switch was used since generation
    /// `seen` (then nothing is written and the result is false).
    pub(crate) fn enroll_slot(
        &mut self,
        slot: Slot,
        account: &Id,
        e: QuickEntry,
        seen: u64,
    ) -> Result<bool, DeviceError> {
        self.update(|fresh| {
            if fresh.quick_gen != seen {
                return false;
            }
            let map = match slot {
                Slot::Hardware => &mut fresh.quick,
                Slot::Passkey => &mut fresh.passkeys,
            };
            map.insert(*account, e.to_v1());
            true
        })
    }

    /// Remove every enrolment of both slots and move the kill-switch generation on.
    /// How many there were.
    pub(crate) fn kill_quick(&mut self) -> Result<usize, DeviceError> {
        self.update(|fresh| {
            let n = fresh.quick.len() + fresh.passkeys.len();
            fresh.quick.clear();
            fresh.passkeys.clear();
            fresh.quick_gen = fresh.quick_gen.wrapping_add(1);
            n
        })
    }

    /// Read again from disk (another process or session may have changed it).
    pub(crate) fn reload(&mut self) -> Result<(), DeviceError> {
        let fresh = Self::read(self.path.clone(), self.resolved)?;
        if fresh.persisted_id && self.persisted_id && fresh.device_id != self.device_id {
            return Err(DeviceError::Tampered);
        }
        if fresh.persisted_id {
            *self = fresh;
        }
        Ok(())
    }

    /// Change device-wide parts (quick unlock, binding) under the lock, on a fresh
    /// read, and write.
    fn update<R>(&mut self, f: impl FnOnce(&mut DeviceState) -> R) -> Result<R, DeviceError> {
        if let Some(dir) = self.path.parent() {
            fsutil::create_private_dir(dir)?;
        }
        if !self.resolved {
            self.path = fsutil::canonical(&self.path)?;
            self.resolved = true;
        }
        let lock = passback_harden::fs::open_lock_private(&lock_path(&self.path)?)?;
        lock.lock()?;
        fsutil::remove_abandoned_temps(&self.path)?;
        let mut fresh = Self::read(self.path.clone(), true)?;
        if fresh.persisted_id && self.persisted_id && fresh.device_id != self.device_id {
            return Err(DeviceError::Tampered);
        }
        if !fresh.persisted_id {
            fresh.device_id = self.device_id;
        }
        let r = f(&mut fresh);
        fresh.finish_save(self)?;
        Ok(r)
    }

    /// Serialized file contents (zeroized when dropped: they include Secret Keys).
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, DeviceError> {
        let f = FileV1 {
            v: 1,
            device_id: hex::encode(self.device_id),
            accounts: self.accounts.iter().map(|(k, e)| (hex::encode(k), e.clone())).collect(),
            quick: self.quick.iter().map(|(k, e)| (hex::encode(k), e.clone())).collect(),
            passkeys: self.passkeys.iter().map(|(k, e)| (hex::encode(k), e.clone())).collect(),
            binding: self.binding.clone(),
            quick_gen: self.quick_gen,
        };
        // Serialize into a buffer that is allocated once and never grows: a reallocation
        // would leave a copy of the Secret Keys in freed memory. Anything larger than
        // the read limit is refused anyway.
        let mut buf = Zeroizing::new(Vec::with_capacity(MAX_DEVICE_FILE as usize + 1));
        serde_json::to_writer_pretty(NoGrow(&mut buf), &f).map_err(|_| DeviceError::Corrupt(self.path.clone()))?;
        Ok(buf)
    }

    fn mac(&self, account: &Id, state: &AccountState, ak: &AccountKey) -> [u8; 32] {
        // Sized up front: the buffer holds the Secret Key and must never be reallocated
        // (a reallocation would leave a copy in freed memory).
        let pending =
            state.pending.as_ref().map_or(0, |p| 5 + p.len() * 56) + if state.audit.is_some() { 49 } else { 0 };
        let mut w = Writer::with_capacity(16 + 16 + 1 + 16 + 4 + state.checkpoints.len() * 56 + pending);
        w.fixed(&self.device_id).fixed(account);
        match &state.secret_key {
            Some(k) => w.u8(1).fixed(k.expose()),
            None => w.u8(0),
        };
        w.u32(state.checkpoints.len() as u32);
        for c in state.checkpoints.values() {
            w.fixed(&c.to_bytes());
        }
        // Only when present, so entries without one keep their MAC input exactly.
        if let Some(p) = &state.pending {
            w.u8(1).u32(p.len() as u32);
            for c in p.values() {
                w.fixed(&c.to_bytes());
            }
        }
        if let Some(a) = &state.audit {
            w.u8(2).u64(a.count).fixed(&a.hash).u64(a.len);
        }
        let input = Zeroizing::new(w.finish());
        let key = hash::hkdf_key(ak.key().expose(), b"", b"passback/v1/device-state-mac");
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key.expose()).expect("any key length");
        m.update(&input);
        m.finalize().into_bytes().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn always(_: &Checkpoint) -> bool {
        true
    }

    fn state_at(path: &std::path::Path, accounts: &[(Id, &AccountKey)]) -> DeviceState {
        let mut s = DeviceState::load(path.to_path_buf()).unwrap();
        for (id, k) in accounts {
            s.commit_account(id, k, &AccountState::default(), &always).unwrap();
        }
        s
    }

    #[test]
    fn a_session_writing_at_the_new_location_during_a_move_keeps_the_moved_accounts() {
        let d = tempfile::tempdir().unwrap();
        let (old, new) = (d.path().join("old/device.json"), d.path().join("new/device.json"));
        let (a, b) = ([1u8; 16], [2u8; 16]);
        let (ka, kb) = (AccountKey::generate().unwrap(), AccountKey::generate().unwrap());
        let moved_id = state_at(&old, &[(a, &ka)]).device_id();
        // Loaded before the move: the new location is still empty.
        let mut writer = DeviceState::load(new.clone()).unwrap();
        assert_eq!(move_state(&old, &new).unwrap(), Move::Moved);
        writer
            .commit_account(&b, &kb, &AccountState::default(), &always)
            .unwrap();
        let on_disk = DeviceState::load(new).unwrap();
        assert_eq!(on_disk.device_id(), moved_id);
        assert!(on_disk.account(&a, &ka).unwrap().is_some(), "moved account kept");
        assert!(on_disk.account(&b, &kb).unwrap().is_some());
        assert!(matches!(DeviceState::load(old), Err(DeviceError::Moved(_))));
    }

    #[test]
    fn a_move_cut_short_is_completed_and_another_devices_state_is_never_overwritten() {
        let d = tempfile::tempdir().unwrap();
        let (old, new) = (d.path().join("old/device.json"), d.path().join("new/device.json"));
        let (a, b) = ([1u8; 16], [2u8; 16]);
        let (ka, kb) = (AccountKey::generate().unwrap(), AccountKey::generate().unwrap());

        // Copied, then cut short before the note; an old build then added account b.
        state_at(&old, &[(a, &ka)]);
        crate::fsutil::create_private_dir(new.parent().unwrap()).unwrap();
        std::fs::copy(&old, &new).unwrap();
        state_at(&old, &[(b, &kb)]);
        assert_eq!(move_state(&old, &new).unwrap(), Move::Moved);
        let on_disk = DeviceState::load(new.clone()).unwrap();
        assert!(on_disk.account(&a, &ka).unwrap().is_some());
        assert!(on_disk.account(&b, &kb).unwrap().is_some(), "b was merged, not dropped");
        assert_eq!(move_state(&old, &new).unwrap(), Move::Nothing, "runs once");

        // Two unrelated device states: neither is touched.
        let (old, new) = (d.path().join("o2/device.json"), d.path().join("n2/device.json"));
        state_at(&old, &[(a, &ka)]);
        state_at(&new, &[(b, &kb)]);
        let (before_old, before_new) = (std::fs::read(&old).unwrap(), std::fs::read(&new).unwrap());
        assert_eq!(move_state(&old, &new).unwrap(), Move::BothExist);
        assert_eq!(std::fs::read(&old).unwrap(), before_old);
        assert_eq!(std::fs::read(&new).unwrap(), before_new);
    }

    fn at_seq(path: &std::path::Path, account: &Id, key: &AccountKey, seq: u64, head: u8) {
        let mut s = DeviceState::load(path.to_path_buf()).unwrap();
        let v = [9u8; 16];
        let cp = Checkpoint {
            vault_id: v,
            seq,
            head: [head; 32],
        };
        let state = AccountState {
            secret_key: None,
            checkpoints: [(v, cp)].into(),
            pending: None,
            audit: None,
        };
        s.commit_account(account, key, &state, &always).unwrap();
    }

    fn seq_at(path: &std::path::Path, account: &Id, key: &AccountKey) -> (u64, u8) {
        let st = DeviceState::load(path.to_path_buf()).unwrap();
        let cps = st.account(account, key).unwrap().unwrap().checkpoints;
        let cp = &cps[&[9u8; 16]];
        (cp.seq, cp.head[0])
    }

    /// A rewind (restore, reset, promoting a pending restore) only replaces the entry
    /// its session read: a session that read it before another one moved it forward
    /// gets `Stale` and writes nothing, so it can't undo that progress.
    #[test]
    fn a_rewind_never_replaces_an_entry_saved_since_it_was_read() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("device.json");
        let a = [1u8; 16];
        let ka = AccountKey::generate().unwrap();
        at_seq(&path, &a, &ka, 5, 5);
        let cp = |seq, head| {
            let v = [9u8; 16];
            BTreeMap::from([(
                v,
                Checkpoint {
                    vault_id: v,
                    seq,
                    head: [head; 32],
                },
            )])
        };
        let state = |cps, pending| AccountState {
            secret_key: None,
            checkpoints: cps,
            pending,
            audit: None,
        };
        // Two sessions read the same entry (say, one with a pending restore).
        let mut first = DeviceState::load(path.clone()).unwrap();
        let mut second = DeviceState::load(path.clone()).unwrap();
        first.rewind_account(&a, &ka, &state(cp(2, 2), None)).unwrap();
        // The first session moves on; the second one's rewind must not undo that.
        first
            .commit_account(&a, &ka, &state(cp(3, 3), None), &|_| true)
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(matches!(
            second.rewind_account(&a, &ka, &state(cp(2, 2), None)),
            Err(DeviceError::Stale)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(seq_at(&path, &a, &ka), (3, 3));
        // The session that wrote last may rewind again (its read is current).
        first.rewind_account(&a, &ka, &state(cp(1, 1), None)).unwrap();
        assert_eq!(seq_at(&path, &a, &ka), (1, 1));
    }

    /// Loaded through a symlink, device state is saved at its target (the link
    /// stays), so a session using the real path sees the advanced checkpoint.
    #[cfg(unix)]
    #[test]
    fn device_state_used_through_a_symlink_is_saved_at_its_target() {
        let d = tempfile::tempdir().unwrap();
        let a = [1u8; 16];
        let ka = AccountKey::generate().unwrap();
        let real = d.path().join("device.json");
        at_seq(&real, &a, &ka, 1, 1);
        let alias = d.path().join("alias.json");
        std::os::unix::fs::symlink("device.json", &alias).unwrap();
        at_seq(&alias, &a, &ka, 2, 2);
        assert!(std::fs::symlink_metadata(&alias).unwrap().file_type().is_symlink());
        assert_eq!(seq_at(&real, &a, &ka), (2, 2));
    }

    /// Every load cleans up copies a writer left when it died (they hold Secret
    /// Keys), even when nothing is saved afterwards.
    #[test]
    fn loading_removes_copies_left_by_a_writer_that_died() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("device.json");
        state_at(&path, &[]);
        let left = d.path().join(".device.json.0123456789abcdef.tmp");
        std::fs::write(&left, b"secret keys").unwrap();
        DeviceState::load(path).unwrap();
        assert!(!left.exists());
    }

    #[test]
    fn a_retried_move_with_differing_entries_changes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let a = [1u8; 16];
        let ka = AccountKey::generate().unwrap();
        // Whether a higher sequence descends from the other copy or forked can't be
        // told without the vault, so any difference leaves both files as they are:
        // old ahead, new ahead (possibly a fork from before 6), same seq other head.
        for (i, (old_seq, new_seq)) in [((6, 6), (5, 5)), ((6, 1), (7, 7)), ((6, 1), (6, 2))]
            .into_iter()
            .enumerate()
        {
            let (old, new) = (
                d.path().join(format!("o{i}/device.json")),
                d.path().join(format!("n{i}/device.json")),
            );
            at_seq(&old, &a, &ka, 5, 5);
            crate::fsutil::create_private_dir(new.parent().unwrap()).unwrap();
            std::fs::copy(&old, &new).unwrap();
            at_seq(&old, &a, &ka, old_seq.0, old_seq.1);
            if new_seq != (5, 5) {
                at_seq(&new, &a, &ka, new_seq.0, new_seq.1);
            }
            let (bo, bn) = (std::fs::read(&old).unwrap(), std::fs::read(&new).unwrap());
            assert_eq!(move_state(&old, &new).unwrap(), Move::BothExist, "case {i}");
            assert_eq!((std::fs::read(&old).unwrap(), std::fs::read(&new).unwrap()), (bo, bn));
            assert_eq!(seq_at(&old, &a, &ka), old_seq);
        }

        // Identical entries (the move was cut short and nothing ran since) complete it.
        let (old, new) = (d.path().join("o9/device.json"), d.path().join("n9/device.json"));
        at_seq(&old, &a, &ka, 5, 5);
        crate::fsutil::create_private_dir(new.parent().unwrap()).unwrap();
        std::fs::copy(&old, &new).unwrap();
        assert_eq!(move_state(&old, &new).unwrap(), Move::Moved);
        assert_eq!(seq_at(&new, &a, &ka), (5, 5));
    }

    /// Only real device state is moved: a symlink or a malformed file at the old
    /// location is refused, and nothing is written anywhere (not the new location,
    /// not a "moved" note over the file a symlink points to).
    #[test]
    fn a_symlinked_or_malformed_old_file_is_refused_and_nothing_is_written() {
        let d = tempfile::tempdir().unwrap();
        let old = d.path().join("old").join("device.json");
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        let new = d.path().join("new").join("device.json");

        std::fs::write(&old, b"not device state").unwrap();
        // A temp next to it (maybe the only good copy) stays too.
        let temp = old.with_file_name(".device.json.0123456789abcdef.tmp");
        std::fs::write(&temp, b"recoverable").unwrap();
        assert!(move_state(&old, &new).is_err());
        assert_eq!(std::fs::read(&old).unwrap(), b"not device state");
        assert_eq!(std::fs::read(&temp).unwrap(), b"recoverable");
        assert!(!new.exists());
        // Also when the new location already holds state.
        let k = AccountKey::generate().unwrap();
        state_at(&new, &[([4u8; 16], &k)]);
        let at_new = std::fs::read(&new).unwrap();
        assert!(move_state(&old, &new).is_err());
        assert_eq!(std::fs::read(&new).unwrap(), at_new);
        assert_eq!(std::fs::read(&temp).unwrap(), b"recoverable");
        std::fs::remove_file(&temp).unwrap();
        std::fs::remove_dir_all(new.parent().unwrap()).unwrap();

        #[cfg(unix)]
        {
            let victim = d.path().join("victim.txt");
            std::fs::write(&victim, b"someone's file").unwrap();
            std::fs::remove_file(&old).unwrap();
            std::os::unix::fs::symlink(&victim, &old).unwrap();
            assert!(move_state(&old, &new).is_err());
            assert_eq!(std::fs::read(&victim).unwrap(), b"someone's file");
            assert!(std::fs::symlink_metadata(&old).unwrap().file_type().is_symlink());
            assert!(!new.exists());
            // Even when the target is real device state.
            std::fs::remove_file(&victim).unwrap();
            let k = AccountKey::generate().unwrap();
            state_at(&victim, &[([3u8; 16], &k)]);
            let before = std::fs::read(&victim).unwrap();
            assert!(move_state(&old, &new).is_err());
            assert_eq!(std::fs::read(&victim).unwrap(), before);
            assert!(!new.exists());
        }
    }

    /// A FIFO planted at the old location is refused at once; nothing waits on it.
    #[cfg(unix)]
    #[test]
    fn a_fifo_at_the_old_location_is_refused_without_waiting() {
        let d = tempfile::tempdir().unwrap();
        let old = d.path().join("old").join("device.json");
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&old)
                .status()
                .unwrap()
                .success()
        );
        let new = d.path().join("new").join("device.json");
        let (tx, rx) = std::sync::mpsc::channel();
        let (o, n) = (old.clone(), new.clone());
        std::thread::spawn(move || {
            let _ = tx.send(move_state(&o, &n).is_err());
        });
        let refused = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("migration blocked on a FIFO");
        assert!(refused);
        assert!(!new.exists());
    }

    /// A session that loaded the old location before the move can't save there
    /// afterwards: the "moved" note stays.
    #[test]
    fn a_session_loaded_before_the_move_cannot_save_at_the_old_location() {
        let d = tempfile::tempdir().unwrap();
        let (old, new) = (d.path().join("old/device.json"), d.path().join("new/device.json"));
        let a = [1u8; 16];
        let ka = AccountKey::generate().unwrap();
        let mut stale = state_at(&old, &[(a, &ka)]);
        assert_eq!(move_state(&old, &new).unwrap(), Move::Moved);
        let note = std::fs::read(&old).unwrap();
        assert!(matches!(
            stale.commit_account(&a, &ka, &AccountState::default(), &always),
            Err(DeviceError::Moved(_))
        ));
        assert_eq!(std::fs::read(&old).unwrap(), note);
    }

    /// An old location that can't be read is an error, not "nothing to move": going
    /// on would start fresh device state without its checkpoints.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_old_location_is_an_error_not_nothing_to_move() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("passback");
        let old = root.join("device").join("device.json");
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::fs::write(&old, b"{}").unwrap();
        let new = d.path().join("passback-device").join("device.json");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable = std::fs::metadata(old.parent().unwrap()).is_ok();
        let r = move_state(&old, &new);
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        if readable {
            return; // running as root: permissions don't stop it
        }
        assert!(r.is_err(), "{r:?}");
        assert!(!new.exists());
        assert_eq!(std::fs::read(&old).unwrap(), b"{}");
    }

    #[test]
    fn a_move_refuses_one_location_for_both_and_removes_abandoned_copies() {
        let d = tempfile::tempdir().unwrap();
        let a = [1u8; 16];
        let ka = AccountKey::generate().unwrap();
        let old = d.path().join("o/device.json");
        at_seq(&old, &a, &ka, 1, 1);
        let alias = d.path().join("o/../o/device.json");
        assert!(move_state(&old, &old).is_err());
        assert!(move_state(&old, &alias).is_err());

        // An old process died while writing a full copy (with the Secret Key).
        let abandoned = d.path().join("o/.device.json.00112233445566ff.tmp");
        std::fs::copy(&old, &abandoned).unwrap();
        let new = d.path().join("n/device.json");
        assert_eq!(move_state(&old, &new).unwrap(), Move::Moved);
        assert!(!abandoned.exists(), "the abandoned copy was removed");

        // Interrupted after the note was written but before any cleanup: a later
        // run still removes copies at both locations, though nothing is moved.
        let late_old = d.path().join("o/.device.json.aaaaaaaaaaaaaaaa.tmp");
        let late_new = d.path().join("n/.device.json.bbbbbbbbbbbbbbbb.tmp");
        std::fs::copy(&new, &late_old).unwrap();
        std::fs::copy(&new, &late_new).unwrap();
        assert_eq!(move_state(&old, &new).unwrap(), Move::Nothing);
        assert!(!late_old.exists());
        // The destination's own writer cleans its location under its lock.
        DeviceState::load(new.clone())
            .unwrap()
            .commit_account(&a, &ka, &AccountState::default(), &always)
            .unwrap();
        assert!(!late_new.exists());

        // Old state never written completely: only the abandoned copy is there.
        let only_tmp = d.path().join("o3/.device.json.cccccccccccccccc.tmp");
        crate::fsutil::create_private_dir(only_tmp.parent().unwrap()).unwrap();
        std::fs::copy(&new, &only_tmp).unwrap();
        assert_eq!(
            move_state(&d.path().join("o3/device.json"), &d.path().join("n3/device.json")).unwrap(),
            Move::Nothing
        );
        assert!(!only_tmp.exists());
    }

    #[test]
    fn processes_starting_before_any_device_state_exists_both_keep_their_entries() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("device/device.json");
        // Both load while the file doesn't exist yet, so each generates its own id.
        let mut first = DeviceState::load(path.clone()).unwrap();
        let mut second = DeviceState::load(path.clone()).unwrap();
        assert_ne!(first.device_id(), second.device_id());
        let (a, b) = ([1u8; 16], [2u8; 16]);
        let (ka, kb) = (AccountKey::generate().unwrap(), AccountKey::generate().unwrap());
        first
            .commit_account(&a, &ka, &AccountState::default(), &always)
            .unwrap();
        second
            .commit_account(&b, &kb, &AccountState::default(), &always)
            .expect("must adopt, not report tampering");
        assert_eq!(second.device_id(), first.device_id(), "second adopted the persisted id");

        let on_disk = DeviceState::load(path).unwrap();
        assert!(on_disk.account(&a, &ka).unwrap().is_some());
        assert!(on_disk.account(&b, &kb).unwrap().is_some());
    }

    const CHILD_DEVICE: &str = "PASSBACK_TEST_DEVICE_CHILD";

    /// The test key of account `[n; 16]`, the same in every process: generated by
    /// the parent and handed over wrapped under a fixed key.
    fn child_key(dir: &std::path::Path, n: u8) -> AccountKey {
        let bytes = std::fs::read(dir.join(format!("key-{n}"))).unwrap();
        let sealed =
            passback_crypto::aead::SealedBox::decode(&mut passback_crypto::wire::Reader::new(&bytes), 64).unwrap();
        let wrap = passback_crypto::secret::Key32::from_slice(&[n; 32]).unwrap();
        AccountKey::unwrap(&wrap, &[n; 16], &sealed).unwrap()
    }

    /// Child entry point: say it is ready, wait for "go", then commit account
    /// `[n; 16]` to the shared device state several times.
    #[test]
    #[ignore]
    fn device_child_entry() {
        let Ok(spec) = std::env::var(CHILD_DEVICE) else { return };
        let (n, dir) = spec.split_once(':').unwrap();
        let (n, dir) = (n.parse::<u8>().unwrap(), std::path::Path::new(dir));
        let k = child_key(dir, n);
        std::fs::write(dir.join(format!("ready-{n}")), b"").unwrap();
        while !dir.join("go").exists() {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        for _ in 0..5 {
            let mut s = DeviceState::load(dir.join("device").join("device.json")).unwrap();
            s.commit_account(&[n; 16], &k, &AccountState::default(), &always)
                .unwrap();
        }
    }

    /// Kills and reaps a child on every exit path, a failed assertion included.
    struct Reaped(std::process::Child);

    impl Drop for Reaped {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Processes committing their own accounts to one device-state file, started
    /// together: every account survives, with a valid MAC (each commit re-reads
    /// under the lock).
    #[test]
    fn concurrent_processes_committing_accounts_all_keep_theirs() {
        use std::time::{Duration, Instant};
        const N: u8 = 4;
        let d = tempfile::tempdir().unwrap();
        let keys: Vec<AccountKey> = (1..=N).map(|_| AccountKey::generate().unwrap()).collect();
        for (n, k) in (1..=N).zip(&keys) {
            let wrap = passback_crypto::secret::Key32::from_slice(&[n; 32]).unwrap();
            std::fs::write(
                d.path().join(format!("key-{n}")),
                k.wrap(&wrap, &[n; 16]).unwrap().to_bytes(),
            )
            .unwrap();
        }
        let exe = std::env::current_exe().unwrap();
        // Each child is guarded as soon as it exists.
        let mut children: Vec<Reaped> = (1..=N)
            .map(|n| {
                Reaped(
                    std::process::Command::new(&exe)
                        .args([
                            "--exact",
                            "device::tests::device_child_entry",
                            "--ignored",
                            "--test-threads=1",
                        ])
                        .env(CHILD_DEVICE, format!("{n}:{}", d.path().display()))
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                        .unwrap(),
                )
            })
            .collect();
        let start = Instant::now();
        let deadline = Duration::from_secs(120);
        // Everyone ready before anyone commits.
        while !(1..=N).all(|n| d.path().join(format!("ready-{n}")).exists()) {
            assert!(start.elapsed() < deadline, "children never got ready");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::fs::write(d.path().join("go"), b"").unwrap();
        for c in &mut children {
            let status = loop {
                if let Some(st) = c.0.try_wait().unwrap() {
                    break st;
                }
                assert!(start.elapsed() < deadline, "a child hung");
                std::thread::sleep(Duration::from_millis(20));
            };
            assert!(status.success());
        }
        let on_disk = DeviceState::load(d.path().join("device").join("device.json")).unwrap();
        for (n, k) in (1..=N).zip(&keys) {
            assert!(
                on_disk.account(&[n; 16], k).unwrap().is_some(),
                "account {n} lost or its MAC invalid"
            );
        }
    }

    #[test]
    fn debug_output_of_account_state_does_not_show_the_secret_key() {
        let sk = SecretKey::from_bytes([0xab; 16]);
        let text = sk.to_display().to_string();
        let state = AccountState {
            secret_key: Some(sk),
            checkpoints: BTreeMap::new(),
            pending: None,
            audit: None,
        };
        let printed = format!("{state:?}");
        assert!(!printed.contains(&text) && !printed.contains("171"), "{printed}");
        assert!(printed.contains("redacted"));
    }

    #[test]
    fn writes_above_the_read_limit_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("device/device.json");
        let mut state = DeviceState::load(path.clone()).unwrap();
        let ak = AccountKey::generate().unwrap();
        // Enough checkpoints that the file would exceed MAX_DEVICE_FILE.
        let checkpoints = (0..12_000u32)
            .map(|i| {
                let mut id = [0u8; 16];
                id[..4].copy_from_slice(&i.to_be_bytes());
                (
                    id,
                    Checkpoint {
                        vault_id: id,
                        seq: 1,
                        head: [7; 32],
                    },
                )
            })
            .collect();
        let big = AccountState {
            secret_key: None,
            checkpoints,
            pending: None,
            audit: None,
        };
        assert!(matches!(
            state.commit_account(&[1; 16], &ak, &big, &always),
            Err(DeviceError::Corrupt(_))
        ));
        assert!(!path.exists(), "an unreadable device file must never be written");
    }
}

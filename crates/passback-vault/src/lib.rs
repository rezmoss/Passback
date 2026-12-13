//! The unlocked vault: what the CLI (and later the daemon, MCP server and sync
//! server) work with.
//!
//! The whole vault is one `.pbv` file (see `passback_format::file`), plus a small
//! local device-state file (checkpoints and Secret Key, never synced).
//!
//! Opening a vault always: unlocks the account (header MAC, identity, whole-file
//! signature), replays and verifies every vault's signed commit chain, and checks
//! each vault against this device's checkpoint, so a rolled-back, forked or partly
//! hidden vault is refused.
//!
//! Writes go in a fixed order: the new file is written atomically first (temp file,
//! fsync, rename, fsync directory); only then is the device checkpoint advanced. A
//! crash in between leaves the checkpoint one commit behind, which the next open
//! repairs: no false alarm and no missed rollback. An exclusive lock file is held for
//! the whole session, so two processes can't overwrite each other's changes.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod attachments;
pub mod audit;
pub mod backups;
mod binding;
pub mod device;
mod fsutil;
pub mod generate;
pub mod genhistory;
mod hotpcounters;
pub mod item;
pub mod items;
pub mod merge;
pub mod otp;
pub mod paths;
pub mod quick;
pub mod refs;
pub mod reports;
pub mod search;
pub mod strength;
pub mod transfer;
pub mod vaults;

use std::{collections::BTreeMap, fs::File, path::PathBuf};

use passback_crypto::{kdf::KdfParams, keys::Id, secret_key::SecretKey, unlock::Factor};
use passback_format::{
    FormatError,
    commit::{Checkpoint, VaultState},
    file::{VaultFile, check_checkpoints, factor_mask, peek},
};
use zeroize::Zeroizing;

use crate::{
    device::{AccountState, DeviceError, DeviceState},
    paths::Paths,
};

/// What kind of failure, for exit codes and for callers that branch on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// Wrong password, Secret Key or key file, or a factor is missing.
    Auth,
    /// Data was tampered with, rolled back, forked or is inconsistent.
    Integrity,
    /// The vault or item doesn't exist.
    NotFound,
    /// Anything else (I/O, busy, already exists...).
    Other,
}

/// Vault errors.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    /// No vault at this path.
    #[error("no vault at {0}; run `passback init` first")]
    NotInitialized(PathBuf),
    /// A vault already exists at this path.
    #[error("a vault already exists at {0}")]
    AlreadyInitialized(PathBuf),
    /// This device's audit log is damaged (cut short, missing while recorded, edited
    /// or not matching its head). Nothing is logged or opened past it until it is set
    /// aside (`audit::reset`).
    #[error("this device's audit log is damaged ({0}); `passback audit reset` sets it aside and starts a new one")]
    AuditDamaged(&'static str),
    /// Another Passback process has this vault open.
    #[error("the vault is in use by another Passback process")]
    Busy,
    /// A previous write on this handle failed; its in-memory state can't be trusted.
    #[error("an earlier write failed; reopen the vault")]
    Poisoned,
    /// The configured paths are unusable (e.g. the vault and device state collide).
    #[error("invalid paths: {0}")]
    BadPaths(&'static str),
    /// This vault needs a Secret Key and this device doesn't have it.
    #[error("this device doesn't know the vault's Secret Key; provide it (it's in your emergency kit)")]
    NeedSecretKey,
    /// A Secret Key was given for a vault that doesn't use one.
    #[error("this vault doesn't use a Secret Key; don't pass one")]
    SecretKeyNotUsed,
    /// Wrong password, Secret Key or key file.
    #[error("wrong password, Secret Key or key file")]
    WrongFactors,
    /// The vault failed verification.
    #[error("vault integrity check failed: {0}")]
    Integrity(FormatError),
    /// The device state failed verification or can't be read.
    #[error(transparent)]
    Device(#[from] DeviceError),
    /// No such vault.
    #[error("no such vault")]
    NoSuchVault,
    /// No such backup.
    #[error("no such backup; `passback backup list` shows them")]
    NoSuchBackup,
    /// No item matches.
    #[error("no item matches {0:?}")]
    NoSuchItem(String),
    /// The item has no such version.
    #[error("the item has no version {0}")]
    NoSuchVersion(u64),
    /// More than one item matches; the list holds `id  title` lines.
    #[error("{} items match; use the id", .0.len())]
    Ambiguous(Vec<String>),
    /// The item changed since it was read; nothing was written.
    #[error("the item changed since it was read; try again")]
    Conflict,
    /// The operation doesn't apply in the item's current state.
    #[error("{0}")]
    State(&'static str),
    /// Item content is invalid or from a newer Passback.
    #[error(transparent)]
    Item(item::ItemError),
    /// An attachment can't be added or read (too large, erased...).
    #[error("{0}")]
    Attachment(&'static str),
    /// An attachment's stored content doesn't match what the item records.
    #[error("the attachment's stored content doesn't match its record")]
    AttachmentCorrupt,
    /// A cross-reference can't be resolved.
    #[error(transparent)]
    Ref(refs::RefError),
    /// An import file can't be read.
    #[error(transparent)]
    Import(#[from] transfer::ImportError),
    /// The Pwned Passwords file can't be searched.
    #[error(transparent)]
    Pwned(#[from] reports::PwnedError),
    /// Quick unlock didn't work (the password still does).
    #[error(transparent)]
    Quick(#[from] quick::QuickError),
    /// Crypto error outside unlocking (e.g. RNG failure).
    #[error(transparent)]
    Crypto(#[from] passback_crypto::Error),
    /// I/O error.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// Test-only: a simulated crash after the vault write and before the checkpoint.
    #[cfg(test)]
    #[error("simulated crash")]
    SimulatedCrash,
}

impl VaultError {
    /// Classify the error.
    pub fn kind(&self) -> ErrorKind {
        match self {
            VaultError::NeedSecretKey
            | VaultError::WrongFactors
            | VaultError::Quick(
                quick::QuickError::WrongPin { .. }
                | quick::QuickError::WrongPasskey { .. }
                | quick::QuickError::TooManyFails,
            ) => ErrorKind::Auth,
            VaultError::Integrity(_)
            | VaultError::AttachmentCorrupt
            | VaultError::AuditDamaged(_)
            | VaultError::Device(
                DeviceError::Tampered | DeviceError::Corrupt(_) | DeviceError::Stale | DeviceError::Bound,
            ) => ErrorKind::Integrity,
            VaultError::NotInitialized(_)
            | VaultError::NoSuchVault
            | VaultError::NoSuchBackup
            | VaultError::NoSuchItem(_)
            | VaultError::NoSuchVersion(_) => ErrorKind::NotFound,
            _ => ErrorKind::Other,
        }
    }
}

impl From<FormatError> for VaultError {
    fn from(e: FormatError) -> Self {
        VaultError::Integrity(e)
    }
}

/// Result alias.
pub type Result<T> = core::result::Result<T, VaultError>;

/// Unlock inputs. The Secret Key normally comes from device state; pass one only
/// to open the vault on a new device (it's then saved on this device).
pub struct Unlock<'a> {
    /// Master password.
    pub password: &'a str,
    /// Key file contents, if the vault uses one.
    pub key_file: Option<&'a [u8]>,
    /// Secret Key, when this device doesn't have it yet.
    pub secret_key: Option<SecretKey>,
}

/// Something the user should be told about after opening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// This device had never seen this vault; its current state is now trusted.
    FirstUse {
        /// Vault id.
        vault: Id,
        /// Sequence number now trusted.
        seq: u64,
    },
    /// The Secret Key was saved on this device.
    SecretKeySaved,
}

impl Drop for Vault {
    fn drop(&mut self) {
        // Secret Keys opened from the device binding or typed in: kept only while a
        // vault is open, never past a lock or the kill switch.
        binding::forget_secrets(self.file.account().account_id());
    }
}

/// An unlocked, verified vault file.
pub struct Vault {
    paths: Paths,
    file: VaultFile,
    device: DeviceState,
    secret_key: Option<SecretKey>,
    _lock: File,
    poisoned: bool,
    /// The file was written since it was opened or last backed up.
    wrote: bool,
    /// Who this session's audit entries name (`Vault::set_client`).
    client: String,
    /// Items (vault, item) looked up one at a time (`Vault::find`) since
    /// `Vault::take_touched`.
    touched: std::sync::Mutex<Vec<(Id, Id)>>,
    /// The kill-switch generation when this vault was unlocked (see
    /// `DeviceState::enroll_slot`): fixed for its life, whatever later reloads of
    /// device state show, so a kill switch after the unlock always refuses enrolment.
    quick_gen: u64,
    #[cfg(test)]
    crash_before_checkpoint: bool,
}

/// Largest vault file accepted before reading it into memory (the format's own body
/// limit plus room for the header and signature).
pub const MAX_VAULT_FILE: u64 = (1 << 30) + (1 << 20);

fn copy_key(k: &SecretKey) -> SecretKey {
    SecretKey::from_bytes(*k.expose())
}

fn factors<'a>(password: &'a str, sk: Option<&'a SecretKey>, key_file: Option<&'a [u8]>) -> Vec<Factor<'a>> {
    let mut f = vec![Factor::Password(password)];
    if let Some(sk) = sk {
        f.push(Factor::SecretKey(sk));
    }
    if let Some(kf) = key_file {
        f.push(Factor::KeyFile(kf));
    }
    f
}

/// The public header of the vault at `paths` (KDF parameters, factors), read
/// without unlocking.
pub fn read_header(paths: &Paths) -> Result<passback_format::account::Header> {
    let paths = paths.prepare(false)?;
    backups::header_of(&paths.vault, true)
}

/// The kind of quick unlock on for the vault at `paths` on this device, without
/// unlocking (for asking the right question first).
pub fn quick_kind(paths: &Paths) -> Result<Option<quick::Kind>> {
    let header = read_header(paths)?;
    let paths = paths.clone().prepare(false)?;
    let device = DeviceState::load(paths.device.clone())?;
    Ok(quick::kind_of(&device, header.account_id()))
}

/// Quick unlock settings of the vault at `paths` on this device, without unlocking.
pub fn quick_status(paths: &Paths) -> Result<Option<quick::Status>> {
    let header = read_header(paths)?;
    let paths = paths.clone().prepare(false)?;
    let device = DeviceState::load(paths.device.clone())?;
    Ok(quick::status_of(&device, header.account_id()))
}

/// Turn quick unlock off for the vault at `paths` without unlocking (turning a way
/// in off needs no password). Whether it was on.
pub fn disable_quick(paths: &Paths) -> Result<bool> {
    let header = read_header(paths)?;
    let paths = paths.clone().prepare(false)?;
    let mut device = DeviceState::load(paths.device.clone())?;
    quick::disable(&mut device, header.account_id())
}

/// What the web page needs for passkey unlock of the vault at `paths` on this
/// device, without unlocking: the PRF input, the account id (the passkey's user
/// handle) and, if one is enrolled, its credential id and status.
pub fn passkey_info(paths: &Paths) -> Result<quick::PasskeyInfo> {
    let header = read_header(paths)?;
    let paths = paths.clone().prepare(false)?;
    let device = DeviceState::load(paths.device.clone())?;
    let account = *header.account_id();
    Ok(quick::PasskeyInfo {
        salt: quick::prf_salt(&account, &device.device_id()),
        account,
        credential_id: device.quick_in(device::Slot::Passkey, &account).map(|e| e.blob),
        status: quick::status_in(&device, device::Slot::Passkey, &account),
    })
}

/// Turn passkey unlock off for the vault at `paths` without unlocking. Whether it
/// was on.
pub fn disable_passkey(paths: &Paths) -> Result<bool> {
    let header = read_header(paths)?;
    let paths = paths.clone().prepare(false)?;
    let mut device = DeviceState::load(paths.device.clone())?;
    quick::disable_passkey(&mut device, header.account_id())
}

/// Wipe the Secret Keys this process keeps from opening vaults (sealed ones opened
/// with the device binding, ones typed in). A long-running process (the daemon) calls
/// it whenever no vault is open: after a lock, the kill switch, or a command whose
/// unlock failed.
pub fn forget_cached_secrets() {
    binding::forget_all_secrets();
}

/// Turn quick unlock off for every vault on this device (the kill switch). How many
/// were on. Needs only the device-state location.
pub fn disable_all_quick(device_path: &std::path::Path) -> Result<usize> {
    let mut device = DeviceState::load(device_path.to_path_buf())?;
    quick::disable_all(&mut device)
}

/// Unlock a vault file's account (header MAC, identity, file signature; the body
/// isn't checked yet). The Secret Key is the one given, else this device's. Returns
/// it with whether it was given.
fn unlock_file<'b>(
    bytes: &'b [u8],
    unlock: Unlock<'_>,
    device: &DeviceState,
) -> Result<(passback_format::file::Unlocked<'b>, Option<SecretKey>, bool)> {
    let (sk, provided) = pick_secret_key(bytes, unlock.secret_key, device)?;
    match VaultFile::unlock(bytes, &factors(unlock.password, sk.as_ref(), unlock.key_file)) {
        Ok(u) => Ok((u, sk, provided)),
        Err(e) => Err(auth_error(e)),
    }
}

/// [`unlock_file`] for the header alone (MAC and identity checked; the body and the
/// file signature are not): for recovering a file whose body is damaged.
fn unlock_header(
    bytes: &[u8],
    unlock: Unlock<'_>,
    device: &DeviceState,
) -> Result<(passback_format::account::Account, Option<SecretKey>)> {
    let (sk, _) = pick_secret_key(bytes, unlock.secret_key, device)?;
    match passback_format::file::unlock_header(bytes, &factors(unlock.password, sk.as_ref(), unlock.key_file)) {
        Ok(a) => Ok((a, sk)),
        Err(e) => Err(auth_error(e)),
    }
}

/// The Secret Key to unlock `bytes` with: the one given, else this device's; and
/// whether it was given.
fn pick_secret_key(bytes: &[u8], given: Option<SecretKey>, device: &DeviceState) -> Result<(Option<SecretKey>, bool)> {
    let header = peek(bytes)?;
    let provided = given.is_some();
    let needs_sk = header.factors & factor_mask::SECRET_KEY != 0;
    if let Some(k) = &given {
        binding::remember_given(header.account_id(), k);
    }
    let sk = given
        .or_else(|| device.secret_key(header.account_id()))
        .filter(|_| needs_sk);
    if provided && !needs_sk {
        return Err(VaultError::SecretKeyNotUsed);
    }
    if needs_sk && sk.is_none() {
        return Err(VaultError::NeedSecretKey);
    }
    Ok((sk, provided))
}

fn auth_error(e: FormatError) -> VaultError {
    match e {
        FormatError::Crypto(passback_crypto::Error::Decrypt | passback_crypto::Error::Factors(_)) => {
            VaultError::WrongFactors
        }
        e => e.into(),
    }
}

/// Take the vault's exclusive lock (`<vault>.lock`), failing fast if it's held.
fn lock(paths: &Paths) -> Result<File> {
    // `paths` are prepared (`Paths::prepare`): the real location, resolved once, so
    // every spelling of the path takes this same lock.
    let mut name = paths.vault.clone().into_os_string();
    name.push(".lock");
    let f = passback_harden::fs::open_lock_private(&PathBuf::from(name))?;
    #[cfg_attr(not(test), allow(unused_mut))]
    let mut held = f.try_lock();
    // Unit tests only: another test spawning a child process copies every open
    // descriptor into it until its exec (Linux `posix_spawn` is a vfork-style clone),
    // so a lock this test just dropped can stay held for that moment. Retry briefly
    // instead of failing; a lock held for real is still `Busy`.
    #[cfg(test)]
    {
        let started = std::time::Instant::now();
        while matches!(held, Err(std::fs::TryLockError::WouldBlock)) && started.elapsed() < TEST_LOCK_RETRY {
            std::thread::sleep(std::time::Duration::from_millis(10));
            held = f.try_lock();
        }
    }
    match held {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => Err(VaultError::Busy),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// How long unit tests retry a held vault lock (see [`lock`]).
#[cfg(test)]
const TEST_LOCK_RETRY: std::time::Duration = std::time::Duration::from_millis(500);

impl Vault {
    /// Create a new vault file with one empty vault. Returns the Secret Key, which the
    /// caller must show the user once (it's also saved on this device).
    pub fn init(
        paths: Paths,
        password: &str,
        key_file: Option<&[u8]>,
        with_secret_key: bool,
        kdf: KdfParams,
        now_ms: u64,
    ) -> Result<(Self, Option<SecretKey>)> {
        let paths = paths.prepare(true)?;
        let exists = |p: &Paths| {
            if p.vault.exists() {
                Err(VaultError::AlreadyInitialized(p.vault.clone()))
            } else {
                Ok(())
            }
        };
        exists(&paths)?;
        let lock = lock(&paths)?;
        // Again under the lock, in case another process created it meanwhile.
        exists(&paths)?;
        let device = DeviceState::load(paths.device.clone())?;
        let sk = if with_secret_key {
            Some(SecretKey::generate()?)
        } else {
            None
        };
        let file = VaultFile::create(&factors(password, sk.as_ref(), key_file), kdf, now_ms)?;
        let quick_gen = device.quick_gen();
        let mut v = Self {
            paths,
            file,
            device,
            secret_key: sk.as_ref().map(copy_key),
            _lock: lock,
            poisoned: false,
            wrote: false,
            client: "library".to_owned(),
            touched: Default::default(),
            quick_gen,
            #[cfg(test)]
            crash_before_checkpoint: false,
        };
        v.file.add_vault()?;
        // Device state (Secret Key, checkpoint) first, the vault file last: the vault
        // appears only once its Secret Key is saved. Whatever stops init midway, even
        // the process dying, leaves at most an unused device-state entry, never a
        // vault nobody can open; there is nothing to undo.
        v.save_checkpoints()?;
        #[cfg(test)]
        if tests::CRASH_IN_INIT.with(std::cell::Cell::get) {
            let bytes = v.file.to_bytes()?;
            tests::UNWRITTEN.with(|u| *u.borrow_mut() = Some(bytes));
            return Err(VaultError::SimulatedCrash);
        }
        fsutil::write_atomic(&v.paths.vault, &v.file.to_bytes()?)?;
        Ok((v, sk))
    }

    /// Unlock and fully verify the vault file. See the crate docs for what is checked.
    pub fn open(paths: Paths, unlock: Unlock<'_>) -> Result<(Self, Vec<Notice>)> {
        Self::open_by(paths, |bytes, device| unlock_file(bytes, unlock, device))
    }

    /// [`Vault::open`] through quick unlock on this device (see [`quick`]): `pin` for
    /// a PIN enrolment; `reason` is shown in the Touch ID prompt. The vault file is
    /// verified exactly as with the password.
    pub fn open_quick(paths: Paths, pin: Option<&str>, reason: &str, now_ms: u64) -> Result<(Self, Vec<Notice>)> {
        Self::open_by(paths, |bytes, device| {
            let header = passback_format::file::peek(bytes)?;
            let ak = quick::unwrap(device, &header, pin, reason, now_ms)?;
            let sk = device.secret_key(header.account_id());
            match VaultFile::unlock_with_key(bytes, ak) {
                Ok(u) => Ok((u, sk, false)),
                Err(e) => Err(auth_error(e)),
            }
        })
    }

    /// [`Vault::open`] with a passkey: `prf` is its PRF output for
    /// [`quick::prf_salt`] (from the web page). The vault file is verified exactly as
    /// with the password.
    pub fn open_passkey(paths: Paths, prf: &[u8; 32], now_ms: u64) -> Result<(Self, Vec<Notice>)> {
        Self::open_by(paths, |bytes, device| {
            let header = passback_format::file::peek(bytes)?;
            let ak = quick::unwrap_passkey(device, &header, prf, now_ms)?;
            let sk = device.secret_key(header.account_id());
            match VaultFile::unlock_with_key(bytes, ak) {
                Ok(u) => Ok((u, sk, false)),
                Err(e) => Err(auth_error(e)),
            }
        })
    }

    fn open_by<F>(paths: Paths, unlock: F) -> Result<(Self, Vec<Notice>)>
    where
        F: for<'b> FnOnce(
            &'b [u8],
            &mut DeviceState,
        ) -> Result<(passback_format::file::Unlocked<'b>, Option<SecretKey>, bool)>,
    {
        // Checks the vault exists before creating anything (device-state directory).
        let paths = paths.prepare(false)?;
        let lock = lock(&paths)?;
        // Every writer holds this lock, so any temp copy left now is from a process
        // that died mid-write; it may hold content purged since.
        fsutil::remove_abandoned_temps(&paths.vault)?;
        let bytes = match fsutil::read_bounded(&paths.vault, MAX_VAULT_FILE) {
            Ok(Some(b)) => b,
            Ok(None) => return Err(VaultError::NotInitialized(paths.vault.clone())),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                return Err(VaultError::Integrity(FormatError::Limit("vault file too large")));
            }
            Err(e) => return Err(e.into()),
        };
        let mut device = DeviceState::load(paths.device.clone())?;
        let (unlocked, sk, provided) = unlock(&bytes, &mut device)?;
        let account_id = *unlocked.account().account_id();
        let known = device.account(&account_id, unlocked.account().account_key())?;
        let had_entry = known.is_some();
        let (known_cps, pending) = known.map(|s| (s.checkpoints, s.pending)).unwrap_or_default();
        let file = unlocked.verify(&BTreeMap::new())?.file;
        let states = || file.vaults().iter().map(|v| v.state());
        // A restore stopped midway (see `backups::Rewind::commit`): the restored file
        // matches the pending checkpoints, which then become the checkpoints.
        let (first_use, promote) = match check_checkpoints(states(), &known_cps) {
            Ok(f) => (f, false),
            Err(e) => match pending.as_ref().map(|p| check_checkpoints(states(), p)) {
                Some(Ok(f)) => (f, true),
                _ => return Err(e.into()),
            },
        };

        let current = file.checkpoints();
        let mut notices: Vec<Notice> = first_use
            .iter()
            .map(|id| Notice::FirstUse {
                vault: *id,
                seq: current[id].seq,
            })
            .collect();
        if provided && sk.is_some() {
            notices.push(Notice::SecretKeySaved);
        }
        let advanced = current
            .iter()
            .any(|(id, cp)| known_cps.get(id).map(|k| k.seq) != Some(cp.seq));
        let quick_gen = device.quick_gen();
        let mut v = Self {
            paths,
            file,
            device,
            secret_key: sk,
            _lock: lock,
            poisoned: false,
            wrote: false,
            client: "library".to_owned(),
            touched: Default::default(),
            quick_gen,
            #[cfg(test)]
            crash_before_checkpoint: false,
        };
        if promote {
            let state = AccountState {
                secret_key: v.secret_key.as_ref().map(copy_key),
                checkpoints: current,
                pending: None,
                audit: None,
            };
            let account = v.file.account();
            v.device
                .rewind_account(account.account_id(), account.account_key(), &state)?;
        } else if !had_entry || advanced || provided {
            v.save_checkpoints()?;
        }
        Ok((v, notices))
    }

    fn save_checkpoints(&mut self) -> Result<()> {
        self.save_checkpoints_with(true)
    }

    /// `carry_pending`: keep an unfinished restore's pending state (false after a
    /// password or KDF change: the file it would accept has the old password).
    fn save_checkpoints_with(&mut self, carry_pending: bool) -> Result<()> {
        let state = AccountState {
            secret_key: self.secret_key.as_ref().map(copy_key),
            checkpoints: self.file.checkpoints(),
            pending: None,
            audit: None,
        };
        let account = self.file.account();
        let file = &self.file;
        let in_history = |cp: &Checkpoint| {
            file.vaults()
                .iter()
                .find(|v| v.id() == &cp.vault_id)
                .is_some_and(|v| cp.check(v.state()).is_ok())
        };
        if carry_pending {
            self.device
                .commit_account(account.account_id(), account.account_key(), &state, &in_history)?;
        } else {
            self.device.commit_account_dropping_pending(
                account.account_id(),
                account.account_key(),
                &state,
                &in_history,
            )?;
        }
        Ok(())
    }

    /// Persist the in-memory file: atomic file write first, then the checkpoint.
    /// Any failure poisons the handle: the in-memory change may or may not be on disk.
    fn persist(&mut self) -> Result<()> {
        self.persist_with(true)
    }

    fn persist_with(&mut self, carry_pending: bool) -> Result<()> {
        self.poisoned = true;
        fsutil::write_atomic(&self.paths.vault, &self.file.to_bytes()?)?;
        #[cfg(test)]
        if self.crash_before_checkpoint {
            return Err(VaultError::SimulatedCrash);
        }
        self.save_checkpoints_with(carry_pending)?;
        self.poisoned = false;
        self.wrote = true;
        Ok(())
    }

    fn usable(&self) -> Result<()> {
        if self.poisoned {
            Err(VaultError::Poisoned)
        } else {
            Ok(())
        }
    }

    /// Turn quick unlock on for this vault on this device (replacing an earlier
    /// one). Check the master password first: this is a new way in.
    pub fn enable_quick(&mut self, kind: quick::Kind, pin: Option<&str>, now_ms: u64) -> Result<()> {
        self.usable()?;
        let account = self.file.account();
        quick::enroll(&mut self.device, account, kind, pin, now_ms, self.quick_gen)
    }

    /// Bind this vault's Secret Key on this device to the device's hardware (see
    /// `binding`): a copy of the device-state folder then doesn't carry it to another
    /// machine. Whether a new binding key was made (false: this device had one).
    pub fn bind_device(&mut self) -> Result<bool> {
        self.usable()?;
        let new = self.device.bind()?;
        if self.device.binding().is_none() {
            return Err(VaultError::State("this device's binding key doesn't work"));
        }
        self.save_checkpoints()?;
        Ok(new)
    }

    /// Whether this vault's Secret Key is stored bound to this device's hardware,
    /// and the hardware (`enclave`).
    pub fn device_binding(&self) -> (bool, Option<String>) {
        let account = self.file.account().account_id();
        (self.device.is_bound(account), self.device.binding().map(str::to_owned))
    }

    /// Turn passkey unlock on for this vault on this device (replacing an earlier
    /// one): `prf` is the passkey's PRF output for [`quick::prf_salt`]. Check the
    /// master password first.
    pub fn enable_passkey(&mut self, credential_id: &[u8], prf: &[u8; 32], now_ms: u64) -> Result<()> {
        self.usable()?;
        let account = self.file.account();
        quick::enroll_passkey(&mut self.device, account, credential_id, prf, now_ms, self.quick_gen)
    }

    /// Turn quick unlock off for this vault on this device. Whether it was on.
    pub fn disable_quick(&mut self) -> Result<bool> {
        let account = *self.file.account().account_id();
        quick::disable(&mut self.device, &account)
    }

    /// The kind of quick unlock on for this vault here, if any.
    pub fn quick_kind(&self) -> Option<quick::Kind> {
        quick::kind_of(&self.device, self.file.account().account_id())
    }

    /// Confirm the user with quick unlock instead of the password (an unlocked
    /// daemon approving a new terminal, an item that asks again): the wrap must
    /// give back this vault's own account key.
    pub fn check_quick(&mut self, pin: Option<&str>, reason: &str, now_ms: u64) -> Result<()> {
        let header = self.file.account().header().clone();
        let ak = quick::unwrap(&mut self.device, &header, pin, reason, now_ms)?;
        let mine = self.file.account().account_key().key().expose();
        if !bool::from(subtle::ConstantTimeEq::ct_eq(&ak.key().expose()[..], &mine[..])) {
            return Err(VaultError::WrongFactors);
        }
        Ok(())
    }

    /// File locations.
    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// The unlocked account.
    pub fn account(&self) -> &passback_format::account::Account {
        self.file.account()
    }

    /// The Secret Key, for `secret-key show` and the emergency kit.
    pub fn secret_key(&self) -> Option<&SecretKey> {
        self.secret_key.as_ref()
    }

    /// Ids of all vaults.
    pub fn vault_ids(&self) -> Vec<Id> {
        self.file.vaults().iter().map(|v| *v.id()).collect()
    }

    /// Verified state of a vault.
    pub fn state(&self, vault: &Id) -> Option<&VaultState> {
        self.file.vaults().iter().find(|v| v.id() == vault).map(|v| v.state())
    }

    /// Checkpoint of each vault as currently verified.
    pub fn checkpoints(&self) -> BTreeMap<Id, Checkpoint> {
        self.file.checkpoints()
    }

    /// Check the master password (and key file) against the vault as it is protected
    /// now, for a session that stays unlocked and must confirm the user before a
    /// sensitive step (showing the Secret Key, changing the password).
    pub fn check_password(&self, password: &str, key_file: Option<&[u8]>) -> Result<()> {
        self.usable()?;
        match self
            .file
            .account()
            .check_factors(&factors(password, self.secret_key.as_ref(), key_file))
        {
            Ok(()) => Ok(()),
            Err(FormatError::Crypto(passback_crypto::Error::Decrypt | passback_crypto::Error::Factors(_))) => {
                Err(VaultError::WrongFactors)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Protect the vault with a new master password and/or KDF parameters. The Secret
    /// Key and key file stay as they are (`key_file` must be the one the vault uses).
    /// Only the header changes, plus one signed commit (the default vault's metadata
    /// record, rewritten unchanged): it moves every device's checkpoint past the files
    /// that still open with the old password, so a device that has seen the change
    /// refuses those as a rollback. Copies of the file made before (backups, synced
    /// copies) keep the old password; see [`Vault::reprotect_backups`].
    pub fn change_unlock(
        &mut self,
        password: &str,
        key_file: Option<&[u8]>,
        kdf: KdfParams,
        now_ms: u64,
    ) -> Result<()> {
        self.usable()?;
        kdf.validate()?;
        let mask = passback_format::account::mask_of(&factors(password, self.secret_key.as_ref(), key_file));
        if mask != self.file.header().factors {
            return Err(VaultError::State("the key file must stay the same"));
        }
        let vault = self.default_vault()?;
        let meta = match self.file.get(&vault, &items::META_ITEM)? {
            Some(b) => b,
            None => Zeroizing::new(br#"{"v":1}"#.to_vec()),
        };
        // Cancel any unfinished restore first, durably, before a file under the new
        // password exists: whatever stops this midway, no restored file under the old
        // password can be accepted afterwards.
        self.save_checkpoints_with(false)?;
        // Quick unlock is bound to the old header (see `quick::binding`); turn it off
        // first so it never outlives the password it was set up under.
        let account = *self.file.account().account_id();
        quick::disable(&mut self.device, &account)?;
        quick::disable_passkey(&mut self.device, &account)?;
        // From here a failure may leave the in-memory file half changed.
        self.poisoned = true;
        let sk = self.secret_key.as_ref().map(copy_key);
        self.file.rekey(&factors(password, sk.as_ref(), key_file), kdf)?;
        self.file
            .put(&vault, &items::META_ITEM, &meta, self.device.device_id(), now_ms)?;
        self.persist_with(false)
    }

    /// Add an empty vault.
    pub fn create_vault(&mut self) -> Result<Id> {
        self.usable()?;
        let id = self.file.add_vault()?;
        self.persist()?;
        Ok(id)
    }

    /// Write a new version of an item (creates it if absent). Returns the new version.
    ///
    /// Low level: writes raw record content, bypassing the item rules (stale-edit
    /// check, HOTP counters, attachment immutability). Use the item API
    /// ([`Vault::add_item`], [`Vault::update_item`], ...) for items.
    pub fn put(&mut self, vault: &Id, item: &Id, plaintext: &[u8], now_ms: u64) -> Result<u64> {
        self.usable()?;
        match self.state(vault) {
            None => return Err(VaultError::NoSuchVault),
            // Deletion is final; ids are never reused.
            Some(s) if s.is_deleted(item) => return Err(VaultError::NoSuchItem(hex::encode(item))),
            Some(_) => {}
        }
        let version = self.file.put(vault, item, plaintext, self.device.device_id(), now_ms)?;
        self.persist()?;
        Ok(version)
    }

    /// Permanently delete an item (signed tombstone). Returns the deletion's version.
    pub fn delete(&mut self, vault: &Id, item: &Id, now_ms: u64) -> Result<u64> {
        self.usable()?;
        match self.state(vault) {
            None => return Err(VaultError::NoSuchVault),
            Some(s) if s.item(item).is_none() || s.is_deleted(item) => {
                return Err(VaultError::NoSuchItem(hex::encode(item)));
            }
            Some(_) => {}
        }
        self.file.delete(vault, item, self.device.device_id(), now_ms)?;
        let version = self
            .state(vault)
            .and_then(|s| s.item(item))
            .map(|(v, _)| v)
            .ok_or_else(|| VaultError::NoSuchItem(hex::encode(item)))?;
        self.persist()?;
        Ok(version)
    }

    /// Several changes to one vault in one signed commit and one file write: new
    /// versions of `puts`, deletions (erasing earlier versions) of `deletes`. All of it
    /// is saved or none. Low level, like [`Vault::put`]: no item rules are applied.
    pub fn apply_batch(&mut self, vault: &Id, puts: &[(Id, &[u8])], deletes: &[Id], now_ms: u64) -> Result<Vec<u64>> {
        let mut versions = self.apply_batches(&[(*vault, puts, deletes)], now_ms)?;
        Ok(versions.remove(0))
    }

    /// One batch per vault (see [`Vault::apply_batch`]), all saved in **one** file
    /// write: either every vault changes or none does. Returns each batch's versions.
    #[allow(clippy::type_complexity)]
    pub fn apply_batches(&mut self, batches: &[(Id, &[(Id, &[u8])], &[Id])], now_ms: u64) -> Result<Vec<Vec<u64>>> {
        self.usable()?;
        // Everything that can be checked is checked before anything is staged.
        for (vault, puts, deletes) in batches {
            let Some(state) = self.state(vault) else {
                return Err(VaultError::NoSuchVault);
            };
            for id in puts.iter().map(|(id, _)| id) {
                if state.is_deleted(id) {
                    return Err(VaultError::NoSuchItem(hex::encode(id)));
                }
            }
            for id in *deletes {
                if state.item(id).is_none() || state.is_deleted(id) {
                    return Err(VaultError::NoSuchItem(hex::encode(id)));
                }
            }
        }
        let mut all = Vec::with_capacity(batches.len());
        for (i, (vault, puts, deletes)) in batches.iter().enumerate() {
            match self
                .file
                .apply_batch(vault, puts, deletes, self.device.device_id(), now_ms)
            {
                Ok(v) => all.push(v),
                Err(e) => {
                    // A failed first batch changed nothing; after that, earlier batches
                    // are staged in memory and must never be saved half-done.
                    if i > 0 {
                        self.poisoned = true;
                    }
                    return Err(e.into());
                }
            }
        }
        self.persist()?;
        Ok(all)
    }

    /// Current plaintext of an item; `None` if absent or deleted.
    pub fn get(&self, vault: &Id, item: &Id) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.usable()?;
        if self.state(vault).is_none() {
            return Err(VaultError::NoSuchVault);
        }
        Ok(self.file.get(vault, item)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unlock() -> Unlock<'static> {
        Unlock {
            password: "pw",
            key_file: None,
            secret_key: None,
        }
    }

    #[test]
    fn crash_between_vault_write_and_checkpoint_recovers_without_false_alarm() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        let item = [7u8; 16];
        let (mut v, _) = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
        let vault = v.vault_ids()[0];
        v.put(&vault, &item, b"one", 2).unwrap();

        v.crash_before_checkpoint = true;
        assert!(matches!(
            v.put(&vault, &item, b"two", 3),
            Err(VaultError::SimulatedCrash)
        ));
        drop(v);

        // The device checkpoint is one commit behind the durable vault file.
        let (v, notices) = Vault::open(paths.clone(), unlock()).unwrap();
        assert!(notices.is_empty(), "no false alarm: {notices:?}");
        assert_eq!(&*v.get(&vault, &item).unwrap().unwrap(), b"two");
        assert_eq!(v.state(&vault).unwrap().seq(), 2);
        let account_id = *v.account().account_id();
        let dev = DeviceState::load(paths.device.clone()).unwrap();
        let cp = dev.account(&account_id, v.account().account_key()).unwrap().unwrap();
        assert_eq!(cp.checkpoints[&vault].seq, 2, "checkpoint repaired on open");
    }

    #[test]
    fn a_move_cut_short_before_the_checkpoint_leaves_the_item_in_exactly_one_vault() {
        use crate::item::{Item, ItemType};
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        let (mut v, _) = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
        let first = v.default_vault().unwrap();
        let work = v.create_named_vault("Work", 2).unwrap();
        let e = v.add_item(&first, Item::new(ItemType::Note, "N", 3), 3).unwrap();
        let e = v.attach(&e, "doc", b"PB-CANARY-move", 4).unwrap();
        v.crash_before_checkpoint = true;
        assert!(matches!(v.move_item(&e, &work, 5), Err(VaultError::SimulatedCrash)));
        drop(v);
        let (v, notices) = Vault::open(paths.clone(), unlock()).unwrap();
        assert!(notices.is_empty(), "no false alarm: {notices:?}");
        let found = v.find("N").unwrap();
        assert_eq!(found.vault, work, "moved: the file write happened");
        assert!(v.state(&first).unwrap().is_deleted(&e.id), "and the source is gone");
        let a = found.item.attachments[0].clone();
        assert_eq!(&*v.read_attachment(&found, &a).unwrap(), b"PB-CANARY-move");
        assert_eq!(v.items().unwrap().len(), 1);
    }

    #[test]
    fn a_detach_cut_short_before_the_checkpoint_is_whole() {
        use crate::item::{Item, ItemType};
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        let (mut v, _) = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
        let vault = v.default_vault().unwrap();
        let e = v.add_item(&vault, Item::new(ItemType::Note, "N", 2), 2).unwrap();
        let e = v.attach(&e, "doc", b"PB-CANARY-detach", 3).unwrap();
        let chunk: [u8; 16] = hex::decode(&e.item.attachments[0].chunks[0])
            .unwrap()
            .try_into()
            .unwrap();
        v.crash_before_checkpoint = true;
        assert!(matches!(v.detach(&e, "doc", 4), Err(VaultError::SimulatedCrash)));
        drop(v);
        let (v, notices) = Vault::open(paths.clone(), unlock()).unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        let found = v.find("N").unwrap();
        assert!(found.item.attachments.is_empty(), "the item changed...");
        assert!(v.state(&vault).unwrap().is_deleted(&chunk), "...with its chunk deleted");
        assert!(v.get(&vault, &chunk).unwrap().is_none());
        let h: Vec<(bool, bool)> = v
            .file
            .history(&vault, &chunk)
            .iter()
            .map(|i| (i.erased, i.deleted))
            .collect();
        assert_eq!(h, [(true, false), (false, true)], "its content erased");
        assert!(v.file.get_version(&vault, &chunk, 1).unwrap().is_none());
    }

    /// Every spelling of the vault's path takes the one lock of its real location:
    /// `..`, a symlinked directory, a symlink to the file, another case where the
    /// file system ignores case.
    #[test]
    fn every_spelling_of_the_vault_path_takes_the_same_lock() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        let (v, _) = Vault::init(paths.clone(), "pw", None, false, KdfParams::MIN, 1).unwrap();
        let with = |vault: std::path::PathBuf| Paths { vault, ..paths.clone() };
        let mut spellings = vec![d.path().join("vault").join("..").join("vault").join("vault.pbv")];
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(d.path().join("vault"), d.path().join("dirlink")).unwrap();
            spellings.push(d.path().join("dirlink").join("vault.pbv"));
            std::os::unix::fs::symlink(&paths.vault, d.path().join("filelink.pbv")).unwrap();
            spellings.push(d.path().join("filelink.pbv"));
        }
        let upper = d.path().join("vault").join("VAULT.PBV");
        if upper.exists() {
            spellings.push(upper);
        }
        for s in spellings {
            assert!(
                matches!(Vault::open(with(s.clone()), unlock()).err(), Some(VaultError::Busy)),
                "{s:?} took another lock"
            );
        }
        drop(v);
    }

    /// Win32 drops a trailing dot or space, so `vault.pbv.` would be `vault.pbv`
    /// under another lock name: such names are refused.
    #[cfg(windows)]
    #[test]
    fn names_windows_would_change_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        Vault::init(paths.clone(), "pw", None, false, KdfParams::MIN, 1).unwrap();
        for name in ["vault.pbv.", "vault.pbv "] {
            let p = Paths {
                vault: paths.vault.with_file_name(name),
                ..paths.clone()
            };
            assert!(Vault::open(p.clone(), unlock()).is_err(), "{name:?}");
            assert!(
                Vault::init(p, "pw", None, false, KdfParams::MIN, 1).is_err(),
                "{name:?}"
            );
        }
    }

    thread_local! {
        /// Makes `Vault::init` stop (as if the process died: no code runs after)
        /// between saving device state and writing the vault file.
        pub(super) static CRASH_IN_INIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// The vault file init would have written when it was stopped.
        pub(super) static UNWRITTEN: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
    }

    #[test]
    fn init_stopped_midway_leaves_no_vault_and_its_secret_key_saved() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        CRASH_IN_INIT.with(|c| c.set(true));
        let r = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1);
        CRASH_IN_INIT.with(|c| c.set(false));
        assert!(matches!(r.err(), Some(VaultError::SimulatedCrash)));
        assert!(
            !paths.vault.exists(),
            "the vault appears only after its Secret Key is saved"
        );
        // What was saved is complete: had the process stopped just after writing the
        // vault instead, that vault opens with the saved Secret Key (none is given
        // here) and its checkpoint verifies.
        let unwritten = UNWRITTEN.with(|u| u.borrow_mut().take()).unwrap();
        std::fs::write(&paths.vault, &unwritten).unwrap();
        let (v, notices) = Vault::open(paths.clone(), unlock()).unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        assert_eq!(v.vault_ids().len(), 1);
        drop(v);
        std::fs::remove_file(&paths.vault).unwrap();
        // And init can simply run again.
        Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
        Vault::open(paths, unlock()).unwrap();
    }

    /// The vault file is swapped for a symlink to device state while the vault is
    /// open: the next save replaces the symlink and never writes through it.
    #[cfg(unix)]
    #[test]
    fn a_save_never_follows_a_symlink_swapped_in_after_open() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
        let (mut v, _) = Vault::open(paths.clone(), unlock()).unwrap();
        let real = v.paths().vault.clone();
        std::fs::remove_file(&real).unwrap();
        std::os::unix::fs::symlink(&paths.device, &real).unwrap();
        let vault = v.vault_ids()[0];
        v.put(&vault, &[9u8; 16], b"x", 5).unwrap();
        drop(v);
        assert!(
            DeviceState::load(paths.device.clone()).is_ok(),
            "device state was overwritten with vault bytes"
        );
        assert!(!std::fs::symlink_metadata(&real).unwrap().file_type().is_symlink());
        let (v, _) = Vault::open(paths, unlock()).unwrap();
        assert_eq!(&*v.get(&vault, &[9u8; 16]).unwrap().unwrap(), b"x");
    }

    const CHILD_VAULT: &str = "PASSBACK_TEST_LOCK_CHILD_VAULT";

    /// Child entry point: open the vault, report "ready", hold it until stdin closes.
    #[test]
    #[ignore]
    fn lock_child_entry() {
        let Ok(dir) = std::env::var(CHILD_VAULT) else { return };
        let paths = Paths::under(std::path::Path::new(&dir), false);
        let (_v, _) = Vault::open(paths, unlock()).unwrap();
        println!("ready");
        use std::io::Read;
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
    }

    /// Kills and reaps the child on every exit path (including a failed assertion).
    struct KillOnDrop(std::process::Child);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn another_process_holding_the_vault_makes_open_fail_with_busy() {
        use std::io::BufRead;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};
        const DEADLINE: Duration = Duration::from_secs(60);

        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        drop(Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap());

        let mut child = KillOnDrop(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::lock_child_entry",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD_VAULT, d.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        // Wait for "ready" on a helper thread, so a hung child can't hang the test.
        let stdout = child.0.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // Keep draining after "ready": the child's test harness writes a summary on
            // exit, and a closed pipe would make it fail.
            for line in std::io::BufReader::new(stdout).lines() {
                match line {
                    Ok(l) if l.contains("ready") => {
                        let _ = tx.send(());
                    }
                    Ok(_) => {}
                    Err(_) => return,
                }
            }
        });
        rx.recv_timeout(DEADLINE)
            .expect("child never reported that it holds the vault");

        assert!(matches!(
            Vault::open(paths.clone(), unlock()).err(),
            Some(VaultError::Busy)
        ));
        drop(child.0.stdin.take()); // let the child exit, releasing the lock
        let start = Instant::now();
        let status = loop {
            if let Some(st) = child.0.try_wait().unwrap() {
                break st;
            }
            assert!(start.elapsed() < DEADLINE, "child did not exit");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(status.success());
        Vault::open(paths, unlock()).unwrap();
    }

    #[test]
    fn a_failed_write_poisons_the_handle() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::under(d.path(), false);
        let (mut v, _) = Vault::init(paths, "pw", None, true, KdfParams::MIN, 1).unwrap();
        let vault = v.vault_ids()[0];
        v.crash_before_checkpoint = true;
        assert!(v.put(&vault, &[1; 16], b"x", 2).is_err());
        v.crash_before_checkpoint = false;
        assert!(matches!(v.get(&vault, &[1; 16]), Err(VaultError::Poisoned)));
        assert!(matches!(v.put(&vault, &[2; 16], b"y", 3), Err(VaultError::Poisoned)));
    }
}

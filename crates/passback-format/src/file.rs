//! The `.pbv` single-file vault container.
//!
//! ```text
//! file   = magic "PASSBACK" (8) || format u16 (=2) || len(header) || header
//!          || header_mac (32) || len(body) || body || len(sig) || file_sig
//! header = suite || account_id (16) || salt (32) || kdf (12) || factor_mask (1)
//!          || wrapped_account_key || sealed_identity
//!          || len(kem_pk) || kem_pk || len(sig_pk) || sig_pk || created_ms (8)
//! body   = n_vaults (4) || { vault_id (16) || wrapped_vault_key }*
//!          || n_records (4) || record* || n_commits (4) || commit*
//! header_mac = HMAC-SHA256(HKDF(account_key, "passback/v1/header-mac"),
//!                "PASSBACK" || 0x0001 || header)
//!              (always the format 1 bytes, whatever the file's format version:
//!              the version is covered by file_sig instead)
//! file_sig   = composite signature ("vault-file") over SHA-256(magic .. body)
//! ```
//!
//! Opening a file checks, in order: magic and version; KDF limits; the unlock key
//! (wrong factors fail here); the header MAC; that the decrypted identity matches the
//! public keys in the header; the whole-file signature; then every vault's commit
//! chain, Merkle roots and records. Nothing from the file is used until every check
//! has passed.

use std::collections::BTreeMap;

use passback_crypto::{
    aead::SealedBox,
    hash,
    kdf::KdfParams,
    keys::{AccountKey, Id, ItemKey, VaultKey, new_id},
    sign::VerifyingKey,
    unlock::Factor,
    wire::{Reader, Writer},
};
use zeroize::Zeroizing;

pub use crate::account::{Header, factor_mask};
use crate::{
    FormatError, Result,
    account::Account,
    commit::{Checkpoint, Commit, Signers, VaultState},
    record::Record,
};

/// File magic.
pub const MAGIC: &[u8; 8] = b"PASSBACK";
/// Container format version written. Version 2 added erasable records.
pub const FORMAT_VERSION: u16 = 2;
/// Oldest container format version still read.
pub const MIN_FORMAT_VERSION: u16 = 1;
const MAX_HEADER: usize = 64 * 1024;
/// Largest vault body (1 GiB).
pub const MAX_BODY: usize = 1 << 30;

/// Check every replayed vault state against the device's checkpoints.
/// Returns the vaults that had no checkpoint (first use on this device).
pub fn check_checkpoints<'a>(
    states: impl Iterator<Item = &'a VaultState>,
    known: &BTreeMap<Id, Checkpoint>,
) -> Result<Vec<Id>> {
    let mut seen = Vec::new();
    let mut first_use = Vec::new();
    for st in states {
        seen.push(*st.vault_id());
        match known.get(st.vault_id()) {
            Some(cp) => cp.check(st)?,
            None => first_use.push(*st.vault_id()),
        }
    }
    if let Some(missing) = known.keys().find(|id| !seen.contains(id)) {
        return Err(FormatError::VaultMissing(*missing));
    }
    Ok(first_use)
}

/// One vault inside the file.
pub struct Vault {
    id: Id,
    key: VaultKey,
    wrapped_key: SealedBox,
    state: VaultState,
    records: Vec<Record>,
    /// Position in `records` of each (item, version): lookups don't scan the records.
    /// Records are only appended (and erased in place), so positions never move.
    index: BTreeMap<(Id, u64), usize>,
    commits: Vec<Commit>,
}

impl Vault {
    fn push_record(&mut self, r: Record) {
        self.index.insert((r.item_id, r.version), self.records.len());
        self.records.push(r);
    }

    fn record(&self, item: &Id, version: u64) -> Option<&Record> {
        self.index.get(&(*item, version)).map(|&i| &self.records[i])
    }

    /// Erase the content of every version of each of `items`.
    fn erase_items(&mut self, items: &[Id]) {
        for item in items {
            let positions: Vec<usize> = self
                .index
                .range((*item, 0)..=(*item, u64::MAX))
                .map(|(_, &i)| i)
                .collect();
            for i in positions {
                self.records[i].erase();
            }
        }
    }
}

impl Vault {
    /// Vault id.
    pub fn id(&self) -> &Id {
        &self.id
    }
    /// Verified state.
    pub fn state(&self) -> &VaultState {
        &self.state
    }
    /// All commits, oldest first.
    pub fn commits(&self) -> &[Commit] {
        &self.commits
    }
}

/// One version of an item, as recorded in the signed commit chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionInfo {
    /// Item version.
    pub version: u64,
    /// Author's clock when it was committed (informational, not trusted).
    pub time_ms: u64,
    /// Device that committed it.
    pub device: Id,
    /// True if this version deleted the item.
    pub deleted: bool,
    /// True if this version's content was erased (the item was purged).
    pub erased: bool,
}

/// One item's records by version (see [`VaultFile::item_versions`]).
pub struct ItemVersions<'a> {
    key: Option<&'a VaultKey>,
    records: BTreeMap<u64, &'a Record>,
}

impl ItemVersions<'_> {
    /// The stored versions, oldest first (reverse it for newest first).
    pub fn versions(&self) -> impl DoubleEndedIterator<Item = u64> + '_ {
        self.records.keys().copied()
    }

    /// A version's plaintext, as [`VaultFile::get_version`]: `None` if there is no
    /// such version, or it is a deletion or was erased.
    pub fn open(&self, version: u64) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match (self.key, self.records.get(&version)) {
            (Some(key), Some(rec)) if !rec.tombstone && !rec.is_erased() => Ok(Some(rec.open(key)?)),
            _ => Ok(None),
        }
    }
}

/// An unlocked, fully verified vault file.
pub struct VaultFile {
    account: Account,
    vaults: Vec<Vault>,
}

/// Result of opening a file.
pub struct Opened {
    /// The verified file.
    pub file: VaultFile,
    /// Vaults this device had no checkpoint for (first use). Callers must record a
    /// checkpoint for them and should tell the user.
    pub first_use: Vec<Id>,
}

/// A file whose account is unlocked and whose header and signature verified, but
/// whose body hasn't been decoded or checked yet. Only [`Unlocked::verify`] gives
/// access to vault contents.
pub struct Unlocked<'a> {
    account: Account,
    body: &'a [u8],
    format: u16,
}

impl Unlocked<'_> {
    /// The unlocked account (to load device state MACed with its key).
    pub fn account(&self) -> &Account {
        &self.account
    }

    /// Decode the body, replay every vault's commit chain, and check it against `known`
    /// (see [`VaultFile::open`]).
    pub fn verify(self, known: &BTreeMap<Id, Checkpoint>) -> Result<Opened> {
        let vaults = VaultFile::decode_body(
            self.body,
            self.format,
            self.account.account_key(),
            self.account.identity().sign.public(),
        )?;
        let first_use = check_checkpoints(vaults.iter().map(|v| &v.state), known)?;
        Ok(Opened {
            file: VaultFile {
                account: self.account,
                vaults,
            },
            first_use,
        })
    }
}

/// Unlock only the account header of a file (header MAC and identity checked; the
/// body and the whole-file signature are not read). For recovery, when the body may
/// be damaged; nothing from the body may be trusted on this basis.
pub fn unlock_header(bytes: &[u8], factors: &[Factor<'_>]) -> Result<Account> {
    let mut r = Reader::new(bytes);
    read_magic_and_version(&mut r)?;
    let header_bytes = r.bytes(MAX_HEADER)?;
    let mac: [u8; 32] = r.fixed()?;
    Account::unlock(header_bytes, &mac, factors)
}

/// Read the public header without unlocking (to know which factors to ask for).
pub fn peek(bytes: &[u8]) -> Result<Header> {
    let mut r = Reader::new(bytes);
    read_magic_and_version(&mut r)?;
    Header::decode(r.bytes(MAX_HEADER)?)
}

impl VaultFile {
    /// Create a new, empty vault file protected by `factors`.
    /// Must include a password; production callers should include a Secret Key.
    pub fn create(factors: &[Factor<'_>], kdf: KdfParams, now_ms: u64) -> Result<Self> {
        Ok(Self {
            account: Account::create(factors, kdf, now_ms)?,
            vaults: Vec::new(),
        })
    }

    /// Parse, unlock and verify a vault file.
    ///
    /// `known` holds this device's checkpoints. A vault with a checkpoint must not be
    /// older than it or on another history; a known vault that is missing from the
    /// file is an error too. Vaults without one are reported in [`Opened::first_use`].
    /// Pass an empty map only when this device has never seen any of the file's vaults.
    pub fn open(bytes: &[u8], factors: &[Factor<'_>], known: &BTreeMap<Id, Checkpoint>) -> Result<Opened> {
        Self::unlock(bytes, factors)?.verify(known)
    }

    /// First half of [`VaultFile::open`]: unlock the account and verify the header MAC
    /// and the whole-file signature. Nothing in the body is used yet. Callers that need
    /// the account key to load their checkpoints (device state is MACed with it) use
    /// this, then [`Unlocked::verify`].
    pub fn unlock<'a>(bytes: &'a [u8], factors: &[Factor<'_>]) -> Result<Unlocked<'a>> {
        Self::unlock_by(bytes, |header, mac| Account::unlock(header, mac, factors))
    }

    /// [`VaultFile::unlock`] for another copy of `account`'s own file (a backup, a copy
    /// from another device) with the account key already unlocked, whatever password
    /// protects that copy. Refuses a file of another account
    /// ([`FormatError::OtherAccount`]); otherwise checks exactly what `unlock` checks.
    pub fn unlock_with<'a>(bytes: &'a [u8], account: &Account) -> Result<Unlocked<'a>> {
        Self::unlock_by(bytes, |header, mac| account.unlock_with(header, mac))
    }

    /// [`VaultFile::unlock`] with the account key, unwrapped some other way than by the
    /// factors (quick unlock). Checks exactly what `unlock` checks after it.
    pub fn unlock_with_key(bytes: &[u8], ak: AccountKey) -> Result<Unlocked<'_>> {
        Self::unlock_by(bytes, |header, mac| Account::open_with_key(header, mac, ak))
    }

    fn unlock_by<'a>(
        bytes: &'a [u8],
        unlock: impl FnOnce(&[u8], &[u8; 32]) -> Result<Account>,
    ) -> Result<Unlocked<'a>> {
        let mut r = Reader::new(bytes);
        let format = read_magic_and_version(&mut r)?;
        let header_bytes = r.bytes(MAX_HEADER)?;
        let mac: [u8; 32] = r.fixed()?;
        let body = r.bytes(MAX_BODY)?;
        let signed_len = bytes.len() - r.remaining();
        let file_sig = r.bytes(passback_crypto::sign::SIGNATURE_LEN)?;
        r.finish()?;

        let account = unlock(header_bytes, &mac)?;
        let digest = hash::sha256(&bytes[..signed_len]);
        account
            .identity()
            .sign
            .public()
            .verify("vault-file", &digest, file_sig)
            .map_err(|_| FormatError::FileSignature)?;
        Ok(Unlocked { account, body, format })
    }

    fn decode_body(body: &[u8], format: u16, ak: &AccountKey, signer: &VerifyingKey) -> Result<Vec<Vault>> {
        let mut r = Reader::new(body);
        let mut vaults: BTreeMap<Id, Vault> = BTreeMap::new();
        for _ in 0..r.u32()? {
            let id: Id = r.fixed()?;
            let wrapped_key = SealedBox::decode(&mut r, 256)?;
            let key = VaultKey::unwrap(ak, &id, &wrapped_key)?;
            let v = Vault {
                id,
                key,
                wrapped_key,
                state: VaultState::new(id),
                records: vec![],
                index: BTreeMap::new(),
                commits: vec![],
            };
            if vaults.insert(id, v).is_some() {
                return Err(passback_crypto::Error::Malformed("duplicate vault").into());
            }
        }
        let mut records: BTreeMap<(Id, Id, u64), Record> = BTreeMap::new();
        for _ in 0..r.u32()? {
            let rec = Record::decode(&mut r)?;
            // Format 1 had only one kind of record; anything else there is forged or corrupt.
            if format == 1 && (!rec.legacy || rec.is_erased()) {
                return Err(passback_crypto::Error::Malformed("record kind for format 1").into());
            }
            // One record per item version: a second copy (say, sealed next to erased)
            // would stay in the file without being checked.
            if records.insert((rec.vault_id, rec.item_id, rec.version), rec).is_some() {
                return Err(passback_crypto::Error::Malformed("duplicate record").into());
            }
        }
        let mut signers = Signers::new();
        signers.allow(signer.clone());
        for _ in 0..r.u32()? {
            let c = Commit::decode(&mut r)?;
            let v = vaults.get_mut(&c.vault_id).ok_or(FormatError::RecordMismatch)?;
            let recs: Vec<&Record> = c
                .changes
                .iter()
                .map(|ch| {
                    records
                        .get(&(c.vault_id, ch.item_id, ch.version))
                        .ok_or(FormatError::RecordMismatch)
                })
                .collect::<Result<_>>()?;
            v.state.apply(&c, &signers, &recs)?;
            v.commits.push(c);
        }
        r.finish()?;
        let mut used = 0;
        for v in vaults.values_mut() {
            let keys: Vec<(Id, u64)> = v
                .commits
                .iter()
                .flat_map(|c| c.changes.iter().map(|ch| (ch.item_id, ch.version)))
                .collect();
            for (item, version) in keys {
                v.push_record(records[&(v.id, item, version)].clone());
                used += 1;
            }
        }
        if used != records.len() {
            return Err(FormatError::RecordMismatch);
        }
        // Content is erased only when an item is purged: an erased version of an item
        // that still exists would be silent data loss.
        for v in vaults.values_mut() {
            if v.records
                .iter()
                .any(|r| r.is_erased() && !v.state.is_deleted(&r.item_id))
            {
                return Err(FormatError::ErasedLive);
            }
            // Items deleted by format 1 (or by a writer that didn't erase): drop their
            // content now, so the next write of the file no longer holds it.
            let state = &v.state;
            for r in v.records.iter_mut().filter(|r| state.is_deleted(&r.item_id)) {
                r.erase();
            }
        }
        Ok(vaults.into_values().collect())
    }

    /// Serialize, MAC and sign.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.to_bytes_as(FORMAT_VERSION)
    }

    fn to_bytes_as(&self, format: u16) -> Result<Vec<u8>> {
        let header_bytes = self.account.header_bytes();
        let mut body = Writer::new();
        body.u32(self.vaults.len() as u32);
        for v in &self.vaults {
            body.fixed(&v.id);
            v.wrapped_key.encode(&mut body);
        }
        let all_records: Vec<&Record> = self.vaults.iter().flat_map(|v| v.records.iter()).collect();
        body.u32(all_records.len() as u32);
        for r in all_records {
            r.encode(&mut body);
        }
        let all_commits: Vec<&Commit> = self.vaults.iter().flat_map(|v| v.commits.iter()).collect();
        body.u32(all_commits.len() as u32);
        for c in all_commits {
            c.encode(&mut body);
        }
        let body = body.finish();
        if body.len() > MAX_BODY {
            return Err(FormatError::Limit("vault body too large"));
        }
        let mut w = Writer::new();
        w.fixed(MAGIC).u16(format).bytes(&header_bytes);
        w.fixed(&self.account.header_mac()).bytes(&body);
        let mut out = w.finish();
        let sig = self.account.identity().sign.sign("vault-file", &hash::sha256(&out))?;
        let mut tail = Writer::new();
        tail.bytes(&sig);
        out.extend_from_slice(&tail.finish());
        Ok(out)
    }

    /// Header.
    pub fn header(&self) -> &Header {
        self.account.header()
    }

    /// Protect the file with new unlock factors and KDF parameters (see
    /// [`Account::rekey`]). Takes effect at the next [`VaultFile::to_bytes`]; contents
    /// and history are unchanged.
    pub fn rekey(&mut self, factors: &[Factor<'_>], kdf: KdfParams) -> Result<()> {
        self.account.rekey(factors, kdf)
    }

    /// Give this file the header (password, KDF parameters) of `account`, which must
    /// be the same account with the same keys: restoring a backup keeps the password
    /// set since, instead of bringing back the one the backup was made under.
    pub fn protect_like(&mut self, account: &Account) -> Result<()> {
        if !self.account.same_keys(account) {
            return Err(FormatError::OtherAccount);
        }
        self.account = account.duplicate()?;
        Ok(())
    }

    /// The unlocked account.
    pub fn account(&self) -> &Account {
        &self.account
    }

    /// Checkpoints of every vault in the file, to record on this device.
    pub fn checkpoints(&self) -> BTreeMap<Id, Checkpoint> {
        self.vaults.iter().map(|v| (v.id, v.state.checkpoint())).collect()
    }

    /// Vaults.
    pub fn vaults(&self) -> &[Vault] {
        &self.vaults
    }

    fn vault_mut(&mut self, id: &Id) -> Result<&mut Vault> {
        self.vaults
            .iter_mut()
            .find(|v| &v.id == id)
            .ok_or(FormatError::RecordMismatch)
    }

    /// Add an empty vault.
    pub fn add_vault(&mut self) -> Result<Id> {
        let id = new_id()?;
        let key = VaultKey::generate()?;
        let wrapped_key = key.wrap(self.account.account_key(), &id)?;
        self.vaults.push(Vault {
            id,
            key,
            wrapped_key,
            state: VaultState::new(id),
            records: vec![],
            index: BTreeMap::new(),
            commits: vec![],
        });
        Ok(id)
    }

    /// Copy vault `id` from `other`, a verified file of the **same account** (another
    /// copy of this vault file), with its key, records and signed commits unchanged.
    /// The commit chain is replayed and checked again here. Used to merge a vault
    /// created on another copy: keeping its id and history means later merges see the
    /// shared history instead of creating it again.
    pub fn adopt_vault(&mut self, other: &VaultFile, id: &Id) -> Result<()> {
        if other.account.account_id() != self.account.account_id() {
            return Err(FormatError::RecordMismatch);
        }
        if self.vaults.iter().any(|v| &v.id == id) {
            return Err(passback_crypto::Error::Malformed("duplicate vault").into());
        }
        let src = other
            .vaults
            .iter()
            .find(|v| &v.id == id)
            .ok_or(FormatError::RecordMismatch)?;
        let key = VaultKey::unwrap(self.account.account_key(), id, &src.wrapped_key)?;
        let signers = self.account.signers();
        let mut state = VaultState::new(*id);
        let by_version: BTreeMap<(Id, u64), &Record> =
            src.records.iter().map(|r| ((r.item_id, r.version), r)).collect();
        for c in &src.commits {
            let recs: Vec<&Record> = c
                .changes
                .iter()
                .map(|ch| {
                    by_version
                        .get(&(ch.item_id, ch.version))
                        .copied()
                        .ok_or(FormatError::RecordMismatch)
                })
                .collect::<Result<_>>()?;
            state.apply(c, &signers, &recs)?;
        }
        self.vaults.push(Vault {
            id: *id,
            key,
            wrapped_key: src.wrapped_key.clone(),
            state,
            records: src.records.clone(),
            index: src.index.clone(),
            commits: src.commits.clone(),
        });
        Ok(())
    }

    fn commit_records(&mut self, vault: &Id, recs: Vec<Record>, device: Id, now_ms: u64) -> Result<()> {
        let signers = self.account.signers();
        let sign_key = &self.account.identity().sign;
        let v = self
            .vaults
            .iter_mut()
            .find(|v| &v.id == vault)
            .ok_or(FormatError::RecordMismatch)?;
        let refs: Vec<&Record> = recs.iter().collect();
        let c = v.state.prepare(&refs, device, sign_key, now_ms)?;
        v.state.apply(&c, &signers, &refs)?;
        v.commits.push(c);
        for r in recs {
            v.push_record(r);
        }
        Ok(())
    }

    /// Write a new version of an item (creates it if absent). Returns the new version.
    pub fn put(&mut self, vault: &Id, item: &Id, plaintext: &[u8], device: Id, now_ms: u64) -> Result<u64> {
        let v = self.vault_mut(vault)?;
        let version = next_version(&v.state, item)?.unwrap_or(1);
        let rec = Record::seal(&v.key, *vault, *item, version, &ItemKey::generate()?, plaintext)?;
        self.commit_records(vault, vec![rec], device, now_ms)?;
        Ok(version)
    }

    /// Delete an item: a signed tombstone, and the content of all its earlier
    /// versions is erased (copies of the file made before keep it).
    pub fn delete(&mut self, vault: &Id, item: &Id, device: Id, now_ms: u64) -> Result<()> {
        let v = self.vault_mut(vault)?;
        let version = next_version(&v.state, item)?.ok_or(FormatError::RecordMismatch)?;
        let rec = Record::tombstone(&v.key, *vault, *item, version)?;
        self.commit_records(vault, vec![rec], device, now_ms)?;
        // Erase the content of every earlier version: the next write of the file no
        // longer holds the item's data, only the hashes the signed history needs.
        self.vault_mut(vault)?.erase_items(&[*item]);
        Ok(())
    }

    /// Several changes to one vault in **one** signed commit: a new version of each
    /// item in `puts` and a deletion of each item in `deletes` (whose earlier versions
    /// are then erased). Every id must appear once. Either all of it applies or
    /// nothing does. Returns the new versions of `puts`, in order.
    pub fn apply_batch(
        &mut self,
        vault: &Id,
        puts: &[(Id, &[u8])],
        deletes: &[Id],
        device: Id,
        now_ms: u64,
    ) -> Result<Vec<u64>> {
        // The reader refuses a commit with more changes; never write one.
        if puts.len() + deletes.len() > crate::commit::MAX_CHANGES {
            return Err(FormatError::Limit("changes per commit"));
        }
        let mut ids: Vec<&Id> = puts.iter().map(|(id, _)| id).chain(deletes).collect();
        ids.sort();
        if ids.is_empty() || ids.windows(2).any(|w| w[0] == w[1]) {
            return Err(FormatError::RecordMismatch);
        }
        let v = self.vault_mut(vault)?;
        let mut recs = Vec::with_capacity(ids.len());
        let mut versions = Vec::with_capacity(puts.len());
        for (item, plaintext) in puts {
            let version = next_version(&v.state, item)?.unwrap_or(1);
            recs.push(Record::seal(
                &v.key,
                *vault,
                *item,
                version,
                &ItemKey::generate()?,
                plaintext,
            )?);
            versions.push(version);
        }
        for item in deletes {
            let version = next_version(&v.state, item)?.ok_or(FormatError::RecordMismatch)?;
            recs.push(Record::tombstone(&v.key, *vault, *item, version)?);
        }
        self.commit_records(vault, recs, device, now_ms)?;
        self.vault_mut(vault)?.erase_items(deletes);
        Ok(versions)
    }

    /// Current plaintext of an item; `None` if absent or deleted.
    pub fn get(&self, vault: &Id, item: &Id) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some(v) = self.vaults.iter().find(|v| &v.id == vault) else {
            return Ok(None);
        };
        let Some((version, _)) = v.state.item(item) else {
            return Ok(None);
        };
        self.get_version(vault, item, version)
    }

    /// Plaintext of one past or current version; `None` if there is no such version,
    /// it is a deletion, or its content was erased.
    pub fn get_version(&self, vault: &Id, item: &Id, version: u64) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some(v) = self.vaults.iter().find(|v| &v.id == vault) else {
            return Ok(None);
        };
        let Some(rec) = v.record(item, version) else {
            return Ok(None);
        };
        if rec.tombstone || rec.is_erased() {
            return Ok(None);
        }
        Ok(Some(rec.open(&v.key)?))
    }

    /// Every version of an item, oldest first, from the signed commit chain. The
    /// item's records are indexed once, so this is linear in the vault's size.
    pub fn history(&self, vault: &Id, item: &Id) -> Vec<VersionInfo> {
        let Some(v) = self.vaults.iter().find(|v| &v.id == vault) else {
            return vec![];
        };
        let records = self.item_versions(vault, item).records;
        v.commits
            .iter()
            .flat_map(|c| c.changes.iter().map(move |ch| (c, ch)))
            .filter(|(_, ch)| &ch.item_id == item)
            .map(|(c, ch)| {
                let rec = records.get(&ch.version);
                VersionInfo {
                    version: ch.version,
                    time_ms: c.time_ms,
                    device: c.device,
                    deleted: rec.is_some_and(|r| r.tombstone),
                    erased: rec.is_some_and(|r| r.is_erased()),
                }
            })
            .collect()
    }

    /// How many versions of `item` are stored (from the index, no history walk).
    pub fn version_count(&self, vault: &Id, item: &Id) -> usize {
        self.vaults
            .iter()
            .find(|v| &v.id == vault)
            .map_or(0, |v| v.index.range((*item, 0)..=(*item, u64::MAX)).count())
    }

    /// One item's stored versions (from the vault's index).
    pub fn item_versions(&self, vault: &Id, item: &Id) -> ItemVersions<'_> {
        let Some(v) = self.vaults.iter().find(|v| &v.id == vault) else {
            return ItemVersions {
                key: None,
                records: BTreeMap::new(),
            };
        };
        ItemVersions {
            key: Some(&v.key),
            records: v
                .index
                .range((*item, 0)..=(*item, u64::MAX))
                .map(|(&(_, version), &i)| (version, &v.records[i]))
                .collect(),
        }
    }
}

/// Check the magic and return the container format version, if it is one we read.
fn read_magic_and_version(r: &mut Reader<'_>) -> Result<u16> {
    if r.raw(8).ok() != Some(&MAGIC[..]) {
        return Err(FormatError::NotAVault);
    }
    match r.u16() {
        Ok(v) if (MIN_FORMAT_VERSION..=FORMAT_VERSION).contains(&v) => Ok(v),
        _ => Err(FormatError::NotAVault),
    }
}

/// Version the next change to `item` gets: `None` if the item never existed.
/// Fails without writing if the item was deleted or its version can't grow.
fn next_version(state: &VaultState, item: &Id) -> Result<Option<u64>> {
    if state.is_deleted(item) {
        return Err(FormatError::ItemDeleted);
    }
    match state.item(item) {
        None => Ok(None),
        Some((n, _)) => n.checked_add(1).map(Some).ok_or(FormatError::Limit("item version")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use passback_crypto::secret_key::SecretKey;

    fn open(bytes: &[u8], f: &[Factor<'_>]) -> Result<VaultFile> {
        VaultFile::open(bytes, f, &BTreeMap::new()).map(|o| o.file)
    }

    fn kdf() -> KdfParams {
        KdfParams::MIN
    }

    /// A password change re-wraps the account key only: the old password stops
    /// working on the new file, items and history read the same, and the old copy
    /// (old password) still opens with the account key unlocked from the new one.
    #[test]
    fn rekey_changes_the_password_and_keeps_contents_and_keys() {
        let sk = SecretKey::from_bytes([3; 16]);
        let old = [Factor::Password("old"), Factor::SecretKey(&sk)];
        let new = [Factor::Password("new"), Factor::SecretKey(&sk)];
        let dev = new_id().unwrap();
        let mut vf = VaultFile::create(&old, kdf(), 1).unwrap();
        let v = vf.add_vault().unwrap();
        let a = new_id().unwrap();
        vf.put(&v, &a, b"PB-CANARY-rekey", dev, 2).unwrap();
        let old_bytes = vf.to_bytes().unwrap();
        let old_salt = vf.header().unlock.salt;

        let stronger = KdfParams { t: 3, ..kdf() };
        vf.rekey(&new, stronger).unwrap();
        let bytes = vf.to_bytes().unwrap();
        let h = peek(&bytes).unwrap();
        assert_eq!(h.unlock.kdf, stronger);
        assert_ne!(h.unlock.salt, old_salt, "a fresh salt");
        assert_eq!(h.account_id(), peek(&old_bytes).unwrap().account_id());

        assert!(matches!(
            open(&bytes, &old).err(),
            Some(FormatError::Crypto(passback_crypto::Error::Decrypt))
        ));
        let re = open(&bytes, &new).unwrap();
        assert_eq!(&*re.get(&v, &a).unwrap().unwrap(), b"PB-CANARY-rekey");
        assert_eq!(re.vaults()[0].state(), vf.vaults()[0].state());
        assert!(re.account().same_keys(open(&old_bytes, &old).unwrap().account()));

        // The old copy opens with the new file's account, and reports its own header.
        let old_copy = VaultFile::unlock_with(&old_bytes, re.account())
            .unwrap()
            .verify(&BTreeMap::new())
            .unwrap()
            .file;
        assert_eq!(old_copy.header().unlock.salt, old_salt);
        assert_eq!(&*old_copy.get(&v, &a).unwrap().unwrap(), b"PB-CANARY-rekey");
    }

    /// Opening with an unlocked account checks everything a password unlock does
    /// after the unlock key: another account's file, a header changed by someone
    /// without the account key, a changed body.
    #[test]
    fn unlock_with_refuses_other_accounts_and_tampering() {
        let f = [Factor::Password("pw")];
        let mut vf = VaultFile::create(&f, kdf(), 1).unwrap();
        vf.add_vault().unwrap();
        let bytes = vf.to_bytes().unwrap();
        let other = VaultFile::create(&f, kdf(), 1).unwrap().to_bytes().unwrap();
        assert!(matches!(
            VaultFile::unlock_with(&other, vf.account()).err(),
            Some(FormatError::OtherAccount)
        ));
        // Header field after the account id: the first salt byte.
        let mut salted = bytes.clone();
        salted[10 + 4 + 1 + 16] ^= 1;
        assert!(matches!(
            VaultFile::unlock_with(&salted, vf.account()).err(),
            Some(FormatError::HeaderTampered)
        ));
        let mut body = bytes.clone();
        let n = body.len();
        body[n - passback_crypto::sign::SIGNATURE_LEN - 10] ^= 1;
        assert!(VaultFile::unlock_with(&body, vf.account()).is_err());
        assert!(VaultFile::unlock_with(&bytes, vf.account()).is_ok());
    }

    /// A restored backup takes the current header (password), and only from the same
    /// account with the same keys.
    #[test]
    fn protect_like_takes_the_header_of_the_same_account_only() {
        let old = [Factor::Password("old")];
        let mut current = VaultFile::create(&old, kdf(), 1).unwrap();
        let v = current.add_vault().unwrap();
        current.put(&v, &[1; 16], b"x", [0; 16], 2).unwrap();
        let backup_bytes = current.to_bytes().unwrap();
        current.rekey(&[Factor::Password("new")], kdf()).unwrap();

        let mut backup = VaultFile::unlock_with(&backup_bytes, current.account())
            .unwrap()
            .verify(&BTreeMap::new())
            .unwrap()
            .file;
        backup.protect_like(current.account()).unwrap();
        let restored = backup.to_bytes().unwrap();
        assert!(open(&restored, &old).is_err(), "the old password stays retired");
        assert_eq!(
            &*open(&restored, &[Factor::Password("new")])
                .unwrap()
                .get(&v, &[1; 16])
                .unwrap()
                .unwrap(),
            b"x"
        );

        let stranger = VaultFile::create(&old, kdf(), 1).unwrap();
        assert!(matches!(
            backup.protect_like(stranger.account()).err(),
            Some(FormatError::OtherAccount)
        ));
    }

    #[test]
    fn create_write_reopen() {
        let sk = SecretKey::generate().unwrap();
        let f = [Factor::Password("pw"), Factor::SecretKey(&sk)];
        let dev = new_id().unwrap();
        let mut vf = VaultFile::create(&f, kdf(), 1).unwrap();
        let v = vf.add_vault().unwrap();
        let (a, b) = (new_id().unwrap(), new_id().unwrap());
        vf.put(&v, &a, b"alpha", dev, 2).unwrap();
        vf.put(&v, &b, b"beta", dev, 3).unwrap();
        assert_eq!(vf.put(&v, &a, b"alpha2", dev, 4).unwrap(), 2);
        vf.delete(&v, &b, dev, 5).unwrap();
        let bytes = vf.to_bytes().unwrap();

        assert_eq!(
            peek(&bytes).unwrap().factors,
            factor_mask::PASSWORD | factor_mask::SECRET_KEY
        );
        let re = open(&bytes, &f).unwrap();
        assert_eq!(&*re.get(&v, &a).unwrap().unwrap(), b"alpha2");
        assert!(re.get(&v, &b).unwrap().is_none());
        assert_eq!(re.vaults()[0].state(), vf.vaults()[0].state());
        assert_eq!(re.to_bytes().unwrap().len(), bytes.len());
        // Every version stays readable after reopening; the deletion is recorded.
        assert_eq!(&*re.get_version(&v, &a, 1).unwrap().unwrap(), b"alpha");
        assert!(re.get_version(&v, &a, 3).unwrap().is_none());
        let h: Vec<(u64, u64, bool)> = re
            .history(&v, &b)
            .iter()
            .map(|i| (i.version, i.time_ms, i.deleted))
            .collect();
        assert_eq!(h, [(1, 3, false), (2, 5, true)]);
        assert!(
            re.get_version(&v, &b, 2).unwrap().is_none(),
            "a deletion has no content"
        );

        assert!(open(&bytes, &[Factor::Password("pw")]).is_err(), "missing secret key");
        let wrong = SecretKey::generate().unwrap();
        assert!(open(&bytes, &[Factor::Password("pw"), Factor::SecretKey(&wrong)]).is_err());
        assert!(open(&bytes, &[Factor::Password("px"), Factor::SecretKey(&sk)]).is_err());
    }

    fn small_file() -> (VaultFile, Id) {
        let mut vf = VaultFile::create(&[Factor::Password("pw")], kdf(), 1).unwrap();
        let v = vf.add_vault().unwrap();
        vf.put(&v, &new_id().unwrap(), b"x", new_id().unwrap(), 2).unwrap();
        (vf, v)
    }

    #[test]
    fn validly_signed_files_with_inconsistent_bodies_are_rejected() {
        let f = [Factor::Password("pw")];

        // Duplicate vault id.
        let (mut vf, v) = small_file();
        let wrapped = vf.vaults[0].wrapped_key.clone();
        let key = VaultKey::unwrap(vf.account.account_key(), &v, &wrapped).unwrap();
        vf.vaults.push(Vault {
            id: v,
            key,
            wrapped_key: wrapped,
            state: VaultState::new(v),
            records: vec![],
            index: BTreeMap::new(),
            commits: vec![],
        });
        assert_eq!(
            open(&vf.to_bytes().unwrap(), &f).err(),
            Some(passback_crypto::Error::Malformed("duplicate vault").into())
        );

        // A record no commit refers to.
        let (mut vf, v) = small_file();
        let extra = Record::seal(
            &vf.vaults[0].key,
            v,
            new_id().unwrap(),
            1,
            &ItemKey::generate().unwrap(),
            b"y",
        )
        .unwrap();
        vf.vaults[0].records.push(extra);
        assert_eq!(
            open(&vf.to_bytes().unwrap(), &f).err(),
            Some(FormatError::RecordMismatch)
        );

        // A commit whose record is missing.
        let (mut vf, _) = small_file();
        vf.vaults[0].records.clear();
        assert_eq!(
            open(&vf.to_bytes().unwrap(), &f).err(),
            Some(FormatError::RecordMismatch)
        );

        // A commit for a vault the file does not contain.
        let (mut vf, _) = small_file();
        let ghost = new_id().unwrap();
        let gk = VaultKey::generate().unwrap();
        let grec = Record::seal(&gk, ghost, new_id().unwrap(), 1, &ItemKey::generate().unwrap(), b"z").unwrap();
        let gc = VaultState::new(ghost)
            .prepare(&[&grec], new_id().unwrap(), &vf.account.identity().sign, 3)
            .unwrap();
        vf.vaults[0].records.push(grec);
        vf.vaults[0].commits.push(gc);
        assert_eq!(
            open(&vf.to_bytes().unwrap(), &f).err(),
            Some(FormatError::RecordMismatch)
        );
    }

    #[test]
    fn device_checkpoints_are_enforced_on_open() {
        let f = [Factor::Password("pw")];
        let (mut vf, v) = small_file();
        let old_bytes = vf.to_bytes().unwrap();
        let old_cp = vf.checkpoints();
        vf.put(&v, &new_id().unwrap(), b"newer", new_id().unwrap(), 3).unwrap();
        let new_bytes = vf.to_bytes().unwrap();
        let new_cp = vf.checkpoints();

        // Fresh device: every vault is first use.
        let o = VaultFile::open(&new_bytes, &f, &BTreeMap::new()).unwrap();
        assert_eq!(o.first_use, vec![v]);
        // Device saw the old state: newer file is fine, nothing is first use.
        assert!(VaultFile::open(&new_bytes, &f, &old_cp).unwrap().first_use.is_empty());
        // Device saw the new state: the old file is a rollback.
        assert!(matches!(
            VaultFile::open(&old_bytes, &f, &new_cp).err(),
            Some(FormatError::Rollback { seen: 2, got: 1 })
        ));
        // Device knows a vault the file doesn't contain.
        let mut known = new_cp.clone();
        let ghost = new_id().unwrap();
        known.insert(
            ghost,
            Checkpoint {
                vault_id: ghost,
                seq: 1,
                head: [9; 32],
            },
        );
        assert_eq!(
            VaultFile::open(&new_bytes, &f, &known).err(),
            Some(FormatError::VaultMissing(ghost))
        );
    }

    #[test]
    fn header_without_password_factor_or_with_unknown_bits_is_rejected() {
        let (vf, _) = small_file();
        let bytes = vf.to_bytes().unwrap();
        // magic(8) + format(2) + header len(4) + suite(1) + account(16) + salt(32) + kdf(12).
        let at = 8 + 2 + 4 + 1 + 16 + 32 + 12;
        assert_eq!(bytes[at], factor_mask::PASSWORD);
        for mask in [factor_mask::SECRET_KEY, 0x10 | factor_mask::PASSWORD] {
            let mut t = bytes.clone();
            t[at] = mask;
            assert!(peek(&t).is_err(), "mask {mask:#x} accepted");
        }
        assert_eq!(peek(b"NOTAVAULT-at-all").err(), Some(FormatError::NotAVault));
    }

    #[test]
    fn any_byte_flip_is_rejected() {
        let f = [Factor::Password("pw")];
        let mut vf = VaultFile::create(&f, kdf(), 1).unwrap();
        let v = vf.add_vault().unwrap();
        vf.put(&v, &new_id().unwrap(), b"x", new_id().unwrap(), 2).unwrap();
        let bytes = vf.to_bytes().unwrap();
        // Sample positions across the file; KDF params are excluded where a flip
        // would only make Argon2 slower/larger (still rejected, but slow in tests).
        let step = (bytes.len() / 97).max(1);
        for i in (0..bytes.len()).step_by(step) {
            let mut t = bytes.clone();
            t[i] ^= 0x01;
            assert!(open(&t, &f).is_err(), "flip at {i} accepted");
        }
        // Truncation and trailing garbage.
        assert!(open(&bytes[..bytes.len() - 1], &f).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(open(&longer, &f).is_err());
    }

    #[test]
    fn deleted_items_stay_deleted_and_versions_cannot_overflow() {
        let (mut vf, v) = small_file();
        let dev = new_id().unwrap();
        let a = new_id().unwrap();
        vf.put(&v, &a, b"a", dev, 3).unwrap();
        vf.delete(&v, &a, dev, 4).unwrap();
        let bytes = vf.to_bytes().unwrap();
        assert_eq!(vf.delete(&v, &a, dev, 5), Err(FormatError::ItemDeleted));
        assert_eq!(vf.put(&v, &a, b"back", dev, 5), Err(FormatError::ItemDeleted));
        assert_eq!(vf.to_bytes().unwrap(), bytes, "a refused change writes nothing");
        assert_eq!(
            vf.delete(&v, &new_id().unwrap(), dev, 5),
            Err(FormatError::RecordMismatch)
        );

        // A validly signed record at the highest version: the next write fails cleanly.
        let b = new_id().unwrap();
        let key = &vf.vaults[0].key;
        let max = Record::seal(key, v, b, u64::MAX, &ItemKey::generate().unwrap(), b"m").unwrap();
        vf.commit_records(&v, vec![max], dev, 6).unwrap();
        let bytes = vf.to_bytes().unwrap();
        assert_eq!(vf.put(&v, &b, b"x", dev, 7), Err(FormatError::Limit("item version")));
        assert_eq!(vf.delete(&v, &b, dev, 7), Err(FormatError::Limit("item version")));
        assert_eq!(vf.to_bytes().unwrap(), bytes);
    }

    #[test]
    fn deleting_erases_every_earlier_version_and_the_history_still_verifies() {
        let f = [Factor::Password("pw")];
        let (mut vf, v) = small_file();
        let dev = new_id().unwrap();
        let (a, keep) = (new_id().unwrap(), new_id().unwrap());
        vf.put(&v, &a, b"one", dev, 3).unwrap();
        vf.put(&v, &a, b"two", dev, 4).unwrap();
        vf.put(&v, &keep, b"kept", dev, 5).unwrap();
        let sealed: Vec<Vec<u8>> = vf.vaults[0]
            .records
            .iter()
            .filter(|r| r.item_id == a)
            .flat_map(|r| match &r.body {
                crate::record::Body::Sealed { item_key, content } => [item_key.to_bytes(), content.to_bytes()],
                crate::record::Body::Erased(_) => unreachable!(),
            })
            .collect();
        vf.delete(&v, &a, dev, 6).unwrap();
        let bytes = vf.to_bytes().unwrap();
        for c in &sealed {
            assert!(
                !bytes.windows(c.len()).any(|w| w == c),
                "an erased wrapped item key or ciphertext is still in the file"
            );
        }

        let re = open(&bytes, &f).unwrap();
        assert!(re.get_version(&v, &a, 1).unwrap().is_none());
        assert!(re.get_version(&v, &a, 2).unwrap().is_none());
        assert_eq!(&*re.get(&v, &keep).unwrap().unwrap(), b"kept", "other items untouched");
        let h: Vec<(u64, bool, bool)> = re
            .history(&v, &a)
            .iter()
            .map(|i| (i.version, i.deleted, i.erased))
            .collect();
        assert_eq!(h, [(1, false, true), (2, false, true), (3, true, false)]);
        assert_eq!(re.vaults()[0].state(), vf.vaults()[0].state());

        // A validly signed file that erased a live item's content is refused.
        let (mut vf, _) = small_file();
        vf.vaults[0].records[0].erase();
        let bytes = vf.to_bytes().unwrap();
        assert_eq!(open(&bytes, &f).err(), Some(FormatError::ErasedLive));
    }

    #[test]
    fn a_batch_is_one_commit_that_applies_whole_or_not_at_all() {
        let f = [Factor::Password("pw")];
        let (mut vf, v) = small_file();
        let dev = new_id().unwrap();
        let (a, b, c, gone) = (
            new_id().unwrap(),
            new_id().unwrap(),
            new_id().unwrap(),
            new_id().unwrap(),
        );
        vf.put(&v, &gone, b"old", dev, 2).unwrap();
        vf.put(&v, &a, b"a1", dev, 2).unwrap();
        let seq = vf.vaults[0].state.seq();
        let versions = vf
            .apply_batch(&v, &[(a, b"a2"), (b, b"b1"), (c, b"c1")], &[gone], dev, 3)
            .unwrap();
        assert_eq!(versions, [2, 1, 1]);
        assert_eq!(vf.vaults[0].state.seq(), seq + 1, "one commit");
        let re = open(&vf.to_bytes().unwrap(), &f).unwrap();
        assert_eq!(&*re.get(&v, &a).unwrap().unwrap(), b"a2");
        assert_eq!(&*re.get(&v, &c).unwrap().unwrap(), b"c1");
        assert!(re.get(&v, &gone).unwrap().is_none());
        assert!(re.get_version(&v, &gone, 1).unwrap().is_none(), "erased");

        // Duplicate ids, nothing to do, or a deleted id: refused, nothing changed.
        let before = vf.vaults[0].state.clone();
        let records = vf.vaults[0].records.len();
        let seq = vf.vaults[0].state.seq();
        assert!(vf.apply_batch(&v, &[(a, b"x"), (a, b"y")], &[], dev, 4).is_err());
        assert!(vf.apply_batch(&v, &[(a, b"x")], &[a], dev, 4).is_err());
        assert!(vf.apply_batch(&v, &[], &[], dev, 4).is_err());
        assert!(vf.apply_batch(&v, &[(b, b"x"), (gone, b"back")], &[], dev, 4).is_err());
        assert!(vf.apply_batch(&v, &[(b, b"x")], &[new_id().unwrap()], dev, 4).is_err());
        assert_eq!(vf.vaults[0].state.seq(), seq);
        assert_eq!(&*vf.get(&v, &b).unwrap().unwrap(), b"b1");
        // More changes than a reader accepts in one commit: refused before any work.
        let many: Vec<Id> = (0..=crate::commit::MAX_CHANGES).map(|_| new_id().unwrap()).collect();
        assert_eq!(
            vf.apply_batch(&v, &[], &many, dev, 4).err(),
            Some(FormatError::Limit("changes per commit"))
        );
        assert_eq!(vf.vaults[0].state, before);
        assert_eq!(vf.vaults[0].records.len(), records);
    }

    #[test]
    fn signed_files_with_duplicate_substituted_or_misplaced_records_are_rejected() {
        let f = [Factor::Password("pw")];
        let malformed = |m: &'static str| Some(FormatError::Crypto(passback_crypto::Error::Malformed(m)));
        let dev = new_id().unwrap();
        let deleted_file = || {
            let (mut vf, v) = small_file();
            let a = new_id().unwrap();
            vf.put(&v, &a, b"a", dev, 3).unwrap();
            vf.delete(&v, &a, dev, 4).unwrap();
            vf
        };

        // A sealed copy next to the erased one, in either order.
        for first in [true, false] {
            let (mut vf, _) = small_file();
            let mut erased = vf.vaults[0].records[0].clone();
            erased.erase();
            if first {
                vf.vaults[0].records.insert(0, erased);
            } else {
                vf.vaults[0].records.push(erased);
            }
            let bytes = vf.to_bytes().unwrap();
            assert_eq!(open(&bytes, &f).err(), malformed("duplicate record"), "first={first}");
        }

        // The same content under the other record kind has another hash.
        let (mut vf, _) = small_file();
        vf.vaults[0].records[0].legacy = true;
        assert_eq!(
            open(&vf.to_bytes().unwrap(), &f).err(),
            Some(FormatError::RecordMismatch)
        );

        // An erased record with a made-up hash, for a deleted item, of either kind.
        for legacy in [false, true] {
            let mut vf = deleted_file();
            let r = vf.vaults[0].records.iter_mut().find(|r| r.is_erased()).unwrap();
            r.legacy = legacy;
            r.body = crate::record::Body::Erased([7; 32]);
            assert_eq!(
                open(&vf.to_bytes().unwrap(), &f).err(),
                Some(FormatError::RecordMismatch)
            );
        }

        // Format 1 knew only sealed format-1 records.
        let vf = deleted_file();
        assert_eq!(
            open(&vf.to_bytes_as(1).unwrap(), &f).err(),
            malformed("record kind for format 1")
        );
        let (mut vf, _) = small_file();
        vf.vaults[0].records[0].legacy = true;
        assert_eq!(
            open(&vf.to_bytes_as(1).unwrap(), &f).err(),
            Some(FormatError::RecordMismatch)
        );
        // Unknown container versions are not vaults.
        let (vf, _) = small_file();
        for version in [0, 3] {
            assert_eq!(
                open(&vf.to_bytes_as(version).unwrap(), &f).err(),
                Some(FormatError::NotAVault)
            );
        }
    }
}

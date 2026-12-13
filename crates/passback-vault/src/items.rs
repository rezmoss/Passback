//! Item operations on an unlocked vault: add, find, list, edit, trash, history.
//!
//! Every change is a new signed version (see `passback_format`); nothing is ever
//! rewritten in place. Trash is a flag in the item (restorable); purge writes a
//! signed deletion and erases the content of every version of the item.

use passback_crypto::keys::{Id, new_id};
use passback_format::file::VersionInfo;

use crate::{
    Result, Vault, VaultError,
    item::{Item, ItemError, ItemType},
};

/// Reserved item id for each vault's own metadata (name, icon); never listed.
/// Internal items (see [`crate::item::ItemType::is_hidden`]) are never listed either.
pub const META_ITEM: Id = [0u8; 16];

/// Shortest id prefix accepted when looking an item up by id.
pub const MIN_ID_PREFIX: usize = 4;

/// An item this version can't read: its id and the reason.
pub type Unreadable = (Id, String);

/// See [`Vault::hotp_context`].
pub(crate) struct HotpContext {
    /// Highest counter seen or used per seed fingerprint.
    floor: std::collections::HashMap<String, u64>,
}

/// An item as currently stored.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Vault it lives in.
    pub vault: Id,
    /// Item id.
    pub id: Id,
    /// Current version.
    pub version: u64,
    /// Content.
    pub item: Item,
}

impl Entry {
    /// Item id as lowercase hex (what the CLI shows and accepts).
    pub fn id_hex(&self) -> String {
        hex::encode(self.id)
    }
}

impl From<ItemError> for VaultError {
    fn from(e: ItemError) -> Self {
        VaultError::Item(e)
    }
}

impl Vault {
    /// An item version's content; `None` if deleted, erased, or not an item at all
    /// (a stored attachment chunk).
    pub(crate) fn decode(&self, vault: &Id, id: &Id, version: u64) -> Result<Option<Item>> {
        match self.file.get_version(vault, id, version)? {
            Some(bytes) if crate::attachments::is_chunk(&bytes) => Ok(None),
            Some(bytes) => Ok(Some(Item::from_json(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Every current (not purged) item in every vault, including trashed and
    /// archived ones, sorted by title. Callers filter. Items this version can't read
    /// (written by a newer one) are left out; see [`Vault::items_and_unreadable`].
    pub fn items(&self) -> Result<Vec<Entry>> {
        Ok(self.items_and_unreadable()?.0)
    }

    /// [`Vault::items`], plus the ids of items whose content decrypted and verified
    /// but can't be read by this version, with the reason. One such item never hides
    /// the others. A decryption or integrity failure is still an error.
    pub fn items_and_unreadable(&self) -> Result<(Vec<Entry>, Vec<Unreadable>)> {
        self.usable()?;
        let mut out = Vec::new();
        let mut unreadable = Vec::new();
        for v in self.file.vaults() {
            for (id, (version, _)) in v.state().items() {
                if *id == META_ITEM {
                    continue;
                }
                match self.decode(v.id(), id, *version) {
                    Ok(Some(item)) if item.kind.is_hidden() => {}
                    Ok(Some(item)) => out.push(Entry {
                        vault: *v.id(),
                        id: *id,
                        version: *version,
                        item,
                    }),
                    Ok(None) => {}
                    Err(VaultError::Item(e)) => unreadable.push((*id, e.to_string())),
                    Err(e) => return Err(e),
                }
            }
        }
        out.sort_by(|a, b| {
            a.item
                .title
                .to_lowercase()
                .cmp(&b.item.title.to_lowercase())
                .then(a.id.cmp(&b.id))
        });
        Ok((out, unreadable))
    }

    /// Find one item by full id, unique id prefix (at least [`MIN_ID_PREFIX`] hex
    /// characters) or exact title (case-insensitive, surrounding spaces ignored on
    /// both sides). Trashed items are found too. An id is matched before any content
    /// is read, so an item another version wrote never blocks finding the others.
    pub fn find(&self, query: &str) -> Result<Entry> {
        let e = self.find_untracked(query)?;
        self.touched
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((e.vault, e.id));
        Ok(e)
    }

    /// [`Vault::find`] without recording the lookup as touched.
    fn find_untracked(&self, query: &str) -> Result<Entry> {
        self.usable()?;
        let q = query.trim().to_ascii_lowercase();
        let is_hex = q.len() >= MIN_ID_PREFIX && q.len() <= 32 && q.bytes().all(|b| b.is_ascii_hexdigit());
        if is_hex {
            let mut hits = Vec::new();
            for v in self.file.vaults() {
                for (id, (version, _)) in v.state().items() {
                    if *id != META_ITEM && hex::encode(id).starts_with(&q) && !v.state().is_deleted(id) {
                        hits.push((*v.id(), *id, *version));
                    }
                }
            }
            // Internal items (generator history) are never found; an item this version
            // can't read stays a candidate, so it is reported rather than skipped.
            // Attachment chunks aren't items either.
            hits.retain(|(vault, id, version)| {
                !matches!(self.decode(vault, id, *version), Ok(Some(i)) if i.kind.is_hidden())
                    && !matches!(self.decode(vault, id, *version), Ok(None))
            });
            match hits.as_slice() {
                [] => {}
                [(vault, id, version)] => {
                    if let Some(item) = self.decode(vault, id, *version)? {
                        return Ok(Entry {
                            vault: *vault,
                            id: *id,
                            version: *version,
                            item,
                        });
                    }
                }
                many => {
                    let mut list = Vec::new();
                    for (vault, id, version) in many {
                        let title = match self.decode(vault, id, *version) {
                            Ok(Some(i)) => i.title.clone(),
                            _ => "(can't be read by this version)".into(),
                        };
                        list.push(format!("{}  {title}", hex::encode(id)));
                    }
                    return Err(VaultError::Ambiguous(list));
                }
            }
        }
        let all = self.items()?;
        // Case ignored as Unicode does it: lower, upper, lower makes σ, ς and Σ agree
        // (and ß, ẞ, "ss"), which lowercasing alone does not.
        let fold = |s: &str| s.trim().to_lowercase().to_uppercase().to_lowercase();
        let wanted = fold(query);
        let by_title: Vec<&Entry> = all.iter().filter(|e| fold(&e.item.title) == wanted).collect();
        if by_title.is_empty() {
            return Err(VaultError::NoSuchItem(query.to_owned()));
        }
        one(by_title)
    }

    /// Store a new item in `vault`. Sets `created`/`updated` to `now_ms`.
    pub fn add_item(&mut self, vault: &Id, mut item: Item, now_ms: u64) -> Result<Entry> {
        self.usable()?;
        if !self.live_vault_ids()?.contains(vault) {
            return Err(VaultError::NoSuchVault);
        }
        // Attachments come only from `attach`, which writes their content with them.
        if !item.attachments.is_empty() {
            return Err(VaultError::Attachment(
                "a new item starts without attachments; add them with attach",
            ));
        }
        item.created = now_ms;
        item.updated = now_ms;
        self.raise_hotp(&mut item)?;
        let json = item.to_json()?;
        let id = loop {
            let id = new_id()?;
            if id != META_ITEM && self.file.history(vault, &id).is_empty() {
                break id;
            }
        };
        let version = self.put(vault, &id, &json, now_ms)?;
        // The new item is what the command touched (for its audit entry).
        self.touched
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((*vault, id));
        Ok(Entry {
            vault: *vault,
            id,
            version,
            item,
        })
    }

    /// Write a new version of an existing item. `entry.version` is the version the
    /// edit was based on; if the item changed meanwhile, nothing is written.
    pub fn update_item(&mut self, entry: &Entry, item: Item, now_ms: u64) -> Result<Entry> {
        let (item, json) = self.prepare_update(entry, item, now_ms)?;
        let version = self.put(&entry.vault, &entry.id, &json, now_ms)?;
        Ok(Entry {
            vault: entry.vault,
            id: entry.id,
            version,
            item,
        })
    }

    /// Everything [`Vault::update_item`] checks and fills in before writing: the
    /// stale-edit check, timestamps, HOTP counters; returns the item and its JSON.
    pub(crate) fn prepare_update(
        &self,
        entry: &Entry,
        item: Item,
        now_ms: u64,
    ) -> Result<(Item, zeroize::Zeroizing<Vec<u8>>)> {
        self.prepare_update_adding(entry, item, None, now_ms)
    }

    /// [`Vault::prepare_update`], allowing one new attachment (`attach` writes its
    /// chunks in the same commit). Any other attachment the item lists must be exactly
    /// (id, size, digest, chunk list) as some version of the item recorded it: an
    /// edit can keep, drop, rename or restore attachments, never invent or alter
    /// one. So an attachment's id and chunks never change, and erasure can rely on
    /// them.
    pub(crate) fn prepare_update_adding(
        &self,
        entry: &Entry,
        mut item: Item,
        new_attachment: Option<&str>,
        now_ms: u64,
    ) -> Result<(Item, zeroize::Zeroizing<Vec<u8>>)> {
        self.usable()?;
        let current = self.state(&entry.vault).and_then(|s| s.item(&entry.id)).map(|(v, _)| v);
        if current != Some(entry.version) || self.decode(&entry.vault, &entry.id, entry.version)?.is_none() {
            return Err(VaultError::Conflict);
        }
        if !item.attachments.is_empty() {
            let known: Vec<crate::item::Attachment> = self
                .file
                .history(&entry.vault, &entry.id)
                .iter()
                .filter_map(|info| self.decode(&entry.vault, &entry.id, info.version).ok().flatten())
                .flat_map(|i| i.attachments.clone())
                .collect();
            for a in &item.attachments {
                let recorded = known
                    .iter()
                    .any(|k| k.id == a.id && k.size == a.size && k.digest == a.digest && k.chunks == a.chunks);
                if !recorded && new_attachment != Some(a.id.as_str()) {
                    return Err(VaultError::Attachment(
                        "attachments are added with attach and their content never changes; this edit alters one",
                    ));
                }
            }
        }
        item.created = entry.item.created;
        item.updated = now_ms.max(entry.item.updated);
        self.raise_hotp(&mut item)?;
        let json = item.to_json()?;
        Ok((item, json))
    }

    /// Take the next code of the HOTP seed in field `field_id` of `entry`. The counter
    /// used is the highest stored for that seed in any field of any version of any
    /// item, or recorded as used; the item and that record are saved past it
    /// **before** the seed is returned, so a code is never shown twice, even if showing it fails.
    /// Returns the saved entry, the seed at the counter to show, and that counter.
    pub fn use_hotp(&mut self, entry: &Entry, field_id: &str, now_ms: u64) -> Result<(Entry, crate::otp::Otp, u64)> {
        use crate::otp;
        let field = entry
            .item
            .fields
            .iter()
            .find(|f| f.id == field_id)
            .ok_or(VaultError::State("no such field"))?;
        let (seed, _) = otp::parse_hotp(&field.value).ok_or(VaultError::State("the field is not an HOTP seed"))?;
        let seen = self.every_version();
        let counter = otp::highest_counter(&seed, seen.iter().chain([&entry.item]))
            .max(self.used_hotp_counters()?.get(&seed.fingerprint()).copied())
            .ok_or(VaultError::State("the field is not an HOTP seed"))?;
        let next = counter
            .checked_add(1)
            .ok_or(VaultError::State("the HOTP counter is at its maximum"))?;
        let bad = |_| VaultError::State("a one-time password counter could not be advanced");
        let show = otp::hotp_at(&field.value, counter).map_err(bad)?;
        let mut item = entry.item.clone();
        if let Some(f) = item.fields.iter_mut().find(|f| f.id == field_id) {
            f.value = otp::with_counter(&f.value, next).map_err(bad)?;
        }
        let saved = self.update_item(entry, item, now_ms)?;
        // Recorded apart from the item: purging the item can't take the record of
        // used counters with it while any copy of the seed remains.
        self.record_hotp_counter(&seed, next, now_ms)?;
        Ok((saved, show, counter))
    }

    /// Every readable version of every item in every vault (deleted items' versions
    /// are erased and skipped).
    pub(crate) fn every_version(&self) -> Vec<Item> {
        every_version_of(&self.file)
    }

    /// What raising HOTP counters needs (every readable version holding an HOTP seed,
    /// the used-counter record), gathered once for many items.
    pub(crate) fn hotp_context(&self) -> Result<HotpContext> {
        let mut floor = crate::otp::seed_counters(&self.every_version());
        for (fp, c) in self.used_hotp_counters()? {
            let slot = floor.entry(fp).or_insert(c);
            *slot = (*slot).max(c);
        }
        Ok(HotpContext { floor })
    }

    /// [`Vault::raise_hotp`] with a context gathered once.
    pub(crate) fn raise_hotp_with(&self, item: &mut Item, cx: &HotpContext) -> Result<()> {
        if crate::otp::has_hotp(item) {
            crate::otp::raise_hotp_counters(item, &[], &|o| cx.floor.get(&o.fingerprint()).copied())
                .map_err(|_| VaultError::State("a one-time password counter could not be advanced"))?;
        }
        Ok(())
    }

    /// An HOTP counter never goes back and is shared by every copy of its seed: each
    /// one in `item` is raised to the highest counter any version of any item stored
    /// or used for that seed (a restore, a seed typed in again, a duplicate item), so a code
    /// for a counter already used is never shown again.
    pub(crate) fn raise_hotp(&self, item: &mut Item) -> Result<()> {
        if crate::otp::has_hotp(item) {
            let cx = self.hotp_context()?;
            self.raise_hotp_with(item, &cx)?;
        }
        Ok(())
    }

    /// Move an item to the trash (a new, restorable version).
    pub fn trash(&mut self, entry: &Entry, now_ms: u64) -> Result<Entry> {
        if entry.item.trashed_at.is_some() {
            return Err(VaultError::State("the item is already in the trash"));
        }
        let mut item = entry.item.clone();
        item.trashed_at = Some(now_ms);
        self.update_item(entry, item, now_ms)
    }

    /// Take an item out of the trash.
    pub fn untrash(&mut self, entry: &Entry, now_ms: u64) -> Result<Entry> {
        if entry.item.trashed_at.is_none() {
            return Err(VaultError::State("the item is not in the trash"));
        }
        let mut item = entry.item.clone();
        item.trashed_at = None;
        self.update_item(entry, item, now_ms)
    }

    /// Permanently delete a trashed item (signed deletion). The content of all its
    /// versions is erased from the file; the signed history keeps only hashes.
    /// Returns the deletion's version.
    pub fn purge(&mut self, entry: &Entry, now_ms: u64) -> Result<u64> {
        self.usable()?;
        // Decide on what is stored now, not on the caller's copy: a stale entry must
        // never delete an item that was restored or edited since.
        let current = self.state(&entry.vault).and_then(|s| s.item(&entry.id)).map(|(v, _)| v);
        if current != Some(entry.version) {
            return Err(VaultError::Conflict);
        }
        let stored = self
            .decode(&entry.vault, &entry.id, entry.version)?
            .ok_or(VaultError::Conflict)?;
        if stored.trashed_at.is_none() {
            return Err(VaultError::State(
                "only items in the trash can be purged; run `rm` first",
            ));
        }
        // The item and every attachment chunk it ever listed go in one commit.
        let mut gone = vec![entry.id];
        gone.extend(self.chunks_of_item(&entry.vault, &entry.id));
        self.apply_batch(&entry.vault, &[], &gone, now_ms)?;
        let version = self
            .state(&entry.vault)
            .and_then(|s| s.item(&entry.id))
            .map(|(v, _)| v)
            .ok_or_else(|| VaultError::NoSuchItem(entry.id_hex()))?;
        self.prune_hotp_counters(now_ms)?;
        Ok(version)
    }

    /// Every live internal item of type `ty`, in any vault, oldest first. Normally
    /// one; two after an interrupted replacement. Every vault is searched, not just
    /// the default one, so a record is never stranded if another vault becomes the
    /// default (new ones are written to the default vault, old ones deleted where
    /// they are).
    pub(crate) fn internal_items(&self, ty: &str) -> Result<Vec<Entry>> {
        self.usable()?;
        let mut out = Vec::new();
        for v in self.file.vaults() {
            let vault = *v.id();
            for (id, (version, _)) in v.state().items() {
                if *id == META_ITEM {
                    continue;
                }
                match self.decode(&vault, id, *version) {
                    Ok(Some(item)) if matches!(&item.kind, ItemType::Other(t) if t == ty) => out.push(Entry {
                        vault,
                        id: *id,
                        version: *version,
                        item,
                    }),
                    // Deleted, or an item a newer version wrote: not ours.
                    Ok(_) | Err(VaultError::Item(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        out.sort_by_key(|e| (e.item.created, e.vault, e.id));
        Ok(out)
    }

    /// Every version of an item, oldest first.
    pub fn item_history(&self, entry: &Entry) -> Result<Vec<(VersionInfo, Option<Item>)>> {
        self.usable()?;
        self.file
            .history(&entry.vault, &entry.id)
            .into_iter()
            .map(|info| {
                let item = self.decode(&entry.vault, &entry.id, info.version)?;
                Ok((info, item))
            })
            .collect()
    }

    /// Write a new version whose content is that of old version `version`. History
    /// is never rewritten: the restore is itself a new version.
    pub fn restore_version(&mut self, entry: &Entry, version: u64, now_ms: u64) -> Result<Entry> {
        let mut old = self
            .decode(&entry.vault, &entry.id, version)?
            .ok_or(VaultError::NoSuchVersion(version))?;
        // Attachments removed since then had their content erased: not brought back.
        old.attachments.retain(|a| !self.attachment_erased(entry, a));
        self.update_item(entry, old, now_ms)
    }
}

fn one(matches: Vec<&Entry>) -> Result<Entry> {
    match matches.as_slice() {
        [e] => Ok((*e).clone()),
        many => Err(VaultError::Ambiguous(
            many.iter()
                .map(|e| format!("{}  {}", e.id_hex(), e.item.title))
                .collect(),
        )),
    }
}

/// Every readable version of every item in `file` (attachment chunks and vault
/// metadata left out).
pub(crate) fn every_version_of(file: &passback_format::file::VaultFile) -> Vec<Item> {
    let mut seen = Vec::new();
    for v in file.vaults() {
        for (id, _) in v.state().items() {
            if *id == META_ITEM {
                continue;
            }
            // Through the record index: no scan of the history per item.
            let versions = file.item_versions(v.id(), id);
            for ver in versions.versions() {
                if let Ok(Some(b)) = versions.open(ver)
                    && !crate::attachments::is_chunk(&b)
                    && let Ok(item) = Item::from_json(&b)
                {
                    seen.push(item);
                }
            }
        }
    }
    seen
}

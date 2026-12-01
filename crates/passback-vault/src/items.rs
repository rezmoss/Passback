//! Item operations on an unlocked vault: add, find, list, edit, trash, history.
//!
//! Every change is a new signed version (see `passback_format`); nothing is ever
//! rewritten in place. Trash is a flag in the item (restorable); purge writes a
//! signed deletion and erases the content of every version of the item.

use passback_crypto::keys::{Id, new_id};
use passback_format::file::VersionInfo;

use crate::{
    Result, Vault, VaultError,
    item::{Item, ItemError},
};

/// Reserved item id for each vault's own metadata (name, icon); never listed.
pub const META_ITEM: Id = [0u8; 16];

/// Shortest id prefix accepted when looking an item up by id.
pub const MIN_ID_PREFIX: usize = 4;

/// An item this version can't read: its id and the reason.
pub type Unreadable = (Id, String);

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
    /// The vault new items go into (the first one; multiple vaults come later).
    pub fn default_vault(&self) -> Result<Id> {
        self.vault_ids().first().copied().ok_or(VaultError::NoSuchVault)
    }

    fn decode(&self, vault: &Id, id: &Id, version: u64) -> Result<Option<Item>> {
        match self.file.get_version(vault, id, version)? {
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
        item.created = now_ms;
        item.updated = now_ms;
        let json = item.to_json()?;
        let id = loop {
            let id = new_id()?;
            if id != META_ITEM && self.file.history(vault, &id).is_empty() {
                break id;
            }
        };
        let version = self.put(vault, &id, &json, now_ms)?;
        Ok(Entry {
            vault: *vault,
            id,
            version,
            item,
        })
    }

    /// Write a new version of an existing item. `entry.version` is the version the
    /// edit was based on; if the item changed meanwhile, nothing is written.
    pub fn update_item(&mut self, entry: &Entry, mut item: Item, now_ms: u64) -> Result<Entry> {
        self.usable()?;
        let current = self.state(&entry.vault).and_then(|s| s.item(&entry.id)).map(|(v, _)| v);
        if current != Some(entry.version) || self.file.get(&entry.vault, &entry.id)?.is_none() {
            return Err(VaultError::Conflict);
        }
        item.created = entry.item.created;
        item.updated = now_ms.max(entry.item.updated);
        let json = item.to_json()?;
        let version = self.put(&entry.vault, &entry.id, &json, now_ms)?;
        Ok(Entry {
            vault: entry.vault,
            id: entry.id,
            version,
            item,
        })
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
        self.delete(&entry.vault, &entry.id, now_ms)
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
        let old = self
            .decode(&entry.vault, &entry.id, version)?
            .ok_or(VaultError::NoSuchVersion(version))?;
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

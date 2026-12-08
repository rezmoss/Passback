//! Encrypted attachments (R051).
//!
//! An attachment's content is split into chunks of [`ATTACHMENT_CHUNK`] bytes, each
//! stored as its own record in the item's vault, so it is sealed, signed, covered by
//! the commit chain and rollback checkpoints, and erased on deletion exactly like
//! item content. A chunk record's plaintext is
//!
//! ```text
//! MAGIC (8) || owner item id (16) || attachment id (16) || index (u32 BE) || total (u32 BE) || bytes
//! ```
//!
//! The item lists the chunk ids in order with the size and a digest of the whole
//! content (`H("passback/v1/attachment", content)`). Reading checks every chunk's header (owner, attachment, position, count)
//! and the digest, so chunks can't be swapped, reordered, dropped or borrowed from
//! another item. Chunks are only ever deleted after the same check, so an item that
//! names another item's id as a chunk can never get that item deleted.
//!
//! The item and all its chunks are written in one signed commit and one file write:
//! a crash leaves either the old state or the new one, never orphan chunks.

use passback_crypto::keys::{Id, new_id};
use passback_format::file::VaultFile;
use zeroize::Zeroizing;

use crate::{
    Result, Vault, VaultError,
    item::{ATTACHMENT_CHUNK, Attachment, Item},
    items::{Entry, META_ITEM},
};

/// Largest attachment, in bytes. The whole vault file is rewritten on every change,
/// so attachments stay small by design.
pub const MAX_ATTACHMENT: u64 = 25 << 20;
/// Most attachments on one item.
pub const MAX_ATTACHMENTS: usize = 64;

const MAGIC: &[u8; 8] = b"PBATT\0\0\x01";
const HEADER: usize = 8 + 16 + 16 + 4 + 4;

/// True if a record's plaintext is an attachment chunk, not an item.
pub(crate) fn is_chunk(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

fn chunk(owner: &Id, att: &Id, index: u32, total: u32, data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(HEADER + data.len()));
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(owner);
    out.extend_from_slice(att);
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// The content of a chunk record if its header says it is chunk `index` of `total`
/// of attachment `att` of item `owner`.
fn chunk_body<'a>(bytes: &'a [u8], owner: &Id, att: &Id, index: u32, total: u32) -> Option<&'a [u8]> {
    let p = chunk_parts(bytes)?;
    (p.owner == *owner && p.attachment == *att && p.index == index && p.total == total).then_some(p.body)
}

/// A chunk record's plaintext, taken apart. `Debug` never shows the content.
#[derive(PartialEq, Eq)]
pub struct ChunkParts<'a> {
    /// Item it belongs to.
    pub owner: Id,
    /// Attachment it belongs to.
    pub attachment: Id,
    /// Its position.
    pub index: u32,
    /// How many chunks the attachment has.
    pub total: u32,
    /// The content bytes.
    pub body: &'a [u8],
}

impl std::fmt::Debug for ChunkParts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkParts")
            .field("index", &self.index)
            .field("total", &self.total)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// Parse a chunk record's plaintext; `None` if it isn't one.
pub fn chunk_parts(bytes: &[u8]) -> Option<ChunkParts<'_>> {
    let rest = bytes.strip_prefix(MAGIC)?;
    let (owner, rest) = rest.split_first_chunk::<16>()?;
    let (attachment, rest) = rest.split_first_chunk::<16>()?;
    let (i, rest) = rest.split_first_chunk::<4>()?;
    let (t, body) = rest.split_first_chunk::<4>()?;
    Some(ChunkParts {
        owner: *owner,
        attachment: *attachment,
        index: u32::from_be_bytes(*i),
        total: u32::from_be_bytes(*t),
        body,
    })
}

/// The plaintext of a chunk record (for tests and fuzzing).
pub fn chunk_bytes(owner: &Id, attachment: &Id, index: u32, total: u32, body: &[u8]) -> Vec<u8> {
    chunk(owner, attachment, index, total, body).to_vec()
}

/// True if a chunk record's header says it belongs to attachment `att` of item
/// `owner` (whatever its position).
pub(crate) fn owned_by(bytes: &[u8], owner: &Id, att: &Id) -> bool {
    chunk_parts(bytes).is_some_and(|p| p.owner == *owner && p.attachment == *att)
}

/// The chunks content is stored in: full chunks and a last one; an empty file is
/// one empty chunk, so detaching it still erases a record (and nothing can bring
/// back an attachment whose records are gone).
fn pieces(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        vec![data]
    } else {
        data.chunks(ATTACHMENT_CHUNK as usize).collect()
    }
}

fn id_of(hex_id: &str) -> Option<Id> {
    hex::decode(hex_id).ok()?.try_into().ok()
}

fn corrupt() -> VaultError {
    VaultError::AttachmentCorrupt
}

fn digest(data: &[u8]) -> String {
    hex::encode(passback_crypto::hash::sha256_labeled("passback/v1/attachment", &[data]))
}

fn fold(s: &str) -> String {
    s.trim().to_lowercase()
}

/// The content of attachment `att` of item `owner` in a verified vault file, checked
/// against its record (chunk headers, sizes, digest). `None` if a chunk record is
/// missing (erased or never there): the caller decides what that means.
pub(crate) fn read_from(
    file: &VaultFile,
    vault: &Id,
    owner: &Id,
    att: &Attachment,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let att_id = id_of(&att.id).ok_or_else(corrupt)?;
    let total = u32::try_from(att.chunks.len()).map_err(|_| corrupt())?;
    let size = usize::try_from(att.size).map_err(|_| corrupt())?;
    if att.size > MAX_ATTACHMENT {
        return Err(corrupt());
    }
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    for (i, hex_id) in att.chunks.iter().enumerate() {
        let id = id_of(hex_id).ok_or_else(corrupt)?;
        let Some(bytes) = file.get(vault, &id)? else {
            return Ok(None);
        };
        // Chunks are written once; one that was ever rewritten isn't trusted.
        if file.version_count(vault, &id) != 1 {
            return Err(corrupt());
        }
        let body = chunk_body(&bytes, owner, &att_id, i as u32, total).ok_or_else(corrupt)?;
        // Every chunk is full except the last.
        let full = i + 1 < att.chunks.len();
        // Only an empty attachment has an empty chunk (its one chunk).
        if (body.is_empty() && size != 0)
            || (full && body.len() as u64 != ATTACHMENT_CHUNK)
            || out.len() + body.len() > size
        {
            return Err(corrupt());
        }
        out.extend_from_slice(body);
    }
    if out.len() != size || digest(&out) != att.digest {
        return Err(corrupt());
    }
    Ok(Some(out))
}

/// An attachment whose content `read_from` didn't find: `Ok(())` only if its erasure
/// is proven (every chunk it lists is deleted in the signed vault state), else
/// [`VaultError::AttachmentCorrupt`]: some of it is missing, which is damage, not a
/// removal, and must never be skipped silently.
pub(crate) fn proven_erased(file: &VaultFile, vault: &Id, att: &Attachment) -> Result<()> {
    let Some(v) = file.vaults().iter().find(|v| v.id() == vault) else {
        return Err(corrupt());
    };
    let all_deleted = !att.chunks.is_empty()
        && att
            .chunks
            .iter()
            .all(|c| id_of(c).is_some_and(|id| v.state().is_deleted(&id)));
    if all_deleted { Ok(()) } else { Err(corrupt()) }
}

/// The chunk records holding `data` as attachment `att` of item `owner`: (record id,
/// plaintext), with fresh ids from `new_id` (which must never repeat or collide).
pub(crate) fn chunk_records(
    owner: &Id,
    att: &Id,
    data: &[u8],
    mut new_id: impl FnMut() -> Result<Id>,
) -> Result<Vec<(Id, Zeroizing<Vec<u8>>)>> {
    let pieces = pieces(data);
    let total = u32::try_from(pieces.len()).map_err(|_| corrupt())?;
    pieces
        .iter()
        .enumerate()
        .map(|(i, p)| Ok((new_id()?, chunk(owner, att, i as u32, total, p))))
        .collect()
}

/// Labelled digest of attachment content, as recorded in [`Attachment::digest`].
pub(crate) fn content_digest(data: &[u8]) -> String {
    digest(data)
}

/// Find an attachment by id (or unique id prefix) or name (case-insensitive).
pub fn find_attachment<'a>(item: &'a Item, query: &str) -> Result<&'a Attachment> {
    let q = fold(query);
    let by_name: Vec<&Attachment> = item.attachments.iter().filter(|a| fold(&a.name) == q).collect();
    let hits = if by_name.is_empty() && q.len() >= 4 {
        item.attachments.iter().filter(|a| a.id.starts_with(&q)).collect()
    } else {
        by_name
    };
    match hits.as_slice() {
        [one] => Ok(one),
        [] => Err(VaultError::NoSuchItem(format!("{} / attachment {query}", item.title))),
        many => Err(VaultError::Ambiguous(
            many.iter().map(|a| format!("{}  {}", a.id, a.name)).collect(),
        )),
    }
}

impl Vault {
    /// A fresh record id unused in `vault` (and not in `taken`).
    fn unused_id(&self, vault: &Id, taken: &[Id]) -> Result<Id> {
        loop {
            let id = new_id()?;
            if id != META_ITEM && !taken.contains(&id) && self.file.version_count(vault, &id) == 0 {
                return Ok(id);
            }
        }
    }

    /// Attach `data` to the item under `name`. The item and the content are saved
    /// together (one commit, one file write).
    pub fn attach(&mut self, entry: &Entry, name: &str, data: &[u8], now_ms: u64) -> Result<Entry> {
        self.usable()?;
        if data.len() as u64 > MAX_ATTACHMENT {
            return Err(VaultError::Attachment("the file is larger than 25 MiB"));
        }
        if entry.item.attachments.len() >= MAX_ATTACHMENTS {
            return Err(VaultError::Attachment("the item has the most attachments allowed (64)"));
        }
        if entry.item.attachments.iter().any(|a| fold(&a.name) == fold(name)) {
            return Err(VaultError::Attachment(
                "the item already has an attachment with that name",
            ));
        }
        let att = new_id()?;
        let pieces = pieces(data);
        let total = u32::try_from(pieces.len()).map_err(|_| VaultError::Attachment("too many chunks"))?;
        let mut ids = Vec::with_capacity(pieces.len());
        for _ in &pieces {
            let id = self.unused_id(&entry.vault, &ids)?;
            ids.push(id);
        }
        let mut item = entry.item.clone();
        item.attachments.push(Attachment {
            id: hex::encode(att),
            name: name.trim().to_owned(),
            size: data.len() as u64,
            digest: digest(data),
            chunks: ids.iter().map(hex::encode).collect(),
            extra: Default::default(),
        });
        let new_id = hex::encode(att);
        let (item, json) = self.prepare_update_adding(entry, item, Some(&new_id), now_ms)?;
        let bodies: Vec<Zeroizing<Vec<u8>>> = pieces
            .iter()
            .enumerate()
            .map(|(i, p)| chunk(&entry.id, &att, i as u32, total, p))
            .collect();
        let mut puts: Vec<(Id, &[u8])> = vec![(entry.id, &json)];
        puts.extend(ids.iter().copied().zip(bodies.iter().map(|b| b.as_slice())));
        let versions = self.apply_batch(&entry.vault, &puts, &[], now_ms)?;
        Ok(Entry {
            vault: entry.vault,
            id: entry.id,
            version: versions[0],
            item,
        })
    }

    /// The content of an attachment of `entry`, checked against its record.
    pub fn read_attachment(&self, entry: &Entry, att: &Attachment) -> Result<Zeroizing<Vec<u8>>> {
        self.usable()?;
        match read_from(&self.file, &entry.vault, &entry.id, att)? {
            Some(data) => Ok(data),
            // Erased as a whole (removed from the item) is expected; anything
            // missing while some of it remains is corruption.
            None if self.attachment_erased(entry, att) => Err(VaultError::Attachment(
                "the attachment's content was erased (it was removed from the item)",
            )),
            None => Err(corrupt()),
        }
    }

    /// Chunk records listed by `att` (of item `owner`) that are live and whose
    /// sealed header says they belong to it, in any position: what erasing the
    /// attachment must delete, even if the list was reordered. Anything else (another
    /// item's record, another attachment's chunk) is left alone.
    fn live_chunks(&self, vault: &Id, owner: &Id, att: &Attachment) -> Vec<Id> {
        let Some(att_id) = id_of(&att.id) else {
            return vec![];
        };
        let mut out = Vec::new();
        for hex_id in &att.chunks {
            let Some(id) = id_of(hex_id) else { continue };
            if self.ever_owned(vault, &id, owner, &att_id) && !out.contains(&id) {
                out.push(id);
            }
        }
        out
    }

    /// True if record `id` is live and any of its versions was a chunk of attachment
    /// `att` of item `owner`: deleting it then erases all of them. Judging only the
    /// latest version would let a rewritten header keep old content from erasure.
    fn ever_owned(&self, vault: &Id, id: &Id, owner: &Id, att: &Id) -> bool {
        let live = self
            .state(vault)
            .is_some_and(|s| s.item(id).is_some() && !s.is_deleted(id));
        live && self.file.history(vault, id).iter().any(
            |info| matches!(self.file.get_version(vault, id, info.version), Ok(Some(b)) if owned_by(&b, owner, att)),
        )
    }

    /// Live chunks of attachment `att_id` as listed by any readable version of the
    /// item (a later version may list them differently).
    /// Also counted: entries in any version that share a chunk id with `att`, so an
    /// attachment whose id was changed in a later version still finds the chunks
    /// sealed under its earlier id.
    pub(crate) fn chunks_of_attachment(&self, vault: &Id, owner: &Id, att: &Attachment) -> Vec<Id> {
        let mut out: Vec<Id> = Vec::new();
        for info in self.file.history(vault, owner) {
            if let Ok(Some(item)) = self.decode(vault, owner, info.version) {
                let related = |a: &&Attachment| a.id == att.id || a.chunks.iter().any(|c| att.chunks.contains(c));
                for att in item.attachments.iter().filter(related) {
                    for id in self.live_chunks(vault, owner, att) {
                        if !out.contains(&id) {
                            out.push(id);
                        }
                    }
                }
            }
        }
        out
    }

    /// Remove an attachment from the item; its content is erased from the vault file
    /// in the same write. Earlier versions of the item still list it, but its content
    /// is gone.
    pub fn detach(&mut self, entry: &Entry, query: &str, now_ms: u64) -> Result<Entry> {
        let att = find_attachment(&entry.item, query)?.clone();
        let mut item = entry.item.clone();
        item.attachments.retain(|a| a.id != att.id);
        let (item, json) = self.prepare_update(entry, item, now_ms)?;
        // Never a chunk whose sealed header says it belongs to another attachment the
        // item keeps, whatever this attachment's list claims.
        let keep: Vec<Id> = item.attachments.iter().filter_map(|a| id_of(&a.id)).collect();
        let gone = self.chunks_for_erasure(&entry.vault, &entry.id, &att, &keep);
        let versions = self.apply_batch(&entry.vault, &[(entry.id, &json)], &gone, now_ms)?;
        Ok(Entry {
            vault: entry.vault,
            id: entry.id,
            version: versions[0],
            item,
        })
    }

    /// Every live record in `vault` that is (or ever was, in any version) a chunk of
    /// item `owner`, with the attachment ids its versions' headers name. Found by the
    /// sealed headers of all records, not by what the item lists, so nothing the item
    /// owns is missed whatever its lists say.
    fn owned_chunks(&self, vault: &Id, owner: &Id) -> Vec<(Id, Vec<Id>)> {
        let Some(state) = self.state(vault) else {
            return vec![];
        };
        let mut out = Vec::new();
        for (id, _) in state.items() {
            if *id == META_ITEM || state.is_deleted(id) || id == owner {
                continue;
            }
            let mut atts: Vec<Id> = Vec::new();
            for info in self.file.history(vault, id) {
                if let Ok(Some(bytes)) = self.file.get_version(vault, id, info.version)
                    && let Some(p) = chunk_parts(&bytes)
                    && p.owner == *owner
                    && !atts.contains(&p.attachment)
                {
                    atts.push(p.attachment);
                }
            }
            if !atts.is_empty() {
                out.push((*id, atts));
            }
        }
        out
    }

    /// Every id attachment `att` has had: its own, and those of entries in any version
    /// of the item sharing its id or a chunk id with it.
    fn alias_ids(&self, vault: &Id, owner: &Id, att: &Attachment) -> Vec<Id> {
        let mut out: Vec<Id> = id_of(&att.id).into_iter().collect();
        for info in self.file.history(vault, owner) {
            if let Ok(Some(item)) = self.decode(vault, owner, info.version) {
                for a in &item.attachments {
                    if (a.id == att.id || a.chunks.iter().any(|c| att.chunks.contains(c)))
                        && let Some(id) = id_of(&a.id)
                        && !out.contains(&id)
                    {
                        out.push(id);
                    }
                }
            }
        }
        out
    }

    /// Every live chunk of attachment `att`: listed for it in any version, or sealed
    /// under any id it has had (even if no version lists the record). `keep` ids are
    /// other attachments the item keeps: a record whose header names one of them is
    /// never included.
    fn chunks_for_erasure(&self, vault: &Id, owner: &Id, att: &Attachment, keep: &[Id]) -> Vec<Id> {
        let aliases = self.alias_ids(vault, owner, att);
        let owned = self.owned_chunks(vault, owner);
        let mut out = self.chunks_of_attachment(vault, owner, att);
        for (id, atts) in &owned {
            if atts.iter().any(|a| aliases.contains(a)) && !out.contains(id) {
                out.push(*id);
            }
        }
        out.retain(|c| {
            owned
                .iter()
                .find(|(id, _)| id == c)
                .is_none_or(|(_, atts)| !atts.iter().any(|a| keep.contains(a)))
        });
        out
    }

    /// Every chunk the item owns, for purging them with it.
    /// Every live chunk record of `vault` by the item its sealed header names (any
    /// version): one pass over the vault, for callers that delete many items.
    pub(crate) fn chunk_owner_index(&self, vault: &Id) -> std::collections::HashMap<Id, Vec<Id>> {
        owner_index(&self.file, vault)
    }

    pub(crate) fn chunks_of_item(&self, vault: &Id, owner: &Id) -> Vec<Id> {
        self.owned_chunks(vault, owner).into_iter().map(|(id, _)| id).collect()
    }
}

/// Every live chunk record of `vault` in `file`, by the item its sealed header names
/// (in any version of the record): one pass over the vault.
pub(crate) fn owner_index(file: &VaultFile, vault: &Id) -> std::collections::HashMap<Id, Vec<Id>> {
    let mut out: std::collections::HashMap<Id, Vec<Id>> = std::collections::HashMap::new();
    let Some(v) = file.vaults().iter().find(|v| v.id() == vault) else {
        return out;
    };
    let state = v.state();
    for (id, _) in state.items() {
        if *id == META_ITEM || state.is_deleted(id) {
            continue;
        }
        let versions = file.item_versions(vault, id);
        let mut owners: Vec<Id> = Vec::new();
        for v in versions.versions() {
            if let Ok(Some(bytes)) = versions.open(v)
                && let Some(p) = chunk_parts(&bytes)
                && !owners.contains(&p.owner)
            {
                owners.push(p.owner);
            }
        }
        for o in owners {
            if o != *id {
                out.entry(o).or_default().push(*id);
            }
        }
    }
    out
}

impl Vault {
    /// Whether an attachment's content is all still stored (not erased).
    pub fn attachment_present(&self, entry: &Entry, att: &Attachment) -> bool {
        self.live_chunks(&entry.vault, &entry.id, att).len() == att.chunks.len()
    }

    /// Whether an attachment's content was erased: no live record anywhere in the
    /// item's history is a chunk of it (by its sealed header). Missing, foreign or
    /// reshuffled chunk ids while some of its chunks still exist are not "erased":
    /// that is corruption, reading says so, and nothing that would destroy the
    /// remaining chunks proceeds.
    ///
    /// Erasure must be proven, not inferred from nothing matching: every chunk id the
    /// entry lists must be deleted in the signed vault state (what detach and purge
    /// leave), and no live chunk of it may remain anywhere in the item's history.
    pub(crate) fn attachment_erased(&self, entry: &Entry, att: &Attachment) -> bool {
        let Some(state) = self.state(&entry.vault) else {
            return false;
        };
        !att.chunks.is_empty()
            && att
                .chunks
                .iter()
                .all(|c| id_of(c).is_some_and(|id| state.is_deleted(&id)))
            && self.chunks_for_erasure(&entry.vault, &entry.id, att, &[]).is_empty()
    }

    /// Move an item to another vault: written there (with its attachments) and purged
    /// here in one file write, so it is in exactly one vault whatever happens. Its
    /// history stays behind and is erased with it. The item keeps its id (so
    /// references to it still work) unless the target vault used that id before;
    /// the returned flag says whether it was kept.
    pub fn move_item(&mut self, entry: &Entry, to: &Id, now_ms: u64) -> Result<(Entry, bool)> {
        self.usable()?;
        if *to == entry.vault {
            return Err(VaultError::State("the item is already in that vault"));
        }
        if !self.live_vault_ids()?.contains(to) {
            return Err(VaultError::NoSuchVault);
        }
        let current = self.state(&entry.vault).and_then(|s| s.item(&entry.id)).map(|(v, _)| v);
        if current != Some(entry.version) {
            return Err(VaultError::Conflict);
        }
        let kept = self.file.history(to, &entry.id).is_empty() && entry.id != META_ITEM;
        let new = if kept { entry.id } else { self.unused_id(to, &[])? };
        let mut item = entry.item.clone();
        item.updated = now_ms.max(item.updated);
        let mut taken = vec![new];
        let mut bodies: Vec<(Id, Zeroizing<Vec<u8>>)> = Vec::new();
        let mut moved = Vec::new();
        let mut copied: Vec<Id> = Vec::new();
        for att in &entry.item.attachments {
            if self.attachment_erased(entry, att) {
                continue; // erased content isn't carried over
            }
            // Anything else must read back intact, or nothing is moved.
            let data = self.read_attachment(entry, att)?;
            copied.extend(att.chunks.iter().filter_map(|c| id_of(c)));
            let att_id = id_of(&att.id).ok_or_else(corrupt)?;
            let pieces = pieces(&data);
            let total = u32::try_from(pieces.len()).map_err(|_| corrupt())?;
            let mut a = att.clone();
            a.chunks.clear();
            for (i, p) in pieces.iter().enumerate() {
                let id = self.unused_id(to, &taken)?;
                taken.push(id);
                bodies.push((id, chunk(&new, &att_id, i as u32, total, p)));
                a.chunks.push(hex::encode(id));
            }
            moved.push(a);
        }
        item.attachments = moved;
        self.raise_hotp(&mut item)?;
        let json = item.to_json()?;
        let mut puts: Vec<(Id, &[u8])> = vec![(new, &json)];
        puts.extend(bodies.iter().map(|(id, b)| (*id, b.as_slice())));
        // The source is purged with every chunk the item owns; each must have been
        // copied. Content only earlier versions list would be lost silently: refuse.
        let owned = self.chunks_of_item(&entry.vault, &entry.id);
        if owned.iter().any(|c| !copied.contains(c)) {
            return Err(VaultError::Attachment(
                "earlier versions of the item hold attachment content its current version doesn't list; \
                 restore that version and detach it, or purge the item, before moving it",
            ));
        }
        let mut gone = vec![entry.id];
        gone.extend(owned);
        // Both vaults change in one file write: never a copy in both, never none.
        let versions = self.apply_batches(&[(*to, &puts, &[]), (entry.vault, &[], &gone)], now_ms)?;
        let versions = &versions[0];
        Ok((
            Entry {
                vault: *to,
                id: new,
                version: versions[0],
                item,
            },
            kept,
        ))
    }
}

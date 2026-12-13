//! Merge another copy of this vault file (R142): changes made on two devices before
//! they synced, e.g. a sync tool's "conflicted copy".
//!
//! The two copies share a commit history up to the point they forked (the longest
//! common prefix of each vault's signed commit chain). Every item the other copy
//! changed after the fork is merged into this one, item by item, as new commits on
//! this copy's own chain (no history is rewritten, so rollback checkpoints stay
//! valid):
//!
//! - changed only there: taken as is;
//! - changed on both: three-way merge against the version at the fork. Changes to
//!   different fields (and sections, URLs, tags, attachments) are all kept; when
//!   both changed the same thing, the side with the newer `updated` time wins, the
//!   other side's whole item is kept as a version in history, and the item gets the
//!   tag `merge-conflict`;
//! - deleted there, unchanged here: deleted; deleted there but edited here: the edit
//!   is kept and flagged; deleted here but edited there: the edit comes back as a new
//!   item, flagged;
//! - new there: added (same id when free). Vaults created there are added too.
//!
//! HOTP counters never go down: conflicting counter entries take the larger value,
//! and every merged item's counters are raised as on any save. Everything is written
//! in one file write, or nothing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use passback_crypto::keys::{Id, new_id};
use passback_format::{FormatError, file::VaultFile};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    Result, Vault, VaultError,
    attachments::{chunk_records, read_from},
    item::{Attachment, Field, FieldKind, HOTP_COUNTERS, Item, ItemType, ItemUrl, MERGE_HEADS, Section},
    items::META_ITEM,
};

/// Tag put on an item whose edits conflicted.
pub const CONFLICT_TAG: &str = "merge-conflict";

/// What a merge did.
#[derive(Debug, Default)]
pub struct MergeReport {
    /// Items added from the other copy.
    pub added: Vec<Id>,
    /// Items taken from the other copy (changed only there).
    pub updated: Vec<Id>,
    /// Items changed on both, merged without conflict.
    pub merged: Vec<Id>,
    /// Items with conflicting edits (newer side kept, other side in history).
    pub conflicts: Vec<Id>,
    /// Items deleted because the other copy deleted them.
    pub deleted: Vec<Id>,
    /// Vaults added from the other copy.
    pub vaults_added: usize,
}

impl MergeReport {
    /// True if nothing changed.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.updated.is_empty()
            && self.merged.is_empty()
            && self.conflicts.is_empty()
            && self.deleted.is_empty()
            && self.vaults_added == 0
    }
}

/// Three-way choice: whichever side changed; if both changed differently, `None`.
fn three<T: PartialEq + Clone>(b: &T, o: &T, t: &T) -> Option<T> {
    if o == t || t == b {
        Some(o.clone())
    } else if o == b {
        Some(t.clone())
    } else {
        None
    }
}

/// Merge keyed lists (fields, sections, URLs, attachments): each key merged on its
/// own; ours' order, then keys only theirs has, in their order.
fn merge_keyed<T: PartialEq + Clone>(
    base: &[T],
    ours: &[T],
    theirs: &[T],
    key: impl Fn(&T) -> String,
    ours_newer: bool,
    resolve: &dyn Fn(&T, &T) -> Option<T>,
    conflict: &mut bool,
) -> Vec<T> {
    // Indexed once: linear in the number of entries, however many there are.
    let index = |l: &[T]| -> std::collections::HashMap<String, T> {
        let mut m = std::collections::HashMap::with_capacity(l.len());
        for x in l {
            m.entry(key(x)).or_insert_with(|| x.clone());
        }
        m
    };
    let (bi, oi, ti) = (index(base), index(ours), index(theirs));
    let mut keys: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for x in ours.iter().chain(theirs).chain(base) {
        let k = key(x);
        if seen.insert(k.clone()) {
            keys.push(k);
        }
    }
    let mut out = Vec::new();
    for k in keys {
        let (b, o, t) = (bi.get(&k).cloned(), oi.get(&k).cloned(), ti.get(&k).cloned());
        let chosen = match three(&b, &o, &t) {
            Some(c) => c,
            None => match (&o, &t) {
                (Some(o), Some(t)) if resolve(o, t).is_some() => resolve(o, t),
                _ => {
                    *conflict = true;
                    if ours_newer { o } else { t }
                }
            },
        };
        out.extend(chosen);
    }
    out
}

/// Three-way merge of one item. Returns the merged item and whether any change
/// conflicted (both sides changed the same thing differently).
pub fn merge_items(base: Option<&Item>, ours: &Item, theirs: &Item) -> (Item, bool) {
    let empty = Item::new(ours.kind.clone(), &ours.title, 0);
    let b = base.unwrap_or(&empty);
    let ours_newer = ours.updated >= theirs.updated;
    let mut conflict = false;
    macro_rules! scalar {
        ($f:ident) => {{
            match three(&b.$f, &ours.$f, &theirs.$f) {
                Some(v) => v,
                None => {
                    conflict = true;
                    if ours_newer { ours.$f.clone() } else { theirs.$f.clone() }
                }
            }
        }};
    }
    let mut out = ours.clone();
    out.kind = scalar!(kind);
    out.title = scalar!(title);
    out.folder = scalar!(folder);
    out.favorite = scalar!(favorite);
    out.notes = scalar!(notes);
    out.expires = scalar!(expires);
    out.trashed_at = scalar!(trashed_at);
    out.archived = scalar!(archived);
    out.reprompt = scalar!(reprompt);
    out.extra = scalar!(extra);
    // Sets: each member kept or dropped on its own (a boolean three-way never conflicts).
    // Hash sets for membership: linear however many members.
    let set = |bl: &[String], ol: &[String], tl: &[String]| -> Vec<String> {
        let (bs, os, ts): (HashSet<&String>, HashSet<&String>, HashSet<&String>) =
            (bl.iter().collect(), ol.iter().collect(), tl.iter().collect());
        let mut seen: HashSet<&String> = HashSet::new();
        ol.iter()
            .chain(tl)
            .chain(bl)
            .filter(|x| seen.insert(*x))
            .filter(|x| {
                let (bb, oo, tt) = (bs.contains(x), os.contains(x), ts.contains(x));
                three(&bb, &oo, &tt).unwrap_or(oo)
            })
            .cloned()
            .collect()
    };
    out.tags = set(&b.tags, &ours.tags, &theirs.tags);
    out.exclude = set(&b.exclude, &ours.exclude, &theirs.exclude);
    out.links = set(&b.links, &ours.links, &theirs.links);
    // HOTP counter records: a counter that differs takes the larger value.
    let counters = matches!(&ours.kind, ItemType::Other(t) if t == HOTP_COUNTERS);
    let max_counter = move |o: &Field, t: &Field| -> Option<Field> {
        if !counters || o.label != t.label {
            return None;
        }
        let (x, y) = (o.value.parse::<u64>().ok()?, t.value.parse::<u64>().ok()?);
        Some(if x >= y { o.clone() } else { t.clone() })
    };
    out.fields = merge_keyed(
        &b.fields,
        &ours.fields,
        &theirs.fields,
        |f: &Field| f.id.clone(),
        ours_newer,
        &max_counter,
        &mut conflict,
    );
    out.sections = merge_keyed(
        &b.sections,
        &ours.sections,
        &theirs.sections,
        |s: &Section| s.id.clone(),
        ours_newer,
        &|_, _| None,
        &mut conflict,
    );
    out.urls = merge_keyed(
        &b.urls,
        &ours.urls,
        &theirs.urls,
        |u: &ItemUrl| u.url.clone(),
        ours_newer,
        &|_, _| None,
        &mut conflict,
    );
    // Attachments by identity and content (id, name, size, digest): chunk ids differ
    // between copies after re-chunking without the attachment changing. The chosen
    // entry then takes the chunk list of ours if we hold it, else theirs.
    let strip = |l: &[Attachment]| -> Vec<Attachment> {
        l.iter()
            .cloned()
            .map(|mut a| {
                a.chunks.clear();
                a
            })
            .collect()
    };
    // (id, digest) → chunk list, ours first: indexed once.
    let mut chunk_lists: HashMap<(&str, &str), &[String]> = HashMap::new();
    for x in ours.attachments.iter().chain(&theirs.attachments) {
        chunk_lists
            .entry((x.id.as_str(), x.digest.as_str()))
            .or_insert(x.chunks.as_slice());
    }
    out.attachments = merge_keyed(
        &strip(&b.attachments),
        &strip(&ours.attachments),
        &strip(&theirs.attachments),
        |a: &Attachment| a.id.clone(),
        ours_newer,
        &|_, _| None,
        &mut conflict,
    )
    .into_iter()
    .map(|mut a| {
        a.chunks = chunk_lists
            .get(&(a.id.as_str(), a.digest.as_str()))
            .map(|c| c.to_vec())
            .unwrap_or_default();
        a
    })
    .collect();
    // A field must never name a section the merge dropped.
    let sections: BTreeSet<&str> = out.sections.iter().map(|s| s.id.as_str()).collect();
    let missing: Vec<usize> = out
        .fields
        .iter()
        .enumerate()
        .filter(|(_, f)| f.section.as_deref().is_some_and(|s| !sections.contains(s)))
        .map(|(i, _)| i)
        .collect();
    for i in missing {
        out.fields[i].section = None;
    }
    out.created = ours.created.min(theirs.created);
    out.updated = ours.updated.max(theirs.updated);
    (out, conflict)
}

/// A vault's planned changes, owned: (vault, kept losing versions, puts, deletions).
type OwnedChanges = (
    Id,
    Vec<(Id, Zeroizing<Vec<u8>>)>,
    Vec<(Id, Zeroizing<Vec<u8>>)>,
    Vec<Id>,
);
/// The same, borrowed for `apply_batches`.
type BorrowedChanges<'a> = (Id, Vec<(Id, &'a [u8])>, Vec<(Id, &'a [u8])>, &'a [Id]);

/// One commit's worth of changes to a vault, as `apply_batches` takes them.
pub(crate) type BatchRef<'a> = (Id, &'a [(Id, &'a [u8])], &'a [Id]);

/// Puts, then deletions, cut into commits of at most `MAX_CHANGES` changes.
pub(crate) fn split<'a>(vault: Id, puts: &'a [(Id, &'a [u8])], deletes: &'a [Id]) -> Vec<BatchRef<'a>> {
    let max = passback_format::commit::MAX_CHANGES;
    let total = puts.len() + deletes.len();
    (0..total.div_ceil(max))
        .map(|k| {
            let (from, to) = (k * max, ((k + 1) * max).min(total));
            let p = &puts[from.min(puts.len())..to.min(puts.len())];
            let d = &deletes[from.saturating_sub(puts.len())..to.saturating_sub(puts.len())];
            (vault, p, d)
        })
        .collect()
}

fn flag(item: &mut Item) {
    if !item.tags.iter().any(|t| t == CONFLICT_TAG) {
        item.tags.push(CONFLICT_TAG.to_owned());
    }
}

/// Changes planned for one vault: puts in order (an item may appear in `first` and
/// `puts`: a kept losing version, then the merged one), deletions, the vault's new
/// metadata, ids of theirs given another id here, and whether the other copy had
/// commits past the base (then its head is recorded, even if nothing else changed).
#[derive(Default)]
struct Plan {
    first: Vec<(Id, Zeroizing<Vec<u8>>)>,
    puts: Vec<(Id, Zeroizing<Vec<u8>>)>,
    deletes: Vec<Id>,
    meta: Option<Value>,
    mapped: Vec<(Id, Id)>,
    /// Items here now ahead of the other copy (it lacks their changes) / no longer.
    ahead: Vec<Id>,
    not_ahead: Vec<Id>,
    consumed: bool,
    /// Mark of the other copy's head when it was found equal (see [`Base::branch`]).
    branch: Option<String>,
    /// The other copy's last commit in this vault (its mark) when `consumed`.
    head: Option<String>,
}

impl Plan {
    fn writes(&self) -> bool {
        self.consumed
            || !self.first.is_empty()
            || !self.puts.is_empty()
            || !self.deletes.is_empty()
            || self.meta.is_some()
    }
}

fn decode(bytes: Option<Zeroizing<Vec<u8>>>) -> Result<Option<Item>> {
    match bytes {
        Some(b) if crate::attachments::is_chunk(&b) => Ok(None),
        Some(b) => Ok(Some(Item::from_json(&b)?)),
        None => Ok(None),
    }
}

/// An item as compared for "unchanged": the conflict tag and attachment chunk ids
/// (renumbered when copied) left out; attachments still count by id, name, size and
/// content digest.
fn essence(item: &Item) -> Item {
    let mut i = item.clone();
    for a in &mut i.attachments {
        a.chunks.clear();
    }
    i.tags.retain(|t| t != CONFLICT_TAG);
    i
}

/// Heads kept per vault in its merge record.
const MAX_HEADS: usize = 256;

/// A vault's merge record (an internal item of type [`MERGE_HEADS`]): for each
/// merge that took in commits of another copy, that copy's last commit (its mark)
/// and this copy's commit count right after the merge; and the ids of the other
/// copy's items that came in under another id here.
#[derive(Default)]
struct MergeRecord {
    entry: Option<crate::items::Entry>,
    /// Other records of the vault (one came with a vault taken over whole): combined
    /// into this one, and deleted when it is next written.
    others: Vec<Id>,
    heads: Vec<(String, usize)>,
    /// Their id → our id, with its revision: when two vaults' records map one id, the
    /// highest revision wins.
    map: BTreeMap<Id, (Id, u64)>,
    /// Items here with changes the other copy hasn't got (merged content that differs
    /// from its own): changed here, whatever the base says.
    /// Value: marks of commits of other copies whose content the merge found equal to
    /// ours. A copy has our changes if its chain contains one of those commits.
    ahead: BTreeMap<Id, BTreeSet<String>>,
}

impl MergeRecord {
    fn field<'a>(item: &'a Item, label: &str) -> &'a str {
        item.fields
            .iter()
            .find(|f| f.label == label)
            .map_or("", |f| f.value.as_str())
    }

    fn parse(entry: Option<crate::items::Entry>) -> Self {
        let Some(e) = entry else { return Self::default() };
        let heads = Self::field(&e.item, "heads")
            .lines()
            .filter_map(|l| {
                let (mark, seq) = l.split_once(' ')?;
                Some((mark.to_owned(), seq.parse().ok()?))
            })
            .collect();
        let map = Self::field(&e.item, "map")
            .lines()
            .filter_map(|l| {
                let mut parts = l.split(' ');
                let (a, b) = (hex_id(parts.next()?)?, hex_id(parts.next()?)?);
                let at = parts.next().and_then(|t| t.parse().ok()).unwrap_or(0);
                Some((a, (b, at)))
            })
            .collect();
        // `<item> [<copy>,<copy>...]`: an item with changes here, and the copies (by
        // the device that wrote their latest commit) known to have them.
        let ahead = Self::field(&e.item, "ahead")
            .lines()
            .filter_map(|l| {
                let (item, synced) = l.split_once(' ').unwrap_or((l, ""));
                Some((
                    hex_id(item)?,
                    synced.split(',').filter(|m| !m.is_empty()).map(str::to_owned).collect(),
                ))
            })
            .collect();
        Self {
            entry: Some(e),
            others: vec![],
            heads,
            map,
            ahead,
        }
    }

    fn to_item(&self, now_ms: u64) -> Result<Item> {
        let mut item = match &self.entry {
            Some(e) => e.item.clone(),
            None => Item::new(ItemType::Other(MERGE_HEADS.into()), MERGE_HEADS, now_ms),
        };
        item.fields.clear();
        let heads: Vec<String> = self.heads.iter().map(|(m, s)| format!("{m} {s}")).collect();
        let map: Vec<String> = self
            .map
            .iter()
            .map(|(a, (b, at))| format!("{} {} {at}", hex::encode(a), hex::encode(b)))
            .collect();
        item.push_field(
            "heads",
            Zeroizing::new(heads.join("\n")),
            FieldKind::Text,
            Default::default(),
        )?;
        item.push_field(
            "map",
            Zeroizing::new(map.join("\n")),
            FieldKind::Text,
            Default::default(),
        )?;
        let ahead: Vec<String> = self
            .ahead
            .iter()
            .map(|(item, synced)| {
                let s: Vec<String> = synced.iter().cloned().collect();
                format!("{} {}", hex::encode(item), s.join(","))
            })
            .collect();
        item.push_field(
            "ahead",
            Zeroizing::new(ahead.join("\n")),
            FieldKind::Text,
            Default::default(),
        )?;
        item.updated = now_ms.max(item.updated);
        Ok(item)
    }
}

/// Where a vault's merge starts. `at`: the other copy's commits already taken in
/// (the common fork, or one past the last commit an earlier merge recorded).
/// `ours`: this copy's commits that count as the base; an item a later commit here
/// touched has changed here since. Counting from this copy's own commits means a
/// purge on the other copy (which erases its old versions) can't hide what the base was.
struct Base {
    at: usize,
    ours: usize,
    /// Each item's version in the other copy at `at`, indexed once.
    versions: HashMap<Id, u64>,
    /// The other copy, as the marks of every commit in its chain for this vault: it
    /// has whatever an acknowledged commit had (ancestry, not device identity).
    branch: HashSet<String>,
}

/// A commit's mark in a merge record: sequence and a digest of its signature.
fn commit_mark(c: &passback_format::commit::Commit) -> String {
    format!(
        "{}:{}",
        c.seq,
        hex::encode(&passback_crypto::hash::sha256(&c.signature)[..16])
    )
}

/// Items changed by the commits from `from` on.
fn changed_since(commits: &[passback_format::commit::Commit], from: usize) -> BTreeSet<Id> {
    commits[from.min(commits.len())..]
        .iter()
        .flat_map(|c| c.changes.iter().map(|ch| ch.item_id))
        .collect()
}

/// The version of `id` after the first `at` commits.
fn version_at(commits: &[passback_format::commit::Commit], at: usize, id: &Id) -> Option<u64> {
    commits[..at.min(commits.len())]
        .iter()
        .flat_map(|c| c.changes.iter())
        .filter(|ch| ch.item_id == *id)
        .map(|ch| ch.version)
        .max()
}

/// The other copy's item as it was at the base (for the field-by-field merge);
/// `None` if it didn't exist then or that version was erased there since.
fn base_item(theirs: &VaultFile, vid: &Id, id: &Id, base: &Base) -> Result<Option<Item>> {
    match base.versions.get(id) {
        Some(v) => Ok(decode(theirs.get_version(vid, id, *v)?).ok().flatten()),
        None => Ok(None),
    }
}

/// `value` with references to items of theirs that are another id here pointed at
/// that id; `None` if nothing changes.
fn remap_refs(value: &str, map: &HashMap<Id, Id>) -> Option<String> {
    if map.is_empty() || !crate::refs::has_refs(value) {
        return None;
    }
    let mut out = String::with_capacity(value.len());
    let mut changed = false;
    for t in crate::refs::tokens(value) {
        match t {
            crate::refs::Token::Ref(id, field, _) if map.contains_key(&id) => {
                out.push_str(&crate::refs::reference(&map[&id], field));
                changed = true;
            }
            crate::refs::Token::Ref(_, _, text) | crate::refs::Token::Text(text) => out.push_str(text),
        }
    }
    changed.then_some(out)
}

/// In a merged item, re-point the references of every text taken from the other
/// copy (equal to theirs, different from ours) through `map`; texts kept from this
/// copy keep their targets.
fn take_refs_from_theirs(merged: &mut Item, ours: &Item, theirs: &Item, raw: &Item, map: &HashMap<Id, Id>) {
    // `theirs` is the other copy's item in the comparison namespace, `raw` the same
    // item as stored there: taken texts are re-made from `raw` through `map`.
    let full = |v: &str| remap_refs(v, map).unwrap_or_else(|| v.to_owned());
    let (o_f, t_f): (HashMap<&str, &str>, HashMap<&str, &str>) = (
        ours.fields.iter().map(|f| (f.id.as_str(), f.value.as_str())).collect(),
        theirs
            .fields
            .iter()
            .map(|f| (f.id.as_str(), f.value.as_str()))
            .collect(),
    );
    let raw_f: HashMap<&str, &str> = raw.fields.iter().map(|f| (f.id.as_str(), f.value.as_str())).collect();
    for f in &mut merged.fields {
        let v = f.value.as_str();
        if t_f.get(f.id.as_str()) == Some(&v)
            && o_f.get(f.id.as_str()) != Some(&v)
            && let Some(r) = raw_f.get(f.id.as_str())
        {
            f.value = Zeroizing::new(full(r));
        }
    }
    if merged.notes == theirs.notes
        && merged.notes != ours.notes
        && let Some(n) = raw.notes.as_deref()
    {
        merged.notes = Some(Zeroizing::new(full(n)));
    }
    if merged.title == theirs.title && merged.title != ours.title {
        merged.title = full(&raw.title);
    }
    let ours_urls: HashSet<&str> = ours.urls.iter().map(|u| u.url.as_str()).collect();
    let t_urls: HashMap<&str, usize> = theirs
        .urls
        .iter()
        .enumerate()
        .map(|(i, u)| (u.url.as_str(), i))
        .collect();
    for u in &mut merged.urls {
        if !ours_urls.contains(u.url.as_str())
            && let Some(&i) = t_urls.get(u.url.as_str())
            && let Some(r) = raw.urls.get(i)
        {
            u.url = full(&r.url);
        }
    }
}

/// Point an item's references at ids of theirs that are another id here.
fn remap_item(item: &mut Item, map: &HashMap<Id, Id>) {
    // Every text the resolver expands, not only field values.
    crate::transfer::remap_all(item, &|v| remap_refs(v, map));
}

/// True if this copy changed item `oid` since the base: touched by a commit here
/// since then, still ahead of the other copy from an earlier merge, or different from
/// the base content (both in one id namespace).
fn changed_here(
    ours_changed: &BTreeSet<Id>,
    rec: &MergeRecord,
    branch: &HashSet<String>,
    oid: &Id,
    o: Option<&Item>,
    b: Option<&Item>,
) -> bool {
    ours_changed.contains(oid)
        || rec
            .ahead
            .get(oid)
            .is_some_and(|acks| acks.iter().all(|m| !branch.contains(m)))
        || matches!((o, b), (Some(o), Some(b)) if essence(o) != essence(b))
}

/// What every vault's plan needs to know about ids: ids this merge gives items of
/// theirs in this vault, every id of theirs that is another id here (all vaults),
/// and items this vault loses (moved away there).
struct Ids<'a> {
    hotp: &'a crate::items::HotpContext,
    /// Old ids here replaced by this merge (gone here, their item came back anew).
    replaced: &'a HashSet<Id>,
    assigned: &'a HashMap<Id, Id>,
    map: &'a HashMap<Id, Id>,
    prior: &'a HashMap<Id, Id>,
    /// What references already here follow (only ids whose item is gone here).
    local: &'a HashMap<Id, Id>,
    leaving: &'a HashSet<Id>,
}

/// An item deleted there that an earlier merge mapped onto an id (`prior`) whose own
/// item is still live on the other copy: that deletion is about another item (the
/// mapping is stale after reciprocal merges), so it neither deletes nor claims the id.
fn stale_tombstone(theirs: &VaultFile, vid: &Id, prior: &HashMap<Id, Id>, id: &Id) -> bool {
    let tv = theirs.vaults().iter().find(|v| v.id() == vid);
    let Some(oid) = prior.get(id) else {
        return false;
    };
    oid != id
        && tv.is_some_and(|tv| tv.state().is_deleted(id))
        && !prior.contains_key(oid)
        && theirs
            .vaults()
            .iter()
            .any(|v| v.state().item(oid).is_some() && !v.state().is_deleted(oid))
}

fn is_counters(i: &Item) -> bool {
    matches!(&i.kind, ItemType::Other(t) if t == HOTP_COUNTERS)
}

/// Two used-counter records as one: every seed of either, the higher counter.
fn merge_counters(ours: &Item, theirs: &Item) -> Item {
    let mut out = ours.clone();
    // Indexed by seed (label) and field id: linear however many entries.
    let mut by_label: HashMap<String, usize> = out
        .fields
        .iter()
        .enumerate()
        .map(|(i, f)| (f.label.clone(), i))
        .collect();
    let mut ids: HashSet<String> = out.fields.iter().map(|f| f.id.clone()).collect();
    for t in &theirs.fields {
        if let Some(&i) = by_label.get(&t.label) {
            if let (Ok(a), Ok(b)) = (out.fields[i].value.parse::<u64>(), t.value.parse::<u64>())
                && b > a
            {
                out.fields[i].value = t.value.clone();
            }
            continue;
        }
        let mut f = t.clone();
        // Same field id, another seed: kept under a fresh id (never dropped).
        let mut n = out.fields.len();
        while ids.contains(&f.id) {
            f.id = format!("{}-{n}", t.id);
            n += 1;
        }
        ids.insert(f.id.clone());
        by_label.insert(f.label.clone(), out.fields.len());
        out.fields.push(f);
    }
    out.updated = ours.updated.max(theirs.updated);
    out
}

/// Every mapping followed to its end, in one pass (each id's end is remembered, so
/// long chains cost linear time). Ids on a cycle (never produced by merges, but a
/// record is data) are left unmapped.
fn resolve_chains(direct: &HashMap<Id, Id>) -> HashMap<Id, Id> {
    let mut end: HashMap<Id, Option<Id>> = HashMap::new();
    for start in direct.keys() {
        if end.contains_key(start) {
            continue;
        }
        let mut path: Vec<Id> = Vec::new();
        let mut on_path: HashSet<Id> = HashSet::new();
        let mut at = *start;
        let result = loop {
            if let Some(known) = end.get(&at) {
                break *known;
            }
            if !on_path.insert(at) {
                break None; // a cycle
            }
            path.push(at);
            match direct.get(&at) {
                Some(next) if *next != at => at = *next,
                _ => break Some(at),
            }
        };
        for p in path {
            end.insert(p, result);
        }
    }
    direct
        .keys()
        .filter_map(|k| match end.get(k).copied().flatten() {
            Some(e) if e != *k => Some((*k, e)),
            _ => None,
        })
        .collect()
}

/// A new item id, never used in this vault.
fn fresh(taken: &mut HashSet<Id>) -> Result<Id> {
    loop {
        let n = new_id()?;
        if n != META_ITEM && taken.insert(n) {
            return Ok(n);
        }
    }
}

fn hex_id(s: &str) -> Option<Id> {
    hex::decode(s).ok()?.try_into().ok()
}

fn is_deleted_meta(m: &Value) -> bool {
    m.get("deleted").is_some_and(|d| !d.is_null())
}

impl Vault {
    /// Merge another copy of this vault file into this one (see the module doc). The
    /// other copy must belong to the same account. It is opened with this account's
    /// key, so it may be protected by another password (one changed since, on either
    /// side), and fully verified.
    pub fn merge(&mut self, other: &[u8], now_ms: u64) -> Result<MergeReport> {
        self.usable()?;
        let unlocked = match VaultFile::unlock_with(other, self.file.account()) {
            Ok(u) => u,
            Err(FormatError::OtherAccount) => {
                return Err(VaultError::State(
                    "that file is another vault, not a copy of this one; use `import passback` for an export",
                ));
            }
            Err(e) => return Err(e.into()),
        };
        let theirs = unlocked.verify(&BTreeMap::new())?.file;
        let mut report = MergeReport::default();
        let shared: Vec<Id> = theirs
            .vaults()
            .iter()
            .map(|v| *v.id())
            .filter(|v| self.state(v).is_some())
            .collect();
        let new_vaults: Vec<Id> = theirs
            .vaults()
            .iter()
            .map(|v| *v.id())
            .filter(|v| self.state(v).is_none())
            .collect();
        // Every local vault's record: mappings recorded in vaults the other copy
        // doesn't have still count.
        let mut records: BTreeMap<Id, MergeRecord> = self.merge_records()?;
        // Ids of theirs that earlier merges gave another id here, from every vault's
        // record (the other copy may have moved such an item between vaults since).
        // Each mapping has a revision, one more than every revision recorded before it
        // (not a clock: clocks tie and go back), so the newest is always known.
        let mut newest: HashMap<Id, (Id, u64)> = HashMap::new();
        for r in records.values() {
            for (a, (b, rev)) in &r.map {
                let slot = newest.entry(*a).or_insert((*b, *rev));
                if *rev > slot.1 {
                    *slot = (*b, *rev);
                }
            }
        }
        let next_rev = newest
            .values()
            .map(|(_, r)| *r)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(VaultError::State("merge mapping revisions are exhausted"))?;
        let direct: HashMap<Id, Id> = newest.into_iter().map(|(a, (b, _))| (a, b)).collect();
        // Chains (X → Y recorded, then Y → Z) resolve to their end, so every id of
        // theirs lands on the item it is now.
        let prior = resolve_chains(&direct);
        // Items each vault here loses to this merge (moved away on the other copy).
        let mut leaving: BTreeMap<Id, HashSet<Id>> = BTreeMap::new();
        for vid in &shared {
            leaving.insert(*vid, self.leaving(&theirs, vid, &records[vid], &prior)?);
        }
        // Live ids of vaults taken over whole from the other copy.
        let adopted: HashSet<Id> = new_vaults
            .iter()
            .flat_map(|vid| {
                let v = theirs.vaults().iter().find(|v| v.id() == vid).expect("listed");
                v.state()
                    .items()
                    .filter(|(id, _)| !v.state().is_deleted(id))
                    .map(|(id, _)| *id)
                    .collect::<Vec<_>>()
            })
            .collect();
        // New ids for items of theirs, decided for every vault first; then one map of
        // every id of theirs that is another id here, so references in any vault follow.
        let mut assigned: BTreeMap<Id, HashMap<Id, Id>> = shared.iter().map(|v| (*v, HashMap::new())).collect();
        // Every id used in any vault of either copy: a new id is none of them.
        let mut taken_ids: HashSet<Id> = self
            .file
            .vaults()
            .iter()
            .chain(theirs.vaults())
            .flat_map(|v| v.commits().iter().flat_map(|c| c.changes.iter().map(|ch| ch.item_id)))
            .collect();
        let mut claimed: HashSet<Id> = HashSet::new();
        for mapped_phase in [false, true] {
            for vid in &shared {
                // Live in another vault here (and staying), or in a vault taken over.
                let elsewhere = |id: &Id| {
                    adopted.contains(id)
                        || self.file.vaults().iter().any(|v| {
                            v.id() != vid
                                && v.state().item(id).is_some()
                                && !v.state().is_deleted(id)
                                && !leaving.get(v.id()).is_some_and(|l| l.contains(id))
                        })
                };
                let a = self.assign_ids(
                    &theirs,
                    vid,
                    &records[vid],
                    &prior,
                    &elsewhere,
                    &mut taken_ids,
                    &mut claimed,
                    mapped_phase,
                )?;
                assigned.entry(*vid).or_default().extend(a);
            }
        }
        // Live anywhere here (an id that is, is never an alias of something else).
        let live_here = |id: &Id| {
            self.file
                .vaults()
                .iter()
                .any(|v| v.state().item(id).is_some() && !v.state().is_deleted(id))
        };
        // Live on the other copy: then it is an item of its own there (reciprocal
        // merges), never an alias for another one, and its own assignment stands.
        let live_there = |id: &Id| {
            theirs
                .vaults()
                .iter()
                .any(|v| v.state().item(id).is_some() && !v.state().is_deleted(id))
        };
        let mut map: HashMap<Id, Id> = prior.clone();
        let mut new_map: HashMap<Id, Id> = HashMap::new();
        for vid in &shared {
            for (x, z) in &assigned[vid] {
                // Incoming references follow every new id; references already here only
                // when their target is gone here (an item kept here stays their target).
                map.insert(*x, *z);
                if !live_here(x) {
                    new_map.insert(*x, *z);
                }
                // X was Y here before and Y is gone here (purged, X comes back as Z):
                // references written to Y since point at Z. Not if Y is still a live
                // item here (X only collided with it): Y keeps its own identity.
                if let Some(y) = prior.get(x)
                    && !live_here(y)
                    && !live_there(y)
                {
                    new_map.insert(*y, *z);
                }
            }
        }
        map.extend(new_map.iter().map(|(a, b)| (*a, *b)));
        // Old ids replaced by this merge (aliases to record).
        let replaced: HashSet<Id> = shared
            .iter()
            .flat_map(|vid| assigned[vid].keys())
            .filter_map(|x| prior.get(x))
            .filter(|y| !live_here(y) && !live_there(y))
            .copied()
            .collect();
        // Vaults taken over whole: each live item's id here, decided before any
        // reference is rewritten. An item an earlier merge (or this one) knows under
        // another id keeps that identity unless the id stays live elsewhere here; an
        // id live (and staying) in another vault here gets a new id, flagged.
        let stays_elsewhere = |id: &Id| {
            self.file.vaults().iter().any(|v| {
                v.state().item(id).is_some()
                    && !v.state().is_deleted(id)
                    && !leaving.get(v.id()).is_some_and(|l| l.contains(id))
            })
        };
        let mut adopted_targets: BTreeMap<Id, HashMap<Id, (Id, bool)>> = BTreeMap::new();
        let mut adopted_aliases: HashMap<Id, Vec<(Id, Id)>> = HashMap::new();
        for vid in &new_vaults {
            let tv = theirs.vaults().iter().find(|v| v.id() == vid).expect("listed");
            // Taken over as stored: every attachment must be intact or provably erased
            // (damage is refused here as on every other path).
            for (id, _) in tv.state().items() {
                if *id == META_ITEM || tv.state().is_deleted(id) {
                    continue;
                }
                if let Ok(Some(item)) = decode(theirs.get(vid, id)?) {
                    for att in &item.attachments {
                        if read_from(&theirs, vid, id, att)?.is_none() {
                            crate::attachments::proven_erased(&theirs, vid, att)?;
                        }
                    }
                }
            }
            let used_here: HashSet<Id> = tv
                .commits()
                .iter()
                .flat_map(|c| c.changes.iter().map(|ch| ch.item_id))
                .collect();
            let mut targets = HashMap::new();
            for (id, _) in tv.state().items() {
                if *id == META_ITEM || tv.state().is_deleted(id) {
                    continue;
                }
                match decode(theirs.get(vid, id)?) {
                    Ok(Some(i)) if !i.kind.is_hidden() => {}
                    // A chunk: owned by an item, moves with it.
                    Ok(None) => continue,
                    // Unreadable (a newer version wrote it) or internal: copied as
                    // stored, so it can't be re-keyed; refused if it would need to be.
                    unreadable => {
                        let readable = unreadable.is_ok();
                        if stays_elsewhere(id) || !claimed.insert(*id) || (!readable && map.contains_key(id)) {
                            return Err(VaultError::State(
                                "the other copy has an item this version can't take over under its own id; \
                                 update Passback and merge again",
                            ));
                        }
                        continue;
                    }
                }
                match map.get(id).copied() {
                    Some(y) if !stays_elsewhere(&y) && !used_here.contains(&y) && claimed.insert(y) => {
                        targets.insert(*id, (y, false));
                    }
                    // Known here as Y, but Y can't be its id here (Y stays in another
                    // vault here, or that vault used it): a second item, new id, and
                    // references there follow it (never the rejected Y). References
                    // here to Y follow it too when Y is gone on both copies (as for
                    // shared vaults), and Y -> Z is recorded for later merges.
                    Some(y) => {
                        let z = fresh(&mut taken_ids)?;
                        targets.insert(*id, (z, true));
                        if !live_here(&y) && !live_there(&y) {
                            new_map.insert(y, z);
                            map.insert(y, z);
                            adopted_aliases.entry(*vid).or_default().push((y, z));
                        }
                    }
                    None if stays_elsewhere(id) || !claimed.insert(*id) => {
                        let z = fresh(&mut taken_ids)?;
                        targets.insert(*id, (z, true));
                    }
                    None => {}
                }
            }
            // References in what comes in follow the copy taken over to its new id.
            for (x, (z, clash)) in &targets {
                if *clash {
                    map.insert(*x, *z);
                }
            }
            adopted_targets.insert(*vid, targets);
        }
        // HOTP counters: gathered once for every item this merge writes.
        let hotp = self.hotp_context()?;
        let mut plans: Vec<(Id, Plan)> = Vec::new();
        for vid in &shared {
            let ids = Ids {
                hotp: &hotp,
                replaced: &replaced,
                assigned: &assigned[vid],
                map: &map,
                prior: &prior,
                local: &new_map,
                leaving: &leaving[vid],
            };
            let plan = self.plan_vault(&theirs, vid, &records[vid], now_ms, &ids, &mut report)?;
            plans.push((*vid, plan));
        }
        // Vaults taken over whole: items re-keyed as decided above; references
        // pointed at items now under another id.
        for vid in &new_vaults {
            let tv = theirs.vaults().iter().find(|v| v.id() == vid).expect("listed");
            let targets = &adopted_targets[vid];
            let owners = crate::attachments::owner_index(&theirs, vid);
            let mut plan = Plan::default();
            let mut taken: HashSet<Id> = taken_ids.clone();
            for (id, _) in tv.state().items() {
                if *id == META_ITEM || tv.state().is_deleted(id) {
                    continue;
                }
                let Ok(Some(mut item)) = decode(theirs.get(vid, id)?) else {
                    continue;
                };
                if item.kind.is_hidden() {
                    continue;
                }
                let before = item.clone();
                remap_item(&mut item, &map);
                match targets.get(id) {
                    Some((y, clash)) => {
                        if *clash {
                            flag(&mut item);
                        }
                        let chunks = self.carry_attachments(&theirs, vid, id, vid, y, &mut item, &taken)?;
                        taken.extend(chunks.iter().map(|(c, _)| *c));
                        taken.insert(*y);
                        plan.puts.push((*y, item.to_json()?));
                        plan.puts.extend(chunks);
                        plan.deletes.push(*id);
                        // Every chunk the old id owns, by sealed header, in any version
                        // (content its history listed included): erased with it, like a
                        // purge. Only the current content moves to the new id.
                        plan.deletes.extend(owners.get(id).cloned().unwrap_or_default());
                        plan.mapped.push((*id, *y));
                        if *clash {
                            report.conflicts.push(*y);
                        }
                    }
                    None if item != before => plan.puts.push((*id, item.to_json()?)),
                    None => {}
                }
            }
            plan.mapped.extend(adopted_aliases.remove(vid).unwrap_or_default());
            if !plan.puts.is_empty() {
                // Its history is taken in whole: record the other copy's head so the
                // next merge starts after it, with the ids it maps.
                plan.consumed = true;
                plan.head = tv.commits().last().map(commit_mark);
                let mut seen = HashSet::new();
                plan.deletes.retain(|d| seen.insert(*d));
                plans.push((*vid, plan));
            }
        }
        // Items here that nothing above writes but that refer to an item this merge
        // gave a new id: a new version pointing at it.
        if !new_map.is_empty() {
            // What the plans already write, per vault (hash sets: one lookup per item).
            let mut touched: HashMap<Id, HashSet<Id>> = HashMap::new();
            for (vid, p) in &plans {
                let t = touched.entry(*vid).or_default();
                t.extend(p.puts.iter().map(|(i, _)| *i));
                t.extend(p.deletes.iter().copied());
            }
            for v in self.file.vaults() {
                let vid = *v.id();
                let mut extra = Vec::new();
                for (id, _) in v.state().items() {
                    if *id == META_ITEM || v.state().is_deleted(id) {
                        continue;
                    }
                    if touched.get(&vid).is_some_and(|t| t.contains(id)) {
                        continue;
                    }
                    if let Ok(Some(mut item)) = decode(self.file.get(&vid, id)?) {
                        let before = item.clone();
                        remap_item(&mut item, &new_map);
                        if item != before {
                            extra.push((*id, item.to_json()?));
                        }
                    }
                }
                if !extra.is_empty() {
                    match plans.iter_mut().find(|(p, _)| *p == vid) {
                        Some((_, p)) => p.puts.extend(extra),
                        None => plans.push((
                            vid,
                            Plan {
                                puts: extra,
                                ..Plan::default()
                            },
                        )),
                    }
                }
            }
        }
        self.keep_a_live_vault(&theirs, &new_vaults, &mut plans)?;
        let mut staged = false;
        let result = (|| -> Result<()> {
            for vid in &new_vaults {
                // Taken over whole, with its id, key and signed history: later merges
                // then see what the two copies share, instead of adding it again.
                self.file.adopt_vault(&theirs, vid)?;
                staged = true;
                report.vaults_added += 1;
                let tv = theirs.vaults().iter().find(|v| v.id() == vid).expect("listed");
                for (id, _) in tv.state().items() {
                    if *id != META_ITEM
                        && !tv.state().is_deleted(id)
                        && matches!(decode(theirs.get(vid, id)?), Ok(Some(i)) if !i.kind.is_hidden())
                    {
                        // Under the id it ends up with here (a clash is reported as a
                        // conflict below, under its new id).
                        match adopted_targets.get(vid).and_then(|t| t.get(id)) {
                            Some((_, true)) => {}
                            Some((y, false)) => report.added.push(*y),
                            None => report.added.push(*id),
                        }
                    }
                }
            }
            // Each vault's changes: the kept losing versions, then everything else
            // with the merge record last; each cut at the change limit.
            let mut owned: Vec<OwnedChanges> = Vec::new();
            for (vid, mut p) in std::mem::take(&mut plans) {
                if !p.writes() {
                    continue;
                }
                if let Some(meta) = p.meta.take() {
                    p.puts.push((META_ITEM, crate::item::to_json_zeroizing(&meta, false)?));
                }
                if p.consumed {
                    let mut rec = records.remove(&vid).unwrap_or_default();
                    let max = passback_format::commit::MAX_CHANGES;
                    let commits_after = self.state(&vid).map_or(0, |s| s.seq() as usize)
                        + p.first.len().div_ceil(max)
                        + (p.puts.len() + 1 + p.deletes.len()).div_ceil(max);
                    if let Some(mark) = p.head.take() {
                        rec.heads.retain(|(m, _)| *m != mark);
                        rec.heads.push((mark, commits_after));
                    }
                    let drop = rec.heads.len().saturating_sub(MAX_HEADS);
                    rec.heads.drain(..drop);
                    rec.map.extend(p.mapped.iter().map(|(a, b)| (*a, (*b, next_rev))));
                    // Stored pointing at their final id (no chains left to walk).
                    let latest: HashMap<Id, Id> = rec.map.iter().map(|(a, (b, _))| (*a, *b)).collect();
                    let latest = resolve_chains(&latest);
                    for (a, (b, _)) in rec.map.iter_mut() {
                        if let Some(e) = latest.get(a) {
                            *b = *e;
                        }
                    }
                    // Equal to this copy now: it has our changes (others may still not).
                    if let Some(branch) = &p.branch {
                        for id in &p.not_ahead {
                            if let Some(s) = rec.ahead.get_mut(id) {
                                s.insert(branch.clone());
                            }
                        }
                    }
                    // Different from it: no copy is known to have these changes yet.
                    for id in &p.ahead {
                        rec.ahead.insert(*id, BTreeSet::new());
                    }
                    for id in &p.deletes {
                        rec.ahead.remove(id);
                    }
                    let id = match &rec.entry {
                        Some(e) => e.id,
                        None => loop {
                            let n = new_id()?;
                            if n != META_ITEM
                                && self.file.version_count(&vid, &n) == 0
                                && !p.puts.iter().any(|(i, _)| *i == n)
                                && !p.deletes.contains(&n)
                            {
                                break n;
                            }
                        },
                    };
                    p.puts.push((id, rec.to_item(now_ms)?.to_json()?));
                    // The records combined into it go.
                    p.deletes.extend(rec.others.iter().copied());
                    let mut seen = HashSet::new();
                    p.deletes.retain(|d| seen.insert(*d));
                }
                owned.push((vid, p.first, p.puts, p.deletes));
            }
            let borrowed: Vec<BorrowedChanges<'_>> = owned
                .iter()
                .map(|(v, f, p, d)| {
                    (
                        *v,
                        f.iter().map(|(i, b)| (*i, b.as_slice())).collect(),
                        p.iter().map(|(i, b)| (*i, b.as_slice())).collect(),
                        d.as_slice(),
                    )
                })
                .collect();
            let mut batches: Vec<BatchRef<'_>> = Vec::new();
            for (v, f, p, d) in &borrowed {
                batches.extend(split(*v, f, &[]));
                batches.extend(split(*v, p, d));
            }
            if batches.is_empty() {
                // Only whole vaults were taken over: they still need saving.
                if staged {
                    self.persist()?;
                }
                return Ok(());
            }
            self.apply_batches(&batches, now_ms)?;
            Ok(())
        })();
        if let Err(e) = result {
            // A vault added in memory but never saved: this handle can't be trusted.
            if staged {
                self.poisoned = true;
            }
            return Err(e);
        }
        // HOTP counter entries of seeds deleted here are kept (pruned at the next
        // purge): pruning now would be a second write after the merge was saved.
        Ok(report)
    }

    /// The vault's merge record (the newest, if a merge left two).
    /// Every vault's merge record (the newest, if a merge left two), read once.
    /// Every vault's merge record, read once. A vault with several (a vault taken
    /// over whole brings its own) gets them combined, never one picked by clock:
    /// heads of all, the highest-revision mapping per id, and an item ahead unless
    /// every record holding it agrees a copy has it.
    fn merge_records(&self) -> Result<BTreeMap<Id, MergeRecord>> {
        let mut by_vault: BTreeMap<Id, Vec<crate::items::Entry>> = BTreeMap::new();
        for e in self.internal_items(MERGE_HEADS)? {
            by_vault.entry(e.vault).or_default().push(e);
        }
        let mut out = BTreeMap::new();
        for v in self.file.vaults() {
            let mut entries = by_vault.remove(v.id()).unwrap_or_default();
            entries.sort_by_key(|e| e.id);
            let mut rec = MergeRecord::default();
            for (n, e) in entries.into_iter().enumerate() {
                let r = MergeRecord::parse(Some(e));
                for (mark, seq) in r.heads {
                    if !rec.heads.iter().any(|(m, _)| *m == mark) {
                        rec.heads.push((mark, seq));
                    }
                }
                for (a, (b, rev)) in r.map {
                    match rec.map.get(&a) {
                        Some((_, have)) if *have >= rev => {}
                        _ => {
                            rec.map.insert(a, (b, rev));
                        }
                    }
                }
                for (item, acks) in r.ahead {
                    let slot = rec.ahead.entry(item).or_insert_with(|| acks.clone());
                    *slot = slot.intersection(&acks).cloned().collect();
                }
                match (n, r.entry) {
                    (0, e) => rec.entry = e,
                    (_, Some(e)) => rec.others.push(e.id),
                    _ => {}
                }
            }
            out.insert(*v.id(), rec);
        }
        Ok(out)
    }

    /// Where the other copy's changes to vault `vid` start (see [`Base`]).
    fn base(&self, theirs: &VaultFile, vid: &Id, rec: &MergeRecord) -> Base {
        let ov = self.file.vaults().iter().find(|v| v.id() == vid).expect("present");
        let tv = theirs.vaults().iter().find(|v| v.id() == vid).expect("present");
        let (oc, tc) = (ov.commits(), tv.commits());
        let fork = oc
            .iter()
            .zip(tc)
            .take_while(|(a, b)| a.seq == b.seq && a.signature == b.signature)
            .count();
        // The latest of theirs commits an earlier merge took in, if past the fork.
        let recorded = tc.iter().enumerate().rev().find_map(|(i, c)| {
            let mark = commit_mark(c);
            rec.heads
                .iter()
                .find(|(m, _)| *m == mark)
                .map(|(_, ours)| (i + 1, *ours))
        });
        let (at, ours) = match recorded {
            Some((at, ours)) if at > fork => (at, ours.min(oc.len())),
            _ => (fork, fork),
        };
        let mut versions = HashMap::new();
        for ch in tc[..at].iter().flat_map(|c| c.changes.iter()) {
            let v = versions.entry(ch.item_id).or_insert(ch.version);
            *v = (*v).max(ch.version);
        }
        let branch: HashSet<String> = tc.iter().map(commit_mark).collect();
        Base {
            at,
            ours,
            versions,
            branch,
        }
    }

    /// Items this merge deletes in `vid` (deleted there since the base, unchanged here):
    /// an item moved to another vault on the other copy leaves this one.
    fn leaving(&self, theirs: &VaultFile, vid: &Id, rec: &MergeRecord, prior: &HashMap<Id, Id>) -> Result<HashSet<Id>> {
        let base = self.base(theirs, vid, rec);
        let ov = self.file.vaults().iter().find(|v| v.id() == vid).expect("present");
        let tv = theirs.vaults().iter().find(|v| v.id() == vid).expect("present");
        let ours_changed = changed_since(ov.commits(), base.ours);
        let map = prior;
        let mut out = HashSet::new();
        for id in changed_since(tv.commits(), base.at) {
            let oid = prior.get(&id).copied().unwrap_or(id);
            if !(tv.state().is_deleted(&id) && ov.state().item(&oid).is_some() && !ov.state().is_deleted(&oid))
                || stale_tombstone(theirs, vid, prior, &id)
            {
                continue;
            }
            let mut o = decode(self.file.get(vid, &oid)?).ok().flatten();
            if o.as_ref().is_some_and(is_counters)
                || o.as_ref()
                    .is_some_and(|o| matches!(&o.kind, ItemType::Other(k) if k == MERGE_HEADS))
            {
                continue; // counter floors and merge records stay (see `plan_vault`)
            }
            let mut b = base_item(theirs, vid, &id, &base)?;
            for x in [&mut o, &mut b].into_iter().flatten() {
                remap_item(x, map);
            }
            if !changed_here(&ours_changed, rec, &base.branch, &oid, o.as_ref(), b.as_ref()) {
                out.insert(oid);
            }
        }
        Ok(out)
    }

    /// New ids this merge gives items of theirs in vault `vid`: new there but the id is
    /// taken here (moved to different vaults on the two copies, or mapped earlier to an
    /// item gone since), or deleted here and edited there (it comes back). Decided for
    /// every vault before anything is written, so references anywhere can follow them.
    #[allow(clippy::too_many_arguments)]
    fn assign_ids(
        &self,
        theirs: &VaultFile,
        vid: &Id,
        rec: &MergeRecord,
        prior: &HashMap<Id, Id>,
        elsewhere: &dyn Fn(&Id) -> bool,
        taken: &mut HashSet<Id>,
        claimed: &mut HashSet<Id>,
        mapped_phase: bool,
    ) -> Result<HashMap<Id, Id>> {
        let base = self.base(theirs, vid, rec);
        let ov = self.file.vaults().iter().find(|v| v.id() == vid).expect("present");
        let tv = theirs.vaults().iter().find(|v| v.id() == vid).expect("present");
        let mut out = HashMap::new();
        // Each local id is claimed by one incoming item at most: an item under its own
        // id first, then items an earlier merge mapped onto an id (reciprocal merges can
        // bring both); a mapped item whose id is claimed gets a new one.
        // Claims are shared by every vault of the merge (an id is one item, wherever it
        // lands): items under their own id are claimed in the first phase, items an
        // earlier merge mapped in the second.
        let changed: Vec<Id> = changed_since(tv.commits(), base.at)
            .into_iter()
            .filter(|id| prior.contains_key(id) == mapped_phase)
            .collect();
        for id in changed {
            if id == META_ITEM {
                continue;
            }
            // Where this item is here: under the id an earlier merge gave it (in any
            // vault: the other copy may have moved it since), else its own.
            let oid = prior.get(&id).copied().unwrap_or(id);
            if stale_tombstone(theirs, vid, prior, &id) {
                continue;
            }
            // Deleted there (gone from every vault, not moved): its id here is that
            // item's, being deleted; no other item of theirs may land on it (a put and
            // a delete of one id).
            if tv.state().is_deleted(&id)
                && !theirs
                    .vaults()
                    .iter()
                    .any(|v| v.state().item(&id).is_some() && !v.state().is_deleted(&id))
            {
                claimed.insert(oid);
                continue;
            }
            let Some(t) = decode(theirs.get(vid, &id)?).ok().flatten() else {
                continue;
            };
            if matches!(&t.kind, ItemType::Other(k) if k == MERGE_HEADS) {
                continue;
            }
            if !claimed.insert(oid) {
                out.insert(id, fresh(taken)?);
                continue;
            }
            let o_exists = ov.state().item(&oid).is_some();
            let o_deleted = ov.state().is_deleted(&oid);
            if o_exists
                && self
                    .file
                    .get(vid, &oid)?
                    .as_deref()
                    .is_some_and(|b| crate::attachments::is_chunk(b))
            {
                continue;
            }
            // New in this vault: it keeps that id unless the id is live in another
            // vault here (and staying there).
            let clash = !o_exists && elsewhere(&oid);
            let back = o_exists && o_deleted && {
                let b = base_item(theirs, vid, &id, &base)?;
                !matches!(&b, Some(b) if essence(b) == essence(&t))
            };
            if clash || back {
                out.insert(id, fresh(taken)?);
            }
        }
        Ok(out)
    }

    /// What to write in vault `vid` to take in the other copy's changes since the base.
    #[allow(clippy::too_many_arguments)]
    fn plan_vault(
        &self,
        theirs: &VaultFile,
        vid: &Id,
        rec: &MergeRecord,
        now_ms: u64,
        ids: &Ids<'_>,
        report: &mut MergeReport,
    ) -> Result<Plan> {
        let ov = self.file.vaults().iter().find(|v| v.id() == vid).expect("present");
        let tv = theirs.vaults().iter().find(|v| v.id() == vid).expect("present");
        let base = self.base(theirs, vid, rec);
        let tc = tv.commits();
        let mut plan = Plan::default();
        if base.at >= tc.len() {
            return Ok(plan); // nothing there this copy hasn't taken in
        }
        plan.consumed = true;
        plan.head = tc.last().map(commit_mark);
        plan.branch = tc.last().map(commit_mark);
        let theirs_changed = changed_since(tc, base.at);
        let ours_changed = changed_since(ov.commits(), base.ours);
        // Ids ever used in this vault here: a new item keeps its id only if it's free.
        let mut taken: HashSet<Id> = ov
            .commits()
            .iter()
            .flat_map(|c| c.changes.iter().map(|ch| ch.item_id))
            .collect();
        taken.extend(ids.map.values().copied());
        // Chunk records by owner, built once if this plan deletes anything.
        let owner_index: std::cell::OnceCell<HashMap<Id, Vec<Id>>> = std::cell::OnceCell::new();
        let owners = || owner_index.get_or_init(|| self.chunk_owner_index(vid));
        let mut meta_changed = false;
        // Pass 1: what each changed item of theirs is here.
        struct Incoming {
            id: Id,
            oid: Id,
            t_deleted: bool,
            t_item: Option<Item>,
            o_item: Option<Item>,
            o_deleted: bool,
            o_exists: bool,
            b_item: Option<Item>,
            new_id: Option<Id>,
        }
        let mut incoming = Vec::new();
        let mut chunk_tombstones: Vec<Id> = Vec::new();
        for id in &theirs_changed {
            if *id == META_ITEM {
                meta_changed = true;
                continue;
            }
            // Their item `id` is ours `oid` (another id if an earlier merge gave it one).
            let oid = ids.prior.get(id).copied().unwrap_or(*id);
            if stale_tombstone(theirs, vid, ids.prior, id) {
                continue;
            }
            let t_bytes = theirs.get(vid, id)?;
            // Chunks travel with the items listing them. A chunk deleted there has no
            // content left to tell, so this copy's record decides too.
            let ours_now = self.file.get(vid, &oid)?;
            // A chunk deleted there (a detach, a purge): decided after the items, by
            // what the item here still lists (see below).
            if t_bytes.is_none()
                && tv.state().is_deleted(id)
                && ours_now.as_deref().is_some_and(|b| crate::attachments::is_chunk(b))
            {
                chunk_tombstones.push(*id);
                continue;
            }
            // This copy's own merge records are never planned as items.
            if matches!(decode(ours_now.clone()), Ok(Some(o)) if matches!(&o.kind, ItemType::Other(k) if k == MERGE_HEADS))
            {
                continue;
            }
            if t_bytes.as_deref().is_some_and(|b| crate::attachments::is_chunk(b))
                || ours_now.as_deref().is_some_and(|b| crate::attachments::is_chunk(b))
                || (t_bytes.is_none() && {
                    let versions = self.file.item_versions(vid, id);
                    versions
                        .versions()
                        .any(|v| matches!(versions.open(v), Ok(Some(b)) if crate::attachments::is_chunk(&b)))
                })
            {
                continue;
            }
            let t_item = decode(t_bytes)?;
            if matches!(&t_item, Some(t) if matches!(&t.kind, ItemType::Other(k) if k == MERGE_HEADS)) {
                continue; // the other copy's own merge records: not ours to take
            }
            let b_item = base_item(theirs, vid, id, &base)?;
            let mut inc = Incoming {
                id: *id,
                oid,
                t_deleted: tv.state().is_deleted(id),
                t_item,
                o_item: decode(ours_now)?,
                o_deleted: ov.state().is_deleted(&oid),
                o_exists: ov.state().item(&oid).is_some(),
                b_item,
                new_id: None,
            };
            inc.new_id = ids.assigned.get(id).copied();
            incoming.push(inc);
        }
        plan.mapped.extend(ids.assigned.iter().map(|(a, b)| (*a, *b)));
        // X was Y here and is now Z: other copies (made after X became Y) know it as Y,
        // so Y → Z is recorded too.
        for (x, z) in ids.assigned {
            if let Some(y) = ids.prior.get(x)
                && ids.replaced.contains(y)
            {
                plan.mapped.push((*y, *z));
            }
        }
        // References are compared in one stable namespace (ids earlier merges mapped);
        // this merge's new ids are applied only to what is taken from the other copy
        // (see `take_refs_from_theirs`), and references kept here follow only targets
        // that are gone here.
        let remap = |item: &mut Item| remap_item(item, ids.prior);
        // Pass 2: what to write.
        let mut processed: HashSet<Id> = HashSet::new();
        let mut dropped_there: HashSet<(Id, Id)> = HashSet::new();
        for mut inc in incoming {
            // The other copy's item as it is there: what is taken from it is re-pointed
            // from this, through the full map (the stable namespace below is only for
            // comparing).
            let t_raw = inc.t_item.clone();
            if let Some(t) = &mut inc.t_item {
                remap(t);
            }
            if let Some(b) = &mut inc.b_item {
                remap(b);
            }
            // Ours too: a reference here to an item that came back under a new id
            // follows it. The stored item is kept to decide whether anything changes.
            let o_stored = inc.o_item.clone();
            if let Some(o) = &mut inc.o_item {
                remap_item(o, ids.local);
            }
            let Incoming {
                id,
                oid,
                t_deleted,
                t_item,
                o_item,
                o_deleted,
                o_exists,
                b_item,
                new_id,
            } = inc;
            let id = &id;
            processed.insert(oid);
            // Attachments the other copy listed in any version of this item but no longer
            // does (detached there): their content here is erased below, by attachment
            // identity, whatever chunk ids it has here (it may have been re-chunked).
            if let Some(t) = &t_item {
                let current: HashSet<&str> = t.attachments.iter().map(|a| a.id.as_str()).collect();
                let versions = theirs.item_versions(vid, id);
                for v in versions.versions() {
                    if let Ok(Some(b)) = versions.open(v)
                        && let Ok(Some(old)) = decode(Some(b))
                    {
                        for a in &old.attachments {
                            if !current.contains(a.id.as_str())
                                && let Some(aid) = hex_id(&a.id)
                            {
                                dropped_there.insert((oid, aid));
                            }
                        }
                    }
                }
            }
            // Changed here since the base: touched by a commit here since then, still
            // ahead of the other copy from an earlier merge, or different from the base.
            let ours_moved = changed_here(&ours_changed, rec, &base.branch, &oid, o_item.as_ref(), b_item.as_ref());
            // New here, or its id here is taken by another incoming item (a collision):
            // under its new id, flagged.
            if !o_exists || (new_id.is_some() && !o_deleted) {
                // New on the other copy (under a new id if its id is taken here).
                if let Some(mut item) = t_raw {
                    let new = new_id.unwrap_or(oid);
                    if new_id.is_some() {
                        flag(&mut item);
                    } else if oid != *id {
                        // Known here under another id (an earlier merge): it stays that.
                        plan.mapped.push((*id, oid));
                    }
                    remap_item(&mut item, ids.map);
                    let chunks = self.carry_attachments(theirs, vid, id, vid, &new, &mut item, &taken)?;
                    taken.extend(chunks.iter().map(|(c, _)| *c));
                    taken.insert(new);
                    self.raise_hotp_with(&mut item, ids.hotp)?;
                    plan.puts.push((new, item.to_json()?));
                    plan.puts.extend(chunks);
                    plan.not_ahead.push(new);
                    if new_id.is_some() {
                        report.conflicts.push(new);
                    } else {
                        report.added.push(new);
                    }
                }
                continue;
            }
            match (o_deleted, t_deleted) {
                (true, true) => {}
                (false, true) if o_item.as_ref().is_some_and(is_counters) => {
                    // A used-counter record removed there (pruned or replaced) stays
                    // here: seeds held here may still need its floors. Pruning here is
                    // left to this copy's own purges.
                }
                (false, true) => {
                    // Decided once for all vaults (see `leaving`), so a move is never
                    // both kept here and added under the same id elsewhere.
                    if ids.leaving.contains(&oid) {
                        plan.deletes.push(oid);
                        plan.deletes.extend(owners().get(&oid).cloned().unwrap_or_default());
                        plan.not_ahead.push(oid);
                        report.deleted.push(oid);
                    } else if let Some(mut item) = o_item {
                        // Deleted there, edited here: keep the edit, flagged, under its id.
                        // (If the other copy moved it into a vault being taken over, that
                        // copy is the one re-keyed, before any reference is rewritten.)
                        flag(&mut item);
                        item.updated = now_ms.max(item.updated);
                        plan.puts.push((oid, item.to_json()?));
                        plan.ahead.push(oid);
                        report.conflicts.push(oid);
                    }
                }
                (true, false) => {
                    // Deleted here. Unchanged there since the base: the deletion stands.
                    // Edited there: the edit comes back under its new id, flagged; later
                    // changes there follow it (the record maps the ids).
                    if let (Some(new), Some(mut item)) = (new_id, t_raw) {
                        remap_item(&mut item, ids.map);
                        let chunks = self.carry_attachments(theirs, vid, id, vid, &new, &mut item, &taken)?;
                        taken.extend(chunks.iter().map(|(c, _)| *c));
                        flag(&mut item);
                        self.raise_hotp_with(&mut item, ids.hotp)?;
                        plan.puts.push((new, item.to_json()?));
                        plan.puts.extend(chunks);
                        plan.not_ahead.push(new);
                        report.conflicts.push(new);
                    }
                }
                (false, false) => {
                    let (Some(o_item), Some(t_item)) = (o_item, t_item) else {
                        continue;
                    };
                    let (mut merged, loser) = if is_counters(&o_item) {
                        // Used counters only ever go up: every entry of both, the larger
                        // value for one seed.
                        (merge_counters(&o_item, &t_item), None)
                    } else if ours_moved {
                        let (m, c) = merge_items(b_item.as_ref(), &o_item, &t_item);
                        let loser = c.then(|| {
                            if o_item.updated >= t_item.updated {
                                // Their version as it is there, references re-pointed
                                // to where they lead here (not the comparison form).
                                let mut l = t_raw.clone().unwrap_or_else(|| t_item.clone());
                                remap_item(&mut l, ids.map);
                                l
                            } else {
                                o_item.clone()
                            }
                        });
                        (m, loser)
                    } else {
                        (t_item.clone(), None)
                    };
                    // What came from the other copy follows this merge's new ids too.
                    if let Some(raw) = &t_raw {
                        take_refs_from_theirs(&mut merged, &o_item, &t_item, raw, ids.map);
                    }
                    // Still ahead of the other copy if the result isn't what it has.
                    if essence(&merged) == essence(&t_item) {
                        plan.not_ahead.push(oid);
                    } else {
                        plan.ahead.push(oid);
                    }
                    // Nothing to write only if nothing conflicted either: a conflict our
                    // side won still keeps their edit in history and flags the item.
                    if loser.is_none() && Some(&merged) == o_stored.as_ref() {
                        continue;
                    }
                    // Attachments: content for those new here is copied from the other
                    // copy; those the result no longer lists are erased here.
                    let chunks = self.carry_attachments(theirs, vid, id, vid, &oid, &mut merged, &taken)?;
                    taken.extend(chunks.iter().map(|(c, _)| *c));
                    // Erase what dropped attachments own, never a record a kept one lists
                    // or whose sealed header names a kept attachment (a crafted list can
                    // name another attachment's chunk).
                    let kept_chunks: HashSet<Id> = merged
                        .attachments
                        .iter()
                        .flat_map(|a| a.chunks.iter().filter_map(|c| hex_id(c)))
                        .collect();
                    let kept_ids: HashSet<Id> = merged.attachments.iter().filter_map(|a| hex_id(&a.id)).collect();
                    let kept_names: HashSet<&str> = merged.attachments.iter().map(|a| a.id.as_str()).collect();
                    // This owner's chunks grouped by the attachment their sealed header
                    // names: read once, however many attachments are dropped.
                    let mut grouped: HashMap<Id, Vec<Id>> = HashMap::new();
                    if o_item.attachments.iter().any(|a| !kept_names.contains(a.id.as_str())) {
                        for c in owners().get(&oid).cloned().unwrap_or_default() {
                            if let Some(b) = self.file.get(vid, &c)?
                                && let Some(p) = crate::attachments::chunk_parts(&b)
                                && p.owner == oid
                            {
                                grouped.entry(p.attachment).or_default().push(c);
                            }
                        }
                    }
                    for att in &o_item.attachments {
                        if !kept_names.contains(att.id.as_str()) {
                            let aid = hex_id(&att.id);
                            for c in aid.and_then(|a| grouped.get(&a)).cloned().unwrap_or_default() {
                                let kept = kept_chunks.contains(&c)
                                    || self.file.get(vid, &c)?.is_some_and(|b| {
                                        crate::attachments::chunk_parts(&b)
                                            .is_some_and(|p| p.owner == oid && kept_ids.contains(&p.attachment))
                                    });
                                if !kept {
                                    plan.deletes.push(c);
                                }
                            }
                        }
                    }
                    if let Some(mut l) = loser {
                        // The losing side stays in history, as its own version. Its
                        // attachments are the merged item's (content can't be duplicated).
                        l.attachments = merged.attachments.clone();
                        plan.first.push((oid, l.to_json()?));
                        flag(&mut merged);
                        report.conflicts.push(oid);
                    } else if ours_moved {
                        report.merged.push(oid);
                    } else {
                        report.updated.push(oid);
                    }
                    self.raise_hotp_with(&mut merged, ids.hotp)?;
                    merged.validate()?;
                    plan.puts.push((oid, merged.to_json()?));
                    plan.puts.extend(chunks);
                }
            }
        }
        // Content the other copy dropped (chunk records deleted there; attachments its
        // items no longer list): erased here too, unless the item it belongs to (by
        // sealed header) still lists that attachment once this plan is applied. A kept
        // attachment's content is never erased; dropped content never lingers.
        // The attachment ids each owner keeps once the plan is applied, as sets.
        let att_ids = |i: Option<Item>| -> HashSet<String> {
            i.map(|i| i.attachments.iter().map(|a| a.id.clone()).collect())
                .unwrap_or_default()
        };
        let mut final_atts: HashMap<Id, HashSet<String>> = HashMap::new();
        for (i, b) in plan.puts.iter() {
            if !crate::attachments::is_chunk(b) {
                final_atts.insert(*i, att_ids(decode(Some(b.clone())).ok().flatten()));
            }
        }
        let mut lists = |owner: &Id, att: &Id| -> Result<bool> {
            if !final_atts.contains_key(owner) {
                let here = decode(self.file.get(vid, owner)?).ok().flatten();
                final_atts.insert(*owner, att_ids(here));
            }
            Ok(final_atts[owner].contains(&hex::encode(att)))
        };
        for c in chunk_tombstones {
            let Some(bytes) = self.file.get(vid, &c)? else { continue };
            let Some(parts) = crate::attachments::chunk_parts(&bytes) else {
                continue;
            };
            if !lists(&parts.owner, &parts.attachment)? {
                plan.deletes.push(c);
            }
        }
        // Each owner's chunks are read once, grouped by attachment.
        let mut by_att: HashMap<(Id, Id), Vec<Id>> = HashMap::new();
        let dropped_owners: HashSet<Id> = dropped_there.iter().map(|(o, _)| *o).collect();
        for owner in &dropped_owners {
            for c in owners().get(owner).cloned().unwrap_or_default() {
                if let Some(b) = self.file.get(vid, &c)?
                    && let Some(p) = crate::attachments::chunk_parts(&b)
                    && p.owner == *owner
                {
                    by_att.entry((*owner, p.attachment)).or_default().push(c);
                }
            }
        }
        for (owner, att) in dropped_there {
            if lists(&owner, &att)? {
                continue;
            }
            plan.deletes
                .extend(by_att.get(&(owner, att)).cloned().unwrap_or_default());
        }
        // Items changed here since the base that the other copy didn't touch: it still
        // lacks those changes, so they stay ahead.
        for oid in &ours_changed {
            if !processed.contains(oid) && *oid != META_ITEM {
                plan.ahead.push(*oid);
            }
        }
        self.plan_meta(theirs, vid, meta_changed, &base, rec, &ours_changed, &mut plan)?;
        // Never the same deletion twice in one commit.
        let mut seen = HashSet::new();
        plan.deletes.retain(|d| seen.insert(*d));
        Ok(plan)
    }

    /// The vault's metadata record (name, default mark, deletion), into `plan.meta`
    /// if it changes, merged like an item: taken from the other copy if unchanged here
    /// since the base; else key by key against the base (the later default mark and
    /// deletion win a conflict, the name stays ours), and kept "ahead" while it differs
    /// from theirs. A vault that still holds live items after the merge is never left
    /// deleted.
    #[allow(clippy::too_many_arguments)]
    fn plan_meta(
        &self,
        theirs: &VaultFile,
        vid: &Id,
        changed_there: bool,
        base: &Base,
        rec: &MergeRecord,
        ours_changed: &BTreeSet<Id>,
        plan: &mut Plan,
    ) -> Result<()> {
        let parse = |b: Option<Zeroizing<Vec<u8>>>| b.and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        let original = parse(self.file.get(vid, &META_ITEM)?).unwrap_or_else(|| serde_json::json!({"v": 1}));
        let mut meta = original.clone();
        if changed_there && let Some(t) = parse(theirs.get(vid, &META_ITEM)?) {
            let tv = theirs.vaults().iter().find(|v| v.id() == vid).expect("present");
            let b = version_at(tv.commits(), base.at, &META_ITEM)
                .and_then(|v| theirs.get_version(vid, &META_ITEM, v).ok().flatten())
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
            let moved = ours_changed.contains(&META_ITEM)
                || rec
                    .ahead
                    .get(&META_ITEM)
                    .is_some_and(|acks| acks.iter().all(|m| !base.branch.contains(m)))
                || b.as_ref().is_some_and(|b| *b != original);
            if !moved {
                meta = t.clone();
            } else if let (Some(o), Some(tm)) = (meta.as_object_mut(), t.as_object()) {
                let empty = serde_json::Map::new();
                let bm = b.as_ref().and_then(Value::as_object).unwrap_or(&empty);
                let keys: BTreeSet<String> = o.keys().chain(tm.keys()).chain(bm.keys()).cloned().collect();
                for k in keys {
                    let (bv, ov, tv) = (bm.get(&k).cloned(), o.get(&k).cloned(), tm.get(&k).cloned());
                    let chosen = three(&bv, &ov, &tv).unwrap_or_else(|| match k.as_str() {
                        "default_since" | "deleted" => {
                            let n = |x: &Option<Value>| x.as_ref().and_then(Value::as_u64);
                            n(&ov).max(n(&tv)).map(Value::from)
                        }
                        _ => ov.clone(),
                    });
                    match chosen {
                        Some(v) => {
                            o.insert(k, v);
                        }
                        None => {
                            o.remove(&k);
                        }
                    }
                }
            }
            if meta == t {
                plan.not_ahead.push(META_ITEM);
            } else {
                plan.ahead.push(META_ITEM);
            }
        } else if ours_changed.contains(&META_ITEM) {
            plan.ahead.push(META_ITEM);
        }
        if is_deleted_meta(&meta) && self.holds_items_after(vid, plan)? {
            meta.as_object_mut().expect("object").remove("deleted");
        }
        plan.meta = (meta != original).then_some(meta);
        Ok(())
    }

    /// After the plans, at least one vault must stay live (two copies may each have
    /// deleted the vaults the other kept): if none would, the one most recently made
    /// the default comes back.
    fn keep_a_live_vault(&self, theirs: &VaultFile, new_vaults: &[Id], plans: &mut Vec<(Id, Plan)>) -> Result<()> {
        let parse = |b: Option<Zeroizing<Vec<u8>>>| b.and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        let mut finals: Vec<(Id, Value)> = Vec::new();
        for v in self.file.vaults() {
            let planned = plans
                .iter()
                .find(|(id, _)| id == v.id())
                .and_then(|(_, p)| p.meta.clone());
            let m = planned
                .or_else(|| parse(self.file.get(v.id(), &META_ITEM).ok().flatten()))
                .unwrap_or_else(|| serde_json::json!({"v": 1}));
            finals.push((*v.id(), m));
        }
        for vid in new_vaults {
            let m = parse(theirs.get(vid, &META_ITEM)?).unwrap_or_else(|| serde_json::json!({"v": 1}));
            finals.push((*vid, m));
        }
        if finals.iter().any(|(_, m)| !is_deleted_meta(m)) {
            return Ok(());
        }
        let Some((vid, mut m)) = finals
            .into_iter()
            .filter(|(id, _)| !new_vaults.contains(id))
            .max_by_key(|(_, m)| m.get("default_since").and_then(Value::as_u64).unwrap_or(0))
        else {
            return Ok(());
        };
        m.as_object_mut().expect("object").remove("deleted");
        match plans.iter_mut().find(|(id, _)| *id == vid) {
            Some((_, p)) => p.meta = Some(m),
            None => plans.push((
                vid,
                Plan {
                    meta: Some(m),
                    ..Plan::default()
                },
            )),
        }
        Ok(())
    }

    /// True if vault `vid` holds a live (non-internal) item once `plan` is applied.
    fn holds_items_after(&self, vid: &Id, plan: &Plan) -> Result<bool> {
        let ov = self.file.vaults().iter().find(|v| v.id() == vid).expect("present");
        // An item this version can't read still occupies the vault.
        let item_like = |b: &[u8]| match Item::from_json(b) {
            Ok(i) => !i.kind.is_hidden(),
            Err(_) => true,
        };
        let deleting: HashSet<&Id> = plan.deletes.iter().collect();
        if plan
            .puts
            .iter()
            .any(|(id, b)| *id != META_ITEM && !crate::attachments::is_chunk(b) && item_like(b))
        {
            return Ok(true);
        }
        for (id, _) in ov.state().items() {
            if *id == META_ITEM || ov.state().is_deleted(id) || deleting.contains(id) {
                continue;
            }
            if let Some(b) = self.file.get(vid, id)?
                && !crate::attachments::is_chunk(&b)
                && item_like(&b)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Chunk records `item` needs in vault `to` (as item `owner`), read from the other
    /// copy (`from`, item `src`): none for attachments whose chunks this copy already
    /// holds intact; the same chunk ids when they're free here; fresh ids otherwise
    /// (the item's list is updated). Attachments whose content the other copy no
    /// longer has are dropped from `item`.
    #[allow(clippy::too_many_arguments)]
    fn carry_attachments(
        &self,
        theirs: &VaultFile,
        from: &Id,
        src: &Id,
        to: &Id,
        owner: &Id,
        item: &mut Item,
        taken: &HashSet<Id>,
    ) -> Result<Vec<(Id, Zeroizing<Vec<u8>>)>> {
        let mut out: Vec<(Id, Zeroizing<Vec<u8>>)> = Vec::new();
        // Chunk ids staged so far: one set, grown as records are made.
        let mut staged: HashSet<Id> = HashSet::new();
        let mut kept = Vec::new();
        for att in std::mem::take(&mut item.attachments) {
            // Already here, intact, under this owner (whatever id the other copy uses
            // for the item): kept as it is.
            if self.state(to).is_some()
                && let Ok(Some(_)) = read_from(&self.file, to, owner, &att)
            {
                kept.push(att);
                continue;
            }
            let Some(data) = read_from(theirs, from, src, &att)? else {
                // Erased there (proven): not carried. Partly missing: damage, refused.
                crate::attachments::proven_erased(theirs, from, &att)?;
                continue;
            };
            let att_id = hex_id(&att.id).ok_or(VaultError::AttachmentCorrupt)?;
            let listed: Vec<Id> = att.chunks.iter().filter_map(|c| hex_id(c)).collect();
            let free = |c: &Id| !taken.contains(c) && self.file.version_count(to, c) == 0 && !staged.contains(c);
            let unique: HashSet<&Id> = listed.iter().collect();
            let reuse = src == owner
                && listed.len() == att.chunks.len()
                && unique.len() == listed.len()
                && listed.iter().all(free);
            let mut ids = listed.into_iter();
            let records = chunk_records(owner, &att_id, &data, || {
                let n = if reuse {
                    ids.next().ok_or(VaultError::AttachmentCorrupt)?
                } else {
                    loop {
                        let n = new_id()?;
                        if n != META_ITEM
                            && !taken.contains(&n)
                            && !staged.contains(&n)
                            && self.file.version_count(to, &n) == 0
                        {
                            break n;
                        }
                    }
                };
                staged.insert(n);
                Ok(n)
            })?;
            let mut a = att.clone();
            a.chunks = records.iter().map(|(c, _)| hex::encode(c)).collect();
            out.extend(records);
            kept.push(a);
        }
        item.attachments = kept;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::FieldKind;

    fn item(fields: &[(&str, &str)], updated: u64) -> Item {
        let mut it = Item::new(ItemType::Login, "T", 1);
        for (id, v) in fields {
            it.fields.push(Field {
                id: (*id).into(),
                label: (*id).into(),
                kind: FieldKind::Text,
                value: Zeroizing::new((*v).into()),
                section: None,
                extra: Default::default(),
            });
        }
        it.updated = updated;
        it
    }

    fn values(it: &Item) -> Vec<(String, String)> {
        it.fields.iter().map(|f| (f.id.clone(), f.value.to_string())).collect()
    }

    #[test]
    fn batches_are_cut_at_the_change_limit_in_order() {
        let max = passback_format::commit::MAX_CHANGES;
        let ids: Vec<Id> = (0..max + 3)
            .map(|i| {
                let mut id = [0u8; 16];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                id
            })
            .collect();
        let puts: Vec<(Id, &[u8])> = ids[..max + 1].iter().map(|i| (*i, &b"x"[..])).collect();
        let deletes = &ids[max + 1..];
        let b = split([9; 16], &puts, deletes);
        assert_eq!(b.len(), 2);
        assert_eq!((b[0].1.len(), b[0].2.len()), (max, 0));
        assert_eq!((b[1].1.len(), b[1].2.len()), (1, 2));
        assert_eq!(b[1].1[0].0, ids[max]);
        assert!(split([9; 16], &[], &[]).is_empty());
    }

    #[test]
    fn mapping_chains_resolve_to_their_end_and_cycles_are_dropped() {
        let id = |n: u8| [n; 16];
        let mut direct: HashMap<Id, Id> = (0..70).map(|n| (id(n), id(n + 1))).collect();
        direct.insert(id(200), id(201));
        direct.insert(id(201), id(200));
        let r = resolve_chains(&direct);
        assert_eq!(r[&id(0)], id(70), "a long chain ends at its last id");
        assert_eq!(r[&id(69)], id(70));
        assert!(
            !r.contains_key(&id(200)) && !r.contains_key(&id(201)),
            "a cycle maps nothing"
        );
    }

    #[test]
    fn edits_to_different_fields_are_all_kept() {
        let b = item(&[("a", "1"), ("b", "1"), ("c", "1")], 1);
        let mut o = item(&[("a", "2"), ("b", "1"), ("c", "1"), ("o", "new")], 2);
        o.tags = vec!["mine".into()];
        let mut t = item(&[("a", "1"), ("b", "3")], 3); // c removed there
        t.title = "Renamed".into();
        t.tags = vec!["theirs".into()];
        let (m, conflict) = merge_items(Some(&b), &o, &t);
        assert!(!conflict);
        assert_eq!(m.title, "Renamed");
        assert_eq!(
            values(&m),
            [
                ("a".into(), "2".into()),
                ("b".into(), "3".into()),
                ("o".into(), "new".into())
            ]
        );
        assert_eq!(m.tags, ["mine", "theirs"]);
        assert_eq!(m.updated, 3);
    }

    #[test]
    fn links_merge_as_a_set_and_reprompt_like_other_flags() {
        let (l1, l2, l3) = ("11".repeat(16), "22".repeat(16), "33".repeat(16));
        let mut b = item(&[("a", "1")], 1);
        b.links = vec![l1.clone(), l2.clone()];
        let mut o = item(&[("a", "1")], 2);
        o.links = vec![l1.clone(), l2.clone(), l3.clone()]; // added l3
        o.reprompt = true;
        let mut t = item(&[("a", "1")], 3);
        t.links = vec![l2.clone()]; // removed l1
        let (m, conflict) = merge_items(Some(&b), &o, &t);
        assert!(!conflict);
        assert_eq!(
            m.links,
            [l2, l3],
            "one side's addition and the other's removal both kept"
        );
        assert!(m.reprompt, "turned on one side, untouched on the other");
    }

    #[test]
    fn the_same_field_changed_on_both_sides_conflicts_and_the_newer_wins() {
        let b = item(&[("p", "base")], 1);
        let o = item(&[("p", "ours")], 5);
        let t = item(&[("p", "theirs")], 9);
        let (m, conflict) = merge_items(Some(&b), &o, &t);
        assert!(conflict);
        assert_eq!(values(&m), [("p".into(), "theirs".into())]);
        let (m, _) = merge_items(Some(&b), &item(&[("p", "ours")], 9), &item(&[("p", "theirs")], 5));
        assert_eq!(values(&m), [("p".into(), "ours".into())]);
        // Edited on one side, removed on the other: a conflict too.
        let (_, conflict) = merge_items(Some(&b), &item(&[("p", "ours")], 2), &item(&[], 3));
        assert!(conflict);
    }

    #[test]
    fn hotp_counters_take_the_larger_value_without_conflict() {
        let mk = |v: &str| {
            let mut it = item(&[("fp", v)], 1);
            it.kind = ItemType::Other(HOTP_COUNTERS.into());
            it
        };
        let (m, conflict) = merge_items(Some(&mk("5")), &mk("7"), &mk("9"));
        assert!(!conflict);
        assert_eq!(m.fields[0].value.as_str(), "9");
        let (m, _) = merge_items(Some(&mk("5")), &mk("12"), &mk("9"));
        assert_eq!(m.fields[0].value.as_str(), "12");
    }

    #[test]
    fn a_field_never_names_a_dropped_section() {
        let mut b = item(&[("f", "1")], 1);
        b.sections.push(Section {
            id: "s".into(),
            label: "S".into(),
            extra: Default::default(),
        });
        let mut o = b.clone();
        o.fields[0].section = Some("s".into());
        o.updated = 2;
        let mut t = b.clone();
        t.sections.clear();
        t.updated = 3;
        let (m, _) = merge_items(Some(&b), &o, &t);
        assert!(m.sections.is_empty());
        assert_eq!(m.fields[0].section, None);
        m.validate().unwrap();
    }
}

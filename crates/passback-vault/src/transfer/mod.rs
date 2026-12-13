//! Import (R137) and export (R138).
//!
//! Every importer turns its input into an [`ImportSet`] without touching the vault:
//! malformed input fails before anything is written. [`Vault::import`] then writes
//! all items and their attachment chunks in **one signed commit** (one file write),
//! or nothing. Items get fresh ids; cross-references between imported items
//! (Passback `{REF:…}` and KeePass `{REF:X@I:…}`) are pointed at the new ids.
//!
//! Exports: [`Vault::export_pbv`] writes a separate `.pbv` file under a **new
//! account** (its own password and Secret Key), so an export never exposes the main
//! vault's keys; [`Vault::export_json`] writes plaintext JSON, for leaving Passback.
//!
//! Every input is untrusted: sizes are bounded before allocation, zip entries are
//! read with a running budget (never trusting the sizes they declare), XML depth and
//! node counts are capped, and no error message quotes input content.

pub mod bitwarden;
pub mod csvs;
pub mod kdbx;
pub mod keepass;
pub mod onepassword;
pub mod proton;

use std::collections::{BTreeMap, HashMap};

use base64::Engine;
use passback_crypto::{
    kdf::KdfParams,
    keys::{Id, new_id},
    secret_key::SecretKey,
    unlock::Factor,
};
use passback_format::file::VaultFile;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::{
    Result, Vault, VaultError,
    attachments::MAX_ATTACHMENT,
    item::{Attachment, FieldKind, Item, ItemType, ItemUrl, MAX_NAME},
    items::{Entry, META_ITEM},
    refs,
};

/// Largest import file read, in bytes.
pub const MAX_IMPORT: u64 = 256 << 20;

/// Most items one import may hold (an export refuses to hold more).
pub const MAX_IMPORT_ITEMS: usize = 1_000_000;

/// Largest `.pbv` export imported: as large as a vault file can be.
pub const MAX_PBV_IMPORT: u64 = passback_format::file::MAX_BODY as u64 + (1 << 20);

/// Most fields one imported item may have.
pub const MAX_IMPORT_FIELDS: usize = 1000;

/// Most bytes decompressed from a zip export, all entries together.
pub const MAX_UNZIPPED: u64 = 1 << 30;

/// Most attachment content one import may hold in memory, all copies together (a
/// file may refer to one stored attachment from many entries).
pub const MAX_IMPORT_ATTACHMENTS: u64 = 512 << 20;

/// What is left of [`MAX_IMPORT_ATTACHMENTS`] while an import is read.
pub(crate) struct Budget(u64);

impl Budget {
    pub(crate) fn new() -> Self {
        Self(MAX_IMPORT_ATTACHMENTS)
    }

    /// Account for `n` more bytes, before they are allocated.
    pub(crate) fn take(&mut self, n: usize) -> std::result::Result<(), ImportError> {
        self.0 = self
            .0
            .checked_sub(n as u64)
            .ok_or(ImportError::TooLarge("more than 512 MiB of attachments"))?;
        Ok(())
    }
}

/// An import that can't be read. Messages never quote the input.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ImportError {
    /// Not the expected format (or a part of it is malformed).
    #[error("not a valid {format} export: {why}")]
    Format {
        /// The format expected.
        format: &'static str,
        /// What is wrong, in general terms.
        why: String,
    },
    /// An export this build can't read (encrypted, password-protected...).
    #[error("{0}")]
    Unsupported(String),
    /// Over a size or count limit.
    #[error("the import is too large: {0}")]
    TooLarge(&'static str),
    /// Wrong password or key file for an encrypted export (KeePass database).
    #[error("wrong password or key file for this KeePass database")]
    WrongKey,
}

pub(crate) fn bad(format: &'static str, why: impl Into<String>) -> ImportError {
    ImportError::Format {
        format,
        why: why.into(),
    }
}

/// One item to import, with what can't live in the item itself yet.
#[derive(Debug)]
pub struct ImportItem {
    /// The item (no attachments listed; they are added from `attachments`).
    pub item: Item,
    /// Attachments: file name and content.
    pub attachments: Vec<(String, Zeroizing<Vec<u8>>)>,
    /// The source's id for it (Passback hex id, KeePass UUID), to point references at
    /// the new item.
    pub source_id: Option<String>,
    /// Standard values imported into a secret field of their own instead (KeePass
    /// `title`/`url` that were protected), with that field's id: references to them
    /// follow.
    pub relocated: Vec<(String, String)>,
}

/// What an importer read.
#[derive(Debug, Default)]
pub struct ImportSet {
    /// Items, in source order.
    pub items: Vec<ImportItem>,
    /// What was left out and why (names and counts, never values).
    pub skipped: Vec<String>,
}

impl ImportSet {
    /// Check everything [`Vault::import`] would refuse that doesn't depend on the
    /// vault: valid items, no internal types, attachment names, counts and sizes, and
    /// that it fits one change. Run before unlocking, so bad input is a usage error.
    pub fn check(&self) -> std::result::Result<(), ImportError> {
        // References are rewritten on import; ids all have one length, so a stand-in
        // id gives the stored size exactly.
        let ids: HashMap<String, (Id, usize)> = self
            .items
            .iter()
            .enumerate()
            .filter_map(|(i, it)| it.source_id.as_ref().map(|s| (s.to_ascii_lowercase(), ([0u8; 16], i))))
            .collect();
        for (n, it) in self.items.iter().enumerate() {
            // Items are named by position: an error never quotes imported content.
            let bad_item = |why: &str| bad("import", format!("item {}: {why}", n + 1));
            if it.item.kind.is_hidden() {
                return Err(bad_item("an internal item type"));
            }
            // No count limits on fields, URLs or tags here: a valid exported item may
            // have many (the readers of other formats cap fields while building items);
            // the record size limit below bounds them all.
            // The item as it will be stored, attachment records included (placeholder
            // ids of the real length), so its size is known before anything is written.
            let mut probe = it.item.clone();
            probe.attachments.clear();
            // Import sets the times (now, when missing): measure with the longest.
            probe.created = u64::MAX;
            probe.updated = u64::MAX;
            if probe.trashed_at.is_some() {
                probe.trashed_at = Some(u64::MAX);
            }
            for (n, (name, data)) in it.attachments.iter().enumerate() {
                if clean_name(name).as_deref() != Some(name.as_str()) {
                    return Err(bad_item("an attachment name is empty or has control characters"));
                }
                if data.len() as u64 > MAX_ATTACHMENT {
                    return Err(ImportError::TooLarge("an attachment is larger than 25 MiB"));
                }
                let chunks = (data.len() as u64).div_ceil(crate::item::ATTACHMENT_CHUNK).max(1) as usize;
                probe.attachments.push(Attachment {
                    id: format!("{n:032x}"),
                    name: name.clone(),
                    size: data.len() as u64,
                    digest: "0".repeat(64),
                    chunks: vec!["0".repeat(32); chunks],
                    extra: Map::new(),
                });
            }
            remap_all(&mut probe, &|v| remap_refs(v, &ids, &self.items));
            let json = probe.to_json().map_err(|e| bad_item(&e.to_string()))?;
            // Sealing adds a 16-byte tag inside the record's content limit.
            if json.len() + 16 > passback_format::record::MAX_CONTENT {
                return Err(ImportError::TooLarge("an item is larger than 16 MiB"));
            }
        }
        Ok(())
    }

    pub(crate) fn push(&mut self, it: ImportItem) -> std::result::Result<(), ImportError> {
        if self.items.len() >= MAX_IMPORT_ITEMS {
            return Err(ImportError::TooLarge("more than 1,000,000 items"));
        }
        self.items.push(it);
        Ok(())
    }
}

/// Builds an [`ImportItem`] from loosely shaped source data: names are cleaned to
/// what items accept (no control characters, at most [`MAX_NAME`] bytes, never
/// empty), empty values are dropped.
pub(crate) struct Draft(
    ImportItem,
    // URLs and tags already added: membership in constant time, however many.
    std::collections::HashSet<String>,
    std::collections::HashSet<String>,
);

/// `s` as a valid name: control characters become spaces, trimmed, cut to
/// [`MAX_NAME`] bytes on a character boundary; `None` if nothing is left.
pub(crate) fn clean_name(s: &str) -> Option<String> {
    // Bounded before anything is copied: a huge name (shared by many items) costs at
    // most a few KiB of work per item.
    let mut cut = s.len().min(MAX_NAME * 4);
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    let s = &s[..cut];
    let mut out: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    out = out.trim().to_owned();
    if out.len() > MAX_NAME {
        let mut end = MAX_NAME;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
        out = out.trim_end().to_owned();
    }
    (!out.is_empty()).then_some(out)
}

/// A folder path from segments: each cleaned (a `/` inside one becomes `-`), empty
/// ones dropped, and whole segments only, as many as fit in [`MAX_NAME`] bytes, so
/// the result is always a valid folder (never a cut segment or a trailing `/`).
pub(crate) fn folder_path<'a>(segments: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let mut out = String::new();
    for seg in segments {
        // Bounded (`clean_name`) before anything else touches the segment.
        let Some(seg) = clean_name(seg).map(|c| c.replace('/', "-")) else {
            continue;
        };
        let need = if out.is_empty() {
            seg.len()
        } else {
            out.len() + 1 + seg.len()
        };
        if need > MAX_NAME {
            // The first segment alone is never too long (`clean_name` cut it).
            break;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(&seg);
    }
    (!out.is_empty()).then_some(out)
}

/// `folder` under a top folder named `top` (a vault's name), built segment-wise.
fn under(top: &str, folder: Option<&str>) -> Option<String> {
    folder_path(std::iter::once(top).chain(folder.into_iter().flat_map(|f| f.split('/'))))
}

impl Draft {
    pub(crate) fn new(kind: ItemType, title: &str) -> Self {
        let title = clean_name(title).unwrap_or_else(|| "Untitled".to_owned());
        Self(
            ImportItem {
                item: Item::new(kind, &title, 0),
                attachments: vec![],
                source_id: None,
                relocated: vec![],
            },
            Default::default(),
            Default::default(),
        )
    }

    /// Add a field (skipped if the value is empty). Secret by `kind`, or by the label
    /// (the item's own rule decides masking either way).
    pub(crate) fn field(&mut self, label: &str, value: &str, kind: FieldKind) -> Result<()> {
        if value.is_empty() {
            return Ok(());
        }
        // Each new field is checked against the item's others: bounded per item.
        if self.0.item.fields.len() >= MAX_IMPORT_FIELDS {
            return Err(ImportError::TooLarge("an item has more than 1,000 fields").into());
        }
        let label = clean_name(label).unwrap_or_else(|| "field".to_owned());
        self.0
            .item
            .push_field(&label, Zeroizing::new(value.to_owned()), kind, Map::new())?;
        Ok(())
    }

    /// A standard value (`title`, `url`) kept as a secret field `label` instead, and
    /// remembered so references to the standard value find it.
    pub(crate) fn relocated(&mut self, standard: &str, label: &str, value: &str) -> Result<()> {
        let before = self.0.item.fields.len();
        self.field(label, value, FieldKind::Secret)?;
        if self.0.item.fields.len() > before {
            let id = self.0.item.fields[before..]
                .last()
                .map(|f| f.id.clone())
                .expect("a field was added");
            self.0.relocated.push((standard.to_owned(), id));
        }
        Ok(())
    }

    /// A one-time password seed: a `totp` field if it parses, else kept as a secret.
    pub(crate) fn otp(&mut self, label: &str, value: &str) -> Result<()> {
        let value = value.trim();
        let kind = if crate::otp::Otp::parse(value).is_ok() {
            FieldKind::Totp
        } else {
            FieldKind::Secret
        };
        self.field(label, value, kind)
    }

    pub(crate) fn url(&mut self, url: &str) {
        let url = url.trim();
        if !url.is_empty() && self.1.insert(url.to_owned()) {
            self.0.item.urls.push(ItemUrl {
                url: url.to_owned(),
                match_rule: None,
                extra: Map::new(),
            });
        }
    }

    pub(crate) fn notes(&mut self, notes: &str) {
        if !notes.is_empty() {
            self.0.item.notes = Some(Zeroizing::new(notes.to_owned()));
        }
    }

    /// Folder from path segments (empty ones dropped).
    pub(crate) fn folder<'a>(&mut self, segments: impl IntoIterator<Item = &'a str>) {
        self.0.item.folder = folder_path(segments);
    }

    pub(crate) fn tag(&mut self, tag: &str) {
        if let Some(t) = clean_name(tag)
            && self.2.insert(t.clone())
        {
            self.0.item.tags.push(t);
        }
    }

    /// A folder already built (see [`folder_path`]).
    pub(crate) fn folder_built(&mut self, folder: Option<String>) {
        self.0.item.folder = folder;
    }

    pub(crate) fn times(&mut self, created_ms: Option<u64>, updated_ms: Option<u64>) {
        self.0.item.created = created_ms.unwrap_or(0);
        self.0.item.updated = updated_ms.or(created_ms).unwrap_or(0);
    }

    pub(crate) fn expires(&mut self, date: Option<String>) {
        self.0.item.expires = date;
    }

    pub(crate) fn favorite(&mut self, on: bool) {
        self.0.item.favorite = on;
    }

    pub(crate) fn trashed(&mut self) {
        self.0.item.trashed_at = Some(0);
    }

    pub(crate) fn archived(&mut self) {
        self.0.item.archived = true;
    }

    pub(crate) fn source_id(&mut self, id: &str) {
        self.0.source_id = Some(id.to_owned());
    }

    pub(crate) fn attach(&mut self, name: &str, data: Zeroizing<Vec<u8>>) {
        let name = clean_name(name).unwrap_or_else(|| "attachment".to_owned());
        self.0.attachments.push((name, data));
    }

    pub(crate) fn done(self) -> ImportItem {
        self.0
    }
}

/// Milliseconds since the epoch from an RFC 3339 / ISO 8601 time
/// (`2024-01-31T10:20:30Z`, fractions and `±HH:MM` offsets accepted).
pub(crate) fn iso_ms(s: &str) -> Option<u64> {
    let (secs, frac_ms) = iso_secs(s)?;
    u64::try_from(secs).ok()?.checked_mul(1000)?.checked_add(frac_ms as u64)
}

/// An ISO 8601 time as signed Unix seconds (before 1970 too) and milliseconds.
pub(crate) fn iso_secs(s: &str) -> Option<(i64, i64)> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let n = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = s.get(r)?;
        t.bytes().all(|c| c.is_ascii_digit()).then(|| t.parse().ok())?
    };
    let (y, mo, d, h, mi, se) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    // A real calendar date and time: no "February 31" quietly becoming March 2.
    if !(1..=12).contains(&mo) || !(1..=crate::reports::month_len(y, mo)).contains(&d) || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let mut rest = &s[19..];
    let mut frac_ms = 0i64;
    if let Some(f) = rest.strip_prefix('.') {
        let digits = f.bytes().take_while(u8::is_ascii_digit).count();
        let mut ms = f[..digits.min(3)].to_owned();
        while ms.len() < 3 {
            ms.push('0');
        }
        frac_ms = ms.parse().ok()?;
        rest = &f[digits..];
    }
    // Byte checks only: `rest` is untrusted and may hold any characters.
    let offset_min = match rest.as_bytes() {
        [] | [b'Z'] | [b'z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] if [h1, h2, m1, m2].iter().all(|d| d.is_ascii_digit()) => {
            let d = |c: &u8| i64::from(c - b'0');
            let (oh, om) = (d(h1) * 10 + d(h2), d(m1) * 10 + d(m2));
            if oh > 23 || om > 59 {
                return None;
            }
            let v = oh * 60 + om;
            if *sign == b'-' { -v } else { v }
        }
        _ => return None,
    };
    let days = crate::reports::days_from_civil(y, mo, d);
    let secs = days * 86_400 + h * 3600 + mi * 60 + se - offset_min * 60;
    Some((secs, frac_ms))
}

/// Milliseconds from Unix seconds given as a JSON number (or numeric string).
pub(crate) fn unix_s_ms(v: &Value) -> Option<u64> {
    let s = match v {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))?,
        Value::String(t) => t.trim().parse().ok()?,
        _ => return None,
    };
    s.checked_mul(1000)
}

/// `YYYY-MM-DD` of a time in ms.
pub(crate) fn date_of_ms(ms: u64) -> String {
    let days = (ms / 86_400_000) as i64;
    let (y, m, d) = crate::reports::civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Decode standard base64 (whitespace ignored), into a wiping buffer.
pub(crate) fn base64_decode(s: &str, format: &'static str) -> std::result::Result<Zeroizing<Vec<u8>>, ImportError> {
    let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(clean.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| bad(format, "invalid base64 data"))
}

fn base64_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// Every file in a zip archive, by name, read under [`MAX_UNZIPPED`] in total
/// (sizes the archive declares are not trusted).
pub(crate) fn unzip(
    data: &[u8],
    format: &'static str,
) -> std::result::Result<BTreeMap<String, Zeroizing<Vec<u8>>>, ImportError> {
    use std::io::Read;
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(data)).map_err(|_| bad(format, "not a zip file"))?;
    if zip.len() > MAX_IMPORT_ITEMS * 2 {
        return Err(ImportError::TooLarge("too many files in the archive"));
    }
    let mut budget = MAX_UNZIPPED;
    let mut out = BTreeMap::new();
    for i in 0..zip.len() {
        let mut f = zip.by_index(i).map_err(|_| bad(format, "unreadable zip entry"))?;
        if f.is_dir() {
            continue;
        }
        let name = f
            .name()
            .map_err(|_| bad(format, "unreadable zip entry name"))?
            .into_owned();
        let mut buf = Zeroizing::new(Vec::new());
        let n = (&mut f)
            .take(budget + 1)
            .read_to_end(&mut buf)
            .map_err(|_| bad(format, "unreadable zip entry"))?;
        if n as u64 > budget {
            return Err(ImportError::TooLarge("more than 1 GiB uncompressed"));
        }
        budget -= n as u64;
        out.insert(name, buf);
    }
    Ok(out)
}

/// Parse JSON input, never quoting it in errors.
pub(crate) fn json(data: &[u8], format: &'static str) -> std::result::Result<Value, ImportError> {
    serde_json::from_slice(data).map_err(|e| bad(format, format!("JSON error at line {}", e.line())))
}

/// The list at `key` of a JSON object: empty if absent or null; any other type is a
/// malformed export (never treated as empty: that would import part of it silently).
pub(crate) fn list<'a>(v: &'a Value, key: &str, format: &'static str) -> std::result::Result<&'a [Value], ImportError> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(a)) => Ok(a),
        Some(_) => Err(bad(format, format!("{key:?} isn't a list"))),
    }
}

/// A string at `key` of a JSON object (`""` if absent or not a string).
pub(crate) fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Point references at the imported items' new ids. `ids` maps a source id
/// (lower-case) to the new item id and its item. Passback references to items
/// outside the import, and KeePass references by anything but UUID, stay as text.
fn remap_refs(value: &str, ids: &HashMap<String, (Id, usize)>, items: &[ImportItem]) -> Option<String> {
    // One upper-case copy, same byte offsets (ASCII case only), searched forward:
    // linear in the value's length however many references it holds.
    let upper = value.to_ascii_uppercase();
    upper.find("{REF:")?;
    let mut out = String::with_capacity(value.len());
    let mut changed = false;
    let mut pos = 0;
    while let Some(rel) = upper[pos..].find("{REF:") {
        let at = pos + rel;
        out.push_str(&value[pos..at]);
        let Some(end_rel) = value[at..].find('}') else {
            pos = at; // the rest, from this `{REF:` on, is kept as it is below
            break;
        };
        let end = at + end_rel;
        let body = &value[at + 5..end];
        let keepass = body.split_once("@I:").or_else(|| body.split_once("@i:"));
        let new = if let Some((what, uuid)) = keepass {
            // KeePass: {REF:<T|U|P|A|N>@I:<uuid>}
            ids.get(&uuid.to_ascii_lowercase()).and_then(|(nid, idx)| {
                let item = &items[*idx].item;
                // A protected title or URL was imported as a secret field (see
                // `keepass`): the reference follows it there.
                let moved = |standard: &str| {
                    items[*idx]
                        .relocated
                        .iter()
                        .find(|(s, _)| s == standard)
                        .map(|(_, id)| id.clone())
                };
                let field = match what.to_ascii_uppercase().as_str() {
                    "T" => moved("title").or_else(|| Some("title".to_owned())),
                    "N" => Some("notes".to_owned()),
                    "A" => moved("url").or_else(|| Some("url".to_owned())),
                    "U" => item.field("username").map(|f| f.id.clone()),
                    "P" => item.field("password").map(|f| f.id.clone()),
                    _ => None,
                }?;
                Some(format!("{{REF:{}:{field}}}", hex::encode(nid)))
            })
        } else if let Some((id, field)) = body.split_once(':') {
            // Passback: {REF:<32 hex>:<field>}
            ids.get(&id.to_ascii_lowercase())
                .map(|(nid, _)| format!("{{REF:{}:{field}}}", hex::encode(nid)))
        } else {
            None
        };
        match new {
            Some(n) if refs::has_refs(&n) => {
                out.push_str(&n);
                changed = true;
            }
            _ => out.push_str(&value[at..=end]),
        }
        pos = end + 1;
    }
    out.push_str(&value[pos..]);
    changed.then_some(out)
}

/// Apply `f` to every text the reference resolver expands: field values, notes,
/// URLs and the title. `true` if anything changed.
pub(crate) fn remap_all(item: &mut Item, f: &dyn Fn(&str) -> Option<String>) -> bool {
    let mut changed = false;
    for fld in &mut item.fields {
        if let Some(v) = f(&fld.value) {
            fld.value = Zeroizing::new(v);
            changed = true;
        }
    }
    if let Some(v) = item.notes.as_deref().and_then(|n| f(n)) {
        item.notes = Some(Zeroizing::new(v));
        changed = true;
    }
    for u in &mut item.urls {
        if let Some(v) = f(&u.url) {
            u.url = v;
            changed = true;
        }
    }
    if let Some(v) = f(&item.title) {
        item.title = v;
        changed = true;
    }
    changed
}

/// What [`Vault::import`] wrote.
#[derive(Debug)]
pub struct Imported {
    /// The new items.
    pub entries: Vec<Entry>,
}

impl Vault {
    /// Write every item of `set` into vault `vault`, with fresh ids, in one signed
    /// commit (one file write): all of it or nothing. Internal item types are refused.
    pub fn import(&mut self, vault: &Id, set: ImportSet, now_ms: u64) -> Result<Imported> {
        self.usable()?;
        set.check()?;
        if !self.live_vault_ids()?.contains(vault) {
            return Err(VaultError::NoSuchVault);
        }
        let mut items = set.items;
        // Ids already used in this vault (now or ever): never reused.
        let mut taken: std::collections::HashSet<Id> = self
            .file
            .vaults()
            .iter()
            .filter(|v| v.id() == vault)
            .flat_map(|v| v.commits().iter().flat_map(|c| c.changes.iter().map(|ch| ch.item_id)))
            .collect();
        taken.insert(META_ITEM);
        let mut fresh = || -> Result<Id> {
            loop {
                let id = new_id()?;
                if taken.insert(id) {
                    return Ok(id);
                }
            }
        };
        let ids: Vec<Id> = items.iter().map(|_| fresh()).collect::<Result<_>>()?;
        let by_source: HashMap<String, (Id, usize)> = items
            .iter()
            .enumerate()
            .filter_map(|(i, it)| it.source_id.as_ref().map(|s| (s.to_ascii_lowercase(), (ids[i], i))))
            .collect();
        // References first (they read other items' field ids), then each item.
        // Every text the resolver expands (fields, notes, URLs, title), computed from the
        // items as read (KeePass references name the target's username/password field).
        let remapped: Vec<Option<Item>> = items
            .iter()
            .map(|it| {
                let mut c = it.item.clone();
                remap_all(&mut c, &|v| remap_refs(v, &by_source, &items)).then_some(c)
            })
            .collect();
        let hotp = if items.iter().any(|it| crate::otp::has_hotp(&it.item)) {
            Some(self.hotp_context()?)
        } else {
            None
        };
        let mut bodies: Vec<(Id, Zeroizing<Vec<u8>>)> = Vec::new();
        let mut entries = Vec::with_capacity(items.len());
        for ((it, id), changes) in items.iter_mut().zip(&ids).zip(remapped) {
            if let Some(new) = changes {
                it.item = new;
            }
            let item = &mut it.item;
            // Links follow the items they point to; links to items not imported go.
            item.links = item
                .links
                .iter()
                .filter_map(|l| by_source.get(&l.to_ascii_lowercase()).map(|(nid, _)| hex::encode(nid)))
                .collect();
            if item.kind.is_hidden() {
                return Err(VaultError::State("an import can't create internal items"));
            }
            item.attachments.clear();
            for (name, data) in &it.attachments {
                if data.len() as u64 > MAX_ATTACHMENT {
                    return Err(VaultError::Attachment("an imported attachment is larger than 25 MiB"));
                }
                let att_id = new_id()?;
                let records = crate::attachments::chunk_records(id, &att_id, data, &mut fresh)?;
                item.attachments.push(Attachment {
                    id: hex::encode(att_id),
                    name: name.clone(),
                    size: data.len() as u64,
                    digest: crate::attachments::content_digest(data),
                    chunks: records.iter().map(|(cid, _)| hex::encode(cid)).collect(),
                    extra: Map::new(),
                });
                bodies.extend(records);
            }
            // Times from the source, unless missing or in the future.
            let sane = |t: u64| if t == 0 || t > now_ms { now_ms } else { t };
            item.created = sane(item.created);
            item.updated = sane(item.updated).max(item.created);
            if item.trashed_at.is_some() {
                item.trashed_at = Some(now_ms);
            }
            if let Some(cx) = &hotp {
                self.raise_hotp_with(item, cx)?;
            }
            item.validate()?;
            entries.push(Entry {
                vault: *vault,
                id: *id,
                version: 0,
                item: item.clone(),
            });
        }
        let jsons: Vec<Zeroizing<Vec<u8>>> = entries
            .iter()
            .map(|e| e.item.to_json())
            .collect::<std::result::Result<_, _>>()?;
        // The final records (times set, references rewritten) must seal: refused here,
        // before anything is staged, as bad input.
        if jsons
            .iter()
            .any(|j| j.len() + 16 > passback_format::record::MAX_CONTENT)
        {
            return Err(ImportError::TooLarge("an item is larger than 16 MiB").into());
        }
        let mut puts: Vec<(Id, &[u8])> = entries.iter().zip(&jsons).map(|(e, j)| (e.id, j.as_slice())).collect();
        puts.extend(bodies.iter().map(|(id, b)| (*id, b.as_slice())));
        if puts.is_empty() {
            return Ok(Imported { entries });
        }
        // As many commits as the change limit needs, all in one file write.
        let batches: Vec<crate::merge::BatchRef<'_>> = puts
            .chunks(passback_format::commit::MAX_CHANGES)
            .map(|g| (*vault, g, &[][..]))
            .collect();
        let versions: Vec<u64> = self.apply_batches(&batches, now_ms)?.into_iter().flatten().collect();
        for (e, v) in entries.iter_mut().zip(versions) {
            e.version = v;
        }
        Ok(Imported { entries })
    }

    /// Live (not purged) items of the selected vaults, with names, for export.
    fn export_selection(&self, only: Option<Id>) -> Result<Vec<(Id, String, Vec<Entry>)>> {
        let infos = self.vaults()?;
        let (mut items, unreadable) = self.items_and_unreadable()?;
        // An export that silently left items out would lose them in a migration.
        let in_scope = |id: &Id| {
            self.file
                .vaults()
                .iter()
                .any(|v| only.is_none_or(|o| o == *v.id()) && v.state().item(id).is_some())
        };
        if unreadable.iter().any(|(id, _)| in_scope(id)) {
            return Err(VaultError::State(
                "some items were written by a newer Passback and can't be read by this one; upgrade before exporting",
            ));
        }
        let in_selection = items.iter().filter(|e| only.is_none_or(|o| o == e.vault)).count();
        if in_selection > MAX_IMPORT_ITEMS {
            return Err(VaultError::State("more than 1,000,000 items: too many for one export"));
        }
        // HOTP seeds leave at the highest counter ever used for them here (another
        // item may have used codes this one's counter doesn't show).
        if items.iter().any(|e| crate::otp::has_hotp(&e.item)) {
            let cx = self.hotp_context()?;
            for e in &mut items {
                self.raise_hotp_with(&mut e.item, &cx)?;
            }
        }
        Ok(infos
            .into_iter()
            .filter(|v| only.is_none_or(|o| o == v.id))
            .map(|v| {
                let mine: Vec<Entry> = items.iter().filter(|e| e.vault == v.id).cloned().collect();
                (v.id, v.name, mine)
            })
            .collect())
    }

    /// A `.pbv` file holding the selected vaults' current items (trash included,
    /// history not) and their attachments, under a new account: `password` plus a
    /// new Secret Key (returned, to show once) unless `with_secret_key` is false.
    /// Internal items (generator history, HOTP counters) are not exported.
    pub fn export_pbv(
        &self,
        only: Option<Id>,
        password: &str,
        with_secret_key: bool,
        kdf: KdfParams,
        now_ms: u64,
    ) -> Result<(Zeroizing<Vec<u8>>, Option<SecretKey>, usize)> {
        self.usable()?;
        let sk = if with_secret_key {
            Some(SecretKey::generate()?)
        } else {
            None
        };
        let mut factors = vec![Factor::Password(password)];
        if let Some(k) = &sk {
            factors.push(Factor::SecretKey(k));
        }
        let mut out = VaultFile::create(&factors, kdf, now_ms)?;
        let device = new_id()?;
        let mut count = 0;
        for (n, (src, name, entries)) in self.export_selection(only)?.into_iter().enumerate() {
            let dst = out.add_vault()?;
            let mut meta = serde_json::json!({"v": 1, "name": name});
            if n == 0 {
                meta["default_since"] = now_ms.into();
            }
            let meta = crate::item::to_json_zeroizing(&meta, false)?;
            let mut owned: Vec<(Id, Zeroizing<Vec<u8>>)> = vec![(META_ITEM, meta)];
            for e in entries {
                let mut item = e.item.clone();
                let mut chunks = Vec::new();
                item.attachments.clear();
                for att in &e.item.attachments {
                    // Content erased earlier (detached in a past version) isn't exported;
                    // content partly missing is damage, and the export fails.
                    let Some(data) = crate::attachments::read_from(&self.file, &src, &e.id, att)? else {
                        crate::attachments::proven_erased(&self.file, &src, att)?;
                        continue;
                    };
                    let att_id: Id = hex::decode(&att.id)
                        .ok()
                        .and_then(|b| b.try_into().ok())
                        .ok_or(VaultError::AttachmentCorrupt)?;
                    let mut listed = att.chunks.iter();
                    let records = crate::attachments::chunk_records(&e.id, &att_id, &data, || {
                        listed
                            .next()
                            .and_then(|c| hex::decode(c).ok()?.try_into().ok())
                            .ok_or(VaultError::AttachmentCorrupt)
                    })?;
                    chunks.extend(records);
                    item.attachments.push(att.clone());
                }
                owned.push((e.id, item.to_json()?));
                owned.extend(chunks);
                count += 1;
            }
            let puts: Vec<(Id, &[u8])> = owned.iter().map(|(id, b)| (*id, b.as_slice())).collect();
            // At most the change limit per commit.
            for (_, p, _) in crate::merge::split(dst, &puts, &[]) {
                out.apply_batch(&dst, p, &[], device, now_ms)?;
            }
        }
        Ok((Zeroizing::new(out.to_bytes()?), sk, count))
    }

    /// A KeePass database (KDBX 4, Argon2id with `kdf`, ChaCha20) of the selected
    /// vaults' current items and attachments, protected by `password`: folders become
    /// groups (each vault its own group when there are several), secret fields
    /// protected values. Trashed items are left out. The count of items written.
    pub fn export_kdbx(&self, only: Option<Id>, password: &str, kdf: KdfParams) -> Result<(Zeroizing<Vec<u8>>, usize)> {
        self.usable()?;
        kdf.validate()?;
        let selection = self.export_selection(only)?;
        let several = selection.len() > 1;
        let mut items = Vec::new();
        let mut files = Vec::new();
        for (src, name, entries) in &selection {
            for e in entries.iter().filter(|e| e.item.trashed_at.is_none()) {
                let mut item = e.item.clone();
                if several {
                    item.folder = Some(match &item.folder {
                        Some(f) => format!("{}/{f}", name.replace('/', "_")),
                        None => name.replace('/', "_"),
                    });
                }
                let mut these = Vec::new();
                for att in &e.item.attachments {
                    match crate::attachments::read_from(&self.file, src, &e.id, att)? {
                        Some(data) => these.push((att.name.clone(), data)),
                        None => crate::attachments::proven_erased(&self.file, src, att)?,
                    }
                }
                items.push((e.id, item));
                files.push(these);
            }
        }
        let out: Vec<kdbx::OutEntry<'_>> = items
            .iter()
            .zip(files)
            .map(|((id, item), files)| kdbx::OutEntry { uuid: *id, item, files })
            .collect();
        let count = out.len();
        let data = kdbx::write(&out, password, kdf)?;
        Ok((data, count))
    }

    /// Plaintext JSON of the selected vaults' current items, attachments in base64.
    /// Everything in it is readable by anyone who gets the file.
    pub fn export_json(&self, only: Option<Id>) -> Result<(Zeroizing<Vec<u8>>, usize)> {
        self.usable()?;
        let mut vaults = Vec::new();
        let mut count = 0;
        for (src, name, entries) in self.export_selection(only)? {
            let mut items = Vec::new();
            for e in entries {
                let mut v = serde_json::to_value(&e.item).map_err(|_| VaultError::State("item serialization"))?;
                // The export wraps each item five levels deep; the reader's nesting limit
                // must still hold for the whole document.
                if json_depth(&v) + 5 >= JSON_DEPTH_LIMIT {
                    crate::item::wipe(&mut v);
                    return Err(VaultError::State(
                        "an item is nested too deeply for a JSON export; use the encrypted .pbv export",
                    ));
                }
                let mut files = Vec::new();
                for att in &e.item.attachments {
                    match crate::attachments::read_from(&self.file, &src, &e.id, att)? {
                        Some(data) => files.push(serde_json::json!({"name": att.name, "data": base64_encode(&data)})),
                        None => crate::attachments::proven_erased(&self.file, &src, att)?,
                    }
                }
                // The item exactly as stored (every property, known or not), its id and
                // its files beside it: nothing of the item is overwritten.
                if let Some(o) = v.as_object_mut() {
                    o.remove("attachments"); // metadata only; the files are below
                }
                items.push(serde_json::json!({"id": hex::encode(e.id), "item": v, "files": files}));
                count += 1;
            }
            vaults.push(serde_json::json!({"name": name, "items": items}));
        }
        let mut doc = serde_json::json!({"passback_export": 1, "vaults": vaults});
        let out = crate::item::to_json_zeroizing(&doc, true);
        crate::item::wipe(&mut doc);
        let out = out?;
        // Never write an export that `import` would refuse.
        if out.len() as u64 > MAX_IMPORT {
            return Err(VaultError::State(
                "too large for a JSON export (over 256 MiB, attachments included); use the encrypted .pbv export",
            ));
        }
        Ok((out, count))
    }
}

/// Read a `.pbv` export (fully verified: header MAC, signature, commit chains).
/// There is no checkpoint for it on this device, so an older copy of an export
/// isn't detected: an export is a snapshot. Items of several vaults get the vault's
/// name as the top folder.
pub fn read_pbv(
    bytes: &[u8],
    password: &str,
    secret_key: Option<&SecretKey>,
    key_file: Option<&[u8]>,
) -> Result<ImportSet> {
    use passback_format::FormatError;
    let unlocked = match VaultFile::unlock(bytes, &crate::factors(password, secret_key, key_file)) {
        Ok(u) => u,
        // Same rule as opening the vault: a failed unlock is a wrong factor, not damage.
        Err(FormatError::Crypto(passback_crypto::Error::Decrypt | passback_crypto::Error::Factors(_))) => {
            return Err(VaultError::WrongFactors);
        }
        Err(e) => return Err(e.into()),
    };
    let file = unlocked.verify(&BTreeMap::new())?.file;
    let several = file.vaults().len() > 1;
    let mut set = ImportSet::default();
    // HOTP (one index, built once): the source's own record of used counters and every readable version of
    // its items (a copy of a seed may have used codes another copy doesn't show).
    // Imported seeds start past all of them, so no code is ever shown twice.
    let mut seen: Vec<Item> = Vec::new();
    let mut floor: HashMap<String, u64> = HashMap::new();
    for v in file.vaults() {
        for (id, _) in v.state().items() {
            let versions = file.item_versions(v.id(), id);
            for ver in versions.versions() {
                let Some(b) = versions.open(ver)? else { continue };
                if crate::attachments::is_chunk(&b) {
                    break;
                }
                let Ok(it) = Item::from_json(&b) else { continue };
                if matches!(&it.kind, ItemType::Other(t) if t == crate::item::HOTP_COUNTERS) {
                    for f in &it.fields {
                        if let Ok(c) = f.value.parse::<u64>() {
                            let slot = floor.entry(f.label.clone()).or_insert(c);
                            *slot = (*slot).max(c);
                        }
                    }
                } else if crate::otp::has_hotp(&it) {
                    seen.push(it);
                }
            }
        }
    }
    for (fp, c) in crate::otp::seed_counters(&seen) {
        let slot = floor.entry(fp).or_insert(c);
        *slot = (*slot).max(c);
    }
    drop(seen);
    for v in file.vaults() {
        let name = file
            .get(v.id(), &META_ITEM)?
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|m| m.get("name").and_then(Value::as_str).map(str::to_owned));
        if name.is_none() && v.state().items().count() == 0 {
            continue;
        }
        for (id, _) in v.state().items() {
            if *id == META_ITEM || v.state().is_deleted(id) {
                continue;
            }
            let Some(bytes) = file.get(v.id(), id)? else { continue };
            if crate::attachments::is_chunk(&bytes) {
                continue;
            }
            let mut item = match Item::from_json(&bytes) {
                Ok(i) => i,
                Err(e) => {
                    set.skipped.push(format!("item {}: {e}", hex::encode(id)));
                    continue;
                }
            };
            if item.kind.is_hidden() {
                continue;
            }
            let mut atts = Vec::new();
            for att in &item.attachments {
                match crate::attachments::read_from(&file, v.id(), id, att)? {
                    Some(data) => atts.push((att.name.clone(), data)),
                    // Erased (proven) is noted; partly missing is damage and refused.
                    None => {
                        crate::attachments::proven_erased(&file, v.id(), att)?;
                        set.skipped.push("an attachment whose content was erased".into());
                    }
                }
            }
            item.attachments.clear();
            if several && let Some(n) = name.as_deref() {
                item.folder = under(n, item.folder.as_deref()).or(item.folder.take());
            }
            if crate::otp::has_hotp(&item) {
                crate::otp::raise_hotp_counters(&mut item, &[], &|o| floor.get(&o.fingerprint()).copied())
                    .map_err(|_| VaultError::State("an imported one-time password seed can't be advanced"))?;
            }
            set.push(ImportItem {
                item,
                attachments: atts,
                source_id: Some(hex::encode(id)),
                relocated: vec![],
            })
            .map_err(VaultError::Import)?;
        }
    }
    Ok(set)
}

/// The factors a `.pbv` file needs: (Secret Key, key file).
pub fn pbv_needs(bytes: &[u8]) -> Result<(bool, bool)> {
    let h = passback_format::file::peek(bytes)?;
    let mask = h.factors;
    Ok((
        mask & passback_format::file::factor_mask::SECRET_KEY != 0,
        mask & passback_format::file::factor_mask::KEY_FILE != 0,
    ))
}

#[derive(Deserialize, Serialize)]
struct JsonExport {
    passback_export: u32,
    vaults: Vec<JsonVault>,
}

#[derive(Deserialize, Serialize)]
struct JsonVault {
    name: String,
    items: Vec<Value>,
}

/// Nesting `serde_json` reads by default.
const JSON_DEPTH_LIMIT: usize = 128;

/// Depth of a JSON value (a scalar is 0), without recursion.
fn json_depth(v: &Value) -> usize {
    let mut max = 0;
    let mut stack = vec![(v, 0usize)];
    while let Some((v, d)) = stack.pop() {
        max = max.max(d);
        match v {
            Value::Array(a) => stack.extend(a.iter().map(|x| (x, d + 1))),
            Value::Object(o) => stack.extend(o.values().map(|x| (x, d + 1))),
            _ => {}
        }
    }
    max
}

/// Read Passback's plaintext JSON export.
pub fn read_json(data: &[u8]) -> std::result::Result<ImportSet, ImportError> {
    const F: &str = "Passback JSON";
    // Checked on the raw input: once parsed into values, the reserved key would already
    // have turned into a number and could no longer be seen.
    if crate::item::has_reserved_json_key(data) {
        return Err(bad(F, "an item uses a reserved JSON key"));
    }
    let mut doc: JsonExport = serde_json::from_value(json(data, F)?).map_err(|_| bad(F, "unexpected structure"))?;
    if doc.passback_export != 1 {
        return Err(ImportError::Unsupported(
            "this Passback JSON export is from a newer version".into(),
        ));
    }
    let several = doc.vaults.len() > 1;
    let mut set = ImportSet::default();
    for v in &mut doc.vaults {
        for raw in &mut v.items {
            let o = raw.as_object_mut().ok_or_else(|| bad(F, "an entry isn't an object"))?;
            let source = o.get("id").and_then(Value::as_str).map(str::to_owned);
            let atts = o.remove("files").unwrap_or(Value::Array(vec![]));
            let mut item_value = o.remove("item").ok_or_else(|| bad(F, "an entry has no item"))?;
            let bytes = serde_json::to_vec(&item_value).map_err(|_| bad(F, "unexpected structure"));
            crate::item::wipe(&mut item_value);
            let bytes = bytes?;
            let bytes = Zeroizing::new(bytes);
            let mut item = Item::from_json(&bytes).map_err(|e| bad(F, e.to_string()))?;
            if item.kind.is_hidden() {
                continue;
            }
            let mut attachments = Vec::new();
            for a in atts.as_array().ok_or_else(|| bad(F, "attachments isn't a list"))? {
                let name = clean_name(s(a, "name")).unwrap_or_else(|| "attachment".to_owned());
                attachments.push((name, base64_decode(s(a, "data"), F)?));
            }
            if several {
                item.folder = under(&v.name, item.folder.as_deref()).or(item.folder.take());
            }
            set.push(ImportItem {
                item,
                attachments,
                source_id: source,
                relocated: vec![],
            })?;
        }
        v.items.iter_mut().for_each(crate::item::wipe);
    }
    Ok(set)
}

/// Import formats, by the name the CLI takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Passback `.pbv` export (encrypted).
    Passback,
    /// Passback plaintext JSON export.
    PassbackJson,
    /// Bitwarden unencrypted JSON export.
    Bitwarden,
    /// KeePass 2 / KeePassXC XML export.
    KeepassXml,
    /// KeePassXC CSV export.
    KeepassCsv,
    /// KeePass database (`.kdbx`, KDBX 3.1 or 4.x; needs its password or key file:
    /// see [`kdbx::read`]).
    Kdbx,
    /// 1Password `.1pux` export.
    OnePassword,
    /// Proton Pass export (zip or JSON, unencrypted).
    Proton,
    /// LastPass CSV export.
    Lastpass,
    /// Chrome (and other Chromium browsers) password CSV.
    Chrome,
    /// Firefox password CSV.
    Firefox,
    /// Any CSV with a header row (title, username, password, url, notes...).
    Csv,
}

impl Format {
    /// Every format with its CLI name.
    pub const ALL: [(&'static str, Format); 12] = [
        ("passback", Format::Passback),
        ("passback-json", Format::PassbackJson),
        ("bitwarden", Format::Bitwarden),
        ("keepass-xml", Format::KeepassXml),
        ("keepass-csv", Format::KeepassCsv),
        ("kdbx", Format::Kdbx),
        ("1password", Format::OnePassword),
        ("proton", Format::Proton),
        ("lastpass", Format::Lastpass),
        ("chrome", Format::Chrome),
        ("firefox", Format::Firefox),
        ("csv", Format::Csv),
    ];

    /// Look a format up by CLI name.
    pub fn parse(name: &str) -> Option<Format> {
        let n = name.trim().to_ascii_lowercase();
        Self::ALL.iter().find(|(k, _)| *k == n).map(|(_, f)| *f)
    }

    /// Read an export of this format (not [`Format::Passback`], which needs keys: see
    /// [`read_pbv`]).
    pub fn read(self, data: &[u8]) -> std::result::Result<ImportSet, ImportError> {
        if data.len() as u64 > MAX_IMPORT {
            return Err(ImportError::TooLarge("the file is larger than 256 MiB"));
        }
        let set = match self {
            Format::Passback => Err(ImportError::Unsupported(
                "a Passback .pbv export needs its password".into(),
            )),
            Format::Kdbx => Err(ImportError::Unsupported("a KeePass database needs its password".into())),
            Format::PassbackJson => read_json(data),
            Format::Bitwarden => bitwarden::read(data),
            Format::KeepassXml => keepass::read_xml(data),
            Format::OnePassword => onepassword::read(data),
            Format::Proton => proton::read(data),
            Format::KeepassCsv | Format::Lastpass | Format::Chrome | Format::Firefox | Format::Csv => {
                csvs::read(self, data)
            }
        }?;
        // Whatever a reader built must be a valid item (a date past year 9999, say,
        // is refused here, not when it is stored).
        for (n, it) in set.items.iter().enumerate() {
            it.item
                .validate()
                .map_err(|e| bad("import", format!("item {}: {e}", n + 1)))?;
        }
        Ok(set)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_times_parse_with_fractions_and_offsets() {
        assert_eq!(iso_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(iso_ms("1970-01-01T00:00:01.5Z"), Some(1500));
        assert_eq!(iso_ms("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(iso_ms("2024-02-29T12:00:00.123456Z"), Some(1_709_208_000_123));
        assert_eq!(iso_ms("1969-12-31T23:59:59Z"), None);
        for bad in [
            "",
            "2024-02-29",
            "2024-13-01T00:00:00Z",
            "2024-01-01T00:00:00+0100",
            "x024-01-01T00:00:00Z",
            "2024-01-01T00:00:00é1234",
            "2024-01-01T00:00:00+é:00",
            "2024-01-01T00:00:00.é",
            "2024-02-31T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2024-01-01T00:00:60Z",
            "2024-01-01T00:00x00Z",
            "2024-01-01T00:00:00+24:00",
            "2024-01-01T00:00:00+01:60",
        ] {
            assert_eq!(iso_ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn folder_paths_keep_whole_segments_only() {
        let top = "v".repeat(MAX_NAME - 1);
        // The vault name fits; "/f" would not: the result is the name alone, valid.
        assert_eq!(under(&top, Some("f")), Some(top.clone()));
        assert_eq!(folder_path(["a/b", "", " c "]).as_deref(), Some("a-b/c"));
        assert_eq!(folder_path(["", "\n"]), None);
        let mut it = Item::new(ItemType::Note, "T", 0);
        it.folder = under(&top, Some("f"));
        it.validate().unwrap();
    }

    #[test]
    fn names_are_cleaned_never_empty_or_too_long() {
        assert_eq!(clean_name(" a\u{1b}[31mb \n"), Some("a [31mb".into()));
        assert_eq!(clean_name("\n\t "), None);
        let long = "é".repeat(MAX_NAME);
        let c = clean_name(&long).unwrap();
        assert!(c.len() <= MAX_NAME && c.chars().all(|ch| ch == 'é'));
    }

    #[test]
    fn references_are_pointed_at_new_ids() {
        let mut it = Draft::new(ItemType::Login, "T");
        it.field("username", "u", FieldKind::Text).unwrap();
        it.field("password", "p", FieldKind::Secret).unwrap();
        let items = vec![it.done()];
        let pw_id = items[0].item.fields[1].id.clone();
        let new: Id = [7; 16];
        let mut ids = HashMap::new();
        ids.insert("00112233445566778899aabbccddeeff".to_owned(), (new, 0));
        ids.insert("c0ffee".to_owned(), (new, 0));
        let h = hex::encode(new);
        assert_eq!(
            remap_refs("x{REF:00112233445566778899AABBCCDDEEFF:title}y", &ids, &items).as_deref(),
            Some(format!("x{{REF:{h}:title}}y").as_str())
        );
        assert_eq!(
            remap_refs("{REF:P@I:C0FFEE}/{REF:T@I:c0ffee}", &ids, &items).as_deref(),
            Some(format!("{{REF:{h}:{pw_id}}}/{{REF:{h}:title}}").as_str())
        );
        // Unknown targets, other KeePass search kinds and broken syntax stay as text.
        // A reference after an unfinished one, and text after: kept exactly.
        assert_eq!(
            remap_refs("{REF:00112233445566778899aabbccddeeff:title}tail{REF:x", &ids, &items).as_deref(),
            Some(format!("{{REF:{h}:title}}tail{{REF:x").as_str())
        );
        for same in [
            "{REF:P@T:title}",
            "{REF:ffffffffffffffffffffffffffffffff:t}",
            "{REF:",
            "a{REF:x}b",
            "{REF:Z@I:c0ffee}",
        ] {
            assert_eq!(remap_refs(same, &ids, &items), None, "{same}");
        }
    }
}

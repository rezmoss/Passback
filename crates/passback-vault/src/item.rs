//! Items: the plaintext sealed inside each record.
//!
//! An item is versioned JSON. It's encrypted and bound by the AEAD and never hashed
//! or signed on its own, so the canonical wire encoding doesn't apply. Unknown keys
//! (from a newer Passback) are kept and written back unchanged, so an older binary
//! never silently drops data. Unknown item types and field kinds are kept too; an
//! unknown field kind is treated as secret (masked), never as plain text.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::{Zeroize, Zeroizing};

/// Item JSON version this build writes and fully understands.
pub const ITEM_VERSION: u32 = 1;

/// Longest accepted title, label, folder or tag, in bytes.
pub const MAX_NAME: usize = 1024;

/// Problems with an item's content.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ItemError {
    /// Not valid item JSON.
    #[error("malformed item: {0}")]
    Malformed(String),
    /// Written by a newer Passback with an incompatible item version.
    #[error("item version {0} is newer than this Passback understands; upgrade Passback")]
    TooNew(u32),
    /// Valid JSON, but breaks a rule (empty title, duplicate field id...).
    #[error("invalid item: {0}")]
    Invalid(&'static str),
    /// The system random generator failed.
    #[error("random generator failure")]
    Rng,
}

/// A parse error that never quotes the input (it is decrypted item content).
fn malformed(e: serde_json::Error) -> ItemError {
    use serde_json::error::Category;
    let what = match e.classify() {
        Category::Io => "read error",
        Category::Syntax => "syntax error",
        Category::Data => "unexpected structure or value",
        Category::Eof => "truncated",
    };
    ItemError::Malformed(format!("{what} at line {} column {}", e.line(), e.column()))
}

/// Overwrite every string inside a JSON value (map keys can't be wiped in place).
pub fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(m) => m.values_mut().for_each(wipe),
        _ => {}
    }
}

fn wipe_map(m: &mut Map<String, Value>) {
    m.values_mut().for_each(wipe);
}

macro_rules! string_enum {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $v:ident = $s:literal),* $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(from = "String", into = "String")]
        pub enum $name {
            $($(#[$vm])* $v,)*
            /// A value this build doesn't know (kept as is).
            Other(String),
        }
        impl $name {
            /// Every value this build knows.
            pub const KNOWN: &'static [$name] = &[$($name::$v),*];
            /// Its JSON spelling.
            pub fn as_str(&self) -> &str {
                match self {
                    $($name::$v => $s,)*
                    $name::Other(s) => s,
                }
            }
            /// Parse a known value (for user input; unknown spellings are refused).
            pub fn parse_known(s: &str) -> Option<Self> {
                match $name::from(s.to_ascii_lowercase()) {
                    $name::Other(_) => None,
                    k => Some(k),
                }
            }
        }
        impl From<String> for $name {
            fn from(s: String) -> Self {
                match s.as_str() {
                    $($s => $name::$v,)*
                    _ => $name::Other(s),
                }
            }
        }
        impl From<$name> for String {
            fn from(k: $name) -> String {
                k.as_str().to_owned()
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

string_enum!(
    /// What kind of item this is (R048).
    ItemType {
        /// Website or app login.
        Login = "login",
        /// Free-form secure note.
        Note = "note",
        /// Payment card.
        Card = "card",
        /// Personal details.
        Identity = "identity",
        /// SSH key pair.
        SshKey = "ssh-key",
        /// API key or token.
        ApiCredential = "api-credential",
        /// Database credentials.
        Database = "database",
        /// Server credentials.
        Server = "server",
        /// Wi-Fi network.
        Wifi = "wifi",
        /// Software license.
        SoftwareLicense = "software-license",
        /// Document.
        Document = "document",
        /// A custom template (R049): its fields (labels and kinds) are what items made
        /// from it start with.
        Template = "template",
    }
);

string_enum!(
    /// How a field's value is treated (R050).
    FieldKind {
        /// Plain text.
        Text = "text",
        /// Secret: masked unless explicitly revealed, never searched.
        Secret = "secret",
        /// URL.
        Url = "url",
        /// Email address.
        Email = "email",
        /// Phone number.
        Phone = "phone",
        /// Date (YYYY-MM-DD).
        Date = "date",
        /// Month and year (YYYY-MM).
        MonthYear = "month-year",
        /// TOTP seed (`otpauth://` URI or base32); secret.
        Totp = "totp",
        /// Reference to another item's field.
        Reference = "reference",
        /// Multi-line text.
        Multiline = "multiline",
    }
);

impl FieldKind {
    /// True if values of this kind must be masked by default. Unknown kinds are
    /// treated as secret: a newer Passback may have added a secret kind.
    pub fn is_concealed(&self) -> bool {
        matches!(self, FieldKind::Secret | FieldKind::Totp | FieldKind::Other(_))
    }
}

/// Type of the internal item that keeps recently generated values (R065).
pub const GENERATOR_HISTORY: &str = "generator-history";

/// Type of the internal item that keeps the highest HOTP counter used per seed.
pub const HOTP_COUNTERS: &str = "hotp-counters";

/// Type of the internal item, one per vault, that records which commits of other
/// copies of the vault file a merge has already taken in.
pub const MERGE_HEADS: &str = "merge-heads";

impl ItemType {
    /// Internal items: kept in the vault like any other, but never listed, found by
    /// title or id, or accepted as a type for `add`.
    pub fn is_hidden(&self) -> bool {
        matches!(self, ItemType::Other(t) if t == GENERATOR_HISTORY || t == HOTP_COUNTERS || t == MERGE_HEADS)
    }

    /// The fields a new item of this type starts with, in display order.
    pub fn template(&self) -> &'static [(&'static str, FieldKind)] {
        use FieldKind::*;
        match self {
            ItemType::Login => &[("username", Text), ("password", Secret)],
            ItemType::Card => &[
                ("cardholder", Text),
                ("number", Secret),
                ("expiry", MonthYear),
                ("cvv", Secret),
                ("pin", Secret),
            ],
            ItemType::Identity => &[("name", Text), ("email", Email), ("phone", Phone)],
            ItemType::SshKey => &[("private key", Secret), ("public key", Text), ("passphrase", Secret)],
            ItemType::ApiCredential => &[("username", Text), ("credential", Secret), ("host", Url)],
            ItemType::Database => &[
                ("type", Text),
                ("host", Text),
                ("port", Text),
                ("database", Text),
                ("username", Text),
                ("password", Secret),
            ],
            ItemType::Server => &[("host", Text), ("username", Text), ("password", Secret)],
            ItemType::Wifi => &[("ssid", Text), ("password", Secret), ("security", Text)],
            ItemType::SoftwareLicense => &[("product", Text), ("license key", Secret), ("email", Email)],
            ItemType::Note | ItemType::Document | ItemType::Template | ItemType::Other(_) => &[],
        }
    }
}

/// True if a field label names something secret (password, PIN, token...). The CLI
/// refuses such values on the command line, where other processes and shell
/// history can see them.
pub fn is_secret_label(label: &str) -> bool {
    const WORDS: &[&str] = &[
        "password",
        "passwd",
        "pass",
        "passphrase",
        "pin",
        "cvv",
        "cvc",
        "csc",
        "secret",
        "token",
        "otp",
        "totp",
        "seed",
        "mnemonic",
        "private",
        "apikey",
        "credential",
        "credentials",
    ];
    let lower = label.to_ascii_lowercase();
    let words: Vec<&str> = lower.split(|c: char| !c.is_ascii_alphanumeric()).collect();
    words.iter().any(|w| WORDS.contains(w))
        || lower.contains("password")
        || words
            .windows(2)
            .any(|p| matches!(p, ["api" | "license" | "secret" | "private", "key"]))
}

/// One field of an item.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    /// Stable id within the item (labels can change).
    pub id: String,
    /// Display name.
    pub label: String,
    /// How the value is treated.
    pub kind: FieldKind,
    /// The value.
    pub value: Zeroizing<String>,
    /// Id of the section it is shown under, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    /// Keys from a newer Passback, kept unchanged.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A named group of fields (R050), shown in order.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Section {
    /// Stable id within the item.
    pub id: String,
    /// Display name.
    pub label: String,
    /// Keys from a newer Passback, kept unchanged.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Bytes per stored chunk of an attachment.
pub const ATTACHMENT_CHUNK: u64 = 1 << 20;

/// A file attached to an item (R051). The content is in separate records of the
/// same vault (one per [`ATTACHMENT_CHUNK`] bytes), listed in order in `chunks`;
/// `digest` (`H("passback/v1/attachment", content)`) covers the whole content and is
/// checked when it is read back.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Attachment {
    /// Stable id (32 hex characters).
    pub id: String,
    /// File name, as given (never used as a path by Passback).
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// Labelled SHA-256 of the content (hex).
    pub digest: String,
    /// Ids of the records holding the content, in order (hex).
    pub chunks: Vec<String>,
    /// Keys from a newer Passback, kept unchanged.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A URL the item belongs to.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemUrl {
    /// The URL.
    pub url: String,
    /// Matching rule for autofill (`domain`, `host`, `exact`...); later phases.
    #[serde(rename = "match", default, skip_serializing_if = "Option::is_none")]
    pub match_rule: Option<String>,
    /// Keys from a newer Passback, kept unchanged.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// An item's full content.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    /// Item JSON version.
    pub v: u32,
    /// Item type.
    #[serde(rename = "type")]
    pub kind: ItemType,
    /// Title.
    pub title: String,
    /// `/`-separated folder path, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// Tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Favorite flag.
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    /// Notes (Markdown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<Zeroizing<String>>,
    /// Fields, in display order.
    #[serde(default)]
    pub fields: Vec<Field>,
    /// URLs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub urls: Vec<ItemUrl>,
    /// Sections fields can be grouped under.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sections: Vec<Section>,
    /// Attached files (content stored apart, see [`Attachment`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    /// Expiry date (YYYY-MM-DD).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    /// When it was moved to the trash (ms since the epoch); `None` if not trashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trashed_at: Option<u64>,
    /// Archived: hidden from default lists.
    #[serde(default, skip_serializing_if = "is_false")]
    pub archived: bool,
    /// Security-report checks this item is left out of (`weak`, `reused`, `old`,
    /// `breach`, `expiry`, or `all`). Names this build doesn't know are kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Re-prompt: revealing or copying this item's secrets, or getting its one-time
    /// code, asks for the master password again even while the vault is unlocked.
    #[serde(default, skip_serializing_if = "is_false")]
    pub reprompt: bool,
    /// Related items, by id (32 hex digits). Links to items that are gone are kept
    /// and ignored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<String>,
    /// Created (ms since the epoch, author's clock).
    pub created: u64,
    /// Last updated (ms since the epoch, author's clock).
    pub updated: u64,
    /// Keys from a newer Passback (sections, attachments...), kept unchanged.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Drop for Field {
    fn drop(&mut self) {
        wipe_map(&mut self.extra);
    }
}

impl Drop for Section {
    fn drop(&mut self) {
        wipe_map(&mut self.extra);
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        wipe_map(&mut self.extra);
    }
}

impl fmt::Debug for Section {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Section")
            .field("id", &self.id)
            .field("label", &self.label)
            .finish()
    }
}

impl fmt::Debug for Attachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attachment")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl Drop for ItemUrl {
    fn drop(&mut self) {
        wipe_map(&mut self.extra);
    }
}

impl Drop for Item {
    fn drop(&mut self) {
        // Keys from a newer Passback may hold secrets this build doesn't know about.
        wipe_map(&mut self.extra);
    }
}

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Field")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("kind", &self.kind)
            .field("value", &"<redacted>")
            .finish()
    }
}

impl fmt::Debug for ItemUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemUrl")
            .field("url", &self.url)
            .field("match", &self.match_rule)
            .field("extra_keys", &self.extra.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("type", &self.kind)
            .field("title", &self.title)
            .field("fields", &self.fields)
            .field("notes", &self.notes.as_ref().map(|_| "<redacted>"))
            .field("trashed_at", &self.trashed_at)
            .finish_non_exhaustive()
    }
}

/// An `io::Write` sink that never leaves a copy of what it held in freed memory:
/// when it must grow, it zeroizes the old buffer before releasing it.
struct ZeroizingWriter(Zeroizing<Vec<u8>>);

impl std::io::Write for ZeroizingWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let need = self.0.len() + data.len();
        if need > self.0.capacity() {
            let mut bigger = Zeroizing::new(Vec::with_capacity(need.max(self.0.capacity() * 2)));
            bigger.extend_from_slice(&self.0);
            self.0 = bigger; // the old buffer is zeroized as it drops
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialize any value into a buffer that leaves no copies behind: it is zeroized
/// on drop, and so is every smaller buffer it outgrew.
pub fn to_json_zeroizing<T: Serialize>(v: &T, pretty: bool) -> Result<Zeroizing<Vec<u8>>, ItemError> {
    let mut w = ZeroizingWriter(Zeroizing::new(Vec::with_capacity(4096)));
    if pretty {
        serde_json::to_writer_pretty(&mut w, v)
    } else {
        serde_json::to_writer(&mut w, v)
    }
    .map_err(malformed)?;
    Ok(w.0)
}

fn check_name(s: &str, what: &'static str) -> Result<(), ItemError> {
    if s.trim().is_empty() || s.len() > MAX_NAME || s.chars().any(char::is_control) {
        return Err(ItemError::Invalid(what));
    }
    Ok(())
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
        && {
            let (y, m, d) = (
                s[..4].parse::<u32>().unwrap_or(0),
                s[5..7].parse::<u32>().unwrap_or(0),
                s[8..10].parse::<u32>().unwrap_or(0),
            );
            let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
            let days = match m {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                2 if leap => 29,
                2 => 28,
                _ => 0,
            };
            (1..=days).contains(&d)
        }
}

/// Property names [`Item`], [`Field`] and [`ItemUrl`] write themselves. Their
/// `extra` maps (keys from newer versions) must not use them: the JSON would then
/// have the key twice, and the item could never be read back.
/// Most links one item may have.
pub const MAX_LINKS: usize = 64;

const ITEM_KEYS: &[&str] = &[
    "v",
    "type",
    "title",
    "folder",
    "tags",
    "favorite",
    "notes",
    "fields",
    "urls",
    "sections",
    "attachments",
    "expires",
    "trashed_at",
    "archived",
    "exclude",
    "reprompt",
    "links",
    "created",
    "updated",
];
const FIELD_KEYS: &[&str] = &["id", "label", "kind", "value", "section"];
const SECTION_KEYS: &[&str] = &["id", "label"];
const ATTACHMENT_KEYS: &[&str] = &["id", "name", "size", "digest", "chunks"];
const URL_KEYS: &[&str] = &["url", "match"];

/// The object key `serde_json` (with `arbitrary_precision`, which keeps unknown
/// numbers exact) uses to pass a number around. An object with that key in the
/// input would be read back as a number and written out changed, so such input is
/// refused. Found by scanning the raw JSON, since after parsing the two look alike.
const NUMBER_TOKEN: &str = "$serde_json::private::Number";

pub(crate) fn has_reserved_json_key(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        // A string: find its closing quote, skipping escaped characters.
        let start = i;
        i += 1;
        while i < bytes.len() && bytes[i] != b'"' {
            i += if bytes[i] == b'\\' { 2 } else { 1 };
        }
        let end = i.min(bytes.len() - 1);
        i += 1;
        let mut j = i;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        // Only keys (followed by ':') matter; unescape them as JSON does.
        if bytes.get(j) == Some(&b':')
            && serde_json::from_slice::<String>(&bytes[start..=end]).is_ok_and(|k| k == NUMBER_TOKEN)
        {
            return true;
        }
    }
    false
}

fn check_extra(extra: &Map<String, Value>, reserved: &[&str]) -> Result<(), ItemError> {
    if extra.keys().any(|k| reserved.contains(&k.as_str())) {
        return Err(ItemError::Invalid("an extra property uses a reserved name"));
    }
    Ok(())
}

impl Item {
    /// A new, empty item.
    pub fn new(kind: ItemType, title: &str, now_ms: u64) -> Self {
        Self {
            v: ITEM_VERSION,
            kind,
            title: title.to_owned(),
            folder: None,
            tags: vec![],
            favorite: false,
            notes: None,
            fields: vec![],
            urls: vec![],
            sections: vec![],
            attachments: vec![],
            expires: None,
            trashed_at: None,
            archived: false,
            exclude: vec![],
            reprompt: false,
            links: vec![],
            created: now_ms,
            updated: now_ms,
            extra: Map::new(),
        }
    }

    /// Parse and validate decrypted item content. The parser makes temporary
    /// copies of strings it unescapes; only a wiping global allocator (the
    /// `passback` binary installs one) clears those when they are freed.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ItemError> {
        // Check the version first, so a newer item reports "upgrade" rather than a
        // confusing shape error.
        #[derive(Deserialize)]
        struct Version {
            v: u32,
        }
        if has_reserved_json_key(bytes) {
            return Err(ItemError::Invalid("the item uses a reserved JSON key"));
        }
        let ver: Version = serde_json::from_slice(bytes).map_err(malformed)?;
        if ver.v > ITEM_VERSION {
            return Err(ItemError::TooNew(ver.v));
        }
        let item: Item = serde_json::from_slice(bytes).map_err(malformed)?;
        item.validate()?;
        Ok(item)
    }

    /// Serialize. The buffer (and every intermediate one) is zeroized when dropped.
    pub fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, ItemError> {
        self.validate()?;
        let mut w = ZeroizingWriter(Zeroizing::new(Vec::with_capacity(1024)));
        serde_json::to_writer(&mut w, self).map_err(malformed)?;
        // Whatever is written must read back (an `extra` value built in code could be
        // nested deeper than the reader allows, or use a reserved key): check by
        // reading it, with the same rules as when it is next opened.
        Self::from_json(&w.0).map_err(|_| ItemError::Invalid("the item could not be read back as written"))?;
        Ok(w.0)
    }

    /// Check the rules every stored item follows.
    pub fn validate(&self) -> Result<(), ItemError> {
        if self.v != ITEM_VERSION {
            return Err(ItemError::Invalid("unsupported item version"));
        }
        check_name(&self.title, "the title must be non-empty, without control characters")?;
        if let Some(f) = &self.folder {
            if f.split('/').any(|seg| seg.trim().is_empty()) {
                return Err(ItemError::Invalid("folder path has an empty segment"));
            }
            check_name(f, "invalid folder")?;
        }
        for t in &self.tags {
            check_name(t, "tags must be non-empty, without control characters")?;
        }
        if self.links.len() > MAX_LINKS {
            return Err(ItemError::Invalid("too many links"));
        }
        let mut seen = std::collections::HashSet::new();
        for l in &self.links {
            if l.len() != 32 || !l.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return Err(ItemError::Invalid("a link is not an item id"));
            }
            if !seen.insert(l) {
                return Err(ItemError::Invalid("the same link twice"));
            }
        }
        for x in &self.exclude {
            check_name(x, "report exclusions must be non-empty, without control characters")?;
        }
        let mut ids = std::collections::BTreeSet::new();
        for f in &self.fields {
            check_name(&f.id, "field ids must be non-empty")?;
            check_name(&f.label, "field labels must be non-empty, without control characters")?;
            if !ids.insert(f.id.as_str()) {
                return Err(ItemError::Invalid("duplicate field id"));
            }
        }
        check_extra(&self.extra, ITEM_KEYS)?;
        for f in &self.fields {
            check_extra(&f.extra, FIELD_KEYS)?;
        }
        for u in &self.urls {
            check_extra(&u.extra, URL_KEYS)?;
        }
        let mut section_ids = std::collections::BTreeSet::new();
        for sec in &self.sections {
            check_name(&sec.id, "section ids must be non-empty")?;
            check_name(
                &sec.label,
                "section labels must be non-empty, without control characters",
            )?;
            if !section_ids.insert(sec.id.as_str()) {
                return Err(ItemError::Invalid("duplicate section id"));
            }
            check_extra(&sec.extra, SECTION_KEYS)?;
        }
        if self
            .fields
            .iter()
            .any(|f| f.section.as_ref().is_some_and(|s| !section_ids.contains(s.as_str())))
        {
            return Err(ItemError::Invalid("a field names a section the item doesn't have"));
        }
        let hex_of = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let mut attachment_ids = std::collections::BTreeSet::new();
        for a in &self.attachments {
            check_name(
                &a.name,
                "attachment names must be non-empty, without control characters",
            )?;
            if !hex_of(&a.id, 32) || !attachment_ids.insert(a.id.as_str()) {
                return Err(ItemError::Invalid("attachment ids must be unique 32-character hex"));
            }
            if !hex_of(&a.digest, 64) || !a.chunks.iter().all(|c| hex_of(c, 32)) {
                return Err(ItemError::Invalid("invalid attachment digest or chunk id"));
            }
            // At least one chunk: an empty file is one empty chunk.
            if a.chunks.len() as u64 != a.size.div_ceil(ATTACHMENT_CHUNK).max(1) {
                return Err(ItemError::Invalid("attachment size and chunk count disagree"));
            }
            check_extra(&a.extra, ATTACHMENT_KEYS)?;
        }
        if let Some(e) = &self.expires
            && !is_date(e)
        {
            return Err(ItemError::Invalid("expiry must be a date (YYYY-MM-DD)"));
        }
        Ok(())
    }

    /// Index of a field: by id first, then by (case-insensitive) label. Every
    /// operation resolves names this way, so they all pick the same field.
    fn position(&self, name: &str) -> Option<usize> {
        self.fields
            .iter()
            .position(|f| f.id == name)
            .or_else(|| self.fields.iter().position(|f| f.label.eq_ignore_ascii_case(name)))
    }

    /// Find a field by id or (case-insensitive) label.
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.position(name).map(|i| &self.fields[i])
    }

    /// The kind `name` has or would get: the existing field's kind, else the type
    /// template's, else `None` (a new plain field).
    pub fn kind_for(&self, name: &str) -> Option<FieldKind> {
        self.field(name).map(|f| f.kind.clone()).or_else(|| {
            self.kind
                .template()
                .iter()
                .find(|(l, _)| l.eq_ignore_ascii_case(name))
                .map(|(_, k)| k.clone())
        })
    }

    /// True if a value set under `name` must be treated as a secret: the field it
    /// resolves to is concealed, or that field's label or `name` is concealed in the
    /// type's template (e.g. a card `number`, even if stored as plain text) or looks
    /// like a secret.
    pub fn needs_secret(&self, name: &str) -> bool {
        self.secret_by_name(name) || self.field(name).is_some_and(|f| self.is_secret(f))
    }

    /// Whether `f` is a secret: a concealed kind, or a label the item type's template
    /// or the common secret names make secret, whatever kind it was stored with. The
    /// one rule for what is refused on the command line and what is masked in output.
    pub fn is_secret(&self, f: &Field) -> bool {
        f.kind.is_concealed() || self.secret_by_name(&f.label)
    }

    fn secret_by_name(&self, label: &str) -> bool {
        is_secret_label(label)
            || self
                .kind
                .template()
                .iter()
                .any(|(l, k)| l.eq_ignore_ascii_case(label) && k.is_concealed())
    }

    /// The first username-like value, for lists.
    pub fn username(&self) -> Option<&str> {
        ["username", "email", "name", "cardholder", "ssid"]
            .iter()
            .find_map(|l| self.field(l).filter(|f| !self.is_secret(f)))
            .map(|f| f.value.as_str())
    }

    /// Set a field's value, creating it if absent. A new field takes its kind from
    /// `kind`, or from the item type's template, or is plain text.
    pub fn set_field(
        &mut self,
        label: &str,
        value: Zeroizing<String>,
        kind: Option<FieldKind>,
    ) -> Result<(), ItemError> {
        if let Some(i) = self.position(label) {
            let f = &mut self.fields[i];
            f.value = value;
            if let Some(k) = kind {
                f.kind = k;
            }
            return Ok(());
        }
        let kind = kind.or_else(|| self.kind_for(label)).unwrap_or(FieldKind::Text);
        self.push_field(label, value, kind, Map::new())?;
        // Keep template fields in template order, extra fields after them.
        let order = |f: &Field| {
            self.kind
                .template()
                .iter()
                .position(|(l, _)| l.eq_ignore_ascii_case(&f.label))
                .unwrap_or(usize::MAX)
        };
        let mut fields = std::mem::take(&mut self.fields);
        fields.sort_by_key(order);
        self.fields = fields;
        Ok(())
    }

    /// Append a new field, even if another one has the same label, with a fresh id.
    pub fn push_field(
        &mut self,
        label: &str,
        value: Zeroizing<String>,
        kind: FieldKind,
        extra: Map<String, Value>,
    ) -> Result<(), ItemError> {
        // Random ids: never reused after a removal, and two devices adding fields to
        // the same item can't collide when their edits are merged.
        let id = loop {
            let r: [u8; 6] = passback_crypto::rand::array().map_err(|_| ItemError::Rng)?;
            let id = format!("f{}", hex::encode(r));
            if self
                .fields
                .iter()
                .all(|f| f.id != id && !f.label.eq_ignore_ascii_case(&id))
            {
                break id;
            }
        };
        self.fields.push(Field {
            id,
            label: label.to_owned(),
            kind,
            value,
            section: None,
            extra,
        });
        Ok(())
    }

    /// The id of the section labelled `label` (case-insensitive), created if absent.
    pub fn section_named(&mut self, label: &str) -> Result<String, ItemError> {
        let label = label.trim();
        if let Some(s) = self.sections.iter().find(|s| s.label.eq_ignore_ascii_case(label)) {
            return Ok(s.id.clone());
        }
        check_name(label, "section labels must be non-empty, without control characters")?;
        let id = loop {
            let r: [u8; 6] = passback_crypto::rand::array().map_err(|_| ItemError::Rng)?;
            let id = format!("s{}", hex::encode(r));
            if self.sections.iter().all(|s| s.id != id) {
                break id;
            }
        };
        self.sections.push(Section {
            id: id.clone(),
            label: label.to_owned(),
            extra: Map::new(),
        });
        Ok(id)
    }

    /// The label of section `id`.
    pub fn section_label(&self, id: &str) -> Option<&str> {
        self.sections.iter().find(|s| s.id == id).map(|s| s.label.as_str())
    }

    /// Rename a field (by id or label), keeping its id, value, kind, section and extra
    /// keys (references to it keep working). A field secret by its old name stays
    /// secret. `Ok(false)` if there is no such field; refused if another field has
    /// the new name.
    pub fn rename_field(&mut self, name: &str, new: &str) -> Result<bool, ItemError> {
        let Some(i) = self.position(name) else {
            return Ok(false);
        };
        let new = new.trim();
        if new.is_empty() || new.len() > MAX_NAME || new.chars().any(char::is_control) || new.contains('=') {
            return Err(ItemError::Invalid(
                "a field name can't be empty, too long, or hold = or control characters",
            ));
        }
        if self
            .fields
            .iter()
            .enumerate()
            .any(|(j, f)| j != i && f.label.eq_ignore_ascii_case(new))
        {
            return Err(ItemError::Invalid("another field already has that name"));
        }
        let was_secret = self.is_secret(&self.fields[i]);
        let f = &mut self.fields[i];
        f.label = new.to_owned();
        if was_secret && !f.kind.is_concealed() {
            f.kind = FieldKind::Secret;
        }
        Ok(true)
    }

    /// Remove a field by id or label. Returns false if there was none.
    pub fn remove_field(&mut self, name: &str) -> bool {
        let Some(i) = self.position(name) else {
            return false;
        };
        let mut f = self.fields.remove(i);
        f.value.zeroize();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn z(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_owned())
    }

    #[test]
    fn numbers_in_unknown_keys_are_kept_exactly_through_an_edit() {
        let json = br#"{"v":1,"type":"login","title":"T","created":1,"updated":1,
            "big":18446744073709551617,"neg":-18446744073709551617,"dec":0.10000000000000000001,
            "fields":[{"id":"f1","label":"u","kind":"text","value":"me","n":[123456789012345678901234567890]}],
            "urls":[{"url":"https://a.example","p":3.141592653589793238462643383279}]}"#;
        let mut it = Item::from_json(json).unwrap();
        it.title = "T2".into();
        let out = String::from_utf8(it.to_json().unwrap().to_vec()).unwrap();
        for exact in [
            r#""big":18446744073709551617"#,
            r#""neg":-18446744073709551617"#,
            r#""dec":0.10000000000000000001"#,
            r#""n":[123456789012345678901234567890]"#,
            r#""p":3.141592653589793238462643383279"#,
        ] {
            assert!(out.contains(exact), "{exact} not kept in {out}");
        }
    }

    #[test]
    fn objects_that_would_be_read_as_numbers_are_refused() {
        let base = |extra: &str| {
            format!(r#"{{"v":1,"type":"login","title":"T","created":1,"updated":1,{extra}}}"#).into_bytes()
        };
        for bad in [
            r#""future":{"$serde_json::private::Number":"42"}"#,
            r#""future":{"\u0024serde_json::private::Number" : "42"}"#,
            r#""fields":[{"id":"f","label":"l","kind":"text","value":"v","x":{"$serde_json::private::Number":"1"}}]"#,
        ] {
            assert!(Item::from_json(&base(bad)).is_err(), "{bad}");
        }
        // Nor can it be written from code.
        let mut it = Item::new(ItemType::Login, "T", 1);
        let mut obj = Map::new();
        obj.insert(NUMBER_TOKEN.into(), Value::from("42"));
        it.extra.insert("future".into(), Value::Object(obj));
        assert!(it.to_json().is_err());
        // The same text as a value, not a key, is fine and kept.
        let ok = base(r#""future":["$serde_json::private::Number", "a\"b"]"#);
        let it = Item::from_json(&ok).unwrap();
        assert_eq!(it.extra["future"][0], "$serde_json::private::Number");
    }

    #[test]
    fn an_item_nested_deeper_than_the_reader_allows_is_never_written() {
        let mut deep = Value::from(1);
        for _ in 0..130 {
            deep = Value::Array(vec![deep]);
        }
        let mut it = Item::new(ItemType::Login, "T", 1);
        it.extra.insert("future".into(), deep);
        assert!(it.to_json().is_err());
        let mut shallow = Value::from(1);
        for _ in 0..50 {
            shallow = Value::Array(vec![shallow]);
        }
        it.extra.insert("future".into(), shallow);
        assert!(Item::from_json(&it.to_json().unwrap()).is_ok());
    }

    #[test]
    fn expiry_dates_must_exist_on_the_calendar() {
        for ok in ["2027-01-31", "2028-02-29", "2000-02-29", "2027-04-30", "2027-12-31"] {
            assert!(is_date(ok), "{ok}");
        }
        for bad in [
            "2027-02-29",
            "1900-02-29",
            "2027-02-31",
            "2030-04-31",
            "2027-00-10",
            "2027-01-00",
        ] {
            assert!(!is_date(bad), "{bad}");
        }
    }

    #[test]
    fn reserved_names_match_what_is_written_and_cannot_be_used_as_extra_keys() {
        let mut it = Item::new(ItemType::Login, "T", 1);
        it.folder = Some("f".into());
        it.tags = vec!["t".into()];
        it.favorite = true;
        it.notes = Some(z("n"));
        it.expires = Some("2027-01-01".into());
        it.trashed_at = Some(1);
        it.archived = true;
        it.exclude = vec!["weak".into()];
        it.reprompt = true;
        it.links = vec!["12".repeat(16)];
        it.set_field("u", z("x"), None).unwrap();
        let sec = it.section_named("S").unwrap();
        it.fields[0].section = Some(sec);
        it.urls.push(ItemUrl {
            url: "https://a.example".into(),
            match_rule: Some("domain".into()),
            extra: Map::new(),
        });
        it.attachments.push(Attachment {
            id: "ab".repeat(16),
            name: "a.txt".into(),
            size: 1,
            digest: "cd".repeat(32),
            chunks: vec!["ef".repeat(16)],
            extra: Map::new(),
        });
        let j: Value = serde_json::from_slice(&it.to_json().unwrap()).unwrap();
        let keys = |v: &Value| {
            let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            k.sort();
            k
        };
        let sorted = |l: &[&str]| {
            let mut k: Vec<String> = l.iter().map(|s| s.to_string()).collect();
            k.sort();
            k
        };
        assert_eq!(keys(&j), sorted(ITEM_KEYS));
        assert_eq!(keys(&j["fields"][0]), sorted(FIELD_KEYS));
        assert_eq!(keys(&j["urls"][0]), sorted(URL_KEYS));
        assert_eq!(keys(&j["sections"][0]), sorted(SECTION_KEYS));
        assert_eq!(keys(&j["attachments"][0]), sorted(ATTACHMENT_KEYS));

        let mut bad = it.clone();
        bad.extra.insert("v".into(), Value::from(1));
        assert!(bad.to_json().is_err());
        let mut bad = it.clone();
        bad.fields[0].extra.insert("value".into(), Value::from("y"));
        assert!(bad.to_json().is_err());
        let mut bad = it.clone();
        bad.urls[0].extra.insert("match".into(), Value::from("y"));
        assert!(bad.to_json().is_err());
        let mut bad = it.clone();
        bad.sections[0].extra.insert("label".into(), Value::from("y"));
        assert!(bad.to_json().is_err());
        let mut bad = it.clone();
        bad.attachments[0].extra.insert("chunks".into(), Value::from("y"));
        assert!(bad.to_json().is_err());
        // Unknown names are fine.
        let mut good = it;
        good.extra.insert("future".into(), Value::from(1));
        assert!(Item::from_json(&good.to_json().unwrap()).is_ok());
    }

    #[test]
    fn unknown_keys_types_and_kinds_survive_a_roundtrip() {
        let json = br#"{"v":1,"type":"crypto-wallet","title":"Cold","fields":[
            {"id":"f1","label":"seed","kind":"seed-phrase","value":"abandon","hint":"x"}],
            "sections":[{"id":"s1","label":"Recovery"}],"created":1,"updated":2}"#;
        let item = Item::from_json(json).unwrap();
        assert_eq!(item.kind, ItemType::Other("crypto-wallet".into()));
        assert!(item.fields[0].kind.is_concealed(), "an unknown kind must be masked");
        let back: Value = serde_json::from_slice(&item.to_json().unwrap()).unwrap();
        let orig: Value = serde_json::from_slice(json).unwrap();
        assert_eq!(back, orig);
    }

    #[test]
    fn invalid_or_newer_items_are_rejected() {
        let cases: &[(&[u8], &str)] = &[
            (
                br#"{"v":2,"type":"login","title":"x","created":1,"updated":1}"#,
                "too new",
            ),
            (
                br#"{"v":1,"type":"login","title":" ","created":1,"updated":1}"#,
                "blank title",
            ),
            (
                br#"{"v":1,"type":"login","title":"a\nb","created":1,"updated":1}"#,
                "control char",
            ),
            (
                br#"{"v":1,"type":"login","title":"x","folder":"a//b","created":1,"updated":1}"#,
                "empty folder segment",
            ),
            (
                br#"{"v":1,"type":"login","title":"x","expires":"2027-13-01","created":1,"updated":1}"#,
                "bad date",
            ),
            (
                br#"{"v":1,"type":"login","title":"x","created":1,"updated":1,"fields":[
                {"id":"f1","label":"a","kind":"text","value":""},{"id":"f1","label":"b","kind":"text","value":""}]}"#,
                "duplicate field id",
            ),
            (br#"{"v":1,"type":"login","created":1,"updated":1}"#, "missing title"),
            (b"not json", "not json"),
        ];
        for (json, why) in cases {
            assert!(Item::from_json(json).is_err(), "{why} accepted");
        }
        assert_eq!(
            Item::from_json(br#"{"v":9,"type":"login","title":"x","created":1,"updated":1}"#).err(),
            Some(ItemError::TooNew(9))
        );
    }

    #[test]
    fn set_field_uses_the_template_kind_and_order_and_never_reuses_ids() {
        let mut it = Item::new(ItemType::Login, "GitHub", 1);
        it.set_field("password", z("hunter2"), None).unwrap();
        it.set_field("recovery", z("codes"), None).unwrap();
        it.set_field("Username", z("rez"), None).unwrap();
        let got: Vec<(&str, &FieldKind)> = it.fields.iter().map(|f| (f.label.as_str(), &f.kind)).collect();
        assert_eq!(
            got,
            [
                ("Username", &FieldKind::Text),
                ("password", &FieldKind::Secret),
                ("recovery", &FieldKind::Text),
            ]
        );
        it.set_field("PASSWORD", z("new"), None).unwrap();
        assert_eq!(it.field("password").unwrap().value.as_str(), "new");
        assert_eq!(it.username(), Some("rez"));

        // Removing a field (here the last one added) never frees its id for reuse.
        let gone = it.field("recovery").unwrap().id.clone();
        assert!(it.remove_field(&gone));
        for i in 0..50 {
            it.set_field(&format!("extra {i}"), z("x"), None).unwrap();
        }
        assert!(it.fields.iter().all(|f| f.id != gone));
        it.validate().unwrap();
    }

    #[test]
    fn every_operation_resolves_a_name_as_an_id_first() {
        // Field 1's label equals field 2's id: get, set and remove must all pick field 2.
        let json = br#"{"v":1,"type":"note","title":"t","created":1,"updated":1,"fields":[
            {"id":"a","label":"b","kind":"text","value":"one"},{"id":"b","label":"x","kind":"text","value":"two"}]}"#;
        let mut it = Item::from_json(json).unwrap();
        assert_eq!(it.field("b").unwrap().value.as_str(), "two");
        it.set_field("b", z("changed"), None).unwrap();
        assert_eq!(it.fields[0].value.as_str(), "one");
        assert_eq!(it.fields[1].value.as_str(), "changed");
        assert!(it.remove_field("b"));
        assert_eq!(it.fields.len(), 1);
        assert_eq!(it.fields[0].id, "a");
    }

    #[test]
    fn parse_errors_never_quote_the_decrypted_content() {
        for json in [
            &br#"{"v":1,"type":"login","title":"t","created":"PB-CANARY-err","updated":1}"#[..],
            br#"{"v":1,"type":"login","title":"t","created":1,"updated":1,"PB-CANARY-err""#,
            br#"{"v":"PB-CANARY-err"}"#,
        ] {
            let e = Item::from_json(json).unwrap_err().to_string();
            assert!(!e.contains("PB-CANARY"), "{e}");
        }
    }

    #[test]
    fn secret_labels_are_recognized() {
        for l in [
            "password",
            "Master Password",
            "PIN",
            "api key",
            "API_KEY",
            "cvv",
            "private key",
            "Token",
        ] {
            assert!(is_secret_label(l), "{l}");
        }
        for l in ["username", "email", "shipping", "host", "public key", "spinner"] {
            assert!(!is_secret_label(l), "{l}");
        }
    }

    #[test]
    fn debug_output_never_shows_values_or_notes() {
        let mut it = Item::new(ItemType::Login, "t", 1);
        it.set_field("password", z("PB-CANARY-debug"), None).unwrap();
        it.notes = Some(z("PB-CANARY-notes"));
        it.extra
            .insert("future".into(), Value::String("PB-CANARY-extra".into()));
        let url: ItemUrl = serde_json::from_str(r#"{"url":"https://a.example","future":"PB-CANARY-url"}"#).unwrap();
        it.urls.push(url);
        let dbg = format!("{it:?} {:?}", it.urls[0]);
        assert!(!dbg.contains("PB-CANARY"), "{dbg}");
    }
}

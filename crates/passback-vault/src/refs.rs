//! Cross-references (R055): `{REF:<item id>:<field id>}` inside a field value stands
//! for that field's value, resolved when read.
//!
//! The item id is the full 32-hex id; the field id is the field's stable id (labels
//! can change), or `title`, `notes` or `url` for those parts of the item. A value can
//! hold several references among other text. References resolve recursively to a
//! depth of [`MAX_DEPTH`]; a cycle, a missing item or field, or too many references
//! is an error, never a silent empty value. Anything resolved through a secret
//! (a concealed field, a secret-looking label, the notes) makes the result secret.

use zeroize::Zeroizing;

use crate::{
    Result, Vault, VaultError,
    item::{Field, Item},
    items::{Entry, META_ITEM},
};

/// Most references followed in one chain (A → B → … ).
pub const MAX_DEPTH: usize = 5;
/// Most references resolved for one value (all depths together).
pub const MAX_REFS: usize = 64;
/// Longest resolved value, in bytes.
pub const MAX_RESOLVED: usize = 1 << 20;

const OPEN: &str = "{REF:";

/// A resolved value.
pub struct Resolved {
    /// The value with every reference replaced.
    pub value: Zeroizing<String>,
    /// True if any part came from a secret.
    pub secret: bool,
    /// True if any part came from an item that asks for the master password again
    /// (re-prompt follows a value through references).
    pub reprompt: bool,
}

/// Why a reference couldn't be resolved. Never contains a value: the target is
/// named only once the item (and field) it names are known to exist, since the
/// text of a reference that resolves to nothing could be anything (even a secret
/// that happens to look like an id).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("reference{}: {reason}", .target.as_deref().map(|t| format!(" {t}")).unwrap_or_default())]
pub struct RefError {
    /// `item` or `item:field`, ids only, when they exist.
    pub target: Option<String>,
    /// What went wrong.
    pub reason: &'static str,
}

/// Longest field id a reference can name.
pub const MAX_FIELD_ID: usize = 64;
/// Longest reference text: `{REF:` + 32 hex + `:` + field id + `}`.
const MAX_REF_LEN: usize = OPEN.len() + 32 + 1 + MAX_FIELD_ID + 1;

/// True if a field id can be named in a reference (letters, digits, `_`, `-`).
pub fn referable(field_id: &str) -> bool {
    !field_id.is_empty()
        && field_id.len() <= MAX_FIELD_ID
        && field_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The reference text for a field of an item.
pub fn reference(item_id: &[u8; 16], field_id: &str) -> String {
    format!("{OPEN}{}:{field_id}}}", hex::encode(item_id))
}

/// True if `value` contains something that looks like a reference.
pub fn has_refs(value: &str) -> bool {
    value.contains(OPEN)
}

/// A piece of a value: plain text, or a well-formed reference (with its text).
/// `Debug` never shows either: both come from a value that may be secret.
#[derive(Clone, PartialEq, Eq)]
pub enum Token<'a> {
    /// Text kept as is (including anything that only looks like a reference).
    Text(&'a str),
    /// A reference: item id, field id, and the text it was written as.
    Ref([u8; 16], &'a str, &'a str),
}

impl std::fmt::Debug for Token<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Token::Text(t) => write!(f, "Text(<{} bytes>)", t.len()),
            Token::Ref(..) => f.write_str("Ref(<redacted>)"),
        }
    }
}

/// Split a value into text and references, in one pass: each `{REF:` looks ahead at
/// most [`MAX_REF_LEN`] bytes, so the work is linear in the value's length.
pub fn tokens(value: &str) -> Vec<Token<'_>> {
    let mut out = Vec::new();
    let mut rest = value;
    while let Some(at) = rest.find(OPEN) {
        if at > 0 {
            out.push(Token::Text(&rest[..at]));
        }
        let cand = &rest[at..];
        let window = &cand.as_bytes()[..cand.len().min(MAX_REF_LEN)];
        let parsed = window.iter().position(|&b| b == b'}').and_then(|end| {
            // Everything before `}` must be ASCII for a valid reference, so `end` is
            // a char boundary whenever this succeeds.
            let inner = std::str::from_utf8(&window[OPEN.len()..end]).ok()?;
            let (id, field) = inner.split_once(':')?;
            if id.len() != 32 || !referable(field) {
                return None;
            }
            let id: [u8; 16] = hex::decode(id).ok()?.try_into().ok()?;
            Some((id, field, end + 1))
        });
        match parsed {
            Some((id, field, len)) => {
                out.push(Token::Ref(id, field, &cand[..len]));
                rest = &cand[len..];
            }
            None => {
                out.push(Token::Text(OPEN));
                rest = &cand[OPEN.len()..];
            }
        }
    }
    if !rest.is_empty() {
        out.push(Token::Text(rest));
    }
    out
}

struct Walk<'a> {
    vault: &'a Vault,
    resolved: usize,
    secret: bool,
    reprompt: bool,
}

fn push_bounded(out: &mut Zeroizing<String>, s: &str) -> Result<()> {
    if out.len() + s.len() > MAX_RESOLVED {
        return Err(VaultError::Ref(RefError {
            target: None,
            reason: "the resolved value is too long",
        }));
    }
    out.push_str(s);
    Ok(())
}

impl Walk<'_> {
    fn expand(&mut self, value: &str, stack: &mut Vec<([u8; 16], String)>) -> Result<Zeroizing<String>> {
        let mut out = Zeroizing::new(String::with_capacity(value.len().min(MAX_RESOLVED)));
        for tok in tokens(value) {
            let (id, field) = match tok {
                Token::Text(t) => {
                    push_bounded(&mut out, t)?;
                    continue;
                }
                Token::Ref(id, field, _) => (id, field),
            };
            let fail = |target: Option<String>, reason| VaultError::Ref(RefError { target, reason });
            self.resolved += 1;
            if self.resolved > MAX_REFS {
                return Err(fail(None, "too many references"));
            }
            // The stack holds the field being read plus each reference followed.
            if stack.len() > MAX_DEPTH {
                return Err(fail(None, "references nest too deeply"));
            }
            if stack.iter().any(|(i, f)| *i == id && f == field) {
                return Err(fail(None, "references form a cycle"));
            }
            let item = self.vault.by_id(&id)?.ok_or_else(|| fail(None, "no such item"))?.item;
            let (raw, secret) = part(&item, field).ok_or_else(|| fail(Some(hex::encode(id)), "no such field"))?;
            self.secret |= secret;
            self.reprompt |= item.reprompt;
            stack.push((id, field.to_owned()));
            let inner = self.expand(&raw, stack)?;
            stack.pop();
            push_bounded(&mut out, &inner)?;
        }
        Ok(out)
    }
}

/// The value of `field` (an id, or `title`/`notes`/`url`) of `item`, and whether
/// it is secret.
fn part(item: &Item, field: &str) -> Option<(Zeroizing<String>, bool)> {
    if let Some(f) = item.fields.iter().find(|f| f.id == field) {
        return Some((f.value.clone(), item.is_secret(f)));
    }
    match field {
        "title" => Some((Zeroizing::new(item.title.clone()), false)),
        "notes" => item.notes.as_ref().map(|n| (n.clone(), true)),
        "url" => item.urls.first().map(|u| (Zeroizing::new(u.url.clone()), false)),
        _ => None,
    }
}

impl Vault {
    /// The current version of the item with this id, in any vault (trashed ones too;
    /// internal items never).
    pub fn by_id(&self, id: &[u8; 16]) -> Result<Option<Entry>> {
        self.usable()?;
        if *id == META_ITEM {
            return Ok(None);
        }
        // An item moved to another vault keeps its id: the old vault holds only its
        // deletion, so keep looking.
        for v in self.file.vaults() {
            if let Some((version, _)) = v.state().item(id)
                && !v.state().is_deleted(id)
                && let Some(item) = self.decode(v.id(), id, version)?
            {
                return Ok((!item.kind.is_hidden()).then(|| Entry {
                    vault: *v.id(),
                    id: *id,
                    version,
                    item,
                }));
            }
        }
        Ok(None)
    }

    /// Resolve the references in `field` of the item `id` (its own references start
    /// the cycle check). A value without references comes back as is.
    pub fn resolve(&self, id: &[u8; 16], item: &Item, field: &Field) -> Result<Resolved> {
        let mut walk = Walk {
            vault: self,
            resolved: 0,
            secret: item.is_secret(field),
            reprompt: false,
        };
        if !has_refs(&field.value) {
            return Ok(Resolved {
                value: field.value.clone(),
                secret: walk.secret,
                reprompt: false,
            });
        }
        let mut stack = vec![(*id, field.id.clone())];
        let value = walk.expand(&field.value, &mut stack)?;
        Ok(Resolved {
            value,
            secret: walk.secret,
            reprompt: walk.reprompt,
        })
    }

    /// Whether showing `item` (id `id`) needs the master password again: it asks for
    /// it itself, or one of its fields takes a value from an item that does. A
    /// reference that doesn't resolve counts as needing it (it fails closed when read
    /// anyway).
    pub fn needs_reprompt(&self, id: &[u8; 16], item: &Item) -> Result<bool> {
        if item.reprompt {
            return Ok(true);
        }
        for f in item.fields.iter().filter(|f| has_refs(&f.value)) {
            match self.resolve(id, item, f) {
                Ok(r) if !r.reprompt => {}
                _ => return Ok(true),
            }
        }
        Ok(false)
    }
}

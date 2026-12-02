//! Search (R058): a small query language over decrypted items, evaluated in memory
//! and never indexed to disk.
//!
//! A query is a list of terms, all of which must match:
//!
//! - `word`, `"quoted phrase"`: case-insensitive substring of the title, folder,
//!   tags, URLs, attachment names or a non-secret field value (and the notes, if
//!   asked for);
//! - `/regex/`: the same places, with a regular expression (linear time, size
//!   limited, case-insensitive);
//! - `type:login`, `tag:dev`, `folder:Work` (and its subfolders), `url:github.com`,
//!   `field:LABEL` (has a non-secret field) or `field:LABEL=VALUE` (its value contains
//!   VALUE), `vault:NAME`, `is:favorite|archived|trash|expired|template`;
//! - `-term`: any of the above, negated.
//!
//! Secret values (concealed fields, secret-looking labels, one-time seeds) are never
//! searched: a match would tell what they contain. Nor are fields holding a
//! cross-reference (it may lead to a secret). Notes are secret too and are only
//! searched when the caller asks. Trashed and archived items are left out unless the
//! query asks for them with `is:trash` / `is:archived`.

use regex::{Regex, RegexBuilder};

use crate::item::{Item, ItemType};

/// Longest accepted query, in bytes.
pub const MAX_QUERY: usize = 1024;
/// Most terms in one query.
pub const MAX_TERMS: usize = 32;
/// Compiled size limit of a `/regex/` (bytes).
const REGEX_SIZE: usize = 1 << 20;

/// Why a query was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid search: {0}")]
pub struct SearchError(pub String);

fn bad(m: impl Into<String>) -> SearchError {
    SearchError(m.into())
}

/// Item states `is:` can ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Is {
    /// Marked favorite.
    Favorite,
    /// Archived.
    Archived,
    /// In the trash.
    Trash,
    /// Expiry date before today.
    Expired,
    /// A template.
    Template,
}

/// What one term tests.
#[derive(Debug, Clone)]
pub enum Test {
    /// Substring anywhere searchable (lowercased needle).
    Text(String),
    /// Regular expression anywhere searchable.
    Regex(Regex),
    /// Item type.
    Type(ItemType),
    /// Tag, exact (case-insensitive).
    Tag(String),
    /// Folder or a subfolder of it (lowercased, no outer `/`).
    Folder(String),
    /// URL contains (lowercased).
    Url(String),
    /// Has a non-secret field with this label; its value contains the second part.
    Field(String, Option<String>),
    /// In the vault with this name (compared by the caller, lowercased).
    Vault(String),
    /// State.
    Is(Is),
}

/// One term: a test, maybe negated.
#[derive(Debug, Clone)]
pub struct Term {
    /// Negated with a leading `-`.
    pub negated: bool,
    /// The test.
    pub test: Test,
}

/// A parsed query.
#[derive(Debug, Clone, Default)]
pub struct Query {
    /// Every term must hold.
    pub terms: Vec<Term>,
}

/// Facts about an item that aren't in the item itself.
pub struct Context<'a> {
    /// Today, `YYYY-MM-DD` (for `is:expired`).
    pub today: &'a str,
    /// Name of the item's vault, lowercased.
    pub vault_name: &'a str,
    /// Search the notes too.
    pub notes: bool,
}

fn fold(s: &str) -> String {
    s.to_lowercase()
}

/// Split into raw tokens: whitespace separates, `"..."` groups (no escapes), and a
/// `/.../` token keeps its spaces. A `-` or `key:` prefix stays on the token.
fn tokens(q: &str) -> Result<Vec<String>, SearchError> {
    let mut out = Vec::new();
    let mut chars = q.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        let mut tok = String::new();
        // A token is read up to unquoted whitespace; quotes and slashes open spans.
        let mut in_quote = false;
        let mut in_regex = false;
        while let Some(&c) = chars.peek() {
            if !in_quote && !in_regex && c.is_whitespace() {
                break;
            }
            chars.next();
            match c {
                '"' if !in_regex => in_quote = !in_quote,
                '/' if !in_quote && (in_regex || tok.is_empty() || tok == "-") => {
                    in_regex = !in_regex;
                    tok.push(c);
                    continue;
                }
                '\\' if in_regex => {
                    tok.push(c);
                    if let Some(n) = chars.next() {
                        tok.push(n);
                    }
                    continue;
                }
                _ => {}
            }
            if c != '"' || in_regex {
                tok.push(c);
            } else if !in_quote {
                // Closing quote: mark the token as quoted so `key:"a b"` and `"a:b"`
                // are told apart below.
                tok.push('\u{0}');
            } else {
                tok.push('\u{1}');
            }
        }
        if in_quote {
            return Err(bad("unclosed quote"));
        }
        if in_regex {
            return Err(bad("unclosed /regex/"));
        }
        out.push(tok);
    }
    Ok(out)
}

impl Query {
    /// Parse a query. An empty query matches everything (subject to the default
    /// trash/archive rule).
    pub fn parse(q: &str) -> Result<Self, SearchError> {
        if q.len() > MAX_QUERY {
            return Err(bad(format!("the query is longer than {MAX_QUERY} bytes")));
        }
        if q.chars()
            .any(|c| c.is_control() && !c.is_whitespace() || c == '\u{0}' || c == '\u{1}')
        {
            return Err(bad("control characters"));
        }
        let toks = tokens(q)?;
        if toks.len() > MAX_TERMS {
            return Err(bad(format!("more than {MAX_TERMS} terms")));
        }
        let mut terms = Vec::new();
        for raw in toks {
            let (negated, body) = match raw.strip_prefix('-') {
                Some(rest) if !rest.is_empty() => (true, rest),
                _ => (false, raw.as_str()),
            };
            terms.push(Term {
                negated,
                test: test(body)?,
            });
        }
        Ok(Self { terms })
    }

    /// True if any term asks for trashed items (then they are included).
    pub fn wants(&self, state: Is) -> bool {
        self.terms
            .iter()
            .any(|t| !t.negated && matches!(t.test, Test::Is(s) if s == state))
    }

    /// Does `item` match? Trashed and archived items only match when asked for.
    pub fn matches(&self, item: &Item, cx: &Context<'_>) -> bool {
        if item.trashed_at.is_some() && !self.wants(Is::Trash) {
            return false;
        }
        if item.archived && !self.wants(Is::Archived) && !self.wants(Is::Trash) {
            return false;
        }
        self.terms.iter().all(|t| t.test.holds(item, cx) != t.negated)
    }
}

/// Strip the quote markers `tokens` left, returning the text and whether any part
/// was quoted.
fn unquote(s: &str) -> (String, bool) {
    let quoted = s.contains(['\u{0}', '\u{1}']);
    (s.replace(['\u{0}', '\u{1}'], ""), quoted)
}

fn test(body: &str) -> Result<Test, SearchError> {
    if let Some(inner) = body.strip_prefix('/') {
        let pat = inner.strip_suffix('/').ok_or_else(|| bad("unclosed /regex/"))?;
        if pat.is_empty() {
            return Err(bad("empty /regex/"));
        }
        let re = RegexBuilder::new(pat)
            .case_insensitive(true)
            .size_limit(REGEX_SIZE)
            .dfa_size_limit(REGEX_SIZE)
            .nest_limit(64)
            .build()
            // The pattern is the user's own input; regex errors quote it, so keep only
            // the first line (the reason), never a value from the vault.
            .map_err(|e| {
                bad(format!(
                    "bad /regex/: {}",
                    e.to_string().lines().last().unwrap_or("syntax")
                ))
            })?;
        return Ok(Test::Regex(re));
    }
    // `key:value`, unless the colon is inside quotes.
    let first_quote = body.find(['\u{0}', '\u{1}']).unwrap_or(body.len());
    if let Some(colon) = body.find(':').filter(|&c| c < first_quote) {
        let key = body[..colon].to_ascii_lowercase();
        let (value, _) = unquote(&body[colon + 1..]);
        let value = value.trim();
        let need = |v: &str| {
            if v.is_empty() {
                Err(bad(format!("{key}: needs a value")))
            } else {
                Ok(fold(v))
            }
        };
        return Ok(match key.as_str() {
            "type" => Test::Type(ItemType::parse_known(value).ok_or_else(|| bad(format!("unknown type {value:?}")))?),
            "tag" => Test::Tag(need(value)?),
            "folder" => Test::Folder(need(value.trim_matches('/'))?),
            "url" => Test::Url(need(value)?),
            "vault" => Test::Vault(need(value)?),
            "field" => {
                let (label, want) = match value.split_once('=') {
                    Some((l, v)) => (l.trim(), Some(fold(v))),
                    None => (value, None),
                };
                Test::Field(need(label)?, want)
            }
            "is" => Test::Is(match value.to_ascii_lowercase().as_str() {
                "favorite" | "fav" => Is::Favorite,
                "archived" => Is::Archived,
                "trash" | "trashed" => Is::Trash,
                "expired" => Is::Expired,
                "template" => Is::Template,
                _ => return Err(bad(format!("unknown is:{value}"))),
            }),
            // Not a known key: the whole token is plain text (e.g. "10:30").
            _ => Test::Text(fold(&unquote(body).0)),
        });
    }
    let (text, _) = unquote(body);
    if text.is_empty() {
        return Err(bad("empty term"));
    }
    Ok(Test::Text(fold(&text)))
}

/// A field search may look at: not secret, and holding no reference (what it
/// resolves to, possibly a secret, is only known with the vault; search never
/// resolves references, so their fields are left out whole).
fn searchable_field(item: &Item, f: &crate::item::Field) -> bool {
    !item.is_secret(f) && !crate::refs::has_refs(&f.value)
}

/// Every searchable text of an item: never a secret value.
fn searchable(item: &Item, notes: bool) -> impl Iterator<Item = &str> {
    std::iter::once(item.title.as_str())
        .chain(item.folder.as_deref())
        .chain(item.tags.iter().map(String::as_str))
        .chain(item.urls.iter().map(|u| u.url.as_str()))
        .chain(item.attachments.iter().map(|a| a.name.as_str()))
        .chain(
            item.fields
                .iter()
                .filter(|f| searchable_field(item, f))
                .map(|f| f.value.as_str()),
        )
        .chain(item.notes.as_ref().filter(|_| notes).map(|n| n.as_str()))
}

impl Test {
    fn holds(&self, item: &Item, cx: &Context<'_>) -> bool {
        match self {
            Test::Text(needle) => searchable(item, cx.notes).any(|s| fold(s).contains(needle.as_str())),
            Test::Regex(re) => searchable(item, cx.notes).any(|s| re.is_match(s)),
            Test::Type(k) => &item.kind == k,
            Test::Tag(t) => item.tags.iter().any(|x| fold(x) == *t),
            Test::Folder(want) => item.folder.as_ref().is_some_and(|f| {
                let f = fold(f);
                f == *want || f.strip_prefix(want.as_str()).is_some_and(|r| r.starts_with('/'))
            }),
            Test::Url(u) => item.urls.iter().any(|x| fold(&x.url).contains(u.as_str())),
            Test::Field(label, want) => item.fields.iter().any(|f| {
                searchable_field(item, f)
                    && fold(&f.label) == *label
                    && want.as_ref().is_none_or(|w| fold(&f.value).contains(w.as_str()))
            }),
            Test::Vault(name) => cx.vault_name == name,
            Test::Is(Is::Favorite) => item.favorite,
            Test::Is(Is::Archived) => item.archived,
            Test::Is(Is::Trash) => item.trashed_at.is_some(),
            Test::Is(Is::Expired) => item.expires.as_deref().is_some_and(|d| d < cx.today),
            Test::Is(Is::Template) => item.kind == ItemType::Template,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::{FieldKind, ItemUrl};
    use zeroize::Zeroizing;

    fn item() -> Item {
        let mut it = Item::new(ItemType::Login, "GitHub Work", 1);
        it.folder = Some("Work/Dev".into());
        it.tags = vec!["Dev".into(), "code".into()];
        it.urls.push(ItemUrl {
            url: "https://github.com/login".into(),
            match_rule: None,
            extra: Default::default(),
        });
        it.set_field("username", Zeroizing::new("rez".into()), None).unwrap();
        it.set_field("password", Zeroizing::new("hunter2-secret".into()), None)
            .unwrap();
        it.set_field("pin hint", Zeroizing::new("cat name".into()), Some(FieldKind::Secret))
            .unwrap();
        it.set_field("note", Zeroizing::new("plain words".into()), None)
            .unwrap();
        it.notes = Some(Zeroizing::new("recovery codes in the safe".into()));
        it.expires = Some("2026-01-01".into());
        it
    }

    fn hit(q: &str) -> bool {
        hit_with(q, false)
    }

    fn hit_with(q: &str, notes: bool) -> bool {
        let cx = Context {
            today: "2026-06-01",
            vault_name: "personal",
            notes,
        };
        Query::parse(q).unwrap().matches(&item(), &cx)
    }

    #[test]
    fn words_phrases_and_filters() {
        for q in [
            "",
            "github",
            "GITHUB work",
            "\"hub wo\"",
            "rez",
            "plain",
            "dev",
            "type:login",
            "tag:dev",
            "TAG:Code",
            "folder:work",
            "folder:/Work/Dev/",
            "url:github.com",
            "field:username",
            "field:username=re",
            "field:\"note\"=\"plain w\"",
            "vault:Personal",
            "is:expired",
            "-type:note",
            "-tag:x",
            "/git.*work/",
            "/^https://github/",
            "-/gitlab/",
        ] {
            assert!(hit(q), "{q}");
        }
        for q in [
            "gitlab",
            "type:note",
            "tag:de",
            "folder:wor",
            "folder:dev",
            "url:gitlab",
            "field:username=x",
            "vault:other",
            "is:favorite",
            "is:template",
            "-github",
            "github -dev",
            "/^hub/",
        ] {
            assert!(!hit(q), "{q}");
        }
    }

    #[test]
    fn secret_values_and_notes_are_never_searched_unless_notes_are_asked_for() {
        for q in [
            "hunter2",
            "/hunter/",
            "field:password",
            "field:password=hunter",
            "cat name",
            "field:\"pin hint\"",
            "recovery",
        ] {
            assert!(!hit(q), "{q}");
        }
        assert!(hit_with("recovery", true));
        assert!(hit_with("/safe$/", true));
        assert!(!hit_with("hunter2", true));
    }

    #[test]
    fn trash_and_archive_only_when_asked() {
        let cx = Context {
            today: "2026-06-01",
            vault_name: "v",
            notes: false,
        };
        let mut it = item();
        it.archived = true;
        assert!(!Query::parse("github").unwrap().matches(&it, &cx));
        assert!(Query::parse("github is:archived").unwrap().matches(&it, &cx));
        it.archived = false;
        it.trashed_at = Some(5);
        assert!(!Query::parse("github").unwrap().matches(&it, &cx));
        assert!(!Query::parse("-is:trash").unwrap().matches(&it, &cx));
        assert!(Query::parse("is:trash github").unwrap().matches(&it, &cx));
    }

    #[test]
    fn malformed_queries_are_refused_without_hanging() {
        for q in [
            "\"open",
            "/open",
            "type:nonsense",
            "is:nope",
            "tag:",
            "//",
            "/(/",
            "a\u{7}b",
            &"x ".repeat(MAX_TERMS + 1),
            &"a".repeat(MAX_QUERY + 1),
        ] {
            assert!(Query::parse(q).is_err(), "{q:?}");
        }
        // Exponential-looking patterns run in linear time (or are refused by size).
        let evil = "/(a+)+$/";
        let q = Query::parse(evil).unwrap();
        let mut it = item();
        it.title = format!("{}!", "a".repeat(10_000));
        let cx = Context {
            today: "2026-06-01",
            vault_name: "v",
            notes: false,
        };
        let start = std::time::Instant::now();
        assert!(!q.matches(&it, &cx), "the title ends in '!'");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        assert!(Query::parse(&format!("/{}/", "(a{1000}){1000}")).is_err());
    }

    #[test]
    fn unknown_keys_and_odd_tokens_are_plain_text() {
        let q = Query::parse("10:30 a:b").unwrap();
        assert!(matches!(&q.terms[0].test, Test::Text(t) if t == "10:30"));
        assert!(matches!(&q.terms[1].test, Test::Text(t) if t == "a:b"));
        let q = Query::parse("\"tag:dev\" - -").unwrap();
        assert!(matches!(&q.terms[0].test, Test::Text(t) if t == "tag:dev"));
        assert!(matches!(&q.terms[1].test, Test::Text(t) if t == "-"));
    }
}

//! Security reports (R091-R093, R096): weak, reused and old passwords, offline
//! breach checks against a Pwned Passwords file, and expiring items.
//!
//! Reports read the unlocked vault and never print or return secret values: a
//! finding names the item and field, and says what is wrong. Items can opt out of
//! a check with their `exclude` list (`weak`, `reused`, `old`, `breach`, `expiry`,
//! or `all`); excluded findings are still computed (a reused password is reused for
//! the other items too) and returned marked, so callers decide whether to show them.
//!
//! Only password fields are judged (see [`is_password_field`]): PINs, CVVs, keys
//! and one-time password seeds are secret too, but their strength isn't a
//! password's, and they would flood the report.

use std::{
    collections::{BTreeMap, HashMap},
    io::{Read, Seek, SeekFrom},
};

use passback_crypto::keys::Id;
use zeroize::Zeroizing;

use crate::{
    Result, Vault,
    item::{FieldKind, Item, ItemType},
    items::{Entry, Unreadable},
    strength,
};

/// Check names an item's `exclude` list may hold, in report order.
pub const CHECKS: [&str; 5] = ["weak", "reused", "old", "breach", "expiry"];

/// Excludes an item from every check.
pub const ALL_CHECKS: &str = "all";

/// Default age after which an unchanged password is reported as old.
pub const DEFAULT_OLD_DAYS: u32 = 365;

/// Default look-ahead of the expiry report.
pub const DEFAULT_EXPIRY_DAYS: u32 = 30;

const MS_PER_DAY: u64 = 86_400_000;

/// A civil date: year, month, day.
type Ymd = (i64, i64, i64);

/// True if `item` opted out of `check`.
pub fn excluded(item: &Item, check: &str) -> bool {
    item.exclude.iter().any(|x| x == check || x == ALL_CHECKS)
}

/// True if `f` holds a password the reports judge: a secret field (by the item's
/// own rule, [`Item::is_secret`]) whose label names a password or passphrase, with a
/// value of its own. Values holding a well-formed reference are skipped: pointing at
/// another item's password is deliberate, not reuse, and that password is judged
/// where it is stored. Text that only looks like a reference is judged as text.
pub fn is_password_field(item: &Item, f: &crate::item::Field) -> bool {
    let label = f.label.to_lowercase();
    let words: Vec<&str> = label.split(|c: char| !c.is_alphanumeric()).collect();
    let named = label.contains("password")
        || label.contains("passphrase")
        || words.iter().any(|w| matches!(*w, "pass" | "passwd" | "pwd"));
    named
        && item.is_secret(f)
        && !matches!(f.kind, FieldKind::Totp | FieldKind::Reference)
        && !f.value.is_empty()
        && !crate::refs::tokens(&f.value)
            .iter()
            .any(|t| matches!(t, crate::refs::Token::Ref(..)))
}

/// What is wrong with one field (or, for expiry, one item).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Issue {
    /// zxcvbn score below [`strength::WEAK_BELOW`].
    Weak {
        /// 0 to 4.
        score: u8,
    },
    /// The same value is stored in other password fields.
    Reused {
        /// Group number (1-based), the same for every field sharing the value; its
        /// members are in [`Report::groups`] (kept once per group, not per finding,
        /// so thousands of fields sharing one value stay linear in memory).
        group: usize,
        /// How many fields share the value, this one included.
        size: usize,
    },
    /// The value hasn't changed for at least the configured number of days.
    Old {
        /// Whole days since it was set.
        days: u64,
        /// When it was set (ms since the epoch, from the item's own timestamps).
        since_ms: u64,
    },
    /// The value is in the Pwned Passwords file.
    Breached {
        /// How often it was seen in breaches, as the file says.
        count: u64,
    },
    /// The item (or a card's expiry field) expires within the look-ahead, or did.
    Expiring {
        /// Expiry date, `YYYY-MM-DD` (a month-year field expires at its month's end).
        date: String,
        /// Days from today (negative: already expired).
        days_left: i64,
    },
}

impl Issue {
    /// The check that found it (one of [`CHECKS`]).
    pub fn check(&self) -> &'static str {
        match self {
            Issue::Weak { .. } => "weak",
            Issue::Reused { .. } => "reused",
            Issue::Old { .. } => "old",
            Issue::Breached { .. } => "breach",
            Issue::Expiring { .. } => "expiry",
        }
    }
}

/// One finding. Never holds a secret value.
#[derive(Clone, Debug)]
pub struct Finding {
    /// Vault the item is in.
    pub vault: Id,
    /// Item id.
    pub id: Id,
    /// Item title.
    pub title: String,
    /// Item type.
    pub kind: ItemType,
    /// The field it is about (id, label); `None` for the item's own expiry date.
    pub field: Option<(String, String)>,
    /// What is wrong.
    pub issue: Issue,
    /// The item opted out of this check.
    pub excluded: bool,
}

/// A report's result.
#[derive(Debug, Default)]
pub struct Report {
    /// Fields (health, breach) or items (expiry) looked at, in the selected vault(s).
    pub checked: usize,
    /// Findings, grouped by check, then by title.
    pub findings: Vec<Finding>,
    /// Items this version can't read (written by a newer Passback): not checked.
    pub unreadable: Vec<Unreadable>,
    /// Members of each reuse group (`groups[n - 1]` for group `n`): (item id, field
    /// id), in every vault.
    pub groups: Vec<Vec<(Id, String)>>,
}

/// Which checks `health` runs.
#[derive(Clone, Copy, Debug)]
pub struct HealthOptions {
    /// Report passwords unchanged for this many days; `None` skips the check.
    pub old_days: Option<u32>,
    /// Now, ms since the epoch.
    pub now_ms: u64,
}

/// A password field of a live (not trashed) item.
struct Candidate<'a> {
    entry: &'a Entry,
    field: usize,
}

impl Candidate<'_> {
    fn value(&self) -> &str {
        &self.entry.item.fields[self.field].value
    }
    fn finding(&self, issue: Issue) -> Finding {
        let f = &self.entry.item.fields[self.field];
        Finding {
            vault: self.entry.vault,
            id: self.entry.id,
            title: self.entry.item.title.clone(),
            kind: self.entry.item.kind.clone(),
            field: Some((f.id.clone(), f.label.clone())),
            excluded: excluded(&self.entry.item, issue.check()),
            issue,
        }
    }
}

fn candidates(entries: &[Entry]) -> Vec<Candidate<'_>> {
    entries
        .iter()
        .filter(|e| e.item.trashed_at.is_none())
        .flat_map(|e| {
            e.item
                .fields
                .iter()
                .enumerate()
                .filter(|(_, f)| is_password_field(&e.item, f))
                .map(move |(i, _)| Candidate { entry: e, field: i })
        })
        .collect()
}

fn sort(findings: &mut [Finding]) {
    let rank = |f: &Finding| {
        CHECKS
            .iter()
            .position(|c| *c == f.issue.check())
            .unwrap_or(CHECKS.len())
    };
    findings.sort_by(|a, b| {
        rank(a)
            .cmp(&rank(b))
            .then_with(|| match (&a.issue, &b.issue) {
                (Issue::Reused { group: x, .. }, Issue::Reused { group: y, .. }) => x.cmp(y),
                (Issue::Expiring { days_left: x, .. }, Issue::Expiring { days_left: y, .. }) => x.cmp(y),
                _ => std::cmp::Ordering::Equal,
            })
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
            .then(a.id.cmp(&b.id))
    });
}

impl Vault {
    /// Weak, reused and (optionally) old passwords in live items of vault `only`
    /// (every vault if `None`). Reuse is looked for across every vault: a password
    /// shared with an item elsewhere is still reused.
    pub fn health(&self, only: Option<Id>, opts: HealthOptions) -> Result<Report> {
        let (entries, unreadable) = self.items_and_unreadable()?;
        let all = candidates(&entries);
        let mine = |c: &Candidate<'_>| only.is_none_or(|o| c.entry.vault == o);
        let mut findings = Vec::new();

        for c in all.iter().filter(|c| mine(c)) {
            let it = &c.entry.item;
            let mut context: Vec<&str> = vec![it.title.as_str()];
            context.extend(it.username());
            let st = strength::estimate(c.value(), &context);
            if st.is_weak() {
                findings.push(c.finding(Issue::Weak { score: st.score }));
            }
        }

        // Group by value, borrowing it (no copies of any password are made).
        let mut groups: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (i, c) in all.iter().enumerate() {
            groups.entry(c.value()).or_default().push(i);
        }
        // Reuse is across items: the same value twice in one item (a confirmation
        // field) is not reported.
        let mut shared: Vec<&Vec<usize>> = groups
            .values()
            .filter(|g| g.iter().any(|&i| all[i].entry.id != all[g[0]].entry.id))
            .collect();
        // Number groups in a stable, content-free order: by their first item's title.
        shared.sort_by_key(|g| {
            let c = &all[g[0]];
            (c.entry.item.title.to_lowercase(), c.entry.id, c.field)
        });
        let mut members = Vec::new();
        for g in shared {
            if !g.iter().any(|&i| mine(&all[i])) {
                continue;
            }
            members.push(
                g.iter()
                    .map(|&j| (all[j].entry.id, all[j].entry.item.fields[all[j].field].id.clone()))
                    .collect(),
            );
            for &i in g.iter().filter(|&&i| mine(&all[i])) {
                findings.push(all[i].finding(Issue::Reused {
                    group: members.len(),
                    size: g.len(),
                }));
            }
        }

        if let Some(days) = opts.old_days {
            let limit = u64::from(days) * MS_PER_DAY;
            // Candidates of one item are adjacent: walk each item's history once.
            let mine_all: Vec<&Candidate<'_>> = all.iter().filter(|c| mine(c)).collect();
            for group in mine_all.chunk_by(|a, b| std::ptr::eq(a.entry, b.entry)) {
                let fields: Vec<usize> = group.iter().map(|c| c.field).collect();
                let since = self.values_since(group[0].entry, &fields)?;
                for (c, since) in group.iter().zip(since) {
                    let age = opts.now_ms.saturating_sub(since);
                    if age >= limit {
                        findings.push(c.finding(Issue::Old {
                            days: age / MS_PER_DAY,
                            since_ms: since,
                        }));
                    }
                }
            }
        }

        sort(&mut findings);
        Ok(Report {
            checked: all.iter().filter(|c| mine(c)).count(),
            findings,
            unreadable,
            groups: members,
        })
    }

    /// When each of `fields` (indices into the entry's item) got its current value:
    /// the `updated` time of the oldest version in the unbroken run of versions,
    /// ending with the current one, where the field (same id) holds the same value.
    /// Versions whose content was erased, or that this build can't read, end the run.
    /// The history is walked once for all fields, newest first, and only as far back
    /// as some field is still unchanged; the current version isn't decoded again.
    /// Opening checks nothing new: the whole file was verified when it was opened.
    fn values_since(&self, entry: &Entry, fields: &[usize]) -> Result<Vec<u64>> {
        let mut since = vec![entry.item.updated; fields.len()];
        // Fields still unchanged so far: (position in `fields`, field).
        let mut open: Vec<(usize, &crate::item::Field)> = fields
            .iter()
            .enumerate()
            .map(|(k, &i)| (k, &entry.item.fields[i]))
            .collect();
        // The item's records, indexed once: each older version costs one lookup and is
        // decrypted only if some field may still be unchanged.
        let versions = self.file.item_versions(&entry.vault, &entry.id);
        for version in versions.versions().rev() {
            if open.is_empty() {
                break;
            }
            if version >= entry.version {
                continue; // the current version: `since` already starts at its time
            }
            let old = match versions.open(version)? {
                Some(bytes) if !crate::attachments::is_chunk(&bytes) => match Item::from_json(&bytes) {
                    Ok(old) => old,
                    Err(_) => break,
                },
                _ => break,
            };
            let by_id: std::collections::HashMap<&str, &crate::item::Field> =
                old.fields.iter().map(|g| (g.id.as_str(), g)).collect();
            open.retain(|(k, f)| {
                let same = by_id.get(f.id.as_str()).is_some_and(|g| g.value == f.value);
                if same {
                    since[*k] = since[*k].min(old.updated);
                }
                same
            });
        }
        Ok(since)
    }

    /// Passwords of live items in vault `only` (every vault if `None`) found in a
    /// Pwned Passwords file. Nothing leaves the machine.
    pub fn breach<R: Read + Seek>(&self, only: Option<Id>, pwned: &mut PwnedFile<R>) -> Result<Report> {
        let (entries, unreadable) = self.items_and_unreadable()?;
        let all = candidates(&entries);
        let mut findings = Vec::new();
        let mut checked = 0;
        for c in all.iter().filter(|c| only.is_none_or(|o| c.entry.vault == o)) {
            checked += 1;
            let found = pwned.lookup(&sha1_hex(c.value()))?;
            if let Some(count) = found {
                findings.push(c.finding(Issue::Breached { count }));
            }
        }
        sort(&mut findings);
        Ok(Report {
            checked,
            findings,
            unreadable,
            groups: vec![],
        })
    }

    /// Live items in vault `only` (every vault if `None`) whose expiry date, or a
    /// month-year expiry field (a card's `expiry`), falls within `days` of today, or
    /// is past.
    pub fn expiry(&self, only: Option<Id>, days: u32, now_ms: u64) -> Result<Report> {
        let (entries, unreadable) = self.items_and_unreadable()?;
        let today = (now_ms / MS_PER_DAY) as i64;
        let mut findings = Vec::new();
        let mut checked = 0;
        for e in entries
            .iter()
            .filter(|e| e.item.trashed_at.is_none() && only.is_none_or(|o| e.vault == o))
        {
            checked += 1;
            let mut dates: Vec<(Option<(String, String)>, Ymd)> = Vec::new();
            if let Some(d) = e.item.expires.as_deref().and_then(parse_date) {
                dates.push((None, d));
            }
            for f in &e.item.fields {
                let label = f.label.to_lowercase();
                // A secret field's value is never shown, not even as a date.
                if f.kind == FieldKind::MonthYear
                    && !e.item.is_secret(f)
                    && (label.contains("expir") || label == "expires" || label == "exp")
                    && let Some(d) = parse_month_end(&f.value)
                {
                    dates.push((Some((f.id.clone(), f.label.clone())), d));
                }
            }
            for (field, (y, m, d)) in dates {
                let left = days_from_civil(y, m, d) - today;
                if left <= i64::from(days) {
                    findings.push(Finding {
                        vault: e.vault,
                        id: e.id,
                        title: e.item.title.clone(),
                        kind: e.item.kind.clone(),
                        field,
                        excluded: excluded(&e.item, "expiry"),
                        issue: Issue::Expiring {
                            date: format!("{y:04}-{m:02}-{d:02}"),
                            days_left: left,
                        },
                    });
                }
            }
        }
        sort(&mut findings);
        Ok(Report {
            checked,
            findings,
            unreadable,
            groups: vec![],
        })
    }
}

/// Upper-case hex SHA-1 of `password`, the key of the Pwned Passwords files. This is
/// their format (plain SHA-1, no domain label); it never leaves the process.
pub fn sha1_hex(password: &str) -> Zeroizing<[u8; 40]> {
    use sha1::{Digest, Sha1};
    let digest = Zeroizing::new(<[u8; 20]>::from(Sha1::digest(password.as_bytes())));
    let mut out = Zeroizing::new([0u8; 40]);
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for (i, b) in digest.iter().enumerate() {
        out[2 * i] = HEX[usize::from(b >> 4)];
        out[2 * i + 1] = HEX[usize::from(b & 0xf)];
    }
    out
}

/// Problems with a Pwned Passwords file.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PwnedError {
    /// Not the SHA-1 file (`HASH:COUNT` lines, sorted by hash).
    #[error("not a Pwned Passwords SHA-1 file ({0})")]
    Format(&'static str),
    /// The lines aren't sorted by hash, so it can't be searched.
    #[error("the Pwned Passwords file isn't sorted by hash (download the version ordered by hash)")]
    Unsorted,
    /// Reading failed.
    #[error("cannot read the Pwned Passwords file: {0}")]
    Io(String),
}

/// Most bytes a line may take, its line end included: 40 hex, `:`, a count of up
/// to 20 digits, CRLF. Longer lines are refused.
pub const MAX_LINE: usize = 64;

/// Files up to this size are checked line by line when opened (format and order).
pub const FULL_CHECK_BELOW: u64 = 1 << 20;

/// Lines sampled across a larger file when it is opened, to check its order.
const SAMPLES: u64 = 256;

/// A Pwned Passwords SHA-1 file ("ordered by hash"): one `HASH:COUNT` line per
/// password hash, sorted, as written by Troy Hunt's downloader. Searched by binary
/// search over byte offsets, so a file of tens of GB needs about 32 small reads per
/// lookup and is never loaded.
///
/// Order: a binary search can only trust a sorted file, and proving a 40 GB file
/// sorted means reading all of it. Small files ([`FULL_CHECK_BELOW`]) are checked
/// completely. Larger ones are sampled at [`SAMPLES`] places (each with its next
/// line), which catches the realistic mistake, the other download ordered by count;
/// every line a lookup visits is checked against the bounds seen so far. A file
/// crafted to be unsorted only between samples can still hide entries, but so can
/// a file that simply leaves them out: the file is the user's own choice.
pub struct PwnedFile<R> {
    inner: R,
    len: u64,
}

/// One parsed line: its hash (upper case) and count, and where the next line starts.
struct Line {
    hash: [u8; 40],
    count: u64,
    next: u64,
}

impl<R: Read + Seek> PwnedFile<R> {
    /// Check the format and order (see the type's doc) and remember the size.
    /// Refuses the NTLM file, a file ordered by count, and anything else that isn't
    /// sorted `HASH:COUNT` lines.
    pub fn new(mut inner: R) -> std::result::Result<Self, PwnedError> {
        let len = inner.seek(SeekFrom::End(0)).map_err(io)?;
        let mut me = Self { inner, len };
        if len == 0 {
            return Err(PwnedError::Format("empty"));
        }
        let mut prev: Option<[u8; 40]> = None;
        let mut in_order = |h: [u8; 40]| {
            if prev.is_some_and(|p| h <= p) {
                return Err(PwnedError::Unsorted);
            }
            prev = Some(h);
            Ok(())
        };
        if len < FULL_CHECK_BELOW {
            let mut pos = 0;
            while pos < len {
                let l = me.line_at(pos)?;
                in_order(l.hash)?;
                pos = l.next;
            }
        } else {
            let mut last_start = None;
            for k in 0..SAMPLES {
                let at = len / SAMPLES * k;
                let start = if at == 0 { 0 } else { me.next_line_start(at)? };
                if start >= len || last_start.is_some_and(|s| start <= s) {
                    continue;
                }
                let l = me.line_at(start)?;
                in_order(l.hash)?;
                last_start = Some(start);
                if l.next < len {
                    let n = me.line_at(l.next)?;
                    in_order(n.hash)?;
                    last_start = Some(l.next);
                }
            }
        }
        Ok(me)
    }

    /// The count for `hash` (40 hex characters, any case), or `None` if absent.
    pub fn lookup(&mut self, hash: &[u8; 40]) -> std::result::Result<Option<u64>, PwnedError> {
        let mut want = *hash;
        want.make_ascii_uppercase();
        let want = Zeroizing::new(want);
        // Invariant: `lo` is a line start, `hi` is a line start or the end, and the
        // line, if present, starts in [lo, hi). `lo_hash`/`hi_hash` bound what lines
        // in that range may hold; a line outside them means the file isn't sorted.
        let (mut lo, mut hi) = (0u64, self.len);
        let mut lo_hash: Option<[u8; 40]> = None;
        let mut hi_hash: Option<[u8; 40]> = None;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let start = if mid == lo { lo } else { self.next_line_start(mid)? };
            if start >= hi {
                // No line starts in [mid, hi), so a line longer than hi - mid
                // covers it; lines are at most MAX_LINE bytes, so fewer than
                // 2 * MAX_LINE bytes remain: scan them in order.
                let mut pos = lo;
                let mut prev = lo_hash;
                while pos < hi {
                    let l = self.line_at(pos)?;
                    self.check_bounds(&l.hash, &prev, &hi_hash)?;
                    if l.hash == *want {
                        return Ok(Some(l.count));
                    }
                    prev = Some(l.hash);
                    pos = l.next;
                }
                return Ok(None);
            }
            let l = self.line_at(start)?;
            self.check_bounds(&l.hash, &lo_hash, &hi_hash)?;
            match l.hash.cmp(&want) {
                std::cmp::Ordering::Equal => return Ok(Some(l.count)),
                std::cmp::Ordering::Greater => {
                    hi = start;
                    hi_hash = Some(l.hash);
                }
                std::cmp::Ordering::Less => {
                    lo = l.next;
                    lo_hash = Some(l.hash);
                }
            }
        }
        Ok(None)
    }

    fn check_bounds(
        &self,
        h: &[u8; 40],
        lo: &Option<[u8; 40]>,
        hi: &Option<[u8; 40]>,
    ) -> std::result::Result<(), PwnedError> {
        if lo.is_some_and(|l| *h <= l) || hi.is_some_and(|u| *h >= u) {
            return Err(PwnedError::Unsorted);
        }
        Ok(())
    }

    /// Read up to `buf.len()` bytes at `pos` (fewer only at the end).
    fn read_at(&mut self, pos: u64, buf: &mut [u8]) -> std::result::Result<usize, PwnedError> {
        self.inner.seek(SeekFrom::Start(pos)).map_err(io)?;
        let mut n = 0;
        while n < buf.len() {
            match self.inner.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io(e)),
            }
        }
        Ok(n)
    }

    /// The first line start at or after `pos` (`pos` > 0), or the end of the file.
    fn next_line_start(&mut self, pos: u64) -> std::result::Result<u64, PwnedError> {
        let mut buf = [0u8; MAX_LINE + 1];
        // Start one byte early: if that byte ends a line, `pos` itself starts one.
        let n = self.read_at(pos - 1, &mut buf)?;
        match buf[..n].iter().position(|&b| b == b'\n') {
            Some(i) => Ok(pos + i as u64),
            None if (pos - 1) + n as u64 >= self.len => Ok(self.len),
            None => Err(PwnedError::Format("line too long")),
        }
    }

    fn line_at(&mut self, pos: u64) -> std::result::Result<Line, PwnedError> {
        let mut buf = [0u8; MAX_LINE];
        let n = self.read_at(pos, &mut buf)?;
        let (text, next) = match buf[..n].iter().position(|&b| b == b'\n') {
            Some(i) => (&buf[..i], pos + i as u64 + 1),
            None if pos + n as u64 >= self.len => (&buf[..n], self.len),
            None => return Err(PwnedError::Format("line too long")),
        };
        let text = text.strip_suffix(b"\r").unwrap_or(text);
        let colon = text
            .iter()
            .position(|&b| b == b':')
            .ok_or(PwnedError::Format("a line has no ':'"))?;
        let (h, c) = (&text[..colon], &text[colon + 1..]);
        if h.len() == 32 && h.iter().all(u8::is_ascii_hexdigit) {
            return Err(PwnedError::Format("this is the NTLM file; download the SHA-1 one"));
        }
        if h.len() != 40 || !h.iter().all(u8::is_ascii_hexdigit) {
            return Err(PwnedError::Format("a hash isn't 40 hex characters"));
        }
        let count = std::str::from_utf8(c)
            .ok()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(PwnedError::Format("a count isn't a number"))?;
        let mut hash = [0u8; 40];
        hash.copy_from_slice(h);
        hash.make_ascii_uppercase();
        Ok(Line { hash, count, next })
    }
}

fn io(e: std::io::Error) -> PwnedError {
    PwnedError::Io(e.to_string())
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date (proleptic Gregorian) of a day count since 1970-01-01.
pub(crate) fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

pub(crate) fn month_len(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        _ => 28,
    }
}

fn parse_date(s: &str) -> Option<Ymd> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| {
        let t = &s[r];
        t.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| t.parse::<i64>().ok())
            .flatten()
    };
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    ((1..=12).contains(&m) && (1..=month_len(y, m)).contains(&d)).then_some((y, m, d))
}

/// `YYYY-MM` (also `MM/YY`, `MM/YYYY`, as cards print it) → the month's last day.
fn parse_month_end(s: &str) -> Option<Ymd> {
    let s = s.trim();
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|c| c.is_ascii_digit());
    let (y, m) = if let Some((y, m)) = s.split_once('-') {
        (digits(y) && y.len() == 4 && digits(m) && m.len() == 2).then_some((y.parse().ok()?, m.parse().ok()?))?
    } else if let Some((m, y)) = s.split_once('/') {
        if !(digits(m) && m.len() <= 2 && digits(y)) {
            return None;
        }
        let y: i64 = match y.len() {
            2 => 2000 + y.parse::<i64>().ok()?,
            4 => y.parse().ok()?,
            _ => return None,
        };
        (y, m.parse().ok()?)
    } else {
        return None;
    };
    (1..=12).contains(&m).then(|| (y, m, month_len(y, m)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn file(lines: &[&str]) -> PwnedFile<Cursor<Vec<u8>>> {
        PwnedFile::new(Cursor::new(lines.join("\r\n").into_bytes())).unwrap()
    }

    fn h(s: &str) -> [u8; 40] {
        s.as_bytes().try_into().unwrap()
    }

    #[test]
    fn sha1_matches_the_published_pwned_passwords_key() {
        // SHA-1("password"), the best-known entry of the Pwned Passwords list.
        assert_eq!(&*sha1_hex("password"), b"5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
    }

    #[test]
    fn binary_search_finds_every_line_and_nothing_else() {
        // Hashes 00..FF (2 hex + 38 zeros), varying count widths so line lengths differ.
        for step in 1..=7u32 {
            let lines: Vec<String> = (0u32..=255)
                .step_by(step as usize)
                .map(|i| format!("{i:02X}{}:{}", "0".repeat(38), 7u64.pow(i % 13)))
                .collect();
            let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
            for trailing in ["", "\r\n", "\n"] {
                let mut bytes = refs.join("\r\n").into_bytes();
                bytes.extend_from_slice(trailing.as_bytes());
                let mut f = PwnedFile::new(Cursor::new(bytes)).unwrap();
                for i in 0u32..=255 {
                    let key = h(&format!("{i:02x}{}", "0".repeat(38)));
                    let want = (i % step == 0).then(|| 7u64.pow(i % 13));
                    assert_eq!(
                        f.lookup(&key).unwrap(),
                        want,
                        "hash {i:02X}, step {step}, trailing {trailing:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn single_line_files_and_bounds() {
        let a = format!("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:{}", u64::MAX);
        let mut f = file(&[&a]);
        assert_eq!(f.lookup(&sha1_hex("password")).unwrap(), Some(u64::MAX));
        assert_eq!(f.lookup(&h(&"0".repeat(40))).unwrap(), None);
        assert_eq!(f.lookup(&h(&"F".repeat(40))).unwrap(), None);
    }

    #[test]
    fn malformed_files_are_refused_not_misread() {
        let bad = |bytes: &[u8]| PwnedFile::new(Cursor::new(bytes.to_vec())).err().unwrap();
        assert_eq!(bad(b""), PwnedError::Format("empty"));
        assert!(matches!(bad(b"8846F7EAEE8FB117AD06BDD830B7586C:1\n"), PwnedError::Format(m) if m.contains("NTLM")));
        assert!(matches!(bad(b"hello world\n"), PwnedError::Format(_)));
        assert!(matches!(
            bad(format!("{}:x\n", "A".repeat(40)).as_bytes()),
            PwnedError::Format(_)
        ));
        assert!(matches!(bad(&[b'A'; 200]), PwnedError::Format(_)));
        // Unsorted files are refused when opened: a binary search over them would
        // miss entries (here the first line, which a lookup never visits).
        let pw = String::from_utf8(sha1_hex("password").to_vec()).unwrap();
        for lines in [
            vec![format!("{pw}:7"), format!("{}:1", "0".repeat(40))],
            vec![format!("{}:1", "A".repeat(40)), format!("{}:1", "A".repeat(40))],
        ] {
            assert_eq!(bad(lines.join("\n").as_bytes()), PwnedError::Unsorted, "{lines:?}");
        }
        // A bad line anywhere in a small file is refused, not only the first one.
        assert!(matches!(
            bad(format!("{}:1\nnope\n", "0".repeat(40)).as_bytes()),
            PwnedError::Format(_)
        ));
    }

    /// Above the full-check size, order is sampled: a sorted file opens and answers,
    /// the same lines ordered by count (here: reversed) are refused.
    #[test]
    fn large_files_are_sampled_for_order() {
        let lines: Vec<String> = (0u32..30_000)
            .map(|i| format!("{:08X}{}:{}", i * 7, "0".repeat(32), i % 1000))
            .collect();
        let sorted = lines.join("\r\n").into_bytes();
        assert!(sorted.len() as u64 > FULL_CHECK_BELOW);
        let mut f = PwnedFile::new(Cursor::new(sorted)).unwrap();
        assert_eq!(
            f.lookup(&h(&format!("{:08X}{}", 7 * 12_345, "0".repeat(32)))).unwrap(),
            Some(345)
        );
        assert_eq!(
            f.lookup(&h(&format!("{:08X}{}", 7 * 12_345 + 1, "0".repeat(32))))
                .unwrap(),
            None
        );
        let reversed: Vec<&str> = lines.iter().rev().map(String::as_str).collect();
        let err = PwnedFile::new(Cursor::new(reversed.join("\r\n").into_bytes())).err();
        assert_eq!(err, Some(PwnedError::Unsorted));
    }

    #[test]
    fn dates_and_card_expiry_months() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(days_from_civil(1969, 12, 31), -1);
        assert_eq!(parse_date("2024-02-29"), Some((2024, 2, 29)));
        assert_eq!(parse_date("2023-02-29"), None);
        assert_eq!(parse_date("2024-2-29"), None);
        assert_eq!(parse_month_end("2024-02"), Some((2024, 2, 29)));
        assert_eq!(parse_month_end("2100-02"), Some((2100, 2, 28)));
        assert_eq!(parse_month_end("04/27"), Some((2027, 4, 30)));
        assert_eq!(parse_month_end("4/2027"), Some((2027, 4, 30)));
        for bad in ["13/27", "2027-13", "2027", "ab/cd", "04/327", "", "+1/27"] {
            assert_eq!(parse_month_end(bad), None, "{bad}");
        }
    }

    #[test]
    fn password_fields_are_chosen_by_label_and_secrecy() {
        use crate::item::Item;
        let z = |s: &str| Zeroizing::new(s.to_owned());
        let mut it = Item::new(ItemType::Login, "T", 0);
        it.set_field("password", z("x"), None).unwrap();
        it.set_field("Wi-Fi Pass", z("x"), Some(FieldKind::Secret)).unwrap();
        it.set_field("pin", z("1234"), None).unwrap();
        it.set_field("old password hint", z("x"), Some(FieldKind::Text))
            .unwrap();
        it.set_field("recovery passphrase", z(""), None).unwrap();
        it.set_field(
            "text password",
            z("hunter2{REF:not a reference"),
            Some(FieldKind::Secret),
        )
        .unwrap();
        it.set_field(
            "db password",
            z("{REF:00112233445566778899aabbccddeeff:p}"),
            Some(FieldKind::Secret),
        )
        .unwrap();
        let picked: Vec<&str> = it
            .fields
            .iter()
            .filter(|f| is_password_field(&it, f))
            .map(|f| f.label.as_str())
            .collect();
        // "old password hint" is secret by its label too (it contains "password"),
        // so it is judged; so is text that only looks like a reference; an empty
        // value and a real reference are not; a PIN is not.
        assert_eq!(picked, ["password", "Wi-Fi Pass", "old password hint", "text password"]);
    }
}

/// Why items were grouped as likely duplicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicateReason {
    /// The same site (host of the first URL) and username.
    SameSite,
    /// The same title (case and surrounding spaces ignored) and username.
    SameTitle,
}

impl DuplicateReason {
    /// Short name for output.
    pub fn as_str(self) -> &'static str {
        match self {
            DuplicateReason::SameSite => "same site and username",
            DuplicateReason::SameTitle => "same title and username",
        }
    }
}

/// Items that look like the same account, saved more than once.
#[derive(Debug)]
pub struct DuplicateGroup {
    /// What they share (the first rule that joined them).
    pub reason: DuplicateReason,
    /// The items (live ones only), oldest first.
    pub items: Vec<Entry>,
}

/// The host of a URL, lowercased, without `www.` (no full URL parsing: enough to
/// see that two logins are for the same site).
pub fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rest = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once(':').map_or(
        host,
        |(h, p)| if p.bytes().all(|b| b.is_ascii_digit()) { h } else { host },
    );
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_owned();
    (!host.is_empty()).then_some(host)
}

/// Group `items` (live, not internal) that share a site and username, or a title and
/// username. Items without a username are never grouped.
pub fn duplicates(items: Vec<Entry>) -> Vec<DuplicateGroup> {
    let mut items: Vec<Entry> = items
        .into_iter()
        .filter(|e| e.item.trashed_at.is_none() && !e.item.kind.is_hidden())
        .collect();
    items.sort_by(|a, b| a.item.created.cmp(&b.item.created).then(a.id.cmp(&b.id)));
    let n = items.len();
    // Union-find over item positions; the reason of the first join is kept per root.
    let mut parent: Vec<usize> = (0..n).collect();
    fn root(p: &mut [usize], mut i: usize) -> usize {
        while p[i] != i {
            p[i] = p[p[i]];
            i = p[i];
        }
        i
    }
    let mut reason: Vec<Option<DuplicateReason>> = vec![None; n];
    for rule in [DuplicateReason::SameSite, DuplicateReason::SameTitle] {
        let mut first: HashMap<(String, String), usize> = HashMap::new();
        for (i, e) in items.iter().enumerate() {
            let Some(user) = e
                .item
                .username()
                .map(|u| u.trim().to_lowercase())
                .filter(|u| !u.is_empty())
            else {
                continue;
            };
            let key = match rule {
                DuplicateReason::SameSite => match e.item.urls.first().and_then(|u| url_host(&u.url)) {
                    Some(h) => h,
                    None => continue,
                },
                DuplicateReason::SameTitle => e.item.title.trim().to_lowercase(),
            };
            match first.entry((key, user)) {
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(i);
                }
                std::collections::hash_map::Entry::Occupied(o) => {
                    let (a, b) = (root(&mut parent, *o.get()), root(&mut parent, i));
                    if a != b {
                        let r = reason[a].or(reason[b]).unwrap_or(rule);
                        parent[b] = a;
                        reason[a] = Some(r);
                    }
                }
            }
        }
    }
    let mut groups: HashMap<usize, Vec<usize>> = HashMap::new();
    for i in 0..n {
        let r = root(&mut parent, i);
        groups.entry(r).or_default().push(i);
    }
    let mut out: Vec<(usize, DuplicateReason, Vec<usize>)> = groups
        .into_iter()
        .filter(|(_, m)| m.len() > 1)
        .map(|(r, m)| (m[0], reason[r].unwrap_or(DuplicateReason::SameTitle), m))
        .collect();
    out.sort_by_key(|(first, _, _)| *first);
    let mut slots: Vec<Option<Entry>> = items.into_iter().map(Some).collect();
    out.into_iter()
        .map(|(_, reason, members)| DuplicateGroup {
            reason,
            items: members.into_iter().filter_map(|i| slots[i].take()).collect(),
        })
        .collect()
}

#[cfg(test)]
mod duplicate_tests {
    use super::*;
    use crate::item::{Item, ItemType, ItemUrl};

    fn login(id: u8, title: &str, user: &str, url: Option<&str>, created: u64) -> Entry {
        let mut it = Item::new(ItemType::Login, title, created);
        if !user.is_empty() {
            it.set_field("username", Zeroizing::new(user.into()), None).unwrap();
        }
        if let Some(u) = url {
            it.urls.push(ItemUrl {
                url: u.into(),
                match_rule: None,
                extra: Default::default(),
            });
        }
        Entry {
            vault: [0; 16],
            id: [id; 16],
            version: 1,
            item: it,
        }
    }

    #[test]
    fn hosts_are_compared_without_scheme_port_path_or_www() {
        for (u, h) in [
            ("https://www.Example.com/login?x=1", "example.com"),
            ("http://user:pw@example.com:8443/a", "example.com"),
            ("example.com", "example.com"),
            ("https://example.com./", "example.com"),
            ("https://[::1]:8080/", "[::1]"),
        ] {
            assert_eq!(url_host(u).as_deref(), Some(h), "{u}");
        }
        assert_eq!(url_host("https:///x"), None);
    }

    #[test]
    fn same_site_or_title_with_the_same_username_are_grouped() {
        let items = vec![
            login(1, "GitHub", "me", Some("https://github.com/login"), 1),
            login(2, "github work", "Me ", Some("https://www.github.com"), 2),
            login(3, "GitHub", "other", Some("https://github.com"), 3),
            login(4, "Bank", "me", None, 4),
            login(5, " bank", "ME", Some("https://bank.example"), 5),
            login(6, "Notes", "", None, 6),
            login(7, "Notes", "", None, 7),
        ];
        let g = duplicates(items);
        let ids: Vec<Vec<u8>> = g.iter().map(|g| g.items.iter().map(|e| e.id[0]).collect()).collect();
        assert_eq!(ids, [vec![1, 2], vec![4, 5]]);
        assert_eq!(g[0].reason, DuplicateReason::SameSite);
        assert_eq!(g[1].reason, DuplicateReason::SameTitle);
    }

    #[test]
    fn groups_chain_across_rules_and_skip_the_trash() {
        let mut items = vec![
            login(1, "A", "u", Some("https://a.example"), 1),
            login(2, "B", "u", Some("https://a.example"), 2),
            login(3, "b", "u", None, 3),
            login(4, "A", "u", None, 4),
        ];
        items[3].item.trashed_at = Some(9);
        let g = duplicates(items);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].items.iter().map(|e| e.id[0]).collect::<Vec<_>>(), [1, 2, 3]);
    }
}

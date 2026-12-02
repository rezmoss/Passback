//! Generated-value history (R065): the last values the generators produced, so a
//! password made for a sign-up form is never lost before it is saved in an item.
//!
//! The history is one internal item (type [`GENERATOR_HISTORY`], never listed or
//! found) holding up to [`HISTORY_LIMIT`] entries as secret fields; an entry keeps
//! its field id for life, so copies of it are recognized. Each record is
//! a new version of it; once it has [`HISTORY_LIMIT`] versions, a fresh item takes
//! the current entries and the old one is deleted, which erases the content of all
//! its versions. So a value dropped from the list leaves the vault file within
//! [`HISTORY_LIMIT`] more records, and clearing erases everything at once.

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::{
    Result, Vault,
    item::{Field, FieldKind, GENERATOR_HISTORY, Item, ItemType},
    items::Entry,
};

/// Entries kept, and versions written before the item is replaced.
pub const HISTORY_LIMIT: usize = 100;

const TIME_KEY: &str = "time";
/// Generation order: one more than the highest stored. Order and retention follow it,
/// not the clock, so a clock set back never makes a new value look old.
const SEQ_KEY: &str = "seq";

/// One remembered value.
pub struct HistoryEntry {
    /// What made it: `password`, `passphrase` or `username`.
    pub kind: String,
    /// The value.
    pub value: Zeroizing<String>,
    /// When (ms since the epoch).
    pub time_ms: u64,
}

impl std::fmt::Debug for HistoryEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryEntry")
            .field("kind", &self.kind)
            .field("value", &"<redacted>")
            .field("time_ms", &self.time_ms)
            .finish()
    }
}

fn entry_of(f: &Field) -> HistoryEntry {
    HistoryEntry {
        kind: f.label.clone(),
        value: f.value.clone(),
        time_ms: time_of(f),
    }
}

fn time_of(f: &Field) -> u64 {
    f.extra.get(TIME_KEY).and_then(Value::as_u64).unwrap_or(0)
}

fn seq_of(f: &Field) -> u64 {
    f.extra.get(SEQ_KEY).and_then(Value::as_u64).unwrap_or(0)
}

/// Fields of every history item, each entry once (an entry keeps its field id when
/// the item is replaced, so two items left by an interrupted replacement overlap),
/// in generation order, oldest first.
fn merged(items: &[Entry]) -> Vec<Field> {
    let mut out: Vec<Field> = Vec::new();
    for e in items {
        for f in &e.item.fields {
            if !out.iter().any(|x| x.id == f.id) {
                out.push(f.clone());
            }
        }
    }
    out.sort_by(|a, b| (seq_of(a), time_of(a), &a.id).cmp(&(seq_of(b), time_of(b), &b.id)));
    out
}

impl Vault {
    /// Every history item in the default vault, oldest first. Normally one; two
    /// after an interrupted replacement (both are read, and the next record merges them).
    fn history_items(&self) -> Result<Vec<Entry>> {
        self.internal_items(GENERATOR_HISTORY)
    }

    /// Remembered values, newest first (at most [`HISTORY_LIMIT`]).
    pub fn generator_history(&self) -> Result<Vec<HistoryEntry>> {
        let mut all: Vec<HistoryEntry> = merged(&self.history_items()?).iter().map(entry_of).collect();
        all.reverse();
        all.truncate(HISTORY_LIMIT);
        Ok(all)
    }

    /// Remember a generated value.
    pub fn record_generated(&mut self, kind: &str, value: &str, now_ms: u64) -> Result<()> {
        let existing = self.history_items()?;
        let mut item = Item::new(ItemType::Other(GENERATOR_HISTORY.into()), "Generator history", now_ms);
        item.fields = merged(&existing);
        let seq = item.fields.last().map_or(0, seq_of).saturating_add(1);
        let mut extra = Map::new();
        extra.insert(TIME_KEY.into(), Value::from(now_ms));
        extra.insert(SEQ_KEY.into(), Value::from(seq));
        item.push_field(kind, Zeroizing::new(value.to_owned()), FieldKind::Secret, extra)?;
        let drop = item.fields.len().saturating_sub(HISTORY_LIMIT);
        item.fields.drain(..drop);
        match existing.as_slice() {
            [one] if self.file.history(&one.vault, &one.id).len() < HISTORY_LIMIT => {
                self.update_item(one, item, now_ms)?;
            }
            _ => {
                // The new item is written first: stopping in between leaves two
                // history items (merged on the next record), never none.
                let vault = self.default_vault()?;
                self.add_item(&vault, item, now_ms)?;
                for old in &existing {
                    self.delete(&old.vault, &old.id, now_ms)?;
                }
            }
        }
        Ok(())
    }

    /// Forget every remembered value; their content is erased from the vault file.
    /// Returns how many entries there were.
    pub fn clear_generator_history(&mut self, now_ms: u64) -> Result<usize> {
        let existing = self.history_items()?;
        let n = merged(&existing).len();
        for old in &existing {
            self.delete(&old.vault, &old.id, now_ms)?;
        }
        Ok(n)
    }
}

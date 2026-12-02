//! The highest HOTP counter used per seed, kept apart from the items holding the
//! seed, so purging the item that last showed a code can't make another copy of the
//! seed (current, or in an earlier version of some item) show that code again.
//!
//! One internal item (type [`HOTP_COUNTERS`], never listed or found): one field per
//! seed, labelled with the seed's fingerprint (a labelled hash, inside the encrypted
//! vault), value the next unused counter. Entries for seeds no readable version of any
//! item holds any more are dropped after a purge, by replacing the item, which erases
//! all its versions; it is also replaced once it has [`MAX_VERSIONS`] versions.

use std::collections::BTreeMap;

use serde_json::Map;
use zeroize::Zeroizing;

use crate::{
    Result, Vault, VaultError,
    item::{FieldKind, HOTP_COUNTERS, Item, ItemType},
    items::Entry,
    otp::{self, Otp},
};

/// Versions written before the item is replaced (and its old versions erased).
const MAX_VERSIONS: usize = 100;

fn counters(items: &[Entry]) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for e in items {
        for f in &e.item.fields {
            if let Ok(c) = f.value.parse::<u64>() {
                let slot = out.entry(f.label.clone()).or_insert(c);
                *slot = (*slot).max(c);
            }
        }
    }
    out
}

impl Vault {
    /// Next unused counter per seed fingerprint.
    pub(crate) fn used_hotp_counters(&self) -> Result<BTreeMap<String, u64>> {
        Ok(counters(&self.internal_items(HOTP_COUNTERS)?))
    }

    /// Record that every counter of `seed` below `next` has been used.
    pub(crate) fn record_hotp_counter(&mut self, seed: &Otp, next: u64, now_ms: u64) -> Result<()> {
        let existing = self.internal_items(HOTP_COUNTERS)?;
        let mut map = counters(&existing);
        let slot = map.entry(seed.fingerprint()).or_insert(next);
        *slot = (*slot).max(next);
        let replace = match existing.as_slice() {
            [one] => self.file.history(&one.vault, &one.id).len() >= MAX_VERSIONS,
            _ => true,
        };
        if replace {
            // Also finishes a prune that stopped midway: entries for seeds gone since
            // aren't carried into the new item.
            let held = self.held_fingerprints();
            map.retain(|k, _| held.contains(k));
        }
        self.write_hotp_counters(existing, &map, replace, now_ms)
    }

    fn held_fingerprints(&self) -> std::collections::BTreeSet<String> {
        self.every_version()
            .iter()
            .flat_map(|i| i.fields.iter())
            .filter_map(|f| otp::parse_hotp(&f.value))
            .map(|(o, _)| o.fingerprint())
            .collect()
    }

    /// Drop entries for seeds no readable version of any item holds (after a purge).
    pub(crate) fn prune_hotp_counters(&mut self, now_ms: u64) -> Result<()> {
        let existing = self.internal_items(HOTP_COUNTERS)?;
        if existing.is_empty() {
            return Ok(());
        }
        let held = self.held_fingerprints();
        let all = counters(&existing);
        let map: BTreeMap<String, u64> = all
            .iter()
            .filter(|(k, _)| held.contains(*k))
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        if map.len() == all.len() && existing.len() == 1 {
            return Ok(());
        }
        self.write_hotp_counters(existing, &map, true, now_ms)
    }

    /// Save `map`: as a new version of the one existing item, or (`replace`) as a new
    /// item, written before the old ones are deleted and erased, so stopping in between
    /// leaves two items (merged by taking the highest), never none.
    fn write_hotp_counters(
        &mut self,
        existing: Vec<Entry>,
        map: &BTreeMap<String, u64>,
        replace: bool,
        now_ms: u64,
    ) -> Result<()> {
        let mut item = Item::new(ItemType::Other(HOTP_COUNTERS.into()), "HOTP counters", now_ms);
        for (fp, c) in map {
            item.push_field(fp, Zeroizing::new(c.to_string()), FieldKind::Text, Map::new())
                .map_err(VaultError::Item)?;
        }
        match existing.as_slice() {
            [one] if !replace => {
                self.update_item(one, item, now_ms)?;
            }
            _ => {
                if !map.is_empty() {
                    let vault = self.default_vault()?;
                    self.add_item(&vault, item, now_ms)?;
                }
                for old in &existing {
                    self.delete(&old.vault, &old.id, now_ms)?;
                }
            }
        }
        Ok(())
    }
}

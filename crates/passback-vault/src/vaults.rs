//! Named vaults (R054). Each vault's name and default flag live in its metadata
//! record (the reserved item id [`META_ITEM`]), encrypted like any item.
//!
//! The default vault (where new items go) is the one most recently made default; a
//! vault without metadata has no name yet. Until a vault is marked, the first by id
//! is the default, and creating a second vault first marks (and names, if unnamed)
//! the current default, so adding a vault never changes where new items go.

use passback_crypto::keys::Id;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    Result, Vault, VaultError,
    item::{MAX_NAME, to_json_zeroizing},
    items::META_ITEM,
};

/// Name shown for a default vault that has never been named.
pub const UNNAMED_DEFAULT: &str = "Personal";

#[derive(Serialize, Deserialize, Default, Clone)]
struct Meta {
    v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// When it was made the default (ms); the latest wins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_since: Option<u64>,
    /// When it was deleted (ms). A deleted vault is empty, hidden and never the
    /// default; its records stay in the file (the signed history needs them).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deleted: Option<u64>,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl Drop for Meta {
    fn drop(&mut self) {
        self.extra.values_mut().for_each(crate::item::wipe);
    }
}

/// One vault, for listing.
#[derive(Debug, Clone)]
pub struct VaultInfo {
    /// Its id.
    pub id: Id,
    /// Its name (a default vault never named shows as [`UNNAMED_DEFAULT`], another
    /// unnamed one as the start of its id).
    pub name: String,
    /// True if it has a stored name.
    pub named: bool,
    /// True for the default vault.
    pub default: bool,
    /// Items in it (not trashed).
    pub items: usize,
}

fn fold(s: &str) -> String {
    s.trim().to_lowercase().to_uppercase().to_lowercase()
}

fn check_vault_name(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.len() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(VaultError::State(
            "a vault name must be non-empty, without control characters",
        ));
    }
    Ok(())
}

impl Vault {
    fn meta(&self, vault: &Id) -> Result<Meta> {
        match self.file.get(vault, &META_ITEM)? {
            // Unreadable metadata (a newer version's) is treated as none, never fatal:
            // the vault's items stay usable.
            Some(bytes) => Ok(serde_json::from_slice::<Meta>(&bytes).unwrap_or_default()),
            None => Ok(Meta::default()),
        }
    }

    fn put_meta(&mut self, vault: &Id, mut meta: Meta, now_ms: u64) -> Result<()> {
        meta.v = 1;
        let json = to_json_zeroizing(&meta, false)?;
        self.put(vault, &META_ITEM, &json, now_ms)?;
        Ok(())
    }

    /// Vaults not deleted, by id.
    pub(crate) fn live_vault_ids(&self) -> Result<Vec<Id>> {
        let mut out = Vec::new();
        for id in self.vault_ids() {
            if self.meta(&id)?.deleted.is_none() {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// The vault new items go into.
    pub fn default_vault(&self) -> Result<Id> {
        let ids = self.live_vault_ids()?;
        let mut best: Option<(u64, Id)> = None;
        for id in &ids {
            if let Some(since) = self.meta(id)?.default_since
                && best.is_none_or(|(b, _)| since > b)
            {
                best = Some((since, *id));
            }
        }
        best.map(|(_, id)| id)
            .or_else(|| ids.first().copied())
            .ok_or(VaultError::NoSuchVault)
    }

    /// Every vault, default first, then by name.
    pub fn vaults(&self) -> Result<Vec<VaultInfo>> {
        self.usable()?;
        let default = self.default_vault()?;
        let (items, _) = self.items_and_unreadable()?;
        let mut out = Vec::new();
        for id in self.live_vault_ids()? {
            let meta = self.meta(&id)?;
            let is_default = id == default;
            let name = match &meta.name {
                Some(n) => n.clone(),
                None if is_default => UNNAMED_DEFAULT.to_owned(),
                None => hex::encode(id)[..8].to_owned(),
            };
            out.push(VaultInfo {
                id,
                named: meta.name.is_some(),
                name,
                default: is_default,
                items: items
                    .iter()
                    .filter(|e| e.vault == id && e.item.trashed_at.is_none())
                    .count(),
            });
        }
        out.sort_by_key(|v| (!v.default, fold(&v.name)));
        Ok(out)
    }

    /// A vault by name (case-insensitive) or id prefix (at least 4 hex characters).
    pub fn vault_named(&self, query: &str) -> Result<Id> {
        let all = self.vaults()?;
        let want = fold(query);
        let by_name: Vec<&VaultInfo> = all.iter().filter(|v| fold(&v.name) == want).collect();
        let hits = if by_name.is_empty() && want.len() >= 4 && want.bytes().all(|b| b.is_ascii_hexdigit()) {
            all.iter().filter(|v| hex::encode(v.id).starts_with(&want)).collect()
        } else {
            by_name
        };
        match hits.as_slice() {
            [one] => Ok(one.id),
            [] => Err(VaultError::NoSuchVault),
            many => Err(VaultError::Ambiguous(
                many.iter()
                    .map(|v| format!("{}  {}", hex::encode(v.id), v.name))
                    .collect(),
            )),
        }
    }

    fn name_taken(&self, name: &str, except: Option<&Id>) -> Result<bool> {
        let want = fold(name);
        Ok(self
            .vaults()?
            .iter()
            .any(|v| Some(&v.id) != except && fold(&v.name) == want))
    }

    /// Create a vault with this name. The current default is marked first, so the
    /// new vault (whatever its id) doesn't become the default.
    pub fn create_named_vault(&mut self, name: &str, now_ms: u64) -> Result<Id> {
        self.usable()?;
        check_vault_name(name)?;
        if self.name_taken(name, None)? {
            return Err(VaultError::State("a vault with that name already exists"));
        }
        let current = self.default_vault()?;
        let mut meta = self.meta(&current)?;
        if meta.default_since.is_none() || meta.name.is_none() {
            // Its shown name stays what it was once another vault exists.
            meta.default_since.get_or_insert(now_ms);
            meta.name.get_or_insert_with(|| UNNAMED_DEFAULT.to_owned());
            self.put_meta(&current, meta, now_ms)?;
        }
        let id = self.create_vault()?;
        let mut meta = Meta::default();
        meta.name = Some(name.trim().to_owned());
        self.put_meta(&id, meta, now_ms)?;
        Ok(id)
    }

    /// Rename a vault.
    pub fn rename_vault(&mut self, id: &Id, name: &str, now_ms: u64) -> Result<()> {
        self.usable()?;
        check_vault_name(name)?;
        if self.name_taken(name, Some(id))? {
            return Err(VaultError::State("a vault with that name already exists"));
        }
        let mut meta = self.meta(id)?;
        meta.name = Some(name.trim().to_owned());
        self.put_meta(id, meta, now_ms)
    }

    /// Delete an empty vault (no items, not even in the trash). It disappears from
    /// lists and its name is free again. The default vault can't be deleted.
    pub fn delete_vault(&mut self, id: &Id, now_ms: u64) -> Result<()> {
        self.usable()?;
        if !self.live_vault_ids()?.contains(id) {
            return Err(VaultError::NoSuchVault);
        }
        if *id == self.default_vault()? {
            return Err(VaultError::State(
                "the default vault can't be deleted; make another one the default first",
            ));
        }
        // Only this vault's items count: anything listed (trashed too) or unreadable.
        let state = self.state(id).ok_or(VaultError::NoSuchVault)?;
        let mut holds = false;
        for (item, (version, _)) in state.items() {
            if *item == META_ITEM {
                continue;
            }
            match self.decode(id, item, *version) {
                Ok(Some(i)) if !i.kind.is_hidden() => holds = true,
                Ok(_) => {}
                Err(VaultError::Item(_)) => holds = true,
                Err(e) => return Err(e),
            }
        }
        if holds {
            return Err(VaultError::State(
                "the vault isn't empty; move or purge its items first (trashed ones too)",
            ));
        }
        let mut meta = self.meta(id)?;
        meta.deleted = Some(now_ms);
        meta.default_since = None;
        self.put_meta(id, meta, now_ms)
    }

    /// Make `id` the vault new items go into.
    pub fn set_default_vault(&mut self, id: &Id, now_ms: u64) -> Result<()> {
        self.usable()?;
        if !self.live_vault_ids()?.contains(id) {
            return Err(VaultError::NoSuchVault);
        }
        // Later than any mark already stored, whatever the clock says.
        let mut since = now_ms;
        for v in self.vault_ids() {
            if let Some(s) = self.meta(&v)?.default_since {
                since = since.max(s.saturating_add(1));
            }
        }
        // At the very end of the range no later mark exists; refuse rather than tie.
        for v in self.vault_ids() {
            if v != *id && self.meta(&v)?.default_since == Some(since) {
                return Err(VaultError::State(
                    "the default vault can't be changed (a stored mark is at its limit)",
                ));
            }
        }
        let mut meta = self.meta(id)?;
        meta.default_since = Some(since);
        self.put_meta(id, meta, now_ms)
    }
}

//! Bitwarden unencrypted JSON export (personal or organization).
//!
//! Item types: 1 login, 2 secure note, 3 card, 4 identity, 5 SSH key. Custom fields:
//! 0 text, 1 hidden (secret), 2 boolean, 3 linked (skipped: it only points at the
//! username or password). Folders (or, in an organization export, the first
//! collection) become the folder. Password history isn't imported.

use std::collections::HashMap;

use serde_json::Value;

use super::{Draft, ImportError, ImportSet, bad, iso_ms, json, s};
use crate::item::{FieldKind, ItemType, is_secret_label};

const F: &str = "Bitwarden JSON";

/// Folder (or collection) id → folder path, built once per folder (a long name
/// shared by many items is cleaned and cut once, not per item).
fn names(doc: &Value, key: &str) -> Result<HashMap<String, Option<String>>, ImportError> {
    Ok(super::list(doc, key, F)?
        .iter()
        .map(|f| (s(f, "id").to_owned(), super::folder_path(s(f, "name").split('/'))))
        .collect())
}

/// A value as text: strings as they are, numbers and booleans written out.
fn text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(t)) => t.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

/// Read a Bitwarden JSON export.
pub fn read(data: &[u8]) -> Result<ImportSet, ImportError> {
    let mut doc = json(data, F)?;
    let r = read_doc(&doc);
    crate::item::wipe(&mut doc);
    r
}

fn read_doc(doc: &Value) -> Result<ImportSet, ImportError> {
    if doc.get("encrypted").and_then(Value::as_bool) == Some(true)
        || doc.get("passwordProtected").and_then(Value::as_bool) == Some(true)
    {
        return Err(ImportError::Unsupported(
            "this Bitwarden export is encrypted; export again as \".json\" (not \"encrypted\")".into(),
        ));
    }
    let items = doc
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| bad(F, "no items list"))?;
    let folders = names(doc, "folders")?;
    let collections = names(doc, "collections")?;
    let mut set = ImportSet::default();
    let mut history = 0;
    for it in items {
        if !it.is_object() {
            return Err(bad(F, "an item isn't an object"));
        }
        let ty = it.get("type").and_then(Value::as_u64).unwrap_or(0);
        let kind = match ty {
            1 => ItemType::Login,
            2 => ItemType::Note,
            3 => ItemType::Card,
            4 => ItemType::Identity,
            5 => ItemType::SshKey,
            _ => {
                set.skipped.push(format!("an item of unknown Bitwarden type {ty}"));
                continue;
            }
        };
        let mut d = Draft::new(kind, s(it, "name"));
        let e = |e: crate::VaultError| bad(F, e.to_string());
        match ty {
            1 => {
                let login = it.get("login").cloned().unwrap_or(Value::Null);
                d.field("username", &text(login.get("username")), FieldKind::Text)
                    .map_err(e)?;
                d.field("password", &text(login.get("password")), FieldKind::Secret)
                    .map_err(e)?;
                d.otp("one-time password", &text(login.get("totp"))).map_err(e)?;
                for u in super::list(&login, "uris", F)? {
                    d.url(s(u, "uri"));
                }
                if login
                    .get("fido2Credentials")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
                {
                    set.skipped.push(format!("a passkey of {:?}", s(it, "name")));
                }
            }
            3 => {
                let c = it.get("card").cloned().unwrap_or(Value::Null);
                d.field("cardholder", &text(c.get("cardholderName")), FieldKind::Text)
                    .map_err(e)?;
                d.field("number", &text(c.get("number")), FieldKind::Secret)
                    .map_err(e)?;
                let (m, y) = (text(c.get("expMonth")), text(c.get("expYear")));
                if let (Ok(m), Ok(y)) = (m.trim().parse::<u32>(), y.trim().parse::<u32>())
                    && (1..=12).contains(&m)
                {
                    let y = if y < 100 { 2000 + y } else { y };
                    d.field("expiry", &format!("{y:04}-{m:02}"), FieldKind::MonthYear)
                        .map_err(e)?;
                }
                d.field("cvv", &text(c.get("code")), FieldKind::Secret).map_err(e)?;
                d.field("brand", &text(c.get("brand")), FieldKind::Text).map_err(e)?;
            }
            4 => {
                let id = it.get("identity").cloned().unwrap_or(Value::Null);
                let name: Vec<String> = ["firstName", "middleName", "lastName"]
                    .iter()
                    .map(|k| text(id.get(*k)))
                    .filter(|t| !t.is_empty())
                    .collect();
                d.field("name", &name.join(" "), FieldKind::Text).map_err(e)?;
                d.field("email", &text(id.get("email")), FieldKind::Email).map_err(e)?;
                d.field("phone", &text(id.get("phone")), FieldKind::Phone).map_err(e)?;
                for (k, label, kind) in [
                    ("title", "title", FieldKind::Text),
                    ("company", "company", FieldKind::Text),
                    ("address1", "address 1", FieldKind::Text),
                    ("address2", "address 2", FieldKind::Text),
                    ("address3", "address 3", FieldKind::Text),
                    ("city", "city", FieldKind::Text),
                    ("state", "state", FieldKind::Text),
                    ("postalCode", "postal code", FieldKind::Text),
                    ("country", "country", FieldKind::Text),
                    ("username", "username", FieldKind::Text),
                    ("ssn", "social security number", FieldKind::Secret),
                    ("passportNumber", "passport number", FieldKind::Secret),
                    ("licenseNumber", "license number", FieldKind::Secret),
                ] {
                    d.field(label, &text(id.get(k)), kind).map_err(e)?;
                }
            }
            5 => {
                let k = it.get("sshKey").cloned().unwrap_or(Value::Null);
                d.field("private key", &text(k.get("privateKey")), FieldKind::Secret)
                    .map_err(e)?;
                d.field("public key", &text(k.get("publicKey")), FieldKind::Text)
                    .map_err(e)?;
                d.field("fingerprint", &text(k.get("keyFingerprint")), FieldKind::Text)
                    .map_err(e)?;
            }
            _ => {}
        }
        for f in super::list(it, "fields", F)? {
            let label = s(f, "name");
            let kind = match f.get("type").and_then(Value::as_u64) {
                Some(1) => FieldKind::Secret,
                Some(3) => continue,
                _ if is_secret_label(label) => FieldKind::Secret,
                _ => FieldKind::Text,
            };
            d.field(label, &text(f.get("value")), kind).map_err(e)?;
        }
        d.notes(&text(it.get("notes")));
        d.favorite(it.get("favorite").and_then(Value::as_bool) == Some(true));
        let folder = folders.get(s(it, "folderId")).or_else(|| {
            it.get("collectionIds")
                .and_then(Value::as_array)
                .and_then(|c| c.first())
                .and_then(Value::as_str)
                .and_then(|c| collections.get(c))
        });
        if let Some(f) = folder {
            d.folder_built(f.clone());
        }
        d.times(iso_ms(s(it, "creationDate")), iso_ms(s(it, "revisionDate")));
        if !s(it, "deletedDate").is_empty() {
            d.trashed();
        }
        if it
            .get("passwordHistory")
            .and_then(Value::as_array)
            .is_some_and(|h| !h.is_empty())
        {
            history += 1;
        }
        set.push(d.done())?;
    }
    if history > 0 {
        set.skipped.push(format!("password history of {history} item(s)"));
    }
    Ok(set)
}

//! 1Password `.1pux` export: a zip holding `export.data` (JSON) and `files/`.
//!
//! Accounts → vaults → items. Each vault's name becomes the top folder when the
//! export has more than one vault. Item fields come from `loginFields` (username,
//! password, others) and `sections` (typed values: concealed, string, email, phone,
//! url, totp, date, monthYear, address, sshKey, file...). Documents and file fields
//! become attachments. Password history isn't imported.

use std::collections::BTreeMap;

use serde_json::Value;
use zeroize::Zeroizing;

use super::{Draft, ImportError, ImportSet, bad, date_of_ms, json, s, unix_s_ms, unzip};
use crate::item::{FieldKind, ItemType, is_secret_label};

const F: &str = "1Password 1PUX";

fn kind_of(category: &str) -> ItemType {
    match category {
        "001" | "005" => ItemType::Login,
        "002" => ItemType::Card,
        "004" => ItemType::Identity,
        "006" => ItemType::Document,
        "100" => ItemType::SoftwareLicense,
        "102" => ItemType::Database,
        "109" => ItemType::Wifi,
        "110" => ItemType::Server,
        "112" => ItemType::ApiCredential,
        "114" => ItemType::SshKey,
        _ => ItemType::Note,
    }
}

/// Read a `.1pux` export.
pub fn read(data: &[u8]) -> Result<ImportSet, ImportError> {
    let files = unzip(data, F)?;
    let export = files
        .get("export.data")
        .ok_or_else(|| bad(F, "no export.data in the archive"))?;
    let mut doc = json(export, F)?;
    let r = read_doc(&doc, &files);
    crate::item::wipe(&mut doc);
    r
}

struct Files<'a> {
    /// documentId → file content (`files/<documentId>__<name>` or `files/<documentId>`),
    /// indexed once.
    by_id: std::collections::HashMap<&'a str, &'a Zeroizing<Vec<u8>>>,
    budget: std::cell::RefCell<super::Budget>,
}

impl<'a> Files<'a> {
    fn new(all: &'a BTreeMap<String, Zeroizing<Vec<u8>>>) -> Self {
        let mut by_id = std::collections::HashMap::new();
        for (k, v) in all {
            if let Some(name) = k.strip_prefix("files/") {
                let id = name.split_once("__").map_or(name, |(id, _)| id);
                by_id.entry(id).or_insert(v);
            }
        }
        Self {
            by_id,
            budget: std::cell::RefCell::new(super::Budget::new()),
        }
    }

    /// A copy of a document's content; every copy counts against the import's
    /// attachment budget.
    fn get(&self, document_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, ImportError> {
        let Some(v) = self.by_id.get(document_id).filter(|_| !document_id.is_empty()) else {
            return Ok(None);
        };
        self.budget.borrow_mut().take(v.len())?;
        Ok(Some((*v).clone()))
    }
}

fn read_doc(doc: &Value, files: &BTreeMap<String, Zeroizing<Vec<u8>>>) -> Result<ImportSet, ImportError> {
    let files = Files::new(files);
    let accounts = doc
        .get("accounts")
        .and_then(Value::as_array)
        .ok_or_else(|| bad(F, "no accounts list"))?;
    let mut vaults: Vec<&Value> = Vec::new();
    for a in accounts {
        vaults.extend(super::list(a, "vaults", F)?);
    }
    let several = vaults.len() > 1;
    let mut set = ImportSet::default();
    let mut history = 0;
    for v in vaults {
        let vault_name = v.get("attrs").map(|a| s(a, "name")).unwrap_or("");
        for it in super::list(v, "items", F)? {
            if s(it, "state") == "deleted" {
                continue;
            }
            let overview = it.get("overview").cloned().unwrap_or(Value::Null);
            let details = it.get("details").cloned().unwrap_or(Value::Null);
            let category = s(it, "categoryUuid");
            let kind = kind_of(category);
            let mut d = Draft::new(kind.clone(), s(&overview, "title"));
            let err = |e: crate::VaultError| bad(F, e.to_string());
            for lf in super::list(&details, "loginFields", F)? {
                let value = s(lf, "value");
                match s(lf, "designation") {
                    "username" => d.field("username", value, FieldKind::Text).map_err(err)?,
                    "password" => d.field("password", value, FieldKind::Secret).map_err(err)?,
                    _ => {
                        let label = s(lf, "name");
                        let k = if s(lf, "fieldType") == "P" || is_secret_label(label) {
                            FieldKind::Secret
                        } else {
                            FieldKind::Text
                        };
                        d.field(label, value, k).map_err(err)?;
                    }
                }
            }
            // A "Password" item keeps its value at details.password.
            d.field("password", s(&details, "password"), FieldKind::Secret)
                .map_err(err)?;
            for sec in super::list(&details, "sections", F)? {
                for f in super::list(sec, "fields", F)? {
                    section_field(&mut d, &kind, f, &files, &mut set)?;
                }
            }
            if let Some(doc_attrs) = details.get("documentAttributes") {
                match files.get(s(doc_attrs, "documentId"))? {
                    Some(data) => d.attach(s(doc_attrs, "fileName"), data),
                    None => set.skipped.push(format!(
                        "a document of {:?} (file not in the archive)",
                        s(&overview, "title")
                    )),
                }
            }
            d.url(s(&overview, "url"));
            for u in super::list(&overview, "urls", F)? {
                d.url(s(u, "url"));
            }
            for t in super::list(&overview, "tags", F)? {
                d.tag(t.as_str().unwrap_or(""));
            }
            d.notes(s(&details, "notesPlain"));
            d.favorite(it.get("favIndex").and_then(Value::as_u64).is_some_and(|f| f > 0));
            if s(it, "state") == "archived" {
                d.archived();
            }
            if several {
                d.folder([vault_name]);
            }
            d.times(
                it.get("createdAt").and_then(unix_s_ms),
                it.get("updatedAt").and_then(unix_s_ms),
            );
            if details
                .get("passwordHistory")
                .and_then(Value::as_array)
                .is_some_and(|h| !h.is_empty())
            {
                history += 1;
            }
            d.source_id(s(it, "uuid"));
            set.push(d.done())?;
        }
    }
    if history > 0 {
        set.skipped.push(format!("password history of {history} item(s)"));
    }
    Ok(set)
}

fn section_field(
    d: &mut Draft,
    kind: &ItemType,
    f: &Value,
    files: &Files<'_>,
    set: &mut ImportSet,
) -> Result<(), ImportError> {
    let err = |e: crate::VaultError| bad(F, e.to_string());
    let id = s(f, "id");
    let mut label = s(f, "title").to_owned();
    if label.is_empty() {
        label = id.to_owned();
    }
    // Card fields under the names Passback's card template uses.
    if *kind == ItemType::Card {
        let named = match id {
            "cardholder" => Some("cardholder"),
            "ccnum" => Some("number"),
            "cvv" => Some("cvv"),
            "expiry" => Some("expiry"),
            "pin" => Some("pin"),
            _ => None,
        };
        if let Some(n) = named {
            label = n.to_owned();
        }
    }
    let Some(value) = f.get("value").and_then(Value::as_object) else {
        return Ok(());
    };
    for (ty, v) in value {
        let text = match v {
            Value::String(t) => t.clone(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        };
        match ty.as_str() {
            "concealed" | "creditCardNumber" => d.field(&label, &text, FieldKind::Secret).map_err(err)?,
            "totp" => d.otp(&label, &text).map_err(err)?,
            "email" => {
                let addr = v.get("email_address").and_then(Value::as_str).unwrap_or(&text);
                d.field(&label, addr, FieldKind::Email).map_err(err)?;
            }
            "phone" => d.field(&label, &text, FieldKind::Phone).map_err(err)?,
            "url" => d.field(&label, &text, FieldKind::Url).map_err(err)?,
            "date" => {
                if let Some(ms) = unix_s_ms(v) {
                    d.field(&label, &date_of_ms(ms), FieldKind::Date).map_err(err)?;
                }
            }
            "monthYear" => {
                // 202601 = January 2026.
                if let Some(n) = v
                    .as_u64()
                    .filter(|n| (100_001..=999_912).contains(n) && (1..=12).contains(&(n % 100)))
                {
                    d.field(&label, &format!("{:04}-{:02}", n / 100, n % 100), FieldKind::MonthYear)
                        .map_err(err)?;
                }
            }
            "address" => {
                let parts: Vec<&str> = ["street", "city", "state", "zip", "country"]
                    .iter()
                    .map(|k| s(v, k))
                    .filter(|p| !p.is_empty())
                    .collect();
                d.field(&label, &parts.join(", "), FieldKind::Text).map_err(err)?;
            }
            "sshKey" => {
                d.field("private key", s(v, "privateKey"), FieldKind::Secret)
                    .map_err(err)?;
                if let Some(m) = v.get("metadata") {
                    d.field("public key", s(m, "publicKey"), FieldKind::Text).map_err(err)?;
                    d.field("fingerprint", s(m, "fingerprint"), FieldKind::Text)
                        .map_err(err)?;
                }
            }
            "file" => match files.get(s(v, "documentId"))? {
                Some(data) => d.attach(s(v, "fileName"), data),
                None => set.skipped.push("a file field (file not in the archive)".into()),
            },
            "reference" => {}
            _ => {
                let k = if is_secret_label(&label) {
                    FieldKind::Secret
                } else {
                    FieldKind::Text
                };
                d.field(&label, &text, k).map_err(err)?;
            }
        }
    }
    Ok(())
}

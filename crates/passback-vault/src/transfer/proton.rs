//! Proton Pass export: unencrypted JSON (`data.json`), alone or in the export zip.
//! A PGP-encrypted export is refused.
//!
//! Vaults → items with `data.type` login, note, creditCard, identity, alias,
//! sshKey, wifi, custom. Each vault's name becomes the top folder when there is more
//! than one. `state` 2 is the trash. Extra fields: text, hidden (secret), totp.

use serde_json::Value;

use super::{Draft, ImportError, ImportSet, bad, json, s, unix_s_ms, unzip};
use crate::item::{FieldKind, ItemType, is_secret_label};

const F: &str = "Proton Pass";

/// Read a Proton Pass export (`.zip` or `.json`).
pub fn read(data: &[u8]) -> Result<ImportSet, ImportError> {
    if data.starts_with(b"-----BEGIN PGP") {
        return Err(ImportError::Unsupported(
            "this Proton Pass export is PGP-encrypted; export again without encryption".into(),
        ));
    }
    let mut doc = if data.starts_with(b"PK") {
        let files = unzip(data, F)?;
        let (_, j) = files.iter().find(|(k, _)| k.ends_with("data.json")).ok_or_else(|| {
            if files.keys().any(|k| k.ends_with(".pgp")) {
                ImportError::Unsupported(
                    "this Proton Pass export is PGP-encrypted; export again without encryption".into(),
                )
            } else {
                bad(F, "no data.json in the archive")
            }
        })?;
        json(j, F)?
    } else {
        json(data, F)?
    };
    let r = read_doc(&doc);
    crate::item::wipe(&mut doc);
    r
}

fn read_doc(doc: &Value) -> Result<ImportSet, ImportError> {
    if doc.get("encrypted").and_then(Value::as_bool) == Some(true) {
        return Err(ImportError::Unsupported(
            "this Proton Pass export is encrypted; export again without encryption".into(),
        ));
    }
    let vaults = doc
        .get("vaults")
        .and_then(Value::as_object)
        .ok_or_else(|| bad(F, "no vaults"))?;
    let several = vaults.len() > 1;
    let mut set = ImportSet::default();
    for v in vaults.values() {
        let vault_name = s(v, "name");
        for it in super::list(v, "items", F)? {
            let data = it.get("data").cloned().unwrap_or(Value::Null);
            let meta = data.get("metadata").cloned().unwrap_or(Value::Null);
            let content = data.get("content").cloned().unwrap_or(Value::Null);
            let ty = s(&data, "type");
            let kind = match ty {
                "login" | "alias" => ItemType::Login,
                "note" => ItemType::Note,
                "creditCard" => ItemType::Card,
                "identity" => ItemType::Identity,
                "sshKey" => ItemType::SshKey,
                "wifi" => ItemType::Wifi,
                "custom" => ItemType::Note,
                other => {
                    set.skipped.push(format!(
                        "an item of unknown Proton Pass type {:?}",
                        super::clean_name(other).unwrap_or_default()
                    ));
                    continue;
                }
            };
            let mut d = Draft::new(kind, s(&meta, "name"));
            let err = |e: crate::VaultError| bad(F, e.to_string());
            match ty {
                "login" => {
                    // Newer exports split the username and the email.
                    let user = [s(&content, "itemUsername"), s(&content, "username")]
                        .into_iter()
                        .find(|u| !u.is_empty())
                        .unwrap_or("");
                    d.field("username", user, FieldKind::Text).map_err(err)?;
                    d.field("email", s(&content, "itemEmail"), FieldKind::Email)
                        .map_err(err)?;
                    d.field("password", s(&content, "password"), FieldKind::Secret)
                        .map_err(err)?;
                    d.otp("one-time password", s(&content, "totpUri")).map_err(err)?;
                    for u in super::list(&content, "urls", F)? {
                        d.url(u.as_str().unwrap_or(""));
                    }
                    if content
                        .get("passkeys")
                        .and_then(Value::as_array)
                        .is_some_and(|p| !p.is_empty())
                    {
                        set.skipped.push(format!("a passkey of {:?}", s(&meta, "name")));
                    }
                }
                "alias" => {
                    d.field("email", s(it, "aliasEmail"), FieldKind::Email).map_err(err)?;
                    d.tag("alias");
                }
                "creditCard" => {
                    d.field("cardholder", s(&content, "cardholderName"), FieldKind::Text)
                        .map_err(err)?;
                    d.field("number", s(&content, "number"), FieldKind::Secret)
                        .map_err(err)?;
                    let exp = s(&content, "expirationDate");
                    // "YYYY-MM" (also seen: "MMYYYY").
                    let exp = if exp.len() == 6 && exp.bytes().all(|b| b.is_ascii_digit()) {
                        format!("{}-{}", &exp[2..], &exp[..2])
                    } else {
                        exp.to_owned()
                    };
                    d.field("expiry", &exp, FieldKind::MonthYear).map_err(err)?;
                    d.field("cvv", s(&content, "verificationCode"), FieldKind::Secret)
                        .map_err(err)?;
                    d.field("pin", s(&content, "pin"), FieldKind::Secret).map_err(err)?;
                }
                "identity" => {
                    d.field("name", s(&content, "fullName"), FieldKind::Text).map_err(err)?;
                    d.field("email", s(&content, "email"), FieldKind::Email).map_err(err)?;
                    d.field("phone", s(&content, "phoneNumber"), FieldKind::Phone)
                        .map_err(err)?;
                    if let Some(o) = content.as_object() {
                        for (k, val) in o {
                            if matches!(k.as_str(), "fullName" | "email" | "phoneNumber") {
                                continue;
                            }
                            if let Some(t) = val.as_str() {
                                let kind = if is_secret_label(k) {
                                    FieldKind::Secret
                                } else {
                                    FieldKind::Text
                                };
                                d.field(k, t, kind).map_err(err)?;
                            }
                        }
                    }
                }
                "sshKey" => {
                    d.field("private key", s(&content, "privateKey"), FieldKind::Secret)
                        .map_err(err)?;
                    d.field("public key", s(&content, "publicKey"), FieldKind::Text)
                        .map_err(err)?;
                }
                "wifi" => {
                    d.field("ssid", s(&content, "ssid"), FieldKind::Text).map_err(err)?;
                    d.field("password", s(&content, "password"), FieldKind::Secret)
                        .map_err(err)?;
                }
                _ => {}
            }
            for f in super::list(&data, "extraFields", F)? {
                let label = s(f, "fieldName");
                let fd = f.get("data").cloned().unwrap_or(Value::Null);
                match s(f, "type") {
                    "totp" => d.otp(label, s(&fd, "totpUri")).map_err(err)?,
                    "hidden" => d.field(label, s(&fd, "content"), FieldKind::Secret).map_err(err)?,
                    _ => {
                        let kind = if is_secret_label(label) {
                            FieldKind::Secret
                        } else {
                            FieldKind::Text
                        };
                        d.field(label, s(&fd, "content"), kind).map_err(err)?;
                    }
                }
            }
            d.notes(s(&meta, "note"));
            d.favorite(it.get("pinned").and_then(Value::as_bool) == Some(true));
            if it.get("state").and_then(Value::as_u64) == Some(2) {
                d.trashed();
            }
            if several {
                d.folder([vault_name]);
            }
            d.times(
                it.get("createTime").and_then(unix_s_ms),
                it.get("modifyTime").and_then(unix_s_ms),
            );
            set.push(d.done())?;
        }
    }
    Ok(set)
}

//! CSV exports: KeePassXC, LastPass, Chrome (and other Chromium browsers), Firefox,
//! and any CSV with a header row.
//!
//! Columns are found by header name (case-insensitive, any order). Each preset
//! needs its own columns, so a file in another layout is refused rather than
//! misread. With the generic `csv`, recognized names fill the usual places (title,
//! username, password, url, notes, one-time password, folder, tags, favorite);
//! every other column becomes a custom field, secret if its name looks secret.

use super::{Draft, ImportError, ImportSet, bad, iso_ms};
use crate::item::{FieldKind, ItemType, is_secret_label};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Title,
    Username,
    Email,
    Password,
    Url,
    Notes,
    Otp,
    Folder,
    Tags,
    Favorite,
    Created,
    Updated,
    Ignore,
}

struct Preset {
    name: &'static str,
    /// (header, role); headers are compared lower-case.
    columns: &'static [(&'static str, Role)],
    /// Headers that must be present.
    required: &'static [&'static str],
    /// Unknown columns become custom fields (generic CSV only).
    extra_fields: bool,
}

const KEEPASS: Preset = Preset {
    name: "KeePassXC CSV",
    columns: &[
        ("group", Role::Folder),
        ("title", Role::Title),
        ("username", Role::Username),
        ("password", Role::Password),
        ("url", Role::Url),
        ("notes", Role::Notes),
        ("totp", Role::Otp),
        ("icon", Role::Ignore),
        ("last modified", Role::Updated),
        ("created", Role::Created),
    ],
    required: &["group", "title", "username", "password", "url", "notes"],
    extra_fields: true,
};

const LASTPASS: Preset = Preset {
    name: "LastPass CSV",
    columns: &[
        ("url", Role::Url),
        ("username", Role::Username),
        ("password", Role::Password),
        ("totp", Role::Otp),
        ("extra", Role::Notes),
        ("name", Role::Title),
        ("grouping", Role::Folder),
        ("fav", Role::Favorite),
    ],
    required: &["url", "username", "password", "extra", "name", "grouping"],
    extra_fields: false,
};

const CHROME: Preset = Preset {
    name: "Chrome CSV",
    columns: &[
        ("name", Role::Title),
        ("url", Role::Url),
        ("username", Role::Username),
        ("password", Role::Password),
        ("note", Role::Notes),
    ],
    required: &["name", "url", "username", "password"],
    extra_fields: false,
};

const FIREFOX: Preset = Preset {
    name: "Firefox CSV",
    columns: &[
        ("url", Role::Url),
        ("username", Role::Username),
        ("password", Role::Password),
        ("httprealm", Role::Ignore),
        ("formactionorigin", Role::Ignore),
        ("guid", Role::Ignore),
        ("timecreated", Role::Created),
        ("timelastused", Role::Ignore),
        ("timepasswordchanged", Role::Updated),
    ],
    required: &["url", "username", "password"],
    extra_fields: false,
};

const GENERIC: Preset = Preset {
    name: "CSV",
    columns: &[
        ("title", Role::Title),
        ("name", Role::Title),
        ("item name", Role::Title),
        ("account", Role::Title),
        ("username", Role::Username),
        ("user name", Role::Username),
        ("user", Role::Username),
        ("login", Role::Username),
        ("login_username", Role::Username),
        ("email", Role::Email),
        ("password", Role::Password),
        ("login_password", Role::Password),
        ("url", Role::Url),
        ("uri", Role::Url),
        ("login_uri", Role::Url),
        ("website", Role::Url),
        ("notes", Role::Notes),
        ("note", Role::Notes),
        ("extra", Role::Notes),
        ("comments", Role::Notes),
        ("totp", Role::Otp),
        ("otp", Role::Otp),
        ("login_totp", Role::Otp),
        ("folder", Role::Folder),
        ("group", Role::Folder),
        ("grouping", Role::Folder),
        ("tags", Role::Tags),
        ("favorite", Role::Favorite),
    ],
    required: &[],
    extra_fields: true,
};

/// Read a CSV export of `format` (one of the CSV formats).
pub fn read(format: super::Format, data: &[u8]) -> Result<ImportSet, ImportError> {
    use super::Format;
    let p = match format {
        Format::KeepassCsv => &KEEPASS,
        Format::Lastpass => &LASTPASS,
        Format::Chrome => &CHROME,
        Format::Firefox => &FIREFOX,
        _ => &GENERIC,
    };
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    check_quoting(data).map_err(|why| bad(p.name, why))?;
    let mut r = csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(data);
    let headers: Vec<String> = r
        .headers()
        .map_err(|_| bad(p.name, "unreadable header row"))?
        .iter()
        .map(|h| h.trim().to_lowercase())
        .collect();
    for need in p.required {
        if !headers.iter().any(|h| h == need) {
            return Err(bad(p.name, format!("no {need:?} column")));
        }
    }
    let roles: Vec<Option<Role>> = headers
        .iter()
        .map(|h| p.columns.iter().find(|(name, _)| name == h).map(|(_, r)| *r))
        .collect();
    if p.extra_fields
        && !roles
            .iter()
            .any(|r| matches!(r, Some(Role::Title | Role::Password | Role::Username | Role::Url)))
    {
        return Err(bad(p.name, "no title, username, password or url column"));
    }
    let mut set = ImportSet::default();
    let mut rec = csv::StringRecord::new();
    let mut row = 1;
    loop {
        row += 1;
        match r.read_record(&mut rec) {
            Ok(true) => {}
            Ok(false) => break,
            Err(_) => return Err(bad(p.name, format!("unreadable row {row} (not valid UTF-8 or CSV)"))),
        }
        // A row longer or shorter than the header can't be mapped safely: values
        // would be dropped or land in the wrong place.
        if rec.len() != headers.len() {
            return Err(bad(
                p.name,
                format!("row {row} has {} columns, the header has {}", rec.len(), headers.len()),
            ));
        }
        if rec.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        let item = row_item(format, p, &headers, &roles, &rec)?;
        rec.clear();
        set.push(item)?;
    }
    Ok(set)
}

/// Strict CSV quoting (RFC 4180): a quote only opens a field, `""` inside a quoted
/// field is a quote, and a closing quote is followed by a separator or line end. The
/// CSV reader is lenient (a quoted field left open at the end of the file swallows
/// every row after it; a stray quote can balance one): input it would misread is
/// refused here instead.
fn check_quoting(data: &[u8]) -> Result<(), String> {
    #[derive(PartialEq)]
    enum S {
        Start,
        Plain,
        Quoted,
        Closed,
    }
    let mut s = S::Start;
    let mut row = 1usize;
    for &b in data {
        s = match (s, b) {
            (S::Start, b'"') => S::Quoted,
            (S::Start | S::Plain | S::Closed, b',') => S::Start,
            (S::Start | S::Plain | S::Closed, b'\n') => {
                row += 1;
                S::Start
            }
            (S::Start | S::Plain | S::Closed, b'\r') => S::Start,
            (S::Start | S::Plain, _) if b != b'"' => S::Plain,
            (S::Plain, _) => return Err(format!("row {row} has a quote inside an unquoted value")),
            (S::Quoted, b'"') => S::Closed,
            (S::Quoted, b'\n') => {
                row += 1;
                S::Quoted
            }
            (S::Quoted, _) => S::Quoted,
            (S::Closed, b'"') => S::Quoted, // "" is a quote inside the value
            (S::Closed, _) => return Err(format!("row {row} has text after a closing quote")),
            (S::Start, _) => unreachable!("covered above"),
        };
    }
    if s == S::Quoted {
        return Err("a quoted value is never closed".into());
    }
    Ok(())
}

fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    host.rsplit('@').next().unwrap_or(host)
}

fn row_item(
    format: super::Format,
    p: &Preset,
    headers: &[String],
    roles: &[Option<Role>],
    rec: &csv::StringRecord,
) -> Result<super::ImportItem, ImportError> {
    let err = |e: crate::VaultError| bad(p.name, e.to_string());
    let get = |want: Role| -> &str {
        roles
            .iter()
            .zip(rec.iter())
            .find(|(r, v)| **r == Some(want) && !v.is_empty())
            .map_or("", |(_, v)| v)
    };
    let url = get(Role::Url);
    let lastpass_note = format == super::Format::Lastpass && url == "http://sn";
    let mut title = get(Role::Title).to_owned();
    if title.is_empty() {
        title = host_of(url).to_owned();
    }
    let kind = if lastpass_note || (get(Role::Username).is_empty() && get(Role::Password).is_empty() && url.is_empty())
    {
        ItemType::Note
    } else {
        ItemType::Login
    };
    let mut d = Draft::new(kind, &title);
    d.field("username", get(Role::Username), FieldKind::Text).map_err(err)?;
    d.field("email", get(Role::Email), FieldKind::Email).map_err(err)?;
    d.field("password", get(Role::Password), FieldKind::Secret)
        .map_err(err)?;
    d.otp("one-time password", get(Role::Otp)).map_err(err)?;
    if !lastpass_note {
        d.url(url);
    }
    d.notes(get(Role::Notes));
    let folder = get(Role::Folder);
    match format {
        // KeePassXC writes the root group's name first.
        super::Format::KeepassCsv => d.folder(folder.split('/').skip(1)),
        super::Format::Lastpass => d.folder(folder.split(['\\', '/'])),
        _ => d.folder(folder.split('/')),
    }
    for t in get(Role::Tags).split([',', ';']) {
        d.tag(t);
    }
    d.favorite(matches!(
        get(Role::Favorite).trim(),
        "1" | "true" | "TRUE" | "True" | "yes"
    ));
    let time = |v: &str| -> Option<u64> {
        let v = v.trim();
        iso_ms(v).or_else(|| v.parse::<u64>().ok().filter(|n| *n > 0))
    };
    d.times(time(get(Role::Created)), time(get(Role::Updated)));
    if p.extra_fields {
        for ((h, r), v) in headers.iter().zip(roles).zip(rec.iter()) {
            if r.is_none() {
                let kind = if is_secret_label(h) {
                    FieldKind::Secret
                } else {
                    FieldKind::Text
                };
                d.field(h, v, kind).map_err(err)?;
            }
        }
    }
    Ok(d.done())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_is_checked_strictly() {
        for ok in [&b"a,b\n1,2\n"[..], b"a,\"b,\"\"x\"\"\n\"\n", b"\"\"", b"a\r\nb", b""] {
            assert_eq!(check_quoting(ok), Ok(()), "{:?}", String::from_utf8_lossy(ok));
        }
        for bad in [&b"a,\"open\n"[..], b"pre\"fix,p\nbad,\"open\nlater,x\n", b"\"x\"y,1\n"] {
            assert!(check_quoting(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn hosts_are_taken_from_urls() {
        assert_eq!(host_of("https://user@example.com:8443/a?b#c"), "example.com:8443");
        assert_eq!(host_of("example.org/login"), "example.org");
        assert_eq!(host_of(""), "");
    }
}

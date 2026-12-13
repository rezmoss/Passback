//! KeePass 2 / KeePassXC XML export (the unencrypted XML, not a `.kdbx` file).
//!
//! Groups become folders (the root group's own name is left out; the recycle bin
//! is skipped). Standard strings: Title, UserName, Password, URL, Notes; any other
//! string is a custom field, secret if KeePass protects it in memory or its name
//! looks secret. One-time passwords: KeePassXC's `otp` (an `otpauth://` URI) and
//! KeePass's `TimeOtp-Secret-Base32` with its settings. Attachments come from the
//! file's binary pool (gzip-compressed or not). Entry history isn't imported.
//!
//! The XML is parsed into a small tree with a depth limit; entities other than the
//! five predefined ones and character references are refused (no DTD expansion).

use std::io::Read;

use quick_xml::{Reader, events::Event};
use zeroize::Zeroizing;

use super::{Draft, ImportError, ImportSet, bad, base64_decode, iso_ms};
use crate::{
    attachments::MAX_ATTACHMENT,
    item::{FieldKind, ItemType, is_secret_label},
};

const F: &str = "KeePass XML";

/// Deepest element nesting accepted.
const MAX_DEPTH: usize = 256;

/// Most elements in one document (50,000 entries of ~40 elements fit easily).
pub(crate) const MAX_NODES: usize = 4_000_000;

/// The title of an entry whose KeePass title was protected (that title becomes a
/// secret field: titles are never secret here).
pub(crate) const PROTECTED_TITLE: &str = "Protected title";
/// The secret field a protected title is imported into.
pub(crate) const TITLE_FIELD: &str = "Title (protected)";
/// The secret field a protected URL is imported into.
pub(crate) const URL_FIELD: &str = "URL (protected)";

/// An XML element: local name, attributes, text, children.
#[derive(Default)]
pub(crate) struct Node {
    name: String,
    attrs: Vec<(String, String)>,
    text: Zeroizing<String>,
    children: Vec<Node>,
}

impl Node {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }
    pub(crate) fn text(&self) -> &str {
        &self.text
    }
    pub(crate) fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }
    fn children<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }
    pub(crate) fn text_of(&self, name: &str) -> &str {
        self.child(name).map_or("", |c| c.text.as_str())
    }
    pub(crate) fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

fn entity(name: &str) -> Option<char> {
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        _ => return None,
    })
}

/// Parse XML into a tree (the document element). Never quotes the input in errors.
pub(crate) fn parse(text: &str, format: &'static str) -> Result<Node, ImportError> {
    parse_limited(text, format, MAX_NODES)
}

fn parse_limited(text: &str, format: &'static str, max_nodes: usize) -> Result<Node, ImportError> {
    let mut r = Reader::from_str(text);
    let mut stack: Vec<Node> = vec![Node::default()];
    let mut nodes = 0usize;
    let local = |q: &str| -> String { q.rsplit(':').next().unwrap_or_default().to_owned() };
    loop {
        let ev = r.read_event().map_err(|_| bad(format, "malformed XML"))?;
        match ev {
            Event::Start(_) | Event::Empty(_) if stack.len() > MAX_DEPTH => {
                return Err(bad(format, "XML nested too deeply"));
            }
            Event::Start(_) | Event::Empty(_) if nodes >= max_nodes => {
                return Err(ImportError::TooLarge("too many XML elements"));
            }
            Event::Start(e) => {
                nodes += 1;
                let mut n = Node {
                    name: local(e.local_name().as_ref()),
                    ..Node::default()
                };
                for a in e.attributes() {
                    let a = a.map_err(|_| bad(format, "malformed XML attribute"))?;
                    let v = a
                        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .map_err(|_| bad(format, "malformed XML attribute"))?;
                    n.attrs.push((local(a.key.local_name().as_ref()), v.into_owned()));
                }
                stack.push(n);
            }
            Event::Empty(e) => {
                nodes += 1;
                let mut n = Node {
                    name: local(e.local_name().as_ref()),
                    ..Node::default()
                };
                for a in e.attributes() {
                    let a = a.map_err(|_| bad(format, "malformed XML attribute"))?;
                    let v = a
                        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .map_err(|_| bad(format, "malformed XML attribute"))?;
                    n.attrs.push((local(a.key.local_name().as_ref()), v.into_owned()));
                }
                stack.last_mut().expect("root").children.push(n);
            }
            Event::End(_) => {
                if stack.len() < 2 {
                    return Err(bad(format, "malformed XML"));
                }
                let n = stack.pop().expect("checked");
                stack.last_mut().expect("root").children.push(n);
            }
            Event::Text(t) => stack.last_mut().expect("root").text.push_str(&t.xml10_content()),
            Event::CData(c) => {
                stack.last_mut().expect("root").text.push_str(&c);
            }
            Event::GeneralRef(g) => {
                let ch = match g.resolve_char_ref() {
                    Ok(Some(c)) => c,
                    Ok(None) => entity(&g).ok_or_else(|| bad(format, "unknown XML entity"))?,
                    Err(_) => return Err(bad(format, "invalid XML character reference")),
                };
                stack.last_mut().expect("root").text.push(ch);
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if stack.len() != 1 {
        return Err(bad(format, "XML ends early"));
    }
    let mut root = stack.pop().expect("root");
    match root.children.len() {
        1 => Ok(root.children.pop().expect("one")),
        _ => Err(bad(format, "no single document element")),
    }
}

/// KeePass times: ISO 8601, or (KDBX 4) base64 of seconds since 0001-01-01 (LE u64).
fn kp_time(s: &str) -> Option<u64> {
    if let Some(ms) = iso_ms(s) {
        return Some(ms);
    }
    let b = base64_decode(s, F).ok()?;
    let secs = u64::from_le_bytes(b.as_slice().try_into().ok()?);
    secs.checked_sub(62_135_596_800)?.checked_mul(1000)
}

/// A KeePass time as a date, before 1970 too (expiry dates can be).
fn kp_date(s: &str) -> Option<String> {
    let secs = match super::iso_secs(s) {
        Some((secs, _)) => secs,
        None => {
            let b = base64_decode(s, F).ok()?;
            i64::from_le_bytes(b.as_slice().try_into().ok()?).checked_sub(62_135_596_800)?
        }
    };
    let days = secs.div_euclid(86_400);
    let (y, m, d) = crate::reports::civil_from_days(days);
    Some(format!("{y:04}-{m:02}-{d:02}"))
}

fn gunzip(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let mut out = Zeroizing::new(Vec::new());
    flate2::read::GzDecoder::new(data)
        .take(MAX_ATTACHMENT + 1)
        .read_to_end(&mut out)
        .map_err(|_| bad(F, "a compressed attachment is corrupt"))?;
    if out.len() as u64 > MAX_ATTACHMENT {
        return Err(ImportError::TooLarge("an attachment is larger than 25 MiB"));
    }
    Ok(out)
}

fn binary(n: &Node) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let raw = base64_decode(&n.text, F)?;
    // An empty attachment is written as an empty element, compressed or not.
    if !raw.is_empty() && n.attr("Compressed").is_some_and(|c| c.eq_ignore_ascii_case("true")) {
        gunzip(&raw)
    } else {
        Ok(raw)
    }
}

/// Read a KeePass XML export.
pub fn read_xml(data: &[u8]) -> Result<ImportSet, ImportError> {
    let text = std::str::from_utf8(data).map_err(|_| bad(F, "not UTF-8"))?;
    let doc = parse(text.trim_start_matches('\u{feff}'), F)?;
    if doc
        .children
        .iter()
        .flat_map(all_values)
        .any(|v| v.attr("Protected").is_some_and(|p| p.eq_ignore_ascii_case("true")))
    {
        return Err(ImportError::Unsupported(
            "this KeePass XML has encrypted (protected) values; export it from KeePass as \"KeePass XML (2.x)\", or \
             import the .kdbx file itself (`passback import kdbx`)"
                .into(),
        ));
    }
    read_doc(&doc, &[])
}

/// Every `Value` element under `n`, in document order.
fn all_values(n: &Node) -> Vec<&Node> {
    let mut out = Vec::new();
    let mut stack = vec![n];
    while let Some(n) = stack.pop() {
        if n.name == "Value" {
            out.push(n);
        }
        stack.extend(n.children.iter().rev());
    }
    out
}

/// Replace every protected value (`<Value Protected="True">`, and protected pool
/// binaries; base64) in document order with `open(bytes)`, as KDBX files store them: XORed with one inner stream
/// that runs through the whole document, history included.
pub(crate) fn unprotect(
    doc: &mut Node,
    open: &mut dyn FnMut(&mut [u8]),
    format: &'static str,
) -> Result<(), ImportError> {
    fn walk(n: &mut Node, open: &mut dyn FnMut(&mut [u8]), format: &'static str) -> Result<(), ImportError> {
        let protected = n
            .attrs
            .iter()
            .position(|(k, v)| k == "Protected" && v.eq_ignore_ascii_case("true"));
        if let Some(i) = protected {
            let mut raw = base64_decode(&n.text, format)?;
            open(&mut raw);
            n.attrs.remove(i);
            if n.name == "Value" {
                let text = std::str::from_utf8(&raw).map_err(|_| bad(format, "a protected value isn't UTF-8"))?;
                n.text = Zeroizing::new(text.to_owned());
                // The only protection flag left: a `ProtectInMemory="False"` the file
                // also carries must not make a decrypted value public.
                n.attrs.retain(|(k, _)| k != "ProtectInMemory");
                n.attrs.push(("ProtectInMemory".into(), "True".into()));
            } else {
                // A protected pool binary (KDBX 3 `Meta/Binaries`): back to plain base64.
                use base64::Engine;
                n.text = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&raw));
            }
        }
        for c in &mut n.children {
            walk(c, open, format)?;
        }
        Ok(())
    }
    walk(doc, open, format)
}

/// Read a KeePass document (XML export, or the XML inside a KDBX file). `inner`:
/// a KDBX 4 file's binaries (its inner header), which `Ref`s index; empty for XML
/// and KDBX 3, whose binaries are in `Meta/Binaries`.
pub(crate) fn read_doc(doc: &Node, inner: &[Zeroizing<Vec<u8>>]) -> Result<ImportSet, ImportError> {
    if doc.name != "KeePassFile" {
        return Err(bad(F, "no KeePassFile element"));
    }
    let meta = doc.child("Meta");
    let bin_node = meta.and_then(|m| m.child("Binaries"));
    let recycle = meta
        .map(|m| m.text_of("RecycleBinUUID").trim().to_owned())
        .unwrap_or_default();
    let root = doc
        .child("Root")
        .and_then(|r| r.child("Group"))
        .ok_or_else(|| bad(F, "no root group"))?;
    let mut set = ImportSet::default();
    // The binary pool indexed by ID once (first wins, as KeePass reads it).
    let mut pool = std::collections::HashMap::new();
    for (i, data) in inner.iter().enumerate() {
        pool.insert(i.to_string(), Bin::Raw(data));
    }
    for b in bin_node.into_iter().flat_map(|p| p.children("Binary")) {
        if let Some(id) = b.attr("ID") {
            pool.entry(id.to_owned()).or_insert(Bin::Xml(b));
        }
    }
    let mut ctx = Ctx {
        binaries: pool,
        recycle,
        history: 0,
        decoded: std::collections::HashMap::new(),
        budget: super::Budget::new(),
    };
    // The root group's name is the database's: not a folder.
    group(root, &mut Vec::new(), &mut ctx, &mut set)?;
    if ctx.history > 0 {
        set.skipped.push(format!("history of {} entr(ies)", ctx.history));
    }
    Ok(set)
}

/// A pool binary: in the XML (base64, maybe gzip), or a KDBX 4 inner-header one.
#[derive(Clone, Copy)]
enum Bin<'a> {
    Xml(&'a Node),
    Raw(&'a [u8]),
}

struct Ctx<'a> {
    binaries: std::collections::HashMap<String, Bin<'a>>,
    recycle: String,
    history: usize,
    /// Pool binaries decoded so far, by ID: each is decoded (and decompressed) once,
    /// however many entries refer to it.
    decoded: std::collections::HashMap<String, Zeroizing<Vec<u8>>>,
    /// Attachment content held, all copies together.
    budget: super::Budget,
}

fn group(g: &Node, path: &mut Vec<String>, ctx: &mut Ctx<'_>, set: &mut ImportSet) -> Result<(), ImportError> {
    for e in g.children("Entry") {
        set.push(entry(e, path, ctx)?)?;
    }
    for sub in g.children("Group") {
        let uuid = sub.text_of("UUID").trim();
        if !ctx.recycle.is_empty() && uuid == ctx.recycle {
            set.skipped.push("the recycle bin".into());
            continue;
        }
        path.push(sub.text_of("Name").to_owned());
        group(sub, path, ctx, set)?;
        path.pop();
    }
    Ok(())
}

fn entry(e: &Node, path: &[String], ctx: &mut Ctx<'_>) -> Result<super::ImportItem, ImportError> {
    let strings: Vec<(&str, &Node)> = e
        .children("String")
        .filter_map(|s| Some((s.child("Key")?.text.as_str(), s.child("Value")?)))
        .collect();
    let get = |k: &str| {
        strings
            .iter()
            .find(|(key, _)| *key == k)
            .map_or("", |(_, v)| v.text.as_str())
    };
    let (user, pass, url) = (get("UserName"), get("Password"), get("URL"));
    let kind = if user.is_empty() && pass.is_empty() && url.is_empty() {
        ItemType::Note
    } else {
        ItemType::Login
    };
    // A protected value (KeePass "protect in memory") stays secret here too: a user
    // name becomes a secret field, a URL a secret field instead of a plain URL, and a
    // title a secret field under a plain stand-in title (titles are never secret).
    // Once per entry: looked up for every extra URL below.
    let protected_keys: std::collections::HashSet<&str> = strings
        .iter()
        .filter(|(_, v)| {
            v.attr("ProtectInMemory")
                .is_some_and(|p| p.eq_ignore_ascii_case("true"))
        })
        .map(|(key, _)| *key)
        .collect();
    let protected = |k: &str| protected_keys.contains(k);
    let title_protected = protected("Title");
    let mut d = Draft::new(kind, if title_protected { PROTECTED_TITLE } else { get("Title") });
    let err = |e: crate::VaultError| bad(F, e.to_string());
    if title_protected {
        d.relocated("title", TITLE_FIELD, get("Title")).map_err(err)?;
    }
    let user_kind = if protected("UserName") {
        FieldKind::Secret
    } else {
        FieldKind::Text
    };
    d.field("username", user, user_kind).map_err(err)?;
    d.field("password", pass, FieldKind::Secret).map_err(err)?;
    if protected("URL") {
        d.relocated("url", URL_FIELD, url).map_err(err)?;
    } else {
        d.url(url);
    }
    d.notes(get("Notes"));
    // KeePass's own TOTP settings, as one otpauth URI.
    let b32 = get("TimeOtp-Secret-Base32");
    if !b32.is_empty() {
        let mut uri = format!("otpauth://totp/x?secret={}", b32.replace(' ', ""));
        for (k, p) in [("TimeOtp-Length", "digits"), ("TimeOtp-Period", "period")] {
            if !get(k).is_empty() {
                uri.push_str(&format!("&{p}={}", get(k).trim()));
            }
        }
        match get("TimeOtp-Algorithm").trim() {
            "HMAC-SHA-256" => uri.push_str("&algorithm=SHA256"),
            "HMAC-SHA-512" => uri.push_str("&algorithm=SHA512"),
            _ => {}
        }
        d.otp("one-time password", &uri).map_err(err)?;
    }
    for (key, v) in &strings {
        if matches!(*key, "Title" | "UserName" | "Password" | "URL" | "Notes")
            || (!b32.is_empty()
                && matches!(
                    *key,
                    "TimeOtp-Secret-Base32" | "TimeOtp-Length" | "TimeOtp-Period" | "TimeOtp-Algorithm"
                ))
        {
            continue;
        }
        if *key == "otp" {
            d.otp("one-time password", &v.text).map_err(err)?;
        } else if key.starts_with("KP2A_URL") && !protected(key) {
            d.url(&v.text);
        } else {
            let protected = v
                .attr("ProtectInMemory")
                .is_some_and(|p| p.eq_ignore_ascii_case("true"));
            let kind = if protected || is_secret_label(key) {
                FieldKind::Secret
            } else {
                FieldKind::Text
            };
            d.field(key, &v.text, kind).map_err(err)?;
        }
    }
    for t in e.text_of("Tags").split([';', ',']) {
        d.tag(t);
    }
    d.folder(path.iter().map(String::as_str));
    if let Some(times) = e.child("Times") {
        d.times(
            kp_time(times.text_of("CreationTime")),
            kp_time(times.text_of("LastModificationTime")),
        );
        if times.text_of("Expires").trim().eq_ignore_ascii_case("true") {
            d.expires(kp_date(times.text_of("ExpiryTime")));
        }
    }
    for b in e.children("Binary") {
        let name = b.text_of("Key");
        let Some(v) = b.child("Value") else { continue };
        let data = match v.attr("Ref") {
            Some(r) => {
                if !ctx.decoded.contains_key(r) {
                    let pool = *ctx
                        .binaries
                        .get(r)
                        .ok_or_else(|| bad(F, "an attachment refers to a missing binary"))?;
                    let data = match pool {
                        Bin::Xml(n) => binary(n)?,
                        Bin::Raw(d) => {
                            if d.len() as u64 > MAX_ATTACHMENT {
                                return Err(ImportError::TooLarge("an attachment is larger than 25 MiB"));
                            }
                            Zeroizing::new(d.to_vec())
                        }
                    };
                    ctx.budget.take(data.len())?;
                    ctx.decoded.insert(r.to_owned(), data);
                }
                let shared = &ctx.decoded[r];
                // Each entry gets its own copy: counted before it is made.
                ctx.budget.take(shared.len())?;
                shared.clone()
            }
            None => {
                let data = binary(v)?;
                ctx.budget.take(data.len())?;
                data
            }
        };
        d.attach(name, data);
    }
    let uuid = e.text_of("UUID").trim();
    if !uuid.is_empty()
        && let Ok(raw) = base64_decode(uuid, F)
    {
        d.source_id(&hex::encode(&*raw));
    }
    if e.child("History").is_some_and(|h| !h.children.is_empty()) {
        ctx.history += 1;
    }
    Ok(d.done())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What breaks without it: a protected value that also says
    /// `ProtectInMemory="False"` imports as public.
    #[test]
    fn a_decrypted_value_stays_protected_whatever_else_it_says() {
        let xml = "<KeePassFile><Root><Group><Name>R</Name><Entry>\
            <String><Key>Title</Key><Value Protected=\"True\" ProtectInMemory=\"False\">AAAA</Value></String>\
            </Entry></Group></Root></KeePassFile>";
        let mut doc = parse(xml, F).unwrap();
        unprotect(&mut doc, &mut |b: &mut [u8]| b.copy_from_slice(b"PB-"), F).unwrap();
        let t = &read_doc(&doc, &[]).unwrap().items[0].item;
        assert!(!t.title.contains("PB-"), "a protected title is shown");
    }

    /// What breaks without it: a user name KeePass protects shows in lists and
    /// masked views after import.
    #[test]
    fn a_protected_user_name_stays_secret() {
        let xml = "<KeePassFile><Root><Group><Name>R</Name><Entry>\
            <String><Key>Title</Key><Value>T</Value></String>\
            <String><Key>UserName</Key><Value ProtectInMemory=\"True\">PB-CANARY-user</Value></String>\
            </Entry></Group></Root></KeePassFile>";
        let set = read_doc(&parse(xml, F).unwrap(), &[]).unwrap();
        let it = &set.items[0].item;
        let f = it.field("username").unwrap();
        assert_eq!(f.value.as_str(), "PB-CANARY-user");
        assert!(it.is_secret(f));
        let xml = "<KeePassFile><Root><Group><Name>R</Name><Entry>\
            <String><Key>Title</Key><Value>T</Value></String>\
            <String><Key>URL</Key><Value ProtectInMemory=\"True\">https://u:PB-CANARY@x.example</Value></String>\
            <String><Key>KP2A_URL_1</Key><Value ProtectInMemory=\"True\">https://PB-CANARY-2@y.example</Value></String>\
            </Entry></Group></Root></KeePassFile>";
        let set = read_doc(&parse(xml, F).unwrap(), &[]).unwrap();
        let it = &set.items[0].item;
        assert!(it.urls.is_empty(), "a protected URL became a plain one");
        let xml = "<KeePassFile><Root><Group><Name>R</Name><Entry>\
            <String><Key>Title</Key><Value ProtectInMemory=\"True\">PB-CANARY-title</Value></String>\
            </Entry></Group></Root></KeePassFile>";
        let t = &read_doc(&parse(xml, F).unwrap(), &[]).unwrap().items[0].item;
        assert!(!t.title.contains("CANARY"), "a protected title is shown");
        let f = t.field(TITLE_FIELD).unwrap();
        assert!(t.is_secret(f) && f.value.as_str() == "PB-CANARY-title");
        let canaries: Vec<_> = it.fields.iter().filter(|f| f.value.contains("PB-CANARY")).collect();
        assert_eq!(canaries.len(), 2);
        assert!(canaries.iter().all(|f| it.is_secret(f)));
    }

    #[test]
    fn entities_and_char_refs_decode_and_others_are_refused() {
        let n = parse("<a>x &amp; &lt;&#65;&#x42;<![CDATA[<c>]]></a>", F).unwrap();
        assert_eq!(n.text.as_str(), "x & <AB<c>");
        assert!(parse("<!DOCTYPE a [<!ENTITY e \"boom\">]><a>&e;</a>", F).is_err());
        assert!(parse("<a><b></a>", F).is_err());
        assert!(parse("<a/><b/>", F).is_err());
        let deep = "<a>".repeat(MAX_DEPTH + 2) + &"</a>".repeat(MAX_DEPTH + 2);
        assert_eq!(parse(&deep, F).err(), Some(bad(F, "XML nested too deeply")));
    }

    #[test]
    fn element_count_is_bounded() {
        let flat = format!("<a>{}</a>", "<b/>".repeat(10));
        assert!(parse_limited(&flat, F, 11).is_ok());
        assert_eq!(
            parse_limited(&flat, F, 10).err(),
            Some(ImportError::TooLarge("too many XML elements"))
        );
    }

    /// One pool binary referenced by many entries: every copy counts against the
    /// import's attachment budget, so a small file can't make gigabytes of copies.
    #[test]
    fn shared_binaries_count_every_copy() {
        use base64::Engine;
        let one_mib = base64::engine::general_purpose::STANDARD.encode(vec![7u8; 1 << 20]);
        let entry = "<Entry><String><Key>Title</Key><Value>x</Value></String><Binary><Key>f</Key><Value Ref=\"0\"/></Binary></Entry>";
        let xml = |n: usize| {
            format!(
                "<KeePassFile><Meta><Binaries><Binary ID=\"0\">{one_mib}</Binary></Binaries></Meta><Root><Group><Name>R</Name>{}</Group></Root></KeePassFile>",
                entry.repeat(n)
            )
        };
        // 1 decoded + 300 copies fit in 512 MiB; 1 + 600 don't.
        assert_eq!(read_xml(xml(300).as_bytes()).unwrap().items.len(), 300);
        assert_eq!(
            read_xml(xml(600).as_bytes()).err(),
            Some(ImportError::TooLarge("more than 512 MiB of attachments"))
        );
    }

    #[test]
    fn kdbx4_base64_times_are_read() {
        // 1970-01-01T00:00:10Z as seconds since 0001-01-01, little-endian, base64.
        let secs: u64 = 62_135_596_800 + 10;
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, secs.to_le_bytes());
        assert_eq!(kp_time(&b64), Some(10_000));
        assert_eq!(kp_time("2000-01-01T00:00:00Z"), Some(946_684_800_000));
    }

    /// What breaks without it: an expiry before 1970 (KDBX 3 writes ISO text, KDBX 4
    /// seconds) imports as "never expires".
    #[test]
    fn expiry_dates_before_1970_are_read_in_both_forms() {
        assert_eq!(kp_date("1969-12-31T00:00:00Z").as_deref(), Some("1969-12-31"));
        assert_eq!(kp_date("1901-02-03T23:59:59Z").as_deref(), Some("1901-02-03"));
        let secs: i64 = 62_135_596_800 - 86_400;
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, secs.to_le_bytes());
        assert_eq!(kp_date(&b64).as_deref(), Some("1969-12-31"));
        assert_eq!(kp_date("2031-07-08T12:00:00Z").as_deref(), Some("2031-07-08"));
        assert_eq!(kp_date("garbage"), None);
    }
}

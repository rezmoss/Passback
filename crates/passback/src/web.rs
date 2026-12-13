//! The web UI, served by the daemon on the loopback interface only (`127.0.0.1`
//! and `::1`, one port), under the name `localhost`: passkeys (WebAuthn) need a
//! name, never an address, and browsers resolve `localhost` themselves (no DNS).
//!
//! A browser gets in by pairing: `passback ui` (from an approved terminal, or with
//! the master password) asks the daemon for a one-time code and opens
//! `http://localhost:<port>/#code=...`. The code sits in the URL fragment (never sent
//! in a request line or a Referer), the page posts it to `/api/pair` once, and gets
//! a session token it keeps in the tab's `sessionStorage` and sends in an
//! `Authorization: Bearer` header. Never a cookie: cookies are shared by every port
//! of `localhost`, so a page served by any other local program (another user's too)
//! would receive it. Storage is per origin, port included. Codes last a minute and
//! work once.
//!
//! Every request: `Host` must be exactly `localhost:<port>` (DNS rebinding), a
//! browser's `Sec-Fetch-Site` must be `same-origin` for the API, every `POST` must
//! carry this origin in `Origin` and a JSON body (CSRF), and no CORS header is ever
//! sent. Responses carry a strict Content-Security-Policy (no inline script, nothing
//! from elsewhere, no framing) and `Cache-Control: no-store`. The page puts vault
//! text on screen with `textContent` only.
//!
//! The API runs the CLI's own commands with `--json` in the daemon (same masking,
//! references and audit entries, client "web"), with arguments built here from
//! checked values: item ids are 32 hex digits, field ids `f` + 12 hex digits, and a
//! search query goes after `--`.

use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    time::Duration,
};

use serde_json::{Value, json};
use zeroize::Zeroizing;

/// How long a pairing code works.
const PAIR_MS: u64 = 60_000;
/// How long a browser session lasts, used or not.
const SESSION_MAX_MS: u64 = 12 * 60 * 60 * 1000;
/// Longest request head.
const MAX_HEAD: usize = 16 * 1024;
/// Longest request body (an item with long notes).
const MAX_BODY: usize = 1 << 20;
/// Most browser sessions at once (the oldest goes).
const MAX_SESSIONS: usize = 16;

const INDEX: &[u8] = include_bytes!("../web/index.html");
const APP_JS: &[u8] = include_bytes!("../web/app.js");
const APP_CSS: &[u8] = include_bytes!("../web/app.css");

/// What a command run for the page may read: the master password (unlock or
/// re-prompt), values for its secret prompts in order, and its stdin (notes).
#[derive(Default)]
pub(crate) struct WebInput {
    pub(crate) password: Option<Zeroizing<String>>,
    /// Quick unlock asked for from the page: Touch ID (no PIN), or this PIN; with
    /// `passkey`, the passkey's PRF output (hex).
    pub(crate) quick: Option<Zeroizing<String>>,
    /// `quick` is a passkey's PRF output.
    pub(crate) passkey: bool,
    pub(crate) answers: std::collections::VecDeque<Zeroizing<String>>,
    pub(crate) stdin: Option<Zeroizing<Vec<u8>>>,
    /// Run only if the vault is still unlocked, with no lock since this epoch, once
    /// the command's turn comes (it may wait behind another).
    pub(crate) unlocked_since: Option<u64>,
    /// Run only if no lock happened since this epoch (the vault may be locked: an
    /// unlock that must not undo a newer lock).
    pub(crate) no_lock_since: Option<u64>,
}

/// Paired browsers and the pending pairing code, by SHA-256 of their secrets.
#[derive(Default)]
pub(crate) struct Sessions {
    by_hash: HashMap<[u8; 32], u64>,
    pairing: Option<([u8; 32], u64)>,
}

fn hash(secret: &str) -> [u8; 32] {
    passback_crypto::hash::sha256_labeled("passback/v1/web-session", &[secret.as_bytes()])
}

fn random_hex() -> Result<String, passback_crypto::Error> {
    let mut b = Zeroizing::new([0u8; 32]);
    passback_crypto::rand::fill(&mut b[..])?;
    Ok(hex::encode(&b[..]))
}

impl Sessions {
    /// A new one-time pairing code (any earlier one stops working).
    pub(crate) fn new_pairing(&mut self, now_ms: u64) -> Result<String, passback_crypto::Error> {
        let code = random_hex()?;
        self.pairing = Some((hash(&code), now_ms + PAIR_MS));
        Ok(code)
    }

    /// Trade a pairing code for a session token.
    fn pair(&mut self, code: &str, now_ms: u64) -> Option<String> {
        let (want, until) = self.pairing?;
        let ok = bool::from(subtle::ConstantTimeEq::ct_eq(&hash(code)[..], &want[..]));
        if !ok || now_ms > until {
            return None;
        }
        self.pairing = None;
        let token = random_hex().ok()?;
        self.expire(now_ms);
        if self.by_hash.len() >= MAX_SESSIONS
            && let Some(oldest) = self.by_hash.iter().min_by_key(|(_, t)| **t).map(|(h, _)| *h)
        {
            self.by_hash.remove(&oldest);
        }
        self.by_hash.insert(hash(&token), now_ms);
        Some(token)
    }

    fn check(&mut self, token: &str, now_ms: u64) -> bool {
        self.expire(now_ms);
        self.by_hash.contains_key(&hash(token))
    }

    fn end(&mut self, token: &str) {
        self.by_hash.remove(&hash(token));
    }

    fn expire(&mut self, now_ms: u64) {
        self.by_hash
            .retain(|_, created| now_ms >= *created && now_ms - *created < SESSION_MAX_MS);
    }

    /// Paired browsers now.
    pub(crate) fn count(&mut self, now_ms: u64) -> usize {
        self.expire(now_ms);
        self.by_hash.len()
    }

    /// Forget every browser and any pending code (kill switch).
    pub(crate) fn revoke_all(&mut self) {
        self.by_hash.clear();
        self.pairing = None;
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Listen on 127.0.0.1 and, where the machine has IPv6, on ::1 with the same port
/// (a port the OS picks; `localhost` may resolve to either), and serve on
/// background threads.
pub(crate) fn start() -> std::io::Result<u16> {
    let mut last = None;
    for _ in 0..16 {
        let v4 = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        let port = v4.local_addr()?.port();
        let v6 = match TcpListener::bind(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port))) {
            Ok(l) => Some(l),
            // That port is taken on ::1: try another one.
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                last = Some(e);
                continue;
            }
            // No IPv6 loopback here (no address, IPv6 turned off, no such address
            // family): the browser falls back to 127.0.0.1.
            Err(_) => None,
        };
        for l in std::iter::once(v4).chain(v6) {
            std::thread::spawn(move || {
                for s in l.incoming() {
                    let Ok(s) = s else { continue };
                    // A bounded number at once: anyone on this machine can connect.
                    let Some(slot) = Slot::take() else {
                        drop(s);
                        continue;
                    };
                    std::thread::spawn(move || {
                        let _slot = slot;
                        let _ = serve(s, port);
                    });
                }
            });
        }
        return Ok(port);
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("no free loopback port")))
}

/// Most connections served at once (a page makes a few at a time).
const MAX_CONNECTIONS: usize = 32;
/// Longest time a request may take to arrive, head and body, however it trickles in.
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// Longest body before the session is checked (the pairing request).
const MAX_UNAUTHENTICATED_BODY: usize = 1024;

static CONNECTIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// One of the [`MAX_CONNECTIONS`]; given back on drop.
struct Slot;

impl Slot {
    fn take() -> Option<Slot> {
        use std::sync::atomic::Ordering::SeqCst;
        CONNECTIONS
            .fetch_update(SeqCst, SeqCst, |n| (n < MAX_CONNECTIONS).then_some(n + 1))
            .ok()
            .map(|_| Slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        CONNECTIONS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Read into `buf` within `deadline` (an absolute time, not per read).
fn read_by(s: &mut TcpStream, buf: &mut [u8], deadline: std::time::Instant) -> Result<usize, u16> {
    let left = deadline.saturating_duration_since(std::time::Instant::now());
    if left.is_zero() {
        return Err(408);
    }
    s.set_read_timeout(Some(left)).map_err(|_| 400u16)?;
    s.read(buf).map_err(|e| {
        if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) {
            408
        } else {
            400
        }
    })
}

struct Request {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    /// What has arrived of the body (all of it after [`read_body`]).
    body: Vec<u8>,
    /// Its declared length.
    body_len: usize,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        let mut found = self.headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name));
        let first = found.next().map(|(_, v)| v.as_str());
        // A repeated security header is refused rather than guessed at.
        if found.next().is_some() {
            Some("\u{0}duplicate")
        } else {
            first
        }
    }

    /// The session token from `Authorization: Bearer <token>`.
    fn bearer(&self) -> Option<String> {
        let v = self.header("authorization")?;
        let (scheme, token) = v.trim().split_once(' ')?;
        scheme.eq_ignore_ascii_case("bearer").then(|| token.trim().to_owned())
    }

    fn query_param(&self, name: &str) -> Option<String> {
        self.query.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (k == name).then(|| percent_decode(v))
        })
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The request head; the body is read by [`read_body`] once the caller knows how
/// much it accepts from this client.
fn read_request(s: &mut TcpStream, deadline: std::time::Instant) -> Result<Request, u16> {
    let mut buf = Vec::with_capacity(4096);
    // Wiped on every return: requests carry tokens, passwords and secrets, and the
    // stack isn't covered by the wiping allocator.
    let mut chunk = Zeroizing::new([0u8; 4096]);
    let head_len = loop {
        let n = read_by(s, &mut chunk[..], deadline)?;
        if n == 0 {
            return Err(400);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > MAX_HEAD {
            return Err(431);
        }
    };
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(&buf[..head_len]) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(400),
    }
    let method = req.method.ok_or(400u16)?.to_owned();
    let target = req.path.ok_or(400u16)?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let headers: Vec<(String, String)> = req
        .headers
        .iter()
        .map(|h| (h.name.to_owned(), String::from_utf8_lossy(h.value).into_owned()))
        .collect();
    if headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("transfer-encoding")) {
        return Err(501);
    }
    let mut lens = headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("content-length"));
    let len: usize = match (lens.next(), lens.next()) {
        (Some((_, v)), None) => v.trim().parse().map_err(|_| 400u16)?,
        (None, _) => 0,
        (Some(_), Some(_)) => return Err(400),
    };
    if len > MAX_BODY {
        return Err(413);
    }
    let body = buf[head_len..].to_vec();
    if body.len() > len {
        return Err(400);
    }
    Ok(Request {
        method,
        path: path.to_owned(),
        query: query.to_owned(),
        headers,
        body,
        body_len: len,
    })
}

/// Read the rest of the body, at most `max` bytes, by `deadline`.
fn read_body(s: &mut TcpStream, req: &mut Request, max: usize, deadline: std::time::Instant) -> Result<(), u16> {
    if req.body_len > max {
        return Err(413);
    }
    let have = req.body.len();
    req.body.resize(req.body_len, 0);
    let mut at = have;
    while at < req.body_len {
        let n = read_by(s, &mut req.body[at..], deadline)?;
        if n == 0 {
            return Err(400);
        }
        at += n;
    }
    Ok(())
}

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; \
                   form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        408 => "Request Timeout",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        423 => "Locked",
        428 => "Precondition Required",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        _ => "Internal Server Error",
    }
}

fn respond(s: &mut TcpStream, status: u16, ctype: &str, body: &[u8], extra: &[(&str, String)]) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\
         Content-Security-Policy: {CSP}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\nCross-Origin-Opener-Policy: same-origin\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\n\
         Permissions-Policy: camera=(), microphone=(), geolocation=(), clipboard-read=()\r\n",
        reason(status),
        body.len()
    );
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let mut out = Zeroizing::new(head.into_bytes());
    out.extend_from_slice(body);
    s.write_all(&out)?;
    s.flush()
}

fn json_reply(s: &mut TcpStream, status: u16, v: &Value, extra: &[(&str, String)]) -> std::io::Result<()> {
    let body = Zeroizing::new(serde_json::to_vec(v).unwrap_or_default());
    respond(s, status, "application/json", &body, extra)
}

fn error(s: &mut TcpStream, status: u16, msg: &str) -> std::io::Result<()> {
    json_reply(s, status, &json!({ "error": msg }), &[])
}

fn serve(mut s: TcpStream, port: u16) -> std::io::Result<()> {
    s.set_write_timeout(Some(Duration::from_secs(30)))?;
    REQUEST_EPOCH.with(|e| e.set(crate::held::epoch_now()));
    let deadline = std::time::Instant::now() + REQUEST_DEADLINE;
    let mut req = match read_request(&mut s, deadline) {
        Ok(r) => r,
        Err(status) => return error(&mut s, status, "bad request"),
    };
    let origin = format!("http://localhost:{port}");
    // DNS rebinding: a page from another name resolving to 127.0.0.1 sends its own
    // name here. `localhost` itself is never looked up in DNS by browsers.
    if req.header("host") != Some(&format!("localhost:{port}")) {
        return error(&mut s, 421, "use http://localhost with this port");
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/" | "/index.html") => return respond(&mut s, 200, "text/html; charset=utf-8", INDEX, &[]),
        ("GET", "/app.js") => return respond(&mut s, 200, "text/javascript; charset=utf-8", APP_JS, &[]),
        ("GET", "/app.css") => return respond(&mut s, 200, "text/css; charset=utf-8", APP_CSS, &[]),
        _ => {}
    }
    if !req.path.starts_with("/api/") {
        return error(&mut s, 404, "not found");
    }
    if let Some(site) = req.header("sec-fetch-site")
        && site != "same-origin"
    {
        return error(&mut s, 403, "cross-site request refused");
    }
    let post = match req.method.as_str() {
        "GET" => false,
        "POST" => true,
        _ => return error(&mut s, 405, "method not allowed"),
    };
    let body: Value = if post {
        if req.header("origin") != Some(origin.as_str()) {
            return error(&mut s, 403, "cross-origin request refused");
        }
        if !req
            .header("content-type")
            .is_some_and(|c| c.split(';').next().is_some_and(|t| t.trim() == "application/json"))
        {
            return error(&mut s, 415, "JSON only");
        }
        // The body only once its sender may send one: a paired page, or a pairing
        // request (small). Nobody else makes the daemon hold a large buffer.
        let max = if req.path == "/api/pair" {
            MAX_UNAUTHENTICATED_BODY
        } else {
            let token = req.bearer().unwrap_or_default();
            if token.is_empty() || !crate::daemon::web_state(|w, _| w.check(&token, now_ms())) {
                return error(&mut s, 401, "not paired; run `passback ui`");
            }
            MAX_BODY
        };
        if let Err(status) = read_body(&mut s, &mut req, max, deadline) {
            return error(&mut s, status, "bad request");
        }
        match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return error(&mut s, 400, "malformed JSON"),
        }
    } else {
        Value::Null
    };
    if (post, req.path.as_str()) == (true, "/api/pair") {
        let code = body["code"].as_str().unwrap_or_default();
        return match crate::daemon::web_state(|w, _| w.pair(code, now_ms())) {
            Some(token) => json_reply(&mut s, 200, &json!({"paired": true, "token": token}), &[]),
            None => error(
                &mut s,
                401,
                "this pairing link was used or has expired; run `passback ui` again",
            ),
        };
    }
    let token = req.bearer().unwrap_or_default();
    if token.is_empty() || !crate::daemon::web_state(|w, _| w.check(&token, now_ms())) {
        return error(&mut s, 401, "not paired; run `passback ui`");
    }
    SESSION.with(|c| *c.borrow_mut() = Some(Zeroizing::new(token.clone())));
    let r = route(&mut s, post, &req, &body, &token);
    SESSION.with(|c| *c.borrow_mut() = None);
    r
}

thread_local! {
    /// The lock epoch when the request this thread serves started arriving: a lock
    /// while its body trickles in counts against it.
    static REQUEST_EPOCH: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) };
}

fn request_epoch() -> u64 {
    REQUEST_EPOCH.with(std::cell::Cell::get)
}

thread_local! {
    /// The session of the request this thread serves.
    static SESSION: std::cell::RefCell<Option<Zeroizing<String>>> = const { std::cell::RefCell::new(None) };
}

/// Whether the session of the request on this thread is still paired. Checked again
/// once a command's turn comes: a request that waited behind another command must not
/// run after a logout or the kill switch ended its session.
pub(crate) fn session_still_valid() -> bool {
    SESSION.with(|c| {
        c.borrow()
            .as_ref()
            .is_some_and(|t| crate::daemon::web_state(|w, _| w.check(t, now_ms())))
    })
}

/// The master password the page sent for a re-prompt item, if any.
fn reprompt_input(body: &Value) -> WebInput {
    WebInput {
        password: body["password"].as_str().map(|p| Zeroizing::new(p.to_owned())),
        ..Default::default()
    }
}

/// Exactly `len` hex digits.
fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_item_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A field id the page may name: generated ones (`f` + 12 hex digits) and the ones
/// imports keep (`f1`, `username`...), as long as they can't be read as anything else
/// on a command line: no leading `-`, no `=`, no spaces or control characters (always
/// passed as `--option=ID`).
fn is_field_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

/// Run a command and answer with its JSON (or its error). `download`: send stdout
/// as a file with this name instead.
/// Run a command on the unlocked vault. Never unlocks it: a request that waited
/// behind another command while the vault was locked is refused in its turn (423),
/// even if it carries a password (re-prompt); only the unlock routes unlock.
fn command(s: &mut TcpStream, argv: &[&str], input: WebInput, download: Option<&str>) -> std::io::Result<()> {
    if !crate::held::unlocked() {
        return error(s, 423, "locked");
    }
    let input = WebInput {
        unlocked_since: input.unlocked_since.or(Some(request_epoch())),
        ..input
    };
    run_command(s, argv, input, download)
}

/// [`command`] for a quick unlock from the page: runs while locked (it unlocks).
fn command_unlocking(s: &mut TcpStream, argv: &[&str], input: WebInput) -> std::io::Result<()> {
    run_command(s, argv, input, None)
}

fn run_command(s: &mut TcpStream, argv: &[&str], input: WebInput, download: Option<&str>) -> std::io::Result<()> {
    let argv = argv.iter().map(|a| (*a).to_owned()).collect();
    let (code, out, err) = crate::daemon::run_web(argv, input);
    if code == 0 {
        if let Some(name) = download {
            // Plain characters only, no leading dots (no hidden or `..` names).
            let safe: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || ".-_ ".contains(c) {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let safe = match safe.trim_start_matches('.') {
                "" => "attachment".to_owned(),
                rest => rest.to_owned(),
            };
            return respond(
                s,
                200,
                "application/octet-stream",
                &out,
                &[("Content-Disposition", format!("attachment; filename=\"{safe}\""))],
            );
        }
        if out.is_empty() {
            return json_reply(s, 200, &json!({"ok": true}), &[]);
        }
        return respond(s, 200, "application/json", &out, &[]);
    }
    let msg = err.lines().next().unwrap_or("failed").trim_start_matches("passback: ");
    if msg.contains("changed since it was read") {
        return json_reply(s, 409, &json!({"error": msg, "conflict": true}), &[]);
    }
    if msg.contains("asks for the master password again") {
        return json_reply(s, 428, &json!({"error": msg, "reprompt": true}), &[]);
    }
    let status = match code {
        LOCKED => 423,
        UNPAIRED => 401,
        2 => 400,
        // A wrong password (or other factor): not the page's pairing, which stays.
        3 => 403,
        4 => 409,
        5 => 404,
        _ => 500,
    };
    error(s, status, msg)
}

/// Exit code `run_web` gives a command refused because the vault locked meanwhile.
pub(crate) const LOCKED: u8 = 75;
/// Exit code `run_web` gives when the page's session ended while the command waited.
pub(crate) const UNPAIRED: u8 = 76;

/// A string from the request body, or an error answer.
fn text_of<'a>(v: &'a Value, what: &str) -> Result<&'a str, String> {
    let t = v.as_str().ok_or_else(|| format!("{what} must be text"))?;
    if t.len() > 64 * 1024 || t.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(format!("{what} is too long or has control characters"));
    }
    Ok(t)
}

fn label_of(v: &Value) -> Result<String, String> {
    let l = text_of(v, "a field name")?.trim();
    if l.is_empty() || l.len() > 200 || l.contains('=') || l.contains('\n') {
        return Err("a field name must be 1 to 200 characters, without = or line breaks".into());
    }
    Ok(l.to_owned())
}

/// The command line and inputs for one item change from the page (`add`, or
/// `edit ID`). Every value goes as `--option=value`, so none can turn into an option.
fn item_argv(head: &[&str], b: &Value) -> Result<(Vec<String>, WebInput), String> {
    let mut argv: Vec<String> = head.iter().map(|s| (*s).to_owned()).collect();
    // The master password, when the page asks again (turning re-prompt off).
    let mut input = reprompt_input(b);
    let mut opt = |name: &str, v: &str| argv.push(format!("--{name}={v}"));
    for (key, name) in [("title", "title"), ("folder", "folder"), ("expires", "expires")] {
        if !b[key].is_null() {
            opt(name, text_of(&b[key], key)?);
        }
    }
    for (key, name) in [
        ("tags_add", "tag"),
        ("tags_remove", "untag"),
        ("urls_add", "url"),
        ("urls_remove", "remove-url"),
        ("links_add", "link"),
        ("links_remove", "unlink"),
    ] {
        for x in b[key].as_array().into_iter().flatten() {
            let t = text_of(x, key)?;
            if key.starts_with("links") && !is_item_id(t) {
                return Err("a link must be an item id".into());
            }
            opt(name, t);
        }
    }
    for x in b["unset"].as_array().into_iter().flatten() {
        let id = text_of(x, "unset")?;
        if !is_field_id(id) || id == "notes" {
            return Err("unknown field".into());
        }
        opt("unset", id);
    }
    if head[0] == "edit"
        && let Some(n) = b["version"].as_u64()
    {
        opt("expect-version", &n.to_string());
    }
    for r in b["rename"].as_array().into_iter().flatten() {
        let id = text_of(&r["id"], "rename")?;
        if !is_field_id(id) || id == "notes" {
            return Err("unknown field".into());
        }
        opt("rename", &format!("{id}={}", label_of(&r["label"])?));
    }
    // An existing field by its id (labels may repeat); a new one with `--new-field` /
    // `--new-secret`, which never land on an existing field (not even one whose id is
    // the new name). Secret values go in the order the command reads them: those of
    // existing fields first, then the new ones.
    let mut new_answers = Vec::new();
    for f in b["set"].as_array().into_iter().flatten() {
        let existing = match f["id"].as_str() {
            Some(id) if is_field_id(id) && id != "notes" => Some(id.to_owned()),
            Some(_) => return Err("unknown field".into()),
            None => None,
        };
        let value = text_of(&f["value"], "a value")?;
        match (existing, f["secret"] == true) {
            (Some(id), true) => {
                opt("secret", &id);
                input.answers.push_back(Zeroizing::new(value.to_owned()));
            }
            (Some(id), false) => opt("field", &format!("{id}={value}")),
            (None, true) => {
                opt("new-secret", &label_of(&f["label"])?);
                new_answers.push(Zeroizing::new(value.to_owned()));
            }
            (None, false) => opt("new-field", &format!("{}={value}", label_of(&f["label"])?)),
        }
    }
    input.answers.extend(new_answers);
    for (key, on, off) in [
        ("favorite", "favorite", "unfavorite"),
        ("reprompt", "reprompt", "no-reprompt"),
    ] {
        match b[key].as_bool() {
            Some(true) => argv.push(format!("--{on}")),
            Some(false) if head[0] == "edit" => argv.push(format!("--{off}")),
            _ => {}
        }
    }
    if !b["notes"].is_null() {
        let n = text_of(&b["notes"], "notes")?;
        argv.push("--notes-file=-".into());
        input.stdin = Some(Zeroizing::new(n.as_bytes().to_vec()));
    }
    argv.push("--json".into());
    Ok((argv, input))
}

/// Item types the page may create (templates stay a CLI feature).
const TYPES: &[&str] = &[
    "login",
    "note",
    "card",
    "identity",
    "ssh-key",
    "api-credential",
    "database",
    "server",
    "wifi",
    "software-license",
    "document",
];

fn route(s: &mut TcpStream, post: bool, req: &Request, body: &Value, token: &str) -> std::io::Result<()> {
    let parts: Vec<&str> = req.path.trim_start_matches("/api/").split('/').collect();
    match (post, parts.as_slice()) {
        (false, ["dashboard"]) => json_reply(s, 200, &crate::daemon::dashboard(), &[]),
        (true, ["unlock"]) if body["quick"] == "passkey" => {
            let Some(prf) = body["prf"].as_str().filter(|p| is_hex(p, 64)) else {
                return error(s, 400, "prf must be 32 bytes in hex");
            };
            // The epoch from before the passkey prompt: a lock (or kill switch) while it
            // was open isn't undone by the prompt finishing.
            let Some(epoch) = body["epoch"].as_u64().filter(|e| *e == crate::held::epoch_now()) else {
                return error(s, 409, "locked again while the passkey was asked; try again");
            };
            let input = WebInput {
                quick: Some(Zeroizing::new(prf.to_owned())),
                passkey: true,
                no_lock_since: Some(epoch),
                ..Default::default()
            };
            command_unlocking(s, &["list", "--json"], input)
        }
        (false, ["passkey"]) => match crate::daemon::passkey_info() {
            Some(i) => json_reply(s, 200, &i, &[]),
            None => error(s, 500, "no vault"),
        },
        (true, ["passkey", "enroll"]) => {
            let (Some(pw), Some(id), Some(prf)) = (
                body["password"].as_str(),
                body["credential_id"]
                    .as_str()
                    .filter(|c| c.len() % 2 == 0 && is_hex(c, c.len()) && (2..=2046).contains(&c.len())),
                body["prf"].as_str().filter(|p| is_hex(p, 64)),
            ) else {
                return error(s, 400, "password, credential_id (hex) and prf (32 bytes hex) needed");
            };
            // The epoch from before the passkey prompt: a lock (and unlock) while it was
            // open makes the password typed before it stale.
            let Some(epoch) = body["epoch"].as_u64().filter(|e| *e == crate::held::epoch_now()) else {
                return error(s, 409, "locked meanwhile; set the passkey up again");
            };
            let input = WebInput {
                password: Some(Zeroizing::new(pw.to_owned())),
                quick: Some(Zeroizing::new(prf.to_owned())),
                passkey: true,
                unlocked_since: Some(epoch),
                ..Default::default()
            };
            // Only while unlocked: a request that waited out a lock (the passkey
            // prompt takes a while, or it queued behind another command) must not
            // unlock again with a password typed before. Checked again in its turn.
            let id_arg = format!("--credential-id={id}");
            command(s, &["quick-unlock", "on", "--passkey", &id_arg, "--json"], input, None)
        }
        (true, ["passkey", "remove"]) => run_command(
            s,
            &["quick-unlock", "off", "--passkey", "--json"],
            WebInput::default(),
            None,
        ),
        (true, ["unlock"]) if body["quick"] == true => {
            // Touch ID shows its prompt on this Mac; a PIN comes from the page. If
            // it doesn't work the command stops at the password prompt (none given).
            let input = WebInput {
                quick: Some(Zeroizing::new(body["pin"].as_str().unwrap_or_default().to_owned())),
                // A lock that comes while this waits for its turn isn't undone by it.
                no_lock_since: Some(request_epoch()),
                ..Default::default()
            };
            command_unlocking(s, &["list", "--json"], input)
        }
        (true, ["unlock"]) => {
            let Some(pw) = body["password"].as_str() else {
                return error(s, 400, "password missing");
            };
            let input = WebInput {
                password: Some(Zeroizing::new(pw.to_owned())),
                no_lock_since: Some(request_epoch()),
                ..Default::default()
            };
            command_unlocking(s, &["list", "--json"], input)
        }
        (true, ["lock"]) => {
            crate::daemon::lock("web");
            // The page records this lock as seen (its next poll doesn't treat it as
            // someone else's).
            json_reply(s, 200, &json!({"ok": true, "epoch": crate::held::epoch_now()}), &[])
        }
        (true, ["kill"]) => {
            match crate::daemon::kill_switch("web") {
                Ok(()) => json_reply(s, 200, &json!({"ok": true}), &[]),
                // Locked and revoked, but not all of it: the page doesn't say "done".
                Err(m) => error(s, 500, &m),
            }
        }
        (true, ["logout"]) => {
            crate::daemon::web_state(|w, _| w.end(token));
            json_reply(s, 200, &json!({"ok": true}), &[])
        }
        (true, ["sessions", id, "revoke"]) => match id.parse::<u64>() {
            Ok(n) if crate::daemon::revoke_terminal(n) => json_reply(s, 200, &json!({"ok": true}), &[]),
            _ => error(s, 404, "no such session"),
        },
        (false, ["items"]) => {
            let q = req.query_param("q").unwrap_or_default();
            let trash = req.query_param("trash").is_some();
            if trash {
                command(s, &["list", "--trash", "--json"], WebInput::default(), None)
            } else if q.trim().is_empty() {
                command(s, &["list", "--json"], WebInput::default(), None)
            } else if q.len() > 1024 {
                error(s, 400, "query too long")
            } else {
                command(s, &["search", "--json", "--", &q], WebInput::default(), None)
            }
        }
        (true, ["items"]) => {
            let kind = body["type"].as_str().unwrap_or_default();
            if !TYPES.contains(&kind) {
                return error(s, 400, "unknown item type");
            }
            if body["title"].as_str().is_none_or(|t| t.trim().is_empty()) {
                return error(s, 400, "a title is needed");
            }
            match item_argv(&["add", kind], body) {
                Ok((argv, input)) => {
                    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
                    command(s, &argv, input, None)
                }
                Err(e) => error(s, 400, &e),
            }
        }
        (false, ["items", id]) if is_item_id(id) => command(s, &["get", id, "--json"], WebInput::default(), None),
        (true, ["items", id, "edit"]) if is_item_id(id) => match item_argv(&["edit", id], body) {
            Ok((argv, input)) => {
                let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
                command(s, &argv, input, None)
            }
            Err(e) => error(s, 400, &e),
        },
        (true, ["items", id, action @ ("trash" | "restore" | "purge")]) if is_item_id(id) => {
            let cmd = match *action {
                "trash" => "rm",
                other => other,
            };
            command(s, &[cmd, id, "--json"], WebInput::default(), None)
        }
        (false, ["items", id, "history"]) if is_item_id(id) => {
            command(s, &["history", id, "--json"], WebInput::default(), None)
        }
        (true, ["items", id, "history", n, "restore"]) if is_item_id(id) && n.parse::<u64>().is_ok() => command(
            s,
            &["history", id, "--restore", n, "--json"],
            reprompt_input(body),
            None,
        ),
        (true, ["items", id, "reveal"]) if is_item_id(id) => {
            let field = body["field"].as_str().unwrap_or_default();
            if !is_field_id(field) {
                return error(s, 400, "unknown field");
            }
            let mode = match body["show"].as_str() {
                Some("qr") => Some("--qr"),
                Some("large") => Some("--large"),
                _ => None,
            };
            let field_arg = format!("--field={field}");
            let mut argv = vec!["get", id, field_arg.as_str(), "--json"];
            argv.extend(mode);
            command(s, &argv, reprompt_input(body), None)
        }
        // POST: an HOTP code moves its counter.
        (true, ["items", id, "totp"]) if is_item_id(id) => {
            // The field the page asked about (several seeds may sit in one item).
            let field = match body["field"].as_str() {
                Some(f) if is_field_id(f) && f != "notes" => Some(format!("--field={f}")),
                Some(_) => return error(s, 400, "unknown field"),
                None => None,
            };
            let mut argv = vec!["totp", id, "--json"];
            argv.extend(field.as_deref());
            command(s, &argv, reprompt_input(body), None)
        }
        (true, ["items", id, "attachment"]) if is_item_id(id) => {
            let att = body["attachment"].as_str().unwrap_or_default();
            if !is_item_id(att) {
                return error(s, 400, "unknown attachment");
            }
            let name = body["name"].as_str().unwrap_or("attachment").to_owned();
            command(
                s,
                &["attachment", id, att, "--out", "-"],
                reprompt_input(body),
                Some(&name),
            )
        }
        (true, ["items", keep, "merge"]) if is_item_id(keep) => {
            let dup = body["duplicate"].as_str().unwrap_or_default();
            if !is_item_id(dup) {
                return error(s, 400, "unknown item");
            }
            command(s, &["merge-items", keep, dup, "--json"], WebInput::default(), None)
        }
        (false, ["duplicates"]) => command(s, &["duplicates", "--json"], WebInput::default(), None),
        (false, ["reports", kind @ ("health" | "expiry")]) => {
            command(s, &["report", kind, "--json"], WebInput::default(), None)
        }
        (true, ["generate"]) => {
            let mut argv: Vec<String> = Vec::new();
            match body["kind"].as_str() {
                Some("passphrase") => {
                    let words = body["words"].as_u64().unwrap_or(6).clamp(3, 20);
                    argv.extend(["generate".into(), "passphrase".into(), format!("--words={words}")]);
                }
                _ => {
                    let length = body["length"].as_u64().unwrap_or(20).clamp(8, 128);
                    argv.extend(["generate".into(), "password".into(), format!("--length={length}")]);
                    if body["symbols"] == false {
                        argv.push("--no-symbols".into());
                    }
                }
            }
            argv.push("--json".into());
            let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
            // Generating needs no vault: run even while locked.
            let (code, out, err) =
                crate::daemon::run_web(argv.iter().map(|a| (*a).to_owned()).collect(), WebInput::default());
            if code == 0 {
                respond(s, 200, "application/json", &out, &[])
            } else {
                error(s, 400, err.lines().next().unwrap_or("failed"))
            }
        }
        (false, ["audit"]) => {
            let last = req
                .query_param("last")
                .and_then(|n| n.parse::<u32>().ok())
                .unwrap_or(200)
                .clamp(1, 10_000)
                .to_string();
            command(
                s,
                &["audit", "show", "--json", "--last", &last],
                WebInput::default(),
                None,
            )
        }
        _ => error(s, 404, "not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_codes_work_once_and_expire() {
        let mut w = Sessions::default();
        let code = w.new_pairing(0).unwrap();
        assert!(w.pair("0".repeat(64).as_str(), 1).is_none(), "a wrong code");
        let t = w.pair(&code, 1).expect("the right code");
        assert!(w.check(&t, 2));
        assert!(w.pair(&code, 3).is_none(), "used twice");
        let late = w.new_pairing(10).unwrap();
        assert!(w.pair(&late, 10 + PAIR_MS + 1).is_none(), "expired");
        assert!(!w.check(&t, SESSION_MAX_MS + 1), "sessions end");
        let again = w.new_pairing(0).unwrap();
        let t = w.pair(&again, 0).unwrap();
        w.revoke_all();
        assert!(!w.check(&t, 1));
    }

    #[test]
    fn ids_and_queries_are_checked_before_they_reach_a_command() {
        assert!(is_item_id(&"a".repeat(32)));
        for bad in ["", "--json", &"a".repeat(31), &"g".repeat(32), "../x"] {
            assert!(!is_item_id(bad), "{bad}");
        }
        for good in ["f0123456789ab", "notes", "f1", "username", "a.b:c_d-e"] {
            assert!(is_field_id(good), "{good}");
        }
        for bad in ["", "--raw", "-x", "a=b", "a b", "x\n", &"f".repeat(65)] {
            assert!(!is_field_id(bad), "{bad}");
        }
        assert_eq!(percent_decode("a%20b+c%2Fd%zz%"), "a b c/d%zz%");
    }

    #[test]
    fn the_page_never_writes_html_from_data() {
        let js = std::str::from_utf8(APP_JS).unwrap();
        for bad in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
        ] {
            assert!(!js.contains(bad), "app.js uses {bad}");
        }
        let html = std::str::from_utf8(INDEX).unwrap();
        assert!(!html.contains("<script>"), "inline script in index.html");
        // No inline event handlers (` onclick=`...): the CSP would block them anyway.
        let handler = html.match_indices(" on").any(|(i, _)| {
            let rest = &html[i + 3..];
            let name_len = rest.bytes().take_while(u8::is_ascii_lowercase).count();
            name_len > 0 && rest[name_len..].starts_with('=')
        });
        assert!(!handler, "inline event handler in index.html");
    }
}

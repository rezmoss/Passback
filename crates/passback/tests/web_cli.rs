//! The web UI's server, over plain HTTP from the test: pairing, the checks against
//! other sites (Host, Origin, Sec-Fetch-Site, content type), security headers,
//! masking and audited reveals, lock, unlock and the kill switch.

mod common;

use std::{
    io::{Read, Write},
    net::TcpStream,
    process::{Child, Stdio},
    time::{Duration, Instant},
};

use common::{Home, PW};
use serde_json::Value;

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(h: &Home) -> Daemon {
    let child = h
        .std_cmd(&["serve", "--foreground"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let d = Daemon(child);
    let t = Instant::now();
    loop {
        let out = h.cmd(&["daemon", "status", "--json"]).output().unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        if v["running"] == true {
            return d;
        }
        assert!(t.elapsed() < Duration::from_secs(60), "the daemon never answered");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A one-time link from `passback ui` (approved with the password).
fn link(h: &Home) -> (u16, String) {
    let j = h.json(&[PW], &["ui", "--no-open"]);
    let url = j["url"].as_str().unwrap();
    let rest = url.strip_prefix("http://localhost:").unwrap();
    let (port, frag) = rest.split_once('/').unwrap();
    (port.parse().unwrap(), frag.strip_prefix("#code=").unwrap().to_owned())
}

struct Resp {
    status: u16,
    headers: String,
    body: String,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
}

/// One raw HTTP request (`headers` are complete lines without CRLF).
fn http(port: u16, method: &str, path: &str, headers: &[String], body: &str) -> Resp {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    for h in headers {
        req.push_str(h);
        req.push_str("\r\n");
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let out = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = out.split_once("\r\n\r\n").unwrap();
    Resp {
        status: head[9..12].parse().unwrap(),
        headers: head.to_owned(),
        body: body.to_owned(),
    }
}

/// A browser on this page: right Host, Origin and fetch metadata, and its cookie.
struct Browser {
    port: u16,
    cookie: Option<String>,
}

impl Browser {
    fn base(&self) -> Vec<String> {
        let mut h = vec![
            format!("Host: localhost:{}", self.port),
            "Sec-Fetch-Site: same-origin".into(),
        ];
        if let Some(c) = &self.cookie {
            h.push(format!("Cookie: {c}"));
        }
        h
    }

    fn get(&self, path: &str) -> Resp {
        http(self.port, "GET", path, &self.base(), "")
    }

    fn post(&self, path: &str, body: &str) -> Resp {
        let mut h = self.base();
        h.push(format!("Origin: http://localhost:{}", self.port));
        h.push("Content-Type: application/json".into());
        http(self.port, "POST", path, &h, body)
    }

    fn pair(&mut self, code: &str) -> Resp {
        let r = self.post("/api/pair", &format!(r#"{{"code":"{code}"}}"#));
        if r.status == 200 {
            let line = r.headers.lines().find(|l| l.starts_with("Set-Cookie: ")).unwrap();
            let c = line["Set-Cookie: ".len()..].split(';').next().unwrap().to_owned();
            assert!(line.contains("HttpOnly") && line.contains("SameSite=Strict"), "{line}");
            self.cookie = Some(c);
        }
        r
    }
}

fn seeded() -> Home {
    let h = Home::new();
    h.init(&[]);
    h.json(
        &[PW, "PB-CANARY-pw"],
        &[
            "add",
            "login",
            "--title",
            "<img src=x onerror=alert(1)>",
            "--field",
            "username=me",
            "--secret",
            "password",
        ],
    );
    h
}

/// What breaks without it: another web page, another site name that resolves to
/// the loopback address, or a stolen link gets into the vault.
#[test]
fn only_a_paired_page_of_this_origin_gets_in() {
    let h = seeded();
    let _d = start(&h);
    let (port, code) = link(&h);
    let mut b = Browser { port, cookie: None };
    // The page itself is served to anyone (it holds nothing), with the headers.
    for p in ["/", "/app.js", "/app.css"] {
        let r = b.get(p);
        assert_eq!(r.status, 200, "{p}");
        for want in [
            "Content-Security-Policy: default-src 'none'; script-src 'self'",
            "frame-ancestors 'none'",
            "X-Content-Type-Options: nosniff",
            "Cache-Control: no-store",
        ] {
            assert!(r.headers.contains(want), "{p} lacks {want}");
        }
        assert!(
            !r.headers.to_ascii_lowercase().contains("access-control-allow"),
            "CORS on {p}"
        );
    }
    // Without a session: nothing.
    assert_eq!(b.get("/api/items").status, 401);
    // DNS rebinding: another Host name.
    let rebound = http(port, "GET", "/api/items", &[format!("Host: evil.example:{port}")], "");
    assert_eq!(rebound.status, 421);
    // Only the name: the address form is another origin (cookies, passkeys).
    let address = http(port, "GET", "/api/items", &[format!("Host: 127.0.0.1:{port}")], "");
    assert_eq!(address.status, 421);
    // `localhost` may resolve to ::1: served there too, where the machine has it.
    if let Ok(mut s6) = TcpStream::connect(("::1", port)) {
        s6.write_all(format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Length: 0\r\n\r\n").as_bytes())
            .unwrap();
        let mut out = Vec::new();
        s6.read_to_end(&mut out).unwrap();
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
    }
    // Pairing from another origin, without JSON, or with a wrong code.
    let cross = http(
        port,
        "POST",
        "/api/pair",
        &[
            format!("Host: localhost:{port}"),
            "Origin: http://evil.example".into(),
            "Content-Type: application/json".into(),
        ],
        &format!(r#"{{"code":"{code}"}}"#),
    );
    assert_eq!(cross.status, 403);
    let form = http(
        port,
        "POST",
        "/api/pair",
        &[
            format!("Host: localhost:{port}"),
            format!("Origin: http://localhost:{port}"),
            "Content-Type: text/plain".into(),
        ],
        &format!(r#"{{"code":"{code}"}}"#),
    );
    assert_eq!(form.status, 415);
    assert_eq!(b.pair(&"0".repeat(64)).status, 401);
    // The right code once; never twice.
    assert_eq!(b.pair(&code).status, 200);
    let mut other = Browser { port, cookie: None };
    assert_eq!(other.pair(&code).status, 401, "a used link works again");
    assert_eq!(b.get("/api/items").status, 200);
    // A cross-site request carrying the cookie is refused.
    let mut h2 = b.base();
    h2.retain(|l| !l.starts_with("Sec-Fetch-Site"));
    h2.push("Sec-Fetch-Site: cross-site".into());
    assert_eq!(http(port, "GET", "/api/items", &h2, "").status, 403);
    // A POST from another origin with the cookie is refused.
    let mut h3 = b.base();
    h3.push("Origin: http://127.0.0.1:1".into());
    h3.push("Content-Type: application/json".into());
    assert_eq!(http(port, "POST", "/api/lock", &h3, "{}").status, 403);
    assert_eq!(
        b.get("/api/dashboard").json()["unlocked"],
        true,
        "the refused lock did nothing"
    );
}

/// What breaks without it: the web shows secrets without a reveal, a reveal goes
/// unlogged, or crafted ids slip options into the command.
#[test]
fn secrets_stay_masked_until_revealed_and_every_access_is_logged() {
    let h = seeded();
    let _d = start(&h);
    let (port, code) = link(&h);
    let mut b = Browser { port, cookie: None };
    assert_eq!(b.pair(&code).status, 200);
    let list = b.get("/api/items");
    assert!(!list.body.contains("CANARY"));
    let id = list.json()[0]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        list.json()[0]["title"],
        "<img src=x onerror=alert(1)>",
        "text, served as JSON"
    );
    assert!(list.headers.contains("Content-Type: application/json"));
    let item = b.get(&format!("/api/items/{id}"));
    assert!(!item.body.contains("CANARY"), "{}", item.body);
    let fid = item.json()["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["concealed"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = b.post(&format!("/api/items/{id}/reveal"), &format!(r#"{{"field":"{fid}"}}"#));
    assert_eq!((r.status, r.json()["value"].as_str()), (200, Some("PB-CANARY-pw")));
    // Search goes after `--`: a query that looks like an option is a query (`-x` is
    // "not x"), never an option of the command.
    for q in ["--raw", "--reveal", "--json"] {
        let web = b.get(&format!("/api/items?q={q}"));
        assert_eq!(web.status, 200, "{q}: {}", web.body);
        assert!(
            web.json().is_array() && !web.body.contains("CANARY"),
            "{q}: {}",
            web.body
        );
    }
    // Ids and fields that aren't ids never reach a command.
    assert_eq!(b.get("/api/items/--json").status, 404);
    assert_eq!(
        b.post(&format!("/api/items/{id}/reveal"), r#"{"field":"--raw"}"#)
            .status,
        400
    );
    assert_eq!(
        b.post(&format!("/api/items/{id}/reveal"), r#"{"field":"password"}"#)
            .status,
        400
    );

    let log = b.get("/api/audit").json();
    let rows = log["log"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|r| r["action"] == "reveal" && r["client"] == "web" && r["item"] == id.as_str()),
        "the reveal is logged as the web's"
    );
    assert!(!b.get("/api/audit").body.contains("CANARY"));
}

/// What breaks without it: a locked vault still answers the page, a wrong password
/// unlocks it, or the kill switch leaves a browser paired.
#[test]
fn lock_unlock_and_the_kill_switch_from_the_page() {
    let h = seeded();
    let _d = start(&h);
    let (port, code) = link(&h);
    let mut b = Browser { port, cookie: None };
    assert_eq!(b.pair(&code).status, 200);
    assert_eq!(b.post("/api/lock", "{}").status, 200);
    let locked = b.get("/api/items");
    assert_eq!(locked.status, 423);
    assert!(!locked.body.contains("CANARY"));
    assert_eq!(b.post("/api/unlock", r#"{"password":"wrong"}"#).status, 401);
    assert_eq!(b.get("/api/items").status, 423, "a wrong password unlocked it");
    assert_eq!(b.post("/api/unlock", &format!(r#"{{"password":"{PW}"}}"#)).status, 200);
    assert_eq!(b.get("/api/items").status, 200);
    let dash = b.get("/api/dashboard").json();
    assert_eq!(
        (dash["unlocked"].clone(), dash["browser_sessions"].clone()),
        (Value::Bool(true), 1.into())
    );

    assert_eq!(b.post("/api/kill", "{}").status, 200);
    assert_eq!(b.get("/api/items").status, 401, "still paired after the kill switch");
    assert_eq!(b.get("/api/dashboard").status, 401);
    // The terminal side agrees.
    let out = h.cmd(&["daemon", "status", "--json"]).output().unwrap();
    let st: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        (st["unlocked"].clone(), st["killed"].clone()),
        (Value::Bool(false), Value::Bool(true))
    );
}

/// What breaks without it: `passback ui` hands a link to a terminal that was never
/// approved, or runs without a daemon.
#[cfg(unix)]
#[test]
fn a_link_needs_an_approved_terminal_or_the_password() {
    use std::os::unix::process::CommandExt;
    let h = seeded();
    let _d = start(&h);
    let mut c = h.std_cmd(&["ui", "--no-open", "--json"]);
    c.stdin(Stdio::null());
    // SAFETY: setsid is async-signal-safe.
    unsafe {
        c.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = c.output().unwrap();
    assert_ne!(common::code(&out), 0);
    assert!(
        !common::text(&out.stdout).contains("code="),
        "a link for an unapproved terminal"
    );
    let wrong = h.run(&["nope"], &["ui", "--no-open", "--json"]);
    assert_eq!(common::code(&wrong), 3);
    assert!(!common::text(&wrong.stdout).contains("code="));
}

fn paired(h: &Home) -> Browser {
    let (port, code) = link(h);
    let mut b = Browser { port, cookie: None };
    assert_eq!(b.pair(&code).status, 200);
    b
}

/// What breaks without it: an item made or changed on the page loses a value, puts
/// a secret where a plain field should be, or lets a value turn into an option.
#[test]
fn items_are_added_edited_trashed_and_restored_from_the_page() {
    let h = seeded();
    let _d = start(&h);
    let b = paired(&h);
    let add = b.post(
        "/api/items",
        r#"{"type":"login","title":"--title","folder":"Work","tags_add":["t1"],"urls_add":["https://x.example"],
            "set":[{"label":"username","value":"--reveal","secret":false},
                   {"label":"password","value":"PB-CANARY-new","secret":true}],
            "notes":"line one\nline two","reprompt":false}"#,
    );
    assert_eq!(add.status, 200, "{}", add.body);
    let id = add.json()["id"].as_str().unwrap().to_owned();
    let it = h.json(&[PW], &["get", &id, "--reveal"]);
    assert_eq!(it["title"], "--title", "a value that looks like an option is a value");
    assert_eq!(it["folder"], "Work");
    assert_eq!(it["notes"], "line one\nline two");
    let field = |it: &Value, l: &str| {
        it["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["label"] == l)
            .cloned()
            .unwrap()
    };
    assert_eq!(field(&it, "username")["value"], "--reveal");
    assert_eq!(
        (
            field(&it, "password")["value"].clone(),
            field(&it, "password")["concealed"].clone()
        ),
        (Value::from("PB-CANARY-new"), Value::Bool(true))
    );
    // Edit: rename, swap a tag, a new secret value, drop the username.
    let uid = field(&it, "username")["id"].as_str().unwrap().to_owned();
    let edit = b.post(
        &format!("/api/items/{id}/edit"),
        &format!(
            r#"{{"title":"Renamed","tags_add":["t2"],"tags_remove":["t1"],"unset":["{uid}"],
                "set":[{{"label":"password","value":"PB-CANARY-newer","secret":true}}],"reprompt":true}}"#
        ),
    );
    assert_eq!(edit.status, 200, "{}", edit.body);
    let it = h.json(&[PW], &["get", &id, "--reveal"]);
    assert_eq!(
        (it["title"].as_str(), it["tags"].clone(), it["reprompt"].clone()),
        (Some("Renamed"), serde_json::json!(["t2"]), Value::Bool(true))
    );
    assert_eq!(field(&it, "password")["value"], "PB-CANARY-newer");
    assert!(
        it["fields"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["label"] != "username")
    );
    // Bad input is refused before any command: type, field names, links, field ids.
    for (path, body) in [
        ("/api/items", r#"{"type":"template","title":"x"}"#.to_owned()),
        ("/api/items", r#"{"type":"login","title":" "}"#.to_owned()),
        (
            "/api/items",
            r#"{"type":"login","title":"x","set":[{"label":"a=b","value":"v"}]}"#.to_owned(),
        ),
        (
            &format!("/api/items/{id}/edit"),
            r#"{"links_add":["--json"]}"#.to_owned(),
        ),
        (&format!("/api/items/{id}/edit"), r#"{"unset":["--all"]}"#.to_owned()),
    ] {
        assert_eq!(b.post(path, &body).status, 400, "{path} {body}");
    }
    // History, trash, restore, purge.
    let hist = b.get(&format!("/api/items/{id}/history")).json();
    assert_eq!(hist.as_array().unwrap().len(), 2);
    assert_eq!(b.post(&format!("/api/items/{id}/history/1/restore"), "{}").status, 200);
    assert_eq!(h.json(&[PW], &["get", &id])["title"], "--title");
    assert_eq!(b.post(&format!("/api/items/{id}/trash"), "{}").status, 200);
    assert_eq!(b.get("/api/items?trash=1").json()[0]["id"], id.as_str());
    assert_eq!(b.post(&format!("/api/items/{id}/restore"), "{}").status, 200);
    assert_eq!(b.post(&format!("/api/items/{id}/trash"), "{}").status, 200);
    assert_eq!(b.post(&format!("/api/items/{id}/purge"), "{}").status, 200);
    assert_eq!(b.get(&format!("/api/items/{id}")).status, 404);
}

/// What breaks without it: a re-prompt item's secret, QR code or attachment comes
/// out of an unlocked page without the password.
#[test]
fn reprompt_items_need_the_password_on_the_page_too() {
    let h = seeded();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("key.txt");
    std::fs::write(&file, b"PB-CANARY-file").unwrap();
    h.json(
        &[PW, "PB-CANARY-guarded"],
        &[
            "add",
            "login",
            "--title",
            "Guarded",
            "--secret",
            "password",
            "--reprompt",
        ],
    );
    h.json(&[PW], &["attach", "Guarded", file.to_str().unwrap()]);
    let _d = start(&h);
    let b = paired(&h);
    let it = h.json(&[PW], &["get", "Guarded"]);
    let (id, att) = (
        it["id"].as_str().unwrap().to_owned(),
        it["attachments"][0]["id"].as_str().unwrap().to_owned(),
    );
    let fid = it["fields"][0]["id"].as_str().unwrap().to_owned();
    for (path, body) in [
        (format!("/api/items/{id}/reveal"), format!(r#"{{"field":"{fid}"}}"#)),
        (
            format!("/api/items/{id}/reveal"),
            format!(r#"{{"field":"{fid}","show":"qr"}}"#),
        ),
        (
            format!("/api/items/{id}/attachment"),
            format!(r#"{{"attachment":"{att}","name":"key.txt"}}"#),
        ),
    ] {
        let r = b.post(&path, &body);
        assert_eq!(r.status, 428, "{path}: {}", r.body);
        assert!(!r.body.contains("CANARY"));
        let wrong = b.post(&path, &body.replacen('{', r#"{"password":"nope","#, 1));
        assert_eq!(wrong.status, 401, "{path}");
        assert!(!wrong.body.contains("CANARY"));
        let right = b.post(&path, &body.replacen('{', &format!(r#"{{"password":"{PW}","#), 1));
        assert_eq!(right.status, 200, "{path}: {}", right.body);
    }
    let dl = b.post(
        &format!("/api/items/{id}/attachment"),
        &format!(r#"{{"attachment":"{att}","name":"../k\"ey.txt","password":"{PW}"}}"#),
    );
    assert_eq!(dl.body, "PB-CANARY-file");
    assert!(dl.headers.contains("Content-Type: application/octet-stream"));
    assert!(
        dl.headers
            .contains(r#"Content-Disposition: attachment; filename="_k_ey.txt""#),
        "{}",
        dl.headers
    );
    let qr = b.post(
        &format!("/api/items/{id}/reveal"),
        &format!(r#"{{"field":"{fid}","show":"qr","password":"{PW}"}}"#),
    );
    assert!(qr.json()["qr"]["size"].as_u64().unwrap() >= 21);
}

/// What breaks without it: reports, duplicates and merging aren't reachable from
/// the page, or the generator needs an unlocked vault.
#[test]
fn reports_duplicates_merge_and_the_generator_from_the_page() {
    let h = seeded();
    h.json(
        &[PW, "x"],
        &[
            "add",
            "login",
            "--title",
            "Bank",
            "--field",
            "username=me",
            "--url",
            "https://bank.example",
            "--secret",
            "password",
        ],
    );
    h.json(
        &[PW, "y"],
        &[
            "add",
            "login",
            "--title",
            "bank 2",
            "--field",
            "username=me",
            "--url",
            "https://bank.example",
            "--secret",
            "password",
        ],
    );
    let _d = start(&h);
    let b = paired(&h);
    let health = b.get("/api/reports/health");
    assert_eq!(health.status, 200);
    assert!(!health.body.contains("PB-CANARY"));
    assert_eq!(b.get("/api/reports/expiry").status, 200);
    let d = b.get("/api/duplicates").json();
    let g = &d["groups"][0]["items"];
    let (keep, dup) = (
        g[0]["id"].as_str().unwrap().to_owned(),
        g[1]["id"].as_str().unwrap().to_owned(),
    );
    assert_eq!(
        b.post(
            &format!("/api/items/{keep}/merge"),
            &format!(r#"{{"duplicate":"{dup}"}}"#)
        )
        .status,
        200
    );
    assert_eq!(b.get("/api/duplicates").json()["groups"], serde_json::json!([]));
    assert_eq!(b.post("/api/lock", "{}").status, 200);
    let made = b.post("/api/generate", r#"{"kind":"password","length":32,"symbols":false}"#);
    assert_eq!(made.status, 200, "generating needs no vault: {}", made.body);
    let v = made.json()["value"].as_str().unwrap().to_owned();
    assert!(v.len() == 32 && v.bytes().all(|c| c.is_ascii_alphanumeric()));
    assert_eq!(
        b.post("/api/generate", r#"{"kind":"passphrase","words":5}"#).status,
        200
    );
}

/// Quick unlock from the page (software backend: debug builds only). What breaks
/// without it: the page can't use quick unlock, a wrong PIN unlocks, or the kill
/// switch leaves it on.
#[cfg(debug_assertions)]
#[test]
fn the_page_unlocks_with_the_quick_unlock_pin() {
    let h = seeded();
    let child = h
        .std_cmd(&["serve", "--foreground"])
        .env("PASSBACK_TEST_QUICK", "software")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _d = Daemon(child);
    let t = Instant::now();
    while serde_json::from_slice::<Value>(&h.cmd(&["daemon", "status", "--json"]).output().unwrap().stdout)
        .map(|v| v["running"] != true)
        .unwrap_or(true)
    {
        assert!(t.elapsed() < Duration::from_secs(60), "the daemon never answered");
        std::thread::sleep(Duration::from_millis(50));
    }
    let on = h.run(&[PW, "246810"], &["quick-unlock", "on", "--pin"]);
    assert_eq!(common::code(&on), 0, "{}", common::text(&on.stderr));
    let b = paired(&h);
    assert_eq!(b.get("/api/dashboard").json()["quick_unlock"], "pin");
    assert_eq!(b.post("/api/lock", "{}").status, 200);
    let wrong = b.post("/api/unlock", r#"{"quick":true,"pin":"000000"}"#);
    assert_ne!(wrong.status, 200);
    assert!(
        wrong.json()["error"].as_str().unwrap().contains("wrong PIN"),
        "{}",
        wrong.body
    );
    assert_eq!(b.get("/api/items").status, 423, "a wrong PIN unlocked it");
    assert_eq!(b.post("/api/unlock", r#"{"quick":true,"pin":"246810"}"#).status, 200);
    let items = b.get("/api/items");
    assert_eq!(items.status, 200);
    assert!(!items.body.contains("CANARY"));
    assert_eq!(b.post("/api/kill", "{}").status, 200);
    let st: Value =
        serde_json::from_slice(&h.cmd(&["quick-unlock", "status", "--json"]).output().unwrap().stdout).unwrap();
    assert_eq!(st["on"], false, "the kill switch turned quick unlock off");
}

/// Passkey unlock from the page, server side (the browser's WebAuthn PRF output is
/// just 32 bytes here). What breaks without it: enrolment without the password,
/// another passkey's output unlocking, failures not limited, the kill switch or
/// `off` leaving it on.
#[test]
fn a_passkey_prf_output_unlocks_the_page() {
    let h = seeded();
    let _d = start(&h);
    let b = paired(&h);
    let info = b.get("/api/passkey").json();
    assert_eq!(info["rp_id"], "localhost");
    assert_eq!(info["salt"].as_str().unwrap().len(), 64);
    assert_eq!(info["credential_id"], Value::Null);
    let prf = "ab".repeat(32);
    let enroll = |pw: &str, prf: &str| {
        b.post(
            "/api/passkey/enroll",
            &format!(r#"{{"password":"{pw}","credential_id":"c0ffee","prf":"{prf}"}}"#),
        )
    };
    assert_eq!(enroll("wrong", &prf).status, 401, "enrolment needs the master password");
    assert_eq!(b.get("/api/passkey").json()["credential_id"], Value::Null);
    assert_eq!(
        b.post(
            "/api/passkey/enroll",
            r#"{"password":"x","credential_id":"zz","prf":"00"}"#
        )
        .status,
        400
    );
    assert_eq!(enroll(PW, &prf).status, 200);
    assert_eq!(b.get("/api/passkey").json()["credential_id"], "c0ffee");

    assert_eq!(b.post("/api/lock", "{}").status, 200);
    let other = b.post(
        "/api/unlock",
        &format!(r#"{{"quick":"passkey","prf":"{}"}}"#, "cd".repeat(32)),
    );
    assert_ne!(other.status, 200);
    assert!(
        other.json()["error"].as_str().unwrap().contains("doesn't unlock"),
        "{}",
        other.body
    );
    assert_eq!(b.get("/api/items").status, 423, "another passkey unlocked it");
    assert_eq!(
        b.post("/api/unlock", &format!(r#"{{"quick":"passkey","prf":"{prf}"}}"#))
            .status,
        200
    );
    let items = b.get("/api/items");
    assert_eq!(items.status, 200);
    let log = b.get("/api/audit").json();
    assert!(log.to_string().contains("quick unlock (passkey)"), "{log}");

    // Off from the page (no password needed to turn a way in off).
    assert_eq!(b.post("/api/passkey/remove", "{}").status, 200);
    assert_eq!(b.post("/api/lock", "{}").status, 200);
    assert_ne!(
        b.post("/api/unlock", &format!(r#"{{"quick":"passkey","prf":"{prf}"}}"#))
            .status,
        200
    );
    // The kill switch turns it off too.
    assert_eq!(b.post("/api/unlock", &format!(r#"{{"password":"{PW}"}}"#)).status, 200);
    assert_eq!(enroll(PW, &prf).status, 200);
    assert_eq!(b.post("/api/kill", "{}").status, 200);
    let st: Value =
        serde_json::from_slice(&h.cmd(&["quick-unlock", "status", "--json"]).output().unwrap().stdout).unwrap();
    assert_eq!(st["passkey"], Value::Null, "the kill switch left the passkey on");
}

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

/// A browser on this page: right Host, Origin and fetch metadata, and its session
/// token (sent the way the page sends it).
struct Browser {
    port: u16,
    token: Option<String>,
}

impl Browser {
    fn base(&self) -> Vec<String> {
        let mut h = vec![
            format!("Host: localhost:{}", self.port),
            "Sec-Fetch-Site: same-origin".into(),
        ];
        if let Some(c) = &self.token {
            h.push(format!("Authorization: Bearer {c}"));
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
            // Never a cookie: every localhost port would get it.
            assert!(!r.headers.to_ascii_lowercase().contains("set-cookie"), "{}", r.headers);
            let v: Value = serde_json::from_str(&r.body).unwrap();
            self.token = Some(v["token"].as_str().unwrap().to_owned());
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
    let mut b = Browser { port, token: None };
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
    let mut other = Browser { port, token: None };
    assert_eq!(other.pair(&code).status, 401, "a used link works again");
    assert_eq!(b.get("/api/items").status, 200);
    // A cross-site request carrying the token is refused.
    let mut h2 = b.base();
    h2.retain(|l| !l.starts_with("Sec-Fetch-Site"));
    h2.push("Sec-Fetch-Site: cross-site".into());
    assert_eq!(http(port, "GET", "/api/items", &h2, "").status, 403);
    // A POST from another origin with the token is refused.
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
    let mut b = Browser { port, token: None };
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
        b.post(&format!("/api/items/{id}/reveal"), r#"{"field":"a=b"}"#).status,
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
    let mut b = Browser { port, token: None };
    assert_eq!(b.pair(&code).status, 200);
    assert_eq!(b.post("/api/lock", "{}").status, 200);
    let locked = b.get("/api/items");
    assert_eq!(locked.status, 423);
    assert!(!locked.body.contains("CANARY"));
    assert_eq!(b.post("/api/unlock", r#"{"password":"wrong"}"#).status, 403);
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
    let mut b = Browser { port, token: None };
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
    // (An existing field is changed by its id; one without an id is always new.)
    let uid = field(&it, "username")["id"].as_str().unwrap().to_owned();
    let pid = field(&it, "password")["id"].as_str().unwrap().to_owned();
    let edit = b.post(
        &format!("/api/items/{id}/edit"),
        &format!(
            r#"{{"title":"Renamed","tags_add":["t2"],"tags_remove":["t1"],"unset":["{uid}"],
                "set":[{{"id":"{pid}","label":"password","value":"PB-CANARY-newer","secret":true}}],"reprompt":true}}"#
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
    // The item asks for the password again (set above): so does restoring a version
    // from before that.
    let restore = format!("/api/items/{id}/history/1/restore");
    assert_eq!(b.post(&restore, "{}").status, 428);
    assert_eq!(b.post(&restore, &format!(r#"{{"password":"{PW}"}}"#)).status, 200);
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
        assert_eq!(wrong.status, 403, "{path}");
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
        let epoch = b.get("/api/passkey").json()["epoch"].clone();
        b.post(
            "/api/passkey/enroll",
            &format!(r#"{{"password":"{pw}","credential_id":"c0ffee","prf":"{prf}","epoch":{epoch}}}"#),
        )
    };
    // Only while unlocked: a password typed before a lock doesn't unlock again.
    assert_eq!(b.post("/api/lock", "{}").status, 200);
    assert_eq!(enroll(PW, &prf).status, 423);
    assert_eq!(b.post("/api/unlock", &format!(r#"{{"password":"{PW}"}}"#)).status, 200);
    assert_eq!(enroll("wrong", &prf).status, 403, "enrolment needs the master password");
    assert_eq!(b.get("/api/passkey").json()["credential_id"], Value::Null);
    assert_eq!(
        b.post(
            "/api/passkey/enroll",
            r#"{"password":"x","credential_id":"zz","prf":"00"}"#
        )
        .status,
        400
    );
    // Locked and unlocked again while the passkey prompt was up: refused.
    let before = b.get("/api/passkey").json()["epoch"].clone();
    assert_eq!(b.post("/api/lock", "{}").status, 200);
    assert_eq!(b.post("/api/unlock", &format!(r#"{{"password":"{PW}"}}"#)).status, 200);
    let stale = b.post(
        "/api/passkey/enroll",
        &format!(r#"{{"password":"{PW}","credential_id":"c0ffee","prf":"{prf}","epoch":{before}}}"#),
    );
    assert_eq!(stale.status, 409, "{}", stale.body);
    assert_eq!(enroll(PW, &prf).status, 200);
    assert_eq!(b.get("/api/passkey").json()["credential_id"], "c0ffee");

    assert_eq!(b.post("/api/lock", "{}").status, 200);
    let other = b.post(
        "/api/unlock",
        &format!(
            r#"{{"quick":"passkey","prf":"{}","epoch":{}}}"#,
            "cd".repeat(32),
            b.get("/api/passkey").json()["epoch"]
        ),
    );
    assert_ne!(other.status, 200);
    assert!(
        other.json()["error"].as_str().unwrap().contains("doesn't unlock"),
        "{}",
        other.body
    );
    assert_eq!(b.get("/api/items").status, 423, "another passkey unlocked it");
    // A prompt that was open across a lock: the epoch it started with is stale.
    let before = b.get("/api/passkey").json()["epoch"].clone();
    assert_eq!(b.post("/api/lock", "{}").status, 200);
    let stale = b.post(
        "/api/unlock",
        &format!(r#"{{"quick":"passkey","prf":"{prf}","epoch":{before}}}"#),
    );
    assert_eq!(stale.status, 409, "{}", stale.body);
    assert_eq!(b.get("/api/items").status, 423);
    assert_eq!(
        b.post(
            "/api/unlock",
            &format!(
                r#"{{"quick":"passkey","prf":"{prf}","epoch":{}}}"#,
                b.get("/api/passkey").json()["epoch"]
            ),
        )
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
        b.post(
            "/api/unlock",
            &format!(
                r#"{{"quick":"passkey","prf":"{prf}","epoch":{}}}"#,
                b.get("/api/passkey").json()["epoch"]
            ),
        )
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

/// What breaks without it: a paired page left open switches re-prompt off without
/// the password and then reads the secret it protected; or an edit by field id
/// lands on another field.
#[test]
fn turning_reprompt_off_from_the_page_needs_the_password() {
    let h = seeded();
    let id = h.json(
        &[PW, "PB-CANARY-guarded"],
        &[
            "add",
            "login",
            "--title",
            "Guarded",
            "--field",
            "username=me",
            "--secret",
            "password",
            "--reprompt",
        ],
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let _d = start(&h);
    let b = paired(&h);
    let edit = format!("/api/items/{id}/edit");
    let r = b.post(&edit, r#"{"reprompt":false}"#);
    assert_eq!(r.status, 428, "{}", r.body);
    assert_eq!(r.json()["reprompt"], true);
    assert_eq!(b.post(&edit, r#"{"reprompt":false,"password":"nope"}"#).status, 403);
    let item = b.get(&format!("/api/items/{id}")).json();
    assert_eq!(item["reprompt"], true, "re-prompt was turned off without the password");
    let r = b.post(&edit, &format!(r#"{{"reprompt":false,"password":"{PW}"}}"#));
    assert_eq!(r.status, 200, "{}", r.body);
    // A field changed by its id, whatever label comes with it.
    let item = b.get(&format!("/api/items/{id}")).json();
    assert_eq!(item["reprompt"], false);
    let user = item["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["label"] == "username")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = b.post(
        &edit,
        &format!(r#"{{"set":[{{"id":"{user}","label":"password","value":"you"}}]}}"#),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let out = h.run(&[PW], &["get", &id, "--field", "password"]);
    assert_eq!(
        common::text(&out.stdout),
        "PB-CANARY-guarded\n",
        "the password field was overwritten"
    );
    let out = h.run(&[PW], &["get", &id, "--field", "username"]);
    assert_eq!(common::text(&out.stdout), "you\n");
}

/// What breaks without it: anyone on the machine makes the daemon reserve a large
/// body (and a thread) per connection without being paired.
#[test]
fn an_unpaired_request_is_refused_before_its_body_is_read() {
    let h = seeded();
    let _d = start(&h);
    let (port, _) = link(&h);
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // A 1 MiB body is announced; none of it is sent.
    let req = format!(
        "POST /api/lock HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        1 << 20
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).expect("answered without waiting for the body");
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 401"));
    // Pairing takes a small body only.
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!(
        "POST /api/pair HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\n\
         Content-Type: application/json\r\nContent-Length: 4096\r\n\r\n"
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 413"));
}

fn field_id(item: &Value, label: &str) -> String {
    item["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["label"] == label)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// What breaks without it: an unlocked page reads a re-prompt item's secret without
/// the password through a reference to it, by restoring a version from before
/// re-prompt, or by merging it into an unprotected item; or a renamed field gets a new
/// id and the references to it break.
#[test]
fn reprompt_follows_references_restores_and_merges() {
    let h = seeded();
    let id_of = |v: Value| v["id"].as_str().unwrap().to_owned();
    let guarded = id_of(h.json(
        &[PW, "PB-CANARY-guarded"],
        &[
            "add",
            "login",
            "--title",
            "Guarded",
            "--field",
            "username=me",
            "--secret",
            "password",
        ],
    ));
    h.json(&[PW], &["edit", &guarded, "--reprompt"]);
    let alias = id_of(h.json(
        &[PW],
        &[
            "add",
            "login",
            "--title",
            "Alias",
            "--ref",
            "password=Guarded:password",
            "--ref",
            "login=Guarded:username",
        ],
    ));
    let _d = start(&h);
    let b = paired(&h);
    // Through a reference.
    let a = b.get(&format!("/api/items/{alias}")).json();
    let fid = field_id(&a, "password");
    let r = b.post(
        &format!("/api/items/{alias}/reveal"),
        &format!(r#"{{"field":"{fid}"}}"#),
    );
    assert_eq!(r.status, 428, "{}", r.body);
    assert!(!r.body.contains("CANARY"));
    let r = b.post(
        &format!("/api/items/{alias}/reveal"),
        &format!(r#"{{"field":"{fid}","password":"{PW}"}}"#),
    );
    assert!(r.body.contains("PB-CANARY-guarded"), "{}", r.body);
    // Restoring version 1 (before re-prompt).
    let restore = format!("/api/items/{guarded}/history/1/restore");
    assert_eq!(b.post(&restore, "{}").status, 428);
    assert_eq!(b.get(&format!("/api/items/{guarded}")).json()["reprompt"], true);
    assert_eq!(b.post(&restore, &format!(r#"{{"password":"{PW}"}}"#)).status, 200);
    h.json(&[PW], &["edit", &guarded, "--reprompt"]);
    // Merging the protected item into an unprotected one keeps the protection.
    let plain = id_of(h.json(&[PW], &["add", "login", "--title", "Plain"]));
    let r = b.post(
        &format!("/api/items/{plain}/merge"),
        &format!(r#"{{"duplicate":"{guarded}"}}"#),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(b.get(&format!("/api/items/{plain}")).json()["reprompt"], true);
    // A renamed field keeps its id: the reference to it still resolves.
    let g = b.get(&format!("/api/items/{guarded}")).json();
    let user = field_id(&g, "username");
    let r = b.post(
        &format!("/api/items/{guarded}/edit"),
        &format!(r#"{{"rename":[{{"id":"{user}","label":"login name"}}]}}"#),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        field_id(&b.get(&format!("/api/items/{guarded}")).json(), "login name"),
        user
    );
    let out = h.run(&[PW], &["get", &alias, "--field", "login"]);
    assert_eq!(common::text(&out.stdout), "me\n", "{}", common::text(&out.stderr));
}

/// What breaks without it: an edit made in a tab showing an old version silently
/// replaces a newer change.
#[test]
fn a_stale_edit_from_the_page_is_refused() {
    let h = seeded();
    let id = h.json(&[PW], &["add", "login", "--title", "Shared"])["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let _d = start(&h);
    let b = paired(&h);
    let shown = b.get(&format!("/api/items/{id}")).json()["version"].as_u64().unwrap();
    // Another tab (or the terminal) saves first.
    h.json(&[PW], &["edit", &id, "--title", "Newer"]);
    let edit = format!("/api/items/{id}/edit");
    let r = b.post(&edit, &format!(r#"{{"version":{shown},"title":"Stale"}}"#));
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(h.json(&[PW], &["get", &id])["title"], "Newer");
    let now = b.get(&format!("/api/items/{id}")).json()["version"].as_u64().unwrap();
    assert_eq!(
        b.post(&edit, &format!(r#"{{"version":{now},"title":"Fresh"}}"#)).status,
        200
    );
}

/// What breaks without it: a re-prompt request carrying the password (one that
/// waited behind another command, say) unlocks a vault locked meanwhile.
#[test]
fn only_the_unlock_routes_unlock() {
    let h = seeded();
    let id = h.json(
        &[PW, "PB-CANARY-g"],
        &["add", "login", "--title", "G", "--secret", "password", "--reprompt"],
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let _d = start(&h);
    let b = paired(&h);
    let fid = field_id(&b.get(&format!("/api/items/{id}")).json(), "password");
    assert_eq!(b.post("/api/lock", "{}").status, 200);
    let r = b.post(
        &format!("/api/items/{id}/reveal"),
        &format!(r#"{{"field":"{fid}","password":"{PW}"}}"#),
    );
    assert_eq!(r.status, 423, "{}", r.body);
    assert!(!r.body.contains("CANARY"));
    assert_eq!(b.get("/api/dashboard").json()["unlocked"], false);
}

/// What breaks without it: a secret field named like a password or PIN prompt takes
/// that prompt's answer (empty), and every later secret value shifts by one.
#[test]
fn field_names_never_pass_for_unlock_prompts() {
    let h = seeded();
    let _d = start(&h);
    let b = paired(&h);
    let labels = [
        "Quick unlock PIN (empty for the master password)",
        "Passkey PRF output (hex)",
        "Master password",
        "last",
    ];
    let set: Vec<String> = labels
        .iter()
        .enumerate()
        .map(|(i, l)| format!(r#"{{"label":"{l}","value":"PB-V{i}","secret":true}}"#))
        .collect();
    let r = b.post(
        "/api/items",
        &format!(r#"{{"type":"login","title":"Odd names","set":[{}]}}"#, set.join(",")),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let id = r.json()["id"].as_str().unwrap().to_owned();
    for (i, l) in labels.iter().enumerate() {
        let out = h.run(&[PW], &["get", &id, "--field", l]);
        assert_eq!(common::text(&out.stdout), format!("PB-V{i}\n"), "{l}");
    }
}

/// What breaks without it: an unlock whose body is still arriving when the vault is
/// locked unlocks it again once the body is complete.
#[test]
fn an_unlock_arriving_across_a_lock_doesnt_undo_it() {
    let h = seeded();
    let _d = start(&h);
    let b = paired(&h);
    let body = format!(r#"{{"password":"{PW}"}}"#);
    let mut s = TcpStream::connect(("127.0.0.1", b.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let head = format!(
        "POST /api/unlock HTTP/1.1\r\nHost: localhost:{p}\r\nOrigin: http://localhost:{p}\r\n\
         Sec-Fetch-Site: same-origin\r\nAuthorization: Bearer {t}\r\nContent-Type: application/json\r\n\
         Content-Length: {n}\r\n\r\n",
        p = b.port,
        t = b.token.as_deref().unwrap(),
        n = body.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(&body.as_bytes()[..body.len() - 1]).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(b.post("/api/lock", "{}").status, 200);
    s.write_all(&body.as_bytes()[body.len() - 1..]).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    assert!(
        String::from_utf8_lossy(&out).starts_with("HTTP/1.1 423"),
        "{}",
        String::from_utf8_lossy(&out)
    );
    assert_eq!(b.get("/api/dashboard").json()["unlocked"], false);
}

/// What breaks without it: an item whose field ids weren't made by this version
/// (kept by an import, like `f1`) shows on the page but can't be revealed or edited.
#[test]
fn imported_field_ids_work_on_the_page() {
    let src = seeded();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("all.json");
    let f = file.to_str().unwrap();
    let out = src.run(
        &[PW],
        &[
            "export",
            "--out",
            f,
            "--format",
            "json",
            "--plaintext",
            "--i-understand",
        ],
    );
    assert_eq!(common::code(&out), 0, "{}", common::text(&out.stderr));
    let mut doc: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    for item in doc["vaults"][0]["items"].as_array_mut().unwrap() {
        for (i, fld) in item["item"]["fields"].as_array_mut().unwrap().iter_mut().enumerate() {
            fld["id"] = Value::String(format!("f{i}"));
        }
    }
    std::fs::write(&file, serde_json::to_vec(&doc).unwrap()).unwrap();
    let h = Home::new();
    h.init(&[]);
    let out = h.run(&[PW], &["import", "passback-json", f]);
    assert_eq!(common::code(&out), 0, "{}", common::text(&out.stderr));
    let _d = start(&h);
    let b = paired(&h);
    let id = b.get("/api/items").json()[0]["id"].as_str().unwrap().to_owned();
    let item = b.get(&format!("/api/items/{id}")).json();
    let fid = field_id(&item, "password");
    assert!(fid.len() < 13, "an imported id: {fid}");
    let r = b.post(&format!("/api/items/{id}/reveal"), &format!(r#"{{"field":"{fid}"}}"#));
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("PB-CANARY-pw"));
    let r = b.post(
        &format!("/api/items/{id}/edit"),
        &format!(r#"{{"rename":[{{"id":"{fid}","label":"pass"}}]}}"#),
    );
    assert_eq!(r.status, 200, "{}", r.body);
}

/// What breaks without it: a field added on the page whose name equals an imported
/// field's id (`recovery`) overwrites that field instead of being added.
#[test]
fn a_new_field_never_lands_on_an_imported_id() {
    let src = seeded();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("all.json");
    let f = file.to_str().unwrap();
    let out = src.run(
        &[PW],
        &[
            "export",
            "--out",
            f,
            "--format",
            "json",
            "--plaintext",
            "--i-understand",
        ],
    );
    assert_eq!(common::code(&out), 0, "{}", common::text(&out.stderr));
    let mut doc: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    for item in doc["vaults"][0]["items"].as_array_mut().unwrap() {
        for fld in item["item"]["fields"].as_array_mut().unwrap() {
            if fld["label"] == "password" {
                fld["id"] = Value::String("recovery".into());
            }
        }
    }
    std::fs::write(&file, serde_json::to_vec(&doc).unwrap()).unwrap();
    let h = Home::new();
    h.init(&[]);
    assert_eq!(common::code(&h.run(&[PW], &["import", "passback-json", f])), 0);
    let _d = start(&h);
    let b = paired(&h);
    let id = b.get("/api/items").json()[0]["id"].as_str().unwrap().to_owned();
    let r = b.post(
        &format!("/api/items/{id}/edit"),
        r#"{"set":[{"label":"recovery","value":"PB-NEW","secret":true}]}"#,
    );
    // Refused (a field already has that id), or added beside it: never replacing it.
    let pw = h.run(&[PW], &["get", &id, "--field", "recovery"]);
    assert_eq!(
        common::text(&pw.stdout),
        "PB-CANARY-pw\n",
        "the imported field was overwritten ({})",
        r.body
    );
}

/// What breaks without it: every "Code" button of an item with two seeds shows the
/// first seed's code (and would advance the wrong HOTP counter).
#[test]
fn each_code_button_uses_its_own_seed() {
    const A: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const B: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let h = seeded();
    let id = h.json(
        &[PW, &format!("otpauth://totp/x?secret={B}"), A],
        &["add", "login", "--title", "Two", "--secret", "second", "--totp"],
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.json(&[PW, B], &["add", "login", "--title", "Only B", "--totp"]);
    let _d = start(&h);
    let b = paired(&h);
    let item = b.get(&format!("/api/items/{id}")).json();
    let second = field_id(&item, "second");
    // Same 30 s window on both sides (tried again once across a boundary).
    let mut same = false;
    for _ in 0..2 {
        let web = b.post(&format!("/api/items/{id}/totp"), &format!(r#"{{"field":"{second}"}}"#));
        assert_eq!(web.status, 200, "{}", web.body);
        let cli = h.json(&[PW], &["totp", "Only B"]);
        if web.json()["code"] == cli["code"] {
            same = true;
            break;
        }
    }
    assert!(same, "the button showed another seed's code");
    assert_eq!(
        b.post(&format!("/api/items/{id}/totp"), r#"{"field":"a=b"}"#).status,
        400
    );
}

/// What breaks without it: the page's kill switch says "done" although quick unlock
/// stayed on (device state couldn't be written); `ui` exits 0 with no link written.
#[cfg(unix)]
#[test]
fn an_incomplete_kill_switch_and_an_unwritten_link_are_failures() {
    let h = seeded();
    let _d = start(&h);
    let b = paired(&h);
    fn find(dir: &std::path::Path, name: &str) -> Option<std::path::PathBuf> {
        for e in std::fs::read_dir(dir).ok()? {
            let p = e.ok()?.path();
            if p.file_name().is_some_and(|n| n == name) {
                return Some(p);
            }
            if p.is_dir()
                && let Some(f) = find(&p, name)
            {
                return Some(f);
            }
        }
        None
    }
    let device = find(h.dir.path(), "device.json").unwrap();
    let good = std::fs::read(&device).unwrap();
    std::fs::write(&device, b"{ not json").unwrap();
    let r = b.post("/api/kill", "{}");
    assert_eq!(r.status, 500, "{}", r.body);
    std::fs::write(&device, &good).unwrap();
    let out = h.cmd(&["daemon", "status", "--json"]).output().unwrap();
    let st: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        (st["unlocked"].clone(), st["killed"].clone()),
        (Value::Bool(false), Value::Bool(true))
    );
    // `ui` with nowhere to write the link.
    let mut child = h
        .std_cmd(&["ui", "--no-open", "--json", "--password-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    {
        use std::io::Write as _;
        let mut i = child.stdin.take().unwrap();
        writeln!(i, "{PW}").unwrap();
    }
    assert_eq!(child.wait().unwrap().code(), Some(1));
}

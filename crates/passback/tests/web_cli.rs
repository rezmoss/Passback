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
    let rest = url.strip_prefix("http://127.0.0.1:").unwrap();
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
            format!("Host: 127.0.0.1:{}", self.port),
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
        h.push(format!("Origin: http://127.0.0.1:{}", self.port));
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
/// 127.0.0.1, or a stolen link gets into the vault.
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
    // Pairing from another origin, without JSON, or with a wrong code.
    let cross = http(
        port,
        "POST",
        "/api/pair",
        &[
            format!("Host: 127.0.0.1:{port}"),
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
            format!("Host: 127.0.0.1:{port}"),
            format!("Origin: http://127.0.0.1:{port}"),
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

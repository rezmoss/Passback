//! Phase 2 journey through the real binary: one daemon, the CLI and a paired browser
//! (plain HTTP from the test) sharing it. Hostile requests are refused, an item's
//! stored markup comes back only as JSON text, the idle lock and the kill switch
//! reach both clients, and the audit log of it all verifies and names each client.

mod common;

use std::{
    io::{Read, Write},
    net::TcpStream,
    process::{Child, Stdio},
    time::{Duration, Instant},
};

use common::{Home, PW, code, text};
use serde_json::Value;

const DEADLINE: Duration = Duration::from_secs(60);
const PAYLOAD: &str = "<img src=x onerror=alert(1)><script>alert(2)</script>";

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn status(h: &Home) -> Value {
    let out = h.cmd(&["daemon", "status", "--json"]).output().unwrap();
    serde_json::from_slice(&out.stdout).unwrap_or_default()
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < DEADLINE, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct Page {
    port: u16,
    token: String,
}

impl Page {
    fn send(&self, method: &str, path: &str, origin: &str, body: &str) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost:{p}\r\nOrigin: {origin}\r\nSec-Fetch-Site: same-origin\r\n\
             Authorization: Bearer {c}\r\nContent-Type: application/json\r\nContent-Length: {n}\r\n\r\n{body}",
            p = self.port,
            c = self.token,
            n = body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        let out = String::from_utf8_lossy(&out).into_owned();
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        (head[9..12].parse().unwrap(), body.to_owned())
    }
    fn get(&self, path: &str) -> (u16, String) {
        self.send("GET", path, &format!("http://localhost:{}", self.port), "")
    }
    fn post(&self, path: &str, body: &str) -> (u16, String) {
        self.send("POST", path, &format!("http://localhost:{}", self.port), body)
    }
}

/// Pair a page with a one-time link from `passback ui`.
fn pair(h: &Home) -> Page {
    let j = h.json(&[PW], &["ui", "--no-open"]);
    let url = j["url"].as_str().unwrap();
    let (port, code) = url
        .strip_prefix("http://localhost:")
        .unwrap()
        .split_once("/#code=")
        .unwrap();
    let mut p = Page {
        port: port.parse().unwrap(),
        token: String::new(),
    };
    let mut s = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
    let body = format!(r#"{{"code":"{code}"}}"#);
    let req = format!(
        "POST /api/pair HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let (_, body) = out.split_once("\r\n\r\n").expect("paired");
    let v: Value = serde_json::from_str(body).unwrap();
    p.token = v["token"].as_str().expect("paired").to_owned();
    p
}

/// What breaks without it: one of the daemon's clients outlives a lock or the kill
/// switch, a hostile page gets in, stored markup is served as markup, or the audit
/// log of a mixed CLI + web session doesn't verify.
#[test]
fn the_cli_and_a_browser_share_the_daemon_safely() {
    let h = Home::new();
    h.init(&[]);
    let id = h.json(
        &[PW, "PB-CANARY-e2e"],
        &[
            "add",
            "login",
            "--title",
            PAYLOAD,
            "--field",
            "username=me",
            "--secret",
            "password",
        ],
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let _d = Daemon(
        h.std_cmd(&["serve", "--foreground", "--lock-after", "3"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_until("the daemon never answered", || status(&h)["running"] == true);

    // The terminal unlocks the daemon; the page pairs and sees the item.
    assert_eq!(code(&h.run(&[PW], &["list"])), 0);
    let page = pair(&h);
    let (st, list) = page.get("/api/items");
    assert_eq!(st, 200);
    assert!(!list.contains("CANARY"), "a list shows no secret");
    // Stored markup comes back as JSON text, never as markup the server built.
    let v: Value = serde_json::from_str(&list).unwrap();
    assert!(v.to_string().contains(&serde_json::to_string(PAYLOAD).unwrap()[1..20]));
    let (st, item) = page.get(&format!("/api/items/{id}"));
    assert_eq!(st, 200);
    assert!(!item.contains("CANARY"), "masked until revealed");
    let item: Value = serde_json::from_str(&item).unwrap();
    let fid = item["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["label"] == "password")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let reveal = format!(r#"{{"field":"{fid}"}}"#);
    // A hostile origin with the stolen token gets nothing.
    let (st, body) = page.send(
        "POST",
        &format!("/api/items/{id}/reveal"),
        "http://evil.example",
        &reveal,
    );
    assert_eq!(st, 403);
    assert!(!body.contains("CANARY"));
    let (st, body) = page.post(&format!("/api/items/{id}/reveal"), &reveal);
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("PB-CANARY-e2e"));

    // Idle lock: both clients are locked out; nothing readable.
    wait_until("never locked", || status(&h)["unlocked"] == false);
    let (st, body) = page.get("/api/items");
    assert_eq!(st, 423);
    assert!(!body.contains("CANARY"));
    let bare = h
        .std_cmd(&["get", &id, "--field", "password"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_ne!(code(&bare), 0);
    assert!(!text(&bare.stdout).contains("CANARY"));

    // The page unlocks again with the password; then the kill switch from the
    // terminal ends the page's pairing and every terminal approval.
    let (st, _) = page.post("/api/unlock", &format!(r#"{{"password":"{PW}"}}"#));
    assert_eq!(st, 200);
    assert_eq!(code(&h.cmd(&["kill"]).output().unwrap()), 0);
    let s = status(&h);
    assert_eq!(
        (s["unlocked"].clone(), s["killed"].clone()),
        (Value::Bool(false), Value::Bool(true))
    );
    assert!(s["sessions"].as_array().unwrap().is_empty());
    let (st, body) = page.get("/api/items");
    assert_eq!(st, 401, "the page is still paired after the kill switch");
    assert!(!body.contains("CANARY"));

    // The log of all of it verifies (any break is exit 4) and names who did what.
    let log = h.json(&[PW], &["audit", "show"]);
    let rows = log["log"].as_array().unwrap();
    let has = |action: &str, client: &str| {
        rows.iter()
            .any(|r| r["action"].as_str() == Some(action) && r["client"].as_str().is_some_and(|c| c.contains(client)))
    };
    assert!(has("reveal", "web"), "{log}");
    assert!(has("unlock", "web"), "{log}");
    assert!(has("unlock", "daemon"), "{log}");
    assert!(rows.iter().any(|r| r.to_string().contains("kill switch")), "{log}");
    assert!(!log.to_string().contains("CANARY"), "the log holds no secret");
}

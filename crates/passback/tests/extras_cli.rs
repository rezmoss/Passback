//! Re-prompt for sensitive items, item links, duplicates and merging them, large
//! type and QR codes, through the binary.

mod common;

use common::{Home, PW, code};
use serde_json::Value;

fn add(h: &Home, lines: &[&str], args: &[&str]) -> String {
    h.json(lines, &[&["add"][..], args].concat())["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// What breaks without it: a link points at the wrong item, survives as garbage, or
/// can't be removed once its target is gone.
#[test]
fn links_show_both_ways_and_can_be_removed() {
    let h = Home::new();
    h.init(&[]);
    let server = add(&h, &[PW], &["note", "--title", "Server"]);
    let key = add(&h, &[PW], &["note", "--title", "SSH key", "--link", "Server"]);
    let s = h.json(&[PW], &["get", "Server"]);
    assert_eq!(s["linked_from"], serde_json::json!([{"id": key, "title": "SSH key"}]));
    let k = h.json(&[PW], &["get", "SSH key"]);
    assert_eq!(k["links"], serde_json::json!([{"id": server, "title": "Server"}]));
    // No self-links, no unknown items, nothing written for either.
    let before = h.vault_bytes();
    assert_eq!(code(&h.run(&[PW], &["edit", "Server", "--link", "Server"])), 2);
    assert_eq!(code(&h.run(&[PW], &["edit", "Server", "--link", "Nope"])), 5);
    assert_eq!(h.vault_bytes(), before);
    // A purged target shows as gone; the link can still be removed by its id.
    h.json(&[PW], &["rm", "Server"]);
    h.json(&[PW], &["purge", "Server"]);
    let k = h.json(&[PW], &["get", "SSH key"]);
    assert_eq!(k["links"][0]["title"], Value::Null);
    h.json(&[PW], &["edit", "SSH key", "--unlink", &server]);
    assert_eq!(h.json(&[PW], &["get", "SSH key"])["links"], serde_json::json!([]));
}

/// What breaks without it: a moved vault loses its links, or they point at ids that
/// don't exist in the new vault.
#[test]
fn links_follow_their_items_through_an_export_and_import() {
    let h = Home::new();
    h.init(&[]);
    add(&h, &[PW], &["note", "--title", "Server"]);
    add(&h, &[PW], &["note", "--title", "SSH key", "--link", "Server"]);
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("x.json");
    h.json(
        &[PW],
        &[
            "export",
            "--format",
            "json",
            "--plaintext",
            "--i-understand",
            "--out",
            out.to_str().unwrap(),
        ],
    );
    let other = Home::new();
    other.init(&[]);
    other.json(&[PW], &["import", "passback-json", out.to_str().unwrap()]);
    let server = other.json(&[PW], &["get", "Server"])["id"].as_str().unwrap().to_owned();
    let k = other.json(&[PW], &["get", "SSH key"]);
    assert_eq!(k["links"], serde_json::json!([{"id": server, "title": "Server"}]));
}

/// What breaks without it: duplicates aren't found, or merging loses a value or
/// deletes the duplicate outright.
#[test]
fn duplicates_are_found_and_merged_without_losing_anything() {
    let h = Home::new();
    h.init(&[]);
    add(
        &h,
        &[PW, "PB-CANARY-one"],
        &[
            "login",
            "--title",
            "GitHub",
            "--field",
            "username=me",
            "--url",
            "https://github.com",
            "--secret",
            "password",
        ],
    );
    let dup = add(
        &h,
        &[PW, "PB-CANARY-two", "line"],
        &[
            "login",
            "--title",
            "gh",
            "--field",
            "username=ME",
            "--url",
            "https://www.github.com/login",
            "--secret",
            "password",
            "--tag",
            "old",
            "--notes-file",
            "-",
        ],
    );
    add(&h, &[PW], &["login", "--title", "Other", "--field", "username=me"]);
    let d = h.json(&[PW], &["duplicates"]);
    let groups = d["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["reason"], "same site and username");
    let titles: Vec<&str> = groups[0]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles, ["GitHub", "gh"]);
    assert!(!d.to_string().contains("CANARY"));

    h.json(&[PW], &["merge-items", "GitHub", "gh"]);
    let m = h.json(&[PW], &["get", "GitHub", "--reveal"]);
    let values: Vec<(String, String)> = m["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["label"].as_str().unwrap().into(), f["value"].as_str().unwrap().into()))
        .collect();
    assert!(values.contains(&("password".into(), "PB-CANARY-one".into())));
    assert!(values.contains(&("password (from gh)".into(), "PB-CANARY-two".into())));
    assert!(
        m["fields"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| !f["label"].as_str().unwrap().starts_with("password") || f["concealed"] == true),
        "a merged secret stays secret"
    );
    assert_eq!(m["tags"], serde_json::json!(["old"]));
    assert_eq!(m["urls"].as_array().unwrap().len(), 2);
    assert_eq!(m["notes"], "line\n");
    // The duplicate is in the trash, history and all.
    let trash = h.json(&[PW], &["list", "--trash"]);
    assert_eq!(trash[0]["id"], dup.as_str());
    assert_eq!(h.json(&[PW], &["duplicates"])["groups"], serde_json::json!([]));
    assert_eq!(code(&h.run(&[PW], &["merge-items", "GitHub", "GitHub"])), 2);
}

/// What breaks without it: QR codes or large type show the wrong value or skip the
/// audit log.
#[test]
fn qr_codes_and_large_type_show_the_value_and_are_logged() {
    let h = Home::new();
    h.init(&[]);
    add(&h, &[PW, "Ab1"], &["login", "--title", "T", "--secret", "password"]);
    let q = h.json(&[PW], &["get", "T", "--field", "password", "--qr"]);
    let (size, rows) = (
        q["qr"]["size"].as_u64().unwrap() as usize,
        q["qr"]["rows"].as_array().unwrap(),
    );
    assert_eq!(size, 21, "the smallest QR version fits 3 characters");
    assert_eq!(rows.len(), size);
    assert!(
        rows.iter()
            .all(|r| r.as_str().unwrap().len() == size && r.as_str().unwrap().bytes().all(|b| b == b'0' || b == b'1'))
    );
    // Finder pattern in the top-left corner.
    assert_eq!(&rows[0].as_str().unwrap()[..7], "1111111");
    let l = h.json(&[PW], &["get", "T", "--field", "password", "--large"]);
    assert_eq!(l["characters"], serde_json::json!(["A", "b", "1"]));
    assert_eq!(code(&h.run(&[PW], &["get", "T", "--qr"])), 2, "--qr needs --field");
    let log = h.json(&[PW], &["audit", "show"]);
    let details: Vec<&str> = log["log"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["detail"].as_str())
        .collect();
    assert!(details.contains(&"field password (QR code)") && details.contains(&"field password (large type)"));
}

/// What breaks without it: an unlocked daemon (or shell) reveals a re-prompt item's
/// secrets without the password.
#[cfg(unix)]
#[test]
fn a_reprompt_item_asks_for_the_password_even_while_unlocked() {
    use std::process::Stdio;
    let h = Home::new();
    h.init(&[]);
    add(
        &h,
        &[PW, "PB-CANARY-guarded"],
        &["login", "--title", "Guarded", "--secret", "password", "--reprompt"],
    );
    add(
        &h,
        &[PW, "plain-value"],
        &["login", "--title", "Plain", "--secret", "password"],
    );
    assert_eq!(h.json(&[PW], &["get", "Guarded"])["reprompt"], true);
    // A plain command typed the password already: no second prompt.
    let out = h.run(&[PW], &["get", "Guarded", "--field", "password"]);
    assert_eq!(common::text(&out.stdout), "PB-CANARY-guarded\n");

    let mut d = h
        .std_cmd(&["serve", "--foreground"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let t = std::time::Instant::now();
    while serde_json::from_slice::<Value>(&h.cmd(&["daemon", "status", "--json"]).output().unwrap().stdout)
        .map(|v| v["running"] != true)
        .unwrap_or(true)
    {
        assert!(t.elapsed() < std::time::Duration::from_secs(60));
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    h.json(&[PW], &["list"]); // unlock and approve this session
    let bare = |args: &[&str]| h.std_cmd(args).stdin(Stdio::null()).output().unwrap();
    let plain = bare(&["get", "Plain", "--field", "password"]);
    assert_eq!(
        common::text(&plain.stdout),
        "plain-value\n",
        "{}",
        common::text(&plain.stderr)
    );
    for args in [
        &["get", "Guarded", "--field", "password"][..],
        &["get", "Guarded", "--reveal"],
        &["totp", "Guarded"],
    ] {
        let out = bare(args);
        assert_ne!(code(&out), 0, "{args:?}");
        assert!(
            !common::text(&out.stdout).contains("CANARY"),
            "{args:?} revealed without the password"
        );
    }
    // Masked views still work without it.
    assert_eq!(code(&bare(&["get", "Guarded"])), 0);
    // With the password (a script gives it every time) it works.
    let out = h.run(&[PW], &["get", "Guarded", "--field", "password"]);
    assert_eq!(common::text(&out.stdout), "PB-CANARY-guarded\n");
    let _ = d.kill();
    let _ = d.wait();
}

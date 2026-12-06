//! Contract tests for `report health|expiry|breach` and `--exclude`/`--include`:
//! JSON keys, exit codes, secrets never shown, the vault never changed by a report.

mod common;

use common::{Home, PW, code, text};
use serde_json::Value;

const WEAK: &str = "passw0rd";
const STRONG: &str = "PB-CANARY-Xk9#mQ2v!Lp7zR4tW8yB";

fn login(h: &Home, title: &str, password: &str) {
    h.json(
        &[PW, password],
        &["add", "login", "--title", title, "--secret", "password"],
    );
}

fn checks(j: &Value) -> Vec<(String, String, bool)> {
    j["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["check"].as_str().unwrap().to_owned(),
                f["title"].as_str().unwrap().to_owned(),
                f["excluded"].as_bool().unwrap(),
            )
        })
        .collect()
}

/// A Pwned Passwords file (outside the test home) holding `passwords`, sorted by hash.
fn pwned_file(dir: &tempfile::TempDir, passwords: &[&str]) -> String {
    let mut lines: Vec<String> = passwords
        .iter()
        .map(|p| {
            let h = passback_vault::reports::sha1_hex(p);
            format!("{}:7", std::str::from_utf8(&*h).unwrap())
        })
        .chain([format!("{}:1", "0".repeat(40)), format!("{}:1", "F".repeat(40))])
        .collect();
    lines.sort();
    let path = dir.path().join("pwned.txt");
    std::fs::write(&path, lines.join("\r\n") + "\r\n").unwrap();
    path.to_str().unwrap().to_owned()
}

#[test]
fn reports_name_problems_without_showing_secrets_or_changing_the_vault() {
    let h = Home::new();
    h.init(&[]);
    login(&h, "Alpha", WEAK);
    login(&h, "Beta", STRONG);
    login(&h, "Gamma", STRONG);
    h.json(
        &[PW, "PB-CANARY-4111"],
        &[
            "add",
            "card",
            "--title",
            "Visa",
            "--field",
            "expiry=2001-01",
            "--secret",
            "number",
        ],
    );
    let before = h.vault_bytes();
    let other = tempfile::tempdir().unwrap();
    let pwned = pwned_file(&other, &[WEAK]);

    let health = h.json(&[PW], &["report", "health"]);
    assert_eq!(health["checked"], 3);
    assert_eq!(
        checks(&health),
        [
            ("weak".into(), "Alpha".into(), false),
            ("reused".into(), "Beta".into(), false),
            ("reused".into(), "Gamma".into(), false),
        ]
    );
    assert_eq!(health["counts"], serde_json::json!({"weak": 1, "reused": 2}));
    let f = &health["findings"][1];
    for key in ["id", "vault", "type", "field_id", "field", "group", "size"] {
        assert!(!f[key].is_null(), "missing {key}: {f}");
    }

    assert_eq!(health["groups"][0]["members"].as_array().unwrap().len(), 2);
    let human = text(&h.run(&[PW], &["report", "health"]).stdout);
    assert!(human.contains("same value as Gamma (group 1)"), "{human}");

    let expiry = h.json(&[PW], &["report", "expiry"]);
    assert_eq!(checks(&expiry), [("expiry".into(), "Visa".into(), false)]);
    assert_eq!(expiry["findings"][0]["date"], "2001-01-31");
    assert!(expiry["findings"][0]["days_left"].as_i64().unwrap() < 0);

    let breach = h.json(&[PW], &["report", "breach", "--hibp-file", &pwned]);
    assert_eq!(breach["checked"], 3);
    assert_eq!(checks(&breach), [("breach".into(), "Alpha".into(), false)]);
    assert_eq!(breach["findings"][0]["count"], 7);

    // Every report, human and JSON: no secret value anywhere in the output.
    for args in [
        &["report", "health", "--old-days", "1"][..],
        &["report", "health", "--show-excluded"],
        &["report", "expiry", "--days", "100000"],
        &["report", "breach", "--hibp-file", &pwned],
    ] {
        for json in [false, true] {
            let all = [args, if json { &["--json"][..] } else { &[][..] }].concat();
            let out = h.run(&[PW], &all);
            assert_eq!(code(&out), 0, "{all:?}: {}", text(&out.stderr));
            let shown = text(&out.stdout) + &text(&out.stderr);
            for secret in [WEAK, "PB-CANARY"] {
                assert!(!shown.contains(secret), "{all:?} showed a secret: {shown}");
            }
        }
    }
    assert_eq!(h.vault_bytes(), before, "a report changed the vault");
}

#[test]
fn exclusions_are_checked_kept_and_cleared() {
    let h = Home::new();
    h.init(&[]);
    login(&h, "Alpha", WEAK);
    login(&h, "Beta", WEAK);
    let before = h.vault_bytes();
    let bad = h.run(&[PW], &["edit", "Alpha", "--exclude", "everything"]);
    assert_eq!(code(&bad), 2, "{}", text(&bad.stderr));
    assert_eq!(h.vault_bytes(), before);

    h.json(&[PW], &["edit", "Alpha", "--exclude", "Reused", "--exclude", "weak"]);
    assert_eq!(
        h.json(&[PW], &["get", "Alpha"])["exclude"],
        serde_json::json!(["reused", "weak"])
    );
    let r = h.json(&[PW], &["report", "health"]);
    assert_eq!(
        checks(&r),
        [
            ("weak".into(), "Beta".into(), false),
            ("reused".into(), "Beta".into(), false),
        ]
    );
    assert_eq!(r["excluded"], 2);
    // Beta's finding is shown, so its group is listed.
    assert_eq!(r["groups"].as_array().unwrap().len(), 1);
    let human = text(&h.run(&[PW], &["report", "health"]).stdout);
    assert!(human.contains("2 excluded"), "{human}");
    let shown = h.json(&[PW], &["report", "health", "--show-excluded"]);
    assert_eq!(shown["findings"].as_array().unwrap().len(), 4);

    h.json(&[PW], &["edit", "Alpha", "--include", "weak"]);
    assert_eq!(
        h.json(&[PW], &["get", "Alpha"])["exclude"],
        serde_json::json!(["reused"])
    );
    // One check back in after `all`: the others stay excluded.
    h.json(&[PW], &["edit", "Alpha", "--exclude", "all"]);
    h.json(&[PW], &["edit", "Alpha", "--include", "weak"]);
    assert_eq!(
        h.json(&[PW], &["get", "Alpha"])["exclude"],
        serde_json::json!(["reused", "old", "breach", "expiry"])
    );
    let r = h.json(&[PW], &["report", "health"]);
    assert_eq!(
        checks(&r),
        [
            ("weak".into(), "Alpha".into(), false),
            ("weak".into(), "Beta".into(), false),
            ("reused".into(), "Beta".into(), false),
        ]
    );
    h.json(&[PW], &["edit", "Alpha", "--include", "all"]);
    assert_eq!(h.json(&[PW], &["get", "Alpha"])["exclude"], serde_json::json!([]));
    assert_eq!(h.json(&[PW], &["report", "health"])["excluded"], 0);
    // Every member of a group excluded: the group isn't listed either.
    h.json(&[PW], &["edit", "Alpha", "--exclude", "reused"]);
    h.json(&[PW], &["edit", "Beta", "--exclude", "reused"]);
    let r = h.json(&[PW], &["report", "health"]);
    assert_eq!(r["groups"], serde_json::json!([]));
    assert_eq!(
        h.json(&[PW], &["report", "health", "--show-excluded"])["groups"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_bad_pwned_passwords_file_is_refused_before_unlocking() {
    let h = Home::new();
    h.init(&[]);
    let other = tempfile::tempdir().unwrap();
    let ntlm = other.path().join("ntlm.txt");
    std::fs::write(&ntlm, "8846F7EAEE8FB117AD06BDD830B7586C:1\n").unwrap();
    // A wrong password would be exit 3: exit 2 shows the file was judged first.
    let out = h.run(&["wrong"], &["report", "breach", "--hibp-file", ntlm.to_str().unwrap()]);
    assert_eq!(code(&out), 2, "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("NTLM"));
    let missing = other.path().join("missing.txt");
    let out = h.run(
        &["wrong"],
        &["report", "breach", "--hibp-file", missing.to_str().unwrap()],
    );
    assert_eq!(code(&out), 1, "{}", text(&out.stderr));
    // Not a regular file: an operational failure (exit 1), not a usage error.
    let out = h.run(
        &["wrong"],
        &["report", "breach", "--hibp-file", other.path().to_str().unwrap()],
    );
    assert_eq!(code(&out), 1, "{}", text(&out.stderr));
}

/// A FIFO with no writer is refused at once instead of blocking the open forever
/// (the harness timeout bounds the run).
#[cfg(unix)]
#[test]
fn a_fifo_as_pwned_passwords_file_is_refused_without_hanging() {
    let h = Home::new();
    let other = tempfile::tempdir().unwrap();
    let fifo = other.path().join("fifo");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    let out = h.run(&["wrong"], &["report", "breach", "--hibp-file", fifo.to_str().unwrap()]);
    assert_eq!(code(&out), 1, "{}", text(&out.stderr));
}

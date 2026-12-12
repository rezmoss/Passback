//! The audit log through the binary: what each command records, that a damaged log
//! stops commands before they read anything, and `audit show` / `audit reset`.

mod common;

use common::{Home, PW, code, text};
use serde_json::Value;

fn log(h: &Home) -> Vec<Value> {
    let j = h.json(&[PW], &["audit", "show"]);
    assert_eq!(j["verified"], true);
    j["log"].as_array().unwrap().clone()
}

fn actions(rows: &[Value]) -> Vec<String> {
    rows.iter().map(|r| r["action"].as_str().unwrap().to_owned()).collect()
}

fn log_file(h: &Home) -> std::path::PathBuf {
    let dir = h.dir.path();
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().unwrap().to_string_lossy().starts_with("audit-")
                && p.extension().is_some_and(|x| x == "log")
            {
                found.push(p);
            }
        }
    }
    assert_eq!(found.len(), 1, "{found:?}");
    found.pop().unwrap()
}

/// What breaks without it: an access (above all a reveal) that leaves no trace, or a
/// trace that names the wrong item.
#[test]
fn each_access_is_logged_with_its_item_and_no_secret_value() {
    let h = Home::new();
    h.init(&[]);
    h.json(
        &[PW, "PB-CANARY-pw"],
        &["add", "login", "--title", "Mail", "--secret", "password"],
    );
    let id = h.json(&[PW], &["get", "Mail"])["id"].as_str().unwrap().to_owned();
    assert_eq!(code(&h.run(&[PW], &["get", "Mail", "--field", "password"])), 0);
    h.json(&[PW], &["get", "Mail", "--reveal"]);
    h.json(&[PW], &["list"]);
    assert_eq!(code(&h.run(&["wrong"], &["list"])), 3);
    h.json(&[PW], &["rm", "Mail"]);

    let rows = log(&h);
    assert_eq!(
        actions(&rows),
        [
            "unlock",
            "add",
            "unlock",
            "view",
            "unlock",
            "reveal",
            "unlock",
            "reveal",
            "unlock",
            "list",
            "unlock-failed",
            "unlock",
            "trash",
            "unlock"
        ]
    );
    for (i, want) in [(1, "add"), (3, "view"), (5, "reveal"), (7, "reveal"), (12, "trash")] {
        assert_eq!(rows[i]["action"], want);
        assert_eq!(rows[i]["item"], id.as_str(), "{want} names its item");
        assert_eq!(rows[i]["title"], "Mail");
    }
    assert_eq!(rows[5]["detail"], "field password");
    assert!(rows.iter().all(|r| r["client"] == "cli"));
    assert!(rows[..rows.len() - 1].iter().all(|r| r["confirmed"] == true));
    // `audit show` itself was logged once it finished (before the next show's unlock).
    let again = actions(&log(&h));
    assert_eq!(again[again.len() - 2..], ["audit-read", "unlock"]);

    let bytes = std::fs::read(log_file(&h)).unwrap();
    assert!(!bytes.windows(9).any(|w| w == b"PB-CANARY"));
    assert!(!bytes.windows(4).any(|w| w == b"Mail"), "titles are encrypted too");
    let shown = h.run(&[PW], &["audit", "show"]);
    assert!(!text(&shown.stdout).contains("CANARY"));
}

/// What breaks without it: someone cuts the reveals out of the log and the next
/// command quietly carries on; or a command shows secrets it then fails to log.
#[test]
fn a_damaged_log_stops_commands_before_they_read_until_it_is_reset() {
    let h = Home::new();
    h.init(&[]);
    h.json(
        &[PW, "PB-CANARY-pw"],
        &["add", "login", "--title", "Mail", "--secret", "password"],
    );
    assert_eq!(code(&h.run(&[PW], &["get", "Mail", "--field", "password"])), 0);
    let path = log_file(&h);
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, &good[..good.len() - 20]).unwrap();
    let vault = h.vault_bytes();

    let out = h.run(&[PW], &["get", "Mail", "--field", "password"]);
    assert_eq!(code(&out), 4, "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).is_empty(),
        "the secret was shown without being logged"
    );
    assert!(text(&out.stderr).contains("audit reset"));
    assert_eq!(code(&h.run(&[PW], &["audit", "show"])), 4);
    assert_eq!(h.vault_bytes(), vault);

    // `audit reset` needs the password like any unlock... and must get past the
    // damaged log to run at all.
    assert_eq!(code(&h.run(&["wrong"], &["audit", "reset"])), 3);
    let j = h.json(&[PW], &["audit", "reset"]);
    assert_eq!(j["status"], "reset");
    let kept = std::path::PathBuf::from(j["kept_as"].as_str().unwrap());
    assert_eq!(
        std::fs::read(&kept).unwrap(),
        &good[..good.len() - 20],
        "the damaged log is kept"
    );
    std::fs::remove_file(kept).unwrap();
    assert_eq!(code(&h.run(&[PW], &["get", "Mail", "--field", "password"])), 0);
    assert_eq!(actions(&log(&h))[..4], ["unlock", "audit-reset", "unlock", "reveal"]);
}

/// What breaks without it: a restore or device reset (moving the vault back on
/// purpose) leaves no trace on the device that did it.
#[test]
fn restores_and_resets_are_logged() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW], &["add", "note", "--title", "One"]);
    let out = h.cmd(&["backup", "list", "--json"]).output().unwrap();
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    let name = j["backups"][0]["name"].as_str().unwrap().to_owned();
    h.json(&[PW], &["backup", "restore", &name, "--yes"]);
    h.json(&[PW], &["device", "reset", "--yes"]);
    let rows = log(&h);
    let acts = actions(&rows);
    let at = acts.iter().position(|a| a == "backup-restore").expect("restore logged");
    assert_eq!(rows[at]["detail"], name.as_str());
    assert!(acts.contains(&"device-reset".to_owned()));
}

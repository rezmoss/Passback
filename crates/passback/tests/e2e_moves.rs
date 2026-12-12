//! End-to-end journeys that move a vault: to a new machine through an encrypted
//! export, from another password manager, and back from a backup after mistakes.

mod common;

use common::{Home, PW, code, text};
use serde_json::Value;

const KDF: [&str; 6] = [
    "--kdf-memory-mib",
    "64",
    "--kdf-iterations",
    "2",
    "--kdf-parallelism",
    "1",
];

/// Every item, revealed, by title, without what a new vault assigns afresh (ids,
/// versions, the vault it sits in).
fn snapshot(h: &Home, pw: &str) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for e in h.json(&[pw], &["list"]).as_array().unwrap() {
        let title = e["title"].as_str().unwrap().to_owned();
        let id = e["id"].as_str().unwrap();
        let mut item = h.json(&[pw], &["get", id, "--reveal"]);
        let o = item.as_object_mut().unwrap();
        for k in ["id", "vault", "version"] {
            o.remove(k);
        }
        for a in o["attachments"].as_array_mut().unwrap() {
            a.as_object_mut().unwrap().remove("id");
        }
        out.push((title, item));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn private_file(dir: &std::path::Path, name: &str, body: &[u8]) -> String {
    use std::io::Write;
    let p = dir.join(name);
    passback_harden::fs::create_file_private(&p)
        .unwrap()
        .write_all(body)
        .unwrap();
    p.to_str().unwrap().to_owned()
}

/// What breaks without it: an export or import that drops or changes anything a
/// user put in (a secret, notes byte for byte, a one-time seed, a reference, an
/// attachment, an item from a second vault) on the way to a new machine.
#[test]
fn moving_to_a_new_machine_through_an_encrypted_export_keeps_every_item_exactly() {
    let h = Home::new();
    h.init(&[]);
    let seed = "otpauth://totp/Mail:me?secret=GEZDGNBVGY3TQOJQ&issuer=Mail";
    h.json(
        &[PW, "PB-CANARY-mail", seed],
        &[
            "add",
            "login",
            "--title",
            "Mail",
            "--field",
            "username=me",
            "--secret",
            "password",
            "--url",
            "https://mail.example",
            "--tag",
            "personal",
            "--folder",
            "Home/Online",
            "--favorite",
            "--totp",
        ],
    );
    h.json(
        &[PW, "line one\r\nline two\n\n"],
        &["add", "note", "--title", "Recovery", "--notes-file", "-"],
    );
    h.json(
        &[PW, "4111111111111111", "123"],
        &[
            "add",
            "card",
            "--title",
            "Visa",
            "--field",
            "expiry=2030-01",
            "--secret",
            "number",
            "--secret",
            "cvv",
        ],
    );
    h.json(
        &[PW],
        &["add", "login", "--title", "Alias", "--ref", "password=Mail:password"],
    );
    let data = h.dir.path().join("data");
    let file = private_file(&data, "scan.bin", b"PB-CANARY-attachment\x00\xff");
    h.json(&[PW], &["attach", "Mail", &file]);
    h.json(&[PW], &["vault", "create", "Work"]);
    h.json(
        &[PW, "PB-CANARY-work"],
        &["add", "login", "--title", "VPN", "--in", "Work", "--secret", "password"],
    );
    let before = snapshot(&h, PW);
    assert_eq!(before.len(), 5);

    let out_dir = tempfile::tempdir().unwrap();
    let export = out_dir.path().join("move.pbv");
    let ef = export.to_str().unwrap();
    let j = h.json(&[PW, "export phrase"], &[&["export", "--out", ef][..], &KDF].concat());
    assert_eq!(j["items"], 5);
    let bytes = std::fs::read(&export).unwrap();
    assert!(!bytes.windows(9).any(|w| w == b"PB-CANARY"), "plaintext in the export");
    let skf = private_file(out_dir.path(), "sk.txt", j["secret_key"].as_str().unwrap().as_bytes());

    let new = Home::new();
    new.init(&[]);
    let j = new.json(
        &[PW, "export phrase"],
        &["import", "passback", ef, "--export-secret-key-file", &skf],
    );
    assert_eq!(j["count"], 5);
    // Each source vault becomes a top folder of the vault it is imported into.
    let mut expect = before.clone();
    for (title, item) in &mut expect {
        let top = if title == "VPN" { "Work" } else { "Personal" };
        let folder = match item["folder"].as_str() {
            Some(f) => format!("{top}/{f}"),
            None => top.to_owned(),
        };
        item["folder"] = Value::from(folder);
    }
    assert_eq!(snapshot(&new, PW), expect, "an item changed on the way");
    // The reference points at the imported item, not the old id.
    let raw = new.json(&[PW], &["get", "Alias", "--raw", "--reveal"]);
    let mail = new.json(&[PW], &["get", "Mail"])["id"].as_str().unwrap().to_owned();
    assert!(raw.to_string().contains(&mail), "{raw}");
    let out = data.join("scan.out");
    new.json(
        &[PW],
        &["attachment", "Mail", "scan.bin", "--out", out.to_str().unwrap()],
    );
    assert_eq!(std::fs::read(&out).unwrap(), b"PB-CANARY-attachment\x00\xff");
    std::fs::remove_file(out).unwrap();
}

/// What breaks without it: switching from another manager loses fields, or a
/// damaged export half-imports into the vault.
#[test]
fn switching_from_another_manager_imports_everything_or_nothing() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW], &["add", "note", "--title", "Mine"]);
    let dir = tempfile::tempdir().unwrap();
    let bitwarden = serde_json::json!({
        "encrypted": false,
        "folders": [{"id": "f1", "name": "Banking"}],
        "items": [
            {
                "id": "i1", "type": 1, "name": "Bank", "folderId": "f1", "favorite": true,
                "notes": "PB-CANARY-note",
                "login": {
                    "username": "me", "password": "PB-CANARY-bank",
                    "uris": [{"uri": "https://bank.example"}],
                    "totp": "GEZDGNBVGY3TQOJQ"
                },
                "fields": [{"name": "pin", "value": "PB-CANARY-pin", "type": 1}]
            },
            {"id": "i2", "type": 2, "name": "Wifi", "notes": "PB-CANARY-wifi", "secureNote": {"type": 0}}
        ]
    });
    let bw = private_file(dir.path(), "bitwarden.json", bitwarden.to_string().as_bytes());
    let full = bitwarden.to_string();
    let cut = private_file(dir.path(), "cut.json", &full.as_bytes()[..full.len() / 2]);
    let csv = private_file(
        dir.path(),
        "keepass.csv",
        b"\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\"\n\
          \"Root/Servers\",\"Router\",\"admin\",\"PB-CANARY-router\",\"https://192.0.2.1\",\"\"\n",
    );

    let before = h.vault_bytes();
    let bad = h.run(&[PW], &["import", "bitwarden", &cut]);
    assert_eq!(code(&bad), 2, "{}", text(&bad.stderr));
    assert!(!text(&bad.stderr).contains("CANARY"));
    assert_eq!(h.vault_bytes(), before, "a damaged export changed the vault");

    assert_eq!(h.json(&[PW], &["import", "bitwarden", &bw])["count"], 2);
    assert_eq!(h.json(&[PW], &["import", "keepass-csv", &csv])["count"], 1);
    let mut titles: Vec<String> = h
        .json(&[PW], &["list"])
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["title"].as_str().unwrap().to_owned())
        .collect();
    titles.sort();
    assert_eq!(titles, ["Bank", "Mine", "Router", "Wifi"]);

    let bank = h.json(&[PW], &["get", "Bank", "--reveal"]);
    let value = |label: &str| {
        bank["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["label"] == label)
            .unwrap_or_else(|| panic!("no {label}: {bank}"))
            .clone()
    };
    assert_eq!(value("password")["value"], "PB-CANARY-bank");
    assert_eq!(value("pin")["value"], "PB-CANARY-pin");
    assert_eq!(value("pin")["concealed"], true, "a hidden field stays hidden");
    assert_eq!(bank["username"], "me");
    assert_eq!(bank["url"], "https://bank.example");
    assert_eq!(bank["folder"], "Banking");
    assert_eq!(bank["favorite"], true);
    assert_eq!(bank["notes"], "PB-CANARY-note");
    assert_eq!(code(&h.run(&[PW], &["totp", "Bank"])), 0, "the seed was imported");
    let router = h.json(&[PW], &["get", "Router"]);
    assert_eq!(
        router["folder"], "Servers",
        "the root group is the database, not a folder"
    );
    let out = h.run(&[PW], &["get", "Router", "--field", "password"]);
    assert_eq!(text(&out.stdout), "PB-CANARY-router\n");
    // Imported secrets are masked like any other.
    assert!(!text(&h.run(&[PW], &["list"]).stdout).contains("CANARY"));
}

/// What breaks without it: after a bad edit and a password change, there is no way
/// back to the earlier contents without also bringing back the old password, or a
/// new machine can't be set up from the emergency kit.
#[test]
fn undoing_mistakes_with_a_backup_and_setting_up_a_new_device_from_the_kit() {
    let h = Home::new();
    h.init(&[]);
    h.json(
        &[PW, "PB-CANARY-keep"],
        &["add", "login", "--title", "Bank", "--secret", "password"],
    );
    let backups = |h: &Home| -> Vec<String> {
        let out = h.cmd(&["backup", "list", "--json"]).output().unwrap();
        let j: Value = serde_json::from_slice(&out.stdout).unwrap();
        j["backups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["name"].as_str().unwrap().to_owned())
            .collect()
    };
    let good = backups(&h)[0].clone();
    // Mistakes: the item is purged and the password changed.
    h.json(&[PW], &["rm", "Bank"]);
    h.json(&[PW], &["purge", "Bank"]);
    let newpw = "a new and long passphrase";
    h.json(&[PW, newpw], &["change-password"]);
    assert!(h.json(&[newpw], &["list"]).as_array().unwrap().is_empty());

    let j = h.json(&[newpw], &["backup", "restore", &good, "--yes"]);
    assert_eq!(j["status"], "restored");
    let out = h.run(&[newpw], &["get", "Bank", "--field", "password"]);
    assert_eq!(text(&out.stdout), "PB-CANARY-keep\n", "{}", text(&out.stderr));
    assert_eq!(code(&h.run(&[PW], &["list"])), 3, "the old password came back");

    // A new device: a copy of the file plus the Secret Key from the emergency kit.
    let data = h.dir.path().join("data");
    let kit = data.join("kit.txt");
    h.json(&[newpw], &["emergency-kit", "--out", kit.to_str().unwrap()]);
    let body = std::fs::read_to_string(&kit).unwrap();
    let sk = body
        .split_whitespace()
        .find(|w| w.starts_with("PB1-"))
        .expect("no Secret Key in the kit")
        .to_owned();
    let other = h.other_device();
    let skf = private_file(&data, "sk.txt", sk.as_bytes());
    assert_eq!(code(&other.run(&[newpw], &["list"])), 3, "no Secret Key yet");
    let out = other.run(
        &[newpw],
        &["get", "Bank", "--field", "password", "--secret-key-file", &skf],
    );
    assert_eq!(text(&out.stdout), "PB-CANARY-keep\n", "{}", text(&out.stderr));
    assert_eq!(code(&other.run(&[newpw], &["list"])), 0, "the Secret Key is remembered");
    for f in [kit, data.join("sk.txt")] {
        std::fs::remove_file(f).unwrap();
    }
}

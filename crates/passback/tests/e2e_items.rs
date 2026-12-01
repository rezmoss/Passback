//! End-to-end journeys through the real binary.

mod common;

use common::{Home, PW, code, text};

fn titles(h: &Home, extra: &[&str]) -> Vec<String> {
    let args = [&["list"][..], extra].concat();
    h.json(&[PW], &args)
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["title"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn create_add_get_edit_history_trash_restore() {
    let h = Home::new();
    h.init(&[]);
    h.json(
        &[PW, "s3cret"],
        &[
            "add",
            "login",
            "--title",
            "Mail",
            "--field",
            "username=me",
            "--secret",
            "password",
        ],
    );
    h.json(
        &[PW, "1234 5678"],
        &["add", "note", "--title", "Recovery codes", "--notes-file", "-"],
    );
    h.json(
        &[PW, "4111111111111111", "123"],
        &[
            "add",
            "card",
            "--title",
            "Visa",
            "--field",
            "cardholder=Me",
            "--field",
            "expiry=2030-01",
            "--secret",
            "number",
            "--secret",
            "cvv",
        ],
    );
    assert_eq!(titles(&h, &[]), ["Mail", "Recovery codes", "Visa"]);
    assert_eq!(titles(&h, &["--type", "card"]), ["Visa"]);

    let card = h.json(&[PW], &["get", "visa", "--reveal"]);
    let labels: Vec<&str> = card["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["label"].as_str().unwrap())
        .collect();
    assert_eq!(labels, ["cardholder", "number", "expiry", "cvv"], "template order");
    assert_eq!(card["fields"][1]["value"], "4111111111111111");
    let note = h.json(&[PW], &["get", "Recovery codes", "--reveal"]);
    assert_eq!(note["notes"], "1234 5678\n", "notes are stored byte for byte");

    h.json(
        &[PW, "n3w"],
        &["edit", "Mail", "--field", "username=me2", "--secret", "password"],
    );
    let raw = h.run(&[PW], &["get", "Mail", "--field", "password"]);
    assert_eq!(text(&raw.stdout), "n3w\n");
    assert_eq!(h.json(&[PW], &["history", "Mail"]).as_array().unwrap().len(), 2);

    h.json(&[PW], &["rm", "Mail"]);
    assert_eq!(titles(&h, &[]), ["Recovery codes", "Visa"]);
    assert_eq!(titles(&h, &["--trash"]), ["Mail"]);
    h.json(&[PW], &["restore", "Mail"]);
    assert_eq!(titles(&h, &[]), ["Mail", "Recovery codes", "Visa"]);

    let r = h.json(&[PW], &["history", "Mail", "--restore", "1"]);
    assert_eq!((r["restored_from"].as_u64(), r["version"].as_u64()), (Some(1), Some(5)));
    let raw = h.run(&[PW], &["get", "Mail", "--field", "password"]);
    assert_eq!(text(&raw.stdout), "s3cret\n", "version 1 content is back");

    h.json(&[PW], &["rm", "Visa"]);
    h.json(&[PW], &["purge", "Visa"]);
    assert!(titles(&h, &["--trash"]).is_empty());
}

#[test]
fn wrong_password_secret_key_or_key_file_exit_3() {
    let h = Home::new();
    // Fixtures are owner-only on every platform, like everything the binary creates.
    let data = h.dir.path().join("data");
    passback_harden::fs::create_dir_private(&data).unwrap();
    let key = data.join("key.bin");
    let wrong_key = data.join("other.bin");
    for (f, body) in [(&key, &b"key file contents"[..]), (&wrong_key, b"another key file")] {
        use std::io::Write;
        passback_harden::fs::create_file_private(f)
            .unwrap()
            .write_all(body)
            .unwrap();
    }
    let k = key.to_str().unwrap();
    let sk = h.init(&["--key-file", k]);
    h.json(&[PW], &["add", "note", "--title", "N", "--key-file", k]);
    let before = h.vault_bytes();

    assert_eq!(code(&h.run(&["wrong"], &["list", "--key-file", k])), 3);
    assert_eq!(code(&h.run(&[PW], &["list"])), 3, "key file missing");
    assert_eq!(
        code(&h.run(&[PW], &["list", "--key-file", wrong_key.to_str().unwrap()])),
        3
    );

    // A new device has no Secret Key: exit 3 until it is given once.
    let other = h.other_device();
    let out = other.run(&[PW], &["list", "--key-file", k]);
    assert_eq!(code(&out), 3);
    assert!(text(&out.stderr).contains("Secret Key"));
    // A well-formed Secret Key that belongs to another vault: authentication, not parsing, fails.
    let wrong_sk = Home::new().init(&[]);
    assert_ne!(wrong_sk, sk);
    let sk_file = data.join("sk.txt");
    let wrong_sk_file = data.join("wrong-sk.txt");
    for (f, body) in [(&sk_file, &sk), (&wrong_sk_file, &wrong_sk)] {
        use std::io::Write;
        passback_harden::fs::create_file_private(f)
            .unwrap()
            .write_all(format!("{body}\n").as_bytes())
            .unwrap();
    }
    let (skf, wrong_skf) = (sk_file.to_str().unwrap(), wrong_sk_file.to_str().unwrap());
    // The Secret Key never goes on stdin: a key line there is refused, not used.
    assert_eq!(code(&other.run(&[PW, &sk], &["list", "--key-file", k])), 2);
    fn with<'a>(k: &'a str, f: &'a str) -> [&'a str; 5] {
        ["list", "--key-file", k, "--secret-key-file", f]
    }
    assert_eq!(code(&other.run(&[PW], &with(k, wrong_skf))), 3);
    assert_eq!(
        code(&other.run(&[PW], &with(k, "-"))),
        2,
        "stdin is not a Secret Key file"
    );
    let out = other.run(&[PW], &[&with(k, skf)[..], &["--json"]].concat());
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("Secret Key saved"));
    assert_eq!(code(&other.run(&[PW], &["list", "--key-file", k])), 0, "remembered now");
    assert_eq!(
        h.vault_bytes(),
        before,
        "failed and read-only opens never rewrite the vault"
    );
    // Once known, a given Secret Key file is still checked, not ignored.
    assert_eq!(code(&other.run(&[PW], &with(k, wrong_skf))), 3);
    assert_eq!(code(&other.run(&[PW], &with(k, skf))), 0);
    for f in [&key, &wrong_key, &sk_file, &wrong_sk_file] {
        std::fs::remove_file(f).unwrap();
    }
}

#[test]
fn an_old_copy_of_the_vault_put_back_is_refused_with_exit_4() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW], &["add", "note", "--title", "Old"]);
    let old = h.vault_bytes();
    h.json(&[PW], &["add", "note", "--title", "New"]);

    std::fs::write(h.vault_file(), &old).unwrap();
    let out = h.run(&[PW], &["list"]);
    assert_eq!(code(&out), 4, "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("rollback") || text(&out.stderr).contains("older"));
    assert_eq!(h.vault_bytes(), old, "a refused vault is left as found");
}

#[test]
fn list_filters_and_edit_removals_persist() {
    let h = Home::new();
    h.init(&[]);
    let add = |args: &[&str]| {
        let out = h.run(&[PW], &[&["add", "login"][..], args].concat());
        assert_eq!(code(&out), 0, "{args:?}: {}", text(&out.stderr));
    };
    add(&[
        "--title",
        "A",
        "--folder",
        "Work",
        "--tag",
        "x",
        "--favorite",
        "--url",
        "https://one.example",
        "--url",
        "https://two.example",
        "--field",
        "note1=v",
    ]);
    add(&["--title", "B", "--folder", "Work/Dev", "--tag", "y"]);
    add(&["--title", "C", "--folder", "Workshop"]);
    add(&["--title", "D"]);
    assert_eq!(code(&h.run(&[PW], &["edit", "D", "--archive"])), 0);

    let sorted = |extra: &[&str]| {
        let mut t = titles(&h, extra);
        t.sort();
        t
    };
    // A folder takes its subfolders, but not a sibling that only starts the same.
    assert_eq!(sorted(&["--folder", "Work"]), ["A", "B"]);
    assert_eq!(sorted(&["--folder", "Work/Dev"]), ["B"]);
    assert_eq!(sorted(&["--tag", "x"]), ["A"]);
    assert_eq!(sorted(&["--favorite"]), ["A"]);
    assert_eq!(sorted(&[]), ["A", "B", "C"], "archived items are hidden by default");
    assert_eq!(sorted(&["--archived"]), ["A", "B", "C", "D"]);

    let out = h.run(
        &[PW],
        &[
            "edit",
            "A",
            "--unset",
            "note1",
            "--untag",
            "x",
            "--remove-url",
            "https://one.example",
            "--unfavorite",
        ],
    );
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert_eq!(code(&h.run(&[PW], &["edit", "D", "--unarchive"])), 0);
    // Each command is its own process: what is read here was persisted.
    let a = h.json(&[PW], &["get", "A"]);
    assert!(
        a["fields"].as_array().unwrap().iter().all(|f| f["label"] != "note1"),
        "{a}"
    );
    assert_eq!(a["tags"].as_array().unwrap().len(), 0, "{a}");
    assert_eq!(a["urls"], serde_json::json!(["https://two.example"]), "{a}");
    assert_eq!(a["favorite"], false, "{a}");
    assert!(sorted(&["--favorite"]).is_empty());
    assert_eq!(sorted(&[]), ["A", "B", "C", "D"]);
}

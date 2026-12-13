//! Contract tests for `export` and `import`: exit codes, JSON keys, files created
//! owner-only and never overwritten, nothing written on a bad input, secrets never
//! printed.

mod common;

use common::{Home, PW, code, text};

const KDF: [&str; 6] = [
    "--kdf-memory-mib",
    "64",
    "--kdf-iterations",
    "2",
    "--kdf-parallelism",
    "1",
];

fn seeded() -> Home {
    let h = Home::new();
    h.init(&[]);
    h.json(
        &[PW, "PB-CANARY-pw"],
        &[
            "add",
            "login",
            "--title",
            "GitHub",
            "--field",
            "username=rez",
            "--secret",
            "password",
        ],
    );
    h
}

#[cfg(unix)]
fn owner_only(p: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o077 == 0
}
#[cfg(not(unix))]
fn owner_only(_: &std::path::Path) -> bool {
    true
}

#[test]
fn an_encrypted_export_opens_only_with_its_own_password_and_secret_key() {
    let h = seeded();
    let out_dir = tempfile::tempdir().unwrap();
    let file = out_dir.path().join("e.pbv");
    let f = file.to_str().unwrap();
    let j = h.json(
        &[PW, "export-pass-phrase"],
        &[&["export", "--out", f][..], &KDF].concat(),
    );
    assert_eq!((j["items"].as_u64(), j["format"].as_str()), (Some(1), Some("pbv")));
    let sk = j["secret_key"].as_str().unwrap().to_owned();
    let bytes = std::fs::read(&file).unwrap();
    assert!(!bytes.windows(9).any(|w| w == b"PB-CANARY"));
    assert!(owner_only(&file));
    // Never overwritten.
    let again = h.run(&[PW, "x"], &[&["export", "--out", f][..], &KDF].concat());
    assert_eq!(code(&again), 2, "{}", text(&again.stderr));
    assert_eq!(std::fs::read(&file).unwrap(), bytes);

    let other = Home::new();
    other.init(&[]);
    let sk_file = out_dir.path().join("sk.txt");
    std::fs::write(&sk_file, &sk).unwrap();
    let skf = sk_file.to_str().unwrap();
    let before = other.vault_bytes();
    // Without the Secret Key file in a script: a usage error, nothing imported.
    let no_sk = other.run(&[PW, "export-pass-phrase"], &["import", "passback", f]);
    assert_eq!(code(&no_sk), 2, "{}", text(&no_sk.stderr));
    // The wrong export password is a wrong factor (3), not damage.
    let wrong = other.run(
        &[PW, "nope"],
        &["import", "passback", f, "--export-secret-key-file", skf],
    );
    assert_eq!(code(&wrong), 3, "{}", text(&wrong.stderr));
    assert_eq!(other.vault_bytes(), before, "failed imports changed the vault");
    let j = other.json(
        &[PW, "export-pass-phrase"],
        &["import", "passback", f, "--export-secret-key-file", skf],
    );
    assert_eq!(j["count"], 1);
    assert!(j["vault"].is_string() && j["items"][0]["id"].is_string());
    let got = other.json(&[PW], &["get", "GitHub", "--reveal"]);
    assert_eq!(got["fields"][1]["value"], "PB-CANARY-pw");
    assert!(
        !text(
            &other
                .run(&[PW], &["import", "passback", f, "--export-secret-key-file", skf])
                .stdout
        )
        .contains("CANARY")
    );
}

#[test]
fn a_plaintext_export_needs_explicit_consent() {
    let h = seeded();
    let out_dir = tempfile::tempdir().unwrap();
    let file = out_dir.path().join("e.json");
    let f = file.to_str().unwrap();
    for args in [
        &["export", "--format", "json", "--out", f][..],
        &["export", "--format", "json", "--plaintext", "--out", f],
        &["export", "--plaintext", "--i-understand", "--out", f],
    ] {
        let out = h.run(&[PW], args);
        assert_eq!(code(&out), 2, "{args:?}: {}", text(&out.stderr));
        assert!(!file.exists(), "{args:?} wrote a file");
    }
    let j = h.json(
        &[PW],
        &[
            "export",
            "--format",
            "json",
            "--plaintext",
            "--i-understand",
            "--out",
            f,
        ],
    );
    assert_eq!(j["items"], 1);
    assert!(owner_only(&file));
    // It round-trips into another vault.
    let other = Home::new();
    other.init(&[]);
    assert_eq!(other.json(&[PW], &["import", "passback-json", f])["count"], 1);
}

#[test]
fn a_bad_import_file_is_refused_before_unlocking_and_changes_nothing() {
    let h = seeded();
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, "{\"items\": 5}").unwrap();
    let before = h.vault_bytes();
    // A wrong password would be exit 3: exit 2 shows the file was judged first.
    let out = h.run(&["wrong"], &["import", "bitwarden", bad.to_str().unwrap()]);
    assert_eq!(code(&out), 2, "{}", text(&out.stderr));
    let out = h.run(&[PW], &["import", "nonsense", bad.to_str().unwrap()]);
    assert_eq!(code(&out), 2);
    let missing = dir.path().join("missing.csv");
    assert_eq!(code(&h.run(&[PW], &["import", "csv", missing.to_str().unwrap()])), 1);
    assert_eq!(h.vault_bytes(), before);

    // A dry run needs no password, lists titles, and never shows a secret.
    let csv = dir.path().join("c.csv");
    std::fs::write(
        &csv,
        "name,url,username,password\nSite,https://s.example,u,PB-CANARY-csv\n",
    )
    .unwrap();
    let out = h
        .cmd(&["import", "chrome", csv.to_str().unwrap(), "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!((j["dry_run"].as_bool(), j["count"].as_u64()), (Some(true), Some(1)));
    assert_eq!(j["items"][0]["title"], "Site");
    assert!(!text(&out.stdout).contains("CANARY"));
    assert_eq!(h.vault_bytes(), before);

    // A row with more values than the header: refused, even in a dry run.
    let ragged = dir.path().join("r.csv");
    std::fs::write(&ragged, "name,url,username,password\nSite,https://s,u,p,LOST\n").unwrap();
    let out = h
        .cmd(&["import", "chrome", ragged.to_str().unwrap(), "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(code(&out), 2, "{}", text(&out.stderr));

    let j = h.json(&[PW], &["import", "chrome", csv.to_str().unwrap()]);
    assert_eq!(j["count"], 1);
    assert_eq!(h.json(&[PW], &["list"]).as_array().unwrap().len(), 2);
}

#[test]
fn merge_combines_a_copy_changed_on_another_device() {
    let a = Home::new();
    let sk = a.init(&[]);
    a.json(
        &[PW],
        &[
            "add", "login", "--title", "Site", "--field", "user=u0", "--field", "note=n0",
        ],
    );
    // Device B works on its own copy of the file.
    let b = Home::new();
    // Owner-only on every platform, as Passback itself would make them (Windows
    // inherits a shared ACL otherwise).
    passback_harden::fs::create_dir_private(b.vault_file().parent().unwrap()).unwrap();
    std::io::Write::write_all(
        &mut passback_harden::fs::create_file_private(b.vault_file()).unwrap(),
        &std::fs::read(a.vault_file()).unwrap(),
    )
    .unwrap();
    let sk_dir = tempfile::tempdir().unwrap();
    let sk_file = sk_dir.path().join("sk");
    std::fs::write(&sk_file, &sk).unwrap();
    let skf = sk_file.to_str().unwrap();
    b.json(
        &[PW],
        &["--secret-key-file", skf, "edit", "Site", "--field", "note=n-b"],
    );
    b.json(&[PW], &["add", "note", "--title", "From B"]);
    a.json(&[PW], &["edit", "Site", "--field", "user=u-a"]);

    let theirs = b.vault_file().to_str().unwrap().to_owned();
    let r = a.json(&[PW], &["merge", &theirs]);
    assert_eq!(
        (
            r["added"].as_array().unwrap().len(),
            r["merged"].as_array().unwrap().len()
        ),
        (1, 1)
    );
    assert!(r["conflicts"].as_array().unwrap().is_empty());
    let site = a.json(&[PW], &["get", "Site"]);
    let vals: Vec<&str> = site["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["value"].as_str().unwrap())
        .collect();
    assert_eq!(vals, ["u-a", "n-b"]);
    let again = a.run(&[PW], &["merge", &theirs]);
    assert_eq!(code(&again), 0);
    assert!(text(&again.stdout).contains("nothing to merge"));
    // Not a vault file: a usage error before unlocking.
    let junk = sk_dir.path().join("junk");
    std::fs::write(&junk, "hello").unwrap();
    assert_eq!(code(&a.run(&["wrong"], &["merge", junk.to_str().unwrap()])), 2);
}

const KXC_KDBX4: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../passback-vault/tests/fixtures/keepassxc-kdbx4.kdbx"
);
const KXC_KDBX3_KF: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../passback-vault/tests/fixtures/keepassxc-kdbx3-keyfile.kdbx"
);
const KXC_KEY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../passback-vault/tests/fixtures/keepassxc-kdbx3.key"
);

/// KeePass databases through the CLI. What breaks without it: the database password
/// lines end up in the wrong place, a wrong one is not exit 3 or changes the vault,
/// the key file is ignored, or an exported KDBX doesn't import back.
#[test]
fn keepass_databases_import_and_export() {
    let h = Home::new();
    h.init(&[]);
    // stdin: the database's password first (the file is opened before the vault).
    let before = h.vault_bytes();
    let out = h.run(&["wrong", PW], &["import", "kdbx", KXC_KDBX4]);
    assert_eq!(code(&out), 3, "{}", text(&out.stderr));
    assert_eq!(h.vault_bytes(), before, "a refused import changed the vault");
    let dry = h.json(&["fixture-pw"], &["import", "kdbx", KXC_KDBX4, "--dry-run"]);
    assert_eq!(dry["count"], 2);
    assert_eq!(h.vault_bytes(), before);
    let done = h.json(&["fixture-pw", PW], &["import", "kdbx", KXC_KDBX4]);
    assert_eq!(done["count"], 2);
    let got = h.run(&[PW], &["get", "Mail & Co", "--field", "password"]);
    assert_eq!(text(&got.stdout), "PB-CANARY-mail\n");
    assert!(!text(&done.to_string().into_bytes()).contains("CANARY"));

    // Key file: needed, and an empty password means "the key file alone" only when
    // the database has no password (this one has both).
    let out = h.run(&["fixture-pw"], &["import", "kdbx", KXC_KDBX3_KF, "--dry-run"]);
    assert_eq!(code(&out), 3);
    let kf = h.json(
        &["fixture-pw"],
        &["import", "kdbx", KXC_KDBX3_KF, "--dry-run", "--kdbx-key-file", KXC_KEY],
    );
    assert_eq!(kf["count"], 2);
    assert_eq!(
        code(&h.run(&[PW], &["import", "csv", KXC_KEY, "--kdbx-key-file", KXC_KEY])),
        2
    );

    // Export as KDBX, import into another vault: the same items.
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("out.kdbx");
    let f = file.to_str().unwrap();
    let ex = h.json(
        &[PW, "kp-pass"],
        &[&["export", "--format", "kdbx", "--out", f][..], &KDF].concat(),
    );
    assert_eq!((ex["format"].as_str(), ex["items"].as_u64()), (Some("kdbx"), Some(2)));
    assert!(
        !std::fs::read(&file)
            .unwrap()
            .windows(14)
            .any(|w| w == b"PB-CANARY-mail")
    );
    assert_eq!(
        code(&h.run(&[PW, "kp-pass"], &["export", "--format", "kdbx", "--out", f])),
        2,
        "never overwritten"
    );
    let other = Home::new();
    other.init(&[]);
    other.json(&["kp-pass", PW], &["import", "kdbx", f]);
    let got = other.run(&[PW], &["get", "db1", "--field", "password"]);
    assert_eq!(text(&got.stdout), "PB-CANARY-db1 ünïcödé\n");
}

//! Contract tests for attach / attachment / detach, mv, vault delete, sections and
//! one-time codes through a reference.

mod common;

use common::{Home, PW, code, text};

/// RFC 4226/6238 test key "12345678901234567890", base32.
const RFC_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// Files the test hands to or gets from Passback live in their own folder (the
/// home's drop check allows only the data and device folders there).
fn write(files: &tempfile::TempDir, name: &str, bytes: &[u8]) -> String {
    let p = files.path().join(name);
    std::fs::write(&p, bytes).unwrap();
    p.to_str().unwrap().to_owned()
}

#[test]
fn attachments_round_trip_to_new_owner_only_files_or_stdout() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW], &["add", "note", "--title", "Docs"]);
    let files = tempfile::tempdir().unwrap();
    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    let src = write(&files, "scan.bin", &data);
    let j = h.json(&[PW], &["attach", "Docs", &src]);
    assert_eq!(j["status"], "attached");
    h.json(&[PW], &["attach", "Docs", &src, "--name", "copy.bin"]);

    let g = h.json(&[PW], &["get", "Docs"]);
    let atts = g["attachments"].as_array().unwrap();
    assert_eq!(atts.len(), 2);
    assert_eq!(
        (atts[0]["name"].as_str(), atts[0]["size"].as_u64()),
        (Some("scan.bin"), Some(3_000_000))
    );
    assert_eq!(atts[0]["present"], true);

    let out = files.path().join("out.bin");
    let j = h.json(
        &[PW],
        &["attachment", "Docs", "SCAN.BIN", "--out", out.to_str().unwrap()],
    );
    assert_eq!(j["status"], "written");
    assert_eq!(std::fs::read(&out).unwrap(), data);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // Never overwritten; stdout gets the raw bytes.
    let o = h.run(
        &[PW],
        &["attachment", "Docs", "copy.bin", "--out", out.to_str().unwrap()],
    );
    assert_eq!(code(&o), 2, "{}", text(&o.stderr));
    let o = h.run(&[PW], &["attachment", "Docs", "copy.bin", "--out", "-"]);
    assert_eq!(code(&o), 0);
    assert_eq!(o.stdout, data);

    // Detached: gone, and the vault file shrinks back.
    let big = h.vault_bytes().len();
    h.json(&[PW], &["detach", "Docs", "scan.bin"]);
    h.json(&[PW], &["detach", "Docs", "copy.bin"]);
    assert!(h.vault_bytes().len() < big - 5_000_000, "content erased from the file");
    let o = h.run(&[PW], &["attachment", "Docs", "scan.bin", "--out", "-"]);
    assert_eq!(code(&o), 5);
    assert!(o.stdout.is_empty());
}

#[test]
fn oversized_or_unreadable_files_are_refused_before_unlocking() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW], &["add", "note", "--title", "Docs"]);
    let files = tempfile::tempdir().unwrap();
    let big = files.path().join("big.bin");
    let f = std::fs::File::create(&big).unwrap();
    f.set_len((25 << 20) + 1).unwrap();
    let before = h.vault_bytes();
    // No password given: the file is judged before any prompt.
    let o = h.cmd(&["attach", "Docs", big.to_str().unwrap()]).output().unwrap();
    assert_eq!(code(&o), 2, "{}", text(&o.stderr));
    let o = h
        .cmd(&["attach", "Docs", files.path().join("missing").to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(code(&o), 1);
    let o = h.cmd(&["attach", "Docs", "-"]).output().unwrap();
    assert_eq!(code(&o), 2);
    assert_eq!(h.vault_bytes(), before);
}

#[test]
fn items_move_between_vaults_and_empty_vaults_can_be_deleted() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW], &["vault", "create", "Work"]);
    let id = h.json(&[PW], &["add", "login", "--title", "Jira", "--field", "username=me"])["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let files = tempfile::tempdir().unwrap();
    let src = write(&files, "a.txt", b"attached");
    h.json(&[PW], &["attach", "Jira", &src]);
    let m = h.json(&[PW], &["mv", "Jira", "--to", "work"]);
    assert_eq!(
        (m["status"].as_str(), m["id"].as_str()),
        (Some("moved"), Some(id.as_str()))
    );
    let in_work = h.json(&[PW], &["list", "--in", "Work"]);
    assert_eq!(in_work[0]["title"], "Jira");
    let o = h.run(&[PW], &["attachment", "Jira", "a.txt", "--out", "-"]);
    assert_eq!(o.stdout, b"attached");

    let o = h.run(&[PW], &["vault", "delete", "Work"]);
    assert_eq!(code(&o), 1, "not empty: {}", text(&o.stderr));
    let o = h.run(&[PW], &["vault", "delete", "Personal"]);
    assert_eq!(code(&o), 1, "the default");
    h.json(&[PW], &["rm", "Jira"]);
    h.json(&[PW], &["purge", "Jira"]);
    let d = h.json(&[PW], &["vault", "delete", "work"]);
    assert_eq!(d["status"], "deleted");
    let names: Vec<String> = h
        .json(&[PW], &["vault", "list"])
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().unwrap().into())
        .collect();
    assert_eq!(names, ["Personal"]);
    assert_eq!(code(&h.run(&[PW], &["mv", "x", "--to", "Work"])), 5);
}

#[test]
fn sections_group_the_fields_a_command_sets() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW], &["add", "login", "--title", "Bank", "--field", "username=me"]);
    h.json(
        &[PW, "PB-CANARY-code"],
        &[
            "edit",
            "Bank",
            "--section",
            "Recovery",
            "--secret",
            "backup code",
            "--field",
            "hint=drawer",
        ],
    );
    let g = h.json(&[PW], &["get", "Bank"]);
    let fields = g["fields"].as_array().unwrap();
    let section = |label: &str| fields.iter().find(|f| f["label"] == label).unwrap()["section"].clone();
    assert!(section("username").is_null());
    assert_eq!(section("backup code"), "Recovery");
    assert_eq!(section("hint"), "Recovery");
    let shown = text(&h.run(&[PW], &["get", "Bank"]).stdout);
    let (before, after) = shown.split_once("[Recovery]").expect("a section heading");
    assert!(
        before.contains("username: me") && after.contains("hint: drawer"),
        "{shown}"
    );
    assert!(!shown.contains("CANARY"));
    let o = h
        .cmd(&["edit", "Bank", "--section", "Empty"])
        .write_stdin(format!("{PW}\n"))
        .output()
        .unwrap();
    assert_ne!(code(&o), 0);
}

#[test]
fn totp_follows_a_reference_to_a_time_based_seed_only() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW, RFC_B32], &["add", "login", "--title", "Main", "--totp"]);
    let hotp = format!("otpauth://hotp/x?secret={RFC_B32}&counter=0");
    h.json(&[PW, &hotp], &["add", "login", "--title", "Counter", "--totp"]);
    h.json(
        &[PW],
        &[
            "add",
            "login",
            "--title",
            "Alias",
            "--ref",
            "otp=Main:one-time password",
            "--ref",
            "hotp=Counter:one-time password",
        ],
    );
    // Bracketed by direct reads: the code through the reference is one of them,
    // whichever side of a 30 s boundary it fell on.
    let before_code = h.json(&[PW], &["totp", "Main"])["code"].clone();
    let via = h.json(&[PW], &["totp", "Alias", "--field", "otp"]);
    let after_code = h.json(&[PW], &["totp", "Main"])["code"].clone();
    assert_eq!(via["type"], "totp");
    assert!(via["code"] == before_code || via["code"] == after_code, "{via}");
    let before = h.vault_bytes();
    let o = h.run(&[PW], &["totp", "Alias", "--field", "hotp"]);
    assert_eq!(code(&o), 1, "{}", text(&o.stderr));
    assert!(o.stdout.is_empty());
    assert_eq!(h.vault_bytes(), before, "no counter moved");
}

#[test]
fn output_files_are_never_followed_or_overwritten_and_stdin_lines_are_exact() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW], &["add", "note", "--title", "Docs"]);
    let files = tempfile::tempdir().unwrap();
    let src = write(&files, "a.txt", b"PB-CANARY-att");
    h.json(&[PW], &["attach", "Docs", &src]);
    // A symlink (even dangling) at --out is refused; its target is untouched.
    #[cfg(unix)]
    {
        let target = files.path().join("target.txt");
        let link = files.path().join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let o = h.run(&[PW], &["attachment", "Docs", "a.txt", "--out", link.to_str().unwrap()]);
        assert_eq!(code(&o), 2, "{}", text(&o.stderr));
        assert!(!target.exists());
    }
    // An extra stdin line is refused before anything is opened.
    let before = h.vault_bytes();
    let o = h.run(&[PW, "extra"], &["attach", "Docs", &src, "--name", "b.txt"]);
    assert_eq!(code(&o), 2, "{}", text(&o.stderr));
    assert_eq!(h.vault_bytes(), before);
}

//! Contract tests for change-password, kdf, backup, device reset, secret-key and
//! emergency-kit: exit codes, JSON keys, what is written (owner-only, never
//! overwritten), and that refusals change nothing.

mod common;

use common::{Home, PW, code, text};

fn seeded() -> (Home, String) {
    let h = Home::new();
    let sk = h.init(&[]);
    h.json(&[PW], &["add", "note", "--title", "First"]);
    (h, sk)
}

fn titles(h: &Home, pw: &str) -> Vec<String> {
    let j = h.json(&[pw], &["list"]);
    let mut t: Vec<String> = j
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["title"].as_str().unwrap().to_owned())
        .collect();
    t.sort();
    t
}

fn backups(h: &Home) -> Vec<String> {
    let out = h.cmd(&["backup", "list", "--json"]).output().unwrap();
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    j["backups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| {
            assert!(b["path"].is_string() && b["time_ms"].is_u64() && b["size"].is_u64());
            b["name"].as_str().unwrap().to_owned()
        })
        .collect()
}

#[test]
fn change_password_retires_the_old_one_and_refuses_bad_input_before_unlocking() {
    let (h, _) = seeded();
    // Usage errors (2): a missing line, the same password, an empty one.
    // The same password written another way (NFKC-equal) is the same password.
    let composed = format!("{PW} caf\u{e9}");
    let decomposed = format!("{PW} cafe\u{301}");
    h.json(&[PW, &composed], &["change-password"]);
    let before = h.vault_bytes();
    let same = h.run(&[&composed, &decomposed], &["change-password"]);
    assert_eq!(code(&same), 2, "{}", text(&same.stderr));
    assert_eq!(h.vault_bytes(), before);
    h.json(&[&composed, PW], &["change-password"]);
    let before = h.vault_bytes();
    for lines in [&[PW][..], &[PW, PW], &[PW, ""]] {
        let out = h.run(lines, &["change-password"]);
        assert_eq!(code(&out), 2, "{lines:?}: {}", text(&out.stderr));
    }
    let wrong = h.run(&["nope", "new password here"], &["change-password"]);
    assert_eq!(code(&wrong), 3);
    assert_eq!(h.vault_bytes(), before, "refusals write nothing");

    let j = h.json(&[PW, "a brand new passphrase"], &["change-password"]);
    assert_eq!(j["status"], "changed");
    assert_eq!(j["backups_not_updated"].as_array().map(Vec::len), Some(0));
    assert_eq!(code(&h.run(&[PW], &["list"])), 3);
    assert_eq!(titles(&h, "a brand new passphrase"), ["First"]);
    // Every backup was moved to the new password: none opens with the old one.
    for name in backups(&h) {
        let path = h.vault_file().parent().unwrap().join("backups").join(&name);
        let other = Home::new();
        passback_harden::fs::create_dir_private(other.vault_file().parent().unwrap()).unwrap();
        passback_harden::fs::write_new_private(other.vault_file(), &std::fs::read(&path).unwrap()).unwrap();
        let keep = tempfile::tempdir().unwrap();
        let sk_file = keep.path().join("sk");
        std::fs::write(&sk_file, seeded_sk(&h, "a brand new passphrase")).unwrap();
        let sk = sk_file.to_str().unwrap();
        let old = other.run(&[PW], &["list", "--secret-key-file", sk]);
        assert_eq!(code(&old), 3, "{name} still opens with the old password");
        let new = other.run(&["a brand new passphrase"], &["list", "--secret-key-file", sk]);
        assert_eq!(code(&new), 0, "{name}: {}", text(&new.stderr));
    }
}

fn seeded_sk(h: &Home, pw: &str) -> String {
    h.json(&[pw], &["secret-key", "show"])["secret_key"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn every_change_is_backed_up_and_reads_are_not() {
    let (h, _) = seeded();
    let after_add = backups(&h);
    assert_eq!(after_add.len(), 1, "one backup after the change");
    h.json(&[PW], &["list"]);
    h.json(&[PW], &["get", "First"]);
    assert_eq!(backups(&h), after_add, "reads make no backup");
    h.json(&[PW], &["add", "note", "--title", "Second"]);
    assert_eq!(backups(&h).len(), 2);
    // The newest backup is the vault file as saved.
    let newest = h.vault_file().parent().unwrap().join("backups").join(&backups(&h)[0]);
    assert_eq!(std::fs::read(newest).unwrap(), h.vault_bytes());

    // Listing, creating and deleting need no password; stdin is refused.
    assert_eq!(code(&h.run(&[PW], &["backup", "list"])), 2);
    let made = h.cmd(&["backup", "create", "--json"]).output().unwrap();
    assert_eq!(code(&made), 0, "{}", text(&made.stderr));
    let name: serde_json::Value = serde_json::from_slice(&made.stdout).unwrap();
    let name = name["name"].as_str().unwrap().to_owned();
    assert_eq!(backups(&h).len(), 3);
    assert_eq!(
        h.cmd(&["backup", "delete", &name]).output().unwrap().status.code(),
        Some(0)
    );
    let gone = h.cmd(&["backup", "delete", &name]).output().unwrap();
    assert_eq!(code(&gone), 5, "{}", text(&gone.stderr));
    assert_eq!(backups(&h).len(), 2);
}

#[test]
fn a_restore_asks_first_keeps_the_password_and_saves_the_vault_it_replaces() {
    let (h, _) = seeded();
    let first = backups(&h)[0].clone();
    h.json(&[PW], &["add", "note", "--title", "Second"]);
    h.json(&[PW, "changed password"], &["change-password"]);
    let before = h.vault_bytes();

    // Scripts must say --yes; refused before anything is read or unlocked.
    let out = h.run(&["changed password"], &["backup", "restore", &first]);
    assert_eq!(code(&out), 2, "{}", text(&out.stderr));
    let out = h.run(&["changed password"], &["backup", "restore", "no-such.pbv", "--yes"]);
    assert_eq!(code(&out), 5, "{}", text(&out.stderr));
    assert_eq!(h.vault_bytes(), before);

    let j = h.json(&["changed password"], &["backup", "restore", &first, "--yes"]);
    assert_eq!(j["status"], "restored");
    let v = &j["vaults"][0];
    assert!(
        v["vault"].is_string() && v["seen"].as_u64() > v["after"].as_u64(),
        "{j}"
    );
    let saved = j["previous_saved_as"].as_str().unwrap().to_owned();
    assert_eq!(titles(&h, "changed password"), ["First"]);
    assert_eq!(code(&h.run(&[PW], &["list"])), 3, "the old password stays retired");

    h.json(&["changed password"], &["backup", "restore", &saved, "--yes"]);
    assert_eq!(titles(&h, "changed password"), ["First", "Second"]);
}

#[test]
fn another_device_reports_the_restore_as_a_rollback_until_reset() {
    let (h, sk) = seeded();
    let first = backups(&h)[0].clone();
    h.json(&[PW], &["add", "note", "--title", "Second"]);
    let b = h.other_device();
    let keep = tempfile::tempdir().unwrap();
    let sk_file = keep.path().join("sk");
    std::fs::write(&sk_file, &sk).unwrap();
    let skf = sk_file.to_str().unwrap();
    assert_eq!(code(&b.run(&[PW], &["list", "--secret-key-file", skf])), 0);

    h.json(&[PW], &["backup", "restore", &first, "--yes"]);
    let out = b.run(&[PW], &["list"]);
    assert_eq!(code(&out), 4, "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("passback device reset"),
        "{}",
        text(&out.stderr)
    );

    assert_eq!(code(&b.run(&[PW], &["device", "reset"])), 2, "--yes needed in scripts");
    assert_eq!(code(&b.run(&["nope"], &["device", "reset", "--yes"])), 3);
    let j = b.json(&[PW], &["device", "reset", "--yes"]);
    assert_eq!(j["status"], "reset");
    assert_eq!(titles(&b, PW), ["First"]);
}

#[test]
fn the_secret_key_and_emergency_kit_need_the_password_and_are_never_overwritten() {
    let (h, sk) = seeded();
    assert_eq!(code(&h.run(&["nope"], &["secret-key", "show"])), 3);
    let out = h.run(&[PW], &["secret-key", "show"]);
    assert_eq!(code(&out), 0);
    assert_eq!(text(&out.stdout).trim(), sk);

    let kit = h.dir.path().join("data").join("kit.txt");
    let k = kit.to_str().unwrap();
    let j = h.json(&[PW], &["emergency-kit", "--out", k]);
    assert_eq!(j["written"].as_str(), Some(k));
    let body = std::fs::read_to_string(&kit).unwrap();
    assert!(body.contains(&sk) && body.contains("Account ID") && body.contains("Key file:         not used"));
    assert!(passback_harden::fs::is_owner_only(&kit).unwrap());
    let again = h.run(&[PW], &["emergency-kit", "--out", k]);
    assert_eq!(code(&again), 2, "{}", text(&again.stderr));
    assert_eq!(std::fs::read_to_string(&kit).unwrap(), body);

    let out = h.run(&[PW], &["emergency-kit", "--out", "-"]);
    assert_eq!(code(&out), 0);
    assert!(text(&out.stdout).contains(&sk));

    // A vault without a Secret Key says so.
    let plain = Home::new();
    plain.init(&["--no-secret-key"]);
    assert!(plain.json(&[PW], &["secret-key", "show"])["secret_key"].is_null());
}

#[test]
fn the_kdf_is_shown_without_unlocking_and_only_raised() {
    let (h, _) = seeded();
    let show = |h: &Home| -> serde_json::Value {
        let out = h.cmd(&["kdf", "show", "--json"]).output().unwrap();
        assert_eq!(code(&out), 0, "{}", text(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let j = show(&h);
    assert_eq!(
        (j["m_mib"].as_u64(), j["t"].as_u64(), j["p"].as_u64()),
        (Some(64), Some(2), Some(1))
    );
    assert_eq!(j["below_default"], true);

    let before = h.vault_bytes();
    let current = [
        "kdf",
        "upgrade",
        "--memory-mib",
        "64",
        "--iterations",
        "2",
        "--parallelism",
        "1",
    ];
    assert_eq!(h.json(&[PW], &current)["status"], "unchanged");
    let bad = h.run(&[PW], &["kdf", "upgrade", "--memory-mib", "8"]);
    assert_eq!(code(&bad), 2, "{}", text(&bad.stderr));
    assert_eq!(h.vault_bytes(), before);

    let j = h.json(
        &[PW],
        &[
            "kdf",
            "upgrade",
            "--memory-mib",
            "64",
            "--iterations",
            "3",
            "--parallelism",
            "1",
        ],
    );
    assert_eq!(j["status"], "changed");
    assert_eq!(show(&h)["t"].as_u64(), Some(3));
    assert_eq!(titles(&h, PW), ["First"], "same password, new parameters");
    let down = h.run(
        &[PW],
        &[
            "kdf",
            "upgrade",
            "--memory-mib",
            "64",
            "--iterations",
            "2",
            "--parallelism",
            "1",
        ],
    );
    assert_eq!(code(&down), 2, "never lowered: {}", text(&down.stderr));
}

#[test]
fn shell_needs_a_terminal() {
    let (h, _) = seeded();
    let out = h.run(&[PW], &["shell"]);
    assert_eq!(code(&out), 2, "{}", text(&out.stderr));
    let out = h.cmd(&["shell"]).write_stdin("list\n").output().unwrap();
    assert_eq!(code(&out), 2, "{}", text(&out.stderr));
}

/// A `passback.portable` file next to the binary keeps the vault and device state in
/// `data/` beside it, and `security` says rollback protection is weaker there.
#[test]
fn portable_mode_keeps_everything_next_to_the_binary() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join(if cfg!(windows) { "passback.exe" } else { "passback" });
    std::fs::copy(assert_cmd::cargo::cargo_bin("passback"), &exe).unwrap();
    std::fs::write(dir.path().join("passback.portable"), b"").unwrap();
    let home = tempfile::tempdir().unwrap();
    let run = |args: &[&str], stdin: &str| {
        let mut c = assert_cmd::Command::new(&exe);
        c.args(args)
            .current_dir(home.path())
            .env_clear()
            .env("HOME", home.path())
            .env("APPDATA", home.path())
            .env("LOCALAPPDATA", home.path())
            .timeout(std::time::Duration::from_secs(60));
        if let Ok(root) = std::env::var("SystemRoot") {
            c.env("SystemRoot", root);
        }
        c.write_stdin(stdin).output().unwrap()
    };
    let init = run(
        &[
            "init",
            "--password-stdin",
            "--kdf-memory-mib",
            "64",
            "--kdf-iterations",
            "2",
            "--kdf-parallelism",
            "1",
        ],
        "pw\n",
    );
    assert_eq!(code(&init), 0, "{}", text(&init.stderr));
    assert!(dir.path().join("data").join("vault.pbv").is_file());
    assert!(dir.path().join("data").join("device").join("device.json").is_file());
    assert_eq!(
        std::fs::read_dir(home.path()).unwrap().count(),
        0,
        "nothing in the home dir"
    );
    let add = run(&["add", "note", "--title", "N", "--password-stdin"], "pw\n");
    assert_eq!(code(&add), 0, "{}", text(&add.stderr));
    assert!(dir.path().join("data").join("backups").is_dir());

    let sec = run(&["security", "--json"], "");
    let j: serde_json::Value = serde_json::from_slice(&sec.stdout).unwrap();
    assert_eq!(j["portable"], true);
    let human = run(&["security"], "");
    assert!(text(&human.stdout).contains("rollback protection is weaker"));
}

/// The kit is meant to be displayed: a vault file name holding terminal controls is
/// written escaped. And `--json` can't be combined with the kit on stdout.
#[cfg(unix)]
#[test]
fn the_emergency_kit_escapes_the_vault_path_and_refuses_json_on_stdout() {
    let h = Home::new();
    let file = h.dir.path().join("data").join("v\u{1b}]52;c;eA==\u{7}.pbv");
    let run = |args: &[&str], stdin: &str| {
        let mut c = assert_cmd::Command::cargo_bin("passback").unwrap();
        c.args(args)
            .arg("--vault")
            .arg(&file)
            .arg("--password-stdin")
            .current_dir(h.dir.path())
            .env_clear()
            .env("HOME", h.dir.path())
            .env("XDG_STATE_HOME", h.dir.path().join("state"))
            .timeout(std::time::Duration::from_secs(60));
        c.write_stdin(stdin).output().unwrap()
    };
    let init = run(
        &[
            "init",
            "--kdf-memory-mib",
            "64",
            "--kdf-iterations",
            "2",
            "--kdf-parallelism",
            "1",
        ],
        &format!("{PW}\n"),
    );
    assert_eq!(code(&init), 0, "{}", text(&init.stderr));
    let kit = run(&["emergency-kit", "--out", "-"], &format!("{PW}\n"));
    assert_eq!(code(&kit), 0, "{}", text(&kit.stderr));
    let shown = text(&kit.stdout);
    assert!(!shown.contains('\u{1b}') && !shown.contains('\u{7}'), "{shown:?}");
    assert!(shown.contains("v\\u{1b}]52;c;eA==\\u{7}.pbv"), "{shown:?}");
    // Refused before the unlock: a wrong password changes nothing.
    let both = run(&["emergency-kit", "--out", "-", "--json"], "wrong\n");
    assert_eq!(code(&both), 2, "{}", text(&both.stderr));
    assert!(both.stdout.is_empty());
}

/// The password change is saved before the backups are gone through: if that part
/// fails, the command still says the password changed (exit 0) and why the backups
/// weren't updated, instead of an error that hides the change.
#[test]
fn a_backup_failure_after_a_password_change_never_hides_the_change() {
    let (h, _) = seeded();
    let dir = h.vault_file().parent().unwrap().join("backups");
    std::fs::remove_dir_all(&dir).unwrap();
    passback_harden::fs::write_new_private(&dir, b"not a folder").unwrap();
    let out = h.run(&[PW, "another new password"], &["change-password", "--json"]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["status"], "changed");
    assert!(j["backups_error"].is_string(), "{j}");
    assert!(
        text(&out.stderr).contains("the change is saved"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(code(&h.run(&["another new password"], &["list"])), 0);
}

/// The device-state file under `h` (holds `device_id`).
#[cfg(debug_assertions)]
fn device_file(h: &Home) -> std::path::PathBuf {
    fn find(p: &std::path::Path) -> Option<std::path::PathBuf> {
        for e in std::fs::read_dir(p).ok()? {
            let path = e.ok()?.path();
            if path.is_dir() {
                if let Some(f) = find(&path) {
                    return Some(f);
                }
            } else if std::fs::read_to_string(&path).is_ok_and(|t| t.contains("\"device_id\"")) {
                return Some(path);
            }
        }
        None
    }
    find(h.dir.path()).expect("device state")
}

/// `device bind` (software backend: debug builds only; the Secure Enclave itself is
/// tested in `passback-vault`). What breaks without it: the bound Secret Key is
/// still readable in device state, or device state copied to another machine
/// still opens the vault, or the emergency kit doesn't get back in.
#[cfg(debug_assertions)]
#[test]
fn device_bind_seals_the_secret_key_and_a_copy_elsewhere_needs_the_kit() {
    let h = Home::new();
    let sk = h.init(&[]);
    let run = |lines: &[&str], args: &[&str]| {
        let mut input = lines.join("\n");
        input.push('\n');
        h.cmd(args)
            .arg("--password-stdin")
            .env("PASSBACK_TEST_QUICK", "software")
            .write_stdin(input)
            .output()
            .unwrap()
    };
    let st = run(&[PW], &["device", "status", "--json"]);
    assert!(text(&st.stdout).contains("\"bound\": false"), "{}", text(&st.stderr));
    assert_eq!(code(&run(&[PW], &["device", "bind"])), 0);
    let st = run(&[PW], &["device", "status", "--json"]);
    assert!(text(&st.stdout).contains("\"bound\": true"), "{}", text(&st.stdout));
    let file = device_file(&h);
    let stored = std::fs::read_to_string(&file).unwrap();
    assert!(!stored.contains(&sk), "the Secret Key is still in the clear");
    assert_eq!(
        code(&run(&[PW], &["list"])),
        0,
        "a bound key still opens the vault here"
    );

    // Copied to another machine: its binding key doesn't open there.
    let blob_at = stored.find("\"blob\": \"").unwrap() + 9;
    let mut copied = stored.clone();
    let c = if &copied[blob_at..blob_at + 1] == "0" { "1" } else { "0" };
    copied.replace_range(blob_at..blob_at + 1, c);
    std::fs::write(&file, &copied).unwrap();
    let out = run(&[PW], &["list"]);
    assert_eq!(code(&out), 3, "no Secret Key there: {}", text(&out.stderr));
    let kit_dir = tempfile::tempdir().unwrap();
    let kit = kit_dir.path().join("sk.txt");
    std::fs::write(&kit, format!("{sk}\n")).unwrap();
    let with_kit = |args: &[&str]| {
        run(
            &[PW],
            &[args, &["--secret-key-file", kit.to_str().unwrap()][..]].concat(),
        )
    };
    let out = with_kit(&["list"]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert_eq!(code(&run(&[PW], &["list"])), 0, "this device knows the key again");
    let st = run(&[PW], &["device", "status", "--json"]);
    assert!(text(&st.stdout).contains("\"bound\": false"), "{}", text(&st.stdout));
}

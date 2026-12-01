//! Contract tests for the vault commands: JSON keys scripts and agents rely on,
//! exit codes, secrets only on explicit request, and nothing written on failure.

mod common;

use common::{Home, PW, code, text};

const CANARY: &str = "PB-CANARY-cli-secret-7f3a";

fn add_login(h: &Home) -> String {
    let j = h.json(
        &[PW, CANARY],
        &[
            "add",
            "login",
            "--title",
            "GitHub",
            "--field",
            "username=rez",
            "--secret",
            "password",
            "--url",
            "https://github.com",
        ],
    );
    j["id"].as_str().unwrap().to_owned()
}

#[test]
fn init_json_contract_and_a_second_init_is_refused() {
    let h = Home::new();
    let j = h.json(
        &[PW],
        &[
            "init",
            "--kdf-memory-mib",
            "64",
            "--kdf-iterations",
            "2",
            "--kdf-parallelism",
            "1",
        ],
    );
    assert!(j["secret_key"].as_str().unwrap().starts_with("PB1-"));
    for k in ["account_id", "vault_id"] {
        assert_eq!(j[k].as_str().unwrap().len(), 32, "{k}");
    }
    // Reported at its real location (symlinks such as macOS /var -> /private/var resolved).
    let real = std::fs::canonicalize(h.vault_file()).unwrap();
    assert_eq!(j["vault_file"].as_str().unwrap(), real.display().to_string());

    let before = h.vault_bytes();
    let out = h.run(&[PW], &["init"]);
    assert_eq!(code(&out), 1);
    assert!(text(&out.stderr).contains("already exists"));
    assert_eq!(h.vault_bytes(), before);
}

#[test]
fn secrets_appear_only_with_reveal_or_field() {
    let h = Home::new();
    h.init(&[]);
    let id = add_login(&h);

    let hidden = [
        h.run(&[PW], &["get", "GitHub"]),
        h.run(&[PW], &["get", "GitHub", "--json"]),
        h.run(&[PW], &["list", "--json"]),
        h.run(&[PW], &["list"]),
        h.run(&[PW], &["history", "GitHub", "--json"]),
        h.run(&[PW], &["get", "nope"]),
    ];
    for (out, want) in hidden.iter().zip([0, 0, 0, 0, 0, 5]) {
        assert_eq!(code(out), want, "{}", text(&out.stderr));
        assert!(!text(&out.stdout).contains(CANARY) && !text(&out.stderr).contains(CANARY));
    }
    let j: serde_json::Value = serde_json::from_slice(&hidden[1].stdout).unwrap();
    let pw = &j["fields"].as_array().unwrap()[1];
    assert_eq!((pw["concealed"].as_bool(), pw["value"].is_null()), (Some(true), true));

    let shown = h.json(&[PW], &["get", &id[..8], "--reveal"]);
    assert_eq!(shown["fields"][1]["value"], CANARY);
    let raw = h.run(&[PW], &["get", "GitHub", "--field", "password"]);
    assert_eq!(
        text(&raw.stdout),
        format!("{CANARY}\n"),
        "--field prints only the value"
    );
}

#[test]
fn secret_values_on_the_command_line_are_refused() {
    let h = Home::new();
    h.init(&[]);
    let id = add_login(&h);
    let pw_field = h.json(&[PW], &["get", &id])["fields"][1]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let by_id = format!("{pw_field}=PB-CANARY-argv");
    let before = h.vault_bytes();
    // Refused after unlocking: a secret field addressed by its id, or a field that is
    // secret by the type's template though its label looks harmless.
    for args in [
        &["edit", &id, "--field", &by_id][..],
        &["add", "card", "--title", "C", "--field", "number=PB-CANARY-argv"],
        &["add", "login", "--title", "X", "--field", "PB-CANARY-argv"],
    ] {
        let out = h.run(&[PW], args);
        assert_eq!(code(&out), 2, "{args:?}");
        assert!(
            !text(&out.stderr).contains("PB-CANARY-argv"),
            "the value is never echoed"
        );
    }
    for args in [
        &["add", "login", "--title", "X", "--field", "password=PB-CANARY-argv"][..],
        &["add", "login", "--title", "X", "--field", "API key=PB-CANARY-argv"],
        &["edit", &id, "--field", "pin=PB-CANARY-argv"],
    ] {
        // Wrong password: a refusal must happen before the unlock, not after it.
        let out = h.run(&["wrong"], args);
        assert_eq!(code(&out), 2, "{args:?}");
        assert!(text(&out.stderr).contains("--secret"));
        assert!(
            !text(&out.stderr).contains("PB-CANARY-argv"),
            "the value is never echoed"
        );
    }
    assert_eq!(h.vault_bytes(), before);
}

#[test]
fn exit_codes_distinguish_auth_integrity_not_found_and_usage() {
    let h = Home::new();
    assert_eq!(code(&h.run(&[PW], &["list"])), 5, "no vault yet");
    h.init(&[]);
    add_login(&h);
    let before = h.vault_bytes();

    assert_eq!(code(&h.run(&["wrong"], &["list"])), 3);
    assert_eq!(code(&h.run(&[PW], &["get", "nope"])), 5);
    assert_eq!(code(&h.run(&[PW], &["history", "GitHub", "--restore", "9"])), 5);
    assert_eq!(code(&h.run(&[PW], &["add", "spaceship", "--title", "X"])), 2);
    assert_eq!(code(&h.run(&[PW], &["add", "login"])), 2, "missing --title");
    // `--secret` with no stdin line for its value: usage error, nothing written.
    assert_eq!(
        code(&h.run(&[PW], &["add", "login", "--title", "Y", "--secret", "password"])),
        2
    );
    assert_eq!(code(&h.run(&[PW], &["purge", "GitHub"])), 1, "not in the trash");
    assert_eq!(h.vault_bytes(), before, "failed commands write nothing");

    // A modified file (here: its signature) is an integrity failure, not a wrong password.
    let mut bad = before.clone();
    *bad.last_mut().unwrap() ^= 1;
    std::fs::write(h.vault_file(), &bad).unwrap();
    let out = h.run(&[PW], &["list"]);
    assert_eq!(code(&out), 4, "{}", text(&out.stderr));
}

#[test]
fn ambiguous_titles_list_the_candidates_and_exit_1() {
    let h = Home::new();
    h.init(&[]);
    let a = h.json(&[PW], &["add", "note", "--title", "Same"])["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let b = h.json(&[PW], &["add", "note", "--title", "same"])["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let out = h.run(&[PW], &["get", "same"]);
    assert_eq!(code(&out), 1);
    let err = text(&out.stderr);
    assert!(err.contains(&a) && err.contains(&b), "{err}");
}

#[test]
fn list_get_and_history_json_contracts() {
    let h = Home::new();
    h.init(&[]);
    let id = add_login(&h);
    h.json(&[PW], &["edit", "GitHub", "--tag", "dev", "--folder", "Work/Dev"]);

    let list = h.json(&[PW], &["list"]);
    let e = &list.as_array().unwrap()[0];
    assert_eq!(e["id"], id.as_str());
    assert_eq!(e["type"], "login");
    assert_eq!(e["username"], "rez");
    assert_eq!(e["url"], "https://github.com");
    assert_eq!(e["folder"], "Work/Dev");
    assert_eq!(e["tags"], serde_json::json!(["dev"]));
    assert_eq!((e["trashed"].as_bool(), e["version"].as_u64()), (Some(false), Some(2)));

    let g = h.json(&[PW], &["get", &id]);
    for k in ["vault", "notes", "expires", "created", "updated", "urls", "fields"] {
        assert!(g.get(k).is_some(), "get --json lacks {k}");
    }
    let f = &g["fields"][0];
    assert_eq!(
        (f["label"].as_str(), f["kind"].as_str()),
        (Some("username"), Some("text"))
    );
    // Field ids are stable handles: `--field <id>` must reach the same field.
    let fid = f["id"].as_str().unwrap();
    let raw = h.run(&[PW], &["get", &id, "--field", fid]);
    assert_eq!(text(&raw.stdout), "rez\n");

    let hist = h.json(&[PW], &["history", &id]);
    let versions: Vec<u64> = hist
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["version"].as_u64().unwrap())
        .collect();
    assert_eq!(versions, [1, 2]);
    assert_eq!(hist[0]["device"].as_str().unwrap().len(), 32);
    assert_eq!(hist[0]["deleted"], false);
}

#[test]
fn notes_are_read_from_stdin_and_hidden_unless_revealed() {
    let h = Home::new();
    h.init(&[]);
    h.json(
        &[PW, "PB-CANARY-note line 1", "line 2"],
        &["add", "note", "--title", "N", "--notes-file", "-"],
    );
    let get = h.run(&[PW], &["get", "N"]);
    assert_eq!(code(&get), 0);
    assert!(!text(&get.stdout).contains("PB-CANARY"));
    let j = h.json(&[PW], &["get", "N"]);
    assert_eq!((j["notes"].is_null(), j["has_notes"].as_bool()), (true, Some(true)));
    assert_eq!(
        h.json(&[PW], &["get", "N", "--reveal"])["notes"],
        "PB-CANARY-note line 1\nline 2\n"
    );
    let raw = h.run(&[PW], &["get", "N", "--field", "notes"]);
    assert_eq!(text(&raw.stdout), "PB-CANARY-note line 1\nline 2\n");
}

#[test]
fn an_empty_stdin_line_is_an_explicit_empty_secret() {
    let h = Home::new();
    h.init(&[]);
    add_login(&h);
    h.json(&[PW, ""], &["edit", "GitHub", "--secret", "password"]);
    let raw = h.run(&[PW], &["get", "GitHub", "--field", "password"]);
    assert_eq!((code(&raw), text(&raw.stdout)), (0, "\n".to_owned()));
}

#[test]
fn invalid_item_input_is_a_usage_error_and_writes_nothing() {
    let h = Home::new();
    h.init(&[]);
    add_login(&h);
    let before = h.vault_bytes();
    for args in [
        &["add", "login", "--title", ""][..],
        &["add", "login", "--title", "T", "--expires", "2030-13-01"],
        &["add", "login", "--title", "T", "--folder", "a//b"],
        &["edit", "GitHub", "--title", " "],
    ] {
        let out = h.run(&[PW], args);
        assert_eq!(code(&out), 2, "{args:?}: {}", text(&out.stderr));
    }
    assert_eq!(h.vault_bytes(), before);
}

#[test]
fn unsetting_a_secret_field_does_not_let_argv_replace_it() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW, "orig"], &["add", "note", "--title", "N", "--secret", "recovery"]);
    let before = h.vault_bytes();
    let out = h.run(
        &[PW],
        &[
            "edit",
            "N",
            "--unset",
            "recovery",
            "--field",
            "recovery=PB-CANARY-unset",
        ],
    );
    assert_eq!(code(&out), 2);
    assert!(!text(&out.stderr).contains("PB-CANARY"));
    assert_eq!(h.vault_bytes(), before);
}

/// A script must never see exit 0 when its data could not be written.
#[cfg(target_os = "linux")]
#[test]
fn a_failed_write_is_an_error() {
    let h = Home::new();
    h.init(&[]);
    add_login(&h);
    // JSON and plain-text output both go through the same fallible writer.
    for args in [
        &["get", "GitHub", "--field", "password", "--json", "--password-stdin"][..],
        &["get", "GitHub", "--field", "password", "--password-stdin"],
        &["list", "--password-stdin"],
    ] {
        failed_write(&h, args);
    }
}

#[cfg(target_os = "linux")]
fn failed_write(h: &Home, args: &[&str]) {
    let mut c = h.std_cmd(args);
    c.stdin(std::process::Stdio::piped())
        .stdout(std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap())
        .stderr(std::process::Stdio::piped());
    struct KillOnDrop(std::process::Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = KillOnDrop(c.spawn().unwrap());
    use std::io::{Read, Write};
    child
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PW}\n").as_bytes())
        .unwrap();
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(st) = child.0.try_wait().unwrap() {
            break st;
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(60), "the command hung");
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let mut err = Vec::new();
    child.0.stderr.take().unwrap().read_to_end(&mut err).unwrap();
    let out = std::process::Output {
        status,
        stdout: vec![],
        stderr: err,
    };
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("cannot write output"));
}

#[test]
fn stdin_has_a_fixed_order_and_extra_or_missing_lines_are_refused() {
    let h = Home::new();
    let sk = h.init(&[]);
    add_login(&h);
    let before = h.vault_bytes();
    // The reported bug: a Secret Key line before the secret on a device that already
    // knows the key used to be stored as the password. Now it is refused, unwritten.
    for (lines, args) in [
        (
            &[PW, &sk, "mysecret"][..],
            &["add", "login", "--title", "T", "--secret", "password"][..],
        ),
        (&[PW, "extra"], &["list"]),
        (&[PW, "a", "b"], &["edit", "GitHub", "--secret", "password"]),
        (&[PW], &["edit", "GitHub", "--secret", "password"]),
        (&[PW, "x"], &["history", "GitHub", "--restore", "1"]),
    ] {
        let out = h.run(lines, args);
        assert_eq!(code(&out), 2, "{args:?}: {}", text(&out.stderr));
        assert!(!text(&out.stderr).contains("mysecret"));
    }
    let empty = h.cmd(&["list", "--password-stdin"]).write_stdin("").output().unwrap();
    assert_eq!(code(&empty), 2, "no password line at all");
    assert_eq!(h.vault_bytes(), before, "refused input writes nothing");

    let raw = h.run(&[PW], &["get", "GitHub", "--field", "password"]);
    assert_eq!(code(&raw), 0);
}

#[test]
fn notes_from_stdin_are_kept_byte_for_byte() {
    let h = Home::new();
    h.init(&[]);
    let notes = "line 1\r\nline 2\n\n";
    let out = h
        .cmd(&[
            "add",
            "note",
            "--title",
            "N",
            "--notes-file",
            "-",
            "--secret",
            "pin",
            "--password-stdin",
        ])
        .write_stdin(format!("{PW}\n1234\n{notes}"))
        .output()
        .unwrap();
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    let j = h.json(&[PW], &["get", "N", "--reveal"]);
    assert_eq!(j["notes"], notes);
    assert_eq!(h.json(&[PW], &["get", "N", "--field", "pin"])["value"], "1234");
}

#[test]
fn a_secret_key_file_for_a_vault_without_one_is_refused() {
    let h = Home::new();
    let sk = Home::new().init(&[]);
    h.init(&["--no-secret-key"]);
    let f = h.vault_file().with_file_name("sk.txt");
    {
        use std::io::Write;
        passback_harden::fs::create_file_private(&f)
            .unwrap()
            .write_all(sk.as_bytes())
            .unwrap();
    }
    let out = h.run(&[PW], &["list", "--secret-key-file", f.to_str().unwrap()]);
    assert_eq!(code(&out), 2, "{}", text(&out.stderr));
    let out = h.run(&[PW], &["init", "--secret-key-file", f.to_str().unwrap()]);
    assert_eq!(code(&out), 2);
    std::fs::remove_file(f).unwrap();
}

#[test]
fn raw_stdin_edge_cases_give_exact_values() {
    let h = Home::new();
    h.init(&[]);
    let add = |stdin: String, secrets: &[&str]| {
        let mut args = vec!["add", "login", "--title", "T", "--password-stdin", "--json"];
        for s in secrets {
            args.extend(["--secret", s]);
        }
        let out = h.cmd(&args).write_stdin(stdin).output().unwrap();
        assert_eq!(code(&out), 0, "{}", text(&out.stderr));
        let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        j["id"].as_str().unwrap().to_owned()
    };
    let value = |id: &str, label: &str| h.json(&[PW], &["get", id, "--field", label])["value"].clone();

    // CRLF line ends (Windows) are not part of the values; a last line needs no newline.
    let id = add(format!("{PW}\r\nfirst\r\nlast"), &["a", "b"]);
    assert_eq!((value(&id, "a"), value(&id, "b")), ("first".into(), "last".into()));
    // Several empty lines are several explicit empty values.
    let id = add(format!("{PW}\n\n\n"), &["a", "b"]);
    assert_eq!((value(&id, "a"), value(&id, "b")), ("".into(), "".into()));
    // A lone CR inside a value is kept; only the one before the newline is a line end.
    let id = add(format!("{PW}\nx\ry\r\n"), &["a"]);
    assert_eq!(value(&id, "a"), "x\ry");
    // A CR at the very end, with no newline after it, belongs to the value.
    let id = add(format!("{PW}\nsecret\r"), &["a"]);
    assert_eq!(value(&id, "a"), "secret\r");
}

/// This platform's device-state file and where earlier versions kept it.
fn device_files(h: &Home) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let r = h.dir.path();
    let (new, old_root, old) = if cfg!(windows) {
        let base = r.join("localappdata");
        (
            base.join("Passback Device"),
            base.join("Passback"),
            base.join("Passback").join("Device"),
        )
    } else if cfg!(target_os = "macos") {
        let base = r.join("Library").join("Application Support");
        (
            base.join("Passback Device"),
            base.join("Passback"),
            base.join("Passback").join("Device"),
        )
    } else {
        let base = r.join("state");
        (
            base.join("passback-device"),
            base.join("passback"),
            base.join("passback").join("device"),
        )
    };
    (new.join("device.json"), old.join("device.json"), old_root)
}

#[test]
fn device_state_of_an_earlier_version_is_moved_and_still_protects_against_rollback() {
    let h = Home::new();
    h.init(&[]);
    let old_copy = h.vault_bytes();
    h.json(&[PW], &["add", "note", "--title", "N"]);
    let (new, old, old_root) = device_files(&h);
    // As an earlier version left it: device state only at the old location.
    std::fs::create_dir_all(old.parent().unwrap()).unwrap();
    std::fs::rename(&new, &old).unwrap();

    let out = h.run(&[PW], &["list"]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    let err = text(&out.stderr);
    assert!(err.contains("moved device state"), "{err}");
    assert!(!err.contains("first time"), "checkpoints were lost: {err}");
    assert!(!std::fs::read_to_string(&old).unwrap().contains("device_id"));

    // The moved checkpoint still refuses the older copy of the vault.
    std::fs::write(h.vault_file(), &old_copy).unwrap();
    assert_eq!(code(&h.run(&[PW], &["list"])), 4);
    std::fs::remove_dir_all(old_root).unwrap();
}

/// The new device-state directory is a symlink into the vault's directory: the
/// locations are refused before the move, which must write nothing anywhere.
#[cfg(unix)]
#[test]
fn device_state_is_not_moved_into_a_location_that_is_refused() {
    let h = Home::new();
    h.init(&[]);
    let (new, old, old_root) = device_files(&h);
    std::fs::create_dir_all(old.parent().unwrap()).unwrap();
    std::fs::rename(&new, &old).unwrap();
    let before = std::fs::read(&old).unwrap();
    let new_dir = new.parent().unwrap();
    std::fs::remove_dir_all(new_dir).unwrap();
    let vault_dir = h.vault_file().parent().unwrap();
    std::os::unix::fs::symlink(vault_dir, new_dir).unwrap();

    let out = h.run(&[PW], &["list"]);
    assert_ne!(code(&out), 0, "{}", text(&out.stdout));
    assert!(
        !text(&out.stderr).contains("moved device state"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(std::fs::read(&old).unwrap(), before, "the old device state was changed");
    assert!(
        !vault_dir.join("device.json").exists(),
        "device state was written next to the vault"
    );
    std::fs::remove_file(new_dir).unwrap();
    std::fs::remove_dir_all(old_root).unwrap();
}

#[test]
fn device_state_at_both_locations_that_cannot_be_merged_is_refused() {
    let h = Home::new();
    h.init(&[]);
    let (new, old, old_root) = device_files(&h);
    // Another install's state at the old location (a different device id).
    let other = Home::new();
    other.init(&[]);
    let (other_new, _, _) = device_files(&other);
    std::fs::create_dir_all(old.parent().unwrap()).unwrap();
    std::fs::copy(&other_new, &old).unwrap();
    let (before_old, before_new) = (std::fs::read(&old).unwrap(), std::fs::read(&new).unwrap());

    let out = h.run(&[PW], &["list"]);
    assert_eq!(code(&out), 1);
    assert!(
        text(&out.stderr).contains("can't be merged safely"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(std::fs::read(&old).unwrap(), before_old);
    assert_eq!(std::fs::read(&new).unwrap(), before_new);
    std::fs::remove_dir_all(old_root).unwrap();
}

#[test]
fn stored_terminal_control_sequences_are_shown_escaped_but_extracted_exactly() {
    let h = Home::new();
    h.init(&[]);
    // OSC 52 (set clipboard), cursor movement and a bidi override.
    let user = "me\u{1b}]52;c;ZXZpbA==\u{7}\u{1b}[2A\u{202e}x";
    let url = "https://a.example/\u{1b}[31m";
    let notes = "line 1\n\tline 2\u{1b}[H\n";
    let out = h
        .cmd(&[
            "add",
            "login",
            "--title",
            "T",
            "--field",
            &format!("username={user}"),
            "--url",
            url,
            "--notes-file",
            "-",
            "--password-stdin",
        ])
        .write_stdin(format!("{PW}\n{notes}"))
        .output()
        .unwrap();
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));

    for args in [&["list"][..], &["get", "T", "--reveal"][..]] {
        let out = h.run(&[PW], args);
        assert_eq!(code(&out), 0, "{}", text(&out.stderr));
        let shown = text(&out.stdout);
        assert!(
            !shown.contains('\u{1b}') && !shown.contains('\u{7}') && !shown.contains('\u{202e}'),
            "{args:?}: {shown:?}"
        );
        assert!(shown.contains("me\\u{1b}]52;c;ZXZpbA==\\u{7}"), "{args:?}: {shown:?}");
    }
    let shown = text(&h.run(&[PW], &["get", "T", "--reveal"]).stdout);
    assert!(
        shown.contains("line 1\n\tline 2\\u{1b}[H"),
        "notes keep newlines and tabs: {shown:?}"
    );
    // Explicit extraction and JSON are exact.
    let raw = h.run(&[PW], &["get", "T", "--field", "username"]);
    assert_eq!(text(&raw.stdout), format!("{user}\n"));
    assert_eq!(h.json(&[PW], &["get", "T", "--field", "username"])["value"], user);
}

#[test]
fn purge_reports_the_deletion_version() {
    let h = Home::new();
    h.init(&[]);
    let id = h.json(&[PW], &["add", "note", "--title", "P"])["id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.json(&[PW], &["rm", &id]);
    let j = h.json(&[PW], &["purge", &id]);
    assert_eq!((j["status"].as_str(), j["version"].as_u64()), (Some("purged"), Some(3)));
    // A purged item is gone from every command; the erasure itself is checked
    // byte for byte in the format and vault tests.
    assert_eq!(code(&h.run(&[PW], &["get", &id])), 5);
}

#[test]
fn item_types_from_newer_versions_and_quoted_titles_in_errors_are_escaped() {
    let h = Home::new();
    h.init(&[]);
    // An item of a type this version doesn't know, written directly (as a newer
    // version would), with a terminal control sequence in the type.
    let mut v = open_directly(&h);
    let vault = v.default_vault().unwrap();
    let json = "{\"v\":1,\"type\":\"x\\u001b]52;c;ZXZpbA==\\u0007\",\"title\":\"Odd\",\"created\":1,\"updated\":1}";
    v.put(&vault, &[5u8; 16], json.as_bytes(), 2).unwrap();
    drop(v);

    for args in [&["list"][..], &["get", "Odd"][..]] {
        let out = h.run(&[PW], args);
        assert_eq!(code(&out), 0, "{}", text(&out.stderr));
        let shown = text(&out.stdout);
        assert!(
            !shown.contains('\u{1b}') && !shown.contains('\u{7}'),
            "{args:?}: {shown:?}"
        );
        assert!(shown.contains("x\\u{1b}]52;c;ZXZpbA==\\u{7}"), "{args:?}: {shown:?}");
    }

    // Titles allow bidi controls; an ambiguity error quoting them shows them escaped.
    for t in ["a\u{202e}b", "A\u{202e}B"] {
        h.json(&[PW], &["add", "note", "--title", t]);
    }
    let out = h.run(&[PW], &["get", "a\u{202e}b"]);
    assert_eq!(code(&out), 1, "{}", text(&out.stderr));
    let err = text(&out.stderr);
    assert!(!err.contains('\u{202e}'), "{err:?}");
    assert!(err.contains("a\\u{202e}b") && err.contains("A\\u{202e}B"), "{err:?}");
}

/// The CLI's vault, opened through the library (to write what the CLI can't).
fn open_directly(h: &Home) -> passback_vault::Vault {
    use passback_vault::{
        Unlock, Vault,
        paths::{Env, Paths},
    };
    let r = h.dir.path();
    let env = Env {
        home: Some(r.to_path_buf()),
        xdg_data: Some(r.join("data-root")),
        xdg_state: Some(r.join("state")),
        appdata: Some(r.join("appdata")),
        local_appdata: Some(r.join("localappdata")),
        ..Env::default()
    };
    let paths = Paths::resolve(Some(h.vault_file()), &env).unwrap();
    let unlock = Unlock {
        password: PW,
        key_file: None,
        secret_key: None,
    };
    Vault::open(paths, unlock).unwrap().0
}

#[test]
fn a_template_secret_stored_as_plain_text_is_still_refused_on_the_command_line() {
    let h = Home::new();
    h.init(&[]);
    let mut v = open_directly(&h);
    let vault = v.default_vault().unwrap();
    let json = br#"{"v":1,"type":"card","title":"Card","created":1,"updated":1,
        "fields":[{"id":"f1","label":"number","kind":"text","value":"4111"},
                  {"id":"f2","label":"note","kind":"text","value":"x"}]}"#;
    v.put(&vault, &[6u8; 16], json, 2).unwrap();
    drop(v);
    let before = h.vault_bytes();
    for target in ["number", "NUMBER", "f1"] {
        let out = h.run(&[PW], &["edit", "Card", "--field", &format!("{target}=PB-CANARY-card")]);
        assert_eq!(code(&out), 2, "{target}: {}", text(&out.stderr));
        assert!(!text(&out.stderr).contains("PB-CANARY"), "the value was echoed");
    }
    assert_eq!(h.vault_bytes(), before, "nothing was written");
    // A plain field of the same item still takes --field.
    assert_eq!(code(&h.run(&[PW], &["edit", "Card", "--field", "note=y"])), 0);
    // And output masks it by the same rule, unless asked.
    let out = h.run(&[PW], &["get", "Card"]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert!(!text(&out.stdout).contains("4111"), "{}", text(&out.stdout));
    let j = h.json(&[PW], &["get", "Card"]);
    let number = j["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["label"] == "number")
        .unwrap();
    assert!(number["value"].is_null() && number["concealed"] == true, "{j}");
    let j = h.json(&[PW], &["get", "Card", "--reveal"]);
    assert!(j["fields"].as_array().unwrap().iter().any(|f| f["value"] == "4111"));
    assert_eq!(
        text(&h.run(&[PW], &["get", "Card", "--field", "number"]).stdout).trim(),
        "4111"
    );
}

#[test]
fn control_characters_in_secret_labels_are_refused_before_any_prompt() {
    let h = Home::new();
    h.init(&[]);
    let out = h
        .cmd(&[
            "add",
            "login",
            "--title",
            "T",
            "--secret",
            "a\u{1b}]52;c;eA==\u{7}",
            "--password-stdin",
        ])
        .write_stdin(format!("{PW}\nv\n"))
        .output()
        .unwrap();
    assert_eq!(code(&out), 2, "{}", text(&out.stderr));
    assert!(!text(&out.stderr).contains('\u{1b}'));
}

#[cfg(unix)]
#[test]
fn a_vault_path_with_control_characters_is_shown_escaped() {
    let h = Home::new();
    let file = h.dir.path().join("data").join("v\u{1b}[31m.pbv");
    let child = std::process::Command::new(assert_cmd::cargo::cargo_bin("passback"))
        .args([
            "init",
            "--kdf-memory-mib",
            "64",
            "--kdf-iterations",
            "2",
            "--kdf-parallelism",
            "1",
            "--password-stdin",
            "--vault",
        ])
        .arg(&file)
        .current_dir(h.dir.path())
        .env_clear()
        .env("HOME", h.dir.path())
        .env("XDG_STATE_HOME", h.dir.path().join("state"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let out = output_bounded(child, format!("{PW}\n").as_bytes());
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    let shown = text(&out.stdout);
    assert!(
        !shown.contains('\u{1b}') && shown.contains("v\\u{1b}[31m.pbv"),
        "{shown:?}"
    );
}

/// Kills and reaps a child on every exit path, a failed assertion included.
struct Reaped(std::process::Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Write `input` to `child`'s stdin, wait at most 60 s, and collect its output (it
/// must be small: the pipes are read after exit). Guarded from the start, so the
/// child is killed and reaped on a hang or any error.
#[cfg(unix)] // used by Unix-only tests
fn output_bounded(child: std::process::Child, input: &[u8]) -> std::process::Output {
    use std::io::{Read, Write};
    let mut g = Reaped(child);
    g.0.stdin.take().unwrap().write_all(input).unwrap();
    let status = wait_child(&mut g.0);
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    g.0.stdout.take().unwrap().read_to_end(&mut stdout).unwrap();
    g.0.stderr.take().unwrap().read_to_end(&mut stderr).unwrap();
    std::process::Output { status, stdout, stderr }
}

fn wait_child(c: &mut std::process::Child) -> std::process::ExitStatus {
    let start = std::time::Instant::now();
    loop {
        if let Some(st) = c.try_wait().unwrap() {
            return st;
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(60), "the command hung");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Wait for `child` at most 60 s; a hang fails the test (the child is killed and
/// reaped on every path, including a failed assertion).
fn wait_bounded(child: std::process::Child) -> std::process::ExitStatus {
    let mut g = Reaped(child);
    wait_child(&mut g.0)
}

#[test]
fn a_closed_stderr_never_turns_an_error_into_a_panic() {
    let h = Home::new();
    h.init(&[]);
    // Usage error (no password on stdin) with stderr's reader already gone.
    let mut c = h.std_cmd(&["list", "--password-stdin"]);
    c.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    let mut child = c.spawn().unwrap();
    drop(child.stderr.take());
    let status = wait_bounded(child);
    assert_eq!(status.code(), Some(2), "{status:?}");
}

#[test]
fn a_closed_stdout_is_exit_1_for_every_command() {
    let h = Home::new();
    for args in [&["version"][..], &["selftest"][..]] {
        let mut c = h.std_cmd(args);
        c.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        let mut child = c.spawn().unwrap();
        drop(child.stdout.take());
        assert_eq!(wait_bounded(child).code(), Some(1), "{args:?}");
    }
}

/// Inputs one byte over their limit are refused (exit 2) before the vault is
/// touched.
#[test]
fn inputs_over_their_size_limit_are_refused_and_change_nothing() {
    let h = Home::new();
    h.init(&[]);
    let before = h.vault_bytes();
    let inputs = tempfile::tempdir().unwrap();
    let big = |n: usize, name: &str| {
        let p = inputs.path().join(name);
        std::fs::write(&p, vec![b'a'; n]).unwrap();
        p
    };
    let key = big((1 << 20) + 1, "key-file");
    let sk = big(4097, "sk-file");
    for args in [
        vec!["list", "--key-file", key.to_str().unwrap()],
        vec!["list", "--secret-key-file", sk.to_str().unwrap()],
    ] {
        let out = h.run(&[PW], &args);
        assert_eq!(code(&out), 2, "{args:?}: {}", text(&out.stderr));
    }
    // stdin: password, then notes making the whole stream one byte over 1 MiB.
    let notes = "n".repeat((1 << 20) + 1 - (PW.len() + 1));
    let out = h
        .cmd(&["add", "note", "--title", "N", "--notes-file", "-", "--password-stdin"])
        .write_stdin(format!("{PW}\n{notes}"))
        .output()
        .unwrap();
    assert_eq!(code(&out), 2, "{}", text(&out.stderr));
    assert_eq!(h.vault_bytes(), before, "nothing was written");
}

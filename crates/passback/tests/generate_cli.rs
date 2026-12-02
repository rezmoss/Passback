//! Contract tests for generate, strength and totp: JSON keys, exit codes, values only
//! on explicit request, the generator history kept out of item commands, and HOTP
//! counters saved before a code is shown.

mod common;

use common::{Home, PW, code, text};

/// RFC 4226/6238 test key "12345678901234567890", base32.
const RFC_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

#[test]
fn generate_works_without_a_vault_and_writes_nothing() {
    let h = Home::new();
    let out = h.cmd(&["generate"]).output().unwrap();
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    let pw = text(&out.stdout);
    assert_eq!(pw.trim_end_matches('\n').chars().count(), 20);
    assert_eq!(pw.lines().count(), 1, "only the value on stdout");

    let j: serde_json::Value = serde_json::from_slice(
        &h.cmd(&["generate", "--json", "--length", "32", "--no-symbols"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(j["type"], "password");
    assert_eq!(j["saved"], false);
    assert_eq!(j["value"].as_str().unwrap().len(), 32);
    // 32 characters from 62 with at least one of each of 3 classes: just under 32 * log2(62).
    let bits = j["entropy_bits"].as_f64().unwrap();
    assert!(bits > 189.0 && bits < 32.0 * 62f64.log2(), "{bits}");

    let out = h
        .cmd(&["generate", "passphrase", "--words", "4", "--separator", " "])
        .output()
        .unwrap();
    assert_eq!(text(&out.stdout).split_whitespace().count(), 4);
    let out = h
        .cmd(&["generate", "username", "--random", "--length", "9"])
        .output()
        .unwrap();
    assert_eq!(text(&out.stdout).trim_end().len(), 9);
    assert!(!h.vault_file().exists());
}

#[test]
fn impossible_generator_settings_are_usage_errors() {
    let h = Home::new();
    for args in [
        &["generate", "--length", "3"][..],
        &["generate", "--min-digits", "30"],
        &["generate", "--no-digits", "--min-digits", "2"],
        &["generate", "--charset", "ab", "--no-lower"],
        &["generate", "--charset", "aaa"],
        &["generate", "passphrase", "--words", "2"],
        &["generate", "username", "--length", "8"],
        &["generate", "--password-stdin"],
        &["generate", "passphrase", "--password-stdin"],
    ] {
        let out = h.cmd(args).output().unwrap();
        assert_eq!(code(&out), 2, "{args:?}: {}", text(&out.stderr));
        assert!(out.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn saved_values_are_hidden_unless_revealed() {
    let h = Home::new();
    h.init(&[]);
    let pw = h.json(&[PW], &["generate", "--save"]);
    assert_eq!(pw["saved"], true);
    let pw = pw["value"].as_str().unwrap().to_owned();
    let user = h.json(&[PW], &["generate", "username", "--save"])["value"]
        .as_str()
        .unwrap()
        .to_owned();

    let hist = h.json(&[PW], &["generate", "history"]);
    let list = hist.as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["type"], "username");
    assert!(list.iter().all(|e| e["value"].is_null() && e["time_ms"].is_u64()));
    let human = h.run(&[PW], &["generate", "history"]);
    assert!(!text(&human.stdout).contains(&pw) && !text(&human.stdout).contains(&user));
    let shown = h.json(&[PW], &["generate", "history", "--reveal"]);
    assert_eq!(shown[0]["value"], user.as_str());
    assert_eq!(shown[1]["value"], pw.as_str());
    // Wrong password: exit 3, nothing saved, nothing printed.
    let before = h.vault_bytes();
    let out = h.run(&["wrong"], &["generate", "--save"]);
    assert_eq!(code(&out), 3);
    assert!(out.stdout.is_empty());
    assert_eq!(h.vault_bytes(), before);
}

#[test]
fn the_history_item_never_reaches_item_commands_and_can_be_cleared() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW], &["generate", "--save"]);
    h.json(&[PW], &["generate", "passphrase", "--save"]);
    // The history item is internal: not listed, found, edited or removed.
    assert_eq!(h.json(&[PW], &["list"]).as_array().unwrap().len(), 0);
    assert_eq!(h.json(&[PW], &["list", "--archived"]).as_array().unwrap().len(), 0);
    for args in [
        &["get", "Generator history"][..],
        &["rm", "generator history"],
        &["edit", "Generator history", "--title", "x"],
    ] {
        let out = h.run(&[PW], args);
        assert_eq!(code(&out), 5, "{args:?}");
    }

    assert_eq!(h.json(&[PW], &["generate", "clear-history"])["erased"], 2);
    assert_eq!(h.json(&[PW], &["generate", "history"]).as_array().unwrap().len(), 0);
}

#[test]
fn add_and_edit_generate_fill_a_secret_field_and_remember_it() {
    let h = Home::new();
    h.init(&[]);
    let out = h.run(&[PW], &["add", "login", "--title", "Site", "--generate", "--json"]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    let get = h.json(&[PW], &["get", "Site", "--field", "password"]);
    let pw = get["value"].as_str().unwrap().to_owned();
    assert_eq!(pw.chars().count(), 20);
    assert_eq!(get["kind"], "secret");
    assert!(!text(&out.stdout).contains(&pw) && !text(&out.stderr).contains(&pw));
    assert_eq!(
        h.json(&[PW], &["generate", "history", "--reveal"])[0]["value"],
        pw.as_str()
    );

    // A named field on another type; an existing concealed kind is kept.
    h.json(&[PW], &["add", "card", "--title", "Card", "--generate=pin"]);
    assert_eq!(h.json(&[PW], &["get", "Card", "--field", "pin"])["kind"], "secret");
    h.json(&[PW], &["edit", "Site", "--generate"]);
    let new = h.json(&[PW], &["get", "Site", "--field", "password"])["value"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(new, pw);
    assert_eq!(h.json(&[PW], &["generate", "history"]).as_array().unwrap().len(), 3);

    // Generating and also giving a value is refused before unlocking.
    let before = h.vault_bytes();
    for args in [
        &["add", "login", "--title", "X", "--generate", "--secret", "Password"][..],
        &["add", "login", "--title", "X", "--generate=note", "--field", "note=x"],
    ] {
        let out = h.run(&[PW, "v"], args);
        assert_eq!(code(&out), 2, "{args:?}: {}", text(&out.stderr));
    }
    assert_eq!(h.vault_bytes(), before);
}

#[test]
fn hotp_counters_are_saved_before_each_code() {
    let h = Home::new();
    h.init(&[]);
    let hotp = format!("otpauth://hotp/Ex:me?secret={RFC_B32}&counter=0&issuer=Ex");
    h.json(&[PW, &hotp], &["add", "login", "--title", "H", "--totp"]);
    // RFC 4226 appendix D, counts 0, 1, 2: each call advances the stored counter.
    for (i, want) in ["755224", "287082", "359152"].iter().enumerate() {
        let j = h.json(&[PW], &["totp", "H"]);
        assert_eq!((j["code"].as_str(), j["type"].as_str()), (Some(*want), Some("hotp")));
        assert_eq!(j["counter"], i);
        assert!(j["remaining"].is_null());
    }
    let seed = h.json(&[PW], &["get", "H", "--field", "one-time password"]);
    assert_eq!(seed["kind"], "totp");
    assert!(seed["value"].as_str().unwrap().contains("&counter=3&"));
    // Masked like any secret unless asked for.
    let shown = h.json(&[PW], &["get", "H"]);
    assert!(shown["fields"][0]["value"].is_null() && shown["fields"][0]["concealed"] == true);
    // Restoring the first version, or typing the original seed in again, must not
    // bring back a counter already used: the next code is count 3's.
    let out = h.run(&[PW], &["history", "H", "--restore", "1"]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert_eq!(h.json(&[PW], &["totp", "H"])["code"], "969429");
    h.json(&[PW, &hotp], &["edit", "H", "--totp"]);
    assert_eq!(h.json(&[PW], &["totp", "H"])["code"], "338314");
}

#[test]
fn one_hotp_seed_in_two_fields_never_repeats_a_code() {
    let h = Home::new();
    h.init(&[]);
    let hotp = format!("otpauth://hotp/Ex:me?secret={RFC_B32}&counter=0&issuer=Ex");
    h.json(
        &[PW, &hotp, &hotp],
        &["add", "login", "--title", "H", "--secret", "backup", "--totp"],
    );
    // Alternating between the two copies walks one counter: RFC 4226 counts 0..3.
    for (field, want) in [
        ("one-time password", "755224"),
        ("backup", "287082"),
        ("backup", "359152"),
        ("one-time password", "969429"),
    ] {
        assert_eq!(h.json(&[PW], &["totp", "H", "--field", field])["code"], want, "{field}");
    }
    for field in ["one-time password", "backup"] {
        let seed = h.json(&[PW], &["get", "H", "--field", field]);
        assert!(seed["value"].as_str().unwrap().contains("&counter=4&"), "{field}");
    }
}

#[test]
fn one_hotp_seed_in_two_items_shares_one_counter_even_after_removal() {
    let h = Home::new();
    h.init(&[]);
    let hotp = format!("otpauth://hotp/Ex:me?secret={RFC_B32}&counter=0&issuer=Ex");
    for title in ["A", "B"] {
        h.json(&[PW, &hotp], &["add", "login", "--title", title, "--totp"]);
    }
    for (title, want) in [("A", "755224"), ("B", "287082"), ("A", "359152")] {
        assert_eq!(h.json(&[PW], &["totp", title])["code"], want, "{title}");
    }
    // The seed removed from both items still counts: a third copy continues at 3.
    for title in ["A", "B"] {
        h.json(&[PW], &["edit", title, "--unset", "one-time password"]);
    }
    h.json(&[PW, &hotp], &["add", "login", "--title", "C", "--totp"]);
    assert_eq!(h.json(&[PW], &["totp", "C"])["code"], "969429");
}

#[test]
fn purging_the_item_that_used_a_shared_hotp_seed_keeps_the_counter() {
    let h = Home::new();
    h.init(&[]);
    let hotp = format!("otpauth://hotp/Ex:me?secret={RFC_B32}&counter=0&issuer=Ex");
    for title in ["A", "B"] {
        h.json(&[PW, &hotp], &["add", "login", "--title", title, "--totp"]);
    }
    assert_eq!(h.json(&[PW], &["totp", "A"])["code"], "755224");
    h.json(&[PW], &["rm", "A"]);
    h.json(&[PW], &["purge", "A"]);
    assert_eq!(h.json(&[PW], &["totp", "B"])["code"], "287082");
    // A copy added later starts past every code already shown.
    h.json(&[PW, &hotp], &["add", "login", "--title", "C", "--totp"]);
    h.json(&[PW], &["rm", "B"]);
    h.json(&[PW], &["purge", "B"]);
    assert_eq!(h.json(&[PW], &["totp", "C"])["code"], "359152");
}

#[test]
fn a_seed_kept_only_in_history_survives_purging_the_item_that_used_it() {
    let h = Home::new();
    h.init(&[]);
    let hotp = format!("otpauth://hotp/Ex:me?secret={RFC_B32}&counter=0&issuer=Ex");
    for title in ["A", "B"] {
        h.json(&[PW, &hotp], &["add", "login", "--title", title, "--totp"]);
    }
    h.json(&[PW], &["edit", "B", "--unset", "one-time password"]);
    assert_eq!(h.json(&[PW], &["totp", "A"])["code"], "755224");
    h.json(&[PW], &["rm", "A"]);
    h.json(&[PW], &["purge", "A"]);
    let out = h.run(&[PW], &["history", "B", "--restore", "1"]);
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    assert_eq!(h.json(&[PW], &["totp", "B"])["code"], "287082");
    // The record of used counters is internal: never listed.
    let list = h.json(&[PW], &["list"]);
    assert_eq!(list.as_array().map(Vec::len), Some(1), "{list}");
    // Once no copy of the seed is left anywhere, nothing about it is kept (so a seed
    // typed in again starts at its own counter).
    h.json(&[PW], &["rm", "B"]);
    h.json(&[PW], &["purge", "B"]);
    h.json(&[PW, &hotp], &["add", "login", "--title", "C", "--totp"]);
    assert_eq!(h.json(&[PW], &["totp", "C"])["code"], "755224");
}

#[test]
fn an_exhausted_hotp_counter_fails_without_a_code_or_a_write() {
    let h = Home::new();
    h.init(&[]);
    let hotp = format!("otpauth://hotp/x?secret={RFC_B32}&counter={}", u64::MAX);
    h.json(&[PW, &hotp], &["add", "login", "--title", "H", "--totp"]);
    let before = h.vault_bytes();
    let out = h.run(&[PW], &["totp", "H"]);
    assert_eq!(code(&out), 1, "{}", text(&out.stderr));
    assert!(out.stdout.is_empty());
    assert!(text(&out.stderr).contains("maximum"));
    assert_eq!(h.vault_bytes(), before);
}

/// If the advanced counter can't be saved, no code is shown.
#[cfg(unix)]
#[test]
fn an_hotp_code_is_never_shown_when_the_counter_cant_be_saved() {
    use std::os::unix::fs::PermissionsExt;
    if is_root() {
        return; // root writes through the permission bits
    }
    let h = Home::new();
    h.init(&[]);
    let hotp = format!("otpauth://hotp/x?secret={RFC_B32}&counter=0");
    h.json(&[PW, &hotp], &["add", "login", "--title", "H", "--totp"]);
    let dir = h.vault_file().parent().unwrap().to_owned();
    let before = h.vault_bytes();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let out = h.run(&[PW], &["totp", "H"]);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_ne!(code(&out), 0);
    assert!(out.stdout.is_empty(), "{}", text(&out.stdout));
    assert!(!text(&out.stderr).contains("755224"));
    assert_eq!(h.vault_bytes(), before);
    // Once it can be saved, the first code is count 0's: none was used.
    assert_eq!(h.json(&[PW], &["totp", "H"])["code"], "755224");
}

#[cfg(unix)]
fn is_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| o.stdout.starts_with(b"0\n"))
}

#[test]
fn totp_codes_are_current_and_print_alone() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW, RFC_B32], &["add", "login", "--title", "T", "--totp"]);
    let otp = passback_vault::otp::Otp::parse(RFC_B32).unwrap();
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let before = now();
    let j = h.json(&[PW], &["totp", "T"]);
    let after = now();
    let c = j["code"].as_str().unwrap();
    assert!(
        c == otp.code(before).code.as_str() || c == otp.code(after).code.as_str(),
        "{c}"
    );
    assert_eq!((j["type"].as_str(), j["period"].as_u64()), (Some("totp"), Some(30)));
    assert!((1..=30).contains(&j["remaining"].as_u64().unwrap()));
    // Plain output is the code alone, so it pipes.
    let out = h.run(&[PW], &["totp", "T"]);
    assert_eq!(text(&out.stdout).trim_end().len(), 6);
}

#[test]
fn bad_seeds_and_missing_fields_fail_without_echoing_the_seed() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW], &["add", "login", "--title", "Plain"]);
    let before = h.vault_bytes();
    let seed = "otpauth://totp/x?secret=PBCANARYSEED&digits=12";
    let out = h.run(&[PW, seed], &["add", "login", "--title", "Bad", "--totp"]);
    assert_eq!(code(&out), 2);
    assert!(!text(&out.stderr).contains("PBCANARYSEED") && !text(&out.stdout).contains("PBCANARYSEED"));
    assert_eq!(h.vault_bytes(), before);

    let out = h.run(&[PW], &["totp", "Plain"]);
    assert_eq!(code(&out), 5, "{}", text(&out.stderr));
    assert!(out.stdout.is_empty());
}

#[test]
fn strength_reads_the_password_from_stdin_never_from_arguments() {
    let h = Home::new();
    let check = |pw: &str| {
        let out = h.run(&[pw], &["strength", "--json"]);
        assert_eq!(code(&out), 0, "{}", text(&out.stderr));
        assert!(!text(&out.stdout).contains(pw) && !text(&out.stderr).contains(pw));
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let weak = check("123456");
    assert_eq!((weak["score"].as_u64(), weak["weak"].as_bool()), (Some(0), Some(true)));
    assert!(weak["warning"].is_string() && weak["suggestions"].as_array().is_some_and(|s| !s.is_empty()));
    let strong = check("tFq8#vR2!mZ0wL9p-wobble");
    assert_eq!(
        (strong["score"].as_u64(), strong["weak"].as_bool()),
        (Some(4), Some(false))
    );
    for key in ["label", "guesses_log10", "crack_time_offline_slow"] {
        assert!(!strong[key].is_null(), "{key}");
    }
    let out = h.cmd(&["strength", "hunter2"]).output().unwrap();
    assert_eq!(code(&out), 2);
    assert!(!h.vault_file().exists());
}

#[test]
fn init_warns_about_a_weak_master_password_only() {
    let args = [
        "init",
        "--kdf-memory-mib",
        "64",
        "--kdf-iterations",
        "2",
        "--kdf-parallelism",
        "1",
    ];
    let weak = Home::new();
    let out = weak.run(&["password1"], &args);
    assert_eq!(code(&out), 0);
    assert!(
        text(&out.stderr).contains("master password is very weak"),
        "{}",
        text(&out.stderr)
    );
    // Full-width letters are the same password once normalized for unlocking.
    let wide = Home::new();
    let out = wide.run(
        &["\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff11}"],
        &args,
    );
    assert_eq!(code(&out), 0);
    assert!(
        text(&out.stderr).contains("master password is very weak"),
        "{}",
        text(&out.stderr)
    );
    let strong = Home::new();
    let out = strong.run(&["vivid-ostrich-tundra-pebble-42"], &args);
    assert_eq!(code(&out), 0);
    assert!(
        !text(&out.stderr).contains("master password is"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn stdin_order_is_password_then_secrets_then_seed_then_notes() {
    let h = Home::new();
    h.init(&[]);
    let args = [
        "add",
        "login",
        "--title",
        "S",
        "--secret",
        "pin",
        "--secret",
        "token",
        "--totp",
        "--notes-file",
        "-",
    ];
    let notes = "line one\r\nline two\n\nno newline at end";
    let stdin = format!("{PW}\r\n1234\r\ntok-value\n{RFC_B32}\n{notes}");
    let out = h
        .cmd(&[&args[..], &["--password-stdin"]].concat())
        .write_stdin(stdin)
        .output()
        .unwrap();
    assert_eq!(code(&out), 0, "{}", text(&out.stderr));
    let field = |name: &str| {
        h.json(&[PW], &["get", "S", "--field", name])["value"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(field("pin"), "1234");
    assert_eq!(field("token"), "tok-value");
    assert_eq!(field("one-time password"), RFC_B32);
    assert_eq!(field("notes"), notes);

    // A line missing (refused before opening) or the seed in the wrong place (not a
    // valid seed): exit 2, nothing written.
    let before = h.vault_bytes();
    for lines in [&[PW, "1234", "tok"][..], &[PW, RFC_B32, "1234", "tok"]] {
        let out = h.run(
            lines,
            &[
                "add", "login", "--title", "S2", "--secret", "pin", "--secret", "token", "--totp",
            ],
        );
        assert_eq!(code(&out), 2, "{lines:?}: {}", text(&out.stderr));
    }
    assert_eq!(h.vault_bytes(), before);
}

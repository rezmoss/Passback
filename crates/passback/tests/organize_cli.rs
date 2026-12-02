//! Contract tests for search, cross-references, vaults, folders, tags and templates:
//! JSON keys, exit codes, and secrets never searched or shown unasked.

mod common;

use common::{Home, PW, code, text};
use serde_json::Value;

fn titles(v: &Value) -> Vec<String> {
    let mut t: Vec<String> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["title"].as_str().unwrap().to_owned())
        .collect();
    t.sort();
    t
}

fn seed(h: &Home) {
    h.json(
        &[PW, "PB-CANARY-secret"],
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
            "--tag",
            "dev",
            "--folder",
            "Work/Dev",
            "--favorite",
        ],
    );
    h.json(
        &[PW],
        &[
            "add",
            "login",
            "--title",
            "GitLab",
            "--field",
            "username=ops",
            "--tag",
            "Dev",
            "--folder",
            "Work/Ops",
        ],
    );
    h.json(
        &[PW, "PB-CANARY-notes"],
        &[
            "add",
            "note",
            "--title",
            "Recipes",
            "--tag",
            "home",
            "--notes-file",
            "-",
            "--expires",
            "2001-01-01",
        ],
    );
    h.json(&[PW], &["add", "note", "--title", "Old", "--folder", "Work"]);
    h.json(&[PW], &["edit", "Old", "--archive"]);
}

#[test]
fn search_matches_terms_filters_and_negation_but_never_secrets() {
    let h = Home::new();
    h.init(&[]);
    seed(&h);
    let s = |q: &[&str]| titles(&h.json(&[PW], &[&["search"][..], q].concat()));
    assert_eq!(s(&["git"]), ["GitHub", "GitLab"]);
    assert_eq!(s(&["git -tag:dev"]), Vec::<String>::new());
    assert_eq!(s(&["git -folder:work/ops"]), ["GitHub"]);
    assert_eq!(s(&["recipes -type:login"]), ["Recipes"]);
    assert_eq!(s(&["recipes -type:note"]), Vec::<String>::new());
    assert_eq!(s(&["field:username=re"]), ["GitHub"]);
    assert_eq!(s(&["url:github.com"]), ["GitHub"]);
    assert_eq!(s(&["/^git(hub|xx)$/"]), ["GitHub"]);
    assert_eq!(s(&["is:favorite"]), ["GitHub"]);
    assert_eq!(s(&["is:expired"]), ["Recipes"]);
    assert_eq!(s(&["folder:work"]), ["GitHub", "GitLab"], "archived left out");
    assert_eq!(s(&["folder:work", "is:archived"]), ["Old"]);
    assert_eq!(s(&["\"Hub\""]), ["GitHub"]);
    // Secret values never match; notes only with --notes.
    for q in ["CANARY", "PB-CANARY-secret", "field:password", "/canary/"] {
        assert_eq!(s(&[q]), Vec::<String>::new(), "{q}");
    }
    assert_eq!(
        titles(&h.json(&[PW], &["search", "--notes", "canary-notes"])),
        ["Recipes"]
    );
    // JSON is the list contract; output never contains a secret.
    let out = h.run(&[PW], &["search", "git", "--json"]);
    assert_eq!(code(&out), 0);
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    for k in [
        "id", "title", "type", "folder", "tags", "favorite", "username", "url", "expires", "version",
    ] {
        assert!(j[0].get(k).is_some(), "search --json lacks {k}");
    }
    assert!(!text(&out.stdout).contains("CANARY"));
}

#[test]
fn a_malformed_search_is_a_usage_error_before_unlocking() {
    let h = Home::new();
    h.init(&[]);
    for q in ["\"open", "type:nope", "/(/", "is:nothing"] {
        // No password on stdin: the query is refused before any prompt or unlock.
        let out = h.cmd(&["search", q]).output().unwrap();
        assert_eq!(code(&out), 2, "{q}: {}", text(&out.stderr));
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn references_resolve_on_read_keep_secrecy_and_fail_closed() {
    let h = Home::new();
    h.init(&[]);
    seed(&h);
    h.json(
        &[PW],
        &[
            "add",
            "login",
            "--title",
            "Alias",
            "--ref",
            "password=GitHub:password",
            "--ref",
            "login=GitHub:username",
            "--ref",
            "home=GitHub:url",
        ],
    );
    // Masked like the secret it points to; plain values shown; list shows the username.
    let g = h.json(&[PW], &["get", "Alias"]);
    let field = |label: &str| {
        g["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["label"] == label)
            .unwrap()
            .clone()
    };
    assert_eq!(
        (
            field("password")["concealed"].as_bool(),
            field("password")["value"].is_null()
        ),
        (Some(true), true)
    );
    assert_eq!(field("login")["value"], "rez");
    assert_eq!(field("home")["value"], "https://github.com");
    assert!(!text(&h.run(&[PW], &["get", "Alias"]).stdout).contains("CANARY"));
    assert_eq!(
        h.json(&[PW], &["get", "Alias", "--reveal"])["fields"][0]["value"],
        "PB-CANARY-secret"
    );
    assert_eq!(
        h.json(&[PW], &["get", "Alias", "--field", "password"])["value"],
        "PB-CANARY-secret"
    );
    let raw = h.json(&[PW], &["get", "Alias", "--field", "password", "--raw"]);
    assert!(raw["value"].as_str().unwrap().starts_with("{REF:"));

    // The target changes: the reference follows.
    h.json(&[PW, "PB-CANARY-new"], &["edit", "GitHub", "--secret", "password"]);
    assert_eq!(
        h.json(&[PW], &["get", "Alias", "--field", "password"])["value"],
        "PB-CANARY-new"
    );

    // The target is purged: `get --field` fails (exit 1, nothing on stdout); `get`
    // shows the stored text with the reason.
    h.json(&[PW], &["rm", "GitHub"]);
    h.json(&[PW], &["purge", "GitHub"]);
    let out = h.run(&[PW], &["get", "Alias", "--field", "login"]);
    assert_eq!(code(&out), 1, "{}", text(&out.stderr));
    assert!(out.stdout.is_empty());
    assert!(text(&out.stderr).contains("no such item"));
    let g = h.json(&[PW], &["get", "Alias"]);
    assert_eq!(
        g["fields"][1]["ref_error"].as_str().map(|e| e.contains("no such item")),
        Some(true)
    );

    // A reference to something missing is refused when made.
    let out = h.run(&[PW], &["add", "login", "--title", "X", "--ref", "a=GitLab:nofield"]);
    assert_eq!(code(&out), 5, "{}", text(&out.stderr));
    for bad in ["a", "a=", "=GitLab:username", "a=GitLab"] {
        let out = h.cmd(&["add", "login", "--title", "X", "--ref", bad]).output().unwrap();
        assert_eq!(code(&out), 2, "{bad}");
    }
}

#[test]
fn vaults_are_named_listed_chosen_and_never_move_the_default() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW], &["add", "note", "--title", "Mine"]);
    let made = h.json(&[PW], &["vault", "create", "Work"]);
    assert_eq!(
        (made["name"].as_str(), made["status"].as_str()),
        (Some("Work"), Some("created"))
    );
    h.json(&[PW], &["vault", "create", "Family"]);
    // New items still go to the first vault; --in picks another.
    h.json(&[PW], &["add", "note", "--title", "Still mine"]);
    h.json(&[PW], &["add", "note", "--title", "Job", "--in", "work"]);
    let list = h.json(&[PW], &["vault", "list"]);
    let rows: Vec<(String, bool, u64)> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["name"].as_str().unwrap().into(),
                x["default"].as_bool().unwrap(),
                x["items"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("Personal".into(), true, 2),
            ("Family".into(), false, 0),
            ("Work".into(), false, 1)
        ]
    );
    assert_eq!(titles(&h.json(&[PW], &["list", "--in", "Work"])), ["Job"]);
    assert_eq!(
        titles(&h.json(&[PW], &["search", "vault:personal"])),
        ["Mine", "Still mine"]
    );

    h.json(&[PW], &["vault", "rename", "Work", "Office"]);
    h.json(&[PW], &["vault", "default", "office"]);
    h.json(&[PW], &["add", "note", "--title", "New"]);
    assert_eq!(titles(&h.json(&[PW], &["list", "--in", "Office"])), ["Job", "New"]);

    let out = h.run(&[PW], &["vault", "create", "family"]);
    assert_eq!(code(&out), 1, "a name in use: {}", text(&out.stderr));
    let out = h.run(&[PW], &["add", "note", "--title", "Y", "--in", "Nope"]);
    assert_eq!(code(&out), 5);
}

#[test]
fn folders_and_tags_are_counted_with_parents_and_without_case_duplicates() {
    let h = Home::new();
    h.init(&[]);
    seed(&h);
    let f = h.json(&[PW], &["folders"]);
    let rows: Vec<(String, u64)> = f
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["folder"].as_str().unwrap().into(), x["items"].as_u64().unwrap()))
        .collect();
    assert_eq!(
        rows,
        [("Work".into(), 3), ("Work/Dev".into(), 1), ("Work/Ops".into(), 1)]
    );
    let t = h.json(&[PW], &["tags"]);
    let rows: Vec<(String, u64)> = t
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["tag"].as_str().unwrap().into(), x["items"].as_u64().unwrap()))
        .collect();
    assert_eq!(rows, [("dev".into(), 2), ("home".into(), 1)]);
}

#[test]
fn templates_define_fields_for_new_items() {
    let h = Home::new();
    h.init(&[]);
    h.json(
        &[PW],
        &[
            "add",
            "template",
            "--title",
            "Router",
            "--template-field",
            "admin url:url",
            "--template-field",
            "admin password:secret",
            "--template-field",
            "model",
        ],
    );
    let made = h.json(
        &[PW, "PB-CANARY-router"],
        &[
            "add",
            "server",
            "--title",
            "Home",
            "--from-template",
            "Router",
            "--field",
            "model=X1",
            "--secret",
            "admin password",
        ],
    );
    let g = h.json(&[PW], &["get", made["id"].as_str().unwrap()]);
    let fields: Vec<(String, String, Value)> = g["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["label"].as_str().unwrap().into(),
                f["kind"].as_str().unwrap().into(),
                f["value"].clone(),
            )
        })
        .collect();
    assert_eq!(
        fields,
        [
            ("admin url".into(), "url".into(), Value::from("")),
            ("admin password".into(), "secret".into(), Value::Null),
            ("model".into(), "text".into(), Value::from("X1")),
        ]
    );
    assert_eq!(titles(&h.json(&[PW], &["search", "is:template"])), ["Router"]);

    // A template's secret field can't be given on the command line.
    let out = h.run(
        &[PW],
        &[
            "add",
            "server",
            "--title",
            "Bad",
            "--from-template",
            "Router",
            "--field",
            "admin password=x",
        ],
    );
    assert_eq!(code(&out), 2, "{}", text(&out.stderr));
    // Only templates take --template-field; only templates are templates.
    let out = h
        .cmd(&["add", "login", "--title", "L", "--template-field", "x"])
        .output()
        .unwrap();
    assert_eq!(code(&out), 2);
    let out = h
        .cmd(&["add", "template", "--title", "T", "--template-field", "x:reference"])
        .output()
        .unwrap();
    assert_eq!(code(&out), 2);
    let out = h.run(&[PW], &["add", "login", "--title", "L", "--from-template", "Home"]);
    assert_eq!(code(&out), 2, "{}", text(&out.stderr));
}

#[test]
fn fields_that_lead_to_secrets_are_never_set_from_arguments() {
    let h = Home::new();
    h.init(&[]);
    h.json(
        &[PW, "PB-CANARY-target"],
        &["add", "login", "--title", "T", "--secret", "token"],
    );
    h.json(
        &[PW],
        &[
            "add",
            "login",
            "--title",
            "Alias",
            "--ref",
            "user=T:token",
            "--ref",
            "broken=T:title",
        ],
    );
    let id = h.json(&[PW], &["get", "Alias"])["fields"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let before = h.vault_bytes();
    for args in [
        &["edit", "Alias", "--field", "user=PB-CANARY-new"][..],
        &["edit", "Alias", "--field", &format!("{id}=PB-CANARY-new")],
        &["edit", "Alias", "--unset", "user", "--field", "user=PB-CANARY-new"],
    ] {
        let o = h.run(&[PW], args);
        assert_eq!(code(&o), 2, "{args:?}: {}", text(&o.stderr));
        assert!(!text(&o.stderr).contains("PB-CANARY"));
    }
    assert_eq!(h.vault_bytes(), before);
    // A reference to something plain can be replaced; one that can't be resolved can't.
    h.json(&[PW], &["edit", "Alias", "--field", "broken=plain now"]);
    h.json(&[PW], &["add", "login", "--title", "Gone"]);
    h.json(&[PW], &["edit", "Alias", "--ref", "dangling=Gone:title"]);
    h.json(&[PW], &["rm", "Gone"]);
    h.json(&[PW], &["purge", "Gone"]);
    let o = h.run(&[PW], &["edit", "Alias", "--field", "dangling=x"]);
    assert_eq!(code(&o), 2, "{}", text(&o.stderr));
}

#[test]
fn redeclaring_a_template_field_never_reveals_its_value() {
    let h = Home::new();
    h.init(&[]);
    h.json(
        &[PW, "PB-CANARY-hint"],
        &["add", "template", "--title", "Tpl", "--secret", "hint"],
    );
    h.json(
        &[PW],
        &["edit", "Tpl", "--template-field", "hint", "--template-field", "extra"],
    );
    let g = h.json(&[PW], &["get", "Tpl"]);
    let hint = g["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["label"] == "hint")
        .unwrap()
        .clone();
    assert_eq!((hint["kind"].as_str(), hint["value"].is_null()), (Some("secret"), true));
    let o = h.run(&[PW], &["edit", "Tpl", "--template-field", "hint:text"]);
    assert_eq!(code(&o), 2, "{}", text(&o.stderr));
    assert!(!text(&h.run(&[PW], &["get", "Tpl"]).stdout).contains("CANARY"));
}

#[test]
fn text_around_a_secret_reference_is_never_searched_or_shown_even_once_unresolved() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW, "s3cret"], &["add", "login", "--title", "T", "--secret", "token"]);
    let tid = h.json(&[PW], &["get", "T"])["id"].as_str().unwrap().to_owned();
    let fid = h.json(&[PW], &["get", "T"])["fields"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // A composite plain field: visible prefix + a reference to the secret.
    h.json(
        &[PW],
        &[
            "add",
            "login",
            "--title",
            "A",
            "--field",
            &format!("note=PBprefix{{REF:{tid}:{fid}}}"),
        ],
    );
    for q in ["pbprefix", "/PBpre/", "field:note=pbprefix"] {
        assert!(h.json(&[PW], &["search", q]).as_array().unwrap().is_empty(), "{q}");
    }
    let shown = |h: &Home| h.json(&[PW], &["get", "A"])["fields"][0].clone();
    assert_eq!(
        (shown(&h)["concealed"].as_bool(), shown(&h)["value"].is_null()),
        (Some(true), true)
    );
    h.json(&[PW], &["rm", "T"]);
    h.json(&[PW], &["purge", "T"]);
    let f = shown(&h);
    assert_eq!(
        (f["concealed"].as_bool(), f["value"].is_null()),
        (Some(true), true),
        "{f}"
    );
    assert!(f["ref_error"].is_string());
    assert!(!text(&h.run(&[PW], &["get", "A"]).stdout).contains("PBprefix"));
    // --raw shows the stored text only when revealed: concealment doesn't change.
    let raw = h.json(&[PW], &["get", "A", "--raw"])["fields"][0].clone();
    assert_eq!(
        (raw["concealed"].as_bool(), raw["value"].is_null()),
        (Some(true), true),
        "{raw}"
    );
    let raw = h.json(&[PW], &["get", "A", "--raw", "--reveal"])["fields"][0].clone();
    assert!(raw["value"].as_str().unwrap().starts_with("PBprefix{REF:"));
}

#[test]
fn raw_output_keeps_the_secrecy_a_live_reference_gives() {
    let h = Home::new();
    h.init(&[]);
    h.json(&[PW, "s3cret"], &["add", "login", "--title", "T", "--secret", "token"]);
    let g = h.json(&[PW], &["get", "T"]);
    let (tid, fid) = (
        g["id"].as_str().unwrap().to_owned(),
        g["fields"][0]["id"].as_str().unwrap().to_owned(),
    );
    h.json(
        &[PW],
        &[
            "add",
            "login",
            "--title",
            "A",
            "--field",
            &format!("note=PBprefix{{REF:{tid}:{fid}}}"),
        ],
    );
    let raw = h.json(&[PW], &["get", "A", "--raw"])["fields"][0].clone();
    assert_eq!(
        (raw["concealed"].as_bool(), raw["value"].is_null()),
        (Some(true), true),
        "{raw}"
    );
    assert!(!text(&h.run(&[PW], &["get", "A", "--raw"]).stdout).contains("PBprefix"));
    // An attachment name that is too long is a usage error before unlocking.
    let files = tempfile::tempdir().unwrap();
    let p = files.path().join("a.txt");
    std::fs::write(&p, b"x").unwrap();
    let o = h
        .cmd(&["attach", "A", p.to_str().unwrap(), "--name", &"n".repeat(1025)])
        .output()
        .unwrap();
    assert_eq!(code(&o), 2, "{}", text(&o.stderr));
}

#[test]
fn invalid_vault_names_are_usage_errors_before_unlocking() {
    let h = Home::new();
    h.init(&[]);
    let before = h.vault_bytes();
    let long = "n".repeat(1025);
    for args in [
        &["vault", "create", ""][..],
        &["vault", "create", "  "],
        &["vault", "create", &long],
        &["vault", "create", "a\u{7}b"],
        &["vault", "rename", "Personal", ""],
    ] {
        // No password on stdin: refused before any prompt.
        let o = h.cmd(args).output().unwrap();
        assert_eq!(code(&o), 2, "{args:?}: {}", text(&o.stderr));
    }
    assert_eq!(h.vault_bytes(), before);
}

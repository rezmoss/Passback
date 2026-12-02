//! Cross-references and named vaults on a real vault file.

use passback_crypto::kdf::KdfParams;
use passback_vault::{
    Unlock, Vault, VaultError,
    item::{FieldKind, Item, ItemType},
    items::Entry,
    paths::Paths,
    refs::{self, MAX_DEPTH, MAX_REFS, MAX_RESOLVED},
};
use zeroize::Zeroizing;

fn setup() -> (tempfile::TempDir, Paths, Vault) {
    let d = tempfile::tempdir().unwrap();
    let paths = Paths::under(d.path(), false);
    let (v, _) = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
    (d, paths, v)
}

fn reopen(paths: &Paths, v: Vault) -> Vault {
    drop(v);
    let unlock = Unlock {
        password: "pw",
        key_file: None,
        secret_key: None,
    };
    Vault::open(paths.clone(), unlock).unwrap().0
}

fn add(v: &mut Vault, title: &str, fields: &[(&str, &str, FieldKind)]) -> Entry {
    let mut item = Item::new(ItemType::Login, title, 1);
    for (label, value, kind) in fields {
        item.push_field(label, Zeroizing::new((*value).into()), kind.clone(), Default::default())
            .unwrap();
    }
    let vault = v.default_vault().unwrap();
    v.add_item(&vault, item, 1).unwrap()
}

fn resolve(v: &Vault, e: &Entry, label: &str) -> passback_vault::Result<(String, bool)> {
    let e = v.by_id(&e.id).unwrap().unwrap();
    let f = e.item.field(label).unwrap();
    v.resolve(&e.id, &e.item, f).map(|r| (r.value.to_string(), r.secret))
}

fn reason(r: passback_vault::Result<(String, bool)>) -> &'static str {
    match r {
        Err(VaultError::Ref(e)) => e.reason,
        other => panic!("expected a reference error, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn references_resolve_in_text_and_carry_secrecy() {
    let (_d, _p, mut v) = setup();
    let t = add(
        &mut v,
        "Target",
        &[
            ("user", "rez", FieldKind::Text),
            ("pw", "PB-CANARY-ref", FieldKind::Secret),
        ],
    );
    let user = refs::reference(&t.id, &t.item.fields[0].id);
    let pw = refs::reference(&t.id, &t.item.fields[1].id);
    let a = add(
        &mut v,
        "A",
        &[
            (
                "plain",
                &format!("me={user}; title={}", refs::reference(&t.id, "title")),
                FieldKind::Text,
            ),
            ("pw", &pw, FieldKind::Reference),
            ("broken", "{REF:nothex:x} stays", FieldKind::Text),
        ],
    );
    assert_eq!(
        resolve(&v, &a, "plain").unwrap(),
        ("me=rez; title=Target".into(), false)
    );
    assert_eq!(resolve(&v, &a, "pw").unwrap(), ("PB-CANARY-ref".into(), true));
    assert_eq!(
        resolve(&v, &a, "broken").unwrap(),
        ("{REF:nothex:x} stays".into(), false)
    );
}

#[test]
fn chains_are_limited_and_cycles_missing_targets_and_floods_fail() {
    let (_d, _p, mut v) = setup();
    // A chain of MAX_DEPTH references resolves; one more fails.
    let mut prev = add(&mut v, "c0", &[("x", "end", FieldKind::Text)]);
    let mut chain = vec![];
    for i in 1..=MAX_DEPTH + 1 {
        let r = refs::reference(&prev.id, &prev.item.fields[0].id);
        prev = add(&mut v, &format!("c{i}"), &[("x", &r, FieldKind::Reference)]);
        chain.push(prev.clone());
    }
    assert_eq!(resolve(&v, &chain[MAX_DEPTH - 1], "x").unwrap().0, "end");
    assert_eq!(
        reason(resolve(&v, &chain[MAX_DEPTH], "x")),
        "references nest too deeply"
    );

    // A -> B -> A, and a field naming itself.
    let a = add(&mut v, "A", &[("x", "placeholder", FieldKind::Text)]);
    let b = add(
        &mut v,
        "B",
        &[("y", &refs::reference(&a.id, &a.item.fields[0].id), FieldKind::Reference)],
    );
    let mut item = a.item.clone();
    item.fields[0].value = Zeroizing::new(refs::reference(&b.id, &b.item.fields[0].id));
    v.update_item(&a, item, 2).unwrap();
    assert_eq!(reason(resolve(&v, &a, "x")), "references form a cycle");
    let a = v.by_id(&a.id).unwrap().unwrap();
    let mut item = a.item.clone();
    item.fields[0].value = Zeroizing::new(refs::reference(&a.id, &a.item.fields[0].id));
    v.update_item(&a, item, 3).unwrap();
    assert_eq!(reason(resolve(&v, &a, "x")), "references form a cycle");

    // Missing field, missing item (purged), too many references.
    let t = add(&mut v, "T", &[("v", "1", FieldKind::Text)]);
    let gone = add(&mut v, "Gone", &[("v", "secret-ish", FieldKind::Text)]);
    let m = add(
        &mut v,
        "M",
        &[
            ("field", &refs::reference(&t.id, "fnope"), FieldKind::Reference),
            (
                "item",
                &refs::reference(&gone.id, &gone.item.fields[0].id),
                FieldKind::Reference,
            ),
            (
                "flood",
                &refs::reference(&t.id, &t.item.fields[0].id).repeat(MAX_REFS + 1),
                FieldKind::Text,
            ),
            (
                "many",
                &refs::reference(&t.id, &t.item.fields[0].id).repeat(MAX_REFS),
                FieldKind::Text,
            ),
        ],
    );
    let gone = v.trash(&gone, 4).unwrap();
    v.purge(&gone, 5).unwrap();
    assert_eq!(reason(resolve(&v, &m, "field")), "no such field");
    assert_eq!(reason(resolve(&v, &m, "item")), "no such item");
    assert_eq!(reason(resolve(&v, &m, "flood")), "too many references");
    assert_eq!(resolve(&v, &m, "many").unwrap().0, "1".repeat(MAX_REFS));
    // Errors never name what doesn't exist (it could be any text, even a secret).
    let msg = VaultError::Ref(match resolve(&v, &m, "item") {
        Err(VaultError::Ref(e)) => e,
        _ => unreachable!(),
    })
    .to_string();
    assert_eq!(msg, "reference: no such item");
    assert!(!msg.contains(&hex::encode(gone.id)));
}

#[test]
fn reference_errors_never_echo_the_text_of_a_secret_value() {
    let (_d, _p, mut v) = setup();
    let t = add(&mut v, "T", &[("v", "1", FieldKind::Text)]);
    let secret_hex = "0123456789abcdef0123456789abcdef";
    let pin = format!("{{REF:{}:PB-CANARY-secret}}", hex::encode(t.id));
    let key = format!("{{REF:{secret_hex}:x}}");
    let a = add(
        &mut v,
        "A",
        &[("pin", &pin, FieldKind::Secret), ("key", &key, FieldKind::Secret)],
    );
    for (label, leak) in [("pin", "PB-CANARY"), ("key", secret_hex)] {
        let e = v.by_id(&a.id).unwrap().unwrap();
        let err = v
            .resolve(&a.id, &e.item, e.item.field(label).unwrap())
            .err()
            .unwrap()
            .to_string();
        assert!(!err.contains(leak), "{label}: {err}");
    }
}

#[test]
fn malformed_reference_floods_are_linear_and_resolved_values_are_bounded() {
    let (_d, _p, mut v) = setup();
    let t = add(&mut v, "T", &[("v", "x", FieldKind::Text)]);
    let r = refs::reference(&t.id, &t.item.fields[0].id);
    // 200 000 unclosed markers (1 MB): kept as text, quickly.
    let flood = "{REF:".repeat(200_000);
    let big = format!("{r}{}", "y".repeat(MAX_RESOLVED));
    let edge = format!("{r}{}", "y".repeat(MAX_RESOLVED - 1));
    let a = add(
        &mut v,
        "A",
        &[
            ("f", &flood, FieldKind::Text),
            ("big", &big, FieldKind::Text),
            ("edge", &edge, FieldKind::Text),
        ],
    );
    let start = std::time::Instant::now();
    assert_eq!(resolve(&v, &a, "f").unwrap().0, flood);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    // Literal text counts towards the limit too.
    assert_eq!(reason(resolve(&v, &a, "big")), "the resolved value is too long");
    assert_eq!(resolve(&v, &a, "edge").unwrap().0.len(), MAX_RESOLVED);
}

#[test]
fn named_vaults_keep_the_default_and_survive_reopening() {
    let (_d, paths, mut v) = setup();
    let first = v.default_vault().unwrap();
    // Whatever ids the new vaults get, the default stays put.
    let mut made = vec![];
    for name in ["Work", "Family", "Shared"] {
        made.push(v.create_named_vault(name, 10).unwrap());
    }
    let mut v = reopen(&paths, v);
    assert_eq!(v.default_vault().unwrap(), first);
    let names: Vec<(String, bool)> = v.vaults().unwrap().into_iter().map(|x| (x.name, x.default)).collect();
    assert_eq!(
        names,
        [
            ("Personal".into(), true),
            ("Family".into(), false),
            ("Shared".into(), false),
            ("Work".into(), false)
        ]
    );
    // Names are unique (ignoring case); lookups by name or id prefix.
    for clash in ["work", " PERSONAL ", "Family"] {
        assert!(
            matches!(v.create_named_vault(clash, 11), Err(VaultError::State(_))),
            "{clash}"
        );
    }
    assert!(matches!(
        v.rename_vault(&made[0], "family", 11),
        Err(VaultError::State(_))
    ));
    assert!(matches!(
        v.create_named_vault("bad\u{7}", 11),
        Err(VaultError::State(_))
    ));
    assert_eq!(v.vault_named("WORK").unwrap(), made[0]);
    assert_eq!(v.vault_named(&hex::encode(made[1])[..8]).unwrap(), made[1]);
    assert!(matches!(v.vault_named("nope"), Err(VaultError::NoSuchVault)));

    // Default moves, even with the clock set back; renames stick.
    v.set_default_vault(&made[2], 20).unwrap();
    v.rename_vault(&made[2], "Team", 21).unwrap();
    v.set_default_vault(&made[1], 1).unwrap();
    let v = reopen(&paths, v);
    assert_eq!(v.default_vault().unwrap(), made[1]);
    assert_eq!(v.vault_named("team").unwrap(), made[2]);
    // Vault metadata is never an item.
    assert!(v.items().unwrap().is_empty());
}

#[test]
fn an_unreadable_item_elsewhere_doesnt_block_deleting_an_empty_vault_and_marks_never_tie() {
    let (_d, _p, mut v) = setup();
    let first = v.default_vault().unwrap();
    let work = v.create_named_vault("Work", 2).unwrap();
    let other = v.create_named_vault("Other", 2).unwrap();
    // An item from a newer Passback in the default vault.
    v.put(&first, &[5; 16], br#"{"v":99,"type":"login","title":"new"}"#, 3)
        .unwrap();
    v.delete_vault(&work, 4).unwrap();
    // ...but one in the vault itself keeps it.
    v.put(&other, &[6; 16], br#"{"v":99,"type":"login","title":"new"}"#, 5)
        .unwrap();
    assert!(matches!(v.delete_vault(&other, 6), Err(VaultError::State(_))));

    // A mark at the end of the range can't be passed: refused, not a silent no-op.
    v.set_default_vault(&first, u64::MAX).unwrap();
    assert!(matches!(v.set_default_vault(&other, 7), Err(VaultError::State(_))));
    assert_eq!(v.default_vault().unwrap(), first);
}

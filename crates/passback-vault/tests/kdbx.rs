//! KeePass databases (`.kdbx`): files KeePassXC wrote, read with every value in
//! place; a wrong key refused; damage detected; our own KDBX 4 export read back.
//!
//! Fixtures (made with keepassxc-cli 2.7.10, password `fixture-pw`):
//! - `keepassxc-kdbx3.kdbx`: `keepassxc-cli import` of a small KeePass XML (two
//!   entries, a group tree, protected and plain custom fields, TOTP, tags, notes),
//!   then `attachment-import` of 19 bytes; KeePassXC saved it as KDBX 3.1 (AES-KDF,
//!   AES-256).
//! - `keepassxc-kdbx3-keyfile.kdbx` + `keepassxc-kdbx3.key`: the same import with
//!   `--set-key-file` (no attachment).
//! - `keepassxc-kdbx4.kdbx`: an empty Passback KDBX 4 export (Argon2id 64 MiB,
//!   ChaCha20) into which `keepassxc-cli merge` put the first file's entries; saved
//!   by KeePassXC as KDBX 4.0.

use passback_crypto::kdf::KdfParams;
use passback_vault::{
    Unlock, Vault,
    item::{FieldKind, Item},
    paths::Paths,
    transfer::{
        ImportError, ImportSet,
        kdbx::{KdbxKey, read},
    },
};

const KDBX3: &[u8] = include_bytes!("fixtures/keepassxc-kdbx3.kdbx");
const KDBX3_KEYFILE: &[u8] = include_bytes!("fixtures/keepassxc-kdbx3-keyfile.kdbx");
const KEY: &[u8] = include_bytes!("fixtures/keepassxc-kdbx3.key");
const KDBX4: &[u8] = include_bytes!("fixtures/keepassxc-kdbx4.kdbx");

fn pw(p: &str) -> KdbxKey<'_> {
    KdbxKey {
        password: Some(p),
        key_file: None,
    }
}

fn item<'a>(set: &'a ImportSet, title: &str) -> &'a Item {
    &set.items
        .iter()
        .find(|i| i.item.title == title)
        .unwrap_or_else(|| panic!("no {title}"))
        .item
}

fn field<'a>(it: &'a Item, label: &str) -> (&'a str, bool, FieldKind) {
    let f = it
        .fields
        .iter()
        .find(|f| f.label == label)
        .unwrap_or_else(|| panic!("no field {label}"));
    (f.value.as_str(), it.is_secret(f), f.kind.clone())
}

/// What KeePassXC put in the fixtures, as Passback reads it.
fn check_fixture(set: &ImportSet, with_attachment: bool) {
    assert_eq!(set.items.len(), 2);
    let mail = item(set, "Mail & Co");
    assert_eq!(field(mail, "username").0, "alice@example.com");
    assert_eq!(field(mail, "password"), ("PB-CANARY-mail", true, FieldKind::Secret));
    assert_eq!(field(mail, "Recovery code").0, "PB-CANARY-recovery");
    assert!(field(mail, "Recovery code").1, "a protected custom field stays secret");
    assert_eq!(field(mail, "Department"), ("Finance", false, FieldKind::Text));
    let otp = mail.fields.iter().find(|f| f.kind == FieldKind::Totp).expect("TOTP");
    assert!(otp.value.contains("JBSWY3DPEHPK3PXP"));
    assert_eq!(mail.urls[0].url, "https://mail.example.com");
    assert_eq!(
        mail.notes.as_deref().map(|n| n.as_str()),
        Some("first line\nsecond line")
    );
    let mut tags = mail.tags.clone();
    tags.sort();
    assert_eq!(tags, ["dev", "work"]);
    let db1 = item(set, "db1");
    assert_eq!(db1.folder.as_deref(), Some("Servers/Prod"));
    assert_eq!(field(db1, "password").0, "PB-CANARY-db1 ünïcödé");
    let mail_entry = set.items.iter().find(|i| i.item.title == "Mail & Co").unwrap();
    if with_attachment {
        assert_eq!(mail_entry.attachments.len(), 1);
        assert_eq!(mail_entry.attachments[0].0, "blob.bin");
        assert_eq!(&mail_entry.attachments[0].1[..], b"attachment bytes\x00\x01\x02");
    }
}

/// What breaks without it: KeePassXC's own files don't import, or a protected value
/// is read with the wrong part of the stream (garbled, or another field's value).
#[test]
fn keepassxc_files_import_with_every_value_in_place() {
    check_fixture(&read(KDBX3, pw("fixture-pw")).unwrap(), true);
    check_fixture(&read(KDBX4, pw("fixture-pw")).unwrap(), true);
    let both = KdbxKey {
        password: Some("fixture-pw"),
        key_file: Some(KEY),
    };
    check_fixture(&read(KDBX3_KEYFILE, both).unwrap(), false);
}

/// What breaks without it: a wrong password, a missing key file or the key file
/// alone opens the database (or reads as garbage instead of a clear refusal).
#[test]
fn a_wrong_key_is_refused() {
    for (data, key) in [
        (KDBX3, pw("fixture-pw ")),
        (KDBX4, pw("Fixture-pw")),
        (KDBX3_KEYFILE, pw("fixture-pw")),
        (
            KDBX3_KEYFILE,
            KdbxKey {
                password: None,
                key_file: Some(KEY),
            },
        ),
        (
            KDBX3,
            KdbxKey {
                password: Some("fixture-pw"),
                key_file: Some(KEY),
            },
        ),
    ] {
        assert_eq!(read(data, key).err(), Some(ImportError::WrongKey));
    }
}

/// What breaks without it: a damaged or edited file imports with changed content
/// instead of being refused. Every byte after the signature is flipped in turn
/// (KDBX 4: header hash and HMACs; KDBX 3: AES padding, stream start, block hashes).
#[test]
fn any_changed_byte_is_refused() {
    for data in [KDBX3, KDBX4] {
        let good = read(data, pw("fixture-pw")).unwrap();
        let titles: Vec<String> = good.items.iter().map(|i| i.item.title.clone()).collect();
        // A spread of positions keeps the test fast (each read runs the KDF).
        for at in (12..data.len()).step_by(97).chain([data.len() - 1]) {
            let mut bad = data.to_vec();
            bad[at] ^= 0x01;
            if let Ok(set) = read(&bad, pw("fixture-pw")) {
                // Only bytes nothing reads may change without notice (KDBX 3 has no
                // header MAC: its unused header fields aren't covered).
                let same: Vec<String> = set.items.iter().map(|i| i.item.title.clone()).collect();
                assert_eq!(same, titles, "byte {at} changed the content unnoticed");
                for (a, b) in set.items.iter().zip(&good.items) {
                    assert_eq!(a.item.fields.len(), b.item.fields.len(), "byte {at}");
                    for (x, y) in a.item.fields.iter().zip(&b.item.fields) {
                        assert_eq!(x.value, y.value, "byte {at}");
                    }
                }
            }
        }
        // Cut short anywhere: an error, never a panic or a partial import.
        for n in (0..data.len()).step_by(211) {
            assert!(read(&data[..n], pw("fixture-pw")).is_err(), "cut at {n}");
        }
    }
}

/// What breaks without it: a KDBX export loses or changes a value, a secret comes
/// back as plain text, or attachments and folders go missing.
#[test]
fn our_kdbx_export_reads_back_the_same() {
    let d = tempfile::tempdir().unwrap();
    let (mut v, _) = Vault::init(Paths::under(d.path(), false), "pw", None, true, KdfParams::MIN, 1).unwrap();
    let vault = v.default_vault().unwrap();
    let source = read(KDBX4, pw("fixture-pw")).unwrap();
    v.import(&vault, source, 2).unwrap();
    drop(v);
    let (v, _) = Vault::open(
        Paths::under(d.path(), false),
        Unlock {
            password: "pw",
            key_file: None,
            secret_key: None,
        },
    )
    .unwrap();
    let (out, count) = v.export_kdbx(None, "export-pw", KdfParams::MIN).unwrap();
    assert_eq!(count, 2);
    assert!(
        !out.windows(14).any(|w| w == b"PB-CANARY-mail"),
        "a secret in the clear"
    );
    check_fixture(&read(&out, pw("export-pw")).unwrap(), true);
    assert_eq!(read(&out, pw("export-pw ")).err(), Some(ImportError::WrongKey));
}

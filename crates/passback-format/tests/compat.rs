//! Compatibility fixtures: vault files written by earlier versions must keep
//! opening with the same contents. Fixtures are never edited or deleted; a new
//! format or suite version adds a new fixture next to the old ones.

use passback_crypto::{kdf::KdfParams, secret_key::SecretKey, unlock::Factor};
use passback_format::file::{FORMAT_VERSION, VaultFile};

const PASSWORD: &str = "compat-fixture";
const SECRET_KEY: [u8; 16] = [0x42; 16];
const DEVICE: [u8; 16] = [0xd0; 16];
const ITEM_A: [u8; 16] = [0x01; 16];
const ITEM_B: [u8; 16] = [0x02; 16];
const ITEM_C: [u8; 16] = [0x03; 16];

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// The format version written in a file's header (after the 8-byte magic).
fn format_of(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[8], bytes[9]])
}

#[test]
fn format1_suite1_fixture_opens_with_original_contents() {
    let bytes = std::fs::read(fixture("format1-suite1.pbv")).expect("fixture present");
    assert_eq!(format_of(&bytes), 1, "the fixture really is format 1");
    let sk = SecretKey::from_bytes(SECRET_KEY);
    let opened = VaultFile::open(
        &bytes,
        &[Factor::Password(PASSWORD), Factor::SecretKey(&sk)],
        &Default::default(),
    )
    .unwrap();
    assert_eq!(opened.first_use.len(), 1, "a fresh device has no checkpoint");
    let vf = opened.file;
    let v = *vf.vaults()[0].id();
    assert_eq!(vf.vaults().len(), 1);
    assert_eq!(
        vf.get(&v, &ITEM_A).unwrap().as_deref().map(|b| &b[..]),
        Some(&b"alpha v2"[..])
    );
    assert!(
        vf.get(&v, &ITEM_B).unwrap().is_none(),
        "tombstoned item must stay deleted"
    );
    assert_eq!(
        vf.get(&v, &ITEM_C).unwrap().as_deref().map(|b| &b[..]),
        Some(&b"charlie"[..])
    );
    assert_eq!(vf.vaults()[0].state().seq(), 5);
}

/// Wrote the format 1 fixture, with the format 1 writer of its time. Kept as the
/// record of what the fixture holds; today's writer makes format 2, so running it
/// again fails instead of writing a mislabeled file. New fixtures get a new writer
/// like this one, run once with `--ignored` under a new file name.
#[test]
#[ignore]
fn write_format1_suite1_fixture() {
    let path = fixture("format1-suite1.pbv");
    assert!(!std::path::Path::new(&path).exists(), "fixtures are never regenerated");
    let sk = SecretKey::from_bytes(SECRET_KEY);
    let mut vf = VaultFile::create(&[Factor::Password(PASSWORD), Factor::SecretKey(&sk)], KdfParams::MIN, 1).unwrap();
    let v = vf.add_vault().unwrap();
    vf.put(&v, &ITEM_A, b"alpha v1", DEVICE, 2).unwrap();
    vf.put(&v, &ITEM_B, b"bravo", DEVICE, 3).unwrap();
    vf.put(&v, &ITEM_A, b"alpha v2", DEVICE, 4).unwrap();
    vf.delete(&v, &ITEM_B, DEVICE, 5).unwrap();
    vf.put(&v, &ITEM_C, b"charlie", DEVICE, 6).unwrap();
    let bytes = vf.to_bytes().unwrap();
    assert_eq!(format_of(&bytes), 1, "this writer no longer produces format 1");
    std::fs::write(&path, bytes).unwrap();
}

#[test]
fn a_format1_file_is_rewritten_as_format2_and_its_items_can_be_purged() {
    let bytes = std::fs::read(fixture("format1-suite1.pbv")).expect("fixture present");
    let sk = SecretKey::from_bytes(SECRET_KEY);
    let f = [Factor::Password(PASSWORD), Factor::SecretKey(&sk)];
    let mut vf = VaultFile::open(&bytes, &f, &Default::default()).unwrap().file;
    let v = *vf.vaults()[0].id();
    // Item A's versions were written by format 1; purging erases them too.
    vf.delete(&v, &ITEM_A, DEVICE, 7).unwrap();
    let out = vf.to_bytes().unwrap();
    assert!(passback_format::file::peek(&out).is_ok());
    assert_eq!(format_of(&out), FORMAT_VERSION);

    let re = VaultFile::open(&out, &f, &Default::default()).unwrap().file;
    assert!(re.get(&v, &ITEM_A).unwrap().is_none());
    let erased: Vec<bool> = re.history(&v, &ITEM_A).iter().map(|i| i.erased).collect();
    assert_eq!(erased, [true, true, false]);
    assert_eq!(
        re.get(&v, &ITEM_C).unwrap().as_deref().map(|b| &b[..]),
        Some(&b"charlie"[..])
    );
    assert_eq!(re.vaults()[0].state().seq(), 6);
    // Item B was deleted by format 1, which kept its content; the upgrade erases it.
    let erased: Vec<bool> = re.history(&v, &ITEM_B).iter().map(|i| i.erased).collect();
    assert_eq!(erased, [true, false]);
}

#[test]
fn format2_suite1_fixture_opens_with_original_contents() {
    let bytes = std::fs::read(fixture("format2-suite1.pbv")).expect("fixture present");
    assert_eq!(format_of(&bytes), 2, "the fixture really is format 2");
    let sk = SecretKey::from_bytes(SECRET_KEY);
    let vf = VaultFile::open(
        &bytes,
        &[Factor::Password(PASSWORD), Factor::SecretKey(&sk)],
        &Default::default(),
    )
    .unwrap()
    .file;
    let v = *vf.vaults()[0].id();
    assert_eq!(
        vf.get(&v, &ITEM_A).unwrap().as_deref().map(|b| &b[..]),
        Some(&b"alpha v2"[..])
    );
    assert_eq!(
        vf.get_version(&v, &ITEM_A, 1).unwrap().as_deref().map(|b| &b[..]),
        Some(&b"alpha v1"[..])
    );
    assert!(vf.get(&v, &ITEM_B).unwrap().is_none(), "purged item must stay deleted");
    let b: Vec<(bool, bool)> = vf.history(&v, &ITEM_B).iter().map(|i| (i.deleted, i.erased)).collect();
    assert_eq!(b, [(false, true), (false, true), (true, false)]);
    assert_eq!(vf.vaults()[0].state().seq(), 6);
}

/// Writes the format 2 fixture (see `write_format1_suite1_fixture`).
#[test]
#[ignore]
fn write_format2_suite1_fixture() {
    let path = fixture("format2-suite1.pbv");
    assert!(!std::path::Path::new(&path).exists(), "fixtures are never regenerated");
    let sk = SecretKey::from_bytes(SECRET_KEY);
    let mut vf = VaultFile::create(&[Factor::Password(PASSWORD), Factor::SecretKey(&sk)], KdfParams::MIN, 1).unwrap();
    let v = vf.add_vault().unwrap();
    vf.put(&v, &ITEM_A, b"alpha v1", DEVICE, 2).unwrap();
    vf.put(&v, &ITEM_B, b"bravo v1", DEVICE, 3).unwrap();
    vf.put(&v, &ITEM_A, b"alpha v2", DEVICE, 4).unwrap();
    vf.put(&v, &ITEM_B, b"bravo v2", DEVICE, 5).unwrap();
    vf.delete(&v, &ITEM_B, DEVICE, 6).unwrap();
    vf.put(&v, &ITEM_C, b"charlie", DEVICE, 7).unwrap();
    let bytes = vf.to_bytes().unwrap();
    assert_eq!(format_of(&bytes), 2);
    std::fs::write(&path, bytes).unwrap();
}

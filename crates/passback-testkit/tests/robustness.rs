//! Stable-toolchain twin of the `decoders` fuzz target: random bytes and mutated
//! valid encodings for every untrusted-input surface must be rejected cleanly,
//! never panic, and never be accepted where a forgery is impossible.

use passback_testkit::{Surface, exercise, sample_vault_file, seeds};
use proptest::prelude::*;

fn xorshift(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]
    #[test]
    fn random_bytes_never_panic(sel in any::<u8>(), data in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let s = Surface::from_byte(sel);
        // Random bytes never parse as a vault header with minimum KDF parameters,
        // so the VaultFile surface is exercised through mutated seeds below.
        if s != Surface::VaultFile {
            exercise(s, &data);
        }
    }
}

#[test]
fn every_surface_has_a_seed_and_mutated_seeds_never_panic() {
    let seeds = seeds();
    assert_eq!(seeds.len(), Surface::ALL.len());
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    for (surface, seed) in &seeds {
        exercise(*surface, seed);
        // Each full vault open runs Argon2; a few are enough here, the fuzz target
        // covers the rest.
        let rounds = if *surface == Surface::VaultFile { 8 } else { 2000 };
        for _ in 0..rounds {
            let mut t = seed.clone();
            let r = xorshift(&mut rng);
            let i = (r as usize) % t.len();
            t[i] = (r >> 32) as u8;
            if r.is_multiple_of(5) {
                t.truncate(i);
            }
            exercise(*surface, &t);
        }
    }
}

#[test]
fn mutated_records_of_every_kind_never_panic() {
    use passback_crypto::keys::{ItemKey, VaultKey, new_id};
    use passback_format::record::Record;
    let vk = VaultKey::generate().unwrap();
    let mut r = Record::seal(
        &vk,
        new_id().unwrap(),
        new_id().unwrap(),
        1,
        &ItemKey::generate().unwrap(),
        b"x",
    )
    .unwrap();
    let sealed = r.to_bytes();
    r.erase();
    let erased = r.to_bytes();
    // Every record kind: sealed (1 legacy, 2) and erased (3, 4 legacy); the kind is
    // the first byte, and the two layouts per state are the same.
    let mut seeds = Vec::new();
    for (bytes, kinds) in [(&sealed, [1u8, 2]), (&erased, [3, 4])] {
        for k in kinds {
            let mut s = bytes.clone();
            s[0] = k;
            seeds.push(s);
        }
    }
    let mut rng = 0x2545_f491_4f6c_dd1du64;
    for seed in &seeds {
        exercise(Surface::Record, seed);
        for _ in 0..1000 {
            let mut t = seed.clone();
            let x = xorshift(&mut rng);
            let i = (x as usize) % t.len();
            t[i] = (x >> 32) as u8;
            exercise(Surface::Record, &t);
        }
    }
}

#[test]
fn the_device_state_seed_verifies_so_mutations_reach_the_mac_check() {
    let seed = passback_testkit::sample_device_state();
    let d = passback_vault::device::DeviceState::parse("seed.json".into(), &seed).unwrap();
    let state = d
        .account(&passback_testkit::SEED_ACCOUNT, &passback_testkit::seed_account_key())
        .unwrap();
    assert!(state.is_some(), "seed must verify under the fixed key");
}

#[test]
fn the_item_seed_is_a_valid_item_so_mutations_reach_validation() {
    passback_vault::item::Item::from_json(&passback_testkit::sample_item()).unwrap();
}

/// Writes seed corpora for the fuzz targets into `fuzz/corpus/`. Run with `--ignored`.
#[test]
#[ignore]
fn write_fuzz_seed() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/corpus");
    let (dec, vf, so) = (
        format!("{root}/decoders"),
        format!("{root}/vault_file"),
        format!("{root}/sealed_open"),
    );
    for d in [&dec, &vf, &so] {
        std::fs::create_dir_all(d).unwrap();
    }
    for (surface, seed) in seeds() {
        let mut bytes = vec![surface as u8];
        bytes.extend_from_slice(&seed);
        std::fs::write(format!("{dec}/{surface:?}.bin"), bytes).unwrap();
        if surface == Surface::SealedBox {
            std::fs::write(format!("{so}/seed.bin"), &seed).unwrap();
        }
    }
    std::fs::write(format!("{vf}/seed.pbv"), sample_vault_file()).unwrap();
}

#[test]
fn pwned_file_oracle_respects_the_line_limit() {
    // A sorted file whose second line is longer than the decoder accepts (its count
    // still fits a u64): the decoder refuses it, and the oracle must not call that
    // a wrong answer.
    let mut data = vec![0xff; 20];
    data.extend_from_slice(format!("{}:1\n", "0".repeat(40)).as_bytes());
    data.extend_from_slice(format!("{}:{}1\n", "F".repeat(40), "0".repeat(30)).as_bytes());
    exercise(Surface::PwnedFile, &data);
}

/// What breaks without it: a fuzz seed's selector byte (`surface as u8`) picks
/// another decoder than the one it was written for.
#[test]
fn every_selector_byte_picks_its_own_surface() {
    for s in Surface::ALL {
        assert_eq!(Surface::from_byte(s as u8), s, "{s:?}");
    }
}

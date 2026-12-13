//! Shared by the libFuzzer targets in `fuzz/` and the stable robustness tests, so
//! both exercise exactly the same untrusted-input surface.

#![forbid(unsafe_code)]

use passback_crypto::{
    Key32,
    aead::{self, SealedBox},
    kdf::KdfParams,
    kem::{self, KemBox, KemPublicKey, KemSecretKey},
    keys::{AccountKey, ItemKey, VaultKey, new_id},
    secret_key::SecretKey,
    sign::{self, SigningKey, VerifyingKey},
    unlock::Factor,
    wire::{Reader, Writer},
};
use passback_format::{
    commit::{Checkpoint, Commit, Signers, VaultState},
    file::{self, VaultFile},
    record::Record,
};

/// Fixed key used to open fuzzed sealed boxes and KEM boxes.
pub const FUZZ_KEY: [u8; 32] = [0x5a; 32];
/// Password of the seed vault file.
pub const FUZZ_PASSWORD: &str = "fuzz";

/// Every decoder of untrusted bytes, by selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Surface {
    /// `SealedBox::from_bytes`.
    SealedBox = 0,
    /// Decode, then `aead::open` with the fixed key under a purpose no seed uses.
    SealedOpen,
    /// `Record::decode`.
    Record,
    /// `Commit::decode`.
    Commit,
    /// `Checkpoint::from_bytes`.
    Checkpoint,
    /// `file::peek`.
    FileHeader,
    /// `SecretKey::parse`.
    SecretKeyText,
    /// `KemPublicKey::from_bytes`, then encapsulate.
    KemPublicKey,
    /// `VerifyingKey::from_bytes`, then verify the remaining bytes as a signature.
    VerifyingKeyAndSignature,
    /// `KemBox::decode`, then open with the fixed key.
    KemBox,
    /// Full `VaultFile::open`. Runs Argon2 (64 MiB) when the header has minimum
    /// parameters, so it is slow by design.
    VaultFile,
    /// `DeviceState::parse` (device.json), then verify each account entry's MAC.
    DeviceState,
    /// `Item::from_json` (decrypted item content, possibly from a newer or another
    /// client); an accepted item must re-serialize to an equal item.
    Item,
    /// `Otp::parse` (a one-time password seed: typed, pasted or imported), then a code
    /// at the extremes of time; an HOTP counter rewrite must parse back to it.
    OtpSeed,
    /// `search::Query::parse` (a search typed by the user or an agent), then matched
    /// against a sample item: changing only its secret values must never change the
    /// result (secrets are never searched).
    SearchQuery,
    /// `refs::tokens` (cross-references inside a field value): the pieces must put
    /// the value back together exactly, and every reference must name a referable
    /// field id.
    RefTokens,
    /// `attachments::chunk_parts` (an attachment chunk's plaintext): whatever parses
    /// must encode back to the same bytes.
    ChunkHeader,
    /// `reports::PwnedFile` (a downloaded Pwned Passwords file): the first 20 bytes
    /// pick the hash looked up, the rest is the file. A hit must be a line of the
    /// file; on a sorted, well-formed file the answer must match a linear scan.
    PwnedFile,
    /// `transfer::Format::read` (an export from another password manager): the first
    /// byte picks the format, the rest is the file. Whatever is accepted must be valid
    /// items that serialize (names cleaned, folders well formed).
    ImportFile,
    /// `audit::parse` (this device's audit log), then a replay of its chain with the
    /// fixed key and seed signer. Whatever parses must frame back to the same bytes.
    AuditFile,
    /// `transfer::kdbx::check_header` (a KeePass database's outer header and KDF
    /// parameters, everything read before the key): must never panic; accepted
    /// files are KDBX 3 or 4.
    KdbxHeader,
    /// `passback_daemon::proto::read` (a frame from a local client or the daemon): as
    /// a client message and as a daemon message. Whatever decodes must encode back to
    /// a message that decodes the same.
    DaemonFrame,
}

impl Surface {
    /// All surfaces.
    pub const ALL: [Surface; 22] = [
        Surface::SealedBox,
        Surface::SealedOpen,
        Surface::Record,
        Surface::Commit,
        Surface::Checkpoint,
        Surface::FileHeader,
        Surface::SecretKeyText,
        Surface::KemPublicKey,
        Surface::VerifyingKeyAndSignature,
        Surface::KemBox,
        Surface::VaultFile,
        Surface::DeviceState,
        Surface::Item,
        Surface::OtpSeed,
        Surface::SearchQuery,
        Surface::RefTokens,
        Surface::ChunkHeader,
        Surface::PwnedFile,
        Surface::ImportFile,
        Surface::AuditFile,
        Surface::DaemonFrame,
        Surface::KdbxHeader,
    ];

    /// Selector byte to surface.
    pub fn from_byte(b: u8) -> Surface {
        Self::ALL[b as usize % Self::ALL.len()]
    }
}

/// Feed `data` to one decoder. Must never panic, hang or allocate without bound.
/// Panics only if a forged input is *accepted* where acceptance is impossible.
pub fn exercise(surface: Surface, data: &[u8]) {
    match surface {
        Surface::SealedBox => {
            let _ = SealedBox::from_bytes(data);
        }
        Surface::SealedOpen => {
            if let Ok(b) = SealedBox::from_bytes(data) {
                // Seeds are sealed for "fuzz-seed"; opening for "fuzz" must always fail.
                let key = Key32::from_bytes(FUZZ_KEY);
                assert!(
                    aead::open(&key, "fuzz", b"aad", &b).is_err(),
                    "forged sealed box accepted"
                );
            }
        }
        Surface::Record => {
            let _ = Record::decode(&mut Reader::new(data));
        }
        Surface::Commit => {
            let _ = Commit::decode(&mut Reader::new(data));
        }
        Surface::Checkpoint => {
            let _ = Checkpoint::from_bytes(data);
        }
        Surface::FileHeader => {
            let _ = file::peek(data);
        }
        Surface::SecretKeyText => {
            if let Ok(s) = core::str::from_utf8(data) {
                let _ = SecretKey::parse(s);
            }
        }
        Surface::KemPublicKey => {
            if let Ok(pk) = KemPublicKey::from_bytes(data) {
                let _ = pk.encapsulate();
            }
        }
        Surface::VerifyingKeyAndSignature => {
            let (pk, sig) = data.split_at(data.len().min(sign::PUBLIC_KEY_LEN));
            if let Ok(vk) = VerifyingKey::from_bytes(pk) {
                let _ = vk.verify("fuzz", b"message", sig);
            }
        }
        Surface::KemBox => {
            if let Ok(b) = KemBox::decode(&mut Reader::new(data), 1 << 20) {
                let sk = KemSecretKey::from_seed(Key32::from_bytes(FUZZ_KEY));
                let _ = kem::open_from(&sk, "fuzz", b"aad", &b);
            }
        }
        Surface::DeviceState => {
            if let Ok(d) = passback_vault::device::DeviceState::parse("fuzz.json".into(), data) {
                // Exercise MAC verification under the fixed seed key. Whether it verifies
                // depends on the mutation (e.g. whitespace changes keep it valid); it
                // must only never panic.
                let _ = d.account(&SEED_ACCOUNT, &seed_account_key());
            }
        }
        Surface::Item => {
            use passback_vault::item::Item;
            if let Ok(item) = Item::from_json(data) {
                let again = Item::from_json(&item.to_json().expect("a parsed item serializes"))
                    .expect("a serialized item parses");
                assert!(again == item, "item JSON roundtrip changed the item");
            }
        }
        Surface::OtpSeed => {
            use passback_vault::otp::{Otp, OtpKind, with_counter};
            if let Ok(text) = core::str::from_utf8(data)
                && let Ok(otp) = Otp::parse(text)
            {
                let _ = otp.code(0);
                let _ = otp.code(u64::MAX);
                if let OtpKind::Hotp { counter } = otp.kind {
                    let next = counter.wrapping_add(1);
                    let uri = with_counter(text, next).expect("a parsed hotp URI takes a new counter");
                    let again = Otp::parse(&uri).expect("rewritten URI parses");
                    assert!(
                        again.kind == OtpKind::Hotp { counter: next }
                            && again.same_seed(&otp)
                            && again.issuer == otp.issuer,
                        "counter rewrite changed the seed"
                    );
                }
            }
        }
        Surface::PwnedFile => {
            if data.len() < 20 {
                return;
            }
            let (key, file) = data.split_at(20);
            let mut want = [0u8; 40];
            for (i, b) in key.iter().enumerate() {
                want[2 * i] = b"0123456789ABCDEF"[usize::from(b >> 4)];
                want[2 * i + 1] = b"0123456789ABCDEF"[usize::from(b & 0xf)];
            }
            let Ok(mut f) = passback_vault::reports::PwnedFile::new(std::io::Cursor::new(file)) else {
                return;
            };
            let got = f.lookup(&want);
            // What a linear scan of a well-formed file says, if it is well formed and sorted.
            // Well formed includes the decoder's line limit: a line plus its `\n` fits in
            // MAX_LINE bytes (so does a last line without one).
            let text = String::from_utf8_lossy(file);
            let raw: Vec<&str> = text.split('\n').collect();
            let raw = raw.strip_suffix(&[""]).unwrap_or(&raw);
            let short = raw.iter().all(|l| l.len() < passback_vault::reports::MAX_LINE);
            let lines: Vec<&str> = raw.iter().map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
            let parsed: Option<Vec<(String, u64)>> = lines
                .iter()
                .map(|l| {
                    let (h, c) = l.split_once(':')?;
                    let hash_ok = h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit());
                    let count_ok = !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit());
                    if !(hash_ok && count_ok) {
                        return None;
                    }
                    Some((h.to_ascii_uppercase(), c.parse().ok()?))
                })
                .collect();
            if let Ok(Some(n)) = got {
                let w = std::str::from_utf8(&want).expect("hex");
                assert!(
                    lines.iter().any(|l| l
                        .split_once(':')
                        .is_some_and(|(h, c)| h.eq_ignore_ascii_case(w) && c.parse::<u64>() == Ok(n))),
                    "a hit that isn't in the file"
                );
            }
            if let Some(p) = parsed
                && short
                && p.windows(2).all(|w| w[0].0 < w[1].0)
                && std::str::from_utf8(file).is_ok()
            {
                let w = std::str::from_utf8(&want).expect("hex");
                let expect = p.iter().find(|(h, _)| h == w).map(|(_, c)| *c);
                assert_eq!(got, Ok(expect), "binary search disagrees with a scan of a sorted file");
            }
        }
        Surface::AuditFile => {
            use passback_format::audit;
            let Ok(p) = audit::parse(data) else { return };
            let again: Vec<u8> = p.records.iter().flat_map(|(r, _)| r.framed()).collect();
            assert_eq!(
                &data[audit::HEADER_LEN..],
                &again[..],
                "an audit log does not frame back"
            );
            let key = Key32::from_bytes(FUZZ_KEY);
            let signer = SigningKey::from_seed(Key32::from_bytes([0x11; 32]));
            let mut c = audit::Chain::new(p.account_id, p.device_id);
            for (r, _) in &p.records {
                let _ = c.open(&key, r);
                if c.apply(r, signer.public()).is_err() {
                    break;
                }
            }
        }
        Surface::DaemonFrame => {
            use passback_daemon::proto::{self, ClientMsg, DaemonMsg};
            if let Ok(Some(m)) = proto::read::<ClientMsg>(&mut &data[..]) {
                let mut again = Vec::new();
                proto::write(&mut again, &m).expect("encodes");
                assert_eq!(proto::read::<ClientMsg>(&mut &again[..]).unwrap(), Some(m));
            }
            if let Ok(Some(m)) = proto::read::<DaemonMsg>(&mut &data[..]) {
                let mut again = Vec::new();
                proto::write(&mut again, &m).expect("encodes");
                assert_eq!(proto::read::<DaemonMsg>(&mut &again[..]).unwrap(), Some(m));
            }
        }
        Surface::ImportFile => {
            use passback_vault::transfer::Format;
            let Some((sel, file)) = data.split_first() else { return };
            // Every format but the encrypted .pbv (covered by the VaultFile surface).
            let formats: Vec<Format> = Format::ALL
                .iter()
                .map(|(_, f)| *f)
                .filter(|f| *f != Format::Passback && *f != Format::Kdbx)
                .collect();
            let format = formats[*sel as usize % formats.len()];
            if let Ok(set) = format.read(file) {
                for it in &set.items {
                    it.item.to_json().expect("an imported item is valid");
                }
            }
        }
        Surface::KdbxHeader => {
            if let Ok(major) = passback_vault::transfer::kdbx::check_header(data) {
                assert!(major == 3 || major == 4);
            }
        }
        Surface::SearchQuery => {
            use passback_vault::{
                item::Item,
                search::{Context, Query},
            };
            if let Ok(text) = core::str::from_utf8(data)
                && let Ok(q) = Query::parse(text)
            {
                let item = Item::from_json(&sample_item()).expect("sample item");
                let mut other = item.clone();
                for f in other.fields.iter_mut() {
                    if item.is_secret(f) {
                        f.value.clear();
                        f.value.push_str("changed secret");
                    }
                }
                let cx = Context {
                    today: "2026-01-01",
                    vault_name: "personal",
                    notes: false,
                };
                assert_eq!(
                    q.matches(&item, &cx),
                    q.matches(&other, &cx),
                    "a secret value was searched"
                );
            }
        }
        Surface::ChunkHeader => {
            use passback_vault::attachments::{chunk_bytes, chunk_parts};
            if let Some(p) = chunk_parts(data) {
                assert_eq!(
                    chunk_bytes(&p.owner, &p.attachment, p.index, p.total, p.body),
                    data,
                    "chunk header doesn't round-trip"
                );
            }
        }
        Surface::RefTokens => {
            use passback_vault::refs::{Token, referable, reference, tokens};
            if let Ok(text) = core::str::from_utf8(data) {
                let mut back = String::new();
                for t in tokens(text) {
                    match t {
                        Token::Text(s) => back.push_str(s),
                        Token::Ref(id, field, raw) => {
                            assert!(referable(field), "unreferable field id accepted");
                            assert_eq!(raw.to_ascii_lowercase(), reference(&id, field).to_ascii_lowercase());
                            back.push_str(raw);
                        }
                    }
                }
                assert_eq!(back, text, "tokens don't rebuild the value");
            }
        }
        Surface::VaultFile => {
            if let Ok(h) = file::peek(data)
                && h.unlock.kdf == KdfParams::MIN
            {
                let _ = VaultFile::open(data, &[Factor::Password(FUZZ_PASSWORD)], &Default::default());
            }
        }
    }
}

/// One valid encoding per surface, so mutations get past the first length check.
pub fn seeds() -> Vec<(Surface, Vec<u8>)> {
    let key = Key32::from_bytes(FUZZ_KEY);
    let sealed = aead::seal(&key, "fuzz-seed", b"aad", b"seed plaintext").expect("seal");

    let signer = SigningKey::from_seed(Key32::from_bytes([0x11; 32]));
    let vk = VaultKey::generate().expect("rng");
    let (vault, item, dev) = (new_id().expect("rng"), new_id().expect("rng"), new_id().expect("rng"));
    let rec = Record::seal(&vk, vault, item, 1, &ItemKey::generate().expect("rng"), b"seed").expect("seal");
    let mut state = VaultState::new(vault);
    let commit = state.prepare(&[&rec], dev, &signer, 1).expect("prepare");
    let mut signers = Signers::new();
    signers.allow(signer.public().clone());
    state.apply(&commit, &signers, &[&rec]).expect("apply");

    let kem_sk = KemSecretKey::from_seed(Key32::from_bytes(FUZZ_KEY));
    let kbox = kem::seal_to(kem_sk.public(), "fuzz", b"aad", b"seed").expect("seal_to");
    let mut kbox_enc = Writer::new();
    kbox.encode(&mut kbox_enc);

    let sig = signer.sign("fuzz", b"message").expect("sign");
    let vault_file = sample_vault_file();

    vec![
        (Surface::SealedBox, sealed.to_bytes()),
        (Surface::SealedOpen, sealed.to_bytes()),
        (Surface::Record, rec.to_bytes()),
        (Surface::Commit, commit.to_bytes()),
        (Surface::Checkpoint, state.checkpoint().to_bytes()),
        (Surface::FileHeader, vault_file.clone()),
        (
            Surface::SecretKeyText,
            SecretKey::from_bytes([3; 16]).to_display().as_bytes().to_vec(),
        ),
        (Surface::KemPublicKey, kem_sk.public().as_bytes().to_vec()),
        (
            Surface::VerifyingKeyAndSignature,
            [signer.public().as_bytes(), sig.as_slice()].concat(),
        ),
        (Surface::KemBox, kbox_enc.finish()),
        (Surface::VaultFile, vault_file),
        (Surface::DeviceState, sample_device_state()),
        (Surface::Item, sample_item()),
        (
            Surface::OtpSeed,
            b"otpauth://hotp/Ex%3Ame?secret=GEZDGNBVGY3TQOJQ&counter=7&algorithm=SHA256&digits=8&issuer=Ex#x".to_vec(),
        ),
        (
            Surface::ChunkHeader,
            passback_vault::attachments::chunk_bytes(&[1; 16], &[2; 16], 0, 1, b"content"),
        ),
        (
            Surface::RefTokens,
            b"a {REF:00112233445566778899aabbccddeeff:f0a1b2c3d4e5f} b {REF:x} {REF:00112233445566778899AABBCCDDEEFF:title".to_vec(),
        ),
        (
            Surface::PwnedFile,
            [
                &[0x5b, 0xaa, 0x61, 0xe4, 0xc9, 0xb9, 0x3f, 0x3f, 0x06, 0x82, 0x25, 0x0b, 0x6c, 0xf8, 0x33, 0x1b, 0x7e,
                    0xe6, 0x8f, 0xd8][..],
                b"0000000000000000000000000000000000000000:1\r\n\
                  5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n\
                  FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:2\r\n",
            ]
            .concat(),
        ),
        (
            Surface::ImportFile,
            // Selector 1: Bitwarden (formats in `Format::ALL` order, without .pbv).
            [
                &[1u8][..],
                br#"{"encrypted":false,"folders":[{"id":"f","name":"Work"}],"items":[{"type":1,"name":"Site","folderId":"f","login":{"username":"u","password":"p","uris":[{"uri":"https://x"}]},"fields":[{"name":"pin","value":"1","type":1}]},{"type":3,"name":"Card","card":{"number":"4111","expMonth":"4","expYear":"30"}}]}"#,
            ]
            .concat(),
        ),
        (Surface::AuditFile, sample_audit_log()),
        (
            Surface::KdbxHeader,
            include_bytes!("../../passback-vault/tests/fixtures/keepassxc-kdbx4.kdbx").to_vec(),
        ),
        (Surface::DaemonFrame, {
            let mut f = Vec::new();
            passback_daemon::proto::write(
                &mut f,
                &passback_daemon::proto::ClientMsg::Run {
                    argv: vec!["get".into(), "Mail".into(), "--field".into(), "password".into()],
                    cwd: "/home/u".into(),
                    stderr_tty: true,
                },
            )
            .expect("encodes");
            f
        }),
        (
            Surface::SearchQuery,
            br#"exam "a b" /ex.*le/ -type:note tag:dev folder:Work url:example field:username=us is:favorite"#.to_vec(),
        ),
    ]
}

/// A valid audit log: an entry, a failed unlock and a signed checkpoint, under the
/// fixed key and the seed signer.
pub fn sample_audit_log() -> Vec<u8> {
    use passback_format::audit;
    let key = Key32::from_bytes(FUZZ_KEY);
    let signer = SigningKey::from_seed(Key32::from_bytes([0x11; 32]));
    let mut c = audit::Chain::new([1; 16], [2; 16]);
    let mut out = audit::header(&[1; 16], &[2; 16]);
    let event = audit::Event {
        time_ms: 1,
        action: "reveal".into(),
        vault: Some([3; 16]),
        item: Some([4; 16]),
        client: "cli".into(),
        detail: "field password".into(),
    };
    let e = c.entry(&key, &event).expect("entry");
    c.apply(&e, signer.public()).expect("chain");
    let f = c.failed(2, "cli").expect("failed");
    c.apply(&f, signer.public()).expect("chain");
    let cp = c.checkpoint(&signer).expect("checkpoint");
    for r in [e, f, cp] {
        out.extend(r.framed());
    }
    out
}

/// A small valid vault file (password [`FUZZ_PASSWORD`], minimum KDF parameters).
pub fn sample_vault_file() -> Vec<u8> {
    let f = [Factor::Password(FUZZ_PASSWORD)];
    let mut vf = VaultFile::create(&f, KdfParams::MIN, 0).expect("create");
    let v = vf.add_vault().expect("vault");
    let dev = new_id().expect("rng");
    vf.put(&v, &new_id().expect("rng"), b"item one", dev, 1).expect("put");
    vf.put(&v, &new_id().expect("rng"), b"item two", dev, 2).expect("put");
    vf.to_bytes().expect("encode")
}

/// Account id used by the device-state seed.
pub const SEED_ACCOUNT: [u8; 16] = [0x5a; 16];

/// A fixed account key (the same in every process), so the device-state seed's MAC
/// verifies wherever the corpus is replayed.
pub fn seed_account_key() -> AccountKey {
    let unlock = Key32::from_bytes([0x77; 32]);
    let mut aad = Writer::new();
    aad.bytes(&SEED_ACCOUNT);
    let sealed = aead::seal(&unlock, "account-key", &aad.finish(), &[0x5a; 32]).expect("seal");
    AccountKey::unwrap(&unlock, &SEED_ACCOUNT, &sealed).expect("fixed account key")
}

/// A valid device.json with one account entry, MACed with [`seed_account_key`].
pub fn sample_device_state() -> Vec<u8> {
    // A path that doesn't exist: loading it creates an empty state in memory only.
    let mut d =
        passback_vault::device::DeviceState::load("/nonexistent/passback-seed/device.json".into()).expect("load");
    let state = passback_vault::device::AccountState {
        secret_key: Some(SecretKey::from_bytes([3; 16])),
        checkpoints: [(
            SEED_ACCOUNT,
            Checkpoint {
                vault_id: SEED_ACCOUNT,
                seq: 3,
                head: [1; 32],
            },
        )]
        .into(),
        // A restore in progress, so mutations reach its parser too.
        pending: Some(
            [(
                SEED_ACCOUNT,
                Checkpoint {
                    vault_id: SEED_ACCOUNT,
                    seq: 2,
                    head: [2; 32],
                },
            )]
            .into(),
        ),
        // An audit log head, so mutations reach its parser too.
        audit: Some(passback_vault::device::AuditHead {
            count: 2,
            hash: [5; 32],
            len: 300,
        }),
    };
    d.set_account(&SEED_ACCOUNT, &seed_account_key(), &state)
        .expect("seed device state");
    d.to_bytes().expect("serialize").to_vec()
}

/// A login item with every field kind, a URL, notes and keys from a newer Passback.
pub fn sample_item() -> Vec<u8> {
    br#"{"v":1,"type":"login","title":"Example","folder":"Work/Dev","tags":["dev"],"favorite":true,
"notes":"line\nnext","fields":[{"id":"f1","label":"username","kind":"text","value":"user"},
{"id":"f2","label":"password","kind":"secret","value":"pw"},{"id":"f3","label":"2FA","kind":"totp",
"value":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"},{"id":"f4","label":"born","kind":"date","value":"2000-01-01"}],
"urls":[{"url":"https://example.com","match":"domain"}],"expires":"2030-01-31","archived":false,
"sections":[{"id":"s1","label":"Recovery"}],"attachments":[{"id":"00112233445566778899aabbccddeeff",
"name":"codes.pdf","size":3,"digest":"0000000000000000000000000000000000000000000000000000000000000000",
"chunks":["ffeeddccbbaa99887766554433221100"]}],"created":1,"updated":2}"#
        .to_vec()
}

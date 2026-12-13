//! KeePass database files (`.kdbx`): KDBX 4.0 / 4.1 read and write, KDBX 3.1 read.
//!
//! Reading: outer header, key (password and/or key file) through the file's KDF
//! (Argon2d, Argon2id, AES-KDF), integrity (KDBX 4: header SHA-256, header HMAC and
//! one HMAC per block; KDBX 3: stream start bytes and a SHA-256 per block), outer
//! cipher (AES-256-CBC, ChaCha20; Twofish isn't supported), gzip, the KDBX 4 inner
//! header (protected-value stream, binaries), then the KeePass XML, whose protected
//! values are XORed with that stream (ChaCha20 or, in KDBX 3, Salsa20) in document
//! order. The XML is then read exactly like a KeePass XML export (`keepass`).
//!
//! Writing: KDBX 4.0 with Argon2id, ChaCha20 outer cipher, gzip, ChaCha20 inner
//! stream; secret fields are protected values, attachments inner-header binaries.
//!
//! Everything from the file is bounded before use: header field sizes, KDF cost
//! (the same ceilings as for our own vaults; AES-KDF rounds too), block sizes,
//! decompressed size.
//!
//! This is the KeePass format as KeePass defines it, not a Passback construction:
//! its hashes and KDF inputs carry no Passback labels.

use std::io::{Read, Write};

use aes::cipher::{BlockCipherEncrypt, KeyInit, KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use passback_crypto::kdf::KdfParams;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use super::{ImportError, ImportSet, MAX_UNZIPPED, bad, keepass};

const F: &str = "KeePass KDBX";

const SIG1: u32 = 0x9AA2_D903;
const SIG2: u32 = 0xB54B_FB67;

const CIPHER_AES256: [u8; 16] = uuid("31c1f2e6bf714350be5805216afc5aff");
const CIPHER_CHACHA20: [u8; 16] = uuid("d6038a2b8b6f4cb5a524339a31dbb59a");
const CIPHER_TWOFISH: [u8; 16] = uuid("ad68f29f576f4bb9a36ad47af965346c");
const KDF_AES_KDBX3: [u8; 16] = uuid("c9d9f39a628a4460bf740d08c18a4fea");
const KDF_AES_KDBX4: [u8; 16] = uuid("7c02bb8279a74ac0927d114a00648238");
const KDF_ARGON2D: [u8; 16] = uuid("ef636ddf8c29444b91f7a9a403e30a0c");
const KDF_ARGON2ID: [u8; 16] = uuid("9e298b1956db4773b23dfc3ec6f0a1e6");

/// Most AES-KDF rounds accepted (KeePass's own defaults are well below; a hostile
/// file could otherwise ask for 2^64).
const MAX_AES_ROUNDS: u64 = 1 << 32;
/// Largest outer header (KeePass writes a few hundred bytes).
const MAX_HEADER: usize = 1 << 20;
/// Largest KDBX 4 block (KeePass writes 1 MiB blocks).
const MAX_BLOCK: usize = 64 << 20;
/// Block size written.
const BLOCK: usize = 1 << 20;
/// Deepest folder exported (the reader's XML depth limit, less the elements around
/// the groups).
const MAX_FOLDER_DEPTH: usize = 200;
/// Most attachments (inner-header binaries) in one database.
const MAX_BINARIES: usize = 10_000;

const fn uuid(hex: &str) -> [u8; 16] {
    let b = hex.as_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("bad hex"),
    }
}

/// What opens a KeePass database: its password, its key file, or both.
#[derive(Clone, Copy)]
pub struct KdbxKey<'a> {
    /// The database password (`None`: the database has none).
    pub password: Option<&'a str>,
    /// The key file's contents.
    pub key_file: Option<&'a [u8]>,
}

fn sha256(parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    Zeroizing::new(h.finalize().into())
}

fn sha512(parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    Zeroizing::new(h.finalize().into())
}

/// The 32 bytes a key file contributes (KeePass's rules: XML key file 1.0/2.0, 32
/// raw bytes, 64 hex digits, else the SHA-256 of the whole file).
fn key_file_key(data: &[u8]) -> Result<Zeroizing<[u8; 32]>, ImportError> {
    if let Ok(text) = std::str::from_utf8(data)
        && text.trim_start_matches('\u{feff}').trim_start().starts_with('<')
        && let Ok(doc) = keepass::parse(text.trim_start_matches('\u{feff}'), F)
        && doc.name() == "KeyFile"
    {
        let version = doc.child("Meta").map_or("", |m| m.text_of("Version")).trim().to_owned();
        let data = doc
            .child("Key")
            .and_then(|k| k.child("Data"))
            .ok_or_else(|| bad(F, "the key file has no key data"))?;
        let mut out = Zeroizing::new([0u8; 32]);
        if version.starts_with("2.") {
            let hex: String = data.text().chars().filter(|c| !c.is_whitespace()).collect();
            hex::decode_to_slice(&hex, &mut out[..]).map_err(|_| bad(F, "the key file's key isn't 32 bytes of hex"))?;
            if let Some(want) = data.attr("Hash") {
                let got = sha256(&[&out[..]]);
                if !hex::encode(&got[..4]).eq_ignore_ascii_case(want.trim()) {
                    return Err(bad(F, "the key file's checksum doesn't match"));
                }
            }
        } else {
            let raw = super::base64_decode(data.text(), F)?;
            if raw.len() != 32 {
                return Err(bad(F, "the key file's key isn't 32 bytes"));
            }
            out.copy_from_slice(&raw);
        }
        return Ok(out);
    }
    if data.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(data);
        return Ok(out);
    }
    if data.len() == 64 {
        let mut out = Zeroizing::new([0u8; 32]);
        if hex::decode_to_slice(data, &mut out[..]).is_ok() {
            return Ok(out);
        }
    }
    Ok(sha256(&[data]))
}

/// SHA-256 over SHA-256(password) and the key file's key (KeePass's composite key).
fn composite(key: KdbxKey<'_>) -> Result<Zeroizing<[u8; 32]>, ImportError> {
    if key.password.is_none() && key.key_file.is_none() {
        return Err(ImportError::Unsupported(
            "a KeePass database needs a password or a key file".into(),
        ));
    }
    let pw = key.password.map(|p| sha256(&[p.as_bytes()]));
    let kf = key.key_file.map(key_file_key).transpose()?;
    let mut h = Sha256::new();
    if let Some(p) = &pw {
        h.update(&p[..]);
    }
    if let Some(k) = &kf {
        h.update(&k[..]);
    }
    Ok(Zeroizing::new(h.finalize().into()))
}

/// How the composite key is stretched.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kdf {
    Aes {
        seed: [u8; 32],
        rounds: u64,
    },
    Argon2 {
        id: bool,
        salt: Vec<u8>,
        m_kib: u32,
        t: u32,
        p: u32,
        version: u32,
    },
}

fn transform(kdf: &Kdf, composite: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, ImportError> {
    match kdf {
        Kdf::Aes { seed, rounds } => {
            if *rounds > MAX_AES_ROUNDS {
                return Err(ImportError::Unsupported(
                    "the database's AES-KDF rounds are too high".into(),
                ));
            }
            let c = aes::Aes256::new(seed.into());
            let mut blocks = Zeroizing::new([[0u8; 16]; 2]);
            blocks[0].copy_from_slice(&composite[..16]);
            blocks[1].copy_from_slice(&composite[16..]);
            for _ in 0..*rounds {
                for b in blocks.iter_mut() {
                    c.encrypt_block(b.into());
                }
            }
            Ok(sha256(&[&blocks[0], &blocks[1]]))
        }
        Kdf::Argon2 {
            id,
            salt,
            m_kib,
            t,
            p,
            version,
        } => {
            // The same ceilings as for our own vaults (a hostile file can't ask for
            // terabytes); floors are KeePass's own, lower than ours.
            if *m_kib > KdfParams::MAX.m_kib || *t > KdfParams::MAX.t || *p > KdfParams::MAX.p || *t == 0 || *p == 0 {
                return Err(ImportError::Unsupported(
                    "the database's Argon2 settings are beyond what Passback accepts".into(),
                ));
            }
            let v = match version {
                0x13 => argon2::Version::V0x13,
                0x10 => argon2::Version::V0x10,
                _ => return Err(bad(F, "unknown Argon2 version")),
            };
            let alg = if *id {
                argon2::Algorithm::Argon2id
            } else {
                argon2::Algorithm::Argon2d
            };
            let params =
                argon2::Params::new(*m_kib, *t, *p, Some(32)).map_err(|_| bad(F, "invalid Argon2 settings"))?;
            let mut out = Zeroizing::new([0u8; 32]);
            argon2::Argon2::new(alg, v, params)
                .hash_password_into(composite, salt, &mut out[..])
                .map_err(|_| bad(F, "invalid Argon2 settings"))?;
            Ok(out)
        }
    }
}

// ---- reading ----------------------------------------------------------------------

struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ImportError> {
        let end = self
            .at
            .checked_add(n)
            .filter(|e| *e <= self.data.len())
            .ok_or_else(|| bad(F, "truncated"))?;
        let s = &self.data[self.at..end];
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, ImportError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ImportError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("2")))
    }
    fn u32(&mut self) -> Result<u32, ImportError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn rest(&self) -> &'a [u8] {
        &self.data[self.at..]
    }
}

/// The outer header, parsed.
struct Header<'a> {
    major: u16,
    cipher: [u8; 16],
    gzip: bool,
    master_seed: &'a [u8],
    iv: &'a [u8],
    kdf: Kdf,
    /// KDBX 3 only.
    stream_start: &'a [u8],
    stream_id: u32,
    stream_key: &'a [u8],
    /// Bytes the header occupies (what KDBX 4 hashes and MACs).
    len: usize,
}

fn le_u64(b: &[u8]) -> Result<u64, ImportError> {
    Ok(u64::from_le_bytes(
        b.try_into().map_err(|_| bad(F, "malformed number"))?,
    ))
}

fn le_u32(b: &[u8]) -> Result<u32, ImportError> {
    Ok(u32::from_le_bytes(
        b.try_into().map_err(|_| bad(F, "malformed number"))?,
    ))
}

/// One variant-dictionary entry: name, type, value.
type Variant<'a> = (String, u8, &'a [u8]);

/// KeePass's variant dictionary (KDBX 4 KDF parameters), as name -> (type, value).
fn variant_dict(b: &[u8]) -> Result<Vec<Variant<'_>>, ImportError> {
    let mut c = Cursor { data: b, at: 0 };
    if c.u16()? & 0xFF00 != 0x0100 {
        return Err(bad(F, "unknown KDF parameter format"));
    }
    let mut out = Vec::new();
    loop {
        let t = c.u8()?;
        if t == 0 {
            return Ok(out);
        }
        if out.len() >= 64 {
            return Err(bad(F, "too many KDF parameters"));
        }
        let n = c.u32()? as usize;
        let name = std::str::from_utf8(c.take(n)?).map_err(|_| bad(F, "malformed KDF parameters"))?;
        let n = c.u32()? as usize;
        out.push((name.to_owned(), t, c.take(n)?));
    }
}

fn read_header(data: &[u8]) -> Result<Header<'_>, ImportError> {
    let mut c = Cursor { data, at: 0 };
    if c.u32()? != SIG1 || c.u32()? != SIG2 {
        return Err(bad(F, "not a KeePass 2 database (.kdbx)"));
    }
    let _minor = c.u16()?;
    let major = c.u16()?;
    if major != 3 && major != 4 {
        return Err(ImportError::Unsupported(format!(
            "KDBX version {major} isn't supported (3.1 and 4.x are)"
        )));
    }
    let mut h = Header {
        major,
        cipher: [0; 16],
        gzip: false,
        master_seed: &[],
        iv: &[],
        kdf: Kdf::Aes {
            seed: [0; 32],
            rounds: 0,
        },
        stream_start: &[],
        stream_id: 0,
        stream_key: &[],
        len: 0,
    };
    let (mut aes_seed, mut aes_rounds, mut have_kdf) = (None, None, false);
    loop {
        if c.at > MAX_HEADER {
            return Err(bad(F, "header too large"));
        }
        let id = c.u8()?;
        let n = if major == 4 {
            c.u32()? as usize
        } else {
            c.u16()? as usize
        };
        let v = c.take(n)?;
        match id {
            0 => break,
            2 => h.cipher = v.try_into().map_err(|_| bad(F, "malformed cipher id"))?,
            3 => h.gzip = le_u32(v)? == 1,
            4 => h.master_seed = v,
            5 => aes_seed = Some(v),
            6 => aes_rounds = Some(le_u64(v)?),
            7 => h.iv = v,
            8 => h.stream_key = v,
            9 => h.stream_start = v,
            10 => h.stream_id = le_u32(v)?,
            11 => {
                h.kdf = kdf_of(&variant_dict(v)?)?;
                have_kdf = true;
            }
            _ => {} // comment, public custom data: not needed
        }
    }
    if major == 3 {
        let seed = aes_seed.ok_or_else(|| bad(F, "no transform seed"))?;
        h.kdf = Kdf::Aes {
            seed: seed.try_into().map_err(|_| bad(F, "malformed transform seed"))?,
            rounds: aes_rounds.ok_or_else(|| bad(F, "no transform rounds"))?,
        };
    } else if !have_kdf {
        return Err(bad(F, "no KDF parameters"));
    }
    if h.master_seed.len() != 32 {
        return Err(bad(F, "malformed master seed"));
    }
    h.len = c.at;
    Ok(h)
}

fn kdf_of(d: &[Variant<'_>]) -> Result<Kdf, ImportError> {
    let get = |k: &str| d.iter().find(|(n, _, _)| n == k).map(|(_, _, v)| *v);
    let id: [u8; 16] = get("$UUID")
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| bad(F, "no KDF id"))?;
    match id {
        KDF_AES_KDBX3 | KDF_AES_KDBX4 => Ok(Kdf::Aes {
            seed: get("S")
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| bad(F, "malformed AES-KDF seed"))?,
            rounds: le_u64(get("R").ok_or_else(|| bad(F, "no AES-KDF rounds"))?)?,
        }),
        KDF_ARGON2D | KDF_ARGON2ID => {
            let m = le_u64(get("M").ok_or_else(|| bad(F, "no Argon2 memory"))?)?;
            let t = le_u64(get("I").ok_or_else(|| bad(F, "no Argon2 iterations"))?)?;
            let too_big =
                || ImportError::Unsupported("the database's Argon2 settings are beyond what Passback accepts".into());
            Ok(Kdf::Argon2 {
                id: id == KDF_ARGON2ID,
                salt: get("S").ok_or_else(|| bad(F, "no Argon2 salt"))?.to_vec(),
                m_kib: u32::try_from(m / 1024).map_err(|_| too_big())?,
                t: u32::try_from(t).map_err(|_| too_big())?,
                p: le_u32(get("P").ok_or_else(|| bad(F, "no Argon2 parallelism"))?)?,
                version: le_u32(get("V").ok_or_else(|| bad(F, "no Argon2 version"))?)?,
            })
        }
        _ => Err(ImportError::Unsupported(
            "this database uses an unknown key derivation".into(),
        )),
    }
}

fn wrong_key() -> ImportError {
    ImportError::WrongKey
}

/// A KDBX 4 block's HMAC key.
fn block_key(hmac_key: &[u8; 64], index: u64) -> Zeroizing<[u8; 64]> {
    sha512(&[&index.to_le_bytes(), hmac_key])
}

fn block_mac(hmac_key: &[u8; 64], index: u64, parts: &[&[u8]]) -> [u8; 32] {
    let k = block_key(hmac_key, index);
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&k[..]).expect("any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn decrypt(cipher: [u8; 16], key: &[u8; 32], iv: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let mut buf = Zeroizing::new(data.to_vec());
    match cipher {
        CIPHER_AES256 => {
            use cbc::cipher::{BlockModeDecrypt, block_padding::Pkcs7};
            let iv: &[u8; 16] = iv.try_into().map_err(|_| bad(F, "malformed IV"))?;
            let n = cbc::Decryptor::<aes::Aes256>::new(key.into(), iv.into())
                .decrypt_padded::<Pkcs7>(&mut buf)
                .map_err(|_| wrong_key())?
                .len();
            buf.truncate(n);
        }
        CIPHER_CHACHA20 => {
            let iv: &[u8; 12] = iv.try_into().map_err(|_| bad(F, "malformed IV"))?;
            chacha20::ChaCha20::new(key.into(), iv.into()).apply_keystream(&mut buf);
        }
        CIPHER_TWOFISH => {
            return Err(ImportError::Unsupported(
                "this database uses the Twofish cipher, which Passback doesn't read; switch it to AES-256 or \
                 ChaCha20 in KeePass(XC) first"
                    .into(),
            ));
        }
        _ => return Err(ImportError::Unsupported("this database uses an unknown cipher".into())),
    }
    Ok(buf)
}

fn gunzip(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let mut out = Zeroizing::new(Vec::new());
    flate2::read::GzDecoder::new(data)
        .take(MAX_UNZIPPED + 1)
        .read_to_end(&mut out)
        .map_err(|_| bad(F, "the compressed content is corrupt"))?;
    if out.len() as u64 > MAX_UNZIPPED {
        return Err(ImportError::TooLarge("the database decompresses to more than 1 GiB"));
    }
    Ok(out)
}

/// The protected-value stream: XORs each value in document order.
enum Inner {
    None,
    Salsa(salsa20::Salsa20),
    ChaCha(chacha20::ChaCha20),
}

impl Inner {
    fn new(id: u32, key: &[u8]) -> Result<Self, ImportError> {
        Ok(match id {
            0 => Inner::None,
            2 => {
                let k = sha256(&[key]);
                let nonce = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];
                Inner::Salsa(salsa20::Salsa20::new((&*k).into(), (&nonce).into()))
            }
            3 => {
                let h = sha512(&[key]);
                let k: &[u8; 32] = h[..32].try_into().expect("32");
                let n: &[u8; 12] = h[32..44].try_into().expect("12");
                Inner::ChaCha(chacha20::ChaCha20::new(k.into(), n.into()))
            }
            _ => {
                return Err(ImportError::Unsupported(
                    "this database protects values with an old stream cipher (ArcFour) Passback doesn't read".into(),
                ));
            }
        })
    }

    fn apply(&mut self, b: &mut [u8]) {
        match self {
            Inner::None => {}
            Inner::Salsa(c) => c.apply_keystream(b),
            Inner::ChaCha(c) => c.apply_keystream(b),
        }
    }
}

type Binaries = Vec<Zeroizing<Vec<u8>>>;

/// The KDBX 4 inner header: the protected-value stream, the binaries, and the XML
/// that follows.
fn inner_header(plain: &[u8]) -> Result<(Inner, Binaries, &[u8]), ImportError> {
    let mut ic = Cursor { data: plain, at: 0 };
    let (mut sid, mut skey, mut bins) = (None, None, Vec::new());
    loop {
        let id = ic.u8()?;
        let n = usize::try_from(i32::from_le_bytes(ic.take(4)?.try_into().expect("4")))
            .map_err(|_| bad(F, "malformed inner header"))?;
        let v = ic.take(n)?;
        match id {
            0 => break,
            1 => sid = Some(le_u32(v)?),
            2 => skey = Some(v),
            3 => {
                // Counted, not only sized: millions of empty records would each cost
                // far more memory than their six bytes.
                if bins.len() >= MAX_BINARIES {
                    return Err(bad(F, "too many attachments"));
                }
                let (_flags, content) = v.split_first().ok_or_else(|| bad(F, "malformed binary"))?;
                bins.push(Zeroizing::new(content.to_vec()));
            }
            _ => {}
        }
    }
    let stream = Inner::new(
        sid.ok_or_else(|| bad(F, "no protected-value stream"))?,
        skey.ok_or_else(|| bad(F, "no protected-value key"))?,
    )?;
    Ok((stream, bins, ic.rest()))
}

/// Read a KeePass database: decrypt, check, and read its entries as a KeePass XML
/// export is read. A wrong password or key file is [`ImportError::WrongKey`].
pub fn read(data: &[u8], key: KdbxKey<'_>) -> Result<ImportSet, ImportError> {
    let h = read_header(data)?;
    let comp = composite(key)?;
    let transformed = transform(&h.kdf, &comp)?;
    let enc_key = sha256(&[h.master_seed, &transformed[..]]);
    let mut c = Cursor { data, at: h.len };
    let (xml, binaries, stream) = if h.major == 4 {
        let header = &data[..h.len];
        let want_hash = c.take(32)?;
        if sha256(&[header])[..] != *want_hash {
            return Err(bad(F, "the header is damaged"));
        }
        let hmac_key = sha512(&[h.master_seed, &transformed[..], &[1]]);
        let want_mac = c.take(32)?;
        if !bool::from(subtle::ConstantTimeEq::ct_eq(
            &block_mac(&hmac_key, u64::MAX, &[header])[..],
            want_mac,
        )) {
            return Err(wrong_key());
        }
        let mut body = Zeroizing::new(Vec::new());
        for index in 0u64.. {
            let mac = c.take(32)?;
            let len_bytes = c.take(4)?;
            let len = i32::from_le_bytes(len_bytes.try_into().expect("4"));
            let len = usize::try_from(len).map_err(|_| bad(F, "malformed block"))?;
            if len > MAX_BLOCK {
                return Err(bad(F, "a block is too large"));
            }
            let block = c.take(len)?;
            if !bool::from(subtle::ConstantTimeEq::ct_eq(
                &block_mac(&hmac_key, index, &[&index.to_le_bytes(), len_bytes, block])[..],
                mac,
            )) {
                return Err(bad(F, "a block is damaged"));
            }
            if len == 0 {
                if !c.rest().is_empty() {
                    return Err(bad(F, "data after the last block"));
                }
                break;
            }
            body.extend_from_slice(block);
        }
        let plain = decrypt(h.cipher, &enc_key, h.iv, &body)?;
        let plain = if h.gzip { gunzip(&plain)? } else { plain };
        let (stream, bins, rest) = inner_header(&plain)?;
        (Zeroizing::new(rest.to_vec()), bins, stream)
    } else {
        let plain = decrypt(h.cipher, &enc_key, h.iv, c.rest())?;
        let mut pc = Cursor { data: &plain, at: 0 };
        if h.stream_start.len() != 32 || pc.take(32)? != h.stream_start {
            return Err(wrong_key());
        }
        let mut body = Zeroizing::new(Vec::new());
        // Every byte up to the end is checked: block numbers in order, the final empty
        // block with an all-zero hash, nothing after it.
        for expect in 0u32.. {
            if pc.u32()? != expect {
                return Err(bad(F, "a block is damaged"));
            }
            let hash = pc.take(32)?;
            let len = pc.u32()? as usize;
            if len > MAX_BLOCK {
                return Err(bad(F, "a block is too large"));
            }
            if len == 0 {
                if hash.iter().any(|b| *b != 0) || !pc.rest().is_empty() {
                    return Err(bad(F, "a block is damaged"));
                }
                break;
            }
            let block = pc.take(len)?;
            if sha256(&[block])[..] != *hash {
                return Err(bad(F, "a block is damaged"));
            }
            body.extend_from_slice(block);
        }
        let body = if h.gzip { gunzip(&body)? } else { body };
        (body, Vec::new(), Inner::new(h.stream_id, h.stream_key)?)
    };
    let text = std::str::from_utf8(&xml).map_err(|_| bad(F, "the database's XML isn't UTF-8"))?;
    let mut doc = keepass::parse(text.trim_start_matches('\u{feff}'), F)?;
    if h.major == 3 {
        // KDBX 3 has no header MAC: the encrypted body carries a hash of the header
        // instead. Without it, the protected-value key (in the clear header) could be
        // changed and every protected value would read as something else.
        let want = doc
            .child("Meta")
            .and_then(|m| m.child("HeaderHash"))
            .map(|n| n.text().trim())
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                bad(
                    F,
                    "the header can't be checked (no header hash); save the file in KeePassXC first",
                )
            })?;
        let want = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, want)
            .map_err(|_| bad(F, "the header is damaged"))?;
        if sha256(&[&data[..h.len]])[..] != want[..] {
            return Err(bad(F, "the header is damaged"));
        }
    }
    let mut stream = stream;
    keepass::unprotect(&mut doc, &mut |b| stream.apply(b), F)?;
    keepass::read_doc(&doc, &binaries)
}

/// Check what can be checked without the key: signatures, version, outer header,
/// cipher, KDF parameters and their limits (no KDF is run). The KDBX major version.
pub fn check_header(data: &[u8]) -> Result<u16, ImportError> {
    let h = read_header(data)?;
    if ![CIPHER_AES256, CIPHER_CHACHA20].contains(&h.cipher) {
        return Err(ImportError::Unsupported(
            "this database uses a cipher Passback doesn't read".into(),
        ));
    }
    match &h.kdf {
        Kdf::Aes { rounds, .. } if *rounds > MAX_AES_ROUNDS => Err(ImportError::Unsupported(
            "the database's AES-KDF rounds are too high".into(),
        )),
        Kdf::Argon2 { m_kib, t, p, .. }
            if *m_kib > KdfParams::MAX.m_kib
                || *t > KdfParams::MAX.t
                || *p > KdfParams::MAX.p
                || *t == 0
                || *p == 0 =>
        {
            Err(ImportError::Unsupported(
                "the database's Argon2 settings are beyond what Passback accepts".into(),
            ))
        }
        _ => Ok(h.major),
    }
}

/// Whether `data` looks like a KDBX file (its signatures).
pub fn is_kdbx(data: &[u8]) -> bool {
    data.len() >= 8 && le_u32(&data[..4]).ok() == Some(SIG1) && le_u32(&data[4..8]).ok() == Some(SIG2)
}

// ---- writing ----------------------------------------------------------------------

/// One entry to write.
pub(crate) struct OutEntry<'a> {
    pub(crate) uuid: [u8; 16],
    pub(crate) item: &'a crate::item::Item,
    pub(crate) files: Vec<(String, Zeroizing<Vec<u8>>)>,
}

/// Characters XML 1.0 can't hold at all, not even as character references.
fn not_xml(c: char) -> bool {
    ((c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r')) || matches!(c, '\u{fffe}' | '\u{ffff}')
}

/// Escape `s` as XML text. A carriage return goes as a reference (a literal one would
/// be read back as a newline). False if `s` holds a character XML can't (written as
/// U+FFFD; the caller refuses the export).
fn esc(s: &str, out: &mut String) -> bool {
    let mut exact = true;
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\r' => out.push_str("&#13;"),
            c if not_xml(c) => {
                out.push('\u{fffd}');
                exact = false;
            }
            c => out.push(c),
        }
    }
    exact
}

fn b64(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// KDBX 4 time: seconds since 0001-01-01, little-endian, base64.
/// Seconds from 0001-01-01 to 1970-01-01 (KeePass counts from year 1).
const KP_EPOCH_S: i64 = 62_135_596_800;

fn kp_time(ms: u64) -> String {
    kp_seconds((ms / 1000) as i64 + KP_EPOCH_S)
}

fn kp_seconds(s: i64) -> String {
    b64(&s.max(0).to_le_bytes())
}

struct XmlOut<'s> {
    xml: Zeroizing<String>,
    stream: &'s mut Inner,
    /// Something couldn't be written exactly (see [`esc`]).
    lossy: bool,
}

impl XmlOut<'_> {
    fn raw(&mut self, s: &str) {
        self.xml.push_str(s);
    }
    fn text(&mut self, s: &str) {
        self.lossy |= !esc(s, &mut self.xml);
    }
    fn element(&mut self, name: &str, value: &str) {
        self.xml.push('<');
        self.xml.push_str(name);
        self.xml.push('>');
        self.lossy |= !esc(value, &mut self.xml);
        self.xml.push_str("</");
        self.xml.push_str(name);
        self.xml.push('>');
    }
    fn string(&mut self, key: &str, value: &str, protect: bool) {
        self.raw("<String><Key>");
        self.text(key);
        // A protected value is base64 of bytes: any text survives it exactly.
        if protect || value.chars().any(not_xml) {
            let mut b = Zeroizing::new(value.as_bytes().to_vec());
            self.stream.apply(&mut b);
            self.raw("</Key><Value Protected=\"True\">");
            let enc = Zeroizing::new(b64(&b));
            self.raw(&enc);
        } else {
            self.raw("</Key><Value>");
            self.text(value);
        }
        self.raw("</Value></String>");
    }
}

/// A KeePass string key not yet used in this entry (KeePass keys are unique).
fn unique_key(used: &mut Vec<String>, want: &str) -> String {
    let base = if want.trim().is_empty() { "field" } else { want.trim() };
    let mut k = base.to_owned();
    let mut n = 2;
    while used.iter().any(|u| u.eq_ignore_ascii_case(&k)) {
        k = format!("{base} ({n})");
        n += 1;
    }
    used.push(k.clone());
    k
}

fn write_entry(out: &mut XmlOut<'_>, e: &OutEntry<'_>, bins: &mut Vec<Zeroizing<Vec<u8>>>) {
    use crate::item::FieldKind;
    let it = e.item;
    out.raw("<Entry>");
    out.element("UUID", &b64(&e.uuid));
    out.element("Tags", &it.tags.join(";"));
    out.raw("<Times>");
    out.element("CreationTime", &kp_time(it.created));
    out.element("LastModificationTime", &kp_time(it.updated));
    out.element("LastAccessTime", &kp_time(it.updated));
    // Seconds since year 1, signed: an expiry before 1970 is a valid date too.
    let expiry = it.expires.as_deref().and_then(|d| {
        let mut p = d.split('-').map(|x| x.parse::<i64>().ok());
        let (y, m, dd) = (p.next()??, p.next()??, p.next()??);
        crate::reports::days_from_civil(y, m, dd)
            .checked_mul(86_400)?
            .checked_add(KP_EPOCH_S)
    });
    out.element("ExpiryTime", &expiry.map_or_else(|| kp_time(it.updated), kp_seconds));
    out.element("Expires", if expiry.is_some() { "True" } else { "False" });
    out.raw("</Times>");
    let mut used = vec![
        "Title".into(),
        "UserName".into(),
        "Password".into(),
        "URL".into(),
        "Notes".into(),
    ];
    let mut user = None;
    let mut pass = None;
    let mut otp = None;
    for f in &it.fields {
        let l = f.label.trim().to_ascii_lowercase();
        if user.is_none() && (l == "username" || l == "user name" || l == "login") && !it.is_secret(f) {
            user = Some(f.id.clone());
        } else if pass.is_none() && l == "password" && it.is_secret(f) {
            pass = Some(f.id.clone());
        } else if otp.is_none() && f.kind == FieldKind::Totp {
            otp = Some(f.id.clone());
        }
    }
    let value_of = |id: &Option<String>| {
        id.as_ref()
            .and_then(|i| it.fields.iter().find(|f| &f.id == i))
            .map_or("", |f| f.value.as_str())
    };
    out.string("Title", &it.title, false);
    out.string("UserName", value_of(&user), false);
    out.string("Password", value_of(&pass), true);
    out.string("URL", it.urls.first().map_or("", |u| u.url.as_str()), false);
    out.string("Notes", it.notes.as_deref().map_or("", |n| n.as_str()), false);
    for (i, u) in it.urls.iter().enumerate().skip(1) {
        let k = unique_key(&mut used, &format!("KP2A_URL_{i}"));
        out.string(&k, &u.url, false);
    }
    if let Some(f) = otp.as_ref().and_then(|i| it.fields.iter().find(|f| &f.id == i)) {
        let k = unique_key(&mut used, "otp");
        // Parsed and written out again: a `steam://` seed, an upper-case scheme or a bare
        // secret all become one URI KeePass(XC) and this reader understand. A value
        // that doesn't parse goes as it is (the reader keeps it as a secret).
        let uri = match crate::otp::Otp::parse(f.value.trim()) {
            Ok(o) => o.to_otpauth(),
            Err(_) => Zeroizing::new(f.value.to_string()),
        };
        out.string(&k, &uri, true);
    }
    for f in &it.fields {
        if Some(&f.id) == user.as_ref() || Some(&f.id) == pass.as_ref() || Some(&f.id) == otp.as_ref() {
            continue;
        }
        // A name KeePass (and this reader) give a meaning (a TOTP setting, an extra
        // URL) is kept from it: the field would come back as something else.
        let reserved = {
            // As it will be written (`unique_key` trims).
            let l = f.label.trim().to_ascii_lowercase();
            l == "otp" || l.starts_with("timeotp-") || l.starts_with("kp2a_url")
        };
        let label = if reserved {
            format!("field: {}", f.label)
        } else {
            f.label.clone()
        };
        let k = unique_key(&mut used, &label);
        out.string(&k, &f.value, it.is_secret(f));
    }
    let mut names: Vec<String> = Vec::new();
    for (name, data) in &e.files {
        let k = unique_key(&mut names, name);
        out.raw("<Binary><Key>");
        out.text(&k);
        out.raw(&format!("</Key><Value Ref=\"{}\"/></Binary>", bins.len()));
        bins.push(Zeroizing::new(data.to_vec()));
    }
    out.raw("</Entry>");
}

/// A folder tree of entries (folder path segments -> subtree).
#[derive(Default)]
struct Tree<'a> {
    entries: Vec<&'a OutEntry<'a>>,
    groups: std::collections::BTreeMap<String, Tree<'a>>,
}

fn write_group(
    out: &mut XmlOut<'_>,
    name: &str,
    t: &Tree<'_>,
    bins: &mut Vec<Zeroizing<Vec<u8>>>,
) -> Result<(), ImportError> {
    let id: [u8; 16] = passback_crypto::rand::array().map_err(|e| bad(F, e.to_string()))?;
    out.raw("<Group>");
    out.element("UUID", &b64(&id));
    out.element("Name", name);
    for e in &t.entries {
        write_entry(out, e, bins);
    }
    for (n, sub) in &t.groups {
        write_group(out, n, sub, bins)?;
    }
    out.raw("</Group>");
    Ok(())
}

/// Write a KDBX 4 database holding `entries` (grouped by their folders), protected
/// by `password` through Argon2id with `kdf`.
pub(crate) fn write(
    entries: &[OutEntry<'_>],
    password: &str,
    kdf: KdfParams,
) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    // What the reader accepts back (KeePassXC has no lower limit).
    if entries.iter().map(|e| e.files.len()).sum::<usize>() > MAX_BINARIES {
        return Err(ImportError::TooLarge(
            "more than 10,000 attachments for one KeePass database",
        ));
    }
    // Every field comes back as one (plus the user name and password the reader
    // always makes): no more than an imported item may have.
    // URLs XML can't hold are written protected and come back as secret fields.
    let fields_back =
        |it: &crate::item::Item| it.fields.len() + 2 + it.urls.iter().filter(|u| u.url.chars().any(not_xml)).count();
    if entries.iter().any(|e| fields_back(e.item) > super::MAX_IMPORT_FIELDS) {
        return Err(ImportError::TooLarge(
            "an item has more fields than a KeePass import takes (998)",
        ));
    }
    // KeePass separates tags with ';' or ',': a tag holding one can't come back whole.
    if entries
        .iter()
        .any(|e| e.item.tags.iter().any(|t| t.contains([';', ','])))
    {
        return Err(ImportError::Unsupported(
            "a tag holds ';' or ',', which KeePass reads as two tags; rename it first".into(),
        ));
    }
    // Groups nest one per folder level inside a few fixed elements; the reader refuses
    // XML nested deeper than it accepts.
    let too_deep = entries.iter().any(|e| {
        e.item
            .folder
            .as_deref()
            .unwrap_or("")
            .split('/')
            .filter(|s| !s.is_empty())
            .count()
            > MAX_FOLDER_DEPTH
    });
    if too_deep {
        return Err(ImportError::TooLarge("a folder nested more than 200 levels deep"));
    }
    // The reader counts each attachment twice (the pool's copy and the entry's)
    // against its import budget.
    let bytes: u64 = entries.iter().flat_map(|e| &e.files).map(|(_, d)| d.len() as u64).sum();
    if bytes.saturating_mul(2) > super::MAX_IMPORT_ATTACHMENTS {
        return Err(ImportError::TooLarge(
            "more than 256 MiB of attachments for one KeePass database (export one vault at a time with --in)",
        ));
    }
    let rand = |e: passback_crypto::Error| bad(F, e.to_string());
    let master_seed: [u8; 32] = passback_crypto::rand::array().map_err(rand)?;
    let iv: [u8; 12] = passback_crypto::rand::array().map_err(rand)?;
    let salt: [u8; 32] = passback_crypto::rand::array().map_err(rand)?;
    let stream_key: Zeroizing<[u8; 64]> = Zeroizing::new(passback_crypto::rand::array().map_err(rand)?);

    // Outer header.
    let mut dict = Vec::new();
    dict.extend_from_slice(&0x0100u16.to_le_bytes());
    let mut item = |t: u8, name: &str, v: &[u8]| {
        dict.push(t);
        dict.extend_from_slice(&(name.len() as u32).to_le_bytes());
        dict.extend_from_slice(name.as_bytes());
        dict.extend_from_slice(&(v.len() as u32).to_le_bytes());
        dict.extend_from_slice(v);
    };
    item(0x42, "$UUID", &KDF_ARGON2ID);
    item(0x42, "S", &salt);
    item(0x04, "P", &kdf.p.to_le_bytes());
    item(0x05, "M", &(u64::from(kdf.m_kib) * 1024).to_le_bytes());
    item(0x05, "I", &u64::from(kdf.t).to_le_bytes());
    item(0x04, "V", &0x13u32.to_le_bytes());
    dict.push(0);
    let mut header = Vec::new();
    header.extend_from_slice(&SIG1.to_le_bytes());
    header.extend_from_slice(&SIG2.to_le_bytes());
    header.extend_from_slice(&0u16.to_le_bytes());
    header.extend_from_slice(&4u16.to_le_bytes());
    let mut field = |id: u8, v: &[u8]| {
        header.push(id);
        header.extend_from_slice(&(v.len() as u32).to_le_bytes());
        header.extend_from_slice(v);
    };
    field(2, &CIPHER_CHACHA20);
    field(3, &1u32.to_le_bytes());
    field(4, &master_seed);
    field(7, &iv);
    field(11, &dict);
    field(0, b"\r\n\r\n");

    // XML, with protected values XORed in document order.
    let mut stream = Inner::new(3, &stream_key[..])?;
    let mut bins = Vec::new();
    let mut tree = Tree::default();
    for e in entries {
        let mut t = &mut tree;
        for seg in e
            .item
            .folder
            .as_deref()
            .unwrap_or("")
            .split('/')
            .filter(|s| !s.is_empty())
        {
            t = t.groups.entry(seg.to_owned()).or_default();
        }
        t.entries.push(e);
    }
    let xml = {
        let mut out = XmlOut {
            xml: Zeroizing::new(String::with_capacity(4096)),
            stream: &mut stream,
            lossy: false,
        };
        out.raw("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile><Meta>");
        out.element("Generator", "Passback");
        out.element("DatabaseName", "Passback export");
        out.raw("<MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectUserName>False</ProtectUserName>\
                 <ProtectPassword>True</ProtectPassword><ProtectURL>False</ProtectURL><ProtectNotes>False</ProtectNotes>\
                 </MemoryProtection></Meta><Root>");
        write_group(&mut out, "Passback", &tree, &mut bins)?;
        out.raw("</Root></KeePassFile>");
        // As many elements as the reader takes (every '<' here starts a tag or ends
        // one: text has '<' escaped).
        let b = out.xml.as_bytes();
        let elements = b
            .windows(2)
            .filter(|w| w[0] == b'<' && w[1] != b'/' && w[1] != b'?')
            .count();
        if elements > keepass::MAX_NODES {
            return Err(ImportError::TooLarge(
                "too many items and fields for one KeePass database (export one vault at a time with --in)",
            ));
        }
        if out.lossy {
            return Err(ImportError::Unsupported(
                "a name, tag or folder holds control characters a KeePass file can't hold".into(),
            ));
        }
        out.xml
    };

    // Inner header + XML, gzip, encrypt.
    let mut plain = Zeroizing::new(Vec::with_capacity(xml.len() + 256));
    let mut inner = |id: u8, v: &[&[u8]]| {
        let n: usize = v.iter().map(|p| p.len()).sum();
        plain.push(id);
        plain.extend_from_slice(&(n as i32).to_le_bytes());
        for p in v {
            plain.extend_from_slice(p);
        }
    };
    inner(1, &[&3u32.to_le_bytes()]);
    inner(2, &[&stream_key[..]]);
    for b in &bins {
        inner(3, &[&[0u8], b]);
    }
    inner(0, &[]);
    plain.extend_from_slice(xml.as_bytes());
    // The reader decompresses at most this much.
    if plain.len() as u64 > MAX_UNZIPPED {
        return Err(ImportError::TooLarge(
            "the KeePass database would be over 1 GiB uncompressed (export one vault at a time with --in)",
        ));
    }
    // (The binary's allocator wipes the encoder's growing buffer as it moves.)
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&plain).map_err(|_| bad(F, "compression failed"))?;
    let mut body = Zeroizing::new(gz.finish().map_err(|_| bad(F, "compression failed"))?);
    let comp = composite(KdbxKey {
        password: Some(password),
        key_file: None,
    })?;
    let kdf_spec = Kdf::Argon2 {
        id: true,
        salt: salt.to_vec(),
        m_kib: kdf.m_kib,
        t: kdf.t,
        p: kdf.p,
        version: 0x13,
    };
    let transformed = transform(&kdf_spec, &comp)?;
    let enc_key = sha256(&[&master_seed, &transformed[..]]);
    chacha20::ChaCha20::new((&*enc_key).into(), (&iv).into()).apply_keystream(&mut body);

    // Header hash and HMAC, then HMAC'd blocks.
    let hmac_key = sha512(&[&master_seed, &transformed[..], &[1]]);
    let mut file = Zeroizing::new(Vec::with_capacity(
        header.len() + body.len() + 64 + (body.len() / BLOCK + 2) * 36,
    ));
    file.extend_from_slice(&header);
    file.extend_from_slice(&sha256(&[&header])[..]);
    file.extend_from_slice(&block_mac(&hmac_key, u64::MAX, &[&header]));
    for (index, chunk) in (0u64..).zip(body.chunks(BLOCK).chain(std::iter::once(&[][..]))) {
        let len = (chunk.len() as i32).to_le_bytes();
        file.extend_from_slice(&block_mac(&hmac_key, index, &[&index.to_le_bytes(), &len, chunk]));
        file.extend_from_slice(&len);
        file.extend_from_slice(chunk);
    }
    // Never a file `import` would refuse for its size.
    if file.len() as u64 > super::MAX_IMPORT {
        return Err(ImportError::TooLarge(
            "the KeePass database would be over 256 MiB (export one vault at a time with --in)",
        ));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_files_follow_keepass_rules() {
        let raw = [7u8; 32];
        assert_eq!(*key_file_key(&raw).unwrap(), raw);
        let hex = hex::encode([9u8; 32]);
        assert_eq!(*key_file_key(hex.as_bytes()).unwrap(), [9u8; 32]);
        let other = b"any file at all";
        assert_eq!(*key_file_key(other).unwrap(), *sha256(&[other]));
        let v1 = format!(
            "<?xml version=\"1.0\"?><KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{}</Data></Key></KeyFile>",
            b64(&[3u8; 32])
        );
        assert_eq!(*key_file_key(v1.as_bytes()).unwrap(), [3u8; 32]);
        let k = [5u8; 32];
        let hash = hex::encode(&sha256(&[&k])[..4]).to_uppercase();
        let v2 = format!(
            "<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash=\"{hash}\">{}</Data></Key></KeyFile>",
            hex::encode(k)
        );
        assert_eq!(*key_file_key(v2.as_bytes()).unwrap(), k);
        let bad_hash = v2.replace(&hash, "00000000");
        assert!(key_file_key(bad_hash.as_bytes()).is_err());
    }

    #[test]
    fn hostile_kdf_settings_are_refused_before_any_work() {
        let aes = Kdf::Aes {
            seed: [0; 32],
            rounds: u64::MAX,
        };
        assert!(matches!(transform(&aes, &[0; 32]), Err(ImportError::Unsupported(_))));
        let argon = Kdf::Argon2 {
            id: false,
            salt: vec![0; 32],
            m_kib: u32::MAX,
            t: 2,
            p: 1,
            version: 0x13,
        };
        assert!(matches!(transform(&argon, &[0; 32]), Err(ImportError::Unsupported(_))));
    }

    /// What breaks without it: a small compressed inner header of empty binaries
    /// makes the reader allocate gigabytes of bookkeeping.
    #[test]
    fn an_inner_header_with_too_many_binaries_is_refused() {
        let header = |n: usize| {
            let mut b = Vec::new();
            let mut rec = |id: u8, v: &[u8]| {
                b.push(id);
                b.extend_from_slice(&(v.len() as i32).to_le_bytes());
                b.extend_from_slice(v);
            };
            rec(1, &3u32.to_le_bytes());
            rec(2, &[7; 64]);
            for _ in 0..n {
                rec(3, &[0]);
            }
            rec(0, &[]);
            b.extend_from_slice(b"<KeePassFile/>");
            b
        };
        let ok = header(MAX_BINARIES);
        let (_, bins, rest) = inner_header(&ok).unwrap();
        assert_eq!((bins.len(), rest), (MAX_BINARIES, &b"<KeePassFile/>"[..]));
        assert!(inner_header(&header(MAX_BINARIES + 1)).is_err());
    }

    /// What breaks without it: an export with more attachments than the reader takes
    /// succeeds and then can't be imported back.
    #[test]
    fn an_export_the_reader_would_refuse_is_refused() {
        let item = crate::item::Item::new(crate::item::ItemType::Note, "many", 1);
        let files = |n: usize| (0..n).map(|i| (format!("f{i}"), Zeroizing::new(vec![1u8]))).collect();
        let kdf = KdfParams::MIN;
        let one = |n| {
            write(
                &[OutEntry {
                    uuid: [1; 16],
                    item: &item,
                    files: files(n),
                }],
                "pw",
                kdf,
            )
        };
        assert!(matches!(one(MAX_BINARIES + 1), Err(ImportError::TooLarge(_))));
        let out = one(MAX_BINARIES).unwrap();
        assert!(
            read(
                &out,
                KdbxKey {
                    password: Some("pw"),
                    key_file: None
                }
            )
            .is_ok()
        );
    }

    /// What breaks without it: an export that succeeds but changes text (a carriage
    /// return read back as a newline, a NUL as U+FFFD), nests folders deeper than the
    /// reader takes, or holds more attachment bytes than it accepts.
    #[test]
    fn exports_are_exact_or_refused() {
        use crate::item::{FieldKind, Item, ItemType};
        let kdf = KdfParams::MIN;
        let key = || KdbxKey {
            password: Some("pw"),
            key_file: None,
        };
        let export = |item: &Item, files: Vec<(String, Zeroizing<Vec<u8>>)>| {
            write(
                &[OutEntry {
                    uuid: [1; 16],
                    item,
                    files,
                }],
                "pw",
                kdf,
            )
        };
        // Names (title, labels, tags, folders) can't hold control characters in a
        // valid item; values can.
        let mut it = Item::new(ItemType::Login, "title", 1);
        it.notes = Some(Zeroizing::new("a\0b\rc\r\nd".into()));
        it.set_field("username", Zeroizing::new("u\rser".into()), None).unwrap();
        it.set_field("comment", Zeroizing::new("x\u{1}y\rz".into()), Some(FieldKind::Text))
            .unwrap();
        it.folder = Some("A/C".into());
        let set = read(&export(&it, Vec::new()).unwrap(), key()).unwrap();
        let back = &set.items[0].item;
        assert_eq!(back.notes.as_deref().map(|n| n.as_str()), Some("a\0b\rc\r\nd"));
        assert_eq!(back.field("username").unwrap().value.as_str(), "u\rser");
        assert_eq!(back.field("comment").unwrap().value.as_str(), "x\u{1}y\rz");
        assert_eq!(back.folder.as_deref(), Some("A/C"));
        // Field names KeePass reads as TOTP settings or extra URLs come back as fields
        // (spaces around them too: the written name is trimmed).
        let mut special = Item::new(ItemType::Login, "special", 1);
        special
            .set_field(
                " TimeOtp-Secret-Base32",
                Zeroizing::new("abc def".into()),
                Some(FieldKind::Secret),
            )
            .unwrap();
        special
            .set_field("KP2A_URL_7 ", Zeroizing::new("not a url".into()), Some(FieldKind::Text))
            .unwrap();
        let set = read(&export(&special, Vec::new()).unwrap(), key()).unwrap();
        let back = &set.items[0].item;
        assert!(back.urls.is_empty());
        assert!(
            back.fields
                .iter()
                .any(|f| f.value.as_str() == "abc def" && back.is_secret(f))
        );
        assert!(back.fields.iter().any(|f| f.value.as_str() == "not a url"));
        assert!(!back.fields.iter().any(|f| f.kind == FieldKind::Totp));
        // A tag KeePass would split is refused, not split.
        let mut split = Item::new(ItemType::Note, "t", 1);
        split.tags = vec!["work,urgent".into()];
        assert!(matches!(export(&split, Vec::new()), Err(ImportError::Unsupported(_))));
        // A name XML can't hold at all (only in an invalid item) is refused, not changed.
        let mut bad_tag = Item::new(ItemType::Note, "t", 1);
        bad_tag.tags = vec!["a\u{1}b".into()];
        assert!(matches!(export(&bad_tag, Vec::new()), Err(ImportError::Unsupported(_))));
        // Folder depth: the most the reader nests, and one more.
        let mut deep = Item::new(ItemType::Note, "deep", 1);
        deep.folder = Some(vec!["f"; MAX_FOLDER_DEPTH].join("/"));
        let set = read(&export(&deep, Vec::new()).unwrap(), key()).unwrap();
        assert_eq!(set.items[0].item.folder, deep.folder);
        deep.folder = Some(vec!["f"; MAX_FOLDER_DEPTH + 1].join("/"));
        assert!(matches!(export(&deep, Vec::new()), Err(ImportError::TooLarge(_))));
        // Attachment bytes the reader would refuse (it counts each twice).
        let shallow = Item::new(ItemType::Note, "files", 1);
        let big = (0..11)
            .map(|i| (format!("f{i}"), Zeroizing::new(vec![0u8; 24 << 20])))
            .collect();
        assert!(matches!(
            export(&shallow, big),
            Err(ImportError::TooLarge(m)) if m.contains("attachments")
        ));
        // More fields than an import takes.
        let max = crate::transfer::MAX_IMPORT_FIELDS;
        let mut many = Item::new(ItemType::Note, "fields", 1);
        for i in 0..max {
            many.set_field(&format!("f{i}"), Zeroizing::new("v".into()), Some(FieldKind::Text))
                .unwrap();
        }
        assert!(matches!(export(&many, Vec::new()), Err(ImportError::TooLarge(m)) if m.contains("fields")));
        many.fields.truncate(max - 2);
        assert!(read(&export(&many, Vec::new()).unwrap(), key()).is_ok());
        // URLs written protected count as the fields they come back as.
        let mut urls = Item::new(ItemType::Login, "urls", 1);
        for i in 0..max {
            let mut u: crate::item::ItemUrl = serde_json::from_str(r#"{"url":"x"}"#).unwrap();
            u.url = format!("https://x{i}.example/\u{1}");
            urls.urls.push(u);
        }
        assert!(matches!(export(&urls, Vec::new()), Err(ImportError::TooLarge(m)) if m.contains("fields")));
    }

    /// What breaks without it: a Steam seed, an upper-case URI or a bare secret is
    /// exported as an otpauth URI with the whole value as its secret, and comes back
    /// as something that makes no codes (or the wrong ones).
    #[test]
    fn one_time_password_seeds_survive_an_export() {
        use crate::{
            item::{FieldKind, Item, ItemType},
            otp::Otp,
        };
        const B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        for seed in [
            format!("steam://{B32}"),
            format!("OTPAUTH://TOTP/x?secret={B32}&digits=8&period=60"),
            B32.to_owned(),
            format!("otpauth://totp/x?secret={B32}&algorithm=SHA256"),
        ] {
            let mut it = Item::new(ItemType::Login, "otp", 1);
            it.set_field("one-time password", Zeroizing::new(seed.clone()), Some(FieldKind::Totp))
                .unwrap();
            let out = write(
                &[OutEntry {
                    uuid: [1; 16],
                    item: &it,
                    files: Vec::new(),
                }],
                "pw",
                KdfParams::MIN,
            )
            .unwrap();
            let set = read(
                &out,
                KdbxKey {
                    password: Some("pw"),
                    key_file: None,
                },
            )
            .unwrap();
            let back = &set.items[0].item;
            let f = back
                .fields
                .iter()
                .find(|f| f.kind == FieldKind::Totp)
                .expect("a one-time password field");
            let (a, b) = (Otp::parse(&seed).unwrap(), Otp::parse(&f.value).unwrap());
            assert_eq!(a.kind, b.kind, "{seed}");
            assert_eq!(a.fingerprint(), b.fingerprint(), "{seed}");
        }
    }

    #[test]
    fn not_a_kdbx_file_and_truncations_are_errors_not_panics() {
        assert!(
            read(
                b"hello",
                KdbxKey {
                    password: Some("x"),
                    key_file: None
                }
            )
            .is_err()
        );
        let mut h = Vec::new();
        h.extend_from_slice(&SIG1.to_le_bytes());
        h.extend_from_slice(&SIG2.to_le_bytes());
        h.extend_from_slice(&0u16.to_le_bytes());
        h.extend_from_slice(&9u16.to_le_bytes());
        assert!(matches!(
            read(
                &h,
                KdbxKey {
                    password: Some("x"),
                    key_file: None
                }
            ),
            Err(ImportError::Unsupported(_))
        ));
        for n in 0..h.len() {
            assert!(
                read(
                    &h[..n],
                    KdbxKey {
                        password: Some("x"),
                        key_file: None
                    }
                )
                .is_err()
            );
        }
    }
}

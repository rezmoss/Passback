//! The per-device audit log: an append-only, hash-chained record of every access.
//!
//! File layout: `"PBAUDIT1" || account_id (16) || device_id (16)`, then records, each
//! `u32 length || body`. Body kinds:
//!
//! - `1` entry: `u64 seq || prev (32) || sealed event`. The event (time, action,
//!   vault, item, client, detail) is sealed with the audit key (purpose
//!   `audit-entry`, aad = account id, device id, seq, prev), so who opened what stays
//!   as secret as the vault itself.
//! - `2` failed unlock: `u64 seq || prev (32) || u64 time_ms || client`. Written
//!   before any key exists, so it is plaintext and unauthenticated on its own; the
//!   next entry chains over it and the next signed checkpoint covers it.
//! - `3` checkpoint: `u64 count || hash (32) || signature`: the identity key signs
//!   (context `audit-checkpoint`) that the first `count` chained records hash to
//!   `hash`. Checkpoints are not chained themselves.
//!
//! Chain: `h0 = H("passback/v1/audit-genesis", account_id, device_id)`,
//! `h(n+1) = H("passback/v1/audit-chain", h(n), body)` over every entry and failed
//! unlock; each one's `seq` is its position and its `prev` must equal the hash
//! before it. Editing, reordering or removing a record breaks the chain (or an
//! entry's seal); cutting the end off is caught by the head kept in device state.

use passback_crypto::{
    aead::{self, SealedBox},
    hash,
    keys::{AccountKey, Id},
    sign::{SIGNATURE_LEN, SigningKey, VerifyingKey},
    wire::{Reader, Writer},
};
use zeroize::Zeroizing;

use crate::{FormatError, Result};

/// File magic.
pub const MAGIC: &[u8; 8] = b"PBAUDIT1";
/// Bytes before the first record.
pub const HEADER_LEN: usize = 8 + 16 + 16;
/// Largest record body.
pub const MAX_RECORD: usize = 64 * 1024;
/// Longest action name.
pub const MAX_ACTION: usize = 32;
/// Longest client description.
pub const MAX_CLIENT: usize = 64;
/// Longest detail text.
pub const MAX_DETAIL: usize = 1024;
/// A signed checkpoint follows every this many chained records.
pub const CHECKPOINT_EVERY: u64 = 64;

const PURPOSE: &str = "audit-entry";
const SIG_CONTEXT: &str = "audit-checkpoint";
const KIND_ENTRY: u8 = 1;
const KIND_FAILED: u8 = 2;
const KIND_CHECKPOINT: u8 = 3;

fn bad(what: &'static str) -> FormatError {
    FormatError::Audit(what)
}

/// One audited access, as written by the device that made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Milliseconds since the Unix epoch.
    pub time_ms: u64,
    /// What happened (`unlock`, `reveal`, `edit`...). Short ASCII.
    pub action: String,
    /// The vault it concerned, if one.
    pub vault: Option<Id>,
    /// The item it concerned, if one.
    pub item: Option<Id>,
    /// Who asked (`cli`, `shell`...).
    pub client: String,
    /// Anything else worth knowing (a field label, a file name). Never a secret value.
    pub detail: String,
}

fn check_text(s: &str, max: usize, what: &'static str) -> Result<()> {
    if s.len() > max || s.chars().any(char::is_control) {
        return Err(bad(what));
    }
    Ok(())
}

impl Event {
    fn check(&self) -> Result<()> {
        if self.action.is_empty() || !self.action.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
            return Err(bad("action name"));
        }
        check_text(&self.action, MAX_ACTION, "action name")?;
        check_text(&self.client, MAX_CLIENT, "client")?;
        check_text(&self.detail, MAX_DETAIL, "detail")
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new();
        w.u64(self.time_ms).bytes(self.action.as_bytes());
        for id in [&self.vault, &self.item] {
            match id {
                Some(id) => w.u8(1).fixed(id),
                None => w.u8(0),
            };
        }
        w.bytes(self.client.as_bytes()).bytes(self.detail.as_bytes());
        Zeroizing::new(w.finish())
    }

    fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let time_ms = r.u64()?;
        let action = text(r.bytes(MAX_ACTION)?)?;
        let mut id = || -> Result<Option<Id>> {
            match r.u8()? {
                0 => Ok(None),
                1 => Ok(Some(r.fixed()?)),
                _ => Err(bad("event id flag")),
            }
        };
        let (vault, item) = (id()?, id()?);
        let client = text(r.bytes(MAX_CLIENT)?)?;
        let detail = text(r.bytes(MAX_DETAIL)?)?;
        r.finish()?;
        let e = Self {
            time_ms,
            action,
            vault,
            item,
            client,
            detail,
        };
        e.check()?;
        Ok(e)
    }
}

fn text(b: &[u8]) -> Result<String> {
    String::from_utf8(b.to_vec()).map_err(|_| bad("text is not UTF-8"))
}

/// One record of the file, decoded but not yet checked against the chain or keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// A sealed event.
    Entry {
        /// Position in the chain.
        seq: u64,
        /// Chain hash before this record.
        prev: [u8; 32],
        /// The sealed [`Event`].
        sealed: SealedBox,
    },
    /// An unlock that failed (no key, so in the clear).
    Failed {
        /// Position in the chain.
        seq: u64,
        /// Chain hash before this record.
        prev: [u8; 32],
        /// When.
        time_ms: u64,
        /// Who tried.
        client: String,
    },
    /// A signed statement of the chain hash after `count` records.
    Checkpoint {
        /// Chained records covered.
        count: u64,
        /// Chain hash after them.
        hash: [u8; 32],
        /// Composite signature by the account identity.
        signature: Vec<u8>,
    },
}

impl Record {
    /// Body bytes (without the length prefix).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match self {
            Record::Entry { seq, prev, sealed } => {
                w.u8(KIND_ENTRY).u64(*seq).fixed(prev);
                sealed.encode(&mut w);
            }
            Record::Failed {
                seq,
                prev,
                time_ms,
                client,
            } => {
                w.u8(KIND_FAILED)
                    .u64(*seq)
                    .fixed(prev)
                    .u64(*time_ms)
                    .bytes(client.as_bytes());
            }
            Record::Checkpoint { count, hash, signature } => {
                w.u8(KIND_CHECKPOINT).u64(*count).fixed(hash).bytes(signature);
            }
        }
        w.finish()
    }

    /// Decode one body.
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() > MAX_RECORD {
            return Err(FormatError::Limit("audit record"));
        }
        let mut r = Reader::new(b);
        let rec = match r.u8()? {
            KIND_ENTRY => Record::Entry {
                seq: r.u64()?,
                prev: r.fixed()?,
                sealed: SealedBox::decode(&mut r, MAX_RECORD)?,
            },
            KIND_FAILED => {
                let (seq, prev, time_ms) = (r.u64()?, r.fixed()?, r.u64()?);
                let client = text(r.bytes(MAX_CLIENT)?)?;
                check_text(&client, MAX_CLIENT, "client")?;
                Record::Failed {
                    seq,
                    prev,
                    time_ms,
                    client,
                }
            }
            KIND_CHECKPOINT => {
                let (count, hash) = (r.u64()?, r.fixed()?);
                let signature = r.bytes(SIGNATURE_LEN)?.to_vec();
                if signature.len() != SIGNATURE_LEN {
                    return Err(bad("checkpoint signature length"));
                }
                Record::Checkpoint { count, hash, signature }
            }
            _ => return Err(bad("unknown record kind")),
        };
        r.finish()?;
        Ok(rec)
    }

    /// Length-prefixed bytes, as appended to the file.
    pub fn framed(&self) -> Vec<u8> {
        let body = self.encode();
        let mut out = Vec::with_capacity(4 + body.len());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        out
    }
}

/// The file header for an account on a device.
pub fn header(account_id: &Id, device_id: &Id) -> Vec<u8> {
    let mut h = Vec::with_capacity(HEADER_LEN);
    h.extend_from_slice(MAGIC);
    h.extend_from_slice(account_id);
    h.extend_from_slice(device_id);
    h
}

/// A file split into its header ids and records, structure only (no chain, keys or
/// signatures checked). `end` is each record's end offset in the file.
#[derive(Debug)]
pub struct Parsed {
    /// Account the log belongs to.
    pub account_id: Id,
    /// Device that wrote it.
    pub device_id: Id,
    /// Records with their end offsets.
    pub records: Vec<(Record, u64)>,
}

/// Split a whole file. A record cut short at the end (a write that never finished)
/// is an error like any other damage; callers decide what to do.
pub fn parse(bytes: &[u8]) -> Result<Parsed> {
    parse_from(bytes, HEADER_LEN)
}

/// [`parse`] starting at byte `start` (a record boundary): the header is still read
/// and returned, records before `start` are skipped unread.
pub fn parse_from(bytes: &[u8], start: usize) -> Result<Parsed> {
    if bytes.len() < HEADER_LEN || &bytes[..8] != MAGIC {
        return Err(bad("not an audit log"));
    }
    if start < HEADER_LEN || start > bytes.len() {
        return Err(bad("audit log is shorter than recorded"));
    }
    let account_id: Id = bytes[8..24].try_into().expect("length checked");
    let device_id: Id = bytes[24..40].try_into().expect("length checked");
    let mut records = Vec::new();
    let mut at = start;
    while at < bytes.len() {
        let Some(len) = bytes.get(at..at + 4) else {
            return Err(bad("record cut short"));
        };
        let len = u32::from_be_bytes(len.try_into().expect("4 bytes")) as usize;
        if len > MAX_RECORD {
            return Err(FormatError::Limit("audit record"));
        }
        let Some(body) = bytes.get(at + 4..at + 4 + len) else {
            return Err(bad("record cut short"));
        };
        at += 4 + len;
        records.push((Record::decode(body)?, at as u64));
    }
    Ok(Parsed {
        account_id,
        device_id,
        records,
    })
}

/// The audit key: from the account key, for this account only.
pub fn audit_key(ak: &AccountKey, account_id: &Id) -> passback_crypto::Key32 {
    hash::hkdf_key(ak.key().expose(), account_id, b"passback/v1/audit-key")
}

fn entry_aad(account_id: &Id, device_id: &Id, seq: u64, prev: &[u8; 32]) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(account_id).bytes(device_id).u64(seq).bytes(prev);
    w.finish()
}

fn checkpoint_msg(account_id: &Id, device_id: &Id, count: u64, hash: &[u8; 32]) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(account_id).bytes(device_id).u64(count).bytes(hash);
    w.finish()
}

/// Where a chain stands: how many records are chained and their hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chain {
    /// Account.
    pub account_id: Id,
    /// Device.
    pub device_id: Id,
    /// Chained records so far (the next one's seq).
    pub count: u64,
    /// Hash after them.
    pub hash: [u8; 32],
}

impl Chain {
    /// An empty log's chain.
    pub fn new(account_id: Id, device_id: Id) -> Self {
        Self {
            account_id,
            device_id,
            count: 0,
            hash: hash::sha256_labeled("passback/v1/audit-genesis", &[&account_id, &device_id]),
        }
    }

    /// The next entry for `event`, sealed with `key` (see [`audit_key`]).
    pub fn entry(&self, key: &passback_crypto::Key32, event: &Event) -> Result<Record> {
        event.check()?;
        let aad = entry_aad(&self.account_id, &self.device_id, self.count, &self.hash);
        Ok(Record::Entry {
            seq: self.count,
            prev: self.hash,
            sealed: aead::seal(key, PURPOSE, &aad, &event.encode())?,
        })
    }

    /// The next failed-unlock record.
    pub fn failed(&self, time_ms: u64, client: &str) -> Result<Record> {
        check_text(client, MAX_CLIENT, "client")?;
        Ok(Record::Failed {
            seq: self.count,
            prev: self.hash,
            time_ms,
            client: client.to_owned(),
        })
    }

    /// A checkpoint over everything chained so far.
    pub fn checkpoint(&self, signer: &SigningKey) -> Result<Record> {
        let msg = checkpoint_msg(&self.account_id, &self.device_id, self.count, &self.hash);
        Ok(Record::Checkpoint {
            count: self.count,
            hash: self.hash,
            signature: signer.sign(SIG_CONTEXT, &msg)?,
        })
    }

    /// Advance over `rec`. Entries and failed unlocks must come next in the chain; a
    /// checkpoint must state exactly this point and carry a valid signature by
    /// `signer`.
    pub fn apply(&mut self, rec: &Record, signer: &VerifyingKey) -> Result<()> {
        match rec {
            Record::Entry { .. } | Record::Failed { .. } => self.apply_unsigned(rec)?,
            Record::Checkpoint { count, hash, signature } => {
                if *count != self.count || *hash != self.hash {
                    return Err(bad("audit checkpoint does not match the chain"));
                }
                let msg = checkpoint_msg(&self.account_id, &self.device_id, *count, hash);
                signer.verify(SIG_CONTEXT, &msg, signature)?;
            }
        }
        Ok(())
    }

    /// [`Chain::apply`] for an entry or failed unlock without any key: only the chain
    /// links are checked. For appending a failed unlock, which happens before any key
    /// exists; the next writer with the keys checks everything.
    pub fn apply_unsigned(&mut self, rec: &Record) -> Result<()> {
        match rec {
            Record::Checkpoint { .. } => Err(bad("a checkpoint needs its signer")),
            Record::Entry { seq, prev, .. } | Record::Failed { seq, prev, .. } => {
                if *seq != self.count || *prev != self.hash {
                    return Err(bad("audit chain broken"));
                }
                self.hash = hash::sha256_labeled("passback/v1/audit-chain", &[&self.hash, &rec.encode()]);
                self.count = self.count.checked_add(1).ok_or(FormatError::Limit("audit records"))?;
                Ok(())
            }
        }
    }

    /// Open an entry this chain just accepted (call before [`Chain::apply`] moves on,
    /// or pass the values from the record).
    pub fn open(&self, key: &passback_crypto::Key32, rec: &Record) -> Result<Option<Event>> {
        match rec {
            Record::Entry { seq, prev, sealed } => {
                let aad = entry_aad(&self.account_id, &self.device_id, *seq, prev);
                let pt = aead::open(key, PURPOSE, &aad, sealed)?;
                Ok(Some(Event::decode(&pt)?))
            }
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(action: &str) -> Event {
        Event {
            time_ms: 5,
            action: action.into(),
            vault: Some([1; 16]),
            item: None,
            client: "cli".into(),
            detail: "password".into(),
        }
    }

    struct Fixture {
        key: passback_crypto::Key32,
        signer: SigningKey,
        bytes: Vec<u8>,
        chain: Chain,
    }

    /// entry, failed, entry, checkpoint.
    fn fixture() -> Fixture {
        let key = passback_crypto::Key32::from_bytes([3; 32]);
        let signer = SigningKey::from_seed(passback_crypto::Key32::from_bytes([4; 32]));
        let mut chain = Chain::new([7; 16], [8; 16]);
        let mut bytes = header(&[7; 16], &[8; 16]);
        let recs = [
            chain.entry(&key, &event("unlock")).unwrap(),
            Record::Failed {
                seq: 1,
                prev: [0; 32],
                time_ms: 9,
                client: "cli".into(),
            },
        ];
        for mut r in recs {
            if let Record::Failed { prev, .. } = &mut r {
                *prev = chain.hash;
            }
            chain.apply(&r, signer.public()).unwrap();
            bytes.extend(r.framed());
        }
        let r = chain.entry(&key, &event("reveal")).unwrap();
        chain.apply(&r, signer.public()).unwrap();
        bytes.extend(r.framed());
        let cp = chain.checkpoint(&signer).unwrap();
        chain.apply(&cp, signer.public()).unwrap();
        bytes.extend(cp.framed());
        Fixture {
            key,
            signer,
            bytes,
            chain,
        }
    }

    fn replay(f: &Fixture, bytes: &[u8]) -> Result<(Chain, Vec<Event>)> {
        let p = parse(bytes)?;
        let mut c = Chain::new(p.account_id, p.device_id);
        let mut events = Vec::new();
        for (r, _) in &p.records {
            if let Some(e) = c.open(&f.key, r)? {
                events.push(e);
            }
            c.apply(r, f.signer.public())?;
        }
        Ok((c, events))
    }

    #[test]
    fn a_log_replays_to_the_same_chain_and_events() {
        let f = fixture();
        let (c, events) = replay(&f, &f.bytes).unwrap();
        assert_eq!(c, f.chain);
        assert_eq!(c.count, 3);
        assert_eq!(
            events.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(),
            ["unlock", "reveal"]
        );
        assert_eq!(events[0], event("unlock"));
    }

    #[test]
    fn any_changed_byte_is_caught() {
        let f = fixture();
        for i in HEADER_LEN..f.bytes.len() {
            let mut b = f.bytes.clone();
            b[i] ^= 1;
            assert!(replay(&f, &b).is_err(), "byte {i} changed unnoticed");
        }
    }

    #[test]
    fn removed_or_swapped_records_break_the_chain() {
        let f = fixture();
        let p = parse(&f.bytes).unwrap();
        let framed: Vec<Vec<u8>> = p.records.iter().map(|(r, _)| r.framed()).collect();
        let build = |order: &[usize]| {
            let mut b = header(&[7; 16], &[8; 16]);
            for &i in order {
                b.extend(&framed[i]);
            }
            b
        };
        for order in [&[1, 2, 3][..], &[0, 2, 3], &[1, 0, 2, 3], &[0, 1, 2, 2, 3]] {
            assert!(replay(&f, &build(order)).is_err(), "{order:?} accepted");
        }
        // Cutting whole records off the end still replays: the head kept elsewhere
        // catches that, not the file.
        let (c, _) = replay(&f, &build(&[0, 1])).unwrap();
        assert_eq!(c.count, 2);
        // Another device's or account's header changes every hash and seal.
        let mut other = f.bytes.clone();
        other[8] ^= 1;
        assert!(replay(&f, &other).is_err());
    }

    #[test]
    fn a_checkpoint_needs_the_identity_key_and_the_exact_point() {
        let f = fixture();
        let other = SigningKey::from_seed(passback_crypto::Key32::from_bytes([5; 32]));
        let mut c = Chain::new([7; 16], [8; 16]);
        let forged = c.checkpoint(&other).unwrap();
        assert!(c.apply(&forged, f.signer.public()).is_err(), "foreign signer");
        let early = c.checkpoint(&f.signer).unwrap();
        let e = c.entry(&f.key, &event("unlock")).unwrap();
        c.apply(&e, f.signer.public()).unwrap();
        assert!(c.apply(&early, f.signer.public()).is_err(), "stale checkpoint");
    }

    #[test]
    fn entries_are_secret_and_bound_to_their_place() {
        let f = fixture();
        assert!(!f.bytes.windows(8).any(|w| w == b"password"), "detail in the clear");
        let p = parse(&f.bytes).unwrap();
        let wrong = passback_crypto::Key32::from_bytes([9; 32]);
        let c = Chain::new([7; 16], [8; 16]);
        assert!(c.open(&wrong, &p.records[0].0).is_err());
        // The same sealed event under another seq does not open.
        if let Record::Entry { prev, sealed, .. } = &p.records[0].0 {
            let moved = Record::Entry {
                seq: 1,
                prev: *prev,
                sealed: sealed.clone(),
            };
            assert!(c.open(&f.key, &moved).is_err());
        }
    }

    #[test]
    fn events_and_records_are_checked() {
        let c = Chain::new([7; 16], [8; 16]);
        let key = passback_crypto::Key32::from_bytes([3; 32]);
        for bad_event in [
            Event {
                action: "Unlock".into(),
                ..event("x")
            },
            Event {
                action: String::new(),
                ..event("x")
            },
            Event {
                detail: "a\nb".into(),
                ..event("x")
            },
            Event {
                client: "c".repeat(MAX_CLIENT + 1),
                ..event("x")
            },
        ] {
            assert!(c.entry(&key, &bad_event).is_err(), "{bad_event:?}");
        }
        assert!(c.failed(1, "\u{1b}[2J").is_err());
        assert!(parse(b"PBAUDIT0").is_err());
        let mut cut = fixture().bytes;
        cut.pop();
        assert!(parse(&cut).is_err(), "a record cut short");
        let mut huge = header(&[7; 16], &[8; 16]);
        huge.extend(((MAX_RECORD + 1) as u32).to_be_bytes());
        assert!(matches!(parse(&huge), Err(FormatError::Limit(_))));
        assert!(Record::decode(&[9]).is_err());
    }
}

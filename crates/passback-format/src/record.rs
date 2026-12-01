//! Records: one encrypted version of one item.

use passback_crypto::{
    aead::SealedBox,
    hash,
    keys::{Id, ItemKey, VaultKey},
    wire::{Reader, Writer},
};

use crate::{FormatError, Result};

/// Largest accepted sealed item content (16 MiB; attachments are stored separately).
pub const MAX_CONTENT: usize = 16 * 1024 * 1024;

/// One item version as stored. Everything about the item (title, URLs, fields,
/// tags) is inside the sealed body; only the ids and version are visible.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Vault the item belongs to.
    pub vault_id: Id,
    /// Item id.
    pub item_id: Id,
    /// Monotonic per-item version, starting at 1.
    pub version: u64,
    /// True if this version deletes the item. Deletions are signed like any change.
    pub tombstone: bool,
    /// The encrypted content, or only its hash once erased.
    pub body: Body,
    /// Written by format 1, whose record hash covers the whole encoding. Kept so the
    /// commits that name it still verify; new records never use it.
    pub legacy: bool,
}

/// A record's content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// Item key wrapped by the vault key, and the content sealed by the item key
    /// (an empty-plaintext box for tombstones).
    Sealed {
        /// Item key wrapped by the vault key.
        item_key: SealedBox,
        /// Item content sealed by the item key.
        content: SealedBox,
    },
    /// The content was erased (the item was purged). Only a hash is kept, so the
    /// signed history still verifies: of the sealed body, or for a legacy record,
    /// the record hash itself.
    Erased([u8; 32]),
}

const SEALED_V1: u8 = 1;
const SEALED: u8 = 2;
const ERASED: u8 = 3;
const ERASED_V1: u8 = 4;

impl Record {
    /// Encrypt a new item version.
    pub fn seal(
        vk: &VaultKey,
        vault_id: Id,
        item_id: Id,
        version: u64,
        ik: &ItemKey,
        plaintext: &[u8],
    ) -> Result<Self> {
        if version == 0 {
            return Err(FormatError::VersionRegression);
        }
        // The sealed content (plaintext + 16-byte tag) must fit what `decode` accepts.
        if plaintext.len() + 16 > MAX_CONTENT {
            return Err(FormatError::Limit("item content too large"));
        }
        Ok(Self {
            vault_id,
            item_id,
            version,
            tombstone: false,
            legacy: false,
            body: Body::Sealed {
                item_key: ik.wrap(vk, &vault_id, &item_id)?,
                content: ik.seal_content(&vault_id, &item_id, version, plaintext)?,
            },
        })
    }

    /// Build a deletion marker.
    pub fn tombstone(vk: &VaultKey, vault_id: Id, item_id: Id, version: u64) -> Result<Self> {
        let ik = ItemKey::generate()?;
        let mut r = Self::seal(vk, vault_id, item_id, version, &ik, b"")?;
        r.tombstone = true;
        Ok(r)
    }

    /// True if the content was erased.
    pub fn is_erased(&self) -> bool {
        matches!(self.body, Body::Erased(_))
    }

    /// Drop the encrypted content (item key and ciphertext), keeping only its hash.
    /// [`Record::hash`] is unchanged, so commits that name this record still verify.
    /// Deletion markers are never erased.
    pub fn erase(&mut self) {
        if !self.tombstone {
            let kept = if self.legacy { self.hash() } else { self.body_hash() };
            // Wiped, not just dropped, so no copy stays behind in freed memory.
            if let Body::Sealed { item_key, content } = &mut self.body {
                zeroize::Zeroize::zeroize(item_key);
                zeroize::Zeroize::zeroize(content);
            }
            self.body = Body::Erased(kept);
        }
    }

    /// Decrypt. Tombstones return an empty plaintext; erased records are an error.
    pub fn open(&self, vk: &VaultKey) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let Body::Sealed { item_key, content } = &self.body else {
            return Err(FormatError::Erased);
        };
        let ik = ItemKey::unwrap(vk, &self.vault_id, &self.item_id, item_key)?;
        Ok(ik.open_content(&self.vault_id, &self.item_id, self.version, content)?)
    }

    fn header(&self, w: &mut Writer) {
        w.fixed(&self.vault_id)
            .fixed(&self.item_id)
            .u64(self.version)
            .u8(self.tombstone as u8);
    }

    fn body_hash(&self) -> [u8; 32] {
        match &self.body {
            Body::Sealed { item_key, content } => {
                // Sized exactly (never reallocates) and wiped after hashing.
                let mut w = Writer::with_capacity(item_key.encoded_len() + content.encoded_len());
                item_key.encode(&mut w);
                content.encode(&mut w);
                let body = zeroize::Zeroizing::new(w.finish());
                hash::sha256_labeled("passback/v2/record-body", &[&body])
            }
            Body::Erased(h) => *h,
        }
    }

    /// Canonical encoding.
    pub fn encode(&self, w: &mut Writer) {
        match &self.body {
            Body::Sealed { item_key, content } => {
                w.u8(if self.legacy { SEALED_V1 } else { SEALED });
                self.header(w);
                item_key.encode(w);
                content.encode(w);
            }
            Body::Erased(h) => {
                w.u8(if self.legacy { ERASED_V1 } else { ERASED });
                self.header(w);
                w.fixed(h);
            }
        }
    }

    /// Encode to bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.finish()
    }

    /// Decode.
    pub fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let kind = r.u8()?;
        if !(SEALED_V1..=ERASED_V1).contains(&kind) {
            return Err(passback_crypto::Error::Malformed("record version").into());
        }
        let vault_id = r.fixed()?;
        let item_id = r.fixed()?;
        let version = r.u64()?;
        let tombstone = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(passback_crypto::Error::Malformed("tombstone flag").into()),
        };
        let body = if kind == SEALED_V1 || kind == SEALED {
            Body::Sealed {
                item_key: SealedBox::decode(r, 1024)?,
                content: SealedBox::decode(r, MAX_CONTENT)?,
            }
        } else if tombstone {
            return Err(passback_crypto::Error::Malformed("erased deletion").into());
        } else {
            Body::Erased(r.fixed()?)
        };
        Ok(Self {
            vault_id,
            item_id,
            version,
            tombstone,
            body,
            legacy: kind == SEALED_V1 || kind == ERASED_V1,
        })
    }

    /// Hash that commits refer to. It is the same before and after
    /// [`Record::erase`]: the visible fields plus the hash of the sealed body (format 1
    /// records: the hash of their whole encoding, which an erased one keeps).
    pub fn hash(&self) -> [u8; 32] {
        match (&self.body, self.legacy) {
            (Body::Erased(h), true) => *h,
            (Body::Sealed { .. }, true) => hash::sha256_labeled("passback/v1/record", &[&self.to_bytes()]),
            (_, false) => {
                let mut w = Writer::new();
                self.header(&mut w);
                hash::sha256_labeled("passback/v2/record", &[&w.finish(), &self.body_hash()])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use passback_crypto::keys::new_id;

    #[test]
    fn version_zero_is_refused() {
        let vk = VaultKey::generate().unwrap();
        let ik = ItemKey::generate().unwrap();
        let err = Record::seal(&vk, new_id().unwrap(), new_id().unwrap(), 0, &ik, b"x").unwrap_err();
        assert_eq!(err, FormatError::VersionRegression);
    }

    #[test]
    fn decode_rejects_unknown_record_version_and_bad_tombstone_flag() {
        let vk = VaultKey::generate().unwrap();
        let r = Record::seal(
            &vk,
            new_id().unwrap(),
            new_id().unwrap(),
            1,
            &ItemKey::generate().unwrap(),
            b"x",
        )
        .unwrap();
        let enc = r.to_bytes();
        assert_eq!(Record::decode(&mut Reader::new(&enc)).unwrap(), r);

        let mut bad_version = enc.clone();
        bad_version[0] = 5;
        assert!(Record::decode(&mut Reader::new(&bad_version)).is_err());

        // Offset of the tombstone flag: version(1) + vault_id(16) + item_id(16) + version(8).
        let mut bad_flag = enc.clone();
        bad_flag[41] = 2;
        assert!(Record::decode(&mut Reader::new(&bad_flag)).is_err());
    }

    #[test]
    fn erasing_keeps_the_hash_and_drops_the_content() {
        let vk = VaultKey::generate().unwrap();
        let (v, i) = (new_id().unwrap(), new_id().unwrap());
        let mut r = Record::seal(&vk, v, i, 1, &ItemKey::generate().unwrap(), b"PB-CANARY-erase").unwrap();
        let (hash, full) = (r.hash(), r.to_bytes());
        r.erase();
        assert!(r.is_erased());
        assert_eq!(r.hash(), hash);
        let enc = r.to_bytes();
        assert!(enc.len() < full.len());
        assert_eq!(enc.len(), 1 + 16 + 16 + 8 + 1 + 32);
        assert_eq!(Record::decode(&mut Reader::new(&enc)).unwrap(), r);
        assert_eq!(r.open(&vk), Err(FormatError::Erased));
        // Another body hash is another record.
        let mut forged = enc.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert_ne!(Record::decode(&mut Reader::new(&forged)).unwrap().hash(), hash);

        // Deletion markers stay as they are, and an erased one is malformed.
        let mut t = Record::tombstone(&vk, v, i, 2).unwrap();
        let before = t.clone();
        t.erase();
        assert_eq!(t, before);
        let mut bad = enc;
        bad[41] = 1;
        assert!(Record::decode(&mut Reader::new(&bad)).is_err());
    }

    #[test]
    fn a_format1_record_keeps_its_hash_when_erased() {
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
        r.legacy = true;
        let enc = r.to_bytes();
        assert_eq!(enc[0], SEALED_V1);
        assert_eq!(r.hash(), hash::sha256_labeled("passback/v1/record", &[&enc]));
        let h = r.hash();
        r.erase();
        assert_eq!(r.hash(), h);
        let back = Record::decode(&mut Reader::new(&r.to_bytes())).unwrap();
        assert!(back.legacy && back.is_erased());
        assert_eq!(back.hash(), h);
    }
}

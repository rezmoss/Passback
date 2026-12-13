//! Secret byte containers.

use core::fmt;
use passback_harden::LockedBytes;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A 256-bit secret key. Kept in a locked, guarded slot (never swapped, not in core
/// dumps; moves copy only the handle), wiped on drop, never printed.
pub struct Key32(LockedBytes<32>);

impl Zeroize for Key32 {
    fn zeroize(&mut self) {
        self.0.get_mut().zeroize();
    }
}

// `LockedBytes` wipes its slot on drop.
impl ZeroizeOnDrop for Key32 {}

impl Key32 {
    /// Generate a fresh random key.
    pub fn generate() -> crate::Result<Self> {
        let mut k = LockedBytes::zeroed();
        crate::rand::fill(&mut k.get_mut()[..])?;
        Ok(Self(k))
    }

    /// Take ownership of key bytes. The caller's copy is zeroized.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(LockedBytes::from_array(bytes))
    }

    /// Build from a slice of exactly 32 bytes.
    pub fn from_slice(bytes: &[u8]) -> crate::Result<Self> {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| crate::Error::Malformed("key length"))?;
        Ok(Self::from_bytes(arr))
    }

    /// Borrow the raw key bytes. Keep the borrow short.
    pub fn expose(&self) -> &[u8; 32] {
        self.0.get()
    }

    /// Copy into a zeroizing buffer, for serialization into an encrypted envelope.
    pub fn to_zeroizing(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.get().to_vec())
    }
}

impl ConstantTimeEq for Key32 {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.get().ct_eq(other.0.get())
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key32(<redacted>)")
    }
}

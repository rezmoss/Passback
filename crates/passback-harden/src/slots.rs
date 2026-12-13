//! Small secrets (keys up to 32 bytes) in locked, guarded memory.
//!
//! A key per [`SecureBuf`](crate::SecureBuf) would cost a mapping, two guard pages
//! and a page of locked memory each; a vault holds one key per item. Instead, keys
//! share pages: each page comes from the same locked, guarded, dump-excluded
//! mapping as a `SecureBuf` and is cut into 32-byte slots. A slot is wiped when its
//! owner drops it and handed out again later. Pages are never returned to the OS,
//! so a slot's address stays valid for the life of the process; the pool only
//! grows to the most keys held at once.
//!
//! Slots on one page sit next to each other: the guard pages stop overflows out of
//! the page, not from one key into the next. Keys are fixed-size and only reached
//! through `&[u8; N]`, so nothing indexes past a slot.

use core::{fmt, ptr::NonNull};
use std::sync::Mutex;

use zeroize::Zeroize;

use crate::imp::Region;

const SLOT: usize = 32;

struct Page {
    region: Region,
    free: Vec<u32>,
}

/// Every page ever made; never shrinks (see the module docs).
static POOL: Mutex<Vec<Page>> = Mutex::new(Vec::new());

/// `N` (at most 32) bytes in a locked slot, zeroed when made and wiped on drop.
pub struct LockedBytes<const N: usize> {
    ptr: NonNull<u8>,
    page: u32,
    slot: u32,
}

// SAFETY: the slot is owned exclusively by this value (the pool never hands it out
// twice) and its memory lives for the whole process, so it can move between threads.
unsafe impl<const N: usize> Send for LockedBytes<N> {}
// SAFETY: shared references only give out `&[u8; N]`.
unsafe impl<const N: usize> Sync for LockedBytes<N> {}

impl<const N: usize> LockedBytes<N> {
    const FITS: () = assert!(N > 0 && N <= SLOT, "a locked slot holds 1 to 32 bytes");

    /// A zeroed slot. Panics only if the OS refuses memory for a new page, the same
    /// way an ordinary allocation aborts when memory runs out.
    pub fn zeroed() -> Self {
        #[allow(clippy::let_unit_value)]
        let () = Self::FITS;
        let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
        let found = pool
            .iter_mut()
            .enumerate()
            .find_map(|(i, p)| p.free.pop().map(|s| (i, s)));
        let (page, slot) = match found {
            Some(f) => f,
            None => {
                let region = Region::alloc(1).expect("out of memory for secret keys");
                let slots = (region.capacity() / SLOT) as u32;
                // Hand out low addresses first (pop takes from the end).
                let mut free: Vec<u32> = (0..slots).rev().collect();
                let s = free.pop().expect("a page holds at least one slot");
                pool.push(Page { region, free });
                (pool.len() - 1, s)
            }
        };
        // The mapping's own pointer, never one derived from a shared slice: slots are
        // written through it, and no reference ever covers more than one slot.
        let base = pool[page].region.data_ptr();
        // SAFETY: `slot < slots`, so `slot * SLOT + SLOT <= page length`: in bounds.
        let ptr = unsafe { base.add(slot as usize * SLOT) };
        Self {
            ptr: NonNull::new(ptr).expect("mapped memory is never null"),
            page: page as u32,
            slot,
        }
    }

    /// Copy `bytes` into a new slot and wipe the caller's array.
    pub fn from_array(mut bytes: [u8; N]) -> Self {
        let mut s = Self::zeroed();
        s.get_mut().copy_from_slice(&bytes);
        bytes.zeroize();
        s
    }

    /// The bytes.
    pub fn get(&self) -> &[u8; N] {
        // SAFETY: the slot is at least N bytes, mapped read/write for the life of the
        // process, aligned for u8, and owned by `self` (no `&mut` exists while `&self`).
        unsafe { &*(self.ptr.as_ptr() as *const [u8; N]) }
    }

    /// The bytes, writable.
    pub fn get_mut(&mut self) -> &mut [u8; N] {
        // SAFETY: as in `get`, and `&mut self` makes this the only reference.
        unsafe { &mut *(self.ptr.as_ptr() as *mut [u8; N]) }
    }

    /// Whether the page holding this slot is locked in RAM (see [`crate::SecureBuf::locked`]).
    pub fn locked(&self) -> bool {
        POOL.lock().unwrap_or_else(|e| e.into_inner())[self.page as usize]
            .region
            .locked
    }
}

impl<const N: usize> Drop for LockedBytes<N> {
    fn drop(&mut self) {
        // The whole slot, not just N bytes: nothing of an earlier owner survives.
        // SAFETY: the slot is SLOT bytes inside the page and owned by `self`.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), SLOT) }.zeroize();
        let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
        pool[self.page as usize].free.push(self.slot);
    }
}

impl<const N: usize> fmt::Debug for LockedBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockedBytes<{N}>(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_distinct_keep_their_bytes_and_come_back_wiped() {
        // More than one page's worth, so a second page is made and used.
        let page_slots = Region::alloc(1).unwrap().capacity() / SLOT;
        let mut held: Vec<LockedBytes<32>> = (0..page_slots + 3)
            .map(|i| LockedBytes::from_array([(i % 251) as u8 + 1; 32]))
            .collect();
        let mut addrs: Vec<usize> = held.iter().map(|k| k.get().as_ptr() as usize).collect();
        addrs.sort();
        addrs.dedup();
        assert_eq!(addrs.len(), held.len(), "a slot was handed out twice");
        for (i, k) in held.iter().enumerate() {
            assert_eq!(k.get(), &[(i % 251) as u8 + 1; 32], "a neighbour overwrote slot {i}");
        }
        // A dropped slot is wiped: whoever gets it next starts from zeros. (The only
        // test in this crate using the pool, so nothing else takes the slot first.)
        let freed = held.pop().unwrap().get().as_ptr() as usize;
        let mut again = Vec::new();
        loop {
            let k = LockedBytes::<16>::zeroed();
            let at = k.get().as_ptr() as usize;
            assert_eq!(k.get(), &[0; 16], "a reused slot kept old bytes");
            again.push(k);
            if at == freed {
                break;
            }
            assert!(again.len() <= 4 * page_slots, "the freed slot never came back");
        }
        assert_eq!(format!("{:?}", held[0]), "LockedBytes<32>(<redacted>)");
        // A slot moves to another thread and back intact.
        let k = held.pop().unwrap();
        let want = *k.get();
        let back = std::thread::spawn(move || {
            assert_eq!(k.get(), &want);
            k
        })
        .join()
        .unwrap();
        assert_eq!(back.get(), &want);
    }
}

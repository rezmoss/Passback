//! A global allocator that wipes every block before it is freed.
//!
//! `Zeroizing` only protects the final buffer a secret ends up in. Code we don't
//! control (JSON parsing, string formatting, a `Vec` that grows) makes temporary
//! copies and frees them as they are. With this allocator installed, no freed block
//! keeps its contents: `dealloc` wipes the block first, and `realloc` moves to a new
//! block and wipes the old one instead of letting the system allocator free it as is.
//!
//! The `passback` binary installs it with `#[global_allocator]`. Libraries can't
//! install it for their users; programs embedding them should do the same.

use core::{
    alloc::{GlobalAlloc, Layout},
    ptr,
};

/// Wraps an allocator (by default the system one) and wipes every block it frees.
pub struct ZeroizeOnFree<A = std::alloc::System>(pub A);

impl ZeroizeOnFree {
    /// Wrapping the system allocator.
    pub const fn system() -> Self {
        Self(std::alloc::System)
    }
}

/// # Safety
/// `p` must be valid for writes of `len` bytes. The bytes need not be initialized:
/// they are only written, through raw pointers, never read or referenced.
unsafe fn wipe(p: *mut u8, len: usize) {
    for i in 0..len {
        // SAFETY: `p + i` is inside the block (guaranteed by the caller). Volatile, so
        // the writes are not removed as dead stores before the free.
        unsafe { ptr::write_volatile(p.add(i), 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

// SAFETY: every method forwards to the inner allocator with the same layouts it
// would get without this wrapper; `realloc` is built from `alloc` + `dealloc`.
unsafe impl<A: GlobalAlloc> GlobalAlloc for ZeroizeOnFree<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as ours.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as ours.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        // SAFETY: `p` is a live block of `layout.size()` bytes from this allocator.
        unsafe {
            wipe(p, layout.size());
            self.0.dealloc(p, layout);
        }
    }

    unsafe fn realloc(&self, p: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller guarantees `new_size`, rounded up to the alignment, does
        // not overflow `isize`, so this layout is valid.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: `new_layout` has a non-zero size (callers never realloc to zero).
        let q = unsafe { self.0.alloc(new_layout) };
        if !q.is_null() {
            // SAFETY: both blocks are live and distinct; the copy fits in both.
            unsafe {
                ptr::copy_nonoverlapping(p, q, layout.size().min(new_size));
                self.dealloc(p, layout);
            }
        }
        // On failure the old block is left untouched, as `realloc` requires.
        q
    }
}

#[cfg(test)]
mod tests {
    use std::{alloc::System, cell::Cell};

    use super::*;

    /// Inner allocator that checks every block it is asked to free is all zeros.
    struct Checking {
        frees: Cell<usize>,
    }

    // SAFETY: forwards to `System`; only adds a check before freeing.
    unsafe impl GlobalAlloc for Checking {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            unsafe { System.alloc(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            let bytes = unsafe { core::slice::from_raw_parts(p, l.size()) };
            assert!(bytes.iter().all(|&b| b == 0), "a block was freed with data in it");
            self.frees.set(self.frees.get() + 1);
            unsafe { System.dealloc(p, l) }
        }
    }

    #[test]
    fn freed_and_moved_blocks_are_wiped_and_contents_survive_a_move() {
        let a = ZeroizeOnFree(Checking { frees: Cell::new(0) });
        let l = Layout::from_size_align(16, 8).unwrap();
        unsafe {
            let p = a.alloc(l);
            ptr::copy_nonoverlapping(b"secret-secret-16".as_ptr(), p, 16);
            // Growing moves the data and wipes the old block.
            let q = a.realloc(p, l, 64);
            assert_eq!(core::slice::from_raw_parts(q, 16), b"secret-secret-16");
            // Shrinking too.
            let big = Layout::from_size_align(64, 8).unwrap();
            let r = a.realloc(q, big, 8);
            assert_eq!(core::slice::from_raw_parts(r, 8), b"secret-s");
            a.dealloc(r, Layout::from_size_align(8, 8).unwrap());
        }
        assert_eq!(a.0.frees.get(), 3);
    }

    /// Inner allocator that refuses every new allocation.
    struct Full;

    // SAFETY: never hands out memory; frees go to `System`.
    unsafe impl GlobalAlloc for Full {
        unsafe fn alloc(&self, _: Layout) -> *mut u8 {
            ptr::null_mut()
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { System.dealloc(p, l) }
        }
    }

    #[test]
    fn a_failed_move_leaves_the_block_and_its_contents_alone() {
        let a = ZeroizeOnFree(Full);
        let l = Layout::from_size_align(8, 8).unwrap();
        unsafe {
            let p = System.alloc(l);
            ptr::copy_nonoverlapping(b"keepme!!".as_ptr(), p, 8);
            assert!(a.realloc(p, l, 64).is_null());
            assert_eq!(core::slice::from_raw_parts(p, 8), b"keepme!!");
            a.dealloc(p, l);
        }
    }

    #[test]
    fn blocks_never_written_are_wiped_too() {
        // Unused capacity and padding are uninitialized memory; wiping them must be
        // (and is) done without ever reading them or making references to them.
        let a = ZeroizeOnFree(Checking { frees: Cell::new(0) });
        let l = Layout::from_size_align(4096, 16).unwrap();
        unsafe {
            let p = a.alloc(l);
            a.dealloc(p, l);
        }
        assert_eq!(a.0.frees.get(), 1);
    }
}

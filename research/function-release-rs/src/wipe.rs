//! Erasure of what is freed. Shares pass through many short-lived rows, and
//! a freed block keeps its bytes. A program that runs a validator (or an
//! owner) installs this allocator, which zeroes every block before it gives
//! it back, so that what is dropped is gone from the heap:
//!
//! ```ignore
//! #[global_allocator]
//! static HEAP: Wiping<System> = Wiping(System);
//! ```
//!
//! What is dropped when: a preprocessing attempt's seeds, deals and
//! extracted sharings when the attempt ends; the stock, the rotated tickets
//! and every row computed from them when the batch ends, or stops; an
//! owner's channel secrets and the answers it got when it has posted. Copies
//! on the stack, in registers or in pages the system swapped out are not
//! covered.
use std::alloc::{GlobalAlloc, Layout};

pub struct Wiping<A>(pub A);

// SAFETY: every request goes to `A` unchanged. `realloc` is the trait's
// default, a new block, a copy and `dealloc` of the old one, so a buffer
// that grows is wiped too.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Wiping<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { self.0.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { self.0.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the block is live and `layout.size()` bytes long. The
        // fence keeps the compiler from dropping writes to memory that is
        // about to be freed.
        unsafe {
            std::ptr::write_bytes(ptr, 0, layout.size());
            std::hint::black_box(ptr);
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            self.0.dealloc(ptr, layout)
        }
    }
}

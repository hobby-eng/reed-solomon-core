//! The allocator that refuses, and the loop that refuses each allocation of a call in turn.
#![allow(
    unsafe_code,
    reason = "an allocator is unsafe to write, and only one that refuses shows what a call does \
              without memory"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt::Debug;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The system's heap, which refuses every allocation once it has given [`LEFT`] more.
struct Heap;
/// How many allocations the heap still gives; [`NO_END`] outside a check.
static LEFT: AtomicUsize = AtomicUsize::new(NO_END);
const NO_END: usize = usize::MAX;
/// How many it has refused.
static REFUSED: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static HEAP: Heap = Heap;

// SAFETY: the system's allocator, whose answers it passes on, but for a null, which any allocation
// may answer.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let count = |left: usize| match left {
            NO_END => Some(NO_END),
            left => left.checked_sub(1),
        };
        if LEFT
            .try_update(Ordering::Relaxed, Ordering::Relaxed, count)
            .is_err()
        {
            REFUSED.fetch_add(1, Ordering::Relaxed);
            return std::ptr::null_mut();
        }
        // SAFETY: as the caller promises.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: a block of `alloc`, which is the system's.
        unsafe { System.dealloc(block, layout) }
    }
}

/// `work` with a heap that gives `left` allocations and no more, and how many it refused.
fn with_a_heap_of<T>(left: usize, work: impl FnOnce() -> T) -> (T, usize) {
    REFUSED.store(0, Ordering::Relaxed);
    LEFT.store(left, Ordering::Relaxed);
    let value = work();
    LEFT.store(NO_END, Ordering::Relaxed);
    (value, REFUSED.load(Ordering::Relaxed))
}

/// The heap does refuse: a request that may be refused says so.
pub(crate) fn refuses() {
    let (answer, refused) = with_a_heap_of(0, || {
        std::hint::black_box(&mut Vec::<u8>::new())
            .try_reserve(64)
            .is_err()
    });
    assert!(answer && refused == 1);
}

/// Makes `call` with a heap that gives nothing, then with one that gives a single allocation, and
/// so on until it gives all the call asks for: the answer is `memory` or a value, and a value once
/// nothing is refused. The name goes out first, so that a program that ends here says in which call.
pub(crate) fn comes_back<T, E: Debug + PartialEq>(
    name: &str,
    memory: E,
    mut call: impl FnMut() -> Result<T, E>,
) {
    print!("test {name} comes back from a full heap ... ");
    std::io::Write::flush(&mut std::io::stdout()).unwrap();
    for left in 0.. {
        // What the call gives is let go while the heap is full, too.
        let (answer, refused) = with_a_heap_of(left, || call().map(drop));
        match answer {
            Ok(()) if refused == 0 => return println!("ok, {left} allocations"),
            Ok(()) => {}
            Err(error) => {
                assert_eq!(error, memory, "after {left} allocations");
                assert!(refused > 0, "no memory, yet nothing was refused");
            }
        }
    }
}

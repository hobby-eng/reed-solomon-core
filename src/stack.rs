//! The stack below a call that worked on data, overwritten after it: where the arithmetic, the
//! checksums and the hash left their temporaries, which the caller's own frames would otherwise
//! keep until something writes over them.

use core::cell::Cell;

std::thread_local! {
    /// Whether a call that clears the stack is running on this thread: the calls it makes in turn
    /// leave the clearing to it.
    #[cfg_attr(
        target_os = "android",
        allow(
            clippy::missing_const_for_thread_local,
            reason = "on Android std expands this const initializer into its lazy form, which \
                      Clippy takes for a missing const"
        )
    )]
    static CLEARING: Cell<bool> = const { Cell::new(false) };
}

/// Runs `work`, then overwrites `protect::CLEARED_STACK_BYTES` of the calling thread's stack below
/// the caller's frame, as `protect::with_cleared_stack` does, also when a panic unwinds out of
/// `work` (an aborting one ends the program first); a fixed window, best effort; once, for the
/// outermost such call on the thread. Inside strict work of the protection crate that requires a
/// guarantee, as this crate's does, it clears nothing here: that crate wipes the stack the work
/// runs on after it, whole on Unix and, on Windows, down to the margin a clearing leaves above the
/// stack's end.
#[inline(always)]
pub(crate) fn cleared<T>(work: impl FnOnce() -> T) -> T {
    if CLEARING.with(Cell::get) || in_strict_work() {
        return work();
    }
    crate::protect::with_cleared_stack(|| {
        let _inside = Inside::enter();
        work()
    })
}

/// Runs `work`, whose calls of this crate on this thread leave the clearing of the stack to its
/// end: for many small calls, each of which would otherwise overwrite
/// `protect::CLEARED_STACK_BYTES` when it returns, which takes far longer than the call itself.
/// The stack is cleared once, below the frame that calls this, also when a panic unwinds out of
/// `work`; of scopes one inside another, at the end of the outermost. Until then what the calls
/// left stays on the stack, and what lies deeper than the window at the end stays after it, so
/// keep `work` short and make its calls near its own frame. Calls on other threads clear as they
/// do elsewhere. What `work` captures by value and returns leaves no second copy in the frames of
/// this call, in an optimized build, but the caller's own frames keep theirs, so capture secrets by
/// reference and write results into a buffer.
/// Inside strict work of the protection crate that requires a guarantee nothing is cleared here:
/// that crate wipes the stack the work runs on after it, as it does for this crate's strict calls.
#[inline(always)]
pub fn clear_stack_once<T>(work: impl FnOnce() -> T) -> T {
    cleared(work)
}

/// Whether strict work of the protection crate that requires a guarantee runs on this thread.
fn in_strict_work() -> bool {
    !crate::protect::strict_required().is_empty()
}

/// Marks the thread as clearing for as long as it lives, through a panic too.
struct Inside;

impl Inside {
    fn enter() -> Self {
        CLEARING.with(|clearing| clearing.set(true));
        Self
    }
}

impl Drop for Inside {
    fn drop(&mut self) {
        CLEARING.with(|clearing| clearing.set(false));
    }
}

#[cfg(test)]
mod tests {
    use super::{CLEARING, clear_stack_once, cleared};
    use core::cell::Cell;
    #[cfg(target_os = "linux")]
    use core::hint::black_box;

    /// The outermost call marks the thread, the calls inside it leave the mark as it is, and the
    /// mark goes when the outermost call ends, by a panic too.
    #[test]
    fn only_the_outermost_call_clears() {
        assert!(!CLEARING.with(Cell::get));
        let inside = cleared(|| {
            (
                CLEARING.with(Cell::get),
                cleared(|| CLEARING.with(Cell::get)),
            )
        });
        assert_eq!(inside, (true, true));
        assert!(!CLEARING.with(Cell::get));
        let panicked = std::panic::catch_unwind(|| cleared(|| panic!("work that fails")));
        assert!(panicked.is_err());
        assert!(!CLEARING.with(Cell::get));
        // A scope inside a scope ends without taking the mark of the outer one with it.
        clear_stack_once(|| {
            clear_stack_once(|| assert!(CLEARING.with(Cell::get)));
            assert!(CLEARING.with(Cell::get));
        });
        assert!(!CLEARING.with(Cell::get));
    }

    /// What the work left on the stack below the caller is gone after the call. Work left
    /// uncleared, with a mark of its own, shows that the reading finds what is there.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_work_leaves_nothing_below_the_caller() {
        /// "RSC_SEE!" and "RSC_STK!", which nothing else on the stack holds.
        const SEEN: u64 = 0x5253_435f_5345_4521;
        const MARK: u64 = 0x5253_435f_5354_4b21;
        crate::protect::clear_stack();
        assert_eq!(work(SEEN), !SEEN);
        assert!(stack_holds(!SEEN));
        assert_eq!(cleared(|| work(MARK)), !MARK);
        assert!(!stack_holds(!MARK));
    }

    /// The calls inside a scope leave the stack as it is, an inner scope too, and the end of the
    /// outermost clears what all of them left, by a panic too.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_scope_clears_once_at_its_end() {
        /// "RSC_ONE!" and "RSC_TWO!", which nothing else on the stack holds.
        const FIRST: u64 = 0x5253_435f_4f4e_4521;
        const SECOND: u64 = 0x5253_435f_5457_4f21;
        crate::protect::clear_stack();
        clear_stack_once(|| {
            assert_eq!(cleared(|| work(FIRST)), !FIRST);
            assert!(stack_holds(!FIRST));
            assert_eq!(clear_stack_once(|| work(SECOND)), !SECOND);
            assert!(stack_holds(!SECOND));
        });
        assert!(!stack_holds(!FIRST));
        assert!(!stack_holds(!SECOND));

        let panicked = std::panic::catch_unwind(|| {
            clear_stack_once(|| {
                assert_eq!(cleared(|| work(FIRST)), !FIRST);
                panic!("work that fails");
            });
        });
        assert!(panicked.is_err());
        assert!(!stack_holds(!FIRST));
        assert!(!CLEARING.with(Cell::get));
    }

    /// What the work captures by value and what it returns lie in the frame of the caller, above
    /// what the check reads, and in no frame of the scope, which they go through on their way.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_scope_keeps_no_copy_of_captures_and_results() {
        /// "RSC_CAP!" and "RSC_RES!", which nothing else on the stack holds.
        const CAPTURED: u64 = 0x5253_435f_4341_5021;
        const RETURNED: u64 = 0x5253_435f_5245_5321;
        #[inline(never)]
        fn words(complement: u64) -> [u64; 512] {
            [!black_box(complement); 512]
        }
        // The test names the complements alone, behind `black_box`: a register in which it kept a
        // word itself would be saved to the window it reads.
        let captured = words(!CAPTURED);
        let read = clear_stack_once(move || !black_box(&captured)[17]);
        assert!(!stack_holds(!CAPTURED));
        assert_eq!(read, black_box(!CAPTURED));
        let result = clear_stack_once(|| words(!RETURNED));
        assert!(!stack_holds(!RETURNED));
        assert_eq!(!black_box(&result)[511], black_box(!RETURNED));
    }

    /// Fills a frame with `mark` and returns its complement, so that only that frame holds it.
    #[cfg(target_os = "linux")]
    #[inline(never)]
    fn work(mark: u64) -> u64 {
        let mut words = [black_box(mark); 1024];
        black_box(&mut words);
        !words[17]
    }

    /// Whether the cleared window below this frame holds the word whose complement is given,
    /// read through the kernel, as Rust may not read memory no value was written to; the word is
    /// made only after the reading, so that no copy of it lies in the window.
    #[cfg(target_os = "linux")]
    #[inline(never)]
    fn stack_holds(complement: u64) -> bool {
        use std::os::unix::fs::FileExt;
        let frame = 0u64;
        let end = black_box(&raw const frame) as usize;
        let mut below = std::vec![0u8; crate::protect::CLEARED_STACK_BYTES - (16 << 10)];
        let start = (end - below.len()) as u64;
        let memory = std::fs::File::open("/proc/self/mem").unwrap();
        memory.read_exact_at(&mut below, start).unwrap();
        let word = (!black_box(complement)).to_ne_bytes();
        below.windows(word.len()).any(|bytes| bytes == word)
    }
}

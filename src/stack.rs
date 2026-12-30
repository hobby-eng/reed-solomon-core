//! The stack below a call that worked on data, overwritten after it: where the arithmetic, the
//! checksums and the hash left their temporaries, which the caller's own frames would otherwise
//! keep until something writes over them.

/// Runs `work`, then overwrites `protect::CLEARED_STACK_BYTES` of the calling thread's stack below
/// the caller's frame, as `protect::with_cleared_stack_once` does, also when a panic unwinds out of
/// `work` (an aborting one ends the program first); a fixed window, best effort; once, for the
/// outermost such call on the thread, and not at all in strict work, a strict call's or a program's
/// own, whose whole stack the protection crate wipes after it, on Windows down to the margin a
/// clearing leaves above the stack's end. That crate keeps the marks of both: this one may not, as
/// a thread-local value of its own would come from the heap on Android, on Apple's systems and on
/// Windows with the GNU toolchain, and end the program where that is full.
#[inline(always)]
pub(crate) fn cleared<T>(work: impl FnOnce() -> T) -> T {
    crate::protect::with_cleared_stack_once(work)
}

/// Runs `work`, whose calls of this crate on this thread leave the clearing of the stack to its
/// end: for many small calls, each of which would otherwise overwrite
/// `protect::CLEARED_STACK_BYTES` when it returns, which takes far longer than the call itself.
/// The stack is cleared once, below the frame that calls this, also when a panic unwinds out of
/// `work`; of scopes one inside another, at the end of the outermost. Until then what the calls
/// left stays on the stack, and what lies deeper than the window at the end stays after it, so
/// keep `work` short and make its calls near its own frame. Do not switch to another stack in
/// `work`, as a coroutine does when it yields: until the scope ends, no call of this crate on this
/// thread clears the stack. Calls on other threads clear as they do elsewhere. What `work` captures
/// by value and returns leaves no second copy in the frames of this call, in an optimized build, but
/// the caller's own frames keep theirs, so capture secrets by reference and write results into a
/// buffer.
/// A strict call in `work` clears nothing here: it runs on a stack of its own, wiped after each such
/// call, or, inside a program's own strict work that asks as much, on the stack of that work. In
/// strict work the scope clears nothing either, as that stack is wiped after it.
#[inline(always)]
pub fn clear_stack_once<T>(work: impl FnOnce() -> T) -> T {
    cleared(work)
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use super::{clear_stack_once, cleared};
    use core::hint::black_box;

    /// What the work left on the stack below the caller is gone after the call. Work left
    /// uncleared, with a mark of its own, shows that the reading finds what is there.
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
        // The scope that ended by a panic has let go of the thread: the next call clears again.
        assert_eq!(cleared(|| work(SECOND)), !SECOND);
        assert!(!stack_holds(!SECOND));
    }

    /// In strict work, a strict call's and a program's own, a call leaves the stack as it is: the
    /// protection crate wipes the whole of it after the work. A scope around a strict call goes on
    /// after it. Linux gives such a stack, so a refusal fails the test, as in `tests/strict`.
    #[test]
    fn strict_work_leaves_the_clearing_to_its_stack() {
        use crate::protect::{Guarantee, strict};
        /// "RSC_KPT!" and "RSC_OUT!", which nothing else on the stack holds.
        const KEPT: u64 = 0x5253_435f_4b50_5421;
        const OUTSIDE: u64 = 0x5253_435f_4f55_5421;
        let kept = || cleared(|| work(KEPT)) == !KEPT && stack_holds(!KEPT);
        assert_eq!(crate::strict::run(kept), Ok(true));
        crate::protect::clear_stack();
        clear_stack_once(|| {
            assert_eq!(crate::strict::run(kept), Ok(true));
            assert_eq!(cleared(|| work(OUTSIDE)), !OUTSIDE);
            assert!(stack_holds(!OUTSIDE));
        });
        assert!(!stack_holds(!OUTSIDE));
        // Strict work that asks as much as a strict call: the call runs where it is, on this thread.
        let asked = [
            Guarantee::Locked,
            Guarantee::OutOfDumps,
            Guarantee::OutOfChildren,
        ];
        let own = strict(&asked, 512 << 10, || {
            crate::protect::clear_stack();
            assert!(kept());
            crate::protect::clear_stack();
            assert!(clear_stack_once(kept) && stack_holds(!KEPT));
            crate::protect::clear_stack();
            assert_eq!(crate::strict::run(kept), Ok(true));
        });
        assert!(own.is_ok(), "{own:?}");
    }

    /// What the work captures by value and what it returns lie in the frame of the caller, above
    /// what the check reads, and in no frame of the scope, which they go through on their way.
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
    #[inline(never)]
    fn work(mark: u64) -> u64 {
        let mut words = [black_box(mark); 1024];
        black_box(&mut words);
        !words[17]
    }

    /// Whether the cleared window below this frame holds the word whose complement is given,
    /// read through the kernel, as Rust may not read memory no value was written to; the word is
    /// made only after the reading, so that no copy of it lies in the window.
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

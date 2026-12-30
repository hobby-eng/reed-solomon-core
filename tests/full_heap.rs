//! A heap that gives nothing: a strict call answers `Memory`, as docs/API.md says, whichever of its
//! allocations is the first to be refused, and never ends the program; and a refused call leaves
//! nothing of what it wrote in the program's memory. The program has an allocator
//! of its own that refuses, so it is a test process of its own with a `main` of its own.
//! It refuses what Rust's code asks for, not what the system's libraries take past it, such as the
//! loader of Apple's systems for a thread-local value.
#![allow(
    clippy::print_stdout,
    reason = "a test program with a main of its own reports each check, as a test harness does"
)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "a test program with a main of its own, which clippy does not see as a test: a failed \
              check panics, as in a test harness"
)]

#[cfg(any(unix, windows))]
#[path = "full_heap/calls.rs"]
mod calls;
#[cfg(any(unix, windows))]
#[path = "full_heap/heap.rs"]
mod heap;

#[cfg(any(unix, windows))]
fn main() {
    heap::refuses();
    calls::every_strict_call_comes_back();
    calls::outputs_hold_nothing_of_a_refused_call();
    calls::calls_inside_the_programs_own_strict_work_come_back();
}

#[cfg(not(any(unix, windows)))]
fn main() {}

//! A heap that gives nothing: a strict call answers `Memory`, as docs/API.md says, whichever of its
//! allocations is the first to be refused, and never ends the program. The program has an allocator
//! of its own that refuses, so it is a test process of its own with a `main` of its own.
//! Not on Windows, where the start of the thread that a strict call runs on takes from Rust's heap,
//! which ends the program where it is full, whatever this crate does. On Android the standard library
//! does so for the thread-local values of that thread, from the system's heap, past this allocator.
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

#[cfg(unix)]
#[path = "full_heap/calls.rs"]
mod calls;
#[cfg(unix)]
#[path = "full_heap/heap.rs"]
mod heap;

#[cfg(unix)]
fn main() {
    heap::refuses();
    calls::every_strict_call_comes_back();
    calls::calls_inside_the_programs_own_strict_work_come_back();
}

#[cfg(not(unix))]
fn main() {}

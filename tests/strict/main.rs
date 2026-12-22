//! The strict mode, in a test process of its own: its tests lock memory, and the long tests of
//! the suite use up the one limit a process has on locked memory while they run. Where the system
//! gives no protected stack, as in WebAssembly, the checks of `wasm/` show that the calls refuse.
#![cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
))]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test code: a failed unwrap or index fails the test, as it should"
)]

#[path = "../shared/bytes.rs"]
mod bytes;
mod example;
mod lock_limit;
mod strict;
mod support;

//! Reed–Solomon coding for sets of shards: data cut into `k` shards becomes up to 2^m shards in a
//! field GF(2^m) ([`Field`]), and any `k` of them rebuild it. It can also find and fix wrong
//! symbols, share a secret by Shamir's scheme, which is the same code, keep shards in files that
//! survive damage, and check data against its SHA-256. The crate holds no `unsafe` code; examples
//! are in docs/API.md, tests/suite/examples.rs and tests/strict/example.rs.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "protect")]
extern crate std;

#[cfg(feature = "alloc")]
mod buffer;
mod code;
#[cfg(feature = "alloc")]
mod compare;
#[cfg(feature = "alloc")]
mod correct;
mod cyclic;
mod field;
mod file;
mod list;
mod recurrence;
mod self_test;
#[cfg(feature = "alloc")]
mod sharing;
#[cfg(feature = "protect")]
mod stack;
#[cfg(feature = "protect")]
pub mod strict;

#[cfg(feature = "protect")]
pub(crate) use stack::cleared;

/// Without `protect` no call clears the stack it leaves.
#[cfg(not(feature = "protect"))]
#[inline(always)]
pub(crate) fn cleared<T>(work: impl FnOnce() -> T) -> T {
    work()
}

pub use code::{COMPARED, Code, CodeError, Sources};
pub use field::{Binary, Field, FieldError};
pub use file::{
    Block, Condition, DataDigest, FileError, Frame, Header, Length, SetFacts, ShardFile, Survey,
};
pub use self_test::{Check, SelfTest, self_test};
/// Re-exported so that a program can wipe the buffers it lends to the calls, such as a `Vec<u8>`,
/// with the same version of zeroize as the crate.
pub use zeroize::Zeroize;

#[cfg(feature = "alloc")]
pub use buffer::Buffer;
#[cfg(feature = "alloc")]
pub use code::Redundancy;
#[cfg(feature = "alloc")]
pub use correct::{Change, ChangeKind, Changes, ChangesIter, Correction, Mark, Plan};
#[cfg(feature = "alloc")]
pub use cyclic::CyclicCode;
pub use cyclic::CyclicWords;
#[cfg(feature = "alloc")]
pub use file::{
    Coverage, DigestCheck, Dispute, FileSet, Member, Outvoted, Pile, Rebuilt, SetError, Stretch,
    Stretches, Vote, Written,
};
/// The `secret-protection-core` crate, whose pages hold this crate's buffers: for a program that
/// also isolates its process (`protect::Isolation`) or keeps buffers of its own in such pages.
#[cfg(feature = "protect")]
pub use secret_protection_core as protect;
#[cfg(feature = "alloc")]
pub use sharing::{Group, GroupReport, GroupShares, ShareCheck, ShareReport, Sharing};
#[cfg(feature = "protect")]
pub use stack::clear_stack_once;

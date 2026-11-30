//! Pages of their own for a buffer, from the `secret-protection-core` crate: a `Secret`, which
//! that crate sets between guard pages, locks, keeps out of core dumps and of child processes where
//! the system has a call for that, and wipes them, once written, before it gives them back. On
//! x86-64 and AArch64 Linux, in a process that had one thread when that crate first asked for it
//! (at its first secret, isolation or worker), they come from the kernel's secret memory, which
//! the kernel itself does not map; elsewhere, or where the kernel refuses them, from ordinary
//! small pages, and on WebAssembly from the allocator.

use secret_protection_core::Secret;

/// The pages of a buffer and its bytes. An empty buffer has no pages.
#[derive(Default)]
pub(super) struct Store(Option<Secret>);

impl Store {
    pub(super) fn zeros(length: usize) -> Option<Self> {
        if length == 0 {
            return Some(Self::default());
        }
        Secret::try_zeroed(length)
            .ok()
            .map(|secret| Self(Some(secret)))
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        self.0.as_ref().map(Secret::as_bytes).unwrap_or_default()
    }

    pub(super) fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0
            .as_mut()
            .map(Secret::as_mut_bytes)
            .unwrap_or_default()
    }

    pub(super) fn is_locked(&self) -> bool {
        self.0.as_ref().is_none_or(Secret::is_locked)
    }

    pub(super) fn is_out_of_dumps(&self) -> bool {
        self.0.as_ref().is_none_or(Secret::is_out_of_dumps)
    }

    pub(super) fn is_out_of_children(&self) -> bool {
        self.0.as_ref().is_none_or(Secret::is_out_of_children)
    }
}

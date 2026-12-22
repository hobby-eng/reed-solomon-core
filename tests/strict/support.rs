//! Test bytes in the memory the strict mode takes.

pub(crate) use crate::bytes::{bytes, symbols};
use reed_solomon_core::Buffer;
use reed_solomon_core::protect::Secret;

/// `bytes` in a secret of their own.
pub(crate) fn secret(bytes: &[u8]) -> Secret {
    let mut secret = Secret::with_capacity(bytes.len());
    secret.push(bytes).unwrap();
    secret
}

/// The bytes of buffers, to compare.
pub(crate) fn plain(buffers: &[Buffer]) -> Vec<Vec<u8>> {
    buffers.iter().map(|buffer| buffer.to_vec()).collect()
}

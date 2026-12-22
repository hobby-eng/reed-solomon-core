//! Deterministic test bytes, for the suite and for the tests of the strict mode, which run in a
//! process of their own.

use reed_solomon_core::Field;

/// Bytes from a fixed generator (SplitMix64).
pub(crate) fn bytes(seed: u64, count: usize) -> Vec<u8> {
    let mut state = seed;
    (0..count)
        .map(|_| {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) as u8
        })
        .collect()
}

/// `bytes` as symbols of `field`: each keeps its bits below the field's degree, so that a word
/// of GF(2^11) is below 2,048 and a symbol of GF(2^4) below 16.
pub(crate) fn symbols(field: Field, mut bytes: Vec<u8>) -> Vec<u8> {
    let mask = field.order() - 1;
    if field.symbol_bytes() == 1 {
        bytes.iter_mut().for_each(|byte| *byte &= mask as u8);
    } else {
        for pair in bytes.as_chunks_mut::<2>().0 {
            *pair = (u16::from_be_bytes(*pair) & mask as u16).to_be_bytes();
        }
    }
    bytes
}

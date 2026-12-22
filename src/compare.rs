//! [`equal_bytes`]: whether two short values that follow from a secret are the same, such as its
//! digest, in a time that does not tell where they differ. With the `protect` feature it is the
//! call of the `secret-protection-core` crate. Whole buffers and shards are compared where they
//! lie, many bytes at a time: that call reads one by one.

#[cfg(feature = "protect")]
pub(crate) use secret_protection_core::equal_bytes;

/// Every byte of two slices of one length is looked at, whichever differs, and `black_box` asks
/// the optimiser not to end the loop early, best effort; slices of different lengths are unequal.
#[cfg(not(feature = "protect"))]
pub(crate) fn equal_bytes(own: &[u8], given: &[u8]) -> bool {
    let bytes = own.iter().zip(given);
    let differ = bytes.fold(0, |differ, (a, b)| core::hint::black_box(differ | (a ^ b)));
    own.len() == given.len() && differ == 0
}

#[cfg(test)]
mod tests {
    use super::equal_bytes;

    #[test]
    fn bytes_are_equal_only_when_every_bit_is() {
        let own = [0x5a_u8; 32];
        assert!(equal_bytes(&own, &own));
        assert!(equal_bytes(&[], &[]));
        for at in 0..own.len() {
            for bit in 0..8 {
                let mut given = own;
                given[at] ^= 1 << bit;
                assert!(!equal_bytes(&own, &given), "byte {at}, bit {bit}");
            }
            assert!(!equal_bytes(&own, &own[..at]), "the first {at} bytes");
            assert!(!equal_bytes(&own[..at], &own), "the first {at} bytes");
        }
        // Two bytes that differ in the same bits: joined with `^`, the differences would cancel.
        for (one, other) in [(0, 1), (7, 8), (0, 31)] {
            let mut given = own;
            given[one] ^= 0x21;
            given[other] ^= 0x21;
            assert!(!equal_bytes(&own, &given), "bytes {one} and {other}");
        }
    }
}

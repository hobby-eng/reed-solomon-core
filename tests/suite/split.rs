//! Data of any length cut into the data shards of a set and joined back from any `k` of its
//! shards: the shards are the data in order, padded with zeros, and a length that does not fit the
//! shards is refused.

use crate::support::{bytes, plain};
use reed_solomon_core::{Code, CodeError, Field};

/// The fields whose symbols take every value of their bytes, so that any data is symbols.
const ANY_BYTES: [Field; 2] = [Field::Gf256, Field::Gf65536];

#[test]
fn data_of_every_length_comes_back_from_any_k_of_its_shards() {
    for field in ANY_BYTES {
        for k in 1..=5 {
            let code = Code::new(field, k).unwrap();
            for length in 0..=40 {
                let data = bytes((k * 41 + length) as u64, length);
                let n = k + 2;
                let targets: Vec<u16> = (0..n as u16).collect();
                let set = plain(code.split(&data, &targets).unwrap());
                let shard = code.shard_len(length).unwrap();
                assert!(set.iter().all(|piece| piece.len() == shard));
                // The data shards are the data, then zeros.
                let mut padded = set[..k].concat();
                assert!(padded[length..].iter().all(|&byte| byte == 0));
                padded.truncate(length);
                assert_eq!(padded, data, "{field:?} {k} {length}");
                // The last k shards, and all of them, give the data back.
                for first in [n - k, 0] {
                    let given: Vec<(u16, &[u8])> =
                        (first..n).map(|i| (i as u16, set[i].as_slice())).collect();
                    let back = code.join(&given, length).unwrap();
                    assert_eq!(back.as_slice(), data.as_slice(), "{field:?} {k} {length}");
                }
            }
        }
    }
}

#[test]
fn the_split_is_the_encoding_of_the_padded_data_shards() {
    let code = Code::new(Field::Gf256, 3).unwrap();
    let made = code.split(b"abcdefg", &[0, 1, 2, 3, 4]).unwrap();
    let data: [&[u8]; 3] = [b"abc", b"def", b"g\0\0"];
    assert_eq!(
        plain(made),
        plain(code.encode(&data, &[0, 1, 2, 3, 4]).unwrap())
    );
}

#[test]
fn a_shard_holds_the_data_its_length_says() {
    for field in [Field::Gf256, Field::Gf65536, Field::Gf2048] {
        let width = field.symbol_bytes();
        for k in 1..=7 {
            let code = Code::new(field, k).unwrap();
            for length in 0..=100 {
                let shard = code.shard_len(length).unwrap();
                assert_eq!(shard % width, 0);
                assert!(code.capacity(shard).unwrap() >= length);
                assert!(code.capacity(shard).unwrap() < length + k * width);
            }
            for symbols in 0..=20 {
                let shard = symbols * width;
                assert_eq!(code.shard_len(code.capacity(shard).unwrap()), Some(shard));
                assert_eq!(code.capacity(shard + width - 1), code.capacity(shard));
            }
            // At the end of `usize`, a length beyond it is `None`, never a part of a symbol.
            for length in [usize::MAX, usize::MAX - 1, usize::MAX / 2 + 1] {
                if let Some(shard) = code.shard_len(length) {
                    assert_eq!(shard % width, 0);
                    assert!(shard >= length.div_ceil(k));
                }
            }
            let last = usize::MAX / width * width;
            assert_eq!(code.capacity(last), last.checked_mul(k));
        }
    }
}

#[test]
fn a_length_the_shards_do_not_hold_is_refused() {
    let code = Code::new(Field::Gf256, 2).unwrap();
    let set = plain(code.split(b"abcd", &[0, 1, 2]).unwrap());
    let given: Vec<(u16, &[u8])> = vec![(2, &set[2]), (0, &set[0])];
    assert_eq!(code.join(&given, 4).unwrap().as_slice(), b"abcd");
    // Shards of two bytes hold three or four bytes; with three, the fourth is no padding.
    assert_eq!(code.join(&given, 3), Err(CodeError::Length));
    assert_eq!(code.join(&given, 5), Err(CodeError::Length));
    assert_eq!(code.join(&given, 0), Err(CodeError::Length));
    // Three bytes: joined as four, the padding is taken for the fourth, as zeros are no proof of
    // a length; the program keeps it.
    let set = plain(code.split(b"abc", &[0, 1, 2]).unwrap());
    let given: Vec<(u16, &[u8])> = vec![(1, &set[1]), (2, &set[2])];
    assert_eq!(code.join(&given, 3).unwrap().as_slice(), b"abc");
    assert_eq!(code.join(&given, 4).unwrap().as_slice(), b"abc\0");
}

#[test]
fn bytes_that_are_no_symbols_of_the_field_are_refused() {
    let code = Code::new(Field::Gf2048, 2).unwrap();
    assert_eq!(
        code.split(&[0x08, 0, 1, 2], &[0, 1, 2]).err(),
        Some(CodeError::Symbol)
    );
    let set = plain(code.split(&[0x07, 0xFF, 0x01], &[0, 1, 2]).unwrap());
    assert_eq!(set, [vec![0x07, 0xFF], vec![0x01, 0x00], set[2].clone()]);
    let given: Vec<(u16, &[u8])> = vec![(2, &set[2]), (1, &set[1])];
    assert_eq!(code.join(&given, 3).unwrap().as_slice(), [0x07, 0xFF, 0x01]);
}

#[test]
fn a_length_beyond_usize_has_no_shards() {
    let two = Code::new(Field::Gf2048, 1).unwrap();
    // usize::MAX bytes in one shard of two-byte symbols would need one byte more than usize has.
    assert_eq!(two.shard_len(usize::MAX), None);
    assert_eq!(two.shard_len(usize::MAX - 1), Some(usize::MAX - 1));
    let three = Code::new(Field::Gf256, 3).unwrap();
    assert_eq!(three.capacity(usize::MAX), None);
    assert_eq!(three.capacity(usize::MAX / 3), Some(usize::MAX / 3 * 3));
    assert_eq!(
        three
            .join(&[(0, &[][..]), (1, &[]), (2, &[])], usize::MAX)
            .err(),
        Some(CodeError::Length)
    );
}

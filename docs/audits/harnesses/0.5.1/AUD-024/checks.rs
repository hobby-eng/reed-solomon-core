//! Public example outputs and error categories for the v0.5.1 documentation.
#![allow(
    dead_code,
    unused_imports,
    reason = "reuse two fixture modules from the suite"
)]

#[path = "../../../../../tests/shared/bytes.rs"]
mod bytes;
#[path = "../../../../../tests/suite/support.rs"]
mod support;

use reed_solomon_core::{
    Code, Condition, DataDigest, Field, FileError, Header, Pile, SetError, SetFacts, ShardFile,
    clear_stack_once,
};
use support::RawHeader;

#[test]
fn the_first_matching_index_need_not_be_the_original_index() {
    let code = Code::new(Field::Gf256, 3).unwrap();
    let input: [&[u8]; 3] = [&[1; 32], &[2; 32], &[3; 32]];
    let encoded = code.encode(&input, &[77, 192]).unwrap();
    let mut weights = [0; 3];
    let sources = code.sources(&[0, 1, 2], &mut weights).unwrap();
    let mut made = [0; 32];
    for item in &encoded {
        let indexes = clear_stack_once(|| {
            (3..=255)
                .filter(|&i| {
                    sources.build(i, &input, &mut made).unwrap();
                    made == item.as_slice()
                })
                .collect::<Vec<_>>()
        });
        println!("matching indexes {indexes:?}");
        assert_eq!(indexes, [77, 192]);
    }
}

#[test]
fn one_changed_data_shard_can_give_a_digest_error() {
    let facts =
        SetFacts::for_data(Field::Gf256, b"test", 3, b"abc", 4, DataDigest::Sha256).unwrap();
    let file = |i, data: &[u8]| Header::new(facts, i).unwrap().file(data).unwrap();
    let first = file(0, b"a");
    let second = file(1, b"b");
    for (byte, changed) in [(b"c", false), (b"d", true)] {
        let last = file(2, byte);
        let pile = Pile::new(&[first.as_slice(), second.as_slice(), last.as_slice()]).unwrap();
        let result = pile.sets()[0].rebuild(None);
        if changed {
            assert!(matches!(result, Err(SetError::Digest { .. })));
        } else {
            assert_eq!(result.unwrap().data.as_slice(), b"abc");
        }
    }
}

#[test]
fn a_checksum_alone_does_not_make_a_header_usable() {
    let good = RawHeader {
        version: 1,
        field: 1,
        flags: 0,
        id: vec![1, 2, 3],
        threshold: 3,
        index: 4,
        data_len: 25,
        block_len: 4,
        digest: None,
    };
    let mut file = good.file(&[0; 9]);
    let lead_len = good.bytes().len();
    let duplicate = file.len() - 12 - lead_len;
    assert_eq!(&file[duplicate..duplicate + lead_len], &good.bytes());
    let mut other = good.clone();
    other.index = 5;
    file[duplicate..duplicate + lead_len].copy_from_slice(&other.bytes());
    assert_eq!(ShardFile::read(&file).err(), Some(FileError::Conflict));
    other.threshold = 0;
    file[duplicate..duplicate + lead_len].copy_from_slice(&other.bytes());
    let read = ShardFile::read(&file).unwrap();
    assert_eq!(read.frame().tail, Condition::Damaged);
    let mut future = good;
    future.version = 2;
    file[..lead_len].copy_from_slice(&future.bytes());
    assert_eq!(ShardFile::read(&file).err(), Some(FileError::Version(2)));
}

/// The four public generator fixtures are those of mhfe_core 4d71a69, src/repair/code.rs.
/// Exercise both ends of a word and the boundary between its data and parity.
#[test]
fn every_card_shape_used_by_mhfe_core_round_trips() {
    use reed_solomon_core::CyclicWords;
    let generators: [&[u16]; 4] = [
        &[1, 6, 8],
        &[1, 30, 216, 960, 1024],
        &[1, 126, 1181, 1719, 2029, 1077, 1034],
        &[1, 510, 1509, 1770, 1837, 850, 1339, 600, 680],
    ];
    let mut trials = 0;
    for size in [12, 15, 18, 21, 24] {
        for expected in generators {
            let k = expected.len() - 1;
            let mut generator = [0_u16; 9];
            let code =
                CyclicWords::new(Field::Gf2048, size, k, 1, 1, &mut generator[..=k]).unwrap();
            assert_eq!(code.generator(), expected);
            let mut word = vec![0_u16; size + k];
            let (data, parity) = word.split_at_mut(size);
            for (i, value) in data.iter_mut().enumerate() {
                *value = ((i * 51 + size) % 2048) as u16;
            }
            code.encode_word(data, parity).unwrap();
            let mut room = vec![0; CyclicWords::room(8)];
            for errors in 0..=k / 2 {
                for gaps in 0..=k - 2 * errors {
                    for start in [0, size - 1, word.len() - 1] {
                        let mut damaged = word.clone();
                        let mut erased = Vec::new();
                        for j in 0..gaps + errors {
                            let slot = (start + j) % word.len();
                            damaged[slot] ^= 0x21;
                            if j < gaps {
                                erased.push(slot);
                            }
                        }
                        erased.sort_unstable();
                        let result = code.correct_word(&mut damaged, &erased, &mut room).unwrap();
                        assert!(result.is_some());
                        assert_eq!(word, damaged);
                        trials += 1;
                    }
                }
            }
        }
    }
    assert_eq!(trials, 810);
    println!("20 shapes, {trials} synthetic round trips");
}

//! Functional contract checks on public data for reed-solomon-core 0.5.0.
#![forbid(unsafe_code)]

use reed_solomon_core::{
    Code, CodeError, Correction, CyclicCode, DataDigest, Field, Mark, Pile, Plan, SetFacts,
    ShareCheck, Sharing,
};

#[test]
fn sharing_reserves_point_zero_but_ordinary_coding_uses_it() {
    let field = Field::Gf256;
    assert!(Code::new(field, 256).is_ok());
    assert!(Sharing::new(field, 255, ShareCheck::None).is_ok());
    let error = Sharing::new(field, 256, ShareCheck::None).unwrap_err();
    assert_eq!(error, CodeError::Threshold);
    println!("256 points, sharing threshold 256: {error}");
}

#[test]
fn a_vote_skips_a_block_with_less_than_a_quorum() {
    let facts = SetFacts::for_data(Field::Gf256, b"case", 3, b"abc", 1, DataDigest::None).unwrap();
    let files = facts.files(b"abc", &[0, 1]).unwrap();
    let pile = Pile::new(&[&files[0], &files[1]]).unwrap();
    let set = &pile.sets()[0];
    let vote = set.vote(None).unwrap();
    assert_eq!(set.coverage().short, 1);
    assert_eq!(vote.undecided(), 0);
    assert!(vote.outvoted().is_empty());
}

#[test]
fn one_unsolved_column_leaves_the_whole_set_unchanged() {
    // [5, 2] has distance four. A word two edits from zero cannot be
    // within one edit of a different codeword, by the triangle inequality.
    let code = Code::new(Field::Gf256, 2).unwrap();
    for first in 0..5 {
        for second in first + 1..5 {
            let mut received = [[0_u8; 2]; 5];
            received[1][0] = 1;
            received[first][1] = 3;
            received[second][1] = 7;
            let original = received;
            let mut shards: Vec<_> = (0_u16..)
                .zip(received.each_mut().map(|s| &mut s[..]))
                .collect();
            assert_eq!(
                code.correct(&mut shards),
                Ok(Correction::Unresolved { columns: 1 })
            );
            assert_eq!(received, original);
        }
    }
}

#[test]
fn a_cyclic_mark_accepts_different_placeholders_and_restores_the_same_word() {
    let code = CyclicCode::new(Field::Gf2048, 24, 2, 1, 1).unwrap();
    let mut data = [0_u8; 48];
    data[47] = 0x66;
    // MHFE-REPAIR-1, 23 zero symbols and a final 0x066, two repair symbols.
    assert_eq!(
        code.encode_word(&data).unwrap().as_slice(),
        [1, 0x54, 3, 0x30]
    );
    for placeholder in [0_u16, 1, 0x66, 0x7ff] {
        let mut word = [[0_u8; 2]; 26];
        word[23] = placeholder.to_be_bytes();
        word[24] = [1, 0x54];
        word[25] = [3, 0x30];
        let at = Mark {
            shard: 23,
            symbol: 0,
        };
        let saved = word;
        let plan = code
            .plan(&word.each_ref().map(|s| &s[..]), &[], &[at])
            .unwrap();
        let Plan::Changes(changes) = plan else {
            panic!("missing fill")
        };
        assert_eq!(changes.values(0, |a, b| (a, b)), Some((placeholder, 0x66)));
        code.apply(&mut word.each_mut().map(|s| &mut s[..]), &changes)
            .unwrap();
        assert_eq!(word[23], [0, 0x66]);
        assert_eq!(&word[..23], &saved[..23]);
        assert_eq!(&word[24..], &saved[24..]);
    }
}

#[test]
fn too_many_cyclic_erasures_give_an_unresolved_column() {
    let code = CyclicCode::new(Field::Gf256, 3, 2, 0, 1).unwrap();
    let mut word = [[0_u8]; 5];
    let answer = code.correct(&mut word.each_mut().map(|s| &mut s[..]), &[0, 1, 2]);
    assert_eq!(answer, Ok(Correction::Unresolved { columns: 1 }));
    assert_eq!(word, [[0_u8]; 5]);
}

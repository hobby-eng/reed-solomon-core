//! A `Redundancy`, `Correction`, `Plan`, `ShareReport`, `GroupReport` or `Written`, which can mean
//! that nothing was corrected, compared or found, is not let go unseen: the compiler warns when a
//! program drops one, `?` or no `?`. Each statement below expects that warning, and an expectation
//! it does not meet is an error. The calls that answer a plain `bool` or `Option`, `agrees` and
//! `CyclicWords::correct_word`, give no warning after a `?`.
#![deny(unfulfilled_lint_expectations)]

use crate::support::plain;
use reed_solomon_core::{
    Code, DataDigest, Field, GroupShares, Pile, SetFacts, ShareCheck, Sharing,
};

#[test]
fn an_answer_that_is_dropped_is_a_warning_of_the_compiler() {
    let code = Code::new(Field::Gf256, 2).unwrap();
    let mut set = plain(code.encode(&[b"ab", b"cd"], &[0, 1, 2, 3]).unwrap());
    set[1][0] ^= 1;
    let shards: Vec<(u16, &[u8])> = (0..).zip(set.iter().map(Vec::as_slice)).collect();
    #[expect(
        unused_must_use,
        reason = "the compiler warns of a dropped `Redundancy`"
    )]
    {
        code.redundancy(&shards).unwrap();
    }
    #[expect(unused_must_use, reason = "the compiler warns of a dropped `Plan`")]
    {
        code.plan(&shards, &[]).unwrap();
    }
    let mut shards: Vec<(u16, &mut [u8])> =
        (0..).zip(set.iter_mut().map(Vec::as_mut_slice)).collect();
    #[expect(
        unused_must_use,
        reason = "the compiler warns of a dropped `Correction`"
    )]
    {
        code.correct(&mut shards).unwrap();
    }

    let sharing = Sharing::new(Field::Gf256, 1, ShareCheck::None).unwrap();
    let shares = [(1, &b"key"[..])];
    #[expect(
        unused_must_use,
        reason = "the compiler warns of a dropped `ShareReport`"
    )]
    {
        sharing.report(&shares).unwrap();
    }
    let groups = [GroupShares {
        number: 1,
        sharing,
        shares: &shares,
    }];
    #[expect(
        unused_must_use,
        reason = "the compiler warns of a dropped `GroupReport`"
    )]
    {
        sharing.report_groups(&groups).unwrap();
    }

    let facts = SetFacts::for_data(Field::Gf256, b"id", 1, b"key", 8, DataDigest::None).unwrap();
    let files = facts.files(b"key", &[0]).unwrap();
    let views = [files[0].as_slice()];
    let pile = Pile::new(&views).unwrap();
    let mut out = [0; 3];
    #[expect(unused_must_use, reason = "the compiler warns of a dropped `Written`")]
    {
        pile.sets()[0].rebuild_into(&mut out, None).unwrap();
    }
    assert_eq!(out, *b"key");
}

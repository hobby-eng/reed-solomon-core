//! Shamir's sharing as the code with the secret at point 0: shares of the field of AES in the form
//! `vsss-rs` writes give the secret and further shares, shares made here give it back from `k` of
//! them, a digest refuses `k` shares that give another secret, wrong shares are named, a secret is
//! shared anew without leaving the crate, and a share numbered 0 is refused.

use crate::support::{bytes, plain};
use reed_solomon_core::{
    Code, CodeError, CyclicCode, Field, Group, GroupShares, ShareCheck, ShareReport, Sharing,
};
use sha2::{Digest as _, Sha256};

/// GF(2^8) by x^8 + x^4 + x^3 + x + 1, the field of AES, SSKR, SLIP-39 and `vsss-rs`.
fn aes() -> Field {
    Field::binary(8, Some(0x11B)).unwrap()
}

/// Shares 1 to 5 of the secret 53 CA 00 FF, threshold 3, as `vsss-rs` writes them (number, then
/// value), computed apart from it from f(x) = s + a1·x + a2·x², with the shares 6 and 7 of the
/// same polynomial.
const HAND_SHARES: [[u8; 5]; 7] = [
    [0x01, 0x42, 0xE8, 0x33, 0xBB],
    [0x02, 0x11, 0x4E, 0xC6, 0xEC],
    [0x03, 0x00, 0x6C, 0xF5, 0xA8],
    [0x04, 0x4C, 0xF4, 0x21, 0x83],
    [0x05, 0x5D, 0xD6, 0x12, 0xC7],
    [0x06, 0x0E, 0x70, 0xE7, 0x90],
    [0x07, 0x1F, 0x52, 0xD4, 0xD4],
];

fn hand(picked: &[usize]) -> Vec<(u16, &'static [u8])> {
    picked
        .iter()
        .map(|&i| (u16::from(HAND_SHARES[i][0]), &HAND_SHARES[i][1..]))
        .collect()
}

/// The shares of `shares` numbered as `numbers`, at the places `picked`.
fn given<'a>(numbers: &[u16], shares: &'a [Vec<u8>], picked: &[usize]) -> Vec<(u16, &'a [u8])> {
    picked
        .iter()
        .map(|&i| (numbers[i], shares[i].as_slice()))
        .collect()
}

/// A filler of random bytes from a fixed generator.
fn random(seed: u64) -> impl FnOnce(&mut [u8]) {
    move |out: &mut [u8]| out.copy_from_slice(&bytes(seed, out.len()))
}

#[test]
fn shares_in_the_form_of_vsss_rs_give_their_secret_and_further_shares() {
    let sharing = Sharing::new(aes(), 3, ShareCheck::None).unwrap();
    assert_eq!((sharing.threshold(), sharing.field()), (3, aes()));
    for picked in [[0, 1, 2], [4, 1, 3], [6, 0, 5]] {
        let secret = sharing.secret(&hand(&picked)).unwrap();
        assert_eq!(secret.as_slice(), [0x53, 0xCA, 0x00, 0xFF], "{picked:?}");
    }
    let further = sharing.more_shares(&hand(&[3, 0, 4]), &[6, 7, 2]).unwrap();
    let expected = [
        &HAND_SHARES[5][1..],
        &HAND_SHARES[6][1..],
        &HAND_SHARES[1][1..],
    ];
    assert_eq!(plain(further), expected);
    let all = hand(&[0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(
        sharing.secret(&all).unwrap().as_slice(),
        [0x53, 0xCA, 0x00, 0xFF]
    );
    assert_eq!(sharing.report(&all), Ok(ShareReport::Agree));
    assert_eq!(
        sharing.report(&hand(&[0, 1, 2])),
        Ok(ShareReport::Unchecked)
    );
    assert_eq!(sharing.secret(&hand(&[0, 1])).err(), Some(CodeError::Count));
}

#[test]
fn any_k_shares_give_the_secret_and_more_shares_fit_them() {
    for check in [ShareCheck::None, ShareCheck::Digest] {
        for field in [aes(), Field::Gf256, Field::Gf2048, Field::Gf65536] {
            let width = field.symbol_bytes();
            for k in 1..=4 {
                let sharing = Sharing::new(field, k, check).unwrap();
                let mut secret = bytes(k as u64, 6 * width);
                if width == 2 {
                    secret.iter_mut().step_by(2).for_each(|high| *high &= 0x07);
                }
                let n = k + 2;
                let numbers: Vec<u16> = (1..=n as u16).collect();
                let shares = plain(
                    sharing
                        .share(&secret, random(100 + k as u64), &numbers)
                        .unwrap(),
                );
                assert!(
                    shares
                        .iter()
                        .all(|share| Some(share.len()) == sharing.share_len(secret.len()))
                );
                let first: Vec<usize> = (0..k).collect();
                let last: Vec<usize> = (n - k..n).collect();
                for picked in [first, last] {
                    let back = sharing.secret(&given(&numbers, &shares, &picked)).unwrap();
                    assert_eq!(
                        back.as_slice(),
                        secret.as_slice(),
                        "{check:?} {field:?} {k}"
                    );
                }
                let more = sharing.more_shares(&given(&numbers, &shares, &[1, 0]), &[40, 41]);
                if k <= 2 {
                    let more = plain(more.unwrap());
                    let mixed = [(40, more[0].as_slice()), (41, more[1].as_slice())];
                    let picked = &mixed[..k];
                    assert_eq!(
                        sharing.secret(picked).unwrap().as_slice(),
                        secret.as_slice()
                    );
                } else {
                    assert_eq!(more.err(), Some(CodeError::Count));
                }
            }
        }
    }
}

#[test]
fn the_secret_its_digest_and_the_random_bytes_are_the_data_shards() {
    let code = Code::new(Field::Gf256, 3).unwrap();
    let plain_sharing = Sharing::new(Field::Gf256, 3, ShareCheck::None).unwrap();
    let noise = [1, 2, 3, 4, 5, 6];
    let shares = plain_sharing
        .share(b"key", |out| out.copy_from_slice(&noise), &[1, 2, 3, 4])
        .unwrap();
    let data: [&[u8]; 3] = [b"key", &noise[..3], &noise[3..]];
    assert_eq!(
        plain(shares),
        plain(code.encode(&data, &[1, 2, 3, 4]).unwrap())
    );
    // With a digest, shard 0 is the secret and four bytes of its SHA-256 after the name of the use.
    let checked = Sharing::new(Field::Gf256, 3, ShareCheck::Digest).unwrap();
    assert_eq!((checked.check_len(), checked.share_len(3)), (4, Some(7)));
    let noise: Vec<u8> = (1..=14).collect();
    let shares = checked
        .share(b"key", |out| out.copy_from_slice(&noise), &[1, 2, 3])
        .unwrap();
    let digest = Sha256::new_with_prefix(b"reed-solomon-core shared secret 1\0")
        .chain_update(b"key")
        .finalize();
    let first = [&b"key"[..], &digest[..4]].concat();
    let data: [&[u8]; 3] = [&first, &noise[..7], &noise[7..]];
    assert_eq!(
        plain(shares),
        plain(code.encode(&data, &[1, 2, 3]).unwrap())
    );
    // Random bytes and the digest keep the bits of the field: 0xFF is 0x07FF in GF(2,048), whose
    // digest is three symbols of 11 bits.
    let sharing = Sharing::new(Field::Gf2048, 2, ShareCheck::None).unwrap();
    let shares = sharing
        .share(&[0x01, 0x23], |out| out.fill(0xFF), &[1, 2])
        .unwrap();
    assert_eq!(shares[0].as_slice(), [0x07, 0xFF]);
    let sharing = Sharing::new(Field::Gf2048, 2, ShareCheck::Digest).unwrap();
    assert_eq!(sharing.check_len(), 6);
    let shares = plain(
        sharing
            .share(&[0x01, 0x23], |out| out.fill(0xFF), &[1, 2])
            .unwrap(),
    );
    assert!(
        shares
            .iter()
            .all(|share| share.iter().step_by(2).all(|&high| high < 8))
    );
    // With a threshold of 1 every share is the secret and its digest.
    let sharing = Sharing::new(aes(), 1, ShareCheck::None).unwrap();
    let shares = sharing
        .share(b"one", |out| assert!(out.is_empty()), &[1, 9])
        .unwrap();
    assert_eq!(plain(shares), [b"one".to_vec(), b"one".to_vec()]);
}

#[test]
fn a_digest_refuses_k_shares_that_give_another_secret() {
    let numbers = [1, 2, 3];
    let secret = bytes(7, 16);
    for (check, refused) in [(ShareCheck::None, false), (ShareCheck::Digest, true)] {
        let sharing = Sharing::new(aes(), 2, check).unwrap();
        let mut shares = plain(sharing.share(&secret, random(8), &numbers).unwrap());
        shares[1][0] ^= 0x40;
        let two = given(&numbers, &shares, &[0, 1]);
        if refused {
            assert_eq!(sharing.secret(&two).err(), Some(CodeError::Check));
            assert_eq!(sharing.report(&two), Ok(ShareReport::Unknown));
            assert_eq!(
                sharing.more_shares(&two, &[4]).err(),
                Some(CodeError::Check)
            );
        } else {
            // Without a digest two shares give whatever secret they make, and nothing says so.
            assert_ne!(sharing.secret(&two).unwrap().as_slice(), secret.as_slice());
            assert_eq!(sharing.report(&two), Ok(ShareReport::Unchecked));
        }
        // Three shares, one wrong: the spare is checked either way.
        let three = given(&numbers, &shares, &[0, 1, 2]);
        assert_eq!(sharing.secret(&three).err(), Some(CodeError::Check));
    }
}

#[test]
fn wrong_shares_are_named_where_the_shares_tell() {
    let secret = bytes(9, 32);
    let numbers: Vec<u16> = (1..=6).collect();
    // With a digest one spare can name a wrong share; the code alone needs two.
    for (check, spares, named) in [
        (ShareCheck::Digest, 1, true),
        (ShareCheck::None, 1, false),
        (ShareCheck::None, 2, true),
        (ShareCheck::Digest, 2, true),
    ] {
        let k = 3;
        let sharing = Sharing::new(aes(), k, check).unwrap();
        let mut shares = plain(sharing.share(&secret, random(10), &numbers).unwrap());
        shares[1][5] ^= 1;
        let picked: Vec<usize> = (0..k + spares).collect();
        let read = given(&numbers, &shares, &picked);
        let expected = if named {
            ShareReport::Wrong(vec![1])
        } else {
            ShareReport::Unknown
        };
        assert_eq!(sharing.report(&read), Ok(expected), "{check:?} {spares}");
    }
    // Two wrong shares, four spares: both named.
    let sharing = Sharing::new(aes(), 2, ShareCheck::None).unwrap();
    let mut shares = plain(sharing.share(&secret, random(11), &numbers).unwrap());
    shares[0][0] ^= 1;
    shares[4][31] ^= 2;
    let read = given(&numbers, &shares, &[0, 1, 2, 3, 4, 5]);
    assert_eq!(sharing.report(&read), Ok(ShareReport::Wrong(vec![0, 4])));
}

/// Two shares that each open to a secret of their own, with its digest: either could be the wrong
/// one, so neither is named.
#[test]
fn of_two_shares_that_open_to_different_secrets_neither_is_named() {
    let sharing = Sharing::new(aes(), 1, ShareCheck::Digest).unwrap();
    let share = |seed| plain(sharing.share(&bytes(seed, 16), random(seed), &[1]).unwrap());
    let (one, other) = (share(12), share(13));
    let both = [(1, one[0].as_slice()), (2, other[0].as_slice())];
    for (alone, seed) in both.iter().zip([12, 13]) {
        let secret = sharing.secret(&[*alone]).unwrap();
        assert_eq!(secret.as_slice(), bytes(seed, 16));
    }
    assert_eq!(sharing.report(&both), Ok(ShareReport::Unknown));
}

/// Two holders add the values of one polynomial to their shares, zero where the shares left alone
/// must still fit: the rest agree without a share nobody touched, and that one is named. With a
/// digest the polynomial is zero at 0 too, so the secret and its digest stay as they were.
#[test]
fn holders_who_change_their_shares_together_can_have_a_right_share_named() {
    let secret = bytes(71, 16);
    for (check, count, changes, named, opens) in [
        // x·(x − 1) at 3 and 4.
        (ShareCheck::Digest, 4, [(2, 0x06), (3, 0x14)], 1, true),
        // (x − 1)·(x − 2) at 4 and 5.
        (ShareCheck::None, 5, [(3, 0x1E), (4, 0x1C)], 2, false),
    ] {
        let numbers: Vec<u16> = (1..=count).collect();
        let sharing = Sharing::new(aes(), 3, check).unwrap();
        let mut shares = plain(sharing.share(&secret, random(72), &numbers).unwrap());
        for (place, added) in changes {
            shares[place].iter_mut().for_each(|byte| *byte ^= added);
        }
        let mut picked: Vec<usize> = (0..shares.len()).collect();
        let report = sharing.report(&given(&numbers, &shares, &picked));
        assert_eq!(report, Ok(ShareReport::Wrong(vec![named])), "{check:?}");
        picked.remove(named);
        let opened = sharing.secret(&given(&numbers, &shares, &picked)).unwrap();
        assert_eq!(opened.as_slice() == secret, opens, "{check:?}");
    }
}

/// With two spare shares or more the code names the wrong shares by itself: leaving out one share
/// at a time, which `report` does with one spare share alone, would name no other. Random small
/// sharings, damaged in up to three symbols, are reported as that search over every share finds.
#[test]
fn leaving_out_one_share_at_a_time_names_no_more_with_two_spare_shares() {
    let mut drawn = bytes(70, 1 << 17).into_iter();
    let mut below = |bound: usize| {
        let (high, low) = (drawn.next().unwrap(), drawn.next().unwrap());
        usize::from(u16::from_be_bytes([high, low])) % bound
    };
    let mut seen = [0; 4];
    for round in 0..2000 {
        let field = Field::binary([3, 4, 5, 8][round % 4], None).unwrap();
        let k = 1 + below(3);
        let count = (k + 2 + below(3)).min(field.order() - 1);
        let check = [ShareCheck::None, ShareCheck::Digest][below(2)];
        let sharing = Sharing::new(field, k, check).unwrap();
        let secret = [below(field.order()) as u8, below(field.order()) as u8];
        let numbers: Vec<u16> = (1..=count as u16).collect();
        let shares = sharing.share(&secret, random(round as u64), &numbers);
        let mut shares = plain(shares.unwrap());
        for _ in 0..below(4) {
            let (share, at) = (below(count), below(shares[0].len()));
            shares[share][at] = below(field.order()) as u8;
        }
        let all: Vec<usize> = (0..count).collect();
        let opens = |left_out: &[usize]| {
            let kept = all.iter().copied().filter(|at| !left_out.contains(at));
            let kept: Vec<usize> = kept.collect();
            kept.len() >= k && sharing.secret(&given(&numbers, &shares, &kept)).is_ok()
        };
        let alone: Vec<usize> = all.iter().copied().filter(|&at| opens(&[at])).collect();
        let report = sharing.report(&given(&numbers, &shares, &all)).unwrap();
        let kind = match &report {
            ShareReport::Agree => {
                assert_eq!(alone, all);
                0
            }
            ShareReport::Wrong(places) if places.len() == 1 => {
                assert_eq!(&alone, places);
                1
            }
            ShareReport::Wrong(places) => {
                assert!(alone.is_empty() && opens(places));
                2
            }
            ShareReport::Unknown => {
                assert!(alone.is_empty());
                3
            }
            ShareReport::Unchecked => panic!("spare shares were given"),
        };
        seen[kind] += 1;
    }
    assert!(seen.iter().all(|&count| count > 50), "{seen:?}");
}

#[test]
fn shares_shorter_than_the_digest_are_refused_as_such_whether_or_not_they_agree() {
    let sharing = Sharing::new(Field::Gf256, 2, ShareCheck::Digest).unwrap();
    // Four bytes of digest are due, and two are given: shares that differ, then shares that agree.
    let differ: [(u16, &[u8]); 4] = [(1, &[1, 2]), (2, &[3, 4]), (3, &[9, 9]), (4, &[200, 7])];
    let agree: [(u16, &[u8]); 4] = [(1, &[5, 6]), (2, &[5, 6]), (3, &[5, 6]), (4, &[5, 6])];
    for shares in [differ, agree] {
        for count in 2..=4 {
            let some = &shares[..count];
            let length = Some(CodeError::Length);
            assert_eq!(sharing.report(some).err(), length, "{some:?}");
            assert_eq!(sharing.secret(some).err(), length, "{some:?}");
            assert_eq!(sharing.more_shares(some, &[5]).err(), length, "{some:?}");
        }
        // Too few shares, or shares of two lengths, are refused as before.
        assert_eq!(sharing.report(&shares[..1]).err(), Some(CodeError::Count));
    }
    // Elements of eleven bits, six bytes of digest: the length is refused before a symbol that is
    // not of the field.
    let wide = Sharing::new(Field::Gf2048, 2, ShareCheck::Digest).unwrap();
    let outside: [(u16, &[u8]); 2] = [(1, &[0xFF, 0xFF]), (2, &[0, 1])];
    assert_eq!(wide.secret(&outside).err(), Some(CodeError::Length));
    assert_eq!(wide.report(&outside).err(), Some(CodeError::Length));
    let outside: [(u16, &[u8]); 2] = [(1, &[0xFF; 8]), (2, &[0; 8])];
    assert_eq!(wide.secret(&outside).err(), Some(CodeError::Symbol));
    let mixed: [(u16, &[u8]); 3] = [(1, &[1, 2]), (2, &[3, 4]), (3, &[0; 9])];
    assert_eq!(sharing.report(&mixed).err(), Some(CodeError::Length));
    // Exactly the digest: the shares of an empty secret.
    let empty = plain(sharing.share(b"", random(71), &[1, 2, 3]).unwrap());
    let three = given(&[1, 2, 3], &empty, &[0, 1, 2]);
    assert_eq!(sharing.report(&three), Ok(ShareReport::Agree));
}

#[test]
fn a_sharing_that_could_never_be_opened_is_refused_before_its_random_bytes() {
    let never = |_: &mut [u8]| panic!("no random bytes are asked for a refusal");
    let three = Sharing::new(aes(), 3, ShareCheck::Digest).unwrap();
    for (numbers, refusal) in [
        (&[][..], CodeError::Count),
        (&[1, 2], CodeError::Count),
        (&[1, 1], CodeError::Count),
        (&[1, 1, 1], CodeError::Repeated),
        (&[4, 2, 3, 4], CodeError::Repeated),
        (&[0, 1], CodeError::Index),
    ] {
        let refused = three.share(b"key", never, numbers).err();
        assert_eq!(refused, Some(refusal), "{numbers:?}");
    }
    // Sharing anew, from shares that open.
    let two = Sharing::new(aes(), 2, ShareCheck::Digest).unwrap();
    let shares = plain(two.share(b"key", random(72), &[1, 2]).unwrap());
    let from = given(&[1, 2], &shares, &[0, 1]);
    assert_eq!(
        two.reshare(&from, &three, never, &[1, 2]).err(),
        Some(CodeError::Count)
    );
    assert_eq!(
        two.reshare(&from, &three, never, &[1, 2, 2]).err(),
        Some(CodeError::Repeated)
    );
    // Groups: none, one of two, two of one number, and a group with too few members.
    let group = |number, members| Group {
        number,
        sharing: two,
        members,
    };
    let both = &[1, 2][..];
    for (groups, refusal) in [
        (vec![], CodeError::Count),
        (vec![group(1, both)], CodeError::Count),
        (vec![group(1, both), group(1, both)], CodeError::Repeated),
    ] {
        let refused = two.share_groups(b"key", &groups, never).err();
        assert_eq!(refused, Some(refusal), "{groups:?}");
    }
    for (members, refusal) in [(&[1][..], CodeError::Count), (&[3, 3], CodeError::Repeated)] {
        let groups = [group(1, both), group(2, members)];
        let refused = two.share_groups(b"key", &groups, never).err();
        assert_eq!(refused, Some(refusal), "{members:?}");
    }
}

#[test]
fn a_secret_shared_anew_does_not_combine_with_its_old_shares() {
    let secret = bytes(12, 32);
    let old = Sharing::new(aes(), 2, ShareCheck::Digest).unwrap();
    let shares = plain(old.share(&secret, random(13), &[1, 2, 3]).unwrap());
    let new = Sharing::new(aes(), 3, ShareCheck::Digest).unwrap();
    let numbers = [1, 2, 3, 4, 5];
    let from = given(&[1, 2, 3], &shares, &[2, 0]);
    let fresh = plain(old.reshare(&from, &new, random(14), &numbers).unwrap());
    let back = new.secret(&given(&numbers, &fresh, &[4, 2, 0])).unwrap();
    assert_eq!(back.as_slice(), secret.as_slice());
    // An old share among new ones is refused by the digest.
    let mixed = [
        (1, shares[0].as_slice()),
        (2, fresh[1].as_slice()),
        (3, fresh[2].as_slice()),
    ];
    assert_eq!(new.secret(&mixed).err(), Some(CodeError::Check));
    // Shares that disagree are not shared anew.
    let mut wrong = shares.clone();
    wrong[0][0] ^= 1;
    let from = given(&[1, 2, 3], &wrong, &[0, 1, 2]);
    assert_eq!(
        old.reshare(&from, &new, random(15), &numbers).err(),
        Some(CodeError::Check)
    );
}

#[test]
fn a_share_numbered_0_or_a_secret_of_no_whole_symbols_is_refused() {
    let never = |_: &mut [u8]| panic!("no random bytes are asked for a refusal");
    let sharing = Sharing::new(aes(), 2, ShareCheck::Digest).unwrap();
    assert_eq!(
        sharing.share(b"key", never, &[1, 0]).err(),
        Some(CodeError::Index)
    );
    assert_eq!(
        sharing.share(b"key", never, &[256]).err(),
        Some(CodeError::Index)
    );
    let shares = plain(sharing.share(b"key", random(16), &[1, 2]).unwrap());
    let two = given(&[1, 2], &shares, &[0, 1]);
    assert_eq!(
        sharing.more_shares(&two, &[3, 0]).err(),
        Some(CodeError::Index)
    );
    let sharing = Sharing::new(Field::Gf2048, 2, ShareCheck::None).unwrap();
    assert_eq!(
        sharing.share(b"key", never, &[1, 2]).err(),
        Some(CodeError::Length)
    );
    assert_eq!(
        sharing.share(&[0x08, 0x00], |_| (), &[1, 2]).err(),
        Some(CodeError::Symbol)
    );
    // No share is left for a threshold of every element.
    assert_eq!(
        Sharing::new(aes(), 256, ShareCheck::None).err(),
        Some(CodeError::Threshold)
    );
}

#[test]
fn the_cyclic_codes_refuse_a_field_the_element_2_does_not_generate() {
    assert_eq!(
        CyclicCode::new(aes(), 3, 2, 0, 1).err(),
        Some(CodeError::Shape)
    );
    let field = Field::binary(4, Some(0x1F)).unwrap();
    assert_eq!(
        CyclicCode::new(field, 2, 2, 0, 1).err(),
        Some(CodeError::Shape)
    );
    // Two fields of 65,536 elements: in the composite one 2 is a byte, in the other it is x.
    assert_eq!(
        CyclicCode::new(Field::Gf65536, 3, 2, 0, 1).err(),
        Some(CodeError::Shape)
    );
    assert!(CyclicCode::new(Field::binary(16, None).unwrap(), 3, 2, 0, 1).is_ok());
    assert!(CyclicCode::new(Field::binary(8, Some(0x187)).unwrap(), 3, 2, 0, 1).is_ok());
}

/// Two of three groups: the first 2 of 3 members, the second 1 of 1, the third 3 of 5 with a
/// digest; the groups' shares carry one too.
fn three_groups() -> (Sharing, [Sharing; 3]) {
    let among = Sharing::new(aes(), 2, ShareCheck::Digest).unwrap();
    let members = [
        Sharing::new(aes(), 2, ShareCheck::None).unwrap(),
        Sharing::new(aes(), 1, ShareCheck::None).unwrap(),
        Sharing::new(aes(), 3, ShareCheck::Digest).unwrap(),
    ];
    (among, members)
}

#[test]
fn a_secret_shared_in_groups_needs_enough_members_of_enough_groups() {
    let (among, sharings) = three_groups();
    let secret = bytes(20, 32);
    let numbers: [&[u16]; 3] = [&[1, 2, 3], &[1], &[1, 2, 3, 4, 5]];
    let groups: Vec<Group> = (0..3)
        .map(|i| Group {
            number: i as u16 + 1,
            sharing: sharings[i],
            members: numbers[i],
        })
        .collect();
    let mut seed = 21;
    let made = among
        .share_groups(&secret, &groups, |out| {
            out.copy_from_slice(&bytes(seed, out.len()));
            seed += 1;
        })
        .unwrap();
    let made: Vec<Vec<Vec<u8>>> = made.into_iter().map(plain).collect();
    assert_eq!(made.iter().map(Vec::len).collect::<Vec<_>>(), [3, 1, 5]);
    assert_eq!(
        Some(made[2][0].len()),
        among
            .share_len(32)
            .and_then(|len| sharings[2].share_len(len))
    );
    let brought = |group: usize, picked: &[usize]| -> Vec<(u16, &[u8])> {
        given(numbers[group], &made[group], picked)
    };
    let first = brought(0, &[2, 0]);
    let third = brought(2, &[4, 1, 3]);
    let second = brought(1, &[0]);
    let open = |group: usize, shares| GroupShares {
        number: group as u16 + 1,
        sharing: sharings[group],
        shares,
    };
    for pair in [
        [open(0, &first), open(2, &third)],
        [open(1, &second), open(0, &first)],
    ] {
        assert_eq!(
            among.secret_groups(&pair).unwrap().as_slice(),
            secret.as_slice()
        );
    }
    // One group alone, or a group short of members, gives nothing.
    assert_eq!(
        among.secret_groups(&[open(2, &third)]).err(),
        Some(CodeError::Count)
    );
    let short = brought(2, &[0, 1]);
    assert_eq!(
        among
            .secret_groups(&[open(0, &first), open(2, &short)])
            .err(),
        Some(CodeError::Count)
    );
}

#[test]
fn a_wrong_member_and_a_wrong_group_are_named() {
    let (among, sharings) = three_groups();
    let secret = bytes(30, 16);
    let numbers: [&[u16]; 3] = [&[1, 2], &[1], &[1, 2, 3, 4]];
    let groups: Vec<Group> = (0..3)
        .map(|i| Group {
            number: i as u16 + 1,
            sharing: sharings[i],
            members: numbers[i],
        })
        .collect();
    let mut made: Vec<Vec<Vec<u8>>> = among
        .share_groups(&secret, &groups, |out| out.fill(0x33))
        .unwrap()
        .into_iter()
        .map(plain)
        .collect();
    // In the third group one spare share and the digest name the wrong member; the first group,
    // two members without a digest, gives a wrong share of the groups, which the others name.
    made[2][3][0] ^= 1;
    made[0][1][4] ^= 1;
    let first = given(numbers[0], &made[0], &[0, 1]);
    let second = given(numbers[1], &made[1], &[0]);
    let third = given(numbers[2], &made[2], &[0, 1, 2, 3]);
    let shares = [
        GroupShares {
            number: 1,
            sharing: sharings[0],
            shares: &first,
        },
        GroupShares {
            number: 2,
            sharing: sharings[1],
            shares: &second,
        },
        GroupShares {
            number: 3,
            sharing: sharings[2],
            shares: &third,
        },
    ];
    let report = among.report_groups(&shares).unwrap();
    assert_eq!(
        report.groups,
        [
            Ok(ShareReport::Unchecked),
            Ok(ShareReport::Unchecked),
            Ok(ShareReport::Wrong(vec![3]))
        ]
    );
    assert_eq!(report.opened, [0, 1, 2]);
    assert_eq!(report.among, Ok(ShareReport::Wrong(vec![0])));
    assert_eq!(among.secret_groups(&shares).err(), Some(CodeError::Check));
}

/// A wrong group is named by its place among all the groups given, not among those that opened.
#[test]
fn a_wrong_group_after_one_that_opens_nothing_is_named_by_its_own_place() {
    let among = Sharing::new(aes(), 2, ShareCheck::Digest).unwrap();
    let sharing = Sharing::new(aes(), 1, ShareCheck::None).unwrap();
    let mut made = plain(
        among
            .share(&bytes(41, 16), random(42), &[1, 2, 3, 4])
            .unwrap(),
    );
    made[2][5] ^= 1;
    // Groups of one member, whose share is the group's own; the first group brings none.
    let members: Vec<_> = made.iter().map(|share| [(1, share.as_slice())]).collect();
    let mut groups: Vec<GroupShares> = (1..)
        .zip(&members)
        .map(|(number, shares)| GroupShares {
            number,
            sharing,
            shares,
        })
        .collect();
    groups[0].shares = &[];
    let report = among.report_groups(&groups).unwrap();
    assert_eq!(report.groups[0], Err(CodeError::Count));
    assert_eq!(report.opened, [1, 2, 3]);
    assert_eq!(report.among, Ok(ShareReport::Wrong(vec![2])));
}

#[test]
fn a_share_numbered_0_is_refused_wherever_shares_are_read() {
    for check in [ShareCheck::None, ShareCheck::Digest] {
        let sharing = Sharing::new(aes(), 2, check).unwrap();
        let shares = plain(sharing.share(b"key", random(40), &[1, 2, 3]).unwrap());
        // The secret itself, given as a share numbered 0, with one share: exactly the threshold.
        let opened = plain(
            Code::new(aes(), 2)
                .unwrap()
                .rebuild(&[(1, &shares[0][..]), (2, &shares[1][..])], &[0])
                .unwrap(),
        );
        let posing = [(0, opened[0].as_slice()), (1, shares[0].as_slice())];
        assert_eq!(
            sharing.secret(&posing).err(),
            Some(CodeError::Index),
            "{check:?}"
        );
        assert_eq!(sharing.report(&posing).err(), Some(CodeError::Index));
        let later = [posing[1], posing[0]];
        assert_eq!(sharing.secret(&later).err(), Some(CodeError::Index));
        assert_eq!(sharing.report(&later).err(), Some(CodeError::Index));
        assert_eq!(
            sharing.more_shares(&posing, &[4]).err(),
            Some(CodeError::Index)
        );
        let other = Sharing::new(aes(), 3, check).unwrap();
        assert_eq!(
            sharing.reshare(&posing, &other, |_| (), &[1]).err(),
            Some(CodeError::Index)
        );
        // In groups: a member numbered 0, and a group numbered 0 or as no element of the field is.
        let one = Sharing::new(aes(), 1, ShareCheck::None).unwrap();
        let members = [(0, opened[0].as_slice())];
        let group = [GroupShares {
            number: 1,
            sharing: one,
            shares: &members,
        }];
        assert_eq!(sharing.secret_groups(&group).err(), Some(CodeError::Index));
        let member = [(1, shares[0].as_slice())];
        for number in [0, 256] {
            let groups = [number, 2].map(|number| GroupShares {
                number,
                sharing: one,
                shares: &member,
            });
            assert_eq!(sharing.secret_groups(&groups).err(), Some(CodeError::Index));
            // Before its members are read: it is the number that is refused, not that there are
            // none. Of two groups that fail, the first is the answer.
            let nobody = groups.map(|group| GroupShares {
                shares: &[],
                ..group
            });
            assert_eq!(sharing.secret_groups(&nobody).err(), Some(CodeError::Index));
            let other_way = [nobody[1], nobody[0]];
            assert_eq!(
                sharing.secret_groups(&other_way).err(),
                Some(CodeError::Count)
            );
            // The group is named and opens nothing; one group is left, too few.
            let report = sharing.report_groups(&groups).unwrap();
            assert_eq!(report.groups[0], Err(CodeError::Index));
            assert_eq!(
                (report.opened, report.among),
                (vec![1], Err(CodeError::Count))
            );
        }
    }
}

#[test]
fn the_debug_text_of_group_shares_shows_no_byte_of_a_share() {
    let sharing = Sharing::new(aes(), 2, ShareCheck::None).unwrap();
    let shares = [(1, &[0xAB_u8; 5][..]), (2, &[0xCD; 5][..])];
    let groups = [
        GroupShares {
            number: 1,
            sharing,
            shares: &shares,
        },
        GroupShares {
            number: 2,
            sharing,
            shares: &shares[..1],
        },
    ];
    for text in [format!("{groups:?}"), format!("{groups:#?}")] {
        assert!(
            !text.contains("171") && !text.contains("205") && !text.contains("AB"),
            "{text}"
        );
        assert!(
            text.contains("shares: 2") && text.contains("shares: 1"),
            "{text}"
        );
    }
}

#[test]
fn the_length_of_a_share_is_whole_symbols_or_none() {
    for check in [ShareCheck::None, ShareCheck::Digest] {
        let one = Sharing::new(aes(), 2, check).unwrap();
        let two = Sharing::new(Field::Gf2048, 2, check).unwrap();
        assert_eq!(one.share_len(0), Some(one.check_len()));
        assert_eq!(two.share_len(0), Some(two.check_len()));
        assert_eq!(two.share_len(3), None);
        // At the end of `usize`: a whole length that does not fit with its digest is `None`.
        let last = usize::MAX - 1;
        assert_eq!(two.share_len(last), last.checked_add(two.check_len()));
        assert_eq!(
            one.share_len(usize::MAX),
            usize::MAX.checked_add(one.check_len())
        );
        if let Some(len) = two.share_len(last) {
            assert_eq!(len % 2, 0);
        }
    }
    // An empty secret is shared and given back, with and without a digest.
    for check in [ShareCheck::None, ShareCheck::Digest] {
        let sharing = Sharing::new(aes(), 2, check).unwrap();
        let shares = plain(sharing.share(b"", random(50), &[1, 2]).unwrap());
        let two = given(&[1, 2], &shares, &[1, 0]);
        assert!(sharing.secret(&two).unwrap().is_empty());
    }
}

#[test]
fn a_group_numbered_0_is_named_and_opens_nothing() {
    let among = Sharing::new(aes(), 2, ShareCheck::Digest).unwrap();
    let one = Sharing::new(aes(), 1, ShareCheck::None).unwrap();
    let secret = bytes(60, 16);
    let groups = [
        Group {
            number: 1,
            sharing: one,
            members: &[1],
        },
        Group {
            number: 2,
            sharing: one,
            members: &[1],
        },
    ];
    let made: Vec<Vec<Vec<u8>>> = among
        .share_groups(&secret, &groups, |out| out.fill(0x11))
        .unwrap()
        .into_iter()
        .map(plain)
        .collect();
    let first = [(1, made[0][0].as_slice())];
    let second = [(1, made[1][0].as_slice())];
    // The first group brought under number 0: too few groups are left, and the report says why.
    let brought = [
        GroupShares {
            number: 0,
            sharing: one,
            shares: &first,
        },
        GroupShares {
            number: 2,
            sharing: one,
            shares: &second,
        },
    ];
    let report = among.report_groups(&brought).unwrap();
    assert_eq!(
        report.groups,
        [Err(CodeError::Index), Ok(ShareReport::Unchecked)]
    );
    assert_eq!(report.opened, [1]);
    assert_eq!(report.among, Err(CodeError::Count));
    assert_eq!(among.secret_groups(&brought).err(), Some(CodeError::Index));
    // Under their own numbers both open, and the secret comes back.
    let right = [
        GroupShares {
            number: 1,
            sharing: one,
            shares: &first,
        },
        GroupShares {
            number: 2,
            sharing: one,
            shares: &second,
        },
    ];
    assert_eq!(among.report_groups(&right).unwrap().opened, [0, 1]);
    assert_eq!(
        among.secret_groups(&right).unwrap().as_slice(),
        secret.as_slice()
    );
}

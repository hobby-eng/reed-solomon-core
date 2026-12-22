//! Round trips on public, synthetic inputs for the follow-up checkout.
#![forbid(unsafe_code)]

use reed_solomon_core::{Code, Field, ShareCheck, ShareReport, Sharing};

fn fields() -> impl Iterator<Item = Field> {
    (2..=16)
        .map(|m| Field::binary(m, None).unwrap())
        .chain([Field::Gf65536, Field::binary(8, Some(0x11b)).unwrap()])
}

#[test]
fn every_pair_recovers_the_data_and_repeated_output_indexes_keep_their_order() {
    let data: [&[u8]; 2] = [&[0, 1, 0, 2], &[0, 2, 0, 3]];
    for field in fields() {
        let code = Code::new(field, 2).unwrap();
        let last = u16::try_from(field.order() - 1).unwrap();
        let points = [0, 1, 2, last];
        let plain = code.encode(&data, &points).unwrap();
        let targets = [last, 1, 0, last, 2, 1];
        let wanted = [3_usize, 1, 0, 3, 2, 1].map(|i| plain[i].as_slice());
        let encoded = code.encode(&data, &targets).unwrap();
        assert_eq!(
            encoded.iter().map(|b| b.as_slice()).collect::<Vec<_>>(),
            wanted
        );
        for i in 0..4 {
            for j in 0..i {
                let given = [i, j].map(|p| (points[p], plain[p].as_slice()));
                let made = code.rebuild(&given, &targets).unwrap();
                assert_eq!(
                    made.iter().map(|b| b.as_slice()).collect::<Vec<_>>(),
                    wanted
                );
                assert_eq!(made[1].as_slice(), data[1]);
                assert_eq!(made[2].as_slice(), data[0]);
            }
        }
    }
}

#[test]
fn all_thirty_five_triples_open_the_same_public_value() {
    let numbers = [1, 2, 3, 4, 5, 6, 7];
    let value = [0, 1, 0, 3];
    for field in fields().filter(|f| f.order() >= 8) {
        for check in [ShareCheck::None, ShareCheck::Digest] {
            let sharing = Sharing::new(field, 3, check).unwrap();
            // Deterministic filler for public fixtures only.
            let parts = sharing.share(&value, |b| b.fill(0x35), &numbers).unwrap();
            let part = |i: usize| (numbers[i], parts[i].as_slice());
            let all = [0, 1, 2, 3, 4, 5, 6].map(part);
            assert_eq!(sharing.report(&all), Ok(ShareReport::Agree));
            let exact = match check {
                ShareCheck::None => ShareReport::Unchecked,
                ShareCheck::Digest => ShareReport::Agree,
            };
            let mut count = 0;
            for i in 0..7 {
                for j in 0..i {
                    for k in 0..j {
                        let triple = [i, j, k].map(part);
                        assert_eq!(sharing.secret(&triple).unwrap().as_slice(), &value);
                        assert_eq!(sharing.report(&triple).unwrap(), exact);
                        count += 1;
                    }
                }
            }
            assert_eq!(count, 35);
        }
    }
}

//! Finding ARC007: no test plans changes in shards longer than one stripe of the decoder. Shards
//! of one stripe and a bit more, with a wrong symbol at the first, the last whole and the very
//! last place, are planned, compared with what was changed, put right and compared again.
//! Exit code 101: a plan missed a change or named another.
use reed_solomon_core::{Code, Field, Plan};

/// As in src/correct.rs: the syndromes of one stripe take at most this many bytes.
const SYNDROME_BYTES: usize = 1 << 22;

fn main() {
    let mut cases = 0;
    for (field, width) in [(Field::Gf256, 1), (Field::Gf2048, 2), (Field::Gf65536, 2)] {
        for spare in [2, 3, 5] {
            let stripe = SYNDROME_BYTES / spare / width * width;
            for length in [
                stripe - width,
                stripe,
                stripe + width,
                2 * stripe + 7 * width,
            ] {
                let code = Code::new(field, 3).unwrap();
                let data: Vec<Vec<u8>> = (1..4_usize)
                    .map(|shard| {
                        let byte = |at: usize| {
                            if at % width == 0 && width == 2 {
                                0
                            } else {
                                at * shard % 251
                            }
                        };
                        (0..length).map(|at| byte(at) as u8).collect()
                    })
                    .collect();
                let given: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
                let numbers: Vec<u16> = (0..3 + spare as u16).collect();
                let right: Vec<Vec<u8>> = code
                    .encode(&given, &numbers)
                    .unwrap()
                    .iter()
                    .map(|shard| shard.to_vec())
                    .collect();
                for place in [
                    0,
                    (length / stripe * stripe).min(length - width),
                    length - width,
                ] {
                    let mut wrong = right.clone();
                    wrong[1][place + width - 1] ^= 0x15;
                    let read: Vec<(u16, &[u8])> =
                        (0..).zip(wrong.iter().map(Vec::as_slice)).collect();
                    let Plan::Changes(changes) = code.plan(&read, &[]).unwrap() else {
                        panic!(
                            "{field:?}, {spare} spare, {length} bytes, place {place}: no change found"
                        );
                    };
                    let found: Vec<_> = changes
                        .iter()
                        .map(|change| (change.shard, change.symbol))
                        .collect();
                    assert_eq!(found, [(1, place / width)]);
                    let mut held: Vec<(u16, &mut [u8])> =
                        (0..).zip(wrong.iter_mut().map(Vec::as_mut_slice)).collect();
                    code.apply(&mut held, &changes).unwrap();
                    assert_eq!(wrong, right);
                    cases += 1;
                }
            }
        }
    }
    println!("{cases} plans in shards of up to two stripes and a bit: every change found and made");
}

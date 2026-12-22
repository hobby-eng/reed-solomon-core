//! Why the time of `Code::correct` follows the value of an error in GF(2^10) and GF(2^11): the
//! search for a syndrome other than zero stops at the first such byte. Two classes of random errors:
//! those whose first syndrome has a high byte of zero against the others, which must show; and, both
//! with a high byte other than zero, errors with an even against an odd number, which must not.
//! Exit code 1: either answer is not as told.
#[path = "../timing.rs"]
mod timing;
use reed_solomon_core::{Code, Correction, Field};
use std::hint::black_box;
use timing::{LEAK_T, measure};

/// The product in the field of 2^`degree` elements by `polynomial`.
fn times(degree: u32, polynomial: u32, a: u32, b: u32) -> u32 {
    let mut wide = (0..degree)
        .filter(|bit| b >> bit & 1 == 1)
        .fold(0, |sum, bit| sum ^ (a << bit));
    for bit in (degree..2 * degree).rev() {
        if wide >> bit & 1 == 1 {
            wide ^= polynomial << (bit - degree);
        }
    }
    wide
}

fn main() {
    let samples: usize = std::env::args()
        .nth(1)
        .and_then(|n| n.parse().ok())
        .unwrap_or(1_000_000);
    let mut failed = false;
    for (degree, polynomial) in [(10, 0x409), (11, 0x805)] {
        let field = if degree == 11 {
            Field::Gf2048
        } else {
            Field::binary(10, Some(polynomial)).unwrap()
        };
        let order = 1 << degree;
        // The weight of shard 5 among the points 0 to 7: one over the product of the differences.
        let below = (0..8)
            .filter(|&at| at != 5)
            .fold(1, |product, at| times(degree, polynomial, product, 5 ^ at));
        let weight = (1..order)
            .find(|&w| times(degree, polynomial, w, below) == 1)
            .unwrap();
        let low = |error: u32| times(degree, polynomial, weight, error) < 256;
        let code = Code::new(field, 4).unwrap();
        let next = |seed: &mut u64| {
            *seed = seed
                .wrapping_mul(0x5851_F42D_4C95_7F2D)
                .wrapping_add(0x1405_7B7E_F767_814F);
            (*seed >> 40) as u32 % order
        };
        for (name, shows, wanted) in [
            (
                "high byte zero against not",
                true,
                &(|fixed: bool, e: u32| e != 0 && low(e) == fixed) as &dyn Fn(bool, u32) -> bool,
            ),
            (
                "even against odd, high byte not zero",
                false,
                &|fixed: bool, e: u32| e != 0 && !low(e) && (e % 2 == 0) == fixed,
            ),
        ] {
            let result = measure(
                |fixed, mut seed| {
                    loop {
                        let error = next(&mut seed);
                        if wanted(fixed, error) {
                            return (error as u16).to_be_bytes();
                        }
                    }
                },
                |error: &[u8; 2]| {
                    let mut set = [[0_u8; 2]; 8];
                    set[5] = *error;
                    let mut index = 0;
                    let mut shards = set.each_mut().map(|shard| {
                        index += 1;
                        (index - 1, &mut shard[..])
                    });
                    assert!(matches!(
                        black_box(code.correct(&mut shards)),
                        Ok(Correction::Corrected(_))
                    ));
                },
                samples,
                1,
            );
            let right = (result.t.abs() > LEAK_T) == shows;
            failed |= !right;
            println!(
                "GF(2^{degree}), {name}: |t| {:.1}, {}",
                result.t.abs(),
                if right { "as told" } else { "NOT as told" }
            );
        }
    }
    std::process::exit(i32::from(failed));
}

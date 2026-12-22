//! Dudect timing of the calls that take a secret: CHECK-SEC-013. Each case compares two classes of
//! input that differ only in secret values. A known-leaky comparison runs first and must show.
//! Exit code 1: the control stayed silent, or a case showed |t| above 4.5 in two runs.
#[path = "../timing.rs"]
mod timing;

#[cfg(not(feature = "protect"))]
#[path = "../../../../../../../src/compare.rs"]
mod compare;
#[cfg(not(feature = "protect"))]
use compare::equal_bytes;
#[cfg(feature = "protect")]
use reed_solomon_core::protect::equal_bytes;

use reed_solomon_core::{Code, Correction, Field, ShareCheck, Sharing};
use std::hint::black_box;
use timing::{LEAK_T, Timing, measure};

/// Bytes that follow from `seed` (SplitMix64).
fn bytes<const N: usize>(mut seed: u64) -> [u8; N] {
    let mut out = [0; N];
    for byte in &mut out {
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        *byte = (z ^ (z >> 31)) as u8;
    }
    out
}

/// `N` bytes as symbols of `field`.
fn symbols<const N: usize>(field: Field, seed: u64) -> [u8; N] {
    let mut out = bytes::<N>(seed);
    let top = (field.order() - 1) >> (8 * (field.symbol_bytes() - 1));
    for symbol in out.chunks_exact_mut(field.symbol_bytes()) {
        symbol[0] &= top as u8;
    }
    out
}

fn leaky(a: &[u8], b: &[u8]) -> bool {
    a.iter().zip(b).all(|(a, b)| black_box(a) == black_box(b))
}

/// Two 32-byte values that differ in their first byte (fixed) or their last (random).
fn pair(fixed: bool, seed: u64) -> ([u8; 32], [u8; 32]) {
    let own = bytes::<32>(seed);
    let mut given = own;
    given[if fixed { 0 } else { 31 }] ^= 0x41;
    (own, given)
}

fn main() {
    let samples: usize = std::env::args()
        .nth(1)
        .and_then(|n| n.parse().ok())
        .unwrap_or(1_000_000);
    let aes = Field::binary(8, Some(0x11B)).unwrap();
    let ten = Field::binary(10, None).unwrap();
    let mut failed = false;
    let control = measure(
        pair,
        |(a, b)| {
            black_box(leaky(a, b));
        },
        samples,
        4,
    );
    println!(
        "control, a comparison that stops early: |t| {:.1}",
        control.t
    );
    failed |= control.t <= LEAK_T;
    let mut case = |name: &str, run: &mut dyn FnMut() -> Timing| {
        let first = run();
        let mut line = format!(
            "{name}: |t| {:.2} over {} + {}",
            first.t, first.fixed, first.random
        );
        if first.t > LEAK_T {
            let again = run();
            line += &format!(", again {:.2}", again.t);
            if again.t > LEAK_T {
                failed = true;
                line += "  <- DIFFERS";
            }
        }
        println!("{line}");
    };
    case("equal_bytes, 32 bytes, first against last", &mut || {
        measure(
            pair,
            |(a, b)| {
                black_box(equal_bytes(a, b));
            },
            samples,
            4,
        )
    });
    for (name, field) in [
        ("AES field", aes),
        ("GF(2^8)", Field::Gf256),
        ("GF(2^11)", Field::Gf2048),
        ("GF(2^16)", Field::Gf65536),
        ("GF(2^10)", ten),
    ] {
        let sharing = Sharing::new(field, 2, ShareCheck::Digest).unwrap();
        // The mask is random in both classes; the secret is zero or random.
        case(
            &format!("share, 2 of 3, {name}, zero against random secret"),
            &mut || {
                measure(
                    |fixed, seed| {
                        (
                            if fixed {
                                [0; 32]
                            } else {
                                symbols::<32>(field, seed)
                            },
                            bytes::<48>(!seed),
                        )
                    },
                    |(secret, mask): &([u8; 32], [u8; 48])| {
                        let made = sharing.share(
                            secret,
                            |out| {
                                let n = out.len();
                                out.copy_from_slice(&mask[..n]);
                            },
                            &[1, 2, 3],
                        );
                        black_box(made.unwrap());
                    },
                    samples / 4,
                    1,
                )
            },
        );
        let length = sharing.share_len(32).unwrap();
        case(
            &format!("secret, 2 of 3, {name}, shares of a zero against a random secret"),
            &mut || {
                measure(
                    |fixed, seed| {
                        let secret = if fixed {
                            [0; 32]
                        } else {
                            symbols::<32>(field, seed)
                        };
                        let mask = bytes::<48>(!seed);
                        let made = sharing
                            .share(
                                &secret,
                                |out| {
                                    let n = out.len();
                                    out.copy_from_slice(&mask[..n]);
                                },
                                &[1, 3],
                            )
                            .unwrap();
                        let mut shares = [[0_u8; 48]; 2];
                        for (to, from) in shares.iter_mut().zip(&made) {
                            to[..length].copy_from_slice(from);
                        }
                        shares
                    },
                    |shares: &[[u8; 48]; 2]| {
                        black_box(
                            sharing
                                .secret(&[(1, &shares[0][..length]), (3, &shares[1][..length])])
                                .unwrap(),
                        );
                    },
                    samples / 4,
                    1,
                )
            },
        );
        // One wrong symbol in one column of a set of zeros: its error is 1 or random.
        let code = Code::new(field, 4).unwrap();
        let width = field.symbol_bytes();
        case(
            &format!("correct, {name}, an error of 1 against a random one"),
            &mut || {
                measure(
                    |fixed, seed| {
                        let mut error = symbols::<2>(field, seed);
                        if fixed || error[..width].iter().all(|&byte| byte == 0) {
                            error = [0; 2];
                            error[width - 1] = 1;
                        }
                        error
                    },
                    |error: &[u8; 2]| {
                        let mut set = [[0_u8; 2]; 8];
                        set[5] = *error;
                        let mut index = 0;
                        let mut shards = set.each_mut().map(|shard| {
                            index += 1;
                            (index - 1, &mut shard[..width])
                        });
                        assert!(matches!(
                            black_box(code.correct(&mut shards)),
                            Ok(Correction::Corrected(_))
                        ));
                    },
                    samples / 4,
                    1,
                )
            },
        );
    }
    std::process::exit(i32::from(failed));
}

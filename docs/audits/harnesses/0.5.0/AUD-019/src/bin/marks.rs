//! One call with its secret bytes marked for Memcheck: CHECK-SEC-013. `marks <case>` under
//! `valgrind --error-exitcode=99 --track-origins=yes`; every report is a branch or an address that
//! depends on a secret. `marks list` names the cases; `leaky` is the control, which must report.
#[path = "../secret_marks.rs"]
mod secret_marks;

use reed_solomon_core::{Code, CyclicCode, DataDigest, Field, Pile, SetFacts, ShareCheck, Sharing};
use secret_marks::{mark_public, mark_secret};
use std::hint::black_box;

const CASES: [&str; 11] = [
    "leaky",
    "equal",
    "share-aes",
    "share-gf2048",
    "secret-aes",
    "secret-gf2048",
    "encode-gf256",
    "encode-gf65536",
    "rebuild-gf2048",
    "cyclic-gf2048",
    "files-gf256",
];
const SECRET: [u8; 32] = *b"\x00\x01\x02\x03\x04\x05\x06\x07\x00\x01\x02\x03\x04\x05\x06\x07\x00\x01\x02\x03\x04\x05\x06\x07\x00\x01\x02\x03\x04\x05\x06\x07";

fn main() {
    let case = std::env::args().nth(1).unwrap_or_default();
    let aes = Field::binary(8, Some(0x11B)).unwrap();
    match case.as_str() {
        "list" => println!("{}", CASES.join("\n")),
        "leaky" => {
            let secret = black_box(SECRET);
            mark_secret(&secret);
            println!("{}", if secret[3] > 7 { "a" } else { "b" });
        }
        "equal" => {
            let (a, b) = (black_box(SECRET), black_box(SECRET));
            mark_secret(&a);
            mark_secret(&b);
            #[cfg(feature = "protect")]
            black_box(reed_solomon_core::protect::equal_bytes(&a, &b));
        }
        "share-aes" | "share-gf2048" => {
            let field = if case == "share-aes" {
                aes
            } else {
                Field::Gf2048
            };
            let sharing = Sharing::new(field, 2, ShareCheck::Digest).unwrap();
            let secret = black_box(SECRET);
            mark_secret(&secret);
            let shares = sharing
                .share(
                    &secret,
                    |random| {
                        random.fill(0x35);
                        mark_secret(random);
                    },
                    &[1, 2, 3],
                )
                .unwrap();
            for share in &shares {
                mark_public(share);
            }
            println!(
                "{}",
                shares.iter().map(|share| u64::from(share[0])).sum::<u64>()
            );
        }
        "secret-aes" | "secret-gf2048" => {
            let field = if case == "secret-aes" {
                aes
            } else {
                Field::Gf2048
            };
            let sharing = Sharing::new(field, 2, ShareCheck::Digest).unwrap();
            let shares = sharing
                .share(&SECRET, |random| random.fill(0x35), &[1, 3])
                .unwrap();
            for share in &shares {
                mark_secret(share);
            }
            let secret = sharing.secret(&[(1, &shares[0]), (3, &shares[1])]).unwrap();
            mark_public(&secret);
            assert_eq!(*secret, SECRET);
        }
        "encode-gf256" | "encode-gf65536" => {
            let field = if case == "encode-gf256" {
                Field::Gf256
            } else {
                Field::Gf65536
            };
            let secret = black_box(SECRET);
            mark_secret(&secret);
            let (a, b) = secret.split_at(16);
            let set = Code::new(field, 2)
                .unwrap()
                .encode(&[a, b], &[0, 1, 2, 3])
                .unwrap();
            for shard in &set {
                mark_public(shard);
            }
            println!("{}", set[3][0]);
        }
        "rebuild-gf2048" => {
            let code = Code::new(Field::Gf2048, 2).unwrap();
            let (a, b) = SECRET.split_at(16);
            let set = code.encode(&[a, b], &[2, 3]).unwrap();
            for shard in &set {
                mark_secret(shard);
            }
            let back = code.rebuild(&[(2, &set[0]), (3, &set[1])], &[0]).unwrap();
            mark_public(&back[0]);
            assert_eq!(*back[0], *a);
        }
        "cyclic-gf2048" => {
            let code = CyclicCode::new(Field::Gf2048, 4, 2, 1, 1).unwrap();
            let secret = black_box(SECRET);
            mark_secret(&secret);
            let data: Vec<&[u8]> = secret.chunks_exact(8).collect();
            let parity = code.encode(&data).unwrap();
            for shard in &parity {
                mark_public(shard);
            }
            println!("{}", parity[0][0]);
        }
        "files-gf256" => {
            let facts = SetFacts::new(Field::Gf256, b"id", 2, 32, 8, None).unwrap();
            let secret = black_box(SECRET);
            mark_secret(&secret);
            let files = facts.files(&secret, &[0, 2]).unwrap();
            let given: Vec<&[u8]> = files.iter().map(|file| &file[..]).collect();
            for file in &given {
                mark_public(file);
            }
            let pile = Pile::new(&given).unwrap();
            assert_eq!(*pile.sets()[0].rebuild(None).unwrap().data, SECRET);
            let _ = DataDigest::Sha256;
        }
        other => {
            eprintln!("no case {other}");
            std::process::exit(2);
        }
    }
}

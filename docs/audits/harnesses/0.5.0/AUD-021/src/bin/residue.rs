//! Which bytes of a synthetic secret stay in the memory of a process after a call of the crate.
//! `residue <case>...`: starts itself as a child that makes the secret from a seed, makes the call,
//! wipes or drops all it owns and waits; the parent, which alone holds the patterns, reads every
//! readable mapping of the child and counts the 8-byte pieces of the secret, the random bytes and
//! the shares it finds, as they are and with each word's bytes swapped.
use reed_solomon_core::{
    Code, Correction, CyclicCode, DataDigest, Field, Mark, Pile, Plan, SetFacts, ShareCheck,
    Sharing, Zeroize,
};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::FileExt;
use std::process::{Command, Stdio};

const LEN: usize = 16;

#[inline(never)]
fn byte(seed: u64, at: usize) -> u8 {
    let mut z = seed.wrapping_add((at as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) >> 13) as u8
}

#[inline(never)]
fn fill(seed: u64, out: &mut [u8]) {
    for (at, slot) in out.iter_mut().enumerate() {
        *slot = byte(seed, at);
        std::hint::black_box(&slot);
    }
}

fn random(seed: u64) -> impl FnMut(&mut [u8]) + Send {
    move |out| fill(seed ^ 0xABCD_EF01, out)
}

fn aes() -> Field {
    Field::binary(8, Some(0x11B)).unwrap()
}

fn sharing() -> Sharing {
    Sharing::new(aes(), 2, ShareCheck::Digest).unwrap()
}

#[inline(never)]
fn leak(secret: &[u8]) {
    let mut on_stack = [0_u8; 4096];
    on_stack[2000..2000 + LEN].copy_from_slice(secret);
    std::hint::black_box(&mut on_stack);
    let heap = secret.repeat(40);
    std::hint::black_box(&heap);
}

#[inline(never)]
fn child(case: &str, seed: u64) {
    if case.starts_with("threads-") {
        std::thread::spawn(std::thread::park);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let case = case.trim_start_matches("threads-");
    #[cfg(feature = "protect")]
    if let Some(case) = case.strip_prefix("strict-") {
        return strict::child(case, seed);
    }
    let mut secret = vec![0_u8; LEN];
    fill(seed, &mut secret);
    call(case, seed, &secret);
    secret.zeroize();
}

/// The ordinary calls, on inputs of the caller's that it wipes.
#[inline(never)]
fn call(case: &str, seed: u64, secret: &[u8]) {
    match case {
        "none" => {}
        "leaky" => leak(secret),
        "hash-moved" => {
            use sha2::Digest as _;
            let sum: [u8; 32] = sha2::Sha256::digest(secret).into();
            std::hint::black_box(&sum);
        }
        "hash-in-place" => {
            use sha2::Digest as _;
            let mut hash = sha2::Sha256::new();
            hash.update(secret);
            let sum: [u8; 32] = hash.finalize_reset().into();
            std::hint::black_box(&sum);
        }
        "share" => {
            let made = sharing().share(secret, random(seed), &[1, 2, 3]).unwrap();
            assert_eq!(made.len(), 3);
        }
        "secret" | "report" | "more" => {
            let made = sharing().share(secret, random(seed), &[1, 2, 3]).unwrap();
            let mut given = [(1, made[0].as_slice()), (3, &made[2]), (2, &made[1])];
            let bad: Vec<u8>;
            match case {
                "secret" => drop(sharing().secret(&given[..2]).unwrap()),
                "more" => drop(sharing().more_shares(&given, &[9]).unwrap()),
                _ => {
                    bad = made[0].iter().map(|b| b ^ 1).collect();
                    given[0].1 = &bad;
                    assert!(sharing().secret(&given).is_err());
                    println!("{:?}", sharing().report(&given).unwrap());
                    let mut bad = bad;
                    bad.zeroize();
                }
            }
        }
        "encode" | "correct" | "plan" => {
            let code = Code::new(Field::Gf2048, 2).unwrap();
            let mut secret = secret.to_vec();
            secret.iter_mut().step_by(2).for_each(|high| *high &= 7);
            let (a, b) = secret.split_at(LEN / 2);
            let made = code.encode(&[a, b], &[0, 1, 2, 3]).unwrap();
            if case != "encode" {
                let mut own: Vec<Vec<u8>> = made.iter().map(|m| m.to_vec()).collect();
                own[1][3] ^= 1;
                if case == "correct" {
                    let mut given: Vec<(u16, &mut [u8])> =
                        (0..).zip(own.iter_mut().map(|o| &mut o[..])).collect();
                    let done = code.correct(&mut given);
                    assert!(matches!(done, Ok(Correction::Corrected(_))));
                } else {
                    let given: Vec<(u16, &[u8])> = (0..).zip(own.iter().map(|o| &o[..])).collect();
                    let Plan::Changes(changes) = code
                        .plan(
                            &given,
                            &[Mark {
                                shard: 0,
                                symbol: 0,
                            }],
                        )
                        .unwrap_or(Plan::Agrees)
                    else {
                        let Plan::Changes(changes) = code.plan(&given, &[]).unwrap() else {
                            panic!("one wrong symbol")
                        };
                        drop(changes);
                        own.iter_mut().for_each(Zeroize::zeroize);
                        secret.zeroize();
                        return;
                    };
                    drop(changes);
                }
                own.iter_mut().for_each(Zeroize::zeroize);
            }
            secret.zeroize();
        }
        "word" => {
            let code = CyclicCode::new(Field::Gf2048, LEN / 2, 4, 1, 1).unwrap();
            let mut secret = secret.to_vec();
            secret.iter_mut().step_by(2).for_each(|high| *high &= 7);
            drop(code.encode_word(&secret).unwrap());
            secret.zeroize();
        }
        "files" | "rebuild" => {
            let digest = DataDigest::Sha256;
            let facts = SetFacts::for_data(Field::Gf256, b"p", 2, secret, 16, digest).unwrap();
            let made = facts.files(secret, &[0, 1, 2]).unwrap();
            if case == "rebuild" {
                let pile = Pile::new(&[&made[1], &made[2]]).unwrap();
                drop(pile.sets()[0].rebuild(None).unwrap());
            }
        }
        other => panic!("no case {other}"),
    }
}

#[cfg(feature = "protect")]
mod strict {
    use super::{LEN, fill, random};
    use reed_solomon_core::protect::Secret;
    use reed_solomon_core::strict::{self, Held, HeldMut};
    use reed_solomon_core::{CodeError, Correction, DataDigest, Field, Mark, Plan, ShareCheck};

    pub fn child(case: &str, seed: u64) {
        let mut secret = Secret::zeroed(LEN);
        fill(seed, secret.as_mut_bytes());
        let sharing = strict::Sharing::new(super::aes(), 2, ShareCheck::Digest).unwrap();
        let words = |secret: &Secret| {
            let mut low = Secret::zeroed(LEN);
            for (at, (to, from)) in
                (low.as_mut_bytes().iter_mut().zip(secret.as_bytes())).enumerate()
            {
                *to = if at % 2 == 0 { *from & 7 } else { *from };
            }
            low
        };
        match case {
            "none" => {}
            "share" => assert_eq!(
                sharing
                    .share(&secret, random(seed), &[1, 2, 3])
                    .unwrap()
                    .len(),
                3
            ),
            "panic" => {
                let mut fill = random(seed);
                let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    sharing.share(
                        &secret,
                        move |out| {
                            fill(out);
                            panic!("the generator fails")
                        },
                        &[1, 2],
                    )
                }));
                assert!(ended.is_err());
            }
            "secret" | "report" | "more" | "reshare" => {
                let made = sharing.share(&secret, random(seed), &[1, 2, 3]).unwrap();
                let mut bad = Secret::zeroed(made[0].len());
                bad.as_mut_bytes().copy_from_slice(&made[0]);
                bad.as_mut_bytes()[5] ^= 1;
                let good: [(u16, &dyn Held); 2] = [(1, &made[0]), (3, &made[2])];
                let wrong: [(u16, &dyn Held); 3] = [(1, &bad), (3, &made[2]), (2, &made[1])];
                match case {
                    "secret" => drop(sharing.secret(&good).unwrap()),
                    "more" => drop(sharing.more_shares(&good, &[9]).unwrap()),
                    "reshare" => drop(
                        sharing
                            .reshare(&good, &sharing, random(seed ^ 7), &[1, 2])
                            .unwrap(),
                    ),
                    _ => {
                        assert_eq!(sharing.secret(&wrong), Err(CodeError::Check));
                        println!("{:?}", sharing.report(&wrong).unwrap());
                    }
                }
            }
            "encode" | "correct" | "plan" => {
                let code = strict::Code::new(Field::Gf2048, 2).unwrap();
                let low = words(&secret);
                let made = code.split(&low, &[0, 1, 2, 3]).unwrap();
                let mut own: Vec<Secret> = made
                    .iter()
                    .map(|m| {
                        let mut own = Secret::zeroed(m.len());
                        own.as_mut_bytes().copy_from_slice(m);
                        own
                    })
                    .collect();
                own[1].as_mut_bytes()[3] ^= 1;
                if case == "correct" {
                    let mut given: Vec<(u16, &mut dyn HeldMut)> = (0..)
                        .zip(own.iter_mut().map(|o| o as &mut dyn HeldMut))
                        .collect();
                    assert!(matches!(
                        code.correct(&mut given),
                        Ok(Correction::Corrected(_))
                    ));
                } else if case == "plan" {
                    let given: Vec<(u16, &dyn Held)> =
                        (0..).zip(own.iter().map(|o| o as &dyn Held)).collect();
                    let Plan::Changes(changes) = code
                        .plan(
                            &given,
                            &[Mark {
                                shard: 1,
                                symbol: 1,
                            }],
                        )
                        .unwrap()
                    else {
                        panic!()
                    };
                    let mut shown = Secret::zeroed(2);
                    strict::values(&changes, 0, |_, now| {
                        shown.as_mut_bytes().copy_from_slice(&now.to_be_bytes())
                    })
                    .unwrap();
                    let mut given: Vec<(u16, &mut dyn HeldMut)> = (0..)
                        .zip(own.iter_mut().map(|o| o as &mut dyn HeldMut))
                        .collect();
                    code.apply(&mut given, &changes).unwrap();
                }
            }
            "word" => {
                let code = strict::CyclicCode::new(Field::Gf2048, LEN / 2, 4, 1, 1).unwrap();
                drop(code.encode_word(&words(&secret)).unwrap());
            }
            "files" | "rebuild" => {
                let facts = strict::SetFacts::for_data(
                    Field::Gf256,
                    b"p",
                    2,
                    &secret,
                    16,
                    DataDigest::Sha256,
                )
                .unwrap();
                let made = facts.files(&secret, &[0, 1, 2]).unwrap();
                if case == "rebuild" {
                    let pile = strict::Pile::new(&[&made[1], &made[2]]).unwrap();
                    assert_eq!(pile.sets()[0].rebuild(None).unwrap().data.len(), LEN);
                    let _ = pile.sets()[0].vote(None).unwrap();
                }
            }
            other => panic!("no case {other}"),
        }
    }
}

/// The 8-byte pieces to look for, each under the name of what it belongs to.
fn patterns(seed: u64) -> HashMap<[u8; 8], &'static str> {
    let mut secret = vec![0; LEN];
    fill(seed, &mut secret);
    let mut found = HashMap::new();
    let mut add = |name: &'static str, bytes: &[u8]| {
        for piece in bytes.windows(8) {
            let piece: [u8; 8] = piece.try_into().unwrap();
            let mut swapped = piece;
            swapped[..4].reverse();
            swapped[4..].reverse();
            let mut whole = piece;
            whole.reverse();
            for form in [piece, swapped, whole] {
                found.insert(form, name);
            }
        }
    };
    add("secret", &secret);
    let mut low = secret.clone();
    low.iter_mut().step_by(2).for_each(|high| *high &= 7);
    add("words", &low);
    let mut noise = vec![0; LEN + 4];
    random(seed)(&mut noise);
    add("random", &noise);
    for share in sharing().share(&secret, random(seed), &[1, 2, 3]).unwrap() {
        add("share", &share);
    }
    let code = Code::new(Field::Gf2048, 2).unwrap();
    let (a, b) = low.split_at(LEN / 2);
    for shard in code.encode(&[a, b], &[2, 3]).unwrap() {
        add("parity", &shard);
    }
    let code = Code::new(Field::Gf256, 2).unwrap();
    let (a, b) = secret.split_at(LEN / 2);
    for shard in code.encode(&[a, b], &[2]).unwrap() {
        add("parity", &shard);
    }
    found
}

fn parent(case: &str) -> bool {
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["child", case, &seed.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while line != "ready\n" {
        line.clear();
        if lines.read_line(&mut line).unwrap() == 0 {
            println!("{case}: the child ended early");
            return false;
        }
    }
    let wanted = patterns(seed);
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", child.id())).unwrap();
    let memory = std::fs::File::open(format!("/proc/{}/mem", child.id())).unwrap();
    let (mut read, mut unread) = (0_usize, 0_usize);
    let mut hits: std::collections::BTreeMap<(String, &str), usize> = Default::default();
    for map in maps.lines() {
        let mut fields = map.split_whitespace();
        let (start, end) = fields.next().unwrap().split_once('-').unwrap();
        let rights = fields.next().unwrap();
        let name = fields.nth(3).unwrap_or("anonymous").to_owned();
        let (start, end) = (
            usize::from_str_radix(start, 16).unwrap(),
            usize::from_str_radix(end, 16).unwrap(),
        );
        if !rights.starts_with('r') || name.starts_with("[v") {
            continue;
        }
        let mut bytes = vec![0; end - start];
        if memory.read_exact_at(&mut bytes, start as u64).is_err() {
            unread += end - start;
            continue;
        }
        read += end - start;
        for piece in bytes.windows(8) {
            if let Some(what) = wanted.get(piece) {
                *hits.entry((name.clone(), what)).or_default() += 1;
            }
        }
    }
    child.stdin.take().unwrap().write_all(b"\n").unwrap();
    let ended = child.wait().unwrap().success();
    let mut rest = Vec::new();
    lines.read_to_end(&mut rest).unwrap();
    println!(
        "{case}: read {} KiB, unreadable {} KiB, ended well {ended}, pieces found {hits:?}",
        read >> 10,
        unread >> 10
    );
    hits.is_empty()
}

/// Runs the case 64 KiB further down the stack, so that the printing after it does not write over
/// what the case left there.
#[inline(never)]
fn deep(case: &str, seed: u64) {
    let mut room = [0_u8; 64 << 10];
    std::hint::black_box(&mut room);
    child(case, seed);
    std::hint::black_box(&mut room);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args[0] == "child" {
        deep(&args[1], args[2].parse().unwrap());
        println!("ready");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        return;
    }
    // A case fails when a piece is found, and the control `leaky` when none is.
    let mut failed = 0;
    for case in &args {
        failed += usize::from(parent(case) == case.ends_with("leaky"));
    }
    println!("{failed} of {} cases failed", args.len());
    std::process::exit(i32::from(failed > 0));
}

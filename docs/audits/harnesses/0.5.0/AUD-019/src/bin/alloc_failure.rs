//! Every allocation of every listed call fails once, each in a child process: CHECK-API-008. The
//! contract is an error (`CodeError::Memory`, `FileError::Memory`) or a result, never a panic or an
//! abort. Inputs are made before the counting starts. Exit code 1: an ending is not allowed.
#[path = "../alloc_failure.rs"]
mod alloc_failure;

use alloc_failure::{Operation, run, violated};
use reed_solomon_core::{
    Buffer, Code, CodeError, CyclicCode, DataDigest, Field, FileError, FileSet, Group, GroupShares,
    Mark, Pile, Plan, SetError, SetFacts, ShareCheck, Sharing,
};
use std::process::ExitCode;
use std::sync::OnceLock;

struct Ready {
    set: Vec<Vec<u8>>,
    wrong: Vec<Vec<u8>>,
    plan: Plan,
    shares: Vec<Vec<u8>>,
    bad_shares: Vec<Vec<u8>>,
    cyclic: CyclicCode,
    files: Vec<Vec<u8>>,
    voted: Vec<Vec<u8>>,
}
static READY: OnceLock<Ready> = OnceLock::new();
const DATA: [u8; 48] = [0x5C; 48];

fn ready() -> &'static Ready {
    READY.get().unwrap_or_else(|| violated("no inputs"))
}
fn plain(from: &[Buffer]) -> Vec<Vec<u8>> {
    from.iter().map(|b| b.to_vec()).collect()
}
fn code() -> Code {
    Code::new(Field::Gf256, 3).unwrap_or_else(|_| violated("code"))
}
fn sharing() -> Sharing {
    Sharing::new(Field::Gf256, 2, ShareCheck::Digest).unwrap_or_else(|_| violated("sharing"))
}
fn facts() -> SetFacts {
    SetFacts::for_data(Field::Gf256, b"id", 3, &DATA, 8, DataDigest::Sha256)
        .unwrap_or_else(|_| violated("facts"))
}

/// A result, or the refusal the contract names; anything else is a wrong answer.
fn coded<T>(answer: Result<T, CodeError>) -> Option<T> {
    match answer {
        Ok(value) => Some(value),
        Err(CodeError::Memory) => None,
        Err(_) => violated("another CodeError"),
    }
}
fn filed<T>(answer: Result<T, FileError>) -> Option<T> {
    match answer {
        Ok(value) => Some(value),
        Err(FileError::Memory) => None,
        Err(_) => violated("another FileError"),
    }
}
fn set_of<T>(answer: Result<T, SetError>) -> Option<T> {
    match answer {
        Ok(value) => Some(value),
        Err(SetError::Memory) => None,
        Err(_) => violated("another SetError"),
    }
}
fn six(set: &[Vec<u8>]) -> [(u16, &[u8]); 6] {
    std::array::from_fn(|i| (i as u16, &set[i][..]))
}
fn sets(files: &[Vec<u8>], work: impl FnOnce(&FileSet<'_>)) {
    let given: [&[u8]; 6] = std::array::from_fn(|i| &files[i][..]);
    if let Some(pile) = filed(Pile::new(&given)) {
        match pile.sets() {
            [set] => work(set),
            _ => violated("the pile lost a set"),
        }
    }
}

fn encode() {
    let (a, r) = DATA.split_at(16);
    let (b, c) = r.split_at(16);
    coded(code().encode(&[a, b, c], &[0, 3, 4, 5]));
}
fn rebuild() {
    let s = six(&ready().set);
    coded(code().rebuild(&s[1..5], &[0, 5]));
}
fn split() {
    coded(code().split(&DATA[..40], &[0, 1, 2, 3]));
}
fn redundancy() {
    coded(code().redundancy(&six(&ready().set)));
}
fn planned() {
    if let Some(Plan::Unresolved { .. }) = coded(code().plan(
        &six(&ready().wrong),
        &[Mark {
            shard: 0,
            symbol: 1,
        }],
    )) {
        violated("plan")
    }
}
fn correct() {
    let mut own: [[u8; 16]; 6] =
        std::array::from_fn(|i| ready().wrong[i][..].try_into().unwrap_or([0; 16]));
    let mut at = 0;
    let mut shards = own.each_mut().map(|s| {
        at += 1;
        (at - 1, &mut s[..])
    });
    let done = coded(code().correct(&mut shards)).is_some();
    let expected = if done { &ready().set } else { &ready().wrong };
    if own.iter().zip(expected).any(|(a, b)| a[..] != b[..]) {
        violated("shards half changed")
    }
}
fn apply() {
    let Plan::Changes(changes) = &ready().plan else {
        violated("no plan")
    };
    let mut own: [[u8; 16]; 6] =
        std::array::from_fn(|i| ready().wrong[i][..].try_into().unwrap_or([0; 16]));
    let mut at = 0;
    let mut shards = own.each_mut().map(|s| {
        at += 1;
        (at - 1, &mut s[..])
    });
    coded(code().apply(&mut shards, changes));
}
fn share() {
    coded(sharing().share(&DATA, |r| r.fill(7), &[1, 2, 3, 4]));
}
fn secret() {
    let s = &ready().shares;
    coded(sharing().secret(&[(1, &s[0]), (3, &s[2])]));
}
fn report() {
    let s = &ready().bad_shares;
    coded(sharing().report(&[(1, &s[0]), (2, &s[1]), (3, &s[2]), (4, &s[3])]));
}
fn reshare() {
    let s = &ready().shares;
    coded(sharing().reshare(
        &[(1, &s[0]), (3, &s[2])],
        &sharing(),
        |r| r.fill(9),
        &[1, 2],
    ));
}
fn groups() {
    let plan = [
        Group {
            number: 1,
            sharing: sharing(),
            members: &[1, 2],
        },
        Group {
            number: 2,
            sharing: sharing(),
            members: &[1, 2, 3],
        },
    ];
    let Some(made) = coded(sharing().share_groups(&DATA, &plan, |r| r.fill(3))) else {
        return;
    };
    let one = [(1, &made[0][0][..]), (2, &made[0][1][..])];
    let two = [(1, &made[1][0][..]), (3, &made[1][2][..])];
    coded(sharing().report_groups(&[
        GroupShares {
            number: 1,
            sharing: sharing(),
            shares: &one,
        },
        GroupShares {
            number: 2,
            sharing: sharing(),
            shares: &two,
        },
    ]));
}
fn cyclic_new() {
    coded(CyclicCode::new(Field::Gf2048, 6, 4, 1, 1));
}
fn cyclic_words() {
    let shards: [&[u8]; 6] = std::array::from_fn(|_| &[0, 5, 1, 2][..]);
    if let Some(parity) = coded(ready().cyclic.encode(&shards)) {
        let mut word: [[u8; 4]; 10] = std::array::from_fn(|i| {
            if i < 6 {
                [0, 5, 1, 2]
            } else {
                parity[i - 6][..].try_into().unwrap_or([0; 4])
            }
        });
        word[2][1] ^= 3;
        let mut views = word.each_mut().map(|s| &mut s[..]);
        coded(ready().cyclic.correct(&mut views, &[]));
    }
}
fn write_files() {
    filed(facts().files(&DATA, &[0, 1, 4]));
}
fn pile_rebuild() {
    sets(&ready().files, |set| {
        set_of(set.rebuild(None));
    });
}
fn pile_repair() {
    sets(&ready().files, |set| {
        set_of(set.repairs(&[6, 7], None));
    });
}
fn pile_vote() {
    sets(&ready().voted, |set| {
        set_of(set.vote(None));
        filed(set.without(&[1]));
        filed(set.stretches());
    });
}

fn main() -> ExitCode {
    let whole: [&[u8]; 3] = std::array::from_fn(|i| &DATA[16 * i..16 * (i + 1)]);
    let set = plain(&code().encode(&whole, &[0, 1, 2, 3, 4, 5]).unwrap());
    let mut wrong = set.clone();
    wrong[4][3] ^= 0x21;
    let plan = code().plan(&six(&wrong), &[]).unwrap();
    let shares = plain(
        &sharing()
            .share(&DATA, |r| r.fill(7), &[1, 2, 3, 4])
            .unwrap(),
    );
    let mut bad_shares = shares.clone();
    bad_shares[1][0] ^= 1;
    let cyclic = CyclicCode::new(Field::Gf2048, 6, 4, 1, 1).unwrap();
    let files = plain(&facts().files(&DATA, &[0, 1, 2, 3, 4, 5]).unwrap());
    let mut voted = files.clone();
    // A block of other bytes with a sound checksum: the file of another text with the same facts.
    let free = SetFacts::new(Field::Gf256, b"id", 3, 48, 8, None).unwrap();
    let mut text = DATA;
    text[17] ^= 1;
    for (index, file) in voted.iter_mut().enumerate() {
        *file = free
            .files(if index == 1 { &text } else { &DATA }, &[index as u16])
            .unwrap()[0]
            .to_vec();
    }
    let _ = READY.set(Ready {
        set,
        wrong,
        plan,
        shares,
        bad_shares,
        cyclic,
        files,
        voted,
    });
    let all: [(&'static str, fn()); 18] = [
        ("Code::encode", encode),
        ("Code::rebuild", rebuild),
        ("Code::split", split),
        ("Code::redundancy", redundancy),
        ("Code::plan", planned),
        ("Code::correct", correct),
        ("Code::apply", apply),
        ("Sharing::share", share),
        ("Sharing::secret", secret),
        ("Sharing::report", report),
        ("Sharing::reshare", reshare),
        ("Sharing::share_groups and report_groups", groups),
        ("CyclicCode::new", cyclic_new),
        ("CyclicCode::encode and correct", cyclic_words),
        ("SetFacts::files", write_files),
        ("Pile::new and FileSet::rebuild", pile_rebuild),
        ("Pile::new and FileSet::repairs", pile_repair),
        ("Pile::new and FileSet::vote, without, stretches", pile_vote),
    ];
    run(&all.map(|(name, run)| Operation {
        name,
        run,
        allowed: &[],
    }))
}

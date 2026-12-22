//! Replays the inputs of the fuzz targets `sets` and `files` and counts the outcomes they reach.
//! The decoding of an input is the target's own, copied from fuzz/fuzz_targets.
use reed_solomon_core::*;
use std::collections::BTreeMap;

const LIMIT: Option<u128> = Some(1 << 24);
type Tally = BTreeMap<String, (u64, u64)>;

fn outcome<T>(answer: &Result<T, SetError>) -> String {
    match answer {
        Ok(_) => "ok".into(),
        Err(error) => format!("{error:?}")
            .split([' ', '{', '('])
            .next()
            .unwrap()
            .to_string(),
    }
}

/// Counts what became of a pile, each outcome once an input.
fn count(pile: &Pile<'_>, tally: &mut Tally) {
    let mut met: BTreeMap<String, u64> = BTreeMap::new();
    let mut add = |name: String| *met.entry(name).or_default() += 1;
    for reading in pile.readings() {
        match reading {
            Ok(_) => add("file read".into()),
            Err(error) => add(format!("file {error:?}")),
        }
    }
    for set in pile.sets() {
        add("set".into());
        if set.members().iter().any(|m| m.copy) {
            add("set with copies".into());
        }
        if !set.disputes().is_empty() {
            add("set with a dispute".into());
        }
        if set.id_shared() {
            add("set of a shared identifier".into());
        }
        let rebuilt = set.rebuild(LIMIT);
        add(format!("rebuild {}", outcome(&rebuilt)));
        if let Ok(done) = &rebuilt {
            if matches!(done.digest, DigestCheck::Matched(_)) {
                add("rebuild with a digest matched".into());
            }
            if done.bare < set.facts().blocks() {
                add("rebuild that compared a spare".into());
            }
        }
        add(format!(
            "repairs {}",
            outcome(&set.repairs(&[0, 1, 1], LIMIT))
        ));
        let vote = set.vote(LIMIT);
        add(format!("vote {}", outcome(&vote)));
        if let Ok(vote) = vote {
            if !vote.outvoted().is_empty() {
                add("vote that names a file".into());
            }
            if vote.undecided() > 0 {
                add("vote that leaves a block open".into());
            }
        }
    }
    for (name, times) in met {
        let row = tally.entry(name).or_default();
        row.0 += 1;
        row.1 += times;
    }
}

fn sets(bytes: &[u8], tally: &mut Tally) {
    let mut input = bytes.iter().copied();
    let mut next = || usize::from(input.next().unwrap_or(0));
    let field = [Field::Gf256, Field::Gf65536][next() % 2];
    let threshold = 1 + next() % 4;
    let count_ = threshold + next() % 4;
    let block = (1 + next() % 8) * field.symbol_bytes();
    let digest = [DataDigest::None, DataDigest::Sha256][next() % 2];
    let data: Vec<u8> = (0..next() % 64).map(|_| next() as u8).collect();
    let facts = SetFacts::for_data(field, b"fuzz", threshold, &data, block as u32, digest).unwrap();
    let indexes: Vec<u16> = (0..count_ as u16).collect();
    let written: Vec<Vec<u8>> = facts
        .files(&data, &indexes)
        .unwrap()
        .iter()
        .map(|f| f.to_vec())
        .collect();
    let mut files = written.clone();
    for _ in 0..next() % 6 {
        let (at, kind, place, value) = (next() % count_, next() % 5, next() << 8 | next(), next());
        match kind {
            0 if !files[at].is_empty() => {
                let length = files[at].len();
                files[at][place % length] ^= (value as u8).max(1);
            }
            1 => {
                let length = files[at].len();
                files[at].truncate(place % (length + 1));
            }
            2 => files[at].push(value as u8),
            3 => files[at] = written[value % count_].clone(),
            _ => files[at].clear(),
        }
    }
    let slices: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    count(&Pile::new(&slices).unwrap(), tally);
}

fn files(bytes: &[u8], tally: &mut Tally) {
    let Some((&number, rest)) = bytes.split_first() else {
        return;
    };
    let number = usize::from(number % 4) + 1;
    let files: Vec<&[u8]> = rest.chunks(rest.len().div_ceil(number).max(1)).collect();
    count(&Pile::new(&files).unwrap(), tally);
}

fn main() {
    let mut arguments = std::env::args().skip(1);
    let (kind, folder) = (arguments.next().unwrap(), arguments.next().unwrap());
    let (mut tally, mut inputs) = (Tally::new(), 0);
    for entry in std::fs::read_dir(folder).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        inputs += 1;
        if kind == "sets" {
            sets(&bytes, &mut tally)
        } else {
            files(&bytes, &mut tally)
        }
    }
    println!("{kind}: {inputs} inputs; outcome: inputs that reach it, times in all");
    for (name, (reached, times)) in tally {
        println!("  {name}: {reached}, {times}");
    }
}

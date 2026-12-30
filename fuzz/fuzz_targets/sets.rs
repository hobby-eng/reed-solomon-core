//! A set of shard files written by the crate, then damaged: bytes changed, files cut short,
//! lengthened, left out or put in each other's place, and shards changed and written with
//! checksums that hold. A set that states the SHA-256 of its data must give back that data or
//! refuse; an undamaged set must rebuild and repair byte for byte. What is written into outputs is
//! what comes back in buffers, and a refusal, after the writing began too, leaves no part of it.
//! Where the right files are enough to outvote the others, the vote names the others and no more.
#![no_main]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a fuzz target answers by stopping the run: its unwraps and assertions are its checks"
)]

use libfuzzer_sys::fuzz_target;
use reed_solomon_core::{Block, DataDigest, Field, FileSet, Pile, SetFacts, ShardFile};
use reed_solomon_core_fuzz::{FILL, rebuild_both, repairs_both};

/// The steps a call may take: far more than these small sets need.
const LIMIT: Option<u128> = Some(1 << 24);

/// The bytes of a shard as `file` holds them, when every one of its blocks is intact.
fn shard_of(file: &[u8]) -> Option<Vec<u8>> {
    let read = ShardFile::read(file).ok()?;
    let mut shard = Vec::new();
    for number in 0..u32::try_from(read.header().set().blocks()).ok()? {
        match read.block(number) {
            Some(Block::Intact(bytes)) => shard.extend_from_slice(bytes),
            _ => return None,
        }
    }
    Some(shard)
}

/// Holds the vote of `set` against the files as they were written. In a block, the word the set
/// was written with is established when, of the holders whose files agree with each other, those
/// beyond the threshold are at least twice as many as the wrong ones, and one more for each shard
/// whose files differ and are all wrong: then the vote names every file that holds another block
/// there, no other, and leaves nothing open.
fn vote_names_the_changed_files(set: &FileSet<'_>, files: &[&[u8]], written: &[Vec<u8>]) {
    // The limit is far above what these sets take, so no vote on them is refused.
    let vote = set.vote(LIMIT).unwrap();
    for number in 0..u32::try_from(set.facts().blocks()).unwrap() {
        // Per shard, the places of the files that hold the block, and whether it is the right one.
        let mut holding: Vec<Vec<(usize, &[u8], bool)>> = vec![Vec::new(); written.len()];
        for member in set.members() {
            let index = usize::from(member.index);
            let read = ShardFile::read(files[member.position]).unwrap();
            let right = ShardFile::read(&written[index]).unwrap();
            if let Some(Block::Intact(bytes)) = read.block(number) {
                let same = right.block(number) == Some(Block::Intact(bytes));
                holding[index].push((member.position, bytes, same));
            }
        }
        let (mut holders, mut against) = (0, 0);
        for shard in holding.iter().filter(|shard| !shard.is_empty()) {
            let agree = shard.iter().all(|(_, bytes, _)| *bytes == shard[0].1);
            let right = shard.iter().any(|&(_, _, same)| same);
            holders += usize::from(agree);
            against += usize::from(!right) * if agree { 2 } else { 1 };
        }
        if holders < set.facts().code().threshold() + against {
            continue;
        }
        let block = u64::from(number);
        for &(place, _, same) in holding.iter().flatten() {
            assert_eq!(vote.outvoted_blocks(place).any(|b| b == block), !same);
        }
        assert!(vote.undecided_blocks().all(|b| b != block));
    }
}

/// One input: a set of files, the damage done to them, and what is left of the set.
fn damaged_set(bytes: &[u8]) {
    let mut input = bytes.iter().copied();
    let mut next = || usize::from(input.next().unwrap_or(0));
    let field = [Field::Gf256, Field::Gf65536][next() % 2];
    let threshold = 1 + next() % 4;
    let count = threshold + next() % 4;
    let block = (1 + next() % 8) * field.symbol_bytes();
    let digest = [DataDigest::None, DataDigest::Sha256][next() % 2];
    let data: Vec<u8> = (0..next() % 64).map(|_| next() as u8).collect();
    let facts = SetFacts::for_data(field, b"fuzz", threshold, &data, block as u32, digest).unwrap();
    let indexes: Vec<u16> = (0..count as u16).collect();
    let written: Vec<Vec<u8>> = facts
        .files(&data, &indexes)
        .unwrap()
        .iter()
        .map(|file| file.to_vec())
        .collect();
    let length = usize::try_from(facts.file_len()).unwrap();
    let mut outs = vec![vec![FILL; length]; count];
    let mut views: Vec<&mut [u8]> = outs.iter_mut().map(Vec::as_mut_slice).collect();
    facts.files_into(&data, &indexes, &mut views).unwrap();
    assert_eq!(outs, written);

    let mut files = written.clone();
    let mut damaged = false;
    for _ in 0..next() % 6 {
        let (at, kind, place, value) = (next() % count, next() % 7, next() << 8 | next(), next());
        damaged = true;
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
            3 => files[at] = written[value % count].clone(),
            4 => files[at].clear(),
            // A shard with one byte changed, in a file whose checksums hold: in the place of its
            // own file, or of another one's, beside its own.
            _ => {
                let from = if kind == 5 { at } else { value % count };
                if let Some(mut shard) = shard_of(&files[from]).filter(|shard| !shard.is_empty()) {
                    let length = shard.len();
                    let bit = 1 << (value / count % 8);
                    shard[place % length] ^= bit;
                    let header = *ShardFile::read(&files[from]).unwrap().header();
                    files[at] = header.file(&shard).unwrap().to_vec();
                }
            }
        }
    }

    let slices: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let pile = Pile::new(&slices).unwrap();
    let own = pile.sets().iter().find(|set| set.facts() == &facts);
    if !damaged {
        // Whole files: the set is found, rebuilds, and makes each of its files again.
        let set = own.unwrap();
        assert_eq!(*set.rebuild(LIMIT).unwrap().data, *data);
        for (index, file) in indexes.iter().zip(&written) {
            assert_eq!(*set.repair(*index, LIMIT).unwrap(), **file);
        }
    }
    for set in pile.sets() {
        let rebuilt = rebuild_both(set, LIMIT);
        if let (Ok(rebuilt), true) = (&rebuilt, set.facts() == &facts) {
            if digest == DataDigest::Sha256 {
                assert_eq!(*rebuilt.data, *data);
            }
            assert_eq!(rebuilt.data.len(), data.len());
        }
        if set.facts() == &facts {
            vote_names_the_changed_files(set, &slices, &written);
        }
        repairs_both(set, &[0, count as u16, 0], LIMIT);
        if let Ok(left) = set.without(&[0]) {
            let _ = left.rebuild(LIMIT);
        }
    }
}

// The work lies in a function, where Clippy counts its lines; inside the macro it sees nothing.
fuzz_target!(|bytes: &[u8]| damaged_set(bytes));

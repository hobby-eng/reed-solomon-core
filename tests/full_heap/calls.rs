//! Every strict call, calls made inside a program's own strict work, and the ordinary calls that
//! write into the program's own memory, on a heap that refuses.
//! The inputs are made while the heap still gives.

use crate::heap::comes_back;
use reed_solomon_core::protect::{Guarantee, Secret, strict as strict_work};
use reed_solomon_core::strict::{self, Held, HeldMut};
use reed_solomon_core::{
    Buffer, Code, CodeError, DataDigest, Field, FileError, Group, Mark, Pile, Plan, SetError,
    SetFacts, ShareCheck, Sharing, clear_stack_once,
};
use std::fmt::Debug;

const DATA: &[u8] = b"twenty-six bytes of a text";
/// The data as its three shards, the last filled up with a zero.
const PADDED: &[u8] = b"twenty-six bytes of a text\0";
const FIRST: Mark = Mark {
    shard: 0,
    symbol: 0,
};

/// `bytes` in a secret of their own.
fn secret(bytes: &[u8]) -> Secret {
    let mut secret = Secret::zeroed(bytes.len());
    secret.as_mut_bytes().copy_from_slice(bytes);
    secret
}

/// The buffers of a result as secrets of the program's.
fn secrets(made: &[Buffer]) -> Vec<Secret> {
    made.iter().map(|buffer| secret(buffer)).collect()
}

/// Secrets as a strict call takes them.
fn held(secrets: &[Secret]) -> Vec<&dyn Held> {
    secrets.iter().map(|secret| secret as &dyn Held).collect()
}

/// Secrets as a strict call writes into them.
fn held_mut(secrets: &mut [Secret]) -> Vec<&mut dyn HeldMut> {
    let writable = secrets.iter_mut().map(|secret| secret as &mut dyn HeldMut);
    writable.collect()
}

/// `values` numbered from `first` on.
fn numbered<T>(first: u16, values: Vec<T>) -> Vec<(u16, T)> {
    (first..).zip(values).collect()
}

/// Every call of the strict mode that works on data or makes a list.
pub(crate) fn every_strict_call_comes_back() {
    calls_of_the_code();
    calls_of_the_cyclic_code();
    calls_of_the_sharing();
    calls_that_write_files();
    calls_that_read_files();
}

fn calls_of_the_code() {
    let memory = CodeError::Memory;
    let code = strict::Code::new(Field::Gf256, 2).unwrap();
    let data = [secret(&[1; 6]), secret(&[2; 6])];
    let set = secrets(&code.encode(&held(&data), &[0, 1, 2, 3]).unwrap());
    let shards = numbered(0, held(&set));
    let pair = held(&data);
    comes_back("strict::Code::encode", memory, || {
        code.encode(&pair, &[2, 3])
    });
    comes_back("strict::Code::rebuild", memory, || {
        code.rebuild(&shards[1..3], &[0])
    });
    let whole = secret(PADDED);
    comes_back("strict::Code::split", memory, || {
        code.split(&whole, &[0, 1, 2])
    });
    comes_back("strict::Code::join", memory, || code.join(&shards[..2], 12));
    comes_back("strict::Code::redundancy", memory, || {
        code.redundancy(&shards)
    });
    comes_back("strict::Code::plan", memory, || {
        code.plan(&shards, &[FIRST])
    });
    let mut weights = [0; 2];
    let sources = code.sources(&[0, 1], &mut weights).unwrap();
    let mut out = secret(&[0; 6]);
    comes_back("strict::Sources::build", memory, || {
        sources.build(2, &pair, &mut out)
    });
    comes_back("strict::Sources::agrees", memory, || {
        sources.agrees(2, &pair, &set[2])
    });
    // The first symbol of shard 1 is wrong, and one of shard 0 is marked: two changes to make.
    let mut read = secrets(&code.encode(&held(&data), &[0, 1, 2, 3, 4]).unwrap());
    let damage = |read: &mut [Secret]| read[1].as_mut_bytes()[0] = 0xEE;
    damage(&mut read);
    let plan = code.plan(&numbered(0, held(&read)), &[FIRST]).unwrap();
    let Plan::Changes(changes) = plan else {
        panic!("one error and one mark with three spare shards")
    };
    comes_back("strict::values", memory, || {
        strict::values(&changes, 0, |was, becomes| (was, becomes))
    });
    let mut writable = numbered(0, held_mut(&mut read));
    let mut changed = 0;
    comes_back("strict::Code::correct", memory, || {
        writable[1].1.held_mut()[0] = 0xEE;
        let answer = code.correct(&mut writable);
        changed += usize::from(answer.is_err() && writable[1].1.held_mut()[0] != 0xEE);
        answer
    });
    comes_back("strict::Code::apply", memory, || {
        writable[1].1.held_mut()[0] = 0xEE;
        let answer = code.apply(&mut writable, &changes);
        changed += usize::from(answer.is_err() && writable[1].1.held_mut()[0] != 0xEE);
        answer
    });
    assert_eq!(changed, 0, "refusals that changed a shard");
}

fn calls_of_the_cyclic_code() {
    let memory = CodeError::Memory;
    let new = || strict::CyclicCode::new(Field::Gf2048, 2, 2, 1, 1);
    comes_back("strict::CyclicCode::new", memory, new);
    let code = new().unwrap();
    let data = [secret(&[0x01, 0x23]), secret(&[0x04, 0x56])];
    let check = secrets(&code.encode(&held(&data)).unwrap());
    let mut word: Vec<Secret> = data.into_iter().chain(check).collect();
    let symbols = secret(&[0x01, 0x23, 0x04, 0x56]);
    let shown = held(&word);
    comes_back("strict::CyclicCode::encode", memory, || {
        code.encode(&shown[..2])
    });
    comes_back("strict::CyclicCode::encode_word", memory, || {
        code.encode_word(&symbols)
    });
    comes_back("strict::CyclicCode::agrees", memory, || code.agrees(&shown));
    comes_back("strict::CyclicCode::plan", memory, || {
        code.plan(&shown, &[], &[FIRST])
    });
    let Plan::Changes(changes) = code.plan(&shown, &[], &[FIRST]).unwrap() else {
        panic!("one word marked of four")
    };
    let mut writable = held_mut(&mut word);
    comes_back("strict::CyclicCode::apply", memory, || {
        code.apply(&mut writable, &changes)
    });
    let mut changed = 0;
    comes_back("strict::CyclicCode::correct", memory, || {
        writable[1].held_mut()[1] = 0xEE;
        let answer = code.correct(&mut writable, &[]);
        changed += usize::from(answer.is_err() && writable[1].held_mut()[1] != 0xEE);
        answer
    });
    assert_eq!(changed, 0, "refusals that changed a word");
}

fn calls_of_the_sharing() {
    let memory = CodeError::Memory;
    let random = |out: &mut [u8]| out.fill(9);
    let sharing = strict::Sharing::new(Field::Gf256, 2, ShareCheck::Digest).unwrap();
    let key = secret(&[5; 16]);
    let made = secrets(&sharing.share(&key, random, &[1, 2, 3]).unwrap());
    let shares = numbered(1, held(&made));
    comes_back("strict::Sharing::share", memory, || {
        sharing.share(&key, random, &[1, 2, 3])
    });
    comes_back("strict::Sharing::secret", memory, || {
        sharing.secret(&shares[..2])
    });
    comes_back("strict::Sharing::more_shares", memory, || {
        sharing.more_shares(&shares[..2], &[4])
    });
    comes_back("strict::Sharing::reshare", memory, || {
        sharing.reshare(&shares[..2], &sharing, random, &[1, 2])
    });
    comes_back("strict::Sharing::report", memory, || {
        sharing.report(&shares)
    });
    // Each share is the share of a group of one member.
    let one = Sharing::new(Field::Gf256, 1, ShareCheck::None).unwrap();
    let groups = [1, 2].map(|number| Group {
        number,
        sharing: one,
        members: &[1],
    });
    comes_back("strict::Sharing::share_groups", memory, || {
        sharing.share_groups(&key, &groups, random)
    });
    let members = [[(1, shares[0].1)], [(1, shares[1].1)]];
    let brought =
        [(1, &members[0]), (2, &members[1])].map(|(number, shares)| strict::GroupShares {
            number,
            sharing: one,
            shares,
        });
    comes_back("strict::Sharing::secret_groups", memory, || {
        sharing.secret_groups(&brought)
    });
    comes_back("strict::Sharing::report_groups", memory, || {
        sharing.report_groups(&brought)
    });
}

/// The facts of the set of [`DATA`], whose threshold is 3.
fn facts(data: &Secret) -> Result<strict::SetFacts, FileError> {
    strict::SetFacts::for_data(Field::Gf256, b"set", 3, data, 8, DataDigest::Sha256)
}

fn calls_that_write_files() {
    let memory = FileError::Memory;
    let data = secret(DATA);
    comes_back("strict::SetFacts::for_data", memory, || facts(&data));
    let facts = facts(&data).unwrap();
    let length = usize::try_from(facts.file_len()).unwrap();
    comes_back("strict::SetFacts::files", memory, || {
        facts.files(&data, &[0, 3])
    });
    let mut out = [secret(&vec![0; length])];
    let mut outs = held_mut(&mut out);
    comes_back("strict::SetFacts::files_into", memory, || {
        facts.files_into(&data, &[3], &mut outs)
    });
    let header = facts.header(0).unwrap();
    let shard = secret(&PADDED[..9]);
    comes_back("strict::Header::file", memory, || header.file(&shard));
    comes_back("strict::Header::file_into", memory, || {
        header.file_into(&shard, &mut out[0])
    });
}

fn calls_that_read_files() {
    let (file, set) = (FileError::Memory, SetError::Memory);
    let data = secret(DATA);
    let facts = facts(&data).unwrap();
    let made = facts.files(&data, &[1, 2, 3, 4]).unwrap();
    let files: Vec<&dyn Held> = made.iter().map(|file| file as &dyn Held).collect();
    comes_back("strict::read", file, || strict::read(files[0]));
    let reading = strict::read(files[0]).unwrap();
    comes_back("strict::ShardFile::block", file, || reading.block(0));
    comes_back("strict::ShardFile::survey", file, || reading.survey());
    comes_back("strict::Pile::new", file, || strict::Pile::new(&files));
    let pile = strict::Pile::new(&files).unwrap();
    let files = &pile.sets()[0];
    comes_back("strict::FileSet::stretches", file, || files.stretches());
    comes_back("strict::FileSet::without", file, || files.without(&[3]));
    let set = || set.clone();
    comes_back("strict::FileSet::rebuild_work", set(), || {
        files.rebuild_work()
    });
    comes_back("strict::FileSet::repair_work", set(), || {
        files.repair_work(0)
    });
    comes_back("strict::FileSet::repairs_work", set(), || {
        files.repairs_work(&[0])
    });
    comes_back("strict::FileSet::vote_work", set(), || files.vote_work());
    comes_back("strict::FileSet::rebuild", set(), || files.rebuild(None));
    comes_back("strict::FileSet::repair", set(), || files.repair(0, None));
    comes_back("strict::FileSet::repairs", set(), || {
        files.repairs(&[0], None)
    });
    comes_back("strict::FileSet::vote", set(), || files.vote(None));
    let mut whole = secret(DATA);
    comes_back("strict::FileSet::rebuild_into", set(), || {
        files.rebuild_into(&mut whole, None)
    });
    let mut out = [secret(&made[0])];
    let mut outs = held_mut(&mut out);
    comes_back("strict::FileSet::repairs_into", set(), || {
        files.repairs_into(&[0], &mut outs, None)
    });
}

/// Makes `call`, which writes into `count` outputs of `length` bytes, on a heap that refuses, and
/// counts the refusals that left the outputs as they were and those that left zeros in them. There
/// is no third kind: what was written before the refusal does not stay. A call that answers `Ok`
/// although the heap refused it something has written what it writes on a heap that gives all.
fn outputs_after<E: Debug + PartialEq>(
    name: &str,
    memory: E,
    (length, count): (usize, usize),
    mut call: impl FnMut(&mut [&mut [u8]]) -> Result<(), E>,
) -> (usize, usize) {
    const BEFORE: u8 = 0xEE;
    let mut out = vec![vec![0; length]; count];
    let mut outs: Vec<&mut [u8]> = out.iter_mut().map(Vec::as_mut_slice).collect();
    call(&mut outs).unwrap();
    let right: Vec<Vec<u8>> = outs.iter().map(|out| out.to_vec()).collect();
    let (mut kept, mut zeros, mut written) = (0, 0, 0);
    comes_back(name, memory, || {
        outs.iter_mut().for_each(|out| out.fill(BEFORE));
        let answer = call(&mut outs);
        if answer.is_err() {
            let all = |byte| outs.iter().all(|out| out.iter().all(|&held| held == byte));
            match (all(BEFORE), all(0)) {
                (true, _) => kept += 1,
                (_, true) => zeros += 1,
                _ => written += 1,
            }
        } else if outs.iter().zip(&right).any(|(out, right)| **out != **right) {
            written += 1;
        }
        answer
    });
    assert_eq!(written, 0, "{name}: other bytes than there should be");
    (kept, zeros)
}

/// The calls that write into the program's own memory, outside the strict mode, where the heap is
/// all that refuses.
pub(crate) fn outputs_hold_nothing_of_a_refused_call() {
    let (file, set) = (FileError::Memory, SetError::Memory);
    let facts = SetFacts::for_data(Field::Gf256, b"set", 3, DATA, 8, DataDigest::None).unwrap();
    let length = usize::try_from(facts.file_len()).unwrap();
    // The files are made block by block, each with lists of its own.
    let (kept, zeros) = outputs_after("SetFacts::files_into", file, (length, 3), |outs| {
        facts.files_into(DATA, &[0, 3, 4], outs)
    });
    assert!(kept > 0 && zeros > 0, "{kept} kept, {zeros} zeros");
    // On files that agree these have every buffer and list before the first byte, so a full heap
    // changes no output.
    let made = facts.files(DATA, &[1, 2, 3]).unwrap();
    let files: Vec<&[u8]> = made.iter().map(|file| file.as_slice()).collect();
    let pile = Pile::new(&files).unwrap();
    let files = &pile.sets()[0];
    let refusal = set.clone();
    let (kept, zeros) = outputs_after("FileSet::repairs_into", refusal, (length, 3), |outs| {
        files.repairs_into(&[0, 4, 5], outs, None).map(drop)
    });
    assert!(kept > 0 && zeros == 0, "{kept} kept, {zeros} zeros");
    let (kept, zeros) = outputs_after("FileSet::rebuild_into", set, (DATA.len(), 1), |outs| {
        files.rebuild_into(outs[0], None).map(drop)
    });
    assert!(kept > 0 && zeros == 0, "{kept} kept, {zeros} zeros");
}

/// A program's own strict work takes ordinary calls, scopes of `clear_stack_once` and strict calls,
/// none of which may end it either.
pub(crate) fn calls_inside_the_programs_own_strict_work_come_back() {
    // As much as a strict call asks, so that the one below runs on this work's own thread.
    let mut asked = vec![Guarantee::Locked, Guarantee::OutOfChildren];
    if !cfg!(target_vendor = "apple") {
        asked.push(Guarantee::OutOfDumps);
    }
    let answer = strict_work(&asked, 512 * 1024, || {
        let memory = CodeError::Memory;
        let open = Code::new(Field::Gf256, 2).unwrap();
        comes_back("Code::encode in strict work", memory, || {
            open.encode(&[&[1; 6], &[2; 6]], &[2])
        });
        comes_back("clear_stack_once in strict work", memory, || {
            clear_stack_once(|| Ok(()))
        });
        let code = strict::Code::new(Field::Gf256, 2).unwrap();
        let data = [secret(&[1; 6]), secret(&[2; 6])];
        let pair = held(&data);
        comes_back("strict::Code::encode in strict work", memory, || {
            code.encode(&pair, &[2])
        });
    });
    answer.unwrap();
}

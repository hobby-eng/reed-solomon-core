//! What every strict call does when the system locks no more memory: it refuses, and leaves the
//! outputs of the program as they were. The limit is spent in a process of its own.

use crate::support::secret;
use reed_solomon_core::protect::{
    Guarantee, Secret, StrictError, WorkArea, strict as strict_work, strict_refused,
};
use reed_solomon_core::strict::{self, Held, HeldMut};
use reed_solomon_core::{
    Buffer, Changes, Code, CodeError, DataDigest, Field, FileError, Group, Mark, Plan, SetError,
    ShareCheck, Sharing,
};
use std::io::Write as _;

/// Says in the test log why a check the system cannot show was left out.
#[expect(
    clippy::print_stderr,
    reason = "a check left out says so in the test log"
)]
fn skip(why: &str) {
    eprintln!("skipped: {why}");
}

/// Says in the test log that a check the system could show was made, so that a log tells a run
/// that reached it from one that was skipped.
#[expect(
    clippy::print_stderr,
    reason = "a check made under a condition says so in the test log"
)]
fn reached(what: &str) {
    eprintln!("reached: {what}");
}

/// `length` bytes of 0xEE in a secret: an output that a refusal must leave as it was.
fn filled(length: usize) -> Secret {
    let mut secret = Secret::zeroed(length);
    secret.as_mut_bytes().fill(0xEE);
    secret
}

/// Inputs in protected memory for every strict call, made while the lock limit has room.
struct Ready {
    code: strict::Code,
    shards: [Secret; 3],
    piece: Secret,
    plan: Changes,
    cyclic: strict::CyclicCode,
    word: [Secret; 4],
    words: Secret,
    facts: strict::SetFacts,
    data: Secret,
    shard: Secret,
    out: Secret,
    whole: Secret,
    sharing: strict::Sharing,
    shares: [Secret; 2],
}

/// The value of `answer`, or `None` where the system did not protect memory as the strict mode
/// requires (`unprotected`); a refusal for any other reason fails the test.
fn protected<T, E: core::fmt::Debug + PartialEq>(
    answer: Result<T, E>,
    unprotected: E,
) -> Option<T> {
    match answer {
        Ok(value) => Some(value),
        Err(error) if error == unprotected => None,
        Err(error) => panic!("refused for another reason than protection: {error:?}"),
    }
}

/// The inputs, or `None` where the lock limit holds less than they need; a plan of one gap with
/// one spare shard always lists a change, and any other refusal fails the test.
fn ready() -> Option<Ready> {
    let refs: [&[u8]; 2] = [b"ab", b"cd"];
    let made = Code::new(Field::Gf256, 2)
        .unwrap()
        .encode(&refs, &[0, 1, 2]);
    let made = made.unwrap();
    let shards = [secret(&made[0]), secret(&made[1]), secret(&made[2])];
    let code = strict::Code::new(Field::Gf256, 2).unwrap();
    let shown: Vec<(u16, &dyn Held)> = (0..).zip(shards.iter().map(|s| s as &dyn Held)).collect();
    let mark = Mark {
        shard: 0,
        symbol: 0,
    };
    let plan = match code.plan(&shown, &[mark]) {
        Ok(Plan::Changes(plan)) => plan,
        Ok(_) => panic!("one gap with one spare shard is a change"),
        Err(CodeError::Unprotected) => return None,
        Err(error) => panic!("refused for another reason than protection: {error:?}"),
    };
    let cyclic = strict::CyclicCode::new(Field::Gf2048, 2, 2, 1, 1).unwrap();
    let [first, second] = [0x123_u16, 0x456].map(|word| secret(&word.to_be_bytes()));
    let check = protected(cyclic.encode(&[&first, &second]), CodeError::Unprotected)?;
    let word = [first, second, secret(&check[0]), secret(&check[1])];
    let data = secret(b"twenty-six bytes of a text");
    let digest = DataDigest::Sha256;
    let facts = strict::SetFacts::for_data(Field::Gf256, b"set", 3, &data, 8, digest);
    let facts = protected(facts, FileError::Unprotected)?;
    let pieces: Vec<&[u8]> = b"twenty-six bytes of a text\0".chunks(9).collect();
    let shard = Code::new(Field::Gf256, 3).unwrap().encode(&pieces, &[3]);
    let length = usize::try_from(facts.file_len()).unwrap();
    let sharing = strict::Sharing::new(Field::Gf256, 2, ShareCheck::Digest).unwrap();
    let shares = Sharing::new(Field::Gf256, 2, ShareCheck::Digest)
        .unwrap()
        .share(b"a key", |out| out.fill(7), &[1, 2]);
    let shares = shares.unwrap();
    Some(Ready {
        code,
        shards,
        piece: filled(2),
        plan,
        cyclic,
        word,
        words: secret(&[0x01, 0x23, 0x04, 0x56]),
        facts,
        data,
        shard: secret(&shard.unwrap()[0]),
        out: filled(length),
        whole: filled(26),
        sharing,
        shares: [secret(&shares[0]), secret(&shares[1])],
    })
}

/// With nothing more the system will lock, every strict call refuses, before its work, and leaves
/// the outputs of the program as they were: each runs as a strict call, on a stack of its own.
fn every_call_refuses(ready: &mut Ready, pile: &strict::Pile<'_>, files: &[Buffer]) {
    every_call_of_the_codes_refuses(ready);
    every_call_of_the_sharing_refuses(ready);
    every_call_on_files_refuses(ready, pile, files);
    let untouched = |secret: &Secret| secret.as_bytes().iter().all(|&byte| byte == 0xEE);
    assert!(untouched(&ready.out) && untouched(&ready.whole) && untouched(&ready.piece));
}

/// The calls of `strict::Code`, its sources, `strict::CyclicCode` and `strict::values`.
fn every_call_of_the_codes_refuses(ready: &mut Ready) {
    let shown: Vec<(u16, &dyn Held)> = (0..)
        .zip(ready.shards.iter().map(|s| s as &dyn Held))
        .collect();
    let pair = [shown[0].1, shown[1].1];
    assert_eq!(ready.code.encode(&pair, &[2]), Err(CodeError::Unprotected));
    assert_eq!(
        ready.code.rebuild(&shown[..2], &[2]),
        Err(CodeError::Unprotected)
    );
    assert_eq!(ready.code.redundancy(&shown), Err(CodeError::Unprotected));
    assert_eq!(ready.code.plan(&shown, &[]), Err(CodeError::Unprotected));
    assert_eq!(
        ready.code.split(&ready.data, &[0, 2]),
        Err(CodeError::Unprotected)
    );
    assert_eq!(ready.code.join(&shown[..2], 4), Err(CodeError::Unprotected));
    let mut weights = [0; 2];
    let sources = ready.code.sources(&[0, 1], &mut weights).unwrap();
    assert_eq!(
        sources.agrees(2, &pair, shown[2].1),
        Err(CodeError::Unprotected)
    );
    assert_eq!(
        sources.build(2, &pair, &mut ready.piece),
        Err(CodeError::Unprotected)
    );
    assert_eq!(
        strict::values(&ready.plan, 0, |was, _| was),
        Err(CodeError::Unprotected)
    );
    let mut pairs: Vec<(u16, &mut dyn HeldMut)> = (0..)
        .zip(ready.shards.iter_mut().map(|s| s as &mut dyn HeldMut))
        .collect();
    assert_eq!(ready.code.correct(&mut pairs), Err(CodeError::Unprotected));
    assert_eq!(
        ready.code.apply(&mut pairs, &ready.plan),
        Err(CodeError::Unprotected)
    );
    let word: Vec<&dyn Held> = ready.word.iter().map(|w| w as &dyn Held).collect();
    assert_eq!(ready.cyclic.encode(&word[..2]), Err(CodeError::Unprotected));
    assert_eq!(
        ready.cyclic.encode_word(&ready.words),
        Err(CodeError::Unprotected)
    );
    assert_eq!(ready.cyclic.agrees(&word), Err(CodeError::Unprotected));
    assert_eq!(
        ready.cyclic.plan(&word, &[], &[]),
        Err(CodeError::Unprotected)
    );
    let mut symbols: Vec<&mut dyn HeldMut> = ready
        .word
        .iter_mut()
        .map(|w| w as &mut dyn HeldMut)
        .collect();
    assert_eq!(
        ready.cyclic.correct(&mut symbols, &[]),
        Err(CodeError::Unprotected)
    );
    assert_eq!(
        ready.cyclic.apply(&mut symbols, &ready.plan),
        Err(CodeError::Unprotected)
    );
}

/// The calls of `strict::Sharing`; none of them asks for random bytes before it refuses.
fn every_call_of_the_sharing_refuses(ready: &Ready) {
    let never = |_: &mut [u8]| panic!("a refused call asks for no random bytes");
    let refused = CodeError::Unprotected;
    let sharing = &ready.sharing;
    let key = &ready.data;
    let shares: Vec<(u16, &dyn Held)> = (1..)
        .zip(ready.shares.iter().map(|s| s as &dyn Held))
        .collect();
    assert_eq!(sharing.share(key, never, &[1, 2]), Err(refused));
    assert_eq!(sharing.secret(&shares), Err(refused));
    assert_eq!(sharing.more_shares(&shares, &[3]), Err(refused));
    assert_eq!(
        sharing.reshare(&shares, sharing, never, &[1, 2]),
        Err(refused)
    );
    assert_eq!(sharing.report(&shares), Err(refused));
    // Each share is the share of a group of one member.
    let one = Sharing::new(Field::Gf256, 1, ShareCheck::None).unwrap();
    let groups = [1, 2].map(|number| Group {
        number,
        sharing: one,
        members: &[1],
    });
    assert_eq!(sharing.share_groups(key, &groups, never), Err(refused));
    let members = [[(1, shares[0].1)], [(1, shares[1].1)]];
    let brought =
        [(1, &members[0]), (2, &members[1])].map(|(number, shares)| strict::GroupShares {
            number,
            sharing: one,
            shares,
        });
    assert_eq!(sharing.secret_groups(&brought), Err(refused));
    assert_eq!(sharing.report_groups(&brought), Err(refused));
}

/// The calls that write, read and rebuild files.
fn every_call_on_files_refuses(ready: &mut Ready, pile: &strict::Pile<'_>, files: &[Buffer]) {
    let set = &pile.sets()[0];
    let digest = DataDigest::Sha256;
    let facts = strict::SetFacts::for_data(Field::Gf256, b"set", 3, &ready.data, 8, digest);
    assert_eq!(facts, Err(FileError::Unprotected));
    assert_eq!(
        ready.facts.files(&ready.data, &[0]),
        Err(FileError::Unprotected)
    );
    let header = ready.facts.header(3).unwrap();
    assert_eq!(header.file(&ready.shard), Err(FileError::Unprotected));
    assert!(matches!(
        strict::read(&files[0]),
        Err(FileError::Unprotected)
    ));
    let held: Vec<&dyn Held> = files.iter().map(|file| file as &dyn Held).collect();
    assert!(matches!(
        strict::Pile::new(&held),
        Err(FileError::Unprotected)
    ));
    assert!(matches!(set.rebuild(None), Err(SetError::Unprotected)));
    assert_eq!(set.repair(0, None), Err(SetError::Unprotected));
    assert_eq!(set.repairs(&[0], None), Err(SetError::Unprotected));
    assert!(matches!(set.vote(None), Err(SetError::Unprotected)));
    assert!(matches!(set.without(&[0]), Err(FileError::Unprotected)));
    let reading = pile.readings()[0].as_ref().unwrap();
    assert_eq!(reading.block(0), Err(FileError::Unprotected));
    assert_eq!(reading.survey(), Err(FileError::Unprotected));
    let answer = header.file_into(&ready.shard, &mut ready.out);
    assert_eq!(answer, Err(FileError::Unprotected));
    let mut outs: [&mut dyn HeldMut; 1] = [&mut ready.out];
    let answer = ready.facts.files_into(&ready.data, &[0], &mut outs);
    assert_eq!(answer, Err(FileError::Unprotected));
    assert_eq!(
        set.repairs_into(&[0], &mut outs, None),
        Err(SetError::Unprotected)
    );
    let answer = set.rebuild_into(&mut ready.whole, None);
    assert_eq!(answer, Err(SetError::Unprotected));
}

/// Inside the program's own strict work a strict call that is refused a buffer it makes refuses for
/// that work too, whatever the work makes of the answer. Storage the program gives is refused by
/// the call's own answer alone: the work goes on and is not told.
fn a_refusal_of_a_new_buffer_reaches_the_programs_strict_work(
    code: &strict::Code,
    data: &[Secret; 2],
    loose: &WorkArea,
) {
    let asked = [
        Guarantee::Locked,
        Guarantee::OutOfDumps,
        Guarantee::OutOfChildren,
    ];
    let refused = strict_work(&asked, 512 * 1024, || {
        let given: [&dyn Held; 2] = [&data[0], &data[1]];
        let answer = code.encode(&given, &[2]);
        assert_eq!(answer, Err(CodeError::Unprotected));
        assert!(strict_refused().is_some());
    });
    assert!(matches!(refused, Err(StrictError::NotGuaranteed(_))));
    let went_on = strict_work(&asked, 512 * 1024, || {
        let given: [&dyn Held; 2] = [&data[0], loose];
        (code.encode(&given, &[2]), strict_refused())
    });
    assert!(matches!(went_on, Ok((Err(CodeError::Unprotected), None))));
}

/// Memory the system does not protect is refused, whether a caller gives it or the call would
/// make it, before a byte is written; on Linux, in a process of its own whose lock limit runs out.
#[test]
fn strict_calls_refuse_memory_the_system_does_not_protect() {
    if !cfg!(target_os = "linux") {
        return skip("the lock limit is lowered on Linux only");
    }
    if std::env::var_os("STRICT_CHILD").is_none() {
        // Both lock limits of the child are lowered to 4 MiB where the hard one is higher, as the
        // protection crate raises the soft one to it before its first lock; a lower hard limit,
        // which the test inherited, is kept as it is.
        let name = "lock_limit::strict_calls_refuse_memory_the_system_does_not_protect";
        let lower = "l=$(ulimit -H -l); if [ \"$l\" = unlimited ] || [ \"$l\" -gt 4096 ]; then \
                     ulimit -l 4096 || exit 1; fi; exec \"$0\" \"$@\"";
        let child = std::process::Command::new("sh")
            .args(["-c", lower])
            .arg(std::env::current_exe().unwrap())
            .args([name, "--exact", "--test-threads=1", "--nocapture"])
            .env("STRICT_CHILD", "1")
            .output()
            .unwrap();
        // Past the capture of the test harness, so that a log shows how far the child came.
        let _ = std::io::stdout().write_all(&child.stdout);
        let _ = std::io::stderr().write_all(&child.stderr);
        assert!(child.status.success());
        // A child that ran no test, as after a change of its name, ends well too.
        let said = [child.stdout, child.stderr].concat();
        let said = String::from_utf8_lossy(&said);
        assert!(said.contains("reached: ") || said.contains("skipped: "));
        return;
    }
    let code = strict::Code::new(Field::Gf256, 2).unwrap();
    // Two data shards and every input, locked while the limit has room. A hard limit too small for
    // them leaves no limit to spend: the test says so, before a strict call could refuse them.
    let data = [secret(&[7; 256 * 1024]), secret(&[9; 256 * 1024])];
    let small = [secret(&[1; 16]), secret(&[2; 16])];
    if !data.iter().chain(&small).all(Held::guarded) {
        return skip("the lock limit holds less than the data shards");
    }
    let short = "the lock limit holds less than the inputs of every call";
    let Some(mut ready) = ready() else {
        return skip(short);
    };
    let made = ready.facts.files(&ready.data, &[0, 1, 2, 3]);
    let Some(files) = protected(made, FileError::Unprotected) else {
        return skip(short);
    };
    let held: Vec<&dyn Held> = files.iter().map(|file| file as &dyn Held).collect();
    let Some(pile) = protected(strict::Pile::new(&held), FileError::Unprotected) else {
        return skip(short);
    };
    // A set of one shard of 192 KiB in one block: a rebuild holds a block of 192 KiB.
    let big = secret(&vec![5; 192 * 1024]);
    let facts = strict::SetFacts::new(Field::Gf256, b"big", 1, 192 * 1024, 192 * 1024, None);
    let Some(big_files) = protected(facts.unwrap().files(&big, &[0]), FileError::Unprotected)
    else {
        return skip(short);
    };
    drop(big);
    let big_held: [&dyn Held; 1] = [&big_files[0]];
    let Some(big_pile) = protected(strict::Pile::new(&big_held), FileError::Unprotected) else {
        return skip(short);
    };
    // The outputs are protected before the limit is spent, so that a refusal below is the
    // call's own buffer's, not the output's.
    let mut big_out = filled(192 * 1024);
    let outputs = [&big_out, &ready.out, &ready.whole, &ready.piece];
    if !outputs.iter().all(|output| Held::guarded(*output)) {
        return skip("the lock limit holds less than the outputs of every call");
    }
    // Pages of 64 KiB, then of 4 KiB, until one is not locked: then the limit is spent.
    let (mut fillers, mut pages) = (Vec::new(), Vec::new());
    for (size, kept) in [(64 * 1024, &mut fillers), (4096, &mut pages)] {
        loop {
            let filler = WorkArea::new(size).unwrap();
            if !filler.is_locked() {
                break;
            }
            kept.push(filler);
            if kept.len() == 1024 {
                return skip("the process locks memory without a limit");
            }
        }
    }
    every_call_refuses(&mut ready, &pile, &files);
    // A buffer given by the caller that is not locked is refused, and so is a plan of the root
    // calls made now, in pages that are not locked either.
    let loose = WorkArea::new(64 * 1024).unwrap();
    assert!(!Held::guarded(&loose));
    // The guard check in the protected-memory example refuses the buffer before it receives a secret.
    assert!(!Held::guarded(&Secret::with_capacity(2)));
    let given: [&dyn Held; 2] = [&data[0], &loose];
    assert_eq!(code.encode(&given, &[2]), Err(CodeError::Unprotected));
    let views: Vec<(u16, &[u8])> = (0..)
        .zip(ready.shards.iter().map(Secret::as_bytes))
        .collect();
    let mark = Mark {
        shard: 0,
        symbol: 0,
    };
    let Ok(Plan::Changes(open_plan)) = Code::new(Field::Gf256, 2).unwrap().plan(&views, &[mark])
    else {
        panic!("one gap, one spare shard")
    };
    // A buffer of this crate from a call of the root types, in pages that are not locked either.
    let open_shard = Code::new(Field::Gf256, 2)
        .unwrap()
        .encode(&[&[1; 16], &[2; 16]], &[1])
        .unwrap()
        .remove(0);
    assert!(!open_shard.is_locked());
    // Room for the protected stack of a call (512 KiB), not for its result of 256 KiB: the call
    // refuses its own buffer. A plan in pages that are not locked is refused where one that is
    // locked is read, and so is a buffer where a secret of the same bytes is read.
    fillers.truncate(fillers.len().saturating_sub(10));
    let few: [&dyn Held; 2] = [&small[0], &small[1]];
    assert_eq!(code.encode(&few, &[2]).unwrap().len(), 1);
    let few: [&dyn Held; 2] = [&small[0], &open_shard];
    assert_eq!(code.encode(&few, &[2]), Err(CodeError::Unprotected));
    // The stack fits, the block of 192 KiB does not: the rebuild refuses before it writes.
    let answer = big_pile.sets()[0].rebuild_into(&mut big_out, None);
    assert_eq!(answer, Err(SetError::Unprotected));
    assert!(big_out.as_bytes().iter().all(|&byte| byte == 0xEE));
    let mut pairs: Vec<(u16, &mut dyn HeldMut)> = (0..)
        .zip(ready.shards.iter_mut().map(|s| s as &mut dyn HeldMut))
        .collect();
    assert!(!open_plan.is_locked());
    assert_eq!(
        code.apply(&mut pairs, &open_plan),
        Err(CodeError::Unprotected)
    );
    assert_eq!(
        strict::values(&open_plan, 0, |was, _| was),
        Err(CodeError::Unprotected)
    );
    assert_eq!(strict::values(&ready.plan, 0, |was, _| was), Ok(Some(0x61)));
    let given: [&dyn Held; 2] = [&data[0], &data[1]];
    assert_eq!(code.encode(&given, &[2]), Err(CodeError::Unprotected));
    a_refusal_of_a_new_buffer_reaches_the_programs_strict_work(&code, &data, &loose);
    // With the room back, the same call is made.
    fillers.clear();
    assert_eq!(code.encode(&given, &[2]).unwrap().len(), 1);
    reached("lock-limit fixture assertions passed");
}

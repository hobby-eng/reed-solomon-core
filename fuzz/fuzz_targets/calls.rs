//! Every public call that takes numbers, lengths or bytes from its caller, given any of them: a
//! field of any degree and polynomial, a code of any threshold with its sources, data cut into its
//! shards, a secret shared, the cyclic code in memory the caller gives, the facts of a set and the
//! header of any shard, with a file written from them. Nothing panics, a refusal leaves the outputs
//! as they were, data cut and joined back is the data, any `k` shares give the secret, also once it
//! is shared anew or in groups, a sharing that could never be opened is refused, shares of any
//! numbers and bytes are read without a fault and one numbered 0 is refused, a word damaged within
//! the bound comes back and any word put right is a word of the code, and a file that is written
//! reads back as the header that wrote it.
#![no_main]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a fuzz target answers by stopping the run: its unwraps and assertions are its checks"
)]

use libfuzzer_sys::fuzz_target;
use reed_solomon_core::{
    Buffer, COMPARED, Code, CodeError, CyclicWords, Field, FileError, Group, GroupShares, Header,
    SetFacts, ShardFile, ShareCheck, ShareReport, Sharing,
};

/// The shares numbered `numbers`, as the calls that read them take them.
fn given<'a>(numbers: &[u16], shares: &'a [Buffer]) -> Vec<(u16, &'a [u8])> {
    let bytes = shares.iter().map(|share| share.as_slice());
    numbers.iter().copied().zip(bytes).collect()
}

/// Shares `secret` to `numbers` and holds the answer to the promises of `Sharing::share`: a
/// sharing that is made has at least `threshold` shares, each of its own number and of the length
/// `Sharing::share_len` says, and any `threshold` of them give the secret back.
fn shared(sharing: &Sharing, secret: &[u8], fill: impl FnOnce(&mut [u8]), numbers: &[u16]) {
    let k = sharing.threshold();
    let mut own = numbers.to_vec();
    own.sort_unstable();
    own.dedup();
    let shares = match sharing.share(secret, fill, numbers) {
        Ok(shares) => shares,
        Err(CodeError::Count) => return assert!(numbers.len() < k),
        Err(CodeError::Repeated) => return assert!(own.len() < numbers.len()),
        Err(_) => return,
    };
    assert!(own.len() == numbers.len() && numbers.len() >= k);
    let length = sharing.share_len(secret.len()).unwrap();
    assert!(shares.iter().all(|share| share.len() == length));
    let given = given(numbers, &shares);
    let last = sharing.secret(&given[given.len() - k..]).unwrap();
    assert_eq!(last.as_slice(), secret);
    let report = sharing.report(&given).unwrap();
    assert!(matches!(
        report,
        ShareReport::Agree | ShareReport::Unchecked
    ));
}

/// Shares `secret` to the first shares of `sharing`, anew to those of `to`, and in groups of
/// members that share as `to` does: each way gives it back.
fn shared_anew_and_in_groups(
    sharing: &Sharing,
    to: &Sharing,
    secret: &[u8],
    fill: impl Fn(&mut [u8]) + Copy,
) {
    let numbers = |of: &Sharing| -> Vec<u16> { (1..=of.threshold() as u16).collect() };
    let (old, new) = (numbers(sharing), numbers(to));
    // A secret that is not whole symbols, or has one outside the field, is refused.
    let Ok(shares) = sharing.share(secret, fill, &old) else {
        return;
    };
    let fresh = sharing.reshare(&given(&old, &shares), to, fill, &new);
    let back = to.secret(&given(&new, &fresh.unwrap())).unwrap();
    assert_eq!(back.as_slice(), secret);
    let groups: Vec<Group<'_>> = old
        .iter()
        .map(|&number| Group {
            number,
            sharing: *to,
            members: &new,
        })
        .collect();
    let made = sharing.share_groups(secret, &groups, fill).unwrap();
    let members: Vec<Vec<(u16, &[u8])>> = made.iter().map(|group| given(&new, group)).collect();
    let brought: Vec<GroupShares<'_>> = old
        .iter()
        .zip(&members)
        .map(|(&number, shares)| GroupShares {
            number,
            sharing: *to,
            shares,
        })
        .collect();
    let back = sharing.secret_groups(&brought).unwrap();
    assert_eq!(back.as_slice(), secret);
    assert_eq!(
        sharing.share_groups(secret, &groups[1..], fill),
        Err(CodeError::Count)
    );
}

/// Whether the shards of one symbol each that `word` stands for agree.
fn is_a_word(words: &CyclicWords<'_>, word: &[u16]) -> bool {
    let width = words.field().symbol_bytes();
    let shards: Vec<[u8; 2]> = word.iter().map(|symbol| symbol.to_be_bytes()).collect();
    let shards: Vec<&[u8]> = shards.iter().map(|shard| &shard[2 - width..]).collect();
    let mut room = vec![0; words.parity() * width];
    words.agrees(&shards, &mut room).unwrap()
}

/// A word of the code whose symbols `next` marks as unreadable or makes wrong: it comes back while
/// `2e + s` is within the bound, and beyond it what is written is a word of the code all the same.
fn damaged_and_put_right(words: &CyclicWords<'_>, next: &mut dyn FnMut() -> usize) {
    let order = words.field().order();
    let mut whole: Vec<u16> = (0..words.data())
        .map(|_| ((next() << 8 | next()) % order) as u16)
        .collect();
    let mut parity = vec![0; words.parity()];
    words.encode_word(&whole, &mut parity).unwrap();
    whole.extend(parity);
    assert!(is_a_word(words, &whole));
    let (mut word, mut erased, mut errors) = (whole.clone(), Vec::new(), 0);
    for (place, symbol) in word.iter_mut().enumerate() {
        match next() % 8 {
            // Never read, so it may lie outside the field.
            1 => {
                erased.push(place);
                *symbol = 0xEEEE;
            }
            2 => {
                errors += 1;
                *symbol ^= (1 + next() % (order - 1)) as u16;
            }
            _ => {}
        }
    }
    let mut room = vec![0xEEEE; CyclicWords::room(words.parity())];
    let written = words.correct_word(&mut word, &erased, &mut room).unwrap();
    if 2 * errors + erased.len() <= words.parity() {
        assert!(written.is_some() && word == whole);
    } else {
        assert!(written.is_none() || is_a_word(words, &word));
    }
}

/// The file `header` makes of `shard`, where it makes one, reads back as that header, and is the
/// file `Header::file` gives.
fn written_and_read_back(header: &Header, shard: &[u8], out: &mut [u8]) -> Result<(), FileError> {
    header.file_into(shard, out)?;
    let read = ShardFile::read(out).unwrap();
    assert_eq!(read.header(), header);
    assert_eq!(*header.file(shard).unwrap(), *out);
    Ok(())
}

/// A small set of any threshold up to 8, block length and data, in a field that shard files have:
/// each file is written, as its lengths are the ones the facts state.
fn small_set_written(field: Field, next: &mut dyn FnMut() -> usize) {
    let data_len = next() % 65;
    let block_len = ((1 + next() % 16) * field.symbol_bytes()) as u32;
    let digest = next().is_multiple_of(2).then(|| [next() as u8; 32]);
    let facts = SetFacts::new(
        field,
        b"set",
        1 + next() % 8,
        data_len as u64,
        block_len,
        digest,
    );
    let header = Header::new(facts.unwrap(), next() as u16).unwrap();
    let facts = header.set();
    let shard: Vec<u8> = (0..facts.shard_len()).map(|_| next() as u8).collect();
    let mut out = vec![0xEE; usize::try_from(facts.file_len()).unwrap()];
    written_and_read_back(&header, &shard, &mut out).unwrap();
}

/// Up to `most` bytes.
fn list(next: &mut dyn FnMut() -> usize, most: usize) -> Vec<u8> {
    (0..next() % (most + 1)).map(|_| next() as u8).collect()
}

/// The sources of `code` from any shard numbers, its calls on stretches of any length, and lengths
/// of any size. Returns a shard number and a length it drew.
fn any_sources(code: &Code, next: &mut dyn FnMut() -> usize) -> (u16, usize) {
    let width = code.field().symbol_bytes();
    let numbers: Vec<u16> = (0..next() % 12)
        .map(|_| (next() << 8 | next()) as u16)
        .collect();
    let mut weights = vec![0; next() % 12];
    let stretches: Vec<Vec<u8>> = (0..next() % 12).map(|_| list(next, 16)).collect();
    let stripes: Vec<&[u8]> = stretches.iter().map(Vec::as_slice).collect();
    let target = (next() << 8 | next()) as u16;
    if let Ok(sources) = code.sources(&numbers, &mut weights) {
        let mut out = vec![0; next() % 17];
        let _ = sources.build(target, &stripes, &mut out);
        let agrees = sources.agrees(target, &stripes, &out);
        // In a room of any length: a short one is refused, a long one answers as `agrees`.
        // Two bytes, so that rooms on both sides of `COMPARED` come.
        let mut room = vec![0xEE; (next() << 8 | next()) % 512];
        let answer = sources.agrees_in(target, &stripes, &out, &mut room);
        assert!(if room.len() < COMPARED {
            answer.is_err()
        } else {
            answer == agrees
        });
    }
    let shards: Vec<(u16, &[u8])> = numbers
        .iter()
        .copied()
        .zip(stripes.iter().copied())
        .collect();
    let _ = code.rebuild(&shards, &[target]);
    let _ = code.redundancy(&shards);
    let _ = code.encode(&stripes, &[target]);
    let _ = code.correction_memory(next());
    let _ = code.join(&shards, next() % 64);
    // Lengths of any size: the shards of data hold it, and none are too long by a symbol a
    // shard.
    let bits = u32::BITS as usize * 2;
    let size = usize::MAX >> (next() % bits);
    if let Some(length) = code.shard_len(size) {
        assert!(code.capacity(length).is_none_or(|most| most >= size));
        let shorter = length.checked_sub(width);
        assert!(shorter.is_none_or(|shorter| code.capacity(shorter).unwrap() < size));
    }
    let _ = code.capacity(size);
    (target, size)
}

/// Data of any length, cut and joined back from the last `k` shards, is the data again. Returns it.
fn cut_and_joined(code: &Code, next: &mut dyn FnMut() -> usize) -> Vec<u8> {
    let data = list(next, 40);
    let k = code.threshold();
    let count = (k + 1).min(code.field().order());
    let targets: Vec<u16> = (0..count as u16).collect();
    if let Ok(made) = code.split(&data, &targets) {
        let length = code.shard_len(data.len()).unwrap();
        assert!(made.iter().all(|shard| shard.len() == length));
        let given: Vec<(u16, &[u8])> = targets
            .iter()
            .copied()
            .zip(made.iter().map(|shard| shard.as_slice()))
            .skip(count - k)
            .collect();
        assert_eq!(code.join(&given, data.len()).unwrap().as_slice(), data);
    }
    data
}

/// `data` as a secret of any length shared to any numbers: any `k` of its shares give it back, and
/// all of them agree. Returns the sharing, where there is one of this field and threshold.
fn any_numbers_shared(
    code: &Code,
    data: &[u8],
    size: usize,
    next: &mut dyn FnMut() -> usize,
) -> Option<Sharing> {
    let (field, k) = (code.field(), code.threshold());
    let random = list(next, 64);
    let fill = |out: &mut [u8]| {
        for (slot, &byte) in out.iter_mut().zip(random.iter().cycle()) {
            *slot = byte;
        }
    };
    let check = [ShareCheck::None, ShareCheck::Digest][next() % 2];
    let numbers: Vec<u16> = (0..k + next() % 3)
        .map(|_| (next() << 8 | next()) as u16)
        .collect();
    let sharing = Sharing::new(field, k, check).ok()?;
    shared(&sharing, data, fill, &numbers);
    let _ = sharing.share_len(size);
    // Few shares in a small field, so that numbers repeat and fall short of the threshold.
    let few: Vec<u16> = (0..next() % 6).map(|_| 1 + (next() % 6) as u16).collect();
    shared(&sharing, data, fill, &few);
    let other = [ShareCheck::None, ShareCheck::Digest][next() % 2];
    if let Ok(to) = Sharing::new(field, 1 + next() % 4, other) {
        shared_anew_and_in_groups(&sharing, &to, data, fill);
    }
    Some(sharing)
}

/// Shares of any numbers, 0 among them, lengths and bytes, alone and in groups: no call panics, a
/// share numbered 0 is refused, a secret given is one the shares agree on, and a named wrong share
/// is among those given.
fn any_shares_read(sharing: &Sharing, target: u16, next: &mut dyn FnMut() -> usize) {
    let bytes: Vec<Vec<u8>> = (0..next() % 8).map(|_| list(next, 24)).collect();
    let shares: Vec<(u16, &[u8])> = bytes
        .iter()
        .map(|share| ((next() % 6) as u16, share.as_slice()))
        .collect();
    let zero = shares.iter().any(|&(number, _)| number == 0);
    if sharing.secret(&shares).is_ok() {
        assert!(!zero);
        let report = sharing.report(&shares).unwrap();
        assert!(matches!(
            report,
            ShareReport::Agree | ShareReport::Unchecked
        ));
    }
    match sharing.report(&shares) {
        Ok(ShareReport::Wrong(places)) => {
            assert!(!zero);
            assert!(places.windows(2).all(|pair| pair[0] < pair[1]));
            assert!(places.iter().all(|&place| place < shares.len()));
        }
        Ok(_) => assert!(!zero),
        Err(_) => {}
    }
    let _ = sharing.more_shares(&shares, &[target]);
    let half = shares.len() / 2;
    let groups = [
        GroupShares {
            number: 1,
            sharing: *sharing,
            shares: &shares[..half],
        },
        GroupShares {
            number: (next() % 3) as u16,
            sharing: *sharing,
            shares: &shares[half..],
        },
    ];
    let _ = sharing.secret_groups(&groups);
    if let Ok(report) = sharing.report_groups(&groups) {
        assert_eq!(report.groups.len(), 2);
        assert!(report.opened.iter().all(|&place| place < 2));
    }
}

/// The cyclic code over memory the caller gives, with any shape, lengths, places and bytes.
fn any_cyclic_words(field: Field, next: &mut dyn FnMut() -> usize) {
    let (data, parity) = (next() % 10, next() % 10);
    // Mostly of the length the parity asks for: any other is refused.
    let mut generator = vec![0; [next() % 12, parity + 1][(next() % 4).min(1)]];
    let (first, step) = ((next() << 8 | next()) as u32, (next() << 8 | next()) as u32);
    if let Ok(words) = CyclicWords::new(field, data, parity, first, step, &mut generator) {
        let shards: Vec<Vec<u8>> = (0..next() % 20).map(|_| list(next, 16)).collect();
        let shards: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
        let mut outs: Vec<Vec<u8>> = (0..next() % 12).map(|_| vec![0xEE; next() % 17]).collect();
        let mut buffers: Vec<&mut [u8]> = outs.iter_mut().map(Vec::as_mut_slice).collect();
        let mut remainder = vec![0; next() % 12];
        if words.encode(&shards, &mut buffers, &mut remainder).is_err() {
            assert!(outs.iter().flatten().all(|&byte| byte == 0xEE));
        }
        let mut room = vec![0xEE; next() % 64];
        if words.agrees(&shards, &mut room).is_ok() {
            assert!(room.iter().all(|&byte| byte == 0));
        }
        let mut word: Vec<u16> = (0..next() % 20)
            .map(|_| (next() << 8 | next()) as u16)
            .collect();
        let erased: Vec<usize> = (0..next() % 6).map(|_| next() % 24).collect();
        let mut room = vec![0xEEEE; next() % (CyclicWords::room(9) + 2)];
        let before = word.clone();
        match words.correct_word(&mut word, &erased, &mut room) {
            Ok(written) => {
                assert!(room.iter().all(|&element| element == 0));
                assert!(written.is_some() || word == before);
                assert!(written.is_none() || is_a_word(&words, &word));
            }
            Err(_) => assert_eq!(word, before),
        }
        damaged_and_put_right(&words, next);
    }
}

/// The facts of a set with any numbers, and the file of any shard written from them; first of a
/// small set, whose files are written.
fn any_set_facts(field: Field, next: &mut dyn FnMut() -> usize) {
    let width = field.symbol_bytes();
    if matches!(field, Field::Gf256 | Field::Gf65536) {
        small_set_written(field, next);
    }
    let id = list(next, 40);
    // Thresholds past what either field allows, and data lengths of any size.
    let threshold = (next() << 16 | next() << 8 | next()) >> (next() % 24);
    let data_len = (0..8).fold(0, |length, _| length << 8 | next() as u64) >> (next() % 64);
    let block_len = (next() << 8 | next()) as u32 * width as u32;
    let digest = next().is_multiple_of(2).then(|| [next() as u8; 32]);
    let Ok(facts) = SetFacts::new(field, &id, threshold, data_len, block_len, digest) else {
        return;
    };
    let _ = (
        facts.blocks(),
        facts.file_len(),
        facts.shard_len(),
        facts.data_len(),
    );
    let data = list(next, 64);
    let _ = facts.files(&data, &[0, 1]);
    let Ok(header) = Header::new(facts, (next() << 8 | next()) as u16) else {
        return;
    };
    let shard = list(next, 255);
    let mut out = vec![0; next() % 512];
    let _ = written_and_read_back(&header, &shard, &mut out);
}

/// One input: a field of its choice, and every call on it.
fn every_call(bytes: &[u8]) {
    let mut input = bytes.iter().copied();
    let mut next = || usize::from(input.next().unwrap_or(0));
    let degree = next() as u8 % 20;
    let polynomial = (next() << 16 | next() << 8 | next()) as u32;
    let chosen = Field::binary(degree, Some(polynomial));
    let field = match next() % 5 {
        0 => Field::Gf256,
        1 => Field::Gf65536,
        2 => Field::Gf2048,
        _ => chosen.unwrap_or(Field::Gf256),
    };
    if let Ok(code) = Code::new(field, next() % 12) {
        let (target, size) = any_sources(&code, &mut next);
        let data = cut_and_joined(&code, &mut next);
        if let Some(sharing) = any_numbers_shared(&code, &data, size, &mut next) {
            any_shares_read(&sharing, target, &mut next);
        }
    }
    any_cyclic_words(field, &mut next);
    any_set_facts(field, &mut next);
}

// The work lies in functions, where Clippy counts their lines; inside the macro it sees nothing.
fuzz_target!(|bytes: &[u8]| every_call(bytes));

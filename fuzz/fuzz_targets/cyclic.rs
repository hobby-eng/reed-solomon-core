//! Words of the cyclic code in every field it takes, any roots, symbols changed or marked and
//! whole shards lost, whatever they hold. Within `2e + s ≤ parity` a plan and a correction give
//! the word back; what they change is a word of the code, within the bound of what was read, a
//! refusal, or a word with no word of the code within the bound, changes nothing, and other bytes
//! in lost shards give the same answers.
//! The code in the caller's memory encodes and checks as the one that allocates, a word in numbers
//! as its column in bytes and as one word of bytes of any length, and puts each word right as its
//! plan does.
#![no_main]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a fuzz target answers by stopping the run: its unwraps and assertions are its checks"
)]

use libfuzzer_sys::fuzz_target;
use reed_solomon_core::{
    Change, ChangeKind, Changes, CodeError, Correction, CyclicCode, CyclicWords, Field, Mark, Plan,
};
use reed_solomon_core_fuzz::{damage, symbol, within};

/// One input: a code, the same code in memory given to it, and shards of whole words of it, `symbols`
/// side by side.
struct Case<'a> {
    code: &'a CyclicCode,
    words: CyclicWords<'a>,
    word: Vec<Vec<u8>>,
    symbols: usize,
    width: usize,
}

impl Case<'_> {
    /// Every symbol of the shards at `places`, as marks.
    fn marks_of(&self, places: &[usize]) -> Vec<Mark> {
        let every = |&shard: &usize| (0..self.symbols).map(move |symbol| Mark { shard, symbol });
        places.iter().flat_map(every).collect()
    }

    /// Whether what is wrong in `read`, with `marks` unreadable, is within the bound.
    fn within(&self, read: &[Vec<u8>], marks: &[Mark]) -> bool {
        within(
            read,
            &self.word,
            marks,
            self.width,
            self.code.parity(),
            true,
        )
    }
}

fn views(shards: &[Vec<u8>]) -> Vec<&[u8]> {
    shards.iter().map(Vec::as_slice).collect()
}

/// The word at `column` of `shards`, a symbol of `width` bytes from each.
fn word_at(shards: &[Vec<u8>], column: usize, width: usize) -> Vec<u16> {
    let bytes = |shard: &Vec<u8>| shard[column * width..(column + 1) * width].to_vec();
    let value = |bytes: Vec<u8>| bytes.iter().fold(0, |w, &b| w << 8 | u16::from(b));
    shards.iter().map(|shard| value(bytes(shard))).collect()
}

/// Every word of `shards` put right in place, `erased(column)` its unreadable places: the shards
/// left, the places written, and the words left as they were because no word lies within the
/// bound. The room is wiped after each word.
fn in_place(
    words: &CyclicWords<'_>,
    shards: &[Vec<u8>],
    erased: impl Fn(usize) -> Vec<usize>,
    width: usize,
) -> (Vec<Vec<u8>>, usize, usize) {
    let (mut each, mut written, mut unresolved) = (shards.to_vec(), 0, 0);
    let mut work = vec![0; CyclicWords::room(words.parity())];
    for column in 0..shards[0].len() / width {
        let mut erased = erased(column);
        erased.sort_unstable();
        erased.dedup();
        let mut word = word_at(shards, column, width);
        let before = word.clone();
        match words.correct_word(&mut word, &erased, &mut work).unwrap() {
            Some(count) => written += count,
            None => {
                assert_eq!(word, before);
                unresolved += 1;
            }
        }
        for (shard, value) in each.iter_mut().zip(word) {
            let bytes = value.to_be_bytes();
            shard[column * width..(column + 1) * width].copy_from_slice(&bytes[2 - width..]);
        }
        assert!(work.iter().all(|&element| element == 0));
    }
    (each, written, unresolved)
}

/// The words put right in place are what `plan` makes of `read`: the same shards, as many places
/// written as changes listed, and as many words unresolved.
fn follows(
    code: &CyclicCode,
    plan: &Plan,
    read: &[Vec<u8>],
    (each, written, unresolved): (Vec<Vec<u8>>, usize, usize),
) {
    match plan {
        Plan::Changes(changes) => {
            let mut out = read.to_vec();
            let mut buffers: Vec<&mut [u8]> = out.iter_mut().map(Vec::as_mut_slice).collect();
            code.apply(&mut buffers, changes).unwrap();
            assert_eq!((unresolved, written, each), (0, changes.len(), out));
        }
        Plan::Agrees => assert_eq!((unresolved, written, each.as_slice()), (0, 0, read)),
        Plan::Unresolved { columns } => assert_eq!(unresolved, *columns),
        Plan::Unchecked => panic!("a cyclic word always has parity"),
    }
}

/// The symbols `numbers` as bytes, `width` each.
fn bytes_of(numbers: &[u16], width: usize) -> Vec<u8> {
    let symbol = |number: &u16| number.to_be_bytes()[2 - width..].to_vec();
    numbers.iter().flat_map(symbol).collect()
}

/// The parity comes out the same in the caller's memory, in numbers and in the bytes of one word.
fn encoded_alike(case: &Case<'_>) {
    let Case { code, words, .. } = case;
    let (given, made) = case.word.split_at(code.data());
    let mut checks = vec![vec![0; case.symbols * case.width]; code.parity()];
    let mut outs: Vec<&mut [u8]> = checks.iter_mut().map(Vec::as_mut_slice).collect();
    let mut remainder = vec![0; code.parity()];
    words
        .encode(&views(given), &mut outs, &mut remainder)
        .unwrap();
    assert_eq!(checks, made);
    let mut parity = vec![0; code.parity()];
    for column in 0..case.symbols {
        let numbers = word_at(&case.word, column, case.width);
        let (data, expected) = numbers.split_at(code.data());
        words.encode_word(data, &mut parity).unwrap();
        assert_eq!(parity, expected);
        // The same word as bytes, through the owned code: the same parity as bytes.
        let made = code.encode_word(&bytes_of(data, case.width)).unwrap();
        assert_eq!(*made, *bytes_of(expected, case.width));
    }
}

/// Bytes of any length and value as one word: a length that is not that of the data, then a symbol
/// outside the field, is refused; anything else is encoded as its numbers are.
fn any_bytes_as_a_word(case: &Case<'_>, next: &mut dyn FnMut() -> usize) {
    let (code, width) = (case.code, case.width);
    let length = code.data() * width;
    let raw: Vec<u8> = (0..next() % (length + 3)).map(|_| next() as u8).collect();
    let numbers = raw
        .chunks(width)
        .map(|s| s.iter().fold(0, |v, &b| v << 8 | u16::from(b)));
    match code.encode_word(&raw) {
        Ok(made) => {
            let mut parity = vec![0; code.parity()];
            let numbers: Vec<u16> = numbers.collect();
            case.words.encode_word(&numbers, &mut parity).unwrap();
            assert_eq!(*made, *bytes_of(&parity, width));
        }
        Err(CodeError::Length) => assert_ne!(raw.len(), length),
        Err(CodeError::Symbol) => {
            assert_eq!(raw.len(), length);
            let order = code.field().order();
            assert!(numbers.into_iter().any(|n| usize::from(n) >= order));
        }
        Err(error) => panic!("refused for another reason: {error:?}"),
    }
}

/// `read` once `changes` are made: words of the code, in which every place of `marks` was filled
/// and no other, and what each word took, two for a wrong symbol and one for a filled one, is
/// within the bound.
fn changed(case: &Case<'_>, read: &[Vec<u8>], marks: &[Mark], changes: &Changes) -> Vec<Vec<u8>> {
    let mut spent = vec![0; case.symbols];
    for change in changes {
        let (shard, symbol) = (change.shard, change.symbol);
        let filled = matches!(change.kind, ChangeKind::Filled);
        assert_eq!(filled, marks.contains(&Mark { shard, symbol }));
        spent[symbol] += if filled { 1 } else { 2 };
    }
    assert!(spent.iter().all(|&spent| spent <= case.code.parity()));
    let listed = |mark: &Mark| {
        changes
            .iter()
            .any(|c| c.shard == mark.shard && c.symbol == mark.symbol)
    };
    assert!(marks.iter().all(listed));
    let mut out = read.to_vec();
    let mut buffers: Vec<&mut [u8]> = out.iter_mut().map(Vec::as_mut_slice).collect();
    case.code.apply(&mut buffers, changes).unwrap();
    assert!(case.code.agrees(&views(&out)).unwrap());
    out
}

/// The plan for `read` with the shards at `lost` gone and `marks` unreadable, held against the
/// words put right in place and against the bound.
fn planned(case: &Case<'_>, read: &[Vec<u8>], lost: &[usize], marks: &[Mark]) -> Plan {
    let marked = [case.marks_of(lost), marks.to_vec()].concat();
    let plan = case.code.plan(&views(read), lost, marks).unwrap();
    let erased = |column: usize| -> Vec<usize> {
        let here = marked.iter().filter(|mark| mark.symbol == column);
        here.map(|mark| mark.shard).collect()
    };
    let each = in_place(&case.words, read, erased, case.width);
    follows(case.code, &plan, read, each);
    let within = case.within(read, &marked);
    match &plan {
        Plan::Changes(changes) => {
            let out = changed(case, read, &marked, changes);
            assert!(!within || out == case.word);
        }
        Plan::Agrees => {
            assert!(marked.is_empty() && case.code.agrees(&views(read)).unwrap());
            assert!(!within || read == case.word);
        }
        Plan::Unresolved { .. } => assert!(!within),
        Plan::Unchecked => panic!("a cyclic word always has parity"),
    }
    plan
}

/// The correction of `read` with the shards at `lost` gone, held against the bound: the answer and
/// the shards it leaves.
fn corrected(case: &Case<'_>, read: &[Vec<u8>], lost: &[usize]) -> (Correction, Vec<Vec<u8>>) {
    let mut out = read.to_vec();
    let mut buffers: Vec<&mut [u8]> = out.iter_mut().map(Vec::as_mut_slice).collect();
    let answer = case.code.correct(&mut buffers, lost).unwrap();
    let within = case.within(read, &case.marks_of(lost));
    match &answer {
        Correction::Corrected(_) => {
            assert!(case.code.agrees(&views(&out)).unwrap());
            assert!(!within || out == case.word);
        }
        Correction::Agrees => {
            assert!(lost.is_empty() && out == read);
            assert!(case.code.agrees(&views(read)).unwrap());
        }
        Correction::Unresolved { .. } => {
            assert_eq!(out, read);
            assert!(!within);
        }
        Correction::Unchecked => panic!("a cyclic word always has parity"),
    }
    (answer, out)
}

/// Whole shards lost, in any order and more than once, holding any bytes: their symbols count as
/// marked in every word, and a lost place outside the word is refused with nothing changed.
fn shards_lost(
    case: &Case<'_>,
    mut gone: Vec<Vec<u8>>,
    marks: &[Mark],
    next: &mut dyn FnMut() -> usize,
) {
    let (code, length) = (case.code, case.word.len());
    let mut lost: Vec<usize> = (0..next() % (code.parity() + 2))
        .map(|_| next() % length)
        .collect();
    for &place in &lost {
        gone[place].iter_mut().for_each(|byte| *byte = next() as u8);
    }
    if next().is_multiple_of(16) {
        lost.push(length + next() % 3);
        let before = gone.clone();
        let refused = code.plan(&views(&gone), &lost, marks);
        assert_eq!(refused, Err(CodeError::Mark));
        let mut buffers: Vec<&mut [u8]> = gone.iter_mut().map(Vec::as_mut_slice).collect();
        assert_eq!(code.correct(&mut buffers, &lost), Err(CodeError::Mark));
        assert_eq!(gone, before);
        return;
    }
    // The same shards with every byte of the lost ones turned over.
    let mut other = gone.clone();
    for &place in &lost {
        other[place].iter_mut().for_each(|byte| *byte = !*byte);
    }
    let plans = [&gone, &other].map(|read| planned(case, read, &lost, marks));
    match &plans {
        [Plan::Changes(one), Plan::Changes(two)] => {
            let made = |list: &Changes| {
                let each = |(at, c): (usize, Change)| {
                    let becomes = list.values(at, |_, becomes| becomes);
                    (c.shard, c.symbol, becomes, c.kind)
                };
                list.iter().enumerate().map(each).collect::<Vec<_>>()
            };
            assert_eq!(made(one), made(two));
        }
        [one, two] => assert_eq!(one, two),
    }
    let [(answer, out), (same, turned)] = [&gone, &other].map(|read| corrected(case, read, &lost));
    assert_eq!(answer, same);
    if matches!(answer, Correction::Corrected(_)) {
        assert_eq!(out, turned);
    }
}

/// One input: the choices it makes, a code and its words, and what is done to them.
fn words_of_any_code(bytes: &[u8]) {
    let mut input = bytes.iter().copied();
    let mut next = || usize::from(input.next().unwrap_or(0));
    let field = match next() % 4 {
        0 => Field::Gf256,
        1 => Field::Gf2048,
        _ => Field::binary(2 + (next() % 15) as u8, None).unwrap(),
    };
    let (order, width) = (field.order(), field.symbol_bytes());
    let (data, parity) = (1 + next() % 8, 1 + next() % 8);
    let first = (next() << 8 | next()) as u32;
    let step = (next() << 8 | next()) as u32;
    // Lengths and roots that make no code are refused, before any shard is looked at.
    let Ok(code) = CyclicCode::new(field, data, parity, first, step) else {
        return;
    };
    let symbols = 1 + next() % 4;
    let mut word: Vec<Vec<u8>> = (0..data)
        .map(|_| {
            (0..symbols)
                .flat_map(|_| symbol(&mut next, order, width))
                .collect()
        })
        .collect();
    let made = code.encode(&views(&word)).unwrap();
    word.extend(made.iter().map(|shard| shard.to_vec()));
    assert!(code.agrees(&views(&word)).unwrap());
    let mut generator = vec![0; parity + 1];
    let words = CyclicWords::new(field, data, parity, first, step, &mut generator).unwrap();
    assert_eq!(words, code.words());
    let case = Case {
        code: &code,
        words,
        word,
        symbols,
        width,
    };
    encoded_alike(&case);
    any_bytes_as_a_word(&case, &mut next);

    let mut read = case.word.clone();
    let marks = damage(&mut next, &mut read, symbols, order, width);
    let mut room = vec![0; (1 + next() % symbols) * parity * width];
    let agrees = code.agrees(&views(&read));
    assert_eq!(case.words.agrees(&views(&read), &mut room), agrees);
    // The checks lie in the calls; what they return is for the lost shards below.
    let _ = planned(&case, &read, &[], &marks);
    let _ = corrected(&case, &read, &[]);
    shards_lost(&case, read, &marks, &mut next);
}

// The work lies in functions, where Clippy counts their lines; inside the macro it sees nothing.
fuzz_target!(|bytes: &[u8]| words_of_any_code(bytes));

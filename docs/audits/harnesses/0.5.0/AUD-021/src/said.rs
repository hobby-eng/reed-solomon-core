//! Says what the crate reads in a list of piles: one text for each pile. The same code runs on
//! x86-64 and in WebAssembly, where `usize` has 32 bits.
use reed_solomon_core::*;
use std::fmt::Write;

pub fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
fn cond(c: Condition) -> char {
    match c {
        Condition::Intact => 'I',
        Condition::Damaged => 'D',
        Condition::Missing => 'M',
    }
}
/// Every line of a pile, after the text `limit`.
pub fn describe(files: &[&[u8]]) -> String {
    let mut out = String::new();
    let pile = Pile::new(files).unwrap();
    for (file, bytes) in pile.readings().iter().zip(files) {
        assert_eq!(file.is_ok(), ShardFile::read(bytes).is_ok());
        match file {
            Err(e) => {
                let _ = writeln!(out, "E {e:?}");
            }
            Ok(f) => {
                let h = f.header();
                let s = f.survey();
                let fr = f.frame();
                let len = match fr.length {
                    Length::Exact => 0_i128,
                    Length::Short(n) => -i128::from(n),
                    Length::Long(n) => i128::from(n),
                };
                let _ = writeln!(
                    out,
                    "F {} {}{}{} {} {} {} {} {} {} {}",
                    hex(h.as_bytes()),
                    cond(fr.lead),
                    cond(fr.tail),
                    cond(fr.trailer),
                    len,
                    s.intact,
                    s.damaged,
                    s.missing,
                    s.whole(),
                    h.set().shard_len(),
                    h.set().file_len()
                );
            }
        }
    }
    for set in pile.sets() {
        let c = set.coverage();
        let members: Vec<_> = set
            .members()
            .iter()
            .map(|m| (m.position, m.index, m.copy))
            .collect();
        let runs: Vec<_> = set
            .stretches()
            .unwrap()
            .take(50)
            .map(|s| (s.blocks.start, s.blocks.end, s.holders))
            .collect();
        let disputes: Vec<_> = set
            .disputes()
            .iter()
            .map(|d| (d.index, d.blocks, d.first, d.files.clone()))
            .collect();
        let _ = writeln!(
            out,
            "S {} {members:?} {} {} {} {:?} {} {runs:?} {disputes:?}",
            set.id_shared(),
            c.shards,
            c.blocks,
            c.short,
            c.first_short,
            c.bare
        );
        let limit = Some(1 << 26);
        let line = match set.rebuild(limit) {
            Ok(r) => {
                assert_eq!(set.rebuild_work().unwrap(), r.steps);
                format!(
                    "{} {} {}",
                    hex(&r.data),
                    r.bare,
                    matches!(r.digest, DigestCheck::Matched(_))
                )
            }
            Err(SetError::Digest { stated, found }) => {
                assert_ne!(stated, found);
                format!("Digest {}", hex(&found))
            }
            Err(e) => format!("{e:?}"),
        };
        let _ = writeln!(out, "R {line}");
        let work = set.vote_work().unwrap();
        if work < 1 << 26 {
            let v = set.vote(Some(work)).unwrap();
            assert!(v.steps() <= work);
            let rows: Vec<_> = v
                .outvoted()
                .iter()
                .map(|o| {
                    (
                        o.position,
                        v.outvoted_blocks(o.position).collect::<Vec<_>>(),
                    )
                })
                .collect();
            let _ = writeln!(
                out,
                "V {rows:?} {:?}",
                v.undecided_blocks().collect::<Vec<_>>()
            );
        } else {
            let _ = writeln!(out, "V work");
        }
        let line = match set.repair(1, limit) {
            Ok(f) => hex(&f),
            Err(e) => format!("{e:?}"),
        };
        let _ = writeln!(out, "P {line}");
    }
    out
}

/// Input: for each pile a count of files (4 bytes, high first), then each file with its length
/// before it. Output: the texts, each ended by a line `.`.
pub fn run(mut input: &[u8]) -> String {
    let mut out = String::new();
    let number = |input: &mut &[u8]| -> Option<usize> {
        let (head, rest) = input.split_first_chunk::<4>()?;
        *input = rest;
        Some(u32::from_be_bytes(*head) as usize)
    };
    while let Some(count) = number(&mut input) {
        let mut files = Vec::new();
        for _ in 0..count {
            let length = number(&mut input).unwrap();
            let (file, rest) = input.split_at(length);
            files.push(file);
            input = rest;
        }
        out.push_str(&describe(&files));
        out.push_str(".\n");
    }
    out
}

#[unsafe(no_mangle)]
pub extern "C" fn room(length: usize) -> *mut u8 {
    Box::leak(vec![0_u8; length].into_boxed_slice()).as_mut_ptr()
}
/// The text's address; its length stands in the eight bytes at `len_at`.
///
/// # Safety
/// `at` and `length` come from `room`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn say(at: *const u8, length: usize, len_at: *mut u32) -> *const u8 {
    let input = unsafe { std::slice::from_raw_parts(at, length) };
    let text = run(input).leak();
    unsafe { *len_at = text.len() as u32 };
    text.as_ptr()
}

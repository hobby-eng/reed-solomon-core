//! Reads cases line by line and prints what reed-solomon-core says. Hexadecimal words, one case a
//! line: `W field k id data block digest indexes` writes files, `R file file ...` reads a pile.
use reed_solomon_core::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt::Write as _;
use std::io::{BufRead, Write as _};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// Counts the heap the crate holds at its peak.
struct Counting;
static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let held = HELD.fetch_add(l.size(), Relaxed) + l.size();
        PEAK.fetch_max(held, Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        HELD.fetch_sub(l.size(), Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static A: Counting = Counting;

fn unhex(s: &str) -> Vec<u8> {
    let s = s.as_bytes();
    if s == b"-" {
        return Vec::new();
    }
    let d = |c: u8| (c as char).to_digit(16).unwrap() as u8;
    s.chunks(2).map(|p| d(p[0]) << 4 | d(p[1])).collect()
}
fn hex(b: &[u8]) -> String {
    if b.is_empty() {
        return "-".into();
    }
    b.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}
fn list<T: ToString>(items: impl IntoIterator<Item = T>) -> String {
    let v: Vec<String> = items.into_iter().map(|i| i.to_string()).collect();
    if v.is_empty() {
        "-".into()
    } else {
        v.join(",")
    }
}
fn field(n: &str) -> Field {
    if n == "1" {
        Field::Gf256
    } else {
        Field::Gf65536
    }
}
fn cond(c: Condition) -> char {
    match c {
        Condition::Intact => 'I',
        Condition::Damaged => 'D',
        Condition::Missing => 'M',
    }
}
fn set_error(e: &SetError) -> String {
    match e {
        SetError::Shards { found, needed } => format!("Shards:{found}:{needed}"),
        SetError::Blocks { short, first } => format!("Blocks:{short}:{first}"),
        SetError::Inconsistent {
            block,
            base,
            differing,
        } => {
            format!("Inconsistent:{block}:{}:{}", list(base), list(differing))
        }
        SetError::Digest { stated, found } => format!("Digest:{}:{}", hex(stated), hex(found)),
        other => format!("{other:?}"),
    }
}

fn write_case(w: &[&str], out: &mut String) {
    let (f, k, id, data) = (field(w[0]), w[1].parse().unwrap(), unhex(w[2]), unhex(w[3]));
    let block: u32 = w[4].parse().unwrap();
    let digest = if w[5] == "1" {
        DataDigest::Sha256
    } else {
        DataDigest::None
    };
    let indexes: Vec<u16> = w[6].split(',').map(|i| i.parse().unwrap()).collect();
    let facts = match SetFacts::for_data(f, &id, k, &data, block, digest) {
        Ok(facts) => facts,
        Err(e) => {
            writeln!(out, "error {e:?}").unwrap();
            return;
        }
    };
    let files = facts.files(&data, &indexes).unwrap();
    let mut outs = vec![vec![0xA5; facts.file_len() as usize]; indexes.len()];
    let mut views: Vec<&mut [u8]> = outs.iter_mut().map(Vec::as_mut_slice).collect();
    facts.files_into(&data, &indexes, &mut views).unwrap();
    for (file, other) in files.iter().zip(&outs) {
        assert_eq!(**file, **other);
        writeln!(out, "file {}", hex(file)).unwrap();
    }
}

fn read_case(files: &[&[u8]], out: &mut String) {
    let before = HELD.load(Relaxed);
    PEAK.store(before, Relaxed);
    #[cfg(not(target_arch = "wasm32"))]
    let started = std::time::Instant::now();
    #[cfg(not(target_arch = "wasm32"))]
    let micros = || started.elapsed().as_micros();
    #[cfg(target_arch = "wasm32")]
    let micros = || 0;
    let pile = Pile::new(files).unwrap();
    let pile_peak = PEAK.load(Relaxed) - before;
    for reading in pile.readings() {
        match reading {
            Err(e) => writeln!(out, "file error {e:?}").unwrap(),
            Ok(file) => {
                let Frame {
                    lead,
                    tail,
                    trailer,
                    length,
                } = file.frame();
                let survey = file.survey();
                let mut blocks = String::new();
                for number in 0..=u32::MAX {
                    match file.block(number) {
                        Some(Block::Intact(_)) => blocks.push('I'),
                        Some(Block::Damaged) => blocks.push('D'),
                        _ => break,
                    }
                }
                let (i, d) = (blocks.matches('I').count(), blocks.matches('D').count());
                assert_eq!((i as u64, d as u64), (survey.intact, survey.damaged));
                let length = match length {
                    Length::Exact => "0".into(),
                    Length::Short(n) => format!("-{n}"),
                    Length::Long(n) => format!("+{n}"),
                };
                writeln!(
                    out,
                    "file {} {}{}{} {length} {blocks}. {} {}",
                    hex(file.header().as_bytes()),
                    cond(lead),
                    cond(tail),
                    cond(trailer),
                    survey.missing,
                    survey.whole()
                )
                .unwrap();
            }
        }
    }
    let mut peak = pile_peak;
    for set in pile.sets() {
        let first = pile.readings()[set.members()[0].position].as_ref().unwrap();
        // The facts are named by a file's header without its index and its checksum.
        let header = first.header().as_bytes();
        let at = 12 + set.facts().id().len();
        writeln!(
            out,
            "set {}{} shared={}",
            hex(&header[..at]),
            hex(&header[at + 4..header.len() - 4]),
            set.id_shared()
        )
        .unwrap();
        for m in set.members() {
            writeln!(out, "member {} {} {}", m.position, m.index, m.copy).unwrap();
        }
        for d in set.disputes() {
            writeln!(
                out,
                "dispute {} {} {} {} {}",
                d.index,
                d.blocks,
                d.first,
                list(&d.files),
                list(set.disputed_blocks(d.index))
            )
            .unwrap();
        }
        let c = set.coverage();
        writeln!(
            out,
            "coverage {} {} {} {} {:?} {}",
            c.shards, c.needed, c.blocks, c.short, c.first_short, c.bare
        )
        .unwrap();
        let stretches = set.stretches().unwrap();
        writeln!(
            out,
            "stretches {}",
            list(stretches.map(|s| format!("{}-{}:{}", s.blocks.start, s.blocks.end, s.holders)))
        )
        .unwrap();
        let held = HELD.load(Relaxed);
        PEAK.store(held, Relaxed);
        let rebuilt = set.rebuild(None);
        peak = peak.max(PEAK.load(Relaxed) - before);
        match &rebuilt {
            Ok(done) => {
                assert_eq!(set.rebuild_work(), Ok(done.steps));
                let digest = match done.digest {
                    DigestCheck::Matched(d) => hex(&d),
                    DigestCheck::Unchecked => "unchecked".into(),
                };
                writeln!(
                    out,
                    "rebuilt {} {digest} {} {}",
                    hex(&done.data),
                    done.bare,
                    done.steps
                )
                .unwrap();
            }
            Err(e) => writeln!(out, "rebuilt error {}", set_error(e)).unwrap(),
        }
        let k = set.facts().code().threshold();
        let targets: Vec<u16> = (0..(k + 3).min(set.facts().code().field().order()).min(8))
            .map(|i| i as u16)
            .collect();
        let made = set.repairs(&targets, None);
        match &made {
            Ok(files) => {
                writeln!(
                    out,
                    "repairs {} {}",
                    set.repairs_work(&targets).unwrap(),
                    list(files.iter().map(|f| hex(f)))
                )
                .unwrap();
            }
            Err(e) => writeln!(out, "repairs error {}", set_error(e)).unwrap(),
        }
        for (n, &t) in targets.iter().enumerate() {
            match (&made, set.repair(t, None)) {
                (Ok(files), Ok(one)) => assert_eq!(files[n], one),
                (Err(e), Err(o)) => assert_eq!(*e, o),
                (a, b) => panic!("{a:?} {b:?}"),
            }
        }
        // The calls that write in place, with the state they leave after a refusal, and the limits.
        let length = usize::try_from(set.facts().data_len()).unwrap_or(usize::MAX);
        if length < 1 << 20 {
            let mut place = vec![0xA5; length];
            let answer = set.rebuild_into(&mut place, None);
            match (&rebuilt, &answer) {
                (Ok(done), Ok(own)) => {
                    assert_eq!(place, *done.data);
                    assert_eq!(
                        (own.digest, own.bare, own.steps),
                        (done.digest, done.bare, done.steps)
                    );
                    if own.steps > 0 {
                        let mut place = vec![0xA5; length];
                        let refusal = Err(SetError::Work { needed: own.steps });
                        assert_eq!(set.rebuild_into(&mut place, Some(own.steps - 1)), refusal);
                        assert!(place.iter().all(|&b| b == 0xA5));
                    }
                }
                (Err(one), Err(other)) => {
                    assert_eq!(one, other);
                    let held = if matches!(one, SetError::Shards { .. } | SetError::Blocks { .. }) {
                        0xA5
                    } else {
                        0
                    };
                    assert!(place.iter().all(|&b| b == held));
                }
                (a, b) => panic!("{a:?} {b:?}"),
            }
        }
        let length = usize::try_from(set.facts().file_len()).unwrap_or(usize::MAX);
        if length < 1 << 20 {
            let mut places = vec![vec![0xA5; length]; targets.len()];
            let mut views: Vec<&mut [u8]> = places.iter_mut().map(Vec::as_mut_slice).collect();
            let answer = set.repairs_into(&targets, &mut views, None);
            match (&made, &answer) {
                (Ok(files), Ok(_)) => assert!(files.iter().zip(&places).all(|(a, b)| **a == **b)),
                (Err(one), Err(other)) => {
                    assert_eq!(one, other);
                    let held = if matches!(one, SetError::Shards { .. } | SetError::Blocks { .. }) {
                        0xA5
                    } else {
                        0
                    };
                    assert!(places.iter().flatten().all(|&b| b == held));
                }
                (a, b) => panic!("{a:?} {b:?}"),
            }
        }
        let work = set.vote_work().unwrap();
        if work > 0 {
            assert!(
                matches!(set.vote(Some(work - 1)), Err(SetError::Work { needed }) if needed == work)
            );
        }
        PEAK.store(HELD.load(Relaxed), Relaxed);
        let vote = set.vote(Some(work)).unwrap();
        peak = peak.max(PEAK.load(Relaxed) - before);
        let named = vote.outvoted().iter().map(|o| {
            let blocks: Vec<u64> = vote.outvoted_blocks(o.position).collect();
            assert_eq!((o.blocks, o.first), (blocks.len() as u64, blocks[0]));
            let blocks: Vec<String> = blocks.iter().map(ToString::to_string).collect();
            format!("{}:{}:{}", o.index, o.position, blocks.join("/"))
        });
        writeln!(
            out,
            "vote {} open={} steps={} work={work}",
            list(named),
            list(vote.undecided_blocks()),
            vote.steps()
        )
        .unwrap();
        assert_eq!(vote.undecided(), vote.undecided_blocks().count() as u64);
        assert_eq!(vote.first_undecided(), vote.undecided_blocks().next());
        // Without the files a vote names, the vote names none of the rest in the same blocks.
        let gone: Vec<usize> = vote.outvoted().iter().map(|o| o.position).collect();
        let rest = set.without(&gone).unwrap();
        writeln!(
            out,
            "rest {} {}",
            rest.members().len(),
            rest.coverage().short
        )
        .unwrap();
    }
    let given: usize = files.iter().map(|f| f.len()).sum();
    writeln!(out, "# {given} {} {peak} {}", files.len(), micros()).unwrap();
}

/// The answer to one line of input.
fn answer(line: &str) -> String {
    let mut words = line.split(' ');
    let kind = words.next().unwrap();
    let words: Vec<&str> = words.collect();
    let mut out = String::new();
    if kind == "W" {
        write_case(&words, &mut out);
    } else {
        let files: Vec<Vec<u8>> = words.iter().map(|w| unhex(w)).collect();
        let files: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
        read_case(&files, &mut out);
    }
    out.push_str("end\n");
    out
}

/// For WebAssembly, where said.mjs drives these two: a buffer for a line, and the answer to it as
/// its length and bytes.
#[unsafe(no_mangle)]
pub extern "C" fn line_room(length: usize) -> *mut u8 {
    Box::leak(vec![0_u8; length].into_boxed_slice()).as_mut_ptr()
}
#[unsafe(no_mangle)]
pub extern "C" fn line_answer(at: *mut u8, length: usize) -> *mut u8 {
    let line = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(at, length)) };
    let out = answer(std::str::from_utf8(&line).unwrap());
    let mut bytes = (out.len() as u32).to_le_bytes().to_vec();
    bytes.extend(out.as_bytes());
    Box::leak(bytes.into_boxed_slice()).as_mut_ptr()
}
#[unsafe(no_mangle)]
pub extern "C" fn answer_free(at: *mut u8, length: usize) {
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(at, length)) });
}

#[allow(dead_code)]
fn main() {
    let stdin = std::io::stdin().lock();
    let mut stdout = std::io::BufWriter::new(std::io::stdout().lock());
    for line in stdin.lines() {
        stdout.write_all(answer(&line.unwrap()).as_bytes()).unwrap();
    }
}

//! What untrusted piles cost, in time and heap against the bytes given, at two sizes each; and
//! votes of many shards whose wrong files are known.
use reed_solomon_core::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

struct Counting;
static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        PEAK.fetch_max(HELD.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        HELD.fetch_sub(l.size(), Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static A: Counting = Counting;

fn timed<T>(name: &str, work: impl FnOnce() -> T) -> T {
    let before = HELD.load(Relaxed);
    PEAK.store(before, Relaxed);
    let started = Instant::now();
    let out = work();
    println!(
        "    {name:<12} {:>9} us, heap {:>11} B",
        started.elapsed().as_micros(),
        PEAK.load(Relaxed) - before
    );
    out
}

fn case(name: &str, files: &[Vec<u8>]) {
    let given: usize = files.iter().map(Vec::len).sum();
    println!("{name}: {} files, {given} bytes", files.len());
    let views: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let pile = timed("Pile::new", || Pile::new(&views).unwrap());
    let read = pile.readings().iter().filter(|r| r.is_ok()).count();
    println!("    {read} read, {} sets", pile.sets().len());
    let Some(set) = pile.sets().first() else {
        return;
    };
    timed("stretches", || set.stretches().unwrap().count());
    let rebuild = timed("rebuild_work", || set.rebuild_work());
    let vote = timed("vote_work", || set.vote_work());
    let short = |answer: String| answer.chars().take(120).collect::<String>();
    println!(
        "    steps: rebuild {}, vote {}",
        short(format!("{rebuild:?}")),
        short(format!("{vote:?}"))
    );
    let limit = Some(1 << 28);
    let answer = timed("rebuild", || {
        set.rebuild(limit)
            .map(|r| (r.data.len(), r.digest, r.bare, r.steps))
    });
    println!("    {}", short(format!("{answer:?}")));
    let answer = timed("repair", || set.repair(0, limit).map(|r| r.len()));
    println!("    {}", short(format!("{answer:?}")));
    let answer = timed("vote", || {
        set.vote(limit)
            .map(|v| (v.outvoted().len(), v.undecided(), v.steps()))
    });
    println!("    {}", short(format!("{answer:?}")));
    timed("without", || set.without(&[0]).unwrap().coverage());
}

fn header(field: Field, k: usize, index: usize, data: u64, block: u32) -> Header {
    Header::new(
        SetFacts::new(field, b"x", k, data, block, None).unwrap(),
        index as u16,
    )
    .unwrap()
}

/// `blocks` one-symbol blocks of shard `index`, after its header and without an end.
fn front(h: &Header, blocks: u32, byte: u8) -> Vec<u8> {
    let width = h.set().code().field().symbol_bytes();
    let mut file = h.as_bytes().to_vec();
    for number in 0..blocks {
        let block = vec![byte; width];
        file.extend(&block);
        file.extend(h.block_checksum(number, &block).to_be_bytes());
    }
    file
}

struct Random(u64);
impl Random {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize
    }
}

fn main() {
    let wide = Field::Gf65536;
    if std::env::args().nth(1).is_some() {
        return votes(wide);
    }
    for scale in [1_usize, 2] {
        let n = 8000 * scale;
        // One file of many blocks beside many files of a header alone, or of one block.
        for reach in [0, 1] {
            let data = 2 * 10 * n as u64;
            let mut files = vec![front(&header(wide, 1, 0, data, 2), 10 * n as u32, 7)];
            files.extend((1..n).map(|i| front(&header(wide, 1, i, data, 2), reach, 7)));
            case(&format!("one long file, others of {reach} blocks"), &files);
        }
        // Every file another copy of one shard, all different in their one block.
        let one = header(wide, 1, 0, 2, 2);
        let copies: Vec<Vec<u8>> = (0..n)
            .map(|i| one.file(&(i as u16).to_be_bytes()).unwrap().to_vec())
            .collect();
        case("copies of one shard that all differ", &copies);
        // Files that end one block later each.
        let steps = 90 * (1 + scale);
        let stairs: Vec<Vec<u8>> = (0..steps)
            .map(|i| front(&header(wide, 2, i, 4 * steps as u64, 2), i as u32, 7))
            .collect();
        case("stairs", &stairs);
        // Sets that share an identifier.
        let sets: Vec<Vec<u8>> = (0..n)
            .map(|i| front(&header(wide, 1, 0, i as u64, 2), 0, 0))
            .collect();
        case("sets of one identifier", &sets);
        case("empty files", &vec![Vec::new(); n]);
        // All the shards of a set of no data, by headers alone.
        let k = 32768 * scale;
        let all: Vec<Vec<u8>> = (0..k)
            .map(|i| front(&header(wide, k, i, 0, 2), 0, 0))
            .collect();
        case("no data, k at the field's limit", &all);
    }
    // Facts of the largest sizes, by whole headers alone.
    for (k, data, block) in [
        (1, (1 << 61) - 1, 1 << 30),
        (65536, u64::MAX - (1 << 50), u32::MAX - 1),
        (65536, 1 << 49, 2),
        (1, 1 << 33, 2),
    ] {
        let Ok(facts) = SetFacts::new(wide, b"x", k, data, block, None) else {
            println!("k {k}, data {data}, block {block}: no such set");
            continue;
        };
        println!(
            "k {k}, blocks {}, file {}",
            facts.blocks(),
            facts.file_len()
        );
        case(
            "one header of huge facts",
            &[Header::new(facts, 0).unwrap().as_bytes().to_vec()],
        );
    }
}

/// Votes with known wrong files: every one is named and no other while 2w + u <= r.
fn votes(wide: Field) {
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let (mut votes, mut named, mut open, mut false_names, mut past) = (0, 0, 0, 0, 0);
    let started = Instant::now();
    for round in 0..600 {
        let field = [Field::Gf256, wide][round % 2];
        let width = field.symbol_bytes();
        let k = 1 + random.next() % [40, 60][round % 2];
        let spare = random.next() % 24;
        let symbols = 1 + random.next() % 40;
        let blocks = 1 + random.next() % 3;
        let data: Vec<u8> = (0..k * symbols * width * blocks)
            .map(|_| random.next() as u8)
            .collect();
        let facts = SetFacts::for_data(
            field,
            b"vote",
            k,
            &data,
            (symbols * width) as u32,
            DataDigest::None,
        )
        .unwrap();
        // Any distinct shard numbers, in any order.
        let mut indexes: Vec<u16> = Vec::new();
        while indexes.len() < k + spare {
            let index = (random.next() % field.order()) as u16;
            if !indexes.contains(&index) {
                indexes.push(index);
            }
        }
        let plain: Vec<Vec<u8>> = facts
            .files(&data, &indexes)
            .unwrap()
            .iter()
            .map(|f| f.to_vec())
            .collect();
        let forge = |random: &mut Random, at: usize, columns: usize| {
            let h = Header::new(facts, indexes[at]).unwrap();
            let mut shard: Vec<u8> = (0..blocks as u32)
                .flat_map(|n| {
                    let start = h.as_bytes().len() + n as usize * (symbols * width + 4);
                    plain[at][start..start + symbols * width].to_vec()
                })
                .collect();
            for block in 0..blocks {
                for _ in 0..columns {
                    let place = block * symbols * width + random.next() % (symbols * width);
                    shard[place] ^= 1 + (random.next() % 255) as u8;
                }
                // At least one symbol of every block differs.
                shard[block * symbols * width] = plain[at]
                    [h.as_bytes().len() + block * (symbols * width + 4)]
                    ^ (1 + (random.next() % 255) as u8);
            }
            h.file(&shard).unwrap().to_vec()
        };
        // `u` shards lose their right file to two wrong ones that differ: they leave the holders.
        let u = random.next() % (spare / 3 + 1);
        let r = spare - u;
        let past_bound = round % 10 == 9;
        let w = if past_bound {
            r / 2 + 1
        } else if r >= u {
            random.next() % ((r - u) / 2 + 1)
        } else {
            0
        };
        let (mut files, mut wrong) = (Vec::new(), Vec::new());
        for at in 0..k + spare {
            if at < u {
                let one = forge(&mut random, at, 3);
                let mut other = one.clone();
                while other == one || other == plain[at] {
                    other = forge(&mut random, at, 9);
                }
                files.extend([(one, true), (other, true)]);
            } else if at < u + w {
                files.push((forge(&mut random, at, 2), true));
            } else {
                files.push((plain[at].clone(), false));
            }
        }
        for at in (1..files.len()).rev() {
            files.swap(at, random.next() % (at + 1));
        }
        wrong.extend((0..files.len()).filter(|&at| files[at].1));
        let views: Vec<&[u8]> = files.iter().map(|(f, _)| f.as_slice()).collect();
        let pile = Pile::new(&views).unwrap();
        let set = &pile.sets()[0];
        let work = set.vote_work().unwrap();
        let vote = set.vote(Some(work)).unwrap();
        assert!(vote.steps() <= work);
        let mut found: Vec<usize> = vote.outvoted().iter().map(|o| o.position).collect();
        found.sort_unstable();
        votes += 1;
        false_names += found.iter().filter(|at| !wrong.contains(at)).count();
        if past_bound {
            past += 1;
            open += usize::from(vote.undecided() > 0);
        } else if 2 * w + u <= r {
            named += found.len();
            assert_eq!(found, wrong, "k {k} spare {spare} w {w} u {u}");
            assert_eq!(vote.undecided(), 0);
            if !wrong.is_empty() {
                let rest = set.without(&found).unwrap();
                assert_eq!(*rest.rebuild(None).unwrap().data, *data);
            }
        }
    }
    println!(
        "votes {votes}: {named} wrong files named, {false_names} right files named, {past} past the bound of which {open} left open, {} ms",
        started.elapsed().as_millis()
    );
}

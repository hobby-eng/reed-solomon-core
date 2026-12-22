//! Worst cases of small hostile piles: time, heap at its highest, steps, against the bytes given.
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

fn timed<T>(work: impl FnOnce() -> T) -> (T, u128, usize) {
    let before = HELD.load(Relaxed);
    PEAK.store(before, Relaxed);
    let started = Instant::now();
    let out = work();
    (
        out,
        started.elapsed().as_micros(),
        PEAK.load(Relaxed) - before,
    )
}
fn case(name: &str, files: &[Vec<u8>]) {
    let given: usize = files.iter().map(Vec::len).sum();
    let views: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let (pile, t, heap) = timed(|| Pile::new(&views).unwrap());
    let each = heap / files.len();
    println!(
        "{name}: {} files, {given} B, {} sets; pile {t} us, heap {heap} B = {each} B a file",
        files.len(),
        pile.sets().len()
    );
    let Some(set) = pile.sets().first() else {
        return;
    };
    let (n, t, _) = timed(|| set.stretches().unwrap().count());
    println!("  stretches {n} in {t} us");
    let (work, t, _) = timed(|| set.vote_work());
    println!("  vote_work {work:?} in {t} us");
    let ((vote, t, heap), work) = (timed(|| set.vote(None)), work.unwrap());
    let vote = vote.unwrap();
    assert!(vote.steps() <= work);
    println!(
        "  vote: named {} open {} steps {} in {t} us, {:.2} ns a step, heap {heap} B",
        vote.outvoted().len(),
        vote.undecided(),
        vote.steps(),
        t as f64 * 1000.0 / vote.steps().max(1) as f64
    );
    let (work, _, _) = timed(|| set.rebuild_work());
    let (out, t, heap) = timed(|| set.rebuild(None).map(|r| (r.data.len(), r.steps)));
    if let (Ok(work), Ok((_, steps))) = (&work, &out) {
        assert_eq!(work, steps);
        println!(
            "  rebuild steps {steps} in {t} us, {:.2} ns a step, heap {heap} B",
            t as f64 * 1000.0 / *steps as f64
        );
    } else {
        println!(
            "  rebuild {} in {t} us, heap {heap} B",
            format!("{out:?}").chars().take(100).collect::<String>()
        );
    }
    let (without, t, _) = timed(|| set.without(&[0]).unwrap().is_some_and(|_| true));
    println!("  without {without} in {t} us");
}
trait Kept {
    fn is_some_and(self, f: impl FnOnce(()) -> bool) -> bool;
}
impl Kept for FileSet<'_> {
    fn is_some_and(self, f: impl FnOnce(()) -> bool) -> bool {
        f(())
    }
}

fn head(field: Field, k: usize, index: usize, n: u64, block: u32) -> Header {
    Header::new(
        SetFacts::new(field, b"x", k, n, block, None).unwrap(),
        index as u16,
    )
    .unwrap()
}
/// The header and the blocks that `made` gives, in order; `None` leaves a block damaged.
fn body(h: &Header, blocks: u32, made: impl Fn(u32) -> Option<Vec<u8>>) -> Vec<u8> {
    let size = h.set().block_len() as usize;
    let mut out = h.as_bytes().to_vec();
    for n in 0..blocks {
        match made(n) {
            Some(bytes) => {
                out.extend(&bytes);
                out.extend(h.block_checksum(n, &bytes).to_be_bytes());
            }
            None => out.extend(vec![0xEE; size + 4]),
        }
    }
    out
}
fn main() {
    let (g8, g16) = (Field::Gf256, Field::Gf65536);
    let huge = 1_u64 << 33;
    for n in [10_000_usize, 40_000] {
        case(
            "headers only, one set, 2^32 blocks stated",
            &(0..n)
                .map(|i| head(g16, 1, i, huge, 2).as_bytes().to_vec())
                .collect::<Vec<_>>(),
        );
        case(
            "headers only, copies of one shard",
            &(0..n)
                .map(|_| head(g16, 1, 0, huge, 2).as_bytes().to_vec())
                .collect::<Vec<_>>(),
        );
        case(
            "headers only, each its own set",
            &(0..n)
                .map(|i| head(g16, 1, 0, i as u64, 2).as_bytes().to_vec())
                .collect::<Vec<_>>(),
        );
    }
    // copies that hold nothing beside two that dispute every block
    for scale in [1_usize, 2, 4] {
        let (blocks, extra) = (10_000 * scale as u32, 500 * scale);
        let h = head(g8, 1, 0, huge, 2);
        let mut files: Vec<_> = (0..2_u8)
            .map(|v| body(&h, blocks, |_| Some(vec![v; 2])))
            .collect();
        files.extend((0..extra).map(|_| h.as_bytes().to_vec()));
        files.push(body(&head(g8, 1, 1, huge, 2), blocks, |_| Some(vec![0; 2])));
        case("two disputing copies beside empty ones", &files);
    }
    // copies that all differ in every block
    for scale in [1_usize, 2] {
        let h = head(g16, 1, 0, huge, 2);
        let mut files: Vec<_> = (0..200 * scale)
            .map(|v| body(&h, 1000, |_| Some((v as u16).to_be_bytes().to_vec())))
            .collect();
        files.push(body(&head(g16, 1, 1, huge, 2), 1000, |_| Some(vec![0; 2])));
        case("copies that all differ, 1000 blocks", &files);
    }
    // holders alternate between two numbers at every block, one symbol a block, all zeros but one
    for scale in [1_u32, 2] {
        let blocks = 4000 * scale;
        let files: Vec<_> = (0..60)
            .map(|i| {
                let h = head(g8, 2, i, 2 * u64::from(blocks), 1);
                body(&h, blocks, |n| {
                    (i != 59 || n % 2 == 0).then(|| vec![u8::from(i == 7)])
                })
            })
            .collect();
        case("holders alternate, 60 shards", &files);
    }
    // k large, the basis changes with every block, a wrong word that the search cannot settle
    for (k, more) in [(128_usize, 127_usize), (250, 5), (1, 254)] {
        let files: Vec<_> = (0..k + more)
            .map(|i| {
                let h = head(g8, k, i, 400 * k as u64, 1);
                body(&h, 400, |n| {
                    (n as usize % (k + more) != i).then(|| vec![((i * 7 + n as usize) % 251) as u8])
                })
            })
            .collect();
        case(
            &format!("k {k} of {}, random blocks of one byte", k + more),
            &files,
        );
        let zero: Vec<_> = (0..k + more)
            .map(|i| {
                let h = head(g8, k, i, 400 * k as u64, 1);
                body(&h, 400, |n| (n as usize % (k + more) != i).then(|| vec![0]))
            })
            .collect();
        case(
            &format!("k {k} of {}, zeros, basis changes", k + more),
            &zero,
        );
    }
    // long blocks with random bytes: syndromes, then one search that fails
    let mut seed = 1_u32;
    let mut noise = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (seed >> 24) as u8
            })
            .collect()
    };
    let files: Vec<_> = (0..64)
        .map(|i| {
            let h = head(g16, 8, i, 8 * 65536, 65536);
            let b = noise(65536);
            body(&h, 1, |_| Some(b.clone()))
        })
        .collect();
    case("64 random shards of 64 KiB, k 8", &files);
    // the most searches: t shards wrong, each first seen in a later column
    let (k, m, t) = (4_usize, 64_usize, 30_usize);
    let files: Vec<_> = (0..m)
        .map(|i| {
            let h = head(g8, k, i, (k * 4096) as u64, 4096);
            body(&h, 1, |_| {
                Some((0..4096).map(|c| u8::from(i < t && c >= i * 100)).collect())
            })
        })
        .collect();
    case("a new wrong shard after each 100 columns", &files);
}

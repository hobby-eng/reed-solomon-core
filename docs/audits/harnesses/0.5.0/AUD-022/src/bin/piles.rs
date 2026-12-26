//! The hostile piles of the library with the heap and the time of each.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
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
fn main() {
    let a: Vec<u64> = std::env::args()
        .skip(1)
        .map(|x| x.parse().unwrap())
        .collect();
    let (mut r, mut t, mut h) = (
        aud022::piles::Rnd(a[1]),
        aud022::piles::Tally::new(),
        0xcbf2_9ce4_8422_2325,
    );
    let (mut slowest, mut most) = (0, 0);
    for _ in 0..a[0] {
        let held = HELD.load(Relaxed);
        PEAK.store(held, Relaxed);
        let start = std::time::Instant::now();
        aud022::piles::round(&mut r, &mut t, &mut h);
        slowest = slowest.max(start.elapsed().as_micros());
        most = most.max(PEAK.load(Relaxed) - held);
    }
    println!(
        "piles {}, hash {h:016x}, slowest {slowest} us, most heap {most} B",
        a[0]
    );
    for (name, n) in t {
        println!("  {name}: {n}")
    }
}

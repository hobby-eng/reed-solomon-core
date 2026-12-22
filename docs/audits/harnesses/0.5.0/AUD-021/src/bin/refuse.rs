//! Every allocation refused in turn, in the calls that write into the caller's memory: an error
//! leaves the outputs as they were or all zeros, and nothing panics.
use reed_solomon_core::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
struct Refusing;
static LEFT: AtomicUsize = AtomicUsize::new(usize::MAX);
unsafe impl GlobalAlloc for Refusing {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let left = LEFT.load(Relaxed);
        if left != usize::MAX {
            if left == 0 {
                return std::ptr::null_mut();
            }
            LEFT.store(left - 1, Relaxed);
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static A: Refusing = Refusing;

/// Runs `call` with 0, 1, … allocations allowed until it succeeds; `outs` is what it writes to.
fn each<E: std::fmt::Debug + PartialEq>(
    name: &str,
    memory: E,
    sizes: &[usize],
    mut call: impl FnMut(&mut [&mut [u8]]) -> Result<(), E>,
) {
    let (mut kept, mut zeroed) = (0, 0);
    for allowed in 0..100_000 {
        let mut room: Vec<Vec<u8>> = sizes.iter().map(|&n| vec![0xA5; n]).collect();
        let mut outs: Vec<&mut [u8]> = room.iter_mut().map(Vec::as_mut_slice).collect();
        LEFT.store(allowed, Relaxed);
        let answer = call(&mut outs);
        LEFT.store(usize::MAX, Relaxed);
        match answer {
            Ok(()) => {
                println!(
                    "{name}: {allowed} allocations; refused: outputs kept {kept}, zeroed {zeroed}"
                );
                return;
            }
            Err(e) => {
                assert_eq!(e, memory, "{name} at {allowed}");
                if room.iter().flatten().all(|&b| b == 0xA5) {
                    kept += 1
                } else if room.iter().flatten().all(|&b| b == 0) {
                    zeroed += 1
                } else {
                    panic!("{name} at {allowed}: outputs half written")
                }
            }
        }
    }
    panic!("{name} never ends");
}
fn main() {
    if std::env::args().nth(1).is_some() {
        let _ = Code::new(Field::Gf256, 1)
            .unwrap()
            .encode(&[&[1_u8]], &[1])
            .unwrap();
    }
    let data: Vec<u8> = (0..107).map(|i| (i * 31) as u8).collect();
    for (field, digest) in [
        (Field::Gf256, DataDigest::Sha256),
        (Field::Gf65536, DataDigest::None),
    ] {
        let facts = SetFacts::for_data(field, b"id", 3, &data, 8, digest).unwrap();
        let len = facts.file_len() as usize;
        each("files_into", FileError::Memory, &[len; 4], |outs| {
            facts.files_into(&data, &[0, 2, 5, 9], outs)
        });
        let files = facts.files(&data, &[1, 2, 4, 6, 7]).unwrap();
        let views: Vec<&[u8]> = files.iter().map(|f| f.as_slice()).collect();
        let pile = Pile::new(&views).unwrap();
        let set = &pile.sets()[0];
        each("rebuild_into", SetError::Memory, &[data.len()], |outs| {
            set.rebuild_into(outs[0], None).map(|_| ())
        });
        each("repairs_into", SetError::Memory, &[len; 3], |outs| {
            set.repairs_into(&[0, 5, 0], outs, None).map(|_| ())
        });
        // a basis that changes from block to block, and disputes
        let mut other = data.clone();
        other[40] ^= 1;
        other[3] ^= 9;
        let free = SetFacts::new(field, b"id", 3, 107, 8, None).unwrap();
        let mut mixed: Vec<Vec<u8>> = free
            .files(&data, &[0, 1, 2, 4, 6, 7, 8])
            .unwrap()
            .iter()
            .map(|f| f.to_vec())
            .collect();
        for i in 0..4 {
            let at = free.file_len() as usize / 2 - 20 + 12 * i;
            mixed[i][at] ^= 1;
        }
        mixed.push(free.files(&other, &[1]).unwrap()[0].to_vec());
        mixed.push(free.files(&other, &[7]).unwrap()[0].to_vec());
        let views: Vec<&[u8]> = mixed.iter().map(Vec::as_slice).collect();
        each("Pile::new", FileError::Memory, &[], |_| {
            Pile::new(&views).map(|_| ())
        });
        let pile = Pile::new(&views).unwrap();
        let set = &pile.sets()[0];
        each("rebuild_into, changing", SetError::Memory, &[107], |outs| {
            set.rebuild_into(outs[0], None).map(|_| ())
        });
        each("vote_work", SetError::Memory, &[], |_| {
            set.vote_work().map(|_| ())
        });
        each("vote", SetError::Memory, &[], |_| {
            set.vote(None).map(|_| ())
        });
        each("without", FileError::Memory, &[], |_| {
            set.without(&[7, 8]).map(|_| ())
        });
        each("stretches", FileError::Memory, &[], |_| {
            set.stretches().map(|_| ())
        });
    }
    late();
}
/// A refusal at each block: spares that do not fit, padding, a digest that differs.
fn late() {
    let mut count = [0; 2];
    for bad in 0..12_u32 {
        for kind in 0..3 {
            let data = vec![3_u8; 90];
            let stated = if kind == 2 { Some([7; 32]) } else { None };
            let facts = SetFacts::new(Field::Gf256, b"id", 2, 90, 4, stated).unwrap();
            let shard = |i: usize| -> Vec<u8> {
                let mut p = data.clone();
                p.resize(90, 0);
                let _ = i;
                p[..45].to_vec()
            };
            let mut files: Vec<Vec<u8>> = (0..3)
                .map(|i| {
                    let mut s = shard(i);
                    if kind == 0 && i == 2 {
                        s[(bad * 4) as usize] ^= 1;
                    }
                    Header::new(facts, i as u16)
                        .unwrap()
                        .file(&s)
                        .unwrap()
                        .to_vec()
                })
                .collect();
            if kind == 1 {
                let facts =
                    SetFacts::new(Field::Gf256, b"id", 2, 80 + u64::from(bad % 10), 4, None)
                        .unwrap();
                let s = vec![3_u8; facts.shard_len() as usize];
                files = (0..3)
                    .map(|i| Header::new(facts, i).unwrap().file(&s).unwrap().to_vec())
                    .collect();
            }
            let views: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
            let pile = Pile::new(&views).unwrap();
            let set = &pile.sets()[0];
            let mut out = vec![0xA5; set.facts().data_len() as usize];
            let answer = set.rebuild_into(&mut out, None);
            match (&answer, kind) {
                (Err(SetError::Inconsistent { block, .. }), 0) => {
                    assert_eq!(*block, u64::from(bad))
                }
                (Err(SetError::Padding), 1) => {}
                (Err(SetError::Digest { .. }), 2) => {}
                (Ok(_), 1) => {
                    assert!(set.facts().data_len() % 2 == 0);
                    continue;
                }
                _ => panic!("{kind} {bad} {answer:?}"),
            }
            let zero = out.iter().all(|&b| b == 0);
            assert!(
                zero || kind == 0 && bad == 0 && out.iter().all(|&b| b == 0xA5),
                "{kind} {bad}"
            );
            count[usize::from(zero)] += 1;
        }
    }
    println!(
        "late refusals: outputs kept {}, zeroed {}",
        count[0], count[1]
    );
}

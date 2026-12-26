//! Strict and ordinary calls under a real limit of the address space (RLIMIT_AS), in a child for each
//! limit: how often a call ends the process instead of answering an error. Exit code 1: a strict
//! call did.
use reed_solomon_core::{protect::Secret, *};
use std::process::Command;
fn held(bytes: &[u8]) -> Secret {
    let mut s = Secret::zeroed(bytes.len());
    s.as_mut_bytes().copy_from_slice(bytes);
    s
}
fn used() -> u64 {
    std::fs::read_to_string("/proc/self/statm")
        .unwrap()
        .split(' ')
        .next()
        .unwrap()
        .parse::<u64>()
        .unwrap()
        * 4096
}
fn limit(at: u64) {
    let l = libc::rlimit {
        rlim_cur: at,
        rlim_max: libc::RLIM_INFINITY,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &l) }, 0);
}
fn unlimited() {
    let l = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    unsafe { libc::setrlimit(libc::RLIMIT_AS, &l) };
}
/// Fills the free room of the allocator, so that the next block has to come from the system.
fn fill() -> usize {
    let mut n = 0;
    for size in [4096usize, 512, 64, 24] {
        loop {
            let p = std::hint::black_box(unsafe { libc::malloc(std::hint::black_box(size)) });
            if p.is_null() {
                break;
            }
            n += 1;
        }
    }
    n
}
fn main() {
    let mut bad = 0;
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 {
        let (op, more, full) = (a[1].as_str(), a[2].parse::<u64>().unwrap(), a[3] == "1");
        let facts = strict::SetFacts::new(Field::Gf256, &[1], 2, 8, 4, None).unwrap();
        let file = facts.header(0).unwrap().file(&held(&[1, 2, 3, 4])).unwrap();
        let code = strict::Code::new(Field::Gf256, 2).unwrap();
        let (x, y) = (held(&[1; 6]), held(&[2; 6]));
        let plain = Code::new(Field::Gf256, 2).unwrap();
        // Full: the heap has no room at all, and then the system gives `more` bytes again.
        let base = used();
        // Filling grows the heap by what the limit leaves, nothing here.
        limit(if full { base } else { base + more });
        if full {
            fill();
            limit(base + more);
        }
        let ok = match op {
            "strict-read" => strict::read(&file)
                .map(|_| ())
                .map_err(|e| matches!(e, FileError::Memory)),
            "strict-encode" => code
                .encode(&[&x, &y], &[2])
                .map(|_| ())
                .map_err(|e| matches!(e, CodeError::Memory)),
            _ => plain
                .encode(&[&[1; 6], &[2; 6]], &[2])
                .map(|_| ())
                .map_err(|e| matches!(e, CodeError::Memory)),
        };
        unlimited();
        std::process::exit(match ok {
            Ok(()) => 0,
            Err(true) => 3,
            Err(false) => 4,
        });
    }
    for op in ["strict-read", "strict-encode", "encode"] {
        for full in ["1", "0"] {
            let (mut done, mut memory, mut other, mut ended, mut first, mut says) =
                (0, 0, 0, 0, vec![], String::new());
            for pages in (0..400u64).step_by(2) {
                let out = Command::new(&a[0])
                    .args([op, &(pages * 4096).to_string(), full])
                    .output()
                    .unwrap();
                match out.status.code() {
                    Some(0) => done += 1,
                    Some(3) => memory += 1,
                    Some(4) => other += 1,
                    _ => {
                        ended += 1;
                        first.push(pages);
                        if says.is_empty() {
                            says = String::from_utf8_lossy(&out.stderr)
                                .trim()
                                .replace('\n', " / ");
                        }
                    }
                }
            }
            if op.starts_with("strict") {
                bad += ended;
            }
            println!(
                "{op}, heap filled first {full}: 200 limits: {done} done, {memory} Memory, {other} other errors, {ended} ended the process {:?} {says}",
                (first.first(), first.last())
            );
        }
    }
    std::process::exit(i32::from(bad > 0));
}

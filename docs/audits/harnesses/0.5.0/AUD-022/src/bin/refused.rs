//! Finding API001: calls whose allocations the heap refuses from the n-th on, a child for each n.
//! Exit code 1: a call ended its process.
#![allow(unsafe_code)]
use reed_solomon_core::protect::Secret;
use reed_solomon_core::{strict, *};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
struct A;
static FROM: AtomicU64 = AtomicU64::new(0); // 0: unarmed
static MADE: AtomicU64 = AtomicU64::new(0);
fn refuse() -> bool {
    let from = FROM.load(Relaxed);
    if from == 0 {
        return false;
    }
    MADE.fetch_add(1, Relaxed) + 1 >= from
}
unsafe impl GlobalAlloc for A {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if refuse() {
            std::ptr::null_mut()
        } else {
            unsafe { System.alloc(l) }
        }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        if refuse() {
            std::ptr::null_mut()
        } else {
            unsafe { System.alloc_zeroed(l) }
        }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if refuse() {
            std::ptr::null_mut()
        } else {
            unsafe { System.realloc(p, l, n) }
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static ALLOC: A = A;

type Op = (&'static str, fn(&dyn Fn()) -> &'static str);
fn said<T, E: std::fmt::Debug>(r: &Result<T, E>) -> &'static str {
    FROM.store(0, Relaxed);
    match r {
        Ok(_) => "Ok",
        Err(e) => {
            let t = format!("{e:?}");
            Box::leak(t.into_boxed_str())
        }
    }
}
fn secret(bytes: &[u8]) -> Secret {
    let mut s = Secret::zeroed(bytes.len());
    s.as_mut_bytes().copy_from_slice(bytes);
    s
}

const OPS: &[Op] = &[
    ("first buffer: Code::encode", |arm| {
        let code = Code::new(Field::Gf256, 2).unwrap();
        arm();
        let r = code.encode(&[&[1; 6], &[2; 6]], &[2]);
        said(&r)
    }),
    ("first buffer, not at start: Header::file", |arm| {
        let facts = SetFacts::new(Field::Gf256, &[1], 2, 8, 4, None).unwrap();
        let header = Header::new(facts, 0).unwrap();
        arm();
        let r = header.file(&[1, 2, 3, 4]);
        said(&r)
    }),
    ("clearing alone: Sources::build", |arm| {
        let code = Code::new(Field::Gf256, 2).unwrap();
        let mut w = [0; 2];
        let s = code.sources(&[0, 1], &mut w).unwrap();
        let mut out = [0; 6];
        arm();
        let r = s.build(2, &[&[1; 6], &[2; 6]], &mut out);
        said(&r)
    }),
    ("clear_stack_once", |arm| {
        arm();
        clear_stack_once(|| ());
        said::<(), ()>(&Ok(()))
    }),
    ("Sharing::share + secret", |arm| {
        let s = Sharing::new(Field::Gf256, 2, ShareCheck::Digest).unwrap();
        arm();
        let r = s
            .share(&[5; 16], |r| r.fill(9), &[1, 2, 3])
            .and_then(|v| s.secret(&[(1, &v[0]), (3, &v[2])]));
        said(&r)
    }),
    ("strict Code::encode", |arm| {
        let code = strict::Code::new(Field::Gf256, 2).unwrap();
        let (a, b) = (secret(&[1; 6]), secret(&[2; 6]));
        arm();
        let r = code.encode(&[&a, &b], &[2]);
        said(&r)
    }),
    ("strict Sources::build", |arm| {
        let code = strict::Code::new(Field::Gf256, 2).unwrap();
        let (a, b) = (secret(&[1; 6]), secret(&[2; 6]));
        let mut out = secret(&[0; 6]);
        let mut w = [0; 2];
        let s = code.sources(&[0, 1], &mut w).unwrap();
        arm();
        let r = s.build(2, &[&a, &b], &mut out);
        said(&r)
    }),
    ("strict Code::correct", |arm| {
        let code = strict::Code::new(Field::Gf256, 2).unwrap();
        let (mut a, mut b, mut c, mut d) = (
            secret(&[1; 6]),
            secret(&[1; 6]),
            secret(&[1; 6]),
            secret(&[2; 6]),
        );
        arm();
        let r = code.correct(&mut [(0, &mut a), (1, &mut b), (2, &mut c), (3, &mut d)]);
        said(&r)
    }),
    ("strict Code::plan", |arm| {
        let code = strict::Code::new(Field::Gf256, 2).unwrap();
        let (a, b, c, d) = (
            secret(&[1; 6]),
            secret(&[1; 6]),
            secret(&[1; 6]),
            secret(&[2; 6]),
        );
        arm();
        let r = code.plan(&[(0, &a), (1, &b), (2, &c), (3, &d)], &[]);
        said(&r)
    }),
    ("strict Sharing::share", |arm| {
        let s = strict::Sharing::new(Field::Gf256, 2, ShareCheck::Digest).unwrap();
        let k = secret(&[5; 16]);
        arm();
        let r = s.share(&k, |r| r.fill(9), &[1, 2, 3]);
        said(&r)
    }),
    ("strict Sharing::secret", |arm| {
        let s = strict::Sharing::new(Field::Gf256, 2, ShareCheck::Digest).unwrap();
        let k = secret(&[5; 16]);
        let v = s.share(&k, |r| r.fill(9), &[1, 2, 3]).unwrap();
        arm();
        let r = s.secret(&[(1, &v[0]), (3, &v[2])]);
        said(&r)
    }),
    ("strict SetFacts::files", |arm| {
        let data = secret(&[3; 32]);
        let f = strict::SetFacts::for_data(Field::Gf256, &[1], 2, &data, 8, DataDigest::Sha256)
            .unwrap();
        arm();
        let r = f.files(&data, &[0, 1, 2]);
        said(&r)
    }),
    ("strict Header::file_into", |arm| {
        let f = strict::SetFacts::new(Field::Gf256, &[1], 2, 8, 4, None).unwrap();
        let h = f.header(0).unwrap();
        let d = secret(&[1, 2, 3, 4]);
        let mut o = secret(&vec![0; f.file_len() as usize]);
        arm();
        let r = h.file_into(&d, &mut o);
        said(&r)
    }),
    ("strict read", |arm| {
        let f = strict::SetFacts::new(Field::Gf256, &[1], 2, 8, 4, None).unwrap();
        let file = f.header(0).unwrap().file(&secret(&[1, 2, 3, 4])).unwrap();
        arm();
        let r = strict::read(&file);
        said(&r)
    }),
    ("strict FileSet::rebuild", |arm| {
        let data = secret(&[3; 32]);
        let f = strict::SetFacts::for_data(Field::Gf256, &[1], 2, &data, 8, DataDigest::Sha256)
            .unwrap();
        let v = f.files(&data, &[0, 1, 2]).unwrap();
        let pile = strict::Pile::new(&[&v[0], &v[1], &v[2]]).unwrap();
        arm();
        let r = pile.sets()[0].rebuild(None);
        said(&r)
    }),
    ("strict values", |arm| {
        let code = strict::Code::new(Field::Gf256, 2).unwrap();
        let (a, b, c, d) = (
            secret(&[1; 6]),
            secret(&[1; 6]),
            secret(&[1; 6]),
            secret(&[2; 6]),
        );
        let Plan::Changes(changes) = code
            .plan(&[(0, &a), (1, &b), (2, &c), (3, &d)], &[])
            .unwrap()
        else {
            panic!()
        };
        arm();
        let r = strict::values(&changes, 0, |_, _| ());
        said(&r)
    }),
];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 {
        let (op, from) = (
            args[1].parse::<usize>().unwrap(),
            args[2].parse::<u64>().unwrap(),
        );
        let arm = || {
            MADE.store(0, Relaxed);
            FROM.store(from, Relaxed);
        };
        let answer = OPS[op].1(&arm);
        FROM.store(0, Relaxed);
        println!("{answer} made={}", MADE.load(Relaxed));
        return;
    }
    let mut ended = 0;
    for (at, (name, _)) in OPS.iter().enumerate() {
        let child = |from: u64| {
            std::process::Command::new(&args[0])
                .args([at.to_string(), from.to_string()])
                .output()
                .unwrap()
        };
        let count = child(u64::MAX);
        let text = String::from_utf8_lossy(&count.stdout).into_owned();
        let allocations: u64 = text
            .trim()
            .rsplit('=')
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        let mut line = Vec::new();
        for n in 1..=allocations.max(1) {
            let out = child(n);
            line.push(if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout).into_owned();
                text.split(" made").next().unwrap_or("").to_string()
            } else {
                ended += 1;
                "ABORT".into()
            });
        }
        println!(
            "{name}: {allocations} allocations, from the n-th on: {}",
            line.join(", ")
        );
    }
    println!("{ended} ended the process");
    std::process::exit(i32::from(ended > 0));
}

//! Bitwise arithmetic of its own and answers by brute force, against the crate's calls.
#![allow(
    clippy::needless_range_loop,
    reason = "a number of a shard or a symbol indexes several lists at once"
)]
use reed_solomon_core::*;
use std::collections::BTreeMap;

pub type Probe = fn(u64) -> String;
pub const ALL: &[(&str, Probe)] = &[
    ("points", points),
    ("decode", decode),
    ("cyclic", cyclic),
    ("degrees", degrees),
    ("secrecy", secrecy),
    ("report", report),
    ("groups", groups),
    ("edges", edges),
    ("large", large),
];

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    /// `count` different numbers of `from..to`, in random order.
    fn distinct(&mut self, from: usize, to: usize, count: usize) -> Vec<u16> {
        let mut out: Vec<u16> = Vec::new();
        while out.len() < count {
            let one = (from + self.below(to - from)) as u16;
            if !out.contains(&one) {
                out.push(one);
            }
        }
        out
    }
}

// ---- arithmetic of its own, by shifts ----
fn clmod(a: u32, b: u32, poly: u32, degree: u32) -> u32 {
    let mut r: u64 = 0;
    for i in 0..17 {
        if b >> i & 1 == 1 {
            r ^= u64::from(a) << i;
        }
    }
    for i in (degree..40).rev() {
        if r >> i & 1 == 1 {
            r ^= u64::from(poly) << (i - degree);
        }
    }
    r as u32
}
fn mul(f: Field, a: u16, b: u16) -> u16 {
    let (a, b) = (u32::from(a), u32::from(b));
    (match f {
        Field::Gf256 => clmod(a, b, 0x11D, 8),
        Field::Gf2048 => clmod(a, b, 0x805, 11),
        Field::Binary(x) => clmod(a, b, x.polynomial(), u32::from(x.degree())),
        Field::Gf65536 => {
            let m = |a, b| clmod(a, b, 0x11D, 8);
            let (h, l, i, k) = (a >> 8, a & 255, b >> 8, b & 255);
            let top = m(h, i);
            (m(h, k) ^ m(l, i) ^ m(2, top)) << 8 | (m(l, k) ^ m(128, top))
        }
    }) as u16
}
fn pow(f: Field, a: u16, mut n: u64) -> u16 {
    let (mut r, mut s) = (1, a);
    while n > 0 {
        if n & 1 == 1 {
            r = mul(f, r, s);
        }
        s = mul(f, s, s);
        n >>= 1;
    }
    r
}
fn horner(f: Field, coefficients: &[u16], at: u16) -> u16 {
    coefficients.iter().rev().fold(0, |v, &c| mul(f, v, at) ^ c)
}
fn put(f: Field, symbols: &[u16]) -> Vec<u8> {
    symbols
        .iter()
        .flat_map(|s| s.to_be_bytes()[2 - f.symbol_bytes()..].to_vec())
        .collect()
}
fn take(f: Field, bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks(f.symbol_bytes())
        .map(|c| c.iter().fold(0, |v, &b| v << 8 | u16::from(b)))
        .collect()
}
fn irreducible_by_force(poly: u32, degree: u32) -> bool {
    if poly >> degree != 1 {
        return false;
    }
    // No product of two lower polynomials: remainders by every one of degree 1..=degree/2.
    (2u32..1 << (degree / 2 + 1)).all(|d| {
        let dd = 31 - d.leading_zeros();
        let mut r = poly;
        while r != 0 && 31 - r.leading_zeros() >= dd {
            r ^= d << (31 - r.leading_zeros() - dd);
        }
        r != 0
    })
}
/// Every named field, every degree with its own polynomial, and two other polynomials of each.
fn fields(rng: &mut Rng) -> Vec<Field> {
    let mut all = vec![Field::Gf256, Field::Gf65536, Field::Gf2048];
    for degree in 2..=16u8 {
        all.push(Field::binary(degree, None).unwrap());
        for _ in 0..2 {
            let at = loop {
                let p = 1 << degree | rng.below(1 << degree) as u32;
                if irreducible_by_force(p, u32::from(degree)) {
                    break p;
                }
            };
            all.push(Field::binary(degree, Some(at)).unwrap());
        }
    }
    all.push(Field::binary(8, Some(0x11B)).unwrap());
    all.push(Field::binary(4, Some(0x1F)).unwrap());
    all
}
fn views(v: &[Vec<u8>]) -> Vec<&[u8]> {
    v.iter().map(Vec::as_slice).collect()
}
fn pairs<'a>(x: &[u16], v: &'a [Vec<u8>]) -> Vec<(u16, &'a [u8])> {
    x.iter().copied().zip(v.iter().map(Vec::as_slice)).collect()
}

/// Shards are the values of a polynomial at their numbers: every call that makes them, against
/// Horner's rule over the arithmetic above, points 0 and the largest among them, any lengths.
pub fn points(seed: u64) -> String {
    let mut rng = Rng(seed);
    // The test of polynomials, against trial division of its own, for every polynomial.
    let mut tried = 0u64;
    for degree in 0..=18u32 {
        for p in
            (0..1u32 << (degree.min(12) + 1)).chain((0..200).map(|_| rng.next() as u32 & 0x3FFFF))
        {
            let expected = (2..=16).contains(&degree) && irreducible_by_force(p, degree);
            assert_eq!(
                Field::binary(degree as u8, Some(p)).is_ok(),
                expected,
                "{degree} {p:#x}"
            );
            tried += 1;
        }
    }
    let mut compared = 0u64;
    for f in fields(&mut rng) {
        let q = f.order();
        for round in 0..60 {
            let k = 1 + rng.below(8.min(q));
            let symbols = if round == 0 { 0 } else { 1 + rng.below(70) };
            let polys: Vec<Vec<u16>> = (0..symbols)
                .map(|_| (0..k).map(|_| rng.below(q) as u16).collect())
                .collect();
            let shard = |x: u16| {
                put(
                    f,
                    &polys.iter().map(|p| horner(f, p, x)).collect::<Vec<_>>(),
                )
            };
            let mut from = rng.distinct(0, q, k);
            if round % 3 == 0 && !from.contains(&0) {
                from[0] = 0;
            }
            if round % 3 == 1 && !from.contains(&((q - 1) as u16)) {
                from[k - 1] = (q - 1) as u16;
            }
            let given: Vec<Vec<u8>> = from.iter().map(|&x| shard(x)).collect();
            let mut targets: Vec<u16> = (0..5).map(|_| rng.below(q) as u16).collect();
            targets.extend([0, (q - 1) as u16, from[0]]);
            let code = Code::new(f, k).unwrap();
            let made = code.rebuild(&pairs(&from, &given), &targets).unwrap();
            let mut weights = vec![0; k + rng.below(3)];
            let sources = code.sources(&from, &mut weights).unwrap();
            for (x, got) in targets.iter().zip(&made) {
                let want = shard(*x);
                assert_eq!(got.as_slice(), want, "{f:?} k {k} {from:?} -> {x}");
                let mut out = vec![0xEE; want.len()];
                sources.build(*x, &views(&given), &mut out).unwrap();
                assert_eq!(out, want);
                assert!(sources.agrees(*x, &views(&given), &want).unwrap());
                if !want.is_empty() {
                    let at = rng.below(symbols);
                    let mut other = take(f, &want);
                    other[at] ^= 1 + rng.below(q - 1) as u16;
                    let other = put(f, &other);
                    assert!(!sources.agrees(*x, &views(&given), &other).unwrap());
                    let mut room = vec![0; COMPARED + rng.below(9)];
                    assert!(
                        !sources
                            .agrees_in(*x, &views(&given), &other, &mut room)
                            .unwrap()
                    );
                }
                compared += symbols as u64;
            }
            let data: Vec<Vec<u8>> = (0..k).map(|x| shard(x as u16)).collect();
            for (x, got) in targets
                .iter()
                .zip(code.encode(&views(&data), &targets).unwrap())
            {
                assert_eq!(got.as_slice(), shard(*x));
            }
        }
    }
    format!("{tried} polynomials, {compared} symbols made")
}

/// The changes of a plan or a correction found by looking at every word of the code.
/// `None`: no word within the bound. Panics when two are, which the bound excludes.
fn nearest(words: &[Vec<u16>], read: &[u16], marked: &[bool], spare: usize) -> Option<usize> {
    let s = marked.iter().filter(|&&m| m).count();
    let mut found = None;
    for (i, word) in words.iter().enumerate() {
        let e = (0..read.len())
            .filter(|&j| !marked[j] && word[j] != read[j])
            .count();
        if 2 * e + s <= spare {
            assert!(found.replace(i).is_none(), "two words within the bound");
        }
    }
    found
}

/// One batch of columns: `plan` and `correct` against the brute-force answers.
#[allow(clippy::too_many_arguments)]
fn batch(
    f: Field,
    x: &[u16],
    k: usize,
    words: &[Vec<u16>],
    columns: &[(Vec<u16>, Vec<bool>)],
    order: &mut Rng,
) -> u64 {
    let (m, code) = (x.len(), Code::new(f, k).unwrap());
    let shards = |of: &dyn Fn(usize, usize) -> u16| -> Vec<Vec<u8>> {
        (0..m)
            .map(|j| put(f, &(0..columns.len()).map(|c| of(c, j)).collect::<Vec<_>>()))
            .collect()
    };
    let read = shards(&|c, j| columns[c].0[j]);
    let mut marks: Vec<Mark> = Vec::new();
    for (c, (_, marked)) in columns.iter().enumerate() {
        marks.extend(
            (0..m)
                .filter(|&j| marked[j])
                .map(|shard| Mark { shard, symbol: c }),
        );
    }
    for i in (1..marks.len()).rev() {
        marks.swap(i, order.below(i + 1));
    }
    if let Some(&first) = marks.first() {
        marks.push(first);
    }
    let answers: Vec<Option<usize>> = columns
        .iter()
        .map(|(r, marked)| nearest(words, r, marked, m - k))
        .collect();
    let bad = answers.iter().filter(|a| a.is_none()).count();
    let plan = code.plan(&pairs(x, &read), &marks).unwrap();
    if m == k {
        if marks.is_empty() {
            assert_eq!(plan, Plan::Unchecked);
        } else {
            let hit = columns.iter().filter(|c| c.1.contains(&true)).count();
            assert_eq!(plan, Plan::Unresolved { columns: hit });
        }
    } else if bad > 0 {
        assert_eq!(plan, Plan::Unresolved { columns: bad }, "{f:?} {x:?} k {k}");
    } else {
        let want = shards(&|c, j| words[answers[c].unwrap()][j]);
        match plan {
            Plan::Agrees => assert!(marks.is_empty() && want == read),
            Plan::Changes(changes) => {
                let mut expected = Vec::new();
                for (c, (r, marked)) in columns.iter().enumerate() {
                    let word = &words[answers[c].unwrap()];
                    for j in 0..m {
                        if marked[j] || r[j] != word[j] {
                            expected.push((c, j, r[j], word[j], marked[j]));
                        }
                    }
                }
                let got: Vec<_> = (0..changes.len())
                    .map(|i| {
                        let c = changes.get(i).unwrap();
                        let (was, new) = changes.values(i, |a, b| (a, b)).unwrap();
                        (c.symbol, c.shard, was, new, c.kind == ChangeKind::Filled)
                    })
                    .collect();
                assert_eq!(got, expected, "{f:?} {x:?} k {k}");
                let mut out = read.clone();
                code.apply(&mut mutable(x, &mut out), &changes).unwrap();
                assert_eq!(out, want);
                // The list fits only the shards it was made for.
                let before = out.clone();
                if before != read {
                    let refused = code.apply(&mut mutable(x, &mut out), &changes);
                    assert_eq!(refused, Err(CodeError::Changes));
                    assert_eq!(out, before);
                }
            }
            other => panic!("{other:?}"),
        }
    }
    // The same shards with no mark, put right in place.
    let none = vec![false; m];
    let answers: Vec<Option<usize>> = columns
        .iter()
        .map(|(r, _)| nearest(words, r, &none, m - k))
        .collect();
    let bad = answers.iter().filter(|a| a.is_none()).count();
    let mut out = read.clone();
    let answer = code.correct(&mut mutable(x, &mut out)).unwrap();
    if m == k {
        assert_eq!((answer, &out), (Correction::Unchecked, &read));
    } else if bad > 0 {
        assert_eq!(
            (answer, &out),
            (Correction::Unresolved { columns: bad }, &read)
        );
    } else {
        let want = shards(&|c, j| words[answers[c].unwrap()][j]);
        let counts: Vec<usize> = (0..m)
            .map(|j| {
                let (a, b) = (take(f, &read[j]), take(f, &want[j]));
                a.iter().zip(&b).filter(|(a, b)| a != b).count()
            })
            .collect();
        let expected = if counts.iter().all(|&c| c == 0) {
            Correction::Agrees
        } else {
            Correction::Corrected(counts)
        };
        assert_eq!((answer, &out), (expected, &want));
    }
    columns.len() as u64
}
fn mutable<'a>(x: &[u16], v: &'a mut [Vec<u8>]) -> Vec<(u16, &'a mut [u8])> {
    x.iter()
        .copied()
        .zip(v.iter_mut().map(Vec::as_mut_slice))
        .collect()
}
/// Every word of the code by points, over the arithmetic above.
fn all_words(f: Field, x: &[u16], k: usize) -> Vec<Vec<u16>> {
    let q = f.order();
    (0..q.pow(k as u32))
        .map(|mut n| {
            let p: Vec<u16> = (0..k)
                .map(|_| {
                    let c = n % q;
                    n /= q;
                    c as u16
                })
                .collect();
            x.iter().map(|&at| horner(f, &p, at)).collect()
        })
        .collect()
}

/// Point codes of small fields: `plan` and `correct` give what a look at every word gives.
pub fn decode(seed: u64) -> String {
    let mut rng = Rng(seed);
    let (mut columns, mut exhaustive) = (0u64, 0u64);
    // GF(4): every word read, every set of marks, every threshold and every set of numbers.
    let f = Field::binary(2, None).unwrap();
    for subset in 1..16u32 {
        let mut x: Vec<u16> = (0..4).filter(|i| subset >> i & 1 == 1).collect();
        for i in (1..x.len()).rev() {
            x.swap(i, rng.below(i + 1));
        }
        let m = x.len();
        for k in 1..=m {
            let words = all_words(f, &x, k);
            for marks in 0..1u32 << m {
                let marked: Vec<bool> = (0..m).map(|j| marks >> j & 1 == 1).collect();
                let all: Vec<(Vec<u16>, Vec<bool>)> = (0..4usize.pow(m as u32))
                    .map(|n| {
                        (
                            (0..m).map(|j| (n >> (2 * j) & 3) as u16).collect(),
                            marked.clone(),
                        )
                    })
                    .collect();
                exhaustive += batch(f, &x, k, &words, &all, &mut rng);
                let (good, bad): (Vec<_>, Vec<_>) = all
                    .into_iter()
                    .partition(|(r, marked)| nearest(&words, r, marked, m - k).is_some());
                for part in [good, bad] {
                    for one in part.chunks(1).chain([part.as_slice()]) {
                        if !one.is_empty() {
                            columns += batch(f, &x, k, &words, one, &mut rng);
                        }
                    }
                }
            }
        }
    }
    // Larger fields: numbers, damage and marks at random, some within the bound, some past it.
    let chosen = [
        (3, 0b1011),
        (3, 0b1101),
        (4, 0x13),
        (4, 0x1F),
        (5, 0x25),
        (8, 0x11D),
        (8, 0x11B),
    ];
    for (degree, polynomial) in chosen {
        let f = Field::binary(degree, Some(polynomial)).unwrap();
        let q = f.order();
        let most_k = [0, 0, 0, 4, 3, 2, 1, 1, 1][usize::from(degree)];
        for _ in 0..if cfg!(target_family = "wasm") {
            20
        } else {
            150
        } {
            let k = 1 + rng.below(most_k);
            let m = k + rng.below((q - k).min(9) + 1);
            let mut x = rng.distinct(0, q, m);
            if rng.below(2) == 0 && !x.contains(&0) {
                x[0] = 0;
            }
            if rng.below(2) == 0 && !x.contains(&(q as u16 - 1)) {
                x[m - 1] = q as u16 - 1;
            }
            let words = all_words(f, &x, k);
            let make = |rng: &mut Rng, good: bool| loop {
                let mut r = words[rng.below(words.len())].clone();
                let mut marked = vec![false; m];
                for _ in 0..rng.below(m - k + 2) {
                    marked[rng.below(m)] = true;
                }
                for _ in 0..rng.below((m - k) / 2 + 2) {
                    r[rng.below(m)] = rng.below(q) as u16;
                }
                for j in 0..m {
                    if marked[j] && rng.below(2) == 0 {
                        r[j] = rng.below(q) as u16;
                    }
                }
                if !good || nearest(&words, &r, &marked, m - k).is_some() {
                    return (r, marked);
                }
            };
            for (count, good) in [(1, true), (1, false), (37, true), (37, false)] {
                let some: Vec<_> = (0..count).map(|_| make(&mut rng, good)).collect();
                columns += batch(f, &x, k, &words, &some, &mut rng);
                // And without marks, so that `correct` meets sets it can put right.
                let bare: Vec<_> = some
                    .iter()
                    .map(|(r, _)| (r.clone(), vec![false; m]))
                    .filter(|(r, n)| !good || nearest(&words, r, n, m - k).is_some())
                    .collect();
                if !bare.is_empty() {
                    columns += batch(f, &x, k, &words, &bare, &mut rng);
                }
            }
        }
    }
    format!("GF(4) every word, mark set and threshold: {exhaustive} columns; {columns} more")
}

/// Words of the cyclic code: the code is the words whose value at each root is 0, and `plan`,
/// `correct` and `correct_word` give what a look at every word gives.
pub fn cyclic(seed: u64) -> String {
    let mut rng = Rng(seed);
    let (mut codes, mut tried, mut refused) = (0, 0u64, 0);
    let chosen = [
        (2, 0b111),
        (3, 0b1011),
        (3, 0b1101),
        (4, 0x13),
        (4, 0x19),
        (4, 0x1F),
        (5, 0x25),
        (8, 0x11D),
        (8, 0x11B),
    ];
    for (degree, polynomial) in chosen {
        let f = Field::binary(degree, Some(polynomial)).unwrap();
        let q = f.order();
        for _ in 0..if cfg!(target_family = "wasm") {
            20
        } else {
            200
        } {
            let most = [0, 0, 3, 4, 3, 2, 1, 1, 1][usize::from(degree)];
            let (d, p) = (1 + rng.below(most), 1 + rng.below(8.min(q)));
            let n = d + p;
            let big = rng.below(3) == 0;
            let number = |rng: &mut Rng| {
                if big {
                    rng.next() as u32
                } else {
                    rng.below(2 * q) as u32
                }
            };
            let (first, step) = (number(&mut rng), number(&mut rng));
            // The order of the element 2, and of 2^step, counted out.
            let mut order = 1;
            let mut at = 2u16;
            while at != 1 {
                at = mul(f, at, 2);
                order += 1;
            }
            let beta = pow(f, 2, u64::from(step));
            let mut length = 1;
            let mut at = beta;
            while at != 1 {
                at = mul(f, at, beta);
                length += 1;
            }
            let fits = order == q - 1 && n <= length;
            let made = CyclicCode::new(f, d, p, first, step);
            if !fits {
                assert_eq!(made, Err(CodeError::Shape));
                refused += 1;
                continue;
            }
            let code = made.unwrap();
            codes += 1;
            let roots: Vec<u16> = (0..p)
                .map(|i| pow(f, beta, u64::from(first) + i as u64))
                .collect();
            // Every word, a column each.
            let count = q.pow(d as u32);
            let column = |n: usize, j: usize| (n / q.pow(j as u32) % q) as u16;
            let mut shards: Vec<Vec<u8>> = (0..d)
                .map(|j| put(f, &(0..count).map(|n| column(n, j)).collect::<Vec<_>>()))
                .collect();
            let parity = code.encode(&views(&shards)).unwrap();
            shards.extend(parity.iter().map(|s| s.to_vec()));
            assert!(code.agrees(&views(&shards)).unwrap());
            let numbers: Vec<Vec<u16>> = shards.iter().map(|s| take(f, s)).collect();
            let words: Vec<Vec<u16>> = (0..count)
                .map(|c| numbers.iter().map(|s| s[c]).collect())
                .collect();
            for word in &words {
                let mut high_first = word.clone();
                high_first.reverse();
                assert!(roots.iter().all(|&r| horner(f, &high_first, r) == 0));
            }
            for _ in 0..12 {
                let columns = [1, 1, 5, 33][rng.below(4)];
                let good = rng.below(3) > 0;
                let lost_count = if rng.below(2) == 0 {
                    0
                } else {
                    rng.below(p + 2)
                };
                let mut lost: Vec<usize> = (0..lost_count).map(|_| rng.below(n)).collect();
                let mut set = Vec::new();
                while set.len() < columns {
                    let mut r = words[rng.below(count)].clone();
                    let mut marked = vec![false; n];
                    lost.iter().for_each(|&j| marked[j] = true);
                    for _ in 0..rng.below(p / 2 + 1) {
                        marked[rng.below(n)] = true;
                    }
                    for _ in 0..rng.below(p / 2 + 2) {
                        r[rng.below(n)] = rng.below(q) as u16;
                    }
                    if !good || nearest(&words, &r, &marked, p).is_some() {
                        set.push((r, marked));
                    } else if lost.len() > p {
                        lost.clear();
                    }
                }
                let answers: Vec<Option<usize>> = set
                    .iter()
                    .map(|(r, marked)| nearest(&words, r, marked, p))
                    .collect();
                let bad = answers.iter().filter(|a| a.is_none()).count();
                let shards = |of: &dyn Fn(usize, usize) -> u16| -> Vec<Vec<u8>> {
                    (0..n)
                        .map(|j| put(f, &(0..columns).map(|c| of(c, j)).collect::<Vec<_>>()))
                        .collect()
                };
                let mut read = shards(&|c, j| set[c].0[j]);
                // Shards lost whole may hold anything, bytes outside the field too.
                for &j in &lost {
                    read[j].iter_mut().for_each(|b| *b = rng.next() as u8);
                }
                let mut marks = Vec::new();
                for (c, (_, marked)) in set.iter().enumerate() {
                    for shard in 0..n {
                        if marked[shard] && (!lost.contains(&shard) || rng.below(3) == 0) {
                            marks.push(Mark { shard, symbol: c });
                        }
                    }
                }
                marks.reverse();
                let plan = code.plan(&views(&read), &lost, &marks).unwrap();
                let want = (bad == 0).then(|| shards(&|c, j| words[answers[c].unwrap()][j]));
                match (&plan, &want) {
                    (Plan::Unresolved { columns }, None) => assert_eq!(*columns, bad),
                    (Plan::Agrees, Some(want)) => {
                        assert!(lost.is_empty() && marks.is_empty() && *want == read);
                    }
                    (Plan::Changes(changes), Some(want)) => {
                        let mut out = read.clone();
                        let mut b: Vec<&mut [u8]> = out.iter_mut().map(Vec::as_mut_slice).collect();
                        code.apply(&mut b, changes).unwrap();
                        assert_eq!(&out, want);
                        let listed: Vec<(usize, usize, bool)> = changes
                            .iter()
                            .map(|c| (c.symbol, c.shard, c.kind == ChangeKind::Filled))
                            .collect();
                        let mut expected = Vec::new();
                        for (c, (r, marked)) in set.iter().enumerate() {
                            let word = &words[answers[c].unwrap()];
                            for j in 0..n {
                                if marked[j] || r[j] != word[j] {
                                    expected.push((c, j, marked[j]));
                                }
                            }
                        }
                        assert_eq!(listed, expected);
                    }
                    other => panic!("{f:?} {d}+{p} first {first} step {step}: {other:?}"),
                }
                // In place, with the lost shards alone known.
                let by_lost: Vec<Option<usize>> = set
                    .iter()
                    .map(|(r, _)| {
                        let gone: Vec<bool> = (0..n).map(|j| lost.contains(&j)).collect();
                        nearest(&words, r, &gone, p)
                    })
                    .collect();
                let bad = by_lost.iter().filter(|a| a.is_none()).count();
                let mut out = read.clone();
                let mut b: Vec<&mut [u8]> = out.iter_mut().map(Vec::as_mut_slice).collect();
                let answer = code.correct(&mut b, &lost).unwrap();
                if bad > 0 {
                    assert_eq!(
                        (answer, &out),
                        (Correction::Unresolved { columns: bad }, &read)
                    );
                } else {
                    assert_eq!(out, shards(&|c, j| words[by_lost[c].unwrap()][j]));
                    if lost.is_empty() && out == read {
                        assert_eq!(answer, Correction::Agrees);
                    } else {
                        assert!(matches!(answer, Correction::Corrected(_)));
                    }
                }
                // One word in the caller's memory.
                let words_of = code.words();
                let mut work = vec![0; CyclicWords::room(p)];
                for (c, (r, marked)) in set.iter().enumerate() {
                    let erased: Vec<usize> = (0..n).filter(|&j| marked[j]).collect();
                    let mut word = r.clone();
                    erased.iter().for_each(|&j| word[j] = rng.next() as u16);
                    let before = word.clone();
                    let got = words_of
                        .correct_word(&mut word, &erased, &mut work)
                        .unwrap();
                    match answers[c] {
                        None => assert_eq!((got, word), (None, before)),
                        Some(a) => {
                            assert_eq!(word, words[a]);
                            let wrong = (0..n).filter(|&j| !marked[j] && r[j] != words[a][j]);
                            assert_eq!(got, Some(erased.len() + wrong.count()));
                        }
                    }
                }
                tried += columns as u64;
            }
        }
    }
    format!("{codes} codes ({refused} shapes refused), {tried} words")
}

/// Errors and marks together in every field, by codes too large for a look at every word: damage
/// within the bound comes back.
pub fn degrees(seed: u64) -> String {
    let mut rng = Rng(seed);
    let (mut sets, mut columns) = (0, 0);
    for f in fields(&mut rng) {
        let q = f.order();
        for _ in 0..25 {
            let m = 1 + rng.below(24.min(q));
            let k = 1 + rng.below(m);
            let mut x = rng.distinct(0, q, m);
            for (at, special) in [(0, 0), (m - 1, (q - 1) as u16)] {
                if !x.contains(&special) {
                    x[at] = special;
                }
            }
            let symbols = 1 + rng.below(40);
            let polys: Vec<Vec<u16>> = (0..symbols)
                .map(|_| (0..k).map(|_| rng.below(q) as u16).collect())
                .collect();
            let set: Vec<Vec<u8>> = x
                .iter()
                .map(|&at| {
                    put(
                        f,
                        &polys.iter().map(|p| horner(f, p, at)).collect::<Vec<_>>(),
                    )
                })
                .collect();
            let mut read: Vec<Vec<u16>> = set.iter().map(|s| take(f, s)).collect();
            let (mut marks, mut wrong) = (Vec::new(), 0);
            let with_marks = rng.below(3) > 0;
            for c in 0..symbols {
                let s = if with_marks { rng.below(m - k + 1) } else { 0 };
                let e = rng.below((m - k - s) / 2 + 1);
                let places = rng.distinct(0, m, s + e);
                for (i, &j) in places.iter().enumerate() {
                    let j = usize::from(j);
                    if i < s {
                        marks.push(Mark {
                            shard: j,
                            symbol: c,
                        });
                        read[j][c] = rng.below(q) as u16;
                    } else {
                        read[j][c] ^= 1 + rng.below(q - 1) as u16;
                        wrong += 1;
                    }
                }
            }
            let read: Vec<Vec<u8>> = read.iter().map(|s| put(f, s)).collect();
            let code = Code::new(f, k).unwrap();
            let mut out = read.clone();
            match code.plan(&pairs(&x, &read), &marks).unwrap() {
                Plan::Changes(changes) => {
                    assert_eq!(changes.len(), marks.len() + wrong);
                    code.apply(&mut mutable(&x, &mut out), &changes).unwrap();
                }
                Plan::Agrees | Plan::Unchecked => assert!(marks.is_empty() && wrong == 0),
                Plan::Unresolved { .. } => panic!("{f:?} {k} of {m}"),
            }
            assert_eq!(out, set, "{f:?} {k} of {m}");
            if marks.is_empty() {
                let mut out = read.clone();
                let said = code.correct(&mut mutable(&x, &mut out)).unwrap();
                assert_eq!(out, set, "{said:?}");
            }
            sets += 1;
            columns += symbols;
        }
    }
    format!("{sets} sets, {columns} columns")
}

/// Fewer shares than the threshold hold the same values equally often whatever the secret.
pub fn secrecy(_seed: u64) -> String {
    let mut done = Vec::new();
    let cases: &[(Field, usize, &[u16], &[u16])] = &[
        (
            Field::binary(2, None).unwrap(),
            2,
            &[1, 2, 3],
            &[0, 1, 2, 3],
        ),
        (
            Field::binary(2, None).unwrap(),
            3,
            &[1, 2, 3],
            &[0, 1, 2, 3],
        ),
        (
            Field::binary(3, None).unwrap(),
            3,
            &[1, 4, 7],
            &[0, 1, 5, 7],
        ),
        (Field::Gf256, 2, &[1, 2, 255], &[0, 1, 0x53, 255]),
        (Field::Gf256, 3, &[1, 128, 255], &[0, 0xA7]),
        (Field::binary(9, None).unwrap(), 2, &[1, 511], &[0, 1, 511]),
        (Field::Gf2048, 2, &[1, 2047], &[0, 0x7FF]),
        (Field::Gf65536, 2, &[1, 65535], &[0, 0xBEEF]),
    ];
    for &(f, k, numbers, secrets) in cases {
        let sharing = Sharing::new(f, k, ShareCheck::None).unwrap();
        let mut length = 0;
        sharing
            .share(&put(f, &[0]), |out| length = out.len(), numbers)
            .unwrap();
        assert_eq!(length, (k - 1) * f.symbol_bytes());
        let mut first: Option<Vec<BTreeMap<Vec<u16>, u32>>> = None;
        for &secret in secrets {
            let mut seen = vec![BTreeMap::new(); numbers.len()];
            for n in 0..1u32 << (8 * length) {
                let fill = |out: &mut [u8]| out.copy_from_slice(&n.to_le_bytes()[..length]);
                let shares = sharing.share(&put(f, &[secret]), fill, numbers).unwrap();
                let values: Vec<u16> = shares.iter().map(|s| take(f, s)[0]).collect();
                // Every choice of k - 1 shares: all but some, by leaving a run out.
                for (skip, map) in seen.iter_mut().enumerate() {
                    let kept: Vec<u16> = (0..k - 1)
                        .map(|i| values[(skip + i) % values.len()])
                        .collect();
                    *map.entry(kept).or_insert(0) += 1;
                }
            }
            for map in &seen {
                assert_eq!(map.len(), f.order().pow(k as u32 - 1));
                let one = *map.values().next().unwrap();
                assert!(map.values().all(|&count| count == one));
            }
            match &first {
                None => first = Some(seen),
                Some(before) => assert_eq!(before, &seen),
            }
        }
        done.push(format!("{k} of {} in order {}", numbers.len(), f.order()));
    }
    // No two symbols of a secret or its digest share a random byte: one changed changes one
    // column, and every byte that keeps bits changes some.
    let mut rng = Rng(7);
    for f in [
        Field::Gf256,
        Field::Gf65536,
        Field::Gf2048,
        Field::binary(5, None).unwrap(),
    ] {
        for check in [ShareCheck::None, ShareCheck::Digest] {
            let k = 4;
            let sharing = Sharing::new(f, k, check).unwrap();
            let secret = put(
                f,
                &(0..9)
                    .map(|_| rng.below(f.order()) as u16)
                    .collect::<Vec<_>>(),
            );
            let mut random = Vec::new();
            sharing
                .share(&secret, |out| random = vec![0; out.len()], &[1, 2, 3, 4])
                .unwrap();
            let columns = sharing.share_len(secret.len()).unwrap() / f.symbol_bytes();
            assert_eq!(random.len(), (k - 1) * columns * f.symbol_bytes());
            random.iter_mut().for_each(|b| *b = rng.next() as u8);
            let base = sharing
                .share(&secret, |out| out.copy_from_slice(&random), &[7, 8, 9, 10])
                .unwrap();
            let mut touched = BTreeMap::new();
            for at in 0..random.len() {
                let mut other = random.clone();
                other[at] ^= 1;
                let made = sharing
                    .share(&secret, |out| out.copy_from_slice(&other), &[7, 8, 9, 10])
                    .unwrap();
                let mut hit = Vec::new();
                for (a, b) in base.iter().zip(&made) {
                    let (a, b) = (take(f, a), take(f, b));
                    hit.extend((0..columns).filter(|&c| a[c] != b[c]));
                }
                hit.sort_unstable();
                hit.dedup();
                assert_eq!(hit.len(), 1);
                *touched.entry(hit[0]).or_insert(0) += 1;
            }
            assert!(
                touched.len() == columns
                    && touched.values().all(|&n| n == (k - 1) * f.symbol_bytes())
            );
        }
    }
    done.join(", ")
}

/// What `report` names, against the shares changed: while no more are wrong than it promises to
/// tell, exactly those; past it, the rest agree without what it names.
pub fn report(seed: u64) -> String {
    let mut rng = Rng(seed);
    let mut counts = BTreeMap::new();
    let chosen = [
        Field::Gf256,
        Field::Gf65536,
        Field::Gf2048,
        Field::binary(8, Some(0x11B)).unwrap(),
        Field::binary(4, None).unwrap(),
    ];
    for round in 0..if cfg!(target_family = "wasm") {
        500
    } else {
        40_000
    } {
        let f = chosen[round % chosen.len()];
        let q = f.order();
        let k = 1 + rng.below(5);
        let m = k + rng.below(6);
        let check = [ShareCheck::None, ShareCheck::Digest][rng.below(2)];
        let digest = check == ShareCheck::Digest;
        let sharing = Sharing::new(f, k, check).unwrap();
        let numbers = rng.distinct(1, q, m);
        let secret = put(
            f,
            &(0..1 + rng.below(6))
                .map(|_| rng.below(q) as u16)
                .collect::<Vec<_>>(),
        );
        let seed = rng.next();
        let fill = |out: &mut [u8]| {
            let mut r = Rng(seed);
            out.iter_mut().for_each(|b| *b = r.next() as u8);
        };
        let shares: Vec<Vec<u8>> = sharing
            .share(&secret, fill, &numbers)
            .unwrap()
            .iter()
            .map(|s| s.to_vec())
            .collect();
        let e = rng.below(m + 1).min(1 + rng.below(4));
        let mut wrong: Vec<usize> = rng
            .distinct(0, m, e)
            .iter()
            .map(|&i| usize::from(i))
            .collect();
        wrong.sort_unstable();
        let mut read = shares.clone();
        for &i in &wrong {
            let mut s = take(f, &read[i]);
            for _ in 0..1 + rng.below(s.len()) {
                let at = rng.below(s.len());
                s[at] = rng.below(q) as u16;
            }
            if put(f, &s) == read[i] {
                s[0] ^= 1;
            }
            read[i] = put(f, &s);
        }
        let given = pairs(&numbers, &read);
        let answer = sharing.report(&given).unwrap();
        let opened = sharing.secret(&given);
        let spare = m - k;
        let told = 2 * e <= spare || digest && spare == 1 && e == 1;
        if e == 0 {
            let want = if spare == 0 && !digest {
                ShareReport::Unchecked
            } else {
                ShareReport::Agree
            };
            assert_eq!(answer, want);
            assert_eq!(opened.unwrap().as_slice(), secret);
        } else if told {
            assert_eq!(
                answer,
                ShareReport::Wrong(wrong.clone()),
                "{f:?} {k} of {m} {check:?}"
            );
            assert_eq!(opened, Err(CodeError::Check));
        } else if let ShareReport::Wrong(named) = &answer {
            assert!(!named.is_empty() && named.len() <= spare);
            let rest: Vec<(u16, &[u8])> = given
                .iter()
                .enumerate()
                .filter(|(i, _)| !named.contains(i))
                .map(|(_, &s)| s)
                .collect();
            assert!(sharing.secret(&rest).is_ok());
            assert_eq!(opened, Err(CodeError::Check));
        }
        let kind = match &answer {
            ShareReport::Unchecked => "unchecked",
            ShareReport::Agree => "agree",
            ShareReport::Wrong(named) if *named == wrong => "wrong, exactly",
            ShareReport::Wrong(_) => "wrong, others",
            ShareReport::Unknown => "unknown",
        };
        *counts
            .entry((
                kind,
                if e == 0 {
                    "sound"
                } else if told {
                    "within"
                } else {
                    "past"
                },
            ))
            .or_insert(0) += 1;
        // Shared anew and further shares, from any k of the sound ones.
        let from: Vec<(u16, &[u8])> = pairs(&numbers, &shares).into_iter().rev().take(k).collect();
        let more = sharing.more_shares(&from, &numbers).unwrap();
        assert!(more.iter().zip(&shares).all(|(a, b)| a.as_slice() == b));
    }
    // The example of TECHNICAL.md: 3 of 4 with a digest, shares 3 and 4 changed together.
    let f = Field::Gf256;
    let sharing = Sharing::new(f, 3, ShareCheck::Digest).unwrap();
    let mut r = Rng(9);
    let shares = sharing
        .share(
            b"synthetic",
            |o| o.iter_mut().for_each(|b| *b = r.next() as u8),
            &[1, 2, 3, 4],
        )
        .unwrap();
    let mut read: Vec<Vec<u8>> = shares.iter().map(|s| s.to_vec()).collect();
    for x in [3u16, 4] {
        let add = mul(f, 0x35, mul(f, x, x ^ 1)) as u8;
        read[usize::from(x) - 1].iter_mut().for_each(|b| *b ^= add);
    }
    assert_eq!(
        sharing.report(&pairs(&[1, 2, 3, 4], &read)).unwrap(),
        ShareReport::Wrong(vec![1])
    );
    counts
        .iter()
        .map(|(k, v)| format!("{k:?} {v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Groups of groups: any threshold of groups with a threshold of members each give the secret,
/// fewer are refused, and the report opens what it says it opened.
pub fn groups(seed: u64) -> String {
    let mut rng = Rng(seed);
    let mut made = 0;
    for _ in 0..if cfg!(target_family = "wasm") {
        50
    } else {
        3000
    } {
        let f = [
            Field::Gf256,
            Field::Gf65536,
            Field::binary(8, Some(0x11B)).unwrap(),
        ][rng.below(3)];
        let check = |rng: &mut Rng| [ShareCheck::None, ShareCheck::Digest][rng.below(2)];
        let g = 1 + rng.below(4);
        let k = 1 + rng.below(g);
        let among = Sharing::new(f, k, check(&mut rng)).unwrap();
        let numbers = rng.distinct(1, f.order(), g);
        let inner: Vec<(Sharing, Vec<u16>)> = (0..g)
            .map(|_| {
                let m = 1 + rng.below(4);
                let t = 1 + rng.below(m);
                let check = check(&mut rng);
                (
                    Sharing::new(f, t, check).unwrap(),
                    rng.distinct(1, f.order(), m),
                )
            })
            .collect();
        let secret = put(
            f,
            &(0..1 + rng.below(8))
                .map(|_| rng.below(f.order()) as u16)
                .collect::<Vec<_>>(),
        );
        let list: Vec<Group<'_>> = numbers
            .iter()
            .zip(&inner)
            .map(|(&number, (sharing, members))| Group {
                number,
                sharing: *sharing,
                members,
            })
            .collect();
        let shares = among
            .share_groups(&secret, &list, |o| {
                o.iter_mut().for_each(|b| *b = rng.next() as u8)
            })
            .unwrap();
        // A threshold of members of each group, the last ones.
        let brought: Vec<Vec<(u16, &[u8])>> = inner
            .iter()
            .zip(&shares)
            .map(|((sharing, members), shares)| {
                let all: Vec<(u16, &[u8])> = members
                    .iter()
                    .copied()
                    .zip(shares.iter().map(|s| s.as_slice()))
                    .collect();
                all[all.len() - sharing.threshold()..].to_vec()
            })
            .collect();
        let given: Vec<GroupShares<'_>> = numbers
            .iter()
            .zip(&inner)
            .zip(&brought)
            .map(|((&number, (sharing, _)), shares)| GroupShares {
                number,
                sharing: *sharing,
                shares,
            })
            .collect();
        assert_eq!(
            among.secret_groups(&given[g - k..]).unwrap().as_slice(),
            secret
        );
        assert_eq!(among.secret_groups(&given).unwrap().as_slice(), secret);
        if k > 1 {
            assert_eq!(among.secret_groups(&given[..k - 1]), Err(CodeError::Count));
        }
        let report = among.report_groups(&given).unwrap();
        assert_eq!(report.opened, (0..g).collect::<Vec<_>>());
        assert!(matches!(
            report.among,
            Ok(ShareReport::Agree | ShareReport::Unchecked)
        ));
        made += 1;
    }
    format!("{made} sharings")
}

/// Numbers and lengths at the ends of their ranges: no panic, and what a refusal must leave.
pub fn edges(seed: u64) -> String {
    let mut rng = Rng(seed);
    let mut calls = 0u64;
    let ends = [
        0,
        1,
        2,
        3,
        255,
        256,
        257,
        65535,
        65536,
        65537,
        usize::MAX / 2,
        usize::MAX / 2 + 1,
        usize::MAX - 2,
        usize::MAX - 1,
        usize::MAX,
    ];
    for f in fields(&mut rng) {
        for threshold in ends {
            let code = Code::new(f, threshold);
            assert_eq!(code.is_ok(), (1..=f.order()).contains(&threshold));
            assert_eq!(
                Sharing::new(f, threshold, ShareCheck::None).is_ok(),
                (1..f.order()).contains(&threshold)
            );
            for n in ends {
                if let Ok(code) = code {
                    // The answers over numbers of 128 bits.
                    let (k, w, n128) = (threshold as u128, f.symbol_bytes() as u128, n as u128);
                    let len = n128.div_ceil(k).div_ceil(w) * w;
                    assert_eq!(
                        code.shard_len(n).map(|l| l as u128),
                        (len <= usize::MAX as u128).then_some(len)
                    );
                    let whole = n128 * k;
                    let got = code.capacity(n).map(|l| l as u128);
                    if n128 % w == 0 {
                        assert_eq!(
                            got,
                            (whole <= usize::MAX as u128).then_some(whole),
                            "{f:?} {k} {n}"
                        );
                    }
                    let _ = code.correction_memory(n);
                    assert!(n <= f.order() && n >= threshold || code.correction_memory(n) == 0);
                    assert_eq!(code.join(&[], n), Err(CodeError::Count));
                }
                for check in [ShareCheck::None, ShareCheck::Digest] {
                    if let Ok(s) = Sharing::new(f, threshold, check) {
                        let whole = n as u128 + s.check_len() as u128;
                        let fits = n % f.symbol_bytes() == 0 && whole <= usize::MAX as u128;
                        assert_eq!(
                            s.share_len(n).map(|l| l as u128),
                            fits.then_some(whole),
                            "{f:?} {n}"
                        );
                    }
                }
                for (first, step) in [(0, 0), (u32::MAX, u32::MAX), (1, u32::MAX), (u32::MAX, 1)] {
                    let mut room = [0xEEEE; 8];
                    let made = CyclicWords::new(f, threshold, n, first, step, &mut room);
                    if made.is_err() {
                        assert_eq!(room, [0xEEEE; 8]);
                    }
                    if threshold.checked_add(n).is_none_or(|all| all > 300) && f.order() < 300 {
                        assert_eq!(
                            CyclicCode::new(f, threshold, n, first, step),
                            Err(CodeError::Shape)
                        );
                    }
                }
                calls += 12;
            }
            assert!(CyclicWords::room(0) <= CyclicWords::room(1));
        }
    }
    // Lengths that do not match, in every place of the calls that write: the output stays.
    for f in [
        Field::Gf256,
        Field::Gf65536,
        Field::Gf2048,
        Field::binary(3, None).unwrap(),
    ] {
        let code = Code::new(f, 2).unwrap();
        for (a, b, c) in (0..125).map(|n| (n % 5, n / 5 % 5, n / 25)) {
            let (one, two) = (vec![1; a], vec![1; b]);
            let mut out = vec![0xEE; c];
            let mut weights = [0; 2];
            let sources = code.sources(&[0, 3], &mut weights).unwrap();
            let fits = a == b && b == c && a % f.symbol_bytes() == 0;
            // 0x0101 is an element of each field of two bytes here.
            let built = sources.build(5, &[&one, &two], &mut out);
            assert_eq!(built.is_ok(), fits, "{f:?} {a} {b} {c}");
            assert!(fits || out.iter().all(|&b| b == 0xEE));
            let (mut x, mut y, mut z) = (vec![1; a], vec![1; b], vec![1; c]);
            let mut set: [(u16, &mut [u8]); 3] = [(0, &mut x), (3, &mut y), (5, &mut z)];
            assert_eq!(code.correct(&mut set).is_ok(), fits);
            let sharing = Sharing::new(f, 2, ShareCheck::None).unwrap();
            assert_eq!(
                sharing
                    .report(&[(1, &one), (2, &two), (3, &vec![1; c])])
                    .is_ok(),
                fits
            );
            calls += 3;
        }
    }
    // A sharing of one: every share is the secret, as a threshold of one says.
    let one = Sharing::new(Field::Gf256, 1, ShareCheck::None).unwrap();
    let shares = one
        .share(b"open", |out| assert!(out.is_empty()), &[1, 255])
        .unwrap();
    assert!(shares.iter().all(|s| s.as_slice() == b"open"));
    format!("{calls} calls")
}

/// Sets as large as the fields: all 4,096 shards of GF(2^12), and 65,536 of both fields of 2^16.
pub fn large(seed: u64) -> String {
    let mut rng = Rng(seed);
    let mut said = Vec::new();
    let twelve = Field::binary(12, None).unwrap();
    let sixteen = Field::binary(16, None).unwrap();
    for (f, m, k, s, e) in [
        (twelve, 4096, 4, 90, 60),
        (twelve, 4096, 4000, 40, 28),
        (Field::Gf65536, 4096, 4080, 6, 5),
        (Field::Gf65536, 8192, 8176, 6, 5),
        (Field::Gf65536, 16384, 16368, 6, 5),
        (sixteen, 8192, 3, 6, 5),
    ] {
        let q = f.order();
        let start = std::time::Instant::now();
        let code = Code::new(f, k).unwrap();
        // Shards of a polynomial of few terms, which Horner's rule gives fast enough.
        let mut p = vec![0u16; k.min(5)];
        p.iter_mut().for_each(|c| *c = rng.below(q) as u16);
        // The first numbers and the largest one of the field.
        let mut x: Vec<u16> = (0..m).map(|x| x as u16).collect();
        x[m - 1] = (q - 1) as u16;
        let set: Vec<Vec<u8>> = x.iter().map(|&x| put(f, &[horner(f, &p, x)])).collect();
        let mut places = rng.distinct(0, m, s + e);
        for (at, special) in [(0, 0), (s, (m - 1) as u16)] {
            if !places.contains(&special) {
                places[at] = special;
            }
        }
        let mut read = set.clone();
        let mut marks = Vec::new();
        for (i, &j) in places.iter().enumerate() {
            let j = usize::from(j);
            let wrong = take(f, &read[j])[0] ^ (1 + rng.below(q - 1) as u16);
            read[j] = put(f, &[wrong]);
            if i < s {
                marks.push(Mark {
                    shard: j,
                    symbol: 0,
                });
            }
        }
        let Plan::Changes(changes) = code.plan(&pairs(&x, &read), &marks).unwrap() else {
            panic!("{f:?} {k}");
        };
        assert_eq!(changes.len(), s + e);
        code.apply(&mut mutable(&x, &mut read), &changes).unwrap();
        assert_eq!(read, set);
        said.push(format!(
            "{k} of {m} in order {q} with {s} marks and {e} errors in {:.1?}",
            start.elapsed()
        ));
        eprintln!("{}", said.last().unwrap());
    }
    said.join("; ")
}

/// One probe for a machine of 32 bits: 0 when it ran to its end, and a trap when it did not.
#[unsafe(no_mangle)]
pub extern "C" fn brute(which: u32, seed: u32) -> u32 {
    let said = ALL[which as usize].1(u64::from(seed));
    u32::from(said.is_empty())
}

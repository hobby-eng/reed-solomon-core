use aud021::arithmetic::*;
use reed_solomon_core::*;
fn check_eval(field: Field, poly: u32, points: &[u16], k: usize, count: &mut u64) {
    let q = field.order() as u16;
    let n = points.len();
    let r = n - k;
    let words = eval_words(poly, q, k, points);
    let code = Code::new(field, k).unwrap();
    let set: std::collections::HashSet<Vec<u16>> = words.iter().cloned().collect();
    for mask in 0..1usize << n {
        let t = table(q, n, r, &words, mask);
        let marks: Vec<Mark> = (0..n)
            .rev()
            .filter(|i| mask >> i & 1 == 1)
            .map(|shard| Mark { shard, symbol: 0 })
            .collect();
        for i in 0..t.len() {
            let w = word(q, n, i);
            let held: Vec<[u8; 1]> = w.iter().map(|&x| [x as u8]).collect();
            let given: Vec<(u16, &[u8])> = points
                .iter()
                .copied()
                .zip(held.iter().map(|b| &b[..]))
                .collect();
            let plan = code.plan(&given, &marks).unwrap();
            *count += 1;
            let answer = (t[i] != 0).then(|| &words[t[i] as usize - 1]);
            match plan {
                Plan::Unchecked => assert!(r == 0 && mask == 0),
                Plan::Agrees => assert!(r > 0 && mask == 0 && set.contains(&w)),
                Plan::Unresolved { columns } => {
                    assert_eq!(columns, 1);
                    assert!(
                        if r == 0 { mask != 0 } else { answer.is_none() },
                        "k{k} n{n} {w:?} {mask:b} {answer:?}"
                    );
                }
                Plan::Changes(ch) => {
                    let a = answer.expect("no code word is within the bound");
                    let want: Vec<(usize, bool, u16, u16)> = (0..n)
                        .filter(|&p| mask >> p & 1 == 1 || w[p] != a[p])
                        .map(|p| (p, mask >> p & 1 == 1, w[p], a[p]))
                        .collect();
                    let got: Vec<(usize, bool, u16, u16)> = (0..ch.len())
                        .map(|at| {
                            let c = ch.get(at).unwrap();
                            let (x, y) = ch.values(at, |x, y| (x, y)).unwrap();
                            (c.shard, c.kind == ChangeKind::Filled, x, y)
                        })
                        .collect();
                    assert_eq!(got, want);
                    let mut h = held.clone();
                    let mut m: Vec<(u16, &mut [u8])> = points
                        .iter()
                        .copied()
                        .zip(h.iter_mut().map(|b| &mut b[..]))
                        .collect();
                    code.apply(&mut m, &ch).unwrap();
                    assert!(h.iter().zip(a).all(|(b, &x)| u16::from(b[0]) == x));
                }
            }
            if mask == 0 {
                let mut h = held.clone();
                let mut m: Vec<(u16, &mut [u8])> = points
                    .iter()
                    .copied()
                    .zip(h.iter_mut().map(|b| &mut b[..]))
                    .collect();
                let found = code.correct(&mut m).unwrap();
                match found {
                    Correction::Unchecked => assert!(r == 0),
                    Correction::Agrees => assert!(set.contains(&w)),
                    Correction::Unresolved { columns: 1 } => {
                        assert!(answer.is_none());
                        assert_eq!(h, held);
                    }
                    Correction::Corrected(c) => {
                        let a = answer.unwrap();
                        assert!(h.iter().zip(a).all(|(b, &x)| u16::from(b[0]) == x));
                        let want: Vec<usize> = (0..n).map(|p| usize::from(w[p] != a[p])).collect();
                        assert_eq!(c, want);
                    }
                    o => panic!("{o:?}"),
                }
            }
        }
    }
}
fn check_cyc(
    field: Field,
    poly: u32,
    data: usize,
    parity: usize,
    first: u32,
    step: u32,
    count: &mut u64,
) {
    let q = field.order() as u16;
    let n = data + parity;
    let g = generator(poly, q, parity, first.into(), step.into());
    let code = CyclicCode::new(field, data, parity, first, step).unwrap();
    assert_eq!(code.generator(), g);
    let words = cyc_words(poly, q, data, &g);
    let mut room = vec![0; CyclicWords::room(parity)];
    let cw = code.words();
    for c in words.iter().step_by(7) {
        let mut p = vec![0; parity];
        cw.encode_word(&c[..data], &mut p).unwrap();
        assert_eq!(p, c[data..]);
    }
    for mask in 0..1usize << n {
        let t = table(q, n, parity, &words, mask);
        let erased: Vec<usize> = (0..n).filter(|i| mask >> i & 1 == 1).collect();
        for i in 0..t.len() {
            let w = word(q, n, i);
            let answer = (t[i] != 0).then(|| &words[t[i] as usize - 1]);
            let mut x = w.clone();
            // what an erased place holds must not matter: put garbage outside the field there
            for &e in &erased {
                if i % 2 == 0 {
                    x[e] = 0xFFFF;
                }
            }
            let before = x.clone();
            let got = cw.correct_word(&mut x, &erased, &mut room).unwrap();
            *count += 1;
            match (got, answer) {
                (None, None) => assert_eq!(x, before),
                (Some(c), Some(a)) => {
                    assert_eq!(&x, a);
                    assert_eq!(
                        c,
                        (0..n)
                            .filter(|&p| mask >> p & 1 == 1 || w[p] != a[p])
                            .count()
                    );
                }
                o => panic!(
                    "{field:?} {data}+{parity} first {first} step {step} {w:?} {erased:?} {o:?}"
                ),
            }
            if i % 5 == 0 {
                let mut h: Vec<[u8; 1]> = w.iter().map(|&x| [x as u8]).collect();
                let orig = h.clone();
                let mut m: Vec<&mut [u8]> = h.iter_mut().map(|b| &mut b[..]).collect();
                let f = code.correct(&mut m, &erased).unwrap();
                match f {
                    Correction::Unresolved { .. } => {
                        assert!(answer.is_none());
                        assert_eq!(h, orig);
                    }
                    Correction::Agrees => assert!(mask == 0 && answer == Some(&w)),
                    Correction::Corrected(_) => assert!(
                        h.iter()
                            .zip(answer.unwrap())
                            .all(|(b, &x)| u16::from(b[0]) == x)
                    ),
                    o => panic!("{o:?}"),
                }
                // half lost, half marked
                let (l, mk): (Vec<usize>, Vec<usize>) = erased.iter().partition(|&&e| e % 2 == 0);
                let mk: Vec<Mark> = mk.iter().map(|&shard| Mark { shard, symbol: 0 }).collect();
                let v: Vec<&[u8]> = orig.iter().map(|b| &b[..]).collect();
                match code.plan(&v, &l, &mk).unwrap() {
                    Plan::Unresolved { .. } => assert!(answer.is_none()),
                    Plan::Agrees => assert!(mask == 0 && answer == Some(&w)),
                    Plan::Changes(ch) => {
                        let mut h = orig.clone();
                        let mut m: Vec<&mut [u8]> = h.iter_mut().map(|b| &mut b[..]).collect();
                        code.apply(&mut m, &ch).unwrap();
                        assert!(
                            h.iter()
                                .zip(answer.unwrap())
                                .all(|(b, &x)| u16::from(b[0]) == x)
                        );
                    }
                    o => panic!("{o:?}"),
                }
            }
        }
    }
}
fn main() {
    let mut count = 0;
    let four = Field::binary(2, None).unwrap();
    for (n, pts) in [
        (1, vec![0]),
        (2, vec![3, 0]),
        (3, vec![2, 0, 1]),
        (4, vec![1, 3, 0, 2]),
    ] {
        for k in 1..=n {
            check_eval(four, 7, &pts, k, &mut count);
        }
    }
    println!("evaluation GF(4): {count}");
    count = 0;
    for poly in [0xB, 0xD] {
        let eight = Field::binary(3, Some(poly)).unwrap();
        for pts in [
            vec![5, 0, 7],
            vec![6, 1, 0, 3],
            vec![4, 2, 7, 0, 5],
            vec![1, 7, 3, 6, 2],
        ] {
            for k in 1..=pts.len() {
                if poly == 0xD && pts.len() == 5 && k > 2 {
                    continue;
                }
                check_eval(eight, poly, &pts, k, &mut count);
            }
        }
    }
    println!("evaluation GF(8): {count}");
    count = 0;
    let mut shapes = 0;
    let field = |d: u8, p: u32| Field::binary(d, Some(p)).unwrap();
    for (data, parity) in [(1, 1), (2, 1), (1, 2)] {
        for first in [0, 1, 2, 3, 7, u32::MAX] {
            for step in [1, 2, 4, 5, u32::MAX - 1] {
                if step % 3 == 0 {
                    continue;
                }
                check_cyc(field(2, 7), 7, data, parity, first, step, &mut count);
                shapes += 1;
            }
        }
    }
    for poly in [0xB, 0xD] {
        for (data, parity) in [(1, 1), (1, 2), (2, 2), (1, 3), (1, 4), (2, 3), (3, 2)] {
            for (first, step) in [(0, 1), (1, 1), (6, 3), (u32::MAX, 5), (13, u32::MAX)] {
                check_cyc(field(3, poly), poly, data, parity, first, step, &mut count);
                shapes += 1;
            }
        }
    }
    println!("cyclic: {shapes} shapes, {count} words and erasure masks");
}

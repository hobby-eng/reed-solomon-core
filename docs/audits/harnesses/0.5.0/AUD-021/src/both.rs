//! The random calls of `limits`, with every answer hashed: the same number on 64 and 32 bits.
use reed_solomon_core::*;
fn rng(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}
fn note(h: &mut u64, text: &str) {
    for b in text.bytes() {
        *h = (*h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
    }
}
pub fn run(rounds: u64) -> u64 {
    let mut seed = 0xDEAD_BEEF_CAFE_u64;
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    // random calls: no panic, refused calls change nothing
    let (mut ok, mut no) = (0u64, 0u64);
    let fields = [
        Field::binary(2, None).unwrap(),
        Field::binary(3, None).unwrap(),
        Field::Gf256,
        Field::binary(9, None).unwrap(),
        Field::Gf2048,
        Field::Gf65536,
    ];
    for round in 0..rounds {
        let mut r = |n: u64| rng(&mut seed) % n;
        let field = fields[r(6) as usize];
        let k = 1 + r(5) as usize;
        let Ok(code) = Code::new(field, k) else {
            continue;
        };
        let n = r(9) as usize;
        let len = r(5) as usize;
        let small = (field.order() as u64).min(8);
        let valid = r(2) == 0;
        let mut data: Vec<Vec<u8>> = (0..n)
            .map(|_| {
                let l = if r(12) == 0 { r(6) as usize } else { len };
                (0..l)
                    .map(|_| {
                        if valid && field.symbol_bytes() == 1 {
                            r(field.order() as u64) as u8
                        } else if valid {
                            0
                        } else {
                            r(256) as u8
                        }
                    })
                    .collect()
            })
            .collect();
        let idx: Vec<u16> = (0..n)
            .map(|i| {
                if r(15) == 0 {
                    r(70000) as u16
                } else if r(3) == 0 {
                    r(small + 1) as u16
                } else {
                    i as u16
                }
            })
            .collect();
        let marks: Vec<Mark> = (0..r(4))
            .map(|_| Mark {
                shard: r(10) as usize,
                symbol: if r(9) == 0 {
                    0xFFFF_FFFF
                } else {
                    r(5) as usize
                },
            })
            .collect();
        let targets: Vec<u16> = (0..r(4)).map(|_| r(small + 1) as u16).collect();
        let before = data.clone();
        let given: Vec<(u16, &[u8])> = idx
            .iter()
            .copied()
            .zip(data.iter().map(|d| &d[..]))
            .collect();
        let plan = code.plan(&given, &marks);
        note(
            &mut h,
            &format!(
                "{plan:?} {:?} {:?} {:?} {:?}",
                code.redundancy(&given),
                code.rebuild(&given, &targets)
                    .map(|v| v.iter().map(|b| b.to_vec()).collect::<Vec<_>>()),
                code.shard_len(len),
                code.capacity(len)
            ),
        );
        for c in [
            code.redundancy(&given).is_ok(),
            code.rebuild(&given, &targets).is_ok(),
            plan.is_ok(),
            code.encode(&given.iter().map(|g| g.1).collect::<Vec<_>>(), &targets)
                .is_ok(),
        ] {
            if c { ok += 1 } else { no += 1 }
        }
        for check in [ShareCheck::None, ShareCheck::Digest] {
            if let Ok(s) = Sharing::new(field, k, check) {
                let rep = s.report(&given);
                let sec = s.secret(&given);
                note(
                    &mut h,
                    &format!("{rep:?} {:?}", sec.as_ref().map(|b| b.to_vec())),
                );
                match (&rep, &sec) {
                    (Ok(ShareReport::Agree | ShareReport::Unchecked), Ok(_)) => ok += 1,
                    (Ok(ShareReport::Wrong(_) | ShareReport::Unknown), Err(CodeError::Check)) => {
                        ok += 1
                    }
                    (Err(a), Err(b)) => {
                        assert_eq!(a, b);
                        no += 1;
                    }
                    o => panic!("{o:?}"),
                }
                if let Ok(ShareReport::Wrong(w)) = &rep {
                    let rest: Vec<_> = given
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| !w.contains(i))
                        .map(|(_, g)| *g)
                        .collect();
                    assert!(s.secret(&rest).is_ok());
                }
                let made = s.more_shares(&given, &targets);
                assert!(made.is_err() || sec.is_ok());
            }
        }
        let mut m: Vec<(u16, &mut [u8])> = idx
            .iter()
            .copied()
            .zip(data.iter_mut().map(|d| &mut d[..]))
            .collect();
        let plain = code.correct(&mut m);
        drop(m);
        note(&mut h, &format!("{plain:?} {data:?}"));
        match &plain {
            Ok(Correction::Corrected(c)) => {
                let ch: Vec<usize> = data
                    .iter()
                    .zip(&before)
                    .map(|(a, b)| {
                        a.chunks(field.symbol_bytes())
                            .zip(b.chunks(field.symbol_bytes()))
                            .filter(|(x, y)| x != y)
                            .count()
                    })
                    .collect();
                assert_eq!(&ch, c);
                let g: Vec<(u16, &[u8])> = idx
                    .iter()
                    .copied()
                    .zip(data.iter().map(|d| &d[..]))
                    .collect();
                assert_eq!(code.redundancy(&g), Ok(Redundancy::Agrees));
            }
            _ => assert_eq!(data, before),
        }
        // a plan applied to other bytes, or by another code, is refused and changes nothing
        data = before.clone();
        if let Ok(Plan::Changes(ch)) = &plan {
            if n > 0 && !data[0].is_empty() {
                let was = data[0][0];
                data[0][0] ^= 1;
                let copy = data.clone();
                let mut m: Vec<(u16, &mut [u8])> = idx
                    .iter()
                    .copied()
                    .zip(data.iter_mut().map(|d| &mut d[..]))
                    .collect();
                assert!(code.apply(&mut m, ch).is_err(), "round {round}");
                drop(m);
                assert_eq!(data, copy);
                data[0][0] = was;
            }
            let mut m: Vec<(u16, &mut [u8])> = idx
                .iter()
                .copied()
                .zip(data.iter_mut().map(|d| &mut d[..]))
                .collect();
            assert!(Code::new(field, k + 1).map_or(true, |c| c.apply(&mut m, ch).is_err()));
            code.apply(&mut m, ch).unwrap();
            drop(m);
            let g: Vec<(u16, &[u8])> = idx
                .iter()
                .copied()
                .zip(data.iter().map(|d| &d[..]))
                .collect();
            assert_eq!(code.redundancy(&g), Ok(Redundancy::Agrees));
        }
        // cyclic
        let (d, p) = (r(7) as usize, r(6) as usize);
        let (fr, st) = (rng(&mut seed) as u32, rng(&mut seed) as u32 % 40);
        let st = if round % 7 == 0 {
            st.wrapping_neg()
        } else {
            st
        };
        if let Ok(c) = CyclicCode::new(field, d, p, fr, st) {
            let mut r = |n: u64| rng(&mut seed) % n;
            let m = if r(6) == 0 { r(12) as usize } else { d + p };
            let mut w: Vec<Vec<u8>> = (0..m)
                .map(|_| {
                    (0..if r(30) == 0 { r(4) as usize } else { 2 })
                        .map(|_| {
                            if r(20) == 0 {
                                255
                            } else {
                                r(4) as u8 & if field.symbol_bytes() == 2 { 1 } else { 3 }
                            }
                        })
                        .collect()
                })
                .collect();
            let lost: Vec<usize> = {
                let mut v: Vec<usize> = (0..r(4)).map(|_| r(13) as usize).collect();
                if r(4) != 0 {
                    v.sort();
                    v.dedup();
                }
                v
            };
            let b = w.clone();
            let v: Vec<&[u8]> = w.iter().map(|x| &x[..]).collect();
            let red = c.agrees(&v);
            let pl = c.plan(&v, &lost, &marks);
            let _ = c.encode(&v);
            for g in [red.is_ok(), pl.is_ok()] {
                if g { ok += 1 } else { no += 1 }
            }
            let mut mm: Vec<&mut [u8]> = w.iter_mut().map(|x| &mut x[..]).collect();
            let got = c.correct(&mut mm, &lost);
            drop(mm);
            note(&mut h, &format!("{got:?} {w:?} {:?}", c.generator()));
            match got {
                Ok(Correction::Corrected(_)) => {
                    let v: Vec<&[u8]> = w.iter().map(|x| &x[..]).collect();
                    assert_eq!(c.agrees(&v), Ok(true));
                }
                _ => assert_eq!(w, b),
            }
            let cw = c.words();
            let mut word: Vec<u16> = (0..m).map(|_| r(field.order() as u64 + 1) as u16).collect();
            let bw = word.clone();
            let mut room = vec![
                9u16;
                if r(9) == 0 {
                    r(20) as usize
                } else {
                    CyclicWords::room(p)
                }
            ];
            match cw.correct_word(&mut word, &lost, &mut room) {
                Ok(Some(_)) => {
                    let mut p = vec![0; c.parity()];
                    cw.encode_word(&word[..c.data()], &mut p).unwrap();
                    assert_eq!(p, word[c.data()..])
                }
                _ => assert_eq!(word, bw),
            }
        }
    }
    note(&mut h, &format!("{ok} {no}"));
    h
}
/// Sizes at the end of usize against 128-bit arithmetic; the number of checks.
pub fn sizes() -> u64 {
    let mut count = 0;
    let max = usize::MAX;
    for field in [Field::Gf256, Field::Gf2048, Field::Gf65536] {
        let w = field.symbol_bytes() as u128;
        for k in [1usize, 2, 3, 255, 256, 2047, 2048, 65535, 65536] {
            let Ok(code) = Code::new(field, k) else {
                continue;
            };
            for len in (0..70)
                .chain((0..70).map(|x| max - x))
                .chain((0..70).map(|x| max / k - 35.min(max / k) + x.min(35)))
            {
                let need = (len as u128).div_ceil(k as u128 * w) * w;
                let need = (need <= max as u128).then_some(need as usize);
                assert_eq!(code.shard_len(len), need, "{k} {len}");
                let cap = len as u128 / w * w * k as u128;
                let cap = (cap <= max as u128).then_some(cap as usize);
                assert_eq!(code.capacity(len), cap, "{k} {len}");
                count += 2;
            }
        }
        for check in [ShareCheck::None, ShareCheck::Digest] {
            let s = Sharing::new(field, 1, check).unwrap();
            let d = if check == ShareCheck::Digest {
                32u128.div_ceil(field.order().ilog2() as u128) * w
            } else {
                0
            };
            for len in (0..70).chain((0..70).map(|x| max - x)) {
                let t = len as u128 + d;
                let want = (len as u128 % w == 0 && t <= max as u128).then_some(t as usize);
                assert_eq!(s.share_len(len), want);
                count += 1;
            }
        }
    }
    for p in [0, 1, 2, 65535, max / 10, max / 10 + 1, max / 2, max] {
        let r = CyclicWords::room(p);
        assert!(r >= p);
        count += 1;
    }
    for (d, p) in [
        (max, 1),
        (1, max),
        (max, max),
        (max / 2 + 1, max / 2 + 1),
        (0, max),
    ] {
        assert_eq!(
            CyclicCode::new(Field::Gf256, d, p, 1, 1).err(),
            Some(CodeError::Shape)
        );
        let mut g = [0; 4];
        assert!(CyclicWords::new(Field::Gf256, d, p, 1, 1, &mut g).is_err());
        count += 2;
    }
    let code = Code::new(Field::Gf256, 2).unwrap();
    let s = [[1u8, 2], [3, 4], [5, 6], [7, 8]];
    let g: Vec<(u16, &[u8])> = (0..).zip(s.iter().map(|x| &x[..])).collect();
    for m in [
        Mark {
            shard: max,
            symbol: 0,
        },
        Mark {
            shard: 0,
            symbol: max,
        },
        Mark {
            shard: max,
            symbol: max,
        },
        Mark {
            shard: 4,
            symbol: 0,
        },
        Mark {
            shard: 0,
            symbol: 2,
        },
    ] {
        assert_eq!(code.plan(&g, &[m]).err(), Some(CodeError::Mark));
        count += 1;
    }
    count
}
#[unsafe(no_mangle)]
pub extern "C" fn probe_run(rounds: u32) -> u64 {
    run(u64::from(rounds))
}
#[unsafe(no_mangle)]
pub extern "C" fn probe_sizes() -> u64 {
    sizes()
}

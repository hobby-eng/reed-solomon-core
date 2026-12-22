//! Votes against every word that k of the holders give, in own slow arithmetic; the least number of
//! hostile shards that turns a vote; digests with every bit changed.
use reed_solomon_core::*;
use std::collections::{BTreeMap, BTreeSet};

fn mul8(a: u16, b: u16) -> u16 {
    let (mut a, mut p) = (a, 0);
    for bit in 0..8 {
        if b >> bit & 1 == 1 {
            p ^= a;
        }
        a <<= 1;
        if a & 0x100 != 0 {
            a ^= 0x11D;
        }
    }
    p
}
fn mul(w: usize, a: u16, b: u16) -> u16 {
    if w == 1 {
        return mul8(a, b);
    }
    let (a1, a0, b1, b0) = (a >> 8, a & 255, b >> 8, b & 255);
    let h = mul8(a1, b1);
    (mul8(a1, b0) ^ mul8(a0, b1) ^ mul8(2, h)) << 8 | (mul8(a0, b0) ^ mul8(128, h))
}
fn inv(w: usize, a: u16) -> u16 {
    let (mut r, mut p, mut e) = (1, a, if w == 1 { 254 } else { 65534 });
    while e > 0 {
        if e & 1 == 1 {
            r = mul(w, r, p);
        }
        p = mul(w, p, p);
        e >>= 1;
    }
    r
}
/// The symbols at `x` of the word through `points`.
fn at(w: usize, points: &[(u16, Vec<u16>)], x: u16) -> Vec<u16> {
    let mut out = vec![0; points[0].1.len()];
    for (i, (xi, y)) in points.iter().enumerate() {
        let (mut top, mut low) = (1, 1);
        for (j, (xj, _)) in points.iter().enumerate() {
            if i != j {
                top = mul(w, top, x ^ xj);
                low = mul(w, low, xi ^ xj);
            }
        }
        let c = mul(w, top, inv(w, low));
        for (o, y) in out.iter_mut().zip(y) {
            *o ^= mul(w, c, *y);
        }
    }
    out
}
fn subsets(n: usize, k: usize) -> Vec<Vec<usize>> {
    (0_u32..1 << n)
        .filter(|m| m.count_ones() as usize == k)
        .map(|m| (0..n).filter(|i| m >> i & 1 == 1).collect())
        .collect()
}
struct Rnd(u64);
impl Rnd {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n
    }
}
type Blocks = Vec<Option<Vec<u16>>>;
fn bytes(w: usize, s: &[u16]) -> Vec<u8> {
    s.iter()
        .flat_map(|v| v.to_be_bytes()[2 - w..].to_vec())
        .collect()
}
fn file(facts: SetFacts, index: u16, blocks: &Blocks, w: usize) -> Vec<u8> {
    let h = Header::new(facts, index).unwrap();
    let mut out = h.as_bytes().to_vec();
    for (n, b) in blocks.iter().enumerate() {
        match b {
            Some(s) => {
                let b = bytes(w, s);
                out.extend(&b);
                out.extend(h.block_checksum(n as u32, &b).to_be_bytes());
            }
            None => {
                let more = facts.block_len() as usize + 4;
                out.extend(vec![0x77; more])
            }
        }
    }
    out.extend(h.as_bytes());
    out.extend(h.trailer());
    out
}
fn main() {
    let mut r = Rnd(0x1234_5678_9ABC_DEF1);
    let (mut votes, mut accepted, mut open, mut silent, mut flipped, mut held) = (0, 0, 0, 0, 0, 0);
    let mut least: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for round in 0..6000 {
        let w = 1 + round % 2;
        let field = [Field::Gf256, Field::Gf65536][w - 1];
        let k = 1 + r.below(4);
        let n = k + r.below(8 - k + 1);
        let (symbols, blocks) = (1 + r.below(3), 1 + r.below(3));
        let mut indexes = BTreeSet::new();
        while indexes.len() < n {
            indexes.insert(if r.below(2) == 0 {
                r.below(n + 1)
            } else {
                r.below(field.order())
            } as u16);
        }
        let indexes: Vec<u16> = indexes.into_iter().collect();
        let small = r.below(2) == 0;
        let word = |r: &mut Rnd| -> Vec<(u16, Vec<u16>)> {
            (0..k)
                .map(|i| {
                    (
                        i as u16,
                        (0..symbols)
                            .map(|_| {
                                (if small {
                                    r.below(3)
                                } else {
                                    r.below(field.order())
                                }) as u16
                            })
                            .collect(),
                    )
                })
                .collect()
        };
        // per block an honest word and a hostile one, equal at k-1 of the held points in half the cases
        let words: Vec<_> = (0..blocks)
            .map(|_| {
                let good = word(&mut r);
                let bad = if r.below(2) == 0 {
                    word(&mut r)
                } else {
                    let mut p: Vec<_> = indexes
                        .iter()
                        .take(k)
                        .map(|&x| (x, at(w, &good, x)))
                        .collect();
                    let last = p.len() - 1;
                    let c = r.below(symbols);
                    p[last].1[c] ^= 1 + r.below(255) as u16;
                    p
                };
                (good, bad)
            })
            .collect();
        let facts = SetFacts::new(
            field,
            b"v",
            k,
            (k * symbols * blocks * w) as u64,
            (symbols * w) as u32,
            None,
        )
        .unwrap();
        let hostile = r.below(n + 1);
        let mut files: Vec<(u16, Blocks, bool)> = Vec::new();
        let mut who: Vec<usize> = (0..n).collect();
        for i in (1..n).rev() {
            who.swap(i, r.below(i + 1));
        }
        for (place, &i) in who.iter().enumerate() {
            let x = indexes[i];
            let honest: Blocks = words.iter().map(|(g, _)| Some(at(w, g, x))).collect();
            if place < hostile {
                for _ in 0..1 + r.below(2) {
                    let b = words
                        .iter()
                        .map(|(g, b)| match r.below(8) {
                            0 => None,
                            1 => {
                                let mut s = at(w, g, x);
                                s[r.below(symbols)] ^= 1 + r.below(200) as u16;
                                Some(s)
                            }
                            2 => Some(at(w, g, x)),
                            _ => Some(at(w, b, x)),
                        })
                        .collect();
                    files.push((x, b, false));
                }
                if r.below(2) == 0 {
                    files.push((x, honest, true));
                }
            } else {
                files.push((x, honest.clone(), true));
                if r.below(6) == 0 {
                    files.push((x, honest, true));
                }
            }
        }
        for i in (1..files.len()).rev() {
            files.swap(i, r.below(i + 1));
        }
        let raw: Vec<Vec<u8>> = files
            .iter()
            .map(|(x, b, _)| file(facts, *x, b, w))
            .collect();
        let views: Vec<&[u8]> = raw.iter().map(Vec::as_slice).collect();
        let pile = Pile::new(&views).unwrap();
        assert_eq!(pile.sets().len(), 1);
        let set = &pile.sets()[0];
        let work = set.vote_work().unwrap();
        assert!(
            work == 0
                || matches!(set.vote(Some(work - 1)), Err(SetError::Work { needed }) if needed == work)
        );
        let vote = set.vote(Some(work)).unwrap();
        assert!(vote.steps() <= work);
        votes += 1;
        // the same by hand
        let mut named: BTreeSet<(usize, u64)> = BTreeSet::new();
        let mut left: Vec<u64> = Vec::new();
        for b in 0..blocks {
            let mut copies: BTreeMap<u16, Vec<(usize, &Vec<u16>)>> = BTreeMap::new();
            for (p, (x, f, _)) in files.iter().enumerate() {
                if let Some(s) = &f[b] {
                    copies.entry(*x).or_default().push((p, s));
                }
            }
            let (holders, disputed): (Vec<_>, Vec<_>) = copies
                .iter()
                .partition(|(_, c)| c.windows(2).all(|p| p[0].1 == p[1].1));
            let holders: Vec<(u16, Vec<u16>)> =
                holders.iter().map(|(x, c)| (**x, c[0].1.clone())).collect();
            let m = holders.len();
            if m < k {
                continue;
            }
            let mut fits: BTreeMap<Vec<Vec<u16>>, Vec<(usize, u64)>> = BTreeMap::new();
            let mut agree = false;
            for chosen in subsets(m, k) {
                let base: Vec<_> = chosen.iter().map(|&i| holders[i].clone()).collect();
                let wrong: Vec<u16> = holders
                    .iter()
                    .filter(|(x, s)| at(w, &base, *x) != *s)
                    .map(|h| h.0)
                    .collect();
                agree |= wrong.is_empty();
                let mut out: Vec<(usize, u64)> = files
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| wrong.contains(&f.0) && f.1[b].is_some())
                    .map(|(p, _)| (p, b as u64))
                    .collect();
                let mut u = 0;
                for (x, c) in &disputed {
                    let own = at(w, &base, **x);
                    let differ: Vec<_> = c
                        .iter()
                        .filter(|c| *c.1 != own)
                        .map(|c| (c.0, b as u64))
                        .collect();
                    u += usize::from(differ.len() == c.len());
                    out.extend(differ);
                }
                if 2 * wrong.len() + u <= m - k {
                    fits.insert((0..k as u16).map(|x| at(w, &base, x)).collect(), out);
                }
            }
            assert!(fits.len() <= 1);
            if let Some((found, out)) = fits.into_iter().next() {
                accepted += 1;
                named.extend(out);
                let good: Vec<Vec<u16>> = (0..k as u16).map(|x| at(w, &words[b].0, x)).collect();
                // the distinct shards that hold the block, and those with a copy that is not the honest one
                let present = copies.len();
                let bad = copies
                    .iter()
                    .filter(|(x, c)| {
                        let g = at(w, &words[b].0, **x);
                        c.iter().any(|c| *c.1 != g)
                    })
                    .count();
                if found != good {
                    flipped += 1;
                    let e = least.entry((present - k, k)).or_insert(usize::MAX);
                    *e = (*e).min(bad);
                    assert!(bad > (present - k) / 2, "a minority turned a vote");
                } else {
                    held += 1;
                }
            } else if !agree {
                left.push(b as u64);
                open += 1
            } else {
                silent += 1
            }
        }
        let got: BTreeSet<(usize, u64)> = vote
            .outvoted()
            .iter()
            .flat_map(|o| vote.outvoted_blocks(o.position).map(|b| (o.position, b)))
            .collect();
        assert_eq!(got, named, "k {k} n {n}");
        assert_eq!(vote.undecided_blocks().collect::<Vec<_>>(), left);
        assert_eq!(
            (vote.undecided(), vote.first_undecided()),
            (left.len() as u64, left.first().copied())
        );
        for o in vote.outvoted() {
            let l: Vec<_> = vote.outvoted_blocks(o.position).collect();
            assert_eq!((o.blocks, o.first), (l.len() as u64, l[0]));
        }
        // the set without them is judged as the documents say: what is left either rebuilds or is refused
        if !got.is_empty() && left.is_empty() {
            let names: Vec<usize> = vote.outvoted().iter().map(|o| o.position).collect();
            let _ = set.without(&names).unwrap().rebuild(None);
        }
        if let Ok(x) = set.rebuild(None) {
            assert_eq!(x.steps, set.rebuild_work().unwrap());
        }
    }
    println!(
        "votes {votes}: blocks accepted {accepted} ({held} honest, {flipped} hostile), open {open}, silent {silent}"
    );
    println!("least hostile shards that turned a block, by (spares, k): {least:?}");
    digests();
}

fn digests() {
    let mut count = 0;
    for length in [0_usize, 1, 31, 32, 33, 64, 100] {
        let data: Vec<u8> = (0..length).map(|i| (i * 37 + 5) as u8).collect();
        let good =
            SetFacts::for_data(Field::Gf256, b"d", 2, &data, 16, DataDigest::Sha256).unwrap();
        let stated = *good.digest().unwrap();
        let shards: Vec<Vec<u8>> = {
            let s = good.shard_len() as usize;
            let mut p = data.clone();
            p.resize(2 * s, 0);
            p.chunks(s.max(1))
                .map(<[u8]>::to_vec)
                .chain([vec![], vec![]])
                .take(2)
                .collect()
        };
        for bit in 0..257 {
            let mut d = stated;
            if bit < 256 {
                d[bit / 8] ^= 1 << (bit % 8);
            }
            let facts = SetFacts::new(Field::Gf256, b"d", 2, length as u64, 16, Some(d)).unwrap();
            let files: Vec<Buffer> = (0..2)
                .map(|i| {
                    Header::new(facts, i as u16)
                        .unwrap()
                        .file(&shards[i])
                        .unwrap()
                })
                .collect();
            let views: Vec<&[u8]> = files.iter().map(|f| f.as_slice()).collect();
            let pile = Pile::new(&views).unwrap();
            let set = &pile.sets()[0];
            let mut out = vec![0xA5; length];
            let into = set.rebuild_into(&mut out, None);
            let made = facts.files(&data, &[0, 1, 2]);
            let mut room = vec![vec![0xA5; facts.file_len() as usize]; 2];
            let mut outs: Vec<&mut [u8]> = room.iter_mut().map(Vec::as_mut_slice).collect();
            let wrote = facts.files_into(&data, &[1, 5], &mut outs);
            if bit == 256 {
                let r = set.rebuild(None).unwrap();
                assert!(
                    *r.data == *data
                        && r.digest == DigestCheck::Matched(stated)
                        && out == data
                        && into.unwrap().digest == r.digest
                );
                assert!(
                    made.unwrap()[..2]
                        .iter()
                        .zip(&files)
                        .all(|(a, b)| **a == **b)
                        && wrote.is_ok()
                );
            } else {
                assert_eq!(
                    set.rebuild(None).unwrap_err(),
                    SetError::Digest {
                        stated: d,
                        found: stated
                    }
                );
                assert_eq!(
                    into.unwrap_err(),
                    SetError::Digest {
                        stated: d,
                        found: stated
                    }
                );
                assert!(out.iter().all(|&b| b == 0));
                assert_eq!(
                    (made.unwrap_err(), wrote.unwrap_err()),
                    (FileError::Digest, FileError::Digest)
                );
                assert!(room.iter().flatten().all(|&b| b == 0xA5));
            }
            count += 1;
        }
    }
    println!("digests: {count} statements, every changed bit refused, the right one taken");
}

use aud021::arithmetic::*;
use reed_solomon_core::*;
use std::collections::HashMap;
fn secrecy(field: Field, poly: u32, k: usize, wide: bool) -> u64 {
    // every secret, every choice of random symbols: any k-1 shares are uniform and the same for every secret,
    // any k give the secret; the shares are those of the polynomial through (0, secret), (1..k-1, random)
    let q = field.order() as u16;
    let n = q as usize - 1;
    let s = Sharing::new(field, k, ShareCheck::None).unwrap();
    let numbers: Vec<u16> = (1..=n as u16).collect();
    let mut views: Vec<HashMap<(u32, Vec<u8>), u64>> = Vec::new();
    let total = (q as usize).pow(k as u32 - 1);
    let mut calls = 0;
    for secret in 0..q {
        let mut seen = HashMap::new();
        for r in 0..total {
            // `wide`: bytes with bits above the field, which must be cut off
            let rnd = word(q, k - 1, r);
            let sh = s
                .share(
                    &[secret as u8],
                    |o| {
                        assert_eq!(o.len(), k - 1);
                        for (o, &x) in o.iter_mut().zip(&rnd) {
                            *o = x as u8 | if wide { !(q as u8 - 1) } else { 0 };
                        }
                    },
                    &numbers,
                )
                .unwrap();
            calls += 1;
            // independent Lagrange at every point
            let pts: Vec<(u16, u16)> = std::iter::once((0, secret))
                .chain((1..k as u16).zip(rnd.iter().copied()))
                .collect();
            for (&t, b) in numbers.iter().zip(&sh) {
                let mut v = 0;
                for &(x, y) in &pts {
                    let (mut num, mut den) = (1, 1);
                    for &(z, _) in &pts {
                        if z != x {
                            num = mul(poly, num, t ^ z);
                            den = mul(poly, den, x ^ z);
                        }
                    }
                    let inv = (1..q).find(|&i| mul(poly, i, den) == 1).unwrap();
                    v ^= mul(poly, y, mul(poly, num, inv));
                }
                assert_eq!(b[0], v as u8);
            }
            for mask in 0u32..1 << n {
                let picked: Vec<usize> = (0..n).filter(|i| mask >> i & 1 == 1).collect();
                if picked.len() == k {
                    let g: Vec<(u16, &[u8])> =
                        picked.iter().map(|&i| (numbers[i], &sh[i][..])).collect();
                    if r % 5 == 0 {
                        assert_eq!(s.secret(&g).unwrap()[0], secret as u8);
                    }
                }
                if picked.len() == k - 1 {
                    *seen
                        .entry((mask, picked.iter().map(|&i| sh[i][0]).collect::<Vec<u8>>()))
                        .or_insert(0) += 1;
                }
            }
        }
        assert!(seen.values().all(|&c| c == 1), "k-1 shares are not uniform");
        views.push(seen);
    }
    assert!(
        views.windows(2).all(|w| w[0] == w[1]),
        "k-1 shares tell the secret"
    );
    calls
}
fn rng(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}
fn main() {
    let four = Field::binary(2, None).unwrap();
    let eight = Field::binary(3, None).unwrap();
    for k in 1..=3 {
        println!("GF(4) k {k}: {} sharings", secrecy(four, 7, k, k % 2 == 0));
    }
    for k in 1..=4 {
        println!(
            "GF(8) k {k}: {} sharings",
            secrecy(eight, 0xB, k, k % 2 == 0)
        );
    }
    // the largest share count
    let mut seed = 0x1234_5678_9abc_def1u64;
    for (name, field) in [
        ("GF(4)", four),
        ("GF(8)", eight),
        ("GF(16)", Field::binary(4, None).unwrap()),
        ("AES", Field::binary(8, Some(0x11B)).unwrap()),
        ("Gf256", Field::Gf256),
        ("GF(512)", Field::binary(9, None).unwrap()),
    ] {
        let n = field.order() - 1;
        let w = field.symbol_bytes();
        assert_eq!(
            Sharing::new(field, n + 1, ShareCheck::None).err(),
            Some(CodeError::Threshold)
        );
        for check in [ShareCheck::None, ShareCheck::Digest] {
            for k in [1, 2, n / 2, n - 1, n] {
                if k == 0 {
                    continue;
                }
                let s = Sharing::new(field, k, check).unwrap();
                let mut secret = vec![0u8; 3 * w];
                for b in &mut secret {
                    *b = rng(&mut seed) as u8;
                }
                for c in secret.chunks_mut(w) {
                    c[0] &= ((field.order() - 1) >> (8 * (w - 1))) as u8;
                }
                let numbers: Vec<u16> = (1..=n as u16).collect();
                let sh = s
                    .share(
                        &secret,
                        |o| o.iter_mut().for_each(|b| *b = rng(&mut seed) as u8),
                        &numbers,
                    )
                    .unwrap();
                assert!(
                    s.share(&secret, |_| (), &{
                        let mut m = numbers.clone();
                        m.push(n as u16 + 1);
                        m
                    })
                    .err()
                        == Some(CodeError::Index)
                );
                let g: Vec<(u16, &[u8])> = numbers
                    .iter()
                    .copied()
                    .zip(sh.iter().map(|b| &b[..]))
                    .collect();
                assert_eq!(&s.secret(&g).unwrap()[..], &secret[..]);
                assert_eq!(&s.secret(&g[n - k..]).unwrap()[..], &secret[..]);
                if k == n && check == ShareCheck::Digest {
                    let mut bad: Vec<Vec<u8>> = sh.iter().map(|b| b.to_vec()).collect();
                    bad[n - 1][0] ^= 1;
                    let g: Vec<(u16, &[u8])> = numbers
                        .iter()
                        .copied()
                        .zip(bad.iter().map(|b| &b[..]))
                        .collect();
                    assert_eq!(s.secret(&g).err(), Some(CodeError::Check));
                    assert_eq!(s.report(&g), Ok(ShareReport::Unknown));
                }
            }
        }
        println!("{name}: thresholds up to {n} of {n}");
    }
    // digests of every degree, for Python: threshold 1 shares are secret and digest
    for degree in 2..=16u8 {
        let f = Field::binary(degree, None).unwrap();
        let s = Sharing::new(f, 1, ShareCheck::Digest).unwrap();
        let secret = if f.symbol_bytes() == 1 {
            vec![1, 2, 3]
        } else {
            vec![0, 1, 1, 2]
        };
        let sh = s.share(&secret, |_| (), &[1]).unwrap();
        println!("digest {degree} {} {}", hex(&secret), hex(&sh[0]));
    }
    frame();
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn frame() {
    // Two holders of a 3-of-5 sharing, fewer than the threshold, know only the numbers of all shares.
    let (poly, field) = (0x11B, Field::binary(8, Some(0x11B)).unwrap());
    for check in [ShareCheck::None, ShareCheck::Digest] {
        let s = Sharing::new(field, 3, check).unwrap();
        let secret = *b"a synthetic key!";
        let mut seed = 77u64;
        let sh = s
            .share(
                &secret,
                |o| o.iter_mut().for_each(|b| *b = rng(&mut seed) as u8),
                &[1, 2, 3, 4, 5],
            )
            .unwrap();
        let mut sh: Vec<Vec<u8>> = sh.iter().map(|b| b.to_vec()).collect();
        // D(x) = c (x - 1)(x - 2): zero at the honest shares 1 and 2; the holders of 4 and 5 add it to theirs.
        let len = sh[0].len();
        for t in [4u16, 5] {
            let d = mul(poly, 0x5A, mul(poly, t ^ 1, t ^ 2)) as u8;
            for at in 0..len {
                sh[t as usize - 1][at] ^= d;
            }
        }
        let g: Vec<(u16, &[u8])> = (1..).zip(sh.iter().map(|b| &b[..])).collect();
        let report = s.report(&g).unwrap();
        print!(
            "3 of 5, shares 4 and 5 altered, {check:?}: secret() = {:?}, report = {report:?}",
            s.secret(&g).map(|_| ())
        );
        if let ShareReport::Wrong(w) = &report {
            let rest: Vec<(u16, &[u8])> = g
                .iter()
                .enumerate()
                .filter(|(i, _)| !w.contains(i))
                .map(|(_, x)| *x)
                .collect();
            let opened = s.secret(&rest).unwrap();
            print!(
                "; without it the rest open {} (the secret is {})",
                hex(&opened),
                hex(&secret)
            );
        }
        println!();
    }
}

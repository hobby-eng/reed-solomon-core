use aud021::arithmetic::mul;
use reed_solomon_core::*;
fn rng(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}
fn main() {
    // `bad` holders, fewer than k, know only the share numbers. They add D to their own shares, where D has degree
    // below k and the roots 0 (so the secret and its digest stay) and some honest numbers.
    let mut seed = 5u64;
    for (k, n, bad) in [
        (3usize, 4u16, 2u16),
        (4, 5, 3),
        (4, 6, 3),
        (5, 7, 3),
        (5, 6, 2),
    ] {
        let s = Sharing::new(Field::Gf256, k, ShareCheck::Digest).unwrap();
        let secret = b"synthetic secret";
        let mut sh: Vec<Vec<u8>> = s
            .share(
                secret,
                |o| o.iter_mut().for_each(|b| *b = rng(&mut seed) as u8),
                &(1..=n).collect::<Vec<_>>(),
            )
            .unwrap()
            .iter()
            .map(|b| b.to_vec())
            .collect();
        let clean = sh.clone();
        let honest = n - bad;
        let kept: Vec<u16> = (1..honest).collect();
        assert!(
            1 + kept.len() <= k - 1 && (bad as usize) < k,
            "{k} {n} {bad}"
        );
        for t in honest + 1..=n {
            let d = kept
                .iter()
                .fold(mul(0x11D, 0x5A, t), |p, &h| mul(0x11D, p, t ^ h)) as u8;
            for b in &mut sh[t as usize - 1] {
                *b ^= d;
            }
        }
        assert!(sh[..honest as usize] == clean[..honest as usize]);
        let g: Vec<(u16, &[u8])> = (1..).zip(sh.iter().map(|b| &b[..])).collect();
        let r = s.report(&g).unwrap();
        let rest = if let ShareReport::Wrong(w) = &r {
            Some(
                s.secret(
                    &g.iter()
                        .enumerate()
                        .filter(|(i, _)| !w.contains(i))
                        .map(|(_, x)| *x)
                        .collect::<Vec<_>>(),
                )
                .unwrap()[..]
                    == secret[..],
            )
        } else {
            None
        };
        assert_eq!(r, ShareReport::Wrong(vec![usize::from(honest) - 1]));
        assert_eq!(rest, Some(true), "the shares left open the secret");
        println!(
            "digest, {k} of {n}: shares {:?} altered, report {r:?} (place {} is share {honest}, untouched); the rest open the secret: {rest:?}",
            (honest + 1..=n).collect::<Vec<_>>(),
            honest - 1
        );
    }
}

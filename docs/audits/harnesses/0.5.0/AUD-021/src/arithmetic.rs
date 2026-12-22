//! Independent arithmetic: carry-less product, then long division by the polynomial.
pub fn mul(poly: u32, a: u16, b: u16) -> u16 {
    let deg = 31 - poly.leading_zeros();
    let mut w: u64 = 0;
    for i in 0..16 {
        if b >> i & 1 == 1 {
            w ^= u64::from(a) << i;
        }
    }
    for i in (deg..40).rev() {
        if w >> i & 1 == 1 {
            w ^= u64::from(poly) << (i - deg);
        }
    }
    w as u16
}
pub fn pow(poly: u32, a: u16, n: u64) -> u16 {
    let mut r = 1;
    for _ in 0..n {
        r = mul(poly, r, a);
    }
    r
}
/// all code words of the evaluation code at `points`
pub fn eval_words(poly: u32, q: u16, k: usize, points: &[u16]) -> Vec<Vec<u16>> {
    let total = (q as usize).pow(k as u32);
    (0..total)
        .map(|mut t| {
            let c: Vec<u16> = (0..k)
                .map(|_| {
                    let d = (t % q as usize) as u16;
                    t /= q as usize;
                    d
                })
                .collect();
            points
                .iter()
                .map(|&x| c.iter().rev().fold(0, |s, &a| mul(poly, s, x) ^ a))
                .collect()
        })
        .collect()
}
/// generator from x^parity down
pub fn generator(poly: u32, q: u16, parity: usize, first: u64, step: u64) -> Vec<u16> {
    let ord = u64::from(q) - 1;
    let beta = pow(poly, 2, step % ord);
    let mut g = vec![1u16];
    for i in 0..parity as u64 {
        let root = pow(poly, beta, (first % ord + i) % ord);
        let mut h = g.clone();
        h.push(0);
        for (j, &c) in g.iter().enumerate() {
            h[j + 1] ^= mul(poly, c, root);
        }
        g = h;
    }
    g
}
pub fn cyc_words(poly: u32, q: u16, data: usize, g: &[u16]) -> Vec<Vec<u16>> {
    let parity = g.len() - 1;
    let total = (q as usize).pow(data as u32);
    (0..total)
        .map(|mut t| {
            let mut w: Vec<u16> = (0..data)
                .map(|_| {
                    let d = (t % q as usize) as u16;
                    t /= q as usize;
                    d
                })
                .collect();
            let d = w.clone();
            w.extend(vec![0; parity]);
            for i in 0..data {
                let f = w[i];
                if f != 0 {
                    for (j, &c) in g.iter().enumerate() {
                        w[i + j] ^= mul(poly, c, f);
                    }
                }
            }
            let mut out = d;
            out.extend_from_slice(&w[data..]);
            out
        })
        .collect()
}
pub fn index(q: u16, w: &[u16]) -> usize {
    w.iter().fold(0, |s, &x| s * q as usize + x as usize)
}
pub fn word(q: u16, n: usize, mut i: usize) -> Vec<u16> {
    let mut w = vec![0; n];
    for s in w.iter_mut().rev() {
        *s = (i % q as usize) as u16;
        i /= q as usize;
    }
    w
}
/// for a mask of erased places: table received word -> code word index+1 within 2e+s<=r
pub fn table(q: u16, n: usize, r: usize, words: &[Vec<u16>], mask: usize) -> Vec<u32> {
    let size = (q as usize).pow(n as u32);
    let mut t = vec![0u32; size];
    let s = mask.count_ones() as usize;
    if s > r {
        return t;
    }
    let e = (r - s) / 2;
    for (ci, c) in words.iter().enumerate() {
        let mut w = c.clone();
        fill(q, n, &mut w, 0, mask, e, ci as u32 + 1, &mut t);
    }
    t
}
fn fill(
    q: u16,
    n: usize,
    w: &mut Vec<u16>,
    at: usize,
    mask: usize,
    e: usize,
    id: u32,
    t: &mut [u32],
) {
    if at == n {
        let i = index(q, w);
        assert!(t[i] == 0 || t[i] == id, "two code words within the bound");
        t[i] = id;
        return;
    }
    let own = w[at];
    for v in 0..q {
        w[at] = v;
        if mask >> at & 1 == 1 || v == own {
            fill(q, n, w, at + 1, mask, e, id, t);
        } else if e > 0 {
            fill(q, n, w, at + 1, mask, e - 1, id, t);
        }
    }
    w[at] = own;
}

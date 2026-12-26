//! Random piles of shard files whose checksums hold and whose facts an attacker chose: spliced
//! ends, forged header fields, huge counts, shared identifiers, repeated and disputing files.
use reed_solomon_core::*;
use std::collections::BTreeMap;

pub struct Rnd(pub u64);
impl Rnd {
    pub fn b(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % n
    }
}
/// Bitwise CRC-32C of its own.
pub fn crc(bytes: &[&[u8]]) -> u32 {
    let mut c = !0_u32;
    for b in bytes.iter().flat_map(|p| p.iter()) {
        c ^= u32::from(*b);
        for _ in 0..8 {
            c = c >> 1 ^ (0x82F6_3B78 & 0_u32.wrapping_sub(c & 1));
        }
    }
    !c
}
fn note(h: &mut u64, text: &str) {
    for b in text.bytes() {
        *h = (*h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
    }
}
pub type Tally = BTreeMap<String, u64>;
fn kind<T>(r: &Result<T, SetError>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => format!("{e:?}")
            .split([' ', '{', '('])
            .next()
            .unwrap()
            .into(),
    }
}
const FILL: u8 = 0xA5;
const LIMIT: Option<u128> = Some(1 << 26);

fn trailer(h: usize) -> Vec<u8> {
    let mut t = b"SHRT".to_vec();
    t.extend((h as u32).to_be_bytes());
    let c = crc(&[&t]);
    t.extend(c.to_be_bytes());
    t
}
/// A header's bytes with some fields replaced and a checksum that holds.
fn forged(r: &mut Rnd, from: &[u8]) -> Vec<u8> {
    let mut h = from.to_vec();
    let id = usize::from(h[7]);
    let edge = [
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
        1 << 31,
        u32::MAX - 1,
        u32::MAX,
    ];
    let long = [
        0,
        1,
        (1 << 31) - 1,
        1 << 32,
        (1 << 61) - 1,
        1 << 61,
        1 << 63,
        u64::MAX - 1,
        u64::MAX,
    ];
    for _ in 0..=r.b(2) {
        match r.b(8) {
            0 => h[4] = r.b(4) as u8,
            1 => h[5] = r.b(5) as u8,
            2 => h[6] = r.b(4) as u8,
            3 => h[7] = r.b(40) as u8,
            4 => h[8 + id..12 + id].copy_from_slice(&edge[r.b(13) as usize].to_be_bytes()),
            5 => h[12 + id..16 + id].copy_from_slice(&edge[r.b(13) as usize].to_be_bytes()),
            6 => h[16 + id..24 + id].copy_from_slice(&long[r.b(9) as usize].to_be_bytes()),
            _ => h[24 + id..28 + id].copy_from_slice(&edge[r.b(13) as usize].to_be_bytes()),
        }
    }
    let end = h.len() - 4;
    let c = crc(&[&h[..end]]);
    h[end..].copy_from_slice(&c.to_be_bytes());
    h
}
/// The body of a shard file by hand: every block with a checksum that holds.
fn blocks(head: &[u8], size: usize, shard: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (n, b) in shard.chunks(size.max(1)).enumerate() {
        out.extend(b);
        out.extend(crc(&[&head[head.len() - 4..], &(n as u32).to_be_bytes(), b]).to_be_bytes());
    }
    out
}

/// One pile; `measure` is told the bytes given and the pile before it is read.
pub fn round(r: &mut Rnd, tally: &mut Tally, h: &mut u64) {
    let mut say = |name: String| *tally.entry(name).or_default() += 1;
    let field = [Field::Gf256, Field::Gf65536][r.b(2) as usize];
    let w = field.symbol_bytes();
    let k = 1 + r.b(4) as usize;
    let block = (1 + r.b(6) as usize) * w;
    let n = r.b(50) as usize;
    let data: Vec<u8> = (0..n).map(|_| r.b(256) as u8).collect();
    let id: &[u8] = if r.b(2) == 0 { b"a" } else { &[7; 32] };
    let digest = [DataDigest::None, DataDigest::Sha256][r.b(2) as usize];
    let facts = SetFacts::for_data(field, id, k, &data, block as u32, digest).unwrap();
    let count = k + r.b(6) as usize;
    let mut own: Vec<u16> = Vec::new();
    while own.len() < count {
        let i = if r.b(3) == 0 {
            r.b(field.order() as u64)
        } else {
            r.b(12)
        } as u16;
        if !own.contains(&i) {
            own.push(i);
        }
    }
    let whole: Vec<Vec<u8>> = facts
        .files(&data, &own)
        .unwrap()
        .iter()
        .map(|b| b.to_vec())
        .collect();
    let hl = Header::new(facts, 0).unwrap().as_bytes().len();
    let mut files = whole.clone();
    let mut honest = true;
    // Facts an attacker chose, under the same identifier.
    let big = [
        1,
        2,
        0xFFFF,
        1 << 31,
        1 << 32,
        (1 << 33) - 1,
        1 << 40,
        (1 << 61) - 1,
        1 << 62,
        u64::MAX / 2,
        u64::MAX - 4096,
    ];
    for _ in 0..r.b(5) {
        honest = false;
        let at = r.b(count as u64) as usize;
        match r.b(9) {
            // Facts of any size, with the front of a file.
            0 | 1 => {
                let kk = [1, 2, 3, 255, 256, 65535, 65536][r.b(7) as usize];
                let bl = [1, 2, 4, 1 << 16, 1 << 31, u32::MAX - 1, u32::MAX][r.b(7) as usize];
                let d = (r.b(4) == 0).then_some([3; 32]);
                let Ok(f) = SetFacts::new(field, id, kk, big[r.b(11) as usize], bl, d) else {
                    continue;
                };
                for i in 0..=r.b(4) {
                    let head = Header::new(f, i as u16).unwrap();
                    let mut file = head.as_bytes().to_vec();
                    let body: Vec<u8> = (0..r.b(40)).map(|_| r.b(2) as u8).collect();
                    file.extend(blocks(head.as_bytes(), bl as usize, &body));
                    if r.b(2) == 0 {
                        file.extend(head.as_bytes());
                        file.extend(head.trailer());
                    }
                    files.push(file);
                }
            }
            // A header with a forged field, at one end or at both.
            2 => {
                let head = forged(r, &whole[at][..hl]);
                files[at] = whole[at].clone();
                let end = files[at].len() - 12 - hl;
                let which = r.b(3);
                if which != 1 {
                    files[at][..hl].copy_from_slice(&head);
                }
                if which != 0 {
                    files[at][end..end + hl].copy_from_slice(&head);
                }
            }
            // A changed shard in a file whose checksums hold, in place or beside the right one.
            3 | 4 => {
                let Ok(read) = ShardFile::read(&whole[at]) else {
                    continue;
                };
                let head = *read.header();
                let mut shard: Vec<u8> = Vec::new();
                for b in 0..facts.blocks() as u32 {
                    let Some(Block::Intact(x)) = read.block(b) else {
                        panic!()
                    };
                    shard.extend(x);
                }
                if shard.is_empty() {
                    continue;
                }
                for _ in 0..=r.b(3) {
                    let p = r.b(shard.len() as u64) as usize;
                    shard[p] ^= 1 + r.b(255) as u8;
                }
                let mut file = head.as_bytes().to_vec();
                file.extend(blocks(head.as_bytes(), block, &shard));
                file.extend(head.as_bytes());
                file.extend(trailer(hl));
                assert_eq!(file, *head.file(&shard).unwrap());
                if r.b(2) == 0 {
                    files[at] = file
                } else {
                    files.push(file)
                }
            }
            // Two files in one, a file twice, and files cut, damaged or lengthened.
            5 => {
                let other = r.b(count as u64) as usize;
                let more = whole[other].clone();
                files[at].extend(more);
            }
            6 => files.push(whole[at].clone()),
            7 => {
                let l = files[at].len() as u64;
                files[at].truncate(r.b(l + 1) as usize);
            }
            _ => {
                let l = files[at].len() as u64;
                if l > 0 {
                    files[at][r.b(l) as usize] ^= 1 + r.b(255) as u8
                }
            }
        }
    }
    let views: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let pile = Pile::new(&views).unwrap();
    for reading in pile.readings() {
        match reading {
            Ok(f) => {
                say("file read".into());
                let s = f.survey();
                assert_eq!(s.intact + s.damaged + s.missing, f.header().set().blocks());
                note(h, &format!("{:?} {s:?}", f.header()));
            }
            Err(e) => {
                say(format!("file {e:?}"));
                note(h, &format!("{e:?}"))
            }
        }
    }
    for set in pile.sets() {
        say("set".into());
        if set.id_shared() {
            say("set of a shared identifier".into())
        }
        if !set.disputes().is_empty() {
            say("set with a dispute".into())
        }
        if set.facts().blocks() > 1 << 20 {
            say("set of over 2^20 blocks".into())
        }
        check(set, &files, r, &mut say, h);
        if honest {
            assert_eq!(*set.rebuild(LIMIT).unwrap().data, *data)
        }
        if let Ok(left) = set.without(&[r.b(files.len() as u64) as usize]) {
            check(&left, &files, r, &mut say, h);
        }
    }
}

fn check(
    set: &FileSet<'_>,
    files: &[Vec<u8>],
    r: &mut Rnd,
    say: &mut dyn FnMut(String),
    h: &mut u64,
) {
    let facts = *set.facts();
    note(
        h,
        &format!(
            "{:?} {:?} {:?}",
            set.coverage(),
            set.disputes(),
            set.members()
        ),
    );
    let runs: Vec<_> = set.stretches().unwrap().take(5000).collect();
    assert!(runs.len() < 5000);
    note(h, &format!("{runs:?}"));
    // The vote: never above its bound, refused one step below it.
    let bound = set.vote_work().unwrap();
    let vote = set.vote(Some(bound)).unwrap();
    assert!(vote.steps() <= bound, "vote {} of {bound}", vote.steps());
    if vote.steps() > 0 {
        say("vote with steps".into())
    }
    if vote.steps() == bound && bound > 0 {
        say("vote that takes its whole bound".into())
    }
    if bound > 0 {
        assert_eq!(
            set.vote(Some(bound - 1)).err(),
            Some(SetError::Work { needed: bound })
        )
    }
    if !vote.outvoted().is_empty() {
        say("vote that names a file".into())
    }
    if vote.undecided() > 0 {
        say("vote that leaves a block open".into())
    }
    note(h, &format!("{vote:?} {bound}"));
    let small = facts.data_len() <= 4096 && facts.file_len() <= 1 << 16;
    // The rebuild: its steps are its work, and the data is that of every undisputed block.
    let work = set.rebuild_work();
    let built = set.rebuild(LIMIT);
    say(format!("rebuild {}", kind(&built)));
    note(
        h,
        &format!(
            "{work:?} {:?}",
            built
                .as_ref()
                .map(|b| (b.data.to_vec(), b.digest, b.bare, b.steps))
        ),
    );
    if let Ok(b) = &built {
        assert_eq!(Ok(b.steps), work);
        if b.steps > 0 {
            assert_eq!(
                set.rebuild(Some(b.steps - 1)).err(),
                Some(SetError::Work { needed: b.steps })
            )
        }
        let mut shown: Vec<u16> = set.members().iter().map(|m| m.index).collect();
        shown.sort_unstable();
        shown.dedup();
        let right = facts.files(&b.data, &shown).unwrap();
        let disputed: BTreeMap<u16, Vec<u64>> = shown
            .iter()
            .map(|&i| (i, set.disputed_blocks(i).collect()))
            .collect();
        for m in set.members() {
            let file = ShardFile::read(&files[m.position]).unwrap();
            let good = ShardFile::read(&right[shown.binary_search(&m.index).unwrap()]).unwrap();
            for n in 0..facts.blocks() as u32 {
                if let Some(Block::Intact(x)) = file.block(n)
                    && !disputed[&m.index].contains(&u64::from(n))
                {
                    assert_eq!(
                        Some(Block::Intact(x)),
                        good.block(n),
                        "a block that disagrees with the data"
                    );
                }
            }
        }
        say("rebuild held against every block".into());
    }
    if small {
        let mut out = vec![FILL; facts.data_len() as usize];
        let got = set.rebuild_into(&mut out, LIMIT);
        match (&built, &got) {
            (Ok(b), Ok(g)) => {
                assert_eq!(*b.data, *out);
                assert_eq!((b.steps, b.bare, b.digest), (g.steps, g.bare, g.digest))
            }
            (Err(a), Err(b)) => {
                assert_eq!(a, b);
                left(b, &[&out])
            }
            _ => panic!(),
        }
    }
    let order = facts.code().field().order() as u64;
    let asked: Vec<u16> = (0..r.b(4)).map(|_| r.b(order.min(14)) as u16).collect();
    let work = set.repairs_work(&asked);
    let made = set.repairs(&asked, LIMIT);
    say(format!("repairs {}", kind(&made)));
    note(
        h,
        &format!(
            "{asked:?} {work:?} {:?}",
            made.as_ref()
                .map(|m| m.iter().map(|f| f.to_vec()).collect::<Vec<_>>())
        ),
    );
    if small {
        let mut outs = vec![vec![FILL; facts.file_len() as usize]; asked.len()];
        let mut v: Vec<&mut [u8]> = outs.iter_mut().map(Vec::as_mut_slice).collect();
        let got = set.repairs_into(&asked, &mut v, LIMIT);
        match (&made, &got) {
            (Ok(m), Ok(steps)) => {
                assert_eq!(work, Ok(*steps));
                assert!(m.iter().zip(&outs).all(|(a, b)| **a == **b));
                assert!(
                    outs.iter()
                        .all(|f| ShardFile::read(f).unwrap().survey().whole())
                );
            }
            (Err(a), Err(b)) => {
                assert_eq!(a, b);
                left(b, &outs.iter().map(Vec::as_slice).collect::<Vec<_>>())
            }
            _ => panic!(),
        }
    }
}
fn left(e: &SetError, outs: &[&[u8]]) {
    let all = |b: u8| outs.iter().all(|o| o.iter().all(|&x| x == b));
    match e {
        SetError::Inconsistent { .. } | SetError::Padding | SetError::Digest { .. } => {
            assert!(all(0), "{e:?}")
        }
        _ => assert!(all(FILL), "{e:?}"),
    }
}
pub fn run(rounds: u32, seed: u64) -> (u64, Tally) {
    let (mut r, mut t, mut h) = (Rnd(seed), Tally::new(), 0xcbf2_9ce4_8422_2325);
    for _ in 0..rounds {
        round(&mut r, &mut t, &mut h);
    }
    (h, t)
}
#[unsafe(no_mangle)]
pub extern "C" fn piles(rounds: u32, seed: u64) -> u64 {
    run(rounds, seed).0
}

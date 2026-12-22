//! Findings SEC001, API001 and API003 about sharing, as they stand in the reviewed tree:
//! `Sharing::report` against the same answer without its last pass, in random small fields and by
//! CPU time; shares shorter than the digest; sharings that can never be opened.
//! Exit code 1: one of the statements no longer holds, as after a fix.
use reed_solomon_core::{Code, CodeError, Field, Group, Plan, ShareCheck, ShareReport, Sharing};

struct Numbers(u64);

impl Numbers {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % bound
    }
}

type Given<'a> = Vec<(u16, &'a [u8])>;

fn given(shares: &[Vec<u8>]) -> Given<'_> {
    (1..).zip(shares.iter().map(Vec::as_slice)).collect()
}

/// The answer of `report` for two spare shares or more, without leaving out one share at a time.
fn without_the_pass(sharing: &Sharing, code: &Code, shares: &Given<'_>) -> ShareReport {
    if sharing.secret(shares).is_ok() {
        return ShareReport::Agree;
    }
    if let Plan::Changes(changes) = code.plan(shares, &[]).unwrap() {
        let mut wrong: Vec<usize> = changes.iter().map(|change| change.shard).collect();
        wrong.sort_unstable();
        wrong.dedup();
        let kept = shares
            .iter()
            .enumerate()
            .filter(|(at, _)| !wrong.contains(at));
        let rest: Given<'_> = kept.map(|(_, &share)| share).collect();
        if rest.len() >= code.threshold() && sharing.secret(&rest).is_ok() {
            return ShareReport::Wrong(wrong);
        }
    }
    ShareReport::Unknown
}

/// CPU milliseconds of this process.
fn cpu() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/schedstat").unwrap();
    stat.split(' ').next().unwrap().parse::<f64>().unwrap() / 1e6
}

fn shared(sharing: &Sharing, secret: &[u8], count: u16, next: &mut Numbers) -> Vec<Vec<u8>> {
    let numbers: Vec<u16> = (1..=count).collect();
    let made = sharing.share(
        secret,
        |room| room.fill_with(|| next.below(256) as u8),
        &numbers,
    );
    made.unwrap().iter().map(|share| share.to_vec()).collect()
}

fn main() {
    let mut next = Numbers(0x7777_1234);
    let mut seen = [0; 3];
    for round in 0..20_000 {
        let field = Field::binary([3, 4, 5, 8][round % 4], None).unwrap();
        let threshold = 1 + next.below(3);
        let count = (threshold + 2 + next.below(3)).min(field.order() - 1);
        let check = [ShareCheck::None, ShareCheck::Digest][next.below(2)];
        let sharing = Sharing::new(field, threshold, check).unwrap();
        let secret = [
            next.below(field.order()) as u8,
            next.below(field.order()) as u8,
        ];
        let mut shares = shared(&sharing, &secret, count as u16, &mut next);
        for _ in 0..next.below(4) {
            let (at, length) = (next.below(count), shares[0].len());
            shares[at][next.below(length)] = next.below(field.order()) as u8;
        }
        let (shares, code) = (given(&shares), Code::new(field, threshold).unwrap());
        let report = sharing.report(&shares).unwrap();
        assert_eq!(report, without_the_pass(&sharing, &code, &shares));
        seen[match report {
            ShareReport::Agree => 0,
            ShareReport::Wrong(_) => 1,
            _ => 2,
        }] += 1;
    }
    println!("report equals report without the pass: {seen:?} agree, wrong, unknown");
    assert!(seen.iter().all(|&count| count > 1000));

    for (field, threshold, count) in [
        (Field::Gf256, 3, 5),
        (Field::Gf256, 128, 255),
        (Field::Gf2048, 300, 600),
    ] {
        let sharing = Sharing::new(field, threshold, ShareCheck::Digest).unwrap();
        let secret = [0; 32];
        let mut shares = shared(&sharing, &secret, count, &mut next);
        let wrong = (usize::from(count) - threshold) / 2 + 1;
        for share in shares.iter_mut().rev().take(wrong) {
            *share.last_mut().unwrap() ^= 1;
        }
        let (shares, code) = (given(&shares), Code::new(field, threshold).unwrap());
        let start = cpu();
        let report = sharing.report(&shares).unwrap();
        std::thread::yield_now();
        let middle = cpu();
        assert_eq!(report, without_the_pass(&sharing, &code, &shares));
        std::thread::yield_now();
        let (with, without) = (middle - start, cpu() - middle);
        println!(
            "{field:?}, {threshold} of {count}: {with:.0} ms with the pass, {without:.0} ms without"
        );
        assert!(count < 100 || with > 20.0 * without);
    }

    // Four bytes of digest are due; two are given.
    let sharing = Sharing::new(Field::Gf256, 2, ShareCheck::Digest).unwrap();
    let short: [(u16, &[u8]); 4] = [(1, &[1, 2]), (2, &[3, 4]), (3, &[9, 9]), (4, &[200, 7])];
    assert_eq!(sharing.report(&short[..2]).err(), Some(CodeError::Length));
    assert_eq!(sharing.report(&short), Ok(ShareReport::Unknown));
    assert_eq!(sharing.secret(&short).err(), Some(CodeError::Check));
    println!("shares shorter than the digest: refused as Length when they agree, not otherwise");

    let three = Sharing::new(Field::Gf256, 3, ShareCheck::Digest).unwrap();
    for numbers in [&[1, 2][..], &[], &[1, 1, 1]] {
        assert!(three.share(&[7; 16], |room| room.fill(9), numbers).is_ok());
    }
    let group = |number| Group {
        number,
        sharing: three,
        members: &[1, 2, 3],
    };
    assert!(
        sharing
            .share_groups(&[7; 16], &[group(1), group(1)], |room| room.fill(9))
            .is_ok()
    );
    assert!(
        sharing
            .share_groups(&[7; 16], &[], |room| room.fill(9))
            .is_ok()
    );
    println!("sharings with too few or repeated numbers: made without a word");
}

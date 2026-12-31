//! Shamir's sharing of a secret: the code with the secret at point 0, random data shards at points
//! 1 to `k − 1`, and the shares at the points from 1 on. A digest of the secret can be shared with
//! it, so that `k` damaged or mismatched shares are refused; it proves no author.

mod groups;

pub use groups::{Group, GroupReport, GroupShares};

use crate::buffer::Buffer;
use crate::code::{Code, CodeError, Redundancy};
use crate::compare::equal_bytes;
use crate::correct::{Plan, roomy};
use crate::field::Field;
use alloc::vec::Vec;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

/// What the digest of a secret hashes before the secret: the name of this use.
const DOMAIN: &[u8] = b"reed-solomon-core shared secret 1\0";

/// The fewest bits of the digest a share carries.
const CHECK_BITS: usize = 32;

/// Whether the shares carry a digest of the secret, shared with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShareCheck {
    /// The secret alone, as `vsss-rs` shares it. With exactly `k` shares a changed share gives
    /// another secret, and nothing says so.
    None,
    /// The secret and at least 32 bits of a SHA-256 of it, shared together: each share is
    /// [`Sharing::check_len`] bytes longer, and the secret `k` shares open is given only if it
    /// matches the digest they open with it. Where damage makes what they open random, they are
    /// refused but for one time in 2^32 at most. The digest names no sharing and has no key: it
    /// tells neither which sharing a share belongs to nor who made it, so whoever makes a whole
    /// set of shares, as anyone who holds the secret can, makes one whose digest holds.
    Digest,
}

/// What a set of shares says of itself: a diagnosis, so that shares that do not agree are an answer
/// here, [`ShareReport::Wrong`] or [`ShareReport::Unknown`], where [`Sharing::secret`] refuses them
/// with [`CodeError::Check`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "it says whether a share is wrong, or that nothing was compared"]
pub enum ShareReport {
    /// Exactly `k` shares without a digest: there is nothing to compare them with.
    Unchecked,
    /// The shares agree, and so does the digest where they carry one. Without a digest, spare
    /// shares were there to compare.
    Agree,
    /// Without the shares at these places of the slice, in rising order, the rest agree. They
    /// are the wrong ones while at most one share is wrong for every two spares, or one with a
    /// digest and a single spare. Where more are, as when holders change their shares together, a
    /// right share can be named, with a digest too: a report proves nothing against a holder.
    Wrong(Vec<usize>),
    /// Some share is wrong, and the shares given do not tell which.
    Unknown,
}

/// Shamir's sharing of secrets with threshold `k` in a field: any `k` shares give the secret back,
/// fewer tell nothing of it but its length, provided the random bytes are uniformly random and
/// known to no one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sharing {
    code: Code,
    check: ShareCheck,
}

impl Sharing {
    /// Sharing with this threshold, from 1 to the field's number of elements less one, in `field`,
    /// with or without a digest. [`Field::binary`] with 0x11B is the field of AES, in which SSKR,
    /// SLIP-39 and `vsss-rs` share secrets; without a digest, the shares `vsss-rs` writes give
    /// their secret here. Fails with [`CodeError::Threshold`] outside that range.
    pub const fn new(field: Field, threshold: usize, check: ShareCheck) -> Result<Self, CodeError> {
        if threshold >= field.order() {
            return Err(CodeError::Threshold);
        }
        match Code::new(field, threshold) {
            Ok(code) => Ok(Self { code, check }),
            Err(error) => Err(error),
        }
    }

    /// The field of the shares.
    #[must_use]
    pub const fn field(&self) -> Field {
        self.code.field()
    }

    /// How many shares give the secret.
    #[must_use]
    pub const fn threshold(&self) -> usize {
        self.code.threshold()
    }

    /// Whether the shares carry a digest of the secret.
    #[must_use]
    pub const fn check(&self) -> ShareCheck {
        self.check
    }

    /// The bytes of the digest in every share: none without one, otherwise whole symbols that hold
    /// at least 32 bits, 4 bytes in [`Field::Gf256`] and the field of AES.
    #[must_use]
    pub const fn check_len(&self) -> usize {
        match self.check {
            ShareCheck::None => 0,
            ShareCheck::Digest => {
                let field = self.code.field();
                let bits = field.order().trailing_zeros() as usize;
                CHECK_BITS.div_ceil(bits) * field.symbol_bytes()
            }
        }
    }

    /// The length of every share of a secret of `secret_len` bytes: the secret's length and
    /// [`Sharing::check_len`]; `None` for a length that is not whole symbols, or beyond `usize`.
    #[must_use]
    pub const fn share_len(&self, secret_len: usize) -> Option<usize> {
        if !secret_len.is_multiple_of(self.code.field().symbol_bytes()) {
            return None;
        }
        secret_len.checked_add(self.check_len())
    }

    /// The shares numbered `targets`, from 1, of `secret`: all of its shares, as those of another
    /// call do not belong to them, and so at least `threshold` different ones. `random` writes
    /// the other data shards, `threshold − 1` shares long, into a buffer of the crate, wiped
    /// afterwards; its bytes must be uniformly random and known to no one, as those of a
    /// cryptographic generator, and the highest byte of each symbol keeps the bits of the field.
    /// `random` cannot answer that its generator failed: let it panic then, or drop every share,
    /// as bytes it did not write are zeros, from which the shares tell the secret. Let it borrow
    /// the generator, and wipe the generator's state afterwards: a state moved into `random` leaves
    /// copies on the caller's own stack, which no call of this crate clears.
    /// Fails with [`CodeError::Index`] for a share numbered 0, which would be the secret, or one
    /// the field does not have, with [`CodeError::Count`] for fewer shares than the threshold,
    /// which could never be opened, with [`CodeError::Repeated`] for a number given twice, with
    /// [`CodeError::Length`] for a secret that is not whole symbols, with
    /// [`CodeError::Symbol`] for a symbol outside the field and with [`CodeError::Memory`].
    pub fn share(
        &self,
        secret: &[u8],
        random: impl FnOnce(&mut [u8]),
        targets: &[u16],
    ) -> Result<Vec<Buffer>, CodeError> {
        crate::cleared(|| {
            self.check_targets(targets)?;
            let field = self.code.field();
            if !secret.len().is_multiple_of(field.symbol_bytes()) {
                return Err(CodeError::Length);
            }
            let length = self.share_len(secret.len()).ok_or(CodeError::Length)?;
            let k = self.code.threshold();
            let total = length.checked_mul(k).ok_or(CodeError::Length)?;
            let mut whole = Buffer::zeros(total)?;
            let (first, rest) = whole.split_at_mut_checked(length).unwrap_or_default();
            let (start, digest) = first.split_at_mut_checked(secret.len()).unwrap_or_default();
            start.copy_from_slice(secret);
            self.digest(secret, digest);
            random(rest);
            keep_field_bits(field, rest);
            let mut stripes = roomy(k).map_err(CodeError::from)?;
            if length == 0 {
                stripes.resize(k, &[][..]);
            } else {
                stripes.extend(whole.chunks_exact(length));
            }
            self.code.encode(&stripes, targets)
        })
    }

    /// The secret from any `threshold` or more shares, given as `(number, bytes)`. Every share
    /// given must agree with the first `threshold`, and the digest, when they carry one, with the
    /// secret; [`CodeError::Check`] if not, as some share is then wrong or from another set, and
    /// [`Sharing::report`] names it where the shares allow. Fails also as [`Code::rebuild`] does,
    /// with [`CodeError::Index`] for a share numbered 0, and with [`CodeError::Length`] for shares
    /// shorter than the digest.
    pub fn secret(&self, shares: &[(u16, &[u8])]) -> Result<Buffer, CodeError> {
        crate::cleared(|| {
            let whole = self.open(shares)?;
            let length = whole.len().saturating_sub(self.check_len());
            let mut secret = Buffer::zeros(length)?;
            secret.copy_from_slice(whole.get(..length).unwrap_or_default());
            Ok(secret)
        })
    }

    /// More shares, numbered `targets`, from any `threshold` or more shares of the same secret:
    /// for holders who join later. They fit the shares given, which are checked first as
    /// [`Sharing::secret`] checks them. Fails as that call does, and with [`CodeError::Index`]
    /// for a share numbered 0 or one the field does not have.
    pub fn more_shares(
        &self,
        shares: &[(u16, &[u8])],
        targets: &[u16],
    ) -> Result<Vec<Buffer>, CodeError> {
        crate::cleared(|| {
            self.numbers(targets)?;
            drop(self.open(shares)?);
            self.code.rebuild(shares, targets)
        })
    }

    /// New shares of the secret of `shares`, made by `to` as [`Sharing::share`] makes them, with
    /// new random bytes and with its own threshold, field and digest: from 2 of 3 to 3 of 5, say.
    /// It is a fresh sharing: shares carry no mark of their sharing, so the program keeps the
    /// generation of each share and opens shares of one generation. Mixed shares of the two may
    /// give the secret, another value or a refusal: a digest only checks that the value they open
    /// matches the digest they open with it. `k` old shares that are kept still give the secret.
    /// The secret never leaves the crate's buffers. Fails as [`Sharing::secret`] does on
    /// `shares`, then as [`Sharing::share`] does.
    pub fn reshare(
        &self,
        shares: &[(u16, &[u8])],
        to: &Self,
        random: impl FnOnce(&mut [u8]),
        targets: &[u16],
    ) -> Result<Vec<Buffer>, CodeError> {
        crate::cleared(|| {
            let secret = self.secret(shares)?;
            to.share(&secret, random, targets)
        })
    }

    /// What `shares` say of themselves: whether they agree, and which are wrong where they tell.
    /// The code names wrong shares with two spare shares for each. With a digest and one spare,
    /// where the `threshold + 1` shares do not open together, each is left out once. If the
    /// others then open in only one of these cases, the share left out there is named; if in none
    /// or in several, the report is [`ShareReport::Unknown`]. With more spare shares the work is
    /// that of [`Code::plan`]. [`ShareReport::Wrong`] says when a right share can be named. Fails
    /// as [`Code::rebuild`] does, with [`CodeError::Index`] for a share numbered 0, and with
    /// [`CodeError::Length`] for shares shorter than the digest.
    pub fn report(&self, shares: &[(u16, &[u8])]) -> Result<ShareReport, CodeError> {
        crate::cleared(|| {
            match self.open(shares) {
                Ok(_) if shares.len() == self.code.threshold() => {
                    return Ok(match self.check {
                        ShareCheck::None => ShareReport::Unchecked,
                        ShareCheck::Digest => ShareReport::Agree,
                    });
                }
                Ok(_) => return Ok(ShareReport::Agree),
                Err(CodeError::Check) => {}
                Err(error) => return Err(error),
            }
            if let Plan::Changes(changes) = self.code.plan(shares, &[])? {
                // One mark per share given, then their places in rising order: no list grows. Both
                // lists are wiped when let go; only places that hold become the report.
                let mut marked = Zeroizing::new(roomy(shares.len()).map_err(CodeError::from)?);
                marked.resize(shares.len(), 0_u8);
                for change in &changes {
                    if let Some(mark) = marked.get_mut(change.shard) {
                        *mark = 1;
                    }
                }
                let mut wrong = Zeroizing::new(roomy(shares.len()).map_err(CodeError::from)?);
                wrong.extend(
                    (0..)
                        .zip(marked.iter())
                        .filter(|&(_, &mark)| mark == 1)
                        .map(|(at, _)| at),
                );
                if self.agree_without(shares, &wrong)? {
                    return Ok(ShareReport::Wrong(core::mem::take(&mut *wrong)));
                }
            }
            // One share left out at a time: with a digest, one spare can name it. With
            // two spares or more the plan above has named it already: shares that agree without
            // one share have at most that one wrong symbol in a column, which two spares put right.
            // Without a digest any `threshold` shares agree, and so name none.
            let mut named = None;
            if self.check == ShareCheck::Digest && shares.len() == self.code.threshold() + 1 {
                for place in 0..shares.len() {
                    if self.agree_without(shares, &[place])? {
                        if named.is_some() {
                            return Ok(ShareReport::Unknown);
                        }
                        named = Some(place);
                    }
                }
            }
            let Some(place) = named else {
                return Ok(ShareReport::Unknown);
            };
            let mut wrong = roomy(1).map_err(CodeError::from)?;
            wrong.push(place);
            Ok(ShareReport::Wrong(wrong))
        })
    }

    /// Refuses a share numbered 0 or one the field does not have.
    fn numbers(&self, targets: &[u16]) -> Result<(), CodeError> {
        if targets.iter().all(|&target| self.share_number(target)) {
            Ok(())
        } else {
            Err(CodeError::Index)
        }
    }

    /// Refuses `targets` that are not all the shares of a secret: a number no share has, fewer
    /// than `threshold`, or one given twice.
    pub(super) fn check_targets(&self, targets: &[u16]) -> Result<(), CodeError> {
        self.numbers(targets)?;
        self.code.check_indexes(targets.iter().copied())
    }

    /// Whether `number` can number a share: a point of the field other than 0, the secret's.
    pub(super) fn share_number(&self, number: u16) -> bool {
        number != 0 && self.code.field().point(number).is_some()
    }

    /// Shard 0 of the set of `shares`, the secret and its digest, once every share agrees and so
    /// does the digest; [`CodeError::Check`] if not, [`CodeError::Index`] for a share numbered 0,
    /// and [`CodeError::Length`] for shares shorter than the digest, before a symbol is read.
    fn open(&self, shares: &[(u16, &[u8])]) -> Result<Buffer, CodeError> {
        // Point 0 is the secret, never a share: one given as a share would stand in for it.
        if shares.iter().any(|&(number, _)| number == 0) {
            return Err(CodeError::Index);
        }
        let numbers = shares.iter().map(|&(number, _)| number);
        let lengths = shares.iter().map(|(_, share)| share.len());
        let check = self.check_len();
        let length = self.code.check_set(numbers, lengths)?;
        let length = length.checked_sub(check).ok_or(CodeError::Length)?;
        if self.code.redundancy(shares)? == Redundancy::Differs {
            return Err(CodeError::Check);
        }
        let whole = self
            .code
            .rebuild(shares, &[0])?
            .pop()
            .ok_or(CodeError::Count)?;
        let (secret, digest) = whole.split_at_checked(length).unwrap_or_default();
        let mut expected = Zeroizing::new([0; 32]);
        let expected = expected.get_mut(..check).unwrap_or_default();
        self.digest(secret, expected);
        if !equal_bytes(digest, expected) {
            return Err(CodeError::Check);
        }
        Ok(whole)
    }

    /// Whether the shares other than those at the places `left_out` are enough and agree.
    fn agree_without(
        &self,
        shares: &[(u16, &[u8])],
        left_out: &[usize],
    ) -> Result<bool, CodeError> {
        let rest = without(shares, left_out)?;
        if rest.len() < self.code.threshold() {
            return Ok(false);
        }
        match self.open(&rest) {
            Ok(_) => Ok(true),
            Err(CodeError::Check) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Writes into `out`, [`Sharing::check_len`] bytes, the digest of `secret`: its SHA-256 after
    /// the name of this use, each symbol keeping the bits of the field.
    fn digest(&self, secret: &[u8], out: &mut [u8]) {
        if out.is_empty() {
            return;
        }
        let full = Zeroizing::new(<[u8; 32]>::from(
            Sha256::new_with_prefix(DOMAIN)
                .chain_update(secret)
                .finalize(),
        ));
        for (slot, &byte) in out.iter_mut().zip(full.iter()) {
            *slot = byte;
        }
        keep_field_bits(self.code.field(), out);
    }
}

/// The shares other than those at the places `left_out`.
fn without<'a>(
    shares: &[(u16, &'a [u8])],
    left_out: &[usize],
) -> Result<Vec<(u16, &'a [u8])>, CodeError> {
    let mut rest = roomy(shares.len()).map_err(CodeError::from)?;
    let kept = shares
        .iter()
        .enumerate()
        .filter(|(place, _)| !left_out.contains(place));
    rest.extend(kept.map(|(_, &share)| share));
    Ok(rest)
}

/// Keeps in the highest byte of each symbol of `bytes` the bits `field` has: uniform bits stay
/// uniform.
fn keep_field_bits(field: Field, bytes: &mut [u8]) {
    let width = field.symbol_bytes();
    let top = u8::try_from((field.order() - 1) >> (8 * (width - 1))).unwrap_or(u8::MAX);
    for symbol in bytes.chunks_exact_mut(width) {
        if let Some(high) = symbol.first_mut() {
            *high &= top;
        }
    }
}

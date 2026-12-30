//! Shamir's sharing in the strict mode: the secret and the shares only in [`Held`] memory, the
//! random bytes and every buffer of the work protected as the mode requires.

use super::{Held, held_pairs, one, strict};
use crate::buffer::Buffer;
use crate::{CodeError, Field, Group, GroupReport, ShareCheck, ShareReport};
use alloc::vec::Vec;

/// [`crate::Sharing`] in the strict mode, as [`super::Code`] is for the code: a refusal is
/// [`CodeError::Unprotected`], or [`CodeError::Memory`] when the system has no memory for
/// the stack or a buffer, or the heap is full, and nothing falls back to other memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sharing(crate::Sharing);

impl Sharing {
    /// The sharing of [`crate::Sharing::new`].
    pub fn new(field: Field, threshold: usize, check: ShareCheck) -> Result<Self, CodeError> {
        crate::Sharing::new(field, threshold, check).map(Self)
    }

    /// The field of the shares.
    #[must_use]
    pub const fn field(&self) -> Field {
        self.0.field()
    }

    /// How many shares give the secret.
    #[must_use]
    pub const fn threshold(&self) -> usize {
        self.0.threshold()
    }

    /// Whether the shares carry a digest of the secret.
    #[must_use]
    pub const fn check(&self) -> ShareCheck {
        self.0.check()
    }

    /// As [`crate::Sharing::check_len`].
    #[must_use]
    pub const fn check_len(&self) -> usize {
        self.0.check_len()
    }

    /// As [`crate::Sharing::share_len`].
    #[must_use]
    pub const fn share_len(&self, secret_len: usize) -> Option<usize> {
        self.0.share_len(secret_len)
    }

    /// As [`crate::Sharing::share`]; the secret in [`Held`] memory.
    pub fn share(
        &self,
        secret: &dyn Held,
        random: impl FnOnce(&mut [u8]) + Send,
        targets: &[u16],
    ) -> Result<Vec<Buffer>, CodeError> {
        let secret = one(secret)?;
        strict(|| self.0.share(secret, random, targets))
    }

    /// As [`crate::Sharing::secret`].
    pub fn secret(&self, shares: &[(u16, &dyn Held)]) -> Result<Buffer, CodeError> {
        let shares = held_pairs(shares)?;
        strict(|| self.0.secret(&shares))
    }

    /// As [`crate::Sharing::more_shares`].
    pub fn more_shares(
        &self,
        shares: &[(u16, &dyn Held)],
        targets: &[u16],
    ) -> Result<Vec<Buffer>, CodeError> {
        let shares = held_pairs(shares)?;
        strict(|| self.0.more_shares(&shares, targets))
    }

    /// As [`crate::Sharing::reshare`].
    pub fn reshare(
        &self,
        shares: &[(u16, &dyn Held)],
        to: &Self,
        random: impl FnOnce(&mut [u8]) + Send,
        targets: &[u16],
    ) -> Result<Vec<Buffer>, CodeError> {
        let shares = held_pairs(shares)?;
        strict(|| self.0.reshare(&shares, &to.0, random, targets))
    }

    /// As [`crate::Sharing::report`].
    pub fn report(&self, shares: &[(u16, &dyn Held)]) -> Result<ShareReport, CodeError> {
        let shares = held_pairs(shares)?;
        strict(|| self.0.report(&shares))
    }

    /// As [`crate::Sharing::share_groups`]; the secret in [`Held`] memory.
    pub fn share_groups(
        &self,
        secret: &dyn Held,
        groups: &[Group<'_>],
        random: impl FnMut(&mut [u8]) + Send,
    ) -> Result<Vec<Vec<Buffer>>, CodeError> {
        let secret = one(secret)?;
        strict(|| self.0.share_groups(secret, groups, random))
    }

    /// As [`crate::Sharing::secret_groups`]; every share in [`Held`] memory.
    pub fn secret_groups(&self, groups: &[GroupShares<'_>]) -> Result<Buffer, CodeError> {
        let held = opened(groups)?;
        let groups = as_open(groups, &held)?;
        strict(|| self.0.secret_groups(&groups))
    }

    /// As [`crate::Sharing::report_groups`]; every share in [`Held`] memory.
    pub fn report_groups(&self, groups: &[GroupShares<'_>]) -> Result<GroupReport, CodeError> {
        let held = opened(groups)?;
        let groups = as_open(groups, &held)?;
        strict(|| self.0.report_groups(&groups))
    }
}

/// The shares one group brings in the strict mode, as [`crate::GroupShares`] holds them in the
/// open: each in [`Held`] memory.
#[derive(Clone, Copy)]
pub struct GroupShares<'a> {
    /// The number of the group's share in the sharing among the groups.
    pub number: u16,
    /// How the group's share was shared among its members.
    pub sharing: crate::Sharing,
    /// The shares of its members at hand.
    pub shares: &'a [(u16, &'a dyn Held)],
}

/// The shares of one group, as numbers and bytes.
type Pairs<'a> = Vec<(u16, &'a [u8])>;

/// The bytes of every group's shares, once every one is protected.
fn opened<'a>(groups: &[GroupShares<'a>]) -> Result<Vec<Pairs<'a>>, CodeError> {
    let mut all = crate::correct::roomy(groups.len()).map_err(CodeError::from)?;
    for group in groups {
        all.push(held_pairs(group.shares)?);
    }
    Ok(all)
}

/// The groups of the open calls over the bytes `held` of their shares.
fn as_open<'a>(
    groups: &[GroupShares<'_>],
    held: &'a [Pairs<'a>],
) -> Result<Vec<crate::GroupShares<'a>>, CodeError> {
    let mut open = crate::correct::roomy(groups.len()).map_err(CodeError::from)?;
    open.extend(
        groups
            .iter()
            .zip(held)
            .map(|(group, shares)| crate::GroupShares {
                number: group.number,
                sharing: group.sharing,
                shares,
            }),
    );
    Ok(open)
}

//! Sharing in groups, as SSKR and SLIP-39 do: the secret is shared among groups, and each group's
//! share among its members, so that the secret needs enough members of enough groups.

use super::{ShareReport, Sharing, without};
use crate::buffer::Buffer;
use crate::code::CodeError;
use crate::correct::roomy;
use alloc::vec::Vec;

/// One group of a sharing in groups, as it is made: the number of its share among the groups,
/// from 1, how it shares that share among its members, and the numbers of their shares, from 1.
#[derive(Clone, Copy, Debug)]
pub struct Group<'a> {
    /// The number of the group's share in the sharing among the groups.
    pub number: u16,
    /// How the group's share is shared among its members: their threshold, field and digest.
    pub sharing: Sharing,
    /// The numbers of the members' shares.
    pub members: &'a [u16],
}

/// The shares one group brings, as `(number, bytes)`, with the group's number and sharing.
#[derive(Clone, Copy, Debug)]
pub struct GroupShares<'a> {
    /// The number of the group's share in the sharing among the groups.
    pub number: u16,
    /// How the group's share was shared among its members.
    pub sharing: Sharing,
    /// The shares of its members at hand.
    pub shares: &'a [(u16, &'a [u8])],
}

/// What the shares of groups say of themselves: the report of each group on its members, in the
/// order given, and that of the groups whose shares came back on each other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupReport {
    /// The report of each group, or why its members gave no share.
    pub groups: Vec<Result<ShareReport, CodeError>>,
    /// The report of the groups' shares that came back, their places those among all the groups
    /// given; [`CodeError::Count`] when fewer than the threshold came back.
    pub among: Result<ShareReport, CodeError>,
}

impl Sharing {
    /// Shares `secret` in groups: this sharing shares it among the groups, by their numbers, and
    /// each group shares its share among its members with its own sharing. The shares of each
    /// group's members come in the order of `groups`, then of `members`. `random` is called once
    /// for the groups and once for each group, as [`Sharing::share`] calls it. The groups' shares
    /// lie in buffers of the crate, wiped afterwards. Fails as [`Sharing::share`] does for the
    /// groups, then for each group.
    pub fn share_groups(
        &self,
        secret: &[u8],
        groups: &[Group<'_>],
        mut random: impl FnMut(&mut [u8]),
    ) -> Result<Vec<Vec<Buffer>>, CodeError> {
        crate::cleared(|| {
            let mut numbers = roomy(groups.len()).map_err(CodeError::from)?;
            numbers.extend(groups.iter().map(|group| group.number));
            let shares = self.share(secret, &mut random, &numbers)?;
            let mut members = roomy(groups.len()).map_err(CodeError::from)?;
            for (group, share) in groups.iter().zip(&shares) {
                members.push(group.sharing.share(share, &mut random, group.members)?);
            }
            Ok(members)
        })
    }

    /// The secret from the shares of at least `threshold` groups, each of them with enough
    /// members: every group's share comes back as [`Sharing::secret`] gives it, then the secret
    /// from them. Fails on the first group that fails, as that call does, and then as it does on
    /// the groups' shares.
    pub fn secret_groups(&self, groups: &[GroupShares<'_>]) -> Result<Buffer, CodeError> {
        crate::cleared(|| {
            let mut opened = roomy(groups.len()).map_err(CodeError::from)?;
            for group in groups {
                opened.push((group.number, group.sharing.secret(group.shares)?));
            }
            let mut shares = roomy(opened.len()).map_err(CodeError::from)?;
            shares.extend(
                opened
                    .iter()
                    .map(|(number, share)| (*number, share.as_slice())),
            );
            self.secret(&shares)
        })
    }

    /// What the shares of `groups` say of themselves: [`Sharing::report`] on the members of each
    /// group, and on the shares of the groups that came back, a group whose wrong members are
    /// named giving its share from the others. A wrong group among them is named by its place
    /// among the groups given.
    pub fn report_groups(&self, groups: &[GroupShares<'_>]) -> Result<GroupReport, CodeError> {
        crate::cleared(|| {
            let mut reports = roomy(groups.len()).map_err(CodeError::from)?;
            let mut opened = roomy(groups.len()).map_err(CodeError::from)?;
            for (place, group) in groups.iter().enumerate() {
                let report = group.sharing.report(group.shares);
                // A group whose wrong members are named gives its share from the others.
                let share = match &report {
                    Ok(ShareReport::Wrong(wrong)) => {
                        group.sharing.secret(&without(group.shares, wrong)?)
                    }
                    _ => group.sharing.secret(group.shares),
                };
                reports.push(report);
                if let Ok(share) = share {
                    opened.push((place, group.number, share));
                }
            }
            let mut shares = roomy(opened.len()).map_err(CodeError::from)?;
            shares.extend(
                opened
                    .iter()
                    .map(|(_, number, share)| (*number, share.as_slice())),
            );
            let among = if shares.len() < self.threshold() {
                Err(CodeError::Count)
            } else {
                self.report(&shares).map(|report| match report {
                    ShareReport::Wrong(places) => {
                        let place = |at: usize| opened.get(at).map_or(at, |&(place, ..)| place);
                        ShareReport::Wrong(places.into_iter().map(place).collect())
                    }
                    other => other,
                })
            };
            Ok(GroupReport {
                groups: reports,
                among,
            })
        })
    }
}

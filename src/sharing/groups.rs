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
/// `Debug` shows the number, the sharing and how many shares, never their bytes.
#[derive(Clone, Copy)]
pub struct GroupShares<'a> {
    /// The number of the group's share in the sharing among the groups.
    pub number: u16,
    /// How the group's share was shared among its members.
    pub sharing: Sharing,
    /// The shares of its members at hand.
    pub shares: &'a [(u16, &'a [u8])],
}

impl core::fmt::Debug for GroupShares<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GroupShares")
            .field("number", &self.number)
            .field("sharing", &self.sharing)
            .field("shares", &self.shares.len())
            .finish()
    }
}

/// What the shares of groups say of themselves: the report of each group on its members, in the
/// order given, which groups gave their share, and the report of those shares on each other. The
/// limits of [`ShareReport::Wrong`] hold for the members and for the groups it names.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "it says whether a member or a group is wrong, or that nothing was compared"]
pub struct GroupReport {
    /// The report of each group, or why its members gave no share.
    pub groups: Vec<Result<ShareReport, CodeError>>,
    /// The places, among the groups given, of the groups whose shares came back, in rising
    /// order: a group whose members' report holds or names its wrong members, and whose other
    /// members still give its share.
    pub opened: Vec<usize>,
    /// The report of the groups' shares that came back, their places those among all the groups
    /// given; [`CodeError::Count`] when fewer than the threshold came back, otherwise an error
    /// where [`Sharing::report`] fails on them.
    pub among: Result<ShareReport, CodeError>,
}

impl Sharing {
    /// Shares `secret` in groups: this sharing shares it among the groups, by their numbers, and
    /// each group shares its share among its members with its own sharing. The shares of each
    /// group's members come in the order of `groups`, then of `members`. `random` is called once
    /// for the groups and once for each group, as [`Sharing::share`] calls it. The groups' shares
    /// lie in buffers of the crate, wiped afterwards. Fails as [`Sharing::share`] does for the
    /// groups, then for each group: with [`CodeError::Count`] for fewer groups than this
    /// sharing's threshold, or fewer members than a group's own, and with
    /// [`CodeError::Repeated`] for a number given to two groups, or to two members of one. The
    /// numbers of every group are checked before `random` is called.
    pub fn share_groups(
        &self,
        secret: &[u8],
        groups: &[Group<'_>],
        mut random: impl FnMut(&mut [u8]),
    ) -> Result<Vec<Vec<Buffer>>, CodeError> {
        crate::cleared(|| {
            let mut numbers = roomy(groups.len()).map_err(CodeError::from)?;
            numbers.extend(groups.iter().map(|group| group.number));
            self.check_targets(&numbers)?;
            for group in groups {
                group.sharing.check_targets(group.members)?;
            }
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
    /// from them. A group numbered 0, or with a number the field does not have, is refused with
    /// [`CodeError::Index`] before its members are read. Fails on the first group that fails, as that call does, and then as it does on
    /// the groups' shares.
    pub fn secret_groups(&self, groups: &[GroupShares<'_>]) -> Result<Buffer, CodeError> {
        crate::cleared(|| {
            let mut opened = roomy(groups.len()).map_err(CodeError::from)?;
            for group in groups {
                if !self.share_number(group.number) {
                    return Err(CodeError::Index);
                }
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
    /// among the groups given. A group numbered 0, or with a number the field does not have, is
    /// reported as [`CodeError::Index`] and opens nothing. Fails when the system gives no memory,
    /// or in the strict mode none protected as it requires, at any stage; a group whose share
    /// does not come back for another reason is left out of `opened`.
    pub fn report_groups(&self, groups: &[GroupShares<'_>]) -> Result<GroupReport, CodeError> {
        crate::cleared(|| {
            let mut reports = roomy(groups.len()).map_err(CodeError::from)?;
            let mut opened = roomy(groups.len()).map_err(CodeError::from)?;
            for (place, group) in groups.iter().enumerate() {
                // A group whose number is no share's is reported as such and opens nothing.
                if !self.share_number(group.number) {
                    reports.push(Err(CodeError::Index));
                    continue;
                }
                let report = group.sharing.report(group.shares);
                if let Err(error @ (CodeError::Memory | CodeError::Unprotected)) = report {
                    return Err(error);
                }
                // A group whose wrong members are named gives its share from the others.
                let share = match &report {
                    Ok(ShareReport::Wrong(wrong)) => {
                        group.sharing.secret(&without(group.shares, wrong)?)
                    }
                    _ => group.sharing.secret(group.shares),
                };
                reports.push(report);
                match share {
                    Ok(share) => opened.push((place, group.number, share)),
                    Err(error @ (CodeError::Memory | CodeError::Unprotected)) => return Err(error),
                    Err(_) => {}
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
                let report = self.report(&shares);
                if let Err(error @ (CodeError::Memory | CodeError::Unprotected)) = report {
                    return Err(error);
                }
                report.map(|mut report| {
                    if let ShareReport::Wrong(places) = &mut report {
                        for at in places.iter_mut() {
                            *at = opened.get(*at).map_or(*at, |&(place, ..)| place);
                        }
                    }
                    report
                })
            };
            let mut places = roomy(opened.len()).map_err(CodeError::from)?;
            places.extend(opened.iter().map(|&(place, ..)| place));
            Ok(GroupReport {
                groups: reports,
                opened: places,
                among,
            })
        })
    }
}

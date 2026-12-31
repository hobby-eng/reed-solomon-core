//! Whole shards in owned memory: the same operations for a caller who has the shards at hand.

use super::{COMPARED, Code, CodeError, in_field, one_length};
use crate::buffer::Buffer;
use crate::correct::roomy;
use alloc::vec::Vec;

/// An empty list with room for `count` elements, or [`CodeError::Memory`].
fn listed<T>(count: usize) -> Result<Vec<T>, CodeError> {
    roomy(count).map_err(CodeError::from)
}

/// `count` zeros, or [`CodeError::Memory`].
fn zeroed(count: usize) -> Result<Vec<u16>, CodeError> {
    let mut list = listed(count)?;
    list.resize(count, 0);
    Ok(list)
}

/// What the shards beyond the threshold say about a set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "it says whether the shards agree, or that nothing was compared"]
pub enum Redundancy {
    /// Exactly `threshold` shards were given: any such shards form a set, so there is nothing to
    /// compare them with.
    None,
    /// Every shard beyond the first `threshold` is what those make.
    Agrees,
    /// A shard beyond the first `threshold` differs from what those make: some shard was changed
    /// or belongs to another set.
    Differs,
}

impl Code {
    /// Checks the indexes and lengths of at least `threshold` shards of one set; returns their
    /// common length.
    pub(crate) fn check_set(
        &self,
        indexes: impl Iterator<Item = u16> + Clone,
        lengths: impl Iterator<Item = usize>,
    ) -> Result<usize, CodeError> {
        self.check_indexes(indexes)?;
        one_length(self.field, lengths)
    }

    /// Checks that `indexes` name at least `threshold` shards of the field, each of them once.
    pub(crate) fn check_indexes(
        &self,
        indexes: impl Iterator<Item = u16> + Clone,
    ) -> Result<(), CodeError> {
        // Counted and looked at one by one first: a number of shards that cannot be a set is
        // refused before any memory is taken for them.
        let (mut count, mut known) = (0_usize, true);
        for index in indexes.clone() {
            count += 1;
            known &= self.field.point(index).is_some();
        }
        if count < self.threshold {
            return Err(CodeError::Count);
        }
        if !known {
            return Err(CodeError::Index);
        }
        // More shards than the field has indexes: one index is there twice.
        if count > self.field.order() {
            return Err(CodeError::Repeated);
        }
        let mut seen = listed(count)?;
        seen.extend(indexes);
        seen.sort_unstable();
        if seen.windows(2).any(|pair| pair.first() == pair.last()) {
            return Err(CodeError::Repeated);
        }
        Ok(())
    }

    /// Checks that every symbol of every shard is an element of the field: the shards beyond
    /// the threshold too, and whatever is made of them afterwards.
    pub(crate) fn check_symbols<'a>(
        &self,
        shards: impl Iterator<Item = &'a [u8]>,
    ) -> Result<(), CodeError> {
        in_field(self.field, shards)
    }

    /// The indexes and bytes of the first `threshold` of `shards`, after checking the number,
    /// the indexes and the lengths of every one. Their symbols are checked by the caller, after
    /// the numbers of what it is asked to make.
    fn chosen<'a>(&self, shards: &[(u16, &'a [u8])]) -> Result<Chosen<'a>, CodeError> {
        let indexes = shards.iter().map(|&(index, _)| index);
        let length = self.check_set(indexes, shards.iter().map(|(_, bytes)| bytes.len()))?;
        let (mut indexes, mut stripes) = (listed(self.threshold)?, listed(self.threshold)?);
        for &(index, bytes) in shards.iter().take(self.threshold) {
            indexes.push(index);
            stripes.push(bytes);
        }
        Ok(Chosen {
            indexes,
            stripes,
            length,
        })
    }

    /// The shards numbered `targets` of the set whose data shards are `data`: how a set is written.
    /// Each shard comes in a [`Buffer`]. Fails when `data` has the wrong count or lengths, a target
    /// is outside the field, a symbol isn't an element of the field, or a shard gets no memory.
    pub fn encode(&self, data: &[&[u8]], targets: &[u16]) -> Result<Vec<Buffer>, CodeError> {
        crate::cleared(|| {
            if data.len() != self.threshold {
                return Err(CodeError::Count);
            }
            // The threshold is at most 65,536, so every data index fits.
            let mut numbered = listed(data.len())?;
            numbered.extend((0..=u16::MAX).zip(data.iter().copied()));
            self.rebuild(&numbered, targets)
        })
    }

    /// The shards numbered `targets` from any `threshold` or more shards, given as `(index, bytes)`:
    /// how a lost shard comes back, how the data is read and how a set grows. The first `threshold`
    /// shards are the sources; the rest are only checked. Each result comes in a [`Buffer`]. Fails
    /// on too few shards, bad or repeated indexes, unequal lengths, a symbol outside the field, or
    /// when a shard gets no memory.
    pub fn rebuild(
        &self,
        shards: &[(u16, &[u8])],
        targets: &[u16],
    ) -> Result<Vec<Buffer>, CodeError> {
        crate::cleared(|| {
            let chosen = self.chosen(shards)?;
            // Every target is checked before the first shard is made.
            for &target in targets {
                self.field.point(target).ok_or(CodeError::Index)?;
            }
            self.check_symbols(shards.iter().map(|&(_, bytes)| bytes))?;
            let mut weights = zeroed(self.threshold)?;
            let sources = self.sources(&chosen.indexes, &mut weights)?;
            let mut made = listed(targets.len())?;
            for &target in targets {
                let mut shard = Buffer::zeros(chosen.length)?;
                sources.build(target, &chosen.stripes, &mut shard)?;
                made.push(shard);
            }
            Ok(made)
        })
    }

    /// The shards numbered `targets` of the set whose data is `data`, of any length: the data cut
    /// into the `threshold` data shards of [`Code::shard_len`] bytes, padded with zeros from its
    /// end to the end of the last shard, so that a shard past the data is all zeros, then encoded
    /// as [`Code::encode`] does. The program keeps the length of the data for
    /// [`Code::join`]. Any bytes are symbols in fields whose symbols take every value of their
    /// bytes, such as [`crate::Field::Gf256`]; in others a symbol outside the field is refused.
    /// Fails as [`Code::encode`] does.
    pub fn split(&self, data: &[u8], targets: &[u16]) -> Result<Vec<Buffer>, CodeError> {
        crate::cleared(|| {
            let length = self.shard_len(data.len()).ok_or(CodeError::Length)?;
            let total = length
                .checked_mul(self.threshold)
                .ok_or(CodeError::Length)?;
            let mut whole = Buffer::zeros(total)?;
            if let Some(start) = whole.get_mut(..data.len()) {
                start.copy_from_slice(data);
            }
            let mut stripes = listed(self.threshold)?;
            if length == 0 {
                stripes.resize(self.threshold, &[][..]);
            } else {
                stripes.extend(whole.chunks_exact(length));
            }
            self.encode(&stripes, targets)
        })
    }

    /// The `data_len` bytes of data that [`Code::split`] cut, from any `threshold` or more shards
    /// of its set, given as `(index, bytes)`: the data shards, rebuilt from the first `threshold`
    /// where they are missing, joined in one [`Buffer`]. The rest are only checked, as
    /// [`Code::rebuild`] checks them. Fails as [`Code::rebuild`] does, and with
    /// [`CodeError::Length`] when the shards are not [`Code::shard_len`] of `data_len` long or the
    /// padding past `data_len` is not zeros: they hold data of another length, or one of them is
    /// wrong. Zeros past the data pass for padding, so the length the program kept is the exact
    /// one.
    pub fn join(&self, shards: &[(u16, &[u8])], data_len: usize) -> Result<Buffer, CodeError> {
        crate::cleared(|| {
            let chosen = self.chosen(shards)?;
            if Some(chosen.length) != self.shard_len(data_len) {
                return Err(CodeError::Length);
            }
            self.check_symbols(shards.iter().map(|&(_, bytes)| bytes))?;
            let mut weights = zeroed(self.threshold)?;
            let sources = self.sources(&chosen.indexes, &mut weights)?;
            let mut data = Buffer::zeros(data_len)?;
            // The shards that reach past the data are made here, their padding looked at whole.
            let mut last = Buffer::zeros(chosen.length)?;
            let mut padding = 0;
            let mut pieces = data.chunks_mut(chosen.length.max(1));
            for index in (0..=u16::MAX).take(self.threshold) {
                match pieces.next() {
                    Some(piece) if piece.len() == chosen.length => {
                        sources.build(index, &chosen.stripes, piece)?;
                    }
                    piece => {
                        let piece = piece.unwrap_or_default();
                        sources.build(index, &chosen.stripes, &mut last)?;
                        let (kept, past) = last.split_at_checked(piece.len()).unwrap_or_default();
                        piece.copy_from_slice(kept);
                        padding = past.iter().fold(padding, |any, &byte| any | byte);
                    }
                }
            }
            if padding != 0 {
                return Err(CodeError::Length);
            }
            Ok(data)
        })
    }

    /// Whether the shards beyond the first `threshold` match what those make: they belong together,
    /// which says nothing about who made them. Fails as [`Code::rebuild`] does.
    pub fn redundancy(&self, shards: &[(u16, &[u8])]) -> Result<Redundancy, CodeError> {
        crate::cleared(|| {
            let chosen = self.chosen(shards)?;
            self.check_symbols(shards.iter().map(|&(_, bytes)| bytes))?;
            let spare = shards.get(self.threshold..).unwrap_or_default();
            if spare.is_empty() {
                return Ok(Redundancy::None);
            }
            let mut weights = zeroed(self.threshold)?;
            let sources = self.sources(&chosen.indexes, &mut weights)?;
            // One room for the expected bytes of every shard compared.
            let mut room = Buffer::zeros(COMPARED)?;
            for &(index, bytes) in spare {
                if !sources.agrees_in(index, &chosen.stripes, bytes, &mut room)? {
                    return Ok(Redundancy::Differs);
                }
            }
            Ok(Redundancy::Agrees)
        })
    }
}

/// The sources picked from the shards a caller gave.
struct Chosen<'a> {
    indexes: Vec<u16>,
    stripes: Vec<&'a [u8]>,
    length: usize,
}

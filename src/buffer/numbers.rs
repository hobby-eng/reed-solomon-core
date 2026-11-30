//! Room for numbers of two bytes: the decoders cut their short lists from it. With the `protect`
//! feature the numbers lie in pages of their own, a `SecretVec` of `secret-protection-core`, as a
//! [`Buffer`](super::Buffer)'s bytes do, in the kernel's secret memory where Linux gives it;
//! without it, in the allocator's memory. Either is wiped when let go; with `protect`, room that
//! never held a number goes back as the system made it.

use super::Shortfall;
use core::ops::{Deref, DerefMut};

#[cfg(feature = "protect")]
use secret_protection_core::SecretVec;
#[cfg(not(feature = "protect"))]
use {alloc::vec::Vec, zeroize::Zeroizing};

/// `count` numbers. No numbers take no pages.
#[derive(Default)]
pub(crate) struct Numbers {
    #[cfg(feature = "protect")]
    values: Option<SecretVec<u16>>,
    #[cfg(not(feature = "protect"))]
    values: Zeroizing<Vec<u16>>,
}

impl Numbers {
    /// `count` zeros, refused as [`Buffer::zeros`](super::Buffer::zeros) refuses: in the strict
    /// mode the pages must be protected as it requires, which is checked before a number is
    /// written; otherwise they go, wiped.
    #[cfg(feature = "protect")]
    pub(crate) fn zeros(count: usize) -> Result<Self, Shortfall> {
        if count == 0 {
            return Ok(Self::default());
        }
        let mut values = SecretVec::try_with_capacity(count).map_err(|_| Shortfall::Memory)?;
        super::admitted(super::guarded(
            values.is_locked(),
            values.is_out_of_dumps(),
            values.is_out_of_children(),
        ))?;
        for _ in 0..count {
            values.push(0).map_err(|_| Shortfall::Memory)?;
        }
        Ok(Self {
            values: Some(values),
        })
    }

    /// `count` zeros, refused when the allocator has no room for them.
    #[cfg(not(feature = "protect"))]
    pub(crate) fn zeros(count: usize) -> Result<Self, Shortfall> {
        let mut values = Zeroizing::new(Vec::new());
        values
            .try_reserve_exact(count)
            .map_err(|_| Shortfall::Memory)?;
        values.resize(count, 0);
        Ok(Self { values })
    }

    /// The bytes [`Numbers::zeros`] asks for.
    pub(crate) const fn bytes(count: usize) -> usize {
        count.saturating_mul(size_of::<u16>())
    }
}

impl Deref for Numbers {
    type Target = [u16];

    #[cfg(feature = "protect")]
    fn deref(&self) -> &[u16] {
        self.values.as_deref().unwrap_or_default()
    }

    #[cfg(not(feature = "protect"))]
    fn deref(&self) -> &[u16] {
        &self.values
    }
}

impl DerefMut for Numbers {
    #[cfg(feature = "protect")]
    fn deref_mut(&mut self) -> &mut [u16] {
        self.values.as_deref_mut().unwrap_or_default()
    }

    #[cfg(not(feature = "protect"))]
    fn deref_mut(&mut self) -> &mut [u16] {
        &mut self.values
    }
}

#[cfg(test)]
mod tests {
    use super::Numbers;

    #[test]
    fn the_room_holds_its_numbers() {
        let mut room = Numbers::zeros(3).unwrap();
        assert_eq!(*room, [0, 0, 0]);
        room.copy_from_slice(&[7, 8, 9]);
        assert_eq!(*room, [7, 8, 9]);
        assert_eq!((Numbers::bytes(3), Numbers::bytes(0)), (6, 0));
        assert!(Numbers::zeros(0).unwrap().is_empty());
    }
}

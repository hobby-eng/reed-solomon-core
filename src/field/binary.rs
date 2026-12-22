//! GF(2^m) for a degree from 2 to 16 chosen by the program, with an irreducible polynomial of that
//! degree, such as the primitive ones the cyclic codes need or the polynomial of AES. Products and
//! inverses use masks and fixed chains, never tables or branches on an
//! element, except that zero has no inverse; `examples/timing.rs` checks that the compiled code
//! keeps them so.

use core::fmt;

/// The fewest and the most bits of an element.
pub(super) const DEGREES: core::ops::RangeInclusive<u8> = 2..=16;

/// For each degree from 2 to 16, the primitive polynomial taken when a program names none, its
/// x^m term included: the polynomials Reed–Solomon software commonly takes for these degrees,
/// three or five terms each. The tests check every one of them to be primitive;
/// [`crate::Field::binary`] checks that the polynomial of a chosen field is irreducible, and notes
/// whether it is primitive.
pub(super) const STANDARD: [u32; 15] = [
    0x7, 0xB, 0x13, 0x25, 0x43, 0x89, 0x11D, 0x211, 0x409, 0x805, 0x1053, 0x201B, 0x4443, 0x8003,
    0x1100B,
];

/// A field GF(2^m) by an irreducible polynomial: what [`crate::Field::binary`] makes when the
/// program chooses a field other than the three that have names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Binary {
    degree: u8,
    polynomial: u32,
    /// Whether the powers of x are every nonzero element.
    primitive: bool,
}

impl Binary {
    /// The field, after the checks of [`crate::Field::binary`].
    pub(super) fn checked(degree: u8, polynomial: u32) -> Self {
        let primitive = primitive(degree, polynomial);
        Self {
            degree,
            polynomial,
            primitive,
        }
    }

    /// Whether the polynomial is primitive: the powers of x are every nonzero element, as the
    /// cyclic codes need. The polynomial of AES, 0x11B, is irreducible but not primitive.
    #[must_use]
    pub const fn primitive(self) -> bool {
        self.primitive
    }

    /// `m`: the bits of an element.
    #[must_use]
    pub const fn degree(self) -> u8 {
        self.degree
    }

    /// The polynomial, its x^m term included: x^4 + x + 1 is 0x13.
    #[must_use]
    pub const fn polynomial(self) -> u32 {
        self.polynomial
    }

    /// The number of elements, 2^m.
    pub(super) const fn order(self) -> usize {
        1 << self.degree
    }

    /// The product of `a` and `b`, both below 2^m. `gf256` and `gf2048` repeat this rule with their
    /// constants.
    pub(super) const fn multiply(self, a: u16, b: u16) -> u16 {
        let (mut a, b) = (a as u32, b as u32);
        let mut product = 0;
        let mut bit = 0;
        while bit < self.degree as u32 {
            product ^= a & mask(b >> bit);
            a <<= 1;
            a ^= self.polynomial & mask(a >> self.degree);
            bit += 1;
        }
        // The product is below 2^m, at most 2^16.
        product as u16
    }

    /// The inverse of a nonzero `a`; `None` for zero. It is `a^(2^m − 2)`: the product of `a^2`,
    /// `a^4`, …, `a^(2^(m−1))`, the same chain for every `a`.
    pub(super) const fn inverse(self, a: u16) -> Option<u16> {
        let mut square = a;
        let mut product = 1;
        let mut step = 1;
        while step < self.degree {
            square = self.multiply(square, square);
            product = self.multiply(product, square);
            step += 1;
        }
        if a == 0 { None } else { Some(product) }
    }
}

/// All ones when `bit` is 1, all zeros when it is 0. `black_box` asks the optimiser to keep the
/// mask a mask: with the degree chosen at run time it had turned it into a jump on the bit, and the
/// time of a product followed the bits of an element (AUD-006-SEC001). It is a hint, not a
/// promise, so `examples/timing.rs` checks the compiled code before a release.
const fn mask(bit: u32) -> u32 {
    core::hint::black_box(0_u32.wrapping_sub(bit & 1))
}

/// Whether `polynomial` is an irreducible polynomial of degree `degree`: x^degree is its highest
/// term and no polynomial of degree 1 to degree / 2 divides it, so that the remainders modulo it
/// form a field. That is at most 511 divisions, done when a field is chosen.
pub(super) fn irreducible(degree: u8, polynomial: u32) -> bool {
    if !DEGREES.contains(&degree) || polynomial >> degree != 1 {
        return false;
    }
    (2_u32..1 << (degree / 2 + 1)).all(|divisor| remainder(polynomial, divisor) != 0)
}

/// The remainder of `dividend` divided by a nonzero `divisor`, as polynomials over GF(2).
fn remainder(mut dividend: u32, divisor: u32) -> u32 {
    let top = divisor.ilog2();
    while dividend != 0 && dividend.ilog2() >= top {
        dividend ^= divisor << (dividend.ilog2() - top);
    }
    dividend
}

/// Whether `polynomial` is a primitive polynomial of degree `degree`: x^degree is its highest
/// term, its constant term is 1, and x has the order 2^degree − 1 modulo it, so that the powers
/// of x are every nonzero element. That is at most 65,535 steps, done when a field is chosen.
pub(super) fn primitive(degree: u8, polynomial: u32) -> bool {
    if !DEGREES.contains(&degree) || polynomial >> degree != 1 || polynomial & 1 == 0 {
        return false;
    }
    let order = (1_u32 << degree) - 1;
    let mut power = 1_u32;
    for step in 1..=order {
        power <<= 1;
        if power >> degree & 1 == 1 {
            power ^= polynomial;
        }
        if power == 1 {
            return step == order;
        }
    }
    false
}

/// Why a field was not chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldError {
    /// A degree outside 2 to 16.
    Degree,
    /// A polynomial that is not an irreducible polynomial of the degree: another highest term, or
    /// a factor of a lower degree, as x is when there is no constant term.
    Polynomial,
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Degree => "the degree of the field is not between 2 and 16",
            Self::Polynomial => "the polynomial is not an irreducible polynomial of that degree",
        })
    }
}

impl core::error::Error for FieldError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_standard_polynomial_is_primitive_and_others_are_refused() {
        for (degree, &polynomial) in DEGREES.zip(&STANDARD) {
            assert!(primitive(degree, polynomial), "{degree} {polynomial:#x}");
        }
        // x^4 + x^3 + x^2 + x + 1 is irreducible, but x has the order 5, not 15.
        assert!(!primitive(4, 0x1F));
        // x^4 + x^2 + 1 = (x^2 + x + 1)^2.
        assert!(!primitive(4, 0x15));
        // No constant term, another degree, a degree out of range.
        assert!(!primitive(4, 0x12));
        assert!(!primitive(4, 0x25));
        assert!(!primitive(1, 0x3));
        assert!(!primitive(17, 0x2_0009));
    }

    /// The numbers of irreducible and of primitive polynomials of each degree, which follow from
    /// Gauss's count of irreducible polynomials and Euler's totient of 2^m − 1: 1 and 1 of degree
    /// 2, 2 and 2 of 3, 3 and 2 of 4, … 30 and 16 of 8.
    #[test]
    fn as_many_polynomials_are_irreducible_and_primitive_as_counted() {
        let counts = [
            (1, 1),
            (2, 2),
            (3, 2),
            (6, 6),
            (9, 6),
            (18, 18),
            (30, 16),
            (56, 48),
            (99, 60),
            (186, 176),
        ];
        for (degree, &(irreducibles, primitives)) in (2_u8..).zip(&counts) {
            let all = (1_u32 << degree)..(1 << (degree + 1));
            let found = all.clone().filter(|&p| irreducible(degree, p)).count();
            let generating = all.filter(|&p| primitive(degree, p)).count();
            assert_eq!((found, generating), (irreducibles, primitives), "{degree}");
        }
        for (degree, &polynomial) in DEGREES.zip(&STANDARD) {
            assert!(irreducible(degree, polynomial), "{degree} {polynomial:#x}");
        }
        // AES: irreducible, x of the order 51.
        assert!(irreducible(8, 0x11B) && !primitive(8, 0x11B));
        // x^4 + x^2 + 1 = (x^2 + x + 1)^2, x^4 + x, another degree, a degree out of range.
        assert!(!irreducible(4, 0x15) && !irreducible(4, 0x12) && !irreducible(4, 0x25));
        assert!(!irreducible(1, 0x3) && !irreducible(17, 0x2_0009));
    }

    /// The products and the inverse FIPS-197 (section 4.2 and its S-box) gives in the field of
    /// AES.
    #[test]
    fn the_field_of_aes_multiplies_as_fips_197_does() {
        let aes = Binary::checked(8, 0x11B);
        assert_eq!(aes.multiply(0x57, 0x83), 0xC1);
        assert_eq!(aes.multiply(0x57, 0x13), 0xFE);
        assert_eq!(aes.inverse(0x53), Some(0xCA));
        assert!(!aes.primitive());
    }
}

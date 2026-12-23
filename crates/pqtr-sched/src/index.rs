//! Code-indexed key schedules: which of a slot's leaves a member uses for
//! one identity.
//!
//! A ticketed tag gives each member 2^m keys per slot. Under the index of
//! this module, member i of an N-member committee uses, for an identity id
//! of 32 bytes (a block hash), the leaf
//!
//! ```text
//!     y_i(id) = P_id(α_i),   P_id(X) = m_0 + m_1·X + … + m_{k−1}·X^{k−1}  over GF(2^m),
//! ```
//!
//! where m_0, …, m_{k−1} are the 256 bits of id read as k = ⌈256 / m⌉
//! symbols of m bits (least significant first; the last symbol holds the
//! bits that remain) and α_i is the field element whose bits are the
//! integer i. The index vector of an identity is the Reed–Solomon codeword
//! of its message.
//!
//! **The agreement lemma.** Two distinct identities of one slot share the
//! leaf of at most k − 1 members. The map from id to message is injective,
//! so P_id − P_id′ is a nonzero polynomial of degree at most k − 1; member
//! i shares its leaf exactly when α_i is a root of it, and it has at most
//! k − 1 roots. Nothing is assumed about how the identities were chosen,
//! and no hash beyond the one that made the block hash: two blocks with one
//! hash are one identity.
//!
//! **What it closes.** A member releases one leaf per slot and erases the
//! slot's node ([crate::Master::release_indexed]). Against a ciphertext for
//! id* sealed at threshold t, an adversary that corrupts at most f members
//! (adaptively, after it has seen both index vectors) and receives the
//! honest members' releases for one other identity of the slot holds at
//! most f + (k − 1) of its keys, so it learns nothing when f + k − 1 < t
//! ([CodeIndex::closes]). If honest members are split across r other
//! identities of the slot, the count is f + r·(k − 1) ([CodeIndex::exposure]).
//!
//! Parameters, for 256-bit identities: GF(2^8), k = 32 for up to 256
//! members; GF(2^9), k = 29 for up to 512; GF(2^10), k = 26 for up to
//! 1,024; GF(2^11), k = 24 for up to 2,048. At N = 128, f = 42 the twin
//! is closed for every t ≥ 74; at N = 256, f = 85, for t ≥ 117; at N =
//! 512, f = 170, for t ≥ 199.
use crate::Error;
use pqtr_arith::gf2m::Gf2m;
use pqtr_core::Hash;

/// The smallest and largest field degree.
pub const MIN_FIELD_BITS: u8 = 8;
pub const MAX_FIELD_BITS: u8 = 11;

/// The value at `x` of the polynomial with coefficients `message`, lowest
/// degree first, over GF(2^bits).
pub(crate) fn evaluate(bits: u8, message: &[u16], x: u16) -> u16 {
    Gf2m::new(bits)
        .expect("a degree of pqtr-arith")
        .evaluate(message, x)
}

#[cfg(test)]
fn mul(bits: u8, a: u16, b: u16) -> u16 {
    use pqtr_arith::rs::Field;
    Gf2m::new(bits).unwrap().mul(a, b)
}

/// The number of positions at which two index vectors agree.
pub fn agreement(a: &[u32], b: &[u32]) -> usize {
    a.iter().zip(b).filter(|(x, y)| x == y).count()
}

/// The Reed–Solomon index map of one committee: field GF(2^bits), the
/// committee size, and k = ⌈256 / bits⌉.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeIndex {
    bits: u8,
    members: usize,
}

impl CodeIndex {
    /// The index over GF(2^bits) for a committee of `members`. Refused
    /// unless 8 ≤ bits ≤ 11, the members have distinct points
    /// (members ≤ 2^bits), and the bound k − 1 is below the committee size
    /// (otherwise it says nothing).
    pub fn new(bits: u8, members: usize) -> Result<Self, Error> {
        let code = Self { bits, members };
        if !(MIN_FIELD_BITS..=MAX_FIELD_BITS).contains(&bits)
            || members > 1 << bits
            || code.k() > members
        {
            return Err(Error::InvalidAccess);
        }
        Ok(code)
    }

    /// The smallest field that gives every member a point: GF(2^8) up to
    /// 256 members, GF(2^9) up to 512, and so on.
    pub fn for_committee(members: usize) -> Result<Self, Error> {
        let bits = (MIN_FIELD_BITS..=MAX_FIELD_BITS)
            .find(|&b| members <= 1 << b)
            .ok_or(Error::InvalidAccess)?;
        Self::new(bits, members)
    }

    /// The degree m of the field, and the ticket bits of the slot's lane.
    pub fn bits(&self) -> u8 {
        self.bits
    }

    pub fn members(&self) -> usize {
        self.members
    }

    /// Symbols per message: ⌈256 / m⌉.
    pub fn k(&self) -> usize {
        256usize.div_ceil(usize::from(self.bits))
    }

    /// The most members two distinct identities can share a leaf at.
    pub fn max_agreement(&self) -> usize {
        self.k() - 1
    }

    /// Whether a ciphertext sealed at threshold `t` stays closed against
    /// `corrupt` members and the honest releases for one other identity of
    /// the slot.
    pub fn closes(&self, corrupt: usize, t: usize) -> bool {
        self.exposure(corrupt, 1) < t
    }

    /// The most keys of a ciphertext for one identity an adversary holds
    /// when it corrupts `corrupt` members and honest members release for
    /// `others` other identities of the slot.
    pub fn exposure(&self, corrupt: usize, others: usize) -> usize {
        corrupt + others * self.max_agreement()
    }

    /// The message of an identity: its 256 bits as k symbols of m bits,
    /// least significant bit of byte 0 first.
    pub fn message(&self, id: &Hash) -> Vec<u16> {
        let m = usize::from(self.bits);
        (0..self.k())
            .map(|s| {
                (0..m)
                    .map(|b| s * m + b)
                    .filter(|&at| at < 256 && (id[at / 8] >> (at % 8)) & 1 == 1)
                    .fold(0u16, |acc, at| acc | 1 << (at - s * m))
            })
            .collect()
    }

    /// The identity of a message: the inverse of [CodeIndex::message].
    /// None if a symbol has bits past the 256th.
    pub fn identity(&self, message: &[u16]) -> Option<Hash> {
        let m = usize::from(self.bits);
        if message.len() != self.k() {
            return None;
        }
        let mut id = [0u8; 32];
        for (s, &sym) in message.iter().enumerate() {
            if sym >> m != 0 {
                return None;
            }
            for b in 0..m {
                if (sym >> b) & 1 == 1 {
                    let at = s * m + b;
                    if at >= 256 {
                        return None;
                    }
                    id[at / 8] |= 1 << (at % 8);
                }
            }
        }
        Some(id)
    }

    /// Member `position`'s leaf for `id`. Panics if the position is not in
    /// the committee.
    pub fn index(&self, id: &Hash, position: usize) -> u32 {
        assert!(position < self.members, "position outside the committee");
        u32::from(evaluate(self.bits, &self.message(id), position as u16))
    }

    /// Every member's leaf for `id`, in committee order.
    pub fn vector(&self, id: &Hash) -> Vec<u32> {
        let message = self.message(id);
        (0..self.members)
            .map(|i| u32::from(evaluate(self.bits, &message, i as u16)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every pair of distinct codewords over GF(16), with all 16 points,
    /// agrees in at most k − 1 places, for k = 2 and 3; and the bound is
    /// met. Pairwise, without using that the code is linear.
    #[test]
    fn agreement_lemma_exhaustive_over_gf16() {
        for k in [2usize, 3] {
            let words: Vec<Vec<u16>> = (0..16u32.pow(k as u32))
                .map(|w| {
                    let msg: Vec<u16> = (0..k).map(|s| ((w >> (4 * s)) & 15) as u16).collect();
                    (0..16).map(|x| evaluate(4, &msg, x)).collect()
                })
                .collect();
            let mut worst = 0;
            for i in 0..words.len() {
                for j in i + 1..words.len() {
                    let a = words[i]
                        .iter()
                        .zip(&words[j])
                        .filter(|(x, y)| x == y)
                        .count();
                    worst = worst.max(a);
                }
            }
            assert_eq!(worst, k - 1, "k = {k}");
        }
    }

    /// The same bound over the fields the index uses, exhaustively for
    /// k = 2: by linearity two codewords agree where their difference
    /// vanishes, so it is enough that every nonzero message of degree at
    /// most 1 has at most one root among all 2^m points; and the
    /// difference of the codewords is the codeword of the difference.
    #[test]
    fn agreement_lemma_exhaustive_at_degree_one() {
        for bits in [8u8, 9] {
            let q = 1u16 << bits;
            for m0 in 0..q {
                for m1 in 0..q {
                    if (m0, m1) == (0, 0) {
                        continue;
                    }
                    let roots = (0..q)
                        .filter(|&x| evaluate(bits, &[m0, m1], x) == 0)
                        .count();
                    assert!(roots <= 1, "GF(2^{bits}): {m0} + {m1} X has {roots} roots");
                }
            }
            let (a, b) = ([3u16, 77, 5], [9u16, 1, 200]);
            let d: Vec<u16> = a.iter().zip(&b).map(|(x, y)| x ^ y).collect();
            for x in 0..q {
                assert_eq!(
                    evaluate(bits, &a, x) ^ evaluate(bits, &b, x),
                    evaluate(bits, &d, x)
                );
            }
        }
    }

    /// The polynomial with roots at the first k − 1 points and leading
    /// coefficient 1, as a message.
    fn vanishing(code: &CodeIndex, at: &[u16]) -> Vec<u16> {
        let mut p = vec![1u16];
        for &r in at {
            // p · (X + r): characteristic 2.
            let mut next = vec![0u16; p.len() + 1];
            for (d, &c) in p.iter().enumerate() {
                next[d + 1] ^= c;
                next[d] ^= mul(code.bits, c, r);
            }
            p = next;
        }
        p.resize(code.k(), 0);
        p
    }

    /// Two identities that agree at exactly k − 1 chosen members exist at
    /// every committee size the index serves: the bound is tight, and a
    /// twin made from them is the boundary of [CodeIndex::closes].
    #[test]
    fn the_bound_is_met_at_real_size() {
        for (bits, n) in [(8u8, 128usize), (8, 256), (9, 512), (11, 2000)] {
            let code = CodeIndex::new(bits, n).unwrap();
            let id = pqtr_core::keccak(&[b"victim", &[bits]]);
            let at: Vec<u16> = (0..code.max_agreement() as u16)
                .map(|i| 3 * i + 1)
                .collect();
            let d = vanishing(&code, &at);
            let twin_msg: Vec<u16> = code
                .message(&id)
                .iter()
                .zip(&d)
                .map(|(a, b)| a ^ b)
                .collect();
            let twin = code
                .identity(&twin_msg)
                .expect("the top symbol stays inside 256 bits");
            assert_ne!(twin, id);
            let (a, b) = (code.vector(&id), code.vector(&twin));
            assert_eq!(
                agreement(&a, &b),
                code.max_agreement(),
                "GF(2^{bits}), N = {n}"
            );
            for (i, (x, y)) in a.iter().zip(&b).enumerate() {
                assert_eq!(x == y, at.contains(&(i as u16)), "member {i}");
                assert!(*x < 1 << bits);
            }
        }
    }

    #[test]
    fn message_and_identity_are_inverse() {
        for bits in 8..=11u8 {
            let code = CodeIndex::new(bits, 1 << bits).unwrap();
            for seed in 0..20u8 {
                let id = pqtr_core::keccak(&[&[seed, bits]]);
                let msg = code.message(&id);
                assert_eq!(msg.len(), code.k());
                assert_eq!(code.identity(&msg), Some(id));
            }
            // A bit past the 256th has no identity.
            let mut msg = code.message(&[0xff; 32]);
            if 256 % usize::from(bits) != 0 {
                *msg.last_mut().unwrap() |= 1 << (bits - 1);
                assert_eq!(code.identity(&msg), None);
            }
        }
    }

    /// The parameters the module documentation states, at their
    /// boundaries.
    #[test]
    fn parameters_at_the_boundary() {
        let k = |bits, n| CodeIndex::new(bits, n).unwrap().k();
        assert_eq!(
            (k(8, 128), k(9, 512), k(10, 1024), k(11, 2048)),
            (32, 29, 26, 24)
        );
        assert_eq!(CodeIndex::for_committee(128).unwrap().bits(), 8);
        assert_eq!(CodeIndex::for_committee(256).unwrap().bits(), 8);
        assert_eq!(CodeIndex::for_committee(257).unwrap().bits(), 9);
        assert_eq!(CodeIndex::for_committee(512).unwrap().bits(), 9);
        assert_eq!(CodeIndex::for_committee(2000).unwrap().bits(), 11);
        assert!(CodeIndex::for_committee(2049).is_err());
        // Distinct points: 2^m members and no more.
        assert!(CodeIndex::new(8, 256).is_ok());
        assert!(CodeIndex::new(8, 257).is_err());
        // A committee no larger than k gets no bound.
        assert!(CodeIndex::new(8, 32).is_ok());
        assert!(CodeIndex::new(8, 31).is_err());
        assert!(CodeIndex::new(7, 100).is_err());
        assert!(CodeIndex::new(12, 100).is_err());
        // Closed exactly from t = f + k on.
        for (n, f, t_min) in [
            (128usize, 42usize, 74usize),
            (256, 85, 117),
            (512, 170, 199),
            (2000, 666, 690),
        ] {
            let code = CodeIndex::for_committee(n).unwrap();
            assert!(code.closes(f, t_min), "N = {n}");
            assert!(!code.closes(f, t_min - 1), "N = {n}");
            assert_eq!(code.exposure(f, 2), f + 2 * code.max_agreement());
        }
    }
}

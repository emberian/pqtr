//! Independent SHAKE256 streams squeezed side by side.
//!
//! Many streams in the protocols are independent: the challenge matrices of
//! the dealings a validator checks, the pairwise mask streams of one party.
//! A vector Keccak permutes several states for about the cost of one: four
//! per AVX2 permutation on x86-64 (found at run time) and two per NEON
//! permutation on aarch64, from `libcrux-sha3` (Cryspen's Keccak, which the
//! workspace already uses through ML-KEM). Each lane's bytes are exactly
//! the SHAKE256 output of its input; the streams only advance together.
//!
//! The vector permutations take inputs shorter than one block (136 bytes),
//! equal in length within a group. Lanes that do not fit run on the scalar
//! Keccak of `sha3`; the result is the same either way.

use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

/// Bytes squeezed per permutation.
pub const RATE: usize = 136;

/// `len || part` for each part, `len` as 8 little-endian bytes: the input
/// framing of pqtr-c1's `ShakeRng::from_parts` and pqtr-tske's `Xof::new`.
pub fn framed(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(parts.iter().map(|p| 8 + p.len()).sum());
    for p in parts {
        out.extend_from_slice(&(p.len() as u64).to_le_bytes());
        out.extend_from_slice(p);
    }
    out
}

/// SHAKE256 of every input, read in lockstep.
pub struct ShakeLanes {
    groups: Vec<Group>,
    /// The current block of every lane, `RATE` bytes each.
    blocks: Vec<u8>,
    /// Bytes of the current blocks already handed out; `RATE` when a new
    /// block is due.
    pos: usize,
    started: bool,
}

enum Group {
    One(Box<sha3::Shake256Reader>),
    #[cfg(target_arch = "x86_64")]
    X4(Box<x4::State>),
    #[cfg(target_arch = "aarch64")]
    X2(Box<libcrux_sha3::neon::x2::incremental::KeccakState>),
}

impl Group {
    fn lanes(&self) -> usize {
        match self {
            Group::One(_) => 1,
            #[cfg(target_arch = "x86_64")]
            Group::X4(_) => 4,
            #[cfg(target_arch = "aarch64")]
            Group::X2(_) => 2,
        }
    }
}

/// How many lanes one vector permutation carries here, 1 if none.
pub fn width() -> usize {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        return 4;
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("neon") {
        return 2;
    }
    1
}

impl ShakeLanes {
    /// One stream per input.
    pub fn new(inputs: &[&[u8]]) -> Self {
        Self::with_width(inputs, width())
    }

    /// The scalar Keccak for every lane, for comparisons.
    pub fn portable(inputs: &[&[u8]]) -> Self {
        Self::with_width(inputs, 1)
    }

    fn with_width(inputs: &[&[u8]], width: usize) -> Self {
        let mut groups = Vec::new();
        let mut i = 0;
        while i < inputs.len() {
            let rest = &inputs[i..];
            let fits = |w: usize| {
                w > 1
                    && w == width
                    && rest.len() >= w
                    && rest[..w]
                        .iter()
                        .all(|x| x.len() == rest[0].len() && x.len() < RATE)
            };
            let group = if fits(4) {
                vector_group(&rest[..4])
            } else if fits(2) {
                vector_group(&rest[..2])
            } else {
                None
            };
            let group = group.unwrap_or_else(|| {
                let mut h = Shake256::default();
                h.update(rest[0]);
                Group::One(Box::new(h.finalize_xof()))
            });
            i += group.lanes();
            groups.push(group);
        }
        Self {
            groups,
            blocks: vec![0; RATE * inputs.len()],
            pos: RATE,
            started: false,
        }
    }

    pub fn lanes(&self) -> usize {
        self.blocks.len() / RATE
    }

    /// The next `outs[l].len()` bytes of every lane `l`; all of the same length.
    pub fn fill(&mut self, outs: &mut [&mut [u8]]) {
        assert_eq!(outs.len(), self.lanes());
        let len = outs.first().map_or(0, |o| o.len());
        assert!(
            outs.iter().all(|o| o.len() == len),
            "lanes advance together"
        );
        let mut done = 0;
        while done < len {
            if self.pos == RATE {
                self.squeeze();
            }
            let take = (RATE - self.pos).min(len - done);
            for (l, out) in outs.iter_mut().enumerate() {
                let block = &self.blocks[l * RATE..(l + 1) * RATE];
                out[done..done + take].copy_from_slice(&block[self.pos..self.pos + take]);
            }
            self.pos += take;
            done += take;
        }
    }

    fn squeeze(&mut self) {
        let first = !self.started;
        self.started = true;
        let mut lane = 0;
        for g in &mut self.groups {
            let n = g.lanes();
            let blocks = &mut self.blocks[lane * RATE..(lane + n) * RATE];
            match g {
                Group::One(r) => r.read(blocks),
                #[cfg(target_arch = "x86_64")]
                Group::X4(s) => s.squeeze(first, blocks),
                #[cfg(target_arch = "aarch64")]
                Group::X2(s) => x2::squeeze(s, first, blocks),
            }
            lane += n;
        }
        self.pos = 0;
    }
}

impl Drop for ShakeLanes {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.blocks);
    }
}

#[allow(unused_variables)]
fn vector_group(inputs: &[&[u8]]) -> Option<Group> {
    #[cfg(target_arch = "x86_64")]
    if inputs.len() == 4 {
        let s = x4::State::absorb([inputs[0], inputs[1], inputs[2], inputs[3]])?;
        return Some(Group::X4(Box::new(s)));
    }
    #[cfg(target_arch = "aarch64")]
    if inputs.len() == 2 {
        return Some(Group::X2(Box::new(x2::absorb([inputs[0], inputs[1]]))));
    }
    None
}

/// The only `unsafe` code in this crate, and one of the two places where the
/// tree allows it (README.md): calls into functions compiled for
/// AVX2. A [x4::State] is made only after AVX2 was detected, so its methods
/// may make them.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod x4 {
    use super::RATE;
    use libcrux_sha3::avx2::x4::incremental::{self as inc, KeccakState};

    pub(super) struct State(KeccakState);

    impl State {
        /// `None` without AVX2.
        pub(super) fn absorb(inputs: [&[u8]; 4]) -> Option<Self> {
            if !std::arch::is_x86_feature_detected!("avx2") {
                return None;
            }
            // SAFETY: AVX2 was detected just above.
            Some(Self(unsafe { absorb(inputs) }))
        }

        pub(super) fn squeeze(&mut self, first: bool, blocks: &mut [u8]) {
            // SAFETY: a State exists only where AVX2 was detected.
            unsafe { squeeze(&mut self.0, first, blocks) }
        }
    }

    #[target_feature(enable = "avx2")]
    fn absorb(inputs: [&[u8]; 4]) -> KeccakState {
        let mut s = inc::init();
        inc::shake256_absorb_final(&mut s, inputs[0], inputs[1], inputs[2], inputs[3]);
        s
    }

    #[target_feature(enable = "avx2")]
    fn squeeze(s: &mut KeccakState, first: bool, blocks: &mut [u8]) {
        let (b0, rest) = blocks.split_at_mut(RATE);
        let (b1, rest) = rest.split_at_mut(RATE);
        let (b2, b3) = rest.split_at_mut(RATE);
        if first {
            inc::shake256_squeeze_first_block(s, b0, b1, b2, b3);
        } else {
            inc::shake256_squeeze_next_block(s, b0, b1, b2, b3);
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod x2 {
    use super::RATE;
    use libcrux_sha3::neon::x2::incremental::{self as inc, KeccakState};

    pub(super) fn absorb(inputs: [&[u8]; 2]) -> KeccakState {
        let mut s = inc::init();
        inc::shake256_absorb_final(&mut s, inputs[0], inputs[1]);
        s
    }

    pub(super) fn squeeze(s: &mut KeccakState, first: bool, blocks: &mut [u8]) {
        let (b0, b1) = blocks.split_at_mut(RATE);
        if first {
            inc::shake256_squeeze_first_block(s, b0, b1);
        } else {
            inc::shake256_squeeze_next_block(s, b0, b1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shake(input: &[u8], len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        crate::shake256(&[input], &mut out);
        out
    }

    #[test]
    fn every_lane_is_its_own_shake256() {
        // Equal short inputs (vector groups), unequal ones, long ones, and
        // groups cut short at the end.
        let inputs: Vec<Vec<u8>> = (0..11u8)
            .map(|i| {
                let len = match i {
                    0..=3 => 63,
                    4 | 5 => 135,
                    6 => 136,
                    7 => 300,
                    8 => 0,
                    _ => 63,
                };
                (0..len).map(|j| (j as u8).wrapping_mul(31) ^ i).collect()
            })
            .collect();
        let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
        // Reads that cross block boundaries in every way.
        let reads = [1usize, 135, 136, 137, 2048, 7, 272, 5000];
        let total: usize = reads.iter().sum();
        for lanes in [ShakeLanes::new(&refs), ShakeLanes::portable(&refs)] {
            let mut lanes = lanes;
            let mut got = vec![Vec::new(); refs.len()];
            for &r in &reads {
                let mut bufs = vec![vec![0u8; r]; refs.len()];
                let mut outs: Vec<&mut [u8]> = bufs.iter_mut().map(|b| b.as_mut_slice()).collect();
                lanes.fill(&mut outs);
                for (g, b) in got.iter_mut().zip(&bufs) {
                    g.extend_from_slice(b);
                }
            }
            for (input, g) in refs.iter().zip(&got) {
                assert_eq!(g, &shake(input, total));
            }
        }
    }

    #[test]
    fn framing_matches_the_streaming_hash() {
        let parts: [&[u8]; 3] = [b"c1v2/H_R/expand", &[7; 32], b""];
        let mut want = [0u8; 64];
        let mut h = Shake256::default();
        for p in parts {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p);
        }
        h.finalize_xof().read(&mut want);
        assert_eq!(shake(&framed(&parts), 64), want);
    }
}

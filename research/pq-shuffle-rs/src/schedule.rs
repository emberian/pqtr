//! The public layers, one partition of the positions into blocks per layer,
//! from the beacon.
//!
//! `Schedule::proved` is schedule P_B of `pq-shuffle/PROOF.md` (section 10)
//! with the layer counts of its Theorem B2: one radix-B pass relabelled by a
//! uniform permutation (log_B M layers; the blocks of layer k are the B
//! positions whose labels agree outside digit k), then layers on uniformly
//! random partitions into blocks of B. Each block of each layer is permuted
//! by its own secret uniform permutation. B = 2 is the matching schedule of
//! Theorem 2 (the butterfly pass, then uniform matchings). No other schedule
//! here has a proved bound.
use crate::draw::Stream;

/// The M positions of one layer: consecutive chunks of `block` are its
/// blocks, each in the order of the rows and columns of its matrix.
pub type Layer = Vec<u32>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One relabelled radix pass, then uniformly random partitions.
    PassThenPartitions,
    /// Radix passes only, each relabelled afresh. UNPROVED: for B = 2 the
    /// conjecture it was costed on is false (REFEREE.md, section 3), and the
    /// weaker one that would give the same layer counts is open.
    UnprovedPassesOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    pub m: usize,
    /// Positions per block: 2 (switches), 4, or 16.
    pub block: usize,
    pub layers: usize,
    pub kind: Kind,
    /// The distance from uniform is at most 2^-lambda, by Theorem B2.
    pub proved: Option<u32>,
}

/// (B, M, lambda, layers). B = 2: PROOF.md Theorem 2, recomputed by the
/// referee. B = 4: Theorem B2 with Lemma B10 for the shapes with j = 3,
/// computed by `pq-shuffle/block_bound.py` (exact integers; output
/// `block_bound-exact3.out`). B = 16: Theorem B2 (`block_bound.py` /
/// `docs/horizon/05-block-shuffle.md` section 2.6).
const PROVED: [(usize, usize, u32, usize); 27] = [
    (2, 1024, 40, 56),
    (2, 1024, 64, 80),
    (2, 1024, 128, 144),
    (2, 4096, 40, 61),
    (2, 4096, 42, 62),
    (2, 4096, 43, 63),
    (2, 4096, 44, 64),
    (2, 4096, 64, 83),
    (2, 4096, 128, 147),
    (2, 16384, 40, 68),
    (2, 16384, 64, 86),
    (2, 16384, 128, 150),
    (4, 1024, 40, BLOCK4[0]),
    (4, 1024, 64, BLOCK4[1]),
    (4, 1024, 128, BLOCK4[2]),
    (4, 4096, 40, BLOCK4[3]),
    (4, 4096, 64, BLOCK4[4]),
    (4, 4096, 128, BLOCK4[5]),
    (4, 16384, 40, BLOCK4[6]),
    (4, 16384, 64, BLOCK4[7]),
    (4, 16384, 128, BLOCK4[8]),
    (16, 256, 40, BLOCK16[0]),
    (16, 256, 64, BLOCK16[1]),
    (16, 256, 128, BLOCK16[2]),
    (16, 4096, 40, BLOCK16[3]),
    (16, 4096, 64, BLOCK16[4]),
    (16, 4096, 128, BLOCK16[5]),
];
const BLOCK4: [usize; 9] = [28, 40, 72, 29, 41, 73, 32, 43, 75];
const BLOCK16: [usize; 6] = [13, 19, 35, 15, 21, 37];

impl Schedule {
    /// None for block sizes, sizes and targets that the bound has not been
    /// evaluated at.
    pub fn proved(m: usize, block: usize, lambda: u32) -> Option<Self> {
        let &(block, m, proved, layers) = PROVED.iter().find(|r| r.0 == block && r.1 == m && r.2 == lambda)?;
        Some(Self {
            m,
            block,
            layers,
            kind: Kind::PassThenPartitions,
            proved: Some(proved),
        })
    }
    /// The proved shape with a caller's layer count: no claim attached.
    pub fn custom(m: usize, block: usize, layers: usize) -> Self {
        assert!(matches!(block, 2 | 4 | 16) && Self::digits(m, block).is_some());
        Self {
            m,
            block,
            layers,
            kind: Kind::PassThenPartitions,
            proved: None,
        }
    }
    pub fn unproved_passes_only(m: usize, block: usize, passes: usize) -> Self {
        let d = Self::digits(m, block).expect("M a power of the block size");
        Self {
            m,
            block,
            layers: passes * d,
            kind: Kind::UnprovedPassesOnly,
            proved: None,
        }
    }
    /// log_B M, if M is a power of B with at least one digit.
    pub fn digits(m: usize, block: usize) -> Option<usize> {
        let d = m.checked_ilog(block)? as usize;
        (d >= 1 && block.pow(d as u32) == m).then_some(d)
    }
    /// Blocks per layer.
    pub fn width(&self) -> usize {
        self.m / self.block
    }
    pub fn blocks(&self) -> usize {
        self.layers * self.width()
    }
    /// Every layer's partition, a function of the 32 beacon bytes.
    pub fn layers(&self, beacon: &[u8; 32]) -> Vec<Layer> {
        let d = Self::digits(self.m, self.block).unwrap();
        let mut coins = Stream::new(b"schedule", &[beacon]);
        let mut perm = vec![];
        (0..self.layers)
            .map(|l| {
                let digit = l % d;
                let pass = l < d || self.kind == Kind::UnprovedPassesOnly;
                if digit == 0 || !pass {
                    perm = coins.permutation(self.m)
                }
                if pass { radix(&perm, self.block, digit) } else { perm.clone() }
            })
            .collect()
    }
}

/// The radix-B layer on digit k, relabelled: the blocks are the labels that
/// agree outside digit k, in the order of that digit. For B = 2 this is the
/// butterfly layer on bit k.
pub fn radix(perm: &[u32], block: usize, k: usize) -> Layer {
    let stride = block.pow(k as u32);
    (0..perm.len())
        .filter(|i| i / stride % block == 0)
        .flat_map(|i| (0..block).map(move |d| perm[i + d * stride]))
        .collect()
}

/// The network in the clear: `at[pos]` is the input at position `pos` after
/// every layer. `perms` holds one permutation per block, layer by layer:
/// the block's position i receives what was at its position sigma(i), which
/// is row i of its permutation matrix.
pub fn network(m: usize, block: usize, layers: &[Layer], perms: &[Vec<u8>]) -> Vec<u32> {
    let mut at: Vec<u32> = (0..m as u32).collect();
    let mut perms = perms.iter();
    for layer in layers {
        for b in layer.chunks_exact(block) {
            let sigma = perms.next().expect("one permutation per block");
            let old: Vec<u32> = b.iter().map(|&p| at[p as usize]).collect();
            for (i, &p) in b.iter().enumerate() {
                at[p as usize] = old[sigma[i] as usize];
            }
        }
    }
    assert!(perms.next().is_none());
    at
}

/// A switch's permutation from its coin.
pub fn swap(coin: bool) -> Vec<u8> {
    if coin { vec![1, 0] } else { vec![0, 1] }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, HashMap};

    fn sorted(l: &Layer) -> Vec<u32> {
        let mut v = l.clone();
        v.sort_unstable();
        v
    }

    #[test]
    fn layers_are_partitions_of_the_right_kind() {
        let s = Schedule::proved(4096, 2, 40).unwrap();
        assert_eq!((s.layers, s.proved), (61, Some(40)));
        assert_eq!(Schedule::proved(4096, 2, 64).unwrap().layers, 83);
        // block_bound-exact3.out
        assert_eq!(Schedule::proved(4096, 4, 40).unwrap().layers, 29);
        assert_eq!(Schedule::proved(4096, 4, 64).unwrap().layers, 41);
        assert_eq!(Schedule::proved(1024, 4, 40).unwrap().layers, 28);
        assert_eq!(Schedule::proved(4096, 16, 40).unwrap().layers, 15);
        assert_eq!(Schedule::proved(4096, 16, 64).unwrap().layers, 21);
        assert_eq!(Schedule::proved(4096, 16, 128).unwrap().layers, 37);
        assert_eq!(Schedule::proved(256, 16, 40).unwrap().layers, 13);
        assert_eq!(Schedule::proved(4096, 2, 41), None);
        assert_eq!(Schedule::proved(4096, 8, 40), None);
        assert_eq!(Schedule::proved(64, 2, 40), None);
        assert_eq!(Schedule::unproved_passes_only(4096, 2, 5).proved, None);
        assert_eq!(Schedule::digits(32, 4), None);
        assert_eq!(Schedule::digits(64, 4), Some(3));
        for (block, d) in [(2, 6), (4, 3)] {
            for s in [Schedule::custom(64, block, 9), Schedule::unproved_passes_only(64, block, 2)] {
                let all = s.layers(&[7; 32]);
                assert_eq!(all.len(), s.layers);
                for l in &all {
                    assert_eq!(sorted(l), (0..64).collect::<Vec<_>>());
                }
                // Every pass and every random layer draws its own permutation.
                let distinct: BTreeSet<&Layer> = all.iter().collect();
                assert_eq!(distinct.len(), all.len());
                if s.kind == Kind::UnprovedPassesOnly {
                    let blocks = |l: &Layer| -> BTreeSet<Vec<u32>> { l.chunks(block).map(|b| { let mut b = b.to_vec(); b.sort(); b }).collect() };
                    assert_ne!(blocks(&all[0]), blocks(&all[d]));
                }
                // The first pass: with the cyclic shift in every block, the
                // pass adds one to every digit of every label, so it sends
                // each position to another, and B times over to itself.
                let shift: Vec<u8> = (0..block as u8).map(|i| (i + 1) % block as u8).collect();
                let perms = vec![shift; d * 64 / block];
                let once = network(64, block, &all[..d], &perms);
                assert!((0..64).all(|x| once[x] != x as u32));
                let mut again: Vec<u32> = (0..64).collect();
                for _ in 0..block {
                    again = again.iter().map(|&x| once[x as usize]).collect();
                }
                assert_eq!(again, (0..64).collect::<Vec<u32>>());
                // The pass's blocks: the labels of a block agree outside one digit.
                let perm = Stream::new(b"schedule", &[&[7u8; 32]]).permutation(64);
                let label: HashMap<u32, usize> = perm.iter().enumerate().map(|(i, &p)| (p, i)).collect();
                for (k, l) in all[..d].iter().enumerate() {
                    for b in l.chunks(block) {
                        let stride = block.pow(k as u32);
                        let base = label[&b[0]];
                        for (dgt, p) in b.iter().enumerate() {
                            assert_eq!(label[p], base + dgt * stride);
                        }
                    }
                }
                assert_ne!(all, s.layers(&[8; 32]));
            }
        }
        // B = 2 keeps the matchings it had: pairs (perm[i], perm[i | 2^k]).
        let s = Schedule::custom(16, 2, 5);
        let perm = Stream::new(b"schedule", &[&[3u8; 32]]).permutation(16);
        let first = s.layers(&[3; 32]);
        for k in 0..4 {
            let want: Vec<u32> = (0..16).filter(|i| i >> k & 1 == 0).flat_map(|i| [perm[i], perm[i | 1 << k]]).collect();
            assert_eq!(first[k], want);
        }
    }

    /// M! * sum P^2 - 1, exactly: the law of the network over every choice
    /// of block permutations, as a count over (B!)^blocks.
    fn chi2(m: usize, block: usize, layers: &[Layer]) -> f64 {
        let blocks = layers.len() * m / block;
        let all: Vec<Vec<u8>> = permutations(block).into_iter().map(|p| p.into_iter().map(|x| x as u8).collect()).collect();
        let mut count: HashMap<Vec<u32>, u64> = HashMap::new();
        let total = all.len().pow(blocks as u32);
        for c in 0..total {
            let perms: Vec<Vec<u8>> = (0..blocks).map(|i| all[c / all.len().pow(i as u32) % all.len()].clone()).collect();
            *count.entry(network(m, block, layers, &perms)).or_default() += 1;
        }
        let fact: u64 = (1..=m as u64).product();
        let sq: u64 = count.values().map(|c| c * c).sum();
        (fact * sq) as f64 / (total as f64).powi(2) - 1.0
    }
    fn permutations(m: usize) -> Vec<Vec<u32>> {
        if m == 0 {
            return vec![vec![]];
        }
        permutations(m - 1)
            .into_iter()
            .flat_map(|p| {
                (0..m).map(move |i| {
                    let mut q = p.clone();
                    q.insert(i, m as u32 - 1);
                    q
                })
            })
            .collect()
    }

    /// PROOF.md's exact values. Every sum is a rational that f64 holds
    /// exactly here, so the comparisons are equalities.
    #[test]
    fn small_networks_have_the_proved_chi_square() {
        // M = 4, B = 2, schedule P with R' matchings, over every relabelling,
        // every matching sequence and every coin: f^2 b c^R' = 2^-(R' + 1) on
        // the shape (2,2) and zero elsewhere.
        let perms = permutations(4);
        let matchings: [Layer; 3] = [vec![0, 1, 2, 3], vec![0, 2, 1, 3], vec![0, 3, 1, 2]];
        for extra in 0..3u32 {
            let mut sum = 0.0;
            for p in &perms {
                for seq in 0..3usize.pow(extra) {
                    let mut layers = vec![radix(p, 2, 0), radix(p, 2, 1)];
                    layers.extend((0..extra).map(|i| matchings[seq / 3usize.pow(i) % 3].clone()));
                    sum += chi2(4, 2, &layers);
                }
            }
            assert_eq!(sum / 24.0 / 3f64.powi(extra as i32), 0.5f64.powi(extra as i32 + 1));
        }
        // M = 8, one pass: 8.84375, for every relabelling alike.
        for seed in 0..3 {
            let s = Schedule::unproved_passes_only(8, 2, 1);
            assert_eq!(chi2(8, 2, &s.layers(&[seed; 32])), 8.84375);
        }
        // M = 16, B = 4, two layers: the pass permutes the rows and then the
        // columns of the relabelled 4 x 4 grid. A row and a column meet in
        // one position, so the two Young subgroups meet in the identity and
        // the pass is uniform on (4!)^8 distinct permutations.
        let s = Schedule::custom(16, 4, 2);
        let l = s.layers(&[1; 32]);
        let rows: Vec<BTreeSet<u32>> = l[0].chunks(4).map(|b| b.iter().copied().collect()).collect();
        let cols: Vec<BTreeSet<u32>> = l[1].chunks(4).map(|b| b.iter().copied().collect()).collect();
        assert!(rows.iter().all(|x| cols.iter().all(|y| x.intersection(y).count() == 1)));
        // One uniform block layer of four is uniform on S_4.
        assert_eq!(chi2(4, 4, &[vec![2, 0, 3, 1]]), 0.0);
    }

    /// The sampler that turns the beacon into permutations is uniform at
    /// M = 4: 24 cells, 48,000 draws, chi-square below its 1 - 10^-6 point.
    #[test]
    fn beacon_permutations_are_uniform_at_four() {
        let mut s = Stream::new(b"test", &[]);
        let mut count: HashMap<Vec<u32>, f64> = HashMap::new();
        for _ in 0..48_000 {
            *count.entry(s.permutation(4)).or_default() += 1.0;
        }
        assert_eq!(count.len(), 24);
        let stat: f64 = count.values().map(|c| (c - 2000.0).powi(2) / 2000.0).sum();
        assert!(stat < 73.0, "{stat}");
    }
}

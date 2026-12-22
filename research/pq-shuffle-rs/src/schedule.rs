//! The public matchings, one per layer, from the beacon.
//!
//! `Schedule::proved` is schedule P of `pq-shuffle/PROOF.md` with the layer
//! counts of its Theorem 2, which the referee recomputed: one butterfly
//! pass relabelled by a uniform permutation, then uniformly random
//! matchings. No other schedule here has a proved bound.
use crate::draw::Stream;

pub type Matching = Vec<(u32, u32)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One relabelled butterfly pass, then uniformly random matchings.
    PassThenMatchings,
    /// Butterfly passes only, each relabelled afresh. UNPROVED: the
    /// conjecture it was costed on is false (REFEREE.md, section 3), and
    /// the weaker one that would give the same layer counts is open.
    UnprovedButterflyOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    pub m: usize,
    pub layers: usize,
    pub kind: Kind,
    /// The distance from uniform is at most 2^-lambda, by Theorem 2.
    pub proved: Option<u32>,
}

/// (M, lambda, layers).
const PROVED: [(usize, u32, usize); 12] = [
    (1024, 40, 56),
    (1024, 64, 80),
    (1024, 128, 144),
    (4096, 40, 61),
    (4096, 42, 62),
    (4096, 43, 63),
    (4096, 44, 64),
    (4096, 64, 83),
    (4096, 128, 147),
    (16384, 40, 68),
    (16384, 64, 86),
    (16384, 128, 150),
];

impl Schedule {
    /// None for sizes and targets that Theorem 2 has not been evaluated at.
    pub fn proved(m: usize, lambda: u32) -> Option<Self> {
        let &(m, proved, layers) = PROVED.iter().find(|r| r.0 == m && r.1 == lambda)?;
        Some(Self {
            m,
            layers,
            kind: Kind::PassThenMatchings,
            proved: Some(proved),
        })
    }
    /// The proved shape with a caller's layer count: no claim attached.
    pub fn custom(m: usize, layers: usize) -> Self {
        assert!(m.is_power_of_two() && m >= 2);
        Self {
            m,
            layers,
            kind: Kind::PassThenMatchings,
            proved: None,
        }
    }
    pub fn unproved_butterfly_only(m: usize, passes: usize) -> Self {
        assert!(m.is_power_of_two() && m >= 2);
        Self {
            m,
            layers: passes * m.ilog2() as usize,
            kind: Kind::UnprovedButterflyOnly,
            proved: None,
        }
    }
    pub fn switches(&self) -> usize {
        self.layers * self.m / 2
    }
    /// Every layer's matching, a function of the 32 beacon bytes.
    pub fn matchings(&self, beacon: &[u8; 32]) -> Vec<Matching> {
        let lg = self.m.ilog2() as usize;
        let mut coins = Stream::new(b"schedule", &[beacon]);
        let mut perm = vec![];
        (0..self.layers)
            .map(|l| {
                let bit = l % lg;
                let pass = l < lg || self.kind == Kind::UnprovedButterflyOnly;
                if bit == 0 || !pass {
                    perm = coins.permutation(self.m)
                }
                if pass {
                    butterfly(&perm, bit)
                } else {
                    perm.chunks_exact(2).map(|p| (p[0], p[1])).collect()
                }
            })
            .collect()
    }
}

/// The butterfly layer on bit k, relabelled.
pub fn butterfly(perm: &[u32], k: usize) -> Matching {
    (0..perm.len())
        .filter(|i| i >> k & 1 == 0)
        .map(|i| (perm[i], perm[i | 1 << k]))
        .collect()
}

/// The network in the clear: `where_[pos]` is the input at position `pos`
/// after every layer. `coins` holds one bit per switch, layer by layer.
pub fn network(m: usize, layers: &[Matching], coins: &[bool]) -> Vec<u32> {
    let mut at: Vec<u32> = (0..m as u32).collect();
    let mut coins = coins.iter();
    for layer in layers {
        for &(a, b) in layer {
            if *coins.next().expect("one coin per switch") {
                at.swap(a as usize, b as usize)
            }
        }
    }
    assert!(coins.next().is_none());
    at
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn layers_are_perfect_matchings_of_the_right_kind() {
        let s = Schedule::proved(4096, 40).unwrap();
        assert_eq!((s.layers, s.proved), (61, Some(40)));
        assert_eq!(Schedule::proved(4096, 64).unwrap().layers, 83);
        assert_eq!(Schedule::proved(4096, 41), None);
        assert_eq!(Schedule::proved(64, 40), None);
        assert_eq!(Schedule::unproved_butterfly_only(4096, 5).proved, None);
        for s in [Schedule::custom(64, 9), Schedule::unproved_butterfly_only(64, 2)] {
            let all = s.matchings(&[7; 32]);
            assert_eq!(all.len(), s.layers);
            for m in &all {
                let mut seen: Vec<u32> = m.iter().flat_map(|p| [p.0, p.1]).collect();
                seen.sort_unstable();
                assert_eq!(seen, (0..64).collect::<Vec<_>>());
            }
            // Every pass and every random layer draws its own permutation.
            let distinct: std::collections::BTreeSet<&Matching> = all.iter().collect();
            assert_eq!(distinct.len(), all.len());
            if s.kind == Kind::UnprovedButterflyOnly {
                let edges = |m: &Matching| -> std::collections::BTreeSet<(u32, u32)> { m.iter().map(|&(a, b)| (a.min(b), a.max(b))).collect() };
                assert_ne!(edges(&all[0]), edges(&all[6]));
            }
            // The first pass: the union of its six layers is one connected
            // 6-cube, so with every coin set position x goes to its opposite.
            let far = network(64, &all[..6], &[true; 192]);
            assert!((0..64).all(|x| far[far[x] as usize] == x as u32 && far[x] != x as u32));
            assert_ne!(all, s.matchings(&[8; 32]));
        }
    }

    /// M! * sum P^2 - 1 as a fraction over 4^coins.
    fn chi2(m: usize, layers: &[Matching]) -> f64 {
        let switches = layers.len() * m / 2;
        let mut count: HashMap<Vec<u32>, u64> = HashMap::new();
        for c in 0u32..1 << switches {
            let coins: Vec<bool> = (0..switches).map(|i| c >> i & 1 == 1).collect();
            *count.entry(network(m, layers, &coins)).or_default() += 1;
        }
        let fact: u64 = (1..=m as u64).product();
        let sq: u64 = count.values().map(|c| c * c).sum();
        (fact * sq) as f64 / 4f64.powi(switches as i32) - 1.0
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

    /// PROOF.md's exact values. Every sum is a dyadic rational that f64
    /// holds exactly, so the comparisons are equalities.
    #[test]
    fn small_networks_have_the_proved_chi_square() {
        // M = 4, schedule P with R' matchings, over every relabelling, every
        // matching sequence and every coin: f^2 b c^R' = 2^-(R' + 1) on the
        // shape (2,2) and zero elsewhere.
        let perms = permutations(4);
        let matchings: [Matching; 3] = [vec![(0, 1), (2, 3)], vec![(0, 2), (1, 3)], vec![(0, 3), (1, 2)]];
        for extra in 0..3u32 {
            let mut sum = 0.0;
            for p in &perms {
                for seq in 0..3usize.pow(extra) {
                    let mut layers = vec![butterfly(p, 0), butterfly(p, 1)];
                    layers.extend((0..extra).map(|i| matchings[seq / 3usize.pow(i) % 3].clone()));
                    sum += chi2(4, &layers);
                }
            }
            assert_eq!(sum / 24.0 / 3f64.powi(extra as i32), 0.5f64.powi(extra as i32 + 1));
        }
        // M = 8, one pass: 8.84375, for every relabelling alike.
        for seed in 0..3 {
            let s = Schedule::unproved_butterfly_only(8, 1);
            assert_eq!(chi2(8, &s.matchings(&[seed; 32])), 8.84375);
        }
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

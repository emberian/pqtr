//! What one committee member holds after expanding its seeds, and an ideal source of it.
use crate::{
    field::{ExtField, PrimeField},
    rng::{Coins, Hash, Rng, h256},
};
use std::collections::BTreeSet;

/// One member's expanded correlations over `slots` positions. With `x = sum_i x_i` and
/// `m_a = sum_i m_{a,i}` (all slot-wise):
/// `sum_i w_i = x^2`, `sum_i w_mm[a]_i = m_a^2`, `sum_i w_xm[a]_i = x m_a`, `sum_i mac_i = Delta x`
/// with `Delta = sum_i delta_i`.
#[derive(Clone, Debug, PartialEq)]
pub struct MemberCorr<F, K> {
    pub x: Vec<F>,
    pub m: Vec<Vec<F>>,
    pub w: Vec<F>,
    pub w_mm: Vec<Vec<F>>,
    pub w_xm: Vec<Vec<F>>,
    pub mac: Vec<K>,
    pub delta: K,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CorrAudit {
    Consistent,
    /// Pairs whose opened seeds do not expand to a valid correlation.
    BadPairs(Vec<(usize, usize)>),
    /// The source as a whole is inconsistent (no pair structure to point at).
    BadSource,
}

pub trait Correlations<F: PrimeField, K: ExtField<F>>: Sync {
    fn members(&self) -> usize;
    fn slots(&self) -> usize;
    fn reps(&self) -> usize;
    /// What member `i` derives from the seed material it is committed to.
    fn member(&self, i: usize) -> &MemberCorr<F, K>;
    /// The commitment to member `i`'s seed material, public before the session.
    fn commitment(&self, i: usize) -> Hash;
    /// Recompute from the opened seeds whether the correlations are valid. Only run on abort.
    fn audit(&self) -> CorrAudit;
}

/// Uniform correlations handed out by an ideal functionality. Used for the exhaustive privacy
/// check, for fast protocol tests, and for traffic measurement at large committees.
pub struct IdealCorr<F, K> {
    pub corr: Vec<MemberCorr<F, K>>,
    pub slots: usize,
    pub reps: usize,
    /// The last `blind` slots carry `x` and its MAC only.
    pub blind: usize,
}

impl<F: PrimeField, K: ExtField<F>> IdealCorr<F, K> {
    pub fn sample(members: usize, slots: usize, reps: usize, blind: usize, rng: &mut Rng) -> Self {
        let mut fixed = Rng::new(&[b"unused"]);
        Self::sample_split(members, slots, reps, blind, &BTreeSet::new(), &mut fixed, rng)
    }

    /// Corrupt members' values come from `fixed`; honest members' free values from `honest`, and
    /// the last honest member's shares are determined by the correlation.
    pub fn sample_split(
        members: usize,
        slots: usize,
        reps: usize,
        blind: usize,
        corrupt: &BTreeSet<usize>,
        fixed: &mut Rng,
        honest: &mut dyn Coins<F>,
    ) -> Self {
        let masked = slots - blind;
        let zero = MemberCorr {
            x: vec![F::ZERO; slots],
            m: vec![vec![F::ZERO; slots]; reps],
            w: vec![F::ZERO; slots],
            w_mm: vec![vec![F::ZERO; slots]; reps],
            w_xm: vec![vec![F::ZERO; slots]; reps],
            mac: vec![K::ZERO; slots],
            delta: K::ZERO,
        };
        let mut corr = vec![zero; members];
        let last_honest = (0..members).rev().find(|i| !corrupt.contains(i)).expect("an honest member");
        let ext = |c: &mut dyn Coins<F>| K::from_limbs(&(0..K::DEG).map(|_| c.field()).collect::<Vec<F>>());
        // Corrupt members first, so their view does not depend on the honest tape.
        for pass in [true, false] {
            for i in 0..members {
                if corrupt.contains(&i) != pass {
                    continue;
                }
                let src: &mut dyn Coins<F> = if pass { &mut *fixed } else { &mut *honest };
                corr[i].delta = ext(src);
                for k in 0..slots {
                    corr[i].x[k] = src.field();
                    if k < masked {
                        for a in 0..reps {
                            corr[i].m[a][k] = src.field();
                        }
                    }
                    if i != last_honest {
                        corr[i].mac[k] = ext(src);
                        if k < masked {
                            corr[i].w[k] = src.field();
                            for a in 0..reps {
                                corr[i].w_mm[a][k] = src.field();
                                corr[i].w_xm[a][k] = src.field();
                            }
                        }
                    }
                }
            }
        }
        let delta = corr.iter().fold(K::ZERO, |s, c| s + c.delta);
        for k in 0..slots {
            let x = corr.iter().fold(F::ZERO, |s, c| s + c.x[k]);
            let others = |f: &dyn Fn(&MemberCorr<F, K>) -> F| {
                corr.iter().enumerate().filter(|(i, _)| *i != last_honest).fold(F::ZERO, |s, (_, c)| s + f(c))
            };
            let mac_others =
                corr.iter().enumerate().filter(|(i, _)| *i != last_honest).fold(K::ZERO, |s, (_, c)| s + c.mac[k]);
            let mac = delta.scale(x) - mac_others;
            let w = if k < masked { x * x - others(&|c| c.w[k]) } else { F::ZERO };
            let mut mm = vec![F::ZERO; reps];
            let mut xm = vec![F::ZERO; reps];
            if k < masked {
                for a in 0..reps {
                    let m = corr.iter().fold(F::ZERO, |s, c| s + c.m[a][k]);
                    mm[a] = m * m - others(&|c| c.w_mm[a][k]);
                    xm[a] = x * m - others(&|c| c.w_xm[a][k]);
                }
            }
            let c = &mut corr[last_honest];
            c.mac[k] = mac;
            c.w[k] = w;
            for a in 0..reps {
                c.w_mm[a][k] = mm[a];
                c.w_xm[a][k] = xm[a];
            }
        }
        IdealCorr { corr, slots, reps, blind }
    }
}

impl<F: PrimeField, K: ExtField<F>> Correlations<F, K> for IdealCorr<F, K> {
    fn members(&self) -> usize {
        self.corr.len()
    }
    fn slots(&self) -> usize {
        self.slots
    }
    fn reps(&self) -> usize {
        self.reps
    }
    fn member(&self, i: usize) -> &MemberCorr<F, K> {
        &self.corr[i]
    }
    fn commitment(&self, i: usize) -> Hash {
        h256(&[b"ideal-correlation", &(i as u64).to_le_bytes()])
    }
    fn audit(&self) -> CorrAudit {
        let delta = self.corr.iter().fold(K::ZERO, |s, c| s + c.delta);
        let sum = |f: &dyn Fn(&MemberCorr<F, K>) -> F| self.corr.iter().fold(F::ZERO, |s, c| s + f(c));
        for k in 0..self.slots {
            let x = sum(&|c| c.x[k]);
            let mac = self.corr.iter().fold(K::ZERO, |s, c| s + c.mac[k]);
            let mut ok = mac == delta.scale(x);
            if k < self.slots - self.blind {
                ok &= sum(&|c| c.w[k]) == x * x;
                for a in 0..self.reps {
                    let m = sum(&|c| c.m[a][k]);
                    ok &= sum(&|c| c.w_mm[a][k]) == m * m && sum(&|c| c.w_xm[a][k]) == x * m;
                }
            }
            if !ok {
                return CorrAudit::BadSource;
            }
        }
        CorrAudit::Consistent
    }
}

//! What one committee member holds after expanding its seeds, and an ideal source of it.
use crate::{
    field::{ExtField, PrimeField, least_non_residue, mask_mul},
    rng::{Coins, Hash, Rng, h256},
};
use std::collections::BTreeSet;

/// One member's expanded correlations over `slots` positions. Every slot has a sign source `x`
/// and a mask `m` in `GF(p^d)`, `d = mask_deg`, stored by limbs: `m[l][slot]`. With sums over
/// members (slot-wise): `sum w = x^2`, `sum c = x m`, `sum mu = m^2` (in `GF(p^d)`),
/// `sum mac = Delta x`, `Delta = sum delta`.
#[derive(Clone, Debug, PartialEq)]
pub struct MemberCorr<F, K> {
    pub x: Vec<F>,
    pub m: Vec<Vec<F>>,
    pub w: Vec<F>,
    pub c: Vec<Vec<F>>,
    pub mu: Vec<Vec<F>>,
    pub mac: Vec<K>,
    pub delta: K,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CorrAudit {
    Consistent,
    /// Members whose seed-generation messages differ from what their committed seeds give.
    Deviators(BTreeSet<usize>),
    /// The ideal source is inconsistent (test sources only).
    BadSource,
}

pub trait Correlations<F: PrimeField, K: ExtField<F>>: Sync {
    fn members(&self) -> usize;
    fn slots(&self) -> usize;
    fn mask_deg(&self) -> usize;
    /// What member `i` derives from the seed material it is committed to.
    fn member(&self, i: usize) -> &MemberCorr<F, K>;
    /// The commitment to member `i`'s seed material, public before the session.
    fn commitment(&self, i: usize) -> Hash;
    /// Private salt key for the mask tree. Never broadcast.
    fn salt_key(&self, i: usize) -> Hash;
    /// Replay seed generation from the opened seeds. Only run on abort.
    fn audit(&self) -> CorrAudit;
}

/// Uniform correlations handed out by an ideal functionality. Used for the exhaustive privacy
/// check, for fast protocol tests, and for traffic measurement at large committees.
pub struct IdealCorr<F, K> {
    pub corr: Vec<MemberCorr<F, K>>,
    pub slots: usize,
    pub mask_deg: usize,
    /// The last `blind` slots carry `x` and its MAC only.
    pub blind: usize,
    salts: Vec<Hash>,
}

impl<F: PrimeField, K: ExtField<F>> IdealCorr<F, K> {
    pub fn sample(
        members: usize,
        slots: usize,
        mask_deg: usize,
        blind: usize,
        rng: &mut Rng,
    ) -> Self {
        let mut fixed = Rng::new(&[b"unused"]);
        Self::sample_split(
            members,
            slots,
            mask_deg,
            blind,
            &BTreeSet::new(),
            &mut fixed,
            rng,
        )
    }

    /// Corrupt members' values come from `fixed`; honest members' free values from `honest`, and
    /// the last honest member's shares are determined by the correlation.
    pub fn sample_split(
        members: usize,
        slots: usize,
        d: usize,
        blind: usize,
        corrupt: &BTreeSet<usize>,
        fixed: &mut Rng,
        honest: &mut dyn Coins<F>,
    ) -> Self {
        let masked = slots - blind;
        let nu = least_non_residue::<F>();
        let zero = MemberCorr {
            x: vec![F::ZERO; slots],
            m: vec![vec![F::ZERO; slots]; d],
            w: vec![F::ZERO; slots],
            c: vec![vec![F::ZERO; slots]; d],
            mu: vec![vec![F::ZERO; slots]; d],
            mac: vec![K::ZERO; slots],
            delta: K::ZERO,
        };
        let mut corr = vec![zero; members];
        let last_honest = (0..members)
            .rev()
            .find(|i| !corrupt.contains(i))
            .expect("an honest member");
        let ext = |c: &mut dyn Coins<F>| {
            K::from_limbs(&(0..K::DEG).map(|_| c.field()).collect::<Vec<F>>())
        };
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
                        for l in 0..d {
                            corr[i].m[l][k] = src.field();
                        }
                    }
                    if i != last_honest {
                        corr[i].mac[k] = ext(src);
                        if k < masked {
                            corr[i].w[k] = src.field();
                            for l in 0..d {
                                corr[i].mu[l][k] = src.field();
                                corr[i].c[l][k] = src.field();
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
                corr.iter()
                    .enumerate()
                    .filter(|(i, _)| *i != last_honest)
                    .fold(F::ZERO, |s, (_, c)| s + f(c))
            };
            let mac_others = corr
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != last_honest)
                .fold(K::ZERO, |s, (_, c)| s + c.mac[k]);
            let mac = delta.scale(x) - mac_others;
            let (mut w, mut cc, mut mu) = (F::ZERO, vec![F::ZERO; d], vec![F::ZERO; d]);
            if k < masked {
                w = x * x - others(&|c| c.w[k]);
                let m: Vec<F> = (0..d)
                    .map(|l| corr.iter().fold(F::ZERO, |s, c| s + c.m[l][k]))
                    .collect();
                let m2 = mask_mul(&m, &m, nu);
                for l in 0..d {
                    cc[l] = x * m[l] - others(&|c| c.c[l][k]);
                    mu[l] = m2[l] - others(&|c| c.mu[l][k]);
                }
            }
            let c = &mut corr[last_honest];
            c.mac[k] = mac;
            c.w[k] = w;
            for l in 0..d {
                c.c[l][k] = cc[l];
                c.mu[l][k] = mu[l];
            }
        }
        // Independent simulator-local randomness. Never consume the enumerated toy tape.
        let mut salts = vec![[0; 32]; members];
        if F::P == 3329 {
            for salt in &mut salts {
                getrandom::fill(salt).expect("private salt key");
            }
        }
        IdealCorr {
            corr,
            slots,
            mask_deg: d,
            blind,
            salts,
        }
    }
}

/// Whether summed member correlations are valid on the first `masked` slots (the MACs on all).
pub fn consistent<F: PrimeField, K: ExtField<F>>(
    corr: &[&MemberCorr<F, K>],
    slots: usize,
    masked: usize,
    d: usize,
) -> bool {
    let nu = least_non_residue::<F>();
    let delta = corr.iter().fold(K::ZERO, |s, c| s + c.delta);
    let sum = |f: &dyn Fn(&MemberCorr<F, K>) -> F| corr.iter().fold(F::ZERO, |s, c| s + f(c));
    (0..slots).all(|k| {
        let x = sum(&|c| c.x[k]);
        let mut ok = corr.iter().fold(K::ZERO, |s, c| s + c.mac[k]) == delta.scale(x);
        if k < masked {
            let m: Vec<F> = (0..d).map(|l| sum(&|c| c.m[l][k])).collect();
            let m2 = mask_mul(&m, &m, nu);
            ok &= sum(&|c| c.w[k]) == x * x;
            for l in 0..d {
                ok &= sum(&|c| c.c[l][k]) == x * m[l] && sum(&|c| c.mu[l][k]) == m2[l];
            }
        }
        ok
    })
}

impl<F: PrimeField, K: ExtField<F>> Correlations<F, K> for IdealCorr<F, K> {
    fn members(&self) -> usize {
        self.corr.len()
    }
    fn slots(&self) -> usize {
        self.slots
    }
    fn mask_deg(&self) -> usize {
        self.mask_deg
    }
    fn member(&self, i: usize) -> &MemberCorr<F, K> {
        &self.corr[i]
    }
    fn commitment(&self, i: usize) -> Hash {
        h256(&[b"ideal-correlation", &(i as u64).to_le_bytes()])
    }
    fn salt_key(&self, i: usize) -> Hash {
        self.salts[i]
    }
    fn audit(&self) -> CorrAudit {
        let refs: Vec<&MemberCorr<F, K>> = self.corr.iter().collect();
        if consistent(&refs, self.slots, self.slots - self.blind, self.mask_deg) {
            CorrAudit::Consistent
        } else {
            CorrAudit::BadSource
        }
    }
}

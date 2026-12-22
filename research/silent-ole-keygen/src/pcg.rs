//! A pseudorandom correlation generator for the committee's correlations, from quasi-abelian
//! syndrome decoding (Bombar, Couteau, Couvreur, Ducros, ePrint 2023/845) over
//! `L = GF(3329^2)` with the group `Z_2^n`.
//!
//! Each member holds one sparse vector `e_i` in `L[G]^c` (regular noise: `t` positions per block of
//! `N / t`, one block per coset) and the pseudorandom `xi_i = <a, e_i>`, read slot by slot through
//! the Walsh-Hadamard transform. A slot of `xi = sum_i xi_i` is `x + theta m`: `x` is a bit source
//! and `m` its one-time mask. Each pair of members shares two sets of point functions:
//! `xi_i xi_j` and `xi_i conj(xi_j)`. Their slot values give the three products
//! `x^2 = (Re xi^2 + xi conj(xi)) / 2`, `m^2 = (Re xi^2 - xi conj(xi)) / 6` and `x m = Im xi^2 / 2`.
//! Each ordered pair also shares `Delta_j Re(xi_i)` over the MAC field (the MAC on `x`).
//!
//! **Seed generation here is a trusted dealer.** It is an interim stub: the dealer sees every
//! member's noise and MAC key. `REPORT.md` section 5 gives the dealer-free design and its cost.
use crate::{
    corr::{CorrAudit, Correlations, MemberCorr},
    dpf::{self, DpfKey, Prg, Scratch},
    field::{L2, NU},
    rng::{Hash, Rng},
};
use pqtr_mpc::{
    ext::{EXT_DEG, Ext},
    field::F,
};
use sha3::{Digest, Sha3_256};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct QaParams {
    /// `N = 2^log_n` slots.
    pub log_n: u32,
    /// Number of noise blocks (`c - 1` public multipliers).
    pub c: usize,
    /// `t = 2^log_t` noisy positions per block.
    pub log_t: u32,
}

impl QaParams {
    pub fn n(&self) -> usize {
        1 << self.log_n
    }
    pub fn t(&self) -> usize {
        1 << self.log_t
    }
    /// Positions per coset.
    pub fn coset(&self) -> usize {
        self.n() >> self.log_t
    }
    /// Tree depth of one point function: a leaf holds two positions.
    pub fn depth(&self) -> u32 {
        self.log_n - self.log_t - 1
    }
}

/// In-place Walsh-Hadamard transform: the values of a group-algebra element at the `N` characters
/// of `Z_2^n`.
pub fn wht(v: &mut [F]) {
    let n = v.len();
    let mut h = 1;
    while h < n {
        for block in v.chunks_exact_mut(2 * h) {
            let (a, b) = block.split_at_mut(h);
            for (x, y) in a.iter_mut().zip(b) {
                let (s, d) = (*x + *y, *x - *y);
                *x = s;
                *y = d;
            }
        }
        h *= 2;
    }
}

/// The public multipliers `a_1 .. a_{c-1}`, uniform in `L[G]`, stored by their slot values.
pub struct PublicA(pub Vec<Vec<L2>>);

impl PublicA {
    pub fn derive(p: &QaParams, seed: &[u8]) -> Self {
        let mut rng = Rng::new(&[b"qa-sd public multipliers", seed]);
        let mut a = vec![vec![L2(F(1), F(0)); p.n()]];
        for _ in 1..p.c {
            a.push((0..p.n()).map(|_| L2(rng.field(), rng.field())).collect());
        }
        PublicA(a)
    }
}

/// One member's noise: `pos[a][k]` is the offset inside coset `k` of block `a`, `val[a][k]` its
/// nonzero coefficient.
#[derive(Clone)]
pub struct Sparse {
    pub pos: Vec<Vec<u32>>,
    pub val: Vec<Vec<L2>>,
}

impl Sparse {
    pub fn sample(p: &QaParams, rng: &mut Rng) -> Self {
        let pos = (0..p.c).map(|_| (0..p.t()).map(|_| rng.below(p.coset() as u64) as u32).collect()).collect();
        let val = (0..p.c)
            .map(|_| {
                (0..p.t())
                    .map(|_| loop {
                        let v = L2(rng.field(), rng.field());
                        if v != L2(F(0), F(0)) {
                            break v;
                        }
                    })
                    .collect()
            })
            .collect();
        Sparse { pos, val }
    }
    fn absorb(&self, h: &mut Sha3_256) {
        for (ps, vs) in self.pos.iter().zip(&self.val) {
            for (p, v) in ps.iter().zip(vs) {
                h.update(p.to_le_bytes());
                h.update(v.0.0.to_le_bytes());
                h.update(v.1.0.to_le_bytes());
            }
        }
    }
    /// Seed bits of the noise itself: a position and a coefficient per noisy coordinate.
    fn bits(&self, p: &QaParams) -> u64 {
        (p.c * p.t()) as u64 * ((p.log_n - p.log_t) as u64 + 24)
    }
}

/// `xi = <a, e>` at every slot.
pub fn expand_own(p: &QaParams, a: &PublicA, e: &Sparse) -> Vec<L2> {
    let mut xi = vec![L2(F(0), F(0)); p.n()];
    for blk in 0..p.c {
        let mut re = vec![F(0); p.n()];
        let mut im = vec![F(0); p.n()];
        for k in 0..p.t() {
            let at = k * p.coset() + e.pos[blk][k] as usize;
            re[at] = e.val[blk][k].0;
            im[at] = e.val[blk][k].1;
        }
        wht(&mut re);
        wht(&mut im);
        for s in 0..p.n() {
            xi[s] = xi[s] + a.0[blk][s] * L2(re[s], im[s]);
        }
    }
    xi
}

fn leaf(offset: u32, limbs: &[F]) -> (usize, Vec<F>) {
    let mut beta = vec![F(0); 2 * limbs.len()];
    let sub = (offset & 1) as usize;
    beta[sub * limbs.len()..(sub + 1) * limbs.len()].copy_from_slice(limbs);
    ((offset >> 1) as usize, beta)
}

/// Which product of the two members' vectors a set of point functions shares.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Set {
    /// `xi_i xi_j`
    Product,
    /// `xi_i conj(xi_j)`
    Conjugate,
    /// `Delta_j Re(xi_i)`, the lower member holding the noise
    MacLow,
    /// `Delta_i Re(xi_j)`, the higher member holding the noise
    MacHigh,
}

/// A deviation of the seed source, for the tests: one correction word of one key is altered
/// before the keys are committed and handed out.
#[derive(Copy, Clone, Debug)]
pub struct Tamper {
    pub pair: (usize, usize),
    pub set: Set,
    pub key: usize,
}

struct Acc {
    p: Vec<L2>,
    q: Vec<F>,
    mac: Vec<Ext>,
    digest: Vec<(usize, Hash)>,
    bits: u64,
}

#[derive(Clone, Debug, Default)]
pub struct PcgStats {
    pub pairs: usize,
    /// Dealer time to generate the keys of all pairs (summed over threads).
    pub keygen: Duration,
    /// Time for both members of every pair to expand their keys (summed over threads).
    pub expand: Duration,
    pub own: Duration,
    /// Seed material per member in bits: noise, MAC key, and its half of every pair's keys.
    pub seed_bits: Vec<u64>,
    /// Keys of one pair, one side, in bits.
    pub pair_side_bits: u64,
}

/// The dealer stub: all members' seeds from one dealer seed, expanded.
pub struct DealtPcg {
    pub params: QaParams,
    corr: Vec<MemberCorr<F, Ext>>,
    commitments: Vec<Hash>,
    bad_pairs: Vec<(usize, usize)>,
    pub stats: PcgStats,
}

struct PairOut {
    low: (Vec<L2>, Vec<F>, Vec<Ext>),
    high: (Vec<L2>, Vec<F>, Vec<Ext>),
    digest: [Hash; 2],
    bits: u64,
    ok: bool,
    keygen: Duration,
    expand: Duration,
}

#[allow(clippy::too_many_arguments)]
fn pair(
    p: &QaParams,
    a: &PublicA,
    prg: &Prg,
    dealer_seed: &[u8],
    (i, j): (usize, usize),
    noise: (&Sparse, &Sparse),
    xi: (&[L2], &[L2]),
    delta: (Ext, Ext),
    tamper: Option<Tamper>,
) -> PairOut {
    let n = p.n();
    let (t, coset, depth) = (p.t(), p.coset(), p.depth());
    let mut rng = Rng::new(&[b"dealer pair", dealer_seed, &(i as u64).to_le_bytes(), &(j as u64).to_le_bytes()]);
    let mut hashers = [Sha3_256::new(), Sha3_256::new()];
    let mut sc = Scratch::default();
    let (mut keygen, mut expand) = (Duration::ZERO, Duration::ZERO);
    let mut bits = 0u64;
    let tampered = |set: Set, index: usize| tamper.is_some_and(|t| t.pair == (i, j) && t.set == set && t.key == index);
    let zero_l = L2(F(0), F(0));
    // Shares of the two products, per side.
    let mut prod = [vec![zero_l; n], vec![zero_l; n]];
    let mut conj = [vec![F(0); n], vec![F(0); n]];
    for set in [Set::Product, Set::Conjugate] {
        let mut index = 0;
        for ba in 0..p.c {
            for bb in 0..p.c {
                let start = Instant::now();
                let mut keys: Vec<(usize, [DpfKey; 2])> = Vec::with_capacity(t * t);
                for k in 0..t {
                    for l in 0..t {
                        let vj = noise.1.val[bb][l];
                        let v = noise.0.val[ba][k] * if set == Set::Product { vj } else { vj.conj() };
                        let (alpha, beta) = leaf(noise.0.pos[ba][k] ^ noise.1.pos[bb][l], &[v.0, v.1]);
                        let mut pair_keys = dpf::generate(prg, &mut rng, depth, alpha, &beta);
                        if tampered(set, index) {
                            pair_keys[0].last[0] = pair_keys[0].last[0] + F(1);
                        }
                        index += 1;
                        keys.push(((k ^ l) * coset, pair_keys));
                    }
                }
                keygen += start.elapsed();
                for (_, ks) in &keys {
                    for side in 0..2 {
                        ks[side].absorb(&mut hashers[side]);
                    }
                    bits += ks[0].bits();
                }
                let start = Instant::now();
                for side in 0..2 {
                    let mut u = vec![vec![F(0); n]; 2];
                    for (base, ks) in &keys {
                        dpf::full_eval_add(prg, &ks[side], side, 2, &mut u, *base, &mut sc);
                    }
                    wht(&mut u[0]);
                    wht(&mut u[1]);
                    for s in 0..n {
                        let ab = a.0[bb][s];
                        let coef = a.0[ba][s] * if set == Set::Product { ab } else { ab.conj() };
                        let v = coef * L2(u[0][s], u[1][s]);
                        if set == Set::Product {
                            prod[side][s] = prod[side][s] + v;
                        } else {
                            conj[side][s] = conj[side][s] + v.0;
                        }
                    }
                }
                expand += start.elapsed();
            }
        }
    }
    // MAC shares: `mac[side][holder]`.
    let mut mac = [vec![Ext::ZERO; n], vec![Ext::ZERO; n]];
    for set in [Set::MacLow, Set::MacHigh] {
        // `holder` has the noise and evaluates as party 0; the other member has the MAC key.
        let (holder, e, key) = if set == Set::MacLow { (0, noise.0, delta.1) } else { (1, noise.1, delta.0) };
        let mut index = 0;
        for blk in 0..p.c {
            let start = Instant::now();
            let mut keys: Vec<(usize, [DpfKey; 2])> = Vec::with_capacity(t);
            for k in 0..t {
                let v = e.val[blk][k];
                let mut limbs = key.scale(v.0).0.to_vec();
                limbs.extend_from_slice(&key.scale(v.1).0);
                let (alpha, beta) = leaf(e.pos[blk][k], &limbs);
                let mut pair_keys = dpf::generate(prg, &mut rng, depth, alpha, &beta);
                if tampered(set, index) {
                    pair_keys[0].last[0] = pair_keys[0].last[0] + F(1);
                }
                index += 1;
                keys.push((k * coset, pair_keys));
            }
            keygen += start.elapsed();
            for (_, ks) in &keys {
                // Party 0 of the point function is the noise holder.
                ks[0].absorb(&mut hashers[holder]);
                ks[1].absorb(&mut hashers[1 - holder]);
                bits += ks[0].bits();
            }
            let start = Instant::now();
            for party in 0..2 {
                let member = if party == 0 { holder } else { 1 - holder };
                let mut u = vec![vec![F(0); n]; 2 * EXT_DEG];
                for (base, ks) in &keys {
                    dpf::full_eval_add(prg, &ks[party], party, 2, &mut u, *base, &mut sc);
                }
                for limb in u.iter_mut() {
                    wht(limb);
                }
                for s in 0..n {
                    let coef = a.0[blk][s];
                    let re = Ext(std::array::from_fn(|l| u[l][s]));
                    let im = Ext(std::array::from_fn(|l| u[EXT_DEG + l][s]));
                    mac[member][s] = mac[member][s] + re.scale(coef.0) + im.scale(NU * coef.1);
                }
            }
            expand += start.elapsed();
        }
    }
    // What an audit of the opened seeds recomputes: do the shares add up to the products?
    let mut ok = true;
    for s in 0..n {
        ok &= prod[0][s] + prod[1][s] == xi.0[s] * xi.1[s];
        ok &= conj[0][s] + conj[1][s] == (xi.0[s] * xi.1[s].conj()).0;
    }
    // The two MAC sets were accumulated together per member; check their total.
    for s in 0..n {
        ok &= mac[0][s] + mac[1][s] == delta.1.scale(xi.0[s].0) + delta.0.scale(xi.1[s].0);
    }
    let [h0, h1] = hashers;
    let [p0, p1] = prod;
    let [c0, c1] = conj;
    let [m0, m1] = mac;
    PairOut {
        low: (p0, c0, m0),
        high: (p1, c1, m1),
        digest: [h0.finalize().into(), h1.finalize().into()],
        bits,
        ok,
        keygen,
        expand,
    }
}

impl DealtPcg {
    /// **Trusted-dealer stub.** Sample every member's noise and MAC key and every pair's keys from
    /// `dealer_seed`, commit each member's seed material, and expand. `blind` trailing slots keep
    /// `x` and its MAC only.
    pub fn deal(
        params: QaParams,
        members: usize,
        public_seed: &[u8],
        dealer_seed: &[u8],
        tamper: Option<Tamper>,
        threads: usize,
    ) -> Self {
        let p = &params;
        let n = p.n();
        let a = PublicA::derive(p, public_seed);
        let prg = Prg::new();
        let start = Instant::now();
        let mut noise = Vec::new();
        let mut delta = Vec::new();
        let mut xi = Vec::new();
        for i in 0..members {
            let mut rng = Rng::new(&[b"dealer member", dealer_seed, &(i as u64).to_le_bytes()]);
            let e = Sparse::sample(p, &mut rng);
            delta.push(rng.ext::<F, Ext>());
            xi.push(expand_own(p, &a, &e));
            noise.push(e);
        }
        let own = start.elapsed();
        let acc: Vec<Mutex<Acc>> = (0..members)
            .map(|i| {
                Mutex::new(Acc {
                    p: xi[i].iter().map(|&v| v * v).collect(),
                    q: xi[i].iter().map(|v| v.norm()).collect(),
                    mac: xi[i].iter().map(|v| delta[i].scale(v.0)).collect(),
                    digest: Vec::new(),
                    bits: noise[i].bits(p) + 12 * EXT_DEG as u64,
                })
            })
            .collect();
        let pairs: Vec<(usize, usize)> = (0..members).flat_map(|i| (i + 1..members).map(move |j| (i, j))).collect();
        let next = Mutex::new(0usize);
        let shared = Mutex::new((Vec::new(), Duration::ZERO, Duration::ZERO, 0u64));
        std::thread::scope(|scope| {
            for _ in 0..threads.max(1) {
                scope.spawn(|| {
                    loop {
                        let at = {
                            let mut g = next.lock().unwrap();
                            *g += 1;
                            *g - 1
                        };
                        let Some(&(i, j)) = pairs.get(at) else { break };
                        let out = pair(
                            p,
                            &a,
                            &prg,
                            dealer_seed,
                            (i, j),
                            (&noise[i], &noise[j]),
                            (&xi[i], &xi[j]),
                            (delta[i], delta[j]),
                            tamper,
                        );
                        for (who, other, (pp, qq, mm), digest) in
                            [(i, j, &out.low, out.digest[0]), (j, i, &out.high, out.digest[1])]
                        {
                            let mut g = acc[who].lock().unwrap();
                            for s in 0..n {
                                g.p[s] = g.p[s] + pp[s] + pp[s];
                                g.q[s] = g.q[s] + qq[s] + qq[s];
                                g.mac[s] = g.mac[s] + mm[s];
                            }
                            g.digest.push((other, digest));
                            g.bits += out.bits;
                        }
                        let mut g = shared.lock().unwrap();
                        if !out.ok {
                            g.0.push((i, j));
                        }
                        g.1 += out.keygen;
                        g.2 += out.expand;
                        g.3 = out.bits;
                    }
                });
            }
        });
        let (mut bad_pairs, keygen, expand, pair_side_bits) = shared.into_inner().unwrap();
        bad_pairs.sort_unstable();
        let half = F::inv(F(2));
        let inv_2nu = F::inv(F(2) * NU);
        let mut corr = Vec::new();
        let mut commitments = Vec::new();
        let mut seed_bits = Vec::new();
        for (i, cell) in acc.into_iter().enumerate() {
            let mut g = cell.into_inner().unwrap();
            g.digest.sort_unstable();
            let mut h = Sha3_256::new();
            noise[i].absorb(&mut h);
            for v in delta[i].0 {
                h.update(v.0.to_le_bytes());
            }
            for (other, d) in &g.digest {
                h.update((*other as u64).to_le_bytes());
                h.update(d);
            }
            commitments.push(h.finalize().into());
            seed_bits.push(g.bits);
            corr.push(MemberCorr {
                x: xi[i].iter().map(|v| v.0).collect(),
                m: vec![xi[i].iter().map(|v| v.1).collect()],
                w: (0..n).map(|s| (g.p[s].0 + g.q[s]) * half).collect(),
                w_mm: vec![(0..n).map(|s| (g.p[s].0 - g.q[s]) * inv_2nu).collect()],
                w_xm: vec![(0..n).map(|s| g.p[s].1 * half).collect()],
                mac: g.mac,
                delta: delta[i],
            });
        }
        let stats = PcgStats { pairs: pairs.len(), keygen, expand, own, seed_bits, pair_side_bits };
        DealtPcg { params, corr, commitments, bad_pairs, stats }
    }
}

impl Correlations<F, Ext> for DealtPcg {
    fn members(&self) -> usize {
        self.corr.len()
    }
    fn slots(&self) -> usize {
        self.params.n()
    }
    fn reps(&self) -> usize {
        1
    }
    fn member(&self, i: usize) -> &MemberCorr<F, Ext> {
        &self.corr[i]
    }
    fn commitment(&self, i: usize) -> Hash {
        self.commitments[i]
    }
    /// The stub recorded at dealing time whether each pair's keys expand to valid shares, which is
    /// what a replay of the opened seeds computes.
    fn audit(&self) -> CorrAudit {
        if self.bad_pairs.is_empty() { CorrAudit::Consistent } else { CorrAudit::BadPairs(self.bad_pairs.clone()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corr::IdealCorr;

    #[test]
    fn three_is_a_non_residue() {
        assert_eq!(NU.pow(1664), F(3328));
        let v = L2(F(17), F(1234));
        assert_eq!(v * crate::field::Field::inv(v), L2(F(1), F(0)));
    }

    #[test]
    fn expanded_seeds_are_valid_correlations() {
        let params = QaParams { log_n: 9, c: 3, log_t: 2 };
        let dealt = DealtPcg::deal(params, 4, b"public", b"dealer", None, 2);
        assert_eq!(dealt.audit(), CorrAudit::Consistent);
        // The same global relations the ideal source satisfies.
        let ideal = IdealCorr::<F, Ext> { corr: dealt.corr.clone(), slots: params.n(), reps: 1, blind: 0 };
        assert_eq!(ideal.audit(), CorrAudit::Consistent);
        // Slot values are not trivially structured: x and m take many values.
        let x: std::collections::BTreeSet<u16> = dealt.corr[0].x.iter().map(|v| v.0).collect();
        assert!(x.len() > 200);
    }

    #[test]
    fn a_tampered_key_breaks_exactly_its_pair() {
        let params = QaParams { log_n: 8, c: 2, log_t: 2 };
        for set in [Set::Product, Set::Conjugate, Set::MacLow, Set::MacHigh] {
            let tamper = Tamper { pair: (1, 2), set, key: 3 };
            let dealt = DealtPcg::deal(params, 4, b"public", b"dealer", Some(tamper), 2);
            assert_eq!(dealt.audit(), CorrAudit::BadPairs(vec![(1, 2)]), "{set:?}");
        }
    }
}

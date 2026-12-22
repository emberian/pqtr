//! A pseudorandom correlation generator for the committee's correlations, from quasi-abelian
//! syndrome decoding (Bombar, Couteau, Couvreur, Ducros, ePrint 2023/845) over
//! `L = GF(3329^5)` with the group `Z_2^n`.
//!
//! Each member holds one sparse vector `e_i` in `L[G]^c` (regular noise: `t` positions per block of
//! `N / t`, one block per coset) and the pseudorandom `xi_i = <a, e_i>`, read slot by slot through
//! the Walsh-Hadamard transform. Limb zero is x, the other four limbs form m.
//! Five ordered Frobenius products per pair suffice to recover all fifteen quadratic monomials.
//! Each ordered pair also shares Delta_j times limb zero of xi_i.
//!
//! Every member commits to a private seed before sending any setup messages. The pairwise
//! OT and DPF messages can be regenerated from the two opened member seeds.
use crate::{
    auth::{self, Identities, Kind, SIGNATURE_BITS},
    corr::{CorrAudit, Correlations, MemberCorr},
    dpf::{self, DpfKey, Prg, Scratch},
    field::{L_DEG, L5, least_non_residue},
    rng::{Hash, Rng, h256},
    setup::{Fault, PairSetup, Transcript},
};
use pqtr_mpc::{
    ext::{EXT_DEG, Ext},
    field::F,
};

use std::{sync::Mutex, time::Duration};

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
    /// OT draws per receiver. Every tree consumes one OT per level in each
    /// direction, twelve per direction for tau, and 60 in the payload direction.
    fn draws(&self) -> [usize; 2] {
        let terms = self.c * self.t();
        let products = 5 * terms * terms;
        let shared = (products + 2 * terms) * (12 + self.depth() as usize);
        [shared + 60 * (products + terms), shared + 60 * terms]
    }
    /// Tree depth of one point function: one position per leaf.
    pub fn depth(&self) -> u32 {
        self.log_n - self.log_t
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
pub struct PublicA(pub Vec<Vec<L5>>);

impl PublicA {
    pub fn derive(p: &QaParams, seed: &[u8]) -> Self {
        let mut rng = Rng::new(&[b"qa-sd public multipliers", seed]);
        let mut a = vec![vec![L5::basis(0); p.n()]];
        for _ in 1..p.c {
            a.push(
                (0..p.n())
                    .map(|_| L5(std::array::from_fn(|_| rng.field())))
                    .collect(),
            );
        }
        PublicA(a)
    }
}

/// One member's noise: `pos[a][k]` is the offset inside coset `k` of block `a`, `val[a][k]` its
/// nonzero coefficient.
#[derive(Clone)]
pub struct Sparse {
    pub pos: Vec<Vec<u32>>,
    pub val: Vec<Vec<L5>>,
}

impl Sparse {
    pub fn sample(p: &QaParams, rng: &mut Rng) -> Self {
        let pos = (0..p.c)
            .map(|_| {
                (0..p.t())
                    .map(|_| rng.below(p.coset() as u64) as u32)
                    .collect()
            })
            .collect();
        let val = (0..p.c)
            .map(|_| {
                (0..p.t())
                    .map(|_| {
                        loop {
                            let v = L5(std::array::from_fn(|_| rng.field()));
                            if !v.is_zero() {
                                break v;
                            }
                        }
                    })
                    .collect()
            })
            .collect();
        Sparse { pos, val }
    }
    /// Seed bits of the noise itself: a position and a coefficient per noisy coordinate.
    fn bits(&self, p: &QaParams) -> u64 {
        (p.c * p.t()) as u64 * ((p.log_n - p.log_t) as u64 + 60)
    }
}

/// `xi = <a, e>` at every slot.
pub fn expand_own(p: &QaParams, a: &PublicA, e: &Sparse) -> Vec<L5> {
    let mut xi = vec![L5::ZERO; p.n()];
    for blk in 0..p.c {
        let mut u = vec![vec![F(0); p.n()]; L_DEG];
        for k in 0..p.t() {
            let at = k * p.coset() + e.pos[blk][k] as usize;
            for (row, v) in u.iter_mut().zip(e.val[blk][k].0) {
                row[at] = v;
            }
        }
        for row in &mut u {
            wht(row);
        }
        for s in 0..p.n() {
            xi[s] = xi[s] + a.0[blk][s] * L5(std::array::from_fn(|i| u[i][s]));
        }
    }
    xi
}

type Products = [L5; 3];
fn squares(x: L5) -> Products {
    std::array::from_fn(|k| x * x.frob(k))
}

// Columns are the diagonal coefficients and the polarizations on pairs of basis vectors.
// Invert once to map the three products back to monomials in upper-triangular order.
const TERMS: usize = 15;
static INVERSE: std::sync::LazyLock<[[F; TERMS]; TERMS]> = std::sync::LazyLock::new(|| {
    let mut a = [[F(0); TERMS * 2]; TERMS];
    let mut col = 0;
    for i in 0..5 {
        for j in i..5 {
            let (x, y) = (L5::basis(i), L5::basis(j));
            for k in 0..3 {
                let mut v = x * y.frob(k);
                if i != j {
                    v = v + y * x.frob(k);
                }
                for l in 0..5 {
                    a[5 * k + l][col] = v.0[l];
                }
            }
            a[col][TERMS + col] = F(1);
            col += 1;
        }
    }
    for j in 0..TERMS {
        let pivot = (j..TERMS)
            .find(|&i| a[i][j] != F(0))
            .expect("invertible product map");
        a.swap(j, pivot);
        let scale = a[j][j].inv();
        for x in &mut a[j] {
            *x = *x * scale;
        }
        let row = a[j];
        for (i, r) in a.iter_mut().enumerate() {
            if i != j {
                let scale = r[j];
                for (x, y) in r.iter_mut().zip(row) {
                    *x = *x - y * scale;
                }
            }
        }
    }
    a.map(|r| r[TERMS..].try_into().unwrap())
});

fn unpack(p: Products, nu: F) -> (F, [F; 4], [F; 4]) {
    let products = INVERSE.map(|row| {
        F::reduce_u64(
            row.iter()
                .enumerate()
                .map(|(i, x)| x.0 as u64 * p[i / 5].0[i % 5].0 as u64)
                .sum(),
        )
    });
    let mut mu = [F(0); 4];
    let mut idx = 5;
    for i in 0..4 {
        for j in i..4 {
            let v = products[idx] * if i == j { F(1) } else { F(2) };
            let l = (i + j) % 4;
            mu[l] = mu[l] + if i + j < 4 { v } else { v * nu };
            idx += 1;
        }
    }
    (products[0], products[1..5].try_into().unwrap(), mu)
}

/// Which product of the two members' vectors a set of point functions shares.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Set {
    /// xi_i sigma^k(xi_j)
    Product(usize),
    /// `Delta_j Re(xi_i)`, the lower member holding the noise
    MacLow,
    /// `Delta_i Re(xi_j)`, the higher member holding the noise
    MacHigh,
}

/// Test-only injection into the transcript of one tree. Side 0 is the lower member.
#[derive(Copy, Clone, Debug)]
pub struct Tamper {
    pub pair: (usize, usize),
    pub set: Set,
    pub key: usize,
    pub fault: Fault,
}

#[derive(Clone)]
struct Acc {
    p: Vec<Products>,
    mac: Vec<Ext>,
    bits: u64,
    sent: u64,
}

#[derive(Clone, Debug, Default)]
pub struct PcgStats {
    pub pairs: usize,
    /// Setup and expansion CPU times summed over both parties and all pairs.
    pub keygen: Duration,
    pub expand: Duration,
    pub own: Duration,
    /// Seed storage excludes the simulator's transcript and expanded values.
    pub seed_bits: Vec<u64>,
    pub pair_side_bits: u64,
    /// One public seed commitment per member and its outgoing pairwise setup traffic.
    /// Includes the base OT requests, replies, extension and punctures.
    pub setup_bits: Vec<u64>,
    pub log_bytes: usize,
}

#[derive(Clone)]
struct Log {
    members: [usize; 2],
    ot: Hash,
    transcript: Transcript,
    signatures: [Vec<u8>; 2],
}

pub struct DealtPcg {
    pub params: QaParams,
    corr: Vec<MemberCorr<F, Ext>>,
    commitments: Vec<Hash>,
    seeds: Vec<Hash>,
    logs: Vec<Log>,
    context: Hash,
    verification: Vec<pqtr_core::sig::VerifyKey>,
    seed_signatures: Vec<Vec<u8>>,
    pub stats: PcgStats,
}

fn pair_digest(
    context: &Hash,
    ids: [usize; 2],
    side: usize,
    ot: &Hash,
    commitments: &[Hash],
    transcript: &Transcript,
) -> Hash {
    let body = h256(&[
        ot,
        &commitments[ids[0]],
        &commitments[ids[1]],
        &transcript.bits[side].to_le_bytes(),
        &transcript.digest[side],
    ]);
    auth::digest(context, Kind::Pair, ids[side], ids[1 - side], &body)
}

fn material(p: &QaParams, seed: &Hash) -> (Sparse, Ext) {
    let mut rng = Rng::new(&[b"member noise and MAC", seed]);
    (Sparse::sample(p, &mut rng), rng.ext::<F, Ext>())
}

fn root_keys(seeds: &[Hash], members: [usize; 2]) -> [Hash; 2] {
    members.map(|i| {
        h256(&[
            b"pair roots",
            &seeds[i],
            &(members[0] as u64).to_le_bytes(),
            &(members[1] as u64).to_le_bytes(),
        ])
    })
}

type BlockKeys = Vec<(usize, [DpfKey; 2])>;

/// Identical message schedule for running and replaying a pair. Flush a block at a time
/// so that expansion can reuse the same scratch space across all the trees.
fn generate_blocks(
    p: &QaParams,
    prg: &Prg,
    setup: &mut PairSetup,
    [low, high]: [&(Sparse, Ext); 2],
    tamper: Option<Tamper>,
    mut visit: impl FnMut(Set, usize, usize, BlockKeys),
) {
    let t = p.t();
    for power in 0..5 {
        let set = Set::Product(power);
        let mut index = 0;
        for ba in 0..p.c {
            for bb in 0..p.c {
                let mut keys = Vec::with_capacity(t * t);
                for k in 0..t {
                    for l in 0..t {
                        if let Some(change) = tamper.filter(|m| m.set == set && m.key == index) {
                            setup.inject(change.fault);
                        }
                        let alpha = [low.0.pos[ba][k], high.0.pos[bb][l]];
                        let beta = setup.product(low.0.val[ba][k], high.0.val[bb][l].frob(power));
                        keys.push((
                            (k ^ l) * p.coset(),
                            setup.generate(prg, p.depth(), alpha, beta),
                        ));
                        index += 1;
                    }
                }
                visit(set, ba, bb, keys);
            }
        }
    }
    for (set, holder, e, delta) in [
        (Set::MacLow, 0, &low.0, high.1),
        (Set::MacHigh, 1, &high.0, low.1),
    ] {
        for blk in 0..p.c {
            let mut keys = Vec::with_capacity(t);
            for k in 0..t {
                if let Some(change) = tamper.filter(|m| m.set == set && m.key == blk * t + k) {
                    setup.inject(change.fault);
                }
                let mut alpha = [0; 2];
                alpha[holder] = e.pos[blk][k];
                let beta = setup.mac(holder, e.val[blk][k], delta);
                keys.push((k * p.coset(), setup.generate(prg, p.depth(), alpha, beta)));
            }
            visit(set, blk, 0, keys);
        }
    }
}

struct PairOut {
    prod: [Vec<Products>; 2],
    mac: [Vec<Ext>; 2],
    bits: u64,
    keygen: Duration,
    expand: Duration,
}

fn pair(
    p: &QaParams,
    a: &PublicA,
    prg: &Prg,
    setup: &mut PairSetup,
    inputs: [&(Sparse, Ext); 2],
    tamper: Option<Tamper>,
) -> PairOut {
    let n = p.n();
    let mut sc = Scratch::default();
    let mut expand = Duration::ZERO;
    let mut bits = 0;
    let mut prod = [vec![[L5::ZERO; 3]; n], vec![[L5::ZERO; 3]; n]];
    let mut mac = [vec![Ext::ZERO; n], vec![Ext::ZERO; n]];
    let begin = cpu_time::ThreadTime::now();
    generate_blocks(p, prg, setup, inputs, tamper, |set, ba, bb, keys| {
        bits += keys.iter().map(|(_, ks)| ks[0].bits()).sum::<u64>();
        let start = cpu_time::ThreadTime::now();
        let width = if matches!(set, Set::Product(_)) {
            L_DEG
        } else {
            L_DEG * EXT_DEG
        };
        for side in 0..2 {
            let mut u = vec![vec![F(0); n]; width];
            for (base, ks) in &keys {
                dpf::full_eval_add(prg, &ks[side], side, 1, &mut u, *base, &mut sc);
            }
            for row in &mut u {
                wht(row);
            }
            for s in 0..n {
                if let Set::Product(power) = set {
                    let coef = a.0[ba][s] * a.0[bb][s].frob(power);
                    let v = coef * L5(std::array::from_fn(|i| u[i][s]));
                    // k and 5-k give opposite orders after applying sigma^k.
                    let k = power.min(5 - power);
                    let cross = match power {
                        0 => v + v,
                        1 | 2 => v,
                        _ => v.frob(k),
                    };

                    prod[side][s][k] = prod[side][s][k] + cross;
                } else {
                    let coef = a.0[ba][s];
                    for i in 0..5 {
                        // Constant term of coef * Y^i, reduced by Y^5 = -4Y - 1.
                        let weight = if i == 0 {
                            coef.0[0]
                        } else {
                            F(0) - coef.0[5 - i]
                        };
                        let v = Ext(std::array::from_fn(|l| u[i * EXT_DEG + l][s]));
                        mac[side][s] = mac[side][s] + v.scale(weight);
                    }
                }
            }
        }
        expand += start.elapsed();
    });
    PairOut {
        prod,
        mac,
        bits,
        keygen: begin.elapsed() - expand,
        expand,
    }
}

impl DealtPcg {
    /// Repeatable simulator wrapper. Only the harness sees the master tape. Protocol
    /// participants use separate batch seeds and private OT coins.
    pub fn deal(
        params: QaParams,
        members: usize,
        public_seed: &[u8],
        tape: &[u8],
        tamper: Option<Tamper>,
        threads: usize,
    ) -> Self {
        let seeds = (0..members)
            .map(|i| h256(&[b"simulated private seed", tape, &(i as u64).to_le_bytes()]))
            .collect();
        Self::from_seeds(
            params,
            seeds,
            public_seed,
            h256(&[b"OT context", tape]),
            tamper,
            threads,
        )
    }

    /// Independently supplied private batch seeds. The OT context is public domain separation.
    pub fn from_seeds(
        params: QaParams,
        seeds: Vec<Hash>,
        public_seed: &[u8],
        ot_context: Hash,
        tamper: Option<Tamper>,
        threads: usize,
    ) -> Self {
        Self::prefixes(
            params,
            seeds,
            public_seed,
            ot_context,
            tamper,
            threads,
            &[],
            |_| {},
        )
    }

    /// Benchmark nested committees on a common tape. Each pair is generated and
    /// expanded exactly once. Intermediate snapshots are for honest runs only.
    #[allow(clippy::too_many_arguments)]
    pub fn prefixes(
        params: QaParams,
        seeds: Vec<Hash>,
        public_seed: &[u8],
        ot_context: Hash,
        tamper: Option<Tamper>,
        threads: usize,
        prefixes: &[usize],
        mut visit: impl FnMut(&Self),
    ) -> Self {
        let members = seeds.len();
        let p = &params;
        let n = p.n();
        let a = PublicA::derive(p, public_seed);
        let prg = Prg::new();
        let start = cpu_time::ThreadTime::now();
        let commitments: Vec<_> = seeds
            .iter()
            .map(|s| h256(&[b"batch commitment", s]))
            .collect();
        let context = h256(&[
            b"pair session",
            public_seed,
            &ot_context,
            &p.log_n.to_le_bytes(),
            &(p.c as u64).to_le_bytes(),
            &p.log_t.to_le_bytes(),
        ]);
        let identities = Identities::new(members);
        let seed_signatures: Vec<_> = commitments
            .iter()
            .enumerate()
            .map(|(i, h)| {
                let digest = auth::digest(&context, Kind::Seed, i, 0, h);
                let signature = identities.sign(i, &digest);
                assert!(auth::verify(&identities.verify[i], &digest, &signature));
                signature
            })
            .collect();
        let inputs: Vec<_> = seeds.iter().map(|s| material(p, s)).collect();
        let xi: Vec<_> = inputs.iter().map(|(e, _)| expand_own(p, &a, e)).collect();
        let own = start.elapsed();
        let acc: Vec<Mutex<Acc>> = (0..members)
            .map(|i| {
                Mutex::new(Acc {
                    p: xi[i].iter().copied().map(squares).collect(),
                    mac: xi[i].iter().map(|v| inputs[i].1.scale(v.0[0])).collect(),
                    sent: 256 + SIGNATURE_BITS,
                    bits: inputs[i].0.bits(p) + 12 * EXT_DEG as u64,
                })
            })
            .collect();

        let shared = Mutex::new((Vec::new(), Duration::ZERO, Duration::ZERO, 0u64));
        let mut prev = 0;
        for size in prefixes.iter().copied().chain([members]) {
            assert!(size > prev && size <= members);
            let pairs: Vec<_> = (prev..size)
                .flat_map(|j| (0..j).map(move |i| (i, j)))
                .collect();
            let next = Mutex::new(0usize);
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
                            let ids = [i, j];
                            let ot = h256(&[
                                b"OT pair",
                                &ot_context,
                                &(i as u64).to_le_bytes(),
                                &(j as u64).to_le_bytes(),
                            ]);
                            let mut transcript = Transcript::default();
                            let change = tamper.filter(|m| m.pair == (i, j));
                            let is_ot =
                                |m: &Tamper| m.fault.message == crate::setup::Message::OtCorrection;
                            let start = cpu_time::ThreadTime::now();
                            let mut setup = PairSetup::record(
                                root_keys(&seeds, ids),
                                ot,
                                p.draws(),
                                &mut transcript,
                                change.filter(is_ot).map(|m| m.fault),
                            );
                            let ot_elapsed = start.elapsed();
                            let out = pair(
                                p,
                                &a,
                                &prg,
                                &mut setup,
                                [&inputs[i], &inputs[j]],
                                change.filter(|m| !is_ot(m)),
                            );
                            setup.finish().expect("record pair transcript");
                            let signing = cpu_time::ThreadTime::now();
                            let signatures = std::array::from_fn(|side| {
                                let hash = pair_digest(
                                    &context,
                                    ids,
                                    side,
                                    &ot,
                                    &commitments,
                                    &transcript,
                                );
                                let signature = identities.sign(ids[side], &hash);
                                assert!(auth::verify(
                                    &identities.verify[ids[side]],
                                    &hash,
                                    &signature
                                ));
                                signature
                            });
                            let signing_time = signing.elapsed();
                            for (side, who) in ids.into_iter().enumerate() {
                                let (pp, mm) = (&out.prod[side], &out.mac[side]);
                                let mut g = acc[who].lock().unwrap();
                                for s in 0..n {
                                    for k in 0..3 {
                                        g.p[s][k] = g.p[s][k] + pp[s][k];
                                    }
                                    g.mac[s] = g.mac[s] + mm[s];
                                }
                                g.sent += transcript.bits[side] + SIGNATURE_BITS;
                                g.bits += out.bits;
                            }
                            let mut g = shared.lock().unwrap();
                            g.0.push(Log {
                                members: ids,
                                ot,
                                transcript,
                                signatures,
                            });
                            g.1 += out.keygen + ot_elapsed + signing_time;
                            g.2 += out.expand;
                            g.3 = out.bits;
                        }
                    });
                }
            });
            prev = size;
            let mut shared = shared.lock().unwrap();
            let (keygen, expand, pair_side_bits) = (shared.1, shared.2, shared.3);
            let logs = if size == members {
                std::mem::take(&mut shared.0)
            } else {
                shared.0.clone()
            };
            let nu = least_non_residue::<F>();
            let mut corr = Vec::new();
            let mut seed_bits = Vec::new();
            let mut setup_bits = Vec::new();
            for (i, cell) in acc.iter().take(size).enumerate() {
                let g = cell.lock().unwrap().clone();
                setup_bits.push(g.sent);
                seed_bits.push(g.bits);
                let products: Vec<_> = g.p.into_iter().map(|v| unpack(v, nu)).collect();
                corr.push(MemberCorr {
                    x: xi[i].iter().map(|v| v.0[0]).collect(),
                    m: (1..5)
                        .map(|l| xi[i].iter().map(|v| v.0[l]).collect())
                        .collect(),
                    w: products.iter().map(|v| v.0).collect(),
                    c: (0..4)
                        .map(|l| products.iter().map(|v| v.1[l]).collect())
                        .collect(),
                    mu: (0..4)
                        .map(|l| products.iter().map(|v| v.2[l]).collect())
                        .collect(),
                    mac: g.mac,
                    delta: inputs[i].1,
                });
            }
            let stats = PcgStats {
                log_bytes: logs.iter().map(|log| log.transcript.bytes()).sum(),
                pairs: size * (size - 1) / 2,
                keygen,
                expand,
                own,
                seed_bits,
                setup_bits,
                pair_side_bits,
            };
            let pcg = DealtPcg {
                params,
                context,
                verification: identities.verify[..size].to_vec(),
                seed_signatures: seed_signatures[..size].to_vec(),
                corr,
                commitments: commitments[..size].to_vec(),
                seeds: seeds[..size].to_vec(),
                logs,
                stats,
            };
            if size == members {
                return pcg;
            }
            visit(&pcg);
        }
        unreachable!()
    }
}

impl Correlations<F, Ext> for DealtPcg {
    fn members(&self) -> usize {
        self.corr.len()
    }
    fn slots(&self) -> usize {
        self.params.n()
    }
    fn salt_key(&self, i: usize) -> Hash {
        h256(&[b"private salt key", &self.seeds[i]])
    }
    fn mask_deg(&self) -> usize {
        4
    }
    fn member(&self, i: usize) -> &MemberCorr<F, Ext> {
        &self.corr[i]
    }
    fn commitment(&self, i: usize) -> Hash {
        self.commitments[i]
    }
    fn audit(&self) -> CorrAudit {
        assert_eq!(self.logs.len(), self.stats.pairs);
        for (i, h) in self.commitments.iter().enumerate() {
            if !auth::verify(
                &self.verification[i],
                &auth::digest(&self.context, Kind::Seed, i, 0, h),
                &self.seed_signatures[i],
            ) {
                return CorrAudit::BadSource;
            }
        }
        let mut bad: std::collections::BTreeSet<_> = self
            .seeds
            .iter()
            .enumerate()
            .filter(|(i, seed)| h256(&[b"batch commitment", *seed]) != self.commitments[*i])
            .map(|(i, _)| i)
            .collect();
        let prg = Prg::new();
        let inputs: Vec<_> = self
            .seeds
            .iter()
            .map(|s| material(&self.params, s))
            .collect();
        for log in &self.logs {
            let ids = log.members;
            for side in 0..2 {
                let hash = pair_digest(
                    &self.context,
                    ids,
                    side,
                    &log.ot,
                    &self.commitments,
                    &log.transcript,
                );
                if !auth::verify(&self.verification[ids[side]], &hash, &log.signatures[side]) {
                    return CorrAudit::BadSource;
                }
            }
            if ids
                .iter()
                .any(|&i| h256(&[b"batch commitment", &self.seeds[i]]) != self.commitments[i])
            {
                continue;
            }
            let mut setup = PairSetup::replay(
                root_keys(&self.seeds, ids),
                log.ot,
                self.params.draws(),
                &log.transcript,
            );
            generate_blocks(
                &self.params,
                &prg,
                &mut setup,
                ids.map(|i| &inputs[i]),
                None,
                |_, _, _, _| {},
            );
            match setup.finish() {
                Ok(Some(side)) => {
                    bad.insert(ids[side]);
                }
                Ok(None) => {}
                Err(()) => return CorrAudit::BadSource,
            }
        }
        if bad.is_empty() {
            CorrAudit::Consistent
        } else {
            CorrAudit::Deviators(bad)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corr::consistent;

    #[test]
    fn three_is_a_non_residue() {
        assert_eq!(least_non_residue::<F>(), F(3));
        assert_eq!(F(3).pow(1664), F(3328));
    }

    #[test]
    fn expanded_seeds_are_valid_correlations() {
        let params = QaParams {
            log_n: 9,
            c: 3,
            log_t: 2,
        };
        let dealt = DealtPcg::deal(params, 4, b"public", b"simulation", None, 2);
        assert_eq!(dealt.audit(), CorrAudit::Consistent);
        // The same global relations the ideal source satisfies.
        assert!(consistent(
            &dealt.corr.iter().collect::<Vec<_>>(),
            params.n(),
            params.n(),
            4
        ));
        // Slot values are not trivially structured: x and m take many values.
        let x: std::collections::BTreeSet<u16> = dealt.corr[0].x.iter().map(|v| v.0).collect();
        assert!(x.len() > 200);
    }

    #[test]
    fn seed_opening_and_pair_replay_are_independent() {
        let p = QaParams {
            log_n: 6,
            c: 2,
            log_t: 1,
        };
        let seeds = vec![[1; 32], [2; 32], [3; 32]];
        let mut first = DealtPcg::from_seeds(p, seeds.clone(), b"public", [4; 32], None, 1);
        let second = DealtPcg::from_seeds(p, seeds, b"public", [4; 32], None, 2);
        assert_eq!(first.corr, second.corr);
        assert_eq!(first.commitments, second.commitments);
        assert_eq!(first.stats.setup_bits, second.stats.setup_bits);
        assert_eq!(first.stats.log_bytes, 3 * 80);
        first.logs[0].transcript.digest[0][0] ^= 1;
        assert_eq!(first.audit(), CorrAudit::BadSource);
        first.logs[0].transcript.digest[0][0] ^= 1;
        first.logs[0].signatures[1][0] ^= 1;
        assert_eq!(first.audit(), CorrAudit::BadSource);
        first.logs[0].signatures[1][0] ^= 1;
        first.seed_signatures[1][0] ^= 1;
        assert_eq!(first.audit(), CorrAudit::BadSource);
        first.seed_signatures[1][0] ^= 1;
        first.seeds[1][0] ^= 1;
        assert_eq!(first.audit(), CorrAudit::Deviators([1].into()));
    }

    #[test]
    fn prefix_snapshot_matches_separate_committee_and_replays() {
        let p = QaParams {
            log_n: 6,
            c: 1,
            log_t: 1,
        };
        let tape = vec![[1; 32], [2; 32], [3; 32]];
        let alone = DealtPcg::from_seeds(p, tape[..2].to_vec(), b"public", [5; 32], None, 1);
        let mut visits = 0;
        let full = DealtPcg::prefixes(p, tape, b"public", [5; 32], None, 2, &[2], |part| {
            visits += 1;
            assert_eq!(part.corr, alone.corr);
            assert_eq!(part.stats.setup_bits, alone.stats.setup_bits);
            assert_eq!(part.audit(), CorrAudit::Consistent);
        });
        assert_eq!(visits, 1);
        assert_eq!(full.audit(), CorrAudit::Consistent);
        assert!(consistent(
            &full.corr.iter().collect::<Vec<_>>(),
            p.n(),
            p.n(),
            4
        ));
    }

    #[test]
    fn replay_attributes_silent_ot_messages() {
        let p = QaParams {
            log_n: 8,
            c: 2,
            log_t: 1,
        };
        for side in 0..2 {
            let change = Tamper {
                pair: (0, 1),
                set: Set::Product(0),
                key: 0,
                fault: Fault {
                    side,
                    message: crate::setup::Message::OtCorrection,
                },
            };
            let corr = DealtPcg::deal(p, 2, b"public", b"test OT", Some(change), 1);
            assert_eq!(corr.audit(), CorrAudit::Deviators([side].into()));
        }
    }

    #[test]
    fn replay_blames_only_the_sender_in_every_set() {
        let params = QaParams {
            log_n: 8,
            c: 2,
            log_t: 2,
        };
        for set in [
            Set::Product(0),
            Set::Product(1),
            Set::Product(2),
            Set::Product(3),
            Set::Product(4),
            Set::MacLow,
            Set::MacHigh,
        ] {
            for side in 0..2 {
                let tamper = Tamper {
                    pair: (1, 2),
                    set,
                    key: 3,
                    fault: Fault {
                        side,
                        message: crate::setup::Message::Last,
                    },
                };
                let dealt = DealtPcg::deal(params, 4, b"public", b"simulation", Some(tamper), 2);
                assert_eq!(
                    dealt.audit(),
                    CorrAudit::Deviators([1 + side].into()),
                    "{set:?}"
                );
            }
        }
    }
}

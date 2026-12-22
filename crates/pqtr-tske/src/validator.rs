//! One validator's side of key generation. A `Validator` holds its own
//! signing key, its own dealing and the shares addressed to it, and reads
//! everything else from the board.
//!
//! The private openings must arrive in time. A receiver that holds no
//! committed opening from a dealer when the Complain phase opens says so on
//! the board, and the dealer answers there, where everyone reads that
//! receiver's shares of that dealer. One late opening per honest dealer
//! gives a coalition of 2f seats one more point on every contribution, which
//! is the key. So the collusion threshold of a pool holds for private
//! channels that are confidential, name their sender and deliver within the
//! Deal phase. Shares sent encrypted on the board in phase 1 would remove
//! the timing condition; that is not built.
use crate::dkg::{
    Board, Body, Deal, Opening, Phase, Post, Projection, Public, Signs, centered, commit_root,
    deal_challenge, deal_leaf, deal_weights, opening_committed, opening_shape_ok, proj_challenge,
    proj_functional, share_leaf, share_leaf_index, share_tree,
};
use crate::field::{Fp, Xof, add, from_i64};
use crate::params::{
    CANDIDATES, ETA, ETA_Y, FP, KN, N, OFF_MU, OFF_S, OFF_Y, Q, ROWS, SLOT_COORDS, Seat, Setup,
};
use crate::pool::PoolPublic;
use crate::ring::{PolyVec, mat_vec, ntt, vec_add};
use crate::sig::SigningKey;
use pqtr_core::Hash;
use pqtr_core::merkle::{Path, Tree};
use std::collections::BTreeMap;
use std::sync::Arc;
use zeroize::Zeroize;

/// A dealer's secret material for one pool: the sharing polynomials of every
/// coordinate and the shares they evaluate to.
pub struct Dealing {
    /// `coords` rows of d+1 coefficients; column 0 is the secret.
    pub(crate) coef: Vec<u32>,
    /// n rows of `coords` shares.
    pub(crate) shares: Vec<u32>,
    /// Per slot, per receiver.
    pub(crate) salts: Vec<Vec<[u8; 32]>>,
    pub(crate) trees: Vec<Tree>,
    pub(crate) slot_roots: Vec<Hash>,
}

impl Drop for Dealing {
    fn drop(&mut self) {
        self.coef.zeroize();
        self.shares.zeroize();
    }
}

impl Dealing {
    /// Sample a contribution and a projection mask per slot and share every
    /// coordinate at degree d.
    pub fn generate(setup: &Setup, dealer: Seat, rng: &mut Xof) -> Self {
        Self::generate_with(setup, dealer, rng, &|_| None, &|_| None, &|_, _| {})
    }

    /// As [Self::generate], for dealers that deviate: `secret` may fix the
    /// 2KN coordinates (s, e) of a slot, `mask` its ROWS mask coordinates,
    /// and `tweak` may alter the shares of a slot (n rows of SLOT_COORDS)
    /// before they are committed.
    pub(crate) fn generate_with(
        setup: &Setup,
        dealer: Seat,
        rng: &mut Xof,
        secret: &dyn Fn(usize) -> Option<Vec<u32>>,
        mask: &dyn Fn(usize) -> Option<Vec<u32>>,
        tweak: &dyn Fn(usize, &mut [u32]),
    ) -> Self {
        let (n, w, slots, coords) = (setup.n, setup.d + 1, setup.slots.len(), setup.coords());
        let mut coef = vec![0u32; coords * w];
        let mut shares = vec![0u32; n * coords];
        let mut buf = vec![0u32; setup.domain.size];
        let mut out = Self {
            coef: vec![],
            shares: vec![],
            salts: vec![],
            trees: vec![],
            slot_roots: vec![],
        };
        let mut share_coord =
            |coef: &mut [u32], shares: &mut [u32], c: usize, secret: u32, rng: &mut Xof| {
                let row = &mut coef[c * w..(c + 1) * w];
                row[0] = secret;
                row[1..].copy_from_slice(&rng.fq_vec(w - 1));
                setup.domain.eval_all(row, &mut buf);
                for j in 0..n {
                    shares[j * coords + c] = buf[j];
                }
            };
        for b in 0..slots {
            let base = b * SLOT_COORDS;
            let chosen = secret(b);
            for c in 0..2 * KN {
                let honest = from_i64(rng.cbd(ETA) as i64);
                let value = chosen.as_ref().map_or(honest, |x| x[c]);
                share_coord(&mut coef, &mut shares, base + c, value, rng);
            }
            let chosen = mask(b);
            for r in 0..ROWS {
                let honest = from_i64(rng.cbd(ETA_Y) as i64);
                let value = chosen.as_ref().map_or(honest, |y| y[r]);
                share_coord(&mut coef, &mut shares, base + OFF_Y + r, value, rng);
            }
            for c in OFF_MU..SLOT_COORDS {
                let secret = rng.fq();
                share_coord(&mut coef, &mut shares, base + c, secret, rng);
            }
            let salts: Vec<[u8; 32]> = (0..n).map(|_| rng.bytes()).collect();
            let mut rows: Vec<u32> = (0..n)
                .flat_map(|j| shares[j * coords + base..j * coords + base + SLOT_COORDS].to_vec())
                .collect();
            tweak(b, &mut rows);
            for j in 0..n {
                shares[j * coords + base..j * coords + base + SLOT_COORDS]
                    .copy_from_slice(&rows[j * SLOT_COORDS..(j + 1) * SLOT_COORDS]);
            }
            let leaves = (0..n)
                .map(|j| {
                    let row = &shares[j * coords + base..j * coords + base + SLOT_COORDS];
                    deal_leaf(setup, dealer, b, j as Seat, row, &salts[j])
                })
                .collect();
            let tree = Tree::new(leaves).expect("n >= 4");
            out.slot_roots.push(tree.root());
            out.trees.push(tree);
            out.salts.push(salts);
        }
        out.coef = coef;
        out.shares = shares;
        out
    }

    pub fn opening(&self, setup: &Setup, dealer: Seat, to: Seat) -> Opening {
        let coords = setup.coords();
        let j = to as usize;
        Opening {
            dealer,
            to,
            shares: self.shares[j * coords..(j + 1) * coords].to_vec(),
            salts: self.salts.iter().map(|s| s[j]).collect(),
            paths: self
                .trees
                .iter()
                .map(|t| t.path(to as u32).expect("receiver seat is below n"))
                .collect(),
        }
    }

    /// The secret (s, e) of slot `b`, in the coefficient domain.
    pub fn secret(&self, setup: &Setup, b: usize) -> (PolyVec, PolyVec) {
        let w = setup.d + 1;
        let at = |off: usize| -> PolyVec {
            std::array::from_fn(|k| {
                std::array::from_fn(|i| self.coef[(b * SLOT_COORDS + off + k * N + i) * w])
            })
        };
        (at(OFF_S), at(crate::params::OFF_E))
    }

    /// The polynomial whose coefficient l is the functional `weights` applied
    /// to coefficient l of every coordinate's sharing polynomial.
    pub fn combine(&self, setup: &Setup, weights: &[u32]) -> Vec<Fp> {
        let (w, coords) = (setup.d + 1, setup.coords());
        let mut acc = vec![[0u64; FP]; w];
        for a in 0..FP {
            for c in 0..coords {
                let wt = weights[a * coords + c] as u64;
                if wt == 0 {
                    continue;
                }
                for (l, &x) in self.coef[c * w..(c + 1) * w].iter().enumerate() {
                    acc[l][a] += wt * x as u64 % Q as u64;
                }
            }
        }
        acc.iter()
            .map(|f| std::array::from_fn(|a| (f[a] % Q as u64) as u32))
            .collect()
    }

    /// Per slot, A s + e in the transform domain.
    pub fn public_t(&self, setup: &Setup) -> Vec<PolyVec> {
        (0..setup.slots.len())
            .map(|b| {
                let (mut s, mut e) = self.secret(setup, b);
                s.iter_mut().for_each(ntt);
                e.iter_mut().for_each(ntt);
                vec_add(&mat_vec(&crate::dkg::slot_matrix(&setup.slots[b]), &s), &e)
            })
            .collect()
    }

    /// The phase-2 post that claims t for these shares, with both
    /// fingerprint polynomials computed from the shares under the challenge
    /// that t induces; and the constant term that the claimed t requires of
    /// `w`. For an honest dealer the two agree.
    pub fn deal_with(
        &self,
        setup: &Setup,
        dealer: Seat,
        seed1: &Hash,
        t: Vec<PolyVec>,
    ) -> (Deal, Fp) {
        let mut deal = Deal {
            slot_roots: self.slot_roots.clone(),
            t,
            g: vec![],
            w: vec![],
        };
        let challenge = deal_challenge(setup, seed1, dealer, &deal);
        let (wg, ww, w0) = deal_weights(setup, &challenge, &deal);
        deal.g = self.combine(setup, &wg);
        deal.w = self.combine(setup, &ww);
        (deal, w0)
    }

    pub fn deal(&self, setup: &Setup, dealer: Seat, seed1: &Hash) -> Deal {
        self.deal_with(setup, dealer, seed1, self.public_t(setup)).0
    }

    /// Per slot, the centered projection R (s, e) + y of the contribution.
    pub fn projection(&self, setup: &Setup, projs: &[Projection]) -> Vec<Vec<i32>> {
        let w = setup.d + 1;
        projs
            .iter()
            .enumerate()
            .map(|(b, proj)| {
                let base = b * SLOT_COORDS;
                let x: Vec<u32> = (0..2 * KN).map(|c| self.coef[(base + c) * w]).collect();
                let rx = proj.apply(&x);
                let v: Vec<u32> = (0..ROWS)
                    .map(|r| add(rx[r], self.coef[(base + OFF_Y + r) * w]))
                    .collect();
                centered(&v)
            })
            .collect()
    }

    /// The fingerprint polynomial that ties a claimed projection `v` to
    /// these shares, under the challenge that `v` induces; and the constant
    /// term that the claim requires of it. For the true projection the two
    /// agree.
    pub fn projection_fingerprint(
        &self,
        setup: &Setup,
        dealer: Seat,
        public: &Public,
        v: &[Vec<i32>],
    ) -> (Vec<Fp>, Fp) {
        let (slots, coords) = (setup.slots.len(), setup.coords());
        let challenge = proj_challenge(setup, &public.seed2, dealer, v);
        let (cv, p0) = proj_functional(setup, &challenge, v);
        // The functional on the shared coordinates: cv on the mask, cv^T R
        // on (s, e).
        let mut weights = vec![0u32; FP * coords];
        for b in 0..slots {
            let base = b * SLOT_COORDS;
            let cvb: Vec<u32> = (0..FP)
                .flat_map(|a| cv[a * slots * ROWS + b * ROWS..][..ROWS].iter().copied())
                .collect();
            for a in 0..FP {
                weights[a * coords + base + OFF_Y..][..ROWS]
                    .copy_from_slice(&cvb[a * ROWS..(a + 1) * ROWS]);
            }
            public.projs[b].add_transpose(&cvb, &mut weights, |a, col| a * coords + base + col);
        }
        (self.combine(setup, &weights), p0)
    }

    /// Phase 6: per slot, <rho, S(Y)> + M(Y).
    pub fn fingerprints(&self, setup: &Setup, rho2: &[Vec<u32>]) -> Vec<Vec<Fp>> {
        let w = setup.d + 1;
        (0..setup.slots.len())
            .map(|b| {
                let base = b * SLOT_COORDS;
                let mut acc = vec![[0u64; FP]; w];
                for a in 0..FP {
                    for i in 0..KN {
                        let wt = rho2[b][a * KN + i] as u64;
                        for (l, &x) in self.coef[(base + OFF_S + i) * w..][..w].iter().enumerate() {
                            acc[l][a] += wt * x as u64 % Q as u64;
                        }
                    }
                    for (l, &x) in self.coef[(base + OFF_MU + a) * w..][..w].iter().enumerate() {
                        acc[l][a] += x as u64;
                    }
                }
                acc.iter()
                    .map(|f| std::array::from_fn(|a| (f[a] % Q as u64) as u32))
                    .collect()
            })
            .collect()
    }
}

/// A validator's share of one slot key, with the path that opens its phase-5
/// commitment.
pub struct KeyShare {
    pub s: Vec<u32>,
    pub path: Path,
}

impl Drop for KeyShare {
    fn drop(&mut self) {
        self.s.zeroize();
    }
}

/// What a validator keeps after generation: its shares of the pool's slots.
pub struct ShareBook {
    pub setup: Arc<Setup>,
    pub seat: Seat,
    pub shares: BTreeMap<usize, KeyShare>,
}

/// Openings a validator keeps per dealer until the Deal phase has closed. An
/// honest dealer sends one; the allowance is for a channel that repeats.
pub const INBOX_PER_DEALER: usize = 4;

pub struct Validator {
    pub setup: Arc<Setup>,
    pub seat: Seat,
    pub(crate) key: Arc<SigningKey>,
    seed: [u8; 32],
    pub(crate) dealing: Option<Dealing>,
    /// Openings as they arrived on the private channels, by dealer.
    pub(crate) pending: BTreeMap<Seat, Vec<Opening>>,
    /// Per dealer, the opening this validator uses: of those received, the
    /// first that the dealer's posted roots commit to. Filled when the Deal
    /// phase has closed.
    pub(crate) inbox: BTreeMap<Seat, Opening>,
    /// Per slot, this validator's shares from each qualified dealer (the KN
    /// coordinates of s, then the release mask), and the tree of the phase-5
    /// commitment to their signed sums: a leaf per slot and candidate.
    pub(crate) rows: Vec<Vec<(Seat, Vec<u32>)>>,
    pub(crate) tree: Option<Tree>,
}

impl Validator {
    pub fn new(setup: Arc<Setup>, seat: Seat, key: Arc<SigningKey>, seed: [u8; 32]) -> Self {
        Self {
            setup,
            seat,
            key,
            seed,
            dealing: None,
            pending: BTreeMap::new(),
            inbox: BTreeMap::new(),
            rows: vec![],
            tree: None,
        }
    }

    pub(crate) fn post(&self, body: Body) -> Post {
        Post::sign(&self.setup, self.seat, &self.key, body)
    }

    pub fn commit(&mut self) -> Option<Post> {
        if !self.setup.is_dealer(self.seat) {
            return None;
        }
        if self.dealing.is_none() {
            let mut rng = Xof::new(&[b"pqtr/tske/v1/dealer-rng", &self.seed, &self.setup.id]);
            self.dealing = Some(Dealing::generate(&self.setup, self.seat, &mut rng));
        }
        let root = commit_root(&self.setup, self.seat, &self.dealing.as_ref()?.slot_roots);
        Some(self.post(Body::Commit { root }))
    }

    /// The public phase-2 post. The private openings come from [Self::opening_for].
    pub fn deal(&mut self, public: &Public) -> Option<Post> {
        let dealing = self.dealing.as_ref()?;
        Some(self.post(Body::Deal(dealing.deal(
            &self.setup,
            self.seat,
            &public.seed1,
        ))))
    }

    pub fn opening_for(&self, to: Seat) -> Option<Opening> {
        Some(self.dealing.as_ref()?.opening(&self.setup, self.seat, to))
    }

    /// Take a private opening. `from` is the seat the private channel names
    /// as its sender, and an opening in another dealer's name is dropped.
    /// Nothing else is judged here: the roots an opening must match are in
    /// the dealer's phase-2 post, which may arrive later.
    pub fn receive(&mut self, from: Seat, o: Opening) {
        if o.dealer != from || o.to != self.seat || !self.setup.is_dealer(from) {
            return;
        }
        let held = self.pending.entry(from).or_default();
        if held.len() < INBOX_PER_DEALER && !held.contains(&o) {
            held.push(o);
        }
    }

    /// The Deal phase is closed: keep, per dealer, the first opening received
    /// that the dealer's posted roots commit to. A leaf binds dealer,
    /// receiver and slot, so nothing but the dealer's own opening for this
    /// seat is committed, and whatever else arrived cannot displace it.
    fn settle_inbox(&mut self, public: &Public) {
        for (i, mut held) in std::mem::take(&mut self.pending) {
            let committed = public.dealers.get(&i).and_then(|dp| {
                held.iter().position(|o| {
                    opening_shape_ok(&self.setup, o) && opening_committed(&self.setup, &dp.deal, o)
                })
            });
            if let Some(at) = committed {
                let o = held.swap_remove(at);
                self.inbox.entry(i).or_insert(o);
            }
            held.iter_mut().for_each(|o| o.shares.zeroize());
        }
    }

    /// Phase 3. An opening that arrives after this is not used: the dealer
    /// has been asked to open the shares on the board.
    pub fn complain(&mut self, public: &Public) -> Option<Post> {
        self.settle_inbox(public);
        let (mut missing, mut bad) = (vec![], vec![]);
        for (&i, dp) in &public.dealers {
            match self.inbox.get(&i) {
                Some(o) => {
                    if !(dp.degree_ok(&self.setup, o) && dp.value_ok(&self.setup, o)) {
                        bad.push(o.clone());
                    }
                }
                None => missing.push(i),
            }
        }
        (!missing.is_empty() || !bad.is_empty()).then(|| self.post(Body::Complain { missing, bad }))
    }

    pub fn answer(&mut self, board: &Board, public: &Public) -> Option<Post> {
        if !public.dealers.contains_key(&self.seat) {
            return None;
        }
        let openings: Vec<Opening> = board
            .phase(Phase::Complain)
            .filter(|p| matches!(&p.body, Body::Complain { missing, .. } if missing.contains(&self.seat)))
            .filter_map(|p| self.opening_for(p.from))
            .collect();
        (!openings.is_empty()).then(|| self.post(Body::Answer { openings }))
    }

    /// This validator's shares from a qualified dealer: the ones opened on
    /// the board for it, else the ones it received.
    pub(crate) fn opening_from<'a>(
        &'a self,
        public: &'a Public,
        dealer: Seat,
    ) -> Option<&'a Opening> {
        public
            .overrides
            .get(&(dealer, self.seat))
            .or_else(|| self.inbox.get(&dealer))
    }

    /// This validator's shares of slot `b` from each qualified dealer: the
    /// KN coordinates of s, then the release mask.
    fn slot_rows(&self, public: &Public, b: usize) -> Option<Vec<(Seat, Vec<u32>)>> {
        let base = b * SLOT_COORDS;
        public
            .qualified
            .iter()
            .map(|&i| {
                let o = self.opening_from(public, i)?;
                let mut row = o.shares[base + OFF_S..base + OFF_S + KN].to_vec();
                row.extend(&o.shares[base + OFF_MU..base + OFF_MU + FP]);
                Some((i, row))
            })
            .collect()
    }

    /// Phase 5: under every sign candidate of every slot, sum the qualified
    /// dealers' shares and commit to the result. Which candidate a slot
    /// uses is known only after phase 8.
    pub fn share_commit(&mut self, public: &Public) -> Option<Post> {
        let setup = self.setup.clone();
        let all: Option<Vec<_>> = (0..setup.slots.len())
            .map(|b| self.slot_rows(public, b))
            .collect();
        self.rows = all?;
        let mut leaves = Vec::with_capacity(setup.slots.len() * CANDIDATES);
        for (b, rows) in self.rows.iter().enumerate() {
            let mut total = vec![0u64; KN + FP];
            for (_, row) in rows {
                for (acc, x) in total.iter_mut().zip(row) {
                    *acc += *x as u64;
                }
            }
            for cand in 0..CANDIDATES {
                let signs = Signs::derive(&setup, &public.seed_signs, b, cand);
                let mut minus = vec![0u64; KN + FP];
                for (i, row) in rows {
                    if signs.negative(*i) {
                        for (acc, x) in minus.iter_mut().zip(row) {
                            *acc += *x as u64;
                        }
                    }
                }
                let sum: Vec<u32> = total
                    .iter()
                    .zip(&minus)
                    .map(|(t, m)| from_i64(*t as i64 - 2 * *m as i64))
                    .collect();
                let mu: Fp = std::array::from_fn(|a| sum[KN + a]);
                leaves.push(share_leaf(&setup, b, cand, self.seat, &sum[..KN], &mu));
            }
        }
        let tree = share_tree(leaves);
        let root = tree.root();
        self.tree = Some(tree);
        Some(self.post(Body::ShareCommit { root }))
    }

    pub fn fingerprint(&mut self, public: &Public) -> Option<Post> {
        if !public.qualified.contains(&self.seat) {
            return None;
        }
        let dealing = self.dealing.as_ref()?;
        let h = dealing.fingerprints(&self.setup, &public.rho2);
        let v = dealing.projection(&self.setup, &public.projs);
        let (w, _) = dealing.projection_fingerprint(&self.setup, self.seat, public, &v);
        Some(self.post(Body::Fingerprint { h, v, w }))
    }

    pub fn fp_complain(&mut self, public: &Public) -> Option<Post> {
        let mut bad = vec![];
        for (&i, fp) in &public.fps {
            let Some(o) = self.opening_from(public, i) else {
                continue;
            };
            if !fp.agrees(&self.setup, &public.rho2, &public.projs, o) {
                bad.push(o.clone());
            }
        }
        (!bad.is_empty()).then(|| self.post(Body::FpComplain { bad }))
    }

    pub fn reveal(&mut self, public: &Public) -> Option<Post> {
        let openings: Vec<Opening> = public
            .rebuild
            .iter()
            .filter_map(|&i| self.opening_from(public, i).cloned())
            .collect();
        (!openings.is_empty()).then(|| self.post(Body::Reveal { openings }))
    }

    /// The key share of slot `b` under the signs the pool settled on.
    fn key_share(&self, pool: &PoolPublic, b: usize) -> Option<KeyShare> {
        let signs = pool.signs.get(b)?;
        let mut s = vec![0u32; KN];
        for (i, row) in self.rows.get(b)? {
            for (acc, x) in s.iter_mut().zip(&row[..KN]) {
                *acc = match signs.negative(*i) {
                    true => crate::field::sub(*acc, *x),
                    false => add(*acc, *x),
                };
            }
        }
        let index = share_leaf_index(b, *pool.cand.get(b)? as usize);
        let path = self.tree.as_ref()?.path(index)?;
        Some(KeyShare { s, path })
    }

    /// Generation is over: keep the key shares under the signs in force and
    /// drop everything else.
    pub fn finish(mut self, pool: &PoolPublic) -> ShareBook {
        let shares = (0..self.setup.slots.len())
            .filter_map(|b| Some((b, self.key_share(pool, b)?)))
            .collect();
        let unused = self.pending.values_mut().flatten();
        unused
            .chain(self.inbox.values_mut())
            .for_each(|o| o.shares.zeroize());
        let rows = self.rows.iter_mut().flatten();
        rows.for_each(|(_, row)| row.zeroize());
        ShareBook {
            setup: self.setup.clone(),
            seat: self.seat,
            shares,
        }
    }
}

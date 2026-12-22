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
    Board, Body, Deal, Opening, Phase, Post, Projection, Public, commit_root, deal_challenge,
    deal_leaf, deal_weights, fingerprint_well_formed, opening_committed, opening_fingerprint,
    opening_shape_ok, point, share_leaf, share_tree,
};
use crate::field::{Fp, Xof, add, center, from_i64};
use crate::params::{
    BV2, ETA, ETA_Y, FP, KN, N, OFF_MU, OFF_S, OFF_Y, Q, ROWS, SLOT_COORDS, Seat, Setup,
};
use crate::ring::{PolyVec, mat_vec, ntt, vec_add};
use crate::shamir::fp_poly_eval;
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
    pub(crate) v: Vec<Vec<i32>>,
}

impl Drop for Dealing {
    fn drop(&mut self) {
        self.coef.zeroize();
        self.shares.zeroize();
    }
}

impl Dealing {
    /// Sample a contribution per slot and share every coordinate at degree d.
    /// The projection mask is resampled until the projection passes, as the
    /// dealer sees its own challenge: about one slot in eighty needs a retry.
    pub fn generate(setup: &Setup, dealer: Seat, rng: &mut Xof) -> Self {
        Self::generate_with(setup, dealer, rng, &|_| None, usize::MAX, &|_, _| {})
    }

    /// As [Self::generate], for dealers that deviate: `secret` may fix the
    /// 2KN coordinates (s, e) of a slot, the mask is drawn at most `tries`
    /// times, and `tweak` may alter the shares of a slot (n rows of
    /// SLOT_COORDS) before they are committed.
    pub(crate) fn generate_with(
        setup: &Setup,
        dealer: Seat,
        rng: &mut Xof,
        secret: &dyn Fn(usize) -> Option<Vec<u32>>,
        tries: usize,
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
            v: vec![],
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
            for c in OFF_MU..SLOT_COORDS {
                let secret = rng.fq();
                share_coord(&mut coef, &mut shares, base + c, secret, rng);
            }
            let x: Vec<u32> = (0..2 * KN).map(|c| coef[(base + c) * w]).collect();
            let mut attempt = 0;
            loop {
                attempt += 1;
                for r in 0..ROWS {
                    let secret = from_i64(rng.cbd(ETA_Y) as i64);
                    share_coord(&mut coef, &mut shares, base + OFF_Y + r, secret, rng);
                }
                let salts: Vec<[u8; 32]> = (0..n).map(|_| rng.bytes()).collect();
                let mut rows: Vec<u32> = (0..n)
                    .flat_map(|j| {
                        shares[j * coords + base..j * coords + base + SLOT_COORDS].to_vec()
                    })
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
                let rx = Projection::derive(setup, dealer, b, &tree.root()).apply(&x);
                let v: Vec<i32> = (0..ROWS)
                    .map(|r| center(add(rx[r], coef[(base + OFF_Y + r) * w])))
                    .collect();
                if v.iter().map(|&a| (a as i64 * a as i64) as u64).sum::<u64>() <= BV2
                    || attempt >= tries
                {
                    out.slot_roots.push(tree.root());
                    out.trees.push(tree);
                    out.salts.push(salts);
                    out.v.push(v);
                    break;
                }
            }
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

    /// The phase-2 post that claims (t, v) for these shares, with both
    /// fingerprint polynomials computed from the shares under the challenge
    /// that (t, v) induces; and the constant term that the claimed (t, v)
    /// requires of `w`. For an honest dealer the two agree.
    pub fn deal_with(
        &self,
        setup: &Setup,
        dealer: Seat,
        seed1: &Hash,
        t: Vec<PolyVec>,
        v: Vec<Vec<i32>>,
    ) -> (Deal, Fp) {
        let mut deal = Deal {
            slot_roots: self.slot_roots.clone(),
            t,
            v,
            g: vec![],
            w: vec![],
        };
        let challenge = deal_challenge(setup, seed1, dealer, &deal);
        let (wg, ww, w0) = deal_weights(setup, dealer, &challenge, &deal);
        deal.g = self.combine(setup, &wg);
        deal.w = self.combine(setup, &ww);
        (deal, w0)
    }

    pub fn deal(&self, setup: &Setup, dealer: Seat, seed1: &Hash) -> Deal {
        self.deal_with(setup, dealer, seed1, self.public_t(setup), self.v.clone())
            .0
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
    pub(crate) shares: BTreeMap<usize, KeyShare>,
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
            shares: BTreeMap::new(),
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

    /// Phase 5: sum the qualified dealers' shares and commit to the result.
    pub fn share_commit(&mut self, public: &Public) -> Option<Post> {
        let setup = self.setup.clone();
        let mut leaves = vec![];
        let mut sums = vec![];
        for b in 0..setup.slots.len() {
            let base = b * SLOT_COORDS;
            let mut s = vec![0u32; KN];
            let mut mu = [0u32; FP];
            for &i in &public.qualified {
                let o = self.opening_from(public, i)?;
                for (acc, x) in s.iter_mut().zip(&o.shares[base + OFF_S..]) {
                    *acc = add(*acc, *x);
                }
                for (acc, x) in mu.iter_mut().zip(&o.shares[base + OFF_MU..]) {
                    *acc = add(*acc, *x);
                }
            }
            leaves.push(share_leaf(&setup, b, self.seat, &s, &mu));
            sums.push(s);
        }
        let tree = share_tree(leaves);
        for (b, s) in sums.into_iter().enumerate() {
            self.shares.insert(
                b,
                KeyShare {
                    s,
                    path: tree.path(b as u32).expect("slot index"),
                },
            );
        }
        Some(self.post(Body::ShareCommit { root: tree.root() }))
    }

    pub fn fingerprint(&mut self, public: &Public) -> Option<Post> {
        if !public.qualified.contains(&self.seat) {
            return None;
        }
        let h = self
            .dealing
            .as_ref()?
            .fingerprints(&self.setup, &public.rho2);
        Some(self.post(Body::Fingerprint { h }))
    }

    pub fn fp_complain(&mut self, board: &Board, public: &Public) -> Option<Post> {
        let mut bad = vec![];
        for &i in &public.qualified {
            let Some(Body::Fingerprint { h }) = board.get(Phase::Fingerprint, i) else {
                continue;
            };
            let Some(o) = self.opening_from(public, i) else {
                continue;
            };
            if fingerprint_well_formed(&self.setup, h)
                && (0..h.len()).any(|b| {
                    fp_poly_eval(&h[b], point(&self.setup, self.seat))
                        != opening_fingerprint(&public.rho2[b], o, b)
                })
            {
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

    /// Drop everything but the key shares.
    pub fn finish(mut self) -> ShareBook {
        let unused = self.pending.values_mut().flatten();
        unused
            .chain(self.inbox.values_mut())
            .for_each(|o| o.shares.zeroize());
        ShareBook {
            setup: self.setup.clone(),
            seat: self.seat,
            shares: std::mem::take(&mut self.shares),
        }
    }
}

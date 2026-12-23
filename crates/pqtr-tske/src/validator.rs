//! One validator's side of key generation. A `Validator` holds its own
//! dealing and the shares addressed to it, and reads everything else from
//! the board. It signs nothing: its posts are authenticated by the
//! statement its consensus node signs for the round (`dkg::seal`).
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
//!
//! What a seat holds, and when it lets go of it. A corruption of the seat
//! yields exactly this, beside the signing key of its consensus node
//! ([Validator::holdings]).
//!
//! - As dealer, from phase 1 until its phase-6 post: its dealing (every
//!   sharing polynomial, hence its contribution and every receiver's
//!   shares). The seed of the dealing is erased in phase 1, once the dealing
//!   exists. The phase-6 post is the first message that shows the dealer's
//!   t, and [Dealing::into_fingerprint] consumes the dealing to make it: an
//!   honest dealer has destroyed everything that could explain its t before
//!   anyone sees it. A dealer that is not in the closed dealer set drops its
//!   dealing in phase 5.
//! - As receiver, from phase 2 to the verdict on phase 8: each dealer's
//!   opening (its shares of s, e, y, mu, z with salts and paths), and from
//!   phase 5 a copy of the shares of s and mu, the tree of its share
//!   commitment, and the key of that tree's salts.
//! - At the verdict on phase 8 ([Validator::settle]): it computes its share
//!   of each slot key under the signs in force, with the path and the salt
//!   that open its commitment to it, and erases every opening, the copies,
//!   the tree and the salt key. Nothing else gives a seat key shares.
use crate::dkg::{
    Board, Body, Deal, Opening, Phase, Post, Projection, Public, Signs, TieOpening, centered,
    commit_root, deal_challenge, deal_leaf, deal_weights, opening_committed, opening_shape_ok,
    proj_coeffs, projection_weights, share_leaf, share_leaf_index, share_salt, share_tree,
    tie_commitment, tie_leaf,
};
use crate::field::{Fp, Xof, add, from_i64, reduce};
use crate::params::{CANDIDATES, ETA, ETA_Y, FP, N, OFF_S, ROWS, Seat, Setup};
use crate::ring::{PolyVec, mat_vec, ntt, vec_add};
use pqtr_core::Hash;
use pqtr_core::merkle::{Path, Tree};
use std::collections::BTreeMap;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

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
    /// Per pass, the salt of the leaf of the phase-5 commitment to what the
    /// dealer will post in that pass.
    pub(crate) tie_salts: Vec<[u8; 32]>,
}

impl Dealing {
    /// Overwrite everything the dealing holds that is not on the board.
    /// The trees are dropped as they are: their leaves are hashes of the
    /// receivers' rows under salts, and the salts are overwritten here.
    pub(crate) fn wipe(&mut self) {
        #[cfg(test)]
        crate::dkg::WIPES.with(|c| c.set(c.get() + 1));
        self.coef.as_mut_slice().zeroize();
        self.shares.as_mut_slice().zeroize();
        self.salts.iter_mut().flatten().for_each(|s| s.zeroize());
        self.tie_salts.iter_mut().for_each(|s| s.zeroize());
        self.trees.clear();
    }

    /// Every sharing coefficient, share and salt reads zero, and no tree is
    /// left.
    #[cfg(test)]
    pub(crate) fn is_wiped(&self) -> bool {
        self.coef.iter().chain(&self.shares).all(|&x| x == 0)
            && self
                .salts
                .iter()
                .flatten()
                .chain(&self.tie_salts)
                .all(|s| *s == [0; 32])
            && self.trees.is_empty()
    }
}

impl Drop for Dealing {
    fn drop(&mut self) {
        self.wipe();
        // And whatever capacity the vectors have beyond their length.
        self.coef.zeroize();
        self.shares.zeroize();
    }
}

#[cfg(feature = "conformance")]
impl Dealing {
    /// The sharing polynomials, for the tests of pqtr-conformance: `coords`
    /// rows of d+1 coefficients, column 0 the secret.
    #[doc(hidden)]
    pub fn conformance_coef(&self) -> &[u32] {
        &self.coef
    }
}

impl Dealing {
    /// Sample a contribution and a projection mask per slot and share every
    /// coordinate at degree d.
    pub fn generate(setup: &Setup, dealer: Seat, rng: &mut Xof) -> Self {
        Self::generate_with(setup, dealer, rng, &|_| None, &|_, _| None, &|_, _| {})
    }

    /// As [Self::generate], for dealers that deviate: `secret` may fix the
    /// 2KN coordinates (s, e) of a slot, `mask` the ROWS mask coordinates of
    /// a slot and pass,
    /// and `tweak` may alter the shares of a slot (n rows of slot coordinates)
    /// before they are committed.
    pub(crate) fn generate_with(
        setup: &Setup,
        dealer: Seat,
        rng: &mut Xof,
        secret: &dyn Fn(usize) -> Option<Vec<u32>>,
        mask: &dyn Fn(usize, usize) -> Option<Vec<u32>>,
        tweak: &dyn Fn(usize, &mut [u32]),
    ) -> Self {
        let (n, w, slots, coords) = (setup.n, setup.d + 1, setup.slots.len(), setup.coords());
        // Every buffer below holds sharing coefficients or shares, and is
        // wiped when it is dropped.
        let mut coef = Zeroizing::new(vec![0u32; coords * w]);
        let mut shares = Zeroizing::new(vec![0u32; n * coords]);
        let mut buf = Zeroizing::new(vec![0u32; setup.domain.size]);
        let mut out = Self {
            coef: vec![],
            shares: vec![],
            salts: vec![],
            trees: vec![],
            slot_roots: vec![],
            tie_salts: vec![],
        };
        let mut share_coord =
            |coef: &mut [u32], shares: &mut [u32], c: usize, secret: u32, rng: &mut Xof| {
                let row = &mut coef[c * w..(c + 1) * w];
                row[0] = secret;
                row[1..].copy_from_slice(&Zeroizing::new(rng.fq_vec(w - 1)));
                setup.domain.eval_all(row, &mut buf);
                for j in 0..n {
                    shares[j * coords + c] = buf[j];
                }
            };
        let (kn, off_y0, off_mu, slot_base) = (
            setup.kn(),
            setup.off_y0(),
            setup.off_mu(),
            setup.slot_base(),
        );
        for b in 0..slots {
            let base = b * setup.slot_coords();
            let chosen = secret(b).map(Zeroizing::new);
            for c in 0..2 * kn {
                let honest = from_i64(rng.cbd(ETA) as i64);
                let value = chosen.as_ref().map_or(honest, |x| x[c]);
                share_coord(&mut coef, &mut shares, base + c, value, rng);
            }
            let chosen = mask(b, 0).map(Zeroizing::new);
            for r in 0..ROWS {
                let honest = from_i64(rng.cbd(ETA_Y) as i64);
                let value = chosen.as_ref().map_or(honest, |y| y[r]);
                share_coord(&mut coef, &mut shares, base + off_y0 + r, value, rng);
            }
            for c in off_mu..slot_base {
                let secret = rng.fq();
                share_coord(&mut coef, &mut shares, base + c, secret, rng);
            }
            // One more projection mask per further pass.
            for pass in 1..setup.masks {
                let chosen = mask(b, pass).map(Zeroizing::new);
                for r in 0..ROWS {
                    let honest = from_i64(rng.cbd(ETA_Y) as i64);
                    let value = chosen.as_ref().map_or(honest, |y| y[r]);
                    share_coord(
                        &mut coef,
                        &mut shares,
                        base + setup.off_y(pass) + r,
                        value,
                        rng,
                    );
                }
            }
            let salts: Vec<[u8; 32]> = (0..n).map(|_| rng.bytes()).collect();
            let mut rows = Zeroizing::new(Vec::with_capacity(n * setup.slot_coords()));
            for j in 0..n {
                rows.extend_from_slice(&shares[j * coords + base..][..setup.slot_coords()]);
            }
            tweak(b, &mut rows);
            for j in 0..n {
                shares[j * coords + base..j * coords + base + setup.slot_coords()]
                    .copy_from_slice(&rows[j * setup.slot_coords()..(j + 1) * setup.slot_coords()]);
            }
            let leaves = (0..n)
                .map(|j| {
                    let row = &shares[j * coords + base..j * coords + base + setup.slot_coords()];
                    deal_leaf(setup, dealer, b, j as Seat, row, &salts[j])
                })
                .collect();
            let tree = Tree::new(leaves).expect("n >= 4");
            out.slot_roots.push(tree.root());
            out.trees.push(tree);
            out.salts.push(salts);
        }
        out.coef = std::mem::take(&mut *coef);
        out.shares = std::mem::take(&mut *shares);
        // Drawn last: everything above is what the stream gave before the
        // commitment of phase 5 existed.
        out.tie_salts = (0..setup.masks).map(|_| rng.bytes()).collect();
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
            (0..setup.k())
                .map(|k| {
                    std::array::from_fn(|i| {
                        self.coef[(b * setup.slot_coords() + off + k * N + i) * w]
                    })
                })
                .collect()
        };
        (at(OFF_S), at(setup.off_e()))
    }

    /// The polynomial whose coefficient l is the functional `weights` applied
    /// to coefficient l of every coordinate's sharing polynomial.
    pub fn combine(&self, setup: &Setup, weights: &[u32]) -> Vec<Fp> {
        let (w, coords) = (setup.d + 1, setup.coords());
        assert!(coords < 1 << 24, "the sums below stay under 2^64");
        // FP rows of d+1 sums of products of reduced values, each under
        // 2^40: reduced once at the end. They are functionals of the
        // sharing polynomials, wiped like them.
        let mut acc = Zeroizing::new(vec![0u64; FP * w]);
        for c in 0..coords {
            let row = &self.coef[c * w..(c + 1) * w];
            for a in 0..FP {
                let wt = weights[a * coords + c] as u64;
                for (sum, &x) in acc[a * w..(a + 1) * w].iter_mut().zip(row) {
                    *sum += wt * x as u64;
                }
            }
        }
        (0..w)
            .map(|l| std::array::from_fn(|a| reduce(acc[a * w + l])))
            .collect()
    }

    /// Per slot, A s + e in the transform domain.
    pub fn public_t(&self, setup: &Setup) -> Vec<PolyVec> {
        (0..setup.slots.len())
            .map(|b| {
                let (mut s, mut e) = self.secret(setup, b);
                s.iter_mut().for_each(ntt);
                e.iter_mut().for_each(ntt);
                let t = vec_add(&mat_vec(&setup.matrices[b], &s), &e);
                s.zeroize();
                e.zeroize();
                t
            })
            .collect()
    }

    /// The phase-2 post: the roots and the degree-test polynomial under the
    /// challenge they induce. Nothing in it depends on the contribution.
    pub fn deal(&self, setup: &Setup, dealer: Seat, seed1: &Hash) -> Deal {
        let mut deal = Deal {
            slot_roots: self.slot_roots.clone(),
            g: vec![],
        };
        let challenge = deal_challenge(setup, seed1, dealer, &deal);
        deal.g = self.combine(setup, &deal_weights(setup, &challenge));
        deal
    }

    /// Per slot, the centered projection R (s, e) + y of the contribution,
    /// with the matrices and the mask of `pass`.
    pub fn projection(&self, setup: &Setup, projs: &[Projection], pass: usize) -> Vec<Vec<i32>> {
        let (w, dim) = (setup.d + 1, 2 * setup.kn());
        projs
            .iter()
            .enumerate()
            .map(|(b, proj)| {
                let base = b * setup.slot_coords();
                let x: Zeroizing<Vec<u32>> =
                    Zeroizing::new((0..dim).map(|c| self.coef[(base + c) * w]).collect());
                let mut rx = proj.apply(&x);
                let v: Vec<u32> = (0..ROWS)
                    .map(|r| add(rx[r], self.coef[(base + setup.off_y(pass) + r) * w]))
                    .collect();
                // R (s, e) without the mask.
                rx.zeroize();
                centered(&v)
            })
            .collect()
    }

    /// The two polynomials that tie this dealing's t and its projection of
    /// the pass in progress to its shares, under the functionals every
    /// dealer answers.
    pub fn ties(&self, setup: &Setup, public: &Public) -> (Vec<Fp>, Vec<Fp>) {
        (
            self.combine(setup, &public.ww),
            self.combine(setup, &public.pw),
        )
    }

    /// The matrices of `pass`: every pass has its own, from the one seed.
    fn projections(setup: &Setup, seed_signs: &Hash, pass: usize) -> Vec<Projection> {
        (0..setup.slots.len())
            .map(|b| Projection::derive(setup, seed_signs, b, pass))
            .collect()
    }

    /// The leaves of the phase-5 commitment, one per pass: the first over
    /// t and the first projection, the others over their pass's projection.
    pub(crate) fn tie_leaves(&self, setup: &Setup, dealer: Seat, seed_signs: &Hash) -> Vec<Hash> {
        let t = self.public_t(setup);
        (0..setup.masks)
            .map(|pass| {
                let v = self.projection(setup, &Self::projections(setup, seed_signs, pass), pass);
                let t: &[PolyVec] = if pass == 0 { &t } else { &[] };
                tie_leaf(setup, dealer, pass, &self.tie_salts[pass], t, &v)
            })
            .collect()
    }

    /// The phase-5 commitment to this dealing's t and projections.
    pub fn tie(&self, setup: &Setup, dealer: Seat, seed_signs: &Hash) -> Hash {
        tie_commitment(setup, dealer, &self.tie_leaves(setup, dealer, seed_signs))
    }

    /// The hint of a later pass: the projection under that pass's matrices
    /// and mask, tied to the shares under that pass's functional.
    pub(crate) fn hint_body(
        &self,
        setup: &Setup,
        public: &Public,
        pass: usize,
        leaves: &[Hash],
    ) -> Body {
        let projs = Self::projections(setup, &public.seed_signs, pass);
        let v = self.projection(setup, &projs, pass);
        let cv = proj_coeffs(setup, &public.seed2, pass);
        let w = self.combine(setup, &projection_weights(setup, &projs, &cv, pass));
        let open = TieOpening {
            salt: self.tie_salts[pass],
            leaves: leaves.to_vec(),
        };
        let pass = pass as u8;
        Body::Hint { pass, v, w, open }
    }

    /// The phase-6 post of these shares.
    pub(crate) fn fingerprint_body(&self, setup: &Setup, public: &Public, leaves: &[Hash]) -> Body {
        let t = self.public_t(setup);
        let h = self.fingerprints(setup, &public.rho2);
        let v = self.projection(setup, &public.projs, 0);
        let (wt, w) = self.ties(setup, public);
        let open = TieOpening {
            salt: self.tie_salts[0],
            leaves: leaves.to_vec(),
        };
        Body::Fingerprint {
            t,
            wt,
            h,
            v,
            w,
            open,
        }
    }

    /// The phase-6 post, which is the first message to show this dealer's
    /// t, and the hints of the later passes, which the dealer keeps and
    /// posts only if their pass runs. It takes the dealing: when the posts
    /// exist the dealing does not, and dropping it has wiped the sharing
    /// polynomials and the shares.
    pub fn into_fingerprint(
        self,
        setup: &Setup,
        dealer: Seat,
        public: &Public,
    ) -> (Body, Vec<Body>) {
        let leaves = self.tie_leaves(setup, dealer, &public.seed_signs);
        let spare = (1..setup.masks)
            .map(|pass| self.hint_body(setup, public, pass, &leaves))
            .collect();
        (self.fingerprint_body(setup, public, &leaves), spare)
    }

    /// Phase 6: per slot, <rho, S(Y)> + M(Y).
    pub fn fingerprints(&self, setup: &Setup, rho2: &[Vec<u32>]) -> Vec<Vec<Fp>> {
        let (w, kn, off_mu) = (setup.d + 1, setup.kn(), setup.off_mu());
        (0..setup.slots.len())
            .map(|b| {
                let base = b * setup.slot_coords();
                // As in [Self::combine]: kn products and one mask per sum.
                let mut acc = Zeroizing::new(vec![0u64; FP * w]);
                for i in 0..kn {
                    let row = &self.coef[(base + OFF_S + i) * w..][..w];
                    for a in 0..FP {
                        let wt = rho2[b][a * kn + i] as u64;
                        for (sum, &x) in acc[a * w..(a + 1) * w].iter_mut().zip(row) {
                            *sum += wt * x as u64;
                        }
                    }
                }
                for a in 0..FP {
                    let row = &self.coef[(base + off_mu + a) * w..][..w];
                    for (sum, &x) in acc[a * w..(a + 1) * w].iter_mut().zip(row) {
                        *sum += x as u64;
                    }
                }
                (0..w)
                    .map(|l| std::array::from_fn(|a| reduce(acc[a * w + l])))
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
    /// The salt of the leaf the path opens.
    pub salt: [u8; 32],
}

impl Drop for KeyShare {
    fn drop(&mut self) {
        self.s.zeroize();
        self.salt.zeroize();
    }
}

/// A seat that is dropped in the middle of a generation holds nothing
/// afterwards, as one that reached the verdict.
impl Drop for Validator {
    fn drop(&mut self) {
        self.erase();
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

/// Why a seat did not keep a private opening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpeningRefused {
    /// The seat is not in a generation any more.
    NotGenerating,
    /// Not from the dealer it names on that dealer's own channel, not for
    /// this seat, or from a seat that does not deal.
    Channel,
    /// Not the lengths the setup gives an opening, a share that is not
    /// reduced, or a path longer than the tree is deep.
    Shape,
    /// The dealer's allowance is used up.
    Full,
    /// The seat holds this very opening.
    Repeated,
}

/// Where a seat is in a generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Phases 1 to 8.
    Generating,
    /// The verdict on phase 8 named the signs: it holds its key shares and
    /// nothing else of the generation.
    Erased,
    /// The generation ended without a pool: it holds nothing.
    Abandoned,
}

/// What a seat holds of a generation at this moment: the answer to what a
/// corruption of it would yield, beside the signing key of its consensus
/// node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Holdings {
    /// The seed its dealing is derived from.
    pub seed: bool,
    /// Its dealing: every sharing polynomial and every receiver's shares.
    pub dealing: bool,
    /// Openings received from dealers, judged or not.
    pub openings: usize,
    /// Per slot and dealer, copies of the shares of s and mu.
    pub rows: usize,
    /// The tree of its share commitment, with every candidate's leaf.
    pub tree: bool,
    /// The key of the salts of that tree's leaves.
    pub salt_key: bool,
    /// As dealer, its hints of the later passes, made before the dealing
    /// was destroyed.
    pub spare_hints: usize,
    /// Its shares of slot keys.
    pub key_shares: usize,
}

pub struct Validator {
    pub setup: Arc<Setup>,
    pub seat: Seat,
    seed: [u8; 32],
    pub(crate) salt_key: [u8; 32],
    stage: Stage,
    kept: BTreeMap<usize, KeyShare>,
    spare: Vec<Body>,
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
    pub fn new(setup: Arc<Setup>, seat: Seat, seed: [u8; 32]) -> Self {
        let salt_key = pqtr_core::keccak(&[b"pqtr/tske/v1/share-salt-key", &seed, &setup.id]);
        Self {
            setup,
            seat,
            seed,
            salt_key,
            stage: Stage::Generating,
            kept: BTreeMap::new(),
            spare: vec![],
            dealing: None,
            pending: BTreeMap::new(),
            inbox: BTreeMap::new(),
            rows: vec![],
            tree: None,
        }
    }

    /// A post of this seat. What authenticates it is the seat's statement
    /// of the round, which its consensus node signs (`dkg::seal`).
    pub(crate) fn post(&self, body: Body) -> Post {
        Post {
            from: self.seat,
            body,
        }
    }

    pub fn stage(&self) -> Stage {
        self.stage
    }

    pub fn holdings(&self) -> Holdings {
        // Whether a key is still there, without stopping at its first byte.
        let held = |key: &[u8; 32]| key.iter().fold(0, |acc, b| acc | b) != 0;
        Holdings {
            seed: held(&self.seed),
            dealing: self.dealing.is_some(),
            openings: self.pending.values().map(Vec::len).sum::<usize>() + self.inbox.len(),
            rows: self.rows.iter().map(Vec::len).sum(),
            tree: self.tree.is_some(),
            salt_key: held(&self.salt_key),
            spare_hints: self.spare.len(),
            key_shares: self.kept.len(),
        }
    }

    fn generating(&self) -> bool {
        self.stage == Stage::Generating
    }

    pub fn commit(&mut self) -> Option<Post> {
        if !self.generating() {
            return None;
        }
        if !self.setup.is_dealer(self.seat) {
            // A seat that does not deal has no use for the seed.
            self.seed.zeroize();
            return None;
        }
        if self.dealing.is_none() {
            let mut rng = Xof::secret(&[b"pqtr/tske/v1/dealer-rng", &self.seed, &self.setup.id]);
            self.dealing = Some(Dealing::generate(&self.setup, self.seat, &mut rng));
            drop(rng);
            // The dealing is all that the seed was for.
            self.seed.zeroize();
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
    /// as its sender, and an opening in another dealer's name is refused.
    /// So is one that has not the size and shape the setup gives every
    /// opening: what a seat holds for a dealer is at most
    /// [INBOX_PER_DEALER] openings of that one size, whatever it is sent.
    /// Whether the opening is the dealer's is not judged here: the roots it
    /// must match are in the dealer's phase-2 post, which may arrive later.
    pub fn receive(&mut self, from: Seat, o: Opening) -> Result<(), OpeningRefused> {
        if !self.generating() {
            return Err(OpeningRefused::NotGenerating);
        }
        if o.dealer != from || o.to != self.seat || !self.setup.is_dealer(from) {
            return Err(OpeningRefused::Channel);
        }
        if !opening_shape_ok(&self.setup, &o) || !o.bounded(&self.setup) {
            return Err(OpeningRefused::Shape);
        }
        let held = self.pending.entry(from).or_default();
        if held.len() >= INBOX_PER_DEALER {
            return Err(OpeningRefused::Full);
        }
        if held.contains(&o) {
            return Err(OpeningRefused::Repeated);
        }
        held.push(o);
        Ok(())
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
                    if !dp.degree_ok(&self.setup, o) {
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
        let (kn, off_mu) = (self.setup.kn(), self.setup.off_mu());
        let base = b * self.setup.slot_coords();
        public
            .qualified
            .iter()
            .map(|&i| {
                let o = self.opening_from(public, i)?;
                let mut row = o.shares[base + OFF_S..base + OFF_S + kn].to_vec();
                row.extend(&o.shares[base + off_mu..base + off_mu + FP]);
                Some((i, row))
            })
            .collect()
    }

    /// Phase 5: under every sign candidate of every slot, sum the qualified
    /// dealers' shares and commit to the result. Which candidate a slot
    /// uses is known only after phase 8.
    pub fn share_commit(&mut self, public: &Public) -> Option<Post> {
        if !self.generating() {
            return None;
        }
        if !public.qualified.contains(&self.seat) {
            // Not in the closed dealer set: the dealing has no further use.
            self.dealing = None;
        }
        let setup = self.setup.clone();
        let all: Option<Vec<_>> = (0..setup.slots.len())
            .map(|b| self.slot_rows(public, b))
            .collect();
        self.rows = all?;
        let mut leaves = Vec::with_capacity(setup.slots.len() * CANDIDATES);
        // The sums below are this seat's key shares under every candidate;
        // only the one in force is ever kept, and that is computed again at
        // the verdict.
        let kn = setup.kn();
        for (b, rows) in self.rows.iter().enumerate() {
            let mut total = Zeroizing::new(vec![0u64; kn + FP]);
            for (_, row) in rows {
                for (acc, x) in total.iter_mut().zip(row) {
                    *acc += *x as u64;
                }
            }
            for cand in 0..CANDIDATES {
                let signs = Signs::derive(&setup, &public.seed_signs, b, cand);
                let mut minus = Zeroizing::new(vec![0u64; kn + FP]);
                for (i, row) in rows {
                    if signs.negative(*i) {
                        for (acc, x) in minus.iter_mut().zip(row) {
                            *acc += *x as u64;
                        }
                    }
                }
                let sum: Zeroizing<Vec<u32>> = Zeroizing::new(
                    total
                        .iter()
                        .zip(minus.iter())
                        .map(|(t, m)| from_i64(*t as i64 - 2 * *m as i64))
                        .collect(),
                );
                let mu: Zeroizing<Fp> = Zeroizing::new(std::array::from_fn(|a| sum[kn + a]));
                let salt = Zeroizing::new(share_salt(&self.salt_key, b, cand));
                leaves.push(share_leaf(
                    &setup,
                    b,
                    cand,
                    self.seat,
                    &sum[..kn],
                    &mu,
                    &salt,
                ));
            }
        }
        let tree = share_tree(leaves);
        let root = tree.root();
        self.tree = Some(tree);
        // A dealer in the closed set fixes here what it will post in phase
        // 6 and in any later pass, under a salt, before their functionals
        // are drawn.
        let tie = self
            .dealing
            .as_ref()
            .map(|d| d.tie(&setup, self.seat, &public.seed_signs));
        Some(self.post(Body::ShareCommit { root, tie }))
    }

    /// Phase 6. The post is computed, the dealing is destroyed, and only
    /// then is the post handed out.
    pub fn fingerprint(&mut self, public: &Public) -> Option<Post> {
        let dealing = self.dealing.take()?;
        if !public.qualified.contains(&self.seat) {
            return None;
        }
        let (body, spare) = dealing.into_fingerprint(&self.setup, self.seat, public);
        self.spare = spare;
        Some(self.post(body))
    }

    /// A later pass, its first phase: the hint made in phase 6, if this
    /// dealer is still in the key.
    pub fn hint(&mut self, public: &Public) -> Option<Post> {
        if !public.active.contains(&self.seat) {
            return None;
        }
        let wanted =
            |b: &&Body| matches!(b, Body::Hint { pass, .. } if *pass as usize == public.pass);
        let body = self.spare.iter().find(wanted)?.clone();
        Some(self.post(body))
    }

    /// A later pass, its second phase: an opening that a hint contradicts.
    pub fn hint_complain(&mut self, public: &Public) -> Option<Post> {
        let mut bad = vec![];
        for (&i, hint) in &public.hints {
            let Some(o) = self.opening_from(public, i) else {
                continue;
            };
            if !public.hint_agrees(&self.setup, hint, o) {
                bad.push(o.clone());
            }
        }
        let pass = public.pass as u8;
        (!bad.is_empty()).then(|| self.post(Body::HintComplain { pass, bad }))
    }

    /// A later pass, its third phase: the openings of dealers whose hint is
    /// rebuilt and of every dealer named so far.
    pub fn hint_reveal(&mut self, public: &Public) -> Option<Post> {
        let openings: Vec<Opening> = public
            .rebuild
            .iter()
            .chain(&public.named)
            .filter_map(|&i| self.opening_from(public, i).cloned())
            .collect();
        let pass = public.pass as u8;
        (!openings.is_empty()).then(|| self.post(Body::HintReveal { pass, openings }))
    }

    /// Phase 6 for a seat that does not follow the erasure rule: the post,
    /// with the dealing kept.
    #[cfg(test)]
    pub(crate) fn fingerprint_keeping(&mut self, public: &Public) -> Option<Post> {
        if !public.qualified.contains(&self.seat) {
            return None;
        }
        let dealing = self.dealing.as_ref()?;
        let leaves = dealing.tie_leaves(&self.setup, self.seat, &public.seed_signs);
        let body = dealing.fingerprint_body(&self.setup, public, &leaves);
        self.spare = (1..self.setup.masks)
            .map(|pass| dealing.hint_body(&self.setup, public, pass, &leaves))
            .collect();
        Some(self.post(body))
    }

    pub fn fp_complain(&mut self, public: &Public) -> Option<Post> {
        let mut bad = vec![];
        for (&i, fp) in &public.fps {
            let Some(o) = self.opening_from(public, i) else {
                continue;
            };
            if !fp.agrees(&self.setup, public, o) {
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

    /// The key share of slot `b` under the signs the verdict settled on.
    fn key_share(&self, public: &Public, b: usize) -> Option<KeyShare> {
        let kn = self.setup.kn();
        let signs = public.signs.get(b)?;
        let mut s = vec![0u32; kn];
        for (i, row) in self.rows.get(b)? {
            for (acc, x) in s.iter_mut().zip(&row[..kn]) {
                *acc = match signs.negative(*i) {
                    true => crate::field::sub(*acc, *x),
                    false => add(*acc, *x),
                };
            }
        }
        let cand = *public.cand.get(b)? as usize;
        let path = self.tree.as_ref()?.path(share_leaf_index(b, cand))?;
        let salt = share_salt(&self.salt_key, b, cand);
        Some(KeyShare { s, path, salt })
    }

    /// Everything a corruption could use to explain this seat's part in the
    /// generation goes: the seed, the dealing, the openings with their
    /// salts, the copies of shares, the tree and the key of its salts.
    fn erase(&mut self) {
        self.seed.zeroize();
        self.salt_key.zeroize();
        self.dealing = None;
        self.spare.clear();
        let unused = self.pending.values_mut().flatten();
        for o in unused.chain(self.inbox.values_mut()) {
            o.shares.zeroize();
            o.salts.iter_mut().for_each(|s| s.zeroize());
        }
        self.pending.clear();
        self.inbox.clear();
        let rows = self.rows.iter_mut().flatten();
        rows.for_each(|(_, row)| row.zeroize());
        self.rows.clear();
        self.tree = None;
    }

    /// The verdict on phase 8 is in and names the signs of every slot:
    /// compute the key shares, then erase everything else.
    pub fn settle(&mut self, public: &Public) {
        if !self.generating() {
            return;
        }
        self.kept = (0..self.setup.slots.len())
            .filter_map(|b| Some((b, self.key_share(public, b)?)))
            .collect();
        self.erase();
        self.stage = Stage::Erased;
    }

    /// The generation ended without a pool: nothing is kept.
    pub fn abandon(&mut self) {
        self.erase();
        self.kept.clear();
        self.stage = Stage::Abandoned;
    }

    /// Hand over the key shares. A seat that never reached [Self::settle]
    /// has none.
    pub fn finish(mut self) -> ShareBook {
        self.erase();
        ShareBook {
            setup: self.setup.clone(),
            seat: self.seat,
            shares: std::mem::take(&mut self.kept),
        }
    }
}

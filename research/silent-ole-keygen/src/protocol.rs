//! The online protocol, generic over the field so that the exhaustive privacy check runs the same
//! code as the ML-KEM instance.
//!
//! Parties: `n = 3f + 1` validators, of which a committee holds the correlations additively.
//! A session produces `keys` keys from one batch of correlations and has four phases.
//!
//! 1. **Products.** Commit to y=x², c=xm, the sum of mu=m² and a Merkle root of mu shares.
//!    Check the sum using c²/y wherever y is nonzero and authenticated mu openings elsewhere.
//! 2. **Signs.** `u = 1 / sqrt(x^2)` is public, `u x` is a shared sign, and a key's secret values
//!    are public linear maps of signs (`Shape`).
//! 3. **Conversion.** All validators deal random double sharings `R` (degree `2f` among the
//!    validators, additive in the committee), extracted through a Vandermonde matrix. Members open
//!    `value - R`. Each validator commits to its shares of the stored and of the public vector and
//!    posts one masked fingerprint of each. The fingerprints must lie on a polynomial of degree
//!    `2f`, and its value at zero must pass the committee's MAC check against the authenticated
//!    signs. Nothing about the public key is visible up to here, and every failure up to here
//!    opens the batch and blames by replay.
//! 4. **Output.** Validators post their shares of the public vector. Each is checked against its
//!    commitment and fingerprint, and any `2f + 1` valid ones give the key. No abort is possible.
//!
//! Release of the stored vector works like phase 4 on the other fingerprint.
use crate::{
    auth::{self, Identities, Kind, SIGNATURE_BITS},
    corr::{CorrAudit, Correlations},
    field::{ExtField, Field, PrimeField, least_non_residue, mask_mul},
    rng::{Hash, Rng, h256},
};
use std::collections::{BTreeMap, BTreeSet};

/// How a key's secret values, stored shares and public value derive from uniform signs. Every map
/// is linear over `F` with no constant term.
pub trait Shape<F: PrimeField>: Sync {
    /// Sign slots per key.
    fn bits(&self) -> usize;
    /// Secret values per key.
    fn vals(&self) -> usize;
    fn vals_from_signs(&self, signs: &[F]) -> Vec<F>;
    /// The vector a validator stores a share of and releases.
    fn stored_from_vals(&self, seed: &Hash, vals: &[F]) -> Vec<F>;
    /// The vector opened as the public key.
    fn public_from_vals(&self, seed: &Hash, vals: &[F]) -> Vec<F>;
}

/// Values that a dealer and one other validator both know: outputs of their pairwise key.
pub trait SharedCoins<F: PrimeField> {
    fn draw(&mut self, dealer: usize, other: usize, round: usize, additive: bool) -> F;
}

/// Pairwise keys modelled as a hash of one master value.
pub struct PrfCoins(pub Hash);
impl<F: PrimeField> SharedCoins<F> for PrfCoins {
    fn draw(&mut self, dealer: usize, other: usize, round: usize, additive: bool) -> F {
        let w = |x: usize| (x as u64).to_le_bytes();
        Rng::new(&[
            b"pairwise",
            &self.0,
            &w(dealer),
            &w(other),
            &w(round),
            &[additive as u8],
        ])
        .field()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProductOpen<F> {
    pub w: Vec<F>,
    pub c: Vec<Vec<F>>,
    pub total: Vec<F>,
    pub root: Hash,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MuProof<F> {
    pub value: Vec<F>,
    pub salt: Hash,
    pub path: Vec<Hash>,
}

fn leaf<F: PrimeField>(slot: usize, value: &[F], salt: &Hash) -> Hash {
    let mut bytes = Vec::new();
    enc_f(&mut bytes, value);
    h256(&[b"mu leaf", &(slot as u64).to_le_bytes(), salt, &bytes])
}

pub(crate) struct MuTree {
    pub(crate) nodes: Vec<Hash>,
    salts: Vec<Hash>,
}
impl MuTree {
    pub(crate) fn new<F: PrimeField>(
        mu: &[Vec<F>],
        slots: usize,
        key: Hash,
        session: Hash,
    ) -> Self {
        let n = slots.next_power_of_two();
        let mut nodes = vec![[0; 32]; 2 * n];
        let mut salts = vec![[0; 32]; slots];
        let mut rng = Rng::new(&[b"mu salts", &key, &session]);
        for (k, salt) in salts.iter_mut().enumerate() {
            rng.bytes(salt);
            let value: Vec<F> = mu.iter().map(|row| row[k]).collect();
            nodes[n + k] = leaf(k, &value, salt);
        }
        for j in (1..n).rev() {
            nodes[j] = h256(&[b"mu node", &nodes[2 * j], &nodes[2 * j + 1]]);
        }
        Self { nodes, salts }
    }
    pub(crate) fn open<F: PrimeField>(&self, mu: &[Vec<F>], slot: usize) -> MuProof<F> {
        let mut j = self.nodes.len() / 2 + slot;
        let mut path = Vec::new();
        while j > 1 {
            path.push(self.nodes[j ^ 1]);
            j /= 2;
        }
        MuProof {
            value: mu.iter().map(|row| row[slot]).collect(),
            salt: self.salts[slot],
            path,
        }
    }
}
impl<F: PrimeField> MuProof<F> {
    fn verifies(&self, mut k: usize, slots: usize, d: usize, root: Hash) -> bool {
        if self.value.len() != d || self.path.len() != slots.next_power_of_two().ilog2() as usize {
            return false;
        }
        // The root is the sender's own: it binds the value, not the value's form.
        if !canonical(&self.value) {
            return false;
        }
        let mut h = leaf(k, &self.value, &self.salt);
        for sibling in &self.path {
            let (l, r) = if k.is_multiple_of(2) {
                (&h, sibling)
            } else {
                (sibling, &h)
            };
            h = h256(&[b"mu node", l, r]);
            k /= 2;
        }
        h == root
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TOpen<F, K> {
    pub public: Vec<Vec<F>>,
    pub blind: Vec<K>,
    pub nonce: Vec<Hash>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Release<F, K> {
    pub stored: Vec<F>,
    pub blind: K,
    pub nonce: Hash,
}

/// A corrupt party's outgoing message, as the honest program computed it. The adversary may
/// change it in place. `Option` messages may be withheld.
pub enum Msg<'a, F, K> {
    /// Product shares, before the commitment to them is posted.
    Products(&'a mut ProductOpen<F>),
    /// The opening, after every honest opening is visible.
    ProductsOpening(&'a mut Option<ProductOpen<F>>),
    /// Ordered by the publicly determined zero slots.
    ZeroOpenings(&'a mut Vec<MuProof<F>>),
    /// One explicit share of one dealing.
    Deal {
        round: usize,
        to: usize,
        share: &'a mut F,
    },
    /// Salt sent privately to the recipient of this dealer's signed batch.
    DealOpening {
        to: usize,
        salt: &'a mut Hash,
    },
    ConvOpen(&'a mut Vec<F>),
    ShareCommit {
        stored: &'a mut Vec<Hash>,
        public: &'a mut Vec<Hash>,
    },
    Fingerprint {
        stored: &'a mut Vec<K>,
        public: &'a mut Vec<K>,
    },
    Sigma(&'a mut K),
    SigmaOpening(&'a mut Option<K>),
    TOpen(&'a mut Option<TOpen<F, K>>),
    Release(&'a mut Option<Release<F, K>>),
    /// Simulator fault after signing but before delivery.
    Signature {
        kind: Kind,
        signature: &'a mut Vec<u8>,
    },
    /// Asked on abort: does the party open its seeds?
    SeedOpening(&'a mut bool),
}

pub trait Adversary<F, K> {
    fn corrupt(&self) -> &BTreeSet<usize>;
    /// `who` is a validator index. `public` is everything broadcast so far.
    fn act(&mut self, who: usize, msg: Msg<'_, F, K>, public: &Public<F, K>);
}

pub struct Honest(BTreeSet<usize>);
impl Honest {
    pub fn new() -> Self {
        Honest(BTreeSet::new())
    }
}
impl Default for Honest {
    fn default() -> Self {
        Self::new()
    }
}
impl<F, K> Adversary<F, K> for Honest {
    fn corrupt(&self) -> &BTreeSet<usize> {
        &self.0
    }
    fn act(&mut self, _: usize, _: Msg<'_, F, K>, _: &Public<F, K>) {}
}

pub struct FnAdversary<G> {
    pub corrupt: BTreeSet<usize>,
    pub act: G,
}
impl<F, K, G: FnMut(usize, Msg<'_, F, K>, &Public<F, K>)> Adversary<F, K> for FnAdversary<G> {
    fn corrupt(&self) -> &BTreeSet<usize> {
        &self.corrupt
    }
    fn act(&mut self, who: usize, msg: Msg<'_, F, K>, public: &Public<F, K>) {
        (self.act)(who, msg, public)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    Products,
    Deal,
    Conversion,
    Fingerprint,
    Mac,
    Output,
    Release,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Blame {
    Validator(usize),
    SeedSource,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Abort {
    pub stage: Stage,
    pub blamed: BTreeSet<Blame>,
    /// Whether any share of a public key had been posted. Always false.
    pub public_key_visible: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct KeyOut<F> {
    pub seed: Hash,
    pub public: Vec<F>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Outcome<F> {
    Keys(Vec<KeyOut<F>>),
    Abort(Abort),
    /// Too few slots had nonzero squares. Nobody is at fault; the batch was too small.
    TooFewSlots,
    /// More than `f` validators posted no valid share of the public vector, so it cannot be
    /// interpolated. They are named. This needs more deviating validators than the chain tolerates.
    Stalled(BTreeSet<usize>),
}

/// Everything broadcast, in order. The coalition's view is this plus the shares dealt to it.
#[derive(Clone, Debug)]
pub struct Public<F, K> {
    pub product_commits: Vec<Hash>,
    pub product_opens: Vec<Option<ProductOpen<F>>>,
    pub zero_opens: Vec<Vec<MuProof<F>>>,
    pub deal_commits: Vec<Vec<Hash>>,
    pub conv_opens: Vec<Vec<F>>,
    pub share_commits: Vec<(Vec<Hash>, Vec<Hash>)>,
    pub fingerprints: Vec<(Vec<K>, Vec<K>)>,
    pub sigma_commits: Vec<Hash>,
    pub sigma_opens: Vec<Option<K>>,
    pub t_opens: Vec<Option<TOpen<F, K>>>,
}

#[derive(Clone, Debug, Default)]
pub struct Traffic {
    /// Bits sent (point-to-point and broadcast) per validator, by stage.
    pub sent: BTreeMap<Stage, Vec<u64>>,
    pub signatures: usize,
}
impl Traffic {
    fn add(&mut self, stage: Stage, who: usize, n: usize, bits: u64) {
        self.sent.entry(stage).or_insert_with(|| vec![0; n])[who] += bits;
    }
    pub fn total(&self, who: usize) -> u64 {
        self.sent.values().map(|v| v[who]).sum()
    }
    pub fn stage(&self, stage: Stage, who: usize) -> u64 {
        self.sent.get(&stage).map_or(0, |v| v[who])
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Commitments {
    /// SHA3-256 of the value and a fresh 256-bit nonce.
    Hash,
    /// An ideal commitment: the posted handle carries no information, and an opening is valid
    /// when it equals what was committed. Used by the exhaustive privacy check, where a hash with
    /// an enumerable nonce would not hide.
    Ideal,
}

pub struct Setup<'a, F: PrimeField, K: ExtField<F>, S: Shape<F>> {
    pub n: usize,
    /// Validator index of each committee member, in the correlation source's member order.
    pub committee: Vec<usize>,
    pub keys: usize,
    pub shape: &'a S,
    pub corr: &'a dyn Correlations<F, K>,
    pub session: Hash,
    pub commitments: Commitments,
}

impl<F: PrimeField, K: ExtField<F>, S: Shape<F>> Setup<'_, F, K, S> {
    pub fn f(&self) -> usize {
        (self.n - 1) / 3
    }
    /// Values converted per key: the secret values and the limbs of two blinds.
    pub fn converted(&self) -> usize {
        self.shape.vals() + 2 * K::DEG
    }
    /// Trailing slots whose squares are never opened; their `x` values are the blinds.
    pub fn blind_slots(&self) -> usize {
        self.keys * 2 * K::DEG
    }
    pub fn key_seed(&self, key: usize) -> Hash {
        h256(&[b"key seed", &self.session, &(key as u64).to_le_bytes()])
    }
}

pub struct Session<F: PrimeField, K: ExtField<F>> {
    pub outcome: Outcome<F>,
    pub traffic: Traffic,
    pub public: Public<F, K>,
    /// Explicit shares each validator received: `(dealer, round, share)`.
    pub dealt_to: Vec<Vec<(usize, usize, F)>>,
    /// Private openings attached to explicit shares, by recipient.
    dealt_salts: Vec<Vec<(usize, Hash)>>,
    /// Validators whose output share failed its check. They are slashed; nothing aborts.
    pub bad_output_shares: BTreeSet<usize>,
    /// The shared signs of each key, reconstructed from all members' state. For tests only: no
    /// party can compute this.
    pub debug_signs: Vec<Vec<F>>,
    n: usize,
    f: usize,
    stored: Vec<Vec<Vec<F>>>,
    stored_blind: Vec<Vec<K>>,
    stored_nonce: Vec<Vec<Hash>>,
    stored_challenge: Vec<Vec<K>>,
    commitments: Commitments,
    signing: Option<std::sync::Arc<Identities>>,
    context: Hash,
}

fn enc_f<F: PrimeField>(out: &mut Vec<u8>, v: &[F]) {
    for x in v {
        out.extend_from_slice(&x.to_u32().to_le_bytes());
    }
}
fn enc_k<F: PrimeField, K: ExtField<F>>(out: &mut Vec<u8>, v: &[K]) {
    for x in v {
        enc_f(out, &x.limbs());
    }
}
/// Every value is a reduced field element. Checked on each vector another party sent, before any
/// arithmetic on it: the field operations are defined on reduced values only.
fn canonical<T: Field>(v: &[T]) -> bool {
    v.iter().all(|x| x.is_canonical())
}
fn hash_products<F: PrimeField>(m: &ProductOpen<F>) -> Hash {
    let mut b = Vec::new();
    enc_f(&mut b, &m.w);
    for v in &m.c {
        enc_f(&mut b, v);
    }
    enc_f(&mut b, &m.total);
    h256(&[b"products", &b, &m.root])
}
pub(crate) fn hash_share<F: PrimeField, K: ExtField<F>>(
    mode: Commitments,
    tag: &[u8],
    v: &[F],
    blind: K,
    nonce: &Hash,
) -> Hash {
    if mode == Commitments::Ideal {
        return h256(&[b"ideal commitment", tag]);
    }
    let mut b = Vec::new();
    enc_f(&mut b, v);
    enc_k(&mut b, &[blind]);
    h256(&[tag, &b, nonce])
}
fn hash_sigma<F: PrimeField, K: ExtField<F>>(s: K) -> Hash {
    let mut b = Vec::new();
    enc_k(&mut b, &[s]);
    h256(&[b"sigma", &b])
}

/// Coefficients `l_i` with `p(y) = sum_i l_i p(xs[i])` for every polynomial of degree below
/// `xs.len()`.
pub fn lagrange<F: PrimeField>(xs: &[F], y: F) -> Vec<F> {
    (0..xs.len())
        .map(|i| {
            let (mut num, mut den) = (F::ONE, F::ONE);
            for (j, &xj) in xs.iter().enumerate() {
                if j != i {
                    num = num * (y - xj);
                    den = den * (xs[i] - xj);
                }
            }
            num * den.inv()
        })
        .collect()
}

/// `lagrange(xs, y)` for several `y`, sharing the denominators.
pub fn lagrange_rows<F: PrimeField>(xs: &[F], ys: &[F]) -> Vec<Vec<F>> {
    let den: Vec<F> = (0..xs.len())
        .map(|i| {
            xs.iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .fold(F::ONE, |p, (_, &xj)| p * (xs[i] - xj))
                .inv()
        })
        .collect();
    ys.iter()
        .map(|&y| {
            // Prefix and suffix products of (y - x_j).
            let mut row = vec![F::ONE; xs.len()];
            let mut p = F::ONE;
            for (r, &x) in row.iter_mut().zip(xs) {
                *r = p;
                p = p * (y - x);
            }
            p = F::ONE;
            for j in (0..xs.len()).rev() {
                row[j] = row[j] * p * den[j];
                p = p * (y - xs[j]);
            }
            row
        })
        .collect()
}

fn dot_fk<F: PrimeField, K: ExtField<F>>(c: &[K], v: &[F]) -> K {
    c.iter().zip(v).fold(K::ZERO, |s, (&c, &v)| s + c.scale(v))
}

/// Apply an `F`-linear map to a vector over `K`, limb by limb.
fn lift<F: PrimeField, K: ExtField<F>>(v: &[K], map: impl Fn(&[F]) -> Vec<F>) -> Vec<K> {
    let limbs: Vec<Vec<F>> = v.iter().map(|k| k.limbs()).collect();
    let outs: Vec<Vec<F>> = (0..K::DEG)
        .map(|l| map(&limbs.iter().map(|x| x[l]).collect::<Vec<F>>()))
        .collect();
    (0..outs[0].len())
        .map(|r| K::from_limbs(&outs.iter().map(|o| o[r]).collect::<Vec<F>>()))
        .collect()
}

/// The value at zero of the polynomial of degree at most `deg` through `(points[j], ys[j])`, if
/// all points lie on one.
fn degree_check<F: PrimeField, K: ExtField<F>>(points: &[F], ys: &[K], deg: usize) -> Option<K> {
    let base = &points[..deg + 1];
    for (j, &p) in points.iter().enumerate().skip(deg + 1) {
        let l = lagrange(base, p);
        if l.iter().zip(ys).fold(K::ZERO, |s, (&l, &y)| s + y.scale(l)) != ys[j] {
            return None;
        }
    }
    let l = lagrange(base, F::ZERO);
    Some(l.iter().zip(ys).fold(K::ZERO, |s, (&l, &y)| s + y.scale(l)))
}

/// Check the aggregate after authentication. Proofs are in increasing zero-slot order.
pub fn check_products<F: PrimeField>(
    opened: &[&ProductOpen<F>],
    y: &[F],
    proofs: &[Vec<MuProof<F>>],
    d: usize,
) -> bool {
    let nu = least_non_residue::<F>();
    let mut balance = vec![F::ZERO; d];
    for m in opened {
        for (v, &x) in balance.iter_mut().zip(&m.total) {
            *v = *v - x;
        }
    }
    let mut z = 0;
    for (k, &square) in y.iter().enumerate() {
        let c: Vec<F> = (0..d)
            .map(|l| opened.iter().fold(F::ZERO, |v, m| v + m.c[l][k]))
            .collect();
        if square == F::ZERO {
            if c.iter().any(|&v| v != F::ZERO) {
                return false;
            }
            for member in proofs {
                for (v, &x) in balance.iter_mut().zip(&member[z].value) {
                    *v = *v + x;
                }
            }
            z += 1;
        } else {
            let inv = square.inv();
            for (v, x) in balance.iter_mut().zip(mask_mul(&c, &c, nu)) {
                *v = *v + x * inv;
            }
        }
    }
    balance.iter().all(|&v| v == F::ZERO)
}

struct Deviations(BTreeSet<usize>);
impl Deviations {
    /// Record that `who` sent something other than its program's output on its actual inputs.
    /// This is what a replay of the opened batch finds; it is only read on abort.
    fn note(&mut self, who: usize, deviated: bool) {
        if deviated {
            self.0.insert(who);
        }
    }
}

/// Sign after the sender has chosen the message. The destination checks the
/// signature before consuming the batch. Private deals stay point-to-point.
#[allow(clippy::too_many_arguments)]
fn authenticate<F: PrimeField, K: ExtField<F>>(
    signing: Option<&Identities>,
    context: &Hash,
    author: usize,
    index: usize,
    kind: Kind,
    stage: Stage,
    body: &[u8],
    adv: &mut dyn Adversary<F, K>,
    public: &Public<F, K>,
    traffic: &mut Traffic,
) -> bool {
    let Some(ids) = signing else { return true };
    let hash = auth::digest(context, kind, author, index, body);
    let mut sig = ids.sign(author, &hash);
    if adv.corrupt().contains(&author) {
        adv.act(
            author,
            Msg::Signature {
                kind,
                signature: &mut sig,
            },
            public,
        );
    }
    traffic.add(stage, author, ids.verify.len(), SIGNATURE_BITS);
    traffic.signatures += 1;
    auth::verify(&ids.verify[author], &hash, &sig)
}

pub fn run<F: PrimeField, K: ExtField<F>, S: Shape<F>>(
    setup: &Setup<'_, F, K, S>,
    coins: &mut dyn SharedCoins<F>,
    adv: &mut dyn Adversary<F, K>,
) -> Session<F, K> {
    let (n, f, keys, shape, corr) = (setup.n, setup.f(), setup.keys, setup.shape, setup.corr);
    let deg = 2 * f;
    let members = setup.committee.len();
    assert_eq!(members, corr.members());
    let corrupt = adv.corrupt().clone();
    let d = corr.mask_deg();
    assert!(matches!(d, 1 | 2 | 4) && (d != 4 || F::P % 4 == 1));
    let slots = corr.slots();
    let masked = slots - setup.blind_slots();
    let bits = shape.bits();
    let v0 = shape.vals();
    let conv = setup.converted();
    let points: Vec<F> = (1..=n as u64).map(F::from_u64).collect();
    let fbits = F::BITS;
    let kbits = F::BITS * K::DEG as u64;
    let mut traffic = Traffic::default();
    let mut dev = Deviations(BTreeSet::new());
    let mut public = Public {
        product_commits: Vec::new(),
        product_opens: Vec::new(),
        zero_opens: Vec::new(),
        deal_commits: Vec::new(),
        conv_opens: Vec::new(),
        share_commits: Vec::new(),
        fingerprints: Vec::new(),
        sigma_commits: Vec::new(),
        sigma_opens: Vec::new(),
        t_opens: Vec::new(),
    };
    // Ideal commitments retain the original exhaustive toy functionality.
    let signing =
        (setup.commitments == Commitments::Hash).then(|| std::sync::Arc::new(Identities::new(n)));
    let context = if signing.is_some() {
        let mut c = Vec::new();
        for (i, &v) in setup.committee.iter().enumerate() {
            c.extend_from_slice(&(v as u64).to_le_bytes());
            c.extend_from_slice(&corr.commitment(i));
        }
        h256(&[
            b"session",
            &setup.session,
            &(n as u64).to_le_bytes(),
            &(keys as u64).to_le_bytes(),
            &c,
        ])
    } else {
        setup.session
    };
    let session = |outcome, traffic, public, dealt_to| Session {
        context,
        signing: signing.clone(),
        outcome,
        traffic,
        public,
        dealt_to,
        dealt_salts: Vec::new(),
        bad_output_shares: BTreeSet::new(),
        debug_signs: Vec::new(),
        n,
        f,
        stored: Vec::new(),
        stored_blind: Vec::new(),
        stored_nonce: Vec::new(),
        stored_challenge: Vec::new(),
        commitments: setup.commitments,
    };
    // On abort: who opens its seeds, what the correlation audit says, and who deviated.
    let audit =
        |stage: Stage, dev: &Deviations, adv: &mut dyn Adversary<F, K>, public: &Public<F, K>| {
            let mut blamed: BTreeSet<Blame> = dev.0.iter().map(|&v| Blame::Validator(v)).collect();
            for &v in &corrupt {
                let mut opens = true;
                adv.act(v, Msg::SeedOpening(&mut opens), public);
                if !opens {
                    blamed.insert(Blame::Validator(v));
                }
            }
            match corr.audit() {
                CorrAudit::Consistent => {}
                CorrAudit::Deviators(ids) => blamed.extend(
                    ids.into_iter()
                        .map(|i| Blame::Validator(setup.committee[i])),
                ),
                CorrAudit::BadSource => {
                    blamed.insert(Blame::SeedSource);
                }
            }
            Outcome::Abort(Abort {
                stage,
                blamed,
                public_key_visible: false,
            })
        };
    let direct = |stage: Stage, who: BTreeSet<usize>| {
        Outcome::Abort(Abort {
            stage,
            blamed: who.into_iter().map(Blame::Validator).collect(),
            public_key_visible: false,
        })
    };

    macro_rules! signed {
        ($who:expr,$kind:ident,$stage:ident,$index:expr,$body:expr) => {
            if signing.is_some()
                && !authenticate(
                    signing.as_deref(),
                    &context,
                    $who,
                    $index,
                    Kind::$kind,
                    Stage::$stage,
                    $body,
                    adv,
                    &public,
                    &mut traffic,
                )
            {
                return session(
                    direct(Stage::$stage, [$who].into()),
                    traffic,
                    public,
                    Vec::new(),
                );
            }
        };
    }

    // ---- 1. Products -------------------------------------------------------------------------
    let trees: Vec<_> = (0..members)
        .map(|i| MuTree::new(&corr.member(i).mu, masked, corr.salt_key(i), setup.session))
        .collect();
    let honest_products: Vec<ProductOpen<F>> = (0..members)
        .map(|i| {
            let c = corr.member(i);
            ProductOpen {
                w: c.w[..masked].to_vec(),
                c: c.c.iter().map(|v| v[..masked].to_vec()).collect(),
                total: c
                    .mu
                    .iter()
                    .map(|v| v[..masked].iter().fold(F::ZERO, |a, &b| a + b))
                    .collect(),
                root: trees[i].nodes[1],
            }
        })
        .collect();
    let mut intended = honest_products.clone();
    for (i, &v) in setup.committee.iter().enumerate() {
        if corrupt.contains(&v) {
            adv.act(v, Msg::Products(&mut intended[i]), &public);
        }
        let digest = hash_products(&intended[i]);
        signed!(v, ProductCommit, Products, 0, &digest);
        public.product_commits.push(digest);
        traffic.add(
            Stage::Products,
            v,
            n,
            512 + (masked * (1 + d) + d) as u64 * fbits,
        );
    }
    public.product_opens = intended.iter().cloned().map(Some).collect();
    for (i, &v) in setup.committee.iter().enumerate() {
        if corrupt.contains(&v) {
            let mut opening = public.product_opens[i].take();
            let snapshot = public.clone();
            adv.act(v, Msg::ProductsOpening(&mut opening), &snapshot);
            public.product_opens[i] = opening;
        }
    }
    for (i, &v) in setup.committee.iter().enumerate() {
        if let Some(open) = &public.product_opens[i] {
            signed!(v, Products, Products, 0, &hash_products(open));
        }
    }
    let unopened: BTreeSet<usize> = (0..members)
        .filter(|&i| {
            public.product_opens[i].as_ref().is_none_or(|m| {
                m.w.len() != masked
                    || m.total.len() != d
                    || m.c.len() != d
                    || m.c.iter().any(|v| v.len() != masked)
                    || hash_products(m) != public.product_commits[i]
                    || !canonical(&m.w)
                    || !canonical(&m.total)
                    || m.c.iter().any(|v| !canonical(v))
            })
        })
        .map(|i| setup.committee[i])
        .collect();
    if !unopened.is_empty() {
        return session(
            direct(Stage::Products, unopened),
            traffic,
            public,
            Vec::new(),
        );
    }
    for (i, &v) in setup.committee.iter().enumerate() {
        dev.note(
            v,
            public.product_opens[i].as_ref() != Some(&honest_products[i]),
        );
    }
    let opened: Vec<&ProductOpen<F>> = public
        .product_opens
        .iter()
        .map(|m| m.as_ref().unwrap())
        .collect();
    let y: Vec<F> = (0..masked)
        .map(|k| opened.iter().fold(F::ZERO, |a, m| a + m.w[k]))
        .collect();
    let (zeros, mut usable): (Vec<_>, Vec<_>) = (0..masked).partition(|&k| y[k] == F::ZERO);
    let mut invalid = BTreeSet::new();
    for (i, &v) in setup.committee.iter().enumerate() {
        let mut proofs: Vec<_> = zeros
            .iter()
            .map(|&k| trees[i].open(&corr.member(i).mu, k))
            .collect();
        if corrupt.contains(&v) {
            adv.act(v, Msg::ZeroOpenings(&mut proofs), &public);
        }
        if !proofs.is_empty() && signing.is_some() {
            let mut body = Vec::new();
            for proof in &proofs {
                enc_f(&mut body, &proof.value);
                body.extend_from_slice(&proof.salt);
                for h in &proof.path {
                    body.extend_from_slice(h);
                }
            }
            signed!(v, Zeros, Products, 0, &body);
        }
        if proofs.len() != zeros.len()
            || proofs
                .iter()
                .zip(&zeros)
                .any(|(p, &k)| !p.verifies(k, masked, d, opened[i].root))
        {
            invalid.insert(v);
        }
        let proof_bits = d as u64 * fbits + 256 * (1 + masked.next_power_of_two().ilog2() as u64);
        traffic.add(Stage::Products, v, n, zeros.len() as u64 * proof_bits);
        public.zero_opens.push(proofs);
    }
    drop(trees);
    if !invalid.is_empty() {
        return session(
            direct(Stage::Products, invalid),
            traffic,
            public,
            Vec::new(),
        );
    }
    if !check_products(&opened, &y, &public.zero_opens, d) {
        let out = audit(Stage::Products, &dev, adv, &public);
        return session(out, traffic, public, Vec::new());
    }
    // Preserve the original nonzero-mask rule, including the toy tape's early exit.
    // These slots still contribute to the aggregate above. For y != 0, c = 0 iff m = 0.
    usable
        .retain(|&k| (0..d).any(|l| opened.iter().fold(F::ZERO, |v, m| v + m.c[l][k]) != F::ZERO));
    if usable.len() < keys * bits {
        return session(Outcome::TooFewSlots, traffic, public, Vec::new());
    }
    usable.truncate(keys * bits);
    // With honest openings `y` is a nonzero square and `u x` is a sign. Shifted openings can pass
    // the aggregate check with a non-residue. Reject it before conversion.
    let roots: Vec<Option<F>> = usable.iter().map(|&k| y[k].canonical_root_inv()).collect();
    if roots.iter().any(|r| r.is_none()) {
        let out = audit(Stage::Products, &dev, adv, &public);
        return session(out, traffic, public, Vec::new());
    }
    let u: Vec<F> = roots.into_iter().map(|r| r.unwrap()).collect();
    let blind_slot =
        |key: usize, which: usize, limb: usize| masked + (key * 2 + which) * K::DEG + limb;

    // ---- 2. Double sharings ------------------------------------------------------------------
    let outputs = n - deg;
    let rounds = (keys * conv).div_ceil(outputs);
    // Shares that are outputs of pairwise keys. `implicit[d][round][j]` for the `2f` validators
    // after the explicit window, `additive[d][round][c]` for every committee member.
    // The dealer computes its own share and those of `f` others, a window that moves with the
    // round; the remaining `2f` shares are pairwise-key outputs and cost no traffic.
    let explicit_of = |d: usize, round: usize| -> Vec<usize> {
        std::iter::once(d)
            .chain((0..f).map(|a| (d + 1 + (round + a) % (n - 1)) % n))
            .collect()
    };
    let mut share = vec![vec![vec![F::ZERO; n]; rounds]; n];
    let mut additive = vec![vec![vec![F::ZERO; members]; rounds]; n];
    let mut dealt_to: Vec<Vec<(usize, usize, F)>> = vec![Vec::new(); n];
    for d in 0..n {
        for round in 0..rounds {
            let explicit = explicit_of(d, round);
            let implicit: Vec<usize> = (0..n).filter(|j| !explicit.contains(j)).collect();
            let mut secret = F::ZERO;
            for (c, &v) in setup.committee.iter().enumerate() {
                additive[d][round][c] = coins.draw(d, v, round, true);
                secret = secret + additive[d][round][c];
            }
            for &j in &implicit {
                share[d][round][j] = coins.draw(d, j, round, false);
            }
            // The polynomial of degree 2f through the secret at zero and the implicit shares.
            let mut xs = vec![F::ZERO];
            xs.extend(implicit.iter().map(|&j| points[j]));
            let ys: Vec<F> = explicit.iter().map(|&j| points[j]).collect();
            let rows = lagrange_rows(&xs, &ys);
            for (row, &j) in rows.iter().zip(&explicit) {
                let honest = row[0] * secret
                    + row[1..]
                        .iter()
                        .zip(&implicit)
                        .fold(F::ZERO, |s, (&l, &i)| s + l * share[d][round][i]);
                let mut sent = honest;
                if corrupt.contains(&d) {
                    adv.act(
                        d,
                        Msg::Deal {
                            round,
                            to: j,
                            share: &mut sent,
                        },
                        &public,
                    );
                }
                if !sent.is_canonical() {
                    if j != d {
                        // The recipient holds the dealer's commitment to this value and its salt.
                        return session(
                            direct(Stage::Deal, [d].into()),
                            traffic,
                            public,
                            Vec::new(),
                        );
                    }
                    // The dealer's own share never leaves it: only the residue means anything.
                    sent = F::from_u64(sent.to_u32() as u64);
                }
                dev.note(d, sent != honest);
                share[d][round][j] = sent;
                if j != d {
                    dealt_to[j].push((d, round, sent));
                    traffic.add(Stage::Deal, d, n, fbits);
                }
            }
        }
    }
    let mut dealt_salts = Vec::new();
    if signing.is_some() {
        dealt_salts.resize_with(n, Vec::new);
        // Broadcast one signed vector of salted commitments per dealer.
        // The nonempty recipients and rounds are fixed by the schedule.
        // Only the intended recipient sees its salt and the explicit values.
        let mut batches = vec![Vec::new(); n];
        for (to, inbox) in dealt_to.iter().enumerate() {
            for group in inbox.chunk_by(|a, b| a.0 == b.0) {
                batches[group[0].0].push((to, group));
            }
        }
        for (dealer, groups) in batches.iter().enumerate() {
            if groups.is_empty() {
                continue;
            }
            let mut key = [0; 32];
            getrandom::fill(&mut key).expect("private dealing salts");
            let mut rng = Rng::new(&[b"deal salts", &context, &key]);
            let mut salts = vec![[0; 32]; groups.len()];
            for salt in &mut salts {
                rng.bytes(salt);
            }
            let commit = |to: usize, rows: &[(usize, usize, F)], salt: &Hash| {
                let mut body = Vec::new();
                for &(_, round, value) in rows {
                    body.extend_from_slice(&(round as u64).to_le_bytes());
                    enc_f(&mut body, &[value]);
                }
                h256(&[
                    b"private dealing",
                    &context,
                    &(dealer as u64).to_le_bytes(),
                    &(to as u64).to_le_bytes(),
                    salt,
                    &body,
                ])
            };
            let commitments: Vec<_> = groups
                .iter()
                .zip(&salts)
                .map(|(&(to, rows), salt)| commit(to, rows, salt))
                .collect();
            signed!(dealer, Deal, Deal, 0, commitments.as_flattened());
            traffic.add(Stage::Deal, dealer, n, 512 * groups.len() as u64);
            for (i, &(to, rows)) in groups.iter().enumerate() {
                if corrupt.contains(&dealer) {
                    adv.act(
                        dealer,
                        Msg::DealOpening {
                            to,
                            salt: &mut salts[i],
                        },
                        &public,
                    );
                }
                dealt_salts[to].push((dealer, salts[i]));
                if commit(to, rows, &salts[i]) != commitments[i] {
                    return session(
                        direct(Stage::Deal, [dealer].into()),
                        traffic,
                        public,
                        Vec::new(),
                    );
                }
            }
            public.deal_commits.push(commitments);
        }
    }
    // Vandermonde extraction: output `g = round * outputs + o` is `sum_d points[d]^o R_{d,round}`.
    let powers: Vec<Vec<F>> = (0..n)
        .map(|d| {
            let mut row = vec![F::ONE; outputs];
            for o in 1..outputs {
                row[o] = row[o - 1] * points[d];
            }
            row
        })
        .collect();
    let extract = |per_dealer: &dyn Fn(usize, usize) -> F, g: usize| -> F {
        let (round, o) = (g / outputs, g % outputs);
        (0..n).fold(F::ZERO, |s, d| s + powers[d][o] * per_dealer(d, round))
    };

    // ---- 3. Conversion -----------------------------------------------------------------------
    let member_vals = |i: usize, key: usize| -> Vec<F> {
        let c = corr.member(i);
        let signs: Vec<F> = (0..bits)
            .map(|b| u[key * bits + b] * c.x[usable[key * bits + b]])
            .collect();
        let mut vals = shape.vals_from_signs(&signs);
        for which in 0..2 {
            for limb in 0..K::DEG {
                vals.push(c.x[blind_slot(key, which, limb)]);
            }
        }
        vals
    };
    for (i, &v) in setup.committee.iter().enumerate() {
        let mut d = Vec::with_capacity(keys * conv);
        for key in 0..keys {
            for (idx, val) in member_vals(i, key).into_iter().enumerate() {
                d.push(
                    val - extract(
                        &|dealer, round| additive[dealer][round][i],
                        key * conv + idx,
                    ),
                );
            }
        }
        let honest = d.clone();
        if corrupt.contains(&v) {
            adv.act(v, Msg::ConvOpen(&mut d), &public);
            d.resize(keys * conv, F::ZERO);
        }
        dev.note(v, d != honest);
        traffic.add(Stage::Conversion, v, n, (keys * conv) as u64 * fbits);
        signed!(v, Conversion, Conversion, 0, &{
            let mut body = Vec::new();
            enc_f(&mut body, &d);
            body
        });
        if !canonical(&d) {
            return session(
                direct(Stage::Conversion, [v].into()),
                traffic,
                public,
                dealt_to,
            );
        }
        public.conv_opens.push(d);
    }
    let opened: Vec<F> = (0..keys * conv)
        .map(|g| public.conv_opens.iter().fold(F::ZERO, |s, d| s + d[g]))
        .collect();
    // Each validator's shares of the converted values, then of the stored and public vectors.
    let mut stored = vec![Vec::new(); n];
    let mut public_share = vec![Vec::new(); n];
    let mut blind = vec![Vec::new(); n];
    for j in 0..n {
        for key in 0..keys {
            let sh: Vec<F> = (0..conv)
                .map(|idx| {
                    opened[key * conv + idx]
                        + extract(&|dealer, round| share[dealer][round][j], key * conv + idx)
                })
                .collect();
            let seed = setup.key_seed(key);
            stored[j].push(shape.stored_from_vals(&seed, &sh[..v0]));
            public_share[j].push(shape.public_from_vals(&seed, &sh[..v0]));
            blind[j].push([
                K::from_limbs(&sh[v0..v0 + K::DEG]),
                K::from_limbs(&sh[v0 + K::DEG..]),
            ]);
        }
    }
    // Each validator's commitment nonces: local randomness, derived here from a per-session value
    // that stands in for it.
    let nonce = |j: usize, key: usize, which: u8| {
        h256(&[
            b"commitment nonce",
            &setup.session,
            &(j as u64).to_le_bytes(),
            &(key as u64).to_le_bytes(),
            &[which],
        ])
    };
    let mode = setup.commitments;
    for j in 0..n {
        let mut cs: Vec<Hash> = (0..keys)
            .map(|k| {
                hash_share(
                    mode,
                    b"stored",
                    &stored[j][k],
                    blind[j][k][0],
                    &nonce(j, k, 0),
                )
            })
            .collect();
        let mut ct: Vec<Hash> = (0..keys)
            .map(|k| {
                hash_share(
                    mode,
                    b"public",
                    &public_share[j][k],
                    blind[j][k][1],
                    &nonce(j, k, 1),
                )
            })
            .collect();
        let honest = (cs.clone(), ct.clone());
        if corrupt.contains(&j) {
            adv.act(
                j,
                Msg::ShareCommit {
                    stored: &mut cs,
                    public: &mut ct,
                },
                &public,
            );
            cs.resize(keys, [0; 32]);
            ct.resize(keys, [0; 32]);
        }
        dev.note(j, (cs.clone(), ct.clone()) != honest);
        traffic.add(Stage::Fingerprint, j, n, keys as u64 * 512);
        signed!(
            j,
            ShareCommit,
            Fingerprint,
            0,
            &[cs.as_flattened(), ct.as_flattened()].concat()
        );
        public.share_commits.push((cs, ct));
    }
    // The challenge is fixed by everything committed so far.
    let coin = {
        let mut b = Vec::new();
        b.extend_from_slice(&setup.session);
        for c in &public.product_commits {
            b.extend_from_slice(c);
        }
        for hashes in &public.deal_commits {
            b.extend_from_slice(hashes.as_flattened());
        }
        for d in &public.conv_opens {
            enc_f(&mut b, d);
        }
        for (cs, ct) in &public.share_commits {
            for h in cs.iter().chain(ct) {
                b.extend_from_slice(h);
            }
        }
        h256(&[b"fingerprint coin", &b])
    };
    let stored_len = stored[0][0].len();
    let public_len = public_share[0][0].len();
    let challenge = |key: usize, which: u8, len: usize| -> Vec<K> {
        let mut rng = Rng::new(&[b"challenge", &coin, &(key as u64).to_le_bytes(), &[which]]);
        (0..len).map(|_| rng.ext::<F, K>()).collect()
    };
    let gs: Vec<Vec<K>> = (0..keys).map(|k| challenge(k, 0, stored_len)).collect();
    let gt: Vec<Vec<K>> = (0..keys).map(|k| challenge(k, 1, public_len)).collect();
    for j in 0..n {
        let mut fs: Vec<K> = (0..keys)
            .map(|k| dot_fk(&gs[k], &stored[j][k]) + blind[j][k][0])
            .collect();
        let mut ft: Vec<K> = (0..keys)
            .map(|k| dot_fk(&gt[k], &public_share[j][k]) + blind[j][k][1])
            .collect();
        let honest = (fs.clone(), ft.clone());
        if corrupt.contains(&j) {
            adv.act(
                j,
                Msg::Fingerprint {
                    stored: &mut fs,
                    public: &mut ft,
                },
                &public,
            );
            fs.resize(keys, K::ZERO);
            ft.resize(keys, K::ZERO);
        }
        dev.note(j, (fs.clone(), ft.clone()) != honest);
        traffic.add(Stage::Fingerprint, j, n, keys as u64 * 2 * kbits);
        signed!(j, Fingerprint, Fingerprint, 0, &{
            let mut body = Vec::new();
            enc_k(&mut body, &fs);
            enc_k(&mut body, &ft);
            body
        });
        if !canonical(&fs) || !canonical(&ft) {
            return session(
                direct(Stage::Fingerprint, [j].into()),
                traffic,
                public,
                dealt_to,
            );
        }
        public.fingerprints.push((fs, ft));
    }
    let mut at_zero = Vec::new();
    for key in 0..keys {
        let col = |which: usize| -> Vec<K> {
            public
                .fingerprints
                .iter()
                .map(|(a, b)| if which == 0 { a[key] } else { b[key] })
                .collect()
        };
        match (
            degree_check(&points, &col(0), deg),
            degree_check(&points, &col(1), deg),
        ) {
            (Some(a), Some(b)) => at_zero.push([a, b]),
            _ => {
                let out = audit(Stage::Fingerprint, &dev, adv, &public);
                return session(out, traffic, public, dealt_to);
            }
        }
    }
    // MAC check: each member's share of `Delta * (true value) - Delta * (value at zero)`.
    let mac_coin = {
        let mut b = Vec::new();
        for (a, c) in &public.fingerprints {
            enc_k(&mut b, a);
            enc_k(&mut b, c);
        }
        h256(&[b"mac coin", &coin, &b])
    };
    let mut eta_rng = Rng::new(&[b"eta", &mac_coin]);
    let eta: Vec<[K; 2]> = (0..keys)
        .map(|_| [eta_rng.ext::<F, K>(), eta_rng.ext::<F, K>()])
        .collect();
    let basis: Vec<K> = (0..K::DEG)
        .map(|l| {
            let mut e = vec![F::ZERO; K::DEG];
            e[l] = F::ONE;
            K::from_limbs(&e)
        })
        .collect();
    let honest_sigma: Vec<K> = (0..members)
        .map(|i| {
            let c = corr.member(i);
            let mut sigma = K::ZERO;
            for key in 0..keys {
                let seed = setup.key_seed(key);
                let mac_signs: Vec<K> = (0..bits)
                    .map(|b| c.mac[usable[key * bits + b]].scale(u[key * bits + b]))
                    .collect();
                let mac_vals = lift(&mac_signs, |s| shape.vals_from_signs(s));
                let mac_stored = lift(&mac_vals, |v| shape.stored_from_vals(&seed, v));
                let mac_public = lift(&mac_vals, |v| shape.public_from_vals(&seed, v));
                let mac_blind = |which: usize| {
                    (0..K::DEG).fold(K::ZERO, |s, l| {
                        s + basis[l] * c.mac[blind_slot(key, which, l)]
                    })
                };
                let dot = |g: &[K], m: &[K]| g.iter().zip(m).fold(K::ZERO, |s, (&g, &m)| s + g * m);
                let m_s = dot(&gs[key], &mac_stored) + mac_blind(0);
                let m_t = dot(&gt[key], &mac_public) + mac_blind(1);
                sigma = sigma + eta[key][0] * (m_s - c.delta * at_zero[key][0]);
                sigma = sigma + eta[key][1] * (m_t - c.delta * at_zero[key][1]);
            }
            sigma
        })
        .collect();
    let mut intended = honest_sigma.clone();
    for (i, &v) in setup.committee.iter().enumerate() {
        if corrupt.contains(&v) {
            adv.act(v, Msg::Sigma(&mut intended[i]), &public);
        }
        let digest = hash_sigma(intended[i]);
        signed!(v, MacCommit, Mac, 0, &digest);
        public.sigma_commits.push(digest);
        traffic.add(Stage::Mac, v, n, 256 + kbits);
    }
    public.sigma_opens = intended.iter().copied().map(Some).collect();
    for (i, &v) in setup.committee.iter().enumerate() {
        if corrupt.contains(&v) {
            let mut opening = public.sigma_opens[i].take();
            let snapshot = public.clone();
            adv.act(v, Msg::SigmaOpening(&mut opening), &snapshot);
            public.sigma_opens[i] = opening;
        }
    }
    for (i, &v) in setup.committee.iter().enumerate() {
        if let Some(s) = public.sigma_opens[i] {
            signed!(v, Mac, Mac, 0, &hash_sigma(s));
        }
    }
    let unopened: BTreeSet<usize> = (0..members)
        .filter(|&i| {
            public.sigma_opens[i]
                .is_none_or(|s| hash_sigma(s) != public.sigma_commits[i] || !s.is_canonical())
        })
        .map(|i| setup.committee[i])
        .collect();
    if !unopened.is_empty() {
        return session(direct(Stage::Mac, unopened), traffic, public, dealt_to);
    }
    for (i, &v) in setup.committee.iter().enumerate() {
        dev.note(v, public.sigma_opens[i] != Some(honest_sigma[i]));
    }
    if public
        .sigma_opens
        .iter()
        .fold(K::ZERO, |s, x| s + x.unwrap())
        != K::ZERO
    {
        let out = audit(Stage::Mac, &dev, adv, &public);
        return session(out, traffic, public, dealt_to);
    }

    // ---- 4. Output: no abort from here on ------------------------------------------------------
    let mut bad_output_shares = BTreeSet::new();
    for j in 0..n {
        let honest = TOpen {
            public: public_share[j].clone(),
            blind: (0..keys).map(|k| blind[j][k][1]).collect(),
            nonce: (0..keys).map(|k| nonce(j, k, 1)).collect(),
        };
        let mut post = Some(honest.clone());
        if corrupt.contains(&j) {
            let snapshot = public.clone();
            adv.act(j, Msg::TOpen(&mut post), &snapshot);
        }
        traffic.add(
            Stage::Output,
            j,
            n,
            keys as u64 * (public_len as u64 * fbits + kbits + 256),
        );
        let valid = post.as_ref().is_some_and(|p| {
            p.public.len() == keys
                && p.blind.len() == keys
                && p.nonce.len() == keys
                && (signing.is_none()
                    || authenticate(
                        signing.as_deref(),
                        &context,
                        j,
                        0,
                        Kind::Output,
                        Stage::Output,
                        &{
                            let mut b = Vec::new();
                            for k in 0..keys {
                                b.extend_from_slice(&hash_share(
                                    mode,
                                    b"public",
                                    &p.public[k],
                                    p.blind[k],
                                    &p.nonce[k],
                                ));
                            }
                            b
                        },
                        adv,
                        &public,
                        &mut traffic,
                    ))
                && (0..keys).all(|k| {
                    p.public[k].len() == public_len
                        && canonical(&p.public[k])
                        && p.blind[k].is_canonical()
                        && match mode {
                            Commitments::Hash => {
                                hash_share(mode, b"public", &p.public[k], p.blind[k], &p.nonce[k])
                                    == public.share_commits[j].1[k]
                            }
                            Commitments::Ideal => {
                                hash_share(mode, b"public", &[], K::ZERO, &[0; 32])
                                    == public.share_commits[j].1[k]
                                    && p.public[k] == honest.public[k]
                                    && p.blind[k] == honest.blind[k]
                            }
                        }
                        && dot_fk(&gt[k], &p.public[k]) + p.blind[k] == public.fingerprints[j].1[k]
                })
        });
        if !valid {
            bad_output_shares.insert(j);
        }
        public.t_opens.push(post);
    }
    let good: Vec<usize> = (0..n)
        .filter(|j| !bad_output_shares.contains(j))
        .take(deg + 1)
        .collect();
    if good.len() < deg + 1 {
        return session(
            Outcome::Stalled(bad_output_shares),
            traffic,
            public,
            dealt_to,
        );
    }
    let l = lagrange(
        &good.iter().map(|&j| points[j]).collect::<Vec<F>>(),
        F::ZERO,
    );
    let out_keys: Vec<KeyOut<F>> = (0..keys)
        .map(|key| KeyOut {
            seed: setup.key_seed(key),
            public: (0..public_len)
                .map(|r| {
                    good.iter().zip(&l).fold(F::ZERO, |s, (&j, &l)| {
                        s + l * public.t_opens[j].as_ref().unwrap().public[key][r]
                    })
                })
                .collect(),
        })
        .collect();
    let debug_signs = (0..keys)
        .map(|key| {
            (0..bits)
                .map(|b| {
                    let k = usable[key * bits + b];
                    u[key * bits + b] * (0..members).fold(F::ZERO, |s, i| s + corr.member(i).x[k])
                })
                .collect()
        })
        .collect();
    let mut s = session(Outcome::Keys(out_keys), traffic, public, dealt_to);
    s.dealt_salts = dealt_salts;
    s.bad_output_shares = bad_output_shares;
    s.debug_signs = debug_signs;
    s.stored = stored;
    s.stored_blind = blind
        .iter()
        .map(|b| b.iter().map(|x| x[0]).collect())
        .collect();
    s.stored_nonce = (0..n)
        .map(|j| (0..keys).map(|k| nonce(j, k, 0)).collect())
        .collect();
    s.stored_challenge = gs;
    s
}

impl<F: PrimeField, K: ExtField<F>> Session<F, K> {
    /// Release of one key's stored vector: every validator posts its share and blind, each post is
    /// checked against the validator's commitment and fingerprint, and any `2f + 1` valid posts
    /// interpolate. Returns the vector and the validators whose posts failed.
    pub fn release(
        &mut self,
        key: usize,
        adv: &mut dyn Adversary<F, K>,
    ) -> Option<(Vec<F>, BTreeSet<usize>)> {
        let corrupt = adv.corrupt().clone();
        let points: Vec<F> = (1..=self.n as u64).map(F::from_u64).collect();
        // No stored shares: the session gave no keys, or not this one.
        let len = self.stored.first()?.get(key)?.len();
        let mut posts = Vec::new();
        let mut bad = BTreeSet::new();
        for j in 0..self.n {
            let honest = Release {
                stored: self.stored[j][key].clone(),
                blind: self.stored_blind[j][key],
                nonce: self.stored_nonce[j][key],
            };
            let mut post = Some(honest.clone());
            if corrupt.contains(&j) {
                adv.act(j, Msg::Release(&mut post), &self.public);
            }
            self.traffic.add(
                Stage::Release,
                j,
                self.n,
                len as u64 * F::BITS + F::BITS * K::DEG as u64 + 256,
            );
            let mode = self.commitments;
            let valid = post.as_ref().is_some_and(|p| {
                p.stored.len() == len
                    && (self.signing.is_none()
                        || authenticate(
                            self.signing.as_deref(),
                            &self.context,
                            j,
                            key,
                            Kind::Release,
                            Stage::Release,
                            &hash_share(mode, b"stored", &p.stored, p.blind, &p.nonce),
                            adv,
                            &self.public,
                            &mut self.traffic,
                        ))
                    && match mode {
                        Commitments::Hash => {
                            hash_share(mode, b"stored", &p.stored, p.blind, &p.nonce)
                                == self.public.share_commits[j].0[key]
                        }
                        Commitments::Ideal => {
                            hash_share(mode, b"stored", &[], K::ZERO, &[0; 32])
                                == self.public.share_commits[j].0[key]
                                && *p == honest
                        }
                    }
                    && canonical(&p.stored)
                    && p.blind.is_canonical()
                    && dot_fk(&self.stored_challenge[key], &p.stored) + p.blind
                        == self.public.fingerprints[j].0[key]
            });
            if !valid {
                bad.insert(j);
            }
            posts.push(post);
        }
        let good: Vec<usize> = (0..self.n)
            .filter(|j| !bad.contains(j))
            .take(2 * self.f + 1)
            .collect();
        if good.len() < 2 * self.f + 1 {
            return None;
        }
        let l = lagrange(
            &good.iter().map(|&j| points[j]).collect::<Vec<F>>(),
            F::ZERO,
        );
        let out = (0..len)
            .map(|r| {
                good.iter().zip(&l).fold(F::ZERO, |s, (&j, &l)| {
                    s + l * posts[j].as_ref().unwrap().stored[r]
                })
            })
            .collect();
        Some((out, bad))
    }

    /// Every validator's share of one key's stored vector. For tests only.
    pub fn debug_stored_shares(&self, key: usize) -> Vec<Vec<F>> {
        self.stored.iter().map(|v| v[key].clone()).collect()
    }

    /// The coalition's view: every broadcast and the explicit shares dealt to its members.
    pub fn view(&self, coalition: &BTreeSet<usize>) -> Vec<u8> {
        let mut b = Vec::new();
        let p = &self.public;
        for h in p.product_commits.iter().chain(&p.sigma_commits) {
            b.extend_from_slice(h);
        }
        for m in p.product_opens.iter().flatten() {
            enc_f(&mut b, &m.w);
            for v in &m.c {
                enc_f(&mut b, v);
            }
            enc_f(&mut b, &m.total);
            b.extend_from_slice(&m.root);
        }
        for proof in p.zero_opens.iter().flatten() {
            enc_f(&mut b, &proof.value);
            b.extend_from_slice(&proof.salt);
            for h in &proof.path {
                b.extend_from_slice(h);
            }
        }
        for hashes in &p.deal_commits {
            b.extend_from_slice(hashes.as_flattened());
        }
        for d in &p.conv_opens {
            enc_f(&mut b, d);
        }
        for (cs, ct) in &p.share_commits {
            for h in cs.iter().chain(ct) {
                b.extend_from_slice(h);
            }
        }
        for (fs, ft) in &p.fingerprints {
            enc_k(&mut b, fs);
            enc_k(&mut b, ft);
        }
        for s in p.sigma_opens.iter().flatten() {
            enc_k(&mut b, &[*s]);
        }
        for t in p.t_opens.iter().flatten() {
            for v in &t.public {
                enc_f(&mut b, v);
            }
            enc_k(&mut b, &t.blind);
            for h in &t.nonce {
                b.extend_from_slice(h);
            }
        }
        for &j in coalition {
            if let Some(openings) = self.dealt_salts.get(j) {
                for &(dealer, salt) in openings {
                    b.extend_from_slice(&(dealer as u64).to_le_bytes());
                    b.extend_from_slice(&salt);
                }
            }
            for &(d, round, share) in self.dealt_to.get(j).map_or(&[][..], |v| v) {
                b.extend_from_slice(&(d as u32).to_le_bytes());
                b.extend_from_slice(&(round as u32).to_le_bytes());
                enc_f(&mut b, &[share]);
            }
        }
        b
    }
}

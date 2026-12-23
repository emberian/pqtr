//! Preprocessing among the validators, t < n/3, under synchrony with a
//! board: identifiable abort with at most t retries, each of which excludes
//! at least one corrupt validator and never an honest one.
//!
//! Output, as sharings of degree t among the active validators, for blocks
//! of B = 2 or B = 4 positions (`pq-shuffle/PROOF.md` section 10.6):
//! - uniform values: input masks, the beacon, and per block, element and
//!   k = 1..B-1 a mask v_k;
//! - per block the entries Q_ik (rows i < B - 1, columns k >= 1) of a
//!   uniform B x B permutation matrix; the last row and column 0 follow
//!   from the row and column sums. For B = 2 this is one uniform bit s;
//! - per block, element and row i < B - 1 the product w_i = sum_k Q_ik v_k.
//!
//! One attempt:
//! 1. **Deal.** Each dealer deals uniform *singles* (degree t) and *pairs*
//!    (one uniform value at degree t and at degree 2t). A dealer's
//!    polynomial is fixed by t + 1 (or, given its constant, 2t) uniform
//!    evaluations, so these come from a seed the dealer shares with their
//!    holder and only the rest travels. The deal to each recipient is
//!    sealed to it with ML-KEM; all deals and a commitment to a coin are
//!    under one signed root.
//! 2. Everybody mixes the dealers' sharings by n - t rows of a Vandermonde
//!    matrix (Damgard-Nielsen 2007): any n - t honest columns are
//!    invertible, so the outputs are uniform whatever the others dealt.
//! 3. **Coins** (rounds 2, 3). For a pair ([r]_t, [r]_2t), open
//!    a = r^2 + r as the degree-2t word [r]_t^2 + [r]_2t. The word is
//!    uniform given a, and r is one of the two roots rho, rho + 1 of
//!    X^2 + X = a with equal probability, so s = r + rho(a) is a uniform
//!    bit independent of everything opened. No product is spent on it.
//! 4. **The sampler** (B = 4 only, rounds 4, 5). A permutation of four
//!    points is an affine map x -> Ax + c of GF(2)^2 (AGL(2,2) = S_4). A
//!    candidate is six coins, A and c. Its determinant a11 a22 + a12 a21 is
//!    opened as the word [a11][a22] + [a12][a21] + [w]_2t + [w]_t of a pair,
//!    a uniform degree-2t sharing of the determinant, and in the same round
//!    the three products p_x = u_x w_x of the image y(x) = (u_x, w_x) of
//!    x = 0, 1, 2 as words p_x + [w]_2t. The first candidates with
//!    determinant 1, one per block, are kept; row x of Q is the indicator
//!    of y(x), linear in y(x) and p_x. Opened: whether each candidate is
//!    invertible, which says nothing about a kept one but that it is.
//!    Enough candidates are drawn that too few are kept with probability
//!    at most 2^-40; then the attempt is repeated, blaming nobody.
//! 5. **Products** (rounds 4, 5, or 6, 7). For a pair of w, open
//!    z = sum_k Q_ik v_k + w as a degree-2t word; [sum_k Q_ik v_k] = z - [w]_t.
//!    In every opening, 2t + 1 parties send their shares to one of the
//!    parties (its turn), which interpolates and publishes the value. It can
//!    lie; so:
//! 6. **Check** (the last two rounds). Coins are revealed and hashed into a
//!    challenge. Random combinations are opened, repeated until the error is
//!    below 2^-133: the singles, the pairs at both degrees (each with one
//!    sacrificed sharing per dealer) and the opened words of every round.
//!    Degrees are exact, a pair's constants agree, and the words open to the
//!    same combination of the published values. Nothing computed from a
//!    published value is used before this check.
//!
//! **Missing messages.** A recipient without a well-formed message that
//! opens under the sender's root complains on the board, and the sender
//! answers there: with the message, or for a deal with its plaintext and
//! encapsulation coins, from which anyone recomputes the ciphertext. No
//! valid answer names the sender. One of the two is corrupt, so what is
//! shown was the adversary's already. A false complaint costs an answer and
//! no retry; at most t senders per complainer are answered, which is as
//! many as an honest party can need.
//!
//! **Blame.** If a check fails, every party publishes its seed of the
//! attempt, which is then discarded; nothing secret had been opened. Every
//! message is a function of the seeds, so everyone recomputes every root.
//! In the first round with a difference, the parties whose signed root is
//! not the recomputed one are blamed. All earlier roots are right, so an
//! honest party's inbox was the recomputed one and so are its messages.
use crate::{code::*, draw::Stream, field::*, net::*, par};
use pqtr_core::{Hash, sha3_256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub n: usize,
    pub t: usize,
    /// Positions per block: 2 or 4.
    pub block: usize,
    /// Layers in this part, and blocks per layer.
    pub layers: usize,
    pub width: usize,
    /// Field elements per item.
    pub limbs: usize,
    /// Further uniform sharings: input masks and the beacon.
    pub extra: usize,
    /// B = 4: an attempt draws too few invertible candidates with
    /// probability at most 2^-short (40 in the protocol).
    pub short: u32,
}

/// Per validator. With kappa = B - 1, L layers and W blocks per layer:
/// - `q[(layer * kappa^2 + i * kappa + k) * W + b]`: Q_{i, k+1} of block b;
/// - `v[((limb * L + layer) * kappa + k) * W + b]`: the mask v_{k+1};
/// - `w[((limb * L + layer) * kappa + i) * W + b]`: sum_k Q_ik v_k.
///
/// For B = 2, `q` is the coin s of each switch and `w` is s v.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stock<F: Gf> {
    pub q: Vec<F::E>,
    pub v: Vec<F::E>,
    pub w: Vec<F::E>,
    pub extra: Vec<F::E>,
}

pub const DEAL: u32 = 1;
pub const COIN_SHARES: u32 = 2;
pub const COIN_VALUES: u32 = 3;
/// B = 4 only: the determinants and the products of the sampler.
pub const SAMPLER_SHARES: u32 = 4;
pub const SAMPLER_VALUES: u32 = 5;

/// The rounds after the coins, which move by two when there is a sampler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rounds {
    pub product_shares: u32,
    pub product_values: u32,
    pub reveal: u32,
    pub check: u32,
    /// Rounds of an attempt without a complaint.
    pub total: usize,
}
impl Rounds {
    pub const fn of(block: usize) -> Self {
        let s = match block {
            2 => 0,
            4 => 2,
            16 => 40,
            _ => panic!("unsupported block size"),
        };
        Self { product_shares: 4 + s, product_values: 5 + s, reveal: 6 + s, check: 7 + s, total: 7 + s as usize }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deviation {
    /// A share off the dealer's polynomial at one honest recipient.
    Deal,
    /// A pair whose two sharings have different constants.
    Link,
    /// A changed byte in the body sealed to one honest recipient: it opens
    /// to a wrong share.
    Garble,
    /// A deal not delivered to one honest recipient, and an answer to its
    /// complaint with another plaintext than the committed one.
    Bluff,
    /// A wrong first element in this round (2 to 7).
    Wrong(u32),
    /// A message of the wrong length in this round (2 to 7).
    Short(u32),
    /// No root in this round.
    Silent(u32),
    /// A message committed but not delivered to one honest recipient;
    /// published when it complains.
    Hide(u32),
    /// Another version than the committed one delivered; the committed one
    /// published on complaint.
    Swap(u32),
    /// Does not answer complaints. Alone it does nothing.
    Mute,
    /// A complaint about a message that arrived.
    Complain(u32),
    /// Another seed published in the dispute.
    Lie,
    /// No seed published in the dispute.
    Hush,
}

#[derive(Clone, Default, Debug)]
pub struct Adversary {
    pub acts: Vec<(Pid, Deviation)>,
}
impl Adversary {
    fn does(&self, p: Pid, d: Deviation) -> bool {
        self.acts.contains(&(p, d))
    }
    fn corrupt(&self, p: Pid) -> bool {
        self.acts.iter().any(|a| a.0 == p)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub session: Hash,
    pub active: Vec<Pid>,
    /// Empty in the attempt that succeeded.
    pub blamed: Vec<Pid>,
    /// (complainer, sender, round).
    pub complaints: Vec<(Pid, Pid, u32)>,
    pub disputed: bool,
    /// Too few invertible candidates: repeated, nobody blamed.
    pub short: bool,
}

pub struct Prepared<F: Gf> {
    /// By validator; None for the excluded.
    pub stock: Vec<Option<Stock<F>>>,
    pub attempts: Vec<Attempt>,
    pub sent: Vec<Sent>,
    pub session: Hash,
}

#[derive(Debug)]
pub enum Stop {
    /// Named by the board alone.
    Named(BTreeSet<Pid>),
    /// A check failed: replay.
    Dispute,
    /// Too few invertible candidates for the sampler, which happens with
    /// probability at most 2^-40 and blames nobody: the attempt is repeated.
    Short,
}

/// One dealer's evaluations at one party.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share<F: Gf> {
    /// singles, one sacrifice per repetition, pairs at degree t, sacrifices.
    pub low: Vec<F::E>,
    /// pairs at degree 2t, sacrifices.
    pub high: Vec<F::E>,
}

/// One attempt's fixed data.
pub struct Ctx<'a> {
    pub p: Params,
    pub pki: &'a Pki,
    pub active: Vec<Pid>,
    pub session: Hash,
}

/// What a run produces besides the stock.
pub struct Run<'a> {
    adv: Option<&'a Adversary>,
    /// False in the replay of a dispute, which only recomputes roots.
    live: bool,
    board: Board,
    heads: BTreeMap<u32, Vec<(Hash, u32)>>,
    sent: Vec<Sent>,
    complaints: Vec<(Pid, Pid, u32)>,
    /// Every message after the deals, for the exact view tests.
    pub log: Option<Vec<(u32, Pid, Item)>>,
}

impl<'a> Run<'a> {
    pub fn new(n: usize, live: bool, adv: Option<&'a Adversary>) -> Self {
        Self {
            adv,
            live,
            board: Board::default(),
            heads: BTreeMap::new(),
            sent: vec![Sent::default(); n],
            complaints: vec![],
            log: None,
        }
    }
    fn does(&self, p: Pid, d: Deviation) -> bool {
        self.adv.is_some_and(|a| a.does(p, d))
    }
    fn corrupt(&self, p: Pid) -> bool {
        self.adv.is_some_and(|a| a.corrupt(p))
    }
    /// Whether a complaint is answered: at most t senders per complainer.
    fn admit(&mut self, t: usize, who: Pid, about: Pid, round: u32) -> bool {
        let known: BTreeSet<Pid> = self.complaints.iter().filter(|c| c.0 == who).map(|c| c.1).collect();
        if !known.contains(&about) && known.len() >= t {
            return false;
        }
        self.complaints.push((who, about, round));
        true
    }
}

/// Two-level random combinations: a coefficient per row of `WIDTH`
/// elements and one per column. A non-zero combination of errors vanishes
/// with probability at most 2/|F| per repetition.
pub(crate) struct Combine<F: Gf> {
    rows: Vec<Vec<F::E>>,
    cols: Vec<Vec<F::E>>,
}
const WIDTH: usize = 512;

impl<F: Gf> Combine<F> {
    pub(crate) fn new(challenge: &Hash, domain: &[u8], reps: usize, vectors: usize, len: usize) -> Self {
        let mut s = Stream::new(b"combine", &[challenge, domain]);
        Self {
            rows: (0..reps).map(|_| s.elements::<F>(vectors * len.div_ceil(WIDTH))).collect(),
            cols: (0..reps).map(|_| s.elements::<F>(WIDTH)).collect(),
        }
    }
    pub(crate) fn apply(&self, rep: usize, vectors: &[&[F::E]]) -> F::E {
        let mut acc = vec![F::E::default(); WIDTH];
        let mut c = self.rows[rep].iter();
        for v in vectors {
            for row in v.chunks(WIDTH) {
                F::axpy(&mut acc[..row.len()], *c.next().unwrap(), row);
            }
        }
        F::dot(&acc, &self.cols[rep])
    }
}

impl Params {
    pub fn kappa(&self) -> usize {
        self.block - 1
    }
    pub fn blocks(&self) -> usize {
        self.layers * self.width
    }
    /// Masks v, and as many products w.
    pub fn masks(&self) -> usize {
        self.blocks() * self.kappa() * self.limbs
    }
    /// Sampled permutations: one per block for B = 2, and for B = 4 enough
    /// candidates that fewer than one invertible A per block are drawn with
    /// probability at most 2^-short. With p = 3/8 (6 of the 16 matrices are
    /// invertible) and mu = pK, P[X < n] <= exp(-(mu - n)^2 / (2 mu))
    /// (Chernoff), which is at most 2^-short when
    /// (3K - 8n)^2 >= 48 ln 2 short K. Integers only (ln 2 rounded up), so
    /// every validator gets the same K.
    pub fn candidates(&self) -> usize {
        let n = self.blocks() as u128;
        if self.block == 2 {
            return n as usize;
        }
        let coeff = (48 * self.short as u128 * 6_931_472).div_ceil(10_000_000);
        let ok = |k: u128| 3 * k > 8 * n && (3 * k - 8 * n).pow(2) >= coeff * k;
        let (mut lo, mut hi) = (n, 4 * n + 64 * coeff + 64);
        assert!(ok(hi));
        while lo < hi {
            let mid = (lo + hi) / 2;
            if ok(mid) { hi = mid } else { lo = mid + 1 }
        }
        lo as usize
    }
    /// Candidates for a rejection-sampled index in `{0..s-1}` drawn from
    /// `2^w` values (`B = 16` Fisher-Yates step `m = s - 1`), keeping failure
    /// probability below `2^-(short + 4)` per step (`< 2^-short` over 11 steps).
    pub(crate) fn step_candidates(&self, s: usize) -> usize {
        let n = self.blocks() as u128;
        let two_w = s.next_power_of_two() as u128;
        let su = s as u128;
        if su == two_w {
            return n as usize;
        }
        let target = if self.short == 0 { 0 } else { self.short as u128 + 4 };
        let coeff = (2 * two_w * su * target * 6_931_472).div_ceil(10_000_000);
        let ok = |k: u128| su * k > two_w * n && (su * k - two_w * n).pow(2) >= coeff * k;
        let (mut lo, mut hi) = (n, 4 * n + 64 * coeff + 64);
        assert!(ok(hi));
        while lo < hi {
            let mid = (lo + hi) / 2;
            if ok(mid) { hi = mid } else { lo = mid + 1 }
        }
        lo as usize
    }
    /// Coins and sampler words per candidate.
    fn coins_per(&self) -> usize {
        if self.block == 2 { 1 } else { 6 }
    }
    fn sampler_per(&self) -> usize {
        if self.block == 2 { 0 } else { 4 }
    }
    pub(crate) fn coins(&self) -> usize {
        if self.block == 16 {
            return (1..=15usize)
                .map(|m| {
                    let s = m + 1;
                    let w = s.next_power_of_two().ilog2() as usize;
                    w * self.step_candidates(s)
                })
                .sum();
        }
        self.candidates() * self.coins_per()
    }
    pub(crate) fn sampler_words(&self) -> usize {
        if self.block == 16 {
            let mut total = 0usize;
            for m in 1..=15usize {
                let s = m + 1;
                let two_w = s.next_power_of_two();
                let w = two_w.ilog2() as usize;
                let c = self.step_candidates(s);
                let ra = match w {
                    1 => 0,
                    2 | 3 => c,
                    4 => 2 * c,
                    _ => unreachable!(),
                };
                let rb_tensor = match w {
                    1 | 2 => 0,
                    3 => 3 * c,
                    4 => 9 * c,
                    _ => unreachable!(),
                };
                let rb_bad = if s < two_w { c } else { 0 };
                total += ra + rb_tensor + rb_bad;
            }
            // 14 Fisher-Yates inner steps (m = 2..=15) + 4 Lagrange power doubling rounds (15 * 14).
            return total + (119 + 210) * self.blocks();
        }
        self.candidates() * self.sampler_per()
    }
    fn singles(&self) -> usize {
        self.masks() + self.extra
    }
    /// Coins, then sampler words, then products.
    fn pairs(&self) -> usize {
        self.coins() + self.sampler_words() + self.masks()
    }
    /// Outputs per column of deals: as many as dealers that are honest for
    /// certain.
    fn outputs(&self) -> usize {
        self.n - self.t
    }
    fn per_dealer(&self, needed: usize) -> usize {
        needed.div_ceil(self.outputs())
    }
    pub fn rounds(&self) -> Rounds {
        Rounds::of(self.block)
    }
}

/// Repetitions that bring (2/|F|)^reps to 2^-133 or below. A coalition sees
/// one challenge per attempt, so at most t + 1: together below 2^-127 at
/// t = 33 and 2^-124 at t = 333.
pub fn repetitions<F: Gf>() -> usize {
    133usize.div_ceil(F::W - 1)
}

/// An attempt's seed. A dispute publishes it, so no two attempts share one.
fn attempt_seed(secret: &Hash, session: &Hash) -> Hash {
    Stream::new(b"attempt", &[secret, session]).seed()
}
fn coin(seed: &Hash) -> Hash {
    Stream::new(b"prep-coin", &[seed]).seed()
}
pub(crate) fn commitment(session: &Hash, p: Pid, coin: &Hash) -> Vec<u8> {
    sha3_256(&[b"pqtr/shuffle/v1/coin", session, &(p as u64).to_le_bytes(), coin]).to_vec()
}

pub(crate) fn challenge(session: &Hash, coins: &[u8]) -> Hash {
    sha3_256(&[b"pqtr/shuffle/v1/challenge", session, coins])
}

struct Dealt<F: Gf> {
    own: Share<F>,
    /// By active index; the dealer's own is empty.
    plain: Vec<Vec<u8>>,
    coins: Vec<Hash>,
    items: Vec<Item>,
    /// Active index to position in `items`.
    slot: Vec<usize>,
}

impl Ctx<'_> {
    fn na(&self) -> usize {
        self.active.len()
    }
    /// One ML-DSA signature per party and attempt, on the deal; the roots of
    /// the later rounds are signed with one-time keys that it lists.
    fn chain(&self) -> Chain {
        Chain { first: DEAL, rounds: self.p.rounds().total as u32 }
    }
    /// Sizes of a deal: the low vector's four parts.
    pub(crate) fn parts<F: Gf>(&self) -> [usize; 4] {
        let r = repetitions::<F>();
        [
            self.p.per_dealer(self.p.singles()),
            r,
            self.p.per_dealer(self.p.pairs()),
            r,
        ]
    }
    /// Whether the share of the party `d` places after the dealer comes from
    /// their common seed: (degree t, degree 2t).
    fn derived(&self, d: usize) -> (bool, bool) {
        (d <= self.p.t, d < 2 * self.p.t)
    }
    fn ad(&self, from: Pid, to: Pid) -> Vec<u8> {
        let mut ad = self.session.to_vec();
        ad.extend((from as u32).to_le_bytes());
        ad.extend((to as u32).to_le_bytes());
        ad
    }

    /// A dealer's whole deal round from its seed.
    fn dealing<F: Gf>(&self, di: usize, seed: &Hash, run: &Run) -> Dealt<F> {
        let (na, t) = (self.na(), self.p.t);
        let me = self.active[di];
        let [s, r, d, _] = self.parts::<F>();
        let (low_len, high_len) = (s + d + 2 * r, d + r);
        let at = |i: usize| (di + i) % na;
        let pt = |i: usize| point::<F>(self.active[at(i)]);
        let pair: Vec<Hash> = (0..na)
            .map(|i| Stream::new(b"pair", &[seed, &(self.active[i] as u64).to_le_bytes()]).seed())
            .collect();
        // Low: uniform at the first t + 1 places, extended to the rest and
        // to the secret.
        let mut low: Vec<Vec<F::E>> = (0..=t).map(|i| derive_low::<F>(&pair[at(i)], low_len)).collect();
        let nodes: Vec<F::E> = (0..=t).map(pt).collect();
        let targets: Vec<F::E> = (t + 1..na).map(pt).chain([F::E::default()]).collect();
        let w = lagrange::<F>(&nodes, &targets);
        let mut rest = vec![vec![F::E::default(); low_len]; na - t];
        matmul::<F>(&mut rest, &|i, j| w[i][j], &low.iter().map(|v| &v[..]).collect::<Vec<_>>());
        let mut secret = rest.pop().unwrap().split_off(s + r);
        low.extend(rest);
        if run.does(me, Deviation::Link) {
            secret[0] = F::add(secret[0], F::one());
        }
        // High: the same secrets and uniform values at 2t places.
        let mut high: Vec<Vec<F::E>> = (0..2 * t).map(|i| derive_high::<F>(&pair[at(i)], high_len)).collect();
        let nodes: Vec<F::E> = [F::E::default()].into_iter().chain((0..2 * t).map(pt)).collect();
        let targets: Vec<F::E> = (2 * t..na).map(pt).collect();
        let w = lagrange::<F>(&nodes, &targets);
        let from: Vec<&[F::E]> = [&secret[..]].into_iter().chain(high.iter().map(|v| &v[..])).collect();
        let mut rest = vec![vec![F::E::default(); high_len]; na - 2 * t];
        matmul::<F>(&mut rest, &|i, j| w[i][j], &from);
        high.extend(rest);
        if run.does(me, Deviation::Deal) {
            let v = (t + 1..na).find(|&i| !run.corrupt(self.active[at(i)])).expect("an honest recipient");
            low[v][0] = F::add(low[v][0], F::one());
        }
        let mut out = Dealt {
            own: Share {
                low: low[0].clone(),
                high: high[0].clone(),
            },
            plain: vec![vec![]; na],
            coins: vec![[0; 32]; na],
            items: vec![],
            slot: vec![usize::MAX; na],
        };
        for i in 1..na {
            let ri = at(i);
            let to = self.active[ri];
            let mut plain = pair[ri].to_vec();
            let (l, h) = self.derived(i);
            if !l {
                plain.extend(F::pack(&low[i]))
            }
            if !h {
                plain.extend(F::pack(&high[i]))
            }
            let coins = Stream::new(b"seal-coins", &[seed, &(to as u64).to_le_bytes()]).seed();
            let mut body = seal(self.pki.kem_key(to), coins, &self.ad(me, to), &plain);
            if run.does(me, Deviation::Garble) && (1..i).all(|j| run.corrupt(self.active[at(j)])) && !run.corrupt(to) {
                *body.last_mut().unwrap() ^= 1;
            }
            out.slot[ri] = out.items.len();
            out.items.push(Item { to: Some(to), body });
            out.plain[ri] = plain;
            out.coins[ri] = coins;
        }
        out.items.push(Item {
            to: None,
            body: commitment(&self.session, me, &coin(seed)),
        });
        out
    }

    /// A recipient's reading of a deal's plaintext.
    fn parse<F: Gf>(&self, di: usize, ri: usize, plain: &[u8]) -> Option<Share<F>> {
        let [s, r, d, _] = self.parts::<F>();
        let (low_len, high_len) = (s + d + 2 * r, d + r);
        let (l, h) = self.derived((ri + self.na() - di) % self.na());
        let (pair, mut rest) = plain.split_first_chunk::<32>()?;
        let mut take = |derived: bool, len: usize, f: fn(&Hash, usize) -> Vec<F::E>| {
            if derived {
                return Some(f(pair, len));
            }
            let (head, tail) = rest.split_at_checked(F::packed_len(len))?;
            rest = tail;
            F::unpack(head, len)
        };
        let low = take(l, low_len, derive_low::<F>)?;
        let high = take(h, high_len, derive_high::<F>)?;
        rest.is_empty().then_some(Share { low, high })
    }

    /// Round 1. `inbox[d][r]` is dealer d's share at r.
    #[allow(clippy::type_complexity)]
    fn deal<F: Gf>(&self, seeds: &[Hash], run: &mut Run) -> Result<(Vec<Vec<Share<F>>>, Vec<Vec<u8>>), Stop> {
        let na = self.na();
        let per_dealer = {
            let run = &*run;
            par::map(na, |di| {
                let me = self.active[di];
                let dealt = self.dealing::<F>(di, &seeds[di], run);
                let sheaf = Sheaf::new(&self.session, DEAL, me, dealt.items);
                let mut board = Board::default();
                if run.live {
                    if run.does(me, Deviation::Silent(DEAL)) {
                        return (None, vec![], vec![], Sent::default(), vec![]);
                    }
                    board.post(self.pki, &self.session, sheaf.sign(self.pki, &self.session, self.chain()));
                }
                let mut shares = vec![];
                let mut unread = vec![];
                let mut hidden = false;
                for ri in 0..na {
                    let to = self.active[ri];
                    if ri == di {
                        shares.push(Some(dealt.own.clone()));
                        continue;
                    }
                    if !run.live {
                        // The replay needs what the committed deals say.
                        shares.push(self.parse(di, ri, &dealt.plain[ri]));
                        continue;
                    }
                    let i = dealt.slot[ri];
                    let mut item = sheaf.items[i].clone();
                    let first = !hidden && !run.corrupt(to);
                    if first {
                        hidden = true;
                        if run.does(me, Deviation::Swap(DEAL)) {
                            item.body = seal(self.pki.kem_key(to), [9; 32], &self.ad(me, to), &dealt.plain[ri]);
                        }
                    }
                    let bluff = first && run.does(me, Deviation::Bluff);
                    let arrived = !bluff && !(first && run.does(me, Deviation::Hide(DEAL)));
                    let got = (arrived && board.readable(&self.session, DEAL, me, &item, &sheaf.path(i)))
                        .then(|| self.pki.unseal(to, &self.ad(me, to), &item.body))
                        .flatten()
                        .and_then(|p| self.parse(di, ri, &p));
                    if got.is_none() {
                        // The dealer's answer: plaintext and coins. Anyone
                        // recomputes the ciphertext and its leaf.
                        let mut plain = dealt.plain[ri].clone();
                        if bluff {
                            plain[0] ^= 1
                        }
                        let answer = (!run.does(me, Deviation::Mute)).then(|| Item {
                            to: Some(to),
                            body: seal(self.pki.kem_key(to), dealt.coins[ri], &self.ad(me, to), &plain),
                        });
                        let good = answer
                            .filter(|a| board.readable(&self.session, DEAL, me, a, &sheaf.path(i)))
                            .and_then(|_| self.parse(di, ri, &plain));
                        unread.push((ri, 32 + dealt.plain[ri].len() + path_bytes(na), good.is_some()));
                        shares.push(good);
                    } else {
                        shares.push(got);
                    }
                }
                let root = board.root(DEAL, me).cloned();
                let commit = sheaf.items.last().unwrap().body.clone();
                let post = root.as_ref().map_or(ROOT, Root::bytes);
                (Some((sheaf.head(), root)), shares, commit, sheaf.sent(SEAL, post), unread)
            })
        };
        let mut named = BTreeSet::new();
        let (mut inbox, mut commits, mut heads) = (vec![], vec![], vec![]);
        for (di, (head, shares, commit, sent, unread)) in per_dealer.into_iter().enumerate() {
            let me = self.active[di];
            let Some((head, root)) = head else {
                named.insert(me);
                continue;
            };
            if let Some(root) = root {
                run.board.post(self.pki, &self.session, root)
            }
            heads.push(head);
            run.sent[me] += sent;
            for (ri, bytes, good) in unread {
                let ok = run.admit(self.p.t, self.active[ri], me, DEAL);
                assert!(ok, "an honest party complains of corrupt parties only");
                run.sent[me].board_values += bytes;
                if !good {
                    named.insert(me);
                }
            }
            inbox.push(shares);
            commits.push(commit);
        }
        if run.live {
            self.false_complaints(run, DEAL, &|run, si, ri| {
                let plain = self.parse_len::<F>(si, ri);
                run.sent[self.active[si]].board_values += 32 + plain + path_bytes(na);
            });
        }
        run.heads.insert(DEAL, heads);
        if !named.is_empty() {
            return Err(Stop::Named(named));
        }
        let inbox = inbox
            .into_iter()
            .map(|v| v.into_iter().map(|s| s.expect("read or answered")).collect())
            .collect();
        Ok((inbox, commits))
    }
    fn parse_len<F: Gf>(&self, di: usize, ri: usize) -> usize {
        let [s, r, d, _] = self.parts::<F>();
        let (l, h) = self.derived((ri + self.na() - di) % self.na());
        32 + if l { 0 } else { F::packed_len(s + d + 2 * r) } + if h { 0 } else { F::packed_len(d + r) }
    }
    /// Corrupt parties complain about honest senders: each is answered in
    /// public, up to the limit, and nothing else happens.
    fn false_complaints(&self, run: &mut Run, round: u32, answer: &dyn Fn(&mut Run, usize, usize)) {
        for ri in 0..self.na() {
            let who = self.active[ri];
            if !run.does(who, Deviation::Complain(round)) {
                continue;
            }
            for si in 0..self.na() {
                if !run.corrupt(self.active[si]) && run.admit(self.p.t, who, self.active[si], round) {
                    answer(run, si, ri)
                }
            }
        }
    }

    /// A round of messages of field elements or fixed bytes. `outs[i]` are
    /// the items of active party i's program, whose lengths are what
    /// readers expect. Returns the items as every reader has them: the
    /// committed ones, for nothing else is readable.
    fn exchange<F: Gf>(&self, run: &mut Run, round: u32, mut outs: Vec<Vec<Item>>, len: &dyn Fn(usize, usize) -> usize) -> Result<Vec<Vec<Item>>, Stop> {
        let na = self.na();
        let elements: Vec<Vec<usize>> = outs
            .iter()
            .enumerate()
            .map(|(i, v)| (0..v.len()).map(|j| len(i, j)).collect())
            .collect();
        for (i, items) in outs.iter_mut().enumerate() {
            let me = self.active[i];
            let Some(item) = items.iter_mut().find(|x| !x.body.is_empty()) else {
                continue;
            };
            if run.does(me, Deviation::Wrong(round)) {
                item.body[0] ^= 1
            }
            if run.does(me, Deviation::Short(round)) {
                item.body.pop();
            }
        }
        let sheaves = {
            let outs: Vec<std::sync::Mutex<Vec<Item>>> = outs.into_iter().map(std::sync::Mutex::new).collect();
            let run = &*run;
            par::map(na, |i| {
                let me = self.active[i];
                let sheaf = Sheaf::new(&self.session, round, me, std::mem::take(&mut *outs[i].lock().unwrap()));
                let root = (run.live && !run.does(me, Deviation::Silent(round))).then(|| sheaf.sign(self.pki, &self.session, self.chain()));
                (sheaf, root)
            })
        };
        let heads = sheaves.iter().map(|s| s.0.head()).collect();
        run.heads.insert(round, heads);
        if run.live {
            let mut named = BTreeSet::new();
            for (sheaf, root) in &sheaves {
                match root {
                    Some(r) => {
                        run.board.post(self.pki, &self.session, r.clone());
                        run.sent[sheaf.from] += sheaf.sent(0, r.bytes());
                    }
                    None => {
                        named.insert(sheaf.from);
                    }
                }
            }
            if !named.is_empty() {
                return Err(Stop::Named(named));
            }
            let well_formed = |i: usize, j: usize, body: &[u8]| match elements[i][j] {
                usize::MAX => body.len() == 32,
                len => F::unpack(body, len).is_some(),
            };
            // Every reader checks everything addressed to it.
            let unread = {
                let run = &*run;
                par::map(na, |ri| {
                    let me = self.active[ri];
                    let mut out = vec![];
                    if run.corrupt(me) {
                        return out;
                    }
                    for (si, (sheaf, _)) in sheaves.iter().enumerate().filter(|x| x.0 != ri) {
                        let reads = |q: Pid| q != sheaf.from && sheaf.items.iter().any(|x| x.to.is_none_or(|to| to == q));
                        // The adversary's victim: the first honest reader.
                        let target = self.active.iter().find(|&&q| !run.corrupt(q) && reads(q)) == Some(&me);
                        for (j, item) in sheaf.items.iter().enumerate() {
                            if item.to.is_some_and(|to| to != me) {
                                continue;
                            }
                            let hidden = target && run.does(sheaf.from, Deviation::Hide(round));
                            let mut swapped = None;
                            if target && run.does(sheaf.from, Deviation::Swap(round)) && !item.body.is_empty() {
                                let mut x = item.clone();
                                x.body[0] ^= 1;
                                swapped = Some(x)
                            }
                            let path = sheaf.path(j);
                            let got = swapped.as_ref().unwrap_or(item);
                            let ok = !hidden
                                && run.board.readable(&self.session, round, sheaf.from, got, &path)
                                && well_formed(si, j, &got.body);
                            if !ok {
                                // The answer is the message itself, in public.
                                let good = !run.does(sheaf.from, Deviation::Mute)
                                    && run.board.readable(&self.session, round, sheaf.from, item, &path)
                                    && well_formed(si, j, &item.body);
                                out.push((sheaf.from, item.body.len() + path_bytes(sheaf.items.len()), good));
                            }
                        }
                    }
                    out
                })
            };
            for (ri, list) in unread.into_iter().enumerate() {
                for (from, bytes, good) in list {
                    let ok = run.admit(self.p.t, self.active[ri], from, round);
                    assert!(ok, "an honest party complains of corrupt parties only");
                    run.sent[from].board_values += bytes;
                    if !good {
                        named.insert(from);
                    }
                }
            }
            self.false_complaints(run, round, &|run, si, ri| {
                let me = self.active[ri];
                let items = &sheaves[si].0.items;
                if let Some(x) = items.iter().find(|x| x.to.is_none_or(|q| q == me)) {
                    run.sent[self.active[si]].board_values += x.body.len() + path_bytes(items.len())
                }
            });
            if !named.is_empty() {
                return Err(Stop::Named(named));
            }
        }
        if let Some(log) = &mut run.log {
            for (s, _) in &sheaves {
                log.extend(s.items.iter().map(|i| (round, s.from, i.clone())))
            }
        }
        Ok(sheaves.into_iter().map(|s| s.0.items).collect())
    }

    /// Open the words of degree 2t whose shares are `q` (by active party):
    /// party k reconstructs the k-th slice from 2t + 1 shares and publishes
    /// it. Unchecked until round 7.
    fn open_words<F: Gf>(&self, run: &mut Run, round: u32, q: &[Vec<F::E>]) -> Result<Vec<F::E>, Stop> {
        let (na, t) = (self.na(), self.p.t);
        let len = q[0].len();
        let step = len.div_ceil(na);
        let slice = |k: usize| (k * step).min(len)..((k + 1) * step).min(len);
        let outs = par::map(na, |i| {
            (1..=2 * t)
                .map(|d| {
                    let k = (i + na - d) % na;
                    Item {
                        to: Some(self.active[k]),
                        body: F::pack(&q[i][slice(k)]),
                    }
                })
                .collect()
        });
        let got = self.exchange::<F>(run, round, outs, &|i, j| slice((i + na - j - 1) % na).len())?;
        let outs = par::map(na, |k| {
            let senders: Vec<usize> = (0..=2 * t).map(|d| (k + d) % na).collect();
            let rows: Vec<Vec<F::E>> = senders
                .iter()
                .enumerate()
                .map(|(d, &i)| match d {
                    0 => q[k][slice(k)].to_vec(),
                    // Only a corrupt k can be here with a malformed message:
                    // it did not complain, and goes on with zeros.
                    d => F::unpack(&got[i][d - 1].body, slice(k).len()).unwrap_or_else(|| vec![F::E::default(); slice(k).len()]),
                })
                .collect();
            let pts: Vec<F::E> = senders.iter().map(|&i| point::<F>(self.active[i])).collect();
            let w = lagrange::<F>(&pts, &[F::E::default()]);
            let mut z = vec![vec![F::E::default(); slice(k).len()]];
            matmul::<F>(&mut z, &|_, j| w[0][j], &rows.iter().map(|r| &r[..]).collect::<Vec<_>>());
            vec![Item {
                to: None,
                body: F::pack(&z[0]),
            }]
        });
        let got = self.exchange::<F>(run, round + 1, outs, &|k, _| slice(k).len())?;
        Ok((0..na).flat_map(|k| F::unpack(&got[k][0].body, slice(k).len()).unwrap()).collect())
    }

    /// Rounds 2 to the check, for every party at once, from the deals.
    pub fn compute<F: Gf>(&self, run: &mut Run, inbox: &[Vec<Share<F>>], coins: &[Hash], commits: &[Vec<u8>]) -> Result<Vec<Stock<F>>, Stop> {
        let p = self.p;
        let na = self.na();
        let rounds = p.rounds();
        let [s, r, d, _] = self.parts::<F>();
        let keep = p.outputs();
        // Mix the dealers' sharings.
        struct Mixed<F: Gf> {
            singles: Vec<F::E>,
            low: Vec<F::E>,
            high: Vec<F::E>,
        }
        let powers: Vec<Vec<F::E>> = (0..keep)
            .map(|m| self.active.iter().map(|&q| F::pow(point::<F>(q), m)).collect())
            .collect();
        let mix = |rows: Vec<&[F::E]>, len: usize, want: usize| -> Vec<F::E> {
            let mut out = vec![vec![F::E::default(); len]; keep];
            matmul::<F>(&mut out, &|i, j| powers[i][j], &rows);
            let mut all = out.concat();
            all.truncate(want);
            all
        };
        let mixed: Vec<Mixed<F>> = par::map(na, |i| Mixed {
            singles: mix(inbox.iter().map(|x| &x[i].low[..s]).collect(), s, p.singles()),
            low: mix(inbox.iter().map(|x| &x[i].low[s + r..s + r + d]).collect(), d, p.pairs()),
            high: mix(inbox.iter().map(|x| &x[i].high[..d]).collect(), d, p.pairs()),
        });
        // Coins.
        let (kc, ks) = (p.coins(), p.sampler_words());
        let q1 = par::map(na, |i| {
            let mut q = mixed[i].high[..kc].to_vec();
            let r = &mixed[i].low[..kc];
            F::hadamard(&mut q, r, r);
            q
        });
        let a = self.open_words::<F>(run, COIN_SHARES, &q1)?;
        // A value with no root is some party's lie; the check will fail.
        let roots: Vec<F::E> = a.iter().map(|&a| F::artin_schreier(a).unwrap_or_default()).collect();
        let bits = par::map(na, |i| {
            let mut s = roots.clone();
            F::add_assign(&mut s, &mixed[i].low[..kc]);
            s
        });
        // The permutation matrices: a coin per switch, or the sampler.
        let (qs, zs, q, short) = if p.block == 2 {
            (vec![vec![]; na], vec![], bits, false)
        } else if p.block == 4 {
            let low: Vec<&[F::E]> = mixed.iter().map(|m| &m.low[kc..kc + ks]).collect();
            let high: Vec<&[F::E]> = mixed.iter().map(|m| &m.high[kc..kc + ks]).collect();
            self.sample::<F>(run, &low, &high, &bits)?
        } else {
            let low: Vec<&[F::E]> = mixed.iter().map(|m| &m.low[kc..kc + ks]).collect();
            let high: Vec<&[F::E]> = mixed.iter().map(|m| &m.high[kc..kc + ks]).collect();
            self.sample_16::<F>(run, &low, &high, &bits)?
        };
        // Products: w_i = sum_k Q_ik v_k, opened masked.
        let (kappa, lw) = (p.kappa(), p.layers * p.width);
        let qv = par::map(na, |i| {
            let mut out = mixed[i].high[kc + ks..].to_vec();
            for l in 0..p.limbs {
                for layer in 0..p.layers {
                    for x in 0..kappa {
                        let at = ((l * p.layers + layer) * kappa + x) * p.width;
                        let dst = &mut out[at..at + p.width];
                        for k in 0..kappa {
                            let qa = (layer * kappa * kappa + x * kappa + k) * p.width;
                            let va = ((l * p.layers + layer) * kappa + k) * p.width;
                            F::hadamard(dst, &q[i][qa..qa + p.width], &mixed[i].singles[va..va + p.width]);
                        }
                    }
                }
            }
            out
        });
        debug_assert_eq!(qv[0].len(), p.limbs * lw * kappa);
        let z = self.open_words::<F>(run, rounds.product_shares, &qv)?;
        // Challenge.
        let outs = coins.iter().map(|c| vec![Item { to: None, body: c.to_vec() }]).collect();
        let shown = self.exchange::<F>(run, rounds.reveal, outs, &|_, _| usize::MAX)?;
        let mut all = vec![];
        let mut named = BTreeSet::new();
        for (i, items) in shown.iter().enumerate() {
            let c: Hash = items[0].body[..].try_into().unwrap();
            if commitment(&self.session, self.active[i], &c) != commits[i] {
                named.insert(self.active[i]);
            }
            all.extend(c);
        }
        if !named.is_empty() {
            return Err(Stop::Named(named));
        }
        let challenge = challenge(&self.session, &all);
        let singles = Combine::<F>::new(&challenge, b"singles", r, na, s);
        let pairs = Combine::<F>::new(&challenge, b"pairs", r, na, d);
        let coin_words = Combine::<F>::new(&challenge, b"coin-words", r, 1, kc);
        let product_words = Combine::<F>::new(&challenge, b"product-words", r, 1, p.masks());
        let sampler_words = (ks > 0).then(|| Combine::<F>::new(&challenge, b"sampler-words", r, 1, ks));
        let opened = |j: usize, coin: &[F::E], sampler: &[F::E], product: &[F::E]| {
            let mut x = F::add(coin_words.apply(j, &[coin]), product_words.apply(j, &[product]));
            if let Some(c) = &sampler_words {
                x = F::add(x, c.apply(j, &[sampler]));
            }
            x
        };
        let outs = par::map(na, |i| {
            let get = |f: &dyn Fn(&Share<F>) -> F::E| inbox.iter().fold(F::E::default(), |x, y| F::add(x, f(&y[i])));
            let mine: Vec<Vec<&[F::E]>> = vec![
                inbox.iter().map(|x| &x[i].low[..s]).collect(),
                inbox.iter().map(|x| &x[i].low[s + r..s + r + d]).collect(),
                inbox.iter().map(|x| &x[i].high[..d]).collect(),
            ];
            let mut words = vec![];
            for j in 0..r {
                words.push(F::add(singles.apply(j, &mine[0]), get(&|x| x.low[s + j])));
                words.push(F::add(pairs.apply(j, &mine[1]), get(&|x| x.low[s + r + d + j])));
                words.push(F::add(pairs.apply(j, &mine[2]), get(&|x| x.high[d + j])));
                words.push(opened(j, &q1[i], &qs[i], &qv[i]));
            }
            vec![Item {
                to: None,
                body: F::pack(&words),
            }]
        });
        let got = self.exchange::<F>(run, rounds.check, outs, &|_, _| 4 * r)?;
        let words: Vec<Vec<F::E>> = got.iter().map(|x| F::unpack(&x[0].body, 4 * r).unwrap()).collect();
        let pts: Vec<F::E> = self.active.iter().map(|&q| point::<F>(q)).collect();
        let exact = |j: usize, c: usize, dim: usize| {
            let w: Vec<F::E> = words.iter().map(|x| x[4 * j + c]).collect();
            exact::<F>(&pts, &w, dim)
        };
        let good = (0..r).all(|j| {
            let public = opened(j, &a, &zs, &z);
            let low = exact(j, 1, p.t + 1);
            exact(j, 0, p.t + 1).is_some()
                && low.is_some()
                && low == exact(j, 2, 2 * p.t + 1)
                && exact(j, 3, 2 * p.t + 1) == Some(public)
        });
        if !good {
            return Err(Stop::Dispute);
        }
        if short {
            return Err(Stop::Short);
        }
        let stocks = mixed.into_iter().zip(q).map(|(mut m, q)| {
            let extra = m.singles.split_off(p.masks());
            let mut w = z.clone();
            F::add_assign(&mut w, &m.low[kc + ks..]);
            Stock { q, v: m.singles, w, extra }
        });
        Ok(stocks.collect())
    }

    /// B = 4: open every candidate's determinant and its three products
    /// (rounds 4, 5), keep the first invertible candidate for each block,
    /// and give every party its shares of the kept matrices' entries.
    /// `low` and `high` are each party's sampler pairs, four per candidate;
    /// `bits` its coins, six per candidate: c1, c2, a11, a12, a21, a22, with
    /// A = (a1 a2) by columns. Returns each party's sampler words, the
    /// opened values, each party's `q`, and whether there were too few
    /// invertible candidates.
    #[allow(clippy::type_complexity)]
    fn sample<F: Gf>(&self, run: &mut Run, low: &[&[F::E]], high: &[&[F::E]], bits: &[Vec<F::E>]) -> Result<(Vec<Vec<F::E>>, Vec<F::E>, Vec<Vec<F::E>>, bool), Stop> {
        let p = self.p;
        let na = self.na();
        let cands = p.candidates();
        // The images y(x) = A x + c of x = 0, 1, 2 (x = x1 + 2 x2): u_x and w_x
        // are sums of coins, so linear in the shares.
        let images = |b: &[F::E]| -> [Vec<F::E>; 6] {
            let col = |j: usize| -> Vec<F::E> { (0..cands).map(|c| b[6 * c + j]).collect() };
            let (c1, c2, a11, a12, a21, a22) = (col(0), col(1), col(2), col(3), col(4), col(5));
            let plus = |x: &[F::E], y: &[F::E]| -> Vec<F::E> { x.iter().zip(y).map(|(&x, &y)| F::add(x, y)).collect() };
            [plus(&a11, &c1), plus(&a12, &c2), plus(&a21, &c1), plus(&a22, &c2), c1, c2]
        };
        let words = par::map(na, |i| {
            let b = &bits[i];
            let col = |j: usize| -> Vec<F::E> { (0..cands).map(|c| b[6 * c + j]).collect() };
            let [u1, w1, u2, w2, u0, w0] = images(b);
            let mut det = vec![F::E::default(); cands];
            F::hadamard(&mut det, &col(2), &col(5));
            F::hadamard(&mut det, &col(3), &col(4));
            let mut prods = vec![vec![F::E::default(); cands]; 3];
            for (x, (u, w)) in [(u0, w0), (u1, w1), (u2, w2)].iter().enumerate() {
                F::hadamard(&mut prods[x], u, w);
            }
            let mut out = Vec::with_capacity(4 * cands);
            for c in 0..cands {
                // The determinant's word is masked by a sharing of zero.
                out.push(F::add(det[c], F::add(high[i][4 * c], low[i][4 * c])));
                for x in 0..3 {
                    out.push(F::add(prods[x][c], high[i][4 * c + 1 + x]));
                }
            }
            out
        });
        let z = self.open_words::<F>(run, SAMPLER_SHARES, &words)?;
        let mut kept: Vec<usize> = (0..cands).filter(|&c| z[4 * c] == F::one()).take(p.blocks()).collect();
        let short = kept.len() < p.blocks();
        // Too few: fill with others so that the rounds keep their lengths;
        // the stock is then thrown away after the check.
        let others: Vec<usize> = (0..cands).filter(|c| !kept.contains(c)).collect();
        kept.extend(others.into_iter().take(p.blocks() - kept.len()));
        let (kappa, wd) = (3, p.width);
        let q = par::map(na, |i| {
            let [u1, w1, u2, w2, u0, w0] = images(&bits[i]);
            let y = [(u0, w0), (u1, w1), (u2, w2)];
            let mut q = vec![F::E::default(); p.blocks() * kappa * kappa];
            for (bi, &c) in kept.iter().enumerate() {
                let (layer, b) = (bi / wd, bi % wd);
                for x in 0..3 {
                    let px = F::add(z[4 * c + 1 + x], low[i][4 * c + 1 + x]);
                    let (u, w) = (y[x].0[c], y[x].1[c]);
                    // Row x is the indicator of y(x): [y = (1,0)] = u + uw,
                    // [y = (0,1)] = w + uw, [y = (1,1)] = uw.
                    for (k, e) in [F::add(u, px), F::add(w, px), px].into_iter().enumerate() {
                        q[(layer * kappa * kappa + x * kappa + k) * wd + b] = e;
                    }
                }
            }
            q
        });
        Ok((words, z, q, short))
    }

    /// B = 16: exact uniform permutation-matrix sampler (`docs/horizon/05-block-shuffle.md`
    /// section 4.3 (ii)): two-round one-hot indicator tensors with zero-masked range rejection,
    /// inside-out Fisher-Yates walk over distinct field labels `alpha_0..alpha_15`, and 4-round
    /// doubling powers evaluated on the Lagrange basis `Q_{ik} = L_k(y_i)` (`i < 15, k >= 1`).
    #[allow(clippy::type_complexity)]
    fn sample_16<F: Gf>(
        &self,
        run: &mut Run,
        low: &[&[F::E]],
        high: &[&[F::E]],
        bits: &[Vec<F::E>],
    ) -> Result<(Vec<Vec<F::E>>, Vec<F::E>, Vec<Vec<F::E>>, bool), Stop> {
        let p = self.p;
        let na = self.na();
        let blocks = p.blocks();
        let ks = p.sampler_words();
        let mut qs = vec![Vec::with_capacity(ks); na];
        let mut zs = Vec::with_capacity(ks);
        let mut cur_round = SAMPLER_SHARES;
        let mut pair_at = 0usize;

        let mut open_masked = |words_unmasked: Vec<Vec<F::E>>, zero_mask: &[bool]| -> Result<(Vec<F::E>, Vec<Vec<F::E>>), Stop> {
            let len = words_unmasked[0].len();
            let masked = par::map(na, |pi| {
                let mut w = words_unmasked[pi].clone();
                for j in 0..len {
                    w[j] = F::add(w[j], high[pi][pair_at + j]);
                    if zero_mask[j] {
                        w[j] = F::add(w[j], low[pi][pair_at + j]);
                    }
                }
                w
            });
            for pi in 0..na {
                qs[pi].extend_from_slice(&masked[pi]);
            }
            let z = self.open_words::<F>(run, cur_round, &masked)?;
            cur_round += 2;
            zs.extend_from_slice(&z);
            let unmasked_deg_t = par::map(na, |pi| {
                (0..len)
                    .map(|j| {
                        if zero_mask[j] {
                            F::E::default()
                        } else {
                            F::add(z[j], low[pi][pair_at + j])
                        }
                    })
                    .collect::<Vec<_>>()
            });
            pair_at += len;
            Ok((z, unmasked_deg_t))
        };

        // Slice coin bits per Fisher-Yates step m = 1..=15.
        let mut bit_off = [0usize; 16];
        let mut cands = [0usize; 16];
        let mut widths = [0usize; 16];
        let mut cur_bit = 0usize;
        for m in 1..=15usize {
            let s = m + 1;
            widths[m] = s.next_power_of_two().ilog2() as usize;
            cands[m] = p.step_candidates(s);
            bit_off[m] = cur_bit;
            cur_bit += widths[m] * cands[m];
        }
        debug_assert_eq!(cur_bit, p.coins());
        let coin_slice = |pi: usize, m: usize, b: usize| -> &[F::E] {
            let c = cands[m];
            &bits[pi][bit_off[m] + b * c..bit_off[m] + (b + 1) * c]
        };

        // Round A: 2-bit products b0*b1 (m >= 2) and b2*b3 (m >= 8).
        let ra_len: usize = (2..=15).map(|m| if widths[m] == 4 { 2 * cands[m] } else { cands[m] }).sum();
        let ra_unmasked = par::map(na, |pi| {
            let mut out = Vec::with_capacity(ra_len);
            for m in 2..=15 {
                let c = cands[m];
                let mut p01 = vec![F::E::default(); c];
                F::hadamard(&mut p01, coin_slice(pi, m, 0), coin_slice(pi, m, 1));
                out.extend(p01);
                if widths[m] == 4 {
                    let mut p23 = vec![F::E::default(); c];
                    F::hadamard(&mut p23, coin_slice(pi, m, 2), coin_slice(pi, m, 3));
                    out.extend(p23);
                }
            }
            out
        });
        let (_, ra_t) = open_masked(ra_unmasked, &vec![false; ra_len])?;

        // Build 4-way one-hot vectors u[0..4] (m >= 2) and v[0..4] (m >= 8) per party and step.
        let four_way = |b0: &[F::E], b1: &[F::E], b01: &[F::E]| -> [Vec<F::E>; 4] {
            let c = b0.len();
            let mut u1 = b0.to_vec();
            F::add_assign(&mut u1, b01);
            let mut u2 = b1.to_vec();
            F::add_assign(&mut u2, b01);
            let u3 = b01.to_vec();
            let mut u0 = vec![F::one(); c];
            F::add_assign(&mut u0, b0);
            F::add_assign(&mut u0, b1);
            F::add_assign(&mut u0, b01);
            [u0, u1, u2, u3]
        };
        let mut u_step: Vec<Vec<[Vec<F::E>; 4]>> = vec![vec![]; 16];
        let mut v_step: Vec<Vec<[Vec<F::E>; 4]>> = vec![vec![]; 16];
        let mut at_a = 0usize;
        for m in 2..=15 {
            let c = cands[m];
            u_step[m] = (0..na)
                .map(|pi| four_way(coin_slice(pi, m, 0), coin_slice(pi, m, 1), &ra_t[pi][at_a..at_a + c]))
                .collect();
            at_a += c;
            if widths[m] == 4 {
                v_step[m] = (0..na)
                    .map(|pi| four_way(coin_slice(pi, m, 2), coin_slice(pi, m, 3), &ra_t[pi][at_a..at_a + c]))
                    .collect();
                at_a += c;
            }
        }
        debug_assert_eq!(at_a, ra_len);

        // Round B: full 3-bit / 4-bit tensor products + zero-masked rejection bits `bad`.
        let mut rb_zero = Vec::new();
        for m in 1..=15usize {
            let s = m + 1;
            let two_w = s.next_power_of_two();
            let c = cands[m];
            let tensor = match widths[m] {
                1 | 2 => 0,
                3 => 3 * c,
                4 => 9 * c,
                _ => unreachable!(),
            };
            rb_zero.extend(std::iter::repeat_n(false, tensor));
            if s < two_w {
                rb_zero.extend(std::iter::repeat_n(true, c));
            }
        }
        let rb_len = rb_zero.len();
        let rb_unmasked = par::map(na, |pi| {
            let mut out = Vec::with_capacity(rb_len);
            for m in 1..=15usize {
                let s = m + 1;
                let two_w = s.next_power_of_two();
                let c = cands[m];
                match widths[m] {
                    1 => {}
                    2 => {
                        if s < two_w {
                            // s == 3: bad = u_3.
                            out.extend_from_slice(&u_step[m][pi][3]);
                        }
                    }
                    3 => {
                        let b2 = coin_slice(pi, m, 2);
                        for a in 1..=3 {
                            let mut prod = vec![F::E::default(); c];
                            F::hadamard(&mut prod, b2, &u_step[m][pi][a]);
                            out.extend(prod);
                        }
                        if s < two_w {
                            let mut u_hi = vec![F::E::default(); c];
                            for a in (s - 4)..4 {
                                F::add_assign(&mut u_hi, &u_step[m][pi][a]);
                            }
                            let mut bad = vec![F::E::default(); c];
                            F::hadamard(&mut bad, b2, &u_hi);
                            out.extend(bad);
                        }
                    }
                    4 => {
                        for vb in 1..=3 {
                            for ua in 1..=3 {
                                let mut prod = vec![F::E::default(); c];
                                F::hadamard(&mut prod, &u_step[m][pi][ua], &v_step[m][pi][vb]);
                                out.extend(prod);
                            }
                        }
                        if s < two_w {
                            let mut bad = vec![F::E::default(); c];
                            for j in s..16 {
                                F::hadamard(&mut bad, &u_step[m][pi][j % 4], &v_step[m][pi][j / 4]);
                            }
                            out.extend(bad);
                        }
                    }
                    _ => unreachable!(),
                }
            }
            out
        });
        let (rb_z, rb_t) = open_masked(rb_unmasked, &rb_zero)?;

        // Filter kept candidates and assemble kept one-hot indicators h_step[m][pi][k][bi].
        let mut short = false;
        let mut h_step: Vec<Vec<Vec<Vec<F::E>>>> = vec![vec![]; 16];
        let mut at_b = 0usize;
        for m in 1..=15usize {
            let s = m + 1;
            let two_w = s.next_power_of_two();
            let c = cands[m];
            let tensor_off = at_b;
            let tensor_cnt = match widths[m] {
                1 | 2 => 0,
                3 => 3,
                4 => 9,
                _ => unreachable!(),
            };
            at_b += tensor_cnt * c;
            let kept: Vec<usize> = if s == two_w {
                (0..blocks).collect()
            } else {
                let bad_slice = &rb_z[at_b..at_b + c];
                at_b += c;
                let mut k: Vec<usize> = (0..c).filter(|&idx| bad_slice[idx] == F::E::default()).take(blocks).collect();
                if k.len() < blocks {
                    short = true;
                    let fill: Vec<usize> = (0..c).filter(|idx| !k.contains(idx)).take(blocks - k.len()).collect();
                    k.extend(fill);
                }
                k
            };
            let pick = |src: &[F::E]| -> Vec<F::E> { kept.iter().map(|&idx| src[idx]).collect() };
            h_step[m] = (0..na)
                .map(|pi| {
                    let full: Vec<Vec<F::E>> = match widths[m] {
                        1 => {
                            let h1 = pick(coin_slice(pi, m, 0));
                            let mut h0 = vec![F::one(); blocks];
                            F::add_assign(&mut h0, &h1);
                            vec![h0, h1]
                        }
                        2 => (0..4).map(|a| pick(&u_step[m][pi][a])).collect(),
                        3 => {
                            let u: Vec<Vec<F::E>> = (0..4).map(|a| pick(&u_step[m][pi][a])).collect();
                            let b2 = pick(coin_slice(pi, m, 2));
                            let p_hi: Vec<Vec<F::E>> = (0..3)
                                .map(|idx| pick(&rb_t[pi][tensor_off + idx * c..tensor_off + (idx + 1) * c]))
                                .collect();
                            let mut h4 = b2;
                            for p_a in &p_hi {
                                F::add_assign(&mut h4, p_a);
                            }
                            let mut h = vec![vec![F::E::default(); blocks]; 8];
                            h[0] = u[0].clone();
                            F::add_assign(&mut h[0], &h4);
                            h[4] = h4;
                            for a in 1..=3 {
                                let p_a = p_hi[a - 1].clone();
                                let mut ha = u[a].clone();
                                F::add_assign(&mut ha, &p_a);
                                h[4 + a] = p_a;
                                h[a] = ha;
                            }
                            h
                        }
                        4 => {
                            let u: Vec<Vec<F::E>> = (0..4).map(|a| pick(&u_step[m][pi][a])).collect();
                            let v: Vec<Vec<F::E>> = (0..4).map(|b| pick(&v_step[m][pi][b])).collect();
                            let mut h = vec![vec![F::E::default(); blocks]; 16];
                            for vb in 1..=3 {
                                for ua in 1..=3 {
                                    let idx = (vb - 1) * 3 + (ua - 1);
                                    h[ua + 4 * vb] = pick(&rb_t[pi][tensor_off + idx * c..tensor_off + (idx + 1) * c]);
                                }
                            }
                            for ua in 1..=3 {
                                let mut row = u[ua].clone();
                                for vb in 1..=3 {
                                    F::add_assign(&mut row, &h[ua + 4 * vb]);
                                }
                                h[ua] = row;
                            }
                            for vb in 1..=3 {
                                let mut row = v[vb].clone();
                                for ua in 1..=3 {
                                    F::add_assign(&mut row, &h[ua + 4 * vb]);
                                }
                                h[4 * vb] = row;
                            }
                            let mut row0 = vec![F::one(); blocks];
                            for h_j in &h[1..16] {
                                F::add_assign(&mut row0, h_j);
                            }
                            h[0] = row0;
                            h
                        }
                        _ => unreachable!(),
                    };
                    full.into_iter().take(s).collect()
                })
                .collect();
        }
        debug_assert_eq!(at_b, rb_len);

        // Inside-out Fisher-Yates walk on labels alpha_k = F::el(k), k = 0..15.
        // Step m = 1 needs 0 products because y_0 = alpha_0 = 0 and alpha_1 = 1.
        let mut y: Vec<Vec<Vec<F::E>>> = (0..na)
            .map(|pi| {
                let mut rows = vec![vec![F::E::default(); blocks]; 16];
                rows[0] = h_step[1][pi][0].clone();
                rows[1] = h_step[1][pi][1].clone();
                rows
            })
            .collect();
        for m in 2..=15 {
            let alpha_m = F::el(m);
            let fy_len = m * blocks;
            let fy_unmasked = par::map(na, |pi| {
                let mut out = Vec::with_capacity(fy_len);
                for k in 0..m {
                    let mut pk = vec![F::E::default(); blocks];
                    F::hadamard(&mut pk, &h_step[m][pi][k], &y[pi][k]);
                    out.extend(pk);
                }
                out
            });
            let (_, fy_t) = open_masked(fy_unmasked, &vec![false; fy_len])?;
            for pi in 0..na {
                let mut ym = vec![F::E::default(); blocks];
                F::axpy(&mut ym, alpha_m, &h_step[m][pi][m]);
                for k in 0..m {
                    let pk = &fy_t[pi][k * blocks..(k + 1) * blocks];
                    F::add_assign(&mut ym, pk);
                    F::add_assign(&mut y[pi][k], pk);
                    F::axpy(&mut y[pi][k], alpha_m, &h_step[m][pi][k]);
                }
                y[pi][m] = ym;
            }
        }

        // 4-round doubling powers y_i^2..y_i^15 for rows i = 0..14 (row 15 is free).
        let row_blocks = 15 * blocks;
        let mut pow: Vec<Vec<Vec<F::E>>> = vec![vec![vec![]; na]; 16];
        for pi in 0..na {
            let mut y1 = Vec::with_capacity(row_blocks);
            for i in 0..15 {
                y1.extend_from_slice(&y[pi][i]);
            }
            pow[1][pi] = y1;
        }
        for &(base, count) in &[(1usize, 1usize), (2, 2), (4, 4), (8, 7)] {
            let plen = count * row_blocks;
            let p_unmasked = par::map(na, |pi| {
                let mut out = Vec::with_capacity(plen);
                for e in 1..=count {
                    let mut prod = vec![F::E::default(); row_blocks];
                    F::hadamard(&mut prod, &pow[e][pi], &pow[base][pi]);
                    out.extend(prod);
                }
                out
            });
            let (_, p_t) = open_masked(p_unmasked, &vec![false; plen])?;
            for e in 1..=count {
                for pi in 0..na {
                    pow[base + e][pi] = p_t[pi][(e - 1) * row_blocks..e * row_blocks].to_vec();
                }
            }
        }
        debug_assert_eq!(pair_at, ks);
        debug_assert_eq!(cur_round, p.rounds().product_shares);

        // Precompute Lagrange basis polynomials L_k(Y) for k = 1..15 on alpha_0..alpha_15.
        let lag: Vec<[F::E; 16]> = (1..16)
            .map(|k| {
                let ak = F::el(k);
                let mut poly = [F::E::default(); 16];
                poly[0] = F::one();
                let mut deg = 0usize;
                for j in (0..16).filter(|&j| j != k) {
                    let aj = F::el(j);
                    let inv = F::inv(F::add(ak, aj));
                    let mut next = [F::E::default(); 16];
                    for d in 0..=deg {
                        next[d] = F::add(next[d], F::mul(poly[d], F::mul(aj, inv)));
                        next[d + 1] = F::add(next[d + 1], F::mul(poly[d], inv));
                    }
                    poly = next;
                    deg += 1;
                }
                debug_assert_eq!(poly[0], F::E::default());
                poly
            })
            .collect();

        let (kappa, wd) = (15usize, p.width);
        let q = par::map(na, |pi| {
            let mut q = vec![F::E::default(); blocks * kappa * kappa];
            for i in 0..kappa {
                for (k_idx, poly) in lag.iter().enumerate() {
                    let mut entry = vec![F::E::default(); blocks];
                    for e in 1..=15 {
                        F::axpy(&mut entry, poly[e], &pow[e][pi][i * blocks..(i + 1) * blocks]);
                    }
                    for (bi, &val) in entry.iter().enumerate() {
                        let (layer, b) = (bi / wd, bi % wd);
                        q[(layer * kappa * kappa + i * kappa + k_idx) * wd + b] = val;
                    }
                }
            }
            q
        });
        Ok((qs, zs, q, short))
    }

    /// For a test that enters after the deal: every party's first root of
    /// the chain, over a stand-in deal.
    #[cfg(test)]
    pub(crate) fn dealt(&self, run: &mut Run) {
        for &me in &self.active {
            let sheaf = Sheaf::new(&self.session, DEAL, me, vec![Item { to: None, body: vec![] }]);
            run.board.post(self.pki, &self.session, sheaf.sign(self.pki, &self.session, self.chain()));
        }
    }

    /// One attempt from the parties' seeds.
    fn execute<F: Gf>(&self, seeds: &[Hash], run: &mut Run) -> Result<Vec<Stock<F>>, Stop> {
        let (inbox, commits) = self.deal::<F>(seeds, run)?;
        let coins: Vec<Hash> = seeds.iter().map(coin).collect();
        self.compute(run, &inbox, &coins, &commits)
    }

    /// Whom a failed check blames. Every party publishes its seed; the
    /// first round in which a signed root is not the recomputed one names
    /// its signers.
    fn dispute<F: Gf>(&self, seeds: &[Hash], live: &mut Run) -> BTreeSet<Pid> {
        let mut silent = BTreeSet::new();
        let shown: Vec<Hash> = self
            .active
            .iter()
            .zip(seeds)
            .map(|(&me, s)| {
                live.sent[me].board_values += 32;
                live.sent[me].board_roots += ROOT;
                if live.does(me, Deviation::Hush) {
                    silent.insert(me);
                }
                if live.does(me, Deviation::Lie) { sha3_256(&[b"another", s]) } else { *s }
            })
            .collect();
        if !silent.is_empty() {
            return silent;
        }
        let mut replay = Run::new(self.p.n, false, None);
        // The replay cannot fail: it is an honest run.
        let _ = self.execute::<F>(&shown, &mut replay);
        for (round, heads) in &replay.heads {
            let wrong: BTreeSet<Pid> = self
                .active
                .iter()
                .zip(heads)
                .filter(|&(&q, h)| live.board.head(*round, q) != Some(*h))
                .map(|(&q, _)| q)
                .collect();
            if !wrong.is_empty() {
                return wrong;
            }
        }
        unreachable!("a failed check is a deviation in some signed message")
    }
}

fn derive_low<F: Gf>(pair: &Hash, len: usize) -> Vec<F::E> {
    Stream::new(b"low", &[pair]).elements::<F>(len)
}
fn derive_high<F: Gf>(pair: &Hash, len: usize) -> Vec<F::E> {
    Stream::new(b"high", &[pair]).elements::<F>(len)
}

/// The constant of a word that lies exactly on a polynomial of degree
/// below dim.
fn exact<F: Gf>(pts: &[F::E], word: &[F::E], dim: usize) -> Option<F::E> {
    let targets: Vec<F::E> = pts[dim..].iter().copied().chain([F::E::default()]).collect();
    let w = lagrange::<F>(&pts[..dim], &targets);
    let at = |i: usize| F::dot(&w[i], &word[..dim]);
    (0..pts.len() - dim).all(|i| at(i) == word[dim + i]).then(|| at(pts.len() - dim))
}

/// Run attempts until one succeeds. `secrets` are the validators' private
/// seeds; an attempt's seed is derived from one and the attempt's session.
/// `active` are the validators not yet excluded. None if more than t would
/// have to be excluded, which t corrupt validators cannot cause. An attempt
/// with too few invertible candidates (`Stop::Short`, probability at most
/// 2^-40) blames nobody and is followed by another.
pub fn prepare<F: Gf>(p: Params, pki: &Pki, tag: &[u8], secrets: &[Hash], active: &[Pid], adv: &Adversary) -> Option<Prepared<F>> {
    assert!(p.n > 3 * p.t && p.t > 0 && p.n < 1 << F::W && pki.len() == p.n);
    assert!(active.is_sorted() && p.blocks() > 0 && p.limbs > 0 && matches!(p.block, 2 | 4 | 16));
    let mut active = active.to_vec();
    let mut attempts = vec![];
    let mut sent = vec![Sent::default(); p.n];
    let committee = pki.identity();
    while active.len() >= p.n - p.t {
        // B = 2 keeps the session it had before blocks of four existed.
        let four: &[usize] = if p.block == 2 { &[] } else { &[p.block, p.width] };
        let shape: Vec<u8> = [p.n, p.t, p.blocks(), p.limbs, p.extra, F::W, attempts.len()]
            .iter()
            .chain(four)
            .chain(&active)
            .flat_map(|&x| (x as u64).to_le_bytes())
            .collect();
        let session = sha3_256(&[b"pqtr/shuffle/v1/prep", &committee, &sha3_256(&[tag]), &shape]);
        let ctx = Ctx {
            p,
            pki,
            active: active.clone(),
            session,
        };
        let seeds: Vec<Hash> = active.iter().map(|&q| attempt_seed(&secrets[q], &session)).collect();
        let mut run = Run::new(p.n, true, Some(adv));
        let result = ctx.execute::<F>(&seeds, &mut run);
        let disputed = matches!(result, Err(Stop::Dispute));
        let blamed = match &result {
            Ok(_) => BTreeSet::new(),
            Err(Stop::Named(who)) => who.clone(),
            Err(Stop::Dispute) => ctx.dispute::<F>(&seeds, &mut run),
            Err(Stop::Short) => BTreeSet::new(),
        };
        for (a, b) in sent.iter_mut().zip(&run.sent) {
            *a += *b
        }
        attempts.push(Attempt {
            session,
            active: active.clone(),
            blamed: blamed.iter().copied().collect(),
            complaints: run.complaints,
            disputed,
            short: matches!(result, Err(Stop::Short)),
        });
        if let Ok(stocks) = result {
            let mut stock: Vec<Option<Stock<F>>> = (0..p.n).map(|_| None).collect();
            for (s, &q) in stocks.into_iter().zip(&active) {
                stock[q] = Some(s)
            }
            return Some(Prepared {
                stock,
                attempts,
                sent,
                session,
            });
        }
        active.retain(|q| !blamed.contains(q));
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use Deviation::*;

    pub fn secrets(n: usize) -> Vec<Hash> {
        (0..n).map(|i| sha3_256(&[b"test secret", &[i as u8]])).collect()
    }
    /// The secrets of a sharing that must be exact at the active parties.
    pub fn read<F: Gf>(stock: &[Option<Stock<F>>], t: usize, f: impl Fn(&Stock<F>) -> &Vec<F::E>) -> Vec<F::E> {
        let who: Vec<usize> = (0..stock.len()).filter(|&i| stock[i].is_some()).collect();
        let rows: Vec<&Vec<F::E>> = who.iter().map(|&i| f(stock[i].as_ref().unwrap())).collect();
        let pts: Vec<F::E> = who.iter().map(|&i| point::<F>(i)).collect();
        (0..rows[0].len())
            .map(|c| {
                let w: Vec<F::E> = rows.iter().map(|r| r[c]).collect();
                exact::<F>(&pts, &w, t + 1).expect("an exact sharing")
            })
            .collect()
    }
    /// The permutation of every block, layer by layer, from the opened
    /// entries of `q`: each block's matrix, completed by its row and column
    /// sums, must be a permutation matrix. Row i of a block's matrix is the
    /// indicator of sigma(i).
    pub fn perms<F: Gf>(block: usize, width: usize, q: &[F::E]) -> Vec<Vec<u8>> {
        let kappa = block - 1;
        let layers = q.len() / (kappa * kappa * width);
        assert_eq!(q.len(), layers * kappa * kappa * width);
        let mut out = vec![];
        for layer in 0..layers {
            for b in 0..width {
                let mut m = vec![vec![F::E::default(); block]; block];
                for i in 0..kappa {
                    for k in 0..kappa {
                        m[i][k + 1] = q[(layer * kappa * kappa + i * kappa + k) * width + b];
                    }
                    m[i][0] = (1..block).fold(F::one(), |x, k| F::add(x, m[i][k]));
                }
                for k in 0..block {
                    m[kappa][k] = (0..kappa).fold(F::one(), |x, i| F::add(x, m[i][k]));
                }
                let sigma: Vec<u8> = m
                    .iter()
                    .map(|row| {
                        assert!(row.iter().all(|&e| F::val(e) < 2), "entries are bits");
                        let ones: Vec<usize> = (0..block).filter(|&k| F::val(row[k]) == 1).collect();
                        assert_eq!(ones.len(), 1, "one 1 per row");
                        ones[0] as u8
                    })
                    .collect();
                let mut seen = sigma.clone();
                seen.sort_unstable();
                assert_eq!(seen, (0..block as u8).collect::<Vec<_>>(), "a permutation matrix");
                out.push(sigma);
            }
        }
        out
    }
    /// The stock's permutations, after checking that every product is
    /// sum_k Q_ik v_k.
    fn check<F: Gf>(p: Params, got: &Prepared<F>) -> Vec<Vec<u8>> {
        let q = read(&got.stock, p.t, |x| &x.q);
        let v = read(&got.stock, p.t, |x| &x.v);
        let w = read(&got.stock, p.t, |x| &x.w);
        let extra = read(&got.stock, p.t, |x| &x.extra);
        let kappa = p.kappa();
        assert_eq!((q.len(), v.len(), w.len(), extra.len()), (p.blocks() * kappa * kappa, p.masks(), p.masks(), p.extra));
        for l in 0..p.limbs {
            for layer in 0..p.layers {
                for i in 0..kappa {
                    for b in 0..p.width {
                        let want = (0..kappa).fold(F::E::default(), |x, k| {
                            let qe = q[(layer * kappa * kappa + i * kappa + k) * p.width + b];
                            F::add(x, F::mul(qe, v[((l * p.layers + layer) * kappa + k) * p.width + b]))
                        });
                        assert_eq!(w[((l * p.layers + layer) * kappa + i) * p.width + b], want);
                    }
                }
            }
        }
        perms::<F>(p.block, p.width, &q)
    }
    const P: Params = Params { n: 7, t: 2, block: 2, layers: 5, width: 8, limbs: 3, extra: 11, short: 40 };
    const P4: Params = Params { n: 7, t: 2, block: 4, layers: 3, width: 4, limbs: 3, extra: 11, short: 40 };
    const R2: Rounds = Rounds::of(2);
    const R4: Rounds = Rounds::of(4);
    fn run(p: Params, acts: &[(Pid, Deviation)]) -> Prepared<G8> {
        let pki = Pki::new(&[3; 32], p.n);
        let all: Vec<Pid> = (0..p.n).collect();
        let got = prepare::<G8>(p, &pki, b"test", &secrets(p.n), &all, &Adversary { acts: acts.to_vec() }).unwrap();
        check(p, &got);
        // Whatever happened, only corrupt parties were named, and every
        // failed attempt named one.
        let (last, failed) = got.attempts.split_last().unwrap();
        assert!(last.blamed.is_empty() && failed.iter().filter(|a| !a.short).count() <= p.t);
        assert!(failed.iter().all(|a| !a.short || a.blamed.is_empty()));
        let sessions: BTreeSet<Hash> = got.attempts.iter().map(|a| a.session).collect();
        assert_eq!(sessions.len(), got.attempts.len());
        for a in failed.iter().filter(|a| !a.short) {
            assert!(!a.blamed.is_empty());
            assert!(a.blamed.iter().all(|b| acts.iter().any(|x| x.0 == *b)), "{acts:?} blamed {:?}", a.blamed);
        }
        got
    }

    #[test]
    fn prep_gives_bits_and_products() {
        let got = run(P, &[]);
        assert_eq!(got.attempts.len(), 1);
        assert!(got.attempts[0].complaints.is_empty());
        // n = 3t + 2: one more validator than t needs.
        let p = Params { n: 8, ..P };
        assert_eq!(run(p, &[]).attempts.len(), 1);
        for dev in [Deal, Link, Wrong(COIN_VALUES), Wrong(R2.product_shares), Wrong(R2.check), Silent(R2.reveal)] {
            assert_eq!(run(p, &[(7, dev)]).attempts[0].blamed, vec![7], "{dev:?}");
        }
        // Larger, and in the other field: about half the coins are ones.
        let p = Params { n: 10, t: 3, layers: 1, width: 4000, limbs: 1, extra: 1, ..P };
        assert_eq!(p.short, 40);
        let pki = Pki::new(&[3; 32], p.n);
        let got = prepare::<G10>(p, &pki, b"test", &secrets(p.n), &(0..10).collect::<Vec<_>>(), &Adversary::default()).unwrap();
        let ones = check(p, &got).into_iter().filter(|s| s[0] == 1).count();
        assert!((1800..2200).contains(&ones), "{ones}");
    }

    /// Blocks of four: every block gets a permutation matrix and its
    /// products, at n = 3t + 1 and 3t + 2, and a deviation in the sampler's
    /// rounds names its author. Validator 0 publishes the first slice of the
    /// sampler's values, which begins with a determinant: `Wrong` turns a
    /// singular candidate into an invertible one or back, and the check
    /// catches it.
    #[test]
    fn prep_samples_permutation_matrices_of_four() {
        for n in [7, 8] {
            let p = Params { n, ..P4 };
            let got = run(p, &[]);
            assert_eq!(got.attempts.len(), 1);
            assert!(p.candidates() > p.blocks());
            for (who, dev) in [(0, Wrong(SAMPLER_VALUES)), (1, Wrong(SAMPLER_SHARES)), (2, Silent(SAMPLER_SHARES)), (3, Silent(SAMPLER_VALUES)), (4, Short(SAMPLER_VALUES)), (5, Wrong(R4.product_values)), (6, Silent(R4.check))] {
                let got = run(p, &[(who, dev)]);
                assert_eq!(got.attempts.len(), 2, "{dev:?}");
                assert_eq!(got.attempts[0].blamed, vec![who], "{dev:?}");
            }
        }
        assert_eq!(R4.total, 9);
    }

    /// The sampler is uniform on S_4: 2,400 blocks over the 24
    /// permutations, chi-square below its 1 - 10^-6 point (23 degrees of
    /// freedom: 70.5).
    #[test]
    fn prep_permutations_of_four_are_uniform() {
        let p = Params { n: 4, t: 1, layers: 2, width: 1200, limbs: 1, extra: 1, ..P4 };
        let pki = Pki::new(&[3; 32], p.n);
        let got = prepare::<G8>(p, &pki, b"test", &secrets(p.n), &(0..4).collect::<Vec<_>>(), &Adversary::default()).unwrap();
        let mut count: BTreeMap<Vec<u8>, f64> = BTreeMap::new();
        for s in check(p, &got) {
            *count.entry(s).or_default() += 1.0;
        }
        assert_eq!(count.len(), 24);
        let stat: f64 = count.values().map(|c| (c - 100.0).powi(2) / 100.0).sum();
        assert!(stat < 70.5, "{stat}");
    }

    /// The number of candidates: P[Binomial(K, 3/8) < blocks] <= 2^-short,
    /// computed here by summing the binomial lower tail in logarithms.
    #[test]
    fn prep_draws_enough_candidates() {
        let tail = |k: usize, n: usize| -> f64 {
            let lp = (0.375f64).ln();
            let lq = (0.625f64).ln();
            let mut lf = vec![0.0f64; k + 1];
            for i in 1..=k {
                lf[i] = lf[i - 1] + (i as f64).ln();
            }
            (0..n).map(|x| (lf[k] - lf[x] - lf[k - x] + x as f64 * lp + (k - x) as f64 * lq).exp()).sum::<f64>()
        };
        for (blocks, short) in [(1, 40), (12, 40), (500, 40), (30720, 40), (12, 1), (100, 10)] {
            let p = Params { layers: 1, width: blocks, short, ..P4 };
            let k = p.candidates();
            assert!(tail(k, blocks) <= 2f64.powi(-(short as i32)), "{blocks} {short}: {k}");
            assert!(k as f64 >= blocks as f64 * 8.0 / 3.0);
        }
        assert_eq!(Params { layers: 1, width: 7, ..P }.candidates(), 7);
    }

    /// With too few invertible candidates the attempt is repeated and nobody
    /// is blamed. At short = 0 nothing is promised and K = floor(8n/3) + 1,
    /// so about every other attempt is short.
    #[test]
    fn prep_short_attempts_blame_nobody() {
        let p = Params { short: 0, ..P4 };
        assert_eq!(p.candidates(), 33);
        let mut shorts = 0;
        for i in 0..8u8 {
            let pki = Pki::new(&[3; 32], p.n);
            let got = prepare::<G8>(p, &pki, &[b'x', i], &secrets(p.n), &(0..7).collect::<Vec<_>>(), &Adversary::default()).unwrap();
            check(p, &got);
            let (last, failed) = got.attempts.split_last().unwrap();
            assert!(!last.short && last.blamed.is_empty());
            assert!(failed.iter().all(|a| a.short && a.blamed.is_empty() && !a.disputed));
            shorts += failed.len();
        }
        assert!(shorts > 0);
    }

    /// Every deviation that breaks an attempt names exactly its author in
    /// that attempt, and the next one completes without it.
    #[test]
    fn prep_deviations_name_their_author() {
        for (who, dev, disputed) in [
            (0, Deal, true),
            (6, Link, true),
            (3, Garble, true),
            (3, Bluff, false),
            (1, Wrong(COIN_SHARES), true),
            (2, Wrong(COIN_VALUES), true),
            (4, Wrong(R2.product_shares), true),
            (5, Wrong(R2.product_values), true),
            (3, Wrong(R2.reveal), false),
            (0, Wrong(R2.check), true),
            (0, Short(COIN_SHARES), false),
            (1, Short(R2.product_values), false),
            (2, Short(R2.reveal), false),
            (3, Short(R2.check), false),
            (0, Silent(DEAL), false),
            (1, Silent(COIN_SHARES), false),
            (2, Silent(COIN_VALUES), false),
            (3, Silent(R2.product_shares), false),
            (4, Silent(R2.product_values), false),
            (5, Silent(R2.reveal), false),
            (6, Silent(R2.check), false),
        ] {
            let got = run(P, &[(who, dev)]);
            assert_eq!(got.attempts.len(), 2, "{dev:?}");
            assert_eq!(got.attempts[0].blamed, vec![who], "{dev:?}");
            assert_eq!(got.attempts[0].disputed, disputed, "{dev:?}");
            assert!(got.stock[who].is_none());
        }
    }

    /// Undelivered or replaced messages are published on complaint and cost
    /// no attempt; whoever does not answer is named. A false complaint
    /// costs its victims an answer and nothing else, and stops at t.
    #[test]
    fn prep_complaints_are_settled_on_the_board() {
        for p in [P, P4] {
            for round in 1..=p.rounds().total as u32 {
                for dev in [Hide(round), Swap(round)] {
                    let got = run(p, &[(4, dev)]);
                    assert_eq!(got.attempts.len(), 1, "{dev:?}");
                    assert_eq!(got.attempts[0].complaints, vec![(0, 4, round)], "{dev:?}");
                    let got = run(p, &[(4, dev), (4, Mute)]);
                    assert_eq!(got.attempts[0].blamed, vec![4], "{dev:?}");
                    assert!(!got.attempts[0].disputed);
                }
                let quiet = run(p, &[]);
                let got = run(p, &[(4, Complain(round))]);
                assert_eq!(got.attempts.len(), 1);
                assert_eq!(got.attempts[0].complaints, vec![(4, 0, round), (4, 1, round)]);
                assert!(got.sent[0].board_values > quiet.sent[0].board_values);
                assert_eq!(got.sent[2], quiet.sent[2]);
                assert_eq!(got.stock, quiet.stock);
            }
        }
    }

    #[test]
    fn prep_disputes_name_liars_and_the_silent() {
        // A false seed does not regenerate the deal root.
        assert_eq!(run(P, &[(1, Wrong(R2.check)), (1, Lie)]).attempts[0].blamed, vec![1]);
        assert_eq!(run(P, &[(1, Wrong(R2.check)), (1, Hush)]).attempts[0].blamed, vec![1]);
        // Nothing can be recomputed without a seed, so whoever keeps it back
        // is named, whether or not it broke the check.
        assert_eq!(run(P, &[(1, Wrong(COIN_VALUES)), (5, Hush)]).attempts[0].blamed, vec![5]);
        // An accomplice that lies about its seed takes the blame first; the
        // other follows in the next attempt.
        let got = run(P, &[(1, Wrong(COIN_VALUES)), (5, Lie)]);
        assert_eq!(got.attempts[0].blamed, vec![5]);
        assert_eq!(got.attempts[1].blamed, vec![1]);
        assert_eq!(got.attempts.len(), 3);
        // Two at once, in one round and in two.
        assert_eq!(run(P, &[(0, Deal), (3, Link)]).attempts[0].blamed, vec![0, 3]);
        let got = run(P, &[(0, Deal), (3, Wrong(R2.product_values))]);
        assert_eq!(got.attempts[0].blamed, vec![0]);
        assert_eq!(got.attempts[1].blamed, vec![3]);
    }

    /// Random pairs of corrupt parties with random deviations, up to four
    /// each. `run` checks that no honest party is named, that at most t
    /// attempts fail and that the output is right.
    #[test]
    fn prep_random_deviations_never_name_an_honest_party() {
        let p = Params { layers: 1, width: 9, limbs: 1, extra: 2, ..P };
        let mut rng = Stream::new(b"fuzz", &[]);
        let mut retried = 0;
        for _ in 0..150 {
            let a = rng.below(7) as usize;
            let b = (a + 1 + rng.below(6) as usize) % 7;
            let acts: Vec<(Pid, Deviation)> = (0..1 + rng.below(8))
                .map(|_| {
                    let r = 1 + rng.below(7);
                    let dev = match rng.below(13) {
                        0 => Deal,
                        1 => Link,
                        2 => Garble,
                        3 | 4 => Wrong(r),
                        5 => Short(r),
                        6 => Silent(r),
                        7 => Hide(r),
                        8 => Swap(r),
                        9 => Mute,
                        10 => Complain(r),
                        11 => Bluff,
                        _ => [Lie, Hush][rng.below(2) as usize],
                    };
                    (if rng.below(2) == 0 { a } else { b }, dev)
                })
                .collect();
            retried += run(p, &acts).attempts.len() - 1;
        }
        assert!(retried > 50, "{retried}");
    }

    /// A dispute publishes the seeds of its attempt: they say nothing about
    /// another attempt's. And a deal's plaintext has one length.
    #[test]
    fn prep_seeds_and_deals_are_bound_to_their_attempt() {
        assert_ne!(attempt_seed(&[1; 32], &[2; 32]), attempt_seed(&[1; 32], &[3; 32]));
        let pki = Pki::new(&[3; 32], 7);
        let ctx = Ctx { p: P4, pki: &pki, active: (0..7).collect(), session: [0; 32] };
        let run = Run::new(7, true, None);
        let deal = ctx.dealing::<G8>(2, &[5; 32], &run);
        for ri in (0..7).filter(|&r| r != 2) {
            let good = &deal.plain[ri];
            assert!(ctx.parse::<G8>(2, ri, good).is_some());
            assert_eq!(good.len(), ctx.parse_len::<G8>(2, ri));
            assert!(ctx.parse::<G8>(2, ri, &good[..good.len() - 1]).is_none());
            assert!(ctx.parse::<G8>(2, ri, &[&good[..], &[0]].concat()).is_none());
        }
    }

    /// The extraction lemma for every active set and every n - t honest
    /// dealers in it, at n = 7, t = 2: their columns of the mixing matrix
    /// are invertible, so the outputs are uniform given all other deals.
    #[test]
    fn mixing_has_full_rank_on_honest_dealers_exhaustive() {
        let (n, keep) = (7usize, 5usize);
        let mut sets = 0;
        for honest in 0u32..1 << n {
            if honest.count_ones() as usize != keep {
                continue;
            }
            let cols: Vec<usize> = (0..n).filter(|&i| honest >> i & 1 == 1).collect();
            let mut m: Vec<Vec<u8>> =
                (0..keep).map(|r| cols.iter().map(|&c| G8::pow(point::<G8>(c), r)).collect()).collect();
            for c in 0..keep {
                let p = (c..keep).find(|&r| m[r][c] != 0).expect("full rank");
                m.swap(c, p);
                let pivot = m[c].clone();
                for row in m.iter_mut().skip(c + 1) {
                    let f = G8::mul(row[c], G8::inv(pivot[c]));
                    G8::axpy(row, f, &pivot);
                }
            }
            sets += 1;
        }
        assert_eq!(sets, 21);
    }
}

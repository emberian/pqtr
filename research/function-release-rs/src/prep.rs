//! Preprocessing among the validators, actively secure with identifiable
//! abort, after pqtr-mpc (`protocol.rs`): every party's traffic in a round
//! is under one signed statement (`net`), every challenge comes from
//! commit-reveal coins drawn after everything it checks is fixed, and a
//! failed check is settled by replay. Nothing secret has been opened when a
//! check fails, so on failure every party publishes its seed and the deals
//! it received; everyone replays every party's program and blames exactly
//! the parties whose signed traffic differs from the replay. The attempt is
//! discarded and the next runs without them.
//!
//! One attempt, over the parties still active:
//! 1. **Deal.** Each dealer privately sends every other party its
//!    evaluations of independent degree-f and degree-2f polynomials with the
//!    same uniform constant, `chunks` usable pairs and one sacrificial pair
//!    per audit; and of `lone` single polynomials of degree f with one
//!    sacrificial single per audit, for the random values that are never a
//!    product's mask. It posts a commitment to a coin.
//! 2. **Reveal.** Coins are revealed. A missing or wrong reveal blames its
//!    author directly. The challenge is the hash of all reveals.
//! 3. **Audit.** Each party posts, per dealer and audit, the sacrifice plus
//!    the challenge-weighted combination of that dealer's usable pairs, and
//!    the same for its singles, or a complaint if a deal did not reach it
//!    readably. Both degrees and equal constants are checked for the pairs,
//!    degree f for the singles.
//! 4. Locally mix the dealers' pairs with a − f rows of a Vandermonde matrix
//!    over the a active dealers. At most f of them are corrupt, whoever was
//!    excluded before, so a − f honest columns exist and span the output.
//! 5. **Products and openings**, in rounds: Beaver triples and squares of
//!    random values, opened squares give random bits, indicator vectors of
//!    the comparison masks' and the tickets' random digits are built level by
//!    level, the tickets' are multiplied by their random scalars, and the
//!    all-ones comparison mask is rejected by one more product and opening.
//!    A product broadcasts the local product plus
//!    the high sharing of a fresh pair and requires an exact degree-2f word;
//!    an opening requires an exact degree-f word.
//! 6. **The products' check.** A word of degree 2f is fixed by 2f + 1
//!    honest posts. When fewer are active (an honest party was excluded as
//!    late), the corrupt parties can add a constant of their choice to any
//!    product, and the audit's test of a pair's high half is void for the
//!    same reason. So every product (x, y, z) of step 5 is checked again
//!    with openings of degree f only, which f + 1 honest posts fix. The
//!    check is Goyal and Song's (ePrint 2020/134, section 5), see
//!    [Ctx::check_products].
//!
//! A party with no readable post in a round blames itself (the board is
//! synchronous). A failed audit, word or check starts a dispute, and so does
//! a shortage of random bits: the replay tells chance from a deviation, so
//! nothing has to be argued about who can cause one. A party that claims a deal is missing while the
//! dealer committed it puts the pair on the relay list: in later attempts
//! their deals go over the board, encrypted to a key that the recipient posts
//! at the start of the attempt and erases with it, with coins from the
//! dealer's seed. There a deal cannot be lost or withheld, and the seeds that
//! a dispute publishes show what it said. The two may both be honest, if the network lost the
//! deal, so nothing about it is shown. A party in more than f pairs is
//! excluded: with private deals in time every pair holds a corrupt party, so
//! an honest one is in at most f. If they are not in time an honest party
//! may be excluded, as any late one.
//!
//! The challenge has commit-reveal bias: a coalition that withholds reveals
//! forces another attempt and is excluded for it. A false complaint, made
//! after the challenge is known, also forces one and uses up one of the
//! complainer's f pairs. So a coalition of f sees at most (f + 1)^2
//! challenges, and every audit bound is multiplied by that.
use crate::{
    draw::Draw,
    field::*,
    mask::{Mask, Scale, Shape as OrderShape},
    net::{self, Board, Item, Pid, Pki},
};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Hash, sha3_256};
use std::collections::{BTreeMap, BTreeSet};
pub(crate) mod couple;
use couple::{Moves, Trace};

#[derive(Clone)]
pub struct Triple(pub Row, pub Row, pub Row);
#[derive(Clone)]
pub struct Table {
    pub mask: Row,
    pub hi: Vec<Row>,
    pub lo: Vec<Row>,
}

/// Per validator, in the attempt that succeeded.
#[derive(Default, Debug, Clone, Copy)]
pub struct Traffic {
    /// Field elements one dealer sends point to point.
    pub private: usize,
    /// Field elements one party posts.
    pub broadcasts: usize,
    pub rounds: usize,
    pub pairs: usize,
    /// Single sharings extracted: random values that mask no product.
    pub singles: usize,
    pub products: usize,
    pub candidates: usize,
    /// Bytes of salts and paths one dealer attaches to its private messages.
    pub path_bytes: usize,
    /// Of the above, what the products' check takes: pairs, field elements
    /// posted and rounds.
    pub check_pairs: usize,
    pub check_broadcasts: usize,
    pub check_rounds: usize,
    /// Degree of the check's extension field.
    pub check_degree: usize,
}

#[derive(Default, Clone)]
pub struct Stock {
    pub triples: Vec<Triple>,
    pub tables: Vec<Table>,
    /// One per ticket, by ticket index. A ticket that brings no order takes
    /// its mask with it.
    pub masks: Vec<Mask>,
    /// Random sharings, opened as the certificate's coins.
    pub coins: Vec<Row>,
    /// Validators excluded by blame. Their positions hold no shares.
    pub absent: Vec<Pid>,
    pub traffic: Traffic,
    pub attempts: Vec<Attempt>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deviation {
    /// A deal off the dealer's polynomial at one recipient.
    Deal,
    /// The same for the first single sharing.
    Single,
    /// A deal of no elements to one recipient.
    Stub,
    /// An audit post one element short.
    Cut,
    /// High sharing of the first pair with another constant.
    Link,
    /// A wrong audit value.
    Audit,
    /// A wrong degree-2f product broadcast.
    Product,
    /// A wrong degree-f opening.
    Reveal,
    /// No coin reveal.
    Withhold,
    /// A reveal of another coin than the committed one.
    Recoin,
    /// Two coin commitments at one place under one root, and a reveal of the
    /// second.
    TwoCoins,
    /// No post in the first product round.
    Silent,
    /// A deal committed but not delivered to one party, another one in
    /// every attempt.
    Hide,
    /// A received deal claimed missing.
    Complain,
    /// A deal delivered in an honest dealer's name.
    Forge,
    /// Relayed deals encrypted with one word changed.
    Garble,
    /// A relay key that is not the seed's.
    Rekey,
    /// Together: subtract 1 from every square. Possible with at most 2f
    /// others. x^2 - 1 is zero for two values of x and not for one, so twice
    /// as many squares are dropped as by chance.
    Starve,
    /// Another seed presented in the dispute.
    Lie,
    /// No received deal presented in the dispute.
    Conceal,
    /// Together, all parties that do this: add to the first product of the
    /// first product round the polynomial that vanishes at everybody
    /// else's point. With at most 2f others the word keeps degree 2f and
    /// opens to another value.
    Falsify,
    /// The same on the first inner product of the products' check.
    FalsifyCheck,
    /// Together: the first of them deals every usable pair with a high half
    /// of another constant, and all of them move their audit posts so that
    /// the high word shows the low constant. Possible with at most 2f
    /// others.
    Mismatch,
}

/// Corrupt parties and what each does. A party not listed is honest.
#[derive(Clone, Default, Debug)]
pub struct Adversary {
    pub acts: Vec<(Pid, Deviation)>,
    /// (attempt, party): an honest party whose audit post of that attempt
    /// misses its round.
    pub late: Vec<(u64, Pid)>,
    /// (attempt, dealer, recipient): a private deal the network loses.
    pub lost: Vec<(u64, Pid, Pid)>,
}

impl Adversary {
    fn does(&self, p: Pid, d: Deviation) -> bool {
        self.acts.contains(&(p, d))
    }
    fn corrupt(&self, p: Pid) -> bool {
        self.acts.iter().any(|a| a.0 == p)
    }
    /// The first active party that does `d`.
    fn first(&self, active: &[Pid], d: Deviation) -> Option<Pid> {
        active.iter().copied().find(|&p| self.does(p, d))
    }
    /// What a party that does `d` adds to its post so that all of them
    /// together move a word's constant by `by` and keep the word on a
    /// polynomial of degree at most the number of other active parties:
    /// by Z(x) / Z(0), for Z vanishing at the others' points.
    fn shift(&self, k: Field, active: &[Pid], d: Deviation, me: Pid, by: u32) -> u32 {
        let others = active.iter().filter(|&&p| !self.does(p, d));
        let (mut at_me, mut at_zero) = (1, 1);
        for &h in others {
            at_me = k.mul(at_me, k.sub(me as u32 + 1, h as u32 + 1));
            at_zero = k.mul(at_zero, k.sub(0, h as u32 + 1));
        }
        k.mul(by, k.mul(at_me, k.inv(at_zero)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// Parties with no readable post in a round, or no valid coin reveal.
    Missing(u32),
    /// A failed audit or word in this round, settled by replay.
    Dispute(u32),
    /// Every word was exact and the products' check, opened in this round,
    /// did not hold. Settled by replay.
    Check(u32),
    /// Too many rejected candidates or zero squares: by chance, or by the
    /// parties the replay blames.
    Short,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub active: Vec<Pid>,
    pub failure: Option<Failure>,
    pub blamed: Vec<Pid>,
    pub relayed: Vec<(Pid, Pid)>,
}

/// Chunks per level of the products' check: each level takes two rounds,
/// and every chunk beyond the first costs one inner product, or two.
pub const FOLD: usize = 16;

#[derive(Clone, Copy)]
pub struct Params {
    pub k: Field,
    pub f: usize,
    pub n: usize,
    pub comparisons: usize,
    pub triples: usize,
    pub coins: usize,
    pub tickets: usize,
    pub order: OrderShape,
    /// Chunks per level of the products' check.
    pub fold: usize,
    /// Bits of the check's soundness: its error per attempt is below
    /// 2^-sound.
    pub sound: u32,
    /// Bits of the chance that an attempt runs out of random bits or
    /// candidates with everybody honest: at most 2^-chance.
    pub chance: u32,
}

/// The fewest spares s with which more than s of `need` + s independent
/// trials fail with probability at most `bound`, each failing with
/// probability q.
fn spares(need: usize, q: f64, bound: f64) -> usize {
    let enough = |s: usize| {
        let n = (need + s) as f64;
        // log P[X = i], from i = s + 1 up, summed until the terms vanish.
        let odds = (q / (1.0 - q)).ln();
        let mut term = n * (1.0 - q).ln();
        let mut sum = 0.0;
        for i in 1..=need + s {
            term += ((n - i as f64 + 1.0) / i as f64).ln() + odds;
            if i > s {
                sum += term.exp();
                // Past the mean the terms fall at least this fast.
                if sum > bound || (i as f64 > n * q && term.exp() < bound * 1e-6) {
                    break;
                }
            }
        }
        sum <= bound * (1.0 - 1e-3)
    };
    (0..).find(|&s| enough(s)).unwrap()
}

/// What the products' check of `n` products spends at `fold` chunks per
/// level: pairs (`d` per inner product), single sharings (`d` per random
/// extension element, `coins` per challenge), and the chunks of every level.
fn check_plan(n: usize, fold: usize, d: usize, coins: usize) -> (usize, usize, Vec<usize>) {
    if n == 0 {
        // The coins of the weights are opened whatever follows.
        return (0, coins, vec![]);
    }
    let first = fold.min(n);
    let mut levels = vec![first];
    // The weights, then per level its inner products and its point.
    let (mut pairs, mut singles) = (d * (first - 1), 2 * coins);
    let mut m = n.div_ceil(first);
    while m >= fold {
        levels.push(fold);
        pairs += d * 2 * (fold - 1);
        singles += coins;
        m = m.div_ceil(fold);
    }
    // The last level: m entries and a random one, m claims and m further
    // points.
    levels.push(m + 1);
    pairs += d * 2 * m;
    singles += 2 * d + coins;
    (pairs, singles, levels)
}

/// Entries of the two indicator vectors of a comparison mask, and the
/// products of one candidate: its vectors and its reject.
fn table_products(bits: usize, split: usize) -> usize {
    (1 << split) + (1 << (bits - split)) - bits - 2 + 1
}

impl Params {
    /// Every product but the check's own.
    fn products(&self, s: &Shape) -> usize {
        self.triples
            + s.draws
            + s.candidates * table_products(s.bits, s.split)
            + self.tickets * self.order.products()
    }
    fn shape(&self, active: usize) -> Shape {
        let k = self.k;
        let bits = k.p.ilog2() as usize + 1;
        assert_eq!(k.p, (1 << bits) - 1);
        let split = bits.div_ceil(2);
        // A candidate is rejected if its bits are all ones; a draw makes no
        // bit if its square is zero. Spares for each, so that together they
        // run out with probability at most 2^-chance, whatever the batch.
        let bound = 0.5f64.powi(self.chance as i32 + 1);
        let all_ones = 0.5f64.powi(bits as i32);
        let candidates = self.comparisons + spares(self.comparisons, all_ones, bound);
        let wanted = bits * candidates + self.tickets * self.order.order_bits();
        let draws = wanted + spares(wanted, 1.0 / k.p as f64, bound);
        // An indicator vector of w bits takes 2^w - w - 1 products.
        let table = table_products(bits, split);
        let products =
            self.triples + draws + candidates * table + self.tickets * self.order.products();
        // At least 128 bits for one bad dealer's linear consistency test,
        // and for every challenge of the products' check.
        let checks = 128usize.div_ceil(k.p.ilog2() as usize);
        // Interpolation nodes 1..2 fold - 1 have to exist in K.
        let fold = self.fold.min((k.p as usize - 1) / 2);
        assert!(fold >= 2);
        // The check's error is at most (1 + 2 sum (chunks - 1)) / (p^d - p):
        // one chunk's weights, then one point per level.
        let roots = |levels: &[usize]| 1 + 2 * levels.iter().map(|c| c - 1).sum::<usize>();
        let slack = roots(&check_plan(products, fold, 1, checks).2).ilog2() + 2;
        let ext = Ext::new(k, self.sound + slack);
        let (check_pairs, check_singles, _) = check_plan(products, fold, ext.d, checks);
        // A pair for every product and inner product; a single for every
        // other random value: the factors of the triples, the bits' roots,
        // each ticket's scalars and pad, and every coin.
        let pairs = products + check_pairs;
        let singles = 2 * self.triples
            + draws
            + self.tickets * self.order.randoms()
            + self.coins
            + check_singles;
        let rows = active - self.f;
        Shape {
            bits,
            split,
            candidates,
            draws,
            chunks: pairs.div_ceil(rows),
            lone: singles.div_ceil(rows),
            checks,
            fold,
            ext,
        }
    }
}

#[derive(Clone, Copy)]
struct Shape {
    bits: usize,
    split: usize,
    candidates: usize,
    draws: usize,
    /// Usable pairs and usable singles per dealer.
    chunks: usize,
    lone: usize,
    checks: usize,
    fold: usize,
    ext: Ext,
}

impl Shape {
    /// Field elements of one deal: two per pair, one per single, the
    /// sacrifices included.
    fn deal_len(&self) -> usize {
        2 * (self.chunks + self.checks) + self.lone + self.checks
    }
    /// Field elements a party posts per dealer in the audit: the complaint
    /// flag, and per audit the low word, the high word and the singles'.
    fn audit_len(&self) -> usize {
        1 + 3 * self.checks
    }
}

// Coordinates 0..degree are uniform samples at the nodes 0, xs[..degree].
// Extend to the other points.
struct Encoder {
    weights: Vec<Row>,
}
impl Encoder {
    fn new(k: Field, xs: &[u32], d: usize) -> Self {
        let mut nodes = vec![0];
        nodes.extend(&xs[..d]);
        Self {
            weights: xs[d..].iter().map(|&x| k.lagrange(&nodes, x)).collect(),
        }
    }
    fn deal(&self, k: Field, n: usize, x: u32, r: &mut Draw) -> Row {
        let mut samples = vec![x];
        samples.extend((0..n - self.weights.len()).map(|_| r.next(k)));
        let mut out = samples[1..].to_vec();
        out.extend(self.weights.iter().map(|w| k.dot(w, &samples)));
        out
    }
}

/// One attempt's fixed data.
struct Ctx<'a> {
    p: Params,
    s: Shape,
    active: Vec<Pid>,
    low: Code,
    high: Code,
    session: Hash,
    pki: &'a Pki,
    seeds: Vec<[u8; 32]>,
    relay: &'a BTreeSet<(Pid, Pid)>,
    /// The relay keys posted for this attempt; empty if no deal is relayed.
    keys: Vec<kem::MlKem768PublicKey>,
    /// Draws of dealers whose coins are chosen one by one ([couple]).
    tapes: &'a BTreeMap<Pid, Row>,
}

/// The round of the relay keys, in attempts that have any.
const KEYS: u32 = 0;
const DEAL: u32 = 1;
const REVEAL: u32 = 2;
const AUDIT: u32 = 3;

fn coin(seed: &[u8; 32]) -> [u8; 32] {
    sha3_256(&[b"pqtr/frel/v1/prep-coin", seed])
}
/// A dealer's coins for a deal encrypted to `to`.
fn relay_coins(seed: &[u8; 32], to: Pid) -> [u8; 32] {
    sha3_256(&[b"pqtr/frel/v4/prep-relay", seed, &(to as u32).to_le_bytes()])
}
/// What a dealer's private messages are salted from.
fn salts(seed: &[u8; 32]) -> Hash {
    sha3_256(&[b"pqtr/frel/v4/prep-salts", seed])
}
fn words(h: &[u8; 32]) -> Vec<u32> {
    h.chunks(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()) & 0xffff)
        .chain(
            h.chunks(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()) >> 16),
        )
        .collect()
}
fn commitment(session: &Hash, p: Pid, coin: &[u8; 32]) -> Vec<u32> {
    words(&sha3_256(&[
        b"pqtr/frel/v1/prep-commit",
        session,
        &(p as u64).to_le_bytes(),
        coin,
    ]))
}

/// A dealer's whole program for the deal round, from its seed: what it
/// deals each active party, itself included (per pair the low and the high
/// evaluation, then the singles), and its committed items.
fn dealing(
    c: &Ctx,
    di: usize,
    seed: &[u8; 32],
    dev: &Adversary,
    honest: bool,
) -> (Vec<Row>, Vec<Item>) {
    let k = c.p.k;
    let na = c.active.len();
    let me = c.active[di];
    let xs: Row = c.active.iter().map(|&p| p as u32 + 1).collect();
    let a = Encoder::new(k, &xs, c.p.f);
    let b = Encoder::new(k, &xs, 2 * c.p.f);
    let mut r = match c.tapes.get(&me) {
        Some(tape) => Draw::scripted(tape.clone()),
        None => Draw::keyed(seed, b"pqtr/frel/v1/prep-deal"),
    };
    let mut bodies = vec![Vec::with_capacity(c.s.deal_len()); na];
    let victim = (0..na).find(|&i| i != di && !dev.corrupt(c.active[i]));
    for i in 0..c.s.chunks + c.s.checks {
        let x = r.next(k);
        let off = (i == 0 && dev.does(me, Deviation::Link))
            || (i < c.s.chunks && dev.first(&c.active, Deviation::Mismatch) == Some(me));
        let y = if !honest && off { k.add(x, 1) } else { x };
        let mut lo = a.deal(k, na, x, &mut r);
        if !honest
            && i == 0
            && dev.does(me, Deviation::Deal)
            && let Some(v) = victim
        {
            lo[v] = k.add(lo[v], 1)
        }
        let hi = b.deal(k, na, y, &mut r);
        for (body, (l, h)) in bodies.iter_mut().zip(lo.into_iter().zip(hi)) {
            body.extend([l, h])
        }
    }
    for i in 0..c.s.lone + c.s.checks {
        let x = r.next(k);
        let mut row = a.deal(k, na, x, &mut r);
        if !honest
            && i == 0
            && dev.does(me, Deviation::Single)
            && let Some(v) = victim
        {
            row[v] = k.add(row[v], 1)
        }
        for (body, v) in bodies.iter_mut().zip(row) {
            body.push(v)
        }
    }
    if !honest
        && dev.does(me, Deviation::Stub)
        && let Some(v) = victim
    {
        bodies[v].clear()
    }
    let mut items = vec![];
    for ri in (0..na).filter(|&ri| ri != di) {
        let to = c.active[ri];
        if c.relayed(me, to) {
            let mut body = net::seal(
                &c.relay_at(me, to),
                &c.keys[ri],
                relay_coins(seed, to),
                &bodies[ri],
            );
            if !honest && dev.does(me, Deviation::Garble) {
                body[544] ^= 1
            }
            items.push(Item {
                to: None,
                slot: items.len() as u32,
                label: "relay",
                index: to as u32,
                body,
            });
            continue;
        }
        items.push(Item {
            to: Some(c.active[ri]),
            slot: items.len() as u32,
            label: "deal",
            index: me as u32,
            body: bodies[ri].clone(),
        });
    }
    items.push(Item {
        to: None,
        slot: items.len() as u32,
        label: "commit",
        index: me as u32,
        body: commitment(&c.session, me, &coin(seed)),
    });
    (bodies, items)
}

/// What each party posted in a round, as readers read it, and what the
/// round decoded to.
#[derive(Default, Clone)]
struct Record {
    posts: Vec<Option<Row>>,
    decoded: Option<Row>,
}

#[derive(Default)]
struct Transcript {
    coin: Hash,
    rounds: Vec<(u32, Record)>,
}

#[derive(Debug)]
enum Stop {
    Missing(u32, Vec<Pid>),
    Dispute(u32),
    Check(u32),
}

/// What a round of products and openings belongs to.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Phase {
    Main,
    Check,
}

#[derive(Clone, Copy, PartialEq)]
enum Deg {
    Low,
    High,
}

/// Where a round's posts go: the live board, or the replay of a dispute,
/// which compares what a party's program posts with what it did post.
trait Source {
    /// Every party's post of this round (rows over the active parties):
    /// the opened values, or the reason to stop.
    fn exchange(&mut self, round: u32, phase: Phase, items: &[(Deg, Row)]) -> Result<Row, Stop>;
    /// `sums[j]` is the sum of audit j's coefficients.
    fn audit(&mut self, posts: Vec<Row>, dealers: usize, sums: &[u32]) -> Result<(), Stop>;
    /// After an exchange: the low halves of the pairs of its products.
    fn settle(&mut self, _: &mut [Option<Row>]) {}
    fn challenge(&mut self, session: &Hash, coins: &[u32], what: &[u8]) -> Draw {
        challenge(session, coins, what)
    }
}

/// The stream a challenge of the products' check is read from: SHAKE keyed
/// with the opened coins under the session. Nothing a party chooses is
/// hashed in.
fn challenge(session: &Hash, coins: &[u32], what: &[u8]) -> Draw {
    let words: Vec<u8> = coins.iter().flat_map(|v| v.to_le_bytes()).collect();
    Draw::keyed(
        &sha3_256(&[b"pqtr/frel/v3/prep-check", session, &words]),
        what,
    )
}

struct Live<'a, 'b> {
    c: &'a Ctx<'b>,
    adv: &'a Adversary,
    board: Board,
    t: Transcript,
    traffic: Traffic,
    number: u64,
    /// The colluders of `FalsifyCheck` have acted.
    skewed: bool,
    /// The relayed deals on the board, by dealer and recipient.
    relays: BTreeMap<(usize, usize), Row>,
}

impl Live<'_, '_> {
    /// Commit, sign and post one vector per party; read them back. A post
    /// that is not `len` elements long is unreadable.
    fn post_all(
        &mut self,
        round: u32,
        label: &'static str,
        bound: u32,
        len: usize,
        mut posts: Vec<Option<Row>>,
    ) -> Result<Vec<Row>, Stop> {
        let c = self.c;
        let mut read = vec![];
        let mut missing = vec![];
        let mut counted = false;
        for (pi, post) in posts.iter_mut().enumerate() {
            let me = c.active[pi];
            let Some(body) = post.take() else {
                missing.push(me);
                read.push(None);
                continue;
            };
            if !counted {
                counted = true;
                self.traffic.broadcasts += body.len();
                self.traffic.rounds += 1;
            }
            let items = vec![Item::post(0, label, me, body)];
            let committed = self
                .board
                .commit(c.pki, &c.session, round, me, items, [0; 32]);
            self.board.post(committed.signed.clone());
            if committed.items[0].body.len() == len
                && self.board.whole(
                    &c.session,
                    round,
                    me,
                    (&committed.items, committed.delivery(None)),
                    &[(0, label, me as u32)],
                    bound,
                )
            {
                read.push(Some(committed.items[0].body.clone()));
            } else {
                missing.push(me);
                read.push(None);
            }
        }
        self.t.rounds.push((
            round,
            Record {
                posts: read.clone(),
                decoded: None,
            },
        ));
        if !missing.is_empty() {
            return Err(Stop::Missing(round, missing));
        }
        Ok(read.into_iter().map(Option::unwrap).collect())
    }
}

/// Transpose: one row per item over parties to one vector per party.
fn columns(items: &[(Deg, Row)], na: usize) -> Vec<Row> {
    (0..na)
        .map(|j| items.iter().map(|(_, r)| r[j]).collect())
        .collect()
}

fn decode(c: &Ctx, items: &[(Deg, Row)], posts: &[Row]) -> Option<Row> {
    items
        .iter()
        .enumerate()
        .map(|(q, (deg, _))| {
            let word: Row = posts.iter().map(|p| p[q]).collect();
            match deg {
                Deg::Low => c.low.checked(&word),
                Deg::High => c.high.checked(&word),
            }
        })
        .collect()
}

impl Source for Live<'_, '_> {
    fn exchange(&mut self, round: u32, phase: Phase, items: &[(Deg, Row)]) -> Result<Row, Stop> {
        let c = self.c;
        let mut posts: Vec<Option<Row>> = columns(items, c.active.len())
            .into_iter()
            .map(Some)
            .collect();
        let first = |want: Deg| items.iter().position(|(d, _)| *d == want);
        let together = match phase {
            Phase::Main if round == AUDIT + 1 => Some(Deviation::Falsify),
            Phase::Check if !self.skewed && first(Deg::High).is_some() => {
                self.skewed = true;
                Some(Deviation::FalsifyCheck)
            }
            _ => None,
        };
        for (pi, &me) in c.active.iter().enumerate() {
            let dev = |d| self.adv.does(me, d);
            if round == AUDIT + 1 && dev(Deviation::Silent) {
                posts[pi] = None;
            }
            let post = &mut posts[pi];
            if let Some(v) = post {
                if let (Some(d), Some(q)) = (together.filter(|&d| dev(d)), first(Deg::High)) {
                    v[q] = c.p.k.add(v[q], self.adv.shift(c.p.k, &c.active, d, me, 1))
                }
                if round == AUDIT + 1 && dev(Deviation::Starve) {
                    let by = self
                        .adv
                        .shift(c.p.k, &c.active, Deviation::Starve, me, c.p.k.p - 1);
                    for x in &mut v[c.p.triples..] {
                        *x = c.p.k.add(*x, by)
                    }
                }
                if round == AUDIT + 1
                    && dev(Deviation::Product)
                    && let Some(q) = first(Deg::High)
                {
                    v[q] = c.p.k.add(v[q], 1)
                }
                if round == AUDIT + 2
                    && dev(Deviation::Reveal)
                    && let Some(q) = first(Deg::Low)
                {
                    v[q] = c.p.k.add(v[q], 1)
                }
            }
        }
        let read = self.post_all(round, "exchange", c.p.k.p, items.len(), posts)?;
        let decoded = decode(c, items, &read);
        self.t.rounds.last_mut().unwrap().1.decoded = decoded.clone();
        decoded.ok_or(Stop::Dispute(round))
    }
    fn audit(&mut self, mut posts: Vec<Row>, dealers: usize, sums: &[u32]) -> Result<(), Stop> {
        let c = self.c;
        let k = c.p.k;
        let hider = self.adv.first(&c.active, Deviation::Mismatch);
        let w = c.s.audit_len();
        for (pi, &me) in c.active.iter().enumerate() {
            if self.adv.does(me, Deviation::Audit) && posts[pi][0] == 0 {
                posts[pi][1] = k.add(posts[pi][1], 1)
            }
            if self.adv.does(me, Deviation::Cut) {
                posts[pi].pop();
            }
            // The dealer's high halves are one too high each: take the sum
            // of the coefficients off the high word's constant.
            if let Some(d) = hider.filter(|_| self.adv.does(me, Deviation::Mismatch)) {
                let di = c.active.iter().position(|&x| x == d).unwrap();
                for (j, &sum) in sums.iter().enumerate() {
                    let at = di * w + 2 + 3 * j;
                    let by = self
                        .adv
                        .shift(k, &c.active, Deviation::Mismatch, me, k.sub(0, sum));
                    posts[pi][at] = k.add(posts[pi][at], by)
                }
            }
        }
        let on_time = |pi: usize| !self.adv.late.contains(&(self.number, c.active[pi]));
        let posts = posts
            .into_iter()
            .enumerate()
            .map(|(pi, p)| on_time(pi).then_some(p))
            .collect();
        let read = self.post_all(AUDIT, "audit", c.p.k.p, dealers * w, posts)?;
        if !audit_ok(c, &read, dealers) {
            return Err(Stop::Dispute(AUDIT));
        }
        self.t.rounds.last_mut().unwrap().1.decoded = Some(vec![]);
        Ok(())
    }
}

/// Every dealer's audit words: no complaint; the pairs' words of both
/// degrees with equal constants; the singles' word of degree f.
fn audit_ok(c: &Ctx, posts: &[Row], dealers: usize) -> bool {
    let w = c.s.audit_len();
    (0..dealers).all(|d| {
        posts.iter().all(|p| p[d * w] == 0)
            && (0..c.s.checks).all(|j| {
                let word = |o: usize| -> Row { posts.iter().map(|p| p[d * w + 1 + 3 * j + o]).collect() };
                matches!((c.low.checked(&word(0)), c.high.checked(&word(1))), (Some(a), Some(b)) if a == b)
                    && c.low.checked(&word(2)).is_some()
            })
    })
}

/// The dispute's view of one round: what each party's program posts given
/// the inbox it presented, against what it posted.
struct Replay<'a> {
    t: &'a Transcript,
    at: usize,
    blamed: BTreeSet<usize>,
}

impl Replay<'_> {
    fn compare(&mut self, expected: Vec<Row>) -> Result<Option<Row>, Stop> {
        let Some((round, rec)) = self.t.rounds.get(self.at) else {
            return Err(Stop::Dispute(0));
        };
        self.at += 1;
        for (pi, e) in expected.iter().enumerate() {
            if rec.posts[pi].as_ref() != Some(e) {
                self.blamed.insert(pi);
            }
        }
        match &rec.decoded {
            Some(d) => Ok(Some(d.clone())),
            None => Err(Stop::Dispute(*round)),
        }
    }
}

impl Source for Replay<'_> {
    fn exchange(&mut self, _: u32, _: Phase, items: &[(Deg, Row)]) -> Result<Row, Stop> {
        let n = items.first().map_or(0, |i| i.1.len());
        self.compare(columns(items, n)).map(Option::unwrap)
    }
    fn audit(&mut self, posts: Vec<Row>, _: usize, _: &[u32]) -> Result<(), Stop> {
        self.compare(posts).map(|_| ())
    }
}

/// Inboxes: `recv[d][r]` is what dealer d's deal to r says, as r holds it;
/// `own` is each dealer's evaluation at itself.
struct Received {
    recv: Vec<Vec<Option<Row>>>,
}

impl Ctx<'_> {
    /// The coefficients of every audit: for the pairs and for the singles.
    fn audit_weights(&self, coin: &Hash) -> (Vec<Row>, Vec<Row>) {
        let (k, s) = (self.p.k, self.s);
        let mut beacon = Draw::keyed(coin, b"pqtr/frel/v1/prep-audit");
        let mut take = |n: usize| -> Vec<Row> {
            (0..s.checks)
                .map(|_| (0..n).map(|_| beacon.next(k)).collect())
                .collect()
        };
        let cs = take(s.chunks);
        (cs, take(s.lone))
    }

    /// Step 4: the usable pairs and singles, from complete inboxes.
    fn extract(&self, inbox: &Received) -> (Vec<(Row, Row)>, Vec<Row>) {
        let (k, s) = (self.p.k, self.s);
        let na = self.active.len();
        let base = 2 * (s.chunks + s.checks);
        // Mix every dealer's usable pairs; all deals are present after the
        // audit. Products stay below 2^38, so sums of n of them fit in u64.
        // One output row per active dealer beyond f: whoever was excluded,
        // at least that many active dealers are honest, and the outputs are
        // uniform given the others' deals only then.
        let mut pairs = Vec::with_capacity(s.chunks * (na - self.p.f));
        let mut singles = Vec::with_capacity(s.lone * (na - self.p.f));
        let mut coeff = vec![1u32; na];
        for _ in 0..na - self.p.f {
            let mut l = vec![vec![0u64; na]; s.chunks];
            let mut h = vec![vec![0u64; na]; s.chunks];
            let mut o = vec![vec![0u64; na]; s.lone];
            for (d, &c) in coeff.iter().enumerate() {
                let c = c as u64;
                for r in 0..na {
                    let body = inbox.recv[d][r].as_ref().unwrap();
                    for i in 0..s.chunks {
                        l[i][r] += c * body[2 * i] as u64;
                        h[i][r] += c * body[2 * i + 1] as u64;
                    }
                    for i in 0..s.lone {
                        o[i][r] += c * body[base + i] as u64;
                    }
                }
            }
            let reduce =
                |v: Vec<u64>| -> Row { v.into_iter().map(|x| (x % k.p as u64) as u32).collect() };
            for (l, h) in l.into_iter().zip(h) {
                pairs.push((reduce(l), reduce(h)));
            }
            singles.extend(o.into_iter().map(reduce));
            for (d, c) in coeff.iter_mut().enumerate() {
                *c = k.mul(*c, self.active[d] as u32 + 1)
            }
        }
        (pairs, singles)
    }

    /// Steps 3–5 for every party at once, given their inboxes and the coin.
    fn compute(&self, inbox: &Received, coin: &Hash, src: &mut dyn Source) -> Result<Stock, Stop> {
        let k = self.p.k;
        let s = self.s;
        let na = self.active.len();
        // Audit posts: per dealer a complaint flag and 3 values per check.
        let (cs, ls) = self.audit_weights(coin);
        // Where the singles start in a deal.
        let base = 2 * (s.chunks + s.checks);
        let posts: Vec<Row> = (0..na)
            .map(|r| {
                let mut out = vec![];
                for deals in &inbox.recv {
                    match &deals[r] {
                        None => {
                            out.push(1);
                            out.extend(vec![0; 3 * s.checks])
                        }
                        Some(body) => {
                            out.push(0);
                            for (j, c) in cs.iter().enumerate() {
                                for o in 0..2 {
                                    let mut v = body[2 * (s.chunks + j) + o];
                                    for (i, &ci) in c.iter().enumerate() {
                                        v = k.add(v, k.mul(ci, body[2 * i + o]));
                                    }
                                    out.push(v)
                                }
                                let mut v = body[base + s.lone + j];
                                for (i, &li) in ls[j].iter().enumerate() {
                                    v = k.add(v, k.mul(li, body[base + i]));
                                }
                                out.push(v)
                            }
                        }
                    }
                }
                out
            })
            .collect();
        let sums: Row = cs
            .iter()
            .map(|c| c.iter().fold(0, |a, &b| k.add(a, b)))
            .collect();
        src.audit(posts, na, &sums)?;
        let (pairs, singles) = self.extract(inbox);
        let mut f = Factory::new(k, pairs, singles, AUDIT);
        let mut stock = Stock::default();
        // Round: triples and squares.
        let mut batch = Batch::default();
        let mut triples = vec![];
        for _ in 0..self.p.triples {
            let a = f.random();
            let b = f.random();
            let c = batch.product(&mut f, &a, &b);
            triples.push((a, b, c));
        }
        let mut xs = vec![];
        for _ in 0..s.draws {
            let x = f.random();
            let sq = batch.product(&mut f, &x, &x);
            xs.push((x, sq));
        }
        let out = f.run(batch, src)?;
        for (a, b, c) in triples {
            stock.triples.push(Triple(a, b, out.get(c)));
        }
        // Round: open the squares. x / sqrt(x^2) is uniform on {-1, 1}.
        let mut batch = Batch::default();
        let sqs: Vec<_> = xs
            .into_iter()
            .map(|(x, sq)| (x, batch.open(out.get(sq))))
            .collect();
        let out = f.run(batch, src)?;
        let pool: Vec<Row> = sqs
            .into_iter()
            .filter_map(|(x, h)| sign_bit(k, x, out.value(h)))
            .collect();
        let shape = self.p.order;
        if pool.len() < s.bits * s.candidates + self.p.tickets * shape.order_bits() {
            return Ok(stock);
        }
        // Digit tables, level by level: split each prefix indicator by the
        // next bit. All digits of every candidate and every ticket advance
        // together.
        let mut trees: Vec<(Vec<Row>, &[Row])> = vec![];
        let chunks: Vec<&[Row]> = pool.chunks_exact(s.bits).take(s.candidates).collect();
        for chunk in &chunks {
            for digit in [&chunk[..s.split], &chunk[s.split..]] {
                let (top, rest) = digit.split_last().unwrap();
                trees.push((
                    vec![top.iter().map(|&x| k.sub(1, x)).collect(), top.clone()],
                    rest,
                ));
            }
        }
        let comparing = trees.len();
        let widths = shape.digits();
        let fields: Vec<&[Row]> = pool[s.bits * s.candidates..]
            .chunks_exact(shape.order_bits())
            .take(self.p.tickets)
            .collect();
        for field in &fields {
            let mut rest = *field;
            for &w in &widths {
                let (digit, tail) = rest.split_at(w as usize);
                rest = tail;
                let (top, low) = digit.split_last().unwrap();
                trees.push((
                    vec![top.iter().map(|&x| k.sub(1, x)).collect(), top.clone()],
                    low,
                ));
            }
        }
        let depth = trees.iter().map(|t| t.1.len()).max().unwrap_or(0);
        for level in 0..depth {
            let mut batch = Batch::default();
            let mut pending = vec![];
            for (t, (table, rest)) in trees.iter().enumerate() {
                if level < rest.len() {
                    let bit = &rest[rest.len() - 1 - level];
                    pending.push((t, split_by(&mut batch, &mut f, table, bit), bit.clone()));
                }
            }
            let out = f.run(batch, src)?;
            for (t, hs, bit) in pending {
                let table = std::mem::take(&mut trees[t].0);
                let mut children = vec![];
                for (mut parent, right) in table.into_iter().zip(times(k, &out, hs, bit)) {
                    k.axpy(&mut parent, k.p - 1, &right);
                    children.extend([parent, right]);
                }
                trees[t].0 = children;
            }
        }
        // Exclude the all-ones representation of p: multiply and open the
        // last indicators of the two digits. Nothing indexed by a secret.
        // In the same round scale each ticket's indicators and side bit.
        let mut batch = Batch::default();
        let rejects: Vec<_> = (0..chunks.len())
            .map(|c| {
                let (lo, hi) = (&trees[2 * c].0, &trees[2 * c + 1].0);
                batch.product(&mut f, lo.last().unwrap(), hi.last().unwrap())
            })
            .collect();
        struct Scaling {
            pad: Row,
            tables: Vec<Option<(Row, Vec<Handle>)>>,
            lot: Option<Handle>,
        }
        let ticket_trees = trees.split_off(comparing);
        let scalings: Vec<Scaling> = ticket_trees
            .chunks_exact(widths.len())
            .zip(&fields)
            .map(|(digits, field)| {
                let tables: Vec<_> = digits
                    .iter()
                    .enumerate()
                    .map(|(j, (table, _))| {
                        shape.scaled(j).then(|| {
                            let a = f.random();
                            let hs = split_by(&mut batch, &mut f, table, &a);
                            (a, hs)
                        })
                    })
                    .collect();
                let side = &field[shape.price_bits as usize];
                let lot = (shape.bits > 0).then(|| {
                    let (a, _) = tables[0].as_ref().expect("blocks scale every digit");
                    batch.product(&mut f, a, side)
                });
                Scaling {
                    pad: f.random(),
                    tables,
                    lot,
                }
            })
            .collect();
        let out = f.run(batch, src)?;
        stock.masks = scalings
            .into_iter()
            .zip(ticket_trees.chunks_exact(widths.len()))
            .zip(&fields)
            .map(|((s, digits), field)| {
                let at = shape.price_bits as usize;
                let scale = |(a, hs): (Row, Vec<Handle>)| Scale {
                    table: times(k, &out, hs, a.clone()),
                    a,
                };
                Mask {
                    digits: digits.iter().map(|d| d.0.clone()).collect(),
                    side: field[at].clone(),
                    quantity: field[at + 1..].to_vec(),
                    scale: s.tables.into_iter().map(|t| t.map(scale)).collect(),
                    lot: s.lot.map(|h| out.get(h)),
                    pad: s.pad,
                }
            })
            .collect();
        // With the rejects open the coins of the check's weights: every
        // product is on the board by now.
        let mut batch = Batch::default();
        let opens: Vec<_> = rejects
            .into_iter()
            .map(|h| batch.open(out.get(h)))
            .collect();
        let coins: Vec<_> = (0..s.checks).map(|_| batch.open(f.random())).collect();
        let out = f.run(batch, src)?;
        let coins: Row = coins.into_iter().map(|h| out.value(h)).collect();
        let before = (f.pairs.len(), f.posted, f.round);
        self.check_products(&mut f, src, &coins)?;
        stock.traffic.check_pairs = before.0 - f.pairs.len();
        stock.traffic.check_broadcasts = f.posted - before.1 + s.checks;
        stock.traffic.check_rounds = (f.round - before.2) as usize;
        stock.traffic.check_degree = s.ext.d;
        let mut trees = trees.into_iter();
        for (chunk, h) in chunks.iter().zip(opens) {
            let lo = trees.next().unwrap().0;
            let hi = trees.next().unwrap().0;
            if out.value(h) != 0 {
                continue;
            }
            let mask = k.combine(chunk, &(0..s.bits).map(|i| 1 << i).collect::<Row>());
            stock.tables.push(Table { mask, lo, hi });
        }
        stock.coins = (0..self.p.coins).map(|_| f.random()).collect();
        stock.traffic.products = f.products;
        stock.traffic.pairs = s.chunks * (na - self.p.f);
        stock.traffic.singles = s.lone * (na - self.p.f);
        stock.traffic.candidates = s.candidates;
        Ok(stock)
    }
}

/// A sharing times each entry of an indicator vector. The entries sum to
/// one, so the products sum to the sharing, and the last needs no product.
fn split_by(batch: &mut Batch, f: &mut Factory, table: &[Row], by: &Row) -> Vec<Handle> {
    let (_, most) = table.split_last().unwrap();
    most.iter().map(|p| batch.product(f, p, by)).collect()
}
/// The products of `split_by`, with the last one.
fn times(k: Field, out: &Opened, hs: Vec<Handle>, by: Row) -> Vec<Row> {
    let mut rows: Vec<Row> = hs.into_iter().map(|h| out.get(h)).collect();
    let mut last = by;
    for r in &rows {
        k.axpy(&mut last, k.p - 1, r)
    }
    rows.push(last);
    rows
}

/// (1 + x / sqrt(x^2)) / 2 from a sharing of x and its opened square;
/// None when x = 0. p = 3 mod 4, so the root is a power.
fn sign_bit(k: Field, mut x: Row, v: u32) -> Option<Row> {
    if v == 0 {
        return None;
    }
    let root = k.pow(v, (k.p + 1) / 4);
    let scale = k.inv(k.mul(2, root));
    for y in &mut x {
        *y = k.add(k.mul(*y, scale), k.p.div_ceil(2))
    }
    Some(x)
}

struct Factory {
    k: Field,
    pairs: Vec<(Row, Row)>,
    /// Random sharings of degree f that have no high half.
    singles: Vec<Row>,
    round: u32,
    products: usize,
    phase: Phase,
    /// Items posted so far, per party.
    posted: usize,
    /// Every product so far as (x, y, z), for the check.
    tuples: Vec<(Row, Row, Row)>,
}

/// One round's products and openings.
#[derive(Default)]
struct Batch {
    items: Vec<(Deg, Row)>,
    lows: Vec<Option<Row>>,
    /// The factors of each product, by item.
    factors: Vec<(usize, Row, Row)>,
}

#[derive(Clone, Copy)]
struct Handle(usize);

impl Batch {
    /// Local product plus the high sharing of a fresh pair; the result is
    /// the opened word minus the low sharing.
    fn product(&mut self, f: &mut Factory, x: &Row, y: &Row) -> Handle {
        let k = f.k;
        let (lo, mut hi) = f.pairs.pop().expect("pairs provisioned");
        for ((a, &b), &c) in hi.iter_mut().zip(x).zip(y) {
            *a = k.add(*a, k.mul(b, c))
        }
        f.products += 1;
        self.factors.push((self.items.len(), x.clone(), y.clone()));
        self.items.push((Deg::High, hi));
        self.lows.push(Some(lo));
        Handle(self.items.len() - 1)
    }
    /// A value that every party computed locally at degree 2f (an inner
    /// product of its shares), reduced like a product. Not checked: the
    /// check's own inner products may be wrong, and the check then fails.
    fn inner(&mut self, f: &mut Factory, local: Row) -> Handle {
        let k = f.k;
        let (lo, mut hi) = f.pairs.pop().expect("pairs provisioned");
        for (a, &b) in hi.iter_mut().zip(&local) {
            *a = k.add(*a, b)
        }
        self.items.push((Deg::High, hi));
        self.lows.push(Some(lo));
        Handle(self.items.len() - 1)
    }
    fn open(&mut self, row: Row) -> Handle {
        self.items.push((Deg::Low, row));
        self.lows.push(None);
        Handle(self.items.len() - 1)
    }
}

struct Opened {
    values: Row,
    lows: Vec<Option<Row>>,
}
impl Opened {
    /// A product's low sharing: the opened word minus the pair's low half.
    fn get(&self, h: Handle) -> Row {
        self.lows[h.0].clone().unwrap()
    }
    fn value(&self, h: Handle) -> u32 {
        self.values[h.0]
    }
}

impl Factory {
    fn new(k: Field, pairs: Vec<(Row, Row)>, singles: Vec<Row>, round: u32) -> Self {
        Self {
            k,
            pairs,
            singles,
            round,
            products: 0,
            phase: Phase::Main,
            posted: 0,
            tuples: vec![],
        }
    }
    fn random(&mut self) -> Row {
        self.singles.pop().expect("singles provisioned")
    }
    /// One round. A batch with nothing in it takes none.
    fn run(&mut self, mut b: Batch, src: &mut dyn Source) -> Result<Opened, Stop> {
        if b.items.is_empty() {
            return Ok(Opened {
                values: vec![],
                lows: vec![],
            });
        }
        self.round += 1;
        self.posted += b.items.len();
        let values = src.exchange(self.round, self.phase, &b.items)?;
        src.settle(&mut b.lows);
        let k = self.k;
        let lows: Vec<Option<Row>> = b
            .lows
            .into_iter()
            .zip(&values)
            .map(|(lo, &z)| lo.map(|lo| lo.into_iter().map(|a| k.sub(z, a)).collect()))
            .collect();
        for (q, x, y) in b.factors {
            self.tuples.push((x, y, lows[q].clone().unwrap()))
        }
        Ok(Opened { values, lows })
    }
}

/// Sums of products of shares, share by share, reduced when asked: the
/// coordinates of an extension element (or of a product of two, before
/// X^d = g is applied) for every party.
struct Acc {
    p: u64,
    rows: Vec<Vec<u64>>,
    /// Terms added to a coordinate since it was last reduced. A term is
    /// below 2^38.
    terms: usize,
}

impl Acc {
    fn new(ext: Ext, parties: usize) -> Self {
        Self {
            p: ext.k.p as u64,
            rows: vec![vec![0; parties]; 2 * ext.d - 1],
            terms: 0,
        }
    }
    fn room(&mut self, terms: usize) {
        if self.terms + terms > 1 << 24 {
            for x in self.rows.iter_mut().flatten() {
                *x %= self.p
            }
            self.terms = 1
        }
        self.terms += terms
    }
    /// Add s * a for a public s: both as coordinate lists, s over K and a
    /// over shares.
    fn scale(&mut self, s: &[u32], a: &[Row]) {
        self.room(s.len().min(a.len()));
        for (i, &c) in s.iter().enumerate() {
            if c == 0 {
                continue;
            }
            for (j, row) in a.iter().enumerate() {
                for (acc, &x) in self.rows[i + j].iter_mut().zip(row) {
                    *acc += c as u64 * x as u64
                }
            }
        }
    }
    /// Add a * b, each party multiplying its own shares.
    fn conv(&mut self, a: &[Row], b: &[Row]) {
        self.room(a.len().min(b.len()));
        for (i, x) in a.iter().enumerate() {
            for (j, y) in b.iter().enumerate() {
                for ((acc, &u), &v) in self.rows[i + j].iter_mut().zip(x).zip(y) {
                    *acc += u as u64 * v as u64
                }
            }
        }
    }
    /// The d reduced coordinates, one row each.
    fn settle(self, ext: Ext) -> Vec<Row> {
        let parties = self.rows[0].len();
        let mut out = vec![vec![0; parties]; ext.d];
        let mut column = vec![0u64; self.rows.len()];
        for j in 0..parties {
            for (c, row) in column.iter_mut().zip(&self.rows) {
                *c = row[j]
            }
            for (i, v) in ext.reduce(&column).into_iter().enumerate() {
                out[i][j] = v
            }
        }
        out
    }
}

/// A chunk's claimed inner product in one level of the check.
enum Claim {
    /// A sharing the parties hold.
    Known(Vec<Row>),
    /// Computed in this level's round. `summed`: it counts towards `Rest`.
    Made { summed: bool },
    /// The level's total minus the summed claims.
    Rest(Vec<Row>),
}

/// The entries of one level of the check, in chunks: the two sides, and
/// with entries in K a public weight for each place in a chunk.
#[derive(Clone, Copy)]
struct Sides<'a> {
    a: &'a [&'a [Row]],
    b: &'a [&'a [Row]],
    weights: Option<&'a [Wide]>,
}

/// A sharing of an inner product: two lists of shared extension elements
/// and the claimed value of their inner product.
struct Tuple {
    a: Vec<Vec<Row>>,
    b: Vec<Vec<Row>>,
    c: Vec<Row>,
}

fn views(rows: &[Vec<Row>]) -> Vec<&[Row]> {
    rows.iter().map(|r| &r[..]).collect()
}

impl Ctx<'_> {
    /// Check every product recorded so far, with openings of degree f only
    /// (Goyal and Song, ePrint 2020/134, section 5; the extension field is
    /// their Remark 6). `coins` are opened random sharings, fixed before
    /// and opened after every product was posted.
    ///
    /// 1. Weights. Split the N products into `fold` chunks of l. A weight
    ///    v_t in the extension for every position t, expanded from the
    ///    coins. Chunk m claims sum_t v_t x y = sum_t v_t z, and the right
    ///    side is a sharing the parties hold. A chunk with a wrong product
    ///    has a wrong claim except with probability 1 / p^d.
    /// 2. One level ([Ctx::fold]) turns chunks with claims into one inner
    ///    product of length l with a claim; a wrong claim stays wrong
    ///    except with probability 2 (chunks - 1) / (p^d - p). Repeat on the
    ///    result, split into `fold` chunks, until fewer than `fold` entries
    ///    are left.
    /// 3. The last level takes each entry as a chunk and adds a random
    ///    one. Open the three sharings it returns, as exact words of degree
    ///    f, and accept if the third is the product of the others. The
    ///    random chunk makes the opened values uniform.
    ///
    /// The inner products inside the levels are made like products, with
    /// words of degree 2f, and may be wrong by the corrupt parties' choice;
    /// a wrong one makes a wrong claim, which the next point catches. All
    /// that is trusted is that sharings of degree f are what the honest
    /// shares say, which f + 1 honest active parties ensure.
    fn check_products(
        &self,
        f: &mut Factory,
        src: &mut dyn Source,
        coins: &[u32],
    ) -> Result<(), Stop> {
        let tuples = std::mem::take(&mut f.tuples);
        if tuples.is_empty() {
            return Ok(());
        }
        f.phase = Phase::Check;
        let (ext, fold) = (self.s.ext, self.s.fold);
        let na = self.active.len();
        let chunks = fold.min(tuples.len());
        let l = tuples.len().div_ceil(chunks);
        let mut draw = src.challenge(&self.session, coins, b"weights");
        let weights: Vec<Wide> = (0..l)
            .map(|_| (0..ext.d).map(|_| draw.next(ext.k)).collect())
            .collect();
        let claims = (0..chunks)
            .map(|m| {
                let mut acc = Acc::new(ext, na);
                for (t, w) in weights.iter().enumerate() {
                    if let Some(tuple) = tuples.get(m * l + t) {
                        acc.scale(w, std::slice::from_ref(&tuple.2))
                    }
                }
                Claim::Known(acc.settle(ext))
            })
            .collect();
        let a: Vec<&[Row]> = tuples.iter().map(|t| std::slice::from_ref(&t.0)).collect();
        let b: Vec<&[Row]> = tuples.iter().map(|t| std::slice::from_ref(&t.1)).collect();
        let mut now = self.fold(
            f,
            src,
            Sides {
                a: &a,
                b: &b,
                weights: Some(&weights),
            },
            chunks,
            claims,
        )?;
        drop((a, b));
        drop(tuples);
        while now.a.len() >= fold {
            let claims = (0..fold)
                .map(|m| {
                    if m + 1 < fold {
                        Claim::Made { summed: true }
                    } else {
                        Claim::Rest(now.c.clone())
                    }
                })
                .collect();
            now = self.fold(
                f,
                src,
                Sides {
                    a: &views(&now.a),
                    b: &views(&now.b),
                    weights: None,
                },
                fold,
                claims,
            )?;
        }
        let m = now.a.len();
        let mut claims: Vec<Claim> = (0..m)
            .map(|i| {
                if i + 1 < m {
                    Claim::Made { summed: true }
                } else {
                    Claim::Rest(now.c.clone())
                }
            })
            .collect();
        claims.push(Claim::Made { summed: false });
        now.a.push((0..ext.d).map(|_| f.random()).collect());
        now.b.push((0..ext.d).map(|_| f.random()).collect());
        let last = self.fold(
            f,
            src,
            Sides {
                a: &views(&now.a),
                b: &views(&now.b),
                weights: None,
            },
            m + 1,
            claims,
        )?;
        let mut batch = Batch::default();
        let rows = last.a[0].iter().chain(&last.b[0]).chain(&last.c);
        let hs: Vec<Handle> = rows.map(|r| batch.open(r.clone())).collect();
        let out = f.run(batch, src)?;
        let v: Row = hs.into_iter().map(|h| out.value(h)).collect();
        let (a, rest) = v.split_at(ext.d);
        let (b, c) = rest.split_at(ext.d);
        if ext.mul(a, b) != c {
            return Err(Stop::Check(f.round));
        }
        Ok(())
    }

    /// A level's point: outside K, so at no node.
    fn point(&self, draw: &mut Draw) -> Wide {
        loop {
            let r: Wide = (0..self.s.ext.d).map(|_| draw.next(self.p.k)).collect();
            if !self.s.ext.in_base(&r) {
                return r;
            }
        }
    }

    /// One level of the check (Goyal and Song's Extend-Compress): `chunks`
    /// inner products of length l = ceil(len / chunks), chunk m holding the
    /// entries m l .. (m + 1) l of `a` and `b` and a claim; with `weights`,
    /// position t counts v_t times (then the entries are in K). Let F_t and
    /// G_t be the polynomials of degree chunks - 1 through chunk m's entry
    /// t at node m + 1, and h = sum_t v_t F_t G_t, of degree 2 (chunks - 1).
    /// The claims are h at the nodes 1..chunks. In one round the parties
    /// make the claims that are not known and h at the nodes chunks + 1 ..
    /// 2 chunks - 1. In the next they open a point r outside K, and return
    /// (v_t F_t(r))_t, (G_t(r))_t and h(r), all linear in what they hold.
    fn fold(
        &self,
        f: &mut Factory,
        src: &mut dyn Source,
        Sides { a, b, weights }: Sides,
        chunks: usize,
        claims: Vec<Claim>,
    ) -> Result<Tuple, Stop> {
        let (ext, k) = (self.s.ext, self.p.k);
        let na = self.active.len();
        let l = a.len().div_ceil(chunks);
        assert!(a.len() == b.len() && claims.len() == chunks && 2 * chunks - 1 < k.p as usize);
        let one = ext.embed(1);
        // v_t times the product of two shared entries, into `acc`.
        let term = |acc: &mut Acc, t: usize, x: &[Row], y: &[Row]| match weights {
            Some(w) => {
                let xy: Row = x[0].iter().zip(&y[0]).map(|(&u, &v)| k.mul(u, v)).collect();
                acc.scale(&w[t], std::slice::from_ref(&xy))
            }
            None => acc.conv(x, y),
        };
        // sum_m c_m entry(m, t), coordinate by coordinate, for c over K.
        let mix = |list: &[&[Row]], cs: &[u32], t: usize| -> Vec<Row> {
            let width = list[0].len();
            let mut out = vec![vec![0u64; na]; width];
            for (m, &c) in cs.iter().enumerate() {
                let Some(entry) = list.get(m * l + t) else {
                    continue;
                };
                for (o, row) in out.iter_mut().zip(entry.iter()) {
                    for (acc, &x) in o.iter_mut().zip(row) {
                        *acc += c as u64 * x as u64
                    }
                }
            }
            out.into_iter()
                .map(|r| r.into_iter().map(|x| (x % k.p as u64) as u32).collect())
                .collect()
        };
        let mut batch = Batch::default();
        let mut post = |f: &mut Factory, acc: Acc| -> Vec<Handle> {
            acc.settle(ext)
                .into_iter()
                .map(|row| batch.inner(f, row))
                .collect()
        };
        let made: Vec<Option<Vec<Handle>>> = claims
            .iter()
            .enumerate()
            .map(|(m, c)| {
                matches!(c, Claim::Made { .. }).then(|| {
                    let mut acc = Acc::new(ext, na);
                    for t in 0..l {
                        if let (Some(x), Some(y)) = (a.get(m * l + t), b.get(m * l + t)) {
                            term(&mut acc, t, x, y)
                        }
                    }
                    post(f, acc)
                })
            })
            .collect();
        let nodes: Row = (1..=chunks as u32).collect();
        let further: Vec<Vec<Handle>> = (chunks + 1..2 * chunks)
            .map(|j| {
                let cs = k.lagrange(&nodes, j as u32);
                let mut acc = Acc::new(ext, na);
                for t in 0..l {
                    term(&mut acc, t, &mix(a, &cs, t), &mix(b, &cs, t))
                }
                post(f, acc)
            })
            .collect();
        let out = f.run(batch, src)?;
        let get = |hs: &[Handle]| -> Vec<Row> { hs.iter().map(|&h| out.get(h)).collect() };
        // h at the nodes 1..2 chunks - 1.
        let mut h: Vec<Vec<Row>> = vec![];
        let mut sum = Acc::new(ext, na);
        for (c, hs) in claims.iter().zip(&made) {
            if let (Claim::Made { summed: true }, Some(hs)) = (c, hs) {
                sum.scale(&one, &get(hs))
            }
        }
        let sum = sum.settle(ext);
        for (c, hs) in claims.into_iter().zip(&made) {
            h.push(match c {
                Claim::Known(rows) => rows,
                Claim::Made { .. } => get(hs.as_ref().unwrap()),
                Claim::Rest(total) => {
                    let minus = |(t, s): (&Row, &Row)| -> Row {
                        t.iter().zip(s).map(|(&x, &y)| k.sub(x, y)).collect()
                    };
                    total.iter().zip(&sum).map(minus).collect()
                }
            })
        }
        h.extend(further.iter().map(|hs| get(hs)));
        // The point, from coins opened now.
        let mut batch = Batch::default();
        let coins: Vec<Handle> = (0..self.s.checks).map(|_| batch.open(f.random())).collect();
        let out = f.run(batch, src)?;
        let coins: Row = coins.into_iter().map(|h| out.value(h)).collect();
        let mut draw = src.challenge(&self.session, &coins, b"point");
        let point = self.point(&mut draw);
        let at = ext.lagrange(chunks, &point);
        let side = |list: &[&[Row]], weighted: bool| -> Vec<Vec<Row>> {
            (0..l)
                .map(|t| {
                    let mut acc = Acc::new(ext, na);
                    for (m, c) in at.iter().enumerate() {
                        let Some(entry) = list.get(m * l + t) else {
                            continue;
                        };
                        match weights.filter(|_| weighted) {
                            Some(w) => acc.scale(&ext.mul(&w[t], c), entry),
                            None => acc.scale(c, entry),
                        }
                    }
                    acc.settle(ext)
                })
                .collect()
        };
        let mut c = Acc::new(ext, na);
        for (weight, rows) in ext.lagrange(2 * chunks - 1, &point).iter().zip(&h) {
            c.scale(weight, rows)
        }
        Ok(Tuple {
            a: side(a, true),
            b: side(b, false),
            c: c.settle(ext),
        })
    }
}

/// Run preprocessing until an attempt succeeds. `seed` stands for the
/// parties' private randomness in this simulation; each party's seed for an
/// attempt is derived from it and from nothing another party holds.
pub fn prepare(p: Params, pki: &Pki, tag: &[u8], seed: u64, adv: &Adversary) -> Option<Stock> {
    attempts(p, pki, tag, seed, adv, None).ok()
}

/// A run of [attempts] that is looked at: draws for some dealers of one
/// attempt, and what the last attempt posted and dealt.
#[derive(Default)]
pub(crate) struct Look {
    pub tapes: (u64, BTreeMap<Pid, Row>),
    pub trace: Option<Trace>,
}

fn session(tag: &[u8], attempt: u64, active: &[Pid]) -> Hash {
    sha3_256(&[
        b"pqtr/frel/v1/prep-session",
        tag,
        &attempt.to_le_bytes(),
        &active
            .iter()
            .flat_map(|&q| (q as u32).to_le_bytes())
            .collect::<Vec<_>>(),
    ])
}

/// The coins with which the honest dealers of a traced run make moved
/// values under the same view ([couple]), for a second run of [attempts].
pub(crate) fn couple(
    p: Params,
    pki: &Pki,
    tag: &[u8],
    trace: &Trace,
    corrupt: &[Pid],
    moves: &Moves,
) -> Option<Look> {
    let none = BTreeMap::new();
    let c = Ctx::new(
        p,
        pki,
        session(tag, trace.number, &trace.active),
        vec![],
        &trace.active,
        &trace.relay,
        &none,
    );
    Some(Look {
        tapes: (trace.number, c.couple(trace, corrupt, moves)?),
        trace: None,
    })
}

/// [prepare], or every attempt made when no stock comes of it.
pub(crate) fn attempts(
    p: Params,
    pki: &Pki,
    tag: &[u8],
    seed: u64,
    adv: &Adversary,
    mut look: Option<&mut Look>,
) -> Result<Stock, Vec<Attempt>> {
    let n = p.n;
    let none = BTreeMap::new();
    let mut active: Vec<Pid> = (0..n).collect();
    let mut relay = BTreeSet::new();
    let mut attempts = vec![];
    // Every failed attempt excludes a party or adds a pair to the relay list
    // (or was short by chance), so this ends.
    for attempt in 0u64.. {
        if active.len() < 2 * p.f + 1 {
            return Err(attempts);
        }
        let session = session(tag, attempt, &active);
        let seeds = active
            .iter()
            .map(|&q| Draw::new(seed, &session, q).bytes32())
            .collect();
        let tapes = look
            .as_ref()
            .map(|l| &l.tapes)
            .filter(|t| t.0 == attempt)
            .map_or(&none, |t| &t.1);
        let mut c = Ctx::new(p, pki, session, seeds, &active, &relay, tapes);
        let mut trace = None;
        let keep = look.is_some();
        let (result, blamed, pairs) = c.attempt(adv, attempt, keep.then_some(&mut trace));
        if let Some(l) = look.as_deref_mut() {
            l.trace = trace
        }
        let known = pairs.is_subset(&relay);
        let mut blamed = blamed;
        if result.is_err() {
            relay.extend(pairs.iter().copied());
            for &q in &active {
                if relay.iter().filter(|(a, b)| *a == q || *b == q).count() > p.f {
                    blamed.insert(q);
                }
            }
        }
        attempts.push(Attempt {
            active: active.clone(),
            failure: result.as_ref().err().cloned(),
            blamed: blamed.iter().copied().collect(),
            relayed: pairs.iter().copied().collect(),
        });
        match result {
            Ok(mut stock) => {
                stock.tables.truncate(p.comparisons);
                let expand = |r: Row| -> Row {
                    let mut out = vec![0; n];
                    for (v, &q) in r.into_iter().zip(&active) {
                        out[q] = v
                    }
                    out
                };
                let fix = |rs: Vec<Row>| rs.into_iter().map(expand).collect::<Vec<_>>();
                stock.triples = std::mem::take(&mut stock.triples)
                    .into_iter()
                    .map(|Triple(a, b, c)| Triple(expand(a), expand(b), expand(c)))
                    .collect();
                stock.tables = std::mem::take(&mut stock.tables)
                    .into_iter()
                    .map(|t| Table {
                        mask: expand(t.mask),
                        hi: fix(t.hi),
                        lo: fix(t.lo),
                    })
                    .collect();
                stock.masks = std::mem::take(&mut stock.masks)
                    .into_iter()
                    .map(|m| m.map(&mut |r| expand(r)))
                    .collect();
                stock.coins = fix(std::mem::take(&mut stock.coins));
                stock.absent = (0..n).filter(|q| !active.contains(q)).collect();
                stock.attempts = attempts;
                return Ok(stock);
            }
            Err(why) => {
                // Eight shortages in a row are a defect, not chance.
                let short = attempts
                    .iter()
                    .rev()
                    .take_while(|a| a.failure == Some(Failure::Short) && a.blamed.is_empty())
                    .count();
                if short >= 8 || (why != Failure::Short && blamed.is_empty() && known) {
                    return Err(attempts);
                }
                active.retain(|q| !blamed.contains(q));
            }
        }
    }
    Err(attempts)
}

/// How an attempt ended: the stock or why there is none, whom it blames,
/// and the pairs it puts on the relay list.
type End = (Result<Stock, Failure>, BTreeSet<Pid>, BTreeSet<(Pid, Pid)>);

impl Ctx<'_> {
    fn relayed(&self, a: Pid, b: Pid) -> bool {
        self.relay.contains(&(a.min(b), a.max(b)))
    }
    /// The place of an encrypted deal, which its keystream names.
    fn relay_at(&self, from: Pid, to: Pid) -> [u8; 40] {
        let mut out = [0; 40];
        out[..32].copy_from_slice(&self.session);
        out[32..36].copy_from_slice(&(from as u32).to_le_bytes());
        out[36..].copy_from_slice(&(to as u32).to_le_bytes());
        out
    }
}

impl Ctx<'_> {
    /// What party r with this seed reads of dealer d's relayed deal.
    fn read_relay(&self, d: usize, r: usize, seed: &[u8; 32], sealed: &Row) -> Option<Row> {
        let at = self.relay_at(self.active[d], self.active[r]);
        net::unseal(
            &at,
            &net::relay_key(seed),
            sealed,
            self.s.deal_len(),
            self.p.k.p,
        )
    }
}

impl<'a> Ctx<'a> {
    fn new(
        p: Params,
        pki: &'a Pki,
        session: Hash,
        seeds: Vec<[u8; 32]>,
        active: &[Pid],
        relay: &'a BTreeSet<(Pid, Pid)>,
        tapes: &'a BTreeMap<Pid, Row>,
    ) -> Self {
        let xs: Row = active.iter().map(|&q| q as u32 + 1).collect();
        Self {
            p,
            s: p.shape(active.len()),
            low: Code::on(p.k, &xs, p.f),
            high: Code::on(p.k, &xs, 2 * p.f),
            active: active.to_vec(),
            session,
            pki,
            seeds,
            relay,
            keys: vec![],
            tapes,
        }
    }

    /// One attempt: the stock, or the failure with whom it blames and which
    /// pairs it puts on the relay list.
    fn attempt(&mut self, adv: &Adversary, number: u64, keep: Option<&mut Option<Trace>>) -> End {
        let k = self.p.k;
        let na = self.active.len();
        // An attempt has statement rounds of its own.
        let mut board = Board::new(self.pki, number << 16);
        let mut traffic = Traffic::default();
        // If deals will be relayed, every party posts a key for them first.
        if !self.relay.is_empty() {
            let mut missing = BTreeSet::new();
            for (i, &me) in self.active.iter().enumerate() {
                let mut secret = self.seeds[i];
                if adv.does(me, Deviation::Rekey) {
                    secret[0] ^= 1
                }
                let words = net::to_words(net::relay_key(&secret).pk());
                traffic.broadcasts = words.len();
                let posted = board.commit(
                    self.pki,
                    &self.session,
                    KEYS,
                    me,
                    vec![Item::post(0, "relay-key", me, words)],
                    [0; 32],
                );
                board.post(posted.signed.clone());
                let places = [(0, "relay-key", me as u32)];
                let read = board.whole(
                    &self.session,
                    KEYS,
                    me,
                    (&posted.items, posted.delivery(None)),
                    &places,
                    1 << 16,
                );
                let key =
                    kem::MlKem768PublicKey::try_from(&net::to_bytes(&posted.items[0].body)[..])
                        .ok()
                        .filter(|key| read && kem::validate_public_key(key));
                match key {
                    Some(key) => self.keys.push(key),
                    None => {
                        missing.insert(me);
                    }
                }
            }
            traffic.rounds = 1;
            if !missing.is_empty() {
                return (Err(Failure::Missing(KEYS)), missing, BTreeSet::new());
            }
        }
        let mut live = Live {
            c: self,
            adv,
            board,
            t: Transcript::default(),
            traffic,
            number,
            skewed: false,
            relays: BTreeMap::new(),
        };
        // Deal: commit, sign and deliver.
        let mut recv: Vec<Vec<Option<Row>>> = vec![vec![None; na]; na];
        let mut deliveries: Vec<Vec<net::Message>> = vec![vec![]; na];
        // The one commitment of each dealer whose public part was readable.
        let mut commits: Vec<Option<Row>> = vec![None; na];
        for di in 0..na {
            let me = self.active[di];
            let (mut bodies, items) = dealing(self, di, &self.seeds[di], adv, false);
            recv[di][di] = Some(bodies.swap_remove(di));
            let committed = if adv.does(me, Deviation::TwoCoins) {
                let first = items.into_iter().next_back().unwrap();
                let mut second = first.clone();
                second.body = commitment(&self.session, me, &coin(&coin(&self.seeds[di])));
                live.board
                    .commit_any(self.pki, &self.session, DEAL, me, vec![first, second])
            } else {
                live.board.commit(
                    self.pki,
                    &self.session,
                    DEAL,
                    me,
                    items,
                    salts(&self.seeds[di]),
                )
            };
            live.board.post(committed.signed.clone());
            // The public part, the relayed deals and the coin's commitment,
            // is read as a whole or not at all.
            let others = self.active.iter().filter(|&&to| to != me);
            let mut places: Vec<(u32, &str, u32)> = others
                .enumerate()
                .filter(|(_, to)| self.relayed(me, **to))
                .map(|(slot, &to)| (slot as u32, "relay", to as u32))
                .collect();
            places.push((na as u32 - 1, "commit", me as u32));
            let public: Vec<Item> = committed
                .items
                .iter()
                .filter(|i| i.to.is_none())
                .cloned()
                .collect();
            let read = live.board.whole(
                &self.session,
                DEAL,
                me,
                (&public, committed.delivery(None)),
                &places,
                1 << 16,
            );
            if di == 0 {
                let private = committed.items.iter().filter(|i| i.to.is_some());
                live.traffic.private = private.map(|i| i.body.len()).sum();
                let of = |&r: &Pid| committed.delivery(Some(r)).map_or(0, |d| d.wire_len());
                live.traffic.path_bytes = self.active.iter().map(of).sum();
                live.traffic.broadcasts += 16;
                live.traffic.rounds += 1;
            }
            let victim = (0..na).find(|&i| i != di && !adv.corrupt(self.active[i]));
            for (q, item) in committed.items.iter().enumerate() {
                let m = committed.message(q);
                match item.to {
                    Some(to) => {
                        let ri = self.active.iter().position(|&x| x == to).unwrap();
                        let hidden = (0..na).find(|&i| {
                            let q = self.active[i];
                            !adv.corrupt(q) && !self.relayed(me, q)
                        });
                        let hides = adv.does(me, Deviation::Hide) && Some(ri) == hidden;
                        if !hides && !adv.lost.contains(&(number, me, to)) {
                            deliveries[ri].push(m)
                        }
                    }
                    // A relayed deal: on the board, and its recipient reads it.
                    None if item.label == "relay" => {
                        let to = item.index as Pid;
                        let ri = self.active.iter().position(|&x| x == to).unwrap();
                        if read {
                            recv[di][ri] = self.read_relay(di, ri, &self.seeds[ri], &item.body);
                            live.relays.insert((di, ri), item.body.clone());
                        }
                    }
                    None if read => commits[di] = Some(m.item.body),
                    None => {}
                }
            }
            // A forger delivers a deal in an honest dealer's name.
            if adv.does(me, Deviation::Forge)
                && let (Some(v), Some(h)) = (
                    victim,
                    (0..na).find(|&i| i != di && Some(i) != victim && !adv.corrupt(self.active[i])),
                )
            {
                let own = committed.items.iter().position(|i| i.to.is_some()).unwrap();
                let mut m = committed.message(own);
                m.from = self.active[h];
                m.item.index = self.active[h] as u32;
                m.item.to = Some(self.active[v]);
                m.item.body[0] = k.add(m.item.body[0], 1);
                deliveries[v].insert(0, m);
            }
        }
        for ri in 0..na {
            for m in &deliveries[ri] {
                let Some(di) = self.active.iter().position(|&x| x == m.from) else {
                    continue;
                };
                let me = self.active[ri];
                let wanted = m.round == DEAL
                    && m.item.label == "deal"
                    && m.item.to == Some(me)
                    && m.item.index == m.from as u32
                    && m.item.body.len() == self.s.deal_len();
                if di != ri
                    && wanted
                    && recv[di][ri].is_none()
                    && live.board.readable(&self.session, m, k.p)
                {
                    recv[di][ri] = Some(m.item.body.clone())
                }
            }
            // A false complaint: drop one received deal from an honest dealer.
            if adv.does(self.active[ri], Deviation::Complain)
                && let Some(di) = (0..na).find(|&d| d != ri && !adv.corrupt(self.active[d]))
            {
                recv[di][ri] = None;
            }
        }
        // Reveal.
        let reveals: Vec<Option<Row>> = (0..na)
            .map(|di| {
                (!adv.does(self.active[di], Deviation::Withhold)).then(|| {
                    let c = coin(&self.seeds[di]);
                    words(&if adv.does(self.active[di], Deviation::Recoin)
                        || adv.does(self.active[di], Deviation::TwoCoins)
                    {
                        coin(&c)
                    } else {
                        c
                    })
                })
            })
            .collect();
        let read = match live.post_all(REVEAL, "reveal", 1 << 16, 16, reveals) {
            Ok(r) => r,
            Err(Stop::Missing(r, who)) => {
                return (
                    Err(Failure::Missing(r)),
                    who.into_iter().collect(),
                    BTreeSet::new(),
                );
            }
            Err(Stop::Dispute(_) | Stop::Check(_)) => unreachable!(),
        };
        let mut wrong = BTreeSet::new();
        for di in 0..na {
            let reveal: Option<[u8; 32]> = (read[di].len() == 16).then(|| {
                let mut out = [0u8; 32];
                for i in 0..8 {
                    let w = read[di][i] | read[di][i + 8] << 16;
                    out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
                }
                out
            });
            let good = reveal.is_some_and(|r| {
                Some(commitment(&self.session, self.active[di], &r)) == commits[di]
            });
            if !good {
                wrong.insert(self.active[di]);
            }
        }
        if !wrong.is_empty() {
            return (Err(Failure::Missing(REVEAL)), wrong, BTreeSet::new());
        }
        let mut transcript_coin = b"pqtr/frel/v1/prep-coins".to_vec();
        transcript_coin.extend(self.session);
        for r in &read {
            for w in r {
                transcript_coin.extend(w.to_le_bytes())
            }
        }
        let coin = sha3_256(&[&transcript_coin]);
        live.t.coin = coin;
        let inbox = Received { recv };
        match self.compute(&inbox, &coin, &mut live) {
            Ok(stock)
                if stock.tables.len() < self.p.comparisons
                    || stock.masks.len() < self.p.tickets =>
            {
                let (blamed, pairs) = self.dispute(adv, &live, &inbox, &deliveries);
                (Err(Failure::Short), blamed, pairs)
            }
            Ok(mut stock) => {
                let t = live.traffic;
                stock.traffic = Traffic {
                    rounds: t.rounds,
                    private: t.private,
                    broadcasts: t.broadcasts,
                    path_bytes: t.path_bytes,
                    ..stock.traffic
                };
                if let Some(keep) = keep {
                    *keep = Some(Trace {
                        number,
                        active: self.active.clone(),
                        relay: self.relay.clone(),
                        coin,
                        rounds: live.t.rounds,
                        recv: inbox.recv,
                    })
                }
                (Ok(stock), BTreeSet::new(), BTreeSet::new())
            }
            Err(Stop::Missing(r, who)) => (
                Err(Failure::Missing(r)),
                who.into_iter().collect(),
                BTreeSet::new(),
            ),
            Err(stop @ (Stop::Dispute(_) | Stop::Check(_))) => {
                let (blamed, pairs) = self.dispute(adv, &live, &inbox, &deliveries);
                let failure = match stop {
                    Stop::Check(r) => Failure::Check(r),
                    Stop::Dispute(r) => Failure::Dispute(r),
                    Stop::Missing(..) => unreachable!(),
                };
                (Err(failure), blamed, pairs)
            }
        }
    }

    /// Settle a failed check. Every party publishes its seed and the deals
    /// it received (with their paths). Blame:
    /// - a party that publishes nothing;
    /// - a dealer whose signed deal root is not the root of the deals its
    ///   published seed generates;
    /// - a party whose readable posts differ from its program's posts on the
    ///   inbox it published and the board's public values.
    ///
    /// A deal that the dealer committed and the recipient does not present
    /// puts the pair on the relay list. An honest party is never blamed: its
    /// seed regenerates its signed root, it presents the readable deals it
    /// used, and its posts are its program's.
    fn dispute(
        &self,
        adv: &Adversary,
        live: &Live,
        used: &Received,
        delivered: &[Vec<net::Message>],
    ) -> (BTreeSet<Pid>, BTreeSet<(Pid, Pid)>) {
        let na = self.active.len();
        let k = self.p.k;
        let mut blamed = BTreeSet::new();
        // What each party presents.
        let seeds: Vec<[u8; 32]> = (0..na)
            .map(|i| {
                if adv.does(self.active[i], Deviation::Lie) {
                    sha3_256(&[b"pqtr/frel/sim/other-seed", &self.seeds[i]])
                } else {
                    self.seeds[i]
                }
            })
            .collect();
        let inboxes: Vec<Vec<net::Message>> = (0..na)
            .map(|ri| {
                delivered[ri]
                    .iter()
                    .filter(|m| {
                        let di = self.active.iter().position(|&x| x == m.from);
                        !adv.does(self.active[ri], Deviation::Conceal)
                            && di.is_some_and(|di| used.recv[di][ri].as_ref() == Some(&m.item.body))
                    })
                    .cloned()
                    .collect()
            })
            .collect();
        // Dealers: the signed root must be the replayed one.
        let mut replayed = vec![];
        for (di, seed) in seeds.iter().enumerate() {
            let (bodies, items) = dealing(self, di, seed, adv, true);
            let me = self.active[di];
            let root = live
                .board
                .commit(self.pki, &self.session, DEAL, me, items, salts(seed))
                .signed
                .statement
                .root;
            if live.board.root(DEAL, me) != Some(root) {
                blamed.insert(me);
            }
            replayed.push(bodies);
        }
        // Relay keys: the one posted must be the published seed's.
        for (i, key) in self.keys.iter().enumerate() {
            if net::relay_key(&seeds[i]).pk() != key.as_slice() {
                blamed.insert(self.active[i]);
            }
        }
        // Inboxes as presented: readable deals only, else the pair.
        let mut recv: Vec<Vec<Option<Row>>> = vec![vec![None; na]; na];
        let mut pairs = BTreeSet::new();
        for ri in 0..na {
            for di in 0..na {
                if di == ri {
                    recv[di][di] = Some(replayed[di][di].clone());
                    continue;
                }
                // A relayed deal is on the board, and the recipient's seed
                // opens it.
                if self.relayed(self.active[di], self.active[ri]) {
                    let sealed = live.relays.get(&(di, ri));
                    recv[di][ri] = sealed.and_then(|s| self.read_relay(di, ri, &seeds[ri], s));
                    continue;
                }
                let m = inboxes[ri].iter().find(|m| {
                    m.from == self.active[di]
                        && m.round == DEAL
                        && m.item.to == Some(self.active[ri])
                        && m.item.label == "deal"
                        && m.item.index == m.from as u32
                        && m.item.body.len() == self.s.deal_len()
                        && live.board.readable(&self.session, m, k.p)
                });
                // The flag r posted for d in the audit, if the audit was posted.
                let w = self.s.audit_len();
                let complained = live
                    .t
                    .rounds
                    .get(1)
                    .and_then(|(_, rec)| rec.posts[ri].as_ref())
                    .is_none_or(|p| p[di * w] != 0);
                match m {
                    Some(m) => recv[di][ri] = Some(m.item.body.clone()),
                    // r used a deal it does not present: its own posts say so.
                    None if !complained => {
                        blamed.insert(self.active[ri]);
                        recv[di][ri] = Some(replayed[di][ri].clone());
                    }
                    None if !blamed.contains(&self.active[di]) => {
                        let (a, b) = (self.active[di], self.active[ri]);
                        pairs.insert((a.min(b), a.max(b)));
                    }
                    None => {}
                }
            }
        }
        // Replay every party's posts on those inboxes.
        let mut rp = Replay {
            t: &live.t,
            at: 1, // the reveal round is settled without replay
            blamed: BTreeSet::new(),
        };
        let _ = self.compute(&Received { recv }, &live.t.coin, &mut rp);
        blamed.extend(rp.blamed.iter().map(|&pi| self.active[pi]));
        let blamed_now = blamed.clone();
        pairs.retain(|(a, b)| !blamed_now.contains(a) && !blamed_now.contains(b));
        (blamed, pairs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Deviation::*;

    fn params(f: usize, comparisons: usize, triples: usize) -> Params {
        Params {
            k: Field::new(127),
            f,
            n: 3 * f + 1,
            comparisons,
            triples,
            coins: 4,
            tickets: 3,
            order: OrderShape {
                price_bits: 5,
                digit: 2,
                bits: 2,
            },
            fold: 4,
            sound: 128,
            chance: 24,
        }
    }

    fn check(stock: &Stock, f: usize) {
        let n = 3 * f + 1;
        let xs: Row = (0..n as u32)
            .filter(|q| !stock.absent.contains(&(*q as usize)))
            .map(|q| q + 1)
            .collect();
        let code = Code::on(Field::new(127), &xs, f);
        let k = code.k;
        let read = |r: &Row| {
            let v: Row = (0..n)
                .filter(|q| !stock.absent.contains(q))
                .map(|q| r[q])
                .collect();
            code.checked(&v).unwrap()
        };
        for Triple(a, b, c) in &stock.triples {
            assert_eq!(k.mul(read(a), read(b)), read(c))
        }
        for t in &stock.tables {
            let r = read(&t.mask) as usize;
            for (digit, z) in [(&t.hi, r / 16), (&t.lo, r % 16)] {
                for (i, a) in digit.iter().enumerate() {
                    assert_eq!(read(a), u32::from(i == z))
                }
            }
        }
        for c in &stock.coins {
            read(c);
        }
        // Every random sharing is used once.
        let mut fresh: Vec<&Row> = stock
            .coins
            .iter()
            .chain(stock.tables.iter().map(|t| &t.mask))
            .collect();
        fresh.extend(stock.triples.iter().flat_map(|t| [&t.0, &t.1]));
        for m in &stock.masks {
            fresh.extend([&m.pad, &m.side]);
            fresh.extend(&m.quantity);
            fresh.extend(m.scale.iter().flatten().map(|s| &s.a));
        }
        let count = fresh.len();
        assert_eq!(fresh.into_iter().collect::<BTreeSet<_>>().len(), count);
        let shape = params(f, 0, 0).order;
        for m in &stock.masks {
            let values: Row = m.answer(k, &shape).iter().map(&read).collect();
            let (fields, _) = crate::mask::read_answer(k, &shape, &values);
            assert_eq!(read(&m.side), fields.side);
            assert_eq!(
                m.quantity.iter().map(&read).collect::<Row>(),
                fields.quantity
            );
            for ((table, scale), &z) in m.digits.iter().zip(&m.scale).zip(&fields.digits) {
                let s = scale.as_ref().unwrap();
                let a = read(&s.a);
                assert_eq!(table.len(), s.table.len());
                for (i, (u, v)) in table.iter().zip(&s.table).enumerate() {
                    assert_eq!(read(u), u32::from(i == z as usize));
                    assert_eq!(read(v), k.mul(a, read(u)));
                }
            }
            let a = read(&m.scale[0].as_ref().unwrap().a);
            assert_eq!(read(m.lot.as_ref().unwrap()), k.mul(a, fields.side));
        }
    }

    #[test]
    fn frel_preprocessing() {
        let pki = Pki::new(&[3; 32], 7);
        let stock = prepare(params(2, 20, 24), &pki, b"t", 12, &Adversary::default()).unwrap();
        assert_eq!(stock.attempts.len(), 1);
        assert_eq!(
            (stock.triples.len(), stock.tables.len(), stock.masks.len()),
            (24, 20, 3)
        );
        check(&stock, 2);
    }

    /// Every deviation names its author, never an honest party, and the
    /// next attempt completes without it.
    #[test]
    fn frel_preprocessing_identifiable_abort() {
        let pki = Pki::new(&[3; 32], 7);
        for (who, dev, failure) in [
            (0, Deal, Failure::Dispute(AUDIT)),
            (1, Single, Failure::Dispute(AUDIT)),
            (4, Stub, Failure::Dispute(AUDIT)),
            (3, Cut, Failure::Missing(AUDIT)),
            (5, Link, Failure::Dispute(AUDIT)),
            (2, Audit, Failure::Dispute(AUDIT)),
            (6, Product, Failure::Dispute(AUDIT + 1)),
            (1, Reveal, Failure::Dispute(AUDIT + 2)),
            (3, Withhold, Failure::Missing(REVEAL)),
            (3, Recoin, Failure::Missing(REVEAL)),
            (5, TwoCoins, Failure::Missing(REVEAL)),
            (4, Silent, Failure::Missing(AUDIT + 1)),
        ] {
            let adv = Adversary {
                late: vec![],
                lost: vec![],
                acts: vec![(who, dev)],
            };
            let stock = prepare(params(2, 3, 4), &pki, b"t", 5, &adv).unwrap();
            assert_eq!(stock.attempts.len(), 2, "{dev:?}");
            assert_eq!(stock.attempts[0].blamed, vec![who], "{dev:?}");
            // By the check that is meant to see it, not by a later one.
            assert_eq!(stock.attempts[0].failure, Some(failure), "{dev:?}");
            assert_eq!(stock.absent, vec![who]);
            check(&stock, 2);
        }
    }

    /// Exact, over every coin at GF(7), n = 4, f = 1: what a corrupt
    /// party sees of one random bit (its shares of x and of the product
    /// pair, every party's product post, the opened square) has the same
    /// distribution whether the bit is 0 or 1. Runs the prep's own product,
    /// opening and sign code.
    #[test]
    fn frel_random_bit_view_exhaustive() {
        struct Direct(Code, Code);
        impl Source for Direct {
            fn exchange(&mut self, _: u32, _: Phase, items: &[(Deg, Row)]) -> Result<Row, Stop> {
                items
                    .iter()
                    .map(|(d, r)| match d {
                        Deg::Low => self.0.checked(r),
                        Deg::High => self.1.checked(r),
                    })
                    .collect::<Option<Row>>()
                    .ok_or(Stop::Dispute(0))
            }
            fn audit(&mut self, _: Vec<Row>, _: usize, _: &[u32]) -> Result<(), Stop> {
                Ok(())
            }
        }
        let k = Field::new(7);
        let xs: Row = vec![1, 2, 3, 4];
        let (lo, hi) = (Encoder::new(k, &xs, 1), Encoder::new(k, &xs, 2));
        let mut src = Direct(Code::on(k, &xs, 1), Code::on(k, &xs, 2));
        let mut views: [std::collections::BTreeMap<Row, u32>; 2] = Default::default();
        // Coins: x and one coefficient, the pair's constant and three
        // coefficients. Encoder samples come from a scripted stream.
        for coins in 0..7u32.pow(6) {
            let c: Row = (0..6).map(|i| coins / 7u32.pow(i) % 7).collect();
            let deal = |e: &Encoder, x: u32, rest: &[u32]| -> Row {
                let mut samples = vec![x];
                samples.extend(rest);
                let mut out = samples[1..].to_vec();
                out.extend(e.weights.iter().map(|w| k.dot(w, &samples)));
                out
            };
            let x = deal(&lo, c[0], &c[1..2]);
            let pair = (deal(&lo, c[2], &c[3..4]), deal(&hi, c[2], &c[4..6]));
            let mut f = Factory::new(k, vec![pair.clone()], vec![], 0);
            let mut b = Batch::default();
            let h = b.product(&mut f, &x, &x);
            let words = b.items[0].1.clone();
            let out = f.run(b, &mut src).unwrap();
            let mut b = Batch::default();
            let o = b.open(out.get(h));
            let v = f.run(b, &mut src).unwrap().value(o);
            let Some(bit) = sign_bit(k, x.clone(), v) else {
                continue;
            };
            let secret = Code::on(k, &xs, 1).checked(&bit).unwrap();
            let mut view = vec![x[3], pair.0[3], pair.1[3], v];
            view.extend(words);
            *views[secret as usize].entry(view).or_default() += 1;
        }
        assert_eq!(views[0], views[1]);
        assert!(views[0].len() > 1);
    }

    /// The extraction lemma, for every active set an attempt can have at
    /// n = 7, f = 2 and every choice of all but f of it as honest: their
    /// columns of the Vandermonde rows that are extracted (the active
    /// count minus f) have full rank. So the outputs are uniform given the
    /// other f dealers' deals, whoever was excluded.
    #[test]
    fn frel_extraction_rank_exhaustive() {
        let k = Field::new(127);
        let (n, f) = (7usize, 2usize);
        let mut checked = 0;
        for active in 0u32..1 << n {
            let act: Vec<usize> = (0..n).filter(|&i| active >> i & 1 == 1).collect();
            if act.len() < 2 * f + 1 {
                continue;
            }
            let rows = act.len() - f;
            for honest in 0u32..1 << act.len() {
                if honest.count_ones() as usize != rows {
                    continue;
                }
                let cols: Vec<usize> = (0..act.len()).filter(|&i| honest >> i & 1 == 1).collect();
                let mut m: Vec<Row> = (0..rows)
                    .map(|r| {
                        cols.iter()
                            .map(|&c| k.pow(act[c] as u32 + 1, r as u32))
                            .collect()
                    })
                    .collect();
                let mut rank = 0;
                for col in 0..rows {
                    let Some(p) = (rank..rows).find(|&r| m[r][col] != 0) else {
                        continue;
                    };
                    m.swap(rank, p);
                    let inv = k.inv(m[rank][col]);
                    let pivot: Row = m[rank].iter().map(|&x| k.mul(x, inv)).collect();
                    for (r, row) in m.iter_mut().enumerate() {
                        if r != rank {
                            let c = row[col];
                            k.axpy(row, k.p - c, &pivot);
                        }
                    }
                    rank += 1;
                }
                assert_eq!(rank, rows);
                checked += 1;
            }
        }
        assert_eq!(checked, 21 * 10 + 7 * 15 + 21);
    }

    /// The boundary the check is for: n = 3f + 1 with an honest party
    /// excluded as late, so that 2f honest parties are left beside f
    /// corrupt ones. A word of degree 2f then fits whatever the corrupt
    /// parties post together. They falsify a product, or an inner product
    /// of the check itself, or deal pairs whose two halves differ and hide
    /// it in the audit. Every word is exact; the check's last opening does
    /// not hold, the replay names exactly the corrupt parties, and no stock
    /// is made. With everybody present the same moves break a word.
    #[test]
    fn frel_products_are_checked_at_degree_f() {
        let pki = Pki::new(&[3; 32], 7);
        let p = params(2, 3, 4);
        for dev in [Falsify, FalsifyCheck, Mismatch] {
            let acts = vec![(5, dev), (6, dev)];
            let s = prepare(
                p,
                &pki,
                b"t",
                4,
                &Adversary {
                    acts: acts.clone(),
                    late: vec![],
                    lost: vec![],
                },
            )
            .unwrap();
            assert!(
                matches!(s.attempts[0].failure, Some(Failure::Dispute(_))),
                "{dev:?}"
            );
            assert_eq!(s.attempts[0].blamed, vec![5, 6], "{dev:?}");
            assert_eq!(s.attempts.len(), 2);
            check(&s, 2);
            for late in [vec![(0, 0)], vec![(0, 0), (1, 1)]] {
                let gone = late.len();
                let a = attempts(
                    p,
                    &pki,
                    b"t",
                    4,
                    &Adversary {
                        acts: acts.clone(),
                        late,
                        lost: vec![],
                    },
                    None,
                )
                .err()
                .unwrap();
                assert_eq!(a.len(), gone + 1, "{dev:?}");
                assert!(
                    a[..gone]
                        .iter()
                        .all(|x| x.failure == Some(Failure::Missing(AUDIT)))
                );
                assert!(
                    matches!(a[gone].failure, Some(Failure::Check(_))),
                    "{dev:?} {:?}",
                    a[gone].failure
                );
                assert_eq!(a[gone].blamed, vec![5, 6], "{dev:?}");
            }
        }
        // Honest parties late and nobody deviating: the fewest that may be
        // left make a good stock, from three rows per chunk.
        let adv = Adversary {
            acts: vec![],
            late: vec![(0, 0), (1, 1)],
            lost: vec![],
        };
        let s = prepare(p, &pki, b"t", 4, &adv).unwrap();
        assert_eq!((s.absent.clone(), s.attempts.len()), (vec![0, 1], 3));
        assert_eq!((s.traffic.pairs % 3, s.traffic.singles % 3), (0, 0));
        check(&s, 2);
    }

    /// The spares, against the tail added up in another way, and at the
    /// largest batch of each kind: 4,095 unit orders and 1,028 blocks.
    #[test]
    fn frel_spares_keep_their_bound() {
        // P[more than s of n fail], by the recurrence over trials.
        let tail = |n: usize, q: f64, s: usize| -> f64 {
            let mut at = vec![0.0; s + 1];
            at[0] = 1.0;
            let mut over = 0.0;
            for _ in 0..n {
                over += at[s] * q;
                for i in (0..=s).rev() {
                    at[i] = at[i] * (1.0 - q) + if i > 0 { at[i - 1] * q } else { 0.0 }
                }
            }
            over
        };
        for (need, q) in [
            (0, 0.125),
            (8, 1.0 / 8192.0),
            (30, 0.125),
            (1008, 1.0 / 8192.0),
            (22_000, 1.0 / 8191.0),
            (3000, 1.0 / 31.0),
        ] {
            for bits in [2, 25] {
                let bound = 0.5f64.powi(bits);
                let s = spares(need, q, bound);
                assert!(tail(need + s, q, s) <= bound, "{need} {q} {bits}");
                assert!(
                    s == 0 || tail(need + s - 1, q, s - 1) > bound * 0.99,
                    "{need} {q} {bits}"
                );
            }
        }
        for (p, price_bits, bits, tickets, comparisons) in [
            (8191, 16, 0, 4095, 4111),
            (8191, 24, 0, 4095, 4119),
            (524287, 24, 8, 1028, 24),
        ] {
            let order = OrderShape {
                price_bits,
                digit: 2,
                bits,
            };
            let p = Params {
                k: Field::new(p),
                f: 33,
                n: 100,
                comparisons,
                tickets,
                order,
                ..params(0, 0, 0)
            };
            let s = p.shape(100);
            let wanted = s.bits * s.candidates + tickets * order.order_bits();
            let zero = 1.0 / p.k.p as f64;
            let all = tail(
                s.candidates,
                0.5f64.powi(s.bits as i32),
                s.candidates - comparisons,
            ) + tail(s.draws, zero, s.draws - wanted);
            assert!(all <= 0.5f64.powi(24), "{all}");
        }
    }

    /// With an honest party late, corrupt ones can make a shortage likelier
    /// by moving every square. The attempt then ends before the products'
    /// check, and the replay names them; if there is no shortage, the check
    /// fails and the same replay does. By chance alone a shortage names
    /// nobody, and the same parties go again.
    #[test]
    fn frel_a_shortage_is_chance_or_named() {
        let small = |f: usize, n: usize| Params {
            k: Field::new(7),
            n,
            order: OrderShape {
                price_bits: 1,
                digit: 1,
                bits: 0,
            },
            sound: 16,
            chance: 2,
            ..params(f, 30, 0)
        };
        let pki = Pki::new(&[3; 32], 4);
        let adv = Adversary {
            acts: vec![(3, Starve)],
            late: vec![(0, 0)],
            lost: vec![],
        };
        let mut ends = [0, 0];
        for seed in 0..12 {
            let a = attempts(small(1, 4), &pki, b"t", seed, &adv, None)
                .err()
                .unwrap();
            assert_eq!((a.len(), &a[1].blamed), (2, &vec![3]));
            match a[1].failure {
                Some(Failure::Short) => ends[0] += 1,
                Some(Failure::Check(_)) => ends[1] += 1,
                ref other => panic!("{other:?}"),
            }
        }
        assert!(ends[0] > 0, "{ends:?}");
        // By chance: with spares for one attempt in four.
        let mut short = 0;
        for seed in 0..40 {
            let p = small(0, 1);
            let pki = Pki::new(&[3; 32], 1);
            let made = match attempts(p, &pki, b"t", seed, &Adversary::default(), None) {
                Ok(s) => {
                    assert_eq!(s.tables.len(), 30);
                    s.attempts
                }
                Err(a) => a,
            };
            assert!(made.iter().all(|a| a.blamed.is_empty()));
            short += made
                .iter()
                .filter(|a| a.failure == Some(Failure::Short))
                .count()
        }
        assert!(short > 0);
    }

    /// The network loses a deal between two honest parties. Their deals go
    /// over the board in the next attempt, encrypted, and it completes with
    /// everybody in it. A corrupt dealer that garbles such a deal is named,
    /// and its recipient is not, whatever it made of it.
    #[test]
    fn frel_relayed_deals_are_encrypted() {
        let pki = Pki::new(&[3; 32], 7);
        let p = params(2, 3, 4);
        let adv = Adversary {
            lost: vec![(0, 0, 1)],
            ..Adversary::default()
        };
        let mut look = Look::default();
        let s = attempts(p, &pki, b"t", 4, &adv, Some(&mut look))
            .ok()
            .unwrap();
        assert_eq!((s.attempts.len(), s.absent.len()), (2, 0));
        assert_eq!(s.attempts[0].relayed, vec![(0, 1)]);
        check(&s, 2);
        let trace = look.trace.unwrap();
        // Only the holder of the key reads a sealed deal, whole and at its
        // place.
        let body = trace.recv[0][1].clone().unwrap();
        let [key, other] = [[1; 32], [2; 32]].map(|s| net::relay_key(&s));
        let sealed = net::seal(b"here", key.public_key(), [5; 32], &body);
        let read = |at: &[u8], key, sealed: &[u32]| net::unseal(at, key, sealed, body.len(), 127);
        assert_eq!(read(b"here", &key, &sealed), Some(body.clone()));
        assert_eq!(read(b"here", &other, &sealed), None);
        assert_eq!(read(b"away", &key, &sealed), None);
        for short in [sealed.len() - 1, 100] {
            assert_eq!(read(b"here", &key, &sealed[..short]), None);
        }
        // Hide first, so that the pair is relayed, then garble.
        let adv = Adversary {
            acts: vec![(2, Hide), (2, Garble)],
            ..Adversary::default()
        };
        let s = prepare(p, &pki, b"t", 7, &adv).unwrap();
        assert_eq!(s.attempts[0].relayed, vec![(0, 2)]);
        assert_eq!(s.attempts[1].blamed, vec![2]);
        assert_eq!(s.absent, vec![2]);
        check(&s, 2);
        // A recipient that posts another key, to be unable to read.
        let adv = Adversary {
            acts: vec![(2, Complain), (2, Rekey)],
            ..Adversary::default()
        };
        let s = prepare(p, &pki, b"t", 7, &adv).unwrap();
        assert_eq!(s.attempts[1].blamed, vec![2]);
        assert_eq!(s.absent, vec![2]);
    }

    /// What the exhaustive test's two products do not reach: errors that
    /// cancel inside a chunk are told apart by the weights, a level's point
    /// is never in K, and every inner product of a level is posted before
    /// the coins of its point open.
    #[test]
    fn frel_check_weights_points_and_order() {
        struct Plain(Vec<String>);
        impl Source for Plain {
            fn exchange(&mut self, _: u32, _: Phase, items: &[(Deg, Row)]) -> Result<Row, Stop> {
                let high = items.iter().filter(|i| i.0 == Deg::High).count();
                self.0
                    .push(format!("{high} products, {} openings", items.len() - high));
                Ok(items.iter().map(|i| i.1[0]).collect())
            }
            fn audit(&mut self, _: Vec<Row>, _: usize, _: &[u32]) -> Result<(), Stop> {
                Ok(())
            }
            fn challenge(&mut self, session: &Hash, coins: &[u32], what: &[u8]) -> Draw {
                self.0.push(String::from_utf8(what.to_vec()).unwrap());
                challenge(session, coins, what)
            }
        }
        let k = Field::new(127);
        let pki = Pki::new(&[3; 32], 1);
        let (relay, tapes) = (BTreeSet::new(), BTreeMap::new());
        let p = Params {
            k,
            f: 0,
            n: 1,
            fold: 2,
            ..params(0, 0, 0)
        };
        let c = Ctx::new(p, &pki, [0; 32], vec![], &[0], &relay, &tapes);
        let d = c.s.ext.d;
        let run = |errors: [u32; 4]| {
            let pairs = (0..40 * d)
                .map(|i| (vec![i as u32 % 127], vec![i as u32 % 127]))
                .collect();
            let singles = (0..40 * d)
                .map(|i| vec![(5 * i + 1) as u32 % 127])
                .collect();
            let mut f = Factory::new(k, pairs, singles, 0);
            f.tuples = (2..6)
                .zip(errors)
                .map(|(x, e)| (vec![x], vec![x + 1], vec![x * (x + 1) + e]))
                .collect();
            let mut src = Plain(vec![]);
            (c.check_products(&mut f, &mut src, &[1]).is_ok(), src.0)
        };
        let (ok, events) = run([0; 4]);
        assert!(ok);
        let level = |products: usize| {
            [
                format!("{} products, 0 openings", products * d),
                format!("0 products, {} openings", c.s.checks),
                "point".to_string(),
            ]
        };
        let mut want = vec!["weights".to_string()];
        want.extend([level(1), level(2), level(2)].concat());
        want.push(format!("0 products, {} openings", 3 * d));
        assert_eq!(events, want);
        // Chunks are {0, 1} and {2, 3}.
        assert!(!run([1, 126, 0, 0]).0 && !run([1, 0, 126, 0]).0 && !run([0, 0, 0, 1]).0);
        let inside: Vec<u32> = std::iter::once(3).chain(vec![0; d - 1]).collect();
        let outside: Vec<u32> = (1..=d as u32).collect();
        assert_eq!(
            c.point(&mut Draw::scripted([inside, outside.clone()].concat())),
            outside
        );
    }

    /// The check's error, exactly, at GF(7) with an extension of 49
    /// elements: two products, two levels of two chunks. For every pattern
    /// of errors of 0 or 1 on the two products and on the three inner
    /// products the check makes, count over every weight and both points
    /// the runs that accept. No error: all accept. Any error: at most
    /// 1/49 + 2/42 + 2/42 of them, the bound of [Ctx::check_products], and
    /// for some pattern not none.
    #[test]
    fn frel_check_error_exhaustive() {
        struct Toy {
            errors: [u32; 3],
            highs: usize,
            script: Vec<Row>,
        }
        impl Source for Toy {
            fn exchange(&mut self, _: u32, _: Phase, items: &[(Deg, Row)]) -> Result<Row, Stop> {
                Ok(items
                    .iter()
                    .map(|(d, r)| {
                        let mut v = r[0];
                        if *d == Deg::High {
                            if self.highs.is_multiple_of(2) {
                                v = (v + self.errors[self.highs / 2]) % 7
                            }
                            self.highs += 1
                        }
                        v
                    })
                    .collect())
            }
            fn audit(&mut self, _: Vec<Row>, _: usize, _: &[u32]) -> Result<(), Stop> {
                Ok(())
            }
            fn challenge(&mut self, _: &Hash, _: &[u32], _: &[u8]) -> Draw {
                Draw::scripted(self.script.remove(0))
            }
        }
        let k = Field::new(7);
        let pki = Pki::new(&[3; 32], 1);
        let relay = BTreeSet::new();
        let ext = Ext::new(k, 5);
        assert_eq!(ext.d, 2);
        let p = Params {
            k,
            f: 0,
            n: 1,
            fold: 2,
            sound: 5,
            ..params(0, 0, 0)
        };
        let c = Ctx {
            p,
            s: Shape {
                bits: 3,
                split: 2,
                candidates: 0,
                draws: 0,
                chunks: 0,
                lone: 0,
                checks: 1,
                fold: 2,
                ext,
            },
            active: vec![0],
            low: Code::on(k, &[1], 0),
            high: Code::on(k, &[1], 0),
            session: [0; 32],
            pki: &pki,
            seeds: vec![],
            relay: &relay,
            keys: vec![],
            tapes: &BTreeMap::new(),
        };
        let outside: Vec<Row> = (0..49u32)
            .map(|x| vec![x % 7, x / 7])
            .filter(|r| r[1] != 0)
            .collect();
        let (mut worst, mut patterns) = (0, 0);
        for pattern in 0..32u32 {
            let e = |i: u32| pattern >> i & 1;
            let mut accepted = 0u64;
            let mut total = 0u64;
            for weight in 0..49u32 {
                for r1 in &outside {
                    for r2 in &outside {
                        let pairs = (0..12).map(|i| (vec![i % 7], vec![i % 7])).collect();
                        let singles = (0..12).map(|i| vec![(3 * i + 1) % 7]).collect();
                        let mut f = Factory::new(k, pairs, singles, 0);
                        f.tuples = vec![
                            (vec![3], vec![5], vec![(15 + e(0)) % 7]),
                            (vec![2], vec![6], vec![(12 + e(1)) % 7]),
                        ];
                        let mut src = Toy {
                            errors: [e(2), e(3), e(4)],
                            highs: 0,
                            script: vec![vec![weight % 7, weight / 7], r1.clone(), r2.clone()],
                        };
                        match c.check_products(&mut f, &mut src, &[0]) {
                            Ok(()) => accepted += 1,
                            Err(Stop::Check(_)) => (),
                            Err(e) => panic!("{e:?}"),
                        }
                        assert_eq!(src.highs, 6);
                        total += 1
                    }
                }
            }
            assert_eq!(total, 49 * 42 * 42);
            if pattern == 0 {
                assert_eq!(accepted, total)
            } else {
                // accepted / total <= 1/49 + 4/42.
                assert!(
                    accepted * 49 * 42 <= total * (42 + 4 * 49),
                    "{pattern}: {accepted}"
                );
                worst = worst.max(accepted);
                patterns += 1
            }
        }
        assert_eq!(patterns, 31);
        assert!(worst > 0);
    }

    /// Proposition 10's attack moved to where sharings are now made: a
    /// dealer deals one honest party off its polynomial, and that party's
    /// audit post misses the round. The party is out, so it holds no share;
    /// whoever is left was checked, and all their shares agree. The dealer
    /// has to deal again, and an audit that is complete names it.
    #[test]
    fn frel_two_faced_dealer_and_a_late_audit() {
        let pki = Pki::new(&[3; 32], 7);
        for dealer in [1, 4] {
            // The dealer's victim is party 0, then the next one left.
            let adv = Adversary {
                acts: vec![(dealer, Deal)],
                late: vec![(0, 0)],
                lost: vec![],
            };
            let s = prepare(params(2, 3, 4), &pki, b"t", 9, &adv).unwrap();
            let blamed: Vec<_> = s.attempts.iter().map(|a| a.blamed.clone()).collect();
            assert_eq!(blamed, vec![vec![0], vec![dealer], vec![]]);
            assert_eq!(s.absent, vec![0, dealer]);
            // `check` reads every row as one polynomial over all who are left.
            check(&s, 2);
        }
    }

    #[test]
    fn frel_preprocessing_disputes() {
        let pki = Pki::new(&[3; 32], 7);
        // Lying in the dispute: the seed does not regenerate the root.
        let adv = Adversary {
            late: vec![],
            lost: vec![],
            acts: vec![(1, Deal), (1, Lie)],
        };
        let s = prepare(params(2, 3, 4), &pki, b"t", 6, &adv).unwrap();
        assert_eq!(s.attempts[0].blamed, vec![1]);
        // Presenting no inbox after using it blames the party, not a pair.
        let adv = Adversary {
            late: vec![],
            lost: vec![],
            acts: vec![(2, Product), (2, Conceal)],
        };
        let s = prepare(params(2, 3, 4), &pki, b"t", 6, &adv).unwrap();
        assert_eq!(s.attempts[0].blamed, vec![2]);
        assert!(s.attempts[0].relayed.is_empty());
        // A forged deal in an honest dealer's name is unreadable: nothing
        // fails and nobody is blamed.
        let adv = Adversary {
            late: vec![],
            lost: vec![],
            acts: vec![(6, Forge)],
        };
        let s = prepare(params(2, 3, 4), &pki, b"t", 6, &adv).unwrap();
        assert_eq!(s.attempts.len(), 1);
        // Hiding a deal or a false complaint: nobody can tell sender from
        // recipient, so the pair is relayed next time, and only then does
        // the attempt complete.
        // A complaint about a relayed deal contradicts the board: the next
        // dispute blames the complainer.
        // Hiding from another party each time ends at f + 1 pairs.
        for (dev, attempts) in [(Hide, 4), (Complain, 3)] {
            let adv = Adversary {
                late: vec![],
                lost: vec![],
                acts: vec![(2, dev)],
            };
            let s = prepare(params(2, 3, 4), &pki, b"t", 7, &adv).unwrap();
            assert_eq!(s.attempts.len(), attempts, "{dev:?}");
            assert!(s.attempts[0].blamed.is_empty());
            assert_eq!(s.attempts[0].relayed.len(), 1);
            assert!(s.attempts[0].relayed[0].0 == 2 || s.attempts[0].relayed[0].1 == 2);
            assert_eq!(s.attempts[attempts - 2].blamed, vec![2]);
            assert_eq!(s.absent, vec![2]);
            check(&s, 2);
        }
        // Two corrupt parties deviating at once are both excluded.
        let adv = Adversary {
            late: vec![],
            lost: vec![],
            acts: vec![(0, Deal), (4, Product)],
        };
        let s = prepare(params(2, 3, 4), &pki, b"t", 8, &adv).unwrap();
        let blamed: Vec<_> = s.attempts.iter().flat_map(|a| a.blamed.clone()).collect();
        assert!(blamed.iter().all(|b| [0, 4].contains(b)) && blamed.contains(&0));
        check(&s, 2);
    }
}
